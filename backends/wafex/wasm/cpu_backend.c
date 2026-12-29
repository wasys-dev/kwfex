/* SPDX-License-Identifier: MIT */
#include "cpu_backend.h"
#include "external_mm.h"
#include "kwfex_glue.h"
#include "mm_prod_hooks.h"

#include <SnapshotDispatch.h>

#ifndef WAFEX_MODE0_CACHE
#define WAFEX_MODE0_CACHE 0
#endif
#if WAFEX_MODE0_CACHE != 0 && WAFEX_MODE0_CACHE != 1
#error "WAFEX_MODE0_CACHE must be 0 or 1"
#endif
#if WAFEX_MODE0_CACHE
#error "Mode 0 is gated until the matching Wafex prepare_block/compile_snapshot ABI is packaged; do not fall back to the v1.7 hooks"
#endif
#ifndef KWFEX_HAS_EXTERNAL_MEMORY_FLUSH
#error "ExternalMM requires frame-addressed WafexFlushExternalMemoryCache"
#endif

// Slot glue owns only module installation and release. Persistent code
// identity, reuse, and invalidation policy stay in Wafex's ExternalCodeCache.
extern void WafexFlushExternalMemoryCache(void *frame_address);

__attribute__((import_module("wafex"), import_name("compile_snapshot")))
extern int kwfex_compile_snapshot(uint64_t pc, const void *bytes, unsigned length,
				  unsigned *instruction_count, void *output,
				  unsigned output_capacity, unsigned instruction_limit);

static unsigned char module_bytes[65536];
static unsigned char rejected_bytes[16];
static unsigned rejected_length;
static int gp_event_enabled;
static uint64_t current_slot_handle;
static void *last_memory_frame;

#ifdef KWFEX_BACKEND_TEST
static uint64_t test_stats[6];
static uint64_t test_external_flush_count;
uintptr_t kwfex_backend_test_stats(void)
{
	const struct kwfex_slot_stats *slots = kwfex_slot_stats();
	test_stats[1] = slots->installed;
	test_stats[2] = slots->released;
	test_stats[3] = slots->active;
	return (uintptr_t)test_stats;
}
uintptr_t kwfex_backend_test_slot_stats(void)
{
	return (uintptr_t)kwfex_slot_stats();
}
uint64_t kwfex_backend_test_external_flush_count(void)
{
	return test_external_flush_count;
}
#endif

uint32_t kwfex_backend_mode0_cache_enabled(void)
{
	return WAFEX_MODE0_CACHE;
}

static void bind_external_memory(struct WafexRun *run, void *frame)
{
	last_memory_frame = frame;
	WafexBindExternalMemory(run, frame);
}

static void flush_external_memory_cache(void)
{
	if (!last_memory_frame)
		return;
#ifdef KWFEX_HAS_EXTERNAL_MEMORY_FLUSH
	WafexFlushExternalMemoryCache(last_memory_frame);
#ifdef KWFEX_BACKEND_TEST
	++test_external_flush_count;
#endif
#else
	__builtin_trap();
#endif
}

static enum WafexInstallStatus install_snapshot(uint64_t pc,
		const unsigned char *bytes, unsigned length, unsigned limit,
		struct WafexInstallation *result)
{
	unsigned count = 0;
	int written;
	WafexSnapshotBlock block = 0;
	enum kwfex_slot_status slot_status;

	if (current_slot_handle)
		__builtin_trap();

	rejected_length = bytes ? (length < sizeof(rejected_bytes) ? length : sizeof(rejected_bytes)) : 0u;
	if (rejected_length)
		__builtin_memcpy(rejected_bytes, bytes, rejected_length);
	written = kwfex_compile_snapshot(pc, bytes, length, &count, module_bytes,
					 sizeof(module_bytes), limit);
	if (written == -1)
		return WafexNeedPage;
	if (written <= 0 || (unsigned)written > sizeof(module_bytes))
		return WafexRejected;
	uint64_t table_slot = 0;
	slot_status = kwfex_glue_install_module(module_bytes, (uint64_t)written,
						 &current_slot_handle, &block,
						 &table_slot);
	if (slot_status != SLOT_OK)
		return WafexRejected;
	if (!current_slot_handle || !block ||
	    kwfex_glue_resolve_handle(current_slot_handle, &block) != SLOT_OK ||
	    (uint64_t)(uintptr_t)block != table_slot) {
		if (current_slot_handle &&
		    kwfex_glue_release_module(current_slot_handle) != SLOT_OK)
			__builtin_trap();
		current_slot_handle = 0;
		__builtin_trap();
	}
	result->block = block;
	result->count = count;
	return WafexInstalled;
}

static void release_module(void)
{
	if (!current_slot_handle)
		return;
	if (kwfex_glue_release_module(current_slot_handle) != SLOT_OK)
		__builtin_trap();
	current_slot_handle = 0;
}

static enum kwfex_slot_status release_all_modules(void)
{
	current_slot_handle = 0;
	return kwfex_glue_release_all();
}

uint32_t kw_x86_abi_magic(void)
{
	return KW_X86_ABI_MAGIC;
}

uint32_t kw_x86_abi_version(void)
{
	return KW_X86_ABI_VERSION;
}

void kw_x86_cpu_init(struct kw_x86_cpu *cpu)
{
	kw_x86_host_reset(cpu);
	__builtin_memset(cpu, 0, KW_X86_CPU_SIZE);
	kwfex_mm_prod_init();
	kwfex_mm_prod_set_data_cache_flush_hook(flush_external_memory_cache);
	kwfex_glue_set_flush_data_cache_hook(flush_external_memory_cache);
#ifdef KWFEX_BACKEND_TEST
	__builtin_memset(test_stats, 0, sizeof(test_stats));
	test_external_flush_count = 0;
#endif
}

uint64_t kw_x86_set_features(struct kw_x86_cpu *cpu, uint64_t features)
{
	/*
	 * The current kernel first asks for its general ISA mask with ~0ULL.
	 * Only a dedicated exact request opts into Event 7. This keeps old
	 * kernels, which never issue that request, from receiving event 7.
	 */
	gp_event_enabled = features == KWFEX_X86_FEAT_GP_EVENT;
	(void)cpu;
	return gp_event_enabled ? KWFEX_X86_FEAT_GP_EVENT : 0;
}

void kw_x86_set_pgd(struct kw_x86_cpu *cpu, uint64_t pgd)
{
	if (cpu->pgd != pgd) {
		cpu->pgd = pgd;
		cpu->flush_all = 1;
		kwfex_mm_prod_set_pgd(pgd);
	}
}

void kw_x86_flush_tlb_all(struct kw_x86_cpu *cpu)
{
	cpu->flush_all = 1;
	kwfex_mm_prod_flush_tlb_all();
}

void kw_x86_flush_tlb_range(struct kw_x86_cpu *cpu, uint64_t start, uint64_t end)
{
	/* A subsequent run rewalks every page grant after a range flush. */
	cpu->flush_all = 1;
	kwfex_mm_prod_flush_tlb_range(start, end);
}

void kw_x86_host_reset(struct kw_x86_cpu *cpu)
{
	(void)cpu;
	if (release_all_modules() != SLOT_OK)
		__builtin_trap();
	kwfex_mm_prod_host_reset();
	last_memory_frame = 0;
	gp_event_enabled = 0;
}

static uint32_t translate_exception(struct kw_x86_cpu *cpu,
				    const struct WafexRun *run)
{
	if (run->exception.vector == 13) {
		if (!gp_event_enabled || run->exception.signal != 11 ||
		    run->exception.code != 128 || run->exception.error) {
			cpu->ev.kind = KW_X86_EV_ILLEGAL;
			cpu->ev.rip = run->pc;
			cpu->ev.access = KW_X86_ACCESS_EXEC;
			cpu->ev.insn_len = rejected_length;
			if (rejected_length) __builtin_memcpy(cpu->ev.insn, rejected_bytes, rejected_length);
			return cpu->ev.kind;
		}
		cpu->ev = (struct kw_x86_event){
			.kind = KWFEX_X86_EV_GENERAL_PROTECTION,
			.rip = run->pc,
			.access = KW_X86_ACCESS_EXEC,
			.insn_len = rejected_length,
			};
		if (rejected_length) __builtin_memcpy(cpu->ev.insn, rejected_bytes, rejected_length);
#ifdef KWFEX_BACKEND_TEST
		++test_stats[5];
#endif
		return cpu->ev.kind;
	}
	return kwfex_exception(cpu, run);
}

#ifdef KWFEX_BACKEND_TEST
static uint32_t test_general_protection_result(void)
{
	struct kw_x86_cpu cpu = { 0 };
	struct WafexRun run = { 0 };
	run.pc = 0x401000;
	run.exception.vector = 13;
	run.exception.signal = 11;
	run.exception.code = 128;
	return translate_exception(&cpu, &run);
}

uint32_t kwfex_backend_test_gp_negotiation(void)
{
	struct kw_x86_cpu cpu = { 0 };
	uint64_t previous = gp_event_enabled;
	uint64_t gp_events = test_stats[5];
	uint32_t result = 0;

	if (kw_x86_set_features(&cpu, UINT64_MAX) == 0 &&
	    test_general_protection_result() == KW_X86_EV_ILLEGAL)
		result |= 1;
	if (kw_x86_set_features(&cpu, KWFEX_X86_FEAT_GP_EVENT) ==
		KWFEX_X86_FEAT_GP_EVENT &&
	    test_general_protection_result() == KWFEX_X86_EV_GENERAL_PROTECTION)
		result |= 2;
	if (kw_x86_set_features(&cpu, 0) == 0 &&
	    test_general_protection_result() == KW_X86_EV_ILLEGAL)
		result |= 4;

	gp_event_enabled = (int)previous;
	test_stats[5] = gp_events;
	return result;
}
#endif

uint32_t kw_x86_run(struct kw_x86_cpu *cpu, struct kw_x86_regs *regs)
{
	struct WafexRun run;
	enum WafexStop stop;

	if (regs->mode != KW_X86_MODE_LONG64)
		__builtin_trap();
	__builtin_memset(&run, 0, sizeof(run));
	run.gpr = regs->gpr;
	run.xmm = regs->xmm;
	run.pc = regs->rip;
	run.flags = regs->rflags;
	run.budget = cpu->budget;
	run.fs_base = regs->fs_base;
	run.gs_base = regs->gs_base;
	run.mxcsr = regs->mxcsr;
	run.x87 = (struct WafexX87){
		.st = regs->x87.st,
		.instruction_pointer = regs->x87.instruction_pointer,
		.control = regs->x87.control,
		.status = regs->x87.status,
		.tag = regs->x87.tag,
	};
	run.irq = cpu->irq_pending;
	run.opaque = cpu;
	run.resolve = kwfex_mm_prod_resolve;
	run.install = install_snapshot;
	run.release = release_module;
	run.bind_memory = bind_external_memory;
	kwfex_mm_prod_begin_run(cpu, regs);

#ifdef KWFEX_BACKEND_TEST
	++test_stats[0];
#endif
	stop = WafexDispatchSnapshots(&run);
	regs->rip = run.pc;
	regs->rflags = run.flags;
	regs->fs_base = run.fs_base;
	regs->gs_base = run.gs_base;
	regs->mxcsr = run.mxcsr;
	regs->x87.control = run.x87.control;
	regs->x87.status = run.x87.status;
	regs->x87.tag = run.x87.tag;
	regs->x87.instruction_pointer = run.x87.instruction_pointer;
	cpu->budget -= run.retired;
	cpu->icount += run.retired;
	__builtin_memset(&cpu->ev, 0, sizeof(cpu->ev));
	cpu->ev.rip = run.pc;
	cpu->ev.access = KW_X86_ACCESS_EXEC;
#ifdef KWFEX_BACKEND_TEST
	test_stats[4] += run.retired;
#endif

	switch (stop) {
	case WafexException:
		kwfex_mm_prod_note_signal();
		return translate_exception(cpu, &run);
	case WafexSyscall:
		if (regs->gpr[1] != run.pc || regs->gpr[11] != run.flags)
			__builtin_trap();
		kwfex_mm_prod_on_syscall_exit(regs, run.pc);
		cpu->ev.kind = KW_X86_EV_SYSCALL;
		cpu->ev.insn_len = 2;
		cpu->ev.insn[0] = 0x0f;
		cpu->ev.insn[1] = 0x05;
		return cpu->ev.kind;
	case WafexFetchFault:
	case WafexDataFault:
		kwfex_mm_prod_note_signal();
		return kwfex_fault(cpu, &run);
	case WafexSlice:
		cpu->ev.kind = KW_X86_EV_BUDGET;
		return cpu->ev.kind;
	case WafexInterrupted:
		cpu->ev.kind = KW_X86_EV_INTERRUPT;
		return cpu->ev.kind;
	case WafexUnsupported:
		cpu->ev.kind = KW_X86_EV_ILLEGAL;
		cpu->ev.insn_len = rejected_length;
		if (rejected_length) __builtin_memcpy(cpu->ev.insn, rejected_bytes, rejected_length);
		return cpu->ev.kind;
	default:
		__builtin_trap();
	}
}

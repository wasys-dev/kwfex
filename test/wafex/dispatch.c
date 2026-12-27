// SPDX-License-Identifier: MIT
// Test-only adapter. There is deliberately no reference to __real_kw_x86_run.
#include "../../backends/wafex/wasm/external_mm.h"

__attribute__((import_module("kwfex_test"), import_name("compile")))
extern int compile_snapshot(uint64_t, const void *, unsigned, unsigned *, void *, unsigned, unsigned);
#ifdef TEST_EXTERNAL_MM
__attribute__((import_module("kwfex_test"), import_name("install")))
#else
__attribute__((import_module("unkernel"), import_name("kw_host_jit_compile")))
#endif
extern int kw_host_jit_compile(void *, unsigned long, unsigned, unsigned);
#ifdef TEST_EXTERNAL_MM
__attribute__((import_module("kwfex_test"), import_name("release")))
#else
__attribute__((import_module("unkernel"), import_name("kw_host_jit_free")))
#endif
extern void kw_host_jit_free(unsigned);

static uint64_t stub(uint64_t frame) { (void)frame; __builtin_trap(); }
static WafexSnapshotBlock volatile installed = stub;
#ifdef TEST_EXEC_ELF
static unsigned char output[65536];
#else
static unsigned char output[8192];
#endif
static uint64_t stats[25];
#ifdef TEST_X87_STATE
static uint64_t x87[16][10];
uintptr_t wfx_x87(void) { return (uintptr_t)x87; }
#endif
#ifdef TEST_TRAP
static uint64_t exception[11];
uintptr_t wfx_exception(void) { return (uintptr_t)exception; }
#endif
#ifdef TEST_FETCH
static uint64_t fetch_faults[16][4];
uintptr_t wfx_fetch_faults(void) { return (uintptr_t)fetch_faults; }
#endif
#ifdef TEST_PLAIN_RMW
static uint64_t faults[32][9];
static unsigned fault_count;
uintptr_t wfx_faults(void) { return (uintptr_t)faults; }
#endif
uintptr_t wfx_slot(void) { return (uintptr_t)installed; }
uintptr_t wfx_stats(void) { return (uintptr_t)stats; }

#ifdef TEST_EXTERNAL_MM
#ifdef TEST_EXEC_ELF
static uint64_t translations[4096][8];
#else
static uint64_t translations[32][8];
#endif
static unsigned attempts;
static uint64_t current_pc;
uintptr_t wfx_translations(void) { return (uintptr_t)translations; }

static struct WafexPage trace_page(void *opaque, uint64_t va, enum WafexAccess access,
                                   uint64_t rip, unsigned completed) {
    if (access == WafexExecute) return kwfex_resolve(opaque, va, access, rip, completed);
    uint64_t pte = kwfex_leaf(opaque, va);
    struct WafexPage grant = kwfex_grant(opaque, pte, access);
    if (attempts >= sizeof translations / sizeof translations[0]) __builtin_trap();
    uint64_t *row = translations[attempts++];
    row[0] = rip;
    row[1] = va;
    row[2] = access != WafexRead;
    row[3] = pte;
    row[4] = (uintptr_t)grant.base;
    row[5] = current_pc;
    row[6] = completed;
    row[7] = stats[1];
    return grant;
}
#endif

static enum WafexInstallStatus install(uint64_t pc, const unsigned char *bytes, unsigned n,
                                      unsigned limit, struct WafexInstallation *result) {
#ifdef TEST_EXTERNAL_MM
    current_pc = pc;
#endif
    int len = compile_snapshot(pc, bytes, n, &result->count, output, sizeof output, limit);
    if (len == -1) return WafexNeedPage;
    if (len <= 0 || (unsigned)len > sizeof output || kw_host_jit_compile(output, len, (unsigned)wfx_slot(), 0) < 0)
        return WafexRejected;
    ++stats[1];
    result->block = installed;
    return WafexInstalled;
}

static void release(void) {
    kw_host_jit_free((unsigned)wfx_slot());
    ++stats[2];
}

uint32_t __wrap_kw_x86_run(struct kw_x86_cpu *cpu, struct kw_x86_regs *regs) {
    if (regs->mode != KW_X86_MODE_LONG64) __builtin_trap();
    ++stats[0];
    struct WafexRun run = {
        .gpr = regs->gpr, .xmm = regs->xmm, .pc = regs->rip, .flags = regs->rflags, .budget = cpu->budget,
        .fs_base = regs->fs_base, .gs_base = regs->gs_base,
        .mxcsr = regs->mxcsr,
        .x87 = {.st = regs->x87.st, .control = regs->x87.control, .status = regs->x87.status,
                .tag = regs->x87.tag, .instruction_pointer = regs->x87.instruction_pointer},
        .irq = cpu->irq_pending, .opaque = cpu, .install = install, .release = release,
#ifdef TEST_EXTERNAL_MM
        .resolve = trace_page, .bind_memory = WafexBindExternalMemory,
#else
        .resolve = kwfex_resolve,
#endif
    };
#ifdef TEST_SHORT_SLICE
    if (run.budget > 32) run.budget = 32;
#endif
    enum WafexStop reason = WafexDispatchSnapshots(&run);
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
    stats[3] += run.blocks;
    stats[4] += run.hits;
    stats[5] += run.retired;
    cpu->ev = (struct kw_x86_event){.rip = run.pc, .access = KW_X86_ACCESS_EXEC};
    switch (reason) {
    case WafexException:
        kwfex_exception(cpu, &run);
#ifdef TEST_TRAP
        if (exception[0]) __builtin_trap();
        exception[0] = regs->rip;
        exception[1] = run.exception.vector;
        exception[2] = run.exception.signal;
        exception[3] = run.exception.code;
        exception[4] = run.exception.error;
        exception[5] = regs->gpr[0];
        exception[6] = regs->gpr[2];
        exception[7] = regs->gpr[12];
        exception[8] = regs->rflags;
        exception[9] = stats[1];
        exception[10] = cpu->ev.kind;
#endif
        return cpu->ev.kind;
    case WafexSyscall:
        if (regs->gpr[1] != run.pc || regs->gpr[11] != run.flags) __builtin_trap();
#ifdef TEST_X87_STATE
        if (stats[6] >= 16) __builtin_trap();
        const struct kw_x86_x87 *fp = &regs->x87;
        uint64_t *row = x87[stats[6]];
        row[0] = fp->control;
        row[1] = fp->status;
        row[2] = fp->tag;
        row[3] = fp->instruction_pointer;
        for (unsigned i = 0; i < 3; ++i) {
            row[4 + 2*i] = fp->st[(6+i)&7][0];
            row[5 + 2*i] = fp->st[(6+i)&7][1];
        }
#endif
        if (stats[6] < 16) stats[9 + stats[6]] = regs->gpr[0];
        ++stats[6];
        cpu->ev.insn_len = 2;
        cpu->ev.insn[0] = 15;
        cpu->ev.insn[1] = 5;
        return cpu->ev.kind = KW_X86_EV_SYSCALL;
    case WafexFetchFault:
        kwfex_fault(cpu, &run);
#ifdef TEST_FETCH
        if (stats[7] >= 16) __builtin_trap();
        fetch_faults[stats[7]][0] = cpu->ev.rip;
        fetch_faults[stats[7]][1] = cpu->ev.addr;
        fetch_faults[stats[7]][2] = cpu->ev.reserved;
        fetch_faults[stats[7]][3] = regs->gpr[14];
#endif
        ++stats[7];
        return cpu->ev.kind;
    case WafexDataFault:
        kwfex_fault(cpu, &run);
#ifdef TEST_PLAIN_RMW
        if (fault_count >= 32) __builtin_trap();
        uint64_t *row = faults[fault_count++];
        row[0] = regs->rip;
        row[1] = run.fault_address;
        row[2] = cpu->ev.access == KW_X86_ACCESS_WRITE;
        row[3] = regs->rflags;
        row[4] = regs->gpr[0];
        row[5] = regs->gpr[3];
        row[6] = stats[5];
        row[7] = cpu->ev.reserved;
        row[8] = run.fault_access == WafexReadWrite;
#endif
        return cpu->ev.kind;
    case WafexInterrupted:
    case WafexSlice:
        ++stats[8];
        return cpu->ev.kind = reason == WafexSlice ? KW_X86_EV_BUDGET : KW_X86_EV_INTERRUPT;
    default: __builtin_trap();
    }
}

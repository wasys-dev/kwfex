// SPDX-License-Identifier: MIT
// Live ABI 10 guest which drives C1's generated atomic module through the
// existing CPUID/GuestVA transport and checks the resulting Linux memory.
#define _GNU_SOURCE
#include <errno.h>
#include <linux/reboot.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/reboot.h>
#include <unistd.h>

#include "contract.h"

#ifndef KWFEX_ATOMICS_PROFILE
#error "KWFEX_ATOMICS_PROFILE must be provided by the CI build"
#endif

#define ATOMICS_PAGE_BYTES UINT64_C(4096)
#define ATOMICS_COMMAND UINT64_C(0x4b57464331314154)
#define ATOMICS_RESULT_COUNT 27u

static sigjmp_buf g_fault_jump;
static volatile sig_atomic_t g_fault_armed;
static volatile sig_atomic_t g_fault_signal;

static void atomics_fault_handler(int signal_number)
{
	if (g_fault_armed) {
		g_fault_signal = signal_number;
		g_fault_armed = 0;
		siglongjmp(g_fault_jump, 1);
	}
	_exit(128 + signal_number);
}

static int install_fault_handlers(void)
{
	struct sigaction action;
	memset(&action, 0, sizeof(action));
	action.sa_handler = atomics_fault_handler;
	sigemptyset(&action.sa_mask);
	action.sa_flags = 0;
	if (sigaction(SIGSEGV, &action, NULL) != 0)
		return -1;
	if (sigaction(SIGBUS, &action, NULL) != 0)
		return -1;
	return 0;
}

static uint32_t transport_atomics(uint64_t data_va, uint64_t results_va,
				 uint32_t action_id, uint64_t probe_va,
				 uint32_t *bytes_out)
{
	struct kwfex_ft_call_v1 envelope = {0};
	struct kwfex_ft_copy_args_v1 args = {0};
	register uint64_t a __asm__("rax");
	register uint64_t b __asm__("rbx");
	register uint64_t c __asm__("rcx");
	register uint64_t d __asm__("rdx");
	/* CPUID RSI is request[2] (result_va) in the pinned transport ABI. */
	register uint64_t si __asm__("rsi") = results_va;
	register uint64_t di __asm__("rdi") = 2;
	register uint64_t r8 __asm__("r8") = 0;
	register uint64_t r9 __asm__("r9") = 0;
	register uint64_t r10 __asm__("r10") = 0;
	register uint64_t r11 __asm__("r11") = 0;

	args.command_buffer = ATOMICS_COMMAND;
	args.src_buffer = data_va;
	args.dst_buffer = results_va;
	args.region_count = action_id;
	args.reserved = 0;
	args.regions_va = probe_va;
	envelope.magic = KWFEX_FT_CALL_MAGIC;
	envelope.version = KWFEX_FT_CALL_VERSION;
	envelope.op_id = KWFEX_FT_OP_VK_CMD_COPY_BUFFER;
	envelope.args_bytes = (uint32_t)sizeof(args);
	envelope.args_va = (uint64_t)(uintptr_t)&args;
	envelope.result_va = results_va;
	a = KWFEX_FT_CPUID_LEAF;
	b = KWFEX_FT_OP_VK_CMD_COPY_BUFFER;
	c = KWFEX_FT_CPUID_MAGIC;
	d = (uint64_t)(uintptr_t)&envelope;
	__asm__ volatile("cpuid"
		: "+a"(a), "+b"(b), "+c"(c), "+d"(d),
		  "+S"(si), "+D"(di), "+r"(r8), "+r"(r9),
		  "+r"(r10), "+r"(r11)
		:
		: "memory");
	*bytes_out = (uint32_t)b;
	return (uint32_t)a;
}

static int expect_guest_rejection(uint64_t data_va, uint64_t results_va,
				  uint32_t action_id, uint64_t probe_va)
{
	g_fault_signal = 0;
	if (sigsetjmp(g_fault_jump, 1) == 0) {
		uint32_t bytes = 0;
		g_fault_armed = 1;
		const uint32_t status = transport_atomics(data_va, results_va,
			action_id, probe_va, &bytes);
		g_fault_armed = 0;
		return status == KWFEX_FT_OK && bytes == 0 ? 1 : 0;
	}
	g_fault_armed = 0;
	return g_fault_signal == SIGSEGV || g_fault_signal == SIGBUS;
}

static int fail(const char *check, uint64_t actual, uint64_t expected)
{
	fprintf(stderr, "KWFEX_LIVE_C11_ATOMICS_FAIL check=%s actual=0x%llx expected=0x%llx\n",
		check, (unsigned long long)actual, (unsigned long long)expected);
	return 1;
}

int main(void)
{
	/* The UP32 C1 module's external-memory pointers are Wasm i32 values. */
	const int map_flags = MAP_PRIVATE | MAP_ANONYMOUS |
		(strcmp(KWFEX_ATOMICS_PROFILE, "up32") == 0 ? MAP_32BIT : 0);
	const size_t region_bytes = (size_t)(4u * ATOMICS_PAGE_BYTES);
	uint8_t *region = mmap(NULL, region_bytes, PROT_READ | PROT_WRITE,
			       map_flags, -1, 0);
	if (region == MAP_FAILED) {
		perror("KWFEX_LIVE_C11_ATOMICS_MMAP");
		return 40;
	}
	uint8_t *data = region;
	uint8_t *read_only = region + (size_t)ATOMICS_PAGE_BYTES;
	uint8_t *code = region + (size_t)(2u * ATOMICS_PAGE_BYTES);
	uint8_t *unmapped = region + (size_t)(3u * ATOMICS_PAGE_BYTES);
	uint64_t *results = mmap(NULL, (size_t)ATOMICS_PAGE_BYTES,
				 PROT_READ | PROT_WRITE,
				 map_flags, -1, 0);
	if (results == MAP_FAILED) {
		perror("KWFEX_LIVE_C11_ATOMICS_RESULTS_MMAP");
		munmap(region, region_bytes);
		return 41;
	}
	memset(region, 0, region_bytes);
	memset(results, 0, (size_t)ATOMICS_PAGE_BYTES);
	const uint64_t data_va = (uint64_t)(uintptr_t)data;
	const uint64_t results_va = (uint64_t)(uintptr_t)results;
	const uint64_t ro_va = (uint64_t)(uintptr_t)(read_only + 0x100u);
	const uint64_t code_va = (uint64_t)(uintptr_t)(code + 8u);
	const uint64_t unmapped_va = (uint64_t)(uintptr_t)(unmapped + 0x100u);
	const uint32_t misaligned_before = UINT32_C(0x91a2b3c4);
	*(uint32_t *)(void *)(data + 0x100u) = misaligned_before;
	*(uint32_t *)(void *)(read_only + 0x100u) = UINT32_C(0x55667788);
	*unmapped = 0x5a;
	if (mprotect(code, (size_t)ATOMICS_PAGE_BYTES,
		     PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
		perror("KWFEX_LIVE_C11_ATOMICS_CODE_MPROTECT");
		return 42;
	}
	/* Match the passing Vulkan SMC probe: write the stub while RWX, flush
	 * instruction visibility, then execute this exact page before dispatch. */
	*(uint64_t *)(void *)(code + 8u) = UINT64_C(0x1122334455667788);
	code[0] = 0xc3; /* x86-64 `ret`. */
	__builtin___clear_cache((char *)(void *)code,
				(char *)(void *)(code + 1u));
	((void (*)(void))(uintptr_t)code)();
	if (mprotect(read_only, (size_t)ATOMICS_PAGE_BYTES, PROT_READ) != 0) {
		perror("KWFEX_LIVE_C11_ATOMICS_RO_MPROTECT");
		return 43;
	}
	if (install_fault_handlers() != 0) {
		perror("KWFEX_LIVE_C11_ATOMICS_SIGACTION");
		return 44;
	}

	uint32_t bytes = 0;
	const uint32_t positive_status = transport_atomics(data_va, results_va,
		0, 0, &bytes);
	if (positive_status != KWFEX_FT_OK ||
	    bytes != ATOMICS_RESULT_COUNT * sizeof(uint64_t))
		return fail("positive_transport", bytes,
			    ATOMICS_RESULT_COUNT * sizeof(uint64_t));
	if (*(uint32_t *)(void *)(data + 0x100u) != UINT32_C(0x1234))
		return fail("final_u32", *(uint32_t *)(void *)(data + 0x100u),
			    UINT32_C(0x1234));
	if (*(uint64_t *)(void *)(data + 0x108u) != UINT64_C(0x123456789abcdef0))
		return fail("final_u64", *(uint64_t *)(void *)(data + 0x108u),
			    UINT64_C(0x123456789abcdef0));
	const uint64_t expected[ATOMICS_RESULT_COUNT] = {
		10, 10, 15, 15, 12, 0x8c, 0x0c, 0x0f, 0xa5,
		0xa5, 0xa5, 0xa5, 0x1234,
		UINT64_C(0x100000000), UINT64_C(0x100000000),
		UINT64_C(0x100000005), UINT64_C(0x100000005),
		UINT64_C(0x100000003), UINT64_C(0x100000003),
		UINT64_C(0x100000103), UINT64_C(0x100000003),
		UINT64_C(0x100000000), UINT64_C(0xdeadbeefcafebabe),
		UINT64_C(0xdeadbeefcafebabe), UINT64_C(0xdeadbeefcafebabe),
		UINT64_C(0xdeadbeefcafebabe), UINT64_C(0x123456789abcdef0),
	};
	if (memcmp(results, expected, sizeof(expected)) != 0)
		return fail("returned_old_values", 0, 1);

	if (expect_guest_rejection(data_va, results_va, 1,
			   data_va + UINT64_C(0x101)) != 1)
		return fail("misaligned_trap", 0, 1);
	if (*(uint32_t *)(void *)(data + 0x100u) != UINT32_C(0x1234))
		return fail("misaligned_bytes_mutated",
			    *(uint32_t *)(void *)(data + 0x100u), UINT32_C(0x1234));

	if (expect_guest_rejection(data_va, results_va, 2, ro_va) != 1)
		return fail("readonly_atomic_rejection", 0, 1);
	if (*(uint32_t *)(void *)(read_only + 0x100u) != UINT32_C(0x55667788))
		return fail("readonly_bytes_mutated",
			    *(uint32_t *)(void *)(read_only + 0x100u),
			    UINT32_C(0x55667788));

	if (expect_guest_rejection(data_va, results_va, 3, code_va) != 1)
		return fail("code_flag_atomic_rejection", 0, 1);
	if (*(uint64_t *)(void *)(code + 8u) != UINT64_C(0x1122334455667788))
		return fail("code_flag_bytes_mutated",
			    *(uint64_t *)(void *)(code + 8u),
			    UINT64_C(0x1122334455667788));

	if (munmap(unmapped, (size_t)ATOMICS_PAGE_BYTES) != 0) {
		perror("KWFEX_LIVE_C11_ATOMICS_UNMAP");
		return 45;
	}
	if (expect_guest_rejection(data_va, results_va, 4, unmapped_va) != 1)
		return fail("unmapped_atomic_rejection", 0, 1);
	if (*(uint32_t *)(void *)(data + 0x100u) != UINT32_C(0x1234) ||
	    *(uint64_t *)(void *)(data + 0x108u) != UINT64_C(0x123456789abcdef0))
		return fail("unmapped_neighbor_bytes_mutated", 0, 1);

	printf("KWFEX_LIVE_C11_ATOMICS_PASS profile=%s ops=18 warm_guestva_imports=0 warm_tlb_callbacks=0 warm_tlb_base_queries=0 ro_mutated=0 code_flag_mutated=0 unmapped_trap=1 misaligned_trap=1 halt=0 liveLinuxIntegration=true\n",
	       KWFEX_ATOMICS_PROFILE);
	if (munmap(region, region_bytes) != 0 ||
	    munmap(results, (size_t)ATOMICS_PAGE_BYTES) != 0) {
		perror("KWFEX_LIVE_C11_ATOMICS_CLEANUP");
		return 46;
	}
	sync();
	if (reboot(RB_POWER_OFF) != 0) {
		perror("KWFEX_LIVE_C11_ATOMICS_POWER_OFF");
		return 47;
	}
	return 48;
}

// SPDX-License-Identifier: MIT
// Live ABI 10 Linux comparison for C1's pinned ordinary-MIT C kernels.
#define _GNU_SOURCE
#include "contract.h"
#include "sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define GENERIC_MIT_COMMAND UINT64_C(0x4b57464331474d31)
#define PAGE_BYTES UINT64_C(4096)
#define SPAN_BYTES UINT64_C(65536)
#define REGION_BYTES (UINT64_C(8) * 1024u * 1024u)
/* Pinned kwemu ABI 10: slot = (VA >> 12) & (dtlb_n - 1). The host
 * checks both page_shift and dtlb_entries against these values. */
#define DTLB_ENTRIES 16384u
#define KERNEL_U8 1u
#define KERNEL_F32 2u
#define KERNEL_U16 3u

#ifndef KWFEX_GENERIC_MIT_PROFILE
#error KWFEX_GENERIC_MIT_PROFILE must be up32 or up64
#endif

#if defined(KWFEX_GENERIC_MIT_STOCK)
void kwfex_mit_png_up_u8(uint8_t *dst, uint8_t *source, uint32_t count);
void kwfex_mit_dsp_mix_f32(float *dst, float *source, uint32_t count,
			   float dst_gain, float src_gain);
void kwfex_mit_pcm_mix_u16(uint16_t *dst, uint16_t *source, uint32_t count);
#endif

static sigjmp_buf g_fault_jump;
static volatile sig_atomic_t g_fault_armed;
static volatile sig_atomic_t g_fault_signal;
static uint8_t g_reserved_tlb_slots[DTLB_ENTRIES];

static void guest_fault_handler(int signal_number)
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
	action.sa_handler = guest_fault_handler;
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGSEGV, &action, NULL) != 0)
		return -1;
	if (sigaction(SIGBUS, &action, NULL) != 0)
		return -1;
	return 0;
}

static uint64_t monotonic_ns(void)
{
	struct timespec value;
	if (clock_gettime(CLOCK_MONOTONIC, &value) != 0)
		return 0;
	return (uint64_t)value.tv_sec * UINT64_C(1000000000) +
	       (uint64_t)value.tv_nsec;
}

static int ensure_procfs(void)
{
	if (mkdir("/proc", 0555) != 0 && errno != EEXIST)
		return -1;
	if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV,
		  NULL) != 0 && errno != EBUSY)
		return -1;
	return 0;
}

static int window_slots_available(const uint8_t *base)
{
	const uint64_t first = (uint64_t)(uintptr_t)base / PAGE_BYTES;
	for (uint64_t i = 0; i < SPAN_BYTES / PAGE_BYTES; ++i)
		if (g_reserved_tlb_slots[(first + i) & (DTLB_ENTRIES - 1u)])
			return 0;
	return 1;
}

static void reserve_window_slots(const uint8_t *base)
{
	const uint64_t first = (uint64_t)(uintptr_t)base / PAGE_BYTES;
	for (uint64_t i = 0; i < SPAN_BYTES / PAGE_BYTES; ++i)
		g_reserved_tlb_slots[(first + i) & (DTLB_ENTRIES - 1u)] = 1u;
}

/* Avoid direct-mapped TLB collisions with the actual stack, vDSO/vvar,
 * executable data and other existing mappings. Read the live ranges before
 * selecting either window; reserve the first window before selecting the next. */
static int reserve_existing_tlb_slots(void)
{
	FILE *maps = fopen("/proc/self/maps", "r");
	if (maps == NULL) return -1;
	char line[1024];
	while (fgets(line, sizeof(line), maps) != NULL) {
		unsigned long long start, end;
		if (sscanf(line, "%llx-%llx", &start, &end) != 2 || end <= start) {
			fclose(maps);
			return -1;
		}
		const uint64_t first = (uint64_t)start / PAGE_BYTES;
		const uint64_t last = ((uint64_t)end - 1u) / PAGE_BYTES;
		if (last - first >= DTLB_ENTRIES - 1u) {
			memset(g_reserved_tlb_slots, 1, sizeof(g_reserved_tlb_slots));
		} else {
			for (uint64_t page = first; page <= last; ++page)
				g_reserved_tlb_slots[page & (DTLB_ENTRIES - 1u)] = 1u;
		}
		/* Discard a long pathname's remainder before parsing the next range. */
		if (strchr(line, '\n') == NULL) {
			int ch;
			while ((ch = fgetc(maps)) != '\n' && ch != EOF) {}
		}
	}
	const int failed = ferror(maps);
	if (fclose(maps) != 0 || failed) return -1;
	return 0;
}

static void warm_window_pages(const uint8_t *source, const uint8_t *destination)
{
	const volatile uint8_t *src = source;
	const volatile uint8_t *dst = destination;
	for (size_t offset = 0; offset < (size_t)SPAN_BYTES; offset += (size_t)PAGE_BYTES) {
		(void)src[offset];
		(void)dst[offset];
	}
}

static int find_contiguous_span(uint8_t **region_out, uint8_t **span_out,
				uint64_t *pfn_out)
{
	const size_t page_count = (size_t)(REGION_BYTES / PAGE_BYTES);
	const int low_flags = strcmp(KWFEX_GENERIC_MIT_PROFILE, "up32") == 0
		? MAP_32BIT : 0;
	uint8_t *region = mmap(NULL, (size_t)REGION_BYTES,
			       PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS | low_flags, -1, 0);
	if (region == MAP_FAILED)
		return -1;
	for (size_t page = 0; page < page_count; ++page)
		region[page * (size_t)PAGE_BYTES] = (uint8_t)(page ^ 0x6bu);
	int pagemap = open("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
	if (pagemap < 0) {
		munmap(region, (size_t)REGION_BYTES);
		return -1;
	}
	uint64_t *entries = calloc(page_count, sizeof(*entries));
	if (entries == NULL) {
		close(pagemap);
		munmap(region, (size_t)REGION_BYTES);
		return -1;
	}
	const uint64_t first_page = (uint64_t)(uintptr_t)region / PAGE_BYTES;
	const off_t offset = (off_t)(first_page * sizeof(*entries));
	const ssize_t bytes = pread(pagemap, entries,
				    page_count * sizeof(*entries), offset);
	close(pagemap);
	if (bytes != (ssize_t)(page_count * sizeof(*entries))) {
		free(entries);
		munmap(region, (size_t)REGION_BYTES);
		return -1;
	}
	const uint64_t present = UINT64_C(1) << 63;
	const uint64_t pfn_mask = (UINT64_C(1) << 55) - 1u;
	for (size_t first = 0; first + 16u <= page_count; ++first) {
		const uint64_t pfn = entries[first] & pfn_mask;
		if ((entries[first] & present) == 0 || pfn == 0)
			continue;
		int contiguous = 1;
		for (size_t page = 1; page < 16u; ++page) {
			const uint64_t entry = entries[first + page];
			if ((entry & present) == 0 || (entry & pfn_mask) != pfn + page) {
				contiguous = 0;
				break;
			}
		}
		if (contiguous) {
			uint8_t *candidate = region + first * (size_t)PAGE_BYTES;
			if (!window_slots_available(candidate)) continue;
			*region_out = region;
			*span_out = candidate;
			*pfn_out = pfn;
			reserve_window_slots(candidate);
			free(entries);
			return 0;
		}
	}
	free(entries);
	munmap(region, (size_t)REGION_BYTES);
	errno = ENOMEM;
	return -1;
}

#if !defined(KWFEX_GENERIC_MIT_STOCK)
static uint32_t transport_generic(uint8_t *source, uint8_t *destination,
				  uint32_t count, uint32_t rounds,
				  uint32_t kernel_id, uint32_t phase)
{
	struct kwfex_ft_call_v1 envelope = {0};
	struct kwfex_ft_copy_args_v1 args = {0};
	register uint64_t a __asm__("rax");
	register uint64_t b __asm__("rbx");
	register uint64_t c __asm__("rcx");
	register uint64_t d __asm__("rdx");
	register uint64_t si __asm__("rsi");
	register uint64_t di __asm__("rdi");
	register uint64_t r8 __asm__("r8") = 0;
	register uint64_t r9 __asm__("r9") = 0;
	register uint64_t r10 __asm__("r10") = 0;
	register uint64_t r11 __asm__("r11") = 0;
	args.command_buffer = GENERIC_MIT_COMMAND;
	args.src_buffer = (uint64_t)(uintptr_t)source;
	args.dst_buffer = (uint64_t)(uintptr_t)destination;
	args.region_count = count;
	args.reserved = rounds;
	args.regions_va = ((uint64_t)phase << 8) | kernel_id;
	envelope.magic = KWFEX_FT_CALL_MAGIC;
	envelope.version = KWFEX_FT_CALL_VERSION;
	envelope.op_id = KWFEX_FT_OP_VK_CMD_COPY_BUFFER;
	envelope.args_bytes = (uint32_t)sizeof(args);
	envelope.args_va = (uint64_t)(uintptr_t)&args;
	envelope.result_va = (uint64_t)(uintptr_t)destination;
	a = KWFEX_FT_CPUID_LEAF;
	b = KWFEX_FT_OP_VK_CMD_COPY_BUFFER;
	c = KWFEX_FT_CPUID_MAGIC;
	d = (uint64_t)(uintptr_t)&envelope;
	si = (uint64_t)(uintptr_t)destination;
	di = 2;
	__asm__ volatile("cpuid"
		: "+a"(a), "+b"(b), "+c"(c), "+d"(d),
		  "+S"(si), "+D"(di), "+r"(r8), "+r"(r9),
		  "+r"(r10), "+r"(r11)
		:
		: "memory");
	return (uint32_t)a;
}
#endif

static void initialize_u8(uint8_t *source, uint8_t *destination)
{
	for (uint32_t i = 0; i < (uint32_t)SPAN_BYTES; ++i) {
		source[i] = (uint8_t)(i * 73u + (i >> 8) * 19u + 0x51u);
		destination[i] = (uint8_t)(i * 29u + 0x37u);
	}
}

static void initialize_u16(uint8_t *source_bytes, uint8_t *destination_bytes)
{
	uint16_t *source = (uint16_t *)(void *)source_bytes;
	uint16_t *destination = (uint16_t *)(void *)destination_bytes;
	for (uint32_t i = 0; i < (uint32_t)(SPAN_BYTES / 2u); ++i) {
		source[i] = (uint16_t)(i * 257u + 0x1234u);
		destination[i] = (uint16_t)(0x8001u - i * 3u);
	}
}

static void initialize_f32(uint8_t *source_bytes, uint8_t *destination_bytes)
{
	float *source = (float *)(void *)source_bytes;
	float *destination = (float *)(void *)destination_bytes;
	for (uint32_t i = 0; i < (uint32_t)(SPAN_BYTES / 4u); ++i) {
		const int32_t centered = (int32_t)(i % 101u) - 50;
		source[i] = (float)centered * 0.125f;
		destination[i] = (float)((int32_t)(i % 67u) - 33) * 0.25f;
	}
}

static void digest_hex(const uint8_t *bytes, char output[65])
{
	uint8_t digest[32];
	static const char digits[] = "0123456789abcdef";
	kwfex_sha256(bytes, (size_t)SPAN_BYTES, digest);
	for (size_t i = 0; i < sizeof(digest); ++i) {
		output[2u * i] = digits[digest[i] >> 4];
		output[2u * i + 1u] = digits[digest[i] & 15u];
	}
	output[64] = '\0';
}

#if defined(KWFEX_GENERIC_MIT_STOCK)
static void native_kernel(uint32_t kernel_id, uint8_t *destination,
			  uint8_t *source, uint32_t rounds)
{
	for (uint32_t round = 0; round < rounds; ++round) {
		if (kernel_id == KERNEL_U8)
			kwfex_mit_png_up_u8(destination, source, (uint32_t)SPAN_BYTES);
		else if (kernel_id == KERNEL_F32)
			kwfex_mit_dsp_mix_f32((float *)(void *)destination,
				(float *)(void *)source, (uint32_t)(SPAN_BYTES / 4u),
				0.625f, 0.375f);
		else
			kwfex_mit_pcm_mix_u16((uint16_t *)(void *)destination,
				(uint16_t *)(void *)source,
				(uint32_t)(SPAN_BYTES / 2u));
	}
}
#endif

#if !defined(KWFEX_GENERIC_MIT_STOCK)
static int faultable_transport(uint8_t *source, uint8_t *destination,
			       uint32_t count, uint32_t kernel_id, uint32_t phase,
			       uint32_t *status_out)
{
	g_fault_signal = 0;
	if (sigsetjmp(g_fault_jump, 1) != 0) {
		g_fault_armed = 0;
		return 1;
	}
	g_fault_armed = 1;
	*status_out = transport_generic(source, destination, count, 1u,
					 kernel_id, phase);
	g_fault_armed = 0;
	return 0;
}
#endif

int main(void)
{
	if (ensure_procfs() != 0 || install_fault_handlers() != 0)
		return 40;
	/* Resolve the clock path before recording the existing mappings. */
	if (monotonic_ns() == 0) return 40;
	if (reserve_existing_tlb_slots() != 0)
		return 40;
	uint8_t *source_region = NULL;
	uint8_t *source = NULL;
	uint64_t source_pfn = 0;
	uint8_t *destination_region = NULL;
	uint8_t *destination = NULL;
	uint64_t destination_pfn = 0;
	if (find_contiguous_span(&source_region, &source, &source_pfn) != 0 ||
	    find_contiguous_span(&destination_region, &destination,
				 &destination_pfn) != 0)
		return 41;
	if (source_pfn < destination_pfn + 16u &&
	    destination_pfn < source_pfn + 16u)
		return 42;

	char sha_u8[65];
	char sha_f32[65];
	char sha_u16[65];
	uint64_t elapsed_ns = 0;
	const uint32_t ids[] = { KERNEL_U8, KERNEL_F32, KERNEL_U16 };
#if !defined(KWFEX_GENERIC_MIT_STOCK)
	const uint32_t counts[] = { (uint32_t)SPAN_BYTES,
		(uint32_t)(SPAN_BYTES / 4u), (uint32_t)(SPAN_BYTES / 2u) };
#endif
	char *digests[] = { sha_u8, sha_f32, sha_u16 };
	for (uint32_t index = 0; index < 3u; ++index) {
		if (ids[index] == KERNEL_U8)
			initialize_u8(source, destination);
		else if (ids[index] == KERNEL_F32)
			initialize_f32(source, destination);
		else
			initialize_u16(source, destination);
#if defined(KWFEX_GENERIC_MIT_STOCK)
		native_kernel(ids[index], destination, source, 1u);
		if (ids[index] == KERNEL_U8)
			initialize_u8(source, destination);
		else if (ids[index] == KERNEL_F32)
			initialize_f32(source, destination);
		else
			initialize_u16(source, destination);
		warm_window_pages(source, destination);
		const uint64_t started = monotonic_ns();
		native_kernel(ids[index], destination, source, 64u);
		elapsed_ns += monotonic_ns() - started;
#else
		if (transport_generic(source, destination, counts[index], 1u,
				      ids[index], 1u) != KWFEX_FT_OK)
			return 43;
		if (ids[index] == KERNEL_U8)
			initialize_u8(source, destination);
		else if (ids[index] == KERNEL_F32)
			initialize_f32(source, destination);
		else
			initialize_u16(source, destination);
		warm_window_pages(source, destination);
		const uint64_t started = monotonic_ns();
		const uint32_t status = transport_generic(source, destination,
			counts[index], 64u, ids[index], 2u);
		elapsed_ns += monotonic_ns() - started;
		if (status != KWFEX_FT_OK)
			return 44;
#endif
		digest_hex(destination, digests[index]);
	}

#if !defined(KWFEX_GENERIC_MIT_STOCK)
	const int low_flags = strcmp(KWFEX_GENERIC_MIT_PROFILE, "up32") == 0
		? MAP_32BIT : 0;
	uint8_t *read_only = mmap(NULL, (size_t)PAGE_BYTES,
				  PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS | low_flags, -1, 0);
	if (read_only == MAP_FAILED)
		return 45;
	memset(read_only, 0x6d, (size_t)PAGE_BYTES);
	if (mprotect(read_only, (size_t)PAGE_BYTES, PROT_READ) != 0)
		return 46;
	uint32_t ro_status = 0;
	const int ro_trapped = faultable_transport(source, read_only + 8u,
						  32u, KERNEL_U8, 3u, &ro_status);
	/* A Linux protection fault may flush the current CPU's TLB. Create and
	 * execute the RWX page only after that probe so its code marker is freshly
	 * installed in the live write-TLB immediately before the next CPUID call. */
	uint8_t *code = mmap(NULL, (size_t)PAGE_BYTES,
			     PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS | low_flags, -1, 0);
	if (code == MAP_FAILED)
		return 45;
	/* Match the passing C11 atomics probe: make the mapping RWX first, then
	 * write and execute the old instruction so the live write-TLB carries its
	 * code marker before the C1 ordinary writer is dispatched. */
	if (mprotect(code, (size_t)PAGE_BYTES,
		     PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
		return 46;
	memset(code, 0x5a, (size_t)PAGE_BYTES);
	code[0] = 0xc3;
	code[8] = 0xb8u; /* mov eax, 0x11; ret */
	code[9] = 0x11u;
	code[10] = 0u;
	code[11] = 0u;
	code[12] = 0u;
	code[13] = 0xc3u;
	__builtin___clear_cache((char *)(void *)code,
				(char *)(void *)(code + 14u));
	((void (*)(void))(uintptr_t)code)();
	typedef uint32_t (*code_fn_t)(void);
	code_fn_t volatile code_fn = (code_fn_t)(uintptr_t)(code + 8u);
	const uint32_t code_before_exec = code_fn();
	if (code_before_exec != UINT32_C(0x11))
		return 47;
	const volatile uint8_t code_page_touch = code[8];
	(void)code_page_touch;
	/* C1's ordinary u8 writer adds source[0] to destination[0]. Change exactly
	 * one immediate byte, so the only legal write is the checked first store
	 * that invalidates the already-executed code page. */
	source[0] = 1u;
	uint32_t code_status = 0;
	const int code_trapped = faultable_transport(source, code + 9u,
						    1u, KERNEL_U8,
						    4u, &code_status);
	__builtin___clear_cache((char *)(void *)(code + 8u),
				(char *)(void *)(code + 14u));
	const uint32_t code_after_write = code_fn();
	uint32_t ro_mutated = 0;
	uint32_t code_page_bytes_verified = 1;
	size_t code_page_first_bad_offset = (size_t)-1;
	uint8_t code_page_first_bad_actual = 0;
	uint8_t code_page_first_bad_expected = 0;
	for (size_t i = 0; i < (size_t)PAGE_BYTES; ++i) {
		if (read_only[i] != 0x6du) ro_mutated = 1u;
		const uint8_t expected = i == 0 ? 0xc3u
			: i == 8 ? 0xb8u
			: i == 9 ? 0x12u
			: i >= 10 && i <= 12 ? 0u
			: i == 13 ? 0xc3u : 0x5au;
		if (code[i] != expected) {
			if (code_page_bytes_verified != 0u) {
				code_page_first_bad_offset = i;
				code_page_first_bad_actual = code[i];
				code_page_first_bad_expected = expected;
			}
			code_page_bytes_verified = 0u;
		}
	}
	if ((!ro_trapped && ro_status == KWFEX_FT_OK) ||
	    code_trapped || code_status != KWFEX_FT_OK ||
	    code_after_write != UINT32_C(0x12) ||
	    ro_mutated != 0u || code_page_bytes_verified == 0u) {
		fprintf(stderr,
			"KWFEX_LIVE_C1_GENERIC_SMC_FAIL profile=%s ro_trapped=%d "
			"ro_status=%u ro_mutated=%u code_trapped=%d code_status=%u "
			"code_before=%u code_after=%u code_byte9=0x%02x "
			"code_page_bytes_verified=%u first_bad_offset=%zu "
			"first_bad_actual=0x%02x first_bad_expected=0x%02x\n",
			KWFEX_GENERIC_MIT_PROFILE, ro_trapped, ro_status, ro_mutated,
			code_trapped, code_status, code_before_exec, code_after_write,
			(unsigned)code[9], code_page_bytes_verified,
			code_page_first_bad_offset,
			(unsigned)code_page_first_bad_actual,
			(unsigned)code_page_first_bad_expected);
		return 47;
	}
	if (munmap(code, (size_t)PAGE_BYTES) != 0 ||
	    munmap(read_only, (size_t)PAGE_BYTES) != 0)
		return 52;
	printf("KWFEX_LIVE_C1_GENERIC_AUTO_SIMD_PASS arm=c1_auto_simd_inline profile=%s bytes_per_kernel=65536 rounds=64 output_sha256_u8=%s output_sha256_f32=%s output_sha256_u16=%s elapsed_ns=%llu ro_mutated=%u code_page_smc_write=1 code_reexecuted=1 code_before_result=%u code_after_result=%u code_write_bytes=1 code_page_bytes_verified=%u ro_rejected=1 liveLinuxIntegration=true\n",
	       KWFEX_GENERIC_MIT_PROFILE, sha_u8, sha_f32, sha_u16,
	       (unsigned long long)elapsed_ns, ro_mutated, code_before_exec,
	       code_after_write,
	       code_page_bytes_verified);
#else
	printf("KWFEX_LIVE_C1_GENERIC_AUTO_SIMD_PASS arm=stock_kwemu profile=%s bytes_per_kernel=65536 rounds=64 output_sha256_u8=%s output_sha256_f32=%s output_sha256_u16=%s elapsed_ns=%llu liveLinuxIntegration=true\n",
	       KWFEX_GENERIC_MIT_PROFILE, sha_u8, sha_f32, sha_u16,
	       (unsigned long long)elapsed_ns);
#endif
	if (munmap(destination_region, (size_t)REGION_BYTES) != 0 ||
	    munmap(source_region, (size_t)REGION_BYTES) != 0)
		return 48;
	sync();
	if (reboot(RB_POWER_OFF) != 0)
		return 49;
	return 50;
}

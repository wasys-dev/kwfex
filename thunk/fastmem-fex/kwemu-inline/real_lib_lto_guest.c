/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "contract.h"
#include "real_lib_lto.h"
#include "sha256.h"

#include <errno.h>
#include <fcntl.h>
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

#define REAL_LIB_COMMAND UINT64_C(0x4b5746524c544f31)
#define PAGE_BYTES UINT64_C(4096)
#define REGION_BYTES (UINT64_C(8) * 1024u * 1024u)
#define REAL_LIB_OP UINT32_C(1)

#ifndef KWFEX_REAL_LIB_PROFILE
#error KWFEX_REAL_LIB_PROFILE must be set to up32 or up64
#endif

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

static int find_contiguous_span(uint8_t **region_out, uint8_t **span_out,
				uint64_t *pfn_out)
{
	const size_t page_count = (size_t)(REGION_BYTES / PAGE_BYTES);
	uint8_t *region = mmap(NULL, (size_t)REGION_BYTES,
			       PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (region == MAP_FAILED)
		return -1;
	for (size_t page = 0; page < page_count; ++page)
		region[page * (size_t)PAGE_BYTES] = (uint8_t)(page ^ 0x5au);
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
			*region_out = region;
			*span_out = region + first * (size_t)PAGE_BYTES;
			*pfn_out = pfn;
			free(entries);
			return 0;
		}
	}
	free(entries);
	munmap(region, (size_t)REGION_BYTES);
	errno = ENOMEM;
	return -1;
}

#if defined(KWFEX_REAL_LIB_INLINE)
static uint32_t transport(uint8_t *source, uint8_t *output,
			 uint32_t bytes, uint32_t rounds, uint32_t phase,
			 uint32_t *bytes_out)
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
	args.command_buffer = REAL_LIB_COMMAND;
	args.src_buffer = (uint64_t)(uintptr_t)source;
	args.dst_buffer = (uint64_t)(uintptr_t)output;
	args.region_count = bytes;
	args.reserved = rounds;
	args.regions_va = phase;
	envelope.magic = KWFEX_FT_CALL_MAGIC;
	envelope.version = KWFEX_FT_CALL_VERSION;
	envelope.op_id = KWFEX_FT_OP_VK_CMD_COPY_BUFFER;
	envelope.args_bytes = (uint32_t)sizeof(args);
	envelope.args_va = (uint64_t)(uintptr_t)&args;
	envelope.result_va = (uint64_t)(uintptr_t)output;
	a = KWFEX_FT_CPUID_LEAF;
	b = KWFEX_FT_OP_VK_CMD_COPY_BUFFER;
	c = KWFEX_FT_CPUID_MAGIC;
	d = (uint64_t)(uintptr_t)&envelope;
	/* The ABI carries result_va in RSI; it must match the envelope field. */
	si = (uint64_t)(uintptr_t)output;
	di = 2;
	__asm__ volatile("cpuid"
		: "+a"(a), "+b"(b), "+c"(c), "+d"(d),
		  "+S"(si), "+D"(di), "+r"(r8), "+r"(r9),
		  "+r"(r10), "+r"(r11)
		:
		: "memory");
	*bytes_out = (uint32_t)b;
	return (uint32_t)a;
}
#endif

static void output_sha256(const uint8_t *output, char hex[65])
{
	uint8_t digest[32];
	static const char digits[] = "0123456789abcdef";
	kwfex_sha256(output, KWFEX_REAL_LIB_OUTPUT_BYTES, digest);
	for (size_t i = 0; i < sizeof(digest); ++i) {
		hex[2u * i] = digits[digest[i] >> 4];
		hex[2u * i + 1u] = digits[digest[i] & 15u];
	}
	hex[64] = '\0';
}

int main(void)
{
	if (ensure_procfs() != 0)
		return 40;
	uint8_t *region = NULL;
	uint8_t *source = NULL;
	uint64_t pfn = 0;
	if (find_contiguous_span(&region, &source, &pfn) != 0)
		return 41;
	uint8_t *output_region = NULL;
	uint8_t *output = NULL;
	uint64_t output_pfn = 0;
	if (find_contiguous_span(&output_region, &output, &output_pfn) != 0) {
		munmap(region, (size_t)REGION_BYTES);
		return 42;
	}
	if ((pfn < output_pfn + 16u) && (output_pfn < pfn + 16u)) {
		munmap(output_region, (size_t)REGION_BYTES);
		munmap(region, (size_t)REGION_BYTES);
		return 43;
	}
	for (uint32_t index = 0; index < KWFEX_REAL_LIB_INPUT_BYTES; ++index)
		source[index] = (uint8_t)(index * 73u + (index >> 8) * 19u + 0x51u);
	memset(output, 0, (size_t)PAGE_BYTES);

#if defined(KWFEX_REAL_LIB_INLINE)
	uint32_t bytes = 0;
	uint32_t status = transport(source, output, KWFEX_REAL_LIB_INPUT_BYTES,
				    1u, 1u, &bytes);
	if (status != KWFEX_FT_OK || bytes != KWFEX_REAL_LIB_OUTPUT_BYTES)
		return 44;
	const uint64_t started = monotonic_ns();
	status = transport(source, output, KWFEX_REAL_LIB_INPUT_BYTES,
			   KWFEX_REAL_LIB_MEASURED_ROUNDS, 2u, &bytes);
	const uint64_t elapsed = monotonic_ns() - started;
	if (status != KWFEX_FT_OK || bytes != KWFEX_REAL_LIB_OUTPUT_BYTES)
		return 45;
	uint32_t ro_mutated = 0;
	uint32_t code_flag_mutated = 0;
	uint8_t *read_only = mmap(NULL, (size_t)PAGE_BYTES,
				  PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (read_only == MAP_FAILED)
		return 46;
	memset(read_only, 0x6d, (size_t)PAGE_BYTES);
	if (mprotect(read_only, (size_t)PAGE_BYTES, PROT_READ) != 0)
		return 47;
	status = transport(source, read_only, 8u, 0u, 3u, &bytes);
	if (status == KWFEX_FT_OK || bytes != 0u)
		ro_mutated = 1u;
	for (size_t index = 0; index < (size_t)PAGE_BYTES; ++index) {
		if (read_only[index] != 0x6du) {
			ro_mutated = 1u;
			break;
		}
	}
	if (ro_mutated != 0u)
		return 48;
	uint8_t *code = mmap(NULL, (size_t)PAGE_BYTES,
			     PROT_READ | PROT_WRITE,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (code == MAP_FAILED)
		return 49;
	/* Keep the live write-TLB entry through code execution, matching the
	 * C11 and generic-MIT SMC probes. The following preflight must observe a
	 * genuinely code-marked page and leave both its bytes and marker intact. */
	if (mprotect(code, (size_t)PAGE_BYTES,
		     PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
		return 50;
	code[0] = 0xc3;
	*(uint64_t *)(void *)(code + 8u) = UINT64_C(0x1122334455667788);
	__builtin___clear_cache((char *)(void *)code,
				(char *)(void *)(code + 1u));
	((void (*)(void))(uintptr_t)code)();
	status = transport(source, code + 8u, 8u, 0u, 4u, &bytes);
	if (status == KWFEX_FT_OK || bytes != 0u ||
	    *(uint64_t *)(void *)(code + 8u) != UINT64_C(0x1122334455667788))
		code_flag_mutated = 1u;
	if (code_flag_mutated != 0u)
		return 51;
#else
	if (kwfex_real_lib_lto_native(source, output, 1u) != 0)
		return 43;
	const uint64_t started = monotonic_ns();
	const int32_t status = kwfex_real_lib_lto_native(
		source, output, KWFEX_REAL_LIB_MEASURED_ROUNDS);
	const uint64_t elapsed = monotonic_ns() - started;
	if (status != 0)
		return 44;
#endif
	char digest[65];
	output_sha256(output, digest);
#if defined(KWFEX_REAL_LIB_INLINE)
	printf("KWFEX_LIVE_REAL_LIB_LTO_PASS arm=inline_d_group_e profile=%s bytes=65536 rounds=64 output_bytes=65536 output_sha256=%s elapsed_ns=%llu pfn=%llu output_pfn=%llu zero_copy=1 ro_mutated=%u code_flag_mutated=%u liveLinuxIntegration=true\n",
	       KWFEX_REAL_LIB_PROFILE, digest, (unsigned long long)elapsed,
	       (unsigned long long)pfn, (unsigned long long)output_pfn,
	       ro_mutated, code_flag_mutated);
#else
	printf("KWFEX_LIVE_REAL_LIB_LTO_PASS arm=stock_kwemu profile=%s bytes=65536 rounds=64 output_bytes=65536 output_sha256=%s elapsed_ns=%llu pfn=%llu output_pfn=%llu zero_copy=1 liveLinuxIntegration=true\n",
	       KWFEX_REAL_LIB_PROFILE, digest, (unsigned long long)elapsed,
	       (unsigned long long)pfn, (unsigned long long)output_pfn);
#endif
	if (munmap(output_region, (size_t)REGION_BYTES) != 0 ||
	    munmap(region, (size_t)REGION_BYTES) != 0)
		return 52;
	sync();
	if (reboot(RB_POWER_OFF) != 0)
		return 53;
	return 54;
}

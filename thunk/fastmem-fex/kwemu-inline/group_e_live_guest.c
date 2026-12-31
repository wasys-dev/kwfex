/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "contract.h"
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

#define GROUP_E_COMMAND UINT64_C(0x4b57464547525045)
#define PAGE_BYTES UINT64_C(4096)
#define SPAN_BYTES UINT64_C(65536)
#define SPAN_PAGES UINT64_C(16)
/* Keep the candidate pool below the 16K-entry direct-mapped TLB capacity so
 * the pagemap scan does not itself create systematic target-slot collisions. */
#define REGION_BYTES (UINT64_C(8) * 1024u * 1024u)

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
#ifdef MADV_HUGEPAGE
	(void)madvise(region, (size_t)REGION_BYTES, MADV_HUGEPAGE);
#endif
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
	const uint64_t first_virtual_page = (uint64_t)(uintptr_t)region / PAGE_BYTES;
	const off_t pagemap_offset = (off_t)(first_virtual_page * sizeof(*entries));
	const ssize_t read_bytes = pread(pagemap, entries,
					 page_count * sizeof(*entries), pagemap_offset);
	close(pagemap);
	if (read_bytes != (ssize_t)(page_count * sizeof(*entries))) {
		free(entries);
		munmap(region, (size_t)REGION_BYTES);
		return -1;
	}

	const uint64_t present_bit = UINT64_C(1) << 63;
	const uint64_t pfn_mask = (UINT64_C(1) << 55) - 1u;
	for (size_t first = 0; first + (size_t)SPAN_PAGES <= page_count; ++first) {
		const uint64_t entry = entries[first];
		const uint64_t pfn = entry & pfn_mask;
		if ((entry & present_bit) == 0 || pfn == 0)
			continue;
		int contiguous = 1;
		for (size_t page = 1; page < (size_t)SPAN_PAGES; ++page) {
			const uint64_t next = entries[first + page];
			if ((next & present_bit) == 0 || (next & pfn_mask) != pfn + page) {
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

static uint32_t transport_group_e_fill(uint8_t *span, uint32_t *bytes_out)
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
	args.command_buffer = GROUP_E_COMMAND;
	args.src_buffer = (uint64_t)(uintptr_t)span;
	args.dst_buffer = UINT64_C(0x40);
	args.region_count = 16384u;
	args.reserved = 64u;
	args.regions_va = 0;
	envelope.magic = KWFEX_FT_CALL_MAGIC;
	envelope.version = KWFEX_FT_CALL_VERSION;
	envelope.op_id = KWFEX_FT_OP_VK_CMD_COPY_BUFFER;
	envelope.args_bytes = (uint32_t)sizeof(args);
	envelope.args_va = (uint64_t)(uintptr_t)&args;
	envelope.result_va = (uint64_t)(uintptr_t)span;
	a = KWFEX_FT_CPUID_LEAF;
	b = KWFEX_FT_OP_VK_CMD_COPY_BUFFER;
	c = KWFEX_FT_CPUID_MAGIC;
	d = (uint64_t)(uintptr_t)&envelope;
	si = (uint64_t)(uintptr_t)span;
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

int main(void)
{
	if (ensure_procfs() != 0) {
		fprintf(stderr, "KWFEX_GROUP_E_FAIL check=mount_procfs errno=%d\n", errno);
		return 40;
	}
	uint8_t *region = NULL;
	uint8_t *span = NULL;
	uint64_t pfn = 0;
	if (find_contiguous_span(&region, &span, &pfn) != 0) {
		fprintf(stderr, "KWFEX_GROUP_E_FAIL check=contiguous_pfn_span errno=%d\n", errno);
		return 41;
	}
	memset(span, 0xa5, (size_t)SPAN_BYTES);
	const uint64_t started = monotonic_ns();
	uint32_t bytes = 0;
	const uint32_t status = transport_group_e_fill(span, &bytes);
	const uint64_t elapsed = monotonic_ns() - started;
	if (status != KWFEX_FT_OK || bytes != (uint32_t)SPAN_BYTES) {
		fprintf(stderr, "KWFEX_GROUP_E_FAIL check=transport status=%u bytes=%u\n",
			status, bytes);
		munmap(region, (size_t)REGION_BYTES);
		return 42;
	}
	for (size_t i = 0; i < (size_t)SPAN_BYTES; ++i) {
		if (span[i] != 0x7fu) {
			fprintf(stderr, "KWFEX_GROUP_E_FAIL check=fill_byte offset=%zu value=%u\n",
				i, (unsigned)span[i]);
			munmap(region, (size_t)REGION_BYTES);
			return 43;
		}
	}
	uint8_t digest[32];
	char hex[65];
	static const char digits[] = "0123456789abcdef";
	kwfex_sha256(span, (size_t)SPAN_BYTES, digest);
	for (size_t i = 0; i < sizeof(digest); ++i) {
		hex[2u * i] = digits[digest[i] >> 4];
		hex[2u * i + 1u] = digits[digest[i] & 15u];
	}
	hex[64] = '\0';
	printf("KWFEX_GROUP_E_LIVE_PASS rounds=64 bytes_per_round=65536 bytes_total=4194304 sha256=%s elapsed_ns=%llu va=0x%llx contiguous_pages=16 pfn=%llu\n",
	       hex, (unsigned long long)elapsed,
	       (unsigned long long)(uintptr_t)span,
	       (unsigned long long)pfn);
	if (munmap(region, (size_t)REGION_BYTES) != 0) {
		perror("KWFEX_GROUP_E_UNMAP");
		return 44;
	}
	sync();
	if (reboot(RB_POWER_OFF) != 0) {
		perror("KWFEX_GROUP_E_POWER_OFF");
		return 45;
	}
	return 46;
}

// SPDX-License-Identifier: MIT
// Inserted into a temporary copy of the pinned UP ABI10 ICD in Actions.
#define KWFEX_LIVE_CPUID_LEAF 0x40004b57u
#define KWFEX_LIVE_CPUID_SUB  0x4b564b31u
#define KWFEX_LIVE_RESPONSE   0x4b564b31u
#define KWFEX_LIVE_MAX_RANGE  (1024u * 1024u)

static int kwfex_live_mode;
static uint64_t kwfex_live_probe_calls;
static uint64_t kwfex_live_probe_bytes;
static uint64_t kwfex_live_equal_ranges;
static uint64_t kwfex_live_changed_ranges;
static uint64_t kwfex_live_write_calls;
static uint64_t kwfex_live_write_bytes;
static uint64_t kwfex_live_write_faults;

static int kwfex_live_rpc(uint32_t op, uintptr_t first, uintptr_t second,
			  uint32_t length, uint32_t *status, uint32_t *transferred)
{
	uint64_t eax = KWFEX_LIVE_CPUID_LEAF;
	uint64_t ebx = op;
	uint64_t ecx = KWFEX_LIVE_CPUID_SUB;
	uint64_t edx = first;
	uint64_t esi = second;
	uint64_t edi = length;

	__asm__ volatile("cpuid"
		: "+a"(eax), "+b"(ebx), "+c"(ecx), "+d"(edx),
		  "+S"(esi), "+D"(edi)
		:
		: "memory");
	if ((uint32_t)eax != KWFEX_LIVE_RESPONSE || (ecx & 0x10000u) == 0u)
		return 0;
	if (status)
		*status = (uint32_t)ebx;
	if (transferred)
		*transferred = ((uint32_t)edx << 16) | ((uint32_t)ecx & 0xffffu);
	return 1;
}

static int kwfex_live_enable(void)
{
	uint32_t status = 0, ignored = 0;
	if (!kwfex_live_rpc(1u, 0, 0, 0, &status, &ignored)) {
		kwfex_live_mode = -1;
		return 0;
	}
	kwfex_live_mode = status == 1u ? 1 : -1;
	return kwfex_live_mode == 1;
}

/* -1 means use the original byte-diff path; 0 means changed; 1 means equal. */
static int kwfex_live_compare(const void *left, const void *right, size_t length,
			      uint32_t *scanned)
{
	uint32_t equal = 0, bytes = 0;
	if (scanned)
		*scanned = 0;
	if (kwfex_live_mode != 1 || length == 0 || length > KWFEX_LIVE_MAX_RANGE)
		return -1;
	if (!kwfex_live_rpc(2u, (uintptr_t)left, (uintptr_t)right,
			    (uint32_t)length, &equal, &bytes))
		return -1;
	kwfex_live_probe_calls++;
	kwfex_live_probe_bytes += bytes;
	if (scanned)
		*scanned = bytes;
	if (equal) {
		kwfex_live_equal_ranges++;
		return 1;
	}
	kwfex_live_changed_ranges++;
	return 0;
}

/* Result: -1 unsupported, 0 handled but not fully committed, 1 fully committed. */
static int kwfex_live_writeback(const void *source, void *destination,
				 size_t length, uint32_t *written)
{
	uint32_t complete = 0, bytes = 0;
	if (written)
		*written = 0;
	if (kwfex_live_mode != 1 || length == 0 || length > 4096u)
		return -1;
	if (!kwfex_live_rpc(3u, (uintptr_t)source, (uintptr_t)destination,
			    (uint32_t)length, &complete, &bytes))
		return -1;
	kwfex_live_write_calls++;
	kwfex_live_write_bytes += bytes;
	if (written)
		*written = bytes;
	if (!complete)
		kwfex_live_write_faults++;
	return complete ? 1 : 0;
}

static void kwfex_live_reset_stats(void)
{
	kwfex_live_probe_calls = 0;
	kwfex_live_probe_bytes = 0;
	kwfex_live_equal_ranges = 0;
	kwfex_live_changed_ranges = 0;
	kwfex_live_write_calls = 0;
	kwfex_live_write_bytes = 0;
	kwfex_live_write_faults = 0;
}

static void kwfex_live_report(void)
{
	fprintf(stderr,
		"KWFEX_VK_MM_LIVE mode=%s probe_calls=%llu probe_bytes=%llu "
		"equal=%llu changed=%llu write_calls=%llu write_bytes=%llu "
		"write_faults=%llu\n",
		kwfex_live_mode == 1 ? "active" : "off",
		(unsigned long long)kwfex_live_probe_calls,
		(unsigned long long)kwfex_live_probe_bytes,
		(unsigned long long)kwfex_live_equal_ranges,
		(unsigned long long)kwfex_live_changed_ranges,
		(unsigned long long)kwfex_live_write_calls,
		(unsigned long long)kwfex_live_write_bytes,
		(unsigned long long)kwfex_live_write_faults);
}

/* SPDX-License-Identifier: MIT */
#include "kwfex_guest_memory_v1.h"

#include <stdio.h>
#include <string.h>

#define TEST_BASE UINT64_C(0x400000)
#define TEST_HASH_OFFSET UINT64_C(1469598103934665603)
#define TEST_HASH_PRIME UINT64_C(1099511628211)
#define TEST_PUBLISHED_SENTINEL UINT64_C(0xfeedface12345678)
#define TEST_NO_FAIL UINT32_MAX
#define TEST_MAX_SPANS 512u

struct mock_cpu {
	uint64_t fault_addr;
	uint32_t fault_access;
	int present;
	int readable;
	uint32_t fail_call;
	uint32_t calls;
	uint64_t bytes_copied;
	uint64_t span_addr[TEST_MAX_SPANS];
	uint32_t span_len[TEST_MAX_SPANS];
	uint8_t *span_dest[TEST_MAX_SPANS];
};

struct paged_probe {
	uint64_t pending_hash;
	uint64_t published_hash;
	uint32_t spans_consumed;
};

static int check_failed(unsigned int line, const char *expression)
{
	fprintf(stderr, "guest-memory test failed at line %u: %s\n", line,
		expression);
	return 1;
}

#define CHECK(expr) do { if (!(expr)) return check_failed(__LINE__, #expr); } while (0)

static uint8_t byte_at(uint64_t address)
{
	return (uint8_t)(address * UINT64_C(73) + (address >> 4));
}

static uint64_t hash_bytes(uint64_t hash, const uint8_t *bytes, uint32_t length)
{
	uint32_t i;
	for (i = 0; i < length; ++i) {
		hash ^= bytes[i];
		hash *= TEST_HASH_PRIME;
	}
	return hash;
}

static uint64_t expected_hash(uint64_t address, uint32_t length)
{
	uint64_t hash = TEST_HASH_OFFSET;
	uint32_t i;
	for (i = 0; i < length; ++i) {
		uint8_t value = byte_at(address + i);
		hash = hash_bytes(hash, &value, 1u);
	}
	return hash;
}

static int mock_cpu_read_span(void *context, uint64_t guest_addr,
			      uint32_t length, uint8_t *destination)
{
	struct mock_cpu *cpu = (struct mock_cpu *)context;
	uint32_t call = cpu->calls++;
	uint64_t old_fault_addr = cpu->fault_addr;
	uint32_t old_fault_access = cpu->fault_access;
	uint32_t i;

	if (call < TEST_MAX_SPANS) {
		cpu->span_addr[call] = guest_addr;
		cpu->span_len[call] = length;
		cpu->span_dest[call] = destination;
	}
	if (!cpu->present || !cpu->readable || call == cpu->fail_call) {
		/* Match #50: a failed page access must not leak pending CPU fault state. */
		cpu->fault_addr = guest_addr;
		cpu->fault_access = 0u; /* read */
		cpu->fault_addr = old_fault_addr;
		cpu->fault_access = old_fault_access;
		return 1;
	}
	for (i = 0; i < length; ++i)
		destination[i] = byte_at(guest_addr + i);
	cpu->bytes_copied += length;
	return 0;
}

static struct kwfex_guest_span_reader_v1 make_reader(struct mock_cpu *cpu)
{
	struct kwfex_guest_span_reader_v1 reader = {
		.context = cpu,
		.read_span = mock_cpu_read_span,
	};
	return reader;
}

/* Test-only model of Z2's paged service. Production C2 performs no transaction. */
static enum kwfex_guest_read_span_result_v1
run_paged_probe(const struct kwfex_guest_span_reader_v1 *reader,
		uint64_t guest_addr, uint32_t length, uint8_t *scratch,
		uint32_t scratch_len, struct paged_probe *probe)
{
	uint64_t current = guest_addr;
	uint32_t remaining = length;

	probe->pending_hash = TEST_HASH_OFFSET;
	probe->spans_consumed = 0u;
	while (remaining != 0u) {
		uint64_t page_remaining = KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 -
			(current & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u));
		uint32_t step = remaining < page_remaining ? remaining :
			(uint32_t)page_remaining;
		enum kwfex_guest_read_span_result_v1 result;

		if (step > scratch_len)
			step = scratch_len;
		result = kwfex_guest_read_span_checked_v1(reader, current, step,
								 scratch);
		if (result != KWFEX_GUEST_SPAN_OK_V1) {
			/* Z2 discards its local running checksum and emits no partial value. */
			probe->pending_hash = 0u;
			return result;
		}
		probe->pending_hash = hash_bytes(probe->pending_hash, scratch, step);
		probe->spans_consumed++;
		current += step;
		remaining -= step;
	}
	probe->published_hash = probe->pending_hash;
	return KWFEX_GUEST_SPAN_OK_V1;
}

static void reset_cpu(struct mock_cpu *cpu)
{
	memset(cpu, 0, sizeof(*cpu));
	cpu->present = 1;
	cpu->readable = 1;
	cpu->fail_call = TEST_NO_FAIL;
	cpu->fault_addr = UINT64_C(0x123456789abcdef0);
	cpu->fault_access = UINT32_C(0xfeed);
}

static int test_single_span_and_exact_boundaries(void)
{
	struct mock_cpu cpu;
	struct kwfex_guest_span_reader_v1 reader;
	uint8_t destination[32];

	reset_cpu(&cpu);
	reader = make_reader(&cpu);
	memset(destination, 0xa5, sizeof(destination));
	CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE + 7u, 5u,
							destination) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(cpu.calls == 1u && cpu.span_addr[0] == TEST_BASE + 7u);
	CHECK(cpu.span_len[0] == 5u && cpu.span_dest[0] == destination);
	CHECK(destination[0] == byte_at(TEST_BASE + 7u));
	CHECK(destination[4] == byte_at(TEST_BASE + 11u));

	reset_cpu(&cpu);
	reader = make_reader(&cpu);
	CHECK(kwfex_guest_read_span_checked_v1(
							&reader,
							TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u,
							1u, destination) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(cpu.calls == 1u && cpu.span_len[0] == 1u);
	CHECK(kwfex_guest_read_span_checked_v1(
							&reader,
							TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u,
							2u, destination) == KWFEX_GUEST_SPAN_BOUNDS_EXCEEDED_V1);
	CHECK(cpu.calls == 1u); /* crossing is rejected before callback */
	CHECK(kwfex_guest_read_span_checked_v1(
							&reader,
							TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE_V1,
							1u, destination) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(cpu.calls == 2u && cpu.span_addr[1] ==
	      TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE_V1);
	return 0;
}

static int test_probe_geometry_with_1024_17_and_4096_scratch(void)
{
	static const uint32_t scratch_lengths[] = { 1024u, 17u, 4096u };
	static const uint32_t expected_calls[] = { 5u, 242u, 2u };
	uint8_t scratch[4096];
	unsigned int which;

	for (which = 0; which < 3u; ++which) {
		struct mock_cpu cpu;
		struct kwfex_guest_span_reader_v1 reader;
		struct paged_probe probe = { .published_hash = TEST_PUBLISHED_SENTINEL };
		uint32_t i;

		reset_cpu(&cpu);
		reader = make_reader(&cpu);
		CHECK(run_paged_probe(&reader, TEST_BASE + 4089u, 4097u, scratch,
					      scratch_lengths[which], &probe) ==
		      KWFEX_GUEST_SPAN_OK_V1);
		CHECK(cpu.calls == expected_calls[which]);
		CHECK(cpu.bytes_copied == 4097u);
		CHECK(probe.spans_consumed == expected_calls[which]);
		CHECK(probe.published_hash == expected_hash(TEST_BASE + 4089u, 4097u));
		CHECK(cpu.span_addr[0] == TEST_BASE + 4089u);
		CHECK(cpu.span_len[0] == 7u); /* exact #50 first-page geometry */
		for (i = 0; i < cpu.calls; ++i) {
			uint64_t offset = cpu.span_addr[i] &
				(KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u);
			CHECK(cpu.span_len[i] <= scratch_lengths[which]);
			CHECK(cpu.span_len[i] <= KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - offset);
			CHECK(cpu.span_dest[i] == scratch);
		}
	}
	return 0;
}

static int test_user_ceiling_wrap_and_invalid_spans(void)
{
	struct mock_cpu cpu;
	struct kwfex_guest_span_reader_v1 reader;
	uint8_t destination[16];

	reset_cpu(&cpu);
	reader = make_reader(&cpu);
	CHECK(kwfex_guest_read_span_checked_v1(
							&reader,
							KWFEX_GUEST_MEMORY_USER_LIMIT_V1 - 1u,
							1u, destination) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(cpu.calls == 1u);
	CHECK(kwfex_guest_read_span_checked_v1(
							&reader,
							KWFEX_GUEST_MEMORY_USER_LIMIT_V1 - 1u,
							2u, destination) ==
	      KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1);
	CHECK(kwfex_guest_read_span_checked_v1(
							&reader,
							KWFEX_GUEST_MEMORY_USER_LIMIT_V1,
							1u, destination) ==
	      KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1);
	CHECK(kwfex_guest_read_span_checked_v1(
							&reader, UINT64_C(0xffff800000000000),
							1u, destination) ==
	      KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1);
	CHECK(kwfex_guest_read_span_checked_v1(
							&reader, UINT64_MAX - 8u, 16u,
							destination) ==
	      KWFEX_GUEST_SPAN_ADDR_OVERFLOW_V1);
	CHECK(kwfex_guest_read_span_checked_v1(&reader, UINT64_MAX, 1u,
							destination) ==
	      KWFEX_GUEST_SPAN_ADDR_OVERFLOW_V1);
	CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE, 0u,
							destination) ==
	      KWFEX_GUEST_SPAN_INVALID_ARGUMENT_V1);
	CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE, 1u, NULL) ==
	      KWFEX_GUEST_SPAN_INVALID_ARGUMENT_V1);
	CHECK(cpu.calls == 1u); /* only the valid top-byte read reached the callback */
	CHECK(kwfex_guest_read_span_checked_v1(NULL, TEST_BASE, 1u, destination) ==
	      KWFEX_GUEST_SPAN_UNAVAILABLE_V1);
	reader.read_span = NULL;
	CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE, 1u, destination) ==
	      KWFEX_GUEST_SPAN_UNAVAILABLE_V1);
	return 0;
}

static int test_fault_state_preservation_and_adapter(void)
{
	struct mock_cpu cpu;
	struct kwfex_guest_span_reader_v1 reader;
	uint8_t destination[32];
	uint64_t old_addr;
	uint32_t old_access;

	reset_cpu(&cpu);
	reader = make_reader(&cpu);
	memset(destination, 0xa5, sizeof(destination));
	cpu.present = 0; /* a demand-paged, not-yet-present page */
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE, 8u,
							destination) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);
	CHECK(destination[0] == 0xa5 && cpu.bytes_copied == 0u);
	CHECK(kwfex_guest_read_span_adapter_v1(&reader, TEST_BASE, 8u,
						       destination) != 0);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);

	/* Linux demand-faults through ordinary guest code; retry after residency. */
	cpu.present = 1;
	CHECK(kwfex_guest_read_span_adapter_v1(&reader, TEST_BASE, 8u,
						       destination) == 0);
	CHECK(destination[0] == byte_at(TEST_BASE));

	/* A present PROT_NONE page faults too; mprotect(PROT_READ) permits retry. */
	cpu.readable = 0;
	memset(destination, 0xa5, sizeof(destination));
	CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE + 3u, 8u,
							destination) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(destination[0] == 0xa5 && cpu.fault_addr == old_addr &&
	      cpu.fault_access == old_access);
	cpu.readable = 1;
	CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE + 3u, 8u,
							destination) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(destination[0] == byte_at(TEST_BASE + 3u));
	return 0;
}

static int test_mid_subchunk_fault_discards_and_retries(void)
{
	struct mock_cpu cpu;
	struct kwfex_guest_span_reader_v1 reader;
	struct paged_probe probe = { .published_hash = TEST_PUBLISHED_SENTINEL };
	uint8_t scratch[1024];
	uint64_t old_addr;
	uint32_t old_access;

	reset_cpu(&cpu);
	reader = make_reader(&cpu);
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	cpu.fail_call = 1u; /* first 1024 bytes succeed; second subchunk faults */
	CHECK(run_paged_probe(&reader, TEST_BASE, 2048u, scratch,
				      sizeof(scratch), &probe) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.calls == 2u && cpu.bytes_copied == 1024u);
	CHECK(probe.pending_hash == 0u);
	CHECK(probe.published_hash == TEST_PUBLISHED_SENTINEL);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);

	/* Remap/read permission restored: a clean complete retry publishes once. */
	cpu.calls = 0u;
	cpu.bytes_copied = 0u;
	cpu.fail_call = TEST_NO_FAIL;
	CHECK(run_paged_probe(&reader, TEST_BASE, 2048u, scratch,
				      sizeof(scratch), &probe) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(cpu.calls == 2u && cpu.bytes_copied == 2048u);
	CHECK(probe.published_hash == expected_hash(TEST_BASE, 2048u));
	CHECK(probe.pending_hash == probe.published_hash);
	return 0;
}

int main(void)
{
	if (test_single_span_and_exact_boundaries() ||
	    test_probe_geometry_with_1024_17_and_4096_scratch() ||
	    test_user_ceiling_wrap_and_invalid_spans() ||
	    test_fault_state_preservation_and_adapter() ||
	    test_mid_subchunk_fault_discards_and_retries())
		return 1;
	puts("KWFEX_GUEST_MEMORY_V1_PASS");
	return 0;
}

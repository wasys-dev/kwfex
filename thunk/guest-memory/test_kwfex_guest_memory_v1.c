/* SPDX-License-Identifier: MIT */
#include "kwfex_guest_memory_v1.h"

#include <stdio.h>
#include <string.h>

#define TEST_BASE UINT64_C(0x400000)
#define TEST_HASH_OFFSET UINT64_C(1469598103934665603)
#define TEST_HASH_PRIME UINT64_C(1099511628211)
#define TEST_PUBLISHED_SENTINEL UINT64_C(0xfeedface12345678)
#define TEST_NO_FAIL UINT32_MAX
#define TEST_NO_PAGE UINT32_MAX
#define TEST_MAX_SPANS 512u
#define TEST_PAGE_COUNT 4u
#define TEST_BORROW_MEMORY_SIZE (1024u * 1024u + 4096u)
#define TEST_FRAME_VA_P0 UINT64_C(0x600000)
#define TEST_FRAME_POISON_SIZE 16u

static uint8_t test_borrow_memory[TEST_BORROW_MEMORY_SIZE];
static uint8_t test_frame_storage[2u * 4096u + 2u * TEST_FRAME_POISON_SIZE];

struct mock_page {
	int present;
	int readable;
	int pte_u;
	uint8_t backing_id;
};

struct mock_cpu {
	uint64_t fault_addr;
	uint32_t fault_access;
	int present;
	int readable;
	uint32_t fail_call;
	uint32_t calls;
	uint64_t bytes_copied;
	int page_model_enabled;
	int compat_mode;
	struct mock_page pages[TEST_PAGE_COUNT];
	uint32_t revoke_after_call;
	uint32_t revoke_page;
	uint32_t revoke_action;
	int null_page_unmapped;
	int borrow_any_user_mapping;
	int return_null_on_resolve;
	const uint8_t *borrow_memory;
	uint64_t borrow_memory_base;
	uint64_t borrow_memory_length;
	uint32_t borrow_resolve_calls;
	uint64_t borrow_span_addr[TEST_MAX_SPANS];
	uint32_t borrow_span_len[TEST_MAX_SPANS];
	uint64_t span_addr[TEST_MAX_SPANS];
	uint32_t span_len[TEST_MAX_SPANS];
	uint8_t *span_dest[TEST_MAX_SPANS];
};

struct paged_probe {
	uint64_t pending_hash;
	uint64_t published_hash;
	uint32_t spans_consumed;
};

struct mock_consumer {
	uint32_t calls;
	uint64_t bytes_consumed;
	uint8_t first_value;
	uint8_t last_value;
	uint32_t abort_on_call;
	int abort_status;
	struct mock_cpu *revoke_cpu;
	uint32_t revoke_after_call;
	uint32_t revoke_page;
};

struct frame_fixture {
	uint8_t *frame0;
	uint8_t *frame1;
	uint32_t read_calls;
	uint32_t resolve_calls;
	uint64_t bytes_copied;
	uint64_t fault_addr;
	uint32_t fault_access;
	uint64_t resolve_addr[4];
	uint32_t resolve_len[4];
};

struct frame_consumer {
	struct frame_fixture *fixture;
	uint64_t next_guest_addr;
	uint32_t calls;
	uint64_t bytes_consumed;
	uint32_t mismatches;
};

typedef int (*test_z2_consume_fn)(void *consume_context,
				  const uint8_t *host_span,
				  uint32_t span_len);
typedef int (*test_z2_borrow_fn)(void *context, uint64_t guest_addr,
				 uint32_t length,
				 test_z2_consume_fn consume,
				 void *consume_context);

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

static uint8_t byte_at_backing(uint64_t address, uint8_t backing_id)
{
	return (uint8_t)(byte_at(address) ^ (uint8_t)(backing_id * 0x5bu));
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

static uint64_t expected_hash_backing(uint64_t address, uint32_t length,
				      uint8_t backing_id)
{
	uint64_t hash = TEST_HASH_OFFSET;
	uint32_t i;
	for (i = 0; i < length; ++i) {
		uint8_t value = byte_at_backing(address + i, backing_id);
		hash = hash_bytes(hash, &value, 1u);
	}
	return hash;
}

static uint64_t expected_page_model_hash(const struct mock_cpu *cpu,
					 uint64_t address, uint32_t length)
{
	uint64_t hash = TEST_HASH_OFFSET;
	uint32_t i;
	for (i = 0; i < length; ++i) {
		uint64_t current = address + i;
		uint32_t page_index = (uint32_t)((current - TEST_BASE) /
			KWFEX_GUEST_MEMORY_PAGE_SIZE_V1);
		uint8_t value = byte_at_backing(current,
			cpu->pages[page_index].backing_id);
		hash = hash_bytes(hash, &value, 1u);
	}
	return hash;
}

static void setup_page_model(struct mock_cpu *cpu)
{
	uint32_t i;
	cpu->page_model_enabled = 1;
	for (i = 0; i < TEST_PAGE_COUNT; ++i) {
		cpu->pages[i].present = 1;
		cpu->pages[i].readable = 1;
		cpu->pages[i].pte_u = 1;
		cpu->pages[i].backing_id = (uint8_t)i;
	}
}

static void reset_observations(struct mock_cpu *cpu)
{
	cpu->calls = 0u;
	cpu->bytes_copied = 0u;
	memset(cpu->span_addr, 0, sizeof(cpu->span_addr));
	memset(cpu->span_len, 0, sizeof(cpu->span_len));
	memset(cpu->span_dest, 0, sizeof(cpu->span_dest));
	cpu->borrow_resolve_calls = 0u;
	memset(cpu->borrow_span_addr, 0, sizeof(cpu->borrow_span_addr));
	memset(cpu->borrow_span_len, 0, sizeof(cpu->borrow_span_len));
}

static int mock_cpu_read_span(void *context, uint64_t guest_addr,
			      uint32_t length, uint8_t *destination)
{
	struct mock_cpu *cpu = (struct mock_cpu *)context;
	uint32_t call = cpu->calls++;
	uint64_t old_fault_addr = cpu->fault_addr;
	uint32_t old_fault_access = cpu->fault_access;
	struct mock_page *page = NULL;
	uint32_t page_index = TEST_NO_PAGE;
	int failed = !cpu->present || !cpu->readable ||
		call == cpu->fail_call || cpu->compat_mode;
	uint32_t i;

	if (call < TEST_MAX_SPANS) {
		cpu->span_addr[call] = guest_addr;
		cpu->span_len[call] = length;
		cpu->span_dest[call] = destination;
	}
	if (cpu->null_page_unmapped && guest_addr <
	    KWFEX_GUEST_MEMORY_PAGE_SIZE_V1)
		failed = 1;
	if (cpu->page_model_enabled) {
		if (guest_addr < TEST_BASE) {
			failed = 1;
		} else {
			uint64_t relative_page = (guest_addr - TEST_BASE) /
				KWFEX_GUEST_MEMORY_PAGE_SIZE_V1;
			if (relative_page >= TEST_PAGE_COUNT) {
				failed = 1;
			} else {
				page_index = (uint32_t)relative_page;
				page = &cpu->pages[page_index];
				if (!page->present || !page->readable || !page->pte_u)
					failed = 1;
			}
		}
	}
	if (failed) {
		/* Match #50: a failed page access must not leak pending CPU fault state. */
		cpu->fault_addr = guest_addr;
		cpu->fault_access = 0u; /* read */
		cpu->fault_addr = old_fault_addr;
		cpu->fault_access = old_fault_access;
		return 1;
	}
	for (i = 0; i < length; ++i)
		destination[i] = byte_at_backing(guest_addr + i,
			page ? page->backing_id : 0u);
	cpu->bytes_copied += length;
	if (page && call == cpu->revoke_after_call &&
	    page_index == cpu->revoke_page) {
		if (cpu->revoke_action == 1u)
			page->present = 0; /* concurrent munmap */
		else if (cpu->revoke_action == 2u)
			page->readable = 0; /* concurrent mprotect(PROT_NONE) */
	}
	return 0;
}

static int mock_cpu_resolve_readonly(void *context, uint64_t guest_addr,
				     uint32_t length,
				     const uint8_t **host_span)
{
	struct mock_cpu *cpu = (struct mock_cpu *)context;
	uint32_t call = cpu->borrow_resolve_calls++;
	uint64_t offset;
	uint64_t old_fault_addr = cpu->fault_addr;
	uint32_t old_fault_access = cpu->fault_access;
	struct mock_page *page = NULL;
	uint32_t page_index = TEST_NO_PAGE;
	int failed = !cpu->borrow_memory || !host_span;

	if (call < TEST_MAX_SPANS) {
		cpu->borrow_span_addr[call] = guest_addr;
		cpu->borrow_span_len[call] = length;
	}
	if (cpu->return_null_on_resolve) {
		*host_span = NULL;
		return 0;
	}
	if (cpu->borrow_any_user_mapping) {
		if (cpu->null_page_unmapped && guest_addr <
		    KWFEX_GUEST_MEMORY_PAGE_SIZE_V1) {
			failed = 1;
			offset = 0u;
		} else {
			*host_span = cpu->borrow_memory +
				(guest_addr & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u));
			return 0;
		}
	} else if (guest_addr < cpu->borrow_memory_base) {
		failed = 1;
		offset = 0u;
	} else {
		offset = guest_addr - cpu->borrow_memory_base;
		if (offset > cpu->borrow_memory_length ||
		    (uint64_t)length > cpu->borrow_memory_length - offset)
			failed = 1;
	}
	if (cpu->page_model_enabled) {
		if (guest_addr < TEST_BASE) {
			failed = 1;
		} else {
			uint64_t relative_page = (guest_addr - TEST_BASE) /
				KWFEX_GUEST_MEMORY_PAGE_SIZE_V1;
			if (relative_page >= TEST_PAGE_COUNT) {
				failed = 1;
			} else {
				page_index = (uint32_t)relative_page;
				page = &cpu->pages[page_index];
				if (!page->present || !page->readable || !page->pte_u)
					failed = 1;
			}
		}
	}
	if (failed) {
		/* Resolver failures must not leak an emulated read fault to the CPU. */
		cpu->fault_addr = guest_addr;
		cpu->fault_access = 0u;
		cpu->fault_addr = old_fault_addr;
		cpu->fault_access = old_fault_access;
		return 1;
	}
	*host_span = cpu->borrow_memory + offset;
	return 0;
}

static int mock_consume_span(void *context, const uint8_t *host_span,
			     uint32_t span_len)
{
	struct mock_consumer *consumer = (struct mock_consumer *)context;
	uint32_t call = consumer->calls++;

	if (!host_span || span_len == 0u)
		return 91;
	if (call == 0u)
		consumer->first_value = host_span[0];
	consumer->last_value = host_span[span_len - 1u];
	consumer->bytes_consumed += span_len;
	if (consumer->revoke_cpu && call == consumer->revoke_after_call &&
	    consumer->revoke_page < TEST_PAGE_COUNT)
		consumer->revoke_cpu->pages[consumer->revoke_page].readable = 0;
	if (call == consumer->abort_on_call)
		return consumer->abort_status;
	return 0;
}

static int frame_read_span(void *context, uint64_t guest_addr, uint32_t length,
			   uint8_t *destination)
{
	struct frame_fixture *fixture = (struct frame_fixture *)context;
	uint64_t relative;
	uint64_t page_offset;
	uint8_t *frame;
	uint32_t i;

	fixture->read_calls++;
	if (!destination || guest_addr < TEST_FRAME_VA_P0 || length == 0u)
		return 1;
	relative = guest_addr - TEST_FRAME_VA_P0;
	if (relative >= 2u * KWFEX_GUEST_MEMORY_PAGE_SIZE_V1)
		return 1;
	page_offset = relative & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u);
	if ((uint64_t)length > KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - page_offset)
		return 1;
	frame = relative < KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 ?
		fixture->frame0 : fixture->frame1;
	for (i = 0; i < length; ++i)
		destination[i] = frame[page_offset + i];
	fixture->bytes_copied += length;
	return 0;
}

static int frame_resolve_readonly(void *context, uint64_t guest_addr,
				  uint32_t length, const uint8_t **host_span)
{
	struct frame_fixture *fixture = (struct frame_fixture *)context;
	uint64_t relative;
	uint64_t page_offset;
	const uint8_t *frame;
	uint32_t call = fixture->resolve_calls++;

	if (call < 4u) {
		fixture->resolve_addr[call] = guest_addr;
		fixture->resolve_len[call] = length;
	}
	if (!host_span || guest_addr < TEST_FRAME_VA_P0 || length == 0u)
		return 1;
	relative = guest_addr - TEST_FRAME_VA_P0;
	if (relative >= 2u * KWFEX_GUEST_MEMORY_PAGE_SIZE_V1)
		return 1;
	page_offset = relative & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u);
	if ((uint64_t)length > KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - page_offset)
		return 1;
	frame = relative < KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 ?
		fixture->frame0 : fixture->frame1;
	*host_span = frame + page_offset;
	return 0;
}

static int frame_consume(void *context, const uint8_t *host_span,
			 uint32_t span_len)
{
	struct frame_consumer *consumer = (struct frame_consumer *)context;
	uint32_t i;

	if (!host_span || span_len == 0u)
		return 1;
	for (i = 0; i < span_len; ++i) {
		uint64_t guest_addr = consumer->next_guest_addr + i;
		uint64_t relative = guest_addr - TEST_FRAME_VA_P0;
		const uint8_t *frame = relative < KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 ?
			consumer->fixture->frame0 : consumer->fixture->frame1;
		uint64_t frame_offset = relative &
			(KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u);

		if (host_span[i] != frame[frame_offset])
			consumer->mismatches++;
	}
	consumer->next_guest_addr += span_len;
	consumer->calls++;
	consumer->bytes_consumed += span_len;
	return 0;
}

static void setup_frame_fixture(struct frame_fixture *fixture)
{
	uint32_t i;

	memset(fixture, 0, sizeof(*fixture));
	fixture->frame0 = test_frame_storage;
	fixture->frame1 = test_frame_storage + 4096u + TEST_FRAME_POISON_SIZE;
	fixture->fault_addr = UINT64_C(0xdecafbad01234567);
	fixture->fault_access = UINT32_C(0x76543210);
	for (i = 0; i < 4096u; ++i) {
		fixture->frame0[i] = (uint8_t)(3u + i * 17u);
		fixture->frame1[i] = (uint8_t)(0x51u + i * 29u);
	}
	memset(test_frame_storage + 4096u, 0xa5, TEST_FRAME_POISON_SIZE);
	memset(fixture->frame1 + 4096u, 0xa5, TEST_FRAME_POISON_SIZE);
}

static int run_borrow_sequence(test_z2_borrow_fn borrow, void *borrow_context,
			       test_z2_consume_fn consume, void *consume_context,
			       uint64_t guest_addr, uint32_t length,
			       uint32_t max_chunk)
{
	uint64_t current = guest_addr;
	uint32_t remaining = length;

	while (remaining != 0u) {
		uint64_t page_remaining = KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 -
			(current & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u));
		uint32_t step = remaining < page_remaining ? remaining :
			(uint32_t)page_remaining;
		int status;

		if (step > max_chunk)
			step = max_chunk;
		status = borrow(borrow_context, current, step, consume, consume_context);
		if (status != 0)
			return status;
		current += step;
		remaining -= step;
	}
	return 0;
}

static void setup_borrow_context(struct mock_cpu *cpu,
				 struct kwfex_guest_borrow_context_v1 *context,
				 uint32_t compat_mode)
{
	context->resolver_context = cpu;
	context->resolve_readonly = mock_cpu_resolve_readonly;
	context->compat_mode = compat_mode;
}

static void fill_borrow_memory(uint64_t guest_base, uint32_t length)
{
	uint32_t i;
	for (i = 0; i < length; ++i)
		test_borrow_memory[i] = byte_at(guest_base + i);
}

static void setup_mock_borrow_memory(struct mock_cpu *cpu, uint64_t guest_base,
				     uint32_t length)
{
	cpu->borrow_memory = test_borrow_memory;
	cpu->borrow_memory_base = guest_base;
	cpu->borrow_memory_length = length;
	fill_borrow_memory(guest_base, length);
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
	cpu->revoke_after_call = TEST_NO_FAIL;
	cpu->revoke_page = TEST_NO_PAGE;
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

static int test_two_page_first_touch_matrix(void)
{
	struct mock_cpu cpu;
	struct kwfex_guest_span_reader_v1 reader;
	struct paged_probe probe;
	uint8_t scratch[16];
	uint64_t old_addr;
	uint32_t old_access;

	/* Page 0 absent, page 1 resident; ordinary guest access faults page 0 in. */
	reset_cpu(&cpu);
	setup_page_model(&cpu);
	cpu.pages[0].present = 0;
	reader = make_reader(&cpu);
	probe.published_hash = TEST_PUBLISHED_SENTINEL;
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(run_paged_probe(&reader, TEST_BASE + 4095u, 2u, scratch,
			      sizeof(scratch), &probe) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.calls == 1u && cpu.span_addr[0] == TEST_BASE + 4095u);
	CHECK(cpu.span_len[0] == 1u && cpu.bytes_copied == 0u);
	CHECK(probe.pending_hash == 0u &&
	      probe.published_hash == TEST_PUBLISHED_SENTINEL);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);
	cpu.pages[0].present = 1; /* modeled ordinary guest load completed the fault */
	reset_observations(&cpu);
	CHECK(run_paged_probe(&reader, TEST_BASE + 4095u, 2u, scratch,
			      sizeof(scratch), &probe) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(cpu.calls == 2u && cpu.bytes_copied == 2u);
	CHECK(probe.published_hash ==
	      expected_page_model_hash(&cpu, TEST_BASE + 4095u, 2u));

	/* Page 0 resident, page 1 absent; fault page 1 in and retry. */
	reset_cpu(&cpu);
	setup_page_model(&cpu);
	cpu.pages[1].present = 0;
	reader = make_reader(&cpu);
	probe.published_hash = TEST_PUBLISHED_SENTINEL;
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(run_paged_probe(&reader, TEST_BASE + 4095u, 2u, scratch,
			      sizeof(scratch), &probe) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.calls == 2u && cpu.bytes_copied == 1u);
	CHECK(cpu.span_addr[1] == TEST_BASE + 4096u && cpu.span_len[1] == 1u);
	CHECK(probe.pending_hash == 0u &&
	      probe.published_hash == TEST_PUBLISHED_SENTINEL);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);
	cpu.pages[1].present = 1;
	reset_observations(&cpu);
	CHECK(run_paged_probe(&reader, TEST_BASE + 4095u, 2u, scratch,
			      sizeof(scratch), &probe) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(cpu.bytes_copied == 2u &&
	      probe.published_hash ==
	      expected_page_model_hash(&cpu, TEST_BASE + 4095u, 2u));

	/* Both absent: first page faults, then second page faults, then succeeds. */
	reset_cpu(&cpu);
	setup_page_model(&cpu);
	cpu.pages[0].present = 0;
	cpu.pages[1].present = 0;
	reader = make_reader(&cpu);
	probe.published_hash = TEST_PUBLISHED_SENTINEL;
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(run_paged_probe(&reader, TEST_BASE + 4095u, 2u, scratch,
			      sizeof(scratch), &probe) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.calls == 1u && cpu.span_addr[0] == TEST_BASE + 4095u);
	CHECK(cpu.bytes_copied == 0u &&
	      probe.published_hash == TEST_PUBLISHED_SENTINEL);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);
	cpu.pages[0].present = 1;
	reset_observations(&cpu);
	CHECK(run_paged_probe(&reader, TEST_BASE + 4095u, 2u, scratch,
			      sizeof(scratch), &probe) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.calls == 2u && cpu.bytes_copied == 1u);
	CHECK(cpu.span_addr[1] == TEST_BASE + 4096u && cpu.span_len[1] == 1u);
	CHECK(probe.published_hash == TEST_PUBLISHED_SENTINEL);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);
	cpu.pages[1].present = 1;
	reset_observations(&cpu);
	CHECK(run_paged_probe(&reader, TEST_BASE + 4095u, 2u, scratch,
			      sizeof(scratch), &probe) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(cpu.bytes_copied == 2u &&
	      probe.published_hash ==
	      expected_page_model_hash(&cpu, TEST_BASE + 4095u, 2u));
	return 0;
}

static int test_three_page_middle_first_touch_and_retry(void)
{
	struct mock_cpu cpu;
	struct kwfex_guest_span_reader_v1 reader;
	struct paged_probe probe;
	uint8_t scratch[1024];
	uint64_t old_addr;
	uint32_t old_access;

	reset_cpu(&cpu);
	setup_page_model(&cpu);
	cpu.pages[1].present = 0; /* middle page is first-touch/unfaulted */
	reader = make_reader(&cpu);
	probe.published_hash = TEST_PUBLISHED_SENTINEL;
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(run_paged_probe(&reader, TEST_BASE + 4095u, 4098u, scratch,
			      sizeof(scratch), &probe) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.calls == 2u && cpu.bytes_copied == 1u);
	CHECK(cpu.span_addr[0] == TEST_BASE + 4095u && cpu.span_len[0] == 1u);
	CHECK(cpu.span_addr[1] == TEST_BASE + 4096u && cpu.span_len[1] == 1024u);
	CHECK(cpu.span_dest[0] == scratch && cpu.span_dest[1] == scratch);
	CHECK(probe.pending_hash == 0u &&
	      probe.published_hash == TEST_PUBLISHED_SENTINEL);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);

	/* The guest's ordinary access makes the middle page resident; retry all. */
	cpu.pages[1].present = 1;
	reset_observations(&cpu);
	CHECK(run_paged_probe(&reader, TEST_BASE + 4095u, 4098u, scratch,
			      sizeof(scratch), &probe) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(cpu.calls == 6u && cpu.bytes_copied == 4098u);
	CHECK(probe.published_hash ==
	      expected_page_model_hash(&cpu, TEST_BASE + 4095u, 4098u));
	return 0;
}

static int test_pte_u_compat_and_noncanonical_vectors(void)
{
	struct mock_cpu cpu;
	struct kwfex_guest_span_reader_v1 reader;
	struct paged_probe probe;
	uint8_t scratch[16];
	uint64_t old_addr;
	uint32_t old_access;

	reset_cpu(&cpu);
	setup_page_model(&cpu);
	cpu.pages[0].pte_u = 0; /* mapped user VA, supervisor-only PTE */
	reader = make_reader(&cpu);
	memset(scratch, 0xa5, sizeof(scratch));
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE, 8u, scratch) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.calls == 1u && cpu.bytes_copied == 0u && scratch[0] == 0xa5);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);

	/* First page is user-readable; the second page lacks PTE_U. */
	reset_cpu(&cpu);
	setup_page_model(&cpu);
	cpu.pages[1].pte_u = 0;
	reader = make_reader(&cpu);
	probe.published_hash = TEST_PUBLISHED_SENTINEL;
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(run_paged_probe(&reader, TEST_BASE + 4095u, 2u, scratch,
			      sizeof(scratch), &probe) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.calls == 2u && cpu.bytes_copied == 1u);
	CHECK(probe.pending_hash == 0u &&
	      probe.published_hash == TEST_PUBLISHED_SENTINEL);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);

	/* #50's explicit compat-mode gate is modeled at the CPU callback boundary. */
	reset_cpu(&cpu);
	reader = make_reader(&cpu);
	cpu.compat_mode = 1;
	memset(scratch, 0xa5, sizeof(scratch));
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE, 8u, scratch) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.bytes_copied == 0u && scratch[0] == 0xa5);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);

	/* Canonical hole, noncanonical middle, and high half never reach the reader. */
	reset_cpu(&cpu);
	reader = make_reader(&cpu);
	CHECK(kwfex_guest_read_span_checked_v1(
		&reader, UINT64_C(0x0000800000000000), 1u, scratch) ==
	      KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1);
	CHECK(kwfex_guest_read_span_checked_v1(
		&reader, UINT64_C(0x0001000000000000), 1u, scratch) ==
	      KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1);
	CHECK(kwfex_guest_read_span_checked_v1(
		&reader, UINT64_C(0xffff7fffffffffff), 1u, scratch) ==
	      KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1);
	CHECK(kwfex_guest_read_span_checked_v1(
		&reader, UINT64_C(0xffff800000000000), 1u, scratch) ==
	      KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1);
	CHECK(cpu.calls == 0u);
	return 0;
}

static int test_mid_span_revocation_and_fresh_remap(void)
{
	uint32_t action;
	for (action = 1u; action <= 2u; ++action) {
		struct mock_cpu cpu;
		struct kwfex_guest_span_reader_v1 reader;
		struct paged_probe probe;
		uint8_t scratch[1024];
		uint64_t old_addr;
		uint32_t old_access;

		reset_cpu(&cpu);
		setup_page_model(&cpu);
		cpu.revoke_after_call = 0u;
		cpu.revoke_page = 0u;
		cpu.revoke_action = action;
		reader = make_reader(&cpu);
		probe.published_hash = TEST_PUBLISHED_SENTINEL;
		old_addr = cpu.fault_addr;
		old_access = cpu.fault_access;
		CHECK(run_paged_probe(&reader, TEST_BASE, 2048u, scratch,
				      sizeof(scratch), &probe) ==
		      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
		CHECK(cpu.calls == 2u && cpu.bytes_copied == 1024u);
		CHECK(cpu.span_addr[0] == TEST_BASE &&
		      cpu.span_addr[1] == TEST_BASE + 1024u);
		CHECK(cpu.span_dest[0] == scratch && cpu.span_dest[1] == scratch);
		CHECK(probe.pending_hash == 0u &&
		      probe.published_hash == TEST_PUBLISHED_SENTINEL);
		CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);
	}

	/* A later call at the same VA must resolve the current backing page. */
	{
		struct mock_cpu cpu;
		struct kwfex_guest_span_reader_v1 reader;
		uint8_t destination[32];
		uint64_t first_hash;

		reset_cpu(&cpu);
		setup_page_model(&cpu);
		cpu.pages[0].backing_id = 2u;
		reader = make_reader(&cpu);
		CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE + 13u,
							       sizeof(destination),
							       destination) ==
		      KWFEX_GUEST_SPAN_OK_V1);
		first_hash = hash_bytes(TEST_HASH_OFFSET, destination,
					(uint32_t)sizeof(destination));
		CHECK(first_hash == expected_hash_backing(TEST_BASE + 13u,
							  sizeof(destination), 2u));

		cpu.pages[0].backing_id = 3u; /* same VA remapped to new PFN */
		CHECK(kwfex_guest_read_span_checked_v1(&reader, TEST_BASE + 13u,
							       sizeof(destination),
							       destination) ==
		      KWFEX_GUEST_SPAN_OK_V1);
		CHECK(cpu.calls == 2u && cpu.span_addr[0] == cpu.span_addr[1]);
		CHECK(cpu.span_dest[0] == destination && cpu.span_dest[1] == destination);
		CHECK(hash_bytes(TEST_HASH_OFFSET, destination,
				 (uint32_t)sizeof(destination)) ==
		      expected_hash_backing(TEST_BASE + 13u, sizeof(destination), 3u));
		CHECK(hash_bytes(TEST_HASH_OFFSET, destination,
				 (uint32_t)sizeof(destination)) != first_hash);
	}
	return 0;
}

static int test_borrow_signature_and_zero_copy_sequences(void)
{
	struct mock_cpu cpu;
	struct kwfex_guest_borrow_context_v1 borrow_context;
	struct mock_consumer consumer;
	test_z2_borrow_fn borrower = kwfex_guest_borrow_span_v1;
	test_z2_consume_fn consume = mock_consume_span;
	uint32_t i;

	/* Assignment above is the compile-time Z2 callback signature conformance. */
	CHECK(borrower != NULL && consume != NULL);

	/* #50 geometry: page0 tail then page1, each borrow page-local. */
	reset_cpu(&cpu);
	setup_mock_borrow_memory(&cpu, TEST_BASE, TEST_BORROW_MEMORY_SIZE);
	setup_borrow_context(&cpu, &borrow_context, 0u);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	CHECK(run_borrow_sequence(borrower, &borrow_context, consume, &consumer,
				  TEST_BASE + 4089u, 4097u, 1024u) == 0);
	CHECK(cpu.borrow_resolve_calls == 5u && consumer.calls == 5u);
	CHECK(cpu.borrow_span_addr[0] == TEST_BASE + 4089u &&
	      cpu.borrow_span_len[0] == 7u);
	CHECK(cpu.borrow_span_addr[1] == TEST_BASE + 4096u &&
	      cpu.borrow_span_len[1] == 1024u);
	CHECK(consumer.bytes_consumed == 4097u && cpu.bytes_copied == 0u);
	CHECK(consumer.first_value == byte_at(TEST_BASE + 4089u));
	CHECK(consumer.last_value == byte_at(TEST_BASE + 8185u));
	for (i = 0; i < cpu.borrow_resolve_calls; ++i) {
		uint64_t page_offset = cpu.borrow_span_addr[i] &
			(KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u);
		CHECK(cpu.borrow_span_len[i] != 0u);
		CHECK(cpu.borrow_span_len[i] <=
		      KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - page_offset);
		CHECK(cpu.borrow_span_len[i] <= 1024u);
	}

	/* 1 MiB starting at VA 4095, with direct single-page consume callbacks. */
	reset_cpu(&cpu);
	setup_mock_borrow_memory(&cpu, 0u, TEST_BORROW_MEMORY_SIZE);
	setup_borrow_context(&cpu, &borrow_context, 0u);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	CHECK(run_borrow_sequence(borrower, &borrow_context, consume, &consumer,
				  4095u, 1024u * 1024u, 4096u) == 0);
	CHECK(cpu.borrow_resolve_calls == 257u && consumer.calls == 257u);
	CHECK(cpu.borrow_span_addr[0] == 4095u && cpu.borrow_span_len[0] == 1u);
	CHECK(consumer.bytes_consumed == 1024u * 1024u);
	CHECK(consumer.first_value == byte_at(4095u));
	CHECK(consumer.last_value == byte_at(4095u + 1024u * 1024u - 1u));
	CHECK(cpu.bytes_copied == 0u);
	for (i = 0; i < cpu.borrow_resolve_calls; ++i) {
		uint64_t page_offset = cpu.borrow_span_addr[i] &
			(KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u);
		CHECK(cpu.borrow_span_len[i] != 0u);
		CHECK(cpu.borrow_span_len[i] <=
		      KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - page_offset);
		CHECK(cpu.borrow_span_len[i] <= 4096u);
	}
	return 0;
}

static int test_borrow_invalid_permission_and_demand_faults(void)
{
	struct mock_cpu cpu;
	struct kwfex_guest_borrow_context_v1 borrow_context;
	struct mock_consumer consumer;
	test_z2_borrow_fn borrower = kwfex_guest_borrow_span_v1;
	test_z2_consume_fn consume = mock_consume_span;
	uint64_t old_addr;
	uint32_t old_access;

	reset_cpu(&cpu);
	setup_mock_borrow_memory(&cpu, TEST_BASE, 4u * 4096u);
	setup_page_model(&cpu);
	cpu.pages[0].pte_u = 0;
	setup_borrow_context(&cpu, &borrow_context, 0u);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(borrower(&borrow_context, TEST_BASE, 8u, consume, &consumer) != 0);
	CHECK(cpu.borrow_resolve_calls == 1u && consumer.calls == 0u);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);
	CHECK(cpu.bytes_copied == 0u);

	/* PTE_U on page 0 followed by PTE_U=0 on page 1 aborts before consume 2. */
	reset_cpu(&cpu);
	setup_mock_borrow_memory(&cpu, TEST_BASE, 4u * 4096u);
	setup_page_model(&cpu);
	cpu.pages[1].pte_u = 0;
	setup_borrow_context(&cpu, &borrow_context, 0u);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(run_borrow_sequence(borrower, &borrow_context, consume, &consumer,
				  TEST_BASE + 4095u, 2u, 4096u) != 0);
	CHECK(cpu.borrow_resolve_calls == 2u && consumer.calls == 1u);
	CHECK(consumer.bytes_consumed == 1u);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);

	/* Readable is required too; the resolver refuses a PROT_NONE mapping. */
	reset_cpu(&cpu);
	setup_mock_borrow_memory(&cpu, TEST_BASE, 4u * 4096u);
	setup_page_model(&cpu);
	cpu.pages[0].readable = 0;
	setup_borrow_context(&cpu, &borrow_context, 0u);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(borrower(&borrow_context, TEST_BASE, 8u, consume, &consumer) != 0);
	CHECK(consumer.calls == 0u && cpu.fault_addr == old_addr &&
	      cpu.fault_access == old_access);

	/* Demand-paged page: no consume on miss; fault-in followed by clean retry. */
	reset_cpu(&cpu);
	setup_mock_borrow_memory(&cpu, TEST_BASE, 4u * 4096u);
	setup_page_model(&cpu);
	cpu.pages[0].present = 0;
	setup_borrow_context(&cpu, &borrow_context, 0u);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(borrower(&borrow_context, TEST_BASE, 8u, consume, &consumer) != 0);
	CHECK(cpu.borrow_resolve_calls == 1u && consumer.calls == 0u);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);
	cpu.pages[0].present = 1;
	CHECK(borrower(&borrow_context, TEST_BASE, 8u, consume, &consumer) == 0);
	CHECK(consumer.calls == 1u && consumer.bytes_consumed == 8u);
	CHECK(cpu.bytes_copied == 0u);

	/* Compat-mode rejection happens before asking for any host span. */
	reset_cpu(&cpu);
	setup_mock_borrow_memory(&cpu, TEST_BASE, 4u * 4096u);
	setup_borrow_context(&cpu, &borrow_context, 1u);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	CHECK(borrower(&borrow_context, TEST_BASE, 8u, consume, &consumer) != 0);
	CHECK(cpu.borrow_resolve_calls == 0u && consumer.calls == 0u);

	/* Invalid lengths/addresses and cross-page spans never resolve or consume. */
	setup_borrow_context(&cpu, &borrow_context, 0u);
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	CHECK(borrower(&borrow_context, TEST_BASE, 0u, consume, &consumer) != 0);
	CHECK(borrower(&borrow_context, 4095u, 2u, consume, &consumer) != 0);
	CHECK(borrower(&borrow_context, KWFEX_GUEST_MEMORY_USER_LIMIT_V1,
		       1u, consume, &consumer) != 0);
	CHECK(borrower(&borrow_context, UINT64_C(0xffff800000000000),
		       1u, consume, &consumer) != 0);
	CHECK(cpu.borrow_resolve_calls == 0u && consumer.calls == 0u);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);
	return 0;
}

static int test_borrow_revocation_and_consumer_abort(void)
{
	struct mock_cpu cpu;
	struct kwfex_guest_borrow_context_v1 borrow_context;
	struct mock_consumer consumer;
	uint8_t remapped_page[4096];
	test_z2_borrow_fn borrower = kwfex_guest_borrow_span_v1;
	test_z2_consume_fn consume = mock_consume_span;
	uint64_t old_addr;
	uint32_t old_access;
	int status;

	/* The first page is consumed; mprotect revokes page 1 before its borrow. */
	reset_cpu(&cpu);
	setup_mock_borrow_memory(&cpu, TEST_BASE, 4u * 4096u);
	setup_page_model(&cpu);
	setup_borrow_context(&cpu, &borrow_context, 0u);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_cpu = &cpu;
	consumer.revoke_after_call = 0u;
	consumer.revoke_page = 1u;
	old_addr = cpu.fault_addr;
	old_access = cpu.fault_access;
	status = run_borrow_sequence(borrower, &borrow_context, consume, &consumer,
				     TEST_BASE + 4095u, 2u, 4096u);
	CHECK(status != 0 && cpu.borrow_resolve_calls == 2u);
	CHECK(consumer.calls == 1u && consumer.bytes_consumed == 1u);
	CHECK(cpu.fault_addr == old_addr && cpu.fault_access == old_access);

	/* Restore readable permission and retry both page-local spans. */
	cpu.pages[1].readable = 1;
	reset_observations(&cpu);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	CHECK(run_borrow_sequence(borrower, &borrow_context, consume, &consumer,
				  TEST_BASE + 4095u, 2u, 4096u) == 0);
	CHECK(cpu.borrow_resolve_calls == 2u && consumer.calls == 2u);
	CHECK(consumer.bytes_consumed == 2u && cpu.bytes_copied == 0u);

	/* A consumer failure propagates immediately; no pointer is returned/stored. */
	reset_observations(&cpu);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = 0u;
	consumer.abort_status = 37;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	status = borrower(&borrow_context, TEST_BASE + 12u, 8u, consume, &consumer);
	CHECK(status == 37 && consumer.calls == 1u);
	CHECK(cpu.borrow_resolve_calls == 1u && cpu.bytes_copied == 0u);

	/* A later borrow at the same VA sees a new resolver backing, not a saved ptr. */
	memset(remapped_page, 0x3c, sizeof(remapped_page));
	cpu.borrow_memory = remapped_page;
	cpu.borrow_memory_base = TEST_BASE;
	cpu.borrow_memory_length = sizeof(remapped_page);
	reset_observations(&cpu);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	CHECK(borrower(&borrow_context, TEST_BASE + 12u, 8u, consume, &consumer) == 0);
	CHECK(consumer.calls == 1u && consumer.first_value == 0x3cu);
	return 0;
}

static int test_read_translation_matrix(void)
{
	static const struct {
		uint64_t guest_addr;
		uint32_t length;
		enum kwfex_guest_read_span_result_v1 expected;
	} rejected[] = {
		{ UINT64_C(0x00007fffffffffff), 2u,
		  KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1 },
		{ UINT64_C(0x0000800000000000), 1u,
		  KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1 },
		{ UINT64_C(0x0000fffffffff000), 1u,
		  KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1 },
		{ UINT64_C(0xffff7fffffffffff), 1u,
		  KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1 },
		{ UINT64_C(0xffff800000000000), 1u,
		  KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1 },
		{ UINT64_MAX, 1u, KWFEX_GUEST_SPAN_ADDR_OVERFLOW_V1 },
	};
	struct mock_cpu cpu;
	struct kwfex_guest_span_reader_v1 reader;
	struct kwfex_guest_borrow_context_v1 borrow_context;
	struct mock_consumer consumer;
	uint8_t copy_destination[4096];
	uint64_t old_fault_addr;
	uint32_t old_fault_access;
	unsigned int i;

	/* Copy adapter: final mapped user page and exact final user byte succeed. */
	reset_cpu(&cpu);
	reader = make_reader(&cpu);
	memset(copy_destination, 0xa5, sizeof(copy_destination));
	old_fault_addr = cpu.fault_addr;
	old_fault_access = cpu.fault_access;
	CHECK(kwfex_guest_read_span_checked_v1(
		      &reader, UINT64_C(0x00007ffffffff000), 4096u,
		      copy_destination) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(copy_destination[0] == byte_at(UINT64_C(0x00007ffffffff000)));
	CHECK(copy_destination[4095] == byte_at(UINT64_C(0x00007fffffffffff)));
	CHECK(kwfex_guest_read_span_adapter_v1(
		      &reader, UINT64_C(0x00007fffffffffff), 1u,
		      copy_destination) == 0);
	CHECK(cpu.calls == 2u && cpu.bytes_copied == 4097u);
	CHECK(kwfex_guest_read_span_adapter_v1(
		      &reader, UINT64_C(0x00007fffffffffff), 2u,
		      copy_destination) != 0);
	CHECK(cpu.calls == 2u && cpu.bytes_copied == 4097u);
	CHECK(cpu.fault_addr == old_fault_addr &&
	      cpu.fault_access == old_fault_access);

	for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i) {
		CHECK(kwfex_guest_read_span_checked_v1(
			      &reader, rejected[i].guest_addr, rejected[i].length,
			      copy_destination) == rejected[i].expected);
		CHECK(cpu.calls == 2u && cpu.bytes_copied == 4097u);
		CHECK(cpu.fault_addr == old_fault_addr &&
		      cpu.fault_access == old_fault_access);
	}
	memset(copy_destination, 0xa5, sizeof(copy_destination));
	cpu.null_page_unmapped = 1;
	CHECK(kwfex_guest_read_span_checked_v1(
		      &reader, 0u, 1u, copy_destination) ==
	      KWFEX_GUEST_SPAN_GUEST_FAULT_V1);
	CHECK(cpu.calls == 3u && cpu.bytes_copied == 4097u);
	CHECK(copy_destination[0] == 0xa5 &&
	      cpu.fault_addr == old_fault_addr &&
	      cpu.fault_access == old_fault_access);

	/* Borrow adapter: equivalent upper-boundary successes, with no copy. */
	reset_cpu(&cpu);
	setup_mock_borrow_memory(&cpu, 0u, 4096u);
	cpu.borrow_any_user_mapping = 1;
	setup_borrow_context(&cpu, &borrow_context, 0u);
	memset(&consumer, 0, sizeof(consumer));
	consumer.abort_on_call = TEST_NO_FAIL;
	consumer.revoke_after_call = TEST_NO_FAIL;
	consumer.revoke_page = TEST_NO_PAGE;
	old_fault_addr = cpu.fault_addr;
	old_fault_access = cpu.fault_access;
	CHECK(kwfex_guest_borrow_span_v1(
		      &borrow_context, UINT64_C(0x00007ffffffff000), 4096u,
		      mock_consume_span, &consumer) == 0);
	CHECK(kwfex_guest_borrow_span_v1(
		      &borrow_context, UINT64_C(0x00007fffffffffff), 1u,
		      mock_consume_span, &consumer) == 0);
	CHECK(cpu.borrow_resolve_calls == 2u && consumer.calls == 2u);
	CHECK(consumer.bytes_consumed == 4097u && cpu.bytes_copied == 0u);
	for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); ++i) {
		CHECK(kwfex_guest_borrow_span_v1(
			      &borrow_context, rejected[i].guest_addr,
			      rejected[i].length, mock_consume_span,
			      &consumer) != 0);
		CHECK(cpu.borrow_resolve_calls == 2u && consumer.calls == 2u);
		CHECK(cpu.fault_addr == old_fault_addr &&
		      cpu.fault_access == old_fault_access);
	}
	cpu.null_page_unmapped = 1;
	CHECK(kwfex_guest_borrow_span_v1(&borrow_context, 0u, 1u,
					 mock_consume_span, &consumer) != 0);
	CHECK(cpu.borrow_resolve_calls == 3u && consumer.calls == 2u);
	CHECK(consumer.bytes_consumed == 4097u && cpu.bytes_copied == 0u);
	CHECK(cpu.fault_addr == old_fault_addr &&
	      cpu.fault_access == old_fault_access);

	/* A buggy resolver returning rc=0 with NULL is rejected before consume. */
	cpu.null_page_unmapped = 0;
	cpu.return_null_on_resolve = 1;
	CHECK(kwfex_guest_borrow_span_v1(&borrow_context, TEST_BASE, 1u,
					 mock_consume_span, &consumer) != 0);
	CHECK(cpu.borrow_resolve_calls == 4u && consumer.calls == 2u);
	CHECK(consumer.bytes_consumed == 4097u && cpu.bytes_copied == 0u);
	CHECK(cpu.fault_addr == old_fault_addr &&
	      cpu.fault_access == old_fault_access);
	return 0;
}

static int test_discontiguous_physical_frames_and_canaries(void)
{
	struct frame_fixture fixture;
	struct kwfex_guest_span_reader_v1 reader;
	struct kwfex_guest_borrow_context_v1 borrow_context;
	struct frame_consumer consumer;
	uint8_t last_byte = 0u;
	uint8_t crossing[2] = { 0x7cu, 0x7du };
	uint32_t i;

	setup_frame_fixture(&fixture);
	CHECK(fixture.frame1 - fixture.frame0 > 4096);
	reader.context = &fixture;
	reader.read_span = frame_read_span;
	CHECK(kwfex_guest_read_span_checked_v1(
		      &reader, TEST_FRAME_VA_P0 + 4095u, 1u,
		      &last_byte) == KWFEX_GUEST_SPAN_OK_V1);
	CHECK(last_byte == fixture.frame0[4095] && last_byte != 0xa5u);
	CHECK(fixture.read_calls == 1u && fixture.bytes_copied == 1u);
	CHECK(kwfex_guest_read_span_checked_v1(
		      &reader, TEST_FRAME_VA_P0 + 4095u, 2u,
		      crossing) == KWFEX_GUEST_SPAN_BOUNDS_EXCEEDED_V1);
	CHECK(fixture.read_calls == 1u && crossing[0] == 0x7cu &&
	      crossing[1] == 0x7du);
	CHECK(fixture.fault_addr == UINT64_C(0xdecafbad01234567) &&
	      fixture.fault_access == UINT32_C(0x76543210));

	borrow_context.resolver_context = &fixture;
	borrow_context.resolve_readonly = frame_resolve_readonly;
	borrow_context.compat_mode = 0u;
	consumer.fixture = &fixture;
	consumer.next_guest_addr = TEST_FRAME_VA_P0 + 4095u;
	consumer.calls = 0u;
	consumer.bytes_consumed = 0u;
	consumer.mismatches = 0u;
	CHECK(kwfex_guest_borrow_span_v1(
		      &borrow_context, TEST_FRAME_VA_P0 + 4095u, 2u,
		      frame_consume, &consumer) != 0);
	CHECK(fixture.resolve_calls == 0u && consumer.calls == 0u &&
	      consumer.bytes_consumed == 0u);
	CHECK(fixture.fault_addr == UINT64_C(0xdecafbad01234567) &&
	      fixture.fault_access == UINT32_C(0x76543210));
	CHECK(kwfex_guest_borrow_span_v1(
		      &borrow_context, TEST_FRAME_VA_P0 + 4095u, 1u,
		      frame_consume, &consumer) == 0);
	CHECK(fixture.resolve_calls == 1u && consumer.calls == 1u &&
	      consumer.bytes_consumed == 1u && consumer.mismatches == 0u);
	CHECK(fixture.fault_addr == UINT64_C(0xdecafbad01234567) &&
	      fixture.fault_access == UINT32_C(0x76543210));
	CHECK(fixture.resolve_addr[0] == TEST_FRAME_VA_P0 + 4095u &&
	      fixture.resolve_len[0] == 1u);

	consumer.next_guest_addr = TEST_FRAME_VA_P0 + 4089u;
	consumer.calls = 0u;
	consumer.bytes_consumed = 0u;
	consumer.mismatches = 0u;
	fixture.resolve_calls = 0u;
	CHECK(run_borrow_sequence(kwfex_guest_borrow_span_v1, &borrow_context,
				  frame_consume, &consumer,
				  TEST_FRAME_VA_P0 + 4089u, 4097u, 4096u) == 0);
	CHECK(fixture.resolve_calls == 2u && consumer.calls == 2u);
	CHECK(fixture.resolve_addr[0] == TEST_FRAME_VA_P0 + 4089u &&
	      fixture.resolve_len[0] == 7u);
	CHECK(fixture.resolve_addr[1] == TEST_FRAME_VA_P0 + 4096u &&
	      fixture.resolve_len[1] == 4090u);
	CHECK(consumer.bytes_consumed == 4097u && consumer.mismatches == 0u);
	CHECK(fixture.bytes_copied == 1u);
	CHECK(fixture.fault_addr == UINT64_C(0xdecafbad01234567) &&
	      fixture.fault_access == UINT32_C(0x76543210));
	for (i = 0; i < TEST_FRAME_POISON_SIZE; ++i) {
		CHECK(test_frame_storage[4096u + i] == 0xa5u);
		CHECK(fixture.frame1[4096u + i] == 0xa5u);
	}
	return 0;
}

int main(void)
{
	if (test_single_span_and_exact_boundaries() ||
	    test_probe_geometry_with_1024_17_and_4096_scratch() ||
	    test_user_ceiling_wrap_and_invalid_spans() ||
	    test_fault_state_preservation_and_adapter() ||
	    test_mid_subchunk_fault_discards_and_retries() ||
	    test_two_page_first_touch_matrix() ||
	    test_three_page_middle_first_touch_and_retry() ||
	    test_pte_u_compat_and_noncanonical_vectors() ||
	    test_mid_span_revocation_and_fresh_remap() ||
	    test_borrow_signature_and_zero_copy_sequences() ||
	    test_borrow_invalid_permission_and_demand_faults() ||
	    test_borrow_revocation_and_consumer_abort() ||
	    test_read_translation_matrix() ||
	    test_discontiguous_physical_frames_and_canaries())
		return 1;
	puts("KWFEX_GUEST_MEMORY_DEMAND_MATRIX_PASS");
	puts("KWFEX_GUEST_MEMORY_PTE_U_COMPAT_PASS");
	puts("KWFEX_GUEST_MEMORY_SMP_REVOKE_REMAP_MODEL_PASS");
	puts("KWFEX_GUEST_MEMORY_BORROW_V1_PASS");
	puts("KWFEX_GUEST_MEMORY_READ_TRANSLATION_MATRIX_PASS");
	puts("KWFEX_GUEST_MEMORY_V1_PASS");
	return 0;
}

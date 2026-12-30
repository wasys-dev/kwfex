/* SPDX-License-Identifier: MIT */
#include "kwfex_guest_memory_v1.h"

#include <stdio.h>
#include <string.h>

#define TEST_BASE UINT64_C(0x400000)
#define TEST_PAGE_COUNT 3u
#define TEST_MAX_READ (TEST_PAGE_COUNT * KWFEX_GUEST_MEMORY_PAGE_SIZE)
#define TEST_MULTI_PAGE_READ (2u * KWFEX_GUEST_MEMORY_PAGE_SIZE + 1u)

struct fake_guest {
	uint8_t pages[TEST_PAGE_COUNT][KWFEX_GUEST_MEMORY_PAGE_SIZE];
	uint32_t mapped_mask;
	uint64_t fail_at;
	uint32_t calls;
	uint64_t called_page[TEST_PAGE_COUNT + 1u];
	uint32_t called_offset[TEST_PAGE_COUNT + 1u];
	uint32_t called_length[TEST_PAGE_COUNT + 1u];
};

static int check_failed(unsigned int line, const char *expression)
{
	fprintf(stderr, "guest-memory test failed at line %u: %s\n", line,
		expression);
	return 1;
}

#define CHECK(expr) do { if (!(expr)) return check_failed(__LINE__, #expr); } while (0)

static void init_guest(struct fake_guest *guest)
{
	uint32_t page;
	uint32_t offset;

	memset(guest, 0, sizeof(*guest));
	guest->mapped_mask = (UINT32_C(1) << TEST_PAGE_COUNT) - 1u;
	guest->fail_at = UINT64_MAX;
	for (page = 0; page < TEST_PAGE_COUNT; ++page) {
		for (offset = 0; offset < KWFEX_GUEST_MEMORY_PAGE_SIZE; ++offset)
			guest->pages[page][offset] =
				(uint8_t)((page * 31u + offset) & 0xffu);
	}
}

static enum kwfex_guest_page_read_result_v1
fake_page_read(void *context, uint64_t page_base, uint32_t page_offset,
	       uint32_t length, uint8_t *destination, uint64_t *fault_addr)
{
	struct fake_guest *guest = (struct fake_guest *)context;
	uint64_t first = page_base + page_offset;
	uint64_t last = first + length - 1u;
	uint64_t index64;
	uint32_t index;
	uint32_t call = guest->calls++;
	uint32_t copied = length;

	if (call < TEST_PAGE_COUNT + 1u) {
		guest->called_page[call] = page_base;
		guest->called_offset[call] = page_offset;
		guest->called_length[call] = length;
	}
	if ((page_base & (KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u)) != 0 ||
	    page_offset >= KWFEX_GUEST_MEMORY_PAGE_SIZE || length == 0 ||
	    length > KWFEX_GUEST_MEMORY_PAGE_SIZE - page_offset)
		return (enum kwfex_guest_page_read_result_v1)99;
	if (page_base < TEST_BASE) {
		*fault_addr = first;
		return KWFEX_GUEST_PAGE_READ_FAULT_V1;
	}
	index64 = (page_base - TEST_BASE) / KWFEX_GUEST_MEMORY_PAGE_SIZE;
	if (index64 >= TEST_PAGE_COUNT) {
		*fault_addr = first;
		return KWFEX_GUEST_PAGE_READ_FAULT_V1;
	}
	index = (uint32_t)index64;
	if ((guest->mapped_mask & (UINT32_C(1) << index)) == 0) {
		*fault_addr = first;
		return KWFEX_GUEST_PAGE_READ_FAULT_V1;
	}
	if (guest->fail_at >= first && guest->fail_at <= last) {
		copied = (uint32_t)(guest->fail_at - first);
		if (copied != 0)
			memcpy(destination, &guest->pages[index][page_offset], copied);
		*fault_addr = guest->fail_at;
		return KWFEX_GUEST_PAGE_READ_FAULT_V1;
	}
	memcpy(destination, &guest->pages[index][page_offset], length);
	return KWFEX_GUEST_PAGE_READ_OK_V1;
}

static struct kwfex_guest_reader_v1 make_reader(struct fake_guest *guest)
{
	struct kwfex_guest_reader_v1 reader;
	reader.context = guest;
	reader.read_page = fake_page_read;
	return reader;
}

static int expect_bytes(const struct fake_guest *guest, uint64_t address,
			const uint8_t *actual, size_t length)
{
	size_t i;
	for (i = 0; i < length; ++i) {
		uint64_t at = address + (uint64_t)i;
		uint64_t page = (at - TEST_BASE) / KWFEX_GUEST_MEMORY_PAGE_SIZE;
		uint32_t offset =
			(uint32_t)((at - TEST_BASE) % KWFEX_GUEST_MEMORY_PAGE_SIZE);
		if (page >= TEST_PAGE_COUNT || actual[i] != guest->pages[page][offset])
			return 0;
	}
	return 1;
}

static int all_bytes_are(const uint8_t *buffer, size_t length, uint8_t value)
{
	size_t i;
	for (i = 0; i < length; ++i)
		if (buffer[i] != value)
			return 0;
	return 1;
}

static int test_single_page_and_exact_boundaries(void)
{
	struct fake_guest guest;
	struct kwfex_guest_reader_v1 reader;
	uint8_t destination[16];
	uint8_t scratch[16];
	uint64_t fault_addr;

	init_guest(&guest);
	reader = make_reader(&guest);
	memset(destination, 0xa5, sizeof(destination));
	memset(scratch, 0xcc, sizeof(scratch));
	CHECK(kwfex_guest_read_exact_v1(&reader, TEST_BASE + 7u, 5u,
					 destination, sizeof(destination), scratch,
					 sizeof(scratch), &fault_addr) ==
	      KWFEX_GUEST_READ_OK_V1);
	CHECK(expect_bytes(&guest, TEST_BASE + 7u, destination, 5u));
	CHECK(guest.calls == 1u);
	CHECK(guest.called_page[0] == TEST_BASE);
	CHECK(guest.called_offset[0] == 7u && guest.called_length[0] == 5u);
	CHECK(all_bytes_are(scratch, 5u, 0u));
	CHECK(all_bytes_are(scratch + 5u, sizeof(scratch) - 5u, 0xcc));

	guest.calls = 0;
	CHECK(kwfex_guest_read_exact_v1(&reader,
					 TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u,
					 1u, destination, sizeof(destination), scratch,
					 sizeof(scratch), &fault_addr) ==
	      KWFEX_GUEST_READ_OK_V1);
	CHECK(guest.calls == 1u && guest.called_offset[0] ==
	      KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u);
	CHECK(destination[0] == guest.pages[0][KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u]);

	guest.calls = 0;
	CHECK(kwfex_guest_read_exact_v1(&reader,
					 TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE,
					 1u, destination, sizeof(destination), scratch,
					 sizeof(scratch), &fault_addr) ==
	      KWFEX_GUEST_READ_OK_V1);
	CHECK(guest.calls == 1u && guest.called_page[0] ==
	      TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE);
	CHECK(guest.called_offset[0] == 0u);
	CHECK(destination[0] == guest.pages[1][0]);
	return 0;
}

static int test_two_and_multi_page_reads(void)
{
	struct fake_guest guest;
	struct kwfex_guest_reader_v1 reader;
	uint8_t destination[TEST_MAX_READ];
	uint8_t scratch[TEST_MAX_READ];
	uint64_t fault_addr;
	uint64_t start = TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE - 2u;

	init_guest(&guest);
	reader = make_reader(&guest);
	memset(destination, 0xa5, sizeof(destination));
	CHECK(kwfex_guest_read_exact_v1(&reader, start, 6u, destination,
					 sizeof(destination), scratch, sizeof(scratch),
					 &fault_addr) == KWFEX_GUEST_READ_OK_V1);
	CHECK(expect_bytes(&guest, start, destination, 6u));
	CHECK(guest.calls == 2u);
	CHECK(guest.called_page[0] == TEST_BASE);
	CHECK(guest.called_page[1] == TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE);
	CHECK(guest.called_offset[0] == KWFEX_GUEST_MEMORY_PAGE_SIZE - 2u);
	CHECK(guest.called_length[0] == 2u && guest.called_length[1] == 4u);

	guest.calls = 0;
	start = TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u;
	CHECK(kwfex_guest_read_exact_v1(&reader, start, 2u, destination,
					 sizeof(destination), scratch, sizeof(scratch),
					 &fault_addr) == KWFEX_GUEST_READ_OK_V1);
	CHECK(guest.calls == 2u && expect_bytes(&guest, start, destination, 2u));

	guest.calls = 0;
	start = TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u;
	CHECK(kwfex_guest_read_exact_v1(&reader, start, TEST_MULTI_PAGE_READ,
					 destination, sizeof(destination), scratch,
					 sizeof(scratch), &fault_addr) ==
	      KWFEX_GUEST_READ_OK_V1);
	CHECK(guest.calls == 3u);
	CHECK(guest.called_page[0] == TEST_BASE);
	CHECK(guest.called_page[1] == TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE);
	CHECK(guest.called_page[2] == TEST_BASE +
	      UINT64_C(2) * KWFEX_GUEST_MEMORY_PAGE_SIZE);
	CHECK(expect_bytes(&guest, start, destination, TEST_MULTI_PAGE_READ));
	return 0;
}

static int test_faults_are_exact_and_atomic(void)
{
	struct fake_guest guest;
	struct kwfex_guest_reader_v1 reader;
	uint8_t destination[TEST_MAX_READ];
	uint8_t scratch[TEST_MAX_READ];
	uint64_t fault_addr;
	uint64_t start = TEST_BASE + 10u;
	uint64_t faults[3] = {
		TEST_BASE + 11u,
		TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE + 3u,
		TEST_BASE + UINT64_C(2) * KWFEX_GUEST_MEMORY_PAGE_SIZE + 10u,
	};
	unsigned int which;

	for (which = 0; which < 3u; ++which) {
		init_guest(&guest);
		reader = make_reader(&guest);
		guest.fail_at = faults[which];
		memset(destination, 0xa5, sizeof(destination));
		memset(scratch, 0xcc, sizeof(scratch));
		fault_addr = UINT64_C(0xdeadbeef);
		CHECK(kwfex_guest_read_exact_v1(&reader,
						 start, TEST_MAX_READ - 10u,
						 destination, sizeof(destination),
						 scratch, sizeof(scratch),
						 &fault_addr) ==
		      KWFEX_GUEST_READ_GUEST_FAULT_V1);
		CHECK(fault_addr == faults[which]);
		CHECK(all_bytes_are(destination, sizeof(destination), 0xa5));
		CHECK(all_bytes_are(scratch, TEST_MAX_READ - 10u, 0u));
		CHECK(all_bytes_are(scratch + TEST_MAX_READ - 10u, 10u, 0xcc));
		CHECK(guest.calls == which + 1u);
	}

	init_guest(&guest);
	reader = make_reader(&guest);
	guest.mapped_mask &= ~(UINT32_C(1) << 1);
	memset(destination, 0xa5, sizeof(destination));
	CHECK(kwfex_guest_read_exact_v1(&reader,
					 TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u,
					 3u, destination, sizeof(destination), scratch,
					 sizeof(scratch), &fault_addr) ==
	      KWFEX_GUEST_READ_GUEST_FAULT_V1);
	CHECK(fault_addr == TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE);
	CHECK(all_bytes_are(destination, sizeof(destination), 0xa5));
	CHECK(all_bytes_are(scratch, 3u, 0u));
	CHECK(guest.calls == 2u);
	return 0;
}

static int test_empty_overflow_bounds_and_bad_callback(void)
{
	struct fake_guest guest;
	struct kwfex_guest_reader_v1 reader;
	uint8_t destination[32];
	uint8_t scratch[32];
	uint64_t fault_addr;

	CHECK(kwfex_guest_read_exact_v1(NULL, UINT64_MAX, 0u, NULL, 0u,
					 NULL, 0u, NULL) == KWFEX_GUEST_READ_OK_V1);
	init_guest(&guest);
	reader = make_reader(&guest);
	memset(destination, 0xa5, sizeof(destination));
	memset(scratch, 0xcc, sizeof(scratch));
	CHECK(kwfex_guest_read_exact_v1(&reader, UINT64_MAX - 8u, 16u,
					 destination, sizeof(destination), scratch,
					 sizeof(scratch), &fault_addr) ==
	      KWFEX_GUEST_READ_ADDR_OVERFLOW_V1);
	CHECK(guest.calls == 0u && all_bytes_are(destination, sizeof(destination), 0xa5));
	CHECK(all_bytes_are(scratch, sizeof(scratch), 0xcc));

	CHECK(kwfex_guest_read_exact_v1(
					 &reader, TEST_BASE,
					 KWFEX_GUEST_READ_MAX_BYTES_V1 + UINT32_C(1), destination,
					 sizeof(destination), scratch, sizeof(scratch),
					 &fault_addr) ==
	      KWFEX_GUEST_READ_BOUNDS_EXCEEDED_V1);
	CHECK(guest.calls == 0u && all_bytes_are(destination, sizeof(destination), 0xa5));
	CHECK(all_bytes_are(scratch, sizeof(scratch), 0xcc));

	CHECK(kwfex_guest_read_exact_v1(&reader, TEST_BASE, 4u, destination,
					 sizeof(destination), destination,
					 sizeof(destination), &fault_addr) ==
	      KWFEX_GUEST_READ_INVALID_ARGUMENT_V1);
	CHECK(guest.calls == 0u);

	CHECK(kwfex_guest_read_exact_v1(&reader, UINT64_MAX, 1u, destination,
					 sizeof(destination), scratch, sizeof(scratch),
					 &fault_addr) ==
	      KWFEX_GUEST_READ_ADDR_OVERFLOW_V1);
	CHECK(guest.calls == 0u);
	CHECK(kwfex_guest_read_exact_v1(&reader, UINT64_MAX - 1u, 1u,
					 destination, sizeof(destination), scratch,
					 sizeof(scratch), &fault_addr) ==
	      KWFEX_GUEST_READ_GUEST_FAULT_V1);
	CHECK(fault_addr == UINT64_MAX - 1u && guest.calls == 1u);

	reader.read_page = NULL;
	CHECK(kwfex_guest_read_exact_v1(&reader, TEST_BASE, 1u, destination,
					 sizeof(destination), scratch, sizeof(scratch),
					 &fault_addr) ==
	      KWFEX_GUEST_READ_INVALID_ARGUMENT_V1);
	return 0;
}

int main(void)
{
	if (test_single_page_and_exact_boundaries() ||
	    test_two_and_multi_page_reads() ||
	    test_faults_are_exact_and_atomic() ||
	    test_empty_overflow_bounds_and_bad_callback())
		return 1;
	puts("KWFEX_GUEST_MEMORY_V1_PASS");
	return 0;
}

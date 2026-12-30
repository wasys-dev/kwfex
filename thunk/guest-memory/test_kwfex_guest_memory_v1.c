/* SPDX-License-Identifier: MIT */
#include "kwfex_guest_memory_v1.h"

#include <stdio.h>
#include <string.h>

#define TEST_BASE UINT64_C(0x400000)
#define TEST_PAGE_COUNT 4u
#define TEST_HASH_OFFSET UINT64_C(1469598103934665603)
#define TEST_HASH_PRIME UINT64_C(1099511628211)
#define NO_FAIL UINT64_MAX

struct fake_guest {
	uint8_t pages[TEST_PAGE_COUNT][KWFEX_GUEST_MEMORY_PAGE_SIZE];
	uint32_t mapped_mask;
	uint64_t fail_at;
	uint64_t invalid_fault_at;
	int callback_error;
	uint32_t calls;
	uint64_t called_page[TEST_PAGE_COUNT + 1u];
	uint32_t called_offset[TEST_PAGE_COUNT + 1u];
	uint32_t called_length[TEST_PAGE_COUNT + 1u];
};

struct fake_sink {
	int active;
	uint64_t pending_hash;
	uint64_t published_hash;
	uint32_t begins;
	uint32_t consumes;
	uint32_t finishes;
	uint32_t aborts;
	uint32_t fail_consume_call;
	int fail_finish;
};

static int check_failed(unsigned int line, const char *expression)
{
	fprintf(stderr, "guest-memory test failed at line %u: %s\n", line,
		expression);
	return 1;
}

#define CHECK(expr) do { if (!(expr)) return check_failed(__LINE__, #expr); } while (0)

static uint64_t hash_bytes(uint64_t hash, const uint8_t *bytes, size_t length)
{
	size_t i;
	for (i = 0; i < length; ++i) {
		hash ^= bytes[i];
		hash *= TEST_HASH_PRIME;
	}
	return hash;
}

static uint8_t guest_byte(uint64_t address)
{
	uint64_t offset = address - TEST_BASE;
	uint64_t page = offset / KWFEX_GUEST_MEMORY_PAGE_SIZE;
	uint32_t in_page = (uint32_t)(offset % KWFEX_GUEST_MEMORY_PAGE_SIZE);
	return (uint8_t)((page * 31u + in_page) & 0xffu);
}

static uint64_t expected_hash(uint64_t address, uint32_t length)
{
	uint64_t hash = TEST_HASH_OFFSET;
	uint32_t i;
	for (i = 0; i < length; ++i) {
		uint8_t byte = guest_byte(address + i);
		hash = hash_bytes(hash, &byte, 1u);
	}
	return hash;
}

static void init_guest(struct fake_guest *guest)
{
	uint32_t page;
	uint32_t offset;
	memset(guest, 0, sizeof(*guest));
	guest->mapped_mask = (UINT32_C(1) << TEST_PAGE_COUNT) - 1u;
	guest->fail_at = NO_FAIL;
	guest->invalid_fault_at = NO_FAIL;
	for (page = 0; page < TEST_PAGE_COUNT; ++page)
		for (offset = 0; offset < KWFEX_GUEST_MEMORY_PAGE_SIZE; ++offset)
			guest->pages[page][offset] =
				(uint8_t)((page * 31u + offset) & 0xffu);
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
	if (guest->callback_error)
		return KWFEX_GUEST_PAGE_READ_ERROR_V1;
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
		*fault_addr = guest->invalid_fault_at == NO_FAIL ? guest->fail_at :
			guest->invalid_fault_at;
		return KWFEX_GUEST_PAGE_READ_FAULT_V1;
	}
	memcpy(destination, &guest->pages[index][page_offset], length);
	return KWFEX_GUEST_PAGE_READ_OK_V1;
}

static enum kwfex_guest_consume_result_v1
sink_begin(void *context, uint64_t guest_addr, uint32_t length)
{
	struct fake_sink *sink = (struct fake_sink *)context;
	(void)guest_addr;
	(void)length;
	if (sink->active)
		return KWFEX_GUEST_CONSUME_ERROR_V1;
	sink->active = 1;
	sink->pending_hash = TEST_HASH_OFFSET;
	sink->begins++;
	return KWFEX_GUEST_CONSUME_OK_V1;
}

static enum kwfex_guest_consume_result_v1
sink_consume(void *context, uint64_t guest_addr, const uint8_t *page_bytes,
	     uint32_t length)
{
	struct fake_sink *sink = (struct fake_sink *)context;
	uint32_t call = sink->consumes++;
	(void)guest_addr;
	if (!sink->active || sink->fail_consume_call == call)
		return KWFEX_GUEST_CONSUME_ERROR_V1;
	sink->pending_hash = hash_bytes(sink->pending_hash, page_bytes, length);
	return KWFEX_GUEST_CONSUME_OK_V1;
}

static enum kwfex_guest_consume_result_v1 sink_finish(void *context)
{
	struct fake_sink *sink = (struct fake_sink *)context;
	if (!sink->active || sink->fail_finish)
		return KWFEX_GUEST_CONSUME_ERROR_V1;
	sink->published_hash = sink->pending_hash;
	sink->active = 0;
	sink->finishes++;
	return KWFEX_GUEST_CONSUME_OK_V1;
}

static void sink_abort(void *context)
{
	struct fake_sink *sink = (struct fake_sink *)context;
	sink->active = 0;
	sink->pending_hash = 0;
	sink->aborts++;
}

static struct kwfex_guest_reader_v1 make_reader(struct fake_guest *guest)
{
	struct kwfex_guest_reader_v1 reader = { guest, fake_page_read };
	return reader;
}

static struct kwfex_guest_stream_sink_v1 make_sink(struct fake_sink *sink)
{
	struct kwfex_guest_stream_sink_v1 callbacks = {
		sink, sink_begin, sink_consume, sink_finish, sink_abort
	};
	return callbacks;
}

static void init_sink(struct fake_sink *sink)
{
	memset(sink, 0, sizeof(*sink));
	sink->published_hash = UINT64_C(0xfeedface12345678);
	sink->fail_consume_call = UINT32_MAX;
}

static int test_single_page_and_exact_boundaries(void)
{
	struct fake_guest guest;
	struct fake_sink consumer;
	struct kwfex_guest_reader_v1 reader;
	struct kwfex_guest_stream_sink_v1 sink;
	uint8_t scratch[KWFEX_GUEST_MEMORY_PAGE_SIZE];
	uint64_t fault_addr;
	uint64_t address = TEST_BASE + 7u;

	init_guest(&guest);
	init_sink(&consumer);
	reader = make_reader(&guest);
	sink = make_sink(&consumer);
	memset(scratch, 0xcc, sizeof(scratch));
	CHECK(kwfex_guest_read_stream_v1(&reader, address, 5u, scratch,
						 sizeof(scratch), &sink, &fault_addr) ==
	      KWFEX_GUEST_READ_OK_V1);
	CHECK(consumer.published_hash == expected_hash(address, 5u));
	CHECK(guest.calls == 1u && guest.called_page[0] == TEST_BASE);
	CHECK(guest.called_offset[0] == 7u && guest.called_length[0] == 5u);
	CHECK(consumer.begins == 1u && consumer.consumes == 1u &&
	      consumer.finishes == 1u && consumer.aborts == 0u);
	CHECK(!consumer.active);

	guest.calls = 0;
	init_sink(&consumer);
	address = TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u;
	CHECK(kwfex_guest_read_stream_v1(&reader, address, 1u, scratch,
						 sizeof(scratch), &sink, &fault_addr) ==
	      KWFEX_GUEST_READ_OK_V1);
	CHECK(guest.calls == 1u && guest.called_offset[0] ==
	      KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u);
	CHECK(consumer.published_hash == expected_hash(address, 1u));

	guest.calls = 0;
	init_sink(&consumer);
	address = TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE;
	CHECK(kwfex_guest_read_stream_v1(&reader, address, 1u, scratch,
						 sizeof(scratch), &sink, &fault_addr) ==
	      KWFEX_GUEST_READ_OK_V1);
	CHECK(guest.calls == 1u && guest.called_page[0] == address);
	CHECK(guest.called_offset[0] == 0u);
	CHECK(consumer.published_hash == expected_hash(address, 1u));
	return 0;
}

static int test_two_and_multi_page_streaming(void)
{
	struct fake_guest guest;
	struct fake_sink consumer;
	struct kwfex_guest_reader_v1 reader;
	struct kwfex_guest_stream_sink_v1 sink;
	uint8_t scratch[KWFEX_GUEST_MEMORY_PAGE_SIZE];
	uint64_t fault_addr;
	uint64_t start = TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE - 2u;

	init_guest(&guest);
	init_sink(&consumer);
	reader = make_reader(&guest);
	sink = make_sink(&consumer);
	CHECK(kwfex_guest_read_stream_v1(&reader, start, 6u, scratch,
						 sizeof(scratch), &sink, &fault_addr) ==
	      KWFEX_GUEST_READ_OK_V1);
	CHECK(consumer.published_hash == expected_hash(start, 6u));
	CHECK(guest.calls == 2u && consumer.consumes == 2u);
	CHECK(guest.called_page[0] == TEST_BASE);
	CHECK(guest.called_page[1] == TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE);
	CHECK(guest.called_offset[0] == KWFEX_GUEST_MEMORY_PAGE_SIZE - 2u);
	CHECK(guest.called_length[0] == 2u && guest.called_length[1] == 4u);

	guest.calls = 0;
	init_sink(&consumer);
	start = TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u;
	CHECK(kwfex_guest_read_stream_v1(&reader, start,
						 2u * KWFEX_GUEST_MEMORY_PAGE_SIZE + 1u,
						 scratch, sizeof(scratch), &sink,
						 &fault_addr) == KWFEX_GUEST_READ_OK_V1);
	CHECK(guest.calls == 3u && consumer.consumes == 3u);
	CHECK(guest.called_length[0] == 1u);
	CHECK(guest.called_length[1] == KWFEX_GUEST_MEMORY_PAGE_SIZE);
	CHECK(guest.called_length[2] == 1u);
	CHECK(consumer.published_hash ==
	      expected_hash(start, 2u * KWFEX_GUEST_MEMORY_PAGE_SIZE + 1u));
	CHECK(sizeof(scratch) == KWFEX_GUEST_MEMORY_PAGE_SIZE);
	return 0;
}

static int test_faults_abort_all_prior_spans(void)
{
	struct fake_guest guest;
	struct fake_sink consumer;
	struct kwfex_guest_reader_v1 reader;
	struct kwfex_guest_stream_sink_v1 sink;
	uint8_t scratch[KWFEX_GUEST_MEMORY_PAGE_SIZE];
	uint64_t fault_addr;
	uint64_t start = TEST_BASE + 8u;
	uint64_t faults[3] = {
		TEST_BASE + 9u,
		TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE + 3u,
		TEST_BASE + 2u * KWFEX_GUEST_MEMORY_PAGE_SIZE + 5u,
	};
	unsigned int which;

	for (which = 0; which < 3u; ++which) {
		init_guest(&guest);
		init_sink(&consumer);
		reader = make_reader(&guest);
		sink = make_sink(&consumer);
		guest.fail_at = faults[which];
		consumer.published_hash = UINT64_C(0xfeedface12345678);
		fault_addr = UINT64_C(0xdeadbeef);
		CHECK(kwfex_guest_read_stream_v1(&reader, start,
						 2u * KWFEX_GUEST_MEMORY_PAGE_SIZE,
						 scratch, sizeof(scratch), &sink,
						 &fault_addr) == KWFEX_GUEST_READ_GUEST_FAULT_V1);
		CHECK(fault_addr == faults[which]);
		CHECK(consumer.published_hash == UINT64_C(0xfeedface12345678));
		CHECK(!consumer.active && consumer.aborts == 1u &&
		      consumer.finishes == 0u);
		CHECK(consumer.consumes == which);
		CHECK(guest.calls == which + 1u);
		CHECK(scratch[0] == 0u && scratch[KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u] == 0u);
	}

	init_guest(&guest);
	init_sink(&consumer);
	reader = make_reader(&guest);
	sink = make_sink(&consumer);
	guest.mapped_mask &= ~(UINT32_C(1) << 1);
	CHECK(kwfex_guest_read_stream_v1(&reader,
						 TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u,
						 3u, scratch, sizeof(scratch), &sink,
						 &fault_addr) == KWFEX_GUEST_READ_GUEST_FAULT_V1);
	CHECK(fault_addr == TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE);
	CHECK(consumer.published_hash == UINT64_C(0xfeedface12345678));
	CHECK(consumer.aborts == 1u && consumer.consumes == 1u);
	return 0;
}

static int test_callback_consumer_and_finish_fail_closed(void)
{
	struct fake_guest guest;
	struct fake_sink consumer;
	struct kwfex_guest_reader_v1 reader;
	struct kwfex_guest_stream_sink_v1 sink;
	uint8_t scratch[KWFEX_GUEST_MEMORY_PAGE_SIZE];
	uint64_t fault_addr;
	uint64_t address = TEST_BASE + KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u;

	init_guest(&guest);
	init_sink(&consumer);
	reader = make_reader(&guest);
	sink = make_sink(&consumer);
	guest.fail_at = address;
	guest.invalid_fault_at = address + 2u;
	CHECK(kwfex_guest_read_stream_v1(&reader, address, 2u, scratch,
						 sizeof(scratch), &sink, &fault_addr) ==
	      KWFEX_GUEST_READ_CALLBACK_ERROR_V1);
	CHECK(consumer.aborts == 1u && consumer.published_hash ==
	      UINT64_C(0xfeedface12345678));

	init_guest(&guest);
	init_sink(&consumer);
	reader = make_reader(&guest);
	sink = make_sink(&consumer);
	guest.callback_error = 1;
	CHECK(kwfex_guest_read_stream_v1(&reader, address, 2u, scratch,
						 sizeof(scratch), &sink, &fault_addr) ==
	      KWFEX_GUEST_READ_CALLBACK_ERROR_V1);
	CHECK(consumer.aborts == 1u && consumer.consumes == 0u);

	init_guest(&guest);
	init_sink(&consumer);
	reader = make_reader(&guest);
	sink = make_sink(&consumer);
	consumer.fail_consume_call = 0u;
	CHECK(kwfex_guest_read_stream_v1(&reader, address, 2u, scratch,
						 sizeof(scratch), &sink, &fault_addr) ==
	      KWFEX_GUEST_READ_CONSUMER_ERROR_V1);
	CHECK(consumer.aborts == 1u && consumer.finishes == 0u);
	CHECK(consumer.published_hash == UINT64_C(0xfeedface12345678));

	init_guest(&guest);
	init_sink(&consumer);
	reader = make_reader(&guest);
	sink = make_sink(&consumer);
	consumer.fail_finish = 1;
	CHECK(kwfex_guest_read_stream_v1(&reader, address, 2u, scratch,
						 sizeof(scratch), &sink, &fault_addr) ==
	      KWFEX_GUEST_READ_CONSUMER_ERROR_V1);
	CHECK(consumer.aborts == 1u && consumer.published_hash ==
	      UINT64_C(0xfeedface12345678));
	return 0;
}

static int test_zero_wrap_cap_and_invalid_arguments(void)
{
	struct fake_guest guest;
	struct fake_sink consumer;
	struct kwfex_guest_reader_v1 reader;
	struct kwfex_guest_stream_sink_v1 sink;
	uint8_t scratch[KWFEX_GUEST_MEMORY_PAGE_SIZE];
	uint64_t fault_addr;

	CHECK(kwfex_guest_read_stream_v1(NULL, UINT64_MAX, 0u, NULL, 0u,
						 NULL, NULL) == KWFEX_GUEST_READ_OK_V1);
	init_guest(&guest);
	init_sink(&consumer);
	reader = make_reader(&guest);
	sink = make_sink(&consumer);
	CHECK(kwfex_guest_read_stream_v1(&reader, UINT64_MAX - 8u, 16u,
						 scratch, sizeof(scratch), &sink,
						 &fault_addr) ==
	      KWFEX_GUEST_READ_ADDR_OVERFLOW_V1);
	CHECK(consumer.begins == 0u && guest.calls == 0u);
	CHECK(kwfex_guest_read_stream_v1(&reader, UINT64_MAX, 1u, scratch,
						 sizeof(scratch), &sink, &fault_addr) ==
	      KWFEX_GUEST_READ_ADDR_OVERFLOW_V1);
	CHECK(kwfex_guest_read_stream_v1(&reader, TEST_BASE,
						 KWFEX_GUEST_READ_MAX_BYTES_V1 + 1u,
						 scratch, sizeof(scratch), &sink,
						 &fault_addr) ==
	      KWFEX_GUEST_READ_BOUNDS_EXCEEDED_V1);
	CHECK(kwfex_guest_read_stream_v1(&reader, TEST_BASE, 1u, scratch,
						 KWFEX_GUEST_MEMORY_PAGE_SIZE - 1u,
						 &sink, &fault_addr) ==
	      KWFEX_GUEST_READ_BOUNDS_EXCEEDED_V1);
	CHECK(kwfex_guest_read_stream_v1(&reader, TEST_BASE, 1u, scratch,
						 sizeof(scratch), NULL, &fault_addr) ==
	      KWFEX_GUEST_READ_INVALID_ARGUMENT_V1);
	CHECK(kwfex_guest_read_stream_v1(&reader, TEST_BASE, 1u, scratch,
						 sizeof(scratch), &sink, NULL) ==
	      KWFEX_GUEST_READ_INVALID_ARGUMENT_V1);
	CHECK(consumer.begins == 0u && guest.calls == 0u);
	return 0;
}

int main(void)
{
	if (test_single_page_and_exact_boundaries() ||
	    test_two_and_multi_page_streaming() ||
	    test_faults_abort_all_prior_spans() ||
	    test_callback_consumer_and_finish_fail_closed() ||
	    test_zero_wrap_cap_and_invalid_arguments())
		return 1;
	puts("KWFEX_GUEST_MEMORY_V1_PASS");
	return 0;
}

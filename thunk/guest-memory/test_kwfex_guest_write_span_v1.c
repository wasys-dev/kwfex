/* SPDX-License-Identifier: MIT */
#include "kwfex_guest_write_span_v1.h"

#include <stdio.h>
#include <string.h>

#define WRITE_TEST_BASE UINT64_C(0x800000)
#define WRITE_TEST_FRAME_COUNT 4u
#define WRITE_TEST_CANARY_SIZE 16u
#define WRITE_TEST_MAX_MAPS 8u
#define WRITE_TEST_MAX_RESOLVES 32u
#define WRITE_TEST_NO_REVOKE UINT32_MAX

static uint8_t write_test_frames[
	WRITE_TEST_FRAME_COUNT * (4096u + WRITE_TEST_CANARY_SIZE)];

struct write_mapping {
	uint64_t page_va;
	uint8_t *frame;
	int present;
	int user;
	int writable;
};

struct mock_guest_memory {
	uint64_t fault_addr;
	uint32_t fault_access;
	uint32_t fault_state_save_calls;
	uint32_t fault_state_restore_calls;
	int fault_state_save_fails;
	struct write_mapping mappings[WRITE_TEST_MAX_MAPS];
	uint32_t mapping_count;
	uint32_t resolve_calls;
	uint64_t resolve_addr[WRITE_TEST_MAX_RESOLVES];
	uint32_t resolve_len[WRITE_TEST_MAX_RESOLVES];
};

struct mock_output_writer {
	struct mock_guest_memory *memory;
	uint8_t next_byte;
	uint32_t max_per_call;
	uint32_t calls;
	uint32_t revoke_on_call;
	uint64_t revoke_page;
	int revoke_action;
	int return_status;
};

static int check_failed(unsigned int line, const char *expression)
{
	fprintf(stderr, "guest-write-span test failed at line %u: %s\n", line,
		expression);
	return 1;
}

#define CHECK(expr) do { if (!(expr)) return check_failed(__LINE__, #expr); } while (0)

static uint8_t *frame_at(uint32_t index)
{
	return write_test_frames + index * (4096u + WRITE_TEST_CANARY_SIZE);
}

static void reset_frames(void)
{
	uint32_t frame;
	uint32_t offset;

	for (frame = 0; frame < WRITE_TEST_FRAME_COUNT; ++frame) {
		uint8_t *bytes = frame_at(frame);
		for (offset = 0; offset < 4096u; ++offset)
			bytes[offset] = (uint8_t)(0x31u + frame * 19u + offset * 3u);
		memset(bytes + 4096u, 0xa5, WRITE_TEST_CANARY_SIZE);
	}
}

static void reset_memory(struct mock_guest_memory *memory)
{
	memset(memory, 0, sizeof(*memory));
	memory->fault_addr = UINT64_C(0xdecafbad76543210);
	memory->fault_access = UINT32_C(0x13579bdf);
}

static void map_page(struct mock_guest_memory *memory, uint64_t page_va,
		     uint8_t *frame, int present, int user, int writable)
{
	uint32_t i;

	page_va &= ~(KWFEX_GUEST_WRITE_PAGE_SIZE_V1 - 1u);
	for (i = 0; i < memory->mapping_count; ++i) {
		if (memory->mappings[i].page_va == page_va) {
			memory->mappings[i].frame = frame;
			memory->mappings[i].present = present;
			memory->mappings[i].user = user;
			memory->mappings[i].writable = writable;
			return;
		}
	}
	if (memory->mapping_count < WRITE_TEST_MAX_MAPS) {
		struct write_mapping *mapping =
			&memory->mappings[memory->mapping_count++];
		mapping->page_va = page_va;
		mapping->frame = frame;
		mapping->present = present;
		mapping->user = user;
		mapping->writable = writable;
	}
}

static struct write_mapping *find_mapping(struct mock_guest_memory *memory,
						  uint64_t guest_addr)
{
	uint64_t page_va = guest_addr & ~(KWFEX_GUEST_WRITE_PAGE_SIZE_V1 - 1u);
	uint32_t i;

	for (i = 0; i < memory->mapping_count; ++i) {
		if (memory->mappings[i].page_va == page_va)
			return &memory->mappings[i];
	}
	return NULL;
}

static int resolve_writable(void *context, uint64_t guest_addr,
			    uint32_t length, uint8_t **host_span)
{
	struct mock_guest_memory *memory = (struct mock_guest_memory *)context;
	struct write_mapping *mapping;
	uint64_t page_offset = guest_addr &
		(KWFEX_GUEST_WRITE_PAGE_SIZE_V1 - 1u);
	uint64_t old_fault_addr = memory->fault_addr;
	uint32_t old_fault_access = memory->fault_access;
	uint32_t call = memory->resolve_calls++;

	if (call < WRITE_TEST_MAX_RESOLVES) {
		memory->resolve_addr[call] = guest_addr;
		memory->resolve_len[call] = length;
	}
	if (!host_span || length == 0u ||
	    (uint64_t)length > KWFEX_GUEST_WRITE_PAGE_SIZE_V1 - page_offset)
		return 1;
	mapping = find_mapping(memory, guest_addr);
	if (!mapping || !mapping->present || !mapping->user ||
	    !mapping->writable || !mapping->frame) {
		/* Model a write fault, then preserve CPU fault fields bit-for-bit. */
		memory->fault_addr = guest_addr;
		memory->fault_access = 1u;
		memory->fault_addr = old_fault_addr;
		memory->fault_access = old_fault_access;
		return 1;
	}
	*host_span = mapping->frame + page_offset;
	return 0;
}

static int save_fault_state(void *context, uint64_t *fault_addr,
			    uint32_t *fault_access)
{
	struct mock_guest_memory *memory = (struct mock_guest_memory *)context;

	++memory->fault_state_save_calls;
	if (!fault_addr || !fault_access || memory->fault_state_save_fails)
		return 1;
	*fault_addr = memory->fault_addr;
	*fault_access = memory->fault_access;
	return 0;
}

static void restore_fault_state(void *context, uint64_t fault_addr,
				uint32_t fault_access)
{
	struct mock_guest_memory *memory = (struct mock_guest_memory *)context;

	++memory->fault_state_restore_calls;
	memory->fault_addr = fault_addr;
	memory->fault_access = fault_access;
}

static int consume_output(void *context, uint8_t *host_span,
			  uint32_t span_len, uint32_t *committed)
{
	struct mock_output_writer *writer = (struct mock_output_writer *)context;
	uint32_t call = writer->calls++;
	uint32_t amount = span_len;
	uint32_t i;

	if (!host_span || !committed)
		return 1;
	if (writer->max_per_call < amount)
		amount = writer->max_per_call;
	for (i = 0; i < amount; ++i)
		host_span[i] = (uint8_t)(writer->next_byte + i);
	writer->next_byte = (uint8_t)(writer->next_byte + amount);
	*committed = amount;
	if (writer->revoke_action != 0 && call == writer->revoke_on_call) {
		struct write_mapping *mapping =
			find_mapping(writer->memory, writer->revoke_page);
		if (mapping) {
			if (writer->revoke_action == 1)
				mapping->writable = 0; /* mprotect(PROT_READ) */
			else if (writer->revoke_action == 2)
				mapping->present = 0; /* munmap */
		}
	}
	return writer->return_status;
}

static void setup_writer(struct mock_output_writer *writer,
			 struct mock_guest_memory *memory)
{
	memset(writer, 0, sizeof(*writer));
	writer->memory = memory;
	writer->next_byte = 0x90u;
	writer->max_per_call = UINT32_MAX;
	writer->revoke_on_call = WRITE_TEST_NO_REVOKE;
}

static struct kwfex_guest_write_context_v1 make_write_context(
	struct mock_guest_memory *memory, uint32_t compat_mode)
{
	struct kwfex_guest_write_context_v1 context;
	context.resolver_context = memory;
	context.resolve_writable = resolve_writable;
	context.compat_mode = compat_mode;
	return context;
}

static struct kwfex_guest_write_preflight_context_v1 make_preflight_context(
	const struct kwfex_guest_write_context_v1 *writer,
	struct mock_guest_memory *memory)
{
	struct kwfex_guest_write_preflight_context_v1 context;
	context.writer = writer;
	context.fault_context = memory;
	context.save_fault_state = save_fault_state;
	context.restore_fault_state = restore_fault_state;
	return context;
}

static enum kwfex_guest_write_span_result_v1 write_stream(
	const struct kwfex_guest_write_context_v1 *context, uint64_t guest_addr,
	uint64_t length, struct mock_output_writer *writer,
	uint32_t max_chunk, uint64_t *committed_total)
{
	uint64_t current = guest_addr;
	uint64_t remaining = length;

	*committed_total = 0u;
	while (remaining != 0u) {
		uint64_t page_remaining = KWFEX_GUEST_WRITE_PAGE_SIZE_V1 -
			(current & (KWFEX_GUEST_WRITE_PAGE_SIZE_V1 - 1u));
		uint32_t step = remaining < page_remaining ?
			(uint32_t)remaining : (uint32_t)page_remaining;
		uint32_t written = 0u;
		enum kwfex_guest_write_span_result_v1 result;

		if (step > max_chunk)
			step = max_chunk;
		result = kwfex_guest_write_span_checked_v1(
			context, current, step, consume_output, writer, &written);
		*committed_total += written;
		if (result != KWFEX_GUEST_WRITE_OK_V1)
			return result;
		current += written;
		remaining -= written;
		if (written != step)
			return KWFEX_GUEST_WRITE_OK_V1;
	}
	return KWFEX_GUEST_WRITE_OK_V1;
}

static int test_single_page_validation_and_exact_commit(void)
{
	struct mock_guest_memory memory;
	struct mock_output_writer output;
	struct kwfex_guest_write_context_v1 context;
	uint8_t before[16];
	uint32_t written;
	uint64_t old_fault_addr;
	uint32_t old_fault_access;
	uint32_t i;

	reset_frames();
	reset_memory(&memory);
	map_page(&memory, KWFEX_GUEST_WRITE_USER_LIMIT_V1 - 4096u,
		 frame_at(0u), 1, 1, 1);
	context = make_write_context(&memory, 0u);
	setup_writer(&output, &memory);
	output.next_byte = 0x40u;
	old_fault_addr = memory.fault_addr;
	old_fault_access = memory.fault_access;
	written = 99u;
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, UINT64_C(0x00007fffffffffff), 1u,
		      consume_output, &output, &written) == KWFEX_GUEST_WRITE_OK_V1);
	CHECK(written == 1u && frame_at(0u)[4095] == 0x40u);
	CHECK(memory.resolve_calls == 1u && output.calls == 1u);
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, UINT64_C(0x00007fffffffffff), 2u,
		      consume_output, &output, &written) ==
	      KWFEX_GUEST_WRITE_NOT_USER_ADDRESS_V1);
	CHECK(written == 0u && memory.resolve_calls == 1u && output.calls == 1u);
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, WRITE_TEST_BASE + 4095u, 2u,
		      consume_output, &output, &written) ==
	      KWFEX_GUEST_WRITE_BOUNDS_EXCEEDED_V1);
	CHECK(written == 0u && memory.resolve_calls == 1u && output.calls == 1u);
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, UINT64_C(0x0000800000000000), 1u,
		      consume_output, &output, &written) ==
	      KWFEX_GUEST_WRITE_NOT_USER_ADDRESS_V1);
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, UINT64_C(0xffff800000000000), 1u,
		      consume_output, &output, &written) ==
	      KWFEX_GUEST_WRITE_NOT_USER_ADDRESS_V1);
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, UINT64_MAX, 1u, consume_output, &output, &written) ==
	      KWFEX_GUEST_WRITE_ADDR_OVERFLOW_V1);
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, WRITE_TEST_BASE, 0u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_INVALID_ARGUMENT_V1);
	CHECK(written == 0u && memory.resolve_calls == 1u && output.calls == 1u);
	CHECK(memory.fault_addr == old_fault_addr &&
	      memory.fault_access == old_fault_access);

	/* Compat is rejected before resolving a writable host slice. */
	context.compat_mode = 1u;
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, UINT64_C(0x00007fffffffffff), 1u,
		      consume_output, &output, &written) ==
	      KWFEX_GUEST_WRITE_INVALID_ARGUMENT_V1);
	CHECK(written == 0u && memory.resolve_calls == 1u && output.calls == 1u);
	CHECK(memory.fault_addr == old_fault_addr &&
	      memory.fault_access == old_fault_access);

	/* A single borrow commits exactly zero or its reported prefix, once. */
	context.compat_mode = 0u;
	map_page(&memory, WRITE_TEST_BASE, frame_at(1u), 1, 1, 1);
	memcpy(before, frame_at(1u) + 32u, sizeof(before));
	output.max_per_call = 0u;
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, WRITE_TEST_BASE + 32u, 8u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_OK_V1);
	CHECK(written == 0u && memcmp(before, frame_at(1u) + 32u,
				      sizeof(before)) == 0);
	output.max_per_call = 3u;
	output.next_byte = 0xa0u;
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, WRITE_TEST_BASE + 32u, 8u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_OK_V1);
	CHECK(written == 3u && frame_at(1u)[32] == 0xa0u &&
	      frame_at(1u)[33] == 0xa1u && frame_at(1u)[34] == 0xa2u);
	CHECK(memcmp(before + 3u, frame_at(1u) + 35u,
		     sizeof(before) - 3u) == 0);
	output.max_per_call = 2u;
	output.next_byte = 0xb0u;
	output.return_status = 1;
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, WRITE_TEST_BASE + 35u, 8u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_CONSUMER_ABORT_V1);
	CHECK(written == 2u && frame_at(1u)[35] == 0xb0u &&
	      frame_at(1u)[36] == 0xb1u);
	CHECK(memory.fault_addr == old_fault_addr &&
	      memory.fault_access == old_fault_access);
	for (i = 0; i < WRITE_TEST_CANARY_SIZE; ++i)
		CHECK(write_test_frames[4096u + i] == 0xa5u);
	return 0;
}

static int test_cow_read_only_reject_and_retry(void)
{
	struct mock_guest_memory memory;
	struct mock_output_writer output;
	struct kwfex_guest_write_context_v1 context;
	uint8_t shared_before[4096];
	uint32_t written;
	uint64_t old_fault_addr;
	uint32_t old_fault_access;
	uint32_t i;

	reset_frames();
	reset_memory(&memory);
	map_page(&memory, WRITE_TEST_BASE, frame_at(1u), 1, 1, 0);
	context = make_write_context(&memory, 0u);
	setup_writer(&output, &memory);
	output.next_byte = 0xd0u;
	memcpy(shared_before, frame_at(1u), sizeof(shared_before));
	old_fault_addr = memory.fault_addr;
	old_fault_access = memory.fault_access;
	map_page(&memory, WRITE_TEST_BASE, frame_at(1u), 0, 1, 1);
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, WRITE_TEST_BASE + 17u, 8u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_GUEST_FAULT_V1);
	CHECK(written == 0u && output.calls == 0u);
	map_page(&memory, WRITE_TEST_BASE, frame_at(1u), 1, 0, 1);
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, WRITE_TEST_BASE + 17u, 8u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_GUEST_FAULT_V1);
	CHECK(written == 0u && output.calls == 0u);
	map_page(&memory, WRITE_TEST_BASE, frame_at(1u), 1, 1, 0);
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, WRITE_TEST_BASE + 17u, 8u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_GUEST_FAULT_V1);
	CHECK(written == 0u && output.calls == 0u);
	CHECK(memcmp(shared_before, frame_at(1u), sizeof(shared_before)) == 0);
	CHECK(memory.fault_addr == old_fault_addr &&
	      memory.fault_access == old_fault_access);

	/* Model Linux COW: retry resolves a new writable private frame. */
	memcpy(frame_at(2u), frame_at(1u), 4096u);
	map_page(&memory, WRITE_TEST_BASE, frame_at(2u), 1, 1, 1);
	CHECK(kwfex_guest_write_span_checked_v1(
		      &context, WRITE_TEST_BASE + 17u, 8u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_OK_V1);
	CHECK(written == 8u && output.calls == 1u);
	for (i = 0; i < 8u; ++i)
		CHECK(frame_at(2u)[17u + i] == (uint8_t)(0xd0u + i));
	CHECK(memcmp(shared_before, frame_at(1u), sizeof(shared_before)) == 0);
	CHECK(memory.fault_addr == old_fault_addr &&
	      memory.fault_access == old_fault_access);
	return 0;
}

static int test_stream_partial_commit_and_resume(void)
{
	struct mock_guest_memory memory;
	struct mock_output_writer output;
	struct kwfex_guest_write_context_v1 context;
	uint8_t page2_before[4096];
	uint8_t committed_prefix[4103];
	uint64_t start = WRITE_TEST_BASE + 4089u;
	uint64_t committed;
	uint64_t resumed;
	uint64_t old_fault_addr;
	uint32_t old_fault_access;
	uint32_t i;

	reset_frames();
	reset_memory(&memory);
	map_page(&memory, WRITE_TEST_BASE, frame_at(0u), 1, 1, 1);
	map_page(&memory, WRITE_TEST_BASE + 4096u, frame_at(1u), 1, 1, 1);
	map_page(&memory, WRITE_TEST_BASE + 8192u, frame_at(2u), 1, 1, 0);
	context = make_write_context(&memory, 0u);
	setup_writer(&output, &memory);
	output.next_byte = 0x20u;
	memcpy(page2_before, frame_at(2u), sizeof(page2_before));
	old_fault_addr = memory.fault_addr;
	old_fault_access = memory.fault_access;
	CHECK(write_stream(&context, start, 8192u, &output, 4096u,
			   &committed) == KWFEX_GUEST_WRITE_GUEST_FAULT_V1);
	CHECK(committed == 4103u && output.calls == 2u);
	CHECK(memory.resolve_calls == 3u);
	CHECK(memcmp(page2_before, frame_at(2u), sizeof(page2_before)) == 0);
	CHECK(memory.fault_addr == old_fault_addr &&
	      memory.fault_access == old_fault_access);
	for (i = 0; i < 7u; ++i)
		CHECK(frame_at(0u)[4089u + i] == (uint8_t)(0x20u + i));
	for (i = 0; i < 4096u; ++i)
		CHECK(frame_at(1u)[i] == (uint8_t)(0x27u + i));
	memcpy(committed_prefix, frame_at(0u) + 4089u, 7u);
	memcpy(committed_prefix + 7u, frame_at(1u), 4096u);

	/* Resume at the exact committed offset; do not replay prior output. */
	map_page(&memory, WRITE_TEST_BASE + 8192u, frame_at(2u), 1, 1, 1);
	resumed = 0u;
	CHECK(write_stream(&context, start + committed, 8192u - committed,
			   &output, 4096u, &resumed) == KWFEX_GUEST_WRITE_OK_V1);
	CHECK(resumed == 4089u && committed + resumed == 8192u);
	CHECK(output.calls == 3u && memory.resolve_calls == 4u);
	CHECK(memcmp(committed_prefix, frame_at(0u) + 4089u, 7u) == 0);
	CHECK(memcmp(committed_prefix + 7u, frame_at(1u), 4096u) == 0);
	for (i = 0; i < 4089u; ++i)
		CHECK(frame_at(2u)[i] == (uint8_t)(0x20u + 4103u + i));
	CHECK(memcmp(page2_before + 4089u, frame_at(2u) + 4089u,
		     4096u - 4089u) == 0);
	for (i = 0; i < WRITE_TEST_CANARY_SIZE; ++i) {
		CHECK(frame_at(0u)[4096u + i] == 0xa5u);
		CHECK(frame_at(1u)[4096u + i] == 0xa5u);
		CHECK(frame_at(2u)[4096u + i] == 0xa5u);
	}
	return 0;
}

static int test_mid_span_revocation_and_fresh_resolution(void)
{
	int action;

	for (action = 1; action <= 2; ++action) {
		struct mock_guest_memory memory;
		struct mock_output_writer output;
		struct kwfex_guest_write_context_v1 context;
		uint8_t tail_before[1024];
		uint64_t committed;
		uint64_t resumed;
		uint64_t old_fault_addr;
		uint32_t old_fault_access;
		uint8_t *resume_frame;

		reset_frames();
		reset_memory(&memory);
		map_page(&memory, WRITE_TEST_BASE, frame_at(0u), 1, 1, 1);
		context = make_write_context(&memory, 0u);
		setup_writer(&output, &memory);
		output.next_byte = 0x50u;
		output.revoke_on_call = 0u;
		output.revoke_page = WRITE_TEST_BASE;
		output.revoke_action = action;
		memcpy(tail_before, frame_at(0u) + 1024u, sizeof(tail_before));
		old_fault_addr = memory.fault_addr;
		old_fault_access = memory.fault_access;
		CHECK(write_stream(&context, WRITE_TEST_BASE, 2048u, &output,
				   1024u, &committed) ==
		      KWFEX_GUEST_WRITE_GUEST_FAULT_V1);
		CHECK(committed == 1024u && output.calls == 1u);
		CHECK(memory.resolve_calls == 2u &&
		      memory.resolve_addr[1] == WRITE_TEST_BASE + 1024u);
		CHECK(memcmp(tail_before, frame_at(0u) + 1024u,
			     sizeof(tail_before)) == 0);
		CHECK(memory.fault_addr == old_fault_addr &&
		      memory.fault_access == old_fault_access);

		/* Re-resolve on retry; munmap remaps the VA to a different frame. */
		resume_frame = action == 2 ? frame_at(2u) : frame_at(0u);
		if (action == 2)
			memset(resume_frame, 0x6du, 4096u);
		map_page(&memory, WRITE_TEST_BASE, resume_frame, 1, 1, 1);
		output.revoke_action = 0;
		CHECK(write_stream(&context, WRITE_TEST_BASE + committed,
				   2048u - committed, &output, 1024u,
				   &resumed) == KWFEX_GUEST_WRITE_OK_V1);
		CHECK(resumed == 1024u && output.calls == 2u);
		CHECK(memory.resolve_calls == 3u &&
		      memory.resolve_addr[2] == WRITE_TEST_BASE + 1024u);
		if (action == 2) {
			CHECK(frame_at(0u)[1024] == tail_before[0]);
			CHECK(resume_frame[1024] == (uint8_t)(0x50u + 1024u));
		} else {
			CHECK(frame_at(0u)[1024] == (uint8_t)(0x50u + 1024u));
		}
		CHECK(memory.fault_addr == old_fault_addr &&
		      memory.fault_access == old_fault_access);
	}
	return 0;
}

static int test_overlap_rejection(void)
{
	int overlap = -1;

	CHECK(kwfex_guest_spans_overlap_v1(WRITE_TEST_BASE + 8u, 8u,
					     WRITE_TEST_BASE + 12u, 4u,
					     &overlap) ==
	      KWFEX_GUEST_OVERLAP_OK_V1);
	CHECK(overlap == 1);
	CHECK(kwfex_guest_spans_overlap_v1(WRITE_TEST_BASE, 8u,
					     WRITE_TEST_BASE + 8u, 8u,
					     &overlap) ==
	      KWFEX_GUEST_OVERLAP_OK_V1);
	CHECK(overlap == 0); /* adjacent half-open ranges */
	CHECK(kwfex_guest_spans_overlap_v1(WRITE_TEST_BASE + 4090u, 20u,
					     WRITE_TEST_BASE + 4095u, 2u,
					     &overlap) ==
	      KWFEX_GUEST_OVERLAP_OK_V1);
	CHECK(overlap == 1); /* cross-page alias */
	CHECK(kwfex_guest_spans_overlap_v1(WRITE_TEST_BASE, 0u,
					     WRITE_TEST_BASE, 8u,
					     &overlap) ==
	      KWFEX_GUEST_OVERLAP_OK_V1);
	CHECK(overlap == 0);
	CHECK(kwfex_guest_spans_overlap_v1(UINT64_MAX - 3u, 8u,
					     WRITE_TEST_BASE, 1u,
					     &overlap) ==
	      KWFEX_GUEST_OVERLAP_ADDR_OVERFLOW_V1);
	CHECK(overlap == 0);
	CHECK(kwfex_guest_spans_overlap_v1(UINT64_MAX, 1u,
					     WRITE_TEST_BASE, 1u,
					     &overlap) ==
	      KWFEX_GUEST_OVERLAP_ADDR_OVERFLOW_V1);
	CHECK(kwfex_guest_spans_overlap_v1(UINT64_C(0xffff800000000000), 1u,
					     WRITE_TEST_BASE, 1u,
					     &overlap) ==
	      KWFEX_GUEST_OVERLAP_NOT_USER_ADDRESS_V1);
	CHECK(kwfex_guest_spans_overlap_v1(WRITE_TEST_BASE, 1u,
					     WRITE_TEST_BASE, 1u, NULL) ==
	      KWFEX_GUEST_OVERLAP_INVALID_ARGUMENT_V1);
	return 0;
}

static int test_preflight_fork_cow_lifecycle(void)
{
	struct mock_guest_memory memory;
	struct mock_output_writer output;
	struct kwfex_guest_write_context_v1 writer;
	struct kwfex_guest_write_preflight_context_v1 preflight;
	uint8_t parent_before[3][4096];
	uint8_t private_before[4096];
	uint32_t written = 0u;
	uint64_t ready = UINT64_MAX;
	uint64_t saved_fault_addr;
	uint32_t saved_fault_access;
	uint32_t i;

	reset_frames();
	reset_memory(&memory);
	map_page(&memory, WRITE_TEST_BASE, frame_at(0u), 1, 1, 1);
	map_page(&memory, WRITE_TEST_BASE + 4096u, frame_at(1u), 1, 1, 1);
	map_page(&memory, WRITE_TEST_BASE + 8192u, frame_at(2u), 1, 1, 1);
	writer = make_write_context(&memory, 0u);
	preflight = make_preflight_context(&writer, &memory);
	setup_writer(&output, &memory);
	output.next_byte = 0x18u;
	output.max_per_call = 8u;
	CHECK(kwfex_guest_write_span_checked_v1(
		      &writer, WRITE_TEST_BASE, 8u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_OK_V1);
	CHECK(written == 8u && output.calls == 1u);

	/* fork() shares the three PFNs and removes write permission in both mms. */
	for (i = 0; i < 3u; ++i) {
		memcpy(parent_before[i], frame_at(i), sizeof(parent_before[i]));
		map_page(&memory, WRITE_TEST_BASE + (uint64_t)i * 4096u,
			 frame_at(i), 1, 1, 0);
	}
	saved_fault_addr = memory.fault_addr;
	saved_fault_access = memory.fault_access;
	CHECK(kwfex_guest_write_preflight_v1(
		      &preflight, 0u, 0u, WRITE_TEST_BASE, 3u * 4096u, 3u,
		      &ready) == KWFEX_GUEST_WRITE_GUEST_FAULT_V1);
	CHECK(ready == 0u && memory.resolve_calls == 2u);
	CHECK(memory.fault_addr == saved_fault_addr &&
	      memory.fault_access == saved_fault_access);
	CHECK(memory.fault_state_save_calls == 1u &&
	      memory.fault_state_restore_calls == 1u);
	for (i = 0; i < 3u; ++i)
		CHECK(memcmp(parent_before[i], frame_at(i), 4096u) == 0);

	/* Actual write revalidates and refuses the read-only shared page. */
	written = UINT32_MAX;
	CHECK(kwfex_guest_write_span_checked_v1(
		      &writer, WRITE_TEST_BASE, 16u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_GUEST_FAULT_V1);
	CHECK(written == 0u && output.calls == 1u &&
	      memory.fault_addr == saved_fault_addr &&
	      memory.fault_access == saved_fault_access);
	for (i = 0; i < 3u; ++i)
		CHECK(memcmp(parent_before[i], frame_at(i), 4096u) == 0);

	/* The child faults page 0 in privately; pages 1 and 2 remain COW. */
	memcpy(frame_at(3u), frame_at(0u), 4096u);
	memcpy(private_before, frame_at(3u), sizeof(private_before));
	map_page(&memory, WRITE_TEST_BASE, frame_at(3u), 1, 1, 1);
	ready = 0u;
	CHECK(kwfex_guest_write_preflight_v1(
		      &preflight, 0u, 0u, WRITE_TEST_BASE, 3u * 4096u, 3u,
		      &ready) == KWFEX_GUEST_WRITE_GUEST_FAULT_V1);
	CHECK(ready == 4096u);
	CHECK(memory.fault_state_save_calls == 2u &&
	      memory.fault_state_restore_calls == 2u);
	CHECK(memcmp(private_before, frame_at(3u), sizeof(private_before)) == 0);
	CHECK(memcmp(parent_before[0], frame_at(0u), 4096u) == 0);

	output.max_per_call = UINT32_MAX;
	written = 0u;
	CHECK(kwfex_guest_write_span_checked_v1(
		      &writer, WRITE_TEST_BASE, 4096u, consume_output, &output,
		      &written) == KWFEX_GUEST_WRITE_OK_V1);
	CHECK(written == 4096u && output.calls == 2u);
	CHECK(memcmp(parent_before[0], frame_at(0u), 4096u) == 0);
	CHECK(memcmp(parent_before[1], frame_at(1u), 4096u) == 0);
	CHECK(memcmp(parent_before[2], frame_at(2u), 4096u) == 0);
	return 0;
}

static int test_preflight_closed_context_and_revalidation(void)
{
	int action;

	/* A closed writer is rejected before any resolver call or byte commit. */
	{
		struct mock_guest_memory memory;
		struct mock_output_writer output;
		struct kwfex_guest_write_context_v1 writer;
		struct kwfex_guest_write_preflight_context_v1 preflight;
		uint64_t ready = UINT64_MAX;
		uint32_t written = UINT32_MAX;

		reset_frames();
		reset_memory(&memory);
		writer = make_write_context(&memory, 0u);
		writer.resolve_writable = NULL;
		preflight = make_preflight_context(&writer, &memory);
		setup_writer(&output, &memory);
		CHECK(kwfex_guest_write_preflight_v1(
			      &preflight, 0u, 0u, WRITE_TEST_BASE, 32u, 1u,
			      &ready) == KWFEX_GUEST_WRITE_UNAVAILABLE_V1);
		CHECK(ready == 0u && memory.resolve_calls == 0u);
		CHECK(kwfex_guest_write_span_checked_v1(
			      &writer, WRITE_TEST_BASE, 32u, consume_output, &output,
			      &written) == KWFEX_GUEST_WRITE_UNAVAILABLE_V1);
		CHECK(written == 0u && output.calls == 0u &&
		      memory.resolve_calls == 0u);
	}

	/* Preflight is only a hint: both mprotect and munmap are rechecked. */
	for (action = 1; action <= 2; ++action) {
		struct mock_guest_memory memory;
		struct mock_output_writer output;
		struct kwfex_guest_write_context_v1 writer;
		struct kwfex_guest_write_preflight_context_v1 preflight;
		uint8_t before[4096];
		struct write_mapping *mapping;
		uint64_t ready = 0u;
		uint64_t saved_fault_addr;
		uint32_t saved_fault_access;
		uint32_t written = UINT32_MAX;

		reset_frames();
		reset_memory(&memory);
		map_page(&memory, WRITE_TEST_BASE, frame_at(0u), 1, 1, 1);
		writer = make_write_context(&memory, 0u);
		preflight = make_preflight_context(&writer, &memory);
		setup_writer(&output, &memory);
		memcpy(before, frame_at(0u), sizeof(before));
		saved_fault_addr = memory.fault_addr;
		saved_fault_access = memory.fault_access;
		CHECK(kwfex_guest_write_preflight_v1(
			      &preflight, 0u, 0u, WRITE_TEST_BASE, 4096u, 1u,
			      &ready) == KWFEX_GUEST_WRITE_OK_V1);
		CHECK(ready == 4096u && memory.resolve_calls == 1u);
		CHECK(memory.fault_addr == saved_fault_addr &&
		      memory.fault_access == saved_fault_access);
		mapping = find_mapping(&memory, WRITE_TEST_BASE);
		CHECK(mapping != NULL);
		if (action == 1)
			mapping->writable = 0;
		else
			mapping->present = 0;
		CHECK(kwfex_guest_write_span_checked_v1(
			      &writer, WRITE_TEST_BASE, 4096u, consume_output,
			      &output, &written) == KWFEX_GUEST_WRITE_GUEST_FAULT_V1);
		CHECK(written == 0u && output.calls == 0u &&
		      memory.resolve_calls == 2u);
		CHECK(memcmp(before, frame_at(0u), sizeof(before)) == 0);
		CHECK(memory.fault_addr == saved_fault_addr &&
		      memory.fault_access == saved_fault_access);
	}
	return 0;
}

static int test_preflight_overlap_bounds_and_page_cap(void)
{
	struct mock_guest_memory memory;
	struct mock_output_writer output;
	struct kwfex_guest_write_context_v1 writer;
	struct kwfex_guest_write_preflight_context_v1 preflight;
	uint8_t before[4096];
	uint64_t ready = UINT64_MAX;
	uint32_t resolves_before;
	uint64_t saved_fault_addr;
	uint32_t saved_fault_access;

	reset_frames();
	reset_memory(&memory);
	map_page(&memory, WRITE_TEST_BASE, frame_at(0u), 1, 1, 1);
	map_page(&memory, WRITE_TEST_BASE + 4096u, frame_at(1u), 1, 1, 1);
	map_page(&memory, WRITE_TEST_BASE + 8192u, frame_at(2u), 1, 1, 1);
	writer = make_write_context(&memory, 0u);
	preflight = make_preflight_context(&writer, &memory);
	setup_writer(&output, &memory);
	saved_fault_addr = memory.fault_addr;
	saved_fault_access = memory.fault_access;

	/* A max-pages cap returns only its verified contiguous quota. */
	CHECK(kwfex_guest_write_preflight_v1(
		      &preflight, 0u, 0u, WRITE_TEST_BASE, 3u * 4096u, 1u,
		      &ready) == KWFEX_GUEST_WRITE_OK_V1);
	CHECK(ready == 4096u && memory.resolve_calls == 1u);
	CHECK(output.calls == 0u && memory.fault_addr == saved_fault_addr &&
	      memory.fault_access == saved_fault_access);

	resolves_before = memory.resolve_calls;
	ready = UINT64_MAX;
	CHECK(kwfex_guest_write_preflight_v1(
		      &preflight, WRITE_TEST_BASE + 16u, 8u,
		      WRITE_TEST_BASE + 20u, 8u, 3u, &ready) ==
	      KWFEX_GUEST_WRITE_OVERLAP_V1);
	CHECK(ready == 0u && memory.resolve_calls == resolves_before);
	CHECK(kwfex_guest_write_preflight_v1(
		      &preflight, 0u, 0u, WRITE_TEST_BASE, 0u, 1u, &ready) ==
	      KWFEX_GUEST_WRITE_INVALID_ARGUMENT_V1);
	CHECK(ready == 0u);
	CHECK(kwfex_guest_write_preflight_v1(
		      &preflight, 0u, 0u, WRITE_TEST_BASE, 4096u, 0u, &ready) ==
	      KWFEX_GUEST_WRITE_INVALID_ARGUMENT_V1);
	CHECK(ready == 0u && memory.resolve_calls == resolves_before);
	CHECK(kwfex_guest_write_preflight_v1(
		      &preflight, 0u, 0u, UINT64_MAX - 3u, 8u, 1u,
		      &ready) == KWFEX_GUEST_WRITE_ADDR_OVERFLOW_V1);
	CHECK(ready == 0u && memory.resolve_calls == resolves_before);

	/* The final canonical user byte is valid; crossing the ceiling is not. */
	map_page(&memory, KWFEX_GUEST_WRITE_USER_LIMIT_V1 - 4096u,
		 frame_at(3u), 1, 1, 1);
	memcpy(before, frame_at(3u), sizeof(before));
	ready = 0u;
	CHECK(kwfex_guest_write_preflight_v1(
		      &preflight, 0u, 0u,
		      KWFEX_GUEST_WRITE_USER_LIMIT_V1 - 1u, 1u, 1u,
		      &ready) == KWFEX_GUEST_WRITE_OK_V1);
	CHECK(ready == 1u && memcmp(before, frame_at(3u), sizeof(before)) == 0);
	resolves_before = memory.resolve_calls;
	ready = UINT64_MAX;
	CHECK(kwfex_guest_write_preflight_v1(
		      &preflight, 0u, 0u,
		      KWFEX_GUEST_WRITE_USER_LIMIT_V1 - 1u, 2u, 1u,
		      &ready) == KWFEX_GUEST_WRITE_NOT_USER_ADDRESS_V1);
	CHECK(ready == 0u && memory.resolve_calls == resolves_before);
	CHECK(memory.fault_addr == saved_fault_addr &&
	      memory.fault_access == saved_fault_access);
	return 0;
}

int main(void)
{
	if (test_single_page_validation_and_exact_commit() ||
	    test_cow_read_only_reject_and_retry() ||
	    test_stream_partial_commit_and_resume() ||
	    test_mid_span_revocation_and_fresh_resolution() ||
	    test_overlap_rejection() ||
	    test_preflight_fork_cow_lifecycle() ||
	    test_preflight_closed_context_and_revalidation() ||
	    test_preflight_overlap_bounds_and_page_cap())
		return 1;
	puts("KWFEX_GUEST_MEMORY_WRITE_SPAN_V1_PASS");
	puts("KWFEX_GUEST_MEMORY_WRITE_LIFECYCLE_PREFLIGHT_PASS");
	return 0;
}

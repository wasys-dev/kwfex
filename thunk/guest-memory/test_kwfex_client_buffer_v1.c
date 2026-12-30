/* SPDX-License-Identifier: MIT */
#include "kwfex_client_buffer_v1.h"

#include <stdio.h>
#include <string.h>

#define TEST_PAGE_SIZE 4096u
#define TEST_FRAME_STRIDE (TEST_PAGE_SIZE + 16u)
#define TEST_FRAME_COUNT 8u
#define TEST_MAP_COUNT 12u
#define TEST_BASE UINT64_C(0x40000000)

_Static_assert(sizeof(struct kwfex_client_buffer_handle_v1) == 16u,
	       "client buffer handles contain only two wire integers");
_Static_assert(sizeof(struct kwfex_client_buffer_fence_v1) == 24u,
	       "fence tokens contain only three wire integers");
_Static_assert(sizeof(struct kwfex_client_buffer_desc_v1) == 24u,
	       "guest descriptors contain no host pointer");
_Static_assert(sizeof(struct kwfex_client_buffer_lifecycle_v1) == 64u,
	       "host lifecycle records contain no host pointer");

static uint8_t test_frames[TEST_FRAME_COUNT][TEST_FRAME_STRIDE];

struct test_mapping {
	uint64_t page_va;
	uint8_t *frame;
	int present;
	int user;
	int readable;
	int writable;
};

enum test_mutation {
	TEST_MUTATE_NONE = 0,
	TEST_MUTATE_READ_PROT_NONE = 1,
	TEST_MUTATE_READ_UNMAP = 2,
	TEST_MUTATE_READ_REMAP = 3
};

struct test_mm {
	struct test_mapping maps[TEST_MAP_COUNT];
	uint32_t map_count;
	uint32_t read_calls;
	uint32_t write_calls;
	uint64_t last_read_addr;
	uint64_t last_write_addr;
	uint32_t mutate_read_call;
	uint32_t mutation;
	uint64_t mutation_page;
	uint8_t *replacement_frame;
	uint64_t fault_addr;
	uint32_t fault_access;
};

struct test_consumer {
	uint32_t calls;
	uint8_t first_byte;
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	int revoke_in_callback;
};

struct test_dirty {
	struct test_mm *mm;
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	uint8_t events[16];
	uint64_t event_addr[16];
	uint32_t event_len[16];
	uint32_t event_count;
	uint64_t sequence;
	uint64_t guest_base;
	const uint8_t *source;
	const uint8_t *before;
	int before_ok;
	int after_ok;
	int revoke_on_begin;
	int revoke_on_commit;
	uint8_t *remap_on_begin;
	int protect_on_begin;
};

static int test_failed(unsigned int line, const char *expression)
{
	fprintf(stderr, "client-buffer test failed at line %u: %s\n", line,
		expression);
	return 1;
}

#define CHECK(expr) do { if (!(expr)) return test_failed(__LINE__, #expr); } while (0)

static uint8_t *frame_at(uint32_t index)
{
	return test_frames[index];
}

static void reset_frames(void)
{
	uint32_t frame;
	uint32_t byte;

	for (frame = 0; frame < TEST_FRAME_COUNT; ++frame) {
		for (byte = 0; byte < TEST_PAGE_SIZE; ++byte)
			test_frames[frame][byte] =
				(uint8_t)(0x23u + frame * 13u + byte * 7u);
		memset(test_frames[frame] + TEST_PAGE_SIZE, 0xa5, 16u);
	}
}

static void reset_mm(struct test_mm *mm)
{
	memset(mm, 0, sizeof(*mm));
	mm->fault_addr = UINT64_C(0xdecafbad76543210);
	mm->fault_access = UINT32_C(0x13579bdf);
}

static struct test_mapping *find_mapping(struct test_mm *mm, uint64_t va)
{
	uint64_t page_va = va & ~(uint64_t)(TEST_PAGE_SIZE - 1u);
	uint32_t i;

	for (i = 0; i < mm->map_count; ++i) {
		if (mm->maps[i].page_va == page_va)
			return &mm->maps[i];
	}
	return NULL;
}

static void map_page(struct test_mm *mm, uint64_t page_va, uint8_t *frame,
		     int present, int user, int readable, int writable)
{
	uint32_t i;

	page_va &= ~(uint64_t)(TEST_PAGE_SIZE - 1u);
	for (i = 0; i < mm->map_count; ++i) {
		if (mm->maps[i].page_va == page_va) {
			mm->maps[i].frame = frame;
			mm->maps[i].present = present;
			mm->maps[i].user = user;
			mm->maps[i].readable = readable;
			mm->maps[i].writable = writable;
			return;
		}
	}
	if (mm->map_count < TEST_MAP_COUNT) {
		struct test_mapping *mapping = &mm->maps[mm->map_count++];
		mapping->page_va = page_va;
		mapping->frame = frame;
		mapping->present = present;
		mapping->user = user;
		mapping->readable = readable;
		mapping->writable = writable;
	}
}

static int resolve_read(void *context, uint64_t guest_addr, uint32_t length,
			const uint8_t **host_span)
{
	struct test_mm *mm = (struct test_mm *)context;
	struct test_mapping *mapping;
	uint64_t offset = guest_addr & (TEST_PAGE_SIZE - 1u);
	uint64_t old_fault_addr = mm->fault_addr;
	uint32_t old_fault_access = mm->fault_access;
	uint32_t call = ++mm->read_calls;

	mm->last_read_addr = guest_addr;
	if (mm->mutate_read_call == call && mm->mutation != TEST_MUTATE_NONE) {
		struct test_mapping *target = find_mapping(mm, mm->mutation_page);
		if (target && mm->mutation == TEST_MUTATE_READ_PROT_NONE)
			target->readable = 0;
		else if (target && mm->mutation == TEST_MUTATE_READ_UNMAP)
			target->present = 0;
		else if (target && mm->mutation == TEST_MUTATE_READ_REMAP)
			target->frame = mm->replacement_frame;
	}
	if (!host_span || length == 0u ||
	    (uint64_t)length > TEST_PAGE_SIZE - offset)
		return 1;
	mapping = find_mapping(mm, guest_addr);
	if (!mapping || !mapping->present || !mapping->user ||
	    !mapping->readable || !mapping->frame) {
		mm->fault_addr = guest_addr;
		mm->fault_access = 0u;
		mm->fault_addr = old_fault_addr;
		mm->fault_access = old_fault_access;
		return 1;
	}
	*host_span = mapping->frame + offset;
	return 0;
}

static int resolve_write(void *context, uint64_t guest_addr, uint32_t length,
			 uint8_t **host_span)
{
	struct test_mm *mm = (struct test_mm *)context;
	struct test_mapping *mapping;
	uint64_t offset = guest_addr & (TEST_PAGE_SIZE - 1u);
	uint64_t old_fault_addr = mm->fault_addr;
	uint32_t old_fault_access = mm->fault_access;

	++mm->write_calls;
	mm->last_write_addr = guest_addr;
	if (!host_span || length == 0u ||
	    (uint64_t)length > TEST_PAGE_SIZE - offset)
		return 1;
	mapping = find_mapping(mm, guest_addr);
	if (!mapping || !mapping->present || !mapping->user ||
	    !mapping->writable || !mapping->frame) {
		mm->fault_addr = guest_addr;
		mm->fault_access = 1u;
		mm->fault_addr = old_fault_addr;
		mm->fault_access = old_fault_access;
		return 1;
	}
	*host_span = mapping->frame + offset;
	return 0;
}

static struct kwfex_guest_borrow_context_v1 make_borrower(struct test_mm *mm)
{
	struct kwfex_guest_borrow_context_v1 borrower;
	borrower.resolver_context = mm;
	borrower.resolve_readonly = resolve_read;
	borrower.compat_mode = 0u;
	return borrower;
}

static struct kwfex_guest_write_context_v1 make_writer(struct test_mm *mm)
{
	struct kwfex_guest_write_context_v1 writer;
	writer.resolver_context = mm;
	writer.resolve_writable = resolve_write;
	writer.compat_mode = 0u;
	return writer;
}

static struct kwfex_client_buffer_desc_v1 make_desc(uint64_t guest_addr,
							     uint64_t length,
							     uint32_t usage)
{
	struct kwfex_client_buffer_desc_v1 desc;
	desc.guest_addr = guest_addr;
	desc.length = length;
	desc.usage = usage;
	desc.reserved = 0u;
	return desc;
}

static int init_buffer(struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
		       const struct kwfex_client_buffer_desc_v1 *desc,
		       uint64_t id, uint64_t generation,
		       struct kwfex_client_buffer_handle_v1 *handle)
{
	memset(lifecycle, 0, sizeof(*lifecycle));
	return kwfex_client_buffer_init_v1(lifecycle, desc, id, generation,
					   handle) == KWFEX_CLIENT_BUFFER_OK_V1;
}

static int consume_record(void *context, const uint8_t *span,
			  uint32_t span_len)
{
	struct test_consumer *consumer = (struct test_consumer *)context;

	++consumer->calls;
	if (!span || span_len == 0u)
		return 1;
	consumer->first_byte = span[0];
	if (consumer->revoke_in_callback)
		return kwfex_client_buffer_revoke_v1(
			consumer->lifecycle, consumer->handle,
			KWFEX_CLIENT_REVOKE_CALLBACK_V1) ==
			KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
	return 0;
}

static int dirty_begin(void *context, uint64_t guest_addr, uint32_t len,
		       uint64_t *dirty_token)
{
	struct test_dirty *dirty = (struct test_dirty *)context;
	struct test_mapping *mapping = find_mapping(dirty->mm, guest_addr);
	uint64_t offset;
	uint64_t rel;
	uint32_t i;

	if (dirty->event_count >= 16u || !mapping || !dirty_token)
		return 1;
	dirty->events[dirty->event_count] = 'B';
	dirty->event_addr[dirty->event_count] = guest_addr;
	dirty->event_len[dirty->event_count] = len;
	++dirty->event_count;
	++dirty->sequence;
	*dirty_token = dirty->sequence;
	if (guest_addr < dirty->guest_base)
		return 1;
	rel = guest_addr - dirty->guest_base;
	offset = guest_addr & (TEST_PAGE_SIZE - 1u);
	if (dirty->before) {
		for (i = 0; i < len; ++i) {
			if (rel + i >= 8192u ||
			    mapping->frame[offset + i] != dirty->before[rel + i])
				dirty->before_ok = 0;
		}
	}
	if (dirty->revoke_on_begin)
		return kwfex_client_buffer_revoke_v1(
			dirty->lifecycle, dirty->handle,
			KWFEX_CLIENT_REVOKE_CALLBACK_V1) ==
			KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
	if (dirty->remap_on_begin)
		mapping->frame = dirty->remap_on_begin;
	if (dirty->protect_on_begin)
		mapping->writable = 0;
	return 0;
}

static void dirty_commit(void *context, uint64_t token, uint64_t guest_addr,
			 uint32_t len)
{
	struct test_dirty *dirty = (struct test_dirty *)context;
	struct test_mapping *mapping = find_mapping(dirty->mm, guest_addr);
	uint64_t offset = guest_addr & (TEST_PAGE_SIZE - 1u);
	uint64_t rel = guest_addr - dirty->guest_base;
	uint32_t i;

	if (dirty->event_count < 16u) {
		dirty->events[dirty->event_count] = 'C';
		dirty->event_addr[dirty->event_count] = guest_addr;
		dirty->event_len[dirty->event_count] = len;
		++dirty->event_count;
	}
	if (token == 0u || !mapping || !dirty->source)
		dirty->after_ok = 0;
	else {
		for (i = 0; i < len; ++i) {
			if (rel + i >= 8192u ||
			    mapping->frame[offset + i] != dirty->source[rel + i])
				dirty->after_ok = 0;
		}
	}
	if (dirty->revoke_on_commit)
		(void)kwfex_client_buffer_revoke_v1(
			dirty->lifecycle, dirty->handle,
			KWFEX_CLIENT_REVOKE_DIRTY_V1);
}

static void dirty_abort(void *context, uint64_t token, uint64_t guest_addr,
			uint32_t len)
{
	struct test_dirty *dirty = (struct test_dirty *)context;

	if (dirty->event_count < 16u) {
		dirty->events[dirty->event_count] = 'A';
		dirty->event_addr[dirty->event_count] = guest_addr;
		dirty->event_len[dirty->event_count] = len;
		++dirty->event_count;
	}
	if (token == 0u || len == 0u)
		dirty->after_ok = 0;
}

static struct kwfex_client_buffer_dirty_hooks_v1 make_dirty_hooks(
	struct test_dirty *dirty)
{
	struct kwfex_client_buffer_dirty_hooks_v1 hooks;
	hooks.notification_context = dirty;
	hooks.begin_write = dirty_begin;
	hooks.commit_write = dirty_commit;
	hooks.abort_write = dirty_abort;
	return hooks;
}

static int test_typed_usage_and_full_width_resolution(void)
{
	static const uint64_t addresses[] = {
		UINT64_C(0x00010000),
		UINT64_C(0x0000000140000000),
		UINT64_C(0x00007fff00001000)
	};
	uint32_t i;

	for (i = 0; i < sizeof(addresses) / sizeof(addresses[0]); ++i) {
		struct test_mm mm;
		struct kwfex_guest_borrow_context_v1 borrower;
		struct kwfex_guest_write_context_v1 writer;
		struct kwfex_client_buffer_lifecycle_v1 upload_lifecycle;
		struct kwfex_client_buffer_lifecycle_v1 readback_lifecycle;
		struct kwfex_client_buffer_handle_v1 upload_handle;
		struct kwfex_client_buffer_handle_v1 readback_handle;
		struct kwfex_client_buffer_desc_v1 upload;
		struct kwfex_client_buffer_desc_v1 readback;
		struct test_dirty dirty;
		struct kwfex_client_buffer_dirty_hooks_v1 hooks;
		uint8_t staging[32];
		uint64_t copied;
		uint64_t written;
		uint32_t j;

		reset_frames();
		reset_mm(&mm);
		map_page(&mm, addresses[i], frame_at(i), 1, 1, 1, 1);
		borrower = make_borrower(&mm);
		writer = make_writer(&mm);
		upload = make_desc(addresses[i], sizeof(staging),
				   KWFEX_CLIENT_READ_ONLY_UPLOAD_V1);
		readback = make_desc(addresses[i], sizeof(staging),
				     KWFEX_CLIENT_WRITE_ONLY_READBACK_V1);
		CHECK(init_buffer(&upload_lifecycle, &upload, 100u + i, 1u,
				  &upload_handle));
		CHECK(init_buffer(&readback_lifecycle, &readback, 200u + i, 1u,
				  &readback_handle));
		CHECK(kwfex_client_buffer_stage_read_v1(
			      &upload_lifecycle, upload_handle, &borrower, staging,
			      sizeof(staging), &copied) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(copied == sizeof(staging) && mm.read_calls == 1u &&
		      mm.last_read_addr == addresses[i]);
		CHECK(memcmp(staging, frame_at(i), sizeof(staging)) == 0);

		for (j = 0; j < sizeof(staging); ++j)
			staging[j] = (uint8_t)(0xd0u + j);
		memset(&dirty, 0, sizeof(dirty));
		dirty.mm = &mm;
		dirty.guest_base = addresses[i];
		dirty.source = staging;
		dirty.before_ok = 1;
		dirty.after_ok = 1;
		hooks = make_dirty_hooks(&dirty);
		CHECK(kwfex_client_buffer_writeback_v1(
			      &readback_lifecycle, readback_handle, &writer,
			      staging, sizeof(staging), 0u, 0u, 13u, &hooks,
			      &written) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(written == 13u && mm.write_calls == 2u &&
		      mm.last_write_addr == addresses[i]);
		CHECK(dirty.event_count == 2u && dirty.events[0] == 'B' &&
		      dirty.events[1] == 'C' && dirty.before_ok && dirty.after_ok);
		CHECK(frame_at(i)[12] == staging[12] &&
		      frame_at(i)[13] != staging[13]);
	}

	/* A reserved Wine VA is never allocated here; current-mm resolution faults. */
	{
		struct test_mm mm;
		struct kwfex_guest_borrow_context_v1 borrower;
		struct kwfex_client_buffer_lifecycle_v1 lifecycle;
		struct kwfex_client_buffer_handle_v1 handle;
		struct kwfex_client_buffer_desc_v1 desc = make_desc(
			UINT64_C(0x00007fff12345000), 16u,
			KWFEX_CLIENT_READ_ONLY_UPLOAD_V1);
		uint8_t staging[16];
		uint64_t copied;

		reset_mm(&mm);
		borrower = make_borrower(&mm);
		CHECK(init_buffer(&lifecycle, &desc, 500u, 1u, &handle));
		CHECK(kwfex_client_buffer_stage_read_v1(
			      &lifecycle, handle, &borrower, staging,
			      sizeof(staging), &copied) ==
		      KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1);
		CHECK(copied == 0u && mm.read_calls == 1u && mm.map_count == 0u);
	}
	return 0;
}

static int test_page_split_exact_writeback_and_dirty_order(void)
{
	const uint64_t start = TEST_BASE + 4089u;
	struct test_mm mm;
	struct kwfex_guest_borrow_context_v1 borrower;
	struct kwfex_guest_write_context_v1 writer;
	struct kwfex_client_buffer_lifecycle_v1 lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	struct kwfex_client_buffer_desc_v1 desc;
	struct test_dirty dirty;
	struct kwfex_client_buffer_dirty_hooks_v1 hooks;
	uint8_t staging[8192];
	uint8_t before_stream[8192];
	uint8_t page2_before[TEST_PAGE_SIZE];
	uint64_t copied;
	uint64_t written;
	uint32_t i;

	reset_frames();
	reset_mm(&mm);
	map_page(&mm, TEST_BASE, frame_at(0u), 1, 1, 1, 1);
	map_page(&mm, TEST_BASE + TEST_PAGE_SIZE, frame_at(1u), 1, 1, 1, 1);
	map_page(&mm, TEST_BASE + 2u * TEST_PAGE_SIZE, frame_at(2u), 1, 1, 1, 1);
	borrower = make_borrower(&mm);
	desc = make_desc(start, sizeof(staging), KWFEX_CLIENT_BIDIR_STAGING_V1);
	CHECK(init_buffer(&lifecycle, &desc, 601u, 1u, &handle));
	CHECK(kwfex_client_buffer_stage_read_v1(
		      &lifecycle, handle, &borrower, staging, sizeof(staging),
		      &copied) == KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(copied == sizeof(staging) && mm.read_calls == 3u);
	CHECK(mm.last_read_addr == TEST_BASE + 2u * TEST_PAGE_SIZE);
	for (i = 0; i < sizeof(staging); ++i) {
		uint64_t va = start + i;
		struct test_mapping *mapping = find_mapping(&mm, va);
		uint32_t offset = (uint32_t)(va & (TEST_PAGE_SIZE - 1u));
		CHECK(mapping != NULL && staging[i] == mapping->frame[offset]);
	}

	/* Only the explicit 4103-byte committed prefix is written back. */
	writer = make_writer(&mm);
	for (i = 0; i < sizeof(staging); ++i)
		staging[i] = (uint8_t)(0xb0u + i);
	for (i = 0; i < sizeof(before_stream); ++i) {
		uint64_t va = start + i;
		struct test_mapping *mapping = find_mapping(&mm, va);
		before_stream[i] = mapping->frame[va & (TEST_PAGE_SIZE - 1u)];
	}
	memcpy(page2_before, frame_at(2u), sizeof(page2_before));
	/* The uncommitted trailing page is now read-only; writeback must not touch it. */
	find_mapping(&mm, TEST_BASE + 2u * TEST_PAGE_SIZE)->writable = 0;
	memset(&dirty, 0, sizeof(dirty));
	dirty.mm = &mm;
	dirty.guest_base = start;
	dirty.source = staging;
	dirty.before = before_stream;
	dirty.before_ok = 1;
	dirty.after_ok = 1;
	hooks = make_dirty_hooks(&dirty);
	CHECK(kwfex_client_buffer_writeback_v1(
		      &lifecycle, handle, &writer, staging, sizeof(staging),
		      0u, 0u, 4103u, &hooks, &written) ==
	      KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(written == 4103u && mm.write_calls == 4u);
	CHECK(dirty.event_count == 4u && dirty.events[0] == 'B' &&
	      dirty.events[1] == 'C' && dirty.events[2] == 'B' &&
	      dirty.events[3] == 'C' && dirty.before_ok && dirty.after_ok);
	CHECK(dirty.event_addr[0] == start && dirty.event_len[0] == 7u);
	CHECK(dirty.event_addr[2] == TEST_BASE + TEST_PAGE_SIZE &&
	      dirty.event_len[2] == TEST_PAGE_SIZE);
	CHECK(memcmp(page2_before, frame_at(2u), sizeof(page2_before)) == 0);
	for (i = 0; i < 16u; ++i) {
		CHECK(frame_at(0u)[TEST_PAGE_SIZE + i] == 0xa5u);
		CHECK(frame_at(1u)[TEST_PAGE_SIZE + i] == 0xa5u);
		CHECK(frame_at(2u)[TEST_PAGE_SIZE + i] == 0xa5u);
	}
	return 0;
}

static int test_read_revocation_and_remap_during_staging(void)
{
	int action;

	for (action = TEST_MUTATE_READ_PROT_NONE;
	     action <= TEST_MUTATE_READ_UNMAP; ++action) {
		struct test_mm mm;
		struct kwfex_guest_borrow_context_v1 borrower;
		struct kwfex_client_buffer_lifecycle_v1 lifecycle;
		struct kwfex_client_buffer_handle_v1 handle;
		struct kwfex_client_buffer_desc_v1 desc = make_desc(
			TEST_BASE, 2u * TEST_PAGE_SIZE,
			KWFEX_CLIENT_READ_ONLY_UPLOAD_V1);
		uint8_t staging[2u * TEST_PAGE_SIZE];
		uint64_t copied;
		uint64_t old_fault_addr;
		uint32_t old_fault_access;

		reset_frames();
		reset_mm(&mm);
		map_page(&mm, TEST_BASE, frame_at(0u), 1, 1, 1, 0);
		map_page(&mm, TEST_BASE + TEST_PAGE_SIZE, frame_at(1u), 1, 1,
			 1, 0);
		borrower = make_borrower(&mm);
		CHECK(init_buffer(&lifecycle, &desc, 610u + action, 1u,
				  &handle));
		memset(staging, 0x5a, sizeof(staging));
		old_fault_addr = mm.fault_addr;
		old_fault_access = mm.fault_access;
		mm.mutate_read_call = 2u;
		mm.mutation = (uint32_t)action;
		mm.mutation_page = TEST_BASE + TEST_PAGE_SIZE;
		CHECK(kwfex_client_buffer_stage_read_v1(
			      &lifecycle, handle, &borrower, staging,
			      sizeof(staging), &copied) ==
		      KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1);
		CHECK(copied == TEST_PAGE_SIZE && mm.read_calls == 2u);
		CHECK(mm.fault_addr == old_fault_addr &&
		      mm.fault_access == old_fault_access);
		for (uint32_t i = TEST_PAGE_SIZE; i < sizeof(staging); ++i)
			CHECK(staging[i] == 0x5au);

		/* Restore/remap then retry: each page is freshly resolved. */
		map_page(&mm, TEST_BASE + TEST_PAGE_SIZE, frame_at(1u), 1, 1,
			 1, 0);
		mm.mutation = TEST_MUTATE_NONE;
		CHECK(kwfex_client_buffer_stage_read_v1(
			      &lifecycle, handle, &borrower, staging,
			      sizeof(staging), &copied) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(copied == sizeof(staging) && mm.read_calls == 4u);
	}

	/* Remapping one VA to a new PFN between page calls must use the new frame. */
	{
		struct test_mm mm;
		struct kwfex_guest_borrow_context_v1 borrower;
		struct kwfex_client_buffer_lifecycle_v1 lifecycle;
		struct kwfex_client_buffer_handle_v1 handle;
		struct kwfex_client_buffer_desc_v1 desc = make_desc(
			TEST_BASE, 2u * TEST_PAGE_SIZE,
			KWFEX_CLIENT_READ_ONLY_UPLOAD_V1);
		uint8_t staging[2u * TEST_PAGE_SIZE];
		uint64_t copied;

		reset_frames();
		reset_mm(&mm);
		memset(frame_at(2u), 0xe7, TEST_PAGE_SIZE);
		map_page(&mm, TEST_BASE, frame_at(0u), 1, 1, 1, 0);
		map_page(&mm, TEST_BASE + TEST_PAGE_SIZE, frame_at(1u), 1, 1,
			 1, 0);
		borrower = make_borrower(&mm);
		CHECK(init_buffer(&lifecycle, &desc, 620u, 1u, &handle));
		mm.mutate_read_call = 2u;
		mm.mutation = TEST_MUTATE_READ_REMAP;
		mm.mutation_page = TEST_BASE + TEST_PAGE_SIZE;
		mm.replacement_frame = frame_at(2u);
		CHECK(kwfex_client_buffer_stage_read_v1(
			      &lifecycle, handle, &borrower, staging,
			      sizeof(staging), &copied) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(copied == sizeof(staging) && mm.read_calls == 2u);
		CHECK(memcmp(staging, frame_at(0u), TEST_PAGE_SIZE) == 0);
		for (uint32_t i = TEST_PAGE_SIZE; i < sizeof(staging); ++i)
			CHECK(staging[i] == 0xe7u);
	}

	/* An explicit pre-stage invalidation blocks the resolver completely. */
	{
		struct test_mm mm;
		struct kwfex_guest_borrow_context_v1 borrower;
		struct kwfex_client_buffer_lifecycle_v1 lifecycle;
		struct kwfex_client_buffer_handle_v1 handle;
		struct kwfex_client_buffer_desc_v1 desc = make_desc(
			TEST_BASE, TEST_PAGE_SIZE,
			KWFEX_CLIENT_READ_ONLY_UPLOAD_V1);
		uint8_t staging[TEST_PAGE_SIZE];
		uint64_t copied;

		reset_mm(&mm);
		borrower = make_borrower(&mm);
		CHECK(init_buffer(&lifecycle, &desc, 630u, 1u, &handle));
		CHECK(kwfex_client_buffer_revoke_v1(
			      &lifecycle, handle, KWFEX_CLIENT_REVOKE_MPROTECT_V1) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(kwfex_client_buffer_stage_read_v1(
			      &lifecycle, handle, &borrower, staging,
			      sizeof(staging), &copied) == KWFEX_CLIENT_BUFFER_REVOKED_V1);
		CHECK(copied == 0u && mm.read_calls == 0u);
	}
	return 0;
}

static int test_cow_writeback_and_reentrant_revoke(void)
{
	struct test_mm mm;
	struct kwfex_guest_write_context_v1 writer;
	struct kwfex_client_buffer_lifecycle_v1 lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	struct kwfex_client_buffer_desc_v1 desc = make_desc(
		TEST_BASE, 32u, KWFEX_CLIENT_WRITE_ONLY_READBACK_V1);
	struct test_dirty dirty;
	struct kwfex_client_buffer_dirty_hooks_v1 hooks;
	uint8_t staging[32];
	uint8_t parent_before[TEST_PAGE_SIZE];
	uint8_t remapped_before[32];
	uint64_t written;
	uint32_t i;

	reset_frames();
	reset_mm(&mm);
	map_page(&mm, TEST_BASE, frame_at(0u), 1, 1, 1, 0);
	writer = make_writer(&mm);
	CHECK(init_buffer(&lifecycle, &desc, 640u, 1u, &handle));
	memcpy(parent_before, frame_at(0u), sizeof(parent_before));
	for (i = 0; i < sizeof(staging); ++i)
		staging[i] = (uint8_t)(0xf0u + i);
	memset(&dirty, 0, sizeof(dirty));
	dirty.mm = &mm;
	dirty.guest_base = TEST_BASE;
	dirty.source = staging;
	dirty.before_ok = 1;
	dirty.after_ok = 1;
	hooks = make_dirty_hooks(&dirty);
	CHECK(kwfex_client_buffer_writeback_v1(
		      &lifecycle, handle, &writer, staging, sizeof(staging),
		      0u, 0u, sizeof(staging), &hooks, &written) ==
	      KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1);
	CHECK(written == 0u && dirty.event_count == 0u);
	CHECK(memcmp(parent_before, frame_at(0u), sizeof(parent_before)) == 0);

	/* Linux COW installs a private writable frame; retry resolves it anew. */
	memcpy(frame_at(1u), frame_at(0u), TEST_PAGE_SIZE);
	map_page(&mm, TEST_BASE, frame_at(1u), 1, 1, 1, 1);
	CHECK(kwfex_client_buffer_writeback_v1(
		      &lifecycle, handle, &writer, staging, sizeof(staging),
		      0u, 0u, sizeof(staging), &hooks, &written) ==
	      KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(written == sizeof(staging) &&
	      memcmp(frame_at(1u), staging, sizeof(staging)) == 0);
	CHECK(memcmp(parent_before, frame_at(0u), sizeof(parent_before)) == 0);

	/* Reentrant dirty notification revokes before byte 0 is written. */
	reset_mm(&mm);
	map_page(&mm, TEST_BASE, frame_at(2u), 1, 1, 1, 1);
	CHECK(init_buffer(&lifecycle, &desc, 641u, 1u, &handle));
	memset(&dirty, 0, sizeof(dirty));
	dirty.mm = &mm;
	dirty.lifecycle = &lifecycle;
	dirty.handle = handle;
	dirty.guest_base = TEST_BASE;
	dirty.source = staging;
	dirty.before_ok = 1;
	dirty.after_ok = 1;
	dirty.revoke_on_begin = 1;
	hooks = make_dirty_hooks(&dirty);
	CHECK(kwfex_client_buffer_writeback_v1(
		      &lifecycle, handle, &writer, staging, sizeof(staging),
		      0u, 0u, sizeof(staging), &hooks, &written) ==
	      KWFEX_CLIENT_BUFFER_REVOKED_V1);
	CHECK(written == 0u && dirty.event_count == 2u &&
	      dirty.events[0] == 'B' && dirty.events[1] == 'A' &&
	      mm.write_calls == 1u);
	for (i = 0; i < sizeof(staging); ++i)
		CHECK(frame_at(2u)[i] != staging[i]);

	/* A remap performed by dirty-begin is resolved again before byte 0. */
	reset_mm(&mm);
	map_page(&mm, TEST_BASE, frame_at(3u), 1, 1, 1, 1);
	memcpy(remapped_before, frame_at(3u), sizeof(remapped_before));
	CHECK(init_buffer(&lifecycle, &desc, 642u, 1u, &handle));
	memset(&dirty, 0, sizeof(dirty));
	dirty.mm = &mm;
	dirty.guest_base = TEST_BASE;
	dirty.source = staging;
	dirty.before_ok = 1;
	dirty.after_ok = 1;
	dirty.remap_on_begin = frame_at(4u);
	hooks = make_dirty_hooks(&dirty);
	CHECK(kwfex_client_buffer_writeback_v1(
		      &lifecycle, handle, &writer, staging, sizeof(staging),
		      0u, 0u, sizeof(staging), &hooks, &written) ==
	      KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(written == sizeof(staging) && dirty.event_count == 2u &&
	      mm.write_calls == 2u);
	CHECK(memcmp(frame_at(4u), staging, sizeof(staging)) == 0);
	CHECK(memcmp(frame_at(3u), remapped_before, sizeof(remapped_before)) == 0);

	/* Protection revoked during dirty-begin cancels the token without a write. */
	reset_mm(&mm);
	map_page(&mm, TEST_BASE, frame_at(5u), 1, 1, 1, 1);
	CHECK(init_buffer(&lifecycle, &desc, 643u, 1u, &handle));
	memset(&dirty, 0, sizeof(dirty));
	dirty.mm = &mm;
	dirty.guest_base = TEST_BASE;
	dirty.source = staging;
	dirty.before_ok = 1;
	dirty.after_ok = 1;
	dirty.protect_on_begin = 1;
	hooks = make_dirty_hooks(&dirty);
	CHECK(kwfex_client_buffer_writeback_v1(
		      &lifecycle, handle, &writer, staging, sizeof(staging),
		      0u, 0u, sizeof(staging), &hooks, &written) ==
	      KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1);
	CHECK(written == 0u && dirty.event_count == 2u &&
	      dirty.events[0] == 'B' && dirty.events[1] == 'A' &&
	      mm.write_calls == 2u);
	for (i = 0; i < sizeof(staging); ++i)
		CHECK(frame_at(5u)[i] != staging[i]);

	/* A callback that revokes on commit reports those bytes as committed. */
	reset_mm(&mm);
	map_page(&mm, TEST_BASE, frame_at(6u), 1, 1, 1, 1);
	CHECK(init_buffer(&lifecycle, &desc, 644u, 1u, &handle));
	memset(&dirty, 0, sizeof(dirty));
	dirty.mm = &mm;
	dirty.lifecycle = &lifecycle;
	dirty.handle = handle;
	dirty.guest_base = TEST_BASE;
	dirty.source = staging;
	dirty.before_ok = 1;
	dirty.after_ok = 1;
	dirty.revoke_on_commit = 1;
	hooks = make_dirty_hooks(&dirty);
	CHECK(kwfex_client_buffer_writeback_v1(
		      &lifecycle, handle, &writer, staging, sizeof(staging),
		      0u, 0u, sizeof(staging), &hooks, &written) ==
	      KWFEX_CLIENT_BUFFER_REVOKED_V1);
	CHECK(written == sizeof(staging) && dirty.event_count == 2u &&
	      dirty.events[0] == 'B' && dirty.events[1] == 'C' &&
	      memcmp(frame_at(6u), staging, sizeof(staging)) == 0);
	return 0;
}

static int test_user_ceiling_permissions_and_overlap(void)
{
	const uint64_t last_user_byte = KWFEX_GUEST_MEMORY_USER_LIMIT_V1 - 1u;
	struct test_mm mm;
	struct kwfex_guest_borrow_context_v1 borrower;
	struct kwfex_guest_write_context_v1 writer;
	struct kwfex_client_buffer_lifecycle_v1 lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	struct kwfex_client_buffer_desc_v1 desc;
	struct kwfex_client_buffer_desc_v1 input;
	struct kwfex_client_buffer_desc_v1 output;
	struct test_dirty dirty;
	struct test_consumer consumer;
	struct kwfex_client_buffer_dirty_hooks_v1 hooks;
	uint8_t staging[2] = { 0x31u, 0x72u };
	uint64_t copied;
	uint64_t written;
	int overlap;

	reset_frames();
	reset_mm(&mm);
	map_page(&mm, last_user_byte, frame_at(0u), 1, 1, 1, 1);
	borrower = make_borrower(&mm);
	writer = make_writer(&mm);
	desc = make_desc(last_user_byte, 1u,
			 KWFEX_CLIENT_BIDIR_STAGING_V1);
	CHECK(init_buffer(&lifecycle, &desc, 670u, 1u, &handle));
	CHECK(kwfex_client_buffer_stage_read_v1(
		      &lifecycle, handle, &borrower, staging, 1u, &copied) ==
	      KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(copied == 1u && mm.last_read_addr == last_user_byte);

	memset(&dirty, 0, sizeof(dirty));
	dirty.mm = &mm;
	dirty.guest_base = last_user_byte;
	dirty.source = staging;
	dirty.before_ok = 1;
	dirty.after_ok = 1;
	hooks = make_dirty_hooks(&dirty);
	CHECK(kwfex_client_buffer_writeback_v1(
		      &lifecycle, handle, &writer, staging, 1u, 0u, 0u, 1u,
		      &hooks, &written) == KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(written == 1u && mm.last_write_addr == last_user_byte);

	/* The range is rejected before resolver access when it crosses 2^47. */
	desc = make_desc(last_user_byte, 2u, KWFEX_CLIENT_BIDIR_STAGING_V1);
	CHECK(kwfex_client_buffer_init_v1(
		      &lifecycle, &desc, 671u, 1u, &handle) ==
	      KWFEX_CLIENT_BUFFER_NOT_USER_V1);
	CHECK(mm.read_calls == 1u && mm.write_calls == 2u);
	desc = make_desc(KWFEX_GUEST_MEMORY_USER_LIMIT_V1, 1u,
			 KWFEX_CLIENT_READ_ONLY_UPLOAD_V1);
	CHECK(kwfex_client_buffer_init_v1(
		      &lifecycle, &desc, 672u, 1u, &handle) ==
	      KWFEX_CLIENT_BUFFER_NOT_USER_V1);

	/* Typed usage rejects the wrong direction without touching guest memory. */
	desc = make_desc(TEST_BASE, 2u, KWFEX_CLIENT_WRITE_ONLY_READBACK_V1);
	CHECK(init_buffer(&lifecycle, &desc, 673u, 1u, &handle));
	memset(&consumer, 0, sizeof(consumer));
	CHECK(kwfex_client_buffer_borrow_read_v1(
		      &lifecycle, handle, &borrower, 0u, 1u, consume_record,
		      &consumer) ==
	      KWFEX_CLIENT_BUFFER_PERMISSION_V1);
	CHECK(mm.read_calls == 1u);

	input = make_desc(TEST_BASE, 32u, KWFEX_CLIENT_READ_ONLY_UPLOAD_V1);
	output = make_desc(TEST_BASE + 16u, 32u,
			   KWFEX_CLIENT_WRITE_ONLY_READBACK_V1);
	CHECK(kwfex_client_buffer_ranges_overlap_v1(
		      &input, &output, &overlap) == KWFEX_CLIENT_BUFFER_OVERLAP_V1);
	CHECK(overlap == 1);
	output.guest_addr = TEST_BASE + 32u;
	CHECK(kwfex_client_buffer_ranges_overlap_v1(
		      &input, &output, &overlap) == KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(overlap == 0);
	return 0;
}

static int test_mapping_lifecycle_revocation_reasons(void)
{
	static const enum kwfex_client_buffer_revoke_reason_v1 reasons[] = {
		KWFEX_CLIENT_REVOKE_COW_V1,
		KWFEX_CLIENT_REVOKE_DIRTY_V1,
		KWFEX_CLIENT_REVOKE_MPROTECT_V1,
		KWFEX_CLIENT_REVOKE_MUNMAP_V1,
		KWFEX_CLIENT_REVOKE_MREMAP_V1,
		KWFEX_CLIENT_REVOKE_FORK_V1,
		KWFEX_CLIENT_REVOKE_CALLBACK_V1,
		KWFEX_CLIENT_REVOKE_TEARDOWN_V1,
		KWFEX_CLIENT_REVOKE_FAULT_V1
	};
	uint32_t i;

	for (i = 0; i < sizeof(reasons) / sizeof(reasons[0]); ++i) {
		struct test_mm mm;
		struct kwfex_guest_borrow_context_v1 borrower;
		struct kwfex_client_buffer_lifecycle_v1 lifecycle;
		struct kwfex_client_buffer_handle_v1 handle;
		struct kwfex_client_buffer_desc_v1 desc = make_desc(
			TEST_BASE, 16u, KWFEX_CLIENT_READ_ONLY_UPLOAD_V1);
		uint8_t staging[16];
		uint64_t copied;

		reset_mm(&mm);
		map_page(&mm, TEST_BASE, frame_at(0u), 1, 1, 1, 1);
		borrower = make_borrower(&mm);
		CHECK(init_buffer(&lifecycle, &desc, 700u + i, 1u, &handle));
		CHECK(kwfex_client_buffer_revoke_v1(
			      &lifecycle, handle, reasons[i]) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(kwfex_client_buffer_stage_read_v1(
			      &lifecycle, handle, &borrower, staging,
			      sizeof(staging), &copied) == KWFEX_CLIENT_BUFFER_REVOKED_V1);
		CHECK(copied == 0u && mm.read_calls == 0u);
	}
	return 0;
}

static int test_callback_reentrancy_and_fences(void)
{
	struct test_mm mm;
	struct kwfex_guest_borrow_context_v1 borrower;
	struct kwfex_client_buffer_lifecycle_v1 lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	struct kwfex_client_buffer_handle_v1 next_handle;
	struct kwfex_client_buffer_fence_v1 fence;
	struct kwfex_client_buffer_desc_v1 desc;
	struct test_consumer consumer;

	reset_frames();
	reset_mm(&mm);
	map_page(&mm, TEST_BASE, frame_at(0u), 1, 1, 1, 1);
	borrower = make_borrower(&mm);
	desc = make_desc(TEST_BASE, 32u, KWFEX_CLIENT_READ_ONLY_UPLOAD_V1);
	CHECK(init_buffer(&lifecycle, &desc, 650u, 1u, &handle));
	memset(&consumer, 0, sizeof(consumer));
	consumer.lifecycle = &lifecycle;
	consumer.handle = handle;
	consumer.revoke_in_callback = 1;
	CHECK(kwfex_client_buffer_borrow_read_v1(
		      &lifecycle, handle, &borrower, 0u, 8u,
		      consume_record, &consumer) == KWFEX_CLIENT_BUFFER_REVOKED_V1);
	CHECK(consumer.calls == 1u && mm.read_calls == 1u &&
	      lifecycle.state == KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1);

	/* Async audio uses numeric tokens and cannot reclaim before fence retire. */
	desc = make_desc(TEST_BASE, 128u, KWFEX_CLIENT_AUDIO_PCM_RING_V1);
	CHECK(init_buffer(&lifecycle, &desc, 651u, 4u, &handle));
	CHECK(kwfex_client_buffer_acquire_fence_v1(
		      &lifecycle, handle, 9001u, 0u, &fence) ==
	      KWFEX_CLIENT_BUFFER_STAGING_REQUIRED_V1);
	CHECK(lifecycle.state == KWFEX_CLIENT_BUFFER_READY_V1);
	CHECK(kwfex_client_buffer_acquire_fence_v1(
		      &lifecycle, handle, 9001u, 1u, &fence) ==
	      KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(fence.buffer_id == handle.id &&
	      fence.generation == handle.generation && fence.fence_id == 9001u);
	CHECK(kwfex_client_buffer_reclaim_v1(&lifecycle, handle) ==
	      KWFEX_CLIENT_BUFFER_FENCE_PENDING_V1);
	CHECK(kwfex_client_buffer_revoke_v1(
		      &lifecycle, handle, KWFEX_CLIENT_REVOKE_TEARDOWN_V1) ==
	      KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(lifecycle.state == KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1);
	CHECK(kwfex_client_buffer_reclaim_v1(&lifecycle, handle) ==
	      KWFEX_CLIENT_BUFFER_FENCE_PENDING_V1);
	CHECK(kwfex_client_buffer_complete_fence_v1(
		      &lifecycle, fence, desc.length) == KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(lifecycle.state == KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1 &&
	      lifecycle.completed_bytes == 0u);
	CHECK(kwfex_client_buffer_reclaim_v1(&lifecycle, handle) ==
	      KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(lifecycle.state == KWFEX_CLIENT_BUFFER_CLOSED_V1 &&
	      lifecycle.staging_owned == 0u);
	CHECK(kwfex_client_buffer_init_v1(
		      &lifecycle, &desc, handle.id, handle.generation + 1u,
		      &next_handle) == KWFEX_CLIENT_BUFFER_OK_V1);
	CHECK(next_handle.id == handle.id &&
	      next_handle.generation == handle.generation + 1u);
	CHECK(kwfex_client_buffer_borrow_read_v1(
		      &lifecycle, handle, &borrower, 0u, 8u,
		      consume_record, &consumer) ==
	      KWFEX_CLIENT_BUFFER_STALE_HANDLE_V1);

	/* Normal fence retirement permits only the reported readback prefix. */
	{
		struct kwfex_guest_write_context_v1 writer;
		struct kwfex_client_buffer_lifecycle_v1 readback_lifecycle;
		struct kwfex_client_buffer_handle_v1 readback_handle;
		struct kwfex_client_buffer_fence_v1 readback_fence;
		struct kwfex_client_buffer_desc_v1 readback_desc = make_desc(
			TEST_BASE, 32u, KWFEX_CLIENT_WRITE_ONLY_READBACK_V1);
		struct test_dirty dirty;
		struct kwfex_client_buffer_dirty_hooks_v1 hooks;
		uint8_t staging[32];
		uint64_t written;
		uint32_t i;

		map_page(&mm, TEST_BASE, frame_at(0u), 1, 1, 1, 1);
		writer = make_writer(&mm);
		CHECK(init_buffer(&readback_lifecycle, &readback_desc, 652u, 1u,
				  &readback_handle));
		for (i = 0; i < sizeof(staging); ++i)
			staging[i] = (uint8_t)(0x80u + i);
		memset(&dirty, 0, sizeof(dirty));
		dirty.mm = &mm;
		dirty.guest_base = TEST_BASE;
		dirty.source = staging;
		dirty.before_ok = 1;
		dirty.after_ok = 1;
		hooks = make_dirty_hooks(&dirty);
		CHECK(kwfex_client_buffer_acquire_fence_v1(
			      &readback_lifecycle, readback_handle, 9002u, 1u,
			      &readback_fence) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(kwfex_client_buffer_complete_fence_v1(
			      &readback_lifecycle, readback_fence, 7u) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(kwfex_client_buffer_writeback_v1(
			      &readback_lifecycle, readback_handle, &writer,
			      staging, sizeof(staging), 0u, 0u, 8u, &hooks,
			      &written) == KWFEX_CLIENT_BUFFER_BOUNDS_V1);
		CHECK(written == 0u);
		CHECK(kwfex_client_buffer_writeback_v1(
			      &readback_lifecycle, readback_handle, &writer,
			      staging, sizeof(staging), 0u, 0u, 7u, &hooks,
			      &written) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(written == 7u && memcmp(frame_at(0u), staging, 7u) == 0);
		CHECK(frame_at(0u)[7] != staging[7]);
		CHECK(kwfex_client_buffer_reclaim_v1(
			      &readback_lifecycle, readback_handle) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
	}
	return 0;
}

int main(void)
{
	if (test_typed_usage_and_full_width_resolution() ||
	    test_page_split_exact_writeback_and_dirty_order() ||
	    test_read_revocation_and_remap_during_staging() ||
	    test_cow_writeback_and_reentrant_revoke() ||
	    test_callback_reentrancy_and_fences() ||
	    test_user_ceiling_permissions_and_overlap() ||
	    test_mapping_lifecycle_revocation_reasons())
		return 1;
	puts("KWFEX_CLIENT_BUFFER_STAGING_V1_PASS");
	return 0;
}

/* SPDX-License-Identifier: MIT */
#include "kwfex_client_buffer_v1.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#define PAGE_SIZE 4096u
#define FRAME_STRIDE (PAGE_SIZE + 16u)
#define MAX_PAGES 1030u
#define MAX_IMAGE_BYTES (1024u * 1024u * 4u)
#define HIGH_IMAGE_BASE UINT64_C(0x00007f0300000000)

struct page_mapping {
	uint64_t page_va;
	uint8_t *frame;
	int present;
	int user;
	int readable;
	int writable;
};

struct test_mm {
	struct page_mapping pages[MAX_PAGES];
	uint32_t page_count;
	uint32_t reads;
	uint32_t writes;
};

struct dirty_log {
	struct test_mm *mm;
	uint64_t next_token;
	uint32_t begins;
	uint32_t commits;
	uint32_t aborts;
	uint64_t committed_bytes;
	uint64_t aborted_bytes;
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	int revoke_on_begin;
	int remap_on_begin;
	uint8_t *replacement;
};

struct consume_revoke {
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	uint32_t calls;
	int result;
};

static uint8_t image_frames[MAX_PAGES][FRAME_STRIDE];
static uint8_t image_staging[MAX_IMAGE_BYTES];
static uint8_t small_frames[24][FRAME_STRIDE];
static uint8_t small_staging[PAGE_SIZE];

static int fail(unsigned int line, const char *expression)
{
	fprintf(stderr, "client-buffer consumer test failed at %u: %s\n",
		line, expression);
	return 1;
}

#define CHECK(expr) do { if (!(expr)) return fail(__LINE__, #expr); } while (0)

static uint8_t expected_image_byte(uint32_t page, uint32_t offset)
{
	return (uint8_t)(0x29u + page * 17u + offset * 13u);
}

static struct page_mapping *lookup_page(struct test_mm *mm, uint64_t va)
{
	uint64_t page_va = va & ~(uint64_t)(PAGE_SIZE - 1u);
	uint32_t i;

	for (i = 0; i < mm->page_count; ++i) {
		if (mm->pages[i].page_va == page_va)
			return &mm->pages[i];
	}
	return NULL;
}

static void reset_mm(struct test_mm *mm)
{
	memset(mm, 0, sizeof(*mm));
}

static void map_page(struct test_mm *mm, uint64_t page_va, uint8_t *frame,
		     int present, int user, int readable, int writable)
{
	struct page_mapping *entry = lookup_page(mm, page_va);

	if (!entry) {
		if (mm->page_count >= MAX_PAGES)
			return;
		entry = &mm->pages[mm->page_count++];
	}
	entry->page_va = page_va & ~(uint64_t)(PAGE_SIZE - 1u);
	entry->frame = frame;
	entry->present = present;
	entry->user = user;
	entry->readable = readable;
	entry->writable = writable;
}

static int resolve_read(void *context, uint64_t guest_addr, uint32_t length,
			const uint8_t **host_span)
{
	struct test_mm *mm = (struct test_mm *)context;
	struct page_mapping *entry;
	uint32_t offset = (uint32_t)(guest_addr & (PAGE_SIZE - 1u));

	++mm->reads;
	if (!host_span || length == 0u || length > PAGE_SIZE - offset)
		return 1;
	entry = lookup_page(mm, guest_addr);
	if (!entry || !entry->present || !entry->user || !entry->readable ||
	    !entry->frame)
		return 1;
	*host_span = entry->frame + offset;
	return 0;
}

static int resolve_write(void *context, uint64_t guest_addr, uint32_t length,
			 uint8_t **host_span)
{
	struct test_mm *mm = (struct test_mm *)context;
	struct page_mapping *entry;
	uint32_t offset = (uint32_t)(guest_addr & (PAGE_SIZE - 1u));

	++mm->writes;
	if (!host_span || length == 0u || length > PAGE_SIZE - offset)
		return 1;
	entry = lookup_page(mm, guest_addr);
	if (!entry || !entry->present || !entry->user || !entry->writable ||
	    !entry->frame)
		return 1;
	*host_span = entry->frame + offset;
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

static int dirty_begin(void *context, uint64_t guest_addr, uint32_t length,
		       uint64_t *token)
{
	struct dirty_log *log = (struct dirty_log *)context;

	(void)guest_addr;
	(void)length;
	++log->begins;
	*token = ++log->next_token;
	if (log->remap_on_begin) {
		struct page_mapping *entry = lookup_page(log->mm, guest_addr);
		if (entry)
			entry->frame = log->replacement;
	}
	if (log->revoke_on_begin)
		(void)kwfex_client_buffer_revoke_v1(
			log->lifecycle, log->handle,
			KWFEX_CLIENT_REVOKE_CALLBACK_V1);
	return 0;
}

static void dirty_commit(void *context, uint64_t token, uint64_t guest_addr,
			 uint32_t length)
{
	struct dirty_log *log = (struct dirty_log *)context;

	(void)token;
	(void)guest_addr;
	++log->commits;
	log->committed_bytes += length;
}

static void dirty_abort(void *context, uint64_t token, uint64_t guest_addr,
			uint32_t length)
{
	struct dirty_log *log = (struct dirty_log *)context;

	(void)token;
	(void)guest_addr;
	++log->aborts;
	log->aborted_bytes += length;
}

static struct kwfex_client_buffer_dirty_hooks_v1 make_dirty_hooks(
	struct dirty_log *log)
{
	struct kwfex_client_buffer_dirty_hooks_v1 hooks;

	hooks.notification_context = log;
	hooks.begin_write = dirty_begin;
	hooks.commit_write = dirty_commit;
	hooks.abort_write = dirty_abort;
	return hooks;
}

static int init_buffer(struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
		       struct kwfex_client_buffer_handle_v1 *handle,
		       uint64_t guest_addr, uint64_t length, uint32_t usage,
		       uint64_t id)
{
	struct kwfex_client_buffer_desc_v1 desc;

	memset(lifecycle, 0, sizeof(*lifecycle));
	desc.guest_addr = guest_addr;
	desc.length = length;
	desc.usage = usage;
	desc.reserved = 0u;
	return kwfex_client_buffer_init_v1(lifecycle, &desc, id, 1u, handle) ==
		KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
}

static int test_png_readback_shape(void)
{
	static const uint32_t sides[] = { 256u, 512u, 1024u };
	struct test_mm mm;
	struct kwfex_guest_borrow_context_v1 borrower;
	struct kwfex_guest_write_context_v1 writer;
	struct kwfex_client_buffer_lifecycle_v1 upload;
	struct kwfex_client_buffer_lifecycle_v1 readback;
	struct kwfex_client_buffer_handle_v1 upload_handle;
	struct kwfex_client_buffer_handle_v1 readback_handle;
	uint32_t test;

	for (test = 0; test < sizeof(sides) / sizeof(sides[0]); ++test) {
		uint64_t length = (uint64_t)sides[test] * sides[test] * 4u;
		uint64_t guest_addr = HIGH_IMAGE_BASE + PAGE_SIZE - 1u;
		uint32_t page_count = (uint32_t)((PAGE_SIZE - 1u + length +
						 PAGE_SIZE - 1u) / PAGE_SIZE);
		uint32_t page;
		uint64_t copied = 0u;
		uint64_t written = 0u;
		uint64_t final_page_bytes;
		uint64_t expected_prefix;
		struct dirty_log log;
		struct kwfex_client_buffer_dirty_hooks_v1 hooks;

		CHECK(length <= MAX_IMAGE_BYTES && page_count <= MAX_PAGES);
		reset_mm(&mm);
		for (page = 0; page < page_count; ++page) {
			uint32_t byte;
			uint64_t page_va = (guest_addr & ~(uint64_t)(PAGE_SIZE - 1u)) +
				(uint64_t)page * PAGE_SIZE;

			for (byte = 0; byte < PAGE_SIZE; ++byte)
				image_frames[page][byte] = expected_image_byte(page, byte);
			memset(image_frames[page] + PAGE_SIZE, 0xa5, 16u);
			map_page(&mm, page_va, image_frames[page], 1, 1, 1, 1);
		}
		borrower = make_borrower(&mm);
		writer = make_writer(&mm);
		CHECK(init_buffer(&upload, &upload_handle, guest_addr, length,
				  KWFEX_CLIENT_READ_ONLY_UPLOAD_V1,
				  100u + test) == 0);
		CHECK(kwfex_client_buffer_stage_read_v1(
				&upload, upload_handle, &borrower, image_staging,
				length, &copied) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(copied == length);
		for (uint32_t byte = 0; byte < (uint32_t)length; ++byte) {
			uint64_t absolute = (uint64_t)byte + PAGE_SIZE - 1u;
			uint32_t frame_index = (uint32_t)(absolute / PAGE_SIZE);
			uint32_t frame_offset = (uint32_t)(absolute % PAGE_SIZE);
			CHECK(image_staging[byte] ==
			      expected_image_byte(frame_index, frame_offset));
		}
		CHECK(init_buffer(&readback, &readback_handle, guest_addr, length,
				  KWFEX_CLIENT_WRITE_ONLY_READBACK_V1,
				  200u + test) == 0);
		memset(image_staging, (int)(0x61u + test), (size_t)length);
		memset(&log, 0, sizeof(log));
		log.mm = &mm;
		log.next_token = UINT64_C(0x5000);
		hooks = make_dirty_hooks(&log);
		page = page_count - 1u;
		final_page_bytes = ((PAGE_SIZE - 1u + length - 1u) % PAGE_SIZE) + 1u;
		expected_prefix = length - final_page_bytes;
		mm.pages[page].writable = 0;
		CHECK(kwfex_client_buffer_writeback_v1(
				&readback, readback_handle, &writer, image_staging,
				length, 0u, 0u, length, &hooks, &written) ==
		      KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1);
		CHECK(written == expected_prefix);
		if (log.committed_bytes != expected_prefix || log.aborts != 1u)
			fprintf(stderr,
				"png partial accounting side=%u length=%llu prefix=%llu committed=%llu aborts=%u\n",
				sides[test], (unsigned long long)length,
				(unsigned long long)expected_prefix,
				(unsigned long long)log.committed_bytes,
				log.aborts);
		CHECK(log.committed_bytes == expected_prefix && log.aborts == 1u);
		for (page = 0; page < page_count; ++page) {
			uint32_t byte;
			for (byte = PAGE_SIZE; byte < FRAME_STRIDE; ++byte)
				CHECK(image_frames[page][byte] == 0xa5u);
		}
		for (page = 0; page < final_page_bytes; ++page) {
			uint32_t frame_offset = page;
			CHECK(image_frames[page_count - 1u][frame_offset] ==
			      expected_image_byte(page_count - 1u, frame_offset));
		}
	}
	return 0;
}

static int test_alsa_ring_shape(void)
{
	static const uint32_t frame_counts[] = { 128u, 256u, 512u, 1024u };
	struct test_mm mm;
	struct kwfex_guest_borrow_context_v1 borrower;
	struct kwfex_guest_write_context_v1 writer;
	uint32_t i;

	for (i = 0; i < sizeof(frame_counts) / sizeof(frame_counts[0]); ++i) {
		uint64_t length = (uint64_t)frame_counts[i] * 2u * 2u;
		uint64_t guest_addr = UINT64_C(0x0000000040000000) +
			(uint64_t)i * PAGE_SIZE;
		struct kwfex_client_buffer_lifecycle_v1 lifecycle;
		struct kwfex_client_buffer_handle_v1 handle;
		struct kwfex_client_buffer_fence_v1 fence;
		struct kwfex_client_buffer_dirty_hooks_v1 hooks;
		struct dirty_log log;
		uint64_t copied = 0u;
		uint64_t written = 0u;
		uint64_t committed = length / 2u;
		int xrun = -EPIPE;

		reset_mm(&mm);
		memset(small_frames[i], 0x35, PAGE_SIZE);
		map_page(&mm, guest_addr, small_frames[i], 1, 1, 1, 1);
		borrower = make_borrower(&mm);
		writer = make_writer(&mm);
		CHECK(init_buffer(&lifecycle, &handle, guest_addr, length,
				  KWFEX_CLIENT_AUDIO_PCM_RING_V1,
				  300u + i) == 0);
		CHECK(kwfex_client_buffer_stage_read_v1(
				&lifecycle, handle, &borrower, small_staging,
				length, &copied) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(copied == length);
		memset(small_staging, 0x9bu, (size_t)length);
		memset(&log, 0, sizeof(log));
		log.mm = &mm;
		log.next_token = 7000u + i * 100u;
		hooks = make_dirty_hooks(&log);
		CHECK(kwfex_client_buffer_writeback_v1(
				&lifecycle, handle, &writer, small_staging, length,
				0u, 0u, committed, &hooks, &written) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(written == committed);
		CHECK(log.committed_bytes == committed);
		CHECK(xrun == -EPIPE);
		for (uint32_t byte = (uint32_t)committed;
		     byte < (uint32_t)length; ++byte)
			CHECK(small_frames[i][byte] == 0x35u);
		CHECK(kwfex_client_buffer_acquire_fence_v1(
				&lifecycle, handle, 9000u + i, 1u, &fence) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(kwfex_client_buffer_reclaim_v1(&lifecycle, handle) ==
		      KWFEX_CLIENT_BUFFER_FENCE_PENDING_V1);
		CHECK(kwfex_client_buffer_complete_fence_v1(
				&lifecycle, fence, committed) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(kwfex_client_buffer_writeback_v1(
				&lifecycle, handle, &writer, small_staging, length,
				committed, committed, 1u, &hooks, &written) ==
		      KWFEX_CLIENT_BUFFER_BOUNDS_V1);
		CHECK(written == 0u);
		CHECK(kwfex_client_buffer_reclaim_v1(&lifecycle, handle) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
	}
	return 0;
}

static int revoke_during_consume(void *context, const uint8_t *span,
				 uint32_t length)
{
	struct consume_revoke *revoke = (struct consume_revoke *)context;

	if (!span || length == 0u)
		return 1;
	++revoke->calls;
	revoke->result = kwfex_client_buffer_revoke_v1(
		revoke->lifecycle, revoke->handle,
		KWFEX_CLIENT_REVOKE_CALLBACK_V1);
	return revoke->result == KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
}

static int test_vulkan_fence_and_reentrancy(void)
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
	struct test_mm mm;
	struct kwfex_guest_borrow_context_v1 borrower;
	uint32_t i;

	for (i = 0; i < sizeof(reasons) / sizeof(reasons[0]); ++i) {
		uint64_t guest_addr = UINT64_C(0x00007fff00000000) +
			(uint64_t)i * PAGE_SIZE;
		struct kwfex_client_buffer_lifecycle_v1 lifecycle;
		struct kwfex_client_buffer_handle_v1 handle;
		struct kwfex_client_buffer_fence_v1 fence;
		uint64_t copied = 0u;

		reset_mm(&mm);
		memset(small_frames[8u + i], (int)(0x20u + i), PAGE_SIZE);
		map_page(&mm, guest_addr, small_frames[8u + i], 1, 1, 1, 1);
		borrower = make_borrower(&mm);
		CHECK(init_buffer(&lifecycle, &handle, guest_addr, 64u,
				  KWFEX_CLIENT_BIDIR_STAGING_V1,
				  500u + i) == 0);
		CHECK(kwfex_client_buffer_stage_read_v1(
				&lifecycle, handle, &borrower, small_staging,
				64u, &copied) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(copied == 64u);
		CHECK(kwfex_client_buffer_acquire_fence_v1(
				&lifecycle, handle, UINT64_C(0x900000) + i,
				1u, &fence) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(kwfex_client_buffer_revoke_v1(&lifecycle, handle,
						     reasons[i]) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(lifecycle.state ==
		      KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1);
		CHECK(kwfex_client_buffer_reclaim_v1(&lifecycle, handle) ==
		      KWFEX_CLIENT_BUFFER_FENCE_PENDING_V1);
		CHECK(kwfex_client_buffer_complete_fence_v1(
				&lifecycle, fence, 64u) == KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(lifecycle.completed_bytes == 0u);
		CHECK(kwfex_client_buffer_reclaim_v1(&lifecycle, handle) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
	}

	{
		struct kwfex_client_buffer_lifecycle_v1 lifecycle;
		struct kwfex_client_buffer_handle_v1 handle;
		struct consume_revoke revoke;
		uint64_t guest_addr = UINT64_C(0x00007f03e6490000);

		reset_mm(&mm);
		memset(small_frames[0], 0x7cu, PAGE_SIZE);
		map_page(&mm, guest_addr, small_frames[0], 1, 1, 1, 1);
		CHECK(init_buffer(&lifecycle, &handle, guest_addr, 64u,
				  KWFEX_CLIENT_READ_ONLY_UPLOAD_V1, 900u) == 0);
		memset(&revoke, 0, sizeof(revoke));
		revoke.lifecycle = &lifecycle;
		revoke.handle = handle;
		borrower = make_borrower(&mm);
		CHECK(kwfex_client_buffer_borrow_read_v1(
				&lifecycle, handle, &borrower, 0u, 64u,
				revoke_during_consume, &revoke) ==
		      KWFEX_CLIENT_BUFFER_REVOKED_V1);
		CHECK(revoke.calls == 1u && revoke.result ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(kwfex_client_buffer_reclaim_v1(&lifecycle, handle) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
	}
	{
		struct kwfex_client_buffer_lifecycle_v1 lifecycle;
		struct kwfex_client_buffer_handle_v1 handle;
		struct kwfex_client_buffer_dirty_hooks_v1 hooks;
		struct kwfex_guest_write_context_v1 writer;
		struct dirty_log log;
		uint8_t old_frame[PAGE_SIZE];
		uint8_t new_frame[FRAME_STRIDE];
		uint8_t output[32];
		uint64_t written = 0u;
		uint64_t guest_addr = UINT64_C(0x00007fff00010000);

		reset_mm(&mm);
		memset(small_frames[1], 0x19, PAGE_SIZE);
		memset(new_frame, 0x2a, PAGE_SIZE);
		memcpy(old_frame, small_frames[1], PAGE_SIZE);
		map_page(&mm, guest_addr, small_frames[1], 1, 1, 1, 1);
		writer = make_writer(&mm);
		CHECK(init_buffer(&lifecycle, &handle, guest_addr, sizeof(output),
				  KWFEX_CLIENT_BIDIR_STAGING_V1, 950u) == 0);
		memset(output, 0xb4, sizeof(output));
		memset(&log, 0, sizeof(log));
		log.mm = &mm;
		log.lifecycle = &lifecycle;
		log.handle = handle;
		log.replacement = new_frame;
		log.remap_on_begin = 1;
		hooks = make_dirty_hooks(&log);
		CHECK(kwfex_client_buffer_writeback_v1(
				&lifecycle, handle, &writer, output, sizeof(output),
				0u, 0u, sizeof(output), &hooks, &written) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
		CHECK(written == sizeof(output) && log.commits == 1u);
		CHECK(memcmp(old_frame, small_frames[1], PAGE_SIZE) == 0);
		CHECK(memcmp(new_frame, output, sizeof(output)) == 0);

		log.revoke_on_begin = 1;
		written = 99u;
		CHECK(kwfex_client_buffer_writeback_v1(
				&lifecycle, handle, &writer, output, sizeof(output),
				0u, 0u, sizeof(output), &hooks, &written) ==
		      KWFEX_CLIENT_BUFFER_REVOKED_V1);
		CHECK(written == 0u && log.aborts == 1u);
		CHECK(memcmp(new_frame, output, sizeof(output)) == 0);
		CHECK(kwfex_client_buffer_reclaim_v1(&lifecycle, handle) ==
		      KWFEX_CLIENT_BUFFER_OK_V1);
	}
	return 0;
}

int main(void)
{
	CHECK(test_alsa_ring_shape() == 0);
	CHECK(test_png_readback_shape() == 0);
	CHECK(test_vulkan_fence_and_reentrancy() == 0);
	puts("KWFEX_CLIENT_BUFFER_CONSUMERS_V1_PASS alsa_frames=128,256,512,1024 png_rgba8=256,512,1024 vulkan_fence=9 revoke_reasons reentrant=1");
	return 0;
}

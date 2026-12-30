/* SPDX-License-Identifier: MIT */
#include "kwfex_client_buffer_v1.h"

#include <stdio.h>
#include <string.h>

#define FUZZ_SLOTS 8u
#define FUZZ_BYTES 64u
#define FUZZ_PAGE_SIZE 4096u
#define FUZZ_OPS 2500u
#define FUZZ_SEED UINT32_C(0xc2f17e31)

struct fuzz_slot {
	struct kwfex_client_buffer_lifecycle_v1 lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	struct kwfex_client_buffer_fence_v1 fence;
	uint8_t frames[2][FUZZ_PAGE_SIZE];
	uint8_t staging[FUZZ_BYTES];
	uint64_t guest_addr;
	uint64_t last_generation;
	uint64_t next_dirty_token;
	uint32_t frame_index;
	uint32_t present;
	uint32_t writable;
	uint32_t version;
	uint32_t dirty_begins;
	uint32_t dirty_commits;
	uint32_t dirty_aborts;
};

static struct fuzz_slot slots[FUZZ_SLOTS];
static uint32_t random_state = FUZZ_SEED;

static int fail(unsigned int line, const char *expression)
{
	fprintf(stderr, "client-buffer fuzz failed at %u: %s\n", line,
		expression);
	return 1;
}

#define CHECK(expr) do { if (!(expr)) return fail(__LINE__, #expr); } while (0)

static uint32_t next_random(void)
{
	uint32_t value = random_state;

	value ^= value << 13;
	value ^= value >> 17;
	value ^= value << 5;
	random_state = value;
	return value;
}

static void fill_frame(struct fuzz_slot *slot, uint32_t frame, uint32_t version)
{
	uint32_t byte;

	for (byte = 0; byte < FUZZ_PAGE_SIZE; ++byte)
		slot->frames[frame][byte] =
			(uint8_t)(0x31u + frame * 23u + version * 41u + byte * 7u);
}

static int fuzz_resolve_read(void *context, uint64_t guest_addr,
			     uint32_t length, const uint8_t **host_span)
{
	struct fuzz_slot *slot = (struct fuzz_slot *)context;
	uint64_t page_offset = guest_addr & (FUZZ_PAGE_SIZE - 1u);

	if (!host_span || !slot->present || length == 0u ||
	    length > FUZZ_PAGE_SIZE - page_offset ||
	    (guest_addr & ~(uint64_t)(FUZZ_PAGE_SIZE - 1u)) !=
		(slot->guest_addr & ~(uint64_t)(FUZZ_PAGE_SIZE - 1u)))
		return 1;
	*host_span = slot->frames[slot->frame_index] + page_offset;
	return 0;
}

static int fuzz_resolve_write(void *context, uint64_t guest_addr,
			      uint32_t length, uint8_t **host_span)
{
	struct fuzz_slot *slot = (struct fuzz_slot *)context;
	uint64_t page_offset = guest_addr & (FUZZ_PAGE_SIZE - 1u);

	if (!host_span || !slot->present || !slot->writable || length == 0u ||
	    length > FUZZ_PAGE_SIZE - page_offset ||
	    (guest_addr & ~(uint64_t)(FUZZ_PAGE_SIZE - 1u)) !=
		(slot->guest_addr & ~(uint64_t)(FUZZ_PAGE_SIZE - 1u)))
		return 1;
	*host_span = slot->frames[slot->frame_index] + page_offset;
	return 0;
}

static int fuzz_dirty_begin(void *context, uint64_t guest_addr,
			    uint32_t length, uint64_t *token)
{
	struct fuzz_slot *slot = (struct fuzz_slot *)context;

	(void)guest_addr;
	(void)length;
	++slot->dirty_begins;
	*token = ++slot->next_dirty_token;
	return *token == 0u ? 1 : 0;
}

static void fuzz_dirty_commit(void *context, uint64_t token,
			      uint64_t guest_addr, uint32_t length)
{
	struct fuzz_slot *slot = (struct fuzz_slot *)context;

	(void)token;
	(void)guest_addr;
	(void)length;
	++slot->dirty_commits;
}

static void fuzz_dirty_abort(void *context, uint64_t token,
			     uint64_t guest_addr, uint32_t length)
{
	struct fuzz_slot *slot = (struct fuzz_slot *)context;

	(void)token;
	(void)guest_addr;
	(void)length;
	++slot->dirty_aborts;
}

static struct kwfex_guest_borrow_context_v1 fuzz_borrower(
	struct fuzz_slot *slot)
{
	struct kwfex_guest_borrow_context_v1 borrower;

	borrower.resolver_context = slot;
	borrower.resolve_readonly = fuzz_resolve_read;
	borrower.compat_mode = 0u;
	return borrower;
}

static struct kwfex_guest_write_context_v1 fuzz_writer(struct fuzz_slot *slot)
{
	struct kwfex_guest_write_context_v1 writer;

	writer.resolver_context = slot;
	writer.resolve_writable = fuzz_resolve_write;
	writer.compat_mode = 0u;
	return writer;
}

static struct kwfex_client_buffer_dirty_hooks_v1 fuzz_hooks(
	struct fuzz_slot *slot)
{
	struct kwfex_client_buffer_dirty_hooks_v1 hooks;

	hooks.notification_context = slot;
	hooks.begin_write = fuzz_dirty_begin;
	hooks.commit_write = fuzz_dirty_commit;
	hooks.abort_write = fuzz_dirty_abort;
	return hooks;
}

static int fuzz_initialize(struct fuzz_slot *slot, uint32_t index)
{
	struct kwfex_client_buffer_desc_v1 desc;

	if (slot->lifecycle.state == KWFEX_CLIENT_BUFFER_CLOSED_V1)
		++slot->last_generation;
	else
		slot->last_generation = 1u;
	if (slot->last_generation == 0u)
		return 1;
	slot->guest_addr = UINT64_C(0x0000000100000000) +
		(uint64_t)index * UINT64_C(0x10000) + 128u;
	slot->frame_index = 0u;
	slot->version = 1u;
	slot->present = 1u;
	slot->writable = 1u;
	fill_frame(slot, 0u, slot->version);
	fill_frame(slot, 1u, slot->version + 1u);
	desc.guest_addr = slot->guest_addr;
	desc.length = FUZZ_BYTES;
	desc.usage = KWFEX_CLIENT_BIDIR_STAGING_V1;
	desc.reserved = 0u;
	return kwfex_client_buffer_init_v1(
		&slot->lifecycle, &desc, UINT64_C(0x1000) + index,
		slot->last_generation, &slot->handle) ==
		KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
}

static int fuzz_read_current(struct fuzz_slot *slot)
{
	struct kwfex_guest_borrow_context_v1 borrower = fuzz_borrower(slot);
	uint64_t copied = 0u;
	enum kwfex_client_buffer_result_v1 result;

	memset(slot->staging, 0, sizeof(slot->staging));
	result = kwfex_client_buffer_stage_read_v1(
		&slot->lifecycle, slot->handle, &borrower, slot->staging,
		FUZZ_BYTES, &copied);
	if (!slot->present)
		return result == KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1 && copied == 0u ?
			0 : 1;
	if (result != KWFEX_CLIENT_BUFFER_OK_V1 || copied != FUZZ_BYTES)
		return 1;
	return memcmp(slot->staging,
		      slot->frames[slot->frame_index] +
			      (slot->guest_addr & (FUZZ_PAGE_SIZE - 1u)),
		      FUZZ_BYTES) == 0 ? 0 : 1;
}

static int fuzz_write_current(struct fuzz_slot *slot, uint64_t committed)
{
	struct kwfex_guest_write_context_v1 writer = fuzz_writer(slot);
	struct kwfex_client_buffer_dirty_hooks_v1 hooks = fuzz_hooks(slot);
	uint8_t before[FUZZ_BYTES];
	uint64_t written = 0u;
	uint32_t i;
	enum kwfex_client_buffer_result_v1 result;

	for (i = 0; i < FUZZ_BYTES; ++i)
		slot->staging[i] = (uint8_t)(0xa1u + i * 3u +
			(uint32_t)(next_random() & 0x1fu));
	memcpy(before, slot->frames[slot->frame_index] +
	       (slot->guest_addr & (FUZZ_PAGE_SIZE - 1u)), FUZZ_BYTES);
	result = kwfex_client_buffer_writeback_v1(
		&slot->lifecycle, slot->handle, &writer, slot->staging,
		FUZZ_BYTES, 0u, 0u, committed, &hooks, &written);
	if (committed == 0u)
		return result == KWFEX_CLIENT_BUFFER_OK_V1 && written == 0u &&
			memcmp(before, slot->frames[slot->frame_index] +
			       (slot->guest_addr & (FUZZ_PAGE_SIZE - 1u)),
			       FUZZ_BYTES) == 0 ? 0 : 1;
	if (!slot->present || !slot->writable) {
		if (result != KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1 || written != 0u)
			return 1;
		return memcmp(before, slot->frames[slot->frame_index] +
			      (slot->guest_addr & (FUZZ_PAGE_SIZE - 1u)),
			      FUZZ_BYTES) == 0 ? 0 : 1;
	}
	if (result != KWFEX_CLIENT_BUFFER_OK_V1 || written != committed)
		return 1;
	if (memcmp(slot->frames[slot->frame_index] +
		   (slot->guest_addr & (FUZZ_PAGE_SIZE - 1u)), slot->staging,
		   (size_t)committed) != 0)
		return 1;
	return memcmp(slot->frames[slot->frame_index] +
		      (slot->guest_addr & (FUZZ_PAGE_SIZE - 1u)) + committed,
		      before + committed, FUZZ_BYTES - (size_t)committed) == 0 ?
		0 : 1;
}

static enum kwfex_client_buffer_revoke_reason_v1 random_revoke_reason(void)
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

	return reasons[next_random() %
		(sizeof(reasons) / sizeof(reasons[0]))];
}

static int fuzz_step(struct fuzz_slot *slot, uint32_t action)
{
	enum kwfex_client_buffer_result_v1 result;

	switch (slot->lifecycle.state) {
	case KWFEX_CLIENT_BUFFER_EMPTY_V1:
	case KWFEX_CLIENT_BUFFER_CLOSED_V1:
		return fuzz_initialize(slot,
			(uint32_t)(slot - slots));
	case KWFEX_CLIENT_BUFFER_READY_V1:
		switch (action % 6u) {
		case 0u:
			return fuzz_read_current(slot);
		case 1u:
			return fuzz_write_current(slot, next_random() %
						 (FUZZ_BYTES + 1u));
		case 2u:
			slot->frame_index ^= 1u;
			++slot->version;
			fill_frame(slot, slot->frame_index, slot->version);
			slot->present = 1u;
			slot->writable = 1u;
			return fuzz_read_current(slot);
		case 3u:
			slot->present = next_random() & 1u;
			slot->writable = next_random() & 1u;
			return 0;
		case 4u:
			result = kwfex_client_buffer_acquire_fence_v1(
				&slot->lifecycle, slot->handle,
				(UINT64_C(0x700000) | next_random()), 1u,
				&slot->fence);
			return result == KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
		default:
			result = kwfex_client_buffer_revoke_v1(
				&slot->lifecycle, slot->handle,
				random_revoke_reason());
			return result == KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
		}
	case KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1:
		if ((action & 1u) != 0u) {
			result = kwfex_client_buffer_revoke_v1(
				&slot->lifecycle, slot->handle,
				random_revoke_reason());
			return result == KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
		}
		return kwfex_client_buffer_complete_fence_v1(
			&slot->lifecycle, slot->fence,
			next_random() % (FUZZ_BYTES + 1u)) ==
			KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
	case KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1:
		return kwfex_client_buffer_complete_fence_v1(
			&slot->lifecycle, slot->fence, FUZZ_BYTES) ==
			KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
	case KWFEX_CLIENT_BUFFER_FENCE_COMPLETE_V1:
		if (action % 3u == 0u) {
			uint64_t completed = slot->lifecycle.completed_bytes;
			uint64_t committed = completed == 0u ? 0u :
				next_random() % (completed + 1u);
			return fuzz_write_current(slot, committed);
		}
		if (action % 3u == 1u) {
			result = kwfex_client_buffer_revoke_v1(
				&slot->lifecycle, slot->handle,
				random_revoke_reason());
			return result == KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
		}
		result = kwfex_client_buffer_reclaim_v1(
			&slot->lifecycle, slot->handle);
		return result == KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
	case KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1:
		result = kwfex_client_buffer_reclaim_v1(
			&slot->lifecycle, slot->handle);
		return result == KWFEX_CLIENT_BUFFER_OK_V1 ? 0 : 1;
	default:
		return 1;
	}
}

static int drain_slot(struct fuzz_slot *slot)
{
	enum kwfex_client_buffer_result_v1 result;

	if (slot->lifecycle.state == KWFEX_CLIENT_BUFFER_READY_V1) {
		result = kwfex_client_buffer_revoke_v1(
			&slot->lifecycle, slot->handle,
			KWFEX_CLIENT_REVOKE_TEARDOWN_V1);
		if (result != KWFEX_CLIENT_BUFFER_OK_V1)
			return 1;
	}
	if (slot->lifecycle.state == KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1) {
		result = kwfex_client_buffer_revoke_v1(
			&slot->lifecycle, slot->handle,
			KWFEX_CLIENT_REVOKE_TEARDOWN_V1);
		if (result != KWFEX_CLIENT_BUFFER_OK_V1)
			return 1;
	}
	if (slot->lifecycle.state ==
	    KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1) {
		result = kwfex_client_buffer_complete_fence_v1(
			&slot->lifecycle, slot->fence, 0u);
		if (result != KWFEX_CLIENT_BUFFER_OK_V1)
			return 1;
	}
	if (slot->lifecycle.state == KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1 ||
	    slot->lifecycle.state == KWFEX_CLIENT_BUFFER_FENCE_COMPLETE_V1) {
		result = kwfex_client_buffer_reclaim_v1(
			&slot->lifecycle, slot->handle);
		if (result != KWFEX_CLIENT_BUFFER_OK_V1)
			return 1;
	}
	return slot->lifecycle.state == KWFEX_CLIENT_BUFFER_CLOSED_V1 ||
		slot->lifecycle.state == KWFEX_CLIENT_BUFFER_EMPTY_V1 ? 0 : 1;
}

int main(void)
{
	uint32_t op;
	uint32_t active_handles = 0u;
	uint32_t active_fences = 0u;
	uint32_t i;

	memset(slots, 0, sizeof(slots));
	for (op = 0; op < FUZZ_OPS; ++op) {
		uint32_t slot_index = next_random() % FUZZ_SLOTS;
		CHECK(fuzz_step(&slots[slot_index], next_random()) == 0);
	}
	for (i = 0; i < FUZZ_SLOTS; ++i) {
		CHECK(drain_slot(&slots[i]) == 0);
		if (slots[i].lifecycle.state != KWFEX_CLIENT_BUFFER_EMPTY_V1 &&
		    slots[i].lifecycle.state != KWFEX_CLIENT_BUFFER_CLOSED_V1)
			++active_handles;
		if (slots[i].lifecycle.state ==
			    KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1 ||
		    slots[i].lifecycle.state ==
			    KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1)
			++active_fences;
	}
	CHECK(active_handles == 0u && active_fences == 0u);
	printf("KWFEX_CLIENT_BUFFER_FUZZ_V1_PASS seed=0x%08x ops=%u active_handles=%u active_fences=%u\n",
	       FUZZ_SEED, FUZZ_OPS, active_handles, active_fences);
	return 0;
}

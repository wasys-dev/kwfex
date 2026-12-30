// SPDX-License-Identifier: MIT
#include "kwfex_client_buffer_v1.h"

#include <stdint.h>

#define KWFEX_LIVE_RESPONSE UINT32_C(0x4b564b31)
#define KWFEX_LIVE_MAX_COMPARE UINT64_C(1048576)

extern int kwfex_resolve_readonly(void *context, uint64_t guest_addr,
				  uint32_t length, const uint8_t **host_span);
extern int kwfex_resolve_writable(void *context, uint64_t guest_addr,
				  uint32_t length, uint8_t **host_span);

static uint32_t live_enabled;
static uint64_t next_dirty_token = 1;

static uint64_t load_u64(const uint8_t *p)
{
	uint64_t value = 0;
	for (uint32_t i = 0; i < 8; ++i)
		value |= (uint64_t)p[i] << (i * 8u);
	return value;
}

static void store_u32(uint8_t *p, uint32_t value)
{
	for (uint32_t i = 0; i < 4; ++i)
		p[i] = (uint8_t)(value >> (i * 8u));
}

static void response(uint8_t *reply, uint32_t status, uint32_t transferred)
{
	store_u32(reply, KWFEX_LIVE_RESPONSE);
	store_u32(reply + 4, status);
	store_u32(reply + 8, transferred & 0xffffu);
	store_u32(reply + 12, 0u);
	store_u32(reply + 16, transferred >> 16);
}

struct compare_state {
	struct kwfex_client_buffer_lifecycle_v1 *right_lifecycle;
	struct kwfex_client_buffer_handle_v1 right_handle;
	const struct kwfex_guest_borrow_context_v1 *reader;
	uint64_t right_offset;
	uint32_t valid;
	uint32_t equal;
};

struct left_state {
	struct compare_state *pair;
	const uint8_t *left;
};

static int compare_right_nested(void *opaque, const uint8_t *right,
				uint32_t length)
{
	struct left_state *state = (struct left_state *)opaque;
	for (uint32_t i = 0; i < length; ++i)
		if (state->left[i] != right[i])
			state->pair->equal = 0;
	return 0;
}

static int compare_left(void *opaque, const uint8_t *left, uint32_t length)
{
	struct compare_state *state = (struct compare_state *)opaque;
	enum kwfex_client_buffer_result_v1 result;
	struct left_state nested = { state, left };
	result = kwfex_client_buffer_borrow_read_v1(
		state->right_lifecycle, state->right_handle, state->reader,
		state->right_offset, length, compare_right_nested, &nested);
	if (result != KWFEX_CLIENT_BUFFER_OK_V1) {
		state->valid = 0;
		return 1;
	}
	return 0;
}

static int compare_ranges(void *context, uint64_t left_addr,
			  uint64_t right_addr, uint32_t length,
			  uint32_t *equal, uint32_t *scanned)
{
	struct kwfex_client_buffer_lifecycle_v1 left_lifecycle = {0};
	struct kwfex_client_buffer_lifecycle_v1 right_lifecycle = {0};
	struct kwfex_client_buffer_handle_v1 left_handle, right_handle;
	struct kwfex_guest_borrow_context_v1 reader = {
		.resolver_context = context,
		.resolve_readonly = kwfex_resolve_readonly,
		.compat_mode = 0,
	};
	struct kwfex_client_buffer_desc_v1 left_desc = {
		.guest_addr = left_addr, .length = length,
		.usage = KWFEX_CLIENT_READ_ONLY_UPLOAD_V1, .reserved = 0,
	};
	struct kwfex_client_buffer_desc_v1 right_desc = {
		.guest_addr = right_addr, .length = length,
		.usage = KWFEX_CLIENT_READ_ONLY_UPLOAD_V1, .reserved = 0,
	};
	int overlap = 0;
	uint64_t offset = 0;

	*equal = 0;
	*scanned = 0;
	if (kwfex_client_buffer_init_v1(&left_lifecycle, &left_desc, 1, 1,
					 &left_handle) != KWFEX_CLIENT_BUFFER_OK_V1 ||
	    kwfex_client_buffer_init_v1(&right_lifecycle, &right_desc, 2, 1,
					 &right_handle) != KWFEX_CLIENT_BUFFER_OK_V1 ||
	    kwfex_client_buffer_ranges_overlap_v1(&left_desc, &right_desc,
						  &overlap) != KWFEX_CLIENT_BUFFER_OK_V1 ||
	    overlap)
		return 0;

	while (offset < length) {
		uint64_t left_va = left_addr + offset;
		uint64_t right_va = right_addr + offset;
		uint64_t step = KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 -
			(left_va & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u));
		uint64_t right_remaining = KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 -
			(right_va & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u));
		struct compare_state state = {
			.right_lifecycle = &right_lifecycle,
			.right_handle = right_handle,
			.reader = &reader,
			.right_offset = offset,
			.valid = 1,
			.equal = 1,
		};
		enum kwfex_client_buffer_result_v1 result;

		if (step > right_remaining)
			step = right_remaining;
		if (step > (uint64_t)length - offset)
			step = (uint64_t)length - offset;
		result = kwfex_client_buffer_borrow_read_v1(
			&left_lifecycle, left_handle, &reader, offset,
			(uint32_t)step, compare_left, &state);
		if (result != KWFEX_CLIENT_BUFFER_OK_V1 || !state.valid)
			return 0;
		offset += step;
		*scanned = (uint32_t)offset;
		if (!state.equal) {
			*equal = 0;
			return 1;
		}
	}
	*equal = 1;
	return 1;
}

static int dirty_begin(void *opaque, uint64_t guest_addr, uint32_t length,
		       uint64_t *token)
{
	(void)opaque;
	(void)guest_addr;
	(void)length;
	if (next_dirty_token == UINT64_MAX)
		return 1;
	*token = next_dirty_token++;
	return 0;
}

static void dirty_commit(void *opaque, uint64_t token, uint64_t guest_addr,
			 uint32_t length)
{
	(void)opaque;
	(void)token;
	(void)guest_addr;
	(void)length;
}

static void dirty_abort(void *opaque, uint64_t token, uint64_t guest_addr,
			uint32_t length)
{
	(void)opaque;
	(void)token;
	(void)guest_addr;
	(void)length;
}

static int writeback_range(void *context, uint64_t source_addr,
			   uint64_t destination_addr, uint32_t length,
			   uint32_t *complete, uint32_t *written)
{
	struct kwfex_client_buffer_lifecycle_v1 source_lifecycle = {0};
	struct kwfex_client_buffer_lifecycle_v1 destination_lifecycle = {0};
	struct kwfex_client_buffer_handle_v1 source_handle, destination_handle;
	struct kwfex_guest_borrow_context_v1 reader = {
		.resolver_context = context,
		.resolve_readonly = kwfex_resolve_readonly,
		.compat_mode = 0,
	};
	struct kwfex_guest_write_context_v1 writer = {
		.resolver_context = context,
		.resolve_writable = kwfex_resolve_writable,
		.compat_mode = 0,
	};
	struct kwfex_client_buffer_desc_v1 source_desc = {
		.guest_addr = source_addr, .length = length,
		.usage = KWFEX_CLIENT_READ_ONLY_UPLOAD_V1, .reserved = 0,
	};
	struct kwfex_client_buffer_desc_v1 destination_desc = {
		.guest_addr = destination_addr, .length = length,
		.usage = KWFEX_CLIENT_WRITE_ONLY_READBACK_V1, .reserved = 0,
	};
	struct kwfex_client_buffer_dirty_hooks_v1 hooks = {
		.notification_context = 0,
		.begin_write = dirty_begin,
		.commit_write = dirty_commit,
		.abort_write = dirty_abort,
	};
	uint8_t staging[4096];
	uint64_t copied = 0, total_written = 0;
	int overlap = 0;
	enum kwfex_client_buffer_result_v1 result;

	*complete = 0;
	*written = 0;
	if (length == 0u || length > sizeof(staging))
		return 0;
	if (kwfex_client_buffer_init_v1(&source_lifecycle, &source_desc, 3, 1,
					 &source_handle) != KWFEX_CLIENT_BUFFER_OK_V1 ||
	    kwfex_client_buffer_init_v1(&destination_lifecycle, &destination_desc,
					 4, 1, &destination_handle) !=
			KWFEX_CLIENT_BUFFER_OK_V1 ||
	    kwfex_client_buffer_ranges_overlap_v1(&source_desc, &destination_desc,
						  &overlap) != KWFEX_CLIENT_BUFFER_OK_V1 ||
	    overlap)
		return 0;

	result = kwfex_client_buffer_stage_read_v1(
		&source_lifecycle, source_handle, &reader, staging,
		sizeof(staging), &copied);
	if (result != KWFEX_CLIENT_BUFFER_OK_V1 || copied != length)
		return 0;
	result = kwfex_client_buffer_writeback_v1(
		&destination_lifecycle, destination_handle, &writer, staging,
		sizeof(staging), 0, 0, length, &hooks, &total_written);
	*written = (uint32_t)total_written;
	*complete = result == KWFEX_CLIENT_BUFFER_OK_V1 &&
		total_written == length;
	return 1;
}

uint32_t kwfex_live_service(void *context, const uint8_t *request,
			    uint8_t *reply)
{
	uint64_t op = load_u64(request);
	uint64_t first = load_u64(request + 8);
	uint64_t second = load_u64(request + 16);
	uint64_t length64 = load_u64(request + 24);
	uint32_t equal = 0, scanned = 0;

	if (op == 1u && first == 0u && second == 0u && length64 == 0u) {
		live_enabled = 1u;
		response(reply, 1u, 0u);
		return 1u;
	}
	if (!live_enabled || length64 == 0u || length64 > KWFEX_LIVE_MAX_COMPARE)
		return 0u;
	if (op == 2u) {
		if (!compare_ranges(context, first, second, (uint32_t)length64,
				    &equal, &scanned))
			return 0u;
		response(reply, equal, scanned);
		return 1u;
	}
	if (op == 3u && length64 <= 4096u) {
		uint32_t complete = 0, written = 0;
		if (!writeback_range(context, first, second, (uint32_t)length64,
				     &complete, &written))
			return 0u;
		response(reply, complete, written);
		return 1u;
	}
	return 0u;
}

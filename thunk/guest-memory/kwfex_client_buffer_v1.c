/* SPDX-License-Identifier: MIT */
#include "kwfex_client_buffer_v1.h"

#include <stddef.h>
#include <string.h>

static int usage_valid(uint32_t usage)
{
	switch (usage) {
	case KWFEX_CLIENT_READ_ONLY_UPLOAD_V1:
	case KWFEX_CLIENT_WRITE_ONLY_READBACK_V1:
	case KWFEX_CLIENT_BIDIR_STAGING_V1:
	case KWFEX_CLIENT_AUDIO_PCM_RING_V1:
		return 1;
	default:
		return 0;
	}
}

static int usage_can_read(uint32_t usage)
{
	return usage == KWFEX_CLIENT_READ_ONLY_UPLOAD_V1 ||
	       usage == KWFEX_CLIENT_BIDIR_STAGING_V1 ||
	       usage == KWFEX_CLIENT_AUDIO_PCM_RING_V1;
}

static int usage_can_write(uint32_t usage)
{
	return usage == KWFEX_CLIENT_WRITE_ONLY_READBACK_V1 ||
	       usage == KWFEX_CLIENT_BIDIR_STAGING_V1 ||
	       usage == KWFEX_CLIENT_AUDIO_PCM_RING_V1;
}

static enum kwfex_client_buffer_result_v1
validate_desc(const struct kwfex_client_buffer_desc_v1 *desc)
{
	if (!desc || desc->reserved != 0u || desc->length == 0u ||
	    !usage_valid(desc->usage))
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (desc->length > UINT64_MAX - desc->guest_addr)
		return KWFEX_CLIENT_BUFFER_ADDR_OVERFLOW_V1;
	if (desc->guest_addr >= KWFEX_GUEST_MEMORY_USER_LIMIT_V1 ||
	    desc->length >
		    KWFEX_GUEST_MEMORY_USER_LIMIT_V1 - desc->guest_addr)
		return KWFEX_CLIENT_BUFFER_NOT_USER_V1;
	return KWFEX_CLIENT_BUFFER_OK_V1;
}

static int handle_matches(
	const struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle)
{
	return lifecycle && handle.id != 0u && handle.generation != 0u &&
	       lifecycle->id == handle.id &&
	       lifecycle->generation == handle.generation;
}

static int state_readable(
	const struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle)
{
	return handle_matches(lifecycle, handle) &&
	       lifecycle->state == KWFEX_CLIENT_BUFFER_READY_V1;
}

static int state_writable(
	const struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle)
{
	return handle_matches(lifecycle, handle) &&
	       (lifecycle->state == KWFEX_CLIENT_BUFFER_READY_V1 ||
		lifecycle->state == KWFEX_CLIENT_BUFFER_FENCE_COMPLETE_V1);
}

static enum kwfex_client_buffer_result_v1
handle_status(const struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	      struct kwfex_client_buffer_handle_v1 handle);

static enum kwfex_client_buffer_result_v1
require_readable(const struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
		 struct kwfex_client_buffer_handle_v1 handle)
{
	enum kwfex_client_buffer_result_v1 result =
		handle_status(lifecycle, handle);

	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_READY_V1)
		return KWFEX_CLIENT_BUFFER_OK_V1;
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1)
		return KWFEX_CLIENT_BUFFER_FENCE_PENDING_V1;
	return KWFEX_CLIENT_BUFFER_REVOKED_V1;
}

static enum kwfex_client_buffer_result_v1
require_writable(const struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
		 struct kwfex_client_buffer_handle_v1 handle)
{
	enum kwfex_client_buffer_result_v1 result =
		handle_status(lifecycle, handle);

	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	if (state_writable(lifecycle, handle))
		return KWFEX_CLIENT_BUFFER_OK_V1;
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1)
		return KWFEX_CLIENT_BUFFER_FENCE_PENDING_V1;
	return KWFEX_CLIENT_BUFFER_REVOKED_V1;
}

static enum kwfex_client_buffer_result_v1
handle_status(const struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	      struct kwfex_client_buffer_handle_v1 handle)
{
	enum kwfex_client_buffer_result_v1 result;

	if (!lifecycle)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (!handle_matches(lifecycle, handle))
		return KWFEX_CLIENT_BUFFER_STALE_HANDLE_V1;
	result = validate_desc(&lifecycle->desc);
	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1 ||
	    lifecycle->state == KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1 ||
	    lifecycle->state == KWFEX_CLIENT_BUFFER_CLOSED_V1)
		return KWFEX_CLIENT_BUFFER_REVOKED_V1;
	return KWFEX_CLIENT_BUFFER_OK_V1;
}

static enum kwfex_client_buffer_result_v1
span_address(const struct kwfex_client_buffer_desc_v1 *desc,
	    uint64_t offset, uint32_t length, uint64_t *guest_addr)
{
	enum kwfex_client_buffer_result_v1 result = validate_desc(desc);

	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	if (!guest_addr || length == 0u)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (offset > desc->length || (uint64_t)length > desc->length - offset)
		return KWFEX_CLIENT_BUFFER_BOUNDS_V1;
	if (offset > UINT64_MAX - desc->guest_addr)
		return KWFEX_CLIENT_BUFFER_ADDR_OVERFLOW_V1;
	*guest_addr = desc->guest_addr + offset;
	return KWFEX_CLIENT_BUFFER_OK_V1;
}

static enum kwfex_client_buffer_result_v1
map_write_result(enum kwfex_guest_write_span_result_v1 result)
{
	switch (result) {
	case KWFEX_GUEST_WRITE_OK_V1:
		return KWFEX_CLIENT_BUFFER_OK_V1;
	case KWFEX_GUEST_WRITE_GUEST_FAULT_V1:
		return KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1;
	case KWFEX_GUEST_WRITE_ADDR_OVERFLOW_V1:
		return KWFEX_CLIENT_BUFFER_ADDR_OVERFLOW_V1;
	case KWFEX_GUEST_WRITE_BOUNDS_EXCEEDED_V1:
		return KWFEX_CLIENT_BUFFER_BOUNDS_V1;
	case KWFEX_GUEST_WRITE_INVALID_ARGUMENT_V1:
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	case KWFEX_GUEST_WRITE_UNAVAILABLE_V1:
		return KWFEX_CLIENT_BUFFER_UNAVAILABLE_V1;
	case KWFEX_GUEST_WRITE_NOT_USER_ADDRESS_V1:
		return KWFEX_CLIENT_BUFFER_NOT_USER_V1;
	case KWFEX_GUEST_WRITE_CONSUMER_ABORT_V1:
		return KWFEX_CLIENT_BUFFER_CALLBACK_ABORT_V1;
	case KWFEX_GUEST_WRITE_OVERLAP_V1:
	default:
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	}
}

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_init_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	const struct kwfex_client_buffer_desc_v1 *desc, uint64_t id,
	uint64_t generation, struct kwfex_client_buffer_handle_v1 *handle)
{
	enum kwfex_client_buffer_result_v1 result = validate_desc(desc);

	if (handle) {
		handle->id = 0u;
		handle->generation = 0u;
	}
	if (!lifecycle || !handle || id == 0u || generation == 0u)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	if (lifecycle->state != KWFEX_CLIENT_BUFFER_EMPTY_V1 &&
	    lifecycle->state != KWFEX_CLIENT_BUFFER_CLOSED_V1)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_CLOSED_V1 &&
	    generation <= lifecycle->generation)
		return KWFEX_CLIENT_BUFFER_STALE_HANDLE_V1;

	memset(lifecycle, 0, sizeof(*lifecycle));
	lifecycle->desc = *desc;
	lifecycle->id = id;
	lifecycle->generation = generation;
	lifecycle->state = KWFEX_CLIENT_BUFFER_READY_V1;
	handle->id = id;
	handle->generation = generation;
	return KWFEX_CLIENT_BUFFER_OK_V1;
}

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_ranges_overlap_v1(
	const struct kwfex_client_buffer_desc_v1 *input,
	const struct kwfex_client_buffer_desc_v1 *output, int *overlap)
{
	enum kwfex_client_buffer_result_v1 result;
	enum kwfex_guest_span_overlap_result_v1 overlap_result;

	if (overlap)
		*overlap = 0;
	if (!input || !output || !overlap)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	result = validate_desc(input);
	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	result = validate_desc(output);
	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	overlap_result = kwfex_guest_spans_overlap_v1(
		input->guest_addr, input->length, output->guest_addr,
		output->length, overlap);
	if (overlap_result == KWFEX_GUEST_OVERLAP_ADDR_OVERFLOW_V1)
		return KWFEX_CLIENT_BUFFER_ADDR_OVERFLOW_V1;
	if (overlap_result == KWFEX_GUEST_OVERLAP_NOT_USER_ADDRESS_V1)
		return KWFEX_CLIENT_BUFFER_NOT_USER_V1;
	if (overlap_result != KWFEX_GUEST_OVERLAP_OK_V1)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	return *overlap ? KWFEX_CLIENT_BUFFER_OVERLAP_V1 :
		KWFEX_CLIENT_BUFFER_OK_V1;
}

struct relay_read_context {
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	kwfex_client_buffer_consume_fn_v1 consume;
	void *consume_context;
	int called;
	enum kwfex_client_buffer_result_v1 result;
};

static int relay_read(void *context, const uint8_t *host_span,
		      uint32_t span_len)
{
	struct relay_read_context *relay =
		(struct relay_read_context *)context;
	int status;

	if (!state_readable(relay->lifecycle, relay->handle)) {
		relay->result = KWFEX_CLIENT_BUFFER_REVOKED_V1;
		return 1;
	}
	relay->called = 1;
	status = relay->consume(relay->consume_context, host_span, span_len);
	if (!state_readable(relay->lifecycle, relay->handle)) {
		relay->result = KWFEX_CLIENT_BUFFER_REVOKED_V1;
		return 1;
	}
	relay->result = status == 0 ? KWFEX_CLIENT_BUFFER_OK_V1 :
		KWFEX_CLIENT_BUFFER_CALLBACK_ABORT_V1;
	return status;
}

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_borrow_read_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle,
	const struct kwfex_guest_borrow_context_v1 *borrower,
	uint64_t buffer_offset, uint32_t length,
	kwfex_client_buffer_consume_fn_v1 consume, void *consume_context)
{
	struct relay_read_context relay;
	struct kwfex_guest_borrow_context_v1 borrow_context;
	enum kwfex_client_buffer_result_v1 result;
	uint64_t guest_addr;
	int status;

	result = require_readable(lifecycle, handle);
	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	if (!usage_can_read(lifecycle->desc.usage))
		return KWFEX_CLIENT_BUFFER_PERMISSION_V1;
	if (!borrower || !consume)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (!borrower->resolve_readonly)
		return KWFEX_CLIENT_BUFFER_UNAVAILABLE_V1;
	if (borrower->compat_mode != 0u)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	result = span_address(&lifecycle->desc, buffer_offset, length,
			      &guest_addr);
	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	if ((uint64_t)length > KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 -
			(guest_addr & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u)))
		return KWFEX_CLIENT_BUFFER_BOUNDS_V1;

	relay.lifecycle = lifecycle;
	relay.handle = handle;
	relay.consume = consume;
	relay.consume_context = consume_context;
	relay.called = 0;
	relay.result = KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1;
	borrow_context = *borrower;
	status = kwfex_guest_borrow_span_v1(
		&borrow_context, guest_addr, length, relay_read, &relay);
	if (relay.called)
		return relay.result;
	if (!state_readable(lifecycle, handle))
		return KWFEX_CLIENT_BUFFER_REVOKED_V1;
	return status == 0 ? KWFEX_CLIENT_BUFFER_INVALID_V1 :
		KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1;
}

struct stage_read_context {
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	uint8_t *staging;
	size_t offset;
	uint32_t copied;
};

static int copy_to_stage(void *context, const uint8_t *host_span,
			 uint32_t span_len)
{
	struct stage_read_context *stage =
		(struct stage_read_context *)context;

	if (!state_readable(stage->lifecycle, stage->handle))
		return 1;
	memcpy(stage->staging + stage->offset, host_span, span_len);
	stage->copied = span_len;
	return 0;
}

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_stage_read_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle,
	const struct kwfex_guest_borrow_context_v1 *borrower,
	uint8_t *staging, uint64_t staging_capacity, uint64_t *copied_bytes)
{
	uint64_t copied = 0u;
	enum kwfex_client_buffer_result_v1 result;

	if (copied_bytes)
		*copied_bytes = 0u;
	if (!copied_bytes)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	result = require_readable(lifecycle, handle);
	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	if (!usage_can_read(lifecycle->desc.usage))
		return KWFEX_CLIENT_BUFFER_PERMISSION_V1;
	if (!borrower || !staging)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (!borrower->resolve_readonly)
		return KWFEX_CLIENT_BUFFER_UNAVAILABLE_V1;
	if (borrower->compat_mode != 0u)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	result = validate_desc(&lifecycle->desc);
	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	if (lifecycle->desc.length > staging_capacity ||
	    lifecycle->desc.length > (uint64_t)SIZE_MAX)
		return KWFEX_CLIENT_BUFFER_BOUNDS_V1;

	while (copied < lifecycle->desc.length) {
		uint64_t guest_addr = lifecycle->desc.guest_addr + copied;
		uint64_t page_remaining = KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 -
			(guest_addr & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u));
		uint64_t remain = lifecycle->desc.length - copied;
		uint32_t step = remain < page_remaining ?
			(uint32_t)remain : (uint32_t)page_remaining;
		struct stage_read_context context;
		struct kwfex_guest_borrow_context_v1 borrow_context;
		int status;

		if (!state_readable(lifecycle, handle)) {
			*copied_bytes = copied;
			return KWFEX_CLIENT_BUFFER_REVOKED_V1;
		}
		context.lifecycle = lifecycle;
		context.handle = handle;
		context.staging = staging;
		context.offset = (size_t)copied;
		context.copied = 0u;
		borrow_context = *borrower;
		status = kwfex_guest_borrow_span_v1(
			&borrow_context, guest_addr, step, copy_to_stage, &context);
		copied += context.copied;
		*copied_bytes = copied;
		if (!state_readable(lifecycle, handle))
			return KWFEX_CLIENT_BUFFER_REVOKED_V1;
		if (status != 0 || context.copied != step)
			return KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1;
	}
	return KWFEX_CLIENT_BUFFER_OK_V1;
}

struct writeback_context {
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle;
	struct kwfex_client_buffer_handle_v1 handle;
	const struct kwfex_guest_write_context_v1 *writer;
	const uint8_t *staging;
	size_t staging_offset;
	uint64_t guest_addr;
	const struct kwfex_client_buffer_dirty_hooks_v1 *dirty_hooks;
	enum kwfex_client_buffer_result_v1 result;
};

static int copy_from_stage(void *context, uint8_t *host_span,
			   uint32_t span_len, uint32_t *committed)
{
	struct writeback_context *writeback =
		(struct writeback_context *)context;
	uint8_t *fresh_host_span = 0;
	uint64_t dirty_token = 0u;
	int status;

	/* The original pointer preceded dirty-begin and is deliberately discarded. */
	(void)host_span;
	*committed = 0u;
	writeback->result = require_writable(writeback->lifecycle,
						      writeback->handle);
	if (writeback->result != KWFEX_CLIENT_BUFFER_OK_V1) {
		return 1;
	}
	status = writeback->dirty_hooks->begin_write(
		writeback->dirty_hooks->notification_context,
		writeback->guest_addr, span_len, &dirty_token);
	if (status != 0) {
		writeback->result = KWFEX_CLIENT_BUFFER_CALLBACK_ABORT_V1;
		return 1;
	}
	if (dirty_token == 0u) {
		writeback->dirty_hooks->abort_write(
			writeback->dirty_hooks->notification_context, dirty_token,
			writeback->guest_addr, span_len);
		writeback->result = KWFEX_CLIENT_BUFFER_CALLBACK_ABORT_V1;
		return 1;
	}
	writeback->result = require_writable(writeback->lifecycle,
						      writeback->handle);
	if (writeback->result != KWFEX_CLIENT_BUFFER_OK_V1) {
		writeback->dirty_hooks->abort_write(
			writeback->dirty_hooks->notification_context, dirty_token,
			writeback->guest_addr, span_len);
		return 1;
	}
	/* A reentrant dirty callback may have remapped or protected this VA. */
	status = writeback->writer->resolve_writable(
		writeback->writer->resolver_context, writeback->guest_addr,
		span_len, &fresh_host_span);
	if (status != 0 || !fresh_host_span) {
		writeback->dirty_hooks->abort_write(
			writeback->dirty_hooks->notification_context, dirty_token,
			writeback->guest_addr, span_len);
		writeback->result = KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1;
		return 1;
	}

	/* The dirty begin hook runs before byte 0; commit observes these bytes. */
	memcpy(fresh_host_span,
	       writeback->staging + writeback->staging_offset,
	       span_len);
	*committed = span_len;
	writeback->dirty_hooks->commit_write(
		writeback->dirty_hooks->notification_context, dirty_token,
		writeback->guest_addr, span_len);
	if (!state_writable(writeback->lifecycle, writeback->handle))
		writeback->result = KWFEX_CLIENT_BUFFER_REVOKED_V1;
	return 0;
}

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_writeback_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle,
	const struct kwfex_guest_write_context_v1 *writer,
	const uint8_t *staging, uint64_t staging_capacity,
	uint64_t guest_offset, uint64_t staging_offset,
	uint64_t committed_bytes,
	const struct kwfex_client_buffer_dirty_hooks_v1 *dirty_hooks,
	uint64_t *written_bytes)
{
	enum kwfex_client_buffer_result_v1 result;
	uint64_t written = 0u;

	if (written_bytes)
		*written_bytes = 0u;
	if (!written_bytes || !lifecycle)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	result = require_writable(lifecycle, handle);
	if (result != KWFEX_CLIENT_BUFFER_OK_V1)
		return result;
	if (!usage_can_write(lifecycle->desc.usage))
		return KWFEX_CLIENT_BUFFER_PERMISSION_V1;
	if (guest_offset > lifecycle->desc.length ||
	    committed_bytes > lifecycle->desc.length - guest_offset ||
	    staging_offset > staging_capacity ||
	    committed_bytes > staging_capacity - staging_offset)
		return KWFEX_CLIENT_BUFFER_BOUNDS_V1;
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_FENCE_COMPLETE_V1 &&
	    (guest_offset > lifecycle->completed_bytes ||
	     committed_bytes > lifecycle->completed_bytes - guest_offset))
		return KWFEX_CLIENT_BUFFER_BOUNDS_V1;
	if (committed_bytes == 0u)
		return KWFEX_CLIENT_BUFFER_OK_V1;
	if (!writer || !writer->resolve_writable || !staging || !dirty_hooks ||
	    !dirty_hooks->begin_write || !dirty_hooks->commit_write ||
	    !dirty_hooks->abort_write)
		return KWFEX_CLIENT_BUFFER_UNAVAILABLE_V1;
	if (writer->compat_mode != 0u)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (staging_offset > (uint64_t)SIZE_MAX ||
	    committed_bytes > (uint64_t)SIZE_MAX - staging_offset)
		return KWFEX_CLIENT_BUFFER_BOUNDS_V1;
	if (guest_offset > UINT64_MAX - lifecycle->desc.guest_addr)
		return KWFEX_CLIENT_BUFFER_ADDR_OVERFLOW_V1;

	while (written < committed_bytes) {
		uint64_t guest_addr = lifecycle->desc.guest_addr + guest_offset +
			written;
		uint64_t page_remaining = KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 -
			(guest_addr & (KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 - 1u));
		uint64_t remain = committed_bytes - written;
		uint32_t step = remain < page_remaining ?
			(uint32_t)remain : (uint32_t)page_remaining;
		struct writeback_context context;
		uint32_t chunk_written = 0u;
		enum kwfex_guest_write_span_result_v1 write_result;

		if (!state_writable(lifecycle, handle)) {
			*written_bytes = written;
			return KWFEX_CLIENT_BUFFER_REVOKED_V1;
		}
		context.lifecycle = lifecycle;
		context.handle = handle;
		context.writer = writer;
		context.staging = staging;
		context.staging_offset = (size_t)(staging_offset + written);
		context.guest_addr = guest_addr;
		context.dirty_hooks = dirty_hooks;
		context.result = KWFEX_CLIENT_BUFFER_OK_V1;
		write_result = kwfex_guest_write_span_checked_v1(
			writer, guest_addr, step, copy_from_stage, &context,
			&chunk_written);
		written += chunk_written;
		*written_bytes = written;
		if (context.result != KWFEX_CLIENT_BUFFER_OK_V1)
			return context.result;
		if (write_result != KWFEX_GUEST_WRITE_OK_V1)
			return map_write_result(write_result);
		if (chunk_written != step)
			return KWFEX_CLIENT_BUFFER_CALLBACK_ABORT_V1;
	}
	return KWFEX_CLIENT_BUFFER_OK_V1;
}

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_acquire_fence_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle, uint64_t fence_id,
	uint32_t staging_owned, struct kwfex_client_buffer_fence_v1 *fence)
{
	if (fence) {
		fence->buffer_id = 0u;
		fence->generation = 0u;
		fence->fence_id = 0u;
	}
	if (!lifecycle || !fence || fence_id == 0u)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (!handle_matches(lifecycle, handle))
		return KWFEX_CLIENT_BUFFER_STALE_HANDLE_V1;
	if (lifecycle->state != KWFEX_CLIENT_BUFFER_READY_V1)
		return lifecycle->state == KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1 ||
			lifecycle->state ==
				KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1 ?
			KWFEX_CLIENT_BUFFER_FENCE_PENDING_V1 :
			KWFEX_CLIENT_BUFFER_REVOKED_V1;
	if (staging_owned != 1u)
		return KWFEX_CLIENT_BUFFER_STAGING_REQUIRED_V1;
	lifecycle->state = KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1;
	lifecycle->active_fence_id = fence_id;
	lifecycle->staging_owned = 1u;
	fence->buffer_id = handle.id;
	fence->generation = handle.generation;
	fence->fence_id = fence_id;
	return KWFEX_CLIENT_BUFFER_OK_V1;
}

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_complete_fence_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_fence_v1 fence, uint64_t completed_bytes)
{
	if (!lifecycle)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (fence.buffer_id != lifecycle->id ||
	    fence.generation != lifecycle->generation)
		return KWFEX_CLIENT_BUFFER_STALE_HANDLE_V1;
	if (fence.fence_id == 0u || fence.fence_id != lifecycle->active_fence_id)
		return KWFEX_CLIENT_BUFFER_FENCE_MISMATCH_V1;
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1) {
		lifecycle->completed_bytes = 0u;
		lifecycle->state = KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1;
		return KWFEX_CLIENT_BUFFER_OK_V1;
	}
	if (lifecycle->state != KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1)
		return KWFEX_CLIENT_BUFFER_FENCE_MISMATCH_V1;
	if (completed_bytes > lifecycle->desc.length)
		return KWFEX_CLIENT_BUFFER_BOUNDS_V1;
	lifecycle->completed_bytes = completed_bytes;
	lifecycle->state = KWFEX_CLIENT_BUFFER_FENCE_COMPLETE_V1;
	return KWFEX_CLIENT_BUFFER_OK_V1;
}

static int revoke_reason_valid(enum kwfex_client_buffer_revoke_reason_v1 reason)
{
	switch (reason) {
	case KWFEX_CLIENT_REVOKE_COW_V1:
	case KWFEX_CLIENT_REVOKE_DIRTY_V1:
	case KWFEX_CLIENT_REVOKE_MPROTECT_V1:
	case KWFEX_CLIENT_REVOKE_MUNMAP_V1:
	case KWFEX_CLIENT_REVOKE_MREMAP_V1:
	case KWFEX_CLIENT_REVOKE_FORK_V1:
	case KWFEX_CLIENT_REVOKE_CALLBACK_V1:
	case KWFEX_CLIENT_REVOKE_TEARDOWN_V1:
	case KWFEX_CLIENT_REVOKE_FAULT_V1:
		return 1;
	default:
		return 0;
	}
}

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_revoke_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle,
	enum kwfex_client_buffer_revoke_reason_v1 reason)
{
	if (!lifecycle || !revoke_reason_valid(reason))
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (!handle_matches(lifecycle, handle))
		return KWFEX_CLIENT_BUFFER_STALE_HANDLE_V1;
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_READY_V1) {
		lifecycle->state = KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1;
		return KWFEX_CLIENT_BUFFER_OK_V1;
	}
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1) {
		lifecycle->state = KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1;
		return KWFEX_CLIENT_BUFFER_OK_V1;
	}
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_FENCE_COMPLETE_V1) {
		lifecycle->state = KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1;
		lifecycle->completed_bytes = 0u;
		return KWFEX_CLIENT_BUFFER_OK_V1;
	}
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1 ||
	    lifecycle->state == KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1)
		return KWFEX_CLIENT_BUFFER_OK_V1;
	return KWFEX_CLIENT_BUFFER_INVALID_V1;
}

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_reclaim_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle)
{
	if (!lifecycle)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	if (!handle_matches(lifecycle, handle))
		return KWFEX_CLIENT_BUFFER_STALE_HANDLE_V1;
	if (lifecycle->state == KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1 ||
	    lifecycle->state == KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1)
		return KWFEX_CLIENT_BUFFER_FENCE_PENDING_V1;
	if (lifecycle->state != KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1 &&
	    lifecycle->state != KWFEX_CLIENT_BUFFER_FENCE_COMPLETE_V1)
		return KWFEX_CLIENT_BUFFER_INVALID_V1;
	lifecycle->state = KWFEX_CLIENT_BUFFER_CLOSED_V1;
	lifecycle->active_fence_id = 0u;
	lifecycle->completed_bytes = 0u;
	lifecycle->staging_owned = 0u;
	return KWFEX_CLIENT_BUFFER_OK_V1;
}

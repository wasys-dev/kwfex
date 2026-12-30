/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_CLIENT_BUFFER_V1_H
#define KWFEX_CLIENT_BUFFER_V1_H

#include <stdint.h>

#include "kwfex_guest_memory_v1.h"
#include "kwfex_guest_write_span_v1.h"

#ifdef __cplusplus
extern "C" {
#endif

enum kwfex_client_buffer_usage_v1 {
	/* Guest-owned immutable input, consumed by a client. */
	KWFEX_CLIENT_READ_ONLY_UPLOAD_V1 = 1,
	/* Guest-owned output; the client writes only an exact committed range. */
	KWFEX_CLIENT_WRITE_ONLY_READBACK_V1 = 2,
	/* Guest buffer transferred both ways through caller-owned staging. */
	KWFEX_CLIENT_BIDIR_STAGING_V1 = 3,
	/* Fenced audio ring; asynchronous access requires owned staging. */
	KWFEX_CLIENT_AUDIO_PCM_RING_V1 = 4
};

enum kwfex_client_buffer_result_v1 {
	KWFEX_CLIENT_BUFFER_OK_V1 = 0,
	KWFEX_CLIENT_BUFFER_INVALID_V1 = 1,
	KWFEX_CLIENT_BUFFER_UNAVAILABLE_V1 = 2,
	KWFEX_CLIENT_BUFFER_GUEST_FAULT_V1 = 3,
	KWFEX_CLIENT_BUFFER_ADDR_OVERFLOW_V1 = 4,
	KWFEX_CLIENT_BUFFER_BOUNDS_V1 = 5,
	KWFEX_CLIENT_BUFFER_NOT_USER_V1 = 6,
	KWFEX_CLIENT_BUFFER_PERMISSION_V1 = 7,
	KWFEX_CLIENT_BUFFER_CALLBACK_ABORT_V1 = 8,
	KWFEX_CLIENT_BUFFER_REVOKED_V1 = 9,
	KWFEX_CLIENT_BUFFER_STALE_HANDLE_V1 = 10,
	KWFEX_CLIENT_BUFFER_FENCE_PENDING_V1 = 11,
	KWFEX_CLIENT_BUFFER_FENCE_MISMATCH_V1 = 12,
	KWFEX_CLIENT_BUFFER_OVERLAP_V1 = 13,
	KWFEX_CLIENT_BUFFER_STAGING_REQUIRED_V1 = 14
};

enum kwfex_client_buffer_state_v1 {
	KWFEX_CLIENT_BUFFER_EMPTY_V1 = 0,
	KWFEX_CLIENT_BUFFER_READY_V1 = 1,
	KWFEX_CLIENT_BUFFER_FENCE_IN_FLIGHT_V1 = 2,
	KWFEX_CLIENT_BUFFER_FENCE_COMPLETE_V1 = 3,
	KWFEX_CLIENT_BUFFER_REVOKED_IN_FLIGHT_V1 = 4,
	KWFEX_CLIENT_BUFFER_RECLAIMABLE_V1 = 5,
	KWFEX_CLIENT_BUFFER_CLOSED_V1 = 6
};

enum kwfex_client_buffer_revoke_reason_v1 {
	KWFEX_CLIENT_REVOKE_COW_V1 = 1,
	KWFEX_CLIENT_REVOKE_DIRTY_V1 = 2,
	KWFEX_CLIENT_REVOKE_MPROTECT_V1 = 3,
	KWFEX_CLIENT_REVOKE_MUNMAP_V1 = 4,
	KWFEX_CLIENT_REVOKE_MREMAP_V1 = 5,
	KWFEX_CLIENT_REVOKE_FORK_V1 = 6,
	KWFEX_CLIENT_REVOKE_CALLBACK_V1 = 7,
	KWFEX_CLIENT_REVOKE_TEARDOWN_V1 = 8,
	KWFEX_CLIENT_REVOKE_FAULT_V1 = 9
};

/* Guest-facing data contains only guest VA, byte length, and a typed class. */
struct kwfex_client_buffer_desc_v1 {
	uint64_t guest_addr;
	uint64_t length;
	uint32_t usage;
	uint32_t reserved;
};

/* Opaque tokens are numeric identities only; they contain no host address. */
struct kwfex_client_buffer_handle_v1 {
	uint64_t id;
	uint64_t generation;
};

struct kwfex_client_buffer_fence_v1 {
	uint64_t buffer_id;
	uint64_t generation;
	uint64_t fence_id;
};

/* Host-private lifecycle record. It is pointer-free and zero-initialized. */
struct kwfex_client_buffer_lifecycle_v1 {
	struct kwfex_client_buffer_desc_v1 desc;
	uint64_t id;
	uint64_t generation;
	uint64_t active_fence_id;
	uint64_t completed_bytes;
	uint32_t state;
	uint32_t staging_owned;
};

typedef int (*kwfex_client_buffer_consume_fn_v1)(
	void *consume_context, const uint8_t *read_only_span, uint32_t span_len);

typedef int (*kwfex_client_buffer_dirty_begin_fn_v1)(
	void *notification_context, uint64_t guest_addr, uint32_t span_len,
	uint64_t *dirty_token);
/* A successful begin must return a nonzero token that commit/abort retires. */
typedef void (*kwfex_client_buffer_dirty_commit_fn_v1)(
	void *notification_context, uint64_t dirty_token, uint64_t guest_addr,
	uint32_t committed_len);
typedef void (*kwfex_client_buffer_dirty_abort_fn_v1)(
	void *notification_context, uint64_t dirty_token, uint64_t guest_addr,
	uint32_t attempted_len);

struct kwfex_client_buffer_dirty_hooks_v1 {
	void *notification_context;
	kwfex_client_buffer_dirty_begin_fn_v1 begin_write;
	kwfex_client_buffer_dirty_commit_fn_v1 commit_write;
	kwfex_client_buffer_dirty_abort_fn_v1 abort_write;
};

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_init_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	const struct kwfex_client_buffer_desc_v1 *desc, uint64_t id,
	uint64_t generation, struct kwfex_client_buffer_handle_v1 *handle);

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_ranges_overlap_v1(
	const struct kwfex_client_buffer_desc_v1 *input,
	const struct kwfex_client_buffer_desc_v1 *output, int *overlap);

/* Borrow one validated page-local read span; the pointer stays in consume. */
enum kwfex_client_buffer_result_v1
kwfex_client_buffer_borrow_read_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle,
	const struct kwfex_guest_borrow_context_v1 *borrower,
	uint64_t buffer_offset, uint32_t length,
	kwfex_client_buffer_consume_fn_v1 consume, void *consume_context);

/* Copy a multi-page input into caller-owned staging, re-resolving each page. */
enum kwfex_client_buffer_result_v1
kwfex_client_buffer_stage_read_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle,
	const struct kwfex_guest_borrow_context_v1 *borrower,
	uint8_t *staging, uint64_t staging_capacity, uint64_t *copied_bytes);

/* Write back exactly [staging_offset, staging_offset + committed_bytes). */
enum kwfex_client_buffer_result_v1
kwfex_client_buffer_writeback_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle,
	const struct kwfex_guest_write_context_v1 *writer,
	const uint8_t *staging, uint64_t staging_capacity,
	uint64_t guest_offset, uint64_t staging_offset,
	uint64_t committed_bytes,
	const struct kwfex_client_buffer_dirty_hooks_v1 *dirty_hooks,
	uint64_t *written_bytes);

/*
 * Async access is admitted only when the caller attests that its separate
 * staging allocation is owned through fence retirement. This API stores no
 * pointer and does not allocate or validate that external allocation.
 */
enum kwfex_client_buffer_result_v1
kwfex_client_buffer_acquire_fence_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle, uint64_t fence_id,
	uint32_t staging_owned, struct kwfex_client_buffer_fence_v1 *fence);

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_complete_fence_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_fence_v1 fence,
	uint64_t completed_bytes);

enum kwfex_client_buffer_result_v1
kwfex_client_buffer_revoke_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle,
	enum kwfex_client_buffer_revoke_reason_v1 reason);

/* Reclamation succeeds only after any acquired fence has retired. */
enum kwfex_client_buffer_result_v1
kwfex_client_buffer_reclaim_v1(
	struct kwfex_client_buffer_lifecycle_v1 *lifecycle,
	struct kwfex_client_buffer_handle_v1 handle);

#ifdef __cplusplus
}
#endif

#endif

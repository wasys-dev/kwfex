/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_GUEST_WRITE_SPAN_V1_H
#define KWFEX_GUEST_WRITE_SPAN_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_GUEST_WRITE_PAGE_SIZE_V1 UINT64_C(4096)
#define KWFEX_GUEST_WRITE_USER_LIMIT_V1 (UINT64_C(1) << 47)

enum kwfex_guest_write_span_result_v1 {
	KWFEX_GUEST_WRITE_OK_V1 = 0,
	KWFEX_GUEST_WRITE_GUEST_FAULT_V1 = 1,
	KWFEX_GUEST_WRITE_ADDR_OVERFLOW_V1 = 2,
	KWFEX_GUEST_WRITE_BOUNDS_EXCEEDED_V1 = 3,
	KWFEX_GUEST_WRITE_INVALID_ARGUMENT_V1 = 4,
	KWFEX_GUEST_WRITE_UNAVAILABLE_V1 = 5,
	KWFEX_GUEST_WRITE_NOT_USER_ADDRESS_V1 = 6,
	KWFEX_GUEST_WRITE_CONSUMER_ABORT_V1 = 7,
	KWFEX_GUEST_WRITE_OVERLAP_V1 = 8
};

enum kwfex_guest_span_overlap_result_v1 {
	KWFEX_GUEST_OVERLAP_OK_V1 = 0,
	KWFEX_GUEST_OVERLAP_INVALID_ARGUMENT_V1 = 1,
	KWFEX_GUEST_OVERLAP_ADDR_OVERFLOW_V1 = 2,
	KWFEX_GUEST_OVERLAP_NOT_USER_ADDRESS_V1 = 3
};

/*
 * One synchronous mutable borrow. The consumer writes only within host_span,
 * sets committed to the exact number of bytes it committed (0..span_len), and
 * does not retain the pointer. If it returns nonzero, committed still reports
 * any prefix already written so a stateful stream can advance without replay.
 */
typedef int (*kwfex_guest_write_consume_fn_v1)(
	void *consume_context, uint8_t *host_span, uint32_t span_len,
	uint32_t *committed);

/* The resolver must prove PTE_P | PTE_U | PTE_W and preserve fault state. */
typedef int (*kwfex_guest_resolve_writable_fn_v1)(
	void *resolver_context, uint64_t guest_addr, uint32_t length,
	uint8_t **host_span);

struct kwfex_guest_write_context_v1 {
	void *resolver_context;
	kwfex_guest_resolve_writable_fn_v1 resolve_writable;
	uint32_t compat_mode;
};

typedef int (*kwfex_guest_fault_state_save_fn_v1)(
	void *fault_context, uint64_t *fault_addr, uint32_t *fault_access);
typedef void (*kwfex_guest_fault_state_restore_fn_v1)(
	void *fault_context, uint64_t fault_addr, uint32_t fault_access);

struct kwfex_guest_write_preflight_context_v1 {
	const struct kwfex_guest_write_context_v1 *writer;
	void *fault_context;
	kwfex_guest_fault_state_save_fn_v1 save_fault_state;
	kwfex_guest_fault_state_restore_fn_v1 restore_fault_state;
};

/*
 * Validate one page-local user span and expose its mutable host slice only to
 * one synchronous consumer call. `written` is zeroed before validation and
 * receives the exact committed prefix, including when the consumer aborts.
 * The helper stores no pointer and performs no intermediate copy.
 */
enum kwfex_guest_write_span_result_v1
kwfex_guest_write_span_checked_v1(
	const struct kwfex_guest_write_context_v1 *writer, uint64_t guest_addr,
	uint32_t length, kwfex_guest_write_consume_fn_v1 consume,
	void *consume_context, uint32_t *written);

/*
 * Probe up to max_pages contiguous output pages without invoking a consumer or
 * modifying bytes. A blocked page returns GUEST_FAULT while preserving the
 * ready prefix count. Fault-state callbacks are mandatory and restore the
 * original fields on every probe exit. The actual write must still resolve
 * the mapping again through kwfex_guest_write_span_checked_v1.
 */
enum kwfex_guest_write_span_result_v1
kwfex_guest_write_preflight_v1(
	const struct kwfex_guest_write_preflight_context_v1 *preflight,
	uint64_t in_addr, uint64_t in_length, uint64_t out_addr,
	uint64_t out_length, uint32_t max_pages, uint64_t *ready_bytes);

/*
 * Reject overlapping or invalid guest input/output ranges before acquiring
 * either borrow. Empty ranges never overlap; nonempty ranges are half-open.
 */
enum kwfex_guest_span_overlap_result_v1
kwfex_guest_spans_overlap_v1(uint64_t in_addr, uint64_t in_length,
			     uint64_t out_addr, uint64_t out_length,
			     int *overlap);

#ifdef __cplusplus
}
#endif

#endif

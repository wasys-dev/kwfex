/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_GUEST_MEMORY_V1_H
#define KWFEX_GUEST_MEMORY_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_GUEST_MEMORY_PAGE_SIZE_V1 UINT64_C(4096)
#define KWFEX_GUEST_MEMORY_USER_LIMIT_V1 (UINT64_C(1) << 47)

enum kwfex_guest_read_span_result_v1 {
	KWFEX_GUEST_SPAN_OK_V1 = 0,
	KWFEX_GUEST_SPAN_GUEST_FAULT_V1 = 1,
	KWFEX_GUEST_SPAN_ADDR_OVERFLOW_V1 = 2,
	KWFEX_GUEST_SPAN_BOUNDS_EXCEEDED_V1 = 3,
	KWFEX_GUEST_SPAN_INVALID_ARGUMENT_V1 = 4,
	KWFEX_GUEST_SPAN_UNAVAILABLE_V1 = 5,
	KWFEX_GUEST_SPAN_NOT_USER_ADDRESS_V1 = 6
};

/* Same callback geometry as Desktop's kwfex_read_span(ctx, va, len, dest). */
typedef int (*kwfex_guest_read_span_fn_v1)(void *context, uint64_t guest_addr,
					   uint32_t length,
					   uint8_t *destination);

struct kwfex_guest_span_reader_v1 {
	void *context;
	kwfex_guest_read_span_fn_v1 read_span;
};

/* Namespaced equivalents of Z2's synchronous borrow/consume callback types. */
typedef int (*kwfex_guest_span_consume_fn_v1)(void *consume_context,
					      const uint8_t *host_span,
					      uint32_t span_len);
typedef int (*kwfex_guest_borrow_fn_v1)(void *context, uint64_t guest_addr,
					uint32_t length,
					kwfex_guest_span_consume_fn_v1 consume,
					void *consume_context);

/*
 * A resolver may return a host slice only for a mapped, readable user page
 * (including PTE_U validation). The slice is borrowed by the C2 wrapper and
 * is passed only to its synchronous consumer; it must not be retained.
 * Resolver failures must leave the embedding CPU's fault bookkeeping intact.
 */
typedef int (*kwfex_guest_resolve_readonly_fn_v1)(
	void *resolver_context, uint64_t guest_addr, uint32_t length,
	const uint8_t **host_span);

struct kwfex_guest_borrow_context_v1 {
	void *resolver_context;
	kwfex_guest_resolve_readonly_fn_v1 resolve_readonly;
	uint32_t compat_mode;
};

/*
 * Validate one page-local x86-64 user span, then delegate directly into the
 * caller's destination. This function owns no scratch buffer, transaction,
 * mapping cache, or retained pointer. The callback must leave destination
 * unchanged on failure; the pinned kwemu adapter achieves that by resolving
 * readPtr before its single memcpy.
 */
enum kwfex_guest_read_span_result_v1
kwfex_guest_read_span_checked_v1(
	const struct kwfex_guest_span_reader_v1 *reader, uint64_t guest_addr,
	uint32_t length, uint8_t *destination);

/*
 * `context` is a struct kwfex_guest_span_reader_v1. Return convention matches
 * the page callback expected by kwfex_thunk_checksum_handle_v1_paged:
 * zero on success, nonzero on any invalid, unavailable, or fault result.
 */
int kwfex_guest_read_span_adapter_v1(void *context, uint64_t guest_addr,
				     uint32_t length, uint8_t *destination);

/*
 * Z2-compatible single-page borrower. It validates geometry and mode, asks
 * the resolver to validate PTE_U/read permission, and invokes consume inline
 * with the transient const slice. No host pointer is returned or retained.
 * Resolver/consumer status is propagated; invalid input returns nonzero.
 */
int kwfex_guest_borrow_span_v1(void *context, uint64_t guest_addr,
			       uint32_t length,
			       kwfex_guest_span_consume_fn_v1 consume,
			       void *consume_context);

#ifdef __cplusplus
}
#endif

#endif

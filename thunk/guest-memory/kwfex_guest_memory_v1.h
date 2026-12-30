/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_GUEST_MEMORY_V1_H
#define KWFEX_GUEST_MEMORY_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_GUEST_MEMORY_PAGE_SIZE 4096u
#define KWFEX_GUEST_READ_MAX_BYTES_V1 UINT32_C(1048576)

enum kwfex_guest_page_read_result_v1 {
	KWFEX_GUEST_PAGE_READ_OK_V1 = 0,
	KWFEX_GUEST_PAGE_READ_FAULT_V1 = 1,
	KWFEX_GUEST_PAGE_READ_ERROR_V1 = 2
};

enum kwfex_guest_read_result_v1 {
	KWFEX_GUEST_READ_OK_V1 = 0,
	KWFEX_GUEST_READ_GUEST_FAULT_V1 = 1,
	KWFEX_GUEST_READ_ADDR_OVERFLOW_V1 = 2,
	KWFEX_GUEST_READ_BOUNDS_EXCEEDED_V1 = 3,
	KWFEX_GUEST_READ_INVALID_ARGUMENT_V1 = 4,
	KWFEX_GUEST_READ_CALLBACK_ERROR_V1 = 5,
	KWFEX_GUEST_READ_CONSUMER_ERROR_V1 = 6
};

enum kwfex_guest_consume_result_v1 {
	KWFEX_GUEST_CONSUME_OK_V1 = 0,
	KWFEX_GUEST_CONSUME_ERROR_V1 = 1
};

/* One-page copy only. The callback must not retain destination or page state. */
typedef enum kwfex_guest_page_read_result_v1
(*kwfex_guest_page_read_fn_v1)(void *context, uint64_t page_base,
				       uint32_t page_offset, uint32_t length,
				       uint8_t *destination,
				       uint64_t *fault_addr);

struct kwfex_guest_reader_v1 {
	void *context;
	kwfex_guest_page_read_fn_v1 read_page;
};

/*
 * The sink is a per-request transaction. begin() opens private pending state;
 * consume_span() receives only one page-local span; finish() publishes only
 * after the complete guest range has been read; abort() discards all pending
 * state. A failed begin does not open a transaction and is not followed by
 * abort(). Once begin succeeds, every non-success path calls abort exactly
 * once. No sink may retain page_bytes after consume_span returns.
 */
struct kwfex_guest_stream_sink_v1 {
	void *context;
	enum kwfex_guest_consume_result_v1 (*begin)(void *context,
						     uint64_t guest_addr,
						     uint32_t length);
	enum kwfex_guest_consume_result_v1 (*consume_span)(void *context,
							    uint64_t guest_addr,
							    const uint8_t *page_bytes,
							    uint32_t length);
	enum kwfex_guest_consume_result_v1 (*finish)(void *context);
	void (*abort)(void *context);
};

/*
 * Stateless page walk with at most one 4 KiB scratch page. The service result
 * is all-or-nothing: the sink publishes only from finish(), and abort() drops
 * any spans already consumed if a later page faults or a callback fails.
 */
enum kwfex_guest_read_result_v1
kwfex_guest_read_stream_v1(const struct kwfex_guest_reader_v1 *reader,
			   uint64_t guest_addr, uint32_t length,
			   uint8_t *page_scratch,
			   size_t page_scratch_capacity,
			   const struct kwfex_guest_stream_sink_v1 *sink,
			   uint64_t *fault_addr);

#ifdef __cplusplus
}
#endif

#endif

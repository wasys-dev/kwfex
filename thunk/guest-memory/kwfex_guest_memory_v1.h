/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_THUNK_GUEST_MEMORY_V1_H
#define KWFEX_THUNK_GUEST_MEMORY_V1_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_GUEST_MEMORY_PAGE_SIZE UINT32_C(4096)
/* Must match C1's KWFEX_THUNK_ZLIB_MAX_LEN in byte-packet ABI v1. */
#define KWFEX_GUEST_READ_MAX_BYTES_V1 UINT32_C(1048576)

enum kwfex_guest_page_read_result_v1 {
	KWFEX_GUEST_PAGE_READ_OK_V1 = 0,
	KWFEX_GUEST_PAGE_READ_FAULT_V1 = 1,
};

enum kwfex_guest_read_result_v1 {
	KWFEX_GUEST_READ_OK_V1 = 0,
	KWFEX_GUEST_READ_GUEST_FAULT_V1 = 1,
	KWFEX_GUEST_READ_ADDR_OVERFLOW_V1 = 2,
	KWFEX_GUEST_READ_BOUNDS_EXCEEDED_V1 = 3,
	KWFEX_GUEST_READ_INVALID_ARGUMENT_V1 = 4,
	KWFEX_GUEST_READ_CALLBACK_ERROR_V1 = 5,
};

/*
 * Copy exactly one page-local span into destination. The callback must not
 * retain destination or any translated page pointer after it returns. On a
 * page fault it returns KWFEX_GUEST_PAGE_READ_FAULT_V1 and writes the exact
 * faulting guest byte address to fault_addr. No host pointer is returned to
 * the guest or retained by this API.
 */
typedef enum kwfex_guest_page_read_result_v1
(*kwfex_guest_page_read_fn_v1)(void *context, uint64_t page_base,
			       uint32_t page_offset, uint32_t length,
			       uint8_t *destination, uint64_t *fault_addr);

struct kwfex_guest_reader_v1 {
	void *context;
	kwfex_guest_page_read_fn_v1 read_page;
};

/*
 * Read [guest_addr, guest_addr + length) with an ordered, page-local walk.
 * destination and scratch must be distinct, non-overlapping host buffers;
 * scratch_capacity and destination_capacity describe their actual sizes.
 * Every page span is staged in scratch first. destination is changed only
 * after the entire read succeeds. Once the page walk starts, scratch is
 * scratch[0:length] is cleared on success or failure, so faults never leave
 * a copied prefix behind. Preflight rejections leave both buffers unchanged.
 *
 * This function stores no page pointer or mapping state between calls. A
 * caller should create the reader from the active upstream page-access path
 * for each request and discard that context at guest exit.
 */
enum kwfex_guest_read_result_v1
kwfex_guest_read_exact_v1(const struct kwfex_guest_reader_v1 *reader,
			  uint64_t guest_addr, uint32_t length,
			  uint8_t *destination,
			  size_t destination_capacity,
			  uint8_t *scratch, size_t scratch_capacity,
			  uint64_t *fault_addr);

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_THUNK_GUEST_MEMORY_V1_H */

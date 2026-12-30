// SPDX-License-Identifier: MIT
#ifndef KWFEX_THUNK_CHECKSUM_SERVICE_V1_BORROW_H
#define KWFEX_THUNK_CHECKSUM_SERVICE_V1_BORROW_H

#include "checksum_service.h"
#include "checksum_service_v1.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Synchronous read-only span consumer passed by the service into the embedding
// layer's borrow callback.
//
// Lifetime & isolation contract:
// - `host_span` is a transient, read-only pointer to `span_len` contiguous,
//   already-validated bytes from ONE <= 4 KiB guest page.
// - Valid ONLY during this synchronous call; never stored in any struct,
//   global, or wire packet, and never returned to any caller.
// - Returns 0 on success; nonzero aborts immediately with zero partial commit.
typedef int (*kwfex_thunk_span_consume_fn)(void *consume_ctx,
                                           const uint8_t *host_span,
                                           uint32_t span_len);

// Guest single-page read-only borrow/consume provider (e.g. C2).
//
// Contract for [guest_addr, guest_addr + len) (guaranteed 1 <= len <= 4096 and
// never crossing a 4 KiB guest page boundary):
// - Translate and validate `guest_addr` for read access without ever treating
//   `guest_addr` as a host pointer.
// - On invalid/unmapped/faulting access: return nonzero WITHOUT calling consume.
// - On valid access: synchronously call consume(consume_ctx, ro_page_ptr, len)
//   EXACTLY ONCE with zero copy into a scratch buffer, and return its status.
// - Never retain `ro_page_ptr`, `consume`, or `consume_ctx` after returning.
// - Never export any host address out of this interface.
typedef int (*kwfex_thunk_guest_borrow_fn)(void *ctx,
                                           uint64_t guest_addr,
                                           uint32_t len,
                                           kwfex_thunk_span_consume_fn consume,
                                           void *consume_ctx);

// Zero-copy synchronous v1 32B/20B LE wire handler using single-page read-only
// borrow/consume callbacks (eliminates scratch/chunk_buf memcpy completely).
//
// - Existing kwfex_thunk_checksum_handle_v1_paged() remains unchanged as the
//   copy-path control.
// - `max_chunk == 0` selects KWFEX_THUNK_SVC_PAGE_BYTES (4096); values > 4096
//   are clamped down to 4096 so no borrow ever crosses a 4 KiB page boundary.
// - Rejects skipped, duplicated, NULL, or short/mismatched consume deliveries
//   as KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT (7) with result=0, used_thunk=0.
// - Discards any running checksum immediately on the first fault/error.
// - Strictly CPU-independent and freestanding-C11 compatible.
uint16_t kwfex_thunk_checksum_handle_v1_borrow(
    const struct kwfex_thunk_checksum_config *cfg,
    const uint8_t *req_pkt,
    uint32_t req_len,
    uint8_t *resp_pkt,
    uint32_t resp_cap,
    kwfex_thunk_guest_borrow_fn borrower,
    void *borrow_ctx,
    uint32_t max_chunk,
    uint32_t *used_thunk);

#ifdef __cplusplus
}
#endif

#endif // KWFEX_THUNK_CHECKSUM_SERVICE_V1_BORROW_H

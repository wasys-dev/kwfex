// SPDX-License-Identifier: MIT
#ifndef KWFEX_THUNK_CHECKSUM_SERVICE_V1_H
#define KWFEX_THUNK_CHECKSUM_SERVICE_V1_H

#include "checksum_service.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Standalone wire-contract constants matching C1's THUNK-ABI-CONTRACT-V1.md
// bit-for-bit. Prefixed with KWFEX_THUNK_SVC_V1_* so linking alongside
// thunk/abi/kwfex_thunk_abi_v1.h has zero macro or symbol collisions.
#define KWFEX_THUNK_SVC_V1_ABI_VERSION 1u
#define KWFEX_THUNK_SVC_V1_REQ_BYTES 32u
#define KWFEX_THUNK_SVC_V1_RESP_BYTES 20u
#define KWFEX_THUNK_SVC_V1_MAX_LEN UINT32_C(1048576)

#define KWFEX_THUNK_SVC_V1_OP_NONE 0u
#define KWFEX_THUNK_SVC_V1_OP_CRC32 1u
#define KWFEX_THUNK_SVC_V1_OP_ADLER32 2u

// Fixed wire uint16_t status values (never native enum representations).
#define KWFEX_THUNK_SVC_V1_STATUS_OK 0u
#define KWFEX_THUNK_SVC_V1_STATUS_DISABLED 1u
#define KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE 2u
#define KWFEX_THUNK_SVC_V1_STATUS_INVALID_VERSION 3u
#define KWFEX_THUNK_SVC_V1_STATUS_INVALID_OP 4u
#define KWFEX_THUNK_SVC_V1_STATUS_INVALID_FLAGS 5u
#define KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED 6u
#define KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT 7u
#define KWFEX_THUNK_SVC_V1_STATUS_TRUNCATED_PACKET 8u
#define KWFEX_THUNK_SVC_V1_STATUS_ADDR_OVERFLOW 9u
#define KWFEX_THUNK_SVC_V1_STATUS_INVALID_MAGIC 10u
#define KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE 11u
#define KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT 12u
#define KWFEX_THUNK_SVC_V1_STATUS_INVALID_STATUS 13u

// Guest read callback supplied by the embedding layer (e.g. C2).
// Must return 0 iff ALL `len` bytes from [guest_addr, guest_addr + len) were
// copied into `dst`. Nonzero indicates a fault; partial checksums are discarded.
// Never serialized into wire packets and never retained across calls.
typedef int (*kwfex_thunk_guest_read_fn)(void *ctx,
                                         uint64_t guest_addr,
                                         uint32_t len,
                                         uint8_t *dst);

// Handles a single v1 byte-packet request synchronously using page-local
// incremental chunks (up to min(chunk_cap, 4096) bytes, aligned to 4 KiB
// guest page boundaries) — ZERO 1 MiB stack or shared scratch buffer required!
//
// - Strictly CPU-independent and freestanding-C compatible.
// - Zero host pointers or callback IDs in wire packets.
// - On the first reader() fault, discards the running checksum immediately and
//   emits GUEST_FAULT (7) with result_checksum == 0 and *used_thunk == 0.
// - Sets *used_thunk = 1 strictly when wire status is OK and pinned zlib ran.
// - Always emits result_checksum == 0 when wire status != OK.
// - When compiled with -DKWFEX_THUNK_SVC_DIRECT_READ_SPAN=<sym>, keeps this
//   exact signature but invokes <sym>(reader_ctx, addr, len, dst) via a direct
//   call (ZERO call_indirect instructions, safe for wasm64 table64 vmlinux).
uint16_t kwfex_thunk_checksum_handle_v1_paged(
    const struct kwfex_thunk_checksum_config *cfg,
    const uint8_t *req_pkt,
    uint32_t req_len,
    uint8_t *resp_pkt,
    uint32_t resp_cap,
    kwfex_thunk_guest_read_fn reader,
    void *reader_ctx,
    uint8_t *chunk_buf,
    uint32_t chunk_cap,
    uint32_t *used_thunk);

#if !defined(KWFEX_THUNK_SVC_DIRECT_READ_SPAN)
// Full-span single-read variant over caller-supplied scratch[scratch_cap].
// Omitted in direct-call mode so checksum_service_v1.o emits zero call_indirect.
uint16_t kwfex_thunk_checksum_handle_v1(
    const struct kwfex_thunk_checksum_config *cfg,
    const uint8_t *req_pkt,
    uint32_t req_len,
    uint8_t *resp_pkt,
    uint32_t resp_cap,
    kwfex_thunk_guest_read_fn reader,
    void *reader_ctx,
    uint8_t *scratch,
    uint32_t scratch_cap,
    uint32_t *used_thunk);
#endif

#ifdef __cplusplus
}
#endif

#endif // KWFEX_THUNK_CHECKSUM_SERVICE_V1_H

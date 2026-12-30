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

// Full-span guest read callback supplied by the embedding layer (e.g. C2).
// Must return 0 iff ALL `len` bytes from [guest_addr, guest_addr + len) were
// copied into `dst`. Nonzero indicates a fault; no partial span is checksummed.
// Never serialized into wire packets.
typedef int (*kwfex_thunk_guest_read_fn)(void *ctx,
                                         uint64_t guest_addr,
                                         uint32_t len,
                                         uint8_t *dst);

// Handles a single v1 byte-packet request synchronously and writes the exact
// 20-byte LE response into `resp_pkt`.
//
// - Strictly CPU-independent; zero host pointers or callback IDs in packets.
// - Never allocates heap memory; uses caller-supplied `scratch[scratch_cap]`.
// - Sets `*used_thunk = 1` (if non-NULL) strictly when wire status is OK and
//   pinned zlib executed the call; 0 on every non-OK path.
// - Always emits `result_checksum == 0` when wire status != OK.
// - Returns the emitted wire status (or INVALID_ARGUMENT if resp_pkt == NULL
//   or resp_cap < 20).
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

#ifdef __cplusplus
}
#endif

#endif // KWFEX_THUNK_CHECKSUM_SERVICE_V1_H

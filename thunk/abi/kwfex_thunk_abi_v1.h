/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_THUNK_ABI_V1_H
#define KWFEX_THUNK_ABI_V1_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KWFEX_THUNK_ABI_V1_VERSION UINT16_C(1)
#define KWFEX_THUNK_ABI_V1_REQUEST_BYTES UINT32_C(32)
#define KWFEX_THUNK_ABI_V1_RESPONSE_BYTES UINT32_C(20)
#define KWFEX_THUNK_ZLIB_MAX_LEN UINT32_C(1048576)

#define KWFEX_THUNK_ABI_V1_MAGIC_0 UINT8_C(0x4b)
#define KWFEX_THUNK_ABI_V1_MAGIC_1 UINT8_C(0x57)
#define KWFEX_THUNK_ABI_V1_MAGIC_2 UINT8_C(0x54)
#define KWFEX_THUNK_ABI_V1_MAGIC_3 UINT8_C(0x4b)

#define KWFEX_THUNK_ABI_V1_REQ_OFF_MAGIC UINT32_C(0)
#define KWFEX_THUNK_ABI_V1_REQ_OFF_VERSION UINT32_C(4)
#define KWFEX_THUNK_ABI_V1_REQ_OFF_OP UINT32_C(6)
#define KWFEX_THUNK_ABI_V1_REQ_OFF_FLAGS UINT32_C(8)
#define KWFEX_THUNK_ABI_V1_REQ_OFF_BYTES UINT32_C(12)
#define KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR UINT32_C(16)
#define KWFEX_THUNK_ABI_V1_REQ_OFF_INIT UINT32_C(24)
#define KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH UINT32_C(28)

#define KWFEX_THUNK_ABI_V1_RESP_OFF_MAGIC UINT32_C(0)
#define KWFEX_THUNK_ABI_V1_RESP_OFF_VERSION UINT32_C(4)
#define KWFEX_THUNK_ABI_V1_RESP_OFF_STATUS UINT32_C(6)
#define KWFEX_THUNK_ABI_V1_RESP_OFF_OP UINT32_C(8)
#define KWFEX_THUNK_ABI_V1_RESP_OFF_RESERVED UINT32_C(10)
#define KWFEX_THUNK_ABI_V1_RESP_OFF_BYTES UINT32_C(12)
#define KWFEX_THUNK_ABI_V1_RESP_OFF_RESULT UINT32_C(16)

#define KWFEX_THUNK_ABI_V1_OP_RESERVED UINT16_C(0)
#define KWFEX_THUNK_ABI_V1_OP_CRC32 UINT16_C(1)
#define KWFEX_THUNK_ABI_V1_OP_ADLER32 UINT16_C(2)

#define KWFEX_THUNK_FLAGS_V1_NONE UINT32_C(0)

#define KWFEX_THUNK_ABI_V1_STATUS_OK UINT16_C(0)
#define KWFEX_THUNK_ABI_V1_STATUS_DISABLED UINT16_C(1)
#define KWFEX_THUNK_ABI_V1_STATUS_UNAVAILABLE UINT16_C(2)
#define KWFEX_THUNK_ABI_V1_STATUS_INVALID_VERSION UINT16_C(3)
#define KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP UINT16_C(4)
#define KWFEX_THUNK_ABI_V1_STATUS_INVALID_FLAGS UINT16_C(5)
#define KWFEX_THUNK_ABI_V1_STATUS_BOUNDS_EXCEEDED UINT16_C(6)
#define KWFEX_THUNK_ABI_V1_STATUS_GUEST_FAULT UINT16_C(7)
#define KWFEX_THUNK_ABI_V1_STATUS_TRUNCATED_PACKET UINT16_C(8)
#define KWFEX_THUNK_ABI_V1_STATUS_ADDR_OVERFLOW UINT16_C(9)
#define KWFEX_THUNK_ABI_V1_STATUS_INVALID_MAGIC UINT16_C(10)
#define KWFEX_THUNK_ABI_V1_STATUS_INVALID_PACKET_SIZE UINT16_C(11)
#define KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT UINT16_C(12)
#define KWFEX_THUNK_ABI_V1_STATUS_INVALID_STATUS UINT16_C(13)

#if defined(__cplusplus)
#define KWFEX_THUNK_ABI_V1_STATIC_ASSERT(condition, message) static_assert((condition), message)
#else
#define KWFEX_THUNK_ABI_V1_STATIC_ASSERT(condition, message) _Static_assert((condition), message)
#endif

KWFEX_THUNK_ABI_V1_STATIC_ASSERT(sizeof(uint8_t) == 1, "uint8_t width");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(sizeof(uint16_t) == 2, "uint16_t width");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(sizeof(uint32_t) == 4, "uint32_t width");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(sizeof(uint64_t) == 8, "uint64_t width");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_REQ_OFF_MAGIC == 0, "request magic offset");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_REQ_OFF_VERSION + 2 == KWFEX_THUNK_ABI_V1_REQ_OFF_OP, "request version/op offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_REQ_OFF_OP + 2 == KWFEX_THUNK_ABI_V1_REQ_OFF_FLAGS, "request op/flags offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_REQ_OFF_FLAGS + 4 == KWFEX_THUNK_ABI_V1_REQ_OFF_BYTES, "request flags/size offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_REQ_OFF_BYTES + 4 == KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR, "request size/address offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR + 8 == KWFEX_THUNK_ABI_V1_REQ_OFF_INIT, "request address/init offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_REQ_OFF_INIT + 4 == KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH, "request init/length offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH + 4 == KWFEX_THUNK_ABI_V1_REQUEST_BYTES, "request size");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_RESP_OFF_MAGIC == 0, "response magic offset");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_RESP_OFF_VERSION + 2 == KWFEX_THUNK_ABI_V1_RESP_OFF_STATUS, "response version/status offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_RESP_OFF_STATUS + 2 == KWFEX_THUNK_ABI_V1_RESP_OFF_OP, "response status/op offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_RESP_OFF_OP + 2 == KWFEX_THUNK_ABI_V1_RESP_OFF_RESERVED, "response op/reserved offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_RESP_OFF_RESERVED + 2 == KWFEX_THUNK_ABI_V1_RESP_OFF_BYTES, "response reserved/size offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_RESP_OFF_BYTES + 4 == KWFEX_THUNK_ABI_V1_RESP_OFF_RESULT, "response size/result offsets");
KWFEX_THUNK_ABI_V1_STATIC_ASSERT(KWFEX_THUNK_ABI_V1_RESP_OFF_RESULT + 4 == KWFEX_THUNK_ABI_V1_RESPONSE_BYTES, "response size");

#if defined(KWFEX_THUNK_ABI_V1_STATIC_INLINE)
/*
 * Header-only mode for freestanding consumers and shared libraries that must
 * not export codec implementation symbols. Define this macro before the first
 * include. The linked mode below remains the default.
 */
#include "kwfex_thunk_abi_v1_impl.h"

static inline uint16_t kwfex_thunk_abi_v1_encode_request(
    uint8_t *dst, uint32_t dst_capacity, uint16_t op_id, uint32_t flags,
    uint64_t guest_buf_addr, uint32_t init_checksum, uint32_t length) {
    return kwfex_thunk_abi_v1_i_encode_request(
        dst, dst_capacity, op_id, flags, guest_buf_addr, init_checksum, length);
}

static inline uint16_t kwfex_thunk_abi_v1_decode_request(
    const uint8_t *src, uint32_t src_bytes, uint16_t *op_id, uint32_t *flags,
    uint64_t *guest_buf_addr, uint32_t *init_checksum, uint32_t *length) {
    return kwfex_thunk_abi_v1_i_decode_request(
        src, src_bytes, op_id, flags, guest_buf_addr, init_checksum, length);
}

static inline uint16_t kwfex_thunk_abi_v1_validate_range(
    uint64_t guest_buf_addr, uint32_t length) {
    return kwfex_thunk_abi_v1_i_validate_range(guest_buf_addr, length);
}

static inline uint16_t kwfex_thunk_abi_v1_empty_result(
    uint16_t op_id, uint64_t guest_buf_addr, uint32_t init_checksum,
    uint32_t *result_checksum) {
    return kwfex_thunk_abi_v1_i_empty_result(
        op_id, guest_buf_addr, init_checksum, result_checksum);
}

static inline uint16_t kwfex_thunk_abi_v1_encode_response(
    uint8_t *dst, uint32_t dst_capacity, uint16_t op_id, uint16_t status,
    uint32_t result_checksum) {
    return kwfex_thunk_abi_v1_i_encode_response(
        dst, dst_capacity, op_id, status, result_checksum);
}

static inline uint16_t kwfex_thunk_abi_v1_decode_response(
    const uint8_t *src, uint32_t src_bytes, uint16_t *op_id, uint16_t *status,
    uint32_t *result_checksum) {
    return kwfex_thunk_abi_v1_i_decode_response(
        src, src_bytes, op_id, status, result_checksum);
}
#else
/*
 * Linked codec mode (default). Return values are wire status constants.
 * Request/response buffers are local C buffers, never wire fields. On decode
 * error output arguments are left unchanged.
 */
uint16_t kwfex_thunk_abi_v1_encode_request(
    uint8_t *dst, uint32_t dst_capacity, uint16_t op_id, uint32_t flags,
    uint64_t guest_buf_addr, uint32_t init_checksum, uint32_t length);
uint16_t kwfex_thunk_abi_v1_decode_request(
    const uint8_t *src, uint32_t src_bytes, uint16_t *op_id, uint32_t *flags,
    uint64_t *guest_buf_addr, uint32_t *init_checksum, uint32_t *length);
uint16_t kwfex_thunk_abi_v1_validate_range(uint64_t guest_buf_addr, uint32_t length);
uint16_t kwfex_thunk_abi_v1_empty_result(
    uint16_t op_id, uint64_t guest_buf_addr, uint32_t init_checksum,
    uint32_t *result_checksum);
uint16_t kwfex_thunk_abi_v1_encode_response(
    uint8_t *dst, uint32_t dst_capacity, uint16_t op_id, uint16_t status,
    uint32_t result_checksum);
uint16_t kwfex_thunk_abi_v1_decode_response(
    const uint8_t *src, uint32_t src_bytes, uint16_t *op_id, uint16_t *status,
    uint32_t *result_checksum);
#endif

#undef KWFEX_THUNK_ABI_V1_STATIC_ASSERT

#ifdef __cplusplus
}
#endif

#endif

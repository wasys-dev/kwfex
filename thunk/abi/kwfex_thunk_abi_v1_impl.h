/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_THUNK_ABI_V1_IMPL_H
#define KWFEX_THUNK_ABI_V1_IMPL_H

#include "kwfex_thunk_abi_v1.h"

/* Shared private implementation for linked and static-inline API modes. */
static inline void kwfex_thunk_abi_v1_i_put_u16_le(uint8_t *dst, uint32_t off, uint16_t value) {
    dst[off] = (uint8_t)(value & UINT16_C(0x00ff));
    dst[off + 1] = (uint8_t)(value >> 8);
}

static inline void kwfex_thunk_abi_v1_i_put_u32_le(uint8_t *dst, uint32_t off, uint32_t value) {
    dst[off] = (uint8_t)(value & UINT32_C(0x000000ff));
    dst[off + 1] = (uint8_t)((value >> 8) & UINT32_C(0x000000ff));
    dst[off + 2] = (uint8_t)((value >> 16) & UINT32_C(0x000000ff));
    dst[off + 3] = (uint8_t)(value >> 24);
}

static inline void kwfex_thunk_abi_v1_i_put_u64_le(uint8_t *dst, uint32_t off, uint64_t value) {
    uint32_t i;
    for (i = 0; i < UINT32_C(8); ++i) {
        dst[off + i] = (uint8_t)(value >> (i * UINT32_C(8)));
    }
}

static inline uint16_t kwfex_thunk_abi_v1_i_get_u16_le(const uint8_t *src, uint32_t off) {
    return (uint16_t)((uint16_t)src[off] | ((uint16_t)src[off + 1] << 8));
}

static inline uint32_t kwfex_thunk_abi_v1_i_get_u32_le(const uint8_t *src, uint32_t off) {
    return (uint32_t)src[off] |
           ((uint32_t)src[off + 1] << 8) |
           ((uint32_t)src[off + 2] << 16) |
           ((uint32_t)src[off + 3] << 24);
}

static inline uint64_t kwfex_thunk_abi_v1_i_get_u64_le(const uint8_t *src, uint32_t off) {
    uint64_t value = 0;
    uint32_t i;
    for (i = 0; i < UINT32_C(8); ++i) {
        value |= (uint64_t)src[off + i] << (i * UINT32_C(8));
    }
    return value;
}

static inline int kwfex_thunk_abi_v1_i_is_valid_op(uint16_t op_id) {
    return op_id == KWFEX_THUNK_ABI_V1_OP_CRC32 || op_id == KWFEX_THUNK_ABI_V1_OP_ADLER32;
}

static inline int kwfex_thunk_abi_v1_i_is_valid_status(uint16_t status) {
    return status <= KWFEX_THUNK_ABI_V1_STATUS_INVALID_STATUS;
}

static inline int kwfex_thunk_abi_v1_i_is_valid_response_op(uint16_t op_id) {
    return op_id == KWFEX_THUNK_ABI_V1_OP_RESERVED || kwfex_thunk_abi_v1_i_is_valid_op(op_id);
}

static inline int kwfex_thunk_abi_v1_i_has_magic(const uint8_t *src, uint32_t off) {
    return src[off] == KWFEX_THUNK_ABI_V1_MAGIC_0 &&
           src[off + 1] == KWFEX_THUNK_ABI_V1_MAGIC_1 &&
           src[off + 2] == KWFEX_THUNK_ABI_V1_MAGIC_2 &&
           src[off + 3] == KWFEX_THUNK_ABI_V1_MAGIC_3;
}

static inline void kwfex_thunk_abi_v1_i_put_magic(uint8_t *dst, uint32_t off) {
    dst[off] = KWFEX_THUNK_ABI_V1_MAGIC_0;
    dst[off + 1] = KWFEX_THUNK_ABI_V1_MAGIC_1;
    dst[off + 2] = KWFEX_THUNK_ABI_V1_MAGIC_2;
    dst[off + 3] = KWFEX_THUNK_ABI_V1_MAGIC_3;
}

static inline uint16_t kwfex_thunk_abi_v1_i_validate_range(uint64_t guest_buf_addr, uint32_t length) {
    if (length > KWFEX_THUNK_ZLIB_MAX_LEN) {
        return KWFEX_THUNK_ABI_V1_STATUS_BOUNDS_EXCEEDED;
    }
    if (length != 0 && (uint64_t)length > UINT64_MAX - guest_buf_addr) {
        return KWFEX_THUNK_ABI_V1_STATUS_ADDR_OVERFLOW;
    }
    return KWFEX_THUNK_ABI_V1_STATUS_OK;
}

static inline uint16_t kwfex_thunk_abi_v1_i_empty_result(
    uint16_t op_id, uint64_t guest_buf_addr, uint32_t init_checksum,
    uint32_t *result_checksum) {
    uint32_t s1;
    uint32_t s2;
    if (result_checksum == 0) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT;
    }
    if (!kwfex_thunk_abi_v1_i_is_valid_op(op_id)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP;
    }
    if (op_id == KWFEX_THUNK_ABI_V1_OP_CRC32) {
        *result_checksum = guest_buf_addr == 0 ? UINT32_C(0) : init_checksum;
        return KWFEX_THUNK_ABI_V1_STATUS_OK;
    }
    if (guest_buf_addr == 0) {
        *result_checksum = UINT32_C(1);
        return KWFEX_THUNK_ABI_V1_STATUS_OK;
    }

    /* zlib 1.3 normalizes each Adler half even for a non-NULL empty input. */
    s1 = (init_checksum & UINT32_C(0x0000ffff)) % UINT32_C(65521);
    s2 = ((init_checksum >> 16) & UINT32_C(0x0000ffff)) % UINT32_C(65521);
    *result_checksum = (s2 << 16) | s1;
    return KWFEX_THUNK_ABI_V1_STATUS_OK;
}

static inline uint16_t kwfex_thunk_abi_v1_i_encode_request(
    uint8_t *dst, uint32_t dst_capacity, uint16_t op_id, uint32_t flags,
    uint64_t guest_buf_addr, uint32_t init_checksum, uint32_t length) {
    uint16_t range_status;
    if (dst == 0) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT;
    }
    if (dst_capacity < KWFEX_THUNK_ABI_V1_REQUEST_BYTES) {
        return KWFEX_THUNK_ABI_V1_STATUS_TRUNCATED_PACKET;
    }
    if (!kwfex_thunk_abi_v1_i_is_valid_op(op_id)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP;
    }
    if (flags != KWFEX_THUNK_FLAGS_V1_NONE) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_FLAGS;
    }
    range_status = kwfex_thunk_abi_v1_i_validate_range(guest_buf_addr, length);
    if (range_status != KWFEX_THUNK_ABI_V1_STATUS_OK) {
        return range_status;
    }

    kwfex_thunk_abi_v1_i_put_magic(dst, KWFEX_THUNK_ABI_V1_REQ_OFF_MAGIC);
    kwfex_thunk_abi_v1_i_put_u16_le(dst, KWFEX_THUNK_ABI_V1_REQ_OFF_VERSION, KWFEX_THUNK_ABI_V1_VERSION);
    kwfex_thunk_abi_v1_i_put_u16_le(dst, KWFEX_THUNK_ABI_V1_REQ_OFF_OP, op_id);
    kwfex_thunk_abi_v1_i_put_u32_le(dst, KWFEX_THUNK_ABI_V1_REQ_OFF_FLAGS, flags);
    kwfex_thunk_abi_v1_i_put_u32_le(dst, KWFEX_THUNK_ABI_V1_REQ_OFF_BYTES, KWFEX_THUNK_ABI_V1_REQUEST_BYTES);
    kwfex_thunk_abi_v1_i_put_u64_le(dst, KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR, guest_buf_addr);
    kwfex_thunk_abi_v1_i_put_u32_le(dst, KWFEX_THUNK_ABI_V1_REQ_OFF_INIT, init_checksum);
    kwfex_thunk_abi_v1_i_put_u32_le(dst, KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH, length);
    return KWFEX_THUNK_ABI_V1_STATUS_OK;
}

static inline uint16_t kwfex_thunk_abi_v1_i_decode_request(
    const uint8_t *src, uint32_t src_bytes, uint16_t *op_id, uint32_t *flags,
    uint64_t *guest_buf_addr, uint32_t *init_checksum, uint32_t *length) {
    uint16_t local_op;
    uint32_t local_flags;
    uint64_t local_addr;
    uint32_t local_init;
    uint32_t local_length;
    uint16_t range_status;

    if (src == 0 || op_id == 0 || flags == 0 || guest_buf_addr == 0 ||
        init_checksum == 0 || length == 0) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT;
    }
    if (src_bytes < KWFEX_THUNK_ABI_V1_REQUEST_BYTES) {
        return KWFEX_THUNK_ABI_V1_STATUS_TRUNCATED_PACKET;
    }
    if (src_bytes != KWFEX_THUNK_ABI_V1_REQUEST_BYTES) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_PACKET_SIZE;
    }
    if (!kwfex_thunk_abi_v1_i_has_magic(src, KWFEX_THUNK_ABI_V1_REQ_OFF_MAGIC)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_MAGIC;
    }
    if (kwfex_thunk_abi_v1_i_get_u16_le(src, KWFEX_THUNK_ABI_V1_REQ_OFF_VERSION) != KWFEX_THUNK_ABI_V1_VERSION) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_VERSION;
    }
    if (kwfex_thunk_abi_v1_i_get_u32_le(src, KWFEX_THUNK_ABI_V1_REQ_OFF_BYTES) != KWFEX_THUNK_ABI_V1_REQUEST_BYTES) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_PACKET_SIZE;
    }

    local_op = kwfex_thunk_abi_v1_i_get_u16_le(src, KWFEX_THUNK_ABI_V1_REQ_OFF_OP);
    local_flags = kwfex_thunk_abi_v1_i_get_u32_le(src, KWFEX_THUNK_ABI_V1_REQ_OFF_FLAGS);
    local_addr = kwfex_thunk_abi_v1_i_get_u64_le(src, KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR);
    local_init = kwfex_thunk_abi_v1_i_get_u32_le(src, KWFEX_THUNK_ABI_V1_REQ_OFF_INIT);
    local_length = kwfex_thunk_abi_v1_i_get_u32_le(src, KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH);

    if (!kwfex_thunk_abi_v1_i_is_valid_op(local_op)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP;
    }
    if (local_flags != KWFEX_THUNK_FLAGS_V1_NONE) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_FLAGS;
    }
    range_status = kwfex_thunk_abi_v1_i_validate_range(local_addr, local_length);
    if (range_status != KWFEX_THUNK_ABI_V1_STATUS_OK) {
        return range_status;
    }

    *op_id = local_op;
    *flags = local_flags;
    *guest_buf_addr = local_addr;
    *init_checksum = local_init;
    *length = local_length;
    return KWFEX_THUNK_ABI_V1_STATUS_OK;
}

static inline uint16_t kwfex_thunk_abi_v1_i_encode_response(
    uint8_t *dst, uint32_t dst_capacity, uint16_t op_id, uint16_t status,
    uint32_t result_checksum) {
    if (dst == 0) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT;
    }
    if (dst_capacity < KWFEX_THUNK_ABI_V1_RESPONSE_BYTES) {
        return KWFEX_THUNK_ABI_V1_STATUS_TRUNCATED_PACKET;
    }
    if (!kwfex_thunk_abi_v1_i_is_valid_response_op(op_id)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP;
    }
    if (!kwfex_thunk_abi_v1_i_is_valid_status(status)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_STATUS;
    }
    if ((status == KWFEX_THUNK_ABI_V1_STATUS_OK && !kwfex_thunk_abi_v1_i_is_valid_op(op_id)) ||
        (status != KWFEX_THUNK_ABI_V1_STATUS_OK && result_checksum != 0)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT;
    }

    kwfex_thunk_abi_v1_i_put_magic(dst, KWFEX_THUNK_ABI_V1_RESP_OFF_MAGIC);
    kwfex_thunk_abi_v1_i_put_u16_le(dst, KWFEX_THUNK_ABI_V1_RESP_OFF_VERSION, KWFEX_THUNK_ABI_V1_VERSION);
    kwfex_thunk_abi_v1_i_put_u16_le(dst, KWFEX_THUNK_ABI_V1_RESP_OFF_STATUS, status);
    kwfex_thunk_abi_v1_i_put_u16_le(dst, KWFEX_THUNK_ABI_V1_RESP_OFF_OP, op_id);
    kwfex_thunk_abi_v1_i_put_u16_le(dst, KWFEX_THUNK_ABI_V1_RESP_OFF_RESERVED, UINT16_C(0));
    kwfex_thunk_abi_v1_i_put_u32_le(dst, KWFEX_THUNK_ABI_V1_RESP_OFF_BYTES, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES);
    kwfex_thunk_abi_v1_i_put_u32_le(dst, KWFEX_THUNK_ABI_V1_RESP_OFF_RESULT, result_checksum);
    return KWFEX_THUNK_ABI_V1_STATUS_OK;
}

static inline uint16_t kwfex_thunk_abi_v1_i_decode_response(
    const uint8_t *src, uint32_t src_bytes, uint16_t *op_id, uint16_t *status,
    uint32_t *result_checksum) {
    uint16_t local_op;
    uint16_t local_status;
    uint32_t local_result;

    if (src == 0 || op_id == 0 || status == 0 || result_checksum == 0) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT;
    }
    if (src_bytes < KWFEX_THUNK_ABI_V1_RESPONSE_BYTES) {
        return KWFEX_THUNK_ABI_V1_STATUS_TRUNCATED_PACKET;
    }
    if (src_bytes != KWFEX_THUNK_ABI_V1_RESPONSE_BYTES) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_PACKET_SIZE;
    }
    if (!kwfex_thunk_abi_v1_i_has_magic(src, KWFEX_THUNK_ABI_V1_RESP_OFF_MAGIC)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_MAGIC;
    }
    if (kwfex_thunk_abi_v1_i_get_u16_le(src, KWFEX_THUNK_ABI_V1_RESP_OFF_VERSION) != KWFEX_THUNK_ABI_V1_VERSION) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_VERSION;
    }
    if (kwfex_thunk_abi_v1_i_get_u32_le(src, KWFEX_THUNK_ABI_V1_RESP_OFF_BYTES) != KWFEX_THUNK_ABI_V1_RESPONSE_BYTES) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_PACKET_SIZE;
    }
    if (kwfex_thunk_abi_v1_i_get_u16_le(src, KWFEX_THUNK_ABI_V1_RESP_OFF_RESERVED) != 0) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_FLAGS;
    }

    local_op = kwfex_thunk_abi_v1_i_get_u16_le(src, KWFEX_THUNK_ABI_V1_RESP_OFF_OP);
    local_status = kwfex_thunk_abi_v1_i_get_u16_le(src, KWFEX_THUNK_ABI_V1_RESP_OFF_STATUS);
    local_result = kwfex_thunk_abi_v1_i_get_u32_le(src, KWFEX_THUNK_ABI_V1_RESP_OFF_RESULT);
    if (!kwfex_thunk_abi_v1_i_is_valid_response_op(local_op)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP;
    }
    if (!kwfex_thunk_abi_v1_i_is_valid_status(local_status)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_STATUS;
    }
    if ((local_status == KWFEX_THUNK_ABI_V1_STATUS_OK && !kwfex_thunk_abi_v1_i_is_valid_op(local_op)) ||
        (local_status != KWFEX_THUNK_ABI_V1_STATUS_OK && local_result != 0)) {
        return KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT;
    }

    *op_id = local_op;
    *status = local_status;
    *result_checksum = local_result;
    return KWFEX_THUNK_ABI_V1_STATUS_OK;
}

#endif /* KWFEX_THUNK_ABI_V1_IMPL_H */

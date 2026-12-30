/* SPDX-License-Identifier: MIT */
#include "kwfex_thunk_abi_v1.h"
#include "kwfex_thunk_abi_v1_impl.h"

/* External-linkage wrappers share the same byte codec as static-inline mode. */
uint16_t kwfex_thunk_abi_v1_encode_request(
    uint8_t *dst, uint32_t dst_capacity, uint16_t op_id, uint32_t flags,
    uint64_t guest_buf_addr, uint32_t init_checksum, uint32_t length) {
    return kwfex_thunk_abi_v1_i_encode_request(
        dst, dst_capacity, op_id, flags, guest_buf_addr, init_checksum, length);
}

uint16_t kwfex_thunk_abi_v1_decode_request(
    const uint8_t *src, uint32_t src_bytes, uint16_t *op_id, uint32_t *flags,
    uint64_t *guest_buf_addr, uint32_t *init_checksum, uint32_t *length) {
    return kwfex_thunk_abi_v1_i_decode_request(
        src, src_bytes, op_id, flags, guest_buf_addr, init_checksum, length);
}

uint16_t kwfex_thunk_abi_v1_validate_range(uint64_t guest_buf_addr, uint32_t length) {
    return kwfex_thunk_abi_v1_i_validate_range(guest_buf_addr, length);
}

uint16_t kwfex_thunk_abi_v1_empty_result(
    uint16_t op_id, uint64_t guest_buf_addr, uint32_t init_checksum,
    uint32_t *result_checksum) {
    return kwfex_thunk_abi_v1_i_empty_result(
        op_id, guest_buf_addr, init_checksum, result_checksum);
}

uint16_t kwfex_thunk_abi_v1_encode_response(
    uint8_t *dst, uint32_t dst_capacity, uint16_t op_id, uint16_t status,
    uint32_t result_checksum) {
    return kwfex_thunk_abi_v1_i_encode_response(
        dst, dst_capacity, op_id, status, result_checksum);
}

uint16_t kwfex_thunk_abi_v1_decode_response(
    const uint8_t *src, uint32_t src_bytes, uint16_t *op_id, uint16_t *status,
    uint32_t *result_checksum) {
    return kwfex_thunk_abi_v1_i_decode_response(
        src, src_bytes, op_id, status, result_checksum);
}

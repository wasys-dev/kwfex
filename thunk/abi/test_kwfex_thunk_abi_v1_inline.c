/* SPDX-License-Identifier: MIT */
#define KWFEX_THUNK_ABI_V1_STATIC_INLINE 1
#include "kwfex_thunk_abi_v1.h"

#include <stdio.h>

#define REQUIRE(condition)                                                        \
    do {                                                                          \
        if (!(condition)) {                                                       \
            fprintf(stderr, "THUNK_ABI_V1_INLINE_FAIL line=%u check=%s\n",      \
                    (unsigned)__LINE__, #condition);                              \
            return 1;                                                             \
        }                                                                         \
    } while (0)

int main(void) {
    uint8_t request[KWFEX_THUNK_ABI_V1_REQUEST_BYTES];
    uint8_t response[KWFEX_THUNK_ABI_V1_RESPONSE_BYTES];
    uint16_t op_id = KWFEX_THUNK_ABI_V1_OP_RESERVED;
    uint16_t status = KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT;
    uint32_t flags = UINT32_MAX;
    uint32_t initial = 0;
    uint32_t length = 0;
    uint32_t result = UINT32_MAX;
    uint64_t guest_addr = 0;
    uint32_t i;
    static const struct {
        uint32_t seed;
        uint32_t expected;
    } adler_empty_vectors[] = {
        {UINT32_C(0x0000fff1), UINT32_C(0x00000000)},
        {UINT32_C(0x0000ffff), UINT32_C(0x0000000e)},
        {UINT32_C(0xfff10000), UINT32_C(0x00000000)},
        {UINT32_C(0xffff0000), UINT32_C(0x000e0000)},
        {UINT32_C(0xffffffff), UINT32_C(0x000e000e)},
        {UINT32_C(0x1234ffff), UINT32_C(0x1234000e)},
        {UINT32_C(0xffff1234), UINT32_C(0x000e1234)}
    };

    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_ADLER32, KWFEX_THUNK_FLAGS_V1_NONE,
                UINT64_C(0x0102030405060708), UINT32_C(0x87654321),
                KWFEX_THUNK_ZLIB_MAX_LEN) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES, &op_id, &flags,
                &guest_addr, &initial, &length) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(op_id == KWFEX_THUNK_ABI_V1_OP_ADLER32 &&
            flags == KWFEX_THUNK_FLAGS_V1_NONE &&
            guest_addr == UINT64_C(0x0102030405060708) &&
            initial == UINT32_C(0x87654321) &&
            length == KWFEX_THUNK_ZLIB_MAX_LEN);
    REQUIRE(kwfex_thunk_abi_v1_validate_range(UINT64_MAX, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);

    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, 0, UINT32_C(0x87654321), &result) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == 0);
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_ADLER32, 0, UINT32_C(0x87654321), &result) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == 1);
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_ADLER32, UINT64_C(0x1000),
                UINT32_C(0x87654321), &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == UINT32_C(0x87654321));
    for (i = 0; i < (uint32_t)(sizeof(adler_empty_vectors) / sizeof(adler_empty_vectors[0])); ++i) {
        REQUIRE(kwfex_thunk_abi_v1_empty_result(
                    KWFEX_THUNK_ABI_V1_OP_ADLER32, UINT64_C(0x1000),
                    adler_empty_vectors[i].seed, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
        REQUIRE(result == adler_empty_vectors[i].expected);
        REQUIRE(kwfex_thunk_abi_v1_empty_result(
                    KWFEX_THUNK_ABI_V1_OP_ADLER32, 0,
                    adler_empty_vectors[i].seed, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
        REQUIRE(result == UINT32_C(1));
    }
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, UINT64_C(0x1000),
                UINT32_C(0xffffffff), &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == UINT32_C(0xffffffff));
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, UINT64_C(0x1000),
                UINT32_C(0x0000fff1), &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == UINT32_C(0x0000fff1));
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, 0,
                UINT32_C(0xffffffff), &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == UINT32_C(0));
    puts("KWFEX_THUNK_ABI_V1_EMPTY_ZLIB13_PASS mode=static-inline adler_vectors=7 crc_vectors=3");

    REQUIRE(kwfex_thunk_abi_v1_encode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                KWFEX_THUNK_ABI_V1_OP_ADLER32,
                KWFEX_THUNK_ABI_V1_STATUS_GUEST_FAULT, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(kwfex_thunk_abi_v1_decode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(op_id == KWFEX_THUNK_ABI_V1_OP_ADLER32 &&
            status == KWFEX_THUNK_ABI_V1_STATUS_GUEST_FAULT && result == 0);

    puts("KWFEX_THUNK_ABI_V1_INLINE_PASS request=32 response=20 max_len=1048576");
    return 0;
}

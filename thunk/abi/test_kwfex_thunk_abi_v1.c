/* SPDX-License-Identifier: MIT */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kwfex_thunk_abi_v1.h"

#define REQUIRE(condition)                                                        \
    do {                                                                          \
        if (!(condition)) {                                                       \
            fprintf(stderr, "THUNK_ABI_V1_FAIL line=%u check=%s\n",             \
                    (unsigned)__LINE__, #condition);                              \
            goto fail;                                                            \
        }                                                                         \
    } while (0)

int main(void) {
    uint8_t request[KWFEX_THUNK_ABI_V1_REQUEST_BYTES];
    uint8_t response[KWFEX_THUNK_ABI_V1_RESPONSE_BYTES];
    uint8_t expected_request[KWFEX_THUNK_ABI_V1_REQUEST_BYTES] = {
        0x4b, 0x57, 0x54, 0x4b, 0x01, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00,
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
        0x44, 0x33, 0x22, 0x11, 0xb2, 0xa1, 0x00, 0x00
    };
    uint8_t expected_response[KWFEX_THUNK_ABI_V1_RESPONSE_BYTES] = {
        0x4b, 0x57, 0x54, 0x4b, 0x01, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00,
        0xef, 0xcd, 0xab, 0x89
    };
    uint16_t op_id;
    uint16_t status;
    uint32_t flags;
    uint64_t guest_addr;
    uint32_t initial;
    uint32_t length;
    uint32_t result;
    uint16_t codec_status;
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
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_FLAGS_V1_NONE,
                UINT64_C(0x0102030405060708), UINT32_C(0x11223344), UINT32_C(0x0000a1b2)) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(memcmp(request, expected_request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES) == 0);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES, &op_id, &flags,
                &guest_addr, &initial, &length) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(op_id == KWFEX_THUNK_ABI_V1_OP_CRC32);
    REQUIRE(flags == KWFEX_THUNK_FLAGS_V1_NONE);
    REQUIRE(guest_addr == UINT64_C(0x0102030405060708));
    REQUIRE(initial == UINT32_C(0x11223344));
    REQUIRE(length == UINT32_C(0x0000a1b2));

    REQUIRE(kwfex_thunk_abi_v1_encode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_ABI_V1_STATUS_OK,
                UINT32_C(0x89abcdef)) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(memcmp(response, expected_response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES) == 0);
    REQUIRE(kwfex_thunk_abi_v1_decode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(op_id == KWFEX_THUNK_ABI_V1_OP_CRC32);
    REQUIRE(status == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == UINT32_C(0x89abcdef));

    REQUIRE(kwfex_thunk_abi_v1_encode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                KWFEX_THUNK_ABI_V1_OP_ADLER32, KWFEX_THUNK_ABI_V1_STATUS_DISABLED, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(kwfex_thunk_abi_v1_decode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(op_id == KWFEX_THUNK_ABI_V1_OP_ADLER32 && status == KWFEX_THUNK_ABI_V1_STATUS_DISABLED && result == 0);
    REQUIRE(kwfex_thunk_abi_v1_encode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_ABI_V1_STATUS_UNAVAILABLE, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(kwfex_thunk_abi_v1_decode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(status == KWFEX_THUNK_ABI_V1_STATUS_UNAVAILABLE && result == 0);
    {
        uint16_t status_value;
        for (status_value = KWFEX_THUNK_ABI_V1_STATUS_OK;
             status_value <= KWFEX_THUNK_ABI_V1_STATUS_INVALID_STATUS;
             ++status_value) {
            REQUIRE(kwfex_thunk_abi_v1_encode_response(
                        response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                        KWFEX_THUNK_ABI_V1_OP_CRC32, status_value, 0) ==
                    KWFEX_THUNK_ABI_V1_STATUS_OK);
            REQUIRE(kwfex_thunk_abi_v1_decode_response(
                        response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                        &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
            REQUIRE(op_id == KWFEX_THUNK_ABI_V1_OP_CRC32 &&
                    status == status_value && result == 0);
        }
    }

    REQUIRE(kwfex_thunk_abi_v1_validate_range(UINT64_C(0x1000), KWFEX_THUNK_ZLIB_MAX_LEN) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(kwfex_thunk_abi_v1_validate_range(UINT64_C(0x1000), KWFEX_THUNK_ZLIB_MAX_LEN + 1) ==
            KWFEX_THUNK_ABI_V1_STATUS_BOUNDS_EXCEEDED);
    REQUIRE(kwfex_thunk_abi_v1_validate_range(
                UINT64_MAX - (uint64_t)KWFEX_THUNK_ZLIB_MAX_LEN,
                KWFEX_THUNK_ZLIB_MAX_LEN) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(kwfex_thunk_abi_v1_validate_range(UINT64_MAX - UINT64_C(3), 4) ==
            KWFEX_THUNK_ABI_V1_STATUS_ADDR_OVERFLOW);
    REQUIRE(kwfex_thunk_abi_v1_validate_range(UINT64_MAX, 0) == KWFEX_THUNK_ABI_V1_STATUS_OK);

    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, 0, 0, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == 0); /* zlib crc32(0, NULL, 0) */
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_ADLER32, 0, 0, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == 1); /* zlib adler32(0, NULL, 0) */
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, 0, UINT32_C(0x87654321), &result) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == 0); /* NULL CRC ignores a non-canonical seed. */
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_ADLER32, 0, UINT32_C(0x87654321), &result) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == 1); /* NULL Adler ignores a non-canonical seed. */
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, UINT64_C(0x2000), UINT32_C(0x87654321), &result) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == UINT32_C(0x87654321));
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_ADLER32, UINT64_C(0x2000), UINT32_C(0x87654321), &result) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == UINT32_C(0x87654321));
    for (i = 0; i < (uint32_t)(sizeof(adler_empty_vectors) / sizeof(adler_empty_vectors[0])); ++i) {
        REQUIRE(kwfex_thunk_abi_v1_empty_result(
                    KWFEX_THUNK_ABI_V1_OP_ADLER32, UINT64_C(0x2000),
                    adler_empty_vectors[i].seed, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
        REQUIRE(result == adler_empty_vectors[i].expected);
        REQUIRE(kwfex_thunk_abi_v1_empty_result(
                    KWFEX_THUNK_ABI_V1_OP_ADLER32, 0,
                    adler_empty_vectors[i].seed, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
        REQUIRE(result == UINT32_C(1));
    }
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, UINT64_C(0x2000),
                UINT32_C(0xffffffff), &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == UINT32_C(0xffffffff));
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, UINT64_C(0x2000),
                UINT32_C(0x0000fff1), &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == UINT32_C(0x0000fff1));
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, 0,
                UINT32_C(0xffffffff), &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(result == UINT32_C(0));
    puts("KWFEX_THUNK_ABI_V1_EMPTY_ZLIB13_PASS mode=linked adler_vectors=7 crc_vectors=3");
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_RESERVED, 0, 0, &result) == KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP);
    REQUIRE(kwfex_thunk_abi_v1_empty_result(
                KWFEX_THUNK_ABI_V1_OP_CRC32, 0, 0, 0) == KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT);

    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_ADLER32, KWFEX_THUNK_FLAGS_V1_NONE, 0, 0, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                &op_id, &flags, &guest_addr, &initial, &length) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(op_id == KWFEX_THUNK_ABI_V1_OP_ADLER32 && guest_addr == 0 && length == 0);

    /* Empty ranges accept the largest address; nonempty max-cap input is encodable. */
    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_FLAGS_V1_NONE,
                UINT64_MAX, UINT32_C(0x87654321), 0) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                &op_id, &flags, &guest_addr, &initial, &length) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(op_id == KWFEX_THUNK_ABI_V1_OP_CRC32 && guest_addr == UINT64_MAX &&
            initial == UINT32_C(0x87654321) && length == 0);
    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_ADLER32, KWFEX_THUNK_FLAGS_V1_NONE,
                0, UINT32_C(0x87654321), KWFEX_THUNK_ZLIB_MAX_LEN) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                &op_id, &flags, &guest_addr, &initial, &length) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(op_id == KWFEX_THUNK_ABI_V1_OP_ADLER32 && guest_addr == 0 &&
            initial == UINT32_C(0x87654321) && length == KWFEX_THUNK_ZLIB_MAX_LEN);

    codec_status = kwfex_thunk_abi_v1_encode_request(
        request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES - 1, KWFEX_THUNK_ABI_V1_OP_CRC32,
        KWFEX_THUNK_FLAGS_V1_NONE, 0, 0, 0);
    REQUIRE(codec_status == KWFEX_THUNK_ABI_V1_STATUS_TRUNCATED_PACKET);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES - 1,
                &op_id, &flags, &guest_addr, &initial, &length) ==
            KWFEX_THUNK_ABI_V1_STATUS_TRUNCATED_PACKET);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES + 1,
                &op_id, &flags, &guest_addr, &initial, &length) ==
            KWFEX_THUNK_ABI_V1_STATUS_INVALID_PACKET_SIZE);

    request[KWFEX_THUNK_ABI_V1_REQ_OFF_MAGIC] ^= UINT8_C(1);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                &op_id, &flags, &guest_addr, &initial, &length) ==
            KWFEX_THUNK_ABI_V1_STATUS_INVALID_MAGIC);
    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_FLAGS_V1_NONE, 0, 0, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_VERSION] = UINT8_C(2);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                &op_id, &flags, &guest_addr, &initial, &length) ==
            KWFEX_THUNK_ABI_V1_STATUS_INVALID_VERSION);
    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_FLAGS_V1_NONE, 0, 0, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_OP] = UINT8_C(0);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_OP + 1] = UINT8_C(0);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                &op_id, &flags, &guest_addr, &initial, &length) == KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP);
    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, UINT32_C(1), 0, 0, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_INVALID_FLAGS);
    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_FLAGS_V1_NONE, 0, 0, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_FLAGS] = UINT8_C(1);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                &op_id, &flags, &guest_addr, &initial, &length) ==
            KWFEX_THUNK_ABI_V1_STATUS_INVALID_FLAGS);
    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_FLAGS_V1_NONE,
                UINT64_MAX - UINT64_C(3), 0, 4) == KWFEX_THUNK_ABI_V1_STATUS_ADDR_OVERFLOW);
    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_FLAGS_V1_NONE, 0, 0,
                KWFEX_THUNK_ZLIB_MAX_LEN + 1) == KWFEX_THUNK_ABI_V1_STATUS_BOUNDS_EXCEEDED);
    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_FLAGS_V1_NONE, 0, 0, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH] = UINT8_C(1);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH + 1] = UINT8_C(0);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH + 2] = UINT8_C(0x10);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH + 3] = UINT8_C(0);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                &op_id, &flags, &guest_addr, &initial, &length) ==
            KWFEX_THUNK_ABI_V1_STATUS_BOUNDS_EXCEEDED);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR] = UINT8_C(0xfc);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR + 1] = UINT8_C(0xff);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR + 2] = UINT8_C(0xff);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR + 3] = UINT8_C(0xff);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR + 4] = UINT8_C(0xff);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR + 5] = UINT8_C(0xff);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR + 6] = UINT8_C(0xff);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_GUEST_ADDR + 7] = UINT8_C(0xff);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH] = UINT8_C(4);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH + 1] = UINT8_C(0);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH + 2] = UINT8_C(0);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_LENGTH + 3] = UINT8_C(0);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                &op_id, &flags, &guest_addr, &initial, &length) ==
            KWFEX_THUNK_ABI_V1_STATUS_ADDR_OVERFLOW);

    REQUIRE(kwfex_thunk_abi_v1_encode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_FLAGS_V1_NONE, 0, 0, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    request[KWFEX_THUNK_ABI_V1_REQ_OFF_BYTES] = UINT8_C(31);
    REQUIRE(kwfex_thunk_abi_v1_decode_request(
                request, KWFEX_THUNK_ABI_V1_REQUEST_BYTES,
                &op_id, &flags, &guest_addr, &initial, &length) ==
            KWFEX_THUNK_ABI_V1_STATUS_INVALID_PACKET_SIZE);

    REQUIRE(kwfex_thunk_abi_v1_encode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, UINT16_C(14), 0) == KWFEX_THUNK_ABI_V1_STATUS_INVALID_STATUS);
    REQUIRE(kwfex_thunk_abi_v1_encode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_ABI_V1_STATUS_DISABLED, 1) ==
            KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT);
    REQUIRE(kwfex_thunk_abi_v1_encode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                KWFEX_THUNK_ABI_V1_OP_RESERVED, KWFEX_THUNK_ABI_V1_STATUS_OK, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT);
    REQUIRE(kwfex_thunk_abi_v1_encode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_ABI_V1_STATUS_OK, UINT32_C(0x12345678)) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    response[KWFEX_THUNK_ABI_V1_RESP_OFF_STATUS] = UINT8_C(14);
    REQUIRE(kwfex_thunk_abi_v1_decode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_INVALID_STATUS);
    REQUIRE(kwfex_thunk_abi_v1_encode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_ABI_V1_STATUS_GUEST_FAULT, 0) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(kwfex_thunk_abi_v1_decode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_OK);
    REQUIRE(status == KWFEX_THUNK_ABI_V1_STATUS_GUEST_FAULT && result == 0);
    response[KWFEX_THUNK_ABI_V1_RESP_OFF_RESULT] = UINT8_C(1);
    REQUIRE(kwfex_thunk_abi_v1_decode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT);
    REQUIRE(kwfex_thunk_abi_v1_encode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                KWFEX_THUNK_ABI_V1_OP_CRC32, KWFEX_THUNK_ABI_V1_STATUS_OK, UINT32_C(0x12345678)) ==
            KWFEX_THUNK_ABI_V1_STATUS_OK);
    response[KWFEX_THUNK_ABI_V1_RESP_OFF_RESERVED] = UINT8_C(1);
    REQUIRE(kwfex_thunk_abi_v1_decode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES,
                &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_INVALID_FLAGS);
    REQUIRE(kwfex_thunk_abi_v1_decode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES - 1,
                &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_TRUNCATED_PACKET);
    REQUIRE(kwfex_thunk_abi_v1_decode_response(
                response, KWFEX_THUNK_ABI_V1_RESPONSE_BYTES + 1,
                &op_id, &status, &result) == KWFEX_THUNK_ABI_V1_STATUS_INVALID_PACKET_SIZE);

    puts("KWFEX_THUNK_ABI_V1_CODEC_PASS request=32 response=20 max_len=1048576");
    return 0;

fail:
    return 1;
}

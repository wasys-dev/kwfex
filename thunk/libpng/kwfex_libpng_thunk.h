/* SPDX-License-Identifier: MIT */
/*
 * Bounded-buffer libpng pixel decode & format-conversion thunk contract
 * (kwfex_libpng_thunk_v1).
 *
 * Design invariants (GAME-THUNKS-20261230.md):
 * - Default DISABLED (opt-in via config enabled=1 or KWFEX_LIBPNG_THUNK_ENABLE=1).
 * - Fixed-width byte-by-byte LE packet codec (56 B request / 32 B response,
 *   magic "KWPN", abi_version=1); zero struct casts, zero host pointers, zero
 *   callback IDs.
 * - Strict Memory Contract: validated bounded input PNG / pixel buffer and
 *   caller-owned output buffer; explicit width/height/stride/row-byte overflow
 *   checks; zero unchecked low-VA fast path; never silently switches stateful
 *   png_struct mid-stream.
 * - Strict fallback to unmodified native guest libpng on disabled, below
 *   threshold, unavailable, unsupported transform/progressive/custom-IO, or
 *   error; fallback is NEVER counted as thunk success.
 * - Thread-safe config snapshot (pthread_mutex_t) and C11 _Atomic counters;
 *   caller errno is preserved across wrapper/init calls.
 * - Test hooks (KWFEX_LIBPNG_ENABLE_TEST_HOOKS) and host reference service
 *   (KWFEX_LIBPNG_HOST_SERVICE) are strictly excluded from production .so builds.
 */
#ifndef KWFEX_LIBPNG_THUNK_H
#define KWFEX_LIBPNG_THUNK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Canonical v1 wire-packet constants ("KWPN", abi_version = 1). */
#define KWFEX_LIBPNG_V1_ABI_VERSION     UINT16_C(1)
#define KWFEX_LIBPNG_V1_REQ_BYTES       UINT32_C(56)
#define KWFEX_LIBPNG_V1_RESP_BYTES      UINT32_C(32)

#define KWFEX_LIBPNG_V1_MAGIC_0         UINT8_C(0x4b) /* 'K' */
#define KWFEX_LIBPNG_V1_MAGIC_1         UINT8_C(0x57) /* 'W' */
#define KWFEX_LIBPNG_V1_MAGIC_2         UINT8_C(0x50) /* 'P' */
#define KWFEX_LIBPNG_V1_MAGIC_3         UINT8_C(0x4e) /* 'N' */

/* Hard safety bounds for bounded synchronous game-texture payloads. */
#define KWFEX_LIBPNG_V1_MAX_PNG_BYTES   UINT32_C(16777216) /* 16 MiB */
#define KWFEX_LIBPNG_V1_MAX_DIM         UINT32_C(8192)     /* 8192 px per axis */
#define KWFEX_LIBPNG_V1_MAX_PIXELS      UINT32_C(16777216) /* 16M px (e.g. 4096^2) */
#define KWFEX_LIBPNG_V1_MAX_OUT_BYTES   UINT32_C(67108864) /* 64 MiB (16M * 4) */

/* Operations (uint16_t wire values). */
#define KWFEX_LIBPNG_V1_OP_INVALID           UINT16_C(0)
#define KWFEX_LIBPNG_V1_OP_DECODE_PNG_MEMORY UINT16_C(1)
#define KWFEX_LIBPNG_V1_OP_CONVERT_PIXELS    UINT16_C(2)

/* Pixel formats (uint16_t wire values). */
#define KWFEX_LIBPNG_V1_FMT_NONE        UINT16_C(0)
#define KWFEX_LIBPNG_V1_FMT_RGBA8       UINT16_C(1) /* 4 B/px: R, G, B, A */
#define KWFEX_LIBPNG_V1_FMT_BGRA8       UINT16_C(2) /* 4 B/px: B, G, R, A */
#define KWFEX_LIBPNG_V1_FMT_RGB8        UINT16_C(3) /* 3 B/px: R, G, B */
#define KWFEX_LIBPNG_V1_FMT_GRAY_ALPHA8 UINT16_C(4) /* 2 B/px: G, A */

/* Request flags (all other bits reserved and rejected as INVALID_FLAGS). */
#define KWFEX_LIBPNG_V1_FLAG_NONE        UINT32_C(0)
#define KWFEX_LIBPNG_V1_FLAG_PREMULTIPLY UINT32_C(1)

/* Wire status codes (uint16_t). */
#define KWFEX_LIBPNG_V1_STATUS_OK                  UINT16_C(0)
#define KWFEX_LIBPNG_V1_STATUS_DISABLED            UINT16_C(1)
#define KWFEX_LIBPNG_V1_STATUS_UNAVAILABLE         UINT16_C(2)
#define KWFEX_LIBPNG_V1_STATUS_INVALID_VERSION     UINT16_C(3)
#define KWFEX_LIBPNG_V1_STATUS_INVALID_OP          UINT16_C(4)
#define KWFEX_LIBPNG_V1_STATUS_INVALID_FLAGS       UINT16_C(5)
#define KWFEX_LIBPNG_V1_STATUS_BOUNDS_EXCEEDED     UINT16_C(6)
#define KWFEX_LIBPNG_V1_STATUS_GUEST_FAULT         UINT16_C(7)
#define KWFEX_LIBPNG_V1_STATUS_TRUNCATED_PACKET    UINT16_C(8)
#define KWFEX_LIBPNG_V1_STATUS_ADDR_OVERFLOW       UINT16_C(9)
#define KWFEX_LIBPNG_V1_STATUS_INVALID_MAGIC       UINT16_C(10)
#define KWFEX_LIBPNG_V1_STATUS_INVALID_PACKET_SIZE UINT16_C(11)
#define KWFEX_LIBPNG_V1_STATUS_INVALID_ARGUMENT    UINT16_C(12)
#define KWFEX_LIBPNG_V1_STATUS_UNSUPPORTED_FORMAT  UINT16_C(13)
#define KWFEX_LIBPNG_V1_STATUS_DECODE_ERROR        UINT16_C(14)
#define KWFEX_LIBPNG_V1_STATUS_STRIDE_MISMATCH     UINT16_C(15)
#define KWFEX_LIBPNG_V1_STATUS_MAX                 KWFEX_LIBPNG_V1_STATUS_STRIDE_MISMATCH

typedef struct kwfex_libpng_v1_request {
  uint16_t op_id;
  uint32_t flags;
  uint64_t src_guest_addr;
  uint32_t src_bytes;
  uint32_t src_stride;
  uint64_t dst_guest_addr;
  uint32_t dst_bytes;
  uint32_t dst_stride;
  uint16_t src_format;
  uint16_t dst_format;
  uint16_t width;
  uint16_t height;
} kwfex_libpng_v1_request_t;

typedef struct kwfex_libpng_v1_response {
  uint16_t status;
  uint16_t op_id;
  uint32_t out_width;
  uint32_t out_height;
  uint32_t out_stride;
  uint32_t bytes_written;
} kwfex_libpng_v1_response_t;

/*
 * Production opt-in synchronous v1 byte-packet transport hook:
 *   0  -> response bytes written to resp[0..*resp_bytes_out)
 *  >0  -> explicit unavailable (fall back to native guest libpng)
 *  <0  -> transport error (fall back to native guest libpng)
 */
typedef int (*kwfex_libpng_submit_packet_fn)(
    void *ctx,
    const uint8_t req[KWFEX_LIBPNG_V1_REQ_BYTES],
    uint32_t req_len,
    uint8_t resp[KWFEX_LIBPNG_V1_RESP_BYTES],
    uint32_t *resp_bytes_out);

typedef struct kwfex_libpng_transport {
  void *ctx;
  kwfex_libpng_submit_packet_fn submit_packet;
} kwfex_libpng_transport_t;

typedef struct kwfex_libpng_thunk_config {
  /* Opt-in only; 0 keeps native guest libpng active. */
  int enabled;
  /* Minimum pixel count (width * height) required to attempt thunk (0 = no min). */
  uint32_t min_pixels;
  /* Minimum compressed PNG byte size required to attempt decode thunk (0 = no min). */
  uint32_t min_png_bytes;
  kwfex_libpng_transport_t transport;
} kwfex_libpng_thunk_config_t;

typedef struct kwfex_libpng_thunk_stats {
  uint64_t calls_total;
  uint64_t thunk_ok;
  uint64_t pixels_thunked;
  uint64_t bytes_thunked;
  uint64_t fallback_disabled;
  uint64_t fallback_below_threshold;
  uint64_t fallback_unavailable;
  uint64_t fallback_unsupported;
  uint64_t fallback_guest_fault;
  uint64_t fallback_error;
  uint64_t fallback_builtin_sw; /* Always 0 when native libpng resolves; never counted as thunk_ok. */
  uint64_t bytes_fallback;
  uint64_t copies_made;
  int last_status;
  uint16_t last_wire_status;
} kwfex_libpng_thunk_stats_t;

/* Pure helpers: bytes per pixel for known formats (0 if invalid/unknown). */
uint32_t kwfex_libpng_v1_format_bpp(uint16_t fmt);

/* Overflow-safe range & geometry validator returning KWFEX_LIBPNG_V1_STATUS_*. */
uint16_t kwfex_libpng_v1_validate_request(const kwfex_libpng_v1_request_t *req);

/* Byte-by-byte LE codec (zero struct casts, zero unaligned loads). */
uint16_t kwfex_libpng_v1_encode_request(
    uint8_t *dst,
    uint32_t dst_capacity,
    const kwfex_libpng_v1_request_t *req);

uint16_t kwfex_libpng_v1_decode_request(
    const uint8_t *src,
    uint32_t src_bytes,
    kwfex_libpng_v1_request_t *out_req);

uint16_t kwfex_libpng_v1_encode_response(
    uint8_t *dst,
    uint32_t dst_capacity,
    const kwfex_libpng_v1_response_t *resp);

uint16_t kwfex_libpng_v1_decode_response(
    const uint8_t *src,
    uint32_t src_bytes,
    uint16_t expected_op_id,
    kwfex_libpng_v1_response_t *out_resp);

/* Deterministic pixel format conversion / blit (bounded row-by-row). */
uint16_t kwfex_libpng_v1_convert_pixels_ref(
    const uint8_t *src,
    uint32_t src_bytes,
    uint32_t src_stride,
    uint16_t src_format,
    uint8_t *dst,
    uint32_t dst_bytes,
    uint32_t dst_stride,
    uint16_t dst_format,
    uint32_t width,
    uint32_t height,
    uint32_t flags,
    uint32_t *out_bytes_written);

/* Thread-safe lifecycle / config / stats. */
void kwfex_libpng_thunk_reset(void);
int kwfex_libpng_thunk_configure(const kwfex_libpng_thunk_config_t *cfg);
void kwfex_libpng_thunk_get_stats(kwfex_libpng_thunk_stats_t *out_stats);

/*
 * Bounded conversion entry point (returns KWFEX_LIBPNG_V1_STATUS_*; always
 * populates dst via native reference fallback on disabled/unavailable/below
 * threshold when arguments are valid).
 */
uint16_t kwfex_libpng_thunk_convert_pixels_ex(
    const uint8_t *src,
    uint32_t src_bytes,
    uint32_t src_stride,
    uint16_t src_format,
    uint8_t *dst,
    uint32_t dst_bytes,
    uint32_t dst_stride,
    uint16_t dst_format,
    uint32_t width,
    uint32_t height,
    uint32_t flags,
    kwfex_libpng_v1_response_t *out_resp);

/*
 * Bounded in-memory PNG decode attempt via registered v1 transport.
 * Returns KWFEX_LIBPNG_V1_STATUS_OK strictly when the transport succeeded and
 * decoded pixels were written to dst; otherwise caller MUST invoke unmodified
 * native guest libpng (never counted as thunk success).
 */
uint16_t kwfex_libpng_thunk_try_decode_memory(
    const uint8_t *png_data,
    uint32_t png_bytes,
    uint8_t *dst,
    uint32_t dst_bytes,
    uint32_t dst_stride,
    uint16_t dst_format,
    uint16_t expected_width,
    uint16_t expected_height,
    uint32_t flags,
    kwfex_libpng_v1_response_t *out_resp);

#ifdef KWFEX_LIBPNG_ENABLE_TEST_HOOKS
typedef struct kwfex_libpng_test_transport {
  void *ctx;
  kwfex_libpng_submit_packet_fn submit_packet;
} kwfex_libpng_test_transport_t;

int kwfex_libpng_thunk_set_test_transport(const kwfex_libpng_test_transport_t *tp);
void kwfex_libpng_thunk_clear_test_transport(void);
#endif /* KWFEX_LIBPNG_ENABLE_TEST_HOOKS */

#ifdef KWFEX_LIBPNG_HOST_SERVICE
/*
 * Host-control reference service handler (compiled ONLY into CI tests/bench,
 * NEVER into production preload .so). Processes exact 56 B LE request into
 * exact 32 B LE response using real libpng simplified API.
 */
void kwfex_libpng_v1_host_service_handle(
    const uint8_t *req_bytes,
    uint32_t req_len,
    uint8_t resp_out[KWFEX_LIBPNG_V1_RESP_BYTES],
    uint32_t *resp_len_out,
    uint64_t *out_copies_made);
#endif /* KWFEX_LIBPNG_HOST_SERVICE */

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_LIBPNG_THUNK_H */

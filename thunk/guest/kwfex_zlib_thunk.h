/* SPDX-License-Identifier: MIT */
/*
 * Opt-in x86-64 guest library wrapper for bounded libz checksum pair
 * (crc32 / adler32) with ordinary zlib ABI and C1 v1 wire-packet adapter
 * (THUNK-ABI-CONTRACT-V1.md).
 *
 * Design invariants (UPSTREAM-THUNK-20261230 + THUNK-ABI-CONTRACT-V1):
 * - Default DISABLED; disabled baseline always routes to original guest libz.
 * - Explicit unavailable / fault / reject fallback back to original guest
 *   libz; fallback calls are NEVER counted as thunk successes.
 * - No global opcode takeover, no FEX/wafex dependency, no kernel ABI change.
 * - Wire packet is byte-by-byte LE (32 B request / 20 B response, magic "KWTK",
 *   abi_version=1, hard bound 1,048,576 B); zero host pointers or callback IDs.
 * - Transport mechanism remains reserved behind pluggable hooks.
 */
#ifndef KWFEX_ZLIB_THUNK_H
#define KWFEX_ZLIB_THUNK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Standard zlib ABI types (guarded so this header compiles standalone). */
#ifndef Z_NULL
#define Z_NULL 0
#endif

#ifndef ZLIB_H
typedef unsigned char Bytef;
typedef unsigned int uInt;
typedef unsigned long uLong;
typedef size_t z_size_t;
#endif

/* Canonical v1 wire-packet constants matching THUNK-ABI-CONTRACT-V1.md. */
#define KWFEX_THUNK_V1_ABI_VERSION 1u
#define KWFEX_THUNK_V1_REQ_BYTES   32u
#define KWFEX_THUNK_V1_RESP_BYTES  20u
#define KWFEX_THUNK_V1_MAX_LEN     1048576u /* 1 MiB hard per-call wire bound */

#define KWFEX_THUNK_V1_OP_INVALID  ((uint16_t)0u)
#define KWFEX_THUNK_V1_OP_CRC32    ((uint16_t)1u)
#define KWFEX_THUNK_V1_OP_ADLER32  ((uint16_t)2u)

#define KWFEX_THUNK_V1_STATUS_OK                  ((uint16_t)0u)
#define KWFEX_THUNK_V1_STATUS_DISABLED            ((uint16_t)1u)
#define KWFEX_THUNK_V1_STATUS_UNAVAILABLE         ((uint16_t)2u)
#define KWFEX_THUNK_V1_STATUS_INVALID_VERSION     ((uint16_t)3u)
#define KWFEX_THUNK_V1_STATUS_INVALID_OP          ((uint16_t)4u)
#define KWFEX_THUNK_V1_STATUS_INVALID_FLAGS       ((uint16_t)5u)
#define KWFEX_THUNK_V1_STATUS_BOUNDS_EXCEEDED     ((uint16_t)6u)
#define KWFEX_THUNK_V1_STATUS_GUEST_FAULT         ((uint16_t)7u)
#define KWFEX_THUNK_V1_STATUS_TRUNCATED_PACKET    ((uint16_t)8u)
#define KWFEX_THUNK_V1_STATUS_ADDR_OVERFLOW       ((uint16_t)9u)
#define KWFEX_THUNK_V1_STATUS_INVALID_MAGIC       ((uint16_t)10u)
#define KWFEX_THUNK_V1_STATUS_INVALID_PACKET_SIZE ((uint16_t)11u)
#define KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT    ((uint16_t)12u)
#define KWFEX_THUNK_V1_STATUS_INVALID_STATUS      ((uint16_t)13u)

/* Legacy guest-wrapper aliases kept for source compatibility. */
#define KWFEX_THUNK_GUEST_CONTRACT_VERSION KWFEX_THUNK_V1_ABI_VERSION
#define KWFEX_THUNK_GUEST_DEFAULT_MAX_CHUNK_BYTES KWFEX_THUNK_V1_MAX_LEN

typedef enum kwfex_thunk_op {
  KWFEX_THUNK_OP_CRC32 = 1u,
  KWFEX_THUNK_OP_ADLER32 = 2u,
} kwfex_thunk_op_t;

typedef enum kwfex_thunk_status {
  KWFEX_THUNK_STATUS_OK = 0,
  KWFEX_THUNK_STATUS_DISABLED = 1,
  KWFEX_THUNK_STATUS_UNAVAILABLE = 2,
  KWFEX_THUNK_STATUS_INVALID_ARG = 3,
  KWFEX_THUNK_STATUS_OVERFLOW = 4,
  KWFEX_THUNK_STATUS_TRANSPORT_ERROR = 5,
  KWFEX_THUNK_STATUS_GUEST_FAULT = 6,
  KWFEX_THUNK_STATUS_BOUNDS_EXCEEDED = 7,
  KWFEX_THUNK_STATUS_BAD_RESPONSE = 8,
} kwfex_thunk_status_t;

/*
 * Width-independent local call descriptor (never serialized via struct cast).
 */
typedef struct kwfex_thunk_call_desc {
  uint32_t version;
  uint32_t op;
  uint32_t seed;
  uint32_t reserved;
  uint64_t guest_buf_addr;
  uint64_t len;
} kwfex_thunk_call_desc_t;

/*
 * Reserved v1 byte-packet transport hook (preferred):
 *   Receives an exact 32-byte LE request packet and writes the 20-byte LE
 *   response packet + *resp_bytes_out.
 *   Return value:
 *     0  -> response bytes are present in resp[0..*resp_bytes_out)
 *    >0  -> explicit unavailable (fall back to original guest libz)
 *    <0  -> transport error (fall back to original guest libz)
 */
typedef int (*kwfex_thunk_submit_packet_fn)(
    void *ctx,
    const uint8_t req[KWFEX_THUNK_V1_REQ_BYTES],
    uint32_t req_len,
    uint8_t resp[KWFEX_THUNK_V1_RESP_BYTES],
    uint32_t *resp_bytes_out);

/*
 * Optional descriptor transport hook (used only when submit_packet is NULL).
 *   0 -> executed; 1 -> unavailable; <0 -> transport error.
 */
typedef int (*kwfex_thunk_submit_fn)(
    void *ctx,
    const kwfex_thunk_call_desc_t *desc,
    uint32_t *out_checksum);

typedef struct kwfex_thunk_transport {
  void *ctx;
  kwfex_thunk_submit_packet_fn submit_packet;
  kwfex_thunk_submit_fn submit;
} kwfex_thunk_transport_t;

/* Original guest libz fallback entry points (ordinary zlib ABI). */
typedef uLong (*kwfex_orig_crc32_fn)(uLong crc, const Bytef *buf, uInt len);
typedef uLong (*kwfex_orig_crc32_z_fn)(uLong crc, const Bytef *buf, z_size_t len);
typedef uLong (*kwfex_orig_adler32_fn)(uLong adler, const Bytef *buf, uInt len);
typedef uLong (*kwfex_orig_adler32_z_fn)(uLong adler, const Bytef *buf, z_size_t len);

typedef struct kwfex_thunk_guest_fallbacks {
  kwfex_orig_crc32_fn crc32_fn;
  kwfex_orig_crc32_z_fn crc32_z_fn;
  kwfex_orig_adler32_fn adler32_fn;
  kwfex_orig_adler32_z_fn adler32_z_fn;
} kwfex_thunk_guest_fallbacks_t;

typedef struct kwfex_thunk_guest_config {
  /* Opt-in only; 0 keeps the disabled baseline active. */
  int enabled;
  /*
   * Upper bound per single transport submission. 0 selects the hard wire cap
   * (1,048,576 B); values > KWFEX_THUNK_V1_MAX_LEN are clamped to it.
   */
  uint64_t max_chunk_bytes;
  kwfex_thunk_transport_t transport;
  kwfex_thunk_guest_fallbacks_t fallbacks;
} kwfex_thunk_guest_config_t;

typedef struct kwfex_thunk_guest_stats {
  uint64_t calls_total;
  uint64_t thunk_ok;
  uint64_t thunk_chunks;
  uint64_t bytes_thunked;
  uint64_t fallback_disabled;
  uint64_t fallback_unavailable;
  uint64_t fallback_guest_fault;
  uint64_t fallback_invalid;
  uint64_t fallback_overflow;
  uint64_t fallback_bad_response;
  uint64_t fallback_transport_error;
  uint64_t bytes_fallback;
  int last_status;
  uint16_t last_wire_status;
} kwfex_thunk_guest_stats_t;

/*
 * Guest-local v1 wire packet serializer/decoder (bit-exact match to
 * THUNK-ABI-CONTRACT-V1.md; pure byte shifts, zero struct casts).
 * Returns a KWFEX_THUNK_V1_STATUS_* value.
 */
uint16_t kwfex_thunk_guest_v1_encode_request(
    uint8_t *dst,
    uint32_t dst_capacity,
    uint16_t op_id,
    uint32_t flags,
    uint64_t guest_buf_addr,
    uint32_t init_checksum,
    uint32_t length);

uint16_t kwfex_thunk_guest_v1_decode_response(
    const uint8_t *src,
    uint32_t src_bytes,
    uint16_t expected_op_id,
    uint16_t *out_op_id,
    uint16_t *out_status,
    uint32_t *out_result_checksum);

/* Explicit lifecycle / configuration (default global state is disabled). */
void kwfex_thunk_guest_reset(void);
int kwfex_thunk_guest_configure(const kwfex_thunk_guest_config_t *cfg);
void kwfex_thunk_guest_get_stats(kwfex_thunk_guest_stats_t *out_stats);
int kwfex_thunk_guest_is_enabled(void);

/* Ordinary zlib ABI wrappers. */
uLong kwfex_thunk_crc32(uLong crc, const Bytef *buf, uInt len);
uLong kwfex_thunk_crc32_z(uLong crc, const Bytef *buf, z_size_t len);
uLong kwfex_thunk_adler32(uLong adler, const Bytef *buf, uInt len);
uLong kwfex_thunk_adler32_z(uLong adler, const Bytef *buf, z_size_t len);

/*
 * Explicit status-returning variants for callers/tests inspecting fallback
 * vs thunk execution directly. Returns kwfex_thunk_status_t.
 */
int kwfex_thunk_crc32_z_ex(uLong crc, const Bytef *buf, z_size_t len, uLong *out_val);
int kwfex_thunk_adler32_z_ex(uLong adler, const Bytef *buf, z_size_t len, uLong *out_val);

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_ZLIB_THUNK_H */

/* SPDX-License-Identifier: MIT */
/*
 * Opt-in x86-64 guest library wrapper for bounded libz checksum pair
 * (crc32 / adler32) with ordinary zlib ABI.
 *
 * Design invariants (UPSTREAM-THUNK-20261230):
 * - Default DISABLED; disabled baseline always routes to original guest libz.
 * - Explicit unavailable / error fallback back to original guest libz;
 *   fallback calls are NEVER counted as thunk successes.
 * - No global opcode takeover, no FEX/wafex dependency, no kernel ABI change.
 * - Transport layer is abstracted behind kwfex_thunk_transport_t pending
 *   C1's thunk/abi/ fixed-width byte packet contract (no arbitrary host
 *   pointers or callback IDs in wire descriptors).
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

#define KWFEX_THUNK_GUEST_CONTRACT_VERSION 1u
#define KWFEX_THUNK_GUEST_DEFAULT_MAX_CHUNK_BYTES (1024u * 1024u)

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
} kwfex_thunk_status_t;

/*
 * Width-independent descriptor passed to the pluggable transport adapter.
 * Carries ONLY guest virtual address + length + op + seed (never host
 * pointers or callback IDs). Once C1 publishes thunk/abi/, the concrete
 * adapter serializes this into the versioned fixed-width byte packet.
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
 * Transport adapter return convention:
 *   0  -> executed by thunk service; *out_checksum holds exact 32-bit result
 *   1  -> explicit unavailable; caller MUST fall back to original guest libz
 *  <0  -> transport error; caller MUST fall back to original guest libz
 */
typedef int (*kwfex_thunk_submit_fn)(
    void *ctx,
    const kwfex_thunk_call_desc_t *desc,
    uint32_t *out_checksum);

typedef struct kwfex_thunk_transport {
  void *ctx;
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
  /* Upper bound per single transport submission (0 -> default 1 MiB). */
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
  uint64_t fallback_invalid;
  uint64_t fallback_overflow;
  uint64_t fallback_transport_error;
  uint64_t bytes_fallback;
  int last_status;
} kwfex_thunk_guest_stats_t;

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

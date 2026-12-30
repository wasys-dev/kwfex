/* SPDX-License-Identifier: MIT */
#include "kwfex_zlib_thunk.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

/*
 * Adopt C1's canonical static-inline v1 wire codec when available (zero global
 * or DSO codec symbol exports; zero duplicated LE helpers). Keeps the standalone
 * byte-shift fallback solely for builds compiled without thunk/abi/ on disk.
 */
#if !defined(KWFEX_THUNK_USE_CANONICAL_ABI_V1) && defined(__has_include)
#  if __has_include("../abi/kwfex_thunk_abi_v1.h")
#    define KWFEX_THUNK_USE_CANONICAL_ABI_V1 1
#  endif
#endif

#if defined(KWFEX_THUNK_USE_CANONICAL_ABI_V1)
#  ifndef KWFEX_THUNK_ABI_V1_STATIC_INLINE
#    define KWFEX_THUNK_ABI_V1_STATIC_INLINE 1
#  endif
#  if defined(__has_include) && __has_include("kwfex_thunk_abi_v1.h")
#    include "kwfex_thunk_abi_v1.h"
#  else
#    include "../abi/kwfex_thunk_abi_v1.h"
#  endif
_Static_assert(KWFEX_THUNK_V1_ABI_VERSION == KWFEX_THUNK_ABI_V1_VERSION, "abi version");
_Static_assert(KWFEX_THUNK_V1_REQ_BYTES == KWFEX_THUNK_ABI_V1_REQUEST_BYTES, "req bytes");
_Static_assert(KWFEX_THUNK_V1_RESP_BYTES == KWFEX_THUNK_ABI_V1_RESPONSE_BYTES, "resp bytes");
_Static_assert(KWFEX_THUNK_V1_MAX_LEN == KWFEX_THUNK_ZLIB_MAX_LEN, "max len");
_Static_assert(KWFEX_THUNK_V1_OP_CRC32 == KWFEX_THUNK_ABI_V1_OP_CRC32, "op crc32");
_Static_assert(KWFEX_THUNK_V1_OP_ADLER32 == KWFEX_THUNK_ABI_V1_OP_ADLER32, "op adler32");
_Static_assert(KWFEX_THUNK_V1_STATUS_OK == KWFEX_THUNK_ABI_V1_STATUS_OK, "st ok");
_Static_assert(KWFEX_THUNK_V1_STATUS_INVALID_STATUS == KWFEX_THUNK_ABI_V1_STATUS_INVALID_STATUS, "st max");
#endif

typedef struct kwfex_thunk_guest_atomic_stats {
  _Atomic uint64_t calls_total;
  _Atomic uint64_t thunk_ok;
  _Atomic uint64_t thunk_chunks;
  _Atomic uint64_t bytes_thunked;
  _Atomic uint64_t fallback_disabled;
  _Atomic uint64_t fallback_unavailable;
  _Atomic uint64_t fallback_guest_fault;
  _Atomic uint64_t fallback_invalid;
  _Atomic uint64_t fallback_overflow;
  _Atomic uint64_t fallback_bad_response;
  _Atomic uint64_t fallback_transport_error;
  _Atomic uint64_t bytes_fallback;
  _Atomic int last_status;
  _Atomic uint16_t last_wire_status;
  _Atomic uint64_t fallback_builtin_sw;
  _Atomic uint64_t fallback_below_threshold;
} kwfex_thunk_guest_atomic_stats_t;

static pthread_mutex_t g_cfg_lock = PTHREAD_MUTEX_INITIALIZER;
static kwfex_thunk_guest_config_t g_cfg = {
    .enabled = 0,
    .max_chunk_bytes = KWFEX_THUNK_V1_MAX_LEN,
};
#ifdef KWFEX_THUNK_GUEST_ENABLE_TEST_HOOKS
static kwfex_thunk_test_transport_t g_test_transport;
#endif
static kwfex_thunk_guest_atomic_stats_t g_stats;

static void stat_inc(_Atomic uint64_t *counter, uint64_t delta) {
  (void)atomic_fetch_add_explicit(counter, delta, memory_order_relaxed);
}

static void stat_set_status(int st, uint16_t wire_st) {
  atomic_store_explicit(&g_stats.last_status, st, memory_order_relaxed);
  atomic_store_explicit(&g_stats.last_wire_status, wire_st, memory_order_relaxed);
}

static uint32_t clamp_op_threshold(uint32_t v) {
  return (v > KWFEX_THUNK_V1_OP_DISABLED_THRESHOLD)
      ? KWFEX_THUNK_V1_OP_DISABLED_THRESHOLD
      : v;
}

static uint32_t effective_op_threshold(const kwfex_thunk_guest_config_t *cfg, int is_crc) {
  uint32_t raw;
  if (is_crc) {
    raw = cfg->min_crc32_bytes_set ? cfg->min_crc32_bytes : cfg->min_thunk_bytes;
  } else {
    raw = cfg->min_adler32_bytes_set ? cfg->min_adler32_bytes : cfg->min_thunk_bytes;
  }
  return clamp_op_threshold(raw);
}

static void snapshot_config(
    kwfex_thunk_guest_config_t *cfg_out,
    kwfex_thunk_transport_t *tp_out) {
  pthread_mutex_lock(&g_cfg_lock);
  *cfg_out = g_cfg;
  *tp_out = g_cfg.transport;
#ifdef KWFEX_THUNK_GUEST_ENABLE_TEST_HOOKS
  if (g_test_transport.submit_packet) {
    tp_out->ctx = g_test_transport.ctx;
    tp_out->submit_packet = g_test_transport.submit_packet;
  }
#endif
  pthread_mutex_unlock(&g_cfg_lock);

  if (cfg_out->max_chunk_bytes == 0u ||
      cfg_out->max_chunk_bytes > (uint64_t)KWFEX_THUNK_V1_MAX_LEN) {
    cfg_out->max_chunk_bytes = (uint64_t)KWFEX_THUNK_V1_MAX_LEN;
  }
  cfg_out->min_thunk_bytes = clamp_op_threshold(cfg_out->min_thunk_bytes);
  cfg_out->min_crc32_bytes = clamp_op_threshold(cfg_out->min_crc32_bytes);
  cfg_out->min_adler32_bytes = clamp_op_threshold(cfg_out->min_adler32_bytes);
}

#if defined(KWFEX_THUNK_USE_CANONICAL_ABI_V1)

uint16_t kwfex_thunk_guest_v1_encode_request(
    uint8_t *dst,
    uint32_t dst_capacity,
    uint16_t op_id,
    uint32_t flags,
    uint64_t guest_buf_addr,
    uint32_t init_checksum,
    uint32_t length) {
  return kwfex_thunk_abi_v1_encode_request(
      dst, dst_capacity, op_id, flags, guest_buf_addr, init_checksum, length);
}

uint16_t kwfex_thunk_guest_v1_decode_response(
    const uint8_t *src,
    uint32_t src_bytes,
    uint16_t expected_op_id,
    uint16_t *out_op_id,
    uint16_t *out_status,
    uint32_t *out_result_checksum) {
  if (out_op_id) *out_op_id = 0u;
  if (out_status) *out_status = KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT;
  if (out_result_checksum) *out_result_checksum = 0u;

  uint16_t op_id = 0u;
  uint16_t status = KWFEX_THUNK_ABI_V1_STATUS_INVALID_ARGUMENT;
  uint32_t result = 0u;
  uint16_t dec_rc = kwfex_thunk_abi_v1_decode_response(
      src, src_bytes, &op_id, &status, &result);
  if (dec_rc != KWFEX_THUNK_ABI_V1_STATUS_OK) {
    if (out_status) *out_status = dec_rc;
    return dec_rc;
  }

  /* Wrapper-specific expected_op_id binding check (C1 leaves this to callers). */
  if (status == KWFEX_THUNK_ABI_V1_STATUS_OK && op_id != expected_op_id) {
    if (out_status) *out_status = KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP;
    return KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP;
  }
  if (op_id != 0u && expected_op_id != 0u && op_id != expected_op_id) {
    if (out_status) *out_status = KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP;
    return KWFEX_THUNK_ABI_V1_STATUS_INVALID_OP;
  }

  if (out_op_id) *out_op_id = op_id;
  if (out_status) *out_status = status;
  if (out_result_checksum) *out_result_checksum = result;
  return KWFEX_THUNK_ABI_V1_STATUS_OK;
}

#else /* Standalone fallback when thunk/abi/ is not present in the checkout. */

static void write_u16_le(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void write_u32_le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void write_u64_le(uint8_t *p, uint64_t v) {
  for (unsigned i = 0u; i < 8u; ++i) {
    p[i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
  }
}

static uint16_t read_u16_le(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_u32_le(const uint8_t *p) {
  return (uint32_t)p[0] |
         ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

uint16_t kwfex_thunk_guest_v1_encode_request(
    uint8_t *dst,
    uint32_t dst_capacity,
    uint16_t op_id,
    uint32_t flags,
    uint64_t guest_buf_addr,
    uint32_t init_checksum,
    uint32_t length) {
  if (!dst) {
    return KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT;
  }
  if (dst_capacity < KWFEX_THUNK_V1_REQ_BYTES) {
    return KWFEX_THUNK_V1_STATUS_TRUNCATED_PACKET;
  }
  if (op_id != KWFEX_THUNK_V1_OP_CRC32 && op_id != KWFEX_THUNK_V1_OP_ADLER32) {
    return KWFEX_THUNK_V1_STATUS_INVALID_OP;
  }
  if (flags != 0u) {
    return KWFEX_THUNK_V1_STATUS_INVALID_FLAGS;
  }
  if (length > KWFEX_THUNK_V1_MAX_LEN) {
    return KWFEX_THUNK_V1_STATUS_BOUNDS_EXCEEDED;
  }
  if (length > 0u && (uint64_t)length > UINT64_MAX - guest_buf_addr) {
    return KWFEX_THUNK_V1_STATUS_ADDR_OVERFLOW;
  }

  dst[0] = (uint8_t)'K';
  dst[1] = (uint8_t)'W';
  dst[2] = (uint8_t)'T';
  dst[3] = (uint8_t)'K';
  write_u16_le(dst + 4, KWFEX_THUNK_V1_ABI_VERSION);
  write_u16_le(dst + 6, op_id);
  write_u32_le(dst + 8, flags);
  write_u32_le(dst + 12, KWFEX_THUNK_V1_REQ_BYTES);
  write_u64_le(dst + 16, guest_buf_addr);
  write_u32_le(dst + 24, init_checksum);
  write_u32_le(dst + 28, length);
  return KWFEX_THUNK_V1_STATUS_OK;
}

uint16_t kwfex_thunk_guest_v1_decode_response(
    const uint8_t *src,
    uint32_t src_bytes,
    uint16_t expected_op_id,
    uint16_t *out_op_id,
    uint16_t *out_status,
    uint32_t *out_result_checksum) {
  if (out_op_id) *out_op_id = 0u;
  if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT;
  if (out_result_checksum) *out_result_checksum = 0u;

  if (!src) {
    return KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT;
  }
  if (src_bytes < KWFEX_THUNK_V1_RESP_BYTES) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_TRUNCATED_PACKET;
    return KWFEX_THUNK_V1_STATUS_TRUNCATED_PACKET;
  }
  if (src_bytes != KWFEX_THUNK_V1_RESP_BYTES) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_PACKET_SIZE;
    return KWFEX_THUNK_V1_STATUS_INVALID_PACKET_SIZE;
  }
  if (src[0] != (uint8_t)'K' || src[1] != (uint8_t)'W' ||
      src[2] != (uint8_t)'T' || src[3] != (uint8_t)'K') {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_MAGIC;
    return KWFEX_THUNK_V1_STATUS_INVALID_MAGIC;
  }

  const uint16_t version = read_u16_le(src + 4);
  const uint16_t status = read_u16_le(src + 6);
  const uint16_t op_id = read_u16_le(src + 8);
  const uint16_t reserved = read_u16_le(src + 10);
  const uint32_t resp_bytes = read_u32_le(src + 12);
  const uint32_t result = read_u32_le(src + 16);

  if (version != KWFEX_THUNK_V1_ABI_VERSION) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_VERSION;
    return KWFEX_THUNK_V1_STATUS_INVALID_VERSION;
  }
  if (reserved != 0u) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_FLAGS;
    return KWFEX_THUNK_V1_STATUS_INVALID_FLAGS;
  }
  if (resp_bytes != KWFEX_THUNK_V1_RESP_BYTES) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_PACKET_SIZE;
    return KWFEX_THUNK_V1_STATUS_INVALID_PACKET_SIZE;
  }
  if (status > KWFEX_THUNK_V1_STATUS_INVALID_STATUS) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_STATUS;
    return KWFEX_THUNK_V1_STATUS_INVALID_STATUS;
  }
  if (op_id != 0u && op_id != KWFEX_THUNK_V1_OP_CRC32 && op_id != KWFEX_THUNK_V1_OP_ADLER32) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_OP;
    return KWFEX_THUNK_V1_STATUS_INVALID_OP;
  }
  if (status == KWFEX_THUNK_V1_STATUS_OK && op_id != expected_op_id) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_OP;
    return KWFEX_THUNK_V1_STATUS_INVALID_OP;
  }
  if (op_id != 0u && expected_op_id != 0u && op_id != expected_op_id) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_OP;
    return KWFEX_THUNK_V1_STATUS_INVALID_OP;
  }
  if (status != KWFEX_THUNK_V1_STATUS_OK && result != 0u) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT;
    return KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT;
  }

  if (out_op_id) *out_op_id = op_id;
  if (out_status) *out_status = status;
  if (out_result_checksum) *out_result_checksum = result;
  return KWFEX_THUNK_V1_STATUS_OK;
}

#endif /* KWFEX_THUNK_USE_CANONICAL_ABI_V1 */

/*
 * Self-contained MIT IEEE 802.3 CRC32 fallback used strictly when no original
 * guest libz entry resolved (never counted as thunk success).
 */
static uLong builtin_crc32_ieee(uLong crc, const Bytef *buf, z_size_t len) {
  if (buf == Z_NULL) {
    return 0UL;
  }
  if (len == 0u) {
    return (uLong)(uint32_t)crc;
  }
  uint32_t c = (uint32_t)crc ^ 0xffffffffu;
  for (z_size_t i = 0u; i < len; ++i) {
    c ^= (uint32_t)buf[i];
    for (unsigned b = 0u; b < 8u; ++b) {
      uint32_t mask = 0u - (c & 1u);
      c = (c >> 1) ^ (0xedb88320u & mask);
    }
  }
  return (uLong)(c ^ 0xffffffffu);
}

/*
 * Self-contained MIT Adler32 fallback used strictly when no original guest libz
 * entry resolved (never counted as thunk success). Matches real zlib 1.3:
 * NULL buffer returns 1; non-NULL len == 0 reduces both 16-bit halves mod 65521.
 */
static uLong builtin_adler32(uLong adler, const Bytef *buf, z_size_t len) {
  enum { K_ADLER_MOD = 65521u, K_ADLER_NMAX = 5552u };
  if (buf == Z_NULL) {
    return 1UL;
  }
  uint32_t s1 = (uint32_t)(adler & 0xffffu) % K_ADLER_MOD;
  uint32_t s2 = (uint32_t)((adler >> 16) & 0xffffu) % K_ADLER_MOD;
  if (len == 0u) {
    return (uLong)((s2 << 16) | s1);
  }
  const Bytef *p = buf;
  z_size_t rem = len;
  while (rem > 0u) {
    z_size_t n = (rem > (z_size_t)K_ADLER_NMAX) ? (z_size_t)K_ADLER_NMAX : rem;
    rem -= n;
    for (z_size_t i = 0u; i < n; ++i) {
      s1 += (uint32_t)p[i];
      s2 += s1;
    }
    p += n;
    s1 %= K_ADLER_MOD;
    s2 %= K_ADLER_MOD;
  }
  return (uLong)((s2 << 16) | s1);
}

static uLong call_fallback_crc32(
    const kwfex_thunk_guest_fallbacks_t *fb,
    uLong crc,
    const Bytef *buf,
    z_size_t len) {
  if (fb->crc32_z_fn) {
    return fb->crc32_z_fn(crc, buf, len);
  }
  if (fb->crc32_fn) {
    if (buf == Z_NULL) {
      return fb->crc32_fn(crc, Z_NULL, 0u);
    }
    if (len == 0u) {
      return fb->crc32_fn(crc, buf, 0u);
    }
    const Bytef *p = buf;
    z_size_t rem = len;
    uLong acc = crc;
    while (rem > 0u) {
      uInt step = (rem > (z_size_t)UINT_MAX) ? UINT_MAX : (uInt)rem;
      acc = fb->crc32_fn(acc, p, step);
      p += step;
      rem -= step;
    }
    return acc;
  }
  stat_inc(&g_stats.fallback_builtin_sw, 1u);
  return builtin_crc32_ieee(crc, buf, len);
}

static uLong call_fallback_adler32(
    const kwfex_thunk_guest_fallbacks_t *fb,
    uLong adler,
    const Bytef *buf,
    z_size_t len) {
  if (fb->adler32_z_fn) {
    return fb->adler32_z_fn(adler, buf, len);
  }
  if (fb->adler32_fn) {
    if (buf == Z_NULL) {
      return fb->adler32_fn(adler, Z_NULL, 0u);
    }
    if (len == 0u) {
      return fb->adler32_fn(adler, buf, 0u);
    }
    const Bytef *p = buf;
    z_size_t rem = len;
    uLong acc = adler;
    while (rem > 0u) {
      uInt step = (rem > (z_size_t)UINT_MAX) ? UINT_MAX : (uInt)rem;
      acc = fb->adler32_fn(acc, p, step);
      p += step;
      rem -= step;
    }
    return acc;
  }
  stat_inc(&g_stats.fallback_builtin_sw, 1u);
  return builtin_adler32(adler, buf, len);
}

static uLong run_fallback(
    int is_crc,
    const kwfex_thunk_guest_fallbacks_t *fb,
    uLong seed_in,
    const Bytef *buf,
    z_size_t len) {
  return is_crc ? call_fallback_crc32(fb, seed_in, buf, len)
                : call_fallback_adler32(fb, seed_in, buf, len);
}

static int map_and_count_wire_failure(uint16_t wire_status) {
  int st_out;
  switch (wire_status) {
  case KWFEX_THUNK_V1_STATUS_DISABLED:
    stat_inc(&g_stats.fallback_disabled, 1u);
    st_out = KWFEX_THUNK_STATUS_DISABLED;
    break;
  case KWFEX_THUNK_V1_STATUS_UNAVAILABLE:
    stat_inc(&g_stats.fallback_unavailable, 1u);
    st_out = KWFEX_THUNK_STATUS_UNAVAILABLE;
    break;
  case KWFEX_THUNK_V1_STATUS_GUEST_FAULT:
    stat_inc(&g_stats.fallback_guest_fault, 1u);
    st_out = KWFEX_THUNK_STATUS_GUEST_FAULT;
    break;
  case KWFEX_THUNK_V1_STATUS_BOUNDS_EXCEEDED:
    stat_inc(&g_stats.fallback_invalid, 1u);
    st_out = KWFEX_THUNK_STATUS_BOUNDS_EXCEEDED;
    break;
  case KWFEX_THUNK_V1_STATUS_ADDR_OVERFLOW:
    stat_inc(&g_stats.fallback_overflow, 1u);
    st_out = KWFEX_THUNK_STATUS_OVERFLOW;
    break;
  case KWFEX_THUNK_V1_STATUS_INVALID_VERSION:
  case KWFEX_THUNK_V1_STATUS_INVALID_OP:
  case KWFEX_THUNK_V1_STATUS_INVALID_FLAGS:
  case KWFEX_THUNK_V1_STATUS_TRUNCATED_PACKET:
  case KWFEX_THUNK_V1_STATUS_INVALID_MAGIC:
  case KWFEX_THUNK_V1_STATUS_INVALID_PACKET_SIZE:
  case KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT:
  case KWFEX_THUNK_V1_STATUS_INVALID_STATUS:
  default:
    stat_inc(&g_stats.fallback_bad_response, 1u);
    st_out = KWFEX_THUNK_STATUS_BAD_RESPONSE;
    break;
  }
  stat_set_status(st_out, wire_status);
  return st_out;
}

static int run_checksum(
    uint16_t op,
    uLong seed_in,
    const Bytef *buf,
    z_size_t len,
    uLong *out_val) {
  const int saved_errno = errno;
  const int is_crc = (op == KWFEX_THUNK_V1_OP_CRC32);
  kwfex_thunk_guest_config_t cfg;
  kwfex_thunk_transport_t tp;
  uLong result_val = 0UL;
  int st_out = KWFEX_THUNK_STATUS_OK;

  snapshot_config(&cfg, &tp);
  stat_inc(&g_stats.calls_total, 1u);

  /* Ordinary guest zlib ABI: NULL buffer always yields crc32=0, adler32=1. */
  if (buf == Z_NULL) {
    result_val = run_fallback(is_crc, &cfg.fallbacks, seed_in, Z_NULL, 0u);
    if (!cfg.enabled) {
      stat_inc(&g_stats.fallback_disabled, 1u);
      st_out = KWFEX_THUNK_STATUS_DISABLED;
      stat_set_status(st_out, KWFEX_THUNK_V1_STATUS_DISABLED);
    } else {
      st_out = KWFEX_THUNK_STATUS_OK;
      stat_set_status(st_out, KWFEX_THUNK_V1_STATUS_OK);
    }
    goto out;
  }

  /* Disabled baseline MUST always route cleanly to original guest libz. */
  if (!cfg.enabled) {
    stat_inc(&g_stats.fallback_disabled, 1u);
    stat_inc(&g_stats.bytes_fallback, (uint64_t)len);
    st_out = KWFEX_THUNK_STATUS_DISABLED;
    stat_set_status(st_out, KWFEX_THUNK_V1_STATUS_DISABLED);
    result_val = run_fallback(is_crc, &cfg.fallbacks, seed_in, buf, len);
    goto out;
  }

  /*
   * Zero-length non-NULL local shortcut (never counted as thunk_ok / bytes_thunked).
   * Uses C1's canonical kwfex_thunk_abi_v1_empty_result() when available.
   */
  if (len == 0u) {
#if defined(KWFEX_THUNK_USE_CANONICAL_ABI_V1)
    uint32_t empty_ck = 0u;
    (void)kwfex_thunk_abi_v1_empty_result(
        op, (uint64_t)(uintptr_t)buf, (uint32_t)seed_in, &empty_ck);
    result_val = (uLong)empty_ck;
#else
    if (is_crc) {
      result_val = (uLong)(uint32_t)seed_in;
    } else {
      enum { K_ADLER_MOD = 65521u };
      uint32_t s1 = (uint32_t)(seed_in & 0xffffu) % K_ADLER_MOD;
      uint32_t s2 = (uint32_t)((seed_in >> 16) & 0xffffu) % K_ADLER_MOD;
      result_val = (uLong)((s2 << 16) | s1);
    }
#endif
    st_out = KWFEX_THUNK_STATUS_OK;
    stat_set_status(st_out, KWFEX_THUNK_V1_STATUS_OK);
    goto out;
  }

  /*
   * Opt-in per-op small-call threshold policy (default 0 keeps all nonempty
   * calls eligible for thunking; KWFEX_THUNK_V1_OP_DISABLED_THRESHOLD =
   * 1,048,577 disables thunking for that op regardless of length). Bypassed
   * calls always run guest libz (or builtin MIT SW) and never increment thunk_ok.
   */
  const uint32_t op_min = effective_op_threshold(&cfg, is_crc);
  if (op_min > 0u &&
      (op_min >= KWFEX_THUNK_V1_OP_DISABLED_THRESHOLD || (uint64_t)len < (uint64_t)op_min)) {
    stat_inc(&g_stats.fallback_below_threshold, 1u);
    stat_inc(&g_stats.bytes_fallback, (uint64_t)len);
    st_out = KWFEX_THUNK_STATUS_DISABLED;
    stat_set_status(st_out, KWFEX_THUNK_V1_STATUS_DISABLED);
    result_val = run_fallback(is_crc, &cfg.fallbacks, seed_in, buf, len);
    goto out;
  }

  /* Explicit unavailable path when no byte-packet transport hook is installed. */
  if (!tp.submit_packet) {
    stat_inc(&g_stats.fallback_unavailable, 1u);
    stat_inc(&g_stats.bytes_fallback, (uint64_t)len);
    st_out = KWFEX_THUNK_STATUS_UNAVAILABLE;
    stat_set_status(st_out, KWFEX_THUNK_V1_STATUS_UNAVAILABLE);
    result_val = run_fallback(is_crc, &cfg.fallbacks, seed_in, buf, len);
    goto out;
  }

  const uint64_t addr = (uint64_t)(uintptr_t)buf;
  const uint64_t total_len = (uint64_t)len;
  /* Fail closed on address + length wraparound before any transport call. */
  if (total_len > UINT64_MAX - addr) {
    stat_inc(&g_stats.fallback_overflow, 1u);
    stat_inc(&g_stats.bytes_fallback, total_len);
    st_out = KWFEX_THUNK_STATUS_OVERFLOW;
    stat_set_status(st_out, KWFEX_THUNK_V1_STATUS_ADDR_OVERFLOW);
    result_val = run_fallback(is_crc, &cfg.fallbacks, seed_in, buf, len);
    goto out;
  }

  const uint64_t max_chunk = cfg.max_chunk_bytes;
  uint32_t acc = (uint32_t)seed_in;
  uint64_t offset = 0u;
  uint64_t chunks_done = 0u;

  while (offset < total_len) {
    uint64_t rem = total_len - offset;
    uint32_t chunk = (uint32_t)((rem > max_chunk) ? max_chunk : rem);
    uint32_t chunk_out = 0u;
    uint8_t req[KWFEX_THUNK_V1_REQ_BYTES];
    uint8_t resp[KWFEX_THUNK_V1_RESP_BYTES];
    uint32_t resp_bytes = 0u;

    uint16_t enc_rc = kwfex_thunk_guest_v1_encode_request(
        req, sizeof(req), op, 0u, addr + offset, acc, chunk);
    if (enc_rc != KWFEX_THUNK_V1_STATUS_OK) {
      st_out = map_and_count_wire_failure(enc_rc);
      stat_inc(&g_stats.bytes_fallback, total_len);
      result_val = run_fallback(is_crc, &cfg.fallbacks, seed_in, buf, len);
      goto out;
    }

    int rc = tp.submit_packet(
        tp.ctx, req, KWFEX_THUNK_V1_REQ_BYTES, resp, &resp_bytes);
    if (rc != 0) {
      if (rc > 0) {
        stat_inc(&g_stats.fallback_unavailable, 1u);
        st_out = KWFEX_THUNK_STATUS_UNAVAILABLE;
      } else {
        stat_inc(&g_stats.fallback_transport_error, 1u);
        st_out = KWFEX_THUNK_STATUS_TRANSPORT_ERROR;
      }
      stat_set_status(st_out, KWFEX_THUNK_V1_STATUS_UNAVAILABLE);
      stat_inc(&g_stats.bytes_fallback, total_len);
      result_val = run_fallback(is_crc, &cfg.fallbacks, seed_in, buf, len);
      goto out;
    }

    uint16_t resp_op = 0u;
    uint16_t resp_status = KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT;
    uint16_t dec_rc = kwfex_thunk_guest_v1_decode_response(
        resp, resp_bytes, op, &resp_op, &resp_status, &chunk_out);
    if (dec_rc != KWFEX_THUNK_V1_STATUS_OK || resp_status != KWFEX_THUNK_V1_STATUS_OK) {
      uint16_t fail_wire = (dec_rc != KWFEX_THUNK_V1_STATUS_OK) ? dec_rc : resp_status;
      st_out = map_and_count_wire_failure(fail_wire);
      stat_inc(&g_stats.bytes_fallback, total_len);
      result_val = run_fallback(is_crc, &cfg.fallbacks, seed_in, buf, len);
      goto out;
    }
    (void)resp_op;

    acc = chunk_out;
    offset += chunk;
    chunks_done++;
  }

  stat_inc(&g_stats.thunk_ok, 1u);
  stat_inc(&g_stats.thunk_chunks, chunks_done);
  stat_inc(&g_stats.bytes_thunked, total_len);
  st_out = KWFEX_THUNK_STATUS_OK;
  stat_set_status(st_out, KWFEX_THUNK_V1_STATUS_OK);
  result_val = (uLong)acc;

out:
  if (out_val) {
    *out_val = result_val;
  }
  errno = saved_errno;
  return st_out;
}

void kwfex_thunk_guest_reset(void) {
  pthread_mutex_lock(&g_cfg_lock);
  memset(&g_cfg, 0, sizeof(g_cfg));
  g_cfg.max_chunk_bytes = KWFEX_THUNK_V1_MAX_LEN;
#ifdef KWFEX_THUNK_GUEST_ENABLE_TEST_HOOKS
  memset(&g_test_transport, 0, sizeof(g_test_transport));
#endif
  pthread_mutex_unlock(&g_cfg_lock);

  atomic_store_explicit(&g_stats.calls_total, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.thunk_ok, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.thunk_chunks, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.bytes_thunked, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_disabled, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_unavailable, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_guest_fault, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_invalid, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_overflow, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_bad_response, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_transport_error, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.bytes_fallback, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.last_status, 0, memory_order_relaxed);
  atomic_store_explicit(&g_stats.last_wire_status, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_builtin_sw, 0u, memory_order_relaxed);
  atomic_store_explicit(&g_stats.fallback_below_threshold, 0u, memory_order_relaxed);
}

int kwfex_thunk_guest_configure(const kwfex_thunk_guest_config_t *cfg) {
  if (!cfg) {
    return KWFEX_THUNK_STATUS_INVALID_ARG;
  }
  kwfex_thunk_guest_config_t next = *cfg;
  if (next.max_chunk_bytes == 0u || next.max_chunk_bytes > (uint64_t)KWFEX_THUNK_V1_MAX_LEN) {
    next.max_chunk_bytes = KWFEX_THUNK_V1_MAX_LEN;
  }
  next.min_thunk_bytes = clamp_op_threshold(next.min_thunk_bytes);
  next.min_crc32_bytes = clamp_op_threshold(next.min_crc32_bytes);
  next.min_adler32_bytes = clamp_op_threshold(next.min_adler32_bytes);
  pthread_mutex_lock(&g_cfg_lock);
  g_cfg = next;
  pthread_mutex_unlock(&g_cfg_lock);
  return KWFEX_THUNK_STATUS_OK;
}

#ifdef KWFEX_THUNK_GUEST_ENABLE_TEST_HOOKS
int kwfex_thunk_guest_set_test_transport(const kwfex_thunk_test_transport_t *test_transport) {
  pthread_mutex_lock(&g_cfg_lock);
  if (test_transport) {
    g_test_transport = *test_transport;
  } else {
    memset(&g_test_transport, 0, sizeof(g_test_transport));
  }
  pthread_mutex_unlock(&g_cfg_lock);
  return KWFEX_THUNK_STATUS_OK;
}

void kwfex_thunk_guest_clear_test_transport(void) {
  pthread_mutex_lock(&g_cfg_lock);
  memset(&g_test_transport, 0, sizeof(g_test_transport));
  pthread_mutex_unlock(&g_cfg_lock);
}
#endif /* KWFEX_THUNK_GUEST_ENABLE_TEST_HOOKS */

void kwfex_thunk_guest_get_stats(kwfex_thunk_guest_stats_t *out_stats) {
  if (!out_stats) {
    return;
  }
  out_stats->calls_total = atomic_load_explicit(&g_stats.calls_total, memory_order_relaxed);
  out_stats->thunk_ok = atomic_load_explicit(&g_stats.thunk_ok, memory_order_relaxed);
  out_stats->thunk_chunks = atomic_load_explicit(&g_stats.thunk_chunks, memory_order_relaxed);
  out_stats->bytes_thunked = atomic_load_explicit(&g_stats.bytes_thunked, memory_order_relaxed);
  out_stats->fallback_disabled = atomic_load_explicit(&g_stats.fallback_disabled, memory_order_relaxed);
  out_stats->fallback_unavailable = atomic_load_explicit(&g_stats.fallback_unavailable, memory_order_relaxed);
  out_stats->fallback_guest_fault = atomic_load_explicit(&g_stats.fallback_guest_fault, memory_order_relaxed);
  out_stats->fallback_invalid = atomic_load_explicit(&g_stats.fallback_invalid, memory_order_relaxed);
  out_stats->fallback_overflow = atomic_load_explicit(&g_stats.fallback_overflow, memory_order_relaxed);
  out_stats->fallback_bad_response = atomic_load_explicit(&g_stats.fallback_bad_response, memory_order_relaxed);
  out_stats->fallback_transport_error = atomic_load_explicit(&g_stats.fallback_transport_error, memory_order_relaxed);
  out_stats->bytes_fallback = atomic_load_explicit(&g_stats.bytes_fallback, memory_order_relaxed);
  out_stats->last_status = atomic_load_explicit(&g_stats.last_status, memory_order_relaxed);
  out_stats->last_wire_status = atomic_load_explicit(&g_stats.last_wire_status, memory_order_relaxed);
  out_stats->fallback_builtin_sw = atomic_load_explicit(&g_stats.fallback_builtin_sw, memory_order_relaxed);
  out_stats->fallback_below_threshold = atomic_load_explicit(&g_stats.fallback_below_threshold, memory_order_relaxed);
}

int kwfex_thunk_guest_is_enabled(void) {
  pthread_mutex_lock(&g_cfg_lock);
  int enabled = g_cfg.enabled ? 1 : 0;
  pthread_mutex_unlock(&g_cfg_lock);
  return enabled;
}

int kwfex_thunk_crc32_z_ex(uLong crc, const Bytef *buf, z_size_t len, uLong *out_val) {
  return run_checksum(KWFEX_THUNK_V1_OP_CRC32, crc, buf, len, out_val);
}

int kwfex_thunk_adler32_z_ex(uLong adler, const Bytef *buf, z_size_t len, uLong *out_val) {
  return run_checksum(KWFEX_THUNK_V1_OP_ADLER32, adler, buf, len, out_val);
}

uLong kwfex_thunk_crc32(uLong crc, const Bytef *buf, uInt len) {
  uLong out = 0UL;
  (void)kwfex_thunk_crc32_z_ex(crc, buf, (z_size_t)len, &out);
  return out;
}

uLong kwfex_thunk_crc32_z(uLong crc, const Bytef *buf, z_size_t len) {
  uLong out = 0UL;
  (void)kwfex_thunk_crc32_z_ex(crc, buf, len, &out);
  return out;
}

uLong kwfex_thunk_adler32(uLong adler, const Bytef *buf, uInt len) {
  uLong out = 0UL;
  (void)kwfex_thunk_adler32_z_ex(adler, buf, (z_size_t)len, &out);
  return out;
}

uLong kwfex_thunk_adler32_z(uLong adler, const Bytef *buf, z_size_t len) {
  uLong out = 0UL;
  (void)kwfex_thunk_adler32_z_ex(adler, buf, len, &out);
  return out;
}

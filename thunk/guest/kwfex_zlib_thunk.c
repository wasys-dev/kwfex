/* SPDX-License-Identifier: MIT */
#include "kwfex_zlib_thunk.h"

#include <limits.h>
#include <string.h>

static kwfex_thunk_guest_config_t g_cfg;
static kwfex_thunk_guest_stats_t g_stats;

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

  /* Exact 32-byte LE layout (THUNK-ABI-CONTRACT-V1.md). */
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
  /* Contract rule: result_checksum MUST be 0 whenever status != OK. */
  if (status != KWFEX_THUNK_V1_STATUS_OK && result != 0u) {
    if (out_status) *out_status = KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT;
    return KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT;
  }

  if (out_op_id) *out_op_id = op_id;
  if (out_status) *out_status = status;
  if (out_result_checksum) *out_result_checksum = result;
  return KWFEX_THUNK_V1_STATUS_OK;
}

static uLong call_fallback_crc32(uLong crc, const Bytef *buf, z_size_t len) {
  if (g_cfg.fallbacks.crc32_z_fn) {
    return g_cfg.fallbacks.crc32_z_fn(crc, buf, len);
  }
  if (g_cfg.fallbacks.crc32_fn) {
    if (buf == Z_NULL) {
      return g_cfg.fallbacks.crc32_fn(crc, Z_NULL, 0u);
    }
    const Bytef *p = buf;
    z_size_t rem = len;
    uLong acc = crc;
    while (rem > 0u) {
      uInt step = (rem > (z_size_t)UINT_MAX) ? UINT_MAX : (uInt)rem;
      acc = g_cfg.fallbacks.crc32_fn(acc, p, step);
      p += step;
      rem -= step;
    }
    return acc;
  }
  return (buf == Z_NULL) ? 0UL : crc;
}

static uLong call_fallback_adler32(uLong adler, const Bytef *buf, z_size_t len) {
  if (g_cfg.fallbacks.adler32_z_fn) {
    return g_cfg.fallbacks.adler32_z_fn(adler, buf, len);
  }
  if (g_cfg.fallbacks.adler32_fn) {
    if (buf == Z_NULL) {
      return g_cfg.fallbacks.adler32_fn(adler, Z_NULL, 0u);
    }
    const Bytef *p = buf;
    z_size_t rem = len;
    uLong acc = adler;
    while (rem > 0u) {
      uInt step = (rem > (z_size_t)UINT_MAX) ? UINT_MAX : (uInt)rem;
      acc = g_cfg.fallbacks.adler32_fn(acc, p, step);
      p += step;
      rem -= step;
    }
    return acc;
  }
  return (buf == Z_NULL) ? 1UL : adler;
}

static int map_and_count_wire_failure(uint16_t wire_status) {
  g_stats.last_wire_status = wire_status;
  switch (wire_status) {
  case KWFEX_THUNK_V1_STATUS_DISABLED:
    g_stats.fallback_disabled++;
    return KWFEX_THUNK_STATUS_DISABLED;
  case KWFEX_THUNK_V1_STATUS_UNAVAILABLE:
    g_stats.fallback_unavailable++;
    return KWFEX_THUNK_STATUS_UNAVAILABLE;
  case KWFEX_THUNK_V1_STATUS_GUEST_FAULT:
    g_stats.fallback_guest_fault++;
    return KWFEX_THUNK_STATUS_GUEST_FAULT;
  case KWFEX_THUNK_V1_STATUS_BOUNDS_EXCEEDED:
    g_stats.fallback_invalid++;
    return KWFEX_THUNK_STATUS_BOUNDS_EXCEEDED;
  case KWFEX_THUNK_V1_STATUS_ADDR_OVERFLOW:
    g_stats.fallback_overflow++;
    return KWFEX_THUNK_STATUS_OVERFLOW;
  case KWFEX_THUNK_V1_STATUS_INVALID_VERSION:
  case KWFEX_THUNK_V1_STATUS_INVALID_OP:
  case KWFEX_THUNK_V1_STATUS_INVALID_FLAGS:
  case KWFEX_THUNK_V1_STATUS_TRUNCATED_PACKET:
  case KWFEX_THUNK_V1_STATUS_INVALID_MAGIC:
  case KWFEX_THUNK_V1_STATUS_INVALID_PACKET_SIZE:
  case KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT:
  case KWFEX_THUNK_V1_STATUS_INVALID_STATUS:
  default:
    g_stats.fallback_bad_response++;
    return KWFEX_THUNK_STATUS_BAD_RESPONSE;
  }
}

static int run_checksum(
    uint16_t op,
    uLong seed_in,
    const Bytef *buf,
    z_size_t len,
    uLong *out_val) {
  const int is_crc = (op == KWFEX_THUNK_V1_OP_CRC32);
  uLong fallback_val = 0UL;

  g_stats.calls_total++;

  /* Ordinary guest zlib ABI: NULL buffer always yields crc32=0, adler32=1. */
  if (buf == Z_NULL) {
    fallback_val = is_crc ? call_fallback_crc32(seed_in, Z_NULL, 0u)
                          : call_fallback_adler32(seed_in, Z_NULL, 0u);
    if (out_val) *out_val = fallback_val;
    g_stats.last_wire_status = g_cfg.enabled ? KWFEX_THUNK_V1_STATUS_OK
                                             : KWFEX_THUNK_V1_STATUS_DISABLED;
    if (!g_cfg.enabled) {
      g_stats.fallback_disabled++;
      g_stats.last_status = KWFEX_THUNK_STATUS_DISABLED;
    } else {
      g_stats.last_status = KWFEX_THUNK_STATUS_OK;
    }
    return g_stats.last_status;
  }

  /* Disabled baseline MUST always route cleanly to original guest libz. */
  if (!g_cfg.enabled) {
    g_stats.fallback_disabled++;
    g_stats.bytes_fallback += (uint64_t)len;
    g_stats.last_wire_status = KWFEX_THUNK_V1_STATUS_DISABLED;
    g_stats.last_status = KWFEX_THUNK_STATUS_DISABLED;
    fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                          : call_fallback_adler32(seed_in, buf, len);
    if (out_val) *out_val = fallback_val;
    return KWFEX_THUNK_STATUS_DISABLED;
  }

  /* Zero-length non-NULL buffer preserves init checksum masked to 32 bits. */
  if (len == 0u) {
    if (out_val) *out_val = (uLong)(uint32_t)seed_in;
    g_stats.last_wire_status = KWFEX_THUNK_V1_STATUS_OK;
    g_stats.last_status = KWFEX_THUNK_STATUS_OK;
    return KWFEX_THUNK_STATUS_OK;
  }

  /* Explicit unavailable path when neither transport hook is installed. */
  if (!g_cfg.transport.submit_packet && !g_cfg.transport.submit) {
    g_stats.fallback_unavailable++;
    g_stats.bytes_fallback += (uint64_t)len;
    g_stats.last_wire_status = KWFEX_THUNK_V1_STATUS_UNAVAILABLE;
    g_stats.last_status = KWFEX_THUNK_STATUS_UNAVAILABLE;
    fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                          : call_fallback_adler32(seed_in, buf, len);
    if (out_val) *out_val = fallback_val;
    return KWFEX_THUNK_STATUS_UNAVAILABLE;
  }

  const uint64_t addr = (uint64_t)(uintptr_t)buf;
  const uint64_t total_len = (uint64_t)len;
  /* Fail closed on address + length wraparound before any transport call. */
  if (total_len > UINT64_MAX - addr) {
    g_stats.fallback_overflow++;
    g_stats.bytes_fallback += total_len;
    g_stats.last_wire_status = KWFEX_THUNK_V1_STATUS_ADDR_OVERFLOW;
    g_stats.last_status = KWFEX_THUNK_STATUS_OVERFLOW;
    fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                          : call_fallback_adler32(seed_in, buf, len);
    if (out_val) *out_val = fallback_val;
    return KWFEX_THUNK_STATUS_OVERFLOW;
  }

  /* Always enforce hard 1 MiB v1 wire cap per submission (chunk larger spans). */
  uint64_t max_chunk = g_cfg.max_chunk_bytes;
  if (max_chunk == 0u || max_chunk > (uint64_t)KWFEX_THUNK_V1_MAX_LEN) {
    max_chunk = (uint64_t)KWFEX_THUNK_V1_MAX_LEN;
  }

  uint32_t acc = (uint32_t)seed_in;
  uint64_t offset = 0u;
  uint64_t chunks_done = 0u;

  while (offset < total_len) {
    uint64_t rem = total_len - offset;
    uint32_t chunk = (uint32_t)((rem > max_chunk) ? max_chunk : rem);
    uint32_t chunk_out = 0u;

    if (g_cfg.transport.submit_packet) {
      uint8_t req[KWFEX_THUNK_V1_REQ_BYTES];
      uint8_t resp[KWFEX_THUNK_V1_RESP_BYTES];
      uint32_t resp_bytes = 0u;
      uint16_t enc_rc = kwfex_thunk_guest_v1_encode_request(
          req, sizeof(req), op, 0u, addr + offset, acc, chunk);
      if (enc_rc != KWFEX_THUNK_V1_STATUS_OK) {
        int st_out = map_and_count_wire_failure(enc_rc);
        g_stats.bytes_fallback += total_len;
        g_stats.last_status = st_out;
        fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                              : call_fallback_adler32(seed_in, buf, len);
        if (out_val) *out_val = fallback_val;
        return st_out;
      }

      int rc = g_cfg.transport.submit_packet(
          g_cfg.transport.ctx, req, KWFEX_THUNK_V1_REQ_BYTES, resp, &resp_bytes);
      if (rc != 0) {
        int st_out;
        if (rc > 0) {
          g_stats.fallback_unavailable++;
          g_stats.last_wire_status = KWFEX_THUNK_V1_STATUS_UNAVAILABLE;
          st_out = KWFEX_THUNK_STATUS_UNAVAILABLE;
        } else {
          g_stats.fallback_transport_error++;
          g_stats.last_wire_status = KWFEX_THUNK_V1_STATUS_UNAVAILABLE;
          st_out = KWFEX_THUNK_STATUS_TRANSPORT_ERROR;
        }
        g_stats.bytes_fallback += total_len;
        g_stats.last_status = st_out;
        fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                              : call_fallback_adler32(seed_in, buf, len);
        if (out_val) *out_val = fallback_val;
        return st_out;
      }

      uint16_t resp_op = 0u;
      uint16_t resp_status = KWFEX_THUNK_V1_STATUS_INVALID_ARGUMENT;
      uint16_t dec_rc = kwfex_thunk_guest_v1_decode_response(
          resp, resp_bytes, op, &resp_op, &resp_status, &chunk_out);
      if (dec_rc != KWFEX_THUNK_V1_STATUS_OK || resp_status != KWFEX_THUNK_V1_STATUS_OK) {
        uint16_t fail_wire = (dec_rc != KWFEX_THUNK_V1_STATUS_OK) ? dec_rc : resp_status;
        int st_out = map_and_count_wire_failure(fail_wire);
        g_stats.bytes_fallback += total_len;
        g_stats.last_status = st_out;
        fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                              : call_fallback_adler32(seed_in, buf, len);
        if (out_val) *out_val = fallback_val;
        return st_out;
      }
      (void)resp_op;
    } else {
      kwfex_thunk_call_desc_t desc;
      desc.version = KWFEX_THUNK_V1_ABI_VERSION;
      desc.op = op;
      desc.seed = acc;
      desc.reserved = 0u;
      desc.guest_buf_addr = addr + offset;
      desc.len = (uint64_t)chunk;

      int rc = g_cfg.transport.submit(g_cfg.transport.ctx, &desc, &chunk_out);
      if (rc != 0) {
        int st_out;
        if (rc > 0) {
          g_stats.fallback_unavailable++;
          g_stats.last_wire_status = KWFEX_THUNK_V1_STATUS_UNAVAILABLE;
          st_out = KWFEX_THUNK_STATUS_UNAVAILABLE;
        } else {
          g_stats.fallback_transport_error++;
          g_stats.last_wire_status = KWFEX_THUNK_V1_STATUS_UNAVAILABLE;
          st_out = KWFEX_THUNK_STATUS_TRANSPORT_ERROR;
        }
        g_stats.bytes_fallback += total_len;
        g_stats.last_status = st_out;
        fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                              : call_fallback_adler32(seed_in, buf, len);
        if (out_val) *out_val = fallback_val;
        return st_out;
      }
    }

    acc = chunk_out;
    offset += chunk;
    chunks_done++;
  }

  g_stats.thunk_ok++;
  g_stats.thunk_chunks += chunks_done;
  g_stats.bytes_thunked += total_len;
  g_stats.last_wire_status = KWFEX_THUNK_V1_STATUS_OK;
  g_stats.last_status = KWFEX_THUNK_STATUS_OK;
  if (out_val) *out_val = (uLong)acc;
  return KWFEX_THUNK_STATUS_OK;
}

void kwfex_thunk_guest_reset(void) {
  memset(&g_cfg, 0, sizeof(g_cfg));
  memset(&g_stats, 0, sizeof(g_stats));
  g_cfg.max_chunk_bytes = KWFEX_THUNK_V1_MAX_LEN;
}

int kwfex_thunk_guest_configure(const kwfex_thunk_guest_config_t *cfg) {
  if (!cfg) {
    return KWFEX_THUNK_STATUS_INVALID_ARG;
  }
  g_cfg = *cfg;
  if (g_cfg.max_chunk_bytes == 0u || g_cfg.max_chunk_bytes > (uint64_t)KWFEX_THUNK_V1_MAX_LEN) {
    g_cfg.max_chunk_bytes = KWFEX_THUNK_V1_MAX_LEN;
  }
  return KWFEX_THUNK_STATUS_OK;
}

void kwfex_thunk_guest_get_stats(kwfex_thunk_guest_stats_t *out_stats) {
  if (out_stats) *out_stats = g_stats;
}

int kwfex_thunk_guest_is_enabled(void) {
  return g_cfg.enabled ? 1 : 0;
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

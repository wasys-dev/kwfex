/* SPDX-License-Identifier: MIT */
#include "kwfex_zlib_thunk.h"

#include <limits.h>
#include <string.h>

static kwfex_thunk_guest_config_t g_cfg;
static kwfex_thunk_guest_stats_t g_stats;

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

static int run_checksum(
    uint32_t op,
    uLong seed_in,
    const Bytef *buf,
    z_size_t len,
    uLong *out_val) {
  const int is_crc = (op == KWFEX_THUNK_OP_CRC32);
  uLong fallback_val = 0UL;

  g_stats.calls_total++;

  /* Exact zlib NULL-buffer contract: crc32 -> 0, adler32 -> 1. */
  if (buf == Z_NULL) {
    fallback_val = is_crc ? call_fallback_crc32(seed_in, Z_NULL, 0u)
                          : call_fallback_adler32(seed_in, Z_NULL, 0u);
    if (out_val) {
      *out_val = fallback_val;
    }
    g_stats.fallback_disabled += (!g_cfg.enabled) ? 1u : 0u;
    g_stats.last_status = g_cfg.enabled ? KWFEX_THUNK_STATUS_OK
                                        : KWFEX_THUNK_STATUS_DISABLED;
    return g_stats.last_status;
  }

  /* Disabled baseline MUST always route cleanly to original guest libz. */
  if (!g_cfg.enabled) {
    g_stats.fallback_disabled++;
    g_stats.bytes_fallback += (uint64_t)len;
    g_stats.last_status = KWFEX_THUNK_STATUS_DISABLED;
    fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                          : call_fallback_adler32(seed_in, buf, len);
    if (out_val) {
      *out_val = fallback_val;
    }
    return KWFEX_THUNK_STATUS_DISABLED;
  }

  /* Zero-length non-NULL buffer leaves seed masked to 32 bits unchanged. */
  if (len == 0u) {
    if (out_val) {
      *out_val = (uLong)(uint32_t)seed_in;
    }
    g_stats.last_status = KWFEX_THUNK_STATUS_OK;
    return KWFEX_THUNK_STATUS_OK;
  }

  /* Explicit unavailable path when no transport adapter is installed. */
  if (!g_cfg.transport.submit) {
    g_stats.fallback_unavailable++;
    g_stats.bytes_fallback += (uint64_t)len;
    g_stats.last_status = KWFEX_THUNK_STATUS_UNAVAILABLE;
    fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                          : call_fallback_adler32(seed_in, buf, len);
    if (out_val) {
      *out_val = fallback_val;
    }
    return KWFEX_THUNK_STATUS_UNAVAILABLE;
  }

  const uint64_t addr = (uint64_t)(uintptr_t)buf;
  const uint64_t total_len = (uint64_t)len;
  /* Fail closed on address + length wraparound. */
  if (total_len > UINT64_MAX - addr) {
    g_stats.fallback_overflow++;
    g_stats.bytes_fallback += total_len;
    g_stats.last_status = KWFEX_THUNK_STATUS_OVERFLOW;
    fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                          : call_fallback_adler32(seed_in, buf, len);
    if (out_val) {
      *out_val = fallback_val;
    }
    return KWFEX_THUNK_STATUS_OVERFLOW;
  }

  const uint64_t max_chunk =
      (g_cfg.max_chunk_bytes != 0u) ? g_cfg.max_chunk_bytes
                                    : (uint64_t)KWFEX_THUNK_GUEST_DEFAULT_MAX_CHUNK_BYTES;

  uint32_t acc = (uint32_t)seed_in;
  uint64_t offset = 0u;
  uint64_t chunks_done = 0u;

  while (offset < total_len) {
    uint64_t rem = total_len - offset;
    uint64_t chunk = (rem > max_chunk) ? max_chunk : rem;
    kwfex_thunk_call_desc_t desc;
    desc.version = KWFEX_THUNK_GUEST_CONTRACT_VERSION;
    desc.op = op;
    desc.seed = acc;
    desc.reserved = 0u;
    desc.guest_buf_addr = addr + offset;
    desc.len = chunk;

    uint32_t chunk_out = 0u;
    int rc = g_cfg.transport.submit(g_cfg.transport.ctx, &desc, &chunk_out);
    if (rc == 0) {
      acc = chunk_out;
      offset += chunk;
      chunks_done++;
      continue;
    }

    /*
     * Never claim thunk success on partial or unavailable execution.
     * Recompute deterministically from original guest libz for the whole call
     * so callers see exact unmodified semantics.
     */
    if (rc > 0) {
      g_stats.fallback_unavailable++;
      g_stats.last_status = KWFEX_THUNK_STATUS_UNAVAILABLE;
    } else {
      g_stats.fallback_transport_error++;
      g_stats.last_status = KWFEX_THUNK_STATUS_TRANSPORT_ERROR;
    }
    g_stats.bytes_fallback += total_len;
    fallback_val = is_crc ? call_fallback_crc32(seed_in, buf, len)
                          : call_fallback_adler32(seed_in, buf, len);
    if (out_val) {
      *out_val = fallback_val;
    }
    return g_stats.last_status;
  }

  g_stats.thunk_ok++;
  g_stats.thunk_chunks += chunks_done;
  g_stats.bytes_thunked += total_len;
  g_stats.last_status = KWFEX_THUNK_STATUS_OK;
  if (out_val) {
    *out_val = (uLong)acc;
  }
  return KWFEX_THUNK_STATUS_OK;
}

void kwfex_thunk_guest_reset(void) {
  memset(&g_cfg, 0, sizeof(g_cfg));
  memset(&g_stats, 0, sizeof(g_stats));
  g_cfg.max_chunk_bytes = KWFEX_THUNK_GUEST_DEFAULT_MAX_CHUNK_BYTES;
}

int kwfex_thunk_guest_configure(const kwfex_thunk_guest_config_t *cfg) {
  if (!cfg) {
    return KWFEX_THUNK_STATUS_INVALID_ARG;
  }
  g_cfg = *cfg;
  if (g_cfg.max_chunk_bytes == 0u) {
    g_cfg.max_chunk_bytes = KWFEX_THUNK_GUEST_DEFAULT_MAX_CHUNK_BYTES;
  }
  return KWFEX_THUNK_STATUS_OK;
}

void kwfex_thunk_guest_get_stats(kwfex_thunk_guest_stats_t *out_stats) {
  if (out_stats) {
    *out_stats = g_stats;
  }
}

int kwfex_thunk_guest_is_enabled(void) {
  return g_cfg.enabled ? 1 : 0;
}

int kwfex_thunk_crc32_z_ex(uLong crc, const Bytef *buf, z_size_t len, uLong *out_val) {
  return run_checksum(KWFEX_THUNK_OP_CRC32, crc, buf, len, out_val);
}

int kwfex_thunk_adler32_z_ex(uLong adler, const Bytef *buf, z_size_t len, uLong *out_val) {
  return run_checksum(KWFEX_THUNK_OP_ADLER32, adler, buf, len, out_val);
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

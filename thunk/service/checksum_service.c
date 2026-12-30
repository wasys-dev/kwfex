// SPDX-License-Identifier: MIT
#include "checksum_service.h"

#include <stddef.h>
#include <string.h>

#if defined(KWFEX_THUNK_HAVE_ZLIB)
#include <zlib.h>
#endif

static uint64_t effective_max_len(uint64_t max_len) {
  return max_len == 0 ? KWFEX_THUNK_DEFAULT_MAX_LEN : max_len;
}

void kwfex_thunk_checksum_config_init(struct kwfex_thunk_checksum_config *cfg) {
  if (cfg == NULL) {
    return;
  }
  cfg->enabled = 0u;
  cfg->max_len = KWFEX_THUNK_DEFAULT_MAX_LEN;
}

int32_t kwfex_thunk_checksum_validate_range(uint64_t buf_len,
                                            uint64_t offset,
                                            uint64_t len,
                                            uint64_t max_len) {
  if (offset > buf_len || len > buf_len - offset) {
    return KWFEX_THUNK_SVC_ERR_OUT_OF_BOUNDS;
  }
  if (len > effective_max_len(max_len)) {
    return KWFEX_THUNK_SVC_ERR_TOO_LARGE;
  }
  return KWFEX_THUNK_SVC_OK;
}

int32_t kwfex_thunk_checksum_exec(const struct kwfex_thunk_checksum_config *cfg,
                                  const struct kwfex_thunk_checksum_request *req,
                                  const uint8_t *buf,
                                  uint64_t buf_len,
                                  struct kwfex_thunk_checksum_result *out) {
  if (out == NULL) {
    return KWFEX_THUNK_SVC_ERR_BAD_ARG;
  }
  out->status = KWFEX_THUNK_SVC_ERR_BAD_ARG;
  out->value = 0u;
  out->bytes_processed = 0u;
  out->used_thunk = 0u;

  // Guard disabled baseline first; never claim Thunk via fallback.
  if (cfg == NULL || cfg->enabled == 0u) {
    out->status = KWFEX_THUNK_SVC_ERR_DISABLED;
    return out->status;
  }

  if (req == NULL) {
    out->status = KWFEX_THUNK_SVC_ERR_BAD_ARG;
    return out->status;
  }

  if (req->op != KWFEX_THUNK_OP_CRC32 && req->op != KWFEX_THUNK_OP_ADLER32) {
    out->status = KWFEX_THUNK_SVC_ERR_UNSUPPORTED_OP;
    return out->status;
  }

  const int32_t range_rc =
      kwfex_thunk_checksum_validate_range(buf_len, req->offset, req->len, cfg->max_len);
  if (range_rc != KWFEX_THUNK_SVC_OK) {
    out->status = range_rc;
    return out->status;
  }

  if (req->len > 0u && buf == NULL) {
    out->status = KWFEX_THUNK_SVC_ERR_BAD_ARG;
    return out->status;
  }

#if !defined(KWFEX_THUNK_HAVE_ZLIB)
  (void)buf;
  out->status = KWFEX_THUNK_SVC_ERR_UNAVAILABLE;
  return out->status;
#else
  // Guard exact zlib empty-buffer semantics:
  //   crc32(seed, Z_NULL, 0) == 0; adler32(seed, Z_NULL, 0) == 1.
  //   crc32(seed, non_null, 0) == seed & 0xffffffff; same for adler32.
  if (req->len == 0u) {
    const Bytef *ptr = (buf == NULL) ? Z_NULL : (const Bytef *)(buf + req->offset);
    uLong acc = (uLong)req->seed;
    if (req->op == KWFEX_THUNK_OP_CRC32) {
      acc = crc32(acc, ptr, 0u);
    } else {
      acc = adler32(acc, ptr, 0u);
    }
    out->status = KWFEX_THUNK_SVC_OK;
    out->value = (uint32_t)(acc & 0xffffffffUL);
    out->bytes_processed = 0u;
    out->used_thunk = 1u;
    return out->status;
  }

  // Chunk against zlib's uInt length parameter (may be 32-bit even on LP64).
  const uint64_t max_chunk = UINT64_C(1) << 30;
  const uint8_t *cur = buf + req->offset;
  uint64_t remaining = req->len;
  uLong acc = (uLong)req->seed;

  while (remaining > 0u) {
    const uint64_t step64 = remaining > max_chunk ? max_chunk : remaining;
    const uInt step = (uInt)step64;
    if (req->op == KWFEX_THUNK_OP_CRC32) {
      acc = crc32(acc, (const Bytef *)cur, step);
    } else {
      acc = adler32(acc, (const Bytef *)cur, step);
    }
    cur += step64;
    remaining -= step64;
  }

  out->status = KWFEX_THUNK_SVC_OK;
  out->value = (uint32_t)(acc & 0xffffffffUL);
  out->bytes_processed = req->len;
  out->used_thunk = 1u;
  return out->status;
#endif
}

const char *kwfex_thunk_checksum_zlib_version(void) {
#if defined(KWFEX_THUNK_HAVE_ZLIB)
  return zlibVersion();
#else
  return NULL;
#endif
}

int kwfex_thunk_checksum_check_zlib_version(const char *expected) {
  if (expected == NULL) {
    return 0;
  }
  const char *actual = kwfex_thunk_checksum_zlib_version();
  if (actual == NULL) {
    return 0;
  }
  return strcmp(actual, expected) == 0 ? 1 : 0;
}

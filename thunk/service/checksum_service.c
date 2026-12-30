// SPDX-License-Identifier: MIT
// Freestanding C11 compatible: zero libc/OS/host-import dependencies in stock
// (no-zlib) builds. When KWFEX_THUNK_HAVE_ZLIB is defined, depends solely on
// zlib's crc32(), adler32(), and zlibVersion().
#include "checksum_service.h"

#include <stddef.h>

#if defined(KWFEX_THUNK_HAVE_ZLIB)
#include <zlib.h>
#if defined(Z_SOLO) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
// #53: Z_SOLO suppresses zconf.h Z_U4 auto-detection; require 32-bit CRC word.
_Static_assert(sizeof(z_crc_t) == 4, "Wasm zlib requires a 32-bit CRC word");
#endif
#endif

static uint64_t effective_max_len(uint64_t max_len) {
  if (max_len == 0u || max_len > KWFEX_THUNK_SVC_MAX_LEN) {
    return KWFEX_THUNK_SVC_MAX_LEN;
  }
  return max_len;
}

static int str_eq_ascii(const char *a, const char *b) {
  while (*a != '\0' && *b != '\0') {
    if (*a != *b) {
      return 0;
    }
    ++a;
    ++b;
  }
  return *a == *b ? 1 : 0;
}

void kwfex_thunk_checksum_config_init(struct kwfex_thunk_checksum_config *cfg) {
  if (cfg == NULL) {
    return;
  }
  cfg->enabled = 0u;
  cfg->max_len = KWFEX_THUNK_SVC_MAX_LEN;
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

int32_t kwfex_thunk_svc_empty(uint32_t op,
                              uint64_t guest_buf_addr,
                              uint32_t init_checksum,
                              uint32_t *result) {
  if (result == NULL) {
    return KWFEX_THUNK_SVC_ERR_BAD_ARG;
  }
  *result = 0u;
  if (op != (uint32_t)KWFEX_THUNK_SVC_OP_CRC32 &&
      op != (uint32_t)KWFEX_THUNK_SVC_OP_ADLER32) {
    return KWFEX_THUNK_SVC_ERR_UNSUPPORTED_OP;
  }
  if (guest_buf_addr == 0u) {
    *result = (op == (uint32_t)KWFEX_THUNK_SVC_OP_CRC32) ? 0u : 1u;
  } else if (op == (uint32_t)KWFEX_THUNK_SVC_OP_ADLER32) {
    // Match real zlib adler32(seed, non_null, 0) empirically verified on zlib 1.3:
    // both 16-bit halves are reduced mod 65521 (0xfff1) even at len == 0.
    const uint32_t s1 = (init_checksum & 0xffffu) % 65521u;
    const uint32_t s2 = ((init_checksum >> 16) & 0xffffu) % 65521u;
    *result = s1 | (s2 << 16);
  } else {
    *result = init_checksum;
  }
  return KWFEX_THUNK_SVC_OK;
}

int32_t kwfex_thunk_svc_step(const struct kwfex_thunk_checksum_config *cfg,
                             uint32_t op,
                             uint32_t acc,
                             const uint8_t *span,
                             uint32_t span_len,
                             uint32_t *next_acc,
                             uint32_t *used_thunk) {
  if (used_thunk != NULL) {
    *used_thunk = 0u;
  }
  if (next_acc == NULL) {
    return KWFEX_THUNK_SVC_ERR_BAD_ARG;
  }
  *next_acc = 0u;

  // Guard disabled baseline first; never claim Thunk via fallback.
  if (cfg == NULL || cfg->enabled == 0u) {
    return KWFEX_THUNK_SVC_ERR_DISABLED;
  }
  if (op != (uint32_t)KWFEX_THUNK_SVC_OP_CRC32 &&
      op != (uint32_t)KWFEX_THUNK_SVC_OP_ADLER32) {
    return KWFEX_THUNK_SVC_ERR_UNSUPPORTED_OP;
  }
  if ((uint64_t)span_len > effective_max_len(cfg->max_len)) {
    return KWFEX_THUNK_SVC_ERR_TOO_LARGE;
  }
  if (span_len > 0u && span == NULL) {
    return KWFEX_THUNK_SVC_ERR_BAD_ARG;
  }

#if !defined(KWFEX_THUNK_HAVE_ZLIB)
  (void)acc;
  (void)span;
  return KWFEX_THUNK_SVC_ERR_UNAVAILABLE;
#else
  uLong cur = (uLong)acc;
  if (span_len == 0u) {
    const Bytef *ptr = (span == NULL) ? Z_NULL : (const Bytef *)span;
    if (op == (uint32_t)KWFEX_THUNK_SVC_OP_CRC32) {
      cur = crc32(cur, ptr, 0u);
    } else {
      cur = adler32(cur, ptr, 0u);
    }
  } else {
    // span_len <= 1 MiB fits comfortably in uInt on all targets.
    if (op == (uint32_t)KWFEX_THUNK_SVC_OP_CRC32) {
      cur = crc32(cur, (const Bytef *)span, (uInt)span_len);
    } else {
      cur = adler32(cur, (const Bytef *)span, (uInt)span_len);
    }
  }
  *next_acc = (uint32_t)(cur & 0xffffffffUL);
  if (used_thunk != NULL) {
    *used_thunk = 1u;
  }
  return KWFEX_THUNK_SVC_OK;
#endif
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

  if (cfg == NULL || cfg->enabled == 0u) {
    out->status = KWFEX_THUNK_SVC_ERR_DISABLED;
    return out->status;
  }
  if (req == NULL) {
    out->status = KWFEX_THUNK_SVC_ERR_BAD_ARG;
    return out->status;
  }
  if (req->op != (uint32_t)KWFEX_THUNK_SVC_OP_CRC32 &&
      req->op != (uint32_t)KWFEX_THUNK_SVC_OP_ADLER32) {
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

  const uint8_t *span = (buf == NULL) ? NULL : (buf + req->offset);
  uint32_t next_acc = 0u;
  uint32_t used = 0u;
  const int32_t rc = kwfex_thunk_svc_step(
      cfg, req->op, req->seed, span, (uint32_t)req->len, &next_acc, &used);
  out->status = rc;
  if (rc == KWFEX_THUNK_SVC_OK && used == 1u) {
    out->value = next_acc;
    out->bytes_processed = req->len;
    out->used_thunk = 1u;
  }
  return out->status;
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
  return str_eq_ascii(actual, expected);
}

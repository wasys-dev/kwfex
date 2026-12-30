/* SPDX-License-Identifier: MIT */
/*
 * CI-only unit tests for kwfex thunk/guest ordinary zlib ABI wrapper.
 * Run on GitHub Actions CI only (zero local builds/runs).
 */
#include "kwfex_zlib_thunk.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check_cond(int cond, const char *expr, int line) {
  if (!cond) {
    fprintf(stderr, "FAIL line %d: %s\n", line, expr);
    exit(1);
  }
}
#define CHECK(expr) check_cond((expr), #expr, __LINE__)

/* Minimal reference implementations simulating original guest libz. */
static uint64_t g_orig_crc_calls;
static uint64_t g_orig_adler_calls;

static uLong ref_crc32(uLong crc, const Bytef *buf, z_size_t len) {
  g_orig_crc_calls++;
  if (buf == Z_NULL) {
    return 0UL;
  }
  uint32_t c = (uint32_t)crc ^ 0xffffffffu;
  for (z_size_t i = 0; i < len; ++i) {
    c ^= buf[i];
    for (int b = 0; b < 8; ++b) {
      uint32_t mask = -(c & 1u);
      c = (c >> 1) ^ (0xedb88320u & mask);
    }
  }
  return (uLong)(c ^ 0xffffffffu);
}

static uLong ref_adler32(uLong adler, const Bytef *buf, z_size_t len) {
  g_orig_adler_calls++;
  if (buf == Z_NULL) {
    return 1UL;
  }
  uint32_t a = (uint32_t)(adler & 0xffffu);
  uint32_t b = (uint32_t)((adler >> 16) & 0xffffu);
  for (z_size_t i = 0; i < len; ++i) {
    a = (a + buf[i]) % 65521u;
    b = (b + a) % 65521u;
  }
  return (uLong)((b << 16) | a);
}

static uLong ref_crc32_u(uLong crc, const Bytef *buf, uInt len) {
  return ref_crc32(crc, buf, (z_size_t)len);
}

static uLong ref_adler32_u(uLong adler, const Bytef *buf, uInt len) {
  return ref_adler32(adler, buf, (z_size_t)len);
}

typedef struct mock_ctx {
  int mode; /* 0=ok, 1=unavailable, -1=error, 2=unavailable_on_second_chunk */
  uint64_t submits;
} mock_ctx_t;

static int mock_submit(void *ctx, const kwfex_thunk_call_desc_t *desc, uint32_t *out_checksum) {
  mock_ctx_t *m = (mock_ctx_t *)ctx;
  m->submits++;
  if (desc->version != KWFEX_THUNK_GUEST_CONTRACT_VERSION) {
    return -1;
  }
  if (m->mode == 1) {
    return 1; /* explicit unavailable */
  }
  if (m->mode == -1) {
    return -1; /* transport error */
  }
  if (m->mode == 2 && m->submits == 2u) {
    return 1; /* mid-stream unavailable must fall back cleanly */
  }
  const Bytef *buf = (const Bytef *)(uintptr_t)desc->guest_buf_addr;
  if (desc->op == KWFEX_THUNK_OP_CRC32) {
    *out_checksum = (uint32_t)ref_crc32(desc->seed, buf, (z_size_t)desc->len);
    g_orig_crc_calls--; /* mock service, not guest fallback */
    return 0;
  }
  if (desc->op == KWFEX_THUNK_OP_ADLER32) {
    *out_checksum = (uint32_t)ref_adler32(desc->seed, buf, (z_size_t)desc->len);
    g_orig_adler_calls--;
    return 0;
  }
  return -1;
}

int main(void) {
  const Bytef *kCrcVec = (const Bytef *)"123456789";
  const Bytef *kAdlerVec = (const Bytef *)"Wikipedia";
  kwfex_thunk_guest_stats_t st;
  kwfex_thunk_guest_config_t cfg;
  mock_ctx_t mctx;
  uLong val = 0UL;

  /* 1. Default-disabled baseline: zero thunk claims, 100% fallback. */
  kwfex_thunk_guest_reset();
  memset(&cfg, 0, sizeof(cfg));
  cfg.fallbacks.crc32_fn = ref_crc32_u;
  cfg.fallbacks.crc32_z_fn = ref_crc32;
  cfg.fallbacks.adler32_fn = ref_adler32_u;
  cfg.fallbacks.adler32_z_fn = ref_adler32;
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_guest_is_enabled() == 0);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(val == 0xcbf43926UL);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, kAdlerVec, 9u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(val == 0x11e60398UL);
  CHECK(kwfex_thunk_crc32(123UL, Z_NULL, 0u) == 0UL);
  CHECK(kwfex_thunk_adler32(123UL, Z_NULL, 0u) == 1UL);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 0u);
  CHECK(st.fallback_disabled == 4u);
  CHECK(st.bytes_thunked == 0u);
  CHECK(st.bytes_fallback == 18u);

  /* 2. Enabled with NULL transport: explicit unavailable fallback. */
  kwfex_thunk_guest_reset();
  g_orig_crc_calls = 0u;
  cfg.enabled = 1;
  cfg.transport.ctx = NULL;
  cfg.transport.submit = NULL;
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_UNAVAILABLE);
  CHECK(val == 0xcbf43926UL);
  CHECK(g_orig_crc_calls == 1u);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 0u);
  CHECK(st.fallback_unavailable == 1u);

  /* 3. Enabled with mock OK transport + chunking (max_chunk_bytes=4). */
  kwfex_thunk_guest_reset();
  memset(&mctx, 0, sizeof(mctx));
  g_orig_crc_calls = 0u;
  g_orig_adler_calls = 0u;
  cfg.enabled = 1;
  cfg.max_chunk_bytes = 4u;
  cfg.transport.ctx = &mctx;
  cfg.transport.submit = mock_submit;
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0xcbf43926UL);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, kAdlerVec, 9u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x11e60398UL);
  CHECK(g_orig_crc_calls == 0u && g_orig_adler_calls == 0u);
  CHECK(mctx.submits == 6u); /* 3 chunks x 2 calls */
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 2u);
  CHECK(st.thunk_chunks == 6u);
  CHECK(st.bytes_thunked == 18u);

  /* 4. Mid-stream unavailable must NOT claim partial thunk; recomputes via fallback. */
  mctx.mode = 2;
  mctx.submits = 0u;
  g_orig_crc_calls = 0u;
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_UNAVAILABLE);
  CHECK(val == 0xcbf43926UL);
  CHECK(g_orig_crc_calls == 1u);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 2u); /* unchanged */
  CHECK(st.fallback_unavailable == 1u);

  /* 5. Transport error falls back cleanly without claiming thunk. */
  mctx.mode = -1;
  g_orig_adler_calls = 0u;
  CHECK(kwfex_thunk_adler32_z_ex(1UL, kAdlerVec, 9u, &val) == KWFEX_THUNK_STATUS_TRANSPORT_ERROR);
  CHECK(val == 0x11e60398UL);
  CHECK(g_orig_adler_calls == 1u);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 2u);
  CHECK(st.fallback_transport_error == 1u);

  /* 6. Zero-length non-NULL preserves 32-bit masked seed. */
  CHECK(kwfex_thunk_crc32_z_ex(0x12345678UL, kCrcVec, 0u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x12345678UL);

  puts("PASS [H3_THUNK_GUEST] disabled=1 unavailable=1 chunked_ok=1 midstream_fallback=1 transport_err=1");
  return 0;
}

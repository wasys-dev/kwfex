/* SPDX-License-Identifier: MIT */
/*
 * CI-only unit tests for kwfex thunk/guest ordinary zlib ABI wrapper and
 * C1 v1 fixed-width byte-packet serialization adapter (THUNK-ABI-CONTRACT-V1.md).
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

static void wr_u16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr_u32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint16_t rd_u16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t *p) {
  uint64_t v = 0u;
  for (unsigned i = 0u; i < 8u; ++i) v |= ((uint64_t)p[i] << (i * 8u));
  return v;
}

static void build_resp(uint8_t out[20], uint16_t status, uint16_t op_id, uint32_t checksum) {
  out[0] = 'K'; out[1] = 'W'; out[2] = 'T'; out[3] = 'K';
  wr_u16(out + 4, KWFEX_THUNK_V1_ABI_VERSION);
  wr_u16(out + 6, status);
  wr_u16(out + 8, op_id);
  wr_u16(out + 10, 0u);
  wr_u32(out + 12, KWFEX_THUNK_V1_RESP_BYTES);
  wr_u32(out + 16, checksum);
}

/* Minimal reference implementations simulating original guest libz. */
static uint64_t g_orig_crc_calls;
static uint64_t g_orig_adler_calls;

static uLong ref_crc32_raw(uLong crc, const Bytef *buf, z_size_t len) {
  if (buf == Z_NULL) return 0UL;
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

static uLong ref_adler32_raw(uLong adler, const Bytef *buf, z_size_t len) {
  if (buf == Z_NULL) return 1UL;
  uint32_t a = (uint32_t)(adler & 0xffffu);
  uint32_t b = (uint32_t)((adler >> 16) & 0xffffu);
  for (z_size_t i = 0; i < len; ++i) {
    a = (a + buf[i]) % 65521u;
    b = (b + a) % 65521u;
  }
  return (uLong)((b << 16) | a);
}

static uLong ref_crc32(uLong crc, const Bytef *buf, z_size_t len) {
  g_orig_crc_calls++;
  return ref_crc32_raw(crc, buf, len);
}

static uLong ref_adler32(uLong adler, const Bytef *buf, z_size_t len) {
  g_orig_adler_calls++;
  return ref_adler32_raw(adler, buf, len);
}

static uLong ref_crc32_u(uLong crc, const Bytef *buf, uInt len) {
  return ref_crc32(crc, buf, (z_size_t)len);
}

static uLong ref_adler32_u(uLong adler, const Bytef *buf, uInt len) {
  return ref_adler32(adler, buf, (z_size_t)len);
}

typedef struct pkt_mock_ctx {
  int mode;            /* 0=ok, 1=return wire status, 2=rc>0, 3=rc<0, 4=trunc, 5=oversize, 6=corrupt_nz_err, 7=bad_op, 8=midstream_fault, 9=bad_magic, 10=bad_ver, 11=nz_reserved */
  uint16_t force_status;
  uint64_t submits;
  uint32_t last_len;
} pkt_mock_ctx_t;

static int pkt_mock_submit(
    void *ctx,
    const uint8_t req[KWFEX_THUNK_V1_REQ_BYTES],
    uint32_t req_len,
    uint8_t resp[KWFEX_THUNK_V1_RESP_BYTES],
    uint32_t *resp_bytes_out) {
  pkt_mock_ctx_t *m = (pkt_mock_ctx_t *)ctx;
  m->submits++;
  CHECK(req_len == KWFEX_THUNK_V1_REQ_BYTES);
  CHECK(req[0] == 'K' && req[1] == 'W' && req[2] == 'T' && req[3] == 'K');
  CHECK(rd_u16(req + 4) == KWFEX_THUNK_V1_ABI_VERSION);
  CHECK(rd_u32(req + 8) == 0u);
  CHECK(rd_u32(req + 12) == KWFEX_THUNK_V1_REQ_BYTES);

  uint16_t op = rd_u16(req + 6);
  uint64_t addr = rd_u64(req + 16);
  uint32_t seed = rd_u32(req + 24);
  uint32_t len = rd_u32(req + 28);
  CHECK(len <= KWFEX_THUNK_V1_MAX_LEN);
  m->last_len = len;

  if (m->mode == 2) return 1;
  if (m->mode == 3) return -1;
  if (m->mode == 4) {
    build_resp(resp, KWFEX_THUNK_V1_STATUS_OK, op, 0xdeadbeefu);
    *resp_bytes_out = 19u;
    return 0;
  }
  if (m->mode == 5) {
    build_resp(resp, KWFEX_THUNK_V1_STATUS_OK, op, 0xdeadbeefu);
    *resp_bytes_out = 21u;
    return 0;
  }
  if (m->mode == 1) {
    build_resp(resp, m->force_status, op, 0u);
    *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
    return 0;
  }
  if (m->mode == 6) {
    build_resp(resp, KWFEX_THUNK_V1_STATUS_GUEST_FAULT, op, 0x1234u);
    *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
    return 0;
  }
  if (m->mode == 7) {
    build_resp(resp, KWFEX_THUNK_V1_STATUS_OK, (uint16_t)(op == 1u ? 2u : 1u), 0x1234u);
    *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
    return 0;
  }
  if (m->mode == 8 && m->submits == 2u) {
    build_resp(resp, KWFEX_THUNK_V1_STATUS_GUEST_FAULT, op, 0u);
    *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
    return 0;
  }
  if (m->mode == 9) {
    build_resp(resp, KWFEX_THUNK_V1_STATUS_OK, op, 0x1234u);
    resp[0] = 'X';
    *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
    return 0;
  }
  if (m->mode == 10) {
    build_resp(resp, KWFEX_THUNK_V1_STATUS_OK, op, 0x1234u);
    wr_u16(resp + 4, 2u);
    *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
    return 0;
  }
  if (m->mode == 11) {
    build_resp(resp, KWFEX_THUNK_V1_STATUS_OK, op, 0x1234u);
    wr_u16(resp + 10, 1u);
    *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
    return 0;
  }

  const Bytef *buf = (const Bytef *)(uintptr_t)addr;
  uint32_t out = (op == KWFEX_THUNK_V1_OP_CRC32)
      ? (uint32_t)ref_crc32_raw(seed, buf, len)
      : (uint32_t)ref_adler32_raw(seed, buf, len);
  build_resp(resp, KWFEX_THUNK_V1_STATUS_OK, op, out);
  *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
  return 0;
}

static void test_golden_wire_codec(void) {
  /* Golden 32-byte LE request for CRC32 matching THUNK-ABI-CONTRACT-V1.md. */
  static const uint8_t kGoldenCrcReq[32] = {
      0x4b, 0x57, 0x54, 0x4b,             /* "KWTK" */
      0x01, 0x00,                         /* abi_version = 1 */
      0x01, 0x00,                         /* op_id = 1 (CRC32) */
      0x00, 0x00, 0x00, 0x00,             /* flags = 0 */
      0x20, 0x00, 0x00, 0x00,             /* request_bytes = 32 */
      0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, /* guest_buf_addr LE */
      0x44, 0x33, 0x22, 0x11,             /* init_checksum LE */
      0x09, 0x00, 0x00, 0x00              /* length = 9 */
  };
  uint8_t req[32];
  memset(req, 0xff, sizeof(req));
  CHECK(kwfex_thunk_guest_v1_encode_request(
            req, sizeof(req), KWFEX_THUNK_V1_OP_CRC32, 0u,
            0x0102030405060708ULL, 0x11223344u, 9u) == KWFEX_THUNK_V1_STATUS_OK);
  CHECK(memcmp(req, kGoldenCrcReq, 32) == 0);

  /* Verbatim addr==0, len>0 encoding (ordinary guest address). */
  CHECK(kwfex_thunk_guest_v1_encode_request(
            req, sizeof(req), KWFEX_THUNK_V1_OP_ADLER32, 0u,
            0ULL, 1u, 16u) == KWFEX_THUNK_V1_STATUS_OK);
  CHECK(rd_u16(req + 6) == 2u && rd_u64(req + 16) == 0ULL && rd_u32(req + 28) == 16u);

  /* Bounds / flags / overflow / capacity rejections. */
  CHECK(kwfex_thunk_guest_v1_encode_request(
            req, 31u, KWFEX_THUNK_V1_OP_CRC32, 0u, 0x1000u, 0u, 4u) ==
        KWFEX_THUNK_V1_STATUS_TRUNCATED_PACKET);
  CHECK(kwfex_thunk_guest_v1_encode_request(
            req, sizeof(req), 0u, 0u, 0x1000u, 0u, 4u) ==
        KWFEX_THUNK_V1_STATUS_INVALID_OP);
  CHECK(kwfex_thunk_guest_v1_encode_request(
            req, sizeof(req), KWFEX_THUNK_V1_OP_CRC32, 1u, 0x1000u, 0u, 4u) ==
        KWFEX_THUNK_V1_STATUS_INVALID_FLAGS);
  CHECK(kwfex_thunk_guest_v1_encode_request(
            req, sizeof(req), KWFEX_THUNK_V1_OP_CRC32, 0u, 0x1000u, 0u, KWFEX_THUNK_V1_MAX_LEN) ==
        KWFEX_THUNK_V1_STATUS_OK);
  CHECK(kwfex_thunk_guest_v1_encode_request(
            req, sizeof(req), KWFEX_THUNK_V1_OP_CRC32, 0u, 0x1000u, 0u, KWFEX_THUNK_V1_MAX_LEN + 1u) ==
        KWFEX_THUNK_V1_STATUS_BOUNDS_EXCEEDED);
  CHECK(kwfex_thunk_guest_v1_encode_request(
            req, sizeof(req), KWFEX_THUNK_V1_OP_CRC32, 0u, UINT64_MAX - 3ULL, 0u, 5u) ==
        KWFEX_THUNK_V1_STATUS_ADDR_OVERFLOW);

  /* Golden 20-byte LE response decode. */
  static const uint8_t kGoldenOkResp[20] = {
      0x4b, 0x57, 0x54, 0x4b,             /* "KWTK" */
      0x01, 0x00,                         /* abi_version = 1 */
      0x00, 0x00,                         /* status = OK (0) */
      0x01, 0x00,                         /* op_id = 1 (CRC32) */
      0x00, 0x00,                         /* reserved = 0 */
      0x14, 0x00, 0x00, 0x00,             /* response_bytes = 20 */
      0x26, 0x39, 0xf4, 0xcb              /* 0xcbf43926 LE */
  };
  uint16_t op = 0u, st = 0u;
  uint32_t ck = 0u;
  CHECK(kwfex_thunk_guest_v1_decode_response(
            kGoldenOkResp, 20u, KWFEX_THUNK_V1_OP_CRC32, &op, &st, &ck) ==
        KWFEX_THUNK_V1_STATUS_OK);
  CHECK(op == KWFEX_THUNK_V1_OP_CRC32 && st == KWFEX_THUNK_V1_STATUS_OK && ck == 0xcbf43926u);
}

int main(void) {
  const Bytef *kCrcVec = (const Bytef *)"123456789";
  const Bytef *kAdlerVec = (const Bytef *)"Wikipedia";
  kwfex_thunk_guest_stats_t st;
  kwfex_thunk_guest_config_t cfg;
  pkt_mock_ctx_t mctx;
  uLong val = 0UL;

  test_golden_wire_codec();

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
  CHECK(st.thunk_ok == 0u && st.fallback_disabled == 4u && st.bytes_thunked == 0u);

  /* 2. Enabled with NULL transport: explicit unavailable fallback. */
  kwfex_thunk_guest_reset();
  g_orig_crc_calls = 0u;
  cfg.enabled = 1;
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_UNAVAILABLE);
  CHECK(val == 0xcbf43926UL && g_orig_crc_calls == 1u);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 0u && st.fallback_unavailable == 1u);

  /* 3. Enabled with v1 wire packet adapter + chunking (max_chunk_bytes=4). */
  kwfex_thunk_guest_reset();
  memset(&mctx, 0, sizeof(mctx));
  g_orig_crc_calls = 0u;
  g_orig_adler_calls = 0u;
  cfg.enabled = 1;
  cfg.max_chunk_bytes = 4u;
  cfg.transport.ctx = &mctx;
  cfg.transport.submit_packet = pkt_mock_submit;
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0xcbf43926UL);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, kAdlerVec, 9u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x11e60398UL);
  CHECK(g_orig_crc_calls == 0u && g_orig_adler_calls == 0u && mctx.submits == 6u);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 2u && st.thunk_chunks == 6u && st.bytes_thunked == 18u);

  /* 4. Hard 1 MiB cap clamp: >1 MiB input chunks into <= 1 MiB wire packets. */
  const z_size_t big_len = (z_size_t)KWFEX_THUNK_V1_MAX_LEN + 17u;
  Bytef *big = (Bytef *)malloc(big_len);
  CHECK(big != NULL);
  memset(big, 0x41, big_len);
  cfg.max_chunk_bytes = (uint64_t)KWFEX_THUNK_V1_MAX_LEN * 4u; /* must clamp to 1 MiB */
  mctx.submits = 0u;
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, big, big_len, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == ref_adler32_raw(1UL, big, big_len));
  CHECK(mctx.submits == 2u && mctx.last_len == 17u);
  free(big);

  /* 5. Every non-OK wire status (1..13) falls back cleanly without claiming thunk. */
  kwfex_thunk_guest_get_stats(&st);
  const uint64_t ok_before = st.thunk_ok;
  for (uint16_t ws = 1u; ws <= 13u; ++ws) {
    mctx.mode = 1;
    mctx.force_status = ws;
    g_orig_crc_calls = 0u;
    int rc = kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val);
    CHECK(rc != KWFEX_THUNK_STATUS_OK);
    CHECK(val == 0xcbf43926UL);
    CHECK(g_orig_crc_calls == 1u);
    kwfex_thunk_guest_get_stats(&st);
    CHECK(st.thunk_ok == ok_before);
    CHECK(st.last_wire_status == ws);
  }

  /* 6. Corrupt / truncated / oversized / mid-stream fault responses all fall back. */
  const int bad_modes[] = {2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
  for (size_t i = 0; i < sizeof(bad_modes) / sizeof(bad_modes[0]); ++i) {
    mctx.mode = bad_modes[i];
    mctx.submits = 0u;
    g_orig_crc_calls = 0u;
    cfg.max_chunk_bytes = 4u;
    CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
    int rc = kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val);
    CHECK(rc != KWFEX_THUNK_STATUS_OK);
    CHECK(val == 0xcbf43926UL);
    CHECK(g_orig_crc_calls == 1u);
    kwfex_thunk_guest_get_stats(&st);
    CHECK(st.thunk_ok == ok_before);
  }

  /* 7. Zero-length non-NULL preserves 32-bit masked seed. */
  CHECK(kwfex_thunk_crc32_z_ex(0x12345678UL, kCrcVec, 0u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x12345678UL);

  puts("PASS [H3_THUNK_GUEST_V1] golden_wire=1 cap_1mib_chunk=1 statuses_1_to_13=1 corrupt_resp=1 fallback_strict=1");
  return 0;
}

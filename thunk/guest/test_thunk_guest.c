/* SPDX-License-Identifier: MIT */
/*
 * CI-only unit tests for kwfex thunk/guest ordinary zlib ABI wrapper,
 * C1 v1 fixed-width byte-packet serialization adapter (THUNK-ABI-CONTRACT-V1.md),
 * thread safety, errno preservation, unresolved-RTLD_NEXT fallback, and
 * test-vs-production transport hook separation.
 * Run on GitHub Actions CI only (zero local builds/runs).
 */
#include "kwfex_zlib_thunk.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef KWFEX_THUNK_GUEST_ENABLE_TEST_HOOKS
#error "test_thunk_guest.c must be compiled with -DKWFEX_THUNK_GUEST_ENABLE_TEST_HOOKS"
#endif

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
static _Atomic uint64_t g_orig_crc_calls;
static _Atomic uint64_t g_orig_adler_calls;

static uLong ref_crc32_raw(uLong crc, const Bytef *buf, z_size_t len) {
  if (buf == Z_NULL) return 0UL;
  uint32_t c = (uint32_t)crc ^ 0xffffffffu;
  for (z_size_t i = 0; i < len; ++i) {
    c ^= buf[i];
    for (int b = 0; b < 8; ++b) {
      uint32_t mask = 0u - (c & 1u);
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
  atomic_fetch_add_explicit(&g_orig_crc_calls, 1u, memory_order_relaxed);
  return ref_crc32_raw(crc, buf, len);
}

static uLong ref_adler32(uLong adler, const Bytef *buf, z_size_t len) {
  atomic_fetch_add_explicit(&g_orig_adler_calls, 1u, memory_order_relaxed);
  return ref_adler32_raw(adler, buf, len);
}

static uLong ref_crc32_u(uLong crc, const Bytef *buf, uInt len) {
  return ref_crc32(crc, buf, (z_size_t)len);
}

static uLong ref_adler32_u(uLong adler, const Bytef *buf, uInt len) {
  return ref_adler32(adler, buf, (z_size_t)len);
}

typedef struct pkt_mock_ctx {
  int mode; /* 0=ok, 1=wire status, 2=rc>0, 3=rc<0, 4=trunc, 5=oversize, 6=corrupt_nz_err, 7=bad_op, 8=midstream_fault, 9=bad_magic, 10=bad_ver, 11=nz_reserved, 12=mt_chaos_errno */
  uint16_t force_status;
  _Atomic uint64_t submits;
  _Atomic uint32_t last_len;
  int clobber_errno;
} pkt_mock_ctx_t;

static int pkt_mock_submit(
    void *ctx,
    const uint8_t req[KWFEX_THUNK_V1_REQ_BYTES],
    uint32_t req_len,
    uint8_t resp[KWFEX_THUNK_V1_RESP_BYTES],
    uint32_t *resp_bytes_out) {
  pkt_mock_ctx_t *m = (pkt_mock_ctx_t *)ctx;
  uint64_t seq = atomic_fetch_add_explicit(&m->submits, 1u, memory_order_relaxed) + 1u;
  if (m->clobber_errno) {
    errno = EIO;
  }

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
  atomic_store_explicit(&m->last_len, len, memory_order_relaxed);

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
  if (m->mode == 8 && seq == 2u) {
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
  if (m->mode == 12) {
    errno = EIO;
    if ((seq % 13u) == 0u) return -1;
    if ((seq % 11u) == 0u) return 1;
    if ((seq % 7u) == 0u) {
      build_resp(resp, KWFEX_THUNK_V1_STATUS_GUEST_FAULT, op, 0u);
      *resp_bytes_out = KWFEX_THUNK_V1_RESP_BYTES;
      return 0;
    }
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
  static const uint8_t kGoldenCrcReq[32] = {
      0x4b, 0x57, 0x54, 0x4b,
      0x01, 0x00,
      0x01, 0x00,
      0x00, 0x00, 0x00, 0x00,
      0x20, 0x00, 0x00, 0x00,
      0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01,
      0x44, 0x33, 0x22, 0x11,
      0x09, 0x00, 0x00, 0x00
  };
  uint8_t req[32];
  memset(req, 0xff, sizeof(req));
  CHECK(kwfex_thunk_guest_v1_encode_request(
            req, sizeof(req), KWFEX_THUNK_V1_OP_CRC32, 0u,
            0x0102030405060708ULL, 0x11223344u, 9u) == KWFEX_THUNK_V1_STATUS_OK);
  CHECK(memcmp(req, kGoldenCrcReq, 32) == 0);

  CHECK(kwfex_thunk_guest_v1_encode_request(
            req, sizeof(req), KWFEX_THUNK_V1_OP_ADLER32, 0u,
            0ULL, 1u, 16u) == KWFEX_THUNK_V1_STATUS_OK);
  CHECK(rd_u16(req + 6) == 2u && rd_u64(req + 16) == 0ULL && rd_u32(req + 28) == 16u);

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

  static const uint8_t kGoldenOkResp[20] = {
      0x4b, 0x57, 0x54, 0x4b,
      0x01, 0x00,
      0x00, 0x00,
      0x01, 0x00,
      0x00, 0x00,
      0x14, 0x00, 0x00, 0x00,
      0x26, 0x39, 0xf4, 0xcb
  };
  uint16_t op = 0u, st = 0u;
  uint32_t ck = 0u;
  CHECK(kwfex_thunk_guest_v1_decode_response(
            kGoldenOkResp, 20u, KWFEX_THUNK_V1_OP_CRC32, &op, &st, &ck) ==
        KWFEX_THUNK_V1_STATUS_OK);
  CHECK(op == KWFEX_THUNK_V1_OP_CRC32 && st == KWFEX_THUNK_V1_STATUS_OK && ck == 0xcbf43926u);
}

static void test_unresolved_fallback_and_errno(void) {
  const Bytef *kCrcVec = (const Bytef *)"123456789";
  const Bytef *kAdlerVec = (const Bytef *)"Wikipedia";
  kwfex_thunk_guest_config_t cfg;
  kwfex_thunk_guest_stats_t st;
  kwfex_thunk_test_transport_t ttp;
  pkt_mock_ctx_t mctx;
  uLong val = 0UL;

  /* All fallback function pointers NULL: simulates RTLD_NEXT returning NULL. */
  kwfex_thunk_guest_reset();
  memset(&cfg, 0, sizeof(cfg));
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);

  errno = EPROTO;
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(errno == EPROTO);
  CHECK(val == 0xcbf43926UL);

  errno = EPROTO;
  CHECK(kwfex_thunk_crc32_z_ex(0x12345678UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(errno == EPROTO);
  CHECK(val == ref_crc32_raw(0x12345678UL, kCrcVec, 9u));

  errno = EPROTO;
  CHECK(kwfex_thunk_adler32_z_ex(1UL, kAdlerVec, 9u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(errno == EPROTO);
  CHECK(val == 0x11e60398UL);

  errno = EPROTO;
  CHECK(kwfex_thunk_adler32_z_ex(0x00ab00cdUL, kAdlerVec, 9u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(errno == EPROTO);
  CHECK(val == ref_adler32_raw(0x00ab00cdUL, kAdlerVec, 9u));

  CHECK(kwfex_thunk_crc32(123UL, Z_NULL, 0u) == 0UL);
  CHECK(kwfex_thunk_adler32(123UL, Z_NULL, 0u) == 1UL);
  CHECK(kwfex_thunk_crc32(0x12345678UL, kCrcVec, 0u) == 0x12345678UL);
  CHECK(kwfex_thunk_adler32(0x12345678UL, kAdlerVec, 0u) == 0x12345678UL);

  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
  CHECK(st.fallback_disabled == 8u && st.fallback_builtin_sw == 8u);

  /* Enabled with NULL transport and NULL fallbacks: must compute exact checksum. */
  cfg.enabled = 1;
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  errno = EPROTO;
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_UNAVAILABLE);
  CHECK(errno == EPROTO && val == 0xcbf43926UL);
  errno = EPROTO;
  CHECK(kwfex_thunk_adler32_z_ex(1UL, kAdlerVec, 9u, &val) == KWFEX_THUNK_STATUS_UNAVAILABLE);
  CHECK(errno == EPROTO && val == 0x11e60398UL);

  /* Mock transport that clobbers errno on both OK and error paths. */
  memset(&mctx, 0, sizeof(mctx));
  mctx.clobber_errno = 1;
  ttp.ctx = &mctx;
  ttp.submit_packet = pkt_mock_submit;
  CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);

  errno = EPROTO;
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(errno == EPROTO && val == 0xcbf43926UL);

  mctx.mode = 3;
  errno = EPROTO;
  CHECK(kwfex_thunk_adler32_z_ex(1UL, kAdlerVec, 9u, &val) == KWFEX_THUNK_STATUS_TRANSPORT_ERROR);
  CHECK(errno == EPROTO && val == 0x11e60398UL);

  kwfex_thunk_guest_clear_test_transport();
}

enum {
  K_MT_THREADS = 8,
  K_MT_ITERS = 250,
  K_RECFG_READERS = 4,
  K_RECFG_ITERS = 500
};

typedef struct mt_worker_arg {
  int tid;
  int iters;
  int allow_thunk_status;
} mt_worker_arg_t;

static void *mt_checksum_worker(void *argp) {
  const mt_worker_arg_t *arg = (const mt_worker_arg_t *)argp;
  const Bytef *kCrcVec = (const Bytef *)"123456789";
  const Bytef *kAdlerVec = (const Bytef *)"Wikipedia";
  const int expected_errno = 1000 + arg->tid;

  for (int i = 0; i < arg->iters; ++i) {
    uLong val = 0UL;
    errno = expected_errno;
    int rc;
    if (((arg->tid + i) & 1) == 0) {
      rc = kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val);
      CHECK(val == 0xcbf43926UL);
    } else {
      rc = kwfex_thunk_adler32_z_ex(1UL, kAdlerVec, 9u, &val);
      CHECK(val == 0x11e60398UL);
    }
    CHECK(errno == expected_errno);
    if (!arg->allow_thunk_status) {
      CHECK(rc == KWFEX_THUNK_STATUS_DISABLED);
    }
  }
  return NULL;
}

typedef struct recfg_arg {
  _Atomic int stop;
  pkt_mock_ctx_t *mctx;
} recfg_arg_t;

static void *mt_reconfig_worker(void *argp) {
  recfg_arg_t *ra = (recfg_arg_t *)argp;
  kwfex_thunk_guest_config_t cfg;
  kwfex_thunk_test_transport_t ttp;
  memset(&cfg, 0, sizeof(cfg));
  ttp.ctx = ra->mctx;
  ttp.submit_packet = pkt_mock_submit;

  int step = 0;
  while (!atomic_load_explicit(&ra->stop, memory_order_acquire)) {
    cfg.enabled = (step & 1);
    cfg.max_chunk_bytes = (uint64_t)((step % 3 == 0) ? 3u : ((step % 3 == 1) ? 7u : 0u));
    if (step & 2) {
      cfg.fallbacks.crc32_z_fn = ref_crc32;
      cfg.fallbacks.adler32_z_fn = ref_adler32;
    } else {
      cfg.fallbacks.crc32_z_fn = NULL;
      cfg.fallbacks.adler32_z_fn = NULL;
    }
    CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
    if (step & 4) {
      CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);
    } else {
      kwfex_thunk_guest_clear_test_transport();
    }
    step++;
  }
  return NULL;
}

static void test_multithreaded_stress(void) {
  kwfex_thunk_guest_config_t cfg;
  kwfex_thunk_guest_stats_t st;
  kwfex_thunk_test_transport_t ttp;
  pkt_mock_ctx_t mctx;
  pthread_t threads[K_MT_THREADS];
  mt_worker_arg_t args[K_MT_THREADS];

  /* Phase A: Concurrent disabled calls with NULL fallbacks (builtin SW + atomic accounting). */
  kwfex_thunk_guest_reset();
  memset(&cfg, 0, sizeof(cfg));
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  for (int t = 0; t < K_MT_THREADS; ++t) {
    args[t].tid = t;
    args[t].iters = K_MT_ITERS;
    args[t].allow_thunk_status = 0;
    CHECK(pthread_create(&threads[t], NULL, mt_checksum_worker, &args[t]) == 0);
  }
  for (int t = 0; t < K_MT_THREADS; ++t) {
    CHECK(pthread_join(threads[t], NULL) == 0);
  }
  kwfex_thunk_guest_get_stats(&st);
  const uint64_t expected_a = (uint64_t)K_MT_THREADS * (uint64_t)K_MT_ITERS;
  CHECK(st.calls_total == expected_a);
  CHECK(st.fallback_disabled == expected_a);
  CHECK(st.fallback_builtin_sw == expected_a);
  CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);

  /* Phase B: Concurrent enabled calls with periodic faults/unavailable/errors + errno clobber. */
  kwfex_thunk_guest_reset();
  memset(&cfg, 0, sizeof(cfg));
  memset(&mctx, 0, sizeof(mctx));
  cfg.enabled = 1;
  cfg.max_chunk_bytes = 4u;
  cfg.fallbacks.crc32_z_fn = ref_crc32;
  cfg.fallbacks.adler32_z_fn = ref_adler32;
  mctx.mode = 12;
  ttp.ctx = &mctx;
  ttp.submit_packet = pkt_mock_submit;
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);
  for (int t = 0; t < K_MT_THREADS; ++t) {
    args[t].tid = t;
    args[t].iters = K_MT_ITERS;
    args[t].allow_thunk_status = 1;
    CHECK(pthread_create(&threads[t], NULL, mt_checksum_worker, &args[t]) == 0);
  }
  for (int t = 0; t < K_MT_THREADS; ++t) {
    CHECK(pthread_join(threads[t], NULL) == 0);
  }
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.calls_total == expected_a);
  CHECK(st.calls_total ==
        st.thunk_ok + st.fallback_guest_fault + st.fallback_unavailable + st.fallback_transport_error);
  CHECK(st.thunk_ok > 0u && st.fallback_guest_fault > 0u &&
        st.fallback_unavailable > 0u && st.fallback_transport_error > 0u);

  /* Phase C: Concurrent configure/test-transport toggling alongside readers. */
  kwfex_thunk_guest_reset();
  memset(&mctx, 0, sizeof(mctx));
  mctx.mode = 12;
  recfg_arg_t rarg;
  atomic_init(&rarg.stop, 0);
  rarg.mctx = &mctx;
  pthread_t recfg_thread;
  CHECK(pthread_create(&recfg_thread, NULL, mt_reconfig_worker, &rarg) == 0);
  for (int t = 0; t < K_RECFG_READERS; ++t) {
    args[t].tid = t;
    args[t].iters = K_RECFG_ITERS;
    args[t].allow_thunk_status = 1;
    CHECK(pthread_create(&threads[t], NULL, mt_checksum_worker, &args[t]) == 0);
  }
  for (int t = 0; t < K_RECFG_READERS; ++t) {
    CHECK(pthread_join(threads[t], NULL) == 0);
  }
  atomic_store_explicit(&rarg.stop, 1, memory_order_release);
  CHECK(pthread_join(recfg_thread, NULL) == 0);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.calls_total == (uint64_t)K_RECFG_READERS * (uint64_t)K_RECFG_ITERS);
  kwfex_thunk_guest_clear_test_transport();
}

static void test_small_call_threshold_policy(void) {
  static const uint32_t kThresholds[] = {64u, 256u, 4096u, KWFEX_THUNK_V1_MAX_LEN};
  const size_t max_len = (size_t)KWFEX_THUNK_V1_MAX_LEN;
  Bytef *buf = (Bytef *)malloc(max_len);
  CHECK(buf != NULL);
  for (size_t i = 0; i < max_len; ++i) {
    buf[i] = (Bytef)((i * 37u + 11u) & 0xffu);
  }

  kwfex_thunk_guest_config_t cfg;
  kwfex_thunk_guest_stats_t st;
  kwfex_thunk_test_transport_t ttp;
  pkt_mock_ctx_t mctx;
  uLong val = 0UL;

  /* min_thunk_bytes == 0 preserves default: even 1-byte call thunks. */
  kwfex_thunk_guest_reset();
  memset(&cfg, 0, sizeof(cfg));
  memset(&mctx, 0, sizeof(mctx));
  cfg.enabled = 1;
  cfg.min_thunk_bytes = 0u;
  cfg.fallbacks.crc32_z_fn = ref_crc32;
  cfg.fallbacks.adler32_z_fn = ref_adler32;
  ttp.ctx = &mctx;
  ttp.submit_packet = pkt_mock_submit;
  atomic_store(&g_orig_crc_calls, 0u);
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);
  errno = EPROTO;
  CHECK(kwfex_thunk_crc32_z_ex(0UL, buf, 1u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(errno == EPROTO && val == ref_crc32_raw(0UL, buf, 1u));
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 1u && st.bytes_thunked == 1u && st.fallback_below_threshold == 0u);
  CHECK(atomic_load(&g_orig_crc_calls) == 0u && atomic_load(&mctx.submits) == 1u);

  /* Check exact boundary (len == min - 1 bypasses, len == min thunks) + len==0 shortcut. */
  for (size_t ti = 0; ti < sizeof(kThresholds) / sizeof(kThresholds[0]); ++ti) {
    const uint32_t min_b = kThresholds[ti];
    kwfex_thunk_guest_reset();
    memset(&cfg, 0, sizeof(cfg));
    memset(&mctx, 0, sizeof(mctx));
    mctx.clobber_errno = 1;
    cfg.enabled = 1;
    cfg.min_thunk_bytes = min_b;
    cfg.fallbacks.crc32_z_fn = ref_crc32;
    cfg.fallbacks.adler32_z_fn = ref_adler32;
    ttp.ctx = &mctx;
    ttp.submit_packet = pkt_mock_submit;
    atomic_store(&g_orig_crc_calls, 0u);
    atomic_store(&g_orig_adler_calls, 0u);
    CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
    CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);

    /* len == 0 non-NULL: local shortcut, exact zlib 1.3 mod-65521, never thunk_ok or below_threshold. */
    errno = EPROTO;
    CHECK(kwfex_thunk_adler32_z_ex(0xffffffffUL, buf, 0u, &val) == KWFEX_THUNK_STATUS_OK);
    CHECK(errno == EPROTO && val == 0x000e000eUL);
    kwfex_thunk_guest_get_stats(&st);
    CHECK(st.thunk_ok == 0u && st.fallback_below_threshold == 0u && atomic_load(&mctx.submits) == 0u);

    /* len == min - 1: bypasses to guest libz, never increments thunk_ok. */
    const z_size_t below = (z_size_t)(min_b - 1u);
    errno = EPROTO;
    CHECK(kwfex_thunk_crc32_z_ex(0UL, buf, below, &val) == KWFEX_THUNK_STATUS_DISABLED);
    CHECK(errno == EPROTO && val == ref_crc32_raw(0UL, buf, below));
    errno = EPROTO;
    CHECK(kwfex_thunk_adler32_z_ex(1UL, buf, below, &val) == KWFEX_THUNK_STATUS_DISABLED);
    CHECK(errno == EPROTO && val == ref_adler32_raw(1UL, buf, below));
    kwfex_thunk_guest_get_stats(&st);
    CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
    CHECK(st.fallback_below_threshold == 2u && st.bytes_fallback == 2u * (uint64_t)below);
    CHECK(atomic_load(&g_orig_crc_calls) == 1u && atomic_load(&g_orig_adler_calls) == 1u);
    CHECK(atomic_load(&mctx.submits) == 0u);

    /* len == min: thunks cleanly via submit_packet. */
    const z_size_t at_min = (z_size_t)min_b;
    errno = EPROTO;
    CHECK(kwfex_thunk_crc32_z_ex(0UL, buf, at_min, &val) == KWFEX_THUNK_STATUS_OK);
    CHECK(errno == EPROTO && val == ref_crc32_raw(0UL, buf, at_min));
    kwfex_thunk_guest_get_stats(&st);
    CHECK(st.thunk_ok == 1u && st.bytes_thunked == (uint64_t)at_min);
    CHECK(st.fallback_below_threshold == 2u);
    CHECK(atomic_load(&g_orig_crc_calls) == 1u && atomic_load(&mctx.submits) == 1u);
  }

  kwfex_thunk_guest_clear_test_transport();
  free(buf);
}

static void test_per_op_threshold_policy(void) {
  const size_t two_mib = (size_t)KWFEX_THUNK_V1_MAX_LEN * 2u;
  Bytef *buf = (Bytef *)malloc(two_mib);
  CHECK(buf != NULL);
  memset(buf, 0x5a, two_mib);

  kwfex_thunk_guest_config_t cfg;
  kwfex_thunk_guest_stats_t st;
  kwfex_thunk_test_transport_t ttp;
  pkt_mock_ctx_t mctx;
  uLong val = 0UL;

  /* 1. min_thunk=64, explicit CRC=0 override, Adler inherits 64. */
  kwfex_thunk_guest_reset();
  memset(&cfg, 0, sizeof(cfg));
  memset(&mctx, 0, sizeof(mctx));
  cfg.enabled = 1;
  cfg.min_thunk_bytes = 64u;
  cfg.min_crc32_bytes = 0u;
  cfg.min_crc32_bytes_set = 1u;
  cfg.fallbacks.crc32_z_fn = ref_crc32;
  cfg.fallbacks.adler32_z_fn = ref_adler32;
  ttp.ctx = &mctx;
  ttp.submit_packet = pkt_mock_submit;
  atomic_store(&g_orig_crc_calls, 0u);
  atomic_store(&g_orig_adler_calls, 0u);
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, buf, 1u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == ref_crc32_raw(0UL, buf, 1u));
  CHECK(kwfex_thunk_adler32_z_ex(1UL, buf, 63u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(val == ref_adler32_raw(1UL, buf, 63u));
  CHECK(kwfex_thunk_adler32_z_ex(1UL, buf, 64u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == ref_adler32_raw(1UL, buf, 64u));
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 2u && st.fallback_below_threshold == 1u);
  CHECK(atomic_load(&g_orig_crc_calls) == 0u && atomic_load(&g_orig_adler_calls) == 1u);

  /* 2. CRC disabled via >1MiB clamp (5,000,000 -> 1,048,577) even for 2 MiB; Adler active at 16 B. */
  kwfex_thunk_guest_reset();
  memset(&cfg, 0, sizeof(cfg));
  memset(&mctx, 0, sizeof(mctx));
  cfg.enabled = 1;
  cfg.min_crc32_bytes = 5000000u;
  cfg.min_crc32_bytes_set = 1u;
  cfg.min_adler32_bytes = 16u;
  cfg.min_adler32_bytes_set = 1u;
  cfg.fallbacks.crc32_z_fn = ref_crc32;
  cfg.fallbacks.adler32_z_fn = ref_adler32;
  ttp.ctx = &mctx;
  ttp.submit_packet = pkt_mock_submit;
  atomic_store(&g_orig_crc_calls, 0u);
  atomic_store(&g_orig_adler_calls, 0u);
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, buf, two_mib, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, buf, 15u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, buf, 16u, &val) == KWFEX_THUNK_STATUS_OK);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 1u && st.bytes_thunked == 16u && st.fallback_below_threshold == 2u);
  CHECK(atomic_load(&g_orig_crc_calls) == 1u && atomic_load(&g_orig_adler_calls) == 1u);

  /* 3. Mirror: Adler disabled (1,048,577) even for 2 MiB; CRC active at 16 B. */
  kwfex_thunk_guest_reset();
  memset(&cfg, 0, sizeof(cfg));
  memset(&mctx, 0, sizeof(mctx));
  cfg.enabled = 1;
  cfg.min_crc32_bytes = 16u;
  cfg.min_crc32_bytes_set = 1u;
  cfg.min_adler32_bytes = KWFEX_THUNK_V1_OP_DISABLED_THRESHOLD;
  cfg.min_adler32_bytes_set = 1u;
  cfg.fallbacks.crc32_z_fn = ref_crc32;
  cfg.fallbacks.adler32_z_fn = ref_adler32;
  ttp.ctx = &mctx;
  ttp.submit_packet = pkt_mock_submit;
  atomic_store(&g_orig_crc_calls, 0u);
  atomic_store(&g_orig_adler_calls, 0u);
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, buf, two_mib, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, buf, 15u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, buf, 16u, &val) == KWFEX_THUNK_STATUS_OK);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 1u && st.bytes_thunked == 16u && st.fallback_below_threshold == 2u);
  CHECK(atomic_load(&g_orig_crc_calls) == 1u && atomic_load(&g_orig_adler_calls) == 1u);

  /* 4. Explicit per-op threshold LOWER than global min_thunk_bytes is NOT vetoed by guest core. */
  kwfex_thunk_guest_reset();
  memset(&cfg, 0, sizeof(cfg));
  memset(&mctx, 0, sizeof(mctx));
  cfg.enabled = 1;
  cfg.min_thunk_bytes = 8192u;
  cfg.min_adler32_bytes = 1024u;
  cfg.min_adler32_bytes_set = 1u;
  cfg.fallbacks.crc32_z_fn = ref_crc32;
  cfg.fallbacks.adler32_z_fn = ref_adler32;
  ttp.ctx = &mctx;
  ttp.submit_packet = pkt_mock_submit;
  atomic_store(&g_orig_crc_calls, 0u);
  atomic_store(&g_orig_adler_calls, 0u);
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, buf, 1023u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, buf, 2048u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == ref_adler32_raw(1UL, buf, 2048u));
  CHECK(kwfex_thunk_crc32_z_ex(0UL, buf, 2048u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(val == ref_crc32_raw(0UL, buf, 2048u));
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 1u && st.bytes_thunked == 2048u && st.fallback_below_threshold == 2u);
  CHECK(atomic_load(&g_orig_adler_calls) == 1u && atomic_load(&g_orig_crc_calls) == 1u);

  /* 5. Mirror: CRC32=1024 overrides global=8192 downward; 2048B CRC thunks, 2048B Adler bypasses. */
  kwfex_thunk_guest_reset();
  memset(&cfg, 0, sizeof(cfg));
  memset(&mctx, 0, sizeof(mctx));
  cfg.enabled = 1;
  cfg.min_thunk_bytes = 8192u;
  cfg.min_crc32_bytes = 1024u;
  cfg.min_crc32_bytes_set = 1u;
  cfg.fallbacks.crc32_z_fn = ref_crc32;
  cfg.fallbacks.adler32_z_fn = ref_adler32;
  ttp.ctx = &mctx;
  ttp.submit_packet = pkt_mock_submit;
  atomic_store(&g_orig_crc_calls, 0u);
  atomic_store(&g_orig_adler_calls, 0u);
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, buf, 1023u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, buf, 2048u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == ref_crc32_raw(0UL, buf, 2048u));
  CHECK(kwfex_thunk_adler32_z_ex(1UL, buf, 2048u, &val) == KWFEX_THUNK_STATUS_DISABLED);
  CHECK(val == ref_adler32_raw(1UL, buf, 2048u));
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 1u && st.bytes_thunked == 2048u && st.fallback_below_threshold == 2u);
  CHECK(atomic_load(&g_orig_crc_calls) == 1u && atomic_load(&g_orig_adler_calls) == 1u);

  kwfex_thunk_guest_clear_test_transport();
  free(buf);
}

int main(void) {
  const Bytef *kCrcVec = (const Bytef *)"123456789";
  const Bytef *kAdlerVec = (const Bytef *)"Wikipedia";
  kwfex_thunk_guest_stats_t st;
  kwfex_thunk_guest_config_t cfg;
  kwfex_thunk_test_transport_t ttp;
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
  atomic_store(&g_orig_crc_calls, 0u);
  cfg.enabled = 1;
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_UNAVAILABLE);
  CHECK(val == 0xcbf43926UL && atomic_load(&g_orig_crc_calls) == 1u);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 0u && st.fallback_unavailable == 1u);

  /* 3. Enabled with test-only v1 wire packet adapter + chunking (max_chunk_bytes=4). */
  kwfex_thunk_guest_reset();
  memset(&mctx, 0, sizeof(mctx));
  atomic_store(&g_orig_crc_calls, 0u);
  atomic_store(&g_orig_adler_calls, 0u);
  cfg.enabled = 1;
  cfg.max_chunk_bytes = 4u;
  ttp.ctx = &mctx;
  ttp.submit_packet = pkt_mock_submit;
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_guest_set_test_transport(&ttp) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0xcbf43926UL);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, kAdlerVec, 9u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x11e60398UL);
  CHECK(atomic_load(&g_orig_crc_calls) == 0u && atomic_load(&g_orig_adler_calls) == 0u);
  CHECK(atomic_load(&mctx.submits) == 6u);
  kwfex_thunk_guest_get_stats(&st);
  CHECK(st.thunk_ok == 2u && st.thunk_chunks == 6u && st.bytes_thunked == 18u);

  /* 4. Hard 1 MiB cap clamp: >1 MiB input chunks into <= 1 MiB wire packets. */
  const z_size_t big_len = (z_size_t)KWFEX_THUNK_V1_MAX_LEN + 17u;
  Bytef *big = (Bytef *)malloc(big_len);
  CHECK(big != NULL);
  memset(big, 0x41, big_len);
  cfg.max_chunk_bytes = (uint64_t)KWFEX_THUNK_V1_MAX_LEN * 4u;
  atomic_store(&mctx.submits, 0u);
  CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
  CHECK(kwfex_thunk_adler32_z_ex(1UL, big, big_len, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == ref_adler32_raw(1UL, big, big_len));
  CHECK(atomic_load(&mctx.submits) == 2u && atomic_load(&mctx.last_len) == 17u);
  free(big);

  /* 5. Every non-OK wire status (1..13) falls back cleanly without claiming thunk. */
  kwfex_thunk_guest_get_stats(&st);
  const uint64_t ok_before = st.thunk_ok;
  for (uint16_t ws = 1u; ws <= 13u; ++ws) {
    mctx.mode = 1;
    mctx.force_status = ws;
    atomic_store(&g_orig_crc_calls, 0u);
    int rc = kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val);
    CHECK(rc != KWFEX_THUNK_STATUS_OK);
    CHECK(val == 0xcbf43926UL);
    CHECK(atomic_load(&g_orig_crc_calls) == 1u);
    kwfex_thunk_guest_get_stats(&st);
    CHECK(st.thunk_ok == ok_before);
    CHECK(st.last_wire_status == ws);
  }

  /* 6. Corrupt / truncated / oversized / mid-stream fault responses all fall back. */
  const int bad_modes[] = {2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
  for (size_t i = 0; i < sizeof(bad_modes) / sizeof(bad_modes[0]); ++i) {
    mctx.mode = bad_modes[i];
    atomic_store(&mctx.submits, 0u);
    atomic_store(&g_orig_crc_calls, 0u);
    cfg.max_chunk_bytes = 4u;
    CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);
    int rc = kwfex_thunk_crc32_z_ex(0UL, kCrcVec, 9u, &val);
    CHECK(rc != KWFEX_THUNK_STATUS_OK);
    CHECK(val == 0xcbf43926UL);
    CHECK(atomic_load(&g_orig_crc_calls) == 1u);
    kwfex_thunk_guest_get_stats(&st);
    CHECK(st.thunk_ok == ok_before);
  }

  /* 7. Zero-length non-NULL: CRC32 masks to 32 bits; Adler32 reduces halves mod 65521 (zlib 1.3). */
  CHECK(kwfex_thunk_crc32_z_ex(0x12345678UL, kCrcVec, 0u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x12345678UL);
  CHECK(kwfex_thunk_adler32_z_ex(0x0000fff1UL, kAdlerVec, 0u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x00000000UL);
  CHECK(kwfex_thunk_adler32_z_ex(0x0000ffffUL, kAdlerVec, 0u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x0000000eUL);
  CHECK(kwfex_thunk_adler32_z_ex(0xfff10000UL, kAdlerVec, 0u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x00000000UL);
  CHECK(kwfex_thunk_adler32_z_ex(0xffff0000UL, kAdlerVec, 0u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x000e0000UL);
  CHECK(kwfex_thunk_adler32_z_ex(0xffffffffUL, kAdlerVec, 0u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x000e000eUL);
  CHECK(kwfex_thunk_adler32_z_ex(0x1234ffffUL, kAdlerVec, 0u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x1234000eUL);
  CHECK(kwfex_thunk_adler32_z_ex(0xffff1234UL, kAdlerVec, 0u, &val) == KWFEX_THUNK_STATUS_OK);
  CHECK(val == 0x000e1234UL);

  test_unresolved_fallback_and_errno();
  test_multithreaded_stress();
  test_small_call_threshold_policy();
  test_per_op_threshold_policy();

  puts("PASS [H3_THUNK_GUEST_V1] golden_wire=1 cap_1mib_chunk=1 statuses_1_to_13=1 corrupt_resp=1 fallback_strict=1 builtin_fallback=1 errno_preserved=1 mt_stress=1 test_hook_sep=1 small_call_policy=1 per_op_policy=1");
  return 0;
}

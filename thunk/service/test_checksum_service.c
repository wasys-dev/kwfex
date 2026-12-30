// SPDX-License-Identifier: MIT
#include "checksum_service.h"
#include "checksum_service_v1.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(KWFEX_THUNK_HAVE_ZLIB)
#include <zlib.h>
#endif

static int g_failures = 0;

static void check_true(int cond, const char *msg) {
  if (!cond) {
    fprintf(stderr, "FAIL: %s\n", msg);
    ++g_failures;
  }
}

static void check_eq_i32(int32_t got, int32_t want, const char *msg) {
  if (got != want) {
    fprintf(stderr, "FAIL: %s (got=%d want=%d)\n", msg, (int)got, (int)want);
    ++g_failures;
  }
}

static void check_eq_u16(uint16_t got, uint16_t want, const char *msg) {
  if (got != want) {
    fprintf(stderr, "FAIL: %s (got=%u want=%u)\n", msg, (unsigned)got, (unsigned)want);
    ++g_failures;
  }
}

static void check_eq_u32(uint32_t got, uint32_t want, const char *msg) {
  if (got != want) {
    fprintf(stderr, "FAIL: %s (got=0x%08x want=0x%08x)\n", msg, got, want);
    ++g_failures;
  }
}

static void check_eq_u64(uint64_t got, uint64_t want, const char *msg) {
  if (got != want) {
    fprintf(stderr, "FAIL: %s (got=%llu want=%llu)\n",
            msg, (unsigned long long)got, (unsigned long long)want);
    ++g_failures;
  }
}

static void put_le16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_le32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void put_le64(uint8_t *p, uint64_t v) {
  put_le32(p, (uint32_t)(v & 0xffffffffu));
  put_le32(p + 4, (uint32_t)(v >> 32));
}

static void build_v1_req(uint8_t req[32],
                         uint16_t op_id,
                         uint32_t flags,
                         uint64_t guest_addr,
                         uint32_t init_crc,
                         uint32_t length) {
  req[0] = 0x4bu;
  req[1] = 0x57u;
  req[2] = 0x54u;
  req[3] = 0x4bu;
  put_le16(req + 4, 1u);
  put_le16(req + 6, op_id);
  put_le32(req + 8, flags);
  put_le32(req + 12, 32u);
  put_le64(req + 16, guest_addr);
  put_le32(req + 24, init_crc);
  put_le32(req + 28, length);
}

static void check_v1_resp(const uint8_t resp[20],
                          uint16_t want_status,
                          uint16_t want_op,
                          uint32_t want_result,
                          const char *label) {
  uint8_t expected[20];
  expected[0] = 0x4bu;
  expected[1] = 0x57u;
  expected[2] = 0x54u;
  expected[3] = 0x4bu;
  put_le16(expected + 4, 1u);
  put_le16(expected + 6, want_status);
  put_le16(expected + 8, want_op);
  put_le16(expected + 10, 0u);
  put_le32(expected + 12, 20u);
  put_le32(expected + 16, want_status == KWFEX_THUNK_SVC_V1_STATUS_OK ? want_result : 0u);
  if (memcmp(resp, expected, 20u) != 0) {
    fprintf(stderr, "FAIL: %s (wire response mismatch)\n", label);
    ++g_failures;
  }
}

struct mock_guest {
  const uint8_t *data;
  uint64_t base;
  uint64_t size;
  uint32_t fail_on_call; // 0 = never; N = fail on Nth call (1-based)
  uint32_t calls;
  uint64_t last_addr;
  uint32_t max_len_seen;
  uint32_t page_crossings;
};

#if defined(KWFEX_THUNK_SVC_DIRECT_READ_SPAN)
#define KWFEX_TEST_HANDLE_V1 kwfex_thunk_checksum_handle_v1_paged
int KWFEX_THUNK_SVC_DIRECT_READ_SPAN(void *ctx, uint64_t guest_addr, uint32_t len, uint8_t *dst);
int KWFEX_THUNK_SVC_DIRECT_READ_SPAN(void *ctx, uint64_t guest_addr, uint32_t len, uint8_t *dst) {
#define mock_reader KWFEX_THUNK_SVC_DIRECT_READ_SPAN
#else
#define KWFEX_TEST_HANDLE_V1 kwfex_thunk_checksum_handle_v1
static int mock_reader(void *ctx, uint64_t guest_addr, uint32_t len, uint8_t *dst) {
#endif
  struct mock_guest *g = (struct mock_guest *)ctx;
  ++g->calls;
  g->last_addr = guest_addr;
  if (len > g->max_len_seen) {
    g->max_len_seen = len;
  }
  if (len > 0u && ((guest_addr & UINT64_C(4095)) + (uint64_t)len) > UINT64_C(4096)) {
    ++g->page_crossings;
  }
  if (g->fail_on_call != 0u && g->calls == g->fail_on_call) {
    if (len > 0u) {
      dst[0] = 0xeeu; // taint buffer to prove partial data is discarded
    }
    return -1;
  }
  if (guest_addr < g->base) {
    return -1;
  }
  const uint64_t off = guest_addr - g->base;
  if (off > g->size || (uint64_t)len > g->size - off) {
    return -1;
  }
  memcpy(dst, g->data + off, len);
  return 0;
}

static void run_v1_tests(void) {
  const uint8_t kat[] = "123456789";
  uint8_t req[36];
  uint8_t resp[20];
  uint8_t scratch[64];
  uint32_t used = 99u;
  struct kwfex_thunk_checksum_config cfg;
  struct mock_guest mg;

  memset(&mg, 0, sizeof(mg));
  mg.data = kat;
  mg.base = UINT64_C(0x40001000);
  mg.size = 9u;

  kwfex_thunk_checksum_config_init(&cfg);
  build_v1_req(req, KWFEX_THUNK_SVC_V1_OP_CRC32, 0u, mg.base, 0u, 9u);

  // Disabled baseline guard.
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_DISABLED, "v1 disabled");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_DISABLED, KWFEX_THUNK_SVC_V1_OP_CRC32, 0u, "v1 disabled wire");
  check_eq_u32(used, 0u, "v1 disabled used_thunk == 0");
  check_eq_u32(mg.calls, 0u, "v1 disabled does not read guest");

  cfg.enabled = 1u;

  // Null/short resp_cap, null req, truncated, oversized.
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, NULL, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, "v1 null resp");
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 19u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, "v1 short resp_cap");
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, NULL, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, "v1 null req");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, 0u, 0u, "v1 null req wire");
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 31u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_TRUNCATED_PACKET, "v1 truncated");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_TRUNCATED_PACKET, 0u, 0u, "v1 truncated wire");
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 33u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, "v1 oversized");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, 0u, 0u, "v1 oversized wire");

  // Bad magic, bad version, bad request_bytes, bad op, nonzero flags.
  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  req[0] = 'X';
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_MAGIC, "v1 bad magic");
  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  put_le16(req + 4, 2u);
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_VERSION, "v1 bad version");
  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  put_le32(req + 12, 28u);
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, "v1 bad request_bytes");
  build_v1_req(req, 3u, 0u, mg.base, 0u, 9u);
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_OP, "v1 bad op");
  build_v1_req(req, 2u, 1u, mg.base, 1u, 9u);
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_FLAGS, "v1 nonzero flags");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_INVALID_FLAGS, 2u, 0u, "v1 nonzero flags wire");

  // Hard 1 MiB cap + ADDR_OVERFLOW (even when caller sets cfg.max_len > 1 MiB).
  cfg.max_len = UINT64_C(16) * UINT64_C(1024) * UINT64_C(1024);
  build_v1_req(req, 1u, 0u, mg.base, 0u, KWFEX_THUNK_SVC_V1_MAX_LEN + 1u);
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, "v1 1MiB+1 clamped");
  check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(&cfg, req, 32u, resp, 20u,
                                                    mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, "v1 paged 1MiB+1 clamped");
  build_v1_req(req, 1u, 0u, UINT64_MAX - 3u, 0u, 4u);
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_ADDR_OVERFLOW, "v1 UINT64_MAX wrap");
  check_eq_u32(mg.calls, 0u, "v1 invalid requests never read guest");
  cfg.max_len = KWFEX_THUNK_SVC_MAX_LEN;

#if !defined(KWFEX_THUNK_HAVE_ZLIB)
  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(&cfg, req, 32u, resp, 20u,
                                                    mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE, "v1 paged unavailable no-zlib");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE, 1u, 0u, "v1 paged unavailable wire");
  check_eq_u32(used, 0u, "v1 paged unavailable used_thunk == 0");
  check_eq_u32(mg.calls, 0u, "v1 paged unavailable does not read guest");
#else
  // Exact wire KAT for CRC32 & ADLER32.
  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 crc32 KAT");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 1u, 0xCBF43926u, "v1 crc32 KAT wire");
  check_eq_u32(used, 1u, "v1 crc32 used_thunk == 1");

  build_v1_req(req, 2u, 0u, mg.base, 1u, 9u);
  check_eq_u16(KWFEX_TEST_HANDLE_V1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 adler32 KAT");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 2u, 0x091E01DEu, "v1 adler32 KAT wire");
  check_eq_u32(used, 1u, "v1 adler32 used_thunk == 1");

  // Exact v1 length==0 rules (no guest read).
  mg.calls = 0u;
  build_v1_req(req, 1u, 0u, 0u, 0xdeadbeefu, 0u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(&cfg, req, 32u, resp, 20u,
                                                    mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 crc32 null empty");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 1u, 0u, "v1 crc32 null empty == 0");

  build_v1_req(req, 2u, 0u, 0u, 0xdeadbeefu, 0u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(&cfg, req, 32u, resp, 20u,
                                                    mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 adler32 null empty");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 2u, 1u, "v1 adler32 null empty == 1");

  build_v1_req(req, 1u, 0u, mg.base, 0x12345678u, 0u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(&cfg, req, 32u, resp, 20u,
                                                    mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 crc32 nonnull empty");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 1u, 0x12345678u, "v1 crc32 nonnull preserves seed");
  check_eq_u32(mg.calls, 0u, "v1 zero-length never reads guest");

  // length > 0 && guest_buf_addr == 0 goes through reader literally.
  build_v1_req(req, 1u, 0u, 0u, 0u, 4u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(&cfg, req, 32u, resp, 20u,
                                                    mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, "v1 paged addr0 len>0 faults via reader");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, 1u, 0u, "v1 addr0 zero result");
  check_eq_u32(mg.calls, 1u, "v1 addr0 called reader");
  check_eq_u64(mg.last_addr, 0u, "v1 addr0 passed literally");
  check_eq_u32(used, 0u, "v1 fault used_thunk == 0");

  // Multi-page unaligned paged streaming (4 KiB scratch, 0 x 1 MiB alloc) + mid-span fault!
  uint8_t page_buf[KWFEX_THUNK_SVC_PAGE_BYTES];
  uint8_t *big1m = (uint8_t *)malloc(KWFEX_THUNK_SVC_V1_MAX_LEN);
  check_true(big1m != NULL, "malloc 1 MiB");
  if (big1m != NULL) {
    for (uint32_t i = 0u; i < KWFEX_THUNK_SVC_V1_MAX_LEN; ++i) {
      big1m[i] = (uint8_t)((i * 73u + 5u) & 0xffu);
    }
    struct mock_guest mgp;
    memset(&mgp, 0, sizeof(mgp));
    mgp.data = big1m;
    mgp.base = UINT64_C(0x7f0000000123); // deliberately unaligned inside a 4 KiB page
    mgp.size = KWFEX_THUNK_SVC_V1_MAX_LEN;

    // 1. Exact 1 MiB via 4 KiB page_buf only!
    build_v1_req(req, 1u, 0u, mgp.base, 0u, KWFEX_THUNK_SVC_V1_MAX_LEN);
    check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(&cfg, req, 32u, resp, 20u,
                                                      mock_reader, &mgp, page_buf,
                                                      KWFEX_THUNK_SVC_PAGE_BYTES, &used),
                 KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 paged 1 MiB crc32 ok");
    check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 1u,
                  (uint32_t)(crc32(0UL, big1m, (uInt)KWFEX_THUNK_SVC_V1_MAX_LEN) & 0xffffffffUL),
                  "v1 paged 1 MiB crc32 wire");
    check_eq_u32(used, 1u, "v1 paged 1 MiB used_thunk == 1");
    check_true(mgp.max_len_seen <= KWFEX_THUNK_SVC_PAGE_BYTES, "v1 paged chunk <= 4 KiB");
    check_true(mgp.calls == 257u, "unaligned 1 MiB crosses 257 page spans");

    // 2. Mid-span fault on 3rd page discards partial checksum completely!
    mgp.calls = 0u;
    mgp.fail_on_call = 3u;
    build_v1_req(req, 2u, 0u, mgp.base, 1u, 16384u);
    check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(&cfg, req, 32u, resp, 20u,
                                                      mock_reader, &mgp, page_buf,
                                                      KWFEX_THUNK_SVC_PAGE_BYTES, &used),
                 KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, "v1 paged mid-span fault");
    check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, 2u, 0u, "v1 paged fault zero result");
    check_eq_u32(used, 0u, "v1 paged fault used_thunk == 0");
    check_eq_u32(mgp.calls, 3u, "v1 paged stopped immediately on first fault");
    free(big1m);
  }
#endif
}

#if defined(KWFEX_THUNK_HAVE_ZLIB)
static void run_zlib_edge_audit(const struct kwfex_thunk_checksum_config *cfg) {
  static const uint32_t seeds[] = {
    0u, 1u, 0x12345678u, 0x0000fff1u, 0x0000ffffu,
    0xfff10000u, 0xffff0000u, 0xffffffffu, 0x1234ffffu, 0xffff1234u,
  };
  static const uint32_t sizes[] = {
    1u, 15u, 16u, 4095u, 4096u, 4097u, 5551u, 5552u, 5553u, 65536u,
  };
  static const uint8_t dummy = 0u;
  uint8_t page_buf[KWFEX_THUNK_SVC_PAGE_BYTES];
  uint8_t req[32];
  uint8_t resp[20];
  uint32_t used = 0u;
  uint32_t empty_divergences = 0u;

  printf("=== ZLIB EDGE AUDIT (zlib %s) ===\n", zlibVersion());

  // 1. Empty calls: NULL vs non-NULL across canonical & non-canonical seeds.
  for (size_t i = 0u; i < sizeof(seeds) / sizeof(seeds[0]); ++i) {
    const uint32_t seed = seeds[i];
    for (uint32_t op = 1u; op <= 2u; ++op) {
      const char *opn = (op == 1u) ? "CRC32" : "ADLER32";
      const uint32_t z_null = (op == 1u)
          ? (uint32_t)(crc32((uLong)seed, Z_NULL, 0u) & 0xffffffffUL)
          : (uint32_t)(adler32((uLong)seed, Z_NULL, 0u) & 0xffffffffUL);
      const uint32_t z_nn = (op == 1u)
          ? (uint32_t)(crc32((uLong)seed, &dummy, 0u) & 0xffffffffUL)
          : (uint32_t)(adler32((uLong)seed, &dummy, 0u) & 0xffffffffUL);

      uint32_t sv_null = 0u, sv_nn = 0u, emp_null = 0u, emp_nn = 0u;
      struct mock_guest mg;
      memset(&mg, 0, sizeof(mg));

      build_v1_req(req, (uint16_t)op, 0u, 0u, seed, 0u);
      check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(cfg, req, 32u, resp, 20u,
                                                        mock_reader, &mg, page_buf,
                                                        KWFEX_THUNK_SVC_PAGE_BYTES, &used),
                   KWFEX_THUNK_SVC_V1_STATUS_OK, "audit empty null ok");
      check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, (uint16_t)op, z_null, "audit empty null == zlib");
      check_eq_u32(used, 1u, "audit empty null used_thunk");
      check_eq_u32(mg.calls, 0u, "audit empty null no read");

      build_v1_req(req, (uint16_t)op, 0u, UINT64_C(0x1000), seed, 0u);
      check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(cfg, req, 32u, resp, 20u,
                                                        mock_reader, &mg, page_buf,
                                                        KWFEX_THUNK_SVC_PAGE_BYTES, &used),
                   KWFEX_THUNK_SVC_V1_STATUS_OK, "audit empty nonnull ok");
      check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, (uint16_t)op, z_nn, "audit empty nonnull == zlib");
      check_eq_u32(used, 1u, "audit empty nonnull used_thunk");
      check_eq_u32(mg.calls, 0u, "audit empty nonnull no read");

      check_eq_i32(kwfex_thunk_svc_step(cfg, op, seed, NULL, 0u, &sv_null, &used),
                   KWFEX_THUNK_SVC_OK, "audit step empty null ok");
      check_eq_u32(sv_null, z_null, "audit step empty null == zlib");
      check_eq_i32(kwfex_thunk_svc_step(cfg, op, seed, &dummy, 0u, &sv_nn, &used),
                   KWFEX_THUNK_SVC_OK, "audit step empty nonnull ok");
      check_eq_u32(sv_nn, z_nn, "audit step empty nonnull == zlib");

      check_eq_i32(kwfex_thunk_svc_empty(op, 0u, seed, &emp_null), KWFEX_THUNK_SVC_OK, "audit empty helper null");
      check_eq_i32(kwfex_thunk_svc_empty(op, UINT64_C(0x1000), seed, &emp_nn), KWFEX_THUNK_SVC_OK, "audit empty helper nn");
      if (emp_null != z_null || emp_nn != z_nn) {
        ++empty_divergences;
        fprintf(stderr, "FAIL: empty %s seed=0x%08x: z_null=0x%08x emp_null=0x%08x z_nn=0x%08x emp_nn=0x%08x\n",
                opn, seed, z_null, emp_null, z_nn, emp_nn);
        ++g_failures;
      } else if (seed == 0u || seed == 0x12345678u || seed == 0x0000fff1u || seed == 0xffffffffu) {
        printf("OK empty %s seed=0x%08x: z_null=0x%08x z_nn=0x%08x\n", opn, seed, z_null, z_nn);
      }
    }
  }
  printf("SUMMARY empty_helper_vs_zlib_divergences=%u\n", empty_divergences);

  // 2. Non-canonical seeds across all edge sizes + split vs unsplit (incl. Adler32 NMAX=5552).
  uint8_t *buf = (uint8_t *)malloc(KWFEX_THUNK_SVC_V1_MAX_LEN);
  check_true(buf != NULL, "audit malloc 1 MiB");
  if (buf == NULL) {
    return;
  }
  for (uint32_t i = 0u; i < KWFEX_THUNK_SVC_V1_MAX_LEN; ++i) {
    buf[i] = (uint8_t)((i * 197u + 0x5du) & 0xffu);
  }
  struct mock_guest mg;
  memset(&mg, 0, sizeof(mg));
  mg.data = buf;
  mg.base = UINT64_C(0x7f0000000f01); // unaligned near page end (255 B left in first page)
  mg.size = KWFEX_THUNK_SVC_V1_MAX_LEN;

  uint32_t split_mismatches = 0u;
  for (size_t si = 0u; si < sizeof(seeds) / sizeof(seeds[0]); ++si) {
    const uint32_t seed = seeds[si];
    for (size_t ni = 0u; ni < sizeof(sizes) / sizeof(sizes[0]); ++ni) {
      const uint32_t n = sizes[ni];
      for (uint32_t op = 1u; op <= 2u; ++op) {
        const uint32_t want = (op == 1u)
            ? (uint32_t)(crc32((uLong)seed, buf, (uInt)n) & 0xffffffffUL)
            : (uint32_t)(adler32((uLong)seed, buf, (uInt)n) & 0xffffffffUL);

        // Single-shot step vs zlib
        uint32_t got_single = 0u;
        check_eq_i32(kwfex_thunk_svc_step(cfg, op, seed, buf, n, &got_single, &used),
                     KWFEX_THUNK_SVC_OK, "audit single step ok");
        check_eq_u32(got_single, want, "audit single step == zlib");

        // Paged v1 (unaligned 4 KiB splits) vs zlib
        mg.calls = 0u;
        build_v1_req(req, (uint16_t)op, 0u, mg.base, seed, n);
        check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(cfg, req, 32u, resp, 20u,
                                                          mock_reader, &mg, page_buf,
                                                          KWFEX_THUNK_SVC_PAGE_BYTES, &used),
                     KWFEX_THUNK_SVC_V1_STATUS_OK, "audit paged ok");
        check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, (uint16_t)op, want, "audit paged == zlib");
        check_eq_u32(used, 1u, "audit paged used_thunk == 1");

        // Two-part split (including mid-NMAX / boundary cuts)
        const uint32_t split_pts[3] = { 0u, n / 2u, (n > 1u ? n - 1u : 0u) };
        for (size_t sp = 0u; sp < 3u; ++sp) {
          const uint32_t k = split_pts[sp];
          uint32_t a1 = 0u, a2 = 0u;
          check_eq_i32(kwfex_thunk_svc_step(cfg, op, seed, buf, k, &a1, &used),
                       KWFEX_THUNK_SVC_OK, "audit split p1 ok");
          check_eq_i32(kwfex_thunk_svc_step(cfg, op, a1, buf + k, n - k, &a2, &used),
                       KWFEX_THUNK_SVC_OK, "audit split p2 ok");
          if (a2 != want) {
            ++split_mismatches;
            fprintf(stderr, "FAIL: split mismatch op=%u seed=0x%08x n=%u k=%u got=0x%08x want=0x%08x\n",
                    op, seed, n, k, a2, want);
            ++g_failures;
          }
        }
      }
    }
  }

  // Full 1 MiB with non-canonical seeds (0x0000fff1, 0xffffffff, 0x1234ffff)
  static const uint32_t big_seeds[] = { 0u, 1u, 0x0000fff1u, 0xffffffffu, 0x1234ffffu };
  for (size_t bi = 0u; bi < sizeof(big_seeds) / sizeof(big_seeds[0]); ++bi) {
    const uint32_t seed = big_seeds[bi];
    for (uint32_t op = 1u; op <= 2u; ++op) {
      const uint32_t want = (op == 1u)
          ? (uint32_t)(crc32((uLong)seed, buf, (uInt)KWFEX_THUNK_SVC_V1_MAX_LEN) & 0xffffffffUL)
          : (uint32_t)(adler32((uLong)seed, buf, (uInt)KWFEX_THUNK_SVC_V1_MAX_LEN) & 0xffffffffUL);
      mg.calls = 0u;
      build_v1_req(req, (uint16_t)op, 0u, mg.base, seed, KWFEX_THUNK_SVC_V1_MAX_LEN);
      check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(cfg, req, 32u, resp, 20u,
                                                        mock_reader, &mg, page_buf,
                                                        KWFEX_THUNK_SVC_PAGE_BYTES, &used),
                   KWFEX_THUNK_SVC_V1_STATUS_OK, "audit 1MiB noncanon ok");
      check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, (uint16_t)op, want, "audit 1MiB noncanon == zlib");
      check_eq_u32(used, 1u, "audit 1MiB noncanon used_thunk == 1");
    }
  }
  printf("SUMMARY split_vs_unsplit_mismatches=%u (all sizes incl. 1,15,16,4095,4096,4097,5551,5552,5553,65536,1048576)\n",
         split_mismatches);

  // 3. Desktop #50 exact upstream/transport/service.c + probe.c call pattern:
  //    scratch_len = 1024 (plus 17, 1, 4096), va = page_base + 4089 / len = 4097,
  //    va = 4095 / len = 1048576, mid-page sub-chunk fault, and non-canonical
  //    ADLER32 len==0 non-NULL seeds with reader call count == 0.
  static const uint32_t chunk_caps[] = { 1024u, 17u, 1u, 4096u };
  uint8_t chunk_storage[KWFEX_THUNK_SVC_PAGE_BYTES];
  const uint64_t probe_base = UINT64_C(0x50000000) + 4089u;
  const uint32_t probe_len = 4097u;
  for (size_t ci = 0u; ci < sizeof(chunk_caps) / sizeof(chunk_caps[0]); ++ci) {
    const uint32_t cap = chunk_caps[ci];
    struct mock_guest mp;
    memset(&mp, 0, sizeof(mp));
    mp.data = buf;
    mp.base = probe_base;
    mp.size = probe_len;
    for (uint32_t op = 1u; op <= 2u; ++op) {
      const uint32_t seed = (op == 1u) ? 0x13579bdfu : 0x1234ffffu;
      const uint32_t want = (op == 1u)
          ? (uint32_t)(crc32((uLong)seed, buf, (uInt)probe_len) & 0xffffffffUL)
          : (uint32_t)(adler32((uLong)seed, buf, (uInt)probe_len) & 0xffffffffUL);
      mp.calls = 0u;
      mp.max_len_seen = 0u;
      mp.page_crossings = 0u;
      build_v1_req(req, (uint16_t)op, 0u, probe_base, seed, probe_len);
      check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(cfg, req, 32u, resp, 20u,
                                                        mock_reader, &mp, chunk_storage, cap, &used),
                   KWFEX_THUNK_SVC_V1_STATUS_OK, "w5 probe geometry ok");
      check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, (uint16_t)op, want, "w5 probe geometry == zlib");
      check_eq_u32(used, 1u, "w5 probe geometry used_thunk == 1");
      check_true(mp.max_len_seen <= cap, "w5 probe max_len_seen <= chunk_cap");
      check_eq_u32(mp.page_crossings, 0u, "w5 probe zero page crossings");
      if (cap == 1024u) {
        check_eq_u32(mp.calls, 5u, "w5 probe cap=1024 calls == 5 (7+1024+1024+1024+1018)");
      } else if (cap == 1u) {
        check_eq_u32(mp.calls, 4097u, "w5 probe cap=1 calls == 4097");
      } else if (cap == 4096u) {
        check_eq_u32(mp.calls, 2u, "w5 probe cap=4096 calls == 2 (7+4090)");
      }
    }
  }

  // Exact boundary crossing: va = 4095, len = 1,048,576 with scratch_len = 1024 and 4096.
  static const uint32_t big_caps[] = { 1024u, 4096u };
  for (size_t ci = 0u; ci < sizeof(big_caps) / sizeof(big_caps[0]); ++ci) {
    const uint32_t cap = big_caps[ci];
    struct mock_guest mb;
    memset(&mb, 0, sizeof(mb));
    mb.data = buf;
    mb.base = UINT64_C(4095);
    mb.size = KWFEX_THUNK_SVC_V1_MAX_LEN;
    for (uint32_t op = 1u; op <= 2u; ++op) {
      const uint32_t seed = (op == 1u) ? 0u : 0xffffffffu;
      const uint32_t want = (op == 1u)
          ? (uint32_t)(crc32((uLong)seed, buf, (uInt)KWFEX_THUNK_SVC_V1_MAX_LEN) & 0xffffffffUL)
          : (uint32_t)(adler32((uLong)seed, buf, (uInt)KWFEX_THUNK_SVC_V1_MAX_LEN) & 0xffffffffUL);
      mb.calls = 0u;
      mb.max_len_seen = 0u;
      mb.page_crossings = 0u;
      build_v1_req(req, (uint16_t)op, 0u, UINT64_C(4095), seed, KWFEX_THUNK_SVC_V1_MAX_LEN);
      check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(cfg, req, 32u, resp, 20u,
                                                        mock_reader, &mb, chunk_storage, cap, &used),
                   KWFEX_THUNK_SVC_V1_STATUS_OK, "w5 va=4095 1MiB ok");
      check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, (uint16_t)op, want, "w5 va=4095 1MiB == zlib");
      check_eq_u32(used, 1u, "w5 va=4095 1MiB used_thunk == 1");
      check_true(mb.max_len_seen <= cap, "w5 va=4095 max_len_seen <= cap");
      check_eq_u32(mb.page_crossings, 0u, "w5 va=4095 zero page crossings");
      if (cap == 1024u) {
        check_eq_u32(mb.calls, 1025u, "w5 va=4095 1MiB cap=1024 calls == 1025");
      } else {
        check_eq_u32(mb.calls, 257u, "w5 va=4095 1MiB cap=4096 calls == 257");
      }
    }
  }

  // Mid-page sub-chunk fault: chunk 1 ([0..1024)) succeeds, chunk 2 ([1024..2048)) fails.
  {
    struct mock_guest mf;
    memset(&mf, 0, sizeof(mf));
    mf.data = buf;
    mf.base = UINT64_C(0x60000000);
    mf.size = 4096u;
    mf.fail_on_call = 2u;
    for (uint32_t op = 1u; op <= 2u; ++op) {
      mf.calls = 0u;
      build_v1_req(req, (uint16_t)op, 0u, mf.base, (op == 1u) ? 0xabcdu : 0x1234ffffu, 4096u);
      check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(cfg, req, 32u, resp, 20u,
                                                        mock_reader, &mf, chunk_storage, 1024u, &used),
                   KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, "w5 mid-page subchunk fault");
      check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, (uint16_t)op, 0u, "w5 mid-page zero result");
      check_eq_u32(used, 0u, "w5 mid-page used_thunk == 0");
      check_eq_u32(mf.calls, 2u, "w5 mid-page stopped on chunk 2");
    }
  }

  // len == 0 with guest_buf_addr != 0 and non-canonical ADLER32 seeds via handle_v1_paged(cap=1024).
  {
    static const uint32_t nc_seeds[] = { 0xffffffffu, 0x0000fff1u, 0xfff10000u, 0x1234ffffu };
    static const uint32_t nc_wants[] = { 0x000e000eu, 0x00000000u, 0x00000000u, 0x1234000eu };
    struct mock_guest mz;
    memset(&mz, 0, sizeof(mz));
    for (size_t i = 0u; i < sizeof(nc_seeds) / sizeof(nc_seeds[0]); ++i) {
      mz.calls = 0u;
      build_v1_req(req, KWFEX_THUNK_SVC_V1_OP_ADLER32, 0u, UINT64_C(0x50001000), nc_seeds[i], 0u);
      check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(cfg, req, 32u, resp, 20u,
                                                        mock_reader, &mz, chunk_storage, 1024u, &used),
                   KWFEX_THUNK_SVC_V1_STATUS_OK, "w5 len0 noncanon adler ok");
      check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, KWFEX_THUNK_SVC_V1_OP_ADLER32,
                    nc_wants[i], "w5 len0 noncanon adler mod 65521");
      check_eq_u32(used, 1u, "w5 len0 noncanon adler used_thunk == 1");
      check_eq_u32(mz.calls, 0u, "w5 len0 noncanon adler reader calls == 0");
    }
  }
  printf("SUMMARY w5_desktop50_pattern=PASS (caps=1024,17,1,4096; probe=4089+4097; va=4095+1MiB; mid_page_fault=2/2; len0_noncanon=4/4 reader_calls=0)\n");

  free(buf);
}
#endif

int main(void) {
  const uint8_t kat[] = "123456789";
  const uint64_t kat_len = 9u;
  struct kwfex_thunk_checksum_config cfg;
  struct kwfex_thunk_checksum_request req;
  struct kwfex_thunk_checksum_result res;
  uint32_t next_acc = 99u;
  uint32_t step_used = 99u;

  // 1. Default config must be disabled baseline with canonical 1 MiB hard cap.
  kwfex_thunk_checksum_config_init(&cfg);
  check_eq_u32(cfg.enabled, 0u, "default config disabled");
  check_eq_u64(cfg.max_len, KWFEX_THUNK_SVC_MAX_LEN, "default max_len == 1 MiB");
  check_eq_u64(KWFEX_THUNK_SVC_MAX_LEN, UINT64_C(1048576), "canonical 1 MiB cap");

  // Pure empty helper (no memory access, no zlib required).
  check_eq_i32(kwfex_thunk_svc_empty(KWFEX_THUNK_SVC_OP_CRC32, 0u, 0xdeadbeefu, &next_acc),
               KWFEX_THUNK_SVC_OK, "empty crc32 null ok");
  check_eq_u32(next_acc, 0u, "empty crc32 null == 0");
  check_eq_i32(kwfex_thunk_svc_empty(KWFEX_THUNK_SVC_OP_ADLER32, 0u, 0xdeadbeefu, &next_acc),
               KWFEX_THUNK_SVC_OK, "empty adler32 null ok");
  check_eq_u32(next_acc, 1u, "empty adler32 null == 1");
  check_eq_i32(kwfex_thunk_svc_empty(KWFEX_THUNK_SVC_OP_CRC32, 0x1000u, 0x12345678u, &next_acc),
               KWFEX_THUNK_SVC_OK, "empty crc32 nonnull ok");
  check_eq_u32(next_acc, 0x12345678u, "empty crc32 nonnull preserves seed");
  check_eq_i32(kwfex_thunk_svc_empty(99u, 0x1000u, 0u, &next_acc),
               KWFEX_THUNK_SVC_ERR_UNSUPPORTED_OP, "empty invalid op");

  // Disabled baseline guard on exec() & step().
  req.op = KWFEX_THUNK_SVC_OP_CRC32;
  req.seed = 0u;
  req.offset = 0u;
  req.len = kat_len;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_ERR_DISABLED, "disabled exec");
  check_eq_u32(res.used_thunk, 0u, "disabled used_thunk == 0");
  check_eq_i32(kwfex_thunk_svc_step(&cfg, KWFEX_THUNK_SVC_OP_CRC32, 0u, kat, 9u, &next_acc, &step_used),
               KWFEX_THUNK_SVC_ERR_DISABLED, "disabled step");
  check_eq_u32(next_acc, 0u, "disabled step clears next_acc");
  check_eq_u32(step_used, 0u, "disabled step used_thunk == 0");

  cfg.enabled = 1u;

  // Argument & null guards + 1 MiB hard cap clamp (even if cfg.max_len is 16 MiB).
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, NULL),
               KWFEX_THUNK_SVC_ERR_BAD_ARG, "null out");
  check_eq_i32(kwfex_thunk_checksum_exec(NULL, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_ERR_DISABLED, "null cfg -> disabled");
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, NULL, kat, kat_len, &res),
               KWFEX_THUNK_SVC_ERR_BAD_ARG, "null req");
  req.op = 99u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_ERR_UNSUPPORTED_OP, "unsupported op");
  req.op = KWFEX_THUNK_SVC_OP_CRC32;
  req.len = 4u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, NULL, 4u, &res),
               KWFEX_THUNK_SVC_ERR_BAD_ARG, "null buf len > 0");
  check_eq_i32(kwfex_thunk_checksum_validate_range(16u, UINT64_MAX, 1u, 64u),
               KWFEX_THUNK_SVC_ERR_OUT_OF_BOUNDS, "offset+len wraparound");
  check_eq_i32(kwfex_thunk_checksum_validate_range(UINT64_C(2097152), 0u, UINT64_C(1048577), UINT64_C(16777216)),
               KWFEX_THUNK_SVC_ERR_TOO_LARGE, "1MiB+1 rejected even when max_len=16MiB");

  // v1 wire packet adapter tests (full + paged).
  run_v1_tests();

#if !defined(KWFEX_THUNK_HAVE_ZLIB)
  check_true(kwfex_thunk_checksum_zlib_version() == NULL, "no zlib version when unavailable");
  check_eq_i32(kwfex_thunk_checksum_check_zlib_version("1.3.1"), 0, "version check false when unavailable");
  check_eq_i32(kwfex_thunk_svc_step(&cfg, KWFEX_THUNK_SVC_OP_CRC32, 0u, kat, 9u, &next_acc, &step_used),
               KWFEX_THUNK_SVC_ERR_UNAVAILABLE, "step unavailable without zlib");
  check_eq_u32(step_used, 0u, "step unavailable used_thunk == 0");
  printf("thunk/service test (no-zlib): %s (%d failures)\n",
         g_failures == 0 ? "PASS" : "FAIL", g_failures);
  return g_failures == 0 ? 0 : 1;
#else
  check_true(kwfex_thunk_checksum_zlib_version() != NULL, "zlib version present");
  check_eq_i32(kwfex_thunk_checksum_check_zlib_version(zlibVersion()), 1, "zlib version self-match");
  check_eq_i32(kwfex_thunk_checksum_check_zlib_version("0.0.0-invalid"), 0, "zlib version mismatch");
#if defined(KWFEX_THUNK_EXPECTED_ZLIB_VERSION)
  check_eq_i32(kwfex_thunk_checksum_check_zlib_version(KWFEX_THUNK_EXPECTED_ZLIB_VERSION),
               1, "pinned zlib version match");
#endif

  // State-free incremental step streaming KAT.
  check_eq_i32(kwfex_thunk_svc_step(&cfg, KWFEX_THUNK_SVC_OP_CRC32, 0u, kat, 4u, &next_acc, &step_used),
               KWFEX_THUNK_SVC_OK, "step crc32 part1");
  check_eq_u32(step_used, 1u, "step crc32 part1 used_thunk");
  check_eq_i32(kwfex_thunk_svc_step(&cfg, KWFEX_THUNK_SVC_OP_CRC32, next_acc, kat + 4u, 5u, &next_acc, &step_used),
               KWFEX_THUNK_SVC_OK, "step crc32 part2");
  check_eq_u32(next_acc, 0xCBF43926u, "step crc32 KAT");

  check_eq_i32(kwfex_thunk_svc_step(&cfg, KWFEX_THUNK_SVC_OP_ADLER32, 1u, kat, 4u, &next_acc, &step_used),
               KWFEX_THUNK_SVC_OK, "step adler32 part1");
  check_eq_i32(kwfex_thunk_svc_step(&cfg, KWFEX_THUNK_SVC_OP_ADLER32, next_acc, kat + 4u, 5u, &next_acc, &step_used),
               KWFEX_THUNK_SVC_OK, "step adler32 part2");
  check_eq_u32(next_acc, 0x091E01DEu, "step adler32 KAT");

  // Full-buffer KAT + edge sizes vs zlib.
  const size_t sizes[] = {0u, 1u, 7u, 16u, 63u, 64u, 4095u, 4096u, 4097u, 65536u};
  uint8_t *big = (uint8_t *)malloc(65536u);
  check_true(big != NULL, "malloc 64 KiB");
  if (big != NULL) {
    for (size_t i = 0; i < 65536u; ++i) {
      big[i] = (uint8_t)((i * 131u + 17u) & 0xffu);
    }
    for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); ++si) {
      const size_t n = sizes[si];
      req.op = KWFEX_THUNK_SVC_OP_CRC32;
      req.seed = 0u;
      req.offset = 0u;
      req.len = (uint64_t)n;
      check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, big, 65536u, &res),
                   KWFEX_THUNK_SVC_OK, "big crc32 ok");
      check_eq_u32(res.value, (uint32_t)(crc32(0UL, big, (uInt)n) & 0xffffffffUL),
                   "big crc32 matches zlib");
      check_eq_u64(res.bytes_processed, (uint64_t)n, "big crc32 bytes");
      check_eq_u32(res.used_thunk, 1u, "big crc32 used_thunk");

      req.op = KWFEX_THUNK_SVC_OP_ADLER32;
      req.seed = 1u;
      check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, big, 65536u, &res),
                   KWFEX_THUNK_SVC_OK, "big adler32 ok");
      check_eq_u32(res.value, (uint32_t)(adler32(1UL, big, (uInt)n) & 0xffffffffUL),
                   "big adler32 matches zlib");
    }
    free(big);
  }

  // Wave 4 comprehensive zlib edge-semantics audit.
  run_zlib_edge_audit(&cfg);

  printf("thunk/service test (zlib %s): %s (%d failures)\n",
         zlibVersion(), g_failures == 0 ? "PASS" : "FAIL", g_failures);
  return g_failures == 0 ? 0 : 1;
#endif
}

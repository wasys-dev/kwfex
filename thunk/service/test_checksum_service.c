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
  int fault_after_none; // nonzero -> fail full read (simulates GUEST_FAULT)
  uint32_t calls;
  uint64_t last_addr;
  uint32_t last_len;
};

static int mock_reader(void *ctx, uint64_t guest_addr, uint32_t len, uint8_t *dst) {
  struct mock_guest *g = (struct mock_guest *)ctx;
  ++g->calls;
  g->last_addr = guest_addr;
  g->last_len = len;
  if (g->fault_after_none) {
    // Deliberately taint dst to prove service never checksums partial read.
    if (len > 0u) {
      dst[0] = 0xeeu;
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
  memset(resp, 0xaa, sizeof(resp));
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_DISABLED, "v1 disabled return");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_DISABLED, KWFEX_THUNK_SVC_V1_OP_CRC32, 0u, "v1 disabled wire");
  check_eq_u32(used, 0u, "v1 disabled used_thunk == 0");
  check_eq_u32(mg.calls, 0u, "v1 disabled does not read guest");

  cfg.enabled = 1u;

  // Null/short resp_cap.
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, NULL, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, "v1 null resp");
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 19u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, "v1 short resp_cap");

  // Null req, truncated, oversized.
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, NULL, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, "v1 null req");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, 0u, 0u, "v1 null req wire");

  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 31u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_TRUNCATED_PACKET, "v1 truncated");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_TRUNCATED_PACKET, 0u, 0u, "v1 truncated wire");

  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 33u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, "v1 oversized");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, 0u, 0u, "v1 oversized wire");

  // Bad magic, bad version, bad request_bytes, bad op, nonzero flags.
  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  req[0] = 'X';
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_MAGIC, "v1 bad magic");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_INVALID_MAGIC, 0u, 0u, "v1 bad magic wire");

  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  put_le16(req + 4, 2u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_VERSION, "v1 bad version");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_INVALID_VERSION, 0u, 0u, "v1 bad version wire");

  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  put_le32(req + 12, 28u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, "v1 bad request_bytes");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, 0u, 0u, "v1 bad request_bytes wire");

  build_v1_req(req, 3u, 0u, mg.base, 0u, 9u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_OP, "v1 bad op");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_INVALID_OP, 0u, 0u, "v1 bad op wire");

  build_v1_req(req, 2u, 1u, mg.base, 1u, 9u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_FLAGS, "v1 nonzero flags");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_INVALID_FLAGS, 2u, 0u, "v1 nonzero flags wire");

  // Hard 1 MiB cap + ADDR_OVERFLOW (no guest read).
  build_v1_req(req, 1u, 0u, mg.base, 0u, KWFEX_THUNK_SVC_V1_MAX_LEN + 1u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, "v1 1MiB+1 rejected");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, 1u, 0u, "v1 1MiB+1 wire");

  build_v1_req(req, 1u, 0u, UINT64_MAX - 3u, 0u, 4u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_ADDR_OVERFLOW, "v1 UINT64_MAX wrap");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_ADDR_OVERFLOW, 1u, 0u, "v1 wrap wire");
  check_eq_u32(mg.calls, 0u, "v1 invalid requests never read guest");

#if !defined(KWFEX_THUNK_HAVE_ZLIB)
  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE, "v1 unavailable no-zlib");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE, 1u, 0u, "v1 unavailable wire");
  check_eq_u32(used, 0u, "v1 unavailable used_thunk == 0");
  check_eq_u32(mg.calls, 0u, "v1 unavailable does not read guest");
#else
  // Exact wire KAT for CRC32 & ADLER32.
  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 crc32 KAT");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 1u, 0xCBF43926u, "v1 crc32 KAT wire");
  check_eq_u32(used, 1u, "v1 crc32 used_thunk == 1");

  build_v1_req(req, 2u, 0u, mg.base, 1u, 9u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 adler32 KAT");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 2u, 0x091E01DEu, "v1 adler32 KAT wire");
  check_eq_u32(used, 1u, "v1 adler32 used_thunk == 1");

  // Exact v1 length==0 rules (no guest read).
  mg.calls = 0u;
  build_v1_req(req, 1u, 0u, 0u, 0xdeadbeefu, 0u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 crc32 null empty");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 1u, 0u, "v1 crc32 null empty == 0");

  build_v1_req(req, 2u, 0u, 0u, 0xdeadbeefu, 0u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 adler32 null empty");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 2u, 1u, "v1 adler32 null empty == 1");

  build_v1_req(req, 1u, 0u, mg.base, 0x12345678u, 0u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 crc32 nonnull empty");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 1u, 0x12345678u, "v1 crc32 nonnull preserves seed");

  build_v1_req(req, 2u, 0u, mg.base, 0x12345678u, 0u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 adler32 nonnull empty");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 2u, 0x12345678u, "v1 adler32 nonnull preserves seed");
  check_eq_u32(mg.calls, 0u, "v1 zero-length never reads guest");

  // length > 0 && guest_buf_addr == 0 goes through guest reader (NOT NULL special case).
  build_v1_req(req, 1u, 0u, 0u, 0u, 4u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, "v1 addr0 len>0 faults via reader");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, 1u, 0u, "v1 addr0 len>0 zero result");
  check_eq_u32(mg.calls, 1u, "v1 addr0 len>0 called reader");
  check_eq_u64(mg.last_addr, 0u, "v1 addr0 passed literally");
  check_eq_u32(used, 0u, "v1 fault used_thunk == 0");

  // Explicit guest fault returns GUEST_FAULT with zero checksum (no partial result).
  mg.fault_after_none = 1;
  build_v1_req(req, 2u, 0u, mg.base, 1u, 9u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, "v1 guest fault");
  check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, 2u, 0u, "v1 guest fault zero result");
  check_eq_u32(used, 0u, "v1 guest fault used_thunk == 0");
  mg.fault_after_none = 0;

  // Missing reader / small scratch.
  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              NULL, NULL, scratch, 64u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, "v1 null reader");
  check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                              mock_reader, &mg, scratch, 8u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, "v1 small scratch");
  check_eq_u32(used, 0u, "v1 small scratch used_thunk == 0");

  // Exact 1 MiB boundary works via scratch buffer.
  uint8_t *big1m = (uint8_t *)malloc(KWFEX_THUNK_SVC_V1_MAX_LEN);
  uint8_t *scr1m = (uint8_t *)malloc(KWFEX_THUNK_SVC_V1_MAX_LEN);
  check_true(big1m != NULL && scr1m != NULL, "malloc 1 MiB");
  if (big1m != NULL && scr1m != NULL) {
    for (uint32_t i = 0u; i < KWFEX_THUNK_SVC_V1_MAX_LEN; ++i) {
      big1m[i] = (uint8_t)((i * 73u + 5u) & 0xffu);
    }
    struct mock_guest mg1m;
    memset(&mg1m, 0, sizeof(mg1m));
    mg1m.data = big1m;
    mg1m.base = UINT64_C(0x7f0000000000);
    mg1m.size = KWFEX_THUNK_SVC_V1_MAX_LEN;
    build_v1_req(req, 1u, 0u, mg1m.base, 0u, KWFEX_THUNK_SVC_V1_MAX_LEN);
    check_eq_u16(kwfex_thunk_checksum_handle_v1(&cfg, req, 32u, resp, 20u,
                                                mock_reader, &mg1m, scr1m, KWFEX_THUNK_SVC_V1_MAX_LEN, &used),
                 KWFEX_THUNK_SVC_V1_STATUS_OK, "v1 exact 1 MiB ok");
    check_v1_resp(resp, KWFEX_THUNK_SVC_V1_STATUS_OK, 1u,
                  (uint32_t)(crc32(0UL, big1m, (uInt)KWFEX_THUNK_SVC_V1_MAX_LEN) & 0xffffffffUL),
                  "v1 exact 1 MiB crc32 wire");
    check_eq_u32(used, 1u, "v1 exact 1 MiB used_thunk == 1");
  }
  free(big1m);
  free(scr1m);
#endif
}

int main(void) {
  const uint8_t kat[] = "123456789";
  const uint64_t kat_len = 9u;
  struct kwfex_thunk_checksum_config cfg;
  struct kwfex_thunk_checksum_request req;
  struct kwfex_thunk_checksum_result res;

  // 1. Default config must be disabled baseline.
  kwfex_thunk_checksum_config_init(&cfg);
  check_eq_u32(cfg.enabled, 0u, "default config disabled");
  check_eq_u64(cfg.max_len, KWFEX_THUNK_DEFAULT_MAX_LEN, "default max_len");

  req.op = KWFEX_THUNK_OP_CRC32;
  req.seed = 0u;
  req.offset = 0u;
  req.len = kat_len;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_ERR_DISABLED, "disabled status");
  check_eq_u32(res.used_thunk, 0u, "disabled used_thunk == 0");
  check_eq_u64(res.bytes_processed, 0u, "disabled bytes_processed == 0");

  // 2. Argument & null guards.
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, NULL),
               KWFEX_THUNK_SVC_ERR_BAD_ARG, "null out");
  check_eq_i32(kwfex_thunk_checksum_exec(NULL, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_ERR_DISABLED, "null cfg -> disabled");
  check_eq_u32(res.used_thunk, 0u, "null cfg used_thunk == 0");

  cfg.enabled = 1u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, NULL, kat, kat_len, &res),
               KWFEX_THUNK_SVC_ERR_BAD_ARG, "null req");
  check_eq_u32(res.used_thunk, 0u, "null req used_thunk == 0");

  req.op = 99u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_ERR_UNSUPPORTED_OP, "unsupported op");
  check_eq_u32(res.used_thunk, 0u, "unsupported op used_thunk == 0");

  req.op = KWFEX_THUNK_OP_CRC32;
  req.offset = 0u;
  req.len = 4u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, NULL, 4u, &res),
               KWFEX_THUNK_SVC_ERR_BAD_ARG, "null buf with len > 0");
  check_eq_u32(res.used_thunk, 0u, "null buf used_thunk == 0");

  // 3. Width-independent overflow & bounds checks.
  check_eq_i32(kwfex_thunk_checksum_validate_range(16u, UINT64_MAX, 1u, 64u),
               KWFEX_THUNK_SVC_ERR_OUT_OF_BOUNDS, "offset+len wraparound");
  check_eq_i32(kwfex_thunk_checksum_validate_range(16u, 17u, 0u, 64u),
               KWFEX_THUNK_SVC_ERR_OUT_OF_BOUNDS, "offset past end");
  check_eq_i32(kwfex_thunk_checksum_validate_range(16u, 16u, 1u, 64u),
               KWFEX_THUNK_SVC_ERR_OUT_OF_BOUNDS, "len past end at boundary");
  check_eq_i32(kwfex_thunk_checksum_validate_range(16u, 3u, 14u, 64u),
               KWFEX_THUNK_SVC_ERR_OUT_OF_BOUNDS, "offset+len past end");
  check_eq_i32(kwfex_thunk_checksum_validate_range(100u, 0u, 65u, 64u),
               KWFEX_THUNK_SVC_ERR_TOO_LARGE, "len > max_len");
  check_eq_i32(kwfex_thunk_checksum_validate_range(100u, 10u, 64u, 64u),
               KWFEX_THUNK_SVC_OK, "len == max_len inside bounds");

  req.op = KWFEX_THUNK_OP_ADLER32;
  req.seed = 1u;
  req.offset = UINT64_MAX;
  req.len = 2u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_ERR_OUT_OF_BOUNDS, "exec wraparound");
  check_eq_u32(res.used_thunk, 0u, "exec wraparound used_thunk == 0");

  // 4. v1 wire packet adapter tests (all status codes, byte layouts, bounds).
  run_v1_tests();

#if !defined(KWFEX_THUNK_HAVE_ZLIB)
  check_true(kwfex_thunk_checksum_zlib_version() == NULL, "no zlib version when unavailable");
  check_eq_i32(kwfex_thunk_checksum_check_zlib_version("1.3.1"), 0, "version check false when unavailable");
  req.op = KWFEX_THUNK_OP_CRC32;
  req.seed = 0u;
  req.offset = 0u;
  req.len = kat_len;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_ERR_UNAVAILABLE, "unavailable without zlib");
  check_eq_u32(res.used_thunk, 0u, "unavailable used_thunk == 0");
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

  // 5. Known-answer vectors.
  req.op = KWFEX_THUNK_OP_CRC32;
  req.seed = 0u;
  req.offset = 0u;
  req.len = kat_len;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_OK, "crc32 KAT ok");
  check_eq_u32(res.value, 0xCBF43926u, "crc32 KAT value");
  check_eq_u64(res.bytes_processed, kat_len, "crc32 KAT bytes");
  check_eq_u32(res.used_thunk, 1u, "crc32 KAT used_thunk");

  req.op = KWFEX_THUNK_OP_ADLER32;
  req.seed = 1u;
  req.offset = 0u;
  req.len = kat_len;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_OK, "adler32 KAT ok");
  check_eq_u32(res.value, 0x091E01DEu, "adler32 KAT value");
  check_eq_u64(res.bytes_processed, kat_len, "adler32 KAT bytes");
  check_eq_u32(res.used_thunk, 1u, "adler32 KAT used_thunk");

  // 6. Empty buffer semantics (NULL vs non-NULL).
  req.op = KWFEX_THUNK_OP_CRC32;
  req.seed = 0x12345678u;
  req.offset = 0u;
  req.len = 0u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, NULL, 0u, &res),
               KWFEX_THUNK_SVC_OK, "crc32 null empty ok");
  check_eq_u32(res.value, 0u, "crc32 null empty == 0");
  check_eq_u32(res.used_thunk, 1u, "crc32 null empty used_thunk");
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_OK, "crc32 nonnull empty ok");
  check_eq_u32(res.value, 0x12345678u, "crc32 nonnull empty preserves seed");

  req.op = KWFEX_THUNK_OP_ADLER32;
  req.seed = 0x12345678u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, NULL, 0u, &res),
               KWFEX_THUNK_SVC_OK, "adler32 null empty ok");
  check_eq_u32(res.value, 1u, "adler32 null empty == 1");
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_OK, "adler32 nonnull empty ok");
  check_eq_u32(res.value, 0x12345678u, "adler32 nonnull empty preserves seed");

  // 7. Sub-slice offset + len and streaming equivalence.
  const uint8_t wrapped[] = "xx123456789yy";
  req.op = KWFEX_THUNK_OP_CRC32;
  req.seed = 0u;
  req.offset = 2u;
  req.len = 9u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, wrapped, 13u, &res),
               KWFEX_THUNK_SVC_OK, "crc32 slice ok");
  check_eq_u32(res.value, 0xCBF43926u, "crc32 slice value");

  req.op = KWFEX_THUNK_OP_CRC32;
  req.seed = 0u;
  req.offset = 0u;
  req.len = 4u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_OK, "crc32 part1 ok");
  req.seed = res.value;
  req.offset = 4u;
  req.len = 5u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_OK, "crc32 part2 ok");
  check_eq_u32(res.value, 0xCBF43926u, "crc32 streaming == KAT");

  req.op = KWFEX_THUNK_OP_ADLER32;
  req.seed = 1u;
  req.offset = 0u;
  req.len = 4u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_OK, "adler32 part1 ok");
  req.seed = res.value;
  req.offset = 4u;
  req.len = 5u;
  check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, kat, kat_len, &res),
               KWFEX_THUNK_SVC_OK, "adler32 part2 ok");
  check_eq_u32(res.value, 0x091E01DEu, "adler32 streaming == KAT");

  // 8. Cross-check against zlib across edge sizes + max_len boundary.
  const size_t sizes[] = {0u, 1u, 7u, 16u, 63u, 64u, 4095u, 4096u, 4097u, 65536u};
  uint8_t *big = (uint8_t *)malloc(65536u);
  check_true(big != NULL, "malloc 64 KiB");
  if (big != NULL) {
    for (size_t i = 0; i < 65536u; ++i) {
      big[i] = (uint8_t)((i * 131u + 17u) & 0xffu);
    }
    for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); ++si) {
      const size_t n = sizes[si];
      req.op = KWFEX_THUNK_OP_CRC32;
      req.seed = 0u;
      req.offset = 0u;
      req.len = (uint64_t)n;
      check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, big, 65536u, &res),
                   KWFEX_THUNK_SVC_OK, "big crc32 ok");
      check_eq_u32(res.value, (uint32_t)(crc32(0UL, big, (uInt)n) & 0xffffffffUL),
                   "big crc32 matches zlib");
      check_eq_u64(res.bytes_processed, (uint64_t)n, "big crc32 bytes");
      check_eq_u32(res.used_thunk, 1u, "big crc32 used_thunk");

      req.op = KWFEX_THUNK_OP_ADLER32;
      req.seed = 1u;
      check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, big, 65536u, &res),
                   KWFEX_THUNK_SVC_OK, "big adler32 ok");
      check_eq_u32(res.value, (uint32_t)(adler32(1UL, big, (uInt)n) & 0xffffffffUL),
                   "big adler32 matches zlib");
    }

    cfg.max_len = 4096u;
    req.op = KWFEX_THUNK_OP_CRC32;
    req.seed = 0u;
    req.offset = 100u;
    req.len = 4096u;
    check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, big, 65536u, &res),
                 KWFEX_THUNK_SVC_OK, "exact max_len ok");
    check_eq_u32(res.used_thunk, 1u, "exact max_len used_thunk");
    req.len = 4097u;
    check_eq_i32(kwfex_thunk_checksum_exec(&cfg, &req, big, 65536u, &res),
                 KWFEX_THUNK_SVC_ERR_TOO_LARGE, "max_len+1 rejected");
    check_eq_u32(res.used_thunk, 0u, "max_len+1 used_thunk == 0");
    free(big);
  }

  printf("thunk/service test (zlib %s): %s (%d failures)\n",
         zlibVersion(), g_failures == 0 ? "PASS" : "FAIL", g_failures);
  return g_failures == 0 ? 0 : 1;
#endif
}

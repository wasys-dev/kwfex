// SPDX-License-Identifier: MIT
// Parity & isolation test suite: borrow/consume (zero copy) vs copy control.
#include "checksum_service.h"
#include "checksum_service_v1.h"
#include "checksum_service_v1_borrow.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(KWFEX_THUNK_HAVE_ZLIB)
#include <zlib.h>
#endif

static int g_failures = 0;

#if defined(KWFEX_THUNK_HAVE_ZLIB)
static void check_true(int cond, const char *msg) {
  if (!cond) {
    fprintf(stderr, "FAIL: %s\n", msg);
    ++g_failures;
  }
}
#endif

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

#if defined(KWFEX_THUNK_HAVE_ZLIB)
static void check_eq_u64(uint64_t got, uint64_t want, const char *msg) {
  if (got != want) {
    fprintf(stderr, "FAIL: %s (got=%llu want=%llu)\n",
            msg, (unsigned long long)got, (unsigned long long)want);
    ++g_failures;
  }
}
#endif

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

static void check_resp_exact(const uint8_t resp[20],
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

enum fault_mode {
  FM_NONE = 0,
  FM_FAIL_BEFORE_CONSUME = 1,
  FM_FAIL_AFTER_CONSUME = 2,
  FM_SKIP_CONSUME = 3,
  FM_DOUBLE_CONSUME = 4,
  FM_SHORT_LEN = 5,
  FM_NULL_SPAN = 6,
};

struct mock_guest {
  const uint8_t *data;
  uint64_t base;
  uint64_t size;
  uint32_t fail_on_call;
  enum fault_mode mode;
  uint32_t calls;
  uint32_t max_len_seen;
  uint32_t page_crossings;
  uint64_t last_addr;
  uint64_t bytes_copied;
  uint64_t bytes_borrowed;
};

#if defined(KWFEX_THUNK_HAVE_ZLIB)
static int copy_reader(void *ctx, uint64_t guest_addr, uint32_t len, uint8_t *dst) {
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
  g->bytes_copied += (uint64_t)len;
  return 0;
}
#endif

static int borrow_provider(void *ctx,
                           uint64_t guest_addr,
                           uint32_t len,
                           kwfex_thunk_span_consume_fn consume,
                           void *consume_ctx) {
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
    if (g->mode == FM_FAIL_BEFORE_CONSUME) {
      return -1;
    }
    if (g->mode == FM_SKIP_CONSUME) {
      return 0;
    }
    if (g->mode == FM_NULL_SPAN) {
      return consume(consume_ctx, NULL, len);
    }
  }
  if (guest_addr < g->base) {
    return -1;
  }
  const uint64_t off = guest_addr - g->base;
  if (off > g->size || (uint64_t)len > g->size - off) {
    return -1;
  }
  const uint8_t *ro_slice = g->data + off;
  if (g->fail_on_call != 0u && g->calls == g->fail_on_call) {
    if (g->mode == FM_SHORT_LEN) {
      return consume(consume_ctx, ro_slice, len > 0u ? len - 1u : 0u);
    }
    if (g->mode == FM_DOUBLE_CONSUME) {
      (void)consume(consume_ctx, ro_slice, len);
      (void)consume(consume_ctx, ro_slice, len);
      return 0;
    }
    if (g->mode == FM_FAIL_AFTER_CONSUME) {
      (void)consume(consume_ctx, ro_slice, len);
      return -1;
    }
  }
  // Zero memcpy: pass transient read-only slice directly to consume.
  const int rc = consume(consume_ctx, ro_slice, len);
  if (rc == 0) {
    g->bytes_borrowed += (uint64_t)len;
  }
  return rc;
}

static void run_guards(void) {
  const uint8_t kat[] = "123456789";
  uint8_t req[36];
  uint8_t resp[20];
  uint32_t used = 99u;
  struct kwfex_thunk_checksum_config cfg;
  struct mock_guest mg;
  memset(&mg, 0, sizeof(mg));
  mg.data = kat;
  mg.base = UINT64_C(0x40001000);
  mg.size = 9u;

  kwfex_thunk_checksum_config_init(&cfg);
  build_v1_req(req, KWFEX_THUNK_SVC_V1_OP_CRC32, 0u, mg.base, 0u, 9u);

  check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(&cfg, req, 32u, resp, 20u,
                                                     borrow_provider, &mg, 4096u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_DISABLED, "borrow disabled");
  check_resp_exact(resp, KWFEX_THUNK_SVC_V1_STATUS_DISABLED, 1u, 0u, "borrow disabled wire");
  check_eq_u32(used, 0u, "borrow disabled used == 0");
  check_eq_u32(mg.calls, 0u, "borrow disabled zero calls");

  cfg.enabled = 1u;
  check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(&cfg, req, 32u, NULL, 20u,
                                                     borrow_provider, &mg, 4096u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, "borrow null resp");
  check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(&cfg, req, 32u, resp, 19u,
                                                     borrow_provider, &mg, 4096u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, "borrow short resp");
  check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(&cfg, NULL, 32u, resp, 20u,
                                                     borrow_provider, &mg, 4096u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_ARGUMENT, "borrow null req");
  check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(&cfg, req, 31u, resp, 20u,
                                                     borrow_provider, &mg, 4096u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_TRUNCATED_PACKET, "borrow truncated");
  check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(&cfg, req, 33u, resp, 20u,
                                                     borrow_provider, &mg, 4096u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_INVALID_PACKET_SIZE, "borrow oversized");

  build_v1_req(req, 1u, 0u, mg.base, 0u, KWFEX_THUNK_SVC_V1_MAX_LEN + 1u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(&cfg, req, 32u, resp, 20u,
                                                     borrow_provider, &mg, 4096u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED, "borrow 1MiB+1");
  build_v1_req(req, 1u, 0u, UINT64_MAX - 3u, 0u, 4u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(&cfg, req, 32u, resp, 20u,
                                                     borrow_provider, &mg, 4096u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_ADDR_OVERFLOW, "borrow addr overflow");
  check_eq_u32(mg.calls, 0u, "borrow invalid reqs never borrow");

#if !defined(KWFEX_THUNK_HAVE_ZLIB)
  build_v1_req(req, 1u, 0u, mg.base, 0u, 9u);
  check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(&cfg, req, 32u, resp, 20u,
                                                     borrow_provider, &mg, 4096u, &used),
               KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE, "borrow no-zlib unavailable");
  check_resp_exact(resp, KWFEX_THUNK_SVC_V1_STATUS_UNAVAILABLE, 1u, 0u, "borrow no-zlib wire");
  check_eq_u32(used, 0u, "borrow no-zlib used == 0");
  check_eq_u32(mg.calls, 0u, "borrow no-zlib zero calls");
#endif
}

#if defined(KWFEX_THUNK_HAVE_ZLIB)
static void run_parity_and_fault_tests(void) {
  struct kwfex_thunk_checksum_config cfg;
  kwfex_thunk_checksum_config_init(&cfg);
  cfg.enabled = 1u;

  uint8_t *buf = (uint8_t *)malloc(KWFEX_THUNK_SVC_V1_MAX_LEN);
  check_true(buf != NULL, "malloc 1 MiB");
  if (buf == NULL) {
    return;
  }
  for (uint32_t i = 0u; i < KWFEX_THUNK_SVC_V1_MAX_LEN; ++i) {
    buf[i] = (uint8_t)((i * 197u + 0x5du) & 0xffu);
  }

  uint8_t req[32];
  uint8_t resp_copy[20];
  uint8_t resp_borrow[20];
  uint8_t chunk_buf[KWFEX_THUNK_SVC_PAGE_BYTES];
  uint32_t used_copy = 0u, used_borrow = 0u;
  uint64_t total_borrow_bytes_copied = 0u;
  uint64_t total_borrow_bytes_borrowed = 0u;
  uint64_t total_copy_bytes_copied = 0u;

  // 1. Desktop #50 probe geometry: va = page_base + 4089, len = 4097, caps = 1024, 17, 1, 4096, 0 (default 4096)
  static const uint32_t caps[] = { 1024u, 17u, 1u, 4096u, 0u };
  const uint64_t probe_base = UINT64_C(0x50000000) + 4089u;
  const uint32_t probe_len = 4097u;
  for (size_t ci = 0u; ci < sizeof(caps) / sizeof(caps[0]); ++ci) {
    const uint32_t cap = caps[ci];
    const uint32_t copy_cap = (cap == 0u) ? 4096u : cap;
    for (uint32_t op = 1u; op <= 2u; ++op) {
      const uint32_t seed = (op == 1u) ? 0x13579bdfu : 0x1234ffffu;
      struct mock_guest mc, mb;
      memset(&mc, 0, sizeof(mc));
      memset(&mb, 0, sizeof(mb));
      mc.data = buf; mc.base = probe_base; mc.size = probe_len;
      mb.data = buf; mb.base = probe_base; mb.size = probe_len;

      build_v1_req(req, (uint16_t)op, 0u, probe_base, seed, probe_len);
      const uint16_t sc = kwfex_thunk_checksum_handle_v1_paged(
          &cfg, req, 32u, resp_copy, 20u, copy_reader, &mc, chunk_buf, copy_cap, &used_copy);
      const uint16_t sb = kwfex_thunk_checksum_handle_v1_borrow(
          &cfg, req, 32u, resp_borrow, 20u, borrow_provider, &mb, cap, &used_borrow);
      check_eq_u16(sc, KWFEX_THUNK_SVC_V1_STATUS_OK, "probe copy ok");
      check_eq_u16(sb, KWFEX_THUNK_SVC_V1_STATUS_OK, "probe borrow ok");
      check_true(memcmp(resp_copy, resp_borrow, 20u) == 0, "probe borrow == copy wire bytes");
      check_eq_u32(used_copy, 1u, "probe copy used");
      check_eq_u32(used_borrow, 1u, "probe borrow used");
      check_eq_u32(mb.calls, mc.calls, "probe call count parity");
      check_eq_u32(mb.page_crossings, 0u, "probe borrow zero page crossings");
      check_true(mb.max_len_seen <= copy_cap, "probe borrow max_len <= cap");
      check_eq_u64(mb.bytes_copied, 0u, "probe borrow bytes_copied == 0");
      check_eq_u64(mb.bytes_borrowed, (uint64_t)probe_len, "probe borrow bytes_borrowed == len");
      total_copy_bytes_copied += mc.bytes_copied;
      total_borrow_bytes_copied += mb.bytes_copied;
      total_borrow_bytes_borrowed += mb.bytes_borrowed;
    }
  }

  // 2. Full 1 MiB crossing: va = 4095, len = 1,048,576 (cap = 1024, 4096, and >4096 clamp 8192).
  static const uint32_t big_caps[] = { 1024u, 4096u, 8192u };
  for (size_t ci = 0u; ci < sizeof(big_caps) / sizeof(big_caps[0]); ++ci) {
    const uint32_t cap = big_caps[ci];
    const uint32_t eff = cap > 4096u ? 4096u : cap;
    for (uint32_t op = 1u; op <= 2u; ++op) {
      const uint32_t seed = (op == 1u) ? 0u : 0xffffffffu;
      struct mock_guest mc, mb;
      memset(&mc, 0, sizeof(mc));
      memset(&mb, 0, sizeof(mb));
      mc.data = buf; mc.base = UINT64_C(4095); mc.size = KWFEX_THUNK_SVC_V1_MAX_LEN;
      mb.data = buf; mb.base = UINT64_C(4095); mb.size = KWFEX_THUNK_SVC_V1_MAX_LEN;

      build_v1_req(req, (uint16_t)op, 0u, UINT64_C(4095), seed, KWFEX_THUNK_SVC_V1_MAX_LEN);
      const uint16_t sc = kwfex_thunk_checksum_handle_v1_paged(
          &cfg, req, 32u, resp_copy, 20u, copy_reader, &mc, chunk_buf, eff, &used_copy);
      const uint16_t sb = kwfex_thunk_checksum_handle_v1_borrow(
          &cfg, req, 32u, resp_borrow, 20u, borrow_provider, &mb, cap, &used_borrow);
      check_eq_u16(sc, KWFEX_THUNK_SVC_V1_STATUS_OK, "1MiB copy ok");
      check_eq_u16(sb, KWFEX_THUNK_SVC_V1_STATUS_OK, "1MiB borrow ok");
      check_true(memcmp(resp_copy, resp_borrow, 20u) == 0, "1MiB borrow == copy wire bytes");
      check_eq_u32(mb.calls, eff == 1024u ? 1025u : 257u, "1MiB borrow exact call count");
      check_eq_u32(mb.page_crossings, 0u, "1MiB borrow zero page crossings");
      check_eq_u64(mb.bytes_copied, 0u, "1MiB borrow bytes_copied == 0");
      check_eq_u64(mb.bytes_borrowed, (uint64_t)KWFEX_THUNK_SVC_V1_MAX_LEN, "1MiB borrowed exact");
      total_copy_bytes_copied += mc.bytes_copied;
      total_borrow_bytes_copied += mb.bytes_copied;
      total_borrow_bytes_borrowed += mb.bytes_borrowed;
    }
  }

  // 3. Non-canonical ADLER32 & CRC32 len == 0 non-NULL/NULL seeds -> 0 borrow calls!
  static const uint32_t nc_seeds[] = { 0u, 1u, 0x0000fff1u, 0xfff10000u, 0xffffffffu, 0x1234ffffu };
  for (size_t i = 0u; i < sizeof(nc_seeds) / sizeof(nc_seeds[0]); ++i) {
    for (uint32_t op = 1u; op <= 2u; ++op) {
      for (int nn = 0; nn <= 1; ++nn) {
        const uint64_t ga = nn ? UINT64_C(0x50001000) : UINT64_C(0);
        struct mock_guest mc, mb;
        memset(&mc, 0, sizeof(mc));
        memset(&mb, 0, sizeof(mb));
        build_v1_req(req, (uint16_t)op, 0u, ga, nc_seeds[i], 0u);
        const uint16_t sc = kwfex_thunk_checksum_handle_v1_paged(
            &cfg, req, 32u, resp_copy, 20u, copy_reader, &mc, chunk_buf, 1024u, &used_copy);
        const uint16_t sb = kwfex_thunk_checksum_handle_v1_borrow(
            &cfg, req, 32u, resp_borrow, 20u, borrow_provider, &mb, 1024u, &used_borrow);
        check_eq_u16(sc, KWFEX_THUNK_SVC_V1_STATUS_OK, "empty copy ok");
        check_eq_u16(sb, KWFEX_THUNK_SVC_V1_STATUS_OK, "empty borrow ok");
        check_true(memcmp(resp_copy, resp_borrow, 20u) == 0, "empty borrow == copy");
        check_eq_u32(mb.calls, 0u, "empty borrow zero calls");
        check_eq_u32(used_borrow, 1u, "empty borrow used == 1");
      }
    }
  }

  // 4. All fault & contract-violation modes: immediate discard, GUEST_FAULT(7), result=0, used=0, then clean retry!
  static const enum fault_mode modes[] = {
    FM_FAIL_BEFORE_CONSUME,
    FM_FAIL_AFTER_CONSUME,
    FM_SKIP_CONSUME,
    FM_DOUBLE_CONSUME,
    FM_SHORT_LEN,
    FM_NULL_SPAN,
  };
  for (size_t mi = 0u; mi < sizeof(modes) / sizeof(modes[0]); ++mi) {
    struct mock_guest mf;
    memset(&mf, 0, sizeof(mf));
    mf.data = buf;
    mf.base = UINT64_C(0x60000000);
    mf.size = 4096u;
    mf.fail_on_call = 2u;
    mf.mode = modes[mi];
    build_v1_req(req, KWFEX_THUNK_SVC_V1_OP_CRC32, 0u, mf.base, 0xabcdu, 4096u);
    check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(
                     &cfg, req, 32u, resp_borrow, 20u, borrow_provider, &mf, 1024u, &used_borrow),
                 KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, "borrow fault mode -> GUEST_FAULT");
    check_resp_exact(resp_borrow, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, 1u, 0u, "borrow fault zero result");
    check_eq_u32(used_borrow, 0u, "borrow fault used == 0");
    check_eq_u32(mf.calls, 2u, "borrow fault stopped on chunk 2");
    check_eq_u64(mf.bytes_copied, 0u, "borrow fault bytes_copied == 0");
  }

  // Retry succeeds cleanly with identical digest after fault.
  {
    struct mock_guest mc, mr;
    memset(&mc, 0, sizeof(mc));
    memset(&mr, 0, sizeof(mr));
    mc.data = buf; mc.base = UINT64_C(0x60000000); mc.size = 4096u;
    mr.data = buf; mr.base = UINT64_C(0x60000000); mr.size = 4096u;
    build_v1_req(req, KWFEX_THUNK_SVC_V1_OP_CRC32, 0u, mc.base, 0xabcdu, 4096u);
    check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(
                     &cfg, req, 32u, resp_copy, 20u, copy_reader, &mc, chunk_buf, 1024u, &used_copy),
                 KWFEX_THUNK_SVC_V1_STATUS_OK, "retry copy ok");
    check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(
                     &cfg, req, 32u, resp_borrow, 20u, borrow_provider, &mr, 1024u, &used_borrow),
                 KWFEX_THUNK_SVC_V1_STATUS_OK, "retry borrow ok");
    check_true(memcmp(resp_copy, resp_borrow, 20u) == 0, "retry borrow == copy");
    check_eq_u64(mr.bytes_copied, 0u, "retry borrow bytes_copied == 0");
    total_copy_bytes_copied += mc.bytes_copied;
    total_borrow_bytes_copied += mr.bytes_copied;
    total_borrow_bytes_borrowed += mr.bytes_borrowed;
  }

  printf("BORROW_PARITY copy_control_bytes_copied=%llu borrow_bytes_copied=%llu borrow_bytes_consumed=%llu\n",
         (unsigned long long)total_copy_bytes_copied,
         (unsigned long long)total_borrow_bytes_copied,
         (unsigned long long)total_borrow_bytes_borrowed);
  free(buf);
}
#endif

int main(void) {
  run_guards();
#if defined(KWFEX_THUNK_HAVE_ZLIB)
  run_parity_and_fault_tests();
#endif
  if (g_failures != 0) {
    fprintf(stderr, "FAIL: %d borrow test assertion(s) failed\n", g_failures);
    return 1;
  }
  printf("PASS: thunk-service borrow/consume checks (%s)\n",
#if defined(KWFEX_THUNK_HAVE_ZLIB)
         "WITH_ZLIB=1"
#else
         "WITH_ZLIB=0"
#endif
  );
  return 0;
}

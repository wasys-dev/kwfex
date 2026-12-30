// SPDX-License-Identifier: MIT
// Joint C2 (kwfex_guest_memory_v1 @ 875950b7) + Z2 (handle_v1_borrow) +
// pinned zlib 1.3.1 (-DZ_SOLO -DZ_PREFIX -DZ_U4=unsigned -fno-strict-aliasing)
// zero-copy integration test.
#include "checksum_service.h"
#include "checksum_service_v1.h"
#include "checksum_service_v1_borrow.h"
#include "kwfex_guest_memory_v1.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(KWFEX_THUNK_HAVE_ZLIB)
#include <zlib.h>
#if defined(Z_SOLO) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(z_crc_t) == 4, "Wasm zlib requires a 32-bit CRC word");
#endif
#endif

static int g_failures = 0;

static void check_true(int cond, const char *msg) {
  if (!cond) {
    fprintf(stderr, "FAIL: %s\n", msg);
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
    fprintf(stderr, "FAIL: %s (got=0x%llx want=0x%llx)\n",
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

#define PAGE_FLAG_PRESENT 1u
#define PAGE_FLAG_READABLE 2u
#define PAGE_FLAG_USER 4u

#define MAX_SIM_PAGES 260u

struct sim_page_table {
  const uint8_t *backing;
  uint64_t base_va;
  uint64_t total_size;
  uint32_t page_flags[MAX_SIM_PAGES];
  uint32_t page_count;
  uint32_t resolve_calls;
  uint32_t read_calls;
  uint32_t page_crossings;
  uint64_t bytes_copied;
  uint64_t bytes_borrowed;
  uint64_t fault_addr;
  uint32_t fault_access;
};

static int sim_lookup(struct sim_page_table *pt,
                      uint64_t guest_addr,
                      uint32_t length,
                      const uint8_t **out_ptr) {
  if (length > 0u && ((guest_addr & UINT64_C(4095)) + (uint64_t)length) > UINT64_C(4096)) {
    ++pt->page_crossings;
    return -1;
  }
  if (guest_addr < pt->base_va) {
    return -1;
  }
  const uint64_t off = guest_addr - pt->base_va;
  if (off > pt->total_size || (uint64_t)length > pt->total_size - off) {
    return -1;
  }
  const uint64_t page_idx = off / UINT64_C(4096);
  // Check exact page flags for the guest virtual page containing guest_addr.
  const uint64_t base_page = pt->base_va >> 12;
  const uint64_t cur_page = guest_addr >> 12;
  if (cur_page < base_page) {
    return -1;
  }
  const uint64_t slot = cur_page - base_page;
  if (slot >= pt->page_count) {
    return -1;
  }
  const uint32_t need = PAGE_FLAG_PRESENT | PAGE_FLAG_READABLE | PAGE_FLAG_USER;
  if ((pt->page_flags[slot] & need) != need) {
    return -1;
  }
  (void)page_idx;
  *out_ptr = pt->backing + off;
  return 0;
}

static int sim_resolve_readonly(void *resolver_ctx,
                                uint64_t guest_addr,
                                uint32_t length,
                                const uint8_t **host_span) {
  struct sim_page_table *pt = (struct sim_page_table *)resolver_ctx;
  ++pt->resolve_calls;
  const uint8_t *ptr = NULL;
  if (sim_lookup(pt, guest_addr, length, &ptr) != 0) {
    // Must leave CPU fault bookkeeping (fault_addr / fault_access) untouched.
    return -1;
  }
  *host_span = ptr;
  pt->bytes_borrowed += (uint64_t)length;
  return 0;
}

static int sim_copy_read_span(void *ctx,
                              uint64_t guest_addr,
                              uint32_t length,
                              uint8_t *dst) {
  struct sim_page_table *pt = (struct sim_page_table *)ctx;
  ++pt->read_calls;
  const uint8_t *ptr = NULL;
  if (sim_lookup(pt, guest_addr, length, &ptr) != 0) {
    return -1;
  }
  memcpy(dst, ptr, length);
  pt->bytes_copied += (uint64_t)length;
  return 0;
}

static void init_pt(struct sim_page_table *pt,
                    const uint8_t *buf,
                    uint64_t base_va,
                    uint64_t size) {
  memset(pt, 0, sizeof(*pt));
  pt->backing = buf;
  pt->base_va = base_va;
  pt->total_size = size;
  const uint64_t first_page = base_va >> 12;
  const uint64_t last_page = (size == 0u) ? first_page : ((base_va + size - 1u) >> 12);
  pt->page_count = (uint32_t)(last_page - first_page + 1u);
  check_true(pt->page_count <= MAX_SIM_PAGES, "sim_page_table fits MAX_SIM_PAGES");
  for (uint32_t i = 0u; i < pt->page_count; ++i) {
    pt->page_flags[i] = PAGE_FLAG_PRESENT | PAGE_FLAG_READABLE | PAGE_FLAG_USER;
  }
  pt->fault_addr = UINT64_C(0xdeadbeefcafebabe);
  pt->fault_access = 0x55aau;
}

static void check_fault_bookkeeping(const struct sim_page_table *pt, const char *label) {
  check_eq_u64(pt->fault_addr, UINT64_C(0xdeadbeefcafebabe), label);
  check_eq_u32(pt->fault_access, 0x55aau, label);
}

int main(void) {
  struct kwfex_thunk_checksum_config cfg;
  kwfex_thunk_checksum_config_init(&cfg);
  cfg.enabled = 1u;

  uint8_t *buf = (uint8_t *)malloc(KWFEX_THUNK_SVC_V1_MAX_LEN);
  check_true(buf != NULL, "malloc 1 MiB");
  if (buf == NULL) {
    return 1;
  }
  for (uint32_t i = 0u; i < KWFEX_THUNK_SVC_V1_MAX_LEN; ++i) {
    buf[i] = (uint8_t)((i * 197u + 0x5du) & 0xffu);
  }

  uint8_t req[32];
  uint8_t resp_copy[20];
  uint8_t resp_borrow[20];
  uint8_t chunk_buf[KWFEX_THUNK_SVC_PAGE_BYTES];
  uint32_t used_copy = 0u, used_borrow = 0u;
  uint64_t total_copy_bytes = 0u;
  uint64_t total_borrow_copied = 0u;
  uint64_t total_borrow_consumed = 0u;

  // 1. Desktop #50 geometry: va = 0x50000000 + 4089, len = 4097, caps = 1024, 17, 1, 4096, 0.
  static const uint32_t probe_caps[] = { 1024u, 17u, 1u, 4096u, 0u };
  for (size_t ci = 0u; ci < sizeof(probe_caps) / sizeof(probe_caps[0]); ++ci) {
    const uint32_t cap = probe_caps[ci];
    const uint32_t copy_cap = (cap == 0u) ? 4096u : cap;
    for (uint32_t op = 1u; op <= 2u; ++op) {
      const uint32_t seed = (op == 1u) ? 0x13579bdfu : 0x1234ffffu;
      struct sim_page_table ptc, ptb;
      init_pt(&ptc, buf, UINT64_C(0x50000000) + 4089u, 4097u);
      init_pt(&ptb, buf, UINT64_C(0x50000000) + 4089u, 4097u);
      struct kwfex_guest_span_reader_v1 reader = { &ptc, sim_copy_read_span };
      struct kwfex_guest_borrow_context_v1 bctx = { &ptb, sim_resolve_readonly, 0u };
      build_v1_req(req, (uint16_t)op, 0u, UINT64_C(0x50000000) + 4089u, seed, 4097u);

      check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(
                       &cfg, req, 32u, resp_copy, 20u,
                       kwfex_guest_read_span_adapter_v1, &reader,
                       chunk_buf, copy_cap, &used_copy),
                   KWFEX_THUNK_SVC_V1_STATUS_OK, "c2+z2 probe copy ok");
      check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(
                       &cfg, req, 32u, resp_borrow, 20u,
                       kwfex_guest_borrow_span_v1, &bctx,
                       cap, &used_borrow),
                   KWFEX_THUNK_SVC_V1_STATUS_OK, "c2+z2 probe borrow ok");
      check_true(memcmp(resp_copy, resp_borrow, 20u) == 0, "c2+z2 probe wire match");
      check_eq_u32(used_copy, 1u, "c2+z2 probe copy used");
      check_eq_u32(used_borrow, 1u, "c2+z2 probe borrow used");
      check_eq_u32(ptb.resolve_calls, ptc.read_calls, "c2+z2 probe call parity");
      check_eq_u32(ptb.page_crossings, 0u, "c2+z2 probe zero crossings");
      check_eq_u64(ptb.bytes_copied, 0u, "c2+z2 probe zero copy");
      check_eq_u64(ptb.bytes_borrowed, 4097u, "c2+z2 probe borrowed len");
      check_fault_bookkeeping(&ptb, "c2+z2 probe fault state untouched");
      total_copy_bytes += ptc.bytes_copied;
      total_borrow_copied += ptb.bytes_copied;
      total_borrow_consumed += ptb.bytes_borrowed;
    }
  }

  // 2. 64 KiB (#53 benchmark size) + full 1 MiB (va=4095, len=1048576).
  static const struct {
    uint64_t va;
    uint32_t len;
    uint32_t cap;
    uint32_t want_calls;
  } spans[] = {
    { UINT64_C(0x40000000), 65536u, 4096u, 16u },
    { UINT64_C(0x40000000) + 13u, 65536u, 1024u, 65u },
    { UINT64_C(4095), KWFEX_THUNK_SVC_V1_MAX_LEN, 1024u, 1025u },
    { UINT64_C(4095), KWFEX_THUNK_SVC_V1_MAX_LEN, 4096u, 257u },
  };
  for (size_t si = 0u; si < sizeof(spans) / sizeof(spans[0]); ++si) {
    for (uint32_t op = 1u; op <= 2u; ++op) {
      const uint32_t seed = (op == 1u) ? 0u : 0xffffffffu;
      struct sim_page_table ptc, ptb;
      init_pt(&ptc, buf, spans[si].va, spans[si].len);
      init_pt(&ptb, buf, spans[si].va, spans[si].len);
      struct kwfex_guest_span_reader_v1 reader = { &ptc, sim_copy_read_span };
      struct kwfex_guest_borrow_context_v1 bctx = { &ptb, sim_resolve_readonly, 0u };
      build_v1_req(req, (uint16_t)op, 0u, spans[si].va, seed, spans[si].len);

      check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(
                       &cfg, req, 32u, resp_copy, 20u,
                       kwfex_guest_read_span_adapter_v1, &reader,
                       chunk_buf, spans[si].cap, &used_copy),
                   KWFEX_THUNK_SVC_V1_STATUS_OK, "c2+z2 span copy ok");
      check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(
                       &cfg, req, 32u, resp_borrow, 20u,
                       kwfex_guest_borrow_span_v1, &bctx,
                       spans[si].cap, &used_borrow),
                   KWFEX_THUNK_SVC_V1_STATUS_OK, "c2+z2 span borrow ok");
      check_true(memcmp(resp_copy, resp_borrow, 20u) == 0, "c2+z2 span wire match");
      check_eq_u32(ptb.resolve_calls, spans[si].want_calls, "c2+z2 span exact calls");
      check_eq_u32(ptb.page_crossings, 0u, "c2+z2 span zero crossings");
      check_eq_u64(ptb.bytes_copied, 0u, "c2+z2 span zero copy");
      check_eq_u64(ptb.bytes_borrowed, (uint64_t)spans[si].len, "c2+z2 span borrowed len");
      check_fault_bookkeeping(&ptb, "c2+z2 span fault state untouched");
      total_copy_bytes += ptc.bytes_copied;
      total_borrow_copied += ptb.bytes_copied;
      total_borrow_consumed += ptb.bytes_borrowed;
    }
  }

  // 3. Non-canonical ADLER32 & CRC32 len==0 (NULL & non-NULL) -> 0 borrow calls!
  static const uint32_t nc_seeds[] = { 0u, 1u, 0x0000fff1u, 0xfff10000u, 0xffffffffu, 0x1234ffffu };
  for (size_t i = 0u; i < sizeof(nc_seeds) / sizeof(nc_seeds[0]); ++i) {
    for (uint32_t op = 1u; op <= 2u; ++op) {
      for (int nn = 0; nn <= 1; ++nn) {
        const uint64_t va = nn ? UINT64_C(0x50001000) : 0u;
        struct sim_page_table ptc, ptb;
        init_pt(&ptc, buf, UINT64_C(0x50001000), 4096u);
        init_pt(&ptb, buf, UINT64_C(0x50001000), 4096u);
        struct kwfex_guest_span_reader_v1 reader = { &ptc, sim_copy_read_span };
        struct kwfex_guest_borrow_context_v1 bctx = { &ptb, sim_resolve_readonly, 0u };
        build_v1_req(req, (uint16_t)op, 0u, va, nc_seeds[i], 0u);
        check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(
                         &cfg, req, 32u, resp_copy, 20u,
                         kwfex_guest_read_span_adapter_v1, &reader,
                         chunk_buf, 1024u, &used_copy),
                     KWFEX_THUNK_SVC_V1_STATUS_OK, "c2+z2 empty copy ok");
        check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(
                         &cfg, req, 32u, resp_borrow, 20u,
                         kwfex_guest_borrow_span_v1, &bctx,
                         1024u, &used_borrow),
                     KWFEX_THUNK_SVC_V1_STATUS_OK, "c2+z2 empty borrow ok");
        check_true(memcmp(resp_copy, resp_borrow, 20u) == 0, "c2+z2 empty wire match");
        check_eq_u32(ptb.resolve_calls, 0u, "c2+z2 empty zero resolve calls");
        check_eq_u32(used_borrow, 1u, "c2+z2 empty used == 1");
      }
    }
  }

  // 4. Security & fault isolation via real C2 kwfex_guest_borrow_span_v1:
  //    demand-page (!PRESENT), PROT_NONE (!READABLE), PTE_U=0 (!USER),
  //    kernel address (>= USER_LIMIT), compat_mode != 0, and mid-span revoke + retry!
  const struct {
    const char *name;
    uint32_t page1_flags;
    uint64_t va;
    uint32_t len;
    uint32_t compat;
    uint32_t want_resolves;
  } faults[] = {
    { "demand_page_not_present", PAGE_FLAG_READABLE | PAGE_FLAG_USER, UINT64_C(0x60000000), 8192u, 0u, 2u },
    { "prot_none_not_readable",  PAGE_FLAG_PRESENT | PAGE_FLAG_USER,  UINT64_C(0x60000000), 8192u, 0u, 2u },
    { "pte_u_zero_supervisor",   PAGE_FLAG_PRESENT | PAGE_FLAG_READABLE, UINT64_C(0x60000000), 8192u, 0u, 2u },
    { "kernel_addr_rejected",    PAGE_FLAG_PRESENT | PAGE_FLAG_READABLE | PAGE_FLAG_USER,
                                 KWFEX_GUEST_MEMORY_USER_LIMIT_V1, 64u, 0u, 0u },
    { "compat_mode_rejected",    PAGE_FLAG_PRESENT | PAGE_FLAG_READABLE | PAGE_FLAG_USER,
                                 UINT64_C(0x60000000), 4096u, 1u, 0u },
  };
  for (size_t fi = 0u; fi < sizeof(faults) / sizeof(faults[0]); ++fi) {
    struct sim_page_table ptb;
    const uint64_t pt_base = (faults[fi].va >= KWFEX_GUEST_MEMORY_USER_LIMIT_V1)
                                 ? UINT64_C(0x60000000)
                                 : faults[fi].va;
    init_pt(&ptb, buf, pt_base, 8192u);
    ptb.page_flags[1] = faults[fi].page1_flags;
    struct kwfex_guest_borrow_context_v1 bctx = { &ptb, sim_resolve_readonly, faults[fi].compat };
    build_v1_req(req, KWFEX_THUNK_SVC_V1_OP_CRC32, 0u, faults[fi].va, 0xabcdu, faults[fi].len);
    check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(
                     &cfg, req, 32u, resp_borrow, 20u,
                     kwfex_guest_borrow_span_v1, &bctx,
                     4096u, &used_borrow),
                 KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, faults[fi].name);
    check_resp_exact(resp_borrow, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, 1u, 0u, faults[fi].name);
    check_eq_u32(used_borrow, 0u, faults[fi].name);
    check_eq_u32(ptb.resolve_calls, faults[fi].want_resolves, faults[fi].name);
    check_eq_u64(ptb.bytes_copied, 0u, faults[fi].name);
    check_fault_bookkeeping(&ptb, faults[fi].name);
  }

  // Mid-span revoke followed by remap + clean retry!
  {
    struct sim_page_table ptc, ptb;
    init_pt(&ptc, buf, UINT64_C(0x60000000), 12288u);
    init_pt(&ptb, buf, UINT64_C(0x60000000), 12288u);
    ptb.page_flags[1] = 0u; // revoke middle page
    struct kwfex_guest_borrow_context_v1 bctx = { &ptb, sim_resolve_readonly, 0u };
    build_v1_req(req, KWFEX_THUNK_SVC_V1_OP_ADLER32, 0u, UINT64_C(0x60000000), 0x1234ffffu, 12288u);
    check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(
                     &cfg, req, 32u, resp_borrow, 20u,
                     kwfex_guest_borrow_span_v1, &bctx,
                     4096u, &used_borrow),
                 KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, "c2+z2 mid-span revoke fault");
    check_resp_exact(resp_borrow, KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT, 2u, 0u, "c2+z2 revoke zero");
    check_eq_u32(used_borrow, 0u, "c2+z2 revoke used == 0");
    check_eq_u32(ptb.resolve_calls, 2u, "c2+z2 revoke stopped at page 2");
    check_fault_bookkeeping(&ptb, "c2+z2 revoke fault state untouched");

    // Remap page 2 and retry cleanly.
    ptb.page_flags[1] = PAGE_FLAG_PRESENT | PAGE_FLAG_READABLE | PAGE_FLAG_USER;
    ptb.resolve_calls = 0u;
    ptb.bytes_borrowed = 0u;
    struct kwfex_guest_span_reader_v1 reader = { &ptc, sim_copy_read_span };
    check_eq_u16(kwfex_thunk_checksum_handle_v1_paged(
                     &cfg, req, 32u, resp_copy, 20u,
                     kwfex_guest_read_span_adapter_v1, &reader,
                     chunk_buf, 4096u, &used_copy),
                 KWFEX_THUNK_SVC_V1_STATUS_OK, "c2+z2 retry copy ok");
    check_eq_u16(kwfex_thunk_checksum_handle_v1_borrow(
                     &cfg, req, 32u, resp_borrow, 20u,
                     kwfex_guest_borrow_span_v1, &bctx,
                     4096u, &used_borrow),
                 KWFEX_THUNK_SVC_V1_STATUS_OK, "c2+z2 retry borrow ok");
    check_true(memcmp(resp_copy, resp_borrow, 20u) == 0, "c2+z2 retry wire match");
    check_eq_u32(ptb.resolve_calls, 3u, "c2+z2 retry 3 pages");
    check_eq_u64(ptb.bytes_copied, 0u, "c2+z2 retry zero copy");
    check_eq_u64(ptb.bytes_borrowed, 12288u, "c2+z2 retry borrowed len");
    total_copy_bytes += ptc.bytes_copied;
    total_borrow_copied += ptb.bytes_copied;
    total_borrow_consumed += ptb.bytes_borrowed;
  }

  printf("C2_Z2_JOINT_BORROW_OK crc_word_bytes=%zu zlib=%s copy_bytes_copied=%llu borrow_bytes_copied=%llu borrow_bytes_consumed=%llu\n",
         sizeof(z_crc_t),
         kwfex_thunk_checksum_zlib_version(),
         (unsigned long long)total_copy_bytes,
         (unsigned long long)total_borrow_copied,
         (unsigned long long)total_borrow_consumed);
  free(buf);
  if (g_failures != 0) {
    fprintf(stderr, "FAIL: %d C2+Z2 integration assertion(s) failed\n", g_failures);
    return 1;
  }
  return 0;
}

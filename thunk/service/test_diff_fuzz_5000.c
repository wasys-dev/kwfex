// SPDX-License-Identifier: MIT
// Deterministic seeded 5,000-case property-based differential validator:
//   kwfex_thunk_checksum_handle_v1_borrow  (zero-copy)
//   vs kwfex_thunk_checksum_handle_v1_paged (copy control)
//   vs direct pinned zlib 1.3.1 (-DZ_SOLO -DZ_PREFIX -DZ_U4=unsigned -fno-strict-aliasing)
#include "checksum_service.h"
#include "checksum_service_v1.h"
#include "checksum_service_v1_borrow.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#if defined(Z_SOLO) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(z_crc_t) == 4, "Wasm zlib requires a 32-bit CRC word");
#endif

static uint64_t rng_next(uint64_t *state) {
  // SplitMix64: deterministic, fast, zero platform dependence.
  uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return z ^ (z >> 31);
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

static void build_req(uint8_t req[32],
                      uint16_t op_id,
                      uint32_t flags,
                      uint64_t va,
                      uint32_t seed,
                      uint32_t len) {
  req[0] = 0x4bu; req[1] = 0x57u; req[2] = 0x54u; req[3] = 0x4bu;
  put_le16(req + 4, 1u);
  put_le16(req + 6, op_id);
  put_le32(req + 8, flags);
  put_le32(req + 12, 32u);
  put_le64(req + 16, va);
  put_le32(req + 24, seed);
  put_le32(req + 28, len);
}

static void build_expected_resp(uint8_t resp[20],
                                uint16_t status,
                                uint16_t op_id,
                                uint32_t result) {
  resp[0] = 0x4bu; resp[1] = 0x57u; resp[2] = 0x54u; resp[3] = 0x4bu;
  put_le16(resp + 4, 1u);
  put_le16(resp + 6, status);
  put_le16(resp + 8, op_id);
  put_le16(resp + 10, 0u); // reserved bytes must be strictly zero
  put_le32(resp + 12, 20u);
  put_le32(resp + 16, status == KWFEX_THUNK_SVC_V1_STATUS_OK ? result : 0u);
}

static uint32_t expected_chunks(uint64_t va, uint32_t len, uint32_t eff_cap) {
  uint32_t chunks = 0u;
  uint32_t rem = len;
  uint64_t addr = va;
  while (rem > 0u) {
    uint32_t page_rem = 4096u - (uint32_t)(addr & UINT64_C(4095));
    uint32_t step = rem < page_rem ? rem : page_rem;
    if (step > eff_cap) {
      step = eff_cap;
    }
    ++chunks;
    addr += (uint64_t)step;
    rem -= step;
  }
  return chunks;
}

struct fuzz_mem {
  const uint8_t *data;
  uint64_t base;
  uint64_t size;
  uint32_t fault_at_chunk; // 0 = no fault; 1-based chunk index
  uint32_t borrow_fault_mode; // 0 = before, 1 = after, 2 = skip, 3 = double, 4 = short, 5 = null
  uint32_t calls;
  uint32_t page_crossings;
  uint64_t bytes_copied;
  uint64_t bytes_consumed;
};

static int fuzz_copy_reader(void *ctx, uint64_t va, uint32_t len, uint8_t *dst) {
  struct fuzz_mem *m = (struct fuzz_mem *)ctx;
  ++m->calls;
  if (len > 0u && ((va & UINT64_C(4095)) + (uint64_t)len) > UINT64_C(4096)) {
    ++m->page_crossings;
    return -1;
  }
  if (m->fault_at_chunk != 0u && m->calls == m->fault_at_chunk) {
    if (len > 0u) {
      dst[0] = 0xaau; // taint destination to catch any partial-commit leak
    }
    return -1;
  }
  if (va < m->base) {
    return -1;
  }
  const uint64_t off = va - m->base;
  if (off > m->size || (uint64_t)len > m->size - off) {
    return -1;
  }
  memcpy(dst, m->data + off, len);
  m->bytes_copied += (uint64_t)len;
  return 0;
}

static int fuzz_borrower(void *ctx,
                         uint64_t va,
                         uint32_t len,
                         kwfex_thunk_span_consume_fn consume,
                         void *consume_ctx) {
  struct fuzz_mem *m = (struct fuzz_mem *)ctx;
  ++m->calls;
  if (len > 0u && ((va & UINT64_C(4095)) + (uint64_t)len) > UINT64_C(4096)) {
    ++m->page_crossings;
    return -1;
  }
  if (m->fault_at_chunk != 0u && m->calls == m->fault_at_chunk) {
    switch (m->borrow_fault_mode) {
    case 0u: return -1;
    case 2u: return 0;
    case 5u: return consume(consume_ctx, NULL, len);
    default: break;
    }
  }
  if (va < m->base) {
    return -1;
  }
  const uint64_t off = va - m->base;
  if (off > m->size || (uint64_t)len > m->size - off) {
    return -1;
  }
  const uint8_t *ro = m->data + off;
  if (m->fault_at_chunk != 0u && m->calls == m->fault_at_chunk) {
    if (m->borrow_fault_mode == 1u) {
      (void)consume(consume_ctx, ro, len);
      return -1;
    }
    if (m->borrow_fault_mode == 3u) {
      (void)consume(consume_ctx, ro, len);
      (void)consume(consume_ctx, ro, len);
      return 0;
    }
    if (m->borrow_fault_mode == 4u) {
      return consume(consume_ctx, ro, len > 0u ? len - 1u : 0u);
    }
  }
  const int rc = consume(consume_ctx, ro, len);
  if (rc == 0) {
    m->bytes_consumed += (uint64_t)len;
  }
  return rc;
}

int main(void) {
  enum { TOTAL_CASES = 5000, MAX_LEN = 65536 };
  static const uint32_t interesting_seeds[] = {
    0u, 1u, 0x0000fff1u, 0x0000ffffu, 0xfff10000u,
    0xffff0000u, 0xffffffffu, 0x1234ffffu, 0xffff1234u, 0xdeadbeefu,
  };
  static const uint32_t interesting_lens[] = {
    0u, 1u, 15u, 16u, 4095u, 4096u, 4097u, 5551u, 5552u, 5553u, 65535u, 65536u,
  };
  static const uint32_t chunk_caps[] = { 1u, 17u, 64u, 1024u, 4096u, 0u };
  static const uint8_t dummy_nonnull = 0u;

  uint8_t *corpus = (uint8_t *)malloc(MAX_LEN);
  if (corpus == NULL) {
    fprintf(stderr, "FAIL: malloc corpus\n");
    return 1;
  }
  const uint64_t initial_seed = UINT64_C(0x5a325a3220261230);
  uint64_t rng = initial_seed;
  for (uint32_t i = 0u; i < MAX_LEN; ++i) {
    corpus[i] = (uint8_t)(rng_next(&rng) & 0xffu);
  }

  uint8_t chunk_buf[KWFEX_THUNK_SVC_PAGE_BYTES];
  uint8_t req[32];
  uint8_t resp_borrow[20], resp_copy[20], resp_want[20];
  uint64_t ok_cases = 0u, fault_cases = 0u, rejected_cases = 0u, empty_cases = 0u;
  uint64_t total_borrow_copied = 0u, total_borrow_consumed = 0u, total_copy_copied = 0u;

  for (uint32_t cid = 0u; cid < TOTAL_CASES; ++cid) {
    const uint64_t r1 = rng_next(&rng);
    const uint64_t r2 = rng_next(&rng);
    const uint64_t r3 = rng_next(&rng);
    const uint64_t r4 = rng_next(&rng);

    const uint16_t op = (uint16_t)((r1 & 1u) ? KWFEX_THUNK_SVC_V1_OP_ADLER32 : KWFEX_THUNK_SVC_V1_OP_CRC32);
    const uint32_t init_crc = ((r1 >> 1) % 3u == 0u)
                                  ? interesting_seeds[(r1 >> 4) % (sizeof(interesting_seeds) / sizeof(interesting_seeds[0]))]
                                  : (uint32_t)(r2 & 0xffffffffu);
    const uint32_t va_off = (uint32_t)(r3 & 4095u);
    const uint32_t raw_cap = chunk_caps[(r3 >> 12) % (sizeof(chunk_caps) / sizeof(chunk_caps[0]))];
    const uint32_t eff_cap = (raw_cap == 0u) ? 4096u : raw_cap;

    struct kwfex_thunk_checksum_config cfg;
    kwfex_thunk_checksum_config_init(&cfg);
    cfg.enabled = 1u;

    uint32_t flags = 0u;
    uint32_t len = 0u;
    uint64_t va = UINT64_C(0x50000000) + (uint64_t)va_off;
    uint32_t fault_at = 0u;
    uint32_t bmode = (uint32_t)(r4 % 6u);
    uint16_t want_status = KWFEX_THUNK_SVC_V1_STATUS_OK;
    uint32_t want_result = 0u;
    uint32_t want_used = 1u;
    int check_zero_calls = 0;

    // Mix: ~10% negative/rejected, ~15% fault injection, ~75% valid (incl. heavy edge lengths & len==0).
    const uint32_t bucket = (uint32_t)((r4 >> 8) % 20u);
    if (bucket == 0u) {
      // Disabled config
      cfg.enabled = 0u;
      len = (uint32_t)(r2 % 4097u);
      want_status = KWFEX_THUNK_SVC_V1_STATUS_DISABLED;
      want_used = 0u;
      check_zero_calls = 1;
      ++rejected_cases;
    } else if (bucket == 1u) {
      // Invalid flags / len > 1 MiB / addr overflow
      const uint32_t sub = (uint32_t)(cid % 3u);
      if (sub == 0u) {
        flags = 1u | (uint32_t)((r2 & 0x7fu) << 1);
        len = 64u;
        want_status = KWFEX_THUNK_SVC_V1_STATUS_INVALID_FLAGS;
      } else if (sub == 1u) {
        len = KWFEX_THUNK_SVC_V1_MAX_LEN + 1u + (uint32_t)(r2 & 0xffffu);
        want_status = KWFEX_THUNK_SVC_V1_STATUS_BOUNDS_EXCEEDED;
      } else {
        len = 64u;
        va = UINT64_MAX - 15u;
        want_status = KWFEX_THUNK_SVC_V1_STATUS_ADDR_OVERFLOW;
      }
      want_used = 0u;
      check_zero_calls = 1;
      ++rejected_cases;
    } else {
      if ((r3 >> 20) % 2u == 0u) {
        len = interesting_lens[(r3 >> 24) % (sizeof(interesting_lens) / sizeof(interesting_lens[0]))];
      } else {
        len = (uint32_t)(rng_next(&rng) % (MAX_LEN + 1u));
      }
      if (len == 0u) {
        if ((r4 >> 24) & 1u) {
          va = 0u;
        }
        const Bytef *zp = (va == 0u) ? Z_NULL : &dummy_nonnull;
        want_result = (op == KWFEX_THUNK_SVC_V1_OP_CRC32)
                          ? (uint32_t)(crc32((uLong)init_crc, zp, 0u) & 0xffffffffUL)
                          : (uint32_t)(adler32((uLong)init_crc, zp, 0u) & 0xffffffffUL);
        check_zero_calls = 1;
        ++empty_cases;
      } else if (bucket >= 2u && bucket <= 4u) {
        const uint32_t nchunks = expected_chunks(va, len, eff_cap);
        fault_at = 1u + (uint32_t)(rng_next(&rng) % nchunks);
        want_status = KWFEX_THUNK_SVC_V1_STATUS_GUEST_FAULT;
        want_result = 0u;
        want_used = 0u;
        ++fault_cases;
      } else {
        want_result = (op == KWFEX_THUNK_SVC_V1_OP_CRC32)
                          ? (uint32_t)(crc32((uLong)init_crc, corpus, (uInt)len) & 0xffffffffUL)
                          : (uint32_t)(adler32((uLong)init_crc, corpus, (uInt)len) & 0xffffffffUL);
        ++ok_cases;
      }
    }

    build_req(req, op, flags, va, init_crc, len);
    build_expected_resp(resp_want, want_status, op, want_result);

    struct fuzz_mem mb, mc;
    memset(&mb, 0, sizeof(mb));
    memset(&mc, 0, sizeof(mc));
    mb.data = corpus; mb.base = va; mb.size = (len <= MAX_LEN) ? len : 0u;
    mb.fault_at_chunk = fault_at; mb.borrow_fault_mode = bmode;
    mc.data = corpus; mc.base = va; mc.size = (len <= MAX_LEN) ? len : 0u;
    mc.fault_at_chunk = fault_at;

    // Pre-poison response buffers to verify every byte (incl. reserved) is written cleanly.
    memset(resp_borrow, 0xa5, sizeof(resp_borrow));
    memset(resp_copy, 0x5a, sizeof(resp_copy));
    uint32_t used_b = 77u, used_c = 88u;

    const uint16_t st_b = kwfex_thunk_checksum_handle_v1_borrow(
        &cfg, req, 32u, resp_borrow, 20u, fuzz_borrower, &mb, raw_cap, &used_b);
    const uint16_t st_c = kwfex_thunk_checksum_handle_v1_paged(
        &cfg, req, 32u, resp_copy, 20u, fuzz_copy_reader, &mc, chunk_buf, eff_cap, &used_c);

    if (st_b != want_status || st_c != want_status ||
        used_b != want_used || used_c != want_used ||
        memcmp(resp_borrow, resp_want, 20u) != 0 ||
        memcmp(resp_copy, resp_want, 20u) != 0 ||
        mb.bytes_copied != 0u ||
        mb.page_crossings != 0u ||
        mc.page_crossings != 0u) {
      fprintf(stderr,
              "FAIL case=%u op=%u len=%u va_off=%u cap=%u fault_at=%u bmode=%u "
              "st_b=%u st_c=%u want=%u used_b=%u used_c=%u b_copied=%llu b_calls=%u c_calls=%u\n",
              cid, (unsigned)op, len, va_off, eff_cap, fault_at, bmode,
              (unsigned)st_b, (unsigned)st_c, (unsigned)want_status,
              used_b, used_c, (unsigned long long)mb.bytes_copied, mb.calls, mc.calls);
      free(corpus);
      return 1;
    }
    if (check_zero_calls && (mb.calls != 0u || mc.calls != 0u)) {
      fprintf(stderr, "FAIL case=%u expected 0 calls (b=%u c=%u)\n", cid, mb.calls, mc.calls);
      free(corpus);
      return 1;
    }
    if (fault_at != 0u && (mb.calls != fault_at || mc.calls != fault_at)) {
      fprintf(stderr, "FAIL case=%u fault stop mismatch (want=%u b=%u c=%u)\n",
              cid, fault_at, mb.calls, mc.calls);
      free(corpus);
      return 1;
    }
    total_borrow_copied += mb.bytes_copied;
    total_borrow_consumed += mb.bytes_consumed;
    total_copy_copied += mc.bytes_copied;
  }

  printf("DIFF_FUZZ_PASS cases=%u ok=%llu empty=%llu fault=%llu rejected=%llu "
         "borrow_bytes_copied=%llu borrow_bytes_consumed=%llu copy_bytes_copied=%llu "
         "crc_word_bytes=%zu zlib=%s seed=0x%016llx\n",
         (unsigned)TOTAL_CASES,
         (unsigned long long)ok_cases,
         (unsigned long long)empty_cases,
         (unsigned long long)fault_cases,
         (unsigned long long)rejected_cases,
         (unsigned long long)total_borrow_copied,
         (unsigned long long)total_borrow_consumed,
         (unsigned long long)total_copy_copied,
         sizeof(z_crc_t),
         kwfex_thunk_checksum_zlib_version(),
         (unsigned long long)initial_seed);
  free(corpus);
  return 0;
}

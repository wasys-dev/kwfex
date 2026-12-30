/* SPDX-License-Identifier: MIT */
/*
 * CI-only verification of crc32 / crc32_z / adler32 / adler32_z fast-path
 * parity across Desktop break-even profiles A, B, and C with
 * KWFEX_THUNK_STATS_DUMP unset, verifying zero-lock/zero-stats deltas,
 * non-canonical Adler32 len==0 semantics, errno preservation, and exact
 * fallback_builtin_sw == 0 (plus real *_z == NULL fallback via fake libz).
 */
#define _GNU_SOURCE
#include "kwfex_zlib_thunk.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uLong (*crc32_fn_t)(uLong, const Bytef *, uInt);
typedef uLong (*crc32_z_fn_t)(uLong, const Bytef *, z_size_t);
typedef uLong (*adler32_fn_t)(uLong, const Bytef *, uInt);
typedef uLong (*adler32_z_fn_t)(uLong, const Bytef *, z_size_t);
typedef void (*get_stats_fn_t)(kwfex_thunk_guest_stats_t *);
typedef uint64_t (*fake_calls_fn_t)(void);

static void check_cond(int cond, const char *expr, int line) {
  if (!cond) {
    fprintf(stderr, "FAIL preload_z_parity line %d: %s\n", line, expr);
    exit(1);
  }
}
#define CHECK(expr) check_cond((expr), #expr, __LINE__)

static uLong ref_crc32(uLong crc, const Bytef *buf, z_size_t len) {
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

static uLong ref_adler32(uLong adler, const Bytef *buf, z_size_t len) {
  enum { K_MOD = 65521u, K_NMAX = 5552u };
  if (buf == Z_NULL) return 1UL;
  uint32_t s1 = (uint32_t)(adler & 0xffffu) % K_MOD;
  uint32_t s2 = (uint32_t)((adler >> 16) & 0xffffu) % K_MOD;
  const Bytef *p = buf;
  z_size_t rem = len;
  while (rem > 0u) {
    z_size_t n = (rem > (z_size_t)K_NMAX) ? (z_size_t)K_NMAX : rem;
    rem -= n;
    for (z_size_t i = 0; i < n; ++i) {
      s1 += p[i];
      s2 += s1;
    }
    p += n;
    s1 %= K_MOD;
    s2 %= K_MOD;
  }
  return (uLong)((s2 << 16) | s1);
}

static uint32_t parse_u32_env(const char *name) {
  const char *s = getenv(name);
  CHECK(s != NULL && s[0] != '\0');
  return (uint32_t)strtoul(s, NULL, 10);
}

static int should_fast_bypass(size_t len, uint32_t op_min) {
  return op_min >= KWFEX_THUNK_V1_OP_DISABLED_THRESHOLD || (uint64_t)len < (uint64_t)op_min;
}

int main(int argc, char **argv) {
  const char *label = (argc > 1) ? argv[1] : "default";
  const int expect_mock_ok = (getenv("EXPECT_MOCK_OK") != NULL && strcmp(getenv("EXPECT_MOCK_OK"), "1") == 0);
  const int expect_noz_fake = (getenv("EXPECT_NOZ_FAKE") != NULL && strcmp(getenv("EXPECT_NOZ_FAKE"), "1") == 0);
  CHECK(getenv("KWFEX_THUNK_STATS_DUMP") == NULL);

  const uint32_t crc_min = parse_u32_env("KWFEX_THUNK_ZLIB_MIN_CRC_BYTES");
  const uint32_t adler_min = parse_u32_env("KWFEX_THUNK_ZLIB_MIN_ADLER_BYTES");

  crc32_fn_t fn_crc = (crc32_fn_t)dlsym(RTLD_DEFAULT, "crc32");
  crc32_z_fn_t fn_crc_z = (crc32_z_fn_t)dlsym(RTLD_DEFAULT, "crc32_z");
  adler32_fn_t fn_adler = (adler32_fn_t)dlsym(RTLD_DEFAULT, "adler32");
  adler32_z_fn_t fn_adler_z = (adler32_z_fn_t)dlsym(RTLD_DEFAULT, "adler32_z");
  get_stats_fn_t get_stats = (get_stats_fn_t)dlsym(RTLD_DEFAULT, "kwfex_thunk_guest_get_stats");
  fake_calls_fn_t fake_crc_calls = (fake_calls_fn_t)dlsym(RTLD_DEFAULT, "kwfex_fake_crc32_calls");
  fake_calls_fn_t fake_adler_calls = (fake_calls_fn_t)dlsym(RTLD_DEFAULT, "kwfex_fake_adler32_calls");
  CHECK(fn_crc && fn_crc_z && fn_adler && fn_adler_z && get_stats);
  if (expect_noz_fake) {
    CHECK(fake_crc_calls != NULL && fake_adler_calls != NULL);
  }

  static const size_t kSizes[] = {
      64u, 511u, 512u, 1023u, 1024u, 4096u, 8192u, 16383u, 16384u, 32767u, 32768u, 65536u
  };
  const size_t max_len = 65536u;
  Bytef *buf = (Bytef *)malloc(max_len);
  CHECK(buf != NULL);
  for (size_t i = 0; i < max_len; ++i) {
    buf[i] = (Bytef)((i * 97u + 13u) & 0xffu);
  }

  /* One-time warmup so g_fast_ready=1 is published before delta checks. */
  (void)fn_crc(0UL, buf, 16u);
  (void)fn_adler(1UL, buf, 16u);

  const uint64_t n_iters = 4u;
  int fast_cnt = 0;
  int thunk_cnt = 0;
  kwfex_thunk_guest_stats_t b, a;

  /* Verify NULL and non-NULL len==0 (non-canonical Adler32) across ALL 4 symbols. */
  uint64_t f0_c = fake_crc_calls ? fake_crc_calls() : 0u;
  uint64_t f0_a = fake_adler_calls ? fake_adler_calls() : 0u;
  get_stats(&b);
  errno = EPROTO;
  CHECK(fn_crc(0x12345678UL, Z_NULL, 0u) == 0UL);
  CHECK(fn_crc_z(0x12345678UL, Z_NULL, 0u) == 0UL);
  CHECK(fn_adler(0xffffffffUL, Z_NULL, 0u) == 1UL);
  CHECK(fn_adler_z(0xffffffffUL, Z_NULL, 0u) == 1UL);
  CHECK(fn_crc(0x12345678UL, buf, 0u) == 0x12345678UL);
  CHECK(fn_crc_z(0x12345678UL, buf, 0u) == 0x12345678UL);
  CHECK(fn_adler(0xffffffffUL, buf, 0u) == 0x000e000eUL);
  CHECK(fn_adler_z(0xffffffffUL, buf, 0u) == 0x000e000eUL);
  CHECK(errno == EPROTO);
  get_stats(&a);
  CHECK(a.calls_total == b.calls_total && a.thunk_ok == b.thunk_ok && a.fallback_builtin_sw == b.fallback_builtin_sw);
  if (expect_noz_fake) {
    CHECK(fake_crc_calls() - f0_c == 4u);
    CHECK(fake_adler_calls() - f0_a == 4u);
  }
  fast_cnt += 4;

  for (size_t si = 0; si < sizeof(kSizes) / sizeof(kSizes[0]); ++si) {
    const size_t n = kSizes[si];
    const uLong exp_crc = ref_crc32(0UL, buf, n);
    const uLong exp_adler = ref_adler32(1UL, buf, n);

    const int crc_fast = should_fast_bypass(n, crc_min);
    for (int is_z = 0; is_z <= 1; ++is_z) {
      f0_c = fake_crc_calls ? fake_crc_calls() : 0u;
      get_stats(&b);
      for (uint64_t i = 0; i < n_iters; ++i) {
        errno = EPROTO;
        uLong got = is_z ? fn_crc_z(0UL, buf, n) : fn_crc(0UL, buf, (uInt)n);
        CHECK(errno == EPROTO && got == exp_crc);
      }
      get_stats(&a);
      CHECK(a.fallback_builtin_sw == b.fallback_builtin_sw);
      if (crc_fast) {
        CHECK(a.calls_total == b.calls_total);
        CHECK(a.thunk_ok == b.thunk_ok);
        if (expect_noz_fake) CHECK(fake_crc_calls() - f0_c == n_iters);
        fast_cnt++;
      } else {
        CHECK(a.calls_total - b.calls_total == n_iters);
        if (expect_mock_ok) {
          CHECK(a.thunk_ok - b.thunk_ok == n_iters);
          CHECK(a.bytes_thunked - b.bytes_thunked == n_iters * (uint64_t)n);
        } else {
          CHECK(a.thunk_ok == b.thunk_ok);
          CHECK(a.fallback_unavailable - b.fallback_unavailable == n_iters);
        }
        thunk_cnt++;
      }
    }

    const int adler_fast = should_fast_bypass(n, adler_min);
    for (int is_z = 0; is_z <= 1; ++is_z) {
      f0_a = fake_adler_calls ? fake_adler_calls() : 0u;
      get_stats(&b);
      for (uint64_t i = 0; i < n_iters; ++i) {
        errno = EPROTO;
        uLong got = is_z ? fn_adler_z(1UL, buf, n) : fn_adler(1UL, buf, (uInt)n);
        CHECK(errno == EPROTO && got == exp_adler);
      }
      get_stats(&a);
      CHECK(a.fallback_builtin_sw == b.fallback_builtin_sw);
      if (adler_fast) {
        CHECK(a.calls_total == b.calls_total);
        CHECK(a.thunk_ok == b.thunk_ok);
        if (expect_noz_fake) CHECK(fake_adler_calls() - f0_a == n_iters);
        fast_cnt++;
      } else {
        CHECK(a.calls_total - b.calls_total == n_iters);
        if (expect_mock_ok) {
          CHECK(a.thunk_ok - b.thunk_ok == n_iters);
          CHECK(a.bytes_thunked - b.bytes_thunked == n_iters * (uint64_t)n);
        } else {
          CHECK(a.thunk_ok == b.thunk_ok);
          CHECK(a.fallback_unavailable - b.fallback_unavailable == n_iters);
        }
        thunk_cnt++;
      }
    }
  }

  free(buf);
  printf("PASS [H3_Z_PARITY_MATRIX] profile=%s crc_min=%u adler_min=%u noz_fake=%d mock_ok=%d fast_checks=%d thunk_checks=%d builtin_sw=0\n",
         label, crc_min, adler_min, expect_noz_fake, expect_mock_ok, fast_cnt, thunk_cnt);
  return 0;
}

/* SPDX-License-Identifier: MIT */
/*
 * CI-only cross-check of ALL FOUR thunk/guest paths directly against real
 * system libz.so.1 (zlib 1.3 on Ubuntu 24.04):
 *   1. Enabled fast path (len==0 non-NULL, MUST keep thunk_ok == 0)
 *   2. Disabled fallback callbacks: both *_z_fn AND plain uInt *_fn (verifying
 *      len==0 non-NULL actually invokes real crc32_fn/adler32_fn!)
 *   3. Builtin MIT SW fallback (RTLD_NEXT == NULL) for both enabled=0/1
 *   4. CRC32 kept strictly distinct from ADLER32 across (NULL vs non-NULL) x
 *      (len==0 vs len>0) x 10 seeds (incl. non-canonical Adler32 seeds),
 *      split-vs-unsplit across NMAX/page boundaries, and >1 MiB spans.
 */
#define _GNU_SOURCE
#include "kwfex_zlib_thunk.h"

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef const char *(*zlib_version_fn_t)(void);
typedef uLong (*zlib_crc32_fn_t)(uLong, const Bytef *, uInt);
typedef uLong (*zlib_crc32_z_fn_t)(uLong, const Bytef *, z_size_t);
typedef uLong (*zlib_adler32_fn_t)(uLong, const Bytef *, uInt);
typedef uLong (*zlib_adler32_z_fn_t)(uLong, const Bytef *, z_size_t);

static zlib_crc32_fn_t g_real_crc32;
static zlib_adler32_fn_t g_real_adler32;
static uint64_t g_uint_crc_calls;
static uint64_t g_uint_adler_calls;

static uLong counted_crc32_u(uLong crc, const Bytef *buf, uInt len) {
  g_uint_crc_calls++;
  return g_real_crc32(crc, buf, len);
}

static uLong counted_adler32_u(uLong adler, const Bytef *buf, uInt len) {
  g_uint_adler_calls++;
  return g_real_adler32(adler, buf, len);
}

static void check_cond(int cond, const char *expr, int line) {
  if (!cond) {
    fprintf(stderr, "FAIL zlib13_oracle line %d: %s\n", line, expr);
    exit(1);
  }
}
#define CHECK(expr) check_cond((expr), #expr, __LINE__)

int main(void) {
  const char *libz_path = getenv("LIBZ_PATH");
  if (!libz_path || libz_path[0] == '\0') {
    libz_path = "libz.so.1";
  }
  void *dl = dlopen(libz_path, RTLD_NOW | RTLD_LOCAL);
  CHECK(dl != NULL);

  zlib_version_fn_t real_ver = (zlib_version_fn_t)dlsym(dl, "zlibVersion");
  g_real_crc32 = (zlib_crc32_fn_t)dlsym(dl, "crc32");
  zlib_crc32_z_fn_t real_crc32_z = (zlib_crc32_z_fn_t)dlsym(dl, "crc32_z");
  g_real_adler32 = (zlib_adler32_fn_t)dlsym(dl, "adler32");
  zlib_adler32_z_fn_t real_adler32_z = (zlib_adler32_z_fn_t)dlsym(dl, "adler32_z");
  CHECK(real_ver && g_real_crc32 && g_real_adler32);

  static const uint32_t kSeeds[] = {
      0x00000000u,
      0x00000001u,
      0x12345678u,
      0x0000fff1u,
      0x0000ffffu,
      0xfff10000u,
      0xffff0000u,
      0xffffffffu,
      0x1234ffffu,
      0xffff1234u,
  };
  static const size_t kSizes[] = {
      0u, 1u, 15u, 16u, 4095u, 4096u, 4097u, 5551u, 5552u, 5553u, 65536u,
      (size_t)KWFEX_THUNK_V1_MAX_LEN + 17u
  };
  const size_t n_seeds = sizeof(kSeeds) / sizeof(kSeeds[0]);
  const size_t n_sizes = sizeof(kSizes) / sizeof(kSizes[0]);
  const size_t max_size = (size_t)KWFEX_THUNK_V1_MAX_LEN + 17u;
  Bytef *buf = (Bytef *)malloc(max_size);
  CHECK(buf != NULL);
  for (size_t i = 0; i < max_size; ++i) {
    buf[i] = (Bytef)((i * 131u + 17u) & 0xffu);
  }

  kwfex_thunk_guest_config_t cfg;
  kwfex_thunk_guest_stats_t st;
  uLong got = 0UL;

  /*
   * mode 0: enabled=0, builtin SW fallback (fallbacks all NULL)
   * mode 1: enabled=1, builtin SW fallback + enabled len==0 fast path
   * mode 2: enabled=0, plain uInt *_fn ONLY (must invoke *_fn even when len==0!)
   * mode 3: enabled=0, *_z_fn ONLY (when resolved)
   */
  for (int mode = 0; mode <= 3; ++mode) {
    if (mode == 3 && (!real_crc32_z || !real_adler32_z)) {
      continue;
    }
    kwfex_thunk_guest_reset();
    memset(&cfg, 0, sizeof(cfg));
    cfg.enabled = (mode == 1) ? 1 : 0;
    if (mode == 2) {
      g_uint_crc_calls = 0u;
      g_uint_adler_calls = 0u;
      cfg.fallbacks.crc32_fn = counted_crc32_u;
      cfg.fallbacks.adler32_fn = counted_adler32_u;
    } else if (mode == 3) {
      cfg.fallbacks.crc32_z_fn = real_crc32_z;
      cfg.fallbacks.adler32_z_fn = real_adler32_z;
    }
    CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);

    uint64_t expected_uint_calls = 0u;
    for (size_t si = 0; si < n_seeds; ++si) {
      const uLong seed = (uLong)kSeeds[si];

      /* NULL buffer semantics. */
      CHECK(kwfex_thunk_crc32_z_ex(seed, Z_NULL, 0u, &got) ==
            (cfg.enabled ? KWFEX_THUNK_STATUS_OK : KWFEX_THUNK_STATUS_DISABLED));
      CHECK(got == g_real_crc32(seed, Z_NULL, 0u));

      CHECK(kwfex_thunk_adler32_z_ex(seed, Z_NULL, 0u, &got) ==
            (cfg.enabled ? KWFEX_THUNK_STATUS_OK : KWFEX_THUNK_STATUS_DISABLED));
      CHECK(got == g_real_adler32(seed, Z_NULL, 0u));
      expected_uint_calls++;

      for (size_t li = 0; li < n_sizes; ++li) {
        const size_t n = kSizes[li];
        const uLong exp_crc = g_real_crc32(seed, buf, (uInt)n);
        const uLong exp_adler = g_real_adler32(seed, buf, (uInt)n);

        int rc_c = kwfex_thunk_crc32_z_ex(seed, buf, n, &got);
        CHECK(got == exp_crc);
        if (cfg.enabled && n == 0u) CHECK(rc_c == KWFEX_THUNK_STATUS_OK);

        int rc_a = kwfex_thunk_adler32_z_ex(seed, buf, n, &got);
        CHECK(got == exp_adler);
        if (cfg.enabled && n == 0u) CHECK(rc_a == KWFEX_THUNK_STATUS_OK);
        expected_uint_calls++;

        /* Verify plain uInt callback WAS called for non-NULL len==0! */
        if (mode == 2 && n == 0u) {
          CHECK(g_uint_crc_calls == expected_uint_calls);
          CHECK(g_uint_adler_calls == expected_uint_calls);
        }

        /* Split-vs-unsplit check for nontrivial sizes (mid-split + NMAX edge). */
        if (n >= 16u && n <= 65536u) {
          const size_t s1 = n / 3u;
          const size_t s2 = n - s1;
          uLong c_split = kwfex_thunk_crc32_z(seed, buf, s1);
          c_split = kwfex_thunk_crc32_z(c_split, buf + s1, s2);
          CHECK(c_split == exp_crc);

          uLong a_split = kwfex_thunk_adler32_z(seed, buf, s1);
          a_split = kwfex_thunk_adler32_z(a_split, buf + s1, s2);
          CHECK(a_split == exp_adler);
          expected_uint_calls += 2u;
        }
      }
    }

    kwfex_thunk_guest_get_stats(&st);
    CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
    if (mode == 0 || mode == 1) {
      CHECK(st.fallback_builtin_sw > 0u);
    } else if (mode == 2) {
      CHECK(st.fallback_builtin_sw == 0u);
      CHECK(g_uint_crc_calls == expected_uint_calls);
      CHECK(g_uint_adler_calls == expected_uint_calls);
    } else if (mode == 3) {
      CHECK(st.fallback_builtin_sw == 0u);
    }
  }

  free(buf);
  printf("PASS [H3_ZLIB13_ORACLE] zlib=%s paths=4 uint_len0_called=1 empty_divergences=0 noncanon_divergences=0 split_mismatches=0 over_1mib_ok=1 thunk_ok=0\n",
         real_ver());
  dlclose(dl);
  return 0;
}

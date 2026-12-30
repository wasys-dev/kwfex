/* SPDX-License-Identifier: MIT */
/*
 * CI-only cross-check of thunk/guest builtin MIT SW fallback (and len==0
 * non-NULL handling) directly against real system libz.so.1 (zlib 1.3 on
 * Ubuntu 24.04). Verifies non-canonical Adler32 seeds, NULL/empty semantics,
 * split-vs-unsplit equivalence across NMAX/page boundaries, and >1 MiB spans
 * with thunk_ok strictly 0.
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
typedef uLong (*zlib_adler32_fn_t)(uLong, const Bytef *, uInt);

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
  zlib_crc32_fn_t real_crc32 = (zlib_crc32_fn_t)dlsym(dl, "crc32");
  zlib_adler32_fn_t real_adler32 = (zlib_adler32_fn_t)dlsym(dl, "adler32");
  CHECK(real_ver && real_crc32 && real_adler32);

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
  const size_t max_size = (size_t)KWFEX_THUNK_V1_MAX_LEN + 17u;
  Bytef *buf = (Bytef *)malloc(max_size);
  CHECK(buf != NULL);
  for (size_t i = 0; i < max_size; ++i) {
    buf[i] = (Bytef)((i * 131u + 17u) & 0xffu);
  }

  kwfex_thunk_guest_config_t cfg;
  kwfex_thunk_guest_stats_t st;
  uLong got = 0UL;

  /* Test both enabled=0 (disabled builtin SW) and enabled=1 (unavailable builtin SW). */
  for (int en = 0; en <= 1; ++en) {
    kwfex_thunk_guest_reset();
    memset(&cfg, 0, sizeof(cfg));
    cfg.enabled = en;
    CHECK(kwfex_thunk_guest_configure(&cfg) == KWFEX_THUNK_STATUS_OK);

    for (size_t si = 0; si < sizeof(kSeeds) / sizeof(kSeeds[0]); ++si) {
      const uLong seed = (uLong)kSeeds[si];

      /* NULL buffer semantics. */
      CHECK(kwfex_thunk_crc32_z_ex(seed, Z_NULL, 0u, &got) ==
            (en ? KWFEX_THUNK_STATUS_OK : KWFEX_THUNK_STATUS_DISABLED));
      CHECK(got == real_crc32(seed, Z_NULL, 0u));

      CHECK(kwfex_thunk_adler32_z_ex(seed, Z_NULL, 0u, &got) ==
            (en ? KWFEX_THUNK_STATUS_OK : KWFEX_THUNK_STATUS_DISABLED));
      CHECK(got == real_adler32(seed, Z_NULL, 0u));

      for (size_t li = 0; li < sizeof(kSizes) / sizeof(kSizes[0]); ++li) {
        const size_t n = kSizes[li];
        const uLong exp_crc = real_crc32(seed, buf, (uInt)n);
        const uLong exp_adler = real_adler32(seed, buf, (uInt)n);

        (void)kwfex_thunk_crc32_z_ex(seed, buf, n, &got);
        CHECK(got == exp_crc);

        (void)kwfex_thunk_adler32_z_ex(seed, buf, n, &got);
        CHECK(got == exp_adler);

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
        }
      }
    }

    kwfex_thunk_guest_get_stats(&st);
    CHECK(st.thunk_ok == 0u && st.bytes_thunked == 0u);
    CHECK(st.fallback_builtin_sw > 0u);
  }

  free(buf);
  printf("PASS [H3_ZLIB13_ORACLE] zlib=%s empty_divergences=0 noncanon_divergences=0 split_mismatches=0 over_1mib_ok=1 thunk_ok=0\n",
         real_ver());
  dlclose(dl);
  return 0;
}

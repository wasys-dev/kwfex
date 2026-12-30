// SPDX-License-Identifier: MIT
#include "checksum_service.h"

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

  // 4. Known-answer vectors.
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

  // 5. Empty buffer semantics (NULL vs non-NULL).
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

  // 6. Sub-slice offset + len and streaming equivalence.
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

  // 7. Cross-check against zlib across edge sizes + max_len boundary.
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

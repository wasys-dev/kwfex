/* SPDX-License-Identifier: MIT */
/*
 * CI-only fake libz defining ONLY plain uInt crc32() and adler32() (omitting
 * crc32_z and adler32_z) to prove kwfex_zlib_preload.c's *_z fast path falls
 * back directly to real crc32/adler32 with zero locks and zero stats RMWs.
 */
#include "kwfex_zlib_thunk.h"

#include <stdatomic.h>
#include <stdint.h>

static _Atomic uint64_t g_crc_calls;
static _Atomic uint64_t g_adler_calls;

uLong crc32(uLong crc, const Bytef *buf, uInt len) {
  atomic_fetch_add_explicit(&g_crc_calls, 1u, memory_order_relaxed);
  if (buf == Z_NULL) return 0UL;
  uint32_t c = (uint32_t)crc ^ 0xffffffffu;
  for (uInt i = 0u; i < len; ++i) {
    c ^= buf[i];
    for (int b = 0; b < 8; ++b) {
      uint32_t mask = 0u - (c & 1u);
      c = (c >> 1) ^ (0xedb88320u & mask);
    }
  }
  return (uLong)(c ^ 0xffffffffu);
}

uLong adler32(uLong adler, const Bytef *buf, uInt len) {
  enum { K_MOD = 65521u, K_NMAX = 5552u };
  atomic_fetch_add_explicit(&g_adler_calls, 1u, memory_order_relaxed);
  if (buf == Z_NULL) return 1UL;
  uint32_t s1 = (uint32_t)(adler & 0xffffu) % K_MOD;
  uint32_t s2 = (uint32_t)((adler >> 16) & 0xffffu) % K_MOD;
  const Bytef *p = buf;
  uInt rem = len;
  while (rem > 0u) {
    uInt n = (rem > K_NMAX) ? K_NMAX : rem;
    rem -= n;
    for (uInt i = 0u; i < n; ++i) {
      s1 += p[i];
      s2 += s1;
    }
    p += n;
    s1 %= K_MOD;
    s2 %= K_MOD;
  }
  return (uLong)((s2 << 16) | s1);
}

uint64_t kwfex_fake_crc32_calls(void) {
  return atomic_load_explicit(&g_crc_calls, memory_order_relaxed);
}

uint64_t kwfex_fake_adler32_calls(void) {
  return atomic_load_explicit(&g_adler_calls, memory_order_relaxed);
}

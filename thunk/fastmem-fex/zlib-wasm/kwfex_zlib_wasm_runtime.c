/* SPDX-License-Identifier: MIT */
/*
 * Minimal freestanding wasm32 runtime helpers for real zlib 1.3.1 (-DZ_SOLO)
 * inside the single resident browser-safe host Wasm instance.
 *
 * Provides:
 *   - Resettable 512 KiB aligned bump arena for zlib's zcalloc/zcfree
 *     (zero malloc/free, zero memory.grow, zero stale state across calls!)
 *   - Minimal memcpy/memmove/memset/memcmp
 */
#include <stddef.h>
#include <stdint.h>

#define KWFEX_ZW_HEAP_CAP UINT32_C(524288) /* 512 KiB (inflate needs ~40 KiB) */

static _Alignas(16) uint8_t g_zw_heap[KWFEX_ZW_HEAP_CAP];
static uint32_t g_zw_heap_top = 0u;
static uint32_t g_zw_heap_peak = 0u;
static uint32_t g_zw_alloc_count = 0u;

void kwfex_zw_heap_reset(void) {
  /* Clear only used prefix for fast per-call reset with zero stale data. */
  for (uint32_t i = 0u; i < g_zw_heap_top; ++i) {
    g_zw_heap[i] = 0u;
  }
  g_zw_heap_top = 0u;
  g_zw_alloc_count = 0u;
}

uint32_t kwfex_zw_heap_peak(void) {
  return g_zw_heap_peak;
}

void *zcalloc(void *opaque, unsigned items, unsigned size) {
  (void)opaque;
  if (items == 0u || size == 0u) return NULL;
  const uint64_t raw = (uint64_t)items * (uint64_t)size;
  if (raw > (uint64_t)KWFEX_ZW_HEAP_CAP) return NULL;
  const uint32_t aligned = ((uint32_t)raw + 15u) & ~15u;
  if (aligned > KWFEX_ZW_HEAP_CAP - g_zw_heap_top) return NULL;
  uint8_t *p = g_zw_heap + g_zw_heap_top;
  g_zw_heap_top += aligned;
  if (g_zw_heap_top > g_zw_heap_peak) g_zw_heap_peak = g_zw_heap_top;
  g_zw_alloc_count++;
  for (uint32_t i = 0u; i < aligned; ++i) p[i] = 0u;
  return p;
}

void zcfree(void *opaque, void *ptr) {
  (void)opaque;
  (void)ptr;
  /* Arena is reset before & after every synchronous uncompress() call. */
}

__attribute__((used))
void *memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0u; i < n; ++i) d[i] = s[i];
  return dst;
}

__attribute__((used))
void *memmove(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  if (d == s || n == 0u) return dst;
  if (d < s) {
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
  } else {
    for (size_t i = n; i > 0u; --i) d[i - 1u] = s[i - 1u];
  }
  return dst;
}

__attribute__((used))
void *memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t b = (uint8_t)(unsigned int)c;
  for (size_t i = 0u; i < n; ++i) d[i] = b;
  return dst;
}

__attribute__((used))
int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a;
  const uint8_t *pb = (const uint8_t *)b;
  for (size_t i = 0u; i < n; ++i) {
    if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
  }
  return 0;
}

/* SPDX-License-Identifier: MIT
 * Freestanding libc hooks for real upstream libpng 1.6.44 linked directly
 * against real upstream zlib 1.3.1 (reuses kwfex_z_priv_alloc/free so both
 * libraries share one private mem0 heap with zero WASI imports!).
 */
#include <stddef.h>
#include <stdint.h>

extern void *kwfex_z_priv_alloc(void *opaque, unsigned int items, unsigned int size);
extern void  kwfex_z_priv_free(void *opaque, void *addr);
extern void *memset(void *dst, int c, size_t n);

void *malloc(size_t n) {
  return kwfex_z_priv_alloc(NULL, 1u, (unsigned int)n);
}

void *calloc(size_t nmemb, size_t size) {
  if (nmemb != 0u && size > SIZE_MAX / nmemb) return NULL;
  void *p = kwfex_z_priv_alloc(NULL, (unsigned int)nmemb, (unsigned int)size);
  if (p) memset(p, 0, nmemb * size);
  return p;
}

void free(void *ptr) {
  kwfex_z_priv_free(NULL, ptr);
}

void abort(void) {
  __builtin_trap();
}

int abs(int x) {
  return x < 0 ? -x : x;
}

void *memchr(const void *s, int c, size_t n) {
  const uint8_t *p = (const uint8_t *)s;
  const uint8_t v = (uint8_t)c;
  for (size_t i = 0; i < n; ++i) {
    if (p[i] == v) return (void *)(p + i);
  }
  return NULL;
}

int strcmp(const char *a, const char *b) {
  while (*a && (*a == *b)) { ++a; ++b; }
  return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    if (a[i] != b[i] || a[i] == '\0') return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
  }
  return 0;
}

char *strncpy(char *dst, const char *src, size_t n) {
  size_t i = 0;
  for (; i < n && src[i] != '\0'; ++i) dst[i] = src[i];
  for (; i < n; ++i) dst[i] = '\0';
  return dst;
}

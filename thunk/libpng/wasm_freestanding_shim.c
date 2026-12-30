/* SPDX-License-Identifier: MIT */
/*
 * Minimal freestanding C runtime + bounded coalescing heap + Wasm SjLj support
 * for kwfex_libpng_service_wasm{32,64}.wasm (zero libc / zero WASI / zero JS imports).
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int errno = 0;

/* -------------------------------------------------------------------------- */
/* Bounded static BSS heap with exact live-byte & peak-byte tracking          */
/* -------------------------------------------------------------------------- */
#define KW_HEAP_BYTES (32u * 1024u * 1024u)
#define KW_ALIGN      16u

typedef struct blk_hdr {
  size_t size;           /* usable payload bytes (aligned to KW_ALIGN) */
  uint32_t in_use;
  uint32_t pad;
  struct blk_hdr *prev;
  struct blk_hdr *next;
} blk_hdr_t;

static _Alignas(16) uint8_t g_heap[KW_HEAP_BYTES];
static blk_hdr_t *g_head = NULL;
static size_t g_live_bytes = 0u;
static size_t g_live_blocks = 0u;
static size_t g_peak_bytes = 0u;

static size_t align_up(size_t n) {
  if (n == 0u) return KW_ALIGN;
  if (n > (size_t)-1 - (KW_ALIGN - 1u)) return 0u;
  return (n + (KW_ALIGN - 1u)) & ~(size_t)(KW_ALIGN - 1u);
}

static size_t hdr_size(void) {
  return (sizeof(blk_hdr_t) + (KW_ALIGN - 1u)) & ~(size_t)(KW_ALIGN - 1u);
}

static void heap_init_if_needed(void) {
  if (g_head != NULL) return;
  g_head = (blk_hdr_t *)g_heap;
  g_head->size = KW_HEAP_BYTES - hdr_size();
  g_head->in_use = 0u;
  g_head->pad = 0u;
  g_head->prev = NULL;
  g_head->next = NULL;
  g_live_bytes = 0u;
  g_live_blocks = 0u;
  g_peak_bytes = 0u;
}

void kwfex_wasm_heap_reset(void) {
  g_head = NULL;
  heap_init_if_needed();
}

size_t kwfex_wasm_heap_live_bytes(void) { return g_live_bytes; }
size_t kwfex_wasm_heap_live_blocks(void) { return g_live_blocks; }
size_t kwfex_wasm_heap_peak_bytes(void) { return g_peak_bytes; }

void *malloc(size_t n) {
  heap_init_if_needed();
  const size_t need = align_up(n);
  if (need == 0u || need > KW_HEAP_BYTES - hdr_size()) {
    return NULL;
  }
  const size_t hs = hdr_size();
  for (blk_hdr_t *b = g_head; b != NULL; b = b->next) {
    if (b->in_use || b->size < need) continue;
    if (b->size >= need + hs + KW_ALIGN) {
      blk_hdr_t *rem = (blk_hdr_t *)((uint8_t *)b + hs + need);
      rem->size = b->size - need - hs;
      rem->in_use = 0u;
      rem->pad = 0u;
      rem->prev = b;
      rem->next = b->next;
      if (b->next) b->next->prev = rem;
      b->next = rem;
      b->size = need;
    }
    b->in_use = 1u;
    g_live_bytes += b->size;
    g_live_blocks += 1u;
    if (g_live_bytes > g_peak_bytes) g_peak_bytes = g_live_bytes;
    return (uint8_t *)b + hs;
  }
  return NULL;
}

void free(void *ptr) {
  if (!ptr) return;
  heap_init_if_needed();
  const size_t hs = hdr_size();
  blk_hdr_t *b = (blk_hdr_t *)((uint8_t *)ptr - hs);
  if (!b->in_use) return;
  b->in_use = 0u;
  g_live_bytes -= b->size;
  g_live_blocks -= 1u;

  /* Coalesce with next free block. */
  if (b->next && !b->next->in_use) {
    blk_hdr_t *nx = b->next;
    b->size += hs + nx->size;
    b->next = nx->next;
    if (nx->next) nx->next->prev = b;
  }
  /* Coalesce with prev free block. */
  if (b->prev && !b->prev->in_use) {
    blk_hdr_t *pv = b->prev;
    pv->size += hs + b->size;
    pv->next = b->next;
    if (b->next) b->next->prev = pv;
  }
}

void *calloc(size_t nmemb, size_t size) {
  if (nmemb != 0u && size > (size_t)-1 / nmemb) return NULL;
  const size_t total = nmemb * size;
  void *p = malloc(total);
  if (p) memset(p, 0, total);
  return p;
}

void *realloc(void *ptr, size_t size) {
  if (!ptr) return malloc(size);
  if (size == 0u) {
    free(ptr);
    return NULL;
  }
  const size_t hs = hdr_size();
  blk_hdr_t *b = (blk_hdr_t *)((uint8_t *)ptr - hs);
  if (b->size >= size) return ptr;
  void *np = malloc(size);
  if (!np) return NULL;
  memcpy(np, ptr, b->size);
  free(ptr);
  return np;
}

_Noreturn void abort(void) {
  __builtin_trap();
}

/* -------------------------------------------------------------------------- */
/* Minimal string/memory primitives                                           */
/* -------------------------------------------------------------------------- */
void *memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0u; i < n; ++i) d[i] = s[i];
  return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  if (d < s) {
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
  } else if (d > s) {
    for (size_t i = n; i > 0u; --i) d[i - 1u] = s[i - 1u];
  }
  return dst;
}

void *memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t v = (uint8_t)c;
  for (size_t i = 0u; i < n; ++i) d[i] = v;
  return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a;
  const uint8_t *pb = (const uint8_t *)b;
  for (size_t i = 0u; i < n; ++i) {
    if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
  }
  return 0;
}

size_t strlen(const char *s) {
  size_t n = 0u;
  while (s[n] != '\0') ++n;
  return n;
}

char *strncpy(char *dst, const char *src, size_t n) {
  size_t i = 0u;
  for (; i < n && src[i] != '\0'; ++i) dst[i] = src[i];
  for (; i < n; ++i) dst[i] = '\0';
  return dst;
}

int strcmp(const char *a, const char *b) {
  while (*a && *a == *b) { ++a; ++b; }
  return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int strncmp(const char *a, const char *b, size_t n) {
  for (size_t i = 0u; i < n; ++i) {
    if (a[i] != b[i] || a[i] == '\0') return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
  }
  return 0;
}

void *memchr(const void *s, int c, size_t n) {
  const uint8_t *p = (const uint8_t *)s;
  const uint8_t v = (uint8_t)c;
  for (size_t i = 0u; i < n; ++i) {
    if (p[i] == v) return (void *)(p + i);
  }
  return NULL;
}

/* -------------------------------------------------------------------------- */
/* Wasm native EH SjLj helpers (zero JS imports; paired with wasm_sjlj.S)     */
/* -------------------------------------------------------------------------- */
typedef struct kw_sjlj_env {
  void *func_id;
  uint32_t label;
  uint32_t pad;
} kw_sjlj_env_t;

typedef struct kw_longjmp_args {
  void *env;
  int val;
} kw_longjmp_args_t;

static kw_longjmp_args_t g_lj_args;

void __wasm_setjmp(void *env, uint32_t label, void *func_invocation_id) {
  kw_sjlj_env_t *b = (kw_sjlj_env_t *)env;
  b->func_id = func_invocation_id;
  b->label = label;
}

uint32_t __wasm_setjmp_test(void *env, void *func_invocation_id) {
  const kw_sjlj_env_t *b = (const kw_sjlj_env_t *)env;
  return (b->func_id == func_invocation_id) ? b->label : 0u;
}

void *__kwfex_pack_lj_args(void *env, int val) {
  g_lj_args.env = env;
  g_lj_args.val = (val == 0) ? 1 : val;
  return (void *)&g_lj_args;
}

/* zlib Z_SOLO allocator hooks (routes straight into tracked static heap). */
void *zcalloc(void *opaque, unsigned items, unsigned size) {
  (void)opaque;
  return calloc((size_t)items, (size_t)size);
}

void zcfree(void *opaque, void *ptr) {
  (void)opaque;
  free(ptr);
}

#ifdef __wasm64__
/* Freestanding compiler-rt helper for 128-bit multiply emitted by pngmem.c on wasm64. */
__int128 __multi3(__int128 a, __int128 b) {
  const uint64_t al = (uint64_t)a;
  const uint64_t ah = (uint64_t)((unsigned __int128)a >> 64);
  const uint64_t bl = (uint64_t)b;
  const uint64_t bh = (uint64_t)((unsigned __int128)b >> 64);
  const uint64_t a0 = al & 0xffffffffu, a1 = al >> 32;
  const uint64_t b0 = bl & 0xffffffffu, b1 = bl >> 32;
  const uint64_t p00 = a0 * b0;
  const uint64_t p01 = a0 * b1;
  const uint64_t p10 = a1 * b0;
  const uint64_t p11 = a1 * b1;
  const uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
  const uint64_t lo = (p00 & 0xffffffffu) | (mid << 32);
  const uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32) + (al * bh) + (ah * bl);
  return (__int128)(((unsigned __int128)hi << 64) | (unsigned __int128)lo);
}
#endif

/* SPDX-License-Identifier: MIT
 * Freestanding libc + 1 MiB private mem0 freelist allocator for real upstream
 * zlib 1.3.1 (-DZ_SOLO) on wasm32 & wasm64 (zero WASI, zero env.memset/memcpy).
 */
#include <stddef.h>
#include <stdint.h>

void *memcpy(void *dst, const void *src, size_t n) {
  volatile uint8_t *d = (volatile uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0; i < n; ++i) d[i] = s[i];
  return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
  volatile uint8_t *d = (volatile uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  if ((uintptr_t)d < (uintptr_t)s) {
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
  } else if ((uintptr_t)d > (uintptr_t)s) {
    for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
  }
  return dst;
}
void *memset(void *dst, int c, size_t n) {
  volatile uint8_t *d = (volatile uint8_t *)dst;
  const uint8_t v = (uint8_t)c;
  for (size_t i = 0; i < n; ++i) d[i] = v;
  return dst;
}
int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a;
  const uint8_t *pb = (const uint8_t *)b;
  for (size_t i = 0; i < n; ++i) {
    if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
  }
  return 0;
}
size_t strlen(const char *s) {
  size_t n = 0;
  while (s && s[n] != '\0') ++n;
  return n;
}

#define KWFEX_Z_HEAP_BYTES (1024u * 1024u)
typedef struct z_blk {
  size_t size;
  size_t used;
  struct z_blk *next;
  size_t pad;
} z_blk_t;

static uint8_t g_z_heap[KWFEX_Z_HEAP_BYTES] __attribute__((aligned(16)));
static z_blk_t *g_z_head = NULL;
static uint32_t g_z_allocs = 0u;
static uint32_t g_z_frees = 0u;

static inline size_t align16(size_t n) { return (n + 15u) & ~(size_t)15u; }

static void z_heap_init(void) {
  if (!g_z_head) {
    g_z_head = (z_blk_t *)g_z_heap;
    g_z_head->size = KWFEX_Z_HEAP_BYTES - sizeof(z_blk_t);
    g_z_head->used = 0u;
    g_z_head->next = NULL;
    g_z_head->pad = 0u;
  }
}

static void z_coalesce(void) {
  z_blk_t *cur = g_z_head;
  while (cur && cur->next) {
    if (!cur->used && !cur->next->used &&
        (uint8_t *)cur + sizeof(z_blk_t) + cur->size == (uint8_t *)cur->next) {
      cur->size += sizeof(z_blk_t) + cur->next->size;
      cur->next = cur->next->next;
    } else {
      cur = cur->next;
    }
  }
}

void *kwfex_z_priv_alloc(void *opaque, unsigned int items, unsigned int size) {
  (void)opaque;
  z_heap_init();
  const size_t total = (size_t)items * (size_t)size;
  if (items != 0u && total / items != size) return NULL;
  const size_t need = align16(total ? total : 16u);
  if (need < total) return NULL;
  z_blk_t *cur = g_z_head;
  while (cur) {
    if (!cur->used && cur->size >= need) {
      if (cur->size >= need + sizeof(z_blk_t) + 16u) {
        z_blk_t *rem = (z_blk_t *)((uint8_t *)cur + sizeof(z_blk_t) + need);
        rem->size = cur->size - need - sizeof(z_blk_t);
        rem->used = 0u;
        rem->next = cur->next;
        rem->pad = 0u;
        cur->size = need;
        cur->next = rem;
      }
      cur->used = 1u;
      g_z_allocs++;
      return (uint8_t *)cur + sizeof(z_blk_t);
    }
    cur = cur->next;
  }
  return NULL;
}

void kwfex_z_priv_free(void *opaque, void *addr) {
  (void)opaque;
  if (!addr) return;
  z_blk_t *blk = (z_blk_t *)((uint8_t *)addr - sizeof(z_blk_t));
  if (blk->used) {
    blk->used = 0u;
    g_z_frees++;
    z_coalesce();
  }
}

uint32_t kwfex_z_priv_alloc_count(void) { return g_z_allocs; }
uint32_t kwfex_z_priv_free_count(void) { return g_z_frees; }

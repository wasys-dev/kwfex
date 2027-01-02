/* SPDX-License-Identifier: MIT
 * Freestanding libc + 1 MiB private mem0 freelist allocator for real upstream
 * zlib 1.3.1 (-DZ_SOLO) on wasm32 & wasm64 (zero WASI, zero env.memset/memcpy).
 */
#include <stddef.h>
#include <stdint.h>

typedef uint64_t __attribute__((__aligned__(1))) kwfex_u64_ua;

void *memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  size_t i = 0u;
  for (; i + 8u <= n; i += 8u) *(kwfex_u64_ua *)(d + i) = *(const kwfex_u64_ua *)(s + i);
  for (; i < n; ++i) d[i] = s[i];
  return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  if ((uintptr_t)d < (uintptr_t)s) {
    size_t i = 0u;
    for (; i + 8u <= n; i += 8u) *(kwfex_u64_ua *)(d + i) = *(const kwfex_u64_ua *)(s + i);
    for (; i < n; ++i) d[i] = s[i];
  } else if ((uintptr_t)d > (uintptr_t)s) {
    size_t rem = n;
    while (rem >= 8u) {
      rem -= 8u;
      *(kwfex_u64_ua *)(d + rem) = *(const kwfex_u64_ua *)(s + rem);
    }
    while (rem > 0u) {
      rem--;
      d[rem] = s[rem];
    }
  }
  return dst;
}
void *memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t v = (uint8_t)c;
  const uint64_t v8 = (uint64_t)v * 0x0101010101010101ull;
  size_t i = 0u;
  for (; i + 8u <= n; i += 8u) *(kwfex_u64_ua *)(d + i) = v8;
  for (; i < n; ++i) d[i] = v;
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

#define KWFEX_Z_HEAP_BYTES  (512u * 1024u)
#define KWFEX_Z_ARENA_BYTES (512u * 1024u)
typedef struct z_blk {
  size_t size;
  size_t used;
  struct z_blk *next;
  size_t pad;
} z_blk_t;

static uint8_t g_z_heap[KWFEX_Z_HEAP_BYTES] __attribute__((aligned(16)));
static uint8_t g_z_arena[KWFEX_Z_ARENA_BYTES] __attribute__((aligned(16)));
static z_blk_t *g_z_head = NULL;
static uint32_t g_z_allocs = 0u;
static uint32_t g_z_frees = 0u;
static uint32_t g_z_arena_active = 0u;
static uint32_t g_z_arena_pos = 0u;
static uint32_t g_z_arena_fallbacks = 0u;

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
  const size_t total = (size_t)items * (size_t)size;
  if (items != 0u && total / items != size) return NULL;
  const size_t need = align16(total ? total : 16u);
  if (need < total) return NULL;
  /* O(1) scoped bump-arena fast path (zero freelist scan / zero coalesce!). */
  if (g_z_arena_active) {
    if (need <= KWFEX_Z_ARENA_BYTES - g_z_arena_pos) {
      void *p = g_z_arena + g_z_arena_pos;
      g_z_arena_pos += (uint32_t)need;
      g_z_allocs++;
      return p;
    }
    g_z_arena_fallbacks++;
  }
  z_heap_init();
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
  const uintptr_t p = (uintptr_t)addr;
  const uintptr_t ab = (uintptr_t)g_z_arena;
  if (p >= ab && p < ab + KWFEX_Z_ARENA_BYTES) {
    g_z_frees++;
    return;
  }
  z_blk_t *blk = (z_blk_t *)((uint8_t *)addr - sizeof(z_blk_t));
  if (blk->used) {
    blk->used = 0u;
    g_z_frees++;
    z_coalesce();
  }
}

void kwfex_z_arena_begin(void) { g_z_arena_active = 1u; g_z_arena_pos = 0u; }
void kwfex_z_arena_reset(void) { g_z_arena_pos = 0u; }
void kwfex_z_arena_end(void)   { g_z_arena_active = 0u; g_z_arena_pos = 0u; }
uint32_t kwfex_z_arena_fallbacks(void) { return g_z_arena_fallbacks; }
uint32_t kwfex_z_priv_alloc_count(void) { return g_z_allocs; }
uint32_t kwfex_z_priv_free_count(void) { return g_z_frees; }

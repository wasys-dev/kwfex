/* SPDX-License-Identifier: MIT
 * Freestanding libc + bounded private mem0 freelist allocator for real upstream
 * FreeType 2.13.3 on wasm32 & wasm64 (zero WASI, zero libc, zero env.memset).
 */
#include <stddef.h>
#include <stdint.h>

#define KWFEX_FT_HEAP_BYTES (2u * 1024u * 1024u)
#ifndef KWFEX_FT_GROW_PAGES_MAX
#define KWFEX_FT_GROW_PAGES_MAX 160u /* up to 10 MiB on demand beyond the 2 MiB static heap */
#endif
#define KWFEX_WASM_PAGE_BYTES 65536u

typedef struct kwfex_ft_blk {
  size_t size; /* payload bytes, 16-byte aligned */
  size_t used; /* 1 = allocated, 0 = free */
  struct kwfex_ft_blk *next;
  size_t pad;
} kwfex_ft_blk_t;

static uint8_t g_ft_heap[KWFEX_FT_HEAP_BYTES] __attribute__((aligned(16)));
static kwfex_ft_blk_t *g_ft_head = NULL;
static uint32_t g_ft_alloc_count = 0u;
static uint32_t g_ft_free_count = 0u;
static size_t g_ft_bytes_live = 0u;
static size_t g_ft_grown_pages = 0u;

static inline size_t align16(size_t n) {
  return (n + 15u) & ~(size_t)15u;
}

static void heap_init_once(void) {
  if (!g_ft_head) {
    g_ft_head = (kwfex_ft_blk_t *)g_ft_heap;
    g_ft_head->size = KWFEX_FT_HEAP_BYTES - sizeof(kwfex_ft_blk_t);
    g_ft_head->used = 0u;
    g_ft_head->next = NULL;
    g_ft_head->pad = 0u;
  }
}

void *kwfex_ft_memcpy(void *dst, const void *src, size_t n) {
  volatile uint8_t *d = (volatile uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0; i < n; ++i) d[i] = s[i];
  return dst;
}

void *kwfex_ft_memmove(void *dst, const void *src, size_t n) {
  volatile uint8_t *d = (volatile uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  if ((uintptr_t)d < (uintptr_t)s) {
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
  } else if ((uintptr_t)d > (uintptr_t)s) {
    for (size_t i = n; i > 0; --i) d[i - 1] = s[i - 1];
  }
  return dst;
}

void *kwfex_ft_memset(void *dst, int c, size_t n) {
  volatile uint8_t *d = (volatile uint8_t *)dst;
  const uint8_t v = (uint8_t)c;
  for (size_t i = 0; i < n; ++i) d[i] = v;
  return dst;
}

/* Also export standard names in case Clang emits a compiler-inserted libcall. */
void *memcpy(void *dst, const void *src, size_t n) { return kwfex_ft_memcpy(dst, src, n); }
void *memmove(void *dst, const void *src, size_t n) { return kwfex_ft_memmove(dst, src, n); }
void *memset(void *dst, int c, size_t n) { return kwfex_ft_memset(dst, c, n); }

int kwfex_ft_memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a;
  const uint8_t *pb = (const uint8_t *)b;
  for (size_t i = 0; i < n; ++i) {
    if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
  }
  return 0;
}

void *kwfex_ft_memchr(const void *s, int c, size_t n) {
  const uint8_t *p = (const uint8_t *)s;
  const uint8_t v = (uint8_t)c;
  for (size_t i = 0; i < n; ++i) {
    if (p[i] == v) return (void *)(p + i);
  }
  return NULL;
}

size_t kwfex_ft_strlen(const char *s) {
  size_t n = 0;
  while (s && s[n] != '\0') ++n;
  return n;
}

int kwfex_ft_strcmp(const char *a, const char *b) {
  while (*a && (*a == *b)) { ++a; ++b; }
  return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int kwfex_ft_strncmp(const char *a, const char *b, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    if (a[i] != b[i] || a[i] == '\0') return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
  }
  return 0;
}

char *kwfex_ft_strcpy(char *dst, const char *src) {
  char *d = dst;
  while ((*d++ = *src++) != '\0') {}
  return dst;
}

char *kwfex_ft_strncpy(char *dst, const char *src, size_t n) {
  size_t i = 0;
  for (; i < n && src[i] != '\0'; ++i) dst[i] = src[i];
  for (; i < n; ++i) dst[i] = '\0';
  return dst;
}

char *kwfex_ft_strcat(char *dst, const char *src) {
  char *d = dst + kwfex_ft_strlen(dst);
  while ((*d++ = *src++) != '\0') {}
  return dst;
}

char *kwfex_ft_strrchr(const char *s, int c) {
  const char *last = NULL;
  const char ch = (char)c;
  for (;;) {
    if (*s == ch) last = s;
    if (*s == '\0') break;
    ++s;
  }
  return (char *)last;
}

char *kwfex_ft_strstr(const char *hay, const char *ndl) {
  if (!*ndl) return (char *)hay;
  for (; *hay; ++hay) {
    const char *h = hay, *n = ndl;
    while (*h && *n && *h == *n) { ++h; ++n; }
    if (!*n) return (char *)hay;
  }
  return NULL;
}

static void swap_bytes(uint8_t *a, uint8_t *b, size_t size) {
  for (size_t i = 0; i < size; ++i) {
    uint8_t t = a[i];
    a[i] = b[i];
    b[i] = t;
  }
}

void kwfex_ft_qsort(void *base, size_t nmemb, size_t size,
                    int (*cmp)(const void *, const void *)) {
  if (!base || nmemb < 2 || size == 0 || !cmp) return;
  uint8_t *arr = (uint8_t *)base;
  /* Simple Shell sort: deterministic, zero recursion, zero stack bloat. */
  for (size_t gap = nmemb / 2; gap > 0; gap /= 2) {
    for (size_t i = gap; i < nmemb; ++i) {
      for (size_t j = i; j >= gap; j -= gap) {
        uint8_t *a = arr + (j - gap) * size;
        uint8_t *b = arr + j * size;
        if (cmp(a, b) <= 0) break;
        swap_bytes(a, b, size);
      }
    }
  }
}

long kwfex_ft_strtol(const char *nptr, char **endptr, int base) {
  const char *s = nptr;
  while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') ++s;
  int neg = 0;
  if (*s == '-') { neg = 1; ++s; }
  else if (*s == '+') { ++s; }
  if (base == 0) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
    else if (s[0] == '0') { base = 8; ++s; }
    else { base = 10; }
  } else if (base == 16 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    s += 2;
  }
  unsigned long acc = 0;
  while (*s) {
    int d;
    if (*s >= '0' && *s <= '9') d = *s - '0';
    else if (*s >= 'a' && *s <= 'f') d = 10 + (*s - 'a');
    else if (*s >= 'A' && *s <= 'F') d = 10 + (*s - 'A');
    else break;
    if (d >= base) break;
    acc = acc * (unsigned long)base + (unsigned long)d;
    ++s;
  }
  if (endptr) *endptr = (char *)s;
  return neg ? -(long)acc : (long)acc;
}

static void coalesce_free(void) {
  kwfex_ft_blk_t *cur = g_ft_head;
  while (cur && cur->next) {
    if (!cur->used && !cur->next->used &&
        (uint8_t *)cur + sizeof(kwfex_ft_blk_t) + cur->size == (uint8_t *)cur->next) {
      cur->size += sizeof(kwfex_ft_blk_t) + cur->next->size;
      cur->next = cur->next->next;
    } else {
      cur = cur->next;
    }
  }
}

/* Grow only the original private linear memory 0. Group E lowering remaps
 * memory.size and memory.grow to the private memory index, never the backing.
 * Newly grown blocks join the same reclaiming list as the static heap. */
static int grow_private_heap(size_t need) {
#if defined(__wasm__)
  if (g_ft_grown_pages >= KWFEX_FT_GROW_PAGES_MAX) return 0;
  size_t pages = (need + sizeof(kwfex_ft_blk_t) + KWFEX_WASM_PAGE_BYTES - 1u) / KWFEX_WASM_PAGE_BYTES;
  const size_t remaining = KWFEX_FT_GROW_PAGES_MAX - g_ft_grown_pages;
  if (pages > remaining) pages = remaining;
  const size_t old_pages = __builtin_wasm_memory_size(0);
  if (old_pages > SIZE_MAX / KWFEX_WASM_PAGE_BYTES ||
      pages > SIZE_MAX / KWFEX_WASM_PAGE_BYTES - old_pages) return 0;
  const size_t start = __builtin_wasm_memory_grow(0, pages);
  if (start == (size_t)-1) return 0;
  kwfex_ft_blk_t *block = (kwfex_ft_blk_t *)(uintptr_t)(start * KWFEX_WASM_PAGE_BYTES);
  block->size = pages * KWFEX_WASM_PAGE_BYTES - sizeof(*block);
  block->used = 0u;
  block->next = NULL;
  block->pad = 0u;
  kwfex_ft_blk_t *tail = g_ft_head;
  while (tail->next) tail = tail->next;
  tail->next = block;
  g_ft_grown_pages += pages;
  coalesce_free();
  return 1;
#else
  (void)need;
  return 0;
#endif
}

void *kwfex_ft_priv_alloc(size_t size) {
  heap_init_once();
  if (size == 0) size = 16;
  const size_t need = align16(size);
  if (need < size || need > KWFEX_FT_HEAP_BYTES + KWFEX_FT_GROW_PAGES_MAX * KWFEX_WASM_PAGE_BYTES) return NULL;
  kwfex_ft_blk_t *cur;
retry:
  cur = g_ft_head;
  while (cur) {
    if (!cur->used && cur->size >= need) {
      if (cur->size >= need + sizeof(kwfex_ft_blk_t) + 16u) {
        kwfex_ft_blk_t *rem = (kwfex_ft_blk_t *)((uint8_t *)cur + sizeof(kwfex_ft_blk_t) + need);
        rem->size = cur->size - need - sizeof(kwfex_ft_blk_t);
        rem->used = 0u;
        rem->next = cur->next;
        rem->pad = 0u;
        cur->size = need;
        cur->next = rem;
      }
      cur->used = 1u;
      g_ft_alloc_count++;
      g_ft_bytes_live += cur->size;
      return (uint8_t *)cur + sizeof(kwfex_ft_blk_t);
    }
    cur = cur->next;
  }
  if (grow_private_heap(need)) goto retry;
  return NULL;
}

void *kwfex_ft_priv_calloc(size_t nmemb, size_t size) {
  if (nmemb != 0 && size > SIZE_MAX / nmemb) return NULL;
  const size_t total = nmemb * size;
  void *p = kwfex_ft_priv_alloc(total);
  if (p) kwfex_ft_memset(p, 0, total);
  return p;
}

void kwfex_ft_priv_free(void *ptr) {
  if (!ptr) return;
  kwfex_ft_blk_t *blk = (kwfex_ft_blk_t *)((uint8_t *)ptr - sizeof(kwfex_ft_blk_t));
  if (blk->used) {
    blk->used = 0u;
    g_ft_free_count++;
    if (g_ft_bytes_live >= blk->size) g_ft_bytes_live -= blk->size;
    coalesce_free();
  }
}

void *kwfex_ft_priv_realloc(void *ptr, size_t new_size) {
  if (!ptr) return kwfex_ft_priv_alloc(new_size);
  if (new_size == 0) {
    kwfex_ft_priv_free(ptr);
    return NULL;
  }
  if (new_size > SIZE_MAX - 15u) return NULL;
  kwfex_ft_blk_t *blk = (kwfex_ft_blk_t *)((uint8_t *)ptr - sizeof(kwfex_ft_blk_t));
  const size_t need = align16(new_size);
  if (blk->size >= need) return ptr;
  void *np = kwfex_ft_priv_alloc(new_size);
  if (!np) return NULL;
  kwfex_ft_memcpy(np, ptr, blk->size);
  kwfex_ft_priv_free(ptr);
  return np;
}

uint32_t kwfex_ft_priv_alloc_count(void) { return g_ft_alloc_count; }
uint32_t kwfex_ft_priv_free_count(void) { return g_ft_free_count; }
uint32_t kwfex_ft_priv_bytes_live(void) { return (uint32_t)g_ft_bytes_live; }

/* Minimal ftsystem.c symbol stubs referenced by ftinit.c / ftobjs.c (we always
 * initialize via FT_New_Library + FT_New_Memory_Face, never path-based IO). */
void *FT_New_Memory(void) { return NULL; }
void  FT_Done_Memory(void *memory) { (void)memory; }
int   FT_Stream_Open(void *stream, const char *filepathname) {
  (void)stream;
  (void)filepathname;
  return 0x07; /* FT_Err_Unimplemented_Feature */
}

/* Called by src/smooth/smooth.c (ftgrays.c) when ftdebug.c is omitted. */
void FT_Trace_Disable(void) {}
void FT_Trace_Enable(void) {}

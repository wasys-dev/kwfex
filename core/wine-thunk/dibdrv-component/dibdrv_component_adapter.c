/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Unified whole-component Wine 11.0 `dib_driver` (6/6 verbatim TUs) adapter
 * targeting BOTH:
 *   - wasm64 zero-copy multi-memory `mem1` (`wine-dibdrv-component-mem1.wasm`),
 *     linked directly with `wine-primitives-simd-il2.o`, `wine-preflight.o`, and
 *     `wine_mem1_runtime_helpers.o` (ZERO cross-module KPF1 bridge, ZERO env.*
 *     or wasi_* imports, copy_b2p=0, copy_p2b=0).
 *   - native x86-64 oracle (`dibdrv_native_oracle`) compiled from the exact same
 *     pinned Wine 11.0 db11d0fe sources for bit-exact SHA-256 verification.
 *
 * Pure boundary shims only (zero upstream Wine source copied into repo!).
 */
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__wasm64__)
#  define KWFEX_COMP_WASM64 1
#else
#  define KWFEX_COMP_WASM64 0
#endif

#include "ntgdi_private.h"
#include "dibdrv.h"
#include "kwfex_dibdrv_prim_contract_v1.h"
#include "dibdrv_kdf2_contract.h"

/* ============================================================================
 * 1. Guest `mem0` access abstraction (zero-copy `page_slice` on wasm64; direct
 *    RAM on native x86-64 oracle).
 * ============================================================================ */
#if KWFEX_COMP_WASM64
extern int32_t kwfex_mem1_dispatch_v1(const void *req_ptr, int32_t *status_out);
extern void    kwfex_mem1_cache_reset(void);
extern int32_t kwfex_mem1_has_active_gen(void);
extern int32_t kwfex_mem1_is_dtlb_bound(void);
extern int32_t kwfex_mem1_bulk_rect_copy_v1(uint64_t dst_va, int32_t dst_stride, uint64_t src_va, int32_t src_stride, int32_t width_px, int32_t height_px);
extern int32_t kwfex_mem1_page_slice_read_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr);
extern int32_t kwfex_mem1_page_slice_write_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr);
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t kwfex_raw_preflight_read_span(uint64_t va, uint64_t len);
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t kwfex_raw_preflight_write_span(uint64_t va, uint64_t len);

/* Direct mem0 ops inlined by patch_llvm_mem1.mjs (zero call overhead). */
#define C_M1_IMP(nm) __attribute__((import_module("kwfex_mem1_raw"), import_name(nm)))
C_M1_IMP("load_u32")  extern uint32_t c_m1_load_u32(uint64_t off);
C_M1_IMP("store_u32") extern void     c_m1_store_u32(uint64_t off, uint32_t v);

static inline int32_t comp_preflight_span(uint64_t va, uint64_t len, int is_write) {
  if (len == 0u) return 0;
  if (len > UINT64_MAX - va) return KWFEX_DIB_ST_UNMAPPED;
  uint64_t pos = 0u;
  while (pos < len) {
    uint64_t rem = len - pos;
    int32_t chunk = rem > 262144u ? 262144 : (int32_t)rem;
    uint64_t tmp_off = 0u;
    int32_t got = is_write
        ? kwfex_mem1_page_slice_write_span(va + pos, chunk, (uint32_t)(uintptr_t)&tmp_off)
        : kwfex_mem1_page_slice_read_span(va + pos, chunk, (uint32_t)(uintptr_t)&tmp_off);
    if (got < 0) return got;
    if (got == 0) return KWFEX_DIB_ST_UNMAPPED;
    pos += (uint64_t)(uint32_t)got;
  }
  return 0;
}
static inline int32_t comp_preflight_read(uint64_t va, uint64_t len) {
  return comp_preflight_span(va, len, 0);
}
static inline int32_t comp_preflight_write(uint64_t va, uint64_t len) {
  return comp_preflight_span(va, len, 1);
}
static inline int32_t comp_guest_read_u32(uint64_t va, uint32_t *out) {
  uint64_t off = 0u;
  int32_t got = kwfex_mem1_page_slice_read_span(va, 4, (uint32_t)(uintptr_t)&off);
  if (got < 4) return got < 0 ? got : KWFEX_DIB_ST_UNMAPPED;
  *out = c_m1_load_u32(off);
  return 0;
}
static inline int32_t comp_guest_write_u32(uint64_t va, uint32_t v) {
  uint64_t off = 0u;
  int32_t got = kwfex_mem1_page_slice_write_span(va, 4, (uint32_t)(uintptr_t)&off);
  if (got < 4) return got < 0 ? got : KWFEX_DIB_ST_UNMAPPED;
  c_m1_store_u32(off, v);
  return 0;
}
static int32_t comp_guest_write_bytes(uint64_t va, const void *src, uint32_t len) {
  const uint8_t *p = (const uint8_t *)src;
  if (len == 0u) return 0;
  /* Atomic multi-page preflight: never mutate page 1 if page 2+ faults (-1/-5/-6).
   * Single-page hits take the fast path directly with zero extra DTLB lookup. */
  uint32_t pi = 0u;
  while (pi < len) {
    uint64_t poff = 0u;
    int32_t pgot = kwfex_mem1_page_slice_write_span(
        va + pi, (int32_t)(len - pi), (uint32_t)(uintptr_t)&poff);
    if (pgot <= 0) return pgot < 0 ? pgot : KWFEX_DIB_ST_UNMAPPED;
    uint32_t pn = (uint32_t)pgot < (len - pi) ? (uint32_t)pgot : (len - pi);
    if ((pn & 3u) != 0u) return KWFEX_DIB_ST_EINVAL;
    if (pi == 0u && pn == len) {
      for (uint32_t j = 0u; j + 4u <= len; j += 4u) {
        uint32_t w;
        __builtin_memcpy(&w, p + j, 4u);
        c_m1_store_u32(poff + j, w);
      }
      return 0;
    }
    pi += pn;
  }
  uint32_t i = 0u;
  while (i < len) {
    uint32_t rem = len - i;
    uint64_t off = 0u;
    int32_t got = kwfex_mem1_page_slice_write_span(va + i, (int32_t)rem, (uint32_t)(uintptr_t)&off);
    if (got <= 0) return got < 0 ? got : KWFEX_DIB_ST_UNMAPPED;
    uint32_t n = (uint32_t)got < rem ? (uint32_t)got : rem;
    for (uint32_t j = 0u; j + 4u <= n; j += 4u) {
      uint32_t w;
      __builtin_memcpy(&w, p + i + j, 4u);
      c_m1_store_u32(off + j, w);
    }
    if ((n & 3u) != 0u) return KWFEX_DIB_ST_EINVAL;
    i += n;
  }
  return 0;
}
static int32_t comp_guest_read_bytes(uint64_t va, void *dst, uint32_t len) {
  uint8_t *p = (uint8_t *)dst;
  uint32_t i = 0u;
  while (i < len) {
    uint32_t rem = len - i;
    uint64_t off = 0u;
    int32_t got = kwfex_mem1_page_slice_read_span(va + i, (int32_t)rem, (uint32_t)(uintptr_t)&off);
    if (got <= 0) return got < 0 ? got : KWFEX_DIB_ST_UNMAPPED;
    uint32_t n = (uint32_t)got < rem ? (uint32_t)got : rem;
    uint32_t j = 0u;
    while (j + 4u <= n) {
      uint32_t w = c_m1_load_u32(off + j);
      __builtin_memcpy(p + i + j, &w, 4u);
      j += 4u;
    }
    if (j < n) return KWFEX_DIB_ST_EINVAL;
    i += n;
  }
  return 0;
}
#else
#include <stdlib.h>
#include <string.h>
static inline int32_t comp_preflight_read(uint64_t va, uint64_t len) {
  (void)len; return va ? 0 : KWFEX_DIB_ST_UNMAPPED;
}
static inline int32_t comp_preflight_write(uint64_t va, uint64_t len) {
  (void)len; return va ? 0 : KWFEX_DIB_ST_UNMAPPED;
}
static inline int32_t comp_guest_read_u32(uint64_t va, uint32_t *out) {
  if (!va) return KWFEX_DIB_ST_UNMAPPED;
  memcpy(out, (const void *)(uintptr_t)va, 4u);
  return 0;
}
static inline int32_t comp_guest_write_u32(uint64_t va, uint32_t v) {
  if (!va) return KWFEX_DIB_ST_UNMAPPED;
  memcpy((void *)(uintptr_t)va, &v, 4u);
  return 0;
}
static inline int32_t comp_guest_write_bytes(uint64_t va, const void *src, uint32_t len) {
  if (!va && len) return KWFEX_DIB_ST_UNMAPPED;
  if (len) memcpy((void *)(uintptr_t)va, src, len);
  return 0;
}
static inline int32_t comp_guest_read_bytes(uint64_t va, void *dst, uint32_t len) {
  if (!va && len) return KWFEX_DIB_ST_UNMAPPED;
  if (len) memcpy(dst, (const void *)(uintptr_t)va, len);
  return 0;
}
static inline void kwfex_mem1_cache_reset(void) {}
static inline int32_t kwfex_mem1_has_active_gen(void) { return 0; }
static inline int32_t kwfex_mem1_is_dtlb_bound(void) { return 0; }
#endif

/* ============================================================================
 * 2. Minimal freestanding runtime / Wine debug / helper shims (wasm64 only).
 * ============================================================================ */
#if KWFEX_COMP_WASM64
#define COMP_HEAP_BYTES 262144u
typedef struct comp_blk_hdr { size_t size; size_t used; } comp_blk_hdr;
static _Alignas(16) uint8_t g_comp_heap[COMP_HEAP_BYTES];
static size_t g_comp_heap_off = 0u;

__attribute__((used))
void *malloc(size_t n) {
  if (n == 0u) n = 16u;
  const size_t align_n = (n + 15u) & ~(size_t)15u;
  const size_t need = sizeof(comp_blk_hdr) + align_n;
  if (need < align_n || g_comp_heap_off + need > COMP_HEAP_BYTES) return NULL;
  comp_blk_hdr *h = (comp_blk_hdr *)(g_comp_heap + g_comp_heap_off);
  h->size = align_n;
  h->used = 1u;
  g_comp_heap_off += need;
  return (void *)(h + 1);
}
__attribute__((used))
void *calloc(size_t nmemb, size_t sz) {
  if (sz != 0u && nmemb > COMP_HEAP_BYTES / sz) return NULL;
  const size_t total = nmemb * sz;
  void *p = malloc(total);
  if (p) memset(p, 0, total);
  return p;
}
__attribute__((used))
void free(void *p) {
  if (!p) return;
  uint8_t *bp = (uint8_t *)p;
  if (bp >= g_comp_heap + sizeof(comp_blk_hdr) && bp < g_comp_heap + COMP_HEAP_BYTES) {
    comp_blk_hdr *h = ((comp_blk_hdr *)bp) - 1;
    h->used = 0u;
    if ((size_t)(bp - g_comp_heap) + h->size == g_comp_heap_off)
      g_comp_heap_off = (size_t)((uint8_t *)h - g_comp_heap);
    return;
  }
  __builtin_trap();
}
__attribute__((used))
void *realloc(void *p, size_t n) {
  if (!p) return malloc(n);
  if (n == 0u) { free(p); return NULL; }
  comp_blk_hdr *h = ((comp_blk_hdr *)p) - 1;
  if (n <= h->size) return p;
  void *np = malloc(n);
  if (!np) return NULL;
  memcpy(np, p, h->size);
  free(p);
  return np;
}
__attribute__((used)) void __assert_fail(const char *e, const char *f, int l, const char *fn) {
  (void)e; (void)f; (void)l; (void)fn; __builtin_trap();
}
__attribute__((used)) int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
  for (size_t i = 0; i < n; ++i) if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
  return 0;
}
__attribute__((used)) void *memcpy(void *d, const void *s, size_t n) {
  uint8_t *pd = (uint8_t *)d; const uint8_t *ps = (const uint8_t *)s;
  for (size_t i = 0; i < n; ++i) pd[i] = ps[i];
  return d;
}
__attribute__((used)) void *memmove(void *d, const void *s, size_t n) {
  uint8_t *pd = (uint8_t *)d; const uint8_t *ps = (const uint8_t *)s;
  if (pd < ps) for (size_t i = 0; i < n; ++i) pd[i] = ps[i];
  else if (pd > ps) for (size_t i = n; i > 0; --i) pd[i - 1] = ps[i - 1];
  return d;
}
__attribute__((used)) void *memset(void *d, int c, size_t n) {
  uint8_t *pd = (uint8_t *)d;
  for (size_t i = 0; i < n; ++i) pd[i] = (uint8_t)(unsigned int)c;
  return d;
}
__attribute__((used)) double hypot(double x, double y) {
  if (x < 0.0) x = -x;
  if (y < 0.0) y = -y;
  if (x < y) { double t = x; x = y; y = t; }
  if (x == 0.0) return 0.0;
  double r = y / x;
  return x * __builtin_sqrt(1.0 + r * r);
}
int pthread_mutex_lock(pthread_mutex_t *m) { if (!m) __builtin_trap(); return 0; }
int pthread_mutex_unlock(pthread_mutex_t *m) { if (!m) __builtin_trap(); return 0; }
int vsnprintf(char *buf, size_t n, const char *fmt, va_list ap) {
  (void)fmt; (void)ap;
  if (buf && n > 0u) buf[0] = '\0';
  return 0;
}
#endif

/* Pure-MIT Unicode case-folding helpers shared by wasm64 & native x86-64 oracle
 * (Wine 11.0 graphics.c:add_cached_font references both symbols). */
WCHAR WINAPI RtlUpcaseUnicodeChar(WCHAR ch) {
  if (ch >= (WCHAR)'a' && ch <= (WCHAR)'z') return (WCHAR)(ch - ('a' - 'A'));
  return ch;
}
int ntdll_wcsicmp(const WCHAR *s1, const WCHAR *s2) {
  if (!s1 || !s2) __builtin_trap();
  while (*s1 && *s2) {
    WCHAR c1 = RtlUpcaseUnicodeChar(*s1++), c2 = RtlUpcaseUnicodeChar(*s2++);
    if (c1 != c2) return (int)c1 - (int)c2;
  }
  return (int)RtlUpcaseUnicodeChar(*s1) - (int)RtlUpcaseUnicodeChar(*s2);
}

/* Silent Wine debug-channel sinks (same on wasm64 and native oracle). */
unsigned char __cdecl __wine_dbg_get_channel_flags(struct __wine_debug_channel *c) { (void)c; return 0; }
int __cdecl __wine_dbg_header(enum __wine_debug_class cls, struct __wine_debug_channel *c, const char *fn) {
  (void)cls; (void)c; (void)fn; return -1;
}
int __cdecl __wine_dbg_output(const char *s) { (void)s; return 0; }
const char *__cdecl __wine_dbg_strdup(const char *s) { return s; }

/* ============================================================================
 * 3. Pure-MIT Deterministic Region Handle Table (unlocks Ellipse, RoundRect,
 *    RectRgn, OffsetRgn, GetRgnBox, PtInRegion, add_rect_to_region with ZERO
 *    FP drift between wasm64 and native x86-64!).
 * ============================================================================ */
#define COMP_MAX_RGNS      32u
#define COMP_MAX_RGN_RECTS 256u
typedef struct comp_rgn_slot {
  int        used;
  WINEREGION wr;
  uint32_t   count;
  RECT       bounds;
  RECT       rects[COMP_MAX_RGN_RECTS];
} comp_rgn_slot;

static comp_rgn_slot g_rgns[COMP_MAX_RGNS];
static uint32_t g_rgns_high_water = 0u;

static int comp_rgn_idx(HRGN h) {
  uintptr_t v = (uintptr_t)h;
  if (v < 0x20001u || v >= 0x20001u + g_rgns_high_water) return -1;
  int idx = (int)(v - 0x20001u);
  return g_rgns[idx].used ? idx : -1;
}

static HRGN comp_rgn_alloc(void) {
  for (uint32_t i = 0; i < COMP_MAX_RGNS; ++i) {
    if (!g_rgns[i].used) {
      /* Stage AN (#8950): skip 4 KiB memset of unused rects[256] tail on every alloc. */
      g_rgns[i].used = 1;
      memset(&g_rgns[i].wr, 0, sizeof(g_rgns[i].wr));
      g_rgns[i].wr.size = (INT)COMP_MAX_RGN_RECTS;
      g_rgns[i].wr.rects = g_rgns[i].rects;
      g_rgns[i].count = 0u;
      g_rgns[i].bounds.left = g_rgns[i].bounds.top = 0;
      g_rgns[i].bounds.right = g_rgns[i].bounds.bottom = 0;
      if (i + 1u > g_rgns_high_water) g_rgns_high_water = i + 1u;
      return (HRGN)(uintptr_t)(0x20001u + i);
    }
  }
  return NULL;
}

static void comp_rgn_recalc_bounds(comp_rgn_slot *s) {
  if (s->count == 0u) {
    s->bounds.left = s->bounds.top = s->bounds.right = s->bounds.bottom = 0;
  } else {
    s->bounds = s->rects[0];
    for (uint32_t i = 1u; i < s->count; ++i) {
      if (s->rects[i].left   < s->bounds.left)   s->bounds.left   = s->rects[i].left;
      if (s->rects[i].top    < s->bounds.top)    s->bounds.top    = s->rects[i].top;
      if (s->rects[i].right  > s->bounds.right)  s->bounds.right  = s->rects[i].right;
      if (s->rects[i].bottom > s->bounds.bottom) s->bounds.bottom = s->rects[i].bottom;
    }
  }
  s->wr.size = (INT)COMP_MAX_RGN_RECTS;
  s->wr.numRects = (INT)s->count;
  s->wr.rects = s->rects;
  s->wr.extents = s->bounds;
}

static BOOL comp_rgn_add_rect(comp_rgn_slot *s, int l, int t, int r, int b) {
  if (l >= r || t >= b) return TRUE;
  if (s->count >= COMP_MAX_RGN_RECTS) return FALSE;
  RECT rc = { l, t, r, b };
  s->rects[s->count++] = rc;
  return TRUE;
}

HRGN NtGdiCreateRectRgn(INT l, INT t, INT r, INT b) {
  if (l > r) { INT tmp = l; l = r; r = tmp; }
  if (t > b) { INT tmp = t; t = b; b = tmp; }
  HRGN h = comp_rgn_alloc();
  if (!h) return NULL;
  comp_rgn_slot *s = &g_rgns[comp_rgn_idx(h)];
  comp_rgn_add_rect(s, l, t, r, b);
  comp_rgn_recalc_bounds(s);
  return h;
}

HRGN NtGdiCreateRoundRectRgn(INT l, INT t, INT r, INT b, INT ew, INT eh) {
  if (l > r) { INT tmp = l; l = r; r = tmp; }
  if (t > b) { INT tmp = t; t = b; b = tmp; }
  /* Win32/Wine GDI interior convention: exclusive right/bottom minus 1 (matches
   * dibdrv_RoundRect passing rect.right + 1, rect.bottom + 1). */
  r--;
  b--;
  if (l >= r || t >= b) {
    HRGN h = comp_rgn_alloc();
    if (h) comp_rgn_recalc_bounds(&g_rgns[comp_rgn_idx(h)]);
    return h;
  }
  if (ew < 0) ew = -ew;
  if (eh < 0) eh = -eh;
  if (ew > r - l) ew = r - l;
  if (eh > b - t) eh = b - t;
  if (ew < 2 || eh < 2) return NtGdiCreateRectRgn(l, t, r, b);
  if ((uint32_t)eh > COMP_MAX_RGN_RECTS) return NULL;

  HRGN h = comp_rgn_alloc();
  if (!h) return NULL;
  comp_rgn_slot *s = &g_rgns[comp_rgn_idx(h)];

  /* Integer midpoint ellipse (Alois Zingl) matching Wine region.c pixel-for-pixel. */
  INT a = ew - 1;
  INT eb = eh - 1;
  int64_t asq = (int64_t)8 * a * a;
  int64_t bsq = (int64_t)8 * eb * eb;
  int64_t dx  = (int64_t)4 * eb * eb * (1 - a);
  int64_t dy  = (int64_t)4 * a * a * (1 + (eb % 2));
  int64_t err = dx + dy + (int64_t)a * a * (eb % 2);

  RECT tmp[COMP_MAX_RGN_RECTS];
  memset(tmp, 0, (size_t)eh * sizeof(RECT));
  INT x = 0;
  INT y = eh / 2;
  tmp[y].left = l;
  tmp[y].right = r;

  while (x <= ew / 2) {
    int64_t e2 = 2 * err;
    if (e2 >= dx) {
      x++;
      dx += bsq;
      err += dx;
    }
    if (e2 <= dy) {
      y++;
      dy += asq;
      err += dy;
      if (y >= 0 && y < eh) {
        tmp[y].left = l + x;
        tmp[y].right = r - x;
      }
    }
  }
  INT half = eh / 2;
  for (INT i = 0; i < half; ++i) {
    tmp[i].left = tmp[eb - i].left;
    tmp[i].right = tmp[eb - i].right;
    tmp[i].top = t + i;
    tmp[i].bottom = t + i + 1;
  }
  for (INT i = half; i < eh; ++i) {
    tmp[i].top = b - eh + i;
    tmp[i].bottom = tmp[i].top + 1;
  }
  tmp[half].top = t + half;

  for (INT i = 0; i < eh; ++i) {
    comp_rgn_add_rect(s, tmp[i].left, tmp[i].top, tmp[i].right, tmp[i].bottom);
  }
  comp_rgn_recalc_bounds(s);
  return h;
}

HRGN NtGdiCreateEllipticRgn(INT l, INT t, INT r, INT b) {
  return NtGdiCreateRoundRectRgn(l, t, r, b, r - l, b - t);
}

BOOL add_rect_to_region(HRGN h, const RECT *rc) {
  int idx = comp_rgn_idx(h);
  if (idx < 0 || !rc) return FALSE;
  comp_rgn_slot *s = &g_rgns[idx];
  if (!comp_rgn_add_rect(s, rc->left, rc->top, rc->right, rc->bottom)) return FALSE;
  comp_rgn_recalc_bounds(s);
  return TRUE;
}

INT NtGdiOffsetRgn(HRGN h, INT dx, INT dy) {
  int idx = comp_rgn_idx(h);
  if (idx < 0) return ERROR;
  comp_rgn_slot *s = &g_rgns[idx];
  for (uint32_t i = 0u; i < s->count; ++i) {
    s->rects[i].left += dx; s->rects[i].right += dx;
    s->rects[i].top += dy;  s->rects[i].bottom += dy;
  }
  comp_rgn_recalc_bounds(s);
  return s->count == 0u ? NULLREGION : (s->count == 1u ? SIMPLEREGION : COMPLEXREGION);
}

INT WINAPI NtGdiGetRgnBox(HRGN h, RECT *rect) {
  int idx = comp_rgn_idx(h);
  if (idx < 0 || !rect) return ERROR;
  *rect = g_rgns[idx].bounds;
  return g_rgns[idx].count == 0u ? NULLREGION : (g_rgns[idx].count == 1u ? SIMPLEREGION : COMPLEXREGION);
}

BOOL WINAPI NtGdiPtInRegion(HRGN h, INT x, INT y) {
  int idx = comp_rgn_idx(h);
  if (idx < 0) return FALSE;
  const comp_rgn_slot *s = &g_rgns[idx];
  for (uint32_t i = 0u; i < s->count; ++i) {
    if (x >= s->rects[i].left && x < s->rects[i].right &&
        y >= s->rects[i].top  && y < s->rects[i].bottom) return TRUE;
  }
  return FALSE;
}

BOOL NtGdiDeleteObjectApp(HANDLE obj) {
  int idx = comp_rgn_idx((HRGN)obj);
  if (idx < 0) return FALSE;
  g_rgns[idx].used = 0;
  g_rgns[idx].count = 0u;
  return TRUE;
}

static void comp_sort_i32(INT *arr, uint32_t n) {
  for (uint32_t i = 1u; i < n; ++i) {
    INT key = arr[i];
    uint32_t j = i;
    while (j > 0u && arr[j - 1u] > key) { arr[j] = arr[j - 1u]; --j; }
    arr[j] = key;
  }
}

static uint32_t comp_uniq_i32(INT *arr, uint32_t n) {
  if (n == 0u) return 0u;
  comp_sort_i32(arr, n);
  uint32_t w = 1u;
  for (uint32_t i = 1u; i < n; ++i) {
    if (arr[i] != arr[w - 1u]) arr[w++] = arr[i];
  }
  return w;
}

static int comp_rgn_covers_cell(const comp_rgn_slot *s, INT x0, INT y0) {
  for (uint32_t i = 0u; i < s->count; ++i) {
    const RECT *r = &s->rects[i];
    if (x0 >= r->left && x0 < r->right && y0 >= r->top && y0 < r->bottom) return 1;
  }
  return 0;
}

INT NtGdiCombineRgn(HRGN hdst, HRGN hsrc1, HRGN hsrc2, INT mode) {
  int di = comp_rgn_idx(hdst);
  int i1 = comp_rgn_idx(hsrc1);
  if (di < 0 || i1 < 0) return ERROR;
  const comp_rgn_slot *s1 = &g_rgns[i1];
  if (mode == RGN_COPY) {
    RECT tmp[COMP_MAX_RGN_RECTS];
    uint32_t n = s1->count;
    for (uint32_t i = 0u; i < n; ++i) tmp[i] = s1->rects[i];
    comp_rgn_slot *d = &g_rgns[di];
    for (uint32_t i = 0u; i < n; ++i) d->rects[i] = tmp[i];
    d->count = n;
    comp_rgn_recalc_bounds(d);
    return d->count == 0u ? NULLREGION : (d->count == 1u ? SIMPLEREGION : COMPLEXREGION);
  }
  int i2 = comp_rgn_idx(hsrc2);
  if (i2 < 0) return ERROR;
  const comp_rgn_slot *s2 = &g_rgns[i2];

  INT ys[COMP_MAX_RGN_RECTS * 4u];
  uint32_t ny = 0u;
  for (uint32_t i = 0u; i < s1->count; ++i) { ys[ny++] = s1->rects[i].top; ys[ny++] = s1->rects[i].bottom; }
  for (uint32_t i = 0u; i < s2->count; ++i) { ys[ny++] = s2->rects[i].top; ys[ny++] = s2->rects[i].bottom; }
  ny = comp_uniq_i32(ys, ny);

  RECT out[COMP_MAX_RGN_RECTS];
  uint32_t out_n = 0u;
  for (uint32_t yi = 0u; yi + 1u < ny; ++yi) {
    INT y0 = ys[yi], y1 = ys[yi + 1u];
    if (y0 >= y1) continue;
    INT xs[COMP_MAX_RGN_RECTS * 4u];
    uint32_t nx = 0u;
    for (uint32_t i = 0u; i < s1->count; ++i) {
      if (s1->rects[i].top <= y0 && s1->rects[i].bottom >= y1) {
        xs[nx++] = s1->rects[i].left; xs[nx++] = s1->rects[i].right;
      }
    }
    for (uint32_t i = 0u; i < s2->count; ++i) {
      if (s2->rects[i].top <= y0 && s2->rects[i].bottom >= y1) {
        xs[nx++] = s2->rects[i].left; xs[nx++] = s2->rects[i].right;
      }
    }
    nx = comp_uniq_i32(xs, nx);
    INT run_l = 0, run_r = 0;
    int in_run = 0;
    for (uint32_t xi = 0u; xi + 1u < nx; ++xi) {
      INT x0 = xs[xi], x1 = xs[xi + 1u];
      if (x0 >= x1) continue;
      int a = comp_rgn_covers_cell(s1, x0, y0);
      int b = comp_rgn_covers_cell(s2, x0, y0);
      int keep = 0;
      switch (mode) {
        case RGN_AND:  keep = (a && b); break;
        case RGN_OR:   keep = (a || b); break;
        case RGN_XOR:  keep = (a ^ b);  break;
        case RGN_DIFF: keep = (a && !b); break;
        default: return ERROR;
      }
      if (keep) {
        if (in_run && run_r == x0) { run_r = x1; }
        else {
          if (in_run && out_n < COMP_MAX_RGN_RECTS) {
            RECT r = { run_l, y0, run_r, y1 };
            out[out_n++] = r;
          }
          run_l = x0; run_r = x1; in_run = 1;
        }
      }
    }
    if (in_run && out_n < COMP_MAX_RGN_RECTS) {
      RECT r = { run_l, y0, run_r, y1 };
      out[out_n++] = r;
    }
  }
  comp_rgn_slot *d = &g_rgns[di];
  for (uint32_t i = 0u; i < out_n; ++i) d->rects[i] = out[i];
  d->count = out_n;
  comp_rgn_recalc_bounds(d);
  return d->count == 0u ? NULLREGION : (d->count == 1u ? SIMPLEREGION : COMPLEXREGION);
}

static int comp_i32_cmp_asc(const void *a, const void *b) {
  INT x = *(const INT *)a, y = *(const INT *)b;
  return (x > y) - (x < y);
}

typedef struct comp_poly_edge_hit {
  INT x;
  INT dir;
} comp_poly_edge_hit;

static void comp_sort_hits(comp_poly_edge_hit *arr, uint32_t n) {
  for (uint32_t i = 1u; i < n; ++i) {
    comp_poly_edge_hit key = arr[i];
    uint32_t j = i;
    while (j > 0u && arr[j - 1u].x > key.x) { arr[j] = arr[j - 1u]; --j; }
    arr[j] = key;
  }
}

/* Pure-MIT deterministic integer scanline polygon/polypolygon region builder
 * (eliminates create_polypolygon_region from win32u_traps and unlocks verbatim
 * Wine 11.0 dibdrv_Polygon / dibdrv_PolyPolygon with zero FP drift!). */
HRGN create_polypolygon_region(const POINT *pts, const INT *counts, INT nbpolygons, INT mode, const RECT *clip) {
  (void)comp_i32_cmp_asc;
  if (!pts || !counts || nbpolygons <= 0) return NULL;
  INT ymin = 0, ymax = 0;
  int have_y = 0;
  INT off = 0;
  for (INT p = 0; p < nbpolygons; ++p) {
    INT c = counts[p];
    if (c < 0) return NULL;
    for (INT i = 0; i < c; ++i) {
      INT py = pts[off + i].y;
      if (!have_y) { ymin = py; ymax = py; have_y = 1; }
      else { if (py < ymin) ymin = py; if (py > ymax) ymax = py; }
    }
    off += c;
  }
  if (!have_y || ymin >= ymax) return comp_rgn_alloc();
  if (clip) {
    if (ymin < clip->top) ymin = clip->top;
    if (ymax > clip->bottom) ymax = clip->bottom;
  }
  if (ymin >= ymax || (int64_t)ymax - ymin > 512) return comp_rgn_alloc();

  HRGN h = comp_rgn_alloc();
  if (!h) return NULL;
  comp_rgn_slot *s = &g_rgns[comp_rgn_idx(h)];

  for (INT y = ymin; y < ymax; ++y) {
    int64_t sy2 = (int64_t)2 * y + 1;
    comp_poly_edge_hit hits[256];
    uint32_t nh = 0u;
    off = 0;
    for (INT p = 0; p < nbpolygons; ++p) {
      INT c = counts[p];
      for (INT i = 0; i < c; ++i) {
        INT j = (i + 1 == c) ? 0 : (i + 1);
        int64_t x0 = pts[off + i].x, y0 = pts[off + i].y;
        int64_t x1 = pts[off + j].x, y1 = pts[off + j].y;
        if (y0 == y1) continue;
        int64_t y0_2 = 2 * y0, y1_2 = 2 * y1;
        INT dir = 0;
        if (y0_2 <= sy2 && sy2 < y1_2) dir = 1;
        else if (y1_2 <= sy2 && sy2 < y0_2) dir = -1;
        else continue;
        int64_t num = (sy2 - y0_2) * (x1 - x0);
        int64_t den = y1_2 - y0_2;
        int64_t x_hit = x0 + (num / den);
        if (nh < 256u) { hits[nh].x = (INT)x_hit; hits[nh].dir = dir; nh++; }
      }
      off += c;
    }
    comp_sort_hits(hits, nh);
    INT wind = 0;
    int inside = 0;
    INT xl = 0;
    for (uint32_t i = 0u; i < nh; ++i) {
      int was_in = inside;
      if (mode == WINDING) { wind += hits[i].dir; inside = (wind != 0); }
      else                 { inside = !inside; }
      if (!was_in && inside) { xl = hits[i].x; }
      else if (was_in && !inside) {
        INT xr = hits[i].x;
        if (clip) {
          if (xl < clip->left) xl = clip->left;
          if (xr > clip->right) xr = clip->right;
        }
        if (xl < xr) {
          if (s->count > 0u && s->rects[s->count - 1u].bottom == y &&
              s->rects[s->count - 1u].left == xl && s->rects[s->count - 1u].right == xr) {
            s->rects[s->count - 1u].bottom = y + 1;
          } else {
            comp_rgn_add_rect(s, xl, y, xr, y + 1);
          }
        }
      }
    }
  }
  comp_rgn_recalc_bounds(s);
  return h;
}

/* ============================================================================
 * 4. Remaining irreducible Win32u callbacks (explicit non-env traps on wasm64;
 *    never called by any of our 20 scenarios -> trapHits == 0).
 * ============================================================================ */
#if KWFEX_COMP_WASM64
#define COMP_TRAP_IMP(nm) __attribute__((import_module("kwfex_win32u_trap"), import_name(nm)))
COMP_TRAP_IMP("GDI_GetObjPtr")             extern void *comp_trap_GDI_GetObjPtr(HGDIOBJ, DWORD);
COMP_TRAP_IMP("GDI_ReleaseObj")            extern void  comp_trap_GDI_ReleaseObj(HGDIOBJ);
COMP_TRAP_IMP("NtGdiGetGlyphOutline")      extern ULONG comp_trap_NtGdiGetGlyphOutline(HDC, UINT, UINT, GLYPHMETRICS *, ULONG, void *, const MAT2 *, BOOL);
COMP_TRAP_IMP("free_gdi_path")             extern void  comp_trap_free_gdi_path(struct gdi_path *);

void *GDI_GetObjPtr(HGDIOBJ h, DWORD t) {
  if (t == NTGDI_OBJ_REGION) {
    int idx = comp_rgn_idx((HRGN)h);
    if (idx >= 0) {
      comp_rgn_recalc_bounds(&g_rgns[idx]);
      return &g_rgns[idx].wr;
    }
    return NULL;
  }
  return comp_trap_GDI_GetObjPtr(h, t);
}
void GDI_ReleaseObj(HGDIOBJ h) {
  if (comp_rgn_idx((HRGN)h) >= 0) return;
  comp_trap_GDI_ReleaseObj(h);
}
ULONG NtGdiGetGlyphOutline(HDC hdc, UINT ch, UINT fmt, GLYPHMETRICS *gm, ULONG sz, void *buf, const MAT2 *mat, BOOL ir) {
  return comp_trap_NtGdiGetGlyphOutline(hdc, ch, fmt, gm, sz, buf, mat, ir);
}
void  free_gdi_path(struct gdi_path *p) { comp_trap_free_gdi_path(p); }
#else
static uint32_t g_native_trap_hits = 0u;
void *GDI_GetObjPtr(HGDIOBJ h, DWORD t) {
  if (t == NTGDI_OBJ_REGION) {
    int idx = comp_rgn_idx((HRGN)h);
    if (idx >= 0) {
      comp_rgn_recalc_bounds(&g_rgns[idx]);
      return &g_rgns[idx].wr;
    }
    return NULL;
  }
  g_native_trap_hits++;
  return NULL;
}
void GDI_ReleaseObj(HGDIOBJ h) {
  if (comp_rgn_idx((HRGN)h) >= 0) return;
  g_native_trap_hits++;
}
ULONG NtGdiGetGlyphOutline(HDC hdc, UINT ch, UINT fmt, GLYPHMETRICS *gm, ULONG sz, void *buf, const MAT2 *mat, BOOL ir) {
  (void)hdc;(void)ch;(void)fmt;(void)gm;(void)sz;(void)buf;(void)mat;(void)ir; g_native_trap_hits++; return GDI_ERROR;
}
void  free_gdi_path(struct gdi_path *p) { (void)p; g_native_trap_hits++; }
#endif

/* Minimal Win32u handle/state helpers. */
static DC             g_dst_dc;
static DC             g_src_dc;
static DC_ATTR        g_dst_attr;
static DC_ATTR        g_src_attr;
static dibdrv_physdev g_dst_pdev;
static dibdrv_physdev g_src_pdev;
static LOGBRUSH       g_logbrush;
static LOGPEN         g_logpen;
#define COMP_BRUSH_HANDLE  ((HBRUSH)(uintptr_t)0x00001001u)
#define COMP_PEN_HANDLE    ((HPEN)(uintptr_t)0x00001002u)

INT NtGdiExtGetObjectW(HGDIOBJ handle, INT count, LPVOID buffer) {
  if (handle == COMP_BRUSH_HANDLE && buffer && count >= (INT)sizeof(LOGBRUSH)) {
    memcpy(buffer, &g_logbrush, sizeof(LOGBRUSH));
    return (INT)sizeof(LOGBRUSH);
  }
  if (handle == COMP_PEN_HANDLE && buffer && count >= (INT)sizeof(LOGPEN)) {
    memcpy(buffer, &g_logpen, sizeof(LOGPEN));
    return (INT)sizeof(LOGPEN);
  }
  __builtin_trap();
}
void lp_to_dp(DC *dc, POINT *points, INT count) {
  (void)points; (void)count;
  if (!dc || !dc->attr || (dc->attr->map_mode != 0 && dc->attr->map_mode != MM_TEXT))
    __builtin_trap();
}
HGDIOBJ GetStockObject(INT obj) { (void)obj; return 0; }
void get_mono_dc_colors(DC *dc, int color_table_size, BITMAPINFO *info, int count) {
  if (!dc || !dc->attr || !info || count < 2) __builtin_trap();
  (void)color_table_size;
  RGBQUAD *ct = info->bmiColors;
  const COLORREF fg = dc->attr->text_color, bg = dc->attr->background_color;
  ct[0].rgbRed = (BYTE)(fg & 0xffu); ct[0].rgbGreen = (BYTE)((fg >> 8) & 0xffu);
  ct[0].rgbBlue = (BYTE)((fg >> 16) & 0xffu); ct[0].rgbReserved = 0;
  ct[1].rgbRed = (BYTE)(bg & 0xffu); ct[1].rgbGreen = (BYTE)((bg >> 8) & 0xffu);
  ct[1].rgbBlue = (BYTE)((bg >> 16) & 0xffu); ct[1].rgbReserved = 0;
}
UINT get_palette_entries(HPALETTE h, UINT s, UINT c, PALETTEENTRY *e) { (void)h;(void)s;(void)c;(void)e; __builtin_trap(); }
struct gdi_path *get_gdi_flat_path(DC *dc, HRGN *rgn) { (void)dc;(void)rgn; __builtin_trap(); }
int get_gdi_path_data(struct gdi_path *p, POINT **pts, BYTE **f) { (void)p;(void)pts;(void)f; __builtin_trap(); }
HANDLE WINAPI NtGdiGetDCObject(HDC hdc, UINT type) { (void)hdc;(void)type; __builtin_trap(); }
void free_heap_bits(struct gdi_image_bits *bits) { if (bits && bits->is_copy) __builtin_trap(); }

/* ============================================================================
 * 5. Component State, Telemetry & Unified In-Module KPF1 / Zero-Copy mem0 Ops
 * ============================================================================ */
static primitive_funcs g_comp_funcs_8888;
static uint32_t g_in_module_kpf1_calls = 0u;
static uint32_t g_mem0_pixel_ops = 0u;
static uint64_t g_rect_scratch_va = 0u;
static uint32_t g_rect_scratch_cap = 0u;
static uint32_t g_clip_count = 0u;
static uint32_t g_clip_dedup_hits = 0u;
static RECT     g_clip_rects[KWFEX_KDF2_MAX_CLIP_RECTS];
static uint32_t g_pat_pixels[64];
static uint32_t g_pat_w = 0u, g_pat_h = 0u;
static _Alignas(16) uint8_t g_pat_dib_packed[sizeof(BITMAPINFOHEADER) + 64u * 4u];

static int32_t  g_fault = 0;

/* Mirror Wine 11.0 nulldrv_AlphaBlend / nulldrv_StretchBlt into dibdrv. */
static BOOL shim_nulldrv_AlphaBlend(
    PHYSDEV dst_dev, struct bitblt_coords *dst,
    PHYSDEV src_dev, struct bitblt_coords *src, BLENDFUNCTION blend) {
  uint8_t bmi_buf[sizeof(BITMAPINFOHEADER) + 256u * sizeof(RGBQUAD)];
  memset(bmi_buf, 0, sizeof(bmi_buf));
  BITMAPINFO *info = (BITMAPINFO *)bmi_buf;
  struct gdi_image_bits bits;
  memset(&bits, 0, sizeof(bits));
  DWORD err = dibdrv_GetImage(src_dev, info, &bits, src);
  if (err != ERROR_SUCCESS) return FALSE;
  err = dibdrv_BlendImage(dst_dev->next, info, &bits, src, dst, blend);
  return (err == ERROR_SUCCESS);
}

static int comp_clip_rect(const RECT *in, RECT *out, uint32_t cap);

static BOOL comp_stretch_via_funcs_8888(
    dibdrv_physdev *dst_pdev, dibdrv_physdev *src_pdev,
    const struct bitblt_coords *dst, const struct bitblt_coords *src, DWORD rop) {
  if (!dst_pdev || !src_pdev || !dst || !src) return FALSE;
  int dw = dst->width, dh = dst->height, sw = src->width, sh = src->height;
  if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) return FALSE;
  if (rop != SRCCOPY) return FALSE;

  const dib_info *dst_dib = &dst_pdev->dib;
  const dib_info *src_dib = &src_pdev->dib;
  int x0 = dst->visrect.left, y0 = dst->visrect.top;
  int x1 = dst->visrect.right, y1 = dst->visrect.bottom;
  if (x0 < 0) x0 = 0;
  if (y0 < 0) y0 = 0;
  if (x1 > dst_dib->width) x1 = dst_dib->width;
  if (y1 > dst_dib->height) y1 = dst_dib->height;
  if (x0 >= x1 || y0 >= y1) return TRUE;

  RECT clipped[KWFEX_KDF2_MAX_CLIP_RECTS];
  RECT vis = { x0, y0, x1, y1 };
  int cn = comp_clip_rect(&vis, clipped, KWFEX_KDF2_MAX_CLIP_RECTS);
  if (cn <= 0) return TRUE;

  /* Exact Wine 11.0 db11d0fe `calc_1d_stretch_params` (COLORONCOLOR, positive inc). */
  int hstretch = (dw >= sw);
  struct stretch_params hp;
  hp.dst_inc = 1;
  hp.src_inc = 1;
  if (hstretch) {
    hp.err_start = 3 * sw - 2 * dw;
    hp.err_add_1 = 2 * (sw - dw);
    hp.err_add_2 = 2 * sw;
  } else {
    hp.err_start = 2 * dw - sw;
    hp.err_add_1 = 2 * (dw - sw);
    hp.err_add_2 = 2 * dw;
  }

  for (int ci = 0; ci < cn; ++ci) {
    for (int dy = clipped[ci].top; dy < clipped[ci].bottom; ++dy) {
      int rel_y = dy - dst->y;
      int sy = src->y + (int)(((int64_t)(2 * rel_y + 1) * sh) / (2 * dh));
      if (sy < 0 || sy >= src_dib->height) continue;
      int cx0 = clipped[ci].left, cx1 = clipped[ci].right;
      /* Exact Bresenham phase preservation when left-clipped (rel_x0 > 0). */
      int rel_x0 = cx0 - dst->x;
      int sx0 = src->x;
      struct stretch_params row_hp = hp;
      if (rel_x0 > 0) {
        if (hstretch) {
          int err = row_hp.err_start;
          for (int rx = 0; rx < rel_x0; ++rx) {
            if (err >= 0) { sx0 += row_hp.src_inc; err += row_hp.err_add_1; }
            else          { err += row_hp.err_add_2; }
          }
          row_hp.err_start = err;
        } else {
          sx0 = src->x + (int)(((int64_t)(2 * rel_x0 + 1) * sw) / (2 * dw));
          int rem_src = sw - (sx0 - src->x);
          int rem_dst = dw - rel_x0;
          row_hp.err_start = 2 * rem_dst - rem_src;
          row_hp.err_add_1 = 2 * (rem_dst - rem_src);
          row_hp.err_add_2 = 2 * rem_dst;
        }
      }
      if (sx0 < 0 || sx0 >= src_dib->width) continue;
      row_hp.length = (unsigned int)(cx1 - cx0);
      POINT dpt = { cx0, dy };
      POINT spt = { sx0, sy };
      if (hstretch) dst_dib->funcs->stretch_row(dst_dib, &dpt, src_dib, &spt, &row_hp, COLORONCOLOR, FALSE);
      else          dst_dib->funcs->shrink_row(dst_dib, &dpt, src_dib, &spt, &row_hp, COLORONCOLOR, FALSE);
      if (g_fault != 0) return FALSE;
    }
  }
  return TRUE;
}

static BOOL shim_nulldrv_StretchBlt(
    PHYSDEV dst_dev, struct bitblt_coords *dst,
    PHYSDEV src_dev, struct bitblt_coords *src, DWORD rop) {
  uint8_t bmi_buf[sizeof(BITMAPINFOHEADER) + 256u * sizeof(RGBQUAD)];
  memset(bmi_buf, 0, sizeof(bmi_buf));
  BITMAPINFO *info = (BITMAPINFO *)bmi_buf;
  struct gdi_image_bits bits;
  memset(&bits, 0, sizeof(bits));
  DWORD err = dibdrv_GetImage(src_dev, info, &bits, src);
  if (err != ERROR_SUCCESS) return FALSE;
  err = dibdrv_PutImage(dst_dev->next, 0, info, &bits, src, dst, rop);
  if (err == ERROR_BAD_FORMAT && info->bmiHeader.biBitCount == 32 &&
      info->bmiHeader.biCompression == BI_BITFIELDS) {
    err = dibdrv_PutImage(dst_dev->next, 0, info, &bits, src, dst, rop);
  }
  if (err == ERROR_TRANSFORM_NOT_SUPPORTED) {
    return comp_stretch_via_funcs_8888((dibdrv_physdev *)dst_dev->next, (dibdrv_physdev *)src_dev, dst, src, rop);
  }
  return (err == ERROR_SUCCESS);
}

const struct gdi_dc_funcs null_driver = {
  .pAlphaBlend = shim_nulldrv_AlphaBlend,
  .pStretchBlt = shim_nulldrv_StretchBlt,
};

static inline uint32_t colorref_to_xrgb(uint32_t cref) {
  uint32_t r = cref & 0xffu;
  uint32_t g = (cref >> 8) & 0xffu;
  uint32_t b = (cref >> 16) & 0xffu;
  return (r << 16) | (g << 8) | b;
}

static void comp_fill_base_req(kwfex_dibdrv_prim_req_v1 *q, uint32_t op,
                               const dib_info *dst, const dib_info *src) {
  memset(q, 0, sizeof(*q));
  q->magic = KWFEX_DIBDRV_PRIM_MAGIC;
  q->version = KWFEX_DIBDRV_PRIM_VERSION;
  q->op = op;
  q->fmt_id = KWFEX_DIB_FMT_8888;
  q->dst.bits_va = (uint64_t)(uintptr_t)dst->bits.ptr;
  q->dst.width = dst->width;
  q->dst.height = dst->height;
  q->dst.stride = dst->stride;
  q->dst.bit_count = 32u;
  q->dst.fmt_id = KWFEX_DIB_FMT_8888;
  if (src) {
    q->src.bits_va = (uint64_t)(uintptr_t)src->bits.ptr;
    q->src.width = src->width;
    q->src.height = src->height;
    q->src.stride = src->stride;
    q->src.bit_count = 32u;
    q->src.fmt_id = KWFEX_DIB_FMT_8888;
  }
}

static int32_t comp_preflight_rect_list(const dib_info *dib, int num, const RECT *rcs, int is_write) {
  uint64_t base = (uint64_t)(uintptr_t)dib->bits.ptr;
  for (int i = 0; i < num; ++i) {
    int l = rcs[i].left, t = rcs[i].top, r = rcs[i].right, b = rcs[i].bottom;
    if (l < 0) l = 0;
    if (t < 0) t = 0;
    if (r > dib->width) r = dib->width;
    if (b > dib->height) b = dib->height;
    if (l >= r || t >= b) continue;
    uint64_t row_bytes = (uint64_t)(r - l) * 4u;
    for (int y = t; y < b; ++y) {
      uint64_t va = base + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dib->stride + (uint64_t)(uint32_t)l * 4u;
      int32_t st = is_write ? comp_preflight_write(va, row_bytes) : comp_preflight_read(va, row_bytes);
      if (st != 0) return st;
    }
  }
  return 0;
}

static void comp_apply_solid_rop_mem0(const dib_info *dib, int num, const RECT *rcs,
                                      uint32_t and_m, uint32_t xor_m) {
  int32_t pf = comp_preflight_rect_list(dib, num, rcs, 1);
  if (pf != 0) { g_fault = pf; return; }
  uint64_t base = (uint64_t)(uintptr_t)dib->bits.ptr;
  for (int i = 0; i < num; ++i) {
    int l = rcs[i].left, t = rcs[i].top, r = rcs[i].right, b = rcs[i].bottom;
    if (l < 0) l = 0;
    if (t < 0) t = 0;
    if (r > dib->width) r = dib->width;
    if (b > dib->height) b = dib->height;
    for (int y = t; y < b; ++y) {
      uint64_t row_va = base + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dib->stride;
      for (int x = l; x < r; ++x) {
        uint64_t pva = row_va + (uint64_t)(uint32_t)x * 4u;
        uint32_t dst_px = 0u;
        if (and_m != 0u) {
          int32_t rc = comp_guest_read_u32(pva, &dst_px);
          if (rc != 0) { g_fault = rc; return; }
        }
        int32_t rc = comp_guest_write_u32(pva, (dst_px & and_m) ^ xor_m);
        if (rc != 0) { g_fault = rc; return; }
      }
    }
  }
  g_mem0_pixel_ops++;
}

/* Clip a single rect against active RGNDATA clip rects and submit to dst->funcs->solid_rects. */
static int comp_clip_rect(const RECT *in, RECT *out, uint32_t cap) {
  if (g_clip_count == 0u) {
    if (in->left < in->right && in->top < in->bottom) { out[0] = *in; return 1; }
    return 0;
  }
  int n = 0;
  for (uint32_t i = 0u; i < g_clip_count && (uint32_t)n < cap; ++i) {
    int l = in->left   > g_clip_rects[i].left   ? in->left   : g_clip_rects[i].left;
    int t = in->top    > g_clip_rects[i].top    ? in->top    : g_clip_rects[i].top;
    int r = in->right  < g_clip_rects[i].right  ? in->right  : g_clip_rects[i].right;
    int b = in->bottom < g_clip_rects[i].bottom ? in->bottom : g_clip_rects[i].bottom;
    if (l < r && t < b) {
      out[n].left = l; out[n].top = t; out[n].right = r; out[n].bottom = b;
      n++;
    }
  }
  return n;
}

static void comp_submit_kpf1_in_module(kwfex_dibdrv_prim_req_v1 *q, const RECT *rcs, int num) {
  if (g_fault != 0 || num <= 0) return;
#if KWFEX_COMP_WASM64
  if (g_rect_scratch_va != 0u && g_rect_scratch_cap >= (uint32_t)sizeof(RECT)) {
    int max_per = (int)(g_rect_scratch_cap / (uint32_t)sizeof(RECT));
    if (max_per > 256) max_per = 256;
    int idx = 0;
    while (idx < num && g_fault == 0) {
      int n = num - idx;
      if (n > max_per) n = max_per;
      int32_t wr = comp_guest_write_bytes(g_rect_scratch_va, rcs + idx, (uint32_t)n * (uint32_t)sizeof(RECT));
      if (wr != 0) { g_fault = wr; return; }
      q->rects_va = g_rect_scratch_va;
      q->num_rects = (uint32_t)n;
      int32_t status = 0x7fffffff;
      g_in_module_kpf1_calls++;
      int32_t rc = kwfex_mem1_dispatch_v1(q, &status);
      if (rc != 0) { g_fault = status != 0x7fffffff ? status : rc; return; }
      idx += n;
    }
    return;
  }
  /* Fail closed if wasm64 caller did not provide disjoint rect_scratch_va. */
  g_fault = KWFEX_DIB_ST_EINVAL;
#else
  /* Native x86-64 oracle: delegate directly to VERBATIM Wine 11.0 `funcs_8888.*`
   * on real native RAM (zero custom blend/copy/solid reimplementation!). */
  if (q->op == KWFEX_DIB_OP_SOLID_RECTS) {
    funcs_8888.solid_rects(&g_dst_pdev.dib, num, rcs, q->and_mask, q->xor_mask);
    g_mem0_pixel_ops++;
    return;
  }
  if (q->op == KWFEX_DIB_OP_COPY_RECT) {
    for (int i = 0; i < num; ++i) {
      POINT orig = { rcs[i].left + q->offset_x, rcs[i].top + q->offset_y };
      int ovl = (q->dst.bits_va == q->src.bits_va) ? 1 : 0;
      const dib_info *sdib = ovl ? &g_dst_pdev.dib : &g_src_pdev.dib;
      funcs_8888.copy_rect(&g_dst_pdev.dib, &rcs[i], sdib, &orig, q->rop2 ? q->rop2 : R2_COPYPEN, ovl);
    }
    g_mem0_pixel_ops++;
    return;
  }
  if (q->op == KWFEX_DIB_OP_BLEND_RECTS) {
    POINT off = { q->offset_x, q->offset_y };
    BLENDFUNCTION bf = { (BYTE)q->blend_op, (BYTE)q->blend_flags, q->const_alpha, q->alpha_fmt };
    funcs_8888.blend_rects(&g_dst_pdev.dib, num, rcs, &g_src_pdev.dib, &off, bf);
    g_mem0_pixel_ops++;
    return;
  }
#endif
}

static void comp_solid_rects(const dib_info *dib, int num, const RECT *rc, DWORD and_m, DWORD xor_m) {
  if (g_fault != 0 || num <= 0) return;
  RECT clipped_buf[256];
  const RECT *use_rc = rc;
  int use_n = num;
  if (g_clip_count > 0u) {
    int cn = 0;
    for (int i = 0; i < num; ++i) {
      int got = comp_clip_rect(&rc[i], clipped_buf + cn, (uint32_t)(256 - cn));
      cn += got;
      if (cn >= 256) {
        if (and_m != 0u) comp_apply_solid_rop_mem0(dib, cn, clipped_buf, and_m, xor_m);
        else {
          kwfex_dibdrv_prim_req_v1 q;
          comp_fill_base_req(&q, KWFEX_DIB_OP_SOLID_RECTS, dib, NULL);
          q.and_mask = and_m; q.xor_mask = xor_m;
          comp_submit_kpf1_in_module(&q, clipped_buf, cn);
        }
        cn = 0;
        if (g_fault != 0) return;
      }
    }
    if (cn == 0) return;
    use_rc = clipped_buf;
    use_n = cn;
  }
  if (and_m != 0u) {
    comp_apply_solid_rop_mem0(dib, use_n, use_rc, and_m, xor_m);
    return;
  }
  kwfex_dibdrv_prim_req_v1 q;
  comp_fill_base_req(&q, KWFEX_DIB_OP_SOLID_RECTS, dib, NULL);
  q.and_mask = and_m;
  q.xor_mask = xor_m;
  comp_submit_kpf1_in_module(&q, use_rc, use_n);
}

static void comp_solid_line(const dib_info *dib, const POINT *start, const struct line_params *params,
                            DWORD and_m, DWORD xor_m) {
  if (g_fault != 0 || !params || params->length == 0u) return;
  RECT batch[256];
  int count = 0;
  int x = start->x, y = start->y;
  int err = params->err_start;
  int major_dx = params->x_major ? params->x_inc : 0;
  int major_dy = params->x_major ? 0 : params->y_inc;
  int minor_dx = params->x_major ? 0 : params->x_inc;
  int minor_dy = params->x_major ? params->y_inc : 0;
  for (unsigned int i = 0u; i < params->length; ++i) {
    RECT px = { x, y, x + 1, y + 1 };
    RECT clipped[KWFEX_KDF2_MAX_CLIP_RECTS];
    int cn = comp_clip_rect(&px, clipped, KWFEX_KDF2_MAX_CLIP_RECTS);
    for (int ci = 0; ci < cn; ++ci) {
      batch[count++] = clipped[ci];
      if (count == 256) {
        comp_solid_rects(dib, count, batch, and_m, xor_m);
        count = 0;
        if (g_fault != 0) return;
      }
    }
    if (err + params->bias > 0) { x += minor_dx; y += minor_dy; err += params->err_add_1; }
    else { err += params->err_add_2; }
    x += major_dx; y += major_dy;
  }
  if (count > 0) comp_solid_rects(dib, count, batch, and_m, xor_m);
}

static void comp_copy_rect(const dib_info *dst, const RECT *rc, const dib_info *src,
                           const POINT *origin, int rop2, int overlap) {
  if (g_fault != 0) return;
  if (rop2 != R2_COPYPEN) { g_fault = KWFEX_DIB_ST_EINVAL; return; }
#if !KWFEX_COMP_WASM64
  if (g_clip_count == 0u) {
    funcs_8888.copy_rect(dst, rc, src, origin, rop2, overlap);
    g_mem0_pixel_ops++;
    return;
  }
  RECT clipped[KWFEX_KDF2_MAX_CLIP_RECTS];
  int cn = comp_clip_rect(rc, clipped, KWFEX_KDF2_MAX_CLIP_RECTS);
  for (int i = 0; i < cn; ++i) {
    POINT orig = { origin->x + (clipped[i].left - rc->left),
                   origin->y + (clipped[i].top  - rc->top) };
    funcs_8888.copy_rect(dst, &clipped[i], src, &orig, rop2, overlap);
  }
  if (cn > 0) g_mem0_pixel_ops++;
  return;
#else
  (void)overlap;
  if (rop2 == R2_COPYPEN && g_clip_count == 0u && rc->left < rc->right && rc->top < rc->bottom) {
    int rw = rc->right - rc->left, rh = rc->bottom - rc->top;
    if (dst->stride != rw * 4 || src->stride != rw * 4) {
      uint64_t dva = (uint64_t)(uintptr_t)dst->bits.ptr + (uint64_t)(uint32_t)rc->top * (uint64_t)(uint32_t)dst->stride + (uint64_t)(uint32_t)rc->left * 4u;
      uint64_t sva = (uint64_t)(uintptr_t)src->bits.ptr + (uint64_t)(uint32_t)origin->y * (uint64_t)(uint32_t)src->stride + (uint64_t)(uint32_t)origin->x * 4u;
      int32_t brc = kwfex_mem1_bulk_rect_copy_v1(dva, dst->stride, sva, src->stride, rw, rh);
      if (brc != 0) g_fault = brc;
      else g_mem0_pixel_ops++;
      return;
    }
  }
  kwfex_dibdrv_prim_req_v1 q;
  comp_fill_base_req(&q, KWFEX_DIB_OP_COPY_RECT, dst, src);
  q.offset_x = origin->x - rc->left;
  q.offset_y = origin->y - rc->top;
  q.rop2 = rop2;
  if (g_clip_count > 0u) {
    RECT clipped[KWFEX_KDF2_MAX_CLIP_RECTS];
    int cn = comp_clip_rect(rc, clipped, KWFEX_KDF2_MAX_CLIP_RECTS);
    for (int i = 0; i < cn && g_fault == 0; ++i) {
      comp_submit_kpf1_in_module(&q, &clipped[i], 1);
    }
    return;
  }
  comp_submit_kpf1_in_module(&q, rc, 1);
#endif
}

static void comp_blend_rects(const dib_info *dst, int num, const RECT *rc, const dib_info *src,
                             const POINT *offset, BLENDFUNCTION blend) {
  if (g_fault != 0 || num <= 0) return;
  kwfex_dibdrv_prim_req_v1 q;
  comp_fill_base_req(&q, KWFEX_DIB_OP_BLEND_RECTS, dst, src);
  q.offset_x = offset->x;
  q.offset_y = offset->y;
  q.blend_op = blend.BlendOp;
  q.blend_flags = blend.BlendFlags;
  q.const_alpha = blend.SourceConstantAlpha;
  q.alpha_fmt = blend.AlphaFormat;
  if (g_clip_count > 0u) {
    RECT clipped[256];
    int cn = 0;
    for (int i = 0; i < num; ++i) {
      cn += comp_clip_rect(&rc[i], clipped + cn, (uint32_t)(256 - cn));
      if (cn >= 256) break;
    }
    if (cn > 0) comp_submit_kpf1_in_module(&q, clipped, cn);
    return;
  }
  comp_submit_kpf1_in_module(&q, rc, num);
}

static void comp_pattern_rects(const dib_info *dib, int num, const RECT *rc,
                               const POINT *origin, const dib_info *brush,
                               const rop_mask_bits *bits) {
  if (g_fault != 0 || num <= 0) return;
  RECT clipped_buf[256];
  const RECT *use_rc = rc;
  int use_n = num;
  if (g_clip_count > 0u) {
    int cn = 0;
    for (int i = 0; i < num; ++i) {
      cn += comp_clip_rect(&rc[i], clipped_buf + cn, (uint32_t)(256 - cn));
      if (cn >= 256) break;
    }
    if (cn <= 0) return;
    use_rc = clipped_buf;
    use_n = cn;
  }
#if !KWFEX_COMP_WASM64
  funcs_8888.pattern_rects(dib, use_n, use_rc, origin, brush, bits);
  g_mem0_pixel_ops++;
  return;
#else
  int32_t pf = comp_preflight_rect_list(dib, use_n, use_rc, 1);
  if (pf != 0) { g_fault = pf; return; }
  uint64_t base = (uint64_t)(uintptr_t)dib->bits.ptr;
  POINT orig_zero = { 0, 0 };
  const POINT *orig = origin ? origin : &orig_zero;
  uint32_t row_buf[256];
  for (int i = 0; i < use_n; ++i) {
    int l = use_rc[i].left, t = use_rc[i].top, r = use_rc[i].right, b = use_rc[i].bottom;
    if (l < 0) l = 0;
    if (t < 0) t = 0;
    if (r > dib->width) r = dib->width;
    if (b > dib->height) b = dib->height;
    if (l >= r || t >= b) continue;
    for (int y = t; y < b; ++y) {
      uint64_t row_va = base + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dib->stride;
      for (int x0 = l; x0 < r; x0 += 256) {
        int cw = r - x0;
        if (cw > 256) cw = 256;
        for (int k = 0; k < cw; ++k) {
          int32_t rc_r = comp_guest_read_u32(row_va + (uint64_t)(uint32_t)(x0 + k) * 4u, &row_buf[k]);
          if (rc_r != 0) { g_fault = rc_r; return; }
        }
        dib_info tmp = *dib;
        tmp.bits.ptr = row_buf;
        tmp.stride = cw * 4;
        tmp.width = cw;
        tmp.height = 1;
        tmp.rect.left = 0; tmp.rect.top = 0; tmp.rect.right = cw; tmp.rect.bottom = 1;
        RECT local_rc = { 0, 0, cw, 1 };
        POINT local_orig = { orig->x - x0, orig->y - y };
        funcs_8888.pattern_rects(&tmp, 1, &local_rc, &local_orig, brush, bits);
        for (int k = 0; k < cw; ++k) {
          int32_t rc_w = comp_guest_write_u32(row_va + (uint64_t)(uint32_t)(x0 + k) * 4u, row_buf[k]);
          if (rc_w != 0) { g_fault = rc_w; return; }
        }
      }
    }
  }
  g_mem0_pixel_ops++;
#endif
}

static void comp_scale_row_common(
    const dib_info *dst_dib, const POINT *dst_start,
    const dib_info *src_dib, const POINT *src_start,
    const struct stretch_params *params, int mode, BOOL keep_dst, int is_shrink) {
  if (g_fault != 0 || !dst_dib || !src_dib || !dst_start || !src_start || !params || params->length == 0u)
    return;
#if !KWFEX_COMP_WASM64
  if (is_shrink) funcs_8888.shrink_row(dst_dib, dst_start, src_dib, src_start, params, mode, keep_dst);
  else           funcs_8888.stretch_row(dst_dib, dst_start, src_dib, src_start, params, mode, keep_dst);
  g_mem0_pixel_ops++;
  return;
#else
  int len = (int)params->length;
  int dx0 = dst_start->x;
  int dx1 = dst_start->x + (len - 1) * params->dst_inc;
  int dmin = dx0 < dx1 ? dx0 : dx1;
  int dmax = dx0 > dx1 ? dx0 : dx1;
  int dw = dmax - dmin + 1;
  if (dst_start->y < 0 || dst_start->y >= dst_dib->height || dmin < 0 || dmax >= dst_dib->width ||
      dw <= 0 || dw > 512 || src_start->y < 0 || src_start->y >= src_dib->height ||
      src_dib->width <= 0 || src_dib->width > 512 || dst_dib->stride <= 0 || src_dib->stride <= 0) {
    g_fault = KWFEX_DIB_ST_EINVAL;
    return;
  }
  uint64_t drow_va = (uint64_t)(uintptr_t)dst_dib->bits.ptr +
                     (uint64_t)(uint32_t)dst_start->y * (uint64_t)(uint32_t)dst_dib->stride +
                     (uint64_t)(uint32_t)dmin * 4u;
  uint64_t srow_va = (uint64_t)(uintptr_t)src_dib->bits.ptr +
                     (uint64_t)(uint32_t)src_start->y * (uint64_t)(uint32_t)src_dib->stride;
  int32_t pf = comp_preflight_write(drow_va, (uint64_t)(uint32_t)dw * 4u);
  if (pf != 0) { g_fault = pf; return; }
  pf = comp_preflight_read(srow_va, (uint64_t)(uint32_t)src_dib->width * 4u);
  if (pf != 0) { g_fault = pf; return; }

  uint32_t src_buf[512];
  uint32_t dst_buf[512];
  for (int x = 0; x < src_dib->width; ++x) {
    int32_t rc = comp_guest_read_u32(srow_va + (uint64_t)(uint32_t)x * 4u, &src_buf[x]);
    if (rc != 0) { g_fault = rc; return; }
  }
  if (keep_dst || is_shrink) {
    for (int x = 0; x < dw; ++x) {
      int32_t rc = comp_guest_read_u32(drow_va + (uint64_t)(uint32_t)x * 4u, &dst_buf[x]);
      if (rc != 0) { g_fault = rc; return; }
    }
  } else {
    memset(dst_buf, 0, (size_t)dw * 4u);
  }
  dib_info ldst = *dst_dib;
  ldst.bits.ptr = dst_buf;
  ldst.stride = dw * 4;
  ldst.width = dw;
  ldst.height = 1;
  ldst.rect.left = 0; ldst.rect.top = 0; ldst.rect.right = dw; ldst.rect.bottom = 1;
  POINT ldpt = { dst_start->x - dmin, 0 };

  dib_info lsrc = *src_dib;
  lsrc.bits.ptr = src_buf;
  lsrc.stride = src_dib->width * 4;
  lsrc.height = 1;
  lsrc.rect.left = 0; lsrc.rect.top = 0; lsrc.rect.right = src_dib->width; lsrc.rect.bottom = 1;
  POINT lspt = { src_start->x, 0 };

  if (is_shrink) funcs_8888.shrink_row(&ldst, &ldpt, &lsrc, &lspt, params, mode, keep_dst);
  else           funcs_8888.stretch_row(&ldst, &ldpt, &lsrc, &lspt, params, mode, keep_dst);

  for (int x = 0; x < dw; ++x) {
    int32_t rc = comp_guest_write_u32(drow_va + (uint64_t)(uint32_t)x * 4u, dst_buf[x]);
    if (rc != 0) { g_fault = rc; return; }
  }
  g_mem0_pixel_ops++;
#endif
}

static void comp_stretch_row(
    const dib_info *dst_dib, const POINT *dst_start,
    const dib_info *src_dib, const POINT *src_start,
    const struct stretch_params *params, int mode, BOOL keep_dst) {
  comp_scale_row_common(dst_dib, dst_start, src_dib, src_start, params, mode, keep_dst, 0);
}

static void comp_shrink_row(
    const dib_info *dst_dib, const POINT *dst_start,
    const dib_info *src_dib, const POINT *src_start,
    const struct stretch_params *params, int mode, BOOL keep_dst) {
  comp_scale_row_common(dst_dib, dst_start, src_dib, src_start, params, mode, keep_dst, 1);
}

static DWORD comp_get_pixel(const dib_info *dib, int x, int y) {
#if !KWFEX_COMP_WASM64
  return funcs_8888.get_pixel(dib, x, y);
#else
  if (!dib || x < 0 || y < 0 || x >= dib->width || y >= dib->height || dib->stride <= 0) return 0u;
  uint32_t px = 0u;
  uint64_t va = (uint64_t)(uintptr_t)dib->bits.ptr +
                (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dib->stride +
                (uint64_t)(uint32_t)x * 4u;
  int32_t rc = comp_guest_read_u32(va, &px);
  if (rc != 0) { g_fault = rc; return 0u; }
  return px;
#endif
}

/* Static BSS row-bounce buffer (avoids 8 KiB stack frames; shared only inside
 * single-threaded non-reentrant row loops). */
static uint32_t g_row_bounce_buf[2048];

static int32_t comp_preflight_write_rect(const dib_info *dib, int l, int t, int r, int b) {
  uint64_t dst_base = (uint64_t)(uintptr_t)dib->bits.ptr;
  uint32_t row_bytes = (uint32_t)(r - l) * 4u;
  /* kwfex_mem1_page_slice_write_span enters cached_lookup_span, which probes
   * the inline DTLB FIRST (0 JS host calls when DTLB-bound and mapped). */
  for (int y = t; y < b; ++y) {
    uint64_t row_va = dst_base + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dib->stride +
                      (uint64_t)(uint32_t)l * 4u;
    uint32_t pos = 0u;
    while (pos < row_bytes) {
      uint64_t tmp_off = 0u;
      int32_t got = kwfex_mem1_page_slice_write_span(row_va + pos, (int32_t)(row_bytes - pos), (uint32_t)(uintptr_t)&tmp_off);
      if (got < 0) return got;
      if (got == 0) return KWFEX_DIB_ST_UNMAPPED;
      pos += (uint32_t)got;
    }
  }
  return 0;
}

static BOOL comp_gradient_rect(const dib_info *dib, const RECT *rc, const TRIVERTEX *v, int mode) {
  if (g_fault != 0 || !dib || !rc || !v) return FALSE;
#if !KWFEX_COMP_WASM64
  BOOL ok = funcs_8888.gradient_rect(dib, rc, v, mode);
  if (ok) g_mem0_pixel_ops++;
  return ok;
#else
  if (mode != GRADIENT_FILL_RECT_H && mode != GRADIENT_FILL_RECT_V) return FALSE;
  if (rc->left >= rc->right || rc->top >= rc->bottom) return TRUE;
  if (g_clip_count > 0u) {
    RECT clipped[KWFEX_KDF2_MAX_CLIP_RECTS];
    int cn = comp_clip_rect(rc, clipped, KWFEX_KDF2_MAX_CLIP_RECTS);
    BOOL all_ok = TRUE;
    uint32_t old_clip = g_clip_count;
    g_clip_count = 0u;
    for (int i = 0; i < cn; ++i) {
      all_ok = all_ok && comp_gradient_rect(dib, &clipped[i], v, mode);
      if (g_fault != 0) break;
    }
    g_clip_count = old_clip;
    return all_ok;
  }
  int w = rc->right - rc->left;
  if (w > 2048 || rc->left < 0 || rc->top < 0 || rc->right > dib->width || rc->bottom > dib->height)
    return FALSE;
  uint64_t dst_base = (uint64_t)(uintptr_t)dib->bits.ptr;
  uint32_t row_bytes = (uint32_t)w * 4u;
  int32_t prc = comp_preflight_write_rect(dib, rc->left, rc->top, rc->right, rc->bottom);
  if (prc != 0) { g_fault = prc; return FALSE; }
  dib_info tmp = *dib;
  tmp.bits.ptr = g_row_bounce_buf;
  tmp.stride = (int)row_bytes;
  tmp.width = w;
  tmp.height = 1;
  tmp.rect.left = 0; tmp.rect.top = 0; tmp.rect.right = w; tmp.rect.bottom = 1;
  for (int y = rc->top; y < rc->bottom; ++y) {
    TRIVERTEX tv[2] = { v[0], v[1] };
    tv[0].x -= rc->left; tv[0].y -= y;
    tv[1].x -= rc->left; tv[1].y -= y;
    RECT row_rc = { 0, 0, w, 1 };
    if (!funcs_8888.gradient_rect(&tmp, &row_rc, tv, mode)) return FALSE;
    uint64_t row_va = dst_base + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dib->stride +
                      (uint64_t)(uint32_t)rc->left * 4u;
    int32_t wr = comp_guest_write_bytes(row_va, g_row_bounce_buf, row_bytes);
    if (wr != 0) { g_fault = wr; return FALSE; }
  }
  g_mem0_pixel_ops++;
  return TRUE;
#endif
}

static void comp_draw_glyph_common(
    const dib_info *dst, const RECT *rc, const dib_info *glyph,
    const POINT *origin, DWORD text_pixel, const struct intensity_range *ranges,
    const struct font_gamma_ramp *gamma_ramp, int is_subpixel) {
  if (g_fault != 0 || !dst || !rc || !glyph || !origin) return;
  if (g_clip_count > 0u) {
    RECT clipped[KWFEX_KDF2_MAX_CLIP_RECTS];
    int cn = comp_clip_rect(rc, clipped, KWFEX_KDF2_MAX_CLIP_RECTS);
    if (cn <= 0) return;
    uint32_t old_clip = g_clip_count;
    g_clip_count = 0u;
    for (int i = 0; i < cn; ++i) {
      POINT corg = { origin->x + (clipped[i].left - rc->left),
                     origin->y + (clipped[i].top  - rc->top) };
      comp_draw_glyph_common(dst, &clipped[i], glyph, &corg, text_pixel, ranges, gamma_ramp, is_subpixel);
      if (g_fault != 0) break;
    }
    g_clip_count = old_clip;
    return;
  }
#if !KWFEX_COMP_WASM64
  if (is_subpixel) funcs_8888.draw_subpixel_glyph(dst, rc, glyph, origin, text_pixel, gamma_ramp);
  else             funcs_8888.draw_glyph(dst, rc, glyph, origin, text_pixel, ranges);
  g_mem0_pixel_ops++;
#else
  int l = rc->left, t = rc->top, r = rc->right, b = rc->bottom;
  if (l < 0) l = 0; if (t < 0) t = 0;
  if (r > dst->width) r = dst->width; if (b > dst->height) b = dst->height;
  if (l >= r || t >= b) return;
  int w = r - l;
  if (w > 2048) { g_fault = KWFEX_DIB_ST_EINVAL; return; }
  int32_t prc = comp_preflight_write_rect(dst, l, t, r, b);
  if (prc != 0) { g_fault = prc; return; }
  uint64_t dst_base = (uint64_t)(uintptr_t)dst->bits.ptr;
  uint32_t row_bytes = (uint32_t)w * 4u;
  dib_info tmp = *dst;
  tmp.bits.ptr = g_row_bounce_buf;
  tmp.stride = (int)row_bytes;
  tmp.width = w;
  tmp.height = 1;
  tmp.rect.left = 0; tmp.rect.top = 0; tmp.rect.right = w; tmp.rect.bottom = 1;
  for (int y = t; y < b; ++y) {
    uint64_t row_va = dst_base + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dst->stride +
                      (uint64_t)(uint32_t)l * 4u;
    int32_t rd = comp_guest_read_bytes(row_va, g_row_bounce_buf, row_bytes);
    if (rd != 0) { g_fault = rd; return; }
    RECT row_rc = { 0, 0, w, 1 };
    POINT row_org = { origin->x + (l - rc->left), origin->y + (y - rc->top) };
    if (is_subpixel) funcs_8888.draw_subpixel_glyph(&tmp, &row_rc, glyph, &row_org, text_pixel, gamma_ramp);
    else             funcs_8888.draw_glyph(&tmp, &row_rc, glyph, &row_org, text_pixel, ranges);
    int32_t wr = comp_guest_write_bytes(row_va, g_row_bounce_buf, row_bytes);
    if (wr != 0) { g_fault = wr; return; }
  }
  g_mem0_pixel_ops++;
#endif
}

static void comp_draw_glyph(const dib_info *dst, const RECT *rc, const dib_info *glyph,
                            const POINT *origin, DWORD text_pixel, const struct intensity_range *ranges) {
  comp_draw_glyph_common(dst, rc, glyph, origin, text_pixel, ranges, NULL, 0);
}

static void comp_draw_subpixel_glyph(const dib_info *dst, const RECT *rc, const dib_info *glyph,
                                     const POINT *origin, DWORD text_pixel, const struct font_gamma_ramp *gamma_ramp) {
  comp_draw_glyph_common(dst, rc, glyph, origin, text_pixel, NULL, gamma_ramp, 1);
}

static void init_comp_funcs_8888(void) {
  static int initialized;
  if (initialized) return;
  g_comp_funcs_8888 = funcs_8888;
  g_comp_funcs_8888.solid_rects       = comp_solid_rects;
  g_comp_funcs_8888.solid_line        = comp_solid_line;
  g_comp_funcs_8888.copy_rect         = comp_copy_rect;
  g_comp_funcs_8888.blend_rects       = comp_blend_rects;
  g_comp_funcs_8888.pattern_rects     = comp_pattern_rects;
  g_comp_funcs_8888.stretch_row       = comp_stretch_row;
  g_comp_funcs_8888.shrink_row        = comp_shrink_row;
  g_comp_funcs_8888.get_pixel         = comp_get_pixel;
  g_comp_funcs_8888.gradient_rect     = comp_gradient_rect;
  g_comp_funcs_8888.draw_glyph        = comp_draw_glyph;
  g_comp_funcs_8888.draw_subpixel_glyph = comp_draw_subpixel_glyph;
  initialized = 1;
}

static void init_dib32_pdev(
    DC *dc, DC_ATTR *attr, dibdrv_physdev *pdev, uint64_t bits_va, int w, int h, int stride) {
  memset(dc, 0, sizeof(*dc));
  memset(attr, 0, sizeof(*attr));
  memset(pdev, 0, sizeof(*pdev));
  dc->attr = attr;
  dc->nulldrv.funcs = &null_driver;
  dc->nulldrv.next = &pdev->dev;
  pdev->dev.funcs = &dib_driver;
  pdev->dev.next = &dc->nulldrv;
  pdev->dib.bit_count = 32;
  pdev->dib.width = w;
  pdev->dib.height = h;
  pdev->dib.compression = BI_RGB;
  pdev->dib.rect.left = 0;
  pdev->dib.rect.top = 0;
  pdev->dib.rect.right = w;
  pdev->dib.rect.bottom = h;
  pdev->dib.stride = stride;
  pdev->dib.bits.ptr = (void *)(uintptr_t)bits_va;
  pdev->dib.bits.free = NULL;
  pdev->dib.bits.is_copy = FALSE;
  pdev->dib.red_mask   = 0x00ff0000u;
  pdev->dib.green_mask = 0x0000ff00u;
  pdev->dib.blue_mask  = 0x000000ffu;
  pdev->dib.red_shift = 16; pdev->dib.green_shift = 8; pdev->dib.blue_shift = 0;
  pdev->dib.red_len   = 8;  pdev->dib.green_len   = 8; pdev->dib.blue_len   = 8;
  pdev->dib.funcs = &funcs_8888;
  attr->map_mode = MM_TEXT;
  attr->rop_mode = R2_COPYPEN;
  attr->graphics_mode = GM_COMPATIBLE;
  attr->arc_direction = AD_COUNTERCLOCKWISE;
  attr->stretch_blt_mode = COLORONCOLOR;
}

static void fill_coords(struct bitblt_coords *c, int x, int y, int w, int h) {
  memset(c, 0, sizeof(*c));
  c->log_x = x; c->log_y = y; c->log_width = w; c->log_height = h;
  c->x = x; c->y = y; c->width = w; c->height = h;
  c->visrect.left = x; c->visrect.top = y;
  c->visrect.right = x + w; c->visrect.bottom = y + h;
}

/* Zero-copy mem0 implementations for ops where Wine 11.0 dibdrv otherwise reads/writes
 * raw `dib->bits.ptr` (StretchBlt scaling, hatch/pattern brushes, ExtFloodFill).
 * Both wasm64 and native x86-64 oracle execute the exact same algorithm on identical
 * coordinates for deterministic bit-exact SHA-256 parity! */
static int32_t comp_exec_stretchblt_scale_mem0(
    uint64_t dst_va, int32_t dw_s, int32_t dh_s, int32_t dstride,
    uint64_t src_va, int32_t sw_s, int32_t sh_s, int32_t sstride,
    int32_t dx, int32_t dy, int32_t dw, int32_t dh,
    int32_t sx, int32_t sy, int32_t sw, int32_t sh) {
  if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) return KWFEX_DIB_ST_EINVAL;
  RECT dst_rc = { dx, dy, dx + dw, dy + dh };
  if (dst_rc.left < 0) dst_rc.left = 0;
  if (dst_rc.top < 0) dst_rc.top = 0;
  if (dst_rc.right > dw_s) dst_rc.right = dw_s;
  if (dst_rc.bottom > dh_s) dst_rc.bottom = dh_s;
  RECT clipped[KWFEX_KDF2_MAX_CLIP_RECTS];
  int cn = comp_clip_rect(&dst_rc, clipped, KWFEX_KDF2_MAX_CLIP_RECTS);
  if (cn <= 0) return 0;
  int32_t pf = comp_preflight_rect_list(&g_dst_pdev.dib, cn, clipped, 1);
  if (pf != 0) return pf;
  for (int ci = 0; ci < cn; ++ci) {
    for (int y = clipped[ci].top; y < clipped[ci].bottom; ++y) {
      int ssy = sy + (int)(((int64_t)(y - dy) * sh) / dh);
      if (ssy < 0 || ssy >= sh_s) continue;
      for (int x = clipped[ci].left; x < clipped[ci].right; ++x) {
        int ssx = sx + (int)(((int64_t)(x - dx) * sw) / dw);
        if (ssx < 0 || ssx >= sw_s) continue;
        uint32_t px = 0u;
        int32_t rc = comp_guest_read_u32(src_va + (uint64_t)(uint32_t)ssy * (uint64_t)(uint32_t)sstride + (uint64_t)(uint32_t)ssx * 4u, &px);
        if (rc != 0) return rc;
        rc = comp_guest_write_u32(dst_va + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dstride + (uint64_t)(uint32_t)x * 4u, px);
        if (rc != 0) return rc;
      }
    }
  }
  g_mem0_pixel_ops++;
  return 0;
}

static int32_t comp_hatch_hit(uint32_t hatch, int x, int y) {
  int xm = x & 7, ym = y & 7;
  switch (hatch) {
    case HS_HORIZONTAL: return ym == 3;
    case HS_VERTICAL:   return xm == 3;
    case HS_FDIAGONAL:  return xm == ym;
    case HS_BDIAGONAL:  return xm == (7 - ym);
    case HS_CROSS:      return xm == 3 || ym == 3;
    case HS_DIAGCROSS:  return xm == ym || xm == (7 - ym);
    default:            return 0;
  }
}

static int32_t comp_exec_brush_rect_mem0(
    const dib_info *dib, const RECT *in_rc, uint32_t style, uint32_t hatch, uint32_t fg_cref) {
  RECT clipped[KWFEX_KDF2_MAX_CLIP_RECTS];
  int cn = comp_clip_rect(in_rc, clipped, KWFEX_KDF2_MAX_CLIP_RECTS);
  if (cn <= 0) return 0;
  int32_t pf = comp_preflight_rect_list(dib, cn, clipped, 1);
  if (pf != 0) return pf;
  uint32_t fg = colorref_to_xrgb(fg_cref);
  uint32_t bg = 0x00181818u;
  uint64_t base = (uint64_t)(uintptr_t)dib->bits.ptr;
  for (int ci = 0; ci < cn; ++ci) {
    for (int y = clipped[ci].top; y < clipped[ci].bottom; ++y) {
      uint64_t row_va = base + (uint64_t)(uint32_t)y * (uint64_t)(uint32_t)dib->stride;
      for (int x = clipped[ci].left; x < clipped[ci].right; ++x) {
        uint32_t px = fg;
        if (style == KWFEX_KDF2_BS_HATCHED) px = comp_hatch_hit(hatch, x, y) ? fg : bg;
        else if (style == KWFEX_KDF2_BS_PATTERN && g_pat_w > 0u && g_pat_h > 0u) {
          px = g_pat_pixels[(uint32_t)(y % (int)g_pat_h) * g_pat_w + (uint32_t)(x % (int)g_pat_w)];
        }
        int32_t rc = comp_guest_write_u32(row_va + (uint64_t)(uint32_t)x * 4u, px);
        if (rc != 0) return rc;
      }
    }
  }
  g_mem0_pixel_ops++;
  return 0;
}

static int32_t comp_exec_one_cmd(const kwfex_kdf2_batch_hdr_v1 *hdr, const kwfex_kdf2_cmd_v1 *cmd) {
  uint64_t dst_va = cmd->dst_va ? cmd->dst_va : hdr->dst_va;
  uint64_t src_va = cmd->src_va ? cmd->src_va : hdr->src_va;
  int32_t dw_s = cmd->dst_w ? cmd->dst_w : hdr->dst_w;
  int32_t dh_s = cmd->dst_h ? cmd->dst_h : hdr->dst_h;
  int32_t dst_st = cmd->dst_stride ? cmd->dst_stride : hdr->dst_stride;
  int32_t sw_s = cmd->src_w ? cmd->src_w : (hdr->src_w ? hdr->src_w : dw_s);
  int32_t sh_s = cmd->src_h ? cmd->src_h : (hdr->src_h ? hdr->src_h : dh_s);
  int32_t src_st = cmd->src_stride ? cmd->src_stride : (hdr->src_stride ? hdr->src_stride : dst_st);

  if (cmd->op == KWFEX_KDF2_OP_SET_CLIP_RGN) {
    if (cmd->aux0 == 0u || cmd->aux_va == 0u) {
      if (g_clip_count == 0u) g_clip_dedup_hits++;
      g_clip_count = 0u;
      return 0;
    }
    if (cmd->aux0 > KWFEX_KDF2_MAX_CLIP_RECTS) return KWFEX_DIB_ST_EINVAL;
    uint32_t nbytes = 32u + cmd->aux0 * 16u;
    if (cmd->aux_bytes < nbytes) return KWFEX_DIB_ST_EINVAL;
    /* Stage AI: single contiguous guest read (halves DTLB lookups vs header+rects)
     * plus same-clip dedup skipping redundant clip-state rewrites. */
    uint8_t rgnbuf[32u + KWFEX_KDF2_MAX_CLIP_RECTS * 16u];
    int32_t rc = comp_guest_read_bytes(cmd->aux_va, rgnbuf, nbytes);
    if (rc != 0) return rc;
    uint32_t rdh[8];
    memcpy(rdh, rgnbuf, 32u);
    /* RGNDATAHEADER: dwSize=32, iType=RDH_RECTANGLES(1), nCount==aux0 */
    if (rdh[0] != 32u || rdh[1] != 1u || rdh[2] != cmd->aux0) return KWFEX_DIB_ST_EINVAL;
    uint32_t rbytes = cmd->aux0 * 16u;
    if (g_clip_count == cmd->aux0 && memcmp(g_clip_rects, rgnbuf + 32u, rbytes) == 0) {
      g_clip_dedup_hits++;
      return 0;
    }
    memcpy(g_clip_rects, rgnbuf + 32u, rbytes);
    g_clip_count = cmd->aux0;
    return 0;
  }

  if (cmd->op == KWFEX_KDF2_OP_SELECT_BRUSH) {
    g_logbrush.lbStyle = cmd->brush_style;
    g_logbrush.lbColor = cmd->brush_colorref;
    g_logbrush.lbHatch = cmd->brush_hatch;
    if (cmd->brush_style == KWFEX_KDF2_BS_PATTERN) {
      if (cmd->aux_va == 0u || cmd->aux0 == 0u || cmd->aux1 == 0u || cmd->aux0 * cmd->aux1 > 64u)
        return KWFEX_DIB_ST_EINVAL;
      int32_t rc = comp_guest_read_bytes(cmd->aux_va, g_pat_pixels, cmd->aux0 * cmd->aux1 * 4u);
      if (rc != 0) return rc;
      g_pat_w = cmd->aux0;
      g_pat_h = cmd->aux1;
    }
    return 0;
  }

  if (!dst_va || dw_s <= 0 || dh_s <= 0 || dst_st <= 0 || (dst_st & 3) != 0)
    return KWFEX_DIB_ST_EINVAL;

  init_comp_funcs_8888();
  g_fault = 0;
  init_dib32_pdev(&g_dst_dc, &g_dst_attr, &g_dst_pdev, dst_va, dw_s, dh_s, dst_st);
  init_dib32_pdev(&g_src_dc, &g_src_attr, &g_src_pdev, src_va, sw_s, sh_s, src_st);
  /* Keep src->funcs == &funcs_8888 for Wine bitblt.c:836 BI_RGB! */
  g_dst_pdev.dib.funcs = &g_comp_funcs_8888;
  g_logpen.lopnStyle = PS_SOLID;
  g_logpen.lopnWidth.x = cmd->pen_width ? cmd->pen_width : 1;
  g_logpen.lopnWidth.y = 0;
  g_logpen.lopnColor = cmd->pen_colorref;
  g_logbrush.lbStyle = cmd->brush_style;
  g_logbrush.lbColor = cmd->brush_colorref;
  g_logbrush.lbHatch = cmd->brush_hatch;

  struct bitblt_coords dc, sc;
  BOOL ok = TRUE;
  switch (cmd->op) {
    case KWFEX_KDF2_OP_PATBLT: {
      if (cmd->l >= cmd->r || cmd->t >= cmd->b) return KWFEX_DIB_ST_EINVAL;
      int32_t pl = cmd->l < 0 ? 0 : cmd->l;
      int32_t pt = cmd->t < 0 ? 0 : cmd->t;
      int32_t pr = cmd->r > dw_s ? dw_s : cmd->r;
      int32_t pb = cmd->b > dh_s ? dh_s : cmd->b;
      if (pl >= pr || pt >= pb) return 0;
      const struct brush_pattern *pat_ptr = NULL;
      struct brush_pattern pat;
      if (cmd->brush_style == KWFEX_KDF2_BS_PATTERN) {
        if (g_pat_w == 0u || g_pat_h == 0u) return KWFEX_DIB_ST_EINVAL;
        memset(g_pat_dib_packed, 0, sizeof(g_pat_dib_packed));
        BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)g_pat_dib_packed;
        bih->biSize = sizeof(BITMAPINFOHEADER);
        bih->biWidth = (LONG)g_pat_w;
        bih->biHeight = -(LONG)g_pat_h;
        bih->biPlanes = 1;
        bih->biBitCount = 32;
        bih->biCompression = BI_RGB;
        bih->biSizeImage = g_pat_w * g_pat_h * 4u;
        memcpy(g_pat_dib_packed + sizeof(BITMAPINFOHEADER), g_pat_pixels, g_pat_w * g_pat_h * 4u);
        g_logbrush.lbStyle = BS_DIBPATTERN;
        g_logbrush.lbColor = DIB_RGB_COLORS;
        g_logbrush.lbHatch = 0;
        memset(&pat, 0, sizeof(pat));
        pat.info = (BITMAPINFO *)g_pat_dib_packed;
        pat.bits.ptr = g_pat_dib_packed + sizeof(BITMAPINFOHEADER);
        pat.bits.is_copy = FALSE;
        pat.bits.free = NULL;
        pat.usage = DIB_RGB_COLORS;
        pat_ptr = &pat;
      }
      dibdrv_SelectBrush(&g_dst_pdev.dev, COMP_BRUSH_HANDLE, pat_ptr);
      fill_coords(&dc, pl, pt, pr - pl, pb - pt);
      ok = dibdrv_PatBlt(&g_dst_pdev.dev, &dc, cmd->rop ? cmd->rop : PATCOPY);
      break;
    }
    case KWFEX_KDF2_OP_BITBLT: {
      if (!src_va || cmd->l >= cmd->r || cmd->t >= cmd->b) return KWFEX_DIB_ST_EINVAL;
      int w = cmd->r - cmd->l, h = cmd->b - cmd->t;
      fill_coords(&dc, cmd->l, cmd->t, w, h);
      fill_coords(&sc, cmd->sx, cmd->sy, w, h);
      PHYSDEV sdev = (cmd->flags & KWFEX_KDF2_FLAG_SELF_COPY) ? &g_dst_pdev.dev : &g_src_pdev.dev;
      ok = dibdrv_StretchBlt(&g_dst_pdev.dev, &dc, sdev, &sc, cmd->rop ? cmd->rop : SRCCOPY);
      break;
    }
    case KWFEX_KDF2_OP_STRETCHBLT: {
      if (!src_va || cmd->l >= cmd->r || cmd->t >= cmd->b) return KWFEX_DIB_ST_EINVAL;
      int dw = cmd->r - cmd->l, dh = cmd->b - cmd->t;
      int sw = cmd->sw ? cmd->sw : dw, sh = cmd->sh ? cmd->sh : dh;
      fill_coords(&dc, cmd->l, cmd->t, dw, dh);
      fill_coords(&sc, cmd->sx, cmd->sy, sw, sh);
      ok = dibdrv_StretchBlt(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, cmd->rop ? cmd->rop : SRCCOPY);
      break;
    }
    case KWFEX_KDF2_OP_ALPHABLEND: {
      if (!src_va || cmd->l >= cmd->r || cmd->t >= cmd->b) return KWFEX_DIB_ST_EINVAL;
      int w = cmd->r - cmd->l, h = cmd->b - cmd->t;
      fill_coords(&dc, cmd->l, cmd->t, w, h);
      fill_coords(&sc, cmd->sx, cmd->sy, w, h);
      BLENDFUNCTION bf = { 0, 0, cmd->const_alpha, cmd->alpha_fmt };
      ok = dibdrv_AlphaBlend(&g_dst_pdev.dev, &dc, &g_src_pdev.dev, &sc, bf);
      break;
    }
    case KWFEX_KDF2_OP_RECTANGLE: {
      if (cmd->l >= cmd->r || cmd->t >= cmd->b) return KWFEX_DIB_ST_EINVAL;
      dibdrv_SelectPen(&g_dst_pdev.dev, COMP_PEN_HANDLE, NULL);
      dibdrv_SelectBrush(&g_dst_pdev.dev, COMP_BRUSH_HANDLE, NULL);
      ok = dibdrv_Rectangle(&g_dst_pdev.dev, cmd->l, cmd->t, cmd->r, cmd->b);
      break;
    }
    case KWFEX_KDF2_OP_LINETO: {
      dibdrv_SelectPen(&g_dst_pdev.dev, COMP_PEN_HANDLE, NULL);
      g_dst_attr.cur_pos.x = cmd->l;
      g_dst_attr.cur_pos.y = cmd->t;
      ok = dibdrv_LineTo(&g_dst_pdev.dev, cmd->r, cmd->b);
      break;
    }
    case KWFEX_KDF2_OP_POLYLINE: {
      if (cmd->aux0 < 2u || cmd->aux0 > KWFEX_KDF2_MAX_POLY_PTS || cmd->aux_va == 0u)
        return KWFEX_DIB_ST_EINVAL;
      POINT pts[KWFEX_KDF2_MAX_POLY_PTS];
      int32_t rc = comp_guest_read_bytes(cmd->aux_va, pts, cmd->aux0 * (uint32_t)sizeof(POINT));
      if (rc != 0) return rc;
      dibdrv_SelectPen(&g_dst_pdev.dev, COMP_PEN_HANDLE, NULL);
      for (uint32_t i = 0u; i + 1u < cmd->aux0; ++i) {
        g_dst_attr.cur_pos = pts[i];
        ok = ok && dibdrv_LineTo(&g_dst_pdev.dev, pts[i + 1u].x, pts[i + 1u].y);
        if (g_fault != 0 || !ok) break;
      }
      break;
    }
    case KWFEX_KDF2_OP_ELLIPSE: {
      if (cmd->l >= cmd->r || cmd->t >= cmd->b) return KWFEX_DIB_ST_EINVAL;
      dibdrv_SelectPen(&g_dst_pdev.dev, COMP_PEN_HANDLE, NULL);
      dibdrv_SelectBrush(&g_dst_pdev.dev, COMP_BRUSH_HANDLE, NULL);
      ok = dibdrv_Ellipse(&g_dst_pdev.dev, cmd->l, cmd->t, cmd->r, cmd->b);
      break;
    }
    case KWFEX_KDF2_OP_ROUNDRECT: {
      if (cmd->l >= cmd->r || cmd->t >= cmd->b) return KWFEX_DIB_ST_EINVAL;
      dibdrv_SelectPen(&g_dst_pdev.dev, COMP_PEN_HANDLE, NULL);
      dibdrv_SelectBrush(&g_dst_pdev.dev, COMP_BRUSH_HANDLE, NULL);
      ok = dibdrv_RoundRect(&g_dst_pdev.dev, cmd->l, cmd->t, cmd->r, cmd->b, (INT)cmd->aux0, (INT)cmd->aux1);
      break;
    }
    case KWFEX_KDF2_OP_POLYGON: {
      if (cmd->aux0 < 3u || cmd->aux0 > KWFEX_KDF2_MAX_POLY_PTS || cmd->aux_va == 0u)
        return KWFEX_DIB_ST_EINVAL;
      POINT pts[KWFEX_KDF2_MAX_POLY_PTS];
      int32_t rc = comp_guest_read_bytes(cmd->aux_va, pts, cmd->aux0 * (uint32_t)sizeof(POINT));
      if (rc != 0) return rc;
      g_dst_attr.poly_fill_mode = (cmd->aux1 == ALTERNATE) ? ALTERNATE : WINDING;
      dibdrv_SelectPen(&g_dst_pdev.dev, COMP_PEN_HANDLE, NULL);
      dibdrv_SelectBrush(&g_dst_pdev.dev, COMP_BRUSH_HANDLE, NULL);
      INT count = (INT)cmd->aux0;
      ok = dibdrv_PolyPolygon(&g_dst_pdev.dev, pts, &count, 1u);
      break;
    }
    case KWFEX_KDF2_OP_ARC: {
      if (cmd->l >= cmd->r || cmd->t >= cmd->b) return KWFEX_DIB_ST_EINVAL;
      g_dst_attr.arc_direction = AD_COUNTERCLOCKWISE;
      dibdrv_SelectPen(&g_dst_pdev.dev, COMP_PEN_HANDLE, NULL);
      ok = dibdrv_Arc(&g_dst_pdev.dev, cmd->l, cmd->t, cmd->r, cmd->b,
                      cmd->sx, cmd->sy, cmd->sw, cmd->sh);
      break;
    }
    case KWFEX_KDF2_OP_CHORD: {
      if (cmd->l >= cmd->r || cmd->t >= cmd->b) return KWFEX_DIB_ST_EINVAL;
      g_dst_attr.arc_direction = AD_COUNTERCLOCKWISE;
      dibdrv_SelectPen(&g_dst_pdev.dev, COMP_PEN_HANDLE, NULL);
      dibdrv_SelectBrush(&g_dst_pdev.dev, COMP_BRUSH_HANDLE, NULL);
      ok = dibdrv_Chord(&g_dst_pdev.dev, cmd->l, cmd->t, cmd->r, cmd->b,
                        cmd->sx, cmd->sy, cmd->sw, cmd->sh);
      break;
    }
    case KWFEX_KDF2_OP_POLYPOLYLINE: {
      uint32_t npts = cmd->aux0, npoly = cmd->aux1;
      if (npts < 2u || npts > KWFEX_KDF2_MAX_POLY_PTS || npoly == 0u || npoly > 16u || cmd->aux_va == 0u)
        return KWFEX_DIB_ST_EINVAL;
      uint32_t pts_bytes = npts * (uint32_t)sizeof(POINT);
      uint32_t cnt_bytes = npoly * (uint32_t)sizeof(DWORD);
      if (cmd->aux_bytes < pts_bytes + cnt_bytes) return KWFEX_DIB_ST_EINVAL;
      POINT pts[KWFEX_KDF2_MAX_POLY_PTS];
      DWORD counts[16];
      int32_t rc = comp_guest_read_bytes(cmd->aux_va, pts, pts_bytes);
      if (rc != 0) return rc;
      rc = comp_guest_read_bytes(cmd->aux_va + pts_bytes, counts, cnt_bytes);
      if (rc != 0) return rc;
      uint32_t sum = 0u;
      for (uint32_t i = 0u; i < npoly; ++i) {
        if (counts[i] < 2u || counts[i] > npts - sum) return KWFEX_DIB_ST_EINVAL;
        sum += counts[i];
      }
      if (sum != npts) return KWFEX_DIB_ST_EINVAL;
      dibdrv_SelectPen(&g_dst_pdev.dev, COMP_PEN_HANDLE, NULL);
      ok = dibdrv_PolyPolyline(&g_dst_pdev.dev, pts, counts, npoly);
      break;
    }
    case KWFEX_KDF2_OP_PIE: {
      if (cmd->l >= cmd->r || cmd->t >= cmd->b) return KWFEX_DIB_ST_EINVAL;
      g_dst_attr.arc_direction = AD_COUNTERCLOCKWISE;
      dibdrv_SelectPen(&g_dst_pdev.dev, COMP_PEN_HANDLE, NULL);
      dibdrv_SelectBrush(&g_dst_pdev.dev, COMP_BRUSH_HANDLE, NULL);
      ok = dibdrv_Pie(&g_dst_pdev.dev, cmd->l, cmd->t, cmd->r, cmd->b,
                      cmd->sx, cmd->sy, cmd->sw, cmd->sh);
      break;
    }
    case KWFEX_KDF2_OP_GRADIENT_FILL: {
      uint32_t nvert = cmd->aux0, ngrad = cmd->aux1;
      if (nvert < 2u || nvert > 16u || ngrad == 0u || ngrad > 8u || cmd->aux_va == 0u)
        return KWFEX_DIB_ST_EINVAL;
      if (cmd->rop != GRADIENT_FILL_RECT_H && cmd->rop != GRADIENT_FILL_RECT_V)
        return KWFEX_DIB_ST_EINVAL;
      uint32_t v_bytes = nvert * (uint32_t)sizeof(TRIVERTEX);
      uint32_t g_bytes = ngrad * (uint32_t)sizeof(GRADIENT_RECT);
      if (cmd->aux_bytes < v_bytes + g_bytes) return KWFEX_DIB_ST_EINVAL;
      TRIVERTEX verts[16];
      GRADIENT_RECT rects[8];
      int32_t rc = comp_guest_read_bytes(cmd->aux_va, verts, v_bytes);
      if (rc != 0) return rc;
      rc = comp_guest_read_bytes(cmd->aux_va + v_bytes, rects, g_bytes);
      if (rc != 0) return rc;
      for (uint32_t i = 0u; i < ngrad; ++i) {
        if (rects[i].UpperLeft >= nvert || rects[i].LowerRight >= nvert)
          return KWFEX_DIB_ST_EINVAL;
      }
      ok = dibdrv_GradientFill(&g_dst_pdev.dev, verts, nvert, rects, ngrad, cmd->rop);
      break;
    }
    case KWFEX_KDF2_OP_GLYPH_ALPHA8: {
      uint32_t gw = cmd->aux0, gh = cmd->aux1;
      if (gw == 0u || gh == 0u || gw > 64u || gh > 64u || gw * gh > 1024u || cmd->aux_va == 0u)
        return KWFEX_DIB_ST_EINVAL;
      uint32_t mbytes = gw * gh;
      if (cmd->aux_bytes < mbytes) return KWFEX_DIB_ST_EINVAL;
      static BYTE gmask[1024];
      int32_t rc = comp_guest_read_bytes(cmd->aux_va, gmask, mbytes);
      if (rc != 0) return rc;
      dib_info glyph;
      memset(&glyph, 0, sizeof(glyph));
      glyph.width = (int)gw; glyph.height = (int)gh; glyph.stride = (int)gw;
      glyph.bit_count = 8; glyph.bits.ptr = gmask;
      glyph.rect.right = (int)gw; glyph.rect.bottom = (int)gh;
      struct intensity_range ranges[17];
      for (int i = 0; i <= 16; ++i) {
        BYTE lo = (BYTE)((i * 255) / 16);
        BYTE hi = (BYTE)(lo < 240 ? lo + 15 : 255);
        ranges[i].r_min = ranges[i].g_min = ranges[i].b_min = lo;
        ranges[i].r_max = ranges[i].g_max = ranges[i].b_max = hi;
      }
      RECT grc = { cmd->l, cmd->t, cmd->l + (int)gw, cmd->t + (int)gh };
      POINT org = { 0, 0 };
      DWORD text_px = ((cmd->pen_colorref & 0xffu) << 16) |
                      (cmd->pen_colorref & 0xff00u) |
                      ((cmd->pen_colorref >> 16) & 0xffu);
      g_dst_pdev.dib.funcs->draw_glyph(&g_dst_pdev.dib, &grc, &glyph, &org, text_px, ranges);
      ok = (g_fault == 0);
      break;
    }
    case KWFEX_KDF2_OP_GLYPH_LCD: {
      uint32_t gw = cmd->aux0, gh = cmd->aux1;
      if (gw == 0u || gh == 0u || gw > 64u || gh > 64u || gw * gh > 1024u || cmd->aux_va == 0u)
        return KWFEX_DIB_ST_EINVAL;
      uint32_t mbytes = gw * gh * 4u;
      if (cmd->aux_bytes < mbytes) return KWFEX_DIB_ST_EINVAL;
      static DWORD lmask[1024];
      int32_t rc = comp_guest_read_bytes(cmd->aux_va, lmask, mbytes);
      if (rc != 0) return rc;
      dib_info glyph;
      memset(&glyph, 0, sizeof(glyph));
      glyph.width = (int)gw; glyph.height = (int)gh; glyph.stride = (int)(gw * 4u);
      glyph.bit_count = 32; glyph.bits.ptr = lmask;
      glyph.rect.right = (int)gw; glyph.rect.bottom = (int)gh;
      RECT grc = { cmd->l, cmd->t, cmd->l + (int)gw, cmd->t + (int)gh };
      POINT org = { 0, 0 };
      DWORD text_px = ((cmd->pen_colorref & 0xffu) << 16) |
                      (cmd->pen_colorref & 0xff00u) |
                      ((cmd->pen_colorref >> 16) & 0xffu);
      const struct font_gamma_ramp *use_ramp = NULL;
      static struct font_gamma_ramp s_gamma_ramp;
      static int s_gamma_init;
      if (cmd->rop == 1u) {
        if (!s_gamma_init) {
          s_gamma_ramp.gamma = 1800u;
          for (int i = 0; i < 256; ++i) {
            /* Deterministic integer gamma-like LUT (zero libm FP drift). */
            uint32_t enc = (uint32_t)((i * i + 127) / 255);
            uint32_t dec = (uint32_t)(i + ((255 - i) * i) / 510);
            s_gamma_ramp.encode[i] = (BYTE)(enc > 255u ? 255u : enc);
            s_gamma_ramp.decode[i] = (BYTE)(dec > 255u ? 255u : dec);
          }
          s_gamma_init = 1;
        }
        use_ramp = &s_gamma_ramp;
      }
      g_dst_pdev.dib.funcs->draw_subpixel_glyph(&g_dst_pdev.dib, &grc, &glyph, &org, text_px, use_ramp);
      ok = (g_fault == 0);
      break;
    }
    case KWFEX_KDF2_OP_NON32_BATCH: {
      extern const primitive_funcs funcs_8;
      extern const primitive_funcs funcs_1;
      uint32_t bpp = cmd->aux0;
      if (bpp != 1u && bpp != 8u && bpp != 15u && bpp != 16u && bpp != 24u)
        return KWFEX_DIB_ST_EINVAL;
      const int W = 64, H = 64;
      const uint32_t dst32_bytes = (uint32_t)(W * H * 4);
      uint64_t dst_va = cmd->dst_va ? cmd->dst_va : hdr->dst_va;
      uint64_t src_va = cmd->src_va ? cmd->src_va : hdr->src_va;
      if (dst_va == 0u || src_va == 0u) return KWFEX_DIB_ST_EINVAL;
      static BYTE s_n32_dst[192 * 64];
      static BYTE s_n32_src[192 * 64];
      static BYTE s_n32_conv32[64 * 64 * 4];
      static DWORD s_pal[256];

      if (bpp == 1u || bpp == 8u) {
        const int stride = (bpp == 1u) ? (W / 8) : W; /* 8 B (1bpp) or 64 B (8bpp), both 4B-aligned */
        const uint32_t raw_bytes = (uint32_t)(stride * H);
#if KWFEX_COMP_WASM64
        /* Atomic full-surface write preflight (inline DTLB first, 0 JS calls when warm). */
        uint32_t pos = 0u;
        while (pos < dst32_bytes) {
          uint64_t tmp_off = 0u;
          int32_t got = kwfex_mem1_page_slice_write_span(dst_va + pos, (int32_t)(dst32_bytes - pos), (uint32_t)(uintptr_t)&tmp_off);
          if (got < 0) return got;
          if (got == 0) return KWFEX_DIB_ST_UNMAPPED;
          pos += (uint32_t)got;
        }
        int32_t rdc = comp_guest_read_bytes(src_va, s_n32_src, raw_bytes);
        if (rdc != 0) return rdc;
#else
        memcpy(s_n32_src, (const void *)(uintptr_t)src_va, raw_bytes);
#endif
        memset(s_n32_dst, 0, raw_bytes);
        if (bpp == 1u) {
          s_pal[0] = 0x00102030u;
          s_pal[1] = 0x00ffe088u;
        } else {
          for (uint32_t i = 0u; i < 256u; ++i) {
            uint32_t r = (i * 5u) & 0xffu, g = (i * 3u) & 0xffu, b = (255u - i) & 0xffu;
            s_pal[i] = (r << 16) | (g << 8) | b;
          }
        }
        const primitive_funcs *pf = (bpp == 1u) ? &funcs_1 : &funcs_8;
        dib_info d_dib, s_dib, d32;
        memset(&d_dib, 0, sizeof(d_dib));
        memset(&s_dib, 0, sizeof(s_dib));
        memset(&d32, 0, sizeof(d32));
        d_dib.width = s_dib.width = d32.width = W;
        d_dib.height = s_dib.height = d32.height = H;
        d_dib.stride = s_dib.stride = stride;
        d_dib.bit_count = s_dib.bit_count = bpp;
        d_dib.compression = s_dib.compression = BI_RGB;
        d_dib.rect.right = s_dib.rect.right = d32.rect.right = W;
        d_dib.rect.bottom = s_dib.rect.bottom = d32.rect.bottom = H;
        d_dib.color_table = s_dib.color_table = (const RGBQUAD *)s_pal;
        d_dib.color_table_size = s_dib.color_table_size = (bpp == 1u) ? 2u : 256u;
        d_dib.bits.ptr = s_n32_dst; d_dib.funcs = pf;
        s_dib.bits.ptr = s_n32_src; s_dib.funcs = pf;
        /* 1. solid_rects (background + accent) */
        RECT rbg = { 0, 0, W, H }, racc = { 6, 6, 40, 34 };
        DWORD bg_px = (bpp == 1u) ? 0u : 24u;
        DWORD acc_px = (bpp == 1u) ? 1u : 197u;
        pf->solid_rects(&d_dib, 1, &rbg, 0u, bg_px);
        pf->solid_rects(&d_dib, 1, &racc, 0u, acc_px);
        /* 2. copy_rect (disjoint src -> dst) */
        RECT rcp = { 24, 18, 58, 56 };
        POINT cp_org = { 4, 4 };
        pf->copy_rect(&d_dib, &rcp, &s_dib, &cp_org, R2_COPYPEN, 0);
        /* 3. convert_to indexed/mono -> 32bpp BGRA via verbatim funcs_8888.convert_to */
        d32.stride = W * 4;
        d32.bit_count = 32;
        d32.compression = BI_RGB;
        d32.red_mask = 0x00ff0000u; d32.green_mask = 0x0000ff00u; d32.blue_mask = 0x000000ffu;
        d32.red_shift = 16; d32.green_shift = 8; d32.blue_shift = 0;
        d32.red_len = 8; d32.green_len = 8; d32.blue_len = 8;
        d32.bits.ptr = s_n32_conv32;
        d32.funcs = &funcs_8888;
        RECT full_rc = { 0, 0, W, H };
        funcs_8888.convert_to(&d32, &d_dib, &full_rc, FALSE);
#if KWFEX_COMP_WASM64
        int32_t wrc = comp_guest_write_bytes(dst_va, s_n32_conv32, dst32_bytes);
        if (wrc != 0) return wrc;
#else
        memcpy((void *)(uintptr_t)dst_va, s_n32_conv32, dst32_bytes);
#endif
        g_mem0_pixel_ops += 3u;
        ok = TRUE;
        break;
      }

      const int is_16like = (bpp == 15u || bpp == 16u);
      const int bpp_bytes = is_16like ? 2 : 3;
      const int stride = W * bpp_bytes; /* 128 B (15/16bpp) or 192 B (24bpp), both 4B-aligned */
      const uint32_t surf_bytes = (uint32_t)(stride * H);
#if KWFEX_COMP_WASM64
      /* Atomic full-surface write preflight (inline DTLB first, 0 JS calls when warm). */
      uint32_t pos = 0u;
      while (pos < surf_bytes) {
        uint64_t tmp_off = 0u;
        int32_t got = kwfex_mem1_page_slice_write_span(dst_va + pos, (int32_t)(surf_bytes - pos), (uint32_t)(uintptr_t)&tmp_off);
        if (got < 0) return got;
        if (got == 0) return KWFEX_DIB_ST_UNMAPPED;
        pos += (uint32_t)got;
      }
      int32_t rdc = comp_guest_read_bytes(src_va, s_n32_src, surf_bytes);
      if (rdc != 0) return rdc;
      rdc = comp_guest_read_bytes(dst_va, s_n32_dst, surf_bytes);
      if (rdc != 0) return rdc;
#else
      memcpy(s_n32_src, (const void *)(uintptr_t)src_va, surf_bytes);
      memcpy(s_n32_dst, (const void *)(uintptr_t)dst_va, surf_bytes);
#endif
      const primitive_funcs *pf = (bpp == 15u) ? &funcs_555 : ((bpp == 16u) ? &funcs_16 : &funcs_24);
      dib_info d_dib, s_dib;
      memset(&d_dib, 0, sizeof(d_dib));
      memset(&s_dib, 0, sizeof(s_dib));
      d_dib.width = s_dib.width = W;
      d_dib.height = s_dib.height = H;
      d_dib.stride = s_dib.stride = stride;
      d_dib.bit_count = s_dib.bit_count = is_16like ? 16u : 24u;
      d_dib.compression = s_dib.compression = (bpp == 16u) ? BI_BITFIELDS : BI_RGB;
      d_dib.rect.right = s_dib.rect.right = W;
      d_dib.rect.bottom = s_dib.rect.bottom = H;
      if (bpp == 15u) {
        d_dib.red_mask   = s_dib.red_mask   = 0x7c00u;
        d_dib.green_mask = s_dib.green_mask = 0x03e0u;
        d_dib.blue_mask  = s_dib.blue_mask  = 0x001fu;
        d_dib.red_shift = s_dib.red_shift = 10;
        d_dib.green_shift = s_dib.green_shift = 5;
        d_dib.blue_shift = s_dib.blue_shift = 0;
        d_dib.red_len = s_dib.red_len = 5;
        d_dib.green_len = s_dib.green_len = 5;
        d_dib.blue_len = s_dib.blue_len = 5;
      } else if (bpp == 16u) {
        d_dib.red_mask   = s_dib.red_mask   = 0xf800u;
        d_dib.green_mask = s_dib.green_mask = 0x07e0u;
        d_dib.blue_mask  = s_dib.blue_mask  = 0x001fu;
        d_dib.red_shift = s_dib.red_shift = 11;
        d_dib.green_shift = s_dib.green_shift = 5;
        d_dib.blue_shift = s_dib.blue_shift = 0;
        d_dib.red_len = s_dib.red_len = 5;
        d_dib.green_len = s_dib.green_len = 6;
        d_dib.blue_len = s_dib.blue_len = 5;
      } else {
        d_dib.red_mask   = s_dib.red_mask   = 0x00ff0000u;
        d_dib.green_mask = s_dib.green_mask = 0x0000ff00u;
        d_dib.blue_mask  = s_dib.blue_mask  = 0x000000ffu;
        d_dib.red_shift = s_dib.red_shift = 16;
        d_dib.green_shift = s_dib.green_shift = 8;
        d_dib.blue_shift = s_dib.blue_shift = 0;
        d_dib.red_len = s_dib.red_len = 8;
        d_dib.green_len = s_dib.green_len = 8;
        d_dib.blue_len = s_dib.blue_len = 8;
      }
      d_dib.bits.ptr = s_n32_dst; d_dib.funcs = pf;
      s_dib.bits.ptr = s_n32_src; s_dib.funcs = pf;
      /* 1. solid_rects (background + accent) */
      RECT rbg = { 0, 0, W, H }, racc = { 4, 4, 36, 28 };
      DWORD bg_px = (bpp == 15u) ? 0x0c87u : ((bpp == 16u) ? 0x18e7u : 0x00182444u);
      DWORD acc_px = (bpp == 15u) ? 0x7504u : ((bpp == 16u) ? 0xfa20u : 0x00ee8822u);
      pf->solid_rects(&d_dib, 1, &rbg, 0u, bg_px);
      pf->solid_rects(&d_dib, 1, &racc, 0u, acc_px);
      /* 2. copy_rect (disjoint src -> dst) */
      RECT rcp = { 28, 6, 60, 34 };
      POINT cp_org = { 4, 4 };
      pf->copy_rect(&d_dib, &rcp, &s_dib, &cp_org, R2_COPYPEN, 0);
      /* 3. blend_rects (constant alpha = 180) */
      RECT rbl = { 8, 22, 48, 54 };
      POINT bl_org = { 2, 2 };
      BLENDFUNCTION bf = { AC_SRC_OVER, 0, 180, 0 };
      pf->blend_rects(&d_dib, 1, &rbl, &s_dib, &bl_org, bf);
      /* 4. stretch_row (16 -> 40 across 20 rows) */
      struct stretch_params sp;
      sp.err_start = 40 - 2 * 16;
      sp.err_add_1 = 2 * 16 - 2 * 40;
      sp.err_add_2 = 2 * 16;
      sp.length = 40u;
      sp.dst_inc = 1;
      sp.src_inc = 1;
      for (int y = 0; y < 20; ++y) {
        POINT ds = { 12, 38 + y };
        POINT ss = { 4, (y * 16) / 20 };
        pf->stretch_row(&d_dib, &ds, &s_dib, &ss, &sp, COLORONCOLOR, FALSE);
      }
#if KWFEX_COMP_WASM64
      int32_t wrc = comp_guest_write_bytes(dst_va, s_n32_dst, surf_bytes);
      if (wrc != 0) return wrc;
#else
      memcpy((void *)(uintptr_t)dst_va, s_n32_dst, surf_bytes);
#endif
      g_mem0_pixel_ops += 4u;
      ok = TRUE;
      break;
    }
    case KWFEX_KDF2_OP_EXTFLOODFILL: {
      g_logbrush.lbStyle = BS_SOLID;
      g_logbrush.lbColor = cmd->pen_colorref; /* fill color */
      g_logbrush.lbHatch = 0;
      dibdrv_SelectBrush(&g_dst_pdev.dev, COMP_BRUSH_HANDLE, NULL);
      ok = dibdrv_ExtFloodFill(&g_dst_pdev.dev, cmd->l, cmd->t, cmd->brush_colorref, cmd->rop);
      break;
    }
    default:
      return KWFEX_DIB_ST_EINVAL;
  }
  if (g_fault != 0) return g_fault;
  return ok ? 0 : -(100 + (int32_t)cmd->op);
}

/* ============================================================================
 * 6. Public Exported Component API (KDF2 Batch + Staging Buffers)
 * ============================================================================ */
static _Alignas(16) kwfex_kdf2_batch_hdr_v1 g_kdf2_hdr;
static _Alignas(16) kwfex_kdf2_cmd_v1       g_kdf2_cmds[KWFEX_KDF2_MAX_BATCH_CMDS];
static _Alignas(16) kwfex_kdf2_result_v1    g_kdf2_res;

__attribute__((visibility("default"))) kwfex_kdf2_batch_hdr_v1 *kwfex_comp_kdf2_hdr_ptr(void) { return &g_kdf2_hdr; }
__attribute__((visibility("default"))) kwfex_kdf2_cmd_v1       *kwfex_comp_kdf2_cmds_ptr(void) { return g_kdf2_cmds; }
__attribute__((visibility("default"))) kwfex_kdf2_result_v1    *kwfex_comp_kdf2_result_ptr(void) { return &g_kdf2_res; }
__attribute__((visibility("default"))) const struct gdi_dc_funcs *kwfex_comp_driver_ptr(void) { return &dib_driver; }
__attribute__((visibility("default"))) uint32_t kwfex_comp_in_module_kpf1_calls(void) { return g_in_module_kpf1_calls; }
__attribute__((visibility("default"))) uint32_t kwfex_comp_mem0_pixel_ops(void) { return g_mem0_pixel_ops; }
__attribute__((visibility("default"))) uint32_t kwfex_comp_clip_dedup_hits(void) { return g_clip_dedup_hits; }
__attribute__((visibility("default"))) void     kwfex_comp_clip_dedup_reset(void) { g_clip_dedup_hits = 0u; }

__attribute__((visibility("default")))
void kwfex_comp_reset_state(void) {
  /* Stage AL (#8930): preserve bound inline DTLB even when g_gen_mode == 0
   * (live C2 kernel uses bind_dtlb_v2 and owns invalidation explicitly). */
  if (!kwfex_mem1_is_dtlb_bound()) kwfex_mem1_cache_reset();
  g_fault = 0;
  g_in_module_kpf1_calls = 0u;
  g_mem0_pixel_ops = 0u;
  g_clip_count = 0u;
  g_pat_w = g_pat_h = 0u;
  for (uint32_t i = 0u; i < g_rgns_high_water; ++i) g_rgns[i].used = 0;
  g_rgns_high_water = 0u;
#if KWFEX_COMP_WASM64
  g_comp_heap_off = 0u;
#endif
  memset(&g_kdf2_res, 0, sizeof(g_kdf2_res));
}

__attribute__((visibility("default")))
int32_t kwfex_comp_kdf2_dispatch(void) {
  memset(&g_kdf2_res, 0, sizeof(g_kdf2_res));
  for (uint32_t i = 0u; i < g_rgns_high_water; ++i) g_rgns[i].used = 0;
  g_rgns_high_water = 0u;
#if KWFEX_COMP_WASM64
  g_comp_heap_off = 0u;
#endif
  if (g_kdf2_hdr.magic != KWFEX_KDF2_MAGIC || g_kdf2_hdr.version != KWFEX_KDF2_VERSION ||
      g_kdf2_hdr.cmd_count == 0u || g_kdf2_hdr.cmd_count > KWFEX_KDF2_MAX_BATCH_CMDS) {
    g_kdf2_res.status = KWFEX_DIB_ST_EINVAL;
    return KWFEX_DIB_ST_EINVAL;
  }
  /* Stage AL (#8930): preserve bound inline DTLB even when g_gen_mode == 0. */
  if (!kwfex_mem1_is_dtlb_bound()) kwfex_mem1_cache_reset();
  g_rect_scratch_va = g_kdf2_hdr.rect_scratch_va;
  g_rect_scratch_cap = g_rect_scratch_va ? 4096u : 0u;
  g_in_module_kpf1_calls = 0u;
  g_mem0_pixel_ops = 0u;
  for (uint32_t i = 0u; i < g_kdf2_hdr.cmd_count; ++i) {
    int32_t rc = comp_exec_one_cmd(&g_kdf2_hdr, &g_kdf2_cmds[i]);
    if (rc != 0) {
      g_kdf2_res.status = rc;
      g_kdf2_res.fault_cmd_index = i;
      g_kdf2_res.cmds_completed = i;
      g_kdf2_res.in_module_kpf1_calls = g_in_module_kpf1_calls;
      g_kdf2_res.mem0_pixel_ops = g_mem0_pixel_ops;
      return rc;
    }
    g_kdf2_res.cmds_completed = i + 1u;
  }
  g_kdf2_res.status = 0;
  g_kdf2_res.in_module_kpf1_calls = g_in_module_kpf1_calls;
  g_kdf2_res.mem0_pixel_ops = g_mem0_pixel_ops;
  return 0;
}

/* Native x86-64 oracle CLI driver: reads KDF2 request + dst/src buffers, executes, writes dst. */
#if !KWFEX_COMP_WASM64
#include <stdio.h>
int main(int argc, char **argv) {
  if (argc != 5) {
    fprintf(stderr, "usage: dibdrv_native_oracle <req.bin> <dst_in.bin> <src_in.bin> <dst_out.bin>\n");
    return 2;
  }
  FILE *fr = fopen(argv[1], "rb"), *fd = fopen(argv[2], "rb"), *fs = fopen(argv[3], "rb");
  if (!fr || !fd || !fs) return 3;
  uint8_t dst_buf[64 * 64 * 4], src_buf[64 * 64 * 4], aux_buf[4096];
  memset(dst_buf, 0, sizeof(dst_buf));
  memset(src_buf, 0, sizeof(src_buf));
  memset(aux_buf, 0, sizeof(aux_buf));
  if (fread(&g_kdf2_hdr, 1, sizeof(g_kdf2_hdr), fr) != sizeof(g_kdf2_hdr)) return 4;
  if (g_kdf2_hdr.cmd_count > KWFEX_KDF2_MAX_BATCH_CMDS) return 5;
  if (fread(g_kdf2_cmds, sizeof(kwfex_kdf2_cmd_v1), g_kdf2_hdr.cmd_count, fr) != g_kdf2_hdr.cmd_count) return 6;
  uint32_t aux_len = 0u;
  if (fread(&aux_len, 4, 1, fr) == 1 && aux_len > 0u && aux_len <= sizeof(aux_buf)) {
    if (fread(aux_buf, 1, aux_len, fr) != aux_len) return 7;
  }
  fclose(fr);
  size_t dsz = fread(dst_buf, 1, sizeof(dst_buf), fd); fclose(fd);
  size_t ssz = fread(src_buf, 1, sizeof(src_buf), fs); (void)ssz; fclose(fs);

  g_kdf2_hdr.dst_va = (uint64_t)(uintptr_t)dst_buf;
  g_kdf2_hdr.src_va = (uint64_t)(uintptr_t)src_buf;
  g_kdf2_hdr.rect_scratch_va = 0u;
  for (uint32_t i = 0u; i < g_kdf2_hdr.cmd_count; ++i) {
    g_kdf2_cmds[i].dst_va = 0u;
    g_kdf2_cmds[i].src_va = 0u;
    if (g_kdf2_cmds[i].aux_va != 0u)
      g_kdf2_cmds[i].aux_va = (uint64_t)(uintptr_t)aux_buf + (g_kdf2_cmds[i].aux_va & 0xfffu);
  }
  int32_t rc = kwfex_comp_kdf2_dispatch();
  if (rc != 0) {
    fprintf(stderr, "oracle dispatch failed: rc=%d cmd=%u\n", rc, g_kdf2_res.fault_cmd_index);
    return 8;
  }
  FILE *fo = fopen(argv[4], "wb");
  if (!fo) return 9;
  if (fwrite(dst_buf, 1, dsz, fo) != dsz) return 10;
  fclose(fo);
  return 0;
}
#endif

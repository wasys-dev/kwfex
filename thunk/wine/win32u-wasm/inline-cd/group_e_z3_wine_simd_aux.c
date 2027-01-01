/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Additive -msimd128 helper linked alongside scalar group_e_z3_wine_unit.c:
 * keeps Wine blend_8888 / blend_32 100% scalar-optimal (avoiding 140
 * extract_lane/replace_lane ops!) while giving:
 *   - kwfex_z3e_solid_32_v128              (16 B/iter v128.store)
 *   - kwfex_z3e_rop_copy_32_v128           (16 B/iter v128.load/op/store for ALL 16 GDI ROP2 ops!)
 *   - kwfex_z3e_rop_not_32_v128            (16 B/iter dst-only DSTINVERT!)
 *   - kwfex_z3e_blend_8888_v128            (4 px/iter exact Wine `|` carry)
 *   - kwfex_z3e_blend_32_v128              (4 px/iter RGB888/BGR888 + byte3==0)
 *   - kwfex_z3e_draw_subpixel_glyph_8888_v128 (4 px/iter ClearType RGB glyph mask)
 *   - kwfex_z3e_convert_{555,565}_to_8888_v128 (8 px/iter)
 *   - kwfex_z3e_convert_24_to_8888_v128    (4 px/iter i8x16.swizzle)
 *   - kwfex_z3e_convert_8888_to_24_v128    (4 px/iter i8x16.swizzle)
 *   - kwfex_z3e_convert_8888_to_565_v128   (8 px/iter u16x8.narrow)
 */
#include <stddef.h>
#include <stdint.h>
#include <wasm_simd128.h>

typedef uint8_t  BYTE;
typedef uint16_t WORD;
typedef uint32_t DWORD;
typedef struct { BYTE rgbBlue, rgbGreen, rgbRed, rgbReserved; } RGBQUAD;

#include "wine_dib_convert_subset.inc"

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t gva_preflight_read_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t gva_preflight_write_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_rw")))
extern int32_t gva_preflight_rect_rw(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src_va, int64_t src_stride,
    int32_t row_bytes, int32_t h);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_read")))
extern int32_t gva_preflight_rect_read(
    uint64_t src_va, int64_t src_stride,
    int32_t row_bytes, int32_t h);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_write")))
extern int32_t gva_preflight_rect_write(
    uint64_t dst_va, int64_t dst_stride,
    int32_t row_bytes, int32_t h);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_rw3")))
extern int32_t gva_preflight_rect_rw3(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src1_va, int64_t src1_stride,
    uint64_t src2_va, int64_t src2_stride,
    int32_t row_bytes_dst, int32_t row_bytes_src1,
    int32_t row_bytes_src2, int32_t h);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read")))
extern int32_t gva_ps_read(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write")))
extern int32_t gva_ps_write(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_rw")))
extern int32_t gva_ps_rw(uint64_t dst_va, uint64_t src_va, int32_t max_bytes, uint64_t *out_offs);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
extern int32_t gva_ps_write_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
extern int32_t gva_ps_read_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_rw_span")))
extern int32_t gva_ps_rw_span(uint64_t dst_va, uint64_t src_va, int32_t max_bytes, uint64_t *out_offs);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_rw3_span")))
extern int32_t gva_ps_rw3_span(uint64_t dst_va, uint64_t src1_va, uint64_t src2_va, int32_t max_bytes, uint64_t *out_offs);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_copy_overlap")))
extern int32_t gva_ps_copy_overlap(uint64_t dst_va, uint64_t src_va, int32_t max_bytes, uint64_t *out_offs);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u8")))
extern uint32_t back_load_u8(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u16")))
extern uint32_t back_load_u16(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u32")))
extern uint32_t back_load_u32(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u8")))
extern void back_store_u8(uint64_t off, uint32_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u16")))
extern void back_store_u16(uint64_t off, uint32_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u32")))
extern void back_store_u32(uint64_t off, uint32_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_v32")))
extern v128_t back_load_v32(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_v8x8_u")))
extern v128_t back_load_v8x8_u(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_v16x4_u")))
extern v128_t back_load_v16x4_u(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_v64")))
extern v128_t back_load_v64(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_v64")))
extern void back_store_v64(uint64_t off, v128_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_v128")))
extern v128_t back_load_v128(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_v128")))
extern void back_store_v128(uint64_t off, v128_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("copy")))
extern void back_copy_b2b(uint64_t dst_off, uint64_t src_off, int32_t len);

__attribute__((import_module("kwfex_backing_raw"), import_name("fill")))
extern void back_fill_b(uint64_t dst_off, int32_t byte_val, int32_t len);

#define R2_BLACK       1
#define R2_NOTMERGEPEN 2
#define R2_MASKNOTPEN  3
#define R2_NOTCOPYPEN  4
#define R2_MASKPENNOT  5
#define R2_NOT         6
#define R2_XORPEN      7
#define R2_NOTMASKPEN  8
#define R2_MASKPEN     9
#define R2_NOTXORPEN   10
#define R2_NOP         11
#define R2_MERGENOTPEN 12
#define R2_COPYPEN     13
#define R2_MERGEPENNOT 14
#define R2_MERGEPEN    15
#define R2_WHITE       16

static inline int32_t simd_preflight_w(uint64_t va0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (h > 0 && row_bytes > 0) {
    const int64_t s64 = (int64_t)stride;
    const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
    if (abs_s >= (int64_t)row_bytes && abs_s - (int64_t)row_bytes <= 4095) {
      const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
      const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
      if (s64 >= 0) return gva_preflight_write_span(va0, span);
      if (va0 >= off_total) return gva_preflight_write_span(va0 - off_total, span);
    }
  }
  return gva_preflight_rect_write(va0, (int64_t)stride, row_bytes, h);
}

static inline int32_t simd_preflight_r(uint64_t va0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (h > 0 && row_bytes > 0) {
    const int64_t s64 = (int64_t)stride;
    const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
    if (abs_s >= (int64_t)row_bytes && abs_s - (int64_t)row_bytes <= 4095) {
      const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
      const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
      if (s64 >= 0) return gva_preflight_read_span(va0, span);
      if (va0 >= off_total) return gva_preflight_read_span(va0 - off_total, span);
    }
  }
  return gva_preflight_rect_read(va0, (int64_t)stride, row_bytes, h);
}

/* Direct Wasm-internal 2D rect preflight entrypoints for zero-JS-overhead Z2/C1 callers.
 * Zero dummy writes, exact unmasked CODE_FLAG (-6), COW_RO (-5), unmapped (-1). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_preflight_rect_rw(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src_va, int64_t src_stride,
    int32_t row_bytes, int32_t h) {
  return gva_preflight_rect_rw(dst_va, dst_stride, src_va, src_stride, row_bytes, h);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_preflight_rect_write(
    uint64_t dst_va, int64_t dst_stride,
    int32_t row_bytes, int32_t h) {
  return gva_preflight_rect_write(dst_va, dst_stride, row_bytes, h);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_preflight_rect_read(
    uint64_t src_va, int64_t src_stride,
    int32_t row_bytes, int32_t h) {
  return gva_preflight_rect_read(src_va, src_stride, row_bytes, h);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_preflight_rect_rw3(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src1_va, int64_t src1_stride,
    uint64_t src2_va, int64_t src2_stride,
    int32_t row_bytes_dst, int32_t row_bytes_src1,
    int32_t row_bytes_src2, int32_t h) {
  return gva_preflight_rect_rw3(dst_va, dst_stride, src1_va, src1_stride, src2_va, src2_stride,
                                row_bytes_dst, row_bytes_src1, row_bytes_src2, h);
}

/* Pure stack-local batch-scoped O(1) direct-mapped 128-slot W + 128-slot R SoA span cache
 * (ZERO mutable globals!). Only w_cap/r_cap are zeroed on entry via v128.store (128 u64 = 64
 * v128 stores vs 768 scalar i64 stores!). Hash mixes bits [16..28] so 4 MiB-spaced buffers
 * NEVER collide. Wraparound-proof lookup: (va - base) < cap. */
enum { GVA_BSC_SLOTS = 128 };
typedef struct {
  uint64_t base[GVA_BSC_SLOTS];
  uint64_t off[GVA_BSC_SLOTS];
  uint32_t cap[GVA_BSC_SLOTS];
} gva_bsc_bank_t;

typedef struct {
  gva_bsc_bank_t w;
  gva_bsc_bank_t r;
} gva_batch_span_cache_t;

static inline void gva_bsc_init(gva_batch_span_cache_t *b) {
  const v128_t z = wasm_i32x4_splat(0);
  for (uint32_t i = 0u; i < GVA_BSC_SLOTS; i += 4u) {
    wasm_v128_store(&b->w.cap[i], z);
    wasm_v128_store(&b->r.cap[i], z);
  }
}

static inline uint32_t gva_bsc_idx(uint64_t va) {
  return (uint32_t)(((va >> 16) ^ ((va >> 22) * 23u)) & (GVA_BSC_SLOTS - 1));
}

static inline int32_t gva_bsc_lookup(const gva_bsc_bank_t *bk, uint64_t va, uint64_t *bva, uint64_t *cap, uint64_t *boff) {
  const uint32_t h = gva_bsc_idx(va);
  const uint32_t c = bk->cap[h];
  if (c != 0u && (va - bk->base[h]) < (uint64_t)c) {
    *bva = bk->base[h];
    *cap = (uint64_t)c;
    *boff = bk->off[h];
    return 1;
  }
  return 0;
}

static inline void gva_bsc_store_one(gva_bsc_bank_t *bk, uint32_t h, uint64_t va, uint64_t ulen, uint64_t back_off) {
  const uint32_t c32 = bk->cap[h];
  if (c32 != 0u) {
    const uint64_t c = (uint64_t)c32;
    const uint64_t bv = bk->base[h], bo = bk->off[h];
    const uint64_t d = va - bv;
    if (d < c && ulen <= c - d) return;
    /* Merge adjacent/overlapping spans sharing exact backing linear mapping! */
    const uint64_t old_end = bv + c, new_end = va + ulen;
    if (new_end >= va && old_end >= bv && va <= old_end && bv <= new_end) {
      const int same_lin = (va >= bv)
          ? (back_off >= bo && (back_off - bo) == (va - bv))
          : (bo >= back_off && (bo - back_off) == (bv - va));
      if (same_lin) {
        const uint64_t m_va = (va < bv) ? va : bv;
        const uint64_t m_bo = (va < bv) ? back_off : bo;
        const uint64_t m_end = (new_end > old_end) ? new_end : old_end;
        const uint64_t m_len = m_end - m_va;
        if (m_len <= UINT64_C(0xffffffff)) {
          bk->base[h] = m_va;
          bk->cap[h]  = (uint32_t)m_len;
          bk->off[h]  = m_bo;
          return;
        }
      }
    }
  }
  if (ulen > UINT64_C(0xffffffff)) return;
  bk->base[h] = va;
  bk->cap[h]  = (uint32_t)ulen;
  bk->off[h]  = back_off;
}

static inline void gva_bsc_insert(gva_bsc_bank_t *bk, uint64_t va, int32_t len, uint64_t back_off) {
  if (len <= 0) return;
  const uint64_t ulen = (uint64_t)(uint32_t)len;
  const uint32_t h0 = gva_bsc_idx(va);
  gva_bsc_store_one(bk, h0, va, ulen, back_off);
  const uint32_t h1 = gva_bsc_idx(va + ulen - 1u);
  if (h1 != h0) gva_bsc_store_one(bk, h1, va, ulen, back_off);
}

static inline int32_t gva_bsc_covers(const gva_bsc_bank_t *bk, uint64_t min_va, uint64_t span) {
  if (span == 0u) return 1;
  if (min_va + span < min_va) return 0;
  const uint64_t max_end = min_va + span;
  uint64_t cur = min_va;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (uint32_t steps = 0u; steps < 64u && cur < max_end; ++steps) {
    const uint32_t h = gva_bsc_idx(cur);
    const uint64_t c = (uint64_t)bk->cap[h];
    if (c == 0u) return 0;
    const uint64_t bv = bk->base[h];
    if ((cur - bv) >= c) return 0;
    cur = bv + c;
  }
  return (cur >= max_end);
}

static inline int32_t batch_preflight_w(
    gva_batch_span_cache_t *bsc, uint64_t va0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (bsc != NULL && h > 0 && row_bytes > 0) {
    const int64_t s64 = (int64_t)stride;
    const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
    if (abs_s >= (int64_t)row_bytes && abs_s - (int64_t)row_bytes <= 4095) {
      const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
      const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
      if (s64 >= 0 && gva_bsc_covers(&bsc->w, va0, span)) return 0;
      if (s64 < 0 && va0 >= off_total && gva_bsc_covers(&bsc->w, va0 - off_total, span)) return 0;
    }
  }
  return simd_preflight_w(va0, row_bytes, h, stride);
}

static inline int32_t batch_preflight_r(
    gva_batch_span_cache_t *bsc, uint64_t va0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (bsc != NULL && h > 0 && row_bytes > 0) {
    const int64_t s64 = (int64_t)stride;
    const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
    if (abs_s >= (int64_t)row_bytes && abs_s - (int64_t)row_bytes <= 4095) {
      const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
      const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
      if (s64 >= 0 && gva_bsc_covers(&bsc->r, va0, span)) return 0;
      if (s64 < 0 && va0 >= off_total && gva_bsc_covers(&bsc->r, va0 - off_total, span)) return 0;
    }
  }
  return simd_preflight_r(va0, row_bytes, h, stride);
}

/* Pure Wasm-local 1D/2D contiguous 16-page span cache (ZERO mutable globals!).
 * Discarded on function return so SMC/mprotect/COW safety is 100% preserved.
 * Supports BOTH positive (top-down) and negative (bottom-up) strides! */
typedef struct {
  uint64_t base_va;
  uint64_t end_va;
  uint64_t back_off;
  uint64_t min_va;
  uint64_t max_end;
  int32_t  rev;
  int32_t  contig_ok;
  gva_batch_span_cache_t *bsc;
} gva_span_cache_t;

static inline void gva_sc_init_bsc(
    gva_span_cache_t *c, uint64_t row0_va, int32_t row_bytes, int32_t h, int32_t stride,
    gva_batch_span_cache_t *bsc) {
  const int64_t last_off = (int64_t)(h - 1) * (int64_t)stride;
  c->base_va = 0u;
  c->end_va = 0u;
  c->back_off = 0u;
  c->contig_ok = 1;
  c->bsc = bsc;
  if (stride >= 0) {
    c->min_va = row0_va;
    c->max_end = row0_va + (uint64_t)last_off + (uint64_t)(uint32_t)row_bytes;
    c->rev = 0;
  } else {
    c->min_va = row0_va - (uint64_t)(-last_off);
    c->max_end = row0_va + (uint64_t)(uint32_t)row_bytes;
    c->rev = 1;
  }
}

static inline void gva_sc_init(
    gva_span_cache_t *c, uint64_t row0_va, int32_t row_bytes, int32_t h, int32_t stride) {
  gva_sc_init_bsc(c, row0_va, row_bytes, h, stride, NULL);
}

static inline int32_t gva_sc_fetch(
    gva_span_cache_t *c, uint64_t va, int32_t max_bytes, uint64_t *out_off, int32_t is_write) {
  if (c->end_va > c->base_va && (va - c->base_va) < (c->end_va - c->base_va)) {
    const uint64_t delta = va - c->base_va;
    const uint64_t avail = (c->end_va - c->base_va) - delta;
    *out_off = c->back_off + delta;
    return (avail >= (uint64_t)(uint32_t)max_bytes) ? max_bytes : (int32_t)avail;
  }
  if (c->bsc != NULL) {
    uint64_t bv = 0u, cap = 0u, bo = 0u;
    if (gva_bsc_lookup(is_write ? &c->bsc->w : &c->bsc->r, va, &bv, &cap, &bo)) {
      const uint64_t delta = va - bv;
      const uint64_t avail = cap - delta;
      c->base_va = bv;
      c->end_va = bv + cap;
      c->back_off = bo;
      *out_off = bo + delta;
      return (avail >= (uint64_t)(uint32_t)max_bytes) ? max_bytes : (int32_t)avail;
    }
  }
  uint64_t fetch_va = va;
  if (c->rev && va > c->min_va && max_bytes < 65536) {
    if (c->contig_ok) {
      const uint64_t end_va = va + (uint64_t)(uint32_t)max_bytes;
      const uint64_t end_page = (end_va + UINT64_C(4095)) & ~UINT64_C(4095);
      if (end_page > UINT64_C(65536)) {
        const uint64_t win_start = end_page - UINT64_C(65536);
        fetch_va = (win_start > c->min_va) ? win_start : c->min_va;
        if (fetch_va > va) fetch_va = va;
      }
    } else {
      const uint64_t page_start = va & ~UINT64_C(4095);
      fetch_va = (page_start > c->min_va) ? page_start : c->min_va;
    }
  } else if (c->bsc != NULL && !c->rev) {
    /* Inside dispatch_batch_v2, align to 4 KiB page and pull up to 16 contiguous TLB-valid
     * pages so bursts of small glyphs/rects populate shared atlas & framebuffer spans once! */
    fetch_va = va & ~UINT64_C(4095);
  }
  uint64_t req64 = (c->bsc != NULL && !c->rev)
      ? UINT64_C(65536)
      : ((c->max_end > fetch_va) ? (c->max_end - fetch_va) : (uint64_t)(uint32_t)max_bytes);
  if (req64 > UINT64_C(65536)) req64 = UINT64_C(65536);
  const uint64_t need = (va - fetch_va) + (uint64_t)(uint32_t)max_bytes;
  if (req64 < need) req64 = need;
  if (req64 > UINT64_C(65536)) { fetch_va = va; req64 = (uint64_t)(uint32_t)max_bytes; }
  uint64_t foff = 0;
  int32_t n = is_write
      ? gva_ps_write_span(fetch_va, (int32_t)req64, &foff)
      : gva_ps_read_span(fetch_va, (int32_t)req64, &foff);
  if (n > 0 && fetch_va + (uint64_t)(uint32_t)n > va) {
    c->base_va = fetch_va;
    c->end_va = fetch_va + (uint64_t)(uint32_t)n;
    c->back_off = foff;
    if (c->bsc != NULL) gva_bsc_insert(is_write ? &c->bsc->w : &c->bsc->r, fetch_va, n, foff);
    const uint64_t avail = c->end_va - va;
    *out_off = foff + (va - fetch_va);
    return (avail >= (uint64_t)(uint32_t)max_bytes) ? max_bytes : (int32_t)avail;
  }
  if (fetch_va != va) {
    /* Fragmented non-contiguous PFNs: lock backward anchor to va's own 4 KiB page start! */
    if (c->rev) c->contig_ok = 0;
    const uint64_t ps = va & ~UINT64_C(4095);
    const uint64_t pfv = (ps > c->min_va) ? ps : c->min_va;
    const uint64_t prq = (va - pfv) + (uint64_t)(uint32_t)max_bytes;
    n = is_write
        ? gva_ps_write_span(pfv, (int32_t)(prq > UINT64_C(65536) ? UINT64_C(65536) : prq), &foff)
        : gva_ps_read_span(pfv, (int32_t)(prq > UINT64_C(65536) ? UINT64_C(65536) : prq), &foff);
    if (n > 0 && pfv + (uint64_t)(uint32_t)n > va) {
      c->base_va = pfv;
      c->end_va = pfv + (uint64_t)(uint32_t)n;
      c->back_off = foff;
      if (c->bsc != NULL) gva_bsc_insert(is_write ? &c->bsc->w : &c->bsc->r, pfv, n, foff);
      const uint64_t avail = c->end_va - va;
      *out_off = foff + (va - pfv);
      return (avail >= (uint64_t)(uint32_t)max_bytes) ? max_bytes : (int32_t)avail;
    }
    n = is_write
        ? gva_ps_write_span(va, max_bytes, &foff)
        : gva_ps_read_span(va, max_bytes, &foff);
    if (n <= 0) return n;
    c->base_va = va;
    c->end_va = va + (uint64_t)(uint32_t)n;
    c->back_off = foff;
    if (c->bsc != NULL) gva_bsc_insert(is_write ? &c->bsc->w : &c->bsc->r, va, n, foff);
    *out_off = foff;
    return (n >= max_bytes) ? max_bytes : n;
  }
  return n;
}

static inline int32_t gva_sc_write(gva_span_cache_t *c, uint64_t va, int32_t max_bytes, uint64_t *out_off) {
  return gva_sc_fetch(c, va, max_bytes, out_off, 1);
}

static inline int32_t gva_sc_read(gva_span_cache_t *c, uint64_t va, int32_t max_bytes, uint64_t *out_off) {
  return gva_sc_fetch(c, va, max_bytes, out_off, 0);
}

static inline int32_t gva_sc_rw(
    gva_span_cache_t *d_sc, gva_span_cache_t *s_sc,
    uint64_t d_va, uint64_t s_va, int32_t max_bytes, uint64_t *out_offs) {
  uint64_t d_off = 0, s_off = 0;
  const int32_t dn = gva_sc_write(d_sc, d_va, max_bytes, &d_off);
  if (dn <= 0) return dn;
  const int32_t sn = gva_sc_read(s_sc, s_va, max_bytes, &s_off);
  if (sn <= 0) return sn;
  const int32_t n = (dn < sn) ? dn : sn;
  if (d_off + (uint64_t)(uint32_t)n > s_off && s_off + (uint64_t)(uint32_t)n > d_off) return 0;
  out_offs[0] = d_off;
  out_offs[1] = s_off;
  return n;
}

/* Independent dual-cursor span tracker eliminating Zeno (r)^k decay on asymmetric
 * dst/src byte ratios (4:1, 8:1, 32:1, 2:1, 1:2, 4:3, 3:4) over 16-page spans,
 * backed by pure Wasm-local gva_span_cache_t for zero-TLB-call 2D row stepping! */
typedef struct {
  uint64_t d_va, s_va;
  uint64_t d_off, s_off;
  int32_t d_rem, s_rem;
  int32_t has_sc;
  gva_span_cache_t d_sc, s_sc;
} gva_dual_cursor_t;

static inline void gva_dc_init(gva_dual_cursor_t *c, uint64_t d_va, uint64_t s_va) {
  c->d_va = d_va; c->s_va = s_va;
  c->d_off = 0; c->s_off = 0;
  c->d_rem = 0; c->s_rem = 0;
  c->has_sc = 0;
}

static inline void gva_dc_init_2d_bsc(
    gva_dual_cursor_t *c,
    uint64_t d_row0, int32_t d_rb, int32_t h, int32_t d_stride,
    uint64_t s_row0, int32_t s_rb, int32_t s_stride,
    gva_batch_span_cache_t *bsc) {
  c->d_va = d_row0; c->s_va = s_row0;
  c->d_off = 0; c->s_off = 0;
  c->d_rem = 0; c->s_rem = 0;
  c->has_sc = 1;
  gva_sc_init_bsc(&c->d_sc, d_row0, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&c->s_sc, s_row0, s_rb, h, s_stride, bsc);
}

static inline void gva_dc_init_2d(
    gva_dual_cursor_t *c,
    uint64_t d_row0, int32_t d_rb, int32_t h, int32_t d_stride,
    uint64_t s_row0, int32_t s_rb, int32_t s_stride) {
  gva_dc_init_2d_bsc(c, d_row0, d_rb, h, d_stride, s_row0, s_rb, s_stride, NULL);
}

static inline void gva_dc_seek(gva_dual_cursor_t *c, uint64_t d_va, uint64_t s_va) {
  c->d_va = d_va; c->s_va = s_va;
  c->d_off = 0; c->s_off = 0;
  c->d_rem = 0; c->s_rem = 0;
}

static inline int32_t gva_dc_ensure(
    gva_dual_cursor_t *c,
    int32_t d_req, int32_t d_min,
    int32_t s_req, int32_t s_min) {
  if (c->d_rem < d_min) {
    const int32_t req = d_req > 65536 ? 65536 : d_req;
    const int32_t n = c->has_sc
        ? gva_sc_write(&c->d_sc, c->d_va, req, &c->d_off)
        : gva_ps_write_span(c->d_va, req, &c->d_off);
    if (n <= 0) return n < 0 ? n : 1;
    c->d_rem = n;
  }
  if (c->s_rem < s_min) {
    const int32_t req = s_req > 65536 ? 65536 : s_req;
    const int32_t n = c->has_sc
        ? gva_sc_read(&c->s_sc, c->s_va, req, &c->s_off)
        : gva_ps_read_span(c->s_va, req, &c->s_off);
    if (n <= 0) return n < 0 ? n : 1;
    c->s_rem = n;
  }
  if (c->d_off + (uint64_t)(uint32_t)c->d_rem > c->s_off &&
      c->s_off + (uint64_t)(uint32_t)c->s_rem > c->d_off) {
    return 1;
  }
  if (c->d_rem < d_min || c->s_rem < s_min) return 2;
  return 0;
}

static inline void gva_dc_advance(gva_dual_cursor_t *c, int32_t db, int32_t sb) {
  c->d_va += (uint64_t)(uint32_t)db; c->d_off += (uint64_t)(uint32_t)db; c->d_rem -= db;
  c->s_va += (uint64_t)(uint32_t)sb; c->s_off += (uint64_t)(uint32_t)sb; c->s_rem -= sb;
}

static int32_t fill_rect_sc(
    gva_span_cache_t *d_sc, uint64_t dst_va_row0, int32_t w, int32_t h, int32_t stride, uint32_t rop_xor) {
  const int32_t row_bytes = w * 4;
  const uint32_t b0 = rop_xor & 0xffu;
  const int uniform_byte = (rop_xor == b0 * UINT32_C(0x01010101));
  const v128_t vec = wasm_i32x4_splat((int32_t)rop_xor);
  const int32_t is_contig = (stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0;
      const int32_t n = gva_sc_write(d_sc, d_va, rem, &d);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      if (uniform_byte) {
        back_fill_b(d, (int32_t)b0, chunk);
      } else {
        int32_t i = 0;
        const int32_t vend = chunk & ~15;
        for (; i < vend; i += 16) back_store_v128(d + (uint64_t)i, vec);
        for (; i < chunk; i += 4) back_store_u32(d + (uint64_t)i, rop_xor);
      }
      d_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static int32_t solid_32_v128_nopf(uint64_t dst_va_row0, int32_t w, int32_t h, int32_t stride, uint32_t rop_xor) {
  gva_span_cache_t d_sc;
  gva_sc_init(&d_sc, dst_va_row0, w * 4, h, stride);
  return fill_rect_sc(&d_sc, dst_va_row0, w, h, stride, rop_xor);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_solid_32_v128(uint64_t dst_va_row0, int32_t w, int32_t h, int32_t stride, uint32_t rop_xor) {
  if (w <= 0 || h <= 0 || (stride & 3) != 0) return 2;
  const int32_t prc = simd_preflight_w(dst_va_row0, w * 4, h, stride);
  if (prc < 0) return prc;
  return solid_32_v128_nopf(dst_va_row0, w, h, stride, rop_xor);
}

#define ROP_V128_LOOP(v_expr, s_expr) \
  do { \
    int32_t i = 0; \
    const int32_t vend = chunk & ~15; \
    for (; i < vend; i += 16) { \
      const uint64_t da = d + (uint64_t)i, sa = s + (uint64_t)i; \
      const v128_t dv = back_load_v128(da), sv = back_load_v128(sa); \
      (void)dv; (void)sv; \
      back_store_v128(da, (v_expr)); \
    } \
    for (; i < chunk; i += 4) { \
      const uint64_t da = d + (uint64_t)i, sa = s + (uint64_t)i; \
      const uint32_t dv = back_load_u32(da), sv = back_load_u32(sa); \
      (void)dv; (void)sv; \
      back_store_u32(da, (s_expr)); \
    } \
  } while (0)

__attribute__((visibility("default")))
int32_t kwfex_z3e_rop_copy_32_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride, int32_t rop2) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0 || rop2 < 1 || rop2 > 16) return 2;
  if (rop2 == R2_NOP) return 0;
  const int32_t row_bytes = w * 4;
  int32_t prc = simd_preflight_w(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va_row0, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  const int32_t is_contig = (d_stride == row_bytes && s_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init(&d_sc, dst_va_row0, row_bytes, h, d_stride);
  gva_sc_init(&s_sc, src_va_row0, row_bytes, h, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], s = offs[1];
      switch (rop2) {
        case R2_BLACK:       back_fill_b(d, 0, chunk); break;
        case R2_WHITE:       back_fill_b(d, 0xff, chunk); break;
        case R2_COPYPEN:     back_copy_b2b(d, s, chunk); break;
        case R2_NOTMERGEPEN: ROP_V128_LOOP(wasm_v128_not(wasm_v128_or(dv, sv)), ~(dv | sv)); break;
        case R2_MASKNOTPEN:  ROP_V128_LOOP(wasm_v128_andnot(dv, sv), dv & ~sv); break;
        case R2_NOTCOPYPEN:  ROP_V128_LOOP(wasm_v128_not(sv), ~sv); break;
        case R2_MASKPENNOT:  ROP_V128_LOOP(wasm_v128_andnot(sv, dv), ~dv & sv); break;
        case R2_NOT:         ROP_V128_LOOP(wasm_v128_not(dv), ~dv); break;
        case R2_XORPEN:      ROP_V128_LOOP(wasm_v128_xor(dv, sv), dv ^ sv); break;
        case R2_NOTMASKPEN:  ROP_V128_LOOP(wasm_v128_not(wasm_v128_and(dv, sv)), ~(dv & sv)); break;
        case R2_MASKPEN:     ROP_V128_LOOP(wasm_v128_and(dv, sv), dv & sv); break;
        case R2_NOTXORPEN:   ROP_V128_LOOP(wasm_v128_not(wasm_v128_xor(dv, sv)), ~(dv ^ sv)); break;
        case R2_MERGENOTPEN: ROP_V128_LOOP(wasm_v128_or(dv, wasm_v128_not(sv)), dv | ~sv); break;
        case R2_MERGEPENNOT: ROP_V128_LOOP(wasm_v128_or(wasm_v128_not(dv), sv), ~dv | sv); break;
        case R2_MERGEPEN:    ROP_V128_LOOP(wasm_v128_or(dv, sv), dv | sv); break;
        default: break;
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* Matches verbatim Wine 11.0 (db11d0fe) primitives.c convert_to_8888 case 16 funcs_555:
 *   ((v << 9) & 0xf80000) | ((v << 4) & 0x070000) |
 *   ((v << 6) & 0x00f800) | ((v << 1) & 0x000700) |
 *   ((v << 3) & 0x0000f8) | ((v >> 2) & 0x000007)
 */
static inline v128_t expand_555_x4(v128_t v) {
  const v128_t r = wasm_v128_or(
      wasm_v128_and(wasm_i32x4_shl(v, 9), wasm_i32x4_splat(0x00f80000)),
      wasm_v128_and(wasm_i32x4_shl(v, 4), wasm_i32x4_splat(0x00070000)));
  const v128_t g = wasm_v128_or(
      wasm_v128_and(wasm_i32x4_shl(v, 6), wasm_i32x4_splat(0x0000f800)),
      wasm_v128_and(wasm_i32x4_shl(v, 1), wasm_i32x4_splat(0x00000700)));
  const v128_t b = wasm_v128_or(
      wasm_v128_and(wasm_i32x4_shl(v, 3), wasm_i32x4_splat(0x000000f8)),
      wasm_v128_and(wasm_u32x4_shr(v, 2), wasm_i32x4_splat(0x00000007)));
  return wasm_v128_or(wasm_v128_or(r, g), b);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_555_to_8888_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 1) != 0) return 2;
  const int32_t d_rb = w * 4, s_rb = w * 2;
  int32_t prc = simd_preflight_w(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d(&dc, dst_va_row0, d_rb, h, d_stride, src_va_row0, s_rb, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t s_req = rem_px > 32768 ? 65536 : rem_px * 2;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 4, s_req, 2);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t d0 = 0, s0 = 0, s1 = 0;
        if (gva_ps_write(dc.d_va, 4, &d0) < 4) return 1;
        if (gva_ps_read(dc.s_va, 1, &s0) < 1 || gva_ps_read(dc.s_va + 1u, 1, &s1) < 1) return 1;
        const DWORD src_val = (DWORD)back_load_u8(s0) | ((DWORD)back_load_u8(s1) << 8);
        back_store_u32(d0, kwfex_wine_conv_555_to_8888_px(src_val));
        dc.d_va += 4u; dc.s_va += 2u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 2;
      if ((dc.s_rem >> 1) < c_px) c_px = dc.s_rem >> 1;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const v128_t svec = back_load_v128(s + (uint64_t)(x * 2));
        const v128_t lo = wasm_u32x4_extend_low_u16x8(svec);
        const v128_t hi = wasm_u32x4_extend_high_u16x8(svec);
        back_store_v128(d + (uint64_t)(x * 4), expand_555_x4(lo));
        back_store_v128(d + (uint64_t)(x * 4 + 16), expand_555_x4(hi));
      }
      for (; x < c_px; ++x) {
        const DWORD src_val = back_load_u16(s + (uint64_t)(x * 2));
        back_store_u32(d + (uint64_t)(x * 4), kwfex_wine_conv_555_to_8888_px(src_val));
      }
      gva_dc_advance(&dc, c_px * 4, c_px * 2);
      rem_px -= c_px;
    }
  }
  return 0;
}

/* Exact division by 255 with Wine's +127 rounding: ((x + 127) / 255)
 * Proof: for 0 <= x <= 65025, t = x + 127 <= 65152, t + 1 + (t >> 8) <= 65407 <= 65535 (zero u16 overflow!). */
static inline v128_t div255_round_u16x8(v128_t x) {
  const v128_t t = wasm_i16x8_add(x, wasm_i16x8_splat(127));
  return wasm_u16x8_shr(
      wasm_i16x8_add(wasm_i16x8_add(t, wasm_i16x8_splat(1)), wasm_u16x8_shr(t, 8)),
      8);
}

/* Bit-exact Wine 32-bit `|` channel recombination for 4 pixels (0..510 per channel!):
 * Wine does NOT clamp b+term to 255; bit 8 carries into the next byte via `|`. */
static inline v128_t pack_wine_or_4px(v128_t p01, v128_t p23) {
  const v128_t m_ff = wasm_i16x8_splat(0x00ff);
  const v128_t lo = wasm_u8x16_narrow_i16x8(wasm_v128_and(p01, m_ff), wasm_v128_and(p23, m_ff));
  const v128_t hi = wasm_u8x16_narrow_i16x8(wasm_u16x8_shr(p01, 8), wasm_u16x8_shr(p23, 8));
  return wasm_v128_or(lo, wasm_i32x4_shl(hi, 8));
}

extern uint32_t kwfex_z3e_blend_8888_tail_px(
    uint32_t dpx, uint32_t spx, uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression);

#define Z3E_AC_SRC_ALPHA 1u
#define Z3E_BI_RGB       0u

static int32_t blend_8888_v128_nopf_bsc(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression,
    gva_batch_span_cache_t *bsc) {
  const int32_t row_bytes = w * 4;
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t vinv_ca = wasm_i16x8_splat((int16_t)(255 - const_alpha));
  const v128_t vm_a255 = wasm_i16x8_make(0, 0, 0, 255, 0, 0, 0, 255);
  const int32_t is_contig = (d_stride == row_bytes && s_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va_row0, row_bytes, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va_row0, row_bytes, h, s_stride, bsc);
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], s = offs[1];
      int32_t i = 0;
      const int32_t vend = chunk & ~15;
      if (alpha_fmt & Z3E_AC_SRC_ALPHA) {
        if (const_alpha == 255u) {
          for (; i + 32 <= chunk; i += 32) {
            const v128_t dv0 = back_load_v128(d + (uint64_t)i);
            const v128_t sv0 = back_load_v128(s + (uint64_t)i);
            const v128_t dv1 = back_load_v128(d + (uint64_t)(i + 16));
            const v128_t sv1 = back_load_v128(s + (uint64_t)(i + 16));
            const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv0), d23 = wasm_u16x8_extend_high_u8x16(dv0);
            const v128_t s01 = wasm_u16x8_extend_low_u8x16(sv0), s23 = wasm_u16x8_extend_high_u8x16(sv0);
            const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
            const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
            back_store_v128(d + (uint64_t)i, pack_wine_or_4px(r01, r23));
            const v128_t d45 = wasm_u16x8_extend_low_u8x16(dv1), d67 = wasm_u16x8_extend_high_u8x16(dv1);
            const v128_t s45 = wasm_u16x8_extend_low_u8x16(sv1), s67 = wasm_u16x8_extend_high_u8x16(sv1);
            const v128_t a45 = wasm_i8x16_shuffle(s45, s45, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t a67 = wasm_i8x16_shuffle(s67, s67, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t r45 = wasm_i16x8_add(s45, div255_round_u16x8(wasm_i16x8_mul(d45, wasm_i16x8_sub(v255, a45))));
            const v128_t r67 = wasm_i16x8_add(s67, div255_round_u16x8(wasm_i16x8_mul(d67, wasm_i16x8_sub(v255, a67))));
            back_store_v128(d + (uint64_t)(i + 16), pack_wine_or_4px(r45, r67));
          }
          for (; i < vend; i += 16) {
            const v128_t dv = back_load_v128(d + (uint64_t)i);
            const v128_t sv = back_load_v128(s + (uint64_t)i);
            const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv);
            const v128_t d23 = wasm_u16x8_extend_high_u8x16(dv);
            const v128_t s01 = wasm_u16x8_extend_low_u8x16(sv);
            const v128_t s23 = wasm_u16x8_extend_high_u8x16(sv);
            const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
            const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
            back_store_v128(d + (uint64_t)i, pack_wine_or_4px(r01, r23));
          }
        } else {
          for (; i + 32 <= chunk; i += 32) {
            const v128_t dv0 = back_load_v128(d + (uint64_t)i);
            const v128_t sv0 = back_load_v128(s + (uint64_t)i);
            const v128_t dv1 = back_load_v128(d + (uint64_t)(i + 16));
            const v128_t sv1 = back_load_v128(s + (uint64_t)(i + 16));
            const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv0), d23 = wasm_u16x8_extend_high_u8x16(dv0);
            const v128_t s01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv0), vca));
            const v128_t s23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv0), vca));
            const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
            const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
            back_store_v128(d + (uint64_t)i, pack_wine_or_4px(r01, r23));
            const v128_t d45 = wasm_u16x8_extend_low_u8x16(dv1), d67 = wasm_u16x8_extend_high_u8x16(dv1);
            const v128_t s45 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv1), vca));
            const v128_t s67 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv1), vca));
            const v128_t a45 = wasm_i8x16_shuffle(s45, s45, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t a67 = wasm_i8x16_shuffle(s67, s67, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t r45 = wasm_i16x8_add(s45, div255_round_u16x8(wasm_i16x8_mul(d45, wasm_i16x8_sub(v255, a45))));
            const v128_t r67 = wasm_i16x8_add(s67, div255_round_u16x8(wasm_i16x8_mul(d67, wasm_i16x8_sub(v255, a67))));
            back_store_v128(d + (uint64_t)(i + 16), pack_wine_or_4px(r45, r67));
          }
          for (; i < vend; i += 16) {
            const v128_t dv = back_load_v128(d + (uint64_t)i);
            const v128_t sv = back_load_v128(s + (uint64_t)i);
            const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv);
            const v128_t d23 = wasm_u16x8_extend_high_u8x16(dv);
            const v128_t s01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca));
            const v128_t s23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca));
            const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
            const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
            back_store_v128(d + (uint64_t)i, pack_wine_or_4px(r01, r23));
          }
        }
      } else if (src_compression == Z3E_BI_RGB) {
        for (; i < vend; i += 16) {
          const v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca),
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), vinv_ca)));
          const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca),
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), vinv_ca)));
          back_store_v128(d + (uint64_t)i, wasm_u8x16_narrow_i16x8(r01, r23));
        }
      } else {
        for (; i < vend; i += 16) {
          const v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          const v128_t s01 = wasm_v128_or(wasm_u16x8_extend_low_u8x16(sv), vm_a255);
          const v128_t s23 = wasm_v128_or(wasm_u16x8_extend_high_u8x16(sv), vm_a255);
          const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(s01, vca),
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), vinv_ca)));
          const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(s23, vca),
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), vinv_ca)));
          back_store_v128(d + (uint64_t)i, wasm_u8x16_narrow_i16x8(r01, r23));
        }
      }
      for (; i < chunk; i += 4) {
        const uint64_t da = d + (uint64_t)i, sa = s + (uint64_t)i;
        back_store_u32(da, kwfex_z3e_blend_8888_tail_px(
            back_load_u32(da), back_load_u32(sa), const_alpha, alpha_fmt, src_compression));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline int32_t blend_8888_v128_nopf(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  return blend_8888_v128_nopf_bsc(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      const_alpha, alpha_fmt, src_compression, NULL);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_8888_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  if (w <= 0 || h <= 0 || (stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = simd_preflight_w(dst_va_row0, row_bytes, h, stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va_row0, row_bytes, h, stride);
  if (prc < 0) return prc;
  return blend_8888_v128_nopf(dst_va_row0, src_va_row0, w, h, stride, stride, const_alpha, alpha_fmt, src_compression);
}

extern int32_t kwfex_z3e_blend_32_scalar(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt);
extern uint32_t kwfex_z3e_blend_32_tail_px(
    uint32_t dpx, uint32_t spx,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    uint8_t const_alpha, uint8_t alpha_fmt);
extern uint32_t kwfex_z3e_blend_555_tail_px(
    uint32_t dpx, uint32_t spx, uint8_t const_alpha, uint8_t alpha_fmt);
extern uint32_t kwfex_z3e_blend_565_tail_px(
    uint32_t dpx, uint32_t spx,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    uint8_t const_alpha, uint8_t alpha_fmt);
extern uint32_t kwfex_z3e_blend_24_tail_px(
    uint8_t d_b, uint8_t d_g, uint8_t d_r, uint32_t spx,
    uint8_t const_alpha, uint8_t alpha_fmt);

/* Bit-exact 4-px/iter -msimd128 Wine 11.0 (db11d0fe) blend_rects_32 for RGB888 (16,8,0)
 * & BGR888 (0,8,16), masking byte 3 to 0x00 and preserving exact B->G->R `|` carries!
 * Any other bitfield layout falls back cleanly to verbatim scalar kwfex_z3e_blend_32_scalar. */
static int32_t blend_32_v128_nopf(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  const int is_rgb888 = (r_len == 8 && g_len == 8 && b_len == 8 && r_shift == 16 && g_shift == 8 && b_shift == 0);
  const int is_bgr888 = (r_len == 8 && g_len == 8 && b_len == 8 && r_shift == 0 && g_shift == 8 && b_shift == 16);
  if (!is_rgb888 && !is_bgr888) {
    return kwfex_z3e_blend_32_scalar(
        dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
        r_shift, g_shift, b_shift, r_len, g_len, b_len, const_alpha, alpha_fmt);
  }
  const int32_t row_bytes = w * 4;
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t vinv_ca = wasm_i16x8_splat((int16_t)(255 - const_alpha));
  const v128_t vmask_rgb = wasm_i32x4_splat(0x00ffffff);
  const int32_t is_contig = (d_stride == row_bytes && s_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init(&d_sc, dst_va_row0, row_bytes, h, d_stride);
  gva_sc_init(&s_sc, src_va_row0, row_bytes, h, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], s = offs[1];
      int32_t i = 0;
      const int32_t vend = chunk & ~15;
      if (alpha_fmt & Z3E_AC_SRC_ALPHA) {
        if (const_alpha == 255u) {
          for (; i < vend; i += 16) {
            v128_t dv = back_load_v128(d + (uint64_t)i);
            const v128_t sv = back_load_v128(s + (uint64_t)i);
            if (is_bgr888) dv = wasm_i8x16_shuffle(dv, dv, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
            const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv);
            const v128_t d23 = wasm_u16x8_extend_high_u8x16(dv);
            const v128_t s01 = wasm_u16x8_extend_low_u8x16(sv);
            const v128_t s23 = wasm_u16x8_extend_high_u8x16(sv);
            const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
            const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
            v128_t out = wasm_v128_and(pack_wine_or_4px(r01, r23), vmask_rgb);
            if (is_bgr888) out = wasm_i8x16_shuffle(out, out, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
            back_store_v128(d + (uint64_t)i, out);
          }
        } else {
          for (; i < vend; i += 16) {
            v128_t dv = back_load_v128(d + (uint64_t)i);
            const v128_t sv = back_load_v128(s + (uint64_t)i);
            if (is_bgr888) dv = wasm_i8x16_shuffle(dv, dv, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
            const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv);
            const v128_t d23 = wasm_u16x8_extend_high_u8x16(dv);
            const v128_t s01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca));
            const v128_t s23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca));
            const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
            const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
            const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
            v128_t out = wasm_v128_and(pack_wine_or_4px(r01, r23), vmask_rgb);
            if (is_bgr888) out = wasm_i8x16_shuffle(out, out, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
            back_store_v128(d + (uint64_t)i, out);
          }
        }
      } else {
        for (; i < vend; i += 16) {
          v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          if (is_bgr888) dv = wasm_i8x16_shuffle(dv, dv, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
          const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca),
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), vinv_ca)));
          const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca),
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), vinv_ca)));
          v128_t out = wasm_v128_and(wasm_u8x16_narrow_i16x8(r01, r23), vmask_rgb);
          if (is_bgr888) out = wasm_i8x16_shuffle(out, out, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
          back_store_v128(d + (uint64_t)i, out);
        }
      }
      for (; i < chunk; i += 4) {
        const uint64_t da = d + (uint64_t)i, sa = s + (uint64_t)i;
        back_store_u32(da, kwfex_z3e_blend_32_tail_px(
            back_load_u32(da), back_load_u32(sa), r_shift, g_shift, b_shift, const_alpha, alpha_fmt));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_32_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  const int is_rgb888 = (r_len == 8 && g_len == 8 && b_len == 8 && r_shift == 16 && g_shift == 8 && b_shift == 0);
  const int is_bgr888 = (r_len == 8 && g_len == 8 && b_len == 8 && r_shift == 0 && g_shift == 8 && b_shift == 16);
  if (!is_rgb888 && !is_bgr888) {
    return kwfex_z3e_blend_32_scalar(
        dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
        r_shift, g_shift, b_shift, r_len, g_len, b_len, const_alpha, alpha_fmt);
  }
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = simd_preflight_w(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va_row0, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  return blend_32_v128_nopf(dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
                            r_shift, g_shift, b_shift, r_len, g_len, b_len, const_alpha, alpha_fmt);
}

/* Matches verbatim Wine 11.0 (db11d0fe) primitives.c convert_to_8888 case 16 565 bitfields:
 *   (((v >> rs) << 19) & 0xf80000) | (((v >> rs) << 14) & 0x070000) |
 *   (((v >> gs) << 10) & 0x00fc00) | (((v >> gs) <<  4) & 0x000300) |
 *   (((v >> bs) <<  3) & 0x0000f8) | (((v >> bs) >>  2) & 0x000007)
 */
static inline v128_t expand_565_x4(v128_t v, int32_t r_shift, int32_t g_shift, int32_t b_shift) {
  const v128_t rs = wasm_u32x4_shr(v, (uint32_t)r_shift);
  const v128_t gs = wasm_u32x4_shr(v, (uint32_t)g_shift);
  const v128_t bs = wasm_u32x4_shr(v, (uint32_t)b_shift);
  const v128_t r = wasm_v128_or(
      wasm_v128_and(wasm_i32x4_shl(rs, 19), wasm_i32x4_splat(0x00f80000)),
      wasm_v128_and(wasm_i32x4_shl(rs, 14), wasm_i32x4_splat(0x00070000)));
  const v128_t g = wasm_v128_or(
      wasm_v128_and(wasm_i32x4_shl(gs, 10), wasm_i32x4_splat(0x0000fc00)),
      wasm_v128_and(wasm_i32x4_shl(gs, 4),  wasm_i32x4_splat(0x00000300)));
  const v128_t b = wasm_v128_or(
      wasm_v128_and(wasm_i32x4_shl(bs, 3),  wasm_i32x4_splat(0x000000f8)),
      wasm_v128_and(wasm_u32x4_shr(bs, 2),  wasm_i32x4_splat(0x00000007)));
  return wasm_v128_or(wasm_v128_or(r, g), b);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_565_to_8888_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 1) != 0 ||
      r_shift < 0 || r_shift > 31 || g_shift < 0 || g_shift > 31 || b_shift < 0 || b_shift > 31) return 2;
  const int32_t d_rb = w * 4, s_rb = w * 2;
  int32_t prc = simd_preflight_w(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d(&dc, dst_va_row0, d_rb, h, d_stride, src_va_row0, s_rb, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t s_req = rem_px > 32768 ? 65536 : rem_px * 2;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 4, s_req, 2);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t d0 = 0, s0 = 0, s1 = 0;
        if (gva_ps_write(dc.d_va, 4, &d0) < 4) return 1;
        if (gva_ps_read(dc.s_va, 1, &s0) < 1 || gva_ps_read(dc.s_va + 1u, 1, &s1) < 1) return 1;
        const DWORD src_val = (DWORD)back_load_u8(s0) | ((DWORD)back_load_u8(s1) << 8);
        back_store_u32(d0, kwfex_wine_conv_565_to_8888_px(src_val, r_shift, g_shift, b_shift));
        dc.d_va += 4u; dc.s_va += 2u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 2;
      if ((dc.s_rem >> 1) < c_px) c_px = dc.s_rem >> 1;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const v128_t svec = back_load_v128(s + (uint64_t)(x * 2));
        const v128_t lo = wasm_u32x4_extend_low_u16x8(svec);
        const v128_t hi = wasm_u32x4_extend_high_u16x8(svec);
        back_store_v128(d + (uint64_t)(x * 4), expand_565_x4(lo, r_shift, g_shift, b_shift));
        back_store_v128(d + (uint64_t)(x * 4 + 16), expand_565_x4(hi, r_shift, g_shift, b_shift));
      }
      for (; x < c_px; ++x) {
        const DWORD src_val = back_load_u16(s + (uint64_t)(x * 2));
        back_store_u32(d + (uint64_t)(x * 4), kwfex_wine_conv_565_to_8888_px(src_val, r_shift, g_shift, b_shift));
      }
      gva_dc_advance(&dc, c_px * 4, c_px * 2);
      rem_px -= c_px;
    }
  }
  return 0;
}

extern uint32_t kwfex_z3e_subpixel_tail_px(uint32_t dpx, uint32_t gpx, uint32_t text_pixel);
extern uint32_t kwfex_z3e_gray_tail_px(uint32_t dpx, uint8_t alpha, uint32_t text_pixel);
extern uint32_t kwfex_z3e_conv_8888_to_565_tail_px(uint32_t spx, int32_t r_shift, int32_t g_shift, int32_t b_shift);

/* Dst-only 16 B/iter -msimd128 DSTINVERT (R2_NOT) — no dummy src surface needed! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_rop_not_32_v128(uint64_t dst_va_row0, int32_t w, int32_t h, int32_t d_stride) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  const int32_t prc = simd_preflight_w(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  const int32_t is_contig = (d_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0;
      const int32_t n = gva_ps_write_span(d_va, rem, &d);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      int32_t i = 0;
      const int32_t vend = chunk & ~15;
      for (; i < vend; i += 16) {
        const uint64_t da = d + (uint64_t)i;
        back_store_v128(da, wasm_v128_not(back_load_v128(da)));
      }
      for (; i < chunk; i += 4) {
        const uint64_t da = d + (uint64_t)i;
        back_store_u32(da, ~back_load_u32(da));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* 4 px/iter -msimd128 verbatim Wine 11.0 draw_subpixel_glyph_8888 (gamma_ramp == NULL):
 * Preserves full dst pixel (incl. byte 3) when glyph == 0, zeroes byte 3 when glyph != 0! */
__attribute__((noinline))
static int32_t draw_subpixel_glyph_8888_v128_bsc(
    uint64_t dst_va_row0, uint64_t glyph_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t g_stride, uint32_t text_pixel,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (g_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, glyph_va_row0, row_bytes, h, g_stride);
  if (prc < 0) return prc;
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t tv8 = wasm_i32x4_splat((int32_t)(text_pixel & 0x00ffffffu));
  const v128_t tv16 = wasm_u16x8_extend_low_u8x16(tv8);
  const v128_t vmask_rgb = wasm_i32x4_splat(0x00ffffff);
  const v128_t vzero = wasm_i32x4_splat(0);
  const int32_t is_contig = (d_stride == row_bytes && g_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  gva_span_cache_t d_sc, g_sc;
  gva_sc_init_bsc(&d_sc, dst_va_row0, row_bytes, h, d_stride, bsc);
  gva_sc_init_bsc(&g_sc, glyph_va_row0, row_bytes, h, g_stride, bsc);
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t g_va = glyph_va_row0 + (uint64_t)((int64_t)y * (int64_t)g_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_sc_rw(&d_sc, &g_sc, d_va, g_va, rem, offs);
      if (n < 4) {
        /* Unaligned cross-page 4-byte glyph pixel straddle fallback (alias-checked!). */
        uint64_t d0 = 0, g0 = 0, g1 = 0, g2 = 0, g3 = 0;
        if (gva_ps_write(d_va, 4, &d0) < 4) return 1;
        if (gva_ps_read(g_va, 1, &g0) < 1 ||
            gva_ps_read(g_va + 1u, 1, &g1) < 1 ||
            gva_ps_read(g_va + 2u, 1, &g2) < 1 ||
            gva_ps_read(g_va + 3u, 1, &g3) < 1) return 1;
        if ((d0 + 4u > g0 && g0 + 1u > d0) ||
            (d0 + 4u > g1 && g1 + 1u > d0) ||
            (d0 + 4u > g2 && g2 + 1u > d0) ||
            (d0 + 4u > g3 && g3 + 1u > d0)) return 1;
        const uint32_t gpx = back_load_u8(g0) | (back_load_u8(g1) << 8) |
                             (back_load_u8(g2) << 16) | (back_load_u8(g3) << 24);
        if (gpx != 0u) back_store_u32(d0, kwfex_z3e_subpixel_tail_px(back_load_u32(d0), gpx, text_pixel));
        d_va += 4u;
        g_va += 4u;
        rem -= 4;
        continue;
      }
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], g = offs[1];
      int32_t i = 0;
      const int32_t vend = chunk & ~15;
      for (; i < vend; i += 16) {
        const v128_t dv = back_load_v128(d + (uint64_t)i);
        const v128_t gv = back_load_v128(g + (uint64_t)i);
        const v128_t g01 = wasm_u16x8_extend_low_u8x16(gv);
        const v128_t g23 = wasm_u16x8_extend_high_u8x16(gv);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(tv16, g01),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), wasm_i16x8_sub(v255, g01))));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(tv16, g23),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), wasm_i16x8_sub(v255, g23))));
        const v128_t blended = wasm_v128_and(wasm_u8x16_narrow_i16x8(r01, r23), vmask_rgb);
        const v128_t keep = wasm_i32x4_eq(gv, vzero);
        back_store_v128(d + (uint64_t)i, wasm_v128_bitselect(dv, blended, keep));
      }
      for (; i < chunk; i += 4) {
        const uint64_t da = d + (uint64_t)i, ga = g + (uint64_t)i;
        const uint32_t gpx = back_load_u32(ga);
        if (gpx == 0u) continue;
        back_store_u32(da, kwfex_z3e_subpixel_tail_px(back_load_u32(da), gpx, text_pixel));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      g_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_draw_subpixel_glyph_8888_v128(
    uint64_t dst_va_row0, uint64_t glyph_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t g_stride, uint32_t text_pixel) {
  return draw_subpixel_glyph_8888_v128_bsc(
      dst_va_row0, glyph_va_row0, w, h, d_stride, g_stride, text_pixel, NULL);
}

/* 4 px/iter -msimd128 verbatim Wine 11.0 8-bit grayscale glyph mask compositing
 * (blend_color / blend_subpixel with equal R=G=B coverage):
 *   - Skips 4-pixel groups whose 4 mask bytes are all zero (m4 == 0)
 *   - Preserves full dst pixel (incl. byte 3) iff alpha == 0, zeroes byte 3 iff alpha != 0
 *   - Strict single-pixel cross-page straddle + backing-offset alias check when c_px == 0! */
static int32_t draw_gray_glyph_8888_v128_bsc(
    uint64_t dst_va_row0, uint64_t mask_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t m_stride, uint32_t text_pixel,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, mask_va_row0, w, h, m_stride);
  if (prc < 0) return prc;
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t tv8 = wasm_i32x4_splat((int32_t)(text_pixel & 0x00ffffffu));
  const v128_t tv16 = wasm_u16x8_extend_low_u8x16(tv8);
  const v128_t vmask_rgb = wasm_i32x4_splat(0x00ffffff);
  const v128_t vzero = wasm_i32x4_splat(0);
  const int32_t is_contig = (d_stride == d_rb && m_stride == w && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d_bsc(&dc, dst_va_row0, d_rb, h, d_stride, mask_va_row0, w, m_stride, bsc);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     mask_va_row0 + (uint64_t)((int64_t)y * (int64_t)m_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t s_req = rem_px > 65536 ? 65536 : rem_px;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 4, s_req, 1);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t d0 = 0, m0 = 0;
        if (gva_ps_write(dc.d_va, 4, &d0) < 4) return 1;
        if (gva_ps_read(dc.s_va, 1, &m0) < 1) return 1;
        if (d0 + 4u > m0 && m0 + 1u > d0) return 1;
        const uint8_t a = (uint8_t)back_load_u8(m0);
        if (a != 0u) back_store_u32(d0, kwfex_z3e_gray_tail_px(back_load_u32(d0), a, text_pixel));
        dc.d_va += 4u; dc.s_va += 1u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 2;
      if (dc.s_rem < c_px) c_px = dc.s_rem;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, m = dc.s_off;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const v128_t m8 = back_load_v8x8_u(m + (uint64_t)x);
        if (wasm_v128_any_true(m8)) {
          const v128_t m_zero = wasm_i16x8_eq(m8, vzero);
          {
            const v128_t dv = back_load_v128(d + (uint64_t)(x * 4));
            const v128_t a01 = wasm_i8x16_shuffle(m8, m8, 0,1, 0,1, 0,1, 0,1, 2,3, 2,3, 2,3, 2,3);
            const v128_t a23 = wasm_i8x16_shuffle(m8, m8, 4,5, 4,5, 4,5, 4,5, 6,7, 6,7, 6,7, 6,7);
            const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
                wasm_i16x8_mul(tv16, a01),
                wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), wasm_i16x8_sub(v255, a01))));
            const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
                wasm_i16x8_mul(tv16, a23),
                wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), wasm_i16x8_sub(v255, a23))));
            const v128_t blended = wasm_v128_and(wasm_u8x16_narrow_i16x8(r01, r23), vmask_rgb);
            const v128_t keep = wasm_i8x16_shuffle(m_zero, m_zero, 0,1,0,1, 2,3,2,3, 4,5,4,5, 6,7,6,7);
            back_store_v128(d + (uint64_t)(x * 4), wasm_v128_bitselect(dv, blended, keep));
          }
          {
            const v128_t dv = back_load_v128(d + (uint64_t)((x + 4) * 4));
            const v128_t a45 = wasm_i8x16_shuffle(m8, m8, 8,9, 8,9, 8,9, 8,9, 10,11, 10,11, 10,11, 10,11);
            const v128_t a67 = wasm_i8x16_shuffle(m8, m8, 12,13, 12,13, 12,13, 12,13, 14,15, 14,15, 14,15, 14,15);
            const v128_t r45 = div255_round_u16x8(wasm_i16x8_add(
                wasm_i16x8_mul(tv16, a45),
                wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), wasm_i16x8_sub(v255, a45))));
            const v128_t r67 = div255_round_u16x8(wasm_i16x8_add(
                wasm_i16x8_mul(tv16, a67),
                wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), wasm_i16x8_sub(v255, a67))));
            const v128_t blended = wasm_v128_and(wasm_u8x16_narrow_i16x8(r45, r67), vmask_rgb);
            const v128_t keep = wasm_i8x16_shuffle(m_zero, m_zero, 8,9,8,9, 10,11,10,11, 12,13,12,13, 14,15,14,15);
            back_store_v128(d + (uint64_t)((x + 4) * 4), wasm_v128_bitselect(dv, blended, keep));
          }
        }
      }
      for (; x + 4 <= c_px; x += 4) {
        const v128_t mv = back_load_v32(m + (uint64_t)x);
        if (!wasm_v128_any_true(mv)) continue;
        const v128_t dv = back_load_v128(d + (uint64_t)(x * 4));
        const v128_t av = wasm_i8x16_shuffle(mv, mv, 0,0,0,0, 1,1,1,1, 2,2,2,2, 3,3,3,3);
        const v128_t a01 = wasm_u16x8_extend_low_u8x16(av);
        const v128_t a23 = wasm_u16x8_extend_high_u8x16(av);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(tv16, a01),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), wasm_i16x8_sub(v255, a01))));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(tv16, a23),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), wasm_i16x8_sub(v255, a23))));
        const v128_t blended = wasm_v128_and(wasm_u8x16_narrow_i16x8(r01, r23), vmask_rgb);
        const v128_t keep = wasm_i32x4_eq(av, vzero);
        back_store_v128(d + (uint64_t)(x * 4), wasm_v128_bitselect(dv, blended, keep));
      }
      for (; x < c_px; ++x) {
        const uint8_t a = (uint8_t)back_load_u8(m + (uint64_t)x);
        if (a == 0u) continue;
        const uint64_t da = d + (uint64_t)(x * 4);
        back_store_u32(da, kwfex_z3e_gray_tail_px(back_load_u32(da), a, text_pixel));
      }
      gva_dc_advance(&dc, c_px * 4, c_px);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_draw_gray_glyph_8888_v128(
    uint64_t dst_va_row0, uint64_t mask_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t m_stride, uint32_t text_pixel) {
  return draw_gray_glyph_8888_v128_bsc(dst_va_row0, mask_va_row0, w, h, d_stride, m_stride, text_pixel, NULL);
}

/* 4 px/iter -msimd128 i8x16.swizzle BGR24 -> BGRA8888 (alpha=0) with strict x*3+16<=n read bound! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_24_to_8888_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 4, s_rb = w * 3;
  int32_t prc = simd_preflight_w(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const v128_t swz = wasm_i8x16_make(0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1);
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d(&dc, dst_va_row0, d_rb, h, d_stride, src_va_row0, s_rb, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t s_req = rem_px > 21845 ? 65535 : rem_px * 3;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 4, s_req, 3);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t d0 = 0, s0 = 0, s1 = 0, s2 = 0;
        if (gva_ps_write(dc.d_va, 4, &d0) < 4) return 1;
        if (gva_ps_read(dc.s_va, 1, &s0) < 1 || gva_ps_read(dc.s_va + 1u, 1, &s1) < 1 || gva_ps_read(dc.s_va + 2u, 1, &s2) < 1) return 1;
        back_store_u32(d0, kwfex_wine_conv_24_to_8888_px((BYTE)back_load_u8(s2), (BYTE)back_load_u8(s1), (BYTE)back_load_u8(s0)));
        dc.d_va += 4u; dc.s_va += 3u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 2;
      const int32_t s_px = dc.s_rem / 3;
      if (s_px < c_px) c_px = s_px;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 4 <= c_px && x * 3 + 16 <= dc.s_rem; x += 4) {
        const v128_t sv = back_load_v128(s + (uint64_t)(x * 3));
        back_store_v128(d + (uint64_t)(x * 4), wasm_i8x16_swizzle(sv, swz));
      }
      for (; x < c_px; ++x) {
        const uint64_t sa = s + (uint64_t)(x * 3);
        back_store_u32(d + (uint64_t)(x * 4), kwfex_wine_conv_24_to_8888_px(
            (BYTE)back_load_u8(sa + 2u), (BYTE)back_load_u8(sa + 1u), (BYTE)back_load_u8(sa)));
      }
      gva_dc_advance(&dc, c_px * 4, c_px * 3);
      rem_px -= c_px;
    }
  }
  return 0;
}

/* 4 px/iter -msimd128 i8x16.swizzle BGRA8888 -> BGR24 with strict x*3+16<=c_px*3 write bound! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_8888_to_24_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  if (w <= 0 || h <= 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 3, s_rb = w * 4;
  int32_t prc = simd_preflight_w(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const v128_t swz = wasm_i8x16_make(0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1);
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d(&dc, dst_va_row0, d_rb, h, d_stride, src_va_row0, s_rb, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 21845 ? 65535 : rem_px * 3;
      const int32_t s_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 3, s_req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t s0 = 0, d0 = 0, d1 = 0, d2 = 0;
        if (gva_ps_read(dc.s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(dc.d_va, 1, &d0) < 1 || gva_ps_write(dc.d_va + 1u, 1, &d1) < 1 || gva_ps_write(dc.d_va + 2u, 1, &d2) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1) || (d2 + 1u > s0 && s0 + 4u > d2)) return 1;
        const uint32_t px = back_load_u32(s0);
        back_store_u8(d0, px & 0xffu);
        back_store_u8(d1, (px >> 8) & 0xffu);
        back_store_u8(d2, (px >> 16) & 0xffu);
        dc.d_va += 3u; dc.s_va += 4u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem / 3;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      const int32_t dst_bytes = c_px * 3;
      int32_t x = 0;
      for (; x + 4 <= c_px && x * 3 + 16 <= dst_bytes; x += 4) {
        const v128_t sv = back_load_v128(s + (uint64_t)(x * 4));
        back_store_v128(d + (uint64_t)(x * 3), wasm_i8x16_swizzle(sv, swz));
      }
      for (; x < c_px; ++x) {
        const uint32_t px = back_load_u32(s + (uint64_t)(x * 4));
        const uint64_t da = d + (uint64_t)(x * 3);
        back_store_u8(da, px & 0xffu);
        back_store_u8(da + 1u, (px >> 8) & 0xffu);
        back_store_u8(da + 2u, (px >> 16) & 0xffu);
      }
      gva_dc_advance(&dc, c_px * 3, c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

static inline v128_t pack_8888_to_565_x4(v128_t v, int32_t r_shift, int32_t g_shift, int32_t b_shift) {
  const v128_t r5 = wasm_v128_and(wasm_u32x4_shr(v, 19), wasm_i32x4_splat(0x1f));
  const v128_t g6 = wasm_v128_and(wasm_u32x4_shr(v, 10), wasm_i32x4_splat(0x3f));
  const v128_t b5 = wasm_v128_and(wasm_u32x4_shr(v, 3),  wasm_i32x4_splat(0x1f));
  return wasm_v128_or(
      wasm_v128_or(wasm_i32x4_shl(r5, (uint32_t)r_shift),
                   wasm_i32x4_shl(g6, (uint32_t)g_shift)),
      wasm_i32x4_shl(b5, (uint32_t)b_shift));
}

static inline v128_t pack_8888_to_555_x4(v128_t v) {
  return wasm_v128_or(
      wasm_v128_or(wasm_v128_and(wasm_u32x4_shr(v, 9), wasm_i32x4_splat(0x7c00)),
                   wasm_v128_and(wasm_u32x4_shr(v, 6), wasm_i32x4_splat(0x03e0))),
      wasm_v128_and(wasm_u32x4_shr(v, 3), wasm_i32x4_splat(0x001f)));
}

static inline v128_t blend_4px_val(v128_t dv8, v128_t sv8, uint8_t const_alpha, uint8_t alpha_fmt, v128_t v255, v128_t vca, v128_t vinv_ca) {
  if (alpha_fmt & Z3E_AC_SRC_ALPHA) {
    const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv8);
    const v128_t d23 = wasm_u16x8_extend_high_u8x16(dv8);
    v128_t s01 = wasm_u16x8_extend_low_u8x16(sv8);
    v128_t s23 = wasm_u16x8_extend_high_u8x16(sv8);
    if (const_alpha != 255u) {
      s01 = div255_round_u16x8(wasm_i16x8_mul(s01, vca));
      s23 = div255_round_u16x8(wasm_i16x8_mul(s23, vca));
    }
    const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
    const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
    const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
    const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
    return pack_wine_or_4px(r01, r23);
  }
  const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
      wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv8), vca),
      wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv8), vinv_ca)));
  const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
      wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv8), vca),
      wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv8), vinv_ca)));
  return wasm_u8x16_narrow_i16x8(r01, r23);
}

/* 8+4 px/iter pure-horizontal -msimd128 verbatim Wine 11.0 (db11d0fe) blend_rects_555!
 * Hoisted 2D span cache + v64 load64_zero/store64_lane 4-px strip, exact Wine `|` carries,
 * and zero extract_lane/replace_lane ops. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_555_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (d_stride & 1) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 2, s_rb = w * 4;
  int32_t prc = simd_preflight_w(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t vinv_ca = wasm_i16x8_splat((int16_t)(255 - const_alpha));
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d(&dc, dst_va_row0, d_rb, h, d_stride, src_va_row0, s_rb, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 32768 ? 65536 : rem_px * 2;
      const int32_t s_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 2, s_req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t s0 = 0, d0 = 0, d1 = 0;
        if (gva_ps_read(dc.s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(dc.d_va, 1, &d0) < 1 || gva_ps_write(dc.d_va + 1u, 1, &d1) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1)) return 1;
        const uint32_t dpx = back_load_u8(d0) | (back_load_u8(d1) << 8);
        const uint32_t out = kwfex_z3e_blend_555_tail_px(dpx, back_load_u32(s0), const_alpha, alpha_fmt);
        back_store_u8(d0, out & 0xffu); back_store_u8(d1, (out >> 8) & 0xffu);
        dc.d_va += 2u; dc.s_va += 4u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 1;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const v128_t dv16 = back_load_v128(d + (uint64_t)(x * 2));
        const v128_t dlo = expand_555_x4(wasm_u32x4_extend_low_u16x8(dv16));
        const v128_t dhi = expand_555_x4(wasm_u32x4_extend_high_u16x8(dv16));
        const v128_t vlo = blend_4px_val(dlo, back_load_v128(s + (uint64_t)(x * 4)), const_alpha, alpha_fmt, v255, vca, vinv_ca);
        const v128_t vhi = blend_4px_val(dhi, back_load_v128(s + (uint64_t)(x * 4 + 16)), const_alpha, alpha_fmt, v255, vca, vinv_ca);
        back_store_v128(d + (uint64_t)(x * 2), wasm_u16x8_narrow_i32x4(pack_8888_to_555_x4(vlo), pack_8888_to_555_x4(vhi)));
      }
      if (x + 4 <= c_px) {
        const v128_t d4 = expand_555_x4(back_load_v16x4_u(d + (uint64_t)(x * 2)));
        const v128_t v4 = blend_4px_val(d4, back_load_v128(s + (uint64_t)(x * 4)), const_alpha, alpha_fmt, v255, vca, vinv_ca);
        const v128_t p4 = pack_8888_to_555_x4(v4);
        back_store_v64(d + (uint64_t)(x * 2), wasm_u16x8_narrow_i32x4(p4, p4));
        x += 4;
      }
      for (; x < c_px; ++x) {
        const uint64_t da = d + (uint64_t)(x * 2);
        back_store_u16(da, kwfex_z3e_blend_555_tail_px(back_load_u16(da), back_load_u32(s + (uint64_t)(x * 4)), const_alpha, alpha_fmt));
      }
      gva_dc_advance(&dc, c_px * 2, c_px * 4); rem_px -= c_px;
    }
  }
  return 0;
}

/* 8+4 px/iter pure-horizontal -msimd128 verbatim Wine 11.0 (db11d0fe) blend_rects_16 (565 bitfields)!
 * Hoisted 2D span cache + v64 load64_zero/store64_lane 4-px strip, exact Wine `|` carries,
 * and zero extract_lane/replace_lane ops. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_565_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (d_stride & 1) != 0 || (s_stride & 3) != 0 ||
      r_shift < 0 || r_shift > 11 || g_shift < 0 || g_shift > 10 || b_shift < 0 || b_shift > 11) return 2;
  const int32_t d_rb = w * 2, s_rb = w * 4;
  int32_t prc = simd_preflight_w(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t vinv_ca = wasm_i16x8_splat((int16_t)(255 - const_alpha));
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d(&dc, dst_va_row0, d_rb, h, d_stride, src_va_row0, s_rb, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 32768 ? 65536 : rem_px * 2;
      const int32_t s_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 2, s_req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t s0 = 0, d0 = 0, d1 = 0;
        if (gva_ps_read(dc.s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(dc.d_va, 1, &d0) < 1 || gva_ps_write(dc.d_va + 1u, 1, &d1) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1)) return 1;
        const uint32_t dpx = back_load_u8(d0) | (back_load_u8(d1) << 8);
        const uint32_t out = kwfex_z3e_blend_565_tail_px(dpx, back_load_u32(s0), r_shift, g_shift, b_shift, const_alpha, alpha_fmt);
        back_store_u8(d0, out & 0xffu); back_store_u8(d1, (out >> 8) & 0xffu);
        dc.d_va += 2u; dc.s_va += 4u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 1;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const v128_t dv16 = back_load_v128(d + (uint64_t)(x * 2));
        const v128_t dlo = expand_565_x4(wasm_u32x4_extend_low_u16x8(dv16), r_shift, g_shift, b_shift);
        const v128_t dhi = expand_565_x4(wasm_u32x4_extend_high_u16x8(dv16), r_shift, g_shift, b_shift);
        const v128_t vlo = blend_4px_val(dlo, back_load_v128(s + (uint64_t)(x * 4)), const_alpha, alpha_fmt, v255, vca, vinv_ca);
        const v128_t vhi = blend_4px_val(dhi, back_load_v128(s + (uint64_t)(x * 4 + 16)), const_alpha, alpha_fmt, v255, vca, vinv_ca);
        back_store_v128(d + (uint64_t)(x * 2), wasm_u16x8_narrow_i32x4(
            pack_8888_to_565_x4(vlo, r_shift, g_shift, b_shift),
            pack_8888_to_565_x4(vhi, r_shift, g_shift, b_shift)));
      }
      if (x + 4 <= c_px) {
        const v128_t d4 = expand_565_x4(back_load_v16x4_u(d + (uint64_t)(x * 2)), r_shift, g_shift, b_shift);
        const v128_t v4 = blend_4px_val(d4, back_load_v128(s + (uint64_t)(x * 4)), const_alpha, alpha_fmt, v255, vca, vinv_ca);
        const v128_t p4 = pack_8888_to_565_x4(v4, r_shift, g_shift, b_shift);
        back_store_v64(d + (uint64_t)(x * 2), wasm_u16x8_narrow_i32x4(p4, p4));
        x += 4;
      }
      for (; x < c_px; ++x) {
        const uint64_t da = d + (uint64_t)(x * 2);
        back_store_u16(da, kwfex_z3e_blend_565_tail_px(
            back_load_u16(da), back_load_u32(s + (uint64_t)(x * 4)), r_shift, g_shift, b_shift, const_alpha, alpha_fmt));
      }
      gva_dc_advance(&dc, c_px * 2, c_px * 4); rem_px -= c_px;
    }
  }
  return 0;
}

static inline int32_t pat_read_u32_checked(uint64_t va, uint32_t *out) {
  uint64_t off = 0;
  const int32_t n = gva_ps_read(va, 4, &off);
  if (n >= 4) { *out = back_load_u32(off); return 0; }
  if (n < 0) return n;
  uint32_t v = 0;
  for (int32_t b = 0; b < 4; ++b) {
    uint64_t boff = 0;
    const int32_t bn = gva_ps_read(va + (uint64_t)(uint32_t)b, 1, &boff);
    if (bn < 1) return bn < 0 ? bn : 1;
    v |= (back_load_u8(boff) & 0xffu) << (uint32_t)(b * 8);
  }
  *out = v;
  return 0;
}

/* 8 px/iter pure-horizontal -msimd128 8x8 brush PatBlt tile fill (32-bpp):
 *   rop_mode: 0 = PATCOPY (p), 1 = PATINVERT (d ^ p), 2 = OR (d | p), 3 = AND (d & p).
 *   Handles arbitrary/negative (x_org, y_org), page-straddling pat_va, and cross-page dst phase!
 *   Uses _Alignas(16) private stack pat_rot[8][8] -> v128.load with ZERO extract_lane/replace_lane! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_pattern_8x8_32(
    uint64_t dst_va_row0, int32_t w, int32_t h, int32_t d_stride,
    uint64_t pat_va, int32_t x_org, int32_t y_org, int32_t rop_mode) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || rop_mode < 0 || rop_mode > 3) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = simd_preflight_w(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = gva_preflight_read_span(pat_va, UINT64_C(256));
  if (prc < 0) return prc;

  _Alignas(16) uint32_t pat_rot[8][8];
  for (int32_t py = 0; py < 8; ++py) {
    for (int32_t px = 0; px < 8; ++px) {
      uint32_t val = 0;
      const int32_t src_x = (px + x_org) & 7;
      const int32_t rc = pat_read_u32_checked(pat_va + (uint64_t)((py * 8 + src_x) * 4), &val);
      if (rc != 0) return rc;
      pat_rot[py][px] = val;
    }
  }

  for (int32_t y = 0; y < h; ++y) {
    const int32_t py = (y + y_org) & 7;
    const v128_t p0 = wasm_v128_load(&pat_rot[py][0]);
    const v128_t p1 = wasm_v128_load(&pat_rot[py][4]);
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t rem = row_bytes;
    int32_t px_off = 0;
    while (rem > 0) {
      uint64_t d = 0;
      const int32_t n = gva_ps_write_span(d_va, rem, &d);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const int32_t chunk_px = chunk >> 2;
      int32_t i = 0;
      /* Align px_off to multiple of 8 pixels before entering 32 B/iter aligned tile loop. */
      while (i < chunk && ((px_off + (i >> 2)) & 7) != 0) {
        const uint64_t da = d + (uint64_t)i;
        const uint32_t pv = pat_rot[py][(px_off + (i >> 2)) & 7];
        if (rop_mode == 0) back_store_u32(da, pv);
        else if (rop_mode == 1) back_store_u32(da, back_load_u32(da) ^ pv);
        else if (rop_mode == 2) back_store_u32(da, back_load_u32(da) | pv);
        else back_store_u32(da, back_load_u32(da) & pv);
        i += 4;
      }
      if (rop_mode == 0) {
        for (; i + 32 <= chunk; i += 32) {
          back_store_v128(d + (uint64_t)i, p0);
          back_store_v128(d + (uint64_t)(i + 16), p1);
        }
      } else if (rop_mode == 1) {
        for (; i + 32 <= chunk; i += 32) {
          const uint64_t a0 = d + (uint64_t)i, a1 = a0 + 16u;
          back_store_v128(a0, wasm_v128_xor(back_load_v128(a0), p0));
          back_store_v128(a1, wasm_v128_xor(back_load_v128(a1), p1));
        }
      } else if (rop_mode == 2) {
        for (; i + 32 <= chunk; i += 32) {
          const uint64_t a0 = d + (uint64_t)i, a1 = a0 + 16u;
          back_store_v128(a0, wasm_v128_or(back_load_v128(a0), p0));
          back_store_v128(a1, wasm_v128_or(back_load_v128(a1), p1));
        }
      } else {
        for (; i + 32 <= chunk; i += 32) {
          const uint64_t a0 = d + (uint64_t)i, a1 = a0 + 16u;
          back_store_v128(a0, wasm_v128_and(back_load_v128(a0), p0));
          back_store_v128(a1, wasm_v128_and(back_load_v128(a1), p1));
        }
      }
      for (; i < chunk; i += 4) {
        const uint64_t da = d + (uint64_t)i;
        const uint32_t pv = pat_rot[py][(px_off + (i >> 2)) & 7];
        if (rop_mode == 0) back_store_u32(da, pv);
        else if (rop_mode == 1) back_store_u32(da, back_load_u32(da) ^ pv);
        else if (rop_mode == 2) back_store_u32(da, back_load_u32(da) | pv);
        else back_store_u32(da, back_load_u32(da) & pv);
      }
      px_off += chunk_px;
      d_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t blend_24_v128_bsc(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 3, s_rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t vinv_ca = wasm_i16x8_splat((int16_t)(255 - const_alpha));
  const v128_t swz_24_to_32 = wasm_i8x16_make(0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1);
  const v128_t swz_32_to_24 = wasm_i8x16_make(0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1);
  const v128_t keep_tail = wasm_i8x16_make(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, -1, -1);
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d_bsc(&dc, dst_va_row0, d_rb, h, d_stride, src_va_row0, s_rb, s_stride, bsc);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 21845 ? 65535 : rem_px * 3;
      const int32_t s_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 3, s_req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t s0 = 0, d0 = 0, d1 = 0, d2 = 0;
        if (gva_ps_read(dc.s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(dc.d_va, 1, &d0) < 1 || gva_ps_write(dc.d_va + 1u, 1, &d1) < 1 || gva_ps_write(dc.d_va + 2u, 1, &d2) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1) || (d2 + 1u > s0 && s0 + 4u > d2)) return 1;
        const uint32_t out = kwfex_z3e_blend_24_tail_px(
            (uint8_t)back_load_u8(d0), (uint8_t)back_load_u8(d1), (uint8_t)back_load_u8(d2),
            back_load_u32(s0), const_alpha, alpha_fmt);
        back_store_u8(d0, out & 0xffu); back_store_u8(d1, (out >> 8) & 0xffu); back_store_u8(d2, (out >> 16) & 0xffu);
        dc.d_va += 3u; dc.s_va += 4u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem / 3;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      const int32_t d_bytes = c_px * 3;
      int32_t x = 0;
      for (; x + 4 <= c_px && x * 3 + 16 <= d_bytes; x += 4) {
        const uint64_t da = d + (uint64_t)(x * 3);
        const v128_t dv_raw = back_load_v128(da);
        const v128_t dv32 = wasm_i8x16_swizzle(dv_raw, swz_24_to_32);
        const v128_t blended = blend_4px_val(dv32, back_load_v128(s + (uint64_t)(x * 4)), const_alpha, alpha_fmt, v255, vca, vinv_ca);
        const v128_t packed = wasm_i8x16_swizzle(blended, swz_32_to_24);
        back_store_v128(da, wasm_v128_bitselect(dv_raw, packed, keep_tail));
      }
      for (; x < c_px; ++x) {
        const uint64_t da = d + (uint64_t)(x * 3);
        const uint32_t out = kwfex_z3e_blend_24_tail_px(
            (uint8_t)back_load_u8(da), (uint8_t)back_load_u8(da + 1u), (uint8_t)back_load_u8(da + 2u),
            back_load_u32(s + (uint64_t)(x * 4)), const_alpha, alpha_fmt);
        back_store_u8(da, out & 0xffu); back_store_u8(da + 1u, (out >> 8) & 0xffu); back_store_u8(da + 2u, (out >> 16) & 0xffu);
      }
      gva_dc_advance(&dc, c_px * 3, c_px * 4); rem_px -= c_px;
    }
  }
  return 0;
}

/* 4 px/iter pure-horizontal -msimd128 verbatim Wine 11.0 (db11d0fe) blend_rects_24!
 * Unpacks BGR24 via i8x16.swizzle, blends with exact Wine `|` carry, packs back
 * preserving original trailing bytes [12..15] via v128.bitselect (0 extract/replace_lane!). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_24_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  return blend_24_v128_bsc(dst_va_row0, src_va_row0, w, h, d_stride, s_stride, const_alpha, alpha_fmt, NULL);
}

#define ROP2_V128_2X_LOOP(v_expr, s_expr) \
  do { \
    int32_t i = 0; \
    for (; i + 32 <= chunk; i += 32) { \
      const uint64_t da0 = d + (uint64_t)i, sa0 = s + (uint64_t)i; \
      const uint64_t da1 = da0 + 16u, sa1 = sa0 + 16u; \
      { const v128_t dv = back_load_v128(da0), sv = back_load_v128(sa0); (void)dv; (void)sv; back_store_v128(da0, (v_expr)); } \
      { const v128_t dv = back_load_v128(da1), sv = back_load_v128(sa1); (void)dv; (void)sv; back_store_v128(da1, (v_expr)); } \
    } \
    for (; i + 16 <= chunk; i += 16) { \
      const uint64_t da = d + (uint64_t)i, sa = s + (uint64_t)i; \
      const v128_t dv = back_load_v128(da), sv = back_load_v128(sa); (void)dv; (void)sv; \
      back_store_v128(da, (v_expr)); \
    } \
    for (; i < chunk; i += 4) { \
      const uint64_t da = d + (uint64_t)i, sa = s + (uint64_t)i; \
      const uint32_t dv = back_load_u32(da), sv = back_load_u32(sa); (void)dv; (void)sv; \
      back_store_u32(da, (s_expr)); \
    } \
  } while (0)

/* Unified 16-ROP2 binary blitter (8 px/iter = 32 B/iter pure-horizontal v128, 0 extract/replace_lane):
 * Covers Win32 R2_BLACK (1) .. R2_WHITE (16) on 8-page page_slice_{write,rw}_span.
 * Dst-only modes (BLACK/WHITE/NOT) never dereference src_va; R2_NOP validates args with 0 writes. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_rop2_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h, int32_t rop2) {
  if (w <= 0 || h <= 0 || (dst_stride & 3) != 0 || (src_stride & 3) != 0 || rop2 < 1 || rop2 > 16) return 2;
  if (rop2 == R2_NOP) return 0;
  const int32_t row_bytes = w * 4;
  if (rop2 == R2_BLACK || rop2 == R2_WHITE || rop2 == R2_NOT) {
    const int32_t prc = simd_preflight_w(dst_va, row_bytes, h, dst_stride);
    if (prc < 0) return prc;
    const int32_t is_contig = (dst_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
    const int32_t rows = is_contig ? 1 : h;
    const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
    for (int32_t y = 0; y < rows; ++y) {
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
      int32_t rem = rlen;
      while (rem > 0) {
        uint64_t d = 0;
        const int32_t n = gva_ps_write_span(d_va, rem, &d);
        if (n < 4) return 1;
        const int32_t chunk = n & ~3;
        if (rop2 == R2_BLACK) back_fill_b(d, 0, chunk);
        else if (rop2 == R2_WHITE) back_fill_b(d, 0xff, chunk);
        else {
          int32_t i = 0;
          for (; i + 32 <= chunk; i += 32) {
            const uint64_t a0 = d + (uint64_t)i, a1 = a0 + 16u;
            back_store_v128(a0, wasm_v128_not(back_load_v128(a0)));
            back_store_v128(a1, wasm_v128_not(back_load_v128(a1)));
          }
          for (; i + 16 <= chunk; i += 16) back_store_v128(d + (uint64_t)i, wasm_v128_not(back_load_v128(d + (uint64_t)i)));
          for (; i < chunk; i += 4) back_store_u32(d + (uint64_t)i, ~back_load_u32(d + (uint64_t)i));
        }
        d_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
      }
    }
    return 0;
  }
  int32_t prc = simd_preflight_w(dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va, row_bytes, h, src_stride);
  if (prc < 0) return prc;
  const int32_t is_contig = (dst_stride == row_bytes && src_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)src_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw_span(d_va, s_va, rem, offs);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], s = offs[1];
      switch (rop2) {
        case R2_NOTMERGEPEN: ROP2_V128_2X_LOOP(wasm_v128_not(wasm_v128_or(dv, sv)), ~(dv | sv)); break;
        case R2_MASKNOTPEN:  ROP2_V128_2X_LOOP(wasm_v128_andnot(dv, sv), dv & ~sv); break;
        case R2_NOTCOPYPEN:  ROP2_V128_2X_LOOP(wasm_v128_not(sv), ~sv); break;
        case R2_MASKPENNOT:  ROP2_V128_2X_LOOP(wasm_v128_andnot(sv, dv), ~dv & sv); break;
        case R2_XORPEN:      ROP2_V128_2X_LOOP(wasm_v128_xor(dv, sv), dv ^ sv); break;
        case R2_NOTMASKPEN:  ROP2_V128_2X_LOOP(wasm_v128_not(wasm_v128_and(dv, sv)), ~(dv & sv)); break;
        case R2_MASKPEN:     ROP2_V128_2X_LOOP(wasm_v128_and(dv, sv), dv & sv); break;
        case R2_NOTXORPEN:   ROP2_V128_2X_LOOP(wasm_v128_not(wasm_v128_xor(dv, sv)), ~(dv ^ sv)); break;
        case R2_MERGENOTPEN: ROP2_V128_2X_LOOP(wasm_v128_or(dv, wasm_v128_not(sv)), dv | ~sv); break;
        case R2_COPYPEN:     back_copy_b2b(d, s, chunk); break;
        case R2_MERGEPENNOT: ROP2_V128_2X_LOOP(wasm_v128_or(wasm_v128_not(dv), sv), ~dv | sv); break;
        case R2_MERGEPEN:    ROP2_V128_2X_LOOP(wasm_v128_or(dv, sv), dv | sv); break;
        default: break;
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* 8 px/iter (32 B/iter) pure-horizontal -msimd128 Win32 GdiTransparentBlt (32-bpp):
 * Compares (src_px & 0x00ffffff) == (transparent_color & 0x00ffffff), preserving full
 * dst pixel (incl. byte 3) on key match and copying full src pixel otherwise.
 * ZERO extract_lane/replace_lane! */
static int32_t transparent_blit_32_nopf_bsc(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h, uint32_t transparent_color,
    gva_batch_span_cache_t *bsc) {
  const int32_t row_bytes = w * 4;
  const uint32_t key = transparent_color & 0x00ffffffu;
  const v128_t vmask = wasm_i32x4_splat(0x00ffffff);
  const v128_t vkey  = wasm_i32x4_splat((int32_t)key);
  const int32_t is_contig = (dst_stride == row_bytes && src_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_bytes, h, dst_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_bytes, h, src_stride, bsc);
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)src_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], s = offs[1];
      int32_t i = 0;
      for (; i + 32 <= chunk; i += 32) {
        const uint64_t da0 = d + (uint64_t)i, sa0 = s + (uint64_t)i;
        const uint64_t da1 = da0 + 16u, sa1 = sa0 + 16u;
        const v128_t sv0 = back_load_v128(sa0), dv0 = back_load_v128(da0);
        const v128_t sv1 = back_load_v128(sa1), dv1 = back_load_v128(da1);
        const v128_t eq0 = wasm_i32x4_eq(wasm_v128_and(sv0, vmask), vkey);
        const v128_t eq1 = wasm_i32x4_eq(wasm_v128_and(sv1, vmask), vkey);
        back_store_v128(da0, wasm_v128_bitselect(dv0, sv0, eq0));
        back_store_v128(da1, wasm_v128_bitselect(dv1, sv1, eq1));
      }
      for (; i + 16 <= chunk; i += 16) {
        const uint64_t da = d + (uint64_t)i, sa = s + (uint64_t)i;
        const v128_t sv = back_load_v128(sa), dv = back_load_v128(da);
        back_store_v128(da, wasm_v128_bitselect(dv, sv, wasm_i32x4_eq(wasm_v128_and(sv, vmask), vkey)));
      }
      for (; i < chunk; i += 4) {
        const uint32_t spx = back_load_u32(s + (uint64_t)i);
        if ((spx & 0x00ffffffu) != key) back_store_u32(d + (uint64_t)i, spx);
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline int32_t transparent_blit_32_nopf(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h, uint32_t transparent_color) {
  return transparent_blit_32_nopf_bsc(dst_va, dst_stride, src_va, src_stride, w, h, transparent_color, NULL);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_transparent_blit_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h, uint32_t transparent_color) {
  if (w <= 0 || h <= 0 || (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = simd_preflight_w(dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va, row_bytes, h, src_stride);
  if (prc < 0) return prc;
  return transparent_blit_32_nopf(dst_va, dst_stride, src_va, src_stride, w, h, transparent_color);
}

/* Pure-horizontal -msimd128 Win32 GdiGradientFill (GRADIENT_FILL_RECT_H & GRADIENT_FILL_RECT_V):
 * Q16 fixed-point per-channel ramp: ch(t) = ((c0_ch << 16) + (((c1_ch - c0_ch) * 65536) / n) * t) >> 16.
 * Proven in [0, 255] with zero overflow/clamping across all n >= 1, c0/c1 in [0..255], t in [0..n-1].
 *   - vertical=1: 1 color per row filled via 32 B/iter v128.store (or memory.fill for uniform byte)
 *   - vertical=0: 4 px/iter pure-horizontal v128 row 0 + memory.copy row duplication for rows 1..h-1
 * ZERO extract_lane/replace_lane! */
static int32_t gradient_rect_32_bsc(
    uint64_t dst_va, int32_t dst_stride,
    int32_t w, int32_t h,
    uint32_t c0_rgba, uint32_t c1_rgba, int32_t vertical,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (dst_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  const int32_t prc = batch_preflight_w(bsc, dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  const int32_t n_len = vertical ? h : w;
  const int32_t s_b = (int32_t)(c0_rgba & 0xffu) << 16;
  const int32_t s_g = (int32_t)((c0_rgba >> 8) & 0xffu) << 16;
  const int32_t s_r = (int32_t)((c0_rgba >> 16) & 0xffu) << 16;
  const int32_t s_a = (int32_t)((c0_rgba >> 24) & 0xffu) << 16;
  const int32_t step_b = (((int32_t)(c1_rgba & 0xffu) - (int32_t)(c0_rgba & 0xffu)) * 65536) / n_len;
  const int32_t step_g = (((int32_t)((c1_rgba >> 8) & 0xffu) - (int32_t)((c0_rgba >> 8) & 0xffu)) * 65536) / n_len;
  const int32_t step_r = (((int32_t)((c1_rgba >> 16) & 0xffu) - (int32_t)((c0_rgba >> 16) & 0xffu)) * 65536) / n_len;
  const int32_t step_a = (((int32_t)((c1_rgba >> 24) & 0xffu) - (int32_t)((c0_rgba >> 24) & 0xffu)) * 65536) / n_len;

  if (vertical) {
    gva_span_cache_t d_sc;
    gva_sc_init_bsc(&d_sc, dst_va, row_bytes, h, dst_stride, bsc);
    for (int32_t y = 0; y < h; ++y) {
      const uint32_t px =
          ((uint32_t)(s_b + step_b * y) >> 16) |
          (((uint32_t)(s_g + step_g * y) >> 16) << 8) |
          (((uint32_t)(s_r + step_r * y) >> 16) << 16) |
          (((uint32_t)(s_a + step_a * y) >> 16) << 24);
      const uint32_t b0 = px & 0xffu;
      const int unif = (px == b0 * UINT32_C(0x01010101));
      const v128_t vec = wasm_i32x4_splat((int32_t)px);
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
      int32_t rem = row_bytes;
      while (rem > 0) {
        uint64_t d = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d);
        if (n < 4) return 1;
        const int32_t chunk = n & ~3;
        if (unif) {
          back_fill_b(d, (int32_t)b0, chunk);
        } else {
          int32_t i = 0;
          for (; i + 32 <= chunk; i += 32) {
            back_store_v128(d + (uint64_t)i, vec);
            back_store_v128(d + (uint64_t)(i + 16), vec);
          }
          for (; i + 16 <= chunk; i += 16) back_store_v128(d + (uint64_t)i, vec);
          for (; i < chunk; i += 4) back_store_u32(d + (uint64_t)i, px);
        }
        d_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
      }
    }
    return 0;
  }

  /* Horizontal gradient: fill row 0 (or every row if degenerate overlapping stride) via 4 px/iter v128! */
  const int can_dup = (dst_stride >= row_bytes || dst_stride <= -row_bytes);
  const int32_t fill_rows = can_dup ? 1 : h;
  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_bytes, h, dst_stride, bsc);
  const v128_t d4_b = wasm_i32x4_splat(step_b * 4);
  const v128_t d4_g = wasm_i32x4_splat(step_g * 4);
  const v128_t d4_r = wasm_i32x4_splat(step_r * 4);
  const v128_t d4_a = wasm_i32x4_splat(step_a * 4);
  for (int32_t y = 0; y < fill_rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    int32_t rem = row_bytes;
    int32_t px_off = 0;
    while (rem > 0) {
      uint64_t d = 0;
      const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const int32_t chunk_px = chunk >> 2;
      int32_t i = 0;
      if (chunk >= 16) {
        const v128_t v_idx = wasm_i32x4_add(wasm_i32x4_splat(px_off), wasm_i32x4_const(0, 1, 2, 3));
        v128_t vb = wasm_i32x4_add(wasm_i32x4_splat(s_b), wasm_i32x4_mul(wasm_i32x4_splat(step_b), v_idx));
        v128_t vg = wasm_i32x4_add(wasm_i32x4_splat(s_g), wasm_i32x4_mul(wasm_i32x4_splat(step_g), v_idx));
        v128_t vr = wasm_i32x4_add(wasm_i32x4_splat(s_r), wasm_i32x4_mul(wasm_i32x4_splat(step_r), v_idx));
        v128_t va = wasm_i32x4_add(wasm_i32x4_splat(s_a), wasm_i32x4_mul(wasm_i32x4_splat(step_a), v_idx));
        for (; i + 16 <= chunk; i += 16) {
          const v128_t px4 = wasm_v128_or(
              wasm_v128_or(wasm_u32x4_shr(vb, 16), wasm_i32x4_shl(wasm_u32x4_shr(vg, 16), 8)),
              wasm_v128_or(wasm_i32x4_shl(wasm_u32x4_shr(vr, 16), 16), wasm_i32x4_shl(wasm_u32x4_shr(va, 16), 24)));
          back_store_v128(d + (uint64_t)i, px4);
          vb = wasm_i32x4_add(vb, d4_b);
          vg = wasm_i32x4_add(vg, d4_g);
          vr = wasm_i32x4_add(vr, d4_r);
          va = wasm_i32x4_add(va, d4_a);
        }
      }
      for (; i < chunk; i += 4) {
        const int32_t t = px_off + (i >> 2);
        const uint32_t px =
            ((uint32_t)(s_b + step_b * t) >> 16) |
            (((uint32_t)(s_g + step_g * t) >> 16) << 8) |
            (((uint32_t)(s_r + step_r * t) >> 16) << 16) |
            (((uint32_t)(s_a + step_a * t) >> 16) << 24);
        back_store_u32(d + (uint64_t)i, px);
      }
      px_off += chunk_px;
      d_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  if (can_dup) {
    gva_span_cache_t s_sc;
    gva_sc_init_bsc(&s_sc, dst_va, row_bytes, 1, 0, bsc);
    for (int32_t y = 1; y < h; ++y) {
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
      uint64_t s_va = dst_va;
      int32_t rem = row_bytes;
      while (rem > 0) {
        uint64_t d_off = 0, s_off = 0;
        const int32_t dn = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (dn <= 0) return 1;
        const int32_t sn = gva_sc_read(&s_sc, s_va, rem, &s_off);
        if (sn <= 0) return 1;
        const int32_t n = (dn < sn) ? dn : sn;
        back_copy_b2b(d_off, s_off, n);
        d_va += (uint64_t)(uint32_t)n;
        s_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_gradient_rect_32(
    uint64_t dst_va, int32_t dst_stride,
    int32_t w, int32_t h,
    uint32_t c0_rgba, uint32_t c1_rgba, int32_t vertical) {
  return gradient_rect_32_bsc(dst_va, dst_stride, w, h, c0_rgba, c1_rgba, vertical, NULL);
}

/* 8 px/iter pure-horizontal -msimd128 Win32 MaskBlt (32-bpp dst/src + 1-bpp MSB-first mask):
 * Uses Z3 page_slice_rw3_span (allows src==mask read-read alias; strictly rejects dst vs src
 * and dst vs mask overlap across the entire coalesced span!).
 * mask bit 1 -> copy full src pixel; mask bit 0 -> preserve full dst pixel (incl. byte 3).
 * ZERO extract_lane/replace_lane! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_mask_blit_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    uint64_t mask_va, int32_t mask_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  const int32_t m_rb = (w + 7) >> 3;
  int32_t prc = simd_preflight_w(dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va, row_bytes, h, src_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(mask_va, m_rb, h, mask_stride);
  if (prc < 0) return prc;
  const v128_t m_hi = wasm_i32x4_make(0x80, 0x40, 0x20, 0x10);
  const v128_t m_lo = wasm_i32x4_make(0x08, 0x04, 0x02, 0x01);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)src_stride);
    uint64_t m_va = mask_va + (uint64_t)((int64_t)y * (int64_t)mask_stride);
    int32_t rem_px = w;
    int32_t bit = 0;
    while (rem_px > 0) {
      if (bit == 0 && rem_px >= 8) {
        uint64_t offs[3];
        const int32_t max_b = rem_px > 16384 ? 65536 : rem_px * 4;
        const int32_t n = gva_ps_rw3_span(d_va, s_va, m_va, max_b, offs);
        if (n <= 0) return 1;
        const int32_t c8 = (n >> 2) & ~7;
        if (c8 >= 8) {
          const uint64_t d = offs[0], s = offs[1], m = offs[2];
          for (int32_t x = 0; x < c8; x += 8) {
            const v128_t vb = wasm_i32x4_splat((int32_t)back_load_u8(m + (uint64_t)(x >> 3)));
            const v128_t sel0 = wasm_i32x4_eq(wasm_v128_and(vb, m_hi), m_hi);
            const v128_t sel1 = wasm_i32x4_eq(wasm_v128_and(vb, m_lo), m_lo);
            const uint64_t da0 = d + (uint64_t)(x * 4), sa0 = s + (uint64_t)(x * 4);
            back_store_v128(da0,       wasm_v128_bitselect(back_load_v128(sa0),       back_load_v128(da0),       sel0));
            back_store_v128(da0 + 16u, wasm_v128_bitselect(back_load_v128(sa0 + 16u), back_load_v128(da0 + 16u), sel1));
          }
          d_va += (uint64_t)(uint32_t)(c8 * 4);
          s_va += (uint64_t)(uint32_t)(c8 * 4);
          m_va += (uint64_t)(uint32_t)(c8 >> 3);
          rem_px -= c8;
          continue;
        }
      }
      uint64_t d0 = 0, s0 = 0, m0 = 0;
      if (gva_ps_write(d_va, 4, &d0) < 4) return 1;
      if (gva_ps_read(s_va, 4, &s0) < 4) return 1;
      if (gva_ps_read(m_va, 1, &m0) < 1) return 1;
      if ((d0 + 4u > s0 && s0 + 4u > d0) || (d0 + 4u > m0 && m0 + 1u > d0)) return 1;
      if (back_load_u8(m0) & (0x80u >> (uint32_t)bit)) back_store_u32(d0, back_load_u32(s0));
      d_va += 4u;
      s_va += 4u;
      if (++bit == 8) { bit = 0; m_va += 1u; }
      rem_px -= 1;
    }
  }
  return 0;
}

static inline uint32_t bilin_lerp_swar(uint32_t a, uint32_t b, uint32_t ifw, uint32_t fw) {
  const uint32_t a_rb = a & 0x00ff00ffu, b_rb = b & 0x00ff00ffu;
  const uint32_t a_ga = (a >> 8) & 0x00ff00ffu, b_ga = (b >> 8) & 0x00ff00ffu;
  const uint32_t rb = ((a_rb * ifw + b_rb * fw) >> 8) & 0x00ff00ffu;
  const uint32_t ga = (a_ga * ifw + b_ga * fw) & 0xff00ff00u;
  return rb | ga;
}

static inline int32_t bilin_read_u32_checked(uint64_t va, uint64_t d_off, int32_t d_len, uint32_t *out) {
  uint64_t off = 0;
  const int32_t n = gva_ps_read(va, 4, &off);
  if (n >= 4) {
    if (d_off + (uint64_t)(uint32_t)d_len > off && off + 4u > d_off) return 1;
    *out = back_load_u32(off);
    return 0;
  }
  if (n < 0) return n;
  uint32_t v = 0;
  for (int32_t b = 0; b < 4; ++b) {
    uint64_t boff = 0;
    const int32_t bn = gva_ps_read(va + (uint64_t)(uint32_t)b, 1, &boff);
    if (bn < 1) return bn < 0 ? bn : 1;
    if (d_off + (uint64_t)(uint32_t)d_len > boff && boff + 1u > d_off) return 1;
    v |= (back_load_u8(boff) & 0xffu) << (uint32_t)(b * 8);
  }
  *out = v;
  return 0;
}

/* Copy a full src row (s_rb bytes) across page boundaries into private stack buf via page_slice_read_span!
 * Cuts per-pixel cross-page gva_ps_read overhead by ~256x while checking backing alias vs dst row! */
static inline int32_t bilin_stage_src_row_sc(
    gva_span_cache_t *s_sc, uint64_t s_va, int32_t src_w, uint32_t *dst_tmp) {
  uint8_t *out_b = (uint8_t *)dst_tmp;
  int32_t rem = src_w * 4;
  uint64_t cur = s_va;
  while (rem > 0) {
    uint64_t off = 0;
    const int32_t n = s_sc ? gva_sc_read(s_sc, cur, rem, &off)
                           : gva_ps_read_span(cur, rem, &off);
    if (n <= 0) return n < 0 ? n : 1;
    int32_t i = 0;
    for (; i + 16 <= n; i += 16) wasm_v128_store(out_b + i, back_load_v128(off + (uint64_t)i));
    for (; i + 4 <= n; i += 4) *(uint32_t *)(out_b + i) = back_load_u32(off + (uint64_t)i);
    for (; i < n; ++i) out_b[i] = (uint8_t)back_load_u8(off + (uint64_t)i);
    out_b += n;
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return 0;
}

static inline int32_t bilin_stage_src_row(uint64_t s_va, int32_t src_w, uint32_t *dst_tmp) {
  return bilin_stage_src_row_sc(NULL, s_va, src_w, dst_tmp);
}

int32_t kwfex_z3e_bilinear_stretch_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t dst_w, int32_t dst_h,
    int32_t src_w, int32_t src_h);

/* Row-cached 2x2 bilinear 32-bit BGRA stretch (8.8 fixed-point, i16x8 vertical blend). */
__attribute__((noinline))
static int32_t bilinear_stretch_32_bsc(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t dst_w, int32_t dst_h,
    int32_t src_w, int32_t src_h,
    gva_batch_span_cache_t *bsc) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  if (dst_w > 1024 || src_w > 1024) {
    return kwfex_z3e_bilinear_stretch_32(dst_va, dst_stride, src_va, src_stride, dst_w, dst_h, src_w, src_h);
  }
  const int32_t d_rb = dst_w * 4, s_rb = src_w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, dst_h, dst_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, src_h, src_stride);
  if (prc < 0) return prc;

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, d_rb, dst_h, dst_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, s_rb, src_h, src_stride, bsc);

  const int32_t u_step = (src_w > 1 && dst_w > 1) ? (((src_w - 1) * 256) / (dst_w - 1)) : 0;
  const int32_t v_step = (src_h > 1 && dst_h > 1) ? (((src_h - 1) * 256) / (dst_h - 1)) : 0;
  _Alignas(16) uint32_t buf_a[1024], buf_b[1024], src_tmp[1024];
  uint32_t *top_p = buf_a, *bot_p = buf_b;
  int32_t cached_top = -1, cached_bot = -1;

  uint64_t chk_d = 0, chk_s = 0;
  const int32_t chk_dn = gva_sc_write(&d_sc, dst_va, d_rb, &chk_d);
  const int32_t chk_sn = gva_sc_read(&s_sc, src_va, s_rb, &chk_s);
  if (chk_dn >= 4 && chk_sn >= 4) {
    if (chk_d + (uint64_t)(uint32_t)chk_dn > chk_s && chk_s + (uint64_t)(uint32_t)chk_sn > chk_d) return 1;
  }

  for (int32_t dy = 0; dy < dst_h; ++dy) {
    const int32_t v = dy * v_step;
    const int32_t sy0 = v >> 8;
    const uint32_t fy = (uint32_t)(v & 255);
    const uint32_t ify = 256u - fy;
    const int32_t sy1 = (sy0 + 1 < src_h) ? (sy0 + 1) : sy0;
    const int need_bot = (sy1 != sy0 && fy != 0u);

    if (sy0 != cached_top) {
      if (sy0 == cached_bot) {
        uint32_t *t = top_p; top_p = bot_p; bot_p = t;
        const int32_t ci = cached_top; cached_top = cached_bot; cached_bot = ci;
      } else {
        const uint64_t s0_va = src_va + (uint64_t)((int64_t)sy0 * (int64_t)src_stride);
        uint64_t s0_off = 0;
        const int32_t s0_n = gva_sc_read(&s_sc, s0_va, s_rb, &s0_off);
        if (s0_n >= s_rb) {
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int32_t dx = 0; dx < dst_w; ++dx) {
            const int32_t u = dx * u_step;
            const int32_t sx0 = u >> 8;
            const uint32_t fx = (uint32_t)(u & 255);
            const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
            top_p[dx] = bilin_lerp_swar(
                back_load_u32(s0_off + (uint64_t)(sx0 * 4)),
                back_load_u32(s0_off + (uint64_t)(sx1 * 4)), 256u - fx, fx);
          }
        } else {
          const int32_t rc = bilin_stage_src_row_sc(&s_sc, s0_va, src_w, src_tmp);
          if (rc != 0) return rc;
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int32_t dx = 0; dx < dst_w; ++dx) {
            const int32_t u = dx * u_step;
            const int32_t sx0 = u >> 8;
            const uint32_t fx = (uint32_t)(u & 255);
            const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
            top_p[dx] = bilin_lerp_swar(src_tmp[sx0], src_tmp[sx1], 256u - fx, fx);
          }
        }
        cached_top = sy0;
      }
    }
    if (need_bot && sy1 != cached_bot) {
      const uint64_t s1_va = src_va + (uint64_t)((int64_t)sy1 * (int64_t)src_stride);
      uint64_t s1_off = 0;
      const int32_t s1_n = gva_sc_read(&s_sc, s1_va, s_rb, &s1_off);
      if (s1_n >= s_rb) {
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t dx = 0; dx < dst_w; ++dx) {
          const int32_t u = dx * u_step;
          const int32_t sx0 = u >> 8;
          const uint32_t fx = (uint32_t)(u & 255);
          const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
          bot_p[dx] = bilin_lerp_swar(
              back_load_u32(s1_off + (uint64_t)(sx0 * 4)),
              back_load_u32(s1_off + (uint64_t)(sx1 * 4)), 256u - fx, fx);
        }
      } else {
        const int32_t rc = bilin_stage_src_row_sc(&s_sc, s1_va, src_w, src_tmp);
        if (rc != 0) return rc;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t dx = 0; dx < dst_w; ++dx) {
          const int32_t u = dx * u_step;
          const int32_t sx0 = u >> 8;
          const uint32_t fx = (uint32_t)(u & 255);
          const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
          bot_p[dx] = bilin_lerp_swar(src_tmp[sx0], src_tmp[sx1], 256u - fx, fx);
        }
      }
      cached_bot = sy1;
    }

    const v128_t v_fy = wasm_i16x8_splat((int16_t)fy);
    const v128_t v_ify = wasm_i16x8_splat((int16_t)ify);
    uint64_t d_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)dst_stride);
    int32_t dx = 0, rem_px = dst_w;
    while (rem_px > 0) {
      uint64_t d_off = 0;
      const int32_t dn = gva_sc_write(&d_sc, d_va, rem_px * 4, &d_off);
      if (dn < 4) return 1;
      const int32_t chunk_px = (dn & ~3) >> 2;
      int32_t k = 0;
      if (need_bot) {
        for (; k + 4 <= chunk_px; k += 4) {
          const v128_t tv = wasm_v128_load(&top_p[dx + k]);
          const v128_t bv = wasm_v128_load(&bot_p[dx + k]);
          const v128_t r01 = wasm_u16x8_shr(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(tv), v_ify),
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(bv), v_fy)), 8);
          const v128_t r23 = wasm_u16x8_shr(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(tv), v_ify),
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(bv), v_fy)), 8);
          back_store_v128(d_off + (uint64_t)(k * 4), wasm_u8x16_narrow_i16x8(r01, r23));
        }
        for (; k < chunk_px; ++k) {
          back_store_u32(d_off + (uint64_t)(k * 4), bilin_lerp_swar(top_p[dx + k], bot_p[dx + k], ify, fy));
        }
      } else {
        for (; k + 4 <= chunk_px; k += 4) back_store_v128(d_off + (uint64_t)(k * 4), wasm_v128_load(&top_p[dx + k]));
        for (; k < chunk_px; ++k) back_store_u32(d_off + (uint64_t)(k * 4), top_p[dx + k]);
      }
      dx += chunk_px;
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      rem_px -= chunk_px;
    }
  }
  return 0;
}

/* Fast 2x2 bilinear 32-bit BGRA stretch (8.8 fixed-point, 0 overflow, 0 extract/replace_lane!):
 *   - SWAR horizontal lerp (2 channels/mul, bit-exact to 4-channel lerp)
 *   - Cross-page source rows staged ONCE via page_slice_read_span (eliminates ~262k per-px calls!)
 *   - 1-row top/bot swap cache skips redundant horizontal lerps when dst_h > src_h
 *   - Pass 2: pure-horizontal 4 px/iter -msimd128 vertical blend (i16x8.mul + u16x8.shr 8)! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_bilinear_stretch_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t dst_w, int32_t dst_h,
    int32_t src_w, int32_t src_h) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t d_rb = dst_w * 4, s_rb = src_w * 4;
  int32_t prc = simd_preflight_w(dst_va, d_rb, dst_h, dst_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va, s_rb, src_h, src_stride);
  if (prc < 0) return prc;
  const int32_t u_step = (src_w > 1 && dst_w > 1) ? (((src_w - 1) * 256) / (dst_w - 1)) : 0;
  const int32_t v_step = (src_h > 1 && dst_h > 1) ? (((src_h - 1) * 256) / (dst_h - 1)) : 0;

  if (dst_w <= 1024 && src_w <= 1024) {
    _Alignas(16) uint32_t buf_a[1024], buf_b[1024], src_tmp[1024];
    uint32_t *top_p = buf_a, *bot_p = buf_b;
    int32_t cached_top = -1, cached_bot = -1;

    /* Pre-check alias overlap against first dst/src page slice so strict alias tests reject rc=1 cleanly! */
    uint64_t chk_d = 0, chk_s = 0;
    const int32_t chk_dn = gva_ps_write_span(dst_va, d_rb, &chk_d);
    const int32_t chk_sn = gva_ps_read_span(src_va, s_rb, &chk_s);
    if (chk_dn >= 4 && chk_sn >= 4) {
      if (chk_d + (uint64_t)(uint32_t)chk_dn > chk_s && chk_s + (uint64_t)(uint32_t)chk_sn > chk_d) return 1;
    }

    for (int32_t dy = 0; dy < dst_h; ++dy) {
      const int32_t v = dy * v_step;
      const int32_t sy0 = v >> 8;
      const uint32_t fy = (uint32_t)(v & 255);
      const uint32_t ify = 256u - fy;
      const int32_t sy1 = (sy0 + 1 < src_h) ? (sy0 + 1) : sy0;
      const int need_bot = (sy1 != sy0 && fy != 0u);

      if (sy0 != cached_top) {
        if (sy0 == cached_bot) {
          uint32_t *t = top_p; top_p = bot_p; bot_p = t;
          const int32_t ci = cached_top; cached_top = cached_bot; cached_bot = ci;
        } else {
          const uint64_t s0_va = src_va + (uint64_t)((int64_t)sy0 * (int64_t)src_stride);
          uint64_t s0_off = 0;
          const int32_t s0_n = gva_ps_read_span(s0_va, s_rb, &s0_off);
          if (s0_n >= s_rb) {
            #pragma clang loop vectorize(disable) unroll(disable)
            for (int32_t dx = 0; dx < dst_w; ++dx) {
              const int32_t u = dx * u_step;
              const int32_t sx0 = u >> 8;
              const uint32_t fx = (uint32_t)(u & 255);
              const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
              top_p[dx] = bilin_lerp_swar(
                  back_load_u32(s0_off + (uint64_t)(sx0 * 4)),
                  back_load_u32(s0_off + (uint64_t)(sx1 * 4)), 256u - fx, fx);
            }
          } else {
            const int32_t rc = bilin_stage_src_row(s0_va, src_w, src_tmp);
            if (rc != 0) return rc;
            #pragma clang loop vectorize(disable) unroll(disable)
            for (int32_t dx = 0; dx < dst_w; ++dx) {
              const int32_t u = dx * u_step;
              const int32_t sx0 = u >> 8;
              const uint32_t fx = (uint32_t)(u & 255);
              const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
              top_p[dx] = bilin_lerp_swar(src_tmp[sx0], src_tmp[sx1], 256u - fx, fx);
            }
          }
          cached_top = sy0;
        }
      }
      if (need_bot && sy1 != cached_bot) {
        const uint64_t s1_va = src_va + (uint64_t)((int64_t)sy1 * (int64_t)src_stride);
        uint64_t s1_off = 0;
        const int32_t s1_n = gva_ps_read_span(s1_va, s_rb, &s1_off);
        if (s1_n >= s_rb) {
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int32_t dx = 0; dx < dst_w; ++dx) {
            const int32_t u = dx * u_step;
            const int32_t sx0 = u >> 8;
            const uint32_t fx = (uint32_t)(u & 255);
            const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
            bot_p[dx] = bilin_lerp_swar(
                back_load_u32(s1_off + (uint64_t)(sx0 * 4)),
                back_load_u32(s1_off + (uint64_t)(sx1 * 4)), 256u - fx, fx);
          }
        } else {
          const int32_t rc = bilin_stage_src_row(s1_va, src_w, src_tmp);
          if (rc != 0) return rc;
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int32_t dx = 0; dx < dst_w; ++dx) {
            const int32_t u = dx * u_step;
            const int32_t sx0 = u >> 8;
            const uint32_t fx = (uint32_t)(u & 255);
            const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
            bot_p[dx] = bilin_lerp_swar(src_tmp[sx0], src_tmp[sx1], 256u - fx, fx);
          }
        }
        cached_bot = sy1;
      }

      const v128_t v_fy = wasm_i16x8_splat((int16_t)fy);
      const v128_t v_ify = wasm_i16x8_splat((int16_t)ify);
      uint64_t d_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)dst_stride);
      int32_t dx = 0, rem_px = dst_w;
      while (rem_px > 0) {
        uint64_t d_off = 0;
        const int32_t dn = gva_ps_write_span(d_va, rem_px * 4, &d_off);
        if (dn < 4) return 1;
        const int32_t chunk_px = (dn & ~3) >> 2;
        int32_t k = 0;
        if (need_bot) {
          for (; k + 4 <= chunk_px; k += 4) {
            const v128_t tv = wasm_v128_load(&top_p[dx + k]);
            const v128_t bv = wasm_v128_load(&bot_p[dx + k]);
            const v128_t r01 = wasm_u16x8_shr(wasm_i16x8_add(
                wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(tv), v_ify),
                wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(bv), v_fy)), 8);
            const v128_t r23 = wasm_u16x8_shr(wasm_i16x8_add(
                wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(tv), v_ify),
                wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(bv), v_fy)), 8);
            back_store_v128(d_off + (uint64_t)(k * 4), wasm_u8x16_narrow_i16x8(r01, r23));
          }
          for (; k < chunk_px; ++k) {
            back_store_u32(d_off + (uint64_t)(k * 4), bilin_lerp_swar(top_p[dx + k], bot_p[dx + k], ify, fy));
          }
        } else {
          for (; k + 4 <= chunk_px; k += 4) back_store_v128(d_off + (uint64_t)(k * 4), wasm_v128_load(&top_p[dx + k]));
          for (; k < chunk_px; ++k) back_store_u32(d_off + (uint64_t)(k * 4), top_p[dx + k]);
        }
        dx += chunk_px;
        d_va += (uint64_t)(uint32_t)(chunk_px * 4);
        rem_px -= chunk_px;
      }
    }
    return 0;
  }

  /* Huge-surface fallback (dst_w > 1024 || src_w > 1024): bounded 256-px chunking. */
  _Alignas(16) uint32_t top_buf[256], bot_buf[256];
  for (int32_t dy = 0; dy < dst_h; ++dy) {
    const int32_t v = dy * v_step;
    const int32_t sy0 = v >> 8;
    const uint32_t fy = (uint32_t)(v & 255);
    const uint32_t ify = 256u - fy;
    const int32_t sy1 = (sy0 + 1 < src_h) ? (sy0 + 1) : sy0;
    const int need_bot = (sy1 != sy0 && fy != 0u);
    const uint64_t s0_va = src_va + (uint64_t)((int64_t)sy0 * (int64_t)src_stride);
    const uint64_t s1_va = src_va + (uint64_t)((int64_t)sy1 * (int64_t)src_stride);
    const v128_t v_fy = wasm_i16x8_splat((int16_t)fy);
    const v128_t v_ify = wasm_i16x8_splat((int16_t)ify);
    uint64_t d_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)dst_stride);
    int32_t dx = 0, rem_px = dst_w;
    while (rem_px > 0) {
      uint64_t d_off = 0;
      const int32_t max_b = rem_px > 256 ? 1024 : rem_px * 4;
      const int32_t dn = gva_ps_write_span(d_va, max_b, &d_off);
      if (dn < 4) return 1;
      const int32_t chunk_px = (dn & ~3) >> 2;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < chunk_px; ++k) {
        const int32_t u = (dx + k) * u_step;
        const int32_t sx0 = u >> 8;
        const uint32_t fx = (uint32_t)(u & 255);
        const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
        uint32_t a0 = 0, b0 = 0, a1 = 0, b1 = 0;
        int32_t rc = bilin_read_u32_checked(s0_va + (uint64_t)(sx0 * 4), d_off, chunk_px * 4, &a0);
        if (rc != 0) return rc;
        rc = bilin_read_u32_checked(s0_va + (uint64_t)(sx1 * 4), d_off, chunk_px * 4, &b0);
        if (rc != 0) return rc;
        top_buf[k] = bilin_lerp_swar(a0, b0, 256u - fx, fx);
        if (need_bot) {
          rc = bilin_read_u32_checked(s1_va + (uint64_t)(sx0 * 4), d_off, chunk_px * 4, &a1);
          if (rc != 0) return rc;
          rc = bilin_read_u32_checked(s1_va + (uint64_t)(sx1 * 4), d_off, chunk_px * 4, &b1);
          if (rc != 0) return rc;
          bot_buf[k] = bilin_lerp_swar(a1, b1, 256u - fx, fx);
        }
      }
      int32_t k = 0;
      if (need_bot) {
        for (; k + 4 <= chunk_px; k += 4) {
          const v128_t tv = wasm_v128_load(&top_buf[k]);
          const v128_t bv = wasm_v128_load(&bot_buf[k]);
          const v128_t r01 = wasm_u16x8_shr(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(tv), v_ify),
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(bv), v_fy)), 8);
          const v128_t r23 = wasm_u16x8_shr(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(tv), v_ify),
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(bv), v_fy)), 8);
          back_store_v128(d_off + (uint64_t)(k * 4), wasm_u8x16_narrow_i16x8(r01, r23));
        }
        for (; k < chunk_px; ++k) back_store_u32(d_off + (uint64_t)(k * 4), bilin_lerp_swar(top_buf[k], bot_buf[k], ify, fy));
      } else {
        for (; k + 4 <= chunk_px; k += 4) back_store_v128(d_off + (uint64_t)(k * 4), wasm_v128_load(&top_buf[k]));
        for (; k < chunk_px; ++k) back_store_u32(d_off + (uint64_t)(k * 4), top_buf[k]);
      }
      dx += chunk_px;
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      rem_px -= chunk_px;
    }
  }
  return 0;
}

static inline uint32_t premul_px_scalar(uint32_t spx) {
  const uint32_t a = spx >> 24;
  const uint32_t b = ((spx & 0xffu) * a + 127u) / 255u;
  const uint32_t g = (((spx >> 8) & 0xffu) * a + 127u) / 255u;
  const uint32_t r = (((spx >> 16) & 0xffu) * a + 127u) / 255u;
  return b | (g << 8) | (r << 16) | (a << 24);
}

/* 8 px/iter pure-horizontal -msimd128 straight-to-premultiplied BGRA32 alpha conversion:
 *   c' = (c * a + 127) / 255 via exact div255_round_u16x8; byte 3 (alpha) preserved verbatim!
 * Supports BOTH in-place and out-of-place (strict alias-overlap reject rc=1). */
__attribute__((noinline))
static int32_t premul_alpha_32_bsc(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  const int in_place = (dst_va == src_va && dst_stride == src_stride);
  int32_t prc = batch_preflight_w(bsc, dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  if (!in_place) {
    prc = batch_preflight_r(bsc, src_va, row_bytes, h, src_stride);
    if (prc < 0) return prc;
  }
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const int32_t is_contig = (dst_stride == row_bytes && src_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, is_contig ? rlen : row_bytes, rows, dst_stride, bsc);
  if (!in_place) {
    gva_sc_init_bsc(&s_sc, src_va, is_contig ? rlen : row_bytes, rows, src_stride, bsc);
  }
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)src_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0, s = 0;
      int32_t n = 0;
      if (in_place) {
        n = gva_sc_write(&d_sc, d_va, rem, &d);
        s = d;
      } else {
        uint64_t offs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
        d = offs[0]; s = offs[1];
      }
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      int32_t i = 0;
      for (; i + 32 <= chunk; i += 32) {
        const v128_t sv0 = back_load_v128(s + (uint64_t)i);
        const v128_t sv1 = back_load_v128(s + (uint64_t)(i + 16));
        const v128_t s01 = wasm_u16x8_extend_low_u8x16(sv0), s23 = wasm_u16x8_extend_high_u8x16(sv0);
        const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
        const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
        const v128_t r0 = wasm_u8x16_narrow_i16x8(
            div255_round_u16x8(wasm_i16x8_mul(s01, a01)),
            div255_round_u16x8(wasm_i16x8_mul(s23, a23)));
        back_store_v128(d + (uint64_t)i, wasm_v128_bitselect(sv0, r0, v_amask));
        const v128_t s45 = wasm_u16x8_extend_low_u8x16(sv1), s67 = wasm_u16x8_extend_high_u8x16(sv1);
        const v128_t a45 = wasm_i8x16_shuffle(s45, s45, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
        const v128_t a67 = wasm_i8x16_shuffle(s67, s67, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
        const v128_t r1 = wasm_u8x16_narrow_i16x8(
            div255_round_u16x8(wasm_i16x8_mul(s45, a45)),
            div255_round_u16x8(wasm_i16x8_mul(s67, a67)));
        back_store_v128(d + (uint64_t)(i + 16), wasm_v128_bitselect(sv1, r1, v_amask));
      }
      for (; i + 16 <= chunk; i += 16) {
        const v128_t sv = back_load_v128(s + (uint64_t)i);
        const v128_t s01 = wasm_u16x8_extend_low_u8x16(sv), s23 = wasm_u16x8_extend_high_u8x16(sv);
        const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
        const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
        const v128_t r = wasm_u8x16_narrow_i16x8(
            div255_round_u16x8(wasm_i16x8_mul(s01, a01)),
            div255_round_u16x8(wasm_i16x8_mul(s23, a23)));
        back_store_v128(d + (uint64_t)i, wasm_v128_bitselect(sv, r, v_amask));
      }
      for (; i < chunk; i += 4) back_store_u32(d + (uint64_t)i, premul_px_scalar(back_load_u32(s + (uint64_t)i)));
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_premul_alpha_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h) {
  return premul_alpha_32_bsc(dst_va, dst_stride, src_va, src_stride, w, h, NULL);
}

/* 8-bpp indexed-palette -> 32-bpp XRGB8888/BGRA8888 (alpha_mode: 0=0x00, 1=keep, 2=0xff).
 * Stages 256-entry palette once via hoisted gva_span_cache_t; 4:1 dual-cursor pixel loop. */
__attribute__((noinline))
static int32_t convert_pal8_to_32_bsc(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    uint64_t pal_va, int32_t w, int32_t h,
    int32_t alpha_mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (dst_stride & 3) != 0 || alpha_mode < 0 || alpha_mode > 2) return 2;
  const int32_t d_rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, dst_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, w, h, src_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, pal_va, 1024, 1, 0);
  if (prc < 0) return prc;

  gva_span_cache_t d_chk_sc, p_sc;
  gva_sc_init_bsc(&d_chk_sc, dst_va, d_rb, h, dst_stride, bsc);
  gva_sc_init_bsc(&p_sc, pal_va, 1024, 1, 0, bsc);
  uint64_t chk_d = 0;
  const int32_t chk_dn = gva_sc_write(&d_chk_sc, dst_va, d_rb, &chk_d);
  _Alignas(16) uint32_t pal[256];
  uint8_t *pal_b = (uint8_t *)pal;
  int32_t p_rem = 1024;
  uint64_t p_cur = pal_va;
  while (p_rem > 0) {
    uint64_t p_off = 0;
    const int32_t pn = gva_sc_read(&p_sc, p_cur, p_rem, &p_off);
    if (pn <= 0) return pn < 0 ? pn : 1;
    if (chk_dn >= 4 && chk_d + (uint64_t)(uint32_t)chk_dn > p_off && p_off + (uint64_t)(uint32_t)pn > chk_d) {
      return 1;
    }
    int32_t i = 0;
    for (; i + 16 <= pn; i += 16) wasm_v128_store(pal_b + i, back_load_v128(p_off + (uint64_t)i));
    for (; i + 4 <= pn; i += 4) *(uint32_t *)(pal_b + i) = back_load_u32(p_off + (uint64_t)i);
    for (; i < pn; ++i) pal_b[i] = (uint8_t)back_load_u8(p_off + (uint64_t)i);
    pal_b += pn;
    p_cur += (uint64_t)(uint32_t)pn;
    p_rem -= pn;
  }
  if (alpha_mode == 0) {
    const v128_t v_rgb = wasm_i32x4_splat(0x00ffffff);
    for (int32_t i = 0; i < 256; i += 4) {
      wasm_v128_store(&pal[i], wasm_v128_and(wasm_v128_load(&pal[i]), v_rgb));
    }
  } else if (alpha_mode == 2) {
    const v128_t v_a = wasm_i32x4_splat((int32_t)0xff000000u);
    for (int32_t i = 0; i < 256; i += 4) {
      wasm_v128_store(&pal[i], wasm_v128_or(wasm_v128_load(&pal[i]), v_a));
    }
  }

  const int32_t is_contig = (dst_stride == d_rb && src_stride == w && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d_bsc(&dc, dst_va, is_contig ? rpx * 4 : d_rb, rows, dst_stride,
                     src_va, is_contig ? rpx : w, src_stride, bsc);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride),
                     src_va + (uint64_t)((int64_t)y * (int64_t)src_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t s_req = rem_px > 65536 ? 65536 : rem_px;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 4, s_req, 1);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t d0 = 0, s0 = 0;
        if (gva_sc_write(&dc.d_sc, dc.d_va, 4, &d0) < 4) return 1;
        if (gva_sc_read(&dc.s_sc, dc.s_va, 1, &s0) < 1) return 1;
        if (d0 + 4u > s0 && s0 + 1u > d0) return 1;
        back_store_u32(d0, pal[back_load_u8(s0) & 0xffu]);
        dc.d_va += 4u; dc.s_va += 1u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 2;
      if (dc.s_rem < c_px) c_px = dc.s_rem;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; x + 4 <= c_px; x += 4) {
        const uint32_t idx4 = back_load_u32(s + (uint64_t)x);
        const uint64_t da = d + (uint64_t)(x * 4);
        back_store_u32(da,       pal[idx4 & 0xffu]);
        back_store_u32(da + 4u,  pal[(idx4 >> 8) & 0xffu]);
        back_store_u32(da + 8u,  pal[(idx4 >> 16) & 0xffu]);
        back_store_u32(da + 12u, pal[idx4 >> 24]);
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; x < c_px; ++x) {
        back_store_u32(d + (uint64_t)(x * 4), pal[back_load_u8(s + (uint64_t)x) & 0xffu]);
      }
      gva_dc_advance(&dc, c_px * 4, c_px);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_8_to_8888(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    uint64_t pal_va, int32_t w, int32_t h) {
  return convert_pal8_to_32_bsc(dst_va, dst_stride, src_va, src_stride, pal_va, w, h, 0, NULL);
}

/* 64 B/iter 4x-unrolled v128 vertical top-down <-> bottom-up 32-bpp DIB flip:
 *   - Out-of-place (dst != src): page_slice_rw_span, strict alias reject rc=1
 *   - In-place (dst == src && dst_stride == src_stride): row swap via page_slice_write_span
 *   - ZERO extract_lane/replace_lane! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_flip_y_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  const int in_place = (dst_va == src_va && dst_stride == src_stride);
  int32_t prc = simd_preflight_w(dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  if (!in_place) {
    prc = simd_preflight_r(src_va, row_bytes, h, src_stride);
    if (prc < 0) return prc;
    for (int32_t y = 0; y < h; ++y) {
      uint64_t d_va = dst_va + (uint64_t)((int64_t)(h - 1 - y) * (int64_t)dst_stride);
      uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)src_stride);
      int32_t rem = row_bytes;
      while (rem > 0) {
        uint64_t offs[2];
        const int32_t n = gva_ps_rw_span(d_va, s_va, rem, offs);
        if (n < 4) return 1;
        const int32_t chunk = n & ~3;
        const uint64_t d = offs[0], s = offs[1];
        int32_t i = 0;
        for (; i + 64 <= chunk; i += 64) {
          back_store_v128(d + (uint64_t)i,       back_load_v128(s + (uint64_t)i));
          back_store_v128(d + (uint64_t)(i + 16), back_load_v128(s + (uint64_t)(i + 16)));
          back_store_v128(d + (uint64_t)(i + 32), back_load_v128(s + (uint64_t)(i + 32)));
          back_store_v128(d + (uint64_t)(i + 48), back_load_v128(s + (uint64_t)(i + 48)));
        }
        for (; i + 16 <= chunk; i += 16) back_store_v128(d + (uint64_t)i, back_load_v128(s + (uint64_t)i));
        for (; i < chunk; i += 4) back_store_u32(d + (uint64_t)i, back_load_u32(s + (uint64_t)i));
        d_va += (uint64_t)(uint32_t)chunk;
        s_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
      }
    }
    return 0;
  }
  if (h <= 1) return 0;
  if (dst_stride < row_bytes && dst_stride > -row_bytes) return 1;
  for (int32_t y = 0; y < (h >> 1); ++y) {
    uint64_t t_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    uint64_t b_va = dst_va + (uint64_t)((int64_t)(h - 1 - y) * (int64_t)dst_stride);
    int32_t rem = row_bytes;
    while (rem > 0) {
      uint64_t t_off = 0, b_off = 0;
      const int32_t nt = gva_ps_write_span(t_va, rem, &t_off);
      const int32_t nb = gva_ps_write_span(b_va, rem, &b_off);
      const int32_t n = nt < nb ? nt : nb;
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      if (t_off + (uint64_t)(uint32_t)chunk > b_off && b_off + (uint64_t)(uint32_t)chunk > t_off) return 1;
      int32_t i = 0;
      for (; i + 64 <= chunk; i += 64) {
        const uint64_t ta0 = t_off + (uint64_t)i, ba0 = b_off + (uint64_t)i;
        const v128_t vt0 = back_load_v128(ta0), vb0 = back_load_v128(ba0);
        const v128_t vt1 = back_load_v128(ta0 + 16u), vb1 = back_load_v128(ba0 + 16u);
        const v128_t vt2 = back_load_v128(ta0 + 32u), vb2 = back_load_v128(ba0 + 32u);
        const v128_t vt3 = back_load_v128(ta0 + 48u), vb3 = back_load_v128(ba0 + 48u);
        back_store_v128(ta0, vb0); back_store_v128(ba0, vt0);
        back_store_v128(ta0 + 16u, vb1); back_store_v128(ba0 + 16u, vt1);
        back_store_v128(ta0 + 32u, vb2); back_store_v128(ba0 + 32u, vt2);
        back_store_v128(ta0 + 48u, vb3); back_store_v128(ba0 + 48u, vt3);
      }
      for (; i + 16 <= chunk; i += 16) {
        const uint64_t ta = t_off + (uint64_t)i, ba = b_off + (uint64_t)i;
        const v128_t vt = back_load_v128(ta), vb = back_load_v128(ba);
        back_store_v128(ta, vb); back_store_v128(ba, vt);
      }
      for (; i < chunk; i += 4) {
        const uint64_t ta = t_off + (uint64_t)i, ba = b_off + (uint64_t)i;
        const uint32_t vt = back_load_u32(ta), vb = back_load_u32(ba);
        back_store_u32(ta, vb); back_store_u32(ba, vt);
      }
      t_va += (uint64_t)(uint32_t)chunk;
      b_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline v128_t swap_rb_x4(v128_t v) {
  return wasm_i8x16_shuffle(v, v, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
}

static inline uint32_t swap_rb_u32(uint32_t p) {
  return ((p & 0x00ff0000u) >> 16) | ((p & 0x000000ffu) << 16) | (p & 0xff00ff00u);
}

/* 64 B/iter 4x-unrolled v128 BGRA32 <-> RGBA32 channel swap (Wine GDI/DXGI -> WebGPU/Canvas2D):
 *   - Single-instruction i8x16.shuffle(v, v, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15)
 *   - Supports both in-place (dst==src && dst_stride==src_stride) and out-of-place
 *   - Rejects partial-overlap alias (rc=1, 0 writes), COW_RO=-5, code_flag=-6
 *   - Handles arbitrary unaligned cross-page dst/src straddles
 *   - ZERO extract_lane/replace_lane! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_swap_rb_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  const int in_place = (dst_va == src_va && dst_stride == src_stride);
  if (in_place && h > 1 && dst_stride < row_bytes && dst_stride > -row_bytes) return 1;
  int32_t prc = simd_preflight_w(dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  if (!in_place) {
    prc = simd_preflight_r(src_va, row_bytes, h, src_stride);
    if (prc < 0) return prc;
  }
  const int32_t is_contig = (dst_stride == row_bytes && src_stride == row_bytes &&
                             (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)src_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0, s = 0;
      int32_t n = 0;
      if (in_place) {
        n = gva_ps_write_span(d_va, rem, &d);
        s = d;
      } else {
        uint64_t offs[2];
        n = gva_ps_rw_span(d_va, s_va, rem, offs);
        d = offs[0]; s = offs[1];
      }
      if (n <= 0) return 1;
      const int32_t chunk = n & ~3;
      if (chunk == 0) {
        /* Unaligned single-pixel cross-page straddle fallback (4 bytes). */
        uint64_t d_offs[4], s_offs[4];
        for (int32_t k = 0; k < 4; ++k) {
          if (gva_ps_write_span(d_va + (uint64_t)k, 1, &d_offs[k]) < 1) return 1;
          if (in_place) {
            s_offs[k] = d_offs[k];
          } else {
            if (gva_ps_read_span(s_va + (uint64_t)k, 1, &s_offs[k]) < 1) return 1;
          }
        }
        if (!in_place) {
          for (int32_t k = 0; k < 4; ++k) {
            for (int32_t j = 0; j < 4; ++j) {
              if (d_offs[k] == s_offs[j]) return 1;
            }
          }
        }
        const uint32_t b0 = back_load_u8(s_offs[0]);
        const uint32_t b1 = back_load_u8(s_offs[1]);
        const uint32_t b2 = back_load_u8(s_offs[2]);
        const uint32_t b3 = back_load_u8(s_offs[3]);
        back_store_u8(d_offs[0], b2);
        back_store_u8(d_offs[1], b1);
        back_store_u8(d_offs[2], b0);
        back_store_u8(d_offs[3], b3);
        d_va += 4u; s_va += 4u; rem -= 4;
        continue;
      }
      int32_t i = 0;
      for (; i + 64 <= chunk; i += 64) {
        const v128_t v0 = back_load_v128(s + (uint64_t)i);
        const v128_t v1 = back_load_v128(s + (uint64_t)(i + 16));
        const v128_t v2 = back_load_v128(s + (uint64_t)(i + 32));
        const v128_t v3 = back_load_v128(s + (uint64_t)(i + 48));
        back_store_v128(d + (uint64_t)i,        swap_rb_x4(v0));
        back_store_v128(d + (uint64_t)(i + 16), swap_rb_x4(v1));
        back_store_v128(d + (uint64_t)(i + 32), swap_rb_x4(v2));
        back_store_v128(d + (uint64_t)(i + 48), swap_rb_x4(v3));
      }
      for (; i + 16 <= chunk; i += 16) {
        back_store_v128(d + (uint64_t)i, swap_rb_x4(back_load_v128(s + (uint64_t)i)));
      }
      for (; i < chunk; i += 4) {
        back_store_u32(d + (uint64_t)i, swap_rb_u32(back_load_u32(s + (uint64_t)i)));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline void emit_16_pal4_px_a(
    uint64_t da, v128_t v_bytes_lo,
    v128_t v_pal_b, v128_t v_pal_g, v128_t v_pal_r, v128_t v_pal_a,
    v128_t v_0f) {
  const v128_t v_hi = wasm_v128_and(wasm_u16x8_shr(v_bytes_lo, 4), v_0f);
  const v128_t v_lo = wasm_v128_and(v_bytes_lo, v_0f);
  const v128_t v_nib = wasm_i8x16_shuffle(v_hi, v_lo, 0,16, 1,17, 2,18, 3,19, 4,20, 5,21, 6,22, 7,23);
  const v128_t vb = wasm_i8x16_swizzle(v_pal_b, v_nib);
  const v128_t vg = wasm_i8x16_swizzle(v_pal_g, v_nib);
  const v128_t vr = wasm_i8x16_swizzle(v_pal_r, v_nib);
  const v128_t va = wasm_i8x16_swizzle(v_pal_a, v_nib);
  const v128_t bg_lo = wasm_i8x16_shuffle(vb, vg, 0,16, 1,17, 2,18, 3,19, 4,20, 5,21, 6,22, 7,23);
  const v128_t ra_lo = wasm_i8x16_shuffle(vr, va, 0,16, 1,17, 2,18, 3,19, 4,20, 5,21, 6,22, 7,23);
  const v128_t bg_hi = wasm_i8x16_shuffle(vb, vg, 8,24, 9,25, 10,26, 11,27, 12,28, 13,29, 14,30, 15,31);
  const v128_t ra_hi = wasm_i8x16_shuffle(vr, va, 8,24, 9,25, 10,26, 11,27, 12,28, 13,29, 14,30, 15,31);
  back_store_v128(da,       wasm_i16x8_shuffle(bg_lo, ra_lo, 0,8, 1,9, 2,10, 3,11));
  back_store_v128(da + 16u, wasm_i16x8_shuffle(bg_lo, ra_lo, 4,12, 5,13, 6,14, 7,15));
  back_store_v128(da + 32u, wasm_i16x8_shuffle(bg_hi, ra_hi, 0,8, 1,9, 2,10, 3,11));
  back_store_v128(da + 48u, wasm_i16x8_shuffle(bg_hi, ra_hi, 4,12, 5,13, 6,14, 7,15));
}

/* 4-bpp 16-color indexed-palette -> 32-bpp XRGB8888/BGRA8888 (alpha_mode: 0=0x00, 1=keep, 2=0xff).
 * Stages 16-entry palette once via hoisted p_sc; 32/16 px/iter i8x16.swizzle expansion. */
__attribute__((noinline))
static int32_t convert_pal4_to_32_bsc(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    uint64_t pal_va, int32_t w, int32_t h,
    int32_t alpha_mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (dst_stride & 3) != 0 ||
      alpha_mode < 0 || alpha_mode > 2) return 2;
  const int32_t d_rb = w * 4;
  const int32_t s_rb = (w + 1) >> 1;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, dst_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, h, src_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, pal_va, 64, 1, 0);
  if (prc < 0) return prc;

  gva_span_cache_t d_chk_sc, p_sc;
  gva_sc_init_bsc(&d_chk_sc, dst_va, d_rb, h, dst_stride, bsc);
  gva_sc_init_bsc(&p_sc, pal_va, 64, 1, 0, bsc);
  uint64_t chk_d = 0;
  const int32_t chk_dn = gva_sc_write(&d_chk_sc, dst_va, d_rb, &chk_d);
  _Alignas(16) uint32_t pal[16];
  uint8_t *pal_b = (uint8_t *)pal;
  int32_t p_rem = 64;
  uint64_t p_cur = pal_va;
  while (p_rem > 0) {
    uint64_t p_off = 0;
    const int32_t pn = gva_sc_read(&p_sc, p_cur, p_rem, &p_off);
    if (pn <= 0) return pn < 0 ? pn : 1;
    if (chk_dn >= 4 && chk_d + (uint64_t)(uint32_t)chk_dn > p_off && p_off + (uint64_t)(uint32_t)pn > chk_d) {
      return 1;
    }
    int32_t i = 0;
    for (; i + 16 <= pn; i += 16) wasm_v128_store(pal_b + i, back_load_v128(p_off + (uint64_t)i));
    for (; i + 4 <= pn; i += 4) *(uint32_t *)(pal_b + i) = back_load_u32(p_off + (uint64_t)i);
    for (; i < pn; ++i) pal_b[i] = (uint8_t)back_load_u8(p_off + (uint64_t)i);
    pal_b += pn;
    p_cur += (uint64_t)(uint32_t)pn;
    p_rem -= pn;
  }
  v128_t p0 = wasm_v128_load(&pal[0]);
  v128_t p1 = wasm_v128_load(&pal[4]);
  v128_t p2 = wasm_v128_load(&pal[8]);
  v128_t p3 = wasm_v128_load(&pal[12]);
  if (alpha_mode == 0) {
    const v128_t v_rgb = wasm_i32x4_splat(0x00ffffff);
    p0 = wasm_v128_and(p0, v_rgb); p1 = wasm_v128_and(p1, v_rgb);
    p2 = wasm_v128_and(p2, v_rgb); p3 = wasm_v128_and(p3, v_rgb);
  } else if (alpha_mode == 2) {
    const v128_t v_a = wasm_i32x4_splat((int32_t)0xff000000u);
    p0 = wasm_v128_or(p0, v_a); p1 = wasm_v128_or(p1, v_a);
    p2 = wasm_v128_or(p2, v_a); p3 = wasm_v128_or(p3, v_a);
  }
  wasm_v128_store(&pal[0], p0);
  wasm_v128_store(&pal[4], p1);
  wasm_v128_store(&pal[8], p2);
  wasm_v128_store(&pal[12], p3);
  const v128_t b01 = wasm_i8x16_shuffle(p0, p1, 0,4,8,12, 16,20,24,28, 0,0,0,0, 0,0,0,0);
  const v128_t b23 = wasm_i8x16_shuffle(p2, p3, 0,4,8,12, 16,20,24,28, 0,0,0,0, 0,0,0,0);
  const v128_t v_pal_b = wasm_i8x16_shuffle(b01, b23, 0,1,2,3,4,5,6,7, 16,17,18,19,20,21,22,23);
  const v128_t g01 = wasm_i8x16_shuffle(p0, p1, 1,5,9,13, 17,21,25,29, 0,0,0,0, 0,0,0,0);
  const v128_t g23 = wasm_i8x16_shuffle(p2, p3, 1,5,9,13, 17,21,25,29, 0,0,0,0, 0,0,0,0);
  const v128_t v_pal_g = wasm_i8x16_shuffle(g01, g23, 0,1,2,3,4,5,6,7, 16,17,18,19,20,21,22,23);
  const v128_t r01 = wasm_i8x16_shuffle(p0, p1, 2,6,10,14, 18,22,26,30, 0,0,0,0, 0,0,0,0);
  const v128_t r23 = wasm_i8x16_shuffle(p2, p3, 2,6,10,14, 18,22,26,30, 0,0,0,0, 0,0,0,0);
  const v128_t v_pal_r = wasm_i8x16_shuffle(r01, r23, 0,1,2,3,4,5,6,7, 16,17,18,19,20,21,22,23);
  const v128_t a01 = wasm_i8x16_shuffle(p0, p1, 3,7,11,15, 19,23,27,31, 0,0,0,0, 0,0,0,0);
  const v128_t a23 = wasm_i8x16_shuffle(p2, p3, 3,7,11,15, 19,23,27,31, 0,0,0,0, 0,0,0,0);
  const v128_t v_pal_a = wasm_i8x16_shuffle(a01, a23, 0,1,2,3,4,5,6,7, 16,17,18,19,20,21,22,23);
  const v128_t v_0f = wasm_i8x16_splat(0x0f);

  gva_dual_cursor_t dc;
  gva_dc_init_2d_bsc(&dc, dst_va, d_rb, h, dst_stride, src_va, s_rb, src_stride, bsc);
  for (int32_t y = 0; y < h; ++y) {
    gva_dc_seek(&dc, dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride),
                     src_va + (uint64_t)((int64_t)y * (int64_t)src_stride));
    int32_t rem_px = w;
    int32_t nib = 0;
    while (rem_px > 0) {
      if (nib == 0 && rem_px >= 2) {
        const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
        const int32_t s_req = ((rem_px + 1) >> 1) > 65536 ? 65536 : ((rem_px + 1) >> 1);
        const int32_t erc = gva_dc_ensure(&dc, d_req, 8, s_req, 1);
        if (erc == 1) return 1;
        if (erc < 0) return erc;
        if (erc == 0) {
          int32_t c_even = (dc.d_rem >> 2) & ~1;
          const int32_t s_px = dc.s_rem << 1;
          if (s_px < c_even) c_even = s_px;
          if (c_even > (rem_px & ~1)) c_even = (rem_px & ~1);
          const uint64_t d = dc.d_off, s = dc.s_off;
          int32_t x = 0;
          for (; x + 32 <= c_even; x += 32) {
            const v128_t sb = back_load_v128(s + (uint64_t)(x >> 1));
            emit_16_pal4_px_a(d + (uint64_t)(x * 4), sb, v_pal_b, v_pal_g, v_pal_r, v_pal_a, v_0f);
            emit_16_pal4_px_a(d + (uint64_t)((x + 16) * 4),
                wasm_i8x16_shuffle(sb, sb, 8,9,10,11,12,13,14,15, 0,0,0,0,0,0,0,0),
                v_pal_b, v_pal_g, v_pal_r, v_pal_a, v_0f);
          }
          for (; x + 16 <= c_even; x += 16) {
            const uint64_t s8 = (uint64_t)back_load_u32(s + (uint64_t)(x >> 1)) |
                                ((uint64_t)back_load_u32(s + (uint64_t)((x >> 1) + 4)) << 32);
            emit_16_pal4_px_a(d + (uint64_t)(x * 4), wasm_i64x2_splat((int64_t)s8),
                v_pal_b, v_pal_g, v_pal_r, v_pal_a, v_0f);
          }
          #pragma clang loop vectorize(disable) unroll(disable)
          for (; x < c_even; x += 2) {
            const uint32_t b = back_load_u8(s + (uint64_t)(x >> 1));
            const uint64_t da = d + (uint64_t)(x * 4);
            back_store_u32(da,      pal[(b >> 4) & 0xfu]);
            back_store_u32(da + 4u, pal[b & 0xfu]);
          }
          gva_dc_advance(&dc, c_even * 4, c_even >> 1);
          rem_px -= c_even;
          continue;
        }
      }
      uint64_t s0 = 0, d0 = 0;
      if (gva_sc_read(&dc.s_sc, dc.s_va, 1, &s0) < 1) return 1;
      const uint32_t b = back_load_u8(s0);
      const uint32_t idx = nib ? (b & 0xfu) : ((b >> 4) & 0xfu);
      const uint32_t px = pal[idx];
      if (gva_sc_write(&dc.d_sc, dc.d_va, 4, &d0) >= 4) {
        if (d0 + 4u > s0 && s0 + 1u > d0) return 1;
        back_store_u32(d0, px);
      } else {
        uint64_t d_offs[4];
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t k = 0; k < 4; ++k) {
          if (gva_sc_write(&dc.d_sc, dc.d_va + (uint64_t)k, 1, &d_offs[k]) < 1) return 1;
          if (d_offs[k] == s0) return 1;
        }
        back_store_u8(d_offs[0], px & 0xffu);
        back_store_u8(d_offs[1], (px >> 8) & 0xffu);
        back_store_u8(d_offs[2], (px >> 16) & 0xffu);
        back_store_u8(d_offs[3], (px >> 24) & 0xffu);
      }
      dc.d_va += 4u; dc.d_rem = 0;
      if (nib) { nib = 0; dc.s_va += 1u; dc.s_rem = 0; } else { nib = 1; }
      rem_px -= 1;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_4_to_8888(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    uint64_t pal_va, int32_t w, int32_t h) {
  return convert_pal4_to_32_bsc(dst_va, dst_stride, src_va, src_stride, pal_va, w, h, 0, NULL);
}

/* v128 i8x16.swizzle 32bpp channel-permutation converter (in-place or out-of-place):
 *   mode 0: BGRA <-> RGBA, mode 1: BGRA -> RGBX (a=0xff),
 *   mode 2: ARGB -> BGRA,  mode 3: ABGR -> BGRA. */
__attribute__((noinline))
static int32_t swizzle_rgba_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 || mode < 0 || mode > 3) return 2;
  const int32_t row_bytes = w * 4;
  const int in_place = (dst_va == src_va && d_stride == s_stride);
  int32_t prc = batch_preflight_w(bsc, dst_va, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  if (!in_place) {
    prc = batch_preflight_r(bsc, src_va, row_bytes, h, s_stride);
    if (prc < 0) return prc;
  }
  const v128_t sh = (mode == 2)
      ? wasm_i8x16_make(3,2,1,0, 7,6,5,4, 11,10,9,8, 15,14,13,12)
      : (mode == 3)
          ? wasm_i8x16_make(1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12)
          : wasm_i8x16_make(2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
  const uint32_t a_or = (mode == 1) ? UINT32_C(0xff000000) : 0u;
  const v128_t va_or = wasm_i32x4_splat((int32_t)a_or);
  const int32_t is_contig = (d_stride == row_bytes && s_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, is_contig ? rlen : row_bytes, rows, d_stride, bsc);
  if (!in_place) {
    gva_sc_init_bsc(&s_sc, src_va, is_contig ? rlen : row_bytes, rows, s_stride, bsc);
  }
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0, s = 0;
      int32_t n = 0;
      if (in_place) {
        n = gva_sc_write(&d_sc, d_va, rem, &d);
        s = d;
      } else {
        uint64_t offs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
        d = offs[0]; s = offs[1];
      }
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      int32_t i = 0;
      for (; i + 16 <= chunk; i += 16) {
        v128_t v = wasm_i8x16_swizzle(back_load_v128(s + (uint64_t)i), sh);
        if (mode == 1) v = wasm_v128_or(v, va_or);
        back_store_v128(d + (uint64_t)i, v);
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; i < chunk; i += 4) {
        const uint32_t p = back_load_u32(s + (uint64_t)i);
        const uint32_t b0 = p & 0xffu, b1 = (p >> 8) & 0xffu, b2 = (p >> 16) & 0xffu, b3 = p >> 24;
        uint32_t o = 0u;
        if (mode == 0) o = b2 | (b1 << 8) | (b0 << 16) | (b3 << 24);
        else if (mode == 1) o = b2 | (b1 << 8) | (b0 << 16) | UINT32_C(0xff000000);
        else if (mode == 2) o = b3 | (b2 << 8) | (b1 << 16) | (b0 << 24);
        else o = b1 | (b2 << 8) | (b3 << 16) | (b0 << 24);
        back_store_u32(d + (uint64_t)i, o);
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline v128_t div255_floor_u16x8(v128_t x) {
  const v128_t t = wasm_i16x8_add(x, wasm_i16x8_splat(1));
  return wasm_u16x8_shr(wasm_i16x8_add(t, wasm_u16x8_shr(t, 8)), 8);
}

static inline uint32_t div255_floor_u32(uint32_t x) {
  const uint32_t t = x + 1u;
  return (t + (t >> 8)) >> 8;
}

/* Constant-alpha GdiAlphaBlend (AC_SRC_ALPHA == 0):
 *   dst = (src * sca + dst * (255 - sca)) / 255 with exact ((x+1)+((x+1)>>8))>>8
 *   - 8 px/iter pure i16x8.mul + i16x8.add + i16x8.shr_u over page_slice_rw_span
 *   - ZERO per-pixel alpha extraction/splat, ZERO extract_lane/replace_lane!
 *   - Rejects alias overlap (rc=1, 0 writes), COW_RO=-5, code_flag=-6 */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_const_alpha_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h, int32_t sca) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (dst_stride & 3) != 0 || (src_stride & 3) != 0 ||
      sca < 0 || sca > 255) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = simd_preflight_w(dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va, row_bytes, h, src_stride);
  if (prc < 0) return prc;
  const uint32_t sa = (uint32_t)sca, ia = 255u - sa;
  const v128_t v_sa = wasm_i16x8_splat((int16_t)sa);
  const v128_t v_ia = wasm_i16x8_splat((int16_t)ia);
  const int32_t is_contig = (dst_stride == row_bytes && src_stride == row_bytes &&
                             (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)src_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw_span(d_va, s_va, rem, offs);
      if (n <= 0) return 1;
      const int32_t chunk = n & ~3;
      if (chunk == 0) {
        /* Unaligned single-pixel cross-page straddle fallback (4 bytes). */
        uint64_t d_offs[4], s_offs[4];
        for (int32_t k = 0; k < 4; ++k) {
          if (gva_ps_write_span(d_va + (uint64_t)k, 1, &d_offs[k]) < 1) return 1;
          if (gva_ps_read_span(s_va + (uint64_t)k, 1, &s_offs[k]) < 1) return 1;
        }
        for (int32_t k = 0; k < 4; ++k) {
          for (int32_t j = 0; j < 4; ++j) {
            if (d_offs[k] == s_offs[j]) return 1;
          }
        }
        for (int32_t k = 0; k < 4; ++k) {
          const uint32_t db = back_load_u8(d_offs[k]);
          const uint32_t sb = back_load_u8(s_offs[k]);
          back_store_u8(d_offs[k], div255_floor_u32(sb * sa + db * ia));
        }
        d_va += 4u; s_va += 4u; rem -= 4;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      int32_t i = 0;
      for (; i + 32 <= chunk; i += 32) {
        const v128_t d0 = back_load_v128(d + (uint64_t)i);
        const v128_t s0 = back_load_v128(s + (uint64_t)i);
        const v128_t d1 = back_load_v128(d + (uint64_t)(i + 16));
        const v128_t s1 = back_load_v128(s + (uint64_t)(i + 16));
        const v128_t r0l = div255_floor_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(s0), v_sa),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d0), v_ia)));
        const v128_t r0h = div255_floor_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(s0), v_sa),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d0), v_ia)));
        const v128_t r1l = div255_floor_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(s1), v_sa),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d1), v_ia)));
        const v128_t r1h = div255_floor_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(s1), v_sa),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d1), v_ia)));
        back_store_v128(d + (uint64_t)i,        wasm_u8x16_narrow_i16x8(r0l, r0h));
        back_store_v128(d + (uint64_t)(i + 16), wasm_u8x16_narrow_i16x8(r1l, r1h));
      }
      for (; i + 16 <= chunk; i += 16) {
        const v128_t d0 = back_load_v128(d + (uint64_t)i);
        const v128_t s0 = back_load_v128(s + (uint64_t)i);
        const v128_t r0l = div255_floor_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(s0), v_sa),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d0), v_ia)));
        const v128_t r0h = div255_floor_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(s0), v_sa),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d0), v_ia)));
        back_store_v128(d + (uint64_t)i, wasm_u8x16_narrow_i16x8(r0l, r0h));
      }
      for (; i < chunk; i += 4) {
        const uint32_t dp = back_load_u32(d + (uint64_t)i);
        const uint32_t sp = back_load_u32(s + (uint64_t)i);
        const uint32_t ob = div255_floor_u32((sp & 0xffu) * sa + (dp & 0xffu) * ia);
        const uint32_t og = div255_floor_u32(((sp >> 8) & 0xffu) * sa + ((dp >> 8) & 0xffu) * ia);
        const uint32_t or_ = div255_floor_u32(((sp >> 16) & 0xffu) * sa + ((dp >> 16) & 0xffu) * ia);
        const uint32_t oa = div255_floor_u32((sp >> 24) * sa + (dp >> 24) * ia);
        back_store_u32(d + (uint64_t)i, ob | (og << 8) | (or_ << 16) | (oa << 24));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline int32_t cmat_ashr8_clamp_u8(int32_t acc) {
  const int32_t v = acc >= 0 ? (acc >> 8) : -(((-acc) + 255) >> 8);
  return v < 0 ? 0 : (v > 255 ? 255 : v);
}

/* Cold scalar tail/straddle fallback (reads staged mat via volatile ptr so LLVM never SROAs
 * mat[0..15] into 16 i16x8.extract_lane_s ops from the live m01/m23 SIMD registers). */
static inline uint32_t cmat_px_scalar(uint32_t p, const volatile int16_t *m) {
  const int32_t b = (int32_t)(p & 0xffu);
  const int32_t g = (int32_t)((p >> 8) & 0xffu);
  const int32_t r = (int32_t)((p >> 16) & 0xffu);
  const int32_t a = (int32_t)(p >> 24);
  const uint32_t ob = (uint32_t)cmat_ashr8_clamp_u8((int32_t)m[0] * b + (int32_t)m[1] * g + (int32_t)m[2] * r + (int32_t)m[3] * a);
  const uint32_t og = (uint32_t)cmat_ashr8_clamp_u8((int32_t)m[4] * b + (int32_t)m[5] * g + (int32_t)m[6] * r + (int32_t)m[7] * a);
  const uint32_t or_ = (uint32_t)cmat_ashr8_clamp_u8((int32_t)m[8] * b + (int32_t)m[9] * g + (int32_t)m[10] * r + (int32_t)m[11] * a);
  const uint32_t oa = (uint32_t)cmat_ashr8_clamp_u8((int32_t)m[12] * b + (int32_t)m[13] * g + (int32_t)m[14] * r + (int32_t)m[15] * a);
  return ob | (og << 8) | (or_ << 16) | (oa << 24);
}

static inline v128_t cmat_dot_row_x4(v128_t px01, v128_t px23, v128_t row) {
  const v128_t d01 = wasm_i32x4_dot_i16x8(px01, row);
  const v128_t d23 = wasm_i32x4_dot_i16x8(px23, row);
  const v128_t ev = wasm_i32x4_shuffle(d01, d23, 0, 2, 4, 6);
  const v128_t od = wasm_i32x4_shuffle(d01, d23, 1, 3, 5, 7);
  return wasm_i32x4_shr(wasm_i32x4_add(ev, od), 8);
}

/* 4x4 fixed-point 8.8 signed int16_t[16] BGRA color-matrix transform (Wine GDI+/Direct2D):
 *   - Stages 32-byte matrix ONCE via page_slice_read_span into _Alignas(16) stack
 *   - 4 px/iter full int32 precision via i32x4.dot_i16x8_s (zero int16 overflow for ANY
 *     int16_t coefficient [-32768..32767]!), arithmetic >> 8, exact [0, 255] saturation via
 *     i16x8.narrow_i32x4_s + u8x16.narrow_i16x8_u
 *   - Supports BOTH in-place (dst==src) and out-of-place (page_slice_rw_span)
 *   - Rejects dst vs src AND dst vs mat alias (rc=1, 0 writes), COW_RO=-5, code_flag=-6
 *   - ZERO extract_lane/replace_lane! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_color_matrix_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    uint64_t mat_va, int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  const int in_place = (dst_va == src_va && dst_stride == src_stride);
  if (in_place && h > 1 && dst_stride < row_bytes && dst_stride > -row_bytes) return 1;
  int32_t prc = simd_preflight_w(dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  if (!in_place) {
    prc = simd_preflight_r(src_va, row_bytes, h, src_stride);
    if (prc < 0) return prc;
  }
  prc = gva_preflight_read_span(mat_va, UINT64_C(32));
  if (prc < 0) return prc;

  /* Stage 32-byte 4x4 matrix once, checking dst first slice vs mat overlap. */
  uint64_t chk_d = 0;
  const int32_t chk_dn = gva_ps_write_span(dst_va, row_bytes, &chk_d);
  _Alignas(16) int16_t mat[16];
  uint8_t *mat_b = (uint8_t *)mat;
  int32_t m_rem = 32;
  uint64_t m_cur = mat_va;
  while (m_rem > 0) {
    uint64_t m_off = 0;
    const int32_t mn = gva_ps_read_span(m_cur, m_rem, &m_off);
    if (mn <= 0) return mn < 0 ? mn : 1;
    if (chk_dn >= 4 && chk_d + (uint64_t)(uint32_t)chk_dn > m_off && m_off + (uint64_t)(uint32_t)mn > chk_d) {
      return 1;
    }
    int32_t i = 0;
    for (; i + 16 <= mn; i += 16) wasm_v128_store(mat_b + i, back_load_v128(m_off + (uint64_t)i));
    for (; i + 4 <= mn; i += 4) *(uint32_t *)(mat_b + i) = back_load_u32(m_off + (uint64_t)i);
    for (; i < mn; ++i) mat_b[i] = (uint8_t)back_load_u8(m_off + (uint64_t)i);
    mat_b += mn;
    m_cur += (uint64_t)(uint32_t)mn;
    m_rem -= mn;
  }
  const v128_t m01 = wasm_v128_load(&mat[0]);
  const v128_t m23 = wasm_v128_load(&mat[8]);
  const v128_t row0 = wasm_i16x8_shuffle(m01, m01, 0, 1, 2, 3, 0, 1, 2, 3);
  const v128_t row1 = wasm_i16x8_shuffle(m01, m01, 4, 5, 6, 7, 4, 5, 6, 7);
  const v128_t row2 = wasm_i16x8_shuffle(m23, m23, 0, 1, 2, 3, 0, 1, 2, 3);
  const v128_t row3 = wasm_i16x8_shuffle(m23, m23, 4, 5, 6, 7, 4, 5, 6, 7);

  const int32_t is_contig = (dst_stride == row_bytes && src_stride == row_bytes &&
                             (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)src_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0, s = 0;
      int32_t n = 0;
      if (in_place) {
        n = gva_ps_write_span(d_va, rem, &d);
        s = d;
      } else {
        uint64_t offs[2];
        n = gva_ps_rw_span(d_va, s_va, rem, offs);
        d = offs[0]; s = offs[1];
      }
      if (n <= 0) return 1;
      const int32_t chunk = n & ~3;
      if (chunk == 0) {
        /* Unaligned single-pixel cross-page straddle fallback (4 bytes). */
        uint64_t d_offs[4], s_offs[4];
        for (int32_t k = 0; k < 4; ++k) {
          if (gva_ps_write_span(d_va + (uint64_t)k, 1, &d_offs[k]) < 1) return 1;
          if (in_place) {
            s_offs[k] = d_offs[k];
          } else {
            if (gva_ps_read_span(s_va + (uint64_t)k, 1, &s_offs[k]) < 1) return 1;
          }
        }
        if (!in_place) {
          for (int32_t k = 0; k < 4; ++k) {
            for (int32_t j = 0; j < 4; ++j) {
              if (d_offs[k] == s_offs[j]) return 1;
            }
          }
        }
        const uint32_t sp = back_load_u8(s_offs[0]) | (back_load_u8(s_offs[1]) << 8) |
                            (back_load_u8(s_offs[2]) << 16) | (back_load_u8(s_offs[3]) << 24);
        const uint32_t op = cmat_px_scalar(sp, mat);
        back_store_u8(d_offs[0], op & 0xffu);
        back_store_u8(d_offs[1], (op >> 8) & 0xffu);
        back_store_u8(d_offs[2], (op >> 16) & 0xffu);
        back_store_u8(d_offs[3], (op >> 24) & 0xffu);
        d_va += 4u; s_va += 4u; rem -= 4;
        continue;
      }
      int32_t i = 0;
      for (; i + 16 <= chunk; i += 16) {
        const v128_t sv = back_load_v128(s + (uint64_t)i);
        const v128_t px01 = wasm_u16x8_extend_low_u8x16(sv);
        const v128_t px23 = wasm_u16x8_extend_high_u8x16(sv);
        const v128_t sb = cmat_dot_row_x4(px01, px23, row0);
        const v128_t sg = cmat_dot_row_x4(px01, px23, row1);
        const v128_t sr = cmat_dot_row_x4(px01, px23, row2);
        const v128_t sa = cmat_dot_row_x4(px01, px23, row3);
        const v128_t bg16 = wasm_i16x8_narrow_i32x4(sb, sg);
        const v128_t ra16 = wasm_i16x8_narrow_i32x4(sr, sa);
        const v128_t bgra8 = wasm_u8x16_narrow_i16x8(bg16, ra16);
        back_store_v128(d + (uint64_t)i,
            wasm_i8x16_shuffle(bgra8, bgra8, 0,4,8,12, 1,5,9,13, 2,6,10,14, 3,7,11,15));
      }
      for (; i < chunk; i += 4) {
        back_store_u32(d + (uint64_t)i, cmat_px_scalar(back_load_u32(s + (uint64_t)i), mat));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline v128_t pd_alpha_splat_u16x8(v128_t p) {
  return wasm_i8x16_shuffle(p, p, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
}

static inline v128_t pd_blend_u16x8(v128_t d16, v128_t s16, v128_t v_255, int32_t mode) {
  if (mode == 0) {
    /* SRC_OVER: s + div255(d * (255 - sa)) */
    const v128_t inv = wasm_i16x8_sub(v_255, pd_alpha_splat_u16x8(s16));
    return wasm_i16x8_add(s16, div255_floor_u16x8(wasm_i16x8_mul(d16, inv)));
  } else if (mode == 1) {
    /* DST_OVER: d + div255(s * (255 - da)) */
    const v128_t inv = wasm_i16x8_sub(v_255, pd_alpha_splat_u16x8(d16));
    return wasm_i16x8_add(d16, div255_floor_u16x8(wasm_i16x8_mul(s16, inv)));
  } else if (mode == 2) {
    /* SRC_IN: div255(s * da) */
    return div255_floor_u16x8(wasm_i16x8_mul(s16, pd_alpha_splat_u16x8(d16)));
  } else {
    /* SRC_OUT: div255(s * (255 - da)) */
    const v128_t inv = wasm_i16x8_sub(v_255, pd_alpha_splat_u16x8(d16));
    return div255_floor_u16x8(wasm_i16x8_mul(s16, inv));
  }
}

__attribute__((noinline))
static uint32_t pd_blend_px_scalar(uint32_t dp, uint32_t sp, int32_t mode) {
  const uint32_t sa = sp >> 24, da = dp >> 24;
  uint32_t out = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t sh = 0; sh < 32; sh += 8) {
    const uint32_t dc = (dp >> sh) & 0xffu;
    const uint32_t sc = (sp >> sh) & 0xffu;
    uint32_t oc;
    if (mode == 0) oc = sc + div255_floor_u32(dc * (255u - sa));
    else if (mode == 1) oc = dc + div255_floor_u32(sc * (255u - da));
    else if (mode == 2) oc = div255_floor_u32(sc * da);
    else oc = div255_floor_u32(sc * (255u - da));
    if (oc > 255u) oc = 255u;
    out |= (oc << sh);
  }
  return out;
}

/* Premultiplied BGRA32 Porter-Duff compositing (GDI+/Direct2D/Cairo/Skia):
 *   mode=0 SRC_OVER, mode=1 DST_OVER, mode=2 SRC_IN, mode=3 SRC_OUT (invalid -> -2)
 *   Uses exact div255 ((x+1)+((x+1)>>8))>>8 + saturation clamp [0,255]
 *   8 px/iter pure i16x8.mul/add/shr_u over page_slice_rw_span
 *   ZERO extract_lane/replace_lane! Alias reject rc=1, COW_RO=-5, code_flag=-6. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_porter_duff_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h, int32_t mode) {
  if (mode < 0 || mode > 3) return -2;
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = simd_preflight_w(dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va, row_bytes, h, src_stride);
  if (prc < 0) return prc;
  const v128_t v_255 = wasm_i16x8_splat(255);
  const int32_t is_contig = (dst_stride == row_bytes && src_stride == row_bytes &&
                             (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)src_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw_span(d_va, s_va, rem, offs);
      if (n <= 0) return 1;
      const int32_t chunk = n & ~3;
      if (chunk == 0) {
        /* Unaligned single-pixel cross-page straddle fallback (4 bytes). */
        uint64_t d_offs[4], s_offs[4];
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t k = 0; k < 4; ++k) {
          if (gva_ps_write_span(d_va + (uint64_t)k, 1, &d_offs[k]) < 1) return 1;
          if (gva_ps_read_span(s_va + (uint64_t)k, 1, &s_offs[k]) < 1) return 1;
        }
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t k = 0; k < 4; ++k) {
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int32_t j = 0; j < 4; ++j) {
            if (d_offs[k] == s_offs[j]) return 1;
          }
        }
        const uint32_t dp = back_load_u8(d_offs[0]) | (back_load_u8(d_offs[1]) << 8) |
                            (back_load_u8(d_offs[2]) << 16) | (back_load_u8(d_offs[3]) << 24);
        const uint32_t sp = back_load_u8(s_offs[0]) | (back_load_u8(s_offs[1]) << 8) |
                            (back_load_u8(s_offs[2]) << 16) | (back_load_u8(s_offs[3]) << 24);
        const uint32_t op = pd_blend_px_scalar(dp, sp, mode);
        back_store_u8(d_offs[0], op & 0xffu);
        back_store_u8(d_offs[1], (op >> 8) & 0xffu);
        back_store_u8(d_offs[2], (op >> 16) & 0xffu);
        back_store_u8(d_offs[3], (op >> 24) & 0xffu);
        d_va += 4u; s_va += 4u; rem -= 4;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      int32_t i = 0;
      for (; i + 32 <= chunk; i += 32) {
        const v128_t d0 = back_load_v128(d + (uint64_t)i);
        const v128_t s0 = back_load_v128(s + (uint64_t)i);
        const v128_t d1 = back_load_v128(d + (uint64_t)(i + 16));
        const v128_t s1 = back_load_v128(s + (uint64_t)(i + 16));
        const v128_t r0l = pd_blend_u16x8(wasm_u16x8_extend_low_u8x16(d0), wasm_u16x8_extend_low_u8x16(s0), v_255, mode);
        const v128_t r0h = pd_blend_u16x8(wasm_u16x8_extend_high_u8x16(d0), wasm_u16x8_extend_high_u8x16(s0), v_255, mode);
        const v128_t r1l = pd_blend_u16x8(wasm_u16x8_extend_low_u8x16(d1), wasm_u16x8_extend_low_u8x16(s1), v_255, mode);
        const v128_t r1h = pd_blend_u16x8(wasm_u16x8_extend_high_u8x16(d1), wasm_u16x8_extend_high_u8x16(s1), v_255, mode);
        back_store_v128(d + (uint64_t)i,        wasm_u8x16_narrow_i16x8(r0l, r0h));
        back_store_v128(d + (uint64_t)(i + 16), wasm_u8x16_narrow_i16x8(r1l, r1h));
      }
      for (; i + 16 <= chunk; i += 16) {
        const v128_t d0 = back_load_v128(d + (uint64_t)i);
        const v128_t s0 = back_load_v128(s + (uint64_t)i);
        const v128_t r0l = pd_blend_u16x8(wasm_u16x8_extend_low_u8x16(d0), wasm_u16x8_extend_low_u8x16(s0), v_255, mode);
        const v128_t r0h = pd_blend_u16x8(wasm_u16x8_extend_high_u8x16(d0), wasm_u16x8_extend_high_u8x16(s0), v_255, mode);
        back_store_v128(d + (uint64_t)i, wasm_u8x16_narrow_i16x8(r0l, r0h));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; i < chunk; i += 4) {
        back_store_u32(d + (uint64_t)i, pd_blend_px_scalar(back_load_u32(d + (uint64_t)i), back_load_u32(s + (uint64_t)i), mode));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t rot90_copy_px(uint64_t d_va, uint64_t s_va) {
  uint64_t d_off = 0, s_off = 0;
  if (gva_ps_write_span(d_va, 4, &d_off) >= 4 && gva_ps_read_span(s_va, 4, &s_off) >= 4) {
    if (d_off + 4u > s_off && s_off + 4u > d_off) return 1;
    back_store_u32(d_off, back_load_u32(s_off));
    return 0;
  }
  uint64_t d_offs[4], s_offs[4];
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < 4; ++k) {
    if (gva_ps_write_span(d_va + (uint64_t)k, 1, &d_offs[k]) < 1) return 1;
    if (gva_ps_read_span(s_va + (uint64_t)k, 1, &s_offs[k]) < 1) return 1;
  }
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < 4; ++k) {
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t j = 0; j < 4; ++j) {
      if (d_offs[k] == s_offs[j]) return 1;
    }
  }
  back_store_u8(d_offs[0], back_load_u8(s_offs[0]));
  back_store_u8(d_offs[1], back_load_u8(s_offs[1]));
  back_store_u8(d_offs[2], back_load_u8(s_offs[2]));
  back_store_u8(d_offs[3], back_load_u8(s_offs[3]));
  return 0;
}

/* 90-degree CW (cw!=0) / CCW (cw==0) BGRA32 rotation via 4x4 in-register v128 transpose:
 *   - Source: src_w x src_h; Destination: src_h x src_w
 *   - 2-stage wasm_i32x4_shuffle transpose over page_slice_{read,write}_span
 *   - ZERO extract_lane/replace_lane! Checked fallback for edge tails & page straddles.
 *   - Strict alias reject rc=1, COW_RO=-5, code_flag=-6. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_rotate90_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t src_w, int32_t src_h, int32_t cw) {
  if (src_w <= 0 || src_h <= 0 ||
      (int64_t)src_w > (INT32_MAX / 4) || (int64_t)src_h > (INT32_MAX / 4) ||
      (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t dst_rb = src_h * 4;
  const int32_t src_rb = src_w * 4;
  int32_t prc = simd_preflight_w(dst_va, dst_rb, src_w, dst_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va, src_rb, src_h, src_stride);
  if (prc < 0) return prc;
  /* Fast upfront physical-page alias reject before any tile writes. */
  {
    uint64_t aoffs[2];
    const int32_t min_rb = dst_rb < src_rb ? dst_rb : src_rb;
    if (gva_ps_rw_span(dst_va, src_va, min_rb < 4096 ? min_rb : 4096, aoffs) <= 0) return 1;
  }

  const int32_t h4 = src_h & ~3;
  const int32_t w4 = src_w & ~3;
  for (int32_t sy = 0; sy < h4; sy += 4) {
    const uint64_t s_r0 = src_va + (uint64_t)((int64_t)(sy + 0) * (int64_t)src_stride);
    const uint64_t s_r1 = src_va + (uint64_t)((int64_t)(sy + 1) * (int64_t)src_stride);
    const uint64_t s_r2 = src_va + (uint64_t)((int64_t)(sy + 2) * (int64_t)src_stride);
    const uint64_t s_r3 = src_va + (uint64_t)((int64_t)(sy + 3) * (int64_t)src_stride);
    const int32_t dx0 = cw ? (src_h - 4 - sy) : sy;
    int32_t sx = 0;
    while (sx < w4) {
      uint64_t s_off[4];
      const int32_t rem_b = (w4 - sx) * 4;
      const int32_t sn0 = gva_ps_read_span(s_r0 + (uint64_t)(sx * 4), rem_b, &s_off[0]);
      const int32_t sn1 = gva_ps_read_span(s_r1 + (uint64_t)(sx * 4), rem_b, &s_off[1]);
      const int32_t sn2 = gva_ps_read_span(s_r2 + (uint64_t)(sx * 4), rem_b, &s_off[2]);
      const int32_t sn3 = gva_ps_read_span(s_r3 + (uint64_t)(sx * 4), rem_b, &s_off[3]);
      int32_t sn = sn0;
      if (sn1 < sn) sn = sn1;
      if (sn2 < sn) sn = sn2;
      if (sn3 < sn) sn = sn3;
      const int32_t s_tiles = sn >> 4;
      if (s_tiles <= 0) {
        /* Cross-page src tile fallback: copy 4x4 pixels checked individually. */
        for (int32_t ty = 0; ty < 4; ++ty) {
          for (int32_t tx = 0; tx < 4; ++tx) {
            const int32_t y = sy + ty, x = sx + tx;
            const int32_t dy = cw ? x : (src_w - 1 - x);
            const int32_t dx = cw ? (src_h - 1 - y) : y;
            const int32_t rc = rot90_copy_px(
                dst_va + (uint64_t)((int64_t)dy * (int64_t)dst_stride) + (uint64_t)(dx * 4),
                src_va + (uint64_t)((int64_t)y * (int64_t)src_stride) + (uint64_t)(x * 4));
            if (rc != 0) return rc;
          }
        }
        sx += 4;
        continue;
      }
      for (int32_t t = 0; t < s_tiles; ++t) {
        const int32_t tx0 = sx + t * 4;
        const int32_t dy0 = cw ? tx0 : (src_w - 4 - tx0);
        uint64_t d_off[4];
        int ok = 1;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t k = 0; k < 4; ++k) {
          const uint64_t d_va = dst_va + (uint64_t)((int64_t)(dy0 + k) * (int64_t)dst_stride) + (uint64_t)(dx0 * 4);
          if (gva_ps_write_span(d_va, 16, &d_off[k]) < 16) { ok = 0; break; }
        }
        if (ok) {
          const uint64_t so = (uint64_t)(t * 16);
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int32_t j = 0; j < 4; ++j) {
            #pragma clang loop vectorize(disable) unroll(disable)
            for (int32_t k = 0; k < 4; ++k) {
              if (d_off[j] + 16u > s_off[k] + so && s_off[k] + so + 16u > d_off[j]) return 1;
            }
          }
          const v128_t r0 = back_load_v128(s_off[0] + so);
          const v128_t r1 = back_load_v128(s_off[1] + so);
          const v128_t r2 = back_load_v128(s_off[2] + so);
          const v128_t r3 = back_load_v128(s_off[3] + so);
          if (cw) {
            const v128_t t0 = wasm_i32x4_shuffle(r3, r2, 0, 4, 1, 5);
            const v128_t t1 = wasm_i32x4_shuffle(r1, r0, 0, 4, 1, 5);
            const v128_t t2 = wasm_i32x4_shuffle(r3, r2, 2, 6, 3, 7);
            const v128_t t3 = wasm_i32x4_shuffle(r1, r0, 2, 6, 3, 7);
            back_store_v128(d_off[0], wasm_i32x4_shuffle(t0, t1, 0, 1, 4, 5));
            back_store_v128(d_off[1], wasm_i32x4_shuffle(t0, t1, 2, 3, 6, 7));
            back_store_v128(d_off[2], wasm_i32x4_shuffle(t2, t3, 0, 1, 4, 5));
            back_store_v128(d_off[3], wasm_i32x4_shuffle(t2, t3, 2, 3, 6, 7));
          } else {
            const v128_t t0 = wasm_i32x4_shuffle(r0, r1, 2, 6, 3, 7);
            const v128_t t1 = wasm_i32x4_shuffle(r2, r3, 2, 6, 3, 7);
            const v128_t t2 = wasm_i32x4_shuffle(r0, r1, 0, 4, 1, 5);
            const v128_t t3 = wasm_i32x4_shuffle(r2, r3, 0, 4, 1, 5);
            back_store_v128(d_off[0], wasm_i32x4_shuffle(t0, t1, 2, 3, 6, 7));
            back_store_v128(d_off[1], wasm_i32x4_shuffle(t0, t1, 0, 1, 4, 5));
            back_store_v128(d_off[2], wasm_i32x4_shuffle(t2, t3, 2, 3, 6, 7));
            back_store_v128(d_off[3], wasm_i32x4_shuffle(t2, t3, 0, 1, 4, 5));
          }
        } else {
          /* Cross-page dst tile fallback: copy 4x4 pixels checked individually. */
          for (int32_t ty = 0; ty < 4; ++ty) {
            for (int32_t tx = 0; tx < 4; ++tx) {
              const int32_t y = sy + ty, x = tx0 + tx;
              const int32_t dy = cw ? x : (src_w - 1 - x);
              const int32_t dx = cw ? (src_h - 1 - y) : y;
              const int32_t rc = rot90_copy_px(
                  dst_va + (uint64_t)((int64_t)dy * (int64_t)dst_stride) + (uint64_t)(dx * 4),
                  src_va + (uint64_t)((int64_t)y * (int64_t)src_stride) + (uint64_t)(x * 4));
              if (rc != 0) return rc;
            }
          }
        }
      }
      sx += s_tiles * 4;
    }
    /* Right-edge remainder columns (src_w % 4). */
    for (int32_t y = sy; y < sy + 4; ++y) {
      for (int32_t x = w4; x < src_w; ++x) {
        const int32_t dy = cw ? x : (src_w - 1 - x);
        const int32_t dx = cw ? (src_h - 1 - y) : y;
        const int32_t rc = rot90_copy_px(
            dst_va + (uint64_t)((int64_t)dy * (int64_t)dst_stride) + (uint64_t)(dx * 4),
            src_va + (uint64_t)((int64_t)y * (int64_t)src_stride) + (uint64_t)(x * 4));
        if (rc != 0) return rc;
      }
    }
  }
  /* Bottom-edge remainder rows (src_h % 4). */
  for (int32_t y = h4; y < src_h; ++y) {
    for (int32_t x = 0; x < src_w; ++x) {
      const int32_t dy = cw ? x : (src_w - 1 - x);
      const int32_t dx = cw ? (src_h - 1 - y) : y;
      const int32_t rc = rot90_copy_px(
          dst_va + (uint64_t)((int64_t)dy * (int64_t)dst_stride) + (uint64_t)(dx * 4),
          src_va + (uint64_t)((int64_t)y * (int64_t)src_stride) + (uint64_t)(x * 4));
      if (rc != 0) return rc;
    }
  }
  return 0;
}

typedef struct {
  int32_t y;
  int32_t x0;
  int32_t x1;
} kwfex_poly_span_t;

static inline int32_t poly_read_span_12(uint64_t s_va, kwfex_poly_span_t *out) {
  uint64_t off = 0;
  if (gva_ps_read_span(s_va, 12, &off) >= 12) {
    out->y  = (int32_t)back_load_u32(off);
    out->x0 = (int32_t)back_load_u32(off + 4u);
    out->x1 = (int32_t)back_load_u32(off + 8u);
    return 0;
  }
  uint8_t b[12];
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < 12; ++k) {
    uint64_t bo = 0;
    if (gva_ps_read_span(s_va + (uint64_t)k, 1, &bo) < 1) return -1;
    b[k] = (uint8_t)back_load_u8(bo);
  }
  out->y  = (int32_t)((uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24));
  out->x0 = (int32_t)((uint32_t)b[4] | ((uint32_t)b[5] << 8) | ((uint32_t)b[6] << 16) | ((uint32_t)b[7] << 24));
  out->x1 = (int32_t)((uint32_t)b[8] | ((uint32_t)b[9] << 8) | ((uint32_t)b[10] << 16) | ((uint32_t)b[11] << 24));
  return 0;
}

/* Batched Win32 HRGN/Polygon/Ellipse/RoundRect horizontal scanline span fill:
 *   - struct { int32_t y, x0, x1; } (12 B) in GuestVA
 *   - Phase 1: atomic preflight over ALL non-empty spans (zero partial writes on -1/-5/-6/rc=1)
 *     + dst vs spans overlap check
 *   - Phase 2: 64 B/iter 4x-unrolled wasm_v128_store (or back_fill_b for uniform-byte color)
 *   - ZERO extract_lane/replace_lane! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_poly_span_fill_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t spans_va, int32_t span_count, uint32_t color) {
  if (span_count < 0 || (dst_stride & 3) != 0) return 2;
  if (span_count == 0) return 0;
  int32_t prc = gva_preflight_read_span(spans_va, (uint64_t)(uint32_t)span_count * UINT64_C(12));
  if (prc < 0) return prc;

  /* Phase 1: preflight every non-empty span + reject dst vs spans overlap. */
  uint64_t cur_sp_va = 0, cur_sp_off = 0;
  int32_t cur_sp_rem = 0;
  for (int32_t s = 0; s < span_count; ++s) {
    const uint64_t sva = spans_va + (uint64_t)(uint32_t)s * UINT64_C(12);
    kwfex_poly_span_t sp;
    if (sva >= cur_sp_va && (sva - cur_sp_va) + 12u <= (uint64_t)(uint32_t)cur_sp_rem) {
      const uint64_t o = cur_sp_off + (sva - cur_sp_va);
      sp.y  = (int32_t)back_load_u32(o);
      sp.x0 = (int32_t)back_load_u32(o + 4u);
      sp.x1 = (int32_t)back_load_u32(o + 8u);
    } else {
      const int32_t rem_b = (int32_t)(((uint32_t)(span_count - s) > 340u) ? 4080u : ((uint32_t)(span_count - s) * 12u));
      const int32_t rn = gva_ps_read_span(sva, rem_b, &cur_sp_off);
      if (rn >= 12) {
        cur_sp_va = sva;
        cur_sp_rem = rn;
        sp.y  = (int32_t)back_load_u32(cur_sp_off);
        sp.x0 = (int32_t)back_load_u32(cur_sp_off + 4u);
        sp.x1 = (int32_t)back_load_u32(cur_sp_off + 8u);
      } else {
        cur_sp_rem = 0;
        const int32_t rrc = poly_read_span_12(sva, &sp);
        if (rrc < 0) return rrc;
      }
    }
    if (sp.x1 <= sp.x0) continue;
    const uint64_t w_len = (uint64_t)(uint32_t)(sp.x1 - sp.x0) * UINT64_C(4);
    const uint64_t d_va = dst_va + (uint64_t)((int64_t)sp.y * (int64_t)dst_stride + (int64_t)sp.x0 * 4);
    prc = gva_preflight_write_span(d_va, w_len);
    if (prc < 0) return prc;
    uint64_t aoffs[2];
    const int32_t chk_n = (int32_t)(w_len < 4096u ? w_len : 4096u);
    if (gva_ps_rw_span(d_va, sva, chk_n, aoffs) <= 0) return 1;
  }

  /* Phase 2: fill all non-empty spans at 64 B/iter 4x-unrolled v128. */
  const v128_t vc = wasm_i32x4_splat((int32_t)color);
  const int uniform_byte = (((color ^ (color >> 8)) & 0x00ffffffu) == 0u);
  const int32_t fill_byte = (int32_t)(color & 0xffu);
  cur_sp_va = 0; cur_sp_off = 0; cur_sp_rem = 0;
  for (int32_t s = 0; s < span_count; ++s) {
    const uint64_t sva = spans_va + (uint64_t)(uint32_t)s * UINT64_C(12);
    kwfex_poly_span_t sp;
    if (sva >= cur_sp_va && (sva - cur_sp_va) + 12u <= (uint64_t)(uint32_t)cur_sp_rem) {
      const uint64_t o = cur_sp_off + (sva - cur_sp_va);
      sp.y  = (int32_t)back_load_u32(o);
      sp.x0 = (int32_t)back_load_u32(o + 4u);
      sp.x1 = (int32_t)back_load_u32(o + 8u);
    } else {
      const int32_t rem_b = (int32_t)(((uint32_t)(span_count - s) > 340u) ? 4080u : ((uint32_t)(span_count - s) * 12u));
      const int32_t rn = gva_ps_read_span(sva, rem_b, &cur_sp_off);
      if (rn >= 12) {
        cur_sp_va = sva;
        cur_sp_rem = rn;
        sp.y  = (int32_t)back_load_u32(cur_sp_off);
        sp.x0 = (int32_t)back_load_u32(cur_sp_off + 4u);
        sp.x1 = (int32_t)back_load_u32(cur_sp_off + 8u);
      } else {
        cur_sp_rem = 0;
        const int32_t rrc = poly_read_span_12(sva, &sp);
        if (rrc < 0) return rrc;
      }
    }
    if (sp.x1 <= sp.x0) continue;
    uint64_t d_va = dst_va + (uint64_t)((int64_t)sp.y * (int64_t)dst_stride + (int64_t)sp.x0 * 4);
    int32_t rem = (sp.x1 - sp.x0) * 4;
    while (rem > 0) {
      uint64_t d = 0;
      const int32_t n = gva_ps_write_span(d_va, rem, &d);
      if (n <= 0) return 1;
      const int32_t chunk = n & ~3;
      if (chunk == 0) {
        uint64_t bo = 0;
        for (int32_t k = 0; k < 4; ++k) {
          if (gva_ps_write_span(d_va + (uint64_t)k, 1, &bo) < 1) return 1;
          back_store_u8(bo, (color >> (k * 8)) & 0xffu);
        }
        d_va += 4u; rem -= 4;
        continue;
      }
      if (uniform_byte) {
        back_fill_b(d, fill_byte, chunk);
      } else {
        int32_t i = 0;
        for (; i + 64 <= chunk; i += 64) {
          back_store_v128(d + (uint64_t)i,        vc);
          back_store_v128(d + (uint64_t)(i + 16), vc);
          back_store_v128(d + (uint64_t)(i + 32), vc);
          back_store_v128(d + (uint64_t)(i + 48), vc);
        }
        for (; i + 16 <= chunk; i += 16) back_store_v128(d + (uint64_t)i, vc);
        for (; i < chunk; i += 4) back_store_u32(d + (uint64_t)i, color);
      }
      d_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline int32_t blur_stage_row_sc(
    gva_span_cache_t *s_sc, uint32_t *dst_buf, uint64_t src_row_va, int32_t w, int32_t x0, int32_t sw) {
  /* Stage [x0-1 .. x0+sw] (clamped to [0..w-1]) into dst_buf[0 .. sw+1], padded to mult of 4. */
  const int32_t rx0 = x0 > 0 ? (x0 - 1) : 0;
  const int32_t rx1 = (x0 + sw) < w ? (x0 + sw) : (w - 1);
  uint32_t *wp = dst_buf + (x0 > 0 ? 0 : 1);
  uint64_t s_va = src_row_va + (uint64_t)(rx0 * 4);
  int32_t rem = (rx1 - rx0 + 1) * 4;
  while (rem > 0) {
    uint64_t s_off = 0;
    const int32_t n = gva_sc_read(s_sc, s_va, rem, &s_off);
    if (n <= 0) return n < 0 ? n : 1;
    uint8_t *wb = (uint8_t *)wp;
    int32_t i = 0;
    for (; i + 16 <= n; i += 16) wasm_v128_store(wb + i, back_load_v128(s_off + (uint64_t)i));
    for (; i + 4 <= n; i += 4) *(uint32_t *)(wb + i) = back_load_u32(s_off + (uint64_t)i);
    for (; i < n; ++i) wb[i] = (uint8_t)back_load_u8(s_off + (uint64_t)i);
    wp = (uint32_t *)((uint8_t *)wp + n);
    s_va += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  if (x0 == 0) dst_buf[0] = dst_buf[1];
  if (x0 + sw == w) dst_buf[sw + 1] = dst_buf[sw];
  /* Safe padding beyond sw+1 for 4-px aligned SIMD loads. */
  const uint32_t last_px = dst_buf[sw + 1];
  dst_buf[sw + 2] = last_px;
  dst_buf[sw + 3] = last_px;
  dst_buf[sw + 4] = last_px;
  dst_buf[sw + 5] = last_px;
  return 0;
}

static inline int32_t blur_stage_row(uint32_t *dst_buf, uint64_t src_row_va, int32_t w, int32_t x0, int32_t sw) {
  gva_span_cache_t s_sc;
  gva_sc_init(&s_sc, src_row_va, w * 4, 1, 0);
  return blur_stage_row_sc(&s_sc, dst_buf, src_row_va, w, x0, sw);
}

static inline v128_t div9_u16x8(v128_t x) {
  const v128_t k = wasm_i16x8_splat(7282);
  const v128_t lo = wasm_u32x4_shr(wasm_u32x4_extmul_low_u16x8(x, k), 16);
  const v128_t hi = wasm_u32x4_shr(wasm_u32x4_extmul_high_u16x8(x, k), 16);
  return wasm_u16x8_narrow_i32x4(lo, hi);
}

static inline v128_t div25_u16x8(v128_t x) {
  /* Exact floor(x / 25) for all 0 <= x <= 6387 (5*5*255 + 12 = 6387). */
  const v128_t k = wasm_i16x8_splat(5243);
  const v128_t lo = wasm_u32x4_shr(wasm_u32x4_extmul_low_u16x8(x, k), 17);
  const v128_t hi = wasm_u32x4_shr(wasm_u32x4_extmul_high_u16x8(x, k), 17);
  return wasm_u16x8_narrow_i32x4(lo, hi);
}

static inline int32_t blur_stage_row_r2_sc(
    gva_span_cache_t *s_sc, uint32_t *dst_buf, uint64_t src_row_va, int32_t w, int32_t x0, int32_t sw) {
  /* Stage [x0-2 .. x0+sw+1] (clamped to [0..w-1]) into dst_buf[0 .. sw+3], padded to mult of 4. */
  const int32_t lx_pad = (x0 >= 2) ? 0 : (2 - x0);
  const int32_t rx0 = (x0 >= 2) ? (x0 - 2) : 0;
  const int32_t rx1 = (x0 + sw + 1) < w ? (x0 + sw + 1) : (w - 1);
  uint32_t *wp = dst_buf + lx_pad;
  uint64_t s_va = src_row_va + (uint64_t)(rx0 * 4);
  int32_t rem = (rx1 - rx0 + 1) * 4;
  while (rem > 0) {
    uint64_t s_off = 0;
    const int32_t n = gva_sc_read(s_sc, s_va, rem, &s_off);
    if (n <= 0) return n < 0 ? n : 1;
    uint8_t *wb = (uint8_t *)wp;
    int32_t i = 0;
    for (; i + 16 <= n; i += 16) wasm_v128_store(wb + i, back_load_v128(s_off + (uint64_t)i));
    for (; i + 4 <= n; i += 4) *(uint32_t *)(wb + i) = back_load_u32(s_off + (uint64_t)i);
    for (; i < n; ++i) wb[i] = (uint8_t)back_load_u8(s_off + (uint64_t)i);
    wp = (uint32_t *)((uint8_t *)wp + n);
    s_va += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  const uint32_t first_px = dst_buf[lx_pad];
  for (int32_t p = 0; p < lx_pad; ++p) dst_buf[p] = first_px;
  const int32_t valid_end = lx_pad + (rx1 - rx0 + 1);
  const uint32_t last_px = dst_buf[valid_end - 1];
  for (int32_t p = valid_end; p < sw + 12; ++p) dst_buf[p] = last_px;
  return 0;
}

/* Exact 3x3 RGBA box blur ((sum_9 + 4) / 9 per channel, clamp-to-edge borders), bsc-hoisted. */
__attribute__((noinline))
static int32_t box_blur_3x3_32_bsc(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, row_bytes, h, src_stride);
  if (prc < 0) return prc;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_bytes, h, dst_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_bytes, h, src_stride, bsc);
  {
    uint64_t aoffs[2];
    if (gva_sc_rw(&d_sc, &s_sc, dst_va, src_va, row_bytes < 4096 ? row_bytes : 4096, aoffs) <= 0) return 1;
  }

  enum { BLUR_STRIP = 256, BLUR_CAP = 264 };
  _Alignas(16) uint32_t ring[3][BLUR_CAP];
  _Alignas(16) uint16_t vsum[BLUR_CAP * 4];
  _Alignas(16) uint32_t out_row[BLUR_CAP];
  const v128_t v_4 = wasm_i16x8_splat(4);

  for (int32_t x0 = 0; x0 < w; x0 += BLUR_STRIP) {
    const int32_t sw = (w - x0) < BLUR_STRIP ? (w - x0) : BLUR_STRIP;
    const int32_t s_pad = (sw + 5) & ~3;
    int32_t rc = blur_stage_row_sc(&s_sc, ring[1], src_va, w, x0, sw);
    if (rc != 0) return rc;
    int32_t idx_t = 1, idx_m = 1, idx_b = 1;
    if (h > 1) {
      rc = blur_stage_row_sc(&s_sc, ring[2], src_va + (uint64_t)(int64_t)src_stride, w, x0, sw);
      if (rc != 0) return rc;
      idx_b = 2;
    }
    for (int32_t y = 0; y < h; ++y) {
      const uint32_t *rt = ring[idx_t];
      const uint32_t *rm = ring[idx_m];
      const uint32_t *rb = ring[idx_b];
      /* Vertical 3-row sum: exact uint16x8 per channel (max 3*255 = 765). */
      for (int32_t x = 0; x < s_pad; x += 4) {
        const v128_t t = wasm_v128_load(&rt[x]);
        const v128_t m = wasm_v128_load(&rm[x]);
        const v128_t b = wasm_v128_load(&rb[x]);
        const v128_t lo = wasm_i16x8_add(
            wasm_i16x8_add(wasm_u16x8_extend_low_u8x16(t), wasm_u16x8_extend_low_u8x16(m)),
            wasm_u16x8_extend_low_u8x16(b));
        const v128_t hi = wasm_i16x8_add(
            wasm_i16x8_add(wasm_u16x8_extend_high_u8x16(t), wasm_u16x8_extend_high_u8x16(m)),
            wasm_u16x8_extend_high_u8x16(b));
        wasm_v128_store(&vsum[x * 4], lo);
        wasm_v128_store(&vsum[(x + 2) * 4], hi);
      }
      /* Horizontal 3-tap sum + exact round(sum_9 / 9) -> out_row (zero scalar tail!). */
      for (int32_t x = 0; x < sw; x += 4) {
        const v128_t s01 = wasm_i16x8_add(
            wasm_i16x8_add(wasm_v128_load(&vsum[x * 4]), wasm_v128_load(&vsum[(x + 1) * 4])),
            wasm_i16x8_add(wasm_v128_load(&vsum[(x + 2) * 4]), v_4));
        const v128_t s23 = wasm_i16x8_add(
            wasm_i16x8_add(wasm_v128_load(&vsum[(x + 2) * 4]), wasm_v128_load(&vsum[(x + 3) * 4])),
            wasm_i16x8_add(wasm_v128_load(&vsum[(x + 4) * 4]), v_4));
        wasm_v128_store(&out_row[x], wasm_u8x16_narrow_i16x8(div9_u16x8(s01), div9_u16x8(s23)));
      }
      /* Write exact sw*4 bytes to dst_va row y. */
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      /* Advance rolling ring (clamp bottom edge at y == h - 1). */
      if (y + 1 < h) {
        const int32_t recycle = (y == 0) ? 0 : idx_t;
        idx_t = idx_m;
        idx_m = idx_b;
        if (y + 2 < h) {
          rc = blur_stage_row_sc(&s_sc, ring[recycle], src_va + (uint64_t)((int64_t)(y + 2) * (int64_t)src_stride), w, x0, sw);
          if (rc != 0) return rc;
          idx_b = recycle;
        }
      }
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_box_blur_3x3_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h) {
  return box_blur_3x3_32_bsc(dst_va, dst_stride, src_va, src_stride, w, h, NULL);
}

/* Exact 5x5 RGBA box blur ((sum_25 + 12) / 25 per channel, clamp-to-edge borders), bsc-hoisted. */
__attribute__((noinline))
static int32_t box_blur_5x5_32_bsc(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (dst_stride & 3) != 0 || (src_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, row_bytes, h, src_stride);
  if (prc < 0) return prc;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_bytes, h, dst_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_bytes, h, src_stride, bsc);
  {
    uint64_t aoffs[2];
    if (gva_sc_rw(&d_sc, &s_sc, dst_va, src_va, row_bytes < 4096 ? row_bytes : 4096, aoffs) <= 0) return 1;
  }

  enum { BLUR_STRIP = 256, BLUR_CAP = 272 };
  _Alignas(16) uint32_t rows[5][BLUR_CAP];
  _Alignas(16) uint16_t vsum[BLUR_CAP * 4];
  _Alignas(16) uint32_t out_row[BLUR_CAP];
  const v128_t v_12 = wasm_i16x8_splat(12);

  for (int32_t x0 = 0; x0 < w; x0 += BLUR_STRIP) {
    const int32_t sw = (w - x0) < BLUR_STRIP ? (w - x0) : BLUR_STRIP;
    const int32_t s_pad = (sw + 7) & ~3;
    /* Pre-stage rows 0..min(2, h-1) once; roll 1 new row (y+3) into slot ((y+3)%5) per iteration. */
    const int32_t pre_h = h < 3 ? h : 3;
    for (int32_t py = 0; py < pre_h; ++py) {
      const int32_t rc = blur_stage_row_r2_sc(&s_sc, rows[py],
          src_va + (uint64_t)((int64_t)py * (int64_t)src_stride), w, x0, sw);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      int32_t sy0 = y - 2; if (sy0 < 0) sy0 = 0;
      int32_t sy1 = y - 1; if (sy1 < 0) sy1 = 0;
      int32_t sy2 = y;
      int32_t sy3 = y + 1; if (sy3 >= h) sy3 = h - 1;
      int32_t sy4 = y + 2; if (sy4 >= h) sy4 = h - 1;
      const uint32_t *p0 = rows[sy0 % 5];
      const uint32_t *p1 = rows[sy1 % 5];
      const uint32_t *p2 = rows[sy2 % 5];
      const uint32_t *p3 = rows[sy3 % 5];
      const uint32_t *p4 = rows[sy4 % 5];
      for (int32_t x = 0; x < s_pad; x += 4) {
        const v128_t r0 = wasm_v128_load(&p0[x]);
        const v128_t r1 = wasm_v128_load(&p1[x]);
        const v128_t r2 = wasm_v128_load(&p2[x]);
        const v128_t r3 = wasm_v128_load(&p3[x]);
        const v128_t r4 = wasm_v128_load(&p4[x]);
        const v128_t lo = wasm_i16x8_add(
            wasm_i16x8_add(wasm_u16x8_extend_low_u8x16(r0), wasm_u16x8_extend_low_u8x16(r1)),
            wasm_i16x8_add(wasm_u16x8_extend_low_u8x16(r2),
                wasm_i16x8_add(wasm_u16x8_extend_low_u8x16(r3), wasm_u16x8_extend_low_u8x16(r4))));
        const v128_t hi = wasm_i16x8_add(
            wasm_i16x8_add(wasm_u16x8_extend_high_u8x16(r0), wasm_u16x8_extend_high_u8x16(r1)),
            wasm_i16x8_add(wasm_u16x8_extend_high_u8x16(r2),
                wasm_i16x8_add(wasm_u16x8_extend_high_u8x16(r3), wasm_u16x8_extend_high_u8x16(r4))));
        wasm_v128_store(&vsum[x * 4], lo);
        wasm_v128_store(&vsum[(x + 2) * 4], hi);
      }
      for (int32_t x = 0; x < sw; x += 4) {
        const v128_t s01 = wasm_i16x8_add(
            wasm_i16x8_add(wasm_v128_load(&vsum[x * 4]), wasm_v128_load(&vsum[(x + 1) * 4])),
            wasm_i16x8_add(wasm_v128_load(&vsum[(x + 2) * 4]),
                wasm_i16x8_add(wasm_v128_load(&vsum[(x + 3) * 4]),
                    wasm_i16x8_add(wasm_v128_load(&vsum[(x + 4) * 4]), v_12))));
        const v128_t s23 = wasm_i16x8_add(
            wasm_i16x8_add(wasm_v128_load(&vsum[(x + 2) * 4]), wasm_v128_load(&vsum[(x + 3) * 4])),
            wasm_i16x8_add(wasm_v128_load(&vsum[(x + 4) * 4]),
                wasm_i16x8_add(wasm_v128_load(&vsum[(x + 5) * 4]),
                    wasm_i16x8_add(wasm_v128_load(&vsum[(x + 6) * 4]), v_12))));
        wasm_v128_store(&out_row[x], wasm_u8x16_narrow_i16x8(div25_u16x8(s01), div25_u16x8(s23)));
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      if (y + 3 < h) {
        const int32_t ny = y + 3;
        const int32_t rc = blur_stage_row_r2_sc(&s_sc, rows[ny % 5],
            src_va + (uint64_t)((int64_t)ny * (int64_t)src_stride), w, x0, sw);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

/* Programmable 3x3 BGRA32 convolution using 3-row modulo-3 rolling ring buffer + i16x8 SIMD:
 *   mode 0: Sharpen [0,-1,0; -1,5,-1; 0,-1,0]
 *   mode 1: Emboss  [-2,-1,0; -1,1,1; 0,1,2] + 128
 *   mode 2: Sobel   |Gx| + |Gy| (L1 edge magnitude)
 * Preserves center pixel alpha byte verbatim; clamps RGB to [0, 255] via u8x16.narrow. */
static inline v128_t conv3x3_eval_i16x8(
    int32_t mode,
    v128_t tl, v128_t tc, v128_t tr,
    v128_t ml, v128_t mc, v128_t mr,
    v128_t bl, v128_t bc, v128_t br,
    v128_t v_5, v128_t v_128) {
  if (mode == 0) {
    return wasm_i16x8_sub(wasm_i16x8_mul(mc, v_5),
        wasm_i16x8_add(wasm_i16x8_add(tc, bc), wasm_i16x8_add(ml, mr)));
  } else if (mode == 1) {
    const v128_t neg = wasm_i16x8_add(wasm_i16x8_shl(tl, 1), wasm_i16x8_add(tc, ml));
    const v128_t pos = wasm_i16x8_add(wasm_i16x8_add(mc, mr),
        wasm_i16x8_add(bc, wasm_i16x8_shl(br, 1)));
    return wasm_i16x8_add(wasm_i16x8_sub(pos, neg), v_128);
  } else {
    const v128_t gx = wasm_i16x8_sub(
        wasm_i16x8_add(tr, wasm_i16x8_add(wasm_i16x8_shl(mr, 1), br)),
        wasm_i16x8_add(tl, wasm_i16x8_add(wasm_i16x8_shl(ml, 1), bl)));
    const v128_t gy = wasm_i16x8_sub(
        wasm_i16x8_add(bl, wasm_i16x8_add(wasm_i16x8_shl(bc, 1), br)),
        wasm_i16x8_add(tl, wasm_i16x8_add(wasm_i16x8_shl(tc, 1), tr)));
    return wasm_i16x8_add(wasm_i16x8_abs(gx), wasm_i16x8_abs(gy));
  }
}

__attribute__((noinline))
static int32_t convolve_3x3_sharpen_edge_32_bsc(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t src_va, int32_t src_stride,
    int32_t w, int32_t h, int32_t mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (dst_stride & 3) != 0 || (src_stride & 3) != 0 ||
      mode < 0 || mode > 2) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, row_bytes, h, dst_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, row_bytes, h, src_stride);
  if (prc < 0) return prc;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_bytes, h, dst_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_bytes, h, src_stride, bsc);
  {
    uint64_t aoffs[2];
    if (gva_sc_rw(&d_sc, &s_sc, dst_va, src_va, row_bytes < 4096 ? row_bytes : 4096, aoffs) <= 0) return 1;
  }

  enum { CONV_STRIP = 256, CONV_CAP = 264 };
  _Alignas(16) uint32_t ring[3][CONV_CAP];
  _Alignas(16) uint32_t out_row[CONV_CAP];
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const v128_t v_5 = wasm_i16x8_splat(5);
  const v128_t v_128 = wasm_i16x8_splat(128);

  for (int32_t x0 = 0; x0 < w; x0 += CONV_STRIP) {
    const int32_t sw = (w - x0) < CONV_STRIP ? (w - x0) : CONV_STRIP;
    const int32_t pre_h = h < 2 ? h : 2;
    for (int32_t py = 0; py < pre_h; ++py) {
      const int32_t rc = blur_stage_row_sc(&s_sc, ring[py],
          src_va + (uint64_t)((int64_t)py * (int64_t)src_stride), w, x0, sw);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      int32_t sy0 = y - 1; if (sy0 < 0) sy0 = 0;
      int32_t sy1 = y;
      int32_t sy2 = y + 1; if (sy2 >= h) sy2 = h - 1;
      const uint32_t *rt = ring[sy0 % 3];
      const uint32_t *rm = ring[sy1 % 3];
      const uint32_t *rb = ring[sy2 % 3];
      for (int32_t x = 0; x < sw; x += 4) {
        /* Process 4 pixels per iteration via full 128-bit v128 load/store (0 load64_zero/store64_lane/replace_lane). */
        const v128_t tl_v = wasm_v128_load(&rt[x]);
        const v128_t tc_v = wasm_v128_load(&rt[x + 1]);
        const v128_t tr_v = wasm_v128_load(&rt[x + 2]);
        const v128_t ml_v = wasm_v128_load(&rm[x]);
        const v128_t mc_v = wasm_v128_load(&rm[x + 1]);
        const v128_t mr_v = wasm_v128_load(&rm[x + 2]);
        const v128_t bl_v = wasm_v128_load(&rb[x]);
        const v128_t bc_v = wasm_v128_load(&rb[x + 1]);
        const v128_t br_v = wasm_v128_load(&rb[x + 2]);
        const v128_t res_lo = conv3x3_eval_i16x8(mode,
            wasm_u16x8_extend_low_u8x16(tl_v), wasm_u16x8_extend_low_u8x16(tc_v), wasm_u16x8_extend_low_u8x16(tr_v),
            wasm_u16x8_extend_low_u8x16(ml_v), wasm_u16x8_extend_low_u8x16(mc_v), wasm_u16x8_extend_low_u8x16(mr_v),
            wasm_u16x8_extend_low_u8x16(bl_v), wasm_u16x8_extend_low_u8x16(bc_v), wasm_u16x8_extend_low_u8x16(br_v),
            v_5, v_128);
        const v128_t res_hi = conv3x3_eval_i16x8(mode,
            wasm_u16x8_extend_high_u8x16(tl_v), wasm_u16x8_extend_high_u8x16(tc_v), wasm_u16x8_extend_high_u8x16(tr_v),
            wasm_u16x8_extend_high_u8x16(ml_v), wasm_u16x8_extend_high_u8x16(mc_v), wasm_u16x8_extend_high_u8x16(mr_v),
            wasm_u16x8_extend_high_u8x16(bl_v), wasm_u16x8_extend_high_u8x16(bc_v), wasm_u16x8_extend_high_u8x16(br_v),
            v_5, v_128);
        const v128_t packed = wasm_v128_bitselect(mc_v, wasm_u8x16_narrow_i16x8(res_lo, res_hi), v_amask);
        wasm_v128_store(&out_row[x], packed);
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      if (y + 2 < h) {
        const int32_t ny = y + 2;
        const int32_t rc = blur_stage_row_sc(&s_sc, ring[ny % 3],
            src_va + (uint64_t)((int64_t)ny * (int64_t)src_stride), w, x0, sw);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

/* Combined color-key transparency + constant/per-pixel alpha blend onto 32bpp BGRA/XRGB dst.
 * Skips src pixels matching (color_key & 0x00ffffff) via v128.bitselect; preserves dst alpha. */
__attribute__((noinline))
static int32_t color_key_alpha_blend_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    uint32_t color_key, uint32_t const_alpha, int32_t use_src_alpha,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      const_alpha > 255u || (use_src_alpha != 0 && use_src_alpha != 1)) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;

  const uint32_t key24 = color_key & 0x00ffffffu;
  const v128_t v_rgb = wasm_i32x4_splat(0x00ffffff);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const v128_t v_key = wasm_i32x4_splat((int32_t)key24);
  const v128_t v_ca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t v_255 = wasm_i16x8_splat(255);
  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? rb * h : rb;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, is_contig ? rlen : rb, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, is_contig ? rlen : rb, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
      if (n < 4) return n < 0 ? n : 1;
      const uint64_t d = offs[0], s = offs[1];
      const int32_t chunk = n & ~3;
      int32_t i = 0;
      for (; i + 16 <= chunk; i += 16) {
        const v128_t dv = back_load_v128(d + (uint64_t)i);
        const v128_t sv = back_load_v128(s + (uint64_t)i);
        const v128_t key_m = wasm_i32x4_eq(wasm_v128_and(sv, v_rgb), v_key);
        const v128_t s01 = wasm_u16x8_extend_low_u8x16(sv);
        const v128_t s23 = wasm_u16x8_extend_high_u8x16(sv);
        const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv);
        const v128_t d23 = wasm_u16x8_extend_high_u8x16(dv);
        v128_t a01 = v_ca, a23 = v_ca;
        if (use_src_alpha) {
          a01 = div255_round_u16x8(wasm_i16x8_mul(
              wasm_i8x16_shuffle(s01, s01, 6,7,6,7,6,7,6,7, 14,15,14,15,14,15,14,15), v_ca));
          a23 = div255_round_u16x8(wasm_i16x8_mul(
              wasm_i8x16_shuffle(s23, s23, 6,7,6,7,6,7,6,7, 14,15,14,15,14,15,14,15), v_ca));
        }
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(s01, a01), wasm_i16x8_mul(d01, wasm_i16x8_sub(v_255, a01))));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(s23, a23), wasm_i16x8_mul(d23, wasm_i16x8_sub(v_255, a23))));
        const v128_t blended = wasm_v128_bitselect(dv, wasm_u8x16_narrow_i16x8(r01, r23), v_amask);
        back_store_v128(d + (uint64_t)i, wasm_v128_bitselect(dv, blended, key_m));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; i < chunk; i += 4) {
        const uint32_t sp = back_load_u32(s + (uint64_t)i);
        if ((sp & 0x00ffffffu) == key24) continue;
        const uint32_t dp = back_load_u32(d + (uint64_t)i);
        const uint32_t a = use_src_alpha ? (((sp >> 24) * const_alpha + 127u) / 255u) : const_alpha;
        const uint32_t ia = 255u - a;
        const uint32_t ob = ((sp & 0xffu) * a + (dp & 0xffu) * ia + 127u) / 255u;
        const uint32_t og = (((sp >> 8) & 0xffu) * a + ((dp >> 8) & 0xffu) * ia + 127u) / 255u;
        const uint32_t or_ = (((sp >> 16) & 0xffu) * a + ((dp >> 16) & 0xffu) * ia + 127u) / 255u;
        back_store_u32(d + (uint64_t)i, ob | (og << 8) | (or_ << 16) | (dp & 0xff000000u));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* Per-channel 256-entry R/G/B LUT gamma/color-grading remapper (3x256 B staged once from GuestVA).
 * alpha_mode: 0 = preserve src alpha, 1 = preserve dst alpha, 2 = force 0xff.
 * Supports exact in-place (dst_va == src_va && d_stride == s_stride) and rejects partial overlap. */
__attribute__((noinline))
static int32_t lut_gamma_curves_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    uint64_t lut_va,
    int32_t w, int32_t h, int32_t alpha_mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      alpha_mode < 0 || alpha_mode > 2) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  const int32_t in_place = (dst_va == src_va && d_stride == s_stride);
  if (!in_place) {
    prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
    if (prc < 0) return prc;
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end_off = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end_off = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end_off);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end_off);
    const uint64_t d_span = d_end_off + (uint64_t)(uint32_t)rb;
    const uint64_t s_span = s_end_off + (uint64_t)(uint32_t)rb;
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_span) : (d_lo - s_lo < s_span)) return 1;
  }
  prc = gva_preflight_read_span(lut_va, UINT64_C(768));
  if (prc < 0) return prc;

  _Alignas(16) uint8_t lut_rgb[768];
  {
    gva_span_cache_t l_sc;
    gva_sc_init_bsc(&l_sc, lut_va, 768, 1, 768, bsc);
    uint64_t cur_va = lut_va;
    int32_t rem = 768;
    int32_t dst_i = 0;
    while (rem > 0) {
      uint64_t l_off = 0;
      const int32_t n = gva_sc_read(&l_sc, cur_va, rem, &l_off);
      if (n <= 0) return n < 0 ? n : 1;
      int32_t i = 0;
      for (; i + 16 <= n; i += 16) wasm_v128_store(&lut_rgb[dst_i + i], back_load_v128(l_off + (uint64_t)i));
      for (; i + 4 <= n; i += 4) *(uint32_t *)&lut_rgb[dst_i + i] = back_load_u32(l_off + (uint64_t)i);
      for (; i < n; ++i) lut_rgb[dst_i + i] = (uint8_t)back_load_u8(l_off + (uint64_t)i);
      dst_i += n;
      cur_va += (uint64_t)(uint32_t)n;
      rem -= n;
    }
  }
  const uint8_t *lut_r = lut_rgb;
  const uint8_t *lut_g = lut_rgb + 256;
  const uint8_t *lut_b = lut_rgb + 512;

  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? rb * h : rb;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rlen, rows, d_stride, bsc);
  if (!in_place) {
    gva_sc_init_bsc(&s_sc, src_va, rlen, rows, s_stride, bsc);
  }

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0, s = 0;
      int32_t n = 0;
      if (in_place) {
        n = gva_sc_write(&d_sc, d_va, rem, &d);
        s = d;
      } else {
        uint64_t offs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
        d = offs[0];
        s = offs[1];
      }
      if (n < 4) return n < 0 ? n : 1;
      const int32_t chunk = n & ~3;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t i = 0; i < chunk; i += 4) {
        const uint32_t sp = back_load_u32(s + (uint64_t)i);
        const uint32_t nb = lut_b[sp & 0xffu];
        const uint32_t ng = lut_g[(sp >> 8) & 0xffu];
        const uint32_t nr = lut_r[(sp >> 16) & 0xffu];
        uint32_t na = (sp & 0xff000000u);
        if (alpha_mode == 1) {
          na = (back_load_u32(d + (uint64_t)i) & 0xff000000u);
        } else if (alpha_mode == 2) {
          na = 0xff000000u;
        }
        back_store_u32(d + (uint64_t)i, nb | (ng << 8) | (nr << 16) | na);
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* 32bpp IEEE-754 f32x4 SIMD 2-stop radial gradient fill (4 px/iter, zero extract/replace_lane).
 * Matches native_inline_oracle.c variant 44u bit-for-bit using inv_r = 1.0f / (float)radius. */
__attribute__((noinline))
static int32_t radial_gradient_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h,
    uint32_t c_in, uint32_t c_out,
    int32_t cx, int32_t cy, int32_t radius,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || radius <= 0) return 2;
  const int32_t rb = w * 4;
  const int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;

  const float inv_r = 1.0f / (float)radius;
  const uint32_t ib = c_in & 0xffu, ig = (c_in >> 8) & 0xffu, ir = (c_in >> 16) & 0xffu, ia = (c_in >> 24) & 0xffu;
  const uint32_t ob = c_out & 0xffu, og = (c_out >> 8) & 0xffu, or_ = (c_out >> 16) & 0xffu, oa = (c_out >> 24) & 0xffu;

  const v128_t v_0123 = wasm_f32x4_const(0.0f, 1.0f, 2.0f, 3.0f);
  const v128_t v_inv_r = wasm_f32x4_splat(inv_r);
  const v128_t v_zero = wasm_f32x4_splat(0.0f);
  const v128_t v_one = wasm_f32x4_splat(1.0f);
  const v128_t v_255f = wasm_f32x4_splat(255.0f);
  const v128_t v_halff = wasm_f32x4_splat(0.5f);
  const v128_t v_255i = wasm_i32x4_splat(255);
  const v128_t v_128i = wasm_i32x4_splat(128);
  const v128_t v_ib = wasm_i32x4_splat((int32_t)ib);
  const v128_t v_ig = wasm_i32x4_splat((int32_t)ig);
  const v128_t v_ir = wasm_i32x4_splat((int32_t)ir);
  const v128_t v_ia = wasm_i32x4_splat((int32_t)ia);
  const v128_t v_ob = wasm_i32x4_splat((int32_t)ob);
  const v128_t v_og = wasm_i32x4_splat((int32_t)og);
  const v128_t v_or = wasm_i32x4_splat((int32_t)or_);
  const v128_t v_oa = wasm_i32x4_splat((int32_t)oa);

  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    const float dy = (float)((int64_t)y - (int64_t)cy);
    const float dy2 = dy * dy;
    const v128_t v_dy2 = wasm_f32x4_splat(dy2);
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t rem = rb;
    int32_t x = 0;
    while (rem > 0) {
      uint64_t d = 0;
      const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d);
      if (n < 4) return n < 0 ? n : 1;
      const int32_t chunk = n & ~3;
      int32_t i = 0;
      for (; i + 16 <= chunk; i += 16, x += 4) {
        const v128_t v_dx = wasm_f32x4_add(wasm_f32x4_splat((float)((int64_t)x - (int64_t)cx)), v_0123);
        const v128_t v_d2 = wasm_f32x4_add(wasm_f32x4_mul(v_dx, v_dx), v_dy2);
        const v128_t v_dist = wasm_f32x4_sqrt(v_d2);
        const v128_t v_t = wasm_f32x4_min(wasm_f32x4_max(wasm_f32x4_mul(v_dist, v_inv_r), v_zero), v_one);
        const v128_t v_wt = wasm_u32x4_trunc_sat_f32x4(wasm_f32x4_add(wasm_f32x4_mul(v_t, v_255f), v_halff));
        const v128_t v_it = wasm_i32x4_sub(v_255i, v_wt);
        const v128_t sb = wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(v_ib, v_it), wasm_i32x4_mul(v_ob, v_wt)), v_128i);
        const v128_t sg = wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(v_ig, v_it), wasm_i32x4_mul(v_og, v_wt)), v_128i);
        const v128_t sr = wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(v_ir, v_it), wasm_i32x4_mul(v_or, v_wt)), v_128i);
        const v128_t sa = wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(v_ia, v_it), wasm_i32x4_mul(v_oa, v_wt)), v_128i);
        const v128_t pb = wasm_u32x4_shr(wasm_i32x4_add(sb, wasm_u32x4_shr(sb, 8)), 8);
        const v128_t pg = wasm_u32x4_shr(wasm_i32x4_add(sg, wasm_u32x4_shr(sg, 8)), 8);
        const v128_t pr = wasm_u32x4_shr(wasm_i32x4_add(sr, wasm_u32x4_shr(sr, 8)), 8);
        const v128_t pa = wasm_u32x4_shr(wasm_i32x4_add(sa, wasm_u32x4_shr(sa, 8)), 8);
        const v128_t px = wasm_v128_or(
            wasm_v128_or(pb, wasm_i32x4_shl(pg, 8)),
            wasm_v128_or(wasm_i32x4_shl(pr, 16), wasm_i32x4_shl(pa, 24)));
        back_store_v128(d + (uint64_t)i, px);
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; i < chunk; i += 4, ++x) {
        const float dx = (float)((int64_t)x - (int64_t)cx);
        const float d2 = dx * dx + dy2;
        const float dist = (d2 <= 0.0f) ? 0.0f : __builtin_sqrtf(d2);
        float t = dist * inv_r;
        if (t < 0.0f) t = 0.0f;
        if (t > 1.0f) t = 1.0f;
        const uint32_t wt = (uint32_t)(t * 255.0f + 0.5f);
        const uint32_t it = 255u - wt;
        const uint32_t sb = ib * it + ob * wt + 128u;
        const uint32_t sg = ig * it + og * wt + 128u;
        const uint32_t sr = ir * it + or_ * wt + 128u;
        const uint32_t sa = ia * it + oa * wt + 128u;
        const uint32_t pb = (sb + (sb >> 8)) >> 8;
        const uint32_t pg = (sg + (sg >> 8)) >> 8;
        const uint32_t pr = (sr + (sr >> 8)) >> 8;
        const uint32_t pa = (sa + (sa >> 8)) >> 8;
        back_store_u32(d + (uint64_t)i, pb | (pg << 8) | (pr << 16) | (pa << 24));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* 32bpp XRGB8888 -> 16bpp RGB555 (0RRRRRGGGGGBBBBB) v128 SIMD converter (8 px/iter, 1:2 dual-cursor).
 * Exact Wine dibdrv convert_555_from_8888: ((p>>9)&0x7c00) | ((p>>6)&0x03e0) | ((p>>3)&0x001f). */
__attribute__((noinline))
static int32_t convert_32_to_16_555_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 1) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb_d = w * 2;
  const int32_t rb_s = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb_d, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb_s, h, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end_off = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end_off = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end_off);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end_off);
    const uint64_t d_span = d_end_off + (uint64_t)(uint32_t)rb_d;
    const uint64_t s_span = s_end_off + (uint64_t)(uint32_t)rb_s;
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_span) : (d_lo - s_lo < s_span)) return 1;
  }

  const v128_t v_rm = wasm_i32x4_splat(0x7c00);
  const v128_t v_gm = wasm_i32x4_splat(0x03e0);
  const v128_t v_bm = wasm_i32x4_splat(0x001f);
  const int32_t is_contig = (d_stride == rb_d && s_stride == rb_s && (int64_t)rb_s * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 2, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = row_px;
    while (rem_px > 0) {
      uint64_t d_off = 0, s_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, rem_px * 2, &d_off);
      if (nd < 0) return nd;
      const int32_t ns = gva_sc_read(&s_sc, s_va, rem_px * 4, &s_off);
      if (ns < 0) return ns;
      const int32_t px_d = nd >> 1;
      const int32_t px_s = ns >> 2;
      const int32_t px = px_d < px_s ? px_d : px_s;
      if (px <= 0) return 1;
      int32_t k = 0;
      for (; k + 8 <= px; k += 8) {
        const v128_t s0 = back_load_v128(s_off + (uint64_t)(k * 4));
        const v128_t s1 = back_load_v128(s_off + (uint64_t)(k * 4 + 16));
        const v128_t p0 = wasm_v128_or(
            wasm_v128_or(wasm_v128_and(wasm_u32x4_shr(s0, 9), v_rm), wasm_v128_and(wasm_u32x4_shr(s0, 6), v_gm)),
            wasm_v128_and(wasm_u32x4_shr(s0, 3), v_bm));
        const v128_t p1 = wasm_v128_or(
            wasm_v128_or(wasm_v128_and(wasm_u32x4_shr(s1, 9), v_rm), wasm_v128_and(wasm_u32x4_shr(s1, 6), v_gm)),
            wasm_v128_and(wasm_u32x4_shr(s1, 3), v_bm));
        back_store_v128(d_off + (uint64_t)(k * 2), wasm_u16x8_narrow_i32x4(p0, p1));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint32_t p = back_load_u32(s_off + (uint64_t)(k * 4));
        back_store_u16(d_off + (uint64_t)(k * 2),
            ((p >> 9) & 0x7c00u) | ((p >> 6) & 0x03e0u) | ((p >> 3) & 0x001fu));
      }
      d_va += (uint64_t)(uint32_t)(px * 2);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem_px -= px;
    }
  }
  return 0;
}

/* Multi-mode premultiplied 32bpp BGRA8888 Porter-Duff compositor (4 px/iter pure v128):
 *   mode 0: SRC_IN   (src * da)
 *   mode 1: DST_IN   (dst * sa)
 *   mode 2: SRC_OUT  (src * (255 - da))
 *   mode 3: DST_OUT  (dst * (255 - sa))
 *   mode 4: SRC_ATOP (src * da + dst * (255 - sa))
 *   mode 5: XOR      (src * (255 - da) + dst * (255 - sa))
 * Uses u16x8.add_sat + div255_round_u16x8 so even non-premul inputs saturate safely. */
/* Noinline scalar tail helper prevents Clang SLP vectorization of b/g/r/a lanes (0 extract/replace_lane). */
__attribute__((noinline))
static uint32_t porter_duff_modes_px_scalar(uint32_t sp, uint32_t dp, int32_t mode) {
  const uint32_t sa = (sp >> 24) & 0xffu;
  const uint32_t da = (dp >> 24) & 0xffu;
  uint32_t fs = 0u, fd = 0u;
  if (mode == 0) fs = da;
  else if (mode == 1) fd = sa;
  else if (mode == 2) fs = 255u - da;
  else if (mode == 3) fd = 255u - sa;
  else if (mode == 4) { fs = da; fd = 255u - sa; }
  else { fs = 255u - da; fd = 255u - sa; }
  uint32_t out = 0u;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t c = 0; c < 4; ++c) {
    const int32_t sh = c * 8;
    uint32_t sum = ((sp >> sh) & 0xffu) * fs + ((dp >> sh) & 0xffu) * fd;
    if (sum > 65535u) sum = 65535u;
    uint32_t t = sum + 127u;
    if (t > 65535u) t = 65535u;
    uint32_t v = ((t + 1u) + (t >> 8)) >> 8;
    if (v > 255u) v = 255u;
    out |= (v << sh);
  }
  return out;
}

__attribute__((noinline))
static int32_t porter_duff_modes_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      mode < 0 || mode > 5) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;

  const v128_t v_255 = wasm_i16x8_splat(255);
  const v128_t v_zero = wasm_i16x8_splat(0);
  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? rb * h : rb;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rlen, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rlen, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
      if (n < 4) return n < 0 ? n : 1;
      const uint64_t d = offs[0], s = offs[1];
      const int32_t chunk = n & ~3;
      int32_t i = 0;
      for (; i + 16 <= chunk; i += 16) {
        const v128_t dv = back_load_v128(d + (uint64_t)i);
        const v128_t sv = back_load_v128(s + (uint64_t)i);
        const v128_t s01 = wasm_u16x8_extend_low_u8x16(sv);
        const v128_t s23 = wasm_u16x8_extend_high_u8x16(sv);
        const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv);
        const v128_t d23 = wasm_u16x8_extend_high_u8x16(dv);
        const v128_t sa01 = wasm_i8x16_shuffle(s01, s01, 6,7,6,7,6,7,6,7, 14,15,14,15,14,15,14,15);
        const v128_t sa23 = wasm_i8x16_shuffle(s23, s23, 6,7,6,7,6,7,6,7, 14,15,14,15,14,15,14,15);
        const v128_t da01 = wasm_i8x16_shuffle(d01, d01, 6,7,6,7,6,7,6,7, 14,15,14,15,14,15,14,15);
        const v128_t da23 = wasm_i8x16_shuffle(d23, d23, 6,7,6,7,6,7,6,7, 14,15,14,15,14,15,14,15);
        v128_t fs01 = v_zero, fs23 = v_zero, fd01 = v_zero, fd23 = v_zero;
        if (mode == 0) {
          fs01 = da01; fs23 = da23;
        } else if (mode == 1) {
          fd01 = sa01; fd23 = sa23;
        } else if (mode == 2) {
          fs01 = wasm_i16x8_sub(v_255, da01); fs23 = wasm_i16x8_sub(v_255, da23);
        } else if (mode == 3) {
          fd01 = wasm_i16x8_sub(v_255, sa01); fd23 = wasm_i16x8_sub(v_255, sa23);
        } else if (mode == 4) {
          fs01 = da01; fs23 = da23;
          fd01 = wasm_i16x8_sub(v_255, sa01); fd23 = wasm_i16x8_sub(v_255, sa23);
        } else {
          fs01 = wasm_i16x8_sub(v_255, da01); fs23 = wasm_i16x8_sub(v_255, da23);
          fd01 = wasm_i16x8_sub(v_255, sa01); fd23 = wasm_i16x8_sub(v_255, sa23);
        }
        const v128_t r01 = div255_round_u16x8(wasm_u16x8_add_sat(wasm_i16x8_mul(s01, fs01), wasm_i16x8_mul(d01, fd01)));
        const v128_t r23 = div255_round_u16x8(wasm_u16x8_add_sat(wasm_i16x8_mul(s23, fs23), wasm_i16x8_mul(d23, fd23)));
        back_store_v128(d + (uint64_t)i, wasm_u8x16_narrow_i16x8(r01, r23));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; i < chunk; i += 4) {
        const uint32_t sp = back_load_u32(s + (uint64_t)i);
        const uint32_t dp = back_load_u32(d + (uint64_t)i);
        back_store_u32(d + (uint64_t)i, porter_duff_modes_px_scalar(sp, dp, mode));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* 32bpp BGRA/RGBA -> 24bpp packed BGR/RGB (4 px/iter i8x16.swizzle + exact 4096%3 straddle handling).
 * swap_rb: 0 = [b0,b1,b2] (BGRA->BGR / RGBA->RGB), 1 = [b2,b1,b0] (BGRA->RGB / RGBA->BGR). */
__attribute__((noinline))
static int32_t convert_32_to_24_bgr_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t swap_rb,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (s_stride & 3) != 0 || (swap_rb != 0 && swap_rb != 1)) return 2;
  const int32_t rb_d = w * 3;
  const int32_t rb_s = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb_d, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb_s, h, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end_off = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end_off = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end_off);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end_off);
    const uint64_t d_span = d_end_off + (uint64_t)(uint32_t)rb_d;
    const uint64_t s_span = s_end_off + (uint64_t)(uint32_t)rb_s;
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_span) : (d_lo - s_lo < s_span)) return 1;
  }

  const v128_t swz = swap_rb
      ? wasm_i8x16_make(2,1,0, 6,5,4, 10,9,8, 14,13,12, -1,-1,-1,-1)
      : wasm_i8x16_make(0,1,2, 4,5,6, 8,9,10, 12,13,14, -1,-1,-1,-1);
  const v128_t keep_tail = wasm_i8x16_make(0,0,0,0, 0,0,0,0, 0,0,0,0, -1,-1,-1,-1);
  const int32_t is_contig = (d_stride == rb_d && s_stride == rb_s && (int64_t)rb_s * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 3, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = row_px;
    while (rem_px > 0) {
      uint64_t d_off = 0, s_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, rem_px * 3, &d_off);
      if (nd < 0) return nd;
      const int32_t ns = gva_sc_read(&s_sc, s_va, rem_px * 4, &s_off);
      if (ns < 0) return ns;
      const int32_t px_d = nd / 3;
      const int32_t px_s = ns >> 2;
      const int32_t px = px_d < px_s ? px_d : px_s;
      if (px == 0) {
        if (ns < 4 || nd < 1) return 1;
        const uint32_t p = back_load_u32(s_off);
        const uint8_t b0 = (uint8_t)(p & 0xffu);
        const uint8_t b1 = (uint8_t)((p >> 8) & 0xffu);
        const uint8_t b2 = (uint8_t)((p >> 16) & 0xffu);
        const uint8_t out3[3] = { swap_rb ? b2 : b0, b1, swap_rb ? b0 : b2 };
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t b = 0; b < 3; ++b) {
          uint64_t bo = 0;
          const int32_t got = gva_sc_write(&d_sc, d_va + (uint64_t)(uint32_t)b, 1, &bo);
          if (got < 1) return got < 0 ? got : 1;
          back_store_u8(bo, out3[b]);
        }
        d_va += 3u;
        s_va += 4u;
        rem_px -= 1;
        continue;
      }
      int32_t k = 0;
      for (; k + 4 <= px && (k * 3) + 16 <= nd; k += 4) {
        const v128_t sv = back_load_v128(s_off + (uint64_t)(k * 4));
        const v128_t packed = wasm_i8x16_swizzle(sv, swz);
        const uint64_t doff = d_off + (uint64_t)(k * 3);
        if (k + 8 <= px) {
          back_store_v128(doff, packed);
        } else {
          back_store_v128(doff, wasm_v128_bitselect(back_load_v128(doff), packed, keep_tail));
        }
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint32_t p = back_load_u32(s_off + (uint64_t)(k * 4));
        const uint8_t b0 = (uint8_t)(p & 0xffu);
        const uint8_t b1 = (uint8_t)((p >> 8) & 0xffu);
        const uint8_t b2 = (uint8_t)((p >> 16) & 0xffu);
        const uint64_t doff = d_off + (uint64_t)(k * 3);
        back_store_u8(doff + 0u, swap_rb ? b2 : b0);
        back_store_u8(doff + 1u, b1);
        back_store_u8(doff + 2u, swap_rb ? b0 : b2);
      }
      d_va += (uint64_t)(uint32_t)(px * 3);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem_px -= px;
    }
  }
  return 0;
}

static inline v128_t mask_blt_rop_v128(v128_t dv, v128_t sv, v128_t v_pat, int32_t rop) {
  if (rop == 0) return sv;
  if (rop == 1) return dv;
  if (rop == 2) return wasm_v128_xor(sv, dv);
  if (rop == 3) return wasm_v128_and(sv, dv);
  if (rop == 4) return wasm_v128_or(sv, dv);
  return v_pat;
}

__attribute__((noinline))
static uint32_t mask_blt_rop_scalar(uint32_t dp, uint32_t sp, uint32_t pat, int32_t rop) {
  if (rop == 0) return sp;
  if (rop == 1) return dp;
  if (rop == 2) return sp ^ dp;
  if (rop == 3) return sp & dp;
  if (rop == 4) return sp | dp;
  return pat;
}

/* 1bpp MSB-first MaskBlt onto 32bpp dst (8 px/mask-byte pure v128 bitselect, 0 extract/replace_lane).
 * rop codes (fg_rop for mask=1, bg_rop for mask=0):
 *   0=SRCCOPY, 1=DSTCOPY, 2=SRCINVERT, 3=SRCAND, 4=SRCPAINT, 5=PATCOPY. */
__attribute__((noinline))
static int32_t mask_blt_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    uint64_t mask_va, int32_t m_stride,
    int32_t w, int32_t h,
    uint32_t pat_color, int32_t fg_rop, int32_t bg_rop, int32_t mask_x,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      fg_rop < 0 || fg_rop > 5 || bg_rop < 0 || bg_rop > 5 ||
      mask_x < 0) return 2;
  const int32_t rb = w * 4;
  const int32_t bit_off = mask_x & 7;
  const int32_t byte_off = mask_x >> 3;
  const int32_t m_bytes = (bit_off + w + 7) >> 3;
  const uint64_t m_start_va = mask_va + (uint64_t)(uint32_t)byte_off;

  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  const int32_t in_place_src = (dst_va == src_va && d_stride == s_stride);
  if (!in_place_src) {
    prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
    if (prc < 0) return prc;
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)rb)) return 1;
  }
  prc = batch_preflight_r(bsc, m_start_va, m_bytes, h, m_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t m_abs = (uint64_t)((int64_t)m_stride >= 0 ? (int64_t)m_stride : -(int64_t)m_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t m_end = (uint64_t)(int64_t)(h - 1) * m_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t m_lo = m_stride >= 0 ? m_start_va : (m_start_va - m_end);
    if ((d_lo <= m_lo) ? (m_lo - d_lo < d_end + (uint64_t)(uint32_t)rb)
                       : (d_lo - m_lo < m_end + (uint64_t)(uint32_t)m_bytes)) return 1;
  }

  const v128_t v_pat = wasm_i32x4_splat((int32_t)pat_color);
  const v128_t m_hi = wasm_i32x4_make(0x80, 0x40, 0x20, 0x10);
  const v128_t m_lo = wasm_i32x4_make(0x08, 0x04, 0x02, 0x01);
  gva_span_cache_t d_sc, s_sc, m_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  if (!in_place_src) {
    gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);
  }
  gva_sc_init_bsc(&m_sc, m_start_va, m_bytes, h, m_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    const uint64_t m_row_va = m_start_va + (uint64_t)((int64_t)y * (int64_t)m_stride);
    int32_t x = 0;
    while (x < w) {
      const int32_t rem_px = w - x;
      uint64_t d_off = 0, s_off = 0;
      int32_t n = 0;
      if (in_place_src) {
        n = gva_sc_write(&d_sc, d_va, rem_px * 4, &d_off);
        s_off = d_off;
      } else {
        uint64_t offs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem_px * 4, offs);
        d_off = offs[0];
        s_off = offs[1];
      }
      if (n < 4) return n < 0 ? n : 1;
      const int32_t chunk_px = n >> 2;
      int32_t k = 0;
      while (k + 8 <= chunk_px) {
        const int32_t abs_bit = bit_off + x + k;
        const int32_t bx = abs_bit >> 3;
        const int32_t lbit = abs_bit & 7;
        uint64_t mo = 0;
        const int32_t mn = gva_sc_read(&m_sc, m_row_va + (uint64_t)(uint32_t)bx, m_bytes - bx, &mo);
        if (mn <= 0) return mn < 0 ? mn : 1;
        const int32_t avail_groups = (lbit == 0) ? mn : ((mn > 1) ? (mn - 1) : 1);
        int32_t max_groups = (chunk_px - k) >> 3;
        if (max_groups > avail_groups) max_groups = avail_groups;
        for (int32_t g = 0; g < max_groups; ++g, k += 8) {
          const int32_t mb0 = (int32_t)back_load_u8(mo + (uint64_t)(uint32_t)g);
          int32_t mb = mb0;
          if (lbit != 0) {
            const int32_t bx_g = bx + g;
            int32_t mb1 = 0;
            if (g + 1 < mn) {
              mb1 = (int32_t)back_load_u8(mo + (uint64_t)(uint32_t)(g + 1));
            } else if (bx_g + 1 < m_bytes) {
              uint64_t mo1 = 0;
              if (gva_sc_read(&m_sc, m_row_va + (uint64_t)(uint32_t)(bx_g + 1), 1, &mo1) < 1) return 1;
              mb1 = (int32_t)back_load_u8(mo1);
            }
            mb = ((mb0 << lbit) | (mb1 >> (8 - lbit))) & 0xff;
          }
          const v128_t mbv = wasm_i32x4_splat(mb);
          const v128_t bm0 = wasm_i32x4_eq(wasm_v128_and(mbv, m_hi), m_hi);
          const v128_t bm1 = wasm_i32x4_eq(wasm_v128_and(mbv, m_lo), m_lo);
          const uint64_t doff0 = d_off + (uint64_t)(k * 4);
          const uint64_t soff0 = s_off + (uint64_t)(k * 4);
          const v128_t dv0 = back_load_v128(doff0);
          const v128_t sv0 = back_load_v128(soff0);
          const v128_t dv1 = back_load_v128(doff0 + 16u);
          const v128_t sv1 = back_load_v128(soff0 + 16u);
          back_store_v128(doff0, wasm_v128_bitselect(
              mask_blt_rop_v128(dv0, sv0, v_pat, fg_rop),
              mask_blt_rop_v128(dv0, sv0, v_pat, bg_rop), bm0));
          back_store_v128(doff0 + 16u, wasm_v128_bitselect(
              mask_blt_rop_v128(dv1, sv1, v_pat, fg_rop),
              mask_blt_rop_v128(dv1, sv1, v_pat, bg_rop), bm1));
        }
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < chunk_px; ++k) {
        const int32_t bit_idx = bit_off + x + k;
        uint64_t mo = 0;
        const int32_t mg = gva_sc_read(&m_sc, m_row_va + (uint64_t)(uint32_t)(bit_idx >> 3), 1, &mo);
        if (mg < 1) return mg < 0 ? mg : 1;
        const int32_t mbit = ((int32_t)back_load_u8(mo) >> (7 - (bit_idx & 7))) & 1;
        const uint64_t doff = d_off + (uint64_t)(k * 4);
        const uint64_t soff = s_off + (uint64_t)(k * 4);
        const uint32_t dp = back_load_u32(doff);
        const uint32_t sp = back_load_u32(soff);
        back_store_u32(doff, mask_blt_rop_scalar(dp, sp, pat_color, mbit ? fg_rop : bg_rop));
      }
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      s_va += (uint64_t)(uint32_t)(chunk_px * 4);
      x += chunk_px;
    }
  }
  return 0;
}

/* Noinline 8.8 fixed-point bilinear pixel blend helper (prevents Clang SLP lane ops). */
__attribute__((noinline))
static uint32_t plg_affine_bilerp_px(
    uint32_t p00, uint32_t p10, uint32_t p01, uint32_t p11,
    uint32_t fx, uint32_t fy) {
  const uint32_t ifx = 256u - fx, ify = 256u - fy;
  const uint32_t top = ((((p00 & 0x00ff00ffu) * ifx + (p10 & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu)
                     | ((((p00 >> 8) & 0x00ff00ffu) * ifx + ((p10 >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u);
  const uint32_t bot = ((((p01 & 0x00ff00ffu) * ifx + (p11 & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu)
                     | ((((p01 >> 8) & 0x00ff00ffu) * ifx + ((p11 >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u);
  return ((((top & 0x00ff00ffu) * ify + (bot & 0x00ff00ffu) * fy) >> 8) & 0x00ff00ffu)
       | ((((top >> 8) & 0x00ff00ffu) * ify + ((bot >> 8) & 0x00ff00ffu) * fy) & 0xff00ff00u);
}

/* 16.16 fixed-point affine parallelogram transform blit onto 32bpp dst (PlgBlt/SetWorldTransform).
 * flags: bit 0 = bilinear (0=nearest, 1=bilinear), bit 1 = oob_mode (0=clamp, 1=fill oob_color). */
__attribute__((noinline))
static int32_t plg_blt_affine_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t sw, int32_t sh,
    uint32_t oob_color,
    int32_t u0, int32_t v0, int32_t du_dx, int32_t dv_dx, int32_t du_dy, int32_t dv_dy,
    int32_t flags,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || sw <= 0 || sh <= 0 ||
      (int64_t)w > (INT32_MAX / 4) || (int64_t)sw > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      (flags & ~3) != 0) return 2;
  const int32_t d_rb = w * 4;
  const int32_t s_rb = sw * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, sh, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(sh - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)d_rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)s_rb)) return 1;
  }

  const int32_t bilin = flags & 1;
  const int32_t oob_fill = (flags >> 1) & 1;
  gva_span_cache_t d_sc, s0_sc, s1_sc;
  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s0_sc, src_va, s_rb, sh, s_stride, bsc);
  gva_sc_init_bsc(&s1_sc, src_va, s_rb, sh, s_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const int64_t u_row = (int64_t)u0 + (int64_t)y * (int64_t)du_dy;
    const int64_t v_row = (int64_t)v0 + (int64_t)y * (int64_t)dv_dy;
    int32_t x = 0;
    while (x < w) {
      uint64_t d_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, (w - x) * 4, &d_off);
      if (nd < 4) return nd < 0 ? nd : 1;
      const int32_t chunk_px = nd >> 2;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < chunk_px; ++k) {
        const int32_t gx = x + k;
        const int64_t u = u_row + (int64_t)gx * (int64_t)du_dx;
        const int64_t v = v_row + (int64_t)gx * (int64_t)dv_dx;
        const int32_t ix = (int32_t)(u >> 16);
        const int32_t iy = (int32_t)(v >> 16);
        if (oob_fill && (ix < 0 || ix >= sw || iy < 0 || iy >= sh)) {
          back_store_u32(d_off + (uint64_t)(k * 4), oob_color);
          continue;
        }
        if (!bilin) {
          int32_t cx = ix; if (cx < 0) cx = 0; if (cx >= sw) cx = sw - 1;
          int32_t cy = iy; if (cy < 0) cy = 0; if (cy >= sh) cy = sh - 1;
          uint64_t so = 0;
          const uint64_t sva = src_va + (uint64_t)((int64_t)cy * (int64_t)s_stride + (int64_t)cx * 4);
          const int32_t ng = gva_sc_read(&s0_sc, sva, 4, &so);
          if (ng < 4) return ng < 0 ? ng : -1;
          back_store_u32(d_off + (uint64_t)(k * 4), back_load_u32(so));
        } else {
          int32_t x0 = ix; if (x0 < 0) x0 = 0; if (x0 >= sw) x0 = sw - 1;
          int32_t y0 = iy; if (y0 < 0) y0 = 0; if (y0 >= sh) y0 = sh - 1;
          int32_t x1 = ix + 1; if (x1 < 0) x1 = 0; if (x1 >= sw) x1 = sw - 1;
          int32_t y1 = iy + 1; if (y1 < 0) y1 = 0; if (y1 >= sh) y1 = sh - 1;
          uint64_t s00 = 0, s10 = 0, s01 = 0, s11 = 0;
          const uint64_t r0_va = src_va + (uint64_t)((int64_t)y0 * (int64_t)s_stride);
          const uint64_t r1_va = src_va + (uint64_t)((int64_t)y1 * (int64_t)s_stride);
          if (gva_sc_read(&s0_sc, r0_va + (uint64_t)(x0 * 4), 4, &s00) < 4) return -1;
          if (gva_sc_read(&s0_sc, r0_va + (uint64_t)(x1 * 4), 4, &s10) < 4) return -1;
          if (gva_sc_read(&s1_sc, r1_va + (uint64_t)(x0 * 4), 4, &s01) < 4) return -1;
          if (gva_sc_read(&s1_sc, r1_va + (uint64_t)(x1 * 4), 4, &s11) < 4) return -1;
          const uint32_t fx = (uint32_t)((u >> 8) & 255);
          const uint32_t fy = (uint32_t)((v >> 8) & 255);
          back_store_u32(d_off + (uint64_t)(k * 4),
              plg_affine_bilerp_px(back_load_u32(s00), back_load_u32(s10),
                                   back_load_u32(s01), back_load_u32(s11), fx, fy));
        }
      }
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      x += chunk_px;
    }
  }
  return 0;
}

/* 3-plane planar YUV420p/I420 -> BGRA32 (8 px/iter pure v128, BT.709/BT.601 matching op 42 NV12).
 * matrix_mode: 0=BT.709, 1=BT.601; alpha_mode: 0=0x00 (XRGB), 1=0xff (BGRA). */
__attribute__((noinline))
static int32_t i420_bt709_to_bgra32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t y_va, int32_t y_stride,
    uint64_t u_va, uint64_t v_va, int32_t uv_stride,
    int32_t w, int32_t h,
    int32_t matrix_mode, int32_t alpha_mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0 ||
      (matrix_mode != 0 && matrix_mode != 1) ||
      (alpha_mode != 0 && alpha_mode != 1)) return 2;
  const int32_t d_rb = w * 4;
  const int32_t uv_w = (w + 1) >> 1;
  const int32_t uv_h = (h + 1) >> 1;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, y_va, w, h, y_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, u_va, uv_w, uv_h, uv_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, v_va, uv_w, uv_h, uv_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t y_abs = (uint64_t)((int64_t)y_stride >= 0 ? (int64_t)y_stride : -(int64_t)y_stride);
    const uint64_t uv_abs = (uint64_t)((int64_t)uv_stride >= 0 ? (int64_t)uv_stride : -(int64_t)uv_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t y_end = (uint64_t)(int64_t)(h - 1) * y_abs;
    const uint64_t uv_end = (uint64_t)(int64_t)(uv_h - 1) * uv_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t y_lo = y_stride >= 0 ? y_va : (y_va - y_end);
    const uint64_t u_lo = uv_stride >= 0 ? u_va : (u_va - uv_end);
    const uint64_t v_lo = uv_stride >= 0 ? v_va : (v_va - uv_end);
    const uint64_t d_sp = d_end + (uint64_t)(uint32_t)d_rb;
    if ((d_lo <= y_lo) ? (y_lo - d_lo < d_sp) : (d_lo - y_lo < y_end + (uint64_t)(uint32_t)w)) return 1;
    if ((d_lo <= u_lo) ? (u_lo - d_lo < d_sp) : (d_lo - u_lo < uv_end + (uint64_t)(uint32_t)uv_w)) return 1;
    if ((d_lo <= v_lo) ? (v_lo - d_lo < d_sp) : (d_lo - v_lo < uv_end + (uint64_t)(uint32_t)uv_w)) return 1;
  }

  gva_span_cache_t d_sc, y_sc, u_sc, v_sc;
  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&y_sc, y_va, w, h, y_stride, bsc);
  gva_sc_init_bsc(&u_sc, u_va, uv_w, uv_h, uv_stride, bsc);
  gva_sc_init_bsc(&v_sc, v_va, uv_w, uv_h, uv_stride, bsc);

  const int32_t kR  = (matrix_mode == 0) ? 459  : 409;
  const int32_t kGU = (matrix_mode == 0) ? -55  : -100;
  const int32_t kGV = (matrix_mode == 0) ? -136 : -208;
  const int32_t kB  = (matrix_mode == 0) ? 541  : 516;
  const uint32_t a_or = (alpha_mode == 1) ? UINT32_C(0xff000000) : 0u;

  const v128_t v0 = wasm_i32x4_splat(0);
  const v128_t v255 = wasm_i32x4_splat(255);
  const v128_t v16 = wasm_i32x4_splat(16);
  const v128_t v128 = wasm_i32x4_splat(128);
  const v128_t v298 = wasm_i32x4_splat(298);
  const v128_t vkr = wasm_i32x4_splat(kR);
  const v128_t vkgu = wasm_i32x4_splat(kGU);
  const v128_t vkgv = wasm_i32x4_splat(kGV);
  const v128_t vkb = wasm_i32x4_splat(kB);
  const v128_t va_or = wasm_i32x4_splat((int32_t)a_or);
  const v128_t sh_uv0 = wasm_i8x16_make(0,-1,-1,-1, 0,-1,-1,-1, 1,-1,-1,-1, 1,-1,-1,-1);
  const v128_t sh_uv1 = wasm_i8x16_make(2,-1,-1,-1, 2,-1,-1,-1, 3,-1,-1,-1, 3,-1,-1,-1);

  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t y_row = y_va + (uint64_t)((int64_t)y * (int64_t)y_stride);
    const uint64_t u_row = u_va + (uint64_t)((int64_t)(y >> 1) * (int64_t)uv_stride);
    const uint64_t v_row = v_va + (uint64_t)((int64_t)(y >> 1) * (int64_t)uv_stride);

    uint64_t d_off = 0, y_off = 0, u_off = 0, v_off = 0;
    int32_t d_rem = 0, y_rem = 0, u_rem = 0, v_rem = 0;
    int32_t y_bx = 0, u_bx = 0, v_bx = 0;
    int32_t x = 0;
    while (x < w) {
      const int32_t rem_px = w - x;
      if (d_rem < 4) {
        d_rem = gva_sc_write(&d_sc, d_va, rem_px > 16384 ? 65536 : rem_px * 4, &d_off);
        if (d_rem < 4) return d_rem < 0 ? d_rem : 1;
      }
      if (y_rem < 1 || x < y_bx || x >= y_bx + y_rem) {
        y_rem = gva_sc_read(&y_sc, y_row + (uint64_t)x, rem_px > 65536 ? 65536 : rem_px, &y_off);
        if (y_rem < 1) return y_rem < 0 ? y_rem : -1;
        y_bx = x;
      }
      const int32_t ux = x >> 1;
      if (u_rem < 1 || ux < u_bx || ux >= u_bx + u_rem) {
        const int32_t ul = uv_w - ux;
        u_rem = gva_sc_read(&u_sc, u_row + (uint64_t)ux, ul > 65536 ? 65536 : ul, &u_off);
        if (u_rem < 1) return u_rem < 0 ? u_rem : -1;
        u_bx = ux;
      }
      if (v_rem < 1 || ux < v_bx || ux >= v_bx + v_rem) {
        const int32_t vl = uv_w - ux;
        v_rem = gva_sc_read(&v_sc, v_row + (uint64_t)ux, vl > 65536 ? 65536 : vl, &v_off);
        if (v_rem < 1) return v_rem < 0 ? v_rem : -1;
        v_bx = ux;
      }
      int32_t c_px = d_rem >> 2;
      const int32_t y_av = (y_bx + y_rem) - x;
      if (y_av < c_px) c_px = y_av;
      const int32_t u_av = ((u_bx + u_rem) - ux) * 2 - (x & 1);
      if (u_av < c_px) c_px = u_av;
      const int32_t v_av = ((v_bx + v_rem) - ux) * 2 - (x & 1);
      if (v_av < c_px) c_px = v_av;
      if (c_px > rem_px) c_px = rem_px;

      int32_t k = 0;
      if ((x & 1) == 0) {
        for (; k + 8 <= c_px; k += 8) {
          const uint64_t yo = y_off + (uint64_t)(x + k - y_bx);
          const uint64_t uo = u_off + (uint64_t)(((x + k) >> 1) - u_bx);
          const uint64_t vo = v_off + (uint64_t)(((x + k) >> 1) - v_bx);
          const v128_t uraw = wasm_i32x4_splat((int32_t)back_load_u32(uo));
          const v128_t vraw = wasm_i32x4_splat((int32_t)back_load_u32(vo));
          const v128_t y0 = wasm_i32x4_sub(wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)back_load_u32(yo)))), v16);
          const v128_t y1 = wasm_i32x4_sub(wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)back_load_u32(yo + 4u)))), v16);
          const v128_t d0 = wasm_i32x4_sub(wasm_i8x16_swizzle(uraw, sh_uv0), v128);
          const v128_t e0 = wasm_i32x4_sub(wasm_i8x16_swizzle(vraw, sh_uv0), v128);
          const v128_t d1 = wasm_i32x4_sub(wasm_i8x16_swizzle(uraw, sh_uv1), v128);
          const v128_t e1 = wasm_i32x4_sub(wasm_i8x16_swizzle(vraw, sh_uv1), v128);
          const v128_t c0 = wasm_i32x4_add(wasm_i32x4_mul(y0, v298), v128);
          const v128_t c1 = wasm_i32x4_add(wasm_i32x4_mul(y1, v298), v128);
          const v128_t r0 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c0, wasm_i32x4_mul(e0, vkr)), 8), v0), v255);
          const v128_t g0 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c0, wasm_i32x4_add(wasm_i32x4_mul(d0, vkgu), wasm_i32x4_mul(e0, vkgv))), 8), v0), v255);
          const v128_t b0 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c0, wasm_i32x4_mul(d0, vkb)), 8), v0), v255);
          const v128_t r1 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c1, wasm_i32x4_mul(e1, vkr)), 8), v0), v255);
          const v128_t g1 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c1, wasm_i32x4_add(wasm_i32x4_mul(d1, vkgu), wasm_i32x4_mul(e1, vkgv))), 8), v0), v255);
          const v128_t b1 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c1, wasm_i32x4_mul(d1, vkb)), 8), v0), v255);
          back_store_v128(d_off + (uint64_t)(k * 4), wasm_v128_or(wasm_v128_or(wasm_v128_or(b0, wasm_i32x4_shl(g0, 8)), wasm_i32x4_shl(r0, 16)), va_or));
          back_store_v128(d_off + (uint64_t)(k * 4 + 16), wasm_v128_or(wasm_v128_or(wasm_v128_or(b1, wasm_i32x4_shl(g1, 8)), wasm_i32x4_shl(r1, 16)), va_or));
        }
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < c_px; ++k) {
        const int32_t gx = x + k;
        const int32_t Y = (int32_t)back_load_u8(y_off + (uint64_t)(gx - y_bx)) - 16;
        const int32_t D = (int32_t)back_load_u8(u_off + (uint64_t)((gx >> 1) - u_bx)) - 128;
        const int32_t E = (int32_t)back_load_u8(v_off + (uint64_t)((gx >> 1) - v_bx)) - 128;
        const int32_t C = 298 * Y + 128;
        int32_t r = (C + kR * E) >> 8;
        int32_t g = (C + kGU * D + kGV * E) >> 8;
        int32_t b = (C + kB * D) >> 8;
        if (r < 0) r = 0; else if (r > 255) r = 255;
        if (g < 0) g = 0; else if (g > 255) g = 255;
        if (b < 0) b = 0; else if (b > 255) b = 255;
        back_store_u32(d_off + (uint64_t)(k * 4), ((uint32_t)b | ((uint32_t)g << 8) | ((uint32_t)r << 16)) | a_or);
      }
      d_va += (uint64_t)(c_px * 4); d_off += (uint64_t)(c_px * 4); d_rem -= c_px * 4;
      x += c_px;
    }
  }
  return 0;
}

/* 32bpp BGRA -> 16bpp RGB565 (8 px/iter pure v128, optional 2x2 Bayer [[0,4],[6,2]] ordered dither).
 * dither=0: exact Wine dibdrv convert_8888_to_565 ((p>>8)&0xf800 | (p>>5)&0x07e0 | (p>>3)&0x001f). */
__attribute__((noinline))
static int32_t convert_32_to_16_565_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t dither,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 1) != 0 || (s_stride & 3) != 0 ||
      (dither != 0 && dither != 1)) return 2;
  const int32_t rb_d = w * 2;
  const int32_t rb_s = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb_d, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb_s, h, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)rb_d)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)rb_s)) return 1;
  }

  const v128_t v_rm = wasm_i32x4_splat(0xf800);
  const v128_t v_gm = wasm_i32x4_splat(0x07e0);
  const v128_t v_bm = wasm_i32x4_splat(0x001f);
  const v128_t v_ff = wasm_i32x4_splat(0xff);
  const v128_t b0_rb = wasm_i32x4_make(0, 4, 0, 4);
  const v128_t b0_rb_odd = wasm_i32x4_make(4, 0, 4, 0);
  const v128_t b1_rb = wasm_i32x4_make(6, 2, 6, 2);
  const v128_t b1_rb_odd = wasm_i32x4_make(2, 6, 2, 6);
  const v128_t b0_g = wasm_i32x4_make(0, 2, 0, 2);
  const v128_t b0_g_odd = wasm_i32x4_make(2, 0, 2, 0);
  const v128_t b1_g = wasm_i32x4_make(3, 1, 3, 1);
  const v128_t b1_g_odd = wasm_i32x4_make(1, 3, 1, 3);
  const int32_t is_contig = (!dither && d_stride == rb_d && s_stride == rb_s && (int64_t)rb_s * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 2, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    const int32_t ypar = y & 1;
    int32_t x = 0;
    while (x < row_px) {
      const int32_t rem_px = row_px - x;
      uint64_t d_off = 0, s_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, rem_px * 2, &d_off);
      if (nd < 0) return nd;
      const int32_t ns = gva_sc_read(&s_sc, s_va, rem_px * 4, &s_off);
      if (ns < 0) return ns;
      const int32_t px = (nd >> 1) < (ns >> 2) ? (nd >> 1) : (ns >> 2);
      if (px <= 0) return 1;
      int32_t k = 0;
      if (!dither) {
        for (; k + 8 <= px; k += 8) {
          const v128_t s0 = back_load_v128(s_off + (uint64_t)(k * 4));
          const v128_t s1 = back_load_v128(s_off + (uint64_t)(k * 4 + 16));
          const v128_t p0 = wasm_v128_or(
              wasm_v128_or(wasm_v128_and(wasm_u32x4_shr(s0, 8), v_rm), wasm_v128_and(wasm_u32x4_shr(s0, 5), v_gm)),
              wasm_v128_and(wasm_u32x4_shr(s0, 3), v_bm));
          const v128_t p1 = wasm_v128_or(
              wasm_v128_or(wasm_v128_and(wasm_u32x4_shr(s1, 8), v_rm), wasm_v128_and(wasm_u32x4_shr(s1, 5), v_gm)),
              wasm_v128_and(wasm_u32x4_shr(s1, 3), v_bm));
          back_store_v128(d_off + (uint64_t)(k * 2), wasm_u16x8_narrow_i32x4(p0, p1));
        }
      } else {
        const v128_t v_drb = ((x & 1) == 0) ? (ypar ? b1_rb : b0_rb) : (ypar ? b1_rb_odd : b0_rb_odd);
        const v128_t v_dg  = ((x & 1) == 0) ? (ypar ? b1_g  : b0_g)  : (ypar ? b1_g_odd  : b0_g_odd);
        for (; k + 8 <= px; k += 8) {
          const v128_t s0 = back_load_v128(s_off + (uint64_t)(k * 4));
          const v128_t s1 = back_load_v128(s_off + (uint64_t)(k * 4 + 16));
          const v128_t b0 = wasm_u32x4_shr(wasm_i32x4_min(wasm_i32x4_add(wasm_v128_and(s0, v_ff), v_drb), v_ff), 3);
          const v128_t g0 = wasm_u32x4_shr(wasm_i32x4_min(wasm_i32x4_add(wasm_v128_and(wasm_u32x4_shr(s0, 8), v_ff), v_dg), v_ff), 2);
          const v128_t r0 = wasm_u32x4_shr(wasm_i32x4_min(wasm_i32x4_add(wasm_v128_and(wasm_u32x4_shr(s0, 16), v_ff), v_drb), v_ff), 3);
          const v128_t p0 = wasm_v128_or(wasm_v128_or(wasm_i32x4_shl(r0, 11), wasm_i32x4_shl(g0, 5)), b0);
          const v128_t b1 = wasm_u32x4_shr(wasm_i32x4_min(wasm_i32x4_add(wasm_v128_and(s1, v_ff), v_drb), v_ff), 3);
          const v128_t g1 = wasm_u32x4_shr(wasm_i32x4_min(wasm_i32x4_add(wasm_v128_and(wasm_u32x4_shr(s1, 8), v_ff), v_dg), v_ff), 2);
          const v128_t r1 = wasm_u32x4_shr(wasm_i32x4_min(wasm_i32x4_add(wasm_v128_and(wasm_u32x4_shr(s1, 16), v_ff), v_drb), v_ff), 3);
          const v128_t p1 = wasm_v128_or(wasm_v128_or(wasm_i32x4_shl(r1, 11), wasm_i32x4_shl(g1, 5)), b1);
          back_store_v128(d_off + (uint64_t)(k * 2), wasm_u16x8_narrow_i32x4(p0, p1));
        }
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint32_t p = back_load_u32(s_off + (uint64_t)(k * 4));
        uint32_t b = p & 0xffu;
        uint32_t g = (p >> 8) & 0xffu;
        uint32_t r = (p >> 16) & 0xffu;
        if (dither) {
          const int32_t xp = (x + k) & 1;
          const uint32_t bd = ypar ? (xp ? 2u : 6u) : (xp ? 4u : 0u);
          b += bd; if (b > 255u) b = 255u;
          g += (bd >> 1); if (g > 255u) g = 255u;
          r += bd; if (r > 255u) r = 255u;
        }
        back_store_u16(d_off + (uint64_t)(k * 2), ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3));
      }
      d_va += (uint64_t)(uint32_t)(px * 2);
      s_va += (uint64_t)(uint32_t)(px * 4);
      x += px;
    }
  }
  return 0;
}

/* Noinline scalar tail helper prevents Clang SLP vectorization of ColorMatrix channels. */
__attribute__((noinline))
static uint32_t color_matrix_px_scalar(uint32_t p, const int32_t m[20]) {
  const int32_t c0 = (int32_t)(p & 0xffu);
  const int32_t c1 = (int32_t)((p >> 8) & 0xffu);
  const int32_t c2 = (int32_t)((p >> 16) & 0xffu);
  const int32_t c3 = (int32_t)(p >> 24);
  uint32_t out = 0u;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t j = 0; j < 4; ++j) {
    const int32_t *row = &m[j * 5];
    int32_t v = (c0 * row[0] + c1 * row[1] + c2 * row[2] + c3 * row[3] + row[4] + 128) >> 8;
    if (v < 0) v = 0;
    if (v > 255) v = 255;
    out |= ((uint32_t)v << (j * 8));
  }
  return out;
}

/* GDI+ ColorMatrix / Direct2D 4x4 Q8.8 fixed-point matrix + bias transform (4 px/iter pure i32x4).
 * mat_va holds 20 int32_t (80 B: 4 rows x [m0,m1,m2,m3,bias]), staged once from GuestVA.
 * Supports exact in-place (dst_va == src_va && d_stride == s_stride) and rejects partial overlap. */
__attribute__((noinline))
static int32_t color_matrix_4x4_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    uint64_t mat_va,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  const int32_t in_place = (dst_va == src_va && d_stride == s_stride);
  if (!in_place) {
    prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
    if (prc < 0) return prc;
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)rb)) return 1;
  }
  prc = gva_preflight_read_span(mat_va, UINT64_C(80));
  if (prc < 0) return prc;

  _Alignas(16) int32_t mat[20];
  {
    uint8_t *mb = (uint8_t *)mat;
    gva_span_cache_t m_sc;
    gva_sc_init_bsc(&m_sc, mat_va, 80, 1, 80, bsc);
    uint64_t cur = mat_va;
    int32_t rem = 80, off = 0;
    while (rem > 0) {
      uint64_t mo = 0;
      const int32_t n = gva_sc_read(&m_sc, cur, rem, &mo);
      if (n <= 0) return n < 0 ? n : 1;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t i = 0; i < n; ++i) mb[off + i] = (uint8_t)back_load_u8(mo + (uint64_t)i);
      off += n; cur += (uint64_t)(uint32_t)n; rem -= n;
    }
  }

  const v128_t v_ff = wasm_i32x4_splat(0xff);
  const v128_t v_zero = wasm_i32x4_splat(0);
  const v128_t v_255 = wasm_i32x4_splat(255);
  const volatile int32_t *mp = mat;
  const v128_t vm00 = wasm_i32x4_splat(mp[0]),  vm01 = wasm_i32x4_splat(mp[1]),  vm02 = wasm_i32x4_splat(mp[2]),  vm03 = wasm_i32x4_splat(mp[3]),  vb0 = wasm_i32x4_splat(mp[4] + 128);
  const v128_t vm10 = wasm_i32x4_splat(mp[5]),  vm11 = wasm_i32x4_splat(mp[6]),  vm12 = wasm_i32x4_splat(mp[7]),  vm13 = wasm_i32x4_splat(mp[8]),  vb1 = wasm_i32x4_splat(mp[9] + 128);
  const v128_t vm20 = wasm_i32x4_splat(mp[10]), vm21 = wasm_i32x4_splat(mp[11]), vm22 = wasm_i32x4_splat(mp[12]), vm23 = wasm_i32x4_splat(mp[13]), vb2 = wasm_i32x4_splat(mp[14] + 128);
  const v128_t vm30 = wasm_i32x4_splat(mp[15]), vm31 = wasm_i32x4_splat(mp[16]), vm32 = wasm_i32x4_splat(mp[17]), vm33 = wasm_i32x4_splat(mp[18]), vb3 = wasm_i32x4_splat(mp[19] + 128);

  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? rb * h : rb;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rlen, rows, d_stride, bsc);
  if (!in_place) {
    gva_sc_init_bsc(&s_sc, src_va, rlen, rows, s_stride, bsc);
  }

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0, s = 0;
      int32_t n = 0;
      if (in_place) {
        n = gva_sc_write(&d_sc, d_va, rem, &d);
        s = d;
      } else {
        uint64_t offs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
        d = offs[0];
        s = offs[1];
      }
      if (n < 4) return n < 0 ? n : 1;
      const int32_t chunk = n & ~3;
      int32_t i = 0;
      for (; i + 16 <= chunk; i += 16) {
        const v128_t sv = back_load_v128(s + (uint64_t)i);
        const v128_t c0 = wasm_v128_and(sv, v_ff);
        const v128_t c1 = wasm_v128_and(wasm_u32x4_shr(sv, 8), v_ff);
        const v128_t c2 = wasm_v128_and(wasm_u32x4_shr(sv, 16), v_ff);
        const v128_t c3 = wasm_u32x4_shr(sv, 24);
        const v128_t o0 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(
            wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(c0, vm00), wasm_i32x4_mul(c1, vm01)),
                           wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(c2, vm02), wasm_i32x4_mul(c3, vm03)), vb0)), 8), v_zero), v_255);
        const v128_t o1 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(
            wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(c0, vm10), wasm_i32x4_mul(c1, vm11)),
                           wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(c2, vm12), wasm_i32x4_mul(c3, vm13)), vb1)), 8), v_zero), v_255);
        const v128_t o2 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(
            wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(c0, vm20), wasm_i32x4_mul(c1, vm21)),
                           wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(c2, vm22), wasm_i32x4_mul(c3, vm23)), vb2)), 8), v_zero), v_255);
        const v128_t o3 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(
            wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(c0, vm30), wasm_i32x4_mul(c1, vm31)),
                           wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(c2, vm32), wasm_i32x4_mul(c3, vm33)), vb3)), 8), v_zero), v_255);
        back_store_v128(d + (uint64_t)i, wasm_v128_or(
            wasm_v128_or(o0, wasm_i32x4_shl(o1, 8)),
            wasm_v128_or(wasm_i32x4_shl(o2, 16), wasm_i32x4_shl(o3, 24))));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; i < chunk; i += 4) {
        back_store_u32(d + (uint64_t)i, color_matrix_px_scalar(back_load_u32(s + (uint64_t)i), mat));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline v128_t gray_4px_i32x4(v128_t sv, v128_t v_ff, v128_t v_kr, v128_t v_kg, v128_t v_kb, v128_t v_128) {
  const v128_t b = wasm_v128_and(sv, v_ff);
  const v128_t g = wasm_v128_and(wasm_u32x4_shr(sv, 8), v_ff);
  const v128_t r = wasm_v128_and(wasm_u32x4_shr(sv, 16), v_ff);
  return wasm_u32x4_shr(
      wasm_i32x4_add(
          wasm_i32x4_add(wasm_i32x4_mul(r, v_kr), wasm_i32x4_mul(g, v_kg)),
          wasm_i32x4_add(wasm_i32x4_mul(b, v_kb), v_128)), 8);
}

/* 32bpp BGRA -> 8bpp grayscale (16 px/iter pure v128, 0 extract/replace_lane).
 * matrix_mode: 0=BT.601 (77/150/29), 1=BT.709 (54/183/19). */
__attribute__((noinline))
static int32_t convert_32_to_8_gray_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t matrix_mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (s_stride & 3) != 0 || (matrix_mode != 0 && matrix_mode != 1)) return 2;
  const int32_t rb_s = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, w, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb_s, h, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)w)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)rb_s)) return 1;
  }

  const uint32_t kR = matrix_mode ? 54u  : 77u;
  const uint32_t kG = matrix_mode ? 183u : 150u;
  const uint32_t kB = matrix_mode ? 19u  : 29u;
  const v128_t v_ff = wasm_i32x4_splat(0xff);
  const v128_t v_128 = wasm_i32x4_splat(128);
  const v128_t v_kr = wasm_i32x4_splat((int32_t)kR);
  const v128_t v_kg = wasm_i32x4_splat((int32_t)kG);
  const v128_t v_kb = wasm_i32x4_splat((int32_t)kB);

  const int32_t is_contig = (d_stride == w && s_stride == rb_s && (int64_t)rb_s * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = row_px;
    while (rem_px > 0) {
      uint64_t d_off = 0, s_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, rem_px, &d_off);
      if (nd < 0) return nd;
      const int32_t ns = gva_sc_read(&s_sc, s_va, rem_px * 4, &s_off);
      if (ns < 0) return ns;
      const int32_t px = nd < (ns >> 2) ? nd : (ns >> 2);
      if (px <= 0) return 1;
      int32_t k = 0;
      for (; k + 16 <= px; k += 16) {
        const uint64_t so = s_off + (uint64_t)(k * 4);
        const v128_t y0 = gray_4px_i32x4(back_load_v128(so + 0u),  v_ff, v_kr, v_kg, v_kb, v_128);
        const v128_t y1 = gray_4px_i32x4(back_load_v128(so + 16u), v_ff, v_kr, v_kg, v_kb, v_128);
        const v128_t y2 = gray_4px_i32x4(back_load_v128(so + 32u), v_ff, v_kr, v_kg, v_kb, v_128);
        const v128_t y3 = gray_4px_i32x4(back_load_v128(so + 48u), v_ff, v_kr, v_kg, v_kb, v_128);
        back_store_v128(d_off + (uint64_t)k,
            wasm_u8x16_narrow_i16x8(wasm_u16x8_narrow_i32x4(y0, y1), wasm_u16x8_narrow_i32x4(y2, y3)));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint32_t p = back_load_u32(s_off + (uint64_t)(k * 4));
        const uint32_t b = p & 0xffu;
        const uint32_t g = (p >> 8) & 0xffu;
        const uint32_t r = (p >> 16) & 0xffu;
        back_store_u8(d_off + (uint64_t)k, (r * kR + g * kG + b * kB + 128u) >> 8);
      }
      d_va += (uint64_t)(uint32_t)px;
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem_px -= px;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t grad_quad_px_scalar(const int32_t lc[4], const int32_t rc_c[4], int32_t fx) {
  const int32_t ifx = 256 - fx;
  uint32_t out = 0u;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t c = 0; c < 4; ++c) {
    const uint32_t v = (uint32_t)((lc[c] * ifx + rc_c[c] * fx + 128) >> 8);
    out |= (v << (c * 8));
  }
  return out;
}

/* 4-corner bilinear RGBA32 color gradient (4 px/iter pure i32x4, 0 extract/replace_lane).
 * Exact on all 4 corners (c00, c10, c01, c11); zero division in inner loop. */
__attribute__((noinline))
static int32_t gradient_bilinear_quad_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h,
    uint32_t c00, uint32_t c10, uint32_t c01, uint32_t c11,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  const int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;

  const int32_t u_step = (w > 1) ? (16777216 / (w - 1)) : 0;
  const v128_t v_0123 = wasm_i32x4_make(0, 1, 2, 3);
  const v128_t v_u_step = wasm_i32x4_splat(u_step);
  const v128_t v_256 = wasm_i32x4_splat(256);
  const v128_t v_128 = wasm_i32x4_splat(128);

  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    const int32_t fy = (h > 1) ? (int32_t)(((int64_t)y * 256) / (int64_t)(h - 1)) : 0;
    const int32_t ify = 256 - fy;
    int32_t lc[4], rc_c[4];
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t c = 0; c < 4; ++c) {
      const int32_t sh = c * 8;
      lc[c] = (int32_t)((((int32_t)((c00 >> sh) & 0xffu) * ify) + ((int32_t)((c01 >> sh) & 0xffu) * fy) + 128) >> 8);
      rc_c[c] = (int32_t)((((int32_t)((c10 >> sh) & 0xffu) * ify) + ((int32_t)((c11 >> sh) & 0xffu) * fy) + 128) >> 8);
    }
    const volatile int32_t *lp = lc;
    const volatile int32_t *rp = rc_c;
    const v128_t vl0 = wasm_i32x4_splat(lp[0]), vr0 = wasm_i32x4_splat(rp[0]);
    const v128_t vl1 = wasm_i32x4_splat(lp[1]), vr1 = wasm_i32x4_splat(rp[1]);
    const v128_t vl2 = wasm_i32x4_splat(lp[2]), vr2 = wasm_i32x4_splat(rp[2]);
    const v128_t vl3 = wasm_i32x4_splat(lp[3]), vr3 = wasm_i32x4_splat(rp[3]);

    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t x = 0;
    while (x < w) {
      uint64_t d_off = 0;
      const int32_t n = gva_sc_write(&d_sc, d_va, (w - x) * 4, &d_off);
      if (n < 4) return n < 0 ? n : 1;
      const int32_t chunk_px = n >> 2;
      int32_t k = 0;
      for (; k + 4 <= chunk_px; k += 4) {
        const v128_t vx = wasm_i32x4_add(wasm_i32x4_splat(x + k), v_0123);
        const v128_t v_fx = wasm_i32x4_shr(wasm_i32x4_mul(vx, v_u_step), 16);
        const v128_t v_ifx = wasm_i32x4_sub(v_256, v_fx);
        const v128_t o0 = wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(vl0, v_ifx), wasm_i32x4_mul(vr0, v_fx)), v_128), 8);
        const v128_t o1 = wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(vl1, v_ifx), wasm_i32x4_mul(vr1, v_fx)), v_128), 8);
        const v128_t o2 = wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(vl2, v_ifx), wasm_i32x4_mul(vr2, v_fx)), v_128), 8);
        const v128_t o3 = wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(vl3, v_ifx), wasm_i32x4_mul(vr3, v_fx)), v_128), 8);
        back_store_v128(d_off + (uint64_t)(k * 4), wasm_v128_or(
            wasm_v128_or(o0, wasm_i32x4_shl(o1, 8)),
            wasm_v128_or(wasm_i32x4_shl(o2, 16), wasm_i32x4_shl(o3, 24))));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < chunk_px; ++k) {
        const int32_t fx = ((x + k) * u_step) >> 16;
        back_store_u32(d_off + (uint64_t)(k * 4), grad_quad_px_scalar(lc, rc_c, fx));
      }
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      x += chunk_px;
    }
  }
  return 0;
}

static inline v128_t expand_565_to_8888_i32x4(v128_t p, v128_t v_m1f, v128_t v_m3f, v128_t v_a) {
  const v128_t r5 = wasm_v128_and(wasm_u32x4_shr(p, 11), v_m1f);
  const v128_t g6 = wasm_v128_and(wasm_u32x4_shr(p, 5), v_m3f);
  const v128_t b5 = wasm_v128_and(p, v_m1f);
  const v128_t r = wasm_v128_or(wasm_i32x4_shl(r5, 3), wasm_u32x4_shr(r5, 2));
  const v128_t g = wasm_v128_or(wasm_i32x4_shl(g6, 2), wasm_u32x4_shr(g6, 4));
  const v128_t b = wasm_v128_or(wasm_i32x4_shl(b5, 3), wasm_u32x4_shr(b5, 2));
  return wasm_v128_or(wasm_v128_or(b, wasm_i32x4_shl(g, 8)), wasm_v128_or(wasm_i32x4_shl(r, 16), v_a));
}

static inline uint32_t expand_565_to_8888_u32(uint32_t p, uint32_t ab) {
  const uint32_t r5 = (p >> 11) & 0x1fu, g6 = (p >> 5) & 0x3fu, b5 = p & 0x1fu;
  const uint32_t r = (r5 << 3) | (r5 >> 2);
  const uint32_t g = (g6 << 2) | (g6 >> 4);
  const uint32_t b = (b5 << 3) | (b5 >> 2);
  return b | (g << 8) | (r << 16) | ab;
}

/* Scaled 16bpp RGB565 -> 32bpp BGRA stretch blit (1:1 8-px v128 fast path + dual-row cached nearest/bilinear).
 * mode: 0=nearest-neighbor, 1=8.8 fixed-point bilinear (reuses noinline plg_affine_bilerp_px). */
__attribute__((noinline))
static int32_t stretch_16_565_to_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t sw, int32_t sh,
    int32_t mode, uint32_t alpha_byte,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || sw <= 0 || sh <= 0 ||
      (int64_t)w > (INT32_MAX / 4) || (int64_t)sw > (INT32_MAX / 2) ||
      (d_stride & 3) != 0 || (s_stride & 1) != 0 ||
      (mode != 0 && mode != 1)) return 2;
  const int32_t d_rb = w * 4;
  const int32_t s_rb = sw * 2;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, sh, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(sh - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)d_rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)s_rb)) return 1;
  }

  const uint32_t ab = (alpha_byte & 0xffu) << 24;
  const v128_t v_m1f = wasm_i32x4_splat(0x1f);
  const v128_t v_m3f = wasm_i32x4_splat(0x3f);
  const v128_t v_a = wasm_i32x4_splat((int32_t)ab);
  gva_span_cache_t d_sc, s0_sc, s1_sc;

  if (w == sw && h == sh && mode == 0) {
    const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)d_rb * (int64_t)h <= INT32_MAX);
    const int32_t rows = is_contig ? 1 : h;
    const int32_t row_px = is_contig ? (w * h) : w;
    gva_sc_init_bsc(&d_sc, dst_va, row_px * 4, rows, d_stride, bsc);
    gva_sc_init_bsc(&s0_sc, src_va, row_px * 2, rows, s_stride, bsc);
    for (int32_t y = 0; y < rows; ++y) {
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
      uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
      int32_t rem_px = row_px;
      while (rem_px > 0) {
        uint64_t d_off = 0, s_off = 0;
        const int32_t nd = gva_sc_write(&d_sc, d_va, rem_px * 4, &d_off);
        if (nd < 0) return nd;
        const int32_t ns = gva_sc_read(&s0_sc, s_va, rem_px * 2, &s_off);
        if (ns < 0) return ns;
        const int32_t px = (nd >> 2) < (ns >> 1) ? (nd >> 2) : (ns >> 1);
        if (px <= 0) return 1;
        int32_t k = 0;
        for (; k + 8 <= px; k += 8) {
          const v128_t s16 = back_load_v128(s_off + (uint64_t)(k * 2));
          back_store_v128(d_off + (uint64_t)(k * 4), expand_565_to_8888_i32x4(wasm_u32x4_extend_low_u16x8(s16), v_m1f, v_m3f, v_a));
          back_store_v128(d_off + (uint64_t)(k * 4 + 16), expand_565_to_8888_i32x4(wasm_u32x4_extend_high_u16x8(s16), v_m1f, v_m3f, v_a));
        }
        #pragma clang loop vectorize(disable) unroll(disable)
        for (; k < px; ++k) {
          back_store_u32(d_off + (uint64_t)(k * 4), expand_565_to_8888_u32(back_load_u16(s_off + (uint64_t)(k * 2)), ab));
        }
        d_va += (uint64_t)(uint32_t)(px * 4);
        s_va += (uint64_t)(uint32_t)(px * 2);
        rem_px -= px;
      }
    }
    return 0;
  }

  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s0_sc, src_va, s_rb, sh, s_stride, bsc);
  gva_sc_init_bsc(&s1_sc, src_va, s_rb, sh, s_stride, bsc);
  const int32_t u_step = (sw > 1 && w > 1) ? (((sw - 1) * 256) / (w - 1)) : 0;
  const int32_t v_step = (sh > 1 && h > 1) ? (((sh - 1) * 256) / (h - 1)) : 0;

  for (int32_t dy = 0; dy < h; ++dy) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    int32_t dx = 0;
    while (dx < w) {
      uint64_t d_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, (w - dx) * 4, &d_off);
      if (nd < 4) return nd < 0 ? nd : 1;
      const int32_t chunk_px = nd >> 2;
      if (mode == 0) {
        const int32_t sy = (int32_t)(((int64_t)dy * (int64_t)sh) / (int64_t)h);
        const uint64_t s_row = src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t k = 0; k < chunk_px; ++k) {
          const int32_t sx = (int32_t)(((int64_t)(dx + k) * (int64_t)sw) / (int64_t)w);
          uint64_t so = 0;
          if (gva_sc_read(&s0_sc, s_row + (uint64_t)(sx * 2), 2, &so) < 2) return -1;
          back_store_u32(d_off + (uint64_t)(k * 4), expand_565_to_8888_u32(back_load_u16(so), ab));
        }
      } else {
        const int32_t v = dy * v_step;
        const int32_t sy0 = v >> 8;
        const int32_t sy1 = (sy0 + 1 < sh) ? (sy0 + 1) : sy0;
        const uint32_t fy = (uint32_t)(v & 255);
        const uint64_t r0 = src_va + (uint64_t)((int64_t)sy0 * (int64_t)s_stride);
        const uint64_t r1 = src_va + (uint64_t)((int64_t)sy1 * (int64_t)s_stride);
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t k = 0; k < chunk_px; ++k) {
          const int32_t u = (dx + k) * u_step;
          const int32_t sx0 = u >> 8;
          const int32_t sx1 = (sx0 + 1 < sw) ? (sx0 + 1) : sx0;
          const uint32_t fx = (uint32_t)(u & 255);
          uint64_t s00 = 0, s10 = 0, s01 = 0, s11 = 0;
          if (gva_sc_read(&s0_sc, r0 + (uint64_t)(sx0 * 2), 2, &s00) < 2) return -1;
          if (gva_sc_read(&s0_sc, r0 + (uint64_t)(sx1 * 2), 2, &s10) < 2) return -1;
          if (gva_sc_read(&s1_sc, r1 + (uint64_t)(sx0 * 2), 2, &s01) < 2) return -1;
          if (gva_sc_read(&s1_sc, r1 + (uint64_t)(sx1 * 2), 2, &s11) < 2) return -1;
          back_store_u32(d_off + (uint64_t)(k * 4),
              plg_affine_bilerp_px(
                  expand_565_to_8888_u32(back_load_u16(s00), ab),
                  expand_565_to_8888_u32(back_load_u16(s10), ab),
                  expand_565_to_8888_u32(back_load_u16(s01), ab),
                  expand_565_to_8888_u32(back_load_u16(s11), ab), fx, fy));
        }
      }
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      dx += chunk_px;
    }
  }
  return 0;
}

static inline int32_t shadow_stage_alpha_row_sc(
    gva_span_cache_t *s_sc, uint16_t *dst_a, uint64_t src_row_va,
    int32_t w, int32_t x0, int32_t sw, int32_t r) {
  const int32_t lx_pad = (x0 >= r) ? 0 : (r - x0);
  const int32_t rx0 = (x0 >= r) ? (x0 - r) : 0;
  const int32_t rx1 = (x0 + sw + r - 1) < w ? (x0 + sw + r - 1) : (w - 1);
  int32_t dst_i = lx_pad;
  uint64_t s_va = src_row_va + (uint64_t)(rx0 * 4);
  int32_t rem = (rx1 - rx0 + 1) * 4;
  while (rem > 0) {
    uint64_t s_off = 0;
    const int32_t n = gva_sc_read(s_sc, s_va, rem, &s_off);
    if (n < 4) return n < 0 ? n : 1;
    const int32_t px = n >> 2;
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t i = 0; i < px; ++i) dst_a[dst_i + i] = (uint16_t)back_load_u8(s_off + (uint64_t)(i * 4 + 3));
    dst_i += px;
    s_va += (uint64_t)(uint32_t)(px * 4);
    rem -= px * 4;
  }
  const uint16_t first_a = dst_a[lx_pad];
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t p = 0; p < lx_pad; ++p) dst_a[p] = first_a;
  const uint16_t last_a = dst_a[dst_i - 1];
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t p = dst_i; p < sw + 16; ++p) dst_a[p] = last_a;
  return 0;
}

__attribute__((noinline))
static uint32_t shadow_over_px_scalar(uint32_t dp, uint32_t sh_argb, uint32_t blur_a) {
  const uint32_t sh_b = sh_argb & 0xffu, sh_g = (sh_argb >> 8) & 0xffu, sh_r = (sh_argb >> 16) & 0xffu, sh_a = (sh_argb >> 24) & 0xffu;
  const uint32_t eff_a = (blur_a * sh_a + 127u) / 255u;
  const uint32_t ia = 255u - eff_a;
  const uint32_t ob = (sh_b * eff_a + (dp & 0xffu) * ia + 127u) / 255u;
  const uint32_t og = (sh_g * eff_a + ((dp >> 8) & 0xffu) * ia + 127u) / 255u;
  const uint32_t or_ = (sh_r * eff_a + ((dp >> 16) & 0xffu) * ia + 127u) / 255u;
  uint32_t oa = eff_a + ((((dp >> 24) & 0xffu) * ia + 127u) / 255u);
  if (oa > 255u) oa = 255u;
  return ob | (og << 8) | (or_ << 16) | (oa << 24);
}

/* DWM / Direct2D drop-shadow kernel: alpha-channel box blur (r=1: 3x3, r=2: 5x5 modulo-(2r+1) rolling ring)
 * multiplied by shadow opacity and SRC_OVER composited onto 32bpp dst (pure v128, 0 extract/replace_lane). */
__attribute__((noinline))
static int32_t shadow_blur_alpha_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    uint32_t shadow_argb, int32_t radius,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      (radius != 1 && radius != 2)) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)rb)) return 1;
  }

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  enum { SH_STRIP = 256, SH_CAP = 272 };
  _Alignas(16) uint16_t ring[5][SH_CAP];
  _Alignas(16) uint16_t vsum[SH_CAP];
  _Alignas(16) uint16_t blur_a[SH_CAP];
  const int32_t k_rows = radius * 2 + 1;
  const v128_t v_half = wasm_i16x8_splat((int16_t)(radius == 1 ? 4 : 12));
  const v128_t v_255 = wasm_i16x8_splat(255);
  const v128_t v_sha = wasm_i16x8_splat((int16_t)((shadow_argb >> 24) & 0xffu));
  const v128_t v_sh_src = wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)(shadow_argb | 0xff000000u)));
  const v128_t v_sh_2px = wasm_i8x16_shuffle(v_sh_src, v_sh_src, 0,1,2,3,4,5,6,7, 0,1,2,3,4,5,6,7);

  for (int32_t x0 = 0; x0 < w; x0 += SH_STRIP) {
    const int32_t sw = (w - x0) < SH_STRIP ? (w - x0) : SH_STRIP;
    const int32_t s_pad = (sw + radius * 2 + 7) & ~7;
    const int32_t pre_h = (h < (radius + 1)) ? h : (radius + 1);
    for (int32_t py = 0; py < pre_h; ++py) {
      const int32_t rc = shadow_stage_alpha_row_sc(&s_sc, ring[py],
          src_va + (uint64_t)((int64_t)py * (int64_t)s_stride), w, x0, sw, radius);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      if (radius == 1) {
        const uint16_t *p0 = ring[(y > 0 ? y - 1 : 0) % 3];
        const uint16_t *p1 = ring[y % 3];
        const uint16_t *p2 = ring[(y + 1 < h ? y + 1 : h - 1) % 3];
        for (int32_t x = 0; x < s_pad; x += 8) {
          wasm_v128_store(&vsum[x], wasm_i16x8_add(wasm_i16x8_add(wasm_v128_load(&p0[x]), wasm_v128_load(&p1[x])), wasm_v128_load(&p2[x])));
        }
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t x = 0; x < sw; x += 8) {
          const v128_t s = wasm_i16x8_add(wasm_i16x8_add(wasm_v128_load(&vsum[x]), wasm_v128_load(&vsum[x + 1])),
                                          wasm_i16x8_add(wasm_v128_load(&vsum[x + 2]), v_half));
          wasm_v128_store(&blur_a[x], div9_u16x8(s));
        }
      } else {
        const uint16_t *p0 = ring[(y > 1 ? y - 2 : 0) % 5];
        const uint16_t *p1 = ring[(y > 0 ? y - 1 : 0) % 5];
        const uint16_t *p2 = ring[y % 5];
        const uint16_t *p3 = ring[(y + 1 < h ? y + 1 : h - 1) % 5];
        const uint16_t *p4 = ring[(y + 2 < h ? y + 2 : h - 1) % 5];
        for (int32_t x = 0; x < s_pad; x += 8) {
          wasm_v128_store(&vsum[x], wasm_i16x8_add(
              wasm_i16x8_add(wasm_v128_load(&p0[x]), wasm_v128_load(&p1[x])),
              wasm_i16x8_add(wasm_v128_load(&p2[x]), wasm_i16x8_add(wasm_v128_load(&p3[x]), wasm_v128_load(&p4[x])))));
        }
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t x = 0; x < sw; x += 8) {
          const v128_t s = wasm_i16x8_add(
              wasm_i16x8_add(wasm_v128_load(&vsum[x]), wasm_v128_load(&vsum[x + 1])),
              wasm_i16x8_add(wasm_v128_load(&vsum[x + 2]),
                  wasm_i16x8_add(wasm_v128_load(&vsum[x + 3]),
                      wasm_i16x8_add(wasm_v128_load(&vsum[x + 4]), v_half))));
          wasm_v128_store(&blur_a[x], div25_u16x8(s));
        }
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride) + (uint64_t)(x0 * 4);
      int32_t dx = 0;
      while (dx < sw) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, (sw - dx) * 4, &d_off);
        if (n < 4) return n < 0 ? n : 1;
        const int32_t chunk_px = n >> 2;
        int32_t k = 0;
        for (; k + 4 <= chunk_px; k += 4) {
          const uint64_t doff = d_off + (uint64_t)(k * 4);
          const v128_t dv = back_load_v128(doff);
          const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv);
          const v128_t d23 = wasm_u16x8_extend_high_u8x16(dv);
          const v128_t ba = div255_round_u16x8(wasm_i16x8_mul(wasm_v128_load(&blur_a[dx + k]), v_sha));
          const v128_t a01 = wasm_i8x16_shuffle(ba, ba, 0,1,0,1,0,1,0,1, 2,3,2,3,2,3,2,3);
          const v128_t a23 = wasm_i8x16_shuffle(ba, ba, 4,5,4,5,4,5,4,5, 6,7,6,7,6,7,6,7);
          const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(v_sh_2px, a01), wasm_i16x8_mul(d01, wasm_i16x8_sub(v_255, a01))));
          const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(v_sh_2px, a23), wasm_i16x8_mul(d23, wasm_i16x8_sub(v_255, a23))));
          back_store_v128(doff, wasm_u8x16_narrow_i16x8(r01, r23));
        }
        #pragma clang loop vectorize(disable) unroll(disable)
        for (; k < chunk_px; ++k) {
          const uint64_t doff = d_off + (uint64_t)(k * 4);
          back_store_u32(doff, shadow_over_px_scalar(back_load_u32(doff), shadow_argb, blur_a[dx + k]));
        }
        d_va += (uint64_t)(uint32_t)(chunk_px * 4);
        dx += chunk_px;
      }
      if (y + radius + 1 < h) {
        const int32_t ny = y + radius + 1;
        const int32_t rc = shadow_stage_alpha_row_sc(&s_sc, ring[ny % k_rows],
            src_va + (uint64_t)((int64_t)ny * (int64_t)s_stride), w, x0, sw, radius);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

static inline v128_t expand_555_to_8888_i32x4(v128_t p, v128_t v_m1f, v128_t v_a) {
  const v128_t r5 = wasm_v128_and(wasm_u32x4_shr(p, 10), v_m1f);
  const v128_t g5 = wasm_v128_and(wasm_u32x4_shr(p, 5), v_m1f);
  const v128_t b5 = wasm_v128_and(p, v_m1f);
  const v128_t r = wasm_v128_or(wasm_i32x4_shl(r5, 3), wasm_u32x4_shr(r5, 2));
  const v128_t g = wasm_v128_or(wasm_i32x4_shl(g5, 3), wasm_u32x4_shr(g5, 2));
  const v128_t b = wasm_v128_or(wasm_i32x4_shl(b5, 3), wasm_u32x4_shr(b5, 2));
  return wasm_v128_or(wasm_v128_or(b, wasm_i32x4_shl(g, 8)), wasm_v128_or(wasm_i32x4_shl(r, 16), v_a));
}

static inline uint32_t expand_555_to_8888_u32(uint32_t p, uint32_t ab) {
  const uint32_t r5 = (p >> 10) & 0x1fu, g5 = (p >> 5) & 0x1fu, b5 = p & 0x1fu;
  const uint32_t r = (r5 << 3) | (r5 >> 2);
  const uint32_t g = (g5 << 3) | (g5 >> 2);
  const uint32_t b = (b5 << 3) | (b5 >> 2);
  return b | (g << 8) | (r << 16) | ab;
}

/* Scaled 16bpp XRGB1555 -> 32bpp BGRA stretch blit (1:1 8-px v128 fast path + dual-row cached nearest/bilinear).
 * mode: 0=nearest-neighbor, 1=8.8 fixed-point bilinear (reuses noinline plg_affine_bilerp_px). */
__attribute__((noinline))
static int32_t stretch_16_555_to_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t sw, int32_t sh,
    int32_t mode, uint32_t alpha_byte,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || sw <= 0 || sh <= 0 ||
      (int64_t)w > (INT32_MAX / 4) || (int64_t)sw > (INT32_MAX / 2) ||
      (d_stride & 3) != 0 || (s_stride & 1) != 0 ||
      (mode != 0 && mode != 1)) return 2;
  const int32_t d_rb = w * 4;
  const int32_t s_rb = sw * 2;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, sh, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(sh - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)d_rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)s_rb)) return 1;
  }

  const uint32_t ab = (alpha_byte & 0xffu) << 24;
  const v128_t v_m1f = wasm_i32x4_splat(0x1f);
  const v128_t v_a = wasm_i32x4_splat((int32_t)ab);
  gva_span_cache_t d_sc, s0_sc, s1_sc;

  if (w == sw && h == sh && mode == 0) {
    const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)d_rb * (int64_t)h <= INT32_MAX);
    const int32_t rows = is_contig ? 1 : h;
    const int32_t row_px = is_contig ? (w * h) : w;
    gva_sc_init_bsc(&d_sc, dst_va, row_px * 4, rows, d_stride, bsc);
    gva_sc_init_bsc(&s0_sc, src_va, row_px * 2, rows, s_stride, bsc);
    for (int32_t y = 0; y < rows; ++y) {
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
      uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
      int32_t rem_px = row_px;
      while (rem_px > 0) {
        uint64_t d_off = 0, s_off = 0;
        const int32_t nd = gva_sc_write(&d_sc, d_va, rem_px * 4, &d_off);
        if (nd < 0) return nd;
        const int32_t ns = gva_sc_read(&s0_sc, s_va, rem_px * 2, &s_off);
        if (ns < 0) return ns;
        const int32_t px = (nd >> 2) < (ns >> 1) ? (nd >> 2) : (ns >> 1);
        if (px <= 0) return 1;
        int32_t k = 0;
        for (; k + 8 <= px; k += 8) {
          const v128_t s16 = back_load_v128(s_off + (uint64_t)(k * 2));
          back_store_v128(d_off + (uint64_t)(k * 4), expand_555_to_8888_i32x4(wasm_u32x4_extend_low_u16x8(s16), v_m1f, v_a));
          back_store_v128(d_off + (uint64_t)(k * 4 + 16), expand_555_to_8888_i32x4(wasm_u32x4_extend_high_u16x8(s16), v_m1f, v_a));
        }
        #pragma clang loop vectorize(disable) unroll(disable)
        for (; k < px; ++k) {
          back_store_u32(d_off + (uint64_t)(k * 4), expand_555_to_8888_u32(back_load_u16(s_off + (uint64_t)(k * 2)), ab));
        }
        d_va += (uint64_t)(uint32_t)(px * 4);
        s_va += (uint64_t)(uint32_t)(px * 2);
        rem_px -= px;
      }
    }
    return 0;
  }

  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s0_sc, src_va, s_rb, sh, s_stride, bsc);
  gva_sc_init_bsc(&s1_sc, src_va, s_rb, sh, s_stride, bsc);
  const int32_t u_step = (sw > 1 && w > 1) ? (((sw - 1) * 256) / (w - 1)) : 0;
  const int32_t v_step = (sh > 1 && h > 1) ? (((sh - 1) * 256) / (h - 1)) : 0;

  for (int32_t dy = 0; dy < h; ++dy) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    int32_t dx = 0;
    while (dx < w) {
      uint64_t d_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, (w - dx) * 4, &d_off);
      if (nd < 4) return nd < 0 ? nd : 1;
      const int32_t chunk_px = nd >> 2;
      if (mode == 0) {
        const int32_t sy = (int32_t)(((int64_t)dy * (int64_t)sh) / (int64_t)h);
        const uint64_t s_row = src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t k = 0; k < chunk_px; ++k) {
          const int32_t sx = (int32_t)(((int64_t)(dx + k) * (int64_t)sw) / (int64_t)w);
          uint64_t so = 0;
          if (gva_sc_read(&s0_sc, s_row + (uint64_t)(sx * 2), 2, &so) < 2) return -1;
          back_store_u32(d_off + (uint64_t)(k * 4), expand_555_to_8888_u32(back_load_u16(so), ab));
        }
      } else {
        const int32_t v = dy * v_step;
        const int32_t sy0 = v >> 8;
        const int32_t sy1 = (sy0 + 1 < sh) ? (sy0 + 1) : sy0;
        const uint32_t fy = (uint32_t)(v & 255);
        const uint64_t r0 = src_va + (uint64_t)((int64_t)sy0 * (int64_t)s_stride);
        const uint64_t r1 = src_va + (uint64_t)((int64_t)sy1 * (int64_t)s_stride);
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t k = 0; k < chunk_px; ++k) {
          const int32_t u = (dx + k) * u_step;
          const int32_t sx0 = u >> 8;
          const int32_t sx1 = (sx0 + 1 < sw) ? (sx0 + 1) : sx0;
          const uint32_t fx = (uint32_t)(u & 255);
          uint64_t s00 = 0, s10 = 0, s01 = 0, s11 = 0;
          if (gva_sc_read(&s0_sc, r0 + (uint64_t)(sx0 * 2), 2, &s00) < 2) return -1;
          if (gva_sc_read(&s0_sc, r0 + (uint64_t)(sx1 * 2), 2, &s10) < 2) return -1;
          if (gva_sc_read(&s1_sc, r1 + (uint64_t)(sx0 * 2), 2, &s01) < 2) return -1;
          if (gva_sc_read(&s1_sc, r1 + (uint64_t)(sx1 * 2), 2, &s11) < 2) return -1;
          back_store_u32(d_off + (uint64_t)(k * 4),
              plg_affine_bilerp_px(
                  expand_555_to_8888_u32(back_load_u16(s00), ab),
                  expand_555_to_8888_u32(back_load_u16(s10), ab),
                  expand_555_to_8888_u32(back_load_u16(s01), ab),
                  expand_555_to_8888_u32(back_load_u16(s11), ab), fx, fy));
        }
      }
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      dx += chunk_px;
    }
  }
  return 0;
}

/* Noinline separable Catmull-Rom 4x4 Q8 bicubic kernel (prevents Clang SLP lane ops). */
__attribute__((noinline))
static uint32_t bicubic_catmull_rom_4x4_px(
    const uint32_t p[16], const int32_t wx[4], const int32_t wy[4]) {
  const volatile int32_t *wxp = wx;
  const volatile int32_t *wyp = wy;
  const int32_t w0 = wxp[0], w1 = wxp[1], w2 = wxp[2], w3 = wxp[3];
  const int32_t v0 = wyp[0], v1 = wyp[1], v2 = wyp[2], v3 = wyp[3];
  uint32_t out = 0u;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t c = 0; c < 4; ++c) {
    const int32_t shf = c * 8;
    int32_t htap[4];
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t ky = 0; ky < 4; ++ky) {
      const uint32_t *row = &p[ky * 4];
      const int32_t p0 = (int32_t)((row[0] >> shf) & 0xffu);
      const int32_t p1 = (int32_t)((row[1] >> shf) & 0xffu);
      const int32_t p2 = (int32_t)((row[2] >> shf) & 0xffu);
      const int32_t p3 = (int32_t)((row[3] >> shf) & 0xffu);
      int32_t hv = (p0 * w0 + p1 * w1 + p2 * w2 + p3 * w3 + 256) >> 9;
      if (hv < 0) hv = 0;
      if (hv > 255) hv = 255;
      htap[ky] = hv;
    }
    int32_t vv = (htap[0] * v0 + htap[1] * v1 + htap[2] * v2 + htap[3] * v3 + 256) >> 9;
    if (vv < 0) vv = 0;
    if (vv > 255) vv = 255;
    out |= ((uint32_t)vv << shf);
  }
  return out;
}

/* Catmull-Rom 4x4 Q8 fixed-point bicubic resize onto 32bpp BGRA (4-row span caches, 0 extract/replace_lane). */
__attribute__((noinline))
static int32_t bicubic_stretch_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t sw, int32_t sh,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || sw <= 0 || sh <= 0 ||
      (int64_t)w > (INT32_MAX / 4) || (int64_t)sw > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 4;
  const int32_t s_rb = sw * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, sh, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(sh - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)d_rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)s_rb)) return 1;
  }

  gva_span_cache_t d_sc, s_sc[4];
  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  for (int32_t t = 0; t < 4; ++t) gva_sc_init_bsc(&s_sc[t], src_va, s_rb, sh, s_stride, bsc);
  const int32_t u_step = (sw > 1 && w > 1) ? (((sw - 1) * 256) / (w - 1)) : 0;
  const int32_t v_step = (sh > 1 && h > 1) ? (((sh - 1) * 256) / (h - 1)) : 0;

  for (int32_t dy = 0; dy < h; ++dy) {
    const int32_t v = dy * v_step;
    const int32_t sy0 = v >> 8;
    const int32_t ty = v & 255;
    const int32_t ty2 = (ty * ty) >> 8;
    const int32_t ty3 = (ty2 * ty) >> 8;
    const int32_t wy[4] = {
      -ty3 + 2 * ty2 - ty,
       3 * ty3 - 5 * ty2 + 512,
      -3 * ty3 + 4 * ty2 + ty,
       ty3 - ty2
    };
    uint64_t row_va[4];
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t ky = 0; ky < 4; ++ky) {
      int32_t sy = sy0 + ky - 1;
      if (sy < 0) sy = 0;
      if (sy >= sh) sy = sh - 1;
      row_va[ky] = src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
    }
    uint64_t d_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    int32_t dx = 0;
    while (dx < w) {
      uint64_t d_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, (w - dx) * 4, &d_off);
      if (nd < 4) return nd < 0 ? nd : 1;
      const int32_t chunk_px = nd >> 2;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < chunk_px; ++k) {
        const int32_t u = (dx + k) * u_step;
        const int32_t sx0 = u >> 8;
        const int32_t tx = u & 255;
        const int32_t tx2 = (tx * tx) >> 8;
        const int32_t tx3 = (tx2 * tx) >> 8;
        const int32_t wx[4] = {
          -tx3 + 2 * tx2 - tx,
           3 * tx3 - 5 * tx2 + 512,
          -3 * tx3 + 4 * tx2 + tx,
           tx3 - tx2
        };
        int32_t xs[4];
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t kx = 0; kx < 4; ++kx) {
          int32_t sx = sx0 + kx - 1;
          if (sx < 0) sx = 0;
          if (sx >= sw) sx = sw - 1;
          xs[kx] = sx;
        }
        uint32_t taps[16];
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t ky = 0; ky < 4; ++ky) {
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int32_t kx = 0; kx < 4; ++kx) {
            uint64_t so = 0;
            if (gva_sc_read(&s_sc[ky], row_va[ky] + (uint64_t)(xs[kx] * 4), 4, &so) < 4) return -1;
            taps[ky * 4 + kx] = back_load_u32(so);
          }
        }
        back_store_u32(d_off + (uint64_t)(k * 4), bicubic_catmull_rom_4x4_px(taps, wx, wy));
      }
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      dx += chunk_px;
    }
  }
  return 0;
}

static inline v128_t unsharp_8ch_i16x8(v128_t orig, v128_t blur, v128_t v_amt, v128_t v_thr) {
  const v128_t diff = wasm_i16x8_sub(orig, blur);
  const v128_t mask = wasm_i16x8_ge(wasm_i16x8_abs(diff), v_thr);
  const v128_t dlo = wasm_i32x4_shr(wasm_i32x4_extmul_low_i16x8(diff, v_amt), 8);
  const v128_t dhi = wasm_i32x4_shr(wasm_i32x4_extmul_high_i16x8(diff, v_amt), 8);
  const v128_t delta = wasm_v128_and(wasm_i16x8_narrow_i32x4(dlo, dhi), mask);
  return wasm_i16x8_add(orig, delta);
}

/* 3x3 Unsharp Mask sharpening onto 32bpp BGRA (reuses blur_stage_row_sc + div9_u16x8,
 * 3-row modulo-3 rolling ring, pure v128, preserves source alpha, 0 extract/replace_lane).
 * amount_q8: 0..1024 (256 = 1.0x), threshold: 0..255. */
__attribute__((noinline))
static int32_t unsharp_mask_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    int32_t amount_q8, int32_t threshold,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      amount_q8 < 0 || amount_q8 > 1024 ||
      threshold < 0 || threshold > 255) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)rb)) return 1;
  }

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  enum { US_STRIP = 256, US_CAP = 264 };
  _Alignas(16) uint32_t ring[3][US_CAP];
  _Alignas(16) uint16_t vsum[US_CAP * 4];
  _Alignas(16) uint32_t out_row[US_CAP];
  const v128_t v_4 = wasm_i16x8_splat(4);
  const v128_t v_amt = wasm_i16x8_splat((int16_t)amount_q8);
  const v128_t v_thr = wasm_i16x8_splat((int16_t)threshold);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);

  for (int32_t x0 = 0; x0 < w; x0 += US_STRIP) {
    const int32_t sw = (w - x0) < US_STRIP ? (w - x0) : US_STRIP;
    const int32_t s_pad = (sw + 5) & ~3;
    const int32_t pre_h = h < 2 ? h : 2;
    for (int32_t py = 0; py < pre_h; ++py) {
      const int32_t rc = blur_stage_row_sc(&s_sc, ring[py],
          src_va + (uint64_t)((int64_t)py * (int64_t)s_stride), w, x0, sw);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      const uint32_t *rt = ring[(y > 0 ? y - 1 : 0) % 3];
      const uint32_t *rm = ring[y % 3];
      const uint32_t *rb_ = ring[(y + 1 < h ? y + 1 : h - 1) % 3];
      for (int32_t x = 0; x < s_pad; x += 4) {
        const v128_t t = wasm_v128_load(&rt[x]);
        const v128_t m = wasm_v128_load(&rm[x]);
        const v128_t b = wasm_v128_load(&rb_[x]);
        const v128_t lo = wasm_i16x8_add(
            wasm_i16x8_add(wasm_u16x8_extend_low_u8x16(t), wasm_u16x8_extend_low_u8x16(m)),
            wasm_u16x8_extend_low_u8x16(b));
        const v128_t hi = wasm_i16x8_add(
            wasm_i16x8_add(wasm_u16x8_extend_high_u8x16(t), wasm_u16x8_extend_high_u8x16(m)),
            wasm_u16x8_extend_high_u8x16(b));
        wasm_v128_store(&vsum[x * 4], lo);
        wasm_v128_store(&vsum[(x + 2) * 4], hi);
      }
      for (int32_t x = 0; x < sw; x += 4) {
        const v128_t s01 = wasm_i16x8_add(
            wasm_i16x8_add(wasm_v128_load(&vsum[x * 4]), wasm_v128_load(&vsum[(x + 1) * 4])),
            wasm_i16x8_add(wasm_v128_load(&vsum[(x + 2) * 4]), v_4));
        const v128_t s23 = wasm_i16x8_add(
            wasm_i16x8_add(wasm_v128_load(&vsum[(x + 2) * 4]), wasm_v128_load(&vsum[(x + 3) * 4])),
            wasm_i16x8_add(wasm_v128_load(&vsum[(x + 4) * 4]), v_4));
        const v128_t b01 = div9_u16x8(s01);
        const v128_t b23 = div9_u16x8(s23);
        const v128_t orig = wasm_v128_load(&rm[x + 1]);
        const v128_t o01 = wasm_u16x8_extend_low_u8x16(orig);
        const v128_t o23 = wasm_u16x8_extend_high_u8x16(orig);
        const v128_t r01 = unsharp_8ch_i16x8(o01, b01, v_amt, v_thr);
        const v128_t r23 = unsharp_8ch_i16x8(o23, b23, v_amt, v_thr);
        const v128_t sharp = wasm_u8x16_narrow_i16x8(r01, r23);
        wasm_v128_store(&out_row[x], wasm_v128_bitselect(orig, sharp, v_amask));
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return n < 0 ? n : 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      if (y + 2 < h) {
        const int32_t ny = y + 2;
        const int32_t rc = blur_stage_row_sc(&s_sc, ring[ny % 3],
            src_va + (uint64_t)((int64_t)ny * (int64_t)s_stride), w, x0, sw);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

__attribute__((noinline))
static uint8_t mono1_pack_byte_scalar(
    gva_span_cache_t *s_sc, uint64_t s_row_va,
    int32_t px_x, int32_t w, int32_t mode, int32_t thr, int32_t y_row) {
  const int32_t bits_n = (w - px_x) < 8 ? (w - px_x) : 8;
  const int32_t yc = y_row & 3;
  uint8_t out_b = 0u;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < bits_n; ++i) {
    uint64_t so = 0;
    if (gva_sc_read(s_sc, s_row_va + (uint64_t)((px_x + i) * 4), 4, &so) < 4) return 0u;
    const uint32_t p = back_load_u32(so);
    const uint32_t b = p & 0xffu, g = (p >> 8) & 0xffu, r = (p >> 16) & 0xffu;
    const int32_t luma = (int32_t)((r * 77u + g * 150u + b * 29u + 128u) >> 8);
    const int32_t xc = i & 3;
    const int32_t q = xc ^ yc;
    const int32_t b4 = (((q & 1) << 3) | ((yc & 1) << 2) | (q & 2) | ((yc & 2) >> 1)) << 4;
    const int32_t hit = mode ? (luma > b4) : (luma >= thr);
    if (hit) out_b |= (uint8_t)(0x80u >> i);
  }
  return out_b;
}

/* 32bpp BGRA -> 1bpp MSB-first monochrome DIB (8-px v128 i8x16.bitmask, 0 extract/replace_lane).
 * mode: 0=threshold (luma >= threshold), 1=4x4 Bayer ordered dither (luma > bayer4[y&3][x&3]).
 * BT.601 luma matches gray_4px_i32x4 / op 62. Unused trailing bits in last byte are zeroed. */
__attribute__((noinline))
static int32_t convert_32_to_1_mono_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    int32_t mode, int32_t threshold,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (s_stride & 3) != 0 || (mode != 0 && mode != 1) ||
      threshold < 0 || threshold > 255) return 2;
  const int32_t d_rb = (w + 7) >> 3;
  const int32_t s_rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, h, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)d_rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)s_rb)) return 1;
  }

  const v128_t v_ff = wasm_i32x4_splat(0xff);
  const v128_t v_kr = wasm_i32x4_splat(77);
  const v128_t v_kg = wasm_i32x4_splat(150);
  const v128_t v_kb = wasm_i32x4_splat(29);
  const v128_t v_128 = wasm_i32x4_splat(128);
  const v128_t v_thr = wasm_i32x4_splat(threshold);

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, s_rb, h, s_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    const uint64_t d_row = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t s_row = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    const int32_t yr = y & 3;
    const v128_t v_brow = (yr == 0) ? wasm_i32x4_make(  0, 128,  32, 160)
                        : (yr == 1) ? wasm_i32x4_make(192,  64, 224,  96)
                        : (yr == 2) ? wasm_i32x4_make( 48, 176,  16, 144)
                                    : wasm_i32x4_make(240, 112, 208,  80);
    int32_t bx = 0;
    while (bx < d_rb) {
      const int32_t px_x = bx * 8;
      if (px_x + 8 <= w) {
        uint64_t d_off = 0, s_off = 0;
        const int32_t nd = gva_sc_write(&d_sc, d_row + (uint64_t)bx, d_rb - bx, &d_off);
        if (nd <= 0) return nd < 0 ? nd : 1;
        const int32_t ns = gva_sc_read(&s_sc, s_row + (uint64_t)(px_x * 4), (w - px_x) * 4, &s_off);
        if (ns < 0) return ns;
        int32_t max_bytes = (w - px_x) >> 3;
        if (nd < max_bytes) max_bytes = nd;
        if ((ns >> 5) < max_bytes) max_bytes = ns >> 5;
        if (max_bytes > 0) {
          for (int32_t k = 0; k < max_bytes; ++k) {
            const uint64_t so = s_off + (uint64_t)(k * 32);
            const v128_t y0 = gray_4px_i32x4(back_load_v128(so), v_ff, v_kr, v_kg, v_kb, v_128);
            const v128_t y1 = gray_4px_i32x4(back_load_v128(so + 16u), v_ff, v_kr, v_kg, v_kb, v_128);
            const v128_t m0 = mode ? wasm_i32x4_gt(y0, v_brow) : wasm_i32x4_ge(y0, v_thr);
            const v128_t m1 = mode ? wasm_i32x4_gt(y1, v_brow) : wasm_i32x4_ge(y1, v_thr);
            const v128_t m16 = wasm_i16x8_narrow_i32x4(m0, m1);
            const v128_t m8 = wasm_i8x16_narrow_i16x8(m16, m16);
            const v128_t m8_rev = wasm_i8x16_shuffle(m8, m8, 7,6,5,4,3,2,1,0, 7,6,5,4,3,2,1,0);
            back_store_u8(d_off + (uint64_t)k, (uint8_t)((uint32_t)wasm_i8x16_bitmask(m8_rev) & 0xffu));
          }
          bx += max_bytes;
          continue;
        }
      }
      uint64_t doff = 0;
      const int32_t nd1 = gva_sc_write(&d_sc, d_row + (uint64_t)bx, 1, &doff);
      if (nd1 < 1) return nd1 < 0 ? nd1 : 1;
      back_store_u8(doff, mono1_pack_byte_scalar(&s_sc, s_row, px_x, w, mode, threshold, y));
      ++bx;
    }
  }
  return 0;
}

static inline v128_t pal8_div255_round_i32x4(v128_t c, v128_t v_5, v128_t v_127, v128_t v_1) {
  const v128_t xp1 = wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(c, v_5), v_127), v_1);
  return wasm_u32x4_shr(wasm_i32x4_add(xp1, wasm_u32x4_shr(xp1, 8)), 8);
}

static inline v128_t pal8_4px_i32x4(
    v128_t sv, v128_t v_off, int32_t dither,
    v128_t v_0, v128_t v_ff, v128_t v_5, v128_t v_127, v128_t v_1, v128_t v_36, v128_t v_6) {
  v128_t b = wasm_v128_and(sv, v_ff);
  v128_t g = wasm_v128_and(wasm_u32x4_shr(sv, 8), v_ff);
  v128_t r = wasm_v128_and(wasm_u32x4_shr(sv, 16), v_ff);
  if (dither) {
    b = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(b, v_off), v_0), v_ff);
    g = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(g, v_off), v_0), v_ff);
    r = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(r, v_off), v_0), v_ff);
  }
  const v128_t b6 = pal8_div255_round_i32x4(b, v_5, v_127, v_1);
  const v128_t g6 = pal8_div255_round_i32x4(g, v_5, v_127, v_1);
  const v128_t r6 = pal8_div255_round_i32x4(r, v_5, v_127, v_1);
  return wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(r6, v_36), wasm_i32x4_mul(g6, v_6)), b6);
}

__attribute__((noinline))
static uint8_t pal8_px_scalar(uint32_t p, int32_t x, int32_t y, int32_t dither) {
  volatile int32_t b = (int32_t)(p & 0xffu);
  volatile int32_t g = (int32_t)((p >> 8) & 0xffu);
  volatile int32_t r = (int32_t)((p >> 16) & 0xffu);
  if (dither) {
    const int32_t b2 = (((x ^ y) & 1) << 1) | (y & 1);
    const int32_t off = (b2 * 2 - 3) * 8;
    int32_t bv = b + off; if (bv < 0) bv = 0; if (bv > 255) bv = 255; b = bv;
    int32_t gv = g + off; if (gv < 0) gv = 0; if (gv > 255) gv = 255; g = gv;
    int32_t rv = r + off; if (rv < 0) rv = 0; if (rv > 255) rv = 255; r = rv;
  }
  const uint32_t b6 = (uint32_t)((b * 5 + 127) / 255);
  const uint32_t g6 = (uint32_t)((g * 5 + 127) / 255);
  const uint32_t r6 = (uint32_t)((r * 5 + 127) / 255);
  return (uint8_t)(r6 * 36u + g6 * 6u + b6);
}

/* 32bpp BGRA -> 8bpp indexed 6x6x6 RGB cube palette (indices 0..215, 16 px/iter pure v128,
 * ZERO .rodata/static const, 0 extract/replace_lane). dither: 0=nearest, 1=2x2 Bayer. */
__attribute__((noinline))
static int32_t convert_32_to_8_pal_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t dither,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (s_stride & 3) != 0 || (dither != 0 && dither != 1)) return 2;
  const int32_t s_rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, w, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, h, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)w)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)s_rb)) return 1;
  }

  const v128_t v_0 = wasm_i32x4_splat(0);
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_5 = wasm_i32x4_splat(5);
  const v128_t v_127 = wasm_i32x4_splat(127);
  const v128_t v_1 = wasm_i32x4_splat(1);
  const v128_t v_36 = wasm_i32x4_splat(36);
  const v128_t v_6 = wasm_i32x4_splat(6);

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, w, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, s_rb, h, s_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    const int32_t y1 = y & 1;
    int32_t x_col = 0;
    while (x_col < w) {
      uint64_t d_off = 0, s_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, w - x_col, &d_off);
      if (nd < 0) return nd;
      const int32_t ns = gva_sc_read(&s_sc, s_va, (w - x_col) * 4, &s_off);
      if (ns < 0) return ns;
      const int32_t px = nd < (ns >> 2) ? nd : (ns >> 2);
      if (px <= 0) return 1;
      const v128_t v_off = ((x_col & 1) == 0)
          ? (y1 == 0 ? wasm_i32x4_make(-24, 8, -24, 8) : wasm_i32x4_make(24, -8, 24, -8))
          : (y1 == 0 ? wasm_i32x4_make(8, -24, 8, -24) : wasm_i32x4_make(-8, 24, -8, 24));
      int32_t k = 0;
      for (; k + 16 <= px; k += 16) {
        const uint64_t so = s_off + (uint64_t)(k * 4);
        const v128_t i0 = pal8_4px_i32x4(back_load_v128(so + 0u),  v_off, dither, v_0, v_ff, v_5, v_127, v_1, v_36, v_6);
        const v128_t i1 = pal8_4px_i32x4(back_load_v128(so + 16u), v_off, dither, v_0, v_ff, v_5, v_127, v_1, v_36, v_6);
        const v128_t i2 = pal8_4px_i32x4(back_load_v128(so + 32u), v_off, dither, v_0, v_ff, v_5, v_127, v_1, v_36, v_6);
        const v128_t i3 = pal8_4px_i32x4(back_load_v128(so + 48u), v_off, dither, v_0, v_ff, v_5, v_127, v_1, v_36, v_6);
        back_store_v128(d_off + (uint64_t)k, wasm_u8x16_narrow_i16x8(wasm_i16x8_narrow_i32x4(i0, i1), wasm_i16x8_narrow_i32x4(i2, i3)));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        back_store_u8(d_off + (uint64_t)k, pal8_px_scalar(back_load_u32(s_off + (uint64_t)(k * 4)), x_col + k, y, dither));
      }
      d_va += (uint64_t)(uint32_t)px;
      s_va += (uint64_t)(uint32_t)(px * 4);
      x_col += px;
    }
  }
  return 0;
}

/* 3x3 Morphological Erode (mode=0, u8x16.min) / Dilate (mode=1, u8x16.max) on 32bpp BGRA
 * across all 4 channels independently (reuses blur_stage_row_sc, 3-row rolling ring,
 * branchless pure v128, ZERO scalar tail, 0 extract/replace_lane). */
__attribute__((noinline))
static int32_t morph_erode_dilate_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      (mode != 0 && mode != 1)) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)rb)) return 1;
  }

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  enum { MP_STRIP = 256, MP_CAP = 264 };
  _Alignas(16) uint32_t ring[3][MP_CAP];
  _Alignas(16) uint32_t vbuf[MP_CAP];
  _Alignas(16) uint32_t out_row[MP_CAP];

  for (int32_t x0 = 0; x0 < w; x0 += MP_STRIP) {
    const int32_t sw = (w - x0) < MP_STRIP ? (w - x0) : MP_STRIP;
    const int32_t s_pad = (sw + 5) & ~3;
    const int32_t pre_h = h < 2 ? h : 2;
    for (int32_t py = 0; py < pre_h; ++py) {
      const int32_t rc = blur_stage_row_sc(&s_sc, ring[py],
          src_va + (uint64_t)((int64_t)py * (int64_t)s_stride), w, x0, sw);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      const uint32_t *rt = ring[(y > 0 ? y - 1 : 0) % 3];
      const uint32_t *rm = ring[y % 3];
      const uint32_t *rb_ = ring[(y + 1 < h ? y + 1 : h - 1) % 3];
      for (int32_t x = 0; x < s_pad; x += 4) {
        const v128_t t = wasm_v128_load(&rt[x]);
        const v128_t m = wasm_v128_load(&rm[x]);
        const v128_t b = wasm_v128_load(&rb_[x]);
        const v128_t vm = mode ? wasm_u8x16_max(wasm_u8x16_max(t, m), b)
                               : wasm_u8x16_min(wasm_u8x16_min(t, m), b);
        wasm_v128_store(&vbuf[x], vm);
      }
      for (int32_t x = 0; x < sw; x += 4) {
        const v128_t l = wasm_v128_load(&vbuf[x]);
        const v128_t c = wasm_v128_load(&vbuf[x + 1]);
        const v128_t r = wasm_v128_load(&vbuf[x + 2]);
        const v128_t om = mode ? wasm_u8x16_max(wasm_u8x16_max(l, c), r)
                               : wasm_u8x16_min(wasm_u8x16_min(l, c), r);
        wasm_v128_store(&out_row[x], om);
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return n < 0 ? n : 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      if (y + 2 < h) {
        const int32_t ny = y + 2;
        const int32_t rc = blur_stage_row_sc(&s_sc, ring[ny % 3],
            src_va + (uint64_t)((int64_t)ny * (int64_t)s_stride), w, x0, sw);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t chroma_key_px_scalar(
    uint32_t dp, uint32_t sp, uint32_t key_rgb,
    int32_t tol_lo, int32_t tol_hi, int32_t scale_q8) {
  volatile int32_t sb = (int32_t)(sp & 0xffu);
  volatile int32_t sg = (int32_t)((sp >> 8) & 0xffu);
  volatile int32_t sr = (int32_t)((sp >> 16) & 0xffu);
  volatile int32_t kb = (int32_t)(key_rgb & 0xffu);
  volatile int32_t kg = (int32_t)((key_rgb >> 8) & 0xffu);
  volatile int32_t kr = (int32_t)((key_rgb >> 16) & 0xffu);
  volatile int32_t db = sb - kb, dg = sg - kg, dr = sr - kr;
  const int32_t dist = (db < 0 ? -db : db) + (dg < 0 ? -dg : dg) + (dr < 0 ? -dr : dr);
  uint32_t a = 0u;
  if (dist >= tol_hi) a = 255u;
  else if (dist > tol_lo) {
    a = (uint32_t)(((dist - tol_lo) * scale_q8) >> 8);
    if (a > 255u) a = 255u;
  }
  const uint32_t ia = 255u - a;
  volatile uint32_t ob = ((uint32_t)sb * a + (dp & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t og = ((uint32_t)sg * a + ((dp >> 8) & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t or_ = ((uint32_t)sr * a + ((dp >> 16) & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t oa = (255u * a + ((dp >> 24) & 0xffu) * ia + 127u) / 255u;
  return ob | (og << 8) | (or_ << 16) | (oa << 24);
}

/* Manhattan RGB tolerance chroma-key SRC_OVER blend onto 32bpp BGRA
 * (4-px pure v128, ZERO .rodata, 0 extract/replace_lane).
 * tol_lo: 0..765 (dist <= tol_lo -> alpha=0), tol_hi: tol_lo..765 (dist >= tol_hi -> alpha=255). */
__attribute__((noinline))
static int32_t chroma_key_blend_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    uint32_t key_rgb, int32_t tol_lo, int32_t tol_hi,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      tol_lo < 0 || tol_hi < tol_lo || tol_hi > 765) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  {
    const uint64_t d_abs = (uint64_t)((int64_t)d_stride >= 0 ? (int64_t)d_stride : -(int64_t)d_stride);
    const uint64_t s_abs = (uint64_t)((int64_t)s_stride >= 0 ? (int64_t)s_stride : -(int64_t)s_stride);
    const uint64_t d_end = (uint64_t)(int64_t)(h - 1) * d_abs;
    const uint64_t s_end = (uint64_t)(int64_t)(h - 1) * s_abs;
    const uint64_t d_lo = d_stride >= 0 ? dst_va : (dst_va - d_end);
    const uint64_t s_lo = s_stride >= 0 ? src_va : (src_va - s_end);
    if ((d_lo <= s_lo) ? (s_lo - d_lo < d_end + (uint64_t)(uint32_t)rb)
                       : (d_lo - s_lo < s_end + (uint64_t)(uint32_t)rb)) return 1;
  }

  const int32_t span = tol_hi - tol_lo;
  const int32_t scale_q8 = (span > 0) ? (int32_t)((255u * 256u + ((uint32_t)span >> 1)) / (uint32_t)span) : 0;
  const v128_t v_0 = wasm_i32x4_splat(0);
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_255_16 = wasm_i16x8_splat(255);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const v128_t v_kb = wasm_i32x4_splat((int32_t)(key_rgb & 0xffu));
  const v128_t v_kg = wasm_i32x4_splat((int32_t)((key_rgb >> 8) & 0xffu));
  const v128_t v_kr = wasm_i32x4_splat((int32_t)((key_rgb >> 16) & 0xffu));
  const v128_t v_lo = wasm_i32x4_splat(tol_lo);
  const v128_t v_hi = wasm_i32x4_splat(tol_hi);
  const v128_t v_scale = wasm_i32x4_splat(scale_q8);

  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 4, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = row_px;
    while (rem_px > 0) {
      uint64_t aoffs[2];
      const int32_t n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem_px * 4, aoffs);
      if (n < 0) return n;
      const int32_t px = n >> 2;
      if (px <= 0) return 1;
      const uint64_t d_off = aoffs[0], s_off = aoffs[1];
      int32_t k = 0;
      for (; k + 4 <= px; k += 4) {
        const uint64_t off = (uint64_t)(k * 4);
        const v128_t dv = back_load_v128(d_off + off);
        const v128_t sv = back_load_v128(s_off + off);
        const v128_t sb = wasm_v128_and(sv, v_ff);
        const v128_t sg = wasm_v128_and(wasm_u32x4_shr(sv, 8), v_ff);
        const v128_t sr = wasm_v128_and(wasm_u32x4_shr(sv, 16), v_ff);
        const v128_t dist = wasm_i32x4_add(
            wasm_i32x4_add(wasm_i32x4_abs(wasm_i32x4_sub(sb, v_kb)), wasm_i32x4_abs(wasm_i32x4_sub(sg, v_kg))),
            wasm_i32x4_abs(wasm_i32x4_sub(sr, v_kr)));
        const v128_t ramp_raw = wasm_i32x4_shr(wasm_i32x4_mul(wasm_i32x4_max(wasm_i32x4_sub(dist, v_lo), v_0), v_scale), 8);
        const v128_t ramp = wasm_i32x4_min(ramp_raw, v_ff);
        const v128_t a4 = wasm_v128_bitselect(v_ff, wasm_v128_bitselect(v_0, ramp, wasm_i32x4_le(dist, v_lo)), wasm_i32x4_ge(dist, v_hi));
        const v128_t a16 = wasm_i16x8_narrow_i32x4(a4, a4);
        const v128_t a01 = wasm_i8x16_shuffle(a16, a16, 0,1,0,1,0,1,0,1, 2,3,2,3,2,3,2,3);
        const v128_t a23 = wasm_i8x16_shuffle(a16, a16, 4,5,4,5,4,5,4,5, 6,7,6,7,6,7,6,7);
        const v128_t sv_op = wasm_v128_or(sv, v_amask);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv_op), a01),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), wasm_i16x8_sub(v_255_16, a01))));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv_op), a23),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), wasm_i16x8_sub(v_255_16, a23))));
        back_store_v128(d_off + off, wasm_u8x16_narrow_i16x8(r01, r23));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, chroma_key_px_scalar(back_load_u32(d_off + off), back_load_u32(s_off + off), key_rgb, tol_lo, tol_hi, scale_q8));
      }
      d_va += (uint64_t)(uint32_t)(px * 4);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem_px -= px;
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t bgra_ranges_overlap(
    uint64_t a_va, int32_t a_str, int32_t a_rb, int32_t a_h,
    uint64_t b_va, int32_t b_str, int32_t b_rb, int32_t b_h) {
  volatile uint64_t a_abs = (uint64_t)((int64_t)a_str >= 0 ? (int64_t)a_str : -(int64_t)a_str);
  volatile uint64_t b_abs = (uint64_t)((int64_t)b_str >= 0 ? (int64_t)b_str : -(int64_t)b_str);
  volatile uint64_t a_end = (uint64_t)(int64_t)(a_h - 1) * a_abs;
  volatile uint64_t b_end = (uint64_t)(int64_t)(b_h - 1) * b_abs;
  volatile uint64_t a_lo = a_str >= 0 ? a_va : (a_va - a_end);
  volatile uint64_t b_lo = b_str >= 0 ? b_va : (b_va - b_end);
  return (a_lo <= b_lo) ? (b_lo - a_lo < a_end + (uint64_t)(uint32_t)a_rb)
                        : (a_lo - b_lo < b_end + (uint64_t)(uint32_t)b_rb);
}

static inline v128_t nv12_avg_2x2_ch_i32x4(v128_t c0, v128_t c1, v128_t c2, v128_t c3, v128_t v_2) {
  const v128_t top = wasm_i32x4_add(wasm_i32x4_shuffle(c0, c1, 0, 2, 4, 6), wasm_i32x4_shuffle(c0, c1, 1, 3, 5, 7));
  const v128_t bot = wasm_i32x4_add(wasm_i32x4_shuffle(c2, c3, 0, 2, 4, 6), wasm_i32x4_shuffle(c2, c3, 1, 3, 5, 7));
  return wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_add(top, bot), v_2), 2);
}

__attribute__((noinline))
static uint32_t nv12_uv_pair_scalar(
    gva_span_cache_t *s0_sc, gva_span_cache_t *s1_sc,
    uint64_t r0, uint64_t r1, int32_t px_x, int32_t mat) {
  uint32_t rs = 0u, gs = 0u, bs = 0u;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t dy = 0; dy < 2; ++dy) {
    gva_span_cache_t *sc = dy ? s1_sc : s0_sc;
    const uint64_t rv = dy ? r1 : r0;
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t dx = 0; dx < 2; ++dx) {
      uint64_t so = 0;
      if (gva_sc_read(sc, rv + (uint64_t)((px_x + dx) * 4), 4, &so) < 4) return 0u;
      const uint32_t p = back_load_u32(so);
      bs += p & 0xffu;
      gs += (p >> 8) & 0xffu;
      rs += (p >> 16) & 0xffu;
    }
  }
  volatile int32_t r = (int32_t)((rs + 2u) >> 2);
  volatile int32_t g = (int32_t)((gs + 2u) >> 2);
  volatile int32_t b = (int32_t)((bs + 2u) >> 2);
  int32_t u = mat ? (((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128)
                  : (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
  int32_t v = mat ? (((112 * r - 102 * g - 10 * b + 128) >> 8) + 128)
                  : (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
  if (u < 0) u = 0; if (u > 255) u = 255;
  if (v < 0) v = 0; if (v > 255) v = 255;
  return (uint32_t)u | ((uint32_t)v << 8);
}

/* BGRA32 -> 2-plane NV12 (studio-range Y + 2x2 averaged interleaved UV 4:2:0,
 * pure v128, ZERO .rodata, 0 extract/replace_lane, 3-plane atomic preflight).
 * matrix_mode: 0=BT.601, 1=BT.709. Width & height must be even. */
__attribute__((noinline))
static int32_t convert_bgra32_to_nv12_bsc(
    uint64_t y_va, int32_t y_stride,
    uint64_t uv_va, int32_t uv_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t matrix_mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (w & 1) != 0 || (h & 1) != 0 ||
      (int64_t)w > (INT32_MAX / 4) || (s_stride & 3) != 0 ||
      (matrix_mode != 0 && matrix_mode != 1)) return 2;
  const int32_t s_rb = w * 4;
  const int32_t uv_h = h >> 1;
  int32_t prc = batch_preflight_w(bsc, y_va, w, h, y_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_w(bsc, uv_va, w, uv_h, uv_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(y_va, y_stride, w, h, src_va, s_stride, s_rb, h) ||
      bgra_ranges_overlap(uv_va, uv_stride, w, uv_h, src_va, s_stride, s_rb, h) ||
      bgra_ranges_overlap(y_va, y_stride, w, h, uv_va, uv_stride, w, uv_h)) return 1;

  const v128_t v_0 = wasm_i32x4_splat(0);
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_2 = wasm_i32x4_splat(2);
  const v128_t v_16 = wasm_i32x4_splat(16);
  const v128_t v_128 = wasm_i32x4_splat(128);
  const v128_t v_yr = wasm_i32x4_splat(matrix_mode ? 47 : 66);
  const v128_t v_yg = wasm_i32x4_splat(matrix_mode ? 157 : 129);
  const v128_t v_yb = wasm_i32x4_splat(matrix_mode ? 16 : 25);
  const v128_t v_ur = wasm_i32x4_splat(matrix_mode ? -26 : -38);
  const v128_t v_ug = wasm_i32x4_splat(matrix_mode ? -87 : -74);
  const v128_t v_ub = wasm_i32x4_splat(112);
  const v128_t v_vr = wasm_i32x4_splat(112);
  const v128_t v_vg = wasm_i32x4_splat(matrix_mode ? -102 : -94);
  const v128_t v_vb = wasm_i32x4_splat(matrix_mode ? -10 : -18);

  gva_span_cache_t y_sc, uv_sc, s0_sc, s1_sc;
  gva_sc_init_bsc(&y_sc, y_va, w, h, y_stride, bsc);
  gva_sc_init_bsc(&uv_sc, uv_va, w, uv_h, uv_stride, bsc);
  gva_sc_init_bsc(&s0_sc, src_va, s_rb, h, s_stride, bsc);
  gva_sc_init_bsc(&s1_sc, src_va, s_rb, h, s_stride, bsc);

  /* Pass 1: Y plane (16 px/iter pure v128). */
  for (int32_t y = 0; y < h; ++y) {
    uint64_t yd = y_va + (uint64_t)((int64_t)y * (int64_t)y_stride);
    uint64_t sd = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = w;
    while (rem > 0) {
      uint64_t d_off = 0, s_off = 0;
      const int32_t nd = gva_sc_write(&y_sc, yd, rem, &d_off);
      if (nd < 0) return nd;
      const int32_t ns = gva_sc_read(&s0_sc, sd, rem * 4, &s_off);
      if (ns < 0) return ns;
      const int32_t px = nd < (ns >> 2) ? nd : (ns >> 2);
      if (px <= 0) return 1;
      int32_t k = 0;
      for (; k + 16 <= px; k += 16) {
        const uint64_t so = s_off + (uint64_t)(k * 4);
        const v128_t l0 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(gray_4px_i32x4(back_load_v128(so + 0u),  v_ff, v_yr, v_yg, v_yb, v_128), v_16), v_0), v_ff);
        const v128_t l1 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(gray_4px_i32x4(back_load_v128(so + 16u), v_ff, v_yr, v_yg, v_yb, v_128), v_16), v_0), v_ff);
        const v128_t l2 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(gray_4px_i32x4(back_load_v128(so + 32u), v_ff, v_yr, v_yg, v_yb, v_128), v_16), v_0), v_ff);
        const v128_t l3 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(gray_4px_i32x4(back_load_v128(so + 48u), v_ff, v_yr, v_yg, v_yb, v_128), v_16), v_0), v_ff);
        back_store_v128(d_off + (uint64_t)k, wasm_u8x16_narrow_i16x8(wasm_i16x8_narrow_i32x4(l0, l1), wasm_i16x8_narrow_i32x4(l2, l3)));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint32_t p = back_load_u32(s_off + (uint64_t)(k * 4));
        const int32_t b = (int32_t)(p & 0xffu), g = (int32_t)((p >> 8) & 0xffu), r = (int32_t)((p >> 16) & 0xffu);
        int32_t luma = matrix_mode ? (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16)
                                   : (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
        if (luma < 0) luma = 0; if (luma > 255) luma = 255;
        back_store_u8(d_off + (uint64_t)k, (uint8_t)luma);
      }
      yd += (uint64_t)(uint32_t)px;
      sd += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }

  /* Pass 2: interleaved UV 4:2:0 plane (8 blocks = 16 bytes/iter pure v128). */
  const int32_t uv_pairs = w >> 1;
  for (int32_t uy = 0; uy < uv_h; ++uy) {
    const uint64_t ud_row = uv_va + (uint64_t)((int64_t)uy * (int64_t)uv_stride);
    const uint64_t r0 = src_va + (uint64_t)((int64_t)(uy * 2) * (int64_t)s_stride);
    const uint64_t r1 = r0 + (uint64_t)(int64_t)s_stride;
    int32_t ux = 0;
    while (ux < uv_pairs) {
      const int32_t px_x = ux * 2;
      if (ux + 8 <= uv_pairs) {
        uint64_t u_off = 0, s0_off = 0, s1_off = 0;
        const int32_t nd = gva_sc_write(&uv_sc, ud_row + (uint64_t)(ux * 2), (uv_pairs - ux) * 2, &u_off);
        if (nd < 0) return nd;
        const int32_t ns0 = gva_sc_read(&s0_sc, r0 + (uint64_t)(px_x * 4), (uv_pairs - ux) * 8, &s0_off);
        if (ns0 < 0) return ns0;
        const int32_t ns1 = gva_sc_read(&s1_sc, r1 + (uint64_t)(px_x * 4), (uv_pairs - ux) * 8, &s1_off);
        if (ns1 < 0) return ns1;
        int32_t blk8 = nd >> 4;
        if ((ns0 >> 6) < blk8) blk8 = ns0 >> 6;
        if ((ns1 >> 6) < blk8) blk8 = ns1 >> 6;
        if (blk8 > 0) {
          for (int32_t k = 0; k < blk8; ++k) {
            const uint64_t so = (uint64_t)(k * 64);
            const v128_t p00 = back_load_v128(s0_off + so + 0u);
            const v128_t p01 = back_load_v128(s0_off + so + 16u);
            const v128_t p02 = back_load_v128(s0_off + so + 32u);
            const v128_t p03 = back_load_v128(s0_off + so + 48u);
            const v128_t p10 = back_load_v128(s1_off + so + 0u);
            const v128_t p11 = back_load_v128(s1_off + so + 16u);
            const v128_t p12 = back_load_v128(s1_off + so + 32u);
            const v128_t p13 = back_load_v128(s1_off + so + 48u);
            const v128_t b_lo = nv12_avg_2x2_ch_i32x4(wasm_v128_and(p00, v_ff), wasm_v128_and(p01, v_ff), wasm_v128_and(p10, v_ff), wasm_v128_and(p11, v_ff), v_2);
            const v128_t b_hi = nv12_avg_2x2_ch_i32x4(wasm_v128_and(p02, v_ff), wasm_v128_and(p03, v_ff), wasm_v128_and(p12, v_ff), wasm_v128_and(p13, v_ff), v_2);
            const v128_t g_lo = nv12_avg_2x2_ch_i32x4(wasm_v128_and(wasm_u32x4_shr(p00, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p01, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p10, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p11, 8), v_ff), v_2);
            const v128_t g_hi = nv12_avg_2x2_ch_i32x4(wasm_v128_and(wasm_u32x4_shr(p02, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p03, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p12, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p13, 8), v_ff), v_2);
            const v128_t r_lo = nv12_avg_2x2_ch_i32x4(wasm_v128_and(wasm_u32x4_shr(p00, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p01, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p10, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p11, 16), v_ff), v_2);
            const v128_t r_hi = nv12_avg_2x2_ch_i32x4(wasm_v128_and(wasm_u32x4_shr(p02, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p03, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p12, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p13, 16), v_ff), v_2);
            const v128_t u_lo = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(r_lo, v_ur), wasm_i32x4_mul(g_lo, v_ug)), wasm_i32x4_add(wasm_i32x4_mul(b_lo, v_ub), v_128)), 8), v_128), v_0), v_ff);
            const v128_t u_hi = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(r_hi, v_ur), wasm_i32x4_mul(g_hi, v_ug)), wasm_i32x4_add(wasm_i32x4_mul(b_hi, v_ub), v_128)), 8), v_128), v_0), v_ff);
            const v128_t v_lo = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(r_lo, v_vr), wasm_i32x4_mul(g_lo, v_vg)), wasm_i32x4_add(wasm_i32x4_mul(b_lo, v_vb), v_128)), 8), v_128), v_0), v_ff);
            const v128_t v_hi = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(r_hi, v_vr), wasm_i32x4_mul(g_hi, v_vg)), wasm_i32x4_add(wasm_i32x4_mul(b_hi, v_vb), v_128)), 8), v_128), v_0), v_ff);
            const v128_t uv8 = wasm_u8x16_narrow_i16x8(wasm_i16x8_narrow_i32x4(u_lo, u_hi), wasm_i16x8_narrow_i32x4(v_lo, v_hi));
            back_store_v128(u_off + (uint64_t)(k * 16), wasm_i8x16_shuffle(uv8, uv8, 0,8, 1,9, 2,10, 3,11, 4,12, 5,13, 6,14, 7,15));
          }
          ux += blk8 * 8;
          continue;
        }
      }
      const uint32_t uv16 = nv12_uv_pair_scalar(&s0_sc, &s1_sc, r0, r1, px_x, matrix_mode);
      uint64_t uo0 = 0, uo1 = 0;
      if (gva_sc_write(&uv_sc, ud_row + (uint64_t)(ux * 2), 1, &uo0) < 1) return -1;
      back_store_u8(uo0, (uint8_t)(uv16 & 0xffu));
      if (gva_sc_write(&uv_sc, ud_row + (uint64_t)(ux * 2 + 1), 1, &uo1) < 1) return -1;
      back_store_u8(uo1, (uint8_t)((uv16 >> 8) & 0xffu));
      ++ux;
    }
  }
  return 0;
}

static inline v128_t i420_calc_8uv_u8x16(
    uint64_t s0_off, uint64_t s1_off,
    v128_t v_0, v128_t v_ff, v128_t v_2, v128_t v_128,
    v128_t v_ur, v128_t v_ug, v128_t v_ub,
    v128_t v_vr, v128_t v_vg, v128_t v_vb) {
  const v128_t p00 = back_load_v128(s0_off + 0u);
  const v128_t p01 = back_load_v128(s0_off + 16u);
  const v128_t p02 = back_load_v128(s0_off + 32u);
  const v128_t p03 = back_load_v128(s0_off + 48u);
  const v128_t p10 = back_load_v128(s1_off + 0u);
  const v128_t p11 = back_load_v128(s1_off + 16u);
  const v128_t p12 = back_load_v128(s1_off + 32u);
  const v128_t p13 = back_load_v128(s1_off + 48u);
  const v128_t b_lo = nv12_avg_2x2_ch_i32x4(wasm_v128_and(p00, v_ff), wasm_v128_and(p01, v_ff), wasm_v128_and(p10, v_ff), wasm_v128_and(p11, v_ff), v_2);
  const v128_t b_hi = nv12_avg_2x2_ch_i32x4(wasm_v128_and(p02, v_ff), wasm_v128_and(p03, v_ff), wasm_v128_and(p12, v_ff), wasm_v128_and(p13, v_ff), v_2);
  const v128_t g_lo = nv12_avg_2x2_ch_i32x4(wasm_v128_and(wasm_u32x4_shr(p00, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p01, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p10, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p11, 8), v_ff), v_2);
  const v128_t g_hi = nv12_avg_2x2_ch_i32x4(wasm_v128_and(wasm_u32x4_shr(p02, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p03, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p12, 8), v_ff), wasm_v128_and(wasm_u32x4_shr(p13, 8), v_ff), v_2);
  const v128_t r_lo = nv12_avg_2x2_ch_i32x4(wasm_v128_and(wasm_u32x4_shr(p00, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p01, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p10, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p11, 16), v_ff), v_2);
  const v128_t r_hi = nv12_avg_2x2_ch_i32x4(wasm_v128_and(wasm_u32x4_shr(p02, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p03, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p12, 16), v_ff), wasm_v128_and(wasm_u32x4_shr(p13, 16), v_ff), v_2);
  const v128_t u_lo = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(r_lo, v_ur), wasm_i32x4_mul(g_lo, v_ug)), wasm_i32x4_add(wasm_i32x4_mul(b_lo, v_ub), v_128)), 8), v_128), v_0), v_ff);
  const v128_t u_hi = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(r_hi, v_ur), wasm_i32x4_mul(g_hi, v_ug)), wasm_i32x4_add(wasm_i32x4_mul(b_hi, v_ub), v_128)), 8), v_128), v_0), v_ff);
  const v128_t v_lo = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(r_lo, v_vr), wasm_i32x4_mul(g_lo, v_vg)), wasm_i32x4_add(wasm_i32x4_mul(b_lo, v_vb), v_128)), 8), v_128), v_0), v_ff);
  const v128_t v_hi = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(r_hi, v_vr), wasm_i32x4_mul(g_hi, v_vg)), wasm_i32x4_add(wasm_i32x4_mul(b_hi, v_vb), v_128)), 8), v_128), v_0), v_ff);
  return wasm_u8x16_narrow_i16x8(wasm_i16x8_narrow_i32x4(u_lo, u_hi), wasm_i16x8_narrow_i32x4(v_lo, v_hi));
}

/* BGRA32 -> 3-plane I420 (Y, U, V 4:2:0, studio-range BT.601/BT.709,
 * pure v128 16-block i64x2.shuffle stores, ZERO .rodata/store64_lane/extract/replace_lane,
 * 4-plane atomic preflight & 6-pair overlap reject). */
__attribute__((noinline))
static int32_t convert_bgra32_to_i420_bsc(
    uint64_t y_va, int32_t y_stride,
    uint64_t u_va, uint64_t v_va, int32_t uv_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t matrix_mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (w & 1) != 0 || (h & 1) != 0 ||
      (int64_t)w > (INT32_MAX / 4) || (s_stride & 3) != 0 ||
      (matrix_mode != 0 && matrix_mode != 1)) return 2;
  const int32_t s_rb = w * 4;
  const int32_t uv_w = w >> 1;
  const int32_t uv_h = h >> 1;
  int32_t prc = batch_preflight_w(bsc, y_va, w, h, y_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_w(bsc, u_va, uv_w, uv_h, uv_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_w(bsc, v_va, uv_w, uv_h, uv_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(y_va, y_stride, w, h, src_va, s_stride, s_rb, h) ||
      bgra_ranges_overlap(u_va, uv_stride, uv_w, uv_h, src_va, s_stride, s_rb, h) ||
      bgra_ranges_overlap(v_va, uv_stride, uv_w, uv_h, src_va, s_stride, s_rb, h) ||
      bgra_ranges_overlap(y_va, y_stride, w, h, u_va, uv_stride, uv_w, uv_h) ||
      bgra_ranges_overlap(y_va, y_stride, w, h, v_va, uv_stride, uv_w, uv_h) ||
      bgra_ranges_overlap(u_va, uv_stride, uv_w, uv_h, v_va, uv_stride, uv_w, uv_h)) return 1;

  const v128_t v_0 = wasm_i32x4_splat(0);
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_2 = wasm_i32x4_splat(2);
  const v128_t v_16 = wasm_i32x4_splat(16);
  const v128_t v_128 = wasm_i32x4_splat(128);
  const v128_t v_yr = wasm_i32x4_splat(matrix_mode ? 47 : 66);
  const v128_t v_yg = wasm_i32x4_splat(matrix_mode ? 157 : 129);
  const v128_t v_yb = wasm_i32x4_splat(matrix_mode ? 16 : 25);
  const v128_t v_ur = wasm_i32x4_splat(matrix_mode ? -26 : -38);
  const v128_t v_ug = wasm_i32x4_splat(matrix_mode ? -87 : -74);
  const v128_t v_ub = wasm_i32x4_splat(112);
  const v128_t v_vr = wasm_i32x4_splat(112);
  const v128_t v_vg = wasm_i32x4_splat(matrix_mode ? -102 : -94);
  const v128_t v_vb = wasm_i32x4_splat(matrix_mode ? -10 : -18);

  gva_span_cache_t y_sc, u_sc, v_sc, s0_sc, s1_sc;
  gva_sc_init_bsc(&y_sc, y_va, w, h, y_stride, bsc);
  gva_sc_init_bsc(&u_sc, u_va, uv_w, uv_h, uv_stride, bsc);
  gva_sc_init_bsc(&v_sc, v_va, uv_w, uv_h, uv_stride, bsc);
  gva_sc_init_bsc(&s0_sc, src_va, s_rb, h, s_stride, bsc);
  gva_sc_init_bsc(&s1_sc, src_va, s_rb, h, s_stride, bsc);

  /* Pass 1: Y plane (16 px/iter pure v128). */
  for (int32_t y = 0; y < h; ++y) {
    uint64_t yd = y_va + (uint64_t)((int64_t)y * (int64_t)y_stride);
    uint64_t sd = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = w;
    while (rem > 0) {
      uint64_t d_off = 0, s_off = 0;
      const int32_t nd = gva_sc_write(&y_sc, yd, rem, &d_off);
      if (nd < 0) return nd;
      const int32_t ns = gva_sc_read(&s0_sc, sd, rem * 4, &s_off);
      if (ns < 0) return ns;
      const int32_t px = nd < (ns >> 2) ? nd : (ns >> 2);
      if (px <= 0) return 1;
      int32_t k = 0;
      for (; k + 16 <= px; k += 16) {
        const uint64_t so = s_off + (uint64_t)(k * 4);
        const v128_t l0 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(gray_4px_i32x4(back_load_v128(so + 0u),  v_ff, v_yr, v_yg, v_yb, v_128), v_16), v_0), v_ff);
        const v128_t l1 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(gray_4px_i32x4(back_load_v128(so + 16u), v_ff, v_yr, v_yg, v_yb, v_128), v_16), v_0), v_ff);
        const v128_t l2 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(gray_4px_i32x4(back_load_v128(so + 32u), v_ff, v_yr, v_yg, v_yb, v_128), v_16), v_0), v_ff);
        const v128_t l3 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(gray_4px_i32x4(back_load_v128(so + 48u), v_ff, v_yr, v_yg, v_yb, v_128), v_16), v_0), v_ff);
        back_store_v128(d_off + (uint64_t)k, wasm_u8x16_narrow_i16x8(wasm_i16x8_narrow_i32x4(l0, l1), wasm_i16x8_narrow_i32x4(l2, l3)));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint32_t p = back_load_u32(s_off + (uint64_t)(k * 4));
        const int32_t b = (int32_t)(p & 0xffu), g = (int32_t)((p >> 8) & 0xffu), r = (int32_t)((p >> 16) & 0xffu);
        int32_t luma = matrix_mode ? (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16)
                                   : (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
        if (luma < 0) luma = 0; if (luma > 255) luma = 255;
        back_store_u8(d_off + (uint64_t)k, (uint8_t)luma);
      }
      yd += (uint64_t)(uint32_t)px;
      sd += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }

  /* Pass 2: planar U & V (16 2x2 blocks = 16 U + 16 V bytes/iter pure v128). */
  for (int32_t uy = 0; uy < uv_h; ++uy) {
    const uint64_t ud_row = u_va + (uint64_t)((int64_t)uy * (int64_t)uv_stride);
    const uint64_t vd_row = v_va + (uint64_t)((int64_t)uy * (int64_t)uv_stride);
    const uint64_t r0 = src_va + (uint64_t)((int64_t)(uy * 2) * (int64_t)s_stride);
    const uint64_t r1 = r0 + (uint64_t)(int64_t)s_stride;
    int32_t ux = 0;
    while (ux < uv_w) {
      const int32_t px_x = ux * 2;
      if (ux + 16 <= uv_w) {
        uint64_t u_off = 0, v_off = 0, s0_off = 0, s1_off = 0;
        const int32_t nu = gva_sc_write(&u_sc, ud_row + (uint64_t)ux, uv_w - ux, &u_off);
        if (nu < 0) return nu;
        const int32_t nv = gva_sc_write(&v_sc, vd_row + (uint64_t)ux, uv_w - ux, &v_off);
        if (nv < 0) return nv;
        const int32_t ns0 = gva_sc_read(&s0_sc, r0 + (uint64_t)(px_x * 4), (uv_w - ux) * 8, &s0_off);
        if (ns0 < 0) return ns0;
        const int32_t ns1 = gva_sc_read(&s1_sc, r1 + (uint64_t)(px_x * 4), (uv_w - ux) * 8, &s1_off);
        if (ns1 < 0) return ns1;
        int32_t blk16 = (nu < nv ? nu : nv) >> 4;
        if ((ns0 >> 7) < blk16) blk16 = ns0 >> 7;
        if ((ns1 >> 7) < blk16) blk16 = ns1 >> 7;
        if (blk16 > 0) {
          for (int32_t k = 0; k < blk16; ++k) {
            const uint64_t so = (uint64_t)(k * 128);
            const v128_t a = i420_calc_8uv_u8x16(s0_off + so, s1_off + so, v_0, v_ff, v_2, v_128, v_ur, v_ug, v_ub, v_vr, v_vg, v_vb);
            const v128_t b = i420_calc_8uv_u8x16(s0_off + so + 64u, s1_off + so + 64u, v_0, v_ff, v_2, v_128, v_ur, v_ug, v_ub, v_vr, v_vg, v_vb);
            back_store_v128(u_off + (uint64_t)(k * 16), wasm_i64x2_shuffle(a, b, 0, 2));
            back_store_v128(v_off + (uint64_t)(k * 16), wasm_i64x2_shuffle(a, b, 1, 3));
          }
          ux += blk16 * 16;
          continue;
        }
      }
      const uint32_t uv16 = nv12_uv_pair_scalar(&s0_sc, &s1_sc, r0, r1, px_x, matrix_mode);
      uint64_t uo = 0, vo = 0;
      if (gva_sc_write(&u_sc, ud_row + (uint64_t)ux, 1, &uo) < 1) return -1;
      back_store_u8(uo, (uint8_t)(uv16 & 0xffu));
      if (gva_sc_write(&v_sc, vd_row + (uint64_t)ux, 1, &vo) < 1) return -1;
      back_store_u8(vo, (uint8_t)((uv16 >> 8) & 0xffu));
      ++ux;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t d2d_blend_px_scalar(uint32_t dp, uint32_t sp, int32_t mode) {
  uint32_t out = dp & 0xff000000u;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t c = 0; c < 3; ++c) {
    const int32_t shf = c * 8;
    const int32_t d = (int32_t)((dp >> shf) & 0xffu);
    const int32_t s = (int32_t)((sp >> shf) & 0xffu);
    int32_t r = d;
    if (mode == 0) r = d + s;
    else if (mode == 1) r = (d * s + 127) / 255;
    else if (mode == 2) r = 255 - (((255 - d) * (255 - s) + 127) / 255);
    else if (mode == 3) r = d < s ? d : s;
    else if (mode == 4) r = d > s ? d : s;
    else if (mode == 5) r = d > s ? (d - s) : (s - d);
    else if (mode == 6) r = d + s - 2 * ((d * s + 127) / 255);
    else r = d - s;
    if (r < 0) r = 0;
    if (r > 255) r = 255;
    out |= ((uint32_t)r << shf);
  }
  return out;
}

/* Direct2D / GDI+ 8-mode blend onto 32bpp BGRA (preserves dst alpha byte,
 * 4-px pure v128, ZERO .rodata, 0 extract/replace_lane).
 * mode: 0=ADD, 1=MUL, 2=SCREEN, 3=DARKEN, 4=LIGHTEN, 5=DIFF, 6=EXCL, 7=SUB. */
__attribute__((noinline))
static int32_t blend_modes_d2d_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      mode < 0 || mode > 7) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;

  const v128_t v_255_16 = wasm_i16x8_splat(255);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 4, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = row_px;
    while (rem_px > 0) {
      uint64_t aoffs[2];
      const int32_t n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem_px * 4, aoffs);
      if (n < 0) return n;
      const int32_t px = n >> 2;
      if (px <= 0) return 1;
      const uint64_t d_off = aoffs[0], s_off = aoffs[1];
      int32_t k = 0;
      for (; k + 4 <= px; k += 4) {
        const uint64_t off = (uint64_t)(k * 4);
        const v128_t dv = back_load_v128(d_off + off);
        const v128_t sv = back_load_v128(s_off + off);
        v128_t res = dv;
        if (mode == 0) res = wasm_u8x16_add_sat(dv, sv);
        else if (mode == 3) res = wasm_u8x16_min(dv, sv);
        else if (mode == 4) res = wasm_u8x16_max(dv, sv);
        else if (mode == 5) res = wasm_v128_or(wasm_u8x16_sub_sat(dv, sv), wasm_u8x16_sub_sat(sv, dv));
        else if (mode == 7) res = wasm_u8x16_sub_sat(dv, sv);
        else {
          const v128_t d0 = wasm_u16x8_extend_low_u8x16(dv);
          const v128_t d1 = wasm_u16x8_extend_high_u8x16(dv);
          const v128_t s0 = wasm_u16x8_extend_low_u8x16(sv);
          const v128_t s1 = wasm_u16x8_extend_high_u8x16(sv);
          v128_t r0, r1;
          if (mode == 1) {
            r0 = div255_round_u16x8(wasm_i16x8_mul(d0, s0));
            r1 = div255_round_u16x8(wasm_i16x8_mul(d1, s1));
          } else if (mode == 2) {
            r0 = wasm_i16x8_sub(v_255_16, div255_round_u16x8(wasm_i16x8_mul(wasm_i16x8_sub(v_255_16, d0), wasm_i16x8_sub(v_255_16, s0))));
            r1 = wasm_i16x8_sub(v_255_16, div255_round_u16x8(wasm_i16x8_mul(wasm_i16x8_sub(v_255_16, d1), wasm_i16x8_sub(v_255_16, s1))));
          } else {
            const v128_t m0 = div255_round_u16x8(wasm_i16x8_mul(d0, s0));
            const v128_t m1 = div255_round_u16x8(wasm_i16x8_mul(d1, s1));
            r0 = wasm_i16x8_sub(wasm_i16x8_add(d0, s0), wasm_i16x8_add(m0, m0));
            r1 = wasm_i16x8_sub(wasm_i16x8_add(d1, s1), wasm_i16x8_add(m1, m1));
          }
          res = wasm_u8x16_narrow_i16x8(r0, r1);
        }
        back_store_v128(d_off + off, wasm_v128_bitselect(dv, res, v_amask));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, d2d_blend_px_scalar(back_load_u32(d_off + off), back_load_u32(s_off + off), mode));
      }
      d_va += (uint64_t)(uint32_t)(px * 4);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem_px -= px;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t yuy2_pack_pair_scalar(uint32_t p0, uint32_t p1, int32_t mat) {
  const int32_t b0 = (int32_t)(p0 & 0xffu), g0 = (int32_t)((p0 >> 8) & 0xffu), r0 = (int32_t)((p0 >> 16) & 0xffu);
  const int32_t b1 = (int32_t)(p1 & 0xffu), g1 = (int32_t)((p1 >> 8) & 0xffu), r1 = (int32_t)((p1 >> 16) & 0xffu);
  volatile int32_t y0 = mat ? (((47 * r0 + 157 * g0 + 16 * b0 + 128) >> 8) + 16)
                            : (((66 * r0 + 129 * g0 + 25 * b0 + 128) >> 8) + 16);
  volatile int32_t y1 = mat ? (((47 * r1 + 157 * g1 + 16 * b1 + 128) >> 8) + 16)
                            : (((66 * r1 + 129 * g1 + 25 * b1 + 128) >> 8) + 16);
  volatile int32_t ra = (r0 + r1 + 1) >> 1;
  volatile int32_t ga = (g0 + g1 + 1) >> 1;
  volatile int32_t ba = (b0 + b1 + 1) >> 1;
  volatile int32_t u = mat ? (((-26 * ra - 87 * ga + 112 * ba + 128) >> 8) + 128)
                           : (((-38 * ra - 74 * ga + 112 * ba + 128) >> 8) + 128);
  volatile int32_t v = mat ? (((112 * ra - 102 * ga - 10 * ba + 128) >> 8) + 128)
                           : (((112 * ra - 94 * ga - 18 * ba + 128) >> 8) + 128);
  int32_t cy0 = y0; if (cy0 < 0) cy0 = 0; if (cy0 > 255) cy0 = 255;
  int32_t cy1 = y1; if (cy1 < 0) cy1 = 0; if (cy1 > 255) cy1 = 255;
  int32_t cu = u; if (cu < 0) cu = 0; if (cu > 255) cu = 255;
  int32_t cv = v; if (cv < 0) cv = 0; if (cv > 255) cv = 255;
  return (uint32_t)cy0 | ((uint32_t)cu << 8) | ((uint32_t)cy1 << 16) | ((uint32_t)cv << 24);
}

/* BGRA32 -> packed 4:2:2 YUY2 (Y0 U Y1 V, studio-range BT.601/BT.709,
 * pure v128 8-px i8x16.shuffle -> back_store_v128, ZERO .rodata, 0 extract/replace_lane). */
__attribute__((noinline))
static int32_t convert_bgra32_to_yuy2_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t matrix_mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (w & 1) != 0 ||
      (int64_t)w > (INT32_MAX / 4) || (d_stride & 1) != 0 || (s_stride & 3) != 0 ||
      (matrix_mode != 0 && matrix_mode != 1)) return 2;
  const int32_t d_rb = w * 2;
  const int32_t s_rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, d_rb, h, src_va, s_stride, s_rb, h)) return 1;

  const v128_t v_0 = wasm_i32x4_splat(0);
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_1 = wasm_i32x4_splat(1);
  const v128_t v_16 = wasm_i32x4_splat(16);
  const v128_t v_128 = wasm_i32x4_splat(128);
  const v128_t v_yr = wasm_i32x4_splat(matrix_mode ? 47 : 66);
  const v128_t v_yg = wasm_i32x4_splat(matrix_mode ? 157 : 129);
  const v128_t v_yb = wasm_i32x4_splat(matrix_mode ? 16 : 25);
  const v128_t v_ur = wasm_i32x4_splat(matrix_mode ? -26 : -38);
  const v128_t v_ug = wasm_i32x4_splat(matrix_mode ? -87 : -74);
  const v128_t v_ub = wasm_i32x4_splat(112);
  const v128_t v_vr = wasm_i32x4_splat(112);
  const v128_t v_vg = wasm_i32x4_splat(matrix_mode ? -102 : -94);
  const v128_t v_vb = wasm_i32x4_splat(matrix_mode ? -10 : -18);

  const int32_t pairs = w >> 1;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, s_rb, h, s_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    const uint64_t d_row = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t s_row = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t pr = 0;
    while (pr < pairs) {
      if (pr + 4 <= pairs) {
        uint64_t d_off = 0, s_off = 0;
        const int32_t nd = gva_sc_write(&d_sc, d_row + (uint64_t)(pr * 4), (pairs - pr) * 4, &d_off);
        if (nd < 0) return nd;
        const int32_t ns = gva_sc_read(&s_sc, s_row + (uint64_t)(pr * 8), (pairs - pr) * 8, &s_off);
        if (ns < 0) return ns;
        int32_t blk = nd >> 4;
        if ((ns >> 5) < blk) blk = ns >> 5;
        if (blk > 0) {
          for (int32_t k = 0; k < blk; ++k) {
            const uint64_t so = s_off + (uint64_t)(k * 32);
            const v128_t p0 = back_load_v128(so);
            const v128_t p1 = back_load_v128(so + 16u);
            const v128_t y0 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(gray_4px_i32x4(p0, v_ff, v_yr, v_yg, v_yb, v_128), v_16), v_0), v_ff);
            const v128_t y1 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(gray_4px_i32x4(p1, v_ff, v_yr, v_yg, v_yb, v_128), v_16), v_0), v_ff);
            const v128_t b0 = wasm_v128_and(p0, v_ff), b1 = wasm_v128_and(p1, v_ff);
            const v128_t g0 = wasm_v128_and(wasm_u32x4_shr(p0, 8), v_ff), g1 = wasm_v128_and(wasm_u32x4_shr(p1, 8), v_ff);
            const v128_t r0 = wasm_v128_and(wasm_u32x4_shr(p0, 16), v_ff), r1 = wasm_v128_and(wasm_u32x4_shr(p1, 16), v_ff);
            const v128_t ba = wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_shuffle(b0, b1, 0,2,4,6), wasm_i32x4_shuffle(b0, b1, 1,3,5,7)), v_1), 1);
            const v128_t ga = wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_shuffle(g0, g1, 0,2,4,6), wasm_i32x4_shuffle(g0, g1, 1,3,5,7)), v_1), 1);
            const v128_t ra = wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_shuffle(r0, r1, 0,2,4,6), wasm_i32x4_shuffle(r0, r1, 1,3,5,7)), v_1), 1);
            const v128_t u4 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(ra, v_ur), wasm_i32x4_mul(ga, v_ug)), wasm_i32x4_add(wasm_i32x4_mul(ba, v_ub), v_128)), 8), v_128), v_0), v_ff);
            const v128_t v4 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(ra, v_vr), wasm_i32x4_mul(ga, v_vg)), wasm_i32x4_add(wasm_i32x4_mul(ba, v_vb), v_128)), 8), v_128), v_0), v_ff);
            const v128_t y16 = wasm_i16x8_narrow_i32x4(y0, y1);
            const v128_t y8 = wasm_u8x16_narrow_i16x8(y16, y16);
            const v128_t uv16 = wasm_i16x8_narrow_i32x4(u4, v4);
            const v128_t uv8 = wasm_u8x16_narrow_i16x8(uv16, uv16);
            back_store_v128(d_off + (uint64_t)(k * 16), wasm_i8x16_shuffle(y8, uv8, 0,16,1,20, 2,17,3,21, 4,18,5,22, 6,19,7,23));
          }
          pr += blk * 4;
          continue;
        }
      }
      uint64_t s0 = 0, s1 = 0;
      if (gva_sc_read(&s_sc, s_row + (uint64_t)(pr * 8), 4, &s0) < 4) return -1;
      if (gva_sc_read(&s_sc, s_row + (uint64_t)(pr * 8 + 4), 4, &s1) < 4) return -1;
      const uint32_t out4 = yuy2_pack_pair_scalar(back_load_u32(s0), back_load_u32(s1), matrix_mode);
      for (int32_t b = 0; b < 4; ++b) {
        uint64_t doff = 0;
        if (gva_sc_write(&d_sc, d_row + (uint64_t)(pr * 4 + b), 1, &doff) < 1) return -1;
        back_store_u8(doff, (uint8_t)((out4 >> (b * 8)) & 0xffu));
      }
      ++pr;
    }
  }
  return 0;
}

static inline v128_t gauss5_tap_i16x8(v128_t p0, v128_t p1, v128_t p2, v128_t p3, v128_t p4) {
  const v128_t s13 = wasm_i16x8_add(p1, p3);
  const v128_t s04 = wasm_i16x8_add(p0, p4);
  const v128_t c2 = wasm_i16x8_add(wasm_i16x8_shl(p2, 2), wasm_i16x8_shl(p2, 1));
  return wasm_i16x8_add(wasm_i16x8_add(s04, wasm_i16x8_shl(s13, 2)), c2);
}

/* True separable 5x5 Binomial Gaussian Blur [1,4,6,4,1]^2 / 256 across all 4 BGRA channels
 * (reuses blur_stage_row_r2_sc, 5-row rolling ring, exact unsigned u16x8.shr(8),
 * max 16*16*255+128 = 65408 <= 65535, ZERO scalar tail, 0 extract/replace_lane). */
__attribute__((noinline))
static int32_t gaussian_5x5_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  enum { G5_STRIP = 256, G5_CAP = 272 };
  _Alignas(16) uint32_t ring[5][G5_CAP];
  _Alignas(16) uint16_t vsum[G5_CAP * 4];
  _Alignas(16) uint32_t out_row[G5_CAP];
  const v128_t v_128 = wasm_i16x8_splat(128);

  for (int32_t x0 = 0; x0 < w; x0 += G5_STRIP) {
    const int32_t sw = (w - x0) < G5_STRIP ? (w - x0) : G5_STRIP;
    const int32_t s_pad = (sw + 7) & ~3;
    const int32_t pre_h = h < 3 ? h : 3;
    for (int32_t py = 0; py < pre_h; ++py) {
      const int32_t rc = blur_stage_row_r2_sc(&s_sc, ring[py],
          src_va + (uint64_t)((int64_t)py * (int64_t)s_stride), w, x0, sw);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      const uint32_t *r0 = ring[(y > 1 ? y - 2 : 0) % 5];
      const uint32_t *r1 = ring[(y > 0 ? y - 1 : 0) % 5];
      const uint32_t *r2 = ring[y % 5];
      const uint32_t *r3 = ring[(y + 1 < h ? y + 1 : h - 1) % 5];
      const uint32_t *r4 = ring[(y + 2 < h ? y + 2 : h - 1) % 5];
      for (int32_t x = 0; x < s_pad; x += 4) {
        const v128_t t0 = wasm_v128_load(&r0[x]);
        const v128_t t1 = wasm_v128_load(&r1[x]);
        const v128_t t2 = wasm_v128_load(&r2[x]);
        const v128_t t3 = wasm_v128_load(&r3[x]);
        const v128_t t4 = wasm_v128_load(&r4[x]);
        const v128_t lo = gauss5_tap_i16x8(
            wasm_u16x8_extend_low_u8x16(t0), wasm_u16x8_extend_low_u8x16(t1),
            wasm_u16x8_extend_low_u8x16(t2), wasm_u16x8_extend_low_u8x16(t3),
            wasm_u16x8_extend_low_u8x16(t4));
        const v128_t hi = gauss5_tap_i16x8(
            wasm_u16x8_extend_high_u8x16(t0), wasm_u16x8_extend_high_u8x16(t1),
            wasm_u16x8_extend_high_u8x16(t2), wasm_u16x8_extend_high_u8x16(t3),
            wasm_u16x8_extend_high_u8x16(t4));
        wasm_v128_store(&vsum[x * 4], lo);
        wasm_v128_store(&vsum[(x + 2) * 4], hi);
      }
      for (int32_t x = 0; x < sw; x += 4) {
        const v128_t lo = wasm_u16x8_shr(wasm_i16x8_add(gauss5_tap_i16x8(
            wasm_v128_load(&vsum[x * 4]), wasm_v128_load(&vsum[(x + 1) * 4]),
            wasm_v128_load(&vsum[(x + 2) * 4]), wasm_v128_load(&vsum[(x + 3) * 4]),
            wasm_v128_load(&vsum[(x + 4) * 4])), v_128), 8);
        const v128_t hi = wasm_u16x8_shr(wasm_i16x8_add(gauss5_tap_i16x8(
            wasm_v128_load(&vsum[(x + 2) * 4]), wasm_v128_load(&vsum[(x + 3) * 4]),
            wasm_v128_load(&vsum[(x + 4) * 4]), wasm_v128_load(&vsum[(x + 5) * 4]),
            wasm_v128_load(&vsum[(x + 6) * 4])), v_128), 8);
        wasm_v128_store(&out_row[x], wasm_u8x16_narrow_i16x8(lo, hi));
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return n < 0 ? n : 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      if (y + 3 < h) {
        const int32_t ny = y + 3;
        const int32_t rc = blur_stage_row_r2_sc(&s_sc, ring[ny % 5],
            src_va + (uint64_t)((int64_t)ny * (int64_t)s_stride), w, x0, sw);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

static inline v128_t sobel_luma_4px(v128_t px, v128_t v_ff, v128_t v_kr, v128_t v_kg, v128_t v_kb, v128_t v_128) {
  const v128_t l = gray_4px_i32x4(px, v_ff, v_kr, v_kg, v_kb, v_128);
  const v128_t l16 = wasm_i16x8_narrow_i32x4(l, l);
  const v128_t l8 = wasm_u8x16_narrow_i16x8(l16, l16);
  return wasm_i8x16_shuffle(l8, l8, 0,0,0,0, 1,1,1,1, 2,2,2,2, 3,3,3,3);
}

/* 3x3 Sobel Edge Magnitude (|Gx| + |Gy|, clamped [0,255]) on 32bpp BGRA
 * (reuses blur_stage_row_sc, 3-row rolling ring, pure v128, preserves source alpha,
 * ZERO scalar tail, 0 extract/replace_lane). mode: 0=per-channel RGB, 1=BT.601 luma. */
__attribute__((noinline))
static int32_t sobel_edge_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      (mode != 0 && mode != 1)) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  enum { SB_STRIP = 256, SB_CAP = 264 };
  _Alignas(16) uint32_t ring[3][SB_CAP];
  _Alignas(16) int16_t gx_v[SB_CAP * 4];
  _Alignas(16) int16_t gy_v[SB_CAP * 4];
  _Alignas(16) uint32_t out_row[SB_CAP];
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_kr = wasm_i32x4_splat(77);
  const v128_t v_kg = wasm_i32x4_splat(150);
  const v128_t v_kb = wasm_i32x4_splat(29);
  const v128_t v_128 = wasm_i32x4_splat(128);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);

  for (int32_t x0 = 0; x0 < w; x0 += SB_STRIP) {
    const int32_t sw = (w - x0) < SB_STRIP ? (w - x0) : SB_STRIP;
    const int32_t s_pad = (sw + 5) & ~3;
    const int32_t pre_h = h < 2 ? h : 2;
    for (int32_t py = 0; py < pre_h; ++py) {
      const int32_t rc = blur_stage_row_sc(&s_sc, ring[py],
          src_va + (uint64_t)((int64_t)py * (int64_t)s_stride), w, x0, sw);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      const uint32_t *rt = ring[(y > 0 ? y - 1 : 0) % 3];
      const uint32_t *rm = ring[y % 3];
      const uint32_t *rb_ = ring[(y + 1 < h ? y + 1 : h - 1) % 3];
      for (int32_t x = 0; x < s_pad; x += 4) {
        v128_t t = wasm_v128_load(&rt[x]);
        v128_t m = wasm_v128_load(&rm[x]);
        v128_t b = wasm_v128_load(&rb_[x]);
        if (mode) {
          t = sobel_luma_4px(t, v_ff, v_kr, v_kg, v_kb, v_128);
          m = sobel_luma_4px(m, v_ff, v_kr, v_kg, v_kb, v_128);
          b = sobel_luma_4px(b, v_ff, v_kr, v_kg, v_kb, v_128);
        }
        const v128_t t0 = wasm_u16x8_extend_low_u8x16(t), t1 = wasm_u16x8_extend_high_u8x16(t);
        const v128_t m0 = wasm_u16x8_extend_low_u8x16(m), m1 = wasm_u16x8_extend_high_u8x16(m);
        const v128_t b0 = wasm_u16x8_extend_low_u8x16(b), b1 = wasm_u16x8_extend_high_u8x16(b);
        wasm_v128_store(&gx_v[x * 4], wasm_i16x8_add(wasm_i16x8_add(t0, b0), wasm_i16x8_shl(m0, 1)));
        wasm_v128_store(&gx_v[(x + 2) * 4], wasm_i16x8_add(wasm_i16x8_add(t1, b1), wasm_i16x8_shl(m1, 1)));
        wasm_v128_store(&gy_v[x * 4], wasm_i16x8_sub(b0, t0));
        wasm_v128_store(&gy_v[(x + 2) * 4], wasm_i16x8_sub(b1, t1));
      }
      for (int32_t x = 0; x < sw; x += 4) {
        const v128_t gx0 = wasm_i16x8_sub(wasm_v128_load(&gx_v[(x + 2) * 4]), wasm_v128_load(&gx_v[x * 4]));
        const v128_t gx1 = wasm_i16x8_sub(wasm_v128_load(&gx_v[(x + 4) * 4]), wasm_v128_load(&gx_v[(x + 2) * 4]));
        const v128_t gy0 = wasm_i16x8_add(wasm_i16x8_add(wasm_v128_load(&gy_v[x * 4]), wasm_v128_load(&gy_v[(x + 2) * 4])),
                                          wasm_i16x8_shl(wasm_v128_load(&gy_v[(x + 1) * 4]), 1));
        const v128_t gy1 = wasm_i16x8_add(wasm_i16x8_add(wasm_v128_load(&gy_v[(x + 2) * 4]), wasm_v128_load(&gy_v[(x + 4) * 4])),
                                          wasm_i16x8_shl(wasm_v128_load(&gy_v[(x + 3) * 4]), 1));
        const v128_t mag0 = wasm_i16x8_add(wasm_i16x8_abs(gx0), wasm_i16x8_abs(gy0));
        const v128_t mag1 = wasm_i16x8_add(wasm_i16x8_abs(gx1), wasm_i16x8_abs(gy1));
        const v128_t edge = wasm_u8x16_narrow_i16x8(mag0, mag1);
        wasm_v128_store(&out_row[x], wasm_v128_bitselect(wasm_v128_load(&rm[x + 1]), edge, v_amask));
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return n < 0 ? n : 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      if (y + 2 < h) {
        const int32_t ny = y + 2;
        const int32_t rc = blur_stage_row_sc(&s_sc, ring[ny % 3],
            src_va + (uint64_t)((int64_t)ny * (int64_t)s_stride), w, x0, sw);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

static inline v128_t pal16_4px_i32x4(
    v128_t sv, v128_t v_off, int32_t dither,
    v128_t v_0, v128_t v_ff, v128_t v_128, v128_t v_192, v128_t v_4, v128_t v_2, v128_t v_1, v128_t v_8) {
  v128_t b = wasm_v128_and(sv, v_ff);
  v128_t g = wasm_v128_and(wasm_u32x4_shr(sv, 8), v_ff);
  v128_t r = wasm_v128_and(wasm_u32x4_shr(sv, 16), v_ff);
  if (dither) {
    b = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(b, v_off), v_0), v_ff);
    g = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(g, v_off), v_0), v_ff);
    r = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(r, v_off), v_0), v_ff);
  }
  const v128_t maxc = wasm_i32x4_max(r, wasm_i32x4_max(g, b));
  const v128_t rb = wasm_v128_and(wasm_i32x4_ge(r, v_128), v_4);
  const v128_t gb = wasm_v128_and(wasm_i32x4_ge(g, v_128), v_2);
  const v128_t bb = wasm_v128_and(wasm_i32x4_ge(b, v_128), v_1);
  const v128_t ib = wasm_v128_and(wasm_i32x4_ge(maxc, v_192), v_8);
  return wasm_v128_or(wasm_v128_or(ib, rb), wasm_v128_or(gb, bb));
}

static inline v128_t pal16_pack8_to_4bytes(
    uint64_t so, v128_t v_off, int32_t dither,
    v128_t v_0, v128_t v_ff, v128_t v_128, v128_t v_192, v128_t v_4, v128_t v_2, v128_t v_1, v128_t v_8) {
  const v128_t n0 = pal16_4px_i32x4(back_load_v128(so), v_off, dither, v_0, v_ff, v_128, v_192, v_4, v_2, v_1, v_8);
  const v128_t n1 = pal16_4px_i32x4(back_load_v128(so + 16u), v_off, dither, v_0, v_ff, v_128, v_192, v_4, v_2, v_1, v_8);
  const v128_t hi = wasm_i32x4_shuffle(n0, n1, 0, 2, 4, 6);
  const v128_t lo = wasm_i32x4_shuffle(n0, n1, 1, 3, 5, 7);
  return wasm_v128_or(wasm_i32x4_shl(hi, 4), lo);
}

__attribute__((noinline))
static uint8_t pal16_px_scalar(uint32_t p, int32_t x, int32_t y, int32_t dither) {
  volatile int32_t b = (int32_t)(p & 0xffu);
  volatile int32_t g = (int32_t)((p >> 8) & 0xffu);
  volatile int32_t r = (int32_t)((p >> 16) & 0xffu);
  if (dither) {
    const int32_t b2 = (((x ^ y) & 1) << 1) | (y & 1);
    const int32_t off = (b2 * 2 - 3) * 16;
    volatile int32_t bv = b + off; if (bv < 0) bv = 0; if (bv > 255) bv = 255; b = bv;
    volatile int32_t gv = g + off; if (gv < 0) gv = 0; if (gv > 255) gv = 255; g = gv;
    volatile int32_t rv = r + off; if (rv < 0) rv = 0; if (rv > 255) rv = 255; r = rv;
  }
  int32_t maxc = r;
  if (g > maxc) maxc = g;
  if (b > maxc) maxc = b;
  return (uint8_t)(((maxc >= 192) ? 8 : 0) | ((r >= 128) ? 4 : 0) | ((g >= 128) ? 2 : 0) | ((b >= 128) ? 1 : 0));
}

/* 32bpp BGRA -> 4bpp packed MSB-first 16-color RGBI DIB (bit3=I, bit2=R, bit1=G, bit0=B,
 * 32 px/iter pure v128 -> back_store_v128, ZERO .rodata/store64_lane/extract/replace_lane).
 * dither: 0=nearest, 1=2x2 Bayer (-48,+16,+48,-16). Odd trailing nibble zeroed. */
__attribute__((noinline))
static int32_t convert_32_to_4_pal16_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t dither,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (s_stride & 3) != 0 || (dither != 0 && dither != 1)) return 2;
  const int32_t d_rb = (w + 1) >> 1;
  const int32_t s_rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, d_rb, h, src_va, s_stride, s_rb, h)) return 1;

  const v128_t v_0 = wasm_i32x4_splat(0);
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_128 = wasm_i32x4_splat(128);
  const v128_t v_192 = wasm_i32x4_splat(192);
  const v128_t v_4 = wasm_i32x4_splat(4);
  const v128_t v_2 = wasm_i32x4_splat(2);
  const v128_t v_1 = wasm_i32x4_splat(1);
  const v128_t v_8 = wasm_i32x4_splat(8);

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, s_rb, h, s_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    const uint64_t d_row = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t s_row = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    const v128_t v_off = (y & 1) == 0 ? wasm_i32x4_make(-48, 16, -48, 16) : wasm_i32x4_make(48, -16, 48, -16);
    int32_t bx = 0;
    while (bx < d_rb) {
      const int32_t px_x = bx * 2;
      if (px_x + 32 <= w) {
        uint64_t d_off = 0, s_off = 0;
        const int32_t nd = gva_sc_write(&d_sc, d_row + (uint64_t)bx, d_rb - bx, &d_off);
        if (nd < 0) return nd;
        const int32_t ns = gva_sc_read(&s_sc, s_row + (uint64_t)(px_x * 4), (w - px_x) * 4, &s_off);
        if (ns < 0) return ns;
        int32_t blk = nd >> 4;
        if ((ns >> 7) < blk) blk = ns >> 7;
        if (((w - px_x) >> 5) < blk) blk = (w - px_x) >> 5;
        if (blk > 0) {
          for (int32_t k = 0; k < blk; ++k) {
            const uint64_t so = s_off + (uint64_t)(k * 128);
            const v128_t b0 = pal16_pack8_to_4bytes(so + 0u,  v_off, dither, v_0, v_ff, v_128, v_192, v_4, v_2, v_1, v_8);
            const v128_t b1 = pal16_pack8_to_4bytes(so + 32u, v_off, dither, v_0, v_ff, v_128, v_192, v_4, v_2, v_1, v_8);
            const v128_t b2 = pal16_pack8_to_4bytes(so + 64u, v_off, dither, v_0, v_ff, v_128, v_192, v_4, v_2, v_1, v_8);
            const v128_t b3 = pal16_pack8_to_4bytes(so + 96u, v_off, dither, v_0, v_ff, v_128, v_192, v_4, v_2, v_1, v_8);
            back_store_v128(d_off + (uint64_t)(k * 16), wasm_u8x16_narrow_i16x8(wasm_i16x8_narrow_i32x4(b0, b1), wasm_i16x8_narrow_i32x4(b2, b3)));
          }
          bx += blk * 16;
          continue;
        }
      }
      uint64_t s0 = 0, doff = 0;
      if (gva_sc_read(&s_sc, s_row + (uint64_t)(px_x * 4), 4, &s0) < 4) return -1;
      uint8_t out_b = (uint8_t)(pal16_px_scalar(back_load_u32(s0), px_x, y, dither) << 4);
      if (px_x + 1 < w) {
        uint64_t s1 = 0;
        if (gva_sc_read(&s_sc, s_row + (uint64_t)((px_x + 1) * 4), 4, &s1) < 4) return -1;
        out_b |= pal16_px_scalar(back_load_u32(s1), px_x + 1, y, dither);
      }
      if (gva_sc_write(&d_sc, d_row + (uint64_t)bx, 1, &doff) < 1) return -1;
      back_store_u8(doff, out_b);
      ++bx;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t ac_stretch_ch_scalar(uint32_t c, uint32_t mn, uint32_t mx, uint32_t sc_q16) {
  if (mx <= mn) return c;
  uint32_t v = ((c - mn) * sc_q16 + 32768u) >> 16;
  if (v > 255u) v = 255u;
  return v;
}

__attribute__((noinline))
static uint32_t ac_stretch_px_scalar(
    uint32_t p, uint32_t mn_b, uint32_t mx_b, uint32_t sc_b,
    uint32_t mn_g, uint32_t mx_g, uint32_t sc_g,
    uint32_t mn_r, uint32_t mx_r, uint32_t sc_r) {
  volatile uint32_t b = ac_stretch_ch_scalar(p & 0xffu, mn_b, mx_b, sc_b);
  volatile uint32_t g = ac_stretch_ch_scalar((p >> 8) & 0xffu, mn_g, mx_g, sc_g);
  volatile uint32_t r = ac_stretch_ch_scalar((p >> 16) & 0xffu, mn_r, mx_r, sc_r);
  return b | (g << 8) | (r << 16) | (p & 0xff000000u);
}

/* 2-pass Auto-Contrast Stretch on 32bpp BGRA (pass 1: u8x16 min/max; pass 2: Q16 rescale,
 * no-op copy per channel when min==max, preserves source alpha, ZERO .rodata, 0 extract/replace_lane). */
__attribute__((noinline))
static int32_t auto_contrast_stretch_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;

  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 4, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  /* Pass 1: find per-channel [min, max]. */
  v128_t v_min = wasm_i32x4_splat((int32_t)0xffffffffu);
  v128_t v_max = wasm_i32x4_splat(0);
  uint32_t mn_b = 255u, mn_g = 255u, mn_r = 255u;
  uint32_t mx_b = 0u, mx_g = 0u, mx_r = 0u;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = row_px;
    while (rem > 0) {
      uint64_t s_off = 0;
      const int32_t ns = gva_sc_read(&s_sc, s_va, rem * 4, &s_off);
      if (ns < 0) return ns;
      const int32_t px = ns >> 2;
      if (px <= 0) return 1;
      int32_t k = 0;
      for (; k + 4 <= px; k += 4) {
        const v128_t sv = back_load_v128(s_off + (uint64_t)(k * 4));
        v_min = wasm_u8x16_min(v_min, sv);
        v_max = wasm_u8x16_max(v_max, sv);
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint32_t p = back_load_u32(s_off + (uint64_t)(k * 4));
        const uint32_t b = p & 0xffu, g = (p >> 8) & 0xffu, r = (p >> 16) & 0xffu;
        if (b < mn_b) mn_b = b; if (b > mx_b) mx_b = b;
        if (g < mn_g) mn_g = g; if (g > mx_g) mx_g = g;
        if (r < mn_r) mn_r = r; if (r > mx_r) mx_r = r;
      }
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  v_min = wasm_u8x16_min(v_min, wasm_i32x4_shuffle(v_min, v_min, 2, 3, 0, 1));
  v_min = wasm_u8x16_min(v_min, wasm_i32x4_shuffle(v_min, v_min, 1, 0, 3, 2));
  v_max = wasm_u8x16_max(v_max, wasm_i32x4_shuffle(v_max, v_max, 2, 3, 0, 1));
  v_max = wasm_u8x16_max(v_max, wasm_i32x4_shuffle(v_max, v_max, 1, 0, 3, 2));
  _Alignas(16) uint32_t min_arr[4], max_arr[4];
  wasm_v128_store(min_arr, v_min);
  wasm_v128_store(max_arr, v_max);
  const volatile uint32_t *mnp = min_arr;
  const volatile uint32_t *mxp = max_arr;
  const uint32_t vmn = mnp[0], vmx = mxp[0];
  if ((vmn & 0xffu) < mn_b) mn_b = vmn & 0xffu;
  if (((vmn >> 8) & 0xffu) < mn_g) mn_g = (vmn >> 8) & 0xffu;
  if (((vmn >> 16) & 0xffu) < mn_r) mn_r = (vmn >> 16) & 0xffu;
  if ((vmx & 0xffu) > mx_b) mx_b = vmx & 0xffu;
  if (((vmx >> 8) & 0xffu) > mx_g) mx_g = (vmx >> 8) & 0xffu;
  if (((vmx >> 16) & 0xffu) > mx_r) mx_r = (vmx >> 16) & 0xffu;

  const uint32_t sc_b = (mx_b > mn_b) ? ((255u * 65536u + ((mx_b - mn_b) >> 1)) / (mx_b - mn_b)) : 0u;
  const uint32_t sc_g = (mx_g > mn_g) ? ((255u * 65536u + ((mx_g - mn_g) >> 1)) / (mx_g - mn_g)) : 0u;
  const uint32_t sc_r = (mx_r > mn_r) ? ((255u * 65536u + ((mx_r - mn_r) >> 1)) / (mx_r - mn_r)) : 0u;
  const uint32_t keep_m = 0xff000000u
      | ((mx_b <= mn_b) ? 0x000000ffu : 0u)
      | ((mx_g <= mn_g) ? 0x0000ff00u : 0u)
      | ((mx_r <= mn_r) ? 0x00ff0000u : 0u);
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_h = wasm_i32x4_splat(32768);
  const v128_t v_mnb = wasm_i32x4_splat((int32_t)mn_b);
  const v128_t v_mng = wasm_i32x4_splat((int32_t)mn_g);
  const v128_t v_mnr = wasm_i32x4_splat((int32_t)mn_r);
  const v128_t v_scb = wasm_i32x4_splat((int32_t)sc_b);
  const v128_t v_scg = wasm_i32x4_splat((int32_t)sc_g);
  const v128_t v_scr = wasm_i32x4_splat((int32_t)sc_r);
  const v128_t v_keep = wasm_i32x4_splat((int32_t)keep_m);

  /* Pass 2: rescale RGB with Q16 reciprocal multiply, preserving alpha & min==max channels. */
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = row_px;
    while (rem > 0) {
      uint64_t aoffs[2];
      const int32_t n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem * 4, aoffs);
      if (n < 0) return n;
      const int32_t px = n >> 2;
      if (px <= 0) return 1;
      const uint64_t d_off = aoffs[0], s_off = aoffs[1];
      int32_t k = 0;
      for (; k + 4 <= px; k += 4) {
        const uint64_t off = (uint64_t)(k * 4);
        const v128_t sv = back_load_v128(s_off + off);
        const v128_t b = wasm_i32x4_min(wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(wasm_i32x4_sub(wasm_v128_and(sv, v_ff), v_mnb), v_scb), v_h), 16), v_ff);
        const v128_t g = wasm_i32x4_min(wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(wasm_i32x4_sub(wasm_v128_and(wasm_u32x4_shr(sv, 8), v_ff), v_mng), v_scg), v_h), 16), v_ff);
        const v128_t r = wasm_i32x4_min(wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(wasm_i32x4_sub(wasm_v128_and(wasm_u32x4_shr(sv, 16), v_ff), v_mnr), v_scr), v_h), 16), v_ff);
        const v128_t stretched = wasm_v128_or(b, wasm_v128_or(wasm_i32x4_shl(g, 8), wasm_i32x4_shl(r, 16)));
        back_store_v128(d_off + off, wasm_v128_bitselect(sv, stretched, v_keep));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, ac_stretch_px_scalar(back_load_u32(s_off + off), mn_b, mx_b, sc_b, mn_g, mx_g, sc_g, mn_r, mx_r, sc_r));
      }
      d_va += (uint64_t)(uint32_t)(px * 4);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t opacity_mask_px_scalar(uint32_t dp, uint32_t sp, uint32_t ma) {
  const uint32_t sa = (sp >> 24) & 0xffu;
  const uint32_t ea = (sa * (ma & 0xffu) + 127u) / 255u;
  const uint32_t ia = 255u - ea;
  volatile uint32_t ob = ((sp & 0xffu) * ea + (dp & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t og = (((sp >> 8) & 0xffu) * ea + ((dp >> 8) & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t or_ = (((sp >> 16) & 0xffu) * ea + ((dp >> 16) & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t oa = (255u * ea + ((dp >> 24) & 0xffu) * ia + 127u) / 255u;
  return ob | (og << 8) | (or_ << 16) | (oa << 24);
}

/* Direct2D PushOpacityMask / Win11 rounded-corner UI compositor:
 * Separate 8bpp mask * src_alpha -> SRC_OVER onto 32bpp dst (4-px pure v128,
 * 3-buffer atomic preflight, ZERO .rodata, 0 extract/replace_lane). */
__attribute__((noinline))
static int32_t opacity_mask_blt_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    uint64_t mask_va, int32_t m_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, mask_va, w, h, m_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h) ||
      bgra_ranges_overlap(dst_va, d_stride, rb, h, mask_va, m_stride, w, h)) return 1;

  const v128_t v_255_16 = wasm_i16x8_splat(255);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const int32_t is_contig = (d_stride == rb && s_stride == rb && m_stride == w && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc, m_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 4, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);
  gva_sc_init_bsc(&m_sc, mask_va, row_px, rows, m_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    uint64_t m_va = mask_va + (uint64_t)((int64_t)y * (int64_t)m_stride);
    int32_t rem = row_px;
    while (rem > 0) {
      uint64_t aoffs[2], m_off = 0;
      const int32_t n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem * 4, aoffs);
      if (n < 0) return n;
      const int32_t nm = gva_sc_read(&m_sc, m_va, rem, &m_off);
      if (nm < 0) return nm;
      const int32_t px = (n >> 2) < nm ? (n >> 2) : nm;
      if (px <= 0) return 1;
      const uint64_t d_off = aoffs[0], s_off = aoffs[1];
      int32_t k = 0;
      for (; k + 4 <= px; k += 4) {
        const uint64_t off = (uint64_t)(k * 4);
        const v128_t dv = back_load_v128(d_off + off);
        const v128_t sv = back_load_v128(s_off + off);
        const v128_t mv = wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)back_load_u32(m_off + (uint64_t)k)));
        const v128_t sa = wasm_u16x8_extend_low_u8x16(wasm_i8x16_shuffle(sv, sv, 3,7,11,15, 3,7,11,15, 3,7,11,15, 3,7,11,15));
        const v128_t ea = div255_round_u16x8(wasm_i16x8_mul(sa, mv));
        const v128_t a01 = wasm_i8x16_shuffle(ea, ea, 0,1,0,1,0,1,0,1, 2,3,2,3,2,3,2,3);
        const v128_t a23 = wasm_i8x16_shuffle(ea, ea, 4,5,4,5,4,5,4,5, 6,7,6,7,6,7,6,7);
        const v128_t sv_op = wasm_v128_or(sv, v_amask);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv_op), a01),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), wasm_i16x8_sub(v_255_16, a01))));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv_op), a23),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), wasm_i16x8_sub(v_255_16, a23))));
        back_store_v128(d_off + off, wasm_u8x16_narrow_i16x8(r01, r23));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, opacity_mask_px_scalar(back_load_u32(d_off + off), back_load_u32(s_off + off), back_load_u8(m_off + (uint64_t)k)));
      }
      d_va += (uint64_t)(uint32_t)(px * 4);
      s_va += (uint64_t)(uint32_t)(px * 4);
      m_va += (uint64_t)(uint32_t)px;
      rem -= px;
    }
  }
  return 0;
}

static inline v128_t bcs_chan_i32x4(
    v128_t c, v128_t y, v128_t v_sat, v128_t v_con, v128_t v_bright,
    v128_t v_128, v128_t v_0, v128_t v_255) {
  const v128_t s = wasm_i32x4_add(y, wasm_i32x4_shr(wasm_i32x4_mul(wasm_i32x4_sub(c, y), v_sat), 8));
  const v128_t t = wasm_i32x4_add(wasm_i32x4_add(v_128, wasm_i32x4_shr(wasm_i32x4_mul(wasm_i32x4_sub(s, v_128), v_con), 8)), v_bright);
  return wasm_i32x4_min(wasm_i32x4_max(t, v_0), v_255);
}

__attribute__((noinline))
static uint32_t bcs_adjust_px_scalar(uint32_t p, int32_t bright, int32_t con_q8, int32_t sat_q8) {
  const int32_t b = (int32_t)(p & 0xffu);
  const int32_t g = (int32_t)((p >> 8) & 0xffu);
  const int32_t r = (int32_t)((p >> 16) & 0xffu);
  const int32_t y = (77 * r + 150 * g + 29 * b + 128) >> 8;
  int32_t sb = y + (((b - y) * sat_q8) >> 8);
  int32_t sg = y + (((g - y) * sat_q8) >> 8);
  int32_t sr = y + (((r - y) * sat_q8) >> 8);
  volatile int32_t ob = 128 + (((sb - 128) * con_q8) >> 8) + bright;
  volatile int32_t og = 128 + (((sg - 128) * con_q8) >> 8) + bright;
  volatile int32_t or_ = 128 + (((sr - 128) * con_q8) >> 8) + bright;
  if (ob < 0) ob = 0; else if (ob > 255) ob = 255;
  if (og < 0) og = 0; else if (og > 255) og = 255;
  if (or_ < 0) or_ = 0; else if (or_ > 255) or_ = 255;
  return (p & 0xff000000u) | (uint32_t)ob | ((uint32_t)og << 8) | ((uint32_t)or_ << 16);
}

/* Direct2D / image-editor Brightness + Contrast + Saturation (Q8) on 32bpp BGRA:
 * Pure 4-px v128 i32x4 SIMD, preserves alpha, alias-safe in-place, ZERO .rodata. */
__attribute__((noinline))
static int32_t bcs_adjust_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    int32_t bright, int32_t con_q8, int32_t sat_q8,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      bright < -255 || bright > 255 ||
      con_q8 < 0 || con_q8 > 1024 ||
      sat_q8 < 0 || sat_q8 > 1024) return 2;
  const int32_t rb = w * 4;
  const int32_t same = (dst_va == src_va && d_stride == s_stride);
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  if (!same) {
    prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
    if (prc < 0) return prc;
    if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;
  }

  const v128_t v_0 = wasm_i32x4_splat(0);
  const v128_t v_128 = wasm_i32x4_splat(128);
  const v128_t v_255 = wasm_i32x4_splat(255);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const v128_t v_yr = wasm_i32x4_splat(77);
  const v128_t v_yg = wasm_i32x4_splat(150);
  const v128_t v_yb = wasm_i32x4_splat(29);
  const v128_t v_bright = wasm_i32x4_splat(bright);
  const v128_t v_con = wasm_i32x4_splat(con_q8);
  const v128_t v_sat = wasm_i32x4_splat(sat_q8);

  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 4, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = row_px;
    while (rem > 0) {
      uint64_t d_off = 0, s_off = 0;
      int32_t n = 0;
      if (same) {
        n = gva_sc_write(&d_sc, d_va, rem * 4, &d_off);
        s_off = d_off;
      } else {
        uint64_t aoffs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem * 4, aoffs);
        d_off = aoffs[0]; s_off = aoffs[1];
      }
      if (n < 0) return n;
      const int32_t px = n >> 2;
      if (px <= 0) return 1;
      int32_t k = 0;
      for (; k + 4 <= px; k += 4) {
        const uint64_t off = (uint64_t)(k * 4);
        const v128_t sv = back_load_v128(s_off + off);
        const v128_t b = wasm_v128_and(sv, v_255);
        const v128_t g = wasm_v128_and(wasm_u32x4_shr(sv, 8), v_255);
        const v128_t r = wasm_v128_and(wasm_u32x4_shr(sv, 16), v_255);
        const v128_t yv = wasm_u32x4_shr(wasm_i32x4_add(
            wasm_i32x4_add(wasm_i32x4_mul(r, v_yr), wasm_i32x4_mul(g, v_yg)),
            wasm_i32x4_add(wasm_i32x4_mul(b, v_yb), v_128)), 8);
        const v128_t ob = bcs_chan_i32x4(b, yv, v_sat, v_con, v_bright, v_128, v_0, v_255);
        const v128_t og = bcs_chan_i32x4(g, yv, v_sat, v_con, v_bright, v_128, v_0, v_255);
        const v128_t or_ = bcs_chan_i32x4(r, yv, v_sat, v_con, v_bright, v_128, v_0, v_255);
        back_store_v128(d_off + off, wasm_v128_or(wasm_v128_and(sv, v_amask),
            wasm_v128_or(ob, wasm_v128_or(wasm_i32x4_shl(og, 8), wasm_i32x4_shl(or_, 16)))));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, bcs_adjust_px_scalar(back_load_u32(s_off + off), bright, con_q8, sat_q8));
      }
      d_va += (uint64_t)(uint32_t)(px * 4);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t tile_brush_px_scalar(uint32_t dp, uint32_t pp, int32_t mode) {
  if (mode == 0) return pp;
  if (mode == 1) return dp ^ pp;
  const uint32_t ea = (pp >> 24) & 0xffu;
  const uint32_t ia = 255u - ea;
  volatile uint32_t ob = ((pp & 0xffu) * ea + (dp & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t og = (((pp >> 8) & 0xffu) * ea + ((dp >> 8) & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t or_ = (((pp >> 16) & 0xffu) * ea + ((dp >> 16) & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t oa = (255u * ea + ((dp >> 24) & 0xffu) * ia + 127u) / 255u;
  return ob | (og << 8) | (or_ << 16) | (oa << 24);
}

/* Win32 CreatePatternBrush + SetBrushOrgEx arbitrary tw*th (1..64) tiled bitmap brush:
 * mode 0=PATCOPY, 1=PATINVERT (dst^=pat), 2=SRC_OVER (tile alpha).
 * Pure 4-px v128 via replicated stack tile row trow[128], ZERO .rodata/extract/replace_lane. */
__attribute__((noinline))
static int32_t tile_brush_blt_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t tile_va, int32_t t_stride,
    int32_t w, int32_t h, int32_t tw, int32_t th,
    int32_t org_x, int32_t org_y, int32_t mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || tw <= 0 || tw > 64 || th <= 0 || th > 64 ||
      (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0 || (t_stride & 3) != 0 ||
      mode < 0 || mode > 2) return 2;
  const int32_t d_rb = w * 4;
  const int32_t t_rb = tw * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, tile_va, t_rb, th, t_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, d_rb, h, tile_va, t_stride, t_rb, th)) return 1;

  const v128_t v_255_16 = wasm_i16x8_splat(255);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  gva_span_cache_t d_sc, t_sc;
  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&t_sc, tile_va, t_rb, th, t_stride, bsc);

  int32_t rep = tw;
  while (rep < 4) rep += tw;
  uint32_t trow[128];
  int32_t cached_ty = -1;
  int32_t tx0 = ((0 - org_x) % tw + tw) % tw;
  if (tx0 >= rep) tx0 %= rep;

  for (int32_t y = 0; y < h; ++y) {
    const int32_t ty = ((y - org_y) % th + th) % th;
    if (ty != cached_ty) {
      uint64_t t_row_va = tile_va + (uint64_t)((int64_t)ty * (int64_t)t_stride);
      int32_t tx_load = 0;
      while (tx_load < tw) {
        uint64_t t_off = 0;
        const int32_t nt = gva_sc_read(&t_sc, t_row_va, (tw - tx_load) * 4, &t_off);
        if (nt < 0) return nt;
        const int32_t tpx = nt >> 2;
        if (tpx <= 0) return 1;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t i = 0; i < tpx; ++i) {
          trow[tx_load + i] = back_load_u32(t_off + (uint64_t)(i * 4));
        }
        t_row_va += (uint64_t)(uint32_t)(tpx * 4);
        tx_load += tpx;
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t i = tw; i < rep * 2; ++i) {
        trow[i] = trow[i - tw];
      }
      cached_ty = ty;
    }

    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t tx = tx0;
    int32_t rem = w;
    while (rem > 0) {
      uint64_t d_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, rem * 4, &d_off);
      if (nd < 0) return nd;
      const int32_t px = nd >> 2;
      if (px <= 0) return 1;
      int32_t k = 0;
      for (; k + 4 <= px; k += 4) {
        const uint64_t off = (uint64_t)(k * 4);
        const v128_t pv = wasm_v128_load(&trow[tx]);
        if (mode == 0) {
          back_store_v128(d_off + off, pv);
        } else if (mode == 1) {
          back_store_v128(d_off + off, wasm_v128_xor(back_load_v128(d_off + off), pv));
        } else {
          const v128_t dv = back_load_v128(d_off + off);
          const v128_t ea = wasm_u16x8_extend_low_u8x16(wasm_i8x16_shuffle(pv, pv, 3,7,11,15, 3,7,11,15, 3,7,11,15, 3,7,11,15));
          const v128_t a01 = wasm_i8x16_shuffle(ea, ea, 0,1,0,1,0,1,0,1, 2,3,2,3,2,3,2,3);
          const v128_t a23 = wasm_i8x16_shuffle(ea, ea, 4,5,4,5,4,5,4,5, 6,7,6,7,6,7,6,7);
          const v128_t pv_op = wasm_v128_or(pv, v_amask);
          const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(pv_op), a01),
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), wasm_i16x8_sub(v_255_16, a01))));
          const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(pv_op), a23),
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), wasm_i16x8_sub(v_255_16, a23))));
          back_store_v128(d_off + off, wasm_u8x16_narrow_i16x8(r01, r23));
        }
        tx += 4;
        if (tx >= rep) tx -= rep;
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, tile_brush_px_scalar(back_load_u32(d_off + off), trow[tx], mode));
        tx += 1;
        if (tx >= rep) tx = 0;
      }
      d_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t vignette_px_scalar(
    uint32_t p, int32_t dx, uint64_t dy_t, uint32_t rxi,
    int32_t r0_sq, int32_t r1_sq, int32_t span, uint32_t inv_span_q16,
    int32_t tb, int32_t tg, int32_t tr) {
  const int64_t dx64 = (int64_t)dx;
  const uint64_t d2 = ((uint64_t)(dx64 * dx64) * (uint64_t)rxi + dy_t) >> 16;
  const int32_t num = (d2 <= (uint64_t)r0_sq) ? 0 : (d2 >= (uint64_t)r1_sq ? span : (int32_t)(d2 - (uint64_t)r0_sq));
  int32_t t_q8 = (int32_t)(((uint64_t)num * (uint64_t)inv_span_q16 + 32768u) >> 16);
  if (t_q8 > 256) t_q8 = 256;
  const int32_t b = (int32_t)(p & 0xffu);
  const int32_t g = (int32_t)((p >> 8) & 0xffu);
  const int32_t r = (int32_t)((p >> 16) & 0xffu);
  volatile int32_t ob = b + (((tb - b) * t_q8) >> 8);
  volatile int32_t og = g + (((tg - g) * t_q8) >> 8);
  volatile int32_t or_ = r + (((tr - r) * t_q8) >> 8);
  if (ob < 0) ob = 0; else if (ob > 255) ob = 255;
  if (og < 0) og = 0; else if (og > 255) og = 255;
  if (or_ < 0) or_ = 0; else if (or_ > 255) or_ = 255;
  return (p & 0xff000000u) | (uint32_t)ob | ((uint32_t)og << 8) | ((uint32_t)or_ << 16);
}

/* Direct2D CLSID_D2D1Vignette / game post-process elliptical radial vignette:
 * Linear ramp from r0_sq..r1_sq blending RGB toward tint_bgr, preserves alpha.
 * Pure 4-px v128 u64x2.extmul SIMD, alias-safe in-place, ZERO .rodata/extract/replace_lane. */
__attribute__((noinline))
static int32_t vignette_radial_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, uint32_t tint_bgr,
    int32_t cx, int32_t cy, int32_t r0_sq, int32_t r1_sq,
    int32_t rx_inv_q16, int32_t ry_inv_q16,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || w > 8192 || h > 8192 ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      cx < -8192 || cx > 8192 || cy < -8192 || cy > 8192 ||
      r0_sq < 0 || r0_sq >= r1_sq || r1_sq > 0x01000000 ||
      rx_inv_q16 <= 0 || rx_inv_q16 > 65536 ||
      ry_inv_q16 <= 0 || ry_inv_q16 > 65536) return 2;
  const int32_t rb = w * 4;
  const int32_t same = (dst_va == src_va && d_stride == s_stride);
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  if (!same) {
    prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
    if (prc < 0) return prc;
    if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;
  }

  const int32_t span = r1_sq - r0_sq;
  const uint32_t inv_span_q16 = (256u * 65536u + (uint32_t)(span >> 1)) / (uint32_t)span;
  const uint32_t rxi = (uint32_t)rx_inv_q16;
  const uint32_t ryi = (uint32_t)ry_inv_q16;
  const int32_t tb = (int32_t)(tint_bgr & 0xffu);
  const int32_t tg = (int32_t)((tint_bgr >> 8) & 0xffu);
  const int32_t tr = (int32_t)((tint_bgr >> 16) & 0xffu);

  const v128_t v_0 = wasm_i32x4_splat(0);
  const v128_t v_4 = wasm_i32x4_splat(4);
  const v128_t v_255 = wasm_i32x4_splat(255);
  const v128_t v_256 = wasm_i32x4_splat(256);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const v128_t v_0123 = wasm_i32x4_make(0, 1, 2, 3);
  const v128_t v_r0 = wasm_i32x4_splat(r0_sq);
  const v128_t v_span = wasm_i32x4_splat(span);
  const v128_t v_rxi = wasm_i32x4_splat((int32_t)rxi);
  const v128_t v_ispan = wasm_i32x4_splat((int32_t)inv_span_q16);
  const v128_t v_32768 = wasm_i64x2_splat(32768);
  const v128_t v_tb = wasm_i32x4_splat(tb);
  const v128_t v_tg = wasm_i32x4_splat(tg);
  const v128_t v_tr = wasm_i32x4_splat(tr);

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    const int64_t dy64 = (int64_t)y - (int64_t)cy;
    const uint64_t dy_t = (uint64_t)(dy64 * dy64) * (uint64_t)ryi;
    const v128_t v_dyt = wasm_i64x2_splat((int64_t)dy_t);
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t x = 0;
    int32_t rem = w;
    while (rem > 0) {
      uint64_t d_off = 0, s_off = 0;
      int32_t n = 0;
      if (same) {
        n = gva_sc_write(&d_sc, d_va, rem * 4, &d_off);
        s_off = d_off;
      } else {
        uint64_t aoffs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem * 4, aoffs);
        d_off = aoffs[0]; s_off = aoffs[1];
      }
      if (n < 0) return n;
      const int32_t px = n >> 2;
      if (px <= 0) return 1;
      int32_t k = 0;
      v128_t v_dx = wasm_i32x4_add(wasm_i32x4_splat(x - cx), v_0123);
      for (; k + 4 <= px; k += 4) {
        const uint64_t off = (uint64_t)(k * 4);
        const v128_t dx2 = wasm_i32x4_mul(v_dx, v_dx);
        const v128_t d2_lo = wasm_u64x2_shr(wasm_i64x2_add(wasm_u64x2_extmul_low_u32x4(dx2, v_rxi), v_dyt), 16);
        const v128_t d2_hi = wasm_u64x2_shr(wasm_i64x2_add(wasm_u64x2_extmul_high_u32x4(dx2, v_rxi), v_dyt), 16);
        const v128_t d2 = wasm_i32x4_shuffle(d2_lo, d2_hi, 0, 2, 4, 6);
        const v128_t num = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_sub(d2, v_r0), v_0), v_span);
        const v128_t t_lo = wasm_u64x2_shr(wasm_i64x2_add(wasm_u64x2_extmul_low_u32x4(num, v_ispan), v_32768), 16);
        const v128_t t_hi = wasm_u64x2_shr(wasm_i64x2_add(wasm_u64x2_extmul_high_u32x4(num, v_ispan), v_32768), 16);
        const v128_t tq8 = wasm_i32x4_min(wasm_i32x4_shuffle(t_lo, t_hi, 0, 2, 4, 6), v_256);
        const v128_t sv = back_load_v128(s_off + off);
        const v128_t b = wasm_v128_and(sv, v_255);
        const v128_t g = wasm_v128_and(wasm_u32x4_shr(sv, 8), v_255);
        const v128_t r = wasm_v128_and(wasm_u32x4_shr(sv, 16), v_255);
        const v128_t ob = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(b, wasm_i32x4_shr(wasm_i32x4_mul(wasm_i32x4_sub(v_tb, b), tq8), 8)), v_0), v_255);
        const v128_t og = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(g, wasm_i32x4_shr(wasm_i32x4_mul(wasm_i32x4_sub(v_tg, g), tq8), 8)), v_0), v_255);
        const v128_t or_ = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(r, wasm_i32x4_shr(wasm_i32x4_mul(wasm_i32x4_sub(v_tr, r), tq8), 8)), v_0), v_255);
        back_store_v128(d_off + off, wasm_v128_or(wasm_v128_and(sv, v_amask),
            wasm_v128_or(ob, wasm_v128_or(wasm_i32x4_shl(og, 8), wasm_i32x4_shl(or_, 16)))));
        v_dx = wasm_i32x4_add(v_dx, v_4);
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, vignette_px_scalar(
            back_load_u32(s_off + off), x + k - cx, dy_t, rxi, r0_sq, r1_sq, span, inv_span_q16, tb, tg, tr));
      }
      x += px;
      d_va += (uint64_t)(uint32_t)(px * 4);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t rgb_curves_px_scalar(
    uint32_t p, const uint8_t *lut_b, const uint8_t *lut_g, const uint8_t *lut_r, int32_t strength) {
  const int32_t b = (int32_t)(p & 0xffu);
  const int32_t g = (int32_t)((p >> 8) & 0xffu);
  const int32_t r = (int32_t)((p >> 16) & 0xffu);
  const int32_t lb = (int32_t)lut_b[b];
  const int32_t lg = (int32_t)lut_g[g];
  const int32_t lr = (int32_t)lut_r[r];
  volatile uint32_t ob = (uint32_t)(b + (((lb - b) * strength) >> 8));
  volatile uint32_t og = (uint32_t)(g + (((lg - g) * strength) >> 8));
  volatile uint32_t or_ = (uint32_t)(r + (((lr - r) * strength) >> 8));
  return (p & 0xff000000u) | ob | (og << 8) | (or_ << 16);
}

/* Direct2D CLSID_D2D1TableTransfer / Photoshop 3x256B BGR Curves LUT (aux_va=768B)
 * with Q8 curve strength blend (0..256), preserves alpha, alias-safe in-place,
 * straddle-safe LUT staging, ZERO .rodata/extract/replace_lane. */
__attribute__((noinline))
static int32_t rgb_curves_3lut_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    uint64_t lut_va,
    int32_t w, int32_t h, int32_t strength_q8,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      strength_q8 < 0 || strength_q8 > 256) return 2;
  const int32_t rb = w * 4;
  const int32_t same = (dst_va == src_va && d_stride == s_stride);
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  if (!same) {
    prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
    if (prc < 0) return prc;
    if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;
  }
  prc = gva_preflight_read_span(lut_va, UINT64_C(768));
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, lut_va, 768, 768, 1)) return 1;

  _Alignas(16) uint8_t lut_bgr[768];
  {
    gva_span_cache_t l_sc;
    gva_sc_init_bsc(&l_sc, lut_va, 768, 1, 768, bsc);
    uint64_t cur_va = lut_va;
    int32_t rem = 768;
    int32_t dst_i = 0;
    while (rem > 0) {
      uint64_t l_off = 0;
      const int32_t n = gva_sc_read(&l_sc, cur_va, rem, &l_off);
      if (n <= 0) return n < 0 ? n : 1;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t i = 0; i < n; ++i) {
        lut_bgr[dst_i + i] = (uint8_t)back_load_u8(l_off + (uint64_t)i);
      }
      dst_i += n;
      cur_va += (uint64_t)(uint32_t)n;
      rem -= n;
    }
  }
  const uint8_t *lut_b = lut_bgr;
  const uint8_t *lut_g = lut_bgr + 256;
  const uint8_t *lut_r = lut_bgr + 512;

  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 4, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = row_px;
    while (rem > 0) {
      uint64_t d_off = 0, s_off = 0;
      int32_t n = 0;
      if (same) {
        n = gva_sc_write(&d_sc, d_va, rem * 4, &d_off);
        s_off = d_off;
      } else {
        uint64_t aoffs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem * 4, aoffs);
        d_off = aoffs[0]; s_off = aoffs[1];
      }
      if (n < 0) return n;
      const int32_t px = n >> 2;
      if (px <= 0) return 1;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, rgb_curves_px_scalar(back_load_u32(s_off + off), lut_b, lut_g, lut_r, strength_q8));
      }
      d_va += (uint64_t)(uint32_t)(px * 4);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t mbh_emit_px_scalar(
    uint32_t sum_b, uint32_t sum_g, uint32_t sum_r, uint32_t center_a, uint32_t recip_q16) {
  volatile uint32_t ob = (sum_b * recip_q16 + 32768u) >> 16;
  volatile uint32_t og = (sum_g * recip_q16 + 32768u) >> 16;
  volatile uint32_t or_ = (sum_r * recip_q16 + 32768u) >> 16;
  if (ob > 255u) ob = 255u;
  if (og > 255u) og = 255u;
  if (or_ > 255u) or_ = 255u;
  return (center_a & 0xff000000u) | ob | (og << 8) | (or_ << 16);
}

static inline uint32_t mbh_read_px(
    gva_span_cache_t *s_sc, uint64_t s_row_va, int32_t w,
    int32_t *cur_lo, int32_t *cur_hi, uint64_t *cur_off, int32_t idx) {
  if (idx >= w) idx = w - 1;
  else if (idx < 0) idx = 0;
  if (idx < *cur_lo || idx >= *cur_hi) {
    uint64_t off = 0;
    const int32_t n = gva_sc_read(s_sc, s_row_va + (uint64_t)(idx * 4), (w - idx) * 4, &off);
    if (n < 4) return 0u;
    *cur_lo = idx;
    *cur_hi = idx + (n >> 2);
    *cur_off = off;
  }
  return back_load_u32(*cur_off + (uint64_t)((idx - *cur_lo) * 4));
}

/* Direct2D CLSID_D2D1DirectionalBlur variable-radius (r=1..8) horizontal motion blur:
 * O(1)/px sliding-window running sum across clamped row edges + exact Q16 reciprocal,
 * preserves center pixel alpha, ZERO .rodata/extract/replace_lane. */
__attribute__((noinline))
static int32_t motion_blur_horiz_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t radius,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      radius < 1 || radius > 8) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;

  const uint32_t k_win = (uint32_t)(radius * 2 + 1);
  const uint32_t recip_q16 = (65536u + (k_win >> 1)) / k_win;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  uint32_t win[32];
  for (int32_t y = 0; y < h; ++y) {
    const uint64_t d_row = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t s_row = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t s_lo = 0, s_hi = 0;
    uint64_t s_off = 0;
    const uint32_t p_first = mbh_read_px(&s_sc, s_row, w, &s_lo, &s_hi, &s_off, 0);
    uint32_t sum_b = 0u, sum_g = 0u, sum_r = 0u;
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t i = -radius; i <= radius; ++i) {
      const uint32_t p = (i <= 0) ? p_first : mbh_read_px(&s_sc, s_row, w, &s_lo, &s_hi, &s_off, i);
      win[i + radius] = p;
      sum_b += p & 0xffu;
      sum_g += (p >> 8) & 0xffu;
      sum_r += (p >> 16) & 0xffu;
    }
    int32_t head = 0;
    int32_t tail = radius * 2 + 1;
    int32_t x = 0;
    while (x < w) {
      uint64_t d_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_row + (uint64_t)(x * 4), (w - x) * 4, &d_off);
      if (nd < 0) return nd;
      const int32_t dpx = nd >> 2;
      if (dpx <= 0) return 1;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < dpx; ++k) {
        const uint32_t cp = win[(head + radius) & 31];
        back_store_u32(d_off + (uint64_t)(k * 4), mbh_emit_px_scalar(sum_b, sum_g, sum_r, cp, recip_q16));
        const uint32_t old_p = win[head];
        sum_b -= old_p & 0xffu;
        sum_g -= (old_p >> 8) & 0xffu;
        sum_r -= (old_p >> 16) & 0xffu;
        const int32_t next_x = x + k + radius + 1;
        const uint32_t new_p = mbh_read_px(&s_sc, s_row, w, &s_lo, &s_hi, &s_off, next_x);
        win[tail] = new_p;
        sum_b += new_p & 0xffu;
        sum_g += (new_p >> 8) & 0xffu;
        sum_r += (new_p >> 16) & 0xffu;
        head = (head + 1) & 31;
        tail = (tail + 1) & 31;
      }
      x += dpx;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t checker_over_px_scalar(uint32_t sp, uint32_t bg) {
  const uint32_t ea = (sp >> 24) & 0xffu;
  const uint32_t ia = 255u - ea;
  volatile uint32_t ob = ((sp & 0xffu) * ea + (bg & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t og = (((sp >> 8) & 0xffu) * ea + ((bg >> 8) & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t or_ = (((sp >> 16) & 0xffu) * ea + ((bg >> 16) & 0xffu) * ia + 127u) / 255u;
  volatile uint32_t oa = (255u * ea + ((bg >> 24) & 0xffu) * ia + 127u) / 255u;
  return ob | (og << 8) | (or_ << 16) | (oa << 24);
}

/* Transparency checkerboard backdrop + SRC_OVER composite (cell_shift 2..5 -> 4..32 px tiles):
 * Pure 4-px v128 bitselect + div255_round_u16x8, alias-safe in-place, ZERO .rodata/extract/replace_lane. */
__attribute__((noinline))
static int32_t checker_backdrop_over_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    uint32_t color_a, uint32_t color_b, int32_t cell_shift,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      cell_shift < 2 || cell_shift > 5) return 2;
  const int32_t rb = w * 4;
  const int32_t same = (dst_va == src_va && d_stride == s_stride);
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  if (!same) {
    prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
    if (prc < 0) return prc;
    if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;
  }

  const v128_t v_0 = wasm_i32x4_splat(0);
  const v128_t v_1 = wasm_i32x4_splat(1);
  const v128_t v_0123 = wasm_i32x4_make(0, 1, 2, 3);
  const v128_t v_255_16 = wasm_i16x8_splat(255);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const v128_t v_ca = wasm_i32x4_splat((int32_t)color_a);
  const v128_t v_cb = wasm_i32x4_splat((int32_t)color_b);
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    const int32_t y_sh = (y >> cell_shift) & 1;
    const v128_t v_ysh = wasm_i32x4_splat(y_sh);
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t x = 0;
    int32_t rem = w;
    while (rem > 0) {
      uint64_t d_off = 0, s_off = 0;
      int32_t n = 0;
      if (same) {
        n = gva_sc_write(&d_sc, d_va, rem * 4, &d_off);
        s_off = d_off;
      } else {
        uint64_t aoffs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem * 4, aoffs);
        d_off = aoffs[0]; s_off = aoffs[1];
      }
      if (n < 0) return n;
      const int32_t px = n >> 2;
      if (px <= 0) return 1;
      int32_t k = 0;
      for (; k + 4 <= px; k += 4) {
        const uint64_t off = (uint64_t)(k * 4);
        const v128_t vx = wasm_i32x4_add(wasm_i32x4_splat(x + k), v_0123);
        const v128_t par = wasm_v128_and(wasm_v128_xor(wasm_u32x4_shr(vx, cell_shift), v_ysh), v_1);
        const v128_t bg = wasm_v128_bitselect(v_cb, v_ca, wasm_i32x4_ne(par, v_0));
        const v128_t sv = back_load_v128(s_off + off);
        const v128_t ea = wasm_u16x8_extend_low_u8x16(wasm_i8x16_shuffle(sv, sv, 3,7,11,15, 3,7,11,15, 3,7,11,15, 3,7,11,15));
        const v128_t a01 = wasm_i8x16_shuffle(ea, ea, 0,1,0,1,0,1,0,1, 2,3,2,3,2,3,2,3);
        const v128_t a23 = wasm_i8x16_shuffle(ea, ea, 4,5,4,5,4,5,4,5, 6,7,6,7,6,7,6,7);
        const v128_t sv_op = wasm_v128_or(sv, v_amask);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv_op), a01),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(bg), wasm_i16x8_sub(v_255_16, a01))));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv_op), a23),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(bg), wasm_i16x8_sub(v_255_16, a23))));
        back_store_v128(d_off + off, wasm_u8x16_narrow_i16x8(r01, r23));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        const uint32_t bg = ((((x + k) >> cell_shift) ^ y_sh) & 1) ? color_b : color_a;
        back_store_u32(d_off + off, checker_over_px_scalar(back_load_u32(s_off + off), bg));
      }
      x += px;
      d_va += (uint64_t)(uint32_t)(px * 4);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

static int32_t mbv_stage_row_sc(
    gva_span_cache_t *s_sc, uint32_t *dst_row, uint64_t row_va, int32_t x0, int32_t sw) {
  uint64_t cur_va = row_va + (uint64_t)(x0 * 4);
  uint8_t *out = (uint8_t *)dst_row;
  int32_t rem = sw * 4;
  while (rem > 0) {
    uint64_t s_off = 0;
    const int32_t n = gva_sc_read(s_sc, cur_va, rem, &s_off);
    if (n <= 0) return n < 0 ? n : 1;
    int32_t i = 0;
    for (; i + 16 <= n; i += 16) wasm_v128_store(out + i, back_load_v128(s_off + (uint64_t)i));
    #pragma clang loop vectorize(disable) unroll(disable)
    for (; i + 4 <= n; i += 4) *(uint32_t *)(out + i) = back_load_u32(s_off + (uint64_t)i);
    #pragma clang loop vectorize(disable) unroll(disable)
    for (; i < n; ++i) out[i] = (uint8_t)back_load_u8(s_off + (uint64_t)i);
    out += n;
    cur_va += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return 0;
}

/* Direct2D CLSID_D2D1DirectionalBlur variable-radius (r=1..8) vertical motion blur:
 * Pairs with op 86 for full separable O(1) directional blur.
 * Strip-buffered ring[17][256] reads every src row EXACTLY ONCE even on page-straddling
 * fragmented PFNs; pure 4-px v128 column accumulation + Q16 reciprocal, preserves alpha, ZERO .rodata. */
__attribute__((noinline))
static int32_t motion_blur_vert_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t radius,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      radius < 1 || radius > 8) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;

  const int32_t k_win = radius * 2 + 1;
  const uint32_t recip_q16 = (65536u + ((uint32_t)k_win >> 1)) / (uint32_t)k_win;
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const v128_t v_recip = wasm_i32x4_splat((int32_t)recip_q16);
  const v128_t v_32768 = wasm_i32x4_splat(32768);
  const v128_t v_0 = wasm_i32x4_splat(0);

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  enum { MBV_STRIP = 256 };
  _Alignas(16) uint32_t ring[17][MBV_STRIP];
  _Alignas(16) uint32_t out_row[MBV_STRIP];

  for (int32_t x0 = 0; x0 < w; x0 += MBV_STRIP) {
    const int32_t sw = (w - x0) < MBV_STRIP ? (w - x0) : MBV_STRIP;
    const int32_t pre_end = (radius < h) ? radius : (h - 1);
    for (int32_t py = 0; py <= pre_end; ++py) {
      const int32_t rc = mbv_stage_row_sc(&s_sc, ring[py % k_win],
          src_va + (uint64_t)((int64_t)py * (int64_t)s_stride), x0, sw);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      if (y > 0 && y + radius < h) {
        const int32_t sy = y + radius;
        const int32_t rc = mbv_stage_row_sc(&s_sc, ring[sy % k_win],
            src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride), x0, sw);
        if (rc != 0) return rc;
      }
      uint32_t *rptrs[17];
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t dy = -radius; dy <= radius; ++dy) {
        int32_t sy = y + dy;
        if (sy < 0) sy = 0;
        else if (sy >= h) sy = h - 1;
        rptrs[dy + radius] = ring[sy % k_win];
      }
      int32_t x = 0;
      for (; x + 4 <= sw; x += 4) {
        v128_t sb = v_0, sg = v_0, sr = v_0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t i = 0; i < k_win; ++i) {
          const v128_t p = wasm_v128_load(&rptrs[i][x]);
          sb = wasm_i32x4_add(sb, wasm_v128_and(p, v_ff));
          sg = wasm_i32x4_add(sg, wasm_v128_and(wasm_u32x4_shr(p, 8), v_ff));
          sr = wasm_i32x4_add(sr, wasm_v128_and(wasm_u32x4_shr(p, 16), v_ff));
        }
        const v128_t ob = wasm_u32x4_min(wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(sb, v_recip), v_32768), 16), v_ff);
        const v128_t og = wasm_u32x4_min(wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(sg, v_recip), v_32768), 16), v_ff);
        const v128_t or_ = wasm_u32x4_min(wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(sr, v_recip), v_32768), 16), v_ff);
        const v128_t cp = wasm_v128_load(&rptrs[radius][x]);
        wasm_v128_store(&out_row[x], wasm_v128_or(wasm_v128_and(cp, v_amask),
            wasm_v128_or(ob, wasm_v128_or(wasm_i32x4_shl(og, 8), wasm_i32x4_shl(or_, 16)))));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; x < sw; ++x) {
        uint32_t sb = 0u, sg = 0u, sr = 0u;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t i = 0; i < k_win; ++i) {
          const uint32_t p = rptrs[i][x];
          sb += p & 0xffu;
          sg += (p >> 8) & 0xffu;
          sr += (p >> 16) & 0xffu;
        }
        out_row[x] = mbh_emit_px_scalar(sb, sg, sr, rptrs[radius][x], recip_q16);
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return n < 0 ? n : 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t lgrad_ang_px_scalar(uint32_t c0, uint32_t c1, int32_t t) {
  if (t < 0) t = 0;
  else if (t > 65535) t = 65535;
  const int32_t b0 = (int32_t)(c0 & 0xffu), g0 = (int32_t)((c0 >> 8) & 0xffu), r0 = (int32_t)((c0 >> 16) & 0xffu), a0 = (int32_t)((c0 >> 24) & 0xffu);
  volatile int32_t ob = b0 + ((((int32_t)(c1 & 0xffu) - b0) * t + 32768) >> 16);
  volatile int32_t og = g0 + ((((int32_t)((c1 >> 8) & 0xffu) - g0) * t + 32768) >> 16);
  volatile int32_t or_ = r0 + ((((int32_t)((c1 >> 16) & 0xffu) - r0) * t + 32768) >> 16);
  volatile int32_t oa = a0 + ((((int32_t)((c1 >> 24) & 0xffu) - a0) * t + 32768) >> 16);
  if (ob < 0) ob = 0; else if (ob > 255) ob = 255;
  if (og < 0) og = 0; else if (og > 255) og = 255;
  if (or_ < 0) or_ = 0; else if (or_ > 255) or_ = 255;
  if (oa < 0) oa = 0; else if (oa > 255) oa = 255;
  return (uint32_t)ob | ((uint32_t)og << 8) | ((uint32_t)or_ << 16) | ((uint32_t)oa << 24);
}

/* Direct2D ID2D1LinearGradientBrush / GDI+ arbitrary-angle 2-stop Q16 linear gradient:
 * Projects (x, y) via t0 + x*dt_dx + y*dt_dy (clamped [0, 65535]), interpolates all 4 channels
 * in pure 4-px v128 i32x4 SIMD, ZERO .rodata/extract/replace_lane. */
__attribute__((noinline))
static int32_t linear_gradient_angle_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, uint32_t c0, uint32_t c1,
    int32_t t0_q16, int32_t dt_dx_q16, int32_t dt_dy_q16,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || w > 8192 || h > 8192 || (d_stride & 3) != 0 ||
      t0_q16 < -0x10000000 || t0_q16 > 0x10000000 ||
      dt_dx_q16 < -65536 || dt_dx_q16 > 65536 ||
      dt_dy_q16 < -65536 || dt_dy_q16 > 65536) return 2;
  const int32_t rb = w * 4;
  const int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;

  const int32_t b0 = (int32_t)(c0 & 0xffu), g0 = (int32_t)((c0 >> 8) & 0xffu), r0 = (int32_t)((c0 >> 16) & 0xffu), a0 = (int32_t)((c0 >> 24) & 0xffu);
  const v128_t v_0 = wasm_i32x4_splat(0);
  const v128_t v_255 = wasm_i32x4_splat(255);
  const v128_t v_32768 = wasm_i32x4_splat(32768);
  const v128_t v_65535 = wasm_i32x4_splat(65535);
  const v128_t v_0123 = wasm_i32x4_make(0, 1, 2, 3);
  const v128_t v_dx = wasm_i32x4_splat(dt_dx_q16);
  const v128_t v_dx4 = wasm_i32x4_splat(dt_dx_q16 * 4);
  const v128_t v_b0 = wasm_i32x4_splat(b0), v_db = wasm_i32x4_splat((int32_t)(c1 & 0xffu) - b0);
  const v128_t v_g0 = wasm_i32x4_splat(g0), v_dg = wasm_i32x4_splat((int32_t)((c1 >> 8) & 0xffu) - g0);
  const v128_t v_r0 = wasm_i32x4_splat(r0), v_dr = wasm_i32x4_splat((int32_t)((c1 >> 16) & 0xffu) - r0);
  const v128_t v_a0 = wasm_i32x4_splat(a0), v_da = wasm_i32x4_splat((int32_t)((c1 >> 24) & 0xffu) - a0);

  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  for (int32_t y = 0; y < h; ++y) {
    const int32_t t_row = t0_q16 + y * dt_dy_q16;
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t x = 0;
    int32_t rem = w;
    while (rem > 0) {
      uint64_t d_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, rem * 4, &d_off);
      if (nd < 0) return nd;
      const int32_t px = nd >> 2;
      if (px <= 0) return 1;
      int32_t k = 0;
      v128_t vt = wasm_i32x4_add(wasm_i32x4_splat(t_row + x * dt_dx_q16), wasm_i32x4_mul(v_0123, v_dx));
      for (; k + 4 <= px; k += 4) {
        const v128_t tc = wasm_i32x4_min(wasm_i32x4_max(vt, v_0), v_65535);
        const v128_t ob = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(v_b0, wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(v_db, tc), v_32768), 16)), v_0), v_255);
        const v128_t og = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(v_g0, wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(v_dg, tc), v_32768), 16)), v_0), v_255);
        const v128_t or_ = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(v_r0, wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(v_dr, tc), v_32768), 16)), v_0), v_255);
        const v128_t oa = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_add(v_a0, wasm_i32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(v_da, tc), v_32768), 16)), v_0), v_255);
        back_store_v128(d_off + (uint64_t)(k * 4), wasm_v128_or(wasm_v128_or(ob, wasm_i32x4_shl(og, 8)),
            wasm_v128_or(wasm_i32x4_shl(or_, 16), wasm_i32x4_shl(oa, 24))));
        vt = wasm_i32x4_add(vt, v_dx4);
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        back_store_u32(d_off + (uint64_t)(k * 4), lgrad_ang_px_scalar(c0, c1, t_row + (x + k) * dt_dx_q16));
      }
      x += px;
      d_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

/* Direct2D / image-editor 3x3 directional emboss/relief filter (mode 0=RGB, 1=BT.601 luma):
 * Reuses blur_stage_row_sc 3-row rolling ring & sobel_luma_4px, pure 4-px v128 i32x4.extmul,
 * preserves alpha, ZERO .rodata/extract/replace_lane. */
__attribute__((noinline))
static int32_t emboss_relief_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t mode, int32_t strength_q8,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      (mode != 0 && mode != 1) || strength_q8 < 0 || strength_q8 > 1024) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  enum { EM_STRIP = 256, EM_CAP = 264 };
  _Alignas(16) uint32_t ring[3][EM_CAP];
  _Alignas(16) uint32_t out_row[EM_CAP];
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_kr = wasm_i32x4_splat(77);
  const v128_t v_kg = wasm_i32x4_splat(150);
  const v128_t v_kb = wasm_i32x4_splat(29);
  const v128_t v_128 = wasm_i32x4_splat(128);
  const v128_t v_128_16 = wasm_i16x8_splat(128);
  const v128_t v_str_16 = wasm_i16x8_splat((int16_t)strength_q8);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);

  for (int32_t x0 = 0; x0 < w; x0 += EM_STRIP) {
    const int32_t sw = (w - x0) < EM_STRIP ? (w - x0) : EM_STRIP;
    const int32_t pre_h = h < 2 ? h : 2;
    for (int32_t py = 0; py < pre_h; ++py) {
      const int32_t rc = blur_stage_row_sc(&s_sc, ring[py],
          src_va + (uint64_t)((int64_t)py * (int64_t)s_stride), w, x0, sw);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      const uint32_t *rt = ring[(y > 0 ? y - 1 : 0) % 3];
      const uint32_t *rm = ring[y % 3];
      const uint32_t *rb_ = ring[(y + 1 < h ? y + 1 : h - 1) % 3];
      for (int32_t x = 0; x < sw; x += 4) {
        v128_t ptl = wasm_v128_load(&rt[x]);
        v128_t pbr = wasm_v128_load(&rb_[x + 2]);
        if (mode) {
          ptl = sobel_luma_4px(ptl, v_ff, v_kr, v_kg, v_kb, v_128);
          pbr = sobel_luma_4px(pbr, v_ff, v_kr, v_kg, v_kb, v_128);
        }
        const v128_t d0 = wasm_i16x8_sub(wasm_u16x8_extend_low_u8x16(pbr), wasm_u16x8_extend_low_u8x16(ptl));
        const v128_t d1 = wasm_i16x8_sub(wasm_u16x8_extend_high_u8x16(pbr), wasm_u16x8_extend_high_u8x16(ptl));
        const v128_t s0 = wasm_i16x8_add(v_128_16, wasm_i16x8_narrow_i32x4(
            wasm_i32x4_shr(wasm_i32x4_extmul_low_i16x8(d0, v_str_16), 8),
            wasm_i32x4_shr(wasm_i32x4_extmul_high_i16x8(d0, v_str_16), 8)));
        const v128_t s1 = wasm_i16x8_add(v_128_16, wasm_i16x8_narrow_i32x4(
            wasm_i32x4_shr(wasm_i32x4_extmul_low_i16x8(d1, v_str_16), 8),
            wasm_i32x4_shr(wasm_i32x4_extmul_high_i16x8(d1, v_str_16), 8)));
        const v128_t em = wasm_u8x16_narrow_i16x8(s0, s1);
        wasm_v128_store(&out_row[x], wasm_v128_bitselect(wasm_v128_load(&rm[x + 1]), em, v_amask));
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return n < 0 ? n : 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      if (y + 2 < h) {
        const int32_t rc = blur_stage_row_sc(&s_sc, ring[(y + 2) % 3],
            src_va + (uint64_t)((int64_t)(y + 2) * (int64_t)s_stride), w, x0, sw);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t posterize_thresh_px_scalar(uint32_t p, int32_t mode, uint32_t param, uint32_t step_q16) {
  if (mode == 0) {
    volatile uint32_t ob = (((p & 0xffu) * param) >> 8) * step_q16;
    volatile uint32_t og = ((((p >> 8) & 0xffu) * param) >> 8) * step_q16;
    volatile uint32_t or_ = ((((p >> 16) & 0xffu) * param) >> 8) * step_q16;
    ob = (ob + 32768u) >> 16; if (ob > 255u) ob = 255u;
    og = (og + 32768u) >> 16; if (og > 255u) og = 255u;
    or_ = (or_ + 32768u) >> 16; if (or_ > 255u) or_ = 255u;
    return (p & 0xff000000u) | ob | (og << 8) | (or_ << 16);
  }
  const uint32_t yv = (77u * ((p >> 16) & 0xffu) + 150u * ((p >> 8) & 0xffu) + 29u * (p & 0xffu) + 128u) >> 8;
  return (p & 0xff000000u) | (yv >= param ? 0x00ffffffu : 0x00000000u);
}

/* Direct2D CLSID_D2D1Posterize (mode=0, levels=2..16) & Binary Threshold (mode=1, thresh=0..255):
 * Pure 4-px v128 SIMD, preserves alpha, alias-safe in-place, ZERO .rodata/extract/replace_lane. */
__attribute__((noinline))
static int32_t posterize_threshold_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t mode, int32_t param,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      (mode != 0 && mode != 1) ||
      (mode == 0 && (param < 2 || param > 16)) ||
      (mode == 1 && (param < 0 || param > 255))) return 2;
  const int32_t rb = w * 4;
  const int32_t same = (dst_va == src_va && d_stride == s_stride);
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  if (!same) {
    prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
    if (prc < 0) return prc;
    if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;
  }

  const uint32_t uparam = (uint32_t)param;
  const uint32_t step_q16 = mode == 0 ? ((255u * 65536u + ((uparam - 1u) >> 1)) / (uparam - 1u)) : 0u;
  const v128_t v_ff = wasm_i32x4_splat(255);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const v128_t v_wrgb = wasm_i32x4_splat(0x00ffffff);
  const v128_t v_par = wasm_i32x4_splat(param);
  const v128_t v_step = wasm_i32x4_splat((int32_t)step_q16);
  const v128_t v_32768 = wasm_i32x4_splat(32768);
  const v128_t v_kr = wasm_i32x4_splat(77), v_kg = wasm_i32x4_splat(150), v_kb = wasm_i32x4_splat(29), v_128 = wasm_i32x4_splat(128);

  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 4, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = row_px;
    while (rem > 0) {
      uint64_t d_off = 0, s_off = 0;
      int32_t n = 0;
      if (same) {
        n = gva_sc_write(&d_sc, d_va, rem * 4, &d_off);
        s_off = d_off;
      } else {
        uint64_t aoffs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem * 4, aoffs);
        d_off = aoffs[0]; s_off = aoffs[1];
      }
      if (n < 0) return n;
      const int32_t px = n >> 2;
      if (px <= 0) return 1;
      int32_t k = 0;
      for (; k + 4 <= px; k += 4) {
        const uint64_t off = (uint64_t)(k * 4);
        const v128_t sv = back_load_v128(s_off + off);
        const v128_t b = wasm_v128_and(sv, v_ff);
        const v128_t g = wasm_v128_and(wasm_u32x4_shr(sv, 8), v_ff);
        const v128_t r = wasm_v128_and(wasm_u32x4_shr(sv, 16), v_ff);
        if (mode == 0) {
          const v128_t bb = wasm_u32x4_min(wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(wasm_u32x4_shr(wasm_i32x4_mul(b, v_par), 8), v_step), v_32768), 16), v_ff);
          const v128_t gg = wasm_u32x4_min(wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(wasm_u32x4_shr(wasm_i32x4_mul(g, v_par), 8), v_step), v_32768), 16), v_ff);
          const v128_t rr = wasm_u32x4_min(wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_mul(wasm_u32x4_shr(wasm_i32x4_mul(r, v_par), 8), v_step), v_32768), 16), v_ff);
          back_store_v128(d_off + off, wasm_v128_or(wasm_v128_and(sv, v_amask),
              wasm_v128_or(bb, wasm_v128_or(wasm_i32x4_shl(gg, 8), wasm_i32x4_shl(rr, 16)))));
        } else {
          const v128_t yv = wasm_u32x4_shr(wasm_i32x4_add(wasm_i32x4_add(wasm_i32x4_mul(r, v_kr), wasm_i32x4_mul(g, v_kg)),
              wasm_i32x4_add(wasm_i32x4_mul(b, v_kb), v_128)), 8);
          const v128_t rgb = wasm_v128_and(wasm_u32x4_ge(yv, v_par), v_wrgb);
          back_store_v128(d_off + off, wasm_v128_or(wasm_v128_and(sv, v_amask), rgb));
        }
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, posterize_thresh_px_scalar(back_load_u32(s_off + off), mode, uparam, step_q16));
      }
      d_va += (uint64_t)(uint32_t)(px * 4);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

#define MED3X3_CAS(a, b) do { \
  const v128_t _mn = wasm_u8x16_min((a), (b)); \
  (b) = wasm_u8x16_max((a), (b)); \
  (a) = _mn; \
} while (0)

/* Direct2D / image-editor branchless 3x3 9-tap sorting-network median filter:
 * Reuses blur_stage_row_sc 3-row rolling ring, 19-CAS Bose-Nelson/Paeth network
 * in pure 4-px v128 u8x16.min/max SIMD, preserves alpha, ZERO .rodata/extract/replace_lane. */
__attribute__((noinline))
static int32_t median_3x3_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  enum { MD_STRIP = 256, MD_CAP = 264 };
  _Alignas(16) uint32_t ring[3][MD_CAP];
  _Alignas(16) uint32_t out_row[MD_CAP];
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);

  for (int32_t x0 = 0; x0 < w; x0 += MD_STRIP) {
    const int32_t sw = (w - x0) < MD_STRIP ? (w - x0) : MD_STRIP;
    const int32_t pre_h = h < 2 ? h : 2;
    for (int32_t py = 0; py < pre_h; ++py) {
      const int32_t rc = blur_stage_row_sc(&s_sc, ring[py],
          src_va + (uint64_t)((int64_t)py * (int64_t)s_stride), w, x0, sw);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      const uint32_t *rt = ring[(y > 0 ? y - 1 : 0) % 3];
      const uint32_t *rm = ring[y % 3];
      const uint32_t *rb_ = ring[(y + 1 < h ? y + 1 : h - 1) % 3];
      for (int32_t x = 0; x < sw; x += 4) {
        v128_t p0 = wasm_v128_load(&rt[x]);
        v128_t p1 = wasm_v128_load(&rt[x + 1]);
        v128_t p2 = wasm_v128_load(&rt[x + 2]);
        v128_t p3 = wasm_v128_load(&rm[x]);
        v128_t p4 = wasm_v128_load(&rm[x + 1]);
        v128_t p5 = wasm_v128_load(&rm[x + 2]);
        v128_t p6 = wasm_v128_load(&rb_[x]);
        v128_t p7 = wasm_v128_load(&rb_[x + 1]);
        v128_t p8 = wasm_v128_load(&rb_[x + 2]);
        const v128_t cp = p4;
        MED3X3_CAS(p1, p2); MED3X3_CAS(p4, p5); MED3X3_CAS(p7, p8);
        MED3X3_CAS(p0, p1); MED3X3_CAS(p3, p4); MED3X3_CAS(p6, p7);
        MED3X3_CAS(p1, p2); MED3X3_CAS(p4, p5); MED3X3_CAS(p7, p8);
        MED3X3_CAS(p0, p3); MED3X3_CAS(p5, p8); MED3X3_CAS(p4, p7);
        MED3X3_CAS(p3, p6); MED3X3_CAS(p1, p4); MED3X3_CAS(p2, p5);
        MED3X3_CAS(p4, p7); MED3X3_CAS(p4, p2); MED3X3_CAS(p6, p4);
        MED3X3_CAS(p4, p2);
        wasm_v128_store(&out_row[x], wasm_v128_bitselect(cp, p4, v_amask));
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return n < 0 ? n : 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      if (y + 2 < h) {
        const int32_t rc = blur_stage_row_sc(&s_sc, ring[(y + 2) % 3],
            src_va + (uint64_t)((int64_t)(y + 2) * (int64_t)s_stride), w, x0, sw);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}
#undef MED3X3_CAS

__attribute__((noinline))
static uint32_t ch_swiz_px_scalar(uint32_t p, int32_t s0, int32_t s1, int32_t s2, int32_t s3, uint32_t inv_mask) {
  const int32_t sel[4] = { s0, s1, s2, s3 };
  volatile uint32_t out = 0u;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t c = 0; c < 4; ++c) {
    uint32_t v = (sel[c] < 4) ? ((p >> (sel[c] * 8)) & 0xffu) : (sel[c] == 5 ? 0xffu : 0x00u);
    if ((inv_mask >> c) & 1u) v ^= 0xffu;
    out |= (v << (c * 8));
  }
  return out;
}

/* Universal 4-channel swizzle + const 0x00/0xff + per-channel bitwise invert:
 * sel[0..3] in 0..5 (0=B,1=G,2=R,3=A,4=0x00,5=0xff), inv_mask=bits 0..3.
 * Pure 4-px v128 i8x16.swizzle + v128.or + v128.xor, alias-safe in-place, ZERO .rodata. */
__attribute__((noinline))
static int32_t channel_swizzle_mask_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    int32_t s0, int32_t s1, int32_t s2, int32_t s3, uint32_t inv_mask,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      s0 < 0 || s0 > 5 || s1 < 0 || s1 > 5 ||
      s2 < 0 || s2 > 5 || s3 < 0 || s3 > 5 ||
      (inv_mask & ~0xfu) != 0u) return 2;
  const int32_t rb = w * 4;
  const int32_t same = (dst_va == src_va && d_stride == s_stride);
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  if (!same) {
    prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
    if (prc < 0) return prc;
    if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;
  }

  const int32_t sel[4] = { s0, s1, s2, s3 };
  uint32_t base_idx = 0u, or_mask = 0u, xor_mask = 0u;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t c = 0; c < 4; ++c) {
    const uint32_t idx_b = (sel[c] < 4) ? (uint32_t)sel[c] : 0x80u;
    base_idx |= (idx_b << (c * 8));
    if (sel[c] == 5) or_mask |= (0xffu << (c * 8));
    if ((inv_mask >> c) & 1u) xor_mask |= (0xffu << (c * 8));
  }
  const v128_t v_048c = wasm_i32x4_make(0x00000000, 0x04040404, 0x08080808, 0x0c0c0c0c);
  const v128_t v_idx = wasm_i32x4_add(wasm_i32x4_splat((int32_t)base_idx), v_048c);
  const v128_t v_or = wasm_i32x4_splat((int32_t)or_mask);
  const v128_t v_xor = wasm_i32x4_splat((int32_t)xor_mask);

  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)rb * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t row_px = is_contig ? (w * h) : w;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_px * 4, rows, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_px * 4, rows, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = row_px;
    while (rem > 0) {
      uint64_t d_off = 0, s_off = 0;
      int32_t n = 0;
      if (same) {
        n = gva_sc_write(&d_sc, d_va, rem * 4, &d_off);
        s_off = d_off;
      } else {
        uint64_t aoffs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem * 4, aoffs);
        d_off = aoffs[0]; s_off = aoffs[1];
      }
      if (n < 0) return n;
      const int32_t px = n >> 2;
      if (px <= 0) return 1;
      int32_t k = 0;
      for (; k + 4 <= px; k += 4) {
        const uint64_t off = (uint64_t)(k * 4);
        const v128_t sv = back_load_v128(s_off + off);
        back_store_v128(d_off + off, wasm_v128_xor(wasm_v128_or(wasm_i8x16_swizzle(sv, v_idx), v_or), v_xor));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, ch_swiz_px_scalar(back_load_u32(s_off + off), s0, s1, s2, s3, inv_mask));
      }
      d_va += (uint64_t)(uint32_t)(px * 4);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

static inline v128_t dither555_4px_i32x4(
    v128_t sv, v128_t vx, v128_t v_y, v128_t v_0, v128_t v_1, v128_t v_2,
    v128_t v_4, v128_t v_t_31, v128_t v_ff) {
  const v128_t xvy = wasm_v128_xor(vx, v_y);
  const v128_t b4 = wasm_v128_or(
      wasm_v128_or(wasm_i32x4_shl(wasm_v128_and(xvy, v_1), 3),
                   wasm_i32x4_shl(wasm_v128_and(v_y, v_1), 2)),
      wasm_v128_or(wasm_v128_and(xvy, v_2),
                   wasm_v128_and(wasm_u32x4_shr(v_y, 1), v_1)));
  const v128_t d = wasm_i32x4_sub(wasm_u32x4_shr(b4, 1), v_4);
  const v128_t b = wasm_v128_and(sv, v_ff);
  const v128_t g = wasm_v128_and(wasm_u32x4_shr(sv, 8), v_ff);
  const v128_t r = wasm_v128_and(wasm_u32x4_shr(sv, 16), v_ff);
  const v128_t b5 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(b, d), 3), v_0), v_t_31);
  const v128_t g5 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(g, d), 3), v_0), v_t_31);
  const v128_t r5 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(r, d), 3), v_0), v_t_31);
  return wasm_v128_or(b5, wasm_v128_or(wasm_i32x4_shl(g5, 5), wasm_i32x4_shl(r5, 10)));
}

__attribute__((noinline))
static uint16_t dither555_px_scalar(uint32_t p, int32_t x, int32_t y) {
  const int32_t xvy = x ^ y;
  const int32_t b4 = ((xvy & 1) << 3) | ((y & 1) << 2) | (xvy & 2) | ((y >> 1) & 1);
  const int32_t d = (b4 >> 1) - 4;
  volatile int32_t b5 = ((int32_t)(p & 0xffu) + d) >> 3;
  volatile int32_t g5 = ((int32_t)((p >> 8) & 0xffu) + d) >> 3;
  volatile int32_t r5 = ((int32_t)((p >> 16) & 0xffu) + d) >> 3;
  if (b5 < 0) b5 = 0; else if (b5 > 31) b5 = 31;
  if (g5 < 0) g5 = 0; else if (g5 > 31) g5 = 31;
  if (r5 < 0) r5 = 0; else if (r5 > 31) r5 = 31;
  return (uint16_t)(b5 | (g5 << 5) | (r5 << 10));
}

/* Wine dibdrv / legacy DirectDraw 32bpp BGRA -> 16bpp XRGB1555 w/ 4x4 ordered Bayer dither:
 * Zero-.rodata bit-interleaved Bayer in pure 8-px v128 SIMD, overlap reject, volatile scalar tail. */
__attribute__((noinline))
static int32_t dither4x4_32_to_555_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 1) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 2;
  const int32_t s_rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, d_rb, h, src_va, s_stride, s_rb, h)) return 1;

  const v128_t v_0 = wasm_i32x4_splat(0), v_1 = wasm_i32x4_splat(1), v_2 = wasm_i32x4_splat(2);
  const v128_t v_4 = wasm_i32x4_splat(4), v_8 = wasm_i32x4_splat(8);
  const v128_t v_31 = wasm_i32x4_splat(31), v_ff = wasm_i32x4_splat(255);
  const v128_t v_0123 = wasm_i32x4_make(0, 1, 2, 3);
  const v128_t v_4567 = wasm_i32x4_make(4, 5, 6, 7);

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, s_rb, h, s_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    const v128_t v_y = wasm_i32x4_splat(y);
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t x = 0;
    int32_t rem = w;
    while (rem > 0) {
      uint64_t d_off = 0, s_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, rem * 2, &d_off);
      if (nd < 0) return nd;
      const int32_t ns = gva_sc_read(&s_sc, s_va, rem * 4, &s_off);
      if (ns < 0) return ns;
      const int32_t px = (nd >> 1) < (ns >> 2) ? (nd >> 1) : (ns >> 2);
      if (px <= 0) return 1;
      int32_t k = 0;
      v128_t vx0 = wasm_i32x4_add(wasm_i32x4_splat(x), v_0123);
      v128_t vx1 = wasm_i32x4_add(wasm_i32x4_splat(x), v_4567);
      for (; k + 8 <= px; k += 8) {
        const v128_t p0 = dither555_4px_i32x4(back_load_v128(s_off + (uint64_t)(k * 4)), vx0, v_y, v_0, v_1, v_2, v_4, v_31, v_ff);
        const v128_t p1 = dither555_4px_i32x4(back_load_v128(s_off + (uint64_t)(k * 4 + 16)), vx1, v_y, v_0, v_1, v_2, v_4, v_31, v_ff);
        back_store_v128(d_off + (uint64_t)(k * 2), wasm_i16x8_narrow_i32x4(p0, p1));
        vx0 = wasm_i32x4_add(vx0, v_8);
        vx1 = wasm_i32x4_add(vx1, v_8);
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < px; ++k) {
        back_store_u16(d_off + (uint64_t)(k * 2), dither555_px_scalar(back_load_u32(s_off + (uint64_t)(k * 4)), x + k, y));
      }
      x += px;
      d_va += (uint64_t)(uint32_t)(px * 2);
      s_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t disp_sample_px_scalar(
    gva_span_cache_t *s_sc, uint64_t src_va, int32_t s_stride, int32_t w, int32_t h,
    int32_t x, int32_t y, uint32_t dm_px, int32_t scale_x, int32_t scale_y) {
  const int32_t dx = (int32_t)(dm_px & 0xffu) - 128;
  const int32_t dy = (int32_t)((dm_px >> 8) & 0xffu) - 128;
  int32_t sx = x + ((dx * scale_x) >> 8);
  int32_t sy = y + ((dy * scale_y) >> 8);
  if (sx < 0) sx = 0; else if (sx >= w) sx = w - 1;
  if (sy < 0) sy = 0; else if (sy >= h) sy = h - 1;
  uint64_t so = 0;
  if (gva_sc_read(s_sc, src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride) + (uint64_t)(sx * 4), 4, &so) < 4) return 0u;
  volatile uint32_t p = back_load_u32(so);
  return p;
}

/* Direct2D CLSID_D2D1DisplacementMap / game refraction distortion:
 * 32bpp displacement map (aux_va: dx=B-128, dy=G-128) -> clamped 2D source gather.
 * 3-buffer atomic preflight, 2-pair overlap reject, ZERO .rodata/extract/replace_lane. */
__attribute__((noinline))
static int32_t displacement_map_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    uint64_t disp_va, int32_t dm_stride,
    int32_t w, int32_t h, int32_t scale_x, int32_t scale_y,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 || (dm_stride & 3) != 0 ||
      scale_x < -1024 || scale_x > 1024 || scale_y < -1024 || scale_y > 1024) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, disp_va, rb, h, dm_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h) ||
      bgra_ranges_overlap(dst_va, d_stride, rb, h, disp_va, dm_stride, rb, h)) return 1;

  gva_span_cache_t d_sc, s_sc, dm_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);
  gva_sc_init_bsc(&dm_sc, disp_va, rb, h, dm_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t dm_va = disp_va + (uint64_t)((int64_t)y * (int64_t)dm_stride);
    int32_t x = 0;
    int32_t rem = w;
    while (rem > 0) {
      uint64_t d_off = 0, dm_off = 0;
      const int32_t nd = gva_sc_write(&d_sc, d_va, rem * 4, &d_off);
      if (nd < 0) return nd;
      const int32_t nm = gva_sc_read(&dm_sc, dm_va, rem * 4, &dm_off);
      if (nm < 0) return nm;
      const int32_t px = (nd >> 2) < (nm >> 2) ? (nd >> 2) : (nm >> 2);
      if (px <= 0) return 1;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < px; ++k) {
        const uint64_t off = (uint64_t)(k * 4);
        back_store_u32(d_off + off, disp_sample_px_scalar(&s_sc, src_va, s_stride, w, h, x + k, y, back_load_u32(dm_off + off), scale_x, scale_y));
      }
      x += px;
      d_va += (uint64_t)(uint32_t)(px * 4);
      dm_va += (uint64_t)(uint32_t)(px * 4);
      rem -= px;
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t ms_avg_px_scalar(uint32_t a0, uint32_t a1, uint32_t a2, uint32_t a3, uint32_t recip_q16) {
  uint32_t ob = (a0 * recip_q16 + 32768u) >> 16;
  uint32_t og = (a1 * recip_q16 + 32768u) >> 16;
  uint32_t or_ = (a2 * recip_q16 + 32768u) >> 16;
  uint32_t oa = (a3 * recip_q16 + 32768u) >> 16;
  if (ob > 255u) ob = 255u;
  if (og > 255u) og = 255u;
  if (or_ > 255u) or_ = 255u;
  if (oa > 255u) oa = 255u;
  return ob | (og << 8) | (or_ << 16) | (oa << 24);
}

/* Direct2D / game-UI arbitrary bx*by (2..16) block-average mosaic/pixelate:
 * Strip-buffered block accumulators read every src row & write every dst row EXACTLY ONCE;
 * exact Q16 reciprocal + pure 4-px v128 splat fill, overlap reject, ZERO .rodata. */
__attribute__((noinline))
static int32_t pixelate_mosaic_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, int32_t bx, int32_t by,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      bx < 2 || bx > 16 || by < 2 || by > 16) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  const int32_t strip_w = (256 / bx) * bx;
  uint32_t acc0[128], acc1[128], acc2[128], acc3[128];
  uint32_t avg_px[128];

  for (int32_t y0 = 0; y0 < h; y0 += by) {
    const int32_t bh = (y0 + by <= h) ? by : (h - y0);
    for (int32_t x0 = 0; x0 < w; x0 += strip_w) {
      const int32_t sw = (w - x0) < strip_w ? (w - x0) : strip_w;
      const int32_t nblk = (sw + bx - 1) / bx;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t b = 0; b < nblk; ++b) {
        acc0[b] = 0u; acc1[b] = 0u; acc2[b] = 0u; acc3[b] = 0u;
      }
      for (int32_t dy = 0; dy < bh; ++dy) {
        uint64_t s_va = src_va + (uint64_t)((int64_t)(y0 + dy) * (int64_t)s_stride) + (uint64_t)(x0 * 4);
        int32_t x = 0;
        int32_t rem = sw;
        while (rem > 0) {
          uint64_t s_off = 0;
          const int32_t ns = gva_sc_read(&s_sc, s_va, rem * 4, &s_off);
          if (ns < 0) return ns;
          const int32_t px = ns >> 2;
          if (px <= 0) return 1;
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int32_t k = 0; k < px; ++k) {
            const uint32_t p = back_load_u32(s_off + (uint64_t)(k * 4));
            const int32_t bi = (x + k) / bx;
            acc0[bi] += p & 0xffu;
            acc1[bi] += (p >> 8) & 0xffu;
            acc2[bi] += (p >> 16) & 0xffu;
            acc3[bi] += (p >> 24) & 0xffu;
          }
          x += px;
          s_va += (uint64_t)(uint32_t)(px * 4);
          rem -= px;
        }
      }
      const uint32_t full_cnt = (uint32_t)(bx * bh);
      const uint32_t full_recip = (65536u + (full_cnt >> 1)) / full_cnt;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t b = 0; b < nblk; ++b) {
        const int32_t bw = ((b + 1) * bx <= sw) ? bx : (sw - b * bx);
        const uint32_t cnt = (uint32_t)(bw * bh);
        const uint32_t recip = (cnt == full_cnt) ? full_recip : ((65536u + (cnt >> 1)) / cnt);
        avg_px[b] = ms_avg_px_scalar(acc0[b], acc1[b], acc2[b], acc3[b], recip);
      }
      for (int32_t dy = 0; dy < bh; ++dy) {
        const uint64_t d_row = dst_va + (uint64_t)((int64_t)(y0 + dy) * (int64_t)d_stride) + (uint64_t)(x0 * 4);
        for (int32_t b = 0; b < nblk; ++b) {
          const int32_t bw = ((b + 1) * bx <= sw) ? bx : (sw - b * bx);
          const uint32_t pv = avg_px[b];
          const v128_t vp = wasm_i32x4_splat((int32_t)pv);
          uint64_t d_va = d_row + (uint64_t)(b * bx * 4);
          int32_t rem = bw;
          while (rem > 0) {
            uint64_t d_off = 0;
            const int32_t nd = gva_sc_write(&d_sc, d_va, rem * 4, &d_off);
            if (nd < 0) return nd;
            const int32_t px = nd >> 2;
            if (px <= 0) return 1;
            int32_t k = 0;
            for (; k + 4 <= px; k += 4) back_store_v128(d_off + (uint64_t)(k * 4), vp);
            #pragma clang loop vectorize(disable) unroll(disable)
            for (; k < px; ++k) back_store_u32(d_off + (uint64_t)(k * 4), pv);
            d_va += (uint64_t)(uint32_t)(px * 4);
            rem -= px;
          }
        }
      }
    }
  }
  return 0;
}

/* Win32 / Direct2D / Game HUD 3x3 alpha-dilated outer stroke/outline effect:
 * Reuses blur_stage_row_sc 3-row rolling ring, branchless u8x16.max alpha dilation,
 * composites src SRC_OVER (outline_bgr, max_a) in pure 4-px v128 div255_round_u16x8, ZERO .rodata. */
__attribute__((noinline))
static int32_t alpha_outline_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, uint32_t outline_bgr,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (bgra_ranges_overlap(dst_va, d_stride, rb, h, src_va, s_stride, rb, h)) return 1;

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, rb, h, s_stride, bsc);

  enum { AO_STRIP = 256, AO_CAP = 264 };
  _Alignas(16) uint32_t ring[3][AO_CAP];
  _Alignas(16) uint32_t out_row[AO_CAP];
  const v128_t v_255_16 = wasm_i16x8_splat(255);
  const v128_t v_amask = wasm_i32x4_splat((int32_t)0xff000000u);
  const v128_t v_ol = wasm_i32x4_splat((int32_t)(outline_bgr & 0x00ffffffu));
  const v128_t v_ol16 = wasm_u16x8_extend_low_u8x16(v_ol);

  for (int32_t x0 = 0; x0 < w; x0 += AO_STRIP) {
    const int32_t sw = (w - x0) < AO_STRIP ? (w - x0) : AO_STRIP;
    const int32_t pre_h = h < 2 ? h : 2;
    for (int32_t py = 0; py < pre_h; ++py) {
      const int32_t rc = blur_stage_row_sc(&s_sc, ring[py],
          src_va + (uint64_t)((int64_t)py * (int64_t)s_stride), w, x0, sw);
      if (rc != 0) return rc;
    }
    for (int32_t y = 0; y < h; ++y) {
      const uint32_t *rt = ring[(y > 0 ? y - 1 : 0) % 3];
      const uint32_t *rm = ring[y % 3];
      const uint32_t *rb_ = ring[(y + 1 < h ? y + 1 : h - 1) % 3];
      for (int32_t x = 0; x < sw; x += 4) {
        const v128_t m0 = wasm_u8x16_max(wasm_v128_load(&rt[x]), wasm_v128_load(&rt[x + 1]));
        const v128_t m1 = wasm_u8x16_max(wasm_v128_load(&rt[x + 2]), wasm_v128_load(&rm[x]));
        const v128_t cp = wasm_v128_load(&rm[x + 1]);
        const v128_t m2 = wasm_u8x16_max(cp, wasm_v128_load(&rm[x + 2]));
        const v128_t m3 = wasm_u8x16_max(wasm_v128_load(&rb_[x]), wasm_v128_load(&rb_[x + 1]));
        const v128_t mx = wasm_u8x16_max(wasm_u8x16_max(wasm_u8x16_max(m0, m1), wasm_u8x16_max(m2, m3)), wasm_v128_load(&rb_[x + 2]));
        const v128_t ma = wasm_u16x8_extend_low_u8x16(wasm_i8x16_shuffle(mx, mx, 3,7,11,15, 3,7,11,15, 3,7,11,15, 3,7,11,15));
        const v128_t sa = wasm_u16x8_extend_low_u8x16(wasm_i8x16_shuffle(cp, cp, 3,7,11,15, 3,7,11,15, 3,7,11,15, 3,7,11,15));
        const v128_t bg_eff = div255_round_u16x8(wasm_i16x8_mul(ma, wasm_i16x8_sub(v_255_16, sa)));
        const v128_t oa = wasm_u16x8_min(wasm_i16x8_add(sa, bg_eff), v_255_16);
        const v128_t sa01 = wasm_i8x16_shuffle(sa, sa, 0,1,0,1,0,1,0,1, 2,3,2,3,2,3,2,3);
        const v128_t sa23 = wasm_i8x16_shuffle(sa, sa, 4,5,4,5,4,5,4,5, 6,7,6,7,6,7,6,7);
        const v128_t be01 = wasm_i8x16_shuffle(bg_eff, bg_eff, 0,1,0,1,0,1,0,1, 2,3,2,3,2,3,2,3);
        const v128_t be23 = wasm_i8x16_shuffle(bg_eff, bg_eff, 4,5,4,5,4,5,4,5, 6,7,6,7,6,7,6,7);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(cp), sa01), wasm_i16x8_mul(v_ol16, be01)));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(cp), sa23), wasm_i16x8_mul(v_ol16, be23)));
        const v128_t rgb_out = wasm_u8x16_narrow_i16x8(r01, r23);
        const v128_t oa_bytes = wasm_i8x16_shuffle(oa, oa, 0,0,0,0, 2,2,2,2, 4,4,4,4, 6,6,6,6);
        wasm_v128_store(&out_row[x], wasm_v128_bitselect(oa_bytes, rgb_out, v_amask));
      }
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride) + (uint64_t)(x0 * 4);
      const uint8_t *rp = (const uint8_t *)out_row;
      int32_t rem = sw * 4;
      while (rem > 0) {
        uint64_t d_off = 0;
        const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (n <= 0) return n < 0 ? n : 1;
        int32_t i = 0;
        for (; i + 16 <= n; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(rp + i));
        for (; i + 4 <= n; i += 4) back_store_u32(d_off + (uint64_t)i, *(const uint32_t *)(rp + i));
        for (; i < n; ++i) back_store_u8(d_off + (uint64_t)i, rp[i]);
        rp += n;
        d_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
      if (y + 2 < h) {
        const int32_t rc = blur_stage_row_sc(&s_sc, ring[(y + 2) % 3],
            src_va + (uint64_t)((int64_t)(y + 2) * (int64_t)s_stride), w, x0, sw);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

__attribute__((noinline))
static uint32_t amt_blend_px_scalar(uint32_t dp, uint32_t m, uint32_t color_argb) {
  const uint32_t ca = color_argb >> 24;
  const uint32_t a = div255_floor_u32(m * ca);
  const uint32_t ia = 255u - a;
  const uint32_t tb = color_argb & 0xffu;
  const uint32_t tg = (color_argb >> 8) & 0xffu;
  const uint32_t tr = (color_argb >> 16) & 0xffu;
  const uint32_t ob = div255_floor_u32(tb * a + (dp & 0xffu) * ia);
  const uint32_t og = div255_floor_u32(tg * a + ((dp >> 8) & 0xffu) * ia);
  const uint32_t or_ = div255_floor_u32(tr * a + ((dp >> 16) & 0xffu) * ia);
  const uint32_t oa = div255_floor_u32(255u * a + (dp >> 24) * ia);
  return ob | (og << 8) | (or_ << 16) | (oa << 24);
}

/* Colored 8-bpp alpha-mask glyph/icon tinting onto BGRA32 (Wine/FreeType/D2D/GDI+):
 *   a = div255(mask * color_a)
 *   out_rgb = div255(color_rgb * a + dst_rgb * (255 - a))
 *   out_a   = div255(255 * a       + dst_a   * (255 - a))
 *   Uses exact ((x+1)+((x+1)>>8))>>8, 8 px/iter pure i16x8 over page_slice_rw_span.
 *   ZERO extract_lane/replace_lane! Alias reject rc=1, COW_RO=-5, code_flag=-6. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_alpha_mask_tint_32(
    uint64_t dst_va, int32_t dst_stride,
    uint64_t mask_va, int32_t mask_stride,
    int32_t w, int32_t h, uint32_t color_argb) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (dst_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 4;
  int32_t prc = simd_preflight_w(dst_va, d_rb, h, dst_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(mask_va, w, h, mask_stride);
  if (prc < 0) return prc;
  const uint32_t ca = color_argb >> 24;
  const uint32_t tint_u32 = (color_argb & 0x00ffffffu) | 0xff000000u;
  const v128_t v_tint = wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)tint_u32));
  const v128_t v_ca = wasm_i16x8_splat((int16_t)ca);
  const v128_t v_255 = wasm_i16x8_splat(255);
  const int32_t is_contig = (dst_stride == d_rb && mask_stride == w &&
                             (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)dst_stride);
    uint64_t m_va = mask_va + (uint64_t)((int64_t)y * (int64_t)mask_stride);
    uint64_t d_off = 0, m_off = 0;
    int32_t d_rem = 0, m_rem = 0;
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      if (d_rem < 4) {
        const int32_t req_d = rem_px > 16384 ? 65536 : rem_px * 4;
        d_rem = gva_ps_write_span(d_va, req_d, &d_off);
        if (d_rem <= 0) return 1;
      }
      if (m_rem < 1) {
        const int32_t req_m = rem_px > 65536 ? 65536 : rem_px;
        m_rem = gva_ps_read_span(m_va, req_m, &m_off);
        if (m_rem <= 0) return 1;
      }
      if (d_off + (uint64_t)(uint32_t)d_rem > m_off && m_off + (uint64_t)(uint32_t)m_rem > d_off) {
        return 1;
      }
      int32_t c_px = d_rem >> 2;
      if (m_rem < c_px) c_px = m_rem;
      if (c_px <= 0) {
        /* Unaligned single-pixel cross-page straddle fallback. */
        uint64_t d_offs[4];
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t k = 0; k < 4; ++k) {
          if (gva_ps_write_span(d_va + (uint64_t)k, 1, &d_offs[k]) < 1) return 1;
          if (d_offs[k] == m_off) return 1;
        }
        const uint32_t dp = back_load_u8(d_offs[0]) | (back_load_u8(d_offs[1]) << 8) |
                            (back_load_u8(d_offs[2]) << 16) | (back_load_u8(d_offs[3]) << 24);
        const uint32_t op = amt_blend_px_scalar(dp, back_load_u8(m_off), color_argb);
        back_store_u8(d_offs[0], op & 0xffu);
        back_store_u8(d_offs[1], (op >> 8) & 0xffu);
        back_store_u8(d_offs[2], (op >> 16) & 0xffu);
        back_store_u8(d_offs[3], (op >> 24) & 0xffu);
        d_va += 4u; d_rem = 0;
        m_va += 1u; m_off += 1u; m_rem -= 1;
        rem_px -= 1;
        continue;
      }
      const uint64_t d = d_off, m = m_off;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const uint64_t m8_raw = (uint64_t)back_load_u32(m + (uint64_t)x) |
                                ((uint64_t)back_load_u32(m + (uint64_t)(x + 4)) << 32);
        const v128_t m8 = wasm_u16x8_extend_low_u8x16(wasm_i64x2_splat((int64_t)m8_raw));
        const v128_t a8 = div255_floor_u16x8(wasm_i16x8_mul(m8, v_ca));
        const v128_t a01 = wasm_i16x8_shuffle(a8, a8, 0,0,0,0, 1,1,1,1);
        const v128_t a23 = wasm_i16x8_shuffle(a8, a8, 2,2,2,2, 3,3,3,3);
        const v128_t a45 = wasm_i16x8_shuffle(a8, a8, 4,4,4,4, 5,5,5,5);
        const v128_t a67 = wasm_i16x8_shuffle(a8, a8, 6,6,6,6, 7,7,7,7);
        const v128_t d0 = back_load_v128(d + (uint64_t)(x * 4));
        const v128_t d1 = back_load_v128(d + (uint64_t)(x * 4 + 16));
        const v128_t r01 = div255_floor_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(v_tint, a01),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d0), wasm_i16x8_sub(v_255, a01))));
        const v128_t r23 = div255_floor_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(v_tint, a23),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d0), wasm_i16x8_sub(v_255, a23))));
        const v128_t r45 = div255_floor_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(v_tint, a45),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d1), wasm_i16x8_sub(v_255, a45))));
        const v128_t r67 = div255_floor_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(v_tint, a67),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d1), wasm_i16x8_sub(v_255, a67))));
        back_store_v128(d + (uint64_t)(x * 4),      wasm_u8x16_narrow_i16x8(r01, r23));
        back_store_v128(d + (uint64_t)(x * 4 + 16), wasm_u8x16_narrow_i16x8(r45, r67));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; x < c_px; ++x) {
        const uint64_t da = d + (uint64_t)(x * 4);
        back_store_u32(da, amt_blend_px_scalar(back_load_u32(da), back_load_u8(m + (uint64_t)x), color_argb));
      }
      const int32_t db = c_px * 4;
      d_va += (uint64_t)(uint32_t)db; d_off += (uint64_t)(uint32_t)db; d_rem -= db;
      m_va += (uint64_t)(uint32_t)c_px; m_off += (uint64_t)(uint32_t)c_px; m_rem -= c_px;
      rem_px -= c_px;
    }
  }
  return 0;
}

/* 8 px/iter -msimd128 BGRA8888 -> RGB565/BGR565 matching Wine 11.0 convert_to_16 bit-for-bit! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_8888_to_565_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift) {
  if (w <= 0 || h <= 0 || (d_stride & 1) != 0 || (s_stride & 3) != 0 ||
      r_shift < 0 || r_shift > 11 || g_shift < 0 || g_shift > 10 || b_shift < 0 || b_shift > 11) return 2;
  const int32_t d_rb = w * 2, s_rb = w * 4;
  int32_t prc = simd_preflight_w(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d(&dc, dst_va_row0, d_rb, h, d_stride, src_va_row0, s_rb, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 32768 ? 65536 : rem_px * 2;
      const int32_t s_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 2, s_req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t s0 = 0, d0 = 0, d1 = 0;
        if (gva_ps_read(dc.s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(dc.d_va, 1, &d0) < 1 || gva_ps_write(dc.d_va + 1u, 1, &d1) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1)) return 1;
        const uint32_t px = kwfex_z3e_conv_8888_to_565_tail_px(back_load_u32(s0), r_shift, g_shift, b_shift);
        back_store_u8(d0, px & 0xffu);
        back_store_u8(d1, (px >> 8) & 0xffu);
        dc.d_va += 2u; dc.s_va += 4u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 1;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const v128_t lo = pack_8888_to_565_x4(back_load_v128(s + (uint64_t)(x * 4)), r_shift, g_shift, b_shift);
        const v128_t hi = pack_8888_to_565_x4(back_load_v128(s + (uint64_t)(x * 4 + 16)), r_shift, g_shift, b_shift);
        back_store_v128(d + (uint64_t)(x * 2), wasm_u16x8_narrow_i32x4(lo, hi));
      }
      for (; x < c_px; ++x) {
        back_store_u16(d + (uint64_t)(x * 2), kwfex_z3e_conv_8888_to_565_tail_px(
            back_load_u32(s + (uint64_t)(x * 4)), r_shift, g_shift, b_shift));
      }
      gva_dc_advance(&dc, c_px * 2, c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

/* 8 px/iter -msimd128 verbatim Wine 11.0 (db11d0fe) primitives.c convert_to_8888 case 1
 * (1-bpp MSB-first monochrome bitmap/cursor/TextOut mask expansion, optional bit_off 0..7). */
__attribute__((noinline))
static int32_t convert_mono1_to_32_bsc(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint32_t c0, uint32_t c1, int32_t bit_off,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || bit_off < 0 || bit_off > 7) return 2;
  const int32_t d_rb = w * 4, s_rb = (bit_off + w + 7) >> 3;
  int32_t prc = batch_preflight_w(bsc, dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const v128_t vc0 = wasm_i32x4_splat((int32_t)c0);
  const v128_t vc1 = wasm_i32x4_splat((int32_t)c1);
  const v128_t m_hi = wasm_i32x4_make(0x80, 0x40, 0x20, 0x10);
  const v128_t m_lo = wasm_i32x4_make(0x08, 0x04, 0x02, 0x01);
  gva_dual_cursor_t dc;
  gva_dc_init_2d_bsc(&dc, dst_va_row0, d_rb, h, d_stride, src_va_row0, s_rb, s_stride, bsc);
  for (int32_t y = 0; y < h; ++y) {
    gva_dc_seek(&dc, dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = w;
    int32_t bit = bit_off;
    while (rem_px > 0) {
      if (bit == 0 && rem_px >= 8) {
        const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
        const int32_t s_req = ((rem_px + 7) >> 3) > 65536 ? 65536 : ((rem_px + 7) >> 3);
        const int32_t erc = gva_dc_ensure(&dc, d_req, 32, s_req, 1);
        if (erc == 1) return 1;
        if (erc < 0) return erc;
        if (erc == 0) {
          int32_t c8 = (dc.d_rem >> 2) & ~7;
          const int32_t s_px = dc.s_rem << 3;
          if (s_px < c8) c8 = s_px;
          if (c8 > (rem_px & ~7)) c8 = (rem_px & ~7);
          const uint64_t d = dc.d_off, s = dc.s_off;
          for (int32_t x = 0; x < c8; x += 8) {
            const v128_t vb = wasm_i32x4_splat((int32_t)back_load_u8(s + (uint64_t)(x >> 3)));
            const v128_t lo = wasm_v128_bitselect(vc1, vc0, wasm_i32x4_eq(wasm_v128_and(vb, m_hi), m_hi));
            const v128_t hi = wasm_v128_bitselect(vc1, vc0, wasm_i32x4_eq(wasm_v128_and(vb, m_lo), m_lo));
            back_store_v128(d + (uint64_t)(x * 4), lo);
            back_store_v128(d + (uint64_t)(x * 4 + 16), hi);
          }
          gva_dc_advance(&dc, c8 * 4, c8 >> 3);
          rem_px -= c8;
          continue;
        }
      }
      uint64_t d0 = 0, s0 = 0;
      if (gva_sc_write(&dc.d_sc, dc.d_va, 4, &d0) < 4) return 1;
      if (gva_sc_read(&dc.s_sc, dc.s_va, 1, &s0) < 1) return 1;
      if (d0 + 4u > s0 && s0 + 1u > d0) return 1;
      const uint32_t b = back_load_u8(s0);
      back_store_u32(d0, (b & (0x80u >> (uint32_t)bit)) ? c1 : c0);
      dc.d_va += 4u; dc.d_rem = 0;
      if (++bit == 8) { bit = 0; dc.s_va += 1u; dc.s_rem = 0; }
      rem_px -= 1;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_1_to_8888_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint32_t c0, uint32_t c1) {
  return convert_mono1_to_32_bsc(dst_va_row0, src_va_row0, w, h, d_stride, s_stride, c0, c1, 0, NULL);
}

extern int32_t kwfex_z3e_stretch_32_scalar(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t dst_w, int32_t dst_h, int32_t d_stride,
    int32_t src_w, int32_t src_h, int32_t s_stride);

/* Bit-exact -msimd128 fast path for verbatim Wine 11.0 (db11d0fe) stretch_row_32 / shrink_row_32:
 *   - 2x horizontal upscale (dst_w == 2*src_w): proven dst[2k]=dst[2k+1]=src[k] via i32x4.shuffle [0,0,1,1]/[2,2,3,3]
 *   - 0.5x horizontal shrink (src_w == 2*dst_w): proven dst[k]=src[2k+1] via i32x4.shuffle [1,3,5,7]
 *   - 2x vertical upscale (dst_h == 2*src_h): duplicates previous stretched row via memory.copy 0 0!
 * Any non-integer ratio or cross-page row falls back verbatim to kwfex_z3e_stretch_32_scalar. */
static int32_t stretch_32_v128_bsc(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t dst_w, int32_t dst_h, int32_t d_stride,
    int32_t src_w, int32_t src_h, int32_t s_stride,
    gva_batch_span_cache_t *bsc) {
  const int h_2x   = (dst_w == src_w * 2);
  const int h_half = (src_w == dst_w * 2);
  const int v_2x   = (dst_h == src_h * 2);
  const int v_half = (src_h == dst_h * 2);
  if ((!h_2x && !h_half) || (!v_2x && !v_half) ||
      dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) {
    return kwfex_z3e_stretch_32_scalar(dst_va_row0, src_va_row0, dst_w, dst_h, d_stride, src_w, src_h, s_stride);
  }
  const int32_t d_rb = dst_w * 4, s_rb = src_w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va_row0, d_rb, dst_h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va_row0, s_rb, src_h, s_stride);
  if (prc < 0) return prc;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va_row0, d_rb, dst_h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va_row0, s_rb, src_h, s_stride, bsc);
  for (int32_t dy = 0; dy < (v_2x ? src_h : dst_h); ++dy) {
    const int32_t dst_y = v_2x ? (dy * 2) : dy;
    const int32_t src_y = v_half ? (dy * 2 + 1) : dy;
    const uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)dst_y * (int64_t)d_stride);
    const uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)src_y * (int64_t)s_stride);
    uint64_t d_off = 0, s_off = 0;
    const int32_t d_n = gva_sc_write(&d_sc, d_va, d_rb, &d_off);
    const int32_t s_n = gva_sc_read(&s_sc, s_va, s_rb, &s_off);
    if (d_n >= d_rb && s_n >= s_rb) {
      if (d_off + (uint64_t)(uint32_t)d_n > s_off && s_off + (uint64_t)(uint32_t)s_n > d_off) return 1;
      if (h_2x) {
        int32_t k = 0;
        for (; k + 4 <= src_w; k += 4) {
          const v128_t sv = back_load_v128(s_off + (uint64_t)(k * 4));
          back_store_v128(d_off + (uint64_t)(k * 8),      wasm_i32x4_shuffle(sv, sv, 0, 0, 1, 1));
          back_store_v128(d_off + (uint64_t)(k * 8 + 16), wasm_i32x4_shuffle(sv, sv, 2, 2, 3, 3));
        }
        for (; k < src_w; ++k) {
          const uint32_t px = back_load_u32(s_off + (uint64_t)(k * 4));
          back_store_u32(d_off + (uint64_t)(k * 8),     px);
          back_store_u32(d_off + (uint64_t)(k * 8 + 4), px);
        }
      } else {
        int32_t k = 0;
        for (; k + 4 <= dst_w; k += 4) {
          const v128_t s0 = back_load_v128(s_off + (uint64_t)(k * 8));
          const v128_t s1 = back_load_v128(s_off + (uint64_t)(k * 8 + 16));
          back_store_v128(d_off + (uint64_t)(k * 4), wasm_i32x4_shuffle(s0, s1, 1, 3, 5, 7));
        }
        for (; k < dst_w; ++k) {
          back_store_u32(d_off + (uint64_t)(k * 4), back_load_u32(s_off + (uint64_t)(k * 8 + 4)));
        }
      }
      if (v_2x) {
        const uint64_t d_va2 = d_va + (uint64_t)(int64_t)d_stride;
        uint64_t d_off2 = 0;
        const int32_t cn = gva_sc_write(&d_sc, d_va2, d_rb, &d_off2);
        if (cn >= d_rb) {
          back_copy_b2b(d_off2, d_off, d_rb);
        } else {
          /* Cached chunked stretch for cross-span duplicated row (zero scalar fallback!) */
          int32_t dx_p = 0;
          int32_t s_ok = 1;
          while (dx_p < dst_w) {
            uint64_t do_c = 0, so_c = 0;
            const int32_t sx_p = h_2x ? (dx_p >> 1) : (dx_p << 1);
            const int32_t d_rem_b = (dst_w - dx_p) * 4;
            const int32_t s_rem_b = (src_w - sx_p) * 4;
            const int32_t dn_c = gva_sc_write(&d_sc, d_va2 + (uint64_t)(dx_p * 4), d_rem_b, &do_c);
            const int32_t sn_c = gva_sc_read(&s_sc, s_va + (uint64_t)(sx_p * 4), s_rem_b, &so_c);
            if (dn_c < 4 || sn_c < 4) { s_ok = 0; break; }
            if (do_c + (uint64_t)(uint32_t)dn_c > so_c && so_c + (uint64_t)(uint32_t)sn_c > do_c) return 1;
            if (h_2x) {
              if (dn_c < 8) { s_ok = 0; break; }
              int32_t c_s = dn_c >> 3;
              if ((sn_c >> 2) < c_s) c_s = sn_c >> 2;
              if (c_s > src_w - sx_p) c_s = src_w - sx_p;
              int32_t k = 0;
              for (; k + 4 <= c_s; k += 4) {
                const v128_t sv = back_load_v128(so_c + (uint64_t)(k * 4));
                back_store_v128(do_c + (uint64_t)(k * 8),      wasm_i32x4_shuffle(sv, sv, 0, 0, 1, 1));
                back_store_v128(do_c + (uint64_t)(k * 8 + 16), wasm_i32x4_shuffle(sv, sv, 2, 2, 3, 3));
              }
              for (; k < c_s; ++k) {
                const uint32_t px = back_load_u32(so_c + (uint64_t)(k * 4));
                back_store_u32(do_c + (uint64_t)(k * 8),     px);
                back_store_u32(do_c + (uint64_t)(k * 8 + 4), px);
              }
              dx_p += c_s * 2;
            } else {
              if (sn_c < 8) { s_ok = 0; break; }
              int32_t c_d = dn_c >> 2;
              if ((sn_c >> 3) < c_d) c_d = sn_c >> 3;
              if (c_d > dst_w - dx_p) c_d = dst_w - dx_p;
              int32_t k = 0;
              for (; k + 4 <= c_d; k += 4) {
                const v128_t s0 = back_load_v128(so_c + (uint64_t)(k * 8));
                const v128_t s1 = back_load_v128(so_c + (uint64_t)(k * 8 + 16));
                back_store_v128(do_c + (uint64_t)(k * 4), wasm_i32x4_shuffle(s0, s1, 1, 3, 5, 7));
              }
              for (; k < c_d; ++k) {
                back_store_u32(do_c + (uint64_t)(k * 4), back_load_u32(so_c + (uint64_t)(k * 8 + 4)));
              }
              dx_p += c_d;
            }
          }
          if (!s_ok) {
            const int32_t frc = kwfex_z3e_stretch_32_scalar(d_va2, s_va, dst_w, 1, d_stride, src_w, 1, s_stride);
            if (frc != 0) return frc;
          }
        }
      }
    } else {
      /* Cached chunked stretch for cross-span straddling row(s) — zero scalar fallback! */
      const int32_t reps = v_2x ? 2 : 1;
      for (int32_t rp = 0; rp < reps; ++rp) {
        const uint64_t r_dva = d_va + (uint64_t)((int64_t)rp * (int64_t)d_stride);
        int32_t dx_p = 0;
        int32_t s_ok = 1;
        while (dx_p < dst_w) {
          uint64_t do_c = 0, so_c = 0;
          const int32_t sx_p = h_2x ? (dx_p >> 1) : (dx_p << 1);
          const int32_t d_rem_b = (dst_w - dx_p) * 4;
          const int32_t s_rem_b = (src_w - sx_p) * 4;
          const int32_t dn_c = gva_sc_write(&d_sc, r_dva + (uint64_t)(dx_p * 4), d_rem_b, &do_c);
          const int32_t sn_c = gva_sc_read(&s_sc, s_va + (uint64_t)(sx_p * 4), s_rem_b, &so_c);
          if (dn_c < 4 || sn_c < 4) { s_ok = 0; break; }
          if (do_c + (uint64_t)(uint32_t)dn_c > so_c && so_c + (uint64_t)(uint32_t)sn_c > do_c) return 1;
          if (h_2x) {
            if (dn_c < 8) { s_ok = 0; break; }
            int32_t c_s = dn_c >> 3;
            if ((sn_c >> 2) < c_s) c_s = sn_c >> 2;
            if (c_s > src_w - sx_p) c_s = src_w - sx_p;
            int32_t k = 0;
            for (; k + 4 <= c_s; k += 4) {
              const v128_t sv = back_load_v128(so_c + (uint64_t)(k * 4));
              back_store_v128(do_c + (uint64_t)(k * 8),      wasm_i32x4_shuffle(sv, sv, 0, 0, 1, 1));
              back_store_v128(do_c + (uint64_t)(k * 8 + 16), wasm_i32x4_shuffle(sv, sv, 2, 2, 3, 3));
            }
            for (; k < c_s; ++k) {
              const uint32_t px = back_load_u32(so_c + (uint64_t)(k * 4));
              back_store_u32(do_c + (uint64_t)(k * 8),     px);
              back_store_u32(do_c + (uint64_t)(k * 8 + 4), px);
            }
            dx_p += c_s * 2;
          } else {
            if (sn_c < 8) { s_ok = 0; break; }
            int32_t c_d = dn_c >> 2;
            if ((sn_c >> 3) < c_d) c_d = sn_c >> 3;
            if (c_d > dst_w - dx_p) c_d = dst_w - dx_p;
            int32_t k = 0;
            for (; k + 4 <= c_d; k += 4) {
              const v128_t s0 = back_load_v128(so_c + (uint64_t)(k * 8));
              const v128_t s1 = back_load_v128(so_c + (uint64_t)(k * 8 + 16));
              back_store_v128(do_c + (uint64_t)(k * 4), wasm_i32x4_shuffle(s0, s1, 1, 3, 5, 7));
            }
            for (; k < c_d; ++k) {
              back_store_u32(do_c + (uint64_t)(k * 4), back_load_u32(so_c + (uint64_t)(k * 8 + 4)));
            }
            dx_p += c_d;
          }
        }
        if (!s_ok) {
          const int32_t frc = kwfex_z3e_stretch_32_scalar(r_dva, s_va, dst_w, 1, d_stride, src_w, 1, s_stride);
          if (frc != 0) return frc;
        }
      }
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_stretch_32_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t dst_w, int32_t dst_h, int32_t d_stride,
    int32_t src_w, int32_t src_h, int32_t s_stride) {
  return stretch_32_v128_bsc(dst_va_row0, src_va_row0, dst_w, dst_h, d_stride, src_w, src_h, s_stride, NULL);
}

extern int32_t kwfex_z3e_solid_32(
    uint64_t dst_va_row0, int32_t w, int32_t h, int32_t stride,
    uint32_t rop_and, uint32_t rop_xor);

extern int32_t kwfex_z3e_copy_rect_32_memmove(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride);

/* Unified single-call Wine StretchBlt (arbitrary up/down DDA + 2x/0.5x v128 + same-size memmove).
 * Atomic upfront 2D preflight guarantees 0 bytes mutated on last-row COW_RO/-5, code_flag/-6, unmapped/-1. */
static int32_t stretch_blit_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h,
    gva_batch_span_cache_t *bsc) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  int32_t prc = batch_preflight_w(bsc, dst_va, dst_w * 4, dst_h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, src_w * 4, src_h, s_stride);
  if (prc < 0) return prc;
  if (dst_w == src_w && dst_h == src_h) {
    return kwfex_z3e_copy_rect_32_memmove(dst_va, src_va, dst_w, dst_h, d_stride, s_stride);
  }
  return stretch_32_v128_bsc(dst_va, src_va, dst_w, dst_h, d_stride, src_w, src_h, s_stride, bsc);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_stretch_blit_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h) {
  return stretch_blit_32_bsc(dst_va, d_stride, src_va, s_stride, dst_w, dst_h, src_w, src_h, NULL);
}

__attribute__((noinline))
static int32_t clip_read_rect_16(uint64_t r_va, int32_t out[4]) {
  uint64_t off = 0;
  if (gva_ps_read_span(r_va, 16, &off) >= 16) {
    volatile int32_t *vo = out;
    vo[0] = (int32_t)back_load_u32(off);
    vo[1] = (int32_t)back_load_u32(off + 4u);
    vo[2] = (int32_t)back_load_u32(off + 8u);
    vo[3] = (int32_t)back_load_u32(off + 12u);
    return 0;
  }
  uint8_t b[16];
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < 16; ++k) {
    uint64_t bo = 0;
    if (gva_ps_read_span(r_va + (uint64_t)k, 1, &bo) < 1) return -1;
    b[k] = (uint8_t)back_load_u8(bo);
  }
  volatile int32_t *vo = out;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < 4; ++i) {
    const int32_t o = i * 4;
    vo[i] = (int32_t)((uint32_t)b[o] | ((uint32_t)b[o + 1] << 8) |
                      ((uint32_t)b[o + 2] << 16) | ((uint32_t)b[o + 3] << 24));
  }
  return 0;
}

__attribute__((noinline))
static int clip_clamp_rect(const volatile int32_t *r, int32_t bw, int32_t bh, int32_t out[4]) {
  const int32_t l = r[0] < 0 ? 0 : r[0];
  const int32_t t = r[1] < 0 ? 0 : r[1];
  const int32_t ri = r[2] > bw ? bw : r[2];
  const int32_t b = r[3] > bh ? bh : r[3];
  if (ri <= l || b <= t) return 0;
  volatile int32_t *vo = out;
  vo[0] = l; vo[1] = t; vo[2] = ri - l; vo[3] = b - t;
  return 1;
}

typedef struct {
  uint64_t off;
  uint64_t end;
} clip_span_t;

__attribute__((noinline))
static int32_t clip_cache_rects(
    uint64_t clips_va, int32_t clip_count,
    int32_t bw, int32_t bh,
    int32_t clamped[64][4], int32_t *out_n,
    clip_span_t cspans[4], int32_t *out_ns, int32_t *out_straddle) {
  int32_t n_valid = 0, n_sp = 0, had_straddle = 0;
  int32_t idx = 0;
  const int32_t lim = clip_count <= 64 ? clip_count : 64;
  while (idx < lim) {
    uint64_t off = 0;
    const int32_t req = (lim - idx) * 16;
    const uint64_t rva = clips_va + (uint64_t)(uint32_t)idx * UINT64_C(16);
    const int32_t got = gva_ps_read_span(rva, req, &off);
    if (got >= 16) {
      if (n_sp < 4) {
        cspans[n_sp].off = off;
        cspans[n_sp].end = off + (uint64_t)(uint32_t)got;
        ++n_sp;
      } else {
        had_straddle = 1;
      }
      const int32_t cnt = got >> 4;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < cnt && idx < lim; ++k, ++idx) {
        const uint64_t ro = off + (uint64_t)(uint32_t)k * UINT64_C(16);
        const int32_t l0 = (int32_t)back_load_u32(ro);
        const int32_t t0 = (int32_t)back_load_u32(ro + 4u);
        const int32_t r0 = (int32_t)back_load_u32(ro + 8u);
        const int32_t b0 = (int32_t)back_load_u32(ro + 12u);
        const int32_t l = l0 < 0 ? 0 : l0;
        const int32_t t = t0 < 0 ? 0 : t0;
        const int32_t ri = r0 > bw ? bw : r0;
        const int32_t b = b0 > bh ? bh : b0;
        if (ri > l && b > t) {
          volatile int32_t *vo = clamped[n_valid++];
          vo[0] = l; vo[1] = t; vo[2] = ri - l; vo[3] = b - t;
        }
      }
    } else {
      had_straddle = 1;
      int32_t r[4], cl[4];
      const int32_t prc = clip_read_rect_16(rva, r);
      if (prc < 0) return prc;
      if (clip_clamp_rect(r, bw, bh, cl)) {
        volatile int32_t *vo = clamped[n_valid++];
        volatile int32_t *vi = cl;
        vo[0] = vi[0]; vo[1] = vi[1]; vo[2] = vi[2]; vo[3] = vi[3];
      }
      ++idx;
    }
  }
  *out_n = n_valid;
  *out_ns = n_sp;
  *out_straddle = had_straddle;
  return 0;
}

__attribute__((noinline))
static int32_t clip_check_dst_vs_spans(
    uint64_t dva, int32_t rb, uint64_t clips_va,
    const clip_span_t cspans[4], int32_t n_sp, int32_t had_straddle) {
  const int32_t chk = rb < 16 ? rb : 16;
  uint64_t doff = 0;
  const int32_t dn = gva_ps_write_span(dva, chk, &doff);
  if (dn <= 0) return dn < 0 ? dn : 1;
  const uint64_t dend = doff + (uint64_t)(uint32_t)dn;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t s = 0; s < n_sp; ++s) {
    if (dend > cspans[s].off && cspans[s].end > doff) return 1;
  }
  if (had_straddle) {
    uint64_t aoffs[2];
    if (gva_ps_rw_span(dva, clips_va, chk, aoffs) <= 0) return 1;
  }
  return 0;
}

/* Single-call multi-clip-rect atomic GDI solid fill (PatBlt / SolidRects with RECT[clip_count]).
 * Stack-caches up to 64 clamped non-empty RECTs once (zero static .data, zero repeated GuestVA RECT reads,
 * zero duplicate preflight on rop_and==0), with streaming >64 fallback. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_clipped_solid_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    uint64_t clips_va, int32_t clip_count,
    uint32_t rop_and, uint32_t rop_xor) {
  if (clip_count < 0 || bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0) return 2;
  if (clip_count == 0 || bounds_w == 0 || bounds_h == 0) return 0;
  int32_t prc = gva_preflight_read_span(clips_va, (uint64_t)(uint32_t)clip_count * UINT64_C(16));
  if (prc < 0) return prc;
  if (clip_count <= 64) {
    int32_t clamped[64][4];
    clip_span_t cspans[4];
    int32_t n_valid = 0, n_sp = 0, had_straddle = 0;
    prc = clip_cache_rects(clips_va, clip_count, bounds_w, bounds_h, clamped, &n_valid, cspans, &n_sp, &had_straddle);
    if (prc < 0) return prc;
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *cl = clamped[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
      prc = gva_preflight_rect_write(dva, (int64_t)d_stride, cl[2] * 4, cl[3]);
      if (prc < 0) return prc;
      const int32_t orc = clip_check_dst_vs_spans(dva, cl[2] * 4, clips_va, cspans, n_sp, had_straddle);
      if (orc != 0) return orc;
    }
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *cl = clamped[i];
      const int32_t cw = cl[2], ch = cl[3];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
      const int32_t rc = (rop_and == 0u)
          ? solid_32_v128_nopf(dva, cw, ch, d_stride, rop_xor)
          : kwfex_z3e_solid_32(dva, cw, ch, d_stride, rop_and, rop_xor);
      if (rc != 0) return rc;
    }
    return 0;
  }
  /* >64 clip fallback: exact two-pass streaming GuestVA read. */
  for (int32_t i = 0; i < clip_count; ++i) {
    int32_t r[4], cl[4];
    const uint64_t rva = clips_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    prc = clip_read_rect_16(rva, r);
    if (prc < 0) return prc;
    if (!clip_clamp_rect(r, bounds_w, bounds_h, cl)) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
    prc = gva_preflight_rect_write(dva, (int64_t)d_stride, cl[2] * 4, cl[3]);
    if (prc < 0) return prc;
    uint64_t aoffs[2];
    if (gva_ps_rw_span(dva, rva, cl[2] * 4 < 16 ? cl[2] * 4 : 16, aoffs) <= 0) return 1;
  }
  for (int32_t i = 0; i < clip_count; ++i) {
    int32_t r[4], cl[4];
    const uint64_t rva = clips_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    prc = clip_read_rect_16(rva, r);
    if (prc < 0) return prc;
    if (!clip_clamp_rect(r, bounds_w, bounds_h, cl)) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
    const int32_t rc = (rop_and == 0u)
        ? solid_32_v128_nopf(dva, cl[2], cl[3], d_stride, rop_xor)
        : kwfex_z3e_solid_32(dva, cl[2], cl[3], d_stride, rop_and, rop_xor);
    if (rc != 0) return rc;
  }
  return 0;
}

/* Single-call multi-clip-rect atomic GDI copy (BitBlt / SRCCOPY with overlap-safe memmove). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_clipped_copy_rect_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t bounds_w, int32_t bounds_h,
    uint64_t clips_va, int32_t clip_count) {
  if (clip_count < 0 || bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  if (clip_count == 0 || bounds_w == 0 || bounds_h == 0) return 0;
  int32_t prc = gva_preflight_read_span(clips_va, (uint64_t)(uint32_t)clip_count * UINT64_C(16));
  if (prc < 0) return prc;
  if (clip_count <= 64) {
    int32_t clamped[64][4];
    clip_span_t cspans[4];
    int32_t n_valid = 0, n_sp = 0, had_straddle = 0;
    prc = clip_cache_rects(clips_va, clip_count, bounds_w, bounds_h, clamped, &n_valid, cspans, &n_sp, &had_straddle);
    if (prc < 0) return prc;
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *cl = clamped[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
      const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)s_stride + (int64_t)cl[0] * 4);
      prc = gva_preflight_rect_rw(dva, (int64_t)d_stride, sva, (int64_t)s_stride, cl[2] * 4, cl[3]);
      if (prc < 0) return prc;
      const int32_t orc = clip_check_dst_vs_spans(dva, cl[2] * 4, clips_va, cspans, n_sp, had_straddle);
      if (orc != 0) return orc;
    }
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *cl = clamped[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
      const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)s_stride + (int64_t)cl[0] * 4);
      const int32_t rc = kwfex_z3e_copy_rect_32_memmove(dva, sva, cl[2], cl[3], d_stride, s_stride);
      if (rc != 0) return rc;
    }
    return 0;
  }
  for (int32_t i = 0; i < clip_count; ++i) {
    int32_t r[4], cl[4];
    const uint64_t rva = clips_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    prc = clip_read_rect_16(rva, r);
    if (prc < 0) return prc;
    if (!clip_clamp_rect(r, bounds_w, bounds_h, cl)) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
    const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)s_stride + (int64_t)cl[0] * 4);
    prc = gva_preflight_rect_rw(dva, (int64_t)d_stride, sva, (int64_t)s_stride, cl[2] * 4, cl[3]);
    if (prc < 0) return prc;
    uint64_t aoffs[2];
    if (gva_ps_rw_span(dva, rva, cl[2] * 4 < 16 ? cl[2] * 4 : 16, aoffs) <= 0) return 1;
  }
  for (int32_t i = 0; i < clip_count; ++i) {
    int32_t r[4], cl[4];
    const uint64_t rva = clips_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    prc = clip_read_rect_16(rva, r);
    if (prc < 0) return prc;
    if (!clip_clamp_rect(r, bounds_w, bounds_h, cl)) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
    const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)s_stride + (int64_t)cl[0] * 4);
    const int32_t rc = kwfex_z3e_copy_rect_32_memmove(dva, sva, cl[2], cl[3], d_stride, s_stride);
    if (rc != 0) return rc;
  }
  return 0;
}

/* Single-call multi-clip-rect atomic GDI AlphaBlend 8888 (variant=1). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_clipped_blend_8888(
    uint64_t dst_va, uint64_t src_va, int32_t stride,
    int32_t bounds_w, int32_t bounds_h,
    uint64_t clips_va, int32_t clip_count,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  if (clip_count < 0 || bounds_w < 0 || bounds_h < 0 || (stride & 3) != 0) return 2;
  if (clip_count == 0 || bounds_w == 0 || bounds_h == 0) return 0;
  int32_t prc = gva_preflight_read_span(clips_va, (uint64_t)(uint32_t)clip_count * UINT64_C(16));
  if (prc < 0) return prc;
  if (clip_count <= 64) {
    int32_t clamped[64][4];
    clip_span_t cspans[4];
    int32_t n_valid = 0, n_sp = 0, had_straddle = 0;
    prc = clip_cache_rects(clips_va, clip_count, bounds_w, bounds_h, clamped, &n_valid, cspans, &n_sp, &had_straddle);
    if (prc < 0) return prc;
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *cl = clamped[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)stride + (int64_t)cl[0] * 4);
      const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)stride + (int64_t)cl[0] * 4);
      prc = gva_preflight_rect_rw(dva, (int64_t)stride, sva, (int64_t)stride, cl[2] * 4, cl[3]);
      if (prc < 0) return prc;
      const int32_t orc = clip_check_dst_vs_spans(dva, cl[2] * 4, clips_va, cspans, n_sp, had_straddle);
      if (orc != 0) return orc;
    }
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *cl = clamped[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)stride + (int64_t)cl[0] * 4);
      const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)stride + (int64_t)cl[0] * 4);
      const int32_t rc = blend_8888_v128_nopf(dva, sva, cl[2], cl[3], stride, stride, const_alpha, alpha_fmt, src_compression);
      if (rc != 0) return rc;
    }
    return 0;
  }
  for (int32_t i = 0; i < clip_count; ++i) {
    int32_t r[4], cl[4];
    const uint64_t rva = clips_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    prc = clip_read_rect_16(rva, r);
    if (prc < 0) return prc;
    if (!clip_clamp_rect(r, bounds_w, bounds_h, cl)) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)stride + (int64_t)cl[0] * 4);
    const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)stride + (int64_t)cl[0] * 4);
    prc = gva_preflight_rect_rw(dva, (int64_t)stride, sva, (int64_t)stride, cl[2] * 4, cl[3]);
    if (prc < 0) return prc;
    uint64_t aoffs[2];
    if (gva_ps_rw_span(dva, rva, cl[2] * 4 < 16 ? cl[2] * 4 : 16, aoffs) <= 0) return 1;
  }
  for (int32_t i = 0; i < clip_count; ++i) {
    int32_t r[4], cl[4];
    const uint64_t rva = clips_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    prc = clip_read_rect_16(rva, r);
    if (prc < 0) return prc;
    if (!clip_clamp_rect(r, bounds_w, bounds_h, cl)) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)stride + (int64_t)cl[0] * 4);
    const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)stride + (int64_t)cl[0] * 4);
    const int32_t rc = blend_8888_v128_nopf(dva, sva, cl[2], cl[3], stride, stride, const_alpha, alpha_fmt, src_compression);
    if (rc != 0) return rc;
  }
  return 0;
}

/* Single-call multi-clip-rect atomic GDI AlphaBlend 32 (variant=2, RGB888/BGR888). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_clipped_blend_32(
    uint64_t dst_va, uint64_t src_va, int32_t d_stride, int32_t s_stride,
    int32_t bounds_w, int32_t bounds_h,
    uint64_t clips_va, int32_t clip_count,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (clip_count < 0 || bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  if (clip_count == 0 || bounds_w == 0 || bounds_h == 0) return 0;
  int32_t prc = gva_preflight_read_span(clips_va, (uint64_t)(uint32_t)clip_count * UINT64_C(16));
  if (prc < 0) return prc;
  if (clip_count <= 64) {
    int32_t clamped[64][4];
    clip_span_t cspans[4];
    int32_t n_valid = 0, n_sp = 0, had_straddle = 0;
    prc = clip_cache_rects(clips_va, clip_count, bounds_w, bounds_h, clamped, &n_valid, cspans, &n_sp, &had_straddle);
    if (prc < 0) return prc;
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *cl = clamped[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
      const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)s_stride + (int64_t)cl[0] * 4);
      prc = gva_preflight_rect_rw(dva, (int64_t)d_stride, sva, (int64_t)s_stride, cl[2] * 4, cl[3]);
      if (prc < 0) return prc;
      const int32_t orc = clip_check_dst_vs_spans(dva, cl[2] * 4, clips_va, cspans, n_sp, had_straddle);
      if (orc != 0) return orc;
    }
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *cl = clamped[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
      const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)s_stride + (int64_t)cl[0] * 4);
      const int32_t rc = blend_32_v128_nopf(
          dva, sva, cl[2], cl[3], d_stride, s_stride,
          r_shift, g_shift, b_shift, r_len, g_len, b_len, const_alpha, alpha_fmt);
      if (rc != 0) return rc;
    }
    return 0;
  }
  for (int32_t i = 0; i < clip_count; ++i) {
    int32_t r[4], cl[4];
    const uint64_t rva = clips_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    prc = clip_read_rect_16(rva, r);
    if (prc < 0) return prc;
    if (!clip_clamp_rect(r, bounds_w, bounds_h, cl)) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
    const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)s_stride + (int64_t)cl[0] * 4);
    prc = gva_preflight_rect_rw(dva, (int64_t)d_stride, sva, (int64_t)s_stride, cl[2] * 4, cl[3]);
    if (prc < 0) return prc;
    uint64_t aoffs[2];
    if (gva_ps_rw_span(dva, rva, cl[2] * 4 < 16 ? cl[2] * 4 : 16, aoffs) <= 0) return 1;
  }
  for (int32_t i = 0; i < clip_count; ++i) {
    int32_t r[4], cl[4];
    const uint64_t rva = clips_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    prc = clip_read_rect_16(rva, r);
    if (prc < 0) return prc;
    if (!clip_clamp_rect(r, bounds_w, bounds_h, cl)) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
    const uint64_t sva = src_va + (uint64_t)((int64_t)cl[1] * (int64_t)s_stride + (int64_t)cl[0] * 4);
    const int32_t rc = blend_32_v128_nopf(
        dva, sva, cl[2], cl[3], d_stride, s_stride,
        r_shift, g_shift, b_shift, r_len, g_len, b_len, const_alpha, alpha_fmt);
    if (rc != 0) return rc;
  }
  return 0;
}

/* Exact Wine Bresenham DDA state yielding the single winning source index per dst index
 * (prevents double-blending / transparent-key leaks during downscaling!). */
typedef struct {
  int32_t err, a1, a2, len, st;
  int32_t i, s, d;
} z3e_dda_t;

static inline void z3e_dda_init(z3e_dda_t *p, int32_t dl, int32_t sl) {
  if (sl > dl) {
    p->err = 3 * dl - 2 * sl; p->a1 = 2 * dl - 2 * sl; p->a2 = 2 * dl; p->len = sl; p->st = 0;
  } else {
    p->err = 3 * sl - 2 * dl; p->a1 = 2 * sl - 2 * dl; p->a2 = 2 * sl; p->len = dl; p->st = 1;
  }
  p->i = 0; p->s = 0; p->d = 0;
}

static inline int32_t z3e_dda_next_src(z3e_dda_t *p) {
  if (p->st) {
    const int32_t sy = p->s;
    if (p->err > 0) { p->s++; p->err += p->a1; } else p->err += p->a2;
    p->d++; p->i++;
    return sy;
  }
  while (p->i < p->len) {
    const int32_t sy = p->s++;
    const int last = (p->i == p->len - 1);
    const int emit = (p->err > 0) || last;
    if (p->err > 0) { p->d++; p->err += p->a1; } else p->err += p->a2;
    p->i++;
    if (emit) return sy;
  }
  return p->s - 1;
}

__attribute__((noinline))
static int32_t dda_sample_row_chunk(
    uint64_t s_row_va, int32_t src_w, z3e_dda_t *hp,
    uint32_t *out, int32_t count,
    uint64_t d_off, uint64_t d_end) {
  uint64_t cur_va = 0, cur_off = 0;
  int32_t cur_len = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < count; ++k) {
    int32_t sx = z3e_dda_next_src(hp);
    if (sx < 0) sx = 0;
    else if (sx >= src_w) sx = src_w - 1;
    const uint64_t pva = s_row_va + (uint64_t)(uint32_t)sx * UINT64_C(4);
    if (cur_len == 0 || pva < cur_va || pva + 4u > cur_va + (uint64_t)(uint32_t)cur_len) {
      const int32_t rem_b = (src_w - sx) * 4;
      const int32_t req = rem_b > 65536 ? 65536 : rem_b;
      uint64_t off = 0;
      const int32_t got = gva_ps_read_span(pva, req, &off);
      if (got >= 4) {
        if (d_end > off && off + (uint64_t)(uint32_t)got > d_off) return 1;
        cur_va = pva; cur_off = off; cur_len = got;
      } else {
        uint32_t px = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) {
          uint64_t bo = 0;
          if (gva_ps_read_span(pva + b, 1, &bo) < 1) return -1;
          if (d_end > bo && bo + 1u > d_off) return 1;
          px |= (back_load_u8(bo) << (b * 8u));
        }
        out[k] = px;
        continue;
      }
    }
    out[k] = back_load_u32(cur_off + (pva - cur_va));
  }
  return 0;
}

__attribute__((noinline))
static int32_t dda_sample_row_chunk_sc(
    gva_span_cache_t *s_sc,
    uint64_t s_row_va, int32_t src_w, z3e_dda_t *hp,
    uint32_t *out, int32_t count,
    uint64_t d_off, uint64_t d_end) {
  uint64_t cur_va = 0, cur_off = 0;
  uint64_t cur_len = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < count; ++k) {
    int32_t sx = z3e_dda_next_src(hp);
    if (sx < 0) sx = 0;
    else if (sx >= src_w) sx = src_w - 1;
    const uint64_t pva = s_row_va + (uint64_t)(uint32_t)sx * UINT64_C(4);
    if (cur_len < 4u || (pva - cur_va) > cur_len || 4u > cur_len - (pva - cur_va)) {
      const int32_t rem_b = (src_w - sx) * 4;
      const int32_t req = rem_b > 65536 ? 65536 : rem_b;
      uint64_t off = 0;
      const int32_t got = gva_sc_read(s_sc, pva, req, &off);
      if (got >= 4) {
        if (d_end > off && off + (uint64_t)(uint32_t)got > d_off) return 1;
        cur_va = pva; cur_off = off; cur_len = (uint64_t)(uint32_t)got;
      } else {
        uint32_t px = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) {
          uint64_t bo = 0;
          if (gva_sc_read(s_sc, pva + b, 1, &bo) < 1) return -1;
          if (d_end > bo && bo + 1u > d_off) return 1;
          px |= (back_load_u8(bo) << (b * 8u));
        }
        out[k] = px;
        continue;
      }
    }
    out[k] = back_load_u32(cur_off + (pva - cur_va));
  }
  return 0;
}

static void blend_8888_strip_v128(
    uint64_t d, const uint32_t *srow, int32_t c_px,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t vinv_ca = wasm_i16x8_splat((int16_t)(255 - const_alpha));
  const v128_t vm_a255 = wasm_i16x8_make(0, 0, 0, 255, 0, 0, 0, 255);
  const uint8_t *sb = (const uint8_t *)srow;
  const int32_t chunk = c_px * 4;
  const int32_t vend = chunk & ~15;
  int32_t i = 0;
  if (alpha_fmt & Z3E_AC_SRC_ALPHA) {
    if (const_alpha == 255u) {
      for (; i < vend; i += 16) {
        const v128_t dv = back_load_v128(d + (uint64_t)i);
        const v128_t sv = wasm_v128_load(sb + i);
        const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv), d23 = wasm_u16x8_extend_high_u8x16(dv);
        const v128_t s01 = wasm_u16x8_extend_low_u8x16(sv), s23 = wasm_u16x8_extend_high_u8x16(sv);
        const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
        const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
        const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
        const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
        back_store_v128(d + (uint64_t)i, pack_wine_or_4px(r01, r23));
      }
    } else {
      for (; i < vend; i += 16) {
        const v128_t dv = back_load_v128(d + (uint64_t)i);
        const v128_t sv = wasm_v128_load(sb + i);
        const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv), d23 = wasm_u16x8_extend_high_u8x16(dv);
        const v128_t s01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca));
        const v128_t s23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca));
        const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
        const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
        const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
        const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
        back_store_v128(d + (uint64_t)i, pack_wine_or_4px(r01, r23));
      }
    }
  } else if (src_compression == Z3E_BI_RGB) {
    for (; i < vend; i += 16) {
      const v128_t dv = back_load_v128(d + (uint64_t)i);
      const v128_t sv = wasm_v128_load(sb + i);
      const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
          wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca),
          wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), vinv_ca)));
      const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
          wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca),
          wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), vinv_ca)));
      back_store_v128(d + (uint64_t)i, wasm_u8x16_narrow_i16x8(r01, r23));
    }
  } else {
    for (; i < vend; i += 16) {
      const v128_t dv = back_load_v128(d + (uint64_t)i);
      const v128_t sv = wasm_v128_load(sb + i);
      const v128_t s01 = wasm_v128_or(wasm_u16x8_extend_low_u8x16(sv), vm_a255);
      const v128_t s23 = wasm_v128_or(wasm_u16x8_extend_high_u8x16(sv), vm_a255);
      const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
          wasm_i16x8_mul(s01, vca),
          wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), vinv_ca)));
      const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
          wasm_i16x8_mul(s23, vca),
          wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), vinv_ca)));
      back_store_v128(d + (uint64_t)i, wasm_u8x16_narrow_i16x8(r01, r23));
    }
  }
  for (; i < chunk; i += 4) {
    const uint64_t da = d + (uint64_t)i;
    back_store_u32(da, kwfex_z3e_blend_8888_tail_px(
        back_load_u32(da), srow[i >> 2], const_alpha, alpha_fmt, src_compression));
  }
}

static void blend_32_strip_v128(
    uint64_t d, const uint32_t *srow, int32_t c_px,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    uint8_t const_alpha, uint8_t alpha_fmt, int is_rgb888, int is_bgr888) {
  const int32_t chunk = c_px * 4;
  int32_t i = 0;
  if (is_rgb888 || is_bgr888) {
    const v128_t v255 = wasm_i16x8_splat(255);
    const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
    const v128_t vinv_ca = wasm_i16x8_splat((int16_t)(255 - const_alpha));
    const v128_t vmask_rgb = wasm_i32x4_splat(0x00ffffff);
    const uint8_t *sb = (const uint8_t *)srow;
    const int32_t vend = chunk & ~15;
    if (alpha_fmt & Z3E_AC_SRC_ALPHA) {
      if (const_alpha == 255u) {
        for (; i < vend; i += 16) {
          v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = wasm_v128_load(sb + i);
          if (is_bgr888) dv = wasm_i8x16_shuffle(dv, dv, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
          const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv), d23 = wasm_u16x8_extend_high_u8x16(dv);
          const v128_t s01 = wasm_u16x8_extend_low_u8x16(sv), s23 = wasm_u16x8_extend_high_u8x16(sv);
          const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
          const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
          const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
          const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
          v128_t out = wasm_v128_and(pack_wine_or_4px(r01, r23), vmask_rgb);
          if (is_bgr888) out = wasm_i8x16_shuffle(out, out, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
          back_store_v128(d + (uint64_t)i, out);
        }
      } else {
        for (; i < vend; i += 16) {
          v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = wasm_v128_load(sb + i);
          if (is_bgr888) dv = wasm_i8x16_shuffle(dv, dv, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
          const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv), d23 = wasm_u16x8_extend_high_u8x16(dv);
          const v128_t s01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca));
          const v128_t s23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca));
          const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
          const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
          const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
          const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
          v128_t out = wasm_v128_and(pack_wine_or_4px(r01, r23), vmask_rgb);
          if (is_bgr888) out = wasm_i8x16_shuffle(out, out, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
          back_store_v128(d + (uint64_t)i, out);
        }
      }
    } else {
      for (; i < vend; i += 16) {
        v128_t dv = back_load_v128(d + (uint64_t)i);
        const v128_t sv = wasm_v128_load(sb + i);
        if (is_bgr888) dv = wasm_i8x16_shuffle(dv, dv, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), vinv_ca)));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), vinv_ca)));
        v128_t out = wasm_v128_and(wasm_u8x16_narrow_i16x8(r01, r23), vmask_rgb);
        if (is_bgr888) out = wasm_i8x16_shuffle(out, out, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
        back_store_v128(d + (uint64_t)i, out);
      }
    }
  }
  for (; i < chunk; i += 4) {
    const uint64_t da = d + (uint64_t)i;
    back_store_u32(da, kwfex_z3e_blend_32_tail_px(
        back_load_u32(da), srow[i >> 2], r_shift, g_shift, b_shift, const_alpha, alpha_fmt));
  }
}

static void transparent_strip_v128(uint64_t d, const uint32_t *srow, int32_t c_px, uint32_t key) {
  const v128_t vmask = wasm_i32x4_splat(0x00ffffff);
  const v128_t vkey  = wasm_i32x4_splat((int32_t)key);
  const uint8_t *sb = (const uint8_t *)srow;
  const int32_t chunk = c_px * 4;
  int32_t i = 0;
  for (; i + 16 <= chunk; i += 16) {
    const uint64_t da = d + (uint64_t)i;
    const v128_t sv = wasm_v128_load(sb + i);
    const v128_t dv = back_load_v128(da);
    back_store_v128(da, wasm_v128_bitselect(dv, sv, wasm_i32x4_eq(wasm_v128_and(sv, vmask), vkey)));
  }
  for (; i < chunk; i += 4) {
    const uint32_t spx = srow[i >> 2];
    if ((spx & 0x00ffffffu) != key) back_store_u32(d + (uint64_t)i, spx);
  }
}

/* Scaled GDI AlphaBlend 8888 (exact Wine Bresenham DDA + 256-px stack strip v128 + 1:1 fast path). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_stretch_8888(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, dst_w * 4, dst_h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, src_w * 4, src_h);
  if (prc < 0) return prc;
  if (dst_w == src_w && dst_h == src_h) {
    return blend_8888_v128_nopf(dst_va, src_va, dst_w, dst_h, d_stride, s_stride, const_alpha, alpha_fmt, src_compression);
  }
  _Alignas(16) uint32_t srow[256];
  gva_span_cache_t d_sc;
  gva_sc_init(&d_sc, dst_va, dst_w * 4, dst_h, d_stride);
  z3e_dda_t vp;
  z3e_dda_init(&vp, dst_h, src_h);
  for (int32_t dy = 0; dy < dst_h; ++dy) {
    int32_t sy = z3e_dda_next_src(&vp);
    if (sy < 0) sy = 0;
    else if (sy >= src_h) sy = src_h - 1;
    const uint64_t d_row_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    const uint64_t s_row_va = src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
    z3e_dda_t hp;
    z3e_dda_init(&hp, dst_w, src_w);
    int32_t x = 0;
    while (x < dst_w) {
      const uint64_t dva = d_row_va + (uint64_t)(uint32_t)x * UINT64_C(4);
      const int32_t rem_px = dst_w - x;
      uint64_t d_off = 0;
      const int32_t d_n = gva_sc_write(&d_sc, dva, rem_px > 256 ? 1024 : rem_px * 4, &d_off);
      if (d_n < 0) return d_n;
      if (d_n < 4) {
        uint64_t bo[4] = {0, 0, 0, 0};
        uint32_t dpx = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) {
          if (gva_ps_write(dva + b, 1, &bo[b]) < 1) return -1;
          dpx |= (back_load_u8(bo[b]) << (b * 8u));
        }
        uint32_t spx = 0;
        const int32_t src_rc = dda_sample_row_chunk(s_row_va, src_w, &hp, &spx, 1, bo[0], bo[0] + 1u);
        if (src_rc != 0) return src_rc;
        const uint32_t out = kwfex_z3e_blend_8888_tail_px(dpx, spx, const_alpha, alpha_fmt, src_compression);
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) back_store_u8(bo[b], (out >> (b * 8u)) & 0xffu);
        x += 1;
        continue;
      }
      int32_t c_px = d_n >> 2;
      if (c_px > 256) c_px = 256;
      if (c_px > rem_px) c_px = rem_px;
      const int32_t src_rc = dda_sample_row_chunk(
          s_row_va, src_w, &hp, srow, c_px, d_off, d_off + (uint64_t)(uint32_t)c_px * UINT64_C(4));
      if (src_rc != 0) return src_rc;
      blend_8888_strip_v128(d_off, srow, c_px, const_alpha, alpha_fmt, src_compression);
      x += c_px;
    }
  }
  return 0;
}

/* Scaled GDI AlphaBlend 32 (RGB888/BGR888 v128 + 8-bit shifted masks, exact Wine Bresenham DDA). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_stretch_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      r_len != 8 || g_len != 8 || b_len != 8 ||
      r_shift < 0 || r_shift > 24 || g_shift < 0 || g_shift > 24 || b_shift < 0 || b_shift > 24) return 2;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, dst_w * 4, dst_h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, src_w * 4, src_h);
  if (prc < 0) return prc;
  if (dst_w == src_w && dst_h == src_h) {
    return blend_32_v128_nopf(dst_va, src_va, dst_w, dst_h, d_stride, s_stride,
                              r_shift, g_shift, b_shift, r_len, g_len, b_len, const_alpha, alpha_fmt);
  }
  const int is_rgb888 = (r_shift == 16 && g_shift == 8 && b_shift == 0);
  const int is_bgr888 = (r_shift == 0 && g_shift == 8 && b_shift == 16);
  _Alignas(16) uint32_t srow[256];
  gva_span_cache_t d_sc;
  gva_sc_init(&d_sc, dst_va, dst_w * 4, dst_h, d_stride);
  z3e_dda_t vp;
  z3e_dda_init(&vp, dst_h, src_h);
  for (int32_t dy = 0; dy < dst_h; ++dy) {
    int32_t sy = z3e_dda_next_src(&vp);
    if (sy < 0) sy = 0;
    else if (sy >= src_h) sy = src_h - 1;
    const uint64_t d_row_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    const uint64_t s_row_va = src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
    z3e_dda_t hp;
    z3e_dda_init(&hp, dst_w, src_w);
    int32_t x = 0;
    while (x < dst_w) {
      const uint64_t dva = d_row_va + (uint64_t)(uint32_t)x * UINT64_C(4);
      const int32_t rem_px = dst_w - x;
      uint64_t d_off = 0;
      const int32_t d_n = gva_sc_write(&d_sc, dva, rem_px > 256 ? 1024 : rem_px * 4, &d_off);
      if (d_n < 0) return d_n;
      if (d_n < 4) {
        uint64_t bo[4] = {0, 0, 0, 0};
        uint32_t dpx = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) {
          if (gva_ps_write(dva + b, 1, &bo[b]) < 1) return -1;
          dpx |= (back_load_u8(bo[b]) << (b * 8u));
        }
        uint32_t spx = 0;
        const int32_t src_rc = dda_sample_row_chunk(s_row_va, src_w, &hp, &spx, 1, bo[0], bo[0] + 1u);
        if (src_rc != 0) return src_rc;
        const uint32_t out = kwfex_z3e_blend_32_tail_px(dpx, spx, r_shift, g_shift, b_shift, const_alpha, alpha_fmt);
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) back_store_u8(bo[b], (out >> (b * 8u)) & 0xffu);
        x += 1;
        continue;
      }
      int32_t c_px = d_n >> 2;
      if (c_px > 256) c_px = 256;
      if (c_px > rem_px) c_px = rem_px;
      const int32_t src_rc = dda_sample_row_chunk(
          s_row_va, src_w, &hp, srow, c_px, d_off, d_off + (uint64_t)(uint32_t)c_px * UINT64_C(4));
      if (src_rc != 0) return src_rc;
      blend_32_strip_v128(d_off, srow, c_px, r_shift, g_shift, b_shift, const_alpha, alpha_fmt, is_rgb888, is_bgr888);
      x += c_px;
    }
  }
  return 0;
}

/* Scaled GDI TransparentBlt 32 (exact Wine Bresenham DDA + 256-px stack strip v128.bitselect). */
static int32_t transparent_stretch_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h,
    uint32_t transparent_color,
    gva_batch_span_cache_t *bsc) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  int32_t prc = batch_preflight_w(bsc, dst_va, dst_w * 4, dst_h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, src_w * 4, src_h, s_stride);
  if (prc < 0) return prc;
  if (dst_w == src_w && dst_h == src_h) {
    return transparent_blit_32_nopf_bsc(dst_va, d_stride, src_va, s_stride, dst_w, dst_h, transparent_color, bsc);
  }
  const uint32_t key = transparent_color & 0x00ffffffu;
  _Alignas(16) uint32_t srow[256];
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, dst_w * 4, dst_h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, src_w * 4, src_h, s_stride, bsc);
  z3e_dda_t vp;
  z3e_dda_init(&vp, dst_h, src_h);
  for (int32_t dy = 0; dy < dst_h; ++dy) {
    int32_t sy = z3e_dda_next_src(&vp);
    if (sy < 0) sy = 0;
    else if (sy >= src_h) sy = src_h - 1;
    const uint64_t d_row_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    const uint64_t s_row_va = src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
    z3e_dda_t hp;
    z3e_dda_init(&hp, dst_w, src_w);
    int32_t x = 0;
    while (x < dst_w) {
      const uint64_t dva = d_row_va + (uint64_t)(uint32_t)x * UINT64_C(4);
      const int32_t rem_px = dst_w - x;
      uint64_t d_off = 0;
      const int32_t d_n = gva_sc_write(&d_sc, dva, rem_px > 256 ? 1024 : rem_px * 4, &d_off);
      if (d_n < 0) return d_n;
      if (d_n < 4) {
        uint64_t bo[4] = {0, 0, 0, 0};
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) {
          if (gva_ps_write(dva + b, 1, &bo[b]) < 1) return -1;
        }
        uint32_t spx = 0;
        const int32_t src_rc = dda_sample_row_chunk_sc(&s_sc, s_row_va, src_w, &hp, &spx, 1, bo[0], bo[0] + 1u);
        if (src_rc != 0) return src_rc;
        if ((spx & 0x00ffffffu) != key) {
          #pragma clang loop vectorize(disable) unroll(disable)
          for (uint32_t b = 0; b < 4u; ++b) back_store_u8(bo[b], (spx >> (b * 8u)) & 0xffu);
        }
        x += 1;
        continue;
      }
      int32_t c_px = d_n >> 2;
      if (c_px > 256) c_px = 256;
      if (c_px > rem_px) c_px = rem_px;
      const int32_t src_rc = dda_sample_row_chunk_sc(
          &s_sc, s_row_va, src_w, &hp, srow, c_px, d_off, d_off + (uint64_t)(uint32_t)c_px * UINT64_C(4));
      if (src_rc != 0) return src_rc;
      transparent_strip_v128(d_off, srow, c_px, key);
      x += c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_transparent_stretch_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h,
    uint32_t transparent_color) {
  return transparent_stretch_32_bsc(
      dst_va, d_stride, src_va, s_stride, dst_w, dst_h, src_w, src_h, transparent_color, NULL);
}

static int32_t copy_rect_32_memmove_bsc(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    gva_batch_span_cache_t *bsc);

static int32_t rop3_blit_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    uint32_t pat_color, uint32_t rop3_code,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0) return 2;
  switch (rop3_code) {
    case 0x00u: case 0x55u: case 0x5Au: case 0xF0u: case 0xFFu: {
      const int32_t row_bytes = w * 4;
      const int32_t prc = batch_preflight_w(bsc, dst_va, row_bytes, h, d_stride);
      if (prc < 0) return prc;
      gva_span_cache_t d_sc;
      gva_sc_init_bsc(&d_sc, dst_va, row_bytes, h, d_stride, bsc);
      if (rop3_code == 0x00u) return fill_rect_sc(&d_sc, dst_va, w, h, d_stride, 0u);
      if (rop3_code == 0xFFu) return fill_rect_sc(&d_sc, dst_va, w, h, d_stride, 0xffffffffu);
      if (rop3_code == 0xF0u) return fill_rect_sc(&d_sc, dst_va, w, h, d_stride, pat_color);
      const int32_t is_contig = (d_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
      const int32_t rows = is_contig ? 1 : h;
      const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
      const v128_t vp = wasm_i32x4_splat((int32_t)pat_color);
      for (int32_t y = 0; y < rows; ++y) {
        uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
        int32_t rem = rlen;
        while (rem > 0) {
          uint64_t d = 0;
          const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d);
          if (n < 4) return 1;
          const int32_t chunk = n & ~3;
          int32_t i = 0;
          const int32_t vend = chunk & ~15;
          if (rop3_code == 0x55u) {
            for (; i < vend; i += 16) back_store_v128(d + (uint64_t)i, wasm_v128_not(back_load_v128(d + (uint64_t)i)));
            for (; i < chunk; i += 4) back_store_u32(d + (uint64_t)i, ~back_load_u32(d + (uint64_t)i));
          } else {
            for (; i < vend; i += 16) back_store_v128(d + (uint64_t)i, wasm_v128_xor(back_load_v128(d + (uint64_t)i), vp));
            for (; i < chunk; i += 4) back_store_u32(d + (uint64_t)i, back_load_u32(d + (uint64_t)i) ^ pat_color);
          }
          d_va += (uint64_t)(uint32_t)chunk;
          rem -= chunk;
        }
      }
      return 0;
    }
    case 0x11u: case 0x33u: case 0x44u: case 0x66u:
    case 0x88u: case 0xBBu: case 0xC0u: case 0xCCu: case 0xEEu:
      break;
    default:
      return 1; /* Unsupported ROP3: fail-closed with zero writes */
  }
  if ((s_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  if (rop3_code == 0xCCu) {
    return copy_rect_32_memmove_bsc(dst_va, src_va, w, h, d_stride, s_stride, bsc);
  }
  const v128_t vp = wasm_i32x4_splat((int32_t)pat_color);
  const int rev_y = (d_stride > 0 && s_stride > 0 && dst_va > src_va) ||
                    (d_stride < 0 && s_stride < 0 && dst_va < src_va);
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, row_bytes, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va, row_bytes, h, s_stride, bsc);
  if (rev_y) { d_sc.rev = 1; s_sc.rev = 1; }
  for (int32_t yi = 0; yi < h; ++yi) {
    const int32_t y = rev_y ? (h - 1 - yi) : yi;
    const uint64_t d_row = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t s_row = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    if (d_row > s_row && d_row < s_row + (uint64_t)(uint32_t)row_bytes) {
      /* Exact right-to-left safe overlap across [0, row_bytes) (handles cross-page straddles). */
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t x = row_bytes - 4; x >= 0; x -= 4) {
        uint64_t r_offs[2];
        const uint64_t rx_d = d_row + (uint64_t)(uint32_t)x;
        const uint64_t rx_s = s_row + (uint64_t)(uint32_t)x;
        if (gva_ps_copy_overlap(rx_d, rx_s, 4, r_offs) < 4) return 1;
        const uint32_t dv = back_load_u32(r_offs[0]), sv = back_load_u32(r_offs[1]);
        uint32_t ov = 0;
        switch (rop3_code) {
          case 0x11u: ov = ~(dv | sv); break;
          case 0x33u: ov = ~sv; break;
          case 0x44u: ov = sv & ~dv; break;
          case 0x66u: ov = dv ^ sv; break;
          case 0x88u: ov = dv & sv; break;
          case 0xBBu: ov = dv | ~sv; break;
          case 0xC0u: ov = sv & pat_color; break;
          case 0xEEu: ov = dv | sv; break;
          default: break;
        }
        back_store_u32(r_offs[0], ov);
      }
      continue;
    }
    int32_t done = 0;
    while (done < row_bytes) {
      const int32_t rem = row_bytes - done;
      const uint64_t d_va = d_row + (uint64_t)(uint32_t)done;
      const uint64_t s_va = s_row + (uint64_t)(uint32_t)done;
      uint64_t d = 0, s = 0;
      const int32_t dn = gva_sc_write(&d_sc, d_va, rem, &d);
      if (dn < 4) return 1;
      const int32_t sn = gva_sc_read(&s_sc, s_va, rem, &s);
      if (sn < 4) return 1;
      const int32_t chunk = ((dn < sn) ? dn : sn) & ~3;
      const int partial_ov = (d != s && d + (uint64_t)(uint32_t)chunk > s && s + (uint64_t)(uint32_t)chunk > d);
      if (partial_ov && d > s) {
        /* Rare cross-VA backing-alias overlap where d > s: exact right-to-left safe fallback. */
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t x = row_bytes - 4; x >= done; x -= 4) {
          uint64_t r_offs[2];
          const uint64_t rx_d = d_row + (uint64_t)(uint32_t)x;
          const uint64_t rx_s = s_row + (uint64_t)(uint32_t)x;
          if (gva_ps_copy_overlap(rx_d, rx_s, 4, r_offs) < 4) return 1;
          const uint32_t dv = back_load_u32(r_offs[0]), sv = back_load_u32(r_offs[1]);
          uint32_t ov = 0;
          switch (rop3_code) {
            case 0x11u: ov = ~(dv | sv); break;
            case 0x33u: ov = ~sv; break;
            case 0x44u: ov = sv & ~dv; break;
            case 0x66u: ov = dv ^ sv; break;
            case 0x88u: ov = dv & sv; break;
            case 0xBBu: ov = dv | ~sv; break;
            case 0xC0u: ov = sv & pat_color; break;
            case 0xEEu: ov = dv | sv; break;
            default: break;
          }
          back_store_u32(r_offs[0], ov);
        }
        break;
      }
      if (partial_ov) {
        /* Forward scalar left-to-right safe overlap (d < s). */
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t k = 0; k < chunk; k += 4) {
          const uint64_t da = d + (uint64_t)k, sa = s + (uint64_t)k;
          const uint32_t dv = back_load_u32(da), sv = back_load_u32(sa);
          uint32_t ov = 0;
          switch (rop3_code) {
            case 0x11u: ov = ~(dv | sv); break;
            case 0x33u: ov = ~sv; break;
            case 0x44u: ov = sv & ~dv; break;
            case 0x66u: ov = dv ^ sv; break;
            case 0x88u: ov = dv & sv; break;
            case 0xBBu: ov = dv | ~sv; break;
            case 0xC0u: ov = sv & pat_color; break;
            case 0xEEu: ov = dv | sv; break;
            default: break;
          }
          back_store_u32(da, ov);
        }
        done += chunk;
        continue;
      }
      switch (rop3_code) {
        case 0x11u: ROP_V128_LOOP(wasm_v128_not(wasm_v128_or(dv, sv)), ~(dv | sv)); break;
        case 0x33u: ROP_V128_LOOP(wasm_v128_not(sv), ~sv); break;
        case 0x44u: ROP_V128_LOOP(wasm_v128_andnot(sv, dv), sv & ~dv); break;
        case 0x66u: ROP_V128_LOOP(wasm_v128_xor(dv, sv), dv ^ sv); break;
        case 0x88u: ROP_V128_LOOP(wasm_v128_and(dv, sv), dv & sv); break;
        case 0xBBu: ROP_V128_LOOP(wasm_v128_or(dv, wasm_v128_not(sv)), dv | ~sv); break;
        case 0xC0u: ROP_V128_LOOP(wasm_v128_and(sv, vp), sv & pat_color); break;
        case 0xEEu: ROP_V128_LOOP(wasm_v128_or(dv, sv), dv | sv); break;
        default: break;
      }
      done += chunk;
    }
  }
  return 0;
}

/* Unified ternary BitBlt ROP3 dispatcher (top 14 Win32 GDI ROP3 codes in pure v128 bitwise SIMD).
 * Supports exact solid pat_color, dst-only ops (src_va ignored), overlap-safe SRCCOPY/binary ops,
 * hoisted gva_span_cache_t + fragmented-PFN safety, atomic upfront 2D preflight (dummy_writes=0),
 * and fail-closed rc=1 for unsupported ROP3 codes. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_rop3_blit_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    uint32_t pat_color, uint32_t rop3_code) {
  return rop3_blit_32_bsc(dst_va, d_stride, src_va, s_stride, w, h, pat_color, rop3_code, NULL);
}

/* HALFTONE / bilinear 32-bpp StretchBlt (upscaling & downscaling, 1:1 fast path to memmove).
 * Reuses exact 8.8 fixed-point i16x8 SIMD bilinear_stretch_32 with upfront atomic 2D preflight. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_halftone_stretch_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, dst_w * 4, dst_h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, src_w * 4, src_h);
  if (prc < 0) return prc;
  if (dst_w == src_w && dst_h == src_h) {
    return kwfex_z3e_copy_rect_32_memmove(dst_va, src_va, dst_w, dst_h, d_stride, s_stride);
  }
  return kwfex_z3e_bilinear_stretch_32(dst_va, d_stride, src_va, s_stride, dst_w, dst_h, src_w, src_h);
}

static inline int32_t z3e_pos_mod(int32_t a, int32_t m) {
  const int32_t r = a % m;
  return r < 0 ? r + m : r;
}

__attribute__((noinline))
static int32_t tile_read_pat_row(
    uint64_t p_row_va, int32_t pat_w, uint32_t *out, uint64_t d_off, uint64_t d_end) {
  uint64_t cur_va = 0, cur_off = 0;
  int32_t cur_len = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t px = 0; px < pat_w; ++px) {
    const uint64_t pva = p_row_va + (uint64_t)(uint32_t)px * UINT64_C(4);
    if (cur_len == 0 || pva < cur_va || pva + 4u > cur_va + (uint64_t)(uint32_t)cur_len) {
      const int32_t rem_b = (pat_w - px) * 4;
      const int32_t req = rem_b > 65536 ? 65536 : rem_b;
      uint64_t off = 0;
      const int32_t got = gva_ps_read_span(pva, req, &off);
      if (got >= 4) {
        if (d_end > off && off + (uint64_t)(uint32_t)got > d_off) return 1;
        cur_va = pva; cur_off = off; cur_len = got;
      } else {
        uint32_t val = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) {
          uint64_t bo = 0;
          if (gva_ps_read_span(pva + b, 1, &bo) < 1) return -1;
          if (d_end > bo && bo + 1u > d_off) return 1;
          val |= (back_load_u8(bo) << (b * 8u));
        }
        out[px] = val;
        continue;
      }
    }
    out[px] = back_load_u32(cur_off + (pva - cur_va));
  }
  return 0;
}

__attribute__((noinline))
static void tile_expand_row(const uint32_t *raw, int32_t pat_w, int32_t start_px, uint32_t *tile, int32_t count) {
  int32_t p = start_px;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < count; ++k) {
    tile[k] = raw[p++];
    if (p == pat_w) p = 0;
  }
}

/* Arbitrary pat_w x pat_h CreatePatternBrush 32-bpp tiler with signed (org_x, org_y) & rop_mode 0..3.
 * Supports negative strides, non-POT dimensions (e.g. 13x7, 32x32), atomic upfront 2D preflight. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_tile_pattern_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h,
    uint64_t pat_va, int32_t p_stride,
    int32_t pat_w, int32_t pat_h,
    int32_t org_x, int32_t org_y,
    int32_t rop_mode) {
  if (w <= 0 || h <= 0 || pat_w <= 0 || pat_h <= 0 ||
      (int64_t)w > (INT32_MAX / 4) || (int64_t)pat_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (p_stride & 3) != 0 ||
      rop_mode < 0 || rop_mode > 3) return 2;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, w * 4, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(pat_va, (int64_t)p_stride, pat_w * 4, pat_h);
  if (prc < 0) return prc;
  const int32_t ox0 = z3e_pos_mod(org_x, pat_w);
  const int32_t oy0 = z3e_pos_mod(org_y, pat_h);
  if (pat_w <= 256) {
    uint32_t raw[256];
    _Alignas(16) uint32_t tile[256];
    int32_t py = oy0;
    for (int32_t y = 0; y < h; ++y) {
      const uint64_t d_row = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
      const uint64_t p_row = pat_va + (uint64_t)((int64_t)py * (int64_t)p_stride);
      int32_t cached_py = 0;
      int32_t x = 0, px_mod = ox0;
      while (x < w) {
        const uint64_t dva = d_row + (uint64_t)(uint32_t)x * UINT64_C(4);
        const int32_t rem_px = w - x;
        uint64_t d_off = 0;
        const int32_t d_n = gva_ps_write_span(dva, rem_px > 256 ? 1024 : rem_px * 4, &d_off);
        if (d_n < 0) return d_n;
        if (d_n < 4) {
          uint64_t bo[4] = {0, 0, 0, 0};
          #pragma clang loop vectorize(disable) unroll(disable)
          for (uint32_t b = 0; b < 4u; ++b) {
            if (gva_ps_write(dva + b, 1, &bo[b]) < 1) return -1;
          }
          if (!cached_py) {
            const int32_t trc = tile_read_pat_row(p_row, pat_w, raw, bo[0], bo[0] + 1u);
            if (trc != 0) return trc;
            cached_py = 1;
          }
          const uint32_t ppx = raw[px_mod];
          if (rop_mode == 0) {
            #pragma clang loop vectorize(disable) unroll(disable)
            for (uint32_t b = 0; b < 4u; ++b) back_store_u8(bo[b], (ppx >> (b * 8u)) & 0xffu);
          } else {
            uint32_t dpx = 0;
            #pragma clang loop vectorize(disable) unroll(disable)
            for (uint32_t b = 0; b < 4u; ++b) dpx |= (back_load_u8(bo[b]) << (b * 8u));
            const uint32_t out = (rop_mode == 1) ? (dpx ^ ppx) : (rop_mode == 2) ? (dpx | ppx) : (dpx & ppx);
            #pragma clang loop vectorize(disable) unroll(disable)
            for (uint32_t b = 0; b < 4u; ++b) back_store_u8(bo[b], (out >> (b * 8u)) & 0xffu);
          }
          if (++px_mod == pat_w) px_mod = 0;
          x += 1;
          continue;
        }
        int32_t c_px = d_n >> 2;
        if (c_px > 256) c_px = 256;
        if (c_px > rem_px) c_px = rem_px;
        if (!cached_py) {
          const int32_t trc = tile_read_pat_row(
              p_row, pat_w, raw, d_off, d_off + (uint64_t)(uint32_t)c_px * UINT64_C(4));
          if (trc != 0) return trc;
          cached_py = 1;
        }
        tile_expand_row(raw, pat_w, px_mod, tile, c_px);
        const uint8_t *tb = (const uint8_t *)tile;
        const int32_t chunk = c_px * 4;
        int32_t i = 0;
        if (rop_mode == 0) {
          for (; i + 16 <= chunk; i += 16) back_store_v128(d_off + (uint64_t)i, wasm_v128_load(tb + i));
          for (; i < chunk; i += 4) back_store_u32(d_off + (uint64_t)i, tile[i >> 2]);
        } else if (rop_mode == 1) {
          for (; i + 16 <= chunk; i += 16) {
            const uint64_t da = d_off + (uint64_t)i;
            back_store_v128(da, wasm_v128_xor(back_load_v128(da), wasm_v128_load(tb + i)));
          }
          for (; i < chunk; i += 4) back_store_u32(d_off + (uint64_t)i, back_load_u32(d_off + (uint64_t)i) ^ tile[i >> 2]);
        } else if (rop_mode == 2) {
          for (; i + 16 <= chunk; i += 16) {
            const uint64_t da = d_off + (uint64_t)i;
            back_store_v128(da, wasm_v128_or(back_load_v128(da), wasm_v128_load(tb + i)));
          }
          for (; i < chunk; i += 4) back_store_u32(d_off + (uint64_t)i, back_load_u32(d_off + (uint64_t)i) | tile[i >> 2]);
        } else {
          for (; i + 16 <= chunk; i += 16) {
            const uint64_t da = d_off + (uint64_t)i;
            back_store_v128(da, wasm_v128_and(back_load_v128(da), wasm_v128_load(tb + i)));
          }
          for (; i < chunk; i += 4) back_store_u32(d_off + (uint64_t)i, back_load_u32(d_off + (uint64_t)i) & tile[i >> 2]);
        }
        px_mod = (px_mod + c_px) % pat_w;
        x += c_px;
      }
      if (++py == pat_h) py = 0;
    }
    return 0;
  }
  /* Huge-brush fallback (pat_w > 256): exact per-pixel checked read/write. */
  int32_t py = oy0;
  for (int32_t y = 0; y < h; ++y) {
    const uint64_t d_row = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t p_row = pat_va + (uint64_t)((int64_t)py * (int64_t)p_stride);
    int32_t px = ox0;
    for (int32_t x = 0; x < w; ++x) {
      uint64_t d_off = 0, p_off = 0;
      const uint64_t dva = d_row + (uint64_t)(uint32_t)x * UINT64_C(4);
      const uint64_t pva = p_row + (uint64_t)(uint32_t)px * UINT64_C(4);
      if (gva_ps_write_span(dva, 4, &d_off) < 4 || gva_ps_read_span(pva, 4, &p_off) < 4) return 1;
      if (d_off + 4u > p_off && p_off + 4u > d_off) return 1;
      const uint32_t ppx = back_load_u32(p_off);
      const uint32_t out = (rop_mode == 0) ? ppx
                         : (rop_mode == 1) ? (back_load_u32(d_off) ^ ppx)
                         : (rop_mode == 2) ? (back_load_u32(d_off) | ppx)
                                           : (back_load_u32(d_off) & ppx);
      back_store_u32(d_off, out);
      if (++px == pat_w) px = 0;
    }
    if (++py == pat_h) py = 0;
  }
  return 0;
}

/* Overlap-safe arbitrary-byte-width 2D rect copy (no preflight; caller preflights!).
 * Hoisted directional-anchor span caches (d_sc/s_sc) accelerate copy_rect_16, copy_rect_24,
 * and batch_copy_32 across H+/H-/V+/self/diagonal overlaps, negative strides, and straddles. */
static int32_t copy_rect_memmove_bytes_nopf(
    uint64_t dst_va, uint64_t src_va,
    int32_t row_bytes, int32_t h, int32_t d_stride, int32_t s_stride) {
  if (d_stride == row_bytes && s_stride == row_bytes && dst_va == src_va) return 0;
  const int rev_y = (d_stride < 0) ? (dst_va < src_va) : (dst_va > src_va);
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init(&d_sc, dst_va, row_bytes, h, d_stride);
  gva_sc_init(&s_sc, src_va, row_bytes, h, s_stride);
  d_sc.rev = ((d_stride < 0) != (rev_y != 0));
  s_sc.rev = ((s_stride < 0) != (rev_y != 0));
  for (int32_t yi = 0; yi < h; ++yi) {
    const int32_t y = rev_y ? (h - 1 - yi) : yi;
    const uint64_t d_row = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t s_row = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    if (d_row == s_row) continue;
    int32_t done = 0;
    while (done < row_bytes) {
      const int32_t rem = row_bytes - done;
      const uint64_t dva = d_row + (uint64_t)(uint32_t)done;
      const uint64_t sva = s_row + (uint64_t)(uint32_t)done;
      uint64_t d = 0, s = 0;
      const int32_t dn = gva_sc_write(&d_sc, dva, rem, &d);
      if (dn <= 0) return dn < 0 ? dn : 1;
      const int32_t sn = gva_sc_read(&s_sc, sva, rem, &s);
      if (sn <= 0) return sn < 0 ? sn : 1;
      const int32_t n = (dn < sn) ? dn : sn;
      if (n < rem &&
          ((d_row > s_row && s_row + (uint64_t)(uint32_t)row_bytes > d_row) ||
           (d > s && s + (uint64_t)(uint32_t)rem > d))) {
        /* Cross-page right-to-left overlap fallback: copy remaining [done, row_bytes) backward. */
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t x = row_bytes - 1; x >= done; --x) {
          uint64_t bo[2];
          if (gva_ps_copy_overlap(d_row + (uint64_t)(uint32_t)x,
                                  s_row + (uint64_t)(uint32_t)x, 1, bo) < 1) return 1;
          back_store_u8(bo[0], back_load_u8(bo[1]));
        }
        break;
      }
      back_copy_b2b(d, s, n);
      done += n;
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t batch_read_desc_24(uint64_t d_va, int32_t out[6]) {
  uint64_t off = 0;
  if (gva_ps_read_span(d_va, 24, &off) >= 24) {
    volatile int32_t *vo = out;
    vo[0] = (int32_t)back_load_u32(off);
    vo[1] = (int32_t)back_load_u32(off + 4u);
    vo[2] = (int32_t)back_load_u32(off + 8u);
    vo[3] = (int32_t)back_load_u32(off + 12u);
    vo[4] = (int32_t)back_load_u32(off + 16u);
    vo[5] = (int32_t)back_load_u32(off + 20u);
    return 0;
  }
  uint8_t b[24];
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < 24; ++k) {
    uint64_t bo = 0;
    if (gva_ps_read_span(d_va + (uint64_t)k, 1, &bo) < 1) return -1;
    b[k] = (uint8_t)back_load_u8(bo);
  }
  volatile int32_t *vo = out;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < 6; ++i) {
    const int32_t o = i * 4;
    vo[i] = (int32_t)((uint32_t)b[o] | ((uint32_t)b[o + 1] << 8) |
                      ((uint32_t)b[o + 2] << 16) | ((uint32_t)b[o + 3] << 24));
  }
  return 0;
}

__attribute__((noinline))
static int32_t batch_cache_descs(
    uint64_t descs_va, int32_t count,
    int32_t cached[64][6], int32_t *out_n,
    clip_span_t cspans[4], int32_t *out_ns, int32_t *out_straddle) {
  int32_t n_valid = 0, n_sp = 0, had_straddle = 0;
  int32_t idx = 0;
  const int32_t lim = count <= 64 ? count : 64;
  while (idx < lim) {
    uint64_t off = 0;
    const int32_t req = (lim - idx) * 24;
    const uint64_t dva = descs_va + (uint64_t)(uint32_t)idx * UINT64_C(24);
    const int32_t got = gva_ps_read_span(dva, req, &off);
    if (got >= 24) {
      if (n_sp < 4) {
        cspans[n_sp].off = off;
        cspans[n_sp].end = off + (uint64_t)(uint32_t)got;
        ++n_sp;
      } else {
        had_straddle = 1;
      }
      const int32_t cnt = got / 24;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < cnt && idx < lim; ++k, ++idx) {
        const uint64_t ro = off + (uint64_t)(uint32_t)k * UINT64_C(24);
        const int32_t w = (int32_t)back_load_u32(ro + 16u);
        const int32_t h = (int32_t)back_load_u32(ro + 20u);
        if (w > 0 && h > 0) {
          if ((int64_t)w > (INT32_MAX / 4)) return 2;
          volatile int32_t *vo = cached[n_valid++];
          vo[0] = (int32_t)back_load_u32(ro);
          vo[1] = (int32_t)back_load_u32(ro + 4u);
          vo[2] = (int32_t)back_load_u32(ro + 8u);
          vo[3] = (int32_t)back_load_u32(ro + 12u);
          vo[4] = w;
          vo[5] = h;
        }
      }
    } else {
      had_straddle = 1;
      int32_t d[6];
      const int32_t prc = batch_read_desc_24(dva, d);
      if (prc < 0) return prc;
      const volatile int32_t *vd = d;
      const int32_t w = vd[4], h = vd[5];
      if (w > 0 && h > 0) {
        if ((int64_t)w > (INT32_MAX / 4)) return 2;
        volatile int32_t *vo = cached[n_valid++];
        vo[0] = vd[0]; vo[1] = vd[1]; vo[2] = vd[2]; vo[3] = vd[3]; vo[4] = w; vo[5] = h;
      }
      ++idx;
    }
  }
  *out_n = n_valid;
  *out_ns = n_sp;
  *out_straddle = had_straddle;
  return 0;
}

/* Single-call batched sprite/glyph AlphaBlend 8888 ({dx,dy,sx,sy,w,h} 24B descriptors).
 * Stack-caches <=64 descriptors (zero static .data), exact dst/descs alias reject,
 * atomic Phase-1 2D preflight across ALL descriptors (dummy_writes=0, 0 partial writes). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_batch_blend_8888(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    uint64_t descs_va, int32_t count,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  if (count < 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  if (count == 0) return 0;
  int32_t prc = gva_preflight_read_span(descs_va, (uint64_t)(uint32_t)count * UINT64_C(24));
  if (prc < 0) return prc;
  if (count <= 64) {
    int32_t cached[64][6];
    clip_span_t cspans[4];
    int32_t n_valid = 0, n_sp = 0, had_straddle = 0;
    prc = batch_cache_descs(descs_va, count, cached, &n_valid, cspans, &n_sp, &had_straddle);
    if (prc != 0) return prc;
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *d = cached[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)d[1] * (int64_t)d_stride + (int64_t)d[0] * 4);
      const uint64_t sva = src_va + (uint64_t)((int64_t)d[3] * (int64_t)s_stride + (int64_t)d[2] * 4);
      prc = gva_preflight_rect_rw(dva, (int64_t)d_stride, sva, (int64_t)s_stride, d[4] * 4, d[5]);
      if (prc < 0) return prc;
      const int32_t orc = clip_check_dst_vs_spans(dva, d[4] * 4, descs_va, cspans, n_sp, had_straddle);
      if (orc != 0) return orc;
    }
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *d = cached[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)d[1] * (int64_t)d_stride + (int64_t)d[0] * 4);
      const uint64_t sva = src_va + (uint64_t)((int64_t)d[3] * (int64_t)s_stride + (int64_t)d[2] * 4);
      const int32_t rc = blend_8888_v128_nopf(dva, sva, d[4], d[5], d_stride, s_stride,
                                              const_alpha, alpha_fmt, src_compression);
      if (rc != 0) return rc;
    }
    return 0;
  }
  /* >64 streaming two-pass fallback */
  for (int32_t i = 0; i < count; ++i) {
    int32_t d[6];
    const uint64_t rva = descs_va + (uint64_t)(uint32_t)i * UINT64_C(24);
    prc = batch_read_desc_24(rva, d);
    if (prc < 0) return prc;
    const volatile int32_t *vd = d;
    if (vd[4] <= 0 || vd[5] <= 0) continue;
    if ((int64_t)vd[4] > (INT32_MAX / 4)) return 2;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)vd[1] * (int64_t)d_stride + (int64_t)vd[0] * 4);
    const uint64_t sva = src_va + (uint64_t)((int64_t)vd[3] * (int64_t)s_stride + (int64_t)vd[2] * 4);
    prc = gva_preflight_rect_rw(dva, (int64_t)d_stride, sva, (int64_t)s_stride, vd[4] * 4, vd[5]);
    if (prc < 0) return prc;
    uint64_t aoffs[2];
    if (gva_ps_rw_span(dva, rva, vd[4] * 4 < 16 ? vd[4] * 4 : 16, aoffs) <= 0) return 1;
  }
  for (int32_t i = 0; i < count; ++i) {
    int32_t d[6];
    const uint64_t rva = descs_va + (uint64_t)(uint32_t)i * UINT64_C(24);
    prc = batch_read_desc_24(rva, d);
    if (prc < 0) return prc;
    const volatile int32_t *vd = d;
    if (vd[4] <= 0 || vd[5] <= 0) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)vd[1] * (int64_t)d_stride + (int64_t)vd[0] * 4);
    const uint64_t sva = src_va + (uint64_t)((int64_t)vd[3] * (int64_t)s_stride + (int64_t)vd[2] * 4);
    const int32_t rc = blend_8888_v128_nopf(dva, sva, vd[4], vd[5], d_stride, s_stride,
                                            const_alpha, alpha_fmt, src_compression);
    if (rc != 0) return rc;
  }
  return 0;
}

/* Single-call batched sprite/glyph 32-bpp overlap-safe BitBlt copy ({dx,dy,sx,sy,w,h} 24B descriptors). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_batch_copy_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    uint64_t descs_va, int32_t count) {
  if (count < 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  if (count == 0) return 0;
  int32_t prc = gva_preflight_read_span(descs_va, (uint64_t)(uint32_t)count * UINT64_C(24));
  if (prc < 0) return prc;
  if (count <= 64) {
    int32_t cached[64][6];
    clip_span_t cspans[4];
    int32_t n_valid = 0, n_sp = 0, had_straddle = 0;
    prc = batch_cache_descs(descs_va, count, cached, &n_valid, cspans, &n_sp, &had_straddle);
    if (prc != 0) return prc;
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *d = cached[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)d[1] * (int64_t)d_stride + (int64_t)d[0] * 4);
      const uint64_t sva = src_va + (uint64_t)((int64_t)d[3] * (int64_t)s_stride + (int64_t)d[2] * 4);
      prc = gva_preflight_rect_rw(dva, (int64_t)d_stride, sva, (int64_t)s_stride, d[4] * 4, d[5]);
      if (prc < 0) return prc;
      const int32_t orc = clip_check_dst_vs_spans(dva, d[4] * 4, descs_va, cspans, n_sp, had_straddle);
      if (orc != 0) return orc;
    }
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *d = cached[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)d[1] * (int64_t)d_stride + (int64_t)d[0] * 4);
      const uint64_t sva = src_va + (uint64_t)((int64_t)d[3] * (int64_t)s_stride + (int64_t)d[2] * 4);
      const int32_t rc = copy_rect_memmove_bytes_nopf(dva, sva, d[4] * 4, d[5], d_stride, s_stride);
      if (rc != 0) return rc;
    }
    return 0;
  }
  for (int32_t i = 0; i < count; ++i) {
    int32_t d[6];
    const uint64_t rva = descs_va + (uint64_t)(uint32_t)i * UINT64_C(24);
    prc = batch_read_desc_24(rva, d);
    if (prc < 0) return prc;
    const volatile int32_t *vd = d;
    if (vd[4] <= 0 || vd[5] <= 0) continue;
    if ((int64_t)vd[4] > (INT32_MAX / 4)) return 2;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)vd[1] * (int64_t)d_stride + (int64_t)vd[0] * 4);
    const uint64_t sva = src_va + (uint64_t)((int64_t)vd[3] * (int64_t)s_stride + (int64_t)vd[2] * 4);
    prc = gva_preflight_rect_rw(dva, (int64_t)d_stride, sva, (int64_t)s_stride, vd[4] * 4, vd[5]);
    if (prc < 0) return prc;
    uint64_t aoffs[2];
    if (gva_ps_rw_span(dva, rva, vd[4] * 4 < 16 ? vd[4] * 4 : 16, aoffs) <= 0) return 1;
  }
  for (int32_t i = 0; i < count; ++i) {
    int32_t d[6];
    const uint64_t rva = descs_va + (uint64_t)(uint32_t)i * UINT64_C(24);
    prc = batch_read_desc_24(rva, d);
    if (prc < 0) return prc;
    const volatile int32_t *vd = d;
    if (vd[4] <= 0 || vd[5] <= 0) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)vd[1] * (int64_t)d_stride + (int64_t)vd[0] * 4);
    const uint64_t sva = src_va + (uint64_t)((int64_t)vd[3] * (int64_t)s_stride + (int64_t)vd[2] * 4);
    const int32_t rc = copy_rect_memmove_bytes_nopf(dva, sva, vd[4] * 4, vd[5], d_stride, s_stride);
    if (rc != 0) return rc;
  }
  return 0;
}

/* 16-bpp RGB565/RGB555 fast v128 fill (i16x8.splat / uniform back_fill_b, negative stride safe). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_solid_16(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, uint32_t color16) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 2) || (d_stride & 1) != 0) return 2;
  const int32_t row_bytes = w * 2;
  const int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, row_bytes, h);
  if (prc < 0) return prc;
  const uint32_t c16 = color16 & 0xffffu;
  const uint32_t b0 = c16 & 0xffu;
  const int uniform_byte = (b0 == (c16 >> 8));
  const v128_t vec = wasm_i16x8_splat((int16_t)c16);
  const int32_t is_contig = (d_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  gva_span_cache_t d_sc;
  gva_sc_init(&d_sc, dst_va, row_bytes, h, d_stride);
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0;
      const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d);
      if (n < 0) return n;
      if (n < 2) {
        uint64_t p0 = 0, p1 = 0;
        if (gva_ps_write(d_va, 1, &p0) < 1 || gva_ps_write(d_va + 1u, 1, &p1) < 1) return -1;
        back_store_u8(p0, b0);
        back_store_u8(p1, (c16 >> 8) & 0xffu);
        d_va += 2u; rem -= 2;
        continue;
      }
      const int32_t chunk = n & ~1;
      if (uniform_byte) {
        back_fill_b(d, (int32_t)b0, chunk);
      } else {
        int32_t i = 0;
        const int32_t vend = chunk & ~15;
        for (; i < vend; i += 16) back_store_v128(d + (uint64_t)i, vec);
        for (; i < chunk; i += 2) back_store_u16(d + (uint64_t)i, c16);
      }
      d_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* 16-bpp overlap-safe memmove copy (H+/H-/V+/self/diagonal, odd widths, negative stride). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_copy_rect_16(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 2) ||
      (d_stride & 1) != 0 || (s_stride & 1) != 0) return 2;
  const int32_t row_bytes = w * 2;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, row_bytes, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, row_bytes, h);
  if (prc < 0) return prc;
  return copy_rect_memmove_bytes_nopf(dst_va, src_va, row_bytes, h, d_stride, s_stride);
}

__attribute__((noinline))
static void solid24_build_pat48(uint8_t pat[48], uint8_t b, uint8_t g, uint8_t r) {
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t px = 0; px < 16; ++px) {
    pat[px * 3 + 0] = b;
    pat[px * 3 + 1] = g;
    pat[px * 3 + 2] = r;
  }
}

/* 24-bpp RGB/BGR fast fill (48 B = 16-pixel repeating 3xv128 store pattern / uniform back_fill_b).
 * Supports arbitrary unaligned strides, negative strides, and mid-pixel page straddles. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_solid_24(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, uint32_t color_bgr) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 3)) return 2;
  const int32_t row_bytes = w * 3;
  const int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, row_bytes, h);
  if (prc < 0) return prc;
  const uint8_t b = (uint8_t)(color_bgr & 0xffu);
  const uint8_t g = (uint8_t)((color_bgr >> 8) & 0xffu);
  const uint8_t r = (uint8_t)((color_bgr >> 16) & 0xffu);
  const int uniform_byte = (b == g && g == r);
  _Alignas(16) uint8_t pat[48];
  solid24_build_pat48(pat, b, g, r);
  const v128_t v0 = wasm_v128_load(pat);
  const v128_t v1 = wasm_v128_load(pat + 16);
  const v128_t v2 = wasm_v128_load(pat + 32);
  gva_span_cache_t d_sc;
  gva_sc_init(&d_sc, dst_va, row_bytes, h, d_stride);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t row_off = 0;
    while (row_off < row_bytes) {
      const int32_t rem = row_bytes - row_off;
      uint64_t d = 0;
      const int32_t n = gva_sc_write(&d_sc, d_va, rem, &d);
      if (n <= 0) return n < 0 ? n : 1;
      if (uniform_byte) {
        back_fill_b(d, (int32_t)b, n);
      } else {
        int32_t i = 0;
        int32_t phase = row_off % 3;
        while (i < n && phase != 0) {
          back_store_u8(d + (uint64_t)i, pat[phase]);
          ++i;
          if (++phase == 3) phase = 0;
        }
        for (; i + 48 <= n; i += 48) {
          const uint64_t da = d + (uint64_t)i;
          back_store_v128(da, v0);
          back_store_v128(da + 16u, v1);
          back_store_v128(da + 32u, v2);
        }
        for (; i < n; ++i) {
          back_store_u8(d + (uint64_t)i, pat[phase]);
          if (++phase == 3) phase = 0;
        }
      }
      d_va += (uint64_t)(uint32_t)n;
      row_off += n;
    }
  }
  return 0;
}

/* 24-bpp overlap-safe memmove copy (H+/H-/V+/self/diagonal, odd widths, negative stride). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_copy_rect_24(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 3)) return 2;
  const int32_t row_bytes = w * 3;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, row_bytes, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, row_bytes, h);
  if (prc < 0) return prc;
  return copy_rect_memmove_bytes_nopf(dst_va, src_va, row_bytes, h, d_stride, s_stride);
}

static inline uint32_t unpremul_px_scalar(uint32_t spx) {
  const uint32_t a = spx >> 24;
  if (a == 0u) return 0u;
  if (a == 255u) return spx;
  const uint32_t half = a >> 1;
  uint32_t b = ((spx & 0xffu) * 255u + half) / a;
  uint32_t g = (((spx >> 8) & 0xffu) * 255u + half) / a;
  uint32_t r = (((spx >> 16) & 0xffu) * 255u + half) / a;
  if (b > 255u) b = 255u;
  if (g > 255u) g = 255u;
  if (r > 255u) r = 255u;
  return b | (g << 8) | (r << 16) | (a << 24);
}

/* 4 px/iter pure-horizontal SIMD128 unpremultiply BGRA32 (inverse of premul_alpha_32).
 * Exact for ALL (c, a) in [0..255]x[0..255]: a==0 -> 0, a==255 -> unchanged,
 * else min(255, (c*255 + (a>>1)) / a) via exact f32x4.div + 1/1024 rounding bias. */
__attribute__((noinline))
static int32_t unpremul_alpha_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  const int in_place = (dst_va == src_va && d_stride == s_stride);
  int32_t prc = batch_preflight_w(bsc, dst_va, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  if (!in_place) {
    prc = batch_preflight_r(bsc, src_va, row_bytes, h, s_stride);
    if (prc < 0) return prc;
  }
  const v128_t vm_ff = wasm_i32x4_splat(0xff);
  const v128_t v255i = wasm_i32x4_splat(255);
  const v128_t v1i = wasm_i32x4_splat(1);
  const v128_t v0i = wasm_i32x4_splat(0);
  const v128_t vbias = wasm_f32x4_splat(1.0f / 1024.0f);
  const int32_t is_contig = (d_stride == row_bytes && s_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, is_contig ? rlen : row_bytes, rows, d_stride, bsc);
  if (!in_place) {
    gva_sc_init_bsc(&s_sc, src_va, is_contig ? rlen : row_bytes, rows, s_stride, bsc);
  }
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0, s = 0;
      int32_t n = 0;
      if (in_place) {
        n = gva_sc_write(&d_sc, d_va, rem, &d);
        s = d;
      } else {
        uint64_t offs[2];
        n = gva_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
        d = offs[0]; s = offs[1];
      }
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      int32_t i = 0;
      const int32_t vend = chunk & ~15;
      for (; i < vend; i += 16) {
        const v128_t sv = back_load_v128(s + (uint64_t)i);
        const v128_t av = wasm_u32x4_shr(sv, 24);
        const v128_t ah = wasm_u32x4_shr(av, 1);
        const v128_t af = wasm_f32x4_convert_i32x4(wasm_i32x4_max(av, v1i));
        const v128_t bv = wasm_v128_and(sv, vm_ff);
        const v128_t gv = wasm_v128_and(wasm_u32x4_shr(sv, 8), vm_ff);
        const v128_t rv = wasm_v128_and(wasm_u32x4_shr(sv, 16), vm_ff);
        const v128_t ob = wasm_i32x4_min(wasm_i32x4_trunc_sat_f32x4(wasm_f32x4_add(
            wasm_f32x4_div(wasm_f32x4_convert_i32x4(wasm_i32x4_add(wasm_i32x4_mul(bv, v255i), ah)), af), vbias)), v255i);
        const v128_t og = wasm_i32x4_min(wasm_i32x4_trunc_sat_f32x4(wasm_f32x4_add(
            wasm_f32x4_div(wasm_f32x4_convert_i32x4(wasm_i32x4_add(wasm_i32x4_mul(gv, v255i), ah)), af), vbias)), v255i);
        const v128_t or_ = wasm_i32x4_min(wasm_i32x4_trunc_sat_f32x4(wasm_f32x4_add(
            wasm_f32x4_div(wasm_f32x4_convert_i32x4(wasm_i32x4_add(wasm_i32x4_mul(rv, v255i), ah)), af), vbias)), v255i);
        v128_t out = wasm_v128_or(wasm_v128_or(ob, wasm_i32x4_shl(og, 8)),
                                  wasm_v128_or(wasm_i32x4_shl(or_, 16), wasm_i32x4_shl(av, 24)));
        out = wasm_v128_bitselect(v0i, out, wasm_i32x4_eq(av, v0i));
        out = wasm_v128_bitselect(sv, out, wasm_i32x4_eq(av, v255i));
        back_store_v128(d + (uint64_t)i, out);
      }
      for (; i < chunk; i += 4) {
        back_store_u32(d + (uint64_t)i, unpremul_px_scalar(back_load_u32(s + (uint64_t)i)));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_unpremul_alpha_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h) {
  return unpremul_alpha_32_bsc(dst_va, d_stride, src_va, s_stride, w, h, NULL);
}

__attribute__((noinline))
static int32_t hline_read_16(uint64_t s_va, int32_t out[4]) {
  uint64_t off = 0;
  if (gva_ps_read_span(s_va, 16, &off) >= 16) {
    volatile int32_t *vo = out;
    vo[0] = (int32_t)back_load_u32(off);
    vo[1] = (int32_t)back_load_u32(off + 4u);
    vo[2] = (int32_t)back_load_u32(off + 8u);
    vo[3] = (int32_t)back_load_u32(off + 12u);
    return 0;
  }
  return clip_read_rect_16(s_va, out);
}

__attribute__((noinline))
static int hline_clamp(const volatile int32_t *s, int32_t bw, int32_t bh, int32_t out[4]) {
  const int32_t x = s[0], y = s[1], len = s[2], col = s[3];
  if (y < 0 || y >= bh || len <= 0) return 0;
  const int64_t x0 = x < 0 ? 0 : (int64_t)x;
  const int64_t x1 = ((int64_t)x + (int64_t)len) > (int64_t)bw ? (int64_t)bw : ((int64_t)x + (int64_t)len);
  if (x1 <= x0) return 0;
  volatile int32_t *vo = out;
  vo[0] = (int32_t)x0; vo[1] = y; vo[2] = (int32_t)(x1 - x0); vo[3] = col;
  return 1;
}

__attribute__((noinline))
static int32_t hline_cache_spans(
    uint64_t spans_va, int32_t count, int32_t bw, int32_t bh,
    int32_t cached[64][4], int32_t *out_n,
    clip_span_t cspans[4], int32_t *out_ns, int32_t *out_straddle) {
  int32_t n_valid = 0, n_sp = 0, had_straddle = 0;
  int32_t idx = 0;
  const int32_t lim = count <= 64 ? count : 64;
  while (idx < lim) {
    uint64_t off = 0;
    const int32_t req = (lim - idx) * 16;
    const uint64_t rva = spans_va + (uint64_t)(uint32_t)idx * UINT64_C(16);
    const int32_t got = gva_ps_read_span(rva, req, &off);
    if (got >= 16) {
      if (n_sp < 4) {
        cspans[n_sp].off = off;
        cspans[n_sp].end = off + (uint64_t)(uint32_t)got;
        ++n_sp;
      } else {
        had_straddle = 1;
      }
      const int32_t cnt = got >> 4;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < cnt && idx < lim; ++k, ++idx) {
        const uint64_t ro = off + (uint64_t)(uint32_t)k * UINT64_C(16);
        const int32_t x = (int32_t)back_load_u32(ro);
        const int32_t y = (int32_t)back_load_u32(ro + 4u);
        const int32_t len = (int32_t)back_load_u32(ro + 8u);
        const int32_t col = (int32_t)back_load_u32(ro + 12u);
        if (y < 0 || y >= bh || len <= 0) continue;
        const int64_t x0 = x < 0 ? 0 : (int64_t)x;
        const int64_t x1 = ((int64_t)x + (int64_t)len) > (int64_t)bw ? (int64_t)bw : ((int64_t)x + (int64_t)len);
        if (x1 > x0) {
          volatile int32_t *vo = cached[n_valid++];
          vo[0] = (int32_t)x0; vo[1] = y; vo[2] = (int32_t)(x1 - x0); vo[3] = col;
        }
      }
    } else {
      had_straddle = 1;
      int32_t s[4], cl[4];
      const int32_t prc = hline_read_16(rva, s);
      if (prc < 0) return prc;
      if (hline_clamp(s, bw, bh, cl)) {
        volatile int32_t *vo = cached[n_valid++];
        volatile int32_t *vi = cl;
        vo[0] = vi[0]; vo[1] = vi[1]; vo[2] = vi[2]; vo[3] = vi[3];
      }
      ++idx;
    }
  }
  *out_n = n_valid;
  *out_ns = n_sp;
  *out_straddle = had_straddle;
  return 0;
}

/* Batch horizontal-span / rasterized-polygon-edge fill ({int32_t x, y, len, color} 16B descriptors).
 * Stack-caches <=64 clamped spans (zero static .data), exact dst/spans alias reject,
 * atomic Phase-1 upfront preflight (dummy_writes=0), pure v128 / back_fill_b Phase-2. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_batch_hline_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    uint64_t spans_va, int32_t count) {
  if (count < 0 || bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0) return 2;
  if (count == 0 || bounds_w == 0 || bounds_h == 0) return 0;
  int32_t prc = gva_preflight_read_span(spans_va, (uint64_t)(uint32_t)count * UINT64_C(16));
  if (prc < 0) return prc;
  if (count <= 64) {
    int32_t cached[64][4];
    clip_span_t cspans[4];
    int32_t n_valid = 0, n_sp = 0, had_straddle = 0;
    prc = hline_cache_spans(spans_va, count, bounds_w, bounds_h, cached, &n_valid, cspans, &n_sp, &had_straddle);
    if (prc < 0) return prc;
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *sp = cached[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)sp[1] * (int64_t)d_stride + (int64_t)sp[0] * 4);
      prc = gva_preflight_rect_write(dva, (int64_t)d_stride, sp[2] * 4, 1);
      if (prc < 0) return prc;
      const int32_t orc = clip_check_dst_vs_spans(dva, sp[2] * 4, spans_va, cspans, n_sp, had_straddle);
      if (orc != 0) return orc;
    }
    for (int32_t i = 0; i < n_valid; ++i) {
      const volatile int32_t *sp = cached[i];
      const uint64_t dva = dst_va + (uint64_t)((int64_t)sp[1] * (int64_t)d_stride + (int64_t)sp[0] * 4);
      const int32_t rc = solid_32_v128_nopf(dva, sp[2], 1, d_stride, (uint32_t)sp[3]);
      if (rc != 0) return rc;
    }
    return 0;
  }
  for (int32_t i = 0; i < count; ++i) {
    int32_t s[4], cl[4];
    const uint64_t rva = spans_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    prc = hline_read_16(rva, s);
    if (prc < 0) return prc;
    if (!hline_clamp(s, bounds_w, bounds_h, cl)) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
    prc = gva_preflight_rect_write(dva, (int64_t)d_stride, cl[2] * 4, 1);
    if (prc < 0) return prc;
    uint64_t aoffs[2];
    if (gva_ps_rw_span(dva, rva, cl[2] * 4 < 16 ? cl[2] * 4 : 16, aoffs) <= 0) return 1;
  }
  for (int32_t i = 0; i < count; ++i) {
    int32_t s[4], cl[4];
    const uint64_t rva = spans_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    prc = hline_read_16(rva, s);
    if (prc < 0) return prc;
    if (!hline_clamp(s, bounds_w, bounds_h, cl)) continue;
    const uint64_t dva = dst_va + (uint64_t)((int64_t)cl[1] * (int64_t)d_stride + (int64_t)cl[0] * 4);
    const int32_t rc = solid_32_v128_nopf(dva, cl[2], 1, d_stride, (uint32_t)cl[3]);
    if (rc != 0) return rc;
  }
  return 0;
}

/* 8-bit grayscale anti-aliased glyph mask -> 32-bit BGRA/XRGB dst.
 * Routes to canonical gva_dual_cursor_t + atomic 2D preflight + 8 px/iter v128 kernel. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_text_aa_8_to_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_mask_va, int32_t m_stride,
    int32_t w, int32_t h, uint32_t fg_color) {
  return kwfex_z3e_draw_gray_glyph_8888_v128(
      dst_va, src_mask_va, w, h, d_stride, m_stride, fg_color);
}

/* 1-bit MSB-first monochrome glyph bitmap -> 32-bit dst (opaque or transparent bg).
 * Uses canonical gva_dual_cursor_t + atomic 2D preflight + 8 px/iter v128.bitselect. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_text_mono_1_to_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_bits_va, int32_t b_stride,
    int32_t bit_offset, int32_t w, int32_t h,
    uint32_t fg_color, uint32_t bg_color, int32_t opaque) {
  if (w <= 0 || h <= 0 || bit_offset < 0 ||
      (int64_t)w > (INT32_MAX / 4) ||
      (int64_t)bit_offset > (INT32_MAX - (int64_t)w - 8) ||
      (d_stride & 3) != 0) return 2;
  const int32_t byte_off = bit_offset >> 3;
  const int32_t start_bit = bit_offset & 7;
  const int32_t row_src_bytes = (start_bit + w + 7) >> 3;
  const uint64_t src_base = src_bits_va + (uint64_t)(uint32_t)byte_off;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, w * 4, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_base, (int64_t)b_stride, row_src_bytes, h);
  if (prc < 0) return prc;
  const v128_t vfg = wasm_i32x4_splat((int32_t)fg_color);
  const v128_t vbg = wasm_i32x4_splat((int32_t)bg_color);
  const v128_t m_hi = wasm_i32x4_make(0x80, 0x40, 0x20, 0x10);
  const v128_t m_lo = wasm_i32x4_make(0x08, 0x04, 0x02, 0x01);
  for (int32_t y = 0; y < h; ++y) {
    gva_dual_cursor_t dc;
    gva_dc_init(&dc, dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_base + (uint64_t)((int64_t)y * (int64_t)b_stride));
    int32_t rem_px = w;
    int32_t bit = start_bit;
    while (rem_px > 0) {
      if (bit == 0 && rem_px >= 8) {
        const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
        const int32_t s_req = ((rem_px + 7) >> 3) > 65536 ? 65536 : ((rem_px + 7) >> 3);
        const int32_t erc = gva_dc_ensure(&dc, d_req, 32, s_req, 1);
        if (erc == 1) return 1;
        if (erc < 0) return erc;
        if (erc == 0) {
          int32_t c8 = (dc.d_rem >> 2) & ~7;
          const int32_t s_px = dc.s_rem << 3;
          if (s_px < c8) c8 = s_px;
          if (c8 > (rem_px & ~7)) c8 = (rem_px & ~7);
          const uint64_t d = dc.d_off, s = dc.s_off;
          if (opaque) {
            for (int32_t x = 0; x < c8; x += 8) {
              const v128_t vb = wasm_i32x4_splat((int32_t)back_load_u8(s + (uint64_t)(x >> 3)));
              back_store_v128(d + (uint64_t)(x * 4),
                  wasm_v128_bitselect(vfg, vbg, wasm_i32x4_eq(wasm_v128_and(vb, m_hi), m_hi)));
              back_store_v128(d + (uint64_t)(x * 4 + 16),
                  wasm_v128_bitselect(vfg, vbg, wasm_i32x4_eq(wasm_v128_and(vb, m_lo), m_lo)));
            }
          } else {
            for (int32_t x = 0; x < c8; x += 8) {
              const uint32_t b = back_load_u8(s + (uint64_t)(x >> 3));
              if (b == 0u) continue;
              const v128_t vb = wasm_i32x4_splat((int32_t)b);
              const uint64_t da0 = d + (uint64_t)(x * 4), da1 = da0 + 16u;
              back_store_v128(da0,
                  wasm_v128_bitselect(vfg, back_load_v128(da0), wasm_i32x4_eq(wasm_v128_and(vb, m_hi), m_hi)));
              back_store_v128(da1,
                  wasm_v128_bitselect(vfg, back_load_v128(da1), wasm_i32x4_eq(wasm_v128_and(vb, m_lo), m_lo)));
            }
          }
          gva_dc_advance(&dc, c8 * 4, c8 >> 3);
          rem_px -= c8;
          continue;
        }
      }
      uint64_t d0 = 0, s0 = 0;
      if (gva_ps_write(dc.d_va, 4, &d0) < 4) return 1;
      if (gva_ps_read(dc.s_va, 1, &s0) < 1) return 1;
      if (d0 + 4u > s0 && s0 + 1u > d0) return 1;
      const uint32_t on = (back_load_u8(s0) & (0x80u >> (uint32_t)bit)) != 0u;
      if (on) back_store_u32(d0, fg_color);
      else if (opaque) back_store_u32(d0, bg_color);
      dc.d_va += 4u; dc.d_rem = 0;
      if (++bit == 8) { bit = 0; dc.s_va += 1u; dc.s_rem = 0; }
      rem_px -= 1;
    }
  }
  return 0;
}

/* ClearType / LCD 3-channel RGB subpixel glyph mask -> 32-bit dst.
 * mask_bpp == 4: delegates to Wine draw_subpixel_glyph_8888_v128.
 * mask_bpp == 3: packed [B,G,R] 3 B/px via gva_dual_cursor_t + i8x16.swizzle v128. */
static int32_t text_lcd_subpixel_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_mask_va, int32_t m_stride,
    int32_t w, int32_t h,
    uint32_t fg_color, int32_t mask_bpp,
    gva_batch_span_cache_t *bsc) {
  if (mask_bpp == 4) {
    return draw_subpixel_glyph_8888_v128_bsc(
        dst_va, src_mask_va, w, h, d_stride, m_stride, fg_color, bsc);
  }
  if (mask_bpp != 3) return 2;
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 4, m_rb = w * 3;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_mask_va, m_rb, h, m_stride);
  if (prc < 0) return prc;
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t tv8 = wasm_i32x4_splat((int32_t)(fg_color & 0x00ffffffu));
  const v128_t tv16 = wasm_u16x8_extend_low_u8x16(tv8);
  const v128_t vmask_rgb = wasm_i32x4_splat(0x00ffffff);
  const v128_t vzero = wasm_i32x4_splat(0);
  const v128_t vswz = wasm_i8x16_const(0,1,2,16, 3,4,5,16, 6,7,8,16, 9,10,11,16);
  const int32_t is_contig = (d_stride == d_rb && m_stride == m_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d_bsc(&dc, dst_va, d_rb, h, d_stride, src_mask_va, m_rb, m_stride, bsc);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_mask_va + (uint64_t)((int64_t)y * (int64_t)m_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t s_req = rem_px > 21845 ? 65536 : rem_px * 3;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 4, s_req, 3);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t d0 = 0, m0 = 0, m1 = 0, m2 = 0;
        if (gva_sc_write(&dc.d_sc, dc.d_va, 4, &d0) < 4) return 1;
        if (gva_sc_read(&dc.s_sc, dc.s_va, 1, &m0) < 1 ||
            gva_sc_read(&dc.s_sc, dc.s_va + 1u, 1, &m1) < 1 ||
            gva_sc_read(&dc.s_sc, dc.s_va + 2u, 1, &m2) < 1) return 1;
        if ((d0 + 4u > m0 && m0 + 1u > d0) ||
            (d0 + 4u > m1 && m1 + 1u > d0) ||
            (d0 + 4u > m2 && m2 + 1u > d0)) return 1;
        const uint32_t gpx = back_load_u8(m0) | (back_load_u8(m1) << 8) | (back_load_u8(m2) << 16);
        if (gpx != 0u) back_store_u32(d0, kwfex_z3e_subpixel_tail_px(back_load_u32(d0), gpx, fg_color));
        dc.d_va += 4u; dc.s_va += 3u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 2;
      const int32_t s_px = dc.s_rem / 3;
      if (s_px < c_px) c_px = s_px;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, m = dc.s_off;
      int32_t x = 0;
      for (; x + 4 <= c_px && x * 3 + 16 <= dc.s_rem; x += 4) {
        const v128_t gv = wasm_i8x16_swizzle(back_load_v128(m + (uint64_t)(x * 3)), vswz);
        const v128_t keep = wasm_i32x4_eq(gv, vzero);
        const v128_t dv = back_load_v128(d + (uint64_t)(x * 4));
        const v128_t g01 = wasm_u16x8_extend_low_u8x16(gv);
        const v128_t g23 = wasm_u16x8_extend_high_u8x16(gv);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(tv16, g01),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), wasm_i16x8_sub(v255, g01))));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(tv16, g23),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), wasm_i16x8_sub(v255, g23))));
        const v128_t blended = wasm_v128_and(wasm_u8x16_narrow_i16x8(r01, r23), vmask_rgb);
        back_store_v128(d + (uint64_t)(x * 4), wasm_v128_bitselect(dv, blended, keep));
      }
      for (; x < c_px; ++x) {
        const uint64_t ma = m + (uint64_t)(x * 3);
        const uint32_t gpx = back_load_u8(ma) | (back_load_u8(ma + 1u) << 8) | (back_load_u8(ma + 2u) << 16);
        if (gpx == 0u) continue;
        const uint64_t da = d + (uint64_t)(x * 4);
        back_store_u32(da, kwfex_z3e_subpixel_tail_px(back_load_u32(da), gpx, fg_color));
      }
      gva_dc_advance(&dc, c_px * 4, c_px * 3);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_text_lcd_subpixel_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_mask_va, int32_t m_stride,
    int32_t w, int32_t h,
    uint32_t fg_color, int32_t mask_bpp) {
  return text_lcd_subpixel_32_bsc(dst_va, d_stride, src_mask_va, m_stride, w, h, fg_color, mask_bpp, NULL);
}

/* Windows GdiGradientFill horizontal (mode=0) & vertical (mode=1) 32-bit linear RGB interpolation.
 * Reuses Q16 fixed-point pure-SIMD128 kwfex_z3e_gradient_rect_32 with strict mode check. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_gradient_fill_rect_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h,
    uint32_t c0_bgra, uint32_t c1_bgra, int32_t mode) {
  if (mode != 0 && mode != 1) return 2;
  return kwfex_z3e_gradient_rect_32(dst_va, d_stride, w, h, c0_bgra, c1_bgra, mode);
}

/* Clipped integer Bresenham line segment onto 32-bit dst (exact H/V fast paths +
 * two-phase page-deduped atomic fault-before-write on general diagonal/steep lines!). */
static inline int32_t cs_outcode(int64_t x, int64_t y, int64_t max_x, int64_t max_y) {
  int32_t c = 0;
  if (x < 0) c |= 1; else if (x > max_x) c |= 2;
  if (y < 0) c |= 4; else if (y > max_y) c |= 8;
  return c;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_line_bresenham_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1,
    uint32_t color) {
  if (bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0) return 2;
  if (bounds_w == 0 || bounds_h == 0) return 0;
  const int64_t max_x = (int64_t)bounds_w - 1;
  const int64_t max_y = (int64_t)bounds_h - 1;
  if ((x0 < 0 && x1 < 0) || (x0 > max_x && x1 > max_x) ||
      (y0 < 0 && y1 < 0) || (y0 > max_y && y1 > max_y)) return 0;

  /* Fast path 1: horizontal segment -> full v128 / back_fill_b span */
  if (y0 == y1) {
    if (y0 < 0 || y0 > max_y) return 0;
    int64_t lx = x0 < x1 ? (int64_t)x0 : (int64_t)x1;
    int64_t rx = x0 > x1 ? (int64_t)x0 : (int64_t)x1;
    if (lx < 0) lx = 0;
    if (rx > max_x) rx = max_x;
    if (lx > rx) return 0;
    const int32_t len = (int32_t)(rx - lx + 1);
    const uint64_t dva = dst_va + (uint64_t)((int64_t)y0 * (int64_t)d_stride + lx * 4);
    const int32_t prc = simd_preflight_w(dva, len * 4, 1, d_stride);
    if (prc < 0) return prc;
    return solid_32_v128_nopf(dva, len, 1, d_stride, color);
  }
  /* Fast path 2: vertical segment */
  if (x0 == x1) {
    if (x0 < 0 || x0 > max_x) return 0;
    int64_t ty = y0 < y1 ? (int64_t)y0 : (int64_t)y1;
    int64_t by = y0 > y1 ? (int64_t)y0 : (int64_t)y1;
    if (ty < 0) ty = 0;
    if (by > max_y) by = max_y;
    if (ty > by) return 0;
    const int32_t len = (int32_t)(by - ty + 1);
    const uint64_t dva = dst_va + (uint64_t)(ty * (int64_t)d_stride + (int64_t)x0 * 4);
    const int32_t prc = gva_preflight_rect_write(dva, (int64_t)d_stride, 4, len);
    if (prc < 0) return prc;
    for (int32_t y = 0; y < len; ++y) {
      uint64_t doff = 0;
      const uint64_t pva = dva + (uint64_t)((int64_t)y * (int64_t)d_stride);
      if (gva_ps_write_span(pva, 4, &doff) < 4) return 1;
      back_store_u32(doff, color);
    }
    return 0;
  }

  /* Cohen-Sutherland trivial reject/clip only when endpoints lie outside bounds
   * (keeps in-bounds lines 100% untouched & guards huge out-of-range coordinates!). */
  int64_t cx0 = x0, cy0 = y0, cx1 = x1, cy1 = y1;
  int32_t c0 = cs_outcode(cx0, cy0, max_x, max_y);
  int32_t c1 = cs_outcode(cx1, cy1, max_x, max_y);
  if ((c0 | c1) != 0) {
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int iter = 0; iter < 16; ++iter) {
      if ((c0 | c1) == 0) break;
      if ((c0 & c1) != 0) return 0;
      const int32_t out = c0 ? c0 : c1;
      int64_t nx = 0, ny = 0;
      volatile int64_t c0x_v = cx0, c0y_v = cy0, c1x_v = cx1, c1y_v = cy1;
      const int64_t ddx = c1x_v - c0x_v;
      const int64_t ddy = c1y_v - c0y_v;
      if (out & 8) { nx = cx0 + (ddx * (max_y - cy0)) / ddy; ny = max_y; }
      else if (out & 4) { nx = cx0 + (ddx * (0 - cy0)) / ddy; ny = 0; }
      else if (out & 2) { ny = cy0 + (ddy * (max_x - cx0)) / ddx; nx = max_x; }
      else { ny = cy0 + (ddy * (0 - cx0)) / ddx; nx = 0; }
      if (out == c0) { cx0 = nx; cy0 = ny; c0 = cs_outcode(cx0, cy0, max_x, max_y); }
      else { cx1 = nx; cy1 = ny; c1 = cs_outcode(cx1, cy1, max_x, max_y); }
    }
    if ((c0 | c1) != 0) return 0;
  }

  /* Keep scalar setup out of LLVM SLP (prevents i64x2 replace_lane/extract_lane pairs). */
  volatile int64_t lx0_v = cx0, ly0_v = cy0, lx1_v = cx1, ly1_v = cy1;
  const int64_t dx = lx1_v >= lx0_v ? (lx1_v - lx0_v) : (lx0_v - lx1_v);
  const int64_t dy = ly1_v >= ly0_v ? (ly1_v - ly0_v) : (ly0_v - ly1_v);
  const int64_t sx = lx0_v < lx1_v ? 1 : -1;
  const int64_t sy = ly0_v < ly1_v ? 1 : -1;

  /* Phase 1: page-deduped atomic write preflight across exact Bresenham path (0 partial writes!). */
  {
    int64_t px = cx0, py = cy0, err = dx - dy;
    uint64_t last_vpn = UINT64_MAX;
    for (;;) {
      if (px >= 0 && px <= max_x && py >= 0 && py <= max_y) {
        const uint64_t pva = dst_va + (uint64_t)(py * (int64_t)d_stride + px * 4);
        const uint64_t vpn = pva >> 12;
        if (vpn != last_vpn) {
          const int32_t prc = gva_preflight_write_span(pva, 4);
          if (prc < 0) return prc;
          last_vpn = vpn;
        }
      }
      if (px == cx1 && py == cy1) break;
      const int64_t e2 = err * 2;
      if (e2 > -dy) { err -= dy; px += sx; }
      if (e2 < dx) { err += dx; py += sy; }
    }
  }

  /* Phase 2: render exact Bresenham path with single-page cached translation. */
  {
    int64_t px = cx0, py = cy0, err = dx - dy;
    uint64_t cached_vpn = UINT64_MAX, cached_base = 0;
    for (;;) {
      if (px >= 0 && px <= max_x && py >= 0 && py <= max_y) {
        const uint64_t pva = dst_va + (uint64_t)(py * (int64_t)d_stride + px * 4);
        const uint64_t vpn = pva >> 12;
        const uint64_t page_off = pva & UINT64_C(0xfff);
        if (vpn != cached_vpn || page_off > UINT64_C(0xffc)) {
          uint64_t off = 0;
          if (gva_ps_write_span(pva, 4, &off) < 4) return 1;
          back_store_u32(off, color);
          if (page_off <= UINT64_C(0xffc)) {
            cached_vpn = vpn;
            cached_base = off - page_off;
          }
        } else {
          back_store_u32(cached_base + page_off, color);
        }
      }
      if (px == cx1 && py == cy1) break;
      const int64_t e2 = err * 2;
      if (e2 > -dy) { err -= dy; px += sx; }
      if (e2 < dx) { err += dx; py += sy; }
    }
  }
  return 0;
}

__attribute__((noinline))
static int64_t z3e_scalar_sq_i64(int64_t v) {
  volatile int64_t t = v;
  return t * t;
}

/* Exact integer rounded-corner inset for row y in [0..h-1] with radii (rx, ry). */
__attribute__((noinline))
static int32_t roundrect_row_inset_i64(
    int32_t rx, int32_t ry, int32_t h, int32_t y,
    int64_t rx2, int64_t ry2, int64_t rhs) {
  int32_t dy = 0;
  if (y < ry) dy = ry - y;
  else if (y >= h - ry) dy = y - (h - 1 - ry);
  if (dy <= 0) return 0;
  const int64_t dy2_rx2 = z3e_scalar_sq_i64((int64_t)dy) * rx2;
  int32_t inset = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  while (inset < rx) {
    const int64_t dx = (int64_t)(rx - inset);
    if (z3e_scalar_sq_i64(dx) * ry2 + dy2_rx2 <= rhs) break;
    ++inset;
  }
  return inset;
}

/* Filled rounded rectangle (w, h, rx, ry, fill_color) using exact int64 ellipse insets +
 * hoisted gva_span_cache_t + fill_rect_sc (memory.fill / v128) + upfront atomic 2D preflight. */
static int32_t roundrect_fill_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, int32_t rx, int32_t ry,
    uint32_t fill_color,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || rx < 0 || ry < 0 ||
      (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0) return 2;
  const int32_t prc = batch_preflight_w(bsc, dst_va, w * 4, h, d_stride);
  if (prc < 0) return prc;
  if (rx > w / 2) rx = w / 2;
  if (ry > h / 2) ry = h / 2;
  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, w * 4, h, d_stride, bsc);
  if (rx == 0 || ry == 0) {
    return fill_rect_sc(&d_sc, dst_va, w, h, d_stride, fill_color);
  }
  /* Guard scalar square pair against Clang SLP i64x2 splat/replace_lane/mul/extract_lane. */
  const int64_t rx2 = z3e_scalar_sq_i64((int64_t)rx);
  const int64_t ry2 = z3e_scalar_sq_i64((int64_t)ry);
  const int64_t rhs = rx2 * ry2;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = 0; y < h; ++y) {
    const int32_t inset = roundrect_row_inset_i64(rx, ry, h, y, rx2, ry2, rhs);
    const int32_t span_w = w - 2 * inset;
    if (span_w > 0) {
      const uint64_t dva = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride + (int64_t)inset * 4);
      const int32_t rc = fill_rect_sc(&d_sc, dva, span_w, 1, d_stride, fill_color);
      if (rc != 0) return rc;
    }
  }
  return 0;
}

/* Filled (mode=0) or stroked border/ring (mode=1, border_w>=1) rounded rectangle. */
__attribute__((noinline))
static int32_t round_rect_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, int32_t rx, int32_t ry,
    uint32_t color, int32_t mode, int32_t border_w,
    gva_batch_span_cache_t *bsc) {
  if (mode == 0) return roundrect_fill_32_bsc(dst_va, d_stride, w, h, rx, ry, color, bsc);
  if (mode != 1 || border_w <= 0) return 2;
  if (w <= 0 || h <= 0 || rx < 0 || ry < 0 ||
      (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0) return 2;
  if (w <= 2 * border_w || h <= 2 * border_w) {
    return roundrect_fill_32_bsc(dst_va, d_stride, w, h, rx, ry, color, bsc);
  }
  const int32_t prc = batch_preflight_w(bsc, dst_va, w * 4, h, d_stride);
  if (prc < 0) return prc;
  if (rx > w / 2) rx = w / 2;
  if (ry > h / 2) ry = h / 2;
  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, w * 4, h, d_stride, bsc);

  const int32_t iw = w - 2 * border_w;
  const int32_t ih = h - 2 * border_w;
  int32_t irx = rx > border_w ? (rx - border_w) : 0;
  int32_t iry = ry > border_w ? (ry - border_w) : 0;
  if (irx > iw / 2) irx = iw / 2;
  if (iry > ih / 2) iry = ih / 2;

  const int64_t rx2 = z3e_scalar_sq_i64((int64_t)rx);
  const int64_t ry2 = z3e_scalar_sq_i64((int64_t)ry);
  const int64_t rhs = rx2 * ry2;
  const int64_t irx2 = z3e_scalar_sq_i64((int64_t)irx);
  const int64_t iry2 = z3e_scalar_sq_i64((int64_t)iry);
  const int64_t irhs = irx2 * iry2;

  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = 0; y < h; ++y) {
    const int32_t outer_inset = (rx == 0 || ry == 0) ? 0
        : roundrect_row_inset_i64(rx, ry, h, y, rx2, ry2, rhs);
    const int32_t outer_r = w - 1 - outer_inset;
    if (outer_inset > outer_r) continue;
    const uint64_t row_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    if (y < border_w || y >= h - border_w) {
      const uint64_t dva = row_va + (uint64_t)((int64_t)outer_inset * 4);
      const int32_t rc = fill_rect_sc(&d_sc, dva, outer_r - outer_inset + 1, 1, d_stride, color);
      if (rc != 0) return rc;
      continue;
    }
    const int32_t inner_inset = (irx == 0 || iry == 0) ? 0
        : roundrect_row_inset_i64(irx, iry, ih, y - border_w, irx2, iry2, irhs);
    const int32_t in_l = border_w + inner_inset;
    const int32_t in_r = w - 1 - border_w - inner_inset;
    if (in_l > in_r) {
      const uint64_t dva = row_va + (uint64_t)((int64_t)outer_inset * 4);
      const int32_t rc = fill_rect_sc(&d_sc, dva, outer_r - outer_inset + 1, 1, d_stride, color);
      if (rc != 0) return rc;
      continue;
    }
    const int32_t left_r = (in_l - 1 < outer_r) ? (in_l - 1) : outer_r;
    if (outer_inset <= left_r) {
      const uint64_t dva = row_va + (uint64_t)((int64_t)outer_inset * 4);
      const int32_t rc = fill_rect_sc(&d_sc, dva, left_r - outer_inset + 1, 1, d_stride, color);
      if (rc != 0) return rc;
    }
    const int32_t right_l = (in_r + 1 > outer_inset) ? (in_r + 1) : outer_inset;
    if (right_l <= outer_r) {
      const uint64_t dva = row_va + (uint64_t)((int64_t)right_l * 4);
      const int32_t rc = fill_rect_sc(&d_sc, dva, outer_r - right_l + 1, 1, d_stride, color);
      if (rc != 0) return rc;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_roundrect_fill_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, int32_t rx, int32_t ry,
    uint32_t fill_color) {
  return roundrect_fill_32_bsc(dst_va, d_stride, w, h, rx, ry, fill_color, NULL);
}

static inline uint32_t blend_565_ca_scalar(uint32_t dpx, uint32_t s16, uint32_t ca) {
  const uint32_t r5 = (s16 >> 11) & 0x1fu, g6 = (s16 >> 5) & 0x3fu, b5 = s16 & 0x1fu;
  const uint32_t sr = (r5 << 3) | (r5 >> 2), sg = (g6 << 2) | (g6 >> 4), sb = (b5 << 3) | (b5 >> 2);
  const uint32_t ica = 255u - ca;
  const uint32_t rb = (sb * ca + (dpx & 0xffu) * ica + 127u) / 255u;
  const uint32_t rg = (sg * ca + ((dpx >> 8) & 0xffu) * ica + 127u) / 255u;
  const uint32_t rr = (sr * ca + ((dpx >> 16) & 0xffu) * ica + 127u) / 255u;
  return rb | (rg << 8) | (rr << 16);
}

/* Direct RGB565 16-bit source + constant alpha (0..255) blended onto 32-bit XRGB8888 dst.
 * Uses hoisted gva_dual_cursor_t (2:1) + cached straddle fallback + 8 px/iter pure i16x8 SIMD. */
__attribute__((noinline))
static int32_t blend_565_to_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src565_va, int32_t s_stride,
    int32_t w, int32_t h, uint32_t const_alpha,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || const_alpha > 255u ||
      (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0 || (s_stride & 1) != 0) return 2;
  const int32_t d_rb = w * 4, s_rb = w * 2;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src565_va, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t vica = wasm_i16x8_splat((int16_t)(255u - const_alpha));
  const v128_t vmask_rgb = wasm_i32x4_splat(0x00ffffff);
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d_bsc(&dc, dst_va, is_contig ? rpx * 4 : d_rb, rows, d_stride,
                     src565_va, is_contig ? rpx * 2 : s_rb, s_stride, bsc);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src565_va + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t s_req = rem_px > 32768 ? 65536 : rem_px * 2;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 4, s_req, 2);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t d0 = 0, s0 = 0, s1 = 0;
        if (gva_sc_write(&dc.d_sc, dc.d_va, 4, &d0) < 4) return 1;
        if (gva_sc_read(&dc.s_sc, dc.s_va, 1, &s0) < 1 || gva_sc_read(&dc.s_sc, dc.s_va + 1u, 1, &s1) < 1) return 1;
        if ((d0 + 4u > s0 && s0 + 1u > d0) || (d0 + 4u > s1 && s1 + 1u > d0)) return 1;
        const uint32_t s16 = back_load_u8(s0) | (back_load_u8(s1) << 8);
        back_store_u32(d0, blend_565_ca_scalar(back_load_u32(d0), s16, const_alpha));
        dc.d_va += 4u; dc.s_va += 2u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 2;
      if ((dc.s_rem >> 1) < c_px) c_px = dc.s_rem >> 1;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const v128_t svec = back_load_v128(s + (uint64_t)(x * 2));
        const v128_t s03 = expand_565_x4(wasm_u32x4_extend_low_u16x8(svec), 11, 5, 0);
        const v128_t s47 = expand_565_x4(wasm_u32x4_extend_high_u16x8(svec), 11, 5, 0);
        const uint64_t da0 = d + (uint64_t)(x * 4), da1 = da0 + 16u;
        const v128_t d03 = back_load_v128(da0), d47 = back_load_v128(da1);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(s03), vca),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d03), vica)));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(s03), vca),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d03), vica)));
        const v128_t r45 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(s47), vca),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d47), vica)));
        const v128_t r67 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(s47), vca),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d47), vica)));
        back_store_v128(da0, wasm_v128_and(wasm_u8x16_narrow_i16x8(r01, r23), vmask_rgb));
        back_store_v128(da1, wasm_v128_and(wasm_u8x16_narrow_i16x8(r45, r67), vmask_rgb));
      }
      for (; x < c_px; ++x) {
        const uint64_t da = d + (uint64_t)(x * 4);
        back_store_u32(da, blend_565_ca_scalar(back_load_u32(da), back_load_u16(s + (uint64_t)(x * 2)), const_alpha));
      }
      gva_dc_advance(&dc, c_px * 4, c_px * 2);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_565_to_8888_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src565_va, int32_t s_stride,
    int32_t w, int32_t h, uint32_t const_alpha) {
  return blend_565_to_32_bsc(dst_va, d_stride, src565_va, s_stride, w, h, const_alpha, NULL);
}

__attribute__((noinline))
static int32_t dda_sample_row16_chunk(
    uint64_t s_row_va, int32_t src_w, z3e_dda_t *hp,
    uint16_t *out, int32_t count,
    uint64_t d_off, uint64_t d_end) {
  uint64_t cur_va = 0, cur_off = 0;
  int32_t cur_len = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < count; ++k) {
    int32_t sx = z3e_dda_next_src(hp);
    if (sx < 0) sx = 0;
    else if (sx >= src_w) sx = src_w - 1;
    const uint64_t pva = s_row_va + (uint64_t)(uint32_t)sx * UINT64_C(2);
    if (cur_len == 0 || pva < cur_va || pva + 2u > cur_va + (uint64_t)(uint32_t)cur_len) {
      const int32_t rem_b = (src_w - sx) * 2;
      const int32_t req = rem_b > 65536 ? 65536 : rem_b;
      uint64_t off = 0;
      const int32_t got = gva_ps_read_span(pva, req, &off);
      if (got >= 2) {
        if (d_end > off && off + (uint64_t)(uint32_t)got > d_off) return 1;
        cur_va = pva; cur_off = off; cur_len = got;
      } else {
        uint64_t b0 = 0, b1 = 0;
        if (gva_ps_read_span(pva, 1, &b0) < 1 || gva_ps_read_span(pva + 1u, 1, &b1) < 1) return -1;
        if ((d_end > b0 && b0 + 1u > d_off) || (d_end > b1 && b1 + 1u > d_off)) return 1;
        out[k] = (uint16_t)(back_load_u8(b0) | (back_load_u8(b1) << 8));
        continue;
      }
    }
    out[k] = (uint16_t)back_load_u16(cur_off + (pva - cur_va));
  }
  return 0;
}

static int32_t blend_stretch_565_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src565_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h,
    uint32_t const_alpha,
    gva_batch_span_cache_t *bsc) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 || const_alpha > 255u ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 1) != 0) return 2;
  int32_t prc = batch_preflight_w(bsc, dst_va, dst_w * 4, dst_h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src565_va, src_w * 2, src_h, s_stride);
  if (prc < 0) return prc;
  if (dst_w == src_w && dst_h == src_h) {
    return kwfex_z3e_blend_565_to_8888_32(dst_va, d_stride, src565_va, s_stride, dst_w, dst_h, const_alpha);
  }
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t vica = wasm_i16x8_splat((int16_t)(255u - const_alpha));
  const v128_t vmask_rgb = wasm_i32x4_splat(0x00ffffff);
  _Alignas(16) uint16_t srow[256];
  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, dst_w * 4, dst_h, d_stride, bsc);
  z3e_dda_t vp;
  z3e_dda_init(&vp, dst_h, src_h);
  for (int32_t dy = 0; dy < dst_h; ++dy) {
    int32_t sy = z3e_dda_next_src(&vp);
    if (sy < 0) sy = 0;
    else if (sy >= src_h) sy = src_h - 1;
    const uint64_t d_row_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    const uint64_t s_row_va = src565_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
    z3e_dda_t hp;
    z3e_dda_init(&hp, dst_w, src_w);
    int32_t x = 0;
    while (x < dst_w) {
      const uint64_t dva = d_row_va + (uint64_t)(uint32_t)x * UINT64_C(4);
      const int32_t rem_px = dst_w - x;
      uint64_t d_off = 0;
      const int32_t d_n = gva_sc_write(&d_sc, dva, rem_px > 256 ? 1024 : rem_px * 4, &d_off);
      if (d_n < 0) return d_n;
      if (d_n < 4) {
        uint64_t bo[4] = {0, 0, 0, 0};
        uint32_t dpx = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) {
          if (gva_ps_write(dva + b, 1, &bo[b]) < 1) return -1;
          dpx |= (back_load_u8(bo[b]) << (b * 8u));
        }
        uint16_t s16 = 0;
        const int32_t src_rc = dda_sample_row16_chunk(s_row_va, src_w, &hp, &s16, 1, bo[0], bo[0] + 1u);
        if (src_rc != 0) return src_rc;
        const uint32_t out = blend_565_ca_scalar(dpx, (uint32_t)s16, const_alpha);
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) back_store_u8(bo[b], (out >> (b * 8u)) & 0xffu);
        x += 1;
        continue;
      }
      int32_t c_px = d_n >> 2;
      if (c_px > 256) c_px = 256;
      if (c_px > rem_px) c_px = rem_px;
      const int32_t src_rc = dda_sample_row16_chunk(
          s_row_va, src_w, &hp, srow, c_px, d_off, d_off + (uint64_t)(uint32_t)c_px * UINT64_C(4));
      if (src_rc != 0) return src_rc;
      int32_t k = 0;
      for (; k + 8 <= c_px; k += 8) {
        const v128_t svec = wasm_v128_load(srow + k);
        const v128_t s03 = expand_565_x4(wasm_u32x4_extend_low_u16x8(svec), 11, 5, 0);
        const v128_t s47 = expand_565_x4(wasm_u32x4_extend_high_u16x8(svec), 11, 5, 0);
        const uint64_t da0 = d_off + (uint64_t)(k * 4), da1 = da0 + 16u;
        const v128_t d03 = back_load_v128(da0), d47 = back_load_v128(da1);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(s03), vca),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d03), vica)));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(s03), vca),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d03), vica)));
        const v128_t r45 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(s47), vca),
            wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d47), vica)));
        const v128_t r67 = div255_round_u16x8(wasm_i16x8_add(
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(s47), vca),
            wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d47), vica)));
        back_store_v128(da0, wasm_v128_and(wasm_u8x16_narrow_i16x8(r01, r23), vmask_rgb));
        back_store_v128(da1, wasm_v128_and(wasm_u8x16_narrow_i16x8(r45, r67), vmask_rgb));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < c_px; ++k) {
        const uint64_t da = d_off + (uint64_t)(k * 4);
        back_store_u32(da, blend_565_ca_scalar(back_load_u32(da), (uint32_t)srow[k], const_alpha));
      }
      x += c_px;
    }
  }
  return 0;
}

/* Direct nearest-neighbor scaled RGB565 16-bit source -> 32-bit XRGB8888 dst.
 * Uses exact Wine Bresenham DDA + 256-px stack strip + 8 px/iter expand_565_x4 v128. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_stretch_565_to_8888_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src565_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 1) != 0) return 2;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, dst_w * 4, dst_h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src565_va, (int64_t)s_stride, src_w * 2, src_h);
  if (prc < 0) return prc;
  if (dst_w == src_w && dst_h == src_h) {
    return kwfex_z3e_convert_565_to_8888_v128(dst_va, src565_va, dst_w, dst_h, d_stride, s_stride, 11, 5, 0);
  }
  _Alignas(16) uint16_t srow[256];
  gva_span_cache_t d_sc;
  gva_sc_init(&d_sc, dst_va, dst_w * 4, dst_h, d_stride);
  z3e_dda_t vp;
  z3e_dda_init(&vp, dst_h, src_h);
  for (int32_t dy = 0; dy < dst_h; ++dy) {
    int32_t sy = z3e_dda_next_src(&vp);
    if (sy < 0) sy = 0;
    else if (sy >= src_h) sy = src_h - 1;
    const uint64_t d_row_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    const uint64_t s_row_va = src565_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
    z3e_dda_t hp;
    z3e_dda_init(&hp, dst_w, src_w);
    int32_t x = 0;
    while (x < dst_w) {
      const uint64_t dva = d_row_va + (uint64_t)(uint32_t)x * UINT64_C(4);
      const int32_t rem_px = dst_w - x;
      uint64_t d_off = 0;
      const int32_t d_n = gva_sc_write(&d_sc, dva, rem_px > 256 ? 1024 : rem_px * 4, &d_off);
      if (d_n < 0) return d_n;
      if (d_n < 4) return 1;
      int32_t c_px = d_n >> 2;
      if (c_px > 256) c_px = 256;
      if (c_px > rem_px) c_px = rem_px;
      const int32_t src_rc = dda_sample_row16_chunk(
          s_row_va, src_w, &hp, srow, c_px, d_off, d_off + (uint64_t)(uint32_t)c_px * UINT64_C(4));
      if (src_rc != 0) return src_rc;
      int32_t k = 0;
      for (; k + 8 <= c_px; k += 8) {
        const v128_t svec = wasm_v128_load((const uint8_t *)(srow + k));
        back_store_v128(d_off + (uint64_t)(k * 4), expand_565_x4(wasm_u32x4_extend_low_u16x8(svec), 11, 5, 0));
        back_store_v128(d_off + (uint64_t)(k * 4 + 16), expand_565_x4(wasm_u32x4_extend_high_u16x8(svec), 11, 5, 0));
      }
      for (; k < c_px; ++k) {
        back_store_u32(d_off + (uint64_t)(k * 4), kwfex_wine_conv_565_to_8888_px((DWORD)srow[k], 11, 5, 0));
      }
      x += c_px;
    }
  }
  return 0;
}

/* Constant-color semi-transparent RGBA rectangle overlay onto 32-bit BGRA/ARGB dst.
 * Uses upfront atomic 2D write preflight + 8 px/iter pure i16x8 SIMD over 16-page write spans.
 * Blends (B,G,R,255) over dst with exact (fg_c*a + dst_c*(255-a) + 127) / 255. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_alpha_fill_rect_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, uint32_t fg_argb) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 4;
  const int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, d_rb, h);
  if (prc < 0) return prc;
  const uint32_t a = (fg_argb >> 24) & 0xffu;
  if (a == 0u) return 0;
  if (a == 255u) return solid_32_v128_nopf(dst_va, w, h, d_stride, fg_argb);

  const uint32_t ia = 255u - a;
  const uint32_t sb = fg_argb & 0xffu;
  const uint32_t sg = (fg_argb >> 8) & 0xffu;
  const uint32_t sr = (fg_argb >> 16) & 0xffu;
  const uint32_t fga = fg_argb | 0xff000000u;
  const v128_t va = wasm_i16x8_splat((int16_t)a);
  const v128_t via = wasm_i16x8_splat((int16_t)ia);
  const v128_t vfg_a = wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)fga)), va);

  const int32_t is_contig = (d_stride == d_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
      uint64_t d_off = 0;
      const int32_t dn = gva_ps_write_span(d_va, req, &d_off);
      if (dn < 0) return dn;
      if (dn < 4) {
        uint64_t bo[4] = {0, 0, 0, 0};
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) {
          if (gva_ps_write(d_va + b, 1, &bo[b]) < 1) return -1;
        }
        uint32_t dpx = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) dpx |= (back_load_u8(bo[b]) << (b * 8u));
        const uint32_t rb = (sb * a + (dpx & 0xffu) * ia + 127u) / 255u;
        const uint32_t rg = (sg * a + ((dpx >> 8) & 0xffu) * ia + 127u) / 255u;
        const uint32_t rr = (sr * a + ((dpx >> 16) & 0xffu) * ia + 127u) / 255u;
        const uint32_t ra = (255u * a + (dpx >> 24) * ia + 127u) / 255u;
        const uint32_t opx = rb | (rg << 8) | (rr << 16) | (ra << 24);
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) back_store_u8(bo[b], (opx >> (b * 8u)) & 0xffu);
        d_va += 4u;
        rem_px -= 1;
        continue;
      }
      int32_t c_px = dn >> 2;
      if (c_px > rem_px) c_px = rem_px;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const uint64_t da0 = d_off + (uint64_t)(x * 4), da1 = da0 + 16u;
        const v128_t d03 = back_load_v128(da0), d47 = back_load_v128(da1);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(vfg_a, wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d03), via)));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(vfg_a, wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d03), via)));
        const v128_t r45 = div255_round_u16x8(wasm_i16x8_add(vfg_a, wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d47), via)));
        const v128_t r67 = div255_round_u16x8(wasm_i16x8_add(vfg_a, wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d47), via)));
        back_store_v128(da0, wasm_u8x16_narrow_i16x8(r01, r23));
        back_store_v128(da1, wasm_u8x16_narrow_i16x8(r45, r67));
      }
      for (; x < c_px; ++x) {
        const uint64_t da = d_off + (uint64_t)(x * 4);
        const uint32_t dpx = back_load_u32(da);
        const uint32_t rb = (sb * a + (dpx & 0xffu) * ia + 127u) / 255u;
        const uint32_t rg = (sg * a + ((dpx >> 8) & 0xffu) * ia + 127u) / 255u;
        const uint32_t rr = (sr * a + ((dpx >> 16) & 0xffu) * ia + 127u) / 255u;
        const uint32_t ra = (255u * a + (dpx >> 24) * ia + 127u) / 255u;
        back_store_u32(da, rb | (rg << 8) | (rr << 16) | (ra << 24));
      }
      d_va += (uint64_t)(c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

/* Nearest-neighbor scaled 32-bit sprite blit with transparent colorkey (TransparentBlt).
 * Reuses kwfex_z3e_transparent_stretch_32 (Wine DDA + 256-px stack strip + v128.bitselect). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blit_colorkey_stretch_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h,
    uint32_t colorkey) {
  return kwfex_z3e_transparent_stretch_32(
      dst_va, d_stride, src_va, s_stride, dst_w, dst_h, src_w, src_h, colorkey);
}

__attribute__((noinline))
static int32_t z3e_load_palette_256(uint64_t pal_va, uint32_t *pal_out) {
  uint64_t cur_va = pal_va;
  int32_t rem_b = 1024;
  int32_t idx = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  while (rem_b > 0) {
    uint64_t off = 0;
    const int32_t got = gva_ps_read_span(cur_va, rem_b, &off);
    if (got >= 4) {
      int32_t n_u32 = got >> 2;
      if (n_u32 > (256 - idx)) n_u32 = 256 - idx;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < n_u32; ++k) {
        pal_out[idx + k] = back_load_u32(off + (uint64_t)(k * 4)) & 0x00ffffffu;
      }
      idx += n_u32;
      cur_va += (uint64_t)(n_u32 * 4);
      rem_b -= n_u32 * 4;
    } else if (got < 0) {
      return got;
    } else {
      uint32_t v = 0;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (uint32_t b = 0; b < 4u; ++b) {
        uint64_t bo = 0;
        if (gva_ps_read_span(cur_va + b, 1, &bo) < 1) return -1;
        v |= (back_load_u8(bo) << (b * 8u));
      }
      pal_out[idx++] = v & 0x00ffffffu;
      cur_va += 4u;
      rem_b -= 4;
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t dda_sample_row8_pal_chunk(
    uint64_t s_row_va, int32_t src_w, z3e_dda_t *hp,
    const uint32_t *pal, uint32_t *out, int32_t count,
    uint64_t d_off, uint64_t d_end) {
  uint64_t cur_va = 0, cur_off = 0;
  int32_t cur_len = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < count; ++k) {
    int32_t sx = z3e_dda_next_src(hp);
    if (sx < 0) sx = 0;
    else if (sx >= src_w) sx = src_w - 1;
    const uint64_t pva = s_row_va + (uint64_t)(uint32_t)sx;
    if (cur_len == 0 || pva < cur_va || pva + 1u > cur_va + (uint64_t)(uint32_t)cur_len) {
      const int32_t rem_b = src_w - sx;
      const int32_t req = rem_b > 65536 ? 65536 : rem_b;
      uint64_t off = 0;
      const int32_t got = gva_ps_read_span(pva, req, &off);
      if (got < 1) return -1;
      if (d_end > off && off + (uint64_t)(uint32_t)got > d_off) return 1;
      cur_va = pva; cur_off = off; cur_len = got;
    }
    out[k] = pal[back_load_u8(cur_off + (pva - cur_va))];
  }
  return 0;
}

/* Nearest-neighbor scaled 8-bit paletted DIB + 256-entry u32 palette -> 32-bit XRGB8888.
 * Stages palette once on stack (rgbReserved masked to 0x00), uses Wine DDA + 256-px strip +
 * 4x-unrolled v128 stores, and atomic upfront preflight on dst/src8/palette. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blit_8bpp_pal_to_32_stretch(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src8_va, int32_t s_stride,
    uint64_t palette_va,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0) return 2;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, dst_w * 4, dst_h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src8_va, (int64_t)s_stride, src_w, src_h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(palette_va, 1024, 1024, 1);
  if (prc < 0) return prc;

  _Alignas(16) uint32_t pal[256];
  prc = z3e_load_palette_256(palette_va, pal);
  if (prc < 0) return prc;

  _Alignas(16) uint32_t srow[256];
  z3e_dda_t vp;
  z3e_dda_init(&vp, dst_h, src_h);
  for (int32_t dy = 0; dy < dst_h; ++dy) {
    int32_t sy = z3e_dda_next_src(&vp);
    if (sy < 0) sy = 0;
    else if (sy >= src_h) sy = src_h - 1;
    const uint64_t d_row_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    const uint64_t s_row_va = src8_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
    z3e_dda_t hp;
    z3e_dda_init(&hp, dst_w, src_w);
    int32_t x = 0;
    while (x < dst_w) {
      const uint64_t dva = d_row_va + (uint64_t)(uint32_t)x * UINT64_C(4);
      const int32_t rem_px = dst_w - x;
      uint64_t d_off = 0;
      const int32_t d_n = gva_ps_write_span(dva, rem_px > 256 ? 1024 : rem_px * 4, &d_off);
      if (d_n < 0) return d_n;
      if (d_n < 4) return 1;
      int32_t c_px = d_n >> 2;
      if (c_px > 256) c_px = 256;
      if (c_px > rem_px) c_px = rem_px;
      const int32_t src_rc = dda_sample_row8_pal_chunk(
          s_row_va, src_w, &hp, pal, srow, c_px, d_off, d_off + (uint64_t)(uint32_t)c_px * UINT64_C(4));
      if (src_rc != 0) return src_rc;
      int32_t k = 0;
      for (; k + 16 <= c_px; k += 16) {
        back_store_v128(d_off + (uint64_t)(k * 4), wasm_v128_load((const uint8_t *)(srow + k)));
        back_store_v128(d_off + (uint64_t)(k * 4 + 16), wasm_v128_load((const uint8_t *)(srow + k + 4)));
        back_store_v128(d_off + (uint64_t)(k * 4 + 32), wasm_v128_load((const uint8_t *)(srow + k + 8)));
        back_store_v128(d_off + (uint64_t)(k * 4 + 48), wasm_v128_load((const uint8_t *)(srow + k + 12)));
      }
      for (; k + 4 <= c_px; k += 4) {
        back_store_v128(d_off + (uint64_t)(k * 4), wasm_v128_load((const uint8_t *)(srow + k)));
      }
      for (; k < c_px; ++k) {
        back_store_u32(d_off + (uint64_t)(k * 4), srow[k]);
      }
      x += c_px;
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t poly_load_vertices_i32(
    uint64_t pts_va, int32_t n_pts, int32_t *vx, int32_t *vy,
    int32_t bounds_w, int32_t bounds_h, int32_t *out_bbox) {
  int32_t min_x = bounds_w, max_x = -1, min_y = bounds_h, max_y = -1;
  uint64_t cur_va = 0, cur_off = 0;
  int32_t cur_len = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < n_pts; ++i) {
    const uint64_t pva = pts_va + (uint64_t)(uint32_t)i * UINT64_C(8);
    int32_t px = 0, py = 0;
    if (cur_len == 0 || pva < cur_va || pva + 8u > cur_va + (uint64_t)(uint32_t)cur_len) {
      const int32_t rem_b = (n_pts - i) * 8;
      uint64_t off = 0;
      const int32_t got = gva_ps_read_span(pva, rem_b, &off);
      if (got >= 8) {
        cur_va = pva; cur_off = off; cur_len = got;
        px = (int32_t)back_load_u32(off);
        py = (int32_t)back_load_u32(off + 4u);
      } else if (got < 0) {
        return got;
      } else {
        uint32_t ux = 0, uy = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) {
          uint64_t bo = 0;
          if (gva_ps_read_span(pva + b, 1, &bo) < 1) return -1;
          ux |= (back_load_u8(bo) << (b * 8u));
        }
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t b = 0; b < 4u; ++b) {
          uint64_t bo = 0;
          if (gva_ps_read_span(pva + 4u + b, 1, &bo) < 1) return -1;
          uy |= (back_load_u8(bo) << (b * 8u));
        }
        px = (int32_t)ux;
        py = (int32_t)uy;
      }
    } else {
      const uint64_t off = cur_off + (pva - cur_va);
      px = (int32_t)back_load_u32(off);
      py = (int32_t)back_load_u32(off + 4u);
    }
    vx[i] = px;
    vy[i] = py;
    if (px < min_x) min_x = px;
    if (px > max_x) max_x = px;
    if (py < min_y) min_y = py;
    if (py > max_y) max_y = py;
  }
  if (min_x < 0) min_x = 0;
  if (min_y < 0) min_y = 0;
  if (max_x >= bounds_w) max_x = bounds_w - 1;
  if (max_y >= bounds_h) max_y = bounds_h - 1;
  out_bbox[0] = min_x;
  out_bbox[1] = min_y;
  out_bbox[2] = max_x;
  out_bbox[3] = max_y;
  return 0;
}

__attribute__((noinline))
static int32_t poly_scan_intersections(
    const int32_t *vx, const int32_t *vy, int32_t n_pts, int32_t y, int32_t *xs) {
  int32_t nx = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < n_pts; ++i) {
    const int32_t j = (i + 1 == n_pts) ? 0 : (i + 1);
    const int32_t x0 = vx[i], y0 = vy[i], x1 = vx[j], y1 = vy[j];
    if (y0 == y1) continue;
    if ((y0 <= y && y < y1) || (y1 <= y && y < y0)) {
      const int64_t num = (int64_t)(y - y0) * (int64_t)(x1 - x0);
      const int64_t den = (int64_t)(y1 - y0);
      int64_t ix = (int64_t)x0 + (num / den);
      if (ix < (int64_t)INT32_MIN) ix = INT32_MIN;
      if (ix > (int64_t)INT32_MAX) ix = INT32_MAX;
      xs[nx++] = (int32_t)ix;
    }
  }
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 1; i < nx; ++i) {
    const int32_t key = xs[i];
    int32_t k = i - 1;
    #pragma clang loop vectorize(disable) unroll(disable)
    while (k >= 0 && xs[k] > key) {
      xs[k + 1] = xs[k];
      --k;
    }
    xs[k + 1] = key;
  }
  return nx;
}

/* Concave/convex N-vertex (3 <= n <= 64) integer polygon scanline fill (even-odd winding rule).
 * Uses bounded stack buffers, atomic bounding-box 2D preflight upfront, and v128/back_fill_b spans.
 * All scalar edge/vertex helpers are noinline + vectorize(disable) to prevent SLP extract/replace_lane. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_polygon_scanline_fill_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    uint64_t pts_va, int32_t n_pts,
    uint32_t color) {
  if (bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0 || n_pts < 3 || n_pts > 64) return 2;
  if (bounds_w == 0 || bounds_h == 0) return 0;
  int32_t prc = gva_preflight_rect_read(pts_va, n_pts * 8, n_pts * 8, 1);
  if (prc < 0) return prc;

  int32_t vx[64], vy[64], bbox[4] = {0, 0, -1, -1};
  prc = poly_load_vertices_i32(pts_va, n_pts, vx, vy, bounds_w, bounds_h, bbox);
  if (prc < 0) return prc;
  const int32_t min_x = bbox[0], min_y = bbox[1], max_x = bbox[2], max_y = bbox[3];
  if (min_x > max_x || min_y > max_y) return 0;

  const uint64_t bb_va = dst_va + (uint64_t)((int64_t)min_y * (int64_t)d_stride + (int64_t)min_x * 4);
  prc = gva_preflight_rect_write(bb_va, (int64_t)d_stride, (max_x - min_x + 1) * 4, (max_y - min_y + 1));
  if (prc < 0) return prc;

  int32_t xs[64];
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = min_y; y <= max_y; ++y) {
    const int32_t nx = poly_scan_intersections(vx, vy, n_pts, y, xs);
    const uint64_t row_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t p = 0; p + 1 < nx; p += 2) {
      int32_t lx = xs[p];
      int32_t rx = xs[p + 1] - 1;
      if (lx < min_x) lx = min_x;
      if (rx > max_x) rx = max_x;
      if (lx <= rx) {
        const uint64_t dva = row_va + (uint64_t)((int64_t)lx * 4);
        const int32_t rc = solid_32_v128_nopf(dva, rx - lx + 1, 1, d_stride, color);
        if (rc != 0) return rc;
      }
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t ellipse_row_inset_i64(
    int32_t w, int32_t h, int32_t y, int64_t w2, int64_t h2, int64_t rhs) {
  const int64_t dy2 = z3e_scalar_sq_i64((int64_t)(2 * y - (h - 1)));
  const int64_t term_y = dy2 * w2;
  int32_t inset = 0;
  const int32_t half_w = w / 2;
  #pragma clang loop vectorize(disable) unroll(disable)
  while (inset <= half_w) {
    const int64_t dx2 = z3e_scalar_sq_i64((int64_t)(2 * inset - (w - 1)));
    if (dx2 * h2 + term_y <= rhs) return inset;
    ++inset;
  }
  return half_w + 1;
}

/* Filled integer ellipse inscribed in [0..w-1] x [0..h-1] using exact doubled-coordinate
 * int64 scanline insets (overflow-proof for w,h <= 32768) + hoisted gva_span_cache_t fills. */
static int32_t ellipse_fill_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, uint32_t fill_color,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || w > 32768 || h > 32768 || (d_stride & 3) != 0) return 2;
  const int32_t prc = batch_preflight_w(bsc, dst_va, w * 4, h, d_stride);
  if (prc < 0) return prc;
  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, w * 4, h, d_stride, bsc);
  if (w <= 2 || h <= 2) return fill_rect_sc(&d_sc, dst_va, w, h, d_stride, fill_color);

  const int64_t w2 = z3e_scalar_sq_i64((int64_t)w);
  const int64_t h2 = z3e_scalar_sq_i64((int64_t)h);
  const int64_t rhs = w2 * h2;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = 0; y < h; ++y) {
    const int32_t inset = ellipse_row_inset_i64(w, h, y, w2, h2, rhs);
    const int32_t span_w = w - 2 * inset;
    if (span_w > 0) {
      const uint64_t dva = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride + (int64_t)inset * 4);
      const int32_t rc = fill_rect_sc(&d_sc, dva, span_w, 1, d_stride, fill_color);
      if (rc != 0) return rc;
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t ellipse_arc_fill_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, uint32_t color,
    int32_t mode, int32_t border_w,
    gva_batch_span_cache_t *bsc) {
  if (mode == 0) return ellipse_fill_32_bsc(dst_va, d_stride, w, h, color, bsc);
  if (mode != 1 || border_w <= 0) return 2;
  if (w <= 0 || h <= 0 || w > 32768 || h > 32768 || (d_stride & 3) != 0) return 2;
  if (w <= 2 * border_w || h <= 2 * border_w || w <= 2 || h <= 2) {
    return ellipse_fill_32_bsc(dst_va, d_stride, w, h, color, bsc);
  }
  const int32_t prc = batch_preflight_w(bsc, dst_va, w * 4, h, d_stride);
  if (prc < 0) return prc;
  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, w * 4, h, d_stride, bsc);

  const int32_t iw = w - 2 * border_w;
  const int32_t ih = h - 2 * border_w;
  const int64_t w2 = z3e_scalar_sq_i64((int64_t)w);
  const int64_t h2 = z3e_scalar_sq_i64((int64_t)h);
  const int64_t rhs = w2 * h2;
  const int64_t iw2 = z3e_scalar_sq_i64((int64_t)iw);
  const int64_t ih2 = z3e_scalar_sq_i64((int64_t)ih);
  const int64_t irhs = iw2 * ih2;

  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = 0; y < h; ++y) {
    const int32_t outer_inset = ellipse_row_inset_i64(w, h, y, w2, h2, rhs);
    const int32_t outer_r = w - 1 - outer_inset;
    if (outer_inset > outer_r) continue;
    const uint64_t row_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    if (y < border_w || y >= h - border_w) {
      const uint64_t dva = row_va + (uint64_t)((int64_t)outer_inset * 4);
      const int32_t rc = fill_rect_sc(&d_sc, dva, outer_r - outer_inset + 1, 1, d_stride, color);
      if (rc != 0) return rc;
      continue;
    }
    const int32_t inner_inset = ellipse_row_inset_i64(iw, ih, y - border_w, iw2, ih2, irhs);
    if (inner_inset * 2 >= iw) {
      const uint64_t dva = row_va + (uint64_t)((int64_t)outer_inset * 4);
      const int32_t rc = fill_rect_sc(&d_sc, dva, outer_r - outer_inset + 1, 1, d_stride, color);
      if (rc != 0) return rc;
      continue;
    }
    const int32_t in_l = border_w + inner_inset;
    const int32_t in_r = w - 1 - border_w - inner_inset;
    const int32_t left_r = (in_l - 1 < outer_r) ? (in_l - 1) : outer_r;
    if (outer_inset <= left_r) {
      const uint64_t dva = row_va + (uint64_t)((int64_t)outer_inset * 4);
      const int32_t rc = fill_rect_sc(&d_sc, dva, left_r - outer_inset + 1, 1, d_stride, color);
      if (rc != 0) return rc;
    }
    const int32_t right_l = (in_r + 1 > outer_inset) ? (in_r + 1) : outer_inset;
    if (right_l <= outer_r) {
      const uint64_t dva = row_va + (uint64_t)((int64_t)right_l * 4);
      const int32_t rc = fill_rect_sc(&d_sc, dva, outer_r - right_l + 1, 1, d_stride, color);
      if (rc != 0) return rc;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_ellipse_fill_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, uint32_t fill_color) {
  return ellipse_fill_32_bsc(dst_va, d_stride, w, h, fill_color, NULL);
}

__attribute__((noinline))
static int32_t dda_sample_row24_chunk_sc(
    gva_span_cache_t *s_sc,
    uint64_t s_row_va, int32_t src_w, z3e_dda_t *hp,
    uint32_t *out, int32_t count,
    uint64_t d_off, uint64_t d_end) {
  uint64_t cur_va = 0, cur_off = 0;
  int32_t cur_len = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < count; ++k) {
    int32_t sx = z3e_dda_next_src(hp);
    if (sx < 0) sx = 0;
    else if (sx >= src_w) sx = src_w - 1;
    const uint64_t pva = s_row_va + (uint64_t)(uint32_t)sx * UINT64_C(3);
    if (cur_len == 0 || pva < cur_va || pva + 3u > cur_va + (uint64_t)(uint32_t)cur_len) {
      const int32_t rem_b = (src_w - sx) * 3;
      const int32_t req = rem_b > 65536 ? 65536 : rem_b;
      uint64_t off = 0;
      const int32_t got = s_sc ? gva_sc_read(s_sc, pva, req, &off)
                               : gva_ps_read_span(pva, req, &off);
      if (got >= 3) {
        if (d_end > off && off + (uint64_t)(uint32_t)got > d_off) return 1;
        cur_va = pva; cur_off = off; cur_len = got;
      } else if (got < 0) {
        return got;
      } else {
        /* 4096 % 3 == 1 straddle-safe read through hoisted s_sc (zero miss storm!). */
        uint64_t b0 = 0, b1 = 0, b2 = 0;
        const int32_t r0 = s_sc ? gva_sc_read(s_sc, pva, 1, &b0) : gva_ps_read_span(pva, 1, &b0);
        if (r0 < 1) return r0 < 0 ? r0 : -1;
        const int32_t r1 = s_sc ? gva_sc_read(s_sc, pva + 1u, 1, &b1) : gva_ps_read_span(pva + 1u, 1, &b1);
        if (r1 < 1) return r1 < 0 ? r1 : -1;
        const int32_t r2 = s_sc ? gva_sc_read(s_sc, pva + 2u, 1, &b2) : gva_ps_read_span(pva + 2u, 1, &b2);
        if (r2 < 1) return r2 < 0 ? r2 : -1;
        if ((d_end > b0 && b0 + 1u > d_off) ||
            (d_end > b1 && b1 + 1u > d_off) ||
            (d_end > b2 && b2 + 1u > d_off)) return 1;
        out[k] = back_load_u8(b0) | (back_load_u8(b1) << 8) | (back_load_u8(b2) << 16);
        continue;
      }
    }
    const uint64_t so = cur_off + (pva - cur_va);
    out[k] = back_load_u8(so) | (back_load_u8(so + 1u) << 8) | (back_load_u8(so + 2u) << 16);
  }
  return 0;
}

/* Nearest-neighbor scaled 24-bit BGR DIB -> 32-bit XRGB8888 (rgbReserved = 0x00).
 * Uses Wine Bresenham DDA + hoisted batch span caches + 256-px stack strip + 4x-unrolled v128 stores. */
__attribute__((noinline))
static int32_t blit_24bpp_to_32_stretch_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src24_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h,
    gva_batch_span_cache_t *bsc) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 3) ||
      (d_stride & 3) != 0) return 2;
  int32_t prc = batch_preflight_w(bsc, dst_va, dst_w * 4, dst_h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src24_va, src_w * 3, src_h, s_stride);
  if (prc < 0) return prc;

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va, dst_w * 4, dst_h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src24_va, src_w * 3, src_h, s_stride, bsc);

  _Alignas(16) uint32_t srow[256];
  z3e_dda_t vp;
  z3e_dda_init(&vp, dst_h, src_h);
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t dy = 0; dy < dst_h; ++dy) {
    int32_t sy = z3e_dda_next_src(&vp);
    if (sy < 0) sy = 0;
    else if (sy >= src_h) sy = src_h - 1;
    const uint64_t d_row_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    const uint64_t s_row_va = src24_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
    z3e_dda_t hp;
    z3e_dda_init(&hp, dst_w, src_w);
    int32_t x = 0;
    while (x < dst_w) {
      const uint64_t dva = d_row_va + (uint64_t)(uint32_t)x * UINT64_C(4);
      const int32_t rem_px = dst_w - x;
      uint64_t d_off = 0;
      const int32_t d_n = gva_sc_write(&d_sc, dva, rem_px > 256 ? 1024 : rem_px * 4, &d_off);
      if (d_n < 0) return d_n;
      if (d_n < 4) return 1;
      int32_t c_px = d_n >> 2;
      if (c_px > 256) c_px = 256;
      if (c_px > rem_px) c_px = rem_px;
      const int32_t src_rc = dda_sample_row24_chunk_sc(
          &s_sc, s_row_va, src_w, &hp, srow, c_px, d_off, d_off + (uint64_t)(uint32_t)c_px * UINT64_C(4));
      if (src_rc != 0) return src_rc;
      int32_t k = 0;
      for (; k + 16 <= c_px; k += 16) {
        back_store_v128(d_off + (uint64_t)(k * 4), wasm_v128_load((const uint8_t *)(srow + k)));
        back_store_v128(d_off + (uint64_t)(k * 4 + 16), wasm_v128_load((const uint8_t *)(srow + k + 4)));
        back_store_v128(d_off + (uint64_t)(k * 4 + 32), wasm_v128_load((const uint8_t *)(srow + k + 8)));
        back_store_v128(d_off + (uint64_t)(k * 4 + 48), wasm_v128_load((const uint8_t *)(srow + k + 12)));
      }
      for (; k + 4 <= c_px; k += 4) {
        back_store_v128(d_off + (uint64_t)(k * 4), wasm_v128_load((const uint8_t *)(srow + k)));
      }
      for (; k < c_px; ++k) {
        back_store_u32(d_off + (uint64_t)(k * 4), srow[k]);
      }
      x += c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_blit_24bpp_to_32_stretch(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src24_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h) {
  return blit_24bpp_to_32_stretch_bsc(dst_va, d_stride, src24_va, s_stride, dst_w, dst_h, src_w, src_h, NULL);
}

__attribute__((noinline))
static int32_t gauss5_horiz_row_u16(
    uint64_t s_row_va, int32_t w, uint32_t *src_tmp, uint16_t *out_u16) {
  const int32_t s_rb = w * 4;
  uint64_t s_off = 0;
  const int32_t sn = gva_ps_read_span(s_row_va, s_rb, &s_off);
  const uint32_t *rp = src_tmp;
  if (sn >= s_rb) {
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t x = 0; x < w; ++x) src_tmp[x] = back_load_u32(s_off + (uint64_t)(x * 4));
  } else {
    const int32_t rc = bilin_stage_src_row(s_row_va, w, src_tmp);
    if (rc != 0) return rc;
  }
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t x = 0; x < w; ++x) {
    const int32_t xm2 = (x - 2 < 0) ? 0 : (x - 2);
    const int32_t xm1 = (x - 1 < 0) ? 0 : (x - 1);
    const int32_t xp1 = (x + 1 >= w) ? (w - 1) : (x + 1);
    const int32_t xp2 = (x + 2 >= w) ? (w - 1) : (x + 2);
    const uint32_t p0 = rp[xm2], p1 = rp[xm1], p2 = rp[x], p3 = rp[xp1], p4 = rp[xp2];
    uint16_t *o = out_u16 + (x * 4);
    #pragma clang loop vectorize(disable) unroll(disable)
    for (uint32_t c = 0; c < 4u; ++c) {
      const uint32_t sh = c * 8u;
      o[c] = (uint16_t)(
          ((p0 >> sh) & 0xffu) +
          4u * ((p1 >> sh) & 0xffu) +
          6u * ((p2 >> sh) & 0xffu) +
          4u * ((p3 >> sh) & 0xffu) +
          ((p4 >> sh) & 0xffu));
    }
  }
  return 0;
}

/* Exact 2-pass separable [1,4,6,4,1]^T * [1,4,6,4,1] / 256 5-tap Gaussian blur (clamp-to-edge).
 * Zero intermediate rounding error: horizontal sums (<=4080) stay in uint16_t across a 5-row
 * stack ring (w<=512 -> 20 KiB), vertical pass runs pure i16x8 SIMD (<=65280+128=65408 <= u16 max). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_gaussian_blur5_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || w > 512 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, rb, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, rb, h);
  if (prc < 0) return prc;

  uint64_t chk_d = 0, chk_s = 0;
  const int32_t chk_dn = gva_ps_write_span(dst_va, rb, &chk_d);
  const int32_t chk_sn = gva_ps_read_span(src_va, rb, &chk_s);
  if (chk_dn >= 4 && chk_sn >= 4) {
    if (chk_d + (uint64_t)(uint32_t)chk_dn > chk_s && chk_s + (uint64_t)(uint32_t)chk_sn > chk_d) return 1;
  }

  _Alignas(16) uint16_t ring[5][512 * 4];
  _Alignas(16) uint32_t src_tmp[512];
  int32_t ring_sy[5] = { -1, -1, -1, -1, -1 };
  const v128_t v128_bias = wasm_i16x8_splat(128);

  for (int32_t y = 0; y < h; ++y) {
    int32_t slots[5];
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t d = -2; d <= 2; ++d) {
      int32_t sy = y + d;
      if (sy < 0) sy = 0;
      else if (sy >= h) sy = h - 1;
      const int32_t sl = sy % 5;
      if (ring_sy[sl] != sy) {
        const uint64_t s_row_va = src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
        const int32_t rc = gauss5_horiz_row_u16(s_row_va, w, src_tmp, ring[sl]);
        if (rc != 0) return rc;
        ring_sy[sl] = sy;
      }
      slots[d + 2] = sl;
    }
    const uint16_t *r0p = ring[slots[0]], *r1p = ring[slots[1]], *r2p = ring[slots[2]],
                   *r3p = ring[slots[3]], *r4p = ring[slots[4]];

    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t dx = 0, rem_px = w;
    while (rem_px > 0) {
      uint64_t d_off = 0;
      const int32_t dn = gva_ps_write_span(d_va, rem_px * 4, &d_off);
      if (dn < 0) return dn;
      if (dn < 4) return 1;
      int32_t chunk_px = dn >> 2;
      if (chunk_px > rem_px) chunk_px = rem_px;
      int32_t k = 0;
      for (; k + 4 <= chunk_px; k += 4) {
        const int32_t base = (dx + k) * 4;
        const v128_t a0 = wasm_v128_load(r0p + base), a1 = wasm_v128_load(r1p + base),
                     a2 = wasm_v128_load(r2p + base), a3 = wasm_v128_load(r3p + base),
                     a4 = wasm_v128_load(r4p + base);
        const v128_t b0 = wasm_v128_load(r0p + base + 8), b1 = wasm_v128_load(r1p + base + 8),
                     b2 = wasm_v128_load(r2p + base + 8), b3 = wasm_v128_load(r3p + base + 8),
                     b4 = wasm_v128_load(r4p + base + 8);
        const v128_t sa = wasm_u16x8_shr(wasm_i16x8_add(
            wasm_i16x8_add(wasm_i16x8_add(a0, a4), wasm_i16x8_shl(wasm_i16x8_add(a1, a3), 2)),
            wasm_i16x8_add(wasm_i16x8_add(wasm_i16x8_shl(a2, 2), wasm_i16x8_shl(a2, 1)), v128_bias)), 8);
        const v128_t sb = wasm_u16x8_shr(wasm_i16x8_add(
            wasm_i16x8_add(wasm_i16x8_add(b0, b4), wasm_i16x8_shl(wasm_i16x8_add(b1, b3), 2)),
            wasm_i16x8_add(wasm_i16x8_add(wasm_i16x8_shl(b2, 2), wasm_i16x8_shl(b2, 1)), v128_bias)), 8);
        back_store_v128(d_off + (uint64_t)(k * 4), wasm_u8x16_narrow_i16x8(sa, sb));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < chunk_px; ++k) {
        const int32_t base = (dx + k) * 4;
        uint32_t opx = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t c = 0; c < 4u; ++c) {
          const uint32_t v = (uint32_t)r0p[base + c] + 4u * (uint32_t)r1p[base + c] +
                             6u * (uint32_t)r2p[base + c] + 4u * (uint32_t)r3p[base + c] +
                             (uint32_t)r4p[base + c];
          opx |= (((v + 128u) >> 8) << (c * 8u));
        }
        back_store_u32(d_off + (uint64_t)(k * 4), opx);
      }
      dx += chunk_px;
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      rem_px -= chunk_px;
    }
  }
  return 0;
}

/* Smooth Q8 bilinear-filtered scaled premultiplied AlphaBlend (AC_SRC_ALPHA + const_alpha).
 * Reuses bilin_lerp_swar + bilin_stage_src_row + 1-row top/bot swap cache + 4 px/iter pure i16x8
 * SRC_OVER (saturating u8x16.narrow_i16x8, zero extract_lane/replace_lane, alias reject rc=1). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_bilinear_alpha_stretch_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h,
    uint32_t const_alpha) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      dst_w > 1024 || src_w > 1024 || const_alpha > 255u ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = dst_w * 4, s_rb = src_w * 4;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, d_rb, dst_h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, s_rb, src_h);
  if (prc < 0) return prc;
  if (const_alpha == 0u) return 0;

  uint64_t chk_d = 0, chk_s = 0;
  const int32_t chk_dn = gva_ps_write_span(dst_va, d_rb, &chk_d);
  const int32_t chk_sn = gva_ps_read_span(src_va, s_rb, &chk_s);
  if (chk_dn >= 4 && chk_sn >= 4) {
    if (chk_d + (uint64_t)(uint32_t)chk_dn > chk_s && chk_s + (uint64_t)(uint32_t)chk_sn > chk_d) return 1;
  }

  const int32_t u_step = (src_w > 1 && dst_w > 1) ? (((src_w - 1) * 256) / (dst_w - 1)) : 0;
  const int32_t v_step = (src_h > 1 && dst_h > 1) ? (((src_h - 1) * 256) / (dst_h - 1)) : 0;
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);

  _Alignas(16) uint32_t buf_a[1024], buf_b[1024], src_tmp[1024];
  uint32_t *top_p = buf_a, *bot_p = buf_b;
  int32_t cached_top = -1, cached_bot = -1;

  for (int32_t dy = 0; dy < dst_h; ++dy) {
    const int32_t v = dy * v_step;
    const int32_t sy0 = v >> 8;
    const uint32_t fy = (uint32_t)(v & 255);
    const uint32_t ify = 256u - fy;
    const int32_t sy1 = (sy0 + 1 < src_h) ? (sy0 + 1) : sy0;
    const int need_bot = (sy1 != sy0 && fy != 0u);

    if (sy0 != cached_top) {
      if (sy0 == cached_bot) {
        uint32_t *t = top_p; top_p = bot_p; bot_p = t;
        const int32_t ci = cached_top; cached_top = cached_bot; cached_bot = ci;
      } else {
        const uint64_t s0_va = src_va + (uint64_t)((int64_t)sy0 * (int64_t)s_stride);
        uint64_t s0_off = 0;
        const int32_t s0_n = gva_ps_read_span(s0_va, s_rb, &s0_off);
        if (s0_n >= s_rb) {
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int32_t dx = 0; dx < dst_w; ++dx) {
            const int32_t u = dx * u_step;
            const int32_t sx0 = u >> 8;
            const uint32_t fx = (uint32_t)(u & 255);
            const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
            top_p[dx] = bilin_lerp_swar(
                back_load_u32(s0_off + (uint64_t)(sx0 * 4)),
                back_load_u32(s0_off + (uint64_t)(sx1 * 4)), 256u - fx, fx);
          }
        } else {
          const int32_t rc = bilin_stage_src_row(s0_va, src_w, src_tmp);
          if (rc != 0) return rc;
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int32_t dx = 0; dx < dst_w; ++dx) {
            const int32_t u = dx * u_step;
            const int32_t sx0 = u >> 8;
            const uint32_t fx = (uint32_t)(u & 255);
            const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
            top_p[dx] = bilin_lerp_swar(src_tmp[sx0], src_tmp[sx1], 256u - fx, fx);
          }
        }
        cached_top = sy0;
      }
    }
    if (need_bot && sy1 != cached_bot) {
      const uint64_t s1_va = src_va + (uint64_t)((int64_t)sy1 * (int64_t)s_stride);
      uint64_t s1_off = 0;
      const int32_t s1_n = gva_ps_read_span(s1_va, s_rb, &s1_off);
      if (s1_n >= s_rb) {
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t dx = 0; dx < dst_w; ++dx) {
          const int32_t u = dx * u_step;
          const int32_t sx0 = u >> 8;
          const uint32_t fx = (uint32_t)(u & 255);
          const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
          bot_p[dx] = bilin_lerp_swar(
              back_load_u32(s1_off + (uint64_t)(sx0 * 4)),
              back_load_u32(s1_off + (uint64_t)(sx1 * 4)), 256u - fx, fx);
        }
      } else {
        const int32_t rc = bilin_stage_src_row(s1_va, src_w, src_tmp);
        if (rc != 0) return rc;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t dx = 0; dx < dst_w; ++dx) {
          const int32_t u = dx * u_step;
          const int32_t sx0 = u >> 8;
          const uint32_t fx = (uint32_t)(u & 255);
          const int32_t sx1 = (sx0 + 1 < src_w) ? (sx0 + 1) : sx0;
          bot_p[dx] = bilin_lerp_swar(src_tmp[sx0], src_tmp[sx1], 256u - fx, fx);
        }
      }
      cached_bot = sy1;
    }

    const v128_t v_fy = wasm_i16x8_splat((int16_t)fy);
    const v128_t v_ify = wasm_i16x8_splat((int16_t)ify);
    uint64_t d_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    int32_t dx = 0, rem_px = dst_w;
    while (rem_px > 0) {
      uint64_t d_off = 0;
      const int32_t dn = gva_ps_write_span(d_va, rem_px * 4, &d_off);
      if (dn < 0) return dn;
      if (dn < 4) return 1;
      int32_t chunk_px = dn >> 2;
      if (chunk_px > rem_px) chunk_px = rem_px;
      int32_t k = 0;
      for (; k + 4 <= chunk_px; k += 4) {
        const v128_t tv = wasm_v128_load(&top_p[dx + k]);
        v128_t sv;
        if (need_bot) {
          const v128_t bv = wasm_v128_load(&bot_p[dx + k]);
          const v128_t s01 = wasm_u16x8_shr(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(tv), v_ify),
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(bv), v_fy)), 8);
          const v128_t s23 = wasm_u16x8_shr(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(tv), v_ify),
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(bv), v_fy)), 8);
          sv = wasm_u8x16_narrow_i16x8(s01, s23);
        } else {
          sv = tv;
        }
        v128_t s01 = wasm_u16x8_extend_low_u8x16(sv);
        v128_t s23 = wasm_u16x8_extend_high_u8x16(sv);
        if (const_alpha < 255u) {
          s01 = div255_round_u16x8(wasm_i16x8_mul(s01, vca));
          s23 = div255_round_u16x8(wasm_i16x8_mul(s23, vca));
          sv = wasm_u8x16_narrow_i16x8(s01, s23);
        }
        const v128_t sa_b = wasm_i8x16_shuffle(sv, sv, 3,3,3,3, 7,7,7,7, 11,11,11,11, 15,15,15,15);
        const v128_t ia01 = wasm_i16x8_sub(v255, wasm_u16x8_extend_low_u8x16(sa_b));
        const v128_t ia23 = wasm_i16x8_sub(v255, wasm_u16x8_extend_high_u8x16(sa_b));
        const uint64_t da = d_off + (uint64_t)(k * 4);
        const v128_t dv = back_load_v128(da);
        const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), ia01)));
        const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), ia23)));
        back_store_v128(da, wasm_u8x16_narrow_i16x8(r01, r23));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < chunk_px; ++k) {
        const uint32_t spx = need_bot
            ? bilin_lerp_swar(top_p[dx + k], bot_p[dx + k], ify, fy)
            : top_p[dx + k];
        const uint32_t sb = const_alpha < 255u ? ((spx & 0xffu) * const_alpha + 127u) / 255u : (spx & 0xffu);
        const uint32_t sg = const_alpha < 255u ? (((spx >> 8) & 0xffu) * const_alpha + 127u) / 255u : ((spx >> 8) & 0xffu);
        const uint32_t sr = const_alpha < 255u ? (((spx >> 16) & 0xffu) * const_alpha + 127u) / 255u : ((spx >> 16) & 0xffu);
        const uint32_t sa = const_alpha < 255u ? (((spx >> 24) & 0xffu) * const_alpha + 127u) / 255u : ((spx >> 24) & 0xffu);
        const uint32_t ia = 255u - sa;
        const uint64_t da = d_off + (uint64_t)(k * 4);
        const uint32_t dpx = back_load_u32(da);
        uint32_t rb = sb + ((dpx & 0xffu) * ia + 127u) / 255u;
        uint32_t rg = sg + (((dpx >> 8) & 0xffu) * ia + 127u) / 255u;
        uint32_t rr = sr + (((dpx >> 16) & 0xffu) * ia + 127u) / 255u;
        uint32_t ra = sa + (((dpx >> 24) & 0xffu) * ia + 127u) / 255u;
        if (rb > 255u) rb = 255u;
        if (rg > 255u) rg = 255u;
        if (rr > 255u) rr = 255u;
        if (ra > 255u) ra = 255u;
        back_store_u32(da, rb | (rg << 8) | (rr << 16) | (ra << 24));
      }
      dx += chunk_px;
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      rem_px -= chunk_px;
    }
  }
  return 0;
}

/* Nearest-neighbor scaled 15-bit RGB555 DIB -> 32-bit XRGB8888.
 * Reuses dda_sample_row16_chunk + expand_555_x4 (8 px/iter v128) + 1:1 fast path. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blit_16bpp_555_to_32_stretch(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src555_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h, int32_t src_w, int32_t src_h) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 1) != 0) return 2;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, dst_w * 4, dst_h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src555_va, (int64_t)s_stride, src_w * 2, src_h);
  if (prc < 0) return prc;
  if (dst_w == src_w && dst_h == src_h) {
    return kwfex_z3e_convert_555_to_8888_v128(dst_va, src555_va, dst_w, dst_h, d_stride, s_stride);
  }
  _Alignas(16) uint16_t srow[256];
  z3e_dda_t vp;
  z3e_dda_init(&vp, dst_h, src_h);
  for (int32_t dy = 0; dy < dst_h; ++dy) {
    int32_t sy = z3e_dda_next_src(&vp);
    if (sy < 0) sy = 0;
    else if (sy >= src_h) sy = src_h - 1;
    const uint64_t d_row_va = dst_va + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    const uint64_t s_row_va = src555_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
    z3e_dda_t hp;
    z3e_dda_init(&hp, dst_w, src_w);
    int32_t x = 0;
    while (x < dst_w) {
      const uint64_t dva = d_row_va + (uint64_t)(uint32_t)x * UINT64_C(4);
      const int32_t rem_px = dst_w - x;
      uint64_t d_off = 0;
      const int32_t d_n = gva_ps_write_span(dva, rem_px > 256 ? 1024 : rem_px * 4, &d_off);
      if (d_n < 0) return d_n;
      if (d_n < 4) return 1;
      int32_t c_px = d_n >> 2;
      if (c_px > 256) c_px = 256;
      if (c_px > rem_px) c_px = rem_px;
      const int32_t src_rc = dda_sample_row16_chunk(
          s_row_va, src_w, &hp, srow, c_px, d_off, d_off + (uint64_t)(uint32_t)c_px * UINT64_C(4));
      if (src_rc != 0) return src_rc;
      int32_t k = 0;
      for (; k + 8 <= c_px; k += 8) {
        const v128_t svec = wasm_v128_load((const uint8_t *)(srow + k));
        back_store_v128(d_off + (uint64_t)(k * 4), expand_555_x4(wasm_u32x4_extend_low_u16x8(svec)));
        back_store_v128(d_off + (uint64_t)(k * 4 + 16), expand_555_x4(wasm_u32x4_extend_high_u16x8(svec)));
      }
      for (; k < c_px; ++k) {
        back_store_u32(d_off + (uint64_t)(k * 4), kwfex_wine_conv_555_to_8888_px((DWORD)srow[k]));
      }
      x += c_px;
    }
  }
  return 0;
}

/* Fast 32-bit XRGB8888 -> 24-bit packed BGR conversion (DWORD-padded strides supported).
 * Reuses kwfex_z3e_convert_8888_to_24_v128 (gva_dual_cursor_t + i8x16.swizzle 4px->12B). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blit_32_to_24bpp_convert(
    uint64_t dst24_va, int32_t d_stride,
    uint64_t src32_va, int32_t s_stride,
    int32_t w, int32_t h) {
  return kwfex_z3e_convert_8888_to_24_v128(dst24_va, src32_va, w, h, d_stride, s_stride);
}

__attribute__((noinline))
static uint64_t z3e_isqrt_u64(uint64_t n) {
  if (n < 2u) return n;
  uint64_t bit = UINT64_C(1) << 62;
  #pragma clang loop vectorize(disable) unroll(disable)
  while (bit > n) bit >>= 2;
  uint64_t res = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  while (bit != 0u) {
    if (n >= res + bit) {
      n -= res + bit;
      res = (res >> 1) + bit;
    } else {
      res >>= 1;
    }
    bit >>= 2;
  }
  return res;
}

/* Smooth radial gradient fill using exact integer isqrt (noinline SLP-guarded) +
 * Q8 color lerp over hoisted 16-page write spans + atomic upfront 2D preflight. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_radial_gradient_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, int32_t cx, int32_t cy, int32_t radius,
    uint32_t inner_color, uint32_t outer_color) {
  if (w <= 0 || h <= 0 || radius <= 0 || radius > 16777215 ||
      (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0) return 2;
  const int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, w * 4, h);
  if (prc < 0) return prc;

  const uint64_t r = (uint64_t)(uint32_t)radius;
  const uint64_t r2 = (uint64_t)z3e_scalar_sq_i64((int64_t)radius);
  const uint32_t ib = inner_color & 0xffu, ig = (inner_color >> 8) & 0xffu,
                 ir = (inner_color >> 16) & 0xffu, ia = (inner_color >> 24) & 0xffu;
  const uint32_t ob = outer_color & 0xffu, og = (outer_color >> 8) & 0xffu,
                 or_ = (outer_color >> 16) & 0xffu, oa = (outer_color >> 24) & 0xffu;

  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = 0; y < h; ++y) {
    const uint64_t dy2 = (uint64_t)z3e_scalar_sq_i64((int64_t)y - (int64_t)cy);
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t x = 0, rem_px = w;
    #pragma clang loop vectorize(disable) unroll(disable)
    while (rem_px > 0) {
      const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
      uint64_t d_off = 0;
      const int32_t dn = gva_ps_write_span(d_va, req, &d_off);
      if (dn < 0) return dn;
      if (dn < 4) return 1;
      int32_t c_px = dn >> 2;
      if (c_px > rem_px) c_px = rem_px;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t k = 0; k < c_px; ++k) {
        const uint64_t dx2 = (uint64_t)z3e_scalar_sq_i64((int64_t)(x + k) - (int64_t)cx);
        uint32_t px;
        if (dx2 >= r2 || dy2 >= r2 || dx2 + dy2 >= r2) {
          px = outer_color;
        } else {
          const uint64_t d2 = dx2 + dy2;
          if (d2 == 0u) {
            px = inner_color;
          } else {
            uint32_t t = (uint32_t)(z3e_isqrt_u64(d2 << 16) / r);
            if (t > 256u) t = 256u;
            const uint32_t it = 256u - t;
            const uint32_t b = (ib * it + ob * t) >> 8;
            const uint32_t g = (ig * it + og * t) >> 8;
            const uint32_t rc = (ir * it + or_ * t) >> 8;
            const uint32_t a = (ia * it + oa * t) >> 8;
            px = b | (g << 8) | (rc << 16) | (a << 24);
          }
        }
        back_store_u32(d_off + (uint64_t)(k * 4), px);
      }
      x += c_px;
      d_va += (uint64_t)(uint32_t)(c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t bezier_axis_eval_i32(
    int64_t w0, int64_t w1, int64_t w2, int64_t w3,
    int32_t a0, int32_t a1, int32_t a2, int32_t a3) {
  const int64_t n = w0 * (int64_t)a0 + w1 * (int64_t)a1 + w2 * (int64_t)a2 + w3 * (int64_t)a3;
  return (int32_t)((n + (n >= 0 ? 16384 : -16384)) / 32768);
}

__attribute__((noinline))
static void bezier_eval_32_i64(
    int32_t x0, int32_t y0, int32_t x1, int32_t y1,
    int32_t x2, int32_t y2, int32_t x3, int32_t y3,
    int32_t bounds_w, int32_t bounds_h,
    int32_t *px, int32_t *py, int32_t *out_bbox) {
  int32_t min_x = bounds_w, max_x = -1, min_y = bounds_h, max_y = -1;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i <= 32; ++i) {
    const int64_t t = (int64_t)i;
    const int64_t u = (int64_t)(32 - i);
    const int64_t w0 = u * u * u;
    const int64_t w1 = 3 * u * u * t;
    const int64_t w2 = 3 * u * t * t;
    const int64_t w3 = t * t * t;
    const int32_t ix = bezier_axis_eval_i32(w0, w1, w2, w3, x0, x1, x2, x3);
    const int32_t iy = bezier_axis_eval_i32(w0, w1, w2, w3, y0, y1, y2, y3);
    px[i] = ix;
    py[i] = iy;
    if (ix < min_x) min_x = ix;
    if (ix > max_x) max_x = ix;
    if (iy < min_y) min_y = iy;
    if (iy > max_y) max_y = iy;
  }
  if (min_x < 0) min_x = 0;
  if (min_y < 0) min_y = 0;
  if (max_x >= bounds_w) max_x = bounds_w - 1;
  if (max_y >= bounds_h) max_y = bounds_h - 1;
  out_bbox[0] = min_x;
  out_bbox[1] = min_y;
  out_bbox[2] = max_x;
  out_bbox[3] = max_y;
}

/* Clipped cubic Bezier curve stroke (fixed 32-step exact integer evaluation ->
 * clipped Bresenham segments reusing kwfex_z3e_line_bresenham_32) with atomic 2D bbox preflight. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_poly_bezier_stroke_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1,
    int32_t x2, int32_t y2, int32_t x3, int32_t y3,
    uint32_t color) {
  if (bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0) return 2;
  if (bounds_w == 0 || bounds_h == 0) return 0;

  int32_t px[33], py[33], bbox[4] = {0, 0, -1, -1};
  bezier_eval_32_i64(x0, y0, x1, y1, x2, y2, x3, y3, bounds_w, bounds_h, px, py, bbox);
  const int32_t min_x = bbox[0], min_y = bbox[1], max_x = bbox[2], max_y = bbox[3];
  if (min_x > max_x || min_y > max_y) return 0;

  const uint64_t bb_va = dst_va + (uint64_t)((int64_t)min_y * (int64_t)d_stride + (int64_t)min_x * 4);
  const int32_t prc = gva_preflight_rect_write(bb_va, (int64_t)d_stride, (max_x - min_x + 1) * 4, (max_y - min_y + 1));
  if (prc < 0) return prc;

  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < 32; ++i) {
    const int32_t rc = kwfex_z3e_line_bresenham_32(
        dst_va, d_stride, bounds_w, bounds_h, px[i], py[i], px[i + 1], py[i + 1], color);
    if (rc != 0) return rc;
  }
  return 0;
}

/* Fast 32-bit XRGB8888 -> 15-bit RGB555 conversion via gva_dual_cursor_t (1:2) +
 * 8 px/iter pure v128 (pack_8888_to_555_x4 + u16x8.narrow_i32x4) + atomic 2D preflight. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blit_32_to_16bpp_555_convert(
    uint64_t dst16_va, int32_t d_stride,
    uint64_t src32_va, int32_t s_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 1) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 2, s_rb = w * 4;
  int32_t prc = gva_preflight_rect_write(dst16_va, (int64_t)d_stride, d_rb, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src32_va, (int64_t)s_stride, s_rb, h);
  if (prc < 0) return prc;

  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  for (int32_t y = 0; y < rows; ++y) {
    gva_dual_cursor_t dc;
    gva_dc_init(&dc, dst16_va + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src32_va + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 32768 ? 65536 : rem_px * 2;
      const int32_t s_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 2, s_req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        uint64_t s0 = 0, d0 = 0, d1 = 0;
        if (gva_ps_read(dc.s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(dc.d_va, 1, &d0) < 1 || gva_ps_write(dc.d_va + 1u, 1, &d1) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1)) return 1;
        const uint32_t px = back_load_u32(s0);
        const uint32_t o16 = (((px >> 19) & 0x1fu) << 10) | (((px >> 11) & 0x1fu) << 5) | ((px >> 3) & 0x1fu);
        back_store_u8(d0, o16 & 0xffu);
        back_store_u8(d1, (o16 >> 8) & 0xffu);
        dc.d_va += 2u; dc.s_va += 4u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 1;
        continue;
      }
      int32_t c_px = dc.d_rem >> 1;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const v128_t lo = pack_8888_to_555_x4(back_load_v128(s + (uint64_t)(x * 4)));
        const v128_t hi = pack_8888_to_555_x4(back_load_v128(s + (uint64_t)(x * 4 + 16)));
        back_store_v128(d + (uint64_t)(x * 2), wasm_u16x8_narrow_i32x4(lo, hi));
      }
      for (; x < c_px; ++x) {
        const uint32_t px = back_load_u32(s + (uint64_t)(x * 4));
        const uint32_t o16 = (((px >> 19) & 0x1fu) << 10) | (((px >> 11) & 0x1fu) << 5) | ((px >> 3) & 0x1fu);
        back_store_u16(d + (uint64_t)(x * 2), (uint16_t)o16);
      }
      gva_dc_advance(&dc, c_px * 2, c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t z3e_load_bytes_exact(uint64_t va, uint8_t *out, int32_t len) {
  uint64_t cur_va = va;
  int32_t rem = len, idx = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  while (rem > 0) {
    uint64_t off = 0;
    const int32_t got = gva_ps_read_span(cur_va, rem, &off);
    if (got < 0) return got;
    if (got < 1) return -1;
    const int32_t take = got < rem ? got : rem;
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t k = 0; k < take; ++k) out[idx + k] = (uint8_t)back_load_u8(off + (uint64_t)k);
    idx += take;
    cur_va += (uint64_t)take;
    rem -= take;
  }
  return 0;
}

/* Per-channel 256-entry RGB gamma/color-grading LUT transform (byte 3 alpha preserved).
 * Stages lut_r/g/b once on stack, supports exact in-place (dst==src) & out-of-place via
 * hoisted 16-page spans, rejects partial overlap rc=1, atomic upfront preflight on all inputs. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_gamma_lut_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    uint64_t lut_r_va, uint64_t lut_g_va, uint64_t lut_b_va,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, rb, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, rb, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(lut_r_va, 256, 256, 1);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(lut_g_va, 256, 256, 1);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(lut_b_va, 256, 256, 1);
  if (prc < 0) return prc;

  uint8_t lut_r[256], lut_g[256], lut_b[256];
  if ((prc = z3e_load_bytes_exact(lut_r_va, lut_r, 256)) < 0) return prc;
  if ((prc = z3e_load_bytes_exact(lut_g_va, lut_g, 256)) < 0) return prc;
  if ((prc = z3e_load_bytes_exact(lut_b_va, lut_b, 256)) < 0) return prc;

  const int32_t in_place = (dst_va == src_va && d_stride == s_stride);
  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;

  if (in_place) {
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t y = 0; y < rows; ++y) {
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
      int32_t rem_px = rpx;
      #pragma clang loop vectorize(disable) unroll(disable)
      while (rem_px > 0) {
        const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
        uint64_t d_off = 0;
        const int32_t dn = gva_ps_write_span(d_va, req, &d_off);
        if (dn < 0) return dn;
        if (dn < 4) return 1;
        int32_t c_px = dn >> 2;
        if (c_px > rem_px) c_px = rem_px;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t x = 0; x < c_px; ++x) {
          const uint64_t da = d_off + (uint64_t)(x * 4);
          const uint32_t px = back_load_u32(da);
          const uint32_t opx = (uint32_t)lut_b[px & 0xffu] |
                               ((uint32_t)lut_g[(px >> 8) & 0xffu] << 8) |
                               ((uint32_t)lut_r[(px >> 16) & 0xffu] << 16) |
                               (px & 0xff000000u);
          back_store_u32(da, opx);
        }
        d_va += (uint64_t)(c_px * 4);
        rem_px -= c_px;
      }
    }
    return 0;
  }

  gva_dual_cursor_t dc;
  gva_dc_init_2d(&dc, dst_va, w * 4, h, d_stride, src_va, w * 4, s_stride);
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    #pragma clang loop vectorize(disable) unroll(disable)
    while (rem_px > 0) {
      const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, req, 4, req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) return 1;
      int32_t c_px = dc.d_rem >> 2;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t x = 0; x < c_px; ++x) {
        const uint32_t px = back_load_u32(dc.s_off + (uint64_t)(x * 4));
        const uint32_t opx = (uint32_t)lut_b[px & 0xffu] |
                             ((uint32_t)lut_g[(px >> 8) & 0xffu] << 8) |
                             ((uint32_t)lut_r[(px >> 16) & 0xffu] << 16) |
                             (px & 0xff000000u);
        back_store_u32(dc.d_off + (uint64_t)(x * 4), opx);
      }
      gva_dc_advance(&dc, c_px * 4, c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t conv3_stage_row(uint64_t s_row_va, int32_t w, uint32_t *out) {
  const int32_t rb = w * 4;
  uint64_t s_off = 0;
  const int32_t sn = gva_ps_read_span(s_row_va, rb, &s_off);
  if (sn >= rb) {
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t x = 0; x < w; ++x) out[x] = back_load_u32(s_off + (uint64_t)(x * 4));
    return 0;
  }
  return bilin_stage_src_row(s_row_va, w, out);
}

static inline v128_t conv3_px_i32x4(
    const uint32_t *r0, const uint32_t *r1, const uint32_t *r2,
    int32_t x, int32_t w, const v128_t vk[9]) {
  const int32_t xm1 = (x > 0) ? (x - 1) : 0;
  const int32_t xp1 = (x + 1 < w) ? (x + 1) : (w - 1);
  const uint32_t p[9] = {
    r0[xm1], r0[x], r0[xp1],
    r1[xm1], r1[x], r1[xp1],
    r2[xm1], r2[x], r2[xp1],
  };
  v128_t acc = wasm_i32x4_splat(0);
  #pragma clang loop unroll(full)
  for (int m = 0; m < 9; ++m) {
    const v128_t pv = wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)p[m])));
    acc = wasm_i32x4_add(acc, wasm_i32x4_mul(pv, vk[m]));
  }
  return acc;
}

/* Generic 3x3 signed int16_t[9] convolution kernel (clamp-to-edge, div_shift 0..16, bias).
 * Overflow-proof i32x4 SIMD (4 px/iter, 1 v128.store, saturating narrow [0,255]), 3-row stack
 * ring (w<=1024 -> 12 KiB), atomic upfront preflight on dst/src/kernel, alias reject rc=1. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_convolve_3x3_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    uint64_t kernel_va, int32_t div_shift, int32_t bias,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || w > 1024 || div_shift < 0 || div_shift > 16 ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, rb, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, rb, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(kernel_va, 18, 18, 1);
  if (prc < 0) return prc;

  uint64_t chk_d = 0, chk_s = 0;
  const int32_t chk_dn = gva_ps_write_span(dst_va, rb, &chk_d);
  const int32_t chk_sn = gva_ps_read_span(src_va, rb, &chk_s);
  if (chk_dn >= 4 && chk_sn >= 4) {
    if (chk_d + (uint64_t)(uint32_t)chk_dn > chk_s && chk_s + (uint64_t)(uint32_t)chk_sn > chk_d) return 1;
  }

  uint8_t kbytes[18];
  if ((prc = z3e_load_bytes_exact(kernel_va, kbytes, 18)) < 0) return prc;
  int32_t kern[9];
  v128_t vk[9];
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int m = 0; m < 9; ++m) {
    const uint16_t u = (uint16_t)kbytes[m * 2] | ((uint16_t)kbytes[m * 2 + 1] << 8);
    kern[m] = (int32_t)(int16_t)u;
    vk[m] = wasm_i32x4_splat(kern[m]);
  }
  const v128_t vbias = wasm_i32x4_splat(bias);

  _Alignas(16) uint32_t ring[3][1024];
  int32_t ring_sy[3] = { -1, -1, -1 };

  for (int32_t y = 0; y < h; ++y) {
    int32_t slots[3];
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t d = -1; d <= 1; ++d) {
      int32_t sy = y + d;
      if (sy < 0) sy = 0;
      else if (sy >= h) sy = h - 1;
      const int32_t sl = sy % 3;
      if (ring_sy[sl] != sy) {
        const uint64_t s_row_va = src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride);
        const int32_t rc = conv3_stage_row(s_row_va, w, ring[sl]);
        if (rc != 0) return rc;
        ring_sy[sl] = sy;
      }
      slots[d + 1] = sl;
    }
    const uint32_t *r0 = ring[slots[0]], *r1 = ring[slots[1]], *r2 = ring[slots[2]];

    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t dx = 0, rem_px = w;
    while (rem_px > 0) {
      uint64_t d_off = 0;
      const int32_t dn = gva_ps_write_span(d_va, rem_px * 4, &d_off);
      if (dn < 0) return dn;
      if (dn < 4) return 1;
      int32_t chunk_px = dn >> 2;
      if (chunk_px > rem_px) chunk_px = rem_px;
      int32_t k = 0;
      for (; k + 4 <= chunk_px; k += 4) {
        const int32_t x = dx + k;
        const v128_t a0 = wasm_i32x4_add(wasm_i32x4_shr(conv3_px_i32x4(r0, r1, r2, x,     w, vk), (uint32_t)div_shift), vbias);
        const v128_t a1 = wasm_i32x4_add(wasm_i32x4_shr(conv3_px_i32x4(r0, r1, r2, x + 1, w, vk), (uint32_t)div_shift), vbias);
        const v128_t a2 = wasm_i32x4_add(wasm_i32x4_shr(conv3_px_i32x4(r0, r1, r2, x + 2, w, vk), (uint32_t)div_shift), vbias);
        const v128_t a3 = wasm_i32x4_add(wasm_i32x4_shr(conv3_px_i32x4(r0, r1, r2, x + 3, w, vk), (uint32_t)div_shift), vbias);
        const v128_t p01 = wasm_i16x8_narrow_i32x4(a0, a1);
        const v128_t p23 = wasm_i16x8_narrow_i32x4(a2, a3);
        back_store_v128(d_off + (uint64_t)(k * 4), wasm_u8x16_narrow_i16x8(p01, p23));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < chunk_px; ++k) {
        const int32_t x = dx + k;
        const int32_t xm1 = (x > 0) ? (x - 1) : 0;
        const int32_t xp1 = (x + 1 < w) ? (x + 1) : (w - 1);
        const uint32_t p[9] = { r0[xm1], r0[x], r0[xp1], r1[xm1], r1[x], r1[xp1], r2[xm1], r2[x], r2[xp1] };
        uint32_t opx = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t c = 0; c < 4u; ++c) {
          const uint32_t sh = c * 8u;
          int32_t acc = 0;
          #pragma clang loop vectorize(disable) unroll(disable)
          for (int m = 0; m < 9; ++m) acc += kern[m] * (int32_t)((p[m] >> sh) & 0xffu);
          int32_t v = (acc >> div_shift) + bias;
          if (v < 0) v = 0; else if (v > 255) v = 255;
          opx |= ((uint32_t)v << sh);
        }
        back_store_u32(d_off + (uint64_t)(k * 4), opx);
      }
      dx += chunk_px;
      d_va += (uint64_t)(uint32_t)(chunk_px * 4);
      rem_px -= chunk_px;
    }
  }
  return 0;
}

typedef struct {
  int32_t y, xl, xr, dy;
} z3e_flood_seg_t;

__attribute__((noinline))
static uint32_t flood_get_px(uint64_t dst_va, int32_t d_stride, int32_t x, int32_t y, int32_t *ok) {
  const uint64_t pva = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride + (int64_t)x * 4);
  uint64_t off = 0;
  if (gva_ps_read_span(pva, 4, &off) < 4) { *ok = 0; return 0; }
  *ok = 1;
  return back_load_u32(off);
}

__attribute__((noinline))
static int32_t flood_read_row_cache(
    uint64_t dst_va, int32_t d_stride, int32_t x, int32_t y, int32_t w,
    int32_t *c_y, int32_t *c_x0, int32_t *c_x1, uint64_t *c_off, int32_t *ok) {
  if (y == *c_y && x >= *c_x0 && x < *c_x1) {
    *ok = 1;
    return (int32_t)back_load_u32(*c_off + (uint64_t)((x - *c_x0) * 4));
  }
  const uint64_t pva = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride + (int64_t)x * 4);
  const int32_t rem_b = (w - x) * 4;
  uint64_t off = 0;
  const int32_t got = gva_ps_read_span(pva, rem_b > 65536 ? 65536 : rem_b, &off);
  if (got < 4) { *ok = 0; return 0; }
  *c_y = y;
  *c_x0 = x;
  *c_x1 = x + (got >> 2);
  *c_off = off;
  *ok = 1;
  return (int32_t)back_load_u32(off);
}

/* Non-recursive bounded-stack scanline flood fill (GDI ExtFloodFill FLOODFILLSURFACE).
 * Matches target_color = dst[seed_y, seed_x], upfront atomic 2D write preflight,
 * bounded 1024-entry stack (16 KiB, zero recursion, zero heap), -1 if seed OOB. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_flood_fill_scanline_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h,
    int32_t seed_x, int32_t seed_y,
    uint32_t fill_color) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0) return 2;
  if (seed_x < 0 || seed_x >= w || seed_y < 0 || seed_y >= h) return -1;
  const int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, w * 4, h);
  if (prc < 0) return prc;

  int32_t ok = 0;
  const uint32_t target = flood_get_px(dst_va, d_stride, seed_x, seed_y, &ok);
  if (!ok) return -1;
  if (target == fill_color) return 0;

  enum { FLOOD_STACK_CAP = 1024 };
  z3e_flood_seg_t stk[FLOOD_STACK_CAP];
  int32_t sp = 0;
  int32_t cy = -1, cx0 = 0, cx1 = 0; uint64_t coff = 0;

  /* Fill initial seed span [lx0, rx0] on seed_y (handles h==1, seed_y==0, seed_y==h-1 uniformly!). */
  {
    int32_t lx0 = seed_x, rx0 = seed_x;
    #pragma clang loop vectorize(disable) unroll(disable)
    while (lx0 > 0 && (uint32_t)flood_read_row_cache(dst_va, d_stride, lx0 - 1, seed_y, w, &cy, &cx0, &cx1, &coff, &ok) == target && ok) --lx0;
    #pragma clang loop vectorize(disable) unroll(disable)
    while (rx0 + 1 < w && (uint32_t)flood_read_row_cache(dst_va, d_stride, rx0 + 1, seed_y, w, &cy, &cx0, &cx1, &coff, &ok) == target && ok) ++rx0;
    const uint64_t rva0 = dst_va + (uint64_t)((int64_t)seed_y * (int64_t)d_stride + (int64_t)lx0 * 4);
    const int32_t rc0 = solid_32_v128_nopf(rva0, rx0 - lx0 + 1, 1, d_stride, fill_color);
    if (rc0 != 0) return rc0;
    cy = -1;
    if (seed_y + 1 < h) stk[sp++] = (z3e_flood_seg_t){ seed_y, lx0, rx0, 1 };
    if (seed_y - 1 >= 0) stk[sp++] = (z3e_flood_seg_t){ seed_y, lx0, rx0, -1 };
  }

  #pragma clang loop vectorize(disable) unroll(disable)
  while (sp > 0) {
    const z3e_flood_seg_t seg = stk[--sp];
    const int32_t y = seg.y + seg.dy;
    if (y < 0 || y >= h) continue;
    int32_t x = seg.xl;
    int32_t start = seg.xl;
    if ((uint32_t)flood_read_row_cache(dst_va, d_stride, x, y, w, &cy, &cx0, &cx1, &coff, &ok) == target && ok) {
      int32_t lx = x;
      #pragma clang loop vectorize(disable) unroll(disable)
      while (lx > 0 && (uint32_t)flood_read_row_cache(dst_va, d_stride, lx - 1, y, w, &cy, &cx0, &cx1, &coff, &ok) == target && ok) --lx;
      int32_t rx = x;
      #pragma clang loop vectorize(disable) unroll(disable)
      while (rx + 1 < w && (uint32_t)flood_read_row_cache(dst_va, d_stride, rx + 1, y, w, &cy, &cx0, &cx1, &coff, &ok) == target && ok) ++rx;
      const uint64_t rva = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride + (int64_t)lx * 4);
      const int32_t rc = solid_32_v128_nopf(rva, rx - lx + 1, 1, d_stride, fill_color);
      if (rc != 0) return rc;
      cy = -1; /* invalidate row cache after write */
      if (sp + 3 > FLOOD_STACK_CAP) return 1;
      if (lx < seg.xl) stk[sp++] = (z3e_flood_seg_t){ y, lx, seg.xl - 1, -seg.dy };
      if (rx > seg.xr) stk[sp++] = (z3e_flood_seg_t){ y, seg.xr + 1, rx, -seg.dy };
      stk[sp++] = (z3e_flood_seg_t){ y, lx, rx, seg.dy };
      x = rx + 1;
      start = rx + 1;
    }
    (void)start;
    #pragma clang loop vectorize(disable) unroll(disable)
    while (x <= seg.xr) {
      if ((uint32_t)flood_read_row_cache(dst_va, d_stride, x, y, w, &cy, &cx0, &cx1, &coff, &ok) != target || !ok) {
        ++x;
        continue;
      }
      const int32_t lx = x;
      int32_t rx = x;
      #pragma clang loop vectorize(disable) unroll(disable)
      while (rx + 1 < w && (uint32_t)flood_read_row_cache(dst_va, d_stride, rx + 1, y, w, &cy, &cx0, &cx1, &coff, &ok) == target && ok) ++rx;
      const uint64_t rva = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride + (int64_t)lx * 4);
      const int32_t rc = solid_32_v128_nopf(rva, rx - lx + 1, 1, d_stride, fill_color);
      if (rc != 0) return rc;
      cy = -1;
      if (sp + 2 > FLOOD_STACK_CAP) return 1;
      if (rx > seg.xr) stk[sp++] = (z3e_flood_seg_t){ y, seg.xr + 1, rx, -seg.dy };
      stk[sp++] = (z3e_flood_seg_t){ y, lx, rx, seg.dy };
      x = rx + 1;
    }
  }
  return 0;
}

static inline int32_t z3e_ranges_overlap(uint64_t a0, uint64_t a_len, uint64_t b0, uint64_t b_len) {
  return (a0 + a_len > b0 && b0 + b_len > a0);
}

static int32_t mask_blt_2src_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_fg_va, int32_t fg_stride,
    uint64_t src_bg_va, int32_t bg_stride,
    uint64_t mask_va, int32_t m_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (fg_stride & 3) != 0 || (bg_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  const int32_t m_rb = (w + 7) >> 3;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_fg_va, rb, h, fg_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_bg_va, rb, h, bg_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, mask_va, m_rb, h, m_stride);
  if (prc < 0) return prc;

  const v128_t vzero = wasm_i32x4_splat(0);
  const v128_t bit_lo = wasm_i32x4_make(0x80, 0x40, 0x20, 0x10);
  const v128_t bit_hi = wasm_i32x4_make(0x08, 0x04, 0x02, 0x01);

  gva_span_cache_t d_sc, fg_sc, bg_sc, m_sc;
  gva_sc_init_bsc(&d_sc, dst_va, rb, h, d_stride, bsc);
  gva_sc_init_bsc(&fg_sc, src_fg_va, rb, h, fg_stride, bsc);
  gva_sc_init_bsc(&bg_sc, src_bg_va, rb, h, bg_stride, bsc);
  gva_sc_init_bsc(&m_sc, mask_va, m_rb, h, m_stride, bsc);

  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t fg_va = src_fg_va + (uint64_t)((int64_t)y * (int64_t)fg_stride);
    uint64_t bg_va = src_bg_va + (uint64_t)((int64_t)y * (int64_t)bg_stride);
    const uint64_t m_row_va = mask_va + (uint64_t)((int64_t)y * (int64_t)m_stride);

    uint64_t d_off = 0, fg_off = 0, bg_off = 0, m_off = 0;
    int32_t d_rem = 0, fg_rem = 0, bg_rem = 0, m_rem = 0;
    uint64_t m_base_x = 0;
    int32_t x = 0;
    while (x < w) {
      const int32_t rem_px = w - x;
      if (d_rem < 4) {
        d_rem = gva_sc_write(&d_sc, d_va, rem_px > 16384 ? 65536 : rem_px * 4, &d_off);
        if (d_rem < 0) return d_rem;
        if (d_rem < 4) return 1;
      }
      if (fg_rem < 4) {
        fg_rem = gva_sc_read(&fg_sc, fg_va, rem_px > 16384 ? 65536 : rem_px * 4, &fg_off);
        if (fg_rem < 0) return fg_rem;
        if (fg_rem < 4) return 1;
      }
      if (bg_rem < 4) {
        bg_rem = gva_sc_read(&bg_sc, bg_va, rem_px > 16384 ? 65536 : rem_px * 4, &bg_off);
        if (bg_rem < 0) return bg_rem;
        if (bg_rem < 4) return 1;
      }
      const uint64_t m_byte_idx = (uint64_t)(x >> 3);
      if (m_rem < 1 || m_byte_idx < m_base_x || m_byte_idx >= m_base_x + (uint64_t)m_rem) {
        const int32_t m_left = m_rb - (x >> 3);
        m_rem = gva_sc_read(&m_sc, m_row_va + m_byte_idx, m_left > 65536 ? 65536 : m_left, &m_off);
        if (m_rem < 0) return m_rem;
        if (m_rem < 1) return -1;
        m_base_x = m_byte_idx;
      }

      int32_t c_px = d_rem >> 2;
      if ((fg_rem >> 2) < c_px) c_px = fg_rem >> 2;
      if ((bg_rem >> 2) < c_px) c_px = bg_rem >> 2;
      const int32_t m_avail_b = (int32_t)((m_base_x + (uint64_t)m_rem) - m_byte_idx);
      const int32_t m_avail_px = m_avail_b * 8 - (x & 7);
      if (m_avail_px < c_px) c_px = m_avail_px;
      if (c_px > rem_px) c_px = rem_px;

      if (z3e_ranges_overlap(d_off, (uint64_t)(c_px * 4), fg_off, (uint64_t)(c_px * 4)) ||
          z3e_ranges_overlap(d_off, (uint64_t)(c_px * 4), bg_off, (uint64_t)(c_px * 4)) ||
          z3e_ranges_overlap(d_off, (uint64_t)(c_px * 4), m_off + (m_byte_idx - m_base_x), (uint64_t)((c_px + 7) >> 3))) {
        return 1;
      }

      int32_t k = 0;
      if ((x & 7) == 0) {
        for (; k + 8 <= c_px; k += 8) {
          const uint32_t mb = back_load_u8(m_off + ((uint64_t)((x + k) >> 3) - m_base_x));
          const v128_t vmb = wasm_i32x4_splat((int32_t)mb);
          const v128_t m_lo = wasm_i32x4_ne(wasm_v128_and(vmb, bit_lo), vzero);
          const v128_t m_hi = wasm_i32x4_ne(wasm_v128_and(vmb, bit_hi), vzero);
          const uint64_t off4 = (uint64_t)(k * 4);
          const v128_t fg0 = back_load_v128(fg_off + off4);
          const v128_t fg1 = back_load_v128(fg_off + off4 + 16u);
          const v128_t bg0 = back_load_v128(bg_off + off4);
          const v128_t bg1 = back_load_v128(bg_off + off4 + 16u);
          back_store_v128(d_off + off4, wasm_v128_bitselect(fg0, bg0, m_lo));
          back_store_v128(d_off + off4 + 16u, wasm_v128_bitselect(fg1, bg1, m_hi));
        }
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < c_px; ++k) {
        const int32_t gx = x + k;
        const uint32_t mb = back_load_u8(m_off + ((uint64_t)(gx >> 3) - m_base_x));
        const uint32_t bit = (mb >> (7 - (gx & 7))) & 1u;
        const uint64_t off4 = (uint64_t)(k * 4);
        back_store_u32(d_off + off4, bit ? back_load_u32(fg_off + off4) : back_load_u32(bg_off + off4));
      }

      const int32_t adv_b = c_px * 4;
      d_va += (uint64_t)adv_b; d_off += (uint64_t)adv_b; d_rem -= adv_b;
      fg_va += (uint64_t)adv_b; fg_off += (uint64_t)adv_b; fg_rem -= adv_b;
      bg_va += (uint64_t)adv_b; bg_off += (uint64_t)adv_b; bg_rem -= adv_b;
      x += c_px;
    }
  }
  return 0;
}

/* Windows GDI MaskBlt 2-source + 1-bit MSB-first monochrome mask (mask_bit==1 ? src_fg : src_bg).
 * Pure v128.bitselect (8 px/iter = 2 v128.store per mask byte, zero extract/replace_lane),
 * hoisted gva_span_cache_t + fragmented-PFN safety, atomic upfront 2D preflight, alias rc=1. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_mask_blt_2src_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_fg_va, int32_t fg_stride,
    uint64_t src_bg_va, int32_t bg_stride,
    uint64_t mask_va, int32_t m_stride,
    int32_t w, int32_t h) {
  return mask_blt_2src_32_bsc(
      dst_va, d_stride, src_fg_va, fg_stride, src_bg_va, bg_stride, mask_va, m_stride, w, h, NULL);
}

/* Semi-planar NV12 (Y + interleaved UV) -> 32-bit XRGB8888/BGRA8888 (BT.709 or BT.601).
 * Pure i32x4 SIMD (4 px/iter, zero extract/replace_lane), hoisted 3-plane gva_span_cache_t. */
__attribute__((noinline))
static int32_t nv12_to_bgra32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t y_va, int32_t y_stride,
    uint64_t uv_va, int32_t uv_stride,
    int32_t w, int32_t h,
    int32_t matrix_mode, int32_t alpha_mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0 ||
      (matrix_mode != 0 && matrix_mode != 1) ||
      (alpha_mode != 0 && alpha_mode != 1)) return 2;
  const int32_t d_rb = w * 4;
  const int32_t uv_rb = ((w + 1) >> 1) * 2;
  const int32_t uv_h = (h + 1) >> 1;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, y_va, w, h, y_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, uv_va, uv_rb, uv_h, uv_stride);
  if (prc < 0) return prc;

  gva_span_cache_t d_sc, y_sc, uv_sc;
  gva_sc_init_bsc(&d_sc, dst_va, d_rb, h, d_stride, bsc);
  gva_sc_init_bsc(&y_sc, y_va, w, h, y_stride, bsc);
  gva_sc_init_bsc(&uv_sc, uv_va, uv_rb, uv_h, uv_stride, bsc);

  const int32_t kR  = (matrix_mode == 0) ? 459  : 409;
  const int32_t kGU = (matrix_mode == 0) ? -55  : -100;
  const int32_t kGV = (matrix_mode == 0) ? -136 : -208;
  const int32_t kB  = (matrix_mode == 0) ? 541  : 516;
  const uint32_t a_or = (alpha_mode == 1) ? UINT32_C(0xff000000) : 0u;

  const v128_t v0 = wasm_i32x4_splat(0);
  const v128_t v255 = wasm_i32x4_splat(255);
  const v128_t v16 = wasm_i32x4_splat(16);
  const v128_t v128 = wasm_i32x4_splat(128);
  const v128_t v298 = wasm_i32x4_splat(298);
  const v128_t vkr = wasm_i32x4_splat(kR);
  const v128_t vkgu = wasm_i32x4_splat(kGU);
  const v128_t vkgv = wasm_i32x4_splat(kGV);
  const v128_t vkb = wasm_i32x4_splat(kB);
  const v128_t va_or = wasm_i32x4_splat((int32_t)a_or);
  const v128_t sh_u = wasm_i8x16_make(0, -1, -1, -1, 0, -1, -1, -1, 2, -1, -1, -1, 2, -1, -1, -1);
  const v128_t sh_v = wasm_i8x16_make(1, -1, -1, -1, 1, -1, -1, -1, 3, -1, -1, -1, 3, -1, -1, -1);

  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t y_row = y_va + (uint64_t)((int64_t)y * (int64_t)y_stride);
    const uint64_t uv_row = uv_va + (uint64_t)((int64_t)(y >> 1) * (int64_t)uv_stride);

    uint64_t d_off = 0, y_off = 0, uv_off = 0;
    int32_t d_rem = 0, y_rem = 0, uv_rem = 0;
    int32_t y_bx = 0, uv_bx = 0;
    int32_t x = 0;
    while (x < w) {
      const int32_t rem_px = w - x;
      if (d_rem < 4) {
        d_rem = gva_sc_write(&d_sc, d_va, rem_px > 16384 ? 65536 : rem_px * 4, &d_off);
        if (d_rem < 0) return d_rem;
        if (d_rem < 4) return 1;
      }
      if (y_rem < 1 || x < y_bx || x >= y_bx + y_rem) {
        y_rem = gva_sc_read(&y_sc, y_row + (uint64_t)x, rem_px > 65536 ? 65536 : rem_px, &y_off);
        if (y_rem < 0) return y_rem;
        if (y_rem < 1) return -1;
        y_bx = x;
      }
      const int32_t uv_x = (x >> 1) * 2;
      if (uv_rem < 2 || uv_x < uv_bx || uv_x + 2 > uv_bx + uv_rem) {
        const int32_t uv_left = uv_rb - uv_x;
        uv_rem = gva_sc_read(&uv_sc, uv_row + (uint64_t)uv_x, uv_left > 65536 ? 65536 : uv_left, &uv_off);
        if (uv_rem < 0) return uv_rem;
        if (uv_rem < 1) return -1;
        if (uv_rem == 1) {
          /* Single-byte UV page boundary straddle: read 1 pair through hoisted uv_sc. */
          uint64_t u0 = 0, v0 = 0;
          const int32_t ru = gva_sc_read(&uv_sc, uv_row + (uint64_t)uv_x, 1, &u0);
          if (ru < 1) return ru < 0 ? ru : -1;
          const int32_t rv = gva_sc_read(&uv_sc, uv_row + (uint64_t)(uv_x + 1), 1, &v0);
          if (rv < 1) return rv < 0 ? rv : -1;
          if (z3e_ranges_overlap(d_off, 4u, y_off + (uint64_t)(x - y_bx), 1u) ||
              z3e_ranges_overlap(d_off, 4u, u0, 1u) ||
              z3e_ranges_overlap(d_off, 4u, v0, 1u)) return 1;
          const int32_t Y = (int32_t)back_load_u8(y_off + (uint64_t)(x - y_bx)) - 16;
          const int32_t D = (int32_t)back_load_u8(u0) - 128;
          const int32_t E = (int32_t)back_load_u8(v0) - 128;
          const int32_t C = 298 * Y + 128;
          int32_t r = (C + kR * E) >> 8;
          int32_t g = (C + kGU * D + kGV * E) >> 8;
          int32_t b = (C + kB * D) >> 8;
          if (r < 0) r = 0; else if (r > 255) r = 255;
          if (g < 0) g = 0; else if (g > 255) g = 255;
          if (b < 0) b = 0; else if (b > 255) b = 255;
          back_store_u32(d_off, ((uint32_t)b | ((uint32_t)g << 8) | ((uint32_t)r << 16)) | a_or);
          d_va += 4u; d_off += 4u; d_rem -= 4; uv_rem = 0; x += 1;
          continue;
        }
        uv_bx = uv_x;
      }

      int32_t c_px = d_rem >> 2;
      const int32_t y_av = (y_bx + y_rem) - x;
      if (y_av < c_px) c_px = y_av;
      const int32_t uv_pairs = ((uv_bx + uv_rem) - uv_x) >> 1;
      const int32_t uv_av = uv_pairs * 2 - (x & 1);
      if (uv_av < c_px) c_px = uv_av;
      if (c_px > rem_px) c_px = rem_px;

      if (z3e_ranges_overlap(d_off, (uint64_t)(c_px * 4), y_off + (uint64_t)(x - y_bx), (uint64_t)c_px) ||
          z3e_ranges_overlap(d_off, (uint64_t)(c_px * 4), uv_off + (uint64_t)(uv_x - uv_bx), (uint64_t)(((c_px + (x & 1) + 1) >> 1) * 2))) {
        return 1;
      }

      int32_t k = 0;
      if ((x & 1) == 0) {
        for (; k + 4 <= c_px; k += 4) {
          const uint64_t yo = y_off + (uint64_t)(x + k - y_bx);
          const uint64_t uvo = uv_off + (uint64_t)(((x + k) >> 1) * 2 - uv_bx);
          const v128_t y4 = wasm_i32x4_sub(wasm_u32x4_extend_low_u16x8(wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)back_load_u32(yo)))), v16);
          const v128_t uv4_raw = wasm_i32x4_splat((int32_t)back_load_u32(uvo));
          const v128_t d4 = wasm_i32x4_sub(wasm_i8x16_swizzle(uv4_raw, sh_u), v128);
          const v128_t e4 = wasm_i32x4_sub(wasm_i8x16_swizzle(uv4_raw, sh_v), v128);
          const v128_t c4 = wasm_i32x4_add(wasm_i32x4_mul(y4, v298), v128);
          const v128_t r4 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c4, wasm_i32x4_mul(e4, vkr)), 8), v0), v255);
          const v128_t g4 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c4, wasm_i32x4_add(wasm_i32x4_mul(d4, vkgu), wasm_i32x4_mul(e4, vkgv))), 8), v0), v255);
          const v128_t b4 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c4, wasm_i32x4_mul(d4, vkb)), 8), v0), v255);
          const v128_t px = wasm_v128_or(wasm_v128_or(wasm_v128_or(b4, wasm_i32x4_shl(g4, 8)), wasm_i32x4_shl(r4, 16)), va_or);
          back_store_v128(d_off + (uint64_t)(k * 4), px);
        }
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < c_px; ++k) {
        const int32_t gx = x + k;
        const int32_t Y = (int32_t)back_load_u8(y_off + (uint64_t)(gx - y_bx)) - 16;
        const uint64_t uvo = uv_off + (uint64_t)(((gx >> 1) * 2) - uv_bx);
        const int32_t D = (int32_t)back_load_u8(uvo) - 128;
        const int32_t E = (int32_t)back_load_u8(uvo + 1u) - 128;
        const int32_t C = 298 * Y + 128;
        int32_t r = (C + kR * E) >> 8;
        int32_t g = (C + kGU * D + kGV * E) >> 8;
        int32_t b = (C + kB * D) >> 8;
        if (r < 0) r = 0; else if (r > 255) r = 255;
        if (g < 0) g = 0; else if (g > 255) g = 255;
        if (b < 0) b = 0; else if (b > 255) b = 255;
        back_store_u32(d_off + (uint64_t)(k * 4), ((uint32_t)b | ((uint32_t)g << 8) | ((uint32_t)r << 16)) | a_or);
      }
      d_va += (uint64_t)(c_px * 4); d_off += (uint64_t)(c_px * 4); d_rem -= c_px * 4;
      x += c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_nv12_to_xrgb8888_bt709(
    uint64_t dst_va, int32_t d_stride,
    uint64_t y_va, int32_t y_stride,
    uint64_t uv_va, int32_t uv_stride,
    int32_t w, int32_t h) {
  return nv12_to_bgra32_bsc(dst_va, d_stride, y_va, y_stride, uv_va, uv_stride, w, h, 0, 0, NULL);
}

static inline v128_t luma_4px_i32x4(v128_t px, v128_t vff, v128_t v77, v128_t v150, v128_t v29, v128_t v128) {
  const v128_t b = wasm_v128_and(px, vff);
  const v128_t g = wasm_v128_and(wasm_u32x4_shr(px, 8), vff);
  const v128_t r = wasm_v128_and(wasm_u32x4_shr(px, 16), vff);
  const v128_t sum = wasm_i32x4_add(
      wasm_i32x4_add(wasm_i32x4_mul(r, v77), wasm_i32x4_mul(g, v150)),
      wasm_i32x4_add(wasm_i32x4_mul(b, v29), v128));
  return wasm_u32x4_shr(sum, 8);
}

/* Fast 32-bit XRGB8888 -> 8-bit BT.601 grayscale ((77*R+150*G+29*B+128)>>8).
 * Uses gva_dual_cursor_t (1:4) + 16 px/iter pure SIMD128 (1 v128.store per 16 pixels). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blit_32_to_luma8(
    uint64_t dst8_va, int32_t d_stride,
    uint64_t src32_va, int32_t s_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (s_stride & 3) != 0) return 2;
  const int32_t s_rb = w * 4;
  int32_t prc = gva_preflight_rect_write(dst8_va, (int64_t)d_stride, w, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src32_va, (int64_t)s_stride, s_rb, h);
  if (prc < 0) return prc;

  const v128_t vff = wasm_i32x4_splat(255);
  const v128_t v77 = wasm_i32x4_splat(77);
  const v128_t v150 = wasm_i32x4_splat(150);
  const v128_t v29 = wasm_i32x4_splat(29);
  const v128_t v128 = wasm_i32x4_splat(128);

  const int32_t is_contig = (d_stride == w && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  for (int32_t y = 0; y < rows; ++y) {
    gva_dual_cursor_t dc;
    gva_dc_init(&dc, dst8_va + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src32_va + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 65536 ? 65536 : rem_px;
      const int32_t s_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 1, s_req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) return 1;
      int32_t c_px = dc.d_rem;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 16 <= c_px; x += 16) {
        const uint64_t sa = s + (uint64_t)(x * 4);
        const v128_t l0 = luma_4px_i32x4(back_load_v128(sa), vff, v77, v150, v29, v128);
        const v128_t l1 = luma_4px_i32x4(back_load_v128(sa + 16u), vff, v77, v150, v29, v128);
        const v128_t l2 = luma_4px_i32x4(back_load_v128(sa + 32u), vff, v77, v150, v29, v128);
        const v128_t l3 = luma_4px_i32x4(back_load_v128(sa + 48u), vff, v77, v150, v29, v128);
        const v128_t y07 = wasm_u16x8_narrow_i32x4(l0, l1);
        const v128_t y8f = wasm_u16x8_narrow_i32x4(l2, l3);
        back_store_v128(d + (uint64_t)x, wasm_u8x16_narrow_i16x8(y07, y8f));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; x < c_px; ++x) {
        const uint32_t px = back_load_u32(s + (uint64_t)(x * 4));
        const uint32_t b = px & 0xffu, g = (px >> 8) & 0xffu, r = (px >> 16) & 0xffu;
        back_store_u8(d + (uint64_t)x, (77u * r + 150u * g + 29u * b + 128u) >> 8);
      }
      gva_dc_advance(&dc, c_px, c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

/* Disabled-UI desaturation + optional tint (byte 3 alpha preserved).
 * Supports exact in-place (dst==src) & out-of-place via hoisted 16-page spans,
 * 4 px/iter pure i16x8/i32x4 SIMD (zero extract/replace_lane), alias reject rc=1. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_desaturate_tint_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    uint32_t amount, uint32_t tint_xrgb) {
  if (w <= 0 || h <= 0 || amount > 255u ||
      (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, rb, h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, rb, h);
  if (prc < 0) return prc;

  const uint32_t tb = tint_xrgb & 0xffu, tg = (tint_xrgb >> 8) & 0xffu, tr = (tint_xrgb >> 16) & 0xffu;
  const uint32_t iamt = 255u - amount;
  const uint32_t tint_a = tint_xrgb | 0xff000000u;
  const v128_t vff = wasm_i32x4_splat(255);
  const v128_t v77 = wasm_i32x4_splat(77);
  const v128_t v150 = wasm_i32x4_splat(150);
  const v128_t v29 = wasm_i32x4_splat(29);
  const v128_t v128 = wasm_i32x4_splat(128);
  const v128_t vtint = wasm_u16x8_extend_low_u8x16(wasm_i32x4_splat((int32_t)tint_a));
  const v128_t vamt = wasm_i16x8_splat((int16_t)amount);
  const v128_t viamt = wasm_i16x8_splat((int16_t)iamt);
  const v128_t vrgb_mask = wasm_i32x4_splat(0x00ffffff);

  const int32_t in_place = (dst_va == src_va && d_stride == s_stride);
  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_span_cache_t ip_sc;
  gva_sc_init(&ip_sc, dst_va, rb, h, d_stride);
  gva_dual_cursor_t dc;
  gva_dc_init_2d(&dc, dst_va, rb, h, d_stride, src_va, rb, s_stride);

  for (int32_t y = 0; y < rows; ++y) {
    if (in_place) {
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
      int32_t rem_px = rpx;
      while (rem_px > 0) {
        const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
        uint64_t d_off = 0;
        const int32_t dn = gva_sc_write(&ip_sc, d_va, req, &d_off);
        if (dn < 0) return dn;
        if (dn < 4) return 1;
        int32_t c_px = dn >> 2;
        if (c_px > rem_px) c_px = rem_px;
        int32_t x = 0;
        for (; x + 4 <= c_px; x += 4) {
          const uint64_t da = d_off + (uint64_t)(x * 4);
          const v128_t sv = back_load_v128(da);
          const v128_t l4 = luma_4px_i32x4(sv, vff, v77, v150, v29, v128);
          const v128_t g4 = wasm_v128_or(wasm_v128_or(l4, wasm_i32x4_shl(l4, 8)), wasm_i32x4_shl(l4, 16));
          const v128_t gt01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(g4), vtint));
          const v128_t gt23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(g4), vtint));
          const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(gt01, vamt), wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), viamt)));
          const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(gt23, vamt), wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), viamt)));
          back_store_v128(da, wasm_v128_bitselect(wasm_u8x16_narrow_i16x8(r01, r23), sv, vrgb_mask));
        }
        #pragma clang loop vectorize(disable) unroll(disable)
        for (; x < c_px; ++x) {
          const uint64_t da = d_off + (uint64_t)(x * 4);
          const uint32_t px = back_load_u32(da);
          const uint32_t sb = px & 0xffu, sg = (px >> 8) & 0xffu, sr = (px >> 16) & 0xffu;
          const uint32_t l = (77u * sr + 150u * sg + 29u * sb + 128u) >> 8;
          const uint32_t gb = (l * tb + 127u) / 255u, gg = (l * tg + 127u) / 255u, gr = (l * tr + 127u) / 255u;
          const uint32_t ob = (gb * amount + sb * iamt + 127u) / 255u;
          const uint32_t og = (gg * amount + sg * iamt + 127u) / 255u;
          const uint32_t or_ = (gr * amount + sr * iamt + 127u) / 255u;
          back_store_u32(da, ob | (og << 8) | (or_ << 16) | (px & 0xff000000u));
        }
        d_va += (uint64_t)(c_px * 4);
        rem_px -= c_px;
      }
      continue;
    }

    gva_dc_seek(&dc, dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, req, 4, req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) return 1;
      int32_t c_px = dc.d_rem >> 2;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 4 <= c_px; x += 4) {
        const uint64_t off4 = (uint64_t)(x * 4);
        const v128_t sv = back_load_v128(s + off4);
        const v128_t l4 = luma_4px_i32x4(sv, vff, v77, v150, v29, v128);
        const v128_t g4 = wasm_v128_or(wasm_v128_or(l4, wasm_i32x4_shl(l4, 8)), wasm_i32x4_shl(l4, 16));
        const v128_t gt01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(g4), vtint));
        const v128_t gt23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(g4), vtint));
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(gt01, vamt), wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), viamt)));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(gt23, vamt), wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), viamt)));
        back_store_v128(d + off4, wasm_v128_bitselect(wasm_u8x16_narrow_i16x8(r01, r23), sv, vrgb_mask));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; x < c_px; ++x) {
        const uint64_t off4 = (uint64_t)(x * 4);
        const uint32_t px = back_load_u32(s + off4);
        const uint32_t sb = px & 0xffu, sg = (px >> 8) & 0xffu, sr = (px >> 16) & 0xffu;
        const uint32_t l = (77u * sr + 150u * sg + 29u * sb + 128u) >> 8;
        const uint32_t gb = (l * tb + 127u) / 255u, gg = (l * tg + 127u) / 255u, gr = (l * tr + 127u) / 255u;
        const uint32_t ob = (gb * amount + sb * iamt + 127u) / 255u;
        const uint32_t og = (gg * amount + sg * iamt + 127u) / 255u;
        const uint32_t or_ = (gr * amount + sr * iamt + 127u) / 255u;
        back_store_u32(d + off4, ob | (og << 8) | (or_ << 16) | (px & 0xff000000u));
      }
      gva_dc_advance(&dc, c_px * 4, c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

/* Packed 4:2:2 YUY2 (Y0 U Y1 V, 4B per 2 px) -> 32-bit XRGB8888/BGRA8888 (BT.709 or BT.601).
 * Uses hoisted gva_dual_cursor_t (2:1) + cached straddle fallback + 4 px/iter pure i32x4 SIMD. */
__attribute__((noinline))
static int32_t yuy2_to_bgra32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    int32_t matrix_mode, int32_t alpha_mode,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (w & 1) != 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 1) != 0 ||
      (matrix_mode != 0 && matrix_mode != 1) ||
      (alpha_mode != 0 && alpha_mode != 1)) return 2;
  const int32_t d_rb = w * 4, s_rb = w * 2;
  int32_t prc = batch_preflight_w(bsc, dst_va, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, s_rb, h, s_stride);
  if (prc < 0) return prc;

  const int32_t kR  = (matrix_mode == 0) ? 459  : 409;
  const int32_t kGU = (matrix_mode == 0) ? -55  : -100;
  const int32_t kGV = (matrix_mode == 0) ? -136 : -208;
  const int32_t kB  = (matrix_mode == 0) ? 541  : 516;
  const uint32_t a_or = (alpha_mode == 1) ? UINT32_C(0xff000000) : 0u;

  const v128_t v0 = wasm_i32x4_splat(0);
  const v128_t v255 = wasm_i32x4_splat(255);
  const v128_t v16 = wasm_i32x4_splat(16);
  const v128_t v128 = wasm_i32x4_splat(128);
  const v128_t v298 = wasm_i32x4_splat(298);
  const v128_t vkr = wasm_i32x4_splat(kR);
  const v128_t vkgu = wasm_i32x4_splat(kGU);
  const v128_t vkgv = wasm_i32x4_splat(kGV);
  const v128_t vkb = wasm_i32x4_splat(kB);
  const v128_t va_or = wasm_i32x4_splat((int32_t)a_or);
  const v128_t sh_y = wasm_i8x16_make(0, -1, -1, -1, 2, -1, -1, -1, 4, -1, -1, -1, 6, -1, -1, -1);
  const v128_t sh_u = wasm_i8x16_make(1, -1, -1, -1, 1, -1, -1, -1, 5, -1, -1, -1, 5, -1, -1, -1);
  const v128_t sh_v = wasm_i8x16_make(3, -1, -1, -1, 3, -1, -1, -1, 7, -1, -1, -1, 7, -1, -1, -1);

  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_dual_cursor_t dc;
  gva_dc_init_2d_bsc(&dc, dst_va, is_contig ? rpx * 4 : d_rb, rows, d_stride,
                     src_va, is_contig ? rpx * 2 : s_rb, s_stride, bsc);
  for (int32_t y = 0; y < rows; ++y) {
    gva_dc_seek(&dc, dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t d_req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t s_req = rem_px > 32768 ? 65536 : rem_px * 2;
      const int32_t erc = gva_dc_ensure(&dc, d_req, 8, s_req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) {
        /* 2-pixel (4 B YUY2 -> 8 B BGRA) page-straddle safe path through hoisted s_sc/d_sc. */
        uint8_t yb[4];
        for (int32_t j = 0; j < 4; ++j) {
          uint64_t sb = 0;
          const int32_t sr = gva_sc_read(&dc.s_sc, dc.s_va + (uint64_t)j, 1, &sb);
          if (sr < 1) return sr < 0 ? sr : -1;
          yb[j] = (uint8_t)back_load_u8(sb);
        }
        const int32_t Y0 = (int32_t)yb[0] - 16, D = (int32_t)yb[1] - 128;
        const int32_t Y1 = (int32_t)yb[2] - 16, E = (int32_t)yb[3] - 128;
        const int32_t dR = kR * E, dG = kGU * D + kGV * E, dB = kB * D;
        const int32_t ys[2] = { Y0, Y1 };
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int32_t i = 0; i < 2; ++i) {
          const int32_t C = 298 * ys[i] + 128;
          int32_t r = (C + dR) >> 8, g = (C + dG) >> 8, b = (C + dB) >> 8;
          if (r < 0) r = 0; else if (r > 255) r = 255;
          if (g < 0) g = 0; else if (g > 255) g = 255;
          if (b < 0) b = 0; else if (b > 255) b = 255;
          uint64_t dp = 0;
          const int32_t dr = gva_sc_write(&dc.d_sc, dc.d_va + (uint64_t)(i * 4), 4, &dp);
          if (dr < 4) return dr < 0 ? dr : 1;
          back_store_u32(dp, ((uint32_t)b | ((uint32_t)g << 8) | ((uint32_t)r << 16)) | a_or);
        }
        dc.d_va += 8u; dc.s_va += 4u; dc.d_rem = 0; dc.s_rem = 0; rem_px -= 2;
        continue;
      }
      int32_t c_px = dc.d_rem >> 2;
      if ((dc.s_rem >> 1) < c_px) c_px = dc.s_rem >> 1;
      if (c_px > rem_px) c_px = rem_px;
      c_px &= ~1;
      if (c_px < 2) return 1;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 4 <= c_px; x += 4) {
        const uint64_t so = s + (uint64_t)(x * 2);
        const v128_t lo = wasm_i32x4_splat((int32_t)back_load_u32(so));
        const v128_t hi = wasm_i32x4_splat((int32_t)back_load_u32(so + 4u));
        const v128_t p8 = wasm_i8x16_shuffle(lo, hi, 0,1,2,3, 16,17,18,19, 0,0,0,0, 0,0,0,0);
        const v128_t y4 = wasm_i32x4_sub(wasm_i8x16_swizzle(p8, sh_y), v16);
        const v128_t d4 = wasm_i32x4_sub(wasm_i8x16_swizzle(p8, sh_u), v128);
        const v128_t e4 = wasm_i32x4_sub(wasm_i8x16_swizzle(p8, sh_v), v128);
        const v128_t c4 = wasm_i32x4_add(wasm_i32x4_mul(y4, v298), v128);
        const v128_t r4 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c4, wasm_i32x4_mul(e4, vkr)), 8), v0), v255);
        const v128_t g4 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c4, wasm_i32x4_add(wasm_i32x4_mul(d4, vkgu), wasm_i32x4_mul(e4, vkgv))), 8), v0), v255);
        const v128_t b4 = wasm_i32x4_min(wasm_i32x4_max(wasm_i32x4_shr(wasm_i32x4_add(c4, wasm_i32x4_mul(d4, vkb)), 8), v0), v255);
        back_store_v128(d + (uint64_t)(x * 4), wasm_v128_or(wasm_v128_or(wasm_v128_or(b4, wasm_i32x4_shl(g4, 8)), wasm_i32x4_shl(r4, 16)), va_or));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; x + 2 <= c_px; x += 2) {
        const uint64_t so = s + (uint64_t)(x * 2);
        const int32_t Y0 = (int32_t)back_load_u8(so) - 16;
        const int32_t D = (int32_t)back_load_u8(so + 1u) - 128;
        const int32_t Y1 = (int32_t)back_load_u8(so + 2u) - 16;
        const int32_t E = (int32_t)back_load_u8(so + 3u) - 128;
        const int32_t dR = kR * E, dG = kGU * D + kGV * E, dB = kB * D;
        const int32_t ys[2] = { Y0, Y1 };
        #pragma clang loop vectorize(disable) unroll(disable)
        for (int i = 0; i < 2; ++i) {
          const int32_t C = 298 * ys[i] + 128;
          int32_t r = (C + dR) >> 8, g = (C + dG) >> 8, b = (C + dB) >> 8;
          if (r < 0) r = 0; else if (r > 255) r = 255;
          if (g < 0) g = 0; else if (g > 255) g = 255;
          if (b < 0) b = 0; else if (b > 255) b = 255;
          back_store_u32(d + (uint64_t)((x + i) * 4), ((uint32_t)b | ((uint32_t)g << 8) | ((uint32_t)r << 16)) | a_or);
        }
      }
      gva_dc_advance(&dc, c_px * 4, c_px * 2);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_yuy2_to_xrgb8888_bt709(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h) {
  return yuy2_to_bgra32_bsc(dst_va, d_stride, src_va, s_stride, w, h, 0, 0, NULL);
}

/* Windows GDI CreateHatchBrush / PatBlt arbitrary 8x8 monochrome bitmask pattern tile fill.
 * Supports opaque & transparent bg, signed brush_org_x/y, 8 px/iter pure v128.bitselect. */
static int32_t hatch_brush_tile_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h,
    uint64_t pattern_8x8,
    uint32_t fg_color, uint32_t bg_color,
    int32_t opaque,
    int32_t brush_org_x, int32_t brush_org_y,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0) return 2;
  const int32_t prc = batch_preflight_w(bsc, dst_va, w * 4, h, d_stride);
  if (prc < 0) return prc;

  const v128_t vzero = wasm_i32x4_splat(0);
  const v128_t bit_lo = wasm_i32x4_make(0x80, 0x40, 0x20, 0x10);
  const v128_t bit_hi = wasm_i32x4_make(0x08, 0x04, 0x02, 0x01);
  const v128_t vfg = wasm_i32x4_splat((int32_t)fg_color);
  const v128_t vbg = wasm_i32x4_splat((int32_t)bg_color);
  const uint32_t ox = (uint32_t)((-brush_org_x) & 7);

  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, w * 4, h, d_stride, bsc);
  for (int32_t y = 0; y < h; ++y) {
    const uint32_t ry = (uint32_t)((y - brush_org_y) & 7);
    const uint32_t row_mask = (uint32_t)((pattern_8x8 >> (ry * 8u)) & 0xffu);
    const uint32_t r8 = ox ? (((row_mask << ox) | (row_mask >> (8u - ox))) & 0xffu) : row_mask;
    const v128_t vr8 = wasm_i32x4_splat((int32_t)r8);
    const v128_t m_lo = wasm_i32x4_ne(wasm_v128_and(vr8, bit_lo), vzero);
    const v128_t m_hi = wasm_i32x4_ne(wasm_v128_and(vr8, bit_hi), vzero);
    const v128_t op_lo = wasm_v128_bitselect(vfg, vbg, m_lo);
    const v128_t op_hi = wasm_v128_bitselect(vfg, vbg, m_hi);

    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t x = 0, rem_px = w;
    while (rem_px > 0) {
      const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
      uint64_t d_off = 0;
      const int32_t dn = gva_sc_write(&d_sc, d_va, req, &d_off);
      if (dn < 0) return dn;
      if (dn < 4) return 1;
      int32_t c_px = dn >> 2;
      if (c_px > rem_px) c_px = rem_px;
      int32_t k = 0;
      if ((x & 7) == 0) {
        if (opaque) {
          for (; k + 8 <= c_px; k += 8) {
            const uint64_t da = d_off + (uint64_t)(k * 4);
            back_store_v128(da, op_lo);
            back_store_v128(da + 16u, op_hi);
          }
        } else {
          for (; k + 8 <= c_px; k += 8) {
            const uint64_t da = d_off + (uint64_t)(k * 4);
            back_store_v128(da, wasm_v128_bitselect(vfg, back_load_v128(da), m_lo));
            back_store_v128(da + 16u, wasm_v128_bitselect(vfg, back_load_v128(da + 16u), m_hi));
          }
        }
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; k < c_px; ++k) {
        const uint32_t cx = (uint32_t)((x + k - brush_org_x) & 7);
        const uint32_t bit = (row_mask >> (7u - cx)) & 1u;
        const uint64_t da = d_off + (uint64_t)(k * 4);
        if (bit) back_store_u32(da, fg_color);
        else if (opaque) back_store_u32(da, bg_color);
      }
      x += c_px;
      d_va += (uint64_t)(c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_hatch_brush_tile_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h,
    uint64_t pattern_8x8,
    uint32_t fg_color, uint32_t bg_color,
    int32_t opaque,
    int32_t brush_org_x, int32_t brush_org_y) {
  return hatch_brush_tile_32_bsc(
      dst_va, d_stride, w, h, pattern_8x8, fg_color, bg_color, opaque, brush_org_x, brush_org_y, NULL);
}

/* Windows DrawEdge / FrameRect 1-call 4-edge UI border/bevel with ZERO interior overwrite.
 * Reuses single hoisted gva_span_cache_t + fill_rect_sc for all 4 strips + coalesced preflight. */
static int32_t draw_bevel_frame_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, int32_t border_w,
    uint32_t tl_color, uint32_t br_color,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || border_w < 0 || (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0) return 2;
  const int32_t prc = batch_preflight_w(bsc, dst_va, w * 4, h, d_stride);
  if (prc < 0) return prc;
  if (border_w == 0) return 0;

  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, dst_va, w * 4, h, d_stride, bsc);

  const int32_t top_h = border_w < h ? border_w : h;
  int32_t rc = fill_rect_sc(&d_sc, dst_va, w, top_h, d_stride, tl_color);
  if (rc != 0) return rc;

  const int32_t bot_y = (h - border_w > top_h) ? (h - border_w) : top_h;
  if (bot_y < h) {
    const uint64_t bva = dst_va + (uint64_t)((int64_t)bot_y * (int64_t)d_stride);
    rc = fill_rect_sc(&d_sc, bva, w, h - bot_y, d_stride, br_color);
    if (rc != 0) return rc;
  }

  const int32_t mid_h = bot_y - top_h;
  if (mid_h > 0) {
    const uint64_t mva = dst_va + (uint64_t)((int64_t)top_h * (int64_t)d_stride);
    const int32_t left_w = border_w < w ? border_w : w;
    rc = fill_rect_sc(&d_sc, mva, left_w, mid_h, d_stride, tl_color);
    if (rc != 0) return rc;
    const int32_t right_x = (w - border_w > left_w) ? (w - border_w) : left_w;
    if (right_x < w) {
      rc = fill_rect_sc(&d_sc, mva + (uint64_t)((int64_t)right_x * 4), w - right_x, mid_h, d_stride, br_color);
      if (rc != 0) return rc;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_draw_bevel_frame_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t w, int32_t h, int32_t border_w,
    uint32_t tl_color, uint32_t br_color) {
  return draw_bevel_frame_32_bsc(dst_va, d_stride, w, h, border_w, tl_color, br_color, NULL);
}

__attribute__((noinline))
static int32_t affine_axis_coord_q16(int32_t base_q16, int32_t step_x, int32_t dx, int32_t step_y, int32_t dy) {
  const int64_t v = (int64_t)base_q16 + (int64_t)dx * (int64_t)step_x + (int64_t)dy * (int64_t)step_y;
  return (int32_t)(v >> 16);
}

__attribute__((noinline))
static int32_t affine_sample_row_nn(
    uint64_t d_off, int32_t c_px, int32_t x0, int32_t y,
    uint64_t src_va, int32_t s_stride, int32_t src_w, int32_t src_h,
    int32_t u0_q16, int32_t v0_q16,
    int32_t dudx_q16, int32_t dvdx_q16,
    int32_t dudy_q16, int32_t dvdy_q16,
    int32_t oob_mode) {
  int32_t cached_sy = -1;
  uint64_t c_srow_va = 0, c_off = 0;
  int32_t c_len = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < c_px; ++k) {
    int32_t sx = affine_axis_coord_q16(u0_q16, dudx_q16, x0 + k, dudy_q16, y);
    int32_t sy = affine_axis_coord_q16(v0_q16, dvdx_q16, x0 + k, dvdy_q16, y);
    if (oob_mode == 0) {
      if (sx < 0 || sx >= src_w || sy < 0 || sy >= src_h) continue;
    } else {
      if (sx < 0) sx = 0; else if (sx >= src_w) sx = src_w - 1;
      if (sy < 0) sy = 0; else if (sy >= src_h) sy = src_h - 1;
    }
    const uint64_t pva = src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride + (int64_t)sx * 4);
    if (sy != cached_sy || c_len < 4 || pva < c_srow_va || pva + 4u > c_srow_va + (uint64_t)c_len) {
      const int32_t rem_b = (src_w - sx) * 4;
      const int32_t req = rem_b > 65536 ? 65536 : rem_b;
      uint64_t off = 0;
      const int32_t got = gva_ps_read_span(pva, req, &off);
      if (got < 4) return got < 0 ? got : -1;
      cached_sy = sy;
      c_srow_va = pva;
      c_off = off;
      c_len = got;
    }
    back_store_u32(d_off + (uint64_t)(k * 4), back_load_u32(c_off + (pva - c_srow_va)));
  }
  return 0;
}

/* Windows GDI PlgBlt / SetWorldTransform 2D affine Q16 fixed-point nearest-neighbor sprite warp.
 * oob_mode: 0=skip (leave dst untouched), 1=clamp-to-edge. All scalar Q16 steppers are noinline
 * SLP-guarded (zero extract/replace_lane), atomic upfront 2D preflight, alias reject rc=1. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blit_affine_nn_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h,
    int32_t src_w, int32_t src_h,
    int32_t u0_q16, int32_t v0_q16,
    int32_t dudx_q16, int32_t dvdx_q16,
    int32_t dudy_q16, int32_t dvdy_q16,
    int32_t oob_mode) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (oob_mode != 0 && oob_mode != 1) ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  int32_t prc = gva_preflight_rect_write(dst_va, (int64_t)d_stride, dst_w * 4, dst_h);
  if (prc < 0) return prc;
  prc = gva_preflight_rect_read(src_va, (int64_t)s_stride, src_w * 4, src_h);
  if (prc < 0) return prc;

  uint64_t chk_d = 0, chk_s = 0;
  const int32_t chk_dn = gva_ps_write_span(dst_va, dst_w * 4, &chk_d);
  const int32_t chk_sn = gva_ps_read_span(src_va, src_w * 4, &chk_s);
  if (chk_dn >= 4 && chk_sn >= 4) {
    if (z3e_ranges_overlap(chk_d, (uint64_t)(uint32_t)chk_dn, chk_s, (uint64_t)(uint32_t)chk_sn)) return 1;
  }

  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = 0; y < dst_h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t x = 0, rem_px = dst_w;
    #pragma clang loop vectorize(disable) unroll(disable)
    while (rem_px > 0) {
      const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
      uint64_t d_off = 0;
      const int32_t dn = gva_ps_write_span(d_va, req, &d_off);
      if (dn < 0) return dn;
      if (dn < 4) return 1;
      int32_t c_px = dn >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const int32_t rc = affine_sample_row_nn(
          d_off, c_px, x, y, src_va, s_stride, src_w, src_h,
          u0_q16, v0_q16, dudx_q16, dvdx_q16, dudy_q16, dvdy_q16, oob_mode);
      if (rc != 0) return rc;
      x += c_px;
      d_va += (uint64_t)(c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((noinline))
static int64_t tri_edge_i64(int32_t ax, int32_t ay, int32_t bx, int32_t by, int32_t px, int32_t py) {
  return (int64_t)(bx - ax) * (int64_t)(py - ay) - (int64_t)(by - ay) * (int64_t)(px - ax);
}

__attribute__((noinline))
static int32_t tri_is_top_left(int32_t ax, int32_t ay, int32_t bx, int32_t by) {
  const int32_t dx = bx - ax, dy = by - ay;
  return (dy < 0 || (dy == 0 && dx > 0)) ? 1 : 0;
}

__attribute__((noinline))
static int32_t tri_find_row_span(
    int32_t x0, int32_t y0, int32_t x1, int32_t y1, int32_t x2, int32_t y2,
    int64_t b0, int64_t b1, int64_t b2,
    int32_t y, int32_t min_x, int32_t max_x,
    int32_t *out_lx, int32_t *out_rx) {
  int32_t lx = max_x + 1, rx = min_x - 1;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t x = min_x; x <= max_x; ++x) {
    if (tri_edge_i64(x0, y0, x1, y1, x, y) + b0 >= 0 &&
        tri_edge_i64(x1, y1, x2, y2, x, y) + b1 >= 0 &&
        tri_edge_i64(x2, y2, x0, y0, x, y) + b2 >= 0) {
      if (x < lx) lx = x;
      rx = x;
    }
  }
  if (lx > rx) return 0;
  *out_lx = lx;
  *out_rx = rx;
  return 1;
}

__attribute__((noinline))
static void tri_clamp_bbox_axis(int32_t a, int32_t b, int32_t c, int32_t limit, int32_t *out_min, int32_t *out_max) {
  volatile int32_t lo = a, hi = a;
  if (b < lo) lo = b;
  if (b > hi) hi = b;
  if (c < lo) lo = c;
  if (c > hi) hi = c;
  if (lo < 0) lo = 0;
  if (hi >= limit) hi = limit - 1;
  *out_min = lo;
  *out_max = hi;
}

static int32_t triangle_fill_flat_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    int32_t x0, int32_t y0,
    int32_t x1, int32_t y1,
    int32_t x2, int32_t y2,
    uint32_t fill_color,
    gva_batch_span_cache_t *bsc) {
  if (bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0) return 2;
  if (bounds_w == 0 || bounds_h == 0) return 0;

  int64_t area = tri_edge_i64(x0, y0, x1, y1, x2, y2);
  if (area == 0) return 0;
  if (area < 0) {
    const int32_t tx = x1, ty = y1;
    x1 = x2; y1 = y2;
    x2 = tx; y2 = ty;
  }

  int32_t min_x = 0, max_x = -1, min_y = 0, max_y = -1;
  tri_clamp_bbox_axis(x0, x1, x2, bounds_w, &min_x, &max_x);
  tri_clamp_bbox_axis(y0, y1, y2, bounds_h, &min_y, &max_y);
  if (min_x > max_x || min_y > max_y) return 0;

  const uint64_t bb_va = dst_va + (uint64_t)((int64_t)min_y * (int64_t)d_stride + (int64_t)min_x * 4);
  const int32_t prc = batch_preflight_w(bsc, bb_va, (max_x - min_x + 1) * 4, (max_y - min_y + 1), d_stride);
  if (prc < 0) return prc;

  const int64_t b0 = tri_is_top_left(x0, y0, x1, y1) ? 0 : -1;
  const int64_t b1 = tri_is_top_left(x1, y1, x2, y2) ? 0 : -1;
  const int64_t b2 = tri_is_top_left(x2, y2, x0, y0) ? 0 : -1;
  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, bb_va, (max_x - min_x + 1) * 4, (max_y - min_y + 1), d_stride, bsc);
  const v128_t vec = wasm_i32x4_splat((int32_t)fill_color);

  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = min_y; y <= max_y; ++y) {
    int32_t lx = 0, rx = -1;
    if (tri_find_row_span(x0, y0, x1, y1, x2, y2, b0, b1, b2, y, min_x, max_x, &lx, &rx)) {
      uint64_t dva = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride + (int64_t)lx * 4);
      int32_t rem = (rx - lx + 1) * 4;
      #pragma clang loop vectorize(disable) unroll(disable)
      while (rem > 0) {
        uint64_t d = 0;
        const int32_t n = gva_sc_write(&d_sc, dva, rem, &d);
        if (n < 4) return 1;
        const int32_t chunk = n & ~3;
        int32_t i = 0;
        const int32_t vend = chunk & ~15;
        for (; i < vend; i += 16) back_store_v128(d + (uint64_t)i, vec);
        #pragma clang loop vectorize(disable) unroll(disable)
        for (; i < chunk; i += 4) back_store_u32(d + (uint64_t)i, fill_color);
        dva += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
      }
    }
  }
  return 0;
}

/* Clipped integer flat-colored triangle rasterizer (exact top-left edge-function convention,
 * zero floats, CW/CCW normalized, atomic upfront bbox 2D preflight, solid_32_v128_nopf spans). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_triangle_fill_flat_32(
    uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    int32_t x0, int32_t y0,
    int32_t x1, int32_t y1,
    int32_t x2, int32_t y2,
    uint32_t fill_color) {
  return triangle_fill_flat_32_bsc(
      dst_va, d_stride, bounds_w, bounds_h, x0, y0, x1, y1, x2, y2, fill_color, NULL);
}

/* Real Win32 / Wine msimg32 GRADIENT_FILL_TRIANGLE integer barycentric rasterizer:
 * Exact 64-bit integer edge-function interpolation (zero floats, CW/CCW normalized, top-left rule,
 * 4-channel ARGB/BGRA interpolation, atomic upfront bbox preflight, hoisted gva_span_cache_t). */
__attribute__((noinline))
static int32_t gradient_fill_triangle_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    int32_t x0, int32_t y0,
    int32_t x1, int32_t y1,
    int32_t x2, int32_t y2,
    uint32_t c0, uint32_t c1, uint32_t c2,
    gva_batch_span_cache_t *bsc) {
  if (bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0) return 2;
  if (bounds_w == 0 || bounds_h == 0) return 0;

  int64_t area = tri_edge_i64(x0, y0, x1, y1, x2, y2);
  if (area == 0) return 0;
  if (area < 0) {
    const int32_t tx = x1, ty = y1;
    const uint32_t tc = c1;
    x1 = x2; y1 = y2; c1 = c2;
    x2 = tx; y2 = ty; c2 = tc;
    area = -area;
  }

  int32_t min_x = 0, max_x = -1, min_y = 0, max_y = -1;
  tri_clamp_bbox_axis(x0, x1, x2, bounds_w, &min_x, &max_x);
  tri_clamp_bbox_axis(y0, y1, y2, bounds_h, &min_y, &max_y);
  if (min_x > max_x || min_y > max_y) return 0;

  const uint64_t bb_va = dst_va + (uint64_t)((int64_t)min_y * (int64_t)d_stride + (int64_t)min_x * 4);
  const int32_t prc = batch_preflight_w(bsc, bb_va, (max_x - min_x + 1) * 4, (max_y - min_y + 1), d_stride);
  if (prc < 0) return prc;

  const int64_t b01 = tri_is_top_left(x0, y0, x1, y1) ? 0 : -1;
  const int64_t b12 = tri_is_top_left(x1, y1, x2, y2) ? 0 : -1;
  const int64_t b20 = tri_is_top_left(x2, y2, x0, y0) ? 0 : -1;
  const int64_t dw0x = (int64_t)(y1 - y2);
  const int64_t dw1x = (int64_t)(y2 - y0);
  const int64_t dw2x = (int64_t)(y0 - y1);

  const int64_t ch0_b = (int64_t)(c0 & 0xffu),         ch1_b = (int64_t)(c1 & 0xffu),         ch2_b = (int64_t)(c2 & 0xffu);
  const int64_t ch0_g = (int64_t)((c0 >> 8) & 0xffu),  ch1_g = (int64_t)((c1 >> 8) & 0xffu),  ch2_g = (int64_t)((c2 >> 8) & 0xffu);
  const int64_t ch0_r = (int64_t)((c0 >> 16) & 0xffu), ch1_r = (int64_t)((c1 >> 16) & 0xffu), ch2_r = (int64_t)((c2 >> 16) & 0xffu);
  const int64_t ch0_a = (int64_t)((c0 >> 24) & 0xffu), ch1_a = (int64_t)((c1 >> 24) & 0xffu), ch2_a = (int64_t)((c2 >> 24) & 0xffu);

  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, bb_va, (max_x - min_x + 1) * 4, (max_y - min_y + 1), d_stride, bsc);

  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = min_y; y <= max_y; ++y) {
    int32_t lx = 0, rx = -1;
    if (!tri_find_row_span(x0, y0, x1, y1, x2, y2, b01, b12, b20, y, min_x, max_x, &lx, &rx)) continue;
    int64_t w0 = tri_edge_i64(x1, y1, x2, y2, lx, y);
    int64_t w1 = tri_edge_i64(x2, y2, x0, y0, lx, y);
    int64_t w2 = tri_edge_i64(x0, y0, x1, y1, lx, y);
    uint64_t dva = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride + (int64_t)lx * 4);
    int32_t rem = (rx - lx + 1) * 4;
    #pragma clang loop vectorize(disable) unroll(disable)
    while (rem > 0) {
      uint64_t d = 0;
      const int32_t n = gva_sc_write(&d_sc, dva, rem, &d);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t i = 0; i < chunk; i += 4) {
        const uint32_t pb = (uint32_t)((w0 * ch0_b + w1 * ch1_b + w2 * ch2_b) / area);
        const uint32_t pg = (uint32_t)((w0 * ch0_g + w1 * ch1_g + w2 * ch2_g) / area);
        const uint32_t pr = (uint32_t)((w0 * ch0_r + w1 * ch1_r + w2 * ch2_r) / area);
        const uint32_t pa = (uint32_t)((w0 * ch0_a + w1 * ch1_a + w2 * ch2_a) / area);
        back_store_u32(d + (uint64_t)i, pb | (pg << 8) | (pr << 16) | (pa << 24));
        w0 += dw0x;
        w1 += dw1x;
        w2 += dw2x;
      }
      dva += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

__attribute__((noinline))
static int64_t affine_axis_q16_raw(int32_t base_q16, int32_t step_x, int32_t dx, int32_t step_y, int32_t dy) {
  return (int64_t)base_q16 + (int64_t)dx * (int64_t)step_x + (int64_t)dy * (int64_t)step_y;
}

__attribute__((noinline))
static int32_t affine_read_src_px(
    gva_span_cache_t *s_sc, uint64_t src_va, int32_t s_stride, int32_t sx, int32_t sy, uint32_t *out) {
  const uint64_t pva = src_va + (uint64_t)((int64_t)sy * (int64_t)s_stride + (int64_t)sx * 4);
  uint64_t off = 0;
  const int32_t got = gva_sc_read(s_sc, pva, 4, &off);
  if (got < 4) return got < 0 ? got : -1;
  *out = back_load_u32(off);
  return 0;
}

__attribute__((noinline))
static int32_t affine_clamp_axis(int64_t q16, int32_t limit, int32_t oob_mode, uint32_t *out_f, int32_t *out_s1) {
  int32_t s0 = (int32_t)(q16 >> 16);
  *out_f = (uint32_t)((q16 >> 8) & 255);
  if (oob_mode == 0) {
    if (s0 < 0 || s0 >= limit) return -1;
  } else {
    if (s0 < 0) s0 = 0; else if (s0 >= limit) s0 = limit - 1;
  }
  *out_s1 = (s0 + 1 < limit) ? (s0 + 1) : s0;
  return s0;
}

__attribute__((noinline))
static int32_t affine_sample_row_bilin(
    gva_span_cache_t *s_sc,
    uint64_t d_off, int32_t c_px, int32_t x0, int32_t y,
    uint64_t src_va, int32_t s_stride, int32_t src_w, int32_t src_h,
    int32_t u0_q16, int32_t v0_q16,
    int32_t dudx_q16, int32_t dvdx_q16,
    int32_t dudy_q16, int32_t dvdy_q16,
    int32_t oob_mode) {
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t k = 0; k < c_px; ++k) {
    const int64_t u = affine_axis_q16_raw(u0_q16, dudx_q16, x0 + k, dudy_q16, y);
    uint32_t fx = 0; int32_t sx1 = 0;
    const int32_t sx0 = affine_clamp_axis(u, src_w, oob_mode, &fx, &sx1);
    if (sx0 < 0) continue;
    const int64_t v = affine_axis_q16_raw(v0_q16, dvdx_q16, x0 + k, dvdy_q16, y);
    uint32_t fy = 0; int32_t sy1 = 0;
    const int32_t sy0 = affine_clamp_axis(v, src_h, oob_mode, &fy, &sy1);
    if (sy0 < 0) continue;
    uint32_t p00 = 0, p10 = 0, p01 = 0, p11 = 0;
    int32_t rc = affine_read_src_px(s_sc, src_va, s_stride, sx0, sy0, &p00);
    if (rc != 0) return rc;
    rc = (sx1 != sx0) ? affine_read_src_px(s_sc, src_va, s_stride, sx1, sy0, &p10) : 0;
    if (rc != 0) return rc;
    if (sx1 == sx0) p10 = p00;
    const uint32_t top = bilin_lerp_swar(p00, p10, 256u - fx, fx);
    uint32_t px = top;
    if (sy1 != sy0 && fy != 0u) {
      rc = affine_read_src_px(s_sc, src_va, s_stride, sx0, sy1, &p01);
      if (rc != 0) return rc;
      rc = (sx1 != sx0) ? affine_read_src_px(s_sc, src_va, s_stride, sx1, sy1, &p11) : 0;
      if (rc != 0) return rc;
      if (sx1 == sx0) p11 = p01;
      const uint32_t bot = bilin_lerp_swar(p01, p11, 256u - fx, fx);
      px = bilin_lerp_swar(top, bot, 256u - fy, fy);
    }
    back_store_u32(d_off + (uint64_t)(k * 4), px);
  }
  return 0;
}

/* Smooth Q8 bilinear-filtered 2D affine sprite rotation/scale/shear (PlgBlt smooth mode).
 * All Q16 steppers are noinline SLP-guarded, reuses bilin_lerp_swar, atomic preflight, alias rc=1. */
__attribute__((visibility("default")))
int32_t kwfex_z3e_blit_bilinear_affine_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t dst_w, int32_t dst_h,
    int32_t src_w, int32_t src_h,
    int32_t u0_q16, int32_t v0_q16,
    int32_t dudx_q16, int32_t dvdx_q16,
    int32_t dudy_q16, int32_t dvdy_q16,
    int32_t oob_mode) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (oob_mode != 0 && oob_mode != 1) ||
      (int64_t)dst_w > (INT32_MAX / 4) || (int64_t)src_w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  int32_t prc = simd_preflight_w(dst_va, dst_w * 4, dst_h, d_stride);
  if (prc < 0) return prc;
  prc = simd_preflight_r(src_va, src_w * 4, src_h, s_stride);
  if (prc < 0) return prc;

  gva_span_cache_t d_sc, s_sc;
  gva_sc_init(&d_sc, dst_va, dst_w * 4, dst_h, d_stride);
  gva_sc_init(&s_sc, src_va, src_w * 4, src_h, s_stride);

  uint64_t chk_d = 0, chk_s = 0;
  const int32_t chk_dn = gva_sc_write(&d_sc, dst_va, dst_w * 4, &chk_d);
  const int32_t chk_sn = gva_sc_read(&s_sc, src_va, src_w * 4, &chk_s);
  if (chk_dn >= 4 && chk_sn >= 4) {
    if (z3e_ranges_overlap(chk_d, (uint64_t)(uint32_t)chk_dn, chk_s, (uint64_t)(uint32_t)chk_sn)) return 1;
  }

  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = 0; y < dst_h; ++y) {
    uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t x = 0, rem_px = dst_w;
    #pragma clang loop vectorize(disable) unroll(disable)
    while (rem_px > 0) {
      const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
      uint64_t d_off = 0;
      const int32_t dn = gva_sc_write(&d_sc, d_va, req, &d_off);
      if (dn < 0) return dn;
      if (dn < 4) return 1;
      int32_t c_px = dn >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const int32_t rc = affine_sample_row_bilin(
          &s_sc, d_off, c_px, x, y, src_va, s_stride, src_w, src_h,
          u0_q16, v0_q16, dudx_q16, dvdx_q16, dudy_q16, dvdy_q16, oob_mode);
      if (rc != 0) return rc;
      x += c_px;
      d_va += (uint64_t)(c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

/* Saturating additive alpha blend: dst_c = min(255, dst_c + (src_c * alpha + 127) / 255).
 * 8 px/iter pure i16x8 SIMD + u8x16.narrow (alpha==255 uses u8x16.add_sat), in-place & out-of-place. */
static int32_t blend_additive_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, uint32_t alpha,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || alpha > 255u ||
      (int64_t)w > (INT32_MAX / 4) || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;
  if (alpha == 0u) return 0;

  const v128_t va = wasm_i16x8_splat((int16_t)alpha);
  const int32_t in_place = (dst_va == src_va && d_stride == s_stride);
  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_span_cache_t ip_sc;
  gva_sc_init_bsc(&ip_sc, dst_va, rb, h, d_stride, bsc);
  gva_dual_cursor_t dc;
  gva_dc_init_2d_bsc(&dc, dst_va, rb, h, d_stride, src_va, rb, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    if (in_place) {
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
      int32_t rem_px = rpx;
      while (rem_px > 0) {
        const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
        uint64_t d_off = 0;
        const int32_t dn = gva_sc_write(&ip_sc, d_va, req, &d_off);
        if (dn < 0) return dn;
        if (dn < 4) return 1;
        int32_t c_px = dn >> 2;
        if (c_px > rem_px) c_px = rem_px;
        int32_t x = 0;
        if (alpha == 255u) {
          for (; x + 4 <= c_px; x += 4) {
            const uint64_t da = d_off + (uint64_t)(x * 4);
            const v128_t v = back_load_v128(da);
            back_store_v128(da, wasm_u8x16_add_sat(v, v));
          }
        } else {
          for (; x + 4 <= c_px; x += 4) {
            const uint64_t da = d_off + (uint64_t)(x * 4);
            const v128_t dv = back_load_v128(da);
            const v128_t s01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), va));
            const v128_t s23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), va));
            back_store_v128(da, wasm_u8x16_add_sat(dv, wasm_u8x16_narrow_i16x8(s01, s23)));
          }
        }
        #pragma clang loop vectorize(disable) unroll(disable)
        for (; x < c_px; ++x) {
          const uint64_t da = d_off + (uint64_t)(x * 4);
          const uint32_t px = back_load_u32(da);
          uint32_t opx = 0;
          #pragma clang loop vectorize(disable) unroll(disable)
          for (uint32_t c = 0; c < 4u; ++c) {
            const uint32_t sc = (px >> (c * 8u)) & 0xffu;
            uint32_t v = sc + (alpha == 255u ? sc : (sc * alpha + 127u) / 255u);
            if (v > 255u) v = 255u;
            opx |= (v << (c * 8u));
          }
          back_store_u32(da, opx);
        }
        d_va += (uint64_t)(c_px * 4);
        rem_px -= c_px;
      }
      continue;
    }

    gva_dc_seek(&dc, dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, req, 4, req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) return 1;
      int32_t c_px = dc.d_rem >> 2;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      if (alpha == 255u) {
        for (; x + 8 <= c_px; x += 8) {
          const uint64_t off4 = (uint64_t)(x * 4);
          back_store_v128(d + off4, wasm_u8x16_add_sat(back_load_v128(d + off4), back_load_v128(s + off4)));
          back_store_v128(d + off4 + 16u, wasm_u8x16_add_sat(back_load_v128(d + off4 + 16u), back_load_v128(s + off4 + 16u)));
        }
      } else {
        for (; x + 8 <= c_px; x += 8) {
          const uint64_t off4 = (uint64_t)(x * 4);
          const v128_t d0 = back_load_v128(d + off4), s0 = back_load_v128(s + off4);
          const v128_t d1 = back_load_v128(d + off4 + 16u), s1 = back_load_v128(s + off4 + 16u);
          const v128_t a01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(s0), va));
          const v128_t a23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(s0), va));
          const v128_t a45 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(s1), va));
          const v128_t a67 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(s1), va));
          back_store_v128(d + off4, wasm_u8x16_add_sat(d0, wasm_u8x16_narrow_i16x8(a01, a23)));
          back_store_v128(d + off4 + 16u, wasm_u8x16_add_sat(d1, wasm_u8x16_narrow_i16x8(a45, a67)));
        }
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; x < c_px; ++x) {
        const uint64_t off4 = (uint64_t)(x * 4);
        const uint32_t dpx = back_load_u32(d + off4), spx = back_load_u32(s + off4);
        uint32_t opx = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t c = 0; c < 4u; ++c) {
          const uint32_t dc = (dpx >> (c * 8u)) & 0xffu;
          const uint32_t sc = (spx >> (c * 8u)) & 0xffu;
          uint32_t v = dc + (alpha == 255u ? sc : (sc * alpha + 127u) / 255u);
          if (v > 255u) v = 255u;
          opx |= (v << (c * 8u));
        }
        back_store_u32(d + off4, opx);
      }
      gva_dc_advance(&dc, c_px * 4, c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_additive_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h, uint32_t alpha) {
  return blend_additive_32_bsc(dst_va, d_stride, src_va, s_stride, w, h, alpha, NULL);
}

/* Multiplicative shadow/lightmap blend: dst_c = (dst_c * src_c + 127) / 255.
 * 8 px/iter pure i16x8 SIMD (div255_round_u16x8), in-place & out-of-place via gva_dual_cursor_t. */
static int32_t blend_multiply_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t rb = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va, rb, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va, rb, h, s_stride);
  if (prc < 0) return prc;

  const int32_t in_place = (dst_va == src_va && d_stride == s_stride);
  const int32_t is_contig = (d_stride == rb && s_stride == rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  gva_span_cache_t ip_sc;
  gva_sc_init_bsc(&ip_sc, dst_va, rb, h, d_stride, bsc);
  gva_dual_cursor_t dc;
  gva_dc_init_2d_bsc(&dc, dst_va, rb, h, d_stride, src_va, rb, s_stride, bsc);

  for (int32_t y = 0; y < rows; ++y) {
    if (in_place) {
      uint64_t d_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
      int32_t rem_px = rpx;
      while (rem_px > 0) {
        const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
        uint64_t d_off = 0;
        const int32_t dn = gva_sc_write(&ip_sc, d_va, req, &d_off);
        if (dn < 0) return dn;
        if (dn < 4) return 1;
        int32_t c_px = dn >> 2;
        if (c_px > rem_px) c_px = rem_px;
        int32_t x = 0;
        for (; x + 4 <= c_px; x += 4) {
          const uint64_t da = d_off + (uint64_t)(x * 4);
          const v128_t dv = back_load_v128(da);
          const v128_t lo = wasm_u16x8_extend_low_u8x16(dv);
          const v128_t hi = wasm_u16x8_extend_high_u8x16(dv);
          const v128_t r01 = div255_round_u16x8(wasm_i16x8_mul(lo, lo));
          const v128_t r23 = div255_round_u16x8(wasm_i16x8_mul(hi, hi));
          back_store_v128(da, wasm_u8x16_narrow_i16x8(r01, r23));
        }
        #pragma clang loop vectorize(disable) unroll(disable)
        for (; x < c_px; ++x) {
          const uint64_t da = d_off + (uint64_t)(x * 4);
          const uint32_t px = back_load_u32(da);
          uint32_t opx = 0;
          #pragma clang loop vectorize(disable) unroll(disable)
          for (uint32_t c = 0; c < 4u; ++c) {
            const uint32_t v = (px >> (c * 8u)) & 0xffu;
            opx |= (((v * v + 127u) / 255u) << (c * 8u));
          }
          back_store_u32(da, opx);
        }
        d_va += (uint64_t)(c_px * 4);
        rem_px -= c_px;
      }
      continue;
    }

    gva_dc_seek(&dc, dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride),
                     src_va + (uint64_t)((int64_t)y * (int64_t)s_stride));
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      const int32_t req = rem_px > 16384 ? 65536 : rem_px * 4;
      const int32_t erc = gva_dc_ensure(&dc, req, 4, req, 4);
      if (erc == 1) return 1;
      if (erc < 0) return erc;
      if (erc == 2) return 1;
      int32_t c_px = dc.d_rem >> 2;
      if ((dc.s_rem >> 2) < c_px) c_px = dc.s_rem >> 2;
      if (c_px > rem_px) c_px = rem_px;
      const uint64_t d = dc.d_off, s = dc.s_off;
      int32_t x = 0;
      for (; x + 8 <= c_px; x += 8) {
        const uint64_t off4 = (uint64_t)(x * 4);
        const v128_t d0 = back_load_v128(d + off4), s0 = back_load_v128(s + off4);
        const v128_t d1 = back_load_v128(d + off4 + 16u), s1 = back_load_v128(s + off4 + 16u);
        const v128_t r01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d0), wasm_u16x8_extend_low_u8x16(s0)));
        const v128_t r23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d0), wasm_u16x8_extend_high_u8x16(s0)));
        const v128_t r45 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(d1), wasm_u16x8_extend_low_u8x16(s1)));
        const v128_t r67 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(d1), wasm_u16x8_extend_high_u8x16(s1)));
        back_store_v128(d + off4, wasm_u8x16_narrow_i16x8(r01, r23));
        back_store_v128(d + off4 + 16u, wasm_u8x16_narrow_i16x8(r45, r67));
      }
      #pragma clang loop vectorize(disable) unroll(disable)
      for (; x < c_px; ++x) {
        const uint64_t off4 = (uint64_t)(x * 4);
        const uint32_t dpx = back_load_u32(d + off4), spx = back_load_u32(s + off4);
        uint32_t opx = 0;
        #pragma clang loop vectorize(disable) unroll(disable)
        for (uint32_t c = 0; c < 4u; ++c) {
          const uint32_t dc = (dpx >> (c * 8u)) & 0xffu;
          const uint32_t sc = (spx >> (c * 8u)) & 0xffu;
          opx |= (((dc * sc + 127u) / 255u) << (c * 8u));
        }
        back_store_u32(d + off4, opx);
      }
      gva_dc_advance(&dc, c_px * 4, c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_multiply_32(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h) {
  return blend_multiply_32_bsc(dst_va, d_stride, src_va, s_stride, w, h, NULL);
}

#include "kwfex_wine_dibdrv_z3e_abi.h"

extern int32_t kwfex_z3e_blend_8888(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression);
extern int32_t kwfex_z3e_blend_32(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt);
extern int32_t kwfex_z3e_solid_rects_32(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t rects_va, int32_t num_rects,
    uint32_t rop_and, uint32_t rop_xor);
extern int32_t kwfex_z3e_copy_rect_32(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride);
extern int32_t kwfex_z3e_rop_xor_32(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride);
extern int32_t kwfex_z3e_blend_555(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt);
extern int32_t kwfex_z3e_blend_565(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    uint8_t const_alpha, uint8_t alpha_fmt);

static inline uint32_t dibdrv_rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t dibdrv_rd_u64(const uint8_t *p) {
  return (uint64_t)dibdrv_rd_u32(p) | ((uint64_t)dibdrv_rd_u32(p + 4) << 32);
}

__attribute__((noinline))
static int32_t dibdrv_read_desc_v2(gva_span_cache_t *desc_sc, uint64_t va, uint8_t out[128]) {
  uint64_t off = 0;
  const int32_t first = gva_sc_read(desc_sc, va, 128, &off);
  if (first >= 128) {
    wasm_v128_store(out + 0,   back_load_v128(off + 0u));
    wasm_v128_store(out + 16,  back_load_v128(off + 16u));
    wasm_v128_store(out + 32,  back_load_v128(off + 32u));
    wasm_v128_store(out + 48,  back_load_v128(off + 48u));
    wasm_v128_store(out + 64,  back_load_v128(off + 64u));
    wasm_v128_store(out + 80,  back_load_v128(off + 80u));
    wasm_v128_store(out + 96,  back_load_v128(off + 96u));
    wasm_v128_store(out + 112, back_load_v128(off + 112u));
    return 0;
  }
  if (first <= 0) return first < 0 ? first : -1;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < first; ++i) out[i] = (uint8_t)back_load_u8(off + (uint64_t)i);
  int32_t got = first;
  #pragma clang loop vectorize(disable) unroll(disable)
  while (got < 128) {
    off = 0;
    const int32_t n = gva_sc_read(desc_sc, va + (uint64_t)(uint32_t)got, 128 - got, &off);
    if (n <= 0) return n < 0 ? n : -1;
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t i = 0; i < n; ++i) out[got + i] = (uint8_t)back_load_u8(off + (uint64_t)i);
    got += n;
  }
  return 0;
}

__attribute__((noinline))
static int32_t dibdrv_write_done_u32(uint64_t out_done_va, uint32_t done) {
  if (out_done_va == 0u) return 0;
  uint8_t b[4];
  b[0] = (uint8_t)(done & 0xffu);
  b[1] = (uint8_t)((done >> 8) & 0xffu);
  b[2] = (uint8_t)((done >> 16) & 0xffu);
  b[3] = (uint8_t)((done >> 24) & 0xffu);
  int32_t put = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  while (put < 4) {
    uint64_t off = 0;
    const int32_t n = gva_ps_write_span(out_done_va + (uint64_t)(uint32_t)put, 4 - put, &off);
    if (n <= 0) return n < 0 ? n : 1;
    #pragma clang loop vectorize(disable) unroll(disable)
    for (int32_t i = 0; i < n; ++i) back_store_u8(off + (uint64_t)i, b[put + i]);
    put += n;
  }
  return 0;
}

static int32_t copy_rect_32_memmove_bsc(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    gva_batch_span_cache_t *bsc) {
  if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = batch_preflight_w(bsc, dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = batch_preflight_r(bsc, src_va_row0, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  if (dst_va_row0 == src_va_row0 && d_stride == s_stride) return 0;

  const int rev_y = (d_stride > 0 && s_stride > 0 && dst_va_row0 > src_va_row0);
  gva_span_cache_t d_sc, s_sc;
  gva_sc_init_bsc(&d_sc, dst_va_row0, row_bytes, h, d_stride, bsc);
  gva_sc_init_bsc(&s_sc, src_va_row0, row_bytes, h, s_stride, bsc);
  if (rev_y) { d_sc.rev = 1; s_sc.rev = 1; }
  for (int32_t yi = 0; yi < h; ++yi) {
    const int32_t y = rev_y ? (h - 1 - yi) : yi;
    const uint64_t d_row = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t s_row = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    if (d_row > s_row && d_row < s_row + (uint64_t)(uint32_t)row_bytes) {
      int32_t rem = row_bytes;
      while (rem > 0) {
        const uint64_t d_end = d_row + (uint64_t)(uint32_t)rem;
        const uint64_t s_end = s_row + (uint64_t)(uint32_t)rem;
        const uint64_t d_page = (d_end - 1u) & ~UINT64_C(4095);
        const uint64_t s_page = (s_end - 1u) & ~UINT64_C(4095);
        int32_t chunk = rem;
        const int32_t d_in = (int32_t)(d_end - d_page);
        const int32_t s_in = (int32_t)(s_end - s_page);
        if (d_in < chunk) chunk = d_in;
        if (s_in < chunk) chunk = s_in;
        uint64_t offs[2];
        const int32_t n = gva_ps_copy_overlap(
            d_end - (uint64_t)(uint32_t)chunk, s_end - (uint64_t)(uint32_t)chunk, chunk, offs);
        if (n < chunk) return 1;
        back_copy_b2b(offs[0], offs[1], chunk);
        rem -= chunk;
      }
    } else {
      uint64_t d_va = d_row, s_va = s_row;
      int32_t rem = row_bytes;
      while (rem > 0) {
        uint64_t d_off = 0, s_off = 0;
        const int32_t dn = gva_sc_write(&d_sc, d_va, rem, &d_off);
        if (dn <= 0) return 1;
        const int32_t sn = gva_sc_read(&s_sc, s_va, rem, &s_off);
        if (sn <= 0) return 1;
        const int32_t step = (dn < sn) ? dn : sn;
        back_copy_b2b(d_off, s_off, step);
        d_va += (uint64_t)(uint32_t)step;
        s_va += (uint64_t)(uint32_t)step;
        rem -= step;
      }
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t solid_rects_32_bsc(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t rects_va, int32_t num_rects,
    uint32_t rop_and, uint32_t rop_xor,
    gva_batch_span_cache_t *bsc) {
  if (rop_and != 0u || num_rects < 0 || num_rects > 16 || (d_stride & 3) != 0) {
    return kwfex_z3e_solid_rects_32(dst_va_row0, d_stride, rects_va, num_rects, rop_and, rop_xor);
  }
  if (num_rects == 0) return 0;
  const int32_t rbytes = num_rects * 16;
  const int32_t rprc = batch_preflight_r(bsc, rects_va, rbytes, 1, 0);
  if (rprc < 0) return rprc;
  gva_span_cache_t r_sc;
  gva_sc_init_bsc(&r_sc, rects_va, rbytes, 1, 0, bsc);
  int32_t lr_l[16], lr_t[16], lr_w[16], lr_h[16];
  int32_t valid_n = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < num_rects; ++i) {
    uint64_t roff = 0;
    const uint64_t rva = rects_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    const int32_t got = gva_sc_read(&r_sc, rva, 16, &roff);
    int32_t r[4];
    if (got >= 16) {
      r[0] = (int32_t)back_load_u32(roff + 0u);
      r[1] = (int32_t)back_load_u32(roff + 4u);
      r[2] = (int32_t)back_load_u32(roff + 8u);
      r[3] = (int32_t)back_load_u32(roff + 12u);
    } else if (got > 0) {
      uint8_t rb[16];
      int32_t put = 0;
      uint64_t cva = rva;
      while (put < 16) {
        const int32_t n = gva_sc_read(&r_sc, cva, 16 - put, &roff);
        if (n <= 0) return n < 0 ? n : -1;
        for (int32_t j = 0; j < n; ++j) rb[put + j] = (uint8_t)back_load_u8(roff + (uint64_t)j);
        put += n; cva += (uint64_t)(uint32_t)n;
      }
      r[0] = (int32_t)dibdrv_rd_u32(rb + 0);
      r[1] = (int32_t)dibdrv_rd_u32(rb + 4);
      r[2] = (int32_t)dibdrv_rd_u32(rb + 8);
      r[3] = (int32_t)dibdrv_rd_u32(rb + 12);
    } else {
      return got < 0 ? got : -1;
    }
    const int64_t lw = (int64_t)r[2] - (int64_t)r[0];
    const int64_t lh = (int64_t)r[3] - (int64_t)r[1];
    if (lw <= 0 || lh <= 0) continue;
    if (lw > 2147483647 || lh > 2147483647) return 2;
    const int32_t rw = (int32_t)lw, rh = (int32_t)lh;
    const uint64_t row0_va = dst_va_row0 + (uint64_t)((int64_t)r[1] * (int64_t)d_stride + (int64_t)r[0] * 4);
    const int32_t prc = batch_preflight_w(bsc, row0_va, rw * 4, rh, d_stride);
    if (prc < 0) return prc;
    lr_l[valid_n] = r[0]; lr_t[valid_n] = r[1]; lr_w[valid_n] = rw; lr_h[valid_n] = rh;
    valid_n += 1;
  }
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < valid_n; ++i) {
    const uint64_t row0_va = dst_va_row0 + (uint64_t)((int64_t)lr_t[i] * (int64_t)d_stride + (int64_t)lr_l[i] * 4);
    gva_span_cache_t d_sc;
    gva_sc_init_bsc(&d_sc, row0_va, lr_w[i] * 4, lr_h[i], d_stride, bsc);
    const int32_t rc = fill_rect_sc(&d_sc, row0_va, lr_w[i], lr_h[i], d_stride, rop_xor);
    if (rc != 0) return rc;
  }
  return 0;
}

/* Multi-mode v128 PatBlt/ROP clip-rect list (0=DSTINVERT, 1=PATINVERT, 2=BLACKNESS,
 * 3=WHITENESS, 4=MERGEPAINT, 5=PATCOPY, 6=PATAND, 7=PATOR). Preflights ALL rects upfront. */
__attribute__((noinline))
static int32_t invert_rop_rects_32_bsc(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t rects_va, int32_t num_rects,
    uint32_t color, int32_t mode,
    gva_batch_span_cache_t *bsc) {
  if (mode < 0 || mode > 7 || num_rects < 0 || num_rects > 16 || (d_stride & 3) != 0) return 2;
  if (num_rects == 0) return 0;
  const int32_t rbytes = num_rects * 16;
  const int32_t rprc = batch_preflight_r(bsc, rects_va, rbytes, 1, 0);
  if (rprc < 0) return rprc;
  gva_span_cache_t r_sc;
  gva_sc_init_bsc(&r_sc, rects_va, rbytes, 1, 0, bsc);
  int32_t lr_l[16], lr_t[16], lr_w[16], lr_h[16];
  int32_t valid_n = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < num_rects; ++i) {
    uint64_t roff = 0;
    const uint64_t rva = rects_va + (uint64_t)(uint32_t)i * UINT64_C(16);
    const int32_t got = gva_sc_read(&r_sc, rva, 16, &roff);
    int32_t r[4];
    if (got >= 16) {
      r[0] = (int32_t)back_load_u32(roff + 0u);
      r[1] = (int32_t)back_load_u32(roff + 4u);
      r[2] = (int32_t)back_load_u32(roff + 8u);
      r[3] = (int32_t)back_load_u32(roff + 12u);
    } else if (got > 0) {
      uint8_t rb[16];
      int32_t put = 0;
      uint64_t cva = rva;
      while (put < 16) {
        const int32_t n = gva_sc_read(&r_sc, cva, 16 - put, &roff);
        if (n <= 0) return n < 0 ? n : -1;
        for (int32_t j = 0; j < n; ++j) rb[put + j] = (uint8_t)back_load_u8(roff + (uint64_t)j);
        put += n; cva += (uint64_t)(uint32_t)n;
      }
      r[0] = (int32_t)dibdrv_rd_u32(rb + 0);
      r[1] = (int32_t)dibdrv_rd_u32(rb + 4);
      r[2] = (int32_t)dibdrv_rd_u32(rb + 8);
      r[3] = (int32_t)dibdrv_rd_u32(rb + 12);
    } else {
      return got < 0 ? got : -1;
    }
    const int64_t lw = (int64_t)r[2] - (int64_t)r[0];
    const int64_t lh = (int64_t)r[3] - (int64_t)r[1];
    if (lw <= 0 || lh <= 0) continue;
    if (lw > 2147483647 || lh > 2147483647) return 2;
    const int32_t rw = (int32_t)lw, rh = (int32_t)lh;
    const uint64_t row0_va = dst_va_row0 + (uint64_t)((int64_t)r[1] * (int64_t)d_stride + (int64_t)r[0] * 4);
    const int32_t prc = batch_preflight_w(bsc, row0_va, rw * 4, rh, d_stride);
    if (prc < 0) return prc;
    lr_l[valid_n] = r[0]; lr_t[valid_n] = r[1]; lr_w[valid_n] = rw; lr_h[valid_n] = rh;
    valid_n += 1;
  }

  const int32_t is_fill = (mode == 2 || mode == 3 || mode == 5);
  const uint32_t fill_clr = (mode == 2) ? 0u : (mode == 3) ? 0xffffffffu : color;
  const uint32_t eff_clr = (mode == 0) ? 0xffffffffu : (mode == 4) ? (~color) : color;
  const v128_t veff = wasm_i32x4_splat((int32_t)eff_clr);
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < valid_n; ++i) {
    const uint64_t row0_va = dst_va_row0 + (uint64_t)((int64_t)lr_t[i] * (int64_t)d_stride + (int64_t)lr_l[i] * 4);
    const int32_t rw = lr_w[i], rh = lr_h[i], rb = rw * 4;
    gva_span_cache_t d_sc;
    gva_sc_init_bsc(&d_sc, row0_va, rb, rh, d_stride, bsc);
    if (is_fill) {
      const int32_t rc = fill_rect_sc(&d_sc, row0_va, rw, rh, d_stride, fill_clr);
      if (rc != 0) return rc;
      continue;
    }
    const int32_t is_contig = (d_stride == rb && (int64_t)rb * (int64_t)rh <= INT32_MAX);
    const int32_t rows = is_contig ? 1 : rh;
    const int32_t rlen = is_contig ? rb * rh : rb;
    for (int32_t y = 0; y < rows; ++y) {
      uint64_t dva = row0_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
      int32_t rem = rlen;
      while (rem > 0) {
        uint64_t d = 0;
        const int32_t n = gva_sc_write(&d_sc, dva, rem, &d);
        if (n < 4) return n < 0 ? n : 1;
        const int32_t chunk = n & ~3;
        int32_t off = 0;
        if (mode == 0 || mode == 1) {
          for (; off + 16 <= chunk; off += 16) {
            const uint64_t a = d + (uint64_t)off;
            back_store_v128(a, wasm_v128_xor(back_load_v128(a), veff));
          }
          for (; off < chunk; off += 4) {
            const uint64_t a = d + (uint64_t)off;
            back_store_u32(a, back_load_u32(a) ^ eff_clr);
          }
        } else if (mode == 6) {
          for (; off + 16 <= chunk; off += 16) {
            const uint64_t a = d + (uint64_t)off;
            back_store_v128(a, wasm_v128_and(back_load_v128(a), veff));
          }
          for (; off < chunk; off += 4) {
            const uint64_t a = d + (uint64_t)off;
            back_store_u32(a, back_load_u32(a) & eff_clr);
          }
        } else {
          for (; off + 16 <= chunk; off += 16) {
            const uint64_t a = d + (uint64_t)off;
            back_store_v128(a, wasm_v128_or(back_load_v128(a), veff));
          }
          for (; off < chunk; off += 4) {
            const uint64_t a = d + (uint64_t)off;
            back_store_u32(a, back_load_u32(a) | eff_clr);
          }
        }
        dva += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
      }
    }
  }
  return 0;
}

__attribute__((noinline))
static int32_t plg_blt_32_bsc(
    uint64_t dst, int32_t d_str, uint64_t src, int32_t s_str,
    int32_t w, int32_t h, int32_t sw, int32_t sh,
    const uint8_t buf[128]) {
  const volatile int32_t x0 = (int32_t)dibdrv_rd_u32(buf + 0x58);
  const volatile int32_t y0 = (int32_t)dibdrv_rd_u32(buf + 0x5c);
  const volatile int32_t x1 = (int32_t)dibdrv_rd_u32(buf + 0x60);
  const volatile int32_t y1 = (int32_t)dibdrv_rd_u32(buf + 0x64);
  const volatile int32_t x2 = (int32_t)dibdrv_rd_u32(buf + 0x68);
  const volatile int32_t y2 = (int32_t)dibdrv_rd_u32(buf + 0x6c);
  const int32_t oob = (int32_t)dibdrv_rd_u32(buf + 0x70);
  if (w <= 0 || h <= 0 || sw <= 0 || sh <= 0 || (oob != 0 && oob != 1)) return 2;
  const volatile int64_t ux = (int64_t)x1 - (int64_t)x0;
  const volatile int64_t uy = (int64_t)y1 - (int64_t)y0;
  const volatile int64_t vx = (int64_t)x2 - (int64_t)x0;
  const volatile int64_t vy = (int64_t)y2 - (int64_t)y0;
  const int64_t det = ux * vy - uy * vx;
  if (det == 0) return 0;
  const int32_t dudx_q16 = (int32_t)((vy * (int64_t)sw * INT64_C(65536)) / det);
  const int32_t dudy_q16 = (int32_t)((-vx * (int64_t)sw * INT64_C(65536)) / det);
  const int32_t dvdx_q16 = (int32_t)((-uy * (int64_t)sh * INT64_C(65536)) / det);
  const int32_t dvdy_q16 = (int32_t)((ux * (int64_t)sh * INT64_C(65536)) / det);
  const int32_t u0_q16 = (int32_t)(-(int64_t)x0 * (int64_t)dudx_q16 - (int64_t)y0 * (int64_t)dudy_q16);
  const int32_t v0_q16 = (int32_t)(-(int64_t)x0 * (int64_t)dvdx_q16 - (int64_t)y0 * (int64_t)dvdy_q16);
  return kwfex_z3e_blit_bilinear_affine_32(
      dst, d_str, src, s_str, w, h, sw, sh,
      u0_q16, v0_q16, dudx_q16, dvdx_q16, dudy_q16, dvdy_q16, oob);
}

__attribute__((noinline))
static int32_t poly_scan_intersections_winding(
    const int32_t *vx, const int32_t *vy, int32_t n_pts, int32_t y,
    int32_t *xs, int32_t *ds) {
  int32_t nx = 0;
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < n_pts; ++i) {
    const int32_t j = (i + 1 == n_pts) ? 0 : (i + 1);
    const int32_t x0 = vx[i], y0 = vy[i], x1 = vx[j], y1 = vy[j];
    if (y0 == y1) continue;
    if ((y0 <= y && y < y1) || (y1 <= y && y < y0)) {
      const int64_t num = (int64_t)(y - y0) * (int64_t)(x1 - x0);
      const int64_t den = (int64_t)(y1 - y0);
      int64_t ix = (int64_t)x0 + (num / den);
      if (ix < (int64_t)INT32_MIN) ix = INT32_MIN;
      if (ix > (int64_t)INT32_MAX) ix = INT32_MAX;
      xs[nx] = (int32_t)ix;
      ds[nx] = (y1 > y0) ? 1 : -1;
      ++nx;
    }
  }
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 1; i < nx; ++i) {
    const int32_t key = xs[i];
    const int32_t kd = ds[i];
    int32_t k = i - 1;
    #pragma clang loop vectorize(disable) unroll(disable)
    while (k >= 0 && xs[k] > key) {
      xs[k + 1] = xs[k];
      ds[k + 1] = ds[k];
      --k;
    }
    xs[k + 1] = key;
    ds[k + 1] = kd;
  }
  return nx;
}

/* Concave/self-intersecting N-vertex (3 <= n <= 64) Polygon scanline fill supporting BOTH
 * Win32 GDI fill modes: mode=0 (ALTERNATE even-odd) and mode=1 (WINDING non-zero). */
__attribute__((noinline))
static int32_t polygon_fill_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    uint64_t pts_va, int32_t n_pts,
    uint32_t color, int32_t fill_mode,
    gva_batch_span_cache_t *bsc) {
  if (bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0 ||
      n_pts < 3 || n_pts > 64 || (fill_mode != 0 && fill_mode != 1)) return 2;
  if (bounds_w == 0 || bounds_h == 0) return 0;
  int32_t prc = batch_preflight_r(bsc, pts_va, n_pts * 8, 1, 0);
  if (prc < 0) return prc;

  int32_t vx[64], vy[64], bbox[4] = {0, 0, -1, -1};
  prc = poly_load_vertices_i32(pts_va, n_pts, vx, vy, bounds_w, bounds_h, bbox);
  if (prc < 0) return prc;
  const int32_t min_x = bbox[0], min_y = bbox[1], max_x = bbox[2], max_y = bbox[3];
  if (min_x > max_x || min_y > max_y) return 0;

  const uint64_t bb_va = dst_va + (uint64_t)((int64_t)min_y * (int64_t)d_stride + (int64_t)min_x * 4);
  prc = batch_preflight_w(bsc, bb_va, (max_x - min_x + 1) * 4, (max_y - min_y + 1), d_stride);
  if (prc < 0) return prc;

  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, bb_va, (max_x - min_x + 1) * 4, (max_y - min_y + 1), d_stride, bsc);

  int32_t xs[64], ds[64];
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t y = min_y; y <= max_y; ++y) {
    const uint64_t row_va = dst_va + (uint64_t)((int64_t)y * (int64_t)d_stride);
    if (fill_mode == 0) {
      const int32_t nx = poly_scan_intersections(vx, vy, n_pts, y, xs);
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t p = 0; p + 1 < nx; p += 2) {
        int32_t lx = xs[p];
        int32_t rx = xs[p + 1] - 1;
        if (lx < min_x) lx = min_x;
        if (rx > max_x) rx = max_x;
        if (lx <= rx) {
          const uint64_t dva = row_va + (uint64_t)((int64_t)lx * 4);
          const int32_t rc = fill_rect_sc(&d_sc, dva, rx - lx + 1, 1, d_stride, color);
          if (rc != 0) return rc;
        }
      }
    } else {
      const int32_t nx = poly_scan_intersections_winding(vx, vy, n_pts, y, xs, ds);
      int32_t wind = 0;
      #pragma clang loop vectorize(disable) unroll(disable)
      for (int32_t p = 0; p + 1 < nx; ++p) {
        wind += ds[p];
        if (wind != 0) {
          int32_t lx = xs[p];
          int32_t rx = xs[p + 1] - 1;
          if (lx < min_x) lx = min_x;
          if (rx > max_x) rx = max_x;
          if (lx <= rx) {
            const uint64_t dva = row_va + (uint64_t)((int64_t)lx * 4);
            const int32_t rc = fill_rect_sc(&d_sc, dva, rx - lx + 1, 1, d_stride, color);
            if (rc != 0) return rc;
          }
        }
      }
    }
  }
  return 0;
}

/* Clipped Bresenham line rasterizer over a hoisted gva_span_cache_t (used by poly_bezier_stroke_32_bsc). */
__attribute__((noinline))
static int32_t line_bresenham_sc(
    gva_span_cache_t *d_sc, uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    int32_t x0, int32_t y0, int32_t x1, int32_t y1,
    uint32_t color) {
  const volatile int32_t dx = (x1 >= x0) ? (x1 - x0) : (x0 - x1);
  const volatile int32_t dy = (y1 >= y0) ? (y1 - y0) : (y0 - y1);
  const volatile int32_t sx = (x0 < x1) ? 1 : -1;
  const volatile int32_t sy = (y0 < y1) ? 1 : -1;
  volatile int32_t cx = x0, cy = y0, err = dx - dy;
  #pragma clang loop vectorize(disable) interleave(disable) unroll(disable)
  for (;;) {
    const int32_t px = cx, py = cy;
    if (px >= 0 && px < bounds_w && py >= 0 && py < bounds_h) {
      const uint64_t pva = dst_va + (uint64_t)((int64_t)py * (int64_t)d_stride + (int64_t)px * 4);
      uint64_t off = 0;
      const int32_t got = gva_sc_write(d_sc, pva, 4, &off);
      if (got < 4) return got < 0 ? got : 1;
      back_store_u32(off, color);
    }
    if (px == x1 && py == y1) break;
    const int32_t e2 = err * 2;
    if (e2 > -dy) { err = err - dy; cx = px + sx; }
    if (e2 < dx)  { err = err + dx; cy = py + sy; }
  }
  return 0;
}

__attribute__((noinline))
static int32_t poly_bezier_stroke_32_bsc(
    uint64_t dst_va, int32_t d_stride,
    int32_t bounds_w, int32_t bounds_h,
    uint32_t color, const uint8_t buf[128],
    gva_batch_span_cache_t *bsc) {
  if (bounds_w < 0 || bounds_h < 0 || (d_stride & 3) != 0) return 2;
  if (bounds_w == 0 || bounds_h == 0) return 0;
  const volatile int32_t x0 = (int32_t)dibdrv_rd_u32(buf + 0x58);
  const volatile int32_t y0 = (int32_t)dibdrv_rd_u32(buf + 0x5c);
  const volatile int32_t x1 = (int32_t)dibdrv_rd_u32(buf + 0x60);
  const volatile int32_t y1 = (int32_t)dibdrv_rd_u32(buf + 0x64);
  const volatile int32_t x2 = (int32_t)dibdrv_rd_u32(buf + 0x68);
  const volatile int32_t y2 = (int32_t)dibdrv_rd_u32(buf + 0x6c);
  const volatile int32_t x3 = (int32_t)dibdrv_rd_u32(buf + 0x70);
  const volatile int32_t y3 = (int32_t)dibdrv_rd_u32(buf + 0x74);

  int32_t px[33], py[33], bbox[4] = {0, 0, -1, -1};
  bezier_eval_32_i64(x0, y0, x1, y1, x2, y2, x3, y3, bounds_w, bounds_h, px, py, bbox);
  const int32_t min_x = bbox[0], min_y = bbox[1], max_x = bbox[2], max_y = bbox[3];
  if (min_x > max_x || min_y > max_y) return 0;

  const uint64_t bb_va = dst_va + (uint64_t)((int64_t)min_y * (int64_t)d_stride + (int64_t)min_x * 4);
  const int32_t prc = batch_preflight_w(bsc, bb_va, (max_x - min_x + 1) * 4, (max_y - min_y + 1), d_stride);
  if (prc < 0) return prc;

  gva_span_cache_t d_sc;
  gva_sc_init_bsc(&d_sc, bb_va, (max_x - min_x + 1) * 4, (max_y - min_y + 1), d_stride, bsc);
  #pragma clang loop vectorize(disable) unroll(disable)
  for (int32_t i = 0; i < 32; ++i) {
    const int32_t rc = line_bresenham_sc(&d_sc, dst_va, d_stride, bounds_w, bounds_h, px[i], py[i], px[i + 1], py[i + 1], color);
    if (rc != 0) return rc;
  }
  return 0;
}

__attribute__((noinline))
static int32_t dibdrv_dispatch_one_v2(const uint8_t buf[128], gva_batch_span_cache_t *bsc) {
  const uint32_t magic = dibdrv_rd_u32(buf + 0x00);
  const uint32_t ver   = dibdrv_rd_u32(buf + 0x04);
  if (magic != KWFEX_DIBDRV_DESC_V2_MAGIC || ver != KWFEX_DIBDRV_DESC_V2_VERSION) return KWFEX_Z3E_RC_EINVAL;
  const uint32_t op    = dibdrv_rd_u32(buf + 0x08);
  const uint64_t dst   = dibdrv_rd_u64(buf + 0x10);
  const uint64_t src   = dibdrv_rd_u64(buf + 0x18);
  const uint64_t mask  = dibdrv_rd_u64(buf + 0x20);
  const uint64_t rects = dibdrv_rd_u64(buf + 0x28);
  const int32_t  d_str = (int32_t)dibdrv_rd_u32(buf + 0x30);
  const int32_t  s_str = (int32_t)dibdrv_rd_u32(buf + 0x34);
  const int32_t  m_str = (int32_t)dibdrv_rd_u32(buf + 0x38);
  const int32_t  w     = (int32_t)dibdrv_rd_u32(buf + 0x3c);
  const int32_t  h     = (int32_t)dibdrv_rd_u32(buf + 0x40);
  const int32_t  sw    = (int32_t)dibdrv_rd_u32(buf + 0x44);
  const int32_t  sh    = (int32_t)dibdrv_rd_u32(buf + 0x48);
  const uint32_t rcnt  = dibdrv_rd_u32(buf + 0x4c);
  const uint32_t ca    = dibdrv_rd_u32(buf + 0x50);
  const uint32_t res0  = dibdrv_rd_u32(buf + 0x54);
  const int32_t  a0    = (int32_t)dibdrv_rd_u32(buf + 0x58);
  const int32_t  a1    = (int32_t)dibdrv_rd_u32(buf + 0x5c);
  const int32_t  a2    = (int32_t)dibdrv_rd_u32(buf + 0x60);
  const int32_t  a3    = (int32_t)dibdrv_rd_u32(buf + 0x64);
  const int32_t  a4    = (int32_t)dibdrv_rd_u32(buf + 0x68);
  const int32_t  a5    = (int32_t)dibdrv_rd_u32(buf + 0x6c);
  const int32_t  a6    = (int32_t)dibdrv_rd_u32(buf + 0x70);
  const uint64_t auxva = dibdrv_rd_u64(buf + 0x78);

  switch (op) {
    case KWFEX_DIBDRV_OP_BLEND_8888: {
      if (w <= 0 || h <= 0 || (int64_t)w > (INT32_MAX / 4) || (d_str & 3) != 0) return 2;
      const int32_t rb = w * 4;
      int32_t prc = batch_preflight_w(bsc, dst, rb, h, d_str);
      if (prc < 0) return prc;
      prc = batch_preflight_r(bsc, src, rb, h, d_str);
      if (prc < 0) return prc;
      return blend_8888_v128_nopf_bsc(dst, src, w, h, d_str, d_str, (uint8_t)ca, (uint8_t)a0, (uint32_t)a1, bsc);
    }
    case KWFEX_DIBDRV_OP_BLEND_32:
      return kwfex_z3e_blend_32(dst, src, w, h, d_str, s_str, a1, a2, a3, a4, a5, a6, (uint8_t)ca, (uint8_t)a0);
    case KWFEX_DIBDRV_OP_SOLID_RECTS_32:
      return solid_rects_32_bsc(dst, d_str, rects, (int32_t)rcnt, res0, ca, bsc);
    case KWFEX_DIBDRV_OP_COPY_RECT_32:
      return kwfex_z3e_copy_rect_32(dst, src, w, h, d_str, s_str);
    case KWFEX_DIBDRV_OP_COPY_RECT_32_MEMMOVE:
      return copy_rect_32_memmove_bsc(dst, src, w, h, d_str, s_str, bsc);
    case KWFEX_DIBDRV_OP_ROP_XOR_32:
      return rop3_blit_32_bsc(dst, d_str, src, s_str, w, h, 0u, 0x66u, bsc);
    case KWFEX_DIBDRV_OP_STRETCH_BLIT_32:
      return stretch_blit_32_bsc(dst, d_str, src, s_str, w, h, sw, sh, bsc);
    case KWFEX_DIBDRV_OP_GRADIENT_FILL_H:
      return gradient_rect_32_bsc(dst, d_str, w, h, ca, (uint32_t)a0, 0, bsc);
    case KWFEX_DIBDRV_OP_GRADIENT_FILL_V:
      return gradient_rect_32_bsc(dst, d_str, w, h, ca, (uint32_t)a0, 1, bsc);
    case KWFEX_DIBDRV_OP_TEXT_AA_8_TO_32:
      return draw_gray_glyph_8888_v128_bsc(dst, src, w, h, d_str, s_str, ca, bsc);
    case KWFEX_DIBDRV_OP_TEXT_LCD_SUBPIXEL_32:
      return text_lcd_subpixel_32_bsc(dst, d_str, src, s_str, w, h, ca, a0, bsc);
    case KWFEX_DIBDRV_OP_ROUNDRECT_FILL_32:
      return roundrect_fill_32_bsc(dst, d_str, w, h, a0, a1, ca, bsc);
    case KWFEX_DIBDRV_OP_LINE_BRESENHAM_32: {
      if (w >= 0 && h >= 0 && (d_str & 3) == 0 && w > 0 && h > 0 && a1 == a3) {
        const int64_t max_x = (int64_t)w - 1, max_y = (int64_t)h - 1;
        if (a1 < 0 || a1 > max_y) return 0;
        int64_t lx = a0 < a2 ? (int64_t)a0 : (int64_t)a2;
        int64_t rx = a0 > a2 ? (int64_t)a0 : (int64_t)a2;
        if (lx < 0) lx = 0;
        if (rx > max_x) rx = max_x;
        if (lx > rx) return 0;
        const int32_t len = (int32_t)(rx - lx + 1);
        const uint64_t dva = dst + (uint64_t)((int64_t)a1 * (int64_t)d_str + lx * 4);
        const int32_t prc = batch_preflight_w(bsc, dva, len * 4, 1, d_str);
        if (prc < 0) return prc;
        gva_span_cache_t lsc;
        gva_sc_init_bsc(&lsc, dva, len * 4, 1, d_str, bsc);
        return fill_rect_sc(&lsc, dva, len, 1, d_str, ca);
      }
      return kwfex_z3e_line_bresenham_32(dst, d_str, w, h, a0, a1, a2, a3, ca);
    }
    case KWFEX_DIBDRV_OP_ELLIPSE_FILL_32:
      return ellipse_fill_32_bsc(dst, d_str, w, h, ca, bsc);
    case KWFEX_DIBDRV_OP_BLEND_565_TO_8888_32:
      return blend_565_to_32_bsc(dst, d_str, src, s_str, w, h, ca, bsc);
    case KWFEX_DIBDRV_OP_BLIT_24_TO_32_STR:
      return blit_24bpp_to_32_stretch_bsc(dst, d_str, src, s_str, w, h, sw, sh, bsc);
    case KWFEX_DIBDRV_OP_MASK_BLT_2SRC_32:
      return mask_blt_2src_32_bsc(dst, d_str, src, s_str, auxva, a0, mask, m_str, w, h, bsc);
    case KWFEX_DIBDRV_OP_BLIT_BILINEAR_AFFINE:
      return kwfex_z3e_blit_bilinear_affine_32(dst, d_str, src, s_str, w, h, sw, sh, a0, a1, a2, a3, a4, a5, a6);
    case KWFEX_DIBDRV_OP_EXT_HATCH_BRUSH_32: {
      const uint64_t pat = (uint64_t)(uint32_t)a0 | ((uint64_t)(uint32_t)a1 << 32);
      return hatch_brush_tile_32_bsc(dst, d_str, w, h, pat, ca, (uint32_t)a2, a3, a4, a5, bsc);
    }
    case KWFEX_DIBDRV_OP_EXT_TRIANGLE_FILL_32:
      return triangle_fill_flat_32_bsc(dst, d_str, w, h, a0, a1, a2, a3, a4, a5, ca, bsc);
    case KWFEX_DIBDRV_OP_EXT_BOX_BLUR_3X3_32:
      return box_blur_3x3_32_bsc(dst, d_str, src, s_str, w, h, bsc);
    case KWFEX_DIBDRV_OP_EXT_BLEND_ADDITIVE:
      return blend_additive_32_bsc(dst, d_str, src, s_str, w, h, ca, bsc);
    case KWFEX_DIBDRV_OP_EXT_BLEND_MULTIPLY:
      return blend_multiply_32_bsc(dst, d_str, src, s_str, w, h, bsc);
    case KWFEX_DIBDRV_OP_EXT_DRAW_BEVEL_32:
      return draw_bevel_frame_32_bsc(dst, d_str, w, h, a0, (uint32_t)a1, (uint32_t)a2, bsc);
    case KWFEX_DIBDRV_OP_EXT_BLEND_555:
      return kwfex_z3e_blend_555(dst, src, w, h, d_str, s_str, (uint8_t)ca, (uint8_t)a0);
    case KWFEX_DIBDRV_OP_EXT_BLEND_565:
      return kwfex_z3e_blend_565(dst, src, w, h, d_str, s_str, a1, a2, a3, (uint8_t)ca, (uint8_t)a0);
    case KWFEX_DIBDRV_OP_EXT_TRANSPARENT_STR:
      return transparent_stretch_32_bsc(dst, d_str, src, s_str, w, h, sw, sh, ca, bsc);
    case KWFEX_DIBDRV_OP_EXT_GRADIENT_TRI:
      return gradient_fill_triangle_32_bsc(dst, d_str, w, h, a0, a1, a2, a3, a4, a5, ca, res0, (uint32_t)a6, bsc);
    case KWFEX_DIBDRV_OP_EXT_BLEND_STR_565:
      return blend_stretch_565_32_bsc(dst, d_str, src, s_str, w, h, sw, sh, ca, bsc);
    case KWFEX_DIBDRV_OP_EXT_PLG_BLT_32:
      return plg_blt_32_bsc(dst, d_str, src, s_str, w, h, sw, sh, buf);
    case KWFEX_DIBDRV_OP_EXT_BLEND_24:
      return blend_24_v128_bsc(dst, src, w, h, d_str, s_str, (uint8_t)ca, (uint8_t)a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_POLYGON_32:
      return polygon_fill_32_bsc(dst, d_str, w, h, src, (int32_t)rcnt, ca, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_POLYBEZIER_32:
      return poly_bezier_stroke_32_bsc(dst, d_str, w, h, ca, buf, bsc);
    case KWFEX_DIBDRV_OP_EXT_AA_GLYPH_GRAY8:
      return draw_gray_glyph_8888_v128_bsc(dst, src, w, h, d_str, s_str, ca, bsc);
    case KWFEX_DIBDRV_OP_EXT_CLEARTYPE_RGB:
      return text_lcd_subpixel_32_bsc(dst, d_str, src, s_str, w, h, ca, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_STRETCH_24_TO_32:
      return blit_24bpp_to_32_stretch_bsc(dst, d_str, src, s_str, w, h, sw, sh, bsc);
    case KWFEX_DIBDRV_OP_EXT_ELLIPSE_ARC_32:
      return ellipse_arc_fill_32_bsc(dst, d_str, w, h, ca, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_ROUND_RECT_32:
      return round_rect_32_bsc(dst, d_str, w, h, a0, a1, ca, a2, a3, bsc);
    case KWFEX_DIBDRV_OP_EXT_BLEND_565_TO_32:
      return blend_565_to_32_bsc(dst, d_str, src, s_str, w, h, ca, bsc);
    case KWFEX_DIBDRV_OP_EXT_INVERT_ROP_RECTS_32:
      return invert_rop_rects_32_bsc(dst, d_str, rects, (int32_t)rcnt, ca, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_YUY2_TO_BGRA32:
      return yuy2_to_bgra32_bsc(dst, d_str, src, s_str, w, h, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_NV12_TO_BGRA32:
      return nv12_to_bgra32_bsc(dst, d_str, src, s_str, mask, m_str, w, h, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_BILINEAR_STR_32:
      return bilinear_stretch_32_bsc(dst, d_str, src, s_str, w, h, sw, sh, bsc);
    case KWFEX_DIBDRV_OP_EXT_CONVERT_PAL8_TO_32:
      return convert_pal8_to_32_bsc(dst, d_str, src, s_str, mask, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_PREMUL_UNPREMUL_32:
      if (a0 == 0) return premul_alpha_32_bsc(dst, d_str, src, s_str, w, h, bsc);
      if (a0 == 1) return unpremul_alpha_32_bsc(dst, d_str, src, s_str, w, h, bsc);
      return KWFEX_Z3E_RC_EINVAL;
    case KWFEX_DIBDRV_OP_EXT_CONVERT_PAL4_TO_32:
      return convert_pal4_to_32_bsc(dst, d_str, src, s_str, mask, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_SWIZZLE_RGBA_32:
      return swizzle_rgba_32_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_CONVERT_MONO1_TO_32:
      return convert_mono1_to_32_bsc(dst, src, w, h, d_str, s_str, ca, res0, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_BOX_BLUR_32:
      if (a0 == 1) return box_blur_3x3_32_bsc(dst, d_str, src, s_str, w, h, bsc);
      if (a0 == 2) return box_blur_5x5_32_bsc(dst, d_str, src, s_str, w, h, bsc);
      return KWFEX_Z3E_RC_EINVAL;
    case KWFEX_DIBDRV_OP_EXT_CONVOLVE_3X3_32:
      return convolve_3x3_sharpen_edge_32_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_COLOR_KEY_ALPHA_32:
      return color_key_alpha_blend_32_bsc(dst, d_str, src, s_str, w, h, ca, res0, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_LUT_GAMMA_32:
      return lut_gamma_curves_32_bsc(dst, d_str, src, s_str, mask, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_RADIAL_GRAD_32:
      return radial_gradient_32_bsc(dst, d_str, w, h, ca, res0, a0, a1, a2, bsc);
    case KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_555:
      return convert_32_to_16_555_bsc(dst, d_str, src, s_str, w, h, bsc);
    case KWFEX_DIBDRV_OP_EXT_PORTER_DUFF_32:
      return porter_duff_modes_32_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_24_BGR:
      return convert_32_to_24_bgr_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_MASK_BLT_32:
      return mask_blt_32_bsc(dst, d_str, src, s_str, mask, m_str, w, h, ca, a0, a1, a2, bsc);
    case KWFEX_DIBDRV_OP_EXT_PLG_AFFINE_32:
      return plg_blt_affine_32_bsc(dst, d_str, src, s_str, w, h, sw, sh, ca, a0, a1, a2, a3, a4, a5, a6, bsc);
    case KWFEX_DIBDRV_OP_EXT_I420_TO_BGRA32:
      return i420_bt709_to_bgra32_bsc(dst, d_str, src, s_str, mask, auxva, m_str, w, h, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_565:
      return convert_32_to_16_565_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_COLOR_MATRIX_32:
      return color_matrix_4x4_32_bsc(dst, d_str, src, s_str, mask, w, h, bsc);
    case KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_8_GRAY:
      return convert_32_to_8_gray_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_GRADIENT_QUAD_32:
      return gradient_bilinear_quad_32_bsc(dst, d_str, w, h, ca, res0, (uint32_t)a0, (uint32_t)a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_STRETCH_565_TO_32:
      return stretch_16_565_to_32_bsc(dst, d_str, src, s_str, w, h, sw, sh, a0, (uint32_t)a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_SHADOW_BLUR_32:
      return shadow_blur_alpha_32_bsc(dst, d_str, src, s_str, w, h, ca, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_STRETCH_555_TO_32:
      return stretch_16_555_to_32_bsc(dst, d_str, src, s_str, w, h, sw, sh, a0, (uint32_t)a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_BICUBIC_STR_32:
      return bicubic_stretch_32_bsc(dst, d_str, src, s_str, w, h, sw, sh, bsc);
    case KWFEX_DIBDRV_OP_EXT_UNSHARP_MASK_32:
      return unsharp_mask_32_bsc(dst, d_str, src, s_str, w, h, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_1_MONO:
      return convert_32_to_1_mono_bsc(dst, d_str, src, s_str, w, h, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_8_PAL:
      return convert_32_to_8_pal_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_MORPH_ERODE_DILATE_32:
      return morph_erode_dilate_32_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_CHROMA_KEY_32:
      return chroma_key_blend_32_bsc(dst, d_str, src, s_str, w, h, ca, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_BGRA32_TO_NV12:
      return convert_bgra32_to_nv12_bsc(dst, d_str, mask, m_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_BGRA32_TO_I420:
      return convert_bgra32_to_i420_bsc(dst, d_str, mask, auxva, m_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_BLEND_MODES_D2D_32:
      return blend_modes_d2d_32_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_BGRA32_TO_YUY2:
      return convert_bgra32_to_yuy2_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_GAUSSIAN_5X5_32:
      return gaussian_5x5_32_bsc(dst, d_str, src, s_str, w, h, bsc);
    case KWFEX_DIBDRV_OP_EXT_SOBEL_EDGE_32:
      return sobel_edge_32_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_CONVERT_32_TO_4_PAL16:
      return convert_32_to_4_pal16_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_AUTO_CONTRAST_32:
      return auto_contrast_stretch_32_bsc(dst, d_str, src, s_str, w, h, bsc);
    case KWFEX_DIBDRV_OP_EXT_OPACITY_MASK_32:
      return opacity_mask_blt_32_bsc(dst, d_str, src, s_str, mask, m_str, w, h, bsc);
    case KWFEX_DIBDRV_OP_EXT_BCS_ADJUST_32:
      return bcs_adjust_32_bsc(dst, d_str, src, s_str, w, h, a0, a1, a2, bsc);
    case KWFEX_DIBDRV_OP_EXT_TILE_BRUSH_32:
      return tile_brush_blt_32_bsc(dst, d_str, src, s_str, w, h, sw, sh, a0, a1, a2, bsc);
    case KWFEX_DIBDRV_OP_EXT_VIGNETTE_32:
      return vignette_radial_32_bsc(dst, d_str, src, s_str, w, h, ca, a0, a1, a2, a3, a4, a5, bsc);
    case KWFEX_DIBDRV_OP_EXT_RGB_CURVES_3LUT_32:
      return rgb_curves_3lut_32_bsc(dst, d_str, src, s_str, auxva, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_MOTION_BLUR_H_32:
      return motion_blur_horiz_32_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_CHECKER_BACKDROP_32:
      return checker_backdrop_over_32_bsc(dst, d_str, src, s_str, w, h, ca, res0, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_MOTION_BLUR_V_32:
      return motion_blur_vert_32_bsc(dst, d_str, src, s_str, w, h, a0, bsc);
    case KWFEX_DIBDRV_OP_EXT_LINEAR_GRAD_ANGLE_32:
      return linear_gradient_angle_32_bsc(dst, d_str, w, h, ca, res0, a0, a1, a2, bsc);
    case KWFEX_DIBDRV_OP_EXT_EMBOSS_RELIEF_32:
      return emboss_relief_32_bsc(dst, d_str, src, s_str, w, h, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_POSTERIZE_THRESH_32:
      return posterize_threshold_32_bsc(dst, d_str, src, s_str, w, h, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_MEDIAN_3X3_32:
      return median_3x3_32_bsc(dst, d_str, src, s_str, w, h, bsc);
    case KWFEX_DIBDRV_OP_EXT_CHANNEL_SWIZZLE_32:
      return channel_swizzle_mask_32_bsc(dst, d_str, src, s_str, w, h, a0, a1, a2, a3, (uint32_t)a4, bsc);
    case KWFEX_DIBDRV_OP_EXT_DITHER4X4_32_TO_555:
      return dither4x4_32_to_555_bsc(dst, d_str, src, s_str, w, h, bsc);
    case KWFEX_DIBDRV_OP_EXT_DISPLACEMENT_MAP_32:
      return displacement_map_32_bsc(dst, d_str, src, s_str, auxva, m_str, w, h, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_PIXELATE_MOSAIC_32:
      return pixelate_mosaic_32_bsc(dst, d_str, src, s_str, w, h, a0, a1, bsc);
    case KWFEX_DIBDRV_OP_EXT_ALPHA_OUTLINE_32:
      return alpha_outline_32_bsc(dst, d_str, src, s_str, w, h, ca, bsc);
    default:
      return KWFEX_Z3E_RC_REJECT_FALLBK;
  }
}

/* Wasm-internal command-stream batch dispatcher (101st export):
 * Reads `count` 128-byte kwfex_dibdrv_desc_v2_t descriptors via local gva_span_cache_t
 * and executes all 18 Wine dibdrv hooks (+ 9 HUD composition extensions) inside ONE call,
 * sharing a pure stack-local gva_batch_span_cache_t (ZERO mutable globals!).
 * On fault/reject at descriptor i: stops BEFORE mutating faulting target, writes i to
 * out_done_va (if non-zero), and returns exact fault code (-1/-5/-6/1/2). */
__attribute__((visibility("default")))
int32_t kwfex_z3e_dibdrv_dispatch_batch_v2(
    uint64_t descs_va, uint32_t count, uint64_t out_done_va) {
  if (count > 16777215u) return KWFEX_Z3E_RC_EINVAL;
  uint64_t done_back_off = 0u;
  int32_t done_fast = 0;
  if (out_done_va != 0u) {
    const int32_t oprc = gva_preflight_write_span(out_done_va, 4u);
    if (oprc < 0) return oprc;
    if (gva_ps_write_span(out_done_va, 4, &done_back_off) >= 4) done_fast = 1;
  }
  if (count == 0u) {
    if (done_fast) { back_store_u32(done_back_off, 0u); return 0; }
    return dibdrv_write_done_u32(out_done_va, 0u);
  }
  const uint64_t total_bytes = (uint64_t)count * UINT64_C(128);
  const int32_t prc = gva_preflight_read_span(descs_va, total_bytes);
  if (prc < 0) return prc;

  gva_batch_span_cache_t bsc;
  gva_bsc_init(&bsc);

  gva_span_cache_t desc_sc;
  desc_sc.base_va = 0u;
  desc_sc.end_va = 0u;
  desc_sc.back_off = 0u;
  desc_sc.min_va = descs_va;
  desc_sc.max_end = descs_va + total_bytes;
  desc_sc.rev = 0;
  desc_sc.contig_ok = 1;
  desc_sc.bsc = &bsc;

  _Alignas(16) uint8_t buf[128];
  #pragma clang loop vectorize(disable) unroll(disable)
  for (uint32_t i = 0u; i < count; ++i) {
    const int32_t rrc = dibdrv_read_desc_v2(&desc_sc, descs_va + (uint64_t)i * UINT64_C(128), buf);
    if (rrc != 0) {
      if (done_fast) { back_store_u32(done_back_off, i); return rrc; }
      const int32_t wrc = dibdrv_write_done_u32(out_done_va, i);
      return (wrc < 0) ? wrc : rrc;
    }
    const int32_t rc = dibdrv_dispatch_one_v2(buf, &bsc);
    if (rc != 0) {
      if (done_fast) { back_store_u32(done_back_off, i); return rc; }
      const int32_t wrc = dibdrv_write_done_u32(out_done_va, i);
      return (wrc < 0) ? wrc : rc;
    }
  }
  if (done_fast) { back_store_u32(done_back_off, count); return 0; }
  return dibdrv_write_done_u32(out_done_va, count);
}

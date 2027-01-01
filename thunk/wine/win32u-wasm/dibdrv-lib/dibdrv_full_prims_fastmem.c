/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Zero-copy Linux-MM FastMem bridge for Wine 11.0 `dibdrv` `primitive_funcs`
 * (eliminating `static uint8_t g_fp_src[] / g_fp_dst[]` private staging copies!).
 *
 * PROVENANCE (`M1-PROVENANCE-0101-1347`):
 *   - Multi-memory C2 (`dibdrv_full_prims_zc_{up64,up32}.wasm`) links `dibdrv_zc.o`
 *     alone (`arithmetic_provenance = h3_mem1_bridge_arithmetic`): `zc_solid_*`,
 *     `zc_copy_*`, and `zc_blend_8888_px` are H3 bridge `mem1` pixel arithmetic,
 *     NOT compiled upstream Wine `primitives.c` `funcs_8888.*`.
 *   - `zc_blend_{32,555,565}` invoke verbatim extracted `blend_rgb` / `get_field`
 *     / `rgb_to_pixel_masks` helpers (`wine_dib_blend_subset.inc`).
 *   - Compiled unmodified upstream Wine `primitives.c` -> `mem1` zero-copy awaits
 *     C1 LLVM auto-FastMem lowering (or single-memory mode below).
 *
 * Strictly honest architectural split:
 *   1. Multi-memory C2 (`mem0` private, `mem1` = `kwfex_guestva_backing.mem`):
 *      `kwfex_dib_zc_solid_8888` and `kwfex_dib_zc_copy_8888` validate GuestVA
 *      spans via exact Z3 `preflight_{read,write}_span` + `page_slice_*_span`
 *      (COW_RO=-5, code_flag=-6, unmapped=-1, overlap=-7/1, ZERO dummy writes)
 *      and operate directly on `mem1` backing offsets via `kwfex_backing_raw`.
 *   2. Single-memory mode (compiled separately with `-DKWFEX_SINGLE_MEM_DIRECT=1`
 *      where `mem0` IS the validated GuestVA backing arena above `__heap_base`):
 *      casts validated contiguous GuestVA spans directly to `uint8_t *` and
 *      invokes UNMODIFIED upstream `funcs_8888.{solid_rects,copy_rect,blend_rects}`
 *      in-place with ZERO staging copy!
 *
 * NOTE: Unmodified `primitives.c` dereferences `mem0`, so multi-memory zero-copy
 * execution of unmodified `primitives.c` itself requires either single-memory
 * mode or C1/Z3 LLVM GuestVA lowering of `primitives.c` loads/stores to `mem1`.
 */
#include <stddef.h>
#include <stdint.h>
#include "kwfex_dibdrv_prim_contract_v1.h"

#ifdef KWFEX_SINGLE_MEM_DIRECT
#  include "ntgdi_private.h"
#  include "dibdrv.h"
#else
typedef uint8_t  BYTE;
typedef uint16_t WORD;
typedef uint32_t DWORD;
typedef struct { BYTE rgbBlue, rgbGreen, rgbRed, rgbReserved; } RGBQUAD;
typedef struct { int32_t left, top, right, bottom; } RECT;
typedef struct { int32_t x, y; } POINT;
typedef struct { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; } BLENDFUNCTION;
typedef struct { void *ptr; } kwfex_zc_bits;
typedef struct {
  kwfex_zc_bits bits; RECT rect; int32_t stride; uint32_t compression;
  int red_shift, green_shift, blue_shift, red_len, green_len, blue_len;
} dib_info;
#  define BI_RGB       UINT32_C(0)
#  define BI_BITFIELDS UINT32_C(3)
#  define AC_SRC_ALPHA UINT8_C(1)
#  pragma clang diagnostic push
#  pragma clang diagnostic ignored "-Wunused-function"
#  include "wine_dib_blend_subset.inc"
#  pragma clang diagnostic pop
#endif

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t gva_preflight_read_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t gva_preflight_write_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
extern int32_t gva_ps_write_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
extern int32_t gva_ps_read_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u32")))
extern uint32_t back_load_u32(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u32")))
extern void back_store_u32(uint64_t off, uint32_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("copy")))
extern void back_copy_b2b(uint64_t dst_off, uint64_t src_off, int32_t len);

__attribute__((import_module("kwfex_backing_raw"), import_name("fill_u32")))
extern void back_fill_u32(uint64_t dst_off, int32_t val, int32_t count_u32);

static int32_t zc_rect_bounds(
    uint64_t va0, int32_t stride, int32_t row_bytes, int32_t h,
    uint64_t *out_min, uint64_t *out_span) {
  if (h <= 0 || row_bytes <= 0) return 0;
  const int64_t s64 = (int64_t)stride;
  const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
  if (abs_s < (int64_t)row_bytes) return 0;
  const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
  const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
  if (span < (uint64_t)(uint32_t)row_bytes) return 0;
  if (s64 >= 0) {
    if (va0 + span < va0) return 0;
    *out_min = va0;
  } else {
    if (va0 < off_total) return 0;
    if ((va0 - off_total) + span < (va0 - off_total)) return 0;
    *out_min = va0 - off_total;
  }
  *out_span = span;
  return 1;
}

static int32_t zc_ranges_overlap(
    uint64_t d_min, uint64_t d_span, uint64_t s_min, uint64_t s_span) {
  const uint64_t d_end = d_min + d_span;
  const uint64_t s_end = s_min + s_span;
  return (d_min < s_end && s_min < d_end) ? 1 : 0;
}

/* Zero-copy mem1 solid fill (no g_fp_dst staging copy, atomic preflight, supports +/- stride). */
__attribute__((visibility("default")))
int32_t kwfex_dib_zc_solid_8888(
    uint64_t dst_va_row0, int32_t w, int32_t h, int32_t d_stride,
    uint32_t and_mask, uint32_t xor_mask) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0) return 2;
  const int64_t rb64 = (int64_t)w * 4;
  if (rb64 > INT32_MAX) return 2;
  const int32_t rb = (int32_t)rb64;
  uint64_t d_min = 0u, d_span = 0u;
  if (!zc_rect_bounds(dst_va_row0, d_stride, rb, h, &d_min, &d_span)) return -3;
  const int32_t prc = gva_preflight_write_span(d_min, d_span);
  if (prc < 0) return prc;

  const int32_t is_fill = (and_mask == 0u);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t rem = rb;
    while (rem > 0) {
      uint64_t off = 0u;
      const int32_t n = gva_ps_write_span(va, rem, &off);
      if (n < 4) return (n < 0) ? n : 1;
      const int32_t chunk = n & ~3;
      if (is_fill) {
        back_fill_u32(off, (int32_t)xor_mask, chunk >> 2);
      } else {
        for (int32_t i = 0; i < chunk; i += 4) {
          const uint64_t a = off + (uint64_t)i;
          back_store_u32(a, (back_load_u32(a) & and_mask) ^ xor_mask);
        }
      }
      va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static int32_t zc_copy_directional(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t src_va_row0, int32_t s_stride,
    int32_t rb, int32_t h, int32_t bpp, int32_t va_overlap) {
  if (va_overlap && dst_va_row0 == src_va_row0 && d_stride == s_stride) return 0;
  const int32_t rev_y = (va_overlap && ((d_stride > 0) ? (dst_va_row0 > src_va_row0) : (dst_va_row0 < src_va_row0)));
  for (int32_t yi = 0; yi < h; ++yi) {
    const int32_t y = rev_y ? (h - 1 - yi) : yi;
    const uint64_t d_row = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t s_row = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    const int32_t rev_x = (va_overlap && (d_row > s_row));
    if (!rev_x) {
      uint64_t d_va = d_row, s_va = s_row;
      int32_t rem = rb;
      while (rem > 0) {
        uint64_t d_off = 0u, s_off = 0u;
        const int32_t dn = gva_ps_write_span(d_va, rem, &d_off);
        if (dn < bpp) return (dn < 0) ? dn : 1;
        const int32_t sn = gva_ps_read_span(s_va, rem, &s_off);
        if (sn < bpp) return (sn < 0) ? sn : 1;
        const int32_t chunk = ((dn < sn) ? dn : sn) & ~(bpp - 1);
        if (chunk < bpp) return 1;
        if (!va_overlap && d_off + (uint64_t)(uint32_t)chunk > s_off && s_off + (uint64_t)(uint32_t)chunk > d_off) {
          return 1; /* Cross-VA shared-PFN alias guard. */
        }
        back_copy_b2b(d_off, s_off, chunk);
        d_va += (uint64_t)(uint32_t)chunk;
        s_va += (uint64_t)(uint32_t)chunk;
        rem -= chunk;
      }
    } else {
      int32_t rem = rb;
      while (rem > 0) {
        const int32_t d_in_pg = (int32_t)((d_row + (uint64_t)(uint32_t)(rem - 1)) & UINT64_C(4095)) + 1;
        const int32_t s_in_pg = (int32_t)((s_row + (uint64_t)(uint32_t)(rem - 1)) & UINT64_C(4095)) + 1;
        int32_t want = rem;
        if (d_in_pg < want) want = d_in_pg;
        if (s_in_pg < want) want = s_in_pg;
        want &= ~(bpp - 1);
        if (want < bpp) return 1;
        const uint64_t d_cva = d_row + (uint64_t)(uint32_t)(rem - want);
        const uint64_t s_cva = s_row + (uint64_t)(uint32_t)(rem - want);
        uint64_t d_off = 0u, s_off = 0u;
        const int32_t dn = gva_ps_write_span(d_cva, want, &d_off);
        if (dn < want) return (dn < 0) ? dn : 1;
        const int32_t sn = gva_ps_read_span(s_cva, want, &s_off);
        if (sn < want) return (sn < 0) ? sn : 1;
        back_copy_b2b(d_off, s_off, want);
        rem -= want;
      }
    }
  }
  return 0;
}

/* Zero-copy mem1 copy_rect (disjoint + directional self-overlap; cross-VA alias reject). */
__attribute__((visibility("default")))
int32_t kwfex_dib_zc_copy_8888(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t src_va_row0, int32_t s_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int64_t rb64 = (int64_t)w * 4;
  if (rb64 > INT32_MAX) return 2;
  const int32_t rb = (int32_t)rb64;
  uint64_t d_min = 0u, d_span = 0u, s_min = 0u, s_span = 0u;
  if (!zc_rect_bounds(dst_va_row0, d_stride, rb, h, &d_min, &d_span)) return -3;
  if (!zc_rect_bounds(src_va_row0, s_stride, rb, h, &s_min, &s_span)) return -3;
  int32_t prc = gva_preflight_write_span(d_min, d_span);
  if (prc < 0) return prc;
  prc = gva_preflight_read_span(s_min, s_span);
  if (prc < 0) return prc;
  const int32_t va_ov = zc_ranges_overlap(d_min, d_span, s_min, s_span);
  if (va_ov && (d_stride != s_stride || ((dst_va_row0 ^ src_va_row0) & 3u) != 0u)) return 1;
  return zc_copy_directional(dst_va_row0, d_stride, src_va_row0, s_stride, rb, h, 4, va_ov);
}

__attribute__((visibility("default")))
int32_t kwfex_dib_zc_has_staging_buffers(void) {
  return 0;
}

/* Exact Wine 11.0 rounding & `|` carry recombination (NO const_alpha==255 shortcut!). */
static inline uint32_t zc_div255_round(uint32_t x) {
  const uint32_t t = x + 127u;
  return ((t + 1u) + (t >> 8)) >> 8;
}

static inline uint32_t zc_pack_wine_or(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
  const uint32_t lo = (r0 & 0xffu) | ((r1 & 0xffu) << 8) | ((r2 & 0xffu) << 16) | ((r3 & 0xffu) << 24);
  const uint32_t hi = (r0 >> 8) | ((r1 >> 8) << 8) | ((r2 >> 8) << 16) | ((r3 >> 8) << 24);
  return lo | (hi << 8);
}

static inline uint32_t zc_blend_8888_px(
    uint32_t dpx, uint32_t spx, uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_comp) {
  const uint32_t ca = (uint32_t)const_alpha, ica = 255u - ca;
  const uint32_t d0 = dpx & 0xffu, d1 = (dpx >> 8) & 0xffu, d2 = (dpx >> 16) & 0xffu, d3 = dpx >> 24;
  const uint32_t s0 = spx & 0xffu, s1 = (spx >> 8) & 0xffu, s2 = (spx >> 16) & 0xffu, s3 = spx >> 24;
  if (alpha_fmt & 1u) {
    const uint32_t sc0 = zc_div255_round(s0 * ca), sc1 = zc_div255_round(s1 * ca);
    const uint32_t sc2 = zc_div255_round(s2 * ca), sc3 = zc_div255_round(s3 * ca);
    const uint32_t ia = 255u - sc3;
    return zc_pack_wine_or(
        sc0 + zc_div255_round(d0 * ia), sc1 + zc_div255_round(d1 * ia),
        sc2 + zc_div255_round(d2 * ia), sc3 + zc_div255_round(d3 * ia));
  }
  const uint32_t sa3 = (src_comp == 0u) ? s3 : 255u;
  return zc_div255_round(s0 * ca + d0 * ica)
       | (zc_div255_round(s1 * ca + d1 * ica) << 8)
       | (zc_div255_round(s2 * ca + d2 * ica) << 16)
       | (zc_div255_round(sa3 * ca + d3 * ica) << 24);
}

/* Zero-copy mem1 blend_rects_8888 (M1 3rd vtable slot; fragmented-PFN safe!). */
__attribute__((visibility("default")))
int32_t kwfex_dib_zc_blend_8888(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t src_va_row0, int32_t s_stride,
    int32_t w, int32_t h,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_comp) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int64_t rb64 = (int64_t)w * 4;
  if (rb64 > INT32_MAX) return 2;
  const int32_t rb = (int32_t)rb64;
  uint64_t d_min = 0u, d_span = 0u, s_min = 0u, s_span = 0u;
  if (!zc_rect_bounds(dst_va_row0, d_stride, rb, h, &d_min, &d_span)) return -3;
  if (!zc_rect_bounds(src_va_row0, s_stride, rb, h, &s_min, &s_span)) return -3;
  int32_t prc = gva_preflight_write_span(d_min, d_span);
  if (prc < 0) return prc;
  prc = gva_preflight_read_span(s_min, s_span);
  if (prc < 0) return prc;
  if (zc_ranges_overlap(d_min, d_span, s_min, s_span)) return 1;

  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rb;
    while (rem > 0) {
      uint64_t d_off = 0u, s_off = 0u;
      const int32_t dn = gva_ps_write_span(d_va, rem, &d_off);
      if (dn < 4) return (dn < 0) ? dn : 1;
      const int32_t sn = gva_ps_read_span(s_va, rem, &s_off);
      if (sn < 4) return (sn < 0) ? sn : 1;
      const int32_t chunk = ((dn < sn) ? dn : sn) & ~3;
      if (chunk < 4) return 1;
      if (d_off + (uint64_t)(uint32_t)chunk > s_off && s_off + (uint64_t)(uint32_t)chunk > d_off) return 1;
      for (int32_t i = 0; i < chunk; i += 4) {
        const uint64_t da = d_off + (uint64_t)i, sa = s_off + (uint64_t)i;
        back_store_u32(da, zc_blend_8888_px(back_load_u32(da), back_load_u32(sa), const_alpha, alpha_fmt, src_comp));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline uint32_t zc_read_u32_mem1(uint64_t base_off, uint32_t off) {
  return back_load_u32(base_off + (uint64_t)off);
}

static inline uint64_t zc_read_u64_mem1(uint64_t base_off, uint32_t off) {
  const uint64_t lo = (uint64_t)back_load_u32(base_off + (uint64_t)off);
  const uint64_t hi = (uint64_t)back_load_u32(base_off + (uint64_t)(off + 4u));
  return lo | (hi << 32);
}

static inline uint16_t zc_load_u16_mem1(uint64_t off) {
  const uint64_t a = off & ~UINT64_C(3);
  const uint32_t sh = (uint32_t)((off & UINT64_C(2)) << 3);
  return (uint16_t)((back_load_u32(a) >> sh) & UINT32_C(0xffff));
}

static inline void zc_store_u16_mem1(uint64_t off, uint16_t val) {
  const uint64_t a = off & ~UINT64_C(3);
  const uint32_t sh = (uint32_t)((off & UINT64_C(2)) << 3);
  const uint32_t cur = back_load_u32(a);
  back_store_u32(a, (cur & ~(UINT32_C(0xffff) << sh)) | ((uint32_t)val << sh));
}

/* Zero-copy mem1 16-bpp solid fill / AND-XOR ROP (supports odd width & +/- stride). */
__attribute__((visibility("default")))
int32_t kwfex_dib_zc_solid_16(
    uint64_t dst_va_row0, int32_t w, int32_t h, int32_t d_stride,
    uint32_t and_mask, uint32_t xor_mask) {
  if (w <= 0 || h <= 0 || (dst_va_row0 & 1u) != 0u || (d_stride & 1) != 0) return 2;
  const int64_t rb64 = (int64_t)w * 2;
  if (rb64 > INT32_MAX) return 2;
  const int32_t rb = (int32_t)rb64;
  uint64_t d_min = 0u, d_span = 0u;
  if (!zc_rect_bounds(dst_va_row0, d_stride, rb, h, &d_min, &d_span)) return -3;
  const int32_t prc = gva_preflight_write_span(d_min, d_span);
  if (prc < 0) return prc;

  const uint16_t a16 = (uint16_t)and_mask;
  const uint16_t x16 = (uint16_t)xor_mask;
  const uint32_t pair_x = (uint32_t)x16 | ((uint32_t)x16 << 16);
  const int32_t is_fill = (a16 == 0u);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    int32_t rem = rb;
    while (rem > 0) {
      uint64_t off = 0u;
      const int32_t n = gva_ps_write_span(va, rem, &off);
      if (n < 2) return (n < 0) ? n : 1;
      int32_t chunk = n & ~1;
      int32_t i = 0;
      if (is_fill) {
        if ((off & 2u) != 0u) {
          zc_store_u16_mem1(off, x16);
          i = 2;
        }
        const int32_t words = (chunk - i) >> 2;
        if (words > 0) {
          back_fill_u32(off + (uint64_t)i, (int32_t)pair_x, words);
          i += words << 2;
        }
        if (i < chunk) zc_store_u16_mem1(off + (uint64_t)i, x16);
      } else {
        for (; i < chunk; i += 2) {
          const uint64_t a = off + (uint64_t)i;
          zc_store_u16_mem1(a, (uint16_t)((zc_load_u16_mem1(a) & a16) ^ x16));
        }
      }
      va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* Zero-copy mem1 16-bpp copy_rect (disjoint + directional self-overlap; cross-VA alias reject). */
__attribute__((visibility("default")))
int32_t kwfex_dib_zc_copy_16(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t src_va_row0, int32_t s_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0 || (dst_va_row0 & 1u) != 0u || (src_va_row0 & 1u) != 0u ||
      (d_stride & 1) != 0 || (s_stride & 1) != 0) return 2;
  const int64_t rb64 = (int64_t)w * 2;
  if (rb64 > INT32_MAX) return 2;
  const int32_t rb = (int32_t)rb64;
  uint64_t d_min = 0u, d_span = 0u, s_min = 0u, s_span = 0u;
  if (!zc_rect_bounds(dst_va_row0, d_stride, rb, h, &d_min, &d_span)) return -3;
  if (!zc_rect_bounds(src_va_row0, s_stride, rb, h, &s_min, &s_span)) return -3;
  int32_t prc = gva_preflight_write_span(d_min, d_span);
  if (prc < 0) return prc;
  prc = gva_preflight_read_span(s_min, s_span);
  if (prc < 0) return prc;
  const int32_t va_ov = zc_ranges_overlap(d_min, d_span, s_min, s_span);
  if (va_ov && d_stride != s_stride) return 1;
  return zc_copy_directional(dst_va_row0, d_stride, src_va_row0, s_stride, rb, h, 2, va_ov);
}

#ifndef KWFEX_SINGLE_MEM_DIRECT
/* Zero-copy mem1 blend_rects_32 (verbatim Wine 11.0 blend_rgb + get_field + rgb_to_pixel_masks). */
__attribute__((visibility("default")))
int32_t kwfex_dib_zc_blend_32(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t src_va_row0, int32_t s_stride,
    int32_t w, int32_t h,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  if (r_shift < 0 || r_shift > 31 || g_shift < 0 || g_shift > 31 || b_shift < 0 || b_shift > 31) return 2;
  if (r_len <= 0 || r_len > 8 || g_len <= 0 || g_len > 8 || b_len <= 0 || b_len > 8) return 2;
  const int64_t rb64 = (int64_t)w * 4;
  if (rb64 > INT32_MAX) return 2;
  const int32_t rb = (int32_t)rb64;
  uint64_t d_min = 0u, d_span = 0u, s_min = 0u, s_span = 0u;
  if (!zc_rect_bounds(dst_va_row0, d_stride, rb, h, &d_min, &d_span)) return -3;
  if (!zc_rect_bounds(src_va_row0, s_stride, rb, h, &s_min, &s_span)) return -3;
  int32_t prc = gva_preflight_write_span(d_min, d_span);
  if (prc < 0) return prc;
  prc = gva_preflight_read_span(s_min, s_span);
  if (prc < 0) return prc;
  if (zc_ranges_overlap(d_min, d_span, s_min, s_span)) return 1;

  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  const dib_info dst_meta = { { NULL }, { 0, 0, w, h }, d_stride, BI_BITFIELDS, r_shift, g_shift, b_shift, r_len, g_len, b_len };
  const int is_888 = (r_len == 8 && g_len == 8 && b_len == 8);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rb;
    while (rem > 0) {
      uint64_t d_off = 0u, s_off = 0u;
      const int32_t dn = gva_ps_write_span(d_va, rem, &d_off);
      if (dn < 4) return (dn < 0) ? dn : 1;
      const int32_t sn = gva_ps_read_span(s_va, rem, &s_off);
      if (sn < 4) return (sn < 0) ? sn : 1;
      const int32_t chunk = ((dn < sn) ? dn : sn) & ~3;
      if (chunk < 4) return 1;
      if (d_off + (uint64_t)(uint32_t)chunk > s_off && s_off + (uint64_t)(uint32_t)chunk > d_off) return 1;
      if (is_888) {
        for (int32_t i = 0; i < chunk; i += 4) {
          const uint64_t da = d_off + (uint64_t)i, sa = s_off + (uint64_t)i;
          const DWORD dpx = back_load_u32(da), spx = back_load_u32(sa);
          const DWORD val = blend_rgb(dpx >> r_shift, dpx >> g_shift, dpx >> b_shift, spx, bf);
          back_store_u32(da, ((val & 0xffu) << b_shift) | (((val >> 8) & 0xffu) << g_shift) | (((val >> 16) & 0xffu) << r_shift));
        }
      } else {
        for (int32_t i = 0; i < chunk; i += 4) {
          const uint64_t da = d_off + (uint64_t)i, sa = s_off + (uint64_t)i;
          const DWORD dpx = back_load_u32(da), spx = back_load_u32(sa);
          const DWORD val = blend_rgb(get_field(dpx, r_shift, r_len), get_field(dpx, g_shift, g_len), get_field(dpx, b_shift, b_len), spx, bf);
          back_store_u32(da, rgb_to_pixel_masks(&dst_meta, val >> 16, val >> 8, val));
        }
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* Zero-copy mem1 blend_rects_555 (16-bpp xRGB555 dst, 32-bpp ARGB src, verbatim Wine 11.0 blend_rgb). */
__attribute__((visibility("default")))
int32_t kwfex_dib_zc_blend_555(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t src_va_row0, int32_t s_stride,
    int32_t w, int32_t h,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (dst_va_row0 & 1u) != 0u || (d_stride & 1) != 0 || (s_stride & 3) != 0) return 2;
  const int64_t drb64 = (int64_t)w * 2, srb64 = (int64_t)w * 4;
  if (srb64 > INT32_MAX) return 2;
  const int32_t drb = (int32_t)drb64, srb = (int32_t)srb64;
  uint64_t d_min = 0u, d_span = 0u, s_min = 0u, s_span = 0u;
  if (!zc_rect_bounds(dst_va_row0, d_stride, drb, h, &d_min, &d_span)) return -3;
  if (!zc_rect_bounds(src_va_row0, s_stride, srb, h, &s_min, &s_span)) return -3;
  int32_t prc = gva_preflight_write_span(d_min, d_span);
  if (prc < 0) return prc;
  prc = gva_preflight_read_span(s_min, s_span);
  if (prc < 0) return prc;
  if (zc_ranges_overlap(d_min, d_span, s_min, s_span)) return 1;

  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = w;
    while (rem_px > 0) {
      uint64_t d_off = 0u, s_off = 0u;
      const int32_t dn = gva_ps_write_span(d_va, rem_px * 2, &d_off);
      if (dn < 2) return (dn < 0) ? dn : 1;
      const int32_t sn = gva_ps_read_span(s_va, rem_px * 4, &s_off);
      if (sn < 4) return (sn < 0) ? sn : 1;
      const int32_t d_px = dn >> 1, s_px = sn >> 2;
      const int32_t cpx = (d_px < s_px) ? d_px : s_px;
      if (cpx < 1) return 1;
      const uint32_t d_cb = (uint32_t)cpx * 2u, s_cb = (uint32_t)cpx * 4u;
      if (d_off + d_cb > s_off && s_off + s_cb > d_off) return 1;
      for (int32_t x = 0; x < cpx; ++x) {
        const uint64_t da = d_off + (uint64_t)(x * 2), sa = s_off + (uint64_t)(x * 4);
        const DWORD d = zc_load_u16_mem1(da), spx = back_load_u32(sa);
        const DWORD val = blend_rgb(
            ((d >> 7) & 0xf8u) | ((d >> 12) & 0x07u),
            ((d >> 2) & 0xf8u) | ((d >> 7) & 0x07u),
            ((d << 3) & 0xf8u) | ((d >> 2) & 0x07u),
            spx, bf);
        zc_store_u16_mem1(da, (uint16_t)(((val >> 9) & 0x7c00u) | ((val >> 6) & 0x03e0u) | ((val >> 3) & 0x001fu)));
      }
      d_va += d_cb;
      s_va += s_cb;
      rem_px -= cpx;
    }
  }
  return 0;
}

/* Zero-copy mem1 blend_rects_565 (16-bpp bitfields/565 dst, 32-bpp ARGB src, verbatim Wine 11.0 blend_rgb). */
__attribute__((visibility("default")))
int32_t kwfex_dib_zc_blend_565(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t src_va_row0, int32_t s_stride,
    int32_t w, int32_t h,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (dst_va_row0 & 1u) != 0u || (d_stride & 1) != 0 || (s_stride & 3) != 0) return 2;
  if (r_shift < 0 || r_shift > 15 || g_shift < 0 || g_shift > 15 || b_shift < 0 || b_shift > 15) return 2;
  if (r_len <= 0 || r_len > 8 || g_len <= 0 || g_len > 8 || b_len <= 0 || b_len > 8) return 2;
  const int64_t drb64 = (int64_t)w * 2, srb64 = (int64_t)w * 4;
  if (srb64 > INT32_MAX) return 2;
  const int32_t drb = (int32_t)drb64, srb = (int32_t)srb64;
  uint64_t d_min = 0u, d_span = 0u, s_min = 0u, s_span = 0u;
  if (!zc_rect_bounds(dst_va_row0, d_stride, drb, h, &d_min, &d_span)) return -3;
  if (!zc_rect_bounds(src_va_row0, s_stride, srb, h, &s_min, &s_span)) return -3;
  int32_t prc = gva_preflight_write_span(d_min, d_span);
  if (prc < 0) return prc;
  prc = gva_preflight_read_span(s_min, s_span);
  if (prc < 0) return prc;
  if (zc_ranges_overlap(d_min, d_span, s_min, s_span)) return 1;

  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  const dib_info dst_meta = { { NULL }, { 0, 0, w, h }, d_stride, BI_BITFIELDS, r_shift, g_shift, b_shift, r_len, g_len, b_len };
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = w;
    while (rem_px > 0) {
      uint64_t d_off = 0u, s_off = 0u;
      const int32_t dn = gva_ps_write_span(d_va, rem_px * 2, &d_off);
      if (dn < 2) return (dn < 0) ? dn : 1;
      const int32_t sn = gva_ps_read_span(s_va, rem_px * 4, &s_off);
      if (sn < 4) return (sn < 0) ? sn : 1;
      const int32_t d_px = dn >> 1, s_px = sn >> 2;
      const int32_t cpx = (d_px < s_px) ? d_px : s_px;
      if (cpx < 1) return 1;
      const uint32_t d_cb = (uint32_t)cpx * 2u, s_cb = (uint32_t)cpx * 4u;
      if (d_off + d_cb > s_off && s_off + s_cb > d_off) return 1;
      for (int32_t x = 0; x < cpx; ++x) {
        const uint64_t da = d_off + (uint64_t)(x * 2), sa = s_off + (uint64_t)(x * 4);
        const DWORD d = zc_load_u16_mem1(da), spx = back_load_u32(sa);
        const DWORD val = blend_rgb(
            get_field(d, r_shift, r_len),
            get_field(d, g_shift, g_len),
            get_field(d, b_shift, b_len),
            spx, bf);
        zc_store_u16_mem1(da, (uint16_t)rgb_to_pixel_masks(&dst_meta, val >> 16, val >> 8, val));
      }
      d_va += d_cb;
      s_va += s_cb;
      rem_px -= cpx;
    }
  }
  return 0;
}
#endif

static int32_t zc_dispatch_single(
    uint32_t op, uint16_t fmt,
    uint64_t d_va, int32_t d_st, uint64_t s_va, int32_t s_st,
    int32_t w, int32_t h,
    uint32_t and_m, uint32_t xor_m,
    int32_t r_sh, int32_t g_sh, int32_t b_sh,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t ca, uint8_t af, uint32_t s_cmp) {
  if (fmt == KWFEX_DIB_FMT_8888) {
    if (op == KWFEX_DIB_OP_SOLID_RECTS) return kwfex_dib_zc_solid_8888(d_va, w, h, d_st, and_m, xor_m);
    if (op == KWFEX_DIB_OP_COPY_RECT)   return kwfex_dib_zc_copy_8888(d_va, d_st, s_va, s_st, w, h);
    if (op == KWFEX_DIB_OP_BLEND_RECTS) return kwfex_dib_zc_blend_8888(d_va, d_st, s_va, s_st, w, h, ca, af, s_cmp);
    return KWFEX_DIB_ST_FALLBACK;
  }
  if (fmt == KWFEX_DIB_FMT_32) {
    if (op == KWFEX_DIB_OP_SOLID_RECTS) return kwfex_dib_zc_solid_8888(d_va, w, h, d_st, and_m, xor_m);
    if (op == KWFEX_DIB_OP_COPY_RECT)   return kwfex_dib_zc_copy_8888(d_va, d_st, s_va, s_st, w, h);
#ifndef KWFEX_SINGLE_MEM_DIRECT
    if (op == KWFEX_DIB_OP_BLEND_RECTS) return kwfex_dib_zc_blend_32(d_va, d_st, s_va, s_st, w, h, r_sh, g_sh, b_sh, r_len, g_len, b_len, ca, af);
#else
    (void)r_sh; (void)g_sh; (void)b_sh; (void)r_len; (void)g_len; (void)b_len;
#endif
    return KWFEX_DIB_ST_FALLBACK;
  }
  if (fmt == KWFEX_DIB_FMT_555) {
    if (op == KWFEX_DIB_OP_SOLID_RECTS) return kwfex_dib_zc_solid_16(d_va, w, h, d_st, and_m, xor_m);
    if (op == KWFEX_DIB_OP_COPY_RECT)   return kwfex_dib_zc_copy_16(d_va, d_st, s_va, s_st, w, h);
#ifndef KWFEX_SINGLE_MEM_DIRECT
    if (op == KWFEX_DIB_OP_BLEND_RECTS) return kwfex_dib_zc_blend_555(d_va, d_st, s_va, s_st, w, h, ca, af);
#endif
    return KWFEX_DIB_ST_FALLBACK;
  }
  if (fmt == KWFEX_DIB_FMT_16) {
    if (op == KWFEX_DIB_OP_SOLID_RECTS) return kwfex_dib_zc_solid_16(d_va, w, h, d_st, and_m, xor_m);
    if (op == KWFEX_DIB_OP_COPY_RECT)   return kwfex_dib_zc_copy_16(d_va, d_st, s_va, s_st, w, h);
#ifndef KWFEX_SINGLE_MEM_DIRECT
    if (op == KWFEX_DIB_OP_BLEND_RECTS) return kwfex_dib_zc_blend_565(d_va, d_st, s_va, s_st, w, h, r_sh, g_sh, b_sh, r_len, g_len, b_len, ca, af);
#endif
    return KWFEX_DIB_ST_FALLBACK;
  }
  return KWFEX_DIB_ST_FALLBACK;
}

static int32_t zc_subrect_va(
    uint64_t base_va, int32_t stride, int32_t x, int32_t y, int32_t bpp, uint64_t *out_va) {
  const int64_t delta = (int64_t)y * (int64_t)stride + (int64_t)x * (int64_t)bpp;
  const uint64_t va = base_va + (uint64_t)delta;
  if (delta >= 0 && va < base_va) return 0;
  if (delta < 0 && va > base_va) return 0;
  *out_va = va;
  return 1;
}

static int32_t zc_read_rects_mem1(uint64_t rects_va, uint32_t num_rects, int32_t out_rcs[][4]) {
  const uint64_t total = (uint64_t)num_rects * 16u;
  const int32_t prc = gva_preflight_read_span(rects_va, total);
  if (prc < 0) return prc;
  uint64_t va = rects_va;
  for (uint32_t i = 0u; i < num_rects; ++i) {
    uint64_t off = 0u;
    int32_t n = gva_ps_read_span(va, 16, &off);
    if (n == 16) {
      out_rcs[i][0] = (int32_t)back_load_u32(off + 0u);
      out_rcs[i][1] = (int32_t)back_load_u32(off + 4u);
      out_rcs[i][2] = (int32_t)back_load_u32(off + 8u);
      out_rcs[i][3] = (int32_t)back_load_u32(off + 12u);
    } else if (n < 0) {
      return n;
    } else {
      for (int32_t k = 0; k < 4; ++k) {
        uint64_t f_off = 0u;
        const int32_t fn = gva_ps_read_span(va + (uint64_t)(k * 4), 4, &f_off);
        if (fn < 4) return (fn < 0) ? fn : 1;
        out_rcs[i][k] = (int32_t)back_load_u32(f_off);
      }
    }
    va += 16u;
  }
  return 0;
}

static int32_t zc_dryrun_phys_alias(
    uint64_t d_va, int32_t d_st, int32_t d_bpp,
    uint64_t s_va, int32_t s_st, int32_t s_bpp,
    int32_t w, int32_t h) {
  for (int32_t y = 0; y < h; ++y) {
    uint64_t dv = d_va + (uint64_t)((int64_t)y * (int64_t)d_st);
    uint64_t sv = s_va + (uint64_t)((int64_t)y * (int64_t)s_st);
    int32_t rem_px = w;
    while (rem_px > 0) {
      uint64_t d_off = 0u, s_off = 0u;
      const int32_t dn = gva_ps_write_span(dv, rem_px * d_bpp, &d_off);
      if (dn < d_bpp) return (dn < 0) ? dn : 1;
      const int32_t sn = gva_ps_read_span(sv, rem_px * s_bpp, &s_off);
      if (sn < s_bpp) return (sn < 0) ? sn : 1;
      const int32_t d_px = dn / d_bpp, s_px = sn / s_bpp;
      const int32_t cpx = (d_px < s_px) ? d_px : s_px;
      if (cpx < 1) return 1;
      const uint32_t d_cb = (uint32_t)(cpx * d_bpp), s_cb = (uint32_t)(cpx * s_bpp);
      if (d_off + d_cb > s_off && s_off + s_cb > d_off) return 1;
      dv += d_cb;
      sv += s_cb;
      rem_px -= cpx;
    }
  }
  return 0;
}

static int32_t zc_mask_to_shift_len(uint32_t mask, int32_t *out_sh, int32_t *out_len) {
  if (mask == 0u) return 0;
  int32_t sh = __builtin_ctz(mask);
  uint32_t m = mask >> sh;
  if ((m & (m + 1u)) != 0u) return 0; /* non-contiguous mask */
  int32_t len = __builtin_popcount(m);
  if (len <= 0 || len > 8) return 0;
  *out_sh = sh;
  *out_len = len;
  return 1;
}

/* M1 wire-contract entrypoint reading kwfex_dibdrv_prim_req_v1 (192 B) directly from mem1!
 * Supports single full-surface (num_rects==0) AND multi-rect (1..256) with WHOLE-REQUEST
 * atomic preflight across ALL 0..num_rects-1 rects BEFORE the first pixel store!
 * Backwards-compatible with funcs_8888 requests (fmt_id=0, BI_RGB/unspecified), and also
 * infers funcs_32/funcs_555/funcs_565 when fmt_id==0 with dst.bit_count/compression/masks. */
__attribute__((visibility("default")))
int32_t kwfex_dib_zc_dispatch_req(uint64_t req_va) {
  const int32_t prc = gva_preflight_read_span(req_va, sizeof(kwfex_dibdrv_prim_req_v1));
  if (prc < 0) return prc;
  uint64_t r_off = 0u;
  if (gva_ps_read_span(req_va, (int32_t)sizeof(kwfex_dibdrv_prim_req_v1), &r_off) < (int32_t)sizeof(kwfex_dibdrv_prim_req_v1)) {
    return 1;
  }
  const uint32_t magic     = zc_read_u32_mem1(r_off, 0u);
  const uint32_t ver       = zc_read_u32_mem1(r_off, 4u);
  const uint32_t op        = zc_read_u32_mem1(r_off, 8u);
  uint16_t       fmt       = (uint16_t)(zc_read_u32_mem1(r_off, 12u) & 0xffffu);
  const uint32_t num_rects = zc_read_u32_mem1(r_off, 16u);
  const int32_t  off_x     = (int32_t)zc_read_u32_mem1(r_off, 20u);
  const int32_t  off_y     = (int32_t)zc_read_u32_mem1(r_off, 24u);
  const uint64_t rects_va  = zc_read_u64_mem1(r_off, 32u);
  if (magic != KWFEX_DIBDRV_PRIM_MAGIC || ver != KWFEX_DIBDRV_PRIM_VERSION) {
    return KWFEX_DIB_ST_EINVAL;
  }
  if (op != KWFEX_DIB_OP_SOLID_RECTS && op != KWFEX_DIB_OP_COPY_RECT && op != KWFEX_DIB_OP_BLEND_RECTS) {
    return KWFEX_DIB_ST_FALLBACK;
  }
  const uint32_t d_bc  = zc_read_u32_mem1(r_off, 92u);
  const uint32_t d_cmp = zc_read_u32_mem1(r_off, 96u);
  const uint32_t d_rm  = zc_read_u32_mem1(r_off, 100u);
  const uint32_t d_gm  = zc_read_u32_mem1(r_off, 104u);
  const uint32_t d_bm  = zc_read_u32_mem1(r_off, 108u);
  if (fmt == KWFEX_DIB_FMT_8888) {
    if (d_bc == 16u) {
      if (d_cmp == 0u) fmt = KWFEX_DIB_FMT_555;
      else if (d_cmp == 3u) fmt = KWFEX_DIB_FMT_16;
      else return KWFEX_DIB_ST_FALLBACK;
    } else if (d_bc == 32u && d_cmp == 3u) {
      if (d_rm == 0u || d_gm == 0u || d_bm == 0u) return KWFEX_DIB_ST_FALLBACK;
      fmt = KWFEX_DIB_FMT_32;
    }
  }
  if (fmt != KWFEX_DIB_FMT_8888 && fmt != KWFEX_DIB_FMT_32 &&
      fmt != KWFEX_DIB_FMT_555 && fmt != KWFEX_DIB_FMT_16) {
    return KWFEX_DIB_ST_FALLBACK;
  }
  if (num_rects > 256u) return KWFEX_DIB_ST_FALLBACK;

  const uint32_t and_m = zc_read_u32_mem1(r_off, 40u);
  const uint32_t xor_m = zc_read_u32_mem1(r_off, 44u);
  const uint32_t bf_w  = zc_read_u32_mem1(r_off, 48u);
  const uint8_t  ca    = (uint8_t)((bf_w >> 16) & 0xffu);
  const uint8_t  af    = (uint8_t)((bf_w >> 24) & 0xffu);
  const uint64_t d_va  = zc_read_u64_mem1(r_off, 64u);
  const int32_t  d_w   = (int32_t)zc_read_u32_mem1(r_off, 80u);
  const int32_t  d_h   = (int32_t)zc_read_u32_mem1(r_off, 84u);
  const int32_t  d_st  = (int32_t)zc_read_u32_mem1(r_off, 88u);
  const uint32_t d_sh0 = zc_read_u32_mem1(r_off, 116u);
  const uint32_t d_sh1 = zc_read_u32_mem1(r_off, 120u);
  int32_t        r_sh  = (int32_t)(d_sh0 & 0xffu);
  int32_t        g_sh  = (int32_t)((d_sh0 >> 8) & 0xffu);
  int32_t        b_sh  = (int32_t)((d_sh0 >> 16) & 0xffu);
  int32_t        r_len = (int32_t)((d_sh0 >> 24) & 0xffu);
  int32_t        g_len = (int32_t)(d_sh1 & 0xffu);
  int32_t        b_len = (int32_t)((d_sh1 >> 8) & 0xffu);
  if ((fmt == KWFEX_DIB_FMT_32 || fmt == KWFEX_DIB_FMT_16) &&
      r_len == 0 && g_len == 0 && b_len == 0 && (d_rm | d_gm | d_bm) != 0u) {
    if (!zc_mask_to_shift_len(d_rm, &r_sh, &r_len) ||
        !zc_mask_to_shift_len(d_gm, &g_sh, &g_len) ||
        !zc_mask_to_shift_len(d_bm, &b_sh, &b_len)) {
      return KWFEX_DIB_ST_FALLBACK;
    }
  }
  const uint64_t s_va  = zc_read_u64_mem1(r_off, 128u);
  const int32_t  s_w   = (int32_t)zc_read_u32_mem1(r_off, 144u);
  const int32_t  s_h   = (int32_t)zc_read_u32_mem1(r_off, 148u);
  const int32_t  s_st  = (int32_t)zc_read_u32_mem1(r_off, 152u);
  const uint32_t s_cmp = zc_read_u32_mem1(r_off, 160u);

  if (num_rects == 0u) {
    return zc_dispatch_single(op, fmt, d_va, d_st, s_va, s_st, d_w, d_h,
                              and_m, xor_m, r_sh, g_sh, b_sh, r_len, g_len, b_len, ca, af, s_cmp);
  }

  /* Multi-rect path: Phase 1 validates ALL 0..num_rects-1 rects BEFORE the first pixel store! */
  if (rects_va == 0u || d_w <= 0 || d_h <= 0) return KWFEX_DIB_ST_EINVAL;
  const int32_t d_bpp = (fmt == KWFEX_DIB_FMT_8888 || fmt == KWFEX_DIB_FMT_32) ? 4 : 2;
  const int32_t s_bpp = (op == KWFEX_DIB_OP_BLEND_RECTS) ? 4 : d_bpp;
  const int32_t eff_sw = (s_w > 0) ? s_w : d_w;
  const int32_t eff_sh = (s_h > 0) ? s_h : d_h;
  if ((d_st & (d_bpp - 1)) != 0 || (d_bpp == 2 && (d_va & 1u) != 0u)) return KWFEX_DIB_ST_EINVAL;
  if (op != KWFEX_DIB_OP_SOLID_RECTS && ((s_st & (s_bpp - 1)) != 0 || (s_bpp == 2 && (s_va & 1u) != 0u))) {
    return KWFEX_DIB_ST_EINVAL;
  }

  int32_t rcs[256][4];
  const int32_t rrc = zc_read_rects_mem1(rects_va, num_rects, rcs);
  if (rrc != 0) return rrc;

  uint64_t d_mins[256], d_spans[256], s_mins[256], s_spans[256];
  uint64_t d_vas[256], s_vas[256];
  for (uint32_t i = 0u; i < num_rects; ++i) {
    const int32_t l = rcs[i][0], t = rcs[i][1], r = rcs[i][2], b = rcs[i][3];
    if (l < 0 || t < 0 || l >= r || t >= b || r > d_w || b > d_h) return KWFEX_DIB_ST_EINVAL;
    const int32_t rw = r - l, rh = b - t;
    if (!zc_subrect_va(d_va, d_st, l, t, d_bpp, &d_vas[i])) return KWFEX_DIB_ST_OVERFLOW;
    if (!zc_rect_bounds(d_vas[i], d_st, rw * d_bpp, rh, &d_mins[i], &d_spans[i])) return KWFEX_DIB_ST_OVERFLOW;
    const int32_t wrc = gva_preflight_write_span(d_mins[i], d_spans[i]);
    if (wrc < 0) return wrc;
    if (op != KWFEX_DIB_OP_SOLID_RECTS) {
      const int64_t sl = (int64_t)l + (int64_t)off_x, st = (int64_t)t + (int64_t)off_y;
      const int64_t sr = (int64_t)r + (int64_t)off_x, sb = (int64_t)b + (int64_t)off_y;
      if (sl < 0 || st < 0 || sr > eff_sw || sb > eff_sh) return KWFEX_DIB_ST_EINVAL;
      if (!zc_subrect_va(s_va, s_st, (int32_t)sl, (int32_t)st, s_bpp, &s_vas[i])) return KWFEX_DIB_ST_OVERFLOW;
      if (!zc_rect_bounds(s_vas[i], s_st, rw * s_bpp, rh, &s_mins[i], &s_spans[i])) return KWFEX_DIB_ST_OVERFLOW;
      const int32_t src_rc = gva_preflight_read_span(s_mins[i], s_spans[i]);
      if (src_rc < 0) return src_rc;
    }
  }
  if (op != KWFEX_DIB_OP_SOLID_RECTS) {
    /* Cross-rect VA overlap + physical-offset alias dry-run BEFORE any write!
     * Allow true same-VA self-overlap on single-rect COPY_RECT (M1.8 directional memmove). */
    const int32_t allow_self_copy = (op == KWFEX_DIB_OP_COPY_RECT && num_rects == 1u && d_st == s_st &&
                                     ((d_vas[0] ^ s_vas[0]) & (uint64_t)(d_bpp - 1)) == 0u);
    for (uint32_t i = 0u; i < num_rects; ++i) {
      for (uint32_t j = 0u; j < num_rects; ++j) {
        if (allow_self_copy && i == 0u && j == 0u) continue;
        if (zc_ranges_overlap(d_mins[i], d_spans[i], s_mins[j], s_spans[j])) return KWFEX_DIB_ST_FALLBACK;
      }
      if (!allow_self_copy) {
        const int32_t arc = zc_dryrun_phys_alias(
            d_vas[i], d_st, d_bpp, s_vas[i], s_st, s_bpp, rcs[i][2] - rcs[i][0], rcs[i][3] - rcs[i][1]);
        if (arc != 0) return arc;
      } else if (!zc_ranges_overlap(d_mins[0], d_spans[0], s_mins[0], s_spans[0])) {
        const int32_t arc = zc_dryrun_phys_alias(
            d_vas[0], d_st, d_bpp, s_vas[0], s_st, s_bpp, rcs[0][2] - rcs[0][0], rcs[0][3] - rcs[0][1]);
        if (arc != 0) return arc;
      }
    }
  }

  /* Phase 2: All 0..num_rects-1 rects preflight-approved — commit strictly once! */
  for (uint32_t i = 0u; i < num_rects; ++i) {
    const int32_t rw = rcs[i][2] - rcs[i][0], rh = rcs[i][3] - rcs[i][1];
    const int32_t rc = zc_dispatch_single(
        op, fmt, d_vas[i], d_st, s_vas[i], s_st, rw, rh,
        and_m, xor_m, r_sh, g_sh, b_sh, r_len, g_len, b_len, ca, af, s_cmp);
    if (rc != 0) return rc;
  }
  return 0;
}

#ifdef KWFEX_SINGLE_MEM_DIRECT
/* Single-memory direct zero-copy dispatch into UNMODIFIED upstream Wine `funcs_8888`.
 * Validated contiguous spans in GuestVA are cast directly to `uint8_t *` inside mem0
 * (ZERO copy, ZERO g_fp_src/dst staging buffers!). Rejects fragmented PFNs cleanly (rc=1). */
static void sm_fill_dib(dib_info *d, uint8_t *row0, int32_t w, int32_t h, int32_t stride) {
  d->bit_count = 32; d->width = w; d->height = h; d->compression = 0;
  d->rect.left = 0; d->rect.top = 0; d->rect.right = w; d->rect.bottom = h;
  d->stride = stride;
  d->bits.ptr = row0; d->bits.free = NULL; d->bits.is_copy = FALSE;
  d->red_mask = 0x00ff0000u; d->green_mask = 0x0000ff00u; d->blue_mask = 0x000000ffu;
  d->red_shift = 16; d->green_shift = 8; d->blue_shift = 0;
  d->red_len = 8; d->green_len = 8; d->blue_len = 8;
  d->color_table = NULL; d->color_table_size = 0u;
  d->funcs = &funcs_8888;
}

__attribute__((visibility("default")))
int32_t kwfex_dib_sm_solid_8888(
    uint64_t dst_va_row0, int32_t w, int32_t h, int32_t d_stride,
    uint32_t and_mask, uint32_t xor_mask) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0) return 2;
  uint64_t d_min = 0u, d_span = 0u;
  if (!zc_rect_bounds(dst_va_row0, d_stride, w * 4, h, &d_min, &d_span) || d_span > INT32_MAX) return -3;
  const int32_t prc = gva_preflight_write_span(d_min, d_span);
  if (prc < 0) return prc;
  uint64_t base_off = 0u;
  const int32_t n = gva_ps_write_span(d_min, (int32_t)d_span, &base_off);
  if (n < (int32_t)d_span) return 1; /* fragmented PFN -> clean fallback */
  const uint64_t row0_off = base_off + (dst_va_row0 - d_min);
  dib_info dd;
  sm_fill_dib(&dd, (uint8_t *)(uintptr_t)row0_off, w, h, d_stride);
  RECT rc = { 0, 0, w, h };
  funcs_8888.solid_rects(&dd, 1, &rc, and_mask, xor_mask);
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_dib_sm_blend_8888(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t src_va_row0, int32_t s_stride,
    int32_t w, int32_t h, uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  uint64_t d_min = 0u, d_span = 0u, s_min = 0u, s_span = 0u;
  if (!zc_rect_bounds(dst_va_row0, d_stride, w * 4, h, &d_min, &d_span) || d_span > INT32_MAX) return -3;
  if (!zc_rect_bounds(src_va_row0, s_stride, w * 4, h, &s_min, &s_span) || s_span > INT32_MAX) return -3;
  int32_t prc = gva_preflight_write_span(d_min, d_span);
  if (prc < 0) return prc;
  prc = gva_preflight_read_span(s_min, s_span);
  if (prc < 0) return prc;
  if (zc_ranges_overlap(d_min, d_span, s_min, s_span)) return 1;
  uint64_t d_off = 0u, s_off = 0u;
  if (gva_ps_write_span(d_min, (int32_t)d_span, &d_off) < (int32_t)d_span) return 1;
  if (gva_ps_read_span(s_min, (int32_t)s_span, &s_off) < (int32_t)s_span) return 1;
  if (d_off + d_span > s_off && s_off + s_span > d_off) return 1;
  dib_info dd, sd;
  sm_fill_dib(&dd, (uint8_t *)(uintptr_t)(d_off + (dst_va_row0 - d_min)), w, h, d_stride);
  sm_fill_dib(&sd, (uint8_t *)(uintptr_t)(s_off + (src_va_row0 - s_min)), w, h, s_stride);
  RECT rc = { 0, 0, w, h };
  POINT org = { 0, 0 };
  BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  funcs_8888.blend_rects(&dd, 1, &rc, &sd, &org, bf);
  return 0;
}

__attribute__((used))
void __assert_fail(const char *e, const char *f, int l, const char *fn) {
  (void)e; (void)f; (void)l; (void)fn; __builtin_trap();
}
__attribute__((used))
int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
  for (size_t i = 0; i < n; ++i) if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
  return 0;
}
__attribute__((used))
void *memcpy(void *d, const void *s, size_t n) {
  uint8_t *pd = (uint8_t *)d; const uint8_t *ps = (const uint8_t *)s;
  for (size_t i = 0; i < n; ++i) pd[i] = ps[i];
  return d;
}
__attribute__((used))
void *memmove(void *d, const void *s, size_t n) {
  uint8_t *pd = (uint8_t *)d; const uint8_t *ps = (const uint8_t *)s;
  if (pd < ps) for (size_t i = 0; i < n; ++i) pd[i] = ps[i];
  else if (pd > ps) for (size_t i = n; i > 0; --i) pd[i - 1] = ps[i - 1];
  return d;
}
__attribute__((used))
void *memset(void *d, int c, size_t n) {
  uint8_t *pd = (uint8_t *)d;
  for (size_t i = 0; i < n; ++i) pd[i] = (uint8_t)(unsigned int)c;
  return d;
}
#endif

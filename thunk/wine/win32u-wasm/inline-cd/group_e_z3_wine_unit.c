/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Zero-TLB-code Wine 11.0 (db11d0fe) Group E unit powered by Z3 #115's generic
 * C-callable page-slice & in-place backing-memory emitter (--emit-page-slice):
 *   - kwfex_z3e_blend_8888   (unmodified Wine 11.0 blend_argb*)
 *   - kwfex_z3e_blend_32     (unmodified Wine 11.0 blend_rgb / get_field / rgb_to_pixel_masks — live v32!)
 *   - kwfex_z3e_solid_32     (32-bpp fill + ROP)
 *   - kwfex_z3e_copy_rect_32 (32-bpp R2_COPYPEN via kwfex_backing_raw.copy_b2b -> memory.copy 0 0)
 *
 * ZERO hand-written TLB lookup, ZERO hand-written code_flag mask, ZERO
 * hand-written physical-page alias overlap check! Z3 #115 lowers all of those
 * automatically across UP64/UP64_SHARED/UP32_SHARED (Amendment V1.1).
 * On any reject (alias overlap, code_flag=1<<63, COW_RO, unmapped, unbound
 * tlb_valid=0), returns 1u with zero partial write to the rejected chunk so
 * the caller runs checked Mode C / host fallback.
 */
#include <stddef.h>
#include <stdint.h>

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t gva_preflight_read_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t gva_preflight_write_span(uint64_t va, uint64_t len);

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

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u64")))
extern void back_store_u64(uint64_t off, uint64_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("copy_b2b")))
extern void back_copy_b2b(uint64_t dst_off, uint64_t src_off, int32_t len);

__attribute__((import_module("kwfex_backing_raw"), import_name("fill_b")))
extern void back_fill_b(uint64_t dst_off, int32_t byte_val, int32_t len);

__attribute__((import_module("kwfex_backing_raw"), import_name("fill_u32")))
extern void back_fill_u32(uint64_t dst_off, int32_t val, int32_t count_u32);

typedef uint8_t  BYTE;
typedef uint16_t WORD;
typedef uint32_t DWORD;
typedef struct { BYTE rgbBlue, rgbGreen, rgbRed, rgbReserved; } RGBQUAD;
typedef struct { int32_t left, top, right, bottom; } RECT;
typedef struct { int32_t x, y; } POINT;
typedef struct { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; } BLENDFUNCTION;
typedef struct { void *ptr; } kwfex_z3e_bits;
typedef struct {
  kwfex_z3e_bits bits; RECT rect; int32_t stride; uint32_t compression;
  int red_shift, green_shift, blue_shift, red_len, green_len, blue_len;
} dib_info;
#define BI_RGB       UINT32_C(0)
#define BI_BITFIELDS UINT32_C(3)
#define AC_SRC_ALPHA UINT8_C(1)

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#include "wine_dib_blend_subset.inc"
#include "wine_dib_rop_subset.inc"
#include "wine_dib_convert_subset.inc"
#include "wine_dib_rev_convert_subset.inc"
#include "wine_dib_text_subset.inc"
#include "wine_dib_stretch_subset.inc"
#pragma clang diagnostic pop

/* Standard Win32 GDI R2_* binary raster-op constants (wingdi.h values). */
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

/* Phase-1 row-span preflight via Z3 #115 preflight_{read,write}_span (exact 12
 * C2 #118 imports, ZERO extra imports, ZERO dummy writes!). Supports BOTH
 * positive top-down and negative bottom-up DIB strides and propagates exact
 * negative fault codes (-1 UNMAPPED, -2 PROT, -3 OVERFLOW, -5 COW_RO/cold,
 * -6 code_flag=1<<63) with zero dst bytes mutated! */
static inline int32_t z3e_preflight_read_rows(uint64_t va_row0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (h > 0 && row_bytes > 0) {
    const int64_t s64 = (int64_t)stride;
    const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
    if (abs_s >= (int64_t)row_bytes && abs_s - (int64_t)row_bytes <= 4095) {
      const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
      const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
      if (s64 >= 0) return gva_preflight_read_span(va_row0, span);
      if (va_row0 >= off_total) return gva_preflight_read_span(va_row0 - off_total, span);
    }
  }
  for (int32_t y = 0; y < h; ++y) {
    const uint64_t va = va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    const int32_t rc = gva_preflight_read_span(va, (uint64_t)(uint32_t)row_bytes);
    if (rc < 0) return rc;
  }
  return 0;
}

static inline int32_t z3e_preflight_write_rows(uint64_t va_row0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (h > 0 && row_bytes > 0) {
    const int64_t s64 = (int64_t)stride;
    const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
    if (abs_s >= (int64_t)row_bytes && abs_s - (int64_t)row_bytes <= 4095) {
      const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
      const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
      if (s64 >= 0) return gva_preflight_write_span(va_row0, span);
      if (va_row0 >= off_total) return gva_preflight_write_span(va_row0 - off_total, span);
    }
  }
  for (int32_t y = 0; y < h; ++y) {
    const uint64_t va = va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    const int32_t rc = gva_preflight_write_span(va, (uint64_t)(uint32_t)row_bytes);
    if (rc < 0) return rc;
  }
  return 0;
}

#ifdef KWFEX_Z3E_V128_DROPIN
extern int32_t kwfex_z3e_blend_8888_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression);
extern int32_t kwfex_z3e_blend_32_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt);
extern int32_t kwfex_z3e_blend_555_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt);
extern int32_t kwfex_z3e_blend_565_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    uint8_t const_alpha, uint8_t alpha_fmt);
extern int32_t kwfex_z3e_blend_24_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt);
extern int32_t kwfex_z3e_convert_555_to_8888_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride);
extern int32_t kwfex_z3e_convert_565_to_8888_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift);
extern int32_t kwfex_z3e_convert_24_to_8888_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride);
extern int32_t kwfex_z3e_convert_8888_to_24_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride);
extern int32_t kwfex_z3e_convert_8888_to_565_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift);
extern int32_t kwfex_z3e_draw_subpixel_glyph_8888_v128(
    uint64_t dst_va_row0, uint64_t glyph_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t g_stride, uint32_t text_pixel);
extern int32_t kwfex_z3e_draw_gray_glyph_8888_v128(
    uint64_t dst_va_row0, uint64_t mask_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t m_stride, uint32_t text_pixel);
extern int32_t kwfex_z3e_stretch_32_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t dst_w, int32_t dst_h, int32_t d_stride,
    int32_t src_w, int32_t src_h, int32_t s_stride);
#endif

__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_8888(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_blend_8888_v128(dst_va_row0, src_va_row0, w, h, stride, const_alpha, alpha_fmt, src_compression);
#else
  if (w <= 0 || h <= 0 || (stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, row_bytes, h, stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, row_bytes, h, stride);
  if (prc < 0) return prc;
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    int32_t rem = row_bytes;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw(d_va, s_va, rem, offs);
      if (n < 4) return 1u;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], s = offs[1];
      if (alpha_fmt & AC_SRC_ALPHA) {
        if (const_alpha == 255u) {
          for (int32_t i = 0; i < chunk; i += 4)
            back_store_u32(d + (uint64_t)i, blend_argb(back_load_u32(d + (uint64_t)i), back_load_u32(s + (uint64_t)i)));
        } else {
          for (int32_t i = 0; i < chunk; i += 4)
            back_store_u32(d + (uint64_t)i, blend_argb_alpha(back_load_u32(d + (uint64_t)i), back_load_u32(s + (uint64_t)i), const_alpha));
        }
      } else if (src_compression == BI_RGB) {
        for (int32_t i = 0; i < chunk; i += 4)
          back_store_u32(d + (uint64_t)i, blend_argb_constant_alpha(back_load_u32(d + (uint64_t)i), back_load_u32(s + (uint64_t)i), const_alpha));
      } else {
        for (int32_t i = 0; i < chunk; i += 4)
          back_store_u32(d + (uint64_t)i, blend_argb_no_src_alpha(back_load_u32(d + (uint64_t)i), back_load_u32(s + (uint64_t)i), const_alpha));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0u;
#endif
}

/* Internal scalar-tail helper shared with -msimd128 kwfex_z3e_blend_8888_v128 (verbatim Wine 11.0 math!). */
uint32_t kwfex_z3e_blend_8888_tail_px(
    uint32_t dpx, uint32_t spx, uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  if (alpha_fmt & AC_SRC_ALPHA) {
    if (const_alpha == 255u) return blend_argb(dpx, spx);
    return blend_argb_alpha(dpx, spx, const_alpha);
  }
  if (src_compression == BI_RGB) return blend_argb_constant_alpha(dpx, spx, const_alpha);
  return blend_argb_no_src_alpha(dpx, spx, const_alpha);
}

/* Internal scalar-tail helper shared with -msimd128 kwfex_z3e_blend_32_v128 (verbatim Wine 11.0 math!). */
uint32_t kwfex_z3e_blend_32_tail_px(
    uint32_t dpx, uint32_t spx,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  const DWORD val = blend_rgb(dpx >> r_shift, dpx >> g_shift, dpx >> b_shift, spx, bf);
  return ((val & 0xffu) << b_shift) | (((val >> 8) & 0xffu) << g_shift) | (((val >> 16) & 0xffu) << r_shift);
}

/* Internal scalar-tail helpers for verbatim Wine 11.0 blend_rects_555 / blend_rects_16 (565). */
uint32_t kwfex_z3e_blend_555_tail_px(uint32_t dpx, uint32_t spx, uint8_t const_alpha, uint8_t alpha_fmt) {
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  const DWORD val = blend_rgb(
      ((dpx >> 7) & 0xf8u) | ((dpx >> 12) & 0x07u),
      ((dpx >> 2) & 0xf8u) | ((dpx >>  7) & 0x07u),
      ((dpx << 3) & 0xf8u) | ((dpx >>  2) & 0x07u),
      spx, bf);
  return ((val >> 9) & 0x7c00u) | ((val >> 6) & 0x03e0u) | ((val >> 3) & 0x001fu);
}

uint32_t kwfex_z3e_blend_565_tail_px(
    uint32_t dpx, uint32_t spx,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  const dib_info dst_meta = { { NULL }, { 0, 0, 1, 1 }, 2, BI_BITFIELDS, r_shift, g_shift, b_shift, 5, 6, 5 };
  const DWORD val = blend_rgb(
      get_field(dpx, r_shift, 5),
      get_field(dpx, g_shift, 6),
      get_field(dpx, b_shift, 5),
      spx, bf);
  return (uint32_t)rgb_to_pixel_masks(&dst_meta, val >> 16, val >> 8, val);
}

uint32_t kwfex_z3e_blend_24_tail_px(
    uint8_t d_b, uint8_t d_g, uint8_t d_r, uint32_t spx,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  return (uint32_t)blend_rgb(d_r, d_g, d_b, spx, bf);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_solid_32(uint64_t dst_va_row0, int32_t w, int32_t h, int32_t stride, uint32_t rop_and, uint32_t rop_xor) {
  if (w <= 0 || h <= 0 || (stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  const int32_t prc = z3e_preflight_write_rows(dst_va_row0, row_bytes, h, stride);
  if (prc < 0) return prc;
  const uint32_t b0 = rop_xor & 0xffu;
  const int uniform_byte = (rop_and == 0u) && (rop_xor == b0 * UINT32_C(0x01010101));
  const int32_t is_contig = (stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t d = 0;
      const int32_t n = gva_ps_write_span(d_va, rem, &d);
      if (n < 4) return 1u;
      const int32_t chunk = n & ~3;
      if (uniform_byte) {
        back_fill_b(d, (int32_t)b0, chunk);
      } else if (rop_and == 0u) {
        /* Z3 #115 @ 88315f9c (18324027521) uniform-byte memory.fill + 4x-unrolled v128.store directly on backing! */
        back_fill_u32(d, (int32_t)rop_xor, chunk >> 2);
      } else {
        for (int32_t i = 0; i < chunk; i += 4) {
          const uint64_t addr = d + (uint64_t)i;
          back_store_u32(addr, (back_load_u32(addr) & rop_and) ^ rop_xor);
        }
      }
      d_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0u;
}

int32_t kwfex_z3e_blend_32_scalar(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  const dib_info dst_meta = { { NULL }, { 0, 0, w, h }, d_stride, BI_BITFIELDS, r_shift, g_shift, b_shift, r_len, g_len, b_len };
  const int is_888 = (r_len == 8 && g_len == 8 && b_len == 8);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = row_bytes;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw(d_va, s_va, rem, offs);
      if (n < 4) return 1u;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], s = offs[1];
      if (is_888) {
        for (int32_t i = 0; i < chunk; i += 4) {
          const DWORD dpx = back_load_u32(d + (uint64_t)i);
          const DWORD spx = back_load_u32(s + (uint64_t)i);
          const DWORD val = blend_rgb(dpx >> r_shift, dpx >> g_shift, dpx >> b_shift, spx, bf);
          back_store_u32(d + (uint64_t)i,
              ((val & 0xffu) << b_shift) | (((val >> 8) & 0xffu) << g_shift) | (((val >> 16) & 0xffu) << r_shift));
        }
      } else {
        for (int32_t i = 0; i < chunk; i += 4) {
          const DWORD dpx = back_load_u32(d + (uint64_t)i);
          const DWORD spx = back_load_u32(s + (uint64_t)i);
          const DWORD val = blend_rgb(
              get_field(dpx, r_shift, r_len),
              get_field(dpx, g_shift, g_len),
              get_field(dpx, b_shift, b_len),
              spx, bf);
          back_store_u32(d + (uint64_t)i, rgb_to_pixel_masks(&dst_meta, val >> 16, val >> 8, val));
        }
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0u;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_32(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_blend_32_v128(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      r_shift, g_shift, b_shift, r_len, g_len, b_len, const_alpha, alpha_fmt);
#else
  return kwfex_z3e_blend_32_scalar(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      r_shift, g_shift, b_shift, r_len, g_len, b_len, const_alpha, alpha_fmt);
#endif
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_555(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_blend_555_v128(dst_va_row0, src_va_row0, w, h, d_stride, s_stride, const_alpha, alpha_fmt);
#else
  if (w <= 0 || h <= 0 || (d_stride & 1) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 2, s_rb = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = w;
    while (rem_px > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw_span(d_va, s_va, rem_px > 8192 ? 32768 : rem_px * 4, offs);
      if (n <= 0) return 1;
      const int32_t c_px = n >> 2;
      if (c_px <= 0) {
        uint64_t s0 = 0, d0 = 0, d1 = 0;
        if (gva_ps_read(s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(d_va, 1, &d0) < 1 || gva_ps_write(d_va + 1u, 1, &d1) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1)) return 1;
        const uint32_t dpx = back_load_u8(d0) | (back_load_u8(d1) << 8);
        const uint32_t out = kwfex_z3e_blend_555_tail_px(dpx, back_load_u32(s0), const_alpha, alpha_fmt);
        back_store_u8(d0, out & 0xffu); back_store_u8(d1, (out >> 8) & 0xffu);
        d_va += 2u; s_va += 4u; rem_px -= 1;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t x = 0; x < c_px; ++x) {
        const uint64_t da = d + (uint64_t)(x * 2);
        back_store_u16(da, kwfex_z3e_blend_555_tail_px(back_load_u16(da), back_load_u32(s + (uint64_t)(x * 4)), const_alpha, alpha_fmt));
      }
      d_va += (uint64_t)(uint32_t)(c_px * 2); s_va += (uint64_t)(uint32_t)(c_px * 4); rem_px -= c_px;
    }
  }
  return 0;
#endif
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_565(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    uint8_t const_alpha, uint8_t alpha_fmt) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_blend_565_v128(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride, r_shift, g_shift, b_shift, const_alpha, alpha_fmt);
#else
  if (w <= 0 || h <= 0 || (d_stride & 1) != 0 || (s_stride & 3) != 0 ||
      r_shift < 0 || r_shift > 11 || g_shift < 0 || g_shift > 10 || b_shift < 0 || b_shift > 11) return 2;
  const int32_t d_rb = w * 2, s_rb = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = w;
    while (rem_px > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw_span(d_va, s_va, rem_px > 8192 ? 32768 : rem_px * 4, offs);
      if (n <= 0) return 1;
      const int32_t c_px = n >> 2;
      if (c_px <= 0) {
        uint64_t s0 = 0, d0 = 0, d1 = 0;
        if (gva_ps_read(s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(d_va, 1, &d0) < 1 || gva_ps_write(d_va + 1u, 1, &d1) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1)) return 1;
        const uint32_t dpx = back_load_u8(d0) | (back_load_u8(d1) << 8);
        const uint32_t out = kwfex_z3e_blend_565_tail_px(dpx, back_load_u32(s0), r_shift, g_shift, b_shift, const_alpha, alpha_fmt);
        back_store_u8(d0, out & 0xffu); back_store_u8(d1, (out >> 8) & 0xffu);
        d_va += 2u; s_va += 4u; rem_px -= 1;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t x = 0; x < c_px; ++x) {
        const uint64_t da = d + (uint64_t)(x * 2);
        back_store_u16(da, kwfex_z3e_blend_565_tail_px(
            back_load_u16(da), back_load_u32(s + (uint64_t)(x * 4)), r_shift, g_shift, b_shift, const_alpha, alpha_fmt));
      }
      d_va += (uint64_t)(uint32_t)(c_px * 2); s_va += (uint64_t)(uint32_t)(c_px * 4); rem_px -= c_px;
    }
  }
  return 0;
#endif
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_blend_24(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_blend_24_v128(dst_va_row0, src_va_row0, w, h, d_stride, s_stride, const_alpha, alpha_fmt);
#else
  if (w <= 0 || h <= 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 3, s_rb = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = w;
    while (rem_px > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw_span(d_va, s_va, rem_px > 8192 ? 32768 : rem_px * 4, offs);
      if (n <= 0) return 1;
      const int32_t c_px = n >> 2;
      if (c_px <= 0) {
        uint64_t s0 = 0, d0 = 0, d1 = 0, d2 = 0;
        if (gva_ps_read(s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(d_va, 1, &d0) < 1 || gva_ps_write(d_va + 1u, 1, &d1) < 1 || gva_ps_write(d_va + 2u, 1, &d2) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1) || (d2 + 1u > s0 && s0 + 4u > d2)) return 1;
        const uint32_t out = kwfex_z3e_blend_24_tail_px(
            (uint8_t)back_load_u8(d0), (uint8_t)back_load_u8(d1), (uint8_t)back_load_u8(d2),
            back_load_u32(s0), const_alpha, alpha_fmt);
        back_store_u8(d0, out & 0xffu); back_store_u8(d1, (out >> 8) & 0xffu); back_store_u8(d2, (out >> 16) & 0xffu);
        d_va += 3u; s_va += 4u; rem_px -= 1;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t x = 0; x < c_px; ++x) {
        const uint64_t da = d + (uint64_t)(x * 3);
        const uint32_t out = kwfex_z3e_blend_24_tail_px(
            (uint8_t)back_load_u8(da), (uint8_t)back_load_u8(da + 1u), (uint8_t)back_load_u8(da + 2u),
            back_load_u32(s + (uint64_t)(x * 4)), const_alpha, alpha_fmt);
        back_store_u8(da, out & 0xffu); back_store_u8(da + 1u, (out >> 8) & 0xffu); back_store_u8(da + 2u, (out >> 16) & 0xffu);
      }
      d_va += (uint64_t)(uint32_t)(c_px * 3); s_va += (uint64_t)(uint32_t)(c_px * 4); rem_px -= c_px;
    }
  }
  return 0;
#endif
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_copy_rect_32(uint64_t dst_va_row0, uint64_t src_va_row0, int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  /* Full-width contiguous scanline coalescing: 256x256 copy uses 64x 4 KiB
   * memory.copy instead of 256x 1 KiB rows (4x fewer page_slice_rw calls!). */
  if (d_stride == row_bytes && s_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX) {
    uint64_t d_va = dst_va_row0, s_va = src_va_row0;
    int32_t rem = row_bytes * h;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw_span(d_va, s_va, rem, offs);
      if (n <= 0) return 1;
      back_copy_b2b(offs[0], offs[1], n);
      d_va += (uint64_t)(uint32_t)n;
      s_va += (uint64_t)(uint32_t)n;
      rem -= n;
    }
    return 0;
  }
  uint64_t d_base = 0u, d_end = 0u, d_back = 0u, s_base = 0u, s_end = 0u, s_back = 0u;
  const int64_t d_last = (int64_t)(h - 1) * (int64_t)d_stride;
  const int64_t s_last = (int64_t)(h - 1) * (int64_t)s_stride;
  const uint64_t d_min = (d_stride >= 0) ? dst_va_row0 : (dst_va_row0 - (uint64_t)(-d_last));
  const uint64_t d_max_end = (d_stride >= 0) ? (dst_va_row0 + (uint64_t)d_last + (uint64_t)(uint32_t)row_bytes) : (dst_va_row0 + (uint64_t)(uint32_t)row_bytes);
  const uint64_t s_min = (s_stride >= 0) ? src_va_row0 : (src_va_row0 - (uint64_t)(-s_last));
  const uint64_t s_max_end = (s_stride >= 0) ? (src_va_row0 + (uint64_t)s_last + (uint64_t)(uint32_t)row_bytes) : (src_va_row0 + (uint64_t)(uint32_t)row_bytes);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = row_bytes;
    while (rem > 0) {
      uint64_t d_off = 0, s_off = 0;
      int32_t dn = 0, sn = 0;
      if (d_va >= d_base && d_va < d_end) {
        const uint64_t av = d_end - d_va;
        d_off = d_back + (d_va - d_base);
        dn = (av >= (uint64_t)(uint32_t)rem) ? rem : (int32_t)av;
      } else {
        uint64_t fv = d_va;
        if (d_stride < 0 && d_va > d_min && rem < 65536) {
          const uint64_t mb = (uint64_t)(uint32_t)(65536 - rem), dist = d_va - d_min;
          fv = d_va - (dist < mb ? dist : mb);
        }
        uint64_t rq = (d_max_end > fv) ? (d_max_end - fv) : (uint64_t)(uint32_t)rem;
        if (rq > UINT64_C(65536)) rq = UINT64_C(65536);
        uint64_t fo = 0;
        int32_t fn = gva_ps_write_span(fv, (int32_t)rq, &fo);
        if (fn > 0 && fv + (uint64_t)(uint32_t)fn > d_va) {
          d_base = fv; d_end = fv + (uint64_t)(uint32_t)fn; d_back = fo;
          const uint64_t av = d_end - d_va;
          d_off = fo + (d_va - fv);
          dn = (av >= (uint64_t)(uint32_t)rem) ? rem : (int32_t)av;
        } else {
          fn = gva_ps_write_span(d_va, rem, &fo);
          if (fn <= 0) return 1u;
          d_base = d_va; d_end = d_va + (uint64_t)(uint32_t)fn; d_back = fo;
          d_off = fo;
          dn = (fn >= rem) ? rem : fn;
        }
      }
      if (s_va >= s_base && s_va < s_end) {
        const uint64_t av = s_end - s_va;
        s_off = s_back + (s_va - s_base);
        sn = (av >= (uint64_t)(uint32_t)rem) ? rem : (int32_t)av;
      } else {
        uint64_t fv = s_va;
        if (s_stride < 0 && s_va > s_min && rem < 65536) {
          const uint64_t mb = (uint64_t)(uint32_t)(65536 - rem), dist = s_va - s_min;
          fv = s_va - (dist < mb ? dist : mb);
        }
        uint64_t rq = (s_max_end > fv) ? (s_max_end - fv) : (uint64_t)(uint32_t)rem;
        if (rq > UINT64_C(65536)) rq = UINT64_C(65536);
        uint64_t fo = 0;
        int32_t fn = gva_ps_read_span(fv, (int32_t)rq, &fo);
        if (fn > 0 && fv + (uint64_t)(uint32_t)fn > s_va) {
          s_base = fv; s_end = fv + (uint64_t)(uint32_t)fn; s_back = fo;
          const uint64_t av = s_end - s_va;
          s_off = fo + (s_va - fv);
          sn = (av >= (uint64_t)(uint32_t)rem) ? rem : (int32_t)av;
        } else {
          fn = gva_ps_read_span(s_va, rem, &fo);
          if (fn <= 0) return 1u;
          s_base = s_va; s_end = s_va + (uint64_t)(uint32_t)fn; s_back = fo;
          s_off = fo;
          sn = (fn >= rem) ? rem : fn;
        }
      }
      const int32_t n = (dn < sn) ? dn : sn;
      if (d_off + (uint64_t)(uint32_t)n > s_off && s_off + (uint64_t)(uint32_t)n > d_off) return 1u;
      back_copy_b2b(d_off, s_off, n);
      d_va += (uint64_t)(uint32_t)n;
      s_va += (uint64_t)(uint32_t)n;
      rem -= n;
    }
  }
  return 0u;
}

/* Additive verbatim Wine 11.0 primitives.c ROPS_WITHOUT_COPY (copy_rect_bits_32)
 * with Phase-1 exact <0 preflight + page_slice_rw! */
static inline DWORD z3e_apply_rop2(int32_t rop2, DWORD d, DWORD s) {
  (void)s;
  switch (rop2) {
#define LOOP(expr) { expr; }
    ROPS_WITHOUT_COPY(d, s)
#undef LOOP
    default: return s;
  }
  return d;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_rop_copy_32(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride, int32_t rop2) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  if (rop2 < 1 || rop2 > 16) return 2;
  if (rop2 == R2_COPYPEN) return kwfex_z3e_copy_rect_32(dst_va_row0, src_va_row0, w, h, d_stride, s_stride);
  if (rop2 == R2_NOP) return 0;
  const int32_t row_bytes = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = row_bytes;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw(d_va, s_va, rem, offs);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t i = 0; i < chunk; i += 4) {
        const DWORD dpx = back_load_u32(d + (uint64_t)i);
        const DWORD spx = back_load_u32(s + (uint64_t)i);
        back_store_u32(d + (uint64_t)i, z3e_apply_rop2(rop2, dpx, spx));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

/* Additive verbatim Wine 11.0 primitives.c convert_to_8888 (case 16 555/bitfields & case 24!)
 * with Phase-1 exact <0 preflight + page_slice_rw! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_555_to_8888(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_convert_555_to_8888_v128(dst_va_row0, src_va_row0, w, h, d_stride, s_stride);
#else
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 1) != 0) return 2;
  const int32_t d_rb = w * 4, s_rb = w * 2;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = w;
    while (rem_px > 0) {
      uint64_t offs[2];
      /* Clamp against max(dst=4B/px, src=2B/px) so offs+px*4 and offs+px*2 stay in-page! */
      const int32_t max_b = rem_px > 1024 ? 4096 : rem_px * 4;
      const int32_t n = gva_ps_rw(d_va, s_va, max_b, offs);
      if (n <= 0) return 1;
      const int32_t c_px = n >> 2;
      if (c_px <= 0) {
        uint64_t d0 = 0, s0 = 0, s1 = 0;
        if (gva_ps_write(d_va, 4, &d0) < 4) return 1;
        if (gva_ps_read(s_va, 1, &s0) < 1 || gva_ps_read(s_va + 1u, 1, &s1) < 1) return 1;
        const DWORD src_val = (DWORD)back_load_u8(s0) | ((DWORD)back_load_u8(s1) << 8);
        back_store_u32(d0, kwfex_wine_conv_555_to_8888_px(src_val));
        d_va += 4u; s_va += 2u; rem_px -= 1;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t x = 0; x < c_px; ++x) {
        const DWORD src_val = back_load_u16(s + (uint64_t)(x * 2));
        back_store_u32(d + (uint64_t)(x * 4), kwfex_wine_conv_555_to_8888_px(src_val));
      }
      d_va += (uint64_t)(uint32_t)(c_px * 4);
      s_va += (uint64_t)(uint32_t)(c_px * 2);
      rem_px -= c_px;
    }
  }
  return 0;
#endif
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_565_to_8888(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_convert_565_to_8888_v128(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride, r_shift, g_shift, b_shift);
#else
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 1) != 0) return 2;
  const int32_t d_rb = w * 4, s_rb = w * 2;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      uint64_t offs[2];
      const int32_t max_b = rem_px > 1024 ? 4096 : rem_px * 4;
      const int32_t n = gva_ps_rw(d_va, s_va, max_b, offs);
      if (n <= 0) return 1;
      const int32_t c_px = n >> 2;
      if (c_px <= 0) {
        uint64_t d0 = 0, s0 = 0, s1 = 0;
        if (gva_ps_write(d_va, 4, &d0) < 4) return 1;
        if (gva_ps_read(s_va, 1, &s0) < 1 || gva_ps_read(s_va + 1u, 1, &s1) < 1) return 1;
        const DWORD src_val = (DWORD)back_load_u8(s0) | ((DWORD)back_load_u8(s1) << 8);
        back_store_u32(d0, kwfex_wine_conv_565_to_8888_px(src_val, r_shift, g_shift, b_shift));
        d_va += 4u; s_va += 2u; rem_px -= 1;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t x = 0; x < c_px; ++x) {
        const DWORD src_val = back_load_u16(s + (uint64_t)(x * 2));
        back_store_u32(d + (uint64_t)(x * 4), kwfex_wine_conv_565_to_8888_px(src_val, r_shift, g_shift, b_shift));
      }
      d_va += (uint64_t)(uint32_t)(c_px * 4);
      s_va += (uint64_t)(uint32_t)(c_px * 2);
      rem_px -= c_px;
    }
  }
  return 0;
#endif
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_16_to_8888(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 1) != 0) return 2;
  const int32_t d_rb = w * 4, s_rb = w * 2;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = w;
    while (rem_px > 0) {
      uint64_t offs[2];
      const int32_t max_b = rem_px > 1024 ? 4096 : rem_px * 4;
      const int32_t n = gva_ps_rw(d_va, s_va, max_b, offs);
      if (n <= 0) return 1;
      const int32_t c_px = n >> 2;
      if (c_px <= 0) {
        uint64_t d0 = 0, s0 = 0, s1 = 0;
        if (gva_ps_write(d_va, 4, &d0) < 4) return 1;
        if (gva_ps_read(s_va, 1, &s0) < 1 || gva_ps_read(s_va + 1u, 1, &s1) < 1) return 1;
        const DWORD src_val = (DWORD)back_load_u8(s0) | ((DWORD)back_load_u8(s1) << 8);
        back_store_u32(d0,
            (get_field(src_val, r_shift, r_len) << 16) |
            (get_field(src_val, g_shift, g_len) << 8) |
            get_field(src_val, b_shift, b_len));
        d_va += 4u; s_va += 2u; rem_px -= 1;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t x = 0; x < c_px; ++x) {
        const DWORD src_val = back_load_u16(s + (uint64_t)(x * 2));
        back_store_u32(d + (uint64_t)(x * 4),
            (get_field(src_val, r_shift, r_len) << 16) |
            (get_field(src_val, g_shift, g_len) << 8) |
            get_field(src_val, b_shift, b_len));
      }
      d_va += (uint64_t)(uint32_t)(c_px * 4);
      s_va += (uint64_t)(uint32_t)(c_px * 2);
      rem_px -= c_px;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_24_to_8888(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_convert_24_to_8888_v128(dst_va_row0, src_va_row0, w, h, d_stride, s_stride);
#else
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 4, s_rb = w * 3;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = w;
    while (rem_px > 0) {
      uint64_t offs[2];
      const int32_t max_b = rem_px > 1024 ? 4096 : rem_px * 4;
      const int32_t n = gva_ps_rw(d_va, s_va, max_b, offs);
      if (n <= 0) return 1;
      const int32_t c_px = n >> 2;
      if (c_px <= 0) {
        uint64_t d0 = 0, s0 = 0, s1 = 0, s2 = 0;
        if (gva_ps_write(d_va, 4, &d0) < 4) return 1;
        if (gva_ps_read(s_va, 1, &s0) < 1 || gva_ps_read(s_va + 1u, 1, &s1) < 1 || gva_ps_read(s_va + 2u, 1, &s2) < 1) return 1;
        back_store_u32(d0, kwfex_wine_conv_24_to_8888_px((BYTE)back_load_u8(s2), (BYTE)back_load_u8(s1), (BYTE)back_load_u8(s0)));
        d_va += 4u; s_va += 3u; rem_px -= 1;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t x = 0; x < c_px; ++x) {
        const uint64_t sa = s + (uint64_t)(x * 3);
        const BYTE b = (BYTE)back_load_u8(sa);
        const BYTE g = (BYTE)back_load_u8(sa + 1u);
        const BYTE r = (BYTE)back_load_u8(sa + 2u);
        back_store_u32(d + (uint64_t)(x * 4), kwfex_wine_conv_24_to_8888_px(r, g, b));
      }
      d_va += (uint64_t)(uint32_t)(c_px * 4);
      s_va += (uint64_t)(uint32_t)(c_px * 3);
      rem_px -= c_px;
    }
  }
  return 0;
#endif
}

static inline int32_t z3e_stretch_row_32(
    uint64_t d_va_row, uint64_t s_va_row,
    int32_t dst_w, int32_t src_w,
    const struct kwfex_wine_stretch_params *hp, int h_stretch) {
  const int32_t d_rb = dst_w * 4, s_rb = src_w * 4;
  uint64_t d_off = 0, s_off = 0;
  const int32_t d_n = gva_ps_write(d_va_row, d_rb, &d_off);
  const int32_t s_n = gva_ps_read(s_va_row, s_rb, &s_off);
  if (d_n <= 0 || s_n <= 0) return 1;
  if (d_n >= d_rb && s_n >= s_rb) {
    /* Fast single-page row path with exact backing-offset alias-overlap rejection! */
    if (d_off + (uint64_t)(uint32_t)d_n > s_off && s_off + (uint64_t)(uint32_t)s_n > d_off) return 1;
    int err = hp->err_start;
    int32_t di = 0, si = 0;
    if (h_stretch) {
      for (unsigned int width = hp->length; width; --width) {
        back_store_u32(d_off + (uint64_t)(di * 4), back_load_u32(s_off + (uint64_t)(si * 4)));
        di += hp->dst_inc;
        if (err > 0) { si += hp->src_inc; err += hp->err_add_1; }
        else err += hp->err_add_2;
      }
    } else {
      for (unsigned int width = hp->length; width; --width) {
        back_store_u32(d_off + (uint64_t)(di * 4), back_load_u32(s_off + (uint64_t)(si * 4)));
        si += hp->src_inc;
        if (err > 0) { di += hp->dst_inc; err += hp->err_add_1; }
        else err += hp->err_add_2;
      }
    }
    return 0;
  }
  /* Cross-page row path: re-slice on page boundary with exact backing-offset alias check! */
  uint64_t d_cur_va = d_va_row, d_cur_off = d_off; int32_t d_cur_n = d_n;
  uint64_t s_cur_va = s_va_row, s_cur_off = s_off; int32_t s_cur_n = s_n;
  int err = hp->err_start;
  int32_t di = 0, si = 0;
  for (unsigned int width = hp->length; width; --width) {
    const uint64_t dva = d_va_row + (uint64_t)(di * 4);
    const uint64_t sva = s_va_row + (uint64_t)(si * 4);
    if (dva < d_cur_va || dva + 4u > d_cur_va + (uint64_t)(uint32_t)d_cur_n) {
      d_cur_va = dva;
      d_cur_n = gva_ps_write(dva, d_rb - di * 4, &d_cur_off);
      if (d_cur_n < 4) return 1;
    }
    if (sva < s_cur_va || sva + 4u > s_cur_va + (uint64_t)(uint32_t)s_cur_n) {
      s_cur_va = sva;
      s_cur_n = gva_ps_read(sva, s_rb - si * 4, &s_cur_off);
      if (s_cur_n < 4) return 1;
    }
    const uint64_t doff = d_cur_off + (dva - d_cur_va);
    const uint64_t soff = s_cur_off + (sva - s_cur_va);
    if (d_cur_off + (uint64_t)(uint32_t)d_cur_n > s_cur_off &&
        s_cur_off + (uint64_t)(uint32_t)s_cur_n > d_cur_off) return 1;
    back_store_u32(doff, back_load_u32(soff));
    if (h_stretch) {
      di += hp->dst_inc;
      if (err > 0) { si += hp->src_inc; err += hp->err_add_1; }
      else err += hp->err_add_2;
    } else {
      si += hp->src_inc;
      if (err > 0) { di += hp->dst_inc; err += hp->err_add_1; }
      else err += hp->err_add_2;
    }
  }
  return 0;
}

int32_t kwfex_z3e_stretch_32_scalar(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t dst_w, int32_t dst_h, int32_t d_stride,
    int32_t src_w, int32_t src_h, int32_t s_stride) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, dst_w * 4, dst_h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, src_w * 4, src_h, s_stride);
  if (prc < 0) return prc;
  struct kwfex_wine_stretch_params hp, vp;
  int h_stretch = 0, v_stretch = 0;
  kwfex_wine_init_stretch_params(dst_w, src_w, &hp, &h_stretch);
  kwfex_wine_init_stretch_params(dst_h, src_h, &vp, &v_stretch);
  int32_t dy = 0, sy = 0;
  int verr = vp.err_start;
  for (unsigned int i = 0; i < vp.length; ++i) {
    const uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)dy * (int64_t)d_stride);
    const uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)sy * (int64_t)s_stride);
    const int32_t rc = z3e_stretch_row_32(d_va, s_va, dst_w, src_w, &hp, h_stretch);
    if (rc != 0) return rc;
    if (v_stretch) {
      if (verr > 0) { sy += vp.src_inc; verr += vp.err_add_1; }
      else verr += vp.err_add_2;
      dy += vp.dst_inc;
    } else {
      sy += vp.src_inc;
      if (verr > 0) { dy += vp.dst_inc; verr += vp.err_add_1; }
      else verr += vp.err_add_2;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_stretch_32(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t dst_w, int32_t dst_h, int32_t d_stride,
    int32_t src_w, int32_t src_h, int32_t s_stride) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_stretch_32_v128(
      dst_va_row0, src_va_row0, dst_w, dst_h, d_stride, src_w, src_h, s_stride);
#else
  return kwfex_z3e_stretch_32_scalar(
      dst_va_row0, src_va_row0, dst_w, dst_h, d_stride, src_w, src_h, s_stride);
#endif
}

/* Additive verbatim Wine 11.0 primitives.c convert_to_24 & convert_to_16 (case 32 funcs_8888)
 * with Phase-1 exact <0 preflight, coalesced full-width rows, alias rejection & straddle fallback! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_8888_to_24(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_convert_8888_to_24_v128(dst_va_row0, src_va_row0, w, h, d_stride, s_stride);
#else
  if (w <= 0 || h <= 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 3, s_rb = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      uint64_t offs[2];
      const int32_t max_b = rem_px > 1024 ? 4096 : rem_px * 4;
      const int32_t n = gva_ps_rw(d_va, s_va, max_b, offs);
      if (n <= 0) return 1;
      const int32_t c_px = n >> 2;
      if (c_px <= 0) {
        uint64_t s0 = 0, d0 = 0, d1 = 0, d2 = 0;
        if (gva_ps_read(s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(d_va, 1, &d0) < 1 || gva_ps_write(d_va + 1u, 1, &d1) < 1 || gva_ps_write(d_va + 2u, 1, &d2) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1) || (d2 + 1u > s0 && s0 + 4u > d2)) return 1;
        BYTE bgr[3];
        kwfex_wine_conv_8888_to_24_px(back_load_u32(s0), bgr);
        back_store_u8(d0, bgr[0]);
        back_store_u8(d1, bgr[1]);
        back_store_u8(d2, bgr[2]);
        d_va += 3u; s_va += 4u; rem_px -= 1;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t x = 0; x < c_px; ++x) {
        BYTE bgr[3];
        kwfex_wine_conv_8888_to_24_px(back_load_u32(s + (uint64_t)(x * 4)), bgr);
        const uint64_t da = d + (uint64_t)(x * 3);
        back_store_u8(da, bgr[0]);
        back_store_u8(da + 1u, bgr[1]);
        back_store_u8(da + 2u, bgr[2]);
      }
      d_va += (uint64_t)(uint32_t)(c_px * 3);
      s_va += (uint64_t)(uint32_t)(c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
#endif
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_convert_8888_to_565(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_convert_8888_to_565_v128(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride, r_shift, g_shift, b_shift);
#else
  if (w <= 0 || h <= 0 || (d_stride & 1) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 2, s_rb = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(src_va_row0, s_rb, h, s_stride);
  if (prc < 0) return prc;
  const dib_info dst_meta = { { NULL }, { 0, 0, w, h }, d_stride, BI_BITFIELDS, r_shift, g_shift, b_shift, 5, 6, 5 };
  const int32_t is_contig = (d_stride == d_rb && s_stride == s_rb && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      uint64_t offs[2];
      const int32_t max_b = rem_px > 1024 ? 4096 : rem_px * 4;
      const int32_t n = gva_ps_rw(d_va, s_va, max_b, offs);
      if (n <= 0) return 1;
      const int32_t c_px = n >> 2;
      if (c_px <= 0) {
        uint64_t s0 = 0, d0 = 0, d1 = 0;
        if (gva_ps_read(s_va, 4, &s0) < 4) return 1;
        if (gva_ps_write(d_va, 1, &d0) < 1 || gva_ps_write(d_va + 1u, 1, &d1) < 1) return 1;
        if ((d0 + 1u > s0 && s0 + 4u > d0) || (d1 + 1u > s0 && s0 + 4u > d1)) return 1;
        const WORD px = kwfex_wine_conv_8888_to_16_px(&dst_meta, back_load_u32(s0));
        back_store_u8(d0, px & 0xffu);
        back_store_u8(d1, (px >> 8) & 0xffu);
        d_va += 2u; s_va += 4u; rem_px -= 1;
        continue;
      }
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t x = 0; x < c_px; ++x) {
        back_store_u16(d + (uint64_t)(x * 2), kwfex_wine_conv_8888_to_16_px(&dst_meta, back_load_u32(s + (uint64_t)(x * 4))));
      }
      d_va += (uint64_t)(uint32_t)(c_px * 2);
      s_va += (uint64_t)(uint32_t)(c_px * 4);
      rem_px -= c_px;
    }
  }
  return 0;
#endif
}

/* Internal tail helpers shared with -msimd128 group_e_z3_wine_simd_aux.c (verbatim Wine 11.0 math!). */
uint32_t kwfex_z3e_subpixel_tail_px(uint32_t dpx, uint32_t gpx, uint32_t text_pixel) {
  return kwfex_wine_blend_subpixel_linear((BYTE)(dpx >> 16), (BYTE)(dpx >> 8), (BYTE)dpx, text_pixel, gpx);
}
uint32_t kwfex_z3e_gray_tail_px(uint32_t dpx, uint8_t alpha, uint32_t text_pixel) {
  const uint32_t a3 = (uint32_t)alpha * UINT32_C(0x00010101);
  return kwfex_wine_blend_subpixel_linear((BYTE)(dpx >> 16), (BYTE)(dpx >> 8), (BYTE)dpx, text_pixel, a3);
}
uint32_t kwfex_z3e_conv_8888_to_565_tail_px(uint32_t spx, int32_t r_shift, int32_t g_shift, int32_t b_shift) {
  const dib_info dst_meta = { { NULL }, { 0, 0, 1, 1 }, 2, BI_BITFIELDS, r_shift, g_shift, b_shift, 5, 6, 5 };
  return (uint32_t)kwfex_wine_conv_8888_to_16_px(&dst_meta, spx);
}

/* Additive verbatim Wine 11.0 primitives.c draw_subpixel_glyph_8888 (gamma_ramp == NULL)! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_draw_subpixel_glyph_8888(
    uint64_t dst_va_row0, uint64_t glyph_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t g_stride, uint32_t text_pixel) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_draw_subpixel_glyph_8888_v128(
      dst_va_row0, glyph_va_row0, w, h, d_stride, g_stride, text_pixel);
#else
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (g_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(glyph_va_row0, row_bytes, h, g_stride);
  if (prc < 0) return prc;
  const int32_t is_contig = (d_stride == row_bytes && g_stride == row_bytes && (int64_t)row_bytes * (int64_t)h <= INT32_MAX);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rlen = is_contig ? row_bytes * h : row_bytes;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t g_va = glyph_va_row0 + (uint64_t)((int64_t)y * (int64_t)g_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = gva_ps_rw(d_va, g_va, rem, offs);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], g = offs[1];
      for (int32_t i = 0; i < chunk; i += 4) {
        const uint32_t gpx = back_load_u32(g + (uint64_t)i);
        if (gpx == 0u) continue;
        const uint64_t da = d + (uint64_t)i;
        back_store_u32(da, kwfex_z3e_subpixel_tail_px(back_load_u32(da), gpx, text_pixel));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      g_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
#endif
}

/* Additive verbatim Wine 11.0 8-bit grayscale glyph mask compositing via blend_color /
 * blend_subpixel (alpha_rgb = alpha * 0x00010101; byte 3 preserved iff alpha == 0)! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_draw_gray_glyph_8888(
    uint64_t dst_va_row0, uint64_t mask_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t m_stride, uint32_t text_pixel) {
#ifdef KWFEX_Z3E_V128_DROPIN
  return kwfex_z3e_draw_gray_glyph_8888_v128(
      dst_va_row0, mask_va_row0, w, h, d_stride, m_stride, text_pixel);
#else
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0) return 2;
  const int32_t d_rb = w * 4;
  int32_t prc = z3e_preflight_write_rows(dst_va_row0, d_rb, h, d_stride);
  if (prc < 0) return prc;
  prc = z3e_preflight_read_rows(mask_va_row0, w, h, m_stride);
  if (prc < 0) return prc;
  const int32_t is_contig = (d_stride == d_rb && m_stride == w && (int64_t)w * (int64_t)h <= INT32_MAX / 4);
  const int32_t rows = is_contig ? 1 : h;
  const int32_t rpx = is_contig ? w * h : w;
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t m_va = mask_va_row0 + (uint64_t)((int64_t)y * (int64_t)m_stride);
    int32_t rem_px = rpx;
    while (rem_px > 0) {
      uint64_t offs[2];
      const int32_t max_b = rem_px > 1024 ? 4096 : rem_px * 4;
      const int32_t n = gva_ps_rw(d_va, m_va, max_b, offs);
      if (n <= 0) return 1;
      const int32_t c_px = n >> 2;
      if (c_px <= 0) {
        uint64_t d0 = 0, m0 = 0;
        if (gva_ps_write(d_va, 4, &d0) < 4) return 1;
        if (gva_ps_read(m_va, 1, &m0) < 1) return 1;
        if (d0 + 4u > m0 && m0 + 1u > d0) return 1;
        const uint8_t a = (uint8_t)back_load_u8(m0);
        if (a != 0u) back_store_u32(d0, kwfex_z3e_gray_tail_px(back_load_u32(d0), a, text_pixel));
        d_va += 4u; m_va += 1u; rem_px -= 1;
        continue;
      }
      const uint64_t d = offs[0], m = offs[1];
      for (int32_t x = 0; x < c_px; ++x) {
        const uint8_t a = (uint8_t)back_load_u8(m + (uint64_t)x);
        if (a == 0u) continue;
        const uint64_t da = d + (uint64_t)(x * 4);
        back_store_u32(da, kwfex_z3e_gray_tail_px(back_load_u32(da), a, text_pixel));
      }
      d_va += (uint64_t)(uint32_t)(c_px * 4);
      m_va += (uint64_t)(uint32_t)c_px;
      rem_px -= c_px;
    }
  }
  return 0;
#endif
}

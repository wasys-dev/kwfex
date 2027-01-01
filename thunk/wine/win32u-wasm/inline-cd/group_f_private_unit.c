/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Group F (Pure Private-Memory Wasm Ceiling) for unmodified Wine 11.0 (db11d0fe)
 * primitives.c blend_rects_8888 & solid_rects_32 — zero GuestVA wrappers,
 * compiled BOTH scalar (-O2) AND auto-vectorized (-O2 -msimd128) so CI
 * measures honestly how many real v128 pixel ops Clang emits when loops are
 * NOT blocked by per-pixel helper calls.
 */
#include <stddef.h>
#include <stdint.h>

#include "../kwfex_wine_win32u_abi.h"

typedef uint8_t  BYTE;
typedef uint16_t WORD;
typedef uint32_t DWORD;
typedef int32_t  BOOL;
typedef int32_t  LONG;

#define BI_RGB       KWFEX_WINE_BI_RGB
#define BI_BITFIELDS KWFEX_WINE_BI_BITFIELDS
#define AC_SRC_ALPHA KWFEX_WINE_AC_SRC_ALPHA

typedef struct { BYTE rgbBlue, rgbGreen, rgbRed, rgbReserved; } RGBQUAD;
typedef struct { LONG left, top, right, bottom; } RECT;
typedef struct { LONG x, y; } POINT;
typedef struct { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; } BLENDFUNCTION;
typedef struct { void *ptr; } dib_bits_t;
typedef struct {
  dib_bits_t bits;
  RECT rect;
  int32_t bit_count;
  int32_t stride;
  uint32_t compression;
  int red_shift, green_shift, blue_shift;
  int red_len, green_len, blue_len;
  const RGBQUAD *color_table;
  int color_table_size;
} dib_info;

static inline int IsRectEmpty(const RECT *r) { return r->left >= r->right || r->top >= r->bottom; }
static inline const RGBQUAD *get_dib_color_table(const dib_info *d) { return d->color_table; }
static inline void memset_32(DWORD *start, DWORD val, DWORD size) {
  for (DWORD i = 0u; i < size; ++i) start[i] = val;
}
#define assert(cond) ((void)0)

extern void *memcpy(void *dst, const void *src, size_t n);
extern void *memset(void *dst, int c, size_t n);

#include "wine_dib_blend_native.inc"
#include "wine_dib_rop_subset.inc"
#include "wine_dib_convert_subset.inc"
#include "wine_dib_rev_convert_subset.inc"
#include "wine_dib_text_subset.inc"
#include "wine_dib_stretch_subset.inc"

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

/* Bounded private memory 0 buffers (256x256x4 = 262,144 B per surface for multi-size ablation!). */
#define F_BUF_CAP 262144u
static _Alignas(16) uint8_t g_f_dst[F_BUF_CAP];
static _Alignas(16) uint8_t g_f_src[F_BUF_CAP];

__attribute__((visibility("default")))
uint8_t *kwfex_f_dst_ptr(void) { return g_f_dst; }

__attribute__((visibility("default")))
uint8_t *kwfex_f_src_ptr(void) { return g_f_src; }

__attribute__((visibility("default")))
uint32_t kwfex_f_blend_8888(int32_t w, int32_t h, int32_t stride, uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (uint64_t)stride * (uint64_t)h > F_BUF_CAP) return 1u;
  dib_info dst = { { g_f_dst }, { 0, 0, w, h }, 32, stride, BI_RGB, 16, 8, 0, 8, 8, 8, NULL, 0 };
  dib_info src = { { g_f_src }, { 0, 0, w, h }, 32, stride, BI_RGB, 16, 8, 0, 8, 8, 8, NULL, 0 };
  RECT rc = { 0, 0, w, h };
  POINT off = { 0, 0 };
  BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  blend_rects_8888(&dst, 1, &rc, &src, &off, bf);
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_solid_32(int32_t w, int32_t h, int32_t stride, uint32_t rop_and, uint32_t rop_xor) {
  if (w <= 0 || h <= 0 || (uint64_t)stride * (uint64_t)h > F_BUF_CAP) return 1u;
  dib_info dst = { { g_f_dst }, { 0, 0, w, h }, 32, stride, BI_RGB, 16, 8, 0, 8, 8, 8, NULL, 0 };
  RECT rc = { 0, 0, w, h };
  solid_rects_32(&dst, 1, &rc, rop_and, rop_xor);
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_copy_rect_32(int32_t w, int32_t h, int32_t stride) {
  if (w <= 0 || h <= 0 || (uint64_t)stride * (uint64_t)h > F_BUF_CAP) return 1u;
  const size_t row_bytes = (size_t)w * 4u;
  for (int32_t y = 0; y < h; ++y) {
    __builtin_memcpy(g_f_dst + (size_t)y * (size_t)stride, g_f_src + (size_t)y * (size_t)stride, row_bytes);
  }
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_blend_32(int32_t w, int32_t h, int32_t stride, uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (uint64_t)stride * (uint64_t)h > F_BUF_CAP) return 1u;
  dib_info dst = { { g_f_dst }, { 0, 0, w, h }, 32, stride, BI_BITFIELDS, 16, 8, 0, 8, 8, 8, NULL, 0 };
  dib_info src = { { g_f_src }, { 0, 0, w, h }, 32, stride, BI_RGB, 16, 8, 0, 8, 8, 8, NULL, 0 };
  RECT rc = { 0, 0, w, h };
  POINT off = { 0, 0 };
  BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  blend_rects_32(&dst, 1, &rc, &src, &off, bf);
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_rop_copy_32(int32_t w, int32_t h, int32_t stride, int32_t rop2) {
  if (w <= 0 || h <= 0 || (uint64_t)stride * (uint64_t)h > F_BUF_CAP || rop2 < 1 || rop2 > 16) return 1u;
  if (rop2 == R2_COPYPEN) return kwfex_f_copy_rect_32(w, h, stride);
  if (rop2 == R2_NOP) return 0u;
  DWORD *dp = (DWORD *)g_f_dst;
  const DWORD *sp = (const DWORD *)g_f_src;
  const int ds = stride / 4;
  switch (rop2) {
#define LOOP(op) for (int32_t y = 0; y < h; ++y) { for (int32_t x = 0; x < w; ++x) { DWORD *d = dp + y * ds + x; const DWORD *s = sp + y * ds + x; (void)d; (void)s; op; } }
    ROPS_WITHOUT_COPY(d[0], s[0])
#undef LOOP
    default: return 1u;
  }
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_convert_555_to_8888(int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  if (w <= 0 || h <= 0 || (uint64_t)d_stride * (uint64_t)h > F_BUF_CAP || (uint64_t)s_stride * (uint64_t)h > F_BUF_CAP) return 1u;
  for (int32_t y = 0; y < h; ++y) {
    DWORD *dp = (DWORD *)(g_f_dst + (size_t)y * (size_t)d_stride);
    const WORD *sp = (const WORD *)(g_f_src + (size_t)y * (size_t)s_stride);
    for (int32_t x = 0; x < w; ++x) dp[x] = kwfex_wine_conv_555_to_8888_px(sp[x]);
  }
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_convert_565_to_8888(int32_t w, int32_t h, int32_t d_stride, int32_t s_stride, int32_t r_shift, int32_t g_shift, int32_t b_shift) {
  if (w <= 0 || h <= 0 || (uint64_t)d_stride * (uint64_t)h > F_BUF_CAP || (uint64_t)s_stride * (uint64_t)h > F_BUF_CAP) return 1u;
  for (int32_t y = 0; y < h; ++y) {
    DWORD *dp = (DWORD *)(g_f_dst + (size_t)y * (size_t)d_stride);
    const WORD *sp = (const WORD *)(g_f_src + (size_t)y * (size_t)s_stride);
    for (int32_t x = 0; x < w; ++x) dp[x] = kwfex_wine_conv_565_to_8888_px(sp[x], r_shift, g_shift, b_shift);
  }
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_convert_24_to_8888(int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  if (w <= 0 || h <= 0 || (uint64_t)d_stride * (uint64_t)h > F_BUF_CAP || (uint64_t)s_stride * (uint64_t)h > F_BUF_CAP) return 1u;
  for (int32_t y = 0; y < h; ++y) {
    DWORD *dp = (DWORD *)(g_f_dst + (size_t)y * (size_t)d_stride);
    const BYTE *sp = (const BYTE *)(g_f_src + (size_t)y * (size_t)s_stride);
    for (int32_t x = 0; x < w; ++x) dp[x] = kwfex_wine_conv_24_to_8888_px(sp[x * 3 + 2], sp[x * 3 + 1], sp[x * 3]);
  }
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_stretch_32(int32_t dst_w, int32_t dst_h, int32_t d_stride, int32_t src_w, int32_t src_h, int32_t s_stride) {
  if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0 ||
      (d_stride & 3) != 0 || (s_stride & 3) != 0 ||
      (uint64_t)d_stride * (uint64_t)dst_h > F_BUF_CAP ||
      (uint64_t)s_stride * (uint64_t)src_h > F_BUF_CAP) return 1u;
  struct kwfex_wine_stretch_params hp, vp;
  int h_stretch = 0, v_stretch = 0;
  kwfex_wine_init_stretch_params(dst_w, src_w, &hp, &h_stretch);
  kwfex_wine_init_stretch_params(dst_h, src_h, &vp, &v_stretch);
  int32_t dy = 0, sy = 0;
  int verr = vp.err_start;
  for (unsigned int i = 0; i < vp.length; ++i) {
    DWORD *dp = (DWORD *)(g_f_dst + (size_t)dy * (size_t)d_stride);
    const DWORD *sp = (const DWORD *)(g_f_src + (size_t)sy * (size_t)s_stride);
    if (h_stretch) kwfex_wine_stretch_row_32(dp, sp, &hp);
    else kwfex_wine_shrink_row_32(dp, sp, &hp);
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
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_convert_8888_to_24(int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  if (w <= 0 || h <= 0 || (uint64_t)d_stride * (uint64_t)h > F_BUF_CAP || (uint64_t)s_stride * (uint64_t)h > F_BUF_CAP) return 1u;
  for (int32_t y = 0; y < h; ++y) {
    BYTE *dp = g_f_dst + (size_t)y * (size_t)d_stride;
    const DWORD *sp = (const DWORD *)(g_f_src + (size_t)y * (size_t)s_stride);
    for (int32_t x = 0; x < w; ++x) kwfex_wine_conv_8888_to_24_px(sp[x], dp + x * 3);
  }
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_convert_8888_to_565(int32_t w, int32_t h, int32_t d_stride, int32_t s_stride, int32_t r_shift, int32_t g_shift, int32_t b_shift) {
  if (w <= 0 || h <= 0 || (uint64_t)d_stride * (uint64_t)h > F_BUF_CAP || (uint64_t)s_stride * (uint64_t)h > F_BUF_CAP) return 1u;
  const dib_info dst_meta = { { g_f_dst }, { 0, 0, w, h }, 16, d_stride, BI_BITFIELDS, r_shift, g_shift, b_shift, 5, 6, 5, NULL, 0 };
  for (int32_t y = 0; y < h; ++y) {
    WORD *dp = (WORD *)(g_f_dst + (size_t)y * (size_t)d_stride);
    const DWORD *sp = (const DWORD *)(g_f_src + (size_t)y * (size_t)s_stride);
    for (int32_t x = 0; x < w; ++x) dp[x] = kwfex_wine_conv_8888_to_16_px(&dst_meta, sp[x]);
  }
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_draw_subpixel_glyph_8888(int32_t w, int32_t h, int32_t d_stride, int32_t g_stride, uint32_t text_pixel) {
  if (w <= 0 || h <= 0 || (uint64_t)d_stride * (uint64_t)h > F_BUF_CAP || (uint64_t)g_stride * (uint64_t)h > F_BUF_CAP) return 1u;
  for (int32_t y = 0; y < h; ++y) {
    DWORD *dp = (DWORD *)(g_f_dst + (size_t)y * (size_t)d_stride);
    const DWORD *gp = (const DWORD *)(g_f_src + (size_t)y * (size_t)g_stride);
    for (int32_t x = 0; x < w; ++x) {
      if (gp[x] == 0u) continue;
      dp[x] = kwfex_wine_blend_subpixel_linear((BYTE)(dp[x] >> 16), (BYTE)(dp[x] >> 8), (BYTE)dp[x], text_pixel, gp[x]);
    }
  }
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_f_convert_1_to_8888(int32_t w, int32_t h, int32_t d_stride, int32_t s_stride, uint32_t c0, uint32_t c1) {
  if (w <= 0 || h <= 0 || (uint64_t)d_stride * (uint64_t)h > F_BUF_CAP || (uint64_t)s_stride * (uint64_t)h > F_BUF_CAP) return 1u;
  for (int32_t y = 0; y < h; ++y) {
    DWORD *dp = (DWORD *)(g_f_dst + (size_t)y * (size_t)d_stride);
    const BYTE *sp = g_f_src + (size_t)y * (size_t)s_stride;
    for (int32_t x = 0; x < w; ++x) dp[x] = (sp[x >> 3] & (0x80u >> (x & 7))) ? c1 : c0;
  }
  return 0u;
}

__attribute__((used))
void *memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0u; i < n; ++i) d[i] = s[i];
  return dst;
}
__attribute__((used))
void *memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst; const uint8_t b = (uint8_t)(unsigned int)c;
  for (size_t i = 0u; i < n; ++i) d[i] = b;
  return dst;
}

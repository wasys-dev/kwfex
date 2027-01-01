/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Native ground-truth oracle for all 7 unmodified Wine 11.0 (db11d0fe)
 * primitives.c loops emitted by extract_wine_blend_guestva.py --native:
 *   1 = blend_rects_8888, 2 = blend_rects_32, 3 = blend_rects_24,
 *   4 = blend_rects_555,  5 = blend_rects_16,
 *   6 = blend_rects_8 (indexed palette), 7 = solid_rects_32 (fill/ROP).
 */
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static inline int IsRectEmpty(const RECT *r) {
  return r->left >= r->right || r->top >= r->bottom;
}
static inline const RGBQUAD *get_dib_color_table(const dib_info *d) {
  return d->color_table;
}
static inline void memset_32(DWORD *start, DWORD val, DWORD size) {
  while (size--) *start++ = val;
}

#include "wine_dib_blend_native.inc"

static void fill_dib(dib_info *d, uint8_t *row0, const kwfex_wine_dib_surface_v1 *s, const RGBQUAD *ct, int ct_sz) {
  d->bits.ptr = row0;
  d->rect.left = 0; d->rect.top = 0; d->rect.right = s->width; d->rect.bottom = s->height;
  d->bit_count = (int32_t)s->bit_count;
  d->stride = s->stride; d->compression = s->compression;
  d->red_shift = (int)s->red_shift; d->green_shift = (int)s->green_shift; d->blue_shift = (int)s->blue_shift;
  d->red_len = (int)s->red_len; d->green_len = (int)s->green_len; d->blue_len = (int)s->blue_len;
  d->color_table = ct; d->color_table_size = ct_sz;
}

int main(void) {
  kwfex_wine_blend_req_v1 req;
  if (fread(&req, sizeof(req), 1, stdin) != 1) return 2;
  uint32_t src_len = 0, dst_len = 0, src_row0 = 0, dst_row0 = 0;
  if (fread(&src_len, 4, 1, stdin) != 1 || fread(&dst_len, 4, 1, stdin) != 1 ||
      fread(&src_row0, 4, 1, stdin) != 1 || fread(&dst_row0, 4, 1, stdin) != 1) return 3;
  kwfex_wine_rect_v1 in_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  RECT rects[KWFEX_WINE_BLEND_MAX_RECTS];
  if (req.num_rects > KWFEX_WINE_BLEND_MAX_RECTS) return 4;
  if (req.num_rects > 0 && fread(in_rects, sizeof(kwfex_wine_rect_v1), req.num_rects, stdin) != req.num_rects) return 5;
  for (uint32_t i = 0; i < req.num_rects; ++i) {
    rects[i].left = in_rects[i].left; rects[i].top = in_rects[i].top;
    rects[i].right = in_rects[i].right; rects[i].bottom = in_rects[i].bottom;
  }
  uint8_t *src_buf = (uint8_t *)malloc(src_len ? src_len : 1u);
  uint8_t *dst_buf = (uint8_t *)malloc(dst_len ? dst_len : 1u);
  if (!src_buf || !dst_buf) return 6;
  if (src_len > 0 && fread(src_buf, 1, src_len, stdin) != src_len) return 7;
  if (dst_len > 0 && fread(dst_buf, 1, dst_len, stdin) != dst_len) return 8;

  RGBQUAD ct_buf[256];
  int ct_sz = 0;
  if (req.variant == 6u || req.variant == 8u || req.variant == 12u) {
    uint32_t sz = 0u;
    if (fread(&sz, 4, 1, stdin) != 1 || sz == 0u || sz > 256u) return 11;
    if (fread(ct_buf, sizeof(RGBQUAD), sz, stdin) != sz) return 12;
    ct_sz = (int)sz;
  }

  dib_info dst_dib, src_dib;
  fill_dib(&dst_dib, dst_buf + dst_row0, &req.dst, ct_sz ? ct_buf : NULL, ct_sz);
  fill_dib(&src_dib, src_buf + src_row0, &req.src, NULL, 0);
  POINT off = { req.offset_x, req.offset_y };
  BLENDFUNCTION bf = { req.blend_op, req.blend_flags, req.source_constant_alpha, req.alpha_format };

  uint32_t rc = 0u;
  if (req.variant == 1u) blend_rects_8888(&dst_dib, (int)req.num_rects, rects, &src_dib, &off, bf);
  else if (req.variant == 2u) blend_rects_32(&dst_dib, (int)req.num_rects, rects, &src_dib, &off, bf);
  else if (req.variant == 3u) blend_rects_24(&dst_dib, (int)req.num_rects, rects, &src_dib, &off, bf);
  else if (req.variant == 4u) blend_rects_555(&dst_dib, (int)req.num_rects, rects, &src_dib, &off, bf);
  else if (req.variant == 5u) blend_rects_16(&dst_dib, (int)req.num_rects, rects, &src_dib, &off, bf);
  else if (req.variant == 6u) blend_rects_8(&dst_dib, (int)req.num_rects, rects, &src_dib, &off, bf);
  else if (req.variant == 7u) solid_rects_32(&dst_dib, (int)req.num_rects, rects, (DWORD)req.offset_x, (DWORD)req.offset_y);
  else if (req.variant == 8u) blend_rects_4(&dst_dib, (int)req.num_rects, rects, &src_dib, &off, bf);
  else if (req.variant == 9u && req.num_rects == 1u) {
    /* Exact copy_rect_32 R2_COPYPEN scanline copy. */
    const int l = rects[0].left, t = rects[0].top, r = rects[0].right, b = rects[0].bottom;
    const size_t row_bytes = (size_t)(r - l) * 4u;
    uint8_t *dp = dst_buf + dst_row0 + (ptrdiff_t)t * req.dst.stride + l * 4;
    const uint8_t *sp = src_buf + src_row0 + (ptrdiff_t)(t + req.offset_y) * req.src.stride + (l + req.offset_x) * 4;
    for (int y = t; y < b; ++y, dp += req.dst.stride, sp += req.src.stride) memmove(dp, sp, row_bytes);
  }
  else if (req.variant == 10u && req.num_rects >= 1u) {
    /* Exact Win32 GDI BitBlt ROP3 common modes (SRCAND=0x88, SRCPAINT=0xEE, SRCINVERT=0x66,
     * NOTSRCCOPY=0x33, DSTINVERT=0x55, PATCOPY=0xF0 with pat_color packed in offset_x). */
    const uint32_t rop3 = (uint32_t)req.source_constant_alpha;
    const uint32_t pat = (uint32_t)req.offset_x;
    for (uint32_t ri = 0u; ri < req.num_rects && !rc; ++ri) {
      const int l = rects[ri].left, t = rects[ri].top, r = rects[ri].right, b = rects[ri].bottom;
      uint8_t *dp = dst_buf + dst_row0 + (ptrdiff_t)t * req.dst.stride + l * 4;
      const uint8_t *sp = src_buf + src_row0 + (ptrdiff_t)t * req.src.stride + l * 4;
      for (int y = t; y < b && !rc; ++y, dp += req.dst.stride, sp += req.src.stride) {
        uint32_t *d32 = (uint32_t *)dp;
        const uint32_t *s32 = (const uint32_t *)sp;
        for (int x = 0; x < (r - l); ++x) {
          const uint32_t d = d32[x], s = s32[x];
          if (rop3 == 0x88u) d32[x] = d & s;
          else if (rop3 == 0xEEu) d32[x] = d | s;
          else if (rop3 == 0x66u) d32[x] = d ^ s;
          else if (rop3 == 0x33u) d32[x] = ~s;
          else if (rop3 == 0x55u) d32[x] = ~d;
          else if (rop3 == 0xC0u) d32[x] = s & pat;
          else if (rop3 == 0xF0u) d32[x] = pat;
          else { rc = 1u; break; }
        }
      }
    }
  }
  else if (req.variant == 11u && req.num_rects >= 1u) {
    /* Exact 24bpp BGR888 solid_24 (sca=0, color in offset_x) & copy_rect_24 (sca=1). */
    for (uint32_t ri = 0u; ri < req.num_rects && !rc; ++ri) {
      const int l = rects[ri].left, t = rects[ri].top, r = rects[ri].right, b = rects[ri].bottom;
      const int w = r - l;
      uint8_t *dp = dst_buf + dst_row0 + (ptrdiff_t)t * req.dst.stride + l * 3;
      if (req.source_constant_alpha == 0u) {
        const uint32_t col = (uint32_t)req.offset_x;
        const uint8_t pb = (uint8_t)(col & 0xffu), pg = (uint8_t)((col >> 8) & 0xffu), pr = (uint8_t)((col >> 16) & 0xffu);
        for (int y = t; y < b; ++y, dp += req.dst.stride) {
          for (int x = 0; x < w; ++x) { dp[x * 3] = pb; dp[x * 3 + 1] = pg; dp[x * 3 + 2] = pr; }
        }
      } else if (req.source_constant_alpha == 1u) {
        const uint8_t *sp = src_buf + src_row0 + (ptrdiff_t)t * req.src.stride + l * 3;
        for (int y = t; y < b; ++y, dp += req.dst.stride, sp += req.src.stride) memmove(dp, sp, (size_t)w * 3u);
      } else rc = 1u;
    }
  }
  else if (req.variant == 12u && req.num_rects >= 1u) {
    /* Exact 1:1 8bpp PAL8 -> 32bpp XRGB8888 (rgbReserved masked to 0x00). */
    for (uint32_t ri = 0u; ri < req.num_rects; ++ri) {
      const int l = rects[ri].left, t = rects[ri].top, r = rects[ri].right, b = rects[ri].bottom;
      const int w = r - l;
      uint8_t *dp = dst_buf + dst_row0 + (ptrdiff_t)t * req.dst.stride + l * 4;
      const uint8_t *sp = src_buf + src_row0 + (ptrdiff_t)t * req.src.stride + l;
      for (int y = t; y < b; ++y, dp += req.dst.stride, sp += req.src.stride) {
        uint32_t *d32 = (uint32_t *)dp;
        for (int x = 0; x < w; ++x) {
          const RGBQUAD q = ct_buf[sp[x]];
          d32[x] = (uint32_t)q.rgbBlue | ((uint32_t)q.rgbGreen << 8) | ((uint32_t)q.rgbRed << 16);
        }
      }
    }
  }
  else if (req.variant == 13u && req.num_rects == 1u) {
    /* Exact Wine 11.0 primitives.c convert_to_8888 cross-depth conversions:
     *   sca=0: 16bpp RGB555 -> XRGB8888
     *   sca=1: 16bpp RGB565 -> XRGB8888
     *   sca=2: 24bpp BGR888 -> XRGB8888 */
    const int w = rects[0].right - rects[0].left;
    const int h = rects[0].bottom - rects[0].top;
    uint8_t *dp = dst_buf + dst_row0;
    const uint8_t *sp = src_buf + src_row0;
    for (int y = 0; y < h; ++y, dp += req.dst.stride, sp += req.src.stride) {
      uint32_t *d32 = (uint32_t *)dp;
      if (req.source_constant_alpha == 0u) {
        const uint16_t *s16 = (const uint16_t *)sp;
        for (int x = 0; x < w; ++x) {
          const uint32_t v = s16[x];
          d32[x] = ((v << 9) & 0x00f80000u) | ((v << 4) & 0x00070000u) |
                   ((v << 6) & 0x0000f800u) | ((v << 1) & 0x00000700u) |
                   ((v << 3) & 0x000000f8u) | ((v >> 2) & 0x00000007u);
        }
      } else if (req.source_constant_alpha == 1u) {
        const uint16_t *s16 = (const uint16_t *)sp;
        for (int x = 0; x < w; ++x) {
          const uint32_t v = s16[x];
          const uint32_t rs = v >> 11, gs = v >> 5, bs = v;
          d32[x] = ((rs << 19) & 0x00f80000u) | ((rs << 14) & 0x00070000u) |
                   ((gs << 10) & 0x0000fc00u) | ((gs << 4)  & 0x00000300u) |
                   ((bs << 3)  & 0x000000f8u) | ((bs >> 2)  & 0x00000007u);
        }
      } else if (req.source_constant_alpha == 2u) {
        for (int x = 0; x < w; ++x) {
          d32[x] = (uint32_t)sp[x * 3] | ((uint32_t)sp[x * 3 + 1] << 8) | ((uint32_t)sp[x * 3 + 2] << 16);
        }
      } else if (req.source_constant_alpha == 3u) {
        const uint32_t *s32 = (const uint32_t *)sp;
        for (int x = 0; x < w; ++x) {
          const uint32_t px = s32[x];
          dp[x * 3] = (uint8_t)(px & 0xffu);
          dp[x * 3 + 1] = (uint8_t)((px >> 8) & 0xffu);
          dp[x * 3 + 2] = (uint8_t)((px >> 16) & 0xffu);
        }
      } else { rc = 1u; break; }
    }
  }
  else if (req.variant == 14u && req.num_rects >= 1u) {
    /* Exact 16bpp solid_16 (sca=0, color16 in offset_x) & copy_rect_16 (sca=1, memmove overlap-safe with offset_x/y). */
    for (uint32_t ri = 0u; ri < req.num_rects; ++ri) {
      const int l = rects[ri].left, t = rects[ri].top, r = rects[ri].right, b = rects[ri].bottom;
      const int w = r - l;
      uint8_t *dp = dst_buf + dst_row0 + (ptrdiff_t)t * req.dst.stride + l * 2;
      if (req.source_constant_alpha == 0u) {
        const uint16_t col = (uint16_t)((uint32_t)req.offset_x & 0xffffu);
        for (int y = t; y < b; ++y, dp += req.dst.stride) {
          uint16_t *d16 = (uint16_t *)dp;
          for (int x = 0; x < w; ++x) d16[x] = col;
        }
      } else if (req.source_constant_alpha == 1u) {
        const uint8_t *sp = src_buf + src_row0 + (ptrdiff_t)(t + req.offset_y) * req.src.stride + (l + req.offset_x) * 2;
        const int rev_y = (req.dst.stride < 0) ? (dp < sp) : (dp > sp);
        const size_t rb = (size_t)w * 2u;
        for (int yi = 0; yi < (b - t); ++yi) {
          const int y = rev_y ? (b - t - 1 - yi) : yi;
          memmove(dp + (ptrdiff_t)y * req.dst.stride, sp + (ptrdiff_t)y * req.src.stride, rb);
        }
      } else { rc = 1u; break; }
    }
  }
  else if (req.variant == 15u && req.num_rects == 1u) {
    /* Exact PatBlt 8x8 monochrome hatch brush (fg in offset_x, bg in offset_y, opaque=sca,
     * pat_lo32 in dst.red_mask, pat_hi32 in dst.green_mask, ox=src.red_mask, oy=src.green_mask). */
    const int l = rects[0].left, t = rects[0].top, r = rects[0].right, b = rects[0].bottom;
    const uint64_t pat = (uint64_t)req.dst.red_mask | ((uint64_t)req.dst.green_mask << 32);
    const uint32_t fg = (uint32_t)req.offset_x, bg = (uint32_t)req.offset_y;
    const int opaque = (int)req.source_constant_alpha;
    const int32_t ox = (int32_t)req.src.red_mask, oy = (int32_t)req.src.green_mask;
    uint8_t *dp = dst_buf + dst_row0 + (ptrdiff_t)t * req.dst.stride + l * 4;
    for (int y = t; y < b; ++y, dp += req.dst.stride) {
      const uint32_t ry = (uint32_t)((y - oy) & 7);
      const uint32_t rm = (uint32_t)((pat >> (ry * 8u)) & 0xffu);
      uint32_t *d32 = (uint32_t *)dp;
      for (int x = 0; x < (r - l); ++x) {
        const uint32_t cx = (uint32_t)((x - ox) & 7);
        if ((rm >> (7u - cx)) & 1u) d32[x] = fg;
        else if (opaque) d32[x] = bg;
      }
    }
  }
  else if (req.variant == 16u && req.num_rects == 1u) {
    /* Exact GdiTransparentBlt 32bpp color-key (key RGB in offset_x, byte3 preserved on match). */
    const int l = rects[0].left, t = rects[0].top, r = rects[0].right, b = rects[0].bottom;
    const uint32_t key = (uint32_t)req.offset_x & 0x00ffffffu;
    uint8_t *dp = dst_buf + dst_row0 + (ptrdiff_t)t * req.dst.stride + l * 4;
    const uint8_t *sp = src_buf + src_row0 + (ptrdiff_t)t * req.src.stride + l * 4;
    for (int y = t; y < b; ++y, dp += req.dst.stride, sp += req.src.stride) {
      uint32_t *d32 = (uint32_t *)dp;
      const uint32_t *s32 = (const uint32_t *)sp;
      for (int x = 0; x < (r - l); ++x) {
        const uint32_t px = s32[x];
        if ((px & 0x00ffffffu) != key) d32[x] = px;
      }
    }
  }
  else if ((req.variant == 17u || req.variant == 18u) && req.num_rects == 1u) {
    /* Exact Wine Bresenham DDA (matching z3e_dda_t):
     *   variant 17u: blend_stretch_8888 (blend_op=0) & blend_stretch_32 (blend_op=1)
     *   variant 18u: stretch_565_to_8888_32 */
    const int dw = req.dst.width, dh = req.dst.height;
    const int sw = req.src.width, sh = req.src.height;
    typedef struct { int err, a1, a2, len, st, i, s, d; } o_dda_t;
    o_dda_t vp;
    if (sh > dh) { vp.err = 3*dh - 2*sh; vp.a1 = 2*dh - 2*sh; vp.a2 = 2*dh; vp.len = sh; vp.st = 0; }
    else         { vp.err = 3*sh - 2*dh; vp.a1 = 2*sh - 2*dh; vp.a2 = 2*sh; vp.len = dh; vp.st = 1; }
    vp.i = vp.s = vp.d = 0;
    const size_t sbpp = (req.variant == 18u) ? 2u : 4u;
    uint8_t *row_tmp = (uint8_t *)malloc((size_t)dw * sbpp);
    if (!row_tmp) return 13;
    for (int dy = 0; dy < dh; ++dy) {
      int sy = vp.s;
      if (vp.st) { if (vp.err > 0) { vp.s++; vp.err += vp.a1; } else vp.err += vp.a2; vp.d++; vp.i++; }
      else {
        sy = vp.s - 1;
        while (vp.i < vp.len) {
          int cs = vp.s++; int last = (vp.i == vp.len - 1); int emit = (vp.err > 0) || last;
          if (vp.err > 0) { vp.d++; vp.err += vp.a1; } else vp.err += vp.a2;
          vp.i++;
          if (emit) { sy = cs; break; }
        }
      }
      if (sy < 0) sy = 0; else if (sy >= sh) sy = sh - 1;
      const uint8_t *srow = src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride;
      o_dda_t hp;
      if (sw > dw) { hp.err = 3*dw - 2*sw; hp.a1 = 2*dw - 2*sw; hp.a2 = 2*dw; hp.len = sw; hp.st = 0; }
      else         { hp.err = 3*sw - 2*dw; hp.a1 = 2*sw - 2*dw; hp.a2 = 2*sw; hp.len = dw; hp.st = 1; }
      hp.i = hp.s = hp.d = 0;
      for (int dx = 0; dx < dw; ++dx) {
        int sx = hp.s;
        if (hp.st) { if (hp.err > 0) { hp.s++; hp.err += hp.a1; } else hp.err += hp.a2; hp.d++; hp.i++; }
        else {
          sx = hp.s - 1;
          while (hp.i < hp.len) {
            int cs = hp.s++; int last = (hp.i == hp.len - 1); int emit = (hp.err > 0) || last;
            if (hp.err > 0) { hp.d++; hp.err += hp.a1; } else hp.err += hp.a2;
            hp.i++;
            if (emit) { sx = cs; break; }
          }
        }
        if (sx < 0) sx = 0; else if (sx >= sw) sx = sw - 1;
        memcpy(row_tmp + (size_t)dx * sbpp, srow + (size_t)sx * sbpp, sbpp);
      }
      uint8_t *drow = dst_buf + dst_row0 + (ptrdiff_t)dy * req.dst.stride;
      if (req.variant == 18u) {
        const uint16_t *s16 = (const uint16_t *)row_tmp;
        uint32_t *d32 = (uint32_t *)drow;
        for (int dx = 0; dx < dw; ++dx) {
          const uint32_t v = s16[dx];
          const uint32_t rs = v >> 11, gs = v >> 5, bs = v;
          d32[dx] = ((rs << 19) & 0x00f80000u) | ((rs << 14) & 0x00070000u) |
                    ((gs << 10) & 0x0000fc00u) | ((gs << 4)  & 0x00000300u) |
                    ((bs << 3)  & 0x000000f8u) | ((bs >> 2)  & 0x00000007u);
        }
      } else {
        dib_info dd = dst_dib, sd = src_dib;
        dd.bits.ptr = drow; dd.rect.left = 0; dd.rect.top = 0; dd.rect.right = dw; dd.rect.bottom = 1; dd.stride = dw * 4;
        sd.bits.ptr = row_tmp; sd.rect.left = 0; sd.rect.top = 0; sd.rect.right = dw; sd.rect.bottom = 1; sd.stride = dw * 4;
        RECT r1 = { 0, 0, dw, 1 };
        POINT p0 = { 0, 0 };
        if (req.blend_op == 0u) blend_rects_8888(&dd, 1, &r1, &sd, &p0, bf);
        else blend_rects_32(&dd, 1, &r1, &sd, &p0, bf);
      }
    }
    free(row_tmp);
  }
  else if (req.variant == 19u && req.num_rects == 1u) {
    /* Exact GRADIENT_FILL_TRIANGLE integer barycentric oracle matching gradient_fill_triangle_32_bsc:
     *   dst.width=bounds_w, dst.height=bounds_h, dst.stride=d_stride,
     *   dst.red_mask=c0, dst.green_mask=c1, dst.blue_mask=c2,
     *   rects[0]={x0,y0,x1,y1}, offset_x=x2, offset_y=y2. */
    const int bw = req.dst.width, bh = req.dst.height;
    int32_t x0 = rects[0].left, y0 = rects[0].top;
    int32_t x1 = rects[0].right, y1 = rects[0].bottom;
    int32_t x2 = req.offset_x, y2 = req.offset_y;
    uint32_t c0 = req.dst.red_mask, c1 = req.dst.green_mask, c2 = req.dst.blue_mask;
    if (bw > 0 && bh > 0) {
      int64_t area = (int64_t)(x1 - x0) * (int64_t)(y2 - y0) - (int64_t)(y1 - y0) * (int64_t)(x2 - x0);
      if (area != 0) {
        if (area < 0) {
          int32_t tx = x1, ty = y1; uint32_t tc = c1;
          x1 = x2; y1 = y2; c1 = c2;
          x2 = tx; y2 = ty; c2 = tc;
          area = -area;
        }
        int32_t min_x = x0, max_x = x0, min_y = y0, max_y = y0;
        if (x1 < min_x) min_x = x1;
        if (x1 > max_x) max_x = x1;
        if (x2 < min_x) min_x = x2;
        if (x2 > max_x) max_x = x2;
        if (y1 < min_y) min_y = y1;
        if (y1 > max_y) max_y = y1;
        if (y2 < min_y) min_y = y2;
        if (y2 > max_y) max_y = y2;
        if (min_x < 0) min_x = 0;
        if (max_x >= bw) max_x = bw - 1;
        if (min_y < 0) min_y = 0;
        if (max_y >= bh) max_y = bh - 1;
        int64_t b01 = ((y1 - y0) < 0 || ((y1 - y0) == 0 && (x1 - x0) > 0)) ? 0 : -1;
        int64_t b12 = ((y2 - y1) < 0 || ((y2 - y1) == 0 && (x2 - x1) > 0)) ? 0 : -1;
        int64_t b20 = ((y0 - y2) < 0 || ((y0 - y2) == 0 && (x0 - x2) > 0)) ? 0 : -1;
        for (int32_t y = min_y; y <= max_y; ++y) {
          uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
          for (int32_t x = min_x; x <= max_x; ++x) {
            int64_t w0 = (int64_t)(x2 - x1) * (int64_t)(y - y1) - (int64_t)(y2 - y1) * (int64_t)(x - x1);
            int64_t w1 = (int64_t)(x0 - x2) * (int64_t)(y - y2) - (int64_t)(y0 - y2) * (int64_t)(x - x2);
            int64_t w2 = (int64_t)(x1 - x0) * (int64_t)(y - y0) - (int64_t)(y1 - y0) * (int64_t)(x - x0);
            if (w2 + b01 >= 0 && w0 + b12 >= 0 && w1 + b20 >= 0) {
              uint32_t pb = (uint32_t)((w0 * (int64_t)(c0 & 0xffu) + w1 * (int64_t)(c1 & 0xffu) + w2 * (int64_t)(c2 & 0xffu)) / area);
              uint32_t pg = (uint32_t)((w0 * (int64_t)((c0 >> 8) & 0xffu) + w1 * (int64_t)((c1 >> 8) & 0xffu) + w2 * (int64_t)((c2 >> 8) & 0xffu)) / area);
              uint32_t pr = (uint32_t)((w0 * (int64_t)((c0 >> 16) & 0xffu) + w1 * (int64_t)((c1 >> 16) & 0xffu) + w2 * (int64_t)((c2 >> 16) & 0xffu)) / area);
              uint32_t pa = (uint32_t)((w0 * (int64_t)((c0 >> 24) & 0xffu) + w1 * (int64_t)((c1 >> 24) & 0xffu) + w2 * (int64_t)((c2 >> 24) & 0xffu)) / area);
              d32[x] = pb | (pg << 8) | (pr << 16) | (pa << 24);
            }
          }
        }
      }
    }
  }
  else if (req.variant == 20u && req.num_rects == 1u) {
    /* Exact GDI MaskBlt 2-source + 1bpp MSB-first monochrome mask (mask_bit==1 ? src_fg : src_bg).
     * Extra stdin payload after dst_buf: src_bg (src_len bytes) + mask (m_rb * h bytes, m_rb=(w+7)>>3). */
    const int w = req.dst.width, h = req.dst.height;
    const int m_rb = (w + 7) >> 3;
    const uint32_t m_len = (uint32_t)(m_rb * h);
    uint8_t *bg_buf = (uint8_t *)malloc(src_len ? src_len : 1u);
    uint8_t *m_buf = (uint8_t *)malloc(m_len ? m_len : 1u);
    if (!bg_buf || !m_buf) {
      free(bg_buf);
      free(m_buf);
      return 14;
    }
    if ((src_len > 0 && fread(bg_buf, 1, src_len, stdin) != src_len) ||
        (m_len > 0 && fread(m_buf, 1, m_len, stdin) != m_len)) {
      free(bg_buf);
      free(m_buf);
      return 15;
    }
    const uint32_t m_r0 = (req.dst.stride < 0) ? (uint32_t)((h - 1) * m_rb) : 0u;
    const int32_t m_str = (req.dst.stride < 0) ? -m_rb : m_rb;
    for (int y = 0; y < h; ++y) {
      uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
      const uint32_t *fg32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
      const uint32_t *bg32 = (const uint32_t *)(bg_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
      const uint8_t *mrow = m_buf + m_r0 + (ptrdiff_t)y * m_str;
      for (int x = 0; x < w; ++x) {
        const uint32_t bit = (mrow[x >> 3] >> (7 - (x & 7))) & 1u;
        d32[x] = bit ? fg32[x] : bg32[x];
      }
    }
    free(bg_buf);
    free(m_buf);
  }
  else if (req.variant == 21u && req.num_rects == 1u) {
    /* Exact blend_stretch_565 (Wine Bresenham DDA RGB565 -> XRGB8888 constant alpha). */
    const int dw = req.dst.width, dh = req.dst.height;
    const int sw = req.src.width, sh = req.src.height;
    const uint32_t ca = (uint32_t)req.source_constant_alpha;
    const uint32_t ica = 255u - ca;
    typedef struct { int err, a1, a2, len, st, i, s, d; } o_dda_t;
    o_dda_t vp;
    if (sh > dh) {
      vp.err = 3 * dh - 2 * sh;
      vp.a1 = 2 * dh - 2 * sh;
      vp.a2 = 2 * dh;
      vp.len = sh;
      vp.st = 0;
    } else {
      vp.err = 3 * sh - 2 * dh;
      vp.a1 = 2 * sh - 2 * dh;
      vp.a2 = 2 * sh;
      vp.len = dh;
      vp.st = 1;
    }
    vp.i = vp.s = vp.d = 0;
    for (int dy = 0; dy < dh; ++dy) {
      int sy = vp.s;
      if (vp.st) {
        if (vp.err > 0) {
          vp.s++;
          vp.err += vp.a1;
        } else {
          vp.err += vp.a2;
        }
        vp.d++;
        vp.i++;
      } else {
        sy = vp.s - 1;
        while (vp.i < vp.len) {
          int cs = vp.s++;
          int last = (vp.i == vp.len - 1);
          int emit = (vp.err > 0) || last;
          if (vp.err > 0) {
            vp.d++;
            vp.err += vp.a1;
          } else {
            vp.err += vp.a2;
          }
          vp.i++;
          if (emit) {
            sy = cs;
            break;
          }
        }
      }
      if (sy < 0) sy = 0;
      else if (sy >= sh) sy = sh - 1;
      const uint16_t *s16 = (const uint16_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
      uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)dy * req.dst.stride);
      o_dda_t hp;
      if (sw > dw) {
        hp.err = 3 * dw - 2 * sw;
        hp.a1 = 2 * dw - 2 * sw;
        hp.a2 = 2 * dw;
        hp.len = sw;
        hp.st = 0;
      } else {
        hp.err = 3 * sw - 2 * dw;
        hp.a1 = 2 * sw - 2 * dw;
        hp.a2 = 2 * sw;
        hp.len = dw;
        hp.st = 1;
      }
      hp.i = hp.s = hp.d = 0;
      for (int dx = 0; dx < dw; ++dx) {
        int sx = hp.s;
        if (hp.st) {
          if (hp.err > 0) {
            hp.s++;
            hp.err += hp.a1;
          } else {
            hp.err += hp.a2;
          }
          hp.d++;
          hp.i++;
        } else {
          sx = hp.s - 1;
          while (hp.i < hp.len) {
            int cs = hp.s++;
            int last = (hp.i == hp.len - 1);
            int emit = (hp.err > 0) || last;
            if (hp.err > 0) {
              hp.d++;
              hp.err += hp.a1;
            } else {
              hp.err += hp.a2;
            }
            hp.i++;
            if (emit) {
              sx = cs;
              break;
            }
          }
        }
        if (sx < 0) sx = 0;
        else if (sx >= sw) sx = sw - 1;
        const uint32_t v = s16[sx];
        const uint32_t r5 = (v >> 11) & 0x1fu;
        const uint32_t g6 = (v >> 5) & 0x3fu;
        const uint32_t b5 = v & 0x1fu;
        const uint32_t sr = (r5 << 3) | (r5 >> 2);
        const uint32_t sg = (g6 << 2) | (g6 >> 4);
        const uint32_t sb = (b5 << 3) | (b5 >> 2);
        const uint32_t dpx = d32[dx];
        const uint32_t rb = (sb * ca + (dpx & 0xffu) * ica + 127u) / 255u;
        const uint32_t rg = (sg * ca + ((dpx >> 8) & 0xffu) * ica + 127u) / 255u;
        const uint32_t rr = (sr * ca + ((dpx >> 16) & 0xffu) * ica + 127u) / 255u;
        d32[dx] = rb | (rg << 8) | (rr << 16);
      }
    }
  }
  else if (req.variant == 22u && req.num_rects == 1u) {
    /* Exact PlgBlt 3-point affine bilinear oracle matching KWFEX_DIBDRV_OP_EXT_PLG_BLT_32:
     *   dst={dw,dh,d_stride}, src={sw,sh,s_stride},
     *   rects[0]={x0,y0,x1,y1}, offset_x=x2, offset_y=y2, sca=oob_mode. */
    const int dw = req.dst.width, dh = req.dst.height;
    const int sw = req.src.width, sh = req.src.height;
    const int32_t x0 = rects[0].left, y0 = rects[0].top;
    const int32_t x1 = rects[0].right, y1 = rects[0].bottom;
    const int32_t x2 = req.offset_x, y2 = req.offset_y;
    const int oob_mode = (int)req.source_constant_alpha;
    const int64_t ux = (int64_t)x1 - (int64_t)x0;
    const int64_t uy = (int64_t)y1 - (int64_t)y0;
    const int64_t vx = (int64_t)x2 - (int64_t)x0;
    const int64_t vy = (int64_t)y2 - (int64_t)y0;
    const int64_t det = ux * vy - uy * vx;
    if (det != 0) {
      const int32_t dudx_q16 = (int32_t)((vy * (int64_t)sw * INT64_C(65536)) / det);
      const int32_t dudy_q16 = (int32_t)((-vx * (int64_t)sw * INT64_C(65536)) / det);
      const int32_t dvdx_q16 = (int32_t)((-uy * (int64_t)sh * INT64_C(65536)) / det);
      const int32_t dvdy_q16 = (int32_t)((ux * (int64_t)sh * INT64_C(65536)) / det);
      const int32_t u0_q16 = (int32_t)(-(int64_t)x0 * (int64_t)dudx_q16 - (int64_t)y0 * (int64_t)dudy_q16);
      const int32_t v0_q16 = (int32_t)(-(int64_t)x0 * (int64_t)dvdx_q16 - (int64_t)y0 * (int64_t)dvdy_q16);
      for (int y = 0; y < dh; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < dw; ++x) {
          const int64_t u = (int64_t)u0_q16 + (int64_t)x * (int64_t)dudx_q16 + (int64_t)y * (int64_t)dudy_q16;
          int32_t sx0 = (int32_t)(u >> 16);
          uint32_t fx = (uint32_t)((u >> 8) & 255);
          if (oob_mode == 0) {
            if (sx0 < 0 || sx0 >= sw) continue;
          } else {
            if (sx0 < 0) sx0 = 0;
            else if (sx0 >= sw) sx0 = sw - 1;
          }
          const int32_t sx1 = (sx0 + 1 < sw) ? (sx0 + 1) : sx0;
          const int64_t v = (int64_t)v0_q16 + (int64_t)x * (int64_t)dvdx_q16 + (int64_t)y * (int64_t)dvdy_q16;
          int32_t sy0 = (int32_t)(v >> 16);
          uint32_t fy = (uint32_t)((v >> 8) & 255);
          if (oob_mode == 0) {
            if (sy0 < 0 || sy0 >= sh) continue;
          } else {
            if (sy0 < 0) sy0 = 0;
            else if (sy0 >= sh) sy0 = sh - 1;
          }
          const int32_t sy1 = (sy0 + 1 < sh) ? (sy0 + 1) : sy0;
          const uint32_t *sr0 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy0 * req.src.stride);
          const uint32_t p00 = sr0[sx0];
          const uint32_t p10 = (sx1 != sx0) ? sr0[sx1] : p00;
          uint32_t rb = (((p00 & 0x00ff00ffu) * (256u - fx) + (p10 & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu;
          uint32_t ga = (((p00 >> 8) & 0x00ff00ffu) * (256u - fx) + ((p10 >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u;
          uint32_t px = rb | ga;
          if (sy1 != sy0 && fy != 0u) {
            const uint32_t *sr1 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy1 * req.src.stride);
            const uint32_t p01 = sr1[sx0];
            const uint32_t p11 = (sx1 != sx0) ? sr1[sx1] : p01;
            uint32_t brb = (((p01 & 0x00ff00ffu) * (256u - fx) + (p11 & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu;
            uint32_t bga = (((p01 >> 8) & 0x00ff00ffu) * (256u - fx) + ((p11 >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u;
            uint32_t bot = brb | bga;
            uint32_t frb = (((px & 0x00ff00ffu) * (256u - fy) + (bot & 0x00ff00ffu) * fy) >> 8) & 0x00ff00ffu;
            uint32_t fga = (((px >> 8) & 0x00ff00ffu) * (256u - fy) + ((bot >> 8) & 0x00ff00ffu) * fy) & 0xff00ff00u;
            px = frb | fga;
          }
          d32[x] = px;
        }
      }
    }
  }
  else if (req.variant == 23u && req.num_rects == 1u) {
    /* Exact Polygon scanline fill oracle matching KWFEX_DIBDRV_OP_EXT_POLYGON_32:
     *   dst={bw,bh,d_stride}, dst.red_mask=color, dst.green_mask=fill_mode (0=ALT, 1=WIND),
     *   offset_x=n_pts, src_buf holds n_pts pairs of int32_t (x, y). */
    const int bw = req.dst.width, bh = req.dst.height;
    const int n_pts = req.offset_x;
    const uint32_t color = req.dst.red_mask;
    const int fill_mode = (int)req.dst.green_mask;
    if (bw > 0 && bh > 0 && n_pts >= 3 && n_pts <= 64 && src_len >= (uint32_t)(n_pts * 8)) {
      int32_t vx[64], vy[64];
      int32_t min_x = bw, max_x = -1, min_y = bh, max_y = -1;
      for (int i = 0; i < n_pts; ++i) {
        int32_t pt[2];
        memcpy(pt, src_buf + i * 8, 8);
        vx[i] = pt[0];
        vy[i] = pt[1];
        if (pt[0] < min_x) min_x = pt[0];
        if (pt[0] > max_x) max_x = pt[0];
        if (pt[1] < min_y) min_y = pt[1];
        if (pt[1] > max_y) max_y = pt[1];
      }
      if (min_x < 0) min_x = 0;
      if (min_y < 0) min_y = 0;
      if (max_x >= bw) max_x = bw - 1;
      if (max_y >= bh) max_y = bh - 1;
      for (int32_t y = min_y; y <= max_y; ++y) {
        int32_t xs[64], ds[64], nx = 0;
        for (int i = 0; i < n_pts; ++i) {
          int j = (i + 1 == n_pts) ? 0 : (i + 1);
          int32_t x0 = vx[i], y0 = vy[i], x1 = vx[j], y1 = vy[j];
          if (y0 == y1) continue;
          if ((y0 <= y && y < y1) || (y1 <= y && y < y0)) {
            int64_t num = (int64_t)(y - y0) * (int64_t)(x1 - x0);
            int64_t den = (int64_t)(y1 - y0);
            int64_t ix = (int64_t)x0 + (num / den);
            if (ix < (int64_t)INT32_MIN) ix = INT32_MIN;
            if (ix > (int64_t)INT32_MAX) ix = INT32_MAX;
            xs[nx] = (int32_t)ix;
            ds[nx] = (y1 > y0) ? 1 : -1;
            ++nx;
          }
        }
        for (int i = 1; i < nx; ++i) {
          int32_t key = xs[i], kd = ds[i], k = i - 1;
          while (k >= 0 && xs[k] > key) {
            xs[k + 1] = xs[k];
            ds[k + 1] = ds[k];
            --k;
          }
          xs[k + 1] = key;
          ds[k + 1] = kd;
        }
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        if (fill_mode == 0) {
          for (int p = 0; p + 1 < nx; p += 2) {
            int32_t lx = xs[p] < min_x ? min_x : xs[p];
            int32_t rx = (xs[p + 1] - 1) > max_x ? max_x : (xs[p + 1] - 1);
            for (int32_t x = lx; x <= rx; ++x) d32[x] = color;
          }
        } else {
          int32_t wind = 0;
          for (int p = 0; p + 1 < nx; ++p) {
            wind += ds[p];
            if (wind != 0) {
              int32_t lx = xs[p] < min_x ? min_x : xs[p];
              int32_t rx = (xs[p + 1] - 1) > max_x ? max_x : (xs[p + 1] - 1);
              for (int32_t x = lx; x <= rx; ++x) d32[x] = color;
            }
          }
        }
      }
    }
  }
  else if (req.variant == 24u && req.num_rects == 1u) {
    /* Exact PolyBezier 32-step cubic Bezier + clipped Bresenham stroke oracle:
     *   dst={bw,bh,d_stride}, dst.red_mask=color,
     *   rects[0]={x0,y0,x1,y1}, offset_x=x2, offset_y=y2,
     *   src.red_mask=x3, src.green_mask=y3. */
    const int bw = req.dst.width, bh = req.dst.height;
    const uint32_t color = req.dst.red_mask;
    const int32_t bx0 = rects[0].left, by0 = rects[0].top;
    const int32_t bx1 = rects[0].right, by1 = rects[0].bottom;
    const int32_t bx2 = req.offset_x, by2 = req.offset_y;
    const int32_t bx3 = (int32_t)req.src.red_mask, by3 = (int32_t)req.src.green_mask;
    if (bw > 0 && bh > 0) {
      int32_t px[33], py[33];
      for (int i = 0; i <= 32; ++i) {
        int64_t t = i, u = 32 - i;
        int64_t w0 = u * u * u, w1 = 3 * u * u * t, w2 = 3 * u * t * t, w3 = t * t * t;
        int64_t nx = w0 * bx0 + w1 * bx1 + w2 * bx2 + w3 * bx3;
        int64_t ny = w0 * by0 + w1 * by1 + w2 * by2 + w3 * by3;
        px[i] = (int32_t)((nx + (nx >= 0 ? 16384 : -16384)) / 32768);
        py[i] = (int32_t)((ny + (ny >= 0 ? 16384 : -16384)) / 32768);
      }
      for (int i = 0; i < 32; ++i) {
        int32_t x0 = px[i], y0 = py[i], x1 = px[i + 1], y1 = py[i + 1];
        int32_t dx = x1 >= x0 ? x1 - x0 : x0 - x1;
        int32_t dy = y1 >= y0 ? y1 - y0 : y0 - y1;
        int32_t sx = x0 < x1 ? 1 : -1;
        int32_t sy = y0 < y1 ? 1 : -1;
        int32_t err = dx - dy;
        for (;;) {
          if (x0 >= 0 && x0 < bw && y0 >= 0 && y0 < bh) {
            uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y0 * req.dst.stride);
            d32[x0] = color;
          }
          if (x0 == x1 && y0 == y1) break;
          int32_t e2 = err * 2;
          if (e2 > -dy) {
            err -= dy;
            x0 += sx;
          }
          if (e2 < dx) {
            err += dx;
            y0 += sy;
          }
        }
      }
    }
  }
  else if (req.variant == 25u && req.num_rects == 1u) {
    /* Exact AA Gray8 glyph mask blend (matching draw_gray_glyph_8888_v128_bsc / op 34):
     *   dst={w,h,d_stride}, src={w,h,m_stride}, dst.red_mask=fg_color (0x00RRGGBB).
     *   Preserves full dst pixel (incl. byte 3) iff a==0; zeroes byte 3 iff a!=0. */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t fg = req.dst.red_mask;
    const uint32_t fb = fg & 0xffu, fgr = (fg >> 8) & 0xffu, fr = (fg >> 16) & 0xffu;
    for (int y = 0; y < h; ++y) {
      uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
      const uint8_t *mr = src_buf + src_row0 + (ptrdiff_t)y * req.src.stride;
      for (int x = 0; x < w; ++x) {
        const uint32_t a = mr[x];
        if (a == 0u) continue;
        const uint32_t ia = 255u - a;
        const uint32_t d = d32[x];
        const uint32_t ob = (fb * a + (d & 0xffu) * ia + 127u) / 255u;
        const uint32_t og = (fgr * a + ((d >> 8) & 0xffu) * ia + 127u) / 255u;
        const uint32_t or_ = (fr * a + ((d >> 16) & 0xffu) * ia + 127u) / 255u;
        d32[x] = ob | (og << 8) | (or_ << 16);
      }
    }
  }
  else if (req.variant == 26u && req.num_rects == 1u) {
    /* Exact ClearType LCD subpixel glyph blend (matching text_lcd_subpixel_32_bsc / op 35):
     *   dst={w,h,d_stride}, src={w,h,m_stride}, dst.red_mask=fg_color, sca=mask_bpp (3|4).
     *   Preserves full dst pixel (incl. byte 3) iff mask_px==0; zeroes byte 3 otherwise. */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t fg = req.dst.red_mask;
    const uint32_t mbpp = (uint32_t)req.source_constant_alpha;
    const uint32_t fb = fg & 0xffu, fgr = (fg >> 8) & 0xffu, fr = (fg >> 16) & 0xffu;
    if (mbpp != 3u && mbpp != 4u) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint8_t *mr = src_buf + src_row0 + (ptrdiff_t)y * req.src.stride;
        for (int x = 0; x < w; ++x) {
          const uint8_t *mp = mr + (size_t)x * mbpp;
          const uint32_t mb = mp[0], mg = mp[1], mr_ = mp[2];
          const uint32_t ma = (mbpp == 4u) ? mp[3] : 0u;
          if ((mb | mg | mr_ | ma) == 0u) continue;
          const uint32_t d = d32[x];
          const uint32_t ob = (fb * mb + (d & 0xffu) * (255u - mb) + 127u) / 255u;
          const uint32_t og = (fgr * mg + ((d >> 8) & 0xffu) * (255u - mg) + 127u) / 255u;
          const uint32_t or_ = (fr * mr_ + ((d >> 16) & 0xffu) * (255u - mr_) + 127u) / 255u;
          d32[x] = ob | (og << 8) | (or_ << 16);
        }
      }
    }
  }
  else if (req.variant == 27u && req.num_rects == 1u) {
    /* Exact Wine Bresenham DDA 24bpp BGR -> 32bpp XRGB8888 (rgbReserved = 0x00) stretch oracle
     * (matching blit_24bpp_to_32_stretch_bsc / op 36). */
    const int dw = req.dst.width, dh = req.dst.height;
    const int sw = req.src.width, sh = req.src.height;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) {
      rc = 1u;
    } else {
      int32_t v_err, v_a1, v_a2, v_len, v_st, v_i = 0, v_s = 0;
      if (sh > dh) {
        v_err = 3 * dh - 2 * sh;
        v_a1 = 2 * dh - 2 * sh;
        v_a2 = 2 * dh;
        v_len = sh;
        v_st = 0;
      } else {
        v_err = 3 * sh - 2 * dh;
        v_a1 = 2 * sh - 2 * dh;
        v_a2 = 2 * sh;
        v_len = dh;
        v_st = 1;
      }
      for (int dy = 0; dy < dh; ++dy) {
        int32_t sy = 0;
        if (v_st) {
          sy = v_s;
          if (v_err > 0) {
            v_s++;
            v_err += v_a1;
          } else {
            v_err += v_a2;
          }
          v_i++;
        } else {
          while (v_i < v_len) {
            sy = v_s++;
            const int last = (v_i == v_len - 1);
            const int emit = (v_err > 0) || last;
            if (v_err > 0) {
              v_err += v_a1;
            } else {
              v_err += v_a2;
            }
            v_i++;
            if (emit) break;
          }
        }
        if (sy < 0) sy = 0;
        if (sy >= sh) sy = sh - 1;
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)dy * req.dst.stride);
        const uint8_t *sr = src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride;
        int32_t h_err, h_a1, h_a2, h_len, h_st, h_i = 0, h_s = 0;
        if (sw > dw) {
          h_err = 3 * dw - 2 * sw;
          h_a1 = 2 * dw - 2 * sw;
          h_a2 = 2 * dw;
          h_len = sw;
          h_st = 0;
        } else {
          h_err = 3 * sw - 2 * dw;
          h_a1 = 2 * sw - 2 * dw;
          h_a2 = 2 * sw;
          h_len = dw;
          h_st = 1;
        }
        for (int dx = 0; dx < dw; ++dx) {
          int32_t sx = 0;
          if (h_st) {
            sx = h_s;
            if (h_err > 0) {
              h_s++;
              h_err += h_a1;
            } else {
              h_err += h_a2;
            }
            h_i++;
          } else {
            while (h_i < h_len) {
              sx = h_s++;
              const int last = (h_i == h_len - 1);
              const int emit = (h_err > 0) || last;
              if (h_err > 0) {
                h_err += h_a1;
              } else {
                h_err += h_a2;
              }
              h_i++;
              if (emit) break;
            }
          }
          if (sx < 0) sx = 0;
          if (sx >= sw) sx = sw - 1;
          const uint8_t *p = sr + (size_t)sx * 3u;
          d32[dx] = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
        }
      }
    }
  }
  else if (req.variant == 28u && req.num_rects == 1u) {
    /* Exact filled/ring Ellipse oracle (matching ellipse_arc_fill_32_bsc / op 37):
     *   dst={w,h,d_stride}, dst.red_mask=color, sca=mode(0=fill,1=ring), offset_x=border_w. */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t color = req.dst.red_mask;
    const int mode = (int)req.source_constant_alpha;
    const int bw = req.offset_x;
    if (w <= 0 || h <= 0 || (mode != 0 && mode != 1) || (mode == 1 && bw <= 0)) {
      rc = 1u;
    } else if (mode == 0 || w <= 2 * bw || h <= 2 * bw || w <= 2 || h <= 2) {
      if (w <= 2 || h <= 2) {
        for (int y = 0; y < h; ++y) {
          uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
          for (int x = 0; x < w; ++x) d32[x] = color;
        }
      } else {
        const int64_t w2 = (int64_t)w * (int64_t)w;
        const int64_t h2 = (int64_t)h * (int64_t)h;
        const int64_t rhs = w2 * h2;
        for (int y = 0; y < h; ++y) {
          const int64_t dy = (int64_t)(2 * y - (h - 1));
          const int64_t term_y = dy * dy * w2;
          int inset = w / 2 + 1;
          for (int i = 0; i <= w / 2; ++i) {
            const int64_t dx = (int64_t)(2 * i - (w - 1));
            if (dx * dx * h2 + term_y <= rhs) {
              inset = i;
              break;
            }
          }
          uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
          for (int x = inset; x < w - inset; ++x) d32[x] = color;
        }
      }
    } else {
      const int iw = w - 2 * bw, ih = h - 2 * bw;
      const int64_t w2 = (int64_t)w * (int64_t)w;
      const int64_t h2 = (int64_t)h * (int64_t)h;
      const int64_t rhs = w2 * h2;
      const int64_t iw2 = (int64_t)iw * (int64_t)iw;
      const int64_t ih2 = (int64_t)ih * (int64_t)ih;
      const int64_t irhs = iw2 * ih2;
      for (int y = 0; y < h; ++y) {
        const int64_t dy = (int64_t)(2 * y - (h - 1));
        const int64_t term_y = dy * dy * w2;
        int outer_inset = w / 2 + 1;
        for (int i = 0; i <= w / 2; ++i) {
          const int64_t dx = (int64_t)(2 * i - (w - 1));
          if (dx * dx * h2 + term_y <= rhs) {
            outer_inset = i;
            break;
          }
        }
        const int outer_r = w - 1 - outer_inset;
        if (outer_inset > outer_r) continue;
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        if (y < bw || y >= h - bw) {
          for (int x = outer_inset; x <= outer_r; ++x) d32[x] = color;
          continue;
        }
        const int64_t idy = (int64_t)(2 * (y - bw) - (ih - 1));
        const int64_t iterm_y = idy * idy * iw2;
        int inner_inset = iw / 2 + 1;
        for (int i = 0; i <= iw / 2; ++i) {
          const int64_t idx = (int64_t)(2 * i - (iw - 1));
          if (idx * idx * ih2 + iterm_y <= irhs) {
            inner_inset = i;
            break;
          }
        }
        if (inner_inset * 2 >= iw) {
          for (int x = outer_inset; x <= outer_r; ++x) d32[x] = color;
          continue;
        }
        const int in_l = bw + inner_inset;
        const int in_r = w - 1 - bw - inner_inset;
        const int left_r = (in_l - 1 < outer_r) ? (in_l - 1) : outer_r;
        for (int x = outer_inset; x <= left_r; ++x) d32[x] = color;
        const int right_l = (in_r + 1 > outer_inset) ? (in_r + 1) : outer_inset;
        for (int x = right_l; x <= outer_r; ++x) d32[x] = color;
      }
    }
  }
  else if (req.variant == 29u && req.num_rects == 1u) {
    /* Exact RoundRect (filled mode=0 / stroked border mode=1) oracle
     * (matching round_rect_32_bsc / op 38):
     *   dst={w,h,d_stride}, dst.red_mask=color,
     *   offset_x=rx, offset_y=ry, sca=mode, src.red_mask=border_w. */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t color = req.dst.red_mask;
    int rx = req.offset_x, ry = req.offset_y;
    const int mode = (int)req.source_constant_alpha;
    const int bw = (int)req.src.red_mask;
    if (w <= 0 || h <= 0 || rx < 0 || ry < 0 || (mode != 0 && mode != 1) || (mode == 1 && bw <= 0)) {
      rc = 1u;
    } else {
      if (rx > w / 2) rx = w / 2;
      if (ry > h / 2) ry = h / 2;
      const int fill_all = (mode == 0 || w <= 2 * bw || h <= 2 * bw);
      const int64_t rx2 = (int64_t)rx * (int64_t)rx;
      const int64_t ry2 = (int64_t)ry * (int64_t)ry;
      const int64_t rhs = rx2 * ry2;
      const int iw = w - 2 * bw, ih = h - 2 * bw;
      int irx = rx > bw ? (rx - bw) : 0;
      int iry = ry > bw ? (ry - bw) : 0;
      if (iw > 0 && irx > iw / 2) irx = iw / 2;
      if (ih > 0 && iry > ih / 2) iry = ih / 2;
      const int64_t irx2 = (int64_t)irx * (int64_t)irx;
      const int64_t iry2 = (int64_t)iry * (int64_t)iry;
      const int64_t irhs = irx2 * iry2;
      for (int y = 0; y < h; ++y) {
        int outer_inset = 0;
        if (rx > 0 && ry > 0) {
          int dy = 0;
          if (y < ry) {
            dy = ry - y;
          } else if (y >= h - ry) {
            dy = y - (h - 1 - ry);
          }
          if (dy > 0) {
            const int64_t dy2_rx2 = (int64_t)dy * (int64_t)dy * rx2;
            while (outer_inset < rx) {
              const int64_t dx = (int64_t)(rx - outer_inset);
              if (dx * dx * ry2 + dy2_rx2 <= rhs) break;
              ++outer_inset;
            }
          }
        }
        const int outer_r = w - 1 - outer_inset;
        if (outer_inset > outer_r) continue;
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        if (fill_all || y < bw || y >= h - bw) {
          for (int x = outer_inset; x <= outer_r; ++x) d32[x] = color;
          continue;
        }
        int inner_inset = 0;
        if (irx > 0 && iry > 0) {
          const int iy = y - bw;
          int idy = 0;
          if (iy < iry) {
            idy = iry - iy;
          } else if (iy >= ih - iry) {
            idy = iy - (ih - 1 - iry);
          }
          if (idy > 0) {
            const int64_t idy2_rx2 = (int64_t)idy * (int64_t)idy * irx2;
            while (inner_inset < irx) {
              const int64_t idx = (int64_t)(irx - inner_inset);
              if (idx * idx * iry2 + idy2_rx2 <= irhs) break;
              ++inner_inset;
            }
          }
        }
        const int in_l = bw + inner_inset;
        const int in_r = w - 1 - bw - inner_inset;
        if (in_l > in_r) {
          for (int x = outer_inset; x <= outer_r; ++x) d32[x] = color;
          continue;
        }
        const int left_r = (in_l - 1 < outer_r) ? (in_l - 1) : outer_r;
        for (int x = outer_inset; x <= left_r; ++x) d32[x] = color;
        const int right_l = (in_r + 1 > outer_inset) ? (in_r + 1) : outer_inset;
        for (int x = right_l; x <= outer_r; ++x) d32[x] = color;
      }
    }
  }
  else if (req.variant == 30u && req.num_rects == 1u) {
    /* Exact RGB565 -> XRGB8888 constant-alpha blend oracle (matching blend_565_to_32_bsc / op 39):
     *   dst={w,h,d_stride}, src={w,h,s_stride}, sca=const_alpha (0..255). */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t ca = (uint32_t)req.source_constant_alpha;
    const uint32_t ica = 255u - ca;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint8_t *sr = src_buf + src_row0 + (ptrdiff_t)y * req.src.stride;
        for (int x = 0; x < w; ++x) {
          const uint32_t s16 = (uint32_t)sr[x * 2] | ((uint32_t)sr[x * 2 + 1] << 8);
          const uint32_t r5 = (s16 >> 11) & 0x1fu;
          const uint32_t g6 = (s16 >> 5) & 0x3fu;
          const uint32_t b5 = s16 & 0x1fu;
          const uint32_t sr8 = (r5 << 3) | (r5 >> 2);
          const uint32_t sg8 = (g6 << 2) | (g6 >> 4);
          const uint32_t sb8 = (b5 << 3) | (b5 >> 2);
          const uint32_t d = d32[x];
          const uint32_t ob = (sb8 * ca + (d & 0xffu) * ica + 127u) / 255u;
          const uint32_t og = (sg8 * ca + ((d >> 8) & 0xffu) * ica + 127u) / 255u;
          const uint32_t or_ = (sr8 * ca + ((d >> 16) & 0xffu) * ica + 127u) / 255u;
          d32[x] = ob | (og << 8) | (or_ << 16);
        }
      }
    }
  }
  else if (req.variant == 31u && req.num_rects >= 1u) {
    /* Exact multi-mode PatBlt/ROP clip-rect list (matching invert_rop_rects_32_bsc / op 40):
     *   dst={w,h,d_stride}, dst.red_mask=color, sca=mode(0..7), rects[0..num_rects-1]. */
    const uint32_t clr = req.dst.red_mask;
    const int mode = (int)req.source_constant_alpha;
    if (mode < 0 || mode > 7) {
      rc = 1u;
    } else {
      for (uint32_t ri = 0u; ri < req.num_rects; ++ri) {
        const int32_t l = rects[ri].left, t = rects[ri].top;
        const int32_t r = rects[ri].right, b = rects[ri].bottom;
        for (int32_t y = t; y < b; ++y) {
          uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
          for (int32_t x = l; x < r; ++x) {
            const uint32_t d = d32[x];
            if (mode == 0) {
              d32[x] = ~d;
            } else if (mode == 1) {
              d32[x] = d ^ clr;
            } else if (mode == 2) {
              d32[x] = 0u;
            } else if (mode == 3) {
              d32[x] = 0xffffffffu;
            } else if (mode == 4) {
              d32[x] = d | (~clr);
            } else if (mode == 5) {
              d32[x] = clr;
            } else if (mode == 6) {
              d32[x] = d & clr;
            } else {
              d32[x] = d | clr;
            }
          }
        }
      }
    }
  }
  else if (req.variant == 32u && req.num_rects == 1u) {
    /* Exact YUY2 -> XRGB8888/BGRA8888 BT.709/BT.601 oracle (matching yuy2_to_bgra32_bsc / op 41):
     *   dst={w,h,d_stride}, src={w,h,s_stride}, sca=matrix(0=BT.709,1=BT.601), offset_x=alpha(0|1). */
    const int w = req.dst.width, h = req.dst.height;
    const int mm = (int)req.source_constant_alpha;
    const int am = req.offset_x;
    if (w <= 0 || h <= 0 || (w & 1) != 0 || (mm != 0 && mm != 1) || (am != 0 && am != 1)) {
      rc = 1u;
    } else {
      const int32_t kR = (mm == 0) ? 459 : 409;
      const int32_t kGU = (mm == 0) ? -55 : -100;
      const int32_t kGV = (mm == 0) ? -136 : -208;
      const int32_t kB = (mm == 0) ? 541 : 516;
      const uint32_t a_or = (am == 1) ? 0xff000000u : 0u;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint8_t *sr = src_buf + src_row0 + (ptrdiff_t)y * req.src.stride;
        for (int x = 0; x < w; x += 2) {
          const int32_t Y0 = (int32_t)sr[x * 2 + 0] - 16;
          const int32_t D = (int32_t)sr[x * 2 + 1] - 128;
          const int32_t Y1 = (int32_t)sr[x * 2 + 2] - 16;
          const int32_t E = (int32_t)sr[x * 2 + 3] - 128;
          const int32_t dR = kR * E, dG = kGU * D + kGV * E, dB = kB * D;
          const int32_t ys[2] = { Y0, Y1 };
          for (int i = 0; i < 2; ++i) {
            const int32_t C = 298 * ys[i] + 128;
            int32_t r = (C + dR) >> 8;
            int32_t g = (C + dG) >> 8;
            int32_t b = (C + dB) >> 8;
            if (r < 0) r = 0;
            if (r > 255) r = 255;
            if (g < 0) g = 0;
            if (g > 255) g = 255;
            if (b < 0) b = 0;
            if (b > 255) b = 255;
            d32[x + i] = ((uint32_t)b | ((uint32_t)g << 8) | ((uint32_t)r << 16)) | a_or;
          }
        }
      }
    }
  }
  else if (req.variant == 33u && req.num_rects == 1u) {
    /* Exact semi-planar NV12 -> XRGB8888/BGRA8888 BT.709/BT.601 oracle
     * (matching nv12_to_bgra32_bsc / op 42):
     *   src_buf = Y[0..y_len) + UV[y_len..src_len),
     *   y_len=src.red_mask, uv_stride=src.green_mask, sca=matrix(0|1), offset_x=alpha(0|1). */
    const int w = req.dst.width, h = req.dst.height;
    const size_t y_len = (size_t)req.src.red_mask;
    const int32_t uv_stride = (int32_t)req.src.green_mask;
    const int mm = (int)req.source_constant_alpha;
    const int am = req.offset_x;
    const int32_t uv_h = (h + 1) >> 1;
    const size_t uv_row0 = (uv_stride > 0) ? 0u : (size_t)(uv_h - 1) * (size_t)(-uv_stride);
    if (w <= 0 || h <= 0 || y_len > src_len || (mm != 0 && mm != 1) || (am != 0 && am != 1)) {
      rc = 1u;
    } else {
      const int32_t kR = (mm == 0) ? 459 : 409;
      const int32_t kGU = (mm == 0) ? -55 : -100;
      const int32_t kGV = (mm == 0) ? -136 : -208;
      const int32_t kB = (mm == 0) ? 541 : 516;
      const uint32_t a_or = (am == 1) ? 0xff000000u : 0u;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint8_t *yr = src_buf + src_row0 + (ptrdiff_t)y * req.src.stride;
        const uint8_t *uvr = src_buf + y_len + uv_row0 + (ptrdiff_t)(y >> 1) * uv_stride;
        for (int x = 0; x < w; ++x) {
          const int32_t Y = (int32_t)yr[x] - 16;
          const int32_t D = (int32_t)uvr[(x >> 1) * 2] - 128;
          const int32_t E = (int32_t)uvr[(x >> 1) * 2 + 1] - 128;
          const int32_t C = 298 * Y + 128;
          int32_t r = (C + kR * E) >> 8;
          int32_t g = (C + kGU * D + kGV * E) >> 8;
          int32_t b = (C + kB * D) >> 8;
          if (r < 0) r = 0;
          if (r > 255) r = 255;
          if (g < 0) g = 0;
          if (g > 255) g = 255;
          if (b < 0) b = 0;
          if (b > 255) b = 255;
          d32[x] = ((uint32_t)b | ((uint32_t)g << 8) | ((uint32_t)r << 16)) | a_or;
        }
      }
    }
  }
  else if (req.variant == 34u && req.num_rects == 1u) {
    /* Exact 8.8 fixed-point 2D bilinear 32bpp stretch oracle
     * (matching bilinear_stretch_32_bsc / op 43). */
    const int dw = req.dst.width, dh = req.dst.height;
    const int sw = req.src.width, sh = req.src.height;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) {
      rc = 1u;
    } else {
      const int32_t u_step = (sw > 1 && dw > 1) ? (((sw - 1) * 256) / (dw - 1)) : 0;
      const int32_t v_step = (sh > 1 && dh > 1) ? (((sh - 1) * 256) / (dh - 1)) : 0;
      for (int dy = 0; dy < dh; ++dy) {
        const int32_t v = dy * v_step;
        const int32_t sy0 = v >> 8;
        const uint32_t fy = (uint32_t)(v & 255);
        const uint32_t ify = 256u - fy;
        const int32_t sy1 = (sy0 + 1 < sh) ? (sy0 + 1) : sy0;
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)dy * req.dst.stride);
        const uint32_t *s0 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy0 * req.src.stride);
        const uint32_t *s1 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy1 * req.src.stride);
        for (int dx = 0; dx < dw; ++dx) {
          const int32_t u = dx * u_step;
          const int32_t sx0 = u >> 8;
          const uint32_t fx = (uint32_t)(u & 255);
          const uint32_t ifx = 256u - fx;
          const int32_t sx1 = (sx0 + 1 < sw) ? (sx0 + 1) : sx0;
          const uint32_t a0 = s0[sx0], b0 = s0[sx1];
          const uint32_t top = ((((a0 & 0x00ff00ffu) * ifx + (b0 & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu)
                             | ((((a0 >> 8) & 0x00ff00ffu) * ifx + ((b0 >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u);
          if (sy1 != sy0 && fy != 0u) {
            const uint32_t a1 = s1[sx0], b1 = s1[sx1];
            const uint32_t bot = ((((a1 & 0x00ff00ffu) * ifx + (b1 & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu)
                               | ((((a1 >> 8) & 0x00ff00ffu) * ifx + ((b1 >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u);
            d32[dx] = ((((top & 0x00ff00ffu) * ify + (bot & 0x00ff00ffu) * fy) >> 8) & 0x00ff00ffu)
                    | ((((top >> 8) & 0x00ff00ffu) * ify + ((bot >> 8) & 0x00ff00ffu) * fy) & 0xff00ff00u);
          } else {
            d32[dx] = top;
          }
        }
      }
    }
  }
  else if (req.variant == 35u && req.num_rects == 1u) {
    /* Exact 8bpp indexed palette -> 32bpp XRGB8888/BGRA8888 oracle
     * (matching convert_pal8_to_32_bsc / op 44):
     *   src_buf = pal[256] (1024 B) + indices[], sca=alpha_mode(0=0x00, 1=keep, 2=0xff). */
    const int w = req.dst.width, h = req.dst.height;
    const int am = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || src_len < 1024u || am < 0 || am > 2) {
      rc = 1u;
    } else {
      uint32_t pal[256];
      memcpy(pal, src_buf, 1024u);
      for (int i = 0; i < 256; ++i) {
        if (am == 0) {
          pal[i] &= 0x00ffffffu;
        } else if (am == 2) {
          pal[i] |= 0xff000000u;
        }
      }
      const uint8_t *idx_base = src_buf + 1024u;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint8_t *sr = idx_base + src_row0 + (ptrdiff_t)y * req.src.stride;
        for (int x = 0; x < w; ++x) {
          d32[x] = pal[sr[x]];
        }
      }
    }
  }
  else if (req.variant == 36u && req.num_rects == 1u) {
    /* Exact BGRA32 premultiply (sca=0) / unpremultiply (sca=1) oracle
     * (matching premul_alpha_32_bsc / unpremul_alpha_32_bsc / op 45). */
    const int w = req.dst.width, h = req.dst.height;
    const int mode = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || (mode != 0 && mode != 1)) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t px = s32[x];
          const uint32_t a = px >> 24;
          if (mode == 0) {
            const uint32_t b = ((px & 0xffu) * a + 127u) / 255u;
            const uint32_t g = (((px >> 8) & 0xffu) * a + 127u) / 255u;
            const uint32_t r = (((px >> 16) & 0xffu) * a + 127u) / 255u;
            d32[x] = b | (g << 8) | (r << 16) | (a << 24);
          } else {
            if (a == 0u) {
              d32[x] = 0u;
            } else if (a == 255u) {
              d32[x] = px;
            } else {
              const uint32_t half = a >> 1;
              uint32_t b = ((px & 0xffu) * 255u + half) / a;
              uint32_t g = (((px >> 8) & 0xffu) * 255u + half) / a;
              uint32_t r = (((px >> 16) & 0xffu) * 255u + half) / a;
              if (b > 255u) b = 255u;
              if (g > 255u) g = 255u;
              if (r > 255u) r = 255u;
              d32[x] = b | (g << 8) | (r << 16) | (a << 24);
            }
          }
        }
      }
    }
  }
  else if (req.variant == 37u && req.num_rects == 1u) {
    /* Exact 4bpp 16-color indexed palette -> 32bpp XRGB8888/BGRA8888 oracle
     * (matching convert_pal4_to_32_bsc / op 46):
     *   src_buf = pal[16] (64 B) + packed nibbles (high=even, low=odd),
     *   sca=alpha_mode(0=0x00, 1=keep, 2=0xff). */
    const int w = req.dst.width, h = req.dst.height;
    const int am = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || src_len < 64u || am < 0 || am > 2) {
      rc = 1u;
    } else {
      uint32_t pal[16];
      memcpy(pal, src_buf, 64u);
      for (int i = 0; i < 16; ++i) {
        if (am == 0) {
          pal[i] &= 0x00ffffffu;
        } else if (am == 2) {
          pal[i] |= 0xff000000u;
        }
      }
      const uint8_t *nib_base = src_buf + 64u;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint8_t *sr = nib_base + src_row0 + (ptrdiff_t)y * req.src.stride;
        for (int x = 0; x < w; ++x) {
          const uint8_t byte = sr[x >> 1];
          const uint32_t idx = (x & 1) ? (byte & 0xfu) : ((byte >> 4) & 0xfu);
          d32[x] = pal[idx];
        }
      }
    }
  }
  else if (req.variant == 38u && req.num_rects == 1u) {
    /* Exact 32bpp channel-permutation swizzle oracle (matching swizzle_rgba_32_bsc / op 47):
     *   sca=mode(0:BGRA<->RGBA, 1:BGRA->RGBX(a=0xff), 2:ARGB->BGRA, 3:ABGR->BGRA). */
    const int w = req.dst.width, h = req.dst.height;
    const int mode = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || mode < 0 || mode > 3) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          const uint32_t b0 = p & 0xffu, b1 = (p >> 8) & 0xffu, b2 = (p >> 16) & 0xffu, b3 = p >> 24;
          if (mode == 0) {
            d32[x] = b2 | (b1 << 8) | (b0 << 16) | (b3 << 24);
          } else if (mode == 1) {
            d32[x] = b2 | (b1 << 8) | (b0 << 16) | 0xff000000u;
          } else if (mode == 2) {
            d32[x] = b3 | (b2 << 8) | (b1 << 16) | (b0 << 24);
          } else {
            d32[x] = b1 | (b2 << 8) | (b3 << 16) | (b0 << 24);
          }
        }
      }
    }
  }
  else if (req.variant == 39u && req.num_rects == 1u) {
    /* Exact 1bpp MSB-first monochrome -> 32bpp oracle
     * (matching convert_mono1_to_32_bsc / op 48):
     *   dst.red_mask=c0, dst.green_mask=c1, sca=bit_off(0..7). */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t c0 = req.dst.red_mask, c1 = req.dst.green_mask;
    const int bit_off = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || bit_off < 0 || bit_off > 7) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint8_t *sr = src_buf + src_row0 + (ptrdiff_t)y * req.src.stride;
        for (int x = 0; x < w; ++x) {
          const int bp = bit_off + x;
          const uint32_t b = sr[bp >> 3];
          d32[x] = (b & (0x80u >> (uint32_t)(bp & 7))) ? c1 : c0;
        }
      }
    }
  }
  else if (req.variant == 40u && req.num_rects == 1u) {
    /* Exact separable edge-clamped 3x3 (r=1) / 5x5 (r=2) BGRA32 box blur oracle
     * (matching box_blur_3x3_32_bsc / box_blur_5x5_32_bsc / op 49):
     *   sca=radius(1|2). */
    const int w = req.dst.width, h = req.dst.height;
    const int r = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || (r != 1 && r != 2)) {
      rc = 1u;
    } else {
      const uint32_t k = (uint32_t)((2 * r + 1) * (2 * r + 1));
      const uint32_t half = k >> 1;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          uint32_t s0 = 0u, s1 = 0u, s2 = 0u, s3 = 0u;
          for (int ky = -r; ky <= r; ++ky) {
            int sy = y + ky;
            if (sy < 0) sy = 0;
            if (sy >= h) sy = h - 1;
            const uint32_t *sr = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
            for (int kx = -r; kx <= r; ++kx) {
              int sx = x + kx;
              if (sx < 0) sx = 0;
              if (sx >= w) sx = w - 1;
              const uint32_t p = sr[sx];
              s0 += p & 0xffu;
              s1 += (p >> 8) & 0xffu;
              s2 += (p >> 16) & 0xffu;
              s3 += (p >> 24) & 0xffu;
            }
          }
          d32[x] = ((s0 + half) / k) |
                   (((s1 + half) / k) << 8) |
                   (((s2 + half) / k) << 16) |
                   (((s3 + half) / k) << 24);
        }
      }
    }
  }
  else if (req.variant == 41u && req.num_rects == 1u) {
    /* Exact 3x3 BGRA32 convolution (matching convolve_3x3_sharpen_edge_32_bsc / op 50):
     *   sca=mode(0=sharpen, 1=emboss, 2=sobel), preserves center alpha byte. */
    const int w = req.dst.width, h = req.dst.height;
    const int mode = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || mode < 0 || mode > 2) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const int ym = (y > 0) ? (y - 1) : 0;
        const int yp = (y + 1 < h) ? (y + 1) : (h - 1);
        const uint32_t *rt = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)ym * req.src.stride);
        const uint32_t *rm = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        const uint32_t *rb = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)yp * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const int xm = (x > 0) ? (x - 1) : 0;
          const int xp = (x + 1 < w) ? (x + 1) : (w - 1);
          const uint32_t ptl = rt[xm], ptc = rt[x], ptr = rt[xp];
          const uint32_t pml = rm[xm], pmc = rm[x], pmr = rm[xp];
          const uint32_t pbl = rb[xm], pbc = rb[x], pbr = rb[xp];
          uint32_t out = pmc & 0xff000000u;
          for (int c = 0; c < 3; ++c) {
            const int sh = c * 8;
            const int tl = (int)((ptl >> sh) & 0xffu);
            const int tc = (int)((ptc >> sh) & 0xffu);
            const int tr = (int)((ptr >> sh) & 0xffu);
            const int ml = (int)((pml >> sh) & 0xffu);
            const int mc = (int)((pmc >> sh) & 0xffu);
            const int mr = (int)((pmr >> sh) & 0xffu);
            const int bl = (int)((pbl >> sh) & 0xffu);
            const int bc = (int)((pbc >> sh) & 0xffu);
            const int br = (int)((pbr >> sh) & 0xffu);
            int v = 0;
            if (mode == 0) {
              v = 5 * mc - tc - bc - ml - mr;
            } else if (mode == 1) {
              v = 128 - 2 * tl - tc - ml + mc + mr + bc + 2 * br;
            } else {
              int gx = (tr + 2 * mr + br) - (tl + 2 * ml + bl);
              int gy = (bl + 2 * bc + br) - (tl + 2 * tc + tr);
              if (gx < 0) gx = -gx;
              if (gy < 0) gy = -gy;
              v = gx + gy;
            }
            if (v < 0) v = 0;
            if (v > 255) v = 255;
            out |= ((uint32_t)v << sh);
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 42u && req.num_rects == 1u) {
    /* Exact color-key + constant/per-pixel alpha blend oracle
     * (matching color_key_alpha_blend_32_bsc / op 51):
     *   dst.red_mask=color_key, sca=const_alpha, offset_x=use_src_alpha(0|1). */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t key24 = req.dst.red_mask & 0x00ffffffu;
    const uint32_t ca = (uint32_t)req.source_constant_alpha;
    const int use_sa = req.offset_x;
    if (w <= 0 || h <= 0 || (use_sa != 0 && use_sa != 1)) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t sp = s32[x];
          if ((sp & 0x00ffffffu) == key24) continue;
          const uint32_t dp = d32[x];
          const uint32_t a = use_sa ? (((sp >> 24) * ca + 127u) / 255u) : ca;
          const uint32_t ia = 255u - a;
          const uint32_t ob = ((sp & 0xffu) * a + (dp & 0xffu) * ia + 127u) / 255u;
          const uint32_t og = (((sp >> 8) & 0xffu) * a + ((dp >> 8) & 0xffu) * ia + 127u) / 255u;
          const uint32_t or_ = (((sp >> 16) & 0xffu) * a + ((dp >> 16) & 0xffu) * ia + 127u) / 255u;
          d32[x] = ob | (og << 8) | (or_ << 16) | (dp & 0xff000000u);
        }
      }
    }
  }
  else if (req.variant == 43u && req.num_rects == 1u) {
    /* Exact 3x256B R/G/B LUT gamma/color-grading oracle (matching lut_gamma_curves_32_bsc / op 52):
     *   src_buf = lut_r[256] + lut_g[256] + lut_b[256] (768 B) + src pixels,
     *   sca=alpha_mode (0=preserve src alpha, 1=preserve dst alpha, 2=force 0xff). */
    const int w = req.dst.width, h = req.dst.height;
    const int amode = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || src_len < 768u || amode < 0 || amode > 2) {
      rc = 1u;
    } else {
      const uint8_t *lut_r = src_buf;
      const uint8_t *lut_g = src_buf + 256u;
      const uint8_t *lut_b = src_buf + 512u;
      const uint8_t *s_base = src_buf + 768u;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(s_base + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t sp = s32[x];
          const uint32_t dp = d32[x];
          const uint32_t nb = lut_b[sp & 0xffu];
          const uint32_t ng = lut_g[(sp >> 8) & 0xffu];
          const uint32_t nr = lut_r[(sp >> 16) & 0xffu];
          uint32_t na = (sp & 0xff000000u);
          if (amode == 1) {
            na = (dp & 0xff000000u);
          } else if (amode == 2) {
            na = 0xff000000u;
          }
          d32[x] = nb | (ng << 8) | (nr << 16) | na;
        }
      }
    }
  }
  else if (req.variant == 44u && req.num_rects == 1u) {
    /* Exact IEEE-754 f32 2-stop radial gradient oracle (matching radial_gradient_32_bsc / op 53):
     *   dst.red_mask=inner_color, dst.green_mask=outer_color,
     *   offset_x=cx, offset_y=cy, dst.blue_mask=radius (> 0). */
    const int w = req.dst.width, h = req.dst.height;
    const int32_t cx = req.offset_x;
    const int32_t cy = req.offset_y;
    const int32_t radius = (int32_t)req.dst.blue_mask;
    const uint32_t c_in = req.dst.red_mask;
    const uint32_t c_out = req.dst.green_mask;
    if (w <= 0 || h <= 0 || radius <= 0) {
      rc = 1u;
    } else {
      const float inv_r = 1.0f / (float)radius;
      const uint32_t ib = c_in & 0xffu, ig = (c_in >> 8) & 0xffu, ir = (c_in >> 16) & 0xffu, ia = (c_in >> 24) & 0xffu;
      const uint32_t ob = c_out & 0xffu, og = (c_out >> 8) & 0xffu, or_ = (c_out >> 16) & 0xffu, oa = (c_out >> 24) & 0xffu;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const float dy = (float)((int64_t)y - (int64_t)cy);
        const float dy2 = dy * dy;
        for (int x = 0; x < w; ++x) {
          const float dx = (float)((int64_t)x - (int64_t)cx);
          const float d2 = dx * dx + dy2;
          const float dist = (d2 <= 0.0f) ? 0.0f : sqrtf(d2);
          float t = dist * inv_r;
          if (t < 0.0f) { t = 0.0f; }
          if (t > 1.0f) { t = 1.0f; }
          const uint32_t wt = (uint32_t)(t * 255.0f + 0.5f);
          const uint32_t it = 255u - wt;
          const uint32_t sb = ib * it + ob * wt + 128u;
          const uint32_t sg = ig * it + og * wt + 128u;
          const uint32_t sr = ir * it + or_ * wt + 128u;
          const uint32_t sa = ia * it + oa * wt + 128u;
          const uint32_t rb = (sb + (sb >> 8)) >> 8;
          const uint32_t rg = (sg + (sg >> 8)) >> 8;
          const uint32_t rr = (sr + (sr >> 8)) >> 8;
          const uint32_t ra = (sa + (sa >> 8)) >> 8;
          d32[x] = rb | (rg << 8) | (rr << 16) | (ra << 24);
        }
      }
    }
  }
  else if (req.variant == 45u && req.num_rects == 1u) {
    /* Exact 32bpp XRGB8888 -> 16bpp RGB555 (0RRRRRGGGGGBBBBB) oracle
     * (matching convert_32_to_16_555_bsc / op 54). */
    const int w = req.dst.width, h = req.dst.height;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint16_t *d16 = (uint16_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          d16[x] = (uint16_t)(((p >> 9) & 0x7c00u) | ((p >> 6) & 0x03e0u) | ((p >> 3) & 0x001fu));
        }
      }
    }
  }
  else if (req.variant == 46u && req.num_rects == 1u) {
    /* Exact premultiplied BGRA8888 Porter-Duff oracle (matching porter_duff_modes_32_bsc / op 55):
     *   sca=mode (0:SRC_IN, 1:DST_IN, 2:SRC_OUT, 3:DST_OUT, 4:SRC_ATOP, 5:XOR). */
    const int w = req.dst.width, h = req.dst.height;
    const int mode = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || mode < 0 || mode > 5) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t sp = s32[x];
          const uint32_t dp = d32[x];
          const uint32_t sa = (sp >> 24) & 0xffu;
          const uint32_t da = (dp >> 24) & 0xffu;
          uint32_t fs = 0u, fd = 0u;
          if (mode == 0) { fs = da; }
          else if (mode == 1) { fd = sa; }
          else if (mode == 2) { fs = 255u - da; }
          else if (mode == 3) { fd = 255u - sa; }
          else if (mode == 4) { fs = da; fd = 255u - sa; }
          else { fs = 255u - da; fd = 255u - sa; }
          uint32_t out = 0u;
          for (int c = 0; c < 4; ++c) {
            const int sh = c * 8;
            uint32_t sum = ((sp >> sh) & 0xffu) * fs + ((dp >> sh) & 0xffu) * fd;
            if (sum > 65535u) { sum = 65535u; }
            uint32_t t = sum + 127u;
            if (t > 65535u) { t = 65535u; }
            uint32_t v = ((t + 1u) + (t >> 8)) >> 8;
            if (v > 255u) { v = 255u; }
            out |= (v << sh);
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 47u && req.num_rects == 1u) {
    /* Exact 32bpp BGRA/RGBA -> 24bpp packed BGR/RGB oracle
     * (matching convert_32_to_24_bgr_bsc / op 56): sca=swap_rb (0|1). */
    const int w = req.dst.width, h = req.dst.height;
    const int swap_rb = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || (swap_rb != 0 && swap_rb != 1)) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint8_t *d8 = dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride;
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          const uint8_t b0 = (uint8_t)(p & 0xffu);
          const uint8_t b1 = (uint8_t)((p >> 8) & 0xffu);
          const uint8_t b2 = (uint8_t)((p >> 16) & 0xffu);
          d8[x * 3 + 0] = swap_rb ? b2 : b0;
          d8[x * 3 + 1] = b1;
          d8[x * 3 + 2] = swap_rb ? b0 : b2;
        }
      }
    }
  }
  else if (req.variant == 48u && req.num_rects == 1u) {
    /* Exact 1bpp MSB-first MaskBlt onto 32bpp oracle (matching mask_blt_32_bsc / op 57):
     *   src_buf = mask_bytes (m_stride * h) + src pixels,
     *   dst.red_mask=pat_color, dst.green_mask=fg_rop, dst.blue_mask=bg_rop,
     *   offset_x=mask_x (>= 0), offset_y=m_stride (> 0). */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t pat = req.dst.red_mask;
    const int fg_rop = (int)req.dst.green_mask;
    const int bg_rop = (int)req.dst.blue_mask;
    const int mask_x = req.offset_x;
    const int m_stride = req.offset_y;
    const uint32_t m_total = (uint32_t)(m_stride > 0 ? m_stride : 0) * (uint32_t)(h > 0 ? h : 0);
    if (w <= 0 || h <= 0 || mask_x < 0 || m_stride <= 0 || src_len < m_total ||
        fg_rop < 0 || fg_rop > 5 || bg_rop < 0 || bg_rop > 5) {
      rc = 1u;
    } else {
      const uint8_t *m_base = src_buf;
      const uint8_t *s_base = src_buf + m_total;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(s_base + src_row0 + (ptrdiff_t)y * req.src.stride);
        const uint8_t *mr = m_base + (ptrdiff_t)y * m_stride;
        for (int x = 0; x < w; ++x) {
          const int bit_idx = mask_x + x;
          const int mbit = (mr[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1;
          const int rop = mbit ? fg_rop : bg_rop;
          const uint32_t dp = d32[x];
          const uint32_t sp = s32[x];
          if (rop == 0) { d32[x] = sp; }
          else if (rop == 1) { d32[x] = dp; }
          else if (rop == 2) { d32[x] = sp ^ dp; }
          else if (rop == 3) { d32[x] = sp & dp; }
          else if (rop == 4) { d32[x] = sp | dp; }
          else { d32[x] = pat; }
        }
      }
    }
  }
  else if (req.variant == 49u && req.num_rects == 1u) {
    /* Exact 16.16 fixed-point affine parallelogram blit oracle
     * (matching plg_blt_affine_32_bsc / op 58):
     *   src_buf holds int32_t params[6] (u0,v0,dudx,dvdx,dudy,dvdy) = 24 B + src pixels,
     *   dst.red_mask=oob_color, sca=flags(bit0=bilinear, bit1=oob_fill). */
    const int dw = req.dst.width, dh = req.dst.height;
    const int sw = req.src.width, sh = req.src.height;
    const int flags = (int)req.source_constant_alpha;
    const int bilin = flags & 1;
    const int oob_fill = (flags >> 1) & 1;
    const uint32_t oob_c = req.dst.red_mask;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0 || src_len < 24u || (flags & ~3) != 0) {
      rc = 1u;
    } else {
      int32_t p[6];
      memcpy(p, src_buf, 24u);
      const uint8_t *s_base = src_buf + 24u;
      for (int y = 0; y < dh; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < dw; ++x) {
          const int64_t u = (int64_t)p[0] + (int64_t)x * (int64_t)p[2] + (int64_t)y * (int64_t)p[4];
          const int64_t v = (int64_t)p[1] + (int64_t)x * (int64_t)p[3] + (int64_t)y * (int64_t)p[5];
          const int32_t ix = (int32_t)(u >> 16);
          const int32_t iy = (int32_t)(v >> 16);
          if (oob_fill && (ix < 0 || ix >= sw || iy < 0 || iy >= sh)) {
            d32[x] = oob_c;
            continue;
          }
          if (!bilin) {
            int32_t cx = ix; if (cx < 0) cx = 0; if (cx >= sw) cx = sw - 1;
            int32_t cy = iy; if (cy < 0) cy = 0; if (cy >= sh) cy = sh - 1;
            const uint32_t *sr = (const uint32_t *)(s_base + src_row0 + (ptrdiff_t)cy * req.src.stride);
            d32[x] = sr[cx];
          } else {
            int32_t x0 = ix; if (x0 < 0) x0 = 0; if (x0 >= sw) x0 = sw - 1;
            int32_t y0 = iy; if (y0 < 0) y0 = 0; if (y0 >= sh) y0 = sh - 1;
            int32_t x1 = ix + 1; if (x1 < 0) x1 = 0; if (x1 >= sw) x1 = sw - 1;
            int32_t y1 = iy + 1; if (y1 < 0) y1 = 0; if (y1 >= sh) y1 = sh - 1;
            const uint32_t fx = (uint32_t)((u >> 8) & 255);
            const uint32_t fy = (uint32_t)((v >> 8) & 255);
            const uint32_t ifx = 256u - fx, ify = 256u - fy;
            const uint32_t *r0 = (const uint32_t *)(s_base + src_row0 + (ptrdiff_t)y0 * req.src.stride);
            const uint32_t *r1 = (const uint32_t *)(s_base + src_row0 + (ptrdiff_t)y1 * req.src.stride);
            const uint32_t p00 = r0[x0], p10 = r0[x1], p01 = r1[x0], p11 = r1[x1];
            const uint32_t top = ((((p00 & 0x00ff00ffu) * ifx + (p10 & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu)
                               | ((((p00 >> 8) & 0x00ff00ffu) * ifx + ((p10 >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u);
            const uint32_t bot = ((((p01 & 0x00ff00ffu) * ifx + (p11 & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu)
                               | ((((p01 >> 8) & 0x00ff00ffu) * ifx + ((p11 >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u);
            d32[x] = ((((top & 0x00ff00ffu) * ify + (bot & 0x00ff00ffu) * fy) >> 8) & 0x00ff00ffu)
                   | ((((top >> 8) & 0x00ff00ffu) * ify + ((bot >> 8) & 0x00ff00ffu) * fy) & 0xff00ff00u);
          }
        }
      }
    }
  }
  else if (req.variant == 50u && req.num_rects == 1u) {
    /* Exact 3-plane YUV420p/I420 -> BGRA32 oracle (matching i420_bt709_to_bgra32_bsc / op 59):
     *   src_buf = Y(y_st * h) + U(uv_st * uv_h) + V(uv_st * uv_h),
     *   offset_x=matrix(0=BT.709, 1=BT.601), offset_y=uv_stride, sca=alpha_mode(0|1). */
    const int w = req.dst.width, h = req.dst.height;
    const int mat = req.offset_x;
    const int uv_st = req.offset_y;
    const int am = (int)req.source_constant_alpha;
    const int uv_h = (h + 1) >> 1;
    const int y_st_abs = req.src.stride >= 0 ? req.src.stride : -req.src.stride;
    const int uv_st_abs = uv_st >= 0 ? uv_st : -uv_st;
    const uint32_t y_sz = (uint32_t)y_st_abs * (uint32_t)(h > 0 ? h : 0);
    const uint32_t uv_sz = (uint32_t)uv_st_abs * (uint32_t)(uv_h > 0 ? uv_h : 0);
    if (w <= 0 || h <= 0 || (mat != 0 && mat != 1) || (am != 0 && am != 1) || src_len < y_sz + uv_sz * 2u) {
      rc = 1u;
    } else {
      const int32_t kR  = (mat == 0) ? 459  : 409;
      const int32_t kGU = (mat == 0) ? -55  : -100;
      const int32_t kGV = (mat == 0) ? -136 : -208;
      const int32_t kB  = (mat == 0) ? 541  : 516;
      const uint32_t a_or = am ? 0xff000000u : 0u;
      const uint8_t *y_base = src_buf + src_row0;
      const uint32_t uv_r0 = (uv_st >= 0) ? 0u : (uint32_t)((uv_h - 1) * uv_st_abs);
      const uint8_t *u_base = src_buf + y_sz + uv_r0;
      const uint8_t *v_base = src_buf + y_sz + uv_sz + uv_r0;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint8_t *yr = y_base + (ptrdiff_t)y * req.src.stride;
        const uint8_t *ur = u_base + (ptrdiff_t)(y >> 1) * uv_st;
        const uint8_t *vr = v_base + (ptrdiff_t)(y >> 1) * uv_st;
        for (int x = 0; x < w; ++x) {
          const int32_t Y = (int32_t)yr[x] - 16;
          const int32_t D = (int32_t)ur[x >> 1] - 128;
          const int32_t E = (int32_t)vr[x >> 1] - 128;
          const int32_t C = 298 * Y + 128;
          int32_t r = (C + kR * E) >> 8;
          int32_t g = (C + kGU * D + kGV * E) >> 8;
          int32_t b = (C + kB * D) >> 8;
          if (r < 0) r = 0; else if (r > 255) r = 255;
          if (g < 0) g = 0; else if (g > 255) g = 255;
          if (b < 0) b = 0; else if (b > 255) b = 255;
          d32[x] = ((uint32_t)b | ((uint32_t)g << 8) | ((uint32_t)r << 16)) | a_or;
        }
      }
    }
  }
  else if (req.variant == 51u && req.num_rects == 1u) {
    /* Exact 32bpp BGRA -> 16bpp RGB565 oracle (matching convert_32_to_16_565_bsc / op 60):
     *   sca=dither (0=exact right-shift, 1=2x2 Bayer [[0,4],[6,2]] ordered dither). */
    const int w = req.dst.width, h = req.dst.height;
    const int dither = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || (dither != 0 && dither != 1)) {
      rc = 1u;
    } else {
      static const uint32_t bayer[2][2] = { { 0u, 4u }, { 6u, 2u } };
      for (int y = 0; y < h; ++y) {
        uint16_t *d16 = (uint16_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          uint32_t b = p & 0xffu;
          uint32_t g = (p >> 8) & 0xffu;
          uint32_t r = (p >> 16) & 0xffu;
          if (dither) {
            const uint32_t bd = bayer[y & 1][x & 1];
            b += bd; if (b > 255u) { b = 255u; }
            g += (bd >> 1); if (g > 255u) { g = 255u; }
            r += bd; if (r > 255u) { r = 255u; }
          }
          d16[x] = (uint16_t)(((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3));
        }
      }
    }
  }
  else if (req.variant == 52u && req.num_rects == 1u) {
    /* Exact 4x4 Q8.8 ColorMatrix + bias oracle (matching color_matrix_4x4_32_bsc / op 61):
     *   src_buf holds int32_t mat[20] (80 B: 4 rows x [m0,m1,m2,m3,bias]) + src pixels. */
    const int w = req.dst.width, h = req.dst.height;
    if (w <= 0 || h <= 0 || src_len < 80u) {
      rc = 1u;
    } else {
      int32_t m[20];
      memcpy(m, src_buf, 80u);
      const uint8_t *s_base = src_buf + 80u;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(s_base + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          const int32_t c0 = (int32_t)(p & 0xffu);
          const int32_t c1 = (int32_t)((p >> 8) & 0xffu);
          const int32_t c2 = (int32_t)((p >> 16) & 0xffu);
          const int32_t c3 = (int32_t)(p >> 24);
          uint32_t out = 0u;
          for (int j = 0; j < 4; ++j) {
            const int32_t *row = &m[j * 5];
            int32_t v = (c0 * row[0] + c1 * row[1] + c2 * row[2] + c3 * row[3] + row[4] + 128) >> 8;
            if (v < 0) { v = 0; }
            if (v > 255) { v = 255; }
            out |= ((uint32_t)v << (j * 8));
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 53u && req.num_rects == 1u) {
    /* Exact 32bpp BGRA -> 8bpp grayscale oracle (matching convert_32_to_8_gray_bsc / op 62):
     *   sca=matrix (0=BT.601: 77/150/29, 1=BT.709: 54/183/19). */
    const int w = req.dst.width, h = req.dst.height;
    const int mat = (int)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || (mat != 0 && mat != 1)) {
      rc = 1u;
    } else {
      const uint32_t kR = mat ? 54u  : 77u;
      const uint32_t kG = mat ? 183u : 150u;
      const uint32_t kB = mat ? 19u  : 29u;
      for (int y = 0; y < h; ++y) {
        uint8_t *d8 = dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride;
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          const uint32_t b = p & 0xffu;
          const uint32_t g = (p >> 8) & 0xffu;
          const uint32_t r = (p >> 16) & 0xffu;
          d8[x] = (uint8_t)((r * kR + g * kG + b * kB + 128u) >> 8);
        }
      }
    }
  }
  else if (req.variant == 54u && req.num_rects == 1u) {
    /* Exact 4-corner bilinear RGBA32 gradient oracle (matching gradient_bilinear_quad_32_bsc / op 63):
     *   dst.red_mask=c00, dst.green_mask=c10, dst.blue_mask=c01, offset_x=(int32_t)c11. */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t c00 = req.dst.red_mask;
    const uint32_t c10 = req.dst.green_mask;
    const uint32_t c01 = req.dst.blue_mask;
    const uint32_t c11 = (uint32_t)req.offset_x;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      const int32_t u_step = (w > 1) ? (16777216 / (w - 1)) : 0;
      for (int y = 0; y < h; ++y) {
        const int32_t fy = (h > 1) ? (int32_t)(((int64_t)y * 256) / (int64_t)(h - 1)) : 0;
        const int32_t ify = 256 - fy;
        int32_t lc[4], rc_c[4];
        for (int c = 0; c < 4; ++c) {
          const int sh = c * 8;
          lc[c] = (int32_t)((((int32_t)((c00 >> sh) & 0xffu) * ify) + ((int32_t)((c01 >> sh) & 0xffu) * fy) + 128) >> 8);
          rc_c[c] = (int32_t)((((int32_t)((c10 >> sh) & 0xffu) * ify) + ((int32_t)((c11 >> sh) & 0xffu) * fy) + 128) >> 8);
        }
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const int32_t fx = (x * u_step) >> 16;
          const int32_t ifx = 256 - fx;
          uint32_t out = 0u;
          for (int c = 0; c < 4; ++c) {
            const uint32_t v = (uint32_t)((lc[c] * ifx + rc_c[c] * fx + 128) >> 8);
            out |= (v << (c * 8));
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 55u && req.num_rects == 1u) {
    /* Exact scaled 16bpp RGB565 -> 32bpp BGRA oracle (matching stretch_16_565_to_32_bsc / op 64):
     *   offset_x=mode(0=nearest, 1=8.8 bilinear), sca=alpha_byte. */
    const int dw = req.dst.width, dh = req.dst.height;
    const int sw = req.src.width, sh = req.src.height;
    const int mode = req.offset_x;
    const uint32_t ab = ((uint32_t)req.source_constant_alpha & 0xffu) << 24;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0 || (mode != 0 && mode != 1)) {
      rc = 1u;
    } else {
      const int32_t u_step = (sw > 1 && dw > 1) ? (((sw - 1) * 256) / (dw - 1)) : 0;
      const int32_t v_step = (sh > 1 && dh > 1) ? (((sh - 1) * 256) / (dh - 1)) : 0;
      for (int dy = 0; dy < dh; ++dy) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)dy * req.dst.stride);
        if (mode == 0) {
          const int sy = (dy * sh) / dh;
          const uint16_t *s16 = (const uint16_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
          for (int dx = 0; dx < dw; ++dx) {
            const int sx = (dx * sw) / dw;
            const uint32_t p = s16[sx];
            const uint32_t r5 = (p >> 11) & 0x1fu, g6 = (p >> 5) & 0x3fu, b5 = p & 0x1fu;
            const uint32_t r = (r5 << 3) | (r5 >> 2), g = (g6 << 2) | (g6 >> 4), b = (b5 << 3) | (b5 >> 2);
            d32[dx] = b | (g << 8) | (r << 16) | ab;
          }
        } else {
          const int32_t v = dy * v_step;
          const int32_t sy0 = v >> 8;
          const int32_t sy1 = (sy0 + 1 < sh) ? (sy0 + 1) : sy0;
          const uint32_t fy = (uint32_t)(v & 255), ify = 256u - fy;
          const uint16_t *r0 = (const uint16_t *)(src_buf + src_row0 + (ptrdiff_t)sy0 * req.src.stride);
          const uint16_t *r1 = (const uint16_t *)(src_buf + src_row0 + (ptrdiff_t)sy1 * req.src.stride);
          for (int dx = 0; dx < dw; ++dx) {
            const int32_t u = dx * u_step;
            const int32_t sx0 = u >> 8;
            const int32_t sx1 = (sx0 + 1 < sw) ? (sx0 + 1) : sx0;
            const uint32_t fx = (uint32_t)(u & 255), ifx = 256u - fx;
            uint32_t ps[4];
            const uint32_t raw[4] = { r0[sx0], r0[sx1], r1[sx0], r1[sx1] };
            for (int k = 0; k < 4; ++k) {
              const uint32_t p = raw[k];
              const uint32_t r5 = (p >> 11) & 0x1fu, g6 = (p >> 5) & 0x3fu, b5 = p & 0x1fu;
              const uint32_t r = (r5 << 3) | (r5 >> 2), g = (g6 << 2) | (g6 >> 4), b = (b5 << 3) | (b5 >> 2);
              ps[k] = b | (g << 8) | (r << 16) | ab;
            }
            const uint32_t top = ((((ps[0] & 0x00ff00ffu) * ifx + (ps[1] & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu)
                               | ((((ps[0] >> 8) & 0x00ff00ffu) * ifx + ((ps[1] >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u);
            const uint32_t bot = ((((ps[2] & 0x00ff00ffu) * ifx + (ps[3] & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu)
                               | ((((ps[2] >> 8) & 0x00ff00ffu) * ifx + ((ps[3] >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u);
            d32[dx] = ((((top & 0x00ff00ffu) * ify + (bot & 0x00ff00ffu) * fy) >> 8) & 0x00ff00ffu)
                    | ((((top >> 8) & 0x00ff00ffu) * ify + ((bot >> 8) & 0x00ff00ffu) * fy) & 0xff00ff00u);
          }
        }
      }
    }
  }
  else if (req.variant == 56u && req.num_rects == 1u) {
    /* Exact DWM drop-shadow alpha-blur + SRC_OVER oracle (matching shadow_blur_alpha_32_bsc / op 65):
     *   dst.red_mask=shadow_argb, sca=radius (1=3x3, 2=5x5). */
    const int w = req.dst.width, h = req.dst.height;
    const int r = (int)req.source_constant_alpha;
    const uint32_t sh_c = req.dst.red_mask;
    if (w <= 0 || h <= 0 || (r != 1 && r != 2)) {
      rc = 1u;
    } else {
      const uint32_t sh_b = sh_c & 0xffu, sh_g = (sh_c >> 8) & 0xffu, sh_r = (sh_c >> 16) & 0xffu, sh_a = (sh_c >> 24) & 0xffu;
      const uint32_t k = (uint32_t)((2 * r + 1) * (2 * r + 1));
      const uint32_t half = k >> 1;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          uint32_t sa = 0u;
          for (int ky = -r; ky <= r; ++ky) {
            int sy = y + ky; if (sy < 0) { sy = 0; } if (sy >= h) { sy = h - 1; }
            const uint32_t *sr = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
            for (int kx = -r; kx <= r; ++kx) {
              int sx = x + kx; if (sx < 0) { sx = 0; } if (sx >= w) { sx = w - 1; }
              sa += (sr[sx] >> 24) & 0xffu;
            }
          }
          const uint32_t blur_a = (sa + half) / k;
          const uint32_t eff_a = (blur_a * sh_a + 127u) / 255u;
          const uint32_t ia = 255u - eff_a;
          const uint32_t dp = d32[x];
          const uint32_t ob = (sh_b * eff_a + (dp & 0xffu) * ia + 127u) / 255u;
          const uint32_t og = (sh_g * eff_a + ((dp >> 8) & 0xffu) * ia + 127u) / 255u;
          const uint32_t or_ = (sh_r * eff_a + ((dp >> 16) & 0xffu) * ia + 127u) / 255u;
          uint32_t oa = eff_a + ((((dp >> 24) & 0xffu) * ia + 127u) / 255u);
          if (oa > 255u) { oa = 255u; }
          d32[x] = ob | (og << 8) | (or_ << 16) | (oa << 24);
        }
      }
    }
  }
  else if (req.variant == 57u && req.num_rects == 1u) {
    /* Exact scaled 16bpp XRGB1555 -> 32bpp BGRA oracle (matching stretch_16_555_to_32_bsc / op 66):
     *   offset_x=mode(0=nearest, 1=8.8 bilinear), sca=alpha_byte. */
    const int dw = req.dst.width, dh = req.dst.height;
    const int sw = req.src.width, sh = req.src.height;
    const int mode = req.offset_x;
    const uint32_t ab = ((uint32_t)req.source_constant_alpha & 0xffu) << 24;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0 || (mode != 0 && mode != 1)) {
      rc = 1u;
    } else {
      const int32_t u_step = (sw > 1 && dw > 1) ? (((sw - 1) * 256) / (dw - 1)) : 0;
      const int32_t v_step = (sh > 1 && dh > 1) ? (((sh - 1) * 256) / (dh - 1)) : 0;
      for (int dy = 0; dy < dh; ++dy) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)dy * req.dst.stride);
        if (mode == 0) {
          const int sy = (dy * sh) / dh;
          const uint16_t *s16 = (const uint16_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
          for (int dx = 0; dx < dw; ++dx) {
            const int sx = (dx * sw) / dw;
            const uint32_t p = s16[sx];
            const uint32_t r5 = (p >> 10) & 0x1fu, g5 = (p >> 5) & 0x1fu, b5 = p & 0x1fu;
            const uint32_t r = (r5 << 3) | (r5 >> 2), g = (g5 << 3) | (g5 >> 2), b = (b5 << 3) | (b5 >> 2);
            d32[dx] = b | (g << 8) | (r << 16) | ab;
          }
        } else {
          const int32_t v = dy * v_step;
          const int32_t sy0 = v >> 8;
          const int32_t sy1 = (sy0 + 1 < sh) ? (sy0 + 1) : sy0;
          const uint32_t fy = (uint32_t)(v & 255), ify = 256u - fy;
          const uint16_t *r0 = (const uint16_t *)(src_buf + src_row0 + (ptrdiff_t)sy0 * req.src.stride);
          const uint16_t *r1 = (const uint16_t *)(src_buf + src_row0 + (ptrdiff_t)sy1 * req.src.stride);
          for (int dx = 0; dx < dw; ++dx) {
            const int32_t u = dx * u_step;
            const int32_t sx0 = u >> 8;
            const int32_t sx1 = (sx0 + 1 < sw) ? (sx0 + 1) : sx0;
            const uint32_t fx = (uint32_t)(u & 255), ifx = 256u - fx;
            uint32_t ps[4];
            const uint32_t raw[4] = { r0[sx0], r0[sx1], r1[sx0], r1[sx1] };
            for (int k = 0; k < 4; ++k) {
              const uint32_t p = raw[k];
              const uint32_t r5 = (p >> 10) & 0x1fu, g5 = (p >> 5) & 0x1fu, b5 = p & 0x1fu;
              const uint32_t r = (r5 << 3) | (r5 >> 2), g = (g5 << 3) | (g5 >> 2), b = (b5 << 3) | (b5 >> 2);
              ps[k] = b | (g << 8) | (r << 16) | ab;
            }
            const uint32_t top = ((((ps[0] & 0x00ff00ffu) * ifx + (ps[1] & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu)
                               | ((((ps[0] >> 8) & 0x00ff00ffu) * ifx + ((ps[1] >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u);
            const uint32_t bot = ((((ps[2] & 0x00ff00ffu) * ifx + (ps[3] & 0x00ff00ffu) * fx) >> 8) & 0x00ff00ffu)
                               | ((((ps[2] >> 8) & 0x00ff00ffu) * ifx + ((ps[3] >> 8) & 0x00ff00ffu) * fx) & 0xff00ff00u);
            d32[dx] = ((((top & 0x00ff00ffu) * ify + (bot & 0x00ff00ffu) * fy) >> 8) & 0x00ff00ffu)
                    | ((((top >> 8) & 0x00ff00ffu) * ify + ((bot >> 8) & 0x00ff00ffu) * fy) & 0xff00ff00u);
          }
        }
      }
    }
  }
  else if (req.variant == 58u && req.num_rects == 1u) {
    /* Exact Catmull-Rom 4x4 Q8 fixed-point bicubic stretch oracle
     * (matching bicubic_stretch_32_bsc / op 67). */
    const int dw = req.dst.width, dh = req.dst.height;
    const int sw = req.src.width, sh = req.src.height;
    if (dw <= 0 || dh <= 0 || sw <= 0 || sh <= 0) {
      rc = 1u;
    } else {
      const int32_t u_step = (sw > 1 && dw > 1) ? (((sw - 1) * 256) / (dw - 1)) : 0;
      const int32_t v_step = (sh > 1 && dh > 1) ? (((sh - 1) * 256) / (dh - 1)) : 0;
      for (int dy = 0; dy < dh; ++dy) {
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
        const uint32_t *rows[4];
        for (int ky = 0; ky < 4; ++ky) {
          int sy = sy0 + ky - 1;
          if (sy < 0) { sy = 0; }
          if (sy >= sh) { sy = sh - 1; }
          rows[ky] = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
        }
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)dy * req.dst.stride);
        for (int dx = 0; dx < dw; ++dx) {
          const int32_t u = dx * u_step;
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
          int xs[4];
          for (int kx = 0; kx < 4; ++kx) {
            int sx = sx0 + kx - 1;
            if (sx < 0) { sx = 0; }
            if (sx >= sw) { sx = sw - 1; }
            xs[kx] = sx;
          }
          uint32_t out = 0u;
          for (int c = 0; c < 4; ++c) {
            const int shf = c * 8;
            int32_t htap[4];
            for (int ky = 0; ky < 4; ++ky) {
              const int32_t p0 = (int32_t)((rows[ky][xs[0]] >> shf) & 0xffu);
              const int32_t p1 = (int32_t)((rows[ky][xs[1]] >> shf) & 0xffu);
              const int32_t p2 = (int32_t)((rows[ky][xs[2]] >> shf) & 0xffu);
              const int32_t p3 = (int32_t)((rows[ky][xs[3]] >> shf) & 0xffu);
              int32_t hv = (p0 * wx[0] + p1 * wx[1] + p2 * wx[2] + p3 * wx[3] + 256) >> 9;
              if (hv < 0) { hv = 0; }
              if (hv > 255) { hv = 255; }
              htap[ky] = hv;
            }
            int32_t vv = (htap[0] * wy[0] + htap[1] * wy[1] + htap[2] * wy[2] + htap[3] * wy[3] + 256) >> 9;
            if (vv < 0) { vv = 0; }
            if (vv > 255) { vv = 255; }
            out |= ((uint32_t)vv << shf);
          }
          d32[dx] = out;
        }
      }
    }
  }
  else if (req.variant == 59u && req.num_rects == 1u) {
    /* Exact 3x3 Unsharp Mask oracle (matching unsharp_mask_32_bsc / op 68):
     *   offset_x=amount_q8(0..1024), sca=threshold(0..255). */
    const int w = req.dst.width, h = req.dst.height;
    const int32_t amt = req.offset_x;
    const int32_t thr = (int32_t)req.source_constant_alpha;
    if (w <= 0 || h <= 0 || amt < 0 || amt > 1024 || thr < 0 || thr > 255) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const uint32_t *sm = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          uint32_t sum_b = 0, sum_g = 0, sum_r = 0;
          for (int ky = -1; ky <= 1; ++ky) {
            int sy = y + ky; if (sy < 0) { sy = 0; } if (sy >= h) { sy = h - 1; }
            const uint32_t *sr = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
            for (int kx = -1; kx <= 1; ++kx) {
              int sx = x + kx; if (sx < 0) { sx = 0; } if (sx >= w) { sx = w - 1; }
              const uint32_t p = sr[sx];
              sum_b += p & 0xffu;
              sum_g += (p >> 8) & 0xffu;
              sum_r += (p >> 16) & 0xffu;
            }
          }
          const uint32_t op = sm[x];
          const int32_t ch_orig[3] = { (int32_t)(op & 0xffu), (int32_t)((op >> 8) & 0xffu), (int32_t)((op >> 16) & 0xffu) };
          const int32_t ch_blur[3] = { (int32_t)((sum_b + 4u) / 9u), (int32_t)((sum_g + 4u) / 9u), (int32_t)((sum_r + 4u) / 9u) };
          uint32_t out = op & 0xff000000u;
          for (int c = 0; c < 3; ++c) {
            const int32_t diff = ch_orig[c] - ch_blur[c];
            const int32_t adiff = diff < 0 ? -diff : diff;
            int32_t v = ch_orig[c];
            if (adiff >= thr) {
              v += (diff * amt) >> 8;
            }
            if (v < 0) { v = 0; }
            if (v > 255) { v = 255; }
            out |= ((uint32_t)v << (c * 8));
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 60u && req.num_rects == 1u) {
    /* Exact 32bpp BGRA -> 1bpp MSB-first monochrome oracle (matching convert_32_to_1_mono_bsc / op 69):
     *   offset_x=mode(0=threshold, 1=4x4 Bayer), sca=threshold(0..255). */
    const int w = req.dst.width, h = req.dst.height;
    const int mode = req.offset_x;
    const int32_t thr = (int32_t)req.source_constant_alpha;
    static const int32_t bayer4[4][4] = {
      {   0, 128,  32, 160 },
      { 192,  64, 224,  96 },
      {  48, 176,  16, 144 },
      { 240, 112, 208,  80 },
    };
    if (w <= 0 || h <= 0 || (mode != 0 && mode != 1) || thr < 0 || thr > 255) {
      rc = 1u;
    } else {
      const int d_rb = (w + 7) >> 3;
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint8_t *d8 = dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride;
        for (int bx = 0; bx < d_rb; ++bx) {
          uint8_t out_b = 0u;
          const int px0 = bx * 8;
          const int bits_n = (w - px0) < 8 ? (w - px0) : 8;
          for (int i = 0; i < bits_n; ++i) {
            const uint32_t p = s32[px0 + i];
            const uint32_t b = p & 0xffu, g = (p >> 8) & 0xffu, r = (p >> 16) & 0xffu;
            const int32_t luma = (int32_t)((r * 77u + g * 150u + b * 29u + 128u) >> 8);
            const int hit = mode ? (luma > bayer4[y & 3][i & 3]) : (luma >= thr);
            if (hit) { out_b |= (uint8_t)(0x80u >> i); }
          }
          d8[bx] = out_b;
        }
      }
    }
  }
  else if (req.variant == 61u && req.num_rects == 1u) {
    /* Exact 32bpp BGRA -> 8bpp 6x6x6 RGB cube palette oracle (matching convert_32_to_8_pal_bsc / op 70):
     *   offset_x=dither(0=nearest, 1=2x2 Bayer). */
    const int w = req.dst.width, h = req.dst.height;
    const int dither = req.offset_x;
    if (w <= 0 || h <= 0 || (dither != 0 && dither != 1)) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint8_t *d8 = dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride;
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          int32_t b = (int32_t)(p & 0xffu);
          int32_t g = (int32_t)((p >> 8) & 0xffu);
          int32_t r = (int32_t)((p >> 16) & 0xffu);
          if (dither) {
            const int32_t b2 = (((x ^ y) & 1) << 1) | (y & 1);
            const int32_t off = (b2 * 2 - 3) * 8;
            b += off; if (b < 0) { b = 0; } if (b > 255) { b = 255; }
            g += off; if (g < 0) { g = 0; } if (g > 255) { g = 255; }
            r += off; if (r < 0) { r = 0; } if (r > 255) { r = 255; }
          }
          const uint32_t b6 = (uint32_t)((b * 5 + 127) / 255);
          const uint32_t g6 = (uint32_t)((g * 5 + 127) / 255);
          const uint32_t r6 = (uint32_t)((r * 5 + 127) / 255);
          d8[x] = (uint8_t)(r6 * 36u + g6 * 6u + b6);
        }
      }
    }
  }
  else if (req.variant == 62u && req.num_rects == 1u) {
    /* Exact 3x3 Morphological Erode (mode=0) / Dilate (mode=1) oracle
     * (matching morph_erode_dilate_32_bsc / op 71): offset_x=mode. */
    const int w = req.dst.width, h = req.dst.height;
    const int mode = req.offset_x;
    if (w <= 0 || h <= 0 || (mode != 0 && mode != 1)) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          uint32_t acc[4] = {
            mode ? 0u : 255u, mode ? 0u : 255u, mode ? 0u : 255u, mode ? 0u : 255u
          };
          for (int ky = -1; ky <= 1; ++ky) {
            int sy = y + ky; if (sy < 0) { sy = 0; } if (sy >= h) { sy = h - 1; }
            const uint32_t *sr = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
            for (int kx = -1; kx <= 1; ++kx) {
              int sx = x + kx; if (sx < 0) { sx = 0; } if (sx >= w) { sx = w - 1; }
              const uint32_t p = sr[sx];
              for (int c = 0; c < 4; ++c) {
                const uint32_t v = (p >> (c * 8)) & 0xffu;
                if (mode) { if (v > acc[c]) { acc[c] = v; } }
                else      { if (v < acc[c]) { acc[c] = v; } }
              }
            }
          }
          d32[x] = acc[0] | (acc[1] << 8) | (acc[2] << 16) | (acc[3] << 24);
        }
      }
    }
  }
  else if (req.variant == 63u && req.num_rects == 1u) {
    /* Exact Manhattan RGB tolerance chroma-key SRC_OVER oracle
     * (matching chroma_key_blend_32_bsc / op 72):
     *   dst.red_mask=key_rgb, offset_x=tol_lo, offset_y=tol_hi. */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t key = req.dst.red_mask;
    const int32_t tol_lo = req.offset_x, tol_hi = req.offset_y;
    if (w <= 0 || h <= 0 || tol_lo < 0 || tol_hi < tol_lo || tol_hi > 765) {
      rc = 1u;
    } else {
      const int32_t span = tol_hi - tol_lo;
      const int32_t scale_q8 = (span > 0) ? (int32_t)((255u * 256u + ((uint32_t)span >> 1)) / (uint32_t)span) : 0;
      const int32_t kb = (int32_t)(key & 0xffu);
      const int32_t kg = (int32_t)((key >> 8) & 0xffu);
      const int32_t kr = (int32_t)((key >> 16) & 0xffu);
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t dp = d32[x], sp = s32[x];
          const int32_t sb = (int32_t)(sp & 0xffu), sg = (int32_t)((sp >> 8) & 0xffu), sr = (int32_t)((sp >> 16) & 0xffu);
          const int32_t db = sb - kb, dg = sg - kg, dr = sr - kr;
          const int32_t dist = (db < 0 ? -db : db) + (dg < 0 ? -dg : dg) + (dr < 0 ? -dr : dr);
          uint32_t a = 0u;
          if (dist >= tol_hi) { a = 255u; }
          else if (dist > tol_lo) {
            a = (uint32_t)(((dist - tol_lo) * scale_q8) >> 8);
            if (a > 255u) { a = 255u; }
          }
          const uint32_t ia = 255u - a;
          const uint32_t ob = ((uint32_t)sb * a + (dp & 0xffu) * ia + 127u) / 255u;
          const uint32_t og = ((uint32_t)sg * a + ((dp >> 8) & 0xffu) * ia + 127u) / 255u;
          const uint32_t or_ = ((uint32_t)sr * a + ((dp >> 16) & 0xffu) * ia + 127u) / 255u;
          const uint32_t oa = (255u * a + ((dp >> 24) & 0xffu) * ia + 127u) / 255u;
          d32[x] = ob | (og << 8) | (or_ << 16) | (oa << 24);
        }
      }
    }
  }
  else if (req.variant == 64u && req.num_rects == 1u) {
    /* Exact BGRA32 -> 2-plane NV12 oracle (matching convert_bgra32_to_nv12_bsc / op 73):
     *   offset_x=matrix(0=BT.601, 1=BT.709), dst_buf holds Y[h*y_stride] || UV[(h/2)*uv_stride],
     *   dst.red_mask=uv_stride (unsigned), dst.green_mask=uv_base_offset. */
    const int w = req.dst.width, h = req.dst.height;
    const int mat = req.offset_x;
    const int32_t uv_str = (int32_t)req.dst.red_mask;
    const uint32_t uv_base = req.dst.green_mask;
    if (w <= 0 || h <= 0 || (w & 1) != 0 || (h & 1) != 0 || (mat != 0 && mat != 1)) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint8_t *dy = dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride;
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          const int32_t b = (int32_t)(p & 0xffu), g = (int32_t)((p >> 8) & 0xffu), r = (int32_t)((p >> 16) & 0xffu);
          int32_t luma = mat ? (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16)
                             : (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
          if (luma < 0) { luma = 0; } if (luma > 255) { luma = 255; }
          dy[x] = (uint8_t)luma;
        }
      }
      for (int uy = 0; uy < (h >> 1); ++uy) {
        const uint32_t *r0 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)(uy * 2) * req.src.stride);
        const uint32_t *r1 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)(uy * 2 + 1) * req.src.stride);
        uint8_t *duv = dst_buf + uv_base + (ptrdiff_t)uy * uv_str;
        for (int ux = 0; ux < (w >> 1); ++ux) {
          const int x = ux * 2;
          const uint32_t ps[4] = { r0[x], r0[x + 1], r1[x], r1[x + 1] };
          uint32_t bs = 0, gs = 0, rs = 0;
          for (int k = 0; k < 4; ++k) {
            bs += ps[k] & 0xffu; gs += (ps[k] >> 8) & 0xffu; rs += (ps[k] >> 16) & 0xffu;
          }
          const int32_t b = (int32_t)((bs + 2u) >> 2), g = (int32_t)((gs + 2u) >> 2), r = (int32_t)((rs + 2u) >> 2);
          int32_t u = mat ? (((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128)
                          : (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
          int32_t v = mat ? (((112 * r - 102 * g - 10 * b + 128) >> 8) + 128)
                          : (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
          if (u < 0) { u = 0; } if (u > 255) { u = 255; }
          if (v < 0) { v = 0; } if (v > 255) { v = 255; }
          duv[x] = (uint8_t)u;
          duv[x + 1] = (uint8_t)v;
        }
      }
    }
  }
  else if (req.variant == 65u && req.num_rects == 1u) {
    /* Exact BGRA32 -> 3-plane I420 oracle (matching convert_bgra32_to_i420_bsc / op 74):
     *   offset_x=matrix(0=BT.601, 1=BT.709), dst_buf holds Y || U || V,
     *   dst.red_mask=uv_stride, dst.green_mask=u_base, dst.blue_mask=v_base. */
    const int w = req.dst.width, h = req.dst.height;
    const int mat = req.offset_x;
    const int32_t uv_str = (int32_t)req.dst.red_mask;
    const uint32_t u_base = req.dst.green_mask;
    const uint32_t v_base = req.dst.blue_mask;
    if (w <= 0 || h <= 0 || (w & 1) != 0 || (h & 1) != 0 || (mat != 0 && mat != 1)) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint8_t *dy = dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride;
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          const int32_t b = (int32_t)(p & 0xffu), g = (int32_t)((p >> 8) & 0xffu), r = (int32_t)((p >> 16) & 0xffu);
          int32_t luma = mat ? (((47 * r + 157 * g + 16 * b + 128) >> 8) + 16)
                             : (((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
          if (luma < 0) { luma = 0; } if (luma > 255) { luma = 255; }
          dy[x] = (uint8_t)luma;
        }
      }
      for (int uy = 0; uy < (h >> 1); ++uy) {
        const uint32_t *r0 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)(uy * 2) * req.src.stride);
        const uint32_t *r1 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)(uy * 2 + 1) * req.src.stride);
        uint8_t *du = dst_buf + u_base + (ptrdiff_t)uy * uv_str;
        uint8_t *dv = dst_buf + v_base + (ptrdiff_t)uy * uv_str;
        for (int ux = 0; ux < (w >> 1); ++ux) {
          const int x = ux * 2;
          const uint32_t ps[4] = { r0[x], r0[x + 1], r1[x], r1[x + 1] };
          uint32_t bs = 0, gs = 0, rs = 0;
          for (int k = 0; k < 4; ++k) {
            bs += ps[k] & 0xffu; gs += (ps[k] >> 8) & 0xffu; rs += (ps[k] >> 16) & 0xffu;
          }
          const int32_t b = (int32_t)((bs + 2u) >> 2), g = (int32_t)((gs + 2u) >> 2), r = (int32_t)((rs + 2u) >> 2);
          int32_t u = mat ? (((-26 * r - 87 * g + 112 * b + 128) >> 8) + 128)
                          : (((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
          int32_t v = mat ? (((112 * r - 102 * g - 10 * b + 128) >> 8) + 128)
                          : (((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
          if (u < 0) { u = 0; } if (u > 255) { u = 255; }
          if (v < 0) { v = 0; } if (v > 255) { v = 255; }
          du[ux] = (uint8_t)u;
          dv[ux] = (uint8_t)v;
        }
      }
    }
  }
  else if (req.variant == 66u && req.num_rects == 1u) {
    /* Exact Direct2D 8-mode blend oracle (matching blend_modes_d2d_32_bsc / op 75):
     *   offset_x=mode (0..7), preserves dst alpha byte. */
    const int w = req.dst.width, h = req.dst.height;
    const int mode = req.offset_x;
    if (w <= 0 || h <= 0 || mode < 0 || mode > 7) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t dp = d32[x], sp = s32[x];
          uint32_t out = dp & 0xff000000u;
          for (int c = 0; c < 3; ++c) {
            const int shf = c * 8;
            const int32_t d = (int32_t)((dp >> shf) & 0xffu);
            const int32_t s = (int32_t)((sp >> shf) & 0xffu);
            int32_t r = d;
            if (mode == 0) { r = d + s; }
            else if (mode == 1) { r = (d * s + 127) / 255; }
            else if (mode == 2) { r = 255 - (((255 - d) * (255 - s) + 127) / 255); }
            else if (mode == 3) { r = d < s ? d : s; }
            else if (mode == 4) { r = d > s ? d : s; }
            else if (mode == 5) { r = d > s ? (d - s) : (s - d); }
            else if (mode == 6) { r = d + s - 2 * ((d * s + 127) / 255); }
            else { r = d - s; }
            if (r < 0) { r = 0; }
            if (r > 255) { r = 255; }
            out |= ((uint32_t)r << shf);
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 67u && req.num_rects == 1u) {
    /* Exact BGRA32 -> packed YUY2 4:2:2 oracle (matching convert_bgra32_to_yuy2_bsc / op 76):
     *   offset_x=matrix(0=BT.601, 1=BT.709). */
    const int w = req.dst.width, h = req.dst.height;
    const int mat = req.offset_x;
    if (w <= 0 || h <= 0 || (w & 1) != 0 || (mat != 0 && mat != 1)) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint8_t *d8 = dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride;
        for (int pr = 0; pr < (w >> 1); ++pr) {
          const uint32_t p0 = s32[pr * 2], p1 = s32[pr * 2 + 1];
          const int32_t b0 = (int32_t)(p0 & 0xffu), g0 = (int32_t)((p0 >> 8) & 0xffu), r0 = (int32_t)((p0 >> 16) & 0xffu);
          const int32_t b1 = (int32_t)(p1 & 0xffu), g1 = (int32_t)((p1 >> 8) & 0xffu), r1 = (int32_t)((p1 >> 16) & 0xffu);
          int32_t y0 = mat ? (((47 * r0 + 157 * g0 + 16 * b0 + 128) >> 8) + 16)
                           : (((66 * r0 + 129 * g0 + 25 * b0 + 128) >> 8) + 16);
          int32_t y1 = mat ? (((47 * r1 + 157 * g1 + 16 * b1 + 128) >> 8) + 16)
                           : (((66 * r1 + 129 * g1 + 25 * b1 + 128) >> 8) + 16);
          const int32_t ra = (r0 + r1 + 1) >> 1, ga = (g0 + g1 + 1) >> 1, ba = (b0 + b1 + 1) >> 1;
          int32_t u = mat ? (((-26 * ra - 87 * ga + 112 * ba + 128) >> 8) + 128)
                          : (((-38 * ra - 74 * ga + 112 * ba + 128) >> 8) + 128);
          int32_t v = mat ? (((112 * ra - 102 * ga - 10 * ba + 128) >> 8) + 128)
                          : (((112 * ra - 94 * ga - 18 * ba + 128) >> 8) + 128);
          if (y0 < 0) { y0 = 0; } if (y0 > 255) { y0 = 255; }
          if (y1 < 0) { y1 = 0; } if (y1 > 255) { y1 = 255; }
          if (u < 0) { u = 0; } if (u > 255) { u = 255; }
          if (v < 0) { v = 0; } if (v > 255) { v = 255; }
          d8[pr * 4 + 0] = (uint8_t)y0;
          d8[pr * 4 + 1] = (uint8_t)u;
          d8[pr * 4 + 2] = (uint8_t)y1;
          d8[pr * 4 + 3] = (uint8_t)v;
        }
      }
    }
  }
  else if (req.variant == 68u && req.num_rects == 1u) {
    /* Exact 5x5 Binomial Gaussian Blur [1,4,6,4,1]^2 / 256 oracle
     * (matching gaussian_5x5_32_bsc / op 77). */
    const int w = req.dst.width, h = req.dst.height;
    static const int32_t k5[5] = { 1, 4, 6, 4, 1 };
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          uint32_t out = 0u;
          for (int c = 0; c < 4; ++c) {
            const int shf = c * 8;
            uint32_t acc = 0u;
            for (int ky = -2; ky <= 2; ++ky) {
              int sy = y + ky; if (sy < 0) { sy = 0; } if (sy >= h) { sy = h - 1; }
              const uint32_t *sr = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
              uint32_t hs = 0u;
              for (int kx = -2; kx <= 2; ++kx) {
                int sx = x + kx; if (sx < 0) { sx = 0; } if (sx >= w) { sx = w - 1; }
                hs += ((sr[sx] >> shf) & 0xffu) * (uint32_t)k5[kx + 2];
              }
              acc += hs * (uint32_t)k5[ky + 2];
            }
            out |= (((acc + 128u) >> 8) << shf);
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 69u && req.num_rects == 1u) {
    /* Exact 3x3 Sobel edge magnitude oracle (matching sobel_edge_32_bsc / op 78):
     *   offset_x=mode (0=RGB per-channel, 1=BT.601 luma), preserves source alpha. */
    const int w = req.dst.width, h = req.dst.height;
    const int mode = req.offset_x;
    if (w <= 0 || h <= 0 || (mode != 0 && mode != 1)) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const uint32_t *sm = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          int32_t grid[3][3][3];
          for (int ky = -1; ky <= 1; ++ky) {
            int sy = y + ky; if (sy < 0) { sy = 0; } if (sy >= h) { sy = h - 1; }
            const uint32_t *sr = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
            for (int kx = -1; kx <= 1; ++kx) {
              int sx = x + kx; if (sx < 0) { sx = 0; } if (sx >= w) { sx = w - 1; }
              const uint32_t p = sr[sx];
              int32_t b = (int32_t)(p & 0xffu), g = (int32_t)((p >> 8) & 0xffu), r = (int32_t)((p >> 16) & 0xffu);
              if (mode) {
                const int32_t l = (r * 77 + g * 150 + b * 29 + 128) >> 8;
                b = l; g = l; r = l;
              }
              grid[ky + 1][kx + 1][0] = b;
              grid[ky + 1][kx + 1][1] = g;
              grid[ky + 1][kx + 1][2] = r;
            }
          }
          uint32_t out = sm[x] & 0xff000000u;
          for (int c = 0; c < 3; ++c) {
            const int32_t gx = (grid[0][2][c] - grid[0][0][c]) + 2 * (grid[1][2][c] - grid[1][0][c]) + (grid[2][2][c] - grid[2][0][c]);
            const int32_t gy = (grid[2][0][c] - grid[0][0][c]) + 2 * (grid[2][1][c] - grid[0][1][c]) + (grid[2][2][c] - grid[0][2][c]);
            int32_t m = (gx < 0 ? -gx : gx) + (gy < 0 ? -gy : gy);
            if (m > 255) { m = 255; }
            out |= ((uint32_t)m << (c * 8));
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 70u && req.num_rects == 1u) {
    /* Exact 32bpp BGRA -> 4bpp MSB-first 16-color RGBI DIB oracle
     * (matching convert_32_to_4_pal16_bsc / op 79): offset_x=dither(0|1). */
    const int w = req.dst.width, h = req.dst.height;
    const int dither = req.offset_x;
    if (w <= 0 || h <= 0 || (dither != 0 && dither != 1)) {
      rc = 1u;
    } else {
      const int d_rb = (w + 1) >> 1;
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint8_t *d8 = dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride;
        for (int bx = 0; bx < d_rb; ++bx) {
          uint8_t out_b = 0u;
          for (int nib = 0; nib < 2; ++nib) {
            const int x = bx * 2 + nib;
            if (x >= w) { break; }
            const uint32_t p = s32[x];
            int32_t b = (int32_t)(p & 0xffu), g = (int32_t)((p >> 8) & 0xffu), r = (int32_t)((p >> 16) & 0xffu);
            if (dither) {
              const int32_t b2 = (((x ^ y) & 1) << 1) | (y & 1);
              const int32_t off = (b2 * 2 - 3) * 16;
              b += off; if (b < 0) { b = 0; } if (b > 255) { b = 255; }
              g += off; if (g < 0) { g = 0; } if (g > 255) { g = 255; }
              r += off; if (r < 0) { r = 0; } if (r > 255) { r = 255; }
            }
            int32_t maxc = r;
            if (g > maxc) { maxc = g; }
            if (b > maxc) { maxc = b; }
            const uint8_t idx = (uint8_t)(((maxc >= 192) ? 8 : 0) | ((r >= 128) ? 4 : 0) | ((g >= 128) ? 2 : 0) | ((b >= 128) ? 1 : 0));
            out_b |= nib ? idx : (uint8_t)(idx << 4);
          }
          d8[bx] = out_b;
        }
      }
    }
  }
  else if (req.variant == 71u && req.num_rects == 1u) {
    /* Exact 2-pass Auto-Contrast Stretch oracle
     * (matching auto_contrast_stretch_32_bsc / op 80): preserves alpha & min==max channels. */
    const int w = req.dst.width, h = req.dst.height;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      uint32_t mn[3] = { 255u, 255u, 255u }, mx[3] = { 0u, 0u, 0u };
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          for (int c = 0; c < 3; ++c) {
            const uint32_t v = (p >> (c * 8)) & 0xffu;
            if (v < mn[c]) { mn[c] = v; }
            if (v > mx[c]) { mx[c] = v; }
          }
        }
      }
      uint32_t sc[3] = { 0u, 0u, 0u };
      for (int c = 0; c < 3; ++c) {
        if (mx[c] > mn[c]) {
          sc[c] = (255u * 65536u + ((mx[c] - mn[c]) >> 1)) / (mx[c] - mn[c]);
        }
      }
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          uint32_t out = p & 0xff000000u;
          for (int c = 0; c < 3; ++c) {
            uint32_t v = (p >> (c * 8)) & 0xffu;
            if (mx[c] > mn[c]) {
              v = ((v - mn[c]) * sc[c] + 32768u) >> 16;
              if (v > 255u) { v = 255u; }
            }
            out |= (v << (c * 8));
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 72u && req.num_rects == 1u) {
    /* Exact PushOpacityMask 8bpp mask * src_a SRC_OVER oracle
     * (matching opacity_mask_blt_32_bsc / op 81):
     *   src_buf holds mask[mask_len] || src32[...],
     *   dst.red_mask=mask_stride, dst.green_mask=src_base_offset. */
    const int w = req.dst.width, h = req.dst.height;
    const int32_t m_str = (int32_t)req.dst.red_mask;
    const uint32_t src_base = req.dst.green_mask;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_base + (ptrdiff_t)y * req.src.stride);
        const uint8_t *m8 = src_buf + src_row0 + (ptrdiff_t)y * m_str;
        for (int x = 0; x < w; ++x) {
          const uint32_t dp = d32[x], sp = s32[x];
          const uint32_t ma = m8[x];
          const uint32_t sa = (sp >> 24) & 0xffu;
          const uint32_t ea = (sa * ma + 127u) / 255u;
          const uint32_t ia = 255u - ea;
          const uint32_t ob = ((sp & 0xffu) * ea + (dp & 0xffu) * ia + 127u) / 255u;
          const uint32_t og = (((sp >> 8) & 0xffu) * ea + ((dp >> 8) & 0xffu) * ia + 127u) / 255u;
          const uint32_t or_ = (((sp >> 16) & 0xffu) * ea + ((dp >> 16) & 0xffu) * ia + 127u) / 255u;
          const uint32_t oa = (255u * ea + ((dp >> 24) & 0xffu) * ia + 127u) / 255u;
          d32[x] = ob | (og << 8) | (or_ << 16) | (oa << 24);
        }
      }
    }
  }
  else if (req.variant == 73u && req.num_rects == 1u) {
    /* Exact Brightness + Contrast + Saturation (Q8) oracle
     * (matching bcs_adjust_32_bsc / op 82):
     *   dst.red_mask=(uint32_t)bright, dst.green_mask=con_q8, dst.blue_mask=sat_q8. */
    const int w = req.dst.width, h = req.dst.height;
    const int32_t bright = (int32_t)req.dst.red_mask;
    const int32_t con_q8 = (int32_t)req.dst.green_mask;
    const int32_t sat_q8 = (int32_t)req.dst.blue_mask;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          const int32_t b = (int32_t)(p & 0xffu);
          const int32_t g = (int32_t)((p >> 8) & 0xffu);
          const int32_t r = (int32_t)((p >> 16) & 0xffu);
          const int32_t yv = (77 * r + 150 * g + 29 * b + 128) >> 8;
          int32_t ch[3] = { b, g, r };
          uint32_t out = p & 0xff000000u;
          for (int c = 0; c < 3; ++c) {
            int32_t s = yv + (((ch[c] - yv) * sat_q8) >> 8);
            int32_t t = 128 + (((s - 128) * con_q8) >> 8) + bright;
            if (t < 0) t = 0;
            if (t > 255) t = 255;
            out |= ((uint32_t)t << (c * 8));
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 74u && req.num_rects == 1u) {
    /* Exact arbitrary tw*th (1..64) tiled bitmap brush oracle
     * (matching tile_brush_blt_32_bsc / op 83):
     *   dst.red_mask=(uint32_t)org_x, dst.green_mask=(uint32_t)org_y, dst.blue_mask=mode. */
    const int w = req.dst.width, h = req.dst.height;
    const int tw = req.src.width, th = req.src.height;
    const int32_t org_x = (int32_t)req.dst.red_mask;
    const int32_t org_y = (int32_t)req.dst.green_mask;
    const int32_t mode = (int32_t)req.dst.blue_mask;
    if (w <= 0 || h <= 0 || tw <= 0 || tw > 64 || th <= 0 || th > 64 || mode < 0 || mode > 2) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const int ty = ((y - org_y) % th + th) % th;
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *t32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)ty * req.src.stride);
        for (int x = 0; x < w; ++x) {
          const int tx = ((x - org_x) % tw + tw) % tw;
          const uint32_t dp = d32[x], pp = t32[tx];
          if (mode == 0) {
            d32[x] = pp;
          } else if (mode == 1) {
            d32[x] = dp ^ pp;
          } else {
            const uint32_t ea = (pp >> 24) & 0xffu;
            const uint32_t ia = 255u - ea;
            const uint32_t ob = ((pp & 0xffu) * ea + (dp & 0xffu) * ia + 127u) / 255u;
            const uint32_t og = (((pp >> 8) & 0xffu) * ea + ((dp >> 8) & 0xffu) * ia + 127u) / 255u;
            const uint32_t or_ = (((pp >> 16) & 0xffu) * ea + ((dp >> 16) & 0xffu) * ia + 127u) / 255u;
            const uint32_t oa = (255u * ea + ((dp >> 24) & 0xffu) * ia + 127u) / 255u;
            d32[x] = ob | (og << 8) | (or_ << 16) | (oa << 24);
          }
        }
      }
    }
  }
  else if (req.variant == 75u && req.num_rects == 1u) {
    /* Exact radial elliptical vignette oracle
     * (matching vignette_radial_32_bsc / op 84):
     *   src_buf holds src32, dst.red_mask=tint_bgr,
     *   dst.green_mask=(cx,cy) packed int16, dst.blue_mask=r0_sq,
     *   src.red_mask=r1_sq, src.green_mask=rx_inv_q16, src.blue_mask=ry_inv_q16. */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t tint = req.dst.red_mask;
    const int32_t cx = (int32_t)(int16_t)(req.dst.green_mask & 0xffffu);
    const int32_t cy = (int32_t)(int16_t)((req.dst.green_mask >> 16) & 0xffffu);
    const int32_t r0_sq = (int32_t)req.dst.blue_mask;
    const int32_t r1_sq = (int32_t)req.src.red_mask;
    const uint32_t rxi = req.src.green_mask;
    const uint32_t ryi = req.src.blue_mask;
    const int32_t span = r1_sq - r0_sq;
    if (w <= 0 || h <= 0 || span <= 0) {
      rc = 1u;
    } else {
      const uint32_t inv_span_q16 = (256u * 65536u + (uint32_t)(span >> 1)) / (uint32_t)span;
      const int32_t tb = (int32_t)(tint & 0xffu);
      const int32_t tg = (int32_t)((tint >> 8) & 0xffu);
      const int32_t tr = (int32_t)((tint >> 16) & 0xffu);
      for (int y = 0; y < h; ++y) {
        const int64_t dy = (int64_t)y - (int64_t)cy;
        const uint64_t dy_t = (uint64_t)(dy * dy) * (uint64_t)ryi;
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const int64_t dx = (int64_t)x - (int64_t)cx;
          const uint64_t d2 = ((uint64_t)(dx * dx) * (uint64_t)rxi + dy_t) >> 16;
          const int32_t num = (d2 <= (uint64_t)r0_sq) ? 0 : (d2 >= (uint64_t)r1_sq ? span : (int32_t)(d2 - (uint64_t)r0_sq));
          int32_t t_q8 = (int32_t)(((uint64_t)num * (uint64_t)inv_span_q16 + 32768u) >> 16);
          if (t_q8 > 256) t_q8 = 256;
          const uint32_t p = s32[x];
          const int32_t b = (int32_t)(p & 0xffu);
          const int32_t g = (int32_t)((p >> 8) & 0xffu);
          const int32_t r = (int32_t)((p >> 16) & 0xffu);
          int32_t ob = b + (((tb - b) * t_q8) >> 8);
          int32_t og = g + (((tg - g) * t_q8) >> 8);
          int32_t or_ = r + (((tr - r) * t_q8) >> 8);
          if (ob < 0) ob = 0; else if (ob > 255) ob = 255;
          if (og < 0) og = 0; else if (og > 255) og = 255;
          if (or_ < 0) or_ = 0; else if (or_ > 255) or_ = 255;
          d32[x] = (p & 0xff000000u) | (uint32_t)ob | ((uint32_t)og << 8) | ((uint32_t)or_ << 16);
        }
      }
    }
  }
  else if (req.variant == 76u && req.num_rects == 1u) {
    /* Exact 3x256B BGR Curves LUT with Q8 strength blend oracle
     * (matching rgb_curves_3lut_32_bsc / op 85):
     *   src_buf holds lut[768] (B,G,R) || src32[...], dst.red_mask=strength_q8. */
    const int w = req.dst.width, h = req.dst.height;
    const int32_t strength = (int32_t)req.dst.red_mask;
    if (w <= 0 || h <= 0 || strength < 0 || strength > 256) {
      rc = 1u;
    } else {
      const uint8_t *lut_b = src_buf;
      const uint8_t *lut_g = src_buf + 256;
      const uint8_t *lut_r = src_buf + 512;
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          const int32_t b = (int32_t)(p & 0xffu);
          const int32_t g = (int32_t)((p >> 8) & 0xffu);
          const int32_t r = (int32_t)((p >> 16) & 0xffu);
          const int32_t lb = (int32_t)lut_b[b];
          const int32_t lg = (int32_t)lut_g[g];
          const int32_t lr = (int32_t)lut_r[r];
          const int32_t ob = b + (((lb - b) * strength) >> 8);
          const int32_t og = g + (((lg - g) * strength) >> 8);
          const int32_t or_ = r + (((lr - r) * strength) >> 8);
          d32[x] = (p & 0xff000000u) | (uint32_t)ob | ((uint32_t)og << 8) | ((uint32_t)or_ << 16);
        }
      }
    }
  }
  else if (req.variant == 77u && req.num_rects == 1u) {
    /* Exact horizontal directional motion blur r=1..8 oracle
     * (matching motion_blur_horiz_32_bsc / op 86): dst.red_mask=radius. */
    const int w = req.dst.width, h = req.dst.height;
    const int r = (int)req.dst.red_mask;
    if (w <= 0 || h <= 0 || r < 1 || r > 8) {
      rc = 1u;
    } else {
      const uint32_t k = (uint32_t)(r * 2 + 1);
      const uint32_t recip_q16 = (65536u + (k >> 1)) / k;
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          uint32_t sb = 0u, sg = 0u, sr = 0u;
          for (int dx = -r; dx <= r; ++dx) {
            int sx = x + dx;
            if (sx < 0) sx = 0;
            else if (sx >= w) sx = w - 1;
            const uint32_t p = s32[sx];
            sb += p & 0xffu;
            sg += (p >> 8) & 0xffu;
            sr += (p >> 16) & 0xffu;
          }
          uint32_t ob = (sb * recip_q16 + 32768u) >> 16;
          uint32_t og = (sg * recip_q16 + 32768u) >> 16;
          uint32_t or_ = (sr * recip_q16 + 32768u) >> 16;
          if (ob > 255u) ob = 255u;
          if (og > 255u) og = 255u;
          if (or_ > 255u) or_ = 255u;
          d32[x] = (s32[x] & 0xff000000u) | ob | (og << 8) | (or_ << 16);
        }
      }
    }
  }
  else if (req.variant == 78u && req.num_rects == 1u) {
    /* Exact transparency checkerboard backdrop + SRC_OVER oracle
     * (matching checker_backdrop_over_32_bsc / op 87):
     *   dst.red_mask=color_a, dst.green_mask=color_b, dst.blue_mask=cell_shift(2..5). */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t color_a = req.dst.red_mask;
    const uint32_t color_b = req.dst.green_mask;
    const int cell_shift = (int)req.dst.blue_mask;
    if (w <= 0 || h <= 0 || cell_shift < 2 || cell_shift > 5) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const int y_sh = (y >> cell_shift) & 1;
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t bg = ((((x >> cell_shift) ^ y_sh) & 1) ? color_b : color_a);
          const uint32_t sp = s32[x];
          const uint32_t ea = (sp >> 24) & 0xffu;
          const uint32_t ia = 255u - ea;
          const uint32_t ob = ((sp & 0xffu) * ea + (bg & 0xffu) * ia + 127u) / 255u;
          const uint32_t og = (((sp >> 8) & 0xffu) * ea + ((bg >> 8) & 0xffu) * ia + 127u) / 255u;
          const uint32_t or_ = (((sp >> 16) & 0xffu) * ea + ((bg >> 16) & 0xffu) * ia + 127u) / 255u;
          const uint32_t oa = (255u * ea + ((bg >> 24) & 0xffu) * ia + 127u) / 255u;
          d32[x] = ob | (og << 8) | (or_ << 16) | (oa << 24);
        }
      }
    }
  }
  else if (req.variant == 79u && req.num_rects == 1u) {
    /* Exact vertical directional motion blur r=1..8 oracle
     * (matching motion_blur_vert_32_bsc / op 88): dst.red_mask=radius. */
    const int w = req.dst.width, h = req.dst.height;
    const int r = (int)req.dst.red_mask;
    if (w <= 0 || h <= 0 || r < 1 || r > 8) {
      rc = 1u;
    } else {
      const uint32_t k = (uint32_t)(r * 2 + 1);
      const uint32_t recip_q16 = (65536u + (k >> 1)) / k;
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *c32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          uint32_t sb = 0u, sg = 0u, sr = 0u;
          for (int dy = -r; dy <= r; ++dy) {
            int sy = y + dy;
            if (sy < 0) sy = 0;
            else if (sy >= h) sy = h - 1;
            const uint32_t p = ((const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride))[x];
            sb += p & 0xffu;
            sg += (p >> 8) & 0xffu;
            sr += (p >> 16) & 0xffu;
          }
          uint32_t ob = (sb * recip_q16 + 32768u) >> 16;
          uint32_t og = (sg * recip_q16 + 32768u) >> 16;
          uint32_t or_ = (sr * recip_q16 + 32768u) >> 16;
          if (ob > 255u) ob = 255u;
          if (og > 255u) og = 255u;
          if (or_ > 255u) or_ = 255u;
          d32[x] = (c32[x] & 0xff000000u) | ob | (og << 8) | (or_ << 16);
        }
      }
    }
  }
  else if (req.variant == 80u && req.num_rects == 1u) {
    /* Exact arbitrary-angle 2-stop Q16 linear gradient oracle
     * (matching linear_gradient_angle_32_bsc / op 89):
     *   dst.red_mask=c0, dst.green_mask=c1, dst.blue_mask=t0_q16,
     *   src.red_mask=dt_dx_q16, src.green_mask=dt_dy_q16. */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t c0 = req.dst.red_mask;
    const uint32_t c1 = req.dst.green_mask;
    const int32_t t0 = (int32_t)req.dst.blue_mask;
    const int32_t dt_dx = (int32_t)req.src.red_mask;
    const int32_t dt_dy = (int32_t)req.src.green_mask;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      const int32_t c0_ch[4] = { (int32_t)(c0 & 0xffu), (int32_t)((c0 >> 8) & 0xffu), (int32_t)((c0 >> 16) & 0xffu), (int32_t)((c0 >> 24) & 0xffu) };
      const int32_t df_ch[4] = {
        (int32_t)(c1 & 0xffu) - c0_ch[0],
        (int32_t)((c1 >> 8) & 0xffu) - c0_ch[1],
        (int32_t)((c1 >> 16) & 0xffu) - c0_ch[2],
        (int32_t)((c1 >> 24) & 0xffu) - c0_ch[3]
      };
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const int32_t t_row = t0 + y * dt_dy;
        for (int x = 0; x < w; ++x) {
          int32_t t = t_row + x * dt_dx;
          if (t < 0) t = 0;
          else if (t > 65535) t = 65535;
          uint32_t out = 0u;
          for (int c = 0; c < 4; ++c) {
            int32_t v = c0_ch[c] + ((df_ch[c] * t + 32768) >> 16);
            if (v < 0) v = 0;
            else if (v > 255) v = 255;
            out |= ((uint32_t)v << (c * 8));
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 81u && req.num_rects == 1u) {
    /* Exact 3x3 directional emboss/relief oracle
     * (matching emboss_relief_32_bsc / op 90):
     *   dst.red_mask=mode(0:RGB,1:luma), dst.green_mask=strength_q8(0..1024). */
    const int w = req.dst.width, h = req.dst.height;
    const int mode = (int)req.dst.red_mask;
    const int32_t str_q8 = (int32_t)req.dst.green_mask;
    if (w <= 0 || h <= 0 || (mode != 0 && mode != 1) || str_q8 < 0 || str_q8 > 1024) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const int y0 = y > 0 ? y - 1 : 0;
        const int y2 = y + 1 < h ? y + 1 : h - 1;
        const uint32_t *r0 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y0 * req.src.stride);
        const uint32_t *r1 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        const uint32_t *r2 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y2 * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const int x0 = x > 0 ? x - 1 : 0;
          const int x2 = x + 1 < w ? x + 1 : w - 1;
          const uint32_t ptl = r0[x0], pbr = r2[x2], cp = r1[x];
          if (mode == 0) {
            uint32_t out = cp & 0xff000000u;
            for (int c = 0; c < 3; ++c) {
              const int32_t diff = (int32_t)((pbr >> (c * 8)) & 0xffu) - (int32_t)((ptl >> (c * 8)) & 0xffu);
              int32_t v = 128 + ((diff * str_q8) >> 8);
              if (v < 0) v = 0; else if (v > 255) v = 255;
              out |= ((uint32_t)v << (c * 8));
            }
            d32[x] = out;
          } else {
            const int32_t ltl = (77 * (int32_t)((ptl >> 16) & 0xffu) + 150 * (int32_t)((ptl >> 8) & 0xffu) + 29 * (int32_t)(ptl & 0xffu) + 128) >> 8;
            const int32_t lbr = (77 * (int32_t)((pbr >> 16) & 0xffu) + 150 * (int32_t)((pbr >> 8) & 0xffu) + 29 * (int32_t)(pbr & 0xffu) + 128) >> 8;
            int32_t v = 128 + (((lbr - ltl) * str_q8) >> 8);
            if (v < 0) v = 0; else if (v > 255) v = 255;
            const uint32_t u = (uint32_t)v;
            d32[x] = (cp & 0xff000000u) | u | (u << 8) | (u << 16);
          }
        }
      }
    }
  }
  else if (req.variant == 82u && req.num_rects == 1u) {
    /* Exact posterize (mode=0, levels=2..16) & binary threshold (mode=1, thresh=0..255) oracle
     * (matching posterize_threshold_32_bsc / op 91):
     *   dst.red_mask=mode, dst.green_mask=param. */
    const int w = req.dst.width, h = req.dst.height;
    const int mode = (int)req.dst.red_mask;
    const uint32_t param = req.dst.green_mask;
    if (w <= 0 || h <= 0 || (mode == 0 && (param < 2u || param > 16u)) ||
        (mode == 1 && param > 255u) || (mode != 0 && mode != 1)) {
      rc = 1u;
    } else {
      const uint32_t step_q16 = mode == 0 ? ((255u * 65536u + ((param - 1u) >> 1)) / (param - 1u)) : 0u;
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          if (mode == 0) {
            uint32_t out = p & 0xff000000u;
            for (int c = 0; c < 3; ++c) {
              const uint32_t ch = (p >> (c * 8)) & 0xffu;
              const uint32_t bin = (ch * param) >> 8;
              uint32_t v = (bin * step_q16 + 32768u) >> 16;
              if (v > 255u) v = 255u;
              out |= (v << (c * 8));
            }
            d32[x] = out;
          } else {
            const uint32_t yv = (77u * ((p >> 16) & 0xffu) + 150u * ((p >> 8) & 0xffu) + 29u * (p & 0xffu) + 128u) >> 8;
            d32[x] = (p & 0xff000000u) | (yv >= param ? 0x00ffffffu : 0x00000000u);
          }
        }
      }
    }
  }
  else if (req.variant == 83u && req.num_rects == 1u) {
    /* Exact 3x3 9-tap median filter oracle
     * (matching median_3x3_32_bsc / op 92): preserves source alpha. */
    const int w = req.dst.width, h = req.dst.height;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *cm = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          uint8_t vals[3][9];
          int idx = 0;
          for (int dy = -1; dy <= 1; ++dy) {
            int sy = y + dy;
            if (sy < 0) sy = 0; else if (sy >= h) sy = h - 1;
            const uint32_t *sr = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
            for (int dx = -1; dx <= 1; ++dx) {
              int sx = x + dx;
              if (sx < 0) sx = 0; else if (sx >= w) sx = w - 1;
              const uint32_t p = sr[sx];
              vals[0][idx] = (uint8_t)(p & 0xffu);
              vals[1][idx] = (uint8_t)((p >> 8) & 0xffu);
              vals[2][idx] = (uint8_t)((p >> 16) & 0xffu);
              ++idx;
            }
          }
          uint32_t out = cm[x] & 0xff000000u;
          for (int c = 0; c < 3; ++c) {
            for (int i = 0; i < 9; ++i) {
              for (int j = i + 1; j < 9; ++j) {
                if (vals[c][j] < vals[c][i]) {
                  const uint8_t t = vals[c][i];
                  vals[c][i] = vals[c][j];
                  vals[c][j] = t;
                }
              }
            }
            out |= ((uint32_t)vals[c][4] << (c * 8));
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 84u && req.num_rects == 1u) {
    /* Exact universal 4-channel swizzle + const 0x00/0xff + inv_mask oracle
     * (matching channel_swizzle_mask_32_bsc / op 93):
     *   dst.red_mask=packed sel[0..3] bytes, dst.green_mask=inv_mask(0..15). */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t psel = req.dst.red_mask;
    const uint32_t inv_mask = req.dst.green_mask;
    const int sel[4] = {
      (int)(psel & 0xffu), (int)((psel >> 8) & 0xffu),
      (int)((psel >> 16) & 0xffu), (int)((psel >> 24) & 0xffu)
    };
    if (w <= 0 || h <= 0 || (inv_mask & ~0xfu) != 0u ||
        sel[0] > 5 || sel[1] > 5 || sel[2] > 5 || sel[3] > 5) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t p = s32[x];
          uint32_t out = 0u;
          for (int c = 0; c < 4; ++c) {
            uint32_t v = (sel[c] < 4) ? ((p >> (sel[c] * 8)) & 0xffu) : (sel[c] == 5 ? 0xffu : 0x00u);
            if ((inv_mask >> c) & 1u) v ^= 0xffu;
            out |= (v << (c * 8));
          }
          d32[x] = out;
        }
      }
    }
  }
  else if (req.variant == 85u && req.num_rects == 1u) {
    /* Exact 32bpp BGRA -> 16bpp XRGB1555 with 4x4 ordered Bayer dither oracle
     * (matching dither4x4_32_to_555_bsc / op 94). */
    const int w = req.dst.width, h = req.dst.height;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        uint16_t *d16 = (uint16_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const int xvy = x ^ y;
          const int b4 = ((xvy & 1) << 3) | ((y & 1) << 2) | (xvy & 2) | ((y >> 1) & 1);
          const int32_t d = (b4 >> 1) - 4;
          const uint32_t p = s32[x];
          int32_t b5 = (((int32_t)(p & 0xffu) + d) >> 3);
          int32_t g5 = (((int32_t)((p >> 8) & 0xffu) + d) >> 3);
          int32_t r5 = (((int32_t)((p >> 16) & 0xffu) + d) >> 3);
          if (b5 < 0) b5 = 0; else if (b5 > 31) b5 = 31;
          if (g5 < 0) g5 = 0; else if (g5 > 31) g5 = 31;
          if (r5 < 0) r5 = 0; else if (r5 > 31) r5 = 31;
          d16[x] = (uint16_t)(b5 | (g5 << 5) | (r5 << 10));
        }
      }
    }
  }
  else if (req.variant == 86u && req.num_rects == 1u) {
    /* Exact 32bpp BGRA displacement map refraction oracle
     * (matching displacement_map_32_bsc / op 95):
     *   src_buf holds disp[...] || src32[...],
     *   dst.red_mask=disp_stride, dst.green_mask=src_base_off,
     *   dst.blue_mask=(uint32_t)scale_x, src.red_mask=(uint32_t)scale_y. */
    const int w = req.dst.width, h = req.dst.height;
    const int32_t disp_str = (int32_t)req.dst.red_mask;
    const uint32_t src_base = req.dst.green_mask;
    const int32_t scale_x = (int32_t)req.dst.blue_mask;
    const int32_t scale_y = (int32_t)req.src.red_mask;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        const uint32_t *dm = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * disp_str);
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        for (int x = 0; x < w; ++x) {
          const uint32_t dp = dm[x];
          const int32_t dx = (int32_t)(dp & 0xffu) - 128;
          const int32_t dy = (int32_t)((dp >> 8) & 0xffu) - 128;
          int32_t sx = x + ((dx * scale_x) >> 8);
          int32_t sy = y + ((dy * scale_y) >> 8);
          if (sx < 0) sx = 0; else if (sx >= w) sx = w - 1;
          if (sy < 0) sy = 0; else if (sy >= h) sy = h - 1;
          d32[x] = ((const uint32_t *)(src_buf + src_base + (ptrdiff_t)sy * req.src.stride))[sx];
        }
      }
    }
  }
  else if (req.variant == 87u && req.num_rects == 1u) {
    /* Exact bx*by (2..16) block-average mosaic/pixelate oracle
     * (matching pixelate_mosaic_32_bsc / op 96): dst.red_mask=bx, dst.green_mask=by. */
    const int w = req.dst.width, h = req.dst.height;
    const int bx = (int)req.dst.red_mask, by = (int)req.dst.green_mask;
    if (w <= 0 || h <= 0 || bx < 2 || bx > 16 || by < 2 || by > 16) {
      rc = 1u;
    } else {
      for (int y0 = 0; y0 < h; y0 += by) {
        const int bh = (y0 + by <= h) ? by : (h - y0);
        for (int x0 = 0; x0 < w; x0 += bx) {
          const int bw = (x0 + bx <= w) ? bx : (w - x0);
          const uint32_t cnt = (uint32_t)(bw * bh);
          const uint32_t recip_q16 = (65536u + (cnt >> 1)) / cnt;
          uint32_t sum[4] = { 0u, 0u, 0u, 0u };
          for (int dy = 0; dy < bh; ++dy) {
            const uint32_t *s32 = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)(y0 + dy) * req.src.stride);
            for (int dx = 0; dx < bw; ++dx) {
              const uint32_t p = s32[x0 + dx];
              for (int c = 0; c < 4; ++c) sum[c] += (p >> (c * 8)) & 0xffu;
            }
          }
          uint32_t avg = 0u;
          for (int c = 0; c < 4; ++c) {
            uint32_t v = (sum[c] * recip_q16 + 32768u) >> 16;
            if (v > 255u) v = 255u;
            avg |= (v << (c * 8));
          }
          for (int dy = 0; dy < bh; ++dy) {
            uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)(y0 + dy) * req.dst.stride);
            for (int dx = 0; dx < bw; ++dx) d32[x0 + dx] = avg;
          }
        }
      }
    }
  }
  else if (req.variant == 88u && req.num_rects == 1u) {
    /* Exact 3x3 alpha-dilated outer stroke/outline oracle
     * (matching alpha_outline_32_bsc / op 97): dst.red_mask=outline_bgr. */
    const int w = req.dst.width, h = req.dst.height;
    const uint32_t ol = req.dst.red_mask;
    const uint32_t ol_b = ol & 0xffu, ol_g = (ol >> 8) & 0xffu, ol_r = (ol >> 16) & 0xffu;
    if (w <= 0 || h <= 0) {
      rc = 1u;
    } else {
      for (int y = 0; y < h; ++y) {
        uint32_t *d32 = (uint32_t *)(dst_buf + dst_row0 + (ptrdiff_t)y * req.dst.stride);
        const uint32_t *cm = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)y * req.src.stride);
        for (int x = 0; x < w; ++x) {
          uint32_t ma = 0u;
          for (int dy = -1; dy <= 1; ++dy) {
            int sy = y + dy;
            if (sy < 0) sy = 0; else if (sy >= h) sy = h - 1;
            const uint32_t *sr = (const uint32_t *)(src_buf + src_row0 + (ptrdiff_t)sy * req.src.stride);
            for (int dx = -1; dx <= 1; ++dx) {
              int sx = x + dx;
              if (sx < 0) sx = 0; else if (sx >= w) sx = w - 1;
              const uint32_t a = (sr[sx] >> 24) & 0xffu;
              if (a > ma) ma = a;
            }
          }
          const uint32_t cp = cm[x];
          const uint32_t sa = (cp >> 24) & 0xffu;
          const uint32_t bg_eff = (ma * (255u - sa) + 127u) / 255u;
          const uint32_t ob = ((cp & 0xffu) * sa + ol_b * bg_eff + 127u) / 255u;
          const uint32_t og = (((cp >> 8) & 0xffu) * sa + ol_g * bg_eff + 127u) / 255u;
          const uint32_t or_ = (((cp >> 16) & 0xffu) * sa + ol_r * bg_eff + 127u) / 255u;
          uint32_t oa = sa + bg_eff;
          if (oa > 255u) oa = 255u;
          d32[x] = ob | (og << 8) | (or_ << 16) | (oa << 24);
        }
      }
    }
  }
  else rc = 1u;

  if (fwrite(&rc, 4, 1, stdout) != 1) return 9;
  if (dst_len > 0 && fwrite(dst_buf, 1, dst_len, stdout) != dst_len) return 10;
  free(src_buf); free(dst_buf);
  return 0;
}

/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Full upstream Wine 11.0 (db11d0fe) / GE-Proton 11-20 `primitive_funcs` vtable
 * Wasm component adapter linking against `libwine_dibdrv.a` with ZERO external
 * imports (no --allow-undefined, ZERO fake stubs, ZERO hand-written pixel math!).
 *
 * Referencing all 8 unmodified upstream `primitive_funcs` tables
 * (`funcs_8888, funcs_32, funcs_24, funcs_555, funcs_16, funcs_8, funcs_4, funcs_1`)
 * ensures `--gc-sections` retains 100% of upstream `primitives.c` pixel ops across
 * all 8 pixel formats instead of dropping everything outside the single-op demo.
 */
#include <stddef.h>
#include <stdint.h>

#include "ntgdi_private.h"
#include "dibdrv.h"
#include "kwfex_wine_win32u_abi.h"

#if !defined(__wasm32__) && !defined(__wasm64__)
#error "dibdrv_full_prims_adapter.c is freestanding wasm32/wasm64-only"
#endif

static _Alignas(16) uint8_t g_fp_src[KWFEX_WINE_WB_SRC_CAP];
static _Alignas(16) uint8_t g_fp_dst[KWFEX_WINE_WB_DST_CAP];
static _Alignas(16) kwfex_wine_rect_v1 g_fp_rects[KWFEX_WINE_BLEND_MAX_RECTS];
static _Alignas(16) kwfex_wine_blend_req_v1 g_fp_req;
static _Alignas(16) uint32_t g_fp_rop_out[4];
static uint32_t g_fp_calls = 0u;
static uint32_t g_fp_last_status = KWFEX_WINE_BLEND_OK;

static const primitive_funcs *const g_fp_tables[8] = {
  &funcs_8888,
  &funcs_32,
  &funcs_24,
  &funcs_555,
  &funcs_16,
  &funcs_8,
  &funcs_4,
  &funcs_1,
};

static uint32_t fmt_bpp(int32_t fmt_id) {
  switch (fmt_id) {
    case 0: case 1: return 32u;
    case 2: return 24u;
    case 3: case 4: return 16u;
    case 5: return 8u;
    case 6: return 4u;
    case 7: return 1u;
    default: return 0u;
  }
}

static void fill_fmt_dib(
    dib_info *d, uint8_t *row0_ptr, int32_t fmt_id,
    int32_t w, int32_t h, int32_t stride,
    uint32_t compression,
    uint32_t rm, uint32_t gm, uint32_t bm,
    int rs, int gs, int bs, int rl, int gl, int bl) {
  const uint32_t bpp = fmt_bpp(fmt_id);
  d->bit_count = (int)bpp;
  d->width = w;
  d->height = h;
  d->compression = (int)compression;
  d->rect.left = 0;
  d->rect.top = 0;
  d->rect.right = w;
  d->rect.bottom = h;
  d->stride = stride;
  d->bits.ptr = row0_ptr;
  d->bits.free = NULL;
  d->bits.is_copy = FALSE;
  d->red_mask = rm;
  d->green_mask = gm;
  d->blue_mask = bm;
  d->red_shift = rs;
  d->green_shift = gs;
  d->blue_shift = bs;
  d->red_len = rl;
  d->green_len = gl;
  d->blue_len = bl;
#ifdef KWFEX_HAS_REAL_COLOR_TABLE
  if (bpp <= 8u) {
    d->color_table = get_default_color_table((int)bpp);
    d->color_table_size = 1u << bpp;
  } else
#endif
  {
    d->color_table = NULL;
    d->color_table_size = 0u;
  }
  d->funcs = g_fp_tables[fmt_id];
}

static void fill_default_fmt_dib(
    dib_info *d, uint8_t *row0_ptr, int32_t fmt_id, int32_t w, int32_t h, int32_t stride) {
  switch (fmt_id) {
    case 0: /* 8888 BGRA */
    case 1: /* 32 bitfields RGB888 */
      fill_fmt_dib(d, row0_ptr, fmt_id, w, h, stride,
                   (fmt_id == 0) ? KWFEX_WINE_BI_RGB : KWFEX_WINE_BI_BITFIELDS,
                   0x00ff0000u, 0x0000ff00u, 0x000000ffu, 16, 8, 0, 8, 8, 8);
      break;
    case 2: /* 24 BGR */
      fill_fmt_dib(d, row0_ptr, fmt_id, w, h, stride, KWFEX_WINE_BI_RGB,
                   0x00ff0000u, 0x0000ff00u, 0x000000ffu, 16, 8, 0, 8, 8, 8);
      break;
    case 3: /* 555 */
      fill_fmt_dib(d, row0_ptr, fmt_id, w, h, stride, KWFEX_WINE_BI_RGB,
                   0x7c00u, 0x03e0u, 0x001fu, 10, 5, 0, 5, 5, 5);
      break;
    case 4: /* 16 / 565 */
      fill_fmt_dib(d, row0_ptr, fmt_id, w, h, stride, KWFEX_WINE_BI_BITFIELDS,
                   0xf800u, 0x07e0u, 0x001fu, 11, 5, 0, 5, 6, 5);
      break;
    default: /* 8 / 4 / 1 paletted */
      fill_fmt_dib(d, row0_ptr, fmt_id, w, h, stride, KWFEX_WINE_BI_RGB,
                   0u, 0u, 0u, 0, 0, 0, 0, 0, 0);
      break;
  }
}

__attribute__((visibility("default"))) uint8_t *kwfex_dib_src_ptr(void) { return g_fp_src; }
__attribute__((visibility("default"))) uint8_t *kwfex_dib_dst_ptr(void) { return g_fp_dst; }
__attribute__((visibility("default"))) kwfex_wine_rect_v1 *kwfex_dib_rects_ptr(void) { return g_fp_rects; }
__attribute__((visibility("default"))) kwfex_wine_blend_req_v1 *kwfex_dib_req_ptr(void) { return &g_fp_req; }
__attribute__((visibility("default"))) uint32_t *kwfex_dib_rop_out_ptr(void) { return g_fp_rop_out; }
__attribute__((visibility("default"))) uint32_t kwfex_dib_call_count(void) { return g_fp_calls; }
__attribute__((visibility("default"))) uint32_t kwfex_dib_last_status(void) { return g_fp_last_status; }

__attribute__((visibility("default"))) uint32_t kwfex_dib_table_count(void) { return 8u; }
__attribute__((visibility("default"))) uint32_t kwfex_dib_struct_size(void) { return (uint32_t)sizeof(primitive_funcs); }

__attribute__((visibility("default")))
const primitive_funcs *kwfex_dib_funcs_table_ptr(int32_t fmt_id) {
  if (fmt_id < 0 || fmt_id >= 8) return NULL;
  return g_fp_tables[fmt_id];
}

__attribute__((visibility("default"))) const primitive_funcs *kwfex_dib_funcs_8888_ptr(void) { return &funcs_8888; }
__attribute__((visibility("default"))) const primitive_funcs *kwfex_dib_funcs_32_ptr(void)   { return &funcs_32; }
__attribute__((visibility("default"))) const primitive_funcs *kwfex_dib_funcs_24_ptr(void)   { return &funcs_24; }
__attribute__((visibility("default"))) const primitive_funcs *kwfex_dib_funcs_555_ptr(void)  { return &funcs_555; }
__attribute__((visibility("default"))) const primitive_funcs *kwfex_dib_funcs_16_ptr(void)   { return &funcs_16; }
__attribute__((visibility("default"))) const primitive_funcs *kwfex_dib_funcs_8_ptr(void)    { return &funcs_8; }
__attribute__((visibility("default"))) const primitive_funcs *kwfex_dib_funcs_4_ptr(void)    { return &funcs_4; }
__attribute__((visibility("default"))) const primitive_funcs *kwfex_dib_funcs_1_ptr(void)    { return &funcs_1; }

__attribute__((visibility("default")))
uint32_t kwfex_dib_fp_solid_rects(
    int32_t fmt_id, uint32_t dst_row0_off, int32_t width, int32_t height, int32_t stride,
    uint32_t num_rects, uint32_t and_mask, uint32_t xor_mask) {
  if (fmt_id < 0 || fmt_id >= 8 || width <= 0 || height <= 0 || num_rects > KWFEX_WINE_BLEND_MAX_RECTS) {
    g_fp_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_fp_last_status;
  }
  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < num_rects; ++i) {
    wine_rects[i].left = g_fp_rects[i].left;
    wine_rects[i].top = g_fp_rects[i].top;
    wine_rects[i].right = g_fp_rects[i].right;
    wine_rects[i].bottom = g_fp_rects[i].bottom;
  }
  dib_info dst_dib;
  fill_default_fmt_dib(&dst_dib, g_fp_dst + dst_row0_off, fmt_id, width, height, stride);
  g_fp_calls++;
  g_fp_tables[fmt_id]->solid_rects(&dst_dib, (int)num_rects, wine_rects, and_mask, xor_mask);
  g_fp_last_status = KWFEX_WINE_BLEND_OK;
  return KWFEX_WINE_BLEND_OK;
}

__attribute__((visibility("default")))
uint32_t kwfex_dib_fp_copy_rect(
    int32_t fmt_id,
    uint32_t dst_row0_off, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint32_t src_row0_off, int32_t src_w, int32_t src_h, int32_t src_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    int32_t origin_x, int32_t origin_y, int32_t rop2) {
  if (fmt_id < 0 || fmt_id >= 8 || dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0) {
    g_fp_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_fp_last_status;
  }
  dib_info dst_dib, src_dib;
  fill_default_fmt_dib(&dst_dib, g_fp_dst + dst_row0_off, fmt_id, dst_w, dst_h, dst_stride);
  fill_default_fmt_dib(&src_dib, g_fp_src + src_row0_off, fmt_id, src_w, src_h, src_stride);
  RECT rc = { l, t, r, b };
  POINT org = { origin_x, origin_y };
  g_fp_calls++;
  g_fp_tables[fmt_id]->copy_rect(&dst_dib, &rc, &src_dib, &org, rop2, 0);
  g_fp_last_status = KWFEX_WINE_BLEND_OK;
  return KWFEX_WINE_BLEND_OK;
}

__attribute__((visibility("default")))
uint32_t kwfex_dib_fp_blend_rects(int32_t fmt_id, uint32_t dst_row0_off, uint32_t src_row0_off) {
  const kwfex_wine_blend_req_v1 *req = &g_fp_req;
  if (fmt_id < 0 || fmt_id >= 8 || req->magic != KWFEX_WINE_BLEND_MAGIC ||
      req->version != KWFEX_WINE_BLEND_VERSION || req->num_rects > KWFEX_WINE_BLEND_MAX_RECTS) {
    g_fp_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_fp_last_status;
  }
  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < req->num_rects; ++i) {
    wine_rects[i].left = g_fp_rects[i].left;
    wine_rects[i].top = g_fp_rects[i].top;
    wine_rects[i].right = g_fp_rects[i].right;
    wine_rects[i].bottom = g_fp_rects[i].bottom;
  }
  dib_info dst_dib, src_dib;
  fill_fmt_dib(&dst_dib, g_fp_dst + dst_row0_off, fmt_id,
               req->dst.width, req->dst.height, req->dst.stride,
               req->dst.compression,
               req->dst.red_mask, req->dst.green_mask, req->dst.blue_mask,
               (int)req->dst.red_shift, (int)req->dst.green_shift, (int)req->dst.blue_shift,
               (int)req->dst.red_len, (int)req->dst.green_len, (int)req->dst.blue_len);
  fill_fmt_dib(&src_dib, g_fp_src + src_row0_off, 0,
               req->src.width, req->src.height, req->src.stride,
               req->src.compression,
               req->src.red_mask, req->src.green_mask, req->src.blue_mask,
               (int)req->src.red_shift, (int)req->src.green_shift, (int)req->src.blue_shift,
               (int)req->src.red_len, (int)req->src.green_len, (int)req->src.blue_len);
  POINT off = { req->offset_x, req->offset_y };
  BLENDFUNCTION bf = { req->blend_op, req->blend_flags, req->source_constant_alpha, req->alpha_format };
  g_fp_calls++;
  g_fp_tables[fmt_id]->blend_rects(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  g_fp_last_status = KWFEX_WINE_BLEND_OK;
  return KWFEX_WINE_BLEND_OK;
}

__attribute__((visibility("default")))
void kwfex_dib_fp_get_rop_codes(int32_t rop) {
  struct rop_codes codes = { 0 };
  g_fp_calls++;
  get_rop_codes((INT)rop, &codes);
  g_fp_rop_out[0] = (uint32_t)codes.a1;
  g_fp_rop_out[1] = (uint32_t)codes.a2;
  g_fp_rop_out[2] = (uint32_t)codes.x1;
  g_fp_rop_out[3] = (uint32_t)codes.x2;
}

#ifdef KWFEX_HAS_REAL_COLOR_TABLE
__attribute__((visibility("default")))
const RGBQUAD *kwfex_dib_fp_get_default_color_table(int32_t bpp) {
  g_fp_calls++;
  return get_default_color_table((int)bpp);
}
#endif

__attribute__((used))
void __assert_fail(const char *expr, const char *file, int line, const char *func) {
  (void)expr; (void)file; (void)line; (void)func;
  __builtin_trap();
}

__attribute__((used))
int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
  for (size_t i = 0u; i < n; ++i) {
    if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
  }
  return 0;
}

__attribute__((used))
void *memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0u; i < n; ++i) d[i] = s[i];
  return dst;
}

__attribute__((used))
void *memmove(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
  if (d < s) {
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
  } else if (d > s) {
    for (size_t i = n; i > 0u; --i) d[i - 1u] = s[i - 1u];
  }
  return dst;
}

__attribute__((used))
void *memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst; const uint8_t b = (uint8_t)(unsigned int)c;
  for (size_t i = 0u; i < n; ++i) d[i] = b;
  return dst;
}

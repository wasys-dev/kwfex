/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Thin external adapter linking against the multi-TU reusable Wine 11.0
 * (db11d0fe6a169c457e23d007e20404643d067aa8) win32u/dibdrv archive (`libwine_dibdrv.a`).
 *
 * Exposes real unmodified upstream Wine operations:
 *   - funcs_8888.blend_rects / funcs_32.blend_rects (primitives.c)
 *   - funcs_8888.solid_rects (primitives.c)
 *   - funcs_8888.copy_rect   (primitives.c)
 *   - get_rop_codes          (objects.c:92 — resolves the primitives.c import!)
 *   - get_default_color_table (dib.c when cleanly linked; otherwise explicit Wasm import)
 *
 * ZERO pixel math here. ZERO fake success stubs.
 */
#include <stddef.h>
#include <stdint.h>

#include "ntgdi_private.h"
#include "dibdrv.h"
#include "kwfex_wine_win32u_abi.h"

#if !defined(__wasm32__)
#error "dibdrv_wasm_adapter.c is freestanding wasm32-only"
#endif

static _Alignas(16) uint8_t g_lib_src[KWFEX_WINE_WB_SRC_CAP];
static _Alignas(16) uint8_t g_lib_dst[KWFEX_WINE_WB_DST_CAP];
static _Alignas(16) kwfex_wine_rect_v1 g_lib_rects[KWFEX_WINE_BLEND_MAX_RECTS];
static _Alignas(16) kwfex_wine_blend_req_v1 g_lib_req;
static uint32_t g_lib_calls = 0u;
static uint32_t g_lib_last_status = KWFEX_WINE_BLEND_OK;

static void fill_real_dib_info(
    dib_info *d,
    uint8_t *row0_ptr,
    const kwfex_wine_dib_surface_v1 *s,
    const primitive_funcs *funcs) {
  d->bit_count = (int)s->bit_count;
  d->width = s->width;
  d->height = s->height;
  d->compression = (int)s->compression;
  d->rect.left = 0;
  d->rect.top = 0;
  d->rect.right = s->width;
  d->rect.bottom = s->height;
  d->stride = s->stride;
  d->bits.ptr = row0_ptr;
  d->bits.free = NULL;
  d->bits.is_copy = FALSE;
  d->red_mask = s->red_mask;
  d->green_mask = s->green_mask;
  d->blue_mask = s->blue_mask;
  d->red_shift = (int)s->red_shift;
  d->green_shift = (int)s->green_shift;
  d->blue_shift = (int)s->blue_shift;
  d->red_len = (int)s->red_len;
  d->green_len = (int)s->green_len;
  d->blue_len = (int)s->blue_len;
  d->color_table = NULL;
  d->color_table_size = 0u;
  d->funcs = funcs;
}

static int validate_dst_meta(const kwfex_wine_dib_surface_v1 *s, uint32_t variant) {
  if (s->width <= 0 || s->height <= 0 || s->reserved != 0u) return 0;
  if (s->compression != KWFEX_WINE_BI_RGB && s->compression != KWFEX_WINE_BI_BITFIELDS) return 0;
  if (s->red_shift > 31u || s->green_shift > 31u || s->blue_shift > 31u) return 0;
  if (s->red_len > 8u || s->green_len > 8u || s->blue_len > 8u) return 0;
  if (variant == 3u) {
    if (s->bit_count != 24u || s->stride == 0 || s->stride == INT32_MIN) return 0;
    const int64_t abs_stride = s->stride < 0 ? -(int64_t)s->stride : (int64_t)s->stride;
    if (abs_stride < (int64_t)s->width * 3) return 0;
    return 1;
  }
  const int is16 = (variant == 4u || variant == 5u);
  if (is16) {
    if (s->bit_count != 16u || s->stride == 0 || s->stride == INT32_MIN || (s->stride & 1) != 0) return 0;
    const int64_t abs_stride = s->stride < 0 ? -(int64_t)s->stride : (int64_t)s->stride;
    if (abs_stride < (int64_t)s->width * 2) return 0;
    return 1;
  }
  if (s->bit_count != 32u || s->stride == 0 || s->stride == INT32_MIN || (s->stride & 3) != 0) return 0;
  const int64_t abs_stride = s->stride < 0 ? -(int64_t)s->stride : (int64_t)s->stride;
  if (abs_stride < (int64_t)s->width * 4) return 0;
  return 1;
}

static int validate_surface_meta(const kwfex_wine_dib_surface_v1 *s) {
  return validate_dst_meta(s, KWFEX_WINE_DIB_BLEND_8888);
}

__attribute__((visibility("default")))
uint8_t *kwfex_dib_src_ptr(void) { return g_lib_src; }

__attribute__((visibility("default")))
uint8_t *kwfex_dib_dst_ptr(void) { return g_lib_dst; }

__attribute__((visibility("default")))
kwfex_wine_rect_v1 *kwfex_dib_rects_ptr(void) { return g_lib_rects; }

__attribute__((visibility("default")))
kwfex_wine_blend_req_v1 *kwfex_dib_req_ptr(void) { return &g_lib_req; }

__attribute__((visibility("default")))
uint32_t kwfex_dib_call_count(void) { return g_lib_calls; }

__attribute__((visibility("default")))
uint32_t kwfex_dib_last_status(void) { return g_lib_last_status; }

__attribute__((visibility("default")))
const primitive_funcs *kwfex_dib_funcs_8888_ptr(void) { return &funcs_8888; }

__attribute__((visibility("default")))
const primitive_funcs *kwfex_dib_funcs_32_ptr(void) { return &funcs_32; }

/* 1. AlphaBlend via funcs_8888.blend_rects / funcs_32.blend_rects (primitives.c) */
__attribute__((visibility("default")))
uint32_t kwfex_dib_dispatch_blend(uint32_t dst_row0_off, uint32_t src_row0_off) {
  const kwfex_wine_blend_req_v1 *req = &g_lib_req;
  if (req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
    g_lib_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_lib_last_status;
  }
  if (req->variant != KWFEX_WINE_DIB_BLEND_8888 &&
      req->variant != KWFEX_WINE_DIB_BLEND_32 &&
      req->variant != 3u &&
      req->variant != 4u &&
      req->variant != 5u) {
    g_lib_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_lib_last_status;
  }
  if (!validate_dst_meta(&req->dst, req->variant) || !validate_surface_meta(&req->src) ||
      req->num_rects > KWFEX_WINE_BLEND_MAX_RECTS) {
    g_lib_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_lib_last_status;
  }
  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < req->num_rects; ++i) {
    const int64_t l = g_lib_rects[i].left, t = g_lib_rects[i].top;
    const int64_t r = g_lib_rects[i].right, b = g_lib_rects[i].bottom;
    if (l < 0 || t < 0 || l >= r || t >= b || r > req->dst.width || b > req->dst.height) {
      g_lib_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_lib_last_status;
    }
    if (l + req->offset_x < 0 || t + req->offset_y < 0 ||
        r + req->offset_x > req->src.width || b + req->offset_y > req->src.height) {
      g_lib_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_lib_last_status;
    }
    wine_rects[i].left = (LONG)l;
    wine_rects[i].top = (LONG)t;
    wine_rects[i].right = (LONG)r;
    wine_rects[i].bottom = (LONG)b;
  }
  const primitive_funcs *dst_funcs = &funcs_32;
  if (req->variant == KWFEX_WINE_DIB_BLEND_8888) dst_funcs = &funcs_8888;
  else if (req->variant == 3u) dst_funcs = &funcs_24;
  else if (req->variant == 4u) dst_funcs = &funcs_555;
  else if (req->variant == 5u) dst_funcs = &funcs_16;
  dib_info dst_dib, src_dib;
  fill_real_dib_info(&dst_dib, g_lib_dst + dst_row0_off, &req->dst, dst_funcs);
  fill_real_dib_info(&src_dib, g_lib_src + src_row0_off, &req->src, &funcs_8888);
  POINT off = { req->offset_x, req->offset_y };
  BLENDFUNCTION bf = { req->blend_op, req->blend_flags, req->source_constant_alpha, req->alpha_format };
  g_lib_calls++;
  dst_funcs->blend_rects(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  g_lib_last_status = KWFEX_WINE_BLEND_OK;
  return KWFEX_WINE_BLEND_OK;
}

/* 2. Solid fill via real upstream funcs_8888.solid_rects (primitives.c) */
__attribute__((visibility("default")))
uint32_t kwfex_dib_solid_rects_8888(
    uint32_t dst_row0_off, int32_t width, int32_t height, int32_t stride,
    uint32_t num_rects, uint32_t and_mask, uint32_t xor_mask) {
  if (width <= 0 || height <= 0 || num_rects > KWFEX_WINE_BLEND_MAX_RECTS) return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < num_rects; ++i) {
    wine_rects[i].left = g_lib_rects[i].left;
    wine_rects[i].top = g_lib_rects[i].top;
    wine_rects[i].right = g_lib_rects[i].right;
    wine_rects[i].bottom = g_lib_rects[i].bottom;
  }
  kwfex_wine_dib_surface_v1 s = { 0 };
  s.width = width; s.height = height; s.stride = stride; s.bit_count = 32u;
  s.compression = KWFEX_WINE_BI_RGB;
  s.red_mask = 0x00ff0000u; s.green_mask = 0x0000ff00u; s.blue_mask = 0x000000ffu;
  s.red_shift = 16u; s.green_shift = 8u; s.blue_shift = 0u;
  s.red_len = 8u; s.green_len = 8u; s.blue_len = 8u;
  dib_info dst_dib;
  fill_real_dib_info(&dst_dib, g_lib_dst + dst_row0_off, &s, &funcs_8888);
  g_lib_calls++;
  funcs_8888.solid_rects(&dst_dib, (int)num_rects, wine_rects, and_mask, xor_mask);
  return KWFEX_WINE_BLEND_OK;
}

/* 3. ROP BitBlt copy via real upstream funcs_8888.copy_rect (primitives.c) */
__attribute__((visibility("default")))
uint32_t kwfex_dib_copy_rect_8888(
    uint32_t dst_row0_off, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint32_t src_row0_off, int32_t src_w, int32_t src_h, int32_t src_stride,
    int32_t l, int32_t t, int32_t r, int32_t b,
    int32_t origin_x, int32_t origin_y, int32_t rop2) {
  kwfex_wine_dib_surface_v1 ds = { 0 }, ss = { 0 };
  ds.width = dst_w; ds.height = dst_h; ds.stride = dst_stride; ds.bit_count = 32u;
  ss.width = src_w; ss.height = src_h; ss.stride = src_stride; ss.bit_count = 32u;
  dib_info dst_dib, src_dib;
  fill_real_dib_info(&dst_dib, g_lib_dst + dst_row0_off, &ds, &funcs_8888);
  fill_real_dib_info(&src_dib, g_lib_src + src_row0_off, &ss, &funcs_8888);
  RECT rc = { l, t, r, b };
  POINT org = { origin_x, origin_y };
  g_lib_calls++;
  funcs_8888.copy_rect(&dst_dib, &rc, &src_dib, &org, rop2, 0);
  return KWFEX_WINE_BLEND_OK;
}

/* 3b. Solid fill for 15bpp (RGB555) / 16bpp (RGB565) / 24bpp via unmodified upstream funcs_{555,16,24} */
__attribute__((visibility("default")))
uint32_t kwfex_dib_solid_rects_bpp(
    uint32_t dst_row0_off, int32_t width, int32_t height, int32_t stride,
    int32_t bpp, uint32_t num_rects, uint32_t and_mask, uint32_t xor_mask) {
  if (width <= 0 || height <= 0 || (bpp != 15 && bpp != 16 && bpp != 24) || num_rects > KWFEX_WINE_BLEND_MAX_RECTS) {
    return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
  }
  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < num_rects; ++i) {
    wine_rects[i].left = g_lib_rects[i].left;
    wine_rects[i].top = g_lib_rects[i].top;
    wine_rects[i].right = g_lib_rects[i].right;
    wine_rects[i].bottom = g_lib_rects[i].bottom;
  }
  const primitive_funcs *df = (bpp == 15) ? &funcs_555 : ((bpp == 16) ? &funcs_16 : &funcs_24);
  kwfex_wine_dib_surface_v1 s = { 0 };
  s.width = width; s.height = height; s.stride = stride; s.bit_count = (bpp == 15) ? 16u : (uint32_t)bpp;
  if (bpp == 15) {
    s.compression = KWFEX_WINE_BI_RGB;
    s.red_mask = 0x7c00u; s.green_mask = 0x03e0u; s.blue_mask = 0x001fu;
    s.red_shift = 10u; s.green_shift = 5u; s.blue_shift = 0u;
    s.red_len = 5u; s.green_len = 5u; s.blue_len = 5u;
  } else if (bpp == 16) {
    s.compression = KWFEX_WINE_BI_BITFIELDS;
    s.red_mask = 0xf800u; s.green_mask = 0x07e0u; s.blue_mask = 0x001fu;
    s.red_shift = 11u; s.green_shift = 5u; s.blue_shift = 0u;
    s.red_len = 5u; s.green_len = 6u; s.blue_len = 5u;
  } else {
    s.compression = KWFEX_WINE_BI_RGB;
    s.red_mask = 0x00ff0000u; s.green_mask = 0x0000ff00u; s.blue_mask = 0x000000ffu;
    s.red_shift = 16u; s.green_shift = 8u; s.blue_shift = 0u;
    s.red_len = 8u; s.green_len = 8u; s.blue_len = 8u;
  }
  dib_info dst_dib;
  fill_real_dib_info(&dst_dib, g_lib_dst + dst_row0_off, &s, df);
  g_lib_calls++;
  df->solid_rects(&dst_dib, (int)num_rects, wine_rects, and_mask, xor_mask);
  return KWFEX_WINE_BLEND_OK;
}

/* 3c. ROP BitBlt copy for 15bpp (RGB555) / 16bpp (RGB565) / 24bpp via unmodified upstream funcs_{555,16,24} */
__attribute__((visibility("default")))
uint32_t kwfex_dib_copy_rect_bpp(
    uint32_t dst_row0_off, int32_t dst_w, int32_t dst_h, int32_t dst_stride,
    uint32_t src_row0_off, int32_t src_w, int32_t src_h, int32_t src_stride,
    int32_t bpp, int32_t l, int32_t t, int32_t r, int32_t b,
    int32_t origin_x, int32_t origin_y, int32_t rop2) {
  if (bpp != 15 && bpp != 16 && bpp != 24) return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
  const primitive_funcs *df = (bpp == 15) ? &funcs_555 : ((bpp == 16) ? &funcs_16 : &funcs_24);
  const uint32_t bc = (bpp == 15) ? 16u : (uint32_t)bpp;
  kwfex_wine_dib_surface_v1 ds = { 0 }, ss = { 0 };
  ds.width = dst_w; ds.height = dst_h; ds.stride = dst_stride; ds.bit_count = bc;
  ss.width = src_w; ss.height = src_h; ss.stride = src_stride; ss.bit_count = bc;
  dib_info dst_dib, src_dib;
  fill_real_dib_info(&dst_dib, g_lib_dst + dst_row0_off, &ds, df);
  fill_real_dib_info(&src_dib, g_lib_src + src_row0_off, &ss, df);
  RECT rc = { l, t, r, b };
  POINT org = { origin_x, origin_y };
  g_lib_calls++;
  df->copy_rect(&dst_dib, &rc, &src_dib, &org, rop2, 0);
  return KWFEX_WINE_BLEND_OK;
}

/* 4. Real upstream get_rop_codes() from dlls/win32u/dibdrv/objects.c:92! */
static _Alignas(16) uint32_t g_lib_rop_out[4];

__attribute__((visibility("default")))
uint32_t *kwfex_dib_rop_out_ptr(void) { return g_lib_rop_out; }

__attribute__((visibility("default")))
void kwfex_dib_get_rop_codes(int32_t rop) {
  struct rop_codes codes = { 0 };
  g_lib_calls++;
  get_rop_codes((INT)rop, &codes);
  g_lib_rop_out[0] = (uint32_t)codes.a1;
  g_lib_rop_out[1] = (uint32_t)codes.a2;
  g_lib_rop_out[2] = (uint32_t)codes.x1;
  g_lib_rop_out[3] = (uint32_t)codes.x2;
}

/* 5. Real upstream get_default_color_table() from dlls/win32u/dib.c! */
#ifdef KWFEX_HAS_REAL_COLOR_TABLE
__attribute__((visibility("default")))
const RGBQUAD *kwfex_dib_get_default_color_table(int32_t bpp) {
  g_lib_calls++;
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

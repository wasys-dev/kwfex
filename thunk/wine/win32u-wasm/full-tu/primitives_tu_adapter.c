/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Thin external adapter linking against the COMPLETE, UNMODIFIED upstream
 * Wine 11.0 (db11d0fe6a169c457e23d007e20404643d067aa8) dlls/win32u/dibdrv/primitives.c
 * translation unit (`primitives.o`).
 *
 * ZERO pixel math is implemented here.
 * ZERO fake success stubs: genuine unresolved upstream dependencies
 * (__wine_dbg_header, __wine_dbg_output, get_default_color_table, get_rop_codes,
 * vsnprintf) remain explicit Wasm imports reported truthfully in provenance JSON.
 *
 * Real C runtime helpers provided directly:
 *   - __assert_fail -> __builtin_trap() (hard Wasm unreachable abort)
 *   - memcmp / memcpy / memset -> exact freestanding C11 implementations
 */
#include <stddef.h>
#include <stdint.h>

#include "ntgdi_private.h"
#include "dibdrv.h"
#include "kwfex_wine_win32u_abi.h"

#if !defined(__wasm32__)
#error "primitives_tu_adapter.c is freestanding wasm32-only"
#endif

static _Alignas(16) uint8_t g_tu_src[KWFEX_WINE_WB_SRC_CAP];
static _Alignas(16) uint8_t g_tu_dst[KWFEX_WINE_WB_DST_CAP];
static _Alignas(16) kwfex_wine_rect_v1 g_tu_rects[KWFEX_WINE_BLEND_MAX_RECTS];
static _Alignas(16) kwfex_wine_blend_req_v1 g_tu_req;
static uint32_t g_tu_calls = 0u;
static uint32_t g_tu_last_status = KWFEX_WINE_BLEND_OK;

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

static int validate_surface_meta(const kwfex_wine_dib_surface_v1 *s) {
  if (s->width <= 0 || s->height <= 0) return 0;
  if (s->bit_count != 32u || s->reserved != 0u) return 0;
  if (s->compression != KWFEX_WINE_BI_RGB && s->compression != KWFEX_WINE_BI_BITFIELDS) return 0;
  if (s->red_shift > 31u || s->green_shift > 31u || s->blue_shift > 31u) return 0;
  if (s->red_len > 8u || s->green_len > 8u || s->blue_len > 8u) return 0;
  if (s->stride == 0 || s->stride == INT32_MIN || (s->stride & 3) != 0) return 0;
  const int64_t abs_stride = s->stride < 0 ? -(int64_t)s->stride : (int64_t)s->stride;
  if (abs_stride < (int64_t)s->width * 4) return 0;
  return 1;
}

__attribute__((visibility("default")))
uint8_t *kwfex_tu_src_ptr(void) { return g_tu_src; }

__attribute__((visibility("default")))
uint8_t *kwfex_tu_dst_ptr(void) { return g_tu_dst; }

__attribute__((visibility("default")))
kwfex_wine_rect_v1 *kwfex_tu_rects_ptr(void) { return g_tu_rects; }

__attribute__((visibility("default")))
kwfex_wine_blend_req_v1 *kwfex_tu_req_ptr(void) { return &g_tu_req; }

__attribute__((visibility("default")))
uint32_t kwfex_tu_call_count(void) { return g_tu_calls; }

__attribute__((visibility("default")))
uint32_t kwfex_tu_last_status(void) { return g_tu_last_status; }

/* Export actual addresses of upstream Wine primitive_funcs tables for provenance checks. */
__attribute__((visibility("default")))
const primitive_funcs *kwfex_tu_funcs_8888_ptr(void) { return &funcs_8888; }

__attribute__((visibility("default")))
const primitive_funcs *kwfex_tu_funcs_32_ptr(void) { return &funcs_32; }

__attribute__((visibility("default")))
uint32_t kwfex_tu_dispatch_req(uint32_t dst_row0_off, uint32_t src_row0_off) {
  const kwfex_wine_blend_req_v1 *req = &g_tu_req;
  if (req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
    g_tu_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_tu_last_status;
  }
  if (req->variant != KWFEX_WINE_DIB_BLEND_8888 && req->variant != KWFEX_WINE_DIB_BLEND_32) {
    g_tu_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_tu_last_status;
  }
  if (!validate_surface_meta(&req->dst) || !validate_surface_meta(&req->src)) {
    g_tu_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_tu_last_status;
  }
  if (req->num_rects > KWFEX_WINE_BLEND_MAX_RECTS) {
    g_tu_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_tu_last_status;
  }

  const int64_t dst_lo = req->dst.stride >= 0
      ? (int64_t)dst_row0_off
      : (int64_t)dst_row0_off + (int64_t)(req->dst.height - 1) * (int64_t)req->dst.stride;
  const int64_t dst_hi = req->dst.stride >= 0
      ? (int64_t)dst_row0_off + (int64_t)(req->dst.height - 1) * (int64_t)req->dst.stride + (int64_t)req->dst.width * 4
      : (int64_t)dst_row0_off + (int64_t)req->dst.width * 4;
  const int64_t src_lo = req->src.stride >= 0
      ? (int64_t)src_row0_off
      : (int64_t)src_row0_off + (int64_t)(req->src.height - 1) * (int64_t)req->src.stride;
  const int64_t src_hi = req->src.stride >= 0
      ? (int64_t)src_row0_off + (int64_t)(req->src.height - 1) * (int64_t)req->src.stride + (int64_t)req->src.width * 4
      : (int64_t)src_row0_off + (int64_t)req->src.width * 4;
  if (dst_lo < 0 || dst_hi > (int64_t)KWFEX_WINE_WB_DST_CAP ||
      src_lo < 0 || src_hi > (int64_t)KWFEX_WINE_WB_SRC_CAP) {
    g_tu_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_tu_last_status;
  }

  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < req->num_rects; ++i) {
    const int64_t l = g_tu_rects[i].left;
    const int64_t t = g_tu_rects[i].top;
    const int64_t r = g_tu_rects[i].right;
    const int64_t b = g_tu_rects[i].bottom;
    if (l < 0 || t < 0 || l >= r || t >= b || r > req->dst.width || b > req->dst.height) {
      g_tu_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_tu_last_status;
    }
    const int64_t sl = l + (int64_t)req->offset_x;
    const int64_t st = t + (int64_t)req->offset_y;
    const int64_t sr = r + (int64_t)req->offset_x;
    const int64_t sb = b + (int64_t)req->offset_y;
    if (sl < 0 || st < 0 || sr > req->src.width || sb > req->src.height) {
      g_tu_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_tu_last_status;
    }
    wine_rects[i].left = (LONG)l;
    wine_rects[i].top = (LONG)t;
    wine_rects[i].right = (LONG)r;
    wine_rects[i].bottom = (LONG)b;
  }

  const primitive_funcs *dst_funcs = (req->variant == KWFEX_WINE_DIB_BLEND_8888) ? &funcs_8888 : &funcs_32;
  dib_info dst_dib, src_dib;
  fill_real_dib_info(&dst_dib, g_tu_dst + dst_row0_off, &req->dst, dst_funcs);
  fill_real_dib_info(&src_dib, g_tu_src + src_row0_off, &req->src, &funcs_8888);

  POINT off;
  off.x = req->offset_x;
  off.y = req->offset_y;

  BLENDFUNCTION bf;
  bf.BlendOp = req->blend_op;
  bf.BlendFlags = req->blend_flags;
  bf.SourceConstantAlpha = req->source_constant_alpha;
  bf.AlphaFormat = req->alpha_format;

  g_tu_calls++;
  dst_funcs->blend_rects(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  g_tu_last_status = KWFEX_WINE_BLEND_OK;
  return KWFEX_WINE_BLEND_OK;
}

/* Genuine hard trap on assertion failure (zero fake return!). */
__attribute__((used))
void __assert_fail(const char *expr, const char *file, int line, const char *func) {
  (void)expr; (void)file; (void)line; (void)func;
  __builtin_trap();
}

__attribute__((used))
int memcmp(const void *a, const void *b, size_t n) {
  const uint8_t *pa = (const uint8_t *)a;
  const uint8_t *pb = (const uint8_t *)b;
  for (size_t i = 0u; i < n; ++i) {
    if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
  }
  return 0;
}

__attribute__((used))
void *memcpy(void *dst, const void *src, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0u; i < n; ++i) d[i] = s[i];
  return dst;
}

__attribute__((used))
void *memset(void *dst, int c, size_t n) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t b = (uint8_t)(unsigned int)c;
  for (size_t i = 0u; i < n; ++i) d[i] = b;
  return dst;
}

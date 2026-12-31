/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Minimal compilation wrapper around VERBATIM build-time-extracted Wine 11.0
 * (db11d0fe6a169c457e23d007e20404643d067aa8) dlls/win32u/dibdrv/primitives.c
 * definitions for blend_rects_8888 and blend_rects_32.
 *
 * Compiles identically:
 *   - Natively (x86-64 GCC/Clang) as ground-truth reference oracle
 *   - Freestanding to wasm32-unknown-unknown (ZERO imports, ZERO WASI, ZERO libc)
 *
 * ZERO pixel math is implemented here — ALL blending executes inside the
 * unchanged upstream Wine definitions included from wine_dib_blend_subset.inc.
 */
#include <stddef.h>
#include <stdint.h>

#include "kwfex_wine_win32u_abi.h"

/* Minimal Win32/Wine scalar & DIB descriptor types matching primitives.c usage. */
typedef uint8_t  BYTE;
typedef uint32_t DWORD;
typedef int32_t  BOOL;
typedef int32_t  LONG;

#define BI_RGB       KWFEX_WINE_BI_RGB
#define BI_BITFIELDS KWFEX_WINE_BI_BITFIELDS
#define AC_SRC_ALPHA KWFEX_WINE_AC_SRC_ALPHA

typedef struct {
  LONG left;
  LONG top;
  LONG right;
  LONG bottom;
} RECT;

typedef struct {
  LONG x;
  LONG y;
} POINT;

typedef struct {
  BYTE BlendOp;
  BYTE BlendFlags;
  BYTE SourceConstantAlpha;
  BYTE AlphaFormat;
} BLENDFUNCTION;

struct dib_bits {
  void *ptr;
};

typedef struct {
  struct dib_bits bits;
  RECT rect;
  int32_t stride;
  uint32_t compression;
  int red_shift;
  int green_shift;
  int blue_shift;
  int red_len;
  int green_len;
  int blue_len;
} dib_info;

/* Verbatim extracted Wine 11.0 definitions (zero math changes). */
#include "wine_dib_blend_subset.inc"

#if defined(__wasm32__)
static _Alignas(16) uint8_t g_wb_src[KWFEX_WINE_WB_SRC_CAP];
static _Alignas(16) uint8_t g_wb_dst[KWFEX_WINE_WB_DST_CAP];
static _Alignas(16) kwfex_wine_rect_v1 g_wb_rects[KWFEX_WINE_BLEND_MAX_RECTS];
static uint32_t g_wb_calls = 0u;
static uint32_t g_wb_last_status = KWFEX_WINE_BLEND_OK;
#endif

static int validate_surface_meta(const kwfex_wine_dib_surface_v1 *s) {
  if (s->width <= 0 || s->height <= 0) return 0;
  if (s->bit_count != 32u || s->reserved != 0u) return 0;
  if (s->compression != BI_RGB && s->compression != BI_BITFIELDS) return 0;
  if (s->red_shift > 31u || s->green_shift > 31u || s->blue_shift > 31u) return 0;
  if (s->red_len > 8u || s->green_len > 8u || s->blue_len > 8u) return 0;
  /* Signed stride must be non-zero, 4-byte aligned, and |stride| >= width * 4. */
  if (s->stride == 0 || s->stride == INT32_MIN) return 0;
  if ((s->stride & 3) != 0) return 0;
  const int64_t abs_stride = s->stride < 0 ? -(int64_t)s->stride : (int64_t)s->stride;
  const int64_t row_bytes = (int64_t)s->width * 4;
  if (abs_stride < row_bytes) return 0;
  return 1;
}

static void fill_dib_info(
    dib_info *d,
    uint8_t *row0_ptr,
    const kwfex_wine_dib_surface_v1 *s) {
  d->bits.ptr = row0_ptr;
  d->rect.left = 0;
  d->rect.top = 0;
  d->rect.right = s->width;
  d->rect.bottom = s->height;
  d->stride = s->stride;
  d->compression = s->compression;
  d->red_shift = (int)s->red_shift;
  d->green_shift = (int)s->green_shift;
  d->blue_shift = (int)s->blue_shift;
  d->red_len = (int)s->red_len;
  d->green_len = (int)s->green_len;
  d->blue_len = (int)s->blue_len;
}

/* Shared callable entry (used identically by native oracle & resident Wasm host). */
uint32_t kwfex_wine_dib_blend_exec(
    uint32_t variant,
    uint8_t *dst_row0,
    const kwfex_wine_dib_surface_v1 *dst_desc,
    const uint8_t *src_row0,
    const kwfex_wine_dib_surface_v1 *src_desc,
    uint32_t num_rects,
    const kwfex_wine_rect_v1 *rects,
    int32_t offset_x,
    int32_t offset_y,
    uint8_t blend_op,
    uint8_t blend_flags,
    uint8_t source_constant_alpha,
    uint8_t alpha_format) {
  if (!dst_desc || !src_desc) return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
  if (variant != KWFEX_WINE_DIB_BLEND_8888 && variant != KWFEX_WINE_DIB_BLEND_32) {
    return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
  }
  if (blend_op != KWFEX_WINE_AC_SRC_OVER || blend_flags != 0u ||
      (alpha_format & (uint8_t)~AC_SRC_ALPHA) != 0u) {
    return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
  }
  if (num_rects > KWFEX_WINE_BLEND_MAX_RECTS) {
    return KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
  }
  if (!validate_surface_meta(dst_desc) || !validate_surface_meta(src_desc)) {
    return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
  }
  if (num_rects == 0u) return KWFEX_WINE_BLEND_OK;
  if (!dst_row0 || !src_row0 || !rects) return KWFEX_WINE_BLEND_ERR_INVALID_ARG;

  /* Strict pre-mutation bounds validation on every clipped rectangle. */
  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < num_rects; ++i) {
    const int64_t l = rects[i].left;
    const int64_t t = rects[i].top;
    const int64_t r = rects[i].right;
    const int64_t b = rects[i].bottom;
    if (l < 0 || t < 0 || l >= r || t >= b || r > dst_desc->width || b > dst_desc->height) {
      return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    }
    const int64_t sl = l + (int64_t)offset_x;
    const int64_t st = t + (int64_t)offset_y;
    const int64_t sr = r + (int64_t)offset_x;
    const int64_t sb = b + (int64_t)offset_y;
    if (sl < 0 || st < 0 || sr > src_desc->width || sb > src_desc->height) {
      return KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    }
    wine_rects[i].left = (LONG)l;
    wine_rects[i].top = (LONG)t;
    wine_rects[i].right = (LONG)r;
    wine_rects[i].bottom = (LONG)b;
  }

  dib_info dst_dib;
  dib_info src_dib;
  fill_dib_info(&dst_dib, dst_row0, dst_desc);
  fill_dib_info(&src_dib, (uint8_t *)src_row0, src_desc);

  POINT off;
  off.x = offset_x;
  off.y = offset_y;

  BLENDFUNCTION bf;
  bf.BlendOp = blend_op;
  bf.BlendFlags = blend_flags;
  bf.SourceConstantAlpha = source_constant_alpha;
  bf.AlphaFormat = alpha_format;

  if (variant == KWFEX_WINE_DIB_BLEND_8888) {
    blend_rects_8888(&dst_dib, (int)num_rects, wine_rects, &src_dib, &off, bf);
  } else {
    blend_rects_32(&dst_dib, (int)num_rects, wine_rects, &src_dib, &off, bf);
  }
  return KWFEX_WINE_BLEND_OK;
}

#if defined(__wasm32__)
__attribute__((visibility("default")))
uint8_t *kwfex_wb_src_ptr(void) { return g_wb_src; }

__attribute__((visibility("default")))
uint32_t kwfex_wb_src_cap(void) { return KWFEX_WINE_WB_SRC_CAP; }

__attribute__((visibility("default")))
uint8_t *kwfex_wb_dst_ptr(void) { return g_wb_dst; }

__attribute__((visibility("default")))
uint32_t kwfex_wb_dst_cap(void) { return KWFEX_WINE_WB_DST_CAP; }

__attribute__((visibility("default")))
kwfex_wine_rect_v1 *kwfex_wb_rects_ptr(void) { return g_wb_rects; }

__attribute__((visibility("default")))
uint32_t kwfex_wb_max_rects(void) { return KWFEX_WINE_BLEND_MAX_RECTS; }

__attribute__((visibility("default")))
uint32_t kwfex_wb_abi_version(void) { return KWFEX_WINE_BLEND_VERSION; }

__attribute__((visibility("default")))
uint32_t kwfex_wb_call_count(void) { return g_wb_calls; }

__attribute__((visibility("default")))
uint32_t kwfex_wb_last_status(void) { return g_wb_last_status; }

__attribute__((visibility("default")))
void kwfex_wb_reset(void) {
  for (uint32_t i = 0u; i < KWFEX_WINE_BLEND_MAX_RECTS; ++i) {
    g_wb_rects[i].left = 0;
    g_wb_rects[i].top = 0;
    g_wb_rects[i].right = 0;
    g_wb_rects[i].bottom = 0;
  }
  g_wb_last_status = KWFEX_WINE_BLEND_OK;
}

/* Single exact v1 surface-struct entrypoint (zero bit-packing loss — exact 136 B req!). */
static _Alignas(16) kwfex_wine_blend_req_v1 g_wb_req;

__attribute__((visibility("default")))
kwfex_wine_blend_req_v1 *kwfex_wb_req_ptr(void) { return &g_wb_req; }

__attribute__((visibility("default")))
uint32_t kwfex_wb_dispatch_req(uint32_t dst_row0_off, uint32_t src_row0_off) {
  const kwfex_wine_blend_req_v1 *req = &g_wb_req;
  if (req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
    g_wb_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wb_last_status;
  }
  if (!validate_surface_meta(&req->dst) || !validate_surface_meta(&req->src)) {
    g_wb_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wb_last_status;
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
    g_wb_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_wb_last_status;
  }

  g_wb_calls++;
  g_wb_last_status = kwfex_wine_dib_blend_exec(
      req->variant,
      g_wb_dst + dst_row0_off, &req->dst,
      g_wb_src + src_row0_off, &req->src,
      req->num_rects, g_wb_rects,
      req->offset_x, req->offset_y,
      req->blend_op, req->blend_flags,
      req->source_constant_alpha, req->alpha_format);
  return g_wb_last_status;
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
#endif

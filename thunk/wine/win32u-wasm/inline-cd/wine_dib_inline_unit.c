/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Generic GuestVA-marked Wine 11.0 DIB AlphaBlend Wasm unit for Z3 #115
 * (guestva_inline_emitter.mjs) -> Mode C & Mode D (UP64/UP32, unshared,
 * C2-ready shared backing, and --hoist-mru intra-loop TLB cache).
 *
 * Covers 5 unmodified-math Wine 11.0 (db11d0fe) primitives.c loops:
 *   1 = blend_rects_8888 (32-bpp ARGB, u32 GuestVA load/store)
 *   2 = blend_rects_32   (32-bpp RGB/bitfields, u32 GuestVA load/store)
 *   3 = blend_rects_24   (24-bpp RGB, u8 dst + u32 src GuestVA)
 *   4 = blend_rects_555  (16-bpp xRGB555, u16 dst + u32 src GuestVA)
 *   5 = blend_rects_16   (16-bpp bitfields/565, u16 dst + u32 src GuestVA)
 */
#include <stddef.h>
#include <stdint.h>

#include "../kwfex_wine_win32u_abi.h"
#include "../wine_dib_guestva_boundary.h"

/* Raw Memory 1 GuestVA pixel load/store markers (bound by build_raw_wine_guestva.mjs). */
extern uint32_t __kwfex_gva_raw_load_u8(uint64_t va);
extern uint32_t __kwfex_gva_raw_load_u16(uint64_t va);
extern uint32_t __kwfex_gva_raw_load_u32(uint64_t va);
extern void __kwfex_gva_raw_store_u8(uint64_t va, uint32_t val);
extern void __kwfex_gva_raw_store_u16(uint64_t va, uint32_t val);
extern void __kwfex_gva_raw_store_u32(uint64_t va, uint32_t val);
extern void __kwfex_gva_raw_copy_g2g(uint64_t dst_va, uint64_t src_va, uint64_t len);

typedef uint8_t  BYTE;
typedef uint16_t WORD;
typedef uint32_t DWORD;
typedef int32_t  BOOL;
typedef int32_t  LONG;

#define BI_RGB       KWFEX_WINE_BI_RGB
#define BI_BITFIELDS KWFEX_WINE_BI_BITFIELDS
#define AC_SRC_ALPHA KWFEX_WINE_AC_SRC_ALPHA

#define KWFEX_WBI_FMT_8888 UINT32_C(1)
#define KWFEX_WBI_FMT_32   UINT32_C(2)
#define KWFEX_WBI_FMT_24   UINT32_C(3)
#define KWFEX_WBI_FMT_555  UINT32_C(4)
#define KWFEX_WBI_FMT_16   UINT32_C(5)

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

typedef kwfex_wine_dib_guest_info_v1 dib_info;

/* Forward declaration for verbatim rgb_lookup_colortable_init memset() call. */
extern void *memset(void *dst, int c, size_t n);
/* Private palette-length parameter used by GuestVA-wrapped rgb_to_pixel_colortable. */
static uint32_t g_wbi_ct_size = 0u;

#include "wine_dib_blend_guestva.inc"

static _Alignas(16) kwfex_wine_blend_req_v1 g_wbi_req;
static _Alignas(16) kwfex_wine_rect_v1 g_wbi_rects[KWFEX_WINE_BLEND_MAX_RECTS];
static uint32_t g_wbi_calls = 0u;
static uint32_t g_wbi_last_status = KWFEX_WINE_BLEND_OK;

static int validate_surface_meta_bpp(const kwfex_wine_dib_surface_v1 *s, uint32_t expected_bpp) {
  if (s->width <= 0 || s->height <= 0) return 0;
  if (s->bit_count != expected_bpp || s->reserved != 0u) return 0;
  if (s->compression != BI_RGB && s->compression != BI_BITFIELDS) return 0;
  if (s->red_shift > 31u || s->green_shift > 31u || s->blue_shift > 31u) return 0;
  if (s->red_len > 8u || s->green_len > 8u || s->blue_len > 8u) return 0;
  if (s->stride == 0 || s->stride == INT32_MIN) return 0;
  const int32_t align_mask = (expected_bpp == 32u) ? 3 : (expected_bpp == 16u ? 1 : 0);
  if ((s->stride & align_mask) != 0) return 0;
  const int64_t row_bytes = (expected_bpp == 4u)
      ? (((int64_t)s->width + 1) / 2)
      : (int64_t)s->width * (int64_t)(expected_bpp / 8u);
  const int64_t abs_stride = s->stride < 0 ? -(int64_t)s->stride : (int64_t)s->stride;
  if (abs_stride < row_bytes) return 0;
  return 1;
}

static int check_span_no_wrap(uint64_t va, uint64_t len) {
  if (len == 0u) return 1;
  return (va + (len - 1u)) >= va;
}

static int check_rect_va_bounds_bpp(
    uint64_t row0_va,
    const kwfex_wine_dib_surface_v1 *s,
    int64_t l,
    int64_t t,
    int64_t r,
    int64_t b,
    uint32_t bpp) {
  const int64_t start_col_off = (bpp == 4u) ? (l / 2) : l * (int64_t)(bpp / 8u);
  const uint64_t width_bytes = (bpp == 4u)
      ? (uint64_t)(((r + 1) / 2) - (l / 2))
      : (uint64_t)(r - l) * (uint64_t)(bpp / 8u);
  for (int64_t y = t; y < b; ++y) {
    const int64_t delta = y * (int64_t)s->stride + start_col_off;
    const uint64_t line_va = row0_va + (uint64_t)delta;
    if (delta >= 0 && line_va < row0_va) return 0;
    if (delta < 0 && line_va > row0_va) return 0;
    if (!check_span_no_wrap(line_va, width_bytes)) return 0;
  }
  return 1;
}

static void fill_guest_dib_info(
    dib_info *d,
    uint64_t row0_va,
    const kwfex_wine_dib_surface_v1 *s,
    uint32_t perms) {
  d->bits_va = row0_va;
  d->color_table_va = 0u;
  d->bit_count = (int32_t)s->bit_count;
  d->width = s->width;
  d->height = s->height;
  d->stride = s->stride;
  d->compression = s->compression;
  d->red_mask = 0u;
  d->green_mask = 0u;
  d->blue_mask = 0u;
  d->red_shift = (int32_t)s->red_shift;
  d->green_shift = (int32_t)s->green_shift;
  d->blue_shift = (int32_t)s->blue_shift;
  d->red_len = (int32_t)s->red_len;
  d->green_len = (int32_t)s->green_len;
  d->blue_len = (int32_t)s->blue_len;
  d->access_perms = perms;
  d->reserved = 0u;
}

__attribute__((visibility("default")))
kwfex_wine_blend_req_v1 *kwfex_wbi_req_ptr(void) { return &g_wbi_req; }

__attribute__((visibility("default")))
kwfex_wine_rect_v1 *kwfex_wbi_rects_ptr(void) { return g_wbi_rects; }

__attribute__((visibility("default")))
uint32_t kwfex_wbi_max_rects(void) { return KWFEX_WINE_BLEND_MAX_RECTS; }

__attribute__((visibility("default")))
uint32_t kwfex_wbi_abi_version(void) { return KWFEX_WINE_BLEND_VERSION; }

__attribute__((visibility("default")))
uint32_t kwfex_wbi_call_count(void) { return g_wbi_calls; }

__attribute__((visibility("default")))
uint32_t kwfex_wbi_last_status(void) { return g_wbi_last_status; }

__attribute__((visibility("default")))
void kwfex_wbi_reset(void) {
  for (uint32_t i = 0u; i < KWFEX_WINE_BLEND_MAX_RECTS; ++i) {
    g_wbi_rects[i].left = 0;
    g_wbi_rects[i].top = 0;
    g_wbi_rects[i].right = 0;
    g_wbi_rects[i].bottom = 0;
  }
  g_wbi_last_status = KWFEX_WINE_BLEND_OK;
}

__attribute__((visibility("default")))
uint32_t kwfex_wbi_dispatch_fmt_req(uint32_t fmt, uint64_t dst_bits_va, uint64_t src_bits_va) {
  const kwfex_wine_blend_req_v1 *req = &g_wbi_req;
  if (req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  uint32_t dst_bpp = 0u;
  if (fmt == KWFEX_WBI_FMT_8888 || fmt == KWFEX_WBI_FMT_32) dst_bpp = 32u;
  else if (fmt == KWFEX_WBI_FMT_24) dst_bpp = 24u;
  else if (fmt == KWFEX_WBI_FMT_555 || fmt == KWFEX_WBI_FMT_16) dst_bpp = 16u;
  else {
    g_wbi_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_wbi_last_status;
  }
  if (req->blend_op != KWFEX_WINE_AC_SRC_OVER || req->blend_flags != 0u ||
      (req->alpha_format & (uint8_t)~AC_SRC_ALPHA) != 0u) {
    g_wbi_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_wbi_last_status;
  }
  if (req->num_rects > KWFEX_WINE_BLEND_MAX_RECTS) {
    g_wbi_last_status = KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED;
    return g_wbi_last_status;
  }
  if (!validate_surface_meta_bpp(&req->dst, dst_bpp) || !validate_surface_meta_bpp(&req->src, 32u)) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (req->num_rects == 0u) {
    g_wbi_last_status = KWFEX_WINE_BLEND_OK;
    return g_wbi_last_status;
  }

  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < req->num_rects; ++i) {
    const int64_t l = g_wbi_rects[i].left;
    const int64_t t = g_wbi_rects[i].top;
    const int64_t r = g_wbi_rects[i].right;
    const int64_t b = g_wbi_rects[i].bottom;
    if (l < 0 || t < 0 || l >= r || t >= b || r > req->dst.width || b > req->dst.height) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_wbi_last_status;
    }
    const int64_t sl = l + (int64_t)req->offset_x;
    const int64_t st = t + (int64_t)req->offset_y;
    const int64_t sr = r + (int64_t)req->offset_x;
    const int64_t sb = b + (int64_t)req->offset_y;
    if (sl < 0 || st < 0 || sr > req->src.width || sb > req->src.height) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_wbi_last_status;
    }
    if (!check_rect_va_bounds_bpp(dst_bits_va, &req->dst, l, t, r, b, dst_bpp) ||
        !check_rect_va_bounds_bpp(src_bits_va, &req->src, sl, st, sr, sb, 32u)) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
      return g_wbi_last_status;
    }
    wine_rects[i].left = (LONG)l;
    wine_rects[i].top = (LONG)t;
    wine_rects[i].right = (LONG)r;
    wine_rects[i].bottom = (LONG)b;
  }

  dib_info dst_dib;
  dib_info src_dib;
  fill_guest_dib_info(&dst_dib, dst_bits_va, &req->dst, KWFEX_GVA_ACCESS_RW);
  fill_guest_dib_info(&src_dib, src_bits_va, &req->src, KWFEX_GVA_ACCESS_READ);

  POINT off = { req->offset_x, req->offset_y };
  BLENDFUNCTION bf = { req->blend_op, req->blend_flags, req->source_constant_alpha, req->alpha_format };

  g_wbi_calls++;
  if (fmt == KWFEX_WBI_FMT_8888) {
    blend_rects_8888(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  } else if (fmt == KWFEX_WBI_FMT_32) {
    blend_rects_32(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  } else if (fmt == KWFEX_WBI_FMT_24) {
    blend_rects_24(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  } else if (fmt == KWFEX_WBI_FMT_555) {
    blend_rects_555(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  } else {
    blend_rects_16(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  }
  g_wbi_last_status = KWFEX_WINE_BLEND_OK;
  return g_wbi_last_status;
}

/* Backwards-compatible v1 entrypoint (variant 1=8888, 2=32). */
__attribute__((visibility("default")))
uint32_t kwfex_wbi_dispatch_req(uint64_t dst_bits_va, uint64_t src_bits_va) {
  return kwfex_wbi_dispatch_fmt_req(g_wbi_req.variant, dst_bits_va, src_bits_va);
}

/*
 * Indexed 8-bpp palette AlphaBlend (blend_rects_8): exercises TWO DISTINCT
 * nested 64-bit guest pointers (`dst->bits_va` AND `dst->color_table_va`)
 * inside the canonical 80 B private `kwfex_wine_dib_guest_info_v1` container!
 */
__attribute__((visibility("default")))
uint32_t kwfex_wbi_dispatch_pal_req(
    uint64_t dst_bits_va,
    uint64_t dst_color_table_va,
    uint32_t color_table_size,
    uint64_t src_bits_va) {
  const kwfex_wine_blend_req_v1 *req = &g_wbi_req;
  if (req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (color_table_size == 0u || color_table_size > 256u) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (!validate_surface_meta_bpp(&req->dst, 8u) || !validate_surface_meta_bpp(&req->src, 32u)) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (!check_span_no_wrap(dst_color_table_va, (uint64_t)color_table_size * 4u)) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    return g_wbi_last_status;
  }
  if (req->num_rects == 0u) {
    g_wbi_last_status = KWFEX_WINE_BLEND_OK;
    return g_wbi_last_status;
  }
  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < req->num_rects; ++i) {
    const int64_t l = g_wbi_rects[i].left, t = g_wbi_rects[i].top;
    const int64_t r = g_wbi_rects[i].right, b = g_wbi_rects[i].bottom;
    if (l < 0 || t < 0 || l >= r || t >= b || r > req->dst.width || b > req->dst.height) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_wbi_last_status;
    }
    const int64_t sl = l + (int64_t)req->offset_x, st = t + (int64_t)req->offset_y;
    const int64_t sr = r + (int64_t)req->offset_x, sb = b + (int64_t)req->offset_y;
    if (sl < 0 || st < 0 || sr > req->src.width || sb > req->src.height) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_wbi_last_status;
    }
    if (!check_rect_va_bounds_bpp(dst_bits_va, &req->dst, l, t, r, b, 8u) ||
        !check_rect_va_bounds_bpp(src_bits_va, &req->src, sl, st, sr, sb, 32u)) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
      return g_wbi_last_status;
    }
    wine_rects[i].left = (LONG)l; wine_rects[i].top = (LONG)t;
    wine_rects[i].right = (LONG)r; wine_rects[i].bottom = (LONG)b;
  }

  dib_info dst_dib, src_dib;
  fill_guest_dib_info(&dst_dib, dst_bits_va, &req->dst, KWFEX_GVA_ACCESS_RW);
  dst_dib.color_table_va = dst_color_table_va;
  fill_guest_dib_info(&src_dib, src_bits_va, &req->src, KWFEX_GVA_ACCESS_READ);
  g_wbi_ct_size = color_table_size;

  POINT off = { req->offset_x, req->offset_y };
  BLENDFUNCTION bf = { req->blend_op, req->blend_flags, req->source_constant_alpha, req->alpha_format };
  g_wbi_calls++;
  blend_rects_8(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  g_wbi_last_status = KWFEX_WINE_BLEND_OK;
  return g_wbi_last_status;
}

/* Real high-traffic Wine 11.0 GDI fill primitive: solid_rects_32 (fill + ROP). */
__attribute__((visibility("default")))
uint32_t kwfex_wbi_dispatch_solid_32(uint64_t dst_bits_va, uint32_t rop_and, uint32_t rop_xor) {
  const kwfex_wine_blend_req_v1 *req = &g_wbi_req;
  if (req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (!validate_surface_meta_bpp(&req->dst, 32u)) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (req->num_rects == 0u) {
    g_wbi_last_status = KWFEX_WINE_BLEND_OK;
    return g_wbi_last_status;
  }
  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < req->num_rects; ++i) {
    const int64_t l = g_wbi_rects[i].left, t = g_wbi_rects[i].top;
    const int64_t r = g_wbi_rects[i].right, b = g_wbi_rects[i].bottom;
    if (l < 0 || t < 0 || l >= r || t >= b || r > req->dst.width || b > req->dst.height) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_wbi_last_status;
    }
    if (!check_rect_va_bounds_bpp(dst_bits_va, &req->dst, l, t, r, b, 32u)) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
      return g_wbi_last_status;
    }
    wine_rects[i].left = (LONG)l; wine_rects[i].top = (LONG)t;
    wine_rects[i].right = (LONG)r; wine_rects[i].bottom = (LONG)b;
  }
  dib_info dst_dib;
  fill_guest_dib_info(&dst_dib, dst_bits_va, &req->dst, KWFEX_GVA_ACCESS_RW);
  g_wbi_calls++;
  solid_rects_32(&dst_dib, (int)req->num_rects, wine_rects, rop_and, rop_xor);
  g_wbi_last_status = KWFEX_WINE_BLEND_OK;
  return g_wbi_last_status;
}

/*
 * Indexed 4-bpp palette AlphaBlend (blend_rects_4): nibble RMW + dual nested
 * 64-bit guest pointers (`dst->bits_va` + read-only `dst->color_table_va`).
 */
__attribute__((visibility("default")))
uint32_t kwfex_wbi_dispatch_pal4_req(
    uint64_t dst_bits_va,
    uint64_t dst_color_table_va,
    uint32_t color_table_size,
    uint64_t src_bits_va) {
  const kwfex_wine_blend_req_v1 *req = &g_wbi_req;
  if (req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (color_table_size == 0u || color_table_size > 16u) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (!validate_surface_meta_bpp(&req->dst, 4u) || !validate_surface_meta_bpp(&req->src, 32u)) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (!check_span_no_wrap(dst_color_table_va, (uint64_t)color_table_size * 4u)) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    return g_wbi_last_status;
  }
  if (req->num_rects == 0u) {
    g_wbi_last_status = KWFEX_WINE_BLEND_OK;
    return g_wbi_last_status;
  }
  RECT wine_rects[KWFEX_WINE_BLEND_MAX_RECTS];
  for (uint32_t i = 0u; i < req->num_rects; ++i) {
    const int64_t l = g_wbi_rects[i].left, t = g_wbi_rects[i].top;
    const int64_t r = g_wbi_rects[i].right, b = g_wbi_rects[i].bottom;
    if (l < 0 || t < 0 || l >= r || t >= b || r > req->dst.width || b > req->dst.height) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_wbi_last_status;
    }
    const int64_t sl = l + (int64_t)req->offset_x, st = t + (int64_t)req->offset_y;
    const int64_t sr = r + (int64_t)req->offset_x, sb = b + (int64_t)req->offset_y;
    if (sl < 0 || st < 0 || sr > req->src.width || sb > req->src.height) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
      return g_wbi_last_status;
    }
    if (!check_rect_va_bounds_bpp(dst_bits_va, &req->dst, l, t, r, b, 4u) ||
        !check_rect_va_bounds_bpp(src_bits_va, &req->src, sl, st, sr, sb, 32u)) {
      g_wbi_last_status = KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
      return g_wbi_last_status;
    }
    wine_rects[i].left = (LONG)l; wine_rects[i].top = (LONG)t;
    wine_rects[i].right = (LONG)r; wine_rects[i].bottom = (LONG)b;
  }

  dib_info dst_dib, src_dib;
  fill_guest_dib_info(&dst_dib, dst_bits_va, &req->dst, KWFEX_GVA_ACCESS_RW);
  dst_dib.color_table_va = dst_color_table_va;
  fill_guest_dib_info(&src_dib, src_bits_va, &req->src, KWFEX_GVA_ACCESS_READ);
  g_wbi_ct_size = color_table_size;

  POINT off = { req->offset_x, req->offset_y };
  BLENDFUNCTION bf = { req->blend_op, req->blend_flags, req->source_constant_alpha, req->alpha_format };
  g_wbi_calls++;
  blend_rects_4(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  g_wbi_last_status = KWFEX_WINE_BLEND_OK;
  return g_wbi_last_status;
}

/*
 * Wine 11.0 copy_rect_32 R2_COPYPEN (SRCCOPY) scanline bulk copy via GuestVA
 * memory.copy (`0xfc 0x0a`, g2g) -> hits Z3 #115's same-page inline bulk fast
 * path with 0 C imports on warm scanlines and cleanly falls back cross-page!
 */
__attribute__((visibility("default")))
uint32_t kwfex_wbi_dispatch_copy_rect_32(uint64_t dst_bits_va, uint64_t src_bits_va, uint32_t overlap_below) {
  const kwfex_wine_blend_req_v1 *req = &g_wbi_req;
  if (req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (!validate_surface_meta_bpp(&req->dst, 32u) || !validate_surface_meta_bpp(&req->src, 32u)) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (req->num_rects != 1u) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  const int64_t l = g_wbi_rects[0].left, t = g_wbi_rects[0].top;
  const int64_t r = g_wbi_rects[0].right, b = g_wbi_rects[0].bottom;
  if (l < 0 || t < 0 || l >= r || t >= b || r > req->dst.width || b > req->dst.height) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  const int64_t ox = l + (int64_t)req->offset_x, oy = t + (int64_t)req->offset_y;
  const int64_t sr = ox + (r - l), sb = oy + (b - t);
  if (ox < 0 || oy < 0 || sr > req->src.width || sb > req->src.height) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (!check_rect_va_bounds_bpp(dst_bits_va, &req->dst, l, t, r, b, 32u) ||
      !check_rect_va_bounds_bpp(src_bits_va, &req->src, ox, oy, sr, sb, 32u)) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_GUEST_FAULT;
    return g_wbi_last_status;
  }
  const uint64_t row_bytes = (uint64_t)(r - l) * 4u;
  int64_t d_stride = req->dst.stride;
  int64_t s_stride = req->src.stride;
  uint64_t dst_va, src_va;
  if (overlap_below) {
    dst_va = dst_bits_va + (uint64_t)((b - 1) * d_stride + l * 4);
    src_va = src_bits_va + (uint64_t)((sb - 1) * s_stride + ox * 4);
    d_stride = -d_stride;
    s_stride = -s_stride;
  } else {
    dst_va = dst_bits_va + (uint64_t)(t * d_stride + l * 4);
    src_va = src_bits_va + (uint64_t)(oy * s_stride + ox * 4);
  }
  g_wbi_calls++;
  for (int64_t y = t; y < b; ++y, dst_va += (uint64_t)d_stride, src_va += (uint64_t)s_stride) {
    __kwfex_gva_raw_copy_g2g(dst_va, src_va, row_bytes);
  }
  g_wbi_last_status = KWFEX_WINE_BLEND_OK;
  return g_wbi_last_status;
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

/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Generic GuestVA-marked Wine 11.0 DIB AlphaBlend Wasm unit for Z3 #115
 * (guestva_inline_emitter.mjs) -> Mode C (checked per-access) & Mode D
 * (inline paged FastMem with C slow edges, UP64 memory64 & UP32 wasm32).
 *
 * Strict Address-Space Separation (GUESTVA-INLINE-1231):
 *   - Private descriptors (`kwfex_wine_dib_guest_info_v1`, `RECT`, `POINT`,
 *     `BLENDFUNCTION`, `g_wbi_req`, `g_wbi_rects`) live in private memory
 *     (`memory 0` pre-rewrite; rewritten to `memidx=1` in Mode D).
 *   - Guest pixel pointers (`dst->bits_va`, `src->bits_va`) preserve FULL
 *     64-bit GuestVA width (`uint64_t`) — NEVER narrowed to wasm32 pointers!
 *   - ALL pixel reads/writes go strictly through `__kwfex_gva_raw_load_u32`
 *     and `__kwfex_gva_raw_store_u32` (bound to real `memory64` `memidx=1`
 *     opcodes before Z3 emits C and D).
 *   - ZERO manual pixel math — all blending runs inside the verbatim-math
 *     Wine 11.0 `db11d0fe` definitions from `wine_dib_blend_guestva.inc`.
 *   - NO whole-surface contiguity requirement — every pixel translates via
 *     Z3's inline paged TLB (works across scattered noncontiguous 4 KiB pages!).
 */
#include <stddef.h>
#include <stdint.h>

#include "../kwfex_wine_win32u_abi.h"
#include "../wine_dib_guestva_boundary.h"

/* Raw Memory 1 GuestVA pixel load/store markers (bound by build_raw_wine_guestva.mjs). */
extern uint32_t __kwfex_gva_raw_load_u32(uint64_t va);
extern void __kwfex_gva_raw_store_u32(uint64_t va, uint32_t val);

/* Minimal Win32/Wine scalar types matching verbatim primitives.c helpers. */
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

/* Reuse the canonical 80-byte private container holding nested 64-bit bits_va! */
typedef kwfex_wine_dib_guest_info_v1 dib_info;

/* Verbatim helpers + GuestVA-marker-wrapped blend_rects_8888 / blend_rects_32. */
#include "wine_dib_blend_guestva.inc"

/* Private Memory 0 request & clip-rect staging descriptors (no pixel buffers!). */
static _Alignas(16) kwfex_wine_blend_req_v1 g_wbi_req;
static _Alignas(16) kwfex_wine_rect_v1 g_wbi_rects[KWFEX_WINE_BLEND_MAX_RECTS];
static uint32_t g_wbi_calls = 0u;
static uint32_t g_wbi_last_status = KWFEX_WINE_BLEND_OK;

static int validate_surface_meta(const kwfex_wine_dib_surface_v1 *s) {
  if (s->width <= 0 || s->height <= 0) return 0;
  if (s->bit_count != 32u || s->reserved != 0u) return 0;
  if (s->compression != BI_RGB && s->compression != BI_BITFIELDS) return 0;
  if (s->red_shift > 31u || s->green_shift > 31u || s->blue_shift > 31u) return 0;
  if (s->red_len > 8u || s->green_len > 8u || s->blue_len > 8u) return 0;
  if (s->stride == 0 || s->stride == INT32_MIN) return 0;
  if ((s->stride & 3) != 0) return 0;
  const int64_t abs_stride = s->stride < 0 ? -(int64_t)s->stride : (int64_t)s->stride;
  const int64_t row_bytes = (int64_t)s->width * 4;
  if (abs_stride < row_bytes) return 0;
  return 1;
}

static int check_span_no_wrap(uint64_t va, uint64_t len) {
  if (len == 0u) return 1;
  return (va + (len - 1u)) >= va;
}

static int check_rect_va_bounds(
    uint64_t row0_va,
    const kwfex_wine_dib_surface_v1 *s,
    int64_t l,
    int64_t t,
    int64_t r,
    int64_t b) {
  const uint64_t width_bytes = (uint64_t)(r - l) * 4u;
  for (int64_t y = t; y < b; ++y) {
    const int64_t delta = y * (int64_t)s->stride + l * 4;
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

/*
 * Primary C/D entrypoint: consumes FULL 64-bit guest VAs (dst_bits_va, src_bits_va).
 * Zero pixel buffers staged in private memory! Every pixel access translates
 * directly through Z3's inline paged TLB (Mode D) or checked resolver (Mode C).
 */
__attribute__((visibility("default")))
uint32_t kwfex_wbi_dispatch_req(uint64_t dst_bits_va, uint64_t src_bits_va) {
  const kwfex_wine_blend_req_v1 *req = &g_wbi_req;
  if (req->magic != KWFEX_WINE_BLEND_MAGIC || req->version != KWFEX_WINE_BLEND_VERSION) {
    g_wbi_last_status = KWFEX_WINE_BLEND_ERR_INVALID_ARG;
    return g_wbi_last_status;
  }
  if (req->variant != KWFEX_WINE_DIB_BLEND_8888 && req->variant != KWFEX_WINE_DIB_BLEND_32) {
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
  if (!validate_surface_meta(&req->dst) || !validate_surface_meta(&req->src)) {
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
    if (!check_rect_va_bounds(dst_bits_va, &req->dst, l, t, r, b) ||
        !check_rect_va_bounds(src_bits_va, &req->src, sl, st, sr, sb)) {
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

  POINT off;
  off.x = req->offset_x;
  off.y = req->offset_y;

  BLENDFUNCTION bf;
  bf.BlendOp = req->blend_op;
  bf.BlendFlags = req->blend_flags;
  bf.SourceConstantAlpha = req->source_constant_alpha;
  bf.AlphaFormat = req->alpha_format;

  g_wbi_calls++;
  if (req->variant == KWFEX_WINE_DIB_BLEND_8888) {
    blend_rects_8888(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
  } else {
    blend_rects_32(&dst_dib, (int)req->num_rects, wine_rects, &src_dib, &off, bf);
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

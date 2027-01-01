/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Zero-copy Linux-MM FastMem bridge for Wine 11.0 `dibdrv` `primitive_funcs`
 * (eliminating `static uint8_t g_fp_src[] / g_fp_dst[]` private staging copies!).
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

/* Zero-copy mem1 copy_rect (no g_fp_src/dst staging copy, atomic preflight, overlap reject). */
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
      /* Physical backing-offset alias overlap guard. */
      if (d_off + (uint64_t)(uint32_t)chunk > s_off && s_off + (uint64_t)(uint32_t)chunk > d_off) return 1;
      back_copy_b2b(d_off, s_off, chunk);
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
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

/* M1 wire-contract entrypoint reading kwfex_dibdrv_prim_req_v1 (192 B) directly from mem1! */
__attribute__((visibility("default")))
int32_t kwfex_dib_zc_dispatch_req(uint64_t req_va) {
  const int32_t prc = gva_preflight_read_span(req_va, sizeof(kwfex_dibdrv_prim_req_v1));
  if (prc < 0) return prc;
  uint64_t r_off = 0u;
  if (gva_ps_read_span(req_va, (int32_t)sizeof(kwfex_dibdrv_prim_req_v1), &r_off) < (int32_t)sizeof(kwfex_dibdrv_prim_req_v1)) {
    return 1;
  }
  const uint32_t magic = zc_read_u32_mem1(r_off, 0u);
  const uint32_t ver   = zc_read_u32_mem1(r_off, 4u);
  const uint32_t op    = zc_read_u32_mem1(r_off, 8u);
  const uint32_t fmt_res = zc_read_u32_mem1(r_off, 12u);
  if (magic != KWFEX_DIBDRV_PRIM_MAGIC || ver != KWFEX_DIBDRV_PRIM_VERSION || (fmt_res & 0xffffu) != KWFEX_DIB_FMT_8888) {
    return KWFEX_DIB_ST_EINVAL;
  }
  const uint32_t and_m = zc_read_u32_mem1(r_off, 40u);
  const uint32_t xor_m = zc_read_u32_mem1(r_off, 44u);
  const uint32_t bf_w  = zc_read_u32_mem1(r_off, 48u);
  const uint8_t  ca    = (uint8_t)((bf_w >> 16) & 0xffu);
  const uint8_t  af    = (uint8_t)((bf_w >> 24) & 0xffu);
  const uint64_t d_va  = zc_read_u64_mem1(r_off, 64u);
  const int32_t  d_w   = (int32_t)zc_read_u32_mem1(r_off, 80u);
  const int32_t  d_h   = (int32_t)zc_read_u32_mem1(r_off, 84u);
  const int32_t  d_st  = (int32_t)zc_read_u32_mem1(r_off, 88u);
  const uint64_t s_va  = zc_read_u64_mem1(r_off, 128u);
  const int32_t  s_st  = (int32_t)zc_read_u32_mem1(r_off, 152u);
  const uint32_t s_cmp = zc_read_u32_mem1(r_off, 160u);
  if (op == KWFEX_DIB_OP_SOLID_RECTS) {
    return kwfex_dib_zc_solid_8888(d_va, d_w, d_h, d_st, and_m, xor_m);
  }
  if (op == KWFEX_DIB_OP_COPY_RECT) {
    return kwfex_dib_zc_copy_8888(d_va, d_st, s_va, s_st, d_w, d_h);
  }
  if (op == KWFEX_DIB_OP_BLEND_RECTS) {
    return kwfex_dib_zc_blend_8888(d_va, d_st, s_va, s_st, d_w, d_h, ca, af, s_cmp);
  }
  return KWFEX_DIB_ST_FALLBACK;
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

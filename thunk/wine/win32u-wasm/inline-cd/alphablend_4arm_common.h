/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Shared GuestVA, preflight, overlap/flatten guards, span-cache counters, and
 * exact Wine 11.0 (db11d0fe) AlphaBlend math definitions for the standalone
 * matched 4-arm ablation (A: scalar_row, B: scalar_flat, C: simd_row, D: simd_flat).
 *
 * ZERO pinned alpha literals, ZERO `if (const_alpha == 255u)` shortcut,
 * ZERO mutable state other than explicit resettable diagnostic counters in
 * this standalone ablation binary (multi_z3e_v128 is completely untouched).
 */
#ifndef KWFEX_ALPHABLEND_4ARM_COMMON_H
#define KWFEX_ALPHABLEND_4ARM_COMMON_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t gva_preflight_read_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t gva_preflight_write_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_read")))
extern int32_t gva_preflight_rect_read(
    uint64_t src_va, int64_t src_stride, int32_t row_bytes, int32_t h);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_write")))
extern int32_t gva_preflight_rect_write(
    uint64_t dst_va, int64_t dst_stride, int32_t row_bytes, int32_t h);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
extern int32_t gva_ps_write_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
extern int32_t gva_ps_read_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u32")))
extern uint32_t back_load_u32(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u32")))
extern void back_store_u32(uint64_t off, uint32_t val);

#define AB_AC_SRC_ALPHA 1u
#define AB_BI_RGB       0u

extern uint64_t g_ab_span_lookups;
extern uint64_t g_ab_span_fetches;
extern int32_t  g_ab_last_can_flatten;

static inline int32_t ab_preflight_w(uint64_t va0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (h > 0 && row_bytes > 0) {
    const int64_t s64 = (int64_t)stride;
    const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
    if (abs_s >= (int64_t)row_bytes && abs_s - (int64_t)row_bytes <= 4095) {
      const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
      const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
      if (s64 >= 0) return gva_preflight_write_span(va0, span);
      if (va0 >= off_total) return gva_preflight_write_span(va0 - off_total, span);
    }
  }
  return gva_preflight_rect_write(va0, (int64_t)stride, row_bytes, h);
}

static inline int32_t ab_preflight_r(uint64_t va0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (h > 0 && row_bytes > 0) {
    const int64_t s64 = (int64_t)stride;
    const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
    if (abs_s >= (int64_t)row_bytes && abs_s - (int64_t)row_bytes <= 4095) {
      const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
      const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
      if (s64 >= 0) return gva_preflight_read_span(va0, span);
      if (va0 >= off_total) return gva_preflight_read_span(va0 - off_total, span);
    }
  }
  return gva_preflight_rect_read(va0, (int64_t)stride, row_bytes, h);
}

static inline int32_t ab_rect_bounds(
    uint64_t va0, int32_t stride, int32_t row_bytes, int32_t h,
    uint64_t *out_min, uint64_t *out_end) {
  if (h <= 0 || row_bytes <= 0) return 0;
  const int64_t last_off = (int64_t)(h - 1) * (int64_t)stride;
  if (stride >= 0) {
    const uint64_t span = (uint64_t)last_off + (uint64_t)(uint32_t)row_bytes;
    if (span < (uint64_t)(uint32_t)row_bytes || va0 + span < va0) return 0;
    *out_min = va0;
    *out_end = va0 + span;
  } else {
    const uint64_t back = (uint64_t)(-last_off);
    if (va0 < back) return 0;
    const uint64_t end_va = va0 + (uint64_t)(uint32_t)row_bytes;
    if (end_va < va0) return 0;
    *out_min = va0 - back;
    *out_end = end_va;
  }
  return 1;
}

static inline int32_t ab_ranges_overlap_impl(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t row_bytes, int32_t h) {
  uint64_t d_min = 0u, d_end = 0u, s_min = 0u, s_end = 0u;
  if (!ab_rect_bounds(dst_va, d_stride, row_bytes, h, &d_min, &d_end)) return 1;
  if (!ab_rect_bounds(src_va, s_stride, row_bytes, h, &s_min, &s_end)) return 1;
  return (d_min < s_end && s_min < d_end) ? 1 : 0;
}

static inline int32_t ab_can_flatten_impl(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h) {
  if (w <= 0 || h <= 0) return 0;
  const int64_t rb64 = (int64_t)w * 4;
  if (rb64 <= 0 || rb64 > (int64_t)INT32_MAX) return 0;
  const int32_t row_bytes = (int32_t)rb64;
  /* Strict positive packed-stride + overflow + disjointness proof. */
  if (d_stride != row_bytes || s_stride != row_bytes) return 0;
  const int64_t tot64 = rb64 * (int64_t)h;
  if (tot64 <= 0 || tot64 > (int64_t)INT32_MAX) return 0;
  const uint64_t tot = (uint64_t)tot64;
  if (dst_va + tot < dst_va || src_va + tot < src_va) return 0;
  if (ab_ranges_overlap_impl(dst_va, d_stride, src_va, s_stride, row_bytes, h)) return 0;
  return 1;
}

typedef struct {
  uint64_t base_va;
  uint64_t end_va;
  uint64_t back_off;
  uint64_t min_va;
  uint64_t max_end;
  int32_t  rev;
  int32_t  contig_ok;
} ab_span_cache_t;

static inline void ab_sc_init(
    ab_span_cache_t *c, uint64_t row0_va, int32_t row_bytes, int32_t h, int32_t stride) {
  const int64_t last_off = (int64_t)(h - 1) * (int64_t)stride;
  c->base_va = 0u;
  c->end_va = 0u;
  c->back_off = 0u;
  c->contig_ok = 1;
  if (stride >= 0) {
    c->min_va = row0_va;
    c->max_end = row0_va + (uint64_t)last_off + (uint64_t)(uint32_t)row_bytes;
    c->rev = 0;
  } else {
    c->min_va = row0_va - (uint64_t)(-last_off);
    c->max_end = row0_va + (uint64_t)(uint32_t)row_bytes;
    c->rev = 1;
  }
}

static inline int32_t ab_sc_fetch(
    ab_span_cache_t *c, uint64_t va, int32_t max_bytes, uint64_t *out_off, int32_t is_write) {
  if (c->end_va > c->base_va && (va - c->base_va) < (c->end_va - c->base_va)) {
    const uint64_t delta = va - c->base_va;
    const uint64_t avail = (c->end_va - c->base_va) - delta;
    *out_off = c->back_off + delta;
    return (avail >= (uint64_t)(uint32_t)max_bytes) ? max_bytes : (int32_t)avail;
  }
  uint64_t fetch_va = va;
  if (c->rev && va > c->min_va && max_bytes < 65536) {
    if (c->contig_ok) {
      const uint64_t end_va = va + (uint64_t)(uint32_t)max_bytes;
      const uint64_t end_page = (end_va + UINT64_C(4095)) & ~UINT64_C(4095);
      if (end_page > UINT64_C(65536)) {
        const uint64_t win_start = end_page - UINT64_C(65536);
        fetch_va = (win_start > c->min_va) ? win_start : c->min_va;
        if (fetch_va > va) fetch_va = va;
      }
    } else {
      const uint64_t page_start = va & ~UINT64_C(4095);
      fetch_va = (page_start > c->min_va) ? page_start : c->min_va;
    }
  }
  uint64_t req64 = (c->max_end > fetch_va) ? (c->max_end - fetch_va) : (uint64_t)(uint32_t)max_bytes;
  if (req64 > UINT64_C(65536)) req64 = UINT64_C(65536);
  const uint64_t need = (va - fetch_va) + (uint64_t)(uint32_t)max_bytes;
  if (req64 < need) req64 = need;
  if (req64 > UINT64_C(65536)) { fetch_va = va; req64 = (uint64_t)(uint32_t)max_bytes; }
  uint64_t foff = 0u;
  g_ab_span_fetches += 1u;
  int32_t n = is_write
      ? gva_ps_write_span(fetch_va, (int32_t)req64, &foff)
      : gva_ps_read_span(fetch_va, (int32_t)req64, &foff);
  if (n > 0 && fetch_va + (uint64_t)(uint32_t)n > va) {
    c->base_va = fetch_va;
    c->end_va = fetch_va + (uint64_t)(uint32_t)n;
    c->back_off = foff;
    const uint64_t avail = c->end_va - va;
    *out_off = foff + (va - fetch_va);
    return (avail >= (uint64_t)(uint32_t)max_bytes) ? max_bytes : (int32_t)avail;
  }
  if (fetch_va != va) {
    if (c->rev) c->contig_ok = 0;
    const uint64_t ps = va & ~UINT64_C(4095);
    const uint64_t pfv = (ps > c->min_va) ? ps : c->min_va;
    const uint64_t prq = (va - pfv) + (uint64_t)(uint32_t)max_bytes;
    g_ab_span_fetches += 1u;
    n = is_write
        ? gva_ps_write_span(pfv, (int32_t)(prq > UINT64_C(65536) ? UINT64_C(65536) : prq), &foff)
        : gva_ps_read_span(pfv, (int32_t)(prq > UINT64_C(65536) ? UINT64_C(65536) : prq), &foff);
    if (n > 0 && pfv + (uint64_t)(uint32_t)n > va) {
      c->base_va = pfv;
      c->end_va = pfv + (uint64_t)(uint32_t)n;
      c->back_off = foff;
      const uint64_t avail = c->end_va - va;
      *out_off = foff + (va - pfv);
      return (avail >= (uint64_t)(uint32_t)max_bytes) ? max_bytes : (int32_t)avail;
    }
    g_ab_span_fetches += 1u;
    n = is_write
        ? gva_ps_write_span(va, max_bytes, &foff)
        : gva_ps_read_span(va, max_bytes, &foff);
    if (n <= 0) return n;
    c->base_va = va;
    c->end_va = va + (uint64_t)(uint32_t)n;
    c->back_off = foff;
    *out_off = foff;
    return (n >= max_bytes) ? max_bytes : n;
  }
  return n;
}

static inline int32_t ab_sc_rw(
    ab_span_cache_t *d_sc, ab_span_cache_t *s_sc,
    uint64_t d_va, uint64_t s_va, int32_t max_bytes, uint64_t *out_offs) {
  g_ab_span_lookups += 1u;
  uint64_t d_off = 0u, s_off = 0u;
  const int32_t dn = ab_sc_fetch(d_sc, d_va, max_bytes, &d_off, 1);
  if (dn <= 0) return dn;
  const int32_t sn = ab_sc_fetch(s_sc, s_va, max_bytes, &s_off, 0);
  if (sn <= 0) return sn;
  const int32_t n = (dn < sn) ? dn : sn;
  /* Physical-page alias overlap guard (zero partial writes). */
  if (d_off + (uint64_t)(uint32_t)n > s_off && s_off + (uint64_t)(uint32_t)n > d_off) return 0;
  out_offs[0] = d_off;
  out_offs[1] = s_off;
  return n;
}

/* Exact Wine 11.0 rounding: (x + 127) / 255 for 0 <= x <= 65025 (zero overflow). */
static inline uint32_t ab_div255_round_u32(uint32_t x) {
  const uint32_t t = x + 127u;
  return ((t + 1u) + (t >> 8)) >> 8;
}

/* Bit-exact Wine 32-bit `|` carry recombination (no clamp to 255). */
static inline uint32_t ab_pack_wine_or_px(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3) {
  const uint32_t lo = (r0 & 0xffu) | ((r1 & 0xffu) << 8) | ((r2 & 0xffu) << 16) | ((r3 & 0xffu) << 24);
  const uint32_t hi = (r0 >> 8) | ((r1 >> 8) << 8) | ((r2 >> 8) << 16) | ((r3 >> 8) << 24);
  return lo | (hi << 8);
}

/* Shared exact scalar pixel helper — NO const_alpha == 255 shortcut! */
static inline uint32_t ab_blend_8888_px(
    uint32_t dpx, uint32_t spx, uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  const uint32_t ca = (uint32_t)const_alpha;
  const uint32_t ica = 255u - ca;
  const uint32_t d0 = dpx & 0xffu, d1 = (dpx >> 8) & 0xffu, d2 = (dpx >> 16) & 0xffu, d3 = dpx >> 24;
  const uint32_t s0 = spx & 0xffu, s1 = (spx >> 8) & 0xffu, s2 = (spx >> 16) & 0xffu, s3 = spx >> 24;
  if (alpha_fmt & AB_AC_SRC_ALPHA) {
    const uint32_t sc0 = ab_div255_round_u32(s0 * ca);
    const uint32_t sc1 = ab_div255_round_u32(s1 * ca);
    const uint32_t sc2 = ab_div255_round_u32(s2 * ca);
    const uint32_t sc3 = ab_div255_round_u32(s3 * ca);
    const uint32_t ia  = 255u - sc3;
    return ab_pack_wine_or_px(
        sc0 + ab_div255_round_u32(d0 * ia),
        sc1 + ab_div255_round_u32(d1 * ia),
        sc2 + ab_div255_round_u32(d2 * ia),
        sc3 + ab_div255_round_u32(d3 * ia));
  }
  const uint32_t sa3 = (src_compression == AB_BI_RGB) ? s3 : 255u;
  const uint32_t r0 = ab_div255_round_u32(s0 * ca + d0 * ica);
  const uint32_t r1 = ab_div255_round_u32(s1 * ca + d1 * ica);
  const uint32_t r2 = ab_div255_round_u32(s2 * ca + d2 * ica);
  const uint32_t r3 = ab_div255_round_u32(sa3 * ca + d3 * ica);
  return r0 | (r1 << 8) | (r2 << 16) | (r3 << 24);
}

/* Shared exact scalar blend_32 pixel helper — NO const_alpha == 255 shortcut! */
static inline uint32_t ab_blend_32_px(
    uint32_t dpx, uint32_t spx, int32_t is_bgr888, uint8_t const_alpha, uint8_t alpha_fmt) {
  if (is_bgr888) {
    dpx = ((dpx & 0x00ff0000u) >> 16) | ((dpx & 0x000000ffu) << 16) | (dpx & 0xff00ff00u);
  }
  const uint32_t ca = (uint32_t)const_alpha;
  const uint32_t ica = 255u - ca;
  const uint32_t d0 = dpx & 0xffu, d1 = (dpx >> 8) & 0xffu, d2 = (dpx >> 16) & 0xffu, d3 = dpx >> 24;
  const uint32_t s0 = spx & 0xffu, s1 = (spx >> 8) & 0xffu, s2 = (spx >> 16) & 0xffu, s3 = spx >> 24;
  uint32_t out;
  if (alpha_fmt & AB_AC_SRC_ALPHA) {
    const uint32_t sc0 = ab_div255_round_u32(s0 * ca);
    const uint32_t sc1 = ab_div255_round_u32(s1 * ca);
    const uint32_t sc2 = ab_div255_round_u32(s2 * ca);
    const uint32_t sc3 = ab_div255_round_u32(s3 * ca);
    const uint32_t ia  = 255u - sc3;
    out = ab_pack_wine_or_px(
              sc0 + ab_div255_round_u32(d0 * ia),
              sc1 + ab_div255_round_u32(d1 * ia),
              sc2 + ab_div255_round_u32(d2 * ia),
              sc3 + ab_div255_round_u32(d3 * ia)) & 0x00ffffffu;
  } else {
    const uint32_t r0 = ab_div255_round_u32(s0 * ca + d0 * ica);
    const uint32_t r1 = ab_div255_round_u32(s1 * ca + d1 * ica);
    const uint32_t r2 = ab_div255_round_u32(s2 * ca + d2 * ica);
    out = (r0 | (r1 << 8) | (r2 << 16)) & 0x00ffffffu;
  }
  if (is_bgr888) {
    out = ((out & 0x00ff0000u) >> 16) | ((out & 0x000000ffu) << 16) | (out & 0x0000ff00u);
  }
  return out;
}

#endif /* KWFEX_ALPHABLEND_4ARM_COMMON_H */

/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Scalar Arms A (scalar_row) & B (scalar_flat) + shared validation/counter exports.
 * Compiled strictly with -O2 -mno-simd128 so Clang produces genuine full-speed
 * scalar Wasm with mathematically ZERO v128 instructions (no volatile handicapping!).
 */
#include "alphablend_4arm_common.h"

uint64_t g_ab_span_lookups = 0u;
uint64_t g_ab_span_fetches = 0u;
int32_t  g_ab_last_can_flatten = 0;

__attribute__((visibility("default")))
void ab_reset_counters(void) {
  g_ab_span_lookups = 0u;
  g_ab_span_fetches = 0u;
  g_ab_last_can_flatten = 0;
}

__attribute__((visibility("default")))
uint64_t ab_get_span_lookups(void) {
  return g_ab_span_lookups;
}

__attribute__((visibility("default")))
uint64_t ab_get_span_fetches(void) {
  return g_ab_span_fetches;
}

__attribute__((visibility("default")))
int32_t ab_get_last_can_flatten(void) {
  return g_ab_last_can_flatten;
}

__attribute__((visibility("default")))
int32_t ab_ranges_overlap(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t row_bytes, int32_t h) {
  return ab_ranges_overlap_impl(dst_va, d_stride, src_va, s_stride, row_bytes, h);
}

__attribute__((visibility("default")))
int32_t ab_can_flatten(
    uint64_t dst_va, int32_t d_stride,
    uint64_t src_va, int32_t s_stride,
    int32_t w, int32_t h) {
  return ab_can_flatten_impl(dst_va, d_stride, src_va, s_stride, w, h);
}

static inline __attribute__((always_inline)) int32_t ab_8888_scalar_impl(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression,
    int32_t allow_flatten) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int64_t rb64 = (int64_t)w * 4;
  if (rb64 > (int64_t)INT32_MAX) return 2;
  const int32_t row_bytes = (int32_t)rb64;
  int32_t prc = ab_preflight_w(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = ab_preflight_r(src_va_row0, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  if (ab_ranges_overlap_impl(dst_va_row0, d_stride, src_va_row0, s_stride, row_bytes, h)) return 1;
  const int32_t flat = allow_flatten
      ? ab_can_flatten_impl(dst_va_row0, d_stride, src_va_row0, s_stride, w, h)
      : 0;
  g_ab_last_can_flatten = flat;
  const int32_t rows = flat ? 1 : h;
  const int32_t rlen = flat ? row_bytes * h : row_bytes;
  ab_span_cache_t d_sc, s_sc;
  ab_sc_init(&d_sc, dst_va_row0, row_bytes, h, d_stride);
  ab_sc_init(&s_sc, src_va_row0, row_bytes, h, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = ab_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t i = 0; i < chunk; i += 4) {
        const uint64_t da = d + (uint64_t)i, sa = s + (uint64_t)i;
        back_store_u32(da, ab_blend_8888_px(
            back_load_u32(da), back_load_u32(sa), const_alpha, alpha_fmt, src_compression));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

static inline __attribute__((always_inline)) int32_t ab_32_scalar_impl(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt,
    int32_t allow_flatten) {
  const int32_t is_rgb888 = (r_len == 8 && g_len == 8 && b_len == 8 && r_shift == 16 && g_shift == 8 && b_shift == 0);
  const int32_t is_bgr888 = (r_len == 8 && g_len == 8 && b_len == 8 && r_shift == 0 && g_shift == 8 && b_shift == 16);
  if (!is_rgb888 && !is_bgr888) return 2;
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int64_t rb64 = (int64_t)w * 4;
  if (rb64 > (int64_t)INT32_MAX) return 2;
  const int32_t row_bytes = (int32_t)rb64;
  int32_t prc = ab_preflight_w(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = ab_preflight_r(src_va_row0, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  if (ab_ranges_overlap_impl(dst_va_row0, d_stride, src_va_row0, s_stride, row_bytes, h)) return 1;
  const int32_t flat = allow_flatten
      ? ab_can_flatten_impl(dst_va_row0, d_stride, src_va_row0, s_stride, w, h)
      : 0;
  g_ab_last_can_flatten = flat;
  const int32_t rows = flat ? 1 : h;
  const int32_t rlen = flat ? row_bytes * h : row_bytes;
  ab_span_cache_t d_sc, s_sc;
  ab_sc_init(&d_sc, dst_va_row0, row_bytes, h, d_stride);
  ab_sc_init(&s_sc, src_va_row0, row_bytes, h, s_stride);
  for (int32_t y = 0; y < rows; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    int32_t rem = rlen;
    while (rem > 0) {
      uint64_t offs[2];
      const int32_t n = ab_sc_rw(&d_sc, &s_sc, d_va, s_va, rem, offs);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      const uint64_t d = offs[0], s = offs[1];
      for (int32_t i = 0; i < chunk; i += 4) {
        const uint64_t da = d + (uint64_t)i, sa = s + (uint64_t)i;
        back_store_u32(da, ab_blend_32_px(
            back_load_u32(da), back_load_u32(sa), is_bgr888, const_alpha, alpha_fmt));
      }
      d_va += (uint64_t)(uint32_t)chunk;
      s_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t ab_8888_arm_a_scalar_row(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  return ab_8888_scalar_impl(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      const_alpha, alpha_fmt, src_compression, 0);
}

__attribute__((visibility("default")))
int32_t ab_8888_arm_b_scalar_flat(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  return ab_8888_scalar_impl(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      const_alpha, alpha_fmt, src_compression, 1);
}

__attribute__((visibility("default")))
int32_t ab_32_arm_a_scalar_row(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  return ab_32_scalar_impl(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      r_shift, g_shift, b_shift, r_len, g_len, b_len,
      const_alpha, alpha_fmt, 0);
}

__attribute__((visibility("default")))
int32_t ab_32_arm_b_scalar_flat(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  return ab_32_scalar_impl(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      r_shift, g_shift, b_shift, r_len, g_len, b_len,
      const_alpha, alpha_fmt, 1);
}

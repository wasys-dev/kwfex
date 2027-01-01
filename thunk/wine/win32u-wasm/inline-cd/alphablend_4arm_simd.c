/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * SIMD Arms C (simd_row) & D (simd_flat) — packed-channel v128 Wine 11.0
 * AlphaBlend kernels compiled with -O2 -msimd128 (zero extract_lane/replace_lane,
 * zero const_alpha == 255 shortcut, identical inner loop in C and D so row
 * coalescing is isolated cleanly!).
 */
#include <wasm_simd128.h>
#include "alphablend_4arm_common.h"

__attribute__((import_module("kwfex_backing_raw"), import_name("load_v128")))
extern v128_t back_load_v128(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_v128")))
extern void back_store_v128(uint64_t off, v128_t val);

static inline __attribute__((always_inline)) v128_t div255_round_u16x8(v128_t x) {
  const v128_t t = wasm_i16x8_add(x, wasm_i16x8_splat(127));
  return wasm_u16x8_shr(
      wasm_i16x8_add(wasm_i16x8_add(t, wasm_i16x8_splat(1)), wasm_u16x8_shr(t, 8)),
      8);
}

static inline __attribute__((always_inline)) v128_t pack_wine_or_4px(v128_t p01, v128_t p23) {
  const v128_t m_ff = wasm_i16x8_splat(0x00ff);
  const v128_t lo = wasm_u8x16_narrow_i16x8(wasm_v128_and(p01, m_ff), wasm_v128_and(p23, m_ff));
  const v128_t hi = wasm_u8x16_narrow_i16x8(wasm_u16x8_shr(p01, 8), wasm_u16x8_shr(p23, 8));
  return wasm_v128_or(lo, wasm_i32x4_shl(hi, 8));
}

static inline __attribute__((always_inline)) int32_t ab_8888_simd_impl(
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
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t vinv_ca = wasm_i16x8_splat((int16_t)(255 - const_alpha));
  const v128_t vm_a255 = wasm_i16x8_make(0, 0, 0, 255, 0, 0, 0, 255);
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
      int32_t i = 0;
      const int32_t vend = chunk & ~15;
      if (alpha_fmt & AB_AC_SRC_ALPHA) {
        /* Exact unified runtime-alpha path: NO const_alpha == 255 shortcut! */
        for (; i < vend; i += 16) {
          const v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv);
          const v128_t d23 = wasm_u16x8_extend_high_u8x16(dv);
          const v128_t s01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca));
          const v128_t s23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca));
          const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
          const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
          const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
          const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
          back_store_v128(d + (uint64_t)i, pack_wine_or_4px(r01, r23));
        }
      } else if (src_compression == AB_BI_RGB) {
        for (; i < vend; i += 16) {
          const v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca),
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), vinv_ca)));
          const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca),
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), vinv_ca)));
          back_store_v128(d + (uint64_t)i, wasm_u8x16_narrow_i16x8(r01, r23));
        }
      } else {
        for (; i < vend; i += 16) {
          const v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          const v128_t s01 = wasm_v128_or(wasm_u16x8_extend_low_u8x16(sv), vm_a255);
          const v128_t s23 = wasm_v128_or(wasm_u16x8_extend_high_u8x16(sv), vm_a255);
          const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(s01, vca),
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), vinv_ca)));
          const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(s23, vca),
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), vinv_ca)));
          back_store_v128(d + (uint64_t)i, wasm_u8x16_narrow_i16x8(r01, r23));
        }
      }
      for (; i < chunk; i += 4) {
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

static inline __attribute__((always_inline)) int32_t ab_32_simd_impl(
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
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t vca = wasm_i16x8_splat((int16_t)const_alpha);
  const v128_t vinv_ca = wasm_i16x8_splat((int16_t)(255 - const_alpha));
  const v128_t vmask_rgb = wasm_i32x4_splat(0x00ffffff);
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
      int32_t i = 0;
      const int32_t vend = chunk & ~15;
      if (alpha_fmt & AB_AC_SRC_ALPHA) {
        /* Exact unified runtime-alpha path: NO const_alpha == 255 shortcut! */
        for (; i < vend; i += 16) {
          v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          if (is_bgr888) dv = wasm_i8x16_shuffle(dv, dv, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
          const v128_t d01 = wasm_u16x8_extend_low_u8x16(dv);
          const v128_t d23 = wasm_u16x8_extend_high_u8x16(dv);
          const v128_t s01 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca));
          const v128_t s23 = div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca));
          const v128_t a01 = wasm_i8x16_shuffle(s01, s01, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
          const v128_t a23 = wasm_i8x16_shuffle(s23, s23, 6,7, 6,7, 6,7, 6,7, 14,15, 14,15, 14,15, 14,15);
          const v128_t r01 = wasm_i16x8_add(s01, div255_round_u16x8(wasm_i16x8_mul(d01, wasm_i16x8_sub(v255, a01))));
          const v128_t r23 = wasm_i16x8_add(s23, div255_round_u16x8(wasm_i16x8_mul(d23, wasm_i16x8_sub(v255, a23))));
          v128_t out = wasm_v128_and(pack_wine_or_4px(r01, r23), vmask_rgb);
          if (is_bgr888) out = wasm_i8x16_shuffle(out, out, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
          back_store_v128(d + (uint64_t)i, out);
        }
      } else {
        for (; i < vend; i += 16) {
          v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          if (is_bgr888) dv = wasm_i8x16_shuffle(dv, dv, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
          const v128_t r01 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), vca),
              wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), vinv_ca)));
          const v128_t r23 = div255_round_u16x8(wasm_i16x8_add(
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), vca),
              wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), vinv_ca)));
          v128_t out = wasm_v128_and(wasm_u8x16_narrow_i16x8(r01, r23), vmask_rgb);
          if (is_bgr888) out = wasm_i8x16_shuffle(out, out, 2,1,0,3, 6,5,4,7, 10,9,8,11, 14,13,12,15);
          back_store_v128(d + (uint64_t)i, out);
        }
      }
      for (; i < chunk; i += 4) {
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
int32_t ab_8888_arm_c_simd_row(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  return ab_8888_simd_impl(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      const_alpha, alpha_fmt, src_compression, 0);
}

__attribute__((visibility("default")))
int32_t ab_8888_arm_d_simd_flat(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  return ab_8888_simd_impl(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      const_alpha, alpha_fmt, src_compression, 1);
}

__attribute__((visibility("default")))
int32_t ab_32_arm_c_simd_row(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  return ab_32_simd_impl(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      r_shift, g_shift, b_shift, r_len, g_len, b_len,
      const_alpha, alpha_fmt, 0);
}

__attribute__((visibility("default")))
int32_t ab_32_arm_d_simd_flat(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  return ab_32_simd_impl(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      r_shift, g_shift, b_shift, r_len, g_len, b_len,
      const_alpha, alpha_fmt, 1);
}

/* Arm E (i32x4_flat): wide-lane i32x4 SIMD using exact Wine 32-bit integer arithmetic
 * (models what Clang's auto-vectorizer naturally generates on Wine primitives.c),
 * isolating u16x8 packed-channel narrowing (Arm D) vs i32x4 wide-lane (Arm E). */
static inline __attribute__((always_inline)) v128_t div255_round_i32x4(v128_t x) {
  const v128_t t = wasm_i32x4_add(x, wasm_i32x4_splat(127));
  return wasm_u32x4_shr(
      wasm_i32x4_add(wasm_i32x4_add(t, wasm_i32x4_splat(1)), wasm_u32x4_shr(t, 8)),
      8);
}

static inline __attribute__((always_inline)) int32_t ab_8888_i32x4_impl(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int64_t rb64 = (int64_t)w * 4;
  if (rb64 > (int64_t)INT32_MAX) return 2;
  const int32_t row_bytes = (int32_t)rb64;
  int32_t prc = ab_preflight_w(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = ab_preflight_r(src_va_row0, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  if (ab_ranges_overlap_impl(dst_va_row0, d_stride, src_va_row0, s_stride, row_bytes, h)) return 1;
  const int32_t flat = ab_can_flatten_impl(dst_va_row0, d_stride, src_va_row0, s_stride, w, h);
  g_ab_last_can_flatten = flat;
  const int32_t rows = flat ? 1 : h;
  const int32_t rlen = flat ? row_bytes * h : row_bytes;
  const v128_t vff = wasm_i32x4_splat(0xff);
  const v128_t v255 = wasm_i32x4_splat(255);
  const v128_t vca = wasm_i32x4_splat((int32_t)const_alpha);
  const v128_t vinv_ca = wasm_i32x4_splat((int32_t)(255 - const_alpha));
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
      int32_t i = 0;
      const int32_t vend = chunk & ~15;
      if (alpha_fmt & AB_AC_SRC_ALPHA) {
        for (; i < vend; i += 16) {
          const v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          const v128_t s0 = div255_round_i32x4(wasm_i32x4_mul(wasm_v128_and(sv, vff), vca));
          const v128_t s1 = div255_round_i32x4(wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(sv, 8), vff), vca));
          const v128_t s2 = div255_round_i32x4(wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(sv, 16), vff), vca));
          const v128_t s3 = div255_round_i32x4(wasm_i32x4_mul(wasm_u32x4_shr(sv, 24), vca));
          const v128_t ia = wasm_i32x4_sub(v255, s3);
          const v128_t r0 = wasm_i32x4_add(s0, div255_round_i32x4(wasm_i32x4_mul(wasm_v128_and(dv, vff), ia)));
          const v128_t r1 = wasm_i32x4_add(s1, div255_round_i32x4(wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(dv, 8), vff), ia)));
          const v128_t r2 = wasm_i32x4_add(s2, div255_round_i32x4(wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(dv, 16), vff), ia)));
          const v128_t r3 = wasm_i32x4_add(s3, div255_round_i32x4(wasm_i32x4_mul(wasm_u32x4_shr(dv, 24), ia)));
          const v128_t out = wasm_v128_or(
              wasm_v128_or(r0, wasm_i32x4_shl(r1, 8)),
              wasm_v128_or(wasm_i32x4_shl(r2, 16), wasm_i32x4_shl(r3, 24)));
          back_store_v128(d + (uint64_t)i, out);
        }
      } else {
        const int32_t opaque_src_a = (src_compression != AB_BI_RGB);
        for (; i < vend; i += 16) {
          const v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          const v128_t s3 = opaque_src_a ? v255 : wasm_u32x4_shr(sv, 24);
          const v128_t r0 = div255_round_i32x4(wasm_i32x4_add(
              wasm_i32x4_mul(wasm_v128_and(sv, vff), vca),
              wasm_i32x4_mul(wasm_v128_and(dv, vff), vinv_ca)));
          const v128_t r1 = div255_round_i32x4(wasm_i32x4_add(
              wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(sv, 8), vff), vca),
              wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(dv, 8), vff), vinv_ca)));
          const v128_t r2 = div255_round_i32x4(wasm_i32x4_add(
              wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(sv, 16), vff), vca),
              wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(dv, 16), vff), vinv_ca)));
          const v128_t r3 = div255_round_i32x4(wasm_i32x4_add(
              wasm_i32x4_mul(s3, vca),
              wasm_i32x4_mul(wasm_u32x4_shr(dv, 24), vinv_ca)));
          const v128_t out = wasm_v128_or(
              wasm_v128_or(r0, wasm_i32x4_shl(r1, 8)),
              wasm_v128_or(wasm_i32x4_shl(r2, 16), wasm_i32x4_shl(r3, 24)));
          back_store_v128(d + (uint64_t)i, out);
        }
      }
      for (; i < chunk; i += 4) {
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

static inline __attribute__((always_inline)) int32_t ab_32_i32x4_impl(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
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
  const int32_t flat = ab_can_flatten_impl(dst_va_row0, d_stride, src_va_row0, s_stride, w, h);
  g_ab_last_can_flatten = flat;
  const int32_t rows = flat ? 1 : h;
  const int32_t rlen = flat ? row_bytes * h : row_bytes;
  const v128_t vff = wasm_i32x4_splat(0xff);
  const v128_t v255 = wasm_i32x4_splat(255);
  const v128_t vca = wasm_i32x4_splat((int32_t)const_alpha);
  const v128_t vinv_ca = wasm_i32x4_splat((int32_t)(255 - const_alpha));
  const v128_t vmask_rgb = wasm_i32x4_splat(0x00ffffff);
  const v128_t vm_g = wasm_i32x4_splat(0x0000ff00);
  const v128_t vm_r = wasm_i32x4_splat(0x00ff0000);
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
      int32_t i = 0;
      const int32_t vend = chunk & ~15;
      if (alpha_fmt & AB_AC_SRC_ALPHA) {
        for (; i < vend; i += 16) {
          const v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          const v128_t d0 = is_bgr888 ? wasm_u32x4_shr(wasm_v128_and(dv, vm_r), 16) : wasm_v128_and(dv, vff);
          const v128_t d1 = wasm_v128_and(wasm_u32x4_shr(dv, 8), vff);
          const v128_t d2 = is_bgr888 ? wasm_v128_and(dv, vff) : wasm_u32x4_shr(wasm_v128_and(dv, vm_r), 16);
          const v128_t s0 = div255_round_i32x4(wasm_i32x4_mul(wasm_v128_and(sv, vff), vca));
          const v128_t s1 = div255_round_i32x4(wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(sv, 8), vff), vca));
          const v128_t s2 = div255_round_i32x4(wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(sv, 16), vff), vca));
          const v128_t s3 = div255_round_i32x4(wasm_i32x4_mul(wasm_u32x4_shr(sv, 24), vca));
          const v128_t ia = wasm_i32x4_sub(v255, s3);
          const v128_t r0 = wasm_i32x4_add(s0, div255_round_i32x4(wasm_i32x4_mul(d0, ia)));
          const v128_t r1 = wasm_i32x4_add(s1, div255_round_i32x4(wasm_i32x4_mul(d1, ia)));
          const v128_t r2 = wasm_i32x4_add(s2, div255_round_i32x4(wasm_i32x4_mul(d2, ia)));
          v128_t out = wasm_v128_and(
              wasm_v128_or(wasm_v128_or(r0, wasm_i32x4_shl(r1, 8)), wasm_i32x4_shl(r2, 16)),
              vmask_rgb);
          if (is_bgr888) {
            out = wasm_v128_or(
                wasm_v128_or(wasm_u32x4_shr(wasm_v128_and(out, vm_r), 16), wasm_i32x4_shl(wasm_v128_and(out, vff), 16)),
                wasm_v128_and(out, vm_g));
          }
          back_store_v128(d + (uint64_t)i, out);
        }
      } else {
        for (; i < vend; i += 16) {
          const v128_t dv = back_load_v128(d + (uint64_t)i);
          const v128_t sv = back_load_v128(s + (uint64_t)i);
          const v128_t d0 = is_bgr888 ? wasm_u32x4_shr(wasm_v128_and(dv, vm_r), 16) : wasm_v128_and(dv, vff);
          const v128_t d1 = wasm_v128_and(wasm_u32x4_shr(dv, 8), vff);
          const v128_t d2 = is_bgr888 ? wasm_v128_and(dv, vff) : wasm_u32x4_shr(wasm_v128_and(dv, vm_r), 16);
          const v128_t r0 = div255_round_i32x4(wasm_i32x4_add(
              wasm_i32x4_mul(wasm_v128_and(sv, vff), vca),
              wasm_i32x4_mul(d0, vinv_ca)));
          const v128_t r1 = div255_round_i32x4(wasm_i32x4_add(
              wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(sv, 8), vff), vca),
              wasm_i32x4_mul(d1, vinv_ca)));
          const v128_t r2 = div255_round_i32x4(wasm_i32x4_add(
              wasm_i32x4_mul(wasm_v128_and(wasm_u32x4_shr(sv, 16), vff), vca),
              wasm_i32x4_mul(d2, vinv_ca)));
          v128_t out = wasm_v128_and(
              wasm_v128_or(wasm_v128_or(r0, wasm_i32x4_shl(r1, 8)), wasm_i32x4_shl(r2, 16)),
              vmask_rgb);
          if (is_bgr888) {
            out = wasm_v128_or(
                wasm_v128_or(wasm_u32x4_shr(wasm_v128_and(out, vm_r), 16), wasm_i32x4_shl(wasm_v128_and(out, vff), 16)),
                wasm_v128_and(out, vm_g));
          }
          back_store_v128(d + (uint64_t)i, out);
        }
      }
      for (; i < chunk; i += 4) {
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
int32_t ab_8888_arm_e_i32x4_flat(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  return ab_8888_i32x4_impl(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      const_alpha, alpha_fmt, src_compression);
}

__attribute__((visibility("default")))
int32_t ab_32_arm_e_i32x4_flat(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  return ab_32_i32x4_impl(
      dst_va_row0, src_va_row0, w, h, d_stride, s_stride,
      r_shift, g_shift, b_shift, r_len, g_len, b_len,
      const_alpha, alpha_fmt);
}

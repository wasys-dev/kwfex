/* SPDX-License-Identifier: MIT
 *
 * Independent third MIT translation unit (lib_stage_kernels.a) for genuine
 * 3-library cross-TU Wasm-to-Wasm LTO fusion proof:
 *   TU 1: libportable_group_e.a (examples/portable_group_e_consumer.c, -flto)
 *   TU 2: lib_stage_kernels.a   (examples/lib_stage_kernels.c, -flto)
 *   TU 3: examples/multi_lib_pipeline.c (-flto)
 *   Linked via `wasm-ld --lto-O2`.
 *
 * Pure private-memory SIMD128 kernels (zero GuestVA knowledge):
 *   1. stage1_rgba_to_gray_priv   — BT.601 4:1 narrowing (16 px/iter)
 *   2. stage2_blur1d_u8_priv      — 3-tap [1,2,1]/4 horizontal blur w/ tile halo
 *   3. stage3_adler32_update_priv — RFC 1950 streaming Adler-32 checksum
 */
#include <stdint.h>
#ifdef __wasm_simd128__
#include <wasm_simd128.h>
#endif

static uint8_t s_avgr_u8(uint8_t a, uint8_t b) {
  return (uint8_t)(((uint32_t)a + (uint32_t)b + 1u) >> 1);
}

#ifdef __wasm_simd128__
static v128_t s_rgba8_to_y16(v128_t p0, v128_t p1,
                             v128_t wR, v128_t wG, v128_t wB, v128_t c128) {
  v128_t r8 = wasm_i8x16_shuffle(p0, p1, 0, 4, 8, 12, 16, 20, 24, 28, 0, 0, 0, 0, 0, 0, 0, 0);
  v128_t g8 = wasm_i8x16_shuffle(p0, p1, 1, 5, 9, 13, 17, 21, 25, 29, 0, 0, 0, 0, 0, 0, 0, 0);
  v128_t b8 = wasm_i8x16_shuffle(p0, p1, 2, 6, 10, 14, 18, 22, 26, 30, 0, 0, 0, 0, 0, 0, 0, 0);
  v128_t r16 = wasm_u16x8_extend_low_u8x16(r8);
  v128_t g16 = wasm_u16x8_extend_low_u8x16(g8);
  v128_t b16 = wasm_u16x8_extend_low_u8x16(b8);
  v128_t sum = wasm_i16x8_add(
    wasm_i16x8_add(wasm_i16x8_mul(r16, wR), wasm_i16x8_mul(g16, wG)),
    wasm_i16x8_add(wasm_i16x8_mul(b16, wB), c128));
  return wasm_u16x8_shr(sum, 8);
}

/* Pure register-level LTO-inlinable stage kernels (zero memory copies!). */
v128_t stage1_rgba16_to_gray_v128(v128_t p0, v128_t p1, v128_t p2, v128_t p3) {
  v128_t wR = wasm_i16x8_splat(77);
  v128_t wG = wasm_i16x8_splat(150);
  v128_t wB = wasm_i16x8_splat(29);
  v128_t c128 = wasm_i16x8_splat(128);
  return wasm_u8x16_narrow_i16x8(
    s_rgba8_to_y16(p0, p1, wR, wG, wB, c128),
    s_rgba8_to_y16(p2, p3, wR, wG, wB, c128));
}

v128_t stage2_blur1d_16_v128(v128_t v_prev, v128_t v_cur, v128_t v_next) {
  v128_t left  = wasm_i8x16_shuffle(v_prev, v_cur, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30);
  v128_t right = wasm_i8x16_shuffle(v_cur, v_next,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 16);
  return wasm_u8x16_avgr(wasm_u8x16_avgr(left, right), v_cur);
}
#endif

void stage1_rgba_to_gray_priv(uint8_t *dst, const uint8_t *src, int32_t px) {
  int32_t i = 0;
#ifdef __wasm_simd128__
  v128_t wR = wasm_i16x8_splat(77);
  v128_t wG = wasm_i16x8_splat(150);
  v128_t wB = wasm_i16x8_splat(29);
  v128_t c128 = wasm_i16x8_splat(128);
  while (i + 16 <= px) {
    const uint8_t *s = src + i * 4;
    v128_t y_lo = s_rgba8_to_y16(wasm_v128_load(s), wasm_v128_load(s + 16), wR, wG, wB, c128);
    v128_t y_hi = s_rgba8_to_y16(wasm_v128_load(s + 32), wasm_v128_load(s + 48), wR, wG, wB, c128);
    wasm_v128_store(dst + i, wasm_u8x16_narrow_i16x8(y_lo, y_hi));
    i += 16;
  }
#endif
  while (i < px) {
    const uint8_t *s = src + i * 4;
    dst[i] = (uint8_t)((77u * s[0] + 150u * s[1] + 29u * s[2] + 128u) >> 8);
    i++;
  }
}

void stage2_blur1d_u8_priv(uint8_t *dst, const uint8_t *src, int32_t len,
                           uint8_t left_halo, uint8_t right_halo) {
  if (len <= 0) return;
  int32_t i = 0;
  int32_t simd_start = len;
#ifdef __wasm_simd128__
  if (len >= 48) simd_start = 16;
#endif
  while (i < simd_start) {
    uint8_t c = src[i];
    uint8_t l = i > 0 ? src[i - 1] : left_halo;
    uint8_t r = i + 1 < len ? src[i + 1] : right_halo;
    dst[i] = s_avgr_u8(s_avgr_u8(l, r), c);
    i++;
  }
#ifdef __wasm_simd128__
  if (len >= 48) {
    v128_t v_prev = wasm_v128_load(src);
    v128_t v_cur  = wasm_v128_load(src + 16);
    while (i + 32 <= len) {
      v128_t v_next = wasm_v128_load(src + i + 16);
      v128_t left  = wasm_i8x16_shuffle(v_prev, v_cur, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30);
      v128_t right = wasm_i8x16_shuffle(v_cur, v_next,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15, 16);
      wasm_v128_store(dst + i, wasm_u8x16_avgr(wasm_u8x16_avgr(left, right), v_cur));
      v_prev = v_cur;
      v_cur = v_next;
      i += 16;
    }
    while (i < len) {
      uint8_t c = src[i];
      uint8_t l = src[i - 1];
      uint8_t r = i + 1 < len ? src[i + 1] : right_halo;
      dst[i] = s_avgr_u8(s_avgr_u8(l, r), c);
      i++;
    }
  }
#endif
}

uint32_t stage3_adler32_update_priv(uint32_t adler, const uint8_t *buf, int32_t len) {
  uint32_t s1 = adler & 0xffffu;
  uint32_t s2 = (adler >> 16) & 0xffffu;
  int32_t pos = 0;
  while (pos < len) {
    int32_t blk = len - pos;
    if (blk > 5552) blk = 5552;
    for (int32_t i = 0; i < blk; i++) {
      s1 += buf[pos + i];
      s2 += s1;
    }
    s1 %= 65521u;
    s2 %= 65521u;
    pos += blk;
  }
  return (s2 << 16) | s1;
}

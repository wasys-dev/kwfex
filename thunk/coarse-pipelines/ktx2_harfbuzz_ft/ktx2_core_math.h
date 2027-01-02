/* SPDX-License-Identifier: MIT
 *
 * Shared deterministic integer math for KTX2 (native x86-64 oracle & wasm64 mem1):
 *   - Deterministic 26.6 fixed-point -> integer pixel rounding (UB-free C/C++)
 *   - Deterministic IEEE CRC-32 (0xedb88320) for glyph bitmap verification
 *   - Exact gray & ClearType LCD RGB pixel blending (matches SIMD128 div255_round)
 */
#ifndef KWFEX_KTX2_CORE_MATH_H
#define KWFEX_KTX2_CORE_MATH_H

#include <stdint.h>
#include "ktx2_contract_v1.h"

static inline int32_t ktx2_round_26_6(int32_t v) {
  return v >= 0 ? ((v + 32) / 64) : -(((-v) + 32) / 64);
}

static inline uint32_t ktx2_crc32_bytes(const uint8_t *data, uint32_t len) {
  uint32_t crc = 0xffffffffu;
  for (uint32_t i = 0u; i < len; ++i) {
    crc ^= (uint32_t)data[i];
    for (uint32_t b = 0u; b < 8u; ++b) {
      const uint32_t mask = -(crc & 1u);
      crc = (crc >> 1u) ^ (0xedb88320u & mask);
    }
  }
  return ~crc;
}

static inline uint32_t ktx2_div255_round(uint32_t x) {
  const uint32_t t = x + 128u;
  return (t + (t >> 8u)) >> 8u;
}

static inline uint32_t ktx2_blend_px_lcd_u32(
    uint32_t dpx, uint32_t dst_fmt, uint32_t fg_r, uint32_t fg_g, uint32_t fg_b,
    uint32_t ar, uint32_t ag, uint32_t ab, uint32_t amax) {
  const uint32_t dr = (dst_fmt == KTX2_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KTX2_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t da = (dpx >> 24u) & 0xffu;
  const uint32_t or_ = ktx2_div255_round(fg_r * ar + dr * (255u - ar));
  const uint32_t og_ = ktx2_div255_round(fg_g * ag + dg * (255u - ag));
  const uint32_t ob_ = ktx2_div255_round(fg_b * ab + db * (255u - ab));
  const uint32_t oa_ = amax + ktx2_div255_round(da * (255u - amax));
  if (dst_fmt == KTX2_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
  return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
}

static inline uint32_t ktx2_blend_px_gray_u32(
    uint32_t dpx, uint32_t dst_fmt, uint32_t fg_r, uint32_t fg_g, uint32_t fg_b, uint32_t eff_a) {
  const uint32_t inv_a = 255u - eff_a;
  const uint32_t dr = (dst_fmt == KTX2_FMT_BGRA) ? ((dpx >> 16u) & 0xffu) : (dpx & 0xffu);
  const uint32_t dg = (dpx >> 8u) & 0xffu;
  const uint32_t db = (dst_fmt == KTX2_FMT_BGRA) ? (dpx & 0xffu) : ((dpx >> 16u) & 0xffu);
  const uint32_t da = (dpx >> 24u) & 0xffu;
  const uint32_t or_ = ktx2_div255_round(fg_r * eff_a + dr * inv_a);
  const uint32_t og_ = ktx2_div255_round(fg_g * eff_a + dg * inv_a);
  const uint32_t ob_ = ktx2_div255_round(fg_b * eff_a + db * inv_a);
  const uint32_t oa_ = eff_a + ktx2_div255_round(da * inv_a);
  if (dst_fmt == KTX2_FMT_BGRA) return ob_ | (og_ << 8u) | (or_ << 16u) | (oa_ << 24u);
  return or_ | (og_ << 8u) | (ob_ << 16u) | (oa_ << 24u);
}

#endif /* KWFEX_KTX2_CORE_MATH_H */

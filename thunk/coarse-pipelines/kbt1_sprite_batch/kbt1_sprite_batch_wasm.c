/* SPDX-License-Identifier: MIT
 *
 * KBT1 — Whole-Frame 2D Sprite/Tilemap Display-List Batch (wasm64 + SIMD128).
 *
 * Executes up to 256 tilemap/sprite/solid-rect commands in ONE Wasm crossing
 * directly over FastMem page-slices with:
 *   - Atomic whole-batch preflight (dst COW_RO=-5, CODE_PAGE=-6, UNMAPPED=-1,
 *     overlap=-7 -> 0 bytes mutated on dst before first pixel store!)
 *   - Wasm SIMD128 fast path for SOLID_RECT and same-format BLIT_OPAQUE
 *   - Exact integer Porter-Duff alpha-over for BLIT_ALPHA_OVER & BLIT_CONST_ALPHA
 *   - ZERO env.* / WASI imports (only the 6 kwfex_guestva_raw/backing_raw imports)
 */
#include <stddef.h>
#include <stdint.h>
#ifdef __wasm_simd128__
#include <wasm_simd128.h>
#endif

#include "coarse_fastmem_v1.h"
#include "kbt1_contract_v1.h"

/* Freestanding memcpy/memset so Clang never emits env.memcpy / env.memset. */
void *memcpy(void *dst, const void *src, size_t n) {
  volatile uint8_t *d = (volatile uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (size_t i = 0u; i < n; ++i) d[i] = s[i];
  return dst;
}
void *memset(void *dst, int c, size_t n) {
  volatile uint8_t *d = (volatile uint8_t *)dst;
  const uint8_t v = (uint8_t)c;
  for (size_t i = 0u; i < n; ++i) d[i] = v;
  return dst;
}

static struct kbt1_cmd_v1 g_cmds[KBT1_MAX_CMDS];
static uint8_t g_dst_buf[1024u * 1024u] __attribute__((aligned(16)));
static uint8_t g_src_row[KBT1_MAX_DIB_W * 4u] __attribute__((aligned(16)));
static uint8_t g_dst_row[KBT1_MAX_DIB_W * 4u] __attribute__((aligned(16)));

/* Small cached atlas slot inside private memory to avoid re-reading the same
 * tile/sprite atlas page-slices on every single tile/sprite blit! */
static uint64_t g_atlas_va = 0u;
static uint32_t g_atlas_bytes = 0u;
static uint8_t g_atlas_buf[512u * 1024u] __attribute__((aligned(16)));

static uint32_t pack_color(uint32_t argb, uint32_t fmt) {
  const uint32_t a = (argb >> 24u) & 0xffu;
  const uint32_t r = (argb >> 16u) & 0xffu;
  const uint32_t g = (argb >> 8u) & 0xffu;
  const uint32_t b = argb & 0xffu;
  if (fmt == KBT1_FMT_BGRA) return b | (g << 8u) | (r << 16u) | (a << 24u);
  return r | (g << 8u) | (b << 16u) | (a << 24u);
}

static void fill_row_u32(uint8_t *row, uint32_t count, uint32_t px) {
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  const v128_t v = wasm_i32x4_splat((int32_t)px);
  for (; i + 4u <= count; i += 4u) {
    wasm_v128_store(row + i * 4u, v);
  }
#endif
  for (; i < count; ++i) {
    row[i * 4u + 0u] = (uint8_t)(px & 0xffu);
    row[i * 4u + 1u] = (uint8_t)((px >> 8u) & 0xffu);
    row[i * 4u + 2u] = (uint8_t)((px >> 16u) & 0xffu);
    row[i * 4u + 3u] = (uint8_t)((px >> 24u) & 0xffu);
  }
}

static void copy_row_opaque(uint8_t *dst, const uint8_t *src, uint32_t count, uint32_t dst_fmt, uint32_t src_fmt) {
  if (dst_fmt == src_fmt) {
    uint32_t i = 0u;
#ifdef __wasm_simd128__
    for (; i + 4u <= count; i += 4u) {
      wasm_v128_store(dst + i * 4u, wasm_v128_load(src + i * 4u));
    }
#endif
    for (; i < count; ++i) {
      dst[i * 4u + 0u] = src[i * 4u + 0u];
      dst[i * 4u + 1u] = src[i * 4u + 1u];
      dst[i * 4u + 2u] = src[i * 4u + 2u];
      dst[i * 4u + 3u] = src[i * 4u + 3u];
    }
    return;
  }
  for (uint32_t i = 0u; i < count; ++i) {
    dst[i * 4u + 0u] = src[i * 4u + 2u];
    dst[i * 4u + 1u] = src[i * 4u + 1u];
    dst[i * 4u + 2u] = src[i * 4u + 0u];
    dst[i * 4u + 3u] = src[i * 4u + 3u];
  }
}

static void blend_row_scalar(
    uint8_t *dst, const uint8_t *src, uint32_t count,
    uint32_t dst_fmt, uint32_t src_fmt, uint32_t const_a, int use_const_a) {
  const uint32_t sr_i = (src_fmt == KBT1_FMT_BGRA) ? 2u : 0u;
  const uint32_t sb_i = (src_fmt == KBT1_FMT_BGRA) ? 0u : 2u;
  for (uint32_t i = 0u; i < count; ++i) {
    const uint8_t sa = src[i * 4u + 3u];
    const uint8_t eff_a = use_const_a
        ? (uint8_t)(((uint32_t)sa * const_a + 127u) / 255u)
        : sa;
    kwfex_cf_blend_px(dst + i * 4u, dst_fmt,
                      src[i * 4u + sr_i], src[i * 4u + 1u], src[i * 4u + sb_i], eff_a);
  }
}

static void blend_premul_row_scalar(
    uint8_t *dst, const uint8_t *src, uint32_t count,
    uint32_t dst_fmt, uint32_t src_fmt, uint32_t flags) {
  const uint32_t const_a = flags & 0xffu;
  const int const_only = (flags & KBT1_PREMUL_FLAG_CONST_ONLY) != 0u;
  const uint32_t bias = (flags & KBT1_PREMUL_FLAG_TRUNC255) ? 0u : 127u;
  const uint32_t dr_i = (dst_fmt == KBT1_FMT_BGRA) ? 2u : 0u;
  const uint32_t db_i = (dst_fmt == KBT1_FMT_BGRA) ? 0u : 2u;
  const uint32_t sr_i = (src_fmt == KBT1_FMT_BGRA) ? 2u : 0u;
  const uint32_t sb_i = (src_fmt == KBT1_FMT_BGRA) ? 0u : 2u;
  for (uint32_t i = 0u; i < count; ++i) {
    const uint8_t *sp = src + i * 4u;
    uint8_t *dp = dst + i * 4u;
    if (const_a == 0u) continue;
    const uint32_t sa = const_only ? 255u : sp[3u];
    if (!const_only && sa == 0u) continue;
    const uint32_t sa_eff = (const_a == 255u) ? sa : ((sa * const_a + bias) / 255u);
    if (sa_eff == 255u && const_a == 255u) {
      dp[dr_i] = sp[sr_i]; dp[1u] = sp[1u]; dp[db_i] = sp[sb_i]; dp[3u] = const_only ? 255u : sp[3u];
      continue;
    }
    const uint32_t inv_a = 255u - sa_eff;
    const uint32_t sr = (const_a == 255u) ? sp[sr_i] : ((sp[sr_i] * const_a + bias) / 255u);
    const uint32_t sg = (const_a == 255u) ? sp[1u]   : ((sp[1u]   * const_a + bias) / 255u);
    const uint32_t sb = (const_a == 255u) ? sp[sb_i] : ((sp[sb_i] * const_a + bias) / 255u);
    const uint32_t or_ = sr + ((uint32_t)dp[dr_i] * inv_a + bias) / 255u;
    const uint32_t og_ = sg + ((uint32_t)dp[1u]   * inv_a + bias) / 255u;
    const uint32_t ob_ = sb + ((uint32_t)dp[db_i] * inv_a + bias) / 255u;
    const uint32_t oa_ = const_only
        ? (sa_eff + ((uint32_t)dp[3u] * inv_a + bias) / 255u)
        : (sa_eff + ((uint32_t)dp[3u] * inv_a + bias) / 255u);
    dp[dr_i] = (uint8_t)(or_ > 255u ? 255u : or_);
    dp[1u]   = (uint8_t)(og_ > 255u ? 255u : og_);
    dp[db_i] = (uint8_t)(ob_ > 255u ? 255u : ob_);
    dp[3u]   = (uint8_t)(oa_ > 255u ? 255u : oa_);
  }
}

#ifdef __wasm_simd128__
/* Proven exact (x + 127) / 255 for all x in [0, 65025] in 3 SIMD ops:
 * t = x + 128 (<= 65153); (t + (t >> 8)) >> 8 (<= 65407, fits in u16!). */
static inline v128_t div255_round_u16x8(v128_t x) {
  const v128_t t = wasm_i16x8_add(x, wasm_i16x8_splat(128));
  return wasm_u16x8_shr(wasm_i16x8_add(t, wasm_u16x8_shr(t, 8)), 8);
}

/* Proven exact truncating x / 255 for all x in [0, 65025] in 3 SIMD ops:
 * (x + 1 + (x >> 8)) >> 8 (<= 65280, fits in u16!). */
static inline v128_t div255_trunc_u16x8(v128_t x) {
  const v128_t t = wasm_i16x8_add(wasm_i16x8_add(x, wasm_i16x8_splat(1)), wasm_u16x8_shr(x, 8));
  return wasm_u16x8_shr(t, 8);
}

static inline v128_t blend_pair_u16x8(
    v128_t d16, v128_t s16, v128_t v255, v128_t v_const_a, v128_t alpha_mask, int use_const_a) {
  const v128_t sa = wasm_i16x8_shuffle(s16, s16, 3, 3, 3, 3, 7, 7, 7, 7);
  const v128_t eff_a = use_const_a ? div255_round_u16x8(wasm_i16x8_mul(sa, v_const_a)) : sa;
  const v128_t inv_a = wasm_i16x8_sub(v255, eff_a);
  const v128_t d_inv = wasm_i16x8_mul(d16, inv_a);
  const v128_t rgb = div255_round_u16x8(wasm_i16x8_add(wasm_i16x8_mul(s16, eff_a), d_inv));
  const v128_t a_out = wasm_i16x8_add(eff_a, div255_round_u16x8(d_inv));
  return wasm_v128_bitselect(a_out, rgb, alpha_mask);
}

static inline v128_t blend_premul_pair_u16x8(
    v128_t d16, v128_t s16, v128_t v255, v128_t v_const_a, int use_const_a) {
  const v128_t s_eff = use_const_a ? div255_round_u16x8(wasm_i16x8_mul(s16, v_const_a)) : s16;
  const v128_t sa_eff = wasm_i16x8_shuffle(s_eff, s_eff, 3, 3, 3, 3, 7, 7, 7, 7);
  const v128_t inv_a = wasm_i16x8_sub(v255, sa_eff);
  return wasm_i16x8_add(s_eff, div255_round_u16x8(wasm_i16x8_mul(d16, inv_a)));
}
#endif

#ifdef __wasm_simd128__
static inline void blend_premul_samefmt_ca255(uint8_t *dst, const uint8_t *src, uint32_t count) {
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t a_byte_mask = wasm_i32x4_splat((int32_t)0xff000000u);
  for (uint32_t i = 0u; i + 4u <= count; i += 4u) {
    const v128_t sv = wasm_v128_load(src + i * 4u);
    const v128_t ab = wasm_v128_and(sv, a_byte_mask);
    if (!wasm_v128_any_true(ab)) continue;
    if (wasm_i32x4_all_true(wasm_i32x4_eq(ab, a_byte_mask))) {
      wasm_v128_store(dst + i * 4u, sv);
      continue;
    }
    const v128_t dv = wasm_v128_load(dst + i * 4u);
    const v128_t lo = blend_premul_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, v255, 0);
    const v128_t hi = blend_premul_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, v255, 0);
    wasm_v128_store(dst + i * 4u, wasm_u8x16_narrow_i16x8(lo, hi));
  }
}

static inline void blend_premul_samefmt_ca(uint8_t *dst, const uint8_t *src, uint32_t count, uint32_t ca) {
  const v128_t v255 = wasm_i16x8_splat(255);
  const v128_t v_ca = wasm_i16x8_splat((int16_t)ca);
  const v128_t a_byte_mask = wasm_i32x4_splat((int32_t)0xff000000u);
  for (uint32_t i = 0u; i + 4u <= count; i += 4u) {
    const v128_t sv = wasm_v128_load(src + i * 4u);
    if (!wasm_v128_any_true(wasm_v128_and(sv, a_byte_mask))) continue;
    const v128_t dv = wasm_v128_load(dst + i * 4u);
    const v128_t lo = blend_premul_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, v_ca, 1);
    const v128_t hi = blend_premul_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, v_ca, 1);
    wasm_v128_store(dst + i * 4u, wasm_u8x16_narrow_i16x8(lo, hi));
  }
}
#endif

static void blend_premul_row(
    uint8_t *dst, const uint8_t *src, uint32_t count,
    uint32_t dst_fmt, uint32_t src_fmt, uint32_t flags, int use_simd) {
  const uint32_t ca = flags & 0xffu;
  if (ca == 0u) return;
  const int const_only = (flags & KBT1_PREMUL_FLAG_CONST_ONLY) != 0u;
  const int trunc255 = (flags & KBT1_PREMUL_FLAG_TRUNC255) != 0u;
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd && !const_only && !trunc255) {
    const v128_t v255 = wasm_i16x8_splat(255);
    const v128_t v_ca = wasm_i16x8_splat((int16_t)ca);
    const v128_t a_byte_mask = wasm_i32x4_splat((int32_t)0xff000000u);
    const int use_ca = (ca != 255u);
    const uint32_t n4 = count & ~3u;
    if (dst_fmt == src_fmt) {
      if (!use_ca) blend_premul_samefmt_ca255(dst, src, n4);
      else blend_premul_samefmt_ca(dst, src, n4, ca);
      i = n4;
    } else {
      for (; i + 4u <= count; i += 4u) {
        v128_t sv = wasm_v128_load(src + i * 4u);
        const v128_t ab = wasm_v128_and(sv, a_byte_mask);
        if (!wasm_v128_any_true(ab)) continue;
        sv = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
        if (!use_ca && wasm_i32x4_all_true(wasm_i32x4_eq(ab, a_byte_mask))) {
          wasm_v128_store(dst + i * 4u, sv);
          continue;
        }
        const v128_t dv = wasm_v128_load(dst + i * 4u);
        const v128_t lo = blend_premul_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, v_ca, use_ca);
        const v128_t hi = blend_premul_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, v_ca, use_ca);
        wasm_v128_store(dst + i * 4u, wasm_u8x16_narrow_i16x8(lo, hi));
      }
    }
  } else if (use_simd && const_only && dst_fmt == src_fmt) {
    /* Fast SIMD128 path for Win32 AlphaFormat=0 (const_alpha uniformly across all pixels!) */
    const v128_t v_ca = wasm_i16x8_splat((int16_t)ca);
    const v128_t v_inv = wasm_i16x8_splat((int16_t)(255u - ca));
    const v128_t a_mask = wasm_i16x8_make(0, 0, 0, -1, 0, 0, 0, -1);
    const v128_t v_a_const = wasm_i16x8_splat((int16_t)ca);
    for (; i + 4u <= count; i += 4u) {
      const v128_t sv = wasm_v128_load(src + i * 4u);
      if (ca == 255u) {
        wasm_v128_store(dst + i * 4u, wasm_v128_or(sv, wasm_i32x4_splat((int32_t)0xff000000u)));
        continue;
      }
      const v128_t dv = wasm_v128_load(dst + i * 4u);
      const v128_t s_lo = wasm_v128_bitselect(v_a_const, wasm_u16x8_extend_low_u8x16(sv), a_mask);
      const v128_t s_hi = wasm_v128_bitselect(v_a_const, wasm_u16x8_extend_high_u8x16(sv), a_mask);
      const v128_t sc_lo = trunc255 ? div255_trunc_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), v_ca))
                                    : div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(sv), v_ca));
      const v128_t sc_hi = trunc255 ? div255_trunc_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), v_ca))
                                    : div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(sv), v_ca));
      const v128_t d_lo = trunc255 ? div255_trunc_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), v_inv))
                                   : div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_low_u8x16(dv), v_inv));
      const v128_t d_hi = trunc255 ? div255_trunc_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), v_inv))
                                   : div255_round_u16x8(wasm_i16x8_mul(wasm_u16x8_extend_high_u8x16(dv), v_inv));
      const v128_t lo = wasm_i16x8_add(wasm_v128_bitselect(s_lo, sc_lo, a_mask), d_lo);
      const v128_t hi = wasm_i16x8_add(wasm_v128_bitselect(s_hi, sc_hi, a_mask), d_hi);
      wasm_v128_store(dst + i * 4u, wasm_u8x16_narrow_i16x8(lo, hi));
    }
  }
#else
  (void)use_simd;
#endif
  if (i < count) {
    blend_premul_row_scalar(dst + i * 4u, src + i * 4u, count - i, dst_fmt, src_fmt, flags);
  }
}

static void blend_row(
    uint8_t *dst, const uint8_t *src, uint32_t count,
    uint32_t dst_fmt, uint32_t src_fmt, uint32_t const_a, int use_const_a, int use_simd) {
  uint32_t i = 0u;
#ifdef __wasm_simd128__
  if (use_simd) {
    const v128_t v255 = wasm_i16x8_splat(255);
    const v128_t v_ca = wasm_i16x8_splat((int16_t)(const_a & 0xffu));
    const v128_t a_mask = wasm_i16x8_make(0, 0, 0, -1, 0, 0, 0, -1);
    const v128_t a_byte_mask = wasm_i32x4_splat((int32_t)0xff000000u);
    const int full_op = (!use_const_a || (const_a & 0xffu) == 255u);
    if (dst_fmt == src_fmt) {
      for (; i + 4u <= count; i += 4u) {
        const v128_t sv = wasm_v128_load(src + i * 4u);
        const v128_t ab = wasm_v128_and(sv, a_byte_mask);
        if (!wasm_v128_any_true(ab)) continue;
        if (full_op && wasm_i32x4_all_true(wasm_i32x4_eq(ab, a_byte_mask))) {
          wasm_v128_store(dst + i * 4u, sv);
          continue;
        }
        const v128_t dv = wasm_v128_load(dst + i * 4u);
        const v128_t lo = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, v_ca, a_mask, use_const_a);
        const v128_t hi = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, v_ca, a_mask, use_const_a);
        wasm_v128_store(dst + i * 4u, wasm_u8x16_narrow_i16x8(lo, hi));
      }
    } else {
      for (; i + 4u <= count; i += 4u) {
        v128_t sv = wasm_v128_load(src + i * 4u);
        const v128_t ab = wasm_v128_and(sv, a_byte_mask);
        if (!wasm_v128_any_true(ab)) continue;
        sv = wasm_i8x16_shuffle(sv, sv, 2, 1, 0, 3, 6, 5, 4, 7, 10, 9, 8, 11, 14, 13, 12, 15);
        if (full_op && wasm_i32x4_all_true(wasm_i32x4_eq(ab, a_byte_mask))) {
          wasm_v128_store(dst + i * 4u, sv);
          continue;
        }
        const v128_t dv = wasm_v128_load(dst + i * 4u);
        const v128_t lo = blend_pair_u16x8(wasm_u16x8_extend_low_u8x16(dv), wasm_u16x8_extend_low_u8x16(sv), v255, v_ca, a_mask, use_const_a);
        const v128_t hi = blend_pair_u16x8(wasm_u16x8_extend_high_u8x16(dv), wasm_u16x8_extend_high_u8x16(sv), v255, v_ca, a_mask, use_const_a);
        wasm_v128_store(dst + i * 4u, wasm_u8x16_narrow_i16x8(lo, hi));
      }
    }
  }
#else
  (void)use_simd;
#endif
  if (i < count) {
    blend_row_scalar(dst + i * 4u, src + i * 4u, count - i, dst_fmt, src_fmt, const_a, use_const_a);
  }
}

static int32_t validate_cmd(const struct kbt1_cmd_v1 *c, uint64_t dst_va, uint64_t dst_bytes) {
  if (c->op < KBT1_CMD_SOLID_RECT || c->op > KBT1_CMD_BLIT_PREMUL_ALPHA) return -KWFEX_CF_ST_BAD_ARG;
  if (c->op == KBT1_CMD_SOLID_RECT || c->op == KBT1_CMD_SCROLL_SELF) return KWFEX_CF_ST_OK;
  if (c->src_fmt > KBT1_FMT_RGBA) return -KWFEX_CF_ST_BAD_ARG;
  if (c->src_atlas_w == 0u || c->src_atlas_h == 0u || c->src_stride < c->src_atlas_w * 4u) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  if (c->src_x > c->src_atlas_w || c->src_y > c->src_atlas_h ||
      c->width > c->src_atlas_w - c->src_x || c->height > c->src_atlas_h - c->src_y) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  const uint64_t atlas_bytes = (uint64_t)c->src_stride * (uint64_t)c->src_atlas_h;
  if (atlas_bytes > KBT1_MAX_SRC_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  if (kwfex_cf_ranges_overlap(c->src_va, atlas_bytes, dst_va, dst_bytes)) return -KWFEX_CF_ST_OVERLAP;
  return kwfex_cf_preflight_read_span(c->src_va, atlas_bytes);
}

static int32_t get_atlas_row(const struct kbt1_cmd_v1 *c, uint32_t sy, const uint8_t **out_ptr) {
  const uint64_t atlas_bytes = (uint64_t)c->src_stride * (uint64_t)c->src_atlas_h;
  if (atlas_bytes <= sizeof(g_atlas_buf)) {
    if (g_atlas_va != c->src_va || g_atlas_bytes != (uint32_t)atlas_bytes) {
      const int32_t rc = kwfex_cf_read_all(c->src_va, g_atlas_buf, (uint32_t)atlas_bytes);
      if (rc != 0) return rc;
      g_atlas_va = c->src_va;
      g_atlas_bytes = (uint32_t)atlas_bytes;
    }
    *out_ptr = g_atlas_buf + (uint32_t)sy * c->src_stride + c->src_x * 4u;
    return KWFEX_CF_ST_OK;
  }
  const uint64_t rva = c->src_va + (uint64_t)sy * c->src_stride + (uint64_t)c->src_x * 4u;
  const int32_t rc = kwfex_cf_read_all(rva, g_src_row, c->width * 4u);
  if (rc != 0) return rc;
  *out_ptr = g_src_row;
  return KWFEX_CF_ST_OK;
}

static int32_t exec_cmd_into_buf(
    const struct kbt1_cmd_v1 *c, uint8_t *dst_buf, uint32_t dst_w, uint32_t dst_h,
    uint32_t dst_stride, uint32_t dst_fmt,
    int32_t cx0, int32_t cy0, int32_t cx1, int32_t cy1, uint32_t *out_px, int use_simd) {
  if (c->op == KBT1_CMD_SCROLL_SELF) {
    /* Directional memmove-safe self-overlapping pan/scroll in-place on dst_buf. */
    const int32_t dx = c->dst_x - (int32_t)c->src_x;
    const int32_t dy = c->dst_y - (int32_t)c->src_y;
    int32_t x_lo = c->dst_x < cx0 ? cx0 : c->dst_x;
    int32_t y_lo = c->dst_y < cy0 ? cy0 : c->dst_y;
    int32_t x_hi = (c->dst_x + (int32_t)c->width) > cx1 ? cx1 : (c->dst_x + (int32_t)c->width);
    int32_t y_hi = (c->dst_y + (int32_t)c->height) > cy1 ? cy1 : (c->dst_y + (int32_t)c->height);
    /* Clamp source coordinates strictly inside [0, dst_w) x [0, dst_h). */
    if (x_lo - dx < 0) x_lo = dx;
    if (y_lo - dy < 0) y_lo = dy;
    if (x_hi - dx > (int32_t)dst_w) x_hi = (int32_t)dst_w + dx;
    if (y_hi - dy > (int32_t)dst_h) y_hi = (int32_t)dst_h + dy;
    if (x_lo >= x_hi || y_lo >= y_hi) return KWFEX_CF_ST_OK;
    const int32_t cw = x_hi - x_lo;
    if (dy > 0) {
      for (int32_t y = y_hi - 1; y >= y_lo; --y) {
        uint8_t *drow = dst_buf + (uint32_t)y * dst_stride;
        const uint8_t *srow = dst_buf + (uint32_t)(y - dy) * dst_stride;
        for (int32_t x = x_lo; x < x_hi; ++x) {
          const uint32_t di = (uint32_t)x * 4u, si = (uint32_t)(x - dx) * 4u;
          drow[di + 0u] = srow[si + 0u]; drow[di + 1u] = srow[si + 1u];
          drow[di + 2u] = srow[si + 2u]; drow[di + 3u] = srow[si + 3u];
        }
        *out_px += (uint32_t)cw;
      }
    } else if (dy < 0) {
      for (int32_t y = y_lo; y < y_hi; ++y) {
        uint8_t *drow = dst_buf + (uint32_t)y * dst_stride;
        const uint8_t *srow = dst_buf + (uint32_t)(y - dy) * dst_stride;
        for (int32_t x = x_lo; x < x_hi; ++x) {
          const uint32_t di = (uint32_t)x * 4u, si = (uint32_t)(x - dx) * 4u;
          drow[di + 0u] = srow[si + 0u]; drow[di + 1u] = srow[si + 1u];
          drow[di + 2u] = srow[si + 2u]; drow[di + 3u] = srow[si + 3u];
        }
        *out_px += (uint32_t)cw;
      }
    } else if (dx > 0) {
      for (int32_t y = y_lo; y < y_hi; ++y) {
        uint8_t *row = dst_buf + (uint32_t)y * dst_stride;
        for (int32_t x = x_hi - 1; x >= x_lo; --x) {
          const uint32_t di = (uint32_t)x * 4u, si = (uint32_t)(x - dx) * 4u;
          row[di + 0u] = row[si + 0u]; row[di + 1u] = row[si + 1u];
          row[di + 2u] = row[si + 2u]; row[di + 3u] = row[si + 3u];
        }
        *out_px += (uint32_t)cw;
      }
    } else if (dx < 0) {
      for (int32_t y = y_lo; y < y_hi; ++y) {
        uint8_t *row = dst_buf + (uint32_t)y * dst_stride;
        for (int32_t x = x_lo; x < x_hi; ++x) {
          const uint32_t di = (uint32_t)x * 4u, si = (uint32_t)(x - dx) * 4u;
          row[di + 0u] = row[si + 0u]; row[di + 1u] = row[si + 1u];
          row[di + 2u] = row[si + 2u]; row[di + 3u] = row[si + 3u];
        }
        *out_px += (uint32_t)cw;
      }
    }
    return KWFEX_CF_ST_OK;
  }

  int32_t x_lo = c->dst_x < cx0 ? cx0 : c->dst_x;
  int32_t y_lo = c->dst_y < cy0 ? cy0 : c->dst_y;
  int32_t x_hi = (c->dst_x + (int32_t)c->width) > cx1 ? cx1 : (c->dst_x + (int32_t)c->width);
  int32_t y_hi = (c->dst_y + (int32_t)c->height) > cy1 ? cy1 : (c->dst_y + (int32_t)c->height);
  if (x_lo >= x_hi || y_lo >= y_hi) return KWFEX_CF_ST_OK;

  const uint32_t cw = (uint32_t)(x_hi - x_lo);
  const uint32_t sx_off = (uint32_t)(x_lo - c->dst_x);
  if (c->op == KBT1_CMD_SOLID_RECT) {
    const uint32_t px = pack_color(c->color_argb, dst_fmt);
    for (int32_t dy = y_lo; dy < y_hi; ++dy) {
      fill_row_u32(dst_buf + (uint32_t)dy * dst_stride + (uint32_t)x_lo * 4u, cw, px);
      *out_px += cw;
    }
    return KWFEX_CF_ST_OK;
  }

  for (int32_t dy = y_lo; dy < y_hi; ++dy) {
    const uint32_t sy = c->src_y + (uint32_t)(dy - c->dst_y);
    const uint8_t *sptr = NULL;
    const int32_t rc = get_atlas_row(c, sy, &sptr);
    if (rc != 0) return rc;
    sptr += sx_off * 4u;
    uint8_t *dptr = dst_buf + (uint32_t)dy * dst_stride + (uint32_t)x_lo * 4u;
    if (c->op == KBT1_CMD_BLIT_OPAQUE) {
      copy_row_opaque(dptr, sptr, cw, dst_fmt, c->src_fmt);
    } else if (c->op == KBT1_CMD_BLIT_ALPHA_OVER) {
      blend_row(dptr, sptr, cw, dst_fmt, c->src_fmt, 255u, 0, use_simd);
    } else if (c->op == KBT1_CMD_BLIT_PREMUL_ALPHA) {
      blend_premul_row(dptr, sptr, cw, dst_fmt, c->src_fmt, c->flags, use_simd);
    } else {
      blend_row(dptr, sptr, cw, dst_fmt, c->src_fmt, c->flags & 0xffu, 1, use_simd);
    }
    *out_px += cw;
  }
  return KWFEX_CF_ST_OK;
}

uint32_t kbt1_ptr_size(void) { return (uint32_t)sizeof(void *); }
uint32_t kbt1_long_size(void) { return (uint32_t)sizeof(long); }
void kbt1_invalidate_atlas_cache(void) { g_atlas_va = 0u; g_atlas_bytes = 0u; }

static int32_t exec_batch_impl(uint64_t req_va, int use_simd) {
  int32_t rc = 0;
  if ((rc = kwfex_cf_preflight_read_span(req_va, sizeof(struct kbt1_batch_req_v1))) != 0) return rc;
  if ((rc = kwfex_cf_preflight_write_span(req_va + offsetof(struct kbt1_batch_req_v1, out_cmds_done), 8u)) != 0) return rc;

  struct kbt1_batch_req_v1 req;
  if ((rc = kwfex_cf_read_all(req_va, &req, (uint32_t)sizeof(req))) != 0) return rc;
  if (req.magic != KBT1_MAGIC || req.version != KBT1_VERSION) return -KWFEX_CF_ST_BAD_ARG;
  if (req.cmd_count == 0u || req.cmd_count > KBT1_MAX_CMDS) return -KWFEX_CF_ST_BAD_ARG;
  if (req.dst_fmt > KBT1_FMT_RGBA) return -KWFEX_CF_ST_BAD_ARG;
  if (req.dst_width == 0u || req.dst_width > KBT1_MAX_DIB_W ||
      req.dst_height == 0u || req.dst_height > KBT1_MAX_DIB_H ||
      req.dst_stride < req.dst_width * 4u) return -KWFEX_CF_ST_BAD_ARG;
  const uint64_t dib_bytes = (uint64_t)req.dst_stride * (uint64_t)req.dst_height;
  if (dib_bytes > sizeof(g_dst_buf)) return -KWFEX_CF_ST_OVERFLOW;
  const uint64_t cmds_bytes = (uint64_t)req.cmd_count * sizeof(struct kbt1_cmd_v1);
  if (kwfex_cf_ranges_overlap(req.cmds_va, cmds_bytes, req.dst_dib_va, dib_bytes)) return -KWFEX_CF_ST_OVERLAP;

  /* Whole-batch atomic preflight BEFORE any guest framebuffer mutation! */
  if ((rc = kwfex_cf_preflight_read_span(req.cmds_va, cmds_bytes)) != 0) return rc;
  if ((rc = kwfex_cf_preflight_read_span(req.dst_dib_va, dib_bytes)) != 0) return rc;
  if ((rc = kwfex_cf_preflight_write_span(req.dst_dib_va, dib_bytes)) != 0) return rc;
  if ((rc = kwfex_cf_read_all(req.cmds_va, g_cmds, (uint32_t)cmds_bytes)) != 0) return rc;
  for (uint32_t i = 0u; i < req.cmd_count; ++i) {
    if ((rc = validate_cmd(&g_cmds[i], req.dst_dib_va, dib_bytes)) != 0) return rc;
  }

  /* Reset atlas cache per batch so updated guest atlas bytes are always observed! */
  g_atlas_va = 0u;
  g_atlas_bytes = 0u;

  const int32_t cx0 = req.clip_x0 < 0 ? 0 : req.clip_x0;
  const int32_t cy0 = req.clip_y0 < 0 ? 0 : req.clip_y0;
  const int32_t cx1 = req.clip_x1 > (int32_t)req.dst_width ? (int32_t)req.dst_width : req.clip_x1;
  const int32_t cy1 = req.clip_y1 > (int32_t)req.dst_height ? (int32_t)req.dst_height : req.clip_y1;

  /* Skip full-FB initial read when explicitly requested OR cmd[0] overwrites entire clipped FB! */
  const struct kbt1_cmd_v1 *c0 = &g_cmds[0];
  const int c0_full_overwrite =
      (c0->op == KBT1_CMD_SOLID_RECT) &&
      (c0->dst_x <= cx0 && c0->dst_y <= cy0 &&
       c0->dst_x + (int32_t)c0->width >= cx1 &&
       c0->dst_y + (int32_t)c0->height >= cy1);
  const int skip_init_read = ((req.flags & KBT1_FLAG_SKIP_INIT_READ) != 0u) || c0_full_overwrite;
  if (!skip_init_read) {
    if ((rc = kwfex_cf_read_all(req.dst_dib_va, g_dst_buf, (uint32_t)dib_bytes)) != 0) return rc;
  }

  /* Track tight dirty row span [dirty_y0, dirty_y1) for minimal writeback! */
  int32_t dirty_y0 = cy1;
  int32_t dirty_y1 = cy0;
  uint32_t px_drawn = 0u;
  for (uint32_t i = 0u; i < req.cmd_count; ++i) {
    const struct kbt1_cmd_v1 *ci = &g_cmds[i];
    int32_t y_lo = ci->dst_y < cy0 ? cy0 : ci->dst_y;
    int32_t y_hi = (ci->dst_y + (int32_t)ci->height) > cy1 ? cy1 : (ci->dst_y + (int32_t)ci->height);
    if (y_lo < y_hi) {
      if (y_lo < dirty_y0) dirty_y0 = y_lo;
      if (y_hi > dirty_y1) dirty_y1 = y_hi;
    }
    if ((rc = exec_cmd_into_buf(ci, g_dst_buf, req.dst_width, req.dst_height,
                                req.dst_stride, req.dst_fmt,
                                cx0, cy0, cx1, cy1, &px_drawn, use_simd)) != 0) {
      return rc;
    }
  }
  if (dirty_y0 < dirty_y1) {
    const uint64_t wb_off = (uint64_t)dirty_y0 * req.dst_stride;
    const uint32_t wb_bytes = (uint32_t)(dirty_y1 - dirty_y0) * req.dst_stride;
    if ((rc = kwfex_cf_write_all(req.dst_dib_va + wb_off, g_dst_buf + wb_off, wb_bytes)) != 0) return rc;
  }

  const uint32_t out_stats[2] = { req.cmd_count, px_drawn };
  return kwfex_cf_write_all(req_va + offsetof(struct kbt1_batch_req_v1, out_cmds_done), out_stats, 8u);
}

/* COARSE-GRAINED FRAME BATCH (SIMD128 i16x8 Porter-Duff alpha-blend!). */
int32_t kbt1_exec_batch(uint64_t req_va) { return exec_batch_impl(req_va, 1); }

/* Scalar blend reference for exact SIMD128-vs-scalar A/B comparison. */
int32_t kbt1_exec_batch_scalar(uint64_t req_va) { return exec_batch_impl(req_va, 0); }

/* FINE-GRAINED BASELINE: 1 command per crossing for honest N-vs-1 A/B! */
int32_t kbt1_exec_single_cmd_fine(
    uint64_t cmd_va, uint64_t dst_dib_va,
    uint32_t dst_width, uint32_t dst_height, uint32_t dst_stride, uint32_t dst_fmt) {
  int32_t rc = 0;
  if (dst_fmt > KBT1_FMT_RGBA || dst_width == 0u || dst_width > KBT1_MAX_DIB_W ||
      dst_height == 0u || dst_height > KBT1_MAX_DIB_H || dst_stride < dst_width * 4u) {
    return -KWFEX_CF_ST_BAD_ARG;
  }
  const uint64_t dib_bytes = (uint64_t)dst_stride * (uint64_t)dst_height;
  if (dib_bytes > KBT1_MAX_DIB_BYTES) return -KWFEX_CF_ST_OVERFLOW;
  if ((rc = kwfex_cf_preflight_read_span(cmd_va, sizeof(struct kbt1_cmd_v1))) != 0) return rc;
  struct kbt1_cmd_v1 c;
  if ((rc = kwfex_cf_read_all(cmd_va, &c, (uint32_t)sizeof(c))) != 0) return rc;
  if ((rc = validate_cmd(&c, dst_dib_va, dib_bytes)) != 0) return rc;
  if ((rc = kwfex_cf_preflight_read_span(dst_dib_va, dib_bytes)) != 0) return rc;
  if ((rc = kwfex_cf_preflight_write_span(dst_dib_va, dib_bytes)) != 0) return rc;

  int32_t x_lo = c.dst_x < 0 ? 0 : c.dst_x;
  int32_t y_lo = c.dst_y < 0 ? 0 : c.dst_y;
  int32_t x_hi = (c.dst_x + (int32_t)c.width) > (int32_t)dst_width ? (int32_t)dst_width : (c.dst_x + (int32_t)c.width);
  int32_t y_hi = (c.dst_y + (int32_t)c.height) > (int32_t)dst_height ? (int32_t)dst_height : (c.dst_y + (int32_t)c.height);
  if (x_lo >= x_hi || y_lo >= y_hi) return 0;

  const uint32_t cw = (uint32_t)(x_hi - x_lo);
  const uint32_t sx_off = (uint32_t)(x_lo - c.dst_x);
  g_atlas_va = 0u;
  uint32_t px_drawn = 0u;
  for (int32_t dy = y_lo; dy < y_hi; ++dy) {
    const uint64_t rva = dst_dib_va + (uint64_t)dy * dst_stride + (uint64_t)x_lo * 4u;
    if (c.op == KBT1_CMD_SOLID_RECT) {
      fill_row_u32(g_dst_row, cw, pack_color(c.color_argb, dst_fmt));
    } else {
      const uint32_t sy = c.src_y + (uint32_t)(dy - c.dst_y);
      const uint8_t *sptr = NULL;
      if ((rc = get_atlas_row(&c, sy, &sptr)) != 0) return rc;
      sptr += sx_off * 4u;
      if (c.op == KBT1_CMD_BLIT_OPAQUE) {
        copy_row_opaque(g_dst_row, sptr, cw, dst_fmt, c.src_fmt);
      } else {
        if ((rc = kwfex_cf_read_all(rva, g_dst_row, cw * 4u)) != 0) return rc;
        if (c.op == KBT1_CMD_BLIT_ALPHA_OVER) {
          blend_row(g_dst_row, sptr, cw, dst_fmt, c.src_fmt, 255u, 0, 1);
        } else if (c.op == KBT1_CMD_BLIT_PREMUL_ALPHA) {
          blend_premul_row(g_dst_row, sptr, cw, dst_fmt, c.src_fmt, c.flags, 1);
        } else {
          blend_row(g_dst_row, sptr, cw, dst_fmt, c.src_fmt, c.flags & 0xffu, 1, 1);
        }
      }
    }
    if ((rc = kwfex_cf_write_all(rva, g_dst_row, cw * 4u)) != 0) return rc;
    px_drawn += cw;
  }
  return (int32_t)px_drawn;
}

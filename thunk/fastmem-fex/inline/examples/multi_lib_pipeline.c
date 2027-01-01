/* SPDX-License-Identifier: MIT
 *
 * Third independent MIT translation unit for cross-library direct Wasm-to-Wasm
 * LTO composition & zero-copy L1-strip fusion proof:
 *   TU 1: libportable_group_e.a (examples/portable_group_e_consumer.c, -flto)
 *   TU 2: lib_stage_kernels.a   (examples/lib_stage_kernels.c, -flto)
 *   TU 3: examples/multi_lib_pipeline.c (-flto)
 *   linked via `wasm-ld --lto-O2`.
 */
#include "../kwfex_guestva_group_e.h"

/* Imported directly from libportable_group_e.a (TU 1). */
extern int32_t portable_memset(uint64_t dst, uint32_t byte_val, int32_t len);
extern int32_t portable_memcmp(uint64_t a, uint64_t b, int32_t len, int32_t *out_cmp);
extern int32_t portable_memmove(uint64_t dst, uint64_t src, int32_t len);
extern int32_t portable_adler32(uint64_t src, int32_t len, uint32_t *out_sum);

/* Imported directly from lib_stage_kernels.a (TU 2, inlined by LTO). */
#ifdef __wasm_simd128__
extern v128_t stage1_rgba16_to_gray_v128(v128_t p0, v128_t p1, v128_t p2, v128_t p3);
extern v128_t stage2_blur1d_16_v128(v128_t v_prev, v128_t v_cur, v128_t v_next);
#endif

/* 4-stage cross-library pipeline in ONE Wasm invocation. */
int32_t pipeline_compose_and_verify(uint64_t src, uint64_t stage, uint64_t guard,
                                    int32_t len, uint32_t fill_byte,
                                    int32_t *out_cmp, uint32_t *out_sum) {
  if (out_cmp == 0 || out_sum == 0 || len < 0) return -KWFEX_GVA_ST_OVERFLOW;

  int32_t rc = portable_memmove(stage, src, len);
  if (rc != 0) return rc;

  rc = portable_memcmp(stage, src, len, out_cmp);
  if (rc != 0) return rc;

  rc = portable_adler32(stage, len, out_sum);
  if (rc != 0) return rc;

  rc = portable_memset(guard, fill_byte, len);
  if (rc != 0) return rc;

  return KWFEX_GVA_ST_OK;
}

/* TU 3 direct fill_u32 chained into TU 1 portable_adler32. */
int32_t pipeline_fill_u32_and_hash(uint64_t dst, uint32_t word, int32_t count_u32,
                                   uint32_t *out_sum) {
  if (out_sum == 0 || count_u32 < 0 || count_u32 > 0x1fffffff || (dst & 3u) != 0u) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  if (count_u32 == 0) {
    *out_sum = 1u;
    return KWFEX_GVA_ST_OK;
  }

  int32_t byte_len = count_u32 * 4;
  int32_t pf = kwfex_raw_preflight_write_span(dst, (uint64_t)(uint32_t)byte_len);
  if (pf != 0) return pf;

  int32_t rem = byte_len;
  uint64_t cur = dst, off = 0;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_write_span(cur, rem, &off);
    if (n <= 0 || (n & 3) != 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_fill_u32(off, word, n >> 2);
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return portable_adler32(dst, byte_len, out_sum);
}

/* ============================================================================
 * Zero-Copy L1-Strip-Fused 3-Library LTO Pipeline:
 *   - Uses kwfex_gva_dual_cursor_t directly on backing memory (ZERO copy_b2p,
 *     ZERO copy_p2b, ZERO 64 KiB .bss arrays!).
 *   - Reads RGBA once via direct v128.load into a tiny 258 B L1-hot stack strip,
 *     blurs via LTO-inlined stage2_blur1d_16_v128, stores final output directly
 *     to GuestVA backing memory, AND feeds Adler-32 in the SAME v128 register!
 *   - Holds 1 pending boundary pixel across 64 KiB span breaks -> 0 halo peeks,
 *     exact 4 hits on 256 KiB RGBA -> 64 KiB gray (vs 6 hits unfused!).
 * ============================================================================ */
#define ZC_STRIP_PX 256

static uint8_t zc_avgr_u8(uint32_t a, uint32_t b) {
  return (uint8_t)((a + b + 1u) >> 1);
}

static uint8_t zc_rgb_to_y(uint32_t r, uint32_t g, uint32_t b) {
  return (uint8_t)((77u * r + 150u * g + 29u * b + 128u) >> 8);
}

#ifdef __wasm_simd128__
static uint32_t zc_hsum_u32x4(v128_t v) {
  return (uint32_t)wasm_i32x4_extract_lane(v, 0) +
         (uint32_t)wasm_i32x4_extract_lane(v, 1) +
         (uint32_t)wasm_i32x4_extract_lane(v, 2) +
         (uint32_t)wasm_i32x4_extract_lane(v, 3);
}
#endif

static int32_t zc_read_u8(uint64_t va, uint32_t *out) {
  uint64_t ro = 0;
  if (kwfex_raw_page_slice_read(va, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
  *out = kwfex_back_load_u8(ro);
  return KWFEX_GVA_ST_OK;
}

int32_t pipeline_fused_gray_blur_adler32_guestva(
    uint64_t out_va, uint64_t src_rgba_va, int32_t pixel_count, uint32_t *out_adler) {
  if (out_adler == 0 || pixel_count < 0 || pixel_count > 0x1fffffff) return -KWFEX_GVA_ST_OVERFLOW;
  if (pixel_count == 0) {
    *out_adler = 1u;
    return KWFEX_GVA_ST_OK;
  }
  uint64_t dst_bytes = (uint64_t)(uint32_t)pixel_count;
  uint64_t src_bytes = dst_bytes * 4u;
  int32_t pf = kwfex_raw_preflight_write_span(out_va, dst_bytes);
  if (pf != 0) return pf;
  pf = kwfex_raw_preflight_read_span(src_rgba_va, src_bytes);
  if (pf != 0) return pf;

  kwfex_gva_dual_cursor_t dc;
  kwfex_gva_dual_cursor_init(&dc, out_va, pixel_count, src_rgba_va, pixel_count * 4);

  uint32_t s1 = 1u, s2 = 0u;
  uint8_t prev_gray = 0u;
  uint8_t pend_l = 0u, pend_c = 0u;
  uint64_t pend_dst_off = 0;
  int32_t has_pend = 0;
  int32_t pos = 0;
  _Alignas(16) uint8_t strip[ZC_STRIP_PX + 2];

#ifdef __wasm_simd128__
  v128_t w_lo = wasm_i16x8_make(16, 15, 14, 13, 12, 11, 10, 9);
  v128_t w_hi = wasm_i16x8_make( 8,  7,  6,  5,  4,  3,  2, 1);
#endif

  while (pos < pixel_count) {
    int32_t rc = kwfex_gva_dual_cursor_ensure(&dc, 1, 4);
    if (rc != 0) return rc;
    int32_t px_chunk = dc.dst_rem < (dc.src_rem >> 2) ? dc.dst_rem : (dc.src_rem >> 2);
    if (px_chunk == 0) {
      /* Split 4-byte pixel across a page boundary. */
      uint32_t r = 0, g = 0, b = 0;
      if (zc_read_u8(dc.src_va, &r) != 0 ||
          zc_read_u8(dc.src_va + 1u, &g) != 0 ||
          zc_read_u8(dc.src_va + 2u, &b) != 0) return -KWFEX_GVA_ST_UNMAPPED;
      uint8_t y = zc_rgb_to_y(r, g, b);
      if (has_pend) {
        uint8_t pb = zc_avgr_u8(zc_avgr_u8(pend_l, y), pend_c);
        kwfex_back_store_u8(pend_dst_off, pb);
        s1 += pb; s2 += s1;
        s1 %= 65521u; s2 %= 65521u;
        has_pend = 0;
      }
      if (pos + 1 == pixel_count) {
        uint8_t l = (pos == 0) ? y : prev_gray;
        uint8_t fb = zc_avgr_u8(zc_avgr_u8(l, y), y);
        uint64_t wo = 0;
        if (kwfex_raw_page_slice_write(dc.dst_va, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
        kwfex_back_store_u8(wo, fb);
        s1 += fb; s2 += s1;
        s1 %= 65521u; s2 %= 65521u;
      } else {
        uint64_t wo = 0;
        if (kwfex_raw_page_slice_write(dc.dst_va, 1, &wo) <= 0) return -KWFEX_GVA_ST_COW_RO;
        pend_l = (pos == 0) ? y : prev_gray;
        pend_c = y;
        pend_dst_off = wo;
        has_pend = 1;
      }
      prev_gray = y;
      kwfex_gva_dual_cursor_advance(&dc, 1, 4);
      dc.dst_rem = 0;
      dc.src_rem = 0;
      pos += 1;
      continue;
    }

    int32_t span_pos = 0;
    while (span_pos < px_chunk) {
      int32_t chunk = px_chunk - span_pos;
      if (chunk > ZC_STRIP_PX) chunk = ZC_STRIP_PX;
      int32_t at_span_end = (span_pos + chunk == px_chunk);
      int32_t at_total_end = (pos + chunk == pixel_count);
      int32_t need_defer = (at_span_end && !at_total_end);
      int32_t load_px = chunk + (!at_span_end ? 1 : 0);

      /* Stage 1: direct GuestVA backing RGBA -> tiny L1-hot strip[1..load_px]. */
      uint64_t s_base = dc.src_off + (uint64_t)(uint32_t)(span_pos * 4);
      int32_t i = 0;
#ifdef __wasm_simd128__
      while (i + 16 <= load_px) {
        uint64_t p = s_base + (uint64_t)(uint32_t)(i * 4);
        v128_t g16 = stage1_rgba16_to_gray_v128(
          kwfex_back_load_v128(p), kwfex_back_load_v128(p + 16u),
          kwfex_back_load_v128(p + 32u), kwfex_back_load_v128(p + 48u));
        wasm_v128_store(strip + 1 + i, g16);
        i += 16;
      }
#endif
      while (i < load_px) {
        uint64_t p = s_base + (uint64_t)(uint32_t)(i * 4);
        strip[1 + i] = zc_rgb_to_y(kwfex_back_load_u8(p), kwfex_back_load_u8(p + 1u), kwfex_back_load_u8(p + 2u));
        i++;
      }

      /* Resolve 1 deferred boundary pixel from previous span using strip[1] (0 extra hits!). */
      if (has_pend) {
        uint8_t pb = zc_avgr_u8(zc_avgr_u8(pend_l, strip[1]), pend_c);
        kwfex_back_store_u8(pend_dst_off, pb);
        s1 += pb; s2 += s1;
        has_pend = 0;
      }
      strip[0] = (pos == 0) ? strip[1] : prev_gray;
      int32_t blur_n = need_defer ? (chunk - 1) : chunk;
      if (at_total_end) strip[chunk + 1] = strip[chunk];

      /* Stage 2 + Stage 3 (register-fused!): L1 strip -> v128 blur -> direct backing store + Adler-32. */
      uint64_t d_base = dc.dst_off + (uint64_t)(uint32_t)span_pos;
      int32_t b_i = 0;
#ifdef __wasm_simd128__
      int32_t vlen = blur_n & ~15;
      if (vlen > 0) {
        v128_t v_s1_acc = wasm_i32x4_splat(0);
        v128_t v_s2_acc = wasm_i32x4_splat(0);
        v128_t v_prev_s1 = wasm_i32x4_splat(0);
        for (; b_i < vlen; b_i += 16) {
          v128_t cur = wasm_v128_load(strip + 1 + b_i);
          v128_t left = wasm_v128_load(strip + b_i);
          v128_t right = wasm_v128_load(strip + 2 + b_i);
          v128_t out = wasm_u8x16_avgr(wasm_u8x16_avgr(left, right), cur);
          kwfex_back_store_v128(d_base + (uint64_t)(uint32_t)b_i, out);
          v_prev_s1 = wasm_i32x4_add(v_prev_s1, v_s1_acc);
          v128_t p16 = wasm_u16x8_extadd_pairwise_u8x16(out);
          v_s1_acc = wasm_i32x4_add(v_s1_acc, wasm_u32x4_extadd_pairwise_u16x8(p16));
          v_s2_acc = wasm_i32x4_add(v_s2_acc, wasm_i32x4_dot_i16x8(wasm_u16x8_extend_low_u8x16(out), w_lo));
          v_s2_acc = wasm_i32x4_add(v_s2_acc, wasm_i32x4_dot_i16x8(wasm_u16x8_extend_high_u8x16(out), w_hi));
        }
        uint32_t add_s1 = zc_hsum_u32x4(v_s1_acc);
        uint32_t add_s2 = zc_hsum_u32x4(v_s2_acc) + (zc_hsum_u32x4(v_prev_s1) << 4);
        s2 += (uint32_t)vlen * s1 + add_s2;
        s1 += add_s1;
      }
#endif
      for (; b_i < blur_n; b_i++) {
        uint8_t out_b = zc_avgr_u8(zc_avgr_u8(strip[b_i], strip[b_i + 2]), strip[b_i + 1]);
        kwfex_back_store_u8(d_base + (uint64_t)(uint32_t)b_i, out_b);
        s1 += out_b; s2 += s1;
      }
      s1 %= 65521u;
      s2 %= 65521u;

      if (need_defer) {
        pend_l = (pos + chunk == 1) ? strip[1] : (chunk >= 2 ? strip[chunk - 1] : prev_gray);
        pend_c = strip[chunk];
        pend_dst_off = d_base + (uint64_t)(uint32_t)(chunk - 1);
        has_pend = 1;
      }
      prev_gray = strip[chunk];
      span_pos += chunk;
      pos += chunk;
    }
    kwfex_gva_dual_cursor_advance(&dc, px_chunk, px_chunk * 4);
  }
  *out_adler = (s2 << 16) | s1;
  return KWFEX_GVA_ST_OK;
}

// SPDX-License-Identifier: MIT
/*
 * Hand-written SIMD128 `mem1` reference kernel (benchmark bar (c) ONLY —
 * NOT used as the converged Wine implementation; implements exact Wine 11.0
 * `blend_8888` AC_SRC_ALPHA rounding + `|` carry, `copy_rect`, `solid_rects`
 * directly over `kwfex_guest_mem.memory` at `memidx=0` with 5 exact imports).
 */
#include <stdint.h>
#include <wasm_simd128.h>

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
extern int32_t host_read_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr);
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
extern int32_t host_write_span(uint64_t va, int32_t max_bytes, uint32_t out_off_ptr);
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t host_preflight_read(uint64_t va, uint64_t len);
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t host_preflight_write(uint64_t va, uint64_t len);

#define M1_IMP(nm) __attribute__((import_module("kwfex_mem1_raw"), import_name(nm)))
M1_IMP("load_u32")   extern uint32_t m1_load_u32(uint64_t off);
M1_IMP("store_u32")  extern void m1_store_u32(uint64_t off, uint32_t v);
M1_IMP("load_v128")  extern v128_t m1_load_v128(uint64_t off);
M1_IMP("store_v128") extern void m1_store_v128(uint64_t off, v128_t v);
M1_IMP("copy_g2g")   extern void m1_copy_g2g(uint64_t dst, uint64_t src, uint32_t len);
M1_IMP("fill_b")     extern void m1_fill_b(uint64_t dst, uint32_t val, uint32_t len);

static inline v128_t div255_u16x8(v128_t x) {
  v128_t t = wasm_i16x8_add(x, wasm_i16x8_splat(128));
  return wasm_u16x8_shr(wasm_i16x8_add(t, wasm_u16x8_shr(t, 8)), 8);
}

static inline uint32_t div255_s(uint32_t x) {
  uint32_t t = x + 127u;
  return ((t + 1u) + ((t + 1u) >> 8)) >> 8;
}

__attribute__((visibility("default")))
int32_t hand_solid_8888(uint64_t dst_va, int32_t w, int32_t h, int32_t stride, uint32_t color) {
  uint64_t total = (uint64_t)(uint32_t)stride * (uint32_t)h;
  int32_t st = host_preflight_write(dst_va, total);
  if (st != 0) return st;
  uint64_t off = 0u;
  int32_t got = host_write_span(dst_va, (int32_t)total, (uint32_t)(uintptr_t)&off);
  if (got < (int32_t)total) return -1;
  uint32_t cnt = (uint32_t)w * (uint32_t)h;
  if (stride == w * 4 && ((color & 0xffu) * 0x01010101u) == color) {
    m1_fill_b(off, color & 0xffu, cnt * 4u);
    return 0;
  }
  v128_t vec = wasm_i32x4_splat((int32_t)color);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t row = off + (uint64_t)y * (uint32_t)stride;
    int32_t x = 0;
    for (; x + 16 <= w; x += 16) {
      m1_store_v128(row + (uint64_t)x * 4u, vec);
      m1_store_v128(row + (uint64_t)x * 4u + 16u, vec);
      m1_store_v128(row + (uint64_t)x * 4u + 32u, vec);
      m1_store_v128(row + (uint64_t)x * 4u + 48u, vec);
    }
    for (; x + 4 <= w; x += 4) m1_store_v128(row + (uint64_t)x * 4u, vec);
    for (; x < w; ++x) m1_store_u32(row + (uint64_t)x * 4u, color);
  }
  return 0;
}

__attribute__((visibility("default")))
int32_t hand_copy_8888(uint64_t dst_va, uint64_t src_va, int32_t w, int32_t h, int32_t stride) {
  uint64_t total = (uint64_t)(uint32_t)stride * (uint32_t)h;
  int32_t st = host_preflight_write(dst_va, total);
  if (st != 0) return st;
  st = host_preflight_read(src_va, total);
  if (st != 0) return st;
  uint64_t d_off = 0u, s_off = 0u;
  int32_t gd = host_write_span(dst_va, (int32_t)total, (uint32_t)(uintptr_t)&d_off);
  int32_t gs = host_read_span(src_va, (int32_t)total, (uint32_t)(uintptr_t)&s_off);
  if (gd < (int32_t)total || gs < (int32_t)total) return -1;
  if (stride == w * 4) {
    m1_copy_g2g(d_off, s_off, (uint32_t)total);
  } else {
    uint32_t row_bytes = (uint32_t)w * 4u;
    for (int32_t y = 0; y < h; ++y) {
      m1_copy_g2g(d_off + (uint64_t)y * (uint32_t)stride,
                  s_off + (uint64_t)y * (uint32_t)stride,
                  row_bytes);
    }
  }
  return 0;
}

/* Exact Wine 11.0 AC_SRC_ALPHA=1 blend_8888 (i16x8, 4 px/iter = 2x u16x8 lanes) */
__attribute__((visibility("default")))
int32_t hand_blend_8888(uint64_t dst_va, uint64_t src_va, int32_t w, int32_t h, int32_t stride, uint32_t ca) {
  uint64_t total = (uint64_t)(uint32_t)stride * (uint32_t)h;
  int32_t st = host_preflight_write(dst_va, total);
  if (st != 0) return st;
  st = host_preflight_read(src_va, total);
  if (st != 0) return st;
  st = host_preflight_read(dst_va, total);
  if (st != 0) return st;
  uint64_t d_off = 0u, s_off = 0u;
  int32_t gd = host_write_span(dst_va, (int32_t)total, (uint32_t)(uintptr_t)&d_off);
  int32_t gs = host_read_span(src_va, (int32_t)total, (uint32_t)(uintptr_t)&s_off);
  if (gd < (int32_t)total || gs < (int32_t)total) return -1;

  const v128_t v_ca = wasm_i16x8_splat((int16_t)ca);
  const v128_t v_255 = wasm_i16x8_splat(255);
  const v128_t v_zero = wasm_i16x8_splat(0);
  const v128_t shuf_a = wasm_i8x16_make(6, 7, 6, 7, 6, 7, 6, 7, 14, 15, 14, 15, 14, 15, 14, 15);
  const v128_t v_hi_mask = wasm_i16x8_splat(0x00ff);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t dr = d_off + (uint64_t)y * (uint32_t)stride;
    uint64_t sr = s_off + (uint64_t)y * (uint32_t)stride;
    int32_t x = 0;
    for (; x + 4 <= w; x += 4) {
      uint64_t o = (uint64_t)x * 4u;
      v128_t sv = m1_load_v128(sr + o);
      v128_t dv = m1_load_v128(dr + o);
      v128_t s_lo = wasm_u16x8_extend_low_u8x16(sv);
      v128_t s_hi = wasm_u16x8_extend_high_u8x16(sv);
      v128_t d_lo = wasm_u16x8_extend_low_u8x16(dv);
      v128_t d_hi = wasm_u16x8_extend_high_u8x16(dv);

      v128_t sc_lo = div255_u16x8(wasm_i16x8_mul(s_lo, v_ca));
      v128_t sc_hi = div255_u16x8(wasm_i16x8_mul(s_hi, v_ca));
      v128_t ia_lo = wasm_i16x8_sub(v_255, wasm_i8x16_swizzle(sc_lo, shuf_a));
      v128_t ia_hi = wasm_i16x8_sub(v_255, wasm_i8x16_swizzle(sc_hi, shuf_a));
      v128_t r_lo = wasm_i16x8_add(sc_lo, div255_u16x8(wasm_i16x8_mul(d_lo, ia_lo)));
      v128_t r_hi = wasm_i16x8_add(sc_hi, div255_u16x8(wasm_i16x8_mul(d_hi, ia_hi)));
      /* Exact Wine `|` carry across adjacent byte lanes inside each pixel! */
      v128_t lo8 = wasm_u8x16_narrow_i16x8(wasm_v128_and(r_lo, v_hi_mask), wasm_v128_and(r_hi, v_hi_mask));
      v128_t hi8 = wasm_u8x16_narrow_i16x8(wasm_u16x8_shr(r_lo, 8), wasm_u16x8_shr(r_hi, 8));
      v128_t carry = wasm_i32x4_shl(hi8, 8);
      m1_store_v128(dr + o, wasm_v128_or(lo8, carry));
      (void)v_zero;
    }
    for (; x < w; ++x) {
      uint64_t o = (uint64_t)x * 4u;
      uint32_t dp = m1_load_u32(dr + o), sp = m1_load_u32(sr + o);
      uint32_t sc0 = div255_s((sp & 0xffu) * ca), sc1 = div255_s(((sp >> 8) & 0xffu) * ca);
      uint32_t sc2 = div255_s(((sp >> 16) & 0xffu) * ca), sc3 = div255_s((sp >> 24) * ca);
      uint32_t ia = 255u - sc3;
      uint32_t r0 = sc0 + div255_s((dp & 0xffu) * ia), r1 = sc1 + div255_s(((dp >> 8) & 0xffu) * ia);
      uint32_t r2 = sc2 + div255_s(((dp >> 16) & 0xffu) * ia), r3 = sc3 + div255_s((dp >> 24) * ia);
      uint32_t lo = (r0 & 0xffu) | ((r1 & 0xffu) << 8) | ((r2 & 0xffu) << 16) | ((r3 & 0xffu) << 24);
      uint32_t hi = (r0 >> 8) | ((r1 >> 8) << 8) | ((r2 >> 8) << 16) | ((r3 >> 8) << 24);
      m1_store_u32(dr + o, lo | (hi << 8));
    }
  }
  return 0;
}

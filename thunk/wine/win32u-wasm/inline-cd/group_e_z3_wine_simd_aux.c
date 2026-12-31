/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Additive -msimd128 helper linked alongside scalar group_e_z3_wine_unit.c:
 * keeps Wine blend_8888 / blend_32 100% scalar-optimal (avoiding 140
 * extract_lane/replace_lane ops!) while giving solid_32_v128 real 128-bit
 * v128.store (16 B/iter) via Z3 #115 kwfex_backing_raw.store_v128!
 */
#include <stdint.h>
#include <wasm_simd128.h>

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t gva_preflight_write_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write")))
extern int32_t gva_ps_write(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u32")))
extern void back_store_u32(uint64_t off, uint32_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_v128")))
extern void back_store_v128(uint64_t off, v128_t val);

__attribute__((import_module("kwfex_backing_raw"), import_name("fill_b")))
extern void back_fill_b(uint64_t dst_off, int32_t byte_val, int32_t len);

__attribute__((visibility("default")))
int32_t kwfex_z3e_solid_32_v128(uint64_t dst_va_row0, int32_t w, int32_t h, int32_t stride, uint32_t rop_xor) {
  if (w <= 0 || h <= 0 || (stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  for (int32_t y = 0; y < h; ++y) {
    const uint64_t va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    const int32_t rc = gva_preflight_write_span(va, (uint64_t)(uint32_t)row_bytes);
    if (rc < 0) return rc;
  }
  const uint32_t b0 = rop_xor & 0xffu;
  const int uniform_byte = (rop_xor == b0 * UINT32_C(0x01010101));
  const v128_t vec = wasm_i32x4_splat((int32_t)rop_xor);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    int32_t rem = row_bytes;
    while (rem > 0) {
      uint64_t d = 0;
      const int32_t n = gva_ps_write(d_va, rem, &d);
      if (n < 4) return 1;
      const int32_t chunk = n & ~3;
      if (uniform_byte) {
        back_fill_b(d, (int32_t)b0, chunk);
      } else {
        int32_t i = 0;
        const int32_t vend = chunk & ~15;
        for (; i < vend; i += 16) {
          back_store_v128(d + (uint64_t)i, vec);
        }
        for (; i < chunk; i += 4) {
          back_store_u32(d + (uint64_t)i, rop_xor);
        }
      }
      d_va += (uint64_t)(uint32_t)chunk;
      rem -= chunk;
    }
  }
  return 0;
}

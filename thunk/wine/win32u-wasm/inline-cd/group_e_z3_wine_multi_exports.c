/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Unified multi-op live ABI 10 wrapper linked alongside group_e_z3_wine_v128.o
 * and group_e_z3_wine_simd_aux.o to produce kwfex_wine_dib_multi_z3e_v128_up64_c2.wasm:
 *   - ONE resident Wasm module exporting ALL verified Wine 11.0 (db11d0fe) DIB hot ops
 *   - Exact C2 #118 13-import ABI (12 C2 + check_write, UP64 non-shared)
 *   - Includes memmove-safe horizontal/vertical overlapping copy_rect_32_memmove
 *     (Wasm memory.copy 0 0 is guaranteed memmove-safe inside a single backing memory!)
 */
#include <stdint.h>

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t gva_preflight_read_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t gva_preflight_write_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read")))
extern int32_t gva_ps_read(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write")))
extern int32_t gva_ps_write(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_backing_raw"), import_name("copy_b2b")))
extern void back_copy_b2b(uint64_t dst_off, uint64_t src_off, int32_t len);

extern int32_t kwfex_z3e_rop_copy_32_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride, int32_t rop2);

#define R2_XORPEN   7
#define R2_MASKPEN  9
#define R2_MERGEPEN 15

extern int32_t kwfex_z3e_rop_not_32_v128(uint64_t dst_va_row0, int32_t w, int32_t h, int32_t d_stride);

static inline int32_t multi_preflight_w(uint64_t va0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (stride == row_bytes && (int64_t)row_bytes * (int64_t)h > 0) {
    return gva_preflight_write_span(va0, (uint64_t)((int64_t)row_bytes * (int64_t)h));
  }
  for (int32_t y = 0; y < h; ++y) {
    const int32_t rc = gva_preflight_write_span(va0 + (uint64_t)((int64_t)y * (int64_t)stride), (uint64_t)(uint32_t)row_bytes);
    if (rc < 0) return rc;
  }
  return 0;
}

static inline int32_t multi_preflight_r(uint64_t va0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (stride == row_bytes && (int64_t)row_bytes * (int64_t)h > 0) {
    return gva_preflight_read_span(va0, (uint64_t)((int64_t)row_bytes * (int64_t)h));
  }
  for (int32_t y = 0; y < h; ++y) {
    const int32_t rc = gva_preflight_read_span(va0 + (uint64_t)((int64_t)y * (int64_t)stride), (uint64_t)(uint32_t)row_bytes);
    if (rc < 0) return rc;
  }
  return 0;
}

/* Convenience shortcuts for common icon/cursor mask ROP2 ops using -msimd128! */
__attribute__((visibility("default")))
int32_t kwfex_z3e_rop_xor_32(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  return kwfex_z3e_rop_copy_32_v128(dst_va_row0, src_va_row0, w, h, d_stride, s_stride, R2_XORPEN);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_rop_or_32(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  return kwfex_z3e_rop_copy_32_v128(dst_va_row0, src_va_row0, w, h, d_stride, s_stride, R2_MERGEPEN);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_rop_and_32(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  return kwfex_z3e_rop_copy_32_v128(dst_va_row0, src_va_row0, w, h, d_stride, s_stride, R2_MASKPEN);
}

__attribute__((visibility("default")))
int32_t kwfex_z3e_rop_not_32(uint64_t dst_va_row0, int32_t w, int32_t h, int32_t d_stride) {
  return kwfex_z3e_rop_not_32_v128(dst_va_row0, w, h, d_stride);
}

/* Overlap-safe (memmove) BitBlt 32bpp copy:
 *   - Phase-1 exact <0 preflight for both dst (write) & src (read)
 *   - Chooses bottom-up row order when dst_va_row0 > src_va_row0 & positive strides
 *   - Copies rows right-to-left when dst_va > src_va on the same overlapping row!
 *   - Uses Wasm memory.copy 0 0 (guaranteed memmove-safe for intra-slice overlaps!)
 */
__attribute__((visibility("default")))
int32_t kwfex_z3e_copy_rect_32_memmove(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2;
  const int32_t row_bytes = w * 4;
  int32_t prc = multi_preflight_w(dst_va_row0, row_bytes, h, d_stride);
  if (prc < 0) return prc;
  prc = multi_preflight_r(src_va_row0, row_bytes, h, s_stride);
  if (prc < 0) return prc;
  if (dst_va_row0 == src_va_row0 && d_stride == s_stride) return 0;

  const int rev_y = (d_stride > 0 && s_stride > 0 && dst_va_row0 > src_va_row0);
  for (int32_t yi = 0; yi < h; ++yi) {
    const int32_t y = rev_y ? (h - 1 - yi) : yi;
    const uint64_t d_row = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t s_row = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    if (d_row > s_row && d_row < s_row + (uint64_t)(uint32_t)row_bytes) {
      /* Right-to-left chunking for horizontal dst > src overlap across page edges! */
      int32_t rem = row_bytes;
      while (rem > 0) {
        const uint64_t d_end = d_row + (uint64_t)(uint32_t)rem;
        const uint64_t s_end = s_row + (uint64_t)(uint32_t)rem;
        const uint64_t d_page = (d_end - 1u) & ~UINT64_C(4095);
        const uint64_t s_page = (s_end - 1u) & ~UINT64_C(4095);
        int32_t chunk = rem;
        const int32_t d_in = (int32_t)(d_end - d_page);
        const int32_t s_in = (int32_t)(s_end - s_page);
        if (d_in < chunk) chunk = d_in;
        if (s_in < chunk) chunk = s_in;
        uint64_t d_off = 0, s_off = 0;
        const uint64_t d_va = d_end - (uint64_t)(uint32_t)chunk;
        const uint64_t s_va = s_end - (uint64_t)(uint32_t)chunk;
        const int32_t dn = gva_ps_write(d_va, chunk, &d_off);
        const int32_t sn = gva_ps_read(s_va, chunk, &s_off);
        if (dn < chunk || sn < chunk) return 1;
        back_copy_b2b(d_off, s_off, chunk);
        rem -= chunk;
      }
    } else {
      uint64_t d_va = d_row, s_va = s_row;
      int32_t rem = row_bytes;
      while (rem > 0) {
        uint64_t d_off = 0, s_off = 0;
        const int32_t dn = gva_ps_write(d_va, rem, &d_off);
        const int32_t sn = gva_ps_read(s_va, rem, &s_off);
        const int32_t n = dn < sn ? dn : sn;
        if (n <= 0) return 1;
        back_copy_b2b(d_off, s_off, n);
        d_va += (uint64_t)(uint32_t)n;
        s_va += (uint64_t)(uint32_t)n;
        rem -= n;
      }
    }
  }
  return 0;
}

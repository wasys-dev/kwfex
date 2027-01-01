/* SPDX-License-Identifier: MIT
 *
 * Canonical 6-import FastMem page-slice ABI for coarse-grained wasm64 pipelines.
 * Pure MIT, freestanding C11/C++20 safe, zero WASI, zero env.* imports.
 *
 * Matches kwfex_guestva_raw / kwfex_backing_raw contract (Z3 #115 / C2 ABI 10):
 *   - Fault codes: 0=OK, 1=UNMAPPED, 2=PROT, 3=OVERFLOW, 4=NOT_PACKED,
 *                  5=COW_RO, 6=CODE_PAGE, 7=OVERLAP.
 *   - Preflight functions return 0 on OK or negative -ST_* on fault.
 *   - page_slice_{read,write}_span return >0 authorized byte span on hit,
 *     or <=0 on fault/miss.
 */
#ifndef KWFEX_COARSE_FASTMEM_V1_H
#define KWFEX_COARSE_FASTMEM_V1_H

#include <stddef.h>
#include <stdint.h>

#define KWFEX_CF_ST_OK         0
#define KWFEX_CF_ST_UNMAPPED   1
#define KWFEX_CF_ST_PROT       2
#define KWFEX_CF_ST_OVERFLOW   3
#define KWFEX_CF_ST_NOT_PACKED 4
#define KWFEX_CF_ST_COW_RO     5
#define KWFEX_CF_ST_CODE_PAGE  6
#define KWFEX_CF_ST_OVERLAP    7
#define KWFEX_CF_ST_BAD_ARG    8

#ifdef __cplusplus
extern "C" {
#endif

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t kwfex_cf_preflight_read_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t kwfex_cf_preflight_write_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
extern int32_t kwfex_cf_page_slice_read_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
extern int32_t kwfex_cf_page_slice_write_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_backing_raw"), import_name("copy_b2p")))
extern void kwfex_cf_copy_b2p(void *dst_priv, uint64_t src_back_off, int32_t len);

__attribute__((import_module("kwfex_backing_raw"), import_name("copy_p2b")))
extern void kwfex_cf_copy_p2b(uint64_t dst_back_off, const void *src_priv, int32_t len);

#ifdef __cplusplus
}
#endif

static inline int32_t kwfex_cf_read_all(uint64_t va, void *dst, uint32_t len) {
  uint8_t *out = (uint8_t *)dst;
  uint32_t pos = 0u;
  uint64_t off = 0u;
  while (pos < len) {
    const uint32_t rem = len - pos;
    const int32_t req = (int32_t)(rem > 65536u ? 65536u : rem);
    const int32_t n = kwfex_cf_page_slice_read_span(va + (uint64_t)pos, req, &off);
    if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
    kwfex_cf_copy_b2p(out + pos, off, n);
    pos += (uint32_t)n;
  }
  return KWFEX_CF_ST_OK;
}

static inline int32_t kwfex_cf_write_all(uint64_t va, const void *src, uint32_t len) {
  const uint8_t *in = (const uint8_t *)src;
  uint32_t pos = 0u;
  uint64_t off = 0u;
  while (pos < len) {
    const uint32_t rem = len - pos;
    const int32_t req = (int32_t)(rem > 65536u ? 65536u : rem);
    const int32_t n = kwfex_cf_page_slice_write_span(va + (uint64_t)pos, req, &off);
    if (n <= 0) return n < 0 ? n : -KWFEX_CF_ST_UNMAPPED;
    kwfex_cf_copy_p2b(off, in + pos, n);
    pos += (uint32_t)n;
  }
  return KWFEX_CF_ST_OK;
}

/* Shared integer alpha-over compositing for pixel format:
 *   fmt == 0: BGRA (bytes [B, G, R, A])
 *   fmt == 1: RGBA (bytes [R, G, B, A])
 */
static inline void kwfex_cf_blend_px(
    uint8_t *px, uint32_t fmt, uint8_t sr, uint8_t sg, uint8_t sb, uint8_t eff_a) {
  if (eff_a == 0u) return;
  const uint32_t inv_a = 255u - (uint32_t)eff_a;
  const uint32_t r_idx = (fmt == 0u) ? 2u : 0u;
  const uint32_t b_idx = (fmt == 0u) ? 0u : 2u;
  const uint32_t dr = px[r_idx];
  const uint32_t dg = px[1u];
  const uint32_t db = px[b_idx];
  const uint32_t da = px[3u];
  px[r_idx] = (uint8_t)(((uint32_t)sr * eff_a + dr * inv_a + 127u) / 255u);
  px[1u]    = (uint8_t)(((uint32_t)sg * eff_a + dg * inv_a + 127u) / 255u);
  px[b_idx] = (uint8_t)(((uint32_t)sb * eff_a + db * inv_a + 127u) / 255u);
  px[3u]    = (uint8_t)((uint32_t)eff_a + (da * inv_a + 127u) / 255u);
}

static inline int kwfex_cf_ranges_overlap(uint64_t a, uint64_t alen, uint64_t b, uint64_t blen) {
  if (alen == 0u || blen == 0u) return 0;
  const uint64_t a_end = a + alen;
  const uint64_t b_end = b + blen;
  if (a_end < a || b_end < b) return 1;
  return (a < b_end) && (b < a_end);
}

#endif /* KWFEX_COARSE_FASTMEM_V1_H */

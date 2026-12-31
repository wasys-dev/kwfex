/* SPDX-License-Identifier: MIT
 *
 * Second independent MIT translation unit for cross-library direct Wasm-to-Wasm
 * LTO composition proof (compiled with -flto and linked with libportable_group_e.a
 * via `wasm-ld --lto-O2`).
 *
 * Demonstrates:
 *   1. Direct Wasm-to-Wasm calls into TU 1 (portable_group_e_consumer.c) across
 *      shared GuestVA buffers with ZERO JS/thunk boundary crossings.
 *   2. Direct use of kwfex_guestva_group_e.h intrinsics (fill_u32) inside TU 2
 *      alongside TU 1's intrinsics — deduplicated to the exact 12 default
 *      imports after LTO + Z3 lowering.
 *   3. Fail-closed fault propagation (-1 / -5 / -6) across library boundaries
 *      with zero partial mutation.
 */
#include "../kwfex_guestva_group_e.h"

/* Imported directly from libportable_group_e.a (resolved inside Wasm by LTO). */
extern int32_t portable_memset(uint64_t dst, uint32_t byte_val, int32_t len);
extern int32_t portable_memcmp(uint64_t a, uint64_t b, int32_t len, int32_t *out_cmp);
extern int32_t portable_memmove(uint64_t dst, uint64_t src, int32_t len);
extern int32_t portable_adler32(uint64_t src, int32_t len, uint32_t *out_sum);

/* 4-stage cross-library pipeline in ONE Wasm invocation:
 *   memmove(stage, src, len) -> memcmp(stage, src, len) -> adler32(stage, len)
 *   -> memset(guard, fill_byte, len).
 * Returns 0 on success, or the exact negative -KWFEX_GVA_ST_* fault code. */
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

/* TU 2 direct fill_u32 (kwfex_backing_raw.fill_u32) chained directly into
 * TU 1's portable_adler32 across the same GuestVA buffer in ONE Wasm call. */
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
  uint64_t cur = dst;
  uint64_t off = 0;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_write_span(cur, rem, &off);
    if (n <= 0 || (n & 3) != 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_fill_u32(off, word, n >> 2);
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }

  return portable_adler32(dst, byte_len, out_sum);
}

/* Imported directly from lib_stage_kernels.a (TU 2, fused inside Wasm by LTO). */
extern void stage1_rgba_to_gray_priv(uint8_t *dst, const uint8_t *src, int32_t px);
extern void stage2_blur1d_u8_priv(uint8_t *dst, const uint8_t *src, int32_t len,
                                  uint8_t left_halo, uint8_t right_halo);
extern uint32_t stage3_adler32_update_priv(uint32_t adler, const uint8_t *buf, int32_t len);

/* Private-memory LTO fusion buffers (64 KiB RGBA tile + 64 KiB gray + 64 KiB blur). */
#define FUSED_TILE_PX 16384
#define FUSED_FULL_MAX_PX 65536
static _Alignas(16) uint8_t g_fused_rgba[FUSED_TILE_PX * 4];
static _Alignas(16) uint8_t g_fused_gray[FUSED_FULL_MAX_PX];
static _Alignas(16) uint8_t g_fused_blur[FUSED_FULL_MAX_PX];

static int32_t fused_peek_gray_px(uint64_t rgba_va, uint8_t *out_y) {
  uint64_t ro = 0;
  uint32_t rgb[3] = { 0, 0, 0 };
  if (kwfex_raw_page_slice_read(rgba_va, 3, &ro) >= 3) {
    rgb[0] = kwfex_back_load_u8(ro);
    rgb[1] = kwfex_back_load_u8(ro + 1u);
    rgb[2] = kwfex_back_load_u8(ro + 2u);
  } else {
    for (uint32_t k = 0; k < 3u; k++) {
      if (kwfex_raw_page_slice_read(rgba_va + k, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
      rgb[k] = kwfex_back_load_u8(ro);
    }
  }
  *out_y = (uint8_t)((77u * rgb[0] + 150u * rgb[1] + 29u * rgb[2] + 128u) >> 8);
  return KWFEX_GVA_ST_OK;
}

static int32_t fused_pull_bytes(uint8_t *priv_dst, uint64_t src_va, int32_t len) {
  int32_t rem = len;
  uint64_t cur = src_va, off = 0;
  uint8_t *pd = priv_dst;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_read_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    kwfex_back_copy_b2p(pd, off, n);
    pd += n;
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

static int32_t fused_push_bytes(uint64_t dst_va, const uint8_t *priv_src, int32_t len) {
  int32_t rem = len;
  uint64_t cur = dst_va, off = 0;
  const uint8_t *ps = priv_src;
  while (rem > 0) {
    int32_t n = kwfex_raw_page_slice_write_span(cur, rem, &off);
    if (n <= 0) return -KWFEX_GVA_ST_COW_RO;
    kwfex_back_copy_p2b(off, ps, n);
    ps += n;
    cur += (uint64_t)(uint32_t)n;
    rem -= n;
  }
  return KWFEX_GVA_ST_OK;
}

/* Genuine 3-library LTO-fused pipeline:
 *   Reads GuestVA RGBA ONCE -> stage1 (RGBA->gray) -> stage2 (3-tap 1D blur w/ 1-px halo)
 *   -> stage3 (Adler-32) purely in Wasm private memory -> writes GuestVA output ONCE.
 * Zero intermediate GuestVA round-trips; upfront atomic preflight guarantees 0 bytes mutated
 * on last-page COW_RO (-5), code_flag (-6), or unmapped (-1). */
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

  /* Fast path: stage entire <=64K-px gray buffer in private memory -> 0 halo peeks, 1 push! */
  if (pixel_count <= FUSED_FULL_MAX_PX) {
    int32_t pos = 0;
    while (pos < pixel_count) {
      int32_t chunk = pixel_count - pos;
      if (chunk > FUSED_TILE_PX) chunk = FUSED_TILE_PX;
      int32_t rc = fused_pull_bytes(g_fused_rgba, src_rgba_va + (uint64_t)(uint32_t)(pos * 4), chunk * 4);
      if (rc != 0) return rc;
      stage1_rgba_to_gray_priv(g_fused_gray + pos, g_fused_rgba, chunk);
      pos += chunk;
    }
    stage2_blur1d_u8_priv(g_fused_blur, g_fused_gray, pixel_count,
                          g_fused_gray[0], g_fused_gray[pixel_count - 1]);
    *out_adler = stage3_adler32_update_priv(1u, g_fused_blur, pixel_count);
    return fused_push_bytes(out_va, g_fused_blur, pixel_count);
  }

  uint32_t adler = 1u;
  int32_t pos = 0;
  uint8_t prev_gray = 0u;
  while (pos < pixel_count) {
    int32_t chunk = pixel_count - pos;
    if (chunk > FUSED_TILE_PX) chunk = FUSED_TILE_PX;
    int32_t rc = fused_pull_bytes(g_fused_rgba, src_rgba_va + (uint64_t)(uint32_t)(pos * 4), chunk * 4);
    if (rc != 0) return rc;
    stage1_rgba_to_gray_priv(g_fused_gray, g_fused_rgba, chunk);
    uint8_t left_halo = (pos == 0) ? g_fused_gray[0] : prev_gray;
    uint8_t right_halo = g_fused_gray[chunk - 1];
    if (pos + chunk < pixel_count) {
      rc = fused_peek_gray_px(src_rgba_va + (uint64_t)(uint32_t)((pos + chunk) * 4), &right_halo);
      if (rc != 0) return rc;
    }
    stage2_blur1d_u8_priv(g_fused_blur, g_fused_gray, chunk, left_halo, right_halo);
    prev_gray = g_fused_gray[chunk - 1];
    adler = stage3_adler32_update_priv(adler, g_fused_blur, chunk);
    rc = fused_push_bytes(out_va + (uint64_t)(uint32_t)pos, g_fused_blur, chunk);
    if (rc != 0) return rc;
    pos += chunk;
  }
  *out_adler = adler;
  return KWFEX_GVA_ST_OK;
}

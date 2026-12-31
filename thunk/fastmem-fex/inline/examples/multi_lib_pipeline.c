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

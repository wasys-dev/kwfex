/* SPDX-License-Identifier: MIT
 *
 * Canonical C11 Group E GuestVA / Backing-Memory Contract Header (Z3 #115).
 * Pure MIT, zero external dependencies, freestanding-safe.
 *
 * Consumer modules compile with:
 *   clang --target=wasm32-unknown-unknown -std=c11 -ffreestanding -fno-builtin \
 *         -O2 -msimd128 -mno-atomics -Wall -Wextra -Werror ...
 * and lower via Z3 `guestva_inline_emitter.mjs --emit-page-slice`.
 *
 * All kwfex_guestva_raw.* and kwfex_backing_raw.* imports are lowered in-place
 * (zero remain in emitted Mode D modules; default 12-import ABI is untouched
 * when unused).
 */
#ifndef KWFEX_GUESTVA_GROUP_E_H
#define KWFEX_GUESTVA_GROUP_E_H

#include <stdint.h>
#ifdef __wasm_simd128__
#include <wasm_simd128.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 1. Fault status codes (kwfex_guestva_fault_code() / preflight_*_span())
 * ============================================================================ */
#define KWFEX_GVA_ST_OK        0
#define KWFEX_GVA_ST_UNMAPPED  1
#define KWFEX_GVA_ST_PROT      2
#define KWFEX_GVA_ST_OVERFLOW  3
#define KWFEX_GVA_ST_COW_RO    5
#define KWFEX_GVA_ST_CODE_PAGE 6

/* ============================================================================
 * 2. kwfex_inline_stats(idx) indices (0..6 always present; 7..9 additive)
 * ============================================================================ */
#define KWFEX_INLINE_STAT_READ_HITS        0
#define KWFEX_INLINE_STAT_WRITE_HITS       1
#define KWFEX_INLINE_STAT_SLOW_FILLS       2
#define KWFEX_INLINE_STAT_CODE_SLOW_WRITES 3
#define KWFEX_INLINE_STAT_CROSS_PAGE_OPS   4
#define KWFEX_INLINE_STAT_OVERFLOW_FAULTS  5
#define KWFEX_INLINE_STAT_MRU_HITS         6
#define KWFEX_INLINE_STAT_SAFEPOINT_YIELDS 7 /* present if --emit-safepoint or --emit-page-slice */
#define KWFEX_INLINE_STAT_PAGE_SLICE_HITS  8 /* present if --emit-page-slice */
#define KWFEX_INLINE_STAT_PAGE_SLICE_MISS  9 /* present if --emit-page-slice */

/* ============================================================================
 * 3. kwfex_inline_layout_info(idx) indices (0..6 core; 7..10 additive)
 * ============================================================================ */
#define KWFEX_INLINE_LAYOUT_PRIV_MEM_IDX   0
#define KWFEX_INLINE_LAYOUT_BACK_MEM_IDX   1
#define KWFEX_INLINE_LAYOUT_IS_MEM64       2
#define KWFEX_INLINE_LAYOUT_PAGE_SHIFT     3
#define KWFEX_INLINE_LAYOUT_DTLB_ENTRIES   4
#define KWFEX_INLINE_LAYOUT_IS_SHARED      5
#define KWFEX_INLINE_LAYOUT_HOIST_MRU      6
#define KWFEX_INLINE_LAYOUT_PAGE_SLICE     7
#define KWFEX_INLINE_LAYOUT_SAFEPOINT      8
#define KWFEX_INLINE_LAYOUT_SAFEPOINT_MODE 9  /* 0=off, 1=import, 2=inline_backing_load */
#define KWFEX_INLINE_LAYOUT_WRITE_PROBE    10 /* 1 iff --emit-write-probe-import */

/* Max pages coalesced per page_slice_*_span() call (8 * 4 KiB = 32 KiB). */
#define KWFEX_PAGE_SLICE_SPAN_MAX_PAGES 8
#define KWFEX_PAGE_SLICE_SPAN_MAX_BYTES (KWFEX_PAGE_SLICE_SPAN_MAX_PAGES * 4096)

/* ============================================================================
 * 4. kwfex_guestva_raw.* page-slice & multi-page preflight intrinsics
 *    - Return > 0 authorized byte span on hit, 0 on miss/fault/yield/overlap.
 *    - preflight_{read,write}_span return 0 on ok, negative -ST_* on fault.
 *    - Unmasked code_flag=(1<<63) is NEVER bypassed for writes.
 * ============================================================================ */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read")))
extern int32_t kwfex_raw_page_slice_read(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write")))
extern int32_t kwfex_raw_page_slice_write(uint64_t va, int32_t max_bytes, uint64_t *out_off);

/* Two read-only streams; same-physical-page aliasing IS allowed. */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read2")))
extern int32_t kwfex_raw_page_slice_read2(uint64_t src0_va, uint64_t src1_va,
                                          int32_t max_bytes, uint64_t *out_offs);

/* Multi-page physically-contiguous 2-stream read (allows aliasing; up to 8 pages). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read2_span")))
extern int32_t kwfex_raw_page_slice_read2_span(uint64_t src0_va, uint64_t src1_va,
                                               int32_t max_bytes, uint64_t *out_offs);

/* Write + read; STRICTLY rejects same-physical-page overlap (|dOff - sOff| <u n). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_rw")))
extern int32_t kwfex_raw_page_slice_rw(uint64_t dst_va, uint64_t src_va,
                                       int32_t max_bytes, uint64_t *out_offs);

/* Write + read for memmove-safe memory.copy (copy_b2b); allows same-page overlap. */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_copy_overlap")))
extern int32_t kwfex_raw_page_slice_copy_overlap(uint64_t dst_va, uint64_t src_va,
                                                 int32_t max_bytes, uint64_t *out_offs);

/* Write + 2 reads; rejects dst vs src1 and dst vs src2 overlap; allows src1 vs src2 alias. */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_rw3")))
extern int32_t kwfex_raw_page_slice_rw3(uint64_t dst_va, uint64_t src1_va, uint64_t src2_va,
                                        int32_t max_bytes, uint64_t *out_offs);

/* Multi-page physically-contiguous coalesced slices (up to 8 pages = 32 KiB/call). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
extern int32_t kwfex_raw_page_slice_read_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
extern int32_t kwfex_raw_page_slice_write_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_rw_span")))
extern int32_t kwfex_raw_page_slice_rw_span(uint64_t dst_va, uint64_t src_va,
                                            int32_t max_bytes, uint64_t *out_offs);

/* Multi-page physically-contiguous memmove-safe span (allows physical overlap; up to 8 pages). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_copy_overlap_span")))
extern int32_t kwfex_raw_page_slice_copy_overlap_span(uint64_t dst_va, uint64_t src_va,
                                                      int32_t max_bytes, uint64_t *out_offs);

/* Multi-page physically-contiguous 3-stream slice (allows src1 vs src2 alias; up to 8 pages). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_rw3_span")))
extern int32_t kwfex_raw_page_slice_rw3_span(uint64_t dst_va, uint64_t src1_va, uint64_t src2_va,
                                             int32_t max_bytes, uint64_t *out_offs);

/* Zero-dummy-store multi-page TLB preflight (0 ok, negative -KWFEX_GVA_ST_* on fault). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t kwfex_raw_preflight_read_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t kwfex_raw_preflight_write_span(uint64_t va, uint64_t len);

/* Zero-dummy-store 2D strided rectangle TLB preflight (page-deduplicated).
 * Verifies every distinct 4 KiB page touched by [dst_va + y*dst_stride, +row_bytes) (write,
 * unmasked code_flag=1<<63) and [src_va + y*src_stride, +row_bytes) (read) for y in [0, h). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_rw")))
extern int32_t kwfex_raw_preflight_rect_rw(uint64_t dst_va, int64_t dst_stride,
                                           uint64_t src_va, int64_t src_stride,
                                           int32_t row_bytes, int32_t h);

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_rect_rw(uint64_t dst_va, int64_t dst_stride,
                                                                          uint64_t src_va, int64_t src_stride,
                                                                          int32_t row_bytes, int32_t h) {
  return kwfex_raw_preflight_rect_rw(dst_va, dst_stride, src_va, src_stride, row_bytes, h);
}

/* Zero-dummy-store 1-stream read-only 2D strided rectangle TLB preflight (page-dedup). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_read")))
extern int32_t kwfex_raw_preflight_rect_read(uint64_t src_va, int64_t src_stride,
                                             int32_t row_bytes, int32_t h);

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_rect_read(uint64_t src_va, int64_t src_stride,
                                                                            int32_t row_bytes, int32_t h) {
  return kwfex_raw_preflight_rect_read(src_va, src_stride, row_bytes, h);
}

/* Zero-dummy-store 1-stream write-only 2D strided rectangle TLB preflight (page-dedup). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_write")))
extern int32_t kwfex_raw_preflight_rect_write(uint64_t dst_va, int64_t dst_stride,
                                              int32_t row_bytes, int32_t h);

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_rect_write(uint64_t dst_va, int64_t dst_stride,
                                                                             int32_t row_bytes, int32_t h) {
  return kwfex_raw_preflight_rect_write(dst_va, dst_stride, row_bytes, h);
}

/* Zero-dummy-store 3-stream (dst, src1, src2) 2D strided rectangle TLB preflight (page-dedup).
 * Separate per-stream row_bytes support asymmetric masks/YUV/audio layouts (0 skips a stream). */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_rw3")))
extern int32_t kwfex_raw_preflight_rect_rw3(uint64_t dst_va, int64_t dst_stride,
                                            uint64_t src1_va, int64_t src1_stride,
                                            uint64_t src2_va, int64_t src2_stride,
                                            int32_t row_bytes_dst, int32_t row_bytes_src1,
                                            int32_t row_bytes_src2, int32_t h);

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_rect_rw3(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src1_va, int64_t src1_stride,
    uint64_t src2_va, int64_t src2_stride,
    int32_t row_bytes_dst, int32_t row_bytes_src1,
    int32_t row_bytes_src2, int32_t h) {
  return kwfex_raw_preflight_rect_rw3(dst_va, dst_stride, src1_va, src1_stride,
                                      src2_va, src2_stride,
                                      row_bytes_dst, row_bytes_src1, row_bytes_src2, h);
}

/* ============================================================================
 * 5. All 19 kwfex_backing_raw.* in-place lowered backing-memory intrinsics
 *    - Require --emit-page-slice and a validated page_slice_* span.
 *    - Scalar & v128 ops emit align=0 (safe for alignments 1..16 on UP64/UP32).
 *    - copy_b2b lowers to Wasm memory.copy (exact memmove semantics).
 *    - fill_u32 fast-paths uniform-byte fills to memory.fill, else 4x v128.store.
 * ============================================================================ */
__attribute__((import_module("kwfex_backing_raw"), import_name("load_u8")))
extern uint32_t kwfex_back_load_u8(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_u16")))
extern uint32_t kwfex_back_load_u16(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_u32")))
extern uint32_t kwfex_back_load_u32(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_u64")))
extern uint64_t kwfex_back_load_u64(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_f32")))
extern float kwfex_back_load_f32(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_f64")))
extern double kwfex_back_load_f64(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("store_u8")))
extern void kwfex_back_store_u8(uint64_t off, uint32_t val);
__attribute__((import_module("kwfex_backing_raw"), import_name("store_u16")))
extern void kwfex_back_store_u16(uint64_t off, uint32_t val);
__attribute__((import_module("kwfex_backing_raw"), import_name("store_u32")))
extern void kwfex_back_store_u32(uint64_t off, uint32_t val);
__attribute__((import_module("kwfex_backing_raw"), import_name("store_u64")))
extern void kwfex_back_store_u64(uint64_t off, uint64_t val);
__attribute__((import_module("kwfex_backing_raw"), import_name("store_f32")))
extern void kwfex_back_store_f32(uint64_t off, float val);
__attribute__((import_module("kwfex_backing_raw"), import_name("store_f64")))
extern void kwfex_back_store_f64(uint64_t off, double val);

#ifdef __wasm_simd128__
__attribute__((import_module("kwfex_backing_raw"), import_name("load_v128")))
extern v128_t kwfex_back_load_v128(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("store_v128")))
extern void kwfex_back_store_v128(uint64_t off, v128_t val);
#endif

__attribute__((import_module("kwfex_backing_raw"), import_name("copy_b2b")))
extern void kwfex_back_copy_b2b(uint64_t dst_off, uint64_t src_off, int32_t len);
__attribute__((import_module("kwfex_backing_raw"), import_name("copy_b2p")))
extern void kwfex_back_copy_b2p(void *priv_dst, uint64_t back_src, int32_t len);
__attribute__((import_module("kwfex_backing_raw"), import_name("copy_p2b")))
extern void kwfex_back_copy_p2b(uint64_t back_dst, const void *priv_src, int32_t len);
__attribute__((import_module("kwfex_backing_raw"), import_name("fill_b")))
extern void kwfex_back_fill_b(uint64_t dst_off, int32_t byte_val, int32_t len);
__attribute__((import_module("kwfex_backing_raw"), import_name("fill_u32")))
extern void kwfex_back_fill_u32(uint64_t dst_off, uint32_t val, int32_t count_u32);

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_GUESTVA_GROUP_E_H */

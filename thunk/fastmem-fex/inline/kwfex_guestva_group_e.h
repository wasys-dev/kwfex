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
#define KWFEX_GVA_ST_OK         0
#define KWFEX_GVA_ST_UNMAPPED   1
#define KWFEX_GVA_ST_PROT       2
#define KWFEX_GVA_ST_OVERFLOW   3
#define KWFEX_GVA_ST_NOT_PACKED 4
#define KWFEX_GVA_ST_COW_RO     5
#define KWFEX_GVA_ST_CODE_PAGE  6
#define KWFEX_GVA_ST_OVERLAP    7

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

/* Generic validated span disjointness check (zero dummy stores, zero extra imports).
 * flags: bit 0 = a_is_write, bit 1 = b_is_write.
 *   - flags == 0 (RR): validates both spans for read; aliasing IS allowed.
 *   - flags != 0 (RW/WR/WW): validates both spans (unmasked code_flag=1<<63 on writes)
 *     and rejects ANY physical backing-offset overlap (incl. cross-VA PFN alias) with
 *     -KWFEX_GVA_ST_OVERLAP (-7) without latching faultGlobalIdx. */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_span_disjoint")))
extern int32_t kwfex_raw_preflight_span_disjoint(
    uint64_t a_va, uint64_t a_len, uint64_t b_va, uint64_t b_len, int32_t flags);

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_span_disjoint(
    uint64_t a_va, uint64_t a_len, uint64_t b_va, uint64_t b_len, int32_t flags) {
  return kwfex_raw_preflight_span_disjoint(a_va, a_len, b_va, b_len, flags);
}

/* Generic validated 2D row-coalescing & strict disjointness validator.
 * Returns 0 ONLY when row_bytes > 0 && h > 0 (or 0 for empty), dst_stride == row_bytes,
 * src_stride == row_bytes, zero u64 overflow, all dst/src pages TLB-authorized (unmasked
 * code_flag=1<<63 on dst), AND zero physical backing-offset overlap across all pages.
 * Rejects negative/padded/non-packed strides with -KWFEX_GVA_ST_NOT_PACKED (-4) and
 * overlap/alias with -KWFEX_GVA_ST_OVERLAP (-7) without latching faultGlobalIdx. */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_coalesce_rw")))
extern int32_t kwfex_raw_preflight_rect_coalesce_rw(
    uint64_t dst_va, int64_t dst_stride, uint64_t src_va, int64_t src_stride,
    int32_t row_bytes, int32_t h);

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_rect_coalesce_rw(
    uint64_t dst_va, int64_t dst_stride, uint64_t src_va, int64_t src_stride,
    int32_t row_bytes, int32_t h) {
  return kwfex_raw_preflight_rect_coalesce_rw(dst_va, dst_stride, src_va, src_stride, row_bytes, h);
}

/* Generic 3-stream validated span disjointness check (zero extra imports, zero dummy stores).
 * Allows src vs aux read-read aliasing (same VA or shared PFN); strictly rejects dst overlapping
 * either src or aux (same VA or cross-VA shared PFN -> -KWFEX_GVA_ST_OVERLAP, no fault latch).
 * Safely skips aux when aux_len == 0. Unmasked code_flag=1<<63 enforced on dst. */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_span_disjoint_rw3")))
extern int32_t kwfex_raw_preflight_span_disjoint_rw3(
    uint64_t dst_va, uint64_t dst_len,
    uint64_t src_va, uint64_t src_len,
    uint64_t aux_va, uint64_t aux_len);

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_span_disjoint_rw3(
    uint64_t dst_va, uint64_t dst_len,
    uint64_t src_va, uint64_t src_len,
    uint64_t aux_va, uint64_t aux_len) {
  return kwfex_raw_preflight_span_disjoint_rw3(dst_va, dst_len, src_va, src_len, aux_va, aux_len);
}

/* Generic single-stream packed write-only 2D coalescing validator (for solid/patblt fills).
 * Returns 0 ONLY when empty (row_bytes==0||h==0) or dst_stride == row_bytes > 0, no u64 wrap,
 * and every dst page is write-authorized (unmasked code_flag=1<<63). Rejects negative/padded
 * stride with -KWFEX_GVA_ST_NOT_PACKED (-4) without latching faultGlobalIdx. */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_coalesce_write")))
extern int32_t kwfex_raw_preflight_rect_coalesce_write(
    uint64_t dst_va, int64_t dst_stride, int32_t row_bytes, int32_t h);

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_rect_coalesce_write(
    uint64_t dst_va, int64_t dst_stride, int32_t row_bytes, int32_t h) {
  return kwfex_raw_preflight_rect_coalesce_write(dst_va, dst_stride, row_bytes, h);
}

/* Generic 3-stream packed 2D coalescing & disjointness validator (dst + src + aux).
 * Allows src vs aux read-read aliasing (same VA or shared PFN); rejects dst vs src / dst vs aux
 * overlap/alias with -KWFEX_GVA_ST_OVERLAP (-7, no latch) and non-packed/negative/padded stride
 * with -KWFEX_GVA_ST_NOT_PACKED (-4, no latch). Uses O(P) bounding-box fast-accept. */
__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_rect_coalesce_rw3")))
extern int32_t kwfex_raw_preflight_rect_coalesce_rw3(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src_va, int64_t src_stride,
    uint64_t aux_va, int64_t aux_stride,
    int32_t row_bytes, int32_t h);

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_rect_coalesce_rw3(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src_va, int64_t src_stride,
    uint64_t aux_va, int64_t aux_stride,
    int32_t row_bytes, int32_t h) {
  return kwfex_raw_preflight_rect_coalesce_rw3(dst_va, dst_stride, src_va, src_stride,
                                               aux_va, aux_stride, row_bytes, h);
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
__attribute__((import_module("kwfex_backing_raw"), import_name("load_v64")))
extern v128_t kwfex_back_load_v64(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("store_v64")))
extern void kwfex_back_store_v64(uint64_t off, v128_t val);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_v32")))
extern v128_t kwfex_back_load_v32(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("store_v32")))
extern void kwfex_back_store_v32(uint64_t off, v128_t val);
__attribute__((import_module("kwfex_backing_raw"), import_name("store_v16")))
extern void kwfex_back_store_v16(uint64_t off, v128_t val);
__attribute__((import_module("kwfex_backing_raw"), import_name("store_v8")))
extern void kwfex_back_store_v8(uint64_t off, v128_t val);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_v8x8_u")))
extern v128_t kwfex_back_load_v8x8_u(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_v16x4_u")))
extern v128_t kwfex_back_load_v16x4_u(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_v32x2_u")))
extern v128_t kwfex_back_load_v32x2_u(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_v8x8_s")))
extern v128_t kwfex_back_load_v8x8_s(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_v16x4_s")))
extern v128_t kwfex_back_load_v16x4_s(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_v32x2_s")))
extern v128_t kwfex_back_load_v32x2_s(uint64_t off);
__attribute__((import_module("kwfex_backing_raw"), import_name("load_v32_splat")))
extern v128_t kwfex_back_load_v32_splat(uint64_t off);
#endif

__attribute__((import_module("kwfex_backing_raw"), import_name("copy")))
extern void kwfex_back_copy(uint64_t dst_off, uint64_t src_off, int32_t len);
__attribute__((import_module("kwfex_backing_raw"), import_name("fill")))
extern void kwfex_back_fill(uint64_t dst_off, int32_t byte_val, int32_t len);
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

/* ============================================================================
 * 6. Independent Dual-Cursor Helper for Asymmetric-Stride Kernels
 *    Eliminates Zeno (3/4)^k / (1/2)^k span decay caused by coupled
 *    page_slice_rw_span when dst and src advance at different byte ratios
 *    (e.g., 4:1 RGBA->gray, 1:2 PCM i16->f32 / hex_encode, 3:4 base64_encode).
 *    - Independent write_span (dst) & read_span (src) up to 64 KiB (16 pages).
 *    - Overflow-safe exact physical-offset overlap rejection (-3, -KWFEX_GVA_ST_OVERFLOW).
 *    - Preserves exact default 12-import ABI, unmasked code_flag (-6), COW_RO (-5),
 *      and dummy_writes=0 (pair with preflight_{read,write}_span before loop).
 * ============================================================================ */
#define KWFEX_GVA_DUAL_CURSOR_MAX_SPAN 65536

typedef struct kwfex_gva_dual_cursor {
  uint64_t dst_va;
  uint64_t src_va;
  uint64_t dst_off;
  uint64_t src_off;
  int32_t  dst_total_rem;
  int32_t  src_total_rem;
  int32_t  dst_rem;
  int32_t  src_rem;
  int32_t  max_span_bytes;
  int32_t  overlap_checked;
} kwfex_gva_dual_cursor_t;

__attribute__((unused)) static inline int32_t kwfex_gva_dual_cursor_ranges_overlap(
    uint64_t a_off, int32_t a_len, uint64_t b_off, int32_t b_len) {
  if (a_len <= 0 || b_len <= 0) return 0;
  uint64_t al = (uint64_t)(uint32_t)a_len;
  uint64_t bl = (uint64_t)(uint32_t)b_len;
  return a_off < b_off ? ((b_off - a_off) < al) : ((a_off - b_off) < bl);
}

__attribute__((unused)) static inline void kwfex_gva_dual_cursor_init(
    kwfex_gva_dual_cursor_t *c,
    uint64_t dst_va, int32_t dst_bytes,
    uint64_t src_va, int32_t src_bytes) {
  c->dst_va = dst_va;
  c->src_va = src_va;
  c->dst_off = 0;
  c->src_off = 0;
  c->dst_total_rem = dst_bytes;
  c->src_total_rem = src_bytes;
  c->dst_rem = 0;
  c->src_rem = 0;
  c->max_span_bytes = KWFEX_GVA_DUAL_CURSOR_MAX_SPAN;
  c->overlap_checked = 0;
}

__attribute__((unused)) static inline int32_t kwfex_gva_dual_cursor_ensure(
    kwfex_gva_dual_cursor_t *c, int32_t min_dst, int32_t min_src) {
  if (!c->overlap_checked) {
    int32_t probe = c->dst_total_rem < c->src_total_rem ? c->dst_total_rem : c->src_total_rem;
    if (probe > c->max_span_bytes) probe = c->max_span_bytes;
    if (probe > 0) {
      uint64_t offs[2] = { 0, 0 };
      int32_t n0 = kwfex_raw_page_slice_rw_span(c->dst_va, c->src_va, probe, offs);
      if (n0 <= 0) return -KWFEX_GVA_ST_OVERFLOW;
      c->dst_off = offs[0];
      c->src_off = offs[1];
      c->dst_rem = n0 < c->dst_total_rem ? n0 : c->dst_total_rem;
      c->src_rem = n0 < c->src_total_rem ? n0 : c->src_total_rem;
    }
    c->overlap_checked = 1;
  }
  if (c->dst_rem < min_dst && c->dst_total_rem > 0) {
    int32_t ask = c->dst_total_rem < c->max_span_bytes ? c->dst_total_rem : c->max_span_bytes;
    int32_t nd = kwfex_raw_page_slice_write_span(c->dst_va, ask, &c->dst_off);
    if (nd <= 0) return -KWFEX_GVA_ST_OVERFLOW;
    c->dst_rem = nd;
  }
  if (c->src_rem < min_src && c->src_total_rem > 0) {
    int32_t ask = c->src_total_rem < c->max_span_bytes ? c->src_total_rem : c->max_span_bytes;
    int32_t ns = kwfex_raw_page_slice_read_span(c->src_va, ask, &c->src_off);
    if (ns <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    c->src_rem = ns;
  }
  if (kwfex_gva_dual_cursor_ranges_overlap(c->dst_off, c->dst_rem, c->src_off, c->src_rem)) {
    return -KWFEX_GVA_ST_OVERFLOW;
  }
  return KWFEX_GVA_ST_OK;
}

__attribute__((unused)) static inline void kwfex_gva_dual_cursor_advance(
    kwfex_gva_dual_cursor_t *c, int32_t dst_bytes, int32_t src_bytes) {
  c->dst_va += (uint64_t)(uint32_t)dst_bytes;
  c->src_va += (uint64_t)(uint32_t)src_bytes;
  c->dst_off += (uint64_t)(uint32_t)dst_bytes;
  c->src_off += (uint64_t)(uint32_t)src_bytes;
  c->dst_total_rem -= dst_bytes;
  c->src_total_rem -= src_bytes;
  c->dst_rem -= dst_bytes;
  c->src_rem -= src_bytes;
}

/* ============================================================================
 * 7. Wasm-Internal Multi-Rect Clip List Preflight (Win32 / Wine / GDI)
 *    Validates all N clip rects {left, top, right, bottom} (16 B each in
 *    GuestVA) inside Wasm in ONE call (zero JS clip loop, dummy_writes=0,
 *    exact 12 default imports preserved). Skips empty rects (r<=l || b<=t).
 * ============================================================================ */
typedef struct kwfex_gva_clip_rect {
  int32_t left;
  int32_t top;
  int32_t right;
  int32_t bottom;
} kwfex_gva_clip_rect_t;

__attribute__((unused)) static inline int32_t kwfex_gva_read_i32_le_checked(uint64_t va, int32_t *out) {
  uint32_t u = 0u;
  for (uint32_t b = 0; b < 4u; b++) {
    uint64_t ro = 0;
    if (kwfex_raw_page_slice_read(va + b, 1, &ro) <= 0) return -KWFEX_GVA_ST_UNMAPPED;
    u |= kwfex_back_load_u8(ro) << (b * 8u);
  }
  *out = (int32_t)u;
  return KWFEX_GVA_ST_OK;
}

__attribute__((unused)) static inline int32_t kwfex_gva_read_clip_rect(
    uint64_t va, kwfex_gva_clip_rect_t *out) {
  uint64_t ro = 0;
  if (kwfex_raw_page_slice_read_span(va, 16, &ro) >= 16) {
    out->left   = (int32_t)kwfex_back_load_u32(ro);
    out->top    = (int32_t)kwfex_back_load_u32(ro + 4u);
    out->right  = (int32_t)kwfex_back_load_u32(ro + 8u);
    out->bottom = (int32_t)kwfex_back_load_u32(ro + 12u);
    return KWFEX_GVA_ST_OK;
  }
  int32_t rc = kwfex_gva_read_i32_le_checked(va, &out->left);
  if (rc != 0) return rc;
  rc = kwfex_gva_read_i32_le_checked(va + 4u, &out->top);
  if (rc != 0) return rc;
  rc = kwfex_gva_read_i32_le_checked(va + 8u, &out->right);
  if (rc != 0) return rc;
  return kwfex_gva_read_i32_le_checked(va + 12u, &out->bottom);
}

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_clip_rects_write(
    uint64_t dst_va, int64_t dst_stride, int32_t bpp,
    uint64_t clips_va, int32_t clip_count) {
  if (clip_count < 0 || bpp <= 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (clip_count == 0) return KWFEX_GVA_ST_OK;
  if (clip_count > 0x07ffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_read_span(clips_va, (uint64_t)(uint32_t)clip_count * 16u);
  if (pf != 0) return pf;

  int32_t max_w = 0x7fffffff / bpp;
  for (int32_t i = 0; i < clip_count; i++) {
    kwfex_gva_clip_rect_t r;
    int32_t rc = kwfex_gva_read_clip_rect(clips_va + (uint64_t)(uint32_t)i * 16u, &r);
    if (rc != 0) return rc;
    if (r.right <= r.left || r.bottom <= r.top) continue;
    int64_t w64 = (int64_t)r.right - (int64_t)r.left;
    int64_t h64 = (int64_t)r.bottom - (int64_t)r.top;
    if (w64 > (int64_t)max_w || h64 > 0x7fffffffLL) return -KWFEX_GVA_ST_OVERFLOW;
    uint64_t r_dst = dst_va + (uint64_t)((int64_t)r.top * dst_stride + (int64_t)r.left * (int64_t)bpp);
    rc = kwfex_raw_preflight_rect_write(r_dst, dst_stride, (int32_t)(w64 * (int64_t)bpp), (int32_t)h64);
    if (rc != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

__attribute__((unused)) static inline int32_t kwfex_gva_preflight_clip_rects_rw(
    uint64_t dst_va, int64_t dst_stride,
    uint64_t src_va, int64_t src_stride,
    int32_t src_dx, int32_t src_dy, int32_t bpp,
    uint64_t clips_va, int32_t clip_count) {
  if (clip_count < 0 || bpp <= 0) return -KWFEX_GVA_ST_OVERFLOW;
  if (clip_count == 0) return KWFEX_GVA_ST_OK;
  if (clip_count > 0x07ffffff) return -KWFEX_GVA_ST_OVERFLOW;
  int32_t pf = kwfex_raw_preflight_read_span(clips_va, (uint64_t)(uint32_t)clip_count * 16u);
  if (pf != 0) return pf;

  int32_t max_w = 0x7fffffff / bpp;
  for (int32_t i = 0; i < clip_count; i++) {
    kwfex_gva_clip_rect_t r;
    int32_t rc = kwfex_gva_read_clip_rect(clips_va + (uint64_t)(uint32_t)i * 16u, &r);
    if (rc != 0) return rc;
    if (r.right <= r.left || r.bottom <= r.top) continue;
    int64_t w64 = (int64_t)r.right - (int64_t)r.left;
    int64_t h64 = (int64_t)r.bottom - (int64_t)r.top;
    if (w64 > (int64_t)max_w || h64 > 0x7fffffffLL) return -KWFEX_GVA_ST_OVERFLOW;
    uint64_t r_dst = dst_va + (uint64_t)((int64_t)r.top * dst_stride + (int64_t)r.left * (int64_t)bpp);
    uint64_t r_src = src_va + (uint64_t)(((int64_t)r.top + (int64_t)src_dy) * src_stride +
                                         ((int64_t)r.left + (int64_t)src_dx) * (int64_t)bpp);
    rc = kwfex_raw_preflight_rect_rw(r_dst, dst_stride, r_src, src_stride,
                                     (int32_t)(w64 * (int64_t)bpp), (int32_t)h64);
    if (rc != 0) return rc;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * 8. Native Fail-Closed GuestVA Atomics (u32 / u64)
 *    - Enforces strict natural alignment (4 B u32 / 8 B u64; never splits pages).
 *    - Enforces unmasked code_flag=1<<63 (-6), COW_RO (-5), unmapped (-1).
 *    - Emits REAL Wasm 0xfe atomics on shared memory (up64_shared/up32_shared)
 *      and aligned single-CPU ops on unshared UP memory (up64/up32).
 *    - Preserves exact default 12-import ABI (zero new host imports).
 * ============================================================================ */
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_load_u32")))
extern int32_t kwfex_raw_atomic_load_u32(uint64_t va, uint32_t *out_val);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_load_u64")))
extern int32_t kwfex_raw_atomic_load_u64(uint64_t va, uint64_t *out_val);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_store_u32")))
extern int32_t kwfex_raw_atomic_store_u32(uint64_t va, uint32_t val);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_store_u64")))
extern int32_t kwfex_raw_atomic_store_u64(uint64_t va, uint64_t val);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_add_u32")))
extern int32_t kwfex_raw_atomic_rmw_add_u32(uint64_t va, uint32_t delta, uint32_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_add_u64")))
extern int32_t kwfex_raw_atomic_rmw_add_u64(uint64_t va, uint64_t delta, uint64_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_sub_u32")))
extern int32_t kwfex_raw_atomic_rmw_sub_u32(uint64_t va, uint32_t delta, uint32_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_sub_u64")))
extern int32_t kwfex_raw_atomic_rmw_sub_u64(uint64_t va, uint64_t delta, uint64_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_and_u32")))
extern int32_t kwfex_raw_atomic_rmw_and_u32(uint64_t va, uint32_t mask, uint32_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_and_u64")))
extern int32_t kwfex_raw_atomic_rmw_and_u64(uint64_t va, uint64_t mask, uint64_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_or_u32")))
extern int32_t kwfex_raw_atomic_rmw_or_u32(uint64_t va, uint32_t mask, uint32_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_or_u64")))
extern int32_t kwfex_raw_atomic_rmw_or_u64(uint64_t va, uint64_t mask, uint64_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_xor_u32")))
extern int32_t kwfex_raw_atomic_rmw_xor_u32(uint64_t va, uint32_t mask, uint32_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_xor_u64")))
extern int32_t kwfex_raw_atomic_rmw_xor_u64(uint64_t va, uint64_t mask, uint64_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_xchg_u32")))
extern int32_t kwfex_raw_atomic_rmw_xchg_u32(uint64_t va, uint32_t val, uint32_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_rmw_xchg_u64")))
extern int32_t kwfex_raw_atomic_rmw_xchg_u64(uint64_t va, uint64_t val, uint64_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_cmpxchg_u32")))
extern int32_t kwfex_raw_atomic_cmpxchg_u32(uint64_t va, uint32_t expected, uint32_t desired, uint32_t *out_old);
__attribute__((import_module("kwfex_guestva_raw"), import_name("atomic_cmpxchg_u64")))
extern int32_t kwfex_raw_atomic_cmpxchg_u64(uint64_t va, uint64_t expected, uint64_t desired, uint64_t *out_old);

__attribute__((unused)) static inline int32_t kwfex_gva_atomic_load_u32(uint64_t va, uint32_t *out_val) {
  return kwfex_raw_atomic_load_u32(va, out_val);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_load_u64(uint64_t va, uint64_t *out_val) {
  return kwfex_raw_atomic_load_u64(va, out_val);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_store_u32(uint64_t va, uint32_t val) {
  return kwfex_raw_atomic_store_u32(va, val);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_store_u64(uint64_t va, uint64_t val) {
  return kwfex_raw_atomic_store_u64(va, val);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_add_u32(uint64_t va, uint32_t delta, uint32_t *out_old) {
  return kwfex_raw_atomic_rmw_add_u32(va, delta, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_add_u64(uint64_t va, uint64_t delta, uint64_t *out_old) {
  return kwfex_raw_atomic_rmw_add_u64(va, delta, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_sub_u32(uint64_t va, uint32_t delta, uint32_t *out_old) {
  return kwfex_raw_atomic_rmw_sub_u32(va, delta, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_sub_u64(uint64_t va, uint64_t delta, uint64_t *out_old) {
  return kwfex_raw_atomic_rmw_sub_u64(va, delta, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_and_u32(uint64_t va, uint32_t mask, uint32_t *out_old) {
  return kwfex_raw_atomic_rmw_and_u32(va, mask, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_and_u64(uint64_t va, uint64_t mask, uint64_t *out_old) {
  return kwfex_raw_atomic_rmw_and_u64(va, mask, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_or_u32(uint64_t va, uint32_t mask, uint32_t *out_old) {
  return kwfex_raw_atomic_rmw_or_u32(va, mask, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_or_u64(uint64_t va, uint64_t mask, uint64_t *out_old) {
  return kwfex_raw_atomic_rmw_or_u64(va, mask, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_xor_u32(uint64_t va, uint32_t mask, uint32_t *out_old) {
  return kwfex_raw_atomic_rmw_xor_u32(va, mask, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_xor_u64(uint64_t va, uint64_t mask, uint64_t *out_old) {
  return kwfex_raw_atomic_rmw_xor_u64(va, mask, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_xchg_u32(uint64_t va, uint32_t val, uint32_t *out_old) {
  return kwfex_raw_atomic_rmw_xchg_u32(va, val, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_rmw_xchg_u64(uint64_t va, uint64_t val, uint64_t *out_old) {
  return kwfex_raw_atomic_rmw_xchg_u64(va, val, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_cmpxchg_u32(uint64_t va, uint32_t expected, uint32_t desired, uint32_t *out_old) {
  return kwfex_raw_atomic_cmpxchg_u32(va, expected, desired, out_old);
}
__attribute__((unused)) static inline int32_t kwfex_gva_atomic_cmpxchg_u64(uint64_t va, uint64_t expected, uint64_t desired, uint64_t *out_old) {
  return kwfex_raw_atomic_cmpxchg_u64(va, expected, desired, out_old);
}

/* ============================================================================
 * 9. Local-Register 2D Surface Page-Slice Cache (Pure Wasm Locals — Zero Globals!)
 *    Caches a single contiguous coalesced GuestVA read or write span inside a
 *    caller-local struct for the duration of one function call. Automatically
 *    discarded on return so SMC/mprotect/COW safety is 100% preserved.
 *    Eliminates repeated page_slice_* helper calls across consecutive 2D rows
 *    of small glyphs, icons, and sprites sharing the same 4..64 KiB span.
 * ============================================================================ */
typedef struct {
  uint64_t base_va;
  uint64_t end_va;
  uint64_t back_off;
  uint64_t rem_hint;
} kwfex_gva_surf2d_cache_t;

__attribute__((unused)) static inline void kwfex_gva_surf2d_cache_init(
    kwfex_gva_surf2d_cache_t *c, uint64_t surf_end_va) {
  c->base_va = 0u;
  c->end_va = 0u;
  c->back_off = 0u;
  c->rem_hint = surf_end_va;
}

__attribute__((unused)) static inline int32_t kwfex_gva_surf2d_cache_write(
    kwfex_gva_surf2d_cache_t *c, uint64_t row_va, int32_t row_bytes, uint64_t *out_off) {
  if (row_bytes <= 0) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t ulen = (uint64_t)(uint32_t)row_bytes;
  if (row_va >= c->base_va && row_va < c->end_va && ulen <= (c->end_va - row_va)) {
    *out_off = c->back_off + (row_va - c->base_va);
    return row_bytes;
  }
  uint64_t ask = ulen;
  if (c->rem_hint > row_va) {
    uint64_t left = c->rem_hint - row_va;
    if (left > ask) ask = left < 65536u ? left : 65536u;
  }
  uint64_t off = 0u;
  int32_t n = kwfex_raw_page_slice_write_span(row_va, (int32_t)ask, &off);
  if (n <= 0) return 0;
  c->base_va = row_va;
  c->end_va = row_va + (uint64_t)(uint32_t)n;
  c->back_off = off;
  if (ulen <= (uint64_t)(uint32_t)n) {
    *out_off = off;
    return row_bytes;
  }
  return 0;
}

__attribute__((unused)) static inline int32_t kwfex_gva_surf2d_cache_read(
    kwfex_gva_surf2d_cache_t *c, uint64_t row_va, int32_t row_bytes, uint64_t *out_off) {
  if (row_bytes <= 0) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t ulen = (uint64_t)(uint32_t)row_bytes;
  if (row_va >= c->base_va && row_va < c->end_va && ulen <= (c->end_va - row_va)) {
    *out_off = c->back_off + (row_va - c->base_va);
    return row_bytes;
  }
  uint64_t ask = ulen;
  if (c->rem_hint > row_va) {
    uint64_t left = c->rem_hint - row_va;
    if (left > ask) ask = left < 65536u ? left : 65536u;
  }
  uint64_t off = 0u;
  int32_t n = kwfex_raw_page_slice_read_span(row_va, (int32_t)ask, &off);
  if (n <= 0) return 0;
  c->base_va = row_va;
  c->end_va = row_va + (uint64_t)(uint32_t)n;
  c->back_off = off;
  if (ulen <= (uint64_t)(uint32_t)n) {
    *out_off = off;
    return row_bytes;
  }
  return 0;
}

/* ============================================================================
 * 10. Pure Wasm-Local 2-Slot Windowed Read/Write Span Cache
 *     (kwfex_gva_span2_cache_t):
 *    Caches up to two coalesced GuestVA read/write windows (each up to
 *    max_win bytes, clamped to 4..128 KiB, e.g. both halves of a 256 KiB
 *    256x256 RGBA framebuffer simultaneously!) inside a caller-local struct
 *    with true 2-way LRU and per-slot read/write permission tracking.
 *    ZERO mutable globals; discarded on return so SMC/mprotect/COW safety is
 *    100% preserved.
 * ============================================================================ */
typedef struct {
  uint64_t base_va[2];
  uint64_t end_va[2];
  uint64_t back_off[2];
  uint64_t surf_base;
  uint64_t surf_end;
  uint32_t max_win;
  uint8_t  is_write[2];
  uint8_t  lru;
  uint8_t  _pad;
} kwfex_gva_span2_cache_t;

__attribute__((unused)) static inline void kwfex_gva_span2_cache_init(
    kwfex_gva_span2_cache_t *c, uint64_t surf_base, uint64_t surf_end, uint32_t max_win) {
  c->base_va[0] = 0u; c->end_va[0] = 0u; c->back_off[0] = 0u; c->is_write[0] = 0u;
  c->base_va[1] = 0u; c->end_va[1] = 0u; c->back_off[1] = 0u; c->is_write[1] = 0u;
  c->surf_base = surf_base;
  c->surf_end = surf_end;
  if (max_win < 4096u) max_win = 65536u;
  if (max_win > 131072u) max_win = 131072u;
  c->max_win = max_win;
  c->lru = 0u;
  c->_pad = 0u;
}

__attribute__((unused)) static inline int32_t kwfex_gva_span2_cache_lookup(
    kwfex_gva_span2_cache_t *c, uint64_t va, int32_t len, int32_t need_write, uint64_t *out_off) {
  if (len <= 0) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  for (uint32_t s = 0u; s < 2u; s++) {
    if (va >= c->base_va[s] && va < c->end_va[s] && ulen <= (c->end_va[s] - va) &&
        (!need_write || c->is_write[s])) {
      *out_off = c->back_off[s] + (va - c->base_va[s]);
      c->lru = (uint8_t)(s ^ 1u);
      return len;
    }
  }
  uint64_t win_va = va;
  uint64_t ask = ulen;
  if (va >= c->surf_base && va < c->surf_end) {
    uint64_t rel = va - c->surf_base;
    uint64_t win_rel = (rel / (uint64_t)c->max_win) * (uint64_t)c->max_win;
    uint64_t cand = c->surf_base + win_rel;
    uint64_t left = c->surf_end - cand;
    uint64_t wcap = left < (uint64_t)c->max_win ? left : (uint64_t)c->max_win;
    if ((va - cand) <= wcap && ulen <= wcap - (va - cand)) {
      win_va = cand;
      ask = wcap;
    } else if (c->surf_end - va > ask) {
      uint64_t tail = c->surf_end - va;
      ask = tail < (uint64_t)c->max_win ? tail : (uint64_t)c->max_win;
    }
  }
  uint64_t off = 0u;
  int32_t n = need_write
      ? kwfex_raw_page_slice_write_span(win_va, (int32_t)ask, &off)
      : kwfex_raw_page_slice_read_span(win_va, (int32_t)ask, &off);
  if (n > 0 && va >= win_va && ulen <= (uint64_t)(uint32_t)n &&
      (va - win_va) <= (uint64_t)(uint32_t)n - ulen) {
    uint32_t s = c->lru & 1u;
    c->base_va[s] = win_va;
    c->end_va[s] = win_va + (uint64_t)(uint32_t)n;
    c->back_off[s] = off;
    c->is_write[s] = (uint8_t)(need_write ? 1u : 0u);
    c->lru = (uint8_t)(s ^ 1u);
    *out_off = off + (va - win_va);
    return len;
  }
  if (win_va != va) {
    off = 0u;
    uint64_t ask2 = ulen;
    if (c->surf_end > va) {
      uint64_t tail = c->surf_end - va;
      if (tail > ask2) ask2 = tail < (uint64_t)c->max_win ? tail : (uint64_t)c->max_win;
    }
    n = need_write
        ? kwfex_raw_page_slice_write_span(va, (int32_t)ask2, &off)
        : kwfex_raw_page_slice_read_span(va, (int32_t)ask2, &off);
    if (n > 0 && ulen <= (uint64_t)(uint32_t)n) {
      uint32_t s = c->lru & 1u;
      c->base_va[s] = va;
      c->end_va[s] = va + (uint64_t)(uint32_t)n;
      c->back_off[s] = off;
      c->is_write[s] = (uint8_t)(need_write ? 1u : 0u);
      c->lru = (uint8_t)(s ^ 1u);
      *out_off = off;
      return len;
    }
  }
  return 0;
}

__attribute__((unused)) static inline int32_t kwfex_gva_span2_cache_write(
    kwfex_gva_span2_cache_t *c, uint64_t va, int32_t len, uint64_t *out_off) {
  return kwfex_gva_span2_cache_lookup(c, va, len, 1, out_off);
}

__attribute__((unused)) static inline int32_t kwfex_gva_span2_cache_read(
    kwfex_gva_span2_cache_t *c, uint64_t va, int32_t len, uint64_t *out_off) {
  return kwfex_gva_span2_cache_lookup(c, va, len, 0, out_off);
}

/* ============================================================================
 * 11. Scatter-Gather GuestVA iovec DMA Helpers (kwfex_gva_iovec_t):
 *    Two-phase atomic preflight across N { va, len } segments so a COW_RO (-5),
 *    code_flag (-6), unmapped (-1), or 64-bit wraparound (-3) fault on segment
 *    k aborts BEFORE writing a single byte to segments 0..k-1.
 * ============================================================================ */
typedef struct {
  uint64_t va;
  uint64_t len;
} kwfex_gva_iovec_t;

__attribute__((unused)) static inline int32_t kwfex_gva_iovec_preflight_read(
    const kwfex_gva_iovec_t *iov, int32_t count) {
  if (count < 0 || (count > 0 && iov == 0)) return -KWFEX_GVA_ST_OVERFLOW;
  for (int32_t i = 0; i < count; i++) {
    int32_t pf = kwfex_raw_preflight_read_span(iov[i].va, iov[i].len);
    if (pf != 0) return pf;
  }
  return KWFEX_GVA_ST_OK;
}

__attribute__((unused)) static inline int32_t kwfex_gva_iovec_preflight_write(
    const kwfex_gva_iovec_t *iov, int32_t count) {
  if (count < 0 || (count > 0 && iov == 0)) return -KWFEX_GVA_ST_OVERFLOW;
  for (int32_t i = 0; i < count; i++) {
    int32_t pf = kwfex_raw_preflight_write_span(iov[i].va, iov[i].len);
    if (pf != 0) return pf;
  }
  return KWFEX_GVA_ST_OK;
}

/* ============================================================================
 * 12. Adaptive Fragmented-PFN Backward-Anchor Span Cache (kwfex_gva_rev_cache_t):
 *    On live Linux anonymous heaps, adjacent virtual pages frequently map to
 *    non-contiguous PFNs. Probing 15 pages backward (va - 60 KiB) returns only
 *    4 KiB and misses va on every row (2x miss storm).
 *    Strategy:
 *      - Starts with contig_ok = 1 and tries a page-aligned 64 KiB backward
 *        probe (covers 15 full pages backward on contiguous PFNs).
 *      - On the FIRST shortfall where slice_end <= va, latches contig_ok = 0
 *        and anchors strictly at va's OWN 4 KiB page start (va & ~4095ULL),
 *        guaranteeing 1-call coverage on [va, min(va+ulen, page_end)) even on
 *        100% fragmented non-contiguous Linux PFNs!
 *    Pure local struct, zero mutable globals, wraparound-safe bounds checks.
 * ============================================================================ */
typedef struct {
  uint64_t base_va;
  uint64_t end_va;
  uint64_t back_off;
  uint64_t min_va;
  uint32_t contig_ok;
} kwfex_gva_rev_cache_t;

__attribute__((unused)) static inline void kwfex_gva_rev_cache_init(
    kwfex_gva_rev_cache_t *c, uint64_t min_va) {
  c->base_va = 0u;
  c->end_va = 0u;
  c->back_off = 0u;
  c->min_va = min_va;
  c->contig_ok = 1u;
}

__attribute__((unused)) static inline int32_t kwfex_gva_rev_cache_lookup(
    kwfex_gva_rev_cache_t *c, uint64_t va, int32_t len, int32_t is_write, uint64_t *out_off) {
  if (len <= 0) return -KWFEX_GVA_ST_OVERFLOW;
  uint64_t ulen = (uint64_t)(uint32_t)len;
  uint64_t span = c->end_va - c->base_va;
  if (span > 0u && (va - c->base_va) <= span && ulen <= span - (va - c->base_va)) {
    *out_off = c->back_off + (va - c->base_va);
    return len;
  }
  uint64_t page_start = va & ~4095ULL;
  uint64_t safe_min = c->min_va <= va ? c->min_va : va;
  uint64_t end_va = va + ulen;
  if (end_va < va) return -KWFEX_GVA_ST_OVERFLOW;

  /* 1. Contiguous fast probe (page-aligned 64 KiB backward window) */
  if (c->contig_ok) {
    uint64_t end_page = (end_va + 4095ULL) & ~4095ULL;
    uint64_t win_start = end_page > 65536ULL ? end_page - 65536ULL : 0u;
    uint64_t fv = win_start > safe_min ? win_start : safe_min;
    if (fv > va) fv = va;
    uint64_t ask = end_va - fv;
    if (ask > 65536ULL) ask = 65536ULL;
    uint64_t off = 0u;
    int32_t n = is_write
        ? kwfex_raw_page_slice_write_span(fv, (int32_t)ask, &off)
        : kwfex_raw_page_slice_read_span(fv, (int32_t)ask, &off);
    if (n > 0) {
      uint64_t un = (uint64_t)(uint32_t)n;
      if ((va - fv) < un && ulen <= un - (va - fv)) {
        c->base_va = fv;
        c->end_va = fv + un;
        c->back_off = off;
        *out_off = off + (va - fv);
        return len;
      }
      /* Shortfall: underlying PFNs are fragmented — latch same-page anchor! */
      if ((va - fv) >= un) c->contig_ok = 0u;
    } else {
      return 0;
    }
  }

  /* 2. Fragmented-PFN guaranteed same-page anchor (never starts before va's page) */
  uint64_t fv = page_start > safe_min ? page_start : safe_min;
  uint64_t ask = end_va - fv;
  if (ask > 65536ULL) ask = 65536ULL;
  uint64_t off = 0u;
  int32_t n = is_write
      ? kwfex_raw_page_slice_write_span(fv, (int32_t)ask, &off)
      : kwfex_raw_page_slice_read_span(fv, (int32_t)ask, &off);
  if (n <= 0) return 0;
  uint64_t un = (uint64_t)(uint32_t)n;
  c->base_va = fv;
  c->end_va = fv + un;
  c->back_off = off;
  if ((va - fv) < un && ulen <= un - (va - fv)) {
    *out_off = off + (va - fv);
    return len;
  }
  return 0;
}

__attribute__((unused)) static inline int32_t kwfex_gva_rev_cache_write(
    kwfex_gva_rev_cache_t *c, uint64_t va, int32_t len, uint64_t *out_off) {
  return kwfex_gva_rev_cache_lookup(c, va, len, 1, out_off);
}

__attribute__((unused)) static inline int32_t kwfex_gva_rev_cache_read(
    kwfex_gva_rev_cache_t *c, uint64_t va, int32_t len, uint64_t *out_off) {
  return kwfex_gva_rev_cache_lookup(c, va, len, 0, out_off);
}

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_GUESTVA_GROUP_E_H */

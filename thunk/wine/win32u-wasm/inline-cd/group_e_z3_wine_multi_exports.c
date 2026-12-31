/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Unified multi-op live ABI 10 wrapper linked alongside group_e_z3_wine_v128.o
 * and group_e_z3_wine_simd_aux.o to produce kwfex_wine_dib_multi_z3e_v128_up64_c2.wasm:
 *   - ONE resident Wasm module exporting ALL verified Wine 11.0 (db11d0fe) DIB hot ops
 *   - Exact C2 #118 13-import ABI (12 C2 + check_write, UP64 non-shared)
 *   - Includes memmove-safe horizontal/vertical overlapping copy_rect_32_memmove
 *     (Wasm memory.copy 0 0 is guaranteed memmove-safe inside a single backing memory!)
 *   - Includes batch multi-rect kwfex_z3e_solid_rects_32 (Wine 11.0 solid_rects_32!)
 */
#include <stdint.h>

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_read_span")))
extern int32_t gva_preflight_read_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("preflight_write_span")))
extern int32_t gva_preflight_write_span(uint64_t va, uint64_t len);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read")))
extern int32_t gva_ps_read(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")))
extern int32_t gva_ps_read_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")))
extern int32_t gva_ps_write_span(uint64_t va, int32_t max_bytes, uint64_t *out_off);

__attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_copy_overlap")))
extern int32_t gva_ps_copy_overlap(uint64_t dst_va, uint64_t src_va, int32_t max_bytes, uint64_t *out_offs);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u8")))
extern uint32_t back_load_u8(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("load_u32")))
extern uint32_t back_load_u32(uint64_t off);

__attribute__((import_module("kwfex_backing_raw"), import_name("copy_b2b")))
extern void back_copy_b2b(uint64_t dst_off, uint64_t src_off, int32_t len);

extern int32_t kwfex_z3e_rop_copy_32_v128(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride, int32_t rop2);

extern int32_t kwfex_z3e_solid_32_v128(
    uint64_t dst_va_row0, int32_t w, int32_t h, int32_t stride, uint32_t rop_xor);

extern int32_t kwfex_z3e_solid_32(
    uint64_t dst_va_row0, int32_t w, int32_t h, int32_t stride, uint32_t rop_and, uint32_t rop_xor);

#define R2_XORPEN   7
#define R2_MASKPEN  9
#define R2_MERGEPEN 15

extern int32_t kwfex_z3e_rop_not_32_v128(uint64_t dst_va_row0, int32_t w, int32_t h, int32_t d_stride);

static inline int32_t multi_preflight_w(uint64_t va0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (h > 0 && row_bytes > 0) {
    const int64_t s64 = (int64_t)stride;
    const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
    if (abs_s >= (int64_t)row_bytes && abs_s - (int64_t)row_bytes <= 4095) {
      const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
      const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
      if (s64 >= 0) return gva_preflight_write_span(va0, span);
      if (va0 >= off_total) return gva_preflight_write_span(va0 - off_total, span);
    }
  }
  for (int32_t y = 0; y < h; ++y) {
    const int32_t rc = gva_preflight_write_span(va0 + (uint64_t)((int64_t)y * (int64_t)stride), (uint64_t)(uint32_t)row_bytes);
    if (rc < 0) return rc;
  }
  return 0;
}

static inline int32_t multi_preflight_r(uint64_t va0, int32_t row_bytes, int32_t h, int32_t stride) {
  if (h > 0 && row_bytes > 0) {
    const int64_t s64 = (int64_t)stride;
    const int64_t abs_s = (s64 >= 0) ? s64 : -s64;
    if (abs_s >= (int64_t)row_bytes && abs_s - (int64_t)row_bytes <= 4095) {
      const uint64_t off_total = (uint64_t)(int64_t)(h - 1) * (uint64_t)abs_s;
      const uint64_t span = off_total + (uint64_t)(uint32_t)row_bytes;
      if (s64 >= 0) return gva_preflight_read_span(va0, span);
      if (va0 >= off_total) return gva_preflight_read_span(va0 - off_total, span);
    }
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
  const int d_rev = (rev_y || d_stride < 0);
  const int s_rev = (rev_y || s_stride < 0);
  int d_contig_ok = 1, s_contig_ok = 1;
  uint64_t d_base = 0u, d_end = 0u, d_back = 0u;
  uint64_t s_base = 0u, s_end = 0u, s_back = 0u;
  const int64_t d_last = (int64_t)(h - 1) * (int64_t)d_stride;
  const int64_t s_last = (int64_t)(h - 1) * (int64_t)s_stride;
  const uint64_t d_min = (d_stride >= 0) ? dst_va_row0 : (dst_va_row0 - (uint64_t)(-d_last));
  const uint64_t s_min = (s_stride >= 0) ? src_va_row0 : (src_va_row0 - (uint64_t)(-s_last));
  const uint64_t d_max_end = (d_stride >= 0) ? (dst_va_row0 + (uint64_t)d_last + (uint64_t)(uint32_t)row_bytes) : (dst_va_row0 + (uint64_t)(uint32_t)row_bytes);
  const uint64_t s_max_end = (s_stride >= 0) ? (src_va_row0 + (uint64_t)s_last + (uint64_t)(uint32_t)row_bytes) : (src_va_row0 + (uint64_t)(uint32_t)row_bytes);
  for (int32_t yi = 0; yi < h; ++yi) {
    const int32_t y = rev_y ? (h - 1 - yi) : yi;
    const uint64_t d_row = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    const uint64_t s_row = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    if (d_row > s_row && d_row < s_row + (uint64_t)(uint32_t)row_bytes) {
      /* Right-to-left chunking for horizontal dst > src overlap across page edges via Z3 page_slice_copy_overlap! */
      int32_t rem = row_bytes;
      while (rem > 0) {
        const uint64_t re = d_row + (uint64_t)(uint32_t)rem;
        const uint64_t se = s_row + (uint64_t)(uint32_t)rem;
        const uint64_t d_page = (re - 1u) & ~UINT64_C(4095);
        const uint64_t s_page = (se - 1u) & ~UINT64_C(4095);
        int32_t chunk = rem;
        const int32_t d_in = (int32_t)(re - d_page);
        const int32_t s_in = (int32_t)(se - s_page);
        if (d_in < chunk) chunk = d_in;
        if (s_in < chunk) chunk = s_in;
        uint64_t offs[2];
        const uint64_t d_va = re - (uint64_t)(uint32_t)chunk;
        const uint64_t s_va = se - (uint64_t)(uint32_t)chunk;
        const int32_t n = gva_ps_copy_overlap(d_va, s_va, chunk, offs);
        if (n < chunk) return 1;
        back_copy_b2b(offs[0], offs[1], chunk);
        rem -= chunk;
      }
    } else {
      uint64_t d_va = d_row, s_va = s_row;
      int32_t rem = row_bytes;
      while (rem > 0) {
        uint64_t d_off = 0u, s_off = 0u;
        int32_t dn = 0, sn = 0;
        if (d_end > d_base && (d_va - d_base) < (d_end - d_base)) {
          const uint64_t av = (d_end - d_base) - (d_va - d_base);
          d_off = d_back + (d_va - d_base);
          dn = (av >= (uint64_t)(uint32_t)rem) ? rem : (int32_t)av;
        } else {
          uint64_t fv = d_va;
          if (d_rev && d_va > d_min && rem < 65536) {
            if (d_contig_ok) {
              const uint64_t end_va = d_va + (uint64_t)(uint32_t)rem;
              const uint64_t end_page = (end_va + UINT64_C(4095)) & ~UINT64_C(4095);
              if (end_page > UINT64_C(65536)) {
                const uint64_t win_start = end_page - UINT64_C(65536);
                fv = (win_start > d_min) ? win_start : d_min;
                if (fv > d_va) fv = d_va;
              }
            } else {
              const uint64_t page_start = d_va & ~UINT64_C(4095);
              fv = (page_start > d_min) ? page_start : d_min;
            }
          }
          uint64_t rq = (d_max_end > fv) ? (d_max_end - fv) : (uint64_t)(uint32_t)rem;
          if (rq > UINT64_C(65536)) rq = UINT64_C(65536);
          const uint64_t need = (d_va - fv) + (uint64_t)(uint32_t)rem;
          if (rq < need) rq = need;
          if (rq > UINT64_C(65536)) { fv = d_va; rq = (uint64_t)(uint32_t)rem; }
          uint64_t fo = 0u;
          int32_t fn = gva_ps_write_span(fv, (int32_t)rq, &fo);
          if (fn > 0 && fv + (uint64_t)(uint32_t)fn > d_va) {
            d_base = fv; d_end = fv + (uint64_t)(uint32_t)fn; d_back = fo;
            const uint64_t av = d_end - d_va;
            d_off = fo + (d_va - fv);
            dn = (av >= (uint64_t)(uint32_t)rem) ? rem : (int32_t)av;
          } else {
            /* Fragmented non-contiguous PFNs: lock to va's own 4 KiB page start! */
            if (d_rev) d_contig_ok = 0;
            const uint64_t ps = d_va & ~UINT64_C(4095);
            const uint64_t pfv = (ps > d_min) ? ps : d_min;
            const uint64_t prq = (d_va - pfv) + (uint64_t)(uint32_t)rem;
            fn = gva_ps_write_span(pfv, (int32_t)(prq > UINT64_C(65536) ? UINT64_C(65536) : prq), &fo);
            if (fn > 0 && pfv + (uint64_t)(uint32_t)fn > d_va) {
              d_base = pfv; d_end = pfv + (uint64_t)(uint32_t)fn; d_back = fo;
              const uint64_t av = d_end - d_va;
              d_off = fo + (d_va - pfv);
              dn = (av >= (uint64_t)(uint32_t)rem) ? rem : (int32_t)av;
            } else {
              fn = gva_ps_write_span(d_va, rem, &fo);
              if (fn <= 0) return 1;
              d_base = d_va; d_end = d_va + (uint64_t)(uint32_t)fn; d_back = fo;
              d_off = fo;
              dn = (fn >= rem) ? rem : fn;
            }
          }
        }
        if (s_end > s_base && (s_va - s_base) < (s_end - s_base)) {
          const uint64_t av = (s_end - s_base) - (s_va - s_base);
          s_off = s_back + (s_va - s_base);
          sn = (av >= (uint64_t)(uint32_t)rem) ? rem : (int32_t)av;
        } else {
          uint64_t fv = s_va;
          if (s_rev && s_va > s_min && rem < 65536) {
            if (s_contig_ok) {
              const uint64_t end_va = s_va + (uint64_t)(uint32_t)rem;
              const uint64_t end_page = (end_va + UINT64_C(4095)) & ~UINT64_C(4095);
              if (end_page > UINT64_C(65536)) {
                const uint64_t win_start = end_page - UINT64_C(65536);
                fv = (win_start > s_min) ? win_start : s_min;
                if (fv > s_va) fv = s_va;
              }
            } else {
              const uint64_t page_start = s_va & ~UINT64_C(4095);
              fv = (page_start > s_min) ? page_start : s_min;
            }
          }
          uint64_t rq = (s_max_end > fv) ? (s_max_end - fv) : (uint64_t)(uint32_t)rem;
          if (rq > UINT64_C(65536)) rq = UINT64_C(65536);
          const uint64_t need = (s_va - fv) + (uint64_t)(uint32_t)rem;
          if (rq < need) rq = need;
          if (rq > UINT64_C(65536)) { fv = s_va; rq = (uint64_t)(uint32_t)rem; }
          uint64_t fo = 0u;
          int32_t fn = gva_ps_read_span(fv, (int32_t)rq, &fo);
          if (fn > 0 && fv + (uint64_t)(uint32_t)fn > s_va) {
            s_base = fv; s_end = fv + (uint64_t)(uint32_t)fn; s_back = fo;
            const uint64_t av = s_end - s_va;
            s_off = fo + (s_va - fv);
            sn = (av >= (uint64_t)(uint32_t)rem) ? rem : (int32_t)av;
          } else {
            /* Fragmented non-contiguous PFNs: lock to va's own 4 KiB page start! */
            if (s_rev) s_contig_ok = 0;
            const uint64_t ps = s_va & ~UINT64_C(4095);
            const uint64_t pfv = (ps > s_min) ? ps : s_min;
            const uint64_t prq = (s_va - pfv) + (uint64_t)(uint32_t)rem;
            fn = gva_ps_read_span(pfv, (int32_t)(prq > UINT64_C(65536) ? UINT64_C(65536) : prq), &fo);
            if (fn > 0 && pfv + (uint64_t)(uint32_t)fn > s_va) {
              s_base = pfv; s_end = pfv + (uint64_t)(uint32_t)fn; s_back = fo;
              const uint64_t av = s_end - s_va;
              s_off = fo + (s_va - pfv);
              sn = (av >= (uint64_t)(uint32_t)rem) ? rem : (int32_t)av;
            } else {
              fn = gva_ps_read_span(s_va, rem, &fo);
              if (fn <= 0) return 1;
              s_base = s_va; s_end = s_va + (uint64_t)(uint32_t)fn; s_back = fo;
              s_off = fo;
              sn = (fn >= rem) ? rem : fn;
            }
          }
        }
        const int32_t step = (dn < sn) ? dn : sn;
        back_copy_b2b(d_off, s_off, step);
        d_va += (uint64_t)(uint32_t)step;
        s_va += (uint64_t)(uint32_t)step;
        rem -= step;
      }
    }
  }
  return 0;
}

static inline int32_t multi_read_i32_checked(uint64_t va, int32_t *out) {
  uint64_t off = 0;
  const int32_t n = gva_ps_read(va, 4, &off);
  if (n >= 4) {
    *out = (int32_t)back_load_u32(off);
    return 0;
  }
  if (n < 0) return n;
  uint32_t v = 0;
  for (int32_t b = 0; b < 4; ++b) {
    uint64_t boff = 0;
    const int32_t bn = gva_ps_read(va + (uint64_t)(uint32_t)b, 1, &boff);
    if (bn < 1) return (bn < 0) ? bn : 1;
    v |= (back_load_u8(boff) & 0xffu) << (uint32_t)(b * 8);
  }
  *out = (int32_t)v;
  return 0;
}

static inline int32_t multi_read_rect(
    uint64_t r_va, int32_t rem_rects,
    uint64_t *cur_va, uint64_t *cur_off, int32_t *cur_n, int32_t out[4]) {
  if (*cur_n >= 16 && r_va >= *cur_va && (r_va - *cur_va) <= (uint64_t)(uint32_t)(*cur_n - 16)) {
    const uint64_t o = *cur_off + (r_va - *cur_va);
    out[0] = (int32_t)back_load_u32(o);
    out[1] = (int32_t)back_load_u32(o + 4u);
    out[2] = (int32_t)back_load_u32(o + 8u);
    out[3] = (int32_t)back_load_u32(o + 12u);
    return 0;
  }
  const int32_t max_b = (rem_rects > 256) ? 4096 : (rem_rects * 16);
  uint64_t off = 0;
  const int32_t n = gva_ps_read(r_va, max_b, &off);
  if (n >= 16) {
    *cur_va = r_va;
    *cur_off = off;
    *cur_n = n;
    out[0] = (int32_t)back_load_u32(off);
    out[1] = (int32_t)back_load_u32(off + 4u);
    out[2] = (int32_t)back_load_u32(off + 8u);
    out[3] = (int32_t)back_load_u32(off + 12u);
    return 0;
  }
  *cur_n = 0;
  if (n < 0) return n;
  for (int32_t k = 0; k < 4; ++k) {
    const int32_t rc = multi_read_i32_checked(r_va + (uint64_t)(uint32_t)(k * 4), &out[k]);
    if (rc != 0) return rc;
  }
  return 0;
}

/* Batch multi-rect solid fill matching Wine 11.0 primitives.c solid_rects_32
 * (num_rects + GuestVA const RECT *rects, 16 B/rect = { left, top, right, bottom }).
 * Eliminates (num_rects - 1) JS<->Wasm crossings on clipped GDI regions (FillRgn / ExtTextOut).
 * Atomic fail-closed: Phase-1 preflights ALL non-empty rects before mutating ANY pixel,
 * propagating exact -1/-5/-6 with ZERO partial writes across the entire batch! */
#define SOLID_RECTS_STACK_CAP 64

__attribute__((visibility("default")))
int32_t kwfex_z3e_solid_rects_32(
    uint64_t dst_va_row0, int32_t d_stride,
    uint64_t rects_va, int32_t num_rects,
    uint32_t rop_and, uint32_t rop_xor) {
  if (num_rects < 0 || (d_stride & 3) != 0) return 2;
  if (num_rects == 0) return 0;
  const int32_t rprc = gva_preflight_read_span(rects_va, (uint64_t)(uint32_t)num_rects * UINT64_C(16));
  if (rprc < 0) return rprc;

  uint64_t cur_va = 0, cur_off = 0;
  int32_t cur_n = 0;

  if (num_rects <= SOLID_RECTS_STACK_CAP) {
    int32_t lr_l[SOLID_RECTS_STACK_CAP], lr_t[SOLID_RECTS_STACK_CAP];
    int32_t lr_w[SOLID_RECTS_STACK_CAP], lr_h[SOLID_RECTS_STACK_CAP];
    int32_t valid_n = 0;
    for (int32_t i = 0; i < num_rects; ++i) {
      int32_t r[4];
      const int32_t rc = multi_read_rect(
          rects_va + (uint64_t)(uint32_t)i * UINT64_C(16),
          num_rects - i, &cur_va, &cur_off, &cur_n, r);
      if (rc != 0) return rc;
      const int64_t lw = (int64_t)r[2] - (int64_t)r[0];
      const int64_t lh = (int64_t)r[3] - (int64_t)r[1];
      if (lw <= 0 || lh <= 0) continue;
      if (lw > 2147483647 || lh > 2147483647) return 2;
      const int32_t w = (int32_t)lw, h = (int32_t)lh;
      const uint64_t row0_va = dst_va_row0 + (uint64_t)((int64_t)r[1] * (int64_t)d_stride + (int64_t)r[0] * 4);
      const int32_t prc = multi_preflight_w(row0_va, w * 4, h, d_stride);
      if (prc < 0) return prc;
      lr_l[valid_n] = r[0];
      lr_t[valid_n] = r[1];
      lr_w[valid_n] = w;
      lr_h[valid_n] = h;
      valid_n += 1;
    }
    for (int32_t i = 0; i < valid_n; ++i) {
      const uint64_t row0_va = dst_va_row0 + (uint64_t)((int64_t)lr_t[i] * (int64_t)d_stride + (int64_t)lr_l[i] * 4);
      const int32_t rc = (rop_and == 0u)
          ? kwfex_z3e_solid_32_v128(row0_va, lr_w[i], lr_h[i], d_stride, rop_xor)
          : kwfex_z3e_solid_32(row0_va, lr_w[i], lr_h[i], d_stride, rop_and, rop_xor);
      if (rc != 0) return rc;
    }
    return 0;
  }

  /* Large batch (>64 rects): two-phase read+preflight then read+fill for full atomicity. */
  for (int32_t i = 0; i < num_rects; ++i) {
    int32_t r[4];
    const int32_t rc = multi_read_rect(
        rects_va + (uint64_t)(uint32_t)i * UINT64_C(16),
        num_rects - i, &cur_va, &cur_off, &cur_n, r);
    if (rc != 0) return rc;
    const int64_t lw = (int64_t)r[2] - (int64_t)r[0];
    const int64_t lh = (int64_t)r[3] - (int64_t)r[1];
    if (lw <= 0 || lh <= 0) continue;
    if (lw > 2147483647 || lh > 2147483647) return 2;
    const uint64_t row0_va = dst_va_row0 + (uint64_t)((int64_t)r[1] * (int64_t)d_stride + (int64_t)r[0] * 4);
    const int32_t prc = multi_preflight_w(row0_va, (int32_t)lw * 4, (int32_t)lh, d_stride);
    if (prc < 0) return prc;
  }
  cur_n = 0;
  for (int32_t i = 0; i < num_rects; ++i) {
    int32_t r[4];
    const int32_t rc = multi_read_rect(
        rects_va + (uint64_t)(uint32_t)i * UINT64_C(16),
        num_rects - i, &cur_va, &cur_off, &cur_n, r);
    if (rc != 0) return rc;
    const int64_t lw = (int64_t)r[2] - (int64_t)r[0];
    const int64_t lh = (int64_t)r[3] - (int64_t)r[1];
    if (lw <= 0 || lh <= 0) continue;
    if (lw > 2147483647 || lh > 2147483647) return 2;
    const uint64_t row0_va = dst_va_row0 + (uint64_t)((int64_t)r[1] * (int64_t)d_stride + (int64_t)r[0] * 4);
    const int32_t frc = (rop_and == 0u)
        ? kwfex_z3e_solid_32_v128(row0_va, (int32_t)lw, (int32_t)lh, d_stride, rop_xor)
        : kwfex_z3e_solid_32(row0_va, (int32_t)lw, (int32_t)lh, d_stride, rop_and, rop_xor);
    if (frc != 0) return frc;
  }
  return 0;
}

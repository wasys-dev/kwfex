/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Group E (Hoisted Page-Chunked Inline FastMem) for unmodified Wine 11.0
 * (db11d0fe) primitives.c blend_rects_8888 & solid_rects_32.
 *
 * Translates BOTH src & dst 4 KiB page chunks ONCE OUTSIDE the inner pixel
 * loop using the exact 16-byte { tag: u64, add: u64 } kwemu TLB layout
 * (dtlb_n=16384, page_shift=12, code_flag=1<<63 unmasked!).
 *
 * Pure zero-data-segment module importing ONLY env.memory (shared/unshared
 * UP32 wasm32 backing) + kwfex_guestva runtime imports:
 *   - ZERO mutable globals, ZERO static buffers, ZERO active data segments
 *     touching env.memory!
 *   - Runtime tlb_r_base/tlb_w_base/tlb_valid hoisted into function-local
 *     variables ONLY (never cached across calls/faults/re-entry!).
 *   - Falls back cleanly to checked C load_u32/store_u32 on ANY TLB miss,
 *     code_flag=1<<63 write, COW_RO, unmapped, overflow, or unbound CPU.
 *   - Inner pixel loops execute VERBATIM Wine 11.0 blend_argb* / solid_32
 *     math directly on translated backing pointers (zero per-pixel TLB/MRU
 *     checks — enabling full Clang -O2 -msimd128 auto-vectorization!).
 */
#include <stddef.h>
#include <stdint.h>

#define KWFEX_E_PAGE_SIZE   UINT64_C(4096)
#define KWFEX_E_PAGE_MASK   UINT64_C(4095)
#define KWFEX_E_DTLB_MASK   UINT64_C(16383)
#define KWFEX_E_AC_SRC_ALPHA UINT8_C(1)

__attribute__((import_module("kwfex_guestva"), import_name("tlb_r_base")))
extern uint64_t kwfex_tlb_r_base(void);
__attribute__((import_module("kwfex_guestva"), import_name("tlb_w_base")))
extern uint64_t kwfex_tlb_w_base(void);
__attribute__((import_module("kwfex_guestva"), import_name("tlb_valid")))
extern uint32_t kwfex_tlb_valid(void);
__attribute__((import_module("kwfex_guestva"), import_name("load_u32")))
extern uint32_t kwfex_c_load_u32(uint64_t va);
__attribute__((import_module("kwfex_guestva"), import_name("store_u32")))
extern uint32_t kwfex_c_store_u32(uint64_t va, uint32_t val);
__attribute__((import_module("kwfex_guestva"), import_name("last_status")))
extern uint32_t kwfex_c_last_status(void);

typedef uint8_t  BYTE;
typedef uint32_t DWORD;

/* Verbatim Wine 11.0 (db11d0fe) blend helpers (extracted into wine_dib_blend_subset.inc). */
typedef struct { BYTE rgbBlue, rgbGreen, rgbRed, rgbReserved; } kwfex_e_dummy_q;
typedef struct { int32_t left, top, right, bottom; } RECT;
typedef struct { int32_t x, y; } POINT;
typedef struct { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; } BLENDFUNCTION;
typedef struct { void *ptr; } kwfex_e_bits;
typedef struct {
  kwfex_e_bits bits; RECT rect; int32_t stride; uint32_t compression;
  int red_shift, green_shift, blue_shift, red_len, green_len, blue_len;
} dib_info;
#define BI_RGB UINT32_C(0)
#define AC_SRC_ALPHA KWFEX_E_AC_SRC_ALPHA

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#include "wine_dib_blend_subset.inc"
#pragma clang diagnostic pop

/* Unmasked TLB lookup: code_flag (1<<63) makes tag != vpn, routing writes to C! */
static inline uint32_t e_tlb_lookup(
    uint64_t tlb_base,
    uint32_t tlb_ok,
    uint64_t va,
    uint64_t bytes_needed,
    uint64_t mem_bytes,
    uint32_t *out_off) {
  if (!tlb_ok || tlb_base == 0u) return 0u;
  if ((va + (bytes_needed - 1u)) < va) return 0u;
  const uint64_t vpn = va >> 12;
  const uint64_t entry_off = tlb_base + ((vpn & KWFEX_E_DTLB_MASK) << 4);
  if (entry_off + 16u > mem_bytes) return 0u;
  const uint64_t *entry = (const uint64_t *)(uintptr_t)(uint32_t)entry_off;
  if (entry[0] != vpn) return 0u; /* rejects invalidTag AND code_flag (1<<63)! */
  const uint64_t host_off = va + entry[1];
  if (host_off + bytes_needed > mem_bytes || host_off > UINT32_MAX - (uint32_t)bytes_needed) return 0u;
  *out_off = (uint32_t)host_off;
  return 1u;
}

static inline uint32_t e_page_avail_px(uint64_t va, uint32_t rem_px) {
  const uint64_t page_rem = KWFEX_E_PAGE_SIZE - (va & KWFEX_E_PAGE_MASK);
  const uint32_t avail_px = (uint32_t)(page_rem >> 2);
  return avail_px < rem_px ? avail_px : rem_px;
}

static inline uint32_t e_min_u32(uint32_t a, uint32_t b) { return a < b ? a : b; }

__attribute__((visibility("default")))
uint32_t kwfex_e_blend_8888(
    uint64_t dst_va_row0,
    uint64_t src_va_row0,
    int32_t w,
    int32_t h,
    int32_t stride,
    uint8_t const_alpha,
    uint8_t alpha_fmt,
    uint32_t src_compression) {
  if (w <= 0 || h <= 0 || (stride & 3) != 0) return 2u;
  const uint64_t tlb_r = kwfex_tlb_r_base();
  const uint64_t tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);

  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    uint32_t rem = (uint32_t)w;
    while (rem > 0u) {
      const uint32_t chunk = e_min_u32(e_page_avail_px(d_va, rem), e_page_avail_px(s_va, rem));
      uint32_t d_off = 0u, s_off = 0u;
      if (chunk > 0u &&
          e_tlb_lookup(tlb_w, tlb_ok, d_va, (uint64_t)chunk * 4u, mem_bytes, &d_off) &&
          e_tlb_lookup(tlb_r, tlb_ok, s_va, (uint64_t)chunk * 4u, mem_bytes, &s_off)) {
        DWORD * __restrict dp = (DWORD *)(uintptr_t)d_off;
        const DWORD * __restrict sp = (const DWORD *)(uintptr_t)s_off;
        if (alpha_fmt & AC_SRC_ALPHA) {
          if (const_alpha == 255u) {
            for (uint32_t x = 0u; x < chunk; ++x) dp[x] = blend_argb(dp[x], sp[x]);
          } else {
            for (uint32_t x = 0u; x < chunk; ++x) dp[x] = blend_argb_alpha(dp[x], sp[x], const_alpha);
          }
        } else if (src_compression == BI_RGB) {
          for (uint32_t x = 0u; x < chunk; ++x) dp[x] = blend_argb_constant_alpha(dp[x], sp[x], const_alpha);
        } else {
          for (uint32_t x = 0u; x < chunk; ++x) dp[x] = blend_argb_no_src_alpha(dp[x], sp[x], const_alpha);
        }
        d_va += (uint64_t)chunk * 4u;
        s_va += (uint64_t)chunk * 4u;
        rem -= chunk;
      } else {
        /* Slow path: checked single pixel via C resolver (stops immediately on fault!). */
        const DWORD dpx = kwfex_c_load_u32(d_va);
        uint32_t st = kwfex_c_last_status();
        if (st != 0u) return st;
        const DWORD spx = kwfex_c_load_u32(s_va);
        st = kwfex_c_last_status();
        if (st != 0u) return st;
        DWORD out;
        if (alpha_fmt & AC_SRC_ALPHA) {
          out = (const_alpha == 255u) ? blend_argb(dpx, spx) : blend_argb_alpha(dpx, spx, const_alpha);
        } else if (src_compression == BI_RGB) {
          out = blend_argb_constant_alpha(dpx, spx, const_alpha);
        } else {
          out = blend_argb_no_src_alpha(dpx, spx, const_alpha);
        }
        st = kwfex_c_store_u32(d_va, out);
        if (st != 0u) return st;
        d_va += 4u;
        s_va += 4u;
        rem -= 1u;
      }
    }
  }
  return 0u;
}

__attribute__((visibility("default")))
uint32_t kwfex_e_solid_32(
    uint64_t dst_va_row0,
    int32_t w,
    int32_t h,
    int32_t stride,
    uint32_t rop_and,
    uint32_t rop_xor) {
  if (w <= 0 || h <= 0 || (stride & 3) != 0) return 2u;
  const uint64_t tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);

  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    uint32_t rem = (uint32_t)w;
    while (rem > 0u) {
      const uint32_t chunk = e_page_avail_px(d_va, rem);
      uint32_t d_off = 0u;
      if (chunk > 0u &&
          e_tlb_lookup(tlb_w, tlb_ok, d_va, (uint64_t)chunk * 4u, mem_bytes, &d_off)) {
        DWORD * __restrict dp = (DWORD *)(uintptr_t)d_off;
        if (rop_and == 0u) {
          for (uint32_t x = 0u; x < chunk; ++x) dp[x] = rop_xor;
        } else {
          for (uint32_t x = 0u; x < chunk; ++x) dp[x] = (dp[x] & rop_and) ^ rop_xor;
        }
        d_va += (uint64_t)chunk * 4u;
        rem -= chunk;
      } else {
        DWORD out = rop_xor;
        if (rop_and != 0u) {
          const DWORD dpx = kwfex_c_load_u32(d_va);
          const uint32_t st = kwfex_c_last_status();
          if (st != 0u) return st;
          out = (dpx & rop_and) ^ rop_xor;
        }
        const uint32_t st = kwfex_c_store_u32(d_va, out);
        if (st != 0u) return st;
        d_va += 4u;
        rem -= 1u;
      }
    }
  }
  return 0u;
}

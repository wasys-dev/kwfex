/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Group E (Hoisted Page-Chunked Inline FastMem) — ALL 9 unmodified Wine 11.0
 * (db11d0fe) primitives.c kernels:
 *   1. kwfex_e_blend_8888   (32-bpp ARGB)
 *   2. kwfex_e_solid_32     (32-bpp fill + ROP)
 *   3. kwfex_e_copy_rect_32 (32-bpp R2_COPYPEN scanline bulk copy)
 *   4. kwfex_e_blend_32     (32-bpp RGB / bitfields)
 *   5. kwfex_e_blend_24     (24-bpp RGB, 3-byte aligned chunk clamping)
 *   6. kwfex_e_blend_555    (16-bpp xRGB555)
 *   7. kwfex_e_blend_16     (16-bpp bitfields / 565)
 *   8. kwfex_e_blend_pal8   (8-bpp indexed palette, dual nested GuestVA!)
 *   9. kwfex_e_blend_pal4   (4-bpp indexed palette, nibble RMW + dual nested GuestVA!)
 *
 * Pure zero-data-segment module importing ONLY env.memory (Amendment V1.1
 * backing=0, 0 active data segments on backing, 0 mutable globals!) +
 * kwfex_guestva runtime imports. Exports kwfex_inline_layout_info for C2/Z2.
 *
 * Safety invariants:
 *   - Runtime tlb_r_base/tlb_w_base/tlb_valid hoisted into stack locals ONLY.
 *   - Unmasked code_flag (1<<63): entry[0] != vpn routes writes to C slow path.
 *   - Same-physical-page alias overlap check: if dst & src backing spans
 *     overlap (even across distinct virtual addresses!), falls back cleanly
 *     to overlap-safe C slow path (zero corruption!).
 *   - Any TLB miss / COW_RO / unmapped / overflow / unbound CPU routes to
 *     checked C fallback and stops immediately on first fault.
 */
#include <stddef.h>
#include <stdint.h>

#define KWFEX_E_PAGE_SIZE    UINT64_C(4096)
#define KWFEX_E_PAGE_MASK    UINT64_C(4095)
#define KWFEX_E_DTLB_MASK    UINT64_C(16383)
#define KWFEX_E_AC_SRC_ALPHA UINT8_C(1)

__attribute__((import_module("kwfex_guestva"), import_name("tlb_r_base")))
extern uint64_t kwfex_tlb_r_base(void);
__attribute__((import_module("kwfex_guestva"), import_name("tlb_w_base")))
extern uint64_t kwfex_tlb_w_base(void);
__attribute__((import_module("kwfex_guestva"), import_name("tlb_valid")))
extern uint32_t kwfex_tlb_valid(void);
__attribute__((import_module("kwfex_guestva"), import_name("load_u8")))
extern uint32_t kwfex_c_load_u8(uint64_t va);
__attribute__((import_module("kwfex_guestva"), import_name("load_u16")))
extern uint32_t kwfex_c_load_u16(uint64_t va);
__attribute__((import_module("kwfex_guestva"), import_name("load_u32")))
extern uint32_t kwfex_c_load_u32(uint64_t va);
__attribute__((import_module("kwfex_guestva"), import_name("store_u8")))
extern uint32_t kwfex_c_store_u8(uint64_t va, uint32_t val);
__attribute__((import_module("kwfex_guestva"), import_name("store_u16")))
extern uint32_t kwfex_c_store_u16(uint64_t va, uint32_t val);
__attribute__((import_module("kwfex_guestva"), import_name("store_u32")))
extern uint32_t kwfex_c_store_u32(uint64_t va, uint32_t val);
__attribute__((import_module("kwfex_guestva"), import_name("last_status")))
extern uint32_t kwfex_c_last_status(void);

typedef uint8_t  BYTE;
typedef uint16_t WORD;
typedef uint32_t DWORD;

typedef struct { BYTE rgbBlue, rgbGreen, rgbRed, rgbReserved; } RGBQUAD;
typedef struct { int32_t left, top, right, bottom; } RECT;
typedef struct { int32_t x, y; } POINT;
typedef struct { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; } BLENDFUNCTION;
typedef struct { void *ptr; } kwfex_e_bits;
typedef struct {
  kwfex_e_bits bits; RECT rect; int32_t stride; uint32_t compression;
  int red_shift, green_shift, blue_shift, red_len, green_len, blue_len;
} dib_info;
#define BI_RGB       UINT32_C(0)
#define BI_BITFIELDS UINT32_C(3)
#define AC_SRC_ALPHA KWFEX_E_AC_SRC_ALPHA

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#include "wine_dib_blend_subset.inc"
#pragma clang diagnostic pop

/* Capability metadata matching Z3 #115 / C2 #118 Amendment V1.1 layout info. */
__attribute__((visibility("default")))
int32_t kwfex_inline_layout_info(int32_t idx) {
  switch (idx) {
    case 0: return -1;     /* no private memory required (zero data segments!) */
    case 1: return 0;      /* backingMemIdx = 0 (imported env.memory) */
    case 2: return 0;      /* UP32 wasm32 backing */
    case 3: return 12;     /* pageShift */
    case 4: return 16384;  /* dtlbEntries */
    case 5: return 1;      /* backingShared = true */
    case 6: return 0;      /* useMru = 0 (hoisted page-chunked Group E) */
    case 7: return 1;      /* pageSliceCap = 1 (Group E hoisted!) */
    default: return -1;
  }
}

static inline uint32_t e_min_u32(uint32_t a, uint32_t b) { return a < b ? a : b; }
static inline uint32_t e_ranges_overlap(uint32_t a_off, uint32_t a_len, uint32_t b_off, uint32_t b_len) {
  return (a_off < b_off + b_len) && (b_off < a_off + a_len);
}

static inline uint32_t e_tlb_lookup(
    uint64_t tlb_base,
    uint32_t tlb_ok,
    uint64_t va,
    uint64_t bytes_needed,
    uint64_t mem_bytes,
    uint32_t *out_off) {
  if (!tlb_ok || tlb_base == 0u || bytes_needed == 0u) return 0u;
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

static inline uint32_t e_page_avail_bytes(uint64_t va, uint32_t rem_bytes) {
  const uint32_t page_rem = (uint32_t)(KWFEX_E_PAGE_SIZE - (va & KWFEX_E_PAGE_MASK));
  return page_rem < rem_bytes ? page_rem : rem_bytes;
}

static inline uint32_t e_page_avail_px(uint64_t va, uint32_t rem_px, uint32_t px_bytes) {
  const uint32_t avail_px = (uint32_t)((KWFEX_E_PAGE_SIZE - (va & KWFEX_E_PAGE_MASK)) / px_bytes);
  return avail_px < rem_px ? avail_px : rem_px;
}

static inline DWORD e_blend_argb_dispatch(DWORD dpx, DWORD spx, uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_comp) {
  if (alpha_fmt & AC_SRC_ALPHA) {
    return (const_alpha == 255u) ? blend_argb(dpx, spx) : blend_argb_alpha(dpx, spx, const_alpha);
  }
  return (src_comp == BI_RGB)
      ? blend_argb_constant_alpha(dpx, spx, const_alpha)
      : blend_argb_no_src_alpha(dpx, spx, const_alpha);
}

/* Zero-static-memory verbatim Wine 11.0 palette match (identical to memoized rgb_lookup_colortable!). */
static inline DWORD e_rgb_to_pal_index_direct(const RGBQUAD *ct, uint32_t ct_size, DWORD r, DWORD g, DWORD b) {
  const int tr = (int)((r & 0xf8u) | 4u);
  const int tg = (int)((g & 0xf8u) | 4u);
  const int tb = (int)((b & 0xf8u) | 4u);
  DWORD best = 0u, best_diff = 0xffffffffu;
  for (uint32_t i = 0u; i < ct_size; ++i) {
    const int dr = tr - (int)ct[i].rgbRed;
    const int dg = tg - (int)ct[i].rgbGreen;
    const int db = tb - (int)ct[i].rgbBlue;
    const DWORD diff = (DWORD)(dr * dr + dg * dg + db * db);
    if (diff == 0u) return i;
    if (diff < best_diff) { best_diff = diff; best = i; }
  }
  return best;
}

static inline uint32_t e_rgb_to_pal_index_c(uint64_t ct_va, uint32_t ct_size, DWORD r, DWORD g, DWORD b, uint32_t *out_idx) {
  const int tr = (int)((r & 0xf8u) | 4u);
  const int tg = (int)((g & 0xf8u) | 4u);
  const int tb = (int)((b & 0xf8u) | 4u);
  DWORD best = 0u, best_diff = 0xffffffffu;
  for (uint32_t i = 0u; i < ct_size; ++i) {
    const DWORD q = kwfex_c_load_u32(ct_va + (uint64_t)i * 4u);
    const uint32_t st = kwfex_c_last_status();
    if (st != 0u) return st;
    const int dr = tr - (int)((q >> 16) & 0xffu);
    const int dg = tg - (int)((q >> 8) & 0xffu);
    const int db = tb - (int)(q & 0xffu);
    const DWORD diff = (DWORD)(dr * dr + dg * dg + db * db);
    if (diff == 0u) { *out_idx = i; return 0u; }
    if (diff < best_diff) { best_diff = diff; best = i; }
  }
  *out_idx = best;
  return 0u;
}

/* 1. blend_rects_8888 */
__attribute__((visibility("default")))
uint32_t kwfex_e_blend_8888(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t stride,
    uint8_t const_alpha, uint8_t alpha_fmt, uint32_t src_compression) {
  if (w <= 0 || h <= 0 || (stride & 3) != 0) return 2u;
  const uint64_t tlb_r = kwfex_tlb_r_base(), tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    uint32_t rem = (uint32_t)w;
    while (rem > 0u) {
      const uint32_t chunk = e_min_u32(e_page_avail_px(d_va, rem, 4u), e_page_avail_px(s_va, rem, 4u));
      const uint32_t cbytes = chunk * 4u;
      uint32_t d_off = 0u, s_off = 0u;
      if (chunk > 0u &&
          e_tlb_lookup(tlb_w, tlb_ok, d_va, cbytes, mem_bytes, &d_off) &&
          e_tlb_lookup(tlb_r, tlb_ok, s_va, cbytes, mem_bytes, &s_off) &&
          !e_ranges_overlap(d_off, cbytes, s_off, cbytes)) {
        DWORD * __restrict dp = (DWORD *)(uintptr_t)d_off;
        const DWORD * __restrict sp = (const DWORD *)(uintptr_t)s_off;
        if (alpha_fmt & AC_SRC_ALPHA) {
          if (const_alpha == 255u) for (uint32_t x = 0u; x < chunk; ++x) dp[x] = blend_argb(dp[x], sp[x]);
          else for (uint32_t x = 0u; x < chunk; ++x) dp[x] = blend_argb_alpha(dp[x], sp[x], const_alpha);
        } else if (src_compression == BI_RGB) {
          for (uint32_t x = 0u; x < chunk; ++x) dp[x] = blend_argb_constant_alpha(dp[x], sp[x], const_alpha);
        } else {
          for (uint32_t x = 0u; x < chunk; ++x) dp[x] = blend_argb_no_src_alpha(dp[x], sp[x], const_alpha);
        }
        d_va += cbytes; s_va += cbytes; rem -= chunk;
      } else {
        const DWORD dpx = kwfex_c_load_u32(d_va); uint32_t st = kwfex_c_last_status(); if (st) return st;
        const DWORD spx = kwfex_c_load_u32(s_va); st = kwfex_c_last_status(); if (st) return st;
        st = kwfex_c_store_u32(d_va, e_blend_argb_dispatch(dpx, spx, const_alpha, alpha_fmt, src_compression));
        if (st) return st;
        d_va += 4u; s_va += 4u; rem -= 1u;
      }
    }
  }
  return 0u;
}

/* 2. solid_rects_32 */
__attribute__((visibility("default")))
uint32_t kwfex_e_solid_32(uint64_t dst_va_row0, int32_t w, int32_t h, int32_t stride, uint32_t rop_and, uint32_t rop_xor) {
  if (w <= 0 || h <= 0 || (stride & 3) != 0) return 2u;
  const uint64_t tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)stride);
    uint32_t rem = (uint32_t)w;
    while (rem > 0u) {
      const uint32_t chunk = e_page_avail_px(d_va, rem, 4u);
      const uint32_t cbytes = chunk * 4u;
      uint32_t d_off = 0u;
      if (chunk > 0u && e_tlb_lookup(tlb_w, tlb_ok, d_va, cbytes, mem_bytes, &d_off)) {
        DWORD * __restrict dp = (DWORD *)(uintptr_t)d_off;
        if (rop_and == 0u) for (uint32_t x = 0u; x < chunk; ++x) dp[x] = rop_xor;
        else for (uint32_t x = 0u; x < chunk; ++x) dp[x] = (dp[x] & rop_and) ^ rop_xor;
        d_va += cbytes; rem -= chunk;
      } else {
        DWORD out = rop_xor;
        if (rop_and != 0u) {
          const DWORD dpx = kwfex_c_load_u32(d_va); uint32_t st = kwfex_c_last_status(); if (st) return st;
          out = (dpx & rop_and) ^ rop_xor;
        }
        const uint32_t st = kwfex_c_store_u32(d_va, out); if (st) return st;
        d_va += 4u; rem -= 1u;
      }
    }
  }
  return 0u;
}

/* 3. copy_rect_32 (R2_COPYPEN / SRCCOPY, bidirectional alias-overlap-safe!) */
__attribute__((visibility("default")))
uint32_t kwfex_e_copy_rect_32(uint64_t dst_va_row0, uint64_t src_va_row0, int32_t w, int32_t h, int32_t d_stride, int32_t s_stride) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2u;
  const uint64_t tlb_r = kwfex_tlb_r_base(), tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);
  const uint32_t row_bytes = (uint32_t)w * 4u;
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    uint32_t rem = row_bytes;
    while (rem > 0u) {
      const uint32_t chunk = e_min_u32(e_page_avail_bytes(d_va, rem), e_page_avail_bytes(s_va, rem));
      uint32_t d_off = 0u, s_off = 0u;
      const uint32_t d_ok = (chunk > 0u) ? e_tlb_lookup(tlb_w, tlb_ok, d_va, chunk, mem_bytes, &d_off) : 0u;
      const uint32_t s_ok = (chunk > 0u) ? e_tlb_lookup(tlb_r, tlb_ok, s_va, chunk, mem_bytes, &s_off) : 0u;
      if (d_ok && s_ok && !e_ranges_overlap(d_off, chunk, s_off, chunk)) {
        uint8_t * __restrict dp = (uint8_t *)(uintptr_t)d_off;
        const uint8_t * __restrict sp = (const uint8_t *)(uintptr_t)s_off;
        for (uint32_t i = 0u; i < chunk; ++i) dp[i] = sp[i];
        d_va += chunk; s_va += chunk; rem -= chunk;
      } else if (d_ok && s_ok && d_off > s_off) {
        /* Same-physical-page overlap with dst > src: copy backward via checked C! */
        uint32_t back = chunk;
        while (back > 0u) {
          const uint32_t step = (back >= 4u) ? 4u : 1u;
          back -= step;
          if (step == 4u) {
            const DWORD v = kwfex_c_load_u32(s_va + back); uint32_t st = kwfex_c_last_status(); if (st) return st;
            st = kwfex_c_store_u32(d_va + back, v); if (st) return st;
          } else {
            const uint32_t v = kwfex_c_load_u8(s_va + back); uint32_t st = kwfex_c_last_status(); if (st) return st;
            st = kwfex_c_store_u8(d_va + back, v); if (st) return st;
          }
        }
        d_va += chunk; s_va += chunk; rem -= chunk;
      } else {
        const uint32_t step = (rem >= 4u) ? 4u : 1u;
        if (step == 4u) {
          const DWORD v = kwfex_c_load_u32(s_va); uint32_t st = kwfex_c_last_status(); if (st) return st;
          st = kwfex_c_store_u32(d_va, v); if (st) return st;
        } else {
          const uint32_t v = kwfex_c_load_u8(s_va); uint32_t st = kwfex_c_last_status(); if (st) return st;
          st = kwfex_c_store_u8(d_va, v); if (st) return st;
        }
        d_va += step; s_va += step; rem -= step;
      }
    }
  }
  return 0u;
}

/* 4. blend_rects_32 (888 & arbitrary bitfields) */
__attribute__((visibility("default")))
uint32_t kwfex_e_blend_32(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (d_stride & 3) != 0 || (s_stride & 3) != 0) return 2u;
  const uint64_t tlb_r = kwfex_tlb_r_base(), tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  const dib_info dst_meta = { { NULL }, { 0, 0, w, h }, d_stride, BI_BITFIELDS, r_shift, g_shift, b_shift, r_len, g_len, b_len };
  const int is_888 = (r_len == 8 && g_len == 8 && b_len == 8);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    uint32_t rem = (uint32_t)w;
    while (rem > 0u) {
      const uint32_t chunk = e_min_u32(e_page_avail_px(d_va, rem, 4u), e_page_avail_px(s_va, rem, 4u));
      const uint32_t cbytes = chunk * 4u;
      uint32_t d_off = 0u, s_off = 0u;
      if (chunk > 0u &&
          e_tlb_lookup(tlb_w, tlb_ok, d_va, cbytes, mem_bytes, &d_off) &&
          e_tlb_lookup(tlb_r, tlb_ok, s_va, cbytes, mem_bytes, &s_off) &&
          !e_ranges_overlap(d_off, cbytes, s_off, cbytes)) {
        DWORD * __restrict dp = (DWORD *)(uintptr_t)d_off;
        const DWORD * __restrict sp = (const DWORD *)(uintptr_t)s_off;
        if (is_888) {
          for (uint32_t x = 0u; x < chunk; ++x) {
            const DWORD val = blend_rgb(dp[x] >> r_shift, dp[x] >> g_shift, dp[x] >> b_shift, sp[x], bf);
            dp[x] = ((val & 0xffu) << b_shift) | (((val >> 8) & 0xffu) << g_shift) | (((val >> 16) & 0xffu) << r_shift);
          }
        } else {
          for (uint32_t x = 0u; x < chunk; ++x) {
            const DWORD val = blend_rgb(get_field(dp[x], r_shift, r_len), get_field(dp[x], g_shift, g_len), get_field(dp[x], b_shift, b_len), sp[x], bf);
            dp[x] = rgb_to_pixel_masks(&dst_meta, val >> 16, val >> 8, val);
          }
        }
        d_va += cbytes; s_va += cbytes; rem -= chunk;
      } else {
        const DWORD dpx = kwfex_c_load_u32(d_va); uint32_t st = kwfex_c_last_status(); if (st) return st;
        const DWORD spx = kwfex_c_load_u32(s_va); st = kwfex_c_last_status(); if (st) return st;
        DWORD out;
        if (is_888) {
          const DWORD val = blend_rgb(dpx >> r_shift, dpx >> g_shift, dpx >> b_shift, spx, bf);
          out = ((val & 0xffu) << b_shift) | (((val >> 8) & 0xffu) << g_shift) | (((val >> 16) & 0xffu) << r_shift);
        } else {
          const DWORD val = blend_rgb(get_field(dpx, r_shift, r_len), get_field(dpx, g_shift, g_len), get_field(dpx, b_shift, b_len), spx, bf);
          out = rgb_to_pixel_masks(&dst_meta, val >> 16, val >> 8, val);
        }
        st = kwfex_c_store_u32(d_va, out); if (st) return st;
        d_va += 4u; s_va += 4u; rem -= 1u;
      }
    }
  }
  return 0u;
}

/* 5. blend_rects_24 */
__attribute__((visibility("default")))
uint32_t kwfex_e_blend_24(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0) return 2u;
  const uint64_t tlb_r = kwfex_tlb_r_base(), tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    uint32_t rem = (uint32_t)w;
    while (rem > 0u) {
      const uint32_t chunk = e_min_u32(e_page_avail_px(d_va, rem, 3u), e_page_avail_px(s_va, rem, 4u));
      uint32_t d_off = 0u, s_off = 0u;
      if (chunk > 0u &&
          e_tlb_lookup(tlb_w, tlb_ok, d_va, chunk * 3u, mem_bytes, &d_off) &&
          e_tlb_lookup(tlb_r, tlb_ok, s_va, chunk * 4u, mem_bytes, &s_off) &&
          !e_ranges_overlap(d_off, chunk * 3u, s_off, chunk * 4u)) {
        BYTE * __restrict dp = (BYTE *)(uintptr_t)d_off;
        const DWORD * __restrict sp = (const DWORD *)(uintptr_t)s_off;
        for (uint32_t x = 0u; x < chunk; ++x) {
          const DWORD val = blend_rgb(dp[x * 3u + 2u], dp[x * 3u + 1u], dp[x * 3u], sp[x], bf);
          dp[x * 3u] = (BYTE)val; dp[x * 3u + 1u] = (BYTE)(val >> 8); dp[x * 3u + 2u] = (BYTE)(val >> 16);
        }
        d_va += chunk * 3u; s_va += chunk * 4u; rem -= chunk;
      } else {
        const BYTE d0 = (BYTE)kwfex_c_load_u8(d_va); uint32_t st = kwfex_c_last_status(); if (st) return st;
        const BYTE d1 = (BYTE)kwfex_c_load_u8(d_va + 1u); st = kwfex_c_last_status(); if (st) return st;
        const BYTE d2 = (BYTE)kwfex_c_load_u8(d_va + 2u); st = kwfex_c_last_status(); if (st) return st;
        const DWORD spx = kwfex_c_load_u32(s_va); st = kwfex_c_last_status(); if (st) return st;
        const DWORD val = blend_rgb(d2, d1, d0, spx, bf);
        st = kwfex_c_store_u8(d_va, val & 0xffu); if (st) return st;
        st = kwfex_c_store_u8(d_va + 1u, (val >> 8) & 0xffu); if (st) return st;
        st = kwfex_c_store_u8(d_va + 2u, (val >> 16) & 0xffu); if (st) return st;
        d_va += 3u; s_va += 4u; rem -= 1u;
      }
    }
  }
  return 0u;
}

/* 6. blend_rects_555 */
__attribute__((visibility("default")))
uint32_t kwfex_e_blend_555(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (d_stride & 1) != 0 || (s_stride & 3) != 0) return 2u;
  const uint64_t tlb_r = kwfex_tlb_r_base(), tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    uint32_t rem = (uint32_t)w;
    while (rem > 0u) {
      const uint32_t chunk = e_min_u32(e_page_avail_px(d_va, rem, 2u), e_page_avail_px(s_va, rem, 4u));
      uint32_t d_off = 0u, s_off = 0u;
      if (chunk > 0u &&
          e_tlb_lookup(tlb_w, tlb_ok, d_va, chunk * 2u, mem_bytes, &d_off) &&
          e_tlb_lookup(tlb_r, tlb_ok, s_va, chunk * 4u, mem_bytes, &s_off) &&
          !e_ranges_overlap(d_off, chunk * 2u, s_off, chunk * 4u)) {
        WORD * __restrict dp = (WORD *)(uintptr_t)d_off;
        const DWORD * __restrict sp = (const DWORD *)(uintptr_t)s_off;
        for (uint32_t x = 0u; x < chunk; ++x) {
          const DWORD d = dp[x];
          const DWORD val = blend_rgb(((d >> 7) & 0xf8u) | ((d >> 12) & 0x07u), ((d >> 2) & 0xf8u) | ((d >> 7) & 0x07u), ((d << 3) & 0xf8u) | ((d >> 2) & 0x07u), sp[x], bf);
          dp[x] = (WORD)(((val >> 9) & 0x7c00u) | ((val >> 6) & 0x03e0u) | ((val >> 3) & 0x001fu));
        }
        d_va += chunk * 2u; s_va += chunk * 4u; rem -= chunk;
      } else {
        const DWORD d = kwfex_c_load_u16(d_va); uint32_t st = kwfex_c_last_status(); if (st) return st;
        const DWORD spx = kwfex_c_load_u32(s_va); st = kwfex_c_last_status(); if (st) return st;
        const DWORD val = blend_rgb(((d >> 7) & 0xf8u) | ((d >> 12) & 0x07u), ((d >> 2) & 0xf8u) | ((d >> 7) & 0x07u), ((d << 3) & 0xf8u) | ((d >> 2) & 0x07u), spx, bf);
        st = kwfex_c_store_u16(d_va, ((val >> 9) & 0x7c00u) | ((val >> 6) & 0x03e0u) | ((val >> 3) & 0x001fu));
        if (st) return st;
        d_va += 2u; s_va += 4u; rem -= 1u;
      }
    }
  }
  return 0u;
}

/* 7. blend_rects_16 (bitfields / 565) */
__attribute__((visibility("default")))
uint32_t kwfex_e_blend_16(
    uint64_t dst_va_row0, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    int32_t r_shift, int32_t g_shift, int32_t b_shift,
    int32_t r_len, int32_t g_len, int32_t b_len,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || (d_stride & 1) != 0 || (s_stride & 3) != 0) return 2u;
  const uint64_t tlb_r = kwfex_tlb_r_base(), tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  const dib_info dst_meta = { { NULL }, { 0, 0, w, h }, d_stride, BI_BITFIELDS, r_shift, g_shift, b_shift, r_len, g_len, b_len };
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    uint32_t rem = (uint32_t)w;
    while (rem > 0u) {
      const uint32_t chunk = e_min_u32(e_page_avail_px(d_va, rem, 2u), e_page_avail_px(s_va, rem, 4u));
      uint32_t d_off = 0u, s_off = 0u;
      if (chunk > 0u &&
          e_tlb_lookup(tlb_w, tlb_ok, d_va, chunk * 2u, mem_bytes, &d_off) &&
          e_tlb_lookup(tlb_r, tlb_ok, s_va, chunk * 4u, mem_bytes, &s_off) &&
          !e_ranges_overlap(d_off, chunk * 2u, s_off, chunk * 4u)) {
        WORD * __restrict dp = (WORD *)(uintptr_t)d_off;
        const DWORD * __restrict sp = (const DWORD *)(uintptr_t)s_off;
        for (uint32_t x = 0u; x < chunk; ++x) {
          const DWORD d = dp[x];
          const DWORD val = blend_rgb(get_field(d, r_shift, r_len), get_field(d, g_shift, g_len), get_field(d, b_shift, b_len), sp[x], bf);
          dp[x] = (WORD)rgb_to_pixel_masks(&dst_meta, val >> 16, val >> 8, val);
        }
        d_va += chunk * 2u; s_va += chunk * 4u; rem -= chunk;
      } else {
        const DWORD d = kwfex_c_load_u16(d_va); uint32_t st = kwfex_c_last_status(); if (st) return st;
        const DWORD spx = kwfex_c_load_u32(s_va); st = kwfex_c_last_status(); if (st) return st;
        const DWORD val = blend_rgb(get_field(d, r_shift, r_len), get_field(d, g_shift, g_len), get_field(d, b_shift, b_len), spx, bf);
        st = kwfex_c_store_u16(d_va, rgb_to_pixel_masks(&dst_meta, val >> 16, val >> 8, val));
        if (st) return st;
        d_va += 2u; s_va += 4u; rem -= 1u;
      }
    }
  }
  return 0u;
}

/* 8. blend_rects_pal8 (dual nested GuestVA: bits_va + color_table_va!) */
__attribute__((visibility("default")))
uint32_t kwfex_e_blend_pal8(
    uint64_t dst_va_row0, uint64_t ct_va, uint32_t ct_size, uint64_t src_va_row0,
    int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (w <= 0 || h <= 0 || ct_size == 0u || ct_size > 256u) return 2u;
  const uint64_t tlb_r = kwfex_tlb_r_base(), tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  uint32_t ct_off = 0u;
  const uint32_t ct_bytes = ct_size * 4u;
  const uint32_t ct_fast = e_tlb_lookup(tlb_r, tlb_ok, ct_va, ct_bytes, mem_bytes, &ct_off);
  for (int32_t y = 0; y < h; ++y) {
    uint64_t d_va = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride);
    uint64_t s_va = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    uint32_t rem = (uint32_t)w;
    while (rem > 0u) {
      const uint32_t chunk = e_min_u32(e_page_avail_px(d_va, rem, 1u), e_page_avail_px(s_va, rem, 4u));
      uint32_t d_off = 0u, s_off = 0u;
      if (ct_fast && chunk > 0u &&
          e_tlb_lookup(tlb_w, tlb_ok, d_va, chunk, mem_bytes, &d_off) &&
          e_tlb_lookup(tlb_r, tlb_ok, s_va, chunk * 4u, mem_bytes, &s_off) &&
          !e_ranges_overlap(d_off, chunk, s_off, chunk * 4u) &&
          !e_ranges_overlap(d_off, chunk, ct_off, ct_bytes)) {
        BYTE * __restrict dp = (BYTE *)(uintptr_t)d_off;
        const DWORD * __restrict sp = (const DWORD *)(uintptr_t)s_off;
        const RGBQUAD * __restrict ct = (const RGBQUAD *)(uintptr_t)ct_off;
        for (uint32_t x = 0u; x < chunk; ++x) {
          const RGBQUAD rgb = ct[dp[x]];
          const DWORD val = blend_rgb(rgb.rgbRed, rgb.rgbGreen, rgb.rgbBlue, sp[x], bf);
          dp[x] = (BYTE)e_rgb_to_pal_index_direct(ct, ct_size, val >> 16, val >> 8, val);
        }
        d_va += chunk; s_va += chunk * 4u; rem -= chunk;
      } else {
        const BYTE idx = (BYTE)kwfex_c_load_u8(d_va); uint32_t st = kwfex_c_last_status(); if (st) return st;
        const DWORD q = kwfex_c_load_u32(ct_va + (uint64_t)idx * 4u); st = kwfex_c_last_status(); if (st) return st;
        const DWORD spx = kwfex_c_load_u32(s_va); st = kwfex_c_last_status(); if (st) return st;
        const DWORD val = blend_rgb((BYTE)((q >> 16) & 0xffu), (BYTE)((q >> 8) & 0xffu), (BYTE)(q & 0xffu), spx, bf);
        uint32_t out_idx = 0u;
        st = e_rgb_to_pal_index_c(ct_va, ct_size, val >> 16, val >> 8, val, &out_idx); if (st) return st;
        st = kwfex_c_store_u8(d_va, out_idx); if (st) return st;
        d_va += 1u; s_va += 4u; rem -= 1u;
      }
    }
  }
  return 0u;
}

/* 9. blend_rects_pal4 (odd/even nibble RMW + dual nested GuestVA!) */
__attribute__((visibility("default")))
uint32_t kwfex_e_blend_pal4(
    uint64_t dst_va_row0, uint64_t ct_va, uint32_t ct_size, uint64_t src_va_row0,
    int32_t left, int32_t w, int32_t h, int32_t d_stride, int32_t s_stride,
    uint8_t const_alpha, uint8_t alpha_fmt) {
  if (left < 0 || w <= 0 || h <= 0 || ct_size == 0u || ct_size > 16u) return 2u;
  const uint64_t tlb_r = kwfex_tlb_r_base(), tlb_w = kwfex_tlb_w_base();
  const uint32_t tlb_ok = kwfex_tlb_valid();
  const uint64_t mem_bytes = (uint64_t)__builtin_wasm_memory_size(0) * UINT64_C(65536);
  const BLENDFUNCTION bf = { 0, 0, const_alpha, alpha_fmt };
  uint32_t ct_off = 0u;
  const uint32_t ct_bytes = ct_size * 4u;
  const uint32_t ct_fast = e_tlb_lookup(tlb_r, tlb_ok, ct_va, ct_bytes, mem_bytes, &ct_off);
  for (int32_t y = 0; y < h; ++y) {
    const uint64_t d_base = dst_va_row0 + (uint64_t)((int64_t)y * (int64_t)d_stride + (int64_t)(left / 2));
    const uint64_t s_base = src_va_row0 + (uint64_t)((int64_t)y * (int64_t)s_stride);
    const uint32_t d_span = (uint32_t)(((left + w + 1) / 2) - (left / 2));
    uint32_t d_off = 0u, s_off = 0u;
    if (ct_fast &&
        e_tlb_lookup(tlb_w, tlb_ok, d_base, d_span, mem_bytes, &d_off) &&
        e_tlb_lookup(tlb_r, tlb_ok, s_base, (uint32_t)w * 4u, mem_bytes, &s_off) &&
        !e_ranges_overlap(d_off, d_span, s_off, (uint32_t)w * 4u) &&
        !e_ranges_overlap(d_off, d_span, ct_off, ct_bytes)) {
      BYTE * __restrict dp = (BYTE *)(uintptr_t)d_off;
      const DWORD * __restrict sp = (const DWORD *)(uintptr_t)s_off;
      const RGBQUAD * __restrict ct = (const RGBQUAD *)(uintptr_t)ct_off;
      for (int32_t j = 0, x = left & 1; j < w; ++j, ++x) {
        const uint32_t bi = (uint32_t)(x / 2);
        const BYTE cur = dp[bi];
        const DWORD idx = ((x & 1) ? cur : (cur >> 4)) & 0x0fu;
        const RGBQUAD rgb = ct[idx];
        DWORD val = blend_rgb(rgb.rgbRed, rgb.rgbGreen, rgb.rgbBlue, sp[j], bf);
        val = e_rgb_to_pal_index_direct(ct, ct_size, val >> 16, val >> 8, val);
        dp[bi] = (x & 1) ? (BYTE)(val | (cur & 0xf0u)) : (BYTE)((val << 4) | (cur & 0x0fu));
      }
    } else {
      for (int32_t j = 0, x = left & 1; j < w; ++j, ++x) {
        const uint64_t dva = d_base + (uint64_t)(x / 2);
        const BYTE cur = (BYTE)kwfex_c_load_u8(dva); uint32_t st = kwfex_c_last_status(); if (st) return st;
        const DWORD idx = ((x & 1) ? cur : (cur >> 4)) & 0x0fu;
        const DWORD q = kwfex_c_load_u32(ct_va + (uint64_t)idx * 4u); st = kwfex_c_last_status(); if (st) return st;
        const DWORD spx = kwfex_c_load_u32(s_base + (uint64_t)j * 4u); st = kwfex_c_last_status(); if (st) return st;
        DWORD val = blend_rgb((BYTE)((q >> 16) & 0xffu), (BYTE)((q >> 8) & 0xffu), (BYTE)(q & 0xffu), spx, bf);
        uint32_t out_idx = 0u;
        st = e_rgb_to_pal_index_c(ct_va, ct_size, val >> 16, val >> 8, val, &out_idx); if (st) return st;
        st = kwfex_c_store_u8(dva, (x & 1) ? (out_idx | (cur & 0xf0u)) : ((out_idx << 4) | (cur & 0x0fu)));
        if (st) return st;
      }
    }
  }
  return 0u;
}

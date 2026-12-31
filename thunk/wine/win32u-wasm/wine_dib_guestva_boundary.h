/* SPDX-License-Identifier: MIT */
/*
 * Wine DIB GuestVA boundary classification & pointer-width spec for generic
 * C1 (frontend) -> Z3 (inline paged FastMem D) lowering (GUESTVA-INLINE-1231).
 *
 * Matches handoffs/cold-ir/GUESTVA-INLINE-CONTRACT-V1.md §2.1 verbatim:
 *   - Private container descriptors (`dib_info`, `RECT`, `POINT`, `BLENDFUNCTION`)
 *     live in Wasm private memory (`memory 0`) with native wasm32 loads/stores.
 *   - Guest pixel root pointers (`dst->bits.ptr`, `src->bits.ptr`) preserve full
 *     64-bit unsigned GuestVA width (`uint64_t` / `kwfex_guest_va_t`) — NEVER
 *     narrowed to a 32-bit wasm32 pointer before lowering!
 *   - Signed row strides (`int32_t`, positive = top-down, negative = bottom-up)
 *     are widened to `int64_t` when forming pixel effective addresses
 *     (`row0_va + (int64_t)y * (int64_t)stride + (int64_t)x * 4`).
 *   - NO bespoke pixel-loop translation, NO whole-surface contiguity
 *     requirement, and NO new staging design — unchanged Wine primitives.c
 *     `blend_rects_8888` & `blend_rects_32` consume these typed roots once
 *     C1/Z3 emit both C (checked per-access) and D (inline paged FastMem).
 */
#ifndef KWFEX_WINE_DIB_GUESTVA_BOUNDARY_H
#define KWFEX_WINE_DIB_GUESTVA_BOUNDARY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Explicit address-space & provenance tags (matches C1 frontend contract). */
#define KWFEX_AS_PRIVATE_MEM0     UINT32_C(0)
#define KWFEX_AS_GUEST_VA         UINT32_C(1)

/* Access-mode provenance per pointer root. */
#define KWFEX_GVA_ACCESS_READ     UINT32_C(1)
#define KWFEX_GVA_ACCESS_WRITE    UINT32_C(2)
#define KWFEX_GVA_ACCESS_RW       (KWFEX_GVA_ACCESS_READ | KWFEX_GVA_ACCESS_WRITE)

/* Never narrow x86-64 guest pointers to wasm32 void* before lowering. */
typedef uint64_t kwfex_guest_va_t;

#if defined(__cplusplus)
#define KWFEX_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define KWFEX_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/*
 * Private container struct (`memory 0`) holding nested 64-bit guest pointer
 * fields (specifically matching GUESTVA-INLINE-1231's nested-field requirement:
 * "a private descriptor can hold a 64-bit guest field; a pointer loaded from
 * that field must not be narrowed to a wasm32 C pointer before lowering").
 */
typedef struct kwfex_wine_dib_guest_info_v1 {
  /* GuestVA root fields (address space 1, ALWAYS 64-bit wide!). */
  kwfex_guest_va_t bits_va;          /* +0:  dst->bits.ptr (RW) or src->bits.ptr (RO) */
  kwfex_guest_va_t color_table_va;   /* +8:  optional RGBQUAD* guest VA (0 for 32-bpp) */

  /* Private descriptor metadata (address space 0, native wasm32 accesses). */
  int32_t  bit_count;                /* +16: 32 for blend_rects_8888 / blend_rects_32 */
  int32_t  width;                    /* +20 */
  int32_t  height;                   /* +24 */
  int32_t  stride;                   /* +28: SIGNED bytes/row (+ top-down, - bottom-up) */
  uint32_t compression;              /* +32: BI_RGB (0) or BI_BITFIELDS (3) */
  uint32_t red_mask;                 /* +36 */
  uint32_t green_mask;               /* +40 */
  uint32_t blue_mask;                /* +44 */
  int32_t  red_shift;                /* +48 */
  int32_t  green_shift;              /* +52 */
  int32_t  blue_shift;               /* +56 */
  int32_t  red_len;                  /* +60 */
  int32_t  green_len;                /* +64 */
  int32_t  blue_len;                 /* +68 */
  uint32_t access_perms;             /* +72: KWFEX_GVA_ACCESS_READ (src) or RW (dst) */
  uint32_t reserved;                 /* +76: must be 0 */
} kwfex_wine_dib_guest_info_v1;

/* Exact signed-stride 32-bpp effective address calculation (NO 32-bit truncation!). */
static inline kwfex_guest_va_t kwfex_wine_pixel_va_32(
    const kwfex_wine_dib_guest_info_v1 *dib,
    int32_t x,
    int32_t y) {
  const int64_t delta = (int64_t)y * (int64_t)dib->stride + (int64_t)x * 4;
  return (kwfex_guest_va_t)((uint64_t)dib->bits_va + (uint64_t)delta);
}

KWFEX_STATIC_ASSERT(sizeof(kwfex_guest_va_t) == 8u, "guest VA must remain 64-bit");
KWFEX_STATIC_ASSERT(sizeof(kwfex_wine_dib_guest_info_v1) == 80u, "guest_info_v1 must be 80 bytes");
KWFEX_STATIC_ASSERT(offsetof(kwfex_wine_dib_guest_info_v1, bits_va) == 0u, "bits_va offset");
KWFEX_STATIC_ASSERT(offsetof(kwfex_wine_dib_guest_info_v1, color_table_va) == 8u, "color_table_va offset");
KWFEX_STATIC_ASSERT(offsetof(kwfex_wine_dib_guest_info_v1, stride) == 28u, "stride offset");
KWFEX_STATIC_ASSERT(offsetof(kwfex_wine_dib_guest_info_v1, access_perms) == 72u, "access_perms offset");

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_WINE_DIB_GUESTVA_BOUNDARY_H */

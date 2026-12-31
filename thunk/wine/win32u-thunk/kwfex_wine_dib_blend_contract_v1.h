/* SPDX-License-Identifier: MIT
 * Coordinator-frozen shared wire & descriptor contract V1 for Wine 11.0
 * win32u DIB AlphaBlend Wasm thunk (WINE-WIN32U-ALPHABLEND-CONTRACT-V1.md).
 * Upstream Wine pin: wine-mirror/wine @ db11d0fe6a169c457e23d007e20404643d067aa8.
 *
 * Little-endian, explicit fixed widths, unsigned 64-bit guest VAs ONLY.
 * NO Wine internal structs, handles, or function pointers cross this boundary.
 */
#ifndef KWFEX_WINE_DIB_BLEND_CONTRACT_V1_H
#define KWFEX_WINE_DIB_BLEND_CONTRACT_V1_H

#include <stddef.h>
#include <stdint.h>

#define KWFEX_FT_OP_WINE_DIB_BLEND_RECTS 4u

#define KWFEX_WINE_DIB_BLEND_8888 1u /* primitives.c:4685 blend_rects_8888 */
#define KWFEX_WINE_DIB_BLEND_32   2u /* primitives.c:4717 blend_rects_32 */

#define KWFEX_WINE_BLEND_OK                   0u
#define KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED 1u
#define KWFEX_WINE_BLEND_ERR_INVALID_ARG      2u
#define KWFEX_WINE_BLEND_ERR_GUEST_FAULT      3u

#define KWFEX_WINE_BLEND_MAGIC     0x44424c4eu /* "NLBD" LE */
#define KWFEX_WINE_BLEND_VERSION   1u
#define KWFEX_WINE_BLEND_MAX_RECTS 256u

#define KWFEX_WINE_BLEND_FLAG_FASTMEM 1u /* bit 0: opt-in scoped FastMem */

struct kwfex_wine_dib_surface_v1 {
    uint64_t bits_va;       /* +0:  row 0 guest VA (NEVER truncated to 32-bit) */
    int32_t  width;         /* +8:  surface width in pixels (> 0) */
    int32_t  height;        /* +12: surface height in pixels (> 0) */
    int32_t  stride;        /* +16: SIGNED row stride bytes (+ top-down, - bottom-up) */
    uint32_t bit_count;     /* +20: must be 32 */
    uint32_t compression;   /* +24: BI_RGB (0) or BI_BITFIELDS (3) */
    uint32_t red_mask;      /* +28 */
    uint32_t green_mask;    /* +32 */
    uint32_t blue_mask;     /* +36 */
    uint8_t  red_shift;     /* +40: 0..31 */
    uint8_t  green_shift;   /* +41: 0..31 */
    uint8_t  blue_shift;    /* +42: 0..31 */
    uint8_t  red_len;       /* +43: 0..8 */
    uint8_t  green_len;     /* +44: 0..8 */
    uint8_t  blue_len;      /* +45: 0..8 */
    uint16_t reserved;      /* +46: must be 0 */
};

struct kwfex_wine_rect_v1 {
    int32_t left;           /* +0 */
    int32_t top;            /* +4 */
    int32_t right;          /* +8 */
    int32_t bottom;         /* +12 */
};

struct kwfex_wine_blend_req_v1 {
    uint32_t magic;                 /* +0:  KWFEX_WINE_BLEND_MAGIC */
    uint32_t version;               /* +4:  KWFEX_WINE_BLEND_VERSION */
    uint32_t variant;               /* +8:  1 (8888) or 2 (32) */
    uint32_t num_rects;             /* +12: 0..256 */
    uint64_t rects_va;              /* +16: guest VA of kwfex_wine_rect_v1[num_rects] */
    int32_t  offset_x;              /* +24: src_rect->left - dst_rect->left */
    int32_t  offset_y;              /* +28: src_rect->top - dst_rect->top */
    uint8_t  blend_op;              /* +32: AC_SRC_OVER (0) */
    uint8_t  blend_flags;           /* +33: 0 */
    uint8_t  source_constant_alpha; /* +34: 0..255 */
    uint8_t  alpha_format;          /* +35: 0 or AC_SRC_ALPHA (1) */
    uint32_t flags;                 /* +36: 0=Mixed MM, bit0=opt-in FastMem */
    struct kwfex_wine_dib_surface_v1 dst; /* +40 (48 bytes) */
    struct kwfex_wine_dib_surface_v1 src; /* +88 (48 bytes) */
};

_Static_assert(sizeof(struct kwfex_wine_dib_surface_v1) == 48, "surface_v1 must be 48 bytes");
_Static_assert(offsetof(struct kwfex_wine_dib_surface_v1, bits_va) == 0, "surface.bits_va offset");
_Static_assert(offsetof(struct kwfex_wine_dib_surface_v1, stride) == 16, "surface.stride offset");
_Static_assert(offsetof(struct kwfex_wine_dib_surface_v1, red_shift) == 40, "surface.red_shift offset");
_Static_assert(offsetof(struct kwfex_wine_dib_surface_v1, reserved) == 46, "surface.reserved offset");

_Static_assert(sizeof(struct kwfex_wine_rect_v1) == 16, "rect_v1 must be 16 bytes");
_Static_assert(offsetof(struct kwfex_wine_rect_v1, bottom) == 12, "rect.bottom offset");

_Static_assert(sizeof(struct kwfex_wine_blend_req_v1) == 136, "blend_req_v1 must be 136 bytes");
_Static_assert(offsetof(struct kwfex_wine_blend_req_v1, rects_va) == 16, "req.rects_va offset");
_Static_assert(offsetof(struct kwfex_wine_blend_req_v1, offset_x) == 24, "req.offset_x offset");
_Static_assert(offsetof(struct kwfex_wine_blend_req_v1, blend_op) == 32, "req.blend_op offset");
_Static_assert(offsetof(struct kwfex_wine_blend_req_v1, flags) == 36, "req.flags offset");
_Static_assert(offsetof(struct kwfex_wine_blend_req_v1, dst) == 40, "req.dst offset");
_Static_assert(offsetof(struct kwfex_wine_blend_req_v1, src) == 88, "req.src offset");

#endif /* KWFEX_WINE_DIB_BLEND_CONTRACT_V1_H */

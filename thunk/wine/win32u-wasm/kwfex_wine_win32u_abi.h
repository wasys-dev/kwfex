/* SPDX-License-Identifier: MIT */
/*
 * Frozen binding contract for Wine 11.0 (db11d0fe6a169c457e23d007e20404643d067aa8)
 * win32u DIB AlphaBlend resident Wasm component.
 * Matches handoffs/cold-ir/WINE-WIN32U-ALPHABLEND-CONTRACT-V1.md verbatim.
 *
 * Pure MIT wire header (contains zero Wine LGPL implementation code).
 */
#ifndef KWFEX_WINE_WIN32U_ABI_H
#define KWFEX_WINE_WIN32U_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Shared #96 transport op ID & variant selectors. */
#define KWFEX_FT_OP_WINE_DIB_BLEND_RECTS      UINT32_C(4)
#define KWFEX_WINE_DIB_BLEND_8888             UINT32_C(1)
#define KWFEX_WINE_DIB_BLEND_32               UINT32_C(2)

/* Result status codes (Contract §2.2). */
#define KWFEX_WINE_BLEND_OK                   UINT32_C(0)
#define KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED UINT32_C(1)
#define KWFEX_WINE_BLEND_ERR_INVALID_ARG      UINT32_C(2)
#define KWFEX_WINE_BLEND_ERR_GUEST_FAULT      UINT32_C(3)

/* Header & bounds constants. */
#define KWFEX_WINE_BLEND_MAGIC                UINT32_C(0x44424c4e) /* "NLBD" LE */
#define KWFEX_WINE_BLEND_VERSION              UINT32_C(1)
#define KWFEX_WINE_BLEND_MAX_RECTS            UINT32_C(256)
#define KWFEX_WINE_BLEND_FLAG_FASTMEM         UINT32_C(1)

/* DIB / BLENDFUNCTION constants (matching Win32 GDI). */
#define KWFEX_WINE_BI_RGB                     UINT32_C(0)
#define KWFEX_WINE_BI_BITFIELDS               UINT32_C(3)
#define KWFEX_WINE_AC_SRC_OVER                UINT8_C(0)
#define KWFEX_WINE_AC_SRC_ALPHA               UINT8_C(1)

/* Bounded resident Wasm staging buffer caps (per surface). */
#define KWFEX_WINE_WB_SRC_CAP                 UINT32_C(1048576) /* 1 MiB */
#define KWFEX_WINE_WB_DST_CAP                 UINT32_C(1048576) /* 1 MiB */

/* Surface descriptor: 48 bytes fixed layout (Contract §2.3). */
typedef struct kwfex_wine_dib_surface_v1 {
  uint64_t bits_va;     /* +0: unsigned 64-bit guest VA of DIB row 0 */
  int32_t  width;       /* +8: width in pixels (> 0) */
  int32_t  height;      /* +12: height in pixels (> 0) */
  int32_t  stride;      /* +16: SIGNED bytes/row (+ top-down, - bottom-up) */
  uint32_t bit_count;   /* +20: must be 32 */
  uint32_t compression; /* +24: BI_RGB (0) or BI_BITFIELDS (3) */
  uint32_t red_mask;    /* +28 */
  uint32_t green_mask;  /* +32 */
  uint32_t blue_mask;   /* +36 */
  uint8_t  red_shift;   /* +40 */
  uint8_t  green_shift; /* +41 */
  uint8_t  blue_shift;  /* +42 */
  uint8_t  red_len;     /* +43 */
  uint8_t  green_len;   /* +44 */
  uint8_t  blue_len;    /* +45 */
  uint16_t reserved;    /* +46: must be 0 */
} kwfex_wine_dib_surface_v1;

/* Clip rect: 16 bytes (Contract §2.4). */
typedef struct kwfex_wine_rect_v1 {
  int32_t left;
  int32_t top;
  int32_t right;
  int32_t bottom;
} kwfex_wine_rect_v1;

/* Call request: 136 bytes fixed layout (Contract §2.5). */
typedef struct kwfex_wine_blend_req_v1 {
  uint32_t                  magic;                 /* +0: 0x44424c4e */
  uint32_t                  version;               /* +4: 1 */
  uint32_t                  variant;               /* +8: 1 (8888) or 2 (32) */
  uint32_t                  num_rects;             /* +12: 0..256 */
  uint64_t                  rects_va;              /* +16: guest VA of kwfex_wine_rect_v1[num_rects] */
  int32_t                   offset_x;              /* +24 */
  int32_t                   offset_y;              /* +28 */
  uint8_t                   blend_op;              /* +32: AC_SRC_OVER (0) */
  uint8_t                   blend_flags;           /* +33: 0 */
  uint8_t                   source_constant_alpha; /* +34: 0..255 */
  uint8_t                   alpha_format;          /* +35: 0 or AC_SRC_ALPHA (1) */
  uint32_t                  flags;                 /* +36: bit 0 = opt-in scoped FastMem */
  kwfex_wine_dib_surface_v1 dst;                   /* +40: 48 B */
  kwfex_wine_dib_surface_v1 src;                   /* +88: 48 B */
} kwfex_wine_blend_req_v1;

#if defined(__cplusplus)
static_assert(sizeof(kwfex_wine_dib_surface_v1) == 48u, "surface_v1 must be 48 bytes");
static_assert(offsetof(kwfex_wine_dib_surface_v1, bits_va) == 0u, "bits_va offset");
static_assert(offsetof(kwfex_wine_dib_surface_v1, stride) == 16u, "stride offset");
static_assert(offsetof(kwfex_wine_dib_surface_v1, red_shift) == 40u, "red_shift offset");
static_assert(offsetof(kwfex_wine_dib_surface_v1, reserved) == 46u, "reserved offset");
static_assert(sizeof(kwfex_wine_rect_v1) == 16u, "rect_v1 must be 16 bytes");
static_assert(sizeof(kwfex_wine_blend_req_v1) == 136u, "req_v1 must be 136 bytes");
static_assert(offsetof(kwfex_wine_blend_req_v1, rects_va) == 16u, "rects_va offset");
static_assert(offsetof(kwfex_wine_blend_req_v1, blend_op) == 32u, "blend_op offset");
static_assert(offsetof(kwfex_wine_blend_req_v1, dst) == 40u, "dst offset");
static_assert(offsetof(kwfex_wine_blend_req_v1, src) == 88u, "src offset");
#else
_Static_assert(sizeof(kwfex_wine_dib_surface_v1) == 48u, "surface_v1 must be 48 bytes");
_Static_assert(offsetof(kwfex_wine_dib_surface_v1, bits_va) == 0u, "bits_va offset");
_Static_assert(offsetof(kwfex_wine_dib_surface_v1, stride) == 16u, "stride offset");
_Static_assert(offsetof(kwfex_wine_dib_surface_v1, red_shift) == 40u, "red_shift offset");
_Static_assert(offsetof(kwfex_wine_dib_surface_v1, reserved) == 46u, "reserved offset");
_Static_assert(sizeof(kwfex_wine_rect_v1) == 16u, "rect_v1 must be 16 bytes");
_Static_assert(sizeof(kwfex_wine_blend_req_v1) == 136u, "req_v1 must be 136 bytes");
_Static_assert(offsetof(kwfex_wine_blend_req_v1, rects_va) == 16u, "rects_va offset");
_Static_assert(offsetof(kwfex_wine_blend_req_v1, blend_op) == 32u, "blend_op offset");
_Static_assert(offsetof(kwfex_wine_blend_req_v1, dst) == 40u, "dst offset");
_Static_assert(offsetof(kwfex_wine_blend_req_v1, src) == 88u, "src offset");
#endif

#ifdef __cplusplus
}
#endif

#endif /* KWFEX_WINE_WIN32U_ABI_H */

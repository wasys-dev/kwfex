/* SPDX-License-Identifier: MIT
 * Additive shared wire contract V1 for Wine 11.0 win32u DIB multi-op Wasm thunk
 * (staged for H3 #111 unified module `kwfex_wine_dib_multi_z3e_v128_up64_c2.wasm`,
 * Z3 18325563472 with page_slice_hits/misses at kwfex_inline_stats idx 8/9).
 * Upstream Wine pin: wine-mirror/wine @ db11d0fe6a169c457e23d007e20404643d067aa8.
 *
 * Keeps kwfex_wine_dib_blend_contract_v1.h 100% untouched.
 * Little-endian, explicit fixed widths, unsigned 64-bit guest VAs ONLY.
 */
#ifndef KWFEX_WINE_DIB_MULTIOP_CONTRACT_V1_H
#define KWFEX_WINE_DIB_MULTIOP_CONTRACT_V1_H

#include "kwfex_wine_dib_blend_contract_v1.h"

#define KWFEX_WINE_MULTIOP_MAGIC       0x4d424c4eu /* "NLBM" LE */
#define KWFEX_WINE_MULTIOP_VERSION     1u
#define KWFEX_WINE_C2_MULTIOP_MAGIC_A0 0x574d4f504e4c424duLL /* "MWOPNLBM" */

/* Op IDs aligned to H3 #111 unified resident module (seq 7309) */
#define KWFEX_WINE_OP_BLEND_8888    1u
#define KWFEX_WINE_OP_BLEND_32      2u
#define KWFEX_WINE_OP_SOLID_32      3u
#define KWFEX_WINE_OP_COPY_RECT_32  4u
#define KWFEX_WINE_OP_ROP_XOR_32    5u
#define KWFEX_WINE_OP_STRETCH_UP_32 6u
#define KWFEX_WINE_OP_SHRINK_DN_32  7u
#define KWFEX_WINE_OP_CONV_555_8888 8u
#define KWFEX_WINE_OP_CONV_565_8888 9u
#define KWFEX_WINE_OP_CONV_8888_24  10u
#define KWFEX_WINE_OP_CONV_8888_565 11u

/* Overlap flags matching Wine dibdrv/bitblt.c get_overlap() */
#define KWFEX_WINE_OVERLAP_ABOVE 1u
#define KWFEX_WINE_OVERLAP_BELOW 2u
#define KWFEX_WINE_OVERLAP_LEFT  4u
#define KWFEX_WINE_OVERLAP_RIGHT 8u

struct kwfex_wine_multiop_req_v1 {
    uint32_t magic;                 /* +0:   KWFEX_WINE_MULTIOP_MAGIC */
    uint32_t version;               /* +4:   KWFEX_WINE_MULTIOP_VERSION */
    uint32_t op;                    /* +8:   KWFEX_WINE_OP_* */
    uint32_t num_rects;             /* +12:  0..256 */
    uint64_t rects_va;              /* +16:  guest VA of kwfex_wine_rect_v1[num_rects] */
    int32_t  offset_x;              /* +24:  src x origin delta */
    int32_t  offset_y;              /* +28:  src y origin delta */
    uint32_t rop_and;               /* +32:  solid_32 AND mask */
    uint32_t rop_xor;               /* +36:  solid_32 XOR/color value */
    int32_t  rop2;                  /* +40:  R2_COPYPEN(13), R2_XORPEN(7), etc. */
    uint32_t overlap;               /* +44:  KWFEX_WINE_OVERLAP_* bitmask */
    uint8_t  blend_op;              /* +48:  AC_SRC_OVER (0) */
    uint8_t  blend_flags;           /* +49:  0 */
    uint8_t  source_constant_alpha; /* +50:  0..255 */
    uint8_t  alpha_format;          /* +51:  0 or AC_SRC_ALPHA (1) */
    uint32_t flags;                 /* +52:  reserved / fastmem opt-in */
    uint32_t src_w_override;        /* +56:  stretch/shrink source rect width */
    uint32_t src_h_override;        /* +60:  stretch/shrink source rect height */
    struct kwfex_wine_dib_surface_v1 dst; /* +64 (48 bytes) */
    struct kwfex_wine_dib_surface_v1 src; /* +112 (48 bytes) */
};

_Static_assert(sizeof(struct kwfex_wine_multiop_req_v1) == 160, "multiop_req_v1 must be 160 bytes");
_Static_assert(offsetof(struct kwfex_wine_multiop_req_v1, rects_va) == 16, "multiop.rects_va offset");
_Static_assert(offsetof(struct kwfex_wine_multiop_req_v1, rop_and) == 32, "multiop.rop_and offset");
_Static_assert(offsetof(struct kwfex_wine_multiop_req_v1, rop2) == 40, "multiop.rop2 offset");
_Static_assert(offsetof(struct kwfex_wine_multiop_req_v1, overlap) == 44, "multiop.overlap offset");
_Static_assert(offsetof(struct kwfex_wine_multiop_req_v1, blend_op) == 48, "multiop.blend_op offset");
_Static_assert(offsetof(struct kwfex_wine_multiop_req_v1, flags) == 52, "multiop.flags offset");
_Static_assert(offsetof(struct kwfex_wine_multiop_req_v1, dst) == 64, "multiop.dst offset");
_Static_assert(offsetof(struct kwfex_wine_multiop_req_v1, src) == 112, "multiop.src offset");

#endif /* KWFEX_WINE_DIB_MULTIOP_CONTRACT_V1_H */

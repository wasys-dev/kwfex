/* SPDX-License-Identifier: MIT
 *
 * KBT1 — Coarse-Grained Whole-Frame 2D Sprite/Tilemap Display-List Batch v1.
 * Fixed-layout LP64 wire structs (_Static_assert verified) targeting game2d
 * tilemap + sprite loops (~60-100 blits/frame -> 1 Wasm crossing/frame).
 */
#ifndef KWFEX_KBT1_CONTRACT_V1_H
#define KWFEX_KBT1_CONTRACT_V1_H

#include <stdint.h>
#include <stddef.h>

#define KBT1_MAGIC         0x3154424bu /* "KBT1" LE */
#define KBT1_VERSION       1u
#define KBT1_MAX_CMDS      1024u
#define KBT1_MAX_DIB_W     2048u
#define KBT1_MAX_DIB_H     2048u
#define KBT1_MAX_DIB_BYTES (4u * 1024u * 1024u)
#define KBT1_MAX_SRC_BYTES (2u * 1024u * 1024u)

#define KBT1_FMT_BGRA   0u
#define KBT1_FMT_RGBA   1u
#define KBT1_FMT_RGB565 2u /* 16bpp LE R5G6B5 source (BLIT_OPAQUE / STRETCH_RECT -> 32bpp dst, a=0xff) */
#define KBT1_FMT_BGR24  3u /* 24bpp packed [B,G,R] source (BLIT_OPAQUE / STRETCH_RECT -> 32bpp dst, a=0xff) */

enum {
  KBT1_CMD_SOLID_RECT       = 1u,
  KBT1_CMD_BLIT_OPAQUE      = 2u,
  KBT1_CMD_BLIT_ALPHA_OVER  = 3u,
  KBT1_CMD_BLIT_CONST_ALPHA = 4u,
  KBT1_CMD_SCROLL_SELF      = 5u, /* Directional memmove-safe self-overlapping pan/scroll */
  KBT1_CMD_BLIT_PREMUL_ALPHA = 6u, /* Exact Win32 GdiAlphaBlend AC_SRC_OVER|AC_SRC_ALPHA; flags&0xff = const_alpha */
  KBT1_CMD_STRETCH_RECT      = 7u, /* Scaled blit: color_argb = (src_w&0xffff)|((src_h&0xffff)<<16); flags&1 = bilinear */
  KBT1_CMD_TRANSPARENT_BLT   = 8u, /* Win32 TransparentBlt 32bpp chroma-key: skip src_rgb == (color_argb&0x00ffffffu) */
  KBT1_CMD_BLEND_SRC_ALPHA   = 9u, /* Exact Wine 11.0 AC_SRC_ALPHA premul + SourceConstantAlpha (flags&0xff) */
  KBT1_CMD_ROP_BLT           = 10u, /* Bitwise ROPs: flags&0xff = KBT1_ROP_*, flags&0x300 = alpha mask mode */
  KBT1_CMD_GLYPH_ALPHA8      = 11u, /* 8-bit coverage mask (bpp=1) + color_argb fg -> 32bpp dst (flags: KBT1_GLYPH_*) */
  KBT1_CMD_GLYPH_SUBPIXEL_LCD = 12u, /* 32bpp RGB-alpha mask (bpp=4) + color_argb fg -> 32bpp dst (flags: KBT1_GLYPH_*) */
  KBT1_CMD_PAT_BLT            = 13u, /* 8x8 tiled pattern/hatch fill + DSTINVERT/PATINVERT ROPs (flags: KBT1_PAT_*) */
};

/* Sub-ops & flags for KBT1_CMD_PAT_BLT (op=13):
 *   flags&0xff  = KBT1_PAT_ROP_* (COPY=0, DSTINVERT=1, PATINVERT=2)
 *   flags&0x300 = alpha mask mode (reuses KBT1_ROP_MASK_RGB24 / KBT1_ROP_ZERO_ALPHA)
 *   flags&0x400 = KBT1_PAT_FLAG_MONO_MASK: src_va -> 8 B 1bpp 8x8 mask (bit=1 -> color_argb, bit=0 -> reserved0)
 *   src_va==0 (no MONO_MASK, ROP!=DSTINVERT) -> solid brush color_argb; else 32bpp 8x8 tile (src_atlas_w==h==8)
 *   src_x&7, src_y&7 = brush origin phase offset */
#define KBT1_PAT_ROP_COPY       0u
#define KBT1_PAT_ROP_DSTINVERT  1u
#define KBT1_PAT_ROP_PATINVERT  2u
#define KBT1_PAT_FLAG_MONO_MASK 0x400u

/* Optional bit flags for KBT1_CMD_GLYPH_ALPHA8 (op=11) / KBT1_CMD_GLYPH_SUBPIXEL_LCD (op=12): */
#define KBT1_GLYPH_PRESERVE_DST_ALPHA 0x1u /* Keep destination byte 3 unchanged */
#define KBT1_GLYPH_WINE_AA16          0x2u /* op=11: Wine 11.0 0..16 intensity map; src_va = ranges[17](128B hdr) + mask */
#define KBT1_GLYPH_ZERO_DST_ALPHA     0x4u /* Clear destination byte 3 (matches Wine 11.0 blend_subpixel / aa_rgb) */
#define KBT1_GLYPH_REUSE_LAST_RANGES  0x8u /* op=11 + WINE_AA16: src_va = mask only (0B hdr), reuse cached ranges[17] & reciprocals */
#define KBT1_WINE_AA16_HDR_BYTES      128u /* 17 * 6 = 102 B intensity_range table zero-padded to 128 B */

struct __attribute__((packed)) kbt1_wine_aa16_range_v1 {
  uint8_t r_min, r_max;
  uint8_t g_min, g_max;
  uint8_t b_min, b_max;
};

/* Sub-ops & optional byte-3 alpha flags for KBT1_CMD_ROP_BLT (op=10): */
#define KBT1_ROP_DSTINVERT   1u    /* No src: dst = ~dst */
#define KBT1_ROP_PATINVERT   2u    /* No src: dst ^= pack_color(color_argb, dst_fmt) */
#define KBT1_ROP_SRCINVERT   3u    /* dst ^= src */
#define KBT1_ROP_SRCAND      4u    /* dst &= src */
#define KBT1_ROP_SRCPAINT    5u    /* dst |= src */
#define KBT1_ROP_MASK_RGB24  0x100u /* Preserve dst byte 3 (alpha) untouched */
#define KBT1_ROP_ZERO_ALPHA  0x200u /* Clear dst byte 3 (Win32 BI_RGB) */

/* Flags & packed source-dimension helpers for KBT1_CMD_STRETCH_RECT (op=7): */
#define KBT1_STRETCH_NEAREST      0u
#define KBT1_STRETCH_BILINEAR     1u
#define KBT1_STRETCH_WINE_EXACT   2u /* Midpoint Bresenham nearest matching Wine 11.0 COLORONCOLOR */
#define KBT1_STRETCH_SRC_WH(w, h) (((uint32_t)(w) & 0xffffu) | (((uint32_t)(h) & 0xffffu) << 16u))
#define KBT1_STRETCH_SRC_W(c)     ((c)->color_argb & 0xffffu)
#define KBT1_STRETCH_SRC_H(c)     (((c)->color_argb >> 16u) & 0xffffu)

/* Optional bit flags for kbt1_cmd_v1.flags when op == KBT1_CMD_BLIT_PREMUL_ALPHA: */
#define KBT1_PREMUL_FLAG_CONST_ONLY 0x100u /* Exact Wine 11.0 AlphaFormat=0: single-round (s*ca + d*(255-ca))/255 across BGRA */
#define KBT1_PREMUL_FLAG_TRUNC255   0x200u /* Truncating x/255 rounding (vs default (x+127)/255) */

/* Optional bit flags for kbt1_batch_req_v1.flags (@44): */
#define KBT1_FLAG_SKIP_INIT_READ    0x1u   /* Skip initial guest FB read (full-overwrite batch) */

struct __attribute__((packed)) kbt1_cmd_v1 {
  uint32_t op;          /* @0  KBT1_CMD_* */
  uint32_t flags;       /* @4  const_alpha (0..255) for BLIT_CONST_ALPHA; else 0 */
  int32_t  dst_x;       /* @8 */
  int32_t  dst_y;       /* @12 */
  uint32_t width;       /* @16 */
  uint32_t height;      /* @20 */
  uint32_t color_argb;  /* @24 Solid fill 0xAARRGGBB (SOLID_RECT) */
  uint32_t src_fmt;     /* @28 KBT1_FMT_BGRA or KBT1_FMT_RGBA */
  uint64_t src_va;      /* @32 GuestVA -> atlas/sprite surface */
  uint32_t src_stride;  /* @40 Atlas row stride in bytes */
  uint32_t src_x;       /* @44 Source rect X */
  uint32_t src_y;       /* @48 Source rect Y */
  uint32_t reserved0;   /* @52 */
  uint32_t src_atlas_w; /* @56 Atlas width in pixels (bounds check) */
  uint32_t src_atlas_h; /* @60 Atlas height in pixels (bounds check) */
};

struct __attribute__((packed)) kbt1_batch_req_v1 {
  uint32_t magic;            /* @0  KBT1_MAGIC */
  uint32_t version;          /* @4  KBT1_VERSION */
  uint32_t cmd_count;        /* @8  1..KBT1_MAX_CMDS */
  uint32_t dst_fmt;          /* @12 KBT1_FMT_BGRA or KBT1_FMT_RGBA */
  uint64_t cmds_va;          /* @16 GuestVA -> kbt1_cmd_v1[cmd_count] */
  uint64_t dst_dib_va;       /* @24 GuestVA -> destination 32bpp framebuffer */
  uint32_t dst_width;        /* @32 */
  uint32_t dst_height;       /* @36 */
  uint32_t dst_stride;       /* @40 */
  uint32_t flags;            /* @44 KBT1_FLAG_* (e.g. KBT1_FLAG_SKIP_INIT_READ) */
  int32_t  clip_x0;          /* @48 */
  int32_t  clip_y0;          /* @52 */
  int32_t  clip_x1;          /* @56 */
  int32_t  clip_y1;          /* @60 */
  uint32_t out_cmds_done;    /* @64 Output */
  uint32_t out_pixels_drawn; /* @68 Output */
  uint64_t out_reserved;     /* @72 */
};

#ifdef __cplusplus
static_assert(sizeof(kbt1_cmd_v1) == 64u, "kbt1_cmd_v1 == 64");
static_assert(sizeof(kbt1_batch_req_v1) == 80u, "kbt1_batch_req_v1 == 80");
static_assert(offsetof(kbt1_batch_req_v1, dst_dib_va) == 24u, "dst_dib_va @ 24");
static_assert(offsetof(kbt1_batch_req_v1, out_cmds_done) == 64u, "out_cmds_done @ 64");
#else
_Static_assert(sizeof(struct kbt1_cmd_v1) == 64u, "kbt1_cmd_v1 == 64");
_Static_assert(sizeof(struct kbt1_batch_req_v1) == 80u, "kbt1_batch_req_v1 == 80");
_Static_assert(offsetof(struct kbt1_batch_req_v1, dst_dib_va) == 24u, "dst_dib_va @ 24");
_Static_assert(offsetof(struct kbt1_batch_req_v1, out_cmds_done) == 64u, "out_cmds_done @ 64");
#endif

#endif /* KWFEX_KBT1_CONTRACT_V1_H */

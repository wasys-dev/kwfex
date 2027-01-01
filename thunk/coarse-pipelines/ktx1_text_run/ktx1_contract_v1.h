/* SPDX-License-Identifier: MIT
 *
 * KTX1 — Coarse-Grained Batched Text-Run Rasterize + DIB Composite Contract v1.
 * Fixed-layout LP64 wire structs (_Static_assert verified) shared across
 * x86-64 guest callers, host dispatcher, native oracle, and wasm64 pipeline.
 */
#ifndef KWFEX_KTX1_CONTRACT_V1_H
#define KWFEX_KTX1_CONTRACT_V1_H

#include <stdint.h>
#include <stddef.h>

#define KTX1_MAGIC         0x3158544bu /* "KTX1" LE */
#define KTX1_BATCH_MAGIC   0x3142544bu /* "KTB1" LE */
#define KTX1_VERSION       1u
#define KTX1_MAX_BATCH     32u
#define KTX1_MAX_ITEMS     512u
#define KTX1_MAX_FONT_SIZE (1024u * 1024u)
#define KTX1_MAX_DIB_W     2048u
#define KTX1_MAX_DIB_H     2048u
#define KTX1_MAX_DIB_BYTES (4u * 1024u * 1024u)

#define KTX1_FMT_BGRA 0u
#define KTX1_FMT_RGBA 1u

#define KTX1_FLAG_GRAY    0u /* 8-bit grayscale AA (FT_RENDER_MODE_NORMAL) */
#define KTX1_FLAG_LCD_RGB 1u /* 24-bit ClearType LCD RGB subpixel (FT_RENDER_MODE_LCD) */

struct __attribute__((packed)) ktx1_glyph_item_v1 {
  uint32_t codepoint; /* @0  Unicode codepoint */
  int32_t  pen_x;     /* @4  Baseline pen X in pixels */
  int32_t  pen_y;     /* @8  Baseline pen Y in pixels */
  uint32_t flags;     /* @12 Reserved (0) */
};

struct __attribute__((packed)) ktx1_text_run_req_v1 {
  uint32_t magic;            /* @0  KTX1_MAGIC */
  uint32_t version;          /* @4  KTX1_VERSION */
  uint32_t item_count;       /* @8  1..KTX1_MAX_ITEMS */
  uint32_t pixel_size;       /* @12 FreeType pixel height (1..128) */
  uint64_t face_handle;      /* @16 Opaque handle from ktx1_load_font_mem */
  uint64_t items_va;         /* @24 GuestVA -> ktx1_glyph_item_v1[item_count] */
  uint32_t fg_argb;          /* @32 0xAARRGGBB foreground color */
  uint32_t dst_fmt;          /* @36 KTX1_FMT_BGRA or KTX1_FMT_RGBA */
  int32_t  clip_x0;          /* @40 Inclusive clip left */
  int32_t  clip_y0;          /* @44 Inclusive clip top */
  int32_t  clip_x1;          /* @48 Exclusive clip right */
  int32_t  clip_y1;          /* @52 Exclusive clip bottom */
  uint64_t dst_dib_va;       /* @56 GuestVA -> destination 32bpp DIB */
  uint32_t dst_width;        /* @64 DIB width in pixels */
  uint32_t dst_height;       /* @68 DIB height in pixels */
  uint32_t dst_stride;       /* @72 DIB row stride in bytes (>= dst_width * 4) */
  uint32_t flags;            /* @76 KTX1_FLAG_GRAY (0) or KTX1_FLAG_LCD_RGB (1) */
  uint32_t out_glyphs_drawn; /* @80 Output: glyphs composited */
  uint32_t out_cache_hits;   /* @84 Output: resident LRU cache hits this run */
  uint32_t out_cache_misses; /* @88 Output: resident LRU cache misses this run */
  uint32_t out_pixels_hit;   /* @92 Output: non-zero coverage pixels blended */
};

struct __attribute__((packed)) ktx1_runs_batch_req_v1 {
  uint32_t magic;            /* @0  KTX1_BATCH_MAGIC */
  uint32_t version;          /* @4  KTX1_VERSION */
  uint32_t count;            /* @8  1..KTX1_MAX_BATCH */
  uint32_t reserved0;        /* @12 */
  uint64_t runs_va;          /* @16 GuestVA -> ktx1_text_run_req_v1[count] */
  uint32_t out_runs_drawn;   /* @24 Output: runs rendered */
  uint32_t out_glyphs_total; /* @28 Output: total glyphs composited */
  uint32_t out_cache_hits;   /* @32 Output: total LRU hits across batch */
  uint32_t out_cache_misses; /* @36 Output: total LRU misses across batch */
  int32_t  status_out;       /* @40 Output: KWFEX_CF_ST_* status */
  uint32_t reserved1;        /* @44 */
};

#ifdef __cplusplus
static_assert(sizeof(ktx1_glyph_item_v1) == 16u, "ktx1_glyph_item_v1 == 16");
static_assert(sizeof(ktx1_text_run_req_v1) == 96u, "ktx1_text_run_req_v1 == 96");
static_assert(sizeof(ktx1_runs_batch_req_v1) == 48u, "ktx1_runs_batch_req_v1 == 48");
static_assert(offsetof(ktx1_text_run_req_v1, dst_dib_va) == 56u, "dst_dib_va @ 56");
static_assert(offsetof(ktx1_text_run_req_v1, out_glyphs_drawn) == 80u, "out_glyphs_drawn @ 80");
static_assert(offsetof(ktx1_runs_batch_req_v1, out_runs_drawn) == 24u, "out_runs_drawn @ 24");
#else
_Static_assert(sizeof(struct ktx1_glyph_item_v1) == 16u, "ktx1_glyph_item_v1 == 16");
_Static_assert(sizeof(struct ktx1_text_run_req_v1) == 96u, "ktx1_text_run_req_v1 == 96");
_Static_assert(sizeof(struct ktx1_runs_batch_req_v1) == 48u, "ktx1_runs_batch_req_v1 == 48");
_Static_assert(offsetof(struct ktx1_text_run_req_v1, dst_dib_va) == 56u, "dst_dib_va @ 56");
_Static_assert(offsetof(struct ktx1_text_run_req_v1, out_glyphs_drawn) == 80u, "out_glyphs_drawn @ 80");
_Static_assert(offsetof(struct ktx1_runs_batch_req_v1, out_runs_drawn) == 24u, "out_runs_drawn @ 24");
#endif

#endif /* KWFEX_KTX1_CONTRACT_V1_H */

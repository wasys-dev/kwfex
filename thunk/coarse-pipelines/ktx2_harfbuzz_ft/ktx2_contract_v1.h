/* SPDX-License-Identifier: MIT
 *
 * KTX2 — Whole-Library Zero-Copy mem1 FreeType 2.13.3 + HarfBuzz 10.1.0
 * Transparent Shared-Object Paragraph Shaping & Rasterization Contract v1.
 *
 * Fixed-layout LP64 wire structs verified on BOTH native x86-64 AND wasm64
 * LP64 via compile-time _Static_assert/static_assert and runtime layout oracle.
 *
 * Zero consumer-side struct patching. Zero private-memory pointer leaks.
 * Opaque handles (gen<<32 | slot) replace all internal FT_Face / hb_font_t*.
 */
#ifndef KWFEX_KTX2_CONTRACT_V1_H
#define KWFEX_KTX2_CONTRACT_V1_H

#include <stddef.h>
#include <stdint.h>

#define KTX2_MAGIC               0x3258544bu /* "KTX2" LE (UTF-8 paragraph) */
#define KTX2_UTF16_MAGIC         0x3631544bu /* "KT16" LE (UTF-16LE paragraph, Win32 ExtTextOutW) */
#define KTX2_UTF16_BATCH_MAGIC   0x3631424bu /* "KB16" LE (multi-run UTF-16LE batch) */
#define KTX2_MEASURE_UTF16_MAGIC 0x36314d4bu /* "KM16" LE (UTF-16LE measure, GetTextExtentPoint32W) */
#define KTX2_MEASURE_BATCH_MAGIC 0x36314d42u /* "BM16" LE (batched UTF-16LE measure) */
#define KTX2_TEXT_METRICS_MAGIC  0x3631544du /* "MT16" LE (GetTextMetricsW + GetGlyphIndicesW) */
#define KTX2_GLYPH_OUTLINE_MAGIC 0x39314f47u /* "GO19" LE (GetGlyphOutlineW metrics/bitmap/aa16) */
#define KTX2_GGO_METRICS         0u
#define KTX2_GGO_BITMAP          1u
#define KTX2_GGO_NATIVE          2u
#define KTX2_GGO_GRAY2_BITMAP    4u
#define KTX2_GGO_GRAY4_BITMAP    5u
#define KTX2_GGO_GRAY8_BITMAP    6u
#define KTX2_GGO_WINE_AA16       10u
#define KTX2_GGO_FMT_MASK        0x001fu
#define KTX2_GGO_GLYPH_INDEX     0x0080u /* bypass FT_Get_Char_Index */
#define KTX2_GGO_WINE_EXACT      0x0100u /* Wine freetype.c exact bbox/metrics/rounding (GRAY16=0..255, GRAY8=cov*65/256, GGO_METRICS abcB in out_pitch) */
#define KTX2_MAX_GGO_BITMAP      16384u  /* 128x128 DWORD-aligned max */
#define KTX2_GGO_BATCH_MAGIC     0x30324f47u /* "GO20" LE (batched GetGlyphOutlineW) */
#define KTX2_MAX_GGO_BATCH       64u
#define KTX2_MAX_GGO_BATCH_BITMAP 65536u /* 64 KiB packed bitmap arena */
#define KTX2_ABC_WIDTHS_MAGIC    0x31324241u /* "AB21" LE (GetCharABCWidthsW + GPOS kerning pairs) */
#define KTX2_MAX_ABC_CHARS       256u
#define KTX2_MAX_KERN_PAIRS      128u
#define KTX2_VERSION           1u
#define KTX2_MAX_TEXT_BYTES    2048u
#define KTX2_MAX_UTF16_UNITS   1024u /* 1024 uint16_t code units == 2048 bytes */
#define KTX2_MAX_BATCH_RUNS    64u
#define KTX2_MAX_GLYPHS      1024u
#define KTX2_MAX_FONT_SIZE   (2u * 1024u * 1024u)
#define KTX2_MAX_DIB_W       2048u
#define KTX2_MAX_DIB_H       2048u
#define KTX2_MAX_DIB_BYTES   (4u * 1024u * 1024u)

#define KTX2_FMT_BGRA        0u
#define KTX2_FMT_RGBA        1u

#define KTX2_FLAG_GRAY          0u /* 8-bit grayscale AA (FT_RENDER_MODE_NORMAL) */
#define KTX2_FLAG_LCD_RGB       1u /* 24-bit ClearType LCD RGB (FT_RENDER_MODE_LCD) */
#define KTX2_FLAG_NO_LIGATURES  2u /* Disable OpenType liga/clig features */
#define KTX2_FLAG_NO_KERNING    4u /* Disable OpenType kern feature */
#define KTX2_FLAG_GLYPH_INDICES 8u /* UTF-16LE buffer holds raw uint16_t glyph IDs (ETO_GLYPH_INDEX) */
#define KTX2_FLAG_TNUM          16u /* Enable OpenType 'tnum' tabular numerals */
#define KTX2_FLAG_NO_CALT       32u /* Disable OpenType 'calt' contextual alternates */
#define KTX2_FLAG_DIR_RTL       64u /* Force explicit per-run HB_DIRECTION_RTL */
#define KTX2_FLAG_DIR_LTR       128u /* Force explicit per-run HB_DIRECTION_LTR */
#define KTX2_FACE_ID_SHIFT      16u /* Bits 16..18 encode resident face slot 0..7 (0 = req.face_handle) */
#define KTX2_FACE_ID_MASK       0x7u
#define KTX2_PACK_FACE_FLAGS(face_id, flags) \
  (((uint32_t)(flags) & ~(KTX2_FACE_ID_MASK << KTX2_FACE_ID_SHIFT)) | \
   (((uint32_t)(face_id) & KTX2_FACE_ID_MASK) << KTX2_FACE_ID_SHIFT))
#define KTX2_UNPACK_FACE_ID(flags) (((uint32_t)(flags) >> KTX2_FACE_ID_SHIFT) & KTX2_FACE_ID_MASK)

#define KTX2_DIR_AUTO          0u /* hb_buffer_guess_segment_properties() */
#define KTX2_DIR_LTR           1u /* HB_DIRECTION_LTR */
#define KTX2_DIR_RTL           2u /* HB_DIRECTION_RTL */

/* Status codes (negative values returned by KTX2 exports & status_out). */
#define KWFEX_CF_ST_OK         0
#define KWFEX_CF_ST_UNMAPPED   1
#define KWFEX_CF_ST_PROT       2
#define KWFEX_CF_ST_OVERFLOW   3
#define KWFEX_CF_ST_COW_RO     5
#define KWFEX_CF_ST_CODE_PAGE  6
#define KWFEX_CF_ST_OVERLAP    7
#define KWFEX_CF_ST_BAD_ARG    8

/* Exported shaped glyph record (32 bytes, natural 4-byte alignment, LP64 identical). */
typedef struct ktx2_shaped_glyph_t {
  uint32_t glyph_id;   /* @0  HarfBuzz OpenType glyph index */
  uint32_t cluster;    /* @4  UTF-8 byte cluster offset */
  int32_t  x_advance;  /* @8  26.6 fixed-point horizontal advance (GPOS/kern/hmtx) */
  int32_t  y_advance;  /* @12 26.6 fixed-point vertical advance */
  int32_t  x_offset;   /* @16 26.6 fixed-point X offset (GPOS/mark/kern) */
  int32_t  y_offset;   /* @20 26.6 fixed-point Y offset (GPOS/mark) */
  int32_t  pen_x_px;   /* @24 Final rasterized baseline X in pixels */
  int32_t  pen_y_px;   /* @28 Final rasterized baseline Y in pixels */
} ktx2_shaped_glyph_t;

/* Published FreeType glyph metrics & bitmap descriptor (40 bytes, LP64 identical).
 * Strictly zero raw wasm/private-memory pointers exposed (reserved_zero == 0). */
typedef struct ktx2_glyph_desc_t {
  uint32_t glyph_id;      /* @0  OpenType glyph index */
  uint32_t pixel_mode;    /* @4  FT_Pixel_Mode (2 = GRAY, 5 = LCD) */
  uint32_t width;         /* @8  FT_Bitmap.width (LCD = 3 * pixel width) */
  uint32_t rows;          /* @12 FT_Bitmap.rows */
  int32_t  pitch;         /* @16 FT_Bitmap.pitch */
  int32_t  bitmap_left;   /* @20 FT_GlyphSlot.bitmap_left */
  int32_t  bitmap_top;    /* @24 FT_GlyphSlot.bitmap_top */
  uint32_t byte_len;      /* @28 rows * abs(pitch) */
  uint32_t reserved_zero; /* @32 MUST be 0 (no internal heap pointer leaked) */
  uint32_t bitmap_crc32;  /* @36 IEEE CRC-32 of rendered glyph bitmap bytes */
} ktx2_glyph_desc_t;

/* Coarse paragraph shaping + rasterization request packet (152 bytes, LP64 identical). */
typedef struct ktx2_paragraph_req_t {
  uint32_t magic;              /* @0   KTX2_MAGIC ("KTX2" LE) */
  uint32_t version;            /* @4   KTX2_VERSION (1) */
  uint32_t text_len;           /* @8   UTF-8 byte length (1..KTX2_MAX_TEXT_BYTES) */
  uint32_t pixel_size;         /* @12  Font pixel size (1..128) */
  uint64_t face_handle;        /* @16  Opaque handle from ktx2_load_font_mem */
  uint64_t text_va;            /* @24  GuestVA -> UTF-8 input text */
  uint64_t out_glyphs_va;      /* @32  Optional GuestVA -> ktx2_shaped_glyph_t[] (0 = skip) */
  uint32_t out_glyphs_cap;     /* @40  Max entries writable to out_glyphs_va */
  uint32_t out_metrics_cap;    /* @44  Max entries writable to out_metrics_va */
  uint64_t out_metrics_va;     /* @48  Optional GuestVA -> ktx2_glyph_desc_t[] (0 = skip) */
  int32_t  pen_x0;             /* @56  Initial baseline X in pixels */
  int32_t  pen_y0;             /* @60  Initial baseline Y in pixels */
  uint32_t fg_argb;            /* @64  0xAARRGGBB foreground color */
  uint32_t dst_fmt;            /* @68  KTX2_FMT_BGRA or KTX2_FMT_RGBA */
  int32_t  clip_x0;            /* @72  Inclusive clip left */
  int32_t  clip_y0;            /* @76  Inclusive clip top */
  int32_t  clip_x1;            /* @80  Exclusive clip right */
  int32_t  clip_y1;            /* @84  Exclusive clip bottom */
  uint64_t dst_dib_va;         /* @88  GuestVA -> destination 32bpp DIB in mem0 */
  uint32_t dst_width;          /* @96  DIB width in pixels */
  uint32_t dst_height;         /* @100 DIB height in pixels */
  uint32_t dst_stride;         /* @104 DIB row stride in bytes (>= dst_width * 4) */
  uint32_t flags;              /* @108 KTX2_FLAG_* */
  uint32_t direction;          /* @112 KTX2_DIR_* */
  uint32_t max_line_width;     /* @116 0 = single line, >0 = simple space wrap px */
  /* Outputs written back at offset 120 (32 bytes): */
  uint32_t out_glyph_count;    /* @120 Total glyphs shaped by HarfBuzz hb_shape() */
  uint32_t out_glyphs_drawn;   /* @124 Non-empty glyphs rasterized & blitted */
  uint32_t out_cache_hits;     /* @128 Resident glyph cache hits */
  uint32_t out_cache_misses;   /* @132 Resident glyph cache misses */
  uint32_t out_pixels_hit;     /* @136 Non-zero alpha pixels blended into mem0 */
  int32_t  out_advance_x_26_6; /* @140 Last line final pen X advance (26.6 fixed) */
  uint32_t out_lines;          /* @144 Number of lines laid out (>= 1) */
  int32_t  status_out;         /* @148 Signed KWFEX_CF_ST_* status */
} ktx2_paragraph_req_t;

/* LP64 layout proof descriptor (96 bytes), emitted identically on x86-64 & wasm64. */
typedef struct ktx2_layout_report_t {
  uint32_t ptr_size;
  uint32_t long_size;
  uint32_t size_shaped_glyph;
  uint32_t align_shaped_glyph;
  uint32_t off_sg_glyph_id;
  uint32_t off_sg_cluster;
  uint32_t off_sg_x_advance;
  uint32_t off_sg_y_advance;
  uint32_t off_sg_x_offset;
  uint32_t off_sg_y_offset;
  uint32_t off_sg_pen_x_px;
  uint32_t off_sg_pen_y_px;
  uint32_t size_glyph_desc;
  uint32_t align_glyph_desc;
  uint32_t off_gd_pitch;
  uint32_t off_gd_bitmap_left;
  uint32_t off_gd_bitmap_top;
  uint32_t off_gd_byte_len;
  uint32_t off_gd_reserved_zero;
  uint32_t off_gd_crc32;
  uint32_t size_req;
  uint32_t off_req_dst_dib_va;
  uint32_t off_req_out_glyph_count;
  uint32_t off_req_status_out;
} ktx2_layout_report_t;

#define KTX2_REQ_OUT_OFFSET         120u
#define KTX2_REQ_OUT_BYTES          32u
#define KTX2_BATCH_REQ_OUT_OFFSET   64u
#define KTX2_BATCH_REQ_OUT_BYTES    32u
#define KTX2_MEASURE_REQ_OUT_OFFSET       56u
#define KTX2_MEASURE_REQ_OUT_BYTES        24u
#define KTX2_MEASURE_BATCH_REQ_OUT_OFFSET 32u
#define KTX2_MEASURE_BATCH_REQ_OUT_BYTES  16u
#define KTX2_METRICS_REQ_OUT_OFFSET       48u
#define KTX2_METRICS_REQ_OUT_BYTES        48u
#define KTX2_GGO_REQ_OUT_OFFSET           56u
#define KTX2_GGO_REQ_OUT_BYTES            56u
#define KTX2_GGO_BATCH_OUT_OFFSET         48u
#define KTX2_GGO_BATCH_OUT_BYTES          16u
#define KTX2_ABC_REQ_OUT_OFFSET           64u
#define KTX2_ABC_REQ_OUT_BYTES            16u

/* One Win32 ABC struct entry + exact 26.6 advance (16 bytes, LP64 identical). */
typedef struct ktx2_abc_entry_t {
  int32_t abc_a;         /* @0  Left side bearing (horiBearingX, rounded px) */
  int32_t abc_b;         /* @4  Glyph black-box width (metrics.width, rounded px) */
  int32_t abc_c;         /* @8  Right side bearing (round(adv) - a - b) */
  int32_t advance_26_6;  /* @12 Raw horizontal advance (26.6 fixed, GetCharWidth32W) */
} ktx2_abc_entry_t;

/* One OpenType GPOS kerning pair entry (12 bytes, LP64 identical). */
typedef struct ktx2_kern_pair_t {
  uint32_t left_cp;      /* @0  Left Unicode codepoint */
  uint32_t right_cp;     /* @4  Right Unicode codepoint */
  int32_t  kern_26_6;    /* @8  Out: GPOS kerning delta in 26.6 fixed */
} ktx2_kern_pair_t;

/* GetCharABCWidthsW + GetCharWidth32W + GPOS kerning-pair batch request (80 bytes, LP64 identical). */
typedef struct ktx2_abc_widths_req_t {
  uint32_t magic;            /* @0  KTX2_ABC_WIDTHS_MAGIC ("AB21" LE) */
  uint32_t version;          /* @4  KTX2_VERSION (1) */
  uint32_t pixel_size;       /* @8  Font pixel size (1..128) */
  uint32_t first_char;       /* @12 First Unicode codepoint */
  uint32_t char_count;       /* @16 0..KTX2_MAX_ABC_CHARS (256) */
  uint32_t kern_pair_count;  /* @20 0..KTX2_MAX_KERN_PAIRS (128) */
  uint64_t face_handle;      /* @24 Default opaque face handle */
  uint64_t out_abc_va;       /* @32 Optional GuestVA -> ktx2_abc_entry_t[char_count] */
  uint64_t kern_pairs_va;    /* @40 Optional GuestVA -> ktx2_kern_pair_t[kern_pair_count] (in/out) */
  uint32_t face_id;          /* @48 Resident slot 0..7 (0 = use face_handle) */
  uint32_t flags;            /* @52 MUST be 0 */
  uint64_t aux_zero;         /* @56 MUST be 0 */
  /* Outputs written back at offset 64 (16 bytes): */
  uint32_t out_chars_done;   /* @64 */
  uint32_t out_pairs_done;   /* @68 */
  uint32_t out_nonzero_kern; /* @72 Count of pairs with kern_26_6 != 0 */
  int32_t  status_out;       /* @76 Signed KWFEX_CF_ST_* status */
} ktx2_abc_widths_req_t;

/* One glyph item inside a batched GetGlyphOutlineW call (56 bytes, LP64 identical). */
typedef struct ktx2_ggo_batch_item_t {
  uint32_t char_or_glyph;    /* @0  Unicode codepoint OR glyph_id (when KTX2_GGO_GLYPH_INDEX) */
  uint32_t out_glyph_index;  /* @4  Resolved glyph index */
  uint32_t out_black_box_x;  /* @8  gmBlackBoxX (px) */
  uint32_t out_black_box_y;  /* @12 gmBlackBoxY (px) */
  int32_t  out_origin_x;     /* @16 gmptGlyphOrigin.x (px) */
  int32_t  out_origin_y;     /* @20 gmptGlyphOrigin.y (px) */
  int32_t  out_cell_inc_x;   /* @24 gmCellIncX (rounded px) */
  int32_t  out_cell_inc_y;   /* @28 gmCellIncY (rounded px) */
  int32_t  out_cbox_x_min;   /* @32 FT_Outline_Get_CBox xMin (26.6) */
  int32_t  out_cbox_y_min;   /* @36 FT_Outline_Get_CBox yMin (26.6) */
  int32_t  out_cbox_x_max;   /* @40 FT_Outline_Get_CBox xMax (26.6) */
  int32_t  out_cbox_y_max;   /* @44 FT_Outline_Get_CBox yMax (26.6) */
  uint32_t out_bitmap_off;   /* @48 Byte offset inside out_bitmap_va */
  uint32_t out_bitmap_meta;  /* @52 (bitmap_pitch << 16) | (bitmap_bytes & 0xffffu) */
} ktx2_ggo_batch_item_t;

/* Batched GetGlyphOutlineW request packet (64 bytes, LP64 identical). */
typedef struct ktx2_ggo_batch_req_t {
  uint32_t magic;              /* @0  KTX2_GGO_BATCH_MAGIC ("GO20" LE) */
  uint32_t version;            /* @4  KTX2_VERSION (1) */
  uint32_t item_count;         /* @8  1..KTX2_MAX_GGO_BATCH (64) */
  uint32_t pixel_size;         /* @12 Font pixel size (1..128) */
  uint64_t face_handle;        /* @16 Default opaque face handle */
  uint64_t items_va;           /* @24 GuestVA -> ktx2_ggo_batch_item_t[item_count] */
  uint64_t out_bitmap_va;      /* @32 Optional GuestVA -> packed bitmaps (0 = metrics/size query) */
  uint32_t out_bitmap_cap;     /* @40 Max bytes writable to out_bitmap_va */
  uint32_t format_and_face;    /* @44 bits 0..7: KTX2_GGO_*|GLYPH_INDEX, bits 16..18: face_id (0..7) */
  /* Outputs written back at offset 48 (16 bytes): */
  uint32_t out_items_done;     /* @48 Number of glyphs processed */
  uint32_t out_bitmap_bytes;   /* @52 Total packed bitmap bytes required/written */
  uint32_t reserved_out;       /* @56 0 */
  int32_t  status_out;         /* @60 Signed KWFEX_CF_ST_* status */
} ktx2_ggo_batch_req_t;

/* Win32/Wine GetGlyphOutlineW request (112 bytes, LP64 identical). */
typedef struct ktx2_glyph_outline_req_t {
  uint32_t magic;            /* @0  KTX2_GLYPH_OUTLINE_MAGIC ("GO19" LE) */
  uint32_t version;          /* @4  KTX2_VERSION (1) */
  uint32_t pixel_size;       /* @8  Font pixel size (1..128) */
  uint32_t char_or_glyph;    /* @12 Unicode codepoint OR glyph_id (when KTX2_GGO_GLYPH_INDEX) */
  uint64_t face_handle;      /* @16 Default opaque face handle */
  uint64_t out_bitmap_va;    /* @24 Optional GuestVA -> uint8_t[] bitmap (0 = size query only) */
  uint32_t out_bitmap_cap;   /* @32 Max bytes writable to out_bitmap_va */
  uint32_t format;           /* @36 KTX2_GGO_* | optional KTX2_GGO_GLYPH_INDEX */
  uint32_t face_id;          /* @40 Resident slot 0..7 (0 = use face_handle) */
  uint32_t reserved_zero;    /* @44 MUST be 0 */
  uint64_t aux_zero;         /* @48 MUST be 0 */
  /* Outputs written back at offset 56 (56 bytes): */
  uint32_t out_glyph_index;  /* @56 Resolved glyph index */
  uint32_t out_black_box_x;  /* @60 gmBlackBoxX (px) */
  uint32_t out_black_box_y;  /* @64 gmBlackBoxY (px) */
  int32_t  out_origin_x;     /* @68 gmptGlyphOrigin.x (px, bitmap_left) */
  int32_t  out_origin_y;     /* @72 gmptGlyphOrigin.y (px, bitmap_top) */
  int32_t  out_cell_inc_x;   /* @76 gmCellIncX (rounded px) */
  int32_t  out_cell_inc_y;   /* @80 gmCellIncY (rounded px) */
  int32_t  out_cbox_x_min;   /* @84 FT_Outline_Get_CBox xMin (26.6) */
  int32_t  out_cbox_y_min;   /* @88 FT_Outline_Get_CBox yMin (26.6) */
  int32_t  out_cbox_x_max;   /* @92 FT_Outline_Get_CBox xMax (26.6) */
  int32_t  out_cbox_y_max;   /* @96 FT_Outline_Get_CBox yMax (26.6) */
  uint32_t out_bitmap_pitch; /* @100 DWORD-aligned row pitch ((w + 3) & ~3) */
  uint32_t out_bitmap_bytes; /* @104 Required/written bitmap bytes (pitch * h) */
  int32_t  status_out;       /* @108 Signed KWFEX_CF_ST_* status */
} ktx2_glyph_outline_req_t;

/* Font metrics + GetGlyphIndicesW UTF-16LE -> glyph-ID batch request (96 bytes, LP64 identical). */
typedef struct ktx2_text_metrics_req_t {
  uint32_t magic;                     /* @0  KTX2_TEXT_METRICS_MAGIC ("MT16" LE) */
  uint32_t version;                   /* @4  KTX2_VERSION (1) */
  uint32_t pixel_size;                /* @8  Font pixel size (1..128) */
  uint32_t text_units;                /* @12 0 = metrics only, 1..KTX2_MAX_UTF16_UNITS = map glyph IDs */
  uint64_t face_handle;               /* @16 Default opaque face handle */
  uint64_t text_va;                   /* @24 Optional GuestVA -> UTF-16LE code units */
  uint64_t out_glyph_ids_va;          /* @32 Optional GuestVA -> uint16_t[] (0 = skip) */
  uint32_t out_glyph_ids_cap;         /* @40 Max uint16_t entries writable */
  uint32_t face_id;                   /* @44 Resident slot 0..7 (0 = use face_handle) */
  /* Outputs written back at offset 48 (48 bytes): */
  int32_t  out_ascent_px;             /* @48 */
  int32_t  out_descent_px;            /* @52 (signed negative) */
  int32_t  out_height_px;             /* @56 */
  int32_t  out_max_advance_px;        /* @60 */
  int32_t  out_underline_pos_px;      /* @64 */
  int32_t  out_underline_thickness_px;/* @68 */
  int32_t  out_ascent_26_6;           /* @72 */
  int32_t  out_descent_26_6;          /* @76 */
  int32_t  out_height_26_6;           /* @80 */
  int32_t  out_max_advance_26_6;      /* @84 */
  uint32_t out_glyphs_mapped;         /* @88 */
  int32_t  status_out;                /* @92 Signed KWFEX_CF_ST_* status */
} ktx2_text_metrics_req_t;

/* One UTF-16LE measure item inside a batched measure call (40 bytes, LP64 identical). */
typedef struct ktx2_measure_item_t {
  uint64_t text_va;          /* @0  GuestVA -> UTF-16LE code units */
  uint32_t text_units;       /* @8  Length in uint16_t units (1..KTX2_MAX_UTF16_UNITS) */
  uint32_t pixel_size;       /* @12 Font pixel size (1..128) */
  uint32_t flags;            /* @16 KTX2_FLAG_NO_LIGATURES | KTX2_FLAG_NO_KERNING */
  uint32_t direction;        /* @20 KTX2_DIR_* */
  /* Outputs written back in place: */
  int32_t  out_advance_26_6; /* @24 Total horizontal advance (26.6 fixed) */
  int32_t  out_width_px;     /* @28 Rounded pixel width */
  int32_t  out_ascent_px;    /* @32 Rounded font ascender in px */
  int32_t  out_descent_px;   /* @36 Rounded font descender in px (signed negative) */
} ktx2_measure_item_t;

/* Batched UTF-16LE measure request packet (48 bytes, LP64 identical). */
typedef struct ktx2_measure_batch_req_t {
  uint32_t magic;            /* @0  KTX2_MEASURE_BATCH_MAGIC ("BM16" LE) */
  uint32_t version;          /* @4  KTX2_VERSION (1) */
  uint32_t item_count;       /* @8  1..KTX2_MAX_BATCH_RUNS */
  uint32_t reserved_zero;    /* @12 MUST be 0 */
  uint64_t face_handle;      /* @16 Opaque handle from ktx2_load_font_mem */
  uint64_t items_va;         /* @24 GuestVA -> ktx2_measure_item_t[item_count] */
  /* Outputs written back at offset 32 (16 bytes): */
  uint32_t out_items_done;   /* @32 Total items measured */
  uint32_t out_total_glyphs; /* @36 Total glyphs shaped across all items */
  uint32_t reserved_out;     /* @40 0 */
  int32_t  status_out;       /* @44 Signed KWFEX_CF_ST_* status */
} ktx2_measure_batch_req_t;

/* UTF-16LE text-extent & baseline metrics request (80 bytes, LP64 identical).
 * Matches Win32 GetTextExtentPoint32W / ScriptPlace / Nuklear nk_gdi_get_text_width.
 * Zero rasterization; reuses collision-verified shaping cache. */
typedef struct ktx2_measure_utf16_req_t {
  uint32_t magic;            /* @0  KTX2_MEASURE_UTF16_MAGIC ("KM16" LE) */
  uint32_t version;          /* @4  KTX2_VERSION (1) */
  uint32_t text_units;       /* @8  Length in uint16_t units (1..KTX2_MAX_UTF16_UNITS) */
  uint32_t pixel_size;       /* @12 Font pixel size (1..128) */
  uint64_t face_handle;      /* @16 Opaque handle from ktx2_load_font_mem */
  uint64_t text_va;          /* @24 GuestVA -> UTF-16LE code units */
  uint64_t out_advances_va;  /* @32 Optional GuestVA -> int32_t[] (26.6 x_advance, 0 = skip) */
  uint32_t out_advances_cap; /* @40 Max entries writable to out_advances_va */
  uint32_t flags;            /* @44 KTX2_FLAG_NO_LIGATURES | KTX2_FLAG_NO_KERNING */
  uint32_t direction;        /* @48 KTX2_DIR_* */
  uint32_t reserved_zero;    /* @52 MUST be 0 */
  /* Outputs written back at offset 56 (24 bytes): */
  int32_t  out_advance_26_6; /* @56 Total horizontal advance (26.6 fixed) */
  int32_t  out_width_px;     /* @60 Rounded pixel width ktx2_round_26_6(out_advance_26_6) */
  int32_t  out_ascent_px;    /* @64 Rounded font ascender in px */
  int32_t  out_descent_px;   /* @68 Rounded font descender in px (signed negative) */
  uint32_t out_glyph_count;  /* @72 Total glyphs shaped by HarfBuzz */
  int32_t  status_out;       /* @76 Signed KWFEX_CF_ST_* status */
} ktx2_measure_utf16_req_t;

/* One UTF-16LE run inside a multi-run document batch (48 bytes, LP64 identical). */
typedef struct ktx2_utf16_run_t {
  uint64_t text_va;     /* @0  GuestVA -> UTF-16LE code units */
  uint32_t text_units;  /* @8  Length in uint16_t units (1..KTX2_MAX_UTF16_UNITS) */
  uint32_t pixel_size;  /* @12 Font pixel size (1..128) */
  int32_t  pen_x0;      /* @16 Baseline X in pixels */
  int32_t  pen_y0;      /* @20 Baseline Y in pixels */
  uint32_t fg_argb;     /* @24 0xAARRGGBB foreground color */
  uint32_t flags;       /* @28 KTX2_FLAG_* */
  int32_t  clip_x0;     /* @32 Inclusive clip left */
  int32_t  clip_y0;     /* @36 Inclusive clip top */
  int32_t  clip_x1;     /* @40 Exclusive clip right */
  int32_t  clip_y1;     /* @44 Exclusive clip bottom */
} ktx2_utf16_run_t;

/* Multi-run UTF-16LE document batch request packet (96 bytes, LP64 identical). */
typedef struct ktx2_utf16_batch_req_t {
  uint32_t magic;            /* @0  KTX2_UTF16_BATCH_MAGIC ("KB16" LE) */
  uint32_t version;          /* @4  KTX2_VERSION (1) */
  uint32_t run_count;        /* @8  1..KTX2_MAX_BATCH_RUNS */
  uint32_t dst_fmt;          /* @12 KTX2_FMT_BGRA or KTX2_FMT_RGBA */
  uint64_t face_handle;      /* @16 Opaque handle from ktx2_load_font_mem */
  uint64_t runs_va;          /* @24 GuestVA -> ktx2_utf16_run_t[run_count] */
  uint64_t dst_dib_va;       /* @32 GuestVA -> destination 32bpp DIB in mem0 */
  uint32_t dst_width;        /* @40 DIB width in pixels */
  uint32_t dst_height;       /* @44 DIB height in pixels */
  uint32_t dst_stride;       /* @48 DIB row stride in bytes (>= dst_width * 4) */
  uint32_t max_line_width;   /* @52 0 = single line, >0 = simple wrap px */
  uint32_t direction;        /* @56 KTX2_DIR_* */
  uint32_t reserved_zero;    /* @60 MUST be 0 */
  /* Outputs written back at offset 64 (32 bytes): */
  uint32_t out_runs_done;    /* @64 Total runs shaped & blitted */
  uint32_t out_glyph_count;  /* @68 Total glyphs shaped across all runs */
  uint32_t out_glyphs_drawn; /* @72 Non-empty glyphs rasterized & blitted */
  uint32_t out_cache_hits;   /* @76 Resident glyph cache hits */
  uint32_t out_cache_misses; /* @80 Resident glyph cache misses */
  uint32_t out_pixels_hit;   /* @84 Non-zero alpha pixels blended into mem0 */
  uint32_t reserved_out;     /* @88 0 */
  int32_t  status_out;       /* @92 Signed KWFEX_CF_ST_* status */
} ktx2_utf16_batch_req_t;

#ifdef __cplusplus
static_assert(sizeof(void *) == 8u, "KTX2 requires LP64 64-bit pointers");
static_assert(sizeof(long) == 8u, "KTX2 requires LP64 64-bit long");
static_assert(sizeof(ktx2_shaped_glyph_t) == 32u, "ktx2_shaped_glyph_t == 32");
static_assert(sizeof(ktx2_glyph_desc_t) == 40u, "ktx2_glyph_desc_t == 40");
static_assert(sizeof(ktx2_paragraph_req_t) == 152u, "ktx2_paragraph_req_t == 152");
static_assert(sizeof(ktx2_layout_report_t) == 96u, "ktx2_layout_report_t == 96");
static_assert(sizeof(ktx2_utf16_run_t) == 48u, "ktx2_utf16_run_t == 48");
static_assert(sizeof(ktx2_utf16_batch_req_t) == 96u, "ktx2_utf16_batch_req_t == 96");
static_assert(sizeof(ktx2_measure_utf16_req_t) == 80u, "ktx2_measure_utf16_req_t == 80");
static_assert(sizeof(ktx2_measure_item_t) == 40u, "ktx2_measure_item_t == 40");
static_assert(sizeof(ktx2_measure_batch_req_t) == 48u, "ktx2_measure_batch_req_t == 48");
static_assert(sizeof(ktx2_text_metrics_req_t) == 96u, "ktx2_text_metrics_req_t == 96");
static_assert(offsetof(ktx2_text_metrics_req_t, out_ascent_px) == KTX2_METRICS_REQ_OUT_OFFSET, "metrics out @ 48");
static_assert(offsetof(ktx2_text_metrics_req_t, status_out) == 92u, "metrics status_out @ 92");
static_assert(sizeof(ktx2_glyph_outline_req_t) == 112u, "ktx2_glyph_outline_req_t == 112");
static_assert(offsetof(ktx2_glyph_outline_req_t, out_glyph_index) == KTX2_GGO_REQ_OUT_OFFSET, "ggo out @ 56");
static_assert(offsetof(ktx2_glyph_outline_req_t, status_out) == 108u, "ggo status_out @ 108");
static_assert(sizeof(ktx2_ggo_batch_item_t) == 56u, "ktx2_ggo_batch_item_t == 56");
static_assert(sizeof(ktx2_ggo_batch_req_t) == 64u, "ktx2_ggo_batch_req_t == 64");
static_assert(offsetof(ktx2_ggo_batch_req_t, out_items_done) == KTX2_GGO_BATCH_OUT_OFFSET, "ggo batch out @ 48");
static_assert(offsetof(ktx2_ggo_batch_req_t, status_out) == 60u, "ggo batch status_out @ 60");
static_assert(sizeof(ktx2_abc_entry_t) == 16u, "ktx2_abc_entry_t == 16");
static_assert(sizeof(ktx2_kern_pair_t) == 12u, "ktx2_kern_pair_t == 12");
static_assert(sizeof(ktx2_abc_widths_req_t) == 80u, "ktx2_abc_widths_req_t == 80");
static_assert(offsetof(ktx2_abc_widths_req_t, out_chars_done) == KTX2_ABC_REQ_OUT_OFFSET, "abc out @ 64");
static_assert(offsetof(ktx2_abc_widths_req_t, status_out) == 76u, "abc status_out @ 76");
static_assert(offsetof(ktx2_measure_batch_req_t, out_items_done) == KTX2_MEASURE_BATCH_REQ_OUT_OFFSET, "mbatch out @ 32");
static_assert(offsetof(ktx2_measure_batch_req_t, status_out) == 44u, "mbatch status_out @ 44");
static_assert(offsetof(ktx2_measure_utf16_req_t, out_advance_26_6) == KTX2_MEASURE_REQ_OUT_OFFSET, "measure out @ 56");
static_assert(offsetof(ktx2_measure_utf16_req_t, status_out) == 76u, "measure status_out @ 76");
static_assert(offsetof(ktx2_utf16_batch_req_t, out_runs_done) == KTX2_BATCH_REQ_OUT_OFFSET, "batch out @ 64");
static_assert(offsetof(ktx2_utf16_batch_req_t, status_out) == 92u, "batch status_out @ 92");
static_assert(offsetof(ktx2_paragraph_req_t, dst_dib_va) == 88u, "dst_dib_va @ 88");
static_assert(offsetof(ktx2_paragraph_req_t, out_glyph_count) == KTX2_REQ_OUT_OFFSET, "out @ 120");
static_assert(offsetof(ktx2_paragraph_req_t, status_out) == 148u, "status_out @ 148");
static_assert(offsetof(ktx2_glyph_desc_t, reserved_zero) == 32u, "reserved_zero @ 32");
#else
_Static_assert(sizeof(void *) == 8u, "KTX2 requires LP64 64-bit pointers");
_Static_assert(sizeof(long) == 8u, "KTX2 requires LP64 64-bit long");
_Static_assert(sizeof(ktx2_shaped_glyph_t) == 32u, "ktx2_shaped_glyph_t == 32");
_Static_assert(sizeof(ktx2_glyph_desc_t) == 40u, "ktx2_glyph_desc_t == 40");
_Static_assert(sizeof(ktx2_paragraph_req_t) == 152u, "ktx2_paragraph_req_t == 152");
_Static_assert(sizeof(ktx2_layout_report_t) == 96u, "ktx2_layout_report_t == 96");
_Static_assert(sizeof(ktx2_utf16_run_t) == 48u, "ktx2_utf16_run_t == 48");
_Static_assert(sizeof(ktx2_utf16_batch_req_t) == 96u, "ktx2_utf16_batch_req_t == 96");
_Static_assert(sizeof(ktx2_measure_utf16_req_t) == 80u, "ktx2_measure_utf16_req_t == 80");
_Static_assert(sizeof(ktx2_measure_item_t) == 40u, "ktx2_measure_item_t == 40");
_Static_assert(sizeof(ktx2_measure_batch_req_t) == 48u, "ktx2_measure_batch_req_t == 48");
_Static_assert(sizeof(ktx2_text_metrics_req_t) == 96u, "ktx2_text_metrics_req_t == 96");
_Static_assert(offsetof(ktx2_text_metrics_req_t, out_ascent_px) == KTX2_METRICS_REQ_OUT_OFFSET, "metrics out @ 48");
_Static_assert(offsetof(ktx2_text_metrics_req_t, status_out) == 92u, "metrics status_out @ 92");
_Static_assert(sizeof(ktx2_glyph_outline_req_t) == 112u, "ktx2_glyph_outline_req_t == 112");
_Static_assert(offsetof(ktx2_glyph_outline_req_t, out_glyph_index) == KTX2_GGO_REQ_OUT_OFFSET, "ggo out @ 56");
_Static_assert(offsetof(ktx2_glyph_outline_req_t, status_out) == 108u, "ggo status_out @ 108");
_Static_assert(sizeof(ktx2_ggo_batch_item_t) == 56u, "ktx2_ggo_batch_item_t == 56");
_Static_assert(sizeof(ktx2_ggo_batch_req_t) == 64u, "ktx2_ggo_batch_req_t == 64");
_Static_assert(offsetof(ktx2_ggo_batch_req_t, out_items_done) == KTX2_GGO_BATCH_OUT_OFFSET, "ggo batch out @ 48");
_Static_assert(offsetof(ktx2_ggo_batch_req_t, status_out) == 60u, "ggo batch status_out @ 60");
_Static_assert(sizeof(ktx2_abc_entry_t) == 16u, "ktx2_abc_entry_t == 16");
_Static_assert(sizeof(ktx2_kern_pair_t) == 12u, "ktx2_kern_pair_t == 12");
_Static_assert(sizeof(ktx2_abc_widths_req_t) == 80u, "ktx2_abc_widths_req_t == 80");
_Static_assert(offsetof(ktx2_abc_widths_req_t, out_chars_done) == KTX2_ABC_REQ_OUT_OFFSET, "abc out @ 64");
_Static_assert(offsetof(ktx2_abc_widths_req_t, status_out) == 76u, "abc status_out @ 76");
_Static_assert(offsetof(ktx2_measure_batch_req_t, out_items_done) == KTX2_MEASURE_BATCH_REQ_OUT_OFFSET, "mbatch out @ 32");
_Static_assert(offsetof(ktx2_measure_batch_req_t, status_out) == 44u, "mbatch status_out @ 44");
_Static_assert(offsetof(ktx2_measure_utf16_req_t, out_advance_26_6) == KTX2_MEASURE_REQ_OUT_OFFSET, "measure out @ 56");
_Static_assert(offsetof(ktx2_measure_utf16_req_t, status_out) == 76u, "measure status_out @ 76");
_Static_assert(offsetof(ktx2_utf16_batch_req_t, out_runs_done) == KTX2_BATCH_REQ_OUT_OFFSET, "batch out @ 64");
_Static_assert(offsetof(ktx2_utf16_batch_req_t, status_out) == 92u, "batch status_out @ 92");
_Static_assert(offsetof(ktx2_paragraph_req_t, dst_dib_va) == 88u, "dst_dib_va @ 88");
_Static_assert(offsetof(ktx2_paragraph_req_t, out_glyph_count) == KTX2_REQ_OUT_OFFSET, "out @ 120");
_Static_assert(offsetof(ktx2_paragraph_req_t, status_out) == 148u, "status_out @ 148");
_Static_assert(offsetof(ktx2_glyph_desc_t, reserved_zero) == 32u, "reserved_zero @ 32");
#endif

static inline void ktx2_fill_layout_report(ktx2_layout_report_t *r) {
  r->ptr_size             = (uint32_t)sizeof(void *);
  r->long_size            = (uint32_t)sizeof(long);
  r->size_shaped_glyph    = (uint32_t)sizeof(ktx2_shaped_glyph_t);
#ifdef __cplusplus
  r->align_shaped_glyph   = (uint32_t)alignof(ktx2_shaped_glyph_t);
#else
  r->align_shaped_glyph   = (uint32_t)_Alignof(ktx2_shaped_glyph_t);
#endif
  r->off_sg_glyph_id      = (uint32_t)offsetof(ktx2_shaped_glyph_t, glyph_id);
  r->off_sg_cluster       = (uint32_t)offsetof(ktx2_shaped_glyph_t, cluster);
  r->off_sg_x_advance     = (uint32_t)offsetof(ktx2_shaped_glyph_t, x_advance);
  r->off_sg_y_advance     = (uint32_t)offsetof(ktx2_shaped_glyph_t, y_advance);
  r->off_sg_x_offset      = (uint32_t)offsetof(ktx2_shaped_glyph_t, x_offset);
  r->off_sg_y_offset      = (uint32_t)offsetof(ktx2_shaped_glyph_t, y_offset);
  r->off_sg_pen_x_px      = (uint32_t)offsetof(ktx2_shaped_glyph_t, pen_x_px);
  r->off_sg_pen_y_px      = (uint32_t)offsetof(ktx2_shaped_glyph_t, pen_y_px);
  r->size_glyph_desc      = (uint32_t)sizeof(ktx2_glyph_desc_t);
#ifdef __cplusplus
  r->align_glyph_desc     = (uint32_t)alignof(ktx2_glyph_desc_t);
#else
  r->align_glyph_desc     = (uint32_t)_Alignof(ktx2_glyph_desc_t);
#endif
  r->off_gd_pitch         = (uint32_t)offsetof(ktx2_glyph_desc_t, pitch);
  r->off_gd_bitmap_left   = (uint32_t)offsetof(ktx2_glyph_desc_t, bitmap_left);
  r->off_gd_bitmap_top    = (uint32_t)offsetof(ktx2_glyph_desc_t, bitmap_top);
  r->off_gd_byte_len      = (uint32_t)offsetof(ktx2_glyph_desc_t, byte_len);
  r->off_gd_reserved_zero = (uint32_t)offsetof(ktx2_glyph_desc_t, reserved_zero);
  r->off_gd_crc32         = (uint32_t)offsetof(ktx2_glyph_desc_t, bitmap_crc32);
  r->size_req             = (uint32_t)sizeof(ktx2_paragraph_req_t);
  r->off_req_dst_dib_va   = (uint32_t)offsetof(ktx2_paragraph_req_t, dst_dib_va);
  r->off_req_out_glyph_count = (uint32_t)offsetof(ktx2_paragraph_req_t, out_glyph_count);
  r->off_req_status_out   = (uint32_t)offsetof(ktx2_paragraph_req_t, status_out);
}

#endif /* KWFEX_KTX2_CONTRACT_V1_H */

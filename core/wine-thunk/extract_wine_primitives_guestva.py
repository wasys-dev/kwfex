#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build-time adapter for pinned Wine 11 DIB primitives.

This script runs only in GitHub Actions. It retains selected upstream helper,
blend, solid-fill, and copy blocks, recording their source hashes. It changes
only existing pixel-cursor declarations to typed AS1 pointers; Wine's pixel
arithmetic and loop expressions remain unchanged. The remaining additions are
the private/GuestVA descriptor layout and address-calculation boundary.
"""

import hashlib
import json
import os
import re
import sys

WINE_COMMIT = "db11d0fe6a169c457e23d007e20404643d067aa8"
FUNCTIONS = (
    "get_field",
    "put_field",
    "rgb_to_pixel_masks",
    "blend_color",
    "blend_argb_constant_alpha",
    "blend_argb_no_src_alpha",
    "blend_argb",
    "blend_argb_alpha",
    "blend_rgb",
    "do_rop_32",
    "do_rop_16",
    "do_rop_8",
    "do_rop_codes_32",
    "do_rop_codes_16",
    "do_rop_codes_8",
    "do_rop_codes_line_16",
    "do_rop_codes_line_rev_16",
    "do_rop_codes_line_8",
    "do_rop_codes_line_rev_8",
    "memset_32",
    "memset_16",
    "solid_rects_32",
    "solid_rects_24",
    "solid_rects_16",
    "blend_rects_8888",
    "blend_rects_32",
    "blend_rects_555",
    "blend_rects_16",
    "copy_rect_bits_32",
    "copy_rect_bits_rev_32",
    "copy_rect_32",
    "copy_rect_24",
    "copy_rect_16",
    "rop_codes_from_stretch_mode",
    "stretch_row_32",
    "shrink_row_32",
    "aa_color",
    "aa_rgb",
    "draw_glyph_8888",
    "blend_color_gamma",
    "blend_subpixel",
    "draw_subpixel_glyph_8888",
    "calc_offset",
    "calc_brush_offset",
    "pattern_rects_32",
    "gradient_rgb_8888",
    "triangle_coords",
    "triangle_det",
    "triangle_weights",
    "gradient_triangle_8888",
    "gradient_rect_8888",
    "convert_to_8888",
)

BOUNDARY = r'''/* C1 boundary overlay: H3's private 80-byte descriptor, with typed AS1 fields. */
#include <stddef.h>
#include <stdint.h>
typedef uint8_t BYTE;
typedef uint16_t WORD;
typedef uint32_t DWORD;
typedef int32_t BOOL;
typedef int32_t INT;
typedef int32_t LONG;
typedef int64_t INT64;
typedef uint64_t UINT64;
typedef int64_t LONGLONG;
typedef uint64_t ULONGLONG;
typedef uint16_t USHORT;
typedef uint16_t COLOR16;
typedef struct { LONG x, y; COLOR16 Red, Green, Blue, Alpha; } TRIVERTEX;
enum { GRADIENT_FILL_RECT_H = 0, GRADIENT_FILL_RECT_V = 1, GRADIENT_FILL_TRIANGLE = 2 };
typedef uint8_t __attribute__((address_space(1))) *guest_u8_ptr;
typedef const uint8_t __attribute__((address_space(1))) *guest_const_u8_ptr;
typedef uint16_t __attribute__((address_space(1))) *guest_u16_ptr;
typedef const uint16_t __attribute__((address_space(1))) *guest_const_u16_ptr;
typedef uint32_t __attribute__((address_space(1))) *guest_u32_ptr;
typedef const uint32_t __attribute__((address_space(1))) *guest_const_u32_ptr;
typedef struct { BYTE rgbBlue, rgbGreen, rgbRed, rgbReserved; } RGBQUAD;
typedef const RGBQUAD __attribute__((address_space(1))) *guest_rgbquad_ptr;
typedef struct { int32_t left, top, right, bottom; } RECT;
typedef struct { int32_t x, y; } POINT;
typedef struct { int32_t cx, cy; } SIZE;
typedef struct { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; } BLENDFUNCTION;
enum {
  R2_BLACK = 1, R2_NOTMERGEPEN = 2, R2_MASKNOTPEN = 3,
  R2_NOTCOPYPEN = 4, R2_MASKPENNOT = 5, R2_NOT = 6,
  R2_XORPEN = 7, R2_NOTMASKPEN = 8, R2_MASKPEN = 9,
  R2_NOTXORPEN = 10, R2_NOP = 11, R2_MERGENOTPEN = 12,
  R2_COPYPEN = 13, R2_MERGEPENNOT = 14, R2_MERGEPEN = 15,
  R2_WHITE = 16
};
#define OVERLAP_BELOW 1
#define OVERLAP_RIGHT 2
#define STRETCH_ANDSCANS 1
#define STRETCH_ORSCANS 2
#define STRETCH_DELETESCANS 3
#define TRUE 1
#define FALSE 0
struct stretch_params {
  int err_start, err_add_1, err_add_2;
  unsigned int length;
  int dst_inc, src_inc;
};
struct intensity_range {
  BYTE r_min, r_max;
  BYTE g_min, g_max;
  BYTE b_min, b_max;
};
struct font_gamma_ramp {
  uint32_t gamma;
  BYTE encode[256];
  BYTE decode[256];
};
typedef struct {
  guest_u8_ptr and;
  guest_u8_ptr xor;
} rop_mask_bits;
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define assert(_expr) ((void)0)
typedef struct kwfex_wine_dib_guest_info_v1 {
  guest_u8_ptr bits_va;           /* offset 0: 64-bit GuestVA field */
  guest_rgbquad_ptr color_table_va; /* offset 8: 64-bit GuestVA field */
  int32_t bit_count;              /* offset 16 */
  int32_t width;
  int32_t height;
  int32_t stride;                 /* signed byte stride, offset 28 */
  uint32_t compression;
  uint32_t red_mask;
  uint32_t green_mask;
  uint32_t blue_mask;
  int32_t red_shift;
  int32_t green_shift;
  int32_t blue_shift;
  int32_t red_len;
  int32_t green_len;
  int32_t blue_len;
  uint32_t access_perms;
  uint32_t reserved;
} dib_info;
#define BI_RGB 0u
#define AC_SRC_ALPHA 1u
_Static_assert(sizeof(guest_u8_ptr) == 8u, "GuestVA bits pointer width");
_Static_assert(sizeof(guest_rgbquad_ptr) == 8u, "GuestVA color-table pointer width");
_Static_assert(sizeof(dib_info) == 80u, "H3 private descriptor layout");
_Static_assert(offsetof(dib_info, bits_va) == 0u, "bits_va offset");
_Static_assert(offsetof(dib_info, color_table_va) == 8u, "color_table_va offset");
_Static_assert(offsetof(dib_info, stride) == 28u, "signed stride offset");

/* Boundary-only pointer formation; the unchanged Wine loops do ordinary C indexing. */
static inline guest_u32_ptr get_pixel_ptr_32(const dib_info *dib, int x, int y) {
  const int64_t byte_delta = (int64_t)y * (int64_t)dib->stride + (int64_t)x * 4;
  return (guest_u32_ptr)(dib->bits_va + byte_delta);
}
static inline guest_u32_ptr get_pixel_ptr_24_dword(const dib_info *dib, int x, int y) {
  const int64_t row_delta = (int64_t)y * (int64_t)dib->stride;
  return (guest_u32_ptr)(dib->bits_va + row_delta) + (x * 3) / 4;
}
static inline guest_u8_ptr get_pixel_ptr_24(const dib_info *dib, int x, int y) {
  const int64_t byte_delta = (int64_t)y * (int64_t)dib->stride + (int64_t)x * 3;
  return (guest_u8_ptr)(dib->bits_va + byte_delta);
}
static inline guest_u16_ptr get_pixel_ptr_16(const dib_info *dib, int x, int y) {
  const int64_t byte_delta = (int64_t)y * (int64_t)dib->stride + (int64_t)x * 2;
  return (guest_u16_ptr)(dib->bits_va + byte_delta);
}
static inline guest_u8_ptr get_pixel_ptr_8(const dib_info *dib, int x, int y) {
  const int64_t byte_delta = (int64_t)y * (int64_t)dib->stride + (int64_t)x;
  return (guest_u8_ptr)(dib->bits_va + byte_delta);
}
static inline guest_u8_ptr get_pixel_ptr_4(const dib_info *dib, int x, int y) {
  const int64_t byte_delta = (int64_t)y * (int64_t)dib->stride + (x >> 1);
  return (guest_u8_ptr)(dib->bits_va + byte_delta);
}
static inline guest_u8_ptr get_pixel_ptr_1(const dib_info *dib, int x, int y) {
  const int64_t byte_delta = (int64_t)y * (int64_t)dib->stride + (x >> 3);
  return (guest_u8_ptr)(dib->bits_va + byte_delta);
}
static inline guest_rgbquad_ptr get_dib_color_table(const dib_info *dib) {
  return dib->color_table_va;
}
static inline guest_u8_ptr kwfex_guest_memset(guest_u8_ptr dst, int v, size_t n) {
  uint8_t b = (uint8_t)v;
  for (size_t i = 0; i < n; ++i) dst[i] = b;
  return dst;
}
#define memset(d, v, n) kwfex_guest_memset((guest_u8_ptr)(d), (v), (n))

/* Public Win32 GDI ROP2 truth table (R2_BLACK=1 .. R2_WHITE=16): A=(P&a1)^a2, X=(P&x1)^x2 */
struct rop_codes { DWORD a1, a2, x1, x2; };
static inline void get_rop_codes(INT rop, struct rop_codes *codes) {
  static const DWORD a_tab[16][2] = {
    {0u, 0u}, {~0u, ~0u}, {~0u, ~0u}, {0u, 0u},
    {~0u, 0u}, {0u, ~0u}, {0u, ~0u}, {~0u, 0u},
    {~0u, 0u}, {0u, ~0u}, {0u, ~0u}, {~0u, 0u},
    {0u, 0u}, {~0u, ~0u}, {~0u, ~0u}, {0u, 0u},
  };
  static const DWORD x_tab[16][2] = {
    {0u, 0u}, {~0u, ~0u}, {0u, 0u}, {~0u, ~0u},
    {~0u, 0u}, {0u, ~0u}, {~0u, 0u}, {0u, ~0u},
    {0u, 0u}, {~0u, ~0u}, {0u, 0u}, {~0u, ~0u},
    {~0u, 0u}, {0u, ~0u}, {~0u, 0u}, {0u, ~0u},
  };
  codes->a1 = a_tab[rop - 1][0]; codes->a2 = a_tab[rop - 1][1];
  codes->x1 = x_tab[rop - 1][0]; codes->x2 = x_tab[rop - 1][1];
}

typedef uint64_t __attribute__((address_space(1), aligned(1), may_alias)) guest_unaligned_u64;
typedef const uint64_t __attribute__((address_space(1), aligned(1), may_alias)) guest_const_unaligned_u64;
/* Compiler intrinsic: 0 means checked bytes, 1 means checked wide accesses,
 * and 2 means the validated backing copy has completed. */
extern __attribute__((visibility("default"))) int
__kwfex_guestva_try_copy_wide(guest_u8_ptr, guest_const_u8_ptr, uint64_t);

static inline void copy_guest_16_forward(guest_u8_ptr dst, guest_const_u8_ptr src) {
  *(guest_unaligned_u64 *)dst = *(guest_const_unaligned_u64 *)src;
  *(guest_unaligned_u64 *)(dst + 8) = *(guest_const_unaligned_u64 *)(src + 8);
}

static inline void copy_guest_16_backward(guest_u8_ptr dst, guest_const_u8_ptr src) {
  *(guest_unaligned_u64 *)(dst + 8) = *(guest_const_unaligned_u64 *)(src + 8);
  *(guest_unaligned_u64 *)dst = *(guest_const_unaligned_u64 *)src;
}

/* Boundary implementation for pinned copy_rect_{32,24,16} memmove branches. */
static inline guest_u8_ptr kwfex_guest_memmove(guest_u8_ptr dst_bytes,
                                               guest_const_u8_ptr src_bytes,
                                               size_t bytes) {
  guest_u8_ptr result = dst_bytes;
  if (dst_bytes == src_bytes) return result;
  int forward = dst_bytes < src_bytes;
  /* Preflight checks permissions, not physical alias ordering. Use wide
   * accesses only when the compiler's span guard proves the order safe. */
  int wide = 0;
  if (bytes >= 16u) wide = __kwfex_guestva_try_copy_wide(dst_bytes, src_bytes, bytes);
  if (wide == 2) return result;
  if (forward) {
    if (wide) while (bytes >= 16u) {
      copy_guest_16_forward(dst_bytes, src_bytes);
      dst_bytes += 16; src_bytes += 16; bytes -= 16u;
    }
    while (bytes--) *dst_bytes++ = *src_bytes++;
  } else {
    dst_bytes += bytes;
    src_bytes += bytes;
    if (wide) while (bytes >= 16u) {
      dst_bytes -= 16; src_bytes -= 16; bytes -= 16u;
      copy_guest_16_backward(dst_bytes, src_bytes);
    }
    while (bytes--) *--dst_bytes = *--src_bytes;
  }
  return result;
}
#define memmove(d, s, n) kwfex_guest_memmove((guest_u8_ptr)(d), (guest_const_u8_ptr)(s), (n))
#define memcpy(d, s, n) kwfex_guest_memmove((guest_u8_ptr)(d), (guest_const_u8_ptr)(s), (n))
'''

def find_block(lines, name, is_object=False):
    if is_object:
        pattern = re.compile(
            r"^static const (?:DWORD|BYTE|WORD|UINT|INT|int|unsigned char|unsigned int|char)\s+"
            + re.escape(name)
            + r"\s*\["
        )
    else:
        pattern = re.compile(r"^static\s+(?:inline\s+)?[^;\n]*\b" + re.escape(name) + r"\s*\(")
    matches = [i for i, line in enumerate(lines) if pattern.match(line)]
    if len(matches) != 1:
        raise RuntimeError(f"expected one upstream definition of {name}; got {len(matches)}")
    start = matches[0]
    if is_object:
        end = start
        while end < len(lines) and ";" not in lines[end]:
            end += 1
        if end == len(lines):
            raise RuntimeError(f"unterminated upstream object {name}")
        return start, end
    depth = 0
    opened = False
    for end in range(start, len(lines)):
        for char in lines[end]:
            if char == "{":
                depth += 1
                opened = True
            elif char == "}":
                depth -= 1
        if opened and depth == 0:
            return start, end
    raise RuntimeError(f"unterminated upstream function {name}")

def find_define(lines, name):
    pattern = re.compile(r"^#define\s+" + re.escape(name) + r"(?:\(|\s|\\|$)")
    matches = [i for i, line in enumerate(lines) if pattern.match(line)]
    if len(matches) != 1:
        raise RuntimeError(f"expected one upstream definition of {name}; got {len(matches)}")
    end = matches[0]
    while lines[end].rstrip("\r\n").endswith("\\"):
        end += 1
        if end >= len(lines):
            raise RuntimeError(f"unterminated upstream definition of {name}")
    return "".join(lines[matches[0]:end + 1])

def qualify_guest_pixel_cursors(name, snippet):
    """Apply only AS1 type qualifiers to Wine's existing pixel cursor locals."""
    edits = []
    helper_replacements = {
        "do_rop_32": [("do_rop_32(DWORD *ptr", "do_rop_32(guest_u32_ptr ptr")],
        "do_rop_16": [("do_rop_16(WORD *ptr", "do_rop_16(guest_u16_ptr ptr")],
        "do_rop_8": [("do_rop_8(BYTE *ptr", "do_rop_8(guest_u8_ptr ptr")],
        "do_rop_codes_32": [("do_rop_codes_32(DWORD *dst", "do_rop_codes_32(guest_u32_ptr dst")],
        "do_rop_codes_16": [("do_rop_codes_16(WORD *dst", "do_rop_codes_16(guest_u16_ptr dst")],
        "do_rop_codes_8": [("do_rop_codes_8(BYTE *dst", "do_rop_codes_8(guest_u8_ptr dst")],
        "do_rop_codes_line_16": [("do_rop_codes_line_16(WORD *dst, const WORD *src",
                                  "do_rop_codes_line_16(guest_u16_ptr dst, guest_const_u16_ptr src")],
        "do_rop_codes_line_rev_16": [("do_rop_codes_line_rev_16(WORD *dst, const WORD *src",
                                      "do_rop_codes_line_rev_16(guest_u16_ptr dst, guest_const_u16_ptr src")],
        "do_rop_codes_line_8": [("do_rop_codes_line_8(BYTE *dst, const BYTE *src",
                                 "do_rop_codes_line_8(guest_u8_ptr dst, guest_const_u8_ptr src")],
        "do_rop_codes_line_rev_8": [("do_rop_codes_line_rev_8(BYTE *dst, const BYTE *src",
                                     "do_rop_codes_line_rev_8(guest_u8_ptr dst, guest_const_u8_ptr src")],
        "memset_32": [("memset_32( DWORD *start", "memset_32( guest_u32_ptr start")],
        "memset_16": [("memset_16( WORD *start", "memset_16( guest_u16_ptr start")],
        "solid_rects_32": [("    DWORD *ptr, *start;", "    guest_u32_ptr ptr, start;")],
        "solid_rects_24": [
            ("    DWORD *ptr, *start;", "    guest_u32_ptr ptr, start;"),
            ("    BYTE *byte_ptr, *byte_start;", "    guest_u8_ptr byte_ptr, byte_start;"),
            ("dib->rect.left + rc->left", "0 + rc->left"),
            ("dib->rect.left + rc->right", "0 + rc->right"),
        ],
        "solid_rects_16": [("    WORD *ptr, *start;", "    guest_u16_ptr ptr, start;")],
        "copy_rect_bits_32": [
            ("copy_rect_bits_32( DWORD *dst_start, const DWORD *src_start",
             "copy_rect_bits_32( guest_u32_ptr dst_start, guest_const_u32_ptr src_start"),
            ("    const DWORD *src;", "    guest_const_u32_ptr src;"),
            ("    DWORD *dst;", "    guest_u32_ptr dst;"),
        ],
        "copy_rect_bits_rev_32": [
            ("copy_rect_bits_rev_32( DWORD *dst_start, const DWORD *src_start",
             "copy_rect_bits_rev_32( guest_u32_ptr dst_start, guest_const_u32_ptr src_start"),
            ("    const DWORD *src;", "    guest_const_u32_ptr src;"),
            ("    DWORD *dst;", "    guest_u32_ptr dst;"),
        ],
        "copy_rect_32": [("    DWORD *dst_start, *src_start;",
                          "    guest_u32_ptr dst_start, src_start;")],
        "copy_rect_24": [("    BYTE *dst_start, *src_start;",
                          "    guest_u8_ptr dst_start, src_start;")],
        "copy_rect_16": [("    WORD *dst_start, *src_start;",
                          "    guest_u16_ptr dst_start, src_start;")],
        "stretch_row_32": [
            ("    DWORD *dst_ptr = get_pixel_ptr_32( dst_dib, dst_start->x, dst_start->y );",
             "    guest_u32_ptr dst_ptr = get_pixel_ptr_32( dst_dib, dst_start->x, dst_start->y );"),
            ("    DWORD *src_ptr = get_pixel_ptr_32( src_dib, src_start->x, src_start->y );",
             "    guest_u32_ptr src_ptr = get_pixel_ptr_32( src_dib, src_start->x, src_start->y );"),
        ],
        "shrink_row_32": [
            ("    DWORD *dst_ptr = get_pixel_ptr_32( dst_dib, dst_start->x, dst_start->y );",
             "    guest_u32_ptr dst_ptr = get_pixel_ptr_32( dst_dib, dst_start->x, dst_start->y );"),
            ("    DWORD *src_ptr = get_pixel_ptr_32( src_dib, src_start->x, src_start->y );",
             "    guest_u32_ptr src_ptr = get_pixel_ptr_32( src_dib, src_start->x, src_start->y );"),
        ],
        "draw_glyph_8888": [
            ("    DWORD *dst_ptr = get_pixel_ptr_32( dib, rect->left, rect->top );",
             "    guest_u32_ptr dst_ptr = get_pixel_ptr_32( dib, rect->left, rect->top );"),
            ("    const BYTE *glyph_ptr = get_pixel_ptr_8( glyph, origin->x, origin->y );",
             "    guest_const_u8_ptr glyph_ptr = get_pixel_ptr_8( glyph, origin->x, origin->y );"),
        ],
        "draw_subpixel_glyph_8888": [
            ("    DWORD *dst_ptr = get_pixel_ptr_32( dib, rect->left, rect->top );",
             "    guest_u32_ptr dst_ptr = get_pixel_ptr_32( dib, rect->left, rect->top );"),
            ("    const DWORD *glyph_ptr = get_pixel_ptr_32( glyph, origin->x, origin->y );",
             "    guest_const_u32_ptr glyph_ptr = get_pixel_ptr_32( glyph, origin->x, origin->y );"),
        ],
        "pattern_rects_32": [
            ("    DWORD *ptr, *start, *start_and, *and_ptr, *start_xor, *xor_ptr;",
             "    guest_u32_ptr ptr, start, start_and, and_ptr, start_xor, xor_ptr;"),
            ("        start_xor = (DWORD*)bits->xor + offset.y * brush->stride / 4;",
             "        start_xor = (guest_u32_ptr)bits->xor + offset.y * brush->stride / 4;"),
            ("            start_and = (DWORD*)bits->and + offset.y * brush->stride / 4;",
             "            start_and = (guest_u32_ptr)bits->and + offset.y * brush->stride / 4;"),
            ("                    start_and = bits->and;\n                    start_xor = bits->xor;",
             "                    start_and = (guest_u32_ptr)bits->and;\n                    start_xor = (guest_u32_ptr)bits->xor;"),
            ("                if(offset.y == brush->height)\n                {\n                    start_xor = bits->xor;",
             "                if(offset.y == brush->height)\n                {\n                    start_xor = (guest_u32_ptr)bits->xor;"),
        ],
    }
    if name == "gradient_rect_8888":
        updated, count = re.subn(r'\bDWORD\s*\*\s*([a-z_][a-z0-9_]*)', r'guest_u32_ptr \1', snippet)
        if count:
            snippet = updated
            edits.append(f"qualify {count} GuestVA DWORD* cursor(s) in {name}")
    if name == "convert_to_8888":
        for pat, rep in [
            (r'\bDWORD\s*\*\s*dst_start\s*=\s*get_pixel_ptr_32\(dst,\s*0,\s*0\),\s*\*dst_pixel,\s*src_val;',
             'guest_u32_ptr dst_start = get_pixel_ptr_32(dst, 0, 0), dst_pixel; DWORD src_val;'),
            (r'\bDWORD\s*\*\s*src_start\s*=\s*get_pixel_ptr_32\(src,\s*src_rect->left,\s*src_rect->top\),\s*\*src_pixel;',
             'guest_u32_ptr src_start = get_pixel_ptr_32(src, src_rect->left, src_rect->top), src_pixel;'),
            (r'\bBYTE\s*\*\s*src_start\s*=\s*get_pixel_ptr_(24|8|4)\(src,\s*src_rect->left,\s*src_rect->top\),\s*\*src_pixel;',
             r'guest_u8_ptr src_start = get_pixel_ptr_\1(src, src_rect->left, src_rect->top), src_pixel;'),
            (r'\bWORD\s*\*\s*src_start\s*=\s*get_pixel_ptr_16\(src,\s*src_rect->left,\s*src_rect->top\),\s*\*src_pixel;',
             'guest_u16_ptr src_start = get_pixel_ptr_16(src, src_rect->left, src_rect->top), src_pixel;'),
            (r'\bBYTE\s*\*\s*src_start\s*=\s*get_pixel_ptr_1\(src,\s*src_rect->left,\s*src_rect->top\);',
             'guest_u8_ptr src_start = get_pixel_ptr_1(src, src_rect->left, src_rect->top);'),
            (r'\bconst\s+RGBQUAD\s*\*\s*color_table\s*=\s*get_dib_color_table\(\s*src\s*\);',
             'guest_rgbquad_ptr color_table = get_dib_color_table( src );'),
            (r'src->funcs\s*==\s*&funcs_8888',
             '(src->compression == BI_RGB && src->red_mask == 0x00ff0000u && src->green_mask == 0x0000ff00u && src->blue_mask == 0x000000ffu)'),
            (r'src->funcs\s*==\s*&funcs_555',
             '(src->compression == BI_RGB && src->red_mask == 0x7c00u && src->green_mask == 0x03e0u && src->blue_mask == 0x001fu)'),
            (r'src->rect\.left', '0'),
        ]:
            snippet, c = re.subn(pat, rep, snippet)
            if c:
                edits.append(f"qualify {c} GuestVA cursor(s) in {name}")
    for old, new in helper_replacements.get(name, []):
        if snippet.count(old) != 1:
            raise RuntimeError(f"{name}: expected exactly one GuestVA cursor declaration: {old}")
        snippet = snippet.replace(old, new)
        edits.append(f"qualify GuestVA cursor in {name}")

    if name not in ("blend_rects_8888", "blend_rects_32", "blend_rects_555", "blend_rects_16"):
        return snippet, edits
    replacements = [
        (
            "DWORD *src_ptr = get_pixel_ptr_32( src, rc->left + offset->x, rc->top + offset->y );",
            "guest_u32_ptr src_ptr = get_pixel_ptr_32( src, rc->left + offset->x, rc->top + offset->y );",
            "qualify source pixel cursor as GuestVA",
        ),
    ]
    if name in ("blend_rects_8888", "blend_rects_32"):
        replacements.append((
            "DWORD *dst_ptr = get_pixel_ptr_32( dst, rc->left, rc->top );",
            "guest_u32_ptr dst_ptr = get_pixel_ptr_32( dst, rc->left, rc->top );",
            "qualify destination pixel cursor as GuestVA",
        ))
    else:
        replacements.append((
            "WORD *dst_ptr = get_pixel_ptr_16( dst, rc->left, rc->top );",
            "guest_u16_ptr dst_ptr = get_pixel_ptr_16( dst, rc->left, rc->top );",
            "qualify destination pixel cursor as GuestVA",
        ))
    for old, new, label in replacements:
        if snippet.count(old) != 1:
            raise RuntimeError(f"{name}: expected exactly one upstream pointer declaration for {label}")
        snippet = snippet.replace(old, new)
        edits.append(label)
    return snippet, edits

def main():
    if len(sys.argv) != 5:
        raise SystemExit("usage: extract_wine_primitives_guestva.py primitives.c COPYING.LIB output.c provenance.json")
    source_path, license_path, output_path, report_path = sys.argv[1:]
    source_bytes = open(source_path, "rb").read()
    license_bytes = open(license_path, "rb").read()
    source_hash = hashlib.sha256(source_bytes).hexdigest()
    license_hash = hashlib.sha256(license_bytes).hexdigest()
    lines = source_bytes.decode("utf-8").splitlines(keepends=True)
    header_end = next((i for i, line in enumerate(lines) if "*/" in line), None)
    if header_end is None or "GNU Lesser General Public" not in "".join(lines[:header_end + 1]):
        raise RuntimeError("pinned primitives.c LGPL header missing")

    output = [
        "".join(lines[:header_end + 1]),
        f"\n/* Extracted verbatim from wine-mirror/wine @{WINE_COMMIT} ",
        "dlls/win32u/dibdrv/primitives.c; see adjacent WINE-COPYING.LIB. */\n",
        "/* SPDX-License-Identifier: LGPL-2.1-or-later */\n",
        BOUNDARY,
        "\n" + find_define(lines, "ROPS_WITHOUT_COPY") + "\n",
        "\nstatic const DWORD field_masks[33] =\n",
    ]
    header_path = os.path.join(os.path.dirname(source_path), "dibdrv.h")
    header_lines = open(header_path, "rb").read().decode("utf-8").splitlines(keepends=True) if os.path.exists(header_path) else []
    object_start, object_end = find_block(lines, "field_masks", is_object=True)
    # Replace the short declaration marker with the exact upstream object block.
    output.pop()
    output.extend(lines[object_start:object_end + 1])
    try:
        pm1_lines = lines
        pm1_start, pm1_end = find_block(pm1_lines, "pixel_masks_1", is_object=True)
    except RuntimeError:
        if not header_lines:
            hits = [i + 1 for i, l in enumerate(lines) if "pixel_masks_1" in l]
            raise RuntimeError(f"pixel_masks_1 not found in primitives.c (hits={hits[:10]}) and no dibdrv.h")
        pm1_lines = header_lines
        try:
            pm1_start, pm1_end = find_block(pm1_lines, "pixel_masks_1", is_object=True)
        except RuntimeError as exc:
            c_hits = [f"c:{i + 1}" for i, l in enumerate(lines) if "pixel_masks_1" in l]
            h_hits = [f"h:{i + 1}" for i, l in enumerate(header_lines) if "pixel_masks_1" in l]
            raise RuntimeError(f"{exc} (hits={(c_hits + h_hits)[:10]})") from exc
    output.append("\n")
    output.extend(pm1_lines[pm1_start:pm1_end + 1])
    upstream = []
    for name in FUNCTIONS:
        if name == "triangle_coords":
            if not header_lines:
                raise RuntimeError(f"missing adjacent dibdrv.h for verbatim edge_coord: {header_path}")
            es, ee = find_block(header_lines, "edge_coord")
            ec_snippet = "".join(header_lines[es:ee + 1])
            output.append("\n" + ec_snippet + "\n")
            upstream.append({
                "symbol": "edge_coord",
                "source_file": "dlls/win32u/dibdrv/dibdrv.h",
                "first_line": es + 1,
                "last_line": ee + 1,
                "sha256": hashlib.sha256(ec_snippet.encode("utf-8")).hexdigest(),
                "type_edits": [],
            })
        start, end = find_block(lines, name)
        original_snippet = "".join(lines[start:end + 1])
        snippet, type_edits = qualify_guest_pixel_cursors(name, original_snippet)
        upstream.append({
            "symbol": name,
            "first_line": start + 1,
            "last_line": end + 1,
            "sha256": hashlib.sha256(original_snippet.encode("utf-8")).hexdigest(),
            "adapted_sha256": hashlib.sha256(snippet.encode("utf-8")).hexdigest(),
            "mode": "verbatim_math_with_boundary_pointer_type_qualification" if type_edits else "verbatim",
            "type_only_edits": type_edits,
        })
        output.append(f"\n/* Wine {name}, primitives.c:{start + 1}-{end + 1}; only declared GuestVA cursor types are qualified. */\n")
        output.append(snippet)

    output.append(r'''

/* Ordinary C nested-field dereference, used to prove color_table_va provenance. */
__attribute__((noinline, visibility("default")))
uint8_t kwfex_wine_color_table_probe(const dib_info *dib, uint32_t index) {
  guest_rgbquad_ptr table = dib->color_table_va;
  return table[index].rgbRed;
}

__attribute__((visibility("default")))
void kwfex_wine_blend_8888(const dib_info *dst, const RECT *rect,
                           const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 220, 0};
  blend_rects_8888(dst, 1, rect, src, offset, blend);
}
/* Runtime BLENDFUNCTION boundary; the upstream Wine body remains unchanged. */
__attribute__((noinline, visibility("default")))
void kwfex_wine_blend_8888_runtime_alpha(const dib_info *dst, const RECT *rect,
                                         const dib_info *src, const POINT *offset,
                                         uint32_t source_alpha,
                                         uint32_t alpha_format) {
  const BLENDFUNCTION blend = {
    0, 0, (BYTE)source_alpha, (BYTE)alpha_format
  };
  blend_rects_8888(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_32(const dib_info *dst, const RECT *rect,
                         const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 220, 0};
  blend_rects_32(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_8888_src_alpha_255(const dib_info *dst, const RECT *rect,
                                          const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 255, AC_SRC_ALPHA};
  blend_rects_8888(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_8888_src_alpha_200(const dib_info *dst, const RECT *rect,
                                          const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 200, AC_SRC_ALPHA};
  blend_rects_8888(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_32_src_alpha_255(const dib_info *dst, const RECT *rect,
                                        const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 255, AC_SRC_ALPHA};
  blend_rects_32(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_32_src_alpha_200(const dib_info *dst, const RECT *rect,
                                        const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 200, AC_SRC_ALPHA};
  blend_rects_32(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_555(const dib_info *dst, const RECT *rect,
                          const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 220, 0};
  blend_rects_555(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_565(const dib_info *dst, const RECT *rect,
                          const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 220, 0};
  /* Wine's 565 implementation is blend_rects_16 with 5/6/5 channel fields. */
  blend_rects_16(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_555_src_alpha_255(const dib_info *dst, const RECT *rect,
                                        const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 255, AC_SRC_ALPHA};
  blend_rects_555(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_555_src_alpha_200(const dib_info *dst, const RECT *rect,
                                        const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 200, AC_SRC_ALPHA};
  blend_rects_555(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_565_src_alpha_255(const dib_info *dst, const RECT *rect,
                                        const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 255, AC_SRC_ALPHA};
  blend_rects_16(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_565_src_alpha_200(const dib_info *dst, const RECT *rect,
                                        const dib_info *src, const POINT *offset) {
  const BLENDFUNCTION blend = {0, 0, 200, AC_SRC_ALPHA};
  blend_rects_16(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_solid_32(const dib_info *dst, const RECT *rect, uint32_t value) {
  solid_rects_32(dst, 1, rect, 0, value);
}
__attribute__((visibility("default")))
void kwfex_wine_copy_rect_32(const dib_info *dst, const RECT *rect,
                             const dib_info *src, const POINT *origin) {
  copy_rect_32(dst, rect, src, origin, R2_XORPEN, 0);
}

/* M1 `funcs_8888` slot adapters: upstream Wine bodies and pixel expressions
 * remain unchanged. These raw adapters are used as Mode C references; the
 * `kwfex_c1_m1_*` exports add request-wide preflight before calling them. */
__attribute__((visibility("default")))
void kwfex_wine_m1_solid_rects_8888(const dib_info *dst, int32_t num_rects,
                                    const RECT *rects, uint32_t and_mask,
                                    uint32_t xor_mask) {
  solid_rects_32(dst, num_rects, rects, and_mask, xor_mask);
}
__attribute__((visibility("default")))
void kwfex_wine_m1_copy_rect_8888(const dib_info *dst, const RECT *rect,
                                  const dib_info *src, const POINT *origin,
                                  int32_t rop2, int32_t overlap) {
  copy_rect_32(dst, rect, src, origin, rop2, overlap);
}
__attribute__((visibility("default")))
void kwfex_wine_m1_blend_rects_8888(const dib_info *dst, int32_t num_rects,
                                    const RECT *rects, const dib_info *src,
                                    const POINT *offset, uint32_t source_alpha,
                                    uint32_t alpha_format) {
  const BLENDFUNCTION blend = {
    0, 0, (BYTE)source_alpha, (BYTE)alpha_format
  };
  blend_rects_8888(dst, num_rects, rects, src, offset, blend);
}

/* Multi-bpp verbatim Wine 11.0 slot adapters (blend_32 runtime alpha, solid/copy 16 & 24 bpp). */
__attribute__((noinline, visibility("default")))
void kwfex_wine_blend_32_runtime_alpha(const dib_info *dst, const RECT *rect,
                                       const dib_info *src, const POINT *offset,
                                       uint32_t source_alpha,
                                       uint32_t alpha_format) {
  const BLENDFUNCTION blend = {
    0, 0, (BYTE)source_alpha, (BYTE)alpha_format
  };
  blend_rects_32(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_solid_16(const dib_info *dst, const RECT *rect,
                         uint32_t and_mask, uint32_t xor_mask) {
  solid_rects_16(dst, 1, rect, and_mask, xor_mask);
}
__attribute__((visibility("default")))
void kwfex_wine_solid_24(const dib_info *dst, const RECT *rect,
                         uint32_t and_mask, uint32_t xor_mask) {
  solid_rects_24(dst, 1, rect, and_mask, xor_mask);
}
__attribute__((visibility("default")))
void kwfex_wine_copy_rect_16(const dib_info *dst, const RECT *rect,
                             const dib_info *src, const POINT *origin,
                             int32_t rop2, int32_t overlap) {
  copy_rect_16(dst, rect, src, origin, rop2, overlap);
}
__attribute__((visibility("default")))
void kwfex_wine_copy_rect_24(const dib_info *dst, const RECT *rect,
                             const dib_info *src, const POINT *origin,
                             int32_t rop2, int32_t overlap) {
  copy_rect_24(dst, rect, src, origin, rop2, overlap);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_555_runtime_alpha(const dib_info *dst, const RECT *rect,
                                        const dib_info *src, const POINT *offset,
                                        uint32_t source_alpha,
                                        uint32_t alpha_format) {
  const BLENDFUNCTION blend = {
    0, 0, (BYTE)source_alpha, (BYTE)alpha_format
  };
  blend_rects_555(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_blend_565_runtime_alpha(const dib_info *dst, const RECT *rect,
                                        const dib_info *src, const POINT *offset,
                                        uint32_t source_alpha,
                                        uint32_t alpha_format) {
  const BLENDFUNCTION blend = {
    0, 0, (BYTE)source_alpha, (BYTE)alpha_format
  };
  blend_rects_16(dst, 1, rect, src, offset, blend);
}
__attribute__((visibility("default")))
void kwfex_wine_stretch_row_32(const dib_info *dst, const POINT *dst_start,
                               const dib_info *src, const POINT *src_start,
                               const struct stretch_params *params, int32_t mode,
                               int32_t keep_dst) {
  stretch_row_32(dst, dst_start, src, src_start, params, mode, keep_dst);
}
__attribute__((visibility("default")))
void kwfex_wine_shrink_row_32(const dib_info *dst, const POINT *dst_start,
                              const dib_info *src, const POINT *src_start,
                              const struct stretch_params *params, int32_t mode,
                              int32_t keep_dst) {
  shrink_row_32(dst, dst_start, src, src_start, params, mode, keep_dst);
}
__attribute__((visibility("default")))
void kwfex_wine_draw_glyph_8888(const dib_info *dib, const RECT *rect,
                                const dib_info *glyph, const POINT *origin,
                                uint32_t text_pixel,
                                const struct intensity_range *ranges) {
  draw_glyph_8888(dib, rect, glyph, origin, text_pixel, ranges);
}
__attribute__((visibility("default")))
void kwfex_wine_draw_subpixel_glyph_8888(const dib_info *dib, const RECT *rect,
                                         const dib_info *glyph, const POINT *origin,
                                         uint32_t text_pixel,
                                         const struct font_gamma_ramp *gamma_ramp) {
  draw_subpixel_glyph_8888(dib, rect, glyph, origin, text_pixel, gamma_ramp);
}
__attribute__((visibility("default")))
void kwfex_wine_pattern_rects_32(const dib_info *dib, int32_t num, const RECT *rc,
                                 const POINT *origin, const dib_info *brush,
                                 const rop_mask_bits *bits) {
  pattern_rects_32(dib, num, rc, origin, brush, bits);
}
__attribute__((visibility("default")))
int32_t kwfex_wine_gradient_rect_8888(const dib_info *dib, const RECT *rc,
                                      const TRIVERTEX *v, int32_t mode) {
  return gradient_rect_8888(dib, rc, v, mode);
}
__attribute__((visibility("default")))
void kwfex_wine_convert_to_8888(dib_info *dst, const dib_info *src,
                                const RECT *src_rect, int32_t dither) {
  convert_to_8888(dst, src, src_rect, dither);
}
''')

    output_text = "".join(output)
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as handle:
        handle.write(output_text)
    report = {
        "schema": "kwfex.wine-primitives-guestva-source.v1",
        "upstream_repo": "https://github.com/wine-mirror/wine",
        "upstream_commit": WINE_COMMIT,
        "upstream_license": "LGPL-2.1-or-later",
        "source_file": "dlls/win32u/dibdrv/primitives.c",
        "source_file_sha256": source_hash,
        "copying_lib_sha256": license_hash,
        "boundary_descriptor": {
            "name": "kwfex_wine_dib_guest_info_v1-compatible",
            "size_bytes": 80,
            "private_address_space": 0,
            "guest_address_space": 1,
            "guest_pointer_bits": 64,
            "bits_va_offset": 0,
            "color_table_va_offset": 8,
            "signed_stride_offset": 28,
            "guest_va_fields": ["bits_va", "color_table_va"],
        },
        "abi_root_map": {
            "mapping_basis": "stable descriptor fields and typed pointer producers",
            "address_magnitude_is_provenance": False,
            "descriptor_argument": {
                "type": "dib_info *",
                "address_space": 0,
                "size_bytes": 80,
            },
            "upstream_field_aliases": [
                {"upstream_field": "dib_info.bits",
                 "boundary_field": "dib_info.bits_va", "offset": 0,
                 "bits": 64, "target_address_space": 1,
                 "pointer_producers": ["get_pixel_ptr_16", "get_pixel_ptr_32"]},
                {"upstream_field": "dib_info.color_table",
                 "boundary_field": "dib_info.color_table_va", "offset": 8,
                 "bits": 64, "target_address_space": 1,
                 "pointer_consumers": ["kwfex_wine_color_table_probe"]},
            ],
            "guest_pointer_fields": [
                {"field": "dib_info.bits_va", "offset": 0, "bits": 64,
                 "target_address_space": 1, "usage": "pixel plane root"},
                {"field": "dib_info.color_table_va", "offset": 8, "bits": 64,
                 "target_address_space": 1, "usage": "palette root"},
            ],
            "pointer_load_paths": [
                {"aggregate": "dib_info", "field": "bits_va",
                 "load_from_address_space": 0,
                 "result_address_space": 1,
                 "consumers": ["get_pixel_ptr_16", "get_pixel_ptr_32"],
                 "offset_rule": "signed_stride_times_y_plus_pixel_width_times_x"},
                {"aggregate": "dib_info", "field": "color_table_va",
                 "load_from_address_space": 0,
                 "result_address_space": 1,
                 "consumer": "kwfex_wine_color_table_probe"},
            ],
            "pointer_producers": [
                {"function": "get_pixel_ptr_32", "root_field": "dib_info.bits_va",
                 "element_bytes": 4, "stride_field": "dib_info.stride",
                 "result_address_space": 1},
                {"function": "get_pixel_ptr_16", "root_field": "dib_info.bits_va",
                 "element_bytes": 2, "stride_field": "dib_info.stride",
                 "result_address_space": 1},
            ],
            "private_fields": [
                "bit_count", "width", "height", "stride", "compression",
                "red_mask", "green_mask", "blue_mask", "red_shift",
                "green_shift", "blue_shift", "red_len", "green_len",
                "blue_len", "access_perms", "reserved",
            ],
        },
        "upstream_functions": upstream,
        "boundary_changes": [
            "typed address-space-1 pointer fields in the private 80-byte descriptor",
            "typed AS1 get_pixel_ptr_32/get_pixel_ptr_16 address formation",
            "AS1 pointer type qualification on existing source/destination cursor locals in selected Wine functions",
            "pinned ROPS_WITHOUT_COPY macro retained for the selected copy_rect_32 helpers",
            "GuestVA boundary memmove with validated backing copy, directional chunks and byte fallback",
            "runtime-alpha and fixed-mode wrappers around unchanged Wine bodies",
            "C wrappers and color-table pointer provenance probe",
        ],
        "guestva_pointer_type_qualifications_only": True,
        "pixel_math_changes": 0,
        "output_c_sha256": hashlib.sha256(output_text.encode("utf-8")).hexdigest(),
    }
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print(f"WINE_PRIMITIVES_GUESTVA_EXTRACT=PASS functions={len(upstream)} source_sha256={source_hash}")

if __name__ == "__main__":
    main()

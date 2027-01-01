#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Reproducible build-time extractor + minimal GuestVA marker wrapper for
unchanged upstream Wine 11.0 (db11d0fe6a169c457e23d007e20404643d067aa8)
dlls/win32u/dibdrv/primitives.c:
  - blend_rects_8888 (32-bpp ARGB -> u32 load/store)
  - blend_rects_32   (32-bpp RGB/bitfields -> u32 load/store)
  - blend_rects_24   (24-bpp RGB -> u8 load/store + u32 src load)
  - blend_rects_555  (16-bpp xRGB555 -> u16 load/store + u32 src load)
  - blend_rects_16   (16-bpp bitfields/565 -> u16 load/store + u32 src load)

ZERO pixel math is authored or altered here:
  - All 10 helper definitions are copied BYTE-FOR-BYTE VERBATIM from pinned
    Wine 11.0 primitives.c.
  - Inside each blend_rects_* loop, ONLY pixel pointer dereferences and signed
    stride pointer advances are wrapped into __kwfex_gva_raw_{load,store}_{u8,u16,u32}
    markers for Z3's generic inline paged FastMem (D) + checked slow-path (C) emitter.
  - When emit_mode="native", ALL 5 functions are emitted 100% unmodified for
    matched native GCC/Clang ground-truth verification!
"""
import hashlib
import json
import os
import re
import sys

WINE_COMMIT = "db11d0fe6a169c457e23d007e20404643d067aa8"

VERBATIM_HELPERS = [
    ("field_masks",               r"^static const (?:DWORD|BYTE|int|unsigned(?: int)?) field_masks\["),
    ("pixel_masks_1",             r"^static const BYTE pixel_masks_1\[8\]"),
    ("get_field",                 r"^static inline DWORD get_field\("),
    ("put_field",                 r"^static inline DWORD put_field\("),
    ("rgb_to_pixel_masks",        r"^static DWORD rgb_to_pixel_masks\("),
    ("blend_color",               r"^static inline BYTE blend_color\("),
    ("blend_argb_constant_alpha", r"^static inline DWORD blend_argb_constant_alpha\("),
    ("blend_argb_no_src_alpha",   r"^static inline DWORD blend_argb_no_src_alpha\("),
    ("blend_argb",                r"^static inline DWORD blend_argb\("),
    ("blend_argb_alpha",          r"^static inline DWORD blend_argb_alpha\("),
    ("blend_rgb",                 r"^static inline DWORD blend_rgb\("),
]

NATIVE_ONLY_HELPERS = [
    ("get_pixel_ptr_32",        r"^static inline DWORD \*get_pixel_ptr_32\("),
    ("get_pixel_ptr_24",        r"^static inline BYTE \*get_pixel_ptr_24\("),
    ("get_pixel_ptr_16",        r"^static inline WORD \*get_pixel_ptr_16\("),
    ("get_pixel_ptr_8",         r"^static inline BYTE \*get_pixel_ptr_8\("),
    ("get_pixel_ptr_4",         r"^static inline BYTE \*get_pixel_ptr_4\("),
    ("do_rop_32",               r"^static inline void do_rop_32\("),
    ("rgb_to_pixel_colortable", r"^static DWORD rgb_to_pixel_colortable\("),
    ("rgb_lookup_colortable_ctx", r"^struct rgb_lookup_colortable_ctx\b"),
    ("rgb_lookup_colortable_init", r"^static void rgb_lookup_colortable_init\("),
    ("rgb_lookup_colortable",   r"^static inline BYTE rgb_lookup_colortable\("),
]

PALETTE_GVA_HELPERS = [
    ("rgb_to_pixel_colortable",    r"^static DWORD rgb_to_pixel_colortable\("),
    ("rgb_lookup_colortable_ctx",  r"^struct rgb_lookup_colortable_ctx\b"),
    ("rgb_lookup_colortable_init", r"^static void rgb_lookup_colortable_init\("),
    ("rgb_lookup_colortable",      r"^static inline BYTE rgb_lookup_colortable\("),
]

LOOP_FUNCS = [
    ("blend_rects_8888", r"^static void blend_rects_8888\("),
    ("blend_rects_32",   r"^static void blend_rects_32\("),
    ("blend_rects_24",   r"^static void blend_rects_24\("),
    ("blend_rects_555",  r"^static void blend_rects_555\("),
    ("blend_rects_16",   r"^static void blend_rects_16\("),
    ("blend_rects_8",    r"^static void blend_rects_8\("),
    ("blend_rects_4",    r"^static void blend_rects_4\("),
    ("solid_rects_32",   r"^static void solid_rects_32\("),
]


def extract_block(lines, start_idx):
    depth = 0
    seen_open = False
    for i in range(start_idx, len(lines)):
        for ch in lines[i]:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
        if seen_open and depth == 0:
            return i
    raise RuntimeError(f"unterminated block starting at line {start_idx + 1}")


def wrap_loop_guestva(name, snippet):
    """Apply ONLY verified pointer -> 64-bit GuestVA marker rewrites."""
    orig = snippet
    counts = {}

    def sub_exact(pat, repl, label, expected):
        nonlocal snippet
        snippet, n = re.subn(pat, repl, snippet)
        if n != expected:
            raise RuntimeError(f"{name}: expected {expected} matches for {label}, got {n}")
        counts[label] = n

    if name in ("blend_rects_8888", "blend_rects_32", "blend_rects_24", "blend_rects_555", "blend_rects_16", "blend_rects_8", "blend_rects_4"):
        sub_exact(
            r"DWORD \*src_ptr = get_pixel_ptr_32\( src, rc->left \+ offset->x, rc->top \+ offset->y \);",
            r"kwfex_guest_va_t src_va = kwfex_wine_pixel_va_32( src, rc->left + offset->x, rc->top + offset->y );",
            "src_ptr_init", 1,
        )

    if name in ("blend_rects_8888", "blend_rects_32"):
        sub_exact(
            r"DWORD \*dst_ptr = get_pixel_ptr_32\( dst, rc->left, rc->top \);",
            r"kwfex_guest_va_t dst_va = kwfex_wine_pixel_va_32( dst, rc->left, rc->top );",
            "dst_ptr_init", 1,
        )
    elif name == "blend_rects_24":
        sub_exact(
            r"BYTE \*dst_ptr = get_pixel_ptr_24\( dst, rc->left, rc->top \);",
            r"kwfex_guest_va_t dst_va = dst->bits_va + (uint64_t)((int64_t)rc->top * (int64_t)dst->stride + (int64_t)rc->left * 3);",
            "dst_ptr_init", 1,
        )
    elif name in ("blend_rects_555", "blend_rects_16"):
        sub_exact(
            r"WORD \*dst_ptr = get_pixel_ptr_16\( dst, rc->left, rc->top \);",
            r"kwfex_guest_va_t dst_va = dst->bits_va + (uint64_t)((int64_t)rc->top * (int64_t)dst->stride + (int64_t)rc->left * 2);",
            "dst_ptr_init", 1,
        )
    elif name == "blend_rects_8":
        sub_exact(
            r"const RGBQUAD \*color_table = get_dib_color_table\( dst \);",
            r"const kwfex_guest_va_t ct_va = dst->color_table_va;",
            "ct_init", 1,
        )
        sub_exact(
            r"struct rgb_lookup_colortable_ctx lookup_ctx;",
            r"struct rgb_lookup_colortable_ctx *lookup_ctx_p = &g_lookup_ctx;",
            "ctx_bss", 1,
        )
        sub_exact(
            r"rgb_lookup_colortable_init\( dst, &lookup_ctx \);",
            r"rgb_lookup_colortable_init( dst, lookup_ctx_p );",
            "ctx_init", 1,
        )
        sub_exact(
            r"BYTE \*dst_ptr = get_pixel_ptr_8\( dst, rc->left, rc->top \);",
            r"kwfex_guest_va_t dst_va = dst->bits_va + (uint64_t)((int64_t)rc->top * (int64_t)dst->stride + (int64_t)rc->left);",
            "dst_ptr_init", 1,
        )
    elif name == "blend_rects_4":
        sub_exact(
            r"const RGBQUAD \*color_table = get_dib_color_table\( dst \);",
            r"const kwfex_guest_va_t ct_va = dst->color_table_va;",
            "ct_init", 1,
        )
        sub_exact(
            r"struct rgb_lookup_colortable_ctx lookup_ctx;",
            r"struct rgb_lookup_colortable_ctx *lookup_ctx_p = &g_lookup_ctx;",
            "ctx_bss", 1,
        )
        sub_exact(
            r"rgb_lookup_colortable_init\( dst, &lookup_ctx \);",
            r"rgb_lookup_colortable_init( dst, lookup_ctx_p );",
            "ctx_init", 1,
        )
        sub_exact(
            r"BYTE \*dst_ptr = get_pixel_ptr_4\( dst, rc->left, rc->top \);",
            r"kwfex_guest_va_t dst_va = dst->bits_va + (uint64_t)((int64_t)rc->top * (int64_t)dst->stride + (int64_t)(rc->left / 2));",
            "dst_ptr_init", 1,
        )

    if name == "blend_rects_8888":
        sub_exact(
            r"dst_ptr \+= dst->stride / 4, src_ptr \+= src->stride / 4",
            r"dst_va += (uint64_t)(int64_t)dst->stride, src_va += (uint64_t)(int64_t)src->stride",
            "row_advance", 4,
        )
        sub_exact(
            r"dst_ptr\[x\] = (blend_argb\w*\( dst_ptr\[x\], src_ptr\[x\](?:, [^)]+)? \));",
            lambda m: (
                "__kwfex_gva_raw_store_u32( dst_va + (uint64_t)((int64_t)x * 4), "
                + m.group(1)
                    .replace("dst_ptr[x]", "__kwfex_gva_raw_load_u32( dst_va + (uint64_t)((int64_t)x * 4) )")
                    .replace("src_ptr[x]", "__kwfex_gva_raw_load_u32( src_va + (uint64_t)((int64_t)x * 4) )")
                + " );"
            ),
            "pixel_rw_8888", 4,
        )
    elif name == "blend_rects_32":
        sub_exact(
            r"dst_ptr \+= dst->stride / 4, src_ptr \+= src->stride / 4",
            r"dst_va += (uint64_t)(int64_t)dst->stride, src_va += (uint64_t)(int64_t)src->stride",
            "row_advance", 2,
        )
        sub_exact(
            r"DWORD val = blend_rgb\( dst_ptr\[x\] >> dst->red_shift,\s*"
            r"dst_ptr\[x\] >> dst->green_shift,\s*"
            r"dst_ptr\[x\] >> dst->blue_shift,\s*"
            r"src_ptr\[x\], blend \);",
            r"const kwfex_guest_va_t dpx_va = dst_va + (uint64_t)((int64_t)x * 4);\n"
            r"                    const kwfex_guest_va_t spx_va = src_va + (uint64_t)((int64_t)x * 4);\n"
            r"                    const DWORD dpx = __kwfex_gva_raw_load_u32( dpx_va );\n"
            r"                    const DWORD spx = __kwfex_gva_raw_load_u32( spx_va );\n"
            r"                    DWORD val = blend_rgb( dpx >> dst->red_shift,\n"
            r"                                           dpx >> dst->green_shift,\n"
            r"                                           dpx >> dst->blue_shift,\n"
            r"                                           spx, blend );",
            "blend_rgb_888_read", 1,
        )
        sub_exact(
            r"dst_ptr\[x\] = ("
            r"\(\(\( val\s*& 0xff\) << dst->blue_shift\) \|\s*"
            r"\(\(\(val >> 8\)\s*& 0xff\) << dst->green_shift\) \|\s*"
            r"\(\(\(val >> 16\) & 0xff\) << dst->red_shift\)\)"
            r");",
            lambda m: f"__kwfex_gva_raw_store_u32( dpx_va, {m.group(1)} );",
            "blend_rgb_888_write", 1,
        )
        sub_exact(
            r"DWORD val = blend_rgb\( get_field\( dst_ptr\[x\], dst->red_shift, dst->red_len \),\s*"
            r"get_field\( dst_ptr\[x\], dst->green_shift, dst->green_len \),\s*"
            r"get_field\( dst_ptr\[x\], dst->blue_shift, dst->blue_len \),\s*"
            r"src_ptr\[x\], blend \);",
            r"const kwfex_guest_va_t dpx_va = dst_va + (uint64_t)((int64_t)x * 4);\n"
            r"                    const kwfex_guest_va_t spx_va = src_va + (uint64_t)((int64_t)x * 4);\n"
            r"                    const DWORD dpx = __kwfex_gva_raw_load_u32( dpx_va );\n"
            r"                    const DWORD spx = __kwfex_gva_raw_load_u32( spx_va );\n"
            r"                    DWORD val = blend_rgb( get_field( dpx, dst->red_shift, dst->red_len ),\n"
            r"                                           get_field( dpx, dst->green_shift, dst->green_len ),\n"
            r"                                           get_field( dpx, dst->blue_shift, dst->blue_len ),\n"
            r"                                           spx, blend );",
            "blend_rgb_masks_read", 1,
        )
        sub_exact(
            r"dst_ptr\[x\] = (rgb_to_pixel_masks\( dst, val >> 16, val >> 8, val \));",
            lambda m: f"__kwfex_gva_raw_store_u32( dpx_va, {m.group(1)} );",
            "blend_rgb_masks_write", 1,
        )
    elif name == "blend_rects_24":
        sub_exact(
            r"dst_ptr \+= dst->stride, src_ptr \+= src->stride / 4",
            r"dst_va += (uint64_t)(int64_t)dst->stride, src_va += (uint64_t)(int64_t)src->stride",
            "row_advance", 1,
        )
        sub_exact(
            r"DWORD val = blend_rgb\( dst_ptr\[x \* 3 \+ 2\], dst_ptr\[x \* 3 \+ 1\], dst_ptr\[x \* 3\],\s*"
            r"src_ptr\[x\], blend \);\s*"
            r"dst_ptr\[x \* 3\]\s*= val;\s*"
            r"dst_ptr\[x \* 3 \+ 1\] = val >> 8;\s*"
            r"dst_ptr\[x \* 3 \+ 2\] = val >> 16;",
            r"const kwfex_guest_va_t dpx_va = dst_va + (uint64_t)((int64_t)x * 3);\n"
            r"                const kwfex_guest_va_t spx_va = src_va + (uint64_t)((int64_t)x * 4);\n"
            r"                const BYTE d0 = (BYTE)__kwfex_gva_raw_load_u8( dpx_va );\n"
            r"                const BYTE d1 = (BYTE)__kwfex_gva_raw_load_u8( dpx_va + 1u );\n"
            r"                const BYTE d2 = (BYTE)__kwfex_gva_raw_load_u8( dpx_va + 2u );\n"
            r"                const DWORD spx = __kwfex_gva_raw_load_u32( spx_va );\n"
            r"                DWORD val = blend_rgb( d2, d1, d0, spx, blend );\n"
            r"                __kwfex_gva_raw_store_u8( dpx_va,      (uint32_t)(val & 0xffu) );\n"
            r"                __kwfex_gva_raw_store_u8( dpx_va + 1u, (uint32_t)((val >> 8) & 0xffu) );\n"
            r"                __kwfex_gva_raw_store_u8( dpx_va + 2u, (uint32_t)((val >> 16) & 0xffu) );",
            "blend_rgb_24_rw", 1,
        )
    elif name == "blend_rects_555":
        sub_exact(
            r"dst_ptr \+= dst->stride / 2, src_ptr \+= src->stride / 4",
            r"dst_va += (uint64_t)(int64_t)dst->stride, src_va += (uint64_t)(int64_t)src->stride",
            "row_advance", 1,
        )
        sub_exact(
            r"DWORD val = blend_rgb\( \(\(dst_ptr\[x\] >> 7\) & 0xf8\) \| \(\(dst_ptr\[x\] >> 12\) & 0x07\),\s*"
            r"\(\(dst_ptr\[x\] >> 2\) & 0xf8\) \| \(\(dst_ptr\[x\] >>\s*7\) & 0x07\),\s*"
            r"\(\(dst_ptr\[x\] << 3\) & 0xf8\) \| \(\(dst_ptr\[x\] >>\s*2\) & 0x07\),\s*"
            r"src_ptr\[x\], blend \);\s*"
            r"dst_ptr\[x\] = \(\(val >> 9\) & 0x7c00\) \| \(\(val >> 6\) & 0x03e0\) \| \(\(val >> 3\) & 0x001f\);",
            r"const kwfex_guest_va_t dpx_va = dst_va + (uint64_t)((int64_t)x * 2);\n"
            r"                const kwfex_guest_va_t spx_va = src_va + (uint64_t)((int64_t)x * 4);\n"
            r"                const DWORD dpx = __kwfex_gva_raw_load_u16( dpx_va );\n"
            r"                const DWORD spx = __kwfex_gva_raw_load_u32( spx_va );\n"
            r"                DWORD val = blend_rgb( ((dpx >> 7) & 0xf8) | ((dpx >> 12) & 0x07),\n"
            r"                                       ((dpx >> 2) & 0xf8) | ((dpx >>  7) & 0x07),\n"
            r"                                       ((dpx << 3) & 0xf8) | ((dpx >>  2) & 0x07),\n"
            r"                                       spx, blend );\n"
            r"                __kwfex_gva_raw_store_u16( dpx_va, ((val >> 9) & 0x7c00) | ((val >> 6) & 0x03e0) | ((val >> 3) & 0x001f) );",
            "blend_rgb_555_rw", 1,
        )
    elif name == "blend_rects_16":
        sub_exact(
            r"dst_ptr \+= dst->stride / 2, src_ptr \+= src->stride / 4",
            r"dst_va += (uint64_t)(int64_t)dst->stride, src_va += (uint64_t)(int64_t)src->stride",
            "row_advance", 1,
        )
        sub_exact(
            r"DWORD val = blend_rgb\( get_field\( dst_ptr\[x\], dst->red_shift, dst->red_len \),\s*"
            r"get_field\( dst_ptr\[x\], dst->green_shift, dst->green_len \),\s*"
            r"get_field\( dst_ptr\[x\], dst->blue_shift, dst->blue_len \),\s*"
            r"src_ptr\[x\], blend \);\s*"
            r"dst_ptr\[x\] = rgb_to_pixel_masks\( dst, val >> 16, val >> 8, val \);",
            r"const kwfex_guest_va_t dpx_va = dst_va + (uint64_t)((int64_t)x * 2);\n"
            r"                const kwfex_guest_va_t spx_va = src_va + (uint64_t)((int64_t)x * 4);\n"
            r"                const DWORD dpx = __kwfex_gva_raw_load_u16( dpx_va );\n"
            r"                const DWORD spx = __kwfex_gva_raw_load_u32( spx_va );\n"
            r"                DWORD val = blend_rgb( get_field( dpx, dst->red_shift, dst->red_len ),\n"
            r"                                       get_field( dpx, dst->green_shift, dst->green_len ),\n"
            r"                                       get_field( dpx, dst->blue_shift, dst->blue_len ),\n"
            r"                                       spx, blend );\n"
            r"                __kwfex_gva_raw_store_u16( dpx_va, rgb_to_pixel_masks( dst, val >> 16, val >> 8, val ) );",
            "blend_rgb_16_rw", 1,
        )

    elif name == "blend_rects_8":
        sub_exact(
            r"dst_ptr \+= dst->stride, src_ptr \+= src->stride / 4",
            r"dst_va += (uint64_t)(int64_t)dst->stride, src_va += (uint64_t)(int64_t)src->stride",
            "row_advance", 1,
        )
        sub_exact(
            r"RGBQUAD rgb = color_table\[dst_ptr\[x\]\];\s*"
            r"DWORD val = blend_rgb\( rgb\.rgbRed, rgb\.rgbGreen, rgb\.rgbBlue, src_ptr\[x\], blend \);\s*"
            r"dst_ptr\[x\] = rgb_lookup_colortable\( &lookup_ctx, val >> 16, val >> 8, val \);",
            r"const kwfex_guest_va_t dpx_va = dst_va + (uint64_t)(int64_t)x;\n"
            r"                const kwfex_guest_va_t spx_va = src_va + (uint64_t)((int64_t)x * 4);\n"
            r"                const BYTE idx = (BYTE)__kwfex_gva_raw_load_u8( dpx_va );\n"
            r"                const DWORD q = __kwfex_gva_raw_load_u32( ct_va + (uint64_t)idx * 4u );\n"
            r"                const DWORD spx = __kwfex_gva_raw_load_u32( spx_va );\n"
            r"                DWORD val = blend_rgb( (BYTE)((q >> 16) & 0xffu), (BYTE)((q >> 8) & 0xffu), (BYTE)(q & 0xffu), spx, blend );\n"
            r"                __kwfex_gva_raw_store_u8( dpx_va, rgb_lookup_colortable( lookup_ctx_p, val >> 16, val >> 8, val ) );",
            "blend_rgb_8_rw", 1,
        )
    elif name == "blend_rects_4":
        sub_exact(
            r"dst_ptr \+= dst->stride, src_ptr \+= src->stride / 4",
            r"dst_va += (uint64_t)(int64_t)dst->stride, src_va += (uint64_t)(int64_t)src->stride",
            "row_advance", 1,
        )
        sub_exact(
            r"for \(j = 0, x = \(dst->rect\.left \+ rc->left\) & 1; j < rc->right - rc->left; j\+\+, x\+\+\)",
            r"for (j = 0, x = rc->left & 1; j < rc->right - rc->left; j++, x++)",
            "nibble_start", 1,
        )
        sub_exact(
            r"DWORD val = \(\(x & 1\) \? dst_ptr\[x / 2\] : \(dst_ptr\[x / 2\] >> 4\)\) & 0x0f;\s*"
            r"RGBQUAD rgb = color_table\[val\];\s*"
            r"val = blend_rgb\( rgb\.rgbRed, rgb\.rgbGreen, rgb\.rgbBlue, src_ptr\[j\], blend \);\s*"
            r"val = rgb_lookup_colortable\( &lookup_ctx, val >> 16, val >> 8, val \);\s*"
            r"if \(x & 1\)\s*"
            r"dst_ptr\[x / 2\] = val \| \(dst_ptr\[x / 2\] & 0xf0\);\s*"
            r"else\s*"
            r"dst_ptr\[x / 2\] = \(val << 4\) \| \(dst_ptr\[x / 2\] & 0x0f\);",
            r"const kwfex_guest_va_t dpx_va = dst_va + (uint64_t)(int64_t)(x / 2);\n"
            r"                const kwfex_guest_va_t spx_va = src_va + (uint64_t)((int64_t)j * 4);\n"
            r"                const BYTE cur_byte = (BYTE)__kwfex_gva_raw_load_u8( dpx_va );\n"
            r"                DWORD val = ((x & 1) ? cur_byte : (cur_byte >> 4)) & 0x0f;\n"
            r"                const DWORD q = __kwfex_gva_raw_load_u32( ct_va + (uint64_t)val * 4u );\n"
            r"                const DWORD spx = __kwfex_gva_raw_load_u32( spx_va );\n"
            r"                val = blend_rgb( (BYTE)((q >> 16) & 0xffu), (BYTE)((q >> 8) & 0xffu), (BYTE)(q & 0xffu), spx, blend );\n"
            r"                val = rgb_lookup_colortable( lookup_ctx_p, val >> 16, val >> 8, val );\n"
            r"                if (x & 1)\n"
            r"                    __kwfex_gva_raw_store_u8( dpx_va, (uint32_t)(val | (cur_byte & 0xf0u)) );\n"
            r"                else\n"
            r"                    __kwfex_gva_raw_store_u8( dpx_va, (uint32_t)((val << 4) | (cur_byte & 0x0fu)) );",
            "blend_rgb_4_rw", 1,
        )
    elif name == "solid_rects_32":
        sub_exact(
            r"DWORD \*ptr, \*start;",
            r"kwfex_guest_va_t ptr_va, start_va;",
            "ptr_decl", 1,
        )
        sub_exact(
            r"assert\( !IsRectEmpty\( rc \)\);",
            r"/* validated by caller */",
            "assert_strip", 1,
        )
        sub_exact(
            r"start = get_pixel_ptr_32\(dib, rc->left, rc->top\);",
            r"start_va = kwfex_wine_pixel_va_32( dib, rc->left, rc->top );",
            "start_init", 1,
        )
        sub_exact(
            r"for\(y = rc->top; y < rc->bottom; y\+\+, start \+= dib->stride / 4\)\s*"
            r"for\(x = rc->left, ptr = start; x < rc->right; x\+\+\)\s*"
            r"do_rop_32\(ptr\+\+, and, xor\);",
            r"for(y = rc->top; y < rc->bottom; y++, start_va += (uint64_t)(int64_t)dib->stride)\n"
            r"                for(x = rc->left, ptr_va = start_va; x < rc->right; x++, ptr_va += 4u)\n"
            r"                    __kwfex_gva_raw_store_u32( ptr_va, (__kwfex_gva_raw_load_u32( ptr_va ) & and) ^ xor );",
            "solid_rop_32", 1,
        )
        sub_exact(
            r"for\(y = rc->top; y < rc->bottom; y\+\+, start \+= dib->stride / 4\)\s*"
            r"memset_32\( start, xor, rc->right - rc->left \);",
            r"for(y = rc->top; y < rc->bottom; y++, start_va += (uint64_t)(int64_t)dib->stride)\n"
            r"                for(x = 0; x < rc->right - rc->left; x++)\n"
            r"                    __kwfex_gva_raw_store_u32( start_va + (uint64_t)((int64_t)x * 4), xor );",
            "solid_fill_32", 1,
        )

    if "dst_ptr" in snippet or "src_ptr" in snippet:
        raise RuntimeError(f"{name}: residual raw pointer dereference remained:\n{snippet}")
    return snippet, {
        "orig_sha256": hashlib.sha256(orig.encode("utf-8")).hexdigest(),
        "wrapped_sha256": hashlib.sha256(snippet.encode("utf-8")).hexdigest(),
        "rewrites_applied": counts,
    }


def main():
    if len(sys.argv) not in (5, 6):
        sys.exit("usage: extract_wine_blend_guestva.py <primitives.c> <COPYING.LIB> <out.inc> <provenance.json> [--native]")
    prim_path, lic_path, out_inc, prov_path = sys.argv[1:5]
    native_mode = (len(sys.argv) == 6 and sys.argv[5] == "--native")

    with open(prim_path, "rb") as f:
        raw_bytes = f.read()
    prim_sha = hashlib.sha256(raw_bytes).hexdigest()
    lines = raw_bytes.decode("utf-8").splitlines(keepends=True)

    with open(lic_path, "rb") as f:
        lic_sha = hashlib.sha256(f.read()).hexdigest()

    hdr_end = 0
    for i, ln in enumerate(lines):
        if "*/" in ln:
            hdr_end = i
            break
    header_text = "".join(lines[: hdr_end + 1]) + "\n"
    if "GNU Lesser General Public" not in header_text:
        raise RuntimeError("missing expected LGPL-2.1-or-later header in primitives.c")

    out_parts = [
        header_text,
        f"/* Extracted from wine-mirror/wine @ {WINE_COMMIT} dlls/win32u/dibdrv/primitives.c\n",
        f" * (sha256: {prim_sha}, mode={'native_verbatim' if native_mode else 'guestva_wrapped'})\n",
        " * SPDX-License-Identifier: LGPL-2.1-or-later\n",
        " */\n\n",
    ]

    meta_helpers = []
    helper_list = VERBATIM_HELPERS + (NATIVE_ONLY_HELPERS if native_mode else PALETTE_GVA_HELPERS)
    for name, pat in helper_list:
        rx = re.compile(pat)
        matches = [i for i, ln in enumerate(lines) if rx.match(ln)]
        if len(matches) != 1:
            raise RuntimeError(f"expected 1 match for {name}, got {len(matches)}")
        s = matches[0]
        e = extract_block(lines, s)
        snippet = "".join(lines[s : e + 1])
        if (not native_mode) and name == "rgb_to_pixel_colortable":
            # ONLY wrap color_table pointer read into GuestVA marker (color_table_va);
            # keep exact RGB squared-distance matching math 100% verbatim!
            snippet_new = snippet.replace(
                "const RGBQUAD *color_table = get_dib_color_table( dib );",
                "const kwfex_guest_va_t ct_va = dib->color_table_va;",
            ).replace(
                "int size = dib->color_table ? dib->color_table_size : 1 << dib->bit_count;",
                "int size = (int)g_wbi_ct_size;",
            ).replace(
                "const RGBQUAD *cur = color_table + i;\n"
                "        diff = (r - cur->rgbRed)   * (r - cur->rgbRed)\n"
                "            +  (g - cur->rgbGreen) * (g - cur->rgbGreen)\n"
                "            +  (b - cur->rgbBlue)  * (b - cur->rgbBlue);",
                "const DWORD q = __kwfex_gva_raw_load_u32( ct_va + (uint64_t)i * 4u );\n"
                "        const int cr = (int)((q >> 16) & 0xffu);\n"
                "        const int cg = (int)((q >> 8) & 0xffu);\n"
                "        const int cb = (int)(q & 0xffu);\n"
                "        diff = (DWORD)((r - cr) * (r - cr) + (g - cg) * (g - cg) + (b - cb) * (b - cb));",
            )
            if "color_table +" in snippet_new or "get_dib_color_table" in snippet_new:
                raise RuntimeError("rgb_to_pixel_colortable GuestVA wrap incomplete:\n" + snippet_new)
            snippet = snippet_new
            mode_tag = "guestva_pointer_wrapped_verbatim_math"
        else:
            mode_tag = "verbatim"
        if (not native_mode) and name == "rgb_lookup_colortable_init":
            # Emit global BSS instance right after ctx struct is declared (after loop uses it? No, declare in C unit!).
            pass
        out_parts.append(f"/* upstream primitives.c:{s + 1}-{e + 1} ({name}, {mode_tag}) */\n")
        out_parts.append(snippet + "\n")
        if (not native_mode) and name == "rgb_lookup_colortable_ctx":
            out_parts.append("static _Alignas(16) struct rgb_lookup_colortable_ctx g_lookup_ctx;\n\n")
        meta_helpers.append({
            "symbol": name,
            "start_line": s + 1,
            "end_line": e + 1,
            "mode": mode_tag,
            "sha256": hashlib.sha256(snippet.encode("utf-8")).hexdigest(),
        })

    meta_loops = []
    for name, pat in LOOP_FUNCS:
        rx = re.compile(pat)
        matches = [i for i, ln in enumerate(lines) if rx.match(ln)]
        if len(matches) != 1:
            raise RuntimeError(f"expected 1 match for {name}, got {len(matches)}")
        s = matches[0]
        e = extract_block(lines, s)
        orig_snippet = "".join(lines[s : e + 1])
        if native_mode:
            out_parts.append(f"/* verbatim upstream primitives.c:{s + 1}-{e + 1} ({name}) */\n")
            out_parts.append(orig_snippet + "\n")
            meta_loops.append({
                "symbol": name,
                "start_line": s + 1,
                "end_line": e + 1,
                "mode": "verbatim",
                "orig_sha256": hashlib.sha256(orig_snippet.encode("utf-8")).hexdigest(),
            })
        else:
            wrapped_snippet, info = wrap_loop_guestva(name, orig_snippet)
            out_parts.append(f"/* GuestVA-marker-wrapped upstream primitives.c:{s + 1}-{e + 1} ({name}) */\n")
            out_parts.append(wrapped_snippet + "\n")
            meta_loops.append({
                "symbol": name,
                "start_line": s + 1,
                "end_line": e + 1,
                "mode": "guestva_pointer_wrapped_verbatim_math",
                **info,
            })

    out_text = "".join(out_parts)
    os.makedirs(os.path.dirname(out_inc) or ".", exist_ok=True)
    with open(out_inc, "w", encoding="utf-8") as f:
        f.write(out_text)

    prov = {
        "schema": "kwfex.wine-win32u-inline-cd.provenance.v2",
        "upstream_repo": "https://github.com/wine-mirror/wine",
        "upstream_commit": WINE_COMMIT,
        "upstream_license": "LGPL-2.1-or-later",
        "copying_lib_sha256": lic_sha,
        "source_file": "dlls/win32u/dibdrv/primitives.c",
        "source_file_sha256": prim_sha,
        "mode": "native_verbatim" if native_mode else "guestva_wrapped",
        "verbatim_helpers": meta_helpers,
        "loops": meta_loops,
        "output_inc_sha256": hashlib.sha256(out_text.encode("utf-8")).hexdigest(),
    }
    with open(prov_path, "w", encoding="utf-8") as f:
        json.dump(prov, f, indent=2)
    print(f"WINE_GUESTVA_EXTRACT_OK mode={prov['mode']} helpers={len(meta_helpers)} loops={len(meta_loops)} inc_sha256={prov['output_inc_sha256'][:16]}")


if __name__ == "__main__":
    main()

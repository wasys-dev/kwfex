#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Reproducible build-time extractor + minimal GuestVA marker wrapper for
unchanged upstream Wine 11.0 (db11d0fe6a169c457e23d007e20404643d067aa8)
dlls/win32u/dibdrv/primitives.c blend_rects_8888 and blend_rects_32.

ZERO pixel math is authored or altered here:
  - All 10 helper definitions (field_masks, get_field, put_field,
    rgb_to_pixel_masks, blend_color, blend_argb_constant_alpha,
    blend_argb_no_src_alpha, blend_argb, blend_argb_alpha, blend_rgb) are
    copied BYTE-FOR-BYTE VERBATIM from pinned Wine 11.0 primitives.c.
  - Inside blend_rects_8888 and blend_rects_32, ONLY the pixel pointer
    dereferences (src_ptr[x], dst_ptr[x], dst_ptr[x] = ...) and pointer
    arithmetic (DWORD * -> kwfex_guest_va_t with int64_t signed stride) are
    wrapped into __kwfex_gva_raw_load_u32 / __kwfex_gva_raw_store_u32 markers
    for Z3's generic inline paged FastMem (D) + checked slow-path (C) emitter.
  - Every single blend expression is verified intact by assertions below.
"""
import hashlib
import json
import os
import re
import sys

WINE_COMMIT = "db11d0fe6a169c457e23d007e20404643d067aa8"

VERBATIM_HELPERS = [
    ("field_masks",               r"^static const (?:DWORD|BYTE|int|unsigned(?: int)?) field_masks\["),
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

LOOP_FUNCS = [
    ("blend_rects_8888", r"^static void blend_rects_8888\("),
    ("blend_rects_32",   r"^static void blend_rects_32\("),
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

    sub_exact(
        r"DWORD \*src_ptr = get_pixel_ptr_32\( src, rc->left \+ offset->x, rc->top \+ offset->y \);",
        r"kwfex_guest_va_t src_va = kwfex_wine_pixel_va_32( src, rc->left + offset->x, rc->top + offset->y );",
        "src_ptr_init", 1,
    )
    sub_exact(
        r"DWORD \*dst_ptr = get_pixel_ptr_32\( dst, rc->left, rc->top \);",
        r"kwfex_guest_va_t dst_va = kwfex_wine_pixel_va_32( dst, rc->left, rc->top );",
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
        # First branch (888): load dst_px & src_px once per pixel, keep verbatim blend_rgb + pack!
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
        # Second branch (bitfields/565): load dst_px & src_px once per pixel, keep verbatim blend_rgb + rgb_to_pixel_masks!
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

    if "dst_ptr" in snippet or "src_ptr" in snippet:
        raise RuntimeError(f"{name}: residual raw pointer dereference remained:\n{snippet}")
    return snippet, {
        "orig_sha256": hashlib.sha256(orig.encode("utf-8")).hexdigest(),
        "wrapped_sha256": hashlib.sha256(snippet.encode("utf-8")).hexdigest(),
        "rewrites_applied": counts,
    }


def main():
    if len(sys.argv) != 5:
        sys.exit("usage: extract_wine_blend_guestva.py <primitives.c> <COPYING.LIB> <out.inc> <provenance.json>")
    prim_path, lic_path, out_inc, prov_path = sys.argv[1:5]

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
        f" * (sha256: {prim_sha})\n",
        " * Helpers: 100% BYTE-FOR-BYTE VERBATIM.\n",
        " * blend_rects_8888 / blend_rects_32: pixel math 100% VERBATIM; ONLY pointer\n",
        " * dereferences wrapped into __kwfex_gva_raw_{load,store}_u32 (64-bit GuestVA).\n",
        " * SPDX-License-Identifier: LGPL-2.1-or-later\n",
        " */\n\n",
    ]

    meta_helpers = []
    for name, pat in VERBATIM_HELPERS:
        rx = re.compile(pat)
        matches = [i for i, ln in enumerate(lines) if rx.match(ln)]
        if len(matches) != 1:
            raise RuntimeError(f"expected 1 match for {name}, got {len(matches)}")
        s = matches[0]
        e = extract_block(lines, s)
        snippet = "".join(lines[s : e + 1])
        out_parts.append(f"/* verbatim upstream primitives.c:{s + 1}-{e + 1} ({name}) */\n")
        out_parts.append(snippet + "\n")
        meta_helpers.append({
            "symbol": name,
            "start_line": s + 1,
            "end_line": e + 1,
            "mode": "verbatim",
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
        "schema": "kwfex.wine-win32u-inline-cd.provenance.v1",
        "upstream_repo": "https://github.com/wine-mirror/wine",
        "upstream_commit": WINE_COMMIT,
        "upstream_license": "LGPL-2.1-or-later",
        "copying_lib_sha256": lic_sha,
        "source_file": "dlls/win32u/dibdrv/primitives.c",
        "source_file_sha256": prim_sha,
        "verbatim_helpers": meta_helpers,
        "guestva_wrapped_loops": meta_loops,
        "output_inc_sha256": hashlib.sha256(out_text.encode("utf-8")).hexdigest(),
    }
    with open(prov_path, "w", encoding="utf-8") as f:
        json.dump(prov, f, indent=2)
    print(f"WINE_GUESTVA_EXTRACT_OK helpers={len(meta_helpers)} loops={len(meta_loops)} inc_sha256={prov['output_inc_sha256'][:16]}")


if __name__ == "__main__":
    main()

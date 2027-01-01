#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Reproducible build-time extractor for unchanged upstream Wine 11.0
(db11d0fe6a169c457e23d007e20404643d067aa8) dlls/win32u/dibdrv/primitives.c
definitions required by blend_rects_8888 and blend_rects_32.

ZERO pixel math is authored or altered here — every emitted line is copied
verbatim from the pinned upstream LGPL-2.1-or-later source file, with exact
source line ranges and SHA-256 provenance recorded in provenance.json.
"""
import hashlib
import json
import os
import re
import sys

WINE_COMMIT = "db11d0fe6a169c457e23d007e20404643d067aa8"

TARGETS = [
    ("field_masks",               r"^static const (?:DWORD|BYTE|int|unsigned(?: int)?) field_masks\["),
    ("get_pixel_ptr_32",          r"^static inline DWORD \*get_pixel_ptr_32\("),
    ("get_field",                 r"^static inline DWORD get_field\("),
    ("put_field",                 r"^static inline DWORD put_field\("),
    ("rgb_to_pixel_masks",        r"^static DWORD rgb_to_pixel_masks\("),
    ("blend_color",               r"^static inline BYTE blend_color\("),
    ("blend_argb_constant_alpha", r"^static inline DWORD blend_argb_constant_alpha\("),
    ("blend_argb_no_src_alpha",   r"^static inline DWORD blend_argb_no_src_alpha\("),
    ("blend_argb",                r"^static inline DWORD blend_argb\("),
    ("blend_argb_alpha",          r"^static inline DWORD blend_argb_alpha\("),
    ("blend_rgb",                 r"^static inline DWORD blend_rgb\("),
    ("blend_rects_8888",          r"^static void blend_rects_8888\("),
    ("blend_rects_32",            r"^static void blend_rects_32\("),
]


def extract_block(lines, start_idx):
    depth = 0
    seen_open = False
    for i in range(start_idx, len(lines)):
        ln = lines[i]
        for ch in ln:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
        if seen_open and depth == 0:
            return i
    raise RuntimeError(f"unterminated block starting at line {start_idx + 1}")


def main():
    if len(sys.argv) != 5:
        sys.exit("usage: extract_wine_blend.py <primitives.c> <COPYING.LIB> <out.inc> <provenance.json>")
    prim_path, lic_path, out_inc, prov_path = sys.argv[1:5]

    with open(prim_path, "rb") as f:
        raw_bytes = f.read()
    prim_sha = hashlib.sha256(raw_bytes).hexdigest()
    lines = raw_bytes.decode("utf-8").splitlines(keepends=True)

    with open(lic_path, "rb") as f:
        lic_bytes = f.read()
    lic_sha = hashlib.sha256(lic_bytes).hexdigest()

    # Copy exact upstream LGPL-2.1-or-later header comment (lines 1..end of comment).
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
        f"/* Extracted VERBATIM (zero math changes) from wine-mirror/wine @ {WINE_COMMIT}\n",
        f" * dlls/win32u/dibdrv/primitives.c (sha256: {prim_sha})\n",
        " * SPDX-License-Identifier: LGPL-2.1-or-later\n",
        " */\n\n",
    ]

    extracted_meta = []
    for name, pat in TARGETS:
        rx = re.compile(pat)
        matches = [i for i, ln in enumerate(lines) if rx.match(ln)]
        if len(matches) != 1:
            raise RuntimeError(f"expected exactly 1 match for {name}, got {len(matches)}: {matches}")
        s = matches[0]
        e = extract_block(lines, s)
        snippet = "".join(lines[s : e + 1])
        out_parts.append(f"/* upstream primitives.c:{s + 1}-{e + 1} ({name}) */\n")
        out_parts.append(snippet + "\n")
        extracted_meta.append({
            "symbol": name,
            "source_file": "dlls/win32u/dibdrv/primitives.c",
            "start_line": s + 1,
            "end_line": e + 1,
            "lines": e - s + 1,
            "sha256": hashlib.sha256(snippet.encode("utf-8")).hexdigest(),
        })

    out_text = "".join(out_parts)
    os.makedirs(os.path.dirname(out_inc) or ".", exist_ok=True)
    with open(out_inc, "w", encoding="utf-8") as f:
        f.write(out_text)

    prov = {
        "schema": "kwfex.wine-win32u-wasm.provenance.v1",
        "upstream_repo": "https://github.com/wine-mirror/wine",
        "upstream_commit": WINE_COMMIT,
        "upstream_license": "LGPL-2.1-or-later",
        "copying_lib_sha256": lic_sha,
        "adapter_license": "MIT",
        "source_file": "dlls/win32u/dibdrv/primitives.c",
        "source_file_sha256": prim_sha,
        "source_file_total_lines": len(lines),
        "compilation_mode": "reproducible_build_time_subset",
        "full_tu_blocker": (
            "Full 8,235-line primitives.c includes Wine internal headers "
            "(ntgdi_private.h, dibdrv.h, wine/debug.h, winternl.h) and references "
            "hundreds of unrelated GDI/text/dither/brush/palette primitives; "
            "build-time verbatim extraction selects the exact unchanged 13 definitions "
            "needed for blend_rects_8888 and blend_rects_32 with zero math edits."
        ),
        "extracted_definitions": extracted_meta,
        "extracted_total_lines": sum(m["lines"] for m in extracted_meta),
        "output_inc_sha256": hashlib.sha256(out_text.encode("utf-8")).hexdigest(),
    }
    with open(prov_path, "w", encoding="utf-8") as f:
        json.dump(prov, f, indent=2)
    print(json.dumps({
        "upstream_commit": WINE_COMMIT,
        "source_sha256": prim_sha,
        "extracted_count": len(extracted_meta),
        "extracted_total_lines": prov["extracted_total_lines"],
        "output_inc_sha256": prov["output_inc_sha256"],
    }, indent=2))


if __name__ == "__main__":
    main()

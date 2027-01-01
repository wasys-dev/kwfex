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
    "memset_32",
    "solid_rects_32",
    "blend_rects_8888",
    "blend_rects_32",
    "blend_rects_555",
    "blend_rects_16",
    "copy_rect_bits_32",
    "copy_rect_bits_rev_32",
    "copy_rect_32",
)

BOUNDARY = r'''/* C1 boundary overlay: H3's private 80-byte descriptor, with typed AS1 fields. */
#include <stddef.h>
#include <stdint.h>
typedef uint8_t BYTE;
typedef uint16_t WORD;
typedef uint32_t DWORD;
typedef int32_t BOOL;
typedef uint8_t __attribute__((address_space(1))) *guest_u8_ptr;
typedef const uint8_t __attribute__((address_space(1))) *guest_const_u8_ptr;
typedef uint16_t __attribute__((address_space(1))) *guest_u16_ptr;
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
static inline guest_u16_ptr get_pixel_ptr_16(const dib_info *dib, int x, int y) {
  const int64_t byte_delta = (int64_t)y * (int64_t)dib->stride + (int64_t)x * 2;
  return (guest_u16_ptr)(dib->bits_va + byte_delta);
}

/* The slice helpers return the validated backing offsets for a guest span.
 * Mode C returns zero; cold or unsafe spans also use the byte path below. */
extern int32_t __kwfex_auto_page_slice_read_span(uint64_t, int32_t, uint32_t)
  __attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_read_span")));
extern int32_t __kwfex_auto_page_slice_write_span(uint64_t, int32_t, uint32_t)
  __attribute__((import_module("kwfex_guestva_raw"), import_name("page_slice_write_span")));
typedef uint64_t __attribute__((address_space(1), aligned(1), may_alias)) guest_unaligned_u64;
typedef const uint64_t __attribute__((address_space(1), aligned(1), may_alias)) guest_const_unaligned_u64;

static inline void copy_guest_16(guest_u8_ptr dst, guest_const_u8_ptr src) {
  /* Read the entire chunk before writing it, including for unaligned spans. */
  uint64_t lo = *(guest_const_unaligned_u64 *)src;
  uint64_t hi = *(guest_const_unaligned_u64 *)(src + 8);
  *(guest_unaligned_u64 *)dst = lo;
  *(guest_unaligned_u64 *)(dst + 8) = hi;
}

/* Boundary implementation for the pinned copy_rect_32 memmove branch. */
static inline guest_u32_ptr memmove(guest_u32_ptr dst,
                                    guest_const_u32_ptr src, size_t bytes) {
  guest_u32_ptr result = dst;
  guest_u8_ptr dst_bytes = (guest_u8_ptr)dst;
  guest_const_u8_ptr src_bytes = (guest_const_u8_ptr)src;
  uint64_t dst_va = (uint64_t)(uintptr_t)dst;
  uint64_t src_va = (uint64_t)(uintptr_t)src;
  if (dst_va == src_va) return result;
  int forward = dst_va < src_va;
  /* Work within both guest pages. The backing offsets also detect aliases
   * whose physical ordering disagrees with the guest copy direction. */
  while (bytes >= 16) {
    uint64_t d = (uint64_t)(uintptr_t)dst_bytes;
    uint64_t s = (uint64_t)(uintptr_t)src_bytes;
    size_t d_avail, s_avail;
    if (forward) {
      d_avail = 4096u - (size_t)(d & 4095u);
      s_avail = 4096u - (size_t)(s & 4095u);
    } else {
      d += bytes - 1u;
      s += bytes - 1u;
      d_avail = (size_t)(d & 4095u) + 1u;
      s_avail = (size_t)(s & 4095u) + 1u;
    }
    size_t span = bytes < d_avail ? bytes : d_avail;
    if (span > s_avail) span = s_avail;
    size_t start = forward ? 0u : bytes - span;
    if (span >= 16u) {
      uint64_t offsets[2] = {0, 0}; /* destination, source */
      uint32_t out = (uint32_t)(uintptr_t)offsets;
      d = (uint64_t)(uintptr_t)(dst_bytes + start);
      s = (uint64_t)(uintptr_t)(src_bytes + start);
      /* Recheck the read mapping after a write probe may have resolved COW. */
      if (__kwfex_auto_page_slice_read_span(s, (int32_t)span, out + 8u) != (int32_t)span ||
          __kwfex_auto_page_slice_write_span(d, (int32_t)span, out) != (int32_t)span ||
          __kwfex_auto_page_slice_read_span(s, (int32_t)span, out + 8u) != (int32_t)span)
        break;
      uint64_t db = offsets[0], sb = offsets[1];
      if ((forward && db > sb && db - sb < span) ||
          (!forward && sb > db && sb - db < span))
        break;
    }
    if (forward) {
      size_t pos = 0u;
      while (span - pos >= 16u) {
        copy_guest_16(dst_bytes + pos, src_bytes + pos);
        pos += 16u;
      }
      while (pos < span) {
        dst_bytes[pos] = src_bytes[pos];
        ++pos;
      }
      dst_bytes += span;
      src_bytes += span;
    } else {
      size_t pos = span;
      while (pos >= 16u) {
        pos -= 16u;
        copy_guest_16(dst_bytes + start + pos, src_bytes + start + pos);
      }
      while (pos) {
        --pos;
        dst_bytes[start + pos] = src_bytes[start + pos];
      }
    }
    bytes -= span;
  }
  /* Preserve the original direction and fault behavior on any miss or alias. */
  if (forward) {
    while (bytes--) *dst_bytes++ = *src_bytes++;
  } else {
    dst_bytes += bytes;
    src_bytes += bytes;
    while (bytes--) *--dst_bytes = *--src_bytes;
  }
  return result;
}
'''

def find_block(lines, name, is_object=False):
    if is_object:
        pattern = re.compile(r"^static const DWORD\s+" + re.escape(name) + r"\s*\[")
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
        "memset_32": [("memset_32( DWORD *start", "memset_32( guest_u32_ptr start")],
        "solid_rects_32": [("    DWORD *ptr, *start;", "    guest_u32_ptr ptr, start;")],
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
    }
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
    object_start, object_end = find_block(lines, "field_masks", is_object=True)
    # Replace the short declaration marker with the exact upstream object block.
    output.pop()
    output.extend(lines[object_start:object_end + 1])

    upstream = []
    for name in FUNCTIONS:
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
            "GuestVA-aware boundary memmove with validated directional 16-byte chunks and byte fallback",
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

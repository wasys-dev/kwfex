#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build a temporary, reproducible TTC from the two installed DejaVu fonts."""

import hashlib
import io
import json
from pathlib import Path
import sys

from fontTools.ttLib import TTCollection, TTFont


SOURCES = (
    (Path("/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf"), "DejaVu Serif"),
    (Path("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"), "DejaVu Sans Mono"),
)
MAX_BYTES = 1048576
PROBE_CHARS = "AgiW0"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def open_font(data):
    # Preserve timestamps and bounding boxes. No glyphs or tables are removed.
    return TTFont(io.BytesIO(data), lazy=False, recalcTimestamp=False, recalcBBoxes=False)


def build(sources):
    with TTCollection() as collection:
        collection.fonts = [open_font(data) for data in sources]
        output = io.BytesIO()
        collection.save(output, shareTables=True)
        return output.getvalue()


def glyph_shape(font, char):
    cmap = font.getBestCmap()
    if not cmap or ord(char) not in cmap:
        raise ValueError("missing probe character " + char)
    glyf = font["glyf"]
    points, ends, flags = glyf[cmap[ord(char)]].getCoordinates(glyf)
    return tuple(points), tuple(ends), tuple(flag & 1 for flag in flags)


def inspect(font, expected_family):
    family = font["name"].getDebugName(1)
    if family != expected_family:
        raise ValueError(f"expected {expected_family!r}, got {family!r}")
    order = font.getGlyphOrder()
    if not order or font["maxp"].numGlyphs != len(order) or not font.getBestCmap():
        raise ValueError("empty or inconsistent glyph data for " + family)
    return family, order


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: build_m2_collection.py OUTPUT")
    output = Path(sys.argv[1])
    for source, _ in SOURCES:
        if output.resolve() == source.resolve() or (output.exists() and output.samefile(source)):
            raise ValueError("output must not overwrite a source font")

    source_bytes = [source.read_bytes() for source, _ in SOURCES]
    if any(not data for data in source_bytes):
        raise ValueError("empty source font")
    data = build(source_bytes)
    if not data or len(data) > MAX_BYTES:
        raise ValueError(f"TTC size {len(data)} is outside 1..{MAX_BYTES}")
    if data != build(source_bytes):
        raise ValueError("independent TTC builds differ")

    faces = []
    shapes = []
    with TTCollection(io.BytesIO(data), lazy=False, recalcTimestamp=False, recalcBBoxes=False) as result:
        if len(result.fonts) != len(SOURCES):
            raise ValueError("unexpected TTC face count")
        for i, ((_, family), font) in enumerate(zip(SOURCES, result.fonts)):
            with open_font(source_bytes[i]) as original:
                _, original_order = inspect(original, family)
                actual_family, actual_order = inspect(font, family)
                if actual_order != original_order or font.getBestCmap() != original.getBestCmap():
                    raise ValueError("glyphs or cmap changed for " + family)
                # Verify the complete original outline and location tables, not
                # just the probe characters, survived collection packaging.
                for tag in ("glyf", "loca"):
                    if font.reader[tag] != original.reader[tag]:
                        raise ValueError(f"{tag} changed for {family}")
                if font["head"].unitsPerEm != original["head"].unitsPerEm:
                    raise ValueError("unitsPerEm changed for " + family)
                face_shapes = [glyph_shape(font, char) for char in PROBE_CHARS]
                if face_shapes != [glyph_shape(original, char) for char in PROBE_CHARS]:
                    raise ValueError("probe outlines changed for " + family)
                shapes.append((font["head"].unitsPerEm, face_shapes))
                faces.append({"family": actual_family, "glyphs": len(actual_order)})
    if shapes[0][0] != shapes[1][0]:
        raise ValueError("probe fonts have different unitsPerEm")
    different = [char for char, a, b in zip(PROBE_CHARS, shapes[0][1], shapes[1][1]) if a != b]
    if not different:
        raise ValueError("the two faces have identical probe outlines")

    output.write_bytes(data)
    if output.read_bytes() != data:
        raise OSError("TTC readback differs")
    for (source, _), contents in zip(SOURCES, source_bytes):
        print("KWFEX_M2_COLLECTION_INPUT " + json.dumps(
            {"path": str(source), "bytes": len(contents), "sha256": digest(contents)},
            separators=(",", ":")))
    print("KWFEX_M2_COLLECTION_OUTPUT " + json.dumps(
        {"path": str(output), "bytes": len(data), "sha256": digest(data),
         "faces": faces, "different_glyphs": different, "reproducible": True},
        separators=(",", ":")))


if __name__ == "__main__":
    main()

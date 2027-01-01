#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Usage: bash build_m2_wine_subpixel.sh FT_ROOT DSO_DIR OUT_DIR
# Use the pinned source already obtained by build_m2_wine_font.sh.
set -euo pipefail
export LC_ALL=C

if [[ $# != 3 ]]; then
  echo "usage: $0 FT_ROOT DSO_DIR OUT_DIR" >&2
  exit 2
fi
ft=$(cd -- "$1" && pwd -P)
dso=$(cd -- "$2" && pwd -P)
out=$(cd -- "$3" && pwd -P)
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
for file in "$ft/include/ft2build.h" "$dso/stock/libfreetype.so.6" \
            "$dso/thunk/libfreetype.so.6" "$out/wine-freetype-source.c" \
            "$here/m2_wine_subpixel_client.c" "$here/m2_freetype_file_init.c"; do
  [[ -f $file ]] || { echo "missing input: $file" >&2; exit 2; }
done
[[ ! -e $out/wine-subpixel-client && ! -e $out/wine-subpixel.inc ]] || {
  echo "Wine subpixel outputs already exist in $out" >&2; exit 2;
}
case "$(gcc -dumpmachine)" in
  x86_64*-linux*) ;;
  *) echo "x86-64 Linux gcc required" >&2; exit 2 ;;
esac
commit=db11d0fe6a169c457e23d007e20404643d067aa8
sha=093b31a847caf43a0dad8eaaa81b6a0354b7d023482c7cf2fa8d70f53027991c
printf '%s  %s\n' "$sha" "$out/wine-freetype-source.c" | sha256sum --check --status || {
  echo "Wine freetype.c checksum mismatch" >&2; exit 1;
}
work=$(mktemp -d "${TMPDIR:-/tmp}/m2-wine-subpixel.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

# Preserve the original LGPL header and exact function text.
python3 - "$out/wine-freetype-source.c" "$work/wine-subpixel.inc" "$commit" <<'PY'
import pathlib
import sys

src = pathlib.Path(sys.argv[1]).read_bytes()
if not src.startswith(b"/*\n"):
    raise SystemExit("unexpected Wine license header")
license_header = src[:src.index(b"*/") + 2]
if b"GNU Lesser General Public" not in license_header:
    raise SystemExit("missing Wine LGPL notice")
signature = b"static DWORD get_subpixel_glyph_bitmap( FT_GlyphSlot glyph, FT_BBox bbox, UINT format,"
if src.count(signature) != 1:
    raise SystemExit("unexpected Wine subpixel function definition")
start = src.index(signature)
body = src.index(b"\n{", start)
if body - start > 512:
    raise SystemExit("unexpected Wine subpixel function signature")
end = src.index(b"\n}", body) + len(b"\n}")
origin = b"\n/* Generated from wine-mirror/wine " + sys.argv[3].encode() + b" dlls/win32u/freetype.c. */\n"
pathlib.Path(sys.argv[2]).write_bytes(license_header + origin + b"\n" + src[start:end] + b"\n")
PY

for lib in "$dso/stock/libfreetype.so.6" "$dso/thunk/libfreetype.so.6"; do
  header=$(readelf -h "$lib")
  [[ $header == *'ELF64'* && $header == *'X86-64'* && $header == *'DYN ('* ]] || {
    echo "not an x86-64 shared object: $lib" >&2; exit 1;
  }
  soname=$(readelf -d "$lib" | awk -F'[][]' '/\(SONAME\)/ {print $2}')
  [[ $soname == libfreetype.so.6 ]] || { echo "unexpected SONAME: $lib" >&2; exit 1; }
  exports=$(nm -D --defined-only "$lib" | awk '{print $3}')
  for sym in FT_Init_FreeType FT_Done_FreeType FT_New_Face FT_Done_Face FT_Set_Pixel_Sizes \
             FT_Get_Char_Index FT_Load_Glyph FT_Vector_Transform FT_Outline_Transform FT_Render_Glyph; do
    grep -Fxq "$sym" <<< "$exports" || { echo "$lib missing $sym" >&2; exit 1; }
  done
done

gcc -O2 -std=gnu11 -Wall -Wextra -Werror -fno-pie -I "$ft/include" -I "$work" \
  -Dmain=file_client_main -c "$here/m2_wine_subpixel_client.c" -o "$work/client.o"
gcc -O2 -Wall -Wextra -Werror -fno-pie \
  -c "$here/m2_freetype_file_init.c" -o "$work/init.o"
gcc -no-pie "$work/init.o" "$work/client.o" -L "$dso/stock" -l:libfreetype.so.6 \
  -Wl,-z,defs,-rpath,/lib -o "$work/wine-subpixel-client"
header=$(readelf -h "$work/wine-subpixel-client")
[[ $header == *'ELF64'* && $header == *'X86-64'* && $header == *'EXEC ('* ]] || {
  echo "unexpected client ELF type" >&2; exit 1;
}
interp=$(readelf -l "$work/wine-subpixel-client")
[[ $interp == *'/lib64/ld-linux-x86-64.so.2'* ]] || { echo "unexpected interpreter" >&2; exit 1; }
dynamic=$(readelf -d "$work/wine-subpixel-client")
[[ $dynamic == *'Shared library: [libfreetype.so.6]'* &&
   ( $dynamic == *'Library runpath: [/lib]'* || $dynamic == *'Library rpath: [/lib]'* ) ]] || {
  echo "unexpected client dependencies or library path" >&2; exit 1;
}
imports=$(nm -D --undefined-only "$work/wine-subpixel-client" | awk '{print $NF}')
for sym in FT_Get_Char_Index FT_Load_Glyph FT_Vector_Transform FT_Outline_Transform FT_Render_Glyph; do
  grep -Fxq "$sym" <<< "$imports" || { echo "client missing import: $sym" >&2; exit 1; }
done
deps=$(readelf -d "$work/wine-subpixel-client" | awk -F'[][]' '/\(NEEDED\)/ {print $2}')
while IFS= read -r dep; do
  case "$dep" in libfreetype.so.6|libc.so.6|libm.so.6|ld-linux-x86-64.so.2) ;;
    *) echo "unexpected dependency: $dep" >&2; exit 1 ;;
  esac
done <<< "$deps"
install -m 0644 "$work/wine-subpixel.inc" "$out/wine-subpixel.inc"
install -m 0755 "$work/wine-subpixel-client" "$out/wine-subpixel-client"
echo "M2_WINE_SUBPIXEL_BUILD=PASS commit=$commit sha256=$sha client=$out/wine-subpixel-client"

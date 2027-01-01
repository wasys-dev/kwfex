#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Usage: bash build_m2_wine_font.sh FT_ROOT DSO_DIR OUT_DIR
# Extract the pinned Wine functions at build time; keep their license and
# source alongside the client. The produced program is never run here.
set -euo pipefail
export LC_ALL=C

if [[ $# != 3 ]]; then
  echo "usage: $0 FT_ROOT DSO_DIR OUT_DIR" >&2
  exit 2
fi
ft=$(cd -- "$1" && pwd -P)
dso=$(cd -- "$2" && pwd -P)
mkdir -p -- "$3"
out=$(cd -- "$3" && pwd -P)
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
for file in "$ft/include/ft2build.h" "$dso/stock/libfreetype.so.6" "$dso/thunk/libfreetype.so.6" \
            "$here/m2_wine_font_client.c" "$here/m2_freetype_file_init.c"; do
  [[ -f $file ]] || { echo "missing input: $file" >&2; exit 2; }
done
[[ ! -e $out/wine-font-client && ! -e $out/wine-freetype-functions.inc ]] || {
  echo "Wine font outputs already exist in $out" >&2; exit 2;
}
case "$(gcc -dumpmachine)" in
  x86_64*-linux*) ;;
  *) echo "x86-64 Linux gcc required" >&2; exit 2 ;;
esac

commit=db11d0fe6a169c457e23d007e20404643d067aa8
sha=093b31a847caf43a0dad8eaaa81b6a0354b7d023482c7cf2fa8d70f53027991c
work=$(mktemp -d "${TMPDIR:-/tmp}/m2-wine-font.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
curl --fail --location --retry 3 --connect-timeout 30 --max-time 600 \
  --proto '=https' --proto-redir '=https' \
  "https://raw.githubusercontent.com/wine-mirror/wine/$commit/dlls/win32u/freetype.c" \
  -o "$work/freetype.c"
printf '%s  %s\n' "$sha" "$work/freetype.c" | sha256sum --check --status || {
  echo "Wine freetype.c checksum mismatch" >&2; exit 1;
}

install -m644 "$work/freetype.c" "$out/wine-freetype-source.c"

# Keep the original LGPL notice and unmodified function bodies. The output
# is a generated build artifact, never a checked-in copy of Wine source.
python3 - "$work/freetype.c" "$work/wine-freetype-functions.inc" "$commit" <<'PY'
import pathlib
import sys

src = pathlib.Path(sys.argv[1]).read_bytes()
if not src.startswith(b"/*\n"):
    raise SystemExit("unexpected Wine license header")
license_end = src.index(b"*/") + 2
license_header = src[:license_end]
if b"GNU Lesser General Public" not in license_header:
    raise SystemExit("missing Wine LGPL notice")
signatures = (
    b"static inline FT_Fixed get_font_version( FT_Face ft_face )",
    b"static inline USHORT get_fixed_windescent(USHORT windescent)",
    b"static int calc_ppem_for_height(FT_Face ft_face, int height)",
    b"static inline BYTE get_max_level( UINT format )",
    b"static DWORD get_antialias_glyph_bitmap( FT_GlyphSlot glyph, FT_BBox bbox, UINT format,",
    b"static DWORD get_mono_glyph_bitmap( FT_GlyphSlot glyph, FT_BBox bbox,",
)
functions = []
for signature in signatures:
    if src.count(signature) != 1:
        raise SystemExit("unexpected Wine function definition: " + signature.decode())
    start = src.index(signature)
    body = src.index(b"\n{", start)
    if body - start > 512:
        raise SystemExit("unexpected Wine function signature: " + signature.decode())
    end = src.index(b"\n}", body) + len(b"\n}")
    functions.append(src[start:end])
origin = b"\n/* Generated from wine-mirror/wine " + sys.argv[3].encode() + b" dlls/win32u/freetype.c. */\n"
pathlib.Path(sys.argv[2]).write_bytes(license_header + origin + b"\n" + b"\n\n".join(functions) + b"\n")
PY

for lib in "$dso/stock/libfreetype.so.6" "$dso/thunk/libfreetype.so.6"; do
  header=$(readelf -h "$lib")
  [[ $header == *'ELF64'* && $header == *'X86-64'* && $header == *'DYN ('* ]] || {
    echo "not an x86-64 shared object: $lib" >&2; exit 1;
  }
  soname=$(readelf -d "$lib" | awk -F'[][]' '/\(SONAME\)/ {print $2}')
  [[ $soname == libfreetype.so.6 ]] || { echo "unexpected SONAME: $lib" >&2; exit 1; }
  exports=$(nm -D --defined-only "$lib" | awk '{print $3}')
  for sym in FT_Init_FreeType FT_Done_FreeType FT_New_Face FT_Done_Face FT_Get_Sfnt_Table \
             FT_MulDiv FT_Set_Pixel_Sizes FT_Load_Char FT_Library_Version FT_Get_TrueType_Engine_Type \
             FT_Outline_Get_CBox FT_Outline_Translate FT_Outline_Transform FT_Outline_Get_Bitmap; do
    grep -Fxq "$sym" <<< "$exports" || { echo "$lib missing $sym" >&2; exit 1; }
  done
done

gcc -O2 -std=gnu11 -Wall -Wextra -Werror -fno-pie -I "$ft/include" -I "$work" \
  -Dmain=file_client_main -c "$here/m2_wine_font_client.c" -o "$work/client.o"
gcc -O2 -Wall -Wextra -Werror -fno-pie \
  -c "$here/m2_freetype_file_init.c" -o "$work/init.o"
gcc -no-pie "$work/init.o" "$work/client.o" -L "$dso/stock" -l:libfreetype.so.6 \
  -Wl,-z,defs,-rpath,/lib -o "$work/wine-font-client"
header=$(readelf -h "$work/wine-font-client")
[[ $header == *'ELF64'* && $header == *'X86-64'* && $header == *'EXEC ('* ]] || {
  echo "unexpected client ELF type" >&2; exit 1;
}
interp=$(readelf -l "$work/wine-font-client")
[[ $interp == *'/lib64/ld-linux-x86-64.so.2'* ]] || { echo "unexpected interpreter" >&2; exit 1; }
dynamic=$(readelf -d "$work/wine-font-client")
[[ $dynamic == *'Shared library: [libfreetype.so.6]'* &&
   ( $dynamic == *'Library runpath: [/lib]'* || $dynamic == *'Library rpath: [/lib]'* ) ]] || {
  echo "unexpected client dependencies or library path" >&2; exit 1;
}
deps=$(readelf -d "$work/wine-font-client" | awk -F'[][]' '/\(NEEDED\)/ {print $2}')
while IFS= read -r dep; do
  case "$dep" in libfreetype.so.6|libc.so.6|libm.so.6|ld-linux-x86-64.so.2) ;;
    *) echo "unexpected dependency: $dep" >&2; exit 1 ;;
  esac
done <<< "$deps"
install -m 0755 "$work/wine-font-client" "$out/wine-font-client"
install -m 0644 "$work/wine-freetype-functions.inc" "$out/wine-freetype-functions.inc"
echo "M2_WINE_FONT_BUILD=PASS commit=$commit sha256=$sha client=$out/wine-font-client"

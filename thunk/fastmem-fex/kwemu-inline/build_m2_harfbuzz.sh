#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Usage: bash build_m2_harfbuzz.sh FT_ROOT DSO_DIR OUT_DIR
# Build the x86-64 Linux client against the stock FreeType SONAME. Install
# hb-client as /init (or run it as a child) with either FreeType DSO at /lib.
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
for file in "$ft/include/ft2build.h" "$dso/stock/libfreetype.so.6" "$dso/stream/libfreetype.so.6" \
            "$here/m2_freetype_hb_client.c" "$here/m2_freetype_file_init.c"; do
  [[ -f $file ]] || { echo "missing input: $file" >&2; exit 2; }
done
stream_variants=(stream)
if [[ ${KWFEX_BUILD_FT_WINDOW:-0} == 1 && ${KWFEX_BUILD_FT_STREAM:-0} == 1 ]]; then
  stream_variants+=(stream-window)
  if [[ ${KWFEX_BUILD_FT_COMBINED:-0} == 1 ]]; then
    stream_variants+=(stream-combined stream-sparse)
  fi
fi
for variant in "${stream_variants[@]}"; do
  [[ -f $dso/$variant/libfreetype.so.6 ]] || {
    echo "missing input: $dso/$variant/libfreetype.so.6" >&2; exit 2;
  }
done
for compiler in gcc g++; do
  case "$("$compiler" -dumpmachine)" in
    x86_64*-linux*) ;;
    *) echo "x86-64 Linux $compiler required" >&2; exit 2 ;;
  esac
done
[[ ! -e $out/hb-client && ! -e $out/hb-font-client ]] || { echo "output already exists: $out" >&2; exit 2; }

# Release archive from upstream; SHA-256 also published by Buildroot:
# https://lists.buildroot.org/pipermail/buildroot/2026-January/795632.html
version=12.3.2
sha=6f6db164359a2da5a84ef826615b448b33e6306067ad829d85d5b0bf936f1bb8
work=$(mktemp -d "${TMPDIR:-/tmp}/m2-harfbuzz.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
archive="$work/harfbuzz-$version.tar.xz"
curl --fail --location --retry 3 --connect-timeout 30 --max-time 600 \
  --proto '=https' --proto-redir '=https' \
  "https://github.com/harfbuzz/harfbuzz/releases/download/$version/harfbuzz-$version.tar.xz" -o "$archive"
printf '%s  %s\n' "$sha" "$archive" | sha256sum --check --status || {
  echo "HarfBuzz archive checksum mismatch" >&2; exit 1;
}
mkdir "$work/src"
tar -xJf "$archive" --strip-components=1 -C "$work/src"
src="$work/src/src"
[[ -f $src/harfbuzz.cc && -f $src/hb.h && -f $src/hb-ft.cc && -f $src/hb-ft.h && -f $src/hb-draw.cc ]] || {
  echo "unexpected HarfBuzz archive layout" >&2; exit 1;
}
# The amalgamation includes hb-ft.cc. Leave its backend disabled here so
# hb-face.cc and hb-font.cc do not register the automatic FreeType loaders.
# Compile the unmodified adapter separately with the same private headers;
# its references to the core face and OT code resolve against the amalgamation.
grep -Fxq '#include "hb-ft.cc"' "$src/harfbuzz.cc" || {
  echo "HarfBuzz amalgamation does not include hb-ft.cc" >&2; exit 1;
}
grep -Fxq '#include "hb-draw.cc"' "$src/harfbuzz.cc" || {
  echo "HarfBuzz amalgamation does not include hb-draw.cc" >&2; exit 1;
}

# Keep color-paint callbacks disabled consistently; the font client uses
# HarfBuzz's draw callbacks with the native FreeType outline decomposer.
features=(-DHB_NO_PAINT)
g++ "${features[@]}" -O2 -std=c++11 -fno-exceptions -fno-rtti -ffunction-sections -fdata-sections \
  -UHAVE_CONFIG_H -UHAVE_FREETYPE -I "$ft/include" -I "$src" \
  -c "$src/harfbuzz.cc" -o "$work/harfbuzz.o"
g++ "${features[@]}" -O2 -std=c++11 -fno-exceptions -fno-rtti -ffunction-sections -fdata-sections \
  -UHAVE_CONFIG_H -DHAVE_FREETYPE -I "$ft/include" -I "$src" \
  -c "$src/hb-ft.cc" -o "$work/hb-ft.o"
nm --defined-only "$work/harfbuzz.o" | awk '{print $3}' | sort -u > "$work/core-defined"
for sym in hb_draw_funcs_create hb_font_draw_glyph_or_fail; do
  grep -Fxq "$sym" "$work/core-defined" || { echo "HarfBuzz draw core missing $sym" >&2; exit 1; }
done
# Retain the real adapter sections reachable from the one API the client uses.
# The full object also contains a lazy, process-wide FreeType library and font
# backend; neither is needed by hb_ft_face_create_referenced.
ld -r --gc-sections -u hb_ft_face_create_referenced "$work/hb-ft.o" -o "$work/hb-ft-face.o"
# Check for startup code both before and after the partial link. Any imports it
# retains are included in the final FreeType audit below.
adapter_sections=$(readelf -SW "$work/hb-ft.o")
if [[ $adapter_sections == *'.init_array'* || $adapter_sections == *'.ctors'* ]]; then
  echo 'hb-ft.o has static initialization; checking the retained adapter' >&2
  nm --defined-only "$work/hb-ft.o" | awk '$NF ~ /_GLOBAL__sub_I|__static_initialization/ {print $NF}' >&2
fi
adapter_sections=$(readelf -SW "$work/hb-ft-face.o")
if [[ $adapter_sections == *'.init_array'* || $adapter_sections == *'.ctors'* ]]; then
  echo 'hb-ft-face.o retains static initialization; checking all final FreeType imports' >&2
fi
ar rcs "$work/libharfbuzz.a" "$work/harfbuzz.o" "$work/hb-ft-face.o"
gcc "${features[@]}" -O2 -Wall -Wextra -Werror -fno-pie -I "$ft/include" -I "$src" -Dmain=file_client_main \
  -c "$here/m2_freetype_hb_client.c" -o "$work/client.o"
gcc -O2 -Wall -Wextra -Werror -fno-pie \
  -c "$here/m2_freetype_file_init.c" -o "$work/init.o"
g++ -no-pie -static-libstdc++ -static-libgcc "$work/init.o" "$work/client.o" "$work/libharfbuzz.a" \
  -L "$dso/stock" -l:libfreetype.so.6 -lm -Wl,--gc-sections,-z,defs,-rpath,/lib -o "$work/hb-client"

# Inspect ELF metadata only; do not run the produced program or use ldd.
check_elf() {
  local header
  header=$(readelf -h "$1")
  [[ $header == *'ELF64'* && $header == *'X86-64'* && $header == *"$2"* ]] || {
    echo "unexpected x86-64 ELF type: $1" >&2; exit 1;
  }
}
needed() { readelf -d "$1" | awk -F'[][]' '/\(NEEDED\)/ {print $2}'; }
check_elf "$dso/stock/libfreetype.so.6" 'DYN ('
check_elf "$dso/stream/libfreetype.so.6" 'DYN ('
soname=$(readelf -d "$dso/stock/libfreetype.so.6" | awk -F'[][]' '/\(SONAME\)/ {print $2}')
[[ $soname == libfreetype.so.6 ]] || { echo "unexpected FreeType SONAME: $soname" >&2; exit 1; }
soname=$(readelf -d "$dso/stream/libfreetype.so.6" | awk -F'[][]' '/\(SONAME\)/ {print $2}')
[[ $soname == libfreetype.so.6 ]] || { echo "unexpected stream FreeType SONAME: $soname" >&2; exit 1; }
check_elf "$work/hb-client" 'EXEC ('
symbols=$(nm --defined-only "$work/hb-client" | awk '{print $3}')
printf '%s\n' "$symbols" | sort -u > "$work/defined"
printf '%s\n' hb_ft_face_create_referenced hb_ot_font_set_funcs hb_face_create_for_tables \
  | sort -u > "$work/required-hb"
comm -23 "$work/required-hb" "$work/defined" > "$work/missing-hb"
nm -D --undefined-only "$work/hb-client" | \
  awk '$NF ~ /^FT_/ {sub(/@.*/, "", $NF); print $NF}' | sort -u > "$work/imported-ft"
nm -D --defined-only "$dso/stream/libfreetype.so.6" | \
  awk '{sub(/@.*/, "", $NF); print $NF}' | sort -u > "$work/stream-exports"
for variant in "${stream_variants[@]}"; do
  [[ $variant != stream ]] || continue
  lib=$dso/$variant/libfreetype.so.6
  check_elf "$lib" 'DYN ('
  soname=$(readelf -d "$lib" | awk -F'[][]' '/\(SONAME\)/ {print $2}')
  [[ $soname == libfreetype.so.6 ]] || { echo "unexpected $variant FreeType SONAME: $soname" >&2; exit 1; }
  nm -D --defined-only "$lib" | \
    awk '{sub(/@.*/, "", $NF); print $NF}' | sort -u > "$work/$variant-exports"
  if ! cmp -s "$work/stream-exports" "$work/$variant-exports"; then
    echo "FreeType export mismatch: stream and $variant" >&2; exit 1
  fi
  comm -23 "$work/imported-ft" "$work/$variant-exports" > "$work/missing-$variant-exports"
  if [[ -s $work/missing-$variant-exports ]]; then
    echo "Missing HarfBuzz face imports in the $variant DSO:" >&2
    cat "$work/missing-$variant-exports" >&2
    exit 1
  fi
done
# The client uses the face lifecycle and rendering APIs; the direct adapter
# adds only the face reference and table access APIs. Unexpected imports can
# retain an unwanted backend or static initializer, so audit those too.
printf '%s\n' FT_Init_FreeType FT_Done_FreeType FT_New_Face FT_Reference_Face FT_Done_Face \
  FT_Set_Pixel_Sizes FT_Load_Glyph FT_Load_Sfnt_Table FT_Sfnt_Table_Info | sort -u > "$work/required-ft"
comm -23 "$work/required-ft" "$work/imported-ft" > "$work/missing-ft-imports"
comm -13 "$work/required-ft" "$work/imported-ft" > "$work/unexpected-ft-imports"
comm -23 "$work/imported-ft" "$work/stream-exports" > "$work/missing-stream-exports"
if [[ -s $work/missing-hb || -s $work/missing-ft-imports || -s $work/unexpected-ft-imports ||
      -s $work/missing-stream-exports ]]; then
  for report in missing-hb missing-ft-imports unexpected-ft-imports missing-stream-exports; do
    if [[ -s $work/$report ]]; then
      echo "HarfBuzz symbol audit: $report" >&2
      cat "$work/$report" >&2
    fi
  done
  exit 1
fi
program_headers=$(readelf -l "$work/hb-client")
[[ $program_headers == *'/lib64/ld-linux-x86-64.so.2'* ]] || {
  echo "unexpected ELF interpreter" >&2; exit 1;
}
dynamic=$(readelf -d "$work/hb-client")
[[ $dynamic == *'Library runpath: [/lib]'* || $dynamic == *'Library rpath: [/lib]'* ]] || {
  echo "unexpected ELF library path" >&2; exit 1;
}
deps=$(needed "$work/hb-client")
for required in libfreetype.so.6 libc.so.6; do
  grep -Fxq "$required" <<< "$deps" || { echo "missing dependency: $required" >&2; exit 1; }
done
while IFS= read -r dep; do
  case "$dep" in
    libfreetype.so.6|libc.so.6|libm.so.6|ld-linux-x86-64.so.2) ;;
    *) echo "unexpected runtime dependency: $dep" >&2; exit 1 ;;
  esac
done <<< "$deps"
# Use a separate adapter root for the full hb-ft font functions. Keep the
# original face-only ELF and its exact import gate independent of this path.
ld -r --gc-sections -u hb_ft_font_create_referenced -u hb_ft_font_get_ft_face \
  -u hb_ft_font_set_load_flags -u hb_ft_font_get_load_flags \
  "$work/hb-ft.o" -o "$work/hb-ft-font.o"
nm --undefined-only "$work/hb-ft-font.o" | awk '{print $NF}' | sort -u > "$work/font-adapter-imports"
grep -Fxq FT_Outline_Decompose "$work/font-adapter-imports" || {
  echo 'hb-ft font adapter lacks FT_Outline_Decompose' >&2; exit 1;
}
gcc "${features[@]}" -O2 -Wall -Wextra -Werror -fno-pie -I "$ft/include" -I "$src" \
  -Dmain=file_client_main -c "$here/m2_freetype_hb_font_client.c" -o "$work/font-client.o"
g++ -no-pie -static-libstdc++ -static-libgcc "$work/init.o" "$work/font-client.o" \
  "$work/hb-ft-font.o" "$work/harfbuzz.o" -L "$dso/stock" -l:libfreetype.so.6 -lm \
  -Wl,--gc-sections,-z,defs,-rpath,/lib -o "$work/hb-font-client"
check_elf "$work/hb-font-client" 'EXEC ('
nm -D --undefined-only "$work/hb-font-client" | \
  awk '$NF ~ /^FT_/ {sub(/@.*/, "", $NF); print $NF}' | sort -u > "$work/font-imports"
nm -D --defined-only "$dso/stock/libfreetype.so.6" | \
  awk '{sub(/@.*/, "", $NF); print $NF}' | sort -u > "$work/stock-exports"
comm -23 "$work/font-imports" "$work/stock-exports" > "$work/font-stock-missing"
if [[ -s $work/font-stock-missing ]]; then
  echo 'Missing hb-ft font imports in the stock DSO:' >&2
  cat "$work/font-stock-missing" >&2
  exit 1
fi
comm -23 "$work/font-imports" "$work/stream-exports" > "$work/font-missing"
if [[ -s $work/font-missing ]]; then
  echo 'Missing hb-ft font imports in the stream DSO:' >&2
  cat "$work/font-missing" >&2
  exit 1
fi
for variant in "${stream_variants[@]}"; do
  [[ $variant != stream ]] || continue
  comm -23 "$work/font-imports" "$work/$variant-exports" > "$work/font-$variant-missing"
  if [[ -s $work/font-$variant-missing ]]; then
    echo "Missing hb-ft font imports in the $variant DSO:" >&2
    cat "$work/font-$variant-missing" >&2
    exit 1
  fi
done
for sym in FT_Get_Advance FT_Get_Glyph_Name FT_Get_Name_Index FT_Face_GetCharVariantIndex FT_Outline_Decompose; do
  grep -Fxq "$sym" "$work/font-imports" || { echo "hb-ft font missing $sym" >&2; exit 1; }
done
install -m 0755 "$work/hb-client" "$work/hb-font-client" "$out/"
echo "M2_HARFBUZZ_BUILD=PASS version=$version sha256=$sha client=$out/hb-client"

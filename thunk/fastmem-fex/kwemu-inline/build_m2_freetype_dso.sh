#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Usage: bash build_m2_freetype_dso.sh FT_ROOT CONFIG_ROOT MM_INCLUDE OUT_DIR
# OUT_DIR must be empty. Link the same client against stock/libfreetype.so.6
# with -L OUT_DIR/stock -l:libfreetype.so.6, then install either DSO under the
# same guest library path. runtime/ contains only the glibc loader, libc, libm.
set -euo pipefail
export LC_ALL=C

if [[ $# != 4 ]]; then
  echo "usage: $0 FT_ROOT CONFIG_ROOT MM_INCLUDE OUT_DIR" >&2
  exit 2
fi
ft=$(cd -- "$1" && pwd -P)
config=$(cd -- "$2" && pwd -P)
mm=$(cd -- "$3" && pwd -P)
mkdir -p -- "$4"
out=$(cd -- "$4" && pwd -P)
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
if [[ -n $(find "$out" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
  echo "output directory must be empty: $out" >&2
  exit 2
fi
case "$(gcc -dumpmachine)" in
  x86_64*-linux*) ;;
  *) echo "an x86-64 Linux gcc is required" >&2; exit 2 ;;
esac
for v in 'MAJOR 2' 'MINOR 13' 'PATCH 3'; do
  read -r part value <<< "$v"
  if ! grep -Eq "^#define[[:space:]]+FREETYPE_${part}[[:space:]]+${value}[[:space:]]*$" "$ft/include/freetype/freetype.h"; then
    echo "expected FreeType 2.13.3: $ft" >&2
    exit 2
  fi
done
for f in "$config/freetype/config/ftmodule.h" "$config/freetype/config/ftoption.h" \
         "$mm/contract.h" "$mm/sha256.h" "$here/m2_freetype_exports.map" \
         "$ft/src/base/ftcalc.c" "$ft/src/base/fttrigon.c" "$ft/src/base/ftoutln.c" \
         "$ft/src/raster/raster.c"; do
  [[ -f $f ]] || { echo "missing input: $f" >&2; exit 2; }
done

mkdir -p "$out/stock" "$out/thunk" "$out/runtime/lib64" "$out/runtime/lib/x86_64-linux-gnu"
common=(-O2 -fPIC -shared -DFT2_BUILD_LIBRARY -I "$config" -I "$ft/include" \
        -Wl,-soname,libfreetype.so.6,-z,defs)
# Match the modules used by the existing stock CI arm. Do not restrict its
# exports or link it into the thunk.
gcc "${common[@]}" \
  "$ft"/src/{base/{ftsystem,ftinit,ftbase,ftdebug,ftwinfnt},sfnt/sfnt,truetype/truetype,smooth/smooth,raster/raster}.c \
  -o "$out/stock/libfreetype.so.6" -lm
# Section GC and the export map retain the public math functions and their
# dependencies, without bringing in font objects or rendering code.
build_thunk() {
  local dir=$1 unit
  shift
  local -a flags=("$@") extra=()
  mkdir -p "$dir"
  for unit in ftcalc fttrigon ftoutln; do
    # The DSO supplies its own GVA-aware FT_Outline_Get_Bitmap. The private
    # alias has no caller or export, so section GC discards the stock raster path.
    extra=()
    if [[ $unit == ftoutln ]]; then
      extra=(-DFT_Outline_Get_Bitmap=m2_unused_outline_get_bitmap)
    fi
    gcc -O2 -fPIC -DFT2_BUILD_LIBRARY -ffunction-sections -fdata-sections \
      "${extra[@]}" "${flags[@]}" -I "$config" -I "$ft/include" -c "$ft/src/base/$unit.c" -o "$dir/$unit.o"
  done
  gcc "${common[@]}" -Wall -Wextra -Werror -I "$mm" \
    -ffunction-sections -fdata-sections -Wl,--gc-sections \
    -DM2_FT_FILE_CLIENT=1 -DM2_FT_SINGLE_PUBLISH=1 -DM2_FT_DSO_UNLOAD=1 "${flags[@]}" \
    -Wl,-Bsymbolic-functions -Wl,--version-script="$here/m2_freetype_exports.map" \
    "$here"/m2_freetype_{live_guest,file,x86_load}.c \
    "$dir/ftcalc.o" "$dir/fttrigon.o" "$dir/ftoutln.o" \
    -o "$dir/libfreetype.so.6" -lm
  rm -- "$dir/ftcalc.o" "$dir/fttrigon.o" "$dir/ftoutln.o"
}
build_thunk "$out/thunk"
thunk_dirs=("$out/thunk")
if [[ ${KWFEX_BUILD_INDEX_CACHE:-0} == 1 ]]; then
  build_thunk "$out/paged" -DM2_FT_INDEX_CACHE=1
  build_thunk "$out/memo" -DM2_FT_INDEX_CACHE=1 -DM2_FT_INDEX_MEMO=1
  build_thunk "$out/probe" -DM2_FT_INDEX_CACHE=1 -DM2_FT_INDEX_MEMO=1 -DM2_FT_INDEX_PROBE=1
  build_thunk "$out/catalog" -DM2_FT_INDEX_CACHE=1 -DM2_FT_INDEX_MEMO=1 -DM2_FT_INDEX_PROBE=1 -DM2_FT_INDEX_CATALOG=1
  thunk_dirs+=("$out/paged" "$out/memo" "$out/probe" "$out/catalog")
fi
if [[ ${KWFEX_BUILD_FT_STREAM:-0} == 1 ]]; then
  build_thunk "$out/stream" -DM2_FT_STREAM=1
  thunk_dirs+=("$out/stream")
fi
if [[ ${KWFEX_BUILD_FT_WINDOW:-0} == 1 ]]; then
  build_thunk "$out/window" -DM2_FT_ADVANCE_WINDOW=1
  thunk_dirs+=("$out/window")
fi
if [[ ${KWFEX_BUILD_FT_WINDOW:-0} == 1 && ${KWFEX_BUILD_FT_STREAM:-0} == 1 ]]; then
  build_thunk "$out/stream-window" -DM2_FT_STREAM=1 -DM2_FT_ADVANCE_WINDOW=1
  thunk_dirs+=("$out/stream-window")
  if [[ ${KWFEX_BUILD_FT_COMBINED:-0} == 1 ]]; then
    build_thunk "$out/stream-combined" -DM2_FT_STREAM=1 -DM2_FT_ADVANCE_WINDOW=1 \
      -DM2_FT_INDEX_CACHE=1 -DM2_FT_INDEX_MEMO=1 -DM2_FT_INDEX_PROBE=1
    thunk_dirs+=("$out/stream-combined")
    build_thunk "$out/stream-sparse" -DM2_FT_STREAM=1 -DM2_FT_ADVANCE_SPARSE=1 \
      -DM2_FT_INDEX_CACHE=1 -DM2_FT_INDEX_MEMO=1 -DM2_FT_INDEX_PROBE=1
    thunk_dirs+=("$out/stream-sparse")
  fi
fi
# Compare every enabled variant, including stream when index variants are off.
for ((i = 0; i < ${#thunk_dirs[@]}; ++i)); do
  for ((j = i + 1; j < ${#thunk_dirs[@]}; ++j)); do
    left=${thunk_dirs[i]}/libfreetype.so.6
    right=${thunk_dirs[j]}/libfreetype.so.6
    if cmp -s "$left" "$right"; then
      echo "identical thunk DSOs: $left and $right" >&2; exit 1
    else
      rc=$?
      (( rc == 1 )) || { echo "cannot compare thunk DSOs: $left and $right" >&2; exit 1; }
    fi
  done
done

check_elf() {
  local file=$1 header
  header=$(readelf -h "$file")
  [[ $header == *'ELF64'* && $header == *'X86-64'* && $header == *'DYN ('* ]] || {
    echo "not an x86-64 ELF shared object: $file" >&2; exit 1;
  }
}
soname() { readelf -d "$1" | awk -F'[][]' '/\(SONAME\)/ {print $2}'; }
needed() { readelf -d "$1" | awk -F'[][]' '/\(NEEDED\)/ {print $2}'; }
exports() { nm -D --defined-only "$1" | awk '{print $3}' | sort -u; }

libs=("$out/stock/libfreetype.so.6")
for dir in "${thunk_dirs[@]}"; do libs+=("$dir/libfreetype.so.6"); done
for lib in "${libs[@]}"; do
  check_elf "$lib"
  [[ $(soname "$lib") == libfreetype.so.6 ]] || { echo "bad SONAME: $lib" >&2; exit 1; }
  dynamic=$(readelf -d "$lib")
  [[ $dynamic != *'(RPATH)'* && $dynamic != *'(RUNPATH)'* ]] || { echo "unexpected library search path: $lib" >&2; exit 1; }
  deps=$(needed "$lib")
  [[ $deps == *libc.so.6* ]] || { echo "missing libc dependency: $lib" >&2; exit 1; }
  while IFS= read -r dep; do
    case "$dep" in libc.so.6|libm.so.6) ;; *) echo "unexpected dependency $dep: $lib" >&2; exit 1 ;; esac
  done <<< "$deps"
done

api=(FT_Init_FreeType FT_Done_FreeType FT_New_Face FT_New_Memory_Face FT_Reference_Face FT_Done_Face \
     FT_Set_Pixel_Sizes FT_Set_Char_Size FT_Set_Transform FT_Get_Char_Index \
     FT_Set_Charmap FT_Select_Charmap FT_Get_First_Char FT_Get_Next_Char FT_Load_Sfnt_Table FT_Get_Sfnt_Table FT_Sfnt_Table_Info \
     FT_Get_Sfnt_Name_Count FT_Get_Sfnt_Name \
     FT_MulDiv FT_MulFix FT_Matrix_Multiply FT_Vector_Length FT_Vector_Unit \
     FT_Outline_Get_CBox FT_Outline_Decompose FT_Outline_Translate FT_Outline_Transform FT_Outline_Embolden FT_Vector_Transform \
     FT_Outline_Get_Bitmap FT_Library_Version FT_Get_TrueType_Engine_Type \
     FT_Property_Set FT_Property_Get FT_Library_SetLcdFilter FT_Get_WinFNT_Header \
     FT_Load_Char FT_Load_Glyph FT_Render_Glyph FT_Get_Kerning FT_Get_Advance FT_Get_Advances \
     FT_Get_Glyph_Name FT_Get_Name_Index FT_Face_GetCharVariantIndex)
stock_exports=$(exports "$out/stock/libfreetype.so.6")
for sym in "${api[@]}" FT_Outline_Check; do
  grep -Fxq "$sym" <<< "$stock_exports" || { echo "stock missing $sym" >&2; exit 1; }
done
expected=$(printf '%s\n' "${api[@]}" | sort -u)
for dir in "${thunk_dirs[@]}"; do
  lib=$dir/libfreetype.so.6
  actual=$(exports "$lib")
  symbols=$(nm --defined-only "$lib" | awk '{print $3}')
  if grep -Exq 'm2_unused_outline_get_bitmap|FT_Outline_Render|FT_Render_Glyph_Internal|ft_smooth_render' <<< "$symbols"; then
    echo "unexpected x86 raster path in $lib" >&2
    exit 1
  fi
  [[ $actual == "$expected" ]] || { echo "thunk export mismatch: $lib" >&2; diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 || true; exit 1; }
  undefined=$(nm -D --undefined-only "$lib")
  [[ ! $undefined =~ [[:space:]](FT_|m2_|kwfex_) ]] || { echo "unresolved project/FreeType symbols: $lib" >&2; exit 1; }
done

# Ask the compiler for its own x86-64 system libraries; never run ldd or a
# produced binary. Copy the loader to the ELF interpreter's absolute path.
for name in ld-linux-x86-64.so.2 libc.so.6 libm.so.6; do
  found=$(gcc -print-file-name="$name")
  [[ $found == */* && -f $found ]] || { echo "gcc cannot locate $name" >&2; exit 1; }
  found=$(realpath -e -- "$found")
  check_elf "$found"
  [[ $(soname "$found") == "$name" ]] || { echo "bad system SONAME: $found" >&2; exit 1; }
  deps=$(needed "$found")
  if [[ -n $deps ]]; then
    while IFS= read -r dep; do
      case "$dep" in libc.so.6|libm.so.6|ld-linux-x86-64.so.2) ;; *) echo "unexpected runtime dependency $dep: $found" >&2; exit 1 ;; esac
    done <<< "$deps"
  fi
  if [[ $name == ld-linux-x86-64.so.2 ]]; then
    install -m 0755 "$found" "$out/runtime/lib64/$name"
  else
    install -m 0644 "$found" "$out/runtime/lib/x86_64-linux-gnu/$name"
  fi
done
echo "M2_FT_DSO_BUILD=PASS out=$out stock=stock/libfreetype.so.6 thunk=thunk/libfreetype.so.6 runtime=runtime"
if [[ ${KWFEX_BUILD_INDEX_CACHE:-0} == 1 ]]; then
  echo "M2_FT_DSO_PAGED=PASS out=$out paged=paged/libfreetype.so.6"
  echo "M2_FT_DSO_MEMO=PASS out=$out memo=memo/libfreetype.so.6"
  echo "M2_FT_DSO_PROBE=PASS out=$out probe=probe/libfreetype.so.6"
  echo "M2_FT_DSO_CATALOG=PASS out=$out catalog=catalog/libfreetype.so.6"
fi
if [[ ${KWFEX_BUILD_FT_STREAM:-0} == 1 ]]; then
  echo "M2_FT_DSO_STREAM=PASS out=$out stream=stream/libfreetype.so.6"
fi
if [[ ${KWFEX_BUILD_FT_WINDOW:-0} == 1 && ${KWFEX_BUILD_FT_STREAM:-0} == 1 ]]; then
  echo "M2_FT_DSO_STREAM_WINDOW=PASS out=$out stream-window=stream-window/libfreetype.so.6"
  if [[ ${KWFEX_BUILD_FT_COMBINED:-0} == 1 ]]; then
    echo "M2_FT_DSO_STREAM_COMBINED=PASS out=$out stream-combined=stream-combined/libfreetype.so.6"
    echo "M2_FT_DSO_STREAM_SPARSE=PASS out=$out stream-sparse=stream-sparse/libfreetype.so.6"
  fi
fi

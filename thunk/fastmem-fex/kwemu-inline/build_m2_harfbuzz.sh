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
for file in "$ft/include/ft2build.h" "$dso/stock/libfreetype.so.6" \
            "$here/m2_freetype_hb_client.c" "$here/m2_freetype_file_init.c"; do
  [[ -f $file ]] || { echo "missing input: $file" >&2; exit 2; }
done
for compiler in gcc g++; do
  case "$("$compiler" -dumpmachine)" in
    x86_64*-linux*) ;;
    *) echo "x86-64 Linux $compiler required" >&2; exit 2 ;;
  esac
done
[[ ! -e $out/hb-client ]] || { echo "output already exists: $out/hb-client" >&2; exit 2; }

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
[[ -f $src/harfbuzz.cc && -f $src/hb.h ]] || { echo "unexpected HarfBuzz archive layout" >&2; exit 1; }

# Compile the unmodified upstream amalgamation. No generated config or
# HAVE_FREETYPE: the client supplies tables via hb_face_create_for_tables.
g++ -O2 -std=c++11 -fno-exceptions -fno-rtti -UHAVE_CONFIG_H -UHAVE_FREETYPE \
  -I "$src" -c "$src/harfbuzz.cc" -o "$work/harfbuzz.o"
undefined=$(nm --undefined-only "$work/harfbuzz.o")
[[ ! $undefined =~ [[:space:]]FT_ ]] || { echo "unexpected HarfBuzz FreeType backend" >&2; exit 1; }
ar rcs "$work/libharfbuzz.a" "$work/harfbuzz.o"
gcc -O2 -Wall -Wextra -Werror -fno-pie -I "$ft/include" -I "$src" -Dmain=file_client_main \
  -c "$here/m2_freetype_hb_client.c" -o "$work/client.o"
gcc -O2 -Wall -Wextra -Werror -fno-pie \
  -c "$here/m2_freetype_file_init.c" -o "$work/init.o"
g++ -no-pie -static-libstdc++ -static-libgcc "$work/init.o" "$work/client.o" "$work/libharfbuzz.a" \
  -L "$dso/stock" -l:libfreetype.so.6 -lm -Wl,-z,defs,-rpath,/lib -o "$work/hb-client"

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
soname=$(readelf -d "$dso/stock/libfreetype.so.6" | awk -F'[][]' '/\(SONAME\)/ {print $2}')
[[ $soname == libfreetype.so.6 ]] || { echo "unexpected FreeType SONAME: $soname" >&2; exit 1; }
check_elf "$work/hb-client" 'EXEC ('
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
install -m 0755 "$work/hb-client" "$out/hb-client"
echo "M2_HARFBUZZ_BUILD=PASS version=$version sha256=$sha client=$out/hb-client"

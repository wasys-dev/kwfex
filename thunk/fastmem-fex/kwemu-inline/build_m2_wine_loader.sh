#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Reproduce the pinned Wine FreeType symbol requirements, not Wine's loader.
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
            "$here/m2_wine_loader_client.c" "$here/m2_freetype_file_init.c"; do
  [[ -f $file ]] || { echo "missing input: $file" >&2; exit 2; }
done
[[ ! -e $out/wine-loader-client ]] || { echo "loader output already exists" >&2; exit 2; }
case "$(gcc -dumpmachine)" in
  x86_64*-linux*) ;;
  *) echo "x86-64 Linux gcc required" >&2; exit 2 ;;
esac
sha=093b31a847caf43a0dad8eaaa81b6a0354b7d023482c7cf2fa8d70f53027991c
printf '%s  %s\n' "$sha" "$out/wine-freetype-source.c" | sha256sum --check --status || {
  echo "Wine freetype.c checksum mismatch" >&2; exit 1;
}
work=$(mktemp -d "${TMPDIR:-/tmp}/m2-wine-loader.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

# Keep the FT_ branch only. The same block also contains an optional
# FT_MulFix under #ifndef FT_MULFIX_INLINED; require it explicitly as well.
python3 - "$out/wine-freetype-source.c" "$work/wine-freetype-symbols.inc" <<'PY'
import pathlib
import re
import sys

src = pathlib.Path(sys.argv[1]).read_bytes()
anchor = b"#define LOAD_FUNCPTR(f) if((p##f = dlsym(ft_handle, #f))"
if src.count(anchor) != 1:
    raise SystemExit("unexpected Wine FreeType loader")
start = src.index(b"\n", src.index(anchor)) + 1
end = src.index(b"#undef LOAD_FUNCPTR", start)
block = src[start:end]
symbols = re.findall(rb"^\s*LOAD_FUNCPTR\((FT_[A-Za-z0-9_]+)\)\s*$", block, re.M)
if (len(symbols) < 20 or len(symbols) != len(set(symbols)) or
        block.count(b"LOAD_FUNCPTR(") != len(symbols) or
        b"FT_Init_FreeType" not in symbols or b"FT_Get_WinFNT_Header" not in symbols):
    raise SystemExit("unexpected Wine FreeType symbol list")
pathlib.Path(sys.argv[2]).write_bytes(
    b"/* Generated from the pinned Wine FreeType loader. */\n" +
    b"".join(b"M2_WINE_SYMBOL(" + name + b")\n" for name in symbols))
PY

gcc -O2 -std=gnu11 -Wall -Wextra -Werror -fno-pie -I "$ft/include" -I "$work" \
  -Dmain=file_client_main -c "$here/m2_wine_loader_client.c" -o "$work/client.o"
gcc -O2 -Wall -Wextra -Werror -fno-pie \
  -c "$here/m2_freetype_file_init.c" -o "$work/init.o"
gcc -no-pie "$work/init.o" "$work/client.o" -ldl -Wl,-z,defs -o "$work/wine-loader-client"
header=$(readelf -h "$work/wine-loader-client")
[[ $header == *'ELF64'* && $header == *'X86-64'* && $header == *'EXEC ('* ]] || {
  echo "unexpected loader client ELF type" >&2; exit 1;
}
dynamic=$(readelf -d "$work/wine-loader-client")
[[ $dynamic != *'libfreetype.so'* ]] || { echo "loader must use dlopen" >&2; exit 1; }
install -m 0755 "$work/wine-loader-client" "$out/wine-loader-client"
echo "M2_WINE_LOADER_BUILD=PASS client=$out/wine-loader-client"

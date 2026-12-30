#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir="${OUT:?}/thunk/up"
mkdir -p "$dir"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
src=$(realpath "${UNKERNEL:?}")
ref=$(cat "$here/../../upstream.lock")
test "$(git -C "$src" rev-parse HEAD)" = "$ref"
# Pin unmerged components without allowing them to change the build scripts.
abi=8de83efa6b219fdf983e4e5536b2c38dddea76e4
guest=ef8965300b7d19f3bb63965e16e09f6ed9132106
svc=20ddf732b051be0281f6e39b7e7d5ced1288692d
reader=875950b735a36e3a628d6561d4936860d9b7de45
zlib=51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf
extract() {
  local repo=$1 sha=$2 dest=$3 path=$4
  git init -q "$dest"
  git -C "$dest" fetch -q --no-tags --depth=1 "https://github.com/$repo.git" "$sha"
  git -C "$dest" checkout -q FETCH_HEAD -- "$path"
}
cd "$tmp"
extract wasys-dev/kwfex "$abi" a thunk/abi
extract wasys-dev/kwfex "$guest" g thunk/guest
extract wasys-dev/kwfex "$svc" s thunk/service
extract wasys-dev/kwfex "$reader" r thunk/guest-memory
extract madler/zlib "$zlib" z .
mkdir cpu
git -C "$src" archive "$ref" | tar -xf - -C cpu
(
  cd cpu
  python3 "$here/overlay.py"
  zig build kwfex-cpu -j"${JOBS:-3}" -Dkwemu-x86=true -Dkwemu-jit=true --prefix "$tmp/prefix"
)
cp prefix/lib/libkwemu.a "$dir/libkwfex.a"
cp "$src/include/kw_emu.h" "$dir/"
# Z_PREFIX avoids collisions with the kernel's own compression routines.
# Older Clang emits i32 call_indirect indices even in memory64 objects.
clang-22 --version
# Z_SOLO suppresses zconf.h integer-width detection. Explicitly provide
# Wasm's 32-bit unsigned type for the built-in word-at-a-time CRC path.
clang-22 --target=wasm64-unknown-unknown -ffreestanding -O2 -DZ_SOLO -DZ_PREFIX -DZ_U4=unsigned -fno-strict-aliasing \
  -DKWFEX_THUNK_HAVE_ZLIB -Iz -Is/thunk/service -Ir/thunk/guest-memory -c \
  "$here/service.c" "$here/zstream.c" r/thunk/guest-memory/kwfex_guest_memory_v1.c s/thunk/service/checksum_service{,_v1_borrow}.c z/{adler32,crc32,zutil,deflate,trees,inflate,inftrees,inffast}.c
zig ar rcs "$dir/libkwfex.a" ./*.o
zig cc -target x86_64-linux-musl -O2 -static -pthread -DZ_SOLO \
  -Ig/thunk/guest -Ia/thunk/abi -Iz "$here"/{probe,submit}.c \
  g/thunk/guest/kwfex_zlib_thunk.c a/thunk/abi/kwfex_thunk_abi_v1.c \
  z/{adler32,crc32,zutil}.c -o "$dir/init"
cd "$dir"
printf '%s\n' "unkernel=$ref" profile=up abi=9 thunks=true crc_word_bytes=4 "zlib=$zlib" \
  "codec=$abi" "guest=$guest" "service=$svc" "reader=$reader" mode=borrow zstream=1 inflate_borrow=1 inflate_reset=1 inflate_auto32=1 >build.txt
sha256sum libkwfex.a kw_emu.h build.txt init >SHA256SUMS
cat build.txt SHA256SUMS

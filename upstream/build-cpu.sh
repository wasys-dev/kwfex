#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
ref=$(cat "$root/upstream.lock")
src=$(realpath "${UNKERNEL:?set UNKERNEL to a clean checkout}")
out=$(realpath -m "${OUT:?set OUT to a separate output directory}")
profile=${1:?expected up or smp}
case "$profile" in
  up) atomics=false ;;
  smp) atomics=true ;;
  *) echo "unknown profile: $profile" >&2; exit 2 ;;
esac
cd "$src"
test "$(git rev-parse HEAD)" = "$ref"
test -z "$(git status --porcelain --untracked-files=normal -- src include build.zig build.zig.zon)"
echo 'ccd5419e8472ebf96875fa267533e49e7a1fdd2ec3b704dbe0de39315a55cd0a  include/kw_emu.h' | sha256sum -c -
grep -Fx '#define KW_ABI_VERSION 9' include/kw_emu.h
test "$(zig version)" = 0.16.0

# Keep the original Zig build graph. A separate prefix prevents the kernel's
# implicit zig-out lookup from hiding a broken external library selection.
dest="$out/$profile"
mkdir -p "$dest"
prefix=$(mktemp -d)
trap 'rm -rf -- "$prefix"' EXIT
zig build -j"${JOBS:-3}" -Dkwemu-x86=true -Dkwemu-jit=true \
  -Dkwemu-atomics="$atomics" --prefix "$prefix"
install -m644 "$prefix/lib/libkwemu.a" "$dest/libkwfex.a"
install -m644 include/kw_emu.h "$dest/"
cd "$dest"
printf 'unkernel=%s\nprofile=%s\nzig=0.16.0\nabi=9\nx86=true\njit=true\natomics=%s\nthunks=false\n' \
  "$ref" "$profile" "$atomics" > build.txt
sha256sum libkwfex.a kw_emu.h build.txt > SHA256SUMS
cat build.txt SHA256SUMS

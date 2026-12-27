#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
: "${STATE_ROOT:?set STATE_ROOT to the shared release root}"
: "${UNKERNEL:?set UNKERNEL to the pinned unkernel worktree}"
: "${LINUX_SRC:?set LINUX_SRC to the pinned patched Linux worktree}"
WAFEX_CPU=${WAFEX_CPU:-$STATE_ROOT/runtime/wafex-v1.9.1-external}
WAFEX_MODE0_CACHE=${WAFEX_MODE0_CACHE:-0}
MEM32_TABLE32=${MEM32_TABLE32:-0}
BUILD_KERNEL=${BUILD_KERNEL:-1}
[[ $WAFEX_MODE0_CACHE == 0 || $WAFEX_MODE0_CACHE == 1 ]] || {
  echo "WAFEX_MODE0_CACHE must be 0 or 1" >&2; exit 2;
}
[[ $BUILD_KERNEL == 0 || $BUILD_KERNEL == 1 ]] || {
  echo "BUILD_KERNEL must be 0 or 1" >&2; exit 2;
}
[[ $MEM32_TABLE32 == 0 || $MEM32_TABLE32 == 1 ]] || {
  echo "MEM32_TABLE32 must be 0 or 1" >&2; exit 2;
}
export WAFEX_CPU WAFEX_MODE0_CACHE MEM32_TABLE32
KERNEL_INPUTS=${KERNEL_INPUTS:-$STATE_ROOT/pilot/inputs}
musl_gcc=${MUSL_GCC:-"$(dirname "$KERNEL_INPUTS")/wasm/musl-toolchain/musl-gcc"}

[[ ! -e "$STATE_ROOT/control/STOP" ]] || { echo "STOP is present; refusing verification" >&2; exit 1; }
out=${OUT:-/tmp/kwfex-track-b}
KERNEL_WASM=${KERNEL_WASM:-$out/kernel.wasm}
slot_host=${SLOT_HOST:-$repo/backends/wafex/wasm/slot_host.mjs}
mkdir -p "$out/guest"
export STATE_ROOT UNKERNEL LINUX_SRC WAFEX_CPU OUT="$out" SLOT_HOST="$slot_host" KERNEL_WASM

if [[ $BUILD_KERNEL == 1 ]]; then
  # The shared resource wrapper holds exclusive admission for the kernel link.
  "$STATE_ROOT/scripts/build.sh" kernel "$repo/backends/wafex/build-track-b-kernel.sh"
fi

guest="$out/guest"
zig=${ZIG:-$STATE_ROOT/toolchain/zig/zig}
[[ -x "$zig" ]] || { echo "missing shared Zig toolchain: $zig" >&2; exit 2; }
"$musl_gcc" -x assembler -nostdlib -static -fno-pie -no-pie \
  -Wl,-e,_start -Wl,--build-id=none "$here/track-b-minimal.S" -o "$guest/minimal"
"$musl_gcc" -static -O2 -march=x86-64 -mtune=generic \
  -fno-pie -no-pie -fcf-protection=none -fno-stack-protector \
  "$here/track-b-musl.c" -o "$guest/musl-native-probe"
"$musl_gcc" -static -O2 -march=x86-64 -mtune=generic \
  -fno-pie -no-pie -fcf-protection=none -fno-stack-protector \
  -DKWFEX_EXPECT_TSC_AUX=0 "$here/track-b-musl.c" -o "$guest/musl-probe"
"$musl_gcc" -static -O2 -march=x86-64 -mtune=generic \
  -fno-pie -no-pie -fcf-protection=none -fno-stack-protector \
  "$here/track-b-init.c" -o "$guest/init"
ZIG_LOCAL_CACHE_DIR="$out/zig-local-cache-a64" ZIG_GLOBAL_CACHE_DIR="$out/zig-global-cache-a64" \
  "$zig" cc -target aarch64-linux-musl -static -O2 -fno-pie -no-pie \
  "$here/track-b-a64-smoke.c" -o "$guest/a64-smoke"

file "$guest/minimal" "$guest/musl-native-probe" "$guest/musl-probe" "$guest/init" "$guest/a64-smoke"
readelf -h "$guest/minimal" | grep -E 'Class:|Machine:'
readelf -h "$guest/musl-probe" | grep -E 'Class:|Machine:'
readelf -h "$guest/a64-smoke" | grep -E 'Class:|Machine:'
readelf -l "$guest/musl-probe" | grep -q 'INTERP' && {
  echo "musl verification guest unexpectedly has a dynamic interpreter" >&2; exit 1;
}
objdump -d "$guest/musl-probe" | grep -Eq 'call[q]?[[:space:]]+\*' || {
  echo "musl guest lacks the requested indirect call" >&2; exit 1;
}

"$guest/minimal" > "$guest/native-expected.txt"
"$guest/musl-native-probe" >> "$guest/native-expected.txt"
mkdir -p "$out/initrd-$$"
install -m 0755 "$guest/init" "$out/initrd-$$/init"
install -m 0755 "$guest/minimal" "$out/initrd-$$/minimal"
install -m 0755 "$guest/musl-probe" "$out/initrd-$$/musl-probe"
install -m 0755 "$guest/a64-smoke" "$out/initrd-$$/a64-smoke"
(cd "$out/initrd-$$" && find . -type f -print0 | LC_ALL=C sort -z \
  | cpio --quiet --null --reproducible --owner=0:0 -o -H newc > "$out/track-b-initramfs.cpio")

export EXPECTED_OUT="$guest/native-expected.txt"
node "$here/verify-track-b-elf.mjs"

echo "== Track B SHA-256 evidence =="
bundle_dir=$(dirname "$KERNEL_WASM")
sha256sum "$bundle_dir/kernel.wasm" "$bundle_dir/kernel32.wasm" \
  "$bundle_dir/libkwemu_hybrid.a" "$bundle_dir/track-b.link.map" \
  "$bundle_dir/hybrid-archive-provenance.json" "$bundle_dir/stack-audit.txt" \
  "$bundle_dir/build-evidence.txt" "$bundle_dir/manifest.json" \
  "$out/track-b-initramfs.cpio" \
  "$guest/minimal" "$guest/musl-probe" "$guest/init" "$guest/a64-smoke" \
  "$guest/musl-native-probe" \
  "$out/track-b-serial.log"
echo "Mode 0: $WAFEX_MODE0_CACHE; real WafexExtCacheInvalidatePhysRange via codecache.o"
echo "MEM32_TABLE32: $MEM32_TABLE32; kernel: $KERNEL_WASM"
echo "ZERO kw_x64_stub.o; ZERO __wrap_kw_x64_run; ZERO /src/x64/; ABI 10 kw_x64_run supplied by abi10_cpu_backend.o"

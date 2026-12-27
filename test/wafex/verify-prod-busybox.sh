#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
state=${STATE_ROOT:-$(cd "$root/../../.." && pwd)}
: "${UNKERNEL:?unkernel checkout}"
export KERNEL_INPUTS=${KERNEL_INPUTS:-$state/pilot/inputs}
export WAFEX_CPU=${WAFEX_CPU:-$state/runtime/wafex-v1.7-external}
export WAFEX_COMPILER_PROFILE=general
export BUSYBOX=${BUSYBOX:-/usr/bin/busybox}
OUT=${OUT:-${TMPDIR:-/tmp}/kwfex-prod-busybox}
shared_build=${KWFEX_SHARED_BUILD:-$state/scripts/build.sh}
toolchain=${KWFEX_TOOLCHAIN:-$state/toolchain/lld22/bin}
CLANG=${CLANG:-$toolchain/clang}
WASM_LD=${WASM_LD:-$toolchain/wasm-ld}
LLVM_NM=${LLVM_NM:-$toolchain/llvm-nm}
CC=${CC:-cc}
archive=${KWFEX_KERNEL_SOURCE_ARCHIVE:-"$(dirname "$KERNEL_INPUTS")/wasm/exception-linux.tar.zst"}
musl_gcc=${MUSL_GCC:-"$(dirname "$KERNEL_INPUTS")/wasm/musl-toolchain/musl-gcc"}

[[ "$OUT" == /tmp/* ]] || { echo "OUT must be under /tmp" >&2; exit 1; }
[[ -x "$BUSYBOX" && -x "$musl_gcc" && -f "$WAFEX_CPU/external-helpers-link-inputs.json" ]]
if readelf -l "$BUSYBOX" | grep -Eq '^[[:space:]]+(INTERP|DYNAMIC)[[:space:]]'; then
  echo "BusyBox must be static: $BUSYBOX" >&2
  exit 1
fi
mkdir -p "$OUT"
rm -rf "$OUT/fs-sort" "$OUT/fs-sha256sum" "$OUT/backend"
mkdir -p "$OUT/payload"
printf 'pear\napple\nmango\nbanana\ncherry\napple\n' > "$OUT/payload/input.txt"
for applet in sort sha256sum; do
  LC_ALL=C bash -c 'exec -a busybox "$@"' sh "$BUSYBOX" "$applet" \
    "$OUT/payload/input.txt" > "$OUT/native-$applet.raw"
  sed "s|$OUT/payload/input.txt|/data/input.txt|g" "$OUT/native-$applet.raw" \
    > "$OUT/native-$applet.stdout"
done

for applet in sort sha256sum; do
  fs="$OUT/fs-$applet"
  mkdir -p "$fs/data"
  cp "$BUSYBOX" "$fs/app"
  cp "$OUT/payload/input.txt" "$fs/data/input.txt"
  if [[ $applet == sort ]]; then
    "$CC" -c -DBUSYBOX_SORT "$here/prod-busybox-init.S" -o "$OUT/init-$applet.o"
  else
    "$CC" -c -DBUSYBOX_SHA256SUM "$here/prod-busybox-init.S" -o "$OUT/init-$applet.o"
  fi
  "$CC" -nostdlib -static -Wl,--build-id=none,-Ttext=0x401000,-e,_start \
    "$OUT/init-$applet.o" -o "$fs/init"
  chmod 700 "$fs/init" "$fs/app"
  touch -d @1700000000 "$fs/init" "$fs/app" "$fs/data" "$fs/data/input.txt"
  (cd "$fs" && printf 'init\napp\ndata\ndata/input.txt\n' | \
    cpio --quiet --reproducible --owner=0:0 -o -H newc > "$OUT/initrd-$applet.cpio")
done

kernel_objects=${KWFEX_KERNEL_OBJECTS_DIR:-}
if [[ -z "$kernel_objects" ]]; then
  kernel_source="$OUT/kernel-source"
  kernel_build="$OUT/kernel-build"
  mkdir -p "$kernel_source" "$kernel_build"
  tar --zstd -xf "$archive" -C "$kernel_source" --strip-components=1
  if ! grep -q KW_X86_EV_GENERAL_PROTECTION "$kernel_source/arch/wasm/kernel/traps_x86.c"; then
    patch -d "$kernel_source" -p1 < "$here/linux-x86-gp.patch"
  fi
  patch -d "$kernel_source" -p1 < "$root/backends/wafex/patches/linux-x86-sigcontext-gp-negotiation.patch"
  make_kernel() {
    make -C "$kernel_source" O="$kernel_build" -j1 ARCH=wasm \
      LLVM="$UNKERNEL/kernel/tools/fake-llvm/" REAL_LLVM="$toolchain/" \
      CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc KW_USER_ARCH=x86_64 "$@"
  }
  make_kernel kw_x86_64_defconfig
  grep -qx CONFIG_WASM_USER_X86_64=y "$kernel_build/.config"
  make_kernel arch/wasm/kernel/cpu_x86.o arch/wasm/kernel/traps_x86.o \
    arch/wasm/kernel/signal_x86.o arch/wasm/kernel/kwemu_stub.o
  kernel_objects="$kernel_build/arch/wasm/kernel"
fi

export CLANG WASM_LD LLVM_NM
export WAFEX_MODE0_CACHE=${WAFEX_MODE0_CACHE:-0}
export KWFEX_BACKEND_TEST=1
export KWFEX_ALLOW_BASELINE_STUBS=1
export KWFEX_PATCHED_KERNEL_OBJECTS="$kernel_objects"
export KWFEX_SLOT_POOL=${KWFEX_SLOT_POOL:-16384}
OUT="$OUT/backend" "$shared_build" kernel "$root/backends/wafex/build-cpu-backend.sh"

OUT="$OUT" WAFEX_BACKEND_OUT="$OUT/backend" UNKERNEL="$UNKERNEL" \
  WAFEX_CPU="$WAFEX_CPU" BUSYBOX="$BUSYBOX" \
  timeout 240 node "$here/prod-busybox.mjs"

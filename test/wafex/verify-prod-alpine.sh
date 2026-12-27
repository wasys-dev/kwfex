#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
state=${STATE_ROOT:-$(cd "$root/../../.." && pwd)}
: "${UNKERNEL:?unkernel checkout}"
KERNEL_INPUTS=${KERNEL_INPUTS:-$state/pilot/inputs}
WAFEX_CPU=${WAFEX_CPU:-$state/runtime/wafex-v1.7-external}
RC_DIR=${RC_DIR:-$state/runtime/rc-alpine-x86_64}
OUT=${OUT:-${TMPDIR:-/tmp}/kwfex-prod-alpine}
toolchain=${KWFEX_TOOLCHAIN:-$state/toolchain/lld22/bin}
shared_build=${KWFEX_SHARED_BUILD:-$state/scripts/build.sh}
archive=${KWFEX_KERNEL_SOURCE_ARCHIVE:-"$(dirname "$KERNEL_INPUTS")/wasm/exception-linux.tar.zst"}
kernel_objects=${KWFEX_KERNEL_OBJECTS_DIR:-}

[[ "$OUT" == /tmp/* ]] || { echo "OUT must be under /tmp" >&2; exit 1; }
[[ -f "$WAFEX_CPU/BUILD_OK" && -f "$WAFEX_CPU/codecache.o" && -f "$WAFEX_CPU/dispatch.o" ]]
[[ -f "$RC_DIR/alpine-x86_64.ext4" && -f "$RC_DIR/initramfs-alpine-rc.cpio" ]]
[[ $(node --version) == v25.9.0 ]] || { echo "Node v25.9.0 required" >&2; exit 1; }
mkdir -p "$OUT"

if [[ -z "$kernel_objects" ]]; then
  kernel_source="$OUT/kernel-source"
  kernel_build="$OUT/kernel-build"
  [[ ! -e "$kernel_source" && ! -e "$kernel_build" ]] || {
    echo "OUT already contains a kernel source/build; choose a fresh scratch directory" >&2
    exit 1
  }
  mkdir -p "$kernel_source" "$kernel_build"
  tar --zstd -xf "$archive" -C "$kernel_source" --strip-components=1
  if ! grep -q KW_X86_EV_GENERAL_PROTECTION "$kernel_source/arch/wasm/kernel/traps_x86.c"; then
    patch -d "$kernel_source" -p1 < "$here/linux-x86-gp.patch"
  fi
  patch -d "$kernel_source" -p1 < "$root/backends/wafex/patches/linux-x86-sigcontext-gp-negotiation.patch"
  make_kernel() {
    make -C "$kernel_source" O="$kernel_build" -j1 ARCH=wasm \
      LLVM="$UNKERNEL/kernel/tools/fake-llvm/" REAL_LLVM="${REAL_LLVM:-$toolchain}/" \
      CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc KW_USER_ARCH=x86_64 "$@"
  }
  make_kernel kw_x86_64_defconfig
  grep -qx CONFIG_WASM_USER_X86_64=y "$kernel_build/.config"
  make_kernel arch/wasm/kernel/cpu_x86.o arch/wasm/kernel/traps_x86.o \
    arch/wasm/kernel/signal_x86.o arch/wasm/kernel/kwemu_stub.o
  kernel_objects="$kernel_build/arch/wasm/kernel"
fi

export KERNEL_INPUTS WAFEX_CPU WAFEX_COMPILER_PROFILE=general
export CLANG=${CLANG:-$toolchain/clang}
export WASM_LD=${WASM_LD:-$toolchain/wasm-ld}
export LLVM_NM=${LLVM_NM:-$toolchain/llvm-nm}
export WAFEX_MODE0_CACHE=${WAFEX_MODE0_CACHE:-0}
export KWFEX_BACKEND_TEST=1
export KWFEX_ALLOW_BASELINE_STUBS=1
export KWFEX_PATCHED_KERNEL_OBJECTS="$kernel_objects"
export KWFEX_SLOT_POOL=${KWFEX_SLOT_POOL:-16384}
export SLOT_HOST="$root/backends/wafex/wasm/slot_host.mjs"

OUT="$OUT/backend" "$shared_build" kernel "$root/backends/wafex/build-cpu-backend.sh"
OUT="$OUT/backend" RC_DIR="$RC_DIR" UNKERNEL="$UNKERNEL" WAFEX_CPU="$WAFEX_CPU" \
  SLOT_HOST="$SLOT_HOST" MODE=selftest timeout 300 node "$here/prod-alpine.mjs"

sha256sum "$OUT/backend/kernel.wasm" "$RC_DIR/alpine-x86_64.ext4" \
  "$RC_DIR/initramfs-alpine-rc.cpio" "$WAFEX_CPU/compiler.wasm"

#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
state=${STATE_ROOT:-$(cd "$root/../../.." && pwd)}
WAFEX_CPU=${WAFEX_CPU:-$state/runtime/wafex-v1.7-external}
: "${UNKERNEL:?unkernel checkout}" "${KERNEL_INPUTS:?directory with pilot kernel link inputs}" \
  "${WAFEX_CPU:?}" "${OUT:?scratch output directory}"
export KERNEL_INPUTS WAFEX_CPU

toolchain=${KWFEX_TOOLCHAIN:-$state/toolchain/lld22/bin}
archive=${KWFEX_KERNEL_SOURCE_ARCHIVE:-"$(dirname "$KERNEL_INPUTS")/wasm/exception-linux.tar.zst"}
musl_gcc=${MUSL_GCC:-"$(dirname "$KERNEL_INPUTS")/wasm/musl-toolchain/musl-gcc"}
shared_build=${KWFEX_SHARED_BUILD:-$state/scripts/build.sh}
if [[ -z ${WAFEX_COMPILER_PROFILE:-} ]]; then
  if [[ -f "$WAFEX_CPU/external-helpers-link-inputs.json" ]]; then
    WAFEX_COMPILER_PROFILE=general
  else
    WAFEX_COMPILER_PROFILE=strict
  fi
fi
export WAFEX_COMPILER_PROFILE
kernel_source="$OUT/kernel-source"
kernel_build="$OUT/kernel-build"
kernel_objects=${KWFEX_KERNEL_OBJECTS_DIR:-}

[[ "$OUT" == /tmp/* ]] || { echo "OUT must be under /tmp" >&2; exit 1; }
[[ -x "$musl_gcc" && -f "$archive" ]]
mkdir -p "$OUT" "$OUT/fs"
if [[ -z "$kernel_objects" ]]; then
  [[ ! -e "$kernel_source" && ! -e "$kernel_build" ]] || {
    echo "OUT already contains a kernel source or build; choose a fresh scratch directory" >&2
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
      LLVM="$UNKERNEL/kernel/tools/fake-llvm/" \
      REAL_LLVM="${REAL_LLVM:-$toolchain}/" \
      CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc KW_USER_ARCH=x86_64 "$@"
  }
  make_kernel kw_x86_64_defconfig
  grep -qx CONFIG_WASM_USER_X86_64=y "$kernel_build/.config"
  make_kernel arch/wasm/kernel/cpu_x86.o arch/wasm/kernel/traps_x86.o \
    arch/wasm/kernel/signal_x86.o arch/wasm/kernel/kwemu_stub.o
  kernel_objects="$kernel_build/arch/wasm/kernel"
fi

"$musl_gcc" -static -O1 -fno-pie -no-pie -fno-builtin -fno-stack-protector \
	-Wl,--build-id=none -Wall -Wextra -Werror \
	"$here/sigrecover.c" -o "$OUT/fs/app"
cc -c -DITERATIONS=31 -DWRONG_SUM=0 -DEXEC_ELF \
  "$here/dispatch.S" -o "$OUT/init.o"
cc -nostdlib -static -Wl,--build-id=none,-Ttext=0x401000 \
  "$OUT/init.o" -o "$OUT/fs/init"
chmod 700 "$OUT/fs/init" "$OUT/fs/app"
touch -d @1700000000 "$OUT/fs/init" "$OUT/fs/app"
(cd "$OUT/fs" && printf 'init\napp\n' | cpio --quiet --reproducible --owner=0:0 -o -H newc > "$OUT/init.cpio")

export CLANG="${CLANG:-$toolchain/clang}"
export WASM_LD="${WASM_LD:-$toolchain/wasm-ld}"
export LLVM_NM="${LLVM_NM:-$toolchain/llvm-nm}"
export WAFEX_MODE0_CACHE=${WAFEX_MODE0_CACHE:-0}
export KWFEX_BACKEND_TEST=1
export KWFEX_ALLOW_BASELINE_STUBS=1
export KWFEX_PATCHED_KERNEL_OBJECTS="$kernel_objects"
export KWFEX_SLOT_POOL=${KWFEX_SLOT_POOL:-16384}
cc=${CC:-cc}
"$cc" -std=c11 -O2 -Wall -Wextra -Werror \
  -I"$root/backends/wafex/wasm" \
  "$root/backends/wafex/wasm/mm_invalidation_test.c" \
  "$root/backends/wafex/wasm/mm_invalidation.c" \
  -o "$OUT/mm_invalidation_test"
"$OUT/mm_invalidation_test"
"$shared_build" kernel "$root/backends/wafex/build-cpu-backend.sh"
timeout 120 node "$here/sigrecover.mjs"

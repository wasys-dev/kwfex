#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
ref=$(cat "$(dirname "$0")/../upstream.lock")
profile=${1:?expected up or smp}
out=$(realpath "${OUT:?}/$profile")
cd "${UNKERNEL:?}"
test "$(git rev-parse HEAD)" = "$ref"
(cd "$out" && sha256sum -c SHA256SUMS)
cmp "$out/kw_emu.h" include/kw_emu.h
grep -Fx "unkernel=$ref" "$out/build.txt"
grep -Fx "profile=$profile" "$out/build.txt"
grep -Fx 'abi=10' "$out/build.txt"
unset KWEMU KWEMU_SMP KOUT KOUT_SMP KW_BUILD KSRC
case "$profile" in
  up)
    target=kernel
    export KWEMU="$out/libkwfex.a"
    dir=vendor/build/kernel ;;
  smp)
    target=smp
    export KWEMU_SMP="$out/libkwfex.a"
    dir=vendor/build/kernel-smp ;;
  *) exit 2 ;;
esac
# Let the pinned tree own the kernel, its patch series and memory32 lowering.
test -x vendor/toolchain/bin/wasm-ld
test "$(cat vendor/toolchain/bin/.llvm-patches)" = "$(cat kernel/patches/llvm/*.patch | sha256sum | cut -d' ' -f1)"
bash kernel/build.sh "$target"
grep -Fx 'CONFIG_WASM_X86=y' "$dir/.config"
if [[ "$profile" == smp ]]; then grep -Fx 'CONFIG_SMP=y' "$dir/.config"; fi
cp "$dir/vmlinux" "$out/kernel64.wasm"
cp "$dir/vmlinux32.wasm" "$out/kernel32.wasm"
{
  echo "linux_tree=$(git -C vendor/src/linux-wasm-kernel rev-parse 'HEAD^{tree}')"
  cd "$out"
  sha256sum libkwfex.a kernel64.wasm kernel32.wasm
} | tee "$out/kernel.txt"

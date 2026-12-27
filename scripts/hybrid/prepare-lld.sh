#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
: "${TOOLCHAIN:?}" "${UNKERNEL:?}"
llvm=ca7933e47d3a3451d81e72ac174dcb5aa28b59d1
bin="$TOOLCHAIN/lld22/bin"
mkdir -p "$bin"
for name in clang llvm-ar llvm-nm llvm-objcopy llvm-objdump llvm-ranlib llvm-readelf llvm-strip llvm-readobj; do
  test -x "/usr/lib/llvm-22/bin/$name"
  ln -sfn "/usr/lib/llvm-22/bin/$name" "$bin/$name"
done
patches=("$UNKERNEL"/kernel/patches/llvm/*.patch)
stamp=$(cat "${patches[@]}" | sha256sum | cut -d' ' -f1)
if [[ ! -x "$bin/lld" || $(cat "$bin/.llvm-patches" 2>/dev/null || true) != "$stamp" ]]; then
  # Only build the standalone linker. LLVM headers, libraries and TableGen
  # come from the matching system development package.
  dir=$(mktemp -d)
  git init -q "$dir/src"
  git -C "$dir/src" remote add origin https://github.com/llvm/llvm-project.git
  git -C "$dir/src" sparse-checkout set lld cmake llvm/cmake llvm/utils/llvm-lit
  git -C "$dir/src" fetch -q --no-tags --filter=blob:none --depth=1 origin "$llvm"
  git -C "$dir/src" checkout -q --detach "$llvm"
  for patch in "${patches[@]}"; do git -C "$dir/src" apply "$patch"; done
  cmake -G Ninja -S "$dir/src/lld" -B "$dir/build" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER=clang-22 -DCMAKE_CXX_COMPILER=clang++-22 \
    -DLLVM_DIR=/usr/lib/llvm-22/lib/cmake/llvm -DLLVM_LINK_LLVM_DYLIB=ON \
    -DLLVM_INCLUDE_TESTS=OFF -DLLD_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_DOCS=OFF
  cmake --build "$dir/build" --target lld --parallel "${JOBS:-3}"
  install -m755 "$dir/build/bin/lld" "$bin/lld"
  echo "$stamp" >"$bin/.llvm-patches"
fi
ln -sfn lld "$bin/wasm-ld"
"$bin/wasm-ld" --version

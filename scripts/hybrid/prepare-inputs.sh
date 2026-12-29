#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
: "${WAFEX_CPU:?}" "${TOOLCHAIN:?}" "${UNKERNEL:?}"
test "$(git -C "$UNKERNEL" rev-parse HEAD)" = 81da182fb05da2259df2f1fc886f75b24cbddd40
# The freestanding runtime must use table64 indirect-call selectors.
test "${KWFEX_CIR_TRIAL:-0}" = 1
# H3 W527: wasys-dev/wafex#157 (Pre-RA cold IR export), run 52460520278; both
# archives from the same tested merge. compiler.wasm below is the separate
# Pre-RA-only cir-prera-compiler.wasm (no ColdIR2BExport.cpp linked).
rev=92939a4fd85413c5df2ca9514cd00fb2bca7e99b
hash=48b724e7460c8e2932da6b0b9b4a52341a0c648659e6b880bb48928814ad6619
archive="$TOOLCHAIN/snapshot.zip"
mkdir -p "$TOOLCHAIN"
gh api repos/wasys-dev/wafex/actions/artifacts/18120316899/zip >"$archive"
echo "$hash  $archive" | sha256sum -c -
gh api repos/wasys-dev/wafex/actions/artifacts/18120511158/zip >"$TOOLCHAIN/trial.zip"
echo "6dae477eb1cc5e0850bd8754a57dd70517a8f19ddf4ddef0fe1552f7f7c02118  $TOOLCHAIN/trial.zip" | sha256sum -c -
unset GH_TOKEN
mkdir "$WAFEX_CPU"
unzip -q "$archive" -d "$WAFEX_CPU"
(cd "$WAFEX_CPU" && sha256sum --quiet -c SHA256SUMS)
test "$(head -1 "$WAFEX_CPU/revisions.txt")" = "$rev"
echo "$rev" >"$WAFEX_CPU/WAFEX_INT_COMMIT"
unzip -q "$TOOLCHAIN/trial.zip" -d "$TOOLCHAIN/trial"
test "$(cat "$TOOLCHAIN/trial/cir-linux/revision.txt")" = "$rev"
cp -R "$TOOLCHAIN/trial/cir-linux" "$WAFEX_CPU/"
test "$(sha256sum "$TOOLCHAIN/trial/cir-prera-compiler.wasm" | cut -d" " -f1)" = 8e4b33af12a89105f391a2aa4fe94f5c7bcd97a5ab475cd427a144f4aa32eb56
cp "$TOOLCHAIN/trial/cir-prera-compiler.wasm" "$WAFEX_CPU/compiler.wasm"
cp "$WAFEX_CPU/cir-linux/"{dispatch,codecache_adapter}.o "$WAFEX_CPU/"
# These parameters are pinned by the referenced build's staging script and
# SnapshotDispatch.h. Keep the original artifact intact in snapshot.zip.
(
  cd "$WAFEX_CPU"
  jq -e --arg rev "$rev" '.wafex_int_commit == $rev and .profile == "general"
    and .fex_commit == "d53d985827bc07ebd995d61b30ab57377ffb419c"' MANIFEST.json
  grep -Eq '^#define WAFEX_RESOLVED_TAIL_CACHE_SIZE 1024u' SnapshotDispatch.h
  jq --arg compiler "$(sha256sum compiler.wasm | cut -d' ' -f1)" \
     --arg adapter "$(sha256sum codecache_adapter.o | cut -d' ' -f1)" \
     --arg dispatch "$(sha256sum dispatch.o | cut -d' ' -f1)" \
     --arg cold "$(sha256sum cir-linux/cold.o | cut -d' ' -f1)" \
     '. + {chain_cap:64, cache_cap:65536, cache_l1_cap:8192, tail_cache_size:1024,
           compiler_wasm_sha256:$compiler,codecache_adapter_o_sha256:$adapter,
           dispatch_o_sha256:$dispatch,cold_o_sha256:$cold}' \
    MANIFEST.json > expanded.json
  mv expanded.json MANIFEST.json
)
clang-22 --target=wasm64-unknown-unknown -O2 -ffreestanding -nostdlib \
  -fno-builtin -fno-jump-tables -Wall -Wextra -Werror \
  -c backends/wafex/wasm/helper_shims.c -o "$WAFEX_CPU/helper_shims.o"
llvm-nm-22 --defined-only "$WAFEX_CPU/helper_shims.o" > "$TOOLCHAIN/runtime-symbols.txt"
for name in sin cos tan exp2 log2 fmod __ashlti3 __udivti3; do
  grep -Eq " [TW] ${name}$" "$TOOLCHAIN/runtime-symbols.txt"
done
binaryen=binaryen-version_133-x86_64-linux
curl -fsSL --retry 3 "https://github.com/WebAssembly/binaryen/releases/download/version_133/$binaryen.tar.gz" \
  -o "$TOOLCHAIN/binaryen.tar.gz"
echo "2dc9c7813f5375db93d96ead4b78222fcc3e2677bbb832297af4797782a37489  $TOOLCHAIN/binaryen.tar.gz" | sha256sum -c -
tar -xzf "$TOOLCHAIN/binaryen.tar.gz" -C "$TOOLCHAIN"
ln -sfn binaryen-version_133 "$TOOLCHAIN/binaryen"
"$TOOLCHAIN/binaryen/bin/wasm-opt" --version

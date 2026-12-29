#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
: "${WAFEX_CPU:?}" "${TOOLCHAIN:?}" "${UNKERNEL:?}"
test "$(git -C "$UNKERNEL" rev-parse HEAD)" = 81da182fb05da2259df2f1fc886f75b24cbddd40
# The freestanding runtime must use table64 indirect-call selectors.
test "${KWFEX_CIR_TRIAL:-0}" = 1
[[ ${KWFEX_H3_VICTIM:-0} == 0 || ${KWFEX_H3_VICTIM:-0} == 1 ]] || { echo "invalid KWFEX_H3_VICTIM" >&2; exit 2; }
if [[ ${KWFEX_H3_VICTIM:-0} == 1 ]]; then
  source scripts/hybrid/fetch-h3-victim-inputs.sh
else
# Separate trial, both archives from the same tested merge of the compiler branch.
rev=5618572f9969eb0b16d4d88813d3348a7d99779a
hash=e2ea5787a5305909a79591759de07fe249e4331f38e96a17317fdcf45ee3d581
archive="$TOOLCHAIN/snapshot.zip"
mkdir -p "$TOOLCHAIN"
gh api repos/wasys-dev/wafex/actions/artifacts/18154596467/zip >"$archive"
echo "$hash  $archive" | sha256sum -c -
gh api repos/wasys-dev/wafex/actions/artifacts/18154706168/zip >"$TOOLCHAIN/trial.zip"
echo "18a07dae6da717d2ca2d00a3d067db16b5114ad71639e8a613f2cd5598a8d4b0  $TOOLCHAIN/trial.zip" | sha256sum -c -
unset GH_TOKEN
mkdir "$WAFEX_CPU"
unzip -q "$archive" -d "$WAFEX_CPU"
(cd "$WAFEX_CPU" && sha256sum --quiet -c SHA256SUMS)
test "$(head -1 "$WAFEX_CPU/revisions.txt")" = "$rev"
echo "$rev" >"$WAFEX_CPU/WAFEX_INT_COMMIT"
unzip -q "$TOOLCHAIN/trial.zip" -d "$TOOLCHAIN/trial"
test "$(cat "$TOOLCHAIN/trial/cir-linux/revision.txt")" = "$rev"
cp -R "$TOOLCHAIN/trial/cir-linux" "$WAFEX_CPU/"
cp "$TOOLCHAIN/trial/cir-compiler.wasm" "$WAFEX_CPU/compiler.wasm"
echo "9f8508047c6b0118a7cf9f305edb9be5ec3a4a48db29fedf990d52f6c502695e  $WAFEX_CPU/compiler.wasm" | sha256sum -c -
cp "$WAFEX_CPU/cir-linux/snapshot-compiler.mjs" "$WAFEX_CPU/snapshot-compiler.mjs"
cp "$WAFEX_CPU/cir-linux/"{dispatch,codecache_adapter}.o "$WAFEX_CPU/"
fi
# These parameters are pinned by the referenced build's staging script and
# SnapshotDispatch.h. Keep the original artifact intact in snapshot.zip.
(
  cd "$WAFEX_CPU"
  jq -e --arg rev "$rev" '.wafex_int_commit == $rev and .profile == "general"
    and .fex_commit == "444eae0cadcc6784154dbb12ea311bf42b0ae467"' MANIFEST.json
  grep -Eq '^#define WAFEX_RESOLVED_TAIL_CACHE_SIZE 1024u' SnapshotDispatch.h
  # Multi-batch drain capability is detected directly from the durable
  # WafexExtCacheSupportsMultiBatchDrainV1 marker in codecache.o.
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

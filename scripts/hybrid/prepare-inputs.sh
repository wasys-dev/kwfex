#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
: "${WAFEX_CPU:?}" "${TOOLCHAIN:?}" "${UNKERNEL:?}"
test "$(git -C "$UNKERNEL" rev-parse HEAD)" = 81da182fb05da2259df2f1fc886f75b24cbddd40
# The freestanding runtime must use table64 indirect-call selectors.
test "${KWFEX_CIR_TRIAL:-0}" = 1
# Separate trial, both archives from the same compiler revision.
rev=5d23da46575daa8d1350cb2557c15120eb035750
hash=9511d7d899f9f303b037b211e32d2d069f540d7d9fb20bfc88c000d4408546e1
archive="$TOOLCHAIN/snapshot.zip"
mkdir -p "$TOOLCHAIN"
gh api repos/wasys-dev/wafex/actions/artifacts/18189364344/zip >"$archive"
echo "$hash  $archive" | sha256sum -c -
gh api repos/wasys-dev/wafex/actions/artifacts/18189312787/zip >"$TOOLCHAIN/trial.zip"
echo "63834832b6571dedee532bc6772d7b054b8bdd9f84505c5ffe8215bbf6116b2e  $TOOLCHAIN/trial.zip" | sha256sum -c -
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
echo "0e081a44e6d630b5405e643c172d54c64a96c699dbceb064023ff53e9647df66  $WAFEX_CPU/compiler.wasm" | sha256sum -c -
cp "$WAFEX_CPU/cir-linux/snapshot-compiler.mjs" "$WAFEX_CPU/snapshot-compiler.mjs"
cp "$WAFEX_CPU/cir-linux/"{dispatch,codecache_adapter}.o "$WAFEX_CPU/"
# Pair the compiler with matching cache and dispatcher objects from an
# independently pinned CPU overlay. No compiler ABI changes.
cache_rev=3e3c58e4ed494de6e22ec8c358b3d4747fa409ef
test "$(git -C paired-cache rev-parse HEAD)" = "$cache_rev"
cache=paired-cache/Source/Interface/Core/Runtime
cmp "$cache/ExternalCodeCacheFreestanding.h" "$WAFEX_CPU/ExternalCodeCacheFreestanding.h"
clang-22 --target=wasm64-unknown-unknown -O2 -mbulk-memory -ffreestanding \
  -DWAFEX_EXTERNAL_FREESTANDING=1 -DWAFEX_EXT_CACHE_CAPACITY=65536 \
  -DWAFEX_EXT_CACHE_L1_CAPACITY=8192 -DWAFEX_EXT_CACHE_L1_WAYS=2 \
  -DWAFEX_EXT_CACHE_CHAIN_CAP=64 -Wall -Wextra -Werror -I"$WAFEX_CPU" \
  -c "$cache/ExternalCodeCacheFreestanding.c" -o "$WAFEX_CPU/codecache.o"
core=paired-cache/Source/Interface/Core
test "$(cat "$WAFEX_CPU/cir-linux/sidecar_cap.txt")" = 32768
clang-22 --target=wasm64-unknown-unknown -O2 -mbulk-memory -ffreestanding \
  -Wall -Wextra -Werror -DWAFEX_EXPERIMENTAL_CIR_SIDECAR=1 \
  -DWAFEX_CIR_SIDECAR_CAP=32768u -Ipaired-cache/Source \
  -I"$core/Runtime" -I"$core/Dispatcher" -c "$core/Dispatcher/SnapshotDispatch.c" \
  -o "$WAFEX_CPU/dispatch.o"
cp "$core/Dispatcher/WafexCirSidecar.h" "$WAFEX_CPU/cir-linux/Dispatcher/"
echo "PAIRED_CACHE_SOURCE $cache_rev"
sha256sum "$WAFEX_CPU/dispatch.o"
sha256sum "$WAFEX_CPU/codecache.o"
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
     --arg cache_rev "$cache_rev" --arg cache_sha "$(sha256sum codecache.o | cut -d' ' -f1)" \
     --arg cold "$(sha256sum cir-linux/cold.o | cut -d' ' -f1)" \
     '. + {chain_cap:64, cache_cap:65536, cache_l1_cap:8192, tail_cache_size:1024,
           cache_source:$cache_rev,codecache_o_sha256:$cache_sha,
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

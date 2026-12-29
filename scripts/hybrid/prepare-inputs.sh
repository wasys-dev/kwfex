#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
: "${WAFEX_CPU:?}" "${TOOLCHAIN:?}" "${UNKERNEL:?}"
test "$(git -C "$UNKERNEL" rev-parse HEAD)" = 81da182fb05da2259df2f1fc886f75b24cbddd40
# The freestanding runtime must use table64 indirect-call selectors.
test "${KWFEX_CIR_TRIAL:-0}" = 1
# H3 W532: wasys-dev/wafex#157 (Pre-RA cold IR + linked multiblock JIT fallback,
# CAP=2048), run 52492171171; both archives from the same tested merge.
# compiler.wasm below is the separate Pre-RA-only cir-prera-compiler.wasm
# (no ColdIR2BExport.cpp linked).
rev=81b2583188a2099703a278499ddf0f047097890d
hash=87c7f4395a9f2cbeb0a4153dee8400f79cf9300f7bccb6224544bc5e2bad14c6
archive="$TOOLCHAIN/snapshot.zip"
mkdir -p "$TOOLCHAIN"
gh api repos/wasys-dev/wafex/actions/artifacts/18133465570/zip >"$archive"
echo "$hash  $archive" | sha256sum -c -
gh api repos/wasys-dev/wafex/actions/artifacts/18131623689/zip >"$TOOLCHAIN/trial.zip"
echo "8af97e0f090cc71219718da3a780f079a028ed85d4b1e096aab278b11f737b54  $TOOLCHAIN/trial.zip" | sha256sum -c -
unset GH_TOKEN
mkdir "$WAFEX_CPU"
unzip -q "$archive" -d "$WAFEX_CPU"
(cd "$WAFEX_CPU" && sha256sum --quiet -c SHA256SUMS)
test "$(head -1 "$WAFEX_CPU/revisions.txt")" = "$rev"
echo "$rev" >"$WAFEX_CPU/WAFEX_INT_COMMIT"
unzip -q "$TOOLCHAIN/trial.zip" -d "$TOOLCHAIN/trial"
test "$(cat "$TOOLCHAIN/trial/cir-linux/revision.txt")" = "$rev"
cp -R "$TOOLCHAIN/trial/cir-linux" "$WAFEX_CPU/"
test "$(sha256sum "$TOOLCHAIN/trial/cir-prera-compiler.wasm" | cut -d" " -f1)" = 066e7231db141afa875331fc5205e6cba2c721d4898bd709f2a123c68bf5ce78
cp "$WAFEX_CPU/compiler.wasm" "$TOOLCHAIN/snap-compiler.wasm"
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

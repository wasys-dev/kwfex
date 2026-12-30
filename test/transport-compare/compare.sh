#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
width=${1:?}
echo 'b8018b5ed43d8f6448a1f558e2c39bd99d02a790389e743b52e97e20f174b266  results/python.cpio' | sha256sum -c -
grep -Fx 'crc_word_bytes=4' new/thunk/up/build.txt
cmp "old/up/kernel$width.wasm" "new/up/kernel$width.wasm"
# The standalone static smoke binaries include build-local metadata. Neither
# is booted here. Keep their hashes for diagnostics and verify the inputs
# actually used by boot.mjs (the single Python initrd and both kernel pairs).
sha256sum old/thunk/up/init new/thunk/up/init
if cmp -s "old/thunk/up/kernel$width.wasm" "new/thunk/up/kernel$width.wasm"; then
  echo "identical extension builds" >&2
  exit 1
fi

diff -u old/thunk/up/build.txt <(grep -v '^crc_word_bytes=' new/thunk/up/build.txt)
for variant in old new; do
  (cd "$variant/thunk/up"; grep -Fx "$(sha256sum "kernel$width.wasm")" kernel.txt)
  stat -c '%n %s' "$variant/thunk/up/kernel$width.wasm"
done
# Same runner, fixed guest and old/new/new/old order. Reuse every acceptance
# check from the Python suite, including disabled and unavailable controls.
mkdir -p inputs/thunk
ln -s "$PWD/old/up" inputs/up
for pass in 1 2; do
  for label in stock-direct stock-disabled stock-enabled; do
    timeout 210 node test/live-python/boot.mjs "$width" stock "${label#*-}" "$pass" \
      >"results/$width-$pass-$label.log" 2>&1
  done
  order=(old new)
  if [[ $pass == 2 ]]; then order=(new old); fi
  for variant in "${order[@]}"; do
    ln -sfn "$PWD/$variant/thunk/up" inputs/thunk/up
    for mode in disabled enabled; do
      base="$width-$pass-thunk-$mode"
      timeout 210 node test/live-python/boot.mjs "$width" thunk "$mode" "$pass" \
        >"results/$variant-$base.log" 2>&1
      mv "results/$base.json" "results/$variant-$base.json"
    done
  done
done
for variant in old new; do
  for file in results/"$variant"-"$width"-*-thunk-*.json; do
    cp "$file" "results/${file#results/$variant-}"
  done
  echo "## $variant" | tee -a "$GITHUB_STEP_SUMMARY"
  node test/live-python/report.mjs "$width" | tee "results/$variant.md"
  cat "results/$variant.md" >>"$GITHUB_STEP_SUMMARY"
done

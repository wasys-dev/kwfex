#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
width=${1:?width}
mkdir -p results inputs/thunk
node test/thunk-matrix/stage.mjs
ln -s "$PWD/copy/up" inputs/up
ln -s "$PWD/fresh/thunk/up" inputs/thunk/up
for pass in 1 2; do
  order=(direct borrow uniform split)
  if [[ $pass == 2 ]]; then order=(split uniform borrow direct); fi
  for mode in "${order[@]}"; do
    cpu=thunk
    if [[ $mode == direct ]]; then cpu=stock; fi
    log="results/$width-$pass-$cpu-$mode.log"
    timeout 210 node test/live-python/boot.mjs "$width" "$cpu" "${mode}_$pass" "$pass" >"$log" 2>&1 || {
      tail -n 35 "$log"
      exit 1
    }
    grep -E '^(MODE=|PY_ZLIB_EXIT|Z3_POWERDOWN)' "$log"
  done
done
node test/thunk-matrix/report.mjs "$width" | tee results/comparison.md
cat results/comparison.md >>"$GITHUB_STEP_SUMMARY"

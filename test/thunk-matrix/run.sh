#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
width=${1:?width}
mkdir -p results inputs/thunk
node test/thunk-matrix/stage.mjs
ln -s "$PWD/copy/up" inputs/up
for pass in 1 2; do
  order=(direct scalar braided gated fast borrow)
  if [[ $pass == 2 ]]; then order=(borrow fast gated braided scalar direct); fi
  for mode in "${order[@]}"; do
    cpu=thunk
    case "$mode" in
      direct) cpu=stock ;;
      scalar) source=old ;;
      borrow) source=fresh ;;
      *) source=copy ;;
    esac
    if [[ $cpu == thunk ]]; then ln -sfn "$PWD/$source/thunk/up" inputs/thunk/up; fi
    log="results/$width-$pass-$cpu-$mode.log"
    timeout 210 node test/live-python/boot.mjs "$width" "$cpu" "$mode" "$pass" >"$log" 2>&1 || {
      tail -n 35 "$log"
      exit 1
    }
    grep -E '^(MODE=|PY_ZLIB_EXIT|Z3_POWERDOWN)' "$log"
  done
done
node test/thunk-matrix/report.mjs "$width" | tee results/comparison.md
cat results/comparison.md >>"$GITHUB_STEP_SUMMARY"

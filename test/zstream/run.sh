#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
width=$1
mkdir -p results
node test/zstream/stage.mjs
modes=(direct absent idle enabled batch)
for pass in 1 2; do
  for ((i=0; i<${#modes[@]}; ++i)); do
    j=$i
    if [[ $pass == 2 ]]; then j=$((${#modes[@]}-1-i)); fi
    mode=${modes[j]}
    cpu=stock
    if [[ $mode == enabled || $mode == idle || $mode == batch ]]; then cpu=thunk; fi
    log="results/$width-$pass-$cpu-$mode.log"
    timeout 300 node test/live-python/boot.mjs "$width" "$cpu" "$mode" "$pass" >"$log" 2>&1 || {
      tail -n 42 "$log"
      exit 1
    }
    grep -E '^(STREAM_(MODE|CHECKS|OBS|END)|PY_ZLIB_EXIT|Z3_POWERDOWN)' "$log"
  done
done
node test/zstream/report.mjs "$width" "${modes[@]}" | tee results/comparison.md
cat results/comparison.md >>"$GITHUB_STEP_SUMMARY"

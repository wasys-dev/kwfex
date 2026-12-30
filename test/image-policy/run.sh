#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
width=$1
mkdir -p results
node test/image-policy/stage.mjs
for pass in 1 2; do
  order=(mismatch always threshold)
  if [[ $pass == 2 ]]; then order=(threshold always mismatch); fi
  for leg in "${order[@]}"; do
    mode=$(jq -er --arg leg "$leg" '.modes[$leg]' results/plan.json)
    log="results/$width-$pass-$mode.log"
    timeout 180 node test/live-python/boot.mjs "$width" thunk "$mode" "$pass" >"$log" 2>&1 || {
      tail -n 30 "$log"
      exit 1
    }
    grep -E '^(POLICY_MODE|KWFEX_THUNK_STATS|Z3_POWERDOWN|PY_ZLIB_EXIT)' "$log"
  done
done
node test/image-policy/report.mjs "$width" | tee results/report.md
cat results/report.md >>"$GITHUB_STEP_SUMMARY"

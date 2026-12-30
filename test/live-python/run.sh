#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
width=${1:?}
for dir in inputs/up inputs/thunk/up; do
  (cd "$dir"
   grep -Fx "unkernel=$(cat "$GITHUB_WORKSPACE/upstream.lock")" build.txt
   grep -Fx "$(sha256sum "kernel$width.wasm")" kernel.txt)
done
grep -Fx 'thunks=true' inputs/thunk/up/build.txt
grep -Fx 'thunks=false' inputs/up/build.txt
legs=(stock-direct stock-disabled stock-enabled thunk-disabled thunk-enabled)
for pass in 1 2; do
  for i in 0 1 2 3 4; do
    index=$i
    if [[ $pass == 2 ]]; then index=$((4-i)); fi
    label=${legs[$index]}
    log="results/$width-$pass-$label.log"
    echo "Booting $label $width pass $pass"
    timeout 210 node test/live-python/boot.mjs "$width" "${label%-*}" "${label#*-}" "$pass" >"$log" 2>&1 || {
      tail -50 "$log"
      exit 1
    }
    grep -E '^(Z3_|PY_ZLIB_EXIT=|KWFEX_THUNK_STATS)' "$log"
  done
done
node test/live-python/report.mjs "$width" | tee "results/report-$width.md"
cat "results/report-$width.md" >> "$GITHUB_STEP_SUMMARY"

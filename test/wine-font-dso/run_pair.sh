#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Keep both attempts and their VM exits available even when one arm fails.
set -euo pipefail
bundle=${1:?bundle required}
upstream=${2:?kernel source required}
tools=test/wine-font-dso
ft=thunk/fastmem-fex/kwemu-inline
failed=0
for arm in stock thunk; do
  args=()
  if [[ "$arm" == thunk ]]; then
    args=(NODE_OPTIONS="--import=$PWD/$ft/host_dispatch.mjs"
      KWFEX_M2_BENCH_ONLY=1 KWFEX_INLINE_MODE=d KWFEX_INLINE_REUSE_INSTANCE=1 KWFEX_INLINE_PROFILE=up64
      KWFEX_INLINE_MODULE_PATH="$PWD/inputs/c2/pr92_mode_d-up64.wasm"
      KWFEX_INLINE_M2_FREETYPE_MODULE_PATH="$PWD/inputs/ft/m2_ft_real_w64.wasm"
      KWFEX_INLINE_M2_FREETYPE_DISPATCH_PATH="$PWD/inputs/ft/ft_live_c2_dispatch.mjs")
  fi
  sha256sum -c results/inputs.sha256
  if ! env "${args[@]}" timeout --kill-after=20s 900s node "$tools/run_wine_font.mjs" \
      --arm "$arm" --kernel inputs/c2/candidate-kernel64.wasm --bundle "$bundle" \
      --work "$RUNNER_TEMP/work" --out results --upstream "$upstream" --timeout 600 \
      --pe font_probe.exe --font /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf \
      --dso "dso/$arm/libfreetype.so.6" >"results/$arm.log" 2>&1; then
    tail -c 6000 "results/$arm.log"
    failed=1
  fi
  grep -E '^KWFEX_WINE_FONT_|^KWFEX_M2_FREETYPE_HOST_SUMMARY|^KWFEX_M2_BENCH_OPEN_FACES' \
    "results/$arm.log" || failed=1
done
node "$tools/verify_wine_font.mjs" results/stock.log results/thunk.log | tee results/report.json
exit "$failed"

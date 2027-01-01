#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Keep both attempts and their VM exits available even when one arm fails.
set -euo pipefail
bundle=${1:?bundle required}
upstream=${2:?kernel source required}
tools=test/wine-font-dso
ft=thunk/fastmem-fex/kwemu-inline
run_arm() {
  local arm=$1 out=$2 timing=$3 variant=${4:-$1}
  local -a args variant_args
  args=()
  variant_args=()
  if [[ ${KWFEX_FONT_INDICES:-0} == 1 ]]; then
    variant_args=(--variant "$variant")
  fi
  if [[ "$arm" == thunk ]]; then
    local preload="$PWD/$ft/host_dispatch.mjs"
    if [[ ${KWFEX_FONT_COMPOSITE:-0} == 1 ]]; then
      preload="$PWD/$tools/combined_preload.mjs"
      args+=(KWFEX_WINE_VTABLE_ARM=upstream_c1 KWFEX_WINE_PROFILE=up64
        KWFEX_WINE_C1_DIR="$PWD/inputs/c1-local" KWFEX_WINE_C1_WASM=wine-m1-vtable-auto-simd-up64-wp.wasm)
    fi
    args+=(NODE_OPTIONS="--import=$preload"
      KWFEX_FT_SCOPED=1 KWFEX_M2_BENCH_ONLY=1 KWFEX_INLINE_MODE=d KWFEX_INLINE_REUSE_INSTANCE=1 KWFEX_INLINE_PROFILE=up64
      KWFEX_INLINE_MODULE_PATH="$PWD/inputs/c2/pr92_mode_d-up64.wasm"
      KWFEX_INLINE_M2_FREETYPE_MODULE_PATH="$PWD/inputs/ft/m2_ft_real_w64.wasm"
      KWFEX_INLINE_M2_FREETYPE_DISPATCH_PATH="$PWD/inputs/ft/ft_live_c2_dispatch.mjs")
  fi
  mkdir -p "$out" || return 1
  sha256sum -c results/inputs.sha256 || return 1
  if ! env "${args[@]}" KWFEX_WINE_GDI_TIMING="$timing" timeout --kill-after=20s 900s node "$tools/run_wine_font.mjs" \
      --arm "$arm" --kernel inputs/c2/candidate-kernel64.wasm --bundle "$bundle" \
      --work "$RUNNER_TEMP/work" --out "$out" --upstream "$upstream" --timeout 600 \
      --pe font_probe.exe --font /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf \
      --dso "dso/$variant/libfreetype.so.6" "${variant_args[@]}" >"$out/$arm.log" 2>&1; then
    tail -c 6000 "$out/$arm.log"
    return 1
  fi
  grep -E '^KWFEX_WINE_(FONT_|GDI_TIMING)|^KWFEX_FT_(REJECTIONS|SHUTDOWN_ERROR)|^KWFEX_M2_FREETYPE_HOST_SUMMARY|^KWFEX_M2_BENCH_OPEN_FACES|^KWFEX_WINE_SAME_LOADER=1$|KDF1_LIVE_COMMIT .*"dstWidth":512.*"dstHeight":96' \
    "$out/$arm.log"
}
failed=0
case ${KWFEX_FONT_CLEARTYPE:-0} in
  0|1) ;;
  *) echo 'KWFEX_FONT_CLEARTYPE must be 0 or 1' >&2; exit 1 ;;
esac
if [[ ${KWFEX_FONT_CLEARTYPE:-0} == 1 ]]; then
  if [[ ${KWFEX_WINE_GDI_TIMING:-0} == 1 || ${KWFEX_FONT_INDICES:-0} == 1 ]]; then
    echo 'cleartype cannot be combined with timing or indices' >&2
    exit 1
  fi
fi
if [[ ${KWFEX_FONT_CLEARTYPE:-0} == 1 && ${KWFEX_FONT_COMPOSITE:-0} != 1 ]]; then
  # Preserve failed runs and their VM diagnostics rather than mixing results.
  mkdir -p results
  mkdir results/cleartype || { echo 'results/cleartype already exists; use a fresh output directory' >&2; exit 1; }
  for arm in stock thunk; do
    run_arm "$arm" results/cleartype 0 || failed=1
  done
  if ! node "$tools/verify_wine_font.mjs" results/cleartype/stock.log results/cleartype/thunk.log --cleartype | tee results/cleartype/report.json; then
    failed=1
  fi
  exit "$failed"
fi
if [[ ${KWFEX_FONT_INDICES:-0} == 1 ]]; then
  if [[ ${KWFEX_FONT_COMPOSITE:-0} == 1 ]]; then
    echo 'indices and composite experiments must run separately' >&2
    exit 1
  fi
  # Refuse to mix a new run with old results, including after a failed arm.
  mkdir -p results
  mkdir results/indices || { echo 'results/indices already exists; use a fresh output directory' >&2; exit 1; }
  for order in ab ba; do
    variants=(stock paged memo probe catalog)
    if [[ "$order" == ba ]]; then variants=(catalog probe memo paged stock); fi
    out="results/indices/$order"
    for variant in "${variants[@]}"; do
      if [[ "$variant" == stock ]]; then
        run_arm stock "$out" 0 || failed=1
      else
        # Keep the log next to the VM exit record checked by verify_wine_font.
        run_arm thunk "$out/$variant" 0 "$variant" || failed=1
      fi
    done
    for variant in paged memo probe catalog; do
      if ! node "$tools/verify_wine_font.mjs" "$out/stock.log" "$out/$variant/thunk.log" | tee "$out/$variant-report.json"; then
        failed=1
      fi
    done
  done
  if ! node "$tools/verify_indices.mjs" results/indices/{ab,ba} results/inputs.sha256 | tee results/indices/summary.json; then
    failed=1
  fi
  exit "$failed"
fi
if [[ ${KWFEX_FONT_COMPOSITE:-0} == 1 ]]; then
  export KWFEX_COMPOSITE_DIR="$PWD/inputs/composite"
  root=results/composite
  verify_mode=()
  combined_mode=()
  if [[ ${KWFEX_FONT_CLEARTYPE:-0} == 1 ]]; then
    root=results/cleartype-composite
    mkdir -p results
    mkdir "$root" || { echo "$root already exists; use a fresh output directory" >&2; exit 1; }
    verify_mode=(--cleartype)
    combined_mode=(--cleartype-composite)
  fi
  for order in ab ba; do
    arms=(stock thunk)
    if [[ "$order" == ba ]]; then arms=(thunk stock); fi
    out="$root/$order"
    for arm in "${arms[@]}"; do
      run_arm "$arm" "$out" 0 || failed=1
    done
    if ! node "$tools/verify_wine_font.mjs" "$out/stock.log" "$out/thunk.log" "${verify_mode[@]}" | tee "$out/report.json"; then
      failed=1
    fi
    if ! node "$tools/verify_combined.mjs" "$out/stock.log" "$out/thunk.log" "${combined_mode[@]}" | tee "$out/combined.json"; then
      failed=1
    fi
  done
  if (( failed )); then exit 1; fi
  node "$tools/compare_composite.mjs" "$root"/{ab,ba}/combined.json "${combined_mode[@]}" | tee "$root/timings.json"
  exit 0
fi
for arm in stock thunk; do
  run_arm "$arm" results 0 || failed=1
done
node "$tools/verify_wine_font.mjs" results/stock.log results/thunk.log | tee results/report.json
if (( failed )); then exit 1; fi

# Time only after the untimed pair proves that Wine reached both providers.
# Each arm has a fresh VM, overlay, Wine prefix and log directory.
for order in ab ba; do
  arms=(stock thunk)
  if [[ "$order" == ba ]]; then arms=(thunk stock); fi
  out="results/$order"
  for arm in "${arms[@]}"; do
    run_arm "$arm" "$out" 1
  done
  node "$tools/verify_wine_font.mjs" "$out/stock.log" "$out/thunk.log" --timing | tee "$out/report.json"
done
node "$tools/compare_wine_timings.mjs" results/ab/{stock,thunk}.log results/ba/{thunk,stock}.log \
  | tee results/timings.json

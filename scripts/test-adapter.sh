#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?Specify an absolute output directory}
mkdir -p "$out/bin"
obj=$(mktemp -d)
trap 'rm -f "$obj"/*.o; rmdir "$obj"' EXIT
compiler=("${CC:-cc}")
if command -v ccache >/dev/null; then compiler=(ccache "${compiler[@]}"); fi
src=backends/wafex/wasm
compile() {
  "${compiler[@]}" -std=gnu11 -O2 -I"$src" -Iinclude -ffunction-sections -fdata-sections -c "$1" -o "$obj/$2.o"
}
compile "$src/mm_invalidation.c" invalidation
compile "$src/abi10_mm_glue.c" glue
check() {
  local name
  name=$(basename "$1" .c)
  compile "$1" "$name"
  "${CC:-cc}" -Wl,--gc-sections "$obj/$name.o" "$obj/invalidation.o" "$obj/glue.o" -o "$out/bin/$name"
  "$out/bin/$name" | tee "$out/$name.txt"
  grep -qF "$2" "$out/$name.txt"
}
check "$src/mm_invalidation_test.c" 'PASS: mm_invalidation'
check test/wafex/test_c2_w154_mm_cold_paths.c C2_W154_MM_COLD_PATHS_PASS
check test/wafex/test_c2_w161_slot0_and_telemetry.c C2_W161_SLOT0_TELEMETRY_PASS
check test/wafex/test_c2_w162_pgd_gen_soundness.c C2_W162_PGD_GEN_SOUNDNESS_PASS
node test/wafex/test_slot_host_freelist_100k_stress.mjs | tee "$out/slot-host.txt"
grep -qF SLOT_HOST_FREELIST_100K_PASS "$out/slot-host.txt"

# Standalone opt-in CIR deferred-publish seam contract test (runs on GCC & Clang with zero WAFEX_DIR;
# production adapter stays WAFEX_EXPERIMENTAL_CIR_SIDECAR=0).
"${compiler[@]}" -std=gnu11 -O2 -Itest/wafex/cir_stub -I"$src" -Iinclude -DKWFEX_SLOT_POOL=256 \
  -DWAFEX_EXPERIMENTAL_CIR_SIDECAR=1 -Wno-attributes -Wno-unused-function -ffunction-sections -fdata-sections -c "$src/slot_manager.c" -o "$obj/slot_manager.o"
"${compiler[@]}" -std=gnu11 -O2 -Itest/wafex/cir_stub -I"$src" -Iinclude -DKWFEX_SLOT_POOL=256 \
  -DWAFEX_EXPERIMENTAL_CIR_SIDECAR=1 -Wno-attributes -Wno-unused-function -ffunction-sections -fdata-sections -c test/wafex/test_optin_cir_seam_standalone.c -o "$obj/test_optin_cir_seam_standalone.o"
"${CC:-cc}" -Wl,--gc-sections "$obj/test_optin_cir_seam_standalone.o" "$obj/slot_manager.o" "$obj/invalidation.o" "$obj/glue.o" -o "$out/bin/test_optin_cir_seam_standalone"
"$out/bin/test_optin_cir_seam_standalone" | tee "$out/test_optin_cir_seam_standalone.txt"
grep -qF 'PASS [H3_W386_KWFEX_CIR_SEAM_STANDALONE]' "$out/test_optin_cir_seam_standalone.txt"

# Opt-in cross-repo CIR deferred-publish seam verification (production default stays OFF).
wafex_dir="${WAFEX_DIR:-}"
if [[ -z "$wafex_dir" && -f "../wafex/Source/Interface/Core/Dispatcher/WafexCirSidecar.h" ]]; then
  wafex_dir="$(cd ../wafex && pwd)"
fi
if [[ -n "$wafex_dir" && -f "$wafex_dir/Source/Interface/Core/Dispatcher/WafexCirSidecar.h" ]]; then
  CC="${CC:-cc}" WAFEX_DIR="$wafex_dir" bash scripts/test-optin-cir-deferred-seam.sh "$out/cir-seam" | tee "$out/optin-cir-seam.txt"
  grep -qF 'PASS [H3_W374_KWFEX_OPTIN_CIR_SEAM]' "$out/optin-cir-seam.txt"
else
  echo 'CIR_SEAM_STATUS=SKIPPED_NO_WAFEX_DIR' | tee "$out/optin-cir-seam.txt"
fi

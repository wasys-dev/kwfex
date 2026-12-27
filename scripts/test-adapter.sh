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
check test/wafex/test_h3_w380_abi10_poll_edge.c H3_W380_ABI10_POLL_EDGE_PASS
node test/wafex/test_slot_host_freelist_100k_stress.mjs | tee "$out/slot-host.txt"
grep -qF SLOT_HOST_FREELIST_100K_PASS "$out/slot-host.txt"

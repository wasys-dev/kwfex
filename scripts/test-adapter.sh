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
compile "$src/z2_eviction_diag.c" z2_eviction_diag
check() {
  local name
  name=$(basename "$1" .c)
  compile "$1" "$name"
  "${CC:-cc}" -Wl,--gc-sections "$obj/$name.o" "$obj/invalidation.o" "$obj/glue.o" "$obj/z2_eviction_diag.o" -o "$out/bin/$name"
  "$out/bin/$name" | tee "$out/$name.txt"
  grep -qF "$2" "$out/$name.txt"
}
check "$src/mm_invalidation_test.c" 'PASS: mm_invalidation'
check test/wafex/test_c2_w154_mm_cold_paths.c C2_W154_MM_COLD_PATHS_PASS
check test/wafex/test_c2_w161_slot0_and_telemetry.c C2_W161_SLOT0_TELEMETRY_PASS
check test/wafex/test_c2_w162_pgd_gen_soundness.c C2_W162_PGD_GEN_SOUNDNESS_PASS
check test/wafex/test_h3_w380_abi10_poll_edge.c H3_W380_ABI10_POLL_EDGE_PASS
check test/wafex/test_z2_w442_helper_shims_trig.c Z2_W442_HELPER_SHIMS_TRIG_PASS
check test/wafex/test_z2_w595_eviction_diag.c Z2_W595_EVICTION_DIAG_PASS
# Also exercise W596 rebindable-8u gates under -DWAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE=1
"${compiler[@]}" -std=gnu11 -O2 -I"$src" -Iinclude -DWAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE=1 \
  -ffunction-sections -fdata-sections -c "$src/mm_invalidation.c" -o "$obj/invalidation_rebind.o"
"${compiler[@]}" -std=gnu11 -O2 -I"$src" -Iinclude -DWAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE=1 \
  -ffunction-sections -fdata-sections -c test/wafex/test_z2_w596_source_fix.c -o "$obj/test_z2_w596_source_fix.o"
"${CC:-cc}" -Wl,--gc-sections "$obj/test_z2_w596_source_fix.o" "$obj/invalidation_rebind.o" "$obj/glue.o" "$obj/z2_eviction_diag.o" \
  -o "$out/bin/test_z2_w596_source_fix"
"$out/bin/test_z2_w596_source_fix" | tee "$out/test_z2_w596_source_fix.txt"
grep -qF Z2_W596_SOURCE_FIX_PASS "$out/test_z2_w596_source_fix.txt"
"${compiler[@]}" -std=gnu11 -O2 -I"$src" -Iinclude -DWAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE=1 -DKWFEX_EXT_CACHE_MULTI_BATCH_DRAIN=1 \
  -ffunction-sections -fdata-sections -c test/wafex/test_z2_w597_multi_batch_and_optin.c -o "$obj/test_z2_w597_multi_batch_and_optin.o"
"${CC:-cc}" -Wl,--gc-sections "$obj/test_z2_w597_multi_batch_and_optin.o" "$obj/invalidation_rebind.o" "$obj/glue.o" "$obj/z2_eviction_diag.o" \
  -o "$out/bin/test_z2_w597_multi_batch_and_optin"
"$out/bin/test_z2_w597_multi_batch_and_optin" | tee "$out/test_z2_w597_multi_batch_and_optin.txt"
grep -qF Z2_W597_MULTI_BATCH_OPTIN_PASS "$out/test_z2_w597_multi_batch_and_optin.txt"
"${compiler[@]}" -std=gnu11 -O2 -I"$src" -Iinclude -DWAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE=1 -DKWFEX_EXT_CACHE_MULTI_BATCH_DRAIN=1 \
  -ffunction-sections -fdata-sections -c test/wafex/test_z2_w598_mixed_batch_and_safety.c -o "$obj/test_z2_w598_mixed_batch_and_safety.o"
"${CC:-cc}" -Wl,--gc-sections "$obj/test_z2_w598_mixed_batch_and_safety.o" "$obj/invalidation_rebind.o" "$obj/glue.o" "$obj/z2_eviction_diag.o" \
  -o "$out/bin/test_z2_w598_mixed_batch_and_safety"
"$out/bin/test_z2_w598_mixed_batch_and_safety" | tee "$out/test_z2_w598_mixed_batch_and_safety.txt"
grep -qF Z2_W598_MIXED_SAFETY_PASS "$out/test_z2_w598_mixed_batch_and_safety.txt"
"${compiler[@]}" -std=gnu11 -O2 -I"$src" -Iinclude -DWAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE=1 -DKWFEX_EXT_CACHE_MULTI_BATCH_DRAIN=1 \
  -ffunction-sections -fdata-sections -c test/wafex/test_z2_w599_rebind0x4_focus.c -o "$obj/test_z2_w599_rebind0x4_focus.o"
"${CC:-cc}" -Wl,--gc-sections "$obj/test_z2_w599_rebind0x4_focus.o" "$obj/invalidation_rebind.o" "$obj/glue.o" "$obj/z2_eviction_diag.o" \
  -o "$out/bin/test_z2_w599_rebind0x4_focus"
"$out/bin/test_z2_w599_rebind0x4_focus" | tee "$out/test_z2_w599_rebind0x4_focus.txt"
grep -qF Z2_W599_REBIND0X4_FOCUS_PASS "$out/test_z2_w599_rebind0x4_focus.txt"
node test/wafex/test_slot_host_freelist_100k_stress.mjs | tee "$out/slot-host.txt"
grep -qF SLOT_HOST_FREELIST_100K_PASS "$out/slot-host.txt"

# Only the optional integration test needs both source trees. A partial
# configuration must fail rather than silently testing the wrong interface.
if [[ -n "${WAFEX_DIR:-}" || -n "${KW_ABI10_INCLUDE:-}" ]]; then
  CC="${CC:-cc}" bash scripts/test-optin-cir-deferred-seam.sh "$out/cir-seam" | tee "$out/optin-cir-seam.txt"
  grep -qF 'H3_W374_KWFEX_OPTIN_CIR_SEAM_SCRIPT_PASS=1' "$out/optin-cir-seam.txt"
else
  echo 'CIR_SEAM_STATUS=SKIPPED_NO_DEPENDENCIES' | tee "$out/optin-cir-seam.txt"
fi

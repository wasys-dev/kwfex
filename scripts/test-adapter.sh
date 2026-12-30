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
check test/wafex/test_z2_w442_helper_shims_trig.c Z2_W442_HELPER_SHIMS_TRIG_PASS

# The independent Thunk guest reader is a bounded, stateless C component. Keep
# its page-walk/fault suite on this public Actions matrix (GCC and Clang).
guest_memory=thunk/guest-memory
compile "$guest_memory/kwfex_guest_memory_v1.c" guest_memory_v1
compile "$guest_memory/test_kwfex_guest_memory_v1.c" test_guest_memory_v1
"${CC:-cc}" -Wl,--gc-sections "$obj/test_guest_memory_v1.o" \
  "$obj/guest_memory_v1.o" -o "$out/bin/test-guest-memory-v1"
"$out/bin/test-guest-memory-v1" | tee "$out/guest-memory-v1.txt"
grep -qF KWFEX_GUEST_MEMORY_V1_PASS "$out/guest-memory-v1.txt"

# A write-span callback is a synchronous, validated mutable borrow. Keep its
# lifecycle, COW, partial-stream commit, overlap and revocation checks on CI.
compile "$guest_memory/kwfex_guest_write_span_v1.c" guest_write_span_v1
compile "$guest_memory/test_kwfex_guest_write_span_v1.c" test_guest_write_span_v1
"${CC:-cc}" -Wl,--gc-sections "$obj/test_guest_write_span_v1.o" \
  "$obj/guest_write_span_v1.o" -o "$out/bin/test-guest-write-span-v1"
"$out/bin/test-guest-write-span-v1" | tee "$out/guest-write-span-v1.txt"
grep -qF KWFEX_GUEST_MEMORY_WRITE_SPAN_V1_PASS \
  "$out/guest-write-span-v1.txt"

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

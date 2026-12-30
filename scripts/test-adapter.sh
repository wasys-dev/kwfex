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

thunk_abi_bin="$out/bin/test_kwfex_thunk_abi_v1"
"${compiler[@]}" -std=gnu11 -O2 -Wall -Wextra -Werror -Ithunk/abi \
  thunk/abi/kwfex_thunk_abi_v1.c thunk/abi/test_kwfex_thunk_abi_v1.c \
  -o "$thunk_abi_bin"
"$thunk_abi_bin" | tee "$out/thunk-abi-v1.txt"
grep -qF 'KWFEX_THUNK_ABI_V1_CODEC_PASS' "$out/thunk-abi-v1.txt"
grep -qF 'KWFEX_THUNK_ABI_V1_EMPTY_ZLIB13_PASS mode=linked adler_vectors=7 crc_vectors=3' \
  "$out/thunk-abi-v1.txt"

thunk_abi_inline_bin="$out/bin/test_kwfex_thunk_abi_v1_inline"
"${compiler[@]}" -std=gnu11 -O2 -Wall -Wextra -Werror -Ithunk/abi \
  thunk/abi/test_kwfex_thunk_abi_v1_inline.c -o "$thunk_abi_inline_bin"
"$thunk_abi_inline_bin" | tee "$out/thunk-abi-v1-inline.txt"
grep -qF 'KWFEX_THUNK_ABI_V1_INLINE_PASS request=32 response=20 max_len=1048576' \
  "$out/thunk-abi-v1-inline.txt"
grep -qF 'KWFEX_THUNK_ABI_V1_EMPTY_ZLIB13_PASS mode=static-inline adler_vectors=7 crc_vectors=3' \
  "$out/thunk-abi-v1-inline.txt"
if nm -g "$thunk_abi_inline_bin" | grep -q 'kwfex_thunk_abi_v1_'; then
  echo 'KWFEX_THUNK_ABI_V1_INLINE_EXPORT_FAIL' >&2
  exit 1
fi
echo 'KWFEX_THUNK_ABI_V1_INLINE_NO_GLOBAL_CODEC_SYMBOLS=PASS' \
  | tee "$out/thunk-abi-v1-inline-symbols.txt"

thunk_abi_inline_so="$out/bin/libthunk_abi_v1_inline_fixture.so"
"${compiler[@]}" -std=gnu11 -O2 -Wall -Wextra -Werror -fPIC -shared -Ithunk/abi \
  thunk/abi/test_kwfex_thunk_abi_v1_inline.c -o "$thunk_abi_inline_so"
if nm -D --defined-only "$thunk_abi_inline_so" | grep -q 'kwfex_thunk_abi_v1_'; then
  echo 'KWFEX_THUNK_ABI_V1_INLINE_DSO_EXPORT_FAIL' >&2
  exit 1
fi
echo 'KWFEX_THUNK_ABI_V1_INLINE_NO_DSO_CODEC_EXPORTS=PASS' \
  | tee "$out/thunk-abi-v1-inline-dso-symbols.txt"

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

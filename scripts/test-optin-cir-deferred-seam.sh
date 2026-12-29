#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Cross-repository ABI 10 checks. See adapter.yml for pinned revisions.
# Set WAFEX_DIR to the wafex source tree and KW_ABI10_INCLUDE to the
# corresponding unkernel include directory (absolute paths).
set -euo pipefail
cd "$(dirname "$0")/.."

WAFEX_DIR=${WAFEX_DIR:-}
if [[ -z "$WAFEX_DIR" || ! -f "$WAFEX_DIR/Source/Interface/Core/Dispatcher/WafexCirSidecar.h" ]]; then
  echo "ERROR: Set WAFEX_DIR to a wafex checkout containing Source/Interface/Core/Dispatcher/WafexCirSidecar.h (e.g. wasys-dev/wafex#6)." >&2
  exit 2
fi

test -s "${KW_ABI10_INCLUDE:?Set KW_ABI10_INCLUDE to the ABI 10 include directory}/kw_emu.h"
OUT_DIR=${1:-"${PWD}/build-optin-cir-seam"}
CC_BIN=${CC:-cc}
mkdir -p "$OUT_DIR"

SRC=backends/wafex/wasm
WAFEX_INCS=(
  -I"${WAFEX_WIRE_INCLUDE:-$WAFEX_DIR/include}"
  -I"$WAFEX_DIR/Source/Interface/Core/Dispatcher"
  -I"$WAFEX_DIR/Source/Interface/Core/Interpreter"
  -I"$WAFEX_DIR/Source/Interface/Core/Runtime"
  -I"$WAFEX_DIR/Source"
)
BASE_FLAGS=(-std=gnu11 -O1 -g -Wall -Wextra -Werror -Wno-attributes -Wno-unused-function -I"$SRC" -I"$KW_ABI10_INCLUDE" -Iinclude -DKWFEX_SLOT_POOL=256)

echo "[1/2] Verify default-OFF abi10_cpu_backend.c (unset and =0)..."
"$CC_BIN" "${BASE_FLAGS[@]}" "${WAFEX_INCS[@]}" \
  -c "$SRC/abi10_cpu_backend.c" -o "$OUT_DIR/backend_default_off.o"
"$CC_BIN" "${BASE_FLAGS[@]}" "${WAFEX_INCS[@]}" -DWAFEX_EXPERIMENTAL_CIR_SIDECAR=0 \
  -c "$SRC/abi10_cpu_backend.c" -o "$OUT_DIR/backend_explicit_off.o"

echo "[2/2] Compile & run real cross-repo opt-in CIR seam test (WAFEX_EXPERIMENTAL_CIR_SIDECAR=1)..."
ON_FLAGS=("${BASE_FLAGS[@]}" "${WAFEX_INCS[@]}" -DWAFEX_EXPERIMENTAL_CIR_SIDECAR=1 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie)
"$CC_BIN" "${ON_FLAGS[@]}" -c "$SRC/abi10_mtrack_wire_bridge.c" -o "$OUT_DIR/mtrack_bridge.o"
"$CC_BIN" "${ON_FLAGS[@]}" -c "$SRC/mm_invalidation.c" -o "$OUT_DIR/mm_invalidation.o"
"$CC_BIN" "${ON_FLAGS[@]}" -c "$SRC/abi10_mm_glue.c" -o "$OUT_DIR/abi10_mm_glue.o"
"$CC_BIN" "${ON_FLAGS[@]}" -c "$SRC/slot_manager.c" -o "$OUT_DIR/slot_manager.o"
"$CC_BIN" "${ON_FLAGS[@]}" -c "$WAFEX_DIR/Source/Interface/Core/Dispatcher/SnapshotDispatch.c" -o "$OUT_DIR/SnapshotDispatch.o"
"$CC_BIN" "${ON_FLAGS[@]}" -c "$WAFEX_DIR/Source/Interface/Core/Interpreter/ColdIR2BExecute.c" -o "$OUT_DIR/ColdIR2BExecute.o"
"$CC_BIN" "${ON_FLAGS[@]}" -c "$WAFEX_DIR/Source/Interface/Core/Runtime/ExternalCodeCacheFreestanding.c" -o "$OUT_DIR/ExternalCodeCacheFreestanding.o"
"$CC_BIN" "${ON_FLAGS[@]}" -c "$WAFEX_DIR/Source/Interface/Core/Runtime/ExternalCodeCacheAdapter.c" -o "$OUT_DIR/ExternalCodeCacheAdapter.o"
export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
export ASAN_OPTIONS=halt_on_error=1
for test in test_optin_cir_deferred_seam test_optin_cir_seam_standalone; do
  "$CC_BIN" "${ON_FLAGS[@]}" -c "test/wafex/$test.c" -o "$OUT_DIR/$test.o"
  "$CC_BIN" -fsanitize=address,undefined -no-pie \
    "$OUT_DIR/$test.o" "$OUT_DIR/mtrack_bridge.o" "$OUT_DIR/mm_invalidation.o" "$OUT_DIR/abi10_mm_glue.o" \
    "$OUT_DIR/slot_manager.o" "$OUT_DIR/SnapshotDispatch.o" "$OUT_DIR/ColdIR2BExecute.o" \
    "$OUT_DIR/ExternalCodeCacheFreestanding.o" "$OUT_DIR/ExternalCodeCacheAdapter.o" \
    -o "$OUT_DIR/$test"
  "$OUT_DIR/$test" | tee "$OUT_DIR/$test.log"
done
grep -qF 'PASS [H3_W374_KWFEX_OPTIN_CIR_SEAM]' "$OUT_DIR/test_optin_cir_deferred_seam.log"
grep -qF 'PASS [H3_W386_KWFEX_CIR_SEAM_STANDALONE]' "$OUT_DIR/test_optin_cir_seam_standalone.log"
echo "H3_W374_KWFEX_OPTIN_CIR_SEAM_SCRIPT_PASS=1"

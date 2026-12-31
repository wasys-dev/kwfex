#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Reproducible full-TU builder for Wine 11.0 (and retargetable GE-Proton Wine)
# dlls/win32u/dibdrv/primitives.c -> wasm32-unknown-unknown.
#
# Parameters (env):
#   WINE_SRC_DIR   - path to pinned Wine source checkout (required)
#   OUT_DIR        - output directory for .o/.wasm/JSON provenance (required)
#   WINE_COMMIT    - pinned git SHA string recorded in report (default: unknown)
#   CLANG          - clang binary (default: clang-22)
#   WASM_LD        - wasm-ld binary (default: wasm-ld-22)
#   LLVM_NM        - llvm-nm binary (default: llvm-nm-22)
#   SYSROOT_INC    - optional C standard library include dir (e.g. wasi-libc/musl)
#
# ZERO hand-picked function extraction list. Compiles the COMPLETE original
# upstream dlls/win32u/dibdrv/primitives.c translation unit and reports:
#   - tu_compiled
#   - linked_subset
#   - imported_dependencies
#   - actually_executed_coverage (filled by parity harness)
set -euo pipefail

: "${WINE_SRC_DIR:?WINE_SRC_DIR required}"
: "${OUT_DIR:?OUT_DIR required}"
WINE_COMMIT="${WINE_COMMIT:-unknown}"
CLANG="${CLANG:-clang-22}"
WASM_LD="${WASM_LD:-wasm-ld-22}"
LLVM_NM="${LLVM_NM:-llvm-nm-22}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$OUT_DIR"

PRIM_C="$WINE_SRC_DIR/dlls/win32u/dibdrv/primitives.c"
if [[ ! -f "$PRIM_C" ]]; then
  echo "ERROR: missing $PRIM_C" >&2
  exit 1
fi

PRIM_SHA="$(sha256sum "$PRIM_C" | awk '{print $1}')"
PRIM_LINES="$(wc -l < "$PRIM_C" | tr -d ' ')"
echo "=== FULL-TU TARGET: dlls/win32u/dibdrv/primitives.c (${PRIM_LINES} lines, sha256=${PRIM_SHA}) ==="
echo "=== #include directives in primitives.c ==="
grep -n '^#include' "$PRIM_C" || true
echo "=== External headers included by dlls/win32u/dibdrv/dibdrv.h ==="
grep -n '^#include' "$WINE_SRC_DIR/dlls/win32u/dibdrv/dibdrv.h" || true
echo "=== External headers included by dlls/win32u/ntgdi_private.h ==="
grep -n '^#include' "$WINE_SRC_DIR/dlls/win32u/ntgdi_private.h" || true

INC_FLAGS=(
  -I"$SCRIPT_DIR"
  -I"$WINE_SRC_DIR/dlls/win32u"
  -I"$WINE_SRC_DIR/dlls/win32u/dibdrv"
  -I"$WINE_SRC_DIR/include"
  -I"$WINE_SRC_DIR/include/wine"
)
if [[ -n "${SYSROOT_INC:-}" ]]; then
  INC_FLAGS+=(-isystem "$SYSROOT_INC")
fi

# Compile the COMPLETE original upstream primitives.c TU (NO extraction, NO edits!).
set +e
"$CLANG" --target=wasm32-unknown-unknown -std=gnu11 -O2 \
  -D_REENTRANT -D__WINESRC__ -DWINE_UNIX_LIB \
  -ffunction-sections -fdata-sections \
  -mno-bulk-memory -mno-simd128 -mno-atomics \
  "${INC_FLAGS[@]}" \
  -c "$PRIM_C" -o "$OUT_DIR/primitives.o" 2>"$OUT_DIR/compile_stderr.log"
COMPILE_RC=$?
set -e

if [[ "$COMPILE_RC" -ne 0 ]]; then
  echo "=== FULL-TU COMPILE DIAGNOSTICS (rc=${COMPILE_RC}) ==="
  cat "$OUT_DIR/compile_stderr.log" | head -n 200
  python3 - "$OUT_DIR" "$WINE_COMMIT" "$PRIM_SHA" "$PRIM_LINES" "$COMPILE_RC" <<'PY'
import json, pathlib, sys
out_dir = pathlib.Path(sys.argv[1])
report = {
    "schema": "kwfex.wine-win32u-full-tu.report.v1",
    "wine_commit": sys.argv[2],
    "status": "compile_blocked",
    "compile_rc": int(sys.argv[5]),
    "tu_compiled": [],
    "tu_attempted": [{
        "file": "dlls/win32u/dibdrv/primitives.c",
        "sha256": sys.argv[3],
        "lines": int(sys.argv[4]),
    }],
    "linked_subset": [],
    "imported_dependencies": [],
    "actually_executed_coverage": [],
    "first_error_lines": (out_dir / "compile_stderr.log").read_text(errors="replace").splitlines()[:60],
}
(out_dir / "full-tu-report.json").write_text(json.dumps(report, indent=2) + "\n")
PY
  exit "$COMPILE_RC"
fi

echo "FULL_TU_COMPILE_OK=1"
"$LLVM_NM" --defined-only -g "$OUT_DIR/primitives.o" > "$OUT_DIR/defined_globals.txt"
"$LLVM_NM" -u "$OUT_DIR/primitives.o" > "$OUT_DIR/undefined_syms.txt"
echo "=== DEFINED GLOBAL SYMBOLS IN primitives.o ==="
cat "$OUT_DIR/defined_globals.txt"
echo "=== UNDEFINED SYMBOLS IN primitives.o ==="
cat "$OUT_DIR/undefined_syms.txt"

python3 - "$OUT_DIR" "$WINE_COMMIT" "$PRIM_SHA" "$PRIM_LINES" <<'PY'
import json, pathlib, sys
out_dir = pathlib.Path(sys.argv[1])
defined = [l.strip() for l in (out_dir / "defined_globals.txt").read_text().splitlines() if l.strip()]
undef = [l.strip() for l in (out_dir / "undefined_syms.txt").read_text().splitlines() if l.strip()]
report = {
    "schema": "kwfex.wine-win32u-full-tu.report.v1",
    "wine_commit": sys.argv[2],
    "status": "tu_compiled_object_only",
    "tu_compiled": [{
        "file": "dlls/win32u/dibdrv/primitives.c",
        "sha256": sys.argv[3],
        "lines": int(sys.argv[4]),
        "object_bytes": (out_dir / "primitives.o").stat().st_size,
    }],
    "defined_global_symbols": defined,
    "undefined_dependencies": undef,
    "linked_subset": [],
    "imported_dependencies": [],
    "actually_executed_coverage": [],
}
(out_dir / "full-tu-report.json").write_text(json.dumps(report, indent=2) + "\n")
PY

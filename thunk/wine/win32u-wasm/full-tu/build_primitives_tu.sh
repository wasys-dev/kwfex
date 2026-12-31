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

# Minimal reproducible target-ABI support for wasm32 in include/winnt.h (NEVER touches primitives.c!).
# Wine's winnt.h gates CONTEXT and SLIST_ENTRY/SLIST_HEADER behind CPU arches and errors for unknown CPUs.
WINNT_H="$WINE_SRC_DIR/include/winnt.h"
WINNT_ORIG_SHA="$(sha256sum "$WINNT_H" | awk '{print $1}')"
python3 - "$WINNT_H" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
text = p.read_text()
changed = False

slist_anchor = "NTSYSAPI PSLIST_ENTRY WINAPI RtlFirstEntrySList"
if "typedef struct _SLIST_ENTRY" in text and slist_anchor in text and "/* WASYS_WASM32_SLIST */" not in text:
    slist_block = (
        "#if defined(__wasm32__) /* WASYS_WASM32_SLIST */\n"
        "#ifndef _SLIST_HEADER_\n"
        "#define _SLIST_HEADER_\n"
        "typedef struct _SLIST_ENTRY { struct _SLIST_ENTRY *Next; } SLIST_ENTRY, *PSLIST_ENTRY;\n"
        "typedef union _SLIST_HEADER {\n"
        "    ULONGLONG Alignment;\n"
        "    struct { SLIST_ENTRY Next; WORD Depth; WORD Sequence; } DUMMYSTRUCTNAME;\n"
        "} SLIST_HEADER, *PSLIST_HEADER;\n"
        "#endif\n"
        "#endif\n"
    )
    text = text.replace(slist_anchor, slist_block + slist_anchor, 1)
    changed = True

needle = "#error You need to define a CONTEXT for your CPU"
if "__wasm32__" not in text or "/* WASYS_WASM32_CONTEXT */" not in text:
    if needle in text:
        idx = text.index(needle)
        else_idx = text.rfind("#else", 0, idx)
        if else_idx == -1:
            raise SystemExit("could not locate #else before CONTEXT #error in winnt.h")
        block = (
            "#elif defined(__wasm32__) /* WASYS_WASM32_CONTEXT */\n"
            "#define CONTEXT_CONTROL    0x00000001\n"
            "#define CONTEXT_INTEGER    0x00000002\n"
            "#define CONTEXT_FULL       (CONTEXT_CONTROL | CONTEXT_INTEGER)\n"
            "typedef struct _CONTEXT { DWORD ContextFlags; } CONTEXT, *PCONTEXT;\n"
            "static inline PVOID GetCurrentFiber(void) { return NULL; }\n"
            "static inline PVOID GetFiberData(void) { return NULL; }\n"
        )
        text = text[:else_idx] + block + text[else_idx:]
        changed = True

if changed:
    p.write_text(text)
    print("PATCHED_WINNT_WASM32_ABI=1")
else:
    print("PATCHED_WINNT_WASM32_ABI=0")
PY
WINNT_PATCHED_SHA="$(sha256sum "$WINNT_H" | awk '{print $1}')"
echo "WINNT_SHA orig=${WINNT_ORIG_SHA} patched=${WINNT_PATCHED_SHA}"

INC_FLAGS=(
  -I"$SCRIPT_DIR"
  -I"$SCRIPT_DIR/syscompat"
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
"$CLANG" --target=wasm32-unknown-unknown -std=gnu11 -O2 -ferror-limit=50 \
  -D_REENTRANT -D__WINESRC__ -DWINE_UNIX_LIB -D__wasi__ \
  -ffunction-sections -fdata-sections \
  -mno-bulk-memory -mno-simd128 -mno-atomics \
  "${INC_FLAGS[@]}" \
  -c "$PRIM_C" -o "$OUT_DIR/primitives.o" 2>"$OUT_DIR/compile_stderr.log"
COMPILE_RC=$?
set -e

if [[ "$COMPILE_RC" -ne 0 ]]; then
  echo "=== FULL-TU COMPILE DIAGNOSTICS (rc=${COMPILE_RC}) ==="
  cat "$OUT_DIR/compile_stderr.log" | head -n 300
  python3 - "$OUT_DIR" "$WINE_COMMIT" "$PRIM_SHA" "$PRIM_LINES" "$COMPILE_RC" "$WINNT_ORIG_SHA" "$WINNT_PATCHED_SHA" <<'PY'
import json, pathlib, sys
out_dir = pathlib.Path(sys.argv[1])
report = {
    "schema": "kwfex.wine-win32u-full-tu.report.v1",
    "wine_commit": sys.argv[2],
    "status": "compile_blocked",
    "compile_rc": int(sys.argv[5]),
    "header_adaptations": [{
        "file": "include/winnt.h",
        "orig_sha256": sys.argv[6],
        "patched_sha256": sys.argv[7],
        "change": "Add #elif defined(__wasm32__) opaque CONTEXT struct + GetCurrentFiber/GetFiberData stubs for unknown-CPU guard",
    }],
    "tu_compiled": [],
    "tu_attempted": [{
        "file": "dlls/win32u/dibdrv/primitives.c",
        "sha256": sys.argv[3],
        "lines": int(sys.argv[4]),
    }],
    "linked_subset": [],
    "imported_dependencies": [],
    "actually_executed_coverage": [],
    "first_error_lines": (out_dir / "compile_stderr.log").read_text(errors="replace").splitlines()[:100],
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

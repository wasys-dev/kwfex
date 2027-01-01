#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Reusable multi-TU Wine win32u/dibdrv Unix library Wasm builder (`libwine_dibdrv.a`).
# Parameterized by WINE_SRC_DIR / WINE_COMMIT so it retargets cleanly to C1's
# exact GE-Proton Wine source revision.
#
# ZERO hand-picked function extraction list. ZERO edits to any upstream .c file.
# ZERO fake success stubs. Reports truthfully:
#   - tu_compiled (full upstream .c TUs compiled into libwine_dibdrv.a + SHA-256s)
#   - tu_blocked  (sibling TUs that hit real missing upstream deps, with first error)
#   - linked_subset (exact functions retained after --gc-sections)
#   - imported_dependencies (exact Wasm imports remaining)
set -euo pipefail

: "${WINE_SRC_DIR:?WINE_SRC_DIR required}"
: "${OUT_DIR:?OUT_DIR required}"
WINE_COMMIT="${WINE_COMMIT:-unknown}"
ARCHIVE_NAME="${ARCHIVE_NAME:-libwine_dibdrv.a}"
WASM_NAME="${WASM_NAME:-kwfex_wine_win32u_dibdrv.wasm}"
CLANG="${CLANG:-clang-22}"
LLVM_AR="${LLVM_AR:-llvm-ar-22}"
WASM_LD="${WASM_LD:-wasm-ld-22}"
LLVM_NM="${LLVM_NM:-llvm-nm-22}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
FULL_TU_DIR="$(cd "$SCRIPT_DIR/../full-tu" && pwd)"

mkdir -p "$OUT_DIR/obj"

# Minimal reproducible target-ABI support for wasm32 in include/winnt.h (NEVER touches any .c file!).
WINNT_H="$WINE_SRC_DIR/include/winnt.h"
WINNT_ORIG_SHA="$(sha256sum "$WINNT_H" | awk '{print $1}')"
python3 - "$WINNT_H" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
text = p.read_text()
changed = False

slist_anchor = "NTSYSAPI PSLIST_ENTRY WINAPI RtlFirstEntrySList"
if slist_anchor in text and "/* WASYS_WASM32_SLIST */" not in text:
    slist_block = (
        "#if defined(__wasm32__) || defined(__wasm64__) /* WASYS_WASM32_SLIST */\n"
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
if "/* WASYS_WASM32_CONTEXT */" not in text and needle in text:
    idx = text.index(needle)
    else_idx = text.rfind("#else", 0, idx)
    if else_idx == -1:
        raise SystemExit("could not locate #else before CONTEXT #error in winnt.h")
    block = (
        "#elif defined(__wasm32__) || defined(__wasm64__) /* WASYS_WASM32_CONTEXT */\n"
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
PY
WINNT_PATCHED_SHA="$(sha256sum "$WINNT_H" | awk '{print $1}')"

INC_FLAGS=(
  -I"$FULL_TU_DIR"
  -I"$FULL_TU_DIR/syscompat"
  -I"$WINE_SRC_DIR/dlls/win32u"
  -I"$WINE_SRC_DIR/dlls/win32u/dibdrv"
  -I"$WINE_SRC_DIR/include"
  -I"$WINE_SRC_DIR/include/wine"
)
if [[ -n "${SYSROOT_INC:-}" ]]; then
  INC_FLAGS+=(-isystem "$SYSROOT_INC")
fi

# Compile ALL 5 dibdrv/*.c TUs + dib.c (owns get_default_color_table!).
CANDIDATES=(
  "dlls/win32u/dibdrv/primitives.c"
  "dlls/win32u/dibdrv/bitblt.c"
  "dlls/win32u/dibdrv/dc.c"
  "dlls/win32u/dibdrv/graphics.c"
  "dlls/win32u/dibdrv/objects.c"
  "dlls/win32u/dib.c"
)

COMPILED_OBJS=()
: > "$OUT_DIR/tu_results.tsv"

for rel in "${CANDIDATES[@]}"; do
  src="$WINE_SRC_DIR/$rel"
  base="$(basename "$rel" .c)"
  obj="$OUT_DIR/obj/${base}.o"
  log="$OUT_DIR/obj/${base}.stderr.log"
  sha="$(sha256sum "$src" | awk '{print $1}')"
  lines="$(wc -l < "$src" | tr -d ' ')"

  set +e
  "$CLANG" --target=wasm32-unknown-unknown -std=gnu11 -O2 -ferror-limit=30 \
    -D_REENTRANT -D__WINESRC__ -DWINE_UNIX_LIB -D__wasi__ \
    -ffunction-sections -fdata-sections \
    -mno-bulk-memory -mno-simd128 -mno-atomics \
    "${INC_FLAGS[@]}" \
    -c "$src" -o "$obj" 2>"$log"
  rc=$?
  set -e

  if [[ "$rc" -eq 0 ]]; then
    sz="$(wc -c < "$obj" | tr -d ' ')"
    echo "TU_OK   $rel lines=$lines bytes=$sz sha256=$sha"
    printf "ok\t%s\t%s\t%s\t%s\t%s\n" "$rel" "$sha" "$lines" "$sz" "" >> "$OUT_DIR/tu_results.tsv"
    COMPILED_OBJS+=("$obj")
    "$LLVM_NM" -u "$obj" > "$OUT_DIR/obj/${base}.undef.txt"
    "$LLVM_NM" --defined-only -g "$obj" > "$OUT_DIR/obj/${base}.globals.txt"
    echo "  undefs($(wc -l < "$OUT_DIR/obj/${base}.undef.txt" | tr -d ' ')): $(tr '\n' ' ' < "$OUT_DIR/obj/${base}.undef.txt")"
  else
    first_err="$(grep -m1 'error:' "$log" || head -n 1 "$log" || true)"
    echo "TU_FAIL $rel rc=$rc first_err=$first_err"
    printf "fail\t%s\t%s\t%s\t0\t%s\n" "$rel" "$sha" "$lines" "$first_err" >> "$OUT_DIR/tu_results.tsv"
  fi
done

# Build reusable static archive from all cleanly compiled unmodified upstream TUs!
"$LLVM_AR" rcs "$OUT_DIR/$ARCHIVE_NAME" "${COMPILED_OBJS[@]}"
echo "LIBWINE_DIBDRV_A_BYTES=$(wc -c < "$OUT_DIR/$ARCHIVE_NAME" | tr -d ' ')"
echo "ARCHIVE_NAME=$ARCHIVE_NAME"

# Check whether dib.c compiled cleanly (gives real get_default_color_table!).
ADAPTER_EXTRA=()
if [[ -f "$OUT_DIR/obj/dib.o" ]]; then
  ADAPTER_EXTRA+=(-DKWFEX_HAS_REAL_COLOR_TABLE)
fi

"$CLANG" --target=wasm32-unknown-unknown -std=gnu11 -O2 -ferror-limit=30 \
  -D_REENTRANT -D__WINESRC__ -DWINE_UNIX_LIB -D__wasi__ \
  -ffunction-sections -fdata-sections \
  -mno-bulk-memory -mno-simd128 -mno-atomics \
  "${INC_FLAGS[@]}" -I"$SCRIPT_DIR/.." "${ADAPTER_EXTRA[@]}" \
  -c "$SCRIPT_DIR/dibdrv_wasm_adapter.c" -o "$OUT_DIR/obj/dibdrv_wasm_adapter.o"

# Note: Link ONLY the required TUs from archive via normal archive resolution + --gc-sections.
# Strictly report ANY remaining real imports (zero fake success stubs!).
EXPORT_FLAGS=(
  --export=kwfex_dib_src_ptr
  --export=kwfex_dib_dst_ptr
  --export=kwfex_dib_rects_ptr
  --export=kwfex_dib_req_ptr
  --export=kwfex_dib_call_count
  --export=kwfex_dib_last_status
  --export=kwfex_dib_funcs_8888_ptr
  --export=kwfex_dib_funcs_32_ptr
  --export=kwfex_dib_dispatch_blend
  --export=kwfex_dib_solid_rects_8888
  --export=kwfex_dib_copy_rect_8888
  --export=kwfex_dib_solid_rects_bpp
  --export=kwfex_dib_copy_rect_bpp
  --export=kwfex_dib_rop_out_ptr
  --export=kwfex_dib_get_rop_codes
)
if [[ -f "$OUT_DIR/obj/dib.o" ]]; then
  EXPORT_FLAGS+=(--export=kwfex_dib_get_default_color_table)
fi

# Strictly NO --allow-undefined: proves ZERO external imports for linked multi-TU dibdrv ops!
"$WASM_LD" --no-entry --gc-sections --export-memory \
  -z stack-size=65536 --initial-memory=2621440 \
  "${EXPORT_FLAGS[@]}" \
  "$OUT_DIR/obj/dibdrv_wasm_adapter.o" "$OUT_DIR/$ARCHIVE_NAME" \
  -o "$OUT_DIR/$WASM_NAME"

wasm-validate "$OUT_DIR/$WASM_NAME"
echo "DIBDRV_WASM_VALIDATE_OK=1"

wasm-objdump -x "$OUT_DIR/$WASM_NAME" > "$OUT_DIR/dibdrv_objdump.txt"
echo "=== DIBDRV WASM IMPORTS ==="
awk '/^Import\[/{f=1} f{print} /^Function\[/{f=0}' "$OUT_DIR/dibdrv_objdump.txt" || true

# Build full upstream `primitive_funcs` vtable component (all 8 tables: 8888, 32, 24, 555, 16, 8, 4, 1) — ZERO imports!
FULL_PRIMS_WASM_NAME="${WASM_NAME%.wasm}_full_prims.wasm"
"$CLANG" --target=wasm32-unknown-unknown -std=gnu11 -O2 -ferror-limit=30 \
  -D_REENTRANT -D__WINESRC__ -DWINE_UNIX_LIB -D__wasi__ \
  -ffunction-sections -fdata-sections \
  -mno-bulk-memory -mno-simd128 -mno-atomics \
  "${INC_FLAGS[@]}" -I"$SCRIPT_DIR/.." "${ADAPTER_EXTRA[@]}" \
  -c "$SCRIPT_DIR/dibdrv_full_prims_adapter.c" -o "$OUT_DIR/obj/dibdrv_full_prims_adapter.o"
"$WASM_LD" --no-entry --gc-sections --export-memory \
  -z stack-size=65536 --initial-memory=2621440 \
  --export=kwfex_dib_src_ptr \
  --export=kwfex_dib_dst_ptr \
  --export=kwfex_dib_rects_ptr \
  --export=kwfex_dib_req_ptr \
  --export=kwfex_dib_rop_out_ptr \
  --export=kwfex_dib_call_count \
  --export=kwfex_dib_last_status \
  --export=kwfex_dib_table_count \
  --export=kwfex_dib_struct_size \
  --export=kwfex_dib_funcs_table_ptr \
  --export=kwfex_dib_funcs_8888_ptr \
  --export=kwfex_dib_funcs_32_ptr \
  --export=kwfex_dib_funcs_24_ptr \
  --export=kwfex_dib_funcs_555_ptr \
  --export=kwfex_dib_funcs_16_ptr \
  --export=kwfex_dib_funcs_8_ptr \
  --export=kwfex_dib_funcs_4_ptr \
  --export=kwfex_dib_funcs_1_ptr \
  --export=kwfex_dib_fp_solid_rects \
  --export=kwfex_dib_fp_copy_rect \
  --export=kwfex_dib_fp_blend_rects \
  --export=kwfex_dib_fp_get_rop_codes \
  --export=kwfex_dib_fp_get_default_color_table \
  "$OUT_DIR/obj/dibdrv_full_prims_adapter.o" "$OUT_DIR/$ARCHIVE_NAME" \
  -o "$OUT_DIR/$FULL_PRIMS_WASM_NAME"
wasm-validate "$OUT_DIR/$FULL_PRIMS_WASM_NAME"
wasm-objdump -x "$OUT_DIR/$FULL_PRIMS_WASM_NAME" > "$OUT_DIR/dibdrv_full_prims_objdump.txt"

# Audit --gc-sections retained vs dropped functions + exact dibdrv.h primitive_funcs members + dc.c deps!
python3 - "$OUT_DIR" "$WINE_SRC_DIR" "$WASM_NAME" "$FULL_PRIMS_WASM_NAME" <<'PY'
import json, pathlib, re, sys
out_dir, wine_dir = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
def parse_objdump(p):
    txt = p.read_text()
    imps, funcs = [], []
    in_i = in_c = False
    for line in txt.splitlines():
        if line.startswith("Import["): in_i = True; continue
        if in_i:
            if line.startswith(" - "): imps.append(line[3:].strip())
            elif line and not line.startswith(" "): in_i = False
        if line.startswith("Code["): in_c = True; continue
        if in_c:
            if line.startswith(" - func["):
                m = re.search(r"<([^>]+)>", line)
                funcs.append(m.group(1) if m else line.strip())
            elif line and not line.startswith(" "): in_c = False
    return imps, funcs
d_imps, d_funcs = parse_objdump(out_dir / "dibdrv_objdump.txt")
f_imps, f_funcs = parse_objdump(out_dir / "dibdrv_full_prims_objdump.txt")
assert len(f_imps) == 0, f"full_prims.wasm must have 0 imports, got {f_imps}"
prim_globals_p = out_dir / "obj/primitives.globals.txt"
prim_globals = [l.split()[-1] for l in prim_globals_p.read_text().splitlines() if l.strip()] if prim_globals_p.exists() else []
dc_undef_p = out_dir / "obj/dc.undef.txt"
dc_undefs = [l.split()[-1] for l in dc_undef_p.read_text().splitlines() if l.strip()] if dc_undef_p.exists() else []
dibdrv_h = (wine_dir / "dlls/win32u/dibdrv/dibdrv.h").read_text()
m_pf = re.search(r"typedef\s+struct(?:\s+\w+)?\s*\{([^}]+)\}\s*primitive_funcs\s*;", dibdrv_h, re.S)
if not m_pf:
    m_pf = re.search(r"\bstruct\s+primitive_funcs\s*\{([^}]+)\}\s*;", dibdrv_h, re.S)
pf_fields = [l.strip() for l in m_pf.group(1).splitlines() if l.strip() and not l.strip().startswith("/*")] if m_pf else []
audit = {
    "schema": "kwfex.dibdrv-gc-audit.v1",
    "demo_wasm": {"file": sys.argv[3], "bytes": (out_dir / sys.argv[3]).stat().st_size, "retained_funcs": len(d_funcs), "imports": len(d_imps)},
    "full_prims_wasm": {"file": sys.argv[4], "bytes": (out_dir / sys.argv[4]).stat().st_size, "retained_funcs": len(f_funcs), "imports": len(f_imps)},
    "retained_delta": len(f_funcs) - len(d_funcs),
    "dc_compiled": dc_undef_p.exists(),
    "primitives_globals": prim_globals,
    "primitive_funcs_fields": pf_fields,
    "dc_undef_count": len(dc_undefs),
    "dc_undefs": dc_undefs,
    "added_in_full_prims": sorted(set(f_funcs) - set(d_funcs)),
}
(out_dir / "dibdrv-gc-audit.json").write_text(json.dumps(audit, indent=2) + "\n")
print(f"DIBDRV_GC_AUDIT demo_funcs={len(d_funcs)} full_prims_funcs={len(f_funcs)} delta=+{len(f_funcs)-len(d_funcs)} demo_bytes={audit['demo_wasm']['bytes']} full_prims_bytes={audit['full_prims_wasm']['bytes']} imports={len(f_imps)} pf_fields={len(pf_fields)} dc_undefs={len(dc_undefs)}")
PY

# Write truthful multi-TU report JSON.
python3 - "$OUT_DIR" "$WINE_COMMIT" "$WINNT_ORIG_SHA" "$WINNT_PATCHED_SHA" "$ARCHIVE_NAME" "$WASM_NAME" <<'PY'
import json, pathlib, re, sys
out_dir = pathlib.Path(sys.argv[1])
archive_name, wasm_name = sys.argv[5], sys.argv[6]
compiled, blocked = [], []
for line in (out_dir / "tu_results.tsv").read_text().splitlines():
    status, rel, sha, lines, sz, err = line.split("\t", 5)
    if status == "ok":
        compiled.append({"file": rel, "sha256": sha, "lines": int(lines), "object_bytes": int(sz)})
    else:
        blocked.append({"file": rel, "sha256": sha, "lines": int(lines), "first_error": err})

objdump = (out_dir / "dibdrv_objdump.txt").read_text()
imports, linked_funcs = [], []
in_imp = in_code = False
for line in objdump.splitlines():
    if line.startswith("Import["): in_imp = True; continue
    if in_imp:
        if line.startswith(" - "): imports.append(line[3:].strip())
        elif line and not line.startswith(" "): in_imp = False
    if line.startswith("Code["): in_code = True; continue
    if in_code:
        if line.startswith(" - func["):
            m = re.search(r"<([^>]+)>", line)
            linked_funcs.append(m.group(1) if m else line.strip())
        elif line and not line.startswith(" "): in_code = False

report = {
    "schema": "kwfex.wine-win32u-dibdrv-lib.report.v1",
    "wine_commit": sys.argv[2],
    "header_adaptations": [{
        "file": "include/winnt.h",
        "orig_sha256": sys.argv[3],
        "patched_sha256": sys.argv[4],
        "change": "Add #if defined(__wasm32__) SLIST_ENTRY/SLIST_HEADER and #elif defined(__wasm32__) opaque CONTEXT guard",
    }],
    "tu_compiled": compiled,
    "tu_blocked": blocked,
    "archive": {
        "file": archive_name,
        "bytes": (out_dir / archive_name).stat().st_size,
    },
    "linked_wasm": {
        "file": wasm_name,
        "bytes": (out_dir / wasm_name).stat().st_size,
        "retained_function_count": len(linked_funcs),
    },
    "linked_subset": linked_funcs,
    "imported_dependencies": imports,
}
(out_dir / "dibdrv-lib-report.json").write_text(json.dumps(report, indent=2) + "\n")
print(f"DIBDRV_LIB_SUMMARY compiled_tus={len(compiled)} blocked_tus={len(blocked)} funcs_retained={len(linked_funcs)} imports={len(imports)} wasm_bytes={report['linked_wasm']['bytes']}")
PY

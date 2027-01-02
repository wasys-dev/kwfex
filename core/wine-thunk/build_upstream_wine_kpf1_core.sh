#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Single-tree source-to-source build of verbatim pinned upstream Wine 11.0
# (db11d0fe6a169c457e23d007e20404643d067aa8) primitives.c -> KPF1 192B wasm64
# module using ONLY core/guestva-llvm/ and core/fastmem-runtime/ (ZERO cross-PR
# artifact IDs, ZERO GPL/LGPL copied into repo!).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_DIR="${1:?usage: build_upstream_wine_kpf1_core.sh <out_dir> <libKwfexGuestVaFrontend.so>}"
PASS_SO="${2:?usage: build_upstream_wine_kpf1_core.sh <out_dir> <libKwfexGuestVaFrontend.so>}"
WINE_REF="db11d0fe6a169c457e23d007e20404643d067aa8"

mkdir -p "$OUT_DIR"

# 1. Fetch pinned upstream Wine 11.0 primitives.c + COPYING.LIB (zero LGPL in repo!)
curl -fsSL --max-time 45 \
  "https://raw.githubusercontent.com/wine-mirror/wine/${WINE_REF}/dlls/win32u/dibdrv/primitives.c" \
  -o "$OUT_DIR/primitives.c"
curl -fsSL --max-time 45 \
  "https://raw.githubusercontent.com/wine-mirror/wine/${WINE_REF}/COPYING.LIB" \
  -o "$OUT_DIR/WINE-COPYING.LIB"

# 2. Extract verbatim AS1-annotated subset (zero pixel math changes!)
python3 "${SCRIPT_DIR}/extract_wine_primitives_guestva.py" \
  "$OUT_DIR/primitives.c" "$OUT_DIR/WINE-COPYING.LIB" \
  "$OUT_DIR/wine-primitives-guestva.c" "$OUT_DIR/wine-source-provenance.json"

# 3. Compile upstream Wine primitives.c through freshly-built core/guestva-llvm pass
clang-22 --target=wasm64-unknown-unknown -std=c11 -ffreestanding -fno-builtin \
  -O1 -fno-discard-value-names -S -emit-llvm \
  "$OUT_DIR/wine-primitives-guestva.c" -o "$OUT_DIR/wine-primitives.ll"

# Generic post-vectorization cleanup (keep narrowed i16 chains intact entering
# loop-vectorize — running instcombine before LV re-widens i16 back to i32!).
opt-22 -verify-each -load-pass-plugin "$PASS_SO" \
  -mattr=+simd128 \
  -passes='ipsccp<func-spec>,cgscc(inline),function(simplifycfg),function(loop-simplify),function(loop-mssa(licm),loop(simple-loop-unswitch<nontrivial>),simplifycfg,loop-simplify),kwfex-guestva-hoist-page-slice-vector-packed,kwfex-guestva-hoist-private-invariant-loads,kwfex-guestva-enable-simd128,kwfex-narrow-div255,kwfex-narrow-u16-chain,function(loop-mssa(licm),loop(loop-idiom),loop-vectorize,instcombine<no-verify-fixpoint>,gvn,sccp,adce,dse,loop-mssa(licm))' \
  -S "$OUT_DIR/wine-primitives.ll" -o "$OUT_DIR/wine-simd-backing.ll" \
  2>"$OUT_DIR/wine-simd.log" || { tail -n 80 "$OUT_DIR/wine-simd.log" >&2; exit 1; }

KWFEX_GUESTVA_REPORT="$OUT_DIR/wine-simd-provenance.json" \
  opt-22 -verify-each -load-pass-plugin "$PASS_SO" \
  -passes=kwfex-guestva-lower -S "$OUT_DIR/wine-simd-backing.ll" \
  -o "$OUT_DIR/wine-simd-markers.ll" 2>"$OUT_DIR/wine-simd-lower.log"
grep -E 'KWFEX_GUESTVA_(AUTO_HOIST|BACKING_LOWERED|LOWERED|EXTENDED)|KWFEX_NARROW_.*SUMMARY' "$OUT_DIR/wine-simd.log" "$OUT_DIR/wine-simd-lower.log" | sed 's/^/WINE_LLVM /' || true
awk '/wrap\.slice\.fast\.hdr:/{f=1} f{print "WRAP_FAST " $0; if(++n>65) exit}' "$OUT_DIR/wine-simd-backing.ll" || true
awk '/for\.body22\.i\.cond|wrap\.slice\.req:/{f=1} f{print "WRAP_REQ " $0; if(++n>35) exit}' "$OUT_DIR/wine-simd-backing.ll" || true

clang-22 --target=wasm64-unknown-unknown -O2 -msimd128 \
  -fno-vectorize -fno-slp-vectorize \
  -c "$OUT_DIR/wine-simd-markers.ll" -o "$OUT_DIR/wine-primitives-simd.o"

# 4. Compile atomic KPF1 preflight wrapper through same freshly-built pass
clang-22 --target=wasm64-unknown-unknown -std=c11 -ffreestanding -fno-builtin \
  -O2 -Wall -Wextra -Werror -S -emit-llvm \
  "${SCRIPT_DIR}/wine_atomic_preflight_guestva.c" -o "$OUT_DIR/wine-preflight.ll"

KWFEX_GUESTVA_REPORT="$OUT_DIR/wine-preflight-provenance.json" \
  opt-22 -verify-each -load-pass-plugin "$PASS_SO" \
  -passes=kwfex-guestva-lower -S "$OUT_DIR/wine-preflight.ll" \
  -o "$OUT_DIR/wine-preflight-markers.ll" 2>"$OUT_DIR/wine-preflight-lower.log"

clang-22 --target=wasm64-unknown-unknown -O2 -Wall -Wextra -Werror \
  -c "$OUT_DIR/wine-preflight-markers.ll" -o "$OUT_DIR/wine-preflight.o"

# 5. Link KPF1 192B module & lower via freshly-built core/fastmem-runtime emitter
wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_wine_dib_prim_dispatch_v1 \
  --export=kwfex_c1_m1_dispatch_guard_v1 \
  --export=kwfex_c1_m1_solid_rects_8888 \
  --export=kwfex_c1_m1_copy_rect_8888 \
  --export=kwfex_c1_m1_blend_rects_8888 \
  "$OUT_DIR/wine-primitives-simd.o" "$OUT_DIR/wine-preflight.o" \
  -o "$OUT_DIR/wine-kpf1-placeholders.wasm"

node "${REPO_ROOT}/core/guestva-llvm/build_raw_guestva_hoisted.mjs" \
  "${REPO_ROOT}/core/fastmem-runtime/guestva_rewriter.mjs" \
  "$OUT_DIR/wine-kpf1-placeholders.wasm" "$OUT_DIR/wine-kpf1-marked.wasm"

node "${REPO_ROOT}/core/fastmem-runtime/guestva_inline_emitter.mjs" \
  "$OUT_DIR/wine-kpf1-marked.wasm" \
  --tlb-layout "${REPO_ROOT}/core/contracts/tlb_layout_v1.json" \
  --max-span-pages=16 --emit-page-slice --emit-write-probe-import --counters \
  --backing-min-pages 46 --backing-max-pages 32768 \
  --out-d "$OUT_DIR/wine-kpf1-core-up64.wasm" \
  --report "$OUT_DIR/emit-report-wine-kpf1-up64.json"

# 6. Validate with Node 26 WebAssembly.validate (memory64 + table64 + multi-memory)
node -e 'const fs=require("node:fs"); const b=fs.readFileSync(process.argv[1]); if (!WebAssembly.validate(b)) throw new Error("validate failed: "+process.argv[1]); console.log("WINE_KPF1_CORE_VALIDATE_OK bytes="+b.length);' \
  "$OUT_DIR/wine-kpf1-core-up64.wasm"

# 7. Emit full verifiable provenance chain (upstream SHA -> .o -> final .wasm -> export)
python3 - "$OUT_DIR" "$WINE_REF" <<'PY'
import hashlib, json, pathlib, sys
d = pathlib.Path(sys.argv[1])
ref = sys.argv[2]
def sha(name): return hashlib.sha256((d / name).read_bytes()).hexdigest()
prov = {
    "schema": "kwfex.wine-kpf1-core-provenance.v1",
    "upstream_wine_repo": "https://github.com/wine-mirror/wine",
    "upstream_wine_sha": ref,
    "upstream_license": "LGPL-2.1-or-later",
    "pixel_math_changes": 0,
    "single_tree_source_to_source": True,
    "external_cross_pr_artifacts": 0,
    "exported_entry": "kwfex_wine_dib_prim_dispatch_v1",
    "contract": "KPF1 (192 B)",
    "digests": {
        "primitives_c": sha("primitives.c"),
        "copying_lib": sha("WINE-COPYING.LIB"),
        "wine_primitives_simd_o": sha("wine-primitives-simd.o"),
        "wine_preflight_o": sha("wine-preflight.o"),
        "wine_kpf1_core_up64_wasm": sha("wine-kpf1-core-up64.wasm"),
    },
}
(d / "wine-kpf1-core-provenance.json").write_text(json.dumps(prov, indent=2) + "\n")
print("WINE_KPF1_CORE_PROVENANCE_OK wasm_sha=" + prov["digests"]["wine_kpf1_core_up64_wasm"][:16])
PY

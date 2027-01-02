#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Unified single-tree build orchestrator across ALL 4 converged layers:
#   1. core/guestva-llvm/     -> libKwfexGuestVaFrontend.so
#   2. core/fastmem-runtime/  -> e2e-up64.wasm + e2e-up32.wasm (+ parity & fault tests)
#   3. core/wine-thunk/       -> wine-kpf1-core-up64.wasm (+ resident dispatcher test)
#   4. core/freetype-thunk/   -> ft_core_up64.wasm (+ 64-glyph LP64 parity & fault tests)
#
# ZERO external cross-PR artifact downloads. Emits unified `core-manifest.json`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT="${1:-${RUNNER_TEMP:-/tmp}/kwfex_core_out}"
mkdir -p "$OUT"

# 1. core/guestva-llvm
"${SCRIPT_DIR}/guestva-llvm/build_pass.sh" "$OUT/libKwfexGuestVaFrontend.so"

# 2. core/fastmem-runtime E2E (UP64 + UP32)
clang-22 --target=wasm64-unknown-unknown -std=c11 -ffreestanding -fno-builtin \
  -O1 -fno-vectorize -fno-slp-vectorize -fno-discard-value-names \
  -Wall -Wextra -Werror -S -emit-llvm \
  "${SCRIPT_DIR}/fastmem-runtime/e2e_kernel.c" -o "$OUT/e2e.ll"
KWFEX_GUESTVA_REPORT="$OUT/e2e-llvm-provenance.json" \
  opt-22 -verify-each -load-pass-plugin "$OUT/libKwfexGuestVaFrontend.so" \
  -passes='function(loop-simplify),kwfex-guestva-hoist-page-slice,kwfex-guestva-lower' \
  -S "$OUT/e2e.ll" -o "$OUT/e2e-lowered.ll" 2>"$OUT/e2e-lowering.log"
grep -Eq 'KWFEX_GUESTVA_LOWERED .*guest_pointer_bits=64' "$OUT/e2e-lowering.log"
clang-22 --target=wasm64-unknown-unknown -c "$OUT/e2e-lowered.ll" -o "$OUT/e2e.o"
wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_core_fill_u32 \
  --export=kwfex_core_fill_ptr_u32 \
  --export=kwfex_core_copy_xor_u32 \
  --export=kwfex_core_atomic_fill_u32 \
  "$OUT/e2e.o" -o "$OUT/e2e-placeholders.wasm"
node "${SCRIPT_DIR}/guestva-llvm/build_raw_guestva_hoisted.mjs" \
  "${SCRIPT_DIR}/fastmem-runtime/guestva_rewriter.mjs" \
  "$OUT/e2e-placeholders.wasm" "$OUT/e2e-marked.wasm"
node "${SCRIPT_DIR}/fastmem-runtime/guestva_inline_emitter.mjs" "$OUT/e2e-marked.wasm" \
  --tlb-layout "${SCRIPT_DIR}/contracts/tlb_layout_v1.json" \
  --max-span-pages=16 --emit-page-slice --emit-write-probe-import --counters \
  --backing-min-pages 46 --backing-max-pages 32768 \
  --out-d "$OUT/e2e-up64.wasm" --report "$OUT/emit-report-up64.json"
node "${SCRIPT_DIR}/fastmem-runtime/guestva_inline_emitter.mjs" "$OUT/e2e-marked.wasm" \
  --tlb-layout "${SCRIPT_DIR}/contracts/tlb_layout_up32_v1.json" \
  --max-span-pages=16 --emit-page-slice --emit-write-probe-import --counters \
  --backing-min-pages 46 --backing-max-pages 32768 \
  --out-d "$OUT/e2e-up32.wasm" --report "$OUT/emit-report-up32.json"
node -e 'const fs=require("node:fs"); for (const p of process.argv.slice(1)) { const b=fs.readFileSync(p); if (!WebAssembly.validate(b)) throw new Error("validate failed: "+p); console.log("CORE_VALIDATE_OK", p, b.length); }' \
  "$OUT/e2e-up64.wasm" "$OUT/e2e-up32.wasm"
node "${SCRIPT_DIR}/fastmem-runtime/test_core_e2e.mjs" \
  "$OUT/e2e-up64.wasm" "$OUT/e2e-up32.wasm" "$OUT/core-converge-e2e.json"

# 3. core/wine-thunk (verbatim Wine 11.0 primitives.c -> KPF1 192B wasm64)
"${SCRIPT_DIR}/wine-thunk/build_upstream_wine_kpf1_core.sh" "$OUT/wine_kpf1" "$OUT/libKwfexGuestVaFrontend.so"
node "${SCRIPT_DIR}/wine-thunk/test_wine_kpf1_core.mjs" \
  "$OUT/wine_kpf1/wine-kpf1-core-up64.wasm" \
  "$OUT/wine_kpf1/wine-kpf1-core-provenance.json" \
  "$OUT/wine-kpf1-core-test.json"

# 3b. core/wine-thunk (verbatim Wine 11.0 6/6 dibdrv TUs -> KDF1 128B -> KPF1 192B)
: "${WINE_FULL_DIR:?WINE_FULL_DIR required (pinned wine-mirror/wine@db11d0fe sparse checkout)}"
"${SCRIPT_DIR}/wine-thunk/build_upstream_wine_dibdrv_core.sh" "$OUT/wine_dibdrv" "$WINE_FULL_DIR"
node "${SCRIPT_DIR}/wine-thunk/test_wine_dibdrv_e2e.mjs" \
  "$OUT/wine_dibdrv/wine-dibdrv-core-w64.wasm" \
  "$OUT/wine_kpf1/wine-kpf1-core-up64.wasm" \
  "$OUT/wine_dibdrv/wine-dibdrv-core-provenance.json" \
  "$OUT/wine-dibdrv-e2e-test.json"

# 4. core/freetype-thunk (real FreeType 2.13.3 -> LP64 wasm64)
FONT_TTF="/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
"${SCRIPT_DIR}/freetype-thunk/build_freetype_core.sh" "$OUT/ft_core" "$FONT_TTF" 32
node "${SCRIPT_DIR}/freetype-thunk/test_freetype_core.mjs" \
  "$OUT/ft_core/ft_core_up64.wasm" \
  "$OUT/ft_core/ft_core_oracle.json" \
  "$OUT/ft_core/ft-core-provenance.json" \
  "$FONT_TTF" \
  "$OUT/ft-core-test.json"

# 5. Generic SIMD hot-loop codegen audit (e2e-up64 + e2e-up64-simd + wine-kpf1-core-up64)
opt-22 -verify-each -load-pass-plugin "$OUT/libKwfexGuestVaFrontend.so" \
  -mattr=+simd128 \
  -passes='function(loop-simplify),kwfex-guestva-hoist-page-slice-vector-packed,kwfex-guestva-hoist-private-invariant-loads,kwfex-guestva-enable-simd128,function(loop-mssa(licm),loop(loop-idiom),loop-vectorize,instcombine<no-verify-fixpoint>,gvn,sccp,adce,dse,loop-mssa(licm)),kwfex-guestva-lower' \
  -S "$OUT/e2e.ll" -o "$OUT/e2e-simd-lowered.ll" 2>"$OUT/e2e-simd-lowering.log"
clang-22 --target=wasm64-unknown-unknown -O2 -msimd128 -fno-vectorize -fno-slp-vectorize \
  -c "$OUT/e2e-simd-lowered.ll" -o "$OUT/e2e-simd.o"
wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_core_fill_u32 \
  --export=kwfex_core_fill_ptr_u32 \
  --export=kwfex_core_copy_xor_u32 \
  --export=kwfex_core_atomic_fill_u32 \
  "$OUT/e2e-simd.o" -o "$OUT/e2e-simd-placeholders.wasm"
node "${SCRIPT_DIR}/guestva-llvm/build_raw_guestva_hoisted.mjs" \
  "${SCRIPT_DIR}/fastmem-runtime/guestva_rewriter.mjs" \
  "$OUT/e2e-simd-placeholders.wasm" "$OUT/e2e-simd-marked.wasm"
node "${SCRIPT_DIR}/fastmem-runtime/guestva_inline_emitter.mjs" "$OUT/e2e-simd-marked.wasm" \
  --tlb-layout "${SCRIPT_DIR}/contracts/tlb_layout_v1.json" \
  --max-span-pages=16 --emit-page-slice --emit-write-probe-import --counters \
  --backing-min-pages 46 --backing-max-pages 32768 \
  --out-d "$OUT/e2e-up64-simd.wasm" --report "$OUT/emit-report-up64-simd.json"
# G.26 replaced 16 redundant byte_split div255 fallbacks in blend_rects_8888 with exact 4-op i16x8
# shifts (i32x4: 154->82, bytes: 40853->40567, fewer redundant i16x8 icmp/add/and -> i16x8=146).
node "${SCRIPT_DIR}/guestva-llvm/audit_simd_loop_codegen.mjs" --bench \
  --assert-inner-vec-calls-zero \
  --min-i16x8 "wine-kpf1-core-up64.wasm=140" \
  --map "e2e-up64.wasm=$OUT/emit-report-up64.json" \
  --map "e2e-up64-simd.wasm=$OUT/emit-report-up64-simd.json" \
  --map "wine-kpf1-core-up64.wasm=$OUT/wine_kpf1/emit-report-wine-kpf1-up64.json" \
  "$OUT/e2e-up64.wasm" "$OUT/e2e-up64-simd.wasm" "$OUT/wine_kpf1/wine-kpf1-core-up64.wasm" \
  --out "$OUT/simd-loop-codegen-audit.json"

# 6. Unified core-manifest.json
python3 - "$OUT" "$(git -C "$REPO_ROOT" rev-parse HEAD)" <<'PY'
import hashlib, json, pathlib, sys
out = pathlib.Path(sys.argv[1])
commit = sys.argv[2]
def sha(rel):
    p = out / rel
    return {"path": rel, "bytes": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}

manifest = {
    "schema": "kwfex.agy-core-manifest.v1",
    "commit": commit,
    "singleTreeSourceToSource": True,
    "externalCrossPrArtifacts": 0,
    "evidenceLabel": "v8_mock_tlb_only",
    "liveLinuxIntegration": False,
    "layers": {
        "guestva_llvm": sha("libKwfexGuestVaFrontend.so"),
        "fastmem_e2e_up64": sha("e2e-up64.wasm"),
        "fastmem_e2e_up32": sha("e2e-up32.wasm"),
        "wine_kpf1_core_up64": sha("wine_kpf1/wine-kpf1-core-up64.wasm"),
        "wine_dibdrv_core_w64": sha("wine_dibdrv/wine-dibdrv-core-w64.wasm"),
        "freetype_core_up64": sha("ft_core/ft_core_up64.wasm"),
    },
    "provenance": {
        "wine_kpf1": json.loads((out / "wine_kpf1/wine-kpf1-core-provenance.json").read_text()),
        "wine_dibdrv": json.loads((out / "wine_dibdrv/wine-dibdrv-core-provenance.json").read_text()),
        "freetype": json.loads((out / "ft_core/ft-core-provenance.json").read_text()),
    },
}
(out / "core-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
print("AGY_CORE_MANIFEST_OK commit=" + commit[:12] + " layers=6 cross_pr_artifacts=0")
PY
(cd "$OUT" && find . -maxdepth 2 -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)

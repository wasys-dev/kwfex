#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Builds all 3 apples-to-apples benchmark modules on `agy/llvm-auto-mem1-simd`:
#   (a) wine-kpf1-core-up64.wasm  — #119 baseline (LLVM Auto-SIMD + inline TLB)
#   (b) wine-kpf1-mem1-simd.wasm  — NEW zero-copy multi-memory mem1 verbatim Wine 11.0 LLVM Auto-SIMD
#   (c) hand-simd128-ref.wasm     — Hand-written SIMD128 mem1 reference (speed-of-light bar)
# ZERO cross-PR artifact downloads. ZERO GPL/LGPL copied into repo.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT="${1:-${RUNNER_TEMP:-/tmp}/kwfex_mem1_simd_out}"
mkdir -p "$OUT/wine_kpf1" "$OUT/mem1" "$OUT/hand"

# 1. Build LLVM GuestVA frontend pass
"${REPO_ROOT}/core/guestva-llvm/build_pass.sh" "$OUT/libKwfexGuestVaFrontend.so"

# 2. (a) Build #119 baseline (wine-kpf1-core-up64.wasm) + fetches pinned Wine 11.0 primitives.c
"${SCRIPT_DIR}/build_upstream_wine_kpf1_core.sh" "$OUT/wine_kpf1" "$OUT/libKwfexGuestVaFrontend.so"

# 3. (b) Build NEW zero-copy multi-memory mem1 verbatim Wine 11.0 LLVM Auto-SIMD (O3 + 2-slot MRU + mixed hash)
clang-22 --target=wasm64-unknown-unknown -std=c11 -O3 -msimd128 -ffreestanding -fno-builtin \
  -Wall -Wextra -Werror -c "${SCRIPT_DIR}/wine_mem1_runtime_helpers.c" \
  -o "$OUT/mem1/wine_mem1_runtime_helpers.o"

# Also build (b) with clang-22 -O3 backend ISel/regalloc + up-fault-unwind single-read copy guard
# (identical LLVM pixel math, zero pixel math changes; synchronous UP binding unwinds on fault!)
KWFEX_GUESTVA_PROBE_PROFILE=up-fault-unwind \
  opt-22 -verify-each -load-pass-plugin "$OUT/libKwfexGuestVaFrontend.so" \
  -passes=kwfex-guestva-lower -S "$OUT/wine_kpf1/wine-simd-backing.ll" \
  -o "$OUT/mem1/wine-simd-up-markers.ll" 2>"$OUT/mem1/wine-simd-up-lower.log"
clang-22 --target=wasm64-unknown-unknown -O3 -msimd128 -fno-vectorize -fno-slp-vectorize \
  -c "$OUT/mem1/wine-simd-up-markers.ll" -o "$OUT/mem1/wine-primitives-simd-o3.o"

wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_mem1_dispatch_v1 \
  --export=kwfex_mem1_cache_reset \
  --export=kwfex_mem1_bind_dtlb \
  --export=kwfex_mem1_dtlb_reset_stats \
  --export=kwfex_mem1_dtlb_stats_ptr \
  --export=kwfex_mem1_page_slice_read_span \
  --export=kwfex_mem1_page_slice_write_span \
  --export=kwfex_mem1_page_slice_rw_span \
  --export=kwfex_mem1_fill_u32 \
  --export=kwfex_mem1_blend_32_runtime_alpha \
  --export=kwfex_mem1_solid_16 \
  --export=kwfex_mem1_solid_24 \
  --export=kwfex_mem1_copy_rect_16 \
  --export=kwfex_mem1_copy_rect_24 \
  --export=kwfex_mem1_blend_555_runtime_alpha \
  --export=kwfex_mem1_blend_565_runtime_alpha \
  --export=kwfex_wine_dib_prim_dispatch_v1 \
  --export=kwfex_c1_m1_dispatch_guard_v1 \
  "$OUT/mem1/wine-primitives-simd-o3.o" \
  "$OUT/wine_kpf1/wine-preflight.o" \
  "$OUT/mem1/wine_mem1_runtime_helpers.o" \
  -o "$OUT/mem1/wine-kpf1-mem1-pre.wasm"

node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
  --in "$OUT/mem1/wine-kpf1-mem1-pre.wasm" \
  --out "$OUT/mem1/wine-kpf1-mem1-simd.wasm" \
  --require-mem0-copy 1

# 3b. Build (b2) interleave=2 variant (8 px/iter = 2x VF8) for apples-to-apples CI comparison!
opt-22 -verify-each -load-pass-plugin "$OUT/libKwfexGuestVaFrontend.so" \
  -mattr=+simd128 -force-vector-interleave=2 \
  -passes='ipsccp<func-spec>,cgscc(inline),function(simplifycfg),function(loop-simplify),function(loop-mssa(licm),loop(simple-loop-unswitch<nontrivial>),simplifycfg,loop-simplify),kwfex-guestva-hoist-page-slice-vector-packed,kwfex-guestva-hoist-private-invariant-loads,kwfex-guestva-enable-simd128,kwfex-narrow-div255,kwfex-narrow-u16-chain,function(loop-mssa(licm),loop(loop-idiom),loop-vectorize,instcombine<no-verify-fixpoint>,gvn,sccp,adce,dse,loop-mssa(licm))' \
  -S "$OUT/wine_kpf1/wine-primitives.ll" -o "$OUT/mem1/wine-simd-il2-backing.ll" \
  2>"$OUT/mem1/wine-simd-il2.log"
KWFEX_GUESTVA_PROBE_PROFILE=up-fault-unwind \
  opt-22 -verify-each -load-pass-plugin "$OUT/libKwfexGuestVaFrontend.so" \
  -passes=kwfex-guestva-lower -S "$OUT/mem1/wine-simd-il2-backing.ll" \
  -o "$OUT/mem1/wine-simd-il2-markers.ll" 2>"$OUT/mem1/wine-simd-il2-lower.log"
clang-22 --target=wasm64-unknown-unknown -O3 -msimd128 -fno-vectorize -fno-slp-vectorize \
  -c "$OUT/mem1/wine-simd-il2-markers.ll" -o "$OUT/mem1/wine-primitives-simd-il2.o"
wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_mem1_dispatch_v1 \
  --export=kwfex_mem1_cache_reset \
  --export=kwfex_mem1_bind_dtlb \
  --export=kwfex_mem1_dtlb_reset_stats \
  --export=kwfex_mem1_dtlb_stats_ptr \
  --export=kwfex_mem1_page_slice_read_span \
  --export=kwfex_mem1_page_slice_write_span \
  --export=kwfex_mem1_page_slice_rw_span \
  --export=kwfex_mem1_fill_u32 \
  --export=kwfex_mem1_blend_32_runtime_alpha \
  --export=kwfex_mem1_solid_16 \
  --export=kwfex_mem1_solid_24 \
  --export=kwfex_mem1_copy_rect_16 \
  --export=kwfex_mem1_copy_rect_24 \
  --export=kwfex_mem1_blend_555_runtime_alpha \
  --export=kwfex_mem1_blend_565_runtime_alpha \
  --export=kwfex_wine_dib_prim_dispatch_v1 \
  --export=kwfex_c1_m1_dispatch_guard_v1 \
  "$OUT/mem1/wine-primitives-simd-il2.o" \
  "$OUT/wine_kpf1/wine-preflight.o" \
  "$OUT/mem1/wine_mem1_runtime_helpers.o" \
  -o "$OUT/mem1/wine-kpf1-mem1-il2-pre.wasm"
node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
  --in "$OUT/mem1/wine-kpf1-mem1-il2-pre.wasm" \
  --out "$OUT/mem1/wine-kpf1-mem1-simd-il2.wasm" \
  --require-mem0-copy 1

# Audit SIMD hot-loop codegen (enforce inner_vec_calls=0, i16x8>=150!)
node "${REPO_ROOT}/core/guestva-llvm/audit_simd_loop_codegen.mjs" \
  --assert-inner-vec-calls-zero \
  --min-i16x8 "wine-kpf1-mem1-simd.wasm=150" \
  --min-i16x8 "wine-kpf1-mem1-simd-il2.wasm=150" \
  "$OUT/wine_kpf1/wine-kpf1-core-up64.wasm" \
  "$OUT/mem1/wine-kpf1-mem1-simd.wasm" \
  "$OUT/mem1/wine-kpf1-mem1-simd-il2.wasm" \
  --out "$OUT/simd-audit-mem1.json"

# 4. (c) Build hand-written SIMD128 mem1 reference
clang-22 --target=wasm64-unknown-unknown -std=c11 -O3 -msimd128 -ffreestanding -fno-builtin \
  -Wall -Wextra -Werror -c "${SCRIPT_DIR}/hand_simd128_ref.c" \
  -o "$OUT/hand/hand_simd128_ref.o"

wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=hand_solid_8888 \
  --export=hand_copy_8888 \
  --export=hand_blend_8888 \
  --export=hand_blend_8888_il2 \
  --export=hand_solid_8888_direct \
  --export=hand_copy_8888_direct \
  --export=hand_blend_8888_il1_direct \
  --export=hand_blend_8888_il2_direct \
  "$OUT/hand/hand_simd128_ref.o" \
  -o "$OUT/hand/hand-simd128-pre.wasm"

node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
  --in "$OUT/hand/hand-simd128-pre.wasm" \
  --out "$OUT/hand/hand-simd128-ref.wasm" \
  --require-i16x8-mul 1

# 5. Apples-to-apples parity, safety & timing benchmark (mem0 vs mem1-IL1 vs mem1-IL2 vs hand-SIMD128)
node "${SCRIPT_DIR}/bench_mem1_simd.mjs" \
  "$OUT/wine_kpf1/wine-kpf1-core-up64.wasm" \
  "$OUT/mem1/wine-kpf1-mem1-simd.wasm" \
  "$OUT/hand/hand-simd128-ref.wasm" \
  "$OUT/wine_kpf1/wine-kpf1-core-provenance.json" \
  "$OUT/mem1-simd-bench.json" \
  "$OUT/mem1/wine-kpf1-mem1-simd-il2.wasm"

# 6. Full 6/6 verbatim Wine 11.0 dibdrv TUs shifted to zero-copy mem1 + composed with wine-kpf1-mem1-simd.wasm
if [[ -n "${WINE_FULL_DIR:-}" ]]; then
  mkdir -p "$OUT/wine_dibdrv"
  "${SCRIPT_DIR}/build_upstream_wine_dibdrv_core.sh" "$OUT/wine_dibdrv" "$WINE_FULL_DIR"
  node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
    --in "$OUT/wine_dibdrv/wine-dibdrv-core-w64.wasm" \
    --out "$OUT/wine_dibdrv/wine-dibdrv-core-mem1-w64.wasm" \
    --passthrough-modules kwfex_win32u_trap,kwfex_lmm \
    --require-v128 0 \
    --require-i16x8-mul 0 \
    --require-mem0-copy 0
  node "${SCRIPT_DIR}/test_dibdrv_mem1_e2e.mjs" \
    "$OUT/wine_dibdrv/wine-dibdrv-core-mem1-w64.wasm" \
    "$OUT/mem1/wine-kpf1-mem1-simd.wasm" \
    "$OUT/wine_dibdrv/wine-dibdrv-core-provenance.json" \
    "$OUT/dibdrv-mem1-e2e.json"
fi

(cd "$OUT" && find . -maxdepth 2 -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)

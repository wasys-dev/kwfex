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

# 3. (b) Build NEW zero-copy multi-memory mem1 verbatim Wine 11.0 LLVM Auto-SIMD
clang-22 --target=wasm64-unknown-unknown -std=c11 -O2 -msimd128 -ffreestanding -fno-builtin \
  -Wall -Wextra -Werror -c "${SCRIPT_DIR}/wine_mem1_runtime_helpers.c" \
  -o "$OUT/mem1/wine_mem1_runtime_helpers.o"

wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_mem1_dispatch_v1 \
  --export=kwfex_mem1_cache_reset \
  --export=kwfex_mem1_page_slice_read_span \
  --export=kwfex_mem1_page_slice_write_span \
  --export=kwfex_mem1_page_slice_rw_span \
  --export=kwfex_mem1_fill_u32 \
  --export=kwfex_wine_dib_prim_dispatch_v1 \
  --export=kwfex_c1_m1_dispatch_guard_v1 \
  "$OUT/wine_kpf1/wine-primitives-simd.o" \
  "$OUT/wine_kpf1/wine-preflight.o" \
  "$OUT/mem1/wine_mem1_runtime_helpers.o" \
  -o "$OUT/mem1/wine-kpf1-mem1-pre.wasm"

node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
  --in "$OUT/mem1/wine-kpf1-mem1-pre.wasm" \
  --out "$OUT/mem1/wine-kpf1-mem1-simd.wasm"

# Audit SIMD hot-loop codegen (enforce inner_vec_calls=0, i16x8>=150!)
node "${REPO_ROOT}/core/guestva-llvm/audit_simd_loop_codegen.mjs" \
  --assert-inner-vec-calls-zero \
  --min-i16x8 "wine-kpf1-mem1-simd.wasm=150" \
  "$OUT/wine_kpf1/wine-kpf1-core-up64.wasm" \
  "$OUT/mem1/wine-kpf1-mem1-simd.wasm" \
  --out "$OUT/simd-audit-mem1.json"

# 4. (c) Build hand-written SIMD128 mem1 reference
clang-22 --target=wasm64-unknown-unknown -std=c11 -O3 -msimd128 -ffreestanding -fno-builtin \
  -Wall -Wextra -Werror -c "${SCRIPT_DIR}/hand_simd128_ref.c" \
  -o "$OUT/hand/hand_simd128_ref.o"

wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=hand_solid_8888 \
  --export=hand_copy_8888 \
  --export=hand_blend_8888 \
  "$OUT/hand/hand_simd128_ref.o" \
  -o "$OUT/hand/hand-simd128-pre.wasm"

node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
  --in "$OUT/hand/hand-simd128-pre.wasm" \
  --out "$OUT/hand/hand-simd128-ref.wasm" \
  --require-i16x8-mul 1

# 5. Apples-to-apples 3-way parity, safety & timing benchmark
node "${SCRIPT_DIR}/bench_mem1_simd.mjs" \
  "$OUT/wine_kpf1/wine-kpf1-core-up64.wasm" \
  "$OUT/mem1/wine-kpf1-mem1-simd.wasm" \
  "$OUT/hand/hand-simd128-ref.wasm" \
  "$OUT/wine_kpf1/wine-kpf1-core-provenance.json" \
  "$OUT/mem1-simd-bench.json"

(cd "$OUT" && find . -maxdepth 2 -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)

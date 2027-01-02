#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Builds apples-to-apples verbatim Wine 11.0 LLVM Auto-`mem1`-SIMD modules:
#   (a) wine-kpf1-mem1-js-baseline.wasm  — #123 JS page_slice host-call baseline
#   (b) wine-kpf1-mem1-inline-dtlb.wasm  — NEW In-Wasm Direct C2 DTLB on mem0 (0 JS host calls warm!)
# ZERO cross-PR artifact downloads. ZERO GPL/LGPL copied into repo.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
OUT="${1:-${RUNNER_TEMP:-/tmp}/kwfex_inline_dtlb_mem1_out}"
mkdir -p "$OUT/wine_kpf1" "$OUT/js_base" "$OUT/inline_dtlb"

# 1. Build LLVM GuestVA frontend pass
"${REPO_ROOT}/core/guestva-llvm/build_pass.sh" "$OUT/libKwfexGuestVaFrontend.so"

# 2. Fetch pinned Wine 11.0 primitives.c + compile verbatim LLVM Auto-SIMD IR
"${REPO_ROOT}/core/wine-thunk/build_upstream_wine_kpf1_core.sh" "$OUT/wine_kpf1" "$OUT/libKwfexGuestVaFrontend.so"

# Compile shared verbatim Wine 11.0 primitives.c object (identical IR, zero pixel math changes)
clang-22 --target=wasm64-unknown-unknown -O3 -msimd128 -fno-vectorize -fno-slp-vectorize \
  -c "$OUT/wine_kpf1/wine-simd-markers.ll" -o "$OUT/wine-primitives-simd-o3.o"

# 3. (a) Build #123 JS page_slice baseline
clang-22 --target=wasm64-unknown-unknown -std=c11 -O3 -msimd128 -ffreestanding -fno-builtin \
  -Wall -Wextra -Werror -c "${REPO_ROOT}/core/wine-thunk/wine_mem1_runtime_helpers.c" \
  -o "$OUT/js_base/wine_mem1_runtime_helpers.o"

wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_mem1_dispatch_v1 \
  --export=kwfex_mem1_cache_reset \
  --export=kwfex_mem1_page_slice_read_span \
  --export=kwfex_mem1_page_slice_write_span \
  --export=kwfex_mem1_page_slice_rw_span \
  --export=kwfex_mem1_fill_u32 \
  --export=kwfex_wine_dib_prim_dispatch_v1 \
  --export=kwfex_c1_m1_dispatch_guard_v1 \
  "$OUT/wine-primitives-simd-o3.o" \
  "$OUT/wine_kpf1/wine-preflight.o" \
  "$OUT/js_base/wine_mem1_runtime_helpers.o" \
  -o "$OUT/js_base/wine-kpf1-mem1-js-pre.wasm"

node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
  --in "$OUT/js_base/wine-kpf1-mem1-js-pre.wasm" \
  --out "$OUT/js_base/wine-kpf1-mem1-js-baseline.wasm" \
  --require-mem0-copy 1

# 4. (b) Build NEW In-Wasm Direct C2 DTLB module (IL=1, EXACT 5 imports preserved!)
clang-22 --target=wasm64-unknown-unknown -std=c11 -O3 -msimd128 -ffreestanding -fno-builtin \
  -Wall -Wextra -Werror -I"${SCRIPT_DIR}" \
  -c "${SCRIPT_DIR}/wine_mem1_inline_dtlb_helpers.c" \
  -o "$OUT/inline_dtlb/wine_mem1_inline_dtlb_helpers.o"

wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_mem1_dispatch_v1 \
  --export=kwfex_mem1_dispatch_batch_v1 \
  --export=kwfex_mem1_glyph_alpha8_v1 \
  --export=kwfex_mem1_glyph_subpixel_lcd_v1 \
  --export=kwfex_mem1_bind_dtlb \
  --export=kwfex_mem1_bind_gen \
  --export=kwfex_mem1_dtlb_get_gen_invalidations \
  --export=kwfex_mem1_bulk_fill_v1 \
  --export=kwfex_mem1_bulk_copy_v1 \
  --export=kwfex_mem1_bulk_rect_fill32_v1 \
  --export=kwfex_mem1_bulk_rect_copy_v1 \
  --export=kwfex_mem1_guest_atomic_fetch_add_u32_v1 \
  --export=kwfex_mem1_guest_atomic_cmpxchg_u32_v1 \
  --export=kwfex_mem1_dtlb_reset_stats \
  --export=kwfex_mem1_dtlb_get_stats \
  --export=kwfex_mem1_cache_reset \
  --export=kwfex_mem1_page_slice_read_span \
  --export=kwfex_mem1_page_slice_write_span \
  --export=kwfex_mem1_page_slice_rw_span \
  --export=kwfex_mem1_preflight_read_span \
  --export=kwfex_mem1_preflight_write_span \
  --export=kwfex_mem1_fill_u32 \
  --export=kwfex_wine_dib_prim_dispatch_v1 \
  --export=kwfex_c1_m1_dispatch_guard_v1 \
  "$OUT/wine-primitives-simd-o3.o" \
  "$OUT/wine_kpf1/wine-preflight.o" \
  "$OUT/inline_dtlb/wine_mem1_inline_dtlb_helpers.o" \
  -o "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb-pre.wasm"

node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
  --in "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb-pre.wasm" \
  --out "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb.wasm" \
  --require-mem0-copy 1

# 4b. Build IL=2 (-force-vector-interleave=2, 8 px/iter = 2x VF8) variants for #124 live Linux!
opt-22 -verify-each -load-pass-plugin "$OUT/libKwfexGuestVaFrontend.so" \
  -mattr=+simd128 -force-vector-interleave=2 \
  -passes='ipsccp<func-spec>,cgscc(inline),function(simplifycfg),function(loop-simplify),function(loop-mssa(licm),loop(simple-loop-unswitch<nontrivial>),simplifycfg,loop-simplify),kwfex-guestva-hoist-page-slice-vector-packed,kwfex-guestva-hoist-private-invariant-loads,kwfex-guestva-enable-simd128,kwfex-narrow-div255,kwfex-narrow-u16-chain,function(loop-mssa(licm),loop(loop-idiom),loop-vectorize,instcombine<no-verify-fixpoint>,gvn,sccp,adce,dse,loop-mssa(licm))' \
  -S "$OUT/wine_kpf1/wine-primitives.ll" -o "$OUT/wine_kpf1/wine-simd-il2-backing.ll" \
  2>"$OUT/wine_kpf1/wine-simd-il2.log"
opt-22 -verify-each -load-pass-plugin "$OUT/libKwfexGuestVaFrontend.so" \
  -passes=kwfex-guestva-lower -S "$OUT/wine_kpf1/wine-simd-il2-backing.ll" \
  -o "$OUT/wine_kpf1/wine-simd-il2-markers.ll" 2>"$OUT/wine_kpf1/wine-simd-il2-lower.log"
clang-22 --target=wasm64-unknown-unknown -O3 -msimd128 -fno-vectorize -fno-slp-vectorize \
  -c "$OUT/wine_kpf1/wine-simd-il2-markers.ll" -o "$OUT/wine-primitives-simd-il2.o"

wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_mem1_dispatch_v1 \
  --export=kwfex_mem1_cache_reset \
  --export=kwfex_mem1_page_slice_read_span \
  --export=kwfex_mem1_page_slice_write_span \
  --export=kwfex_mem1_page_slice_rw_span \
  --export=kwfex_mem1_fill_u32 \
  --export=kwfex_wine_dib_prim_dispatch_v1 \
  --export=kwfex_c1_m1_dispatch_guard_v1 \
  "$OUT/wine-primitives-simd-il2.o" \
  "$OUT/wine_kpf1/wine-preflight.o" \
  "$OUT/js_base/wine_mem1_runtime_helpers.o" \
  -o "$OUT/js_base/wine-kpf1-mem1-js-il2-pre.wasm"

node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
  --in "$OUT/js_base/wine-kpf1-mem1-js-il2-pre.wasm" \
  --out "$OUT/js_base/wine-kpf1-mem1-js-baseline-il2.wasm" \
  --require-mem0-copy 1

wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_mem1_dispatch_v1 \
  --export=kwfex_mem1_dispatch_batch_v1 \
  --export=kwfex_mem1_glyph_alpha8_v1 \
  --export=kwfex_mem1_glyph_subpixel_lcd_v1 \
  --export=kwfex_mem1_bind_dtlb \
  --export=kwfex_mem1_bind_gen \
  --export=kwfex_mem1_dtlb_get_gen_invalidations \
  --export=kwfex_mem1_bulk_fill_v1 \
  --export=kwfex_mem1_bulk_copy_v1 \
  --export=kwfex_mem1_bulk_rect_fill32_v1 \
  --export=kwfex_mem1_bulk_rect_copy_v1 \
  --export=kwfex_mem1_guest_atomic_fetch_add_u32_v1 \
  --export=kwfex_mem1_guest_atomic_cmpxchg_u32_v1 \
  --export=kwfex_mem1_dtlb_reset_stats \
  --export=kwfex_mem1_dtlb_get_stats \
  --export=kwfex_mem1_cache_reset \
  --export=kwfex_mem1_page_slice_read_span \
  --export=kwfex_mem1_page_slice_write_span \
  --export=kwfex_mem1_page_slice_rw_span \
  --export=kwfex_mem1_preflight_read_span \
  --export=kwfex_mem1_preflight_write_span \
  --export=kwfex_mem1_fill_u32 \
  --export=kwfex_wine_dib_prim_dispatch_v1 \
  --export=kwfex_c1_m1_dispatch_guard_v1 \
  "$OUT/wine-primitives-simd-il2.o" \
  "$OUT/wine_kpf1/wine-preflight.o" \
  "$OUT/inline_dtlb/wine_mem1_inline_dtlb_helpers.o" \
  -o "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb-il2-pre.wasm"

node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
  --in "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb-il2-pre.wasm" \
  --out "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb-il2.wasm" \
  --require-mem0-copy 1

# 5. Audit SIMD hot-loop codegen (enforce inner_vec_calls=0, IL=1 i16x8>=150, IL=2 i16x8>=300!)
node "${REPO_ROOT}/core/guestva-llvm/audit_simd_loop_codegen.mjs" \
  --assert-inner-vec-calls-zero \
  --min-i16x8 "wine-kpf1-mem1-js-baseline.wasm=150" \
  --min-i16x8 "wine-kpf1-mem1-inline-dtlb.wasm=150" \
  --min-i16x8 "wine-kpf1-mem1-js-baseline-il2.wasm=300" \
  --min-i16x8 "wine-kpf1-mem1-inline-dtlb-il2.wasm=300" \
  "$OUT/js_base/wine-kpf1-mem1-js-baseline.wasm" \
  "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb.wasm" \
  "$OUT/js_base/wine-kpf1-mem1-js-baseline-il2.wasm" \
  "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb-il2.wasm" \
  --out "$OUT/simd-audit-inline-dtlb.json"

# 5b. Build hand-written SIMD128 floor bar (benchmark comparison ONLY)
mkdir -p "$OUT/hand"
clang-22 --target=wasm64-unknown-unknown -std=c11 -O3 -msimd128 -ffreestanding -fno-builtin \
  -Wall -Wextra -Werror -c "${REPO_ROOT}/core/wine-thunk/hand_simd128_ref.c" \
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

# 5c. Stage F WAT/opcode audit (verify 0 call_indirect, opcode histogram, DTLB i64.load placement!)
wasm-objdump -d "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb-il2.wasm" > "$OUT/inline_dtlb_il2.wat"
CALL_IND=$(grep -c "call_indirect" "$OUT/inline_dtlb_il2.wat" || true)
I16X8_OPS=$(grep -c "i16x8\." "$OUT/inline_dtlb_il2.wat" || true)
I32X4_OPS=$(grep -c "i32x4\." "$OUT/inline_dtlb_il2.wat" || true)
I8X16_OPS=$(grep -c "i8x16\." "$OUT/inline_dtlb_il2.wat" || true)
V128_LD=$(grep -c "v128\.load" "$OUT/inline_dtlb_il2.wat" || true)
V128_ST=$(grep -c "v128\.store" "$OUT/inline_dtlb_il2.wat" || true)
I64_LD=$(grep -c "i64\.load" "$OUT/inline_dtlb_il2.wat" || true)
MEM_COPY0=$(grep -c "memory\.copy" "$OUT/inline_dtlb_il2.wat" || true)
MEM_FILL0=$(grep -c "memory\.fill" "$OUT/inline_dtlb_il2.wat" || true)
echo "WAT_AUDIT_IL2 call_indirect=${CALL_IND} i16x8=${I16X8_OPS} i32x4=${I32X4_OPS} i8x16=${I8X16_OPS} v128_ld=${V128_LD} v128_st=${V128_ST} i64_ld=${I64_LD} mem_copy=${MEM_COPY0} mem_fill=${MEM_FILL0}"
# Stage J: dump LLVM hoist/narrow lines for blend_rects_8888 (af=1 vs af=0 diagnosis)
grep -E "blend_rects_8888|KWFEX_NARROW_DIV255_SUMMARY|KWFEX_NARROW_U16_CHAIN_SUMMARY|KWFEX_GUESTVA_AUTO_HOIST_INNER fn=blend" "$OUT/wine_kpf1/wine-simd-il2.log" | head -n 30 || true
test "$CALL_IND" -eq 0
test "$MEM_COPY0" -ge 1
test "$MEM_FILL0" -ge 1
rm -f "$OUT/inline_dtlb_il2.wat"

# 6. Adversarial V8 parity, safety & 5-trial [min..max] timing benchmark (`v8_mock_tlb_only`)
node "${SCRIPT_DIR}/test_inline_dtlb_mem1.mjs" \
  "$OUT/js_base/wine-kpf1-mem1-js-baseline.wasm" \
  "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb.wasm" \
  "$OUT/wine_kpf1/wine-kpf1-core-provenance.json" \
  "$OUT/inline-dtlb-mem1-report.json" \
  "$OUT/js_base/wine-kpf1-mem1-js-baseline-il2.wasm" \
  "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb-il2.wasm" \
  "$OUT/hand/hand-simd128-ref.wasm"

(cd "$OUT" && find . -maxdepth 2 -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)

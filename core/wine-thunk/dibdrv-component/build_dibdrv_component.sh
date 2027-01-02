#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Builds the single unified zero-copy multi-memory `mem1` Wine 11.0 `dib_driver`
# component (`wine-dibdrv-component-mem1.wasm`) linking:
#   - ALL 6/6 verbatim pinned Wine 11.0 dibdrv TUs (db11d0fe)
#   - LLVM auto-mem1-SIMD primitives (wine-primitives-simd-il2.o)
#   - Atomic KPF1 preflight (wine-preflight.o)
#   - Zero-copy mem1 page-slice cache helpers (wine_mem1_runtime_helpers.o)
#   - Pure-MIT region + KDF2 unified adapter (dibdrv_component_adapter.o)
# PLUS builds the native x86-64 verbatim Wine 11.0 `dibdrv` oracle from the
# exact same pinned Wine 11.0 sources and runs full 18-scenario bit-exact
# SHA-256 parity + fault-safety verification!
# ZERO GPL/LGPL copied into repo. ZERO cross-PR artifact downloads.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
THUNK_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${THUNK_DIR}/../.." && pwd)"
OUT="${1:?usage: build_dibdrv_component.sh <out_dir> <wine_full_dir>}"
WINE_DIR="${2:?usage: build_dibdrv_component.sh <out_dir> <wine_full_dir> [proton_wine_dir]}"
PROTON_WINE_DIR="${3:-}"
WINE_REF="db11d0fe6a169c457e23d007e20404643d067aa8"

mkdir -p "$OUT/kpf1" "$OUT/dibdrv_w64/obj" "$OUT/dibdrv_w64/w64_inc/sys" "$OUT/dibdrv_w64/full_tu/syscompat" "$OUT/native/obj" "$OUT/native/inc"

# 1. Build LLVM GuestVA frontend pass + verbatim primitives.c IL=2 auto-mem1-SIMD .o + preflight .o
"${REPO_ROOT}/core/guestva-llvm/build_pass.sh" "$OUT/libKwfexGuestVaFrontend.so"
"${THUNK_DIR}/build_upstream_wine_kpf1_core.sh" "$OUT/kpf1" "$OUT/libKwfexGuestVaFrontend.so"

opt-22 -verify-each -load-pass-plugin "$OUT/libKwfexGuestVaFrontend.so" \
  -mattr=+simd128 -force-vector-interleave=2 \
  -passes='ipsccp<func-spec>,cgscc(inline),function(simplifycfg),function(loop-simplify),function(loop-mssa(licm),loop(simple-loop-unswitch<nontrivial>),simplifycfg,loop-simplify),kwfex-guestva-hoist-page-slice-vector-packed,kwfex-guestva-hoist-private-invariant-loads,kwfex-guestva-enable-simd128,kwfex-narrow-div255,kwfex-narrow-u16-chain,function(loop-mssa(licm),loop(loop-idiom),loop-vectorize,instcombine<no-verify-fixpoint>,gvn,sccp,adce,dse,loop-mssa(licm))' \
  -S "$OUT/kpf1/wine-primitives.ll" -o "$OUT/kpf1/wine-simd-il2-backing.ll" \
  2>"$OUT/kpf1/wine-simd-il2.log"
opt-22 -verify-each -load-pass-plugin "$OUT/libKwfexGuestVaFrontend.so" \
  -passes=kwfex-guestva-lower -S "$OUT/kpf1/wine-simd-il2-backing.ll" \
  -o "$OUT/kpf1/wine-simd-il2-markers.ll" 2>"$OUT/kpf1/wine-simd-il2-lower.log"
clang-22 --target=wasm64-unknown-unknown -O3 -msimd128 -fno-vectorize -fno-slp-vectorize \
  -c "$OUT/kpf1/wine-simd-il2-markers.ll" -o "$OUT/kpf1/wine-primitives-simd-il2.o"

clang-22 --target=wasm64-unknown-unknown -std=c11 -O3 -msimd128 -ffreestanding -fno-builtin \
  -Wall -Wextra -Werror -c "${SCRIPT_DIR}/dibdrv_mem1_dtlb_helpers.c" \
  -o "$OUT/kpf1/wine_mem1_runtime_helpers.o"

# 2. Reuse build_upstream_wine_dibdrv_core.sh to patch winnt.h + compile ALL 6/6 verbatim Wine 11.0 TUs!
"${THUNK_DIR}/build_upstream_wine_dibdrv_core.sh" "$OUT/dibdrv_w64" "$WINE_DIR"

# 3. Compile unified component adapter (wasm64 LP64)
W64_FLAGS=(
  --target=wasm64-unknown-unknown -std=gnu11 -O2 -ferror-limit=20
  -D_REENTRANT -D__WINESRC__ -DWINE_UNIX_LIB -D_WIN64
  -ffunction-sections -fdata-sections -mno-bulk-memory -mno-simd128 -mno-atomics
  -I"$OUT/dibdrv_w64/full_tu" -I"$OUT/dibdrv_w64/full_tu/syscompat" -isystem "$OUT/dibdrv_w64/w64_inc"
  -I"$WINE_DIR/dlls/win32u" -I"$WINE_DIR/dlls/win32u/dibdrv"
  -I"$WINE_DIR/include" -I"$WINE_DIR/include/wine"
  -I"${REPO_ROOT}/core/contracts" -I"${SCRIPT_DIR}"
)
clang-22 "${W64_FLAGS[@]}" -c "${SCRIPT_DIR}/dibdrv_component_adapter.c" \
  -o "$OUT/dibdrv_w64/obj/component_adapter.o"

# 4. Audit for zero duplicate strong global symbols before linking unified component
echo "=== SYMBOL COLLISION AUDIT ==="
llvm-nm-22 --defined-only "$OUT/dibdrv_w64/obj/component_adapter.o" \
  "$OUT/kpf1/wine-primitives-simd-il2.o" "$OUT/kpf1/wine-preflight.o" \
  "$OUT/kpf1/wine_mem1_runtime_helpers.o" 2>/dev/null \
  | awk '$2 ~ /^[TD]$/ {print $3}' | sort | uniq -d | tee "$OUT/dup_syms.txt"
test ! -s "$OUT/dup_syms.txt" || { echo "FAIL: duplicate symbols detected!" >&2; exit 1; }
echo "SYMBOL_COLLISIONS=0"

# 5. Link ALL 6/6 Wine dibdrv TUs + LLVM auto-mem1-SIMD + preflight + helpers into ONE single wasm64 component!
wasm-ld-22 -mwasm64 --no-entry --gc-sections --allow-undefined --export-memory \
  -z stack-size=65536 --initial-memory=3145728 \
  --export=kwfex_comp_kdf2_hdr_ptr \
  --export=kwfex_comp_kdf2_cmds_ptr \
  --export=kwfex_comp_kdf2_result_ptr \
  --export=kwfex_comp_driver_ptr \
  --export=kwfex_comp_in_module_kpf1_calls \
  --export=kwfex_comp_mem0_pixel_ops \
  --export=kwfex_comp_clip_dedup_hits \
  --export=kwfex_comp_clip_dedup_reset \
  --export=kwfex_comp_reset_state \
  --export=kwfex_comp_kdf2_dispatch \
  --export=kwfex_mem1_dispatch_v1 \
  --export=kwfex_mem1_cache_reset \
  --export=kwfex_mem1_bind_dtlb \
  --export=kwfex_mem1_bind_dtlb_v2 \
  --export=kwfex_mem1_dtlb_stats_reset \
  --export=kwfex_mem1_dtlb_hits \
  --export=kwfex_mem1_dtlb_misses \
  --export=kwfex_mem1_dtlb_victim_hits \
  --export=kwfex_mem1_dtlb_get_asid_switches \
  --export=kwfex_mem1_dtlb_invalidate_range \
  --export=kwfex_mem1_dtlb_code_flag_blocked \
  --export=kwfex_mem1_dtlb_get_epoch \
  --export=kwfex_mem1_dtlb_set_epoch_for_test \
  --export=kwfex_mem1_bind_gen \
  --export=kwfex_mem1_bind_gen_v2 \
  --export=kwfex_mem1_dtlb_get_gen_invalidations \
  --export=kwfex_mem1_test_gen_word_addr \
  --export=kwfex_mem1_bulk_rect_copy_v1 \
  --export=__kwfex_gva_raw_load_u32 \
  --export=__kwfex_gva_raw_store_u32 \
  --export=kwfex_mem1_page_slice_read_span \
  --export=kwfex_mem1_page_slice_write_span \
  --export=kwfex_mem1_page_slice_rw_span \
  --export=kwfex_mem1_fill_u32 \
  --export=kwfex_wine_dib_prim_dispatch_v1 \
  --export=kwfex_c1_m1_dispatch_guard_v1 \
  "$OUT/dibdrv_w64/obj/component_adapter.o" \
  "$OUT/dibdrv_w64/libwine_dibdrv_w64.a" \
  "$OUT/kpf1/wine-primitives-simd-il2.o" \
  "$OUT/kpf1/wine-preflight.o" \
  "$OUT/kpf1/wine_mem1_runtime_helpers.o" \
  -o "$OUT/wine-dibdrv-component-mem1-pre.wasm"

# 6. Shift ALL private memory 0->1, insert guest RAM kwfex_guest_mem.memory at memidx=0,
#    inline ALL kwfex_mem1_raw.* directly to mem0 ops (copy_b2p=0 copy_p2b=0)!
node "${REPO_ROOT}/core/fastmem-runtime/patch_llvm_mem1.mjs" \
  --in "$OUT/wine-dibdrv-component-mem1-pre.wasm" \
  --out "$OUT/wine-dibdrv-component-mem1.wasm" \
  --passthrough-modules kwfex_win32u_trap \
  --require-v128 1 \
  --require-i16x8-mul 1 \
  --require-mem0-copy 1

# 7. Build native x86-64 verbatim Wine 11.0 dibdrv oracle from EXACT same pinned db11d0fe sources!
cat > "$OUT/native/inc/config.h" <<'H'
#ifndef __WINE_CONFIG_H
#define __WINE_CONFIG_H
#define HAVE_ASSERT_H 1
#define HAVE_CTYPE_H 1
#define HAVE_ERRNO_H 1
#define HAVE_FLOAT_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_LIMITS_H 1
#define HAVE_MATH_H 1
#define HAVE_STDARG_H 1
#define HAVE_STDBOOL_H 1
#define HAVE_STDDEF_H 1
#define HAVE_STDINT_H 1
#define HAVE_STDIO_H 1
#define HAVE_STDLIB_H 1
#define HAVE_STRING_H 1
#define SIZEOF_INT 4
#define SIZEOF_LONG 8
#define SIZEOF_LONG_LONG 8
#define SIZEOF_PTRDIFF_T 8
#define SIZEOF_SIZE_T 8
#define SIZEOF_VOID_P 8
#define PACKAGE_VERSION "11.0"
#define SOEXT ".so"
#define HAVE_ISFINITE 1
#define HAVE_ISNAN 1
#define HAVE_FLOOR 1
#define HAVE_CEIL 1
#define HAVE_ROUND 1
#define HAVE_RINT 1
#define HAVE_SQRT 1
#define HAVE_COPYSIGN 1
#endif
H
NAT_FLAGS=(
  -std=gnu11 -O2 -D_REENTRANT -D__WINESRC__ -DWINE_UNIX_LIB -D_WIN64
  -ffunction-sections -fdata-sections
  -I"$OUT/native/inc"
  -I"$WINE_DIR/dlls/win32u" -I"$WINE_DIR/dlls/win32u/dibdrv"
  -I"$WINE_DIR/include" -I"$WINE_DIR/include/wine"
  -I"${REPO_ROOT}/core/contracts" -I"${SCRIPT_DIR}"
)
TUS=(
  "dlls/win32u/dibdrv/primitives.c"
  "dlls/win32u/dibdrv/bitblt.c"
  "dlls/win32u/dibdrv/dc.c"
  "dlls/win32u/dibdrv/graphics.c"
  "dlls/win32u/dibdrv/objects.c"
  "dlls/win32u/dib.c"
)
NAT_OBJS=()
for rel in "${TUS[@]}"; do
  base="$(basename "$rel" .c)"
  obj="$OUT/native/obj/${base}.o"
  gcc "${NAT_FLAGS[@]}" -c "$WINE_DIR/$rel" -o "$obj"
  NAT_OBJS+=("$obj")
done
gcc "${NAT_FLAGS[@]}" -c "${SCRIPT_DIR}/dibdrv_component_adapter.c" -o "$OUT/native/obj/component_adapter.o"
gcc -O2 -Wl,--gc-sections "${NAT_FLAGS[@]}" \
  "$OUT/native/obj/component_adapter.o" "${NAT_OBJS[@]}" \
  -lm -lpthread -o "$OUT/dibdrv_native_oracle"
echo "NATIVE_ORACLE_BUILT=1"

# 8. Build & smoke-check live ABI 10 Linux KDF2 probe + win32u consumer (-Wall -Wextra -Werror)
echo "=== LIVE ABI 10 KDF2 PROBE ==="
gcc -std=c11 -O2 -Wall -Wextra -Werror -DKWFEX_COARSE_USE_C2_ENVELOPE -I"${SCRIPT_DIR}" \
  "${SCRIPT_DIR}/dibdrv_kdf2_live_probe.c" -o "$OUT/native/dibdrv_kdf2_live_probe"
"$OUT/native/dibdrv_kdf2_live_probe" --dump-req "$OUT/native/live_probe.req"

echo "=== KDF2 WIN32U CONSUMER SELFTEST ==="
gcc -std=c11 -O2 -Wall -Wextra -Werror -DKWFEX_COARSE_USE_C2_ENVELOPE \
  -I"${SCRIPT_DIR}" -I"${SCRIPT_DIR}/wine_integration" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_consumer.c" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_wine_glue.c" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_consumer_selftest.c" \
  -o "$OUT/native/kdf2_win32u_consumer_selftest"
"$OUT/native/kdf2_win32u_consumer_selftest" 2>"$OUT/native/kdf2_w32_stats.err"
cat "$OUT/native/kdf2_w32_stats.err"
grep -q '^KDF2_W32_FIRST_HIT ' "$OUT/native/kdf2_w32_stats.err"
test "$(grep -c '^KDF2_W32_STATS ' "$OUT/native/kdf2_w32_stats.err")" -eq 1
grep -q '^KDF2_W32_STATS .*lineto=1 rect=1 ellipse=1 roundrect=1 poly=1 grad=1$' "$OUT/native/kdf2_w32_stats.err"
nm -g --defined-only "$OUT/native/kdf2_win32u_consumer_selftest" | grep -qw kwfex_kdf2_w32_set_pre_flush_fn
echo "KDF2_W32_LOG_STATS_ATEXIT_OK"

echo "=== KDF2 REAL WINE 11.0 HEADER TYPECHECK + ROUNDTRIP ==="
gcc "${NAT_FLAGS[@]}" -Wall -Wextra -Wno-unused-parameter -Werror -I"${SCRIPT_DIR}/wine_integration" \
  -c "${SCRIPT_DIR}/wine_integration/kdf2_win32u_real_bridge.c" \
  -o "$OUT/native/obj/kdf2_win32u_real_bridge.o"
echo "KDF2_WINE11_REAL_HEADER_TYPECHECK_OK"
gcc "${NAT_FLAGS[@]}" -Wall -Wextra -Wno-unused-parameter -Werror -I"${SCRIPT_DIR}/wine_integration" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_consumer.c" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_wine_glue.c" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_real_bridge.c" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_real_bridge_test.c" \
  -o "$OUT/native/kdf2_win32u_real_bridge_test"
"$OUT/native/kdf2_win32u_real_bridge_test"

gcc "${NAT_FLAGS[@]}" -Wall -Wextra -Wno-unused-parameter -Werror -DKWFEX_COARSE_USE_C2_ENVELOPE \
  -DKDF2_E2E_FLAVOR='"WINE11"' -I"${SCRIPT_DIR}/wine_integration" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_consumer.c" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_wine_glue.c" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_real_bridge.c" \
  "${SCRIPT_DIR}/wine_integration/kdf2_win32u_c2_e2e_test.c" \
  -o "$OUT/native/kdf2_win32u_c2_e2e_wine11"
"$OUT/native/kdf2_win32u_c2_e2e_wine11"

if [ -n "$PROTON_WINE_DIR" ] && [ -d "$PROTON_WINE_DIR/include" ] && [ -d "$PROTON_WINE_DIR/dlls/win32u" ]; then
  echo "=== KDF2 REAL GE-PROTON11-20 HEADER TYPECHECK + C2 E2E ==="
  # Proton 1d4d61c6 redefines SEND_HWMSG_INJECTED (0x01 vs 1) between server_protocol.h & ntuser.h;
  # keep all real type/signature/pointer/return errors fatal!
  PROTON_FLAGS=(
    -std=gnu11 -O2 -D_REENTRANT -D__WINESRC__ -DWINE_UNIX_LIB -D_WIN64
    -Wall -Wextra -Wno-unused-parameter
    -Werror=implicit-function-declaration -Werror=incompatible-pointer-types
    -Werror=int-conversion -Werror=return-type -Werror=discarded-qualifiers
    -I"$OUT/native/inc"
    -I"$PROTON_WINE_DIR/dlls/win32u" -I"$PROTON_WINE_DIR/dlls/win32u/dibdrv"
    -I"$PROTON_WINE_DIR/include" -I"$PROTON_WINE_DIR/include/wine"
    -I"${REPO_ROOT}/core/contracts" -I"${SCRIPT_DIR}" -I"${SCRIPT_DIR}/wine_integration"
  )
  gcc "${PROTON_FLAGS[@]}" \
    -c "${SCRIPT_DIR}/wine_integration/kdf2_win32u_real_bridge.c" \
    -o "$OUT/native/obj/kdf2_win32u_real_bridge_proton.o"
  echo "KDF2_PROTON11_REAL_HEADER_TYPECHECK_OK"
  gcc "${PROTON_FLAGS[@]}" -DKWFEX_COARSE_USE_C2_ENVELOPE -DKDF2_E2E_FLAVOR='"PROTON11"' \
    "${SCRIPT_DIR}/wine_integration/kdf2_win32u_consumer.c" \
    "${SCRIPT_DIR}/wine_integration/kdf2_win32u_wine_glue.c" \
    "${SCRIPT_DIR}/wine_integration/kdf2_win32u_real_bridge.c" \
    "${SCRIPT_DIR}/wine_integration/kdf2_win32u_c2_e2e_test.c" \
    -o "$OUT/native/kdf2_win32u_c2_e2e_proton11"
  "$OUT/native/kdf2_win32u_c2_e2e_proton11"
fi

# Verify zero-fuzz patch apply against pinned Wine 11.0 (db11d0fe) and GE-Proton11-20 (1d4d61c6)
echo "=== WINE11 KDF2 HOOK PATCH CHECK + PATCHED TU COMPILE ==="
git -C "$WINE_DIR" apply --check "${SCRIPT_DIR}/wine_integration/win32u-dibdrv-kdf2-hook.patch"
echo "WINE11_KDF2_HOOK_PATCH_OK"
(
  git -C "$WINE_DIR" apply "${SCRIPT_DIR}/wine_integration/win32u-dibdrv-kdf2-hook.patch"
  trap 'git -C "$WINE_DIR" apply -R "${SCRIPT_DIR}/wine_integration/win32u-dibdrv-kdf2-hook.patch"' EXIT
  gcc "${NAT_FLAGS[@]}" -DKWFEX_KDF2_WIN32U_HOOK -c "$WINE_DIR/dlls/win32u/dibdrv/graphics.c" -o "$OUT/native/obj/graphics_kdf2_hook.o"
  gcc "${NAT_FLAGS[@]}" -DKWFEX_KDF2_WIN32U_HOOK -c "$WINE_DIR/dlls/win32u/dibdrv/bitblt.c" -o "$OUT/native/obj/bitblt_kdf2_hook.o"
  for sym in kwfex_kdf2_w32_hook_ellipse kwfex_kdf2_w32_hook_lineto kwfex_kdf2_w32_hook_polypolygon \
             kwfex_kdf2_w32_hook_rectangle kwfex_kdf2_w32_hook_roundrect kwfex_kdf2_w32_hook_gradientfill \
             kwfex_kdf2_w32_hook_patblt kwfex_kdf2_w32_hook_barrier_exttextout \
             kwfex_kdf2_w32_hook_barrier_coords kwfex_kdf2_w32_hook_barrier_blt; do
    nm -u "$OUT/native/obj/graphics_kdf2_hook.o" "$OUT/native/obj/bitblt_kdf2_hook.o" | grep -qw "$sym"
    nm -g --defined-only "$OUT/native/obj/kdf2_win32u_real_bridge.o" | grep -qw "$sym"
  done
)
echo "KDF2_WINE11_PATCHED_TU_COMPILE_OK tus=2 hooks=6"
if [ -n "$PROTON_WINE_DIR" ] && [ -d "$PROTON_WINE_DIR/dlls/win32u/dibdrv" ]; then
  echo "=== PROTON11 KDF2 HOOK PATCH CHECK ==="
  if git -C "$PROTON_WINE_DIR" apply --check "${SCRIPT_DIR}/wine_integration/win32u-dibdrv-kdf2-hook.patch"; then
    echo "PROTON11_KDF2_HOOK_PATCH_OK"
  else
    echo "PROTON11_KDF2_HOOK_PATCH_MISMATCH"
    for fn in dibdrv_LineTo dibdrv_Rectangle dibdrv_Ellipse dibdrv_RoundRect dibdrv_PolyPolygon dibdrv_GradientFill; do
      echo "--- proton $fn ---"
      grep -rn -A 12 "^[A-Za-z_0-9 *]*\b${fn}(" "$PROTON_WINE_DIR/dlls/win32u/dibdrv/" --include='*.c' || true
    done
    exit 1
  fi
  if [ -d "$PROTON_WINE_DIR/include" ] && [ -f "$OUT/native/obj/kdf2_win32u_real_bridge_proton.o" ]; then
    echo "=== PROTON11 PATCHED TU COMPILE ==="
    (
      git -C "$PROTON_WINE_DIR" apply "${SCRIPT_DIR}/wine_integration/win32u-dibdrv-kdf2-hook.patch"
      trap 'git -C "$PROTON_WINE_DIR" apply -R "${SCRIPT_DIR}/wine_integration/win32u-dibdrv-kdf2-hook.patch"' EXIT
      gcc "${PROTON_FLAGS[@]}" -DKWFEX_KDF2_WIN32U_HOOK -c "$PROTON_WINE_DIR/dlls/win32u/dibdrv/graphics.c" -o "$OUT/native/obj/graphics_kdf2_hook_proton.o"
      gcc "${PROTON_FLAGS[@]}" -DKWFEX_KDF2_WIN32U_HOOK -c "$PROTON_WINE_DIR/dlls/win32u/dibdrv/bitblt.c" -o "$OUT/native/obj/bitblt_kdf2_hook_proton.o"
      for sym in kwfex_kdf2_w32_hook_ellipse kwfex_kdf2_w32_hook_lineto kwfex_kdf2_w32_hook_polypolygon \
                 kwfex_kdf2_w32_hook_rectangle kwfex_kdf2_w32_hook_roundrect kwfex_kdf2_w32_hook_gradientfill \
                 kwfex_kdf2_w32_hook_patblt kwfex_kdf2_w32_hook_barrier_exttextout \
                 kwfex_kdf2_w32_hook_barrier_coords kwfex_kdf2_w32_hook_barrier_blt; do
        nm -u "$OUT/native/obj/graphics_kdf2_hook_proton.o" "$OUT/native/obj/bitblt_kdf2_hook_proton.o" | grep -qw "$sym"
        nm -g --defined-only "$OUT/native/obj/kdf2_win32u_real_bridge_proton.o" | grep -qw "$sym"
      done
    )
    echo "KDF2_PROTON11_PATCHED_TU_COMPILE_OK tus=2 hooks=6"
  fi
fi
# 9. Verify 33-scenario bit-exact SHA-256 parity + fault-safety + import audit + DTLB zero-JS!
node "${SCRIPT_DIR}/test_dibdrv_component_mem1.mjs" \
  "$OUT/wine-dibdrv-component-mem1.wasm" \
  "$OUT/dibdrv_native_oracle" \
  "$OUT/dibdrv_w64/wine-dibdrv-core-provenance.json" \
  "$OUT/dibdrv-component-mem1-report.json"

(cd "$OUT" && find . -maxdepth 2 -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)

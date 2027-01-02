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
  --export=kwfex_mem1_glyph_wine_aa16_v1 \
  --export=kwfex_mem1_glyph_subpixel_lcd_v1 \
  --export=kwfex_mem1_pat_blt_v1 \
  --export=kwfex_mem1_stretch_wine_exact_v1 \
  --export=kwfex_mem1_bind_dtlb \
  --export=kwfex_mem1_bind_dtlb_v2 \
  --export=kwfex_mem1_bind_gen \
  --export=kwfex_mem1_bind_gen_v2 \
  --export=kwfex_mem1_dtlb_get_gen_invalidations \
  --export=kwfex_mem1_dtlb_get_asid_info \
  --export=kwfex_mem1_dtlb_get_victim_hits \
  --export=kwfex_mem1_dtlb_invalidate_range \
  --export=kwfex_mem1_dtlb_query_span \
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
  --export=kwfex_mem1_glyph_wine_aa16_v1 \
  --export=kwfex_mem1_glyph_subpixel_lcd_v1 \
  --export=kwfex_mem1_pat_blt_v1 \
  --export=kwfex_mem1_stretch_wine_exact_v1 \
  --export=kwfex_mem1_bind_dtlb \
  --export=kwfex_mem1_bind_dtlb_v2 \
  --export=kwfex_mem1_bind_gen \
  --export=kwfex_mem1_bind_gen_v2 \
  --export=kwfex_mem1_dtlb_get_gen_invalidations \
  --export=kwfex_mem1_dtlb_get_asid_info \
  --export=kwfex_mem1_dtlb_get_victim_hits \
  --export=kwfex_mem1_dtlb_invalidate_range \
  --export=kwfex_mem1_dtlb_query_span \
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

# 5. Audit SIMD hot-loop codegen (enforce inner_vec_calls=0, IL=1 i16x8>=140, IL=2 i16x8>=280 per #123 G.26.2!)
node "${REPO_ROOT}/core/guestva-llvm/audit_simd_loop_codegen.mjs" \
  --assert-inner-vec-calls-zero \
  --min-i16x8 "wine-kpf1-mem1-js-baseline.wasm=140" \
  --min-i16x8 "wine-kpf1-mem1-inline-dtlb.wasm=140" \
  --min-i16x8 "wine-kpf1-mem1-js-baseline-il2.wasm=280" \
  --min-i16x8 "wine-kpf1-mem1-inline-dtlb-il2.wasm=280" \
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

# 5d. Build CI-only native Wine 11.0 db11d0fe draw_glyph_8888 (aa_color) oracle (ZERO LGPL in repo!)
python3 - "$OUT/wine_kpf1/primitives.c" "$OUT/wine_aa16_oracle.c" << 'PYEOF'
import re, sys
psrc = open(sys.argv[1], "r", encoding="utf-8").read()
m_aa = re.search(r"static inline [^\n]*aa_color\s*\([^)]*\)\s*\{.*?\n\}", psrc, re.S)
if not m_aa:
    raise SystemExit("ERROR: aa_color not found in Wine 11.0 primitives.c")
code = f"""#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t BYTE;
typedef uint32_t DWORD;
struct intensity_range {{ BYTE r_min, r_max, g_min, g_max, b_min, b_max; }};
{m_aa.group(0)}
static inline DWORD aa_rgb(BYTE r_d, BYTE g_d, BYTE b_d, DWORD text, const struct intensity_range *range) {{
    return (DWORD)aa_color(b_d, (BYTE)text, range->b_min, range->b_max)
         | ((DWORD)aa_color(g_d, (BYTE)(text >> 8), range->g_min, range->g_max) << 8)
         | ((DWORD)aa_color(r_d, (BYTE)(text >> 16), range->r_min, range->r_max) << 16);
}}
static inline BYTE fast_aa_ch(BYTE dc, BYTE tc, uint32_t hi_m, uint32_t lo_m) {{
    if (dc == tc) return dc;
    if (dc > tc)  return (BYTE)((tc + (((uint32_t)(dc - tc) * hi_m) >> 16u)) & 0xffu);
    return (BYTE)((tc - (((uint32_t)(tc - dc) * lo_m) >> 16u)) & 0xffu);
}}
int main(int argc, char **argv) {{
    if (argc != 3) return 2;
    FILE *f = fopen(argv[1], "wb");
    if (!f) return 3;
    const DWORD dst0 = 0xff203040u;
    const DWORD text_px = 0xd8ffeeaau;
    struct intensity_range ranges[17];
    memset(ranges, 0, sizeof(ranges));
    const BYTE tr = (BYTE)(text_px >> 16), tg = (BYTE)(text_px >> 8), tb = (BYTE)text_px;
    for (int i = 0; i < 17; i++) {{
        ranges[i].r_min = (BYTE)((tr * (16 - i)) / 16);
        ranges[i].r_max = (BYTE)(tr + ((255 - tr) * (16 - i)) / 16);
        ranges[i].g_min = (BYTE)((tg * (16 - i)) / 16);
        ranges[i].g_max = (BYTE)(tg + ((255 - tg) * (16 - i)) / 16);
        ranges[i].b_min = (BYTE)((tb * (16 - i)) / 16);
        ranges[i].b_max = (BYTE)(tb + ((255 - tb) * (16 - i)) / 16);
    }}
    fwrite(ranges, 1, sizeof(ranges), f);
    BYTE pad[128 - sizeof(ranges)]; memset(pad, 0, sizeof(pad));
    fwrite(pad, 1, sizeof(pad), f);
    BYTE mask[24 * 48];
    DWORD init_dst[24 * 48], out_dst[24 * 48];
    for (int y = 0; y < 24; y++) {{
        for (int x = 0; x < 48; x++) {{
            int idx = y * 48 + x;
            BYTE cov = (BYTE)((x + y * 3) % 18);
            DWORD dst = dst0 ^ (DWORD)((x * 3 + y * 5) & 0x3f);
            mask[idx] = cov;
            init_dst[idx] = dst;
            if (cov <= 1) out_dst[idx] = dst;
            else if (cov >= 16) out_dst[idx] = text_px;
            else out_dst[idx] = aa_rgb((BYTE)(dst >> 16), (BYTE)(dst >> 8), (BYTE)dst, text_px, &ranges[cov]);
        }}
    }}
    fwrite(mask, 1, sizeof(mask), f);
    fwrite(init_dst, 4, 24 * 48, f);
    fwrite(out_dst, 4, 24 * 48, f);
    fclose(f);

    /* Stage P1 exhaustive proof: ALL 256 x 256 x 14 (dst, text, cov) triples + corner min/max */
    FILE *fe = fopen(argv[2], "wb");
    if (!fe) return 3;
    BYTE exh_mask[256];
    for (int x = 0; x < 256; x++) exh_mask[x] = (BYTE)(2 + (x % 14));
    uint64_t triples = 0, mismatches = 0;
    for (int t = 0; t < 256; t++) {{
        BYTE tc = (BYTE)t;
        struct intensity_range trng[17];
        memset(trng, 0, sizeof(trng));
        for (int i = 0; i < 17; i++) {{
            BYTE mn = (BYTE)((tc * (16 - i)) / 16);
            BYTE mx = (BYTE)(tc + ((255 - tc) * (16 - i)) / 16);
            trng[i].r_min = mn; trng[i].r_max = mx;
            trng[i].g_min = mn; trng[i].g_max = mx;
            trng[i].b_min = mn; trng[i].b_max = mx;
        }}
        fwrite(trng, 1, sizeof(trng), fe);
        fwrite(pad, 1, sizeof(pad), fe);
        for (int cov = 2; cov <= 15; cov++) {{
            uint32_t tcu = (uint32_t)tc, mn = trng[cov].r_min, mx = trng[cov].r_max;
            uint32_t hi_m = (tcu < 255u) ? (((mx - tcu) << 16u) + (254u - tcu)) / (255u - tcu) : 0u;
            uint32_t lo_m = (tcu > 0u)   ? (((tcu - mn) << 16u) + (tcu - 1u)) / tcu : 0u;
            for (int d = 0; d < 256; d++) {{
                BYTE ref = aa_rgb((BYTE)d, (BYTE)d, (BYTE)d, (DWORD)(tcu | (tcu << 8) | (tcu << 16)), &trng[cov]) & 0xffu;
                BYTE got = fast_aa_ch((BYTE)d, tc, hi_m, lo_m);
                triples++;
                if (ref != got) mismatches++;
            }}
        }}
        /* Extreme range corners (min=0, max=255) and (min=tc, max=tc) */
        for (int mode = 0; mode < 2; mode++) {{
            uint32_t tcu = (uint32_t)tc;
            uint32_t mn = mode == 0 ? 0u : tcu;
            uint32_t mx = mode == 0 ? 255u : tcu;
            uint32_t hi_m = (tcu < 255u) ? (((mx - tcu) << 16u) + (254u - tcu)) / (255u - tcu) : 0u;
            uint32_t lo_m = (tcu > 0u)   ? (((tcu - mn) << 16u) + (tcu - 1u)) / tcu : 0u;
            for (int d = 0; d < 256; d++) {{
                BYTE ref = aa_color((BYTE)d, tc, (BYTE)mn, (BYTE)mx);
                BYTE got = fast_aa_ch((BYTE)d, tc, hi_m, lo_m);
                triples++;
                if (ref != got) mismatches++;
            }}
        }}
    }}
    fwrite(exh_mask, 1, sizeof(exh_mask), fe);
    for (int t = 0; t < 256; t++) {{
        BYTE tc = (BYTE)t;
        DWORD tpx = 0xff000000u | (DWORD)tc | ((DWORD)tc << 8) | ((DWORD)tc << 16);
        struct intensity_range trng[17];
        memset(trng, 0, sizeof(trng));
        for (int i = 0; i < 17; i++) {{
            BYTE mn = (BYTE)((tc * (16 - i)) / 16);
            BYTE mx = (BYTE)(tc + ((255 - tc) * (16 - i)) / 16);
            trng[i].r_min = mn; trng[i].r_max = mx;
            trng[i].g_min = mn; trng[i].g_max = mx;
            trng[i].b_min = mn; trng[i].b_max = mx;
        }}
        DWORD row_out[256];
        for (int d = 0; d < 256; d++) {{
            BYTE cov = exh_mask[d];
            row_out[d] = aa_rgb((BYTE)d, (BYTE)d, (BYTE)d, tpx, &trng[cov]);
        }}
        fwrite(row_out, 4, 256, fe);
    }}
    fclose(fe);
    fprintf(stdout, "WINE_AA16_EXHAUSTIVE_OK triples=%llu mismatches=%llu\\n",
            (unsigned long long)triples, (unsigned long long)mismatches);
    return mismatches == 0 ? 0 : 4;
}}
"""
open(sys.argv[2], "w", encoding="utf-8").write(code)
PYEOF
clang -O2 -Wall -Wextra -Werror "$OUT/wine_aa16_oracle.c" -o "$OUT/wine_aa16_oracle"
"$OUT/wine_aa16_oracle" "$OUT/wine_aa16_oracle.bin" "$OUT/wine_aa16_exhaustive.bin"
echo "WINE_AA16_ORACLE_OK bytes=$(wc -c < "$OUT/wine_aa16_oracle.bin") exh_bytes=$(wc -c < "$OUT/wine_aa16_exhaustive.bin")"

# 5e. Compile-check standalone core/guestva-llvm/kwfex_mem1_dtlb_core_v2.h (pure C11 -Wall -Wextra -Werror)
cat > "$OUT/check_core_v2.c" << 'CEOF'
#include <stdint.h>
#include <string.h>
static uint8_t dummy_mem[1048576];
static uint64_t dummy_load_u64(uint64_t off) {
  uint64_t v = 0;
  memcpy(&v, dummy_mem + off, 8);
  return v;
}
#define KWFEX_MEM1_DTLB_V2_LOAD_U64(off) dummy_load_u64(off)
#include "kwfex_mem1_dtlb_core_v2.h"
static void set_tlb(uint64_t base, uint64_t va, uint64_t host_off, uint64_t flags) {
  uint64_t vpn = va >> 12u;
  uint64_t off = base + ((vpn & 16383u) << 4u);
  uint64_t tag = vpn | flags;
  uint64_t add = host_off - va;
  memcpy(dummy_mem + off, &tag, 8);
  memcpy(dummy_mem + off + 8, &add, 8);
}
int main(void) {
  kwfex_mem1_dtlb_core_v2_t st;
  __builtin_memset(&st, 0, sizeof(st));
  uint64_t rb = 4096u, wb = rb + 262144u;
  (void)kwfex_mem1_dtlb_v2_bind(&st, rb, wb, sizeof(dummy_mem), 1u);
  uint64_t vaA = 0x7fffd0000000u, vaB = 0x7fffd4000000u; /* 64 MiB slot-0 alias! */
  uint64_t offA = 600000u, offB = 604096u, out = 0u;
  set_tlb(wb, vaA, offA, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096 || out != offA) return 2;
  /* Displace slot 0 with vaB -> vaA MUST still hit the 4-slot victim cache! */
  set_tlb(wb, vaB, offB, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaB, 4096, 1, &out) != 4096 || out != offB) return 3;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096 || out != offA) return 4;
  if (st.stats.victim_hits != 1u) return 5;
  /* (e) CODE_FLAG on vaA must invalidate victim entry, bump dirty_epoch & return -6 immediately! */
  uint64_t ep_cf = st.dirty_epoch;
  set_tlb(wb, vaA, offA, KWFEX_TLB_CODE_FLAG);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != KWFEX_FM_ST_CODE_FLAG) return 6;
  if (st.dirty_epoch != ep_cf + 1u) return 12;
  set_tlb(wb, vaB, offB, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 0) return 13;
  /* Targeted invalidate_range(vaB) must evict vaB while keeping vaA hot! */
  set_tlb(wb, vaA, offA, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096) return 7;
  set_tlb(wb, vaB, offB, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaB, 4096, 1, &out) != 4096) return 8;
  uint32_t ev = kwfex_mem1_dtlb_v2_invalidate_range(&st, vaB, 4096u);
  if (ev == 0u) return 9;
  uint64_t vh_before = st.stats.victim_hits;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096 || out != offA) return 10;
  if (st.stats.victim_hits != vh_before + 1u) return 11;
  /* Stage AO1: Lock #8871 CORE_V2_HDR contract invariants (a)-(d): */
  /* (a) bind_gen_v2 same-(gen_off,mode,asid) live gen-word sync + monotonic gen_invalidations */
  uint64_t gval = 1u;
  memcpy(dummy_mem + 2048u, &gval, 8);
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2048u, 1u, 1u) != 1) return 14;
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2048u, 1u, 1u) != 0) return 15;
  gval = 2u;
  memcpy(dummy_mem + 2048u, &gval, 8);
  uint64_t gi0 = st.gen_invalidations, ep0 = st.dirty_epoch;
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2048u, 1u, 1u) != 1) return 16;
  if (st.gen_invalidations != gi0 + 1u || st.dirty_epoch != ep0 + 1u) return 17;
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2056u, 1u, 1u) != 1) return 18;
  if (st.gen_invalidations != gi0 + 1u) return 19; /* must stay monotonic across rebind */
  /* (b) bind_gen error fail-closed clear */
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2056u, 9u, 1u) != 0 || st.gen_mode != 0u || st.gen_off != 0u) return 20;
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2056u, 1u, 1u) != 1) return 21;
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, (uint64_t)sizeof(dummy_mem), 1u, 1u) != 0 || st.gen_mode != 0u || st.gen_off != 0u) return 22;
  /* (c) invalidate_range: 1024p stays selective, 1025p triggers O(1) shootdown (0xffffffffu + dirty_epoch++) */
  if (kwfex_mem1_dtlb_v2_invalidate_range(&st, vaA, 1024u * 4096u) == 0xffffffffu) return 23;
  uint64_t ep_sh = st.dirty_epoch;
  if (kwfex_mem1_dtlb_v2_invalidate_range(&st, vaA, 1025u * 4096u) != 0xffffffffu) return 24;
  if (st.dirty_epoch != ep_sh + 1u) return 25;
  /* (d) guest_mem_bytes resize epoch bump with identical (r,w,asid) */
  uint64_t ep_rs = st.dirty_epoch;
  if (kwfex_mem1_dtlb_v2_bind(&st, rb, wb, (uint64_t)sizeof(dummy_mem) - 4096u, 1u) != 1) return 26;
  if (st.dirty_epoch != ep_rs + 1u) return 27;
  /* Stage AP1: repeated component-style same-ASID batch cycles preserve warm victim[] + dirty_epoch;
   * intervening gen_word bump immediately invalidates via bind_gen_v2! */
  #if defined(__cplusplus)
  static_assert(KWFEX_MEM1_DTLB_V2_MAX_COALESCE_PAGES == 64u, "max coalesce 64p");
  static_assert(KWFEX_MEM1_DTLB_V2_REFILL_BATCH_PAGES == 32u, "refill batch 32p");
  static_assert(KWFEX_MEM1_DTLB_V2_VICTIM_SLOTS == 4u, "victim slots 4");
  #else
  _Static_assert(KWFEX_MEM1_DTLB_V2_MAX_COALESCE_PAGES == 64u, "max coalesce 64p");
  _Static_assert(KWFEX_MEM1_DTLB_V2_REFILL_BATCH_PAGES == 32u, "refill batch 32p");
  _Static_assert(KWFEX_MEM1_DTLB_V2_VICTIM_SLOTS == 4u, "victim slots 4");
  #endif
  uint64_t mb_ap = (uint64_t)sizeof(dummy_mem);
  (void)kwfex_mem1_dtlb_v2_bind(&st, rb, wb, mb_ap, 7u);
  gval = 10u;
  memcpy(dummy_mem + 2048u, &gval, 8);
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2048u, 1u, 7u) != 1) return 28;
  set_tlb(wb, vaA, offA, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096 || out != offA) return 29;
  set_tlb(wb, vaB, offB, 0u); /* slot-0 alias keeps vaA in victim[] */
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaB, 4096, 1, &out) != 4096 || out != offB) return 30;
  uint64_t ep_ap = st.dirty_epoch, miss_ap = st.stats.misses, vh_ap = st.stats.victim_hits;
  for (uint32_t c = 0u; c < 32u; ++c) {
    if (kwfex_mem1_dtlb_v2_bind(&st, rb, wb, mb_ap, 7u) != 0) return 31;
    if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2048u, 1u, 7u) != 0) return 32;
    if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096 || out != offA) return 33;
  }
  if (st.dirty_epoch != ep_ap || st.stats.misses != miss_ap || st.stats.victim_hits != vh_ap + 32u) return 34;
  gval = 11u;
  memcpy(dummy_mem + 2048u, &gval, 8);
  uint64_t gi_ap = st.gen_invalidations;
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2048u, 1u, 7u) != 1) return 35;
  if (st.dirty_epoch != ep_ap + 1u || st.gen_invalidations != gi_ap + 1u) return 36;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 0) return 37;
  /* Stage AQ1: 64p coalesce vs 65p split, mid-span CODE_FLAG/invalid at k=1,31,63, u64 wraparound */
  uint64_t vaC = 0x7fffc0000000u, offC = 600000u;
  for (uint32_t i = 0u; i < 65u; ++i) {
    set_tlb(wb, vaC + (uint64_t)i * 4096u, offC + (uint64_t)i * 4096u, 0u);
  }
  uint64_t cp0 = st.stats.coalesced_pages;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaC, 64 * 4096, 1, &out) != 64 * 4096 || out != offC) return 38;
  if (st.stats.coalesced_pages != cp0 + 63u) return 39;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaC, 65 * 4096, 1, &out) != 64 * 4096 || out != offC) return 40;
  if (st.stats.coalesced_pages != cp0 + 126u) return 41;
  uint32_t mid_ks[3] = { 1u, 31u, 63u };
  for (uint32_t m = 0u; m < 3u; ++m) {
    uint32_t k = mid_ks[m];
    uint64_t vk = vaC + (uint64_t)k * 4096u, ok = offC + (uint64_t)k * 4096u;
    uint64_t ep_mk = st.dirty_epoch;
    set_tlb(wb, vk, ok, KWFEX_TLB_CODE_FLAG);
    if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, vaC, 64u * 4096u, 1) != KWFEX_FM_ST_CODE_FLAG) return 42;
    if (st.dirty_epoch != ep_mk + 1u) return 43;
    if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaC, 64 * 4096, 1, &out) != (int32_t)(k * 4096u)) return 44;
    set_tlb(wb, vk, ok, KWFEX_TLB_INVALID_TAG);
    if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, vaC, 64u * 4096u, 1) != KWFEX_FM_ST_FALLBACK) return 45;
    if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaC, 64 * 4096, 1, &out) != (int32_t)(k * 4096u)) return 46;
    set_tlb(wb, vk, ok, 0u);
  }
  uint64_t va_wrap = UINT64_C(0xfffffffffffff000);
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_wrap, 0x2000u, 1) != KWFEX_FM_ST_FALLBACK) return 47;
  set_tlb(wb, va_wrap, offC, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, va_wrap, 0x2000, 1, &out) != 4096 || out != offC) return 48;
  uint64_t ep_wr = st.dirty_epoch;
  if (kwfex_mem1_dtlb_v2_invalidate_range(&st, va_wrap, 0x2000u) != 0xffffffffu) return 49;
  if (st.dirty_epoch != ep_wr + 1u) return 50;
  /* Stage AR1: kwfex_mem1_dtlb_v2_has_active_gen() reflects active vs cleared gen_v2 state */
  if (kwfex_mem1_dtlb_v2_has_active_gen(&st) != 1) return 51; /* still active from AP1 */
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 0u, 0u, 7u) != 1) return 52;
  if (kwfex_mem1_dtlb_v2_has_active_gen(&st) != 0) return 53;
  gval = 42u;
  memcpy(dummy_mem + 2048u, &gval, 8);
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2048u, 1u, 7u) != 1) return 54;
  if (kwfex_mem1_dtlb_v2_has_active_gen(&st) != 1) return 55;
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 0u, 0u, 7u) != 1) return 56;
  if (kwfex_mem1_dtlb_v2_has_active_gen(&st) != 0) return 57;
  /* Stage AS1: 32-bit gen_word wraparound (0xfffffffe->0xffffffff->0->1), dirty_epoch wraparound
   * (skipping 0u sentinel), and unbind -> rebind -> warm! */
  uint64_t gseq[4] = { 0xfffffffeu, 0xffffffffu, 0u, 1u };
  memcpy(dummy_mem + 2048u, &gseq[0], 8);
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2048u, 1u, 7u) != 1) return 58;
  uint64_t gi_as = st.gen_invalidations;
  for (uint32_t s = 1u; s < 4u; ++s) {
    memcpy(dummy_mem + 2048u, &gseq[s], 8);
    uint64_t ep_s = st.dirty_epoch;
    if (kwfex_mem1_dtlb_v2_bind_gen(&st, 2048u, 1u, 7u) != 1) return 59;
    if (st.dirty_epoch != ep_s + 1u) return 60;
  }
  if (st.gen_invalidations != gi_as + 3u) return 61;
  /* dirty_epoch 32-bit crossing + 64-bit wraparound skipping 0u sentinel */
  st.dirty_epoch = 0xfffffffeu;
  if (kwfex_mem1_dtlb_v2_bump_epoch(&st) != 0xffffffffu) return 62;
  if (kwfex_mem1_dtlb_v2_bump_epoch(&st) != UINT64_C(0x100000000)) return 63;
  st.dirty_epoch = UINT64_MAX - 1u;
  set_tlb(wb, vaA, offA, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096) return 64;
  set_tlb(wb, vaB, offB, 0u); /* vaA stays in victim[] tagged with UINT64_MAX-1 */
  uint64_t vh_as = st.stats.victim_hits;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096 || st.stats.victim_hits != vh_as + 1u) return 64;
  if (kwfex_mem1_dtlb_v2_bump_epoch(&st) != UINT64_MAX) return 65;
  if (kwfex_mem1_dtlb_v2_bump_epoch(&st) != 1u) return 66; /* skipped 0u sentinel! */
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 0) return 67;
  /* unbind (0,0) -> rebind -> warm */
  if (kwfex_mem1_dtlb_v2_bind(&st, 0u, 0u, 0u, 7u) != 1) return 68;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 0) return 69;
  if (kwfex_mem1_dtlb_v2_bind(&st, rb, wb, mb_ap, 7u) != 1) return 70;
  set_tlb(wb, vaA, offA, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096 || out != offA) return 71;
  /* Stage AT1: kwfex_mem1_dtlb_v2_is_bound(st) contract under gen_mode == 0 (live C2 kernel!) */
  if (kwfex_mem1_dtlb_v2_is_bound(0) != 0) return 72;
  if (kwfex_mem1_dtlb_v2_bind_gen(&st, 0u, 0u, 7u) != 1) return 73;
  if (kwfex_mem1_dtlb_v2_is_bound(&st) != 1 || kwfex_mem1_dtlb_v2_has_active_gen(&st) != 0) return 74;
  (void)kwfex_mem1_dtlb_v2_bind(&st, rb, 0u, mb_ap, 7u);
  if (kwfex_mem1_dtlb_v2_is_bound(&st) != 0) return 75; /* partial bind fails is_bound */
  if (kwfex_mem1_dtlb_v2_bind(&st, rb, wb, mb_ap, 7u) != 1) return 76;
  if (kwfex_mem1_dtlb_v2_is_bound(&st) != 1 || kwfex_mem1_dtlb_v2_has_active_gen(&st) != 0) return 77;
  set_tlb(wb, vaA, offA, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096 || out != offA) return 78;
  set_tlb(wb, vaB, offB, 0u); /* slot-0 alias leaves vaA in victim[] */
  uint64_t ep_at = st.dirty_epoch, miss_at = st.stats.misses, vh_at = st.stats.victim_hits;
  for (uint32_t c = 0u; c < 16u; ++c) {
    if (kwfex_mem1_dtlb_v2_bind(&st, rb, wb, mb_ap, 7u) != 0) return 79;
    if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096 || out != offA) return 80;
  }
  if (st.dirty_epoch != ep_at || st.stats.misses != miss_at || st.stats.victim_hits != vh_at + 16u) return 81;
  (void)kwfex_mem1_dtlb_v2_invalidate_range(&st, vaA, 4096u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 0) return 82;
  /* Re-populate vaA -> cache_reset (bump_epoch) evicts stale victim */
  set_tlb(wb, vaA, offA, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096) return 83;
  set_tlb(wb, vaB, offB, 0u);
  (void)kwfex_mem1_dtlb_v2_bump_epoch(&st);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 0) return 84;
  /* Re-populate vaA -> ASID switch immediately evicts stale victim */
  set_tlb(wb, vaA, offA, 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 4096) return 85;
  set_tlb(wb, vaB, offB, 0u);
  if (kwfex_mem1_dtlb_v2_bind(&st, rb, wb, mb_ap, 8u) != 1) return 86;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, vaA, 4096, 1, &out) != 0) return 87;
  /* Unbind (0,0) -> is_bound == 0 */
  if (kwfex_mem1_dtlb_v2_bind(&st, 0u, 0u, 0u, 8u) != 1 || kwfex_mem1_dtlb_v2_is_bound(&st) != 0) return 88;
  /* Stage BA1: 4-way/5-way/6-way 64 MiB-aliased inclusive 4-slot victim cache stress */
  if (kwfex_mem1_dtlb_v2_bind(&st, rb, wb, mb_ap, 9u) != 1) return 89;
  st.victim_rr_w = 0u; /* deterministic FIFO start */
  uint64_t a_va[6], a_off[6];
  for (uint32_t i = 0u; i < 6u; ++i) {
    a_va[i]  = UINT64_C(0x7fff90000000) + (uint64_t)i * UINT64_C(0x04000000); /* exact 64 MiB slot-0 alias */
    a_off[i] = 640000u + (uint64_t)i * 4096u;
  }
  /* Populate 4 aliases (dst,src,clip,cmd): all 4 stay warm simultaneously in 4-slot victim[] */
  for (uint32_t i = 0u; i < 4u; ++i) {
    set_tlb(wb, a_va[i], a_off[i], 0u);
    if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[i], 4096, 1, &out) != 4096 || out != a_off[i]) return 90;
  }
  uint64_t miss_ba = st.stats.misses, vh_ba = st.stats.victim_hits;
  for (uint32_t i = 0u; i < 3u; ++i) {
    if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[i], 4096, 1, &out) != 4096 || out != a_off[i]) return 91;
  }
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[3], 4096, 1, &out) != 4096 || out != a_off[3]) return 92;
  if (st.stats.misses != miss_ba || st.stats.victim_hits != vh_ba + 3u) return 93;
  /* Selective invalidate_range on a_va[1] evicts ONLY a_va[1], keeping a_va[0,2,3] warm */
  if (kwfex_mem1_dtlb_v2_invalidate_range(&st, a_va[1], 4096u) != 1u) return 94;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[1], 4096, 1, &out) != 0) return 95;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[0], 4096, 1, &out) != 4096 || out != a_off[0]) return 96;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[2], 4096, 1, &out) != 4096 || out != a_off[2]) return 97;
  /* 5th alias (font) rotates FIFO slot 0 (a_va[0]) cleanly; 6th alias rotates a_va[1] cleanly */
  set_tlb(wb, a_va[1], a_off[1], 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[1], 4096, 1, &out) != 4096) return 98;
  set_tlb(wb, a_va[4], a_off[4], 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[4], 4096, 1, &out) != 4096 || out != a_off[4]) return 99;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[0], 4096, 1, &out) != 0) return 100; /* evicted by FIFO! */
  set_tlb(wb, a_va[5], a_off[5], 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[5], 4096, 1, &out) != 4096 || out != a_off[5]) return 101;
  /* CODE_FLAG -6 on a_va[2] bumps epoch fail-closed and rejects write immediately */
  uint64_t ep_ba = st.dirty_epoch;
  set_tlb(wb, a_va[2], a_off[2], KWFEX_TLB_CODE_FLAG);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[2], 4096, 1, &out) != KWFEX_FM_ST_CODE_FLAG) return 102;
  if (st.dirty_epoch != ep_ba + 1u) return 103;
  set_tlb(wb, a_va[5], a_off[5], 0u);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, a_va[4], 4096, 1, &out) != 0) return 104; /* cleared by epoch bump! */
  /* Stage BD1: 16384-slot (64 MiB) direct-mapped table wrap boundary (idx 16380..16383 -> 0..59) */
  uint64_t va_wrap_tbl = UINT64_C(0x7fff03ffc000); /* (va >> 12) & 16383 == 16380 */
  uint64_t off_wrap_tbl = 640000u;
  for (uint32_t i = 0u; i < 64u; ++i) {
    set_tlb(wb, va_wrap_tbl + (uint64_t)i * 4096u, off_wrap_tbl + (uint64_t)i * 4096u, 0u);
  }
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, va_wrap_tbl, 64 * 4096, 1, &out) != 64 * 4096 || out != off_wrap_tbl) return 105;
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_wrap_tbl, 64u * 4096u, 1) != KWFEX_FM_ST_OK) return 106;
  /* Index 0 (page +4) unmapped guard: 4p succeeds cleanly, 5p stops at 4p */
  set_tlb(wb, va_wrap_tbl + 4u * 4096u, off_wrap_tbl + 4u * 4096u, KWFEX_TLB_INVALID_TAG);
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, va_wrap_tbl, 4 * 4096, 1, &out) != 4 * 4096) return 107;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, va_wrap_tbl, 5 * 4096, 1, &out) != 4 * 4096) return 108;
  /* Index 0 (page +4) CODE_FLAG (-6): preflight returns -6 & bumps dirty_epoch! */
  uint64_t ep_bd = st.dirty_epoch;
  set_tlb(wb, va_wrap_tbl + 4u * 4096u, off_wrap_tbl + 4u * 4096u, KWFEX_TLB_CODE_FLAG);
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_wrap_tbl, 5u * 4096u, 1) != KWFEX_FM_ST_CODE_FLAG) return 109;
  if (st.dirty_epoch != ep_bd + 1u) return 110;
  /* Stage BE1: unaligned sub-page tail + len=0 no-op + straddling u16/u32 atomic fault checks */
  uint64_t va_be = UINT64_C(0x7fff08000000), off_be = 640000u;
  set_tlb(wb, va_be, off_be, 0u);
  set_tlb(wb, va_be + 4096u, off_be + 4096u, KWFEX_TLB_INVALID_TAG);
  /* (a) len=1 at page+4095 must NOT touch unmapped or CODE_FLAG page+1 */
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_be + 4095u, 1u, 1) != KWFEX_FM_ST_OK) return 111;
  if (kwfex_mem1_dtlb_v2_lookup_span_direct(&st, va_be + 4095u, 1, 1, &out) != 1 || out != off_be + 4095u) return 112;
  /* (b) len=2 at page+4095 and len=4 at page+4093 fail closed on unmapped page+1 */
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_be + 4095u, 2u, 1) != KWFEX_FM_ST_FALLBACK) return 113;
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_be + 4093u, 4u, 1) != KWFEX_FM_ST_FALLBACK) return 114;
  /* (c) CODE_FLAG page+1: len=1 succeeds, len=2/4 return -6 and bump dirty_epoch */
  set_tlb(wb, va_be + 4096u, off_be + 4096u, KWFEX_TLB_CODE_FLAG);
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_be + 4095u, 1u, 1) != KWFEX_FM_ST_OK) return 115;
  uint64_t ep_be = st.dirty_epoch;
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_be + 4095u, 2u, 1) != KWFEX_FM_ST_CODE_FLAG) return 116;
  if (st.dirty_epoch != ep_be + 1u) return 117;
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_be + 4093u, 4u, 1) != KWFEX_FM_ST_CODE_FLAG) return 118;
  if (st.dirty_epoch != ep_be + 2u) return 119;
  /* (d) len=0 at unmapped / CODE_FLAG VA returns OK with zero epoch bump */
  uint64_t ep_be0 = st.dirty_epoch;
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_be + 4096u, 0u, 1) != KWFEX_FM_ST_OK) return 120;
  if (kwfex_mem1_dtlb_v2_preflight_span_direct(&st, va_be + 8192u, 0u, 1) != KWFEX_FM_ST_OK) return 121;
  if (st.dirty_epoch != ep_be0) return 122;
  return 0;
}
CEOF
clang -std=c11 -O2 -Wall -Wextra -Werror -I"${REPO_ROOT}/core/guestva-llvm" "$OUT/check_core_v2.c" -o "$OUT/check_core_v2"
"$OUT/check_core_v2"
clang -x c++ -std=c++17 -O2 -Wall -Wextra -Werror -fsyntax-only -I"${REPO_ROOT}/core/guestva-llvm" "$OUT/check_core_v2.c"
cat > "$OUT/check_core_v2_wasm64.c" << 'WEOF'
#include <stdint.h>
static uint64_t wasm64_dummy_rd(uint64_t off) { return off; }
#define KWFEX_MEM1_DTLB_V2_LOAD_U64(off) wasm64_dummy_rd(off)
#include "kwfex_mem1_dtlb_core_v2.h"
int kwfex_core_v2_wasm64_probe(uint64_t rb, uint64_t wb, uint64_t mb, uint64_t va) {
  kwfex_mem1_dtlb_core_v2_t st;
  __builtin_memset(&st, 0, sizeof(st));
  uint64_t out = 0u;
  (void)kwfex_mem1_dtlb_v2_bind(&st, rb, wb, mb, 1u);
  if (!kwfex_mem1_dtlb_v2_is_bound(&st)) return -2;
  if (kwfex_mem1_dtlb_v2_has_active_gen(&st)) return -1;
  return kwfex_mem1_dtlb_v2_lookup_span_direct(&st, va, 4096, 1, &out);
}
WEOF
clang-22 --target=wasm64-unknown-unknown -ffreestanding -O2 -Wall -Wextra -Werror -c -I"${REPO_ROOT}/core/guestva-llvm" "$OUT/check_core_v2_wasm64.c" -o "$OUT/check_core_v2_wasm64.o"
node --check "${REPO_ROOT}/core/guestva-llvm/kwfex_mem1_dtlb_host_v2.mjs"
node --check "${REPO_ROOT}/core/guestva-llvm/kwfex_mem1_multi_module_dtlb_bus.mjs"
node --check "${REPO_ROOT}/core/guestva-llvm/kwfex_mem1_abi10_bus_adapter.mjs"
echo "CORE_V2_HDR_OK max_coalesce=64 refill_batch=32 victim_slots=4 range_inv=1 host_v2=ok multi_bus=ok abi10_bus=ok ao1_contract=ok ap1_contract=ok aq1_contract=ok ar1_contract=ok as1_contract=ok at1_contract=ok ba1_contract=ok bd1_contract=ok be1_contract=ok frontends=c11,cpp17,wasm64"

# 6. Adversarial V8 parity, safety & 5-trial [min..max] timing benchmark (`v8_mock_tlb_only`)
node "${SCRIPT_DIR}/test_inline_dtlb_mem1.mjs" \
  "$OUT/js_base/wine-kpf1-mem1-js-baseline.wasm" \
  "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb.wasm" \
  "$OUT/wine_kpf1/wine-kpf1-core-provenance.json" \
  "$OUT/inline-dtlb-mem1-report.json" \
  "$OUT/js_base/wine-kpf1-mem1-js-baseline-il2.wasm" \
  "$OUT/inline_dtlb/wine-kpf1-mem1-inline-dtlb-il2.wasm" \
  "$OUT/hand/hand-simd128-ref.wasm" \
  "$OUT/wine_aa16_oracle.bin" \
  "$OUT/wine_aa16_exhaustive.bin"

(cd "$OUT" && find . -maxdepth 2 -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)

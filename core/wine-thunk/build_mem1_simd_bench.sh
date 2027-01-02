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
  --export=kwfex_mem1_dispatch_batch_v1 \
  --export=kwfex_mem1_glyph_aa16_v1 \
  --export=kwfex_mem1_glyph_lcd_v1 \
  --export=kwfex_mem1_pattern_rects_32_v1 \
  --export=kwfex_mem1_stretch_rect_32_v1 \
  --export=kwfex_mem1_gradient_rect_8888 \
  --export=kwfex_mem1_convert_to_8888 \
  --export=kwfex_mem1_cache_reset \
  --export=kwfex_mem1_bind_dtlb \
  --export=kwfex_mem1_bind_dtlb_v2 \
  --export=kwfex_mem1_bind_gen \
  --export=kwfex_mem1_bind_gen_v2 \
  --export=kwfex_mem1_dtlb_invalidate_range \
  --export=kwfex_mem1_dtlb_get_victim_hits \
  --export=kwfex_mem1_dtlb_get_asid_switches \
  --export=kwfex_mem1_dtlb_get_range_invalidations \
  --export=kwfex_mem1_dtlb_get_asid \
  --export=kwfex_mem1_dtlb_get_gen_invalidations \
  --export=kwfex_mem1_bulk_rect_fill32_v1 \
  --export=kwfex_mem1_bulk_rect_copy_v1 \
  --export=kwfex_mem1_bulk_multi_copy32_v1 \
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
  --export=kwfex_mem1_stretch_row_32 \
  --export=kwfex_mem1_shrink_row_32 \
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
  -pass-remarks='loop-vectorize' -pass-remarks-missed='loop-vectorize' -pass-remarks-analysis='loop-vectorize' \
  -passes='ipsccp<func-spec>,cgscc(inline),function(simplifycfg),function(loop-simplify),function(loop-mssa(licm),loop(simple-loop-unswitch<nontrivial>),simplifycfg,loop-simplify),kwfex-guestva-hoist-page-slice-vector-packed,kwfex-guestva-hoist-private-invariant-loads,kwfex-guestva-enable-simd128,kwfex-narrow-div255,kwfex-narrow-u16-chain,function(loop-mssa(licm),loop(loop-idiom),loop-vectorize,instcombine<no-verify-fixpoint>,gvn,sccp,adce,dse,loop-mssa(licm))' \
  -S "$OUT/wine_kpf1/wine-primitives.ll" -o "$OUT/mem1/wine-simd-il2-backing.ll" \
  2>"$OUT/mem1/wine-simd-il2.log"
grep -E 'KWFEX_GUESTVA_AUTO_HOIST_SKIP.*(blend_rects_8888|copy_rect_8888|solid_rects_8888|convert_to_8888)' "$OUT/mem1/wine-simd-il2.log" | sed 's/^/G26_SKIP /' || true
python3 - "$OUT/mem1/wine-simd-il2-backing.ll" <<'PY'
import re, sys
txt = open(sys.argv[1]).read()
m = re.search(r"^define\b[^\n]*@blend_rects_8888\([^\n]*\)\s*[^\n]*\{(.*?)^\}", txt, re.S | re.M)
if m:
    body = m.group(1)
    for idx, vb in enumerate(re.findall(r"(^vector\.body[^:]*:.*?)(?=^\S|\Z)", body, re.S | re.M)):
        lines = vb.splitlines()
        print(f"G26_BLEND_VB[{idx}] {lines[0].strip()} ({len(lines)} lines)")
        if idx in (0, 1, 2):
            for l in lines[:80]:
                print(f"G26_B{idx} {l}")
    # Count icmp/zext/trunc/select/phi patterns across blend_rects_8888 vector bodies
    for pat in ("kwfex.div255", "kwfex.u16chain", "icmp", "zext", "trunc", "select", "alias.scope", "noalias"):
        print(f"G26_BLEND_CNT {pat}={len(re.findall(pat, body))}")
m2 = re.search(r"^define\b[^\n]*@kwfex_wine_convert_to_8888\([^\n]*\)\s*[^\n]*\{(.*?)^\}", txt, re.S | re.M)
if m2:
    b2 = m2.group(1)
    for nm in ("fs.slice.fast.body", "for.body229.i", "vector.body2876", "vector.body2801", "vector.body2748"):
        mm = re.search(rf"(^{re.escape(nm)}[^:]*:.*?)(?=^\S|\Z)", b2, re.S | re.M)
        if mm:
            ls = mm.group(1).splitlines()
            print(f"G26_CONV {nm} ({len(ls)} lines)")
            for l in ls[:55]:
                print(f"G26_C_{nm} {l}")
PY
# Check per-function Wasm SIMD opcode breakdown in wine-kpf1-mem1-simd-il2.wasm vs hand
python3 - "$OUT/mem1/wine-simd-il2-backing.ll" "$OUT/mem1/wine-simd-il2.log" <<'PY'
import re, sys
log = open(sys.argv[2]).read()
print("G26_LOG_REMARKS", len(re.findall(r"remark:", log)))
for l in log.splitlines():
    if "blend_rects_8888" in l or "range_rejected" in l or "vector_width=" in l:
        if "blend_rects_8888" in l or "convert_to_8888" in l:
            if "KWFEX_NARROW_U16_CHAIN_REWRITE" not in l:
                print("G26_LOG", l)
PY
KWFEX_GUESTVA_PROBE_PROFILE=up-fault-unwind \
  opt-22 -verify-each -load-pass-plugin "$OUT/libKwfexGuestVaFrontend.so" \
  -passes=kwfex-guestva-lower -S "$OUT/mem1/wine-simd-il2-backing.ll" \
  -o "$OUT/mem1/wine-simd-il2-markers.ll" 2>"$OUT/mem1/wine-simd-il2-lower.log"
clang-22 --target=wasm64-unknown-unknown -O3 -msimd128 -fno-vectorize -fno-slp-vectorize \
  -c "$OUT/mem1/wine-simd-il2-markers.ll" -o "$OUT/mem1/wine-primitives-simd-il2.o"
wasm-ld-22 -mwasm64 --no-entry --allow-undefined --export-memory -z stack-size=65536 \
  --export=kwfex_mem1_dispatch_v1 \
  --export=kwfex_mem1_dispatch_batch_v1 \
  --export=kwfex_mem1_glyph_aa16_v1 \
  --export=kwfex_mem1_glyph_lcd_v1 \
  --export=kwfex_mem1_pattern_rects_32_v1 \
  --export=kwfex_mem1_stretch_rect_32_v1 \
  --export=kwfex_mem1_gradient_rect_8888 \
  --export=kwfex_mem1_convert_to_8888 \
  --export=kwfex_mem1_cache_reset \
  --export=kwfex_mem1_bind_dtlb \
  --export=kwfex_mem1_bind_dtlb_v2 \
  --export=kwfex_mem1_bind_gen \
  --export=kwfex_mem1_bind_gen_v2 \
  --export=kwfex_mem1_dtlb_invalidate_range \
  --export=kwfex_mem1_dtlb_get_victim_hits \
  --export=kwfex_mem1_dtlb_get_asid_switches \
  --export=kwfex_mem1_dtlb_get_range_invalidations \
  --export=kwfex_mem1_dtlb_get_asid \
  --export=kwfex_mem1_dtlb_get_gen_invalidations \
  --export=kwfex_mem1_bulk_rect_fill32_v1 \
  --export=kwfex_mem1_bulk_rect_copy_v1 \
  --export=kwfex_mem1_bulk_multi_copy32_v1 \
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
  --export=kwfex_mem1_stretch_row_32 \
  --export=kwfex_mem1_shrink_row_32 \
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

# Print concise SIMD opcode comparison (including hand-simd128-ref.wasm)
node "${REPO_ROOT}/core/guestva-llvm/audit_simd_loop_codegen.mjs" \
  "$OUT/mem1/wine-kpf1-mem1-simd-il2.wasm" \
  "$OUT/hand/hand-simd128-ref.wasm" \
  --out "$OUT/simd-audit-g26.json" >/dev/null 2>&1 || true
python3 - "$OUT/simd-audit-g26.json" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
if not p.exists(): sys.exit(0)
d = json.loads(p.read_text())
for k, v in d.items():
    if isinstance(v, list):
        for item in v:
            if isinstance(item, dict) and ("file" in item or "module" in item or "name" in item):
                s = {ik: iv for ik, iv in item.items() if not isinstance(iv, (list, dict))}
                print("G26_AUDIT", json.dumps(s))
    elif isinstance(v, dict):
        s = {ik: iv for ik, iv in v.items() if not isinstance(iv, (list, dict))}
        if s: print("G26_AUDIT", k, json.dumps(s))
PY

# Report LLVM auto-hoist & narrow counts for multi-bpp functions
grep -E 'KWFEX_GUESTVA_AUTO_HOIST|KWFEX_NARROW_.*SUMMARY' "$OUT/mem1/wine-simd-il2.log" | sed 's/^/WINE_IL2_LLVM /' || true

# Build native x86-64 Wine 11.0 db11d0fe oracle for stretch_row_32 / shrink_row_32 (ZERO LGPL in repo!)
python3 - "$OUT/wine_kpf1/primitives.c" "$OUT/mem1/stretch_oracle.c" <<'PY'
import pathlib, re, sys
src_lines = pathlib.Path(sys.argv[1]).read_text().splitlines(keepends=True)
def grab(name):
    pat = re.compile(r"^static\s+(?:inline\s+)?[^;\n]*\b" + re.escape(name) + r"\s*\(")
    idx = [i for i, l in enumerate(src_lines) if pat.match(l)]
    assert len(idx) == 1, f"expected 1 {name}, got {len(idx)}"
    s = idx[0]; d = 0; o = False
    for e in range(s, len(src_lines)):
        for ch in src_lines[e]:
            if ch == "{": d += 1; o = True
            elif ch == "}": d -= 1
        if o and d == 0:
            return "".join(src_lines[s:e+1])
    raise RuntimeError(name)
hdr = r'''#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t BYTE; typedef uint16_t WORD; typedef uint32_t DWORD; typedef int32_t BOOL; typedef int32_t INT;
typedef struct { int32_t x, y; } POINT;
typedef struct { BYTE *bits; int32_t width, height, stride; } dib_info;
enum { R2_BLACK=1, R2_MASKPEN=9, R2_COPYPEN=13, R2_MERGEPEN=15 };
#define STRETCH_ANDSCANS 1
#define STRETCH_ORSCANS 2
#define STRETCH_DELETESCANS 3
#define TRUE 1
#define FALSE 0
struct stretch_params { int err_start, err_add_1, err_add_2; unsigned int length; int dst_inc, src_inc; };
struct rop_codes { DWORD a1, a2, x1, x2; };
static inline void get_rop_codes(INT rop, struct rop_codes *c) {
  static const DWORD a[16][2] = {{0,0},{~0u,~0u},{~0u,~0u},{0,0},{~0u,0},{0,~0u},{0,~0u},{~0u,0},{~0u,0},{0,~0u},{0,~0u},{~0u,0},{0,0},{~0u,~0u},{~0u,~0u},{0,0}};
  static const DWORD x[16][2] = {{0,0},{~0u,~0u},{0,0},{~0u,~0u},{~0u,0},{0,~0u},{~0u,0},{0,~0u},{0,0},{~0u,~0u},{0,0},{~0u,~0u},{~0u,0},{0,~0u},{~0u,0},{0,~0u}};
  c->a1 = a[rop-1][0]; c->a2 = a[rop-1][1]; c->x1 = x[rop-1][0]; c->x2 = x[rop-1][1];
}
static inline DWORD *get_pixel_ptr_32(const dib_info *d, int x, int y) {
  return (DWORD *)(d->bits + (int64_t)y * d->stride + (int64_t)x * 4);
}
'''
main = r'''
static void make_pat(uint8_t *out, uint32_t len, uint32_t seed) {
  uint32_t x = 0x9e3779b9u ^ seed;
  for (uint32_t i = 0; i < len; i += 4) {
    x = x * 1664525u + 1013904223u;
    out[i] = x & 0xffu; out[i+1] = (x>>8) & 0xffu; out[i+2] = (x>>16) & 0xffu; out[i+3] = (x>>24) & 0xffu;
  }
}
int main(int argc, char **argv) {
  if (argc != 6) return 2;
  int is_shrink = argv[1][0] == 'k';
  int src_w = atoi(argv[2]), dst_w = atoi(argv[3]), mode = atoi(argv[4]), keep_dst = atoi(argv[5]);
  int rows = 16;
  uint32_t slen = (uint32_t)(src_w * 4 * rows), dlen = (uint32_t)(dst_w * 4 * rows);
  uint8_t sbuf[16384], dbuf[16384];
  make_pat(sbuf, slen, 0x55aa3311u ^ (uint32_t)src_w);
  make_pat(dbuf, dlen, 0x1133aa55u ^ (uint32_t)dst_w);
  dib_info sd = { sbuf, src_w, rows, src_w * 4 };
  dib_info dd = { dbuf, dst_w, rows, dst_w * 4 };
  struct stretch_params p;
  if (!is_shrink) {
    p.err_start = 3 * src_w - 2 * dst_w; p.err_add_1 = 2 * src_w - 2 * dst_w; p.err_add_2 = 2 * src_w;
    p.length = (unsigned)dst_w; p.dst_inc = 1; p.src_inc = 1;
  } else {
    p.err_start = 3 * dst_w - 2 * src_w; p.err_add_1 = 2 * dst_w - 2 * src_w; p.err_add_2 = 2 * dst_w;
    p.length = (unsigned)src_w; p.dst_inc = 1; p.src_inc = 1;
  }
  for (int y = 0; y < rows; ++y) {
    POINT dp = { 0, y }, sp = { 0, y };
    if (!is_shrink) stretch_row_32(&dd, &dp, &sd, &sp, &p, mode, keep_dst);
    else shrink_row_32(&dd, &dp, &sd, &sp, &p, mode, keep_dst);
  }
  fwrite(dbuf, 1, dlen, stdout);
  return 0;
}
'''
body = "#include <stdlib.h>\n" + hdr + "\n".join(grab(n) for n in ("do_rop_32", "do_rop_codes_32", "rop_codes_from_stretch_mode", "stretch_row_32", "shrink_row_32")) + main
pathlib.Path(sys.argv[2]).write_text(body)
PY
gcc -O2 "$OUT/mem1/stretch_oracle.c" -o "$OUT/mem1/stretch_oracle"
python3 - "$OUT/mem1/stretch_oracle" "$OUT/stretch-oracle.json" <<'PY'
import hashlib, json, subprocess, sys
exe, out = sys.argv[1], sys.argv[2]
cases = [
    ("stretch", 16, 48, 3, 0), ("stretch", 16, 48, 1, 1), ("stretch", 16, 48, 2, 1),
    ("stretch", 37, 113, 3, 0), ("stretch", 37, 113, 1, 1), ("stretch", 37, 113, 2, 1),
    ("shrink", 48, 24, 3, 0), ("shrink", 48, 24, 1, 0), ("shrink", 48, 24, 2, 1),
    ("shrink", 113, 37, 3, 0), ("shrink", 113, 37, 1, 1), ("shrink", 113, 37, 2, 0),
]
res = []
for kind, sw, dw, mode, keep in cases:
    raw = subprocess.check_output([exe, "k" if kind == "shrink" else "s", str(sw), str(dw), str(mode), str(keep)])
    res.append({"kind": kind, "src_w": sw, "dst_w": dw, "rows": 16, "mode": mode, "keep_dst": keep, "sha256": hashlib.sha256(raw).hexdigest()})
open(out, "w").write(json.dumps({"oracle": "native-x86_64-wine-11.0-db11d0fe", "cases": res}, indent=2) + "\n")
print(f"STRETCH_ORACLE_OK cases={len(res)}")
PY

# 5. Apples-to-apples parity, safety & timing benchmark (mem0 vs mem1-IL1 vs mem1-IL2 vs hand-SIMD128)
# Build native x86-64 Wine 11.0 db11d0fe oracle for draw_glyph_8888 / draw_subpixel_glyph_8888 (ZERO LGPL in repo!)
python3 - "$OUT/wine_kpf1/primitives.c" "$OUT/mem1/glyph_oracle.c" <<'PY'
import pathlib, re, sys
src_lines = pathlib.Path(sys.argv[1]).read_text().splitlines(keepends=True)
def grab(name):
    pat = re.compile(r"^static\s+(?:inline\s+)?[^;\n]*\b" + re.escape(name) + r"\s*\(")
    idx = [i for i, l in enumerate(src_lines) if pat.match(l)]
    assert len(idx) == 1, f"expected 1 {name}, got {len(idx)}"
    s = idx[0]; d = 0; o = False
    for e in range(s, len(src_lines)):
        for ch in src_lines[e]:
            if ch == "{": d += 1; o = True
            elif ch == "}": d -= 1
        if o and d == 0:
            return "".join(src_lines[s:e+1])
    raise RuntimeError(name)
hdr = r'''#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t BYTE; typedef uint16_t WORD; typedef uint32_t DWORD; typedef int32_t INT;
typedef struct { int32_t left, top, right, bottom; } RECT;
typedef struct { int32_t x, y; } POINT;
typedef struct { BYTE *bits; int32_t width, height, stride; } dib_info;
struct intensity_range { BYTE r_min, r_max; BYTE g_min, g_max; BYTE b_min, b_max; };
struct font_gamma_ramp { uint32_t gamma; BYTE encode[256]; BYTE decode[256]; };
static inline DWORD *get_pixel_ptr_32(const dib_info *d, int x, int y) {
  return (DWORD *)(d->bits + (int64_t)y * d->stride + (int64_t)x * 4);
}
static inline BYTE *get_pixel_ptr_8(const dib_info *d, int x, int y) {
  return d->bits + (int64_t)y * d->stride + (int64_t)x;
}
'''
main = r'''
static void make_pat(uint8_t *out, uint32_t len, uint32_t seed) {
  uint32_t x = 0x9e3779b9u ^ seed;
  for (uint32_t i = 0; i < len; i += 4) {
    x = x * 1664525u + 1013904223u;
    out[i] = x & 0xffu; out[i+1] = (x>>8) & 0xffu; out[i+2] = (x>>16) & 0xffu; out[i+3] = (x>>24) & 0xffu;
  }
}
static void make_ranges(struct intensity_range ranges[17]) {
  for (int i = 0; i < 17; ++i) {
    uint32_t lo = (uint32_t)(i * 11);
    uint32_t hi = (uint32_t)(i * 15);
    if (lo > 255) lo = 255; if (hi > 255) hi = 255;
    ranges[i].r_min = (BYTE)lo; ranges[i].r_max = (BYTE)(255 - lo / 2);
    ranges[i].g_min = (BYTE)(lo / 2); ranges[i].g_max = (BYTE)hi;
    ranges[i].b_min = (BYTE)lo; ranges[i].b_max = (BYTE)hi;
  }
}
static void make_gamma(struct font_gamma_ramp *g, uint32_t gamma_val) {
  g->gamma = gamma_val;
  for (int i = 0; i < 256; ++i) {
    int j = 255 - i;
    g->decode[i] = (BYTE)((i * i + 127) / 255);
    g->encode[i] = (BYTE)(255 - ((j * j + 127) / 255));
  }
}
int main(int argc, char **argv) {
  if (argc != 2) return 2;
  int w = 19, h = 18;
  uint32_t dlen = (uint32_t)(w * 4 * h);
  uint8_t dbuf[4096], g8[1024], g32[4096];
  make_pat(dbuf, dlen, 0x31415926u);
  for (int y = 0; y < h; ++y) for (int x = 0; x < w; ++x) g8[y * w + x] = (BYTE)((x * 3 + y * 5) % 17);
  for (int y = 0; y < h; ++y) for (int x = 0; x < w; ++x) {
    int i = y * w + x;
    uint32_t v = ((i % 7) == 0) ? 0u : ((((i * 37) & 0xffu) << 16) | (((i * 53) & 0xffu) << 8) | ((i * 71) & 0xffu));
    if (i == 5) v = 0x00ff8000u;
    memcpy(g32 + i * 4, &v, 4);
  }
  RECT rc = { 0, 0, w, h };
  POINT pt = { 0, 0 };
  dib_info dd = { dbuf, w, h, w * 4 };
  if (strcmp(argv[1], "aa16") == 0) {
    struct intensity_range ranges[17]; make_ranges(ranges);
    dib_info gd = { g8, w, h, w };
    draw_glyph_8888(&dd, &rc, &gd, &pt, 0x00e09040u, ranges);
  } else if (strcmp(argv[1], "lcd_null") == 0) {
    dib_info gd = { g32, w, h, w * 4 };
    draw_subpixel_glyph_8888(&dd, &rc, &gd, &pt, 0x00d07030u, NULL);
  } else if (strcmp(argv[1], "lcd_gamma1800") == 0) {
    struct font_gamma_ramp gr; make_gamma(&gr, 1800u);
    dib_info gd = { g32, w, h, w * 4 };
    draw_subpixel_glyph_8888(&dd, &rc, &gd, &pt, 0x00d07030u, &gr);
  } else if (strcmp(argv[1], "lcd_gamma1000") == 0) {
    struct font_gamma_ramp gr; make_gamma(&gr, 1000u);
    dib_info gd = { g32, w, h, w * 4 };
    draw_subpixel_glyph_8888(&dd, &rc, &gd, &pt, 0x00d07030u, &gr);
  } else {
    return 3;
  }
  fwrite(dbuf, 1, dlen, stdout);
  return 0;
}
'''
body = hdr + "\n".join(grab(n) for n in ("blend_color", "aa_color", "aa_rgb", "draw_glyph_8888", "blend_color_gamma", "blend_subpixel", "draw_subpixel_glyph_8888")) + main
pathlib.Path(sys.argv[2]).write_text(body)
PY
gcc -O2 "$OUT/mem1/glyph_oracle.c" -o "$OUT/mem1/glyph_oracle"
python3 - "$OUT/mem1/glyph_oracle" "$OUT/glyph-oracle.json" <<'PY'
import hashlib, json, subprocess, sys
exe, out = sys.argv[1], sys.argv[2]
names = ["aa16", "lcd_null", "lcd_gamma1800", "lcd_gamma1000"]
cases = []
for nm in names:
    raw = subprocess.check_output([exe, nm])
    cases.append({"case": nm, "w": 19, "h": 18, "sha256": hashlib.sha256(raw).hexdigest()})
open(out, "w").write(json.dumps({"oracle": "native-x86_64-wine-11.0-db11d0fe-glyphs", "cases": cases}, indent=2) + "\n")
print(f"GLYPH_ORACLE_OK cases={len(cases)}")
PY

# Build native x86-64 Wine 11.0 db11d0fe oracle for pattern_rects_32 & vertical stretch/shrink rect (ZERO LGPL in repo!)
python3 - "$OUT/wine_kpf1/primitives.c" "$OUT/mem1/pat_stretch_oracle.c" "$OUT/wine_kpf1/dibdrv.h" <<'PY'
import pathlib, re, sys
src_lines = pathlib.Path(sys.argv[1]).read_text().splitlines(keepends=True)
hdr_lines = pathlib.Path(sys.argv[3]).read_text().splitlines(keepends=True)
def grab(name, lines=src_lines):
    pat = re.compile(r"^static\s+(?:inline\s+)?[^;\n]*\b" + re.escape(name) + r"\s*\(")
    idx = [i for i, l in enumerate(lines) if pat.match(l)]
    assert len(idx) == 1, f"expected 1 {name}, got {len(idx)}"
    s = idx[0]; d = 0; o = False
    for e in range(s, len(lines)):
        for ch in lines[e]:
            if ch == "{": d += 1; o = True
            elif ch == "}": d -= 1
        if o and d == 0:
            return "".join(lines[s:e+1])
    raise RuntimeError(name)
def grab_obj(name, lines=src_lines):
    pat = re.compile(r"^static const (?:DWORD|BYTE|WORD|UINT|INT|int|unsigned char|unsigned int|char)\s+" + re.escape(name) + r"\s*\[")
    idx = [i for i, l in enumerate(lines) if pat.match(l)]
    if not idx and lines is src_lines:
        lines = hdr_lines
        idx = [i for i, l in enumerate(lines) if pat.match(l)]
    assert len(idx) == 1, f"expected 1 obj {name}, got {len(idx)}"
    s = idx[0]; e = s
    while e < len(lines) and ";" not in lines[e]:
        e += 1
    return "".join(lines[s:e+1])
hdr = r'''#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t BYTE; typedef uint16_t WORD; typedef uint32_t DWORD; typedef int32_t BOOL; typedef int32_t INT;
typedef int32_t LONG; typedef int64_t INT64; typedef uint64_t UINT64; typedef uint16_t USHORT; typedef uint16_t COLOR16;
typedef struct { BYTE rgbBlue, rgbGreen, rgbRed, rgbReserved; } RGBQUAD;
typedef struct { LONG x, y; COLOR16 Red, Green, Blue, Alpha; } TRIVERTEX;
enum { GRADIENT_FILL_RECT_H = 0, GRADIENT_FILL_RECT_V = 1, GRADIENT_FILL_TRIANGLE = 2 };
typedef struct { int32_t left, top, right, bottom; } RECT;
typedef struct { int32_t x, y; } POINT;
typedef struct {
  BYTE *bits; int32_t width, height, stride;
  const RGBQUAD *color_table;
  int32_t bit_count;
  uint32_t compression, red_mask, green_mask, blue_mask;
  int32_t red_shift, green_shift, blue_shift, red_len, green_len, blue_len;
} dib_info;
typedef struct { void *and; void *xor; } rop_mask_bits;
struct stretch_params { int err_start, err_add_1, err_add_2; unsigned int length; int dst_inc, src_inc; };
struct rop_codes { DWORD a1, a2, x1, x2; };
enum { R2_BLACK=1, R2_MASKPEN=9, R2_COPYPEN=13, R2_MERGEPEN=15 };
static inline void get_rop_codes(INT rop, struct rop_codes *c) {
  static const DWORD a[16][2] = {{0,0},{~0u,~0u},{~0u,~0u},{0,0},{~0u,0},{0,~0u},{0,~0u},{~0u,0},{~0u,0},{0,~0u},{0,~0u},{~0u,0},{0,0},{~0u,~0u},{~0u,~0u},{0,0}};
  static const DWORD x[16][2] = {{0,0},{~0u,~0u},{0,0},{~0u,~0u},{~0u,0},{0,~0u},{~0u,0},{0,~0u},{0,0},{~0u,~0u},{0,0},{~0u,~0u},{~0u,0},{0,~0u},{~0u,0},{0,~0u}};
  c->a1 = a[rop-1][0]; c->a2 = a[rop-1][1]; c->x1 = x[rop-1][0]; c->x2 = x[rop-1][1];
}
#define BI_RGB 0u
#define STRETCH_ANDSCANS 1
#define STRETCH_ORSCANS 2
#define STRETCH_DELETESCANS 3
#define TRUE 1
#define FALSE 0
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
static inline DWORD *get_pixel_ptr_32(const dib_info *d, int x, int y) {
  return (DWORD *)(d->bits + (int64_t)y * d->stride + (int64_t)x * 4);
}
static inline BYTE *get_pixel_ptr_24(const dib_info *d, int x, int y) {
  return d->bits + (int64_t)y * d->stride + (int64_t)x * 3;
}
static inline WORD *get_pixel_ptr_16(const dib_info *d, int x, int y) {
  return (WORD *)(d->bits + (int64_t)y * d->stride + (int64_t)x * 2);
}
static inline BYTE *get_pixel_ptr_8(const dib_info *d, int x, int y) {
  return d->bits + (int64_t)y * d->stride + (int64_t)x;
}
static inline BYTE *get_pixel_ptr_4(const dib_info *d, int x, int y) {
  return d->bits + (int64_t)y * d->stride + (x >> 1);
}
static inline BYTE *get_pixel_ptr_1(const dib_info *d, int x, int y) {
  return d->bits + (int64_t)y * d->stride + (x >> 3);
}
static inline const RGBQUAD *get_dib_color_table(const dib_info *d) {
  return d->color_table;
}
'''
main = r'''
static void make_pat(uint8_t *out, uint32_t len, uint32_t seed) {
  uint32_t x = 0x9e3779b9u ^ seed;
  for (uint32_t i = 0; i < len; i += 4) {
    x = x * 1664525u + 1013904223u;
    out[i] = x & 0xffu; out[i+1] = (x>>8) & 0xffu; out[i+2] = (x>>16) & 0xffu; out[i+3] = (x>>24) & 0xffu;
  }
}
static void run_stretch_rect(const dib_info *dd, int dw, int dh, const dib_info *sd, int sw, int sh, int mode, int keep_dst) {
  int is_x_shr = dw < sw;
  struct stretch_params p;
  if (!is_x_shr) { p.err_start = 3*sw - 2*dw; p.err_add_1 = 2*sw - 2*dw; p.err_add_2 = 2*sw; p.length = (unsigned)dw; p.dst_inc = 1; p.src_inc = 1; }
  else { p.err_start = 3*dw - 2*sw; p.err_add_1 = 2*dw - 2*sw; p.err_add_2 = 2*dw; p.length = (unsigned)sw; p.dst_inc = 1; p.src_inc = 1; }
  if (dh >= sh) {
    int ey = 3*sh - 2*dh, a1 = 2*sh - 2*dh, a2 = 2*sh, sy = 0;
    for (int dy = 0; dy < dh; ++dy) {
      POINT dp = {0, dy}, sp = {0, sy};
      if (!is_x_shr) stretch_row_32(dd, &dp, sd, &sp, &p, mode, keep_dst);
      else shrink_row_32(dd, &dp, sd, &sp, &p, mode, keep_dst);
      if (ey >= 0) { sy++; ey += a1; } else { ey += a2; }
    }
  } else {
    int ey = 3*dh - 2*sh, a1 = 2*dh - 2*sh, a2 = 2*dh, dy = 0, rk = keep_dst;
    for (int sy = 0; sy < sh; ++sy) {
      POINT dp = {0, dy}, sp = {0, sy};
      if (!is_x_shr) stretch_row_32(dd, &dp, sd, &sp, &p, mode, rk);
      else shrink_row_32(dd, &dp, sd, &sp, &p, mode, rk);
      if (ey >= 0) { dy++; ey += a1; rk = keep_dst; } else { ey += a2; rk = 1; }
    }
  }
}
int main(int argc, char **argv) {
  if (argc != 2) return 2;
  uint8_t dbuf[65536], sbuf[65536], bxor[256], band[256];
  if (strncmp(argv[1], "pat_", 4) == 0) {
    int dw = 37, dh = 29, dlen = dw * 4 * dh;
    make_pat(dbuf, (uint32_t)dlen, 0x41424344u);
    make_pat(bxor, 256u, 0x51525354u);
    make_pat(band, 256u, 0x61626364u);
    dib_info dd = { dbuf, dw, dh, dw * 4 };
    dib_info bd = { bxor, 8, 8, 32 };
    RECT rc = { 3, 5, 3 + 31, 5 + 21 };
    POINT org = { 2, 3 };
    rop_mask_bits mb = { strcmp(argv[1], "pat_andxor") == 0 ? band : NULL, bxor };
    pattern_rects_32(&dd, 1, &rc, &org, &bd, &mb);
    fwrite(dbuf, 1, (size_t)dlen, stdout);
    return 0;
  }
  int sw = 0, sh = 0, dw = 0, dh = 0, mode = 3;
  if (sscanf(argv[1], "sr_%dx%d_%dx%d_%d", &sw, &sh, &dw, &dh, &mode) == 5) {
    uint32_t dlen = (uint32_t)(dw * 4 * dh), slen = (uint32_t)(sw * 4 * sh);
    make_pat(dbuf, dlen, 0x71727374u);
    make_pat(sbuf, slen, 0x81828384u);
    dib_info dd = { dbuf, dw, dh, dw * 4 };
    dib_info sd = { sbuf, sw, sh, sw * 4 };
    run_stretch_rect(&dd, dw, dh, &sd, sw, sh, mode, 0);
    fwrite(dbuf, 1, dlen, stdout);
    return 0;
  }
  if (strcmp(argv[1], "grad_h") == 0 || strcmp(argv[1], "grad_v") == 0) {
    int dw = 64, dh = 64, dlen = dw * 4 * dh;
    make_pat(dbuf, (uint32_t)dlen, 0x31323334u);
    dib_info dd = { dbuf, dw, dh, dw * 4 };
    RECT rc = { 4, 4, 60, 60 };
    TRIVERTEX v[2] = {
      { 4, 4, 0x1000, 0x4000, 0xe000, 0xff00 },
      { 60, 60, 0xf000, 0xc000, 0x2000, 0xff00 },
    };
    int mode = strcmp(argv[1], "grad_h") == 0 ? GRADIENT_FILL_RECT_H : GRADIENT_FILL_RECT_V;
    gradient_rect_8888(&dd, &rc, v, mode);
    fwrite(dbuf, 1, (size_t)dlen, stdout);
    return 0;
  }
  int cbpp = 0;
  if (sscanf(argv[1], "conv_%d", &cbpp) == 1) {
    int sw = 64, sh = 48, dlen = sw * 4 * sh;
    int sstride = (sw * cbpp + 7) / 8;
    uint32_t slen = (uint32_t)(sstride * sh);
    RGBQUAD pal[256];
    make_pat((uint8_t *)pal, sizeof(pal), 0x21222324u);
    make_pat(dbuf, (uint32_t)dlen, 0x35363738u);
    make_pat(sbuf, slen, 0x45464748u);
    dib_info dd = { dbuf, sw, sh, sw * 4, NULL, 32, BI_RGB, 0x00ff0000u, 0x0000ff00u, 0x000000ffu, 16, 8, 0, 8, 8, 8 };
    dib_info sd = { sbuf, sw, sh, sstride, cbpp <= 8 ? pal : NULL, cbpp, BI_RGB, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    if (cbpp == 32) { sd.red_mask = 0x00ff0000u; sd.green_mask = 0x0000ff00u; sd.blue_mask = 0x000000ffu; sd.red_shift = 16; sd.green_shift = 8; sd.blue_shift = 0; sd.red_len = sd.green_len = sd.blue_len = 8; }
    else if (cbpp == 16) { sd.red_mask = 0x7c00u; sd.green_mask = 0x03e0u; sd.blue_mask = 0x001fu; sd.red_shift = 10; sd.green_shift = 5; sd.blue_shift = 0; sd.red_len = sd.green_len = sd.blue_len = 5; }
    RECT rc = (cbpp == 4 || cbpp == 1) ? (RECT){ 3, 2, 61, 46 } : (RECT){ 0, 0, 64, 48 };
    convert_to_8888(&dd, &sd, &rc, 0);
    fwrite(dbuf, 1, (size_t)dlen, stdout);
    return 0;
  }
  return 3;
}
'''
conv_src = grab("convert_to_8888")
conv_src = conv_src.replace("src->funcs == &funcs_8888", "(src->compression == BI_RGB && src->red_mask == 0x00ff0000u && src->green_mask == 0x0000ff00u && src->blue_mask == 0x000000ffu)")
conv_src = conv_src.replace("src->funcs == &funcs_555", "(src->compression == BI_RGB && src->red_mask == 0x7c00u && src->green_mask == 0x03e0u && src->blue_mask == 0x001fu)")
conv_src = conv_src.replace("src->rect.left", "0")
pm1_src = grab_obj("pixel_masks_1")
body = hdr + grab_obj("field_masks") + "\n" + pm1_src + "\n" + grab("edge_coord", hdr_lines) + "\n" + "\n".join(grab(n) for n in ("get_field", "memset_32", "do_rop_32", "do_rop_codes_32", "rop_codes_from_stretch_mode", "stretch_row_32", "shrink_row_32", "calc_offset", "calc_brush_offset", "pattern_rects_32", "gradient_rgb_8888", "triangle_coords", "triangle_det", "triangle_weights", "gradient_triangle_8888", "gradient_rect_8888")) + "\n" + conv_src + main
pathlib.Path(sys.argv[2]).write_text(body)
PY
gcc -O2 "$OUT/mem1/pat_stretch_oracle.c" -o "$OUT/mem1/pat_stretch_oracle"
python3 - "$OUT/mem1/pat_stretch_oracle" "$OUT/pat-stretch-oracle.json" <<'PY'
import hashlib, json, subprocess, sys
exe, out = sys.argv[1], sys.argv[2]
names = ["pat_copy", "pat_andxor", "sr_16x16_48x32_3", "sr_16x16_48x32_1", "sr_48x32_19x13_3", "sr_48x32_19x13_2", "grad_h", "grad_v", "conv_32", "conv_24", "conv_16", "conv_8", "conv_4", "conv_1"]
cases = []
for nm in names:
    raw = subprocess.check_output([exe, nm])
    cases.append({"case": nm, "sha256": hashlib.sha256(raw).hexdigest()})
open(out, "w").write(json.dumps({"oracle": "native-x86_64-wine-11.0-db11d0fe-pat-stretch", "cases": cases}, indent=2) + "\n")
print(f"PAT_STRETCH_ORACLE_OK cases={len(cases)}")
PY

node "${SCRIPT_DIR}/bench_mem1_simd.mjs" \
  "$OUT/wine_kpf1/wine-kpf1-core-up64.wasm" \
  "$OUT/mem1/wine-kpf1-mem1-simd.wasm" \
  "$OUT/hand/hand-simd128-ref.wasm" \
  "$OUT/wine_kpf1/wine-kpf1-core-provenance.json" \
  "$OUT/mem1-simd-bench.json" \
  "$OUT/mem1/wine-kpf1-mem1-simd-il2.wasm" \
  "$OUT/stretch-oracle.json" \
  "$OUT/glyph-oracle.json" \
  "$OUT/pat-stretch-oracle.json"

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

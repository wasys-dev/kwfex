#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
: "${STATE_ROOT:?set STATE_ROOT to the shared release root}"
: "${UNKERNEL:?set UNKERNEL to the pinned unkernel worktree}"
: "${KERNEL_WASM:?set KERNEL_WASM to the one staged Track B kernel.wasm}"
WAFEX_CPU=${WAFEX_CPU:-$STATE_ROOT/runtime/wafex-v1.9.1-external}
SLOT_HOST=${SLOT_HOST:-$repo/backends/wafex/wasm/slot_host.mjs}
WAFEX_MODE0_CACHE=${WAFEX_MODE0_CACHE:-0}
MEM32_TABLE32=${MEM32_TABLE32:-0}
[[ $WAFEX_MODE0_CACHE == 0 || $WAFEX_MODE0_CACHE == 1 ]] || {
  echo "WAFEX_MODE0_CACHE must be 0 or 1" >&2; exit 2;
}
[[ $MEM32_TABLE32 == 0 || $MEM32_TABLE32 == 1 ]] || {
  echo "MEM32_TABLE32 must be 0 or 1" >&2; exit 2;
}
[[ -f $KERNEL_WASM ]] || { echo "missing kernel: $KERNEL_WASM" >&2; exit 2; }
OUT=${OUT:-/tmp/kwfex-wafex-c2-dual-va-mode$WAFEX_MODE0_CACHE}
musl_gcc=${MUSL_GCC:-$STATE_ROOT/pilot/wasm/musl-toolchain/musl-gcc}
[[ -x $musl_gcc ]] || { echo "missing musl-gcc: $musl_gcc" >&2; exit 2; }
mkdir -p "$OUT/root/proc"
kernel_dir=$(cd "$(dirname "$KERNEL_WASM")" && pwd)
ln -sfn "$kernel_dir/kernel32.wasm" "$OUT/kernel32.wasm"
ln -sfn "$kernel_dir/track-b.link.map" "$OUT/track-b.link.map"
ln -sfn "$kernel_dir/build-evidence.txt" "$OUT/build-evidence.txt"

"$musl_gcc" -static -O2 -march=x86-64 -mtune=generic -fno-pie -no-pie \
  -fcf-protection=none -fno-stack-protector \
  "$STATE_ROOT/handoffs/evidence/mm_dual_va_pfn_smc.c" \
  -o "$OUT/mm_dual_va_pfn_smc"
"$musl_gcc" -static -O2 -fno-pie -no-pie -fno-stack-protector \
  "$here/track-b-dual-va-init.c" -o "$OUT/init"
install -m 0755 "$OUT/init" "$OUT/root/init"
install -m 0755 "$OUT/mm_dual_va_pfn_smc" "$OUT/root/mm_dual_va_pfn_smc"
(cd "$OUT/root" && find . -print0 | LC_ALL=C sort -z \
  | cpio --quiet --null --reproducible --owner=0:0 -o -H newc \
      > "$OUT/dual-va-initramfs.cpio")

export OUT UNKERNEL WAFEX_CPU SLOT_HOST WAFEX_MODE0_CACHE MEM32_TABLE32
export KERNEL_WASM INITRD="$OUT/dual-va-initramfs.cpio"
export WORKLOAD=mm_dual_va_pfn_smc PHASE_STATS=1
export REQUIRED_MARKERS='TRACK_B_DUAL_BEGIN,PHASE1_HIT_OK,PHASE2_KERNEL_PWRITE_OK,PHASE3_USER_VA2_STORE_OK,PHASE4_PROCMEM_VA2_OK,DUAL_VA_PFN_SMC_PASS'
export OUTPUT_BEGIN=$'TRACK_B_GUEST_OUTPUT_BEGIN\n'
export OUTPUT_END=$'TRACK_B_GUEST_OUTPUT_END\n'
node "$here/verify-track-b-elf.mjs" | tee "$OUT/dual-va-run.log"
cp "$OUT/track-b-run.json" "$OUT/dual-va-run.json"
cp "$OUT/track-b-serial.log" "$OUT/dual-va-serial.log"

python3 - "$OUT/dual-va-run.json" "$WAFEX_MODE0_CACHE" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding='utf-8'))
mode = int(sys.argv[2])
serial = open(report_path := sys.argv[1].replace('dual-va-run.json', 'dual-va-serial.log'), encoding='utf-8').read()
expected = ('PHASE1_HIT_OK', 'PHASE2_KERNEL_PWRITE_OK',
            'PHASE3_USER_VA2_STORE_OK', 'PHASE4_PROCMEM_VA2_OK',
            'DUAL_VA_PFN_SMC_PASS')
for marker in expected:
    if marker not in serial:
        raise SystemExit(f'missing serial marker: {marker}')
stats = report['phaseStats']
if mode:
    p1_hits = stats['phase1_hit']['delta']['hits']
    wafex_info = report.get('wafex', {})
    tail_hits = wafex_info.get('directTailTargetHits', wafex_info.get('directTailHits', 0))
    dispatch_mode = report.get('actualRuntimeConfig', {}).get('activeModeMask', 0)
    if p1_hits < 1 or (p1_hits + (tail_hits if dispatch_mode == 3 else 0)) < 15:
        raise SystemExit(
            f'Mode 0 phase 1 did not record at least 15 cache/tail hits '
            f'(hits={p1_hits}, tail_hits={tail_hits}, mode={dispatch_mode})'
        )
else:
    if report['wafex']['cacheHits'] != 0 or any(
        s.get('delta', {}).get('hits', 0)
        for s in stats.values() if isinstance(s, dict)
    ):
        raise SystemExit('Mode 0 OFF unexpectedly reported persistent cache hits')
print('phase_eviction_attribution')
for name in ('phase2_kernel_pwrite', 'phase3_user_va2_store', 'phase4_procmem_va2'):
    d = stats[name]['delta']
    owner_id = stats[name]['firstEvictionOwner']
    owner = {0: 'none_this_phase', 1: 'physical_pfn_direct',
             2: 'other_nonphysical_mm_invalidation'}[owner_id]
    if mode and d['total_inval_evictions'] != 0 and owner_id == 0:
        raise SystemExit(f'{name}: eviction count is nonzero but has no owner')
    print(f"{name}: phys_calls={d['phys_inval_calls']} "
          f"direct_evictions={d['phys_inval_direct_evictions']} "
          f"other_evictions={d['other_inval_evictions']} "
          f"total_evictions={d['total_inval_evictions']} "
          f'first_owner={owner}')
phase4 = stats['phase4_procmem_va2']
if mode and (phase4['delta']['phys_inval_direct_evictions'] == 0 or
             phase4['firstEvictionOwner'] != 1):
    raise SystemExit('phase4_procmem_va2: direct physical-PFN eviction was not first')
PY

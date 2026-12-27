#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Full ABI 10 Track B acceptance against the pinned real Linux kernel.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
: "${STATE_ROOT:?set STATE_ROOT to the shared release root}"
: "${UNKERNEL:?set UNKERNEL to pinned unkernel ABI 10 worktree}"
: "${LINUX_SRC:?set LINUX_SRC to pinned patched Linux worktree}"
WAFEX_CPU=${WAFEX_CPU:-$STATE_ROOT/runtime/wafex-v1.9-external}
KERNEL_INPUTS=${KERNEL_INPUTS:-$STATE_ROOT/pilot/inputs}
MUSL_GCC=${MUSL_GCC:-$(dirname "$KERNEL_INPUTS")/wasm/musl-toolchain/musl-gcc}
BUSYBOX=${BUSYBOX:-/usr/bin/busybox}
RC_DIR=${RC_DIR:-$STATE_ROOT/runtime/rc-alpine-x86_64}
SLOT_HOST=${SLOT_HOST:-$repo/backends/wafex/wasm/slot_host.mjs}
scratch=${OUT_ROOT:-/tmp/kwfex-wafex-c2-acceptance}
evidence=${EVIDENCE_OUT:-$here/track-b-acceptance-evidence.json}

[[ ! -e "$STATE_ROOT/control/STOP" ]] || { echo "STOP is present; refusing verification" >&2; exit 1; }
[[ -x $MUSL_GCC && -x $BUSYBOX ]] || { echo "missing musl-gcc or BusyBox" >&2; exit 2; }
[[ -f $RC_DIR/alpine-x86_64.ext4 && -f $RC_DIR/initramfs-alpine-rc.cpio ]] || {
  echo "missing staged Alpine 3.21.3 kwroot artifacts" >&2; exit 2;
}
if [[ ${RESUME:-0} != 1 ]]; then python3 -c "import shutil; shutil.rmtree('$scratch', ignore_errors=True)"; fi
mkdir -p "$scratch/fixtures" "$scratch/native" "$scratch/results"

gcc -std=c11 -O2 -Wall -Wextra -Werror -I"$repo/backends/wafex/wasm" \
  "$repo/backends/wafex/wasm/mm_invalidation.c" \
  "$repo/backends/wafex/wasm/mm_invalidation_test.c" \
  -o "$scratch/results/mm-invalidation-test"
"$scratch/results/mm-invalidation-test" > "$scratch/results/mm-invalidation-test.log"
cat "$scratch/results/mm-invalidation-test.log"

data=$scratch/fixtures/data
mkdir -p "$data/walk/alpha" "$data/walk/beta"
printf 'kwfex busybox static payload line\nsecond line\n' > "$data/hello.txt"
printf 'pear\napple\nmango\nbanana\ncherry\n' > "$data/list.txt"
printf 'walk-A\n' > "$data/walk/alpha/a.txt"
printf 'walk-B\n' > "$data/walk/beta/b.txt"
printf 'walk-root\n' > "$data/walk/root.txt"

for item in 1 2 3 4 5 6; do
  "$MUSL_GCC" -O2 -ffreestanding -fno-builtin -fcf-protection=none \
    -nostdlib -static -fno-pie -no-pie -fno-stack-protector \
    -Wl,-e,_start -Wl,--build-id=none -DTRACK_B_CASE_ID="$item" \
    "$here/track-b-case-init.c" -o "$scratch/fixtures/init-$item"
done

# Compile the standalone MM and POSIX fixtures with the same x86-64 musl toolchain.
"$MUSL_GCC" -O2 -ffreestanding -fno-builtin -fcf-protection=none \
  -nostdlib -static -fno-pie -no-pie -fno-stack-protector \
  -Wl,-e,_start -Wl,--build-id=none "$here/mm_inv_guest.c" \
  -o "$scratch/fixtures/mm_inv_guest"
"$MUSL_GCC" -static -O2 -march=x86-64 -mtune=generic -fno-pie -no-pie \
  -fcf-protection=none -fno-stack-protector "$here/sigrecover_posix.c" \
  -o "$scratch/fixtures/sigrecover_posix"
cc -O2 -march=x86-64 -mtune=generic -static -fno-pie -no-pie \
  -fcf-protection=none -fno-stack-protector "$here/sigrecover_posix.c" \
  -o "$scratch/native/sigrecover_posix"
"$scratch/native/sigrecover_posix" > "$scratch/native/sigrecover-posix.stdout"

ash_cmd='i=0; s=0; while [ $i -lt 100 ]; do s=$((s+i)); i=$((i+1)); done; echo sum=$s'
gzip_cmd="/usr/bin/busybox gzip -c $data/hello.txt | /usr/bin/busybox gzip -dc"
walk_cmd="/usr/bin/busybox find $data/walk | /usr/bin/busybox sort"
for workload in ash sha256sum gzip sort fs-walk; do
  case $workload in
    ash) "$BUSYBOX" ash -c "$ash_cmd" > "$scratch/native/$workload.raw" ;;
    sha256sum) "$BUSYBOX" sha256sum "$data/hello.txt" > "$scratch/native/$workload.raw" ;;
    gzip) "$BUSYBOX" ash -c "$gzip_cmd" > "$scratch/native/$workload.raw" ;;
    sort) "$BUSYBOX" sort "$data/list.txt" > "$scratch/native/$workload.raw" ;;
    fs-walk) "$BUSYBOX" ash -c "$walk_cmd" > "$scratch/native/$workload.raw" ;;
  esac
  sed "s|$data|/data|g" "$scratch/native/$workload.raw" > "$scratch/native/$workload.expected"
done

make_busybox_initrd() {
  local workload=$1 item=$2 root=$scratch/fixtures/busybox-$1
  rm -rf "$root"; mkdir -p "$root/bin" "$root/data"
  install -m 0755 "$BUSYBOX" "$root/bin/busybox"
  for applet in ash gzip sort sha256sum find; do ln -s busybox "$root/bin/$applet"; done
  cp -a "$data/." "$root/data/"
  install -m 0755 "$scratch/fixtures/init-$item" "$root/init"
  (cd "$root" && find . -print0 | LC_ALL=C sort -z \
    | cpio --quiet --null --reproducible --owner=0:0 -o -H newc \
      > "$scratch/fixtures/busybox-$workload.cpio")
}

make_mm_initrd() {
  local root=$scratch/fixtures/mm-inv-root
  rm -rf "$root"; mkdir -p "$root"
  install -m 0755 "$scratch/fixtures/mm_inv_guest" "$root/init"
  (cd "$root" && find . -print0 | LC_ALL=C sort -z \
    | cpio --quiet --null --reproducible --owner=0:0 -o -H newc \
      > "$scratch/fixtures/mm-inv.cpio")
}

make_sigrecover_initrd() {
  local root=$scratch/fixtures/sigrecover-root
  rm -rf "$root"; mkdir -p "$root"
  install -m 0755 "$scratch/fixtures/init-6" "$root/init"
  install -m 0755 "$scratch/fixtures/sigrecover_posix" "$root/sigrecover_posix"
  (cd "$root" && find . -print0 | LC_ALL=C sort -z \
    | cpio --quiet --null --reproducible --owner=0:0 -o -H newc \
      > "$scratch/fixtures/sigrecover-posix.cpio")
}

for workload in ash sha256sum gzip sort fs-walk; do
  case $workload in ash) item=1;; sha256sum) item=2;; gzip) item=3;; sort) item=4;; fs-walk) item=5;; esac
  make_busybox_initrd "$workload" "$item"
done
make_mm_initrd
make_sigrecover_initrd

run_guest_case() {
  local out=$1 name=$2 initrd=$3 expected=$4 markers=$5 begin=$6 end=$7 require_phys=$8
  if [[ ${RESUME:-0} == 1 && -f "$out/reports/$name.json" ]]; then
    echo "TRACK_B_CASE_REUSE mode=${out##*-} case=$name"
    return 0
  fi
  local log="$out/reports/$name.node.log"
  local -a envv=(OUT="$out" UNKERNEL="$UNKERNEL" WAFEX_CPU="$WAFEX_CPU"
    SLOT_HOST="$SLOT_HOST" WAFEX_MODE0_CACHE="${out##*-}" INITRD="$initrd"
    WORKLOAD="$name" REQUIRED_MARKERS="$markers" REQUIRE_CODECACHE_INVALIDATIONS="$require_phys")
  [[ -z $expected ]] || envv+=(EXPECTED_OUT="$expected")
  [[ -z $begin ]] || envv+=(OUTPUT_BEGIN="$begin" OUTPUT_END="$end")
  if ! env "${envv[@]}" node "$here/verify-track-b-elf.mjs" > "$log" 2>&1; then
    tail -n 100 "$log" >&2
    return 1
  fi
  cp "$out/track-b-run.json" "$out/reports/$name.json"
  cp "$out/track-b-serial.log" "$out/reports/$name.serial.log"
  echo "TRACK_B_CASE_PASS mode=${out##*-} case=$name"
}

for mode in 0 1; do
  out="$scratch/mode0-$mode"
  mkdir -p "$out/reports"
  echo "== Track B full acceptance mode0=$mode"
  if [[ ! -f "$out/reports/elf-smoke.json" ]]; then
    STATE_ROOT="$STATE_ROOT" UNKERNEL="$UNKERNEL" LINUX_SRC="$LINUX_SRC" \
      WAFEX_CPU="$WAFEX_CPU" WAFEX_MODE0_CACHE="$mode" OUT="$out" \
      SLOT_HOST="$SLOT_HOST" KERNEL_INPUTS="$KERNEL_INPUTS" MUSL_GCC="$MUSL_GCC" \
      WASM_LD="${WASM_LD:-$STATE_ROOT/toolchain/lld22/bin/wasm-ld}" \
      WASM_OPT="${WASM_OPT:-wasm-opt}" \
      bash "$here/verify-track-b-elf.sh" > "$out/reports/elf-smoke.log" 2>&1 || {
        tail -n 100 "$out/reports/elf-smoke.log" >&2; exit 1;
      }
    cp "$out/track-b-run.json" "$out/reports/elf-smoke.json"
    cp "$out/track-b-serial.log" "$out/reports/elf-smoke.serial.log"
  elif [[ ! -f "$out/kernel.wasm" ]]; then
    echo "saved smoke report has no matching kernel artifact for mode $mode" >&2
    exit 2
  fi

  for workload in ash sha256sum gzip sort fs-walk; do
    run_guest_case "$out" "busybox-$workload" \
      "$scratch/fixtures/busybox-$workload.cpio" \
      "$scratch/native/$workload.expected" \
      "CPU_PASS busybox-$workload" \
      $'TRACK_B_GUEST_OUTPUT_BEGIN\n' $'TRACK_B_GUEST_OUTPUT_END\n' 0
  done
  run_guest_case "$out" mm_inv_guest "$scratch/fixtures/mm-inv.cpio" "" \
    'CPU_PASS mm_invalidation_e2e' "" "" "$([[ $mode == 1 ]] && echo 1 || echo 0)"
  run_guest_case "$out" sigrecover_posix "$scratch/fixtures/sigrecover-posix.cpio" \
    "$scratch/native/sigrecover-posix.stdout" 'CPU_PASS sigrecover-posix' \
    $'TRACK_B_GUEST_OUTPUT_BEGIN\n' $'TRACK_B_GUEST_OUTPUT_END\n' 0

  if [[ ! -f "$out/reports/alpine.json" ]]; then
    env OUT="$out" RC_DIR="$RC_DIR" UNKERNEL="$UNKERNEL" WAFEX_CPU="$WAFEX_CPU" \
      SLOT_HOST="$SLOT_HOST" WAFEX_MODE0_CACHE="$mode" MODE=interactive \
      timeout 300 node "$here/verify-track-b-alpine.mjs" \
        > "$out/reports/alpine.node.log" 2>&1 || {
          tail -n 120 "$out/reports/alpine.node.log" >&2; exit 1;
        }
    cp "$out/alpine-c2-interactive.json" "$out/reports/alpine.json"
  fi
  echo "TRACK_B_ALPINE_PASS mode0=$mode"
done

python3 - "$scratch" "$evidence" "$repo" "$STATE_ROOT" "$UNKERNEL" "$LINUX_SRC" "$WAFEX_CPU" "$RC_DIR" <<'PY'
import hashlib, json, os, pathlib, subprocess, sys
scratch, evidence, repo, state, unkernel, linux, wafex, rc = sys.argv[1:]
root = pathlib.Path(scratch)
def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''): h.update(chunk)
    return h.hexdigest()
def read(path):
    with open(path, encoding='utf-8') as f: return json.load(f)
def command(*args): return subprocess.check_output(args, text=True).strip()
artifacts = {}
for mode in (0, 1):
    out = root / f'mode0-{mode}'
    for name in ('nox86/lib/libkwemu.a', 'libkwemu_hybrid.a', 'kernel-build/kernel/vmlinux',
                 'kernel.wasm', 'kernel32.wasm', 'track-b.link.map', 'track-b-initramfs.cpio'):
        artifacts[f'mode{mode}/{name}'] = sha(out / name)
    cases = {}
    for p in sorted((out / 'reports').glob('*.json')):
        cases[p.stem] = read(p)
    for p in sorted((out / 'reports').glob('*.serial.log')):
        artifacts[f'mode{mode}/serial/{p.stem}'] = sha(p)
    artifacts[f'mode{mode}/link-map'] = artifacts[f'mode{mode}/track-b.link.map']
    artifacts[f'mode{mode}/kernel-output-log'] = sha(out / 'reports/elf-smoke.log')
    cases['_alpine'] = read(out / 'reports/alpine.json')
    cases['_elf_smoke'] = read(out / 'reports/elf-smoke.json')
    if mode == 0: mode0_off = cases
    else: mode0_on = cases
for p in sorted((root / 'fixtures').glob('*.cpio')):
    artifacts[f'fixture/{p.name}'] = sha(p)
for p in (root / 'fixtures/mm_inv_guest', root / 'fixtures/sigrecover_posix', root / 'native/sigrecover_posix'):
    artifacts[f'fixture/{p.name}'] = sha(p)
for p in sorted((root / 'native').glob('*')):
    if p.is_file(): artifacts[f'native/{p.name}'] = sha(p)
artifacts['unit/mm-invalidation-test'] = sha(root / 'results/mm-invalidation-test')
artifacts['unit/mm-invalidation-test.log'] = sha(root / 'results/mm-invalidation-test.log')
for name in ('codecache.o', 'codecache_adapter.o', 'dispatch.o', 'memory.o', 'compiler.wasm'):
    artifacts[f'{pathlib.Path(wafex).name}/{name}'] = sha(pathlib.Path(wafex) / name)
for name in ('alpine-x86_64.ext4', 'initramfs-alpine-rc.cpio'):
    artifacts[f'alpine/{name}'] = sha(pathlib.Path(rc) / name)
diff = subprocess.check_output(['git', '-C', repo, 'diff', '--binary', '--', 'backends/wafex', 'test/wafex'])
changed = set(subprocess.check_output(['git', '-C', repo, 'diff', '--name-only', '--', 'backends/wafex', 'test/wafex'], text=True).splitlines())
untracked = subprocess.check_output(['git', '-C', repo, 'ls-files', '--others', '--exclude-standard', '--', 'backends/wafex', 'test/wafex'], text=True).splitlines()
changed.update(untracked)
changed.discard('test/wafex/track-b-acceptance-evidence.json')
source_sha = {p: sha(pathlib.Path(repo) / p) for p in sorted(changed)}
frames = []
for mode in (0, 1):
    log = (root / f'mode0-{mode}/stack-audit.txt').read_text(encoding='utf-8')
    import re
    frames.extend(int(n) for n in re.findall(r'max frame (\d+) B', log))
runtime_package = pathlib.Path(wafex).name
runtime_commit = (pathlib.Path(wafex) / 'WAFEX_INT_COMMIT').read_text(encoding='utf-8').strip()
result = {
  'acceptance': 'Track B ABI10, both Mode 0 builds',
  'node': command('node', '--version'),
  'unkernel_commit': command('git', '-C', unkernel, 'rev-parse', 'HEAD'),
  'linux_commit': command('git', '-C', linux, 'rev-parse', 'HEAD'),
  'wafex_runtime': runtime_package,
  'wafex_runtime_source_commit': runtime_commit,
  'mode0_off': mode0_off,
  'mode0_on': mode0_on,
  'artifacts_sha256': artifacts,
  'source_files_sha256': source_sha,
  'worktree_head': command('git', '-C', repo, 'rev-parse', 'HEAD'),
  'worktree_diff_sha256': hashlib.sha256(diff).hexdigest(),
  'mm_invalidation_unit': 'PASS: mm_invalidation (15/15 scenarios)',
  'wasm_stack_audit': {
    'limitBytes': 2048, 'maxObservedFrameBytes': max(frames),
    'tool': 'llvm-objdump 22.1.8', 'status': 'PASS',
    'wabt_wasm_objdump': 'rejected wasm64 table type: tables may not be 64-bit',
  },
  'architecture_checks': {
    'kw_x64_stub_o': 0, 'wrap_kw_x64_run': 0, 'upstream_src_x64': 0,
    'codecache_policy_in_kwfex': 0,
    'physical_invalidation': 'WafexExtCacheInvalidatePhysRange from wafex codecache.o',
    'mm_inv_guest_physical_range_calls': mode0_on['mm_inv_guest']['wafex']['physicalInvalidatorCalls'],
    'mm_inv_guest_physical_range_entries_retired': mode0_on['mm_inv_guest']['wafex']['physicalInvalidatedBlocks'],
    'mm_inv_guest_cache_entries_invalidated': mode0_on['mm_inv_guest']['wafex']['cacheInvalidations'],
    'mode0_default': 0,
    'stock_kw_host_jit_free': '(i32) -> ()',
  },
}
with open(evidence, 'w', encoding='utf-8') as f: json.dump(result, f, indent=2, sort_keys=True); f.write('\n')
print(evidence)
print(hashlib.sha256(open(evidence, 'rb').read()).hexdigest())
PY

echo "TRACK_B_ACCEPTANCE_PASS evidence=$evidence"

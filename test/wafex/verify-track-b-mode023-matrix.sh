#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
: "${STATE_ROOT:?set STATE_ROOT to the shared release root}"
: "${UNKERNEL:?set UNKERNEL to the pinned ABI 10 unkernel worktree}"
: "${WAFEX_CPU:?set WAFEX_CPU to the compiler package used by the kernel}"
: "${BUNDLE:?set BUNDLE to the staged Track B bundle}"
SLOT_HOST=${SLOT_HOST:-$repo/backends/wafex/wasm/slot_host.mjs}
MUSL_GCC=${MUSL_GCC:-$STATE_ROOT/pilot/wasm/musl-toolchain/musl-gcc}
RC_DIR=${RC_DIR:-$STATE_ROOT/runtime/rc-alpine-x86_64}
OUT_ROOT=${OUT_ROOT:-/tmp/kwfex-wafex-track-b-mode023}
SERIAL_DIR=${SERIAL_DIR:-$BUNDLE/serials}
REPORT_DIR=${REPORT_DIR:-$BUNDLE/reports}
mkdir -p "$OUT_ROOT/fixtures" "$SERIAL_DIR" "$REPORT_DIR"

fixtures="$OUT_ROOT/fixtures"
bb_root="$fixtures/bb_2pass"
rm -rf "$bb_root"
mkdir -p "$bb_root/bin" "$bb_root/dev" "$bb_root/proc" "$bb_root/tmp"
install -m 0755 /usr/bin/busybox "$bb_root/bin/busybox"
cat > "$fixtures/bb_init.c" <<'EOF'
#include <unistd.h>
#include <sys/wait.h>
#include <sys/reboot.h>
static void run(const char *cmd) {
  pid_t p = fork();
  if (!p) { char *av[] = {"/bin/busybox", "sh", "-c", (char *)cmd, 0}; execv(av[0], av); _exit(127); }
  int st = 0; while (waitpid(p, &st, 0) < 0) {}
}
static void pass(const char *tag) {
  run(tag);
  run("seq 1 500 | /bin/busybox sort -rn | head -n 5");
  run("seq 1 200 | /bin/busybox gzip -c | /bin/busybox gzip -dc | /bin/busybox wc -l");
}
int main(void) {
  write(1, "TRACK_B_GUEST_OUTPUT_BEGIN\n", 27);
  write(1, "BB_PASS1_BEGIN\n", 15); pass("echo P1"); write(1, "BB_PASS1_END\n", 13);
  write(1, "BB_PASS2_BEGIN\n", 15); pass("echo P2"); write(1, "BB_PASS2_END\n", 13);
  write(1, "TRACK_B_GUEST_OUTPUT_END\n", 25);
  sync(); reboot(RB_POWER_OFF); return 0;
}
EOF
gcc -O2 -static -o "$bb_root/init" "$fixtures/bb_init.c"
(cd "$bb_root" && find . -print0 | LC_ALL=C sort -z \
  | cpio --quiet --null --reproducible --owner=0:0 -o -H newc \
  > "$fixtures/bb_2pass.cpio")
{
  printf 'BB_PASS1_BEGIN\nP1\n'
  /usr/bin/busybox ash -c 'seq 1 500 | /usr/bin/busybox sort -rn | /usr/bin/busybox head -n 5'
  /usr/bin/busybox ash -c 'seq 1 200 | /usr/bin/busybox gzip -c | /usr/bin/busybox gzip -dc | /usr/bin/busybox wc -l'
  printf 'BB_PASS1_END\nBB_PASS2_BEGIN\nP2\n'
  /usr/bin/busybox ash -c 'seq 1 500 | /usr/bin/busybox sort -rn | /usr/bin/busybox head -n 5'
  /usr/bin/busybox ash -c 'seq 1 200 | /usr/bin/busybox gzip -c | /usr/bin/busybox gzip -dc | /usr/bin/busybox wc -l'
  printf 'BB_PASS2_END\n'
} > "$fixtures/bb_2pass.expected"

make_elf_initrd() {
  local name=$1 elf=$2
  local root="$fixtures/$name-root"
  rm -rf "$root"
  bash "$here/make-guest-initramfs.sh" --out "$root" --elf "$elf" \
    --argv '["app"]' >/dev/null
  cp "$root/init.cpio" "$fixtures/$name.cpio"
}

make_elf_initrd tail_probe "$STATE_ROOT/handoffs/evidence/probes/tail_mode23_probe.elf"
make_elf_initrd tail_fault_probe "$STATE_ROOT/handoffs/evidence/probes/tail_mode23_fault_probe.elf"
make_elf_initrd late_alias_smc "$STATE_ROOT/handoffs/evidence/probes/late_alias_smc_probe.elf"

gcc -O2 -static -nostdlib -fno-builtin -fno-pie -no-pie -fno-stack-protector \
  -Wl,-e,_start -Wl,--build-id=none "$here/mm_inv_guest.c" \
  -o "$fixtures/mm_inv_guest"
make_elf_initrd mm_inv_guest "$fixtures/mm_inv_guest"

py_work="$OUT_ROOT/py312"
  if [[ ! -f "$py_work/layer12-dynpython/stage/bin/python3" ]]; then
    bash "$STATE_ROOT/worktrees/h3/kwfex/tools/userland/build_layer12_dynpython.sh" \
    --out-dir "$py_work" > "$OUT_ROOT/py312-build.log" 2>&1
fi
py_stage="$py_work/layer12-dynpython/stage"
install -m 0644 "$STATE_ROOT/handoffs/evidence/probes/py312_real_bench.py" \
  "$py_stage/py312_real_bench.py"
cat > "$fixtures/py_init.c" <<'EOF'
#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/reboot.h>
int main(void) {
  pid_t p = fork();
  if (!p) {
    char *av[] = {"/bin/python3", "-I", "-S", "/py312_real_bench.py", 0};
    char *ev[] = {"PYTHONPATH=/usr/lib/python312.zip", "PYTHONHOME=/usr", "LANG=C.UTF-8", 0};
    execve(av[0], av, ev); _exit(127);
  }
  int st = 0; while (waitpid(p, &st, 0) < 0) {}
  printf("CHILD_STATUS=%04x\n", st); fflush(stdout);
  sync(); reboot(RB_POWER_OFF); return 0;
}
EOF
gcc -O2 -static -o "$py_stage/init" "$fixtures/py_init.c"
(cd "$py_stage" && find . -print0 | LC_ALL=C sort -z \
  | cpio --quiet --null --reproducible --owner=0:0 -o -H newc \
  > "$fixtures/py312_bench.cpio")

run_verifier() {
  local name=$1 width=$2 mode=$3 initrd=$4 markers=$5 multi=$6 direct=$7 expected=${8:-} require_inval=${9:-0}
  local mode_tag="m$mode" width_tag="w$width"
  local out="$OUT_ROOT/run-$name-$width_tag-$mode_tag"
  mkdir -p "$out"
  ln -sfn "$BUNDLE/kernel32.wasm" "$out/kernel32.wasm"
  ln -sfn "$BUNDLE/track-b.link.map" "$out/track-b.link.map"
  ln -sfn "$BUNDLE/build-evidence.txt" "$out/build-evidence.txt"
  local kernel="$BUNDLE/kernel.wasm" mem32=0
  if [[ $width == 32 ]]; then kernel="$BUNDLE/kernel32.wasm"; mem32=1; fi
  local -a extra=()
  if [[ -n $expected ]]; then
    extra+=(EXPECTED_OUT="$expected" OUTPUT_BEGIN=$'TRACK_B_GUEST_OUTPUT_BEGIN\n' OUTPUT_END=$'TRACK_B_GUEST_OUTPUT_END\n')
  fi
  local log="$out/node.log"
  if ! env OUT="$out" UNKERNEL="$UNKERNEL" WAFEX_CPU="$WAFEX_CPU" \
      SLOT_HOST="$SLOT_HOST" INITRD="$initrd" WORKLOAD="$name" \
      CMDLINE='console=hvc0 rdinit=/init' KERNEL_WASM="$kernel" \
      KERNEL32_WASM="$BUNDLE/kernel32.wasm" MEM32_TABLE32="$mem32" \
      WAFEX_MODE0_CACHE=1 WAFEX_DISPATCH_MODE="$mode" \
      WAFEX_MULTIBLOCK="$([[ $mode == 0 ]] && echo 0 || echo 1)" \
      WAFEX_HOIST_FAST_MEM="$([[ $mode == 0 ]] && echo 0 || echo 1)" \
      REQUIRE_MULTI_BB="$multi" REQUIRE_DIRECT_TAIL_HITS="$direct" \
      REQUIRE_CODECACHE_INVALIDATIONS="$require_inval" \
      BACKEND_STATS_LEN="${BACKEND_STATS_LEN:-31}" \
      REQUIRE_PFN_REBIND="${REQUIRE_PFN_REBIND:-0}" \
      REQUIRED_MARKERS="$markers" "${extra[@]}" \
      timeout 360 node "$here/verify-track-b-elf.mjs" > "$log" 2>&1; then
    tail -n 100 "$log" >&2
    return 1
  fi
  cp "$out/track-b-run.json" "$REPORT_DIR/$name-$width_tag-$mode_tag.json"
  cp "$out/track-b-serial.log" "$SERIAL_DIR/$name-$width_tag-$mode_tag.serial.log"
  echo "MODE023_PASS workload=$name width=$width mode=$mode"
}

run_alpine() {
  local width=$1 mode=$2 mem32=0 kernel="$BUNDLE/kernel.wasm"
  if [[ $width == 32 ]]; then mem32=1; kernel="$BUNDLE/kernel32.wasm"; fi
  local tag="alpine-w$width-m$mode"
  local out="$OUT_ROOT/$tag"
  mkdir -p "$out"
  ln -sfn "$BUNDLE/track-b.link.map" "$out/track-b.link.map"
  ln -sfn "$BUNDLE/build-evidence.txt" "$out/build-evidence.txt"
  if ! env OUT="$out" RC_DIR="$RC_DIR" UNKERNEL="$UNKERNEL" \
      WAFEX_CPU="$WAFEX_CPU" SLOT_HOST="$SLOT_HOST" \
      INITRD="$RC_DIR/initramfs-alpine-rc.cpio" KERNEL_WASM="$kernel" \
      MEM32_TABLE32="$mem32" WAFEX_MODE0_CACHE=1 WAFEX_DISPATCH_MODE="$mode" \
      WAFEX_MULTIBLOCK="$([[ $mode == 0 ]] && echo 0 || echo 1)" \
      WAFEX_HOIST_FAST_MEM="$([[ $mode == 0 ]] && echo 0 || echo 1)" \
      REQUIRE_DIRECT_TAIL_HITS="$([[ $mode == 3 ]] && echo 1 || echo 0)" \
      BACKEND_STATS_LEN="${BACKEND_STATS_LEN:-31}" \
      MODE=selftest timeout 600 node "$here/verify-track-b-alpine.mjs" > "$out/node.log" 2>&1; then
    tail -n 120 "$out/node.log" >&2
    return 1
  fi
  cp "$out/alpine-c2-selftest.json" "$REPORT_DIR/alpine-w$width-m$mode.json"
  cp "$out/alpine-c2-selftest.serial.log" "$SERIAL_DIR/alpine-w$width-m$mode.serial.log"
  echo "MODE023_PASS workload=alpine width=$width mode=$mode"
}

for width in 64 32; do
  for mode in 0 2 3; do
    run_alpine "$width" "$mode"
    run_verifier bb_2pass "$width" "$mode" "$fixtures/bb_2pass.cpio" \
      'BB_PASS1_END,BB_PASS2_END' 0 "$([[ $mode == 3 ]] && echo 1 || echo 0)" \
      "$fixtures/bb_2pass.expected"
    run_verifier mm_inv_guest "$width" "$mode" "$fixtures/mm_inv_guest.cpio" \
      'CPU_PASS mm_invalidation_e2e' 0 0 '' 1
    run_verifier tail_probe "$width" "$mode" "$fixtures/tail_probe.cpio" \
      'TAIL_MODE23_PROBE_PASS,PROBE_PHASE1_HASH=0a91756372ad8021,PROBE_PHASE2_SMC_HASH=03137bd8391a8920' \
      "$([[ $mode == 0 ]] && echo 0 || echo 1)" "$([[ $mode == 3 ]] && echo 1 || echo 0)"
    run_verifier tail_fault_probe "$width" "$mode" "$fixtures/tail_fault_probe.cpio" \
      'TAIL_MODE23_FAULT_PROBE_PASS,PROBE_PHASE3_FAULT_RIP_OK=1' \
      "$([[ $mode == 0 ]] && echo 0 || echo 1)" "$([[ $mode == 3 ]] && echo 1 || echo 0)"
    run_verifier late_alias_smc "$width" "$mode" "$fixtures/late_alias_smc.cpio" \
      'LATE_ALIAS_SMC_PASS,LATE_ALIAS_A1=0x1111 A2=0x2222,LATE_ALIAS_B_RET=0x3333 B_MEM=0x3333,LATE_ALIAS_C_WARM=0x2222 C_RET=0x3333 C_MEM=0x3333,LATE_ALIAS_D_WARM=0x2222 D_RET=0x3333 D_MEM=0x3333 D_SCRATCH=0xdeadbeef' \
      0 "$([[ $mode == 3 ]] && echo 1 || echo 0)"
    run_verifier py312_bench "$width" "$mode" "$fixtures/py312_bench.cpio" \
      'PY312_REAL_BENCH_OK 075970d6,CHILD_STATUS=0000' 0 \
      "$([[ $mode == 3 ]] && echo 1 || echo 0)"
    kernel="$BUNDLE/kernel.wasm"
    mem32=0
    if [[ $width == 32 ]]; then kernel="$BUNDLE/kernel32.wasm"; mem32=1; fi
    if [[ $mode == 3 ]]; then
      REQUIRE_DIRECT_TAIL_HITS=1 OUT="$OUT_ROOT/dualva-$width-$mode" \
        STATE_ROOT="$STATE_ROOT" UNKERNEL="$UNKERNEL" WAFEX_CPU="$WAFEX_CPU" \
        SLOT_HOST="$SLOT_HOST" WAFEX_MODE0_CACHE=1 WAFEX_DISPATCH_MODE=3 \
        MEM32_TABLE32="$mem32" KERNEL_WASM="$kernel" \
        bash "$here/verify-track-b-dual-va-pfn.sh" > "$OUT_ROOT/dualva-$width-$mode.log" 2>&1
    else
      OUT="$OUT_ROOT/dualva-$width-$mode" STATE_ROOT="$STATE_ROOT" \
        UNKERNEL="$UNKERNEL" WAFEX_CPU="$WAFEX_CPU" SLOT_HOST="$SLOT_HOST" \
        WAFEX_MODE0_CACHE=1 WAFEX_DISPATCH_MODE="$mode" \
        MEM32_TABLE32="$mem32" KERNEL_WASM="$kernel" \
        bash "$here/verify-track-b-dual-va-pfn.sh" > "$OUT_ROOT/dualva-$width-$mode.log" 2>&1
    fi
    cp "$OUT_ROOT/dualva-$width-$mode/dual-va-run.json" \
      "$REPORT_DIR/dual-va-pfn-w$width-m$mode.json"
    cp "$OUT_ROOT/dualva-$width-$mode/dual-va-serial.log" \
      "$SERIAL_DIR/dual-va-pfn-w$width-m$mode.serial.log"
    echo "MODE023_PASS workload=dual_va_pfn width=$width mode=$mode"
  done
done

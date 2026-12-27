#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build outside the checkout. Requires a trusted x86_64 UP kernel link bundle.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
: "${UNKERNEL:?unkernel checkout}" "${KERNEL_INPUTS:?directory with x86_64 vmlinux.o and linker script}"
: "${WAFEX_CPU:?absolute path to the packaged wafex CPU experiment}" "${OUT:?output directory}"
ld=${WASM_LD:-wasm-ld}
mkdir -p "$OUT"
cd "$OUT"
mkdir -p fs
entry=hook
object=executor
test_flags=()
provider=()
address=0x401000
if [[ ${DISPATCH:-0} == 1 ]]; then
  entry=dispatch
  object=dispatch
  iterations=${ITERATIONS:-31}
  address=${TEXT_ADDRESS:-0x401000}
  [[ "$iterations" =~ ^[1-9][0-9]{0,3}$ && "$address" =~ ^0x[0-9a-fA-F]{3,9}000$ ]]
  defines=()
  if [[ ${EXTERNAL_MM:-0} == 1 ]]; then
    [[ $(<"$WAFEX_CPU/memory-provider") == external ]] || { echo "Linux requires the external memory provider" >&2; exit 1; }
    provider=("$WAFEX_CPU/memory.o")
    test_flags+=(-DTEST_EXTERNAL_MM)
    defines+=(-DEXTERNAL_MM)
    if [[ ${X87_STATE:-0} == 1 ]]; then
      defines+=(-DX87_STATE)
      test_flags+=(-DTEST_X87_STATE)
      provider+=(--export=wfx_x87)
    fi
    if [[ -n ${GP_BUILD:-} ]]; then
      provider+=(--wrap=user_mode_loop "$GP_BUILD/arch/wasm/kernel/traps_x86.o")
      test_flags+=(-DKWFEX_LINUX_GP -include "$GP_BUILD/kw_x86_emu.h")
    fi
    if [[ -n ${TRAP_CASE:-} ]]; then
      case "$TRAP_CASE" in
        gp) : "${GP_BUILD:?requires matched x86 general protection event}" ;;
        de|overflow|ud) ;;
        *) exit 2 ;;
      esac
      defines+=(-DTRAP_MM "-DTRAP_${TRAP_CASE^^}")
      test_flags+=(-DTEST_TRAP)
      provider+=(--export=wfx_exception)
    fi
    if [[ -n ${APP_ELF:-} ]]; then
      defines+=(-DEXEC_ELF)
      test_flags+=(-DTEST_EXEC_ELF)
      install -m 700 "$APP_ELF" fs/app
      touch -d @1700000000 fs/app
    fi
    if [[ -n ${FETCH_CASE:-} ]]; then
      case "$FETCH_CASE" in
        cross|nx|edge|smc) defines+=(-DFETCH_MM "-DFETCH_${FETCH_CASE^^}") ;;
        *) exit 2 ;;
      esac
      test_flags+=(-DTEST_FETCH)
      provider+=(--export=wfx_fetch_faults)
    fi
    if [[ ${REPLACE_MM:-0} == 1 ]]; then
      [[ ${VECTOR_MM:-0} == 0 && ${ATOMIC_RMW:-0} == 0 && ${PLAIN_RMW:-0} == 0 &&
         ${PREFIX_FAULT:-0} == 0 && ${SPLIT_PAGE:-0} == 0 ]]
      defines+=(-DREPLACE_MM)
    fi
    if [[ ${ATOMIC_RMW:-0} == 1 ]]; then defines+=(-DATOMIC_RMW); fi
    if [[ ${PLAIN_RMW:-0} == 1 ]]; then
      [[ ${VECTOR_MM:-0} == 0 && ${ATOMIC_RMW:-0} == 0 && ${PREFIX_FAULT:-0} == 0 ]]
      defines+=(-DPLAIN_RMW)
      test_flags+=(-DTEST_PLAIN_RMW)
      provider+=(--export=wfx_faults)
    fi
    if [[ ${VECTOR_MM:-0} == 1 ]]; then
      [[ ${ATOMIC_RMW:-0} == 0 && ${PREFIX_FAULT:-0} == 0 ]]
      defines+=(-DVECTOR_MM)
    fi
    if [[ ${SPLIT_PAGE:-0} == 1 ]]; then defines+=(-DSPLIT_PAGE); fi
    if [[ ${PREFIX_FAULT:-0} == 1 ]]; then defines+=(-DPREFIX_FAULT); fi
    if [[ ${READ_ONLY:-0} == 1 ]]; then defines+=(-DREAD_ONLY); fi
  fi
  if [[ ${SHORT_SLICE:-0} == 1 ]]; then test_flags+=(-DTEST_SHORT_SLICE); fi
  if [[ ${FORK_FIXTURE:-0} == 1 ]]; then defines+=(-DFORK_FIXTURE); fi
  [[ ${WRONG_SUM:-0} == [01] ]]
  if [[ ${TLS_C:-0} == 1 ]]; then
    gcc -O2 -ffreestanding -fno-pie -fno-stack-protector -Wall -Wextra -Werror \
      -c "$root/test/wafex/tls.c" -o init.o
  else
    cc -c -DITERATIONS="$iterations" -DWRONG_SUM="${WRONG_SUM:-0}" "${defines[@]}" \
      "$root/test/wafex/dispatch.S" -o init.o
  fi
else
  shift_bits=${SHIFT_BITS:-7}
  [[ "$shift_bits" == 7 || "$shift_bits" == 3 ]]
  cc -c -DSHIFT="$shift_bits" "$root/test/wafex/init.S" -o init.o
fi
cc -nostdlib -static -Wl,--build-id=none,-Ttext="$address" init.o -o fs/init
chmod 700 fs/init
touch -d @1700000000 fs/init
(cd fs && { echo init; if [[ -n ${APP_ELF:-} ]]; then echo app; fi; } |
  cpio --quiet --reproducible --owner=0:0 -o -H newc > ../init.cpio)
if [[ "$entry" == hook ]]; then
objcopy -O binary -j .text fs/init text.bin
python3 - <<'PY' >fixture.h
import pathlib,subprocess
sym={name:int(pc,16) for pc,_,name in (s.split() for s in subprocess.check_output(
    ['nm','fs/init'],text=True).splitlines() if len(s.split())==3)}
pc=sym['block_start']
code=pathlib.Path('text.bin').read_bytes()[pc-sym['_start']:sym['block_end']-sym['_start']]
# Explicit, exhaustive whitelist. DirectFlatGuestMemory blocks with arbitrary
# memory access are not safe to admit into the kernel's linear memory.
if code not in [bytes.fromhex('8b 03 8d 44 40 09 66 0f 6e c8 66 0f 72 f1 '+n+' 66 0f 7e c8 89 03') for n in ('03','07')]:
    raise ValueError('unexpected guest instructions')
print('#define ENTRY_PC',hex(pc)+'ULL')
if sym['data'] != 0x402000:
    raise ValueError('unexpected test data address')
print('#define DATA_VA',hex(sym['data'])+'ULL')
print('static const unsigned char code[] = {'+','.join(map(str,code))+'};')
PY
fi
"${CLANG:-clang-22}" --target=wasm64-unknown-unknown -O2 -ffreestanding -nostdlib \
  -I"$UNKERNEL/include" -I"$WAFEX_CPU" -I. -mbulk-memory \
  -Wall -Wextra -Werror "${test_flags[@]}" -c "$root/test/wafex/$entry.c" -o hook.o
"$ld" -mwasm64 --no-entry --import-memory --max-memory=17179869184 --import-undefined --export-table \
  --export=_start --export=ret_from_fork --export=kw_resume --export=wasm_host_irqs \
  --export=linux_banner --export=_end --export=kw_prof --export=kw_x86_abi_version \
  --export=kw_x86_abi_magic --export-if-defined=kw_debug_stats --export-if-defined=kw_debug_cpu_of_jit_buf \
  --export=__stack_pointer --script="$KERNEL_INPUTS/vmlinux.lds" --whole-archive \
  "$KERNEL_INPUTS/vmlinux.o" "$KERNEL_INPUTS/.vmlinux.export.o" "$KERNEL_INPUTS/version-timestamp.o" \
  --no-whole-archive --no-gc-sections --no-merge-data-segments --strip-all \
  --wrap=kw_x86_run --export=wfx_slot --export=wfx_stats --export-if-defined=wfx_translations hook.o "$WAFEX_CPU/$object.o" \
  "${provider[@]}" -Map=link.map -o kernel.wasm

#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
: "${STATE_ROOT:?set STATE_ROOT to the shared release root}"
: "${UNKERNEL:?set UNKERNEL to the pinned unkernel worktree}"
: "${LINUX_SRC:?set LINUX_SRC to the pinned patched Linux worktree}"
WAFEX_CPU=${WAFEX_CPU:-$STATE_ROOT/runtime/wafex-v1.9.19-external}
WAFEX_PACKAGE=$(basename "$WAFEX_CPU")
EXPECTED_CODECACHE_SHA=
EXPECTED_WAFEX_INT_COMMIT=
REQUIRE_TAIL_TARGET=0
REQUIRE_SNAPSHOT_LOOKUP_HOOK=0
WAFEX_CHAIN_CAP=0
WAFEX_CACHE_CAP=16384
WAFEX_L1_CAP=4096
WAFEX_TAIL_CACHE_SIZE=64
case "$WAFEX_PACKAGE" in
  wafex-v1.9.1-external)
    EXPECTED_CODECACHE_SHA=0df9958a461b97d568bc30c7c541f91d112cff4cc2350372f9eb24dd35947073
    ;;
  wafex-v1.9.3-external)
    REQUIRE_TAIL_TARGET=1
    ;;
  wafex-v1.9.4-external)
    REQUIRE_TAIL_TARGET=1
    WAFEX_CHAIN_CAP=64
    ;;
  wafex-v1.9.6-external)
    EXPECTED_WAFEX_INT_COMMIT=2a5f0f5a237a43ba31782ddde8274eea5ac8bcc8
    REQUIRE_TAIL_TARGET=1
    WAFEX_CHAIN_CAP=64
    WAFEX_CACHE_CAP=4096
    ;;
  wafex-v1.9.15-external)
    EXPECTED_WAFEX_INT_COMMIT=040de4af8bd0b425a63a64667fe9eed7f34af76f
    REQUIRE_TAIL_TARGET=1
    WAFEX_CHAIN_CAP=64
    WAFEX_CACHE_CAP=4096
    ;;
  wafex-v1.9.19-external)
    EXPECTED_WAFEX_INT_COMMIT=d9fe8f32bcfc1c57794b9b1a54ca1354860a593d
    REQUIRE_TAIL_TARGET=1
    WAFEX_CHAIN_CAP=64
    WAFEX_CACHE_CAP=32768
    WAFEX_L1_CAP=8192
    EXPECTED_CODECACHE_SHA=e7cf9d72b16611eca605ad8a5881aa426eb49c2e072f3e39a5946a795fce3757
    ;;
  wafex-v1.9.23-external|wafex-v1.9.24-external)
    EXPECTED_WAFEX_INT_COMMIT=$(cat "$WAFEX_CPU/WAFEX_INT_COMMIT" 2>/dev/null || true)
    [[ -n $EXPECTED_WAFEX_INT_COMMIT ]] || {
      echo "$WAFEX_PACKAGE is missing WAFEX_INT_COMMIT" >&2; exit 2;
    }
    REQUIRE_TAIL_TARGET=1
    REQUIRE_SNAPSHOT_LOOKUP_HOOK=1
    WAFEX_CHAIN_CAP=64
    WAFEX_CACHE_CAP=32768
    WAFEX_L1_CAP=8192
    ;;
  wafex-ci-external|wafex-v1.9.2[5-9]-external|wafex-v1.9.[3-9][0-9]-external)
    EXPECTED_WAFEX_INT_COMMIT=$(cat "$WAFEX_CPU/WAFEX_INT_COMMIT" 2>/dev/null || true)
    [[ -n $EXPECTED_WAFEX_INT_COMMIT ]] || {
      echo "$WAFEX_PACKAGE is missing WAFEX_INT_COMMIT" >&2; exit 2;
    }
    REQUIRE_TAIL_TARGET=1
    REQUIRE_SNAPSHOT_LOOKUP_HOOK=1
    WAFEX_CHAIN_CAP=64
    WAFEX_CACHE_CAP=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["cache_cap"])' "$WAFEX_CPU/MANIFEST.json")
    WAFEX_L1_CAP=$(python3 -c 'import json,sys; m=json.load(open(sys.argv[1])); print(m.get("cache_l1_cap", m.get("l1_cap", 8192)))' "$WAFEX_CPU/MANIFEST.json")
    WAFEX_TAIL_CACHE_SIZE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("tail_cache_size", 64))' "$WAFEX_CPU/MANIFEST.json")
    WAFEX_SLOT_POOL=${WAFEX_SLOT_POOL:-$WAFEX_CACHE_CAP}
    ;;
  *)
    echo "unsupported Wafex runtime package: $WAFEX_PACKAGE" >&2
    echo "supported packages: wafex-v1.9.1-external, wafex-v1.9.3-external, wafex-v1.9.4-external, wafex-v1.9.6-external, wafex-v1.9.15-external, wafex-v1.9.19-external, wafex-v1.9.23-external, wafex-v1.9.24-external, wafex-v1.9.25..99-external" >&2
    exit 2
    ;;
esac
WAFEX_SLOT_POOL=${WAFEX_SLOT_POOL:-32768}
[[ ! -e "$STATE_ROOT/control/STOP" ]] || { echo "STOP is present; refusing build" >&2; exit 1; }
[[ $(git -C "$UNKERNEL" rev-parse HEAD) == 81da182fb05da2259df2f1fc886f75b24cbddd40 ]] || {
  echo "UNKERNEL is not the pinned ABI 10 worktree" >&2; exit 2;
}
[[ $(git -C "$LINUX_SRC" branch --show-current) == kw-arm64-user ]] || {
  echo "LINUX_SRC is not the patched kw-arm64-user tree" >&2; exit 2;
}
cmp -s "$UNKERNEL/include/kw_emu.h" "$LINUX_SRC/arch/wasm/include/asm/kw_emu.h" || {
  echo "pinned kernel and unkernel ABI headers differ" >&2; exit 2;
}

toolchain=${TOOLCHAIN:-$STATE_ROOT/toolchain}
tc="$toolchain/lld22/bin"
zig=${ZIG:-$toolchain/zig/zig}
wasm_opt=${WASM_OPT:-$toolchain/binaryen/bin/wasm-opt}
wasm_objdump=${WASM_OBJDUMP:-$tc/llvm-objdump}
out=${OUT:-/tmp/kwfex-track-b}
jobs=${JOBS:-4}
mkdir -p "$out"
for path in "$tc/clang" "$tc/llvm-ar" "$tc/llvm-nm" "$tc/wasm-ld" "$zig" "$wasm_opt" "$wasm_objdump"; do
  [[ -x "$path" ]] || { echo "missing executable: $path" >&2; exit 2; }
done
for path in dispatch.o executor.o memory.o codecache.o codecache_adapter.o SnapshotDispatch.h SnapshotExecutor.h ExternalCodeCacheFreestanding.h ExternalCodeCacheAdapter.h ExternalDispatchBridge.h compiler.wasm snapshot-compiler.mjs snapshot-block.mjs external-helpers-link-inputs.json; do
  [[ -f "$WAFEX_CPU/$path" ]] || { echo "missing Wafex runtime input: $WAFEX_CPU/$path" >&2; exit 2; }
done
if ! "$tc/llvm-nm" "$WAFEX_CPU/codecache.o" | grep -Eq '[[:space:]]T[[:space:]]+WafexExtCacheInvalidatePhysRange$'; then
  echo "Wafex runtime is missing the strong WafexExtCacheInvalidatePhysRange export" >&2
  exit 2
fi
if (( REQUIRE_TAIL_TARGET )) && [[ $WAFEX_PACKAGE != wafex-v1.9.3-external ]] &&
   ! "$tc/llvm-nm" "$WAFEX_CPU/codecache.o" \
       | grep -Eq '[[:space:]]T[[:space:]]+WafexExtCacheFindPreparedEntry$'; then
  echo "$WAFEX_PACKAGE runtime is missing WafexExtCacheFindPreparedEntry" >&2
  exit 2
fi
codecache_sha=$(sha256sum "$WAFEX_CPU/codecache.o" | awk '{print $1}')
if [[ -n $EXPECTED_CODECACHE_SHA && $codecache_sha != "$EXPECTED_CODECACHE_SHA" ]]; then
  echo "refusing non-pinned v1.9.1 codecache.o: sha256=$codecache_sha" >&2; exit 2
fi
if [[ -n $EXPECTED_WAFEX_INT_COMMIT ]]; then
  runtime_commit=$(cat "$WAFEX_CPU/WAFEX_INT_COMMIT")
  manifest_commit=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["wafex_int_commit"])' "$WAFEX_CPU/MANIFEST.json")
  [[ $runtime_commit == "$EXPECTED_WAFEX_INT_COMMIT" && $manifest_commit == "$EXPECTED_WAFEX_INT_COMMIT" ]] || {
    echo "refusing unexpected $WAFEX_PACKAGE runtime commit: marker=$runtime_commit manifest=$manifest_commit" >&2; exit 2;
  }
  manifest_chain_cap=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("chain_cap", 64))' "$WAFEX_CPU/MANIFEST.json")
  [[ $manifest_chain_cap == 64 ]] || { echo "$WAFEX_PACKAGE runtime chain_cap must be 64" >&2; exit 2; }
  manifest_cache_cap=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["cache_cap"])' "$WAFEX_CPU/MANIFEST.json")
  manifest_l1_cap=$(python3 -c 'import json,sys; m=json.load(open(sys.argv[1], encoding="utf-8")); print(m.get("cache_l1_cap", m.get("l1_cap", 8192)))' "$WAFEX_CPU/MANIFEST.json")
  [[ $manifest_cache_cap == "$WAFEX_CACHE_CAP" && $manifest_l1_cap == "$WAFEX_L1_CAP" ]] || {
    echo "$WAFEX_PACKAGE runtime cache capacities do not match build definitions" >&2; exit 2;
  }
fi
if (( REQUIRE_TAIL_TARGET )) && ! "$tc/llvm-nm" "$WAFEX_CPU/codecache_adapter.o" \
    | grep -Eq '[[:space:]][Tt][[:space:]]+WafexExternalCodeCacheAdapterResolveTailTarget$'; then
  echo "v1.9.3 runtime is missing its strong tail-target adapter" >&2; exit 2
fi
if (( REQUIRE_TAIL_TARGET )) && ! "$tc/llvm-nm" "$WAFEX_CPU/dispatch.o" \
    | grep -Eq '[[:space:]]T[[:space:]]+WafexResolveExternalTailTarget$'; then
  echo "$WAFEX_PACKAGE runtime is missing WafexResolveExternalTailTarget" >&2; exit 2
fi
if (( REQUIRE_SNAPSHOT_LOOKUP_HOOK )) && ! "$tc/llvm-nm" "$WAFEX_CPU/dispatch.o" \
    | grep -Eq '[[:space:]]T[[:space:]]+WafexDispatchPersistentInstance$'; then
  echo "$WAFEX_PACKAGE runtime is missing WafexDispatchPersistentInstance" >&2; exit 2
fi
if (( REQUIRE_SNAPSHOT_LOOKUP_HOOK )) && ! "$tc/llvm-nm" "$WAFEX_CPU/codecache_adapter.o" \
    | grep -Eq '[[:space:]][Tt][[:space:]]+WafexExternalCodeCacheAdapterLookupBlockWithSnapshotHook$'; then
  echo "$WAFEX_PACKAGE runtime is missing WafexExternalCodeCacheAdapterLookupBlockWithSnapshotHook" >&2; exit 2
fi

# Place all rebuildable scratch trees strictly in /tmp (cleaned on EXIT) so
# $out contains only the formal bundle artifacts and bundle.sha256 entries.
scratch=$(mktemp -d "${TMPDIR:-/tmp}/kwfex-track-b-scratch-XXXXXX")
trap 'rm -rf "$scratch"' EXIT
kernel_out="$scratch/kernel-build/kernel"
mkdir -p "$kernel_out"
make_cmd=(make -C "$LINUX_SRC" O="$kernel_out" ARCH=wasm
  LLVM="$UNKERNEL/kernel/tools/fake-llvm/" REAL_LLVM="$tc/"
  CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc)
if [[ ! -f "$kernel_out/.config" ]]; then
  "${make_cmd[@]}" kw_defconfig
fi
grep -qx 'CONFIG_WASM_X86=y' "$kernel_out/.config" || {
  echo "kw_defconfig did not enable CONFIG_WASM_X86" >&2; exit 2;
}
if grep -qx 'CONFIG_SMP=y' "$kernel_out/.config" ||
   ! grep -qx 'CONFIG_NR_CPUS=1' "$kernel_out/.config"; then
  echo "Wafex v1.9 SnapshotDispatch is single-vCPU; Track B requires CONFIG_NR_CPUS=1" >&2
  exit 2
fi
"$LINUX_SRC/scripts/config" --file "$kernel_out/.config" --enable KWSHM
"${make_cmd[@]}" olddefconfig
python3 "$here/../../scripts/hybrid/verify-kernel-mtrack-hooks.py" \
  "$LINUX_SRC" "$kernel_out/.config"
grep -qx 'CONFIG_KWSHM=y' "$kernel_out/.config" || {
  echo "MTrack requires the kwshm export lifetime hook in the Linux build" >&2; exit 2;
}
kernel_atomics=0
if [[ ${KW_ATOMICS:-0} == 1 ]]; then kernel_atomics=1; fi

echo "== build ARM64-only kwemu (JIT enabled) =="
zig_args=(-Dkwemu-x86=false -Dkwemu-jit=true -Dlib-optimize=ReleaseFast -Doptimize=ReleaseFast)
if (( kernel_atomics )); then zig_args+=(-Dkwemu-atomics=true); fi
(cd "$UNKERNEL" && ZIG_LOCAL_CACHE_DIR="$scratch/zig-local-cache" \
  ZIG_GLOBAL_CACHE_DIR="$scratch/zig-global-cache" "$zig" build -j"$jobs" \
  "${zig_args[@]}" --prefix "$scratch/nox86")
nox86="$scratch/nox86/lib/libkwemu.a"
[[ -f "$nox86" ]] || { echo "missing ARM64-only archive: $nox86" >&2; exit 2; }
if "$tc/llvm-nm" "$nox86" 2>/dev/null | grep -Eq '[[:space:]]kw_x64_[[:alnum:]_]*$'; then
  echo "ARM64-only kwemu archive unexpectedly defines x86 ABI symbols" >&2; exit 1
fi

work="$scratch/work-$$"
mkdir -p "$work/nox86" "$work/softfloat" "$work/cephes" "$work/flat"
(cd "$work/nox86" && "$tc/llvm-ar" x "$nox86")
members=()
stack_audit_objects=()
stack_bitcode_objects=()
track_stack_object() {
  local source=$1 description
  description=$(file -b "$source")
  if [[ $description == *'LLVM IR bitcode'* ]]; then
    stack_bitcode_objects+=("$source")
  else
    stack_audit_objects+=("$source")
  fi
}
add_member() {
  local prefix=$1 source=$2 target="$work/flat/$1-$(basename "$2")"
  cp "$source" "$target"
  members+=("$target")
  track_stack_object "$target"
}
while IFS= read -r -d '' object; do
  add_member nox86 "$object"
done < <(find "$work/nox86" -maxdepth 1 -type f -name '*.o' -print0 | sort -z)

runtime_objects=()
support_libs=()
helper_exports=()
processor_info_replaced=0
manifest_lines=$(python3 -c 'import json,os,sys
p=sys.argv[1]; d=json.load(open(p,encoding="utf-8")); b=os.path.dirname(p)
def resolve(n):
    cand = n if os.path.isabs(n) else os.path.join(b, n)
    if os.path.exists(cand):
        return cand
    flat = os.path.join(b, os.path.basename(n))
    return flat if os.path.exists(flat) else cand
[print("O\t"+resolve(n)) for n in d.get("objects",[])]
[print("L\t"+resolve(n)) for n in d.get("supportLibs",[])]
[print("E\t"+n) for n in d.get("exports",[])]' "$WAFEX_CPU/external-helpers-link-inputs.json")
have_helper_shims=0
while IFS=$'\t' read -r kind value; do
  case "$kind" in
    O)
      if [[ $(basename "$value") == ProcessorInfo.o ]]; then
        ((processor_info_replaced += 1))
        continue
      fi
      if [[ $(basename "$value") == helper_shims.o ]]; then
        have_helper_shims=1
      fi
      runtime_objects+=("$value")
      ;;
    L) support_libs+=("$value") ;;
    E) helper_exports+=("$value") ;;
    *) echo "invalid helper manifest item: $kind" >&2; exit 2 ;;
  esac
done <<< "$manifest_lines"
if (( ! have_helper_shims )) && [[ -f "$WAFEX_CPU/helper_shims.o" ]]; then
  runtime_objects+=("$WAFEX_CPU/helper_shims.o")
fi
[[ $processor_info_replaced == 1 ]] || {
  echo "expected one Wafex ProcessorInfo.o to replace with ABI10 TSC_AUX glue" >&2; exit 2;
}
for object in "${runtime_objects[@]}"; do
  [[ -f "$object" ]] || { echo "missing helper object: $object" >&2; exit 2; }
  if [[ $(basename "$object") == helper_shims.o ]]; then
    members+=("$object")
    track_stack_object "$object"
  else
    add_member helper "$object"
  fi
done
for library in "${support_libs[@]}"; do
  [[ -f "$library" ]] || { echo "missing Wafex support archive: $library" >&2; exit 2; }
  if [[ $(basename "$library") == libsoftfloat_3e.a ]]; then
    dest="$work/softfloat"; prefix=softfloat
  else
    dest="$work/cephes"; prefix=cephes
  fi
  (cd "$dest" && "$tc/llvm-ar" x "$library")
  while IFS= read -r -d '' object; do
    add_member "$prefix" "$object"
  done < <(find "$dest" -maxdepth 1 -type f -name '*.o' -print0 | sort -z)
done

include_root="$scratch/wafex-include"
mkdir -p "$include_root/Interface/Core/Runtime"
ln -sfn "$WAFEX_CPU/ExternalCodeCacheFreestanding.h" \
  "$include_root/Interface/Core/Runtime/ExternalCodeCacheFreestanding.h"
common=(--target=wasm64-unknown-unknown -O2 -ffreestanding -fno-builtin -nostdlib -mbulk-memory
  -Wall -Wextra -Werror -Wno-override-module
  -I"$UNKERNEL/include" -I"$WAFEX_CPU" -I"$include_root"
  -I"$here/../../include" -I"$here/wasm")
common+=(-DKWFEX_MTRACK_PAGE_CAP=131072u -DKWFEX_ABI10_MAX_CPUS=1u)
case ${KWFEX_HARD_FLUSH_DIAG:-0} in
  0) ;;
  1) common+=(-DKWFEX_HARD_FLUSH_DIAG=1) ;;
  *) echo 'KWFEX_HARD_FLUSH_DIAG must be 0 or 1' >&2; exit 2 ;;
esac
case ${KWFEX_SIGNAL14_TARGETED:-0} in
  0) ;;
  1) common+=(-DKWFEX_SIGNAL14_TARGETED=1) ;;
  *) echo 'KWFEX_SIGNAL14_TARGETED must be 0 or 1' >&2; exit 2 ;;
esac
case ${KWFEX_EXEC_TRACE_DIAG:-0} in
  0) ;;
  1) common+=(-DKWFEX_EXEC_TRACE_DIAG=1) ;;
  *) echo 'KWFEX_EXEC_TRACE_DIAG must be 0 or 1' >&2; exit 2 ;;
esac
if (( WAFEX_CHAIN_CAP )); then
  # v1.9.4's codecache.o was built with 64 tail-cache records; the published
  # header omits that build define. Match the object layout even though Track
  # B keeps direct chaining disabled.
  common+=("-DWAFEX_EXT_CACHE_CHAIN_CAP=$WAFEX_CHAIN_CAP")
fi
common+=("-DWAFEX_EXT_CACHE_CAP=$WAFEX_CACHE_CAP")
common+=("-DWAFEX_EXT_CACHE_L1_CAP=$WAFEX_L1_CAP")
common+=("-DWAFEX_RESOLVED_TAIL_CACHE_SIZE=$WAFEX_TAIL_CACHE_SIZE")
# Enable multi-batch draining only when the exact packaged producer object
# carries the durable v1 capability marker. Package names and old object hashes
# are not evidence for a rebuilt codecache.o.
if "$tc/llvm-nm" --defined-only "$WAFEX_CPU/codecache.o" \
    | grep -Eq '[[:space:]][DR][[:space:]]+WafexExtCacheSupportsMultiBatchDrainV1$'; then
  common+=(-DKWFEX_EXT_CACHE_MULTI_BATCH_DRAIN=1)
  echo 'CAPABILITY_DETECTED KWFEX_EXT_CACHE_MULTI_BATCH_DRAIN=1 source=codecache.o marker=WafexExtCacheSupportsMultiBatchDrainV1'
else
  echo 'CAPABILITY_ABSENT KWFEX_EXT_CACHE_MULTI_BATCH_DRAIN=0 source=codecache.o policy=single-batch-fail-closed'
fi
if grep -q 'rebind_hash_mismatches' "$WAFEX_CPU/ExternalCodeCacheFreestanding.h"; then
  common+=(-DKWFEX_EXT_CACHE_HAS_C1W88_TELEMETRY=1)
  echo "CAPABILITY_DETECTED KWFEX_EXT_CACHE_HAS_C1W88_TELEMETRY=1"
fi
if grep -q 'WafexExternalCodeCacheAdapterSetDeferCompileSourceHash' "$WAFEX_CPU/ExternalCodeCacheAdapter.h" &&
   grep -q 'WafexExternalCodeCacheAdapterRecordConsumedSource' "$WAFEX_CPU/ExternalCodeCacheAdapter.h" &&
   grep -q 'WAFEX_PERSISTENT_DISPATCH_HOOKS_RECORD_CONSUMED_SIZE' "$WAFEX_CPU/ExternalDispatchBridge.h"; then
  common+=(-DKWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH=1)
  echo "CAPABILITY_DETECTED KWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH=1"
fi
if grep -qE 'WafexExtCacheInvKernelWriteRebindable[[:space:]]*=[[:space:]]*8u' "$WAFEX_CPU/ExternalCodeCacheFreestanding.h" &&
   grep -qE '#define[[:space:]]+WAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE[[:space:]]+1' "$WAFEX_CPU/ExternalCodeCacheFreestanding.h"; then
  common+=(-DWAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE=1)
  echo "CAPABILITY_DETECTED WAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE=1"
fi
# C2 W128/W129: real v1.9.48 Blender 51-slot decode proved 12/12 prctl(157)
# calls are PR_CAPBSET_READ (0x17, Class-B zero-write); default ON for v1.9.49+.
# Pass KWFEX_PRCTL_CLASS_B_ALLOWLIST=0 to force strict hard-5u fallback.
KWFEX_PRCTL_CLASS_B_ALLOWLIST=${KWFEX_PRCTL_CLASS_B_ALLOWLIST:-1}
[[ $KWFEX_PRCTL_CLASS_B_ALLOWLIST == 0 || $KWFEX_PRCTL_CLASS_B_ALLOWLIST == 1 ]] || {
  echo "KWFEX_PRCTL_CLASS_B_ALLOWLIST must be 0 or 1" >&2; exit 2;
}
if (( KWFEX_PRCTL_CLASS_B_ALLOWLIST )); then
  common+=(-DKWFEX_PRCTL_CLASS_B_ALLOWLIST=1)
  echo "DEFAULT_ENABLED KWFEX_PRCTL_CLASS_B_ALLOWLIST=1"
else
  echo "OVERRIDE_DISABLED KWFEX_PRCTL_CLASS_B_ALLOWLIST=0"
fi
# C2 W145: Opt-in v1.9.51 A/B flags (strictly default OFF = 0).
KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP=${KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP:-0}
[[ $KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP == 0 || $KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP == 1 ]] || {
  echo "KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP must be 0 or 1" >&2; exit 2;
}
if (( KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP )); then
  common+=(-DKWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP=1)
  echo "OPT_IN_ENABLED KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP=1"
else
  echo "DEFAULT_DISABLED KWFEX_MM_ENABLE_EXEC_VA_BLOOM_SKIP=0"
fi
KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE=${KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE:-0}
[[ $KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE == 0 || $KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE == 1 ]] || {
  echo "KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE must be 0 or 1" >&2; exit 2;
}
if (( KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE )); then
  common+=(-DKWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE=1)
  echo "OPT_IN_ENABLED KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE=1"
else
  echo "DEFAULT_DISABLED KWFEX_MM_ENABLE_BOUNDED_NANOSLEEP_CLOSERANGE=0"
fi
if [[ $WAFEX_PACKAGE == wafex-v1.9.15-external ]]; then
  common+=(-DWAFEX_EXT_CACHE_EXPECTED_SIZE=782856)
fi
if (( kernel_atomics )); then common+=(-matomics); fi
mkdir -p "$work/stack"
bitcode_common=(--target=wasm64-unknown-unknown -O2 -ffreestanding -fno-builtin
  -nostdlib -mbulk-memory -Wno-override-module)
if (( kernel_atomics )); then bitcode_common+=(-matomics); fi
bitcode_index=0
for source in "${stack_bitcode_objects[@]}"; do
  target="$work/stack/bitcode-$bitcode_index.wasm.o"
  ((bitcode_index += 1))
  "$tc/clang" -x ir "${bitcode_common[@]}" -c "$source" -o "$target"
  if "$tc/llvm-nm" "$target" 2>/dev/null | grep -Eq '[[:space:]][Tt][[:space:]]'; then
    stack_audit_objects+=("$target")
  else
    rm -f "$target"
    echo "STACK_AUDIT_NO_FUNCTIONS $source"
  fi
done
"$tc/clang" "${common[@]}" -DKWFEX_MTRACK_KERNEL_HOOKS_VERIFIED=1 \
  -msimd128 -c "$here/wasm/abi10_cpu_backend.c" -o "$out/abi10_cpu_backend.o"
"$tc/clang" "${common[@]}" -c "$here/wasm/abi10_mm_glue.c" -o "$out/abi10_mm_glue.o"
"$tc/clang" "${common[@]}" -c "$here/wasm/abi10_mtrack_wire_bridge.c" \
  -o "$out/abi10_mtrack_wire_bridge.o"
"$tc/clang" "${common[@]}" -c "$here/wasm/mm_invalidation.c" -o "$out/mm_invalidation.o"
"$tc/clang" "${common[@]}" -c "$here/wasm/kwfex_abi10_forwarders.c" -o "$out/kwfex_abi10_forwarders.o"
"$tc/clang" "${common[@]}" -c "$here/wasm/kwfex_glue.c" -o "$out/kwfex_glue.o"
"$tc/clang" "${common[@]}" -DKWFEX_SLOT_POOL="$WAFEX_SLOT_POOL" -DKWFEX_SLOT_MAX="$WAFEX_SLOT_POOL" -DKWFEX_SLOT_HOST_MODULE=unkernel \
  -c "$here/wasm/slot_manager.c" -o "$out/slot_manager.o"
python3 "$here/../../test/wafex/verify-wasm-stack.py" "$wasm_objdump" \
  "$out/abi10_cpu_backend.o" "$out/abi10_mm_glue.o" \
  "$out/abi10_mtrack_wire_bridge.o" "$out/kwfex_glue.o"
[[ $("$tc/llvm-nm" "$out/abi10_cpu_backend.o" | awk '$2 == "T" && $3 ~ /^kw_x64_/ { n++ } END { print n+0 }') == 12 ]] || {
  echo "ABI 10 adapter does not define exactly twelve kw_x64_* entries" >&2; exit 1;
}
bridge_symbols=$("$tc/llvm-nm" --defined-only "$out/abi10_mtrack_wire_bridge.o")
adapter_undefined=$("$tc/llvm-nm" --undefined-only "$out/abi10_cpu_backend.o")
mtrack_v1_symbols=(kwfex_code_describe_page_v1
  kwfex_code_write_begin_v1 kwfex_code_write_commit_v1)
for symbol in "${mtrack_v1_symbols[@]}"; do
  grep -Eq "[[:space:]]T[[:space:]]+$symbol$" <<<"$bridge_symbols" || {
      echo "KWFEX MTrack bridge lacks strong definition $symbol" >&2; exit 1;
    }
  grep -Eq "[[:space:]]U[[:space:]]+$symbol$" <<<"$adapter_undefined" || {
      echo "ABI10 CPU adapter does not bind non-NULL MTrack hook $symbol" >&2; exit 1;
    }
done

archive="$out/libkwemu_hybrid.a"
rm -f "$archive"
"$tc/llvm-ar" rcs "$archive" "${members[@]}" \
  "$WAFEX_CPU/dispatch.o" "$WAFEX_CPU/executor.o" "$WAFEX_CPU/memory.o" "$WAFEX_CPU/codecache.o" \
  "$WAFEX_CPU/codecache_adapter.o" \
  "$out/abi10_cpu_backend.o" "$out/abi10_mm_glue.o" \
  "$out/abi10_mtrack_wire_bridge.o" "$out/mm_invalidation.o" \
  "$out/kwfex_abi10_forwarders.o" "$out/slot_manager.o"
archive_symbols=$("$tc/llvm-nm" --defined-only "$archive")
for symbol in "${mtrack_v1_symbols[@]}"; do
  grep -Eq "[[:space:]]T[[:space:]]+$symbol$" <<<"$archive_symbols" || {
      echo "hybrid archive is missing strong MTrack v1 definition $symbol" >&2; exit 1;
    }
done
stack_audit_objects+=("$WAFEX_CPU/dispatch.o" "$WAFEX_CPU/executor.o"
  "$WAFEX_CPU/memory.o" "$WAFEX_CPU/codecache.o" "$WAFEX_CPU/codecache_adapter.o"
  "$out/abi10_cpu_backend.o" "$out/abi10_mm_glue.o"
  "$out/abi10_mtrack_wire_bridge.o" "$out/mm_invalidation.o"
  "$out/kwfex_abi10_forwarders.o" "$out/slot_manager.o" "$out/kwfex_glue.o")
if "$tc/llvm-ar" t "$archive" | grep -q 'kw_x64_stub\.o'; then
  echo "formal hybrid archive contains forbidden kw_x64_stub.o" >&2; exit 1
fi
if "$tc/llvm-nm" "$archive" | grep -Eq '[[:space:]](__wrap|__real)_kw_x64_run$'; then
  echo "formal hybrid archive contains a wrapped x86 execution entry" >&2; exit 1
fi
provenance="$out/hybrid-archive-provenance.json"
provenance_args=(--archive "$archive" --wafex-dir "$WAFEX_CPU" --out-json "$provenance")
if (( REQUIRE_TAIL_TARGET )); then provenance_args+=(--require-tail-target); fi
set +e
provenance_output=$(LLVM_AR="$tc/llvm-ar" LLVM_NM="$tc/llvm-nm" python3 "$here/../../tools/verify_hybrid_archive_objects.py" \
  "${provenance_args[@]}" 2>&1)
provenance_status=$?
set -e
printf '%s\n' "$provenance_output"
if (( provenance_status != 0 )); then
  if (( REQUIRE_TAIL_TARGET )) ||
     [[ $provenance_output != *'missing required symbol(s): WafexResolveTailTarget'* ||
        $provenance_output == *'REFUSED:'*'REFUSED:'* ]]; then
    echo "Wafex archive provenance verifier refused the hybrid archive" >&2
    exit "$provenance_status"
  fi
  echo "NOTE: pinned v1.9.1 lacks the verifier's WafexResolveTailTarget symbol; validating every extracted object hash directly"
fi
provenance_codecache="$work/provenance-codecache"
mkdir -p "$provenance_codecache"
(cd "$provenance_codecache" && "$tc/llvm-ar" x "$archive" codecache.o)
extracted_codecache_sha=$(sha256sum "$provenance_codecache/codecache.o" | awk '{print $1}')
if [[ -n $EXPECTED_CODECACHE_SHA && $extracted_codecache_sha != "$EXPECTED_CODECACHE_SHA" ]]; then
  echo "hybrid archive contains non-pinned v1.9.1 codecache.o: $extracted_codecache_sha" >&2; exit 1
fi
python3 - "$provenance" "$EXPECTED_CODECACHE_SHA" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding='utf-8'))
expected = sys.argv[2]
bad = [item['object'] for item in data['objects'] if not item['match']]
if bad:
    raise SystemExit('archive object SHA mismatch: ' + ', '.join(bad))
codecache = [item for item in data['objects'] if item['object'] == 'codecache.o']
if len(codecache) != 1:
    raise SystemExit('archive provenance JSON must contain exactly one codecache.o')
if expected and codecache[0]['archive_sha256'] != expected:
    raise SystemExit('archive provenance JSON lacks the pinned codecache.o SHA')
print('PINNED_ARCHIVE_OBJECT_HASHES_PASS')
PY
echo "hybrid_archive_codecache_sha256 $extracted_codecache_sha"
stack_audit="$out/stack-audit.txt"
WASM_OBJDUMP="$wasm_objdump" python3 "$here/../../test/wafex/check_wasm_stack_frames.py" \
  --max 2048 "${stack_audit_objects[@]}" \
  | sed -e "s|$out/||g" -e "s|$STATE_ROOT/||g" \
  | tee "$stack_audit"
echo "== link pinned Linux kernel with the ABI 10 hybrid archive =="
expected_lld_stamp=$(cat "$UNKERNEL"/kernel/patches/llvm/*.patch | sha256sum | awk '{print $1}')
actual_lld_stamp=$(cat "$tc/.llvm-patches" 2>/dev/null || true)
[[ -x "$tc/wasm-ld" && "$actual_lld_stamp" == "$expected_lld_stamp" ]] || {
  echo "shared wasm-ld does not match the pinned kernel patch set" >&2; exit 2;
}
# KWEMU is an input to the final kernel link but is not a normal make target;
# force vmlinux relinking when this script is rerun with a different adapter.
rm -f "$kernel_out/vmlinux" "$kernel_out/vmlinux.unstripped"
link_flags=(--wrap=kw_set_pgd --wrap=kw_flush_tlb_all --wrap=kw_flush_tlb_range
  --wrap=kw_host_reset --wrap=kw_run "-Map=$out/track-b.link.map"
  --export-if-defined=WafexResolveTailTarget
  --export-if-defined=WafexResolveExternalTailTarget
  --export-if-defined=kwfex_abi10_backend_stats
  --export-if-defined=kwfex_abi10_exit_reasons
  --export-if-defined=kwfex_abi10_flush_diag
  --export-if-defined=kwfex_abi10_signal_redirect_diag
  --export-if-defined=kwfex_abi10_flush_nr_diag
  --export-if-defined=kwfex_abi10_coalesced_range_merges
  --export-if-defined=kwfex_abi10_tail_miss_diag
  --export-if-defined=kwfex_abi10_phase_stats
  --export-if-defined=kwfex_abi10_phase_eviction_owner
  --export-if-defined=kwfex_abi10_phase_checkpoint
  --export-if-defined=kwfex_abi10_hard_flush_diag
  --export-if-defined=kwfex_abi10_hard_poll_diag
  --export-if-defined=kwfex_abi10_signal14_set
  --export-if-defined=kwfex_abi10_signal14_stats
  --export-if-defined=kwfex_abi10_mm_event_counts
  --export-if-defined=kwfex_abi10_inv_reason_counts
  --export-if-defined=kwfex_abi10_backend_init_failure_stage
  --export-if-defined=kwfex_abi10_backend_shutdown --export-if-defined=kwfex_slot_stats
  --export-if-defined=kwfex_slot_active --export-if-defined=kwfex_slot_capacity
  --export-if-defined=kwfex_slot_table_fn)
for symbol in "${mtrack_v1_symbols[@]}"; do
  link_flags+=("--export-if-defined=$symbol")
done
for name in "${helper_exports[@]}"; do link_flags+=("--export-if-defined=$name"); done
real_ld="$UNKERNEL/kernel/tools/fake-llvm/ld.lld"
ld_wrapper="$out/ld-wafex-final-flags"
{
  printf '#!/usr/bin/env bash\n'
  printf 'real_ld=%q\n' "$real_ld"
  cat <<'WRAPPER'
for arg in "$@"; do
  if [[ $arg == -r ]]; then exec "$real_ld" "$@"; fi
done
WRAPPER
  printf 'exec "$real_ld" "$@"'
  for flag in "${link_flags[@]}"; do printf ' %q' "$flag"; done
  printf '\n'
} > "$ld_wrapper"
chmod +x "$ld_wrapper"
"${make_cmd[@]}" LD="$ld_wrapper" KWEMU="$archive" -j"$jobs" vmlinux
# Sanitize emitted metadata files & linker map to portable relative paths (after link finishes).
python3 - "$provenance" "$ld_wrapper" "$WAFEX_PACKAGE" "$real_ld" "$out" "$scratch" "$WAFEX_CPU" "$STATE_ROOT" "$UNKERNEL" "$LINUX_SRC" <<'PY'
import json, pathlib, re, sys
prov_p, ld_p = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
pkg_name, real_ld, out_dir, scratch_dir, wafex_cpu, state_root, unkernel_dir, linux_dir = sys.argv[3:11]
prov = json.loads(prov_p.read_text())
prov['archive'] = 'libkwemu_hybrid.a'
prov['wafex_dir'] = pkg_name
prov_p.write_text(json.dumps(prov, indent=1) + '\n')
ltxt = ld_p.read_text()
ltxt = ltxt.replace(f'real_ld={real_ld}', 'real_ld=unkernel/kernel/tools/fake-llvm/ld.lld')
ltxt = ltxt.replace(f'-Map={out_dir}/track-b.link.map', '-Map=track-b.link.map')
ld_p.write_text(ltxt)

def sanitize_text_file(path, replacements):
    p = pathlib.Path(path)
    if not p.is_file():
        return
    txt = p.read_text(encoding='utf-8', errors='replace')
    for src, dst in replacements:
        if src:
            txt = txt.replace(src, dst)
    txt = re.sub(r'/tmp/kwfex-[A-Za-z0-9_.-]+/', '<build>/', txt)
    txt = re.sub(r'/home/[^/\s:)]+/', '<home>/', txt)
    p.write_text(txt, encoding='utf-8')

repls = [
    (out_dir + '/', ''),
    (out_dir, '.'),
    (scratch_dir + '/', '<scratch>/'),
    (scratch_dir, '<scratch>'),
    (wafex_cpu + '/', pkg_name + '/'),
    (state_root + '/', '<state>/'),
    (unkernel_dir + '/', 'unkernel/'),
    (linux_dir + '/', 'linux/'),
]
sanitize_text_file(pathlib.Path(out_dir) / 'track-b.link.map', repls)
sanitize_text_file(pathlib.Path(out_dir) / 'stack-audit.txt', repls)
PY
kernel64="$kernel_out/vmlinux"
kernel32="$kernel_out/vmlinux32.wasm"
check_mtrack_symbols() {
  local image="$1" stage="$2"
  local symbols undefined
  symbols=$("$tc/llvm-nm" --defined-only "$image")
  undefined=$("$tc/llvm-nm" --undefined-only "$image")
  for symbol in "${mtrack_v1_symbols[@]}"; do
    grep -Eq "[[:space:]]T[[:space:]]+$symbol$" <<<"$symbols" || {
      echo "$stage hybrid kernel lacks strong MTrack v1 symbol $symbol" >&2; exit 1;
    }
    if grep -Eq "[[:space:]][wW][[:space:]]+$symbol$" <<<"$undefined"; then
      echo "$stage hybrid kernel retains weak-undefined MTrack v1 symbol $symbol" >&2; exit 1;
    fi
  done
  echo "MTRACK_V1_${stage}_SYMBOLS_PASS count=3"
}
check_mtrack_symbols "$kernel64" LINKED
map="$out/track-b.link.map"
for symbol in "${mtrack_v1_symbols[@]}"; do
  if ! grep -E "abi10_mtrack_wire_bridge\\.o.*$symbol|$symbol.*abi10_mtrack_wire_bridge\\.o" "$map" >/dev/null; then
    echo "link map does not attribute $symbol to the strong KWFEX bridge" >&2
    grep -n "$symbol" "$map" | head -20 >&2 || true
    exit 1
  fi
done
echo "MTRACK_V1_LINK_MAP_PASS count=3"
if "$toolchain/binaryen/bin/wasm-dis" --enable-memory64 --enable-reference-types \
    "$kernel64" -o "$work/linked-kernel.wat"; then
  table_decl=$(grep -E -m 1 '^[[:space:]]*\(table' "$work/linked-kernel.wat" || true)
  echo "LINKED_KERNEL_TABLE ${table_decl:-not-found}"
  grep -n -m 3 'call_indirect' "$work/linked-kernel.wat" || true
else
  echo "LINKED_KERNEL_WAT_DIAGNOSTIC_UNAVAILABLE"
fi
"$wasm_opt" "$kernel64" --enable-memory64 -g --strip-dwarf \
  --memory64-lowering --table64-lowering -O2 -o "$kernel32.tmp"
check_mtrack_symbols "$kernel32.tmp" LOWERED
mv "$kernel32.tmp" "$kernel32"
[[ -f "$kernel64" && -f "$kernel32" && -f "$out/track-b.link.map" ]] || {
  echo "kernel link did not leave expected kernel/map artifacts" >&2; exit 1;
}
cp "$kernel64" "$out/kernel.wasm"
cp "$kernel32" "$out/kernel32.wasm"
map="$out/track-b.link.map"
if ! grep -E 'abi10_cpu_backend\.o.*kw_x64_run|kw_x64_run.*abi10_cpu_backend\.o' "$map" >/dev/null; then
  echo "link map does not attribute kw_x64_run to abi10_cpu_backend.o" >&2
  grep -n 'kw_x64_run' "$map" | head -20 >&2 || true
  exit 1
fi
if ! grep -E 'abi10_cpu_backend\.o.*WafexProcessorID|WafexProcessorID.*abi10_cpu_backend\.o' "$map" >/dev/null; then
  echo "link map does not attribute WafexProcessorID to ABI10 CPU glue" >&2
  grep -n 'WafexProcessorID' "$map" | head -20 >&2 || true
  exit 1
fi
for symbol in "${mtrack_v1_symbols[@]}"; do
  if ! grep -E "abi10_mtrack_wire_bridge\.o.*$symbol|$symbol.*abi10_mtrack_wire_bridge\.o" "$map" >/dev/null; then
    echo "link map does not attribute $symbol to the strong KWFEX bridge" >&2
    grep -n "$symbol" "$map" | head -20 >&2 || true
    exit 1
  fi
done
if grep -Eq 'kw_x64_stub\.o|(__wrap|__real)_kw_x64_run|/src/x64/' "$map"; then
  echo "kernel link map contains a forbidden stub/wrap/upstream x86 source" >&2; exit 1
fi
if ! grep -q 'WafexExtCacheInvalidatePhysRange' "$map" ||
   ! grep -q 'codecache.o' "$map"; then
  echo "link map does not prove the strong Wafex physical invalidator came from codecache.o" >&2
  exit 1
fi
if (( REQUIRE_TAIL_TARGET )) && [[ $WAFEX_PACKAGE != wafex-v1.9.3-external ]] &&
   ! grep -q 'WafexExtCacheFindPreparedEntry' "$map"; then
  echo "link map does not prove v1.9.4's prepared-entry lookup is linked from codecache.o" >&2
  exit 1
fi
if ! grep -q 'WafexFlushExternalMemoryTlb' "$map" ||
   ! grep -q 'memory.o' "$map"; then
  echo "link map does not prove WafexFlushExternalMemoryTlb came from memory.o" >&2
  exit 1
fi
for symbol in "${mtrack_v1_symbols[@]}"; do
  if ! grep -q "$symbol" "$map" || ! grep -q 'abi10_mtrack_wire_bridge.o' "$map"; then
    echo "kernel link map does not attribute strong C2 MTrack v1 symbol $symbol" >&2
    exit 1
  fi
done
if (( REQUIRE_TAIL_TARGET )) &&
   { ! grep -q 'WafexResolveTailTarget' "$map" ||
     ! grep -q 'WafexResolveExternalTailTarget' "$map"; }; then
  echo "link map does not prove the ABI10 tail resolver forwards to Wafex dispatch" >&2
  exit 1
fi
if (( REQUIRE_SNAPSHOT_LOOKUP_HOOK )) &&
   { ! grep -q 'WafexDispatchPersistentInstance' "$map" ||
     ! grep -q 'WafexExternalCodeCacheAdapterLookupBlockWithSnapshotHook' "$map"; }; then
  echo "link map does not prove C3 W15 cross-AS PFN precompile lookup hook is linked" >&2
  exit 1
fi
if grep -E 'undefined_weak:WafexExtCacheInvalidatePhysRange|undefined.*WafexExtCacheInvalidatePhysRange' "$map" >/dev/null; then
  echo "Wafex physical invalidator remains unresolved in the final link" >&2; exit 1
fi
# Fail-closed env.* import gate (closing #2462/#2467 permanently):
# unkernel provides ONLY env.memory; any other env.* import crashes at runtime.
if [[ $WAFEX_PACKAGE == wafex-ci-external || $WAFEX_PACKAGE == wafex-v1.9.2[5-9]-external || $WAFEX_PACKAGE == wafex-v1.9.[3-9][0-9]-external ]]; then
  node --input-type=module - "$out/kernel.wasm" "$out/kernel32.wasm" <<'JS'
import { readFileSync } from 'node:fs';
const files = process.argv.slice(2);
let bad = 0;
for (const f of files) {
  const mod = new WebAssembly.Module(readFileSync(f));
  const envImports = WebAssembly.Module.imports(mod)
    .filter(i => i.module === 'env' && i.name !== 'memory')
    .map(i => `env.${i.name}`);
  if (envImports.length > 0) {
    console.error(`FAIL: unresolved env imports in ${f}: ${envImports.join(', ')}`);
    bad = 1;
  } else {
    console.log(`ENV_IMPORT_GATE_PASS ${f} env=["memory"]`);
  }
}
if (bad) process.exit(1);
JS
fi
{
  echo "kwemu_archive_sha256 $(sha256sum "$nox86" | awk '{print $1}')"
  echo "hybrid_archive_sha256 $(sha256sum "$archive" | awk '{print $1}')"
  echo "hybrid_archive_codecache_sha256 $extracted_codecache_sha"
  echo "kernel64_sha256 $(sha256sum "$kernel64" | awk '{print $1}')"
  echo "kernel32_sha256 $(sha256sum "$out/kernel32.wasm" | awk '{print $1}')"
  echo "link_map_sha256 $(sha256sum "$map" | awk '{print $1}')"
  echo "unkernel_commit $(git -C "$UNKERNEL" rev-parse HEAD)"
  echo "linux_commit $(git -C "$LINUX_SRC" rev-parse HEAD)"
  echo "wafex_package $WAFEX_PACKAGE"
  echo "wafex_external_cache_chain_cap $WAFEX_CHAIN_CAP"
  echo "wafex_external_cache_cap $WAFEX_CACHE_CAP"
  echo "wafex_external_cache_l1_cap $WAFEX_L1_CAP"
  echo "wafex_tail_cache_size $WAFEX_TAIL_CACHE_SIZE"
  echo "slot_pool $WAFEX_SLOT_POOL"
  echo "dispatcher_modes 0=singleblock,2=multiblock_no_tail,3=multiblock_tail"
  echo "dispatcher_default 0; import wafex.multiblock_enabled selects 0/2/3; max instructions 32 or 64"
  echo "adapter_direct_chaining_boolean mode3=1 otherwise=0"
  echo "mode0_cache runtime host import (default 0); one kernel.wasm for OFF/ON"
  echo "codecache_o_sha256 $codecache_sha"
  echo "c1_mtrack_wire_sha $(head -1 "$WAFEX_CPU/revisions.txt")"
  echo "mtrack_v1_symbols_strong_and_bound 3"
  echo "physical_invalidator_provenance codecache.o:WafexExtCacheInvalidatePhysRange"
  echo "external_tlb_flush_provenance memory.o:WafexFlushExternalMemoryTlb"
  echo "kernel_cpu_count 1 (Wafex SnapshotDispatch single-vCPU contract)"
  echo "formal_stub_members 0"
  echo "kw_x64_run_provenance abi10_cpu_backend.o"
  echo "WafexProcessorID_provenance abi10_cpu_backend.o (kw_x64_set_tsc_aux)"
} | tee "$out/build-evidence.txt"
HAS_TAKE_EVICTIONS=0
if "$tc/llvm-nm" "$WAFEX_CPU/codecache_adapter.o" 2>/dev/null | grep -Eq '[[:space:]][Tt][[:space:]]+WafexExternalCodeCacheAdapterTakeEvictions$'; then
  HAS_TAKE_EVICTIONS=1
fi
python3 - "$out" "$codecache_sha" "$WAFEX_CPU" "$WAFEX_CHAIN_CAP" "$WAFEX_CACHE_CAP" "$WAFEX_L1_CAP" "$WAFEX_SLOT_POOL" "$WAFEX_TAIL_CACHE_SIZE" "$HAS_TAKE_EVICTIONS" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
runtime = pathlib.Path(sys.argv[3])
chain_cap, cache_cap, l1_cap, slot_pool, tail_cache_size, has_take_evictions = (int(x) for x in sys.argv[4:10])
def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()
names = ('kernel.wasm', 'kernel32.wasm', 'libkwemu_hybrid.a',
         'track-b.link.map', 'hybrid-archive-provenance.json',
         'stack-audit.txt', 'build-evidence.txt')
manifest = {
    'schema': 'track-b-abi10-formal-bundle-v1',
    'format': 'track-b-abi10-' + pathlib.Path(sys.argv[3]).name,
    'compiler_wasm_sha256': sha(runtime / 'compiler.wasm'),
    'wafex_int_commit': (runtime / 'WAFEX_INT_COMMIT').read_text().strip() if (runtime / 'WAFEX_INT_COMMIT').exists() else '',
    'mode0': {'runtime_toggle': 'wafex.mode0_enabled', 'default': 0},
    'codecache_o_sha256': sys.argv[2],
    'artifacts': {name: {'path': name, 'sha256': sha(root / name)} for name in names},
    'runtime_objects': {name: sha(runtime / name) for name in
                        ('codecache.o', 'codecache_adapter.o', 'dispatch.o',
                         'executor.o', 'helper_shims.o', 'memory.o')
                        if (runtime / name).exists()},
    'serials': {},
    'retired_zig': {'value': 0, 'proof': 'static link-map exclusion'},
    'external_cache_chain_cap': chain_cap,
    'external_cache_cap': cache_cap,
    'external_cache_l1_cap': l1_cap,
    'tail_cache_size': tail_cache_size,
    'slot_pool': slot_pool,
    'take_evictions_provenance': (
        'codecache_adapter.o:WafexExternalCodeCacheAdapterTakeEvictions'
        if has_take_evictions
        else 'pre_v1924_legacy'
    ),
    'multiblock': {'default': False,
                   'runtime_toggle': 'wafex.multiblock_enabled',
                   'host_environment': 'WAFEX_MULTIBLOCK',
                   'max_instructions_singleblock': 32,
                   'max_instructions_multiblock': 64,
                   'hoist_fast_mem_multiblock': True,
                   'runtime_modes': [0, 2, 3],
                   'direct_chaining': 0,
                   'mode_bitmask_singleblock': 0,
                   'mode_bitmask_multiblock': 2,
                   'mode_bitmask_mode3': 3,
                   'dispatcher_enable_direct_chaining_singleblock': 0,
                   'dispatcher_enable_direct_chaining_multiblock': 2,
                   'dispatcher_enable_direct_chaining_mode3': 3,
                   'adapter_direct_chaining_boolean': 'mode3=1, otherwise=0'},
    'kernel_cpus': 1,
    'stock_jit_free_abi': '(i32) -> ()',
}
(root / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
print(f"manifest_sha256 {sha(root / 'manifest.json')}")
PY
echo "Track B kernel: $out/kernel.wasm"
echo "Track B wasm32 compatibility kernel: $out/kernel32.wasm"

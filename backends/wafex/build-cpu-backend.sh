#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
: "${UNKERNEL:?unkernel checkout}" "${KERNEL_INPUTS:?kernel link inputs}" \
  "${WAFEX_CPU:?matching wafex external-memory package}" "${OUT:?output directory}"
clang=${CLANG:-clang-22}
ld=${WASM_LD:-wasm-ld}
llvm_nm=${LLVM_NM:-llvm-nm}
slot_pool=${KWFEX_SLOT_POOL:-16384}
mode0_cache=${WAFEX_MODE0_CACHE:-0}
case "$mode0_cache" in
  0) ;;
  1)
    dispatch_header="$WAFEX_CPU/ExternalDispatchBridge.h"
    if [[ ! -f "$dispatch_header" ]] || \
       ! grep -q 'WafexPersistentPrepareBlockFn' "$dispatch_header" || \
       ! grep -q 'WafexPersistentCompileSnapshotFn' "$dispatch_header"; then
      cat >&2 <<'EOF'
WAFEX_MODE0_CACHE=1 is unavailable with this Wafex package.
The v1.7 dispatch ABI has no pre-lookup prepare_block or compile_snapshot
callbacks, and the compiler adapter does not report exact guest_bytes.
Use WAFEX_MODE0_CACHE=0 until a matching v1.8 codecache.o/dispatch.o,
ExternalDispatchBridge.h, and compile adapter are packaged together.
EOF
      exit 2
    fi
    echo "WAFEX_MODE0_CACHE=1 found a newer header, but this backend does not yet accept an unverified mixed object/header ABI" >&2
    exit 2
    ;;
  *) echo "WAFEX_MODE0_CACHE must be 0 or 1 (got: $mode0_cache)" >&2; exit 2 ;;
esac
mkdir -p "$OUT"
cd "$OUT"

test_define=()
if [[ ${KWFEX_BACKEND_TEST:-0} == 1 ]]; then
  test_define=(-DKWFEX_BACKEND_TEST)
fi
common_flags=(--target=wasm64-unknown-unknown -O2 -ffreestanding -nostdlib
  -I"$UNKERNEL/include" -I"$WAFEX_CPU" -I"$here/wasm" -mbulk-memory
  -Wall -Wextra -Werror)

memory_flush_define=()
if [[ -f "$WAFEX_CPU/memory.o" ]] && \
   "$llvm_nm" "$WAFEX_CPU/memory.o" | \
     awk '$2 == "T" && $3 == "WafexFlushExternalMemoryCache" { found = 1 } END { exit !found }'; then
  memory_flush_define=(-DKWFEX_HAS_EXTERNAL_MEMORY_FLUSH=1)
fi
if [[ ${#memory_flush_define[@]} -eq 0 ]]; then
  echo "Wafex package must export frame-addressed WafexFlushExternalMemoryCache" >&2
  exit 2
fi

"$clang" "${common_flags[@]}" "${test_define[@]}" "${memory_flush_define[@]}" \
  -DWAFEX_MODE0_CACHE="$mode0_cache" \
  -c "$here/wasm/cpu_backend.c" -o cpu_backend.o
for source in mm_invalidation mm_prod_hooks helper_shims kwfex_glue; do
  "$clang" "${common_flags[@]}" -c "$here/wasm/$source.c" -o "$source.o"
done
"$clang" "${common_flags[@]}" -DKWFEX_SLOT_POOL="$slot_pool" \
  -DKWFEX_SLOT_HOST_MODULE=unkernel \
  -c "$here/wasm/slot_manager.c" -o slot_manager.o

kernel_objects=()
if [[ -n ${KWFEX_PATCHED_KERNEL_OBJECTS:-} ]]; then
  for object in cpu_x86.o traps_x86.o signal_x86.o; do
    [[ -f "$KWFEX_PATCHED_KERNEL_OBJECTS/$object" ]] || {
      echo "missing patched kernel object: $KWFEX_PATCHED_KERNEL_OBJECTS/$object" >&2
      exit 1
    }
    kernel_objects+=("$KWFEX_PATCHED_KERNEL_OBJECTS/$object")
  done
fi

helper_link_inputs=()
helper_export_flags=()
manifest="$WAFEX_CPU/external-helpers-link-inputs.json"
if [[ -f "$manifest" ]]; then
  while IFS=$'\t' read -r kind value; do
    case "$kind" in
      O|L) [[ -f "$value" ]] || { echo "missing external helper input: $value" >&2; exit 1; }
          helper_link_inputs+=("$value") ;;
      E) helper_export_flags+=("--export-if-defined=$value") ;;
      *) echo "bad external helper manifest record: $kind" >&2; exit 1 ;;
    esac
  done < <(python3 - "$manifest" <<'PY'
import json
import os
import sys

manifest = sys.argv[1]
base = os.path.dirname(manifest)
with open(manifest, encoding="utf-8") as stream:
    data = json.load(stream)
for name in data.get("objects", []):
    # This worktree builds its owned MIT shim source alongside the backend.
    if os.path.basename(name) == "helper_shims.o":
        continue
    print("O\t" + (name if os.path.isabs(name) else os.path.join(base, name)))
for name in data.get("supportLibs", []):
    print("L\t" + (name if os.path.isabs(name) else os.path.join(base, name)))
for name in data.get("exports", []):
    if not name or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$.-" for ch in name):
        raise SystemExit("invalid external helper export name")
    print("E\t" + name)
PY
  )
fi

duplicate_flag=()
if [[ ${KWFEX_ALLOW_BASELINE_STUBS:-0} == 1 ]]; then
  # Pilot vmlinux.o predates the kwemu_stub.c removal patch. Backend objects
  # precede it, so LLD resolves kernel references to this implementation.
  duplicate_flag=(--allow-multiple-definition)
fi

"$ld" -mwasm64 --no-entry --import-memory --max-memory=17179869184 \
  --import-undefined --export-table \
  --export=_start --export=ret_from_fork --export=kw_resume \
  --export=wasm_host_irqs --export=linux_banner --export=_end --export=kw_prof \
  --export=__stack_pointer \
  --export=kw_x86_abi_magic --export=kw_x86_abi_version \
  --export=kwfex_slot_capacity --export=kwfex_slot_table_fn --export=kwfex_slot_active \
  --export=kwfex_backend_mode0_cache_enabled \
  --export-if-defined=kw_debug_stats --export-if-defined=kw_debug_cpu_of_jit_buf \
  --script="$KERNEL_INPUTS/vmlinux.lds" \
  --whole-archive "$WAFEX_CPU/dispatch.o" "$WAFEX_CPU/memory.o" \
  cpu_backend.o mm_invalidation.o mm_prod_hooks.o kwfex_glue.o slot_manager.o \
  helper_shims.o "${helper_link_inputs[@]}" \
  "${kernel_objects[@]}" \
  "$KERNEL_INPUTS/vmlinux.o" "$KERNEL_INPUTS/.vmlinux.export.o" \
  "$KERNEL_INPUTS/version-timestamp.o" --no-whole-archive \
  --no-gc-sections --no-merge-data-segments --strip-all \
  --export-if-defined=kwfex_backend_test_stats \
  --export-if-defined=kwfex_backend_test_slot_stats \
  --export-if-defined=kwfex_backend_test_external_flush_count \
  --export-if-defined=kwfex_backend_test_gp_negotiation \
  "${helper_export_flags[@]}" "${duplicate_flag[@]}" \
  -Map=link.map -o kernel.wasm

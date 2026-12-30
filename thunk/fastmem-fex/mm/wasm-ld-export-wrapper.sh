#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# CI-only shim: add resolver exports after the pinned ABI10 link flags.
set -euo pipefail
: "${KWFEX_REAL_WASM_LD:?real pinned LLD path is required}"

output=
previous=
relocatable=0
for arg in "$@"; do
  if [[ "$previous" == '-o' ]]; then
    output="$arg"
  elif [[ "$arg" == -o=* ]]; then
    output="${arg#-o=}"
  fi
  if [[ "$arg" == '-r' || "$arg" == '--relocatable' ]]; then
    relocatable=1
  fi
  previous="$arg"
done

if [[ "$output" == *vmlinux.unstripped && "$relocatable" == 0 ]]; then
  exec -a wasm-ld "$KWFEX_REAL_WASM_LD" "$@" \
    --export=kwfex_gva_load_u8_v1 \
    --export=kwfex_gva_load_u16_v1 \
    --export=kwfex_gva_load_u32_v1 \
    --export=kwfex_gva_load_u64_v1 \
    --export=kwfex_gva_store_u8_v1 \
    --export=kwfex_gva_store_u16_v1 \
    --export=kwfex_gva_store_u32_v1 \
    --export=kwfex_gva_store_u64_v1 \
    --export=kwfex_gva_last_status_v1 \
    --export=kwfex_gva_copy_to_v1 \
    --export=kwfex_gva_external_stage_v1
fi

exec -a wasm-ld "$KWFEX_REAL_WASM_LD" "$@"

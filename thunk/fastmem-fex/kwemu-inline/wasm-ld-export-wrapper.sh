#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# CI-only final-link export shim for C2's live current-CPU GuestVA adapter.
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
    --export=kwfex_gva_reset_v1 \
    --export=kwfex_gva_copy_from_v1 \
    --export=kwfex_gva_check_write_v1 \
    --export=kwfex_gva_copy_to_v1 \
    --export=kwfex_gva_load_u8_v1 \
    --export=kwfex_gva_load_u16_v1 \
    --export=kwfex_gva_load_u32_v1 \
    --export=kwfex_gva_load_u64_v1 \
    --export=kwfex_gva_store_u8_v1 \
    --export=kwfex_gva_store_u16_v1 \
    --export=kwfex_gva_store_u32_v1 \
    --export=kwfex_gva_store_u64_v1 \
    --export=kwfex_gva_last_status_v1 \
    --export=kwfex_gva_read_calls_v1 \
    --export=kwfex_gva_write_calls_v1 \
    --export=kwfex_gva_fault_calls_v1 \
    --export=kwfex_gva_read_bytes_v1 \
    --export=kwfex_gva_write_bytes_v1 \
    --export=kwfex_gva_last_fault_addr_v1 \
    --export=kwfex_gva_last_fault_access_v1 \
    --export=kwfex_gva_required_page_fault_v1 \
    --export=kwfex_gva_external_stage_v1 \
    --export=kwfex_inline_layout_value_v1 \
    --export=kwfex_inline_tlb_read_base_v1 \
    --export=kwfex_inline_tlb_write_base_v1 \
    --export=kwfex_inline_binding_allowed_v1
fi

exec -a wasm-ld "$KWFEX_REAL_WASM_LD" "$@"

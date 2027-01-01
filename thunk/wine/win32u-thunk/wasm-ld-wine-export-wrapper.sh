#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# CI-only shim: export only the opt-in Wine win32u GuestVA bridge symbols
# after the pinned ABI 10 link flags.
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
    --export=kwfex_wine_stage_ptr_v1 \
    --export=kwfex_wine_stage_cap_v1 \
    --export=kwfex_wine_page_info_buf_v1 \
    --export=kwfex_wine_gva_reset_v1 \
    --export=kwfex_wine_gva_check_read_v1 \
    --export=kwfex_wine_gva_copy_from_v1 \
    --export=kwfex_wine_gva_copy_to_v1 \
    --export=kwfex_wine_gva_check_write_v1 \
    --export=kwfex_wine_gva_page_info_v1 \
    --export=kwfex_wine_gva_last_status_v1 \
    --export=kwfex_wine_gva_pf_pending_v1 \
    --export=kwfex_wine_gva_pf_addr_v1 \
    --export=kwfex_wine_gva_pf_access_v1 \
    --export=kwfex_wine_gva_cur_rip_v1 \
    --export=kwfex_wine_gva_cur_pgd_v1 \
    --export=kwfex_wine_gva_read_calls_v1 \
    --export=kwfex_wine_gva_write_calls_v1 \
    --export=kwfex_wine_gva_fault_calls_v1 \
    --export=kwfex_wine_gva_read_bytes_v1 \
    --export=kwfex_wine_gva_write_bytes_v1
fi

exec -a wasm-ld "$KWFEX_REAL_WASM_LD" "$@"

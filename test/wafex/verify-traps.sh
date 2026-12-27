#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=${OUT:?absolute output directory}
export DISPATCH=1 EXTERNAL_MM=1 TLS_C=0 FETCH_CASE= REPLACE_MM=0 FORK_FIXTURE=0 WRONG_SUM=0 SHORT_SLICE=0
export VECTOR_MM=0 ATOMIC_RMW=0 PLAIN_RMW=0 PREFIX_FAULT=0 SPLIT_PAGE=0 READ_ONLY=0
unset APP_ELF
modes=(de overflow ud)
if [[ -n ${GP_BUILD:-} ]]; then modes+=(gp); fi
for limit in 1 32; do
  for mode in "${modes[@]}"; do
    export MM_LIMIT=$limit TRAP_CASE=$mode OUT="$base/$limit/$mode"
    bash "$here/build.sh"
    timeout 45 node "$here/dispatch.mjs"
  done
done
node "$here/compare-slices.mjs" "$base" "${modes[@]}"

#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=${OUT:?absolute output directory}
export DISPATCH=1 EXTERNAL_MM=1 TLS_C=1 FETCH_CASE= REPLACE_MM=0 FORK_FIXTURE=0 WRONG_SUM=0 SHORT_SLICE=0
export VECTOR_MM=0 ATOMIC_RMW=0 PLAIN_RMW=0 PREFIX_FAULT=0 SPLIT_PAGE=0 READ_ONLY=0
for limit in 1 32; do
  export MM_LIMIT=$limit OUT="$base/$limit/tls"
  bash "$here/build.sh"
  readelf -l "$OUT/fs/init" | grep -E '^[[:space:]]+TLS[[:space:]]' >/dev/null
  timeout 45 node "$here/dispatch.mjs"
done
node "$here/compare-slices.mjs" "$base" tls

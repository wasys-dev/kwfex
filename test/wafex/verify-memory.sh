#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=${OUT:?absolute output directory}
export VECTOR_MM=0 ATOMIC_RMW=0 PLAIN_RMW=0 PREFIX_FAULT=0
case "${1:-}" in
  vector) VECTOR_MM=1 ;;
  atomic) ATOMIC_RMW=1 ;;
  rmw) PLAIN_RMW=1 ;;
  *) echo "usage: $0 vector|atomic|rmw" >&2; exit 2 ;;
esac
for limit in 1 32; do
  export MM_LIMIT=$limit
  OUT="$base/$limit/private" bash "$here/verify-external.sh"
  OUT="$base/$limit/shared" bash "$here/verify-split.sh"
done
node "$here/compare-slices.mjs" "$base" private/cow private/readonly shared/writable shared/readonly

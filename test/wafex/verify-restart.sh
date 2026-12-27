#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=${OUT:?absolute output directory}
export PREFIX_FAULT=1
for limit in 1 32; do
  MM_LIMIT="$limit" OUT="$base/$limit" bash "$here/verify-external.sh"
done
node "$here/compare-slices.mjs" "$base" cow readonly

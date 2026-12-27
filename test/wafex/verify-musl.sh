#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=${OUT:?absolute output directory}
mkdir -p "$base"
export DISPATCH=1 EXTERNAL_MM=1 TLS_C=0 FETCH_CASE= REPLACE_MM=0 FORK_FIXTURE=0 WRONG_SUM=0 SHORT_SLICE=0
export VECTOR_MM=0 ATOMIC_RMW=0 PLAIN_RMW=0 PREFIX_FAULT=0 SPLIT_PAGE=0 READ_ONLY=0
export TEXT_ADDRESS=0x813000 APP_ELF="$base/sort"
musl-gcc -static -O2 -Wall -Wextra -Werror "$here/musl-sort.c" -o "$APP_ELF"
readelf -l "$APP_ELF" > "$base/program-headers.txt"
if grep -Eq '^[[:space:]]+(INTERP|DYNAMIC)[[:space:]]' "$base/program-headers.txt"; then exit 1; fi
"$APP_ELF" 73816425 > "$base/native.txt"
printf '12345678\n' | cmp - "$base/native.txt"
EXPECTED_OUTPUT=$(cat "$base/native.txt")
export EXPECTED_OUTPUT
for limit in 1 32; do
  export MM_LIMIT=$limit OUT="$base/$limit/musl"
  bash "$here/build.sh"
  timeout 60 node "$here/dispatch.mjs"
done
node "$here/compare-slices.mjs" "$base" musl

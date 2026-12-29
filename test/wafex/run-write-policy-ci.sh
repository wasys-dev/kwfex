#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# CI entry point: bash test/wafex/run-write-policy-ci.sh
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT
cc=${CC:-cc}
"$cc" -std=c11 -O2 -Wall -Wextra -Werror \
  -DWAFEX_EXT_CACHE_HAS_KERNEL_WRITE_REBINDABLE=1 \
  -I"$root/backends/wafex/wasm" \
  "$root/test/wafex/test_write_policy_ci.c" \
  "$root/backends/wafex/wasm/mm_invalidation.c" \
  -o "$build_dir/write-policy"
"$build_dir/write-policy"

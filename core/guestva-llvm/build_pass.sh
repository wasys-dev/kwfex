#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build the converged LLVM 22 GuestVA addrspace(1) lowering + auto-hoist + SIMD pass
# directly from single-tree source (ZERO external cross-PR artifacts).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_SO="${1:-${SCRIPT_DIR}/libKwfexGuestVaFrontend.so}"
CXX="${CXX:-clang++-22}"
LLVM_CONFIG="${LLVM_CONFIG:-llvm-config-22}"

mkdir -p "$(dirname "$OUT_SO")"
# shellcheck disable=SC2046
"$CXX" $("$LLVM_CONFIG" --cxxflags) -fPIC -shared \
  "${SCRIPT_DIR}/GuestVaLowering.cpp" \
  -o "$OUT_SO" \
  $("$LLVM_CONFIG" --ldflags --system-libs --libs core passes support analysis)

echo "KWFEX_GUESTVA_PASS_BUILT=$OUT_SO bytes=$(wc -c < "$OUT_SO" | tr -d ' ')"

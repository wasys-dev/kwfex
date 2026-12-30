#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu

: "${ABI10_ROOT:?}"
: "${FROZEN_PE_ROOT:?}"

grep -Fx 'unkernel=242405bba3ba617b63044c03e6d7d8ce53bf82f1' "$ABI10_ROOT/build.txt"
grep -Fx 'profile=up' "$ABI10_ROOT/build.txt"
grep -Fx 'abi=10' "$ABI10_ROOT/build.txt"
grep -Fx 'c5bf429f51d364ff06f456711b32835fe8cc2e3f511d8b289a854127bfce28e3  kernel32.wasm' "$ABI10_ROOT/kernel.txt"
grep -Fx '53248a26bacc7b4e092c6427e14d12576c1f1004ee254fb62764f13add5b429c  kernel64.wasm' "$ABI10_ROOT/kernel.txt"
sha256sum -c <<EOF
c5bf429f51d364ff06f456711b32835fe8cc2e3f511d8b289a854127bfce28e3  $ABI10_ROOT/kernel32.wasm
53248a26bacc7b4e092c6427e14d12576c1f1004ee254fb62764f13add5b429c  $ABI10_ROOT/kernel64.wasm
EOF

frozen_pe=$(find "$FROZEN_PE_ROOT" -type f -name pe_scene_probe.exe -print -quit)
test -n "$frozen_pe"
test "$(sha256sum "$frozen_pe" | cut -d' ' -f1)" = \
  1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929
echo 'ABI10_WINEALSA_INPUT_PINS=PASS upstream=242405bba3ba617b63044c03e6d7d8ce53bf82f1 abi=10 pe=1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929'

#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Each mode runs a fresh kernel and a single static x86-64 init.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${OUT:?absolute directory for the two runs}"
base=$OUT
for bits in 7 3; do
  export OUT="$base/shift-$bits"
  SHIFT_BITS="$bits" bash "$here/build.sh"
  for mode in reference normal wrong decline; do
    timeout 30 node "$here/run.mjs" "$mode" | tee "$OUT/$mode.json"
  done
done
python3 - "$base" <<'PY'
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
def read(bits, mode):
    return json.loads((root / f'shift-{bits}' / f'{mode}.json').read_text())

a, b = (read(bits, 'normal') for bits in (7, 3))
if a['pc'] != b['pc'] or a['block'] == b['block']:
    raise SystemExit('expected distinct blocks at one fixed PC')
for bits, good, other in [(7, a, b), (3, b, a)]:
    wrong = read(bits, 'wrong')
    if wrong['snapshot'] != good['snapshot'] or wrong['block'] != other['block']:
        raise SystemExit('wrong-immediate control does not reproduce the opposite block')
    for mode in ('reference', 'wrong', 'decline'):
        if read(bits, mode)['initrd'] != good['initrd']:
            raise SystemExit('ELF mismatch between controls')
PY

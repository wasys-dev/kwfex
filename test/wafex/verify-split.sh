#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=${OUT:?absolute output directory}
export SPLIT_PAGE=1 EXTERNAL_MM=1 DISPATCH=1 FORK_FIXTURE=0 WRONG_SUM=0 SHORT_SLICE=0
for mode in writable readonly; do
  export OUT="$base/$mode" READ_ONLY=0
  if [[ $mode == readonly ]]; then READ_ONLY=1; fi
  bash "$here/build.sh"
  timeout 45 node "$here/dispatch.mjs"
done

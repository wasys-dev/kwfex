#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=${OUT:?absolute path for test artifacts}
export EXTERNAL_MM=0
run_fixture() {
  export OUT="$base/$1" TEXT_ADDRESS="$2" ITERATIONS="$3" FORK_FIXTURE="$4" WRONG_SUM="$5"
  export SHORT_SLICE=${6:-0}
  DISPATCH=1 bash "$here/build.sh"
  timeout 45 node "$here/dispatch.mjs"
}
run_fixture basic 0x401000 31 0 0
run_fixture fork 0x641000 73 1 0
run_fixture negative 0x805000 16 0 1
run_fixture sliced 0x751000 73 0 0 1

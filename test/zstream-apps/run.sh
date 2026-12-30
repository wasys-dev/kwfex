#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
width=$1
target=$2
mkdir -p packages/tools results
echo "$target" >packages/case
curl -fLsS --retry 3 https://files.pythonhosted.org/packages/c9/bc/b7db44f5f39f9d0494071bddae6880eb645970366d0a200022a1a93d57f5/pip-25.0.1-py3-none-any.whl -o pip.zip
curl -fLsS --retry 3 https://files.pythonhosted.org/packages/8a/0b/9fcc47d19c48b59121088dd6da2488a49d5f72dacf8262e2790a1d2c7d15/pygments-2.19.1-py3-none-any.whl -o packages/pygments-2.19.1-py3-none-any.whl
curl -fLsS --retry 3 https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz -o packages/lodash.tgz
sha256sum -c <<'SUM'
c46efd13b6aa8279f33f2864459c8ce587ea6a1a59ee20de055868d8f7688f7f  pip.zip
9ea1544ad55cecf4b8242fab6dd35a93bbce657034b0611ee383099054ab6d8c  packages/pygments-2.19.1-py3-none-any.whl
SUM
[[ $(openssl dgst -sha512 -binary packages/lodash.tgz | openssl base64 -A) == 'v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==' ]]
unzip -q pip.zip 'pip/*' -d packages/tools
python3 test/zstream-apps/reference.py
node test/zstream-apps/stage.mjs
readelf -d results/node.elf | grep NEEDED
for pass in 1 2; do
  modes=(direct idle copy borrow)
  if [[ $pass == 2 ]]; then modes=(borrow copy idle direct); fi
  for mode in "${modes[@]}"; do
    cpu=thunk
    if [[ $mode == direct ]]; then cpu=stock; fi
    log="results/$width-$pass-$cpu-$mode.log"
    timeout 600 node test/live-python/boot.mjs "$width" "$cpu" "$mode" "$pass" >"$log" 2>&1 || {
      tail -n 55 "$log"
      exit 1
    }
    grep -E '^(APP_|npm tar|PY_ZLIB_EXIT|Z3_POWERDOWN)' "$log"
  done
done
node test/zstream-apps/report.mjs "$width" "$target" | tee results/comparison.md
cat results/comparison.md >>"$GITHUB_STEP_SUMMARY"

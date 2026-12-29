#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
: "${1:?output directory required}" "${GH_TOKEN:?GitHub token required}"
dir=$1
mkdir -p "$dir/runtime" "$dir/h3" "$dir/compiler"
h3repo=wasys-dev/kwfex
h3run=52545353865
h3sha=e82aec9adaefa8f82626f83b7a8bc5b52b84a5b9
h3merge=1b933fe81249951418f8aa76a4e609c1893976e7
h3tree=583eda945b98a38fa95baf6c4fb91fd8bd982a0a
h3artifact=18155387075
h3digest=bcfc2f5b2e1bf7209430387a7d346d4a926e97eef187de44df018fcfc89d4e66
wrepo=wasys-dev/wafex
wrun=52557300937
wsha=95c144672059a70859dd40863c41d325d43d5058
require_run() {
  local repo=$1 run=$2 sha=$3 workflow=$4
  gh api "repos/$repo/actions/runs/$run" > "$dir/run-$run.json"
  jq -e --arg sha "$sha" --arg workflow "$workflow" \
    '.head_sha == $sha and .path == $workflow and .status == "completed" and .conclusion == "success"' \
    "$dir/run-$run.json" >/dev/null
}
require_run "$h3repo" "$h3run" "$h3sha" .github/workflows/hybrid.yml
require_run "$wrepo" "$wrun" "$wsha" .github/workflows/ci.yml
# The PR producer used the merge commit; its tree matches the pinned head.
gh api "repos/$h3repo/git/commits/$h3merge" > "$dir/h3-merge.json"
jq -e --arg tree "$h3tree" --arg head "$h3sha" \
  '.tree.sha == $tree and any(.parents[]; .sha == $head)' "$dir/h3-merge.json" >/dev/null
gh api "repos/$h3repo/git/commits/$h3sha" > "$dir/h3-head.json"
jq -e --arg tree "$h3tree" '.tree.sha == $tree' "$dir/h3-head.json" >/dev/null
gh api "repos/$h3repo/actions/artifacts/$h3artifact" > "$dir/h3-artifact.json"
jq -e --arg sha "$h3sha" --arg run "$h3run" --arg digest "sha256:$h3digest" --arg merge "$h3merge" \
  '.expired == false and .digest == $digest and .workflow_run.head_sha == $sha
   and (.workflow_run.id|tostring) == $run and .name == ("experimental-linux-cir-" + $merge)' \
  "$dir/h3-artifact.json" >/dev/null
gh api "repos/$h3repo/actions/artifacts/$h3artifact/zip" > "$dir/h3.zip"
printf '%s  %s\n' "$h3digest" "$dir/h3.zip" | sha256sum -c -
unzip -q "$dir/h3.zip" -d "$dir/h3"
gh api "repos/$wrepo/actions/runs/$wrun/artifacts?per_page=100" > "$dir/compiler-artifacts.json"
artifact=$(jq -er --arg name "experimental-cir-$wsha" \
  '[.artifacts[] | select(.name == $name and .expired == false)] |
   select(length == 1) | .[0].id' "$dir/compiler-artifacts.json")
gh api "repos/$wrepo/actions/artifacts/$artifact" > "$dir/compiler-artifact.json"
digest=$(jq -er --arg sha "$wsha" --arg run "$wrun" --arg name "experimental-cir-$wsha" \
  'select(.expired == false and .name == $name and .workflow_run.head_sha == $sha
          and (.workflow_run.id|tostring) == $run) |
   .digest | select(test("^sha256:[0-9a-f]{64}$")) | sub("^sha256:";"")' "$dir/compiler-artifact.json")
gh api "repos/$wrepo/actions/artifacts/$artifact/zip" > "$dir/compiler.zip"
printf '%s  %s\n' "$digest" "$dir/compiler.zip" | sha256sum -c -
unzip -q "$dir/compiler.zip" -d "$dir/compiler"
one() {
  local -a matches
  mapfile -t matches < <(find "$1" -type f -name "$2")
  if (( ${#matches[@]} != 1 )); then
    echo "Expected exactly one $2 in $1" >&2; exit 2
  fi
  printf '%s\n' "${matches[0]}"
}
kernel=$(one "$dir/h3" kernel32.wasm)
audit=$(one "$dir/h3" build-evidence.txt)
compiler_js=$(one "$dir/h3" snapshot-compiler.mjs)
compiler=$(one "$dir/compiler" cir-compiler.wasm)
manifest=$(one "$dir/compiler" cir-compiler-manifest.json)
kernel_sha=$(awk '$1 == "kernel32_sha256" { print $2; n++ } END { if (n != 1) exit 1 }' "$audit")
[[ $kernel_sha =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$kernel_sha" "$kernel" | sha256sum -c -
grep -Fx 'unkernel_commit 81da182fb05da2259df2f1fc886f75b24cbddd40' "$audit"
grep -Fx 'kw_x64_run_provenance abi10_cpu_backend.o' "$audit"
grep -Fx 'formal_stub_members 0' "$audit"
jq -e --arg rev "$wsha" --argjson bytes "$(stat -c %s "$compiler")" \
  '.wafex_commit == $rev and .default_off_flags == 0 and .cir_compiler_wasm_bytes == $bytes
   and (.trial_exports | index("WafexPreRAColdControl") != null)
   and (.trial_exports | index("WafexPreRAColdStats") != null)' "$manifest" >/dev/null
compiler_sha=$(jq -er '.cir_compiler_wasm_sha256 | select(test("^[0-9a-f]{64}$"))' "$manifest")
printf '%s  %s\n' "$compiler_sha" "$compiler" | sha256sum -c -
cp "$kernel" "$dir/kernel32.wasm"
cp "$audit" "$dir/build-evidence.txt"
cp "$compiler" "$dir/runtime/compiler.wasm"
cp "$compiler_js" "$dir/runtime/snapshot-compiler.mjs"
printf '%s  %s\n' 177f2b051f3a4b675d44e76a83cd974ef3e1f447dd03febf2099eb00684980b8 \
  "$dir/runtime/snapshot-compiler.mjs" | sha256sum -c -
# The H3 archive does not include these two helpers. Fetch and verify the
# exact source blobs used by its pinned runtime.
gh api "repos/$wrepo/contents/runtime/snapshot-block.mjs?ref=5618572f9969eb0b16d4d88813d3348a7d99779a" \
  --jq .content | base64 -d > "$dir/runtime/snapshot-block.mjs"
printf '%s  %s\n' 1fce181f88a965c4fc78f8a1d661b565623aa84427d026348eb38ffc1c4aa820 \
  "$dir/runtime/snapshot-block.mjs" | sha256sum -c -
gh api "repos/$h3repo/contents/backends/wafex/wasm/slot_host.mjs?ref=$h3sha" \
  --jq .content | base64 -d > "$dir/runtime/slot_host.mjs"
printf '%s  %s\n' 48f177b3569fd975061ce66cfc6ad81d7b4c99ec32f6bbcd37d7b55d91b6395b \
  "$dir/runtime/slot_host.mjs" | sha256sum -c -
cp "$manifest" "$dir/cir-compiler-manifest.json"
echo "H3_REUSE kernel=$kernel_sha compiler=$compiler_sha"
# snapshot-block imports the static Wasm helper builder from the same revision.
helpers="$dir/runtime/fastmem-helpers-wasm.mjs"
gh api "repos/$wrepo/contents/runtime/fastmem-helpers-wasm.mjs?ref=5618572f9969eb0b16d4d88813d3348a7d99779a" \
  --jq .content | base64 -d > "$helpers"
[[ $(git hash-object "$helpers") == 5c78b2da0fba9197022d2a31b1a3564b7aa1f25a ]]

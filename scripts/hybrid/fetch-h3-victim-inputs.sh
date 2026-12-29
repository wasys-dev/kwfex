#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Sourced by prepare-inputs.sh. Replace every literal pin with the values from
# the two successful, trusted wasys-dev/wafex CI artifacts before running.
SNAPSHOT_REV='1873d46f76d333555b1b510853d09127066bf8e1'
SNAPSHOT_HEAD='1873d46f76d333555b1b510853d09127066bf8e1'
SNAPSHOT_RUN='52567465958'
SNAPSHOT_ARTIFACT='18164208663'
SNAPSHOT_SHA256='b53aac105700db1b146f5214d45c3d949759c4e91bcdeba9599f611e9067ffbb'
CIR_REV='1873d46f76d333555b1b510853d09127066bf8e1'
CIR_HEAD='1873d46f76d333555b1b510853d09127066bf8e1'
CIR_RUN='52567465958'
CIR_ARTIFACT='18165361932'
CIR_SHA256='f9b95857ec617bd27c382c4317f86e802a0b361d0ad13eb2e9d6d3a808936422'
CIR_WASM_SHA256='aa2209d35e65d49d6ba0a1a5f961084a98da0a74d63eb507b73abc63c70a7676'

for pin in "$SNAPSHOT_REV" "$SNAPSHOT_HEAD" "$CIR_REV" "$CIR_HEAD"; do
  [[ $pin =~ ^[0-9a-f]{40}$ ]] || { echo "fill all Wafex commit pins" >&2; exit 2; }
done
for pin in "$SNAPSHOT_RUN" "$SNAPSHOT_ARTIFACT" "$CIR_RUN" "$CIR_ARTIFACT"; do
  [[ $pin =~ ^[1-9][0-9]*$ ]] || { echo "fill all Wafex run/artifact IDs" >&2; exit 2; }
done
for pin in "$SNAPSHOT_SHA256" "$CIR_SHA256" "$CIR_WASM_SHA256"; do
  [[ $pin =~ ^[0-9a-f]{64}$ ]] || { echo "fill all Wafex digest pins" >&2; exit 2; }
done
# The dispatcher, sidecar header and compiler must have one source revision.
[[ $SNAPSHOT_REV == "$CIR_REV" ]] || { echo "Wafex ABI revisions differ" >&2; exit 2; }
: "${GH_TOKEN:?GitHub token required}"
mkdir -p "$TOOLCHAIN"
repo=wasys-dev/wafex
fetch_pinned() {
  local kind=$1 rev=$2 head=$3 run=$4 artifact=$5 digest=$6
  local dir="$TOOLCHAIN/$kind-evidence"
  mkdir -p "$dir"
  gh api "repos/$repo/actions/runs/$run" >"$dir/run.json"
  jq -e --arg head "$head" --arg run "$run" --arg repo "$repo" '
    .head_sha == $head and (.id|tostring) == $run and
    .path == ".github/workflows/ci.yml" and .status == "completed" and
    .conclusion == "success" and .repository.full_name == $repo and
    .head_repository.full_name == $repo' "$dir/run.json" >/dev/null
  gh api "repos/$repo/git/commits/$rev" >"$dir/build-commit.json"
  jq -e --arg rev "$rev" --arg head "$head" '
    .sha == $rev and ($rev == $head or any(.parents[]; .sha == $head))' \
    "$dir/build-commit.json" >/dev/null
  gh api "repos/$repo/actions/artifacts/$artifact" >"$dir/artifact.json"
  jq -e --arg run "$run" --arg head "$head" --arg name "$kind-$rev" \
    --arg digest "sha256:$digest" --arg id "$artifact" '
    (.id|tostring) == $id and .expired == false and .name == $name and
    .digest == $digest and (.workflow_run.id|tostring) == $run and
    .workflow_run.head_sha == $head' "$dir/artifact.json" >/dev/null
  gh api "repos/$repo/actions/artifacts/$artifact/zip" >"$dir/archive.zip"
  printf '%s  %s\n' "$digest" "$dir/archive.zip" | sha256sum -c -
}
fetch_pinned snapshot "$SNAPSHOT_REV" "$SNAPSHOT_HEAD" "$SNAPSHOT_RUN" \
  "$SNAPSHOT_ARTIFACT" "$SNAPSHOT_SHA256"
fetch_pinned experimental-cir "$CIR_REV" "$CIR_HEAD" "$CIR_RUN" \
  "$CIR_ARTIFACT" "$CIR_SHA256"
unset GH_TOKEN
rev=$SNAPSHOT_REV
mkdir "$WAFEX_CPU" "$TOOLCHAIN/victim-cir"
unzip -q "$TOOLCHAIN/snapshot-evidence/archive.zip" -d "$WAFEX_CPU"
(cd "$WAFEX_CPU" && sha256sum --quiet -c SHA256SUMS)
[[ $(head -1 "$WAFEX_CPU/revisions.txt") == "$rev" ]]
echo "$rev" >"$WAFEX_CPU/WAFEX_INT_COMMIT"
unzip -q "$TOOLCHAIN/experimental-cir-evidence/archive.zip" -d "$TOOLCHAIN/victim-cir"
trial="$TOOLCHAIN/victim-cir"
[[ $(cat "$trial/cir-linux/revision.txt") == "$CIR_REV" ]]
jq -e --arg rev "$CIR_REV" --arg sha "$CIR_WASM_SHA256" '
  .wafex_commit == $rev and .default_off_flags == 0 and
  .cir_compiler_wasm_sha256 == $sha and
  (.trial_exports | index("WafexPreRAColdControl") != null) and
  (.trial_exports | index("WafexPreRAColdStats") != null)' \
  "$trial/cir-compiler-manifest.json" >/dev/null
printf '%s  %s\n' "$CIR_WASM_SHA256" "$trial/cir-compiler.wasm" | sha256sum -c -
# This header is copied by the same producer that compiled dispatch.o.
grep -q 'WafexCirSidecarSetVictimPolicyEnabled' "$trial/cir-linux/Dispatcher/WafexCirSidecar.h"
grep -q 'victim_policy_enabled' "$trial/cir-linux/Dispatcher/WafexCirSidecar.h"
cp -R "$trial/cir-linux" "$WAFEX_CPU/"
cp "$trial/cir-compiler.wasm" "$WAFEX_CPU/compiler.wasm"
cp "$WAFEX_CPU/cir-linux/snapshot-compiler.mjs" "$WAFEX_CPU/snapshot-compiler.mjs"
cp "$WAFEX_CPU/cir-linux/"{dispatch,codecache_adapter}.o "$WAFEX_CPU/"
echo "H3_VICTIM_PAIR revision=$rev snapshot_run=$SNAPSHOT_RUN cir_run=$CIR_RUN compiler=$CIR_WASM_SHA256"

#!/usr/bin/env bash
# Runs in GitHub Actions only. Downloads/verifies #91 and inspects its ext4 disk.
set -euo pipefail
trap 'status=$?; printf "CI_AUDIT_FAILURE line=%s status=%s command=%s\\n" "$LINENO" "$status" "$BASH_COMMAND" >&2; exit "$status"' ERR

repo_root="${GITHUB_WORKSPACE:?}"
work="${RUNNER_TEMP:?}/c1-proton-bundle-audit"
out="${repo_root}/out/proton-source/bundle-audit"
pins="${repo_root}/thunk/wine/proton-source/proton-source-pins.json"
mkdir -p "$work" "$out" "$out/prebuilt"

upstream="${repo_root}/vendor/unkernel"
bundle_source="${repo_root}/vendor/c3-bundle-source"
upstream_pin="$(jq -r '.unkernel.commit' "$pins")"
bundle_source_pin="$(jq -r '.bundleSource.commit' "$pins")"
test "$(git -C "$upstream" rev-parse HEAD)" = "$upstream_pin"
test "$(git -C "$bundle_source" rev-parse HEAD)" = "$bundle_source_pin"
pin_file="$upstream/test/wine/pins.sh"
opt_script="$upstream/test/wine/opt-disk.sh"
disk_script="$upstream/test/wine/disk.mjs"
setup_script="$upstream/test/wine/setup.sh"
expected_pin="$(jq -r '.geProton.x86_64TarballSha256 + " " + .geProton.x86_64Tarball' "$pins")"
actual_pin="$(awk '$1 == "proton-x86_64" { print $2 " " $3 }' "$pin_file")"
test "$actual_pin" = "$expected_pin"
grep -F 'fetch_verified "$url" "$f" "$sum"' "$opt_script" >/dev/null
grep -F 'mkfs.ext4' "$opt_script" >/dev/null
grep -F 'disk.mjs --prefixes wow64' "$bundle_source/.github/workflows/abi10-vk-bundle.yml" >/dev/null
grep -F 'path: optDisk, readOnly: true' "$upstream/test/wine/vm.mjs" >/dev/null
cp "$pin_file" "$opt_script" "$disk_script" "$setup_script" "$out/"
git -C "$upstream" rev-parse HEAD > "$out/unkernel-source-pin.txt"
sha256sum "$pin_file" "$opt_script" "$disk_script" "$setup_script" > "$out/unkernel-script-sha256.txt"
cp "$upstream/test/wine/vm.mjs" "$out/"
git -C "$bundle_source" show -s --format=fuller HEAD > "$out/bundle-source-pin.txt"

artifact_id="$(jq -r '.bundleArtifact.artifactId' "$pins")"
artifact_name="$(jq -r '.bundleArtifact.artifactName' "$pins")"
artifact_digest="sha256:$(jq -r '.bundleArtifact.sha256' "$pins")"
artifact_run="$(jq -r '.bundleArtifact.runId' "$pins")"
artifact_size="$(jq -r '.bundleArtifact.sizeBytes' "$pins")"

gh api "repos/wasys-dev/kwfex/actions/artifacts/${artifact_id}" > "$work/artifact.json"
jq -e --argjson id "$artifact_id" --arg name "$artifact_name" \
  --arg digest "$artifact_digest" --argjson size "$artifact_size" \
  --argjson run "$artifact_run" \
  '.id == $id and .name == $name and .digest == $digest and .size_in_bytes == $size and .expired == false and .workflow_run.id == $run' \
  "$work/artifact.json" >/dev/null

zip="$work/abi10-vk-bundle.zip"
curl --fail --location --retry 3 --retry-delay 2 \
  -H "Authorization: Bearer ${GH_TOKEN:?}" \
  -H 'Accept: application/vnd.github+json' \
  "https://api.github.com/repos/wasys-dev/kwfex/actions/artifacts/${artifact_id}/zip" \
  -o "$zip"
printf '%s  %s\n' "${artifact_digest#sha256:}" "$zip" | sha256sum --check --status
printf 'BUNDLE_ARTIFACT_DIGEST=PASS id=%s digest=%s bytes=%s\n' "$artifact_id" "$artifact_digest" "$(stat -c %s "$zip")" | tee "$out/artifact-digest.txt"

bundle="$work/unpacked"
mkdir -p "$bundle"
unzip -q "$zip" -d "$bundle"
rm -f "$zip"
disk="$(find "$bundle" -type f -name wine-opt.ext4 -print -quit)"
test -n "$disk" && test -s "$disk"
manifest="$(find "$bundle" -type f -name abi10-bundle-manifest.json -print -quit)"
test -n "$manifest" && test -s "$manifest"
printf 'BUNDLE_MANIFEST_PATH=%s\n' "${manifest#"$bundle"/}" > "$out/manifest-location.txt"
jq -r '.components[] | [.path, (.sizeBytes|tostring), .sha256] | @tsv' "$manifest" \
  > "$out/bundle-components.tsv"
manifest_wine_opt="$(jq -r '.components[] | select(.path == "components/wine-opt.ext4") | .sha256' "$manifest")"
actual_wine_opt="$(sha256sum "$disk" | awk '{print $1}')"
test -n "$manifest_wine_opt" && test "$manifest_wine_opt" = "$actual_wine_opt"
printf 'WINE_OPT_COMPONENT_SHA256=PASS manifest=%s actual=%s\n' \
  "$manifest_wine_opt" "$actual_wine_opt" | tee "$out/wine-opt-component-sha256.txt"

{
  file "$disk"
  stat -c 'file_bytes=%s allocated_blocks=%b block_size=%B' "$disk"
  for component in "$bundle"/components/debian.erofs "$bundle"/components/wine-data.img; do
    if [ -f "$component" ]; then
      file "$component"
      stat -c '%n file_bytes=%s allocated_blocks=%b block_size=%B' "$component"
    fi
  done
} > "$out/bundle-image-file-metadata.txt"
debugfs -R 'ls -l -p /' "$disk" > "$out/wine-opt-root-listing.txt" 2>&1
grep -F 'proton-x86_64' "$out/wine-opt-root-listing.txt" >/dev/null

staged="$work/proton-x86_64"
mkdir -p "$staged"
debugfs -R "rdump /proton-x86_64 $staged" "$disk" > "$out/wine-opt-rdump.log" 2>&1
find "$staged" -type f -printf '%P\t%M\t%s\n' | LC_ALL=C sort > "$out/proton-x86_64-file-inventory.tsv"
find "$staged" -type d -printf '%P/\t%M\n' | LC_ALL=C sort > "$out/proton-x86_64-directory-inventory.txt"
file_count="$(find "$staged" -type f | wc -l | tr -d ' ')"
dir_count="$(find "$staged" -type d | wc -l | tr -d ' ')"
allocated_bytes="$(du -sb "$staged" | awk '{print $1}')"
printf 'STAGED_PROTON_X86_64_INVENTORY=PASS files=%s dirs=%s bytes=%s\n' \
  "$file_count" "$dir_count" "$allocated_bytes" | tee "$out/staged-tree-summary.txt"

so_count=0
while IFS= read -r -d '' so; do
  so_count=$((so_count + 1))
  rel="${so#"$staged"/}"
  safe="$(printf '%s' "$rel" | tr '/ ' '__')"
  meta="$out/win32u-${safe}.txt"
  {
    printf 'path=%s\n' "$rel"
    sha256sum "$so"
    file "$so"
    readelf -h "$so"
    readelf -d "$so"
    readelf -n "$so"
    readelf -V "$so"
    readelf -p .comment "$so" 2>&1 || true
    nm -D --defined-only "$so" | LC_ALL=C sort
    strings -a "$so" | grep -Ei 'wine|proton|GE-Proton|build' | sed -n '1,100p' || true
  } > "$meta"
  case "$rel" in
    *x86_64-unix/win32u.so)
      mkdir -p "$out/prebuilt/x86_64-unix"
      cp "$so" "$out/prebuilt/x86_64-unix/win32u.so"
      ;;
    *i386-unix/win32u.so)
      mkdir -p "$out/prebuilt/i386-unix"
      cp "$so" "$out/prebuilt/i386-unix/win32u.so"
      ;;
  esac
done < <(find "$staged" -type f -name win32u.so -print0 | LC_ALL=C sort -z)
test "$so_count" -ge 2
test -s "$out/prebuilt/x86_64-unix/win32u.so"
test -s "$out/prebuilt/i386-unix/win32u.so"
printf 'PREBUILT_WIN32U_INVENTORY=PASS total=%s x86_64=present i386=present\n' "$so_count" | tee "$out/win32u-summary.txt"
sha256sum "$out/prebuilt/x86_64-unix/win32u.so" "$out/prebuilt/i386-unix/win32u.so" \
  > "$out/prebuilt/SHA256SUMS"

while IFS= read -r -d '' lib; do
  rel="${lib#"$staged"/}"
  printf '%s\t%s\t' "$rel" "$(stat -c %s "$lib")"
  sha256sum "$lib" | awk '{print $1}'
done < <(find "$staged" -type f \( -path '*/lib/wine/x86_64-unix/*.so' -o -path '*/lib/wine/i386-unix/*.so' \) -print0 | LC_ALL=C sort -z) \
  > "$out/core-unix-libraries.tsv"

cat > "$out/package-and-runtime-boundaries.txt" <<EOF
#91 distinction check
artifact=${artifact_id} run=${artifact_run}
unkernel=${upstream_pin}
pins.sh proton-x86_64 entry=${actual_pin}
wine-opt.ext4 is the packaged opt-disk tree made by test/wine/opt-disk.sh from the pinned WINE_PINS archives.
The extracted proton-x86_64 directory is package inventory only; this audit did not mount it into a guest or run it.
The exact #91 bundle workflow invokes test/wine/disk.mjs --prefixes wow64. vm.mjs attaches wine-opt.ext4 read-only; setup.sh mounts its kwwine volume at /opt/wine in that guest.
setup.sh wow64 installs the wow64 dependency selection into the guest data image; it does not select Proton's x86_64 flavour or its amd64+i386 dependency selection.
disk.mjs then runs kw-wine-env wow64; wine wineboot; wineserver -w, so the demonstrated actual Wine execution is the separate Kron4ek wow64 wineboot, not GE proton-x86_64 and not an unchanged application PE.
wine-data.img (guest writable data/prefix image) and debian.erofs (guest root image) are distinct bundle components. The prepared prefix is wow64 only.
Although the opt disk is mounted read-only during that prefix-setup guest, this is not a Proton x86_64 launch. No live x86_64 Proton execution is evidenced by the bundle job.
EOF

find "$out" -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$out/SHA256SUMS"

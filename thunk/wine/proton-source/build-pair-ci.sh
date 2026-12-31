#!/usr/bin/env bash
# Runs in GitHub Actions only. Uses GE's pinned build procedure and target SDK.
set -euo pipefail

ge="${GE_ROOT:?}"
z2_patch="${Z2_PATCH:?}"
out="${GITHUB_WORKSPACE:?}/out/proton-source/source-build"
pins="${GITHUB_WORKSPACE:?}/thunk/wine/proton-source/proton-source-pins.json"
mkdir -p "$out" "$out/pair" "$out/source-overlay/generated"
cp "$pins" "$out/proton-source-pins.json"

ge_ref="$(jq -r '.geProton.sourceCommit' "$pins")"
wine_ref="$(jq -r '.geProton.wineSubmodule.commit' "$pins")"
staging_ref="$(jq -r '.geProton.wineStagingSubmodule.commit' "$pins")"
test "$(git -C "$ge" rev-parse HEAD)" = "$ge_ref"
test "$(git -C "$ge/wine" rev-parse HEAD)" = "$wine_ref"
test "$(git -C "$ge/wine-staging" rev-parse HEAD)" = "$staging_ref"
git -C "$ge" submodule status --recursive > "$out/submodules.txt"
git -C "$ge" show -s --format=fuller HEAD > "$out/ge-source-commit.txt"
git -C "$ge/wine" show -s --format=fuller HEAD > "$out/wine-source-commit.txt"
git -C "$ge/wine-staging" show -s --format=fuller HEAD > "$out/wine-staging-commit.txt"
source_epoch="$(git -C "$ge" show -s --format=%ct HEAD)"
printf '%s\n' "$source_epoch" > "$out/ge-source-date-epoch.txt"
export SOURCE_DATE_EPOCH="$source_epoch"

# The tagged GE release workflow runs this script with `|| true`; preserve and
# report that behavior while refusing to proceed if its win32u source patches
# did not actually land.
set +e
(cd "$ge" && bash ./patches/protonprep-valve-staging.sh) > "$out/ge-protonprep.log" 2>&1
prep_rc=$?
set -e
printf 'ge_protonprep_exit=%s\n' "$prep_rc" > "$out/ge-prep-status.txt"
git -C "$ge/wine" diff --binary > "$out/source-overlay/ge-proton-applied.patch"
git -C "$ge/wine" diff --stat > "$out/ge-wine-diff-stat.txt"
git -C "$ge/wine" diff --name-only > "$out/ge-wine-diff-paths.txt"
grep -q '^dlls/win32u/' "$out/ge-wine-diff-paths.txt"

# Preserve the pristine-after-GE-prep source tree for H3 before the Z2 overlay.
mkdir -p "$out/source-overlay/wine"
rsync -a --delete --exclude=.git "$ge/wine/" "$out/source-overlay/wine/"
mkdir -p "$out/source-overlay/ge-patch-inputs"
cp "$ge/patches/protonprep-valve-staging.sh" "$out/source-overlay/ge-patch-inputs/"
cp -a "$ge/patches" "$out/source-overlay/ge-patch-inputs/"
mkdir -p "$out/source-overlay/ge-patch-inputs/wine-staging"
cp -a "$ge/wine-staging/patches" "$out/source-overlay/ge-patch-inputs/wine-staging/"
cp "$ge/.gitmodules" "$ge/Makefile.in" "$ge/configure.sh" \
  "$ge/.github/workflows/_job_build.yml" "$out/source-overlay/"
cp "$ge/LICENSE" "$ge/LICENSE.proton" "$ge/dist.LICENSE" "$out/source-overlay/" 2>/dev/null || true
find "$ge/wine" -maxdepth 2 -type f \( -name 'COPYING*' -o -name 'LICENSE*' \) -exec cp -t "$out/source-overlay/" {} +
find "$ge/wine-staging" -maxdepth 2 -type f \( -name 'COPYING*' -o -name 'LICENSE*' \) -exec cp -t "$out/source-overlay/" {} +

mkdir -p "$ge/build"
sdk_image="$(jq -r '.geProton.sdkImage' "$pins")"
docker pull "$sdk_image" > "$out/sdk-pull.log" 2>&1
docker image inspect --format '{{json .RepoDigests}}' "$sdk_image" > "$out/sdk-image-digest.json"
docker run --rm "$sdk_image" /bin/bash -lc 'cc --version; gcc --version; clang --version 2>/dev/null || true; x86_64-w64-mingw32-gcc --version 2>/dev/null || true' \
  > "$out/sdk-toolchain.txt" 2>&1
docker run --rm "$sdk_image" /bin/bash -lc 'cc --version' > "$out/sdk-cc-version.txt" 2>&1
if grep -qi clang "$out/sdk-cc-version.txt"; then
  mingw_type=clang
else
  mingw_type=gcc
fi
printf 'MINGW_TYPE=%s\n' "$mingw_type" > "$out/sdk-compiler-choice.txt"
(
  cd "$ge/build"
  ../configure.sh --build-name=c1-ge-proton-11-20 --container-engine=docker
) > "$out/configure-outer.log" 2>&1
(
  cd "$ge/build"
  make -j2 module=win32u module64
) > "$out/build-stock.log" 2>&1

stock_so="$(find "$ge/build" -type f -path '*/obj-wine-x86_64/dlls/win32u/*' -name win32u.so -print -quit)"
test -n "$stock_so" && test -s "$stock_so"
cp "$stock_so" "$out/pair/win32u-stock-x86_64.so"

# Apply the separately pinned Z2 hook to the exact prepared GE Wine source.
patch -d "$ge/wine" --dry-run -Np1 < "$z2_patch" > "$out/z2-patch-check.log" 2>&1
patch -d "$ge/wine" -Np1 < "$z2_patch" > "$out/z2-patch-apply.log" 2>&1
git -C "$ge/wine" diff --binary > "$out/source-overlay/ge-proton-plus-z2.patch"
git -C "$ge/wine" diff --stat > "$out/ge-wine-plus-z2-diff-stat.txt"
(
  cd "$ge/build"
  make -j2 module=win32u module64
) > "$out/build-modified.log" 2>&1
modified_so="$(find "$ge/build" -type f -path '*/obj-wine-x86_64/dlls/win32u/*' -name win32u.so -print -quit)"
test -n "$modified_so" && test -s "$modified_so"
cp "$modified_so" "$out/pair/win32u-z2-modified-x86_64.so"
cp "$z2_patch" "$out/source-overlay/z2-win32u-dib-blend-hook.patch"

capture_elf() {
  label="$1"
  so="$2"
  report="$out/elf-${label}.txt"
  {
    printf 'path=%s\n' "$so"
    sha256sum "$so"
    file "$so"
    readelf -h "$so"
    readelf -d "$so"
  readelf -n "$so"
  readelf -V "$so"
  readelf -p .comment "$so" 2>&1 || true
  strings -a "$so" | grep -Ei 'wine|proton|GE-Proton|build' | sed -n '1,100p' || true
  nm -D --defined-only "$so" | LC_ALL=C sort
  } > "$report"
  readelf -h "$so" | awk -F: '/Class:|Type:|Machine:/ {gsub(/^[ \t]+/, "", $2); print $1 " " $2}' | LC_ALL=C sort > "$out/elf-core-${label}.txt"
  nm -D --defined-only "$so" | awk '{print $3}' | LC_ALL=C sort -u > "$out/exports-${label}.txt"
  readelf -d "$so" | sed -n 's/.*(SONAME).*\[\(.*\)\].*/SONAME \1/p; s/.*(NEEDED).*\[\(.*\)\].*/NEEDED \1/p' | LC_ALL=C sort > "$out/dynamic-${label}.txt"
}

prebuilt="${PREBUILT_WIN32U:?}"
capture_elf prebuilt "$prebuilt"
capture_elf stock "$out/pair/win32u-stock-x86_64.so"
capture_elf modified "$out/pair/win32u-z2-modified-x86_64.so"

abi_status=PASS
if ! cmp -s "$out/elf-core-prebuilt.txt" "$out/elf-core-stock.txt" || \
   ! cmp -s "$out/exports-prebuilt.txt" "$out/exports-stock.txt" || \
   ! cmp -s "$out/dynamic-prebuilt.txt" "$out/dynamic-stock.txt"; then
  abi_status=DIFFERENT
  diff -u "$out/elf-core-prebuilt.txt" "$out/elf-core-stock.txt" > "$out/prebuilt-stock-elf-core-diff.txt" || true
  diff -u "$out/exports-prebuilt.txt" "$out/exports-stock.txt" > "$out/prebuilt-stock-export-diff.txt" || true
  diff -u "$out/dynamic-prebuilt.txt" "$out/dynamic-stock.txt" > "$out/prebuilt-stock-dynamic-diff.txt" || true
fi
prebuilt_sha="$(sha256sum "$prebuilt" | awk '{print $1}')"
stock_sha="$(sha256sum "$out/pair/win32u-stock-x86_64.so" | awk '{print $1}')"
modified_sha="$(sha256sum "$out/pair/win32u-z2-modified-x86_64.so" | awk '{print $1}')"
printf 'PREBUILT_STOCK_ABI=%s exact_binary_sha_match=%s\n' "$abi_status" "$([[ "$prebuilt_sha" == "$stock_sha" ]] && echo yes || echo no)" | tee "$out/abi-verdict.txt"
printf 'MATCHED_SOURCE_WIN32U_PAIR=PASS source=%s stock_sha256=%s modified_sha256=%s\n' \
  "$wine_ref" "$stock_sha" "$modified_sha" | tee "$out/pair-verdict.txt"

find "$ge/build" -type f \( -name config.h -o -name config.status -o -name server_protocol.h \
  -o -name request_handlers.h -o -name request_trace.h -o -name win32syscalls.h \
  -o -name ntsyscalls.h -o -name vulkan.h \) -print | LC_ALL=C sort > "$out/generated-header-paths.txt"
while IFS= read -r file; do
  rel="${file#"$ge/build"/}"
  mkdir -p "$out/source-overlay/generated/$(dirname "$rel")"
  cp "$file" "$out/source-overlay/generated/$rel"
done < "$out/generated-header-paths.txt"
find "$out/source-overlay/generated" -type f -printf '%P\t%s\n' | LC_ALL=C sort > "$out/generated-headers.tsv"
find "$out/source-overlay/generated" -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$out/source-overlay/generated/SHA256SUMS"

for f in "$ge/Makefile.in" "$ge/configure.sh" "$ge/.github/workflows/_job_build.yml"; do
  test -s "$f"
done
grep -E '^(i386_CFLAGS|x86_64_CFLAGS|CFLAGS|WINE_AUTOCONF_ARGS|WINE_x86_64_AUTOCONF_ARGS|WINE_CFLAGS)' \
  "$ge/Makefile.in" > "$out/tagged-build-settings.txt"
grep -E 'STEAMRT_IMAGE \?=' "$ge/Makefile.in" >> "$out/tagged-build-settings.txt"
grep -F 'configure.sh --build-name' "$ge/Makefile" > "$out/outer-configure-invocation.txt" 2>/dev/null || true
manifest="$out/proton-source-manifest.json"
jq -n \
  --arg ge "$ge_ref" --arg wine "$wine_ref" --arg staging "$staging_ref" \
  --arg tag_object "$(jq -r '.geProton.tagObject' "$pins")" \
  --arg ge_tar_sha "$(jq -r '.geProton.x86_64TarballSha256' "$pins")" \
  --arg bundle_digest "$(jq -r '.bundleArtifact.sha256' "$pins")" \
  --arg z2 "$(jq -r '.modifiedPairPatch.commit' "$pins")" \
  --arg prep_status "$prep_rc" --arg abi "$abi_status" \
  --arg prebuilt_sha "$prebuilt_sha" --arg stock_sha "$stock_sha" --arg modified_sha "$modified_sha" \
  --arg sdk "$(jq -r '.geProton.sdkImage' "$pins")" \
  --arg mingw_type "$mingw_type" --arg source_epoch "$source_epoch" \
  --arg prep_script_sha "$(sha256sum "$ge/patches/protonprep-valve-staging.sh" | awk '{print $1}')" \
  --arg ge_patch_sha "$(sha256sum "$out/source-overlay/ge-proton-applied.patch" | awk '{print $1}')" \
  --arg z2_patch_sha "$(sha256sum "$z2_patch" | awk '{print $1}')" \
  --arg header_manifest_sha "$(sha256sum "$out/generated-headers.tsv" | awk '{print $1}')" \
  --argjson c_flags "$(jq -c '.build.cFlags' "$pins")" \
  --argjson configure_args "$(jq -c '.build.configureArguments' "$pins")" \
  --arg sdk_image_digest "$(cat "$out/sdk-image-digest.json")" \
  --arg cc_version_sha "$(sha256sum "$out/sdk-cc-version.txt" | awk '{print $1}')" \
  '{schemaVersion:1,bundleArtifact:{runId:52817083327,artifactId:18270370386,sha256:$bundle_digest},geProton:{tag:"GE-Proton11-20",tagObject:$tag_object,releaseTarballSha256:$ge_tar_sha,sourceCommit:$ge,wineCommit:$wine,wineStagingCommit:$staging,prepScript:"patches/protonprep-valve-staging.sh",prepScriptSha256:$prep_script_sha,prepExitCode:($prep_status|tonumber),geAppliedPatchSha256:$ge_patch_sha,sdkImage:$sdk,sdkImageRepoDigests:$sdk_image_digest,sourceDateEpoch:($source_epoch|tonumber)},z2Overlay:{commit:$z2,patchSha256:$z2_patch_sha},build:{target:"win32u.so x86_64-unix",command:"make -j2 module=win32u module64",outerConfigureArgs:$configure_args,mingwType:$mingw_type,ccVersionSha256:$cc_version_sha,cFlags:$c_flags,wineConfigureArgs:["--enable-werror","--with-wayland",("--with-mingw="+$mingw_type),"--with-ffmpeg","--disable-tests","--enable-archs=x86_64,i386","--enable-win64"]},generatedHeaders:{manifest:"generated-headers.tsv",manifestSha256:$header_manifest_sha},prebuiltComparison:{abi:$abi,prebuiltSha256:$prebuilt_sha,stockSha256:$stock_sha,exactBinaryShaMatch:($prebuilt_sha==$stock_sha)},matchedPair:{stockSha256:$stock_sha,z2ModifiedSha256:$modified_sha}}' \
  > "$manifest"

export SOURCE_DATE_EPOCH="$source_epoch"
tar --sort=name --mtime="@${source_epoch}" --owner=0 --group=0 --numeric-owner \
  --exclude=.git -I 'zstd -T0' -cf "$out/source-overlay/wine-ge-proton-source.tar.zst" \
  -C "$out/source-overlay" wine ge-patch-inputs

find "$out" -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$out/SHA256SUMS"

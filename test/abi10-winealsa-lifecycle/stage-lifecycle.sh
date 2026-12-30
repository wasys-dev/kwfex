#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

repo="$GITHUB_WORKSPACE"
runner="$RUNNER_TEMP/wine-markerfree"
workload="$repo/vendor/wine-workload/test/wine-linux"
frozen="$RUNNER_TEMP/frozen-wine-pe"
reset_source="$repo/vendor/markerfree/test/abi10-wine-audio-markerfree/reset_reuse_probe.c"
reset_exe="$RUNNER_TEMP/markerfree-build/reset_reuse_probe.exe"
frozen_pe=$(find "$frozen" -type f -name pe_scene_probe.exe -print -quit)
winealsa="$RUNNER_TEMP/winealsa-probe/winealsa.so"

test -n "$frozen_pe"
test -s "$reset_exe"
has_overlay=0
if [ -s "$winealsa" ]; then has_overlay=1; fi
mkdir -p "$runner" "$repo/results" "$RUNNER_TEMP/wine-stage"
cp "$repo/vendor/markerfree/test/abi10-wine-audio-markerfree/boot.mjs" \
    "$repo/test/abi10-winealsa-lifecycle/boot.mjs"
sha256sum "$reset_exe" | tee "$repo/results/reset-reuse-pe.sha256"
if [ "$has_overlay" -eq 1 ]; then
    sha256sum "$winealsa" | tee "$repo/results/winealsa-overlay.sha256"
fi

variants=control
if [ "$has_overlay" -eq 1 ]; then variants="$variants overlay"; fi
for variant in $variants; do
    context="$RUNNER_TEMP/wine-stage/$variant"
    root_tar="$RUNNER_TEMP/wine-stage/$variant-root.tar"
    fs="$RUNNER_TEMP/wine-stage/$variant-fs"
    image="$RUNNER_TEMP/wine-stage/$variant.ext4"
    mkdir -p "$context" "$fs"
    cp "$workload/Dockerfile" "$context/Dockerfile"
    sed -i 's/wine64 wine /wine64=10.0~repack-6 wine=10.0~repack-6 /' \
        "$context/Dockerfile"
    cp "$workload/guest.sh" "$context/guest-native.sh"
    if [ "$variant" = overlay ]; then
        sed 's/WINEDEBUG=err+all/WINEDEBUG=+alsa,err+all/' \
            "$context/guest-native.sh" > "$context/guest-native-debug.sh"
        mv "$context/guest-native-debug.sh" "$context/guest-native.sh"
    fi
    sed 's#/probe.exe --audio-stream --audio-timeout-ms 12000#/probe.exe --reset-close#' \
        "$context/guest-native.sh" > "$context/guest-native-reset.sh"
    cp "$repo/test/abi10-winealsa-lifecycle/guest-wrapper.sh" "$context/guest.sh"
    cp "$frozen_pe" "$context/pe_scene_probe.exe"
    cp "$reset_exe" "$context/reset_reuse_probe.exe"
    cat >> "$context/Dockerfile" <<'DOCKER'
COPY reset_reuse_probe.exe /reset_reuse_probe.exe
COPY guest-native.sh /guest-native.sh
COPY guest-native-reset.sh /guest-native-reset.sh
COPY guest.sh /guest.sh
RUN chmod 755 /guest.sh
DOCKER
    if [ "$variant" = overlay ]; then
        cp "$winealsa" "$context/winealsa-overlay.so"
        cat >> "$context/Dockerfile" <<'DOCKER'
COPY winealsa-overlay.so /tmp/winealsa-overlay.so
RUN target="$(find /usr/lib -type f -name winealsa.so -print -quit)" && \
    test -n "$target" && install -m 755 /tmp/winealsa-overlay.so "$target" && \
    rm /tmp/winealsa-overlay.so
DOCKER
    fi

    docker buildx build --platform linux/amd64 --provenance=false --progress=plain \
        --output "type=tar,dest=$root_tar" "$context"
    sudo tar --numeric-owner -C "$fs" -xf "$root_tar"
    cp "$fs/versions" "$repo/results/$variant-versions.txt"
    grep -E '^wine64[[:space:]]+10\.0~repack-6$' "$repo/results/$variant-versions.txt"
    grep -E '^libwine:amd64[[:space:]]+10\.0~repack-6$' "$repo/results/$variant-versions.txt"
    if [ "$variant" = overlay ]; then
        installed=$(find "$fs/usr/lib" -type f -name winealsa.so -print -quit)
        test -n "$installed"
        cmp "$winealsa" "$installed"
        sha256sum "$installed" | tee "$repo/results/$variant-winealsa-installed.sha256"
    fi
    cp "$fs/initbox" "$RUNNER_TEMP/wine-stage/initbox"

    ram="$RUNNER_TEMP/wine-stage/$variant-ram"
    mkdir -p "$ram"/{bin,dev,proc,sys,root}
    cp "$RUNNER_TEMP/wine-stage/initbox" "$ram/bin/busybox"
    install -m755 "$workload/init" "$ram/init"
    (
        cd "$ram"
        fakeroot sh -ec 'mknod dev/console c 5 1; find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --owner=0:0'
    ) > "$runner/init.cpio"
    truncate -s 3G "$image"
    sudo mkfs.ext4 -q -F -m 0 -d "$fs" "$image"
    if [ "$variant" = control ]; then
        cp --sparse=always "$image" "$runner/wine.img"
    else
        cp --sparse=always "$image" "$runner/wine-overlay.img"
    fi
    rm -f "$image"
    rm -f "$root_tar"
    sudo rm -rf "$fs"
    sudo rm -rf "$ram"
done

if [ "$has_overlay" -eq 1 ]; then
    sha256sum "$runner/init.cpio" "$runner/wine.img" "$runner/wine-overlay.img" \
        | tee "$repo/results/staged-images.sha256"
else
    sha256sum "$runner/init.cpio" "$runner/wine.img" \
        | tee "$repo/results/staged-images.sha256"
fi
sha256sum "$frozen_pe" | tee "$repo/results/frozen-pe.sha256"
test "$(sha256sum "$frozen_pe" | cut -d' ' -f1)" = \
    1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929
if [ "$has_overlay" -eq 1 ]; then
    echo 'ABI10_WINEALSA_LIFECYCLE_STAGE=PASS mode=baseline+overlay'
else
    echo 'ABI10_WINEALSA_LIFECYCLE_STAGE=PASS mode=blocker-pivot-baseline-only'
fi

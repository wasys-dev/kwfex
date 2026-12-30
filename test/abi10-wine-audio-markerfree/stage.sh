#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

repo="$GITHUB_WORKSPACE"
workload="$repo/vendor/wine-workload"
base="$RUNNER_TEMP/wine-markerfree"
frozen_dir="$RUNNER_TEMP/frozen-wine-pe"
frozen_pe=$(find "$frozen_dir" -type f -name pe_scene_probe.exe -print -quit)
reset_pe="$RUNNER_TEMP/markerfree-build/reset_reuse_probe.exe"
interposer="$RUNNER_TEMP/markerfree-build/libwinealsa_markerfree.so"
test -n "$frozen_pe"
test -s "$reset_pe"
test -s "$interposer"
mkdir -p "$base"/{context,fs,ram/bin,ram/dev,ram/proc,ram/sys,ram/root} results
cp "$workload/test/wine-linux/Dockerfile" "$base/context/Dockerfile"
cp "$workload/test/wine-linux/guest.sh" "$base/context/guest-native.sh"
sed 's#/probe.exe --audio-stream --audio-timeout-ms 12000#/probe.exe --reset-close#' \
    "$workload/test/wine-linux/guest.sh" >"$base/context/guest-native-reset.sh"
grep -F -- '/probe.exe --reset-close' "$base/context/guest-native-reset.sh"
cp "$repo/test/abi10-wine-audio-markerfree/guest-wrapper.sh" "$base/context/guest.sh"
cp "$frozen_pe" "$base/context/pe_scene_probe.exe"
cp "$reset_pe" "$base/context/reset_reuse_probe.exe"
cp "$interposer" "$base/context/libwinealsa_markerfree.so"
cat >>"$base/context/Dockerfile" <<'DOCKER'
COPY reset_reuse_probe.exe /reset_reuse_probe.exe
COPY libwinealsa_markerfree.so /usr/lib/libwinealsa_markerfree.so
COPY guest-native.sh /guest-native.sh
COPY guest-native-reset.sh /guest-native-reset.sh
COPY guest.sh /guest.sh
RUN chmod 755 /guest.sh
DOCKER

docker buildx build --platform linux/amd64 --provenance=false --progress=plain \
    --output "type=tar,dest=$base/root.tar" "$base/context"
sudo tar --numeric-owner -C "$base/fs" -xf "$base/root.tar"
cp "$base/fs/versions" results/versions.txt
cp "$base/fs/initbox" "$base/ram/bin/busybox"
install -m755 "$workload/test/wine-linux/init" "$base/ram/init"
(
    cd "$base/ram"
    fakeroot sh -ec 'mknod dev/console c 5 1; find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --owner=0:0'
) >"$base/init.cpio"
truncate -s 3G "$base/wine.img"
sudo mkfs.ext4 -q -F -m 0 -d "$base/fs" "$base/wine.img"
(cd "$base" && sha256sum init.cpio wine.img) | tee results/input.sha256
sha256sum "$frozen_pe" | tee results/frozen-pe.sha256
sha256sum "$reset_pe" | tee results/reset-reuse-pe.sha256
test "$(sha256sum "$frozen_pe" | cut -d' ' -f1)" = \
    1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929
echo 'ABI10_WINE_MARKERFREE_STAGE=PASS'

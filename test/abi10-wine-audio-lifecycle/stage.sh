#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

repo="$GITHUB_WORKSPACE"
workload="$repo/vendor/wine-infra"
base="$RUNNER_TEMP/wine-linux"
pe="$RUNNER_TEMP/lifecycle-build/pe_scene_probe.exe"
interposer="$RUNNER_TEMP/lifecycle-build/libwinealsa_lifecycle.so"
test -s "$pe"
test -s "$interposer"
mkdir -p "$base"/{context,fs,ram/bin,ram/dev,ram/proc,ram/sys,ram/root} results
cp "$workload/test/wine-linux/Dockerfile" "$base/context/Dockerfile"
cp "$workload/test/wine-linux/guest.sh" "$base/context/guest-native.sh"
cp "$repo/test/abi10-wine-audio-lifecycle/guest-wrapper.sh" "$base/context/guest.sh"
cp "$pe" "$base/context/pe_scene_probe.exe"
cp "$interposer" "$base/context/libwinealsa_lifecycle.so"
cat >>"$base/context/Dockerfile" <<'DOCKER'
COPY libwinealsa_lifecycle.so /usr/lib/libwinealsa_lifecycle.so
COPY guest-native.sh /guest-native.sh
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
sha256sum "$pe" | tee results/pe.sha256
echo "ABI10_WINE_LIFECYCLE_STAGE=PASS"

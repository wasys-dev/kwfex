#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

repo=$GITHUB_WORKSPACE
workload="$GITHUB_WORKSPACE/vendor/wine-workload"
base="$RUNNER_TEMP/wine-linux"
frozen_pe_dir="$RUNNER_TEMP/frozen-wine-pe"
mkdir -p "$base"/{context,fs,ram/bin,ram/dev,ram/proc,ram/sys,ram/root} results
cp "$workload/test/wine-linux/Dockerfile" "$base/context/Dockerfile"
cp "$workload/test/wine-linux/guest.sh" "$base/context/guest.sh"
cp "$repo/test/wine-audio-completion/guest-wrapper.sh" "$base/context/guest-wrapper.sh"
cp "$RUNNER_TEMP/wine-completion-build/winealsa_completion.so" "$base/context/libwinealsa_completion.so"
cp "$RUNNER_TEMP/wine-completion-build/alsa_explicit_drop_probe" "$base/context/alsa_explicit_drop_probe"

(
    cd "$workload"
    WINMM=1 bash test/wine-audio/build.sh
)

frozen_pe=$(find "$frozen_pe_dir" -type f -name pe_scene_probe.exe -print -quit)
test -n "$frozen_pe"
install -m644 "$frozen_pe" "$base/context/pe_scene_probe.exe"

cat >>"$base/context/Dockerfile" <<'DOCKER'
COPY libwinealsa_completion.so /usr/lib/libwinealsa_completion.so
COPY alsa_explicit_drop_probe /usr/local/bin/alsa_explicit_drop_probe
COPY guest-wrapper.sh /guest-wrapper.sh
RUN mv /guest.sh /guest-native.sh && mv /guest-wrapper.sh /guest.sh && chmod 755 /guest.sh /usr/local/bin/alsa_explicit_drop_probe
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

pe_sha=$(sha256sum "$base/context/pe_scene_probe.exe" | cut -d' ' -f1)
printf '%s  %s\n' "$pe_sha" "$base/context/pe_scene_probe.exe" >results/pe.sha256
echo "WINEALSA_COMPLETION_FROZEN_PE_ACTUAL sha256=$pe_sha"
test "$pe_sha" = 1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929
echo "WINEALSA_COMPLETION_FROZEN_PE_SHA=PASS sha256=$pe_sha"

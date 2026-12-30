#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
mkdir -p results
base="$RUNNER_TEMP/wine-linux"
mkdir -p "$base"/{context,fs,ram/bin,ram/dev,ram/proc,ram/sys,ram/root}
cp test/wine-linux/{Dockerfile,guest.sh} "$base/context/"
if [[ ${WINMM:-0} == 1 ]]; then
  bash test/wine-audio/build.sh
else
  x86_64-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror -s -Wl,--no-insert-timestamp \
  -o "$base/context/pe_scene_probe.exe" vendor/wasys/integration/upstream-wine-pe/pe_scene_probe.c \
  -lgdi32 -luser32 -lkernel32 -lopengl32
fi
file "$base/context/pe_scene_probe.exe" | grep -F 'PE32+'
sha256sum "$base/context/pe_scene_probe.exe" | cut -d' ' -f1 >results/pe.sha256
docker buildx build --platform linux/amd64 --provenance=false --progress=plain \
  --output "type=tar,dest=$base/root.tar" "$base/context"
sudo tar --numeric-owner -C "$base/fs" -xf "$base/root.tar"
cp "$base/fs/versions" results/versions.txt
cp "$base/fs/initbox" "$base/ram/bin/busybox"
install -m755 test/wine-linux/init "$base/ram/init"
(
  cd "$base/ram"
  fakeroot sh -ec 'mknod dev/console c 5 1; find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --owner=0:0'
) > "$base/init.cpio"
truncate -s 3G "$base/wine.img"
sudo mkfs.ext4 -q -F -m 0 -d "$base/fs" "$base/wine.img"
(cd "$base" && sha256sum init.cpio wine.img) | tee results/input.sha256

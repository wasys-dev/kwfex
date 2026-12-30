#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
mkdir -p results
base="$RUNNER_TEMP/wine-linux"
mkdir -p "$base"/{context,fs,ram/bin,ram/dev,ram/proc,ram/sys,ram/root}
cp test/wine-linux/{Dockerfile,guest.sh} "$base/context/"
x86_64-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra -Werror -s -Wl,--no-insert-timestamp \
  -o "$base/context/pe_scene_probe.exe" vendor/wasys/integration/upstream-wine-pe/pe_scene_probe.c \
  -lgdi32 -luser32 -lkernel32 -lopengl32
file "$base/context/pe_scene_probe.exe" | grep -F 'PE32+'
sha256sum "$base/context/pe_scene_probe.exe" | cut -d' ' -f1 >results/pe.sha256
if [[ ${BROWSER:-0} == 1 ]]; then
  cp -r vendor/unkernel/guest/base/rootfs/etc/X11/xorg.conf.d "$base/context/"
  gcc -O2 -DVTEST_BRIDGE_STREAM_ONLY vendor/unkernel/gl/bridge/vtest-bridge.c -o "$base/context/vtest-bridge"
  cp test/wine-browser/{arcade.exe,window.sh} "$base/context/"
  cat test/wine-browser/desktop.dockerfile >>"$base/context/Dockerfile"
fi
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

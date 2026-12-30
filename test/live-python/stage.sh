#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
mkdir -p results overlay/opt/kwprobe
probe=vendor/wasys/integration/upstream-distro
echo 'bbf4d9b518833e63ca35714440d1f21ff5ac9a184a52abb01c33cb37831c1593  preload/libkwfex_zlib_thunk_musl_probe.so' | sha256sum -c -
install -m755 preload/libkwfex_zlib_thunk_musl_probe.so overlay/opt/kwprobe/libkwfex_zlib_thunk_musl_probe.so
install -m755 test/live-python/init overlay/init
cp "$probe/python-zlib-probe/probe.py" test/live-python/measure.py overlay/opt/kwprobe/
docker pull --platform linux/amd64 alpine:3.21.3
docker image inspect alpine:3.21.3 --format '{{.Id}}' >results/base-id.txt
docker run --rm --platform linux/amd64 -v "$PWD/results:/out" -v "$PWD/overlay:/input:ro" alpine:3.21.3 sh -eu -c '
  apk add --no-cache python3 nodejs npm zlib
  apk info -v musl python3 zlib busybox > /out/packages.txt
  python3 -B /input/opt/kwprobe/measure.py >/out/native.txt
  tar -cf /out/alpine.tar --exclude=./proc --exclude=./sys --exclude=./dev --exclude=./.dockerenv --exclude=./out --exclude=./input -C / .
'
node "$probe/stage-x86_64-alpine.mjs" --base results/alpine.tar --overlay overlay \
  --require /usr/bin/python3 --require-libz --add-dev-console --alpine-release 3.21.3 \
  --out results/python.cpio --provenance results/profile.json >/dev/null
sha256sum results/python.cpio overlay/opt/kwprobe/* > results/pins.txt
cat results/pins.txt

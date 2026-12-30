#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

PRELOAD_SO=${PRELOAD_SO:?expected PRELOAD_SO filename inside preload/}
PRELOAD_SHA256=${PRELOAD_SHA256:?expected PRELOAD_SHA256 hex digest}

mkdir -p results overlay/opt/kwprobe
echo "$PRELOAD_SHA256  preload/$PRELOAD_SO" | sha256sum -c -
install -m755 "preload/$PRELOAD_SO" "overlay/opt/kwprobe/$PRELOAD_SO"
install -m755 test/live-glibc/init overlay/init

probe=vendor/wasys/integration/upstream-distro
cp "$probe/python-zlib-probe/probe.py" test/live-glibc/measure.py overlay/opt/kwprobe/

docker pull --platform linux/amd64 debian:bookworm-slim
docker image inspect debian:bookworm-slim --format '{{.Id}}' > results/base-id.txt
docker run --rm --platform linux/amd64 -v "$PWD/results:/out" -v "$PWD/overlay:/input:ro" debian:bookworm-slim sh -eu -c '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends python3 zlib1g > /dev/null
  rm -rf /var/lib/apt/lists/*
  dpkg-query -W -f='\''${Package}=${Version} (${Architecture})\n'\'' libc6 zlib1g python3 coreutils dash | sort > /out/packages.txt
  python3 -B /input/opt/kwprobe/measure.py > /out/native.txt
  # Remove orphaned Debian slim doc/man links targeting excluded /usr/share/{man,doc} only.
  for l in /etc/alternatives/*; do
    [ -L "$l" ] || continue
    case "$(readlink "$l")" in
      /usr/share/man/*|/usr/share/doc/*) rm -f "$l" ;;
    esac
  done
  rm -rf /usr/share/doc /usr/share/man
  tar -cf /out/debian.tar \
    --exclude=./proc --exclude=./sys --exclude=./dev --exclude=./.dockerenv \
    --exclude=./out --exclude=./input \
    -C / .
'

node "$probe/stage-x86_64-alpine.mjs" \
  --manifest "$probe/manifest-glibc.json" \
  --base results/debian.tar \
  --overlay overlay \
  --require /bin/sh \
  --require /usr/bin/python3 \
  --require-libz \
  --add-dev-console \
  --out results/glibc-python.cpio \
  --provenance results/profile.json \
  > /dev/null

sha256sum results/glibc-python.cpio overlay/opt/kwprobe/* > results/pins.txt
cat results/pins.txt

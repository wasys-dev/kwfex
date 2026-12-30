#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

FAST_SO=libkwfex_zlib_thunk_glibc_fast.so
FAST_SHA256=492f39fa41fd824bcbc139e27bb1754cc5bc6f0b043b956c75adee6b90046bb3
FAST_PROBE_SO=libkwfex_zlib_thunk_glibc_fast_probe.so
FAST_PROBE_SHA256=c6c0b4f5e0d4b500e82b6910831f49b76aa8b9b3961bb31fec813a327d717a55

mkdir -p results overlay/opt/kwprobe
echo "$FAST_SHA256  preload/$FAST_SO" | sha256sum -c -
echo "$FAST_PROBE_SHA256  preload/$FAST_PROBE_SO" | sha256sum -c -
install -m755 "preload/$FAST_SO" "overlay/opt/kwprobe/$FAST_SO"
install -m755 "preload/$FAST_PROBE_SO" "overlay/opt/kwprobe/$FAST_PROBE_SO"
echo "=== exported stats symbols ==="
nm -D "preload/$FAST_SO" | grep -E 'kwfex_thunk_guest_get_stats|kwfex_submit_v1|crc32|adler32' || true
nm -D "preload/$FAST_PROBE_SO" | grep -E 'kwfex_thunk_guest_get_stats|kwfex_submit_v1|crc32|adler32' || true
install -m755 test/live-glibc/init-compare overlay/init

probe=vendor/wasys/integration/upstream-distro
cp "$probe/python-zlib-probe/probe.py" test/live-glibc/measure-compare.py overlay/opt/kwprobe/

docker pull --platform linux/amd64 debian:bookworm-slim
docker image inspect debian:bookworm-slim --format '{{.Id}}' > results/base-id.txt
docker run --rm --platform linux/amd64 -v "$PWD/results:/out" -v "$PWD/overlay:/input:ro" debian:bookworm-slim sh -eu -c '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends python3 zlib1g > /dev/null
  rm -rf /var/lib/apt/lists/*
  dpkg-query -W -f='\''${Package}=${Version} (${Architecture})\n'\'' libc6 zlib1g python3 coreutils dash | sort > /out/packages.txt
  python3 -B /input/opt/kwprobe/measure-compare.py direct > /out/native.txt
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
  --out results/glibc-compare.cpio \
  --provenance results/profile.json \
  > /dev/null

sha256sum results/glibc-compare.cpio overlay/opt/kwprobe/* > results/pins.txt
cat results/pins.txt

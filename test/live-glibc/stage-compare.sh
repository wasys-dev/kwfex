#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

FAST_SO=libkwfex_zlib_thunk_glibc_fast.so
FAST_SHA256=492f39fa41fd824bcbc139e27bb1754cc5bc6f0b043b956c75adee6b90046bb3
FAST_MEAS_SO=libkwfex_zlib_thunk_glibc_fast_meas.so
FAST_MEAS_SHA256=4d4fbb909cec7cf2a5b797ea991b7690a4c48a70d1e6484b854b48a54946c2ff

mkdir -p results overlay/opt/kwprobe
echo "$FAST_SHA256  preload/$FAST_SO" | sha256sum -c -
echo "$FAST_MEAS_SHA256  preload/$FAST_MEAS_SO" | sha256sum -c -
install -m755 "preload/$FAST_SO" "overlay/opt/kwprobe/$FAST_SO"
install -m755 "preload/$FAST_MEAS_SO" "overlay/opt/kwprobe/$FAST_MEAS_SO"
echo "=== exported dynamic symbols (hardened 5-export vs measurement-only 6-export) ==="
fast_syms=$(nm -D --defined-only "preload/$FAST_SO" | awk '$2 == "T" {print $3}' | sort)
meas_syms=$(nm -D --defined-only "preload/$FAST_MEAS_SO" | awk '$2 == "T" {print $3}' | sort)
echo "FAST_EXPORTS=$(echo "$fast_syms" | paste -sd, -)"
echo "MEAS_EXPORTS=$(echo "$meas_syms" | paste -sd, -)"
test "$fast_syms" = "$(printf 'adler32\nadler32_z\ncrc32\ncrc32_z\nkwfex_submit_v1')"
test "$meas_syms" = "$(printf 'adler32\nadler32_z\ncrc32\ncrc32_z\nkwfex_submit_v1\nkwfex_thunk_guest_get_stats')"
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

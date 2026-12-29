#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
guest=$1
image=python@sha256:126f2210ebec7ff8255c04c07ffe01d28b3bbce1bad53db9eb07291d26515b42
mkdir -p "$guest/rootfs" "$guest/initrd/dev" "$guest/initrd/root"
docker pull --platform linux/amd64 "$image"
docker image inspect "$image" > "$guest/image.json"
python3 - "$guest" "$image" <<'PY'
import json, pathlib, sys
guest, image = pathlib.Path(sys.argv[1]), sys.argv[2]
meta, = json.loads((guest / 'image.json').read_text())
assert (meta['Os'], meta['Architecture']) == ('linux', 'amd64')
assert any(d.endswith('@' + image.split('@')[1]) for d in meta['RepoDigests'])
config = meta['Config']
assert config.get('User') in ('', None, 'root', '0', '0:0', 'root:root')
assert not config.get('Entrypoint'), 'unexpected image entrypoint'
cwd = config.get('WorkingDir') or '/'
assert cwd.startswith('/')
env = list(config.get('Env') or [])
for item in ('PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
             'TERM=xterm', 'HOME=/root'):
    if not any(v.startswith(item.split('=', 1)[0] + '=') for v in env):
        env.append(item)
assert len(env) <= 255 and all(isinstance(v, str) and '=' in v and '\0' not in v for v in env)
assert '\0' not in cwd
data = ('\0'.join([cwd, *env]) + '\0').encode()
assert len(data) < 65536
(guest / 'initrd/config').write_bytes(data)
print('OCI shell image:', meta['Id'], image, 'cwd:', cwd)
PY
container=$(docker create --platform linux/amd64 "$image")
trap 'docker rm -v "$container" >/dev/null' EXIT
docker export "$container" | tar -C "$guest/rootfs" -xf -
test -e "$guest/rootfs/bin/sh" || test -L "$guest/rootfs/bin/sh"
mkdir -p "$guest/rootfs/dev" "$guest/rootfs/proc" "$guest/rootfs/sys" "$guest/rootfs/tmp"
mkfs.erofs -L kwroot "$guest/root.erofs" "$guest/rootfs"
musl-gcc -static -O2 -march=x86-64 -mtune=generic \
  -fno-pie -no-pie -fcf-protection=none -fno-stack-protector \
  test/wafex/track-b-oci-shell-init.c -o "$guest/initrd/init"
(cd "$guest/initrd" && find . -print0 | LC_ALL=C sort -z \
  | cpio --quiet --null --reproducible --owner=0:0 -o -H newc > "$guest/initrd.cpio")
sha256sum "$guest/root.erofs" "$guest/initrd.cpio"

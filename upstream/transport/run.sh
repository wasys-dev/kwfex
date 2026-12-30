#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath "${OUT:?}")
dir="$out/thunk/up"
OUT="$out/thunk" "$root/link.sh" up
cd "${UNKERNEL:?}"
ram=$(mktemp -d)
trap 'rm -rf -- "$ram"' EXIT
install -m755 "$dir/init" "$ram/init"
(
  cd "$ram"
  chmod 755 .
  mkdir dev
  fakeroot bash -euo pipefail -c '
    mknod -m 600 dev/console c 5 1
    find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --owner=0:0
  ' >"$dir/probe.cpio"
)
sha256sum "$dir/probe.cpio"
reference=
for width in 64 32; do
  if cmp -s "$out/up/kernel$width.wasm" "$dir/kernel$width.wasm"; then
    echo "Unexpectedly identical CPU variants" >&2
    exit 1
  fi
  for variant in up thunk/up; do
    for pass in 1 2; do
      log="$dir/boot-${variant%%/*}-$width-$pass"
      timeout 120 node js/cli.ts --kernel "$out/$variant/kernel$width.wasm" --cpus 1 \
        --initrd "$dir/probe.cpio" --distro none --timeout 90 \
        --append 'console=hvc0 rdinit=/init' </dev/null >"$log.stdout" 2>"$log.stderr" || {
          tail -n 40 "$log.stdout" "$log.stderr" >&2
          exit 1
        }
      tr -d '\r' <"$log.stdout" | grep '^probe' >"$log.stages"
      cat "$log.stages"
      digest=$(sed -nE 's/^probe: enabled=0 used=0 bytes=0 (crc=[0-9a-f]{8} adler=[0-9a-f]{8})$/\1/p' "$log.stages")
      test -n "$digest"
      reference=${reference:-$digest}
      test "$digest" = "$reference"
      if [[ "$variant" = up ]]; then
        counts='used=0 bytes=0'
        stage='stock unavailable'
      else
        counts='used=2 bytes=8194'
        stage='fault discarded and retry served'
      fi
      diff -u - "$log.stages" <<STAGES
probe: enabled=0 used=0 bytes=0 $reference
probe: enabled=1 $counts $reference
probe: $stage
probe: complete
STAGES
      grep -E 'kernel exited: (power off|halt) \(code 0\)' "$log.stderr"
      echo "PASS transport=$variant memory=$width pass=$pass"
    done
  done
done

#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "${OUT:?}")
cd "${UNKERNEL:?}"
profile=${1:?expected up or smp}
case "$profile" in
  up) cpus=1; widths=(64 32) ;;
  smp) cpus=2; widths=(32) ;;
  *) exit 2 ;;
esac
dir="$out/$profile"
ram=$(mktemp -d)
trap 'rm -rf -- "$ram"' EXIT
mkdir -p "$ram"/{dev,proc,usr/bin}
zig cc -target x86_64-linux-musl -static -O2 "$here/init.c" -o "$ram/init"
zig cc -target aarch64-linux-musl -mcpu=generic -static -O2 test/guest/a64/flagmtest.c -o "$ram/usr/bin/flagmtest"
zig cc -target x86_64-linux-musl -mcpu=x86_64_v3 -static -O2 test/x86-mixed.c -o "$ram/usr/bin/mixed-x86_64"
zig cc -target aarch64-linux-musl -mcpu=generic -static -O2 test/x86-mixed.c -o "$ram/usr/bin/mixed-a64"
(
  cd "$ram"
  chmod 755 . init usr/bin/flagmtest usr/bin/mixed-*
  fakeroot bash -euo pipefail -c '
    mknod -m 600 dev/console c 5 1
    find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --owner=0:0
  ' > "$dir/smoke.cpio"
)
for width in "${widths[@]}"; do
  for pass in 1 2; do
    log="$dir/boot-$width-$pass"
    timeout 220 node js/cli.ts --kernel "$dir/kernel$width.wasm" --cpus "$cpus" \
      --initrd "$dir/smoke.cpio" --distro none --timeout 180 \
      --append 'console=hvc0 rdinit=/init' </dev/null >"$log.stdout" 2>"$log.stderr" || {
        tail -n 50 "$log.stdout" "$log.stderr" >&2
        exit 1
      }
    tr -d '\r' <"$log.stdout" | grep -E '^(mixed:|kwfex:|ok$|FAILED$|FAIL )' > "$log.stages"
    diff -u - "$log.stages" <<'EOF'
ok
kwfex: flagm child reaped
mixed: x86_64 reuse/COW/code ok remaining=2
mixed: a64 reuse/COW/code ok remaining=1
mixed: x86_64 reuse/COW/code ok remaining=0
mixed: 0 failure(s)
kwfex: mixed child reaped
EOF
    cat "$log.stages"
    grep -E 'kernel exited: (power off|halt) \(code 0\)' "$log.stderr"
    echo "PASS profile=$profile memory=$width pass=$pass"
  done
done

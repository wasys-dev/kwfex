#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
root=$PWD
here="$root/test/kwemu-bench"
results="$root/results"
mkdir -p "$results"
for dir in inputs/{up,thunk/up}; do
  (cd "$dir"; grep -E '  kernel(32|64)\.wasm$' kernel.txt | sha256sum -c -
   for width in 32 64; do
     grep -Fx "$(sha256sum "kernel$width.wasm")" kernel.txt
   done
   grep -Fx "unkernel=$(cat "$root/upstream.lock")" build.txt)
done
grep -Fx 'thunks=true' inputs/thunk/up/build.txt
grep -Fx 'thunks=false' inputs/up/build.txt
test "$(git -C vendor/unkernel rev-parse HEAD)" = "$(cat upstream.lock)"
for width in 32 64; do
  for pass in 1 2; do
    grep -Fx 'probe: fault discarded and retry served' "inputs/thunk/up/boot-thunk-$width-$pass.stages"
    grep -Fx 'probe: stock unavailable' "inputs/thunk/up/boot-up-$width-$pass.stages"
  done
done
for repo in abi guest zlib; do
  case $repo in
    abi) component=codec; project=wasys-dev/kwfex; path=thunk/abi ;;
    guest) component=guest; project=wasys-dev/kwfex; path=thunk/guest ;;
    zlib) component=zlib; project=madler/zlib; path=. ;;
  esac
  ref=$(sed -n "s/^$component=//p" inputs/thunk/up/build.txt)
  [[ $ref =~ ^[a-f0-9]{40}$ ]]
  git init -q "vendor/$repo"
  git -C "vendor/$repo" fetch -q --no-tags --depth=1 "https://github.com/$project.git" "$ref"
  git -C "vendor/$repo" checkout -q FETCH_HEAD -- "$path"
done
mkdir -p ram/dev
zig cc -target x86_64-linux-musl -O2 -static -pthread -DZ_SOLO \
  -Ivendor/guest/thunk/guest -Ivendor/abi/thunk/abi -Ivendor/zlib \
  "$here/bench.c" upstream/transport/submit.c vendor/guest/thunk/guest/kwfex_zlib_thunk.c \
  vendor/abi/thunk/abi/kwfex_thunk_abi_v1.c vendor/zlib/{adler32,crc32,zutil}.c -o ram/init
(cd ram
 fakeroot bash -euo pipefail -c '
   mknod -m 600 dev/console c 5 1
   find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc --owner=0:0
 ' >"$results/bench.cpio")
sha256sum ram/init "$results/bench.cpio" inputs/{up,thunk/up}/kernel{32,64}.wasm | tee "$results/pins.txt"
for width in 64 32; do
  for item in stock-1 extension-1 extension-2 stock-2; do
    dir=up
    if [[ $item == extension-* ]]; then dir=thunk/up; fi
    log="$results/$width-$item"
    timeout 240 node vendor/unkernel/js/cli.ts --kernel "$root/inputs/$dir/kernel$width.wasm" \
      --cpus 1 --initrd "$results/bench.cpio" --distro none --timeout 210 \
      --append 'console=hvc0 rdinit=/init' </dev/null >"$log.stdout" 2>"$log.stderr" || {
        tail -n30 "$log.stdout" "$log.stderr" >&2
        exit 1
      }
    grep -F 'kwbench-end 0' "$log.stdout"
    grep -E 'kernel exited: (power off|halt) \(code 0\)' "$log.stderr"
  done
done
python3 "$here/report.py" "$results" | tee "$results/report.md"
cat "$results/report.md" >>"$GITHUB_STEP_SUMMARY"

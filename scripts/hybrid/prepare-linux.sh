#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
: "${LINUX_SRC:?}" "${UNKERNEL:?}"
base=5c986616994475d0e5f56f22dfddd2fadcd2c07b
tree=19a12168f5c88b36da245afee0ef1bc86281b587
series=$UNKERNEL/kernel/patches/linux
git init -q "$LINUX_SRC"
git -C "$LINUX_SRC" fetch -q --depth=1 --no-tags https://github.com/gregkh/linux.git "$base"
git -C "$LINUX_SRC" checkout -q -b kw-arm64-user "$base"
count=0
while IFS= read -r patch; do
  [[ $patch == *.patch && $patch != */* ]]
  git -C "$LINUX_SRC" apply --whitespace=nowarn --index "$series/$patch"
  count=$((count+1))
done < "$series/series"
test "$count" = 57
test "$(git -C "$LINUX_SRC" write-tree)" = "$tree"
git -C "$LINUX_SRC" -c user.name=builder -c user.email=builder@localhost \
  commit -qm 'Apply the pinned unkernel series'
echo "Linux 7.3.8 tree=$tree patches=$count"
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
python3 "$repo_root/scripts/hybrid/apply-tty-proof.py" "$UNKERNEL" "$LINUX_SRC"
python3 "$repo_root/scripts/hybrid/apply-kernel-code-write-hooks.py" "$LINUX_SRC"
if [[ "${KWFEX_HARD_FLUSH_DIAG:-0}" == 1 ]]; then
	python3 "$repo_root/scripts/hybrid/apply-shutdown-trace.py" "$LINUX_SRC"
fi
git -C "$UNKERNEL" add include/kw_emu.h
git -C "$LINUX_SRC" add arch/wasm/include/asm/kw_emu.h \
  arch/wasm/include/asm/kw_mtrack.h arch/wasm/include/asm/uaccess.h \
  arch/wasm/include/asm/futex.h arch/wasm/include/asm/cacheflush.h \
  arch/wasm/kernel/x86_cpu.c arch/wasm/mm/Makefile \
  arch/wasm/mm/fault.c arch/wasm/mm/tlb.c arch/wasm/mm/kwfex_mtrack.c \
  drivers/tty/n_tty.c drivers/misc/kwshm.c \
  include/asm-generic/cacheflush.h lib/iov_iter.c \
  mm/process_vm_access.c mm/rmap.c
echo "Applied KWFEX TTY proof and exact-PFN write hooks tree=$(git -C "$LINUX_SRC" write-tree)"

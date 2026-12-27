#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build just the x86 entry object in an isolated, already configured
# kw_x86_64_defconfig tree. Do not patch an upstream checkout.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${GP_SOURCE:?disposable kernel source export}" "${GP_BUILD:?matching Kbuild output}"
: "${UNKERNEL:?unkernel root}" "${REAL_LLVM:?patched LLVM bin directory}"
[[ ! -e "$GP_SOURCE/.git" && -f "$GP_SOURCE/arch/wasm/kernel/traps_x86.c" ]]
grep -qx CONFIG_WASM_USER_X86_64=y "$GP_BUILD/.config"
if ! grep -q KW_X86_EV_GENERAL_PROTECTION "$GP_SOURCE/arch/wasm/kernel/traps_x86.c"; then
  patch -d "$GP_SOURCE" -p1 --forward -F0 < "$here/linux-x86-gp.patch"
fi
patch -d "$GP_SOURCE" -p1 --dry-run --reverse --force -F0 < "$here/linux-x86-gp.patch" >/dev/null
# The original vmlinux.o already defines all three public symbols. The
# linker's --wrap selects the new entry and leaves the original untouched.
make -C "$GP_SOURCE" O="$GP_BUILD" -j1 ARCH=wasm LLVM="$UNKERNEL/kernel/tools/fake-llvm/" \
  REAL_LLVM="${REAL_LLVM%/}/" CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc KW_USER_ARCH=x86_64 \
  CFLAGS_traps_x86.o="-Duser_mode_loop=__wrap_user_mode_loop -Dshow_unhandled_signals=pilot_show_unhandled_signals -D__wasm_sys_ni_syscall=pilot_sys_ni_syscall" \
  arch/wasm/kernel/traps_x86.o
cp "$GP_SOURCE/arch/wasm/include/asm/kw_x86_emu.h" "$GP_BUILD/kw_x86_emu.h"

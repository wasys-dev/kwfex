#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Apply the opt-in KWFEX TTY proof to the two pinned ABI headers and N_TTY."""

from pathlib import Path
import sys


if len(sys.argv) != 3:
    raise SystemExit("usage: apply-tty-proof.py UNKERNEL_ROOT LINUX_SRC")

unkernel = Path(sys.argv[1])
linux = Path(sys.argv[2])
prototype = (
    "void kw_x64_code_written(struct kw_cpu *cpu, uint64_t host, uint64_t len);\n"
    "void kw_x64_code_pre_write(struct kw_cpu *cpu, uint64_t host, uint64_t len);\n"
    "void kw_x64_code_mapping_changed(struct kw_cpu *cpu, uint64_t host, uint64_t len);\n"
    "void kw_x64_kwshm_export_change(struct kw_cpu *cpu, int delta);\n"
    "int kw_x64_mtrack_single_private_anon_rwx(struct kw_cpu *cpu, uint64_t va, uint64_t pfn);\n"
    "void kw_x64_tty_ioctl_no_user_write(struct kw_cpu *cpu, uint64_t request);\n"
)
old_prototype = "void kw_x64_code_written(struct kw_cpu *cpu, uint64_t host, uint64_t len);\n"

headers = [unkernel / "include/kw_emu.h", linux / "arch/wasm/include/asm/kw_emu.h"]
outputs = []
for path in headers:
    content = path.read_text()
    if content.count(old_prototype) != 1 or "kw_x64_tty_ioctl_no_user_write" in content:
        raise SystemExit(f"unexpected or already patched ABI header: {path}")
    outputs.append(content.replace(old_prototype, prototype, 1))

n_tty_path = linux / "drivers/tty/n_tty.c"
n_tty = n_tty_path.read_text()
old_include = '#include <linux/vmalloc.h>\n\n#include "tty.h"'
new_include = (
    "#include <linux/string.h>\n"
    "#include <linux/vmalloc.h>\n\n"
    "#ifdef CONFIG_WASM_X86\n"
    "#include <asm/kwcpu.h>\n"
    "#endif\n\n"
    '#include "tty.h"'
)
old_locals = "\tstruct n_tty_data *ldata = tty->disc_data;\n\tunsigned int num;"
new_locals = old_locals + "\n\tint retval;"
old_ioctl = "\tdefault:\n\t\treturn n_tty_ioctl_helper(tty, cmd, arg);"
new_ioctl = """\tdefault:
\t\tretval = n_tty_ioctl_helper(tty, cmd, arg);
#ifdef CONFIG_WASM_X86
\t\t/*
\t\t * Positive proof only for pinned PTY-slave and hvc0 paths. The
\t\t * generic hvc tty ops have neither ioctl nor set_termios callbacks;
\t\t * N_TTY's termios callback only updates kernel state. The hvc0
\t\t * driver identity is checked below; other TTY drivers and custom
\t\t * dispatch stay on KWFEX's wildcard fallback.
\t\t */
\t\tif (!retval && !tty->ops->ioctl &&
\t\t    ((tty->driver->type == TTY_DRIVER_TYPE_PTY &&
\t\t      tty->driver->subtype == PTY_TYPE_SLAVE) ||
\t\t     (tty->driver->type == TTY_DRIVER_TYPE_SYSTEM &&
\t\t      tty->index == 0 && !tty->ops->set_termios &&
\t\t      tty->driver->driver_name &&
\t\t      !strcmp(tty->driver->driver_name, \"hvc\"))) &&
\t\t    (cmd == TCSETS || cmd == TCSETSW || cmd == TCSETSF))
\t\t\tkw_x64_tty_ioctl_no_user_write(wasm_kw_cpu, cmd);
#endif
\t\treturn retval;"""
if (n_tty.count(old_include) != 1 or n_tty.count(old_locals) != 1 or
        n_tty.count(old_ioctl) != 1):
    raise SystemExit(f"unexpected pinned N_TTY source: {n_tty_path}")
if "kw_x64_tty_ioctl_no_user_write" in n_tty:
    raise SystemExit(f"N_TTY proof hook already present: {n_tty_path}")
n_tty = (n_tty.replace(old_include, new_include, 1)
         .replace(old_locals, new_locals, 1)
         .replace(old_ioctl, new_ioctl, 1))

for path, content in zip(headers, outputs, strict=True):
    path.write_text(content)
n_tty_path.write_text(n_tty)
print("Applied opt-in PTY-slave TCSETS zero-write proof to pinned ABI and N_TTY sources")

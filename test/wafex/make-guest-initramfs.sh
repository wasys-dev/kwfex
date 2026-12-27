#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build a guest initramfs (supervisor /init + /app + payload + optional
# /bin applet links) with reproducible mtimes. The supervisor execve's
# /app with the given JSON argv (argv[0] is the applet dispatcher name),
# waits, prints CHILD_STATUS=<hex> on serial, then CPU_PASS/CPU_FAIL and
# powers off. Reused by run-elf.sh and the RC formal matrix.
#
# Usage:
#   make-guest-initramfs.sh --out DIR --elf FILE --argv 'JSON' \
#     [--payload SRC:DEST]... [--bin-links "name name ..."]
# Produces: DIR/init.cpio (plus DIR/fs staging, kept for inspection).
set -euo pipefail
out= elf= argv= payloads=() bin_links= rootfs_dirs=() console=0 mkcpio= mounts=
while [[ $# -gt 0 ]]; do
  case $1 in
    --out) out=$2; shift 2;;
    --elf) elf=$2; shift 2;;
    --argv) argv=$2; shift 2;;
    --payload) payloads+=("$2"); shift 2;;
    --bin-links) bin_links=$2; shift 2;;
    --rootfs-dir) rootfs_dirs+=("$2"); shift 2;;
    --console) console=1; shift;;
    --mkcpio) mkcpio=$2; shift 2;;
    --mounts) mounts=$2; shift 2;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac
done
[[ -n $out && -n $elf && -n $argv ]] || { echo "--out --elf --argv required" >&2; exit 2; }
[[ -f $elf ]] || { echo "no such ELF: $elf" >&2; exit 2; }
mkdir -p "$out/fs"
install -m 755 "$elf" "$out/fs/app"
{
  echo init
  echo app
} > "$out/filelist.txt"
for spec in "${payloads[@]}"; do
  [[ $spec == *:* ]] || { echo "payload needs SRC:DEST, got $spec" >&2; exit 2; }
  src=${spec%%:*}; dest=${spec#*:}
  [[ -f $src && $dest != *..* ]] || { echo "bad payload $spec" >&2; exit 2; }
  dest=${dest#/}
  [[ -n $dest ]] || { echo "bad payload $spec" >&2; exit 2; }
  install -D -m "$([[ -x $src ]]&& echo 755 || echo 644)" "$src" "$out/fs/$dest"
  dir=${dest%/*}
  if [[ $dir != "$dest" ]]; then
    acc=
    while [[ -n $dir ]]; do
      acc=${acc:+$acc/}${dir%%/*}
      printf '%s\n' "$acc" >> "$out/filelist.txt"
      [[ $dir == */* ]] || break
      dir=${dir#*/}
    done
  fi
  printf '%s\n' "$dest" >> "$out/filelist.txt"
done
for rd in "${rootfs_dirs[@]}"; do
  [[ -d $rd ]] || { echo "rootfs dir missing: $rd" >&2; exit 2; }
  cp -a "$rd"/. "$out/fs"/
done
if [[ -n $bin_links ]]; then
  mkdir -p "$out/fs/bin"
  for applet in $bin_links; do
    ln -sfn /app "$out/fs/bin/$applet"
  done
  # List each link target once, then the links themselves: the initramfs
  # extractor needs a resolvable target before it can create the link.
  printf 'bin\n' >> "$out/filelist.txt"
  for applet in $bin_links; do
    printf 'bin/%s\n' "$applet" >> "$out/filelist.txt"
  done
fi
# Reproducible initramfs: fixed mtimes; symlinks excluded because touch
# would dereference them (cpio --reproducible normalizes their mtimes).
find "$out/fs" -depth ! -type l -exec touch -d @1700000000 {} +
LC_ALL=C sort -u -o "$out/filelist.txt" "$out/filelist.txt"

# Generated PID 1 supervisor + argv blob (recipe shared with run-elf.sh).
python3 - "$out" "$argv" <<'PY'
import pathlib, sys, json
out, argv = pathlib.Path(sys.argv[1]), json.loads(sys.argv[2])
assert isinstance(argv, list) and 1 <= len(argv) <= 16
assert all(isinstance(a, str) and len(a) <= 8192 for a in argv)
def cstr(s):
    r = ''
    for ch in s:
        if ch == '\\': r += '\\\\'
        elif ch == '"': r += '\\"'
        elif ch == '\n': r += '\\n'
        elif 32 <= ord(ch) < 127: r += ch
        else: r += f'\\x{ord(ch):02x}'
    return '"' + r + '"'
lines = ['static char a%d[] = %s;' % (i, cstr(a)) for i, a in enumerate(argv)]
lines.append('static char *g_args[%d] = {%s, 0};' % (len(argv)+1, ', '.join(f'a{i}' for i in range(len(argv)))))
(out / 'argvblob.h').write_text('\n'.join(lines) + '\n')
PY

# Generated mount prologue: mkdir each target, then mount(type, target, type).
mount_asm=""
mn=0
if [[ -n $mounts ]]; then
  for spec in $mounts; do
    mtype=${spec%%:*}; mtarget=${spec#*:}
    [[ $mtype == "$mtarget" ]] && mtarget=$mtype
    mount_asm+="
    lea rdi, [rip+mt${mn}]
    mov eax, 83
    xor esi, esi
    syscall
    lea rdi, [rip+ms${mn}]
    lea rsi, [rip+mt${mn}]
    lea rdx, [rip+ms${mn}]
    xor r10d, r10d
    xor r8d, r8d
    mov eax, 165
    syscall"
    mn=$((mn + 1))
  done
fi
mount_data=""
mn=0
if [[ -n $mounts ]]; then
  for spec in $mounts; do
    mtype=${spec%%:*}; mtarget=${spec#*:}
    [[ $mtype == "$mtarget" ]] && mtarget=$mtype
    mount_data+="
mt${mn}: .asciz \"${mtarget}\"
ms${mn}: .asciz \"${mtype}\""
    mn=$((mn + 1))
  done
fi

# Generated mount prologue table (C): each spec is "type:target".
mount_specs=""
msn=0
if [[ -n $mounts ]]; then
  for spec in $mounts; do
    mtype=${spec%%:*}; mtarget=${spec#*:}
    [[ $mtype == "$mtarget" ]] && mtarget=$mtype
    mount_specs+="${msn:+;}$mtype;$mtarget"
    msn=$((msn + 1))
  done
fi
cat > "$out/elf_exec.c" <<'CEOF'
/* SPDX-License-Identifier: MIT */
/* Generated PID 1 supervisor (C): optional mount prologue, fork,
   execve("/app", args, envp), wait4, CHILD_STATUS=xxxx, CPU_PASS/CPU_FAIL,
   power off. argvblob.h supplies the argument pointers. */
typedef long lint;
static char *g_env[] = {"PATH=/sbin:/usr/sbin:/bin:/usr/bin", "HOME=/tmp",
                        "TERM=linux", "LD_LIBRARY_PATH=/lib/x86_64-linux-gnu", 0};
static char **g_envp = g_env;
static lint sys3(lint n, lint a, lint b, lint c) {
    lint r; __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c):"rcx","r11","memory"); return r;
}
static lint sys5(lint n, lint a, lint b, lint c, lint d, lint e) {
    /* %r10 (arg4) and %r8 (arg5) must be bound EXPLICITLY: a plain "r"
       constraint lets GCC pick a different register and leaves %r10
       uninitialized (the wait4 rusage pointer then aliases the status
       variable and Linux overwrites it with ru_utime.tv_sec). */
    register lint r10 __asm__("r10") = d;
    register lint r8 __asm__("r8") = e;
    lint r; __asm__ volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8):"rcx","r11","memory"); return r;
}
static void put(const char *s) { lint n = 0; while (s[n]) ++n; sys3(1, 1, (lint)s, n); }
static lint errno_of(lint r) { return -r; }
static void put_hex(unsigned long v) {
    char b[17];
    for (int i = 15; i >= 0; --i) { b[i] = "0123456789abcdef"[v & 15]; v >>= 4; }
    b[16] = 0; put(b);
}
static void phex(lint v) {
    char b[17];
    for (int i = 15; i >= 0; --i) { b[i] = "0123456789abcdef"[v & 15]; v >>= 4; }
    b[16] = 0; put(b);
}
#include "argvblob.h"

static const char *MSPEC = "@@MSPECS@@";

static void do_mounts(void) {
    const char *p = MSPEC;
    while (*p) {
        const char *t = p;
        while (*p && *p != ';') ++p;
        char type[64];
        lint tl = p - t;
        for (lint i = 0; i < tl && i < 63; ++i) type[i] = t[i];
        type[tl < 63 ? tl : 63] = 0;
        if (*p == ';') ++p;
        const char *tgt = p;
        while (*p && *p != ';') ++p;
        sys3(83, (lint)tgt, 0755, 0); /* mkdir, ignore errors */
        sys5(165, (lint)type, (lint)tgt, (lint)type, 0, 0); /* mount */
        if (*p == ';') ++p;
    }
}

void _start(void) {
    do_mounts();
    lint pid = sys3(57, 0, 0, 0); /* fork */
    if (pid == 0) {
        lint r = sys3(59, (lint)"/app", (lint)g_args, (lint)g_envp);
        put("EXEC_ERR=-"); phex(-r);
        sys3(231, 1, 0, 0);
    }
    lint st = 0;
    for (;;) {
        register lint r10 __asm__("r10") = 0; /* rusage = NULL, in %r10 */
        lint w; /* separate var: an EINTR (-4) must never overwrite pid */
        __asm__ volatile("syscall" : "=a"(w) : "a"(61L), "D"(pid), "S"(&st), "d"(0L), "r"(r10) : "rcx", "r11", "memory");
        if (w >= 0 || -w != 4 /* EINTR */) { pid = w; break; }
    }
    put("CHILD_STATUS=");
    char hb[5];
    for (int i = 3; i >= 0; --i) { hb[i] = "0123456789abcdef"[(st >> 4*(3-i)) & 15]; }
    hb[4] = 0;
    put(hb);
    /* full wait4 decode on the same line (the line is filtered out of
       stdout-parity extraction; used for status debugging) */
    put(" ret="); put_hex((unsigned long)pid);
    put(" raw="); put_hex((unsigned long)st);
    put(" WIFEXITED="); put_hex((unsigned long)((st & 0x7f) == 0));
    put(" WEXITSTATUS="); put_hex((unsigned long)((st >> 8) & 0xff));
    put(" WIFSIGNALED="); put_hex((unsigned long)((st & 0x7f) != 0 && (st & 0x7f) != 0x7f));
    put(" WTERMSIG="); put_hex((unsigned long)(st & 0x7f));
    put("\n");
    if ((st & 0xffff) == 0) put("CPU_PASS\n"); else put("CPU_FAIL\n");
    sys5(169, 0xfee1dead, 672274793, 0x4321fedc, 0, 0);
    sys3(231, 0, 0, 0);
    __builtin_unreachable();
}
CEOF

sed -i "s#@@MSPECS@@#$mount_specs#" "$out/elf_exec.c"
cc -nostdlib -static -fno-builtin -O2 -Wl,--build-id=none "$out/elf_exec.c" -o "$out/fs/init"
chmod 700 "$out/fs/init"
touch -d @1700000000 "$out/fs/init"
if [[ $console == 1 && -n $mkcpio ]]; then
  # Char-device node for the guest console via the unkernel mkcpio tool.
  python3 "$mkcpio" "$out/fs" "$out/init.cpio" --node dev/console:c:5:1:600
else
  (cd "$out/fs" && cpio --quiet --reproducible --owner=0:0 -o -H newc < ../filelist.txt) > "$out/init.cpio"
fi
echo "initramfs: $out/init.cpio ($(stat -c %s "$out/init.cpio") bytes)"

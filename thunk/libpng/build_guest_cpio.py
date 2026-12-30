#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build deterministic minimal newc CPIO rootfs and verify GLIBC <= 2.34 floor."""
import os
import re
import stat
import subprocess
import sys


def check_glibc_floor(so_path: str, max_ver: tuple[int, int, int] = (2, 34, 0)) -> None:
    out = subprocess.check_output(["readelf", "--version-info", so_path], text=True)
    vers = sorted(
        set(re.findall(r"GLIBC_([0-9]+)\.([0-9]+)(?:\.([0-9]+))?", out)),
        key=lambda t: tuple(int(x or 0) for x in t),
    )
    if vers and tuple(int(x or 0) for x in vers[-1]) > max_ver:
        print(f"FAIL: GLIBC version too new: {vers[-1]} (max {max_ver})", file=sys.stderr)
        sys.exit(1)
    max_str = ".".join(x for x in vers[-1] if x) if vers else "none"
    print(f"GLIBC_FLOOR_OK max={max_str}")


def build_cpio(root: str, out_path: str) -> None:
    entries: list[tuple[str, str]] = []
    for dp, dns, fns in os.walk(root):
        dns.sort()
        fns.sort()
        for name in dns + fns:
            full = os.path.join(dp, name)
            rel = os.path.relpath(full, root)
            entries.append((rel, full))

    ino = 1
    with open(out_path, "wb") as f:
        def emit(path: str, mode: int, rdev_maj: int, rdev_min: int, data: bytes) -> None:
            nonlocal ino
            cur = ino
            ino += 1
            name_b = path.encode("utf-8") + b"\0"
            hdr = (
                f"070701{cur:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
                f"{len(data):08x}{0:08x}{0:08x}{rdev_maj:08x}{rdev_min:08x}"
                f"{len(name_b):08x}{0:08x}"
            ).encode("ascii")
            f.write(hdr + name_b)
            pad = (-len(hdr) - len(name_b)) & 3
            if pad:
                f.write(b"\0" * pad)
            if data:
                f.write(data)
                dpad = (-len(data)) & 3
                if dpad:
                    f.write(b"\0" * dpad)

        emit("dev", stat.S_IFDIR | 0o755, 0, 0, b"")
        emit("dev/console", stat.S_IFCHR | 0o600, 5, 1, b"")
        emit("dev/null", stat.S_IFCHR | 0o666, 1, 3, b"")
        for rel, full in entries:
            st = os.lstat(full)
            if stat.S_ISDIR(st.st_mode):
                emit(rel, stat.S_IFDIR | (st.st_mode & 0o7777), 0, 0, b"")
            elif stat.S_ISREG(st.st_mode):
                with open(full, "rb") as src:
                    emit(rel, stat.S_IFREG | (st.st_mode & 0o7777), 0, 0, src.read())
        emit("TRAILER!!!", 0, 0, 0, b"")

    print(f"CPIO_BUILT_BYTES={os.path.getsize(out_path)}")


def main() -> None:
    if len(sys.argv) < 2:
        print("usage: build_guest_cpio.py {check-glibc <so> | pack <rootfs> <out.cpio>}", file=sys.stderr)
        sys.exit(2)
    cmd = sys.argv[1]
    if cmd == "check-glibc":
        check_glibc_floor(sys.argv[2])
    elif cmd == "pack":
        build_cpio(sys.argv[2], sys.argv[3])
    else:
        print(f"unknown cmd: {cmd}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check pinned runtime object digests and required symbols in libkwemu_hybrid.a."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

AR = os.environ.get("LLVM_AR", "llvm-ar-22")
NM = os.environ.get("LLVM_NM", "llvm-nm-22")

# Always required (v1.9.1+). WafexResolveTailTarget is required ONLY when
# the package's codecache_adapter.o exports it (v1.9.3+), or via
# --require-tail-target.
REQUIRED_SYMBOLS = [
    "WafexExtCacheInvalidatePhysRange",
    "WafexFlushExternalMemoryTlb",
]


def refuse(msg):
    print(f"REFUSED: {msg}")
    sys.exit(1)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", required=True)
    ap.add_argument("--wafex-dir", required=True)
    ap.add_argument("--out-json", default=None)
    ap.add_argument("--require-tail-target", action="store_true",
                    help="require WafexResolveTailTarget even if the "
                        "package predates it (v1.9.3+)")
    args = ap.parse_args()

    if not os.path.isfile(args.archive) or \
            os.path.getsize(args.archive) < 8:
        refuse(f"{args.archive}: missing or smaller than an archive header")
    if not os.path.isdir(args.wafex_dir):
        refuse(f"{args.wafex_dir}: not a directory")

    members = run([AR, "t", args.archive])
    if members.returncode != 0:
        refuse(f"{args.archive}: llvm-ar t failed: "
               f"{members.stderr.strip()[:200]}")
    names = [line.strip() for line in members.stdout.splitlines()
             if line.strip()]

    stubs = [n for n in names if "kw_x64_stub" in n]
    x64src = [n for n in names if "/src/x64/" in n or n.startswith("x64/")]
    if stubs:
        refuse(f"{args.archive}: contains kw_x64_stub.o member(s): "
               f"{', '.join(stubs)}")
    if x64src:
        refuse(f"{args.archive}: contains /src/x64/ member(s): "
               f"{', '.join(x64src)}")

    # The linker takes these inputs directly from the snapshot package.
    # Helper files that are renamed during archive construction are separate.
    required_objects = {"codecache.o", "dispatch.o", "memory.o", "helper_shims.o",
                        "executor.o", "codecache_adapter.o"}
    wafex_objects = {f for f in os.listdir(args.wafex_dir) if f.endswith(".o")}
    missing = required_objects - (set(names) & wafex_objects)
    if missing:
        refuse("missing runtime inputs: " + ", ".join(sorted(missing)))
    provenance = []
    failed = []
    for obj in sorted(set(names) & wafex_objects):
        if names.count(obj) != 1:
            refuse(f"{obj}: duplicate archive member")
        member = subprocess.run([AR, "p", args.archive, obj], capture_output=True)
        if member.returncode != 0 or not member.stdout:
            refuse(f"{obj}: extraction failed")
        got = hashlib.sha256(member.stdout).hexdigest()
        want = sha256_of(os.path.join(args.wafex_dir, obj))
        provenance.append({"object": obj, "archive_sha256": got,
                           "pinned_sha256": want, "match": got == want})
        if got != want:
            failed.append(f"{obj}: archive and runtime digests differ")

    if args.out_json:
        from _safe_out_path import assert_safe_out_path
        assert_safe_out_path(args.out_json, (".json",))
        with open(args.out_json, "w") as f:
            json.dump({"archive": os.path.abspath(args.archive),
                       "wafex_dir": os.path.abspath(args.wafex_dir),
                       "objects": provenance}, f, indent=1)
    if failed:
        for f in failed:
            print(f"REFUSED: {f}")
        sys.exit(1)

    # Symbol check last: provenance diagnostics are more useful.
    nm = run([NM, args.archive])
    if nm.returncode != 0:
        refuse(f"{args.archive}: llvm-nm failed: {nm.stderr.strip()[:200]}")
    defined = set(re.findall(r"[Tt] (\S+)", nm.stdout))
    required = list(REQUIRED_SYMBOLS)
    adapter_nm = run([NM, os.path.join(args.wafex_dir,
                                       "codecache_adapter.o")])
    if (adapter_nm.returncode == 0 and
            "WafexExternalCodeCacheAdapterResolveTailTarget"
            in adapter_nm.stdout) or args.require_tail_target:
        required.append("WafexResolveTailTarget")
    missing_syms = [sym for sym in required if sym not in defined]
    if missing_syms:
        refuse(f"{args.archive}: missing required symbol(s): "
               f"{', '.join(missing_syms)}")

    for p in provenance:
        print(f"OK: {p['object']}: sha256 {p['archive_sha256'][:16]}... "
              "matches pinned runtime")
    print(f"OK: {args.archive}: {len(provenance)} wafex objects "
          "byte-for-byte identical to the pinned package; "
          "0 kw_x64_stub.o, 0 /src/x64/, required symbols present")
    sys.exit(0)


if __name__ == "__main__":
    main()

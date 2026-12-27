#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fail-closed homogeneous report SHA gate (11:36 Patrol / R W29 P1 #1)."""
import argparse
import json
import pathlib
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("reports_dir", type=pathlib.Path)
    ap.add_argument("--compiler-sha", required=True)
    ap.add_argument("--kernel64-sha", required=True)
    ap.add_argument("--kernel32-sha", required=True)
    args = ap.parse_args()

    allowed_kernels = {args.kernel64_sha, args.kernel32_sha}
    errors = []
    scanned = 0
    for path in sorted(args.reports_dir.glob("*.json")):
        scanned += 1
        data = json.loads(path.read_text(encoding="utf-8"))
        c_sha = data.get("compilerWasmSha256")
        k_sha = data.get("loadedKernelSha256")
        if c_sha != args.compiler_sha:
            errors.append(f"{path.name}: compilerWasmSha256={c_sha} != {args.compiler_sha}")
        if k_sha not in allowed_kernels:
            errors.append(f"{path.name}: loadedKernelSha256={k_sha} not in {sorted(allowed_kernels)}")

    if scanned == 0:
        print(f"FAIL: no *.json reports found in {args.reports_dir}", file=sys.stderr)
        return 1
    if errors:
        for e in errors:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print(f"HOMOGENEOUS_REPORTS_PASS scanned={scanned} compiler={args.compiler_sha[:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

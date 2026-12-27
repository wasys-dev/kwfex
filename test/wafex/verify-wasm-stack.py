#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Audit Wasm object stack-pointer prologues in Track B glue objects."""

import re
import subprocess
import sys


def inspect(objdump, path):
    listing = subprocess.check_output([objdump, "-d", path], text=True)
    functions = {}
    current = None
    for line in listing.splitlines():
        label = re.match(r"^[0-9a-fA-F]+ <([^>]+)>:$", line)
        if label:
            current = label.group(1)
            functions[current] = []
        elif current is not None:
            functions[current].append(line)

    rows = []
    unknown = []
    for name, lines in functions.items():
        frame = 0
        for i, line in enumerate(lines):
            if not re.search(r"\bglobal\.get\s+0\s*$", line):
                continue
            nearby = lines[i + 1:i + 6]
            const = next((re.search(r"\bi64\.const\s+(-?\d+)\s*$", item)
                          for item in nearby
                          if re.search(r"\bi64\.const\s+-?\d+\s*$", item)), None)
            if const is None:
                continue
            ops = [re.search(r"\b(i64\.(?:sub|add))\b", item)
                   for item in nearby]
            op = next((match.group(1) for match in ops if match), None)
            if op == "i64.sub":
                frame = max(frame, int(const.group(1)))
            elif op == "i64.add":
                frame = max(frame, -int(const.group(1)))
        if frame:
            rows.append((path, name, frame))
        elif any(re.search(r"\bglobal\.get\s+0\s*$", line) for line in lines):
            # Global zero is env.__stack_pointer in these wasm64 C objects.
            # A get with a non-constant adjustment needs manual inspection.
            if any(re.search(r"\bi64\.(?:sub|add)\b", line) for line in lines):
                unknown.append((path, name))
    return rows, unknown


def main():
    if len(sys.argv) < 3:
        raise SystemExit("usage: verify-wasm-stack.py OBJDUMP OBJECT...")
    objdump, *objects = sys.argv[1:]
    failures = []
    unknown = []
    for path in objects:
        rows, unresolved = inspect(objdump, path)
        unknown.extend(unresolved)
        for _, name, frame in rows:
            print(f"WASM_STACK_FRAME {path} {name} {frame}")
            if frame >= 2048:
                failures.append((path, name, frame))
    if unknown:
        for path, name in unknown:
            print(f"WASM_STACK_UNPARSED {path} {name}", file=sys.stderr)
        raise SystemExit("could not determine all stack-pointer deltas")
    if failures:
        for path, name, frame in failures:
            print(f"WASM_STACK_OVER_LIMIT {path} {name} {frame}", file=sys.stderr)
        raise SystemExit("Wasm glue stack frame is at least 2048 bytes")
    print(f"WASM_STACK_AUDIT_PASS objects={len(objects)} limit=2048")


if __name__ == "__main__":
    main()

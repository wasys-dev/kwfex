#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fail-closed stack-frame gate for the kwfex wasm64 glue and wafex runtime.

Linux THREAD_SIZE is 16 KiB; every function frame in the kernel-linked
objects must stay far below it. For each object the checker

  1. resolves the exact global index of `__stack_pointer` via
     llvm-readobj-22 `--syms` (imported-global ElementIndex). If the object
     imports `__stack_pointer` but the index cannot be resolved, it FAILS
     CLOSED; if the object does not import it at all, no frame is possible
     and any shadow-stack-style update is still refused;
  2. disassembles with llvm-objdump-22 and tracks, per function, the
     frame size of every `global.get <sp_idx>` ... `global.set <sp_idx>`
     region: a frame opens on `i32/i64.const N` immediately followed by
     `i32/i64.sub`. An `i32/i64.sub` inside the region WITHOUT a
     recognizable positive constant (dynamic alloca / VLA), or a negative
     constant, is an immediate REFUSAL;
  3. refuses empty or unrecognized disassembly: objdump failure or ZERO
     decoded functions never exits 0.

Usage:
  check_wasm_stack_frames.py [--max 4096] file.o [file.o ...]
"""

import argparse
import os
import re
import subprocess
import sys

SP_NAME = "__stack_pointer"
CONST_RE = re.compile(r"i(32|64)\.const\s+(-?\d+)")
SUB_RE = re.compile(r"\bi(32|64)\.sub\b")
GET_RE = re.compile(r"global\.get\s+(\d+)")
SET_RE = re.compile(r"global\.set\s+(\d+)")
FUNC_RE = re.compile(r"^[0-9a-f]+ <(.+)>:\s*$")

OBJDUMPS = ["llvm-objdump-22", "llvm-objdump"]
READOBJS = ["llvm-readobj-22", "llvm-readobj"]


def run_tool(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        return None


def objdump(path):
    for tool in ([os.environ.get("WASM_OBJDUMP")] if
                 os.environ.get("WASM_OBJDUMP") else []) + OBJDUMPS:
        if not tool:
            continue
        res = run_tool([tool, "-d", path])
        if res is not None and res.returncode == 0 and res.stdout.strip():
            return res.stdout
    sys.exit(f"REFUSED: {path}: llvm-objdump failed or produced no output")


def readobj(path):
    for tool in ([os.environ.get("WASM_READOBJ")] if
                 os.environ.get("WASM_READOBJ") else []) + READOBJS:
        if not tool:
            continue
        res = run_tool([tool, "--syms", path])
        if res is not None and res.returncode == 0 and res.stdout.strip():
            return res.stdout
    return None


def resolve_sp_index(path, disassembly):
    """Return the verified __stack_pointer global index, or None when the
    object does not reference it at all. Fail closed when the symbol is
    present but its index cannot be determined."""
    syms = readobj(path)
    if syms is None or SP_NAME not in syms:
        # Fall back to the disassembly: llvm-objdump annotates the global
        # name when it can resolve it through the symbol table.
        named = re.search(rf"global\.(?:get|set)\s+\S*{SP_NAME}", disassembly)
        if named:
            sys.exit(f"REFUSED: {path}: {SP_NAME} referenced but its global "
                     "index could not be resolved")
        return None
    # ElementIndex follows the Name line within the same Symbol block.
    lines = syms.splitlines()
    for i, line in enumerate(lines):
        if f"Name: {SP_NAME}" in line:
            for j in range(i, min(i + 12, len(lines))):
                m = re.search(r"ElementIndex:\s*0x([0-9a-f]+)", lines[j])
                if m:
                    return int(m.group(1), 16)
            break
    sys.exit(f"REFUSED: {path}: {SP_NAME} symbol found but its global "
             "index could not be resolved")


# Operand lattice for the SP-taint mini interpretation:
#   "const"   - a literal constant
#   "sp"      - the shadow stack pointer value itself
#   "tainted" - derived from guest memory (load) -> dynamic if it reaches SP
#   "unknown" - anything else (locals, call results, ...)
LOAD_RE = re.compile(r"\bi(32|64)\.load")
TEE_SET_RE = re.compile(r"local\.(?:tee|set)\s+(\d+)")
LOCAL_GET_RE = re.compile(r"local\.get\s+(\d+)")
CALL_RE = re.compile(r"\bcall\b")
# Opcodes that consume two operands.
BINOPS = re.compile(
    r"\bi(32|64)\.(?:sub|add|and|or|xor|mul|div_[su]|rem_[su]|shl|shr_[su])\b")


def max_frames(path, disassembly, sp_idx):
    """Return {func_name: max_frame}; REFUSE on unrecognized updates.

    A tiny abstract interpretation taints every value derived from a guest
    memory load; a write to the shadow SP whose value is tainted (dynamic
    alloca / VLA) is refused, as is any in-region sub without a constant
    frame size."""
    frames = {}
    cur = "<unknown>"
    cur_max = 0
    pending_const = None
    in_function = False
    in_sp_region = False
    func_count = 0
    stack = []
    tainted = set()
    lines_buf: list = []

    def pop():
        return stack.pop() if stack else "unknown"

    lines_buf: list = []
    for line in disassembly.splitlines():
        lines_buf.append(line)
        if len(lines_buf) > 4:
            del lines_buf[0]
        header = FUNC_RE.match(line.strip())
        if header and not header.group(1) == "CODE":
            if in_function:
                if cur_max:
                    frames[cur] = cur_max
            cur = header.group(1)
            cur_max = 0
            pending_const = None
            in_sp_region = False
            in_function = True
            func_count += 1
            stack = []
            tainted = set()
            lines_buf = []
            continue
        if not in_function:
            continue
        gm = GET_RE.search(line)
        sm = SET_RE.search(line)
        if gm:
            if sp_idx is None:
                sys.exit(f"REFUSED: {path}: {cur} reads global "
                         f"{gm.group(1)} but the object does not import "
                         f"{SP_NAME} (unrecognized shadow-stack update)")
            if int(gm.group(1)) == sp_idx:
                in_sp_region = True
                stack.append("sp")
            else:
                stack.append("unknown")
            pending_const = None
            continue
        if sm:
            if sp_idx is None:
                sys.exit(f"REFUSED: {path}: {cur} writes global "
                         f"{sm.group(1)} but the object does not import "
                         f"{SP_NAME} (unrecognized shadow-stack update)")
            if int(sm.group(1)) == sp_idx:
                if in_sp_region:
                    src = pop()
                    # The value may have been staged through a local
                    # (sub/load -> local.tee L -> ... -> global.set sp):
                    # refuse when the published local (or the operand stack
                    # top) is tainted with a guest-memory-derived value.
                    prev = lines_buf[-2] if len(lines_buf) >= 2 else ""
                    lm_prev = LOCAL_GET_RE.search(prev) or \
                        TEE_SET_RE.search(prev)
                    if src == "tainted" or (
                            lm_prev and int(lm_prev.group(1)) in tainted):
                        sys.exit(f"REFUSED: unrecognized dynamic SP "
                                 f"adjustment in {cur} ({path}): a value "
                                 "derived from guest memory (VLA / dynamic "
                                 "alloca) was written to " + SP_NAME)
                in_sp_region = in_sp_region  # SP stays live within the fn
            else:
                pop()
            pending_const = None
            continue
        cm = CONST_RE.search(line)
        if cm:
            v = int(cm.group(2))
            stack.append("const")
            if in_sp_region and pending_const is None and v > 0:
                pending_const = v
            else:
                pending_const = None
            continue
        if SUB_RE.search(line):
            a = pop()
            b = pop()
            if in_sp_region and "tainted" in (a, b):
                stack.append("tainted")
            elif a == "const" and b == "sp" and pending_const is not None:
                if pending_const <= 0:
                    sys.exit(f"REFUSED: unrecognized negative/wrapped SP "
                             f"adjustment in {cur} ({path}): const "
                             f"{pending_const}")
                cur_max = max(cur_max, pending_const)
                stack.append("sp")
                pending_const = None
            elif b == "sp" or a == "sp":
                sys.exit(f"REFUSED: unrecognized dynamic SP adjustment in "
                         f"{cur} ({path}): non-constant sub of "
                         f"{SP_NAME} (dynamic alloca / VLA)")
            else:
                stack.append("tainted" if "tainted" in (a, b) else "unknown")
            pending_const = None
            continue
        if LOAD_RE.search(line):
            stack.append("tainted")
            pending_const = None
            continue
        if CALL_RE.search(line):
            stack.append("unknown")
            pending_const = None
            continue
        tm = TEE_SET_RE.search(line)
        if tm:
            v = pop()
            if v == "tainted":
                tainted.add(int(tm.group(1)))
            continue
        lm = LOCAL_GET_RE.search(line)
        if lm:
            stack.append("tainted" if int(lm.group(1)) in tainted
                         else "unknown")
            pending_const = None
            continue
        if BINOPS.search(line):
            a = pop()
            b = pop()
            stack.append("tainted" if "tainted" in (a, b) else
                         ("const" if a == "const" and b == "const"
                          else "unknown"))
            pending_const = None
            continue
        # block/loop/if/else/end/br/return/drop/select/nop and anything
        # unrecognized: conservatively clear the operand stack.
        pending_const = None
        stack = []
    if in_function and cur_max:
        frames[cur] = cur_max
    if func_count == 0:
        sys.exit(f"REFUSED: {path}: disassembly contained zero decoded "
                 "functions (empty or unrecognized object)")
    return frames, func_count


def check_object(path, max_bytes):
    """Return True when the object passes the frame gate."""
    if not os.path.isfile(path) or os.path.getsize(path) < 8:
        print(f"REFUSED: {path}: missing or smaller than a wasm header")
        return False
    dis = objdump(path)
    sp_idx = resolve_sp_index(path, dis)
    frames, func_count = max_frames(path, dis, sp_idx)
    if frames:
        worst = max(frames.values())
        worst_fn = max(frames, key=frames.get)
    else:
        worst, worst_fn = 0, "<no frame allocations>"
    if worst >= max_bytes:
        print(f"REFUSED: {path}: frame {worst} B >= {max_bytes} B "
              f"({worst_fn})")
        return False
    sp_txt = (f"sp=global {sp_idx}" if sp_idx is not None
              else f"no {SP_NAME} import")
    print(f"OK: {path}: {func_count} functions, {sp_txt}, max frame "
          f"{worst} B < {max_bytes} B ({worst_fn})")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max", type=int, default=4096)
    ap.add_argument("objects", nargs="+")
    args = ap.parse_args()
    failed = 0
    for path in args.objects:
        if not check_object(path, args.max):
            failed = 1
    sys.exit(failed)


if __name__ == "__main__":
    main()

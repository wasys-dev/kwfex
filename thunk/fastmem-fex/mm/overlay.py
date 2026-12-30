#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Apply a CI-only transport overlay to a disposable pinned ABI 10 checkout."""
from pathlib import Path
import os
import subprocess

UPSTREAM_SHA = "242405bba3ba617b63044c03e6d7d8ce53bf82f1"


def replace_once(path: Path, anchor: str, replacement: str) -> None:
    source = path.read_text()
    count = source.count(anchor)
    if count != 1:
        raise SystemExit(f"expected one exact overlay anchor in {path}: {count}")
    path.write_text(source.replace(anchor, replacement, 1))


def main() -> None:
    if len(os.sys.argv) != 3 or os.sys.argv[1] != "cpu":
        raise SystemExit("usage: overlay.py cpu RUNNER_TEMP_UNKERNEL")
    root = Path(os.sys.argv[2]).resolve()
    runner_temp = os.environ.get("RUNNER_TEMP")
    if not runner_temp or not root.is_relative_to(Path(runner_temp).resolve()):
        raise SystemExit("CPU overlay destination must remain under RUNNER_TEMP")
    actual = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
    ).strip()
    if actual != UPSTREAM_SHA:
        raise SystemExit(f"unexpected ABI 10 source pin: {actual}")

    cpu_path = root / "src/emu/kwemu.zig"
    replace_once(
        cpu_path,
        "fn writeHost(self: *Cpu, va: u64, len: u64) core.Error!u64 {",
        "pub fn writeHost(self: *Cpu, va: u64, len: u64) core.Error!u64 {",
    )

    # The normal install step also links kwemu's native test harness. Its
    # unresolved transport symbols are intentionally supplied by the C object
    # appended after this build, so do not install those unrelated harnesses.
    # This affects only the disposable RUNNER_TEMP build graph; the pinned
    # checkout and its upstream build files remain untouched.
    build_path = root / "build.zig"
    replace_once(
        build_path,
        '    for (addHarnesses(b, hl, "kwemu-harness", harness_a64)) |h| b.installArtifact(h);',
        '    _ = addHarnesses(b, hl, "kwemu-harness", harness_a64);',
    )

    ctrl_path = root / "src/x64/ctrl.zig"
    anchor = "pub fn execCpuid(s: c.St) c.Exit {\n"
    hook = """pub fn execCpuid(s: c.St) c.Exit {
    if (!c.smp and s.r.is_compat == 0 and
        s.r.gpr[c.RAX] == 0x40004b57 and s.r.gpr[c.RCX] == 0x4b564b32)
    {
        @import("kwfex_guestva.zig").submit(s);
        return .next;
    }
"""
    replace_once(ctrl_path, anchor, hook)

    (root / "src/x64/kwfex_guestva.zig").write_text(
        (Path(__file__).parent / "kwemu_guestva.zig").read_text()
    )

    kernel_path = root / "js/core/kernel.ts"
    import_anchor = """\t\tconst imports: Record<string, Record<string, unknown>> = {
\t\t\tenv: { memory: this.memory },
\t\t\tunkernel,
\t\t\twasi_snapshot_preview1: this.wasi.imports(),
\t\t};
"""
    import_replacement = import_anchor + """\t\timports.kwfex_fex = {
\t\t\tdispatch: (...args: unknown[]) => {
\t\t\t\tconst fastmemHost = (globalThis as unknown as {
\t\t\t\t\t__kwfexFastmemHost?: { dispatch: (...args: unknown[]) => unknown };
\t\t\t\t}).__kwfexFastmemHost;
\t\t\t\tif (!fastmemHost)
\t\t\t\t\tthrow new Error("kwfex_fex.dispatch host binding is unavailable");
\t\t\t\treturn fastmemHost.dispatch(this.exports, this.memory, ...args);
\t\t\t},
\t\t};
"""
    replace_once(kernel_path, import_anchor, import_replacement)


if __name__ == "__main__":
    main()

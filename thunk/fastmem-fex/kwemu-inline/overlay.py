#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Install the C2 current-CPU adapter in a disposable pinned ABI 10 tree."""

from pathlib import Path
import os
import subprocess
import sys

UPSTREAM_SHA = "242405bba3ba617b63044c03e6d7d8ce53bf82f1"


def replace_once(path: Path, anchor: str, replacement: str) -> None:
    source = path.read_text()
    count = source.count(anchor)
    if count != 1:
        raise SystemExit(f"expected one exact overlay anchor in {path}: {count}")
    path.write_text(source.replace(anchor, replacement, 1))


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: overlay.py RUNNER_TEMP_UNKERNEL")
    root = Path(sys.argv[1]).resolve()
    runner_temp = os.environ.get("RUNNER_TEMP")
    if not runner_temp or not root.is_relative_to(Path(runner_temp).resolve()):
        raise SystemExit("overlay destination must remain under RUNNER_TEMP")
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
    replace_once(
        cpu_path,
        "const invalid_tag = std.math.maxInt(u64);",
        "pub const invalid_tag = std.math.maxInt(u64);",
    )
    replace_once(
        cpu_path,
        "const code_flag: u64 = 1 << 63;",
        "pub const code_flag: u64 = 1 << 63;",
    )

    build_path = root / "build.zig"
    replace_once(
        build_path,
        '    for (addHarnesses(b, hl, "kwemu-harness", harness_a64)) |h| b.installArtifact(h);',
        '    _ = addHarnesses(b, hl, "kwemu-harness", harness_a64);',
    )

    ctrl_path = root / "src/x64/ctrl.zig"
    replace_once(
        ctrl_path,
        "pub fn execCpuid(s: c.St) c.Exit {\n",
        """pub fn execCpuid(s: c.St) c.Error!c.Exit {
    if (!c.smp and s.r.is_compat == 0 and
        s.r.gpr[c.RAX] == 0x40004b57 and s.r.gpr[c.RCX] == 0x4b564b32)
    {
        try @import("kwfex_guestva.zig").submit(s);
        return .next;
    }
""",
    )

    module = Path(__file__).with_name("kwemu_inline_guestva.zig")
    if not module.is_file():
        raise SystemExit(f"C2 adapter module is missing: {module}")
    (root / "src/x64/kwfex_guestva.zig").write_text(module.read_text())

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

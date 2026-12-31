#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Apply the opt-in Wine win32u ABI 10 GuestVA overlay to a disposable
pinned unkernel checkout strictly under RUNNER_TEMP.

THUNK-FAULT-RESTART-1231:
  Intercepts ONLY the private CPUID leaf inside src/x64/decode.zig execInsn
  (which returns c.Error!c.Exit), keeping ctrl.execCpuid untouched so a
  genuine error.PageFault unwinds without advancing RIP and restarts cleanly
  after Linux x86_do_user_fault / handle_mm_fault!
"""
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
    if len(os.sys.argv) != 2:
        raise SystemExit("usage: abi10_overlay.py RUNNER_TEMP_UNKERNEL")
    root = Path(os.sys.argv[1]).resolve()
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
        "inline fn readHost(self: *Cpu, va: u64) core.Error!u64 {",
        "pub inline fn readHost(self: *Cpu, va: u64) core.Error!u64 {",
    )
    replace_once(
        cpu_path,
        "fn writeHost(self: *Cpu, va: u64, len: u64) core.Error!u64 {",
        "pub fn writeHost(self: *Cpu, va: u64, len: u64) core.Error!u64 {",
    )

    build_path = root / "build.zig"
    replace_once(
        build_path,
        '    for (addHarnesses(b, hl, "kwemu-harness", harness_a64)) |h| b.installArtifact(h);',
        '    _ = addHarnesses(b, hl, "kwemu-harness", harness_a64);',
    )

    decode_path = root / "src/x64/decode.zig"
    decode_anchor = "            0xa2 => return ctrl.execCpuid(s),\n"
    decode_hook = """            0xa2 => return if (!c.smp and s.r.is_compat == 0 and
                s.r.gpr[c.RAX] == 0x40004b57 and s.r.gpr[c.RCX] == 0x4b564b32 and
                s.r.gpr[c.RBX] == 4)
                @import("kwfex_wine_gva.zig").submit(s)
            else
                ctrl.execCpuid(s),
"""
    replace_once(decode_path, decode_anchor, decode_hook)

    (root / "src/x64/kwfex_wine_gva.zig").write_text(
        (Path(__file__).parent / "abi10_wine_gva.zig").read_text()
    )

    kernel_path = root / "js/core/kernel.ts"
    import_anchor = """\t\tconst imports: Record<string, Record<string, unknown>> = {
\t\t\tenv: { memory: this.memory },
\t\t\tunkernel,
\t\t\twasi_snapshot_preview1: this.wasi.imports(),
\t\t};
"""
    import_replacement = import_anchor + """\t\timports.kwfex_wine = {
\t\t\tdispatch: (...args: unknown[]) => {
\t\t\t\tconst wineHost = (globalThis as unknown as {
\t\t\t\t\t__kwfexWineBlendHost?: { dispatch: (...args: unknown[]) => unknown };
\t\t\t\t}).__kwfexWineBlendHost;
\t\t\t\tif (!wineHost) return 1n; // FALLBACK_UNSUPPORTED (default OFF)
\t\t\t\treturn wineHost.dispatch(this.exports, this.memory, ...args);
\t\t\t},
\t\t};
"""
    replace_once(kernel_path, import_anchor, import_replacement)


if __name__ == "__main__":
    main()

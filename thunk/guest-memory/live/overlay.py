#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Create test-only overlays in RUNNER_TEMP; never edit pinned checkouts."""
from pathlib import Path
import os
import subprocess
import sys

UPSTREAM_SHA = "242405bba3ba617b63044c03e6d7d8ce53bf82f1"


def require_temp(path: Path) -> Path:
    runner_temp = os.environ.get("RUNNER_TEMP")
    if not runner_temp:
        raise SystemExit("RUNNER_TEMP is required")
    root = Path(runner_temp).resolve()
    resolved = path.resolve()
    if not resolved.is_relative_to(root):
        raise SystemExit("overlay destination must be inside GitHub RUNNER_TEMP")
    return resolved


def verify_upstream(path: Path) -> None:
    head = subprocess.check_output(
        ["git", "-C", str(path), "rev-parse", "HEAD"], text=True
    ).strip()
    if head != UPSTREAM_SHA:
        raise SystemExit(f"unexpected upstream pin: {head}")


def replace_once(path: Path, anchor: str, replacement: str) -> None:
    text = path.read_text()
    count = text.count(anchor)
    if count != 1:
        raise SystemExit(f"expected one overlay anchor in {path}, found {count}")
    path.write_text(text.replace(anchor, replacement, 1))


def overlay_cpu(root: Path) -> None:
    root = require_temp(root)
    verify_upstream(root)
    cpu_path = root / "src/emu/kwemu.zig"
    ctrl_path = root / "src/x64/ctrl.zig"
    write_anchor = "fn writeHost(self: *Cpu, va: u64, len: u64) core.Error!u64 {"
    replace_once(cpu_path, write_anchor, "pub " + write_anchor)

    cpuid_anchor = "pub fn execCpuid(s: c.St) c.Exit {\n"
    dispatch = """    if (!c.smp and s.r.is_compat == 0 and
        s.r.gpr[c.RAX] == 0x40004b57 and s.r.gpr[c.RCX] == 0x4b564b31) {
        @import("kwfex_live.zig").submit(s);
        return .next;
    }
"""
    replace_once(ctrl_path, cpuid_anchor, cpuid_anchor + dispatch)
    (root / "src/x64/kwfex_live.zig").write_text(
        Path(__file__).with_name("cpu_overlay.zig").read_text()
    )


def overlay_icd(source_root: Path, destination: Path) -> None:
    verify_upstream(source_root)
    destination = require_temp(destination)
    destination.mkdir(parents=True, exist_ok=True)
    source = (source_root / "vk/icd/icd.c").read_text()
    helper = Path(__file__).with_name("icd_live_insert.c").read_text()
    anchor = "static void send_diff_range(struct kw_device *d, struct kw_buffer *b, uint64_t lo, uint64_t hi)\n"
    if source.count(anchor) != 1:
        raise SystemExit("pinned ICD send_diff_range anchor changed")
    source = source.replace(anchor, helper + "\n" + anchor, 1)

    scan_anchor = (
        "\tuint8_t *s = m->shadow + b->offset, *t = m->sent + b->offset;\n"
        "\tkw_stats.scan_bytes += hi - lo;"
    )
    scan_replacement = (
        "\tuint8_t *s = m->shadow + b->offset, *t = m->sent + b->offset;\n"
        "\tuint32_t live_scanned = 0;\n"
        "\tint live_equal = kwfex_live_compare(s + lo, t + lo, (size_t)(hi - lo), &live_scanned);\n"
        "\tif (live_equal >= 0) {\n"
        "\t\tkw_stats.scan_bytes += live_scanned;\n"
        "\t\tif (live_equal)\n"
        "\t\t\treturn;\n"
        "\t}\n"
        "\tkw_stats.scan_bytes += hi - lo;"
    )
    if source.count(scan_anchor) != 1:
        raise SystemExit("pinned ICD scan anchor changed")
    source = source.replace(scan_anchor, scan_replacement, 1)
    (destination / "icd.c").write_text(source)


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit("usage: overlay.py cpu TEMP_UPSTREAM | icd UPSTREAM TEMP_DEST")
    if sys.argv[1] == "cpu" and len(sys.argv) == 3:
        overlay_cpu(Path(sys.argv[2]))
    elif sys.argv[1] == "icd" and len(sys.argv) == 4:
        overlay_icd(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        raise SystemExit("invalid overlay arguments")


if __name__ == "__main__":
    main()

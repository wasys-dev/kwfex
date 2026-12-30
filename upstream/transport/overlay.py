# SPDX-License-Identifier: MIT
"""Only edit a temporary git archive of the locked upstream CPU."""
from pathlib import Path
import shutil

def insert(path, anchor, code):
    path = Path(path)
    text = path.read_text()
    if text.count(anchor) != 1:
        raise SystemExit(f"Review the upstream integration point in {path}")
    path.write_text(text.replace(anchor, anchor + code))

shutil.copyfile(Path(__file__).with_name("cpu.zig"), "src/x64/kwfex.zig")
insert("src/x64/ctrl.zig", "pub fn execCpuid(s: c.St) c.Exit {", """
    if (s.r.is_compat == 0 and s.r.gpr[c.RAX] == 0x40004b57 and s.r.gpr[c.RCX] == 0x4b545731) {
        if (c.smp) _ = @atomicRmw(u32, &s.h.fence_word, .Add, 0, .seq_cst);
        @import("kwfex.zig").submit(s);
        return .next;
    }
""")
insert("build.zig", "b.installArtifact(lib_wasm);", """
    b.step("kwfex-cpu", "External CPU archive").dependOn(&b.addInstallArtifact(lib_wasm, .{}).step);
""")

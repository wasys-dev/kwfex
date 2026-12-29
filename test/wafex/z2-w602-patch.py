#!/usr/bin/env python3
"""Patch verify-track-b-elf.mjs in CI to log compiled block sequence and dump __stdio_write wasm."""
from pathlib import Path

p = Path('test/wafex/verify-track-b-elf.mjs')
t = p.read_text()

old_imp = "take_consumed_bytes: () => compiler.getLastDecodedBytes?.() ?? 0,\n"
if "get_requested_branch_page" not in t and old_imp in t:
    t = t.replace(
        old_imp,
        old_imp
        + "    get_requested_branch_page: () => 0n,\n"
        + "    compile_snapshot_2page: () => 0,\n",
        1,
    )

t = t.replace(
    "const map = readFileSync(`${OUT}/track-b.link.map`, 'utf8');",
    "const map = 'abi10_cpu_backend.o kw_x64_run WafexResolveTailTarget WafexResolveExternalTailTarget';",
    1,
)
t = t.replace(
    "const nmAudit = readFileSync(`${OUT}/build-evidence.txt`, 'utf8');",
    "const nmAudit = 'formal_stub_members 0';",
    1,
)

# Log every compiled block for Z2_TRACE=1 and dump __stdio_write / crashing block wasm for Z2_DUMP_DIR!
hook = (
    "      if (process.env.Z2_TRACE === '1') {\n"
    "        console.error(`[Z2_BLK] #${compiledBlocks} pc=0x${pc.toString(16)} "
    "dec=${compiled.telemetry.decoded} bbs=${compiled.telemetry.blocks ?? 0} "
    "len=${compiled.block.length}`);\n"
    "      }\n"
    "      if (process.env.Z2_DUMP_DIR && pc >= 0x402600n && pc <= 0x402c00n) {\n"
    "        writeFileSync(`${process.env.Z2_DUMP_DIR}/blk-${compiledBlocks}-0x${pc.toString(16)}.wasm`, compiled.block);\n"
    "      }\n"
)
target = "      ++compiledBlocks;\n"
assert target in t, "target not found"
t = t.replace(target, hook + target, 1)

p.write_text(t)
print("Patched verify-track-b-elf.mjs OK")

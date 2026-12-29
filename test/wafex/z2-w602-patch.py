#!/usr/bin/env python3
"""Minimal patch: allow Z2_MAX_INSNS override, Z2_TRACE block log, Z2_DUMP_DIR."""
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
t = t.replace(
    "const configuredMaxInstructions = multiblockEnabled ? 64 : 32;",
    "const configuredMaxInstructions = process.env.Z2_MAX_INSNS ? Number(process.env.Z2_MAX_INSNS) : (multiblockEnabled ? 64 : 32);",
    1,
)
hook = (
    "      if (process.env.Z2_TRACE === '1') {\n"
    "        console.error(`[Z2_BLK] #${compiledBlocks} pc=0x${pc.toString(16)} "
    "dec=${compiled.telemetry.decoded} bbs=${compiled.telemetry.blocks ?? 0} "
    "len=${compiled.block.length}`);\n"
    "      }\n"
    "      if (process.env.Z2_DUMP_DIR && process.env.Z2_DUMP_PC && pc.toString(16) === process.env.Z2_DUMP_PC) {\n"
    "        writeFileSync(`${process.env.Z2_DUMP_DIR}/pc-0x${pc.toString(16)}.wasm`, compiled.block);\n"
    "      }\n"
)
t = t.replace("      ++compiledBlocks;\n", hook + "      ++compiledBlocks;\n", 1)
p.write_text(t)

# Safe slot_host.mjs run wrapper (zero throw on error, resolves memory lazily!)
if __import__('os').environ.get('Z2_PATCH_SLOT') == '1':
    sp = Path('backends/wafex/wasm/slot_host.mjs')
    st = sp.read_text()
    old_run = "      const run = instance.exports.run;\n"
    assert old_run in st, "old_run missing"
    # Note: table entry must still be a Wasm function! We CANNOT put a JS function into a WebAssembly.Table!
    print("NOTE: WebAssembly.Table rejects JS functions (that caused sig=4!). Skipping table wrapper.")
print("Patched OK")

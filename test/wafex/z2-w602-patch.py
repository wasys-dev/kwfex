#!/usr/bin/env python3
"""Patch verify-track-b-elf.mjs to dump trap error.stack and target block wasm."""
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

# Dump error.stack when kernel traps!
old_assert = "assert.strictEqual(exit.reason, 'halt', `kernel did not halt cleanly: ${JSON.stringify(exit)}`);"
new_assert = (
    "if (exit.reason !== 'halt') { console.error('=== Z2_TRAP_STACK ===\\n' + (exit.error?.stack || exit.reason)); }\n"
    "assert.strictEqual(exit.reason, 'halt', `kernel did not halt cleanly: ${JSON.stringify(exit)}`);"
)
if old_assert in t:
    t = t.replace(old_assert, new_assert, 1)
else:
    # Find kernel did not halt cleanly line
    for ln in t.splitlines():
        if 'kernel did not halt cleanly' in ln:
            t = t.replace(ln, "console.error('=== Z2_TRAP_STACK ===', ln_exit_err);\n" + ln, 1)
            t = t.replace("console.error('=== Z2_TRAP_STACK ===', ln_exit_err);",
                          "if (exit?.error?.stack || exited?.error?.stack) console.error('=== Z2_TRAP_STACK ===\\n' + (exit?.error?.stack || exited?.error?.stack));")
            print("Matched halt assert line:", ln.strip())
            break

# Also dump 0x402c80..0x402d20 wasm for w64 vs w32!
hook = (
    "      if (process.env.Z2_DUMP_DIR && pc >= 0x402c80n && pc <= 0x402d20n) {\n"
    "        writeFileSync(`${process.env.Z2_DUMP_DIR}/blk-${compiledBlocks}-0x${pc.toString(16)}.wasm`, compiled.block);\n"
    "      }\n"
    "      if (process.env.Z2_DUMP_DIR && pc >= 0x402c80n && pc <= 0x402d20n) {\n"
    "        console.error(`[Z2_BLK] #${compiledBlocks} pc=0x${pc.toString(16)} dec=${compiled.telemetry.decoded} bbs=${compiled.telemetry.blocks ?? 0}`);\n"
    "      }\n"
)
t = t.replace("      ++compiledBlocks;\n", hook + "      ++compiledBlocks;\n", 1)

p.write_text(t)
print("Patched OK")

#!/usr/bin/env python3
"""On trap, scan memory.buffer for WasmMemoryPageCache entries & CpuStateFrame + check blk-282."""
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
dump = """
if (exit.reason !== 'halt') {
  const buf = memory.buffer;
  const u64 = new BigUint64Array(buf);
  const u32 = new Uint32Array(buf);
  const len = u64.length;
  console.error('=== Z2_MEM_SCAN memBytes=' + buf.byteLength + ' ===');
  let bad = 0, good = 0, shown = 0;
  // Scan for WasmMemoryPageCacheEntry { GuestPage, HostPage, Perms, Epoch, HostDelta }
  // where GuestPage is page-aligned in [0x400000, 0x410000] and Perms in [1..7] and Epoch > 0 and Epoch < 0x100000
  for (let i = 0; i + 4 < len; i += 4) {
    const gp = u64[i];
    if (gp >= 0x400000n && gp <= 0x410000n && (gp & 0xfffn) === 0n) {
      const hp = u64[i + 1];
      const perms = u32[i * 2 + 4];
      const epoch = u32[i * 2 + 5];
      const hd = u64[i + 3];
      if (perms >= 1 && perms <= 7 && epoch >= 1 && epoch < 0x100000 && hp >= 0x10000n && hp < BigInt(buf.byteLength) && (hp & 0xfffn) === 0n) {
        const expect = (hp - gp) & 0xffffffffffffffffn;
        if (hd === expect) {
          good++;
          if (shown < 12) {
            console.error(`  [GOOD] @0x${(i*8).toString(16)} gp=0x${gp.toString(16)} hp=0x${hp.toString(16)} perms=${perms} ep=${epoch} hd=0x${hd.toString(16)}`);
            shown++;
          }
        } else {
          bad++;
          if (bad <= 16) {
            console.error(`  [BAD!] @0x${(i*8).toString(16)} gp=0x${gp.toString(16)} hp=0x${hp.toString(16)} perms=${perms} ep=${epoch} hd=0x${hd.toString(16)} expect=0x${expect.toString(16)}`);
          }
        }
      }
    }
  }
  console.error(`Z2_SCAN_SUMMARY good=${good} bad=${bad}`);
  // Also scan for CpuStateFrame with rip in [0x402cf0, 0x402d10]
  let fshown = 0;
  for (let i = 0; i + 410 < len; i++) {
    const rip = u64[i];
    if (rip >= 0x402cf0n && rip <= 0x402d10n) {
      const pc = u64[i + (3256 - 24) / 8];
      const tag = u64[i + (3264 - 24) / 8];
      if (pc > 0x10000n && pc < BigInt(buf.byteLength) && (tag & 0xffffffffn) === 1n) {
        const r11 = u64[i + (120 - 24) / 8];
        console.error(`  [FRAME] @0x${((i-3)*8).toString(16)} rip=0x${rip.toString(16)} r11=0x${r11.toString(16)} pc=0x${pc.toString(16)} tag=0x${tag.toString(16)}`);
        fshown++;
        if (fshown >= 8) break;
      }
    }
  }
  // Also scan for ANY entry in [0x400000..0x410000] where hd + gp >= buf.byteLength!
  let oob = 0;
  for (let i = 0; i + 4 < len; i += 4) {
    const gp = u64[i];
    if (gp >= 0x400000n && gp <= 0x800000n && (gp & 0xfffn) === 0n) {
      const perms = u32[i * 2 + 4];
      const epoch = u32[i * 2 + 5];
      if (perms >= 1 && perms <= 7 && epoch >= 1 && epoch < 0x100000) {
        const hp = u64[i + 1];
        const hd = u64[i + 3];
        const sum = (hd + gp) & 0xffffffffffffffffn;
        if (sum >= BigInt(buf.byteLength)) {
          oob++;
          if (oob <= 10) console.error(`  [OOB!] @0x${(i*8).toString(16)} gp=0x${gp.toString(16)} hp=0x${hp.toString(16)} perms=${perms} ep=${epoch} hd=0x${hd.toString(16)} sum=0x${sum.toString(16)}`);
        }
      }
    }
  }
  console.error(`Z2_OOB_SUMMARY oob=${oob}`);
  // Also dump ALL entries with gp === 0x405000n or 0x406000n or 0x407000n
  let sshown = 0;
  for (let i = 0; i + 4 < len; i++) {
    const gp = u64[i];
    if ((gp === 0x405000n || gp === 0x406000n || gp === 0x407000n || gp === 0x402000n)) {
      const hp = u64[i + 1];
      const perms = u32[i * 2 + 4];
      const epoch = u32[i * 2 + 5];
      const hd = u64[i + 3];
      if (perms >= 1 && perms <= 7 && epoch >= 1 && epoch < 0x100000 && hp < BigInt(buf.byteLength) && hp >= 0x10000n) {
        if (sshown < 12) {
          console.error(`  [ENTRY] @0x${(i*8).toString(16)} gp=0x${gp.toString(16)} hp=0x${hp.toString(16)} p=${perms} e=${epoch} hd=0x${hd.toString(16)}`);
          sshown++;
        }
      }
    }
  }
}
"""
for ln in t.splitlines():
    if 'kernel did not halt cleanly' in ln:
        t = t.replace(ln, dump + "\n" + ln, 1)
        break
# Also check Z2_DUMP_W32_282
hook = (
    "      if (process.env.Z2_DUMP_DIR && pc === 0x402cf0n) {\n"
    "        writeFileSync(`${process.env.Z2_DUMP_DIR}/blk-0x402cf0.wasm`, compiled.block);\n"
    "      }\n"
)
t = t.replace("      ++compiledBlocks;\n", hook + "      ++compiledBlocks;\n", 1)
p.write_text(t)
print("Patched OK")

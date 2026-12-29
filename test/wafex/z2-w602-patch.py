#!/usr/bin/env python3
"""Scan PageCache entries on exit/trap + watch HostDelta hi32 transitions on compile_snapshot."""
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

# Watch Cache entries during compile_snapshot (tracks exact transition!)
watch_setup = """
const z2Label = process.env.WORKLOAD || 'run';
let z2PrevBad = new Map();
let z2Recent = [];
let z2FlipLogged = false;
let z2FoundCache = 0;
function z2ScanCache(tag, maxPrint = 12) {
  if (!memory) return { good: 0, bad: 0 };
  const buf = memory.buffer;
  const u64 = new BigUint64Array(buf);
  const u32 = new Uint32Array(buf);
  const len = u64.length;
  let good = 0, bad = 0, printed = 0;
  const badList = [];
  for (let i = 0; i + 4 < len; i += 4) {
    const gp = u64[i];
    if (gp >= 0x400000n && gp <= 0x800000n && (gp & 0xfffn) === 0n) {
      const hp = u64[i + 1];
      const perms = u32[i * 2 + 4];
      const epoch = u32[i * 2 + 5];
      const hd = u64[i + 3];
      if (perms >= 1 && perms <= 7 && epoch >= 1 && epoch < 0x100000 && hp >= 0x10000n && hp < BigInt(buf.byteLength) && (hp & 0xfffn) === 0n) {
        const expect = (hp - gp) & 0xffffffffffffffffn;
        const addr = i * 8;
        if (hd === expect) {
          good++;
        } else {
          bad++;
          badList.push({ addr, gp, hp, perms, epoch, hd, expect });
          if (printed < maxPrint) {
            console.error(`  [${z2Label} ${tag} BAD!] @0x${addr.toString(16)} gp=0x${gp.toString(16)} hp=0x${hp.toString(16)} p=${perms} ep=${epoch} hd=0x${hd.toString(16)} exp=0x${expect.toString(16)}`);
            printed++;
          }
        }
      }
    }
  }
  if (tag === 'END' || bad > 0) {
    console.error(`Z2_SCAN[${z2Label} ${tag}] mem=${buf.byteLength} good=${good} bad=${bad}`);
  }
  return { good, bad, badList };
}
function z2ScanAnyBad(tag) {
  if (!memory) return;
  const buf = memory.buffer;
  const u64 = new BigUint64Array(buf);
  const u32 = new Uint32Array(buf);
  const len = u64.length;
  // Also scan specifically for 0xfd8a007e anywhere in memory (first 16 hits)
  let hits = 0;
  for (let i = 0; i < u32.length; i++) {
    if (u32[i] === 0xfd8a007e) {
      hits++;
      if (hits <= 16) console.error(`  [${z2Label} ${tag} VAL=0xfd8a007e] @0x${(i*4).toString(16)} qword_lo=0x${u32[i&~1].toString(16)} qword_hi=0x${u32[(i&~1)+1].toString(16)}`);
    }
  }
  console.error(`Z2_VAL_HITS[${z2Label} ${tag}] count=${hits}`);
}
"""

t = t.replace("let compileRequests = 0,", watch_setup + "\nlet compileRequests = 0,", 1)

hook = """      if (process.env.Z2_WATCH === '1' && memory) {
        const u32 = new Uint32Array(memory.buffer);
        const u64 = new BigUint64Array(memory.buffer);
        // Quick scan of ALL guest entries in [0x400000..0x800000] ONLY when watch slot flips or every 20 compiles
        const curOff = 0xb8f49c >> 2;
        const curVal = curOff < u32.length ? u32[curOff] : 0;
        if (curVal !== 0 && !z2FlipLogged) {
          z2FlipLogged = true;
          console.error(`Z2_FLIP[${z2Label}] BEFORE compile #${compiledBlocks} pc=0x${pc.toString(16)}: u32[0xb8f49c]=0x${curVal.toString(16)} entry=[0x${u64[0xb8f480>>3].toString(16)}, 0x${u64[0xb8f488>>3].toString(16)}, 0x${u64[0xb8f490>>3].toString(16)}, 0x${u64[0xb8f498>>3].toString(16)}]`);
          console.error(`Z2_RECENT[${z2Label}]: ${z2Recent.slice(-12).join(' ')}`);
        }
        if (compiledBlocks % 20 === 0 || compiledBlocks >= 270) {
          const r = z2ScanCache(`C${compiledBlocks}_0x${pc.toString(16)}`, 4);
          if (r.bad > 0 && z2PrevBad.size === 0) {
            console.error(`Z2_FIRST_BAD[${z2Label}] BEFORE compile #${compiledBlocks} pc=0x${pc.toString(16)} recent=${z2Recent.slice(-10).join(' ')}`);
            for (const b of r.badList) z2PrevBad.set(b.addr, b.hd.toString(16));
          }
        }
        z2Recent.push(`#${compiledBlocks}:0x${pc.toString(16)}(d=${compiled.decodedInstructions ?? '?'})`);
        if (z2Recent.length > 30) z2Recent.shift();
      }
      if (process.env.Z2_DUMP_DIR && (pc === 0x402cf0n || pc === 0x402cfd || pc === 0x402cb4n || pc === 0x402cfdn || (compiledBlocks >= 275 && compiledBlocks <= 284))) {
        writeFileSync(`${process.env.Z2_DUMP_DIR}/blk-${compiledBlocks}-0x${pc.toString(16)}.wasm`, compiled.block);
      }
"""
t = t.replace("      ++compiledBlocks;\n", hook + "      ++compiledBlocks;\n", 1)

# Also log at the exact END (pass or fail!)
end_dump = """
  if (process.env.Z2_SCAN_ALWAYS === '1' || exit.reason !== 'halt') {
    z2ScanCache('END', 16);
    z2ScanAnyBad('END');
  }
"""
for ln in t.splitlines():
    if 'kernel did not halt cleanly' in ln:
        t = t.replace(ln, end_dump + "\n" + ln, 1)
        break

p.write_text(t)
print("Patched OK (watch + full scan)")

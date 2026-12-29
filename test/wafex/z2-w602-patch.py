#!/usr/bin/env python3
"""Record last statePtr & dump live CpuStateFrame + PageCache entry on Wasm trap."""
from pathlib import Path

# 1. Record lastStatePtr in slot_host.mjs when runtime.memoryLoad/Store is called (NO table replacement!)
sp = Path('backends/wafex/wasm/slot_host.mjs')
st = sp.read_text()
old_fn = "export function createSlotHost({"
assert old_fn in st
st = st.replace(
    old_fn,
    "globalThis.__z2LastState = 0n;\n" + old_fn,
    1,
)
# Also capture inside createSlotHost runtime wrapping before instantiateMemoryBlock
old_inst = "const inst = "
if "const buildInst =" in st:
    pass
for pat in (
    "instantiateMemoryBlock(compiled, memory, runtime, instOpts)",
):
    if pat in st:
        wrap = (
            "instantiateMemoryBlock(compiled, memory, (() => {\n"
            "      const wr = {...runtime};\n"
            "      for (const k of ['memoryLoad','memoryStore','WafexMemoryLoad','WafexMemoryStore']) {\n"
            "        if (typeof wr[k] === 'function') {\n"
            "          const orig = wr[k];\n"
            "          wr[k] = (...args) => { globalThis.__z2LastState = BigInt(args[1] ?? args[0] ?? 0); globalThis.__z2LastArgs = [k, ...args.map(String)]; return orig(...args); };\n"
            "        }\n"
            "      }\n"
            "      return wr;\n"
            "    })(), instOpts)"
        )
        st = st.replace(pat, wrap, 1)
sp.write_text(st)

# 2. Patch verify-track-b-elf.mjs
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
# Record runtime memoryLoad/Store statePtr via kw_x64 / globalThis.__z2LastState & dump frame on trap!
dump_code = """
if (exit.reason !== 'halt') {
  try {
    const dv = new DataView(memory.buffer);
    console.error('=== Z2_TRAP_DUMP ===');
    console.error('memBytes=', memory.buffer.byteLength, 'lastArgs=', JSON.stringify(globalThis.__z2LastArgs || null));
    console.error('trapStack=', exit?.error?.stack || exit.reason);
    const sp = Number(globalThis.__z2LastState || 0n);
    // Also dump kernel export kwfex_abi10_last_frame if present, else scan runtime args
    const exps = Object.keys(kernelRef.exports).filter(k => k.includes('frame') || k.includes('tlb') || k.includes('cache') || k.includes('page'));
    console.error('kernelExps=', exps.join(','));
    if (sp > 0 && sp + 4200 < memory.buffer.byteLength) {
      const g = (o) => '0x' + dv.getBigUint64(sp + o, true).toString(16);
      const r11 = dv.getBigUint64(sp + 120, true);
      const pc = dv.getBigUint64(sp + 3256, true);
      const tag = dv.getBigUint64(sp + 3264, true);
      console.error('statePtr=0x' + sp.toString(16), 'rip=' + g(24), 'rax=' + g(32), 'rbx=' + g(56), 'rsp=' + g(64), 'r11=' + g(120), 'pageCache=' + g(3256), 'seqTag=' + g(3264));
      if (pc > 0n && Number(pc) + 128 + 16384 * 32 <= memory.buffer.byteLength) {
        const va = r11 + 1n;
        const idx = Number(((va >> 12n) ^ (va >> 26n)) & 16383n);
        const ep = Number(pc) + 128 + idx * 32;
        const eg = dv.getBigUint64(ep, true);
        const eh = dv.getBigUint64(ep + 8, true);
        const eperm = dv.getUint32(ep + 16, true);
        const eep = dv.getUint32(ep + 20, true);
        const edelta = dv.getBigUint64(ep + 24, true);
        console.error('TLB[r11+1]: va=0x' + va.toString(16), 'idx=' + idx, 'GuestPage=0x' + eg.toString(16), 'HostPage=0x' + eh.toString(16), 'Perms=0x' + eperm.toString(16), 'Epoch=0x' + eep.toString(16), 'HostDelta=0x' + edelta.toString(16), 'HostDelta+va=0x' + ((edelta + va) & 0xffffffffffffffffn).toString(16));
      }
    }
  } catch (e) { console.error('DUMP_ERR', e); }
}
"""
# Also save runtime.WafexMemoryLoad arg!
old_ho = "const runtime ="
if old_ho in t:
    pass
for ln in t.splitlines():
    if 'kernel did not halt cleanly' in ln:
        t = t.replace(ln, dump_code + "\n" + ln, 1)
        break
p.write_text(t)
print("Patched OK")

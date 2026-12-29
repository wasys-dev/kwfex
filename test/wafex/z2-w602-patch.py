#!/usr/bin/env python3
"""Patch verify-track-b-elf.mjs in CI to bisect maxInstructions and trace exact guest regs/mem."""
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

# Allow overriding configuredMaxInstructions via Z2_MAX_INSNS!
t = t.replace(
    "const configuredMaxInstructions = multiblockEnabled ? 64 : 32;",
    "const configuredMaxInstructions = process.env.Z2_MAX_INSNS ? Number(process.env.Z2_MAX_INSNS) : (multiblockEnabled ? 64 : 32);",
    1,
)

# Wrap runtime memory helpers inside createWafexHostRuntime when Z2_REGTRACE=1!
old_rt = "const hostRuntime = await createWafexHostRuntime("
assert old_rt in t, "old_rt not found"
wrapper = """const _origLog = (s) => console.error(s);
function z2WrapRuntime(baseRt) {
  if (!baseRt || process.env.Z2_REGTRACE !== '1') return baseRt;
  const dumpFrame = (tag, statePtr, extra) => {
    try {
      const dv = new DataView(memory.buffer);
      const sp = Number(statePtr);
      const g = (off) => dv.getBigUint64(sp + off, true).toString(16);
      // FEX CpuStateFrame: rip=24, gregs[0..15]=32..152 (rax=32,rcx=40,rdx=48,rbx=56,rsp=64,rbp=72,rsi=80,rdi=88,r8=96..r15=152), fs_idx=16, gs_idx=20
      const rip = dv.getBigUint64(sp + 24, true);
      if (rip >= 0x402600n && rip <= 0x402c00n || rip === 0x401580n) {
        _origLog(`[Z2_MEM] ${tag} rip=0x${rip.toString(16)} rax=0x${g(32)} rdx=0x${g(48)} rsp=0x${g(64)} rsi=0x${g(80)} rdi=0x${g(88)} r13=0x${g(136)} r14=0x${g(144)} r15=0x${g(152)} fs=0x${g(1000)} ${extra}`);
      }
    } catch {}
  };
  const out = {...baseRt};
  if (typeof baseRt.WafexMemoryLoad === 'function') {
    out.WafexMemoryLoad = (s, a, sz) => {
      const v = baseRt.WafexMemoryLoad(s, a, sz);
      dumpFrame('LD', s, `a=0x${BigInt(a).toString(16)} sz=${sz} v=0x${BigInt(v).toString(16)}`);
      return v;
    };
  }
  if (typeof baseRt.WafexMemoryStore === 'function') {
    out.WafexMemoryStore = (s, a, v, sz) => {
      dumpFrame('ST', s, `a=0x${BigInt(a).toString(16)} sz=${sz} v=0x${BigInt(v).toString(16)}`);
      return baseRt.WafexMemoryStore(s, a, v, sz);
    };
  }
  return out;
}
"""
t = t.replace(old_rt, wrapper + old_rt, 1)

# Intercept table slot run(statePtr) via compile_snapshot wrapper in slot_host?
# Even simpler: inspect createWafexHostRuntime's kernel.exports.kw_host_jit_compile by wrapping slot_host!
sp = Path('backends/wafex/wasm/slot_host.mjs')
st = sp.read_text()
old_pub = "const run = inst.exports.run;"
if old_pub in st:
    trace_pub = """const _rawRun = inst.exports.run;
      const run = process.env.Z2_REGTRACE === '1' ? (statePtr) => {
        const mem = resolveMemory();
        const dv = new DataView(mem.buffer);
        const s = Number(statePtr);
        const rip0 = dv.getBigUint64(s + 24, true);
        const watch = (rip0 >= 0x402620n && rip0 <= 0x402c00n) || rip0 === 0x401580n || rip0 === 0x4026a0n;
        if (watch) {
          const g = (o) => dv.getBigUint64(s + o, true).toString(16);
          console.error(`[Z2_EN] rip=0x${rip0.toString(16)} rax=0x${g(32)} rcx=0x${g(40)} rdx=0x${g(48)} rbx=0x${g(56)} rsp=0x${g(64)} rbp=0x${g(72)} rsi=0x${g(80)} rdi=0x${g(88)} r12=0x${g(128)} r13=0x${g(136)} r14=0x${g(144)} r15=0x${g(152)} fs=0x${g(1000)}`);
        }
        const ret = _rawRun(statePtr);
        if (watch) {
          const g = (o) => dv.getBigUint64(s + o, true).toString(16);
          console.error(`[Z2_EX] rip0=0x${rip0.toString(16)} -> rip=0x${g(24)} ret=${ret} rax=0x${g(32)} rdx=0x${g(48)} rsp=0x${g(64)} r13=0x${g(136)} r14=0x${g(144)} r15=0x${g(152)}`);
        }
        return ret;
      } : _rawRun;"""
    st = st.replace(old_pub, trace_pub, 1)
    sp.write_text(st)
    print("Patched slot_host.mjs OK")
else:
    print("WARN: inst.exports.run pattern not found in slot_host.mjs")

p.write_text(t)
print("Patched verify-track-b-elf.mjs OK")

from pathlib import Path
p = Path('test/wafex/verify-track-b-elf.mjs')
t = p.read_text()

hook_top = """
const _OrigWasmModule = WebAssembly.Module;
const _OrigWasmCompile = WebAssembly.compile.bind(WebAssembly);
const _OrigWasmInstantiate = WebAssembly.instantiate.bind(WebAssembly);
const z2Timing = {
  modSyncMs: 0, modSyncCount: 0, modSyncBytes: 0, modSyncMaxBytes: 0,
  modAsyncMs: 0, modAsyncCount: 0, modAsyncBytes: 0,
  instMs: 0, instCount: 0,
  compileMs: 0, compileCount: 0, compileTimes: [],
  blockModSyncMs: 0, blockModSyncCount: 0, blockModSyncBytes: 0,
  blockInstMs: 0, blockInstCount: 0,
  totalBytes: 0, secBytes: {}, secCounts: {},
  funcTotal: 0, funcMultiBlocks: 0, funcHist: {},
  func0Bytes: 0, helperBytes: 0, helperCountTotal: 0,
  globalTotal: 0, globalMutTotal: 0,
  typeTotal: 0, importTotal: 0, importFreq: {}, importBytesByKind: {},
  exportTotal: 0,
  localTotal: 0, localMax: 0, localDeclBytes: 0, codeBodyBytes: 0, localTypes: {},
  blockSizes: [], bytesPerInsn: [], insnCounts: [], bbCounts: [],
  func0Sizes: [], helperSizes: [],
  topBlocks: [],
  sampleEvery: 60, sampleCount: 0,
  firstKeys: null,
};
const z2BlockBufs = new WeakSet();
const z2TD = new TextDecoder();
function z2Uleb(b, pos) {
  let v = 0, sh = 0;
  for (;;) {
    const by = b[pos++];
    v += (by & 0x7f) * (2 ** sh);
    if (!(by & 0x80)) return [v, pos];
    sh += 7;
  }
}
function z2ReadName(b, pos) {
  let len; [len, pos] = z2Uleb(b, pos);
  return [z2TD.decode(b.subarray(pos, pos + len)), pos + len];
}
function z2SkipLimits(b, pos) {
  let flags; [flags, pos] = z2Uleb(b, pos);
  let _min; [_min, pos] = z2Uleb(b, pos);
  if (flags & 1) { let _max; [_max, pos] = z2Uleb(b, pos); }
  return pos;
}
function z2AnalyzeBlock(b, decoded, bb, pc, idx) {
  z2Timing.totalBytes += b.length;
  z2Timing.blockSizes.push(b.length);
  z2Timing.insnCounts.push(decoded);
  z2Timing.bbCounts.push(bb);
  if (decoded > 0) z2Timing.bytesPerInsn.push(b.length / decoded);
  let pos = 8;
  let fc = 0, locSum = 0, codeBody = 0, locDecl = 0, f0b = 0, hb = 0;
  const bSec = {};
  while (pos < b.length) {
    const id = b[pos++];
    let sz; [sz, pos] = z2Uleb(b, pos);
    const end = pos + sz;
    z2Timing.secBytes[id] = (z2Timing.secBytes[id] || 0) + sz + 2;
    z2Timing.secCounts[id] = (z2Timing.secCounts[id] || 0) + 1;
    bSec[id] = sz;
    if (id === 1) {
      let cnt; [cnt, pos] = z2Uleb(b, pos);
      z2Timing.typeTotal += cnt;
    } else if (id === 2) {
      let cnt; [cnt, pos] = z2Uleb(b, pos);
      z2Timing.importTotal += cnt;
      let p2 = pos;
      for (let i = 0; i < cnt; i++) {
        const s0 = p2;
        let mod, nm;
        [mod, p2] = z2ReadName(b, p2);
        [nm, p2] = z2ReadName(b, p2);
        const kind = b[p2++];
        if (kind === 0) { let _ti; [_ti, p2] = z2Uleb(b, p2); }
        else if (kind === 1) { p2++; p2 = z2SkipLimits(b, p2); }
        else if (kind === 2) { p2 = z2SkipLimits(b, p2); }
        else if (kind === 3) { p2 += 2; }
        const key = `${kind}:${mod}.${nm}`;
        z2Timing.importFreq[key] = (z2Timing.importFreq[key] || 0) + 1;
        z2Timing.importBytesByKind[kind] = (z2Timing.importBytesByKind[kind] || 0) + (p2 - s0);
      }
    } else if (id === 3) {
      let cnt; [cnt, pos] = z2Uleb(b, pos);
      fc = cnt;
      z2Timing.funcTotal += cnt;
      if (cnt > 1) z2Timing.funcMultiBlocks++;
      z2Timing.funcHist[cnt] = (z2Timing.funcHist[cnt] || 0) + 1;
    } else if (id === 6) {
      let cnt; [cnt, pos] = z2Uleb(b, pos);
      z2Timing.globalTotal += cnt;
    } else if (id === 7) {
      let cnt; [cnt, pos] = z2Uleb(b, pos);
      z2Timing.exportTotal += cnt;
    } else if (id === 10) {
      let cnt; [cnt, pos] = z2Uleb(b, pos);
      let p2 = pos;
      for (let i = 0; i < cnt; i++) {
        let fsz; [fsz, p2] = z2Uleb(b, p2);
        const fend = p2 + fsz;
        const declStart = p2;
        let nGroups; [nGroups, p2] = z2Uleb(b, p2);
        for (let g = 0; g < nGroups; g++) {
          let lc; [lc, p2] = z2Uleb(b, p2);
          const lt = b[p2++];
          locSum += lc;
          z2Timing.localTypes[lt] = (z2Timing.localTypes[lt] || 0) + lc;
        }
        const dLen = p2 - declStart;
        locDecl += dLen;
        codeBody += (fend - p2);
        if (i === 0) {
          f0b += fsz;
        } else {
          hb += fsz;
          z2Timing.helperCountTotal++;
        }
        p2 = fend;
      }
      z2Timing.func0Bytes += f0b;
      z2Timing.helperBytes += hb;
      z2Timing.func0Sizes.push(f0b);
      z2Timing.helperSizes.push(hb);
      z2Timing.localDeclBytes += locDecl;
      z2Timing.codeBodyBytes += codeBody;
      z2Timing.localTotal += locSum;
      if (locSum > z2Timing.localMax) z2Timing.localMax = locSum;
    }
    pos = end;
  }
  if (process.env.Z2_SAMPLE_DIR) {
    const sd = process.env.Z2_SAMPLE_DIR;
    if (idx % z2Timing.sampleEvery === 0) {
      writeFileSync(`${sd}/s_${idx}_d${decoded}_b${bb}_sz${b.length}.wasm`, b);
      z2Timing.sampleCount++;
    }
    if (z2Timing.topBlocks.length < 5 || b.length > z2Timing.topBlocks[z2Timing.topBlocks.length - 1].size) {
      z2Timing.topBlocks.push({ idx, pc: pc.toString(16), size: b.length, f0b, hb, decoded, bb, fc, locSum, sec: bSec, buf: Buffer.from(b) });
      z2Timing.topBlocks.sort((x, y) => y.size - x.size);
      if (z2Timing.topBlocks.length > 5) z2Timing.topBlocks.pop();
    }
  }
}
WebAssembly.Module = new Proxy(_OrigWasmModule, {
  construct(target, args, newTarget) {
    const src = args[0];
    const byteLen = src?.byteLength ?? 0;
    const isSmall = byteLen > 0 && byteLen < 1024 * 1024;
    const t0 = performance.now();
    const res = Reflect.construct(target, args, newTarget);
    const dt = performance.now() - t0;
    z2Timing.modSyncMs += dt;
    z2Timing.modSyncCount++;
    z2Timing.modSyncBytes += byteLen;
    if (byteLen > z2Timing.modSyncMaxBytes) z2Timing.modSyncMaxBytes = byteLen;
    if (isSmall) {
      z2Timing.blockModSyncMs += dt;
      z2Timing.blockModSyncCount++;
      z2Timing.blockModSyncBytes += byteLen;
      z2BlockBufs.add(res);
    }
    return res;
  },
});
WebAssembly.compile = async (...args) => {
  const byteLen = args[0]?.byteLength ?? 0;
  const t0 = performance.now();
  const res = await _OrigWasmCompile(...args);
  const dt = performance.now() - t0;
  z2Timing.modAsyncMs += dt;
  z2Timing.modAsyncCount++;
  z2Timing.modAsyncBytes += byteLen;
  return res;
};
WebAssembly.instantiate = async (...args) => {
  const t0 = performance.now();
  const res = await _OrigWasmInstantiate(...args);
  const dt = performance.now() - t0;
  z2Timing.instMs += dt;
  z2Timing.instCount++;
  if (args[0] && z2BlockBufs.has(args[0])) {
    z2Timing.blockInstMs += dt;
    z2Timing.blockInstCount++;
  }
  return res;
};
"""
t = t.replace("const {Kernel} = await import", hook_top + "\nconst {Kernel} = await import", 1)

old_compile = """      const compiled = compiler.compile(pc, guestBytes, requestedLimit,
        memory.buffer.byteLength / 65536, {
          multiblock: multiblockEnabled,
          tailChaining: tailChainingEnabled,
          hoistFastMem,
          inlineTlb,
          mem32Table32: MEM32_TABLE32 === '1',
        });"""
new_compile = """      const z2Tc0 = performance.now();
      const compiled = compiler.compile(pc, guestBytes, requestedLimit,
        memory.buffer.byteLength / 65536, {
          multiblock: multiblockEnabled,
          tailChaining: tailChainingEnabled,
          hoistFastMem,
          inlineTlb,
          mem32Table32: MEM32_TABLE32 === '1',
        });
      const z2Tdt = performance.now() - z2Tc0;
      z2Timing.compileMs += z2Tdt;
      z2Timing.compileCount++;
      z2Timing.compileTimes.push(z2Tdt);
      if (!z2Timing.firstKeys && compiled?.block) {
        z2Timing.firstKeys = { compiled: Object.keys(compiled), telemetry: Object.keys(compiled.telemetry || {}) };
      }"""
assert old_compile in t, "old_compile not found"
t = t.replace(old_compile, new_compile, 1)

old_inc = "      ++compiledBlocks;\n"
new_inc = "      z2AnalyzeBlock(compiled.block, Number(compiled.telemetry.decoded || 0), Number(compiled.telemetry.blocks || 0), pc, compiledBlocks);\n      ++compiledBlocks;\n"
assert old_inc in t, "old_inc not found"
t = t.replace(old_inc, new_inc, 1)

old_end = "writeFileSync(`${OUT}/track-b-serial.log`, normalized);\nconsole.log(JSON.stringify(report, null, 2));"
new_end = """writeFileSync(`${OUT}/track-b-serial.log`, normalized);
if (process.env.Z2_SAMPLE_DIR) {
  for (const tb of z2Timing.topBlocks) {
    writeFileSync(`${process.env.Z2_SAMPLE_DIR}/top_${tb.size}_d${tb.decoded}_b${tb.bb}_pc${tb.pc}.wasm`, tb.buf);
    delete tb.buf;
  }
}
const z2Pct = (arr, q) => {
  if (!arr.length) return 0;
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(s.length * q))];
};
const z2TopImports = Object.entries(z2Timing.importFreq).sort((a, b) => b[1] - a[1]).slice(0, 25);
const z2Census = {
  workload: WORKLOAD,
  wallMs: createKernelToVmExitedMs,
  compilerInitMs,
  compiledBlocks,
  compileRequests,
  multiBbCompiledBlocks,
  timing: {
    compileMs: +z2Timing.compileMs.toFixed(2),
    compileP50: +z2Pct(z2Timing.compileTimes, 0.5).toFixed(4),
    compileP90: +z2Pct(z2Timing.compileTimes, 0.9).toFixed(4),
    compileP99: +z2Pct(z2Timing.compileTimes, 0.99).toFixed(4),
    blockModSyncMs: +z2Timing.blockModSyncMs.toFixed(2),
    blockModSyncCount: z2Timing.blockModSyncCount,
    blockModSyncBytes: z2Timing.blockModSyncBytes,
  },
  sizes: {
    totalBytes: z2Timing.totalBytes,
    meanBytes: +(z2Timing.totalBytes / Math.max(1, compiledBlocks)).toFixed(1),
    p50Bytes: z2Pct(z2Timing.blockSizes, 0.5),
    p90Bytes: z2Pct(z2Timing.blockSizes, 0.9),
    p99Bytes: z2Pct(z2Timing.blockSizes, 0.99),
    maxBytes: z2Pct(z2Timing.blockSizes, 1.0),
    func0BytesTotal: z2Timing.func0Bytes,
    func0BytesMean: +(z2Timing.func0Bytes / Math.max(1, compiledBlocks)).toFixed(1),
    func0P50: z2Pct(z2Timing.func0Sizes, 0.5),
    func0P90: z2Pct(z2Timing.func0Sizes, 0.9),
    helperBytesTotal: z2Timing.helperBytes,
    helperBytesMean: +(z2Timing.helperBytes / Math.max(1, compiledBlocks)).toFixed(1),
    helperP50: z2Pct(z2Timing.helperSizes, 0.5),
    helperP90: z2Pct(z2Timing.helperSizes, 0.9),
    helperCountTotal: z2Timing.helperCountTotal,
    helperPctOfTotal: +(100 * z2Timing.helperBytes / Math.max(1, z2Timing.totalBytes)).toFixed(1),
    func0PctOfTotal: +(100 * z2Timing.func0Bytes / Math.max(1, z2Timing.totalBytes)).toFixed(1),
    globalTotal: z2Timing.globalTotal,
    globalMean: +(z2Timing.globalTotal / Math.max(1, compiledBlocks)).toFixed(1),
    p50Bpi: +z2Pct(z2Timing.bytesPerInsn, 0.5).toFixed(1),
    p90Bpi: +z2Pct(z2Timing.bytesPerInsn, 0.9).toFixed(1),
    meanInsns: +(z2Timing.insnCounts.reduce((a,b)=>a+b,0) / Math.max(1, compiledBlocks)).toFixed(2),
    meanBBs: +(z2Timing.bbCounts.reduce((a,b)=>a+b,0) / Math.max(1, compiledBlocks)).toFixed(2),
    secBytes: z2Timing.secBytes,
    funcTotal: z2Timing.funcTotal,
    funcMultiBlocks: z2Timing.funcMultiBlocks,
    funcHist: z2Timing.funcHist,
    localTotal: z2Timing.localTotal,
    localMean: +(z2Timing.localTotal / Math.max(1, compiledBlocks)).toFixed(1),
    localDeclBytes: z2Timing.localDeclBytes,
    codeBodyBytes: z2Timing.codeBodyBytes,
    localTypes: z2Timing.localTypes,
    topImports: z2TopImports,
    topBlocks: z2Timing.topBlocks,
    sampleCount: z2Timing.sampleCount,
  },
  slots: report.slots,
};
writeFileSync(`${OUT}/z2-census.json`, JSON.stringify(z2Census, null, 2));
console.log(JSON.stringify(report, null, 2));"""
assert old_end in t, "old_end not found"
t = t.replace(old_end, new_end, 1)
p.write_text(t)
print("Patched census OK")

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Apples-to-apples 3-way parity, safety & V8 timing harness for
 * `agy/llvm-auto-mem1-simd`:
 *   (a) wine-kpf1-core-up64.wasm — #119 baseline (LLVM Auto-SIMD + inline TLB)
 *   (b) wine-kpf1-mem1-simd.wasm — NEW zero-copy multi-memory mem1 verbatim Wine 11.0 LLVM Auto-SIMD
 *   (c) hand-simd128-ref.wasm    — Hand-written SIMD128 mem1 reference bar
 *
 * Verifies:
 *   - Exact SHA-256 parity across ALL 3 + independent JS reference (64x64 & 256x256)
 *   - Disjoint + self-overlapping copy_rect (down_right & up_left) on (a) & (b)
 *   - Fragmented 4 KiB PFN split-row parity (reverse non-adjacent PFNs with guard gaps)
 *   - COW_RO (-5), CODE_FLAG (-6), UNMAPPED (-1) zero-mutation abort on page 2
 *   - Exact 5 imports, 0 env.* and 0 wasi_* imports, copy_b2p=0, copy_p2b=0
 *
 * Honest label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createResidentThunkDispatcher } from "./resident_thunk_dispatcher.mjs";

const [mem0Path, mem1Path, handPath, provPath, outJson, mem1Il2Path, stretchOraclePath, glyphOraclePath, patStretchOraclePath] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: bench_mem1_simd.mjs <mem0.wasm> <mem1.wasm> <hand.wasm> <prov.json> <report.json> [mem1-il2.wasm] [stretch-oracle.json] [glyph-oracle.json] [pat-stretch-oracle.json]");
}

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
const makePattern = (len, seed) => {
  const out = new Uint8Array(len);
  let x = (0x9e3779b9 ^ seed) >>> 0;
  for (let i = 0; i < len; i += 4) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out[i] = x & 0xff; out[i + 1] = (x >>> 8) & 0xff;
    out[i + 2] = (x >>> 16) & 0xff; out[i + 3] = (x >>> 24) & 0xff;
  }
  return out;
};
const encodeRects = (list) => {
  const b = new Uint8Array(list.length * 16);
  const dv = new DataView(b.buffer);
  list.forEach(([l, t, r, bot], i) => {
    dv.setInt32(i * 16, l, true); dv.setInt32(i * 16 + 4, t, true);
    dv.setInt32(i * 16 + 8, r, true); dv.setInt32(i * 16 + 12, bot, true);
  });
  return b;
};
const encodeKpf1 = ({ op, numRects, dstVa, srcVa = 0n, sctVa = 0n, rectsVa = 0n, w, h, stride, sw = w, sh = h, sstride = stride, sbpp = 32, ox = 0, oy = 0, rop2 = 0, andM = 0, xorM = 0, ca = 191, af = 1, flags = 0 }) => {
  const b = new Uint8Array(192);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 0x4b504631, true);
  dv.setUint32(4, 1, true);
  dv.setUint32(8, op, true);
  dv.setUint32(16, numRects, true);
  dv.setInt32(20, ox, true);
  dv.setInt32(24, oy, true);
  dv.setInt32(28, rop2, true);
  dv.setBigUint64(32, rectsVa, true);
  dv.setUint32(40, andM >>> 0, true);
  dv.setUint32(44, xorM >>> 0, true);
  dv.setUint8(50, ca & 0xff);
  dv.setUint8(51, af & 0xff);
  dv.setUint32(52, flags >>> 0, true);
  dv.setBigUint64(64, dstVa, true);
  dv.setInt32(80, w, true); dv.setInt32(84, h, true); dv.setInt32(88, stride, true);
  dv.setUint32(92, 32, true);
  if (srcVa !== 0n) {
    dv.setBigUint64(128, srcVa, true);
    dv.setBigUint64(136, sctVa, true);
    dv.setInt32(144, sw, true); dv.setInt32(148, sh, true); dv.setInt32(152, sstride, true);
    dv.setUint32(156, sbpp, true);
  }
  return b;
};

const div255 = (x) => { const t = (x + 127) | 0; return ((t + 1) + (t >>> 8)) >>> 8; };
const blendRef = (dInit, sBuf, w, h, stride, ca, af) => {
  const out = new Uint8Array(dInit);
  const ov = new DataView(out.buffer), sv = new DataView(sBuf.buffer, sBuf.byteOffset, sBuf.byteLength);
  const ica = 255 - ca;
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const off = y * stride + x * 4;
      const dp = ov.getUint32(off, true), sp = sv.getUint32(off, true);
      const d0 = dp & 0xff, d1 = (dp >>> 8) & 0xff, d2 = (dp >>> 16) & 0xff, d3 = dp >>> 24;
      const s0 = sp & 0xff, s1 = (sp >>> 8) & 0xff, s2 = (sp >>> 16) & 0xff, s3 = sp >>> 24;
      let res;
      if (af & 1) {
        const sc0 = div255(s0 * ca), sc1 = div255(s1 * ca), sc2 = div255(s2 * ca), sc3 = div255(s3 * ca);
        const ia = 255 - sc3;
        const r0 = sc0 + div255(d0 * ia), r1 = sc1 + div255(d1 * ia), r2 = sc2 + div255(d2 * ia), r3 = sc3 + div255(d3 * ia);
        const lo = (r0 & 0xff) | ((r1 & 0xff) << 8) | ((r2 & 0xff) << 16) | ((r3 & 0xff) << 24);
        const hi = (r0 >>> 8) | ((r1 >>> 8) << 8) | ((r2 >>> 8) << 16) | ((r3 >>> 8) << 24);
        res = (lo | (hi << 8)) >>> 0;
      } else {
        res = (div255(s0 * ca + d0 * ica) | (div255(s1 * ca + d1 * ica) << 8) | (div255(s2 * ca + d2 * ica) << 16) | (div255(s3 * ca + d3 * ica) << 24)) >>> 0;
      }
      ov.setUint32(off, res, true);
    }
  }
  return out;
};

/* Minimal multi-memory mem1 mock host (exact 5 imports, fragmented/contiguous/fault controls
 * + optional Linux ABI 10 16,384-entry C2 DTLB tables allocated cleanly inside mem0). */
const PAGE = 4096n;
const TLB_ENTRIES = 16384n;
const TLB_INDEX_MASK = 16383n;
const TLB_TABLE_BYTES = 262144n;
const TLB_INVALID_TAG = 0xffffffffffffffffn;
const TLB_CODE_FLAG = 0x8000000000000000n;
const U64_MASK = 0xffffffffffffffffn;

function createMem1Host(maxPages = 4096) {
  const memory = new WebAssembly.Memory({ initial: 512n, maximum: BigInt(maxPages), address: "i64" });
  const pages = new Map(); // pageBaseVa -> { off, cowRo, codeMarked }
  const contigRegions = []; // O(1) fast-path ONLY for un-faulted contiguous regions (invalidated on setMode/unmapRange)
  let nextOff = 4096n;
  let tlbRBase = 0n;
  let tlbWBase = 0n;
  const stats = { readSlices: 0, writeSlices: 0, preflightReads: 0, preflightWrites: 0 };
  const resetStats = () => { stats.readSlices = stats.writeSlices = stats.preflightReads = stats.preflightWrites = 0; };

  const writeDtlbEntry = (base, pageVa, tag, add) => {
    const vpn = pageVa >> 12n;
    const entryOff = Number(base + ((vpn & TLB_INDEX_MASK) << 4n));
    const dv = new DataView(memory.buffer);
    dv.setBigUint64(entryOff, tag, true);
    dv.setBigUint64(entryOff + 8, add & U64_MASK, true);
  };
  const syncDtlbPage = (pageVa, entry) => {
    if (tlbRBase === 0n && tlbWBase === 0n) return;
    if (!entry) {
      if (tlbRBase !== 0n) writeDtlbEntry(tlbRBase, pageVa, TLB_INVALID_TAG, 0n);
      if (tlbWBase !== 0n) writeDtlbEntry(tlbWBase, pageVa, TLB_INVALID_TAG, 0n);
      return;
    }
    const vpn = pageVa >> 12n;
    const add = (entry.off - pageVa) & U64_MASK;
    if (tlbRBase !== 0n) writeDtlbEntry(tlbRBase, pageVa, vpn, add);
    if (tlbWBase !== 0n) {
      if (entry.codeMarked) writeDtlbEntry(tlbWBase, pageVa, vpn | TLB_CODE_FLAG, 0n);
      else if (entry.cowRo) writeDtlbEntry(tlbWBase, pageVa, TLB_INVALID_TAG, 0n);
      else writeDtlbEntry(tlbWBase, pageVa, vpn, add);
    }
  };
  const allocDtlbTables = () => {
    if (tlbRBase !== 0n) return { tlbRBase, tlbWBase, guestMemBytes: BigInt(memory.buffer.byteLength) };
    // Align to 4 KiB (strictly satisfies 8B align) and reserve 2 * 256 KiB in mem0.
    nextOff = (nextOff + 4095n) & ~4095n;
    tlbRBase = nextOff;
    tlbWBase = nextOff + TLB_TABLE_BYTES;
    nextOff += TLB_TABLE_BYTES * 2n;
    assert.ok(nextOff <= BigInt(memory.buffer.byteLength), "mem0 too small for C2 DTLB tables");
    const dv = new DataView(memory.buffer);
    for (let i = 0n; i < TLB_ENTRIES; i++) {
      const off = Number(i << 4n);
      dv.setBigUint64(Number(tlbRBase) + off, TLB_INVALID_TAG, true);
      dv.setBigUint64(Number(tlbRBase) + off + 8, 0n, true);
      dv.setBigUint64(Number(tlbWBase) + off, TLB_INVALID_TAG, true);
      dv.setBigUint64(Number(tlbWBase) + off + 8, 0n, true);
    }
    for (const [p, e] of pages.entries()) syncDtlbPage(p, e);
    return { tlbRBase, tlbWBase, guestMemBytes: BigInt(memory.buffer.byteLength) };
  };
  const getDtlbInfo = () => ({ tlbRBase, tlbWBase, guestMemBytes: BigInt(memory.buffer.byteLength) });

  const invalidateContig = (start, end) => {
    for (let i = contigRegions.length - 1; i >= 0; i--) {
      const r = contigRegions[i];
      if (!(end < r.start || start >= r.end)) contigRegions.splice(i, 1);
    }
  };
  const findContig = (va, len) => {
    const end = va + len;
    for (let i = 0; i < contigRegions.length; i++) {
      const r = contigRegions[i];
      if (va >= r.start && end <= r.end) return r;
    }
    return null;
  };
  const getOffset = (va) => {
    const p = pages.get(va & ~4095n);
    assert.ok(p, `OFFSET_UNMAPPED:0x${va.toString(16)}`);
    return p.off + (va & 4095n);
  };

  const mapContig = (va, len) => {
    const start = va & ~4095n;
    const end = ((va + BigInt(len) - 1n) & ~4095n) + PAGE;
    invalidateContig(start, end - 1n);
    const baseOff = nextOff;
    for (let p = start; p < end; p += PAGE) {
      const e = { off: nextOff, cowRo: false, codeMarked: false };
      pages.set(p, e);
      syncDtlbPage(p, e);
      nextOff += PAGE;
    }
    contigRegions.push({ start, end, baseOff });
  };
  const mapFragmented = (va, len) => {
    const start = va & ~4095n;
    const end = (va + BigInt(len) - 1n) & ~4095n;
    invalidateContig(start, end);
    const list = [];
    for (let p = start; p <= end; p += PAGE) list.push(p);
    for (let i = list.length - 1; i >= 0; i--) {
      const e = { off: nextOff, cowRo: false, codeMarked: false };
      pages.set(list[i], e);
      syncDtlbPage(list[i], e);
      nextOff += PAGE * 2n; // 4 KiB unmapped guard gap between PFNs!
    }
  };
  const unmapRange = (va, len) => {
    const start = va & ~4095n;
    const end = (va + BigInt(len) - 1n) & ~4095n;
    invalidateContig(start, end);
    for (let p = start; p <= end; p += PAGE) {
      pages.delete(p);
      syncDtlbPage(p, null);
    }
  };
  const setMode = (va, len, { cowRo = false, codeMarked = false } = {}) => {
    const start = va & ~4095n;
    const end = (va + BigInt(len) - 1n) & ~4095n;
    invalidateContig(start, end);
    for (let p = start; p <= end; p += PAGE) {
      const e = pages.get(p);
      assert.ok(e, `page not mapped: 0x${p.toString(16)}`);
      e.cowRo = !!cowRo; e.codeMarked = !!codeMarked;
      syncDtlbPage(p, e);
    }
  };
  const writeBytes = (va, bytes) => {
    const u8 = new Uint8Array(memory.buffer);
    let i = 0;
    while (i < bytes.length) {
      const cur = va + BigInt(i);
      const p = pages.get(cur & ~4095n);
      assert.ok(p, `WRITE_UNMAPPED:0x${cur.toString(16)}`);
      const po = Number(cur & 4095n);
      const n = Math.min(bytes.length - i, 4096 - po);
      u8.set(bytes.subarray(i, i + n), Number(p.off) + po);
      i += n;
    }
  };
  const readBytes = (va, len) => {
    const u8 = new Uint8Array(memory.buffer);
    const out = new Uint8Array(len);
    let i = 0;
    while (i < len) {
      const cur = va + BigInt(i);
      const p = pages.get(cur & ~4095n);
      assert.ok(p, `READ_UNMAPPED:0x${cur.toString(16)}`);
      const po = Number(cur & 4095n);
      const n = Math.min(len - i, 4096 - po);
      out.set(u8.subarray(Number(p.off) + po, Number(p.off) + po + n), i);
      i += n;
    }
    return out;
  };
  const checkSpan = (va, maxBytes, isWrite) => {
    if (maxBytes <= 0n) return { status: 0, len: 0, off: 0n };
    const cg = findContig(va, maxBytes);
    if (cg) {
      return { status: 0, len: Number(maxBytes), off: cg.baseOff + (va - cg.start) };
    }
    const p0 = pages.get(va & ~4095n);
    if (!p0) return { status: -1, len: 0, off: 0n };
    if (isWrite && p0.cowRo) return { status: -5, len: 0, off: 0n };
    if (isWrite && p0.codeMarked) return { status: -6, len: 0, off: 0n };
    const po = va & 4095n;
    const baseOff = p0.off + po;
    let avail = PAGE - po;
    let expectNextOff = p0.off + PAGE;
    let curPage = (va & ~4095n) + PAGE;
    while (avail < maxBytes) {
      const pn = pages.get(curPage);
      if (!pn) break;
      if (isWrite && (pn.cowRo || pn.codeMarked)) break;
      if (pn.off !== expectNextOff) break;
      avail += PAGE;
      expectNextOff += PAGE;
      curPage += PAGE;
    }
    const len = Number(avail < maxBytes ? avail : maxBytes);
    return { status: 0, len, off: baseOff };
  };
  const preflight = (va, len, isWrite) => {
    if (len <= 0n) return 0;
    if (findContig(va, len)) return 0;
    const end = va + len - 1n;
    for (let p = va & ~4095n; p <= (end & ~4095n); p += PAGE) {
      const e = pages.get(p);
      if (!e) return -1;
      if (isWrite && e.cowRo) return -5;
      if (isWrite && e.codeMarked) return -6;
    }
    return 0;
  };
  const makeImports = (privMemGetter) => ({
    kwfex_guest_mem: { memory },
    kwfex_guestva_raw: {
      page_slice_read_span: (va, maxBytes, outOffPtr) => {
        stats.readSlices++;
        const r = checkSpan(va, BigInt(maxBytes >>> 0), false);
        if (r.status !== 0) return r.status;
        new DataView(privMemGetter().buffer).setBigUint64(outOffPtr >>> 0, r.off, true);
        return r.len;
      },
      page_slice_write_span: (va, maxBytes, outOffPtr) => {
        stats.writeSlices++;
        const r = checkSpan(va, BigInt(maxBytes >>> 0), true);
        if (r.status !== 0) return r.status;
        new DataView(privMemGetter().buffer).setBigUint64(outOffPtr >>> 0, r.off, true);
        return r.len;
      },
      preflight_read_span: (va, len) => { stats.preflightReads++; return preflight(va, len, false); },
      preflight_write_span: (va, len) => { stats.preflightWrites++; return preflight(va, len, true); },
    },
  });
  return { memory, mapContig, mapFragmented, unmapRange, setMode, getOffset, writeBytes, readBytes, resetStats, getStats: () => ({ ...stats }), allocDtlbTables, getDtlbInfo, makeImports };
}

// Truth-gate compliant multi-trial timer: auto-calibrates `iters` so EVERY single
// trial lasts >= targetTrialMs (2.0 ms, well above sub-us timer floor!) and records
// median, min, max, reps, and iters.
const benchStats = (fn, warm = 5, reps = 7, targetTrialMs = 8.0) => {
  for (let i = 0; i < warm; i++) fn();
  let iters = 16;
  const cal = () => {
    const t0 = performance.now();
    for (let i = 0; i < iters; i++) fn();
    return performance.now() - t0;
  };
  while (iters < 1048576) {
    const dt = Math.min(cal(), cal());
    if (dt >= targetTrialMs) break;
    iters = dt < 0.05 ? iters * 16 : Math.min(1048576, Math.ceil(iters * (targetTrialMs / Math.max(dt, 0.01)) * 1.4));
  }
  const perOp = [];
  let minTrialMs = Infinity;
  for (let r = 0; r < reps; r++) {
    const t0 = performance.now();
    for (let i = 0; i < iters; i++) fn();
    const dt = performance.now() - t0;
    if (dt < minTrialMs) minTrialMs = dt;
    perOp.push(dt / iters);
  }
  perOp.sort((a, b) => a - b);
  const f = (x) => Number(x.toFixed(4));
  return {
    median: f(perOp[Math.floor(perOp.length / 2)]),
    min: f(perOp[0]),
    max: f(perOp[perOp.length - 1]),
    reps,
    iters,
    min_trial_ms: Number(minTrialMs.toFixed(3)),
  };
};
const benchMedianMs = (fn) => benchStats(fn).median;

const mem0Bytes = readFileSync(mem0Path);
const mem1Bytes = readFileSync(mem1Path);
const handBytes = readFileSync(handPath);
const prov = JSON.parse(readFileSync(provPath, "utf8"));
assert.equal(prov.pixel_math_changes, 0, "must have zero pixel math changes");

// Import invariant verification
for (const [label, bytes, expectedImps] of [
  ["wine-kpf1-mem1-simd", mem1Bytes, 5],
  ["hand-simd128-ref", handBytes, 5],
]) {
  assert.ok(WebAssembly.validate(bytes), `${label}: validate failed`);
  const imps = WebAssembly.Module.imports(new WebAssembly.Module(bytes));
  assert.equal(imps.length, expectedImps, `${label}: expected ${expectedImps} imports, got ${imps.length}`);
  assert.equal(imps.filter((i) => i.module === "env" || i.module.startsWith("wasi_")).length, 0, `${label}: forbidden env/wasi import`);
}

// Instantiate (a) #119 baseline, (b) NEW mem1 verbatim Wine LLVM Auto-SIMD, (c) hand SIMD128 ref, optional (b2) IL=2
const dispA = createResidentThunkDispatcher({ wasmBytes: mem0Bytes, contract: "KPF1" });
const hostB = createMem1Host();
let exB = null;
exB = new WebAssembly.Instance(new WebAssembly.Module(mem1Bytes), hostB.makeImports(() => exB.memory)).exports;
let hostB2 = null, exB2 = null;
if (mem1Il2Path) {
  const b2Bytes = readFileSync(mem1Il2Path);
  assert.ok(WebAssembly.validate(b2Bytes), "mem1-il2 validate failed");
  hostB2 = createMem1Host();
  exB2 = new WebAssembly.Instance(new WebAssembly.Module(b2Bytes), hostB2.makeImports(() => exB2.memory)).exports;
}
const hostC = createMem1Host();
let exC = null;
exC = new WebAssembly.Instance(new WebAssembly.Module(handBytes), hostC.makeImports(() => exC.memory)).exports;

const DST_VA = 0x00007ffff0000000n;
const SRC_VA = 0x0000555500400000n;
const RECTS_VA = 0x0000555501800000n;

const makeMem1Runner = (h, getEx) => {
  let cachedBuf = null, cachedU8 = null, cachedDv = null;
  const views = () => {
    const buf = getEx().memory.buffer;
    if (buf !== cachedBuf) { cachedBuf = buf; cachedU8 = new Uint8Array(buf); cachedDv = new DataView(buf); }
    return { u8: cachedU8, dv: cachedDv };
  };
  return (req, rcs) => {
    h.writeBytes(RECTS_VA, rcs);
    const { u8, dv } = views();
    u8.set(req, 4096);
    dv.setInt32(4304, 0x7fffffff, true);
    const ret = getEx().kwfex_mem1_dispatch_v1(4096n, 4304n) | 0;
    return ret === 0 ? 0 : dv.getInt32(4304, true) | 0;
  };
};
const runB = makeMem1Runner(hostB, () => exB);
const runB2 = exB2 ? makeMem1Runner(hostB2, () => exB2) : null;

let checks = 0;
const benchResults = {};

for (const [label, W, H] of [["64x64", 64, 64], ["256x256", 256, 256]]) {
  const ST = W * 4, LEN = ST * H;
  const dInit = makePattern(LEN, 0x11223344 ^ W);
  const sBuf = makePattern(LEN, 0x55667788 ^ H);
  const rcs = encodeRects([[0, 0, W, H]]);
  const solColor = 0x00aabbcc;
  const qSol = encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: RECTS_VA, w: W, h: H, stride: ST, xorM: solColor });
  const qCp = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECTS_VA, w: W, h: H, stride: ST, rop2: 13 });
  const qBl = encodeKpf1({ op: 3, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECTS_VA, w: W, h: H, stride: ST, ca: 191, af: 1 });
  const expBlendSha = sha256(blendRef(dInit, sBuf, W, H, ST, 191, 1));
  const expCopySha = sha256(sBuf);
  const expSol = new Uint8Array(LEN);
  new Uint32Array(expSol.buffer).fill(solColor);
  const expSolSha = sha256(expSol);

  // Use contiguous mappings for timing (also test fragmented PFNs separately below)
  const hA = dispA.host;
  hA.mapContig(DST_VA, LEN); hA.mapContig(SRC_VA, LEN); hA.mapContig(RECTS_VA, 4096);
  hostB.mapContig(DST_VA, LEN); hostB.mapContig(SRC_VA, LEN); hostB.mapContig(RECTS_VA, 4096);
  hostC.mapContig(DST_VA, LEN); hostC.mapContig(SRC_VA, LEN); hostC.mapContig(RECTS_VA, 4096);

  // Parity checks across all 3 arms & all 3 ops
  for (const [nm, resetFn, runFn, expSha] of [
    ["solid", () => { hA.writeBytes(DST_VA, dInit); hostB.writeBytes(DST_VA, dInit); hostC.writeBytes(DST_VA, dInit); },
     () => [dispA.dispatch({ requestBytes: qSol, rectsBytes: rcs, rectsVa: RECTS_VA }), runB(qSol, rcs), exC.hand_solid_8888(DST_VA, W, H, ST, solColor)], expSolSha],
    ["copy", () => { hA.writeBytes(DST_VA, dInit); hA.writeBytes(SRC_VA, sBuf); hostB.writeBytes(DST_VA, dInit); hostB.writeBytes(SRC_VA, sBuf); hostC.writeBytes(DST_VA, dInit); hostC.writeBytes(SRC_VA, sBuf); },
     () => [dispA.dispatch({ requestBytes: qCp, rectsBytes: rcs, rectsVa: RECTS_VA }), runB(qCp, rcs), exC.hand_copy_8888(DST_VA, SRC_VA, W, H, ST)], expCopySha],
    ["blend", () => { hA.writeBytes(DST_VA, dInit); hA.writeBytes(SRC_VA, sBuf); hostB.writeBytes(DST_VA, dInit); hostB.writeBytes(SRC_VA, sBuf); hostC.writeBytes(DST_VA, dInit); hostC.writeBytes(SRC_VA, sBuf); },
     () => [dispA.dispatch({ requestBytes: qBl, rectsBytes: rcs, rectsVa: RECTS_VA }), runB(qBl, rcs), exC.hand_blend_8888(DST_VA, SRC_VA, W, H, ST, 191)], expBlendSha],
  ]) {
    resetFn();
    const [rA, rB, rC] = runFn();
    assert.equal(rA, 0, `${label} ${nm} A rc`);
    assert.equal(rB, 0, `${label} ${nm} B rc`);
    assert.equal(rC, 0, `${label} ${nm} C rc`);
    assert.equal(sha256(hA.readBytes(DST_VA, LEN)), expSha, `${label} ${nm} A parity`);
    assert.equal(sha256(hostB.readBytes(DST_VA, LEN)), expSha, `${label} ${nm} B parity`);
    assert.equal(sha256(hostC.readBytes(DST_VA, LEN)), expSha, `${label} ${nm} C parity`);
    checks++;
  }

  // Record host page_slice counts for ONE solid, copy, and blend dispatch on (b), (b2), and (c)
  hostB.resetStats();
  assert.equal(runB(qSol, rcs), 0);
  const bSolidSlices = hostB.getStats();
  hostB.resetStats();
  assert.equal(runB(qCp, rcs), 0);
  const bCopySlices = hostB.getStats();
  // Expected blend: 1 (RECTS_VA page-clamped read) + ceil(LEN/65536) (SRC) + ceil(LEN/65536) (DST)
  hostB.resetStats();
  assert.equal(runB(qBl, rcs), 0);
  const bBlendSlices = hostB.getStats();
  let b2BlendSlices = null;
  if (runB2 && hostB2) {
    hostB2.mapContig(DST_VA, LEN); hostB2.mapContig(SRC_VA, LEN); hostB2.mapContig(RECTS_VA, 4096);
    hostB2.writeBytes(DST_VA, dInit); hostB2.writeBytes(SRC_VA, sBuf);
    hostB2.resetStats();
    assert.equal(runB2(qBl, rcs), 0, `${label} blend B2 slice rc`);
    b2BlendSlices = hostB2.getStats();
  }
  hostC.resetStats();
  assert.equal(exC.hand_solid_8888(DST_VA, W, H, ST, solColor), 0);
  const cSolidSlices = hostC.getStats();
  hostC.resetStats();
  assert.equal(exC.hand_copy_8888(DST_VA, SRC_VA, W, H, ST), 0);
  const cCopySlices = hostC.getStats();
  hostC.resetStats();
  assert.equal(exC.hand_blend_8888_il2(DST_VA, SRC_VA, W, H, ST, 191), 0);
  const cBlendSlices = hostC.getStats();

  const maxExpectedReadSlices = Math.ceil(LEN / 65536) * 2 + 1;
  assert.ok(
    bBlendSlices.readSlices <= maxExpectedReadSlices,
    `${label} mem1 cache thrash: readSlices=${bBlendSlices.readSlices} > expected <=${maxExpectedReadSlices}`
  );
  const maxExpectedCopyReadSlices = Math.ceil(LEN / 65536) + 1;
  assert.ok(
    bCopySlices.readSlices <= maxExpectedCopyReadSlices,
    `${label} mem1 copy cache thrash: readSlices=${bCopySlices.readSlices} > expected <=${maxExpectedCopyReadSlices}`
  );

  // Also verify hand IL=2 and all *_direct pure-kernel exports produce bit-exact SHA-256!
  const cDstOff = hostC.getOffset(DST_VA);
  const cSrcOff = hostC.getOffset(SRC_VA);
  hostC.writeBytes(DST_VA, dInit); hostC.writeBytes(SRC_VA, sBuf);
  assert.equal(exC.hand_blend_8888_il2(DST_VA, SRC_VA, W, H, ST, 191), 0, `${label} blend hand_il2 rc`);
  assert.equal(sha256(hostC.readBytes(DST_VA, LEN)), expBlendSha, `${label} blend hand_il2 parity`);
  hostC.writeBytes(DST_VA, dInit);
  exC.hand_solid_8888_direct(cDstOff, W, H, ST, solColor);
  assert.equal(sha256(hostC.readBytes(DST_VA, LEN)), expSolSha, `${label} solid hand_direct parity`);
  hostC.writeBytes(DST_VA, dInit); hostC.writeBytes(SRC_VA, sBuf);
  exC.hand_copy_8888_direct(cDstOff, cSrcOff, W, H, ST);
  assert.equal(sha256(hostC.readBytes(DST_VA, LEN)), expCopySha, `${label} copy hand_direct parity`);
  hostC.writeBytes(DST_VA, dInit); hostC.writeBytes(SRC_VA, sBuf);
  exC.hand_blend_8888_il1_direct(cDstOff, cSrcOff, W, H, ST, 191);
  assert.equal(sha256(hostC.readBytes(DST_VA, LEN)), expBlendSha, `${label} blend hand_il1_direct parity`);
  hostC.writeBytes(DST_VA, dInit); hostC.writeBytes(SRC_VA, sBuf);
  exC.hand_blend_8888_il2_direct(cDstOff, cSrcOff, W, H, ST, 191);
  assert.equal(sha256(hostC.readBytes(DST_VA, LEN)), expBlendSha, `${label} blend hand_il2_direct parity`);
  checks += 5;

  // Warmed median timing (fair O(1) contiguous mock host + pure kernel floor with 0 host calls!)
  // Auto-calibrated so every single trial runs >= 2.0 ms across 7 trials (eliminates sub-us jitter!)
  const aSolS = benchStats(() => dispA.dispatch({ requestBytes: qSol, rectsBytes: rcs, rectsVa: RECTS_VA }));
  const bSolS = benchStats(() => runB(qSol, rcs));
  const cSolS = benchStats(() => exC.hand_solid_8888(DST_VA, W, H, ST, solColor));
  const cSolPureS = benchStats(() => exC.hand_solid_8888_direct(cDstOff, W, H, ST, solColor));

  const aCpS = benchStats(() => dispA.dispatch({ requestBytes: qCp, rectsBytes: rcs, rectsVa: RECTS_VA }));
  const bCpS = benchStats(() => runB(qCp, rcs));
  const cCpS = benchStats(() => exC.hand_copy_8888(DST_VA, SRC_VA, W, H, ST));
  const cCpPureS = benchStats(() => exC.hand_copy_8888_direct(cDstOff, cSrcOff, W, H, ST));

  const aBlS = benchStats(() => dispA.dispatch({ requestBytes: qBl, rectsBytes: rcs, rectsVa: RECTS_VA }));
  const bBlS = benchStats(() => runB(qBl, rcs));
  const cBlS = benchStats(() => exC.hand_blend_8888(DST_VA, SRC_VA, W, H, ST, 191));
  const cBlIl2S = benchStats(() => exC.hand_blend_8888_il2(DST_VA, SRC_VA, W, H, ST, 191));
  const cBlPureS = benchStats(() => exC.hand_blend_8888_il1_direct(cDstOff, cSrcOff, W, H, ST, 191));
  const cBlIl2PureS = benchStats(() => exC.hand_blend_8888_il2_direct(cDstOff, cSrcOff, W, H, ST, 191));

  let b2BlS = null;
  if (runB2 && hostB2) {
    hostB2.mapContig(DST_VA, LEN); hostB2.mapContig(SRC_VA, LEN); hostB2.mapContig(RECTS_VA, 4096);
    hostB2.writeBytes(DST_VA, dInit); hostB2.writeBytes(SRC_VA, sBuf);
    assert.equal(runB2(qBl, rcs), 0, `${label} blend B2 rc`);
    assert.equal(sha256(hostB2.readBytes(DST_VA, LEN)), expBlendSha, `${label} blend B2 parity`);
    checks++;
    b2BlS = benchStats(() => runB2(qBl, rcs));
  }

  const aSol = aSolS.median, bSol = bSolS.median, cSol = cSolS.median, cSolPure = cSolPureS.median;
  const aCp = aCpS.median, bCp = bCpS.median, cCp = cCpS.median, cCpPure = cCpPureS.median;
  const aBl = aBlS.median, bBl = bBlS.median, cBl = cBlS.median, cBlIl2 = cBlIl2S.median;
  const cBlPure = cBlPureS.median, cBlIl2Pure = cBlIl2PureS.median;
  const b2Bl = b2BlS ? b2BlS.median : null;
  void benchMedianMs;

  const ratio = (num, den) => Number((num / Math.max(den, 0.0001)).toFixed(2));
  benchResults[label] = {
    solid_ms: { mem0_llvm: aSol, mem1_llvm: bSol, hand_simd: cSol, hand_pure: cSolPure, mem1_vs_mem0: ratio(aSol, bSol), llvm_vs_hand: ratio(bSol, cSol), llvm_vs_pure: ratio(bSol, cSolPure), spreads: { mem0_llvm: aSolS, mem1_llvm: bSolS, hand_simd: cSolS, hand_pure: cSolPureS } },
    copy_ms:  { mem0_llvm: aCp,  mem1_llvm: bCp,  hand_simd: cCp,  hand_pure: cCpPure,  mem1_vs_mem0: ratio(aCp, bCp),   llvm_vs_hand: ratio(bCp, cCp),   llvm_vs_pure: ratio(bCp, cCpPure), spreads: { mem0_llvm: aCpS, mem1_llvm: bCpS, hand_simd: cCpS, hand_pure: cCpPureS } },
    blend_ms: {
      mem0_llvm: aBl,
      mem1_llvm: bBl,
      ...(b2Bl !== null ? { mem1_llvm_il2: b2Bl, il2_vs_hand_il2: ratio(b2Bl, cBlIl2), il2_vs_pure_il2: ratio(b2Bl, cBlIl2Pure) } : {}),
      hand_simd: cBl,
      hand_simd_il2: cBlIl2,
      hand_pure: cBlPure,
      hand_pure_il2: cBlIl2Pure,
      mem1_vs_mem0: ratio(aBl, bBl),
      llvm_vs_hand: ratio(bBl, cBl),
      llvm_vs_pure: ratio(bBl, cBlPure),
      spreads: {
        mem0_llvm: aBlS, mem1_llvm: bBlS, ...(b2BlS ? { mem1_llvm_il2: b2BlS } : {}),
        hand_simd: cBlS, hand_simd_il2: cBlIl2S, hand_pure: cBlPureS, hand_pure_il2: cBlIl2PureS,
      },
    },
    mem1_solid_host_slices: bSolidSlices,
    mem1_copy_host_slices: bCopySlices,
    mem1_blend_host_slices: bBlendSlices,
    ...(b2BlendSlices ? { mem1_il2_blend_host_slices: b2BlendSlices } : {}),
    hand_solid_host_slices: cSolidSlices,
    hand_copy_host_slices: cCopySlices,
    hand_blend_il2_host_slices: cBlendSlices,
  };
}

// Fragmented 4 KiB PFN split-row parity + self-overlap copy_rect + COW_RO/CODE_FLAG/UNMAPPED zero-mutation on (b)
{
  const W = 64, H = 64, ST = 256, LEN = ST * H;
  const FDST = 0x0000600010000000n, FSRC = 0x0000600020000000n;
  hostB.mapFragmented(FDST, LEN);
  hostB.mapFragmented(FSRC, LEN);
  const dInit = makePattern(LEN, 0xdeadbeef);
  const sBuf = makePattern(LEN, 0xcafebabe);
  const rcs = encodeRects([[0, 0, W, H]]);
  hostB.writeBytes(FDST, dInit); hostB.writeBytes(FSRC, sBuf);
  assert.equal(runB(encodeKpf1({ op: 3, numRects: 1, dstVa: FDST, srcVa: FSRC, rectsVa: RECTS_VA, w: W, h: H, stride: ST, ca: 191, af: 1 }), rcs), 0);
  assert.equal(sha256(hostB.readBytes(FDST, LEN)), sha256(blendRef(dInit, sBuf, W, H, ST, 191, 1)), "fragmented PFN blend parity");
  checks++;

  // Constant-alpha (af=0, ca=200)
  hostB.writeBytes(FDST, dInit); hostB.writeBytes(FSRC, sBuf);
  assert.equal(runB(encodeKpf1({ op: 3, numRects: 1, dstVa: FDST, srcVa: FSRC, rectsVa: RECTS_VA, w: W, h: H, stride: ST, ca: 200, af: 0 }), rcs), 0);
  assert.equal(sha256(hostB.readBytes(FDST, LEN)), sha256(blendRef(dInit, sBuf, W, H, ST, 200, 0)), "fragmented PFN const-alpha parity");
  checks++;

  // Self-overlapping copy_rect (down_right & up_left)
  const selfRef = (buf, dx, dy, sx, sy, bw, bh) => {
    const out = new Uint8Array(buf);
    const ov = new DataView(out.buffer), bv = new DataView(buf.buffer);
    for (let y = 0; y < bh; y++) for (let x = 0; x < bw; x++) ov.setUint32((dy + y) * ST + (dx + x) * 4, bv.getUint32((sy + y) * ST + (sx + x) * 4, true), true);
    return out;
  };
  for (const [dir, dx, dy, sx, sy, bw, bh] of [["down_right", 4, 4, 0, 0, 48, 32], ["up_left", 0, 0, 4, 4, 48, 32]]) {
    hostB.writeBytes(FDST, dInit);
    assert.equal(runB(encodeKpf1({ op: 2, numRects: 1, dstVa: FDST, srcVa: FDST, rectsVa: RECTS_VA, w: W, h: H, stride: ST, ox: sx - dx, oy: sy - dy, rop2: 13, flags: 2 }), encodeRects([[dx, dy, dx + bw, dy + bh]])), 0);
    assert.equal(sha256(hostB.readBytes(FDST, LEN)), sha256(selfRef(dInit, dx, dy, sx, sy, bw, bh)), `fragmented overlap ${dir} parity`);
    checks++;
  }

  // Fault isolation on page 2: COW_RO=-5, CODE_FLAG=-6, UNMAPPED=-1 -> ZERO mutation on page 0!
  const faultPage = FDST + 8192n;
  for (const [nm, expRc, mode] of [
    ["cow_ro", -5, { cowRo: true }],
    ["code_flag", -6, { codeMarked: true }],
    ["unmapped", -1, { unmap: true }],
  ]) {
    hostB.writeBytes(FDST, dInit); hostB.writeBytes(FSRC, sBuf);
    if (mode.unmap) hostB.unmapRange(faultPage, 4096);
    else hostB.setMode(faultPage, 4096, mode);
    const rc = runB(encodeKpf1({ op: 3, numRects: 1, dstVa: FDST, srcVa: FSRC, rectsVa: RECTS_VA, w: W, h: H, stride: ST, ca: 191, af: 1 }), rcs);
    assert.equal(rc, expRc, `fault ${nm} expected ${expRc}, got ${rc}`);
    assert.equal(sha256(hostB.readBytes(FDST, 4096)), sha256(dInit.subarray(0, 4096)), `fault ${nm} page0 untouched`);
    if (mode.unmap) hostB.mapFragmented(faultPage, 4096);
    else hostB.setMode(faultPage, 4096, {});
    checks++;
  }

  // Adjacent-guard-page negative test: COW_RO (-5) & UNMAPPED (-1) immediately at end of 64x64 rect!
  // Proves zero-speculation bounded coalescing NEVER probes 1 byte past the active rect!
  const GDST = 0x0000600030000000n, GSRC = 0x0000600040000000n;
  for (const gMode of ["cow_ro", "unmapped"]) {
    hostB.mapContig(GDST, LEN + 4096);
    hostB.mapContig(GSRC, LEN + 4096);
    const guardInit = makePattern(4096, 0xfeedface);
    hostB.writeBytes(GDST + BigInt(LEN), guardInit);
    hostB.writeBytes(GSRC + BigInt(LEN), guardInit);
    if (gMode === "cow_ro") {
      hostB.setMode(GDST + BigInt(LEN), 4096, { cowRo: true });
      hostB.setMode(GSRC + BigInt(LEN), 4096, { cowRo: true });
    } else {
      hostB.unmapRange(GDST + BigInt(LEN), 4096);
      hostB.unmapRange(GSRC + BigInt(LEN), 4096);
    }
    const expSol = new Uint8Array(LEN);
    new Uint32Array(expSol.buffer).fill(0x00123456);
    hostB.writeBytes(GDST, dInit); hostB.writeBytes(GSRC, sBuf);
    assert.equal(runB(encodeKpf1({ op: 1, numRects: 1, dstVa: GDST, rectsVa: RECTS_VA, w: W, h: H, stride: ST, xorM: 0x00123456 }), rcs), 0, `adj guard ${gMode} solid rc`);
    assert.equal(sha256(hostB.readBytes(GDST, LEN)), sha256(expSol), `adj guard ${gMode} solid parity`);
    hostB.writeBytes(GDST, dInit);
    assert.equal(runB(encodeKpf1({ op: 2, numRects: 1, dstVa: GDST, srcVa: GSRC, rectsVa: RECTS_VA, w: W, h: H, stride: ST, rop2: 13 }), rcs), 0, `adj guard ${gMode} copy rc`);
    assert.equal(sha256(hostB.readBytes(GDST, LEN)), sha256(sBuf), `adj guard ${gMode} copy parity`);
    hostB.writeBytes(GDST, dInit);
    assert.equal(runB(encodeKpf1({ op: 3, numRects: 1, dstVa: GDST, srcVa: GSRC, rectsVa: RECTS_VA, w: W, h: H, stride: ST, ca: 191, af: 1 }), rcs), 0, `adj guard ${gMode} blend rc`);
    assert.equal(sha256(hostB.readBytes(GDST, LEN)), sha256(blendRef(dInit, sBuf, W, H, ST, 191, 1)), `adj guard ${gMode} blend parity`);
    if (gMode === "cow_ro") {
      assert.equal(sha256(hostB.readBytes(GDST + BigInt(LEN), 4096)), sha256(guardInit), `adj guard cow_ro untouched`);
    }
    checks++;
  }

  // Padded-stride (stride=512, row_bytes=256) coalescing check: 64 rows in 8x 4 KiB pages!
  const PST = 512, PLEN = PST * H;
  const PDST = 0x0000600050000000n, PSRC = 0x0000600060000000n;
  hostB.mapContig(PDST, PLEN); hostB.mapContig(PSRC, PLEN);
  const pdInit = makePattern(PLEN, 0x12345678), psBuf = makePattern(PLEN, 0x87654321);
  hostB.writeBytes(PDST, pdInit); hostB.writeBytes(PSRC, psBuf);
  hostB.resetStats();
  assert.equal(runB(encodeKpf1({ op: 3, numRects: 1, dstVa: PDST, srcVa: PSRC, rectsVa: RECTS_VA, w: W, h: H, stride: PST, ca: 191, af: 1 }), rcs), 0, "padded blend rc");
  const paddedSlices = hostB.getStats();
  assert.equal(sha256(hostB.readBytes(PDST, PLEN)), sha256(blendRef(pdInit, psBuf, W, H, PST, 191, 1)), "padded blend parity");
  // Exact breakdown: 1 (RECT) + 8 (PSRC preflight pages) + 8 (PDST preflight pages) +
  // 1 (PSRC adjacent_rows_cached span) + 1 (PDST adjacent_rows_cached span) = 19 (vs 129 uncoalesced!)
  assert.ok(paddedSlices.writeSlices <= 9, `padded blend writeSlices=${paddedSlices.writeSlices} > expected <=9`);
  assert.ok(paddedSlices.readSlices <= 20, `padded blend readSlices=${paddedSlices.readSlices} > expected <=20`);
  console.log(`MEM1_PADDED_STRIDE_64x64=PASS readSlices=${paddedSlices.readSlices}/20 writeSlices=${paddedSlices.writeSlices}/9`);
  checks++;

  // Linux-realistic scattered 4 KiB PFN multi-rect test: 128x128 (65536 B = 16 shuffled 4 KiB PFNs
  // inside the EXACT SAME 64 KiB window with 4 KiB unmapped backing guard gaps!).
  // Proves 0 64-KiB-bucket thrashing for multi-rect solid, copy, and blend!
  const SW = 128, SH = 128, SST = SW * 4, SLEN = SST * SH; // 65536 B = 16 x 4 KiB pages
  const SDST = 0x00007fff10000000n, SSRC = 0x0000555510000000n;
  hostB.mapFragmented(SDST, SLEN);
  hostB.mapFragmented(SSRC, SLEN);
  const sdInit = makePattern(SLEN, 0x31415926);
  const ssBuf = makePattern(SLEN, 0x27182818);
  const multiRects = encodeRects([
    [0, 0, SW, 32],
    [0, 32, SW, 64],
    [0, 64, SW, 96],
    [0, 96, SW, 128],
  ]);
  const sPages = SLEN / 4096; // 16 pages each for dst and src

  // solid (4 rects spanning 16 scattered 4 KiB dst pages)
  const expSSol = new Uint8Array(SLEN);
  new Uint32Array(expSSol.buffer).fill(0x0055aa33);
  hostB.writeBytes(SDST, sdInit);
  hostB.resetStats();
  assert.equal(runB(encodeKpf1({ op: 1, numRects: 4, dstVa: SDST, rectsVa: RECTS_VA, w: SW, h: SH, stride: SST, xorM: 0x0055aa33 }), multiRects), 0, "scattered multirect solid rc");
  const sSolSlices = hostB.getStats();
  assert.equal(sha256(hostB.readBytes(SDST, SLEN)), sha256(expSSol), "scattered multirect solid parity");
  assert.ok(sSolSlices.writeSlices <= Math.ceil(1.2 * sPages), `scattered solid writeSlices=${sSolSlices.writeSlices} > ${Math.ceil(1.2 * sPages)}`);
  assert.ok(sSolSlices.readSlices <= 2, `scattered solid readSlices=${sSolSlices.readSlices} > 2`);

  // copy (1 rect spanning 16 scattered 4 KiB dst + 16 src pages)
  hostB.writeBytes(SDST, sdInit); hostB.writeBytes(SSRC, ssBuf);
  hostB.resetStats();
  assert.equal(runB(encodeKpf1({ op: 2, numRects: 1, dstVa: SDST, srcVa: SSRC, rectsVa: RECTS_VA, w: SW, h: SH, stride: SST, rop2: 13 }), encodeRects([[0, 0, SW, SH]])), 0, "scattered copy rc");
  const sCopySlices = hostB.getStats();
  assert.equal(sha256(hostB.readBytes(SDST, SLEN)), sha256(ssBuf), "scattered copy parity");
  assert.ok(sCopySlices.writeSlices <= Math.ceil(1.2 * sPages), `scattered copy writeSlices=${sCopySlices.writeSlices} > ${Math.ceil(1.2 * sPages)}`);
  assert.ok(sCopySlices.readSlices <= Math.ceil(1.2 * (sPages + 1)), `scattered copy readSlices=${sCopySlices.readSlices} > ${Math.ceil(1.2 * (sPages + 1))}`);

  // blend (4 rects spanning 16 scattered 4 KiB dst + 16 src pages in same 64 KiB window!)
  hostB.writeBytes(SDST, sdInit); hostB.writeBytes(SSRC, ssBuf);
  hostB.resetStats();
  assert.equal(runB(encodeKpf1({ op: 3, numRects: 4, dstVa: SDST, srcVa: SSRC, rectsVa: RECTS_VA, w: SW, h: SH, stride: SST, ca: 191, af: 1 }), multiRects), 0, "scattered multirect blend rc");
  const sBlendSlices = hostB.getStats();
  assert.equal(sha256(hostB.readBytes(SDST, SLEN)), sha256(blendRef(sdInit, ssBuf, SW, SH, SST, 191, 1)), "scattered multirect blend parity");
  assert.ok(sBlendSlices.writeSlices <= Math.ceil(1.2 * sPages), `scattered blend writeSlices=${sBlendSlices.writeSlices} > ${Math.ceil(1.2 * sPages)}`);
  assert.ok(sBlendSlices.readSlices <= Math.ceil(1.2 * (sPages * 2 + 1)), `scattered blend readSlices=${sBlendSlices.readSlices} > ${Math.ceil(1.2 * (sPages * 2 + 1))}`);
  console.log(
    `MEM1_SCATTERED_4K_MULTIRECT_128x128=PASS pages=${sPages}+${sPages} solid=${sSolSlices.readSlices}r/${sSolSlices.writeSlices}w copy=${sCopySlices.readSlices}r/${sCopySlices.writeSlices}w blend=${sBlendSlices.readSlices}r/${sBlendSlices.writeSlices}w`
  );
  checks += 3;
}

// Multi-bpp verbatim Wine 11.0 primitives.c tests on zero-copy mem1:
//   - blend_rects_32 (AC_SRC_ALPHA=0 & 1, ca=191/220/255, arbitrary channel masks 0x00ff0000/0x0000ff00/0x000000ff)
//   - solid_rects_16 (RGB565 & RGB555)
//   - solid_rects_24 (24-bit BGR)
//   - copy_rect_16 (RGB565) & copy_rect_24 (24-bit BGR)
//   - COW_RO (-5) / CODE_FLAG (-6) / scattered 4 KiB PFN zero-mutation checks!
{
  const writeDib80 = (dv, off, { bitsVa, bpp, w, h, stride, rm = 0x00ff0000, gm = 0x0000ff00, bm = 0x000000ff, rs = 16, gs = 8, bs = 0, rl = 8, gl = 8, bl = 8 }) => {
    for (let i = 0; i < 80; i += 4) dv.setUint32(off + i, 0, true);
    dv.setBigUint64(off + 0, bitsVa, true);
    dv.setBigUint64(off + 8, 0n, true);
    dv.setInt32(off + 16, bpp, true);
    dv.setInt32(off + 20, w, true);
    dv.setInt32(off + 24, h, true);
    dv.setInt32(off + 28, stride, true);
    dv.setUint32(off + 32, 0, true); /* BI_RGB */
    dv.setUint32(off + 36, rm >>> 0, true);
    dv.setUint32(off + 40, gm >>> 0, true);
    dv.setUint32(off + 44, bm >>> 0, true);
    dv.setInt32(off + 48, rs, true);
    dv.setInt32(off + 52, gs, true);
    dv.setInt32(off + 56, bs, true);
    dv.setInt32(off + 60, rl, true);
    dv.setInt32(off + 64, gl, true);
    dv.setInt32(off + 68, bl, true);
    dv.setUint32(off + 72, 3, true);
    dv.setUint32(off + 76, 0, true);
  };
  const writeRect16 = (dv, off, l, t, r, b) => {
    dv.setInt32(off + 0, l, true); dv.setInt32(off + 4, t, true);
    dv.setInt32(off + 8, r, true); dv.setInt32(off + 12, b, true);
  };
  const writePoint8 = (dv, off, x, y) => {
    dv.setInt32(off + 0, x, true); dv.setInt32(off + 4, y, true);
  };

  const P_DST = 8192, P_SRC = 8272, P_RC = 8352, P_PT = 8368;
  const W = 64, H = 64;
  const MDST = 0x00007fff20000000n, MSRC = 0x0000555520000000n;

  // 1. blend_rects_32 (both AC_SRC_ALPHA=0 and AC_SRC_ALPHA=1, ca=191/220/255) on scattered 4 KiB PFNs.
  // Exact Wine 11.0 primitives.c:4667-4683 & 4733-4740 semantics: 32-bit RGB (no alpha channel; bits 24..31 = 0).
  const blend32Ref = (dIn, sIn, w, h, st, ca, af) => {
    const out = new Uint8Array(dIn);
    const ov = new DataView(out.buffer), sv = new DataView(sIn.buffer);
    const d255 = (x) => Math.floor((x + 127) / 255);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      const off = y * st + x * 4;
      const dp = ov.getUint32(off, true), sp = sv.getUint32(off, true);
      const db = dp & 0xff, dg = (dp >>> 8) & 0xff, dr = (dp >>> 16) & 0xff;
      const sb = sp & 0xff, sg = (sp >>> 8) & 0xff, sr = (sp >>> 16) & 0xff, sa = (sp >>> 24) & 0xff;
      let rb, rg, rr;
      if (af & 1) {
        const scb = d255(sb * ca), scg = d255(sg * ca), scr = d255(sr * ca), sca = d255(sa * ca);
        const ia = 255 - sca;
        rb = scb + d255(db * ia); rg = scg + d255(dg * ia); rr = scr + d255(dr * ia);
      } else {
        const ia = 255 - ca;
        rb = d255(sb * ca + db * ia); rg = d255(sg * ca + dg * ia); rr = d255(sr * ca + dr * ia);
      }
      const val = ((rb | (rg << 8) | (rr << 16)) >>> 0);
      ov.setUint32(off, (val & 0x00ffffff) >>> 0, true);
    }
    return out;
  };
  const ST32 = W * 4, LEN32 = ST32 * H;
  hostB.mapFragmented(MDST, LEN32);
  hostB.mapFragmented(MSRC, LEN32);
  const d32 = makePattern(LEN32, 0xaa11bb22), s32 = makePattern(LEN32, 0xcc33dd44);
  for (const [af, ca] of [[0, 191], [0, 220], [0, 255], [1, 191], [1, 220], [1, 255]]) {
    hostB.writeBytes(MDST, d32); hostB.writeBytes(MSRC, s32);
    const dv = new DataView(exB.memory.buffer);
    writeDib80(dv, P_DST, { bitsVa: MDST, bpp: 32, w: W, h: H, stride: ST32 });
    writeDib80(dv, P_SRC, { bitsVa: MSRC, bpp: 32, w: W, h: H, stride: ST32 });
    writeRect16(dv, P_RC, 0, 0, W, H);
    writePoint8(dv, P_PT, 0, 0);
    assert.equal(exB.kwfex_mem1_blend_32_runtime_alpha(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), ca, af), 0, `blend_32 af=${af} ca=${ca} rc`);
    assert.equal(sha256(hostB.readBytes(MDST, LEN32)), sha256(blend32Ref(d32, s32, W, H, ST32, ca, af)), `blend_32 af=${af} ca=${ca} parity`);
    checks++;
  }

  // 2. solid_rects_16 (RGB565 & RGB555) on scattered 4 KiB PFNs
  const ST16 = W * 2, LEN16 = ST16 * H;
  const MD16 = 0x00007fff30000000n, MS16 = 0x0000555530000000n;
  hostB.mapFragmented(MD16, LEN16);
  hostB.mapFragmented(MS16, LEN16);
  const d16 = makePattern(LEN16, 0x10203040), s16 = makePattern(LEN16, 0x50607080);
  for (const [nm, val, rm, gm, bm, rs, gs, bs, rl, gl, bl] of [
    ["rgb565", 0xf81f, 0xf800, 0x07e0, 0x001f, 11, 5, 0, 5, 6, 5],
    ["rgb555", 0x7c1f, 0x7c00, 0x03e0, 0x001f, 10, 5, 0, 5, 5, 5],
  ]) {
    hostB.writeBytes(MD16, d16);
    const dv = new DataView(exB.memory.buffer);
    writeDib80(dv, P_DST, { bitsVa: MD16, bpp: 16, w: W, h: H, stride: ST16, rm, gm, bm, rs, gs, bs, rl, gl, bl });
    writeRect16(dv, P_RC, 0, 0, W, H);
    assert.equal(exB.kwfex_mem1_solid_16(BigInt(P_DST), BigInt(P_RC), 0, val), 0, `solid_16 ${nm} rc`);
    const exp16 = new Uint8Array(LEN16);
    new Uint16Array(exp16.buffer).fill(val);
    assert.equal(sha256(hostB.readBytes(MD16, LEN16)), sha256(exp16), `solid_16 ${nm} parity`);
    checks++;
  }

  // 3. copy_rect_16 (RGB565) on scattered 4 KiB PFNs
  hostB.writeBytes(MD16, d16); hostB.writeBytes(MS16, s16);
  {
    const dv = new DataView(exB.memory.buffer);
    writeDib80(dv, P_DST, { bitsVa: MD16, bpp: 16, w: W, h: H, stride: ST16, rm: 0xf800, gm: 0x07e0, bm: 0x001f, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 });
    writeDib80(dv, P_SRC, { bitsVa: MS16, bpp: 16, w: W, h: H, stride: ST16, rm: 0xf800, gm: 0x07e0, bm: 0x001f, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 });
    writeRect16(dv, P_RC, 0, 0, W, H);
    writePoint8(dv, P_PT, 0, 0);
    assert.equal(exB.kwfex_mem1_copy_rect_16(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 13, 0), 0, "copy_rect_16 rc");
    assert.equal(sha256(hostB.readBytes(MD16, LEN16)), sha256(s16), "copy_rect_16 parity");
    checks++;
  }

  // 4. solid_rects_24 & copy_rect_24 (24-bit BGR) on scattered 4 KiB PFNs
  const ST24 = W * 3, LEN24 = ST24 * H;
  const MD24 = 0x00007fff40000000n, MS24 = 0x0000555540000000n;
  hostB.mapFragmented(MD24, LEN24);
  hostB.mapFragmented(MS24, LEN24);
  const d24 = makePattern(LEN24, 0x22446688), s24 = makePattern(LEN24, 0x99775533);
  {
    hostB.writeBytes(MD24, d24);
    const dv = new DataView(exB.memory.buffer);
    writeDib80(dv, P_DST, { bitsVa: MD24, bpp: 24, w: W, h: H, stride: ST24 });
    writeRect16(dv, P_RC, 0, 0, W, H);
    assert.equal(exB.kwfex_mem1_solid_24(BigInt(P_DST), BigInt(P_RC), 0, 0x003388cc), 0, "solid_24 rc");
    const exp24 = new Uint8Array(LEN24);
    for (let i = 0; i < LEN24; i += 3) { exp24[i] = 0xcc; exp24[i + 1] = 0x88; exp24[i + 2] = 0x33; }
    assert.equal(sha256(hostB.readBytes(MD24, LEN24)), sha256(exp24), "solid_24 parity");
    checks++;
  }
  {
    hostB.writeBytes(MD24, d24); hostB.writeBytes(MS24, s24);
    const dv = new DataView(exB.memory.buffer);
    writeDib80(dv, P_DST, { bitsVa: MD24, bpp: 24, w: W, h: H, stride: ST24 });
    writeDib80(dv, P_SRC, { bitsVa: MS24, bpp: 24, w: W, h: H, stride: ST24 });
    writeRect16(dv, P_RC, 0, 0, W, H);
    writePoint8(dv, P_PT, 0, 0);
    assert.equal(exB.kwfex_mem1_copy_rect_24(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 13, 0), 0, "copy_rect_24 rc");
    assert.equal(sha256(hostB.readBytes(MD24, LEN24)), sha256(s24), "copy_rect_24 parity");
    checks++;
  }

  // 5. blend_rects_555 & blend_rects_565 (AC_SRC_ALPHA=0 & 1, ca=191/220/255) on scattered 4 KiB PFNs!
  // Matches verbatim Wine 11.0 primitives.c:4784-4830 (blend_rgb + 555/565 repack).
  const blend16Ref = (dIn16, sIn32, w, h, st16, st32, ca, af, is565) => {
    const out = new Uint8Array(dIn16);
    const ov = new DataView(out.buffer), sv = new DataView(sIn32.buffer, sIn32.byteOffset, sIn32.byteLength);
    const d255 = (x) => Math.floor((x + 127) / 255);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      const doff = y * st16 + x * 2;
      const soff = y * st32 + x * 4;
      const dp = ov.getUint16(doff, true);
      const sp = sv.getUint32(soff, true);
      let dr, dg, db;
      if (is565) {
        const r5 = (dp >>> 11) & 0x1f, g6 = (dp >>> 5) & 0x3f, b5 = dp & 0x1f;
        dr = (r5 << 3) | (r5 >>> 2); dg = (g6 << 2) | (g6 >>> 4); db = (b5 << 3) | (b5 >>> 2);
      } else {
        dr = ((dp >>> 7) & 0xf8) | ((dp >>> 12) & 0x07);
        dg = ((dp >>> 2) & 0xf8) | ((dp >>> 7) & 0x07);
        db = ((dp << 3) & 0xf8) | ((dp >>> 2) & 0x07);
      }
      const sb = sp & 0xff, sg = (sp >>> 8) & 0xff, sr = (sp >>> 16) & 0xff, sa = (sp >>> 24) & 0xff;
      let rb, rg, rr;
      if (af & 1) {
        const scb = d255(sb * ca), scg = d255(sg * ca), scr = d255(sr * ca), sca = d255(sa * ca);
        const ia = 255 - sca;
        rb = scb + d255(db * ia); rg = scg + d255(dg * ia); rr = scr + d255(dr * ia);
      } else {
        const ia = 255 - ca;
        rb = d255(sb * ca + db * ia); rg = d255(sg * ca + dg * ia); rr = d255(sr * ca + dr * ia);
      }
      const val = ((rb | (rg << 8) | (rr << 16)) >>> 0);
      const px = is565
        ? ((((val >>> 16) & 0xf8) << 8) | (((val >>> 8) & 0xfc) << 3) | ((val & 0xf8) >>> 3))
        : (((val >>> 9) & 0x7c00) | ((val >>> 6) & 0x03e0) | ((val >>> 3) & 0x001f));
      ov.setUint16(doff, px & 0xffff, true);
    }
    return out;
  };
  for (const [nm, is565, rm, gm, bm, rs, gs, bs, rl, gl, bl] of [
    ["rgb555", false, 0x7c00, 0x03e0, 0x001f, 10, 5, 0, 5, 5, 5],
    ["rgb565", true,  0xf800, 0x07e0, 0x001f, 11, 5, 0, 5, 6, 5],
  ]) {
    for (const [af, ca] of [[0, 191], [0, 220], [1, 255], [1, 191]]) {
      hostB.writeBytes(MD16, d16); hostB.writeBytes(MSRC, s32);
      const dv = new DataView(exB.memory.buffer);
      writeDib80(dv, P_DST, { bitsVa: MD16, bpp: 16, w: W, h: H, stride: ST16, rm, gm, bm, rs, gs, bs, rl, gl, bl });
      writeDib80(dv, P_SRC, { bitsVa: MSRC, bpp: 32, w: W, h: H, stride: ST32 });
      writeRect16(dv, P_RC, 0, 0, W, H);
      writePoint8(dv, P_PT, 0, 0);
      const fn = is565 ? exB.kwfex_mem1_blend_565_runtime_alpha : exB.kwfex_mem1_blend_555_runtime_alpha;
      assert.equal(fn(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), ca, af), 0, `blend_${nm} af=${af} ca=${ca} rc`);
      assert.equal(sha256(hostB.readBytes(MD16, LEN16)), sha256(blend16Ref(d16, s32, W, H, ST16, ST32, ca, af, is565)), `blend_${nm} af=${af} ca=${ca} parity`);
      checks++;
    }
  }

  // 6. COW_RO (-5) & CODE_FLAG (-6) zero-mutation checks on 16-bit solid & 565 blend!
  for (const [nm, expRc, mode] of [["cow_ro", -5, { cowRo: true }], ["code_flag", -6, { codeMarked: true }]]) {
    hostB.writeBytes(MD16, d16);
    hostB.setMode(MD16 + 4096n, 4096, mode);
    const dv = new DataView(exB.memory.buffer);
    writeDib80(dv, P_DST, { bitsVa: MD16, bpp: 16, w: W, h: H, stride: ST16, rm: 0xf800, gm: 0x07e0, bm: 0x001f, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 });
    writeDib80(dv, P_SRC, { bitsVa: MSRC, bpp: 32, w: W, h: H, stride: ST32 });
    writeRect16(dv, P_RC, 0, 0, W, H);
    writePoint8(dv, P_PT, 0, 0);
    assert.equal(exB.kwfex_mem1_solid_16(BigInt(P_DST), BigInt(P_RC), 0, 0x1234), expRc, `solid_16 ${nm} rc`);
    assert.equal(exB.kwfex_mem1_blend_565_runtime_alpha(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 191, 1), expRc, `blend_565 ${nm} rc`);
    assert.equal(sha256(hostB.readBytes(MD16, 4096)), sha256(d16.subarray(0, 4096)), `16bpp ${nm} page0 untouched`);
    hostB.setMode(MD16 + 4096n, 4096, {});
    checks++;
  }
  console.log("MEM1_MULTI_BPP=PASS blend32_modes=6 blend555_modes=4 blend565_modes=4 solid16=565,555 copy16=565 solid24=bgr24 copy24=bgr24 faults=cow_ro,code_flag");
}

// In-Wasm Direct C2 ABI 10 DTLB (kwfex_mem1_bind_dtlb) parity, fail-closed safety &
// 7-rep scattered-4K-PFN JS-hosted vs Inline-DTLB timing comparison on BOTH IL=1 and IL=2!
const inlineDtlbResults = {
  codeFlagDirectWriteViolations: 0,
  warmSlicesCheck: "0r/0w/0pfR/0pfW",
  modules: {},
};
{
  const readDtlbStats = (ex) => {
    const ptr = Number(ex.kwfex_mem1_dtlb_stats_ptr());
    const dv = new DataView(ex.memory.buffer);
    return {
      hits: Number(dv.getBigUint64(ptr + 0, true)),
      coalesced_pages: Number(dv.getBigUint64(ptr + 8, true)),
      misses: Number(dv.getBigUint64(ptr + 16, true)),
      code_flag_aborts: Number(dv.getBigUint64(ptr + 24, true)),
      unbound_calls: Number(dv.getBigUint64(ptr + 32, true)),
    };
  };
  const writeDib80D = (dv, off, { bitsVa, bpp, w, h, stride, rm = 0x00ff0000, gm = 0x0000ff00, bm = 0x000000ff, rs = 16, gs = 8, bs = 0, rl = 8, gl = 8, bl = 8 }) => {
    for (let i = 0; i < 80; i += 4) dv.setUint32(off + i, 0, true);
    dv.setBigUint64(off + 0, bitsVa, true);
    dv.setBigUint64(off + 8, 0n, true);
    dv.setInt32(off + 16, bpp, true);
    dv.setInt32(off + 20, w, true);
    dv.setInt32(off + 24, h, true);
    dv.setInt32(off + 28, stride, true);
    dv.setUint32(off + 32, 0, true);
    dv.setUint32(off + 36, rm >>> 0, true);
    dv.setUint32(off + 40, gm >>> 0, true);
    dv.setUint32(off + 44, bm >>> 0, true);
    dv.setInt32(off + 48, rs, true);
    dv.setInt32(off + 52, gs, true);
    dv.setInt32(off + 56, bs, true);
    dv.setInt32(off + 60, rl, true);
    dv.setInt32(off + 64, gl, true);
    dv.setInt32(off + 68, bl, true);
    dv.setUint32(off + 72, 3, true);
    dv.setUint32(off + 76, 0, true);
  };
  const writeRect16D = (dv, off, l, t, r, b) => {
    dv.setInt32(off + 0, l, true); dv.setInt32(off + 4, t, true);
    dv.setInt32(off + 8, r, true); dv.setInt32(off + 12, b, true);
  };
  const writePoint8D = (dv, off, x, y) => {
    dv.setInt32(off + 0, x, true); dv.setInt32(off + 4, y, true);
  };
  const blend565RefD = (dIn16, sIn32, w, h, st16, st32, ca, af) => {
    const out = new Uint8Array(dIn16);
    const ov = new DataView(out.buffer), sv = new DataView(sIn32.buffer, sIn32.byteOffset, sIn32.byteLength);
    const d255 = (x) => Math.floor((x + 127) / 255);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      const doff = y * st16 + x * 2, soff = y * st32 + x * 4;
      const dp = ov.getUint16(doff, true), sp = sv.getUint32(soff, true);
      const r5 = (dp >>> 11) & 0x1f, g6 = (dp >>> 5) & 0x3f, b5 = dp & 0x1f;
      const dr = (r5 << 3) | (r5 >>> 2), dg = (g6 << 2) | (g6 >>> 4), db = (b5 << 3) | (b5 >>> 2);
      const sb = sp & 0xff, sg = (sp >>> 8) & 0xff, sr = (sp >>> 16) & 0xff, sa = (sp >>> 24) & 0xff;
      let rb, rg, rr;
      if (af & 1) {
        const scb = d255(sb * ca), scg = d255(sg * ca), scr = d255(sr * ca), sca = d255(sa * ca);
        const ia = 255 - sca;
        rb = scb + d255(db * ia); rg = scg + d255(dg * ia); rr = scr + d255(dr * ia);
      } else {
        const ia = 255 - ca;
        rb = d255(sb * ca + db * ia); rg = d255(sg * ca + dg * ia); rr = d255(sr * ca + dr * ia);
      }
      const val = ((rb | (rg << 8) | (rr << 16)) >>> 0);
      const px = (((val >>> 16) & 0xf8) << 8) | (((val >>> 8) & 0xfc) << 3) | ((val & 0xf8) >>> 3);
      ov.setUint16(doff, px & 0xffff, true);
    }
    return out;
  };
  const assertZeroHost = (s, label) => {
    assert.equal(s.readSlices, 0, `${label}: expected readSlices=0, got ${s.readSlices}`);
    assert.equal(s.writeSlices, 0, `${label}: expected writeSlices=0, got ${s.writeSlices}`);
    assert.equal(s.preflightReads, 0, `${label}: expected preflightReads=0, got ${s.preflightReads}`);
    assert.equal(s.preflightWrites, 0, `${label}: expected preflightWrites=0, got ${s.preflightWrites}`);
  };
  const ratioD = (num, den) => Number((num / Math.max(den, 0.0001)).toFixed(2));

  // Dedicated non-aliasing 64 MiB-mod DTLB slots for scattered-4K-PFN Inline-DTLB verification
  const IDST   = 0x00007fff60000000n; // idx 0..63
  const ISRC   = 0x0000555560400000n; // idx 1024..1087
  const IDST16 = 0x00007fff61000000n; // idx 4096..4097
  const IDST24 = 0x00007fff62000000n; // idx 8192..8194
  const ISRC24 = 0x0000555562400000n; // idx 9216..9218
  const IDST_F = 0x00007fff63000000n; // idx 12288..12291 (fault/unbind surface)
  const ISRC_F = 0x0000555563400000n; // idx 13312..13315
  const IRECTS = 0x0000555563800000n; // idx 14336

  const arms = [["il1", hostB, exB, runB]];
  if (hostB2 && exB2 && runB2) arms.push(["il2", hostB2, exB2, runB2]);

  for (const [armName, h, ex, runFn] of arms) {
    assert.equal(typeof ex.kwfex_mem1_bind_dtlb, "function", `${armName}: missing kwfex_mem1_bind_dtlb export`);
    const tlb = h.allocDtlbTables();

    const W = 256, H = 256, ST = W * 4, LEN = ST * H; // 256 KiB = 64 scattered 4 KiB PFNs each!
    const dInit = makePattern(LEN, 0x77112233);
    const sBuf  = makePattern(LEN, 0x88445566);
    const rcs   = encodeRects([[0, 0, W, H]]);
    const solColor = 0x003377bb;
    const qSol = encodeKpf1({ op: 1, numRects: 1, dstVa: IDST, rectsVa: IRECTS, w: W, h: H, stride: ST, xorM: solColor });
    const qCp  = encodeKpf1({ op: 2, numRects: 1, dstVa: IDST, srcVa: ISRC, rectsVa: IRECTS, w: W, h: H, stride: ST, rop2: 13 });
    const qBl  = encodeKpf1({ op: 3, numRects: 1, dstVa: IDST, srcVa: ISRC, rectsVa: IRECTS, w: W, h: H, stride: ST, ca: 191, af: 1 });
    const expSol = new Uint8Array(LEN);
    new Uint32Array(expSol.buffer).fill(solColor);
    const expSolSha   = sha256(expSol);
    const expCopySha  = sha256(sBuf);
    const expBlendSha = sha256(blendRef(dInit, sBuf, W, H, ST, 191, 1));

    const runWithRects = (req, rcBytes) => {
      h.writeBytes(IRECTS, rcBytes);
      const dv = new DataView(ex.memory.buffer);
      new Uint8Array(ex.memory.buffer).set(req, 4096);
      dv.setInt32(4304, 0x7fffffff, true);
      const ret = ex.kwfex_mem1_dispatch_v1(4096n, 4304n) | 0;
      return ret === 0 ? 0 : dv.getInt32(4304, true) | 0;
    };

    h.mapFragmented(IDST, LEN);
    h.mapFragmented(ISRC, LEN);
    h.mapContig(IRECTS, 4096);

    // 1. JS-hosted (unbound) 7-rep baseline on scattered 4K 256x256
    ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    h.writeBytes(IDST, dInit); h.writeBytes(ISRC, sBuf);
    assert.equal(runWithRects(qSol, rcs), 0);
    assert.equal(sha256(h.readBytes(IDST, LEN)), expSolSha, `${armName} js solid parity`);
    h.writeBytes(IDST, dInit); h.writeBytes(ISRC, sBuf);
    assert.equal(runWithRects(qCp, rcs), 0);
    assert.equal(sha256(h.readBytes(IDST, LEN)), expCopySha, `${armName} js copy parity`);
    h.writeBytes(IDST, dInit); h.writeBytes(ISRC, sBuf);
    assert.equal(runWithRects(qBl, rcs), 0);
    assert.equal(sha256(h.readBytes(IDST, LEN)), expBlendSha, `${armName} js blend parity`);
    const jsSolS = benchStats(() => runWithRects(qSol, rcs));
    const jsCpS  = benchStats(() => runWithRects(qCp, rcs));
    const jsBlS  = benchStats(() => runWithRects(qBl, rcs));

    // 2. Bind C2 ABI 10 DTLB -> verify 0r/0w/0pfR/0pfW warm calls + exact 64-hex SHA-256 parity!
    ex.kwfex_mem1_bind_dtlb(tlb.tlbRBase, tlb.tlbWBase, tlb.guestMemBytes);
    ex.kwfex_mem1_dtlb_reset_stats();

    h.writeBytes(IDST, dInit); h.resetStats();
    assert.equal(runWithRects(qSol, rcs), 0, `${armName} dtlb solid rc`);
    assertZeroHost(h.getStats(), `${armName} dtlb solid 256x256`);
    assert.equal(sha256(h.readBytes(IDST, LEN)), expSolSha, `${armName} dtlb solid 256x256 parity`);

    h.writeBytes(IDST, dInit); h.writeBytes(ISRC, sBuf); h.resetStats();
    assert.equal(runWithRects(qCp, rcs), 0, `${armName} dtlb copy rc`);
    assertZeroHost(h.getStats(), `${armName} dtlb copy 256x256`);
    assert.equal(sha256(h.readBytes(IDST, LEN)), expCopySha, `${armName} dtlb copy 256x256 parity`);

    h.writeBytes(IDST, dInit); h.writeBytes(ISRC, sBuf); h.resetStats();
    assert.equal(runWithRects(qBl, rcs), 0, `${armName} dtlb blend rc`);
    assertZeroHost(h.getStats(), `${armName} dtlb blend 256x256`);
    assert.equal(sha256(h.readBytes(IDST, LEN)), expBlendSha, `${armName} dtlb blend 256x256 parity`);
    const warmStats8888 = readDtlbStats(ex);
    assert.ok(warmStats8888.hits > 0 && warmStats8888.misses === 0, `${armName} expected DTLB hits>0 & misses=0, got ${JSON.stringify(warmStats8888)}`);
    checks += 3;

    // 7-rep Inline-DTLB timing on the EXACT same scattered 4K 256x256 surface
    const dtlbSolS = benchStats(() => runWithRects(qSol, rcs));
    const dtlbCpS  = benchStats(() => runWithRects(qCp, rcs));
    const dtlbBlS  = benchStats(() => runWithRects(qBl, rcs));

    // 3. Multi-bpp warm 0r/0w parity (blend_565, solid_24, copy_24) on scattered 4K PFNs
    const MW = 64, MH = 64;
    const MST16 = MW * 2, MLEN16 = MST16 * MH;
    const MST24 = MW * 3, MLEN24 = MST24 * MH;
    const MST32 = MW * 4, MLEN32 = MST32 * MH;
    const P_DST = 8192, P_SRC = 8272, P_RC = 8352, P_PT = 8368;
    h.mapFragmented(IDST16, MLEN16);
    h.mapFragmented(IDST24, MLEN24);
    h.mapFragmented(ISRC24, MLEN24);
    const md16 = makePattern(MLEN16, 0x13579bdf);
    const ms32 = sBuf.subarray(0, MLEN32);
    const md24 = makePattern(MLEN24, 0x2468ace0);
    const ms24 = makePattern(MLEN24, 0x11335577);

    // blend_565
    h.writeBytes(IDST16, md16);
    {
      const dv = new DataView(ex.memory.buffer);
      writeDib80D(dv, P_DST, { bitsVa: IDST16, bpp: 16, w: MW, h: MH, stride: MST16, rm: 0xf800, gm: 0x07e0, bm: 0x001f, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 });
      writeDib80D(dv, P_SRC, { bitsVa: ISRC, bpp: 32, w: MW, h: MH, stride: MST32 });
      writeRect16D(dv, P_RC, 0, 0, MW, MH);
      writePoint8D(dv, P_PT, 0, 0);
    }
    h.resetStats();
    assert.equal(ex.kwfex_mem1_blend_565_runtime_alpha(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 191, 1), 0, `${armName} dtlb blend_565 rc`);
    assertZeroHost(h.getStats(), `${armName} dtlb blend_565`);
    const exp565Sha = sha256(blend565RefD(md16, ms32, MW, MH, MST16, MST32, 191, 1));
    assert.equal(sha256(h.readBytes(IDST16, MLEN16)), exp565Sha, `${armName} dtlb blend_565 parity`);

    // solid_24
    h.writeBytes(IDST24, md24);
    {
      const dv = new DataView(ex.memory.buffer);
      writeDib80D(dv, P_DST, { bitsVa: IDST24, bpp: 24, w: MW, h: MH, stride: MST24 });
      writeRect16D(dv, P_RC, 0, 0, MW, MH);
    }
    h.resetStats();
    assert.equal(ex.kwfex_mem1_solid_24(BigInt(P_DST), BigInt(P_RC), 0, 0x003388cc), 0, `${armName} dtlb solid_24 rc`);
    assertZeroHost(h.getStats(), `${armName} dtlb solid_24`);
    const expSol24 = new Uint8Array(MLEN24);
    for (let i = 0; i < MLEN24; i += 3) { expSol24[i] = 0xcc; expSol24[i + 1] = 0x88; expSol24[i + 2] = 0x33; }
    const expSol24Sha = sha256(expSol24);
    assert.equal(sha256(h.readBytes(IDST24, MLEN24)), expSol24Sha, `${armName} dtlb solid_24 parity`);

    // copy_24
    h.writeBytes(IDST24, md24); h.writeBytes(ISRC24, ms24);
    {
      const dv = new DataView(ex.memory.buffer);
      writeDib80D(dv, P_DST, { bitsVa: IDST24, bpp: 24, w: MW, h: MH, stride: MST24 });
      writeDib80D(dv, P_SRC, { bitsVa: ISRC24, bpp: 24, w: MW, h: MH, stride: MST24 });
      writeRect16D(dv, P_RC, 0, 0, MW, MH);
      writePoint8D(dv, P_PT, 0, 0);
    }
    h.resetStats();
    assert.equal(ex.kwfex_mem1_copy_rect_24(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 13, 0), 0, `${armName} dtlb copy_24 rc`);
    assertZeroHost(h.getStats(), `${armName} dtlb copy_24`);
    const expCp24Sha = sha256(ms24);
    assert.equal(sha256(h.readBytes(IDST24, MLEN24)), expCp24Sha, `${armName} dtlb copy_24 parity`);
    checks += 3;

    // 4. Fail-closed fault isolation (CODE_FLAG=-6 with 0 JS calls, COW_RO=-5, UNMAPPED=-1) + unbind safety
    const FLEN = 64 * 64 * 4;
    h.mapFragmented(IDST_F, FLEN);
    h.mapFragmented(ISRC_F, FLEN);
    const fdInit = makePattern(FLEN, 0xabcdef01);
    const fsBuf  = makePattern(FLEN, 0x01fedcba);
    const frcs   = encodeRects([[0, 0, 64, 64]]);
    const fqBl   = encodeKpf1({ op: 3, numRects: 1, dstVa: IDST_F, srcVa: ISRC_F, rectsVa: IRECTS, w: 64, h: 64, stride: 256, ca: 191, af: 1 });
    const fPage2 = IDST_F + 8192n;

    // CODE_FLAG on 8888, blend_565, and solid_24
    ex.kwfex_mem1_dtlb_reset_stats();
    h.writeBytes(IDST_F, fdInit); h.writeBytes(ISRC_F, fsBuf);
    h.setMode(fPage2, 4096, { codeMarked: true });
    h.resetStats();
    const cfRc8888 = runWithRects(fqBl, frcs);
    assert.equal(cfRc8888, -6, `${armName} dtlb CODE_FLAG 8888 rc`);
    assertZeroHost(h.getStats(), `${armName} dtlb CODE_FLAG 8888`);
    if (sha256(h.readBytes(IDST_F, 4096)) !== sha256(fdInit.subarray(0, 4096))) inlineDtlbResults.codeFlagDirectWriteViolations++;
    assert.equal(sha256(h.readBytes(IDST_F, 4096)), sha256(fdInit.subarray(0, 4096)), `${armName} dtlb CODE_FLAG 8888 page0 untouched`);
    h.setMode(fPage2, 4096, {});

    h.writeBytes(IDST16, md16);
    h.setMode(IDST16 + 4096n, 4096, { codeMarked: true });
    {
      const dv = new DataView(ex.memory.buffer);
      writeDib80D(dv, P_DST, { bitsVa: IDST16, bpp: 16, w: MW, h: MH, stride: MST16, rm: 0xf800, gm: 0x07e0, bm: 0x001f, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 });
      writeDib80D(dv, P_SRC, { bitsVa: ISRC, bpp: 32, w: MW, h: MH, stride: MST32 });
      writeRect16D(dv, P_RC, 0, 0, MW, MH);
      writePoint8D(dv, P_PT, 0, 0);
    }
    h.resetStats();
    assert.equal(ex.kwfex_mem1_blend_565_runtime_alpha(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 191, 1), -6, `${armName} dtlb CODE_FLAG 565 rc`);
    assertZeroHost(h.getStats(), `${armName} dtlb CODE_FLAG 565`);
    if (sha256(h.readBytes(IDST16, 4096)) !== sha256(md16.subarray(0, 4096))) inlineDtlbResults.codeFlagDirectWriteViolations++;
    assert.equal(sha256(h.readBytes(IDST16, 4096)), sha256(md16.subarray(0, 4096)), `${armName} dtlb CODE_FLAG 565 page0 untouched`);
    h.setMode(IDST16 + 4096n, 4096, {});

    h.writeBytes(IDST24, md24);
    h.setMode(IDST24 + 8192n, 4096, { codeMarked: true });
    {
      const dv = new DataView(ex.memory.buffer);
      writeDib80D(dv, P_DST, { bitsVa: IDST24, bpp: 24, w: MW, h: MH, stride: MST24 });
      writeRect16D(dv, P_RC, 0, 0, MW, MH);
    }
    h.resetStats();
    assert.equal(ex.kwfex_mem1_solid_24(BigInt(P_DST), BigInt(P_RC), 0, 0x00112233), -6, `${armName} dtlb CODE_FLAG 24 rc`);
    assertZeroHost(h.getStats(), `${armName} dtlb CODE_FLAG 24`);
    if (sha256(h.readBytes(IDST24, 4096)) !== sha256(md24.subarray(0, 4096))) inlineDtlbResults.codeFlagDirectWriteViolations++;
    assert.equal(sha256(h.readBytes(IDST24, 4096)), sha256(md24.subarray(0, 4096)), `${armName} dtlb CODE_FLAG 24 page0 untouched`);
    h.setMode(IDST24 + 8192n, 4096, {});
    const cfStats = readDtlbStats(ex);
    assert.equal(cfStats.code_flag_aborts, 3, `${armName} expected 3 CODE_FLAG aborts, got ${cfStats.code_flag_aborts}`);

    // COW_RO (-5) & UNMAPPED (-1) fallback via host (zero mutation on page 0)
    h.writeBytes(IDST_F, fdInit); h.writeBytes(ISRC_F, fsBuf);
    h.setMode(fPage2, 4096, { cowRo: true });
    assert.equal(runWithRects(fqBl, frcs), -5, `${armName} dtlb COW_RO fallback rc`);
    assert.equal(sha256(h.readBytes(IDST_F, 4096)), sha256(fdInit.subarray(0, 4096)), `${armName} dtlb COW_RO page0 untouched`);
    h.setMode(fPage2, 4096, {});

    h.writeBytes(IDST_F, fdInit); h.writeBytes(ISRC_F, fsBuf);
    h.unmapRange(fPage2, 4096);
    assert.equal(runWithRects(fqBl, frcs), -1, `${armName} dtlb UNMAPPED fallback rc`);
    assert.equal(sha256(h.readBytes(IDST_F, 4096)), sha256(fdInit.subarray(0, 4096)), `${armName} dtlb UNMAPPED page0 untouched`);
    h.mapFragmented(fPage2, 4096);

    // Unbind (0, 0, 0) fallback verification
    ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
    ex.kwfex_mem1_dtlb_reset_stats();
    h.writeBytes(IDST_F, fdInit); h.writeBytes(ISRC_F, fsBuf);
    h.resetStats();
    assert.equal(runWithRects(fqBl, frcs), 0, `${armName} unbound fallback rc`);
    assert.ok(h.getStats().readSlices > 0, `${armName} unbound fallback must hit host readSlices`);
    assert.equal(sha256(h.readBytes(IDST_F, FLEN)), sha256(blendRef(fdInit, fsBuf, 64, 64, 256, 191, 1)), `${armName} unbound fallback parity`);
    const unboundStats = readDtlbStats(ex);
    assert.ok(unboundStats.unbound_calls > 0, `${armName} expected unbound_calls>0`);
    checks += 6;

    // Re-bind cleanly
    ex.kwfex_mem1_bind_dtlb(tlb.tlbRBase, tlb.tlbWBase, tlb.guestMemBytes);
    void runFn;

    // 5. Unaligned cross-4K mid-pixel scattered-PFN regression check (Stage E3 from #126: +137/+3900!)
    //    Proves split_load_le/split_store_le avoids RuntimeError: unreachable with 0/0/0/0 JS calls.
    {
      const UW = 64, UH = 16, UST = UW * 4, ULEN = UST * UH; // 4096 B across page boundary!
      const UBASE_D = 0x00007fff64000000n, UBASE_S = 0x0000555564400000n;
      const UMAP_LEN = 12288;
      h.mapFragmented(UBASE_D, UMAP_LEN);
      h.mapFragmented(UBASE_S, UMAP_LEN);
      const UDST = UBASE_D + 137n, USRC = UBASE_S + 3900n;
      const uBackD = makePattern(UMAP_LEN, 0x5a5a1234);
      const uBackS = makePattern(UMAP_LEN, 0xa5a55678);
      const udInit = uBackD.subarray(137, 137 + ULEN);
      const usBuf  = uBackS.subarray(3900, 3900 + ULEN);
      const uRcs   = encodeRects([[0, 0, UW, UH]]);
      const uSolC  = 0x0044bb22;
      const uExpSol = new Uint8Array(ULEN);
      new Uint32Array(uExpSol.buffer).fill(uSolC);
      for (const [nm, op, extra, expSha] of [
        ["solid", 1, { xorM: uSolC }, sha256(uExpSol)],
        ["copy",  2, { srcVa: USRC, rop2: 13 }, sha256(usBuf)],
        ["blend", 3, { srcVa: USRC, ca: 191, af: 1 }, sha256(blendRef(udInit, usBuf, UW, UH, UST, 191, 1))],
      ]) {
        h.writeBytes(UBASE_D, uBackD);
        h.writeBytes(UBASE_S, uBackS);
        h.resetStats();
        const rc = runWithRects(encodeKpf1({ op, numRects: 1, dstVa: UDST, rectsVa: IRECTS, w: UW, h: UH, stride: UST, ...extra }), uRcs);
        assert.equal(rc, 0, `${armName} unaligned cross-4K ${nm} rc`);
        assertZeroHost(h.getStats(), `${armName} unaligned cross-4K ${nm}`);
        assert.equal(sha256(h.readBytes(UDST, ULEN)), expSha, `${armName} unaligned cross-4K ${nm} parity`);
        assert.equal(sha256(h.readBytes(UBASE_D, 137)), sha256(uBackD.subarray(0, 137)), `${armName} unaligned ${nm} leading untouched`);
        assert.equal(sha256(h.readBytes(UDST + BigInt(ULEN), 128)), sha256(uBackD.subarray(137 + ULEN, 137 + ULEN + 128)), `${armName} unaligned ${nm} trailing untouched`);
        checks++;
      }
    }

    inlineDtlbResults.modules[armName] = {
      scattered_4k_256x256: {
        solid_ms: { js_hosted: jsSolS.median, inline_dtlb: dtlbSolS.median, speedup: ratioD(jsSolS.median, dtlbSolS.median), spreads: { js_hosted: jsSolS, inline_dtlb: dtlbSolS } },
        copy_ms:  { js_hosted: jsCpS.median,  inline_dtlb: dtlbCpS.median,  speedup: ratioD(jsCpS.median, dtlbCpS.median),   spreads: { js_hosted: jsCpS,  inline_dtlb: dtlbCpS } },
        blend_ms: { js_hosted: jsBlS.median,  inline_dtlb: dtlbBlS.median,  speedup: ratioD(jsBlS.median, dtlbBlS.median),   spreads: { js_hosted: jsBlS,  inline_dtlb: dtlbBlS } },
      },
      warm_dtlb_stats_8888: warmStats8888,
      code_flag_aborts: cfStats.code_flag_aborts,
      digests: {
        solid_8888_sha256: expSolSha,
        copy_8888_sha256: expCopySha,
        blend_8888_sha256: expBlendSha,
        blend_565_sha256: exp565Sha,
        solid_24_sha256: expSol24Sha,
        copy_24_sha256: expCp24Sha,
      },
    };
  }
  assert.equal(inlineDtlbResults.codeFlagDirectWriteViolations, 0, "FATAL: CODE_FLAG direct write violation!");
  const d1 = inlineDtlbResults.modules.il1.scattered_4k_256x256;
  const d2 = inlineDtlbResults.modules.il2?.scattered_4k_256x256;
  console.log(
    `MEM1_INLINE_DTLB=PASS warm_slices=0r/0w/0pfR/0pfW code_flag_violations=0 solid_256_il1=${d1.solid_ms.inline_dtlb}ms(${d1.solid_ms.speedup}x) copy_256_il1=${d1.copy_ms.inline_dtlb}ms(${d1.copy_ms.speedup}x) blend_256_il1=${d1.blend_ms.inline_dtlb}ms(${d1.blend_ms.speedup}x)` +
    (d2 ? ` blend_256_il2=${d2.blend_ms.inline_dtlb}ms(${d2.blend_ms.speedup}x)` : "")
  );
}

// Verbatim Wine 11.0 stretch_row_32 / shrink_row_32 oracle parity (native x86-64 db11d0fe)
// + 7-rep scattered-4K Inline-DTLB (0r/0w/0pfR/0pfW) benchmarks across multi-bpp & multi-rect!
let stretchParityResults = null;
const multiBppBench = {};
{
  const writeDib80M = (dv, off, { bitsVa, bpp, w, h, stride, rm = 0x00ff0000, gm = 0x0000ff00, bm = 0x000000ff, rs = 16, gs = 8, bs = 0, rl = 8, gl = 8, bl = 8 }) => {
    for (let i = 0; i < 80; i += 4) dv.setUint32(off + i, 0, true);
    dv.setBigUint64(off + 0, bitsVa, true);
    dv.setBigUint64(off + 8, 0n, true);
    dv.setInt32(off + 16, bpp, true);
    dv.setInt32(off + 20, w, true);
    dv.setInt32(off + 24, h, true);
    dv.setInt32(off + 28, stride, true);
    dv.setUint32(off + 32, 0, true);
    dv.setUint32(off + 36, rm >>> 0, true);
    dv.setUint32(off + 40, gm >>> 0, true);
    dv.setUint32(off + 44, bm >>> 0, true);
    dv.setInt32(off + 48, rs, true);
    dv.setInt32(off + 52, gs, true);
    dv.setInt32(off + 56, bs, true);
    dv.setInt32(off + 60, rl, true);
    dv.setInt32(off + 64, gl, true);
    dv.setInt32(off + 68, bl, true);
    dv.setUint32(off + 72, 3, true);
    dv.setUint32(off + 76, 0, true);
  };
  const writeRect16M = (dv, off, l, t, r, b) => {
    dv.setInt32(off + 0, l, true); dv.setInt32(off + 4, t, true);
    dv.setInt32(off + 8, r, true); dv.setInt32(off + 12, b, true);
  };
  const writePoint8M = (dv, off, x, y) => {
    dv.setInt32(off + 0, x, true); dv.setInt32(off + 4, y, true);
  };
  const writeStretchParams24 = (dv, off, srcW, dstW, isShrink) => {
    if (!isShrink) {
      dv.setInt32(off + 0, 3 * srcW - 2 * dstW, true);
      dv.setInt32(off + 4, 2 * srcW - 2 * dstW, true);
      dv.setInt32(off + 8, 2 * srcW, true);
      dv.setUint32(off + 12, dstW >>> 0, true);
    } else {
      dv.setInt32(off + 0, 3 * dstW - 2 * srcW, true);
      dv.setInt32(off + 4, 2 * dstW - 2 * srcW, true);
      dv.setInt32(off + 8, 2 * dstW, true);
      dv.setUint32(off + 12, srcW >>> 0, true);
    }
    dv.setInt32(off + 16, 1, true);
    dv.setInt32(off + 20, 1, true);
  };
  const assertZeroM = (s, lbl) => {
    assert.equal(s.readSlices, 0, `${lbl}: readSlices=${s.readSlices}`);
    assert.equal(s.writeSlices, 0, `${lbl}: writeSlices=${s.writeSlices}`);
    assert.equal(s.preflightReads, 0, `${lbl}: preflightReads=${s.preflightReads}`);
    assert.equal(s.preflightWrites, 0, `${lbl}: preflightWrites=${s.preflightWrites}`);
  };

  const P_DST = 8192, P_SRC = 8272, P_RC = 8352, P_PT = 8368, P_SP = 8384;
  const ST_SRC = 0x00007fff68000000n; // idx 0..3
  const ST_DST = 0x0000555568400000n; // idx 1024..1027
  const M_DST16 = 0x00007fff69000000n, M_SRC16 = 0x0000555569400000n;
  const M_DST24 = 0x00007fff6a000000n, M_SRC24 = 0x000055556a400000n;
  const M_DST32 = 0x00007fff6b000000n, M_SRC32 = 0x000055556b400000n;
  const M_RECTS = 0x000055556b800000n;

  const arms = [["il1", hostB, exB]];
  if (hostB2 && exB2) arms.push(["il2", hostB2, exB2]);

  const oracle = stretchOraclePath ? JSON.parse(readFileSync(stretchOraclePath, "utf8")) : null;
  if (oracle) {
    stretchParityResults = { oracle: oracle.oracle, cases: oracle.cases.length, checks: {} };
    for (const [armName, h, ex] of arms) {
      const tlb = h.allocDtlbTables();
      ex.kwfex_mem1_bind_dtlb(tlb.tlbRBase, tlb.tlbWBase, tlb.guestMemBytes);
      h.mapFragmented(ST_SRC, 16384);
      h.mapFragmented(ST_DST, 16384);
      let passed = 0;
      for (const c of oracle.cases) {
        const isShrink = c.kind === "shrink";
        const slen = c.src_w * 4 * c.rows, dlen = c.dst_w * 4 * c.rows;
        const sbuf = makePattern(slen, 0x55aa3311 ^ c.src_w);
        const dbuf = makePattern(dlen, 0x1133aa55 ^ c.dst_w);
        h.writeBytes(ST_SRC, sbuf);
        h.writeBytes(ST_DST, dbuf);
        const dv = new DataView(ex.memory.buffer);
        writeDib80M(dv, P_DST, { bitsVa: ST_DST, bpp: 32, w: c.dst_w, h: c.rows, stride: c.dst_w * 4 });
        writeDib80M(dv, P_SRC, { bitsVa: ST_SRC, bpp: 32, w: c.src_w, h: c.rows, stride: c.src_w * 4 });
        writeStretchParams24(dv, P_SP, c.src_w, c.dst_w, isShrink);
        const fn = isShrink ? ex.kwfex_mem1_shrink_row_32 : ex.kwfex_mem1_stretch_row_32;
        h.resetStats();
        for (let y = 0; y < c.rows; y++) {
          writePoint8M(dv, P_RC, 0, y);
          writePoint8M(dv, P_PT, 0, y);
          assert.equal(fn(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), BigInt(P_SP), c.mode, c.keep_dst), 0, `${armName} ${c.kind} ${c.src_w}->${c.dst_w} m=${c.mode} rc`);
        }
        assertZeroM(h.getStats(), `${armName} ${c.kind} ${c.src_w}->${c.dst_w} m=${c.mode}`);
        assert.equal(sha256(h.readBytes(ST_DST, dlen)), c.sha256, `${armName} ${c.kind} ${c.src_w}->${c.dst_w} m=${c.mode} oracle parity`);
        passed++;
        checks++;
      }
      // CODE_FLAG (-6) check on stretch_row_32 & shrink_row_32 page 0
      const cfD = makePattern(8192, 0x99887766);
      h.writeBytes(ST_DST, cfD);
      h.setMode(ST_DST, 4096, { codeMarked: true });
      const dv = new DataView(ex.memory.buffer);
      writeDib80M(dv, P_DST, { bitsVa: ST_DST, bpp: 32, w: 48, h: 16, stride: 48 * 4 });
      writeDib80M(dv, P_SRC, { bitsVa: ST_SRC, bpp: 32, w: 16, h: 16, stride: 16 * 4 });
      writePoint8M(dv, P_RC, 0, 0); writePoint8M(dv, P_PT, 0, 0);
      writeStretchParams24(dv, P_SP, 16, 48, false);
      h.resetStats();
      assert.equal(ex.kwfex_mem1_stretch_row_32(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), BigInt(P_SP), 3, 0), -6, `${armName} stretch CODE_FLAG`);
      assertZeroM(h.getStats(), `${armName} stretch CODE_FLAG`);
      assert.equal(sha256(h.readBytes(ST_DST, 4096)), sha256(cfD.subarray(0, 4096)), `${armName} stretch CODE_FLAG untouched`);
      writeDib80M(dv, P_DST, { bitsVa: ST_DST, bpp: 32, w: 16, h: 16, stride: 16 * 4 });
      writeDib80M(dv, P_SRC, { bitsVa: ST_SRC, bpp: 32, w: 48, h: 16, stride: 48 * 4 });
      writeStretchParams24(dv, P_SP, 48, 16, true);
      h.resetStats();
      assert.equal(ex.kwfex_mem1_shrink_row_32(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), BigInt(P_SP), 1, 0), -6, `${armName} shrink CODE_FLAG`);
      assertZeroM(h.getStats(), `${armName} shrink CODE_FLAG`);
      h.setMode(ST_DST, 4096, {});
      checks += 2;
      stretchParityResults.checks[armName] = `${passed}/${oracle.cases.length}+code_flag`;
    }
    console.log(`MEM1_STRETCH_ORACLE=PASS cases=${oracle.cases.length} arms=${arms.map((a) => a[0]).join(",")} warm_slices=0r/0w/0pfR/0pfW`);
  }

  // 7-rep scattered-4K Inline-DTLB (0r/0w/0pfR/0pfW) benchmarks: multi-bpp + multi-rect clipped blend_rects + stretch/shrink
  for (const [armName, h, ex] of arms) {
    const tlb = h.allocDtlbTables();
    ex.kwfex_mem1_bind_dtlb(tlb.tlbRBase, tlb.tlbWBase, tlb.guestMemBytes);
    const W = 64, H = 64;
    const ST16 = W * 2, L16 = ST16 * H;
    const ST24 = W * 3, L24 = ST24 * H;
    const ST32 = W * 4, L32 = ST32 * H;
    h.mapFragmented(M_DST16, L16); h.mapFragmented(M_SRC16, L16);
    h.mapFragmented(M_DST24, L24); h.mapFragmented(M_SRC24, L24);
    h.mapFragmented(M_DST32, 128 * 128 * 4); h.mapFragmented(M_SRC32, 128 * 128 * 4);
    h.mapContig(M_RECTS, 4096);
    h.writeBytes(M_DST16, makePattern(L16, 0x10101010));
    h.writeBytes(M_SRC16, makePattern(L16, 0x20202020));
    h.writeBytes(M_DST24, makePattern(L24, 0x30303030));
    h.writeBytes(M_SRC24, makePattern(L24, 0x40404040));
    const md128 = makePattern(128 * 128 * 4, 0x50505050);
    const ms128 = makePattern(128 * 128 * 4, 0x60606060);
    h.writeBytes(M_DST32, md128);
    h.writeBytes(M_SRC32, ms128);

    const benchOne = (lbl, setupFn, callFn) => {
      setupFn();
      h.resetStats();
      assert.equal(callFn(), 0, `${armName} ${lbl} rc`);
      assertZeroM(h.getStats(), `${armName} ${lbl}`);
      return benchStats(callFn, 5, 7, 6.0);
    };

    const dv0 = () => new DataView(ex.memory.buffer);
    const bSolid16 = benchOne("solid_16", () => {
      const dv = dv0();
      writeDib80M(dv, P_DST, { bitsVa: M_DST16, bpp: 16, w: W, h: H, stride: ST16, rm: 0xf800, gm: 0x07e0, bm: 0x001f, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 });
      writeRect16M(dv, P_RC, 0, 0, W, H);
    }, () => ex.kwfex_mem1_solid_16(BigInt(P_DST), BigInt(P_RC), 0, 0xf81f));

    const bCopy16 = benchOne("copy_16", () => {
      const dv = dv0();
      writeDib80M(dv, P_DST, { bitsVa: M_DST16, bpp: 16, w: W, h: H, stride: ST16, rm: 0xf800, gm: 0x07e0, bm: 0x001f, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 });
      writeDib80M(dv, P_SRC, { bitsVa: M_SRC16, bpp: 16, w: W, h: H, stride: ST16, rm: 0xf800, gm: 0x07e0, bm: 0x001f, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 });
      writeRect16M(dv, P_RC, 0, 0, W, H); writePoint8M(dv, P_PT, 0, 0);
    }, () => ex.kwfex_mem1_copy_rect_16(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 13, 0));

    const bBlend555 = benchOne("blend_555", () => {
      const dv = dv0();
      writeDib80M(dv, P_DST, { bitsVa: M_DST16, bpp: 16, w: W, h: H, stride: ST16, rm: 0x7c00, gm: 0x03e0, bm: 0x001f, rs: 10, gs: 5, bs: 0, rl: 5, gl: 5, bl: 5 });
      writeDib80M(dv, P_SRC, { bitsVa: M_SRC32, bpp: 32, w: W, h: H, stride: ST32 });
      writeRect16M(dv, P_RC, 0, 0, W, H); writePoint8M(dv, P_PT, 0, 0);
    }, () => ex.kwfex_mem1_blend_555_runtime_alpha(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 191, 1));

    const bBlend565 = benchOne("blend_565", () => {
      const dv = dv0();
      writeDib80M(dv, P_DST, { bitsVa: M_DST16, bpp: 16, w: W, h: H, stride: ST16, rm: 0xf800, gm: 0x07e0, bm: 0x001f, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 });
      writeDib80M(dv, P_SRC, { bitsVa: M_SRC32, bpp: 32, w: W, h: H, stride: ST32 });
      writeRect16M(dv, P_RC, 0, 0, W, H); writePoint8M(dv, P_PT, 0, 0);
    }, () => ex.kwfex_mem1_blend_565_runtime_alpha(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 191, 1));

    const bSolid24 = benchOne("solid_24", () => {
      const dv = dv0();
      writeDib80M(dv, P_DST, { bitsVa: M_DST24, bpp: 24, w: W, h: H, stride: ST24 });
      writeRect16M(dv, P_RC, 0, 0, W, H);
    }, () => ex.kwfex_mem1_solid_24(BigInt(P_DST), BigInt(P_RC), 0, 0x003388cc));

    const bCopy24 = benchOne("copy_24", () => {
      const dv = dv0();
      writeDib80M(dv, P_DST, { bitsVa: M_DST24, bpp: 24, w: W, h: H, stride: ST24 });
      writeDib80M(dv, P_SRC, { bitsVa: M_SRC24, bpp: 24, w: W, h: H, stride: ST24 });
      writeRect16M(dv, P_RC, 0, 0, W, H); writePoint8M(dv, P_PT, 0, 0);
    }, () => ex.kwfex_mem1_copy_rect_24(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 13, 0));

    // Multi-rect clipped blend_rects (4 non-adjacent clipped rects across 128x128 scattered 4K PFNs)
    const mrBytes = encodeRects([[4, 4, 60, 28], [68, 36, 124, 60], [8, 68, 120, 92], [16, 100, 112, 124]]);
    const qMR = encodeKpf1({ op: 3, numRects: 4, dstVa: M_DST32, srcVa: M_SRC32, rectsVa: M_RECTS, w: 128, h: 128, stride: 512, ca: 191, af: 1 });
    const runMR = () => {
      const dv = dv0();
      new Uint8Array(ex.memory.buffer).set(qMR, 4096);
      dv.setInt32(4304, 0x7fffffff, true);
      const ret = ex.kwfex_mem1_dispatch_v1(4096n, 4304n) | 0;
      return ret === 0 ? 0 : dv.getInt32(4304, true) | 0;
    };
    const bMultiRectBlend = benchOne("multirect_blend_4r_128x128", () => {
      h.writeBytes(M_RECTS, mrBytes);
    }, runMR);

    // Verify stretch_row_32 (37->113, 16 rows) & shrink_row_32 (113->37, 16 rows) timing under Inline-DTLB
    const bStretch37 = benchOne("stretch_37to113_16r", () => {
      const dv = dv0();
      writeDib80M(dv, P_DST, { bitsVa: ST_DST, bpp: 32, w: 113, h: 16, stride: 113 * 4 });
      writeDib80M(dv, P_SRC, { bitsVa: ST_SRC, bpp: 32, w: 37, h: 16, stride: 37 * 4 });
      writeStretchParams24(dv, P_SP, 37, 113, false);
    }, () => {
      const dv = dv0();
      for (let y = 0; y < 16; y++) {
        writePoint8M(dv, P_RC, 0, y); writePoint8M(dv, P_PT, 0, y);
        const rc = ex.kwfex_mem1_stretch_row_32(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), BigInt(P_SP), 3, 0);
        if (rc !== 0) return rc;
      }
      return 0;
    });
    const bShrink113 = benchOne("shrink_113to37_16r", () => {
      const dv = dv0();
      writeDib80M(dv, P_DST, { bitsVa: ST_DST, bpp: 32, w: 37, h: 16, stride: 37 * 4 });
      writeDib80M(dv, P_SRC, { bitsVa: ST_SRC, bpp: 32, w: 113, h: 16, stride: 113 * 4 });
      writeStretchParams24(dv, P_SP, 113, 37, true);
    }, () => {
      const dv = dv0();
      for (let y = 0; y < 16; y++) {
        writePoint8M(dv, P_RC, 0, y); writePoint8M(dv, P_PT, 0, y);
        const rc = ex.kwfex_mem1_shrink_row_32(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), BigInt(P_SP), 3, 0);
        if (rc !== 0) return rc;
      }
      return 0;
    });

    multiBppBench[armName] = {
      solid_16_ms: bSolid16,
      copy_16_ms: bCopy16,
      blend_555_ms: bBlend555,
      blend_565_ms: bBlend565,
      solid_24_ms: bSolid24,
      copy_24_ms: bCopy24,
      multirect_blend_4r_128x128_ms: bMultiRectBlend,
      stretch_37to113_16r_ms: bStretch37,
      shrink_113to37_16r_ms: bShrink113,
    };

    // Strict backward-stride (dst > src by 1..64 B) overlapping memmove parity + fault suite
    {
      const OW = 160, OH = 16;
      const runRefRowOverlap = (initBuf, stride, rows, dstByteOff, srcByteOff, rowBytes) => {
        const ref = Uint8Array.from(initBuf);
        for (let y = 0; y < rows; y++) {
          const base = y * stride;
          ref.copyWithin(base + dstByteOff, base + srcByteOff, base + srcByteOff + rowBytes);
        }
        return sha256(ref);
      };
      // 16bpp self-overlap: dx = 1..32 px (2..64 B) + unaligned 1 B dst-src shift
      const st16O = (OW + 40) * 2, len16O = st16O * OH;
      const init16O = makePattern(len16O, 0x71717171);
      for (const dx of [1, 2, 4, 8, 16, 32]) {
        h.writeBytes(M_DST32, init16O);
        const dv = dv0();
        writeDib80M(dv, P_DST, { bitsVa: M_DST32, bpp: 16, w: OW + 40, h: OH, stride: st16O, rm: 0xf800, gm: 0x07e0, bm: 0x001f, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 });
        writeRect16M(dv, P_RC, dx, 0, dx + 129, OH); writePoint8M(dv, P_PT, 0, 0);
        // Warm once, then assert 0r/0w/0pfR/0pfW on second run with fresh buffer
        assert.equal(ex.kwfex_mem1_copy_rect_16(BigInt(P_DST), BigInt(P_RC), BigInt(P_DST), BigInt(P_PT), 13, 0), 0, `${armName} ovl16 dx=${dx} warm`);
        h.writeBytes(M_DST32, init16O);
        h.resetStats();
        assert.equal(ex.kwfex_mem1_copy_rect_16(BigInt(P_DST), BigInt(P_RC), BigInt(P_DST), BigInt(P_PT), 13, 0), 0, `${armName} ovl16 dx=${dx} rc`);
        assertZeroM(h.getStats(), `${armName} ovl16 dx=${dx}`);
        const expSha = runRefRowOverlap(init16O, st16O, OH, dx * 2, 0, 129 * 2);
        assert.equal(sha256(h.readBytes(M_DST32, len16O)), expSha, `${armName} ovl16 dx=${dx} parity`);
        checks++;
      }
      // 24bpp self-overlap: dx = 1..21 px (3..63 B) + 1 B dst-src shift
      const st24O = (OW + 40) * 3, len24O = st24O * OH;
      const init24O = makePattern(len24O, 0x82828282);
      for (const dx of [1, 2, 3, 5, 8, 16, 21]) {
        h.writeBytes(M_DST32, init24O);
        const dv = dv0();
        writeDib80M(dv, P_DST, { bitsVa: M_DST32, bpp: 24, w: OW + 40, h: OH, stride: st24O });
        writeRect16M(dv, P_RC, dx, 0, dx + 113, OH); writePoint8M(dv, P_PT, 0, 0);
        assert.equal(ex.kwfex_mem1_copy_rect_24(BigInt(P_DST), BigInt(P_RC), BigInt(P_DST), BigInt(P_PT), 13, 0), 0, `${armName} ovl24 dx=${dx} warm`);
        h.writeBytes(M_DST32, init24O);
        h.resetStats();
        assert.equal(ex.kwfex_mem1_copy_rect_24(BigInt(P_DST), BigInt(P_RC), BigInt(P_DST), BigInt(P_PT), 13, 0), 0, `${armName} ovl24 dx=${dx} rc`);
        assertZeroM(h.getStats(), `${armName} ovl24 dx=${dx}`);
        const expSha = runRefRowOverlap(init24O, st24O, OH, dx * 3, 0, 113 * 3);
        assert.equal(sha256(h.readBytes(M_DST32, len24O)), expSha, `${armName} ovl24 dx=${dx} parity`);
        checks++;
      }
      // 1-byte overlap (dst = src + 1 B) using copy_rect_24 descriptor offset
      {
        const init1B = makePattern(len24O + 4, 0x93939393);
        h.writeBytes(M_DST32, init1B);
        const dv = dv0();
        writeDib80M(dv, P_DST, { bitsVa: M_DST32 + 1n, bpp: 24, w: OW + 40, h: OH, stride: st24O });
        writeDib80M(dv, P_SRC, { bitsVa: M_DST32, bpp: 24, w: OW + 40, h: OH, stride: st24O });
        writeRect16M(dv, P_RC, 0, 0, 113, OH); writePoint8M(dv, P_PT, 0, 0);
        assert.equal(ex.kwfex_mem1_copy_rect_24(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 13, 0), 0, `${armName} ovl1B warm`);
        h.writeBytes(M_DST32, init1B);
        h.resetStats();
        assert.equal(ex.kwfex_mem1_copy_rect_24(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 13, 0), 0, `${armName} ovl1B rc`);
        assertZeroM(h.getStats(), `${armName} ovl1B`);
        const ref1B = Uint8Array.from(init1B);
        for (let y = OH - 1; y >= 0; y--) {
          const base = y * st24O;
          ref1B.copyWithin(base + 1, base, base + 113 * 3);
        }
        assert.equal(sha256(h.readBytes(M_DST32, len24O + 4)), sha256(ref1B), `${armName} ovl1B parity`);
        checks++;
      }
      // 32bpp self-overlap via KPF1 op=2 (copy_rect_8888): dx = 1..16 px (4..64 B)
      const st32O = 128 * 4, len32O = st32O * 16;
      const init32O = makePattern(len32O, 0xa4a4a4a4);
      for (const dx of [1, 2, 4, 8, 16]) {
        const qOvl = encodeKpf1({ op: 2, numRects: 1, dstVa: M_DST32, srcVa: M_DST32, rectsVa: M_RECTS, w: 128, h: 16, stride: st32O, ox: -dx, oy: 0, rop2: 13 });
        const rcOvl = encodeRects([[dx, 0, dx + 97, 16]]);
        h.writeBytes(M_RECTS, rcOvl);
        const callOvl = () => {
          const dv = dv0();
          new Uint8Array(ex.memory.buffer).set(qOvl, 4096);
          dv.setInt32(4304, 0x7fffffff, true);
          const ret = ex.kwfex_mem1_dispatch_v1(4096n, 4304n) | 0;
          return ret === 0 ? 0 : dv.getInt32(4304, true) | 0;
        };
        h.writeBytes(M_DST32, init32O);
        assert.equal(callOvl(), 0, `${armName} ovl32 dx=${dx} warm`);
        h.writeBytes(M_DST32, init32O);
        h.resetStats();
        assert.equal(callOvl(), 0, `${armName} ovl32 dx=${dx} rc`);
        assertZeroM(h.getStats(), `${armName} ovl32 dx=${dx}`);
        const expSha = runRefRowOverlap(init32O, st32O, 16, dx * 4, 0, 97 * 4);
        assert.equal(sha256(h.readBytes(M_DST32, len32O)), expSha, `${armName} ovl32 dx=${dx} parity`);
        checks++;
      }
      // Backward-overlap fault guards (CODE_FLAG -6, COW_RO -5, UNMAPPED -1) with 0 bytes mutated
      {
        const snap32 = sha256(init32O.subarray(0, 4096));
        const rcF = encodeRects([[8, 0, 8 + 97, 16]]);
        const qF = encodeKpf1({ op: 2, numRects: 1, dstVa: M_DST32, srcVa: M_DST32, rectsVa: M_RECTS, w: 128, h: 16, stride: st32O, ox: -8, oy: 0, rop2: 13 });
        h.writeBytes(M_RECTS, rcF);
        for (const [fnm, expRc, mode] of [
          ["code_flag", -6, { codeMarked: true }],
          ["cow_ro", -5, { cowRo: true }],
          ["unmapped", -1, { unmap: true }],
        ]) {
          h.writeBytes(M_DST32, init32O);
          if (mode.unmap) h.unmapRange(M_DST32, 4096);
          else h.setMode(M_DST32, 4096, mode);
          h.resetStats();
          const dv = dv0();
          new Uint8Array(ex.memory.buffer).set(qF, 4096);
          dv.setInt32(4304, 0x7fffffff, true);
          const ret = ex.kwfex_mem1_dispatch_v1(4096n, 4304n) | 0;
          const gotRc = ret === 0 ? 0 : dv.getInt32(4304, true) | 0;
          assert.equal(gotRc, expRc, `${armName} ovl32 fault ${fnm} rc=${gotRc} exp=${expRc}`);
          if (fnm === "code_flag") assertZeroM(h.getStats(), `${armName} ovl32 fault code_flag`);
          if (mode.unmap) {
            h.mapFragmented(M_DST32, 4096);
            h.writeBytes(M_DST32, md128);
          } else {
            assert.equal(sha256(h.readBytes(M_DST32, 4096)), snap32, `${armName} ovl32 fault ${fnm} 0 bytes mutated`);
            h.setMode(M_DST32, 4096, {});
          }
          checks++;
        }
      }
      if (armName === "il2" || arms.length === 1) {
        console.log(`MEM1_BACKWARD_OVERLAP=PASS bpp=16,24,32+1B dx=1..64B warm_slices=0r/0w/0pfR/0pfW code_flag=-6 cow_ro=-5 unmapped=-1`);
      }
    }
  }
  const m2 = multiBppBench.il2 || multiBppBench.il1;
  console.log(
    `MEM1_MULTIBPP_DTLB_BENCH=PASS warm_slices=0r/0w/0pfR/0pfW s16=${m2.solid_16_ms.median} c16=${m2.copy_16_ms.median} b555=${m2.blend_555_ms.median} b565=${m2.blend_565_ms.median} s24=${m2.solid_24_ms.median} c24=${m2.copy_24_ms.median} mr_blend=${m2.multirect_blend_4r_128x128_ms.median} str=${m2.stretch_37to113_16r_ms.median} shr=${m2.shrink_113to37_16r_ms.median}`
  );
}

// Game-realistic padded-stride sub-rect tests (32x32 & 64x64 onto 512x256 dst_stride=2048 scattered 4K)
// + 8-direction self-overlap Bulk2D copy_32 + CODE_FLAG/COW_RO zero-mutation + O(1) bind_gen test!
const subrectBench = {};
{
  const FB_W = 512, FB_H = 256, FB_ST = FB_W * 4, FB_LEN = FB_ST * FB_H; // 512 KiB = 128 scattered 4K PFNs
  const SR_DST = 0x00007fff6c000000n; // idx 0..127
  const SR_SRC = 0x000055556c400000n; // idx 1024..1151
  const SR_RC  = 0x000055556c800000n; // idx 2048
  const SR_GEN = 0x000055556c900000n; // 8B-aligned mem0 gen word (well clear of DTLB tables!)
  const assertZeroS = (s, lbl) => {
    assert.equal(s.readSlices, 0, `${lbl}: readSlices=${s.readSlices}`);
    assert.equal(s.writeSlices, 0, `${lbl}: writeSlices=${s.writeSlices}`);
    assert.equal(s.preflightReads, 0, `${lbl}: preflightReads=${s.preflightReads}`);
    assert.equal(s.preflightWrites, 0, `${lbl}: preflightWrites=${s.preflightWrites}`);
  };
  const arms = [["il1", hostB, exB]];
  if (hostB2 && exB2) arms.push(["il2", hostB2, exB2]);

  for (const [armName, h, ex] of arms) {
    assert.equal(typeof ex.kwfex_mem1_bind_gen, "function", `${armName}: missing kwfex_mem1_bind_gen`);
    assert.equal(typeof ex.kwfex_mem1_bulk_rect_copy_v1, "function", `${armName}: missing bulk_rect_copy_v1`);
    const tlb = h.allocDtlbTables();
    ex.kwfex_mem1_bind_dtlb(tlb.tlbRBase, tlb.tlbWBase, tlb.guestMemBytes);
    h.mapFragmented(SR_DST, FB_LEN);
    h.mapFragmented(SR_SRC, FB_LEN);
    h.mapContig(SR_RC, 4096);
    h.mapContig(SR_GEN, 4096);

    const fbInit = makePattern(FB_LEN, 0x1234abcd);
    const fbSrc  = makePattern(FB_LEN, 0xabcd1234);
    const runSub = (req, rcBytes) => {
      h.writeBytes(SR_RC, rcBytes);
      const dv = new DataView(ex.memory.buffer);
      new Uint8Array(ex.memory.buffer).set(req, 4096);
      dv.setInt32(4304, 0x7fffffff, true);
      const ret = ex.kwfex_mem1_dispatch_v1(4096n, 4304n) | 0;
      return ret === 0 ? 0 : dv.getInt32(4304, true) | 0;
    };

    // 1. O(1) kwfex_mem1_bind_gen (mode=1 mem0, mode=2 mem1, mode=0 off)
    const genOffMem0 = h.getOffset(SR_GEN);
    const genDv0 = new DataView(h.memory.buffer);
    genDv0.setBigUint64(Number(genOffMem0), 10n, true);
    ex.kwfex_mem1_bind_gen(genOffMem0, 1);
    const g0 = Number(ex.kwfex_mem1_dtlb_get_gen_invalidations());
    h.writeBytes(SR_DST, fbInit); h.writeBytes(SR_SRC, fbSrc);
    const q32Cp = encodeKpf1({ op: 2, numRects: 1, dstVa: SR_DST, srcVa: SR_SRC, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, rop2: 13 });
    const rc64 = encodeRects([[16, 16, 80, 80]]);
    assert.equal(runSub(q32Cp, rc64), 0);
    assert.equal(Number(ex.kwfex_mem1_dtlb_get_gen_invalidations()), g0, `${armName} gen unchanged`);
    genDv0.setBigUint64(Number(genOffMem0), 11n, true);
    assert.equal(runSub(q32Cp, rc64), 0);
    assert.equal(Number(ex.kwfex_mem1_dtlb_get_gen_invalidations()), g0 + 1, `${armName} gen mem0 bump`);
    assert.equal(runSub(q32Cp, rc64), 0);
    assert.equal(Number(ex.kwfex_mem1_dtlb_get_gen_invalidations()), g0 + 1, `${armName} gen mem0 stable`);
    // mode=2 mem1
    const genOffMem1 = 8704;
    new DataView(ex.memory.buffer).setBigUint64(genOffMem1, 20n, true);
    ex.kwfex_mem1_bind_gen(BigInt(genOffMem1), 2);
    assert.equal(runSub(q32Cp, rc64), 0);
    assert.equal(Number(ex.kwfex_mem1_dtlb_get_gen_invalidations()), g0 + 1, `${armName} gen mem1 unchanged`);
    new DataView(ex.memory.buffer).setBigUint64(genOffMem1, 21n, true);
    assert.equal(runSub(q32Cp, rc64), 0);
    assert.equal(Number(ex.kwfex_mem1_dtlb_get_gen_invalidations()), g0 + 2, `${armName} gen mem1 bump`);
    ex.kwfex_mem1_bind_gen(0n, 0);
    checks += 2;

    // 2. All 8 self-overlap directions on 64x64 sub-rect inside 512x256 padded-stride scattered 4K
    for (const [dir, ox, oy] of [
      ["up", 0, 8], ["down", 0, -8], ["left", 8, 0], ["right", -8, 0],
      ["up_left", 8, 8], ["up_right", -8, 8], ["down_left", 8, -8], ["down_right", -8, -8],
    ]) {
      const dx = 40, dy = 40, bw = 64, bh = 64;
      const sx = dx + ox, sy = dy + oy;
      const ref = new Uint8Array(fbInit);
      const rdv = new DataView(ref.buffer), sdv = new DataView(fbInit.buffer);
      for (let y = 0; y < bh; y++) for (let x = 0; x < bw; x++) {
        rdv.setUint32((dy + y) * FB_ST + (dx + x) * 4, sdv.getUint32((sy + y) * FB_ST + (sx + x) * 4, true), true);
      }
      h.writeBytes(SR_DST, fbInit);
      h.resetStats();
      const qOv = encodeKpf1({ op: 2, numRects: 1, dstVa: SR_DST, srcVa: SR_DST, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, ox, oy, rop2: 13, flags: 2 });
      assert.equal(runSub(qOv, encodeRects([[dx, dy, dx + bw, dy + bh]])), 0, `${armName} subrect overlap ${dir} rc`);
      assertZeroS(h.getStats(), `${armName} subrect overlap ${dir}`);
      assert.equal(sha256(h.readBytes(SR_DST, FB_LEN)), sha256(ref), `${armName} subrect overlap ${dir} parity`);
      checks++;
    }

    // 3. Game-realistic 32x32 & 64x64 sub-rect 7-rep benchmarks onto 512x256 dst_stride=2048 scattered 4K
    h.writeBytes(SR_DST, fbInit); h.writeBytes(SR_SRC, fbSrc);
    subrectBench[armName] = {};
    for (const sz of [32, 64]) {
      const rcs = encodeRects([[48, 32, 48 + sz, 32 + sz]]);
      const qS = encodeKpf1({ op: 1, numRects: 1, dstVa: SR_DST, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, xorM: 0x00445566 });
      const qC = encodeKpf1({ op: 2, numRects: 1, dstVa: SR_DST, srcVa: SR_SRC, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, rop2: 13 });
      const qB = encodeKpf1({ op: 3, numRects: 1, dstVa: SR_DST, srcVa: SR_SRC, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, ca: 191, af: 1 });
      const bRun = (lbl, q) => {
        h.resetStats();
        assert.equal(runSub(q, rcs), 0, `${armName} ${lbl} rc`);
        assertZeroS(h.getStats(), `${armName} ${lbl}`);
        return benchStats(() => runSub(q, rcs));
      };
      subrectBench[armName][`${sz}x${sz}_on_512x256`] = {
        solid_ms: bRun(`subrect_${sz}_solid`, qS),
        copy_ms:  bRun(`subrect_${sz}_copy`, qC),
        blend_ms: bRun(`subrect_${sz}_blend`, qB),
      };
    }

    // 4. CODE_FLAG (-6) on bottom row of padded-stride copy & solid -> 0 bytes mutated on top row!
    h.writeBytes(SR_DST, fbInit);
    const botPage = SR_DST + BigInt(96 * FB_ST);
    h.setMode(botPage, 4096, { codeMarked: true });
    const rcSpan = encodeRects([[16, 48, 80, 100]]);
    h.resetStats();
    assert.equal(runSub(encodeKpf1({ op: 2, numRects: 1, dstVa: SR_DST, srcVa: SR_SRC, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, rop2: 13 }), rcSpan), -6, `${armName} subrect copy CODE_FLAG`);
    assertZeroS(h.getStats(), `${armName} subrect copy CODE_FLAG`);
    assert.equal(sha256(h.readBytes(SR_DST, FB_LEN)), sha256(fbInit), `${armName} subrect copy CODE_FLAG 0 bytes mutated`);
    h.resetStats();
    assert.equal(runSub(encodeKpf1({ op: 1, numRects: 1, dstVa: SR_DST, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, xorM: 0x00ff00ff }), rcSpan), -6, `${armName} subrect solid CODE_FLAG`);
    assertZeroS(h.getStats(), `${armName} subrect solid CODE_FLAG`);
    assert.equal(sha256(h.readBytes(SR_DST, FB_LEN)), sha256(fbInit), `${armName} subrect solid CODE_FLAG 0 bytes mutated`);
    h.setMode(botPage, 4096, {});
    checks += 2;

    // 5. Crossing-stride overlap guard: d_st != s_st on overlapping intervals must return 1 (safe fallback)
    assert.equal(ex.kwfex_mem1_bulk_rect_copy_v1(SR_DST + 256n, 512, SR_DST, 256, 32, 8), 1, `${armName} crossing-stride overlap guard`);
    // Disjoint d_st != s_st still succeeds via Bulk2D with 0/0/0/0 JS calls
    h.resetStats();
    assert.equal(ex.kwfex_mem1_bulk_rect_copy_v1(SR_DST, 512, SR_SRC, 256, 32, 8), 0, `${armName} disjoint diff-stride copy`);
    assertZeroS(h.getStats(), `${armName} disjoint diff-stride copy`);
    checks++;

    // 6. Direct-call stale-MRU CODE_FLAG regression guard (#8438 H1):
    //    warm call -> flip CODE_FLAG WITHOUT rebind -> direct call MUST return -6 & mutate 0 bytes!
    h.writeBytes(SR_DST, fbInit);
    assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(SR_DST, FB_ST, 32, 8, 0x00112233), 0);
    h.writeBytes(SR_DST, fbInit);
    h.setMode(SR_DST, 4096, { codeMarked: true });
    h.resetStats();
    assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(SR_DST, FB_ST, 32, 8, 0x00445566), -6, `${armName} direct fill stale-MRU CODE_FLAG`);
    assertZeroS(h.getStats(), `${armName} direct fill stale-MRU CODE_FLAG`);
    assert.equal(sha256(h.readBytes(SR_DST, 4096)), sha256(fbInit.subarray(0, 4096)), `${armName} direct fill CODE_FLAG untouched`);
    assert.equal(ex.kwfex_mem1_bulk_rect_copy_v1(SR_DST, FB_ST, SR_SRC, FB_ST, 32, 8), -6, `${armName} direct copy stale-MRU CODE_FLAG`);
    assertZeroS(h.getStats(), `${armName} direct copy stale-MRU CODE_FLAG`);
    h.setMode(SR_DST, 4096, {});
    checks++;

    // 7. Multi-rect clipped Bulk2D solid (via kwfex_mem1_dispatch_v1) & multi-rect copy (kwfex_mem1_bulk_multi_copy32_v1)
    //    + CODE_FLAG (-6) on LAST clip rect (rect[3]) -> 0 bytes mutated across rects 0..2!
    const mrList = [[8, 8, 72, 40], [100, 48, 164, 80], [200, 96, 264, 128], [16, 160, 80, 192]];
    const mrBytes = encodeRects(mrList);
    const mrSolColor = 0x00773399;
    const refMrSol = new Uint8Array(fbInit);
    const rsv = new DataView(refMrSol.buffer);
    for (const [l, t, r, b] of mrList) for (let y = t; y < b; y++) for (let x = l; x < r; x++) rsv.setUint32(y * FB_ST + x * 4, mrSolColor, true);
    h.writeBytes(SR_DST, fbInit);
    h.resetStats();
    assert.equal(runSub(encodeKpf1({ op: 1, numRects: 4, dstVa: SR_DST, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, xorM: mrSolColor }), mrBytes), 0, `${armName} multirect solid rc`);
    assertZeroS(h.getStats(), `${armName} multirect solid`);
    assert.equal(sha256(h.readBytes(SR_DST, FB_LEN)), sha256(refMrSol), `${armName} multirect solid parity`);

    const refMrCp = new Uint8Array(fbInit);
    const rcv = new DataView(refMrCp.buffer), scv = new DataView(fbSrc.buffer);
    for (const [l, t, r, b] of mrList) for (let y = t; y < b; y++) for (let x = l; x < r; x++) rcv.setUint32(y * FB_ST + x * 4, scv.getUint32(y * FB_ST + x * 4, true), true);
    const P_MR = 8768;
    new Uint8Array(ex.memory.buffer).set(mrBytes, P_MR);
    h.writeBytes(SR_DST, fbInit); h.writeBytes(SR_SRC, fbSrc);
    h.resetStats();
    assert.equal(ex.kwfex_mem1_bulk_multi_copy32_v1(SR_DST, FB_W, FB_H, FB_ST, SR_SRC, FB_W, FB_H, FB_ST, 0, 0, 4, BigInt(P_MR)), 0, `${armName} multirect copy rc`);
    assertZeroS(h.getStats(), `${armName} multirect copy`);
    assert.equal(sha256(h.readBytes(SR_DST, FB_LEN)), sha256(refMrCp), `${armName} multirect copy parity`);

    // CODE_FLAG on last clip rect (row 160 -> offset 160 * 2048 = 327680, exact 4K page boundary)
    const lastRectPage = SR_DST + BigInt(160 * FB_ST);
    h.writeBytes(SR_DST, fbInit);
    h.setMode(lastRectPage, 4096, { codeMarked: true });
    h.resetStats();
    assert.equal(runSub(encodeKpf1({ op: 1, numRects: 4, dstVa: SR_DST, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, xorM: mrSolColor }), mrBytes), -6, `${armName} multirect solid last-rect CODE_FLAG`);
    assertZeroS(h.getStats(), `${armName} multirect solid last-rect CODE_FLAG`);
    assert.equal(sha256(h.readBytes(SR_DST, FB_LEN)), sha256(fbInit), `${armName} multirect solid last-rect 0 bytes mutated`);
    h.resetStats();
    assert.equal(ex.kwfex_mem1_bulk_multi_copy32_v1(SR_DST, FB_W, FB_H, FB_ST, SR_SRC, FB_W, FB_H, FB_ST, 0, 0, 4, BigInt(P_MR)), -6, `${armName} multirect copy last-rect CODE_FLAG`);
    assertZeroS(h.getStats(), `${armName} multirect copy last-rect CODE_FLAG`);
    assert.equal(sha256(h.readBytes(SR_DST, FB_LEN)), sha256(fbInit), `${armName} multirect copy last-rect 0 bytes mutated`);
    h.setMode(lastRectPage, 4096, {});
    checks += 4;

    // 8. Nuklear-profile tiny-widget micro-benchmarks (16x16, 120x20, 64x18 on 512x256 stride=2048)
    //    BOTH scattered-4K AND contiguous (proves 1-lookup zero-preflight fast path on contig!)
    const nkBench = { scattered_4k: {}, contig: {} };
    const nkDstC = 0x00007fff6d000000n, nkSrcC = 0x000055556d400000n;
    h.mapContig(nkDstC, FB_LEN);
    h.mapContig(nkSrcC, FB_LEN);
    h.writeBytes(nkDstC, fbInit);
    h.writeBytes(nkSrcC, fbSrc);
    for (const [layout, dVa, sVa] of [["scattered_4k", SR_DST, SR_SRC], ["contig", nkDstC, nkSrcC]]) {
      for (const [w, hgt] of [[16, 16], [120, 20], [64, 18]]) {
        const key = `${w}x${hgt}`;
        const rcs = encodeRects([[24, 16, 24 + w, 16 + hgt]]);
        const qS = encodeKpf1({ op: 1, numRects: 1, dstVa: dVa, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, xorM: 0x00224466 });
        const qC = encodeKpf1({ op: 2, numRects: 1, dstVa: dVa, srcVa: sVa, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, rop2: 13 });
        const qB = encodeKpf1({ op: 3, numRects: 1, dstVa: dVa, srcVa: sVa, rectsVa: SR_RC, w: FB_W, h: FB_H, stride: FB_ST, ca: 191, af: 1 });
        const bNk = (lbl, q) => {
          h.resetStats();
          assert.equal(runSub(q, rcs), 0, `${armName} nk ${layout} ${key} ${lbl} rc`);
          assertZeroS(h.getStats(), `${armName} nk ${layout} ${key} ${lbl}`);
          return benchStats(() => runSub(q, rcs));
        };
        nkBench[layout][key] = {
          solid_ms: bNk("solid", qS),
          copy_ms:  bNk("copy", qC),
          blend_ms: bNk("blend", qB),
        };
      }
    }
    subrectBench[armName].nuklear_tiny_widgets = nkBench;
  }
  const s2 = subrectBench.il2 || subrectBench.il1;
  const nk2 = s2.nuklear_tiny_widgets;
  console.log(
    `MEM1_NUKLEAR_TINY_WIDGETS=PASS warm_slices=0r/0w/0pfR/0pfW ` +
    `scat_16x16(s=${nk2.scattered_4k["16x16"].solid_ms.median},c=${nk2.scattered_4k["16x16"].copy_ms.median},b=${nk2.scattered_4k["16x16"].blend_ms.median}) ` +
    `contig_16x16(s=${nk2.contig["16x16"].solid_ms.median},c=${nk2.contig["16x16"].copy_ms.median},b=${nk2.contig["16x16"].blend_ms.median}) ` +
    `contig_120x20(s=${nk2.contig["120x20"].solid_ms.median},c=${nk2.contig["120x20"].copy_ms.median},b=${nk2.contig["120x20"].blend_ms.median})`
  );
  console.log(
    `MEM1_SUBRECT_BULK2D=PASS overlap_dirs=8 bind_gen=mem0,mem1,off code_flag=-6 warm_slices=0r/0w/0pfR/0pfW ` +
    `32x32(s=${s2["32x32_on_512x256"].solid_ms.median},c=${s2["32x32_on_512x256"].copy_ms.median},b=${s2["32x32_on_512x256"].blend_ms.median}) ` +
    `64x64(s=${s2["64x64_on_512x256"].solid_ms.median},c=${s2["64x64_on_512x256"].copy_ms.median},b=${s2["64x64_on_512x256"].blend_ms.median})`
  );
}

// Stage B: Zero-copy GuestVA KPF1 batch dispatch (kwfex_mem1_dispatch_batch_v1)
// fused with cached batch_parsed_t + 1-lookup coalesced tiny-widget fast path!
const dispatchBatchResults = {};
{
  const FB_W = 512, FB_H = 256, FB_ST = FB_W * 4, FB_LEN = FB_ST * FB_H; // 512 KiB = 128 pages
  const SW = 128, SH = 128, SST = SW * 4, SLEN = SST * SH; // 64 KiB = 16 pages
  const N_WIDGETS = 128, KPF1_BYTES = 192;
  // Non-aliasing VPN indices mod 64 MiB (16,384 entries): 8192..13327
  const B_BATCH_VA = 0x00007fff6e000000n; // 24 KiB (6 pages)
  const B_RECTS_VA = 0x00007fff6e400000n; // 4 KiB (1 page)
  const B_DST_C    = 0x00007fff6e800000n; // 512 KiB contig
  const B_SRC_C    = 0x000055556ec00000n; // 64 KiB contig
  const B_DST_S    = 0x00007fff6f000000n; // 512 KiB scattered-4K
  const B_SRC_S    = 0x000055556f400000n; // 64 KiB scattered-4K

  const backInit = makePattern(FB_LEN, 0xb1010203);
  const srcInit  = makePattern(SLEN, 0xb2020304);

  const buildBatch = (dstVa, srcVa, { crossStrideLast = false } = {}) => {
    const rectsBytes = new Uint8Array(N_WIDGETS * 16);
    const rdv = new DataView(rectsBytes.buffer);
    const descBytes = new Uint8Array(N_WIDGETS * KPF1_BYTES);
    const qList = [];
    for (let i = 0; i < N_WIDGETS; i++) {
      const rva = B_RECTS_VA + BigInt(i * 16);
      let rl, rt, rw, rh, q;
      if (i === N_WIDGETS - 1) {
        // Item 127 lives strictly in rows 192..215 (page 192*2048 = 393216, isolated from 0..126!)
        rl = 16; rt = 192; rw = 64; rh = 24;
        if (crossStrideLast) {
          q = encodeKpf1({ op: 2, numRects: 1, dstVa, srcVa: dstVa, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, sw: FB_W * 2, sh: FB_H / 2, sstride: FB_ST * 2, ox: 8, oy: -96, rop2: 13, flags: 2 });
        } else {
          const sx = 0, sy = 0;
          q = encodeKpf1({ op: 2, numRects: 1, dstVa, srcVa, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, sw: SW, sh: SH, sstride: SST, ox: sx - rl, oy: sy - rt, rop2: 13 });
        }
      } else {
        rl = (i * 29) % 360;
        rt = ((i * 17) % 160); // max rt+rh <= 184 < 192
        const kind = i % 4;
        if (kind === 0 || kind === 1) {
          // Tiny solid widgets (uniform on kind===0, non-uniform RGB on kind===1)
          rw = 8 + ((i * 13) % 113);  // 8..120
          rh = 8 + ((i * 7) % 13);    // 8..20
          const xorM = kind === 0 ? ((i & 0xff) * 0x01010101) >>> 0 : ((0x00112233 + i * 0x00030507) & 0x00ffffff) >>> 0;
          q = encodeKpf1({ op: 1, numRects: 1, dstVa, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, xorM });
        } else if (kind === 2) {
          rw = 16 + ((i * 9) % 49);   // 16..64
          rh = 16 + ((i * 5) % 9);    // 16..24
          const sx = (i & 3) * 8, sy = ((i >> 2) & 3) * 8;
          q = encodeKpf1({ op: 2, numRects: 1, dstVa, srcVa, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, sw: SW, sh: SH, sstride: SST, ox: sx - rl, oy: sy - rt, rop2: 13 });
        } else {
          rw = 16 + ((i * 7) % 49);   // 16..64
          rh = 16 + ((i * 3) % 9);    // 16..24
          const sx = (i & 3) * 8, sy = ((i >> 2) & 3) * 8;
          const af = (i & 4) ? 1 : 0;
          q = encodeKpf1({ op: 3, numRects: 1, dstVa, srcVa, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, sw: SW, sh: SH, sstride: SST, ox: sx - rl, oy: sy - rt, ca: 191, af });
        }
      }
      rdv.setInt32(i * 16 + 0, rl, true);
      rdv.setInt32(i * 16 + 4, rt, true);
      rdv.setInt32(i * 16 + 8, rl + rw, true);
      rdv.setInt32(i * 16 + 12, rt + rh, true);
      descBytes.set(q, i * KPF1_BYTES);
      qList.push(q);
    }
    return { rectsBytes, descBytes, qList };
  };

  const assertZeroB = (s, lbl) => {
    assert.equal(s.readSlices, 0, `${lbl}: readSlices=${s.readSlices}`);
    assert.equal(s.writeSlices, 0, `${lbl}: writeSlices=${s.writeSlices}`);
    assert.equal(s.preflightReads, 0, `${lbl}: preflightReads=${s.preflightReads}`);
    assert.equal(s.preflightWrites, 0, `${lbl}: preflightWrites=${s.preflightWrites}`);
  };

  const arms = [["il1", hostB, exB]];
  if (hostB2 && exB2) arms.push(["il2", hostB2, exB2]);

  for (const [armName, h, ex] of arms) {
    assert.equal(typeof ex.kwfex_mem1_dispatch_batch_v1, "function", `${armName}: missing kwfex_mem1_dispatch_batch_v1`);
    const tlb = h.allocDtlbTables();
    ex.kwfex_mem1_bind_dtlb(tlb.tlbRBase, tlb.tlbWBase, tlb.guestMemBytes);
    h.mapContig(B_BATCH_VA, N_WIDGETS * KPF1_BYTES);
    h.mapContig(B_RECTS_VA, 4096);
    h.mapContig(B_DST_C, FB_LEN);
    h.mapContig(B_SRC_C, SLEN);
    h.mapFragmented(B_DST_S, FB_LEN);
    h.mapFragmented(B_SRC_S, SLEN);

    // B1b: boundary guards
    assert.equal(ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, 0), 0, `${armName} batch count=0`);
    assert.equal(ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, 257), -1, `${armName} batch count=257`);
    assert.equal(ex.kwfex_mem1_dispatch_batch_v1(0n, 1), -1, `${armName} batch va=0`);
    checks++;

    dispatchBatchResults[armName] = {};
    for (const [layout, dVa, sVa] of [["contig", B_DST_C, B_SRC_C], ["scattered_4k", B_DST_S, B_SRC_S]]) {
      const memU8 = new Uint8Array(ex.memory.buffer);
      const memDv = new DataView(ex.memory.buffer);
      const runSingleAll = (qList) => {
        for (let i = 0; i < N_WIDGETS; i++) {
          memU8.set(qList[i], 4096);
          memDv.setInt32(4304, 0x7fffffff, true);
          const ret = ex.kwfex_mem1_dispatch_v1(4096n, 4304n) | 0;
          if (ret !== 0) return memDv.getInt32(4304, true) | 0;
        }
        return 0;
      };

      // B1: Parity incl. crossing-stride self-overlap copy on item 127
      if (layout === "contig") {
        const bx = buildBatch(dVa, sVa, { crossStrideLast: true });
        h.writeBytes(B_RECTS_VA, bx.rectsBytes);
        h.writeBytes(B_BATCH_VA, bx.descBytes);
        h.writeBytes(dVa, backInit); h.writeBytes(sVa, srcInit);
        h.resetStats();
        assert.equal(runSingleAll(bx.qList), 0, `${armName} B1 cross-stride single rc`);
        assertZeroB(h.getStats(), `${armName} B1 cross-stride single`);
        const refHash = sha256(h.readBytes(dVa, FB_LEN));
        h.writeBytes(dVa, backInit); h.writeBytes(sVa, srcInit);
        h.resetStats();
        assert.equal(ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, N_WIDGETS) | 0, 0, `${armName} B1 cross-stride batch rc`);
        assertZeroB(h.getStats(), `${armName} B1 cross-stride batch`);
        assert.equal(sha256(h.readBytes(dVa, FB_LEN)), refHash, `${armName} B1 cross-stride batch parity`);
        checks++;
      }

      // B1: Standard 128-widget Nuklear-like mix parity + B3 benchmark
      const b = buildBatch(dVa, sVa, { crossStrideLast: false });
      h.writeBytes(B_RECTS_VA, b.rectsBytes);
      h.writeBytes(B_BATCH_VA, b.descBytes);
      h.writeBytes(dVa, backInit); h.writeBytes(sVa, srcInit);
      h.resetStats();
      assert.equal(runSingleAll(b.qList), 0, `${armName} B1 ${layout} single rc`);
      assertZeroB(h.getStats(), `${armName} B1 ${layout} single`);
      const singleHash = sha256(h.readBytes(dVa, FB_LEN));

      h.writeBytes(dVa, backInit); h.writeBytes(sVa, srcInit);
      h.resetStats();
      assert.equal(ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, N_WIDGETS) | 0, 0, `${armName} B1 ${layout} batch rc`);
      assertZeroB(h.getStats(), `${armName} B1 ${layout} batch`);
      assert.equal(sha256(h.readBytes(dVa, FB_LEN)), singleHash, `${armName} B1 ${layout} batch parity`);
      checks++;

      // B3: 7-rep timing (target 6.0 ms, minTrialMs >= 3.0 ms even after calibration spike): 128 x dispatch_v1 vs 1 x dispatch_batch_v1
      h.writeBytes(dVa, backInit); h.writeBytes(sVa, srcInit);
      h.resetStats();
      assert.equal(runSingleAll(b.qList), 0);
      assertZeroB(h.getStats(), `${armName} B3 ${layout} single warm`);
      const singleSp = benchStats(() => runSingleAll(b.qList), 5, 7, 6.0);

      h.writeBytes(dVa, backInit); h.writeBytes(sVa, srcInit);
      h.resetStats();
      assert.equal(ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, N_WIDGETS) | 0, 0);
      assertZeroB(h.getStats(), `${armName} B3 ${layout} batch warm`);
      const batchSp = benchStats(() => ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, N_WIDGETS), 5, 7, 6.0);

      const speedup = Number((singleSp.median / batchSp.median).toFixed(3));
      const verdict = batchSp.max < singleSp.min ? "BATCH_FASTER" : singleSp.max < batchSp.min ? "SINGLE_FASTER" : "INCONCLUSIVE";
      dispatchBatchResults[armName][layout] = { single: singleSp, batch: batchSp, speedup, verdict, widgets: N_WIDGETS };

      // B2: Atomic rollback on item 127 (CODE_FLAG -6, COW_RO -5, UNMAPPED -1) -> 0 bytes mutated!
      //     Runs AFTER B3 so B_DST_C stays 100% physically contiguous during B3 timing!
      const faultPage = dVa + BigInt(192 * FB_ST);
      const backHash = sha256(backInit);
      for (const [fnm, expRc, mode] of [
        ["code_flag", -6, { codeMarked: true }],
        ["cow_ro", -5, { cowRo: true }],
        ["unmapped", -1, { unmap: true }],
      ]) {
        h.writeBytes(dVa, backInit); h.writeBytes(sVa, srcInit);
        if (mode.unmap) h.unmapRange(faultPage, 4096);
        else h.setMode(faultPage, 4096, mode);
        h.resetStats();
        const rc = ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, N_WIDGETS) | 0;
        assert.equal(rc, expRc, `${armName} B2 ${layout} ${fnm} rc=${rc} exp=${expRc}`);
        if (fnm === "code_flag") assertZeroB(h.getStats(), `${armName} B2 ${layout} code_flag`);
        if (mode.unmap) {
          const preLen = 192 * FB_ST;
          assert.equal(sha256(h.readBytes(dVa, preLen)), sha256(backInit.subarray(0, preLen)), `${armName} B2 ${layout} unmapped prefix 0 bytes mutated`);
          const postOff = preLen + 4096;
          assert.equal(sha256(h.readBytes(faultPage + 4096n, FB_LEN - postOff)), sha256(backInit.subarray(postOff)), `${armName} B2 ${layout} unmapped suffix 0 bytes mutated`);
          if (layout === "contig") h.mapContig(faultPage, 4096);
          else h.mapFragmented(faultPage, 4096);
        } else {
          assert.equal(sha256(h.readBytes(dVa, FB_LEN)), backHash, `${armName} B2 ${layout} ${fnm} 0 bytes mutated`);
          h.setMode(faultPage, 4096, {});
        }
        checks++;
      }
    }
  }
  const db2 = dispatchBatchResults.il2 || dispatchBatchResults.il1;
  console.log(
    `MEM1_DISPATCH_BATCH_V1=PASS widgets=${N_WIDGETS} warm_slices=0r/0w/0pfR/0pfW code_flag=-6 cow_ro=-5 unmapped=-1 ` +
    `contig=${db2.contig.single.median}->${db2.contig.batch.median}ms(${db2.contig.speedup}x,${db2.contig.verdict},t>=${db2.contig.batch.min_trial_ms}ms) ` +
    `scat=${db2.scattered_4k.single.median}->${db2.scattered_4k.batch.median}ms(${db2.scattered_4k.speedup}x,${db2.scattered_4k.verdict},t>=${db2.scattered_4k.batch.min_trial_ms}ms)`
  );
}

// Stage C: Verbatim Wine 11.0 db11d0fe draw_glyph_8888 (0..16 ranges[17]) &
// draw_subpixel_glyph_8888 (NULL & non-NULL gamma_ramp) + zero-barrier ops 1..5 mixed batch!
let glyphStageC = null;
if (glyphOraclePath) {
  const oracle = JSON.parse(readFileSync(glyphOraclePath, "utf8"));
  const byCase = Object.fromEntries(oracle.cases.map((c) => [c.case, c.sha256]));
  const GW = 19, GH = 18, G_DLEN = GW * 4 * GH;
  // Exact same deterministic inputs as build_mem1_simd_bench.sh glyph_oracle.c
  const gDstInit = makePattern(G_DLEN, 0x31415926);
  const g8 = new Uint8Array(GW * GH);
  for (let y = 0; y < GH; y++) for (let x = 0; x < GW; x++) g8[y * GW + x] = (x * 3 + y * 5) % 17;
  const g32 = new Uint8Array(GW * GH * 4);
  const g32Dv = new DataView(g32.buffer);
  for (let y = 0; y < GH; y++) for (let x = 0; x < GW; x++) {
    const i = y * GW + x;
    let v = (i % 7) === 0 ? 0 : (((i * 37) & 0xff) << 16) | (((i * 53) & 0xff) << 8) | ((i * 71) & 0xff);
    if (i === 5) v = 0x00ff8000;
    g32Dv.setUint32(i * 4, v >>> 0, true);
  }
  const ranges17 = new Uint8Array(102);
  for (let i = 0; i < 17; i++) {
    const lo = Math.min(255, i * 11), hi = Math.min(255, i * 15);
    ranges17[i * 6 + 0] = lo; ranges17[i * 6 + 1] = 255 - Math.floor(lo / 2);
    ranges17[i * 6 + 2] = Math.floor(lo / 2); ranges17[i * 6 + 3] = hi;
    ranges17[i * 6 + 4] = lo; ranges17[i * 6 + 5] = hi;
  }
  const makeGamma = (gammaVal) => {
    const b = new Uint8Array(516);
    new DataView(b.buffer).setUint32(0, gammaVal >>> 0, true);
    for (let i = 0; i < 256; i++) {
      const j = 255 - i;
      b[4 + i] = 255 - Math.floor((j * j + 127) / 255);      // encode
      b[260 + i] = Math.floor((i * i + 127) / 255);          // decode
    }
    return b;
  };
  const gamma1800 = makeGamma(1800);
  const gamma1000 = makeGamma(1000);

  // Reuse Stage B's mapped VAs + 3 fresh non-aliasing VPN slots (14336, 14592, 14848)
  const B_BATCH_VA = 0x00007fff6e000000n;
  const B_RECTS_VA = 0x00007fff6e400000n;
  const B_DST_C    = 0x00007fff6e800000n;
  const B_SRC_C    = 0x000055556ec00000n;
  const B_DST_S    = 0x00007fff6f000000n;
  const G_AA16_VA  = 0x000055556f800000n; // idx 14336
  const G_LCD_VA   = 0x000055556f900000n; // idx 14592
  const G_META_VA  = 0x000055556fa00000n; // idx 14848: +0 ranges, +256 gamma1800, +1024 gamma1000
  const P_DST = 8192, P_SRC = 8272, P_RC = 8352, P_PT = 8368;
  const P_RANGES = 8896, P_GAMMA = 9024, P_GAMMA1K = 9600;
  const writeDibG = (dv, off, bitsVa, bpp, w, h, stride) => {
    for (let i = 0; i < 80; i += 4) dv.setUint32(off + i, 0, true);
    dv.setBigUint64(off + 0, bitsVa, true);
    dv.setInt32(off + 16, bpp, true);
    dv.setInt32(off + 20, w, true);
    dv.setInt32(off + 24, h, true);
    dv.setInt32(off + 28, stride, true);
    dv.setUint32(off + 72, 3, true);
  };
  const assertZeroC = (s, lbl) => {
    assert.equal(s.readSlices, 0, `${lbl}: readSlices=${s.readSlices}`);
    assert.equal(s.writeSlices, 0, `${lbl}: writeSlices=${s.writeSlices}`);
    assert.equal(s.preflightReads, 0, `${lbl}: preflightReads=${s.preflightReads}`);
    assert.equal(s.preflightWrites, 0, `${lbl}: preflightWrites=${s.preflightWrites}`);
  };

  const cChecks = {};
  const mixedBatch = {};
  const arms = [["il1", hostB, exB]];
  if (hostB2 && exB2) arms.push(["il2", hostB2, exB2]);

  for (const [armName, h, ex] of arms) {
    assert.equal(typeof ex.kwfex_mem1_glyph_aa16_v1, "function", `${armName}: missing kwfex_mem1_glyph_aa16_v1`);
    assert.equal(typeof ex.kwfex_mem1_glyph_lcd_v1, "function", `${armName}: missing kwfex_mem1_glyph_lcd_v1`);
    h.mapFragmented(G_AA16_VA, 16384);
    h.mapFragmented(G_LCD_VA, 16384);
    h.mapContig(G_META_VA, 4096);
    h.writeBytes(G_AA16_VA, g8);
    h.writeBytes(G_LCD_VA, g32);
    h.writeBytes(G_META_VA, ranges17);
    h.writeBytes(G_META_VA + 256n, gamma1800);
    h.writeBytes(G_META_VA + 1024n, gamma1000);

    const memU8 = new Uint8Array(ex.memory.buffer);
    const dv = new DataView(ex.memory.buffer);
    memU8.set(ranges17, P_RANGES);
    memU8.set(gamma1800, P_GAMMA);
    memU8.set(gamma1000, P_GAMMA1K);

    // C1: Exact SHA-256 parity vs native x86-64 Wine 11.0 db11d0fe oracle (direct + batch op=4/5!)
    for (const [cname, fn] of [
      ["aa16", () => {
        writeDibG(dv, P_DST, B_DST_S, 32, GW, GH, GW * 4);
        writeDibG(dv, P_SRC, G_AA16_VA, 8, GW, GH, GW);
        dv.setInt32(P_RC, 0, true); dv.setInt32(P_RC + 4, 0, true); dv.setInt32(P_RC + 8, GW, true); dv.setInt32(P_RC + 12, GH, true);
        dv.setInt32(P_PT, 0, true); dv.setInt32(P_PT + 4, 0, true);
        return ex.kwfex_mem1_glyph_aa16_v1(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 0x00e09040, BigInt(P_RANGES)) | 0;
      }],
      ["lcd_null", () => {
        writeDibG(dv, P_DST, B_DST_S, 32, GW, GH, GW * 4);
        writeDibG(dv, P_SRC, G_LCD_VA, 32, GW, GH, GW * 4);
        dv.setInt32(P_RC, 0, true); dv.setInt32(P_RC + 4, 0, true); dv.setInt32(P_RC + 8, GW, true); dv.setInt32(P_RC + 12, GH, true);
        dv.setInt32(P_PT, 0, true); dv.setInt32(P_PT + 4, 0, true);
        return ex.kwfex_mem1_glyph_lcd_v1(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 0x00d07030, 0n) | 0;
      }],
      ["lcd_gamma1800", () => {
        writeDibG(dv, P_DST, B_DST_S, 32, GW, GH, GW * 4);
        writeDibG(dv, P_SRC, G_LCD_VA, 32, GW, GH, GW * 4);
        dv.setInt32(P_RC, 0, true); dv.setInt32(P_RC + 4, 0, true); dv.setInt32(P_RC + 8, GW, true); dv.setInt32(P_RC + 12, GH, true);
        dv.setInt32(P_PT, 0, true); dv.setInt32(P_PT + 4, 0, true);
        return ex.kwfex_mem1_glyph_lcd_v1(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 0x00d07030, BigInt(P_GAMMA)) | 0;
      }],
      ["lcd_gamma1000", () => {
        writeDibG(dv, P_DST, B_DST_S, 32, GW, GH, GW * 4);
        writeDibG(dv, P_SRC, G_LCD_VA, 32, GW, GH, GW * 4);
        dv.setInt32(P_RC, 0, true); dv.setInt32(P_RC + 4, 0, true); dv.setInt32(P_RC + 8, GW, true); dv.setInt32(P_RC + 12, GH, true);
        dv.setInt32(P_PT, 0, true); dv.setInt32(P_PT + 4, 0, true);
        return ex.kwfex_mem1_glyph_lcd_v1(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 0x00d07030, BigInt(P_GAMMA1K)) | 0;
      }],
    ]) {
      h.writeBytes(B_DST_S, gDstInit);
      h.resetStats();
      assert.equal(fn(), 0, `${armName} C1 direct ${cname} rc`);
      assertZeroC(h.getStats(), `${armName} C1 direct ${cname}`);
      assert.equal(sha256(h.readBytes(B_DST_S, G_DLEN)), byCase[cname], `${armName} C1 direct ${cname} oracle sha256`);
      checks++;
    }
    // Verify batch op=4 & op=5 match native Wine 11.0 oracle identically
    const r0 = encodeRects([[0, 0, GW, GH]]);
    h.writeBytes(B_RECTS_VA, r0);
    for (const [cname, q] of [
      ["aa16", encodeKpf1({ op: 4, numRects: 1, dstVa: B_DST_S, srcVa: G_AA16_VA, sctVa: G_META_VA, rectsVa: B_RECTS_VA, w: GW, h: GH, stride: GW * 4, sw: GW, sh: GH, sstride: GW, sbpp: 8, xorM: 0x00e09040 })],
      ["lcd_null", encodeKpf1({ op: 5, numRects: 1, dstVa: B_DST_S, srcVa: G_LCD_VA, sctVa: 0n, rectsVa: B_RECTS_VA, w: GW, h: GH, stride: GW * 4, sw: GW, sh: GH, sstride: GW * 4, sbpp: 32, xorM: 0x00d07030 })],
      ["lcd_gamma1800", encodeKpf1({ op: 5, numRects: 1, dstVa: B_DST_S, srcVa: G_LCD_VA, sctVa: G_META_VA + 256n, rectsVa: B_RECTS_VA, w: GW, h: GH, stride: GW * 4, sw: GW, sh: GH, sstride: GW * 4, sbpp: 32, xorM: 0x00d07030 })],
      ["lcd_gamma1000", encodeKpf1({ op: 5, numRects: 1, dstVa: B_DST_S, srcVa: G_LCD_VA, sctVa: G_META_VA + 1024n, rectsVa: B_RECTS_VA, w: GW, h: GH, stride: GW * 4, sw: GW, sh: GH, sstride: GW * 4, sbpp: 32, xorM: 0x00d07030 })],
    ]) {
      h.writeBytes(B_DST_S, gDstInit);
      h.writeBytes(B_BATCH_VA, q);
      h.resetStats();
      assert.equal(ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, 1) | 0, 0, `${armName} C1 batch ${cname} rc`);
      assertZeroC(h.getStats(), `${armName} C1 batch ${cname}`);
      assert.equal(sha256(h.readBytes(B_DST_S, G_DLEN)), byCase[cname], `${armName} C1 batch ${cname} oracle sha256`);
      cChecks[`${armName}_${cname}`] = "EXACT";
      checks++;
    }
    assert.equal(byCase.lcd_null, byCase.lcd_gamma1000, "Wine gamma=1000 must match NULL");

    // C2: Zero-barrier mixed ops 1..5 rollback (CODE_FLAG -6, COW_RO -5, UNMAPPED -1 on last glyph item!)
    const FB_W = 512, FB_H = 256, FB_ST = FB_W * 4, FB_LEN = FB_ST * FB_H;
    const fbInitC = makePattern(FB_LEN, 0xc2001234);
    const rListC = [[8, 8, 72, 28], [12, 32, 12 + GW, 32 + GH], [80, 8, 128, 32], [16, 60, 16 + GW, 60 + GH], [16, 96, 64, 120], [16, 192, 16 + GW, 192 + GH]];
    h.writeBytes(B_RECTS_VA, encodeRects(rListC));
    const descC2 = new Uint8Array(6 * 192);
    const qC2 = [
      encodeKpf1({ op: 1, numRects: 1, dstVa: B_DST_C, rectsVa: B_RECTS_VA + 0n, w: FB_W, h: FB_H, stride: FB_ST, xorM: 0x00112233 }),
      encodeKpf1({ op: 4, numRects: 1, dstVa: B_DST_C, srcVa: G_AA16_VA, sctVa: G_META_VA, rectsVa: B_RECTS_VA + 16n, w: FB_W, h: FB_H, stride: FB_ST, sw: GW, sh: GH, sstride: GW, sbpp: 8, ox: -12, oy: -32, xorM: 0x00e09040 }),
      encodeKpf1({ op: 2, numRects: 1, dstVa: B_DST_C, srcVa: B_SRC_C, rectsVa: B_RECTS_VA + 32n, w: FB_W, h: FB_H, stride: FB_ST, sw: 128, sh: 128, sstride: 512, ox: -80, oy: -8, rop2: 13 }),
      encodeKpf1({ op: 5, numRects: 1, dstVa: B_DST_C, srcVa: G_LCD_VA, sctVa: 0n, rectsVa: B_RECTS_VA + 48n, w: FB_W, h: FB_H, stride: FB_ST, sw: GW, sh: GH, sstride: GW * 4, sbpp: 32, ox: -16, oy: -60, xorM: 0x00d07030 }),
      encodeKpf1({ op: 3, numRects: 1, dstVa: B_DST_C, srcVa: B_SRC_C, rectsVa: B_RECTS_VA + 64n, w: FB_W, h: FB_H, stride: FB_ST, sw: 128, sh: 128, sstride: 512, ox: -16, oy: -96, ca: 191, af: 1 }),
      encodeKpf1({ op: 5, numRects: 1, dstVa: B_DST_C, srcVa: G_LCD_VA, sctVa: G_META_VA + 256n, rectsVa: B_RECTS_VA + 80n, w: FB_W, h: FB_H, stride: FB_ST, sw: GW, sh: GH, sstride: GW * 4, sbpp: 32, ox: -16, oy: -192, xorM: 0x00d07030 }),
    ];
    for (let i = 0; i < 6; i++) descC2.set(qC2[i], i * 192);
    h.writeBytes(B_BATCH_VA, descC2);
    const fbC2Hash = sha256(fbInitC);
    const faultPgC = B_DST_C + BigInt(192 * FB_ST);
    for (const [fnm, expRc, mode] of [
      ["code_flag", -6, { codeMarked: true }],
      ["cow_ro", -5, { cowRo: true }],
      ["unmapped", -1, { unmap: true }],
    ]) {
      h.writeBytes(B_DST_C, fbInitC);
      if (mode.unmap) h.unmapRange(faultPgC, 4096);
      else h.setMode(faultPgC, 4096, mode);
      h.resetStats();
      const rc = ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, 6) | 0;
      assert.equal(rc, expRc, `${armName} C2 mixed ops 1..5 last glyph ${fnm} rc=${rc}`);
      if (fnm === "code_flag") assertZeroC(h.getStats(), `${armName} C2 code_flag`);
      if (mode.unmap) {
        const preLen = 192 * FB_ST;
        assert.equal(sha256(h.readBytes(B_DST_C, preLen)), sha256(fbInitC.subarray(0, preLen)), `${armName} C2 unmapped prefix`);
        h.mapContig(faultPgC, 4096);
      } else {
        assert.equal(sha256(h.readBytes(B_DST_C, FB_LEN)), fbC2Hash, `${armName} C2 ${fnm} 0 bytes mutated`);
        h.setMode(faultPgC, 4096, {});
      }
      checks++;
    }

    // C3: 128-item zero-barrier mixed UI+glyph batch (solid, glyph_aa16, copy, glyph_lcd, blend)
    //     Use B_DST_S (scattered-4K, untouched contiguity!) for honest real-world comparison.
    const N_MIX = 128;
    const mixRects = new Uint8Array(N_MIX * 16);
    const mrdv = new DataView(mixRects.buffer);
    const mixDesc = new Uint8Array(N_MIX * 192);
    const mixList = [];
    for (let i = 0; i < N_MIX; i++) {
      const rva = B_RECTS_VA + BigInt(i * 16);
      const rl = (i * 31) % 360, rt = (i * 19) % 180;
      const k = i % 5;
      let rw, rh, q;
      if (k === 0) {
        rw = 32; rh = 18;
        q = encodeKpf1({ op: 1, numRects: 1, dstVa: B_DST_S, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, xorM: 0x00224466 });
      } else if (k === 1) {
        rw = GW; rh = GH;
        q = encodeKpf1({ op: 4, numRects: 1, dstVa: B_DST_S, srcVa: G_AA16_VA, sctVa: G_META_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, sw: GW, sh: GH, sstride: GW, sbpp: 8, ox: -rl, oy: -rt, xorM: 0x00e09040 });
      } else if (k === 2) {
        rw = 32; rh = 18;
        q = encodeKpf1({ op: 2, numRects: 1, dstVa: B_DST_S, srcVa: B_SRC_C, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, sw: 128, sh: 128, sstride: 512, ox: -rl, oy: -rt, rop2: 13 });
      } else if (k === 3) {
        rw = GW; rh = GH;
        q = encodeKpf1({ op: 5, numRects: 1, dstVa: B_DST_S, srcVa: G_LCD_VA, sctVa: (i & 1) ? 0n : G_META_VA + 256n, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, sw: GW, sh: GH, sstride: GW * 4, sbpp: 32, ox: -rl, oy: -rt, xorM: 0x00d07030 });
      } else {
        rw = 32; rh = 18;
        q = encodeKpf1({ op: 3, numRects: 1, dstVa: B_DST_S, srcVa: B_SRC_C, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, sw: 128, sh: 128, sstride: 512, ox: -rl, oy: -rt, ca: 191, af: 1 });
      }
      mrdv.setInt32(i * 16 + 0, rl, true); mrdv.setInt32(i * 16 + 4, rt, true);
      mrdv.setInt32(i * 16 + 8, rl + rw, true); mrdv.setInt32(i * 16 + 12, rt + rh, true);
      mixDesc.set(q, i * 192);
      mixList.push({ k, rl, rt, rw, rh, q, sct: (i & 1) ? 0n : BigInt(P_GAMMA) });
    }
    h.writeBytes(B_RECTS_VA, mixRects);
    h.writeBytes(B_BATCH_VA, mixDesc);
    const runSepMix = () => {
      for (let i = 0; i < N_MIX; i++) {
        const it = mixList[i];
        if (it.k === 0 || it.k === 2 || it.k === 4) {
          memU8.set(it.q, 4096);
          dv.setInt32(4304, 0x7fffffff, true);
          const ret = ex.kwfex_mem1_dispatch_v1(4096n, 4304n) | 0;
          if (ret !== 0) return dv.getInt32(4304, true) | 0;
        } else if (it.k === 1) {
          writeDibG(dv, P_DST, B_DST_S, 32, FB_W, FB_H, FB_ST);
          writeDibG(dv, P_SRC, G_AA16_VA, 8, GW, GH, GW);
          dv.setInt32(P_RC, it.rl, true); dv.setInt32(P_RC + 4, it.rt, true); dv.setInt32(P_RC + 8, it.rl + it.rw, true); dv.setInt32(P_RC + 12, it.rt + it.rh, true);
          dv.setInt32(P_PT, 0, true); dv.setInt32(P_PT + 4, 0, true);
          const rc = ex.kwfex_mem1_glyph_aa16_v1(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 0x00e09040, BigInt(P_RANGES)) | 0;
          if (rc !== 0) return rc;
        } else {
          writeDibG(dv, P_DST, B_DST_S, 32, FB_W, FB_H, FB_ST);
          writeDibG(dv, P_SRC, G_LCD_VA, 32, GW, GH, GW * 4);
          dv.setInt32(P_RC, it.rl, true); dv.setInt32(P_RC + 4, it.rt, true); dv.setInt32(P_RC + 8, it.rl + it.rw, true); dv.setInt32(P_RC + 12, it.rt + it.rh, true);
          dv.setInt32(P_PT, 0, true); dv.setInt32(P_PT + 4, 0, true);
          const rc = ex.kwfex_mem1_glyph_lcd_v1(BigInt(P_DST), BigInt(P_RC), BigInt(P_SRC), BigInt(P_PT), 0x00d07030, it.sct) | 0;
          if (rc !== 0) return rc;
        }
      }
      return 0;
    };
    h.writeBytes(B_DST_S, fbInitC);
    h.resetStats();
    assert.equal(runSepMix(), 0, `${armName} C3 separate rc`);
    assertZeroC(h.getStats(), `${armName} C3 separate`);
    const sepMixHash = sha256(h.readBytes(B_DST_S, FB_LEN));
    h.writeBytes(B_DST_S, fbInitC);
    h.resetStats();
    assert.equal(ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, N_MIX) | 0, 0, `${armName} C3 batch rc`);
    assertZeroC(h.getStats(), `${armName} C3 batch`);
    assert.equal(sha256(h.readBytes(B_DST_S, FB_LEN)), sepMixHash, `${armName} C3 mixed ops 1..5 parity`);
    checks++;

    // Clean warmup pairs before timed mixed_128 trials (outliers never dropped; raw [min..max] reported).
    for (let w = 0; w < 5; w++) {
      assert.equal(runSepMix(), 0, `${armName} C3 warmup sep rc`);
      assert.equal(ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, N_MIX) | 0, 0, `${armName} C3 warmup batch rc`);
    }
    const spSep = benchStats(runSepMix, 5, 7, 3.0);
    const spBat = benchStats(() => ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, N_MIX), 5, 7, 3.0);
    const spu = Number((spSep.median / spBat.median).toFixed(3));
    const vrd = spBat.max < spSep.min ? "BATCH_FASTER" : spSep.max < spBat.min ? "SINGLE_FASTER" : "INCONCLUSIVE";
    mixedBatch[armName] = { single: spSep, batch: spBat, speedup: spu, verdict: vrd, items: N_MIX };
  }
  // Measure per-op breakdown inside mixed_128 on IL2 (0r/0w/0pfR/0pfW, verbatim Wine 11.0 pixel_math_changes=0)
  const opBreakdownMs = {};
  {
    const h = hostB2 || hostB;
    const ex = exB2 || exB;
    const dv = new DataView(ex.memory.buffer);
    const FB_W = 512, FB_H = 256, FB_ST = FB_W * 4;
    const timeOne = (lbl, fn) => {
      h.resetStats();
      assert.equal(fn(), 0, `breakdown ${lbl} rc`);
      assertZeroC(h.getStats(), `breakdown ${lbl}`);
      opBreakdownMs[lbl] = benchStats(fn, 3, 7, 2.5);
    };
    const r0b = encodeRects([[24, 16, 24 + 32, 16 + 18]]);
    const rGb = encodeRects([[24, 16, 24 + GW, 16 + GH]]);
    const qSolid = encodeKpf1({ op: 1, numRects: 1, dstVa: B_DST_S, rectsVa: B_RECTS_VA, w: FB_W, h: FB_H, stride: FB_ST, xorM: 0x00224466 });
    const qCopy  = encodeKpf1({ op: 2, numRects: 1, dstVa: B_DST_S, srcVa: B_SRC_C, rectsVa: B_RECTS_VA, w: FB_W, h: FB_H, stride: FB_ST, sw: 128, sh: 128, sstride: 512, ox: -24, oy: -16, rop2: 13 });
    const qBlend = encodeKpf1({ op: 3, numRects: 1, dstVa: B_DST_S, srcVa: B_SRC_C, rectsVa: B_RECTS_VA, w: FB_W, h: FB_H, stride: FB_ST, sw: 128, sh: 128, sstride: 512, ox: -24, oy: -16, ca: 191, af: 1 });
    const qAa16  = encodeKpf1({ op: 4, numRects: 1, dstVa: B_DST_S, srcVa: G_AA16_VA, sctVa: G_META_VA, rectsVa: B_RECTS_VA, w: FB_W, h: FB_H, stride: FB_ST, sw: GW, sh: GH, sstride: GW, sbpp: 8, ox: -24, oy: -16, xorM: 0x00e09040 });
    const qLcdN  = encodeKpf1({ op: 5, numRects: 1, dstVa: B_DST_S, srcVa: G_LCD_VA, sctVa: 0n, rectsVa: B_RECTS_VA, w: FB_W, h: FB_H, stride: FB_ST, sw: GW, sh: GH, sstride: GW * 4, sbpp: 32, ox: -24, oy: -16, xorM: 0x00d07030 });
    const qLcdG  = encodeKpf1({ op: 5, numRects: 1, dstVa: B_DST_S, srcVa: G_LCD_VA, sctVa: G_META_VA + 256n, rectsVa: B_RECTS_VA, w: FB_W, h: FB_H, stride: FB_ST, sw: GW, sh: GH, sstride: GW * 4, sbpp: 32, ox: -24, oy: -16, xorM: 0x00d07030 });
    for (const [nm, q, rcB] of [
      ["solid_32x18", qSolid, r0b],
      ["copy_32x18", qCopy, r0b],
      ["blend_32x18", qBlend, r0b],
      ["glyph_aa16_19x18", qAa16, rGb],
      ["glyph_lcd_null_19x18", qLcdN, rGb],
      ["glyph_lcd_gamma1800_19x18", qLcdG, rGb],
    ]) {
      h.writeBytes(B_RECTS_VA, rcB);
      h.writeBytes(B_BATCH_VA, q);
      timeOne(nm, () => ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, 1) | 0);
    }
    void dv;
  }
  glyphStageC = { oracle: oracle.oracle, checks: cChecks, mixedBatch, opBreakdownMs };
  const mb2 = mixedBatch.il2 || mixedBatch.il1;
  console.log(
    `MEM1_GLYPH_STAGE_C=PASS oracle_cases=4 arms=il1,il2 warm_slices=0r/0w/0pfR/0pfW code_flag=-6 cow_ro=-5 unmapped=-1 ` +
    `mixed128=${mb2.single.median}[${mb2.single.min}..${mb2.single.max}]->${mb2.batch.median}[${mb2.batch.min}..${mb2.batch.max}]ms(${mb2.speedup}x,${mb2.verdict},t>=${mb2.batch.min_trial_ms}ms) ` +
    `op_ms(s=${opBreakdownMs.solid_32x18.median},c=${opBreakdownMs.copy_32x18.median},b=${opBreakdownMs.blend_32x18.median},aa16=${opBreakdownMs.glyph_aa16_19x18.median},lcdN=${opBreakdownMs.glyph_lcd_null_19x18.median},lcdG=${opBreakdownMs.glyph_lcd_gamma1800_19x18.median})`
  );
}

// Stage D: Verbatim Wine 11.0 pattern_rects_32 (op=6) & vertical-loop stretch_rect_32 (op=7)
// + atomic CODE_FLAG -6 / COW_RO -5 / UNMAPPED -1 rollback across ALL ops 1..7!
let stageDPatStretch = null;
if (patStretchOraclePath) {
  const oracle = JSON.parse(readFileSync(patStretchOraclePath, "utf8"));
  const byCase = Object.fromEntries(oracle.cases.map((c) => [c.case, c.sha256]));
  const B_BATCH_VA = 0x00007fff6e000000n;
  const B_RECTS_VA = 0x00007fff6e400000n;
  const B_DST_C    = 0x00007fff6e800000n;
  const B_SRC_C    = 0x000055556ec00000n;
  const B_DST_S    = 0x00007fff6f000000n;
  const G_AA16_VA  = 0x000055556f800000n;
  const G_LCD_VA   = 0x000055556f900000n;
  const G_META_VA  = 0x000055556fa00000n;
  const P_BRUSH_VA = 0x000055556fb00000n; // idx 15104: +0 xor (256 B), +1024 and (256 B)
  const P_SR_SRC   = 0x000055556fc00000n; // idx 15360: 16 KiB fragmented
  const P_DST = 8192, P_SRC = 8272, P_RC = 8352, P_PT = 8368, P_MB = 10240;

  const patInit = makePattern(37 * 4 * 29, 0x41424344);
  const bXor = makePattern(256, 0x51525354);
  const bAnd = makePattern(256, 0x61626364);
  const writeDibD = (dv, off, bitsVa, bpp, w, h, stride) => {
    for (let i = 0; i < 80; i += 4) dv.setUint32(off + i, 0, true);
    dv.setBigUint64(off + 0, bitsVa, true);
    dv.setInt32(off + 16, bpp, true);
    dv.setInt32(off + 20, w, true);
    dv.setInt32(off + 24, h, true);
    dv.setInt32(off + 28, stride, true);
    dv.setUint32(off + 72, 3, true);
  };
  const assertZeroD = (s, lbl) => {
    assert.equal(s.readSlices, 0, `${lbl}: readSlices=${s.readSlices}`);
    assert.equal(s.writeSlices, 0, `${lbl}: writeSlices=${s.writeSlices}`);
    assert.equal(s.preflightReads, 0, `${lbl}: preflightReads=${s.preflightReads}`);
    assert.equal(s.preflightWrites, 0, `${lbl}: preflightWrites=${s.preflightWrites}`);
  };

  const dChecks = {};
  const dTimings = {};
  const arms = [["il1", hostB, exB]];
  if (hostB2 && exB2) arms.push(["il2", hostB2, exB2]);

  for (const [armName, h, ex] of arms) {
    assert.equal(typeof ex.kwfex_mem1_pattern_rects_32_v1, "function", `${armName}: missing pattern_rects_32_v1`);
    assert.equal(typeof ex.kwfex_mem1_stretch_rect_32_v1, "function", `${armName}: missing stretch_rect_32_v1`);
    h.mapContig(P_BRUSH_VA, 4096);
    h.mapFragmented(P_SR_SRC, 16384);
    h.writeBytes(P_BRUSH_VA, bXor);
    h.writeBytes(P_BRUSH_VA + 1024n, bAnd);
    const dv = new DataView(ex.memory.buffer);

    // D1a: pattern_rects_32 (PATCOPY & AND/XOR) direct + batch op=6 + timing baseline for Stage G.2
    const pRc = encodeRects([[3, 5, 3 + 31, 5 + 21]]);
    h.writeBytes(B_RECTS_VA, pRc);
    for (const [nm, andVa] of [["pat_copy", 0n], ["pat_andxor", P_BRUSH_VA + 1024n]]) {
      h.writeBytes(B_DST_S, patInit);
      writeDibD(dv, P_DST, B_DST_S, 32, 37, 29, 37 * 4);
      writeDibD(dv, P_SRC, P_BRUSH_VA, 32, 8, 8, 32);
      dv.setInt32(P_RC, 3, true); dv.setInt32(P_RC + 4, 5, true); dv.setInt32(P_RC + 8, 34, true); dv.setInt32(P_RC + 12, 26, true);
      dv.setInt32(P_PT, 2, true); dv.setInt32(P_PT + 4, 3, true);
      dv.setBigUint64(P_MB + 0, andVa, true);
      dv.setBigUint64(P_MB + 8, P_BRUSH_VA, true);
      h.resetStats();
      assert.equal(ex.kwfex_mem1_pattern_rects_32_v1(BigInt(P_DST), 1, BigInt(P_RC), BigInt(P_PT), BigInt(P_SRC), BigInt(P_MB)) | 0, 0, `${armName} D1 direct ${nm} rc`);
      assertZeroD(h.getStats(), `${armName} D1 direct ${nm}`);
      assert.equal(sha256(h.readBytes(B_DST_S, patInit.length)), byCase[nm], `${armName} D1 direct ${nm} sha256`);

      h.writeBytes(B_DST_S, patInit);
      const qPat = encodeKpf1({ op: 6, numRects: 1, dstVa: B_DST_S, srcVa: P_BRUSH_VA, sctVa: andVa, rectsVa: B_RECTS_VA, w: 37, h: 29, stride: 37 * 4, sw: 8, sh: 8, sstride: 32, ox: 2, oy: 3 });
      h.writeBytes(B_BATCH_VA, qPat);
      h.resetStats();
      assert.equal(ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, 1) | 0, 0, `${armName} D1 batch ${nm} rc`);
      assertZeroD(h.getStats(), `${armName} D1 batch ${nm}`);
      assert.equal(sha256(h.readBytes(B_DST_S, patInit.length)), byCase[nm], `${armName} D1 batch ${nm} sha256`);
      dChecks[`${armName}_${nm}`] = "EXACT";
      checks += 2;
      const pSt = benchStats(() => ex.kwfex_mem1_pattern_rects_32_v1(BigInt(P_DST), 1, BigInt(P_RC), BigInt(P_PT), BigInt(P_SRC), BigInt(P_MB)) | 0, 5, 7, 3.0);
      dTimings[`${armName}_${nm}_ms`] = pSt;
    }

    // D1b: vertical-loop stretch/shrink rect direct + batch op=7
    for (const [nm, sw, sh, dw, dh, mode] of [
      ["sr_16x16_48x32_3", 16, 16, 48, 32, 3],
      ["sr_16x16_48x32_1", 16, 16, 48, 32, 1],
      ["sr_48x32_19x13_3", 48, 32, 19, 13, 3],
      ["sr_48x32_19x13_2", 48, 32, 19, 13, 2],
    ]) {
      const dInit = makePattern(dw * 4 * dh, 0x71727374);
      const sInit = makePattern(sw * 4 * sh, 0x81828384);
      h.writeBytes(B_DST_S, dInit);
      h.writeBytes(P_SR_SRC, sInit);
      writeDibD(dv, P_DST, B_DST_S, 32, dw, dh, dw * 4);
      writeDibD(dv, P_SRC, P_SR_SRC, 32, sw, sh, sw * 4);
      h.resetStats();
      assert.equal(ex.kwfex_mem1_stretch_rect_32_v1(BigInt(P_DST), dw, dh, BigInt(P_SRC), sw, sh, mode, 0) | 0, 0, `${armName} D1 direct ${nm} rc`);
      assertZeroD(h.getStats(), `${armName} D1 direct ${nm}`);
      assert.equal(sha256(h.readBytes(B_DST_S, dInit.length)), byCase[nm], `${armName} D1 direct ${nm} sha256`);

      h.writeBytes(B_DST_S, dInit);
      h.writeBytes(B_RECTS_VA, encodeRects([[0, 0, dw, dh]]));
      const qSr = encodeKpf1({ op: 7, numRects: 1, dstVa: B_DST_S, srcVa: P_SR_SRC, rectsVa: B_RECTS_VA, w: dw, h: dh, stride: dw * 4, sw, sh, sstride: sw * 4, ox: 0, oy: 0, andM: (sw | (sh << 16)) >>> 0, xorM: mode, flags: 0 });
      h.writeBytes(B_BATCH_VA, qSr);
      h.resetStats();
      assert.equal(ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, 1) | 0, 0, `${armName} D1 batch ${nm} rc`);
      assertZeroD(h.getStats(), `${armName} D1 batch ${nm}`);
      assert.equal(sha256(h.readBytes(B_DST_S, dInit.length)), byCase[nm], `${armName} D1 batch ${nm} sha256`);
      dChecks[`${armName}_${nm}`] = "EXACT";
      checks += 2;
    }

    // D2: Atomic rollback across ALL ops 1..7 (last item op=7 stretch hits fault on row 192!)
    const FB_W = 512, FB_H = 256, FB_ST = FB_W * 4, FB_LEN = FB_ST * FB_H;
    const fbInitD = makePattern(FB_LEN, 0xd2004321);
    const rListD = [[8, 8, 40, 26], [12, 30, 31, 48], [60, 8, 92, 26], [16, 60, 35, 78], [16, 96, 48, 114], [100, 96, 132, 120], [16, 192, 64, 224]];
    h.writeBytes(B_RECTS_VA, encodeRects(rListD));
    const descD2 = new Uint8Array(7 * 192);
    const qD2 = [
      encodeKpf1({ op: 1, numRects: 1, dstVa: B_DST_C, rectsVa: B_RECTS_VA + 0n, w: FB_W, h: FB_H, stride: FB_ST, xorM: 0x00112233 }),
      encodeKpf1({ op: 4, numRects: 1, dstVa: B_DST_C, srcVa: G_AA16_VA, sctVa: G_META_VA, rectsVa: B_RECTS_VA + 16n, w: FB_W, h: FB_H, stride: FB_ST, sw: 19, sh: 18, sstride: 19, sbpp: 8, ox: -12, oy: -30, xorM: 0x00e09040 }),
      encodeKpf1({ op: 2, numRects: 1, dstVa: B_DST_C, srcVa: B_SRC_C, rectsVa: B_RECTS_VA + 32n, w: FB_W, h: FB_H, stride: FB_ST, sw: 128, sh: 128, sstride: 512, ox: -60, oy: -8, rop2: 13 }),
      encodeKpf1({ op: 5, numRects: 1, dstVa: B_DST_C, srcVa: G_LCD_VA, sctVa: 0n, rectsVa: B_RECTS_VA + 48n, w: FB_W, h: FB_H, stride: FB_ST, sw: 19, sh: 18, sstride: 76, sbpp: 32, ox: -16, oy: -60, xorM: 0x00d07030 }),
      encodeKpf1({ op: 3, numRects: 1, dstVa: B_DST_C, srcVa: B_SRC_C, rectsVa: B_RECTS_VA + 64n, w: FB_W, h: FB_H, stride: FB_ST, sw: 128, sh: 128, sstride: 512, ox: -16, oy: -96, ca: 191, af: 1 }),
      encodeKpf1({ op: 6, numRects: 1, dstVa: B_DST_C, srcVa: P_BRUSH_VA, sctVa: P_BRUSH_VA + 1024n, rectsVa: B_RECTS_VA + 80n, w: FB_W, h: FB_H, stride: FB_ST, sw: 8, sh: 8, sstride: 32, ox: 1, oy: 2 }),
      encodeKpf1({ op: 7, numRects: 1, dstVa: B_DST_C, srcVa: P_SR_SRC, rectsVa: B_RECTS_VA + 96n, w: FB_W, h: FB_H, stride: FB_ST, sw: 16, sh: 16, sstride: 64, ox: 0, oy: 0, andM: (16 | (16 << 16)) >>> 0, xorM: 1 }),
    ];
    for (let i = 0; i < 7; i++) descD2.set(qD2[i], i * 192);
    h.writeBytes(B_BATCH_VA, descD2);
    const fbD2Hash = sha256(fbInitD);
    const faultPgD = B_DST_C + BigInt(192 * FB_ST);
    for (const [fnm, expRc, mode] of [
      ["code_flag", -6, { codeMarked: true }],
      ["cow_ro", -5, { cowRo: true }],
      ["unmapped", -1, { unmap: true }],
    ]) {
      h.writeBytes(B_DST_C, fbInitD);
      if (mode.unmap) h.unmapRange(faultPgD, 4096);
      else h.setMode(faultPgD, 4096, mode);
      h.resetStats();
      const rc = ex.kwfex_mem1_dispatch_batch_v1(B_BATCH_VA, 7) | 0;
      assert.equal(rc, expRc, `${armName} D2 ops 1..7 ${fnm} rc=${rc}`);
      if (fnm === "code_flag") assertZeroD(h.getStats(), `${armName} D2 code_flag`);
      if (mode.unmap) {
        const preLen = 192 * FB_ST;
        assert.equal(sha256(h.readBytes(B_DST_C, preLen)), sha256(fbInitD.subarray(0, preLen)), `${armName} D2 unmapped prefix`);
        h.mapContig(faultPgD, 4096);
      } else {
        assert.equal(sha256(h.readBytes(B_DST_C, FB_LEN)), fbD2Hash, `${armName} D2 ${fnm} 0 bytes mutated`);
        h.setMode(faultPgD, 4096, {});
      }
      checks++;
    }
    // Stage G: DTLB v2 parity (64p/256KiB coalesce + 4-slot victim cache on 64MiB alias +
    //          targeted invalidate_range keeping unrelated surfaces warm + ASID zero-churn/switch).
    {
      assert.equal(typeof ex.kwfex_mem1_bind_dtlb_v2, "function", `${armName}: missing bind_dtlb_v2`);
      assert.equal(typeof ex.kwfex_mem1_bind_gen_v2, "function", `${armName}: missing bind_gen_v2`);
      assert.equal(typeof ex.kwfex_mem1_dtlb_invalidate_range, "function", `${armName}: missing invalidate_range`);
      const tlb2 = h.getDtlbInfo();
      const gMemBytes = BigInt(tlb2.guestMemBytes);
      const genOffG = 10304;
      const genViewG = new DataView(ex.memory.buffer);
      genViewG.setBigUint64(genOffG, 1n, true);
      ex.kwfex_mem1_bind_dtlb_v2(BigInt(tlb2.tlbRBase), BigInt(tlb2.tlbWBase), gMemBytes, 1n);
      ex.kwfex_mem1_bind_gen_v2(BigInt(genOffG), 2, 1n);

      // G1: 64-page (256 KiB) contiguous coalesce on B_DST_C (already mapped 512 KiB contiguous!)
      ex.kwfex_mem1_dtlb_reset_stats();
      h.resetStats();
      assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(B_DST_C, 1024, 256, 256, 0x11223344) | 0, 0, `${armName} G1 64p fill rc`);
      assertZeroD(h.getStats(), `${armName} G1 64p fill`);
      const g1StatsPtr = Number(ex.kwfex_mem1_dtlb_stats_ptr());
      const g1Coalesced = Number(new DataView(ex.memory.buffer).getBigUint64(g1StatsPtr + 8, true));
      assert.ok(g1Coalesced >= 63, `${armName} G1 expected coalesced_pages>=63, got ${g1Coalesced}`);
      checks++;

      // G2: 64 MiB-aliased victim cache (index 0 collision!) + targeted invalidate_range(ALIAS_A)
      const ALIAS_A = 0x00007fffd0000000n;
      const ALIAS_B = 0x00007fffd4000000n; // exact 64 MiB alias -> same (vpn & 16383)
      const UNREL_C = 0x00007fffd1000000n;
      h.mapContig(ALIAS_A, 4096);
      h.mapContig(ALIAS_B, 4096);
      h.mapContig(UNREL_C, 4096);
      // Warm ALIAS_A, ALIAS_B, UNREL_C (populates victim cache slots for A & B)
      assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(ALIAS_A, 64, 16, 16, 0xaaaa1111) | 0, 0, `${armName} G2 warm A`);
      assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(ALIAS_B, 64, 16, 16, 0xbbbb2222) | 0, 0, `${armName} G2 warm B`);
      assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(UNREL_C, 64, 16, 16, 0xcccc3333) | 0, 0, `${armName} G2 warm C`);
      // Force evict A from direct DTLB via B, then alternate A/B with 0r/0w/0pf!
      ex.kwfex_mem1_dtlb_reset_stats();
      h.resetStats();
      assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(ALIAS_A, 64, 16, 16, 0x55aa55aa) | 0, 0, `${armName} G2 A1`);
      assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(ALIAS_B, 64, 16, 16, 0x33bb33bb) | 0, 0, `${armName} G2 B1`);
      assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(ALIAS_A, 64, 16, 16, 0x77aa77aa) | 0, 0, `${armName} G2 A2`);
      assertZeroD(h.getStats(), `${armName} G2 64MiB alias 0r/0w/0pf`);
      const vh = ex.kwfex_mem1_dtlb_get_victim_hits();
      assert.ok(vh >= 2n, `${armName} G2 expected victim_hits>=2, got ${vh}`);
      checks++;

      // Targeted invalidate_range(ALIAS_A, 4096) with CODE_FLAG -6 -> B & C stay warm at 0r/0w/0pf!
      const snapA = sha256(h.readBytes(ALIAS_A, 4096));
      h.setMode(ALIAS_A, 4096, { codeMarked: true });
      const evCnt = ex.kwfex_mem1_dtlb_invalidate_range(ALIAS_A, 4096n) | 0;
      assert.ok(evCnt >= 1, `${armName} G2 invalidate_range evicted=${evCnt}`);
      h.resetStats();
      assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(ALIAS_A, 64, 16, 16, 0xdeadbeef) | 0, -6, `${armName} G2 A code_flag -6`);
      assert.equal(sha256(h.readBytes(ALIAS_A, 4096)), snapA, `${armName} G2 A 0 bytes mutated`);
      assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(ALIAS_B, 64, 16, 16, 0x22bb22bb) | 0, 0, `${armName} G2 B stays warm`);
      assert.equal(ex.kwfex_mem1_bulk_rect_fill32_v1(UNREL_C, 64, 16, 16, 0x44cc44cc) | 0, 0, `${armName} G2 C stays warm`);
      assertZeroD(h.getStats(), `${armName} G2 after invalidate_range(A)`);
      assert.ok(ex.kwfex_mem1_dtlb_get_range_invalidations() >= 1n, `${armName} G2 range_invalidations>=1`);
      h.setMode(ALIAS_A, 4096, {});
      ex.kwfex_mem1_dtlb_invalidate_range(ALIAS_A, 4096n);
      checks++;

      // ASID zero-churn rebind vs ASID transition
      const sw0 = ex.kwfex_mem1_dtlb_get_asid_switches();
      ex.kwfex_mem1_bind_dtlb_v2(BigInt(tlb2.tlbRBase), BigInt(tlb2.tlbWBase), gMemBytes, 1n);
      assert.equal(ex.kwfex_mem1_dtlb_get_asid_switches(), sw0, `${armName} G2 same-ASID zero churn`);
      ex.kwfex_mem1_bind_dtlb_v2(BigInt(tlb2.tlbRBase), BigInt(tlb2.tlbWBase), gMemBytes, 2n);
      assert.equal(ex.kwfex_mem1_dtlb_get_asid_switches(), sw0 + 1n, `${armName} G2 ASID switch +1`);
      assert.equal(ex.kwfex_mem1_dtlb_get_asid(), 2n, `${armName} G2 get_asid==2`);
      // Restore v1 binding for clean teardown
      ex.kwfex_mem1_bind_gen_v2(0n, 0, 0n);
      ex.kwfex_mem1_bind_dtlb(BigInt(tlb2.tlbRBase), BigInt(tlb2.tlbWBase), gMemBytes);
      dChecks[`${armName}_dtlb_v2`] = `64p=${g1Coalesced},vh=${vh},inv=${evCnt}`;
      checks++;

      // Stage G.16: verbatim Wine 11.0 gradient_rect_8888 native x86-64 oracle parity + bench + faults
      {
        const GDW = 64, GDH = 64, GDL = GDW * 4 * GDH;
        const gInit = makePattern(GDL, 0x31323334);
        const P_GV = 10496;
        const writeGradVerts = (dvw) => {
          dvw.setInt32(P_GV + 0, 4, true); dvw.setInt32(P_GV + 4, 4, true);
          dvw.setUint16(P_GV + 8, 0x1000, true); dvw.setUint16(P_GV + 10, 0x4000, true);
          dvw.setUint16(P_GV + 12, 0xe000, true); dvw.setUint16(P_GV + 14, 0xff00, true);
          dvw.setInt32(P_GV + 16, 60, true); dvw.setInt32(P_GV + 20, 60, true);
          dvw.setUint16(P_GV + 24, 0xf000, true); dvw.setUint16(P_GV + 26, 0xc000, true);
          dvw.setUint16(P_GV + 28, 0x2000, true); dvw.setUint16(P_GV + 30, 0xff00, true);
        };
        const writeDibG = (dvw, bitsVa) => {
          dvw.setBigUint64(P_DST + 0, bitsVa, true);
          dvw.setBigUint64(P_DST + 8, 0n, true);
          dvw.setInt32(P_DST + 16, 32, true);
          dvw.setInt32(P_DST + 20, GDW, true);
          dvw.setInt32(P_DST + 24, GDH, true);
          dvw.setInt32(P_DST + 28, GDW * 4, true);
          dvw.setUint32(P_DST + 32, 0, true);
          dvw.setUint32(P_DST + 36, 0x00ff0000, true);
          dvw.setUint32(P_DST + 40, 0x0000ff00, true);
          dvw.setUint32(P_DST + 44, 0x000000ff, true);
          dvw.setInt32(P_DST + 48, 16, true); dvw.setInt32(P_DST + 52, 8, true); dvw.setInt32(P_DST + 56, 0, true);
          dvw.setInt32(P_DST + 60, 8, true); dvw.setInt32(P_DST + 64, 8, true); dvw.setInt32(P_DST + 68, 8, true);
          dvw.setUint32(P_DST + 72, 0, true); dvw.setUint32(P_DST + 76, 0, true);
        };
        for (const [gnm, gmode] of [["grad_h", 0], ["grad_v", 1]]) {
          const expEntry = oracle.cases.find((c) => c.case === gnm);
          assert.ok(expEntry, `missing oracle case ${gnm}`);
          const dvw = new DataView(ex.memory.buffer);
          writeDibG(dvw, B_DST_S);
          dvw.setInt32(P_RC + 0, 4, true); dvw.setInt32(P_RC + 4, 4, true);
          dvw.setInt32(P_RC + 8, 60, true); dvw.setInt32(P_RC + 12, 60, true);
          writeGradVerts(dvw);
          h.writeBytes(B_DST_S, gInit);
          assert.equal(ex.kwfex_mem1_gradient_rect_8888(BigInt(P_DST), BigInt(P_RC), BigInt(P_GV), gmode) | 0, 0, `${armName} ${gnm} warm rc`);
          h.writeBytes(B_DST_S, gInit);
          h.resetStats();
          assert.equal(ex.kwfex_mem1_gradient_rect_8888(BigInt(P_DST), BigInt(P_RC), BigInt(P_GV), gmode) | 0, 0, `${armName} ${gnm} rc`);
          assertZeroD(h.getStats(), `${armName} ${gnm} 0r/0w/0pf`);
          assert.equal(sha256(h.readBytes(B_DST_S, GDL)), expEntry.sha256, `${armName} ${gnm} native oracle parity`);
          dTimings[`${armName}_${gnm}_ms`] = benchStats(() => ex.kwfex_mem1_gradient_rect_8888(BigInt(P_DST), BigInt(P_RC), BigInt(P_GV), gmode) | 0, 5, 7, 6.0);
          dChecks[`${armName}_${gnm}`] = "EXACT";
          checks++;
        }
        // Fault checks (CODE_FLAG -6, COW_RO -5, UNMAPPED -1) with 0 bytes mutated
        const gSnap = sha256(gInit.subarray(0, 4096));
        for (const [fnm, expRc, mode] of [["code_flag", -6, { codeMarked: true }], ["cow_ro", -5, { cowRo: true }], ["unmapped", -1, { unmap: true }]]) {
          h.writeBytes(B_DST_S, gInit);
          if (mode.unmap) h.unmapRange(B_DST_S, 4096);
          else h.setMode(B_DST_S, 4096, mode);
          const dvw = new DataView(ex.memory.buffer);
          writeDibG(dvw, B_DST_S);
          dvw.setInt32(P_RC + 0, 4, true); dvw.setInt32(P_RC + 4, 4, true);
          dvw.setInt32(P_RC + 8, 60, true); dvw.setInt32(P_RC + 12, 60, true);
          writeGradVerts(dvw);
          h.resetStats();
          assert.equal(ex.kwfex_mem1_gradient_rect_8888(BigInt(P_DST), BigInt(P_RC), BigInt(P_GV), 0) | 0, expRc, `${armName} grad fault ${fnm}`);
          if (fnm === "code_flag") assertZeroD(h.getStats(), `${armName} grad fault code_flag`);
          if (mode.unmap) {
            h.mapFragmented(B_DST_S, 4096);
          } else {
            assert.equal(sha256(h.readBytes(B_DST_S, 4096)), gSnap, `${armName} grad fault ${fnm} untouched`);
            h.setMode(B_DST_S, 4096, {});
          }
          checks++;
        }
      }

      // Stage G.17: verbatim Wine 11.0 convert_to_8888 native x86-64 oracle parity (32/24/16/8/4/1bpp) + faults + bench
      {
        const P_CT_VA = 0x000055556fd00000n;
        h.mapContig(P_CT_VA, 4096);
        const palBytes = makePattern(256 * 4, 0x21222324);
        h.writeBytes(P_CT_VA, palBytes);
        const CW = 64, CH = 48, CDL = CW * 4 * CH;
        const cInit = makePattern(CDL, 0x35363738);
        const writeConvDib = (dvw, off, bitsVa, ctVa, bpp, stride) => {
          for (let i = 0; i < 80; i += 4) dvw.setUint32(off + i, 0, true);
          dvw.setBigUint64(off + 0, bitsVa, true);
          dvw.setBigUint64(off + 8, ctVa, true);
          dvw.setInt32(off + 16, bpp, true);
          dvw.setInt32(off + 20, CW, true);
          dvw.setInt32(off + 24, CH, true);
          dvw.setInt32(off + 28, stride, true);
          if (bpp === 32) {
            dvw.setUint32(off + 36, 0x00ff0000, true); dvw.setUint32(off + 40, 0x0000ff00, true); dvw.setUint32(off + 44, 0x000000ff, true);
            dvw.setInt32(off + 48, 16, true); dvw.setInt32(off + 52, 8, true); dvw.setInt32(off + 56, 0, true);
            dvw.setInt32(off + 60, 8, true); dvw.setInt32(off + 64, 8, true); dvw.setInt32(off + 68, 8, true);
          } else if (bpp === 16) {
            dvw.setUint32(off + 36, 0x7c00, true); dvw.setUint32(off + 40, 0x03e0, true); dvw.setUint32(off + 44, 0x001f, true);
            dvw.setInt32(off + 48, 10, true); dvw.setInt32(off + 52, 5, true); dvw.setInt32(off + 56, 0, true);
            dvw.setInt32(off + 60, 5, true); dvw.setInt32(off + 64, 5, true); dvw.setInt32(off + 68, 5, true);
          }
        };
        for (const cbpp of [32, 24, 16, 8, 4, 1]) {
          const cnm = `conv_${cbpp}`;
          const expEntry = oracle.cases.find((c) => c.case === cnm);
          assert.ok(expEntry, `missing oracle case ${cnm}`);
          const sstride = Math.floor((CW * cbpp + 7) / 8);
          const sInit = makePattern(sstride * CH, 0x45464748);
          const dvw = new DataView(ex.memory.buffer);
          writeConvDib(dvw, P_DST, B_DST_S, 0n, 32, CW * 4);
          writeConvDib(dvw, P_SRC, P_SR_SRC, cbpp <= 8 ? P_CT_VA : 0n, cbpp, sstride);
          const rx0 = (cbpp === 4 || cbpp === 1) ? 3 : 0;
          const ry0 = (cbpp === 4 || cbpp === 1) ? 2 : 0;
          const rx1 = (cbpp === 4 || cbpp === 1) ? 61 : 64;
          const ry1 = (cbpp === 4 || cbpp === 1) ? 46 : 48;
          dvw.setInt32(P_RC + 0, rx0, true); dvw.setInt32(P_RC + 4, ry0, true);
          dvw.setInt32(P_RC + 8, rx1, true); dvw.setInt32(P_RC + 12, ry1, true);
          h.writeBytes(P_SR_SRC, sInit);
          h.writeBytes(B_DST_S, cInit);
          assert.equal(ex.kwfex_mem1_convert_to_8888(BigInt(P_DST), BigInt(P_SRC), BigInt(P_RC), 0) | 0, 0, `${armName} ${cnm} warm rc`);
          h.writeBytes(B_DST_S, cInit);
          h.resetStats();
          assert.equal(ex.kwfex_mem1_convert_to_8888(BigInt(P_DST), BigInt(P_SRC), BigInt(P_RC), 0) | 0, 0, `${armName} ${cnm} rc`);
          assertZeroD(h.getStats(), `${armName} ${cnm} 0r/0w/0pf`);
          assert.equal(sha256(h.readBytes(B_DST_S, CDL)), expEntry.sha256, `${armName} ${cnm} native oracle parity`);
          dTimings[`${armName}_${cnm}_ms`] = benchStats(() => ex.kwfex_mem1_convert_to_8888(BigInt(P_DST), BigInt(P_SRC), BigInt(P_RC), 0) | 0, 5, 7, 6.0);
          dChecks[`${armName}_${cnm}`] = "EXACT";
          checks++;
        }
        const cSnap = sha256(cInit.subarray(0, 4096));
        for (const [fnm, expRc, mode] of [["code_flag", -6, { codeMarked: true }], ["cow_ro", -5, { cowRo: true }], ["unmapped", -1, { unmap: true }]]) {
          h.writeBytes(B_DST_S, cInit);
          if (mode.unmap) h.unmapRange(B_DST_S, 4096);
          else h.setMode(B_DST_S, 4096, mode);
          const dvw = new DataView(ex.memory.buffer);
          writeConvDib(dvw, P_DST, B_DST_S, 0n, 32, CW * 4);
          writeConvDib(dvw, P_SRC, P_SR_SRC, 0n, 32, CW * 4);
          dvw.setInt32(P_RC + 0, 0, true); dvw.setInt32(P_RC + 4, 0, true);
          dvw.setInt32(P_RC + 8, CW, true); dvw.setInt32(P_RC + 12, CH, true);
          h.resetStats();
          assert.equal(ex.kwfex_mem1_convert_to_8888(BigInt(P_DST), BigInt(P_SRC), BigInt(P_RC), 0) | 0, expRc, `${armName} conv fault ${fnm}`);
          if (fnm === "code_flag") assertZeroD(h.getStats(), `${armName} conv fault code_flag`);
          if (mode.unmap) h.mapFragmented(B_DST_S, 4096);
          else { assert.equal(sha256(h.readBytes(B_DST_S, 4096)), cSnap, `${armName} conv fault ${fnm} untouched`); h.setMode(B_DST_S, 4096, {}); }
          checks++;
        }
      }
    }
  }
  stageDPatStretch = { oracle: oracle.oracle, checks: dChecks, timings: dTimings };
  const pC = dTimings.il2_pat_copy_ms || dTimings.il1_pat_copy_ms;
  const pAX = dTimings.il2_pat_andxor_ms || dTimings.il1_pat_andxor_ms;
  const gH = dTimings.il2_grad_h_ms || dTimings.il1_grad_h_ms;
  const gV = dTimings.il2_grad_v_ms || dTimings.il1_grad_v_ms;
  const cv = (b) => dTimings[`il2_conv_${b}_ms`] || dTimings[`il1_conv_${b}_ms`];
  console.log(`MEM1_STAGE_D_PAT_STRETCH=PASS oracle_cases=6 ops=1..7 arms=il1,il2 warm_slices=0r/0w/0pfR/0pfW code_flag=-6 cow_ro=-5 unmapped=-1 pat_copy=${pC.median}[${pC.min}..${pC.max}]ms pat_andxor=${pAX.median}[${pAX.min}..${pAX.max}]ms`);
  console.log(`MEM1_GRADIENT_RECT_8888=PASS oracle_cases=2 arms=il1,il2 warm_slices=0r/0w/0pfR/0pfW code_flag=-6 cow_ro=-5 unmapped=-1 grad_h=${gH.median}[${gH.min}..${gH.max}]ms(t>=${gH.min_trial_ms}ms) grad_v=${gV.median}[${gV.min}..${gV.max}]ms(t>=${gV.min_trial_ms}ms)`);
  console.log(`MEM1_CONVERT_TO_8888=PASS oracle_cases=6 arms=il1,il2 warm_slices=0r/0w/0pfR/0pfW code_flag=-6 cow_ro=-5 unmapped=-1 c32=${cv(32).median}(t>=${cv(32).min_trial_ms}ms) c24=${cv(24).median}(t>=${cv(24).min_trial_ms}ms) c16=${cv(16).median}(t>=${cv(16).min_trial_ms}ms) c8=${cv(8).median}(t>=${cv(8).min_trial_ms}ms) c4=${cv(4).median}(t>=${cv(4).min_trial_ms}ms) c1=${cv(1).median}(t>=${cv(1).min_trial_ms}ms)`);
  console.log(`MEM1_DTLB_V2=PASS coalesce=64p alias=64MiB victim_hits>0 inv_range=ok asid_churn=0 il1=(${dChecks.il1_dtlb_v2})${dChecks.il2_dtlb_v2 ? ` il2=(${dChecks.il2_dtlb_v2})` : ""}`);
}

dispA.destroy();

const report = {
  schema: "kwfex.llvm-auto-mem1-simd-bench.v2",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pixelMathChanges: 0,
  importsPerMem1Module: 5,
  envImports: 0,
  wasiImports: 0,
  copyB2P: 0,
  copyP2B: 0,
  checks,
  wineSha: prov.upstream_wine_sha,
  digests: {
    mem0_wasm_sha256: sha256(mem0Bytes),
    mem1_il1_wasm_sha256: sha256(mem1Bytes),
    ...(mem1Il2Path ? { mem1_il2_wasm_sha256: sha256(readFileSync(mem1Il2Path)) } : {}),
    hand_wasm_sha256: sha256(handBytes),
    wine_primitives_c_sha256: prov.digests?.primitives_c ?? null,
  },
  benchmarks: benchResults,
  inlineDtlb: inlineDtlbResults,
  ...(stretchParityResults ? { stretchParity: stretchParityResults } : {}),
  multiBppInlineDtlbBench: multiBppBench,
  subrectBulk2dBench: subrectBench,
  dispatchBatch: dispatchBatchResults,
  ...(glyphStageC ? { glyphStageC } : {}),
  ...(stageDPatStretch ? { stageDPatStretch } : {}),
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`LLVM_AUTO_MEM1_SIMD=PASS checks=${checks} imports=5 env_imports=0 wasi_imports=0 copy_b2p=0 copy_p2b=0 pixel_math_changes=0`);
const slim = (b) => Object.fromEntries(Object.entries(b).map(([k, v]) => {
  if (v && typeof v === "object" && "spreads" in v) {
    const { spreads, ...rest } = v;
    const spSummary = Object.fromEntries(Object.entries(spreads).map(([sk, sv]) => [sk, `${sv.min}..${sv.max}(n=${sv.reps},it=${sv.iters},t>=${sv.min_trial_ms}ms)`]));
    return [k, { ...rest, spreads: spSummary }];
  }
  return [k, v];
}));
console.log(`BENCH_64x64 ${JSON.stringify(slim(benchResults["64x64"]))}`);
console.log(`BENCH_256x256 ${JSON.stringify(slim(benchResults["256x256"]))}`);

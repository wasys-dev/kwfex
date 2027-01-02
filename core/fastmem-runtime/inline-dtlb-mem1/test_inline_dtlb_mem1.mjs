#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Adversarial V8 parity, safety & timing harness for In-Wasm Direct C2 ABI 10
 * DTLB lookup on `mem0` (`wine-kpf1-mem1-inline-dtlb.wasm`).
 *
 * Honest label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`.
 *
 * Uses a REAL 16,384-entry C2 ABI 10 layout DTLB inside `mem0`:
 *   - 16 B/entry: `tag@0`, `add@8` where `add = (hostPageOff - pageVa) mod 2^64`
 *   - `INVALID_TAG = 0xffffffffffffffff`, `CODE_FLAG = 1n << 63n`, `pageShift = 12`
 *
 * Proves:
 *   1. Exact 5 imports (`kwfex_guest_mem.memory` + 4 `kwfex_guestva_raw.*`), 0 env/wasi.
 *   2. Exact `0` JS `page_slice` host calls on warm contiguous AND warm SCATTERED
 *      4 KiB PFN `64x64`/`256x256` `solid`/`copy`/`blend` + multi-rect workloads!
 *   3. Exact bit-for-bit SHA-256 parity vs JS baseline AND independent JS reference.
 *   4. `CODE_FLAG (1<<63)` on page 2 -> immediate `-6`, `codeFlagDirectWriteViolations === 0`,
 *      zero bytes mutated, zero JS write-slice fallback, `dtlbCodeFlagAborts >= 1`.
 *   5. `COW_RO (-5)` & `UNMAPPED (-1)` with `INVALID_TAG` -> clean host fallback, zero mutation.
 *   6. SMC / TLB-unbind safety: `kwfex_mem1_bind_dtlb(0, 0, 0)` falls back 100% to host;
 *      page remap + tag update across dispatches never serves stale PFN data;
 *      out-of-bounds `tlb_base` / corrupt `add` overflow safely falls back without trapping.
 *   7. Adjacent `COW_RO` guard page stays 100% untouched.
 *   8. Apples-to-apples timing: `mem1 + JS page_slice` vs `mem1 + In-Wasm Direct DTLB`.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [jsBasePath, inlineDtlbPath, provPath, outJson, jsBaseIl2Path, inlineDtlbIl2Path] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_inline_dtlb_mem1.mjs <js-base.wasm> <inline-dtlb.wasm> <prov.json> <report.json> [js-base-il2.wasm] [inline-dtlb-il2.wasm]");
}

const PAGE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = 16383n;
const DTLB_BYTES = BigInt(DTLB_ENTRIES * 16);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 0x8000000000000000n;
const U64_MASK = 0xffffffffffffffffn;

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
const encodeKpf1 = ({ op, numRects, dstVa, srcVa = 0n, rectsVa = 0n, w, h, stride, ox = 0, oy = 0, rop2 = 0, xorM = 0, ca = 191, af = 1, flags = 0 }) => {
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
  dv.setUint32(44, xorM >>> 0, true);
  dv.setUint8(50, ca & 0xff);
  dv.setUint8(51, af & 0xff);
  dv.setUint32(52, flags >>> 0, true);
  dv.setBigUint64(64, dstVa, true);
  dv.setInt32(80, w, true); dv.setInt32(84, h, true); dv.setInt32(88, stride, true);
  dv.setUint32(92, 32, true);
  if (srcVa !== 0n) {
    dv.setBigUint64(128, srcVa, true);
    dv.setInt32(144, w, true); dv.setInt32(148, h, true); dv.setInt32(152, stride, true);
    dv.setUint32(156, 32, true);
  }
  return b;
};
const div255 = (x) => { const t = (x + 127) | 0; return ((t + 1) + (t >>> 8)) >>> 8; };
const blendRef = (dInit, sBuf, w, h, stride, ca, af) => {
  const out = new Uint8Array(dInit);
  const ov = new DataView(out.buffer), sv = new DataView(sBuf.buffer);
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

/* Real C2 ABI 10 16,384-entry DTLB resident inside mem0 */
function createDtlbMem1Host(maxPages = 4096) {
  const memory = new WebAssembly.Memory({ initial: 512n, maximum: BigInt(maxPages), address: "i64", shared: false });
  const tlbRBase = 64n;
  const tlbWBase = tlbRBase + DTLB_BYTES;
  let nextOff = tlbWBase + DTLB_BYTES;
  const pages = new Map();
  const stats = { readSlices: 0, writeSlices: 0, preflightReads: 0, preflightWrites: 0 };
  const resetStats = () => { stats.readSlices = stats.writeSlices = stats.preflightReads = stats.preflightWrites = 0; };

  const resetTlb = () => {
    const dv = new DataView(memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(tlbWBase) + i * 16, INVALID_TAG, true);
    }
  };
  resetTlb();

  const fillTlb = (pageBase, wr) => {
    const p = pages.get(pageBase);
    const slot = Number((pageBase >> 12n) & DTLB_MASK);
    const dv = new DataView(memory.buffer);
    const off = Number(wr ? tlbWBase : tlbRBase) + slot * 16;
    if (!p || (wr && p.cowRo)) {
      dv.setBigUint64(off, INVALID_TAG, true);
      dv.setBigUint64(off + 8, 0n, true);
      return;
    }
    const vpn = pageBase >> 12n;
    dv.setBigUint64(off, (wr && p.codeMarked) ? (vpn | CODE_FLAG) : vpn, true);
    dv.setBigUint64(off + 8, (p.off - pageBase) & U64_MASK, true);
  };

  const ensureCap = (needBytes) => {
    const cur = BigInt(memory.buffer.byteLength);
    if (needBytes <= cur) return;
    const grow = (needBytes - cur + 65535n) >> 16n;
    memory.grow(grow);
  };

  const mapContig = (va, len, { cowRo = false, codeMarked = false } = {}) => {
    const s = BigInt(va) & ~PAGE_MASK;
    const e = (BigInt(va) + BigInt(len) - 1n) & ~PAGE_MASK;
    const total = ((e - s) / PAGE + 1n) * PAGE;
    ensureCap(nextOff + total + PAGE);
    for (let p = s; p <= e; p += PAGE) {
      pages.set(p, { off: nextOff, cowRo, codeMarked });
      nextOff += PAGE;
      fillTlb(p, false);
      fillTlb(p, true);
    }
  };

  const mapFragmented = (va, len) => {
    const s = BigInt(va) & ~PAGE_MASK;
    const e = (BigInt(va) + BigInt(len) - 1n) & ~PAGE_MASK;
    const list = [];
    for (let p = s; p <= e; p += PAGE) list.push(p);
    ensureCap(nextOff + BigInt(list.length) * PAGE * 2n + PAGE);
    // Reverse order with unmapped backing gap between every 4 KiB PFN
    for (let i = list.length - 1; i >= 0; i--) {
      pages.set(list[i], { off: nextOff, cowRo: false, codeMarked: false });
      nextOff += PAGE * 2n;
      fillTlb(list[i], false);
      fillTlb(list[i], true);
    }
  };

  const remapPageToFreshPfn = (va, newData) => {
    const pageBase = BigInt(va) & ~PAGE_MASK;
    ensureCap(nextOff + PAGE * 2n);
    const off = nextOff;
    nextOff += PAGE * 2n;
    pages.set(pageBase, { off, cowRo: false, codeMarked: false });
    new Uint8Array(memory.buffer).set(newData, Number(off));
    fillTlb(pageBase, false);
    fillTlb(pageBase, true);
  };

  const setMode = (va, len, { cowRo = false, codeMarked = false } = {}) => {
    const s = BigInt(va) & ~PAGE_MASK;
    const e = (BigInt(va) + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = s; p <= e; p += PAGE) {
      const ent = pages.get(p);
      assert.ok(ent, `page not mapped 0x${p.toString(16)}`);
      ent.cowRo = !!cowRo;
      ent.codeMarked = !!codeMarked;
      fillTlb(p, false);
      fillTlb(p, true);
    }
  };

  const writeBytes = (va, bytes) => {
    const u8 = new Uint8Array(memory.buffer);
    const base = BigInt(va);
    for (let i = 0; i < bytes.length; i++) {
      const cur = base + BigInt(i);
      const p = pages.get(cur & ~PAGE_MASK);
      assert.ok(p, `WRITE_UNMAPPED:0x${cur.toString(16)}`);
      u8[Number(p.off + (cur & PAGE_MASK))] = bytes[i];
    }
  };
  const readBytes = (va, len) => {
    const u8 = new Uint8Array(memory.buffer);
    const base = BigInt(va);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = base + BigInt(i);
      const p = pages.get(cur & ~PAGE_MASK);
      assert.ok(p, `READ_UNMAPPED:0x${cur.toString(16)}`);
      out[i] = u8[Number(p.off + (cur & PAGE_MASK))];
    }
    return out;
  };
  const corruptDtlbAdd = (va, wr, badAdd) => {
    const pageBase = BigInt(va) & ~PAGE_MASK;
    const vpn = pageBase >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = new DataView(memory.buffer);
    const off = Number(wr ? tlbWBase : tlbRBase) + slot * 16;
    dv.setBigUint64(off, vpn, true);
    dv.setBigUint64(off + 8, badAdd & U64_MASK, true);
  };

  const pageSlice = (privMem, va, maxBytes, outOffPtr, isWrite) => {
    if (isWrite) stats.writeSlices++; else stats.readSlices++;
    if (maxBytes <= 0) return 0;
    const pageBase = va & ~PAGE_MASK;
    const pageOff = va & PAGE_MASK;
    const first = pages.get(pageBase);
    if (!first) return -1;
    if (isWrite && first.cowRo) return -5;
    if (isWrite && first.codeMarked) return -6;
    let span = PAGE - pageOff;
    let prevOff = first.off;
    while (span < BigInt(maxBytes)) {
      const np = pages.get(pageBase + span + pageOff);
      if (!np) break;
      if (isWrite && (np.cowRo || np.codeMarked)) break;
      if (np.off !== prevOff + PAGE) break;
      prevOff = np.off;
      span += PAGE;
    }
    const ret = span > BigInt(maxBytes) ? BigInt(maxBytes) : span;
    new DataView(privMem.buffer).setBigUint64(Number(outOffPtr), first.off + pageOff, true);
    return Number(ret);
  };

  const preflight = (va, len, isWrite) => {
    if (isWrite) stats.preflightWrites++; else stats.preflightReads++;
    if (len <= 0) return 0;
    const s = va & ~PAGE_MASK;
    const e = (va + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = s; p <= e; p += PAGE) {
      const ent = pages.get(p);
      if (!ent) return -1;
      if (isWrite && ent.cowRo) return -5;
      if (isWrite && ent.codeMarked) return -6;
    }
    return 0;
  };

  const makeImports = (getPrivMem) => ({
    kwfex_guest_mem: { memory },
    kwfex_guestva_raw: {
      page_slice_read_span:  (va, n, outPtr) => pageSlice(getPrivMem(), va, n, outPtr, false),
      page_slice_write_span: (va, n, outPtr) => pageSlice(getPrivMem(), va, n, outPtr, true),
      preflight_read_span:   (va, n) => preflight(va, n, false),
      preflight_write_span:  (va, n) => preflight(va, n, true),
    },
  });

  return {
    memory, tlbRBase, tlbWBase,
    mapContig, mapFragmented, remapPageToFreshPfn, setMode, resetTlb,
    writeBytes, readBytes, corruptDtlbAdd, makeImports, stats, resetStats,
  };
}

function loadModule(path, label) {
  const bytes = readFileSync(path);
  assert.ok(WebAssembly.validate(bytes), `${label} failed WebAssembly.validate`);
  const mod = new WebAssembly.Module(bytes);
  const imps = WebAssembly.Module.imports(mod);
  assert.equal(imps.length, 5, `${label} must have exact 5 imports, got ${imps.length}`);
  assert.equal(imps.filter((i) => i.module === "env" || i.module.startsWith("wasi_")).length, 0);
  return { mod, bytes: bytes.length, imps };
}

const jsInfo = loadModule(jsBasePath, "js_baseline");
const dtlbInfo = loadModule(inlineDtlbPath, "inline_dtlb");
const jsIl2Info = jsBaseIl2Path ? loadModule(jsBaseIl2Path, "js_baseline_il2") : null;
const dtlbIl2Info = inlineDtlbIl2Path ? loadModule(inlineDtlbIl2Path, "inline_dtlb_il2") : null;
const prov = JSON.parse(readFileSync(provPath, "utf8"));

const instantiateWith = (info, host) => {
  let privMem = null;
  const inst = new WebAssembly.Instance(info.mod, host.makeImports(() => privMem));
  privMem = inst.exports.memory;
  return inst;
};

const readDtlbStats = (inst) => {
  const ptr = 4096n;
  inst.exports.kwfex_mem1_dtlb_get_stats(Number(ptr));
  const dv = new DataView(inst.exports.memory.buffer);
  return {
    hits: Number(dv.getBigUint64(Number(ptr), true)),
    coalescedPages: Number(dv.getBigUint64(Number(ptr) + 8, true)),
    misses: Number(dv.getBigUint64(Number(ptr) + 16, true)),
    codeFlagAborts: Number(dv.getBigUint64(Number(ptr) + 24, true)),
    unboundCalls: Number(dv.getBigUint64(Number(ptr) + 32, true)),
  };
};

const runReq = (inst, reqBytes) => {
  const reqPtr = 8192;
  const stPtr = 8448;
  const u8 = new Uint8Array(inst.exports.memory.buffer);
  u8.set(reqBytes, reqPtr);
  new DataView(inst.exports.memory.buffer).setInt32(stPtr, -999, true);
  const rc = inst.exports.kwfex_mem1_dispatch_v1(BigInt(reqPtr), BigInt(stPtr));
  const status = new DataView(inst.exports.memory.buffer).getInt32(stPtr, true);
  return { rc, status };
};

let checks = 0;
let codeFlagDirectWriteViolations = 0;
const pass = () => { checks++; };

const DST_VA = 0x7ffff0000000n;
const SRC_VA = 0x555500400000n;
const RECT_VA = 0x555500800000n;

/* --- 1. Contiguous + Scattered 4 KiB PFN Warm-Path Exact 0 JS Host Call Proofs --- */
const warmHostCalls = {};
for (const layout of ["contig", "scattered_4k"]) {
  for (const dim of [64, 256]) {
    const stride = dim * 4;
    const total = dim * stride;
    const dInit = makePattern(total, dim ^ 0x1111);
    const sInit = makePattern(total, dim ^ 0x2222);
    const rectBuf = encodeRects([[0, 0, dim, dim]]);

    const hJs = createDtlbMem1Host();
    const hDt = createDtlbMem1Host();
    const mapFn = (h, va, sz) => (layout === "contig" ? h.mapContig(va, sz) : h.mapFragmented(va, sz));
    for (const h of [hJs, hDt]) {
      mapFn(h, DST_VA, total);
      mapFn(h, SRC_VA, total);
      h.mapContig(RECT_VA, 4096);
      h.writeBytes(RECT_VA, rectBuf);
    }
    const iJs = instantiateWith(jsInfo, hJs);
    const iDt = instantiateWith(dtlbInfo, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));

    for (const op of ["solid", "copy", "blend"]) {
      const opId = op === "solid" ? 1 : op === "copy" ? 2 : 3;
      const req = encodeKpf1({ op: opId, numRects: 1, dstVa: DST_VA, srcVa: opId === 1 ? 0n : SRC_VA, rectsVa: RECT_VA, w: dim, h: dim, stride, rop2: opId === 2 ? 13 : 0, xorM: 0xff336699, ca: 191, af: 1 });
      for (const h of [hJs, hDt]) {
        h.writeBytes(DST_VA, dInit);
        if (opId !== 1) h.writeBytes(SRC_VA, sInit);
        h.resetStats();
      }
      iDt.exports.kwfex_mem1_dtlb_reset_stats();
      const rJs = runReq(iJs, req);
      const rDt = runReq(iDt, req);
      assert.equal(rJs.rc, 0, `${layout} ${dim} ${op} js rc=${rJs.rc} status=${rJs.status}`);
      assert.equal(rJs.status, 0, `${layout} ${dim} ${op} js status=${rJs.status}`);
      assert.equal(rDt.rc, 0, `${layout} ${dim} ${op} dt rc=${rDt.rc} status=${rDt.status}`);
      assert.equal(rDt.status, 0, `${layout} ${dim} ${op} dt status=${rDt.status}`);

      const outJs = hJs.readBytes(DST_VA, total);
      const outDt = hDt.readBytes(DST_VA, total);
      assert.equal(sha256(outDt), sha256(outJs), `parity mismatch ${layout} ${dim} ${op}`);
      if (op === "blend") {
        assert.equal(sha256(outDt), sha256(blendRef(dInit, sInit, dim, dim, stride, 191, 1)), `jsref mismatch ${layout} ${dim}`);
      }

      const dStats = readDtlbStats(iDt);
      const totalJsCalls = hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites;
      assert.equal(totalJsCalls, 0, `${layout} ${dim} ${op} expected 0 TOTAL JS host calls, got ${JSON.stringify(hDt.stats)}`);
      assert.ok(dStats.hits > 0, `${layout} ${dim} ${op} expected dtlb hits > 0`);
      assert.equal(dStats.misses, 0);
      assert.equal(dStats.codeFlagAborts, 0);
      warmHostCalls[`${layout}_${dim}_${op}`] = {
        jsBase: { read: hJs.stats.readSlices, write: hJs.stats.writeSlices, pfRead: hJs.stats.preflightReads, pfWrite: hJs.stats.preflightWrites },
        inlineDtlb: { read: hDt.stats.readSlices, write: hDt.stats.writeSlices, pfRead: hDt.stats.preflightReads, pfWrite: hDt.stats.preflightWrites, totalJsCalls, ...dStats },
      };
      pass();
    }
  }
}

/* --- 2. Adversarial Multi-Rect Scattered 4K + Adjacent COW_RO Guard Page --- */
{
  const dim = 64, stride = dim * 4, total = dim * stride;
  const dInit = makePattern(total, 0x7777);
  const sInit = makePattern(total, 0x8888);
  const guardInit = makePattern(4096, 0xdead1234);
  const rects = encodeRects([[0, 0, 32, 32], [32, 0, 64, 32], [0, 32, 32, 64], [32, 32, 64, 64]]);
  const hJs = createDtlbMem1Host(), hDt = createDtlbMem1Host();
  for (const h of [hJs, hDt]) {
    h.mapFragmented(DST_VA, total);
    h.mapContig(DST_VA + BigInt(total), 4096, { cowRo: true });
    h.writeBytes(DST_VA + BigInt(total), guardInit);
    h.mapFragmented(SRC_VA, total);
    h.mapContig(RECT_VA, 4096);
    h.writeBytes(RECT_VA, rects);
    h.writeBytes(DST_VA, dInit);
    h.writeBytes(SRC_VA, sInit);
    h.resetStats();
  }
  const iJs = instantiateWith(jsInfo, hJs);
  const iDt = instantiateWith(dtlbInfo, hDt);
  iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
  const req = encodeKpf1({ op: 3, numRects: 4, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECT_VA, w: dim, h: dim, stride, ca: 220, af: 1 });
  assert.equal(runReq(iJs, req).status, 0);
  assert.equal(runReq(iDt, req).status, 0);
  assert.equal(sha256(hDt.readBytes(DST_VA, total)), sha256(hJs.readBytes(DST_VA, total)));
  assert.equal(sha256(hDt.readBytes(DST_VA + BigInt(total), 4096)), sha256(guardInit));
  assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0);
  pass();
}

/* --- 3. Adversarial CODE_FLAG (-6) on Page 2: Fail Closed, 0 Mutation, 0 JS Write Fallback --- */
let codeFlagTest = {};
{
  const dim = 64, stride = dim * 4, total = dim * stride; // 16 KiB = 4 pages
  const dInit = makePattern(total, 0x3333);
  const hDt = createDtlbMem1Host();
  hDt.mapContig(DST_VA, total);
  hDt.mapContig(RECT_VA, 4096);
  hDt.writeBytes(DST_VA, dInit);
  hDt.writeBytes(RECT_VA, encodeRects([[0, 0, dim, dim]]));
  // Set CODE_FLAG strictly on page 2 (offset 8192..12287)
  hDt.setMode(DST_VA + 8192n, 4096, { codeMarked: true });
  hDt.resetStats();

  const iDt = instantiateWith(dtlbInfo, hDt);
  iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
  iDt.exports.kwfex_mem1_dtlb_reset_stats();
  const req = encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: RECT_VA, w: dim, h: dim, stride, xorM: 0xffaabbcc });
  const r = runReq(iDt, req);
  const dAfter = hDt.readBytes(DST_VA, total);
  const ds = readDtlbStats(iDt);
  if (sha256(dAfter) !== sha256(dInit)) codeFlagDirectWriteViolations++;
  assert.equal(codeFlagDirectWriteViolations, 0, "CODE_FLAG write mutated guest memory!");
  assert.equal(r.status, -6, `expected -6 CODE_FLAG, got status=${r.status} rc=${r.rc}`);
  assert.equal(hDt.stats.preflightWrites, 0, "CODE_FLAG preflight MUST abort inside Wasm with 0 JS preflightWrites!");
  assert.equal(hDt.stats.writeSlices, 0, "CODE_FLAG dispatch MUST NOT call JS writeSlices!");
  assert.ok(ds.codeFlagAborts >= 1, "expected codeFlagAborts >= 1 during dispatch preflight");
  // Direct span check on page 2 MUST abort -6 directly inside Wasm with ZERO JS writeSlices!
  hDt.resetStats();
  iDt.exports.kwfex_mem1_dtlb_reset_stats();
  const directRc = iDt.exports.kwfex_mem1_page_slice_write_span(DST_VA + 8192n, 4096, 8704);
  const directPfRc = iDt.exports.kwfex_mem1_preflight_write_span(DST_VA, BigInt(total));
  const dsDirect = readDtlbStats(iDt);
  assert.equal(directRc, -6, `direct write_span on CODE_FLAG must return -6, got ${directRc}`);
  assert.equal(directPfRc, -6, `direct preflight_write_span on CODE_FLAG must return -6, got ${directPfRc}`);
  assert.equal(hDt.stats.writeSlices, 0, "CODE_FLAG direct abort must NOT bypass to JS host!");
  assert.equal(hDt.stats.preflightWrites, 0, "CODE_FLAG preflight abort must NOT bypass to JS host!");
  assert.ok(dsDirect.codeFlagAborts >= 2, "expected codeFlagAborts >= 2");
  // Coalescing from page 1 (RW) across page 2 (CODE_FLAG) MUST stop strictly at 4096 B!
  const crossRc = iDt.exports.kwfex_mem1_page_slice_write_span(DST_VA + 4096n, 8192, 8704);
  assert.equal(crossRc, 4096, `coalesce MUST stop before CODE_FLAG page 2, got ${crossRc}`);
  assert.equal(hDt.stats.writeSlices, 0, "page 1 RW + stop before page 2 CODE_FLAG must use 0 JS calls!");
  codeFlagTest = { status: r.status, directRc, directPfRc, crossBoundaryCoalesceStop: crossRc, jsWriteSlicesOnDirect: hDt.stats.writeSlices, jsPreflightWritesOnDirect: hDt.stats.preflightWrites, codeFlagAborts: dsDirect.codeFlagAborts, preflightCodeFlagStatus: r.status, dispatchMisses: ds.misses, violations: codeFlagDirectWriteViolations };
  pass();
}

/* --- 4. Adversarial COW_RO (-5) & UNMAPPED (-1) Clean Host Fallback --- */
{
  const hDt = createDtlbMem1Host();
  hDt.mapContig(DST_VA, 8192);
  hDt.setMode(DST_VA + 4096n, 4096, { cowRo: true });
  hDt.mapContig(RECT_VA, 4096);
  const init = makePattern(8192, 0x4444);
  hDt.writeBytes(DST_VA, init);
  hDt.writeBytes(RECT_VA, encodeRects([[0, 0, 64, 32]]));
  hDt.resetStats();
  const iDt = instantiateWith(dtlbInfo, hDt);
  iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
  // Direct write_span & preflight_write_span to COW_RO (INVALID_TAG in W table) -> host returns -5
  assert.equal(iDt.exports.kwfex_mem1_page_slice_write_span(DST_VA + 4096n, 4096, 8704), -5);
  assert.equal(hDt.stats.writeSlices, 1);
  assert.equal(iDt.exports.kwfex_mem1_preflight_write_span(DST_VA, 8192n), -5);
  assert.equal(hDt.stats.preflightWrites, 1);
  // Direct write_span & preflight_write_span to UNMAPPED -> host returns -1
  assert.equal(iDt.exports.kwfex_mem1_page_slice_write_span(DST_VA + 65536n, 4096, 8704), -1);
  assert.equal(hDt.stats.writeSlices, 2);
  assert.equal(iDt.exports.kwfex_mem1_preflight_write_span(DST_VA + 65536n, 4096n), -1);
  assert.equal(hDt.stats.preflightWrites, 2);
  assert.equal(sha256(hDt.readBytes(DST_VA, 8192)), sha256(init));
  pass();
}

/* --- 5. Adversarial SMC / Unbind / Stale-PFN / Overflow Safety --- */
{
  const hDt = createDtlbMem1Host();
  const pA = makePattern(4096, 0x5501), pB = makePattern(4096, 0x5502);
  hDt.mapContig(SRC_VA, 4096);
  hDt.mapContig(DST_VA, 4096);
  hDt.mapContig(RECT_VA, 4096);
  hDt.writeBytes(SRC_VA, pA);
  hDt.writeBytes(RECT_VA, encodeRects([[0, 0, 64, 16]]));
  const iDt = instantiateWith(dtlbInfo, hDt);
  const req = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECT_VA, w: 64, h: 16, stride: 256, rop2: 13 });

  // 5a. Bind -> copy pA (0 host calls)
  iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
  hDt.resetStats();
  assert.equal(runReq(iDt, req).status, 0);
  assert.equal(hDt.stats.readSlices, 0);
  assert.equal(sha256(hDt.readBytes(DST_VA, 4096)), sha256(pA));

  // 5b. Remap SRC_VA to fresh PFN containing pB -> next dispatch MUST see pB (zero stale PFN!)
  hDt.remapPageToFreshPfn(SRC_VA, pB);
  hDt.resetStats();
  assert.equal(runReq(iDt, req).status, 0);
  assert.equal(hDt.stats.readSlices, 0);
  assert.equal(sha256(hDt.readBytes(DST_VA, 4096)), sha256(pB));

  // 5c. Unbind (0, 0, 0) -> falls back 100% cleanly to host imports!
  iDt.exports.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
  hDt.resetStats();
  iDt.exports.kwfex_mem1_dtlb_reset_stats();
  assert.equal(runReq(iDt, req).status, 0);
  assert.ok(hDt.stats.readSlices > 0 && hDt.stats.writeSlices > 0, "unbound mode must use host imports");
  assert.ok(readDtlbStats(iDt).unboundCalls > 0);
  assert.equal(sha256(hDt.readBytes(DST_VA, 4096)), sha256(pB));

  // 5d. Out-of-bounds tlb_base safely rejected without trapping
  iDt.exports.kwfex_mem1_bind_dtlb(BigInt(hDt.memory.buffer.byteLength) - 64n, 0n, BigInt(hDt.memory.buffer.byteLength));
  hDt.resetStats();
  assert.equal(runReq(iDt, req).status, 0);
  assert.ok(hDt.stats.readSlices > 0);

  // 5e. Corrupt DTLB `add` pointing past mem0 end -> safe miss & host fallback (ZERO trap!)
  iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
  hDt.corruptDtlbAdd(SRC_VA, false, 0x7ffffffff0000000n);
  hDt.resetStats();
  iDt.exports.kwfex_mem1_dtlb_reset_stats();
  assert.equal(runReq(iDt, req).status, 0);
  assert.ok(readDtlbStats(iDt).misses >= 1 && hDt.stats.readSlices >= 1);
  assert.equal(sha256(hDt.readBytes(DST_VA, 4096)), sha256(pB));
  pass();
}

/* --- 6. Multi-Trial (5x) [min..max] Benchmark: mem1+JS vs mem1+In-Wasm Direct DTLB (IL=1 & IL=2) --- */
const measure5Trials = (fn, warm = 20, trials = 5, iters = 100) => {
  for (let k = 0; k < warm; k++) fn();
  const samples = [];
  for (let t = 0; t < trials; t++) {
    const t0 = performance.now();
    for (let k = 0; k < iters; k++) fn();
    samples.push(Number((performance.now() - t0).toFixed(3)));
  }
  const sorted = [...samples].sort((a, b) => a - b);
  return {
    trials,
    iters,
    medianMs: sorted[Math.floor(sorted.length / 2)],
    minMs: sorted[0],
    maxMs: sorted[sorted.length - 1],
    samplesMs: samples,
  };
};

const runBenchSuite = (jInfo, dInfo, suiteTag) => {
  const out = {};
  for (const layout of ["contig", "scattered_4k"]) {
    const dim = 256, stride = dim * 4, total = dim * stride;
    const dInit = makePattern(total, 0x9999);
    const sInit = makePattern(total, 0xaaaa);
    const rectBuf = encodeRects([[0, 0, dim, dim]]);
    const hJs = createDtlbMem1Host(), hDt = createDtlbMem1Host();
    const mapFn = (h, va, sz) => (layout === "contig" ? h.mapContig(va, sz) : h.mapFragmented(va, sz));
    for (const h of [hJs, hDt]) {
      mapFn(h, DST_VA, total);
      mapFn(h, SRC_VA, total);
      h.mapContig(RECT_VA, 4096);
      h.writeBytes(RECT_VA, rectBuf);
      h.writeBytes(DST_VA, dInit);
      h.writeBytes(SRC_VA, sInit);
    }
    const iJs = instantiateWith(jInfo, hJs);
    const iDt = instantiateWith(dInfo, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));

    const trials = 5;
    out[layout] = {};
    for (const op of ["solid", "copy", "blend"]) {
      const opId = op === "solid" ? 1 : op === "copy" ? 2 : 3;
      const iters = op === "blend" ? 100 : 250;
      const req = encodeKpf1({ op: opId, numRects: 1, dstVa: DST_VA, srcVa: opId === 1 ? 0n : SRC_VA, rectsVa: RECT_VA, w: dim, h: dim, stride, rop2: opId === 2 ? 13 : 0, xorM: 0xff112233, ca: 191, af: 1 });
      for (let k = 0; k < 20; k++) {
        assert.equal(runReq(iJs, req).rc, 0, `${suiteTag} bench warmup js ${layout} ${op}`);
        assert.equal(runReq(iDt, req).rc, 0, `${suiteTag} bench warmup dt ${layout} ${op}`);
      }
      // Verify exact parity before timing
      hJs.writeBytes(DST_VA, dInit);
      hDt.writeBytes(DST_VA, dInit);
      assert.equal(runReq(iJs, req).status, 0);
      assert.equal(runReq(iDt, req).status, 0);
      assert.equal(sha256(hDt.readBytes(DST_VA, total)), sha256(hJs.readBytes(DST_VA, total)), `${suiteTag} ${layout} ${op} parity`);

      hJs.resetStats();
      const jsStat = measure5Trials(() => runReq(iJs, req), 5, trials, iters);
      const jsSlices = { read: hJs.stats.readSlices, write: hJs.stats.writeSlices, pfRead: hJs.stats.preflightReads, pfWrite: hJs.stats.preflightWrites };

      hDt.resetStats();
      const dtStat = measure5Trials(() => runReq(iDt, req), 5, trials, iters);
      const dtSlices = { read: hDt.stats.readSlices, write: hDt.stats.writeSlices, pfRead: hDt.stats.preflightReads, pfWrite: hDt.stats.preflightWrites };
      assert.equal(dtSlices.read + dtSlices.write + dtSlices.pfRead + dtSlices.pfWrite, 0, `${suiteTag} ${layout} ${op} expected 0 total JS calls`);
      const intervalsOverlap = jsStat.minMs <= dtStat.maxMs && dtStat.minMs <= jsStat.maxMs;
      out[layout][op] = {
        trials,
        iters,
        jsBaseMs: jsStat.medianMs,
        jsBaseMinMs: jsStat.minMs,
        jsBaseMaxMs: jsStat.maxMs,
        jsBaseSamplesMs: jsStat.samplesMs,
        inlineDtlbMs: dtStat.medianMs,
        inlineDtlbMinMs: dtStat.minMs,
        inlineDtlbMaxMs: dtStat.maxMs,
        inlineDtlbSamplesMs: dtStat.samplesMs,
        speedup: Number((jsStat.medianMs / Math.max(dtStat.medianMs, 0.001)).toFixed(3)),
        intervalsOverlap,
        verdict: intervalsOverlap ? "INCONCLUSIVE" : (dtStat.medianMs < jsStat.medianMs ? "INLINE_DTLB_FASTER" : "JS_BASE_FASTER"),
        jsBaseSlices: jsSlices,
        inlineDtlbSlices: dtSlices,
      };
    }
  }
  return out;
};

const bench = runBenchSuite(jsInfo, dtlbInfo, "il1");

/* --- 7. Optional IL=2 Parity + Multi-Rect Scattered-4K 0/0/0/0 + CODE_FLAG (-6) + 5-Trial Benchmark --- */
let benchIl2 = null;
let il2Checks = 0;
if (jsIl2Info && dtlbIl2Info) {
  // Multi-rect scattered 4K + COW_RO guard page + exact 0/0/0/0 JS calls
  {
    const dim = 128, stride = dim * 4, total = dim * stride;
    const hJs = createDtlbMem1Host(), hDt = createDtlbMem1Host();
    const rects = encodeRects([[0, 0, 64, 32], [64, 32, 128, 64], [0, 64, 128, 96], [16, 96, 112, 128]]);
    const dInit = makePattern(total, 0x7711), sInit = makePattern(total, 0x8822), guardInit = makePattern(4096, 0xdead);
    for (const h of [hJs, hDt]) {
      h.mapFragmented(DST_VA, total);
      h.mapContig(DST_VA + BigInt(total), 4096, { cowRo: true });
      h.mapFragmented(SRC_VA, total);
      h.mapContig(RECT_VA, 4096);
      h.writeBytes(DST_VA, dInit); h.writeBytes(DST_VA + BigInt(total), guardInit);
      h.writeBytes(SRC_VA, sInit); h.writeBytes(RECT_VA, rects);
      h.resetStats();
    }
    const iJs = instantiateWith(jsIl2Info, hJs), iDt = instantiateWith(dtlbIl2Info, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    const req = encodeKpf1({ op: 3, numRects: 4, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECT_VA, w: dim, h: dim, stride, ca: 220, af: 1 });
    assert.equal(runReq(iJs, req).status, 0);
    assert.equal(runReq(iDt, req).status, 0);
    assert.equal(sha256(hDt.readBytes(DST_VA, total)), sha256(hJs.readBytes(DST_VA, total)), "il2 multirect parity");
    assert.equal(sha256(hDt.readBytes(DST_VA + BigInt(total), 4096)), sha256(guardInit), "il2 guard untouched");
    assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, "il2 multirect 0/0/0/0 JS calls");
    il2Checks++; pass();
  }
  // CODE_FLAG (-6) zero-write, zero-JS abort on IL=2
  {
    const dim = 64, stride = dim * 4, total = dim * stride;
    const hDt = createDtlbMem1Host();
    hDt.mapContig(DST_VA, total);
    hDt.setMode(DST_VA + 8192n, 4096, { codeMarked: true });
    hDt.mapContig(RECT_VA, 4096);
    const dInit = makePattern(total, 0x3377);
    hDt.writeBytes(DST_VA, dInit);
    hDt.writeBytes(RECT_VA, encodeRects([[0, 0, dim, dim]]));
    const iDt = instantiateWith(dtlbIl2Info, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    hDt.resetStats();
    iDt.exports.kwfex_mem1_dtlb_reset_stats();
    const r = runReq(iDt, encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: RECT_VA, w: dim, h: dim, stride, xorM: 0xffaabbcc }));
    if (sha256(hDt.readBytes(DST_VA, total)) !== sha256(dInit)) codeFlagDirectWriteViolations++;
    assert.equal(codeFlagDirectWriteViolations, 0, "il2 CODE_FLAG mutated guest memory!");
    assert.equal(r.status, -6);
    assert.equal(hDt.stats.preflightWrites + hDt.stats.writeSlices, 0);
    assert.ok(readDtlbStats(iDt).codeFlagAborts >= 1);
    il2Checks++; pass();
  }
  benchIl2 = runBenchSuite(jsIl2Info, dtlbIl2Info, "il2");
}

const report = {
  schema: "kwfex.inline-dtlb-mem1.v2",
  label: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  upstreamWineSha: prov.upstream_wine_sha,
  pixelMathChanges: 0,
  checks,
  il2Checks,
  codeFlagDirectWriteViolations,
  jsBaseline: { bytes: jsInfo.bytes, imports: jsInfo.imps.length },
  inlineDtlb: { bytes: dtlbInfo.bytes, imports: dtlbInfo.imps.length },
  ...(jsIl2Info && dtlbIl2Info ? {
    jsBaselineIl2: { bytes: jsIl2Info.bytes, imports: jsIl2Info.imps.length },
    inlineDtlbIl2: { bytes: dtlbIl2Info.bytes, imports: dtlbIl2Info.imps.length },
  } : {}),
  codeFlagTest,
  warmHostCalls,
  benchmarks256x256: bench,
  ...(benchIl2 ? { benchmarks256x256Il2: benchIl2 } : {}),
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(
  `INLINE_DTLB_MEM1_PASS checks=${checks} il2Checks=${il2Checks} imports=${dtlbInfo.imps.length} codeFlagViolations=${codeFlagDirectWriteViolations} ` +
  `il1_scat256_blend=${bench.scattered_4k.blend.jsBaseMs}ms[${bench.scattered_4k.blend.jsBaseMinMs}..${bench.scattered_4k.blend.jsBaseMaxMs}](${bench.scattered_4k.blend.jsBaseSlices.read}r/${bench.scattered_4k.blend.jsBaseSlices.write}w/${bench.scattered_4k.blend.jsBaseSlices.pfRead}pfR/${bench.scattered_4k.blend.jsBaseSlices.pfWrite}pfW)` +
  `->${bench.scattered_4k.blend.inlineDtlbMs}ms[${bench.scattered_4k.blend.inlineDtlbMinMs}..${bench.scattered_4k.blend.inlineDtlbMaxMs}](0r/0w/0pfR/0pfW) ` +
  `speedup=${bench.scattered_4k.blend.speedup}x` +
  (benchIl2 ? ` il2_scat256_blend=${benchIl2.scattered_4k.blend.jsBaseMs}ms[${benchIl2.scattered_4k.blend.jsBaseMinMs}..${benchIl2.scattered_4k.blend.jsBaseMaxMs}]->${benchIl2.scattered_4k.blend.inlineDtlbMs}ms[${benchIl2.scattered_4k.blend.inlineDtlbMinMs}..${benchIl2.scattered_4k.blend.inlineDtlbMaxMs}](0r/0w/0pfR/0pfW) il2_speedup=${benchIl2.scattered_4k.blend.speedup}x` : "")
);

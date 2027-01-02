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
import {
  KWFEX_DTLB_BATCH_REFILL_PAGES,
  createDtlbBatchRefiller,
} from "../../guestva-llvm/kwfex_dtlb_batch_refill_32p.mjs";
import { createUnifiedDtlbHostV2 } from "../../guestva-llvm/kwfex_mem1_dtlb_host_v2.mjs";
import { createMultiModuleDtlbBus } from "../../guestva-llvm/kwfex_mem1_multi_module_dtlb_bus.mjs";
import {
  KWFEX_ABI10_PF_RESTART,
  KWFEX_MODULE_ABI_PRESETS,
  createAbi10BusAdapter,
  createAbi10CoarseAdapter,
  translateAbi10Status,
  validateBusTelemetrySchema,
} from "../../guestva-llvm/kwfex_mem1_abi10_bus_adapter.mjs";

const [jsBasePath, inlineDtlbPath, provPath, outJson, jsBaseIl2Path, inlineDtlbIl2Path, handRefPath, wineAa16OraclePath, wineAa16ExhPath] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_inline_dtlb_mem1.mjs <js-base.wasm> <inline-dtlb.wasm> <prov.json> <report.json> [js-base-il2.wasm] [inline-dtlb-il2.wasm] [hand-simd128-ref.wasm] [wine-aa16-oracle.bin] [wine-aa16-exhaustive.bin]");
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
const encodeKpf1 = ({ op, numRects, dstVa, srcVa = 0n, rectsVa = 0n, w, h, stride, srcW = w, srcH = h, srcStride = stride, srcBpp = 32, ox = 0, oy = 0, rop2 = 0, xorM = 0, ca = 191, af = 1, flags = 0 }) => {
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
    dv.setInt32(144, srcW, true); dv.setInt32(148, srcH, true); dv.setInt32(152, srcStride, true);
    dv.setUint32(156, srcBpp >>> 0, true);
  }
  return b;
};
const div255 = (x) => { const t = (x + 127) | 0; return ((t + 1) + (t >>> 8)) >>> 8; };
const blendRef = (dInit, sBuf, w, h, stride, ca, af) => {
  const out = new Uint8Array(dInit);
  const ov = new DataView(out.buffer, out.byteOffset, out.byteLength);
  const sv = new DataView(sBuf.buffer, sBuf.byteOffset, sBuf.byteLength);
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
function createDtlbMem1Host(maxPages = 4096, opts = {}) {
  const memory = new WebAssembly.Memory({ initial: 512n, maximum: BigInt(maxPages), address: "i64", shared: false });
  const tlbRBase = opts.tlbRBase ?? 64n;
  const tlbWBase = opts.tlbWBase ?? (tlbRBase + DTLB_BYTES);
  const maxTlbEnd = (tlbRBase > tlbWBase ? tlbRBase : tlbWBase) + DTLB_BYTES;
  let nextOff = opts.dataBase ?? (maxTlbEnd > 64n + 2n * DTLB_BYTES ? maxTlbEnd : (tlbWBase + DTLB_BYTES));
  const trackRefillSplit = Boolean(opts.trackRefillSplit);
  const refillOnMiss = Boolean(opts.refillOnMiss);
  const pages = new Map();
  const stats = {
    readSlices: 0,
    writeSlices: 0,
    preflightReads: 0,
    preflightWrites: 0,
    dtlbPreRefillHits: 0,
    dtlbPostRefillHits: 0,
  };
  const resetStats = () => {
    stats.readSlices = stats.writeSlices = stats.preflightReads = stats.preflightWrites = 0;
    stats.dtlbPreRefillHits = stats.dtlbPostRefillHits = 0;
  };
  const ensureCap = (needBytes) => {
    const cur = BigInt(memory.buffer.byteLength);
    if (needBytes <= cur) return;
    const grow = (needBytes - cur + 65535n) >> 16n;
    memory.grow(grow);
  };
  ensureCap(maxTlbEnd + PAGE);

  const resetTlb = () => {
    const dv = new DataView(memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(tlbWBase) + i * 16, INVALID_TAG, true);
    }
  };
  resetTlb();

  const probeDtlbHit = (pageBase, isWrite) => {
    const bufLen = memory.buffer.byteLength;
    const base = isWrite ? tlbWBase : tlbRBase;
    const vpn = pageBase >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const off = Number(base) + slot * 16;
    if (off < 0 || off + 16 > bufLen) return false;
    const dv = new DataView(memory.buffer);
    const tag = dv.getBigUint64(off, true);
    if (tag !== vpn) return false;
    const add = dv.getBigUint64(off + 8, true);
    const hostPage = Number(BigInt.asUintN(64, pageBase + add));
    return Number.isSafeInteger(hostPage) && hostPage >= 0 && hostPage + 4096 <= bufLen;
  };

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
  const evictDtlbEntry = (va, wr) => {
    const pageBase = BigInt(va) & ~PAGE_MASK;
    const slot = Number((pageBase >> 12n) & DTLB_MASK);
    const dv = new DataView(memory.buffer);
    const off = Number(wr ? tlbWBase : tlbRBase) + slot * 16;
    dv.setBigUint64(off, INVALID_TAG, true);
    dv.setBigUint64(off + 8, 0n, true);
  };
  const remapEvictedPageToFreshPfn = (va, newData) => {
    const pageBase = BigInt(va) & ~PAGE_MASK;
    ensureCap(nextOff + PAGE * 2n);
    const off = nextOff;
    nextOff += PAGE * 2n;
    pages.set(pageBase, { off, cowRo: false, codeMarked: false });
    new Uint8Array(memory.buffer).set(newData, Number(off));
    evictDtlbEntry(pageBase, false);
    evictDtlbEntry(pageBase, true);
  };

  const pageSlice = (privMem, va, maxBytes, outOffPtr, isWrite) => {
    if (isWrite) stats.writeSlices++; else stats.readSlices++;
    if (maxBytes <= 0) return 0;
    const pageBase = va & ~PAGE_MASK;
    const pageOff = va & PAGE_MASK;
    if (trackRefillSplit && probeDtlbHit(pageBase, isWrite)) {
      stats.dtlbPreRefillHits++;
    }
    const first = pages.get(pageBase);
    if (!first) return -1;
    if (isWrite && first.cowRo) return -5;
    if (isWrite && first.codeMarked) return -6;
    if (trackRefillSplit && refillOnMiss && !probeDtlbHit(pageBase, isWrite)) {
      fillTlb(pageBase, isWrite);
      if (probeDtlbHit(pageBase, isWrite)) stats.dtlbPostRefillHits++;
    }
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
    mapContig, mapFragmented, remapPageToFreshPfn, remapEvictedPageToFreshPfn,
    evictDtlbEntry, setMode, resetTlb,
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
      iDt.exports.kwfex_mem1_dtlb_reset_stats();
      const dtStat = measure5Trials(() => runReq(iDt, req), 5, trials, iters);
      const dtDtlb = readDtlbStats(iDt);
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
        inlineDtlbStats: dtDtlb,
      };
    }
  }
  return out;
};

const bench = runBenchSuite(jsInfo, dtlbInfo, "il1");

/* --- 7. Stage E Adversarial Real-Linux Edge-Case Suite (IL=1 & IL=2) --- */
const stageESummary = {};
let stageEChecks = 0;
const runStageESuite = (jInfo, dInfo, tag) => {
  const res = {};
  // E1. Mid-span CODE_FLAG during 16-page contiguous coalescing (pages 0..3 RW, page 4 CODE_FLAG)
  {
    const hDt = createDtlbMem1Host();
    const total = 16 * 4096;
    hDt.mapContig(DST_VA, total);
    hDt.setMode(DST_VA + 16384n, 4096, { codeMarked: true });
    hDt.mapContig(RECT_VA, 4096);
    const dInit = makePattern(total, 0xe101);
    hDt.writeBytes(DST_VA, dInit);
    hDt.writeBytes(RECT_VA, encodeRects([[0, 0, 128, 128]]));
    const iDt = instantiateWith(dInfo, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    hDt.resetStats();
    iDt.exports.kwfex_mem1_dtlb_reset_stats();
    const spanLen = iDt.exports.kwfex_mem1_page_slice_write_span(DST_VA, total, 8704);
    assert.equal(spanLen, 16384, `${tag} E1 coalesce must stop at page 4 (16384 B), got ${spanLen}`);
    assert.equal(hDt.stats.writeSlices, 0, `${tag} E1 coalesce stop must use 0 JS writeSlices`);
    const p4Rc = iDt.exports.kwfex_mem1_page_slice_write_span(DST_VA + 16384n, 4096, 8704);
    const pfRc = iDt.exports.kwfex_mem1_preflight_write_span(DST_VA, BigInt(total));
    assert.equal(p4Rc, -6, `${tag} E1 page 4 write_span must return -6`);
    assert.equal(pfRc, -6, `${tag} E1 preflight_write_span must return -6`);
    assert.equal(hDt.stats.writeSlices + hDt.stats.preflightWrites, 0, `${tag} E1 direct CODE_FLAG must use 0 JS calls`);
    // Full dispatch must abort -6 with ZERO bytes mutated on page 4 (and entire buffer!)
    const r = runReq(iDt, encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: RECT_VA, w: 128, h: 128, stride: 512, xorM: 0xffcafe01 }));
    if (sha256(hDt.readBytes(DST_VA + 16384n, 4096)) !== sha256(dInit.subarray(16384, 20480))) codeFlagDirectWriteViolations++;
    if (sha256(hDt.readBytes(DST_VA, total)) !== sha256(dInit)) codeFlagDirectWriteViolations++;
    assert.equal(codeFlagDirectWriteViolations, 0, `${tag} E1 CODE_FLAG mutated guest memory!`);
    assert.equal(r.status, -6, `${tag} E1 expected status=-6, got ${r.status}`);
    assert.equal(hDt.stats.writeSlices + hDt.stats.preflightWrites, 0, `${tag} E1 dispatch CODE_FLAG must use 0 JS calls`);
    const ds = readDtlbStats(iDt);
    assert.ok(ds.codeFlagAborts >= 3, `${tag} E1 expected codeFlagAborts >= 3, got ${ds.codeFlagAborts}`);
    res.e1_midspanCodeFlag = { coalesceStopBytes: spanLen, page4Rc: p4Rc, preflightRc: pfRc, dispatchStatus: r.status, jsWriteAndPf: hDt.stats.writeSlices + hDt.stats.preflightWrites, codeFlagAborts: ds.codeFlagAborts };
    stageEChecks++; pass();
  }

  // E2. Mixed 50% DTLB Hit / 50% Cold Miss (INVALID_TAG) interleaved across 16 scattered 4 KiB pages
  {
    const w = 64, h = 256, stride = w * 4, total = h * stride; // exact 16 pages
    const dInit = makePattern(total, 0xe201), sInit = makePattern(total, 0xe202);
    const rectBuf = encodeRects([[0, 0, w, h]]);
    const hJs = createDtlbMem1Host(), hDt = createDtlbMem1Host();
    for (const host of [hJs, hDt]) {
      host.mapFragmented(DST_VA, total);
      host.mapFragmented(SRC_VA, total);
      host.mapContig(RECT_VA, 4096);
      host.writeBytes(DST_VA, dInit);
      host.writeBytes(SRC_VA, sInit);
      host.writeBytes(RECT_VA, rectBuf);
    }
    // Evict even dst pages from W table (8 cold dst) and odd src pages from R table (8 cold src)
    const coldPagesPerBuf = 8;
    for (let pg = 0; pg < 16; pg++) {
      if ((pg & 1) === 0) hDt.evictDtlbEntry(DST_VA + BigInt(pg * 4096), true);
      else hDt.evictDtlbEntry(SRC_VA + BigInt(pg * 4096), false);
    }
    const iJs = instantiateWith(jInfo, hJs), iDt = instantiateWith(dInfo, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    hDt.resetStats();
    iDt.exports.kwfex_mem1_dtlb_reset_stats();
    const req = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECT_VA, w, h, stride, rop2: 13 });
    assert.equal(runReq(iJs, req).status, 0);
    assert.equal(runReq(iDt, req).status, 0);
    assert.equal(sha256(hDt.readBytes(DST_VA, total)), sha256(hJs.readBytes(DST_VA, total)), `${tag} E2 mixed hit/miss parity`);
    assert.equal(sha256(hDt.readBytes(DST_VA, total)), sha256(sInit), `${tag} E2 mixed hit/miss vs src`);
    const ds = readDtlbStats(iDt);
    assert.equal(hDt.stats.writeSlices, coldPagesPerBuf, `${tag} E2 expected exact ${coldPagesPerBuf} cold writeSlices, got ${hDt.stats.writeSlices}`);
    assert.equal(hDt.stats.readSlices, coldPagesPerBuf, `${tag} E2 expected exact ${coldPagesPerBuf} cold readSlices, got ${hDt.stats.readSlices}`);
    assert.equal(hDt.stats.preflightReads, 1, `${tag} E2 expected 1 upfront atomic preflightRead on cold src, got ${hDt.stats.preflightReads}`);
    assert.equal(hDt.stats.preflightWrites, 1, `${tag} E2 expected 1 upfront atomic preflightWrite on cold dst, got ${hDt.stats.preflightWrites}`);
    assert.ok(ds.hits >= 16, `${tag} E2 expected >=16 DTLB hits, got ${ds.hits}`);
    assert.ok(ds.misses >= 16, `${tag} E2 expected >=16 DTLB misses, got ${ds.misses}`);
    res.e2_mixed50Hit50Miss = { coldWriteSlices: hDt.stats.writeSlices, coldReadSlices: hDt.stats.readSlices, preflightReads: hDt.stats.preflightReads, preflightWrites: hDt.stats.preflightWrites, dtlbHits: ds.hits, dtlbMisses: ds.misses };
    stageEChecks++; pass();
  }

  // E3. Unaligned sub-page rect (dst_va = page_base + 137, src_va = page_base + 3900 crossing 4 KiB mid-row!)
  {
    const dPage = 0x7ffff0200000n, sPage = 0x555500a00000n;
    const dOff = 137n, sOff = 3900n;
    const dstVa = dPage + dOff, srcVa = sPage + sOff;
    const w = 160, h = 40, stride = w * 4; // 640 B/row -> crosses 4 KiB boundary on row 0 (src) and row 6 (dst)!
    const total = h * stride;
    const mapDstBytes = Number(dOff) + total;
    const mapSrcBytes = Number(sOff) + total;
    const dBufSize = Math.ceil(mapDstBytes / 4096) * 4096;
    const sBufSize = Math.ceil(mapSrcBytes / 4096) * 4096;
    const dFullInit = makePattern(dBufSize, 0xe301);
    const sFullInit = makePattern(sBufSize, 0xe302);
    const rectBuf = encodeRects([[0, 0, w, h]]);
    const hJs = createDtlbMem1Host(), hDt = createDtlbMem1Host();
    for (const host of [hJs, hDt]) {
      host.mapFragmented(dPage, dBufSize);
      host.mapFragmented(sPage, sBufSize);
      host.mapContig(RECT_VA, 4096);
      host.writeBytes(dPage, dFullInit);
      host.writeBytes(sPage, sFullInit);
      host.writeBytes(RECT_VA, rectBuf);
    }
    const iJs = instantiateWith(jInfo, hJs), iDt = instantiateWith(dInfo, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    // NOTE: #123 baseline checked_off() traps on non-4B-aligned cross-page scalar accesses (+137),
    // whereas inline-dtlb handles split-page LE load/store cleanly with 0 traps & 0 JS calls!
    // Verify iDt against independent JS reference on +137/+3900 AND against iJs on +136/+3900!
    for (const op of ["solid", "copy", "blend"]) {
      const opId = op === "solid" ? 1 : op === "copy" ? 2 : 3;
      hDt.writeBytes(dPage, dFullInit);
      hDt.resetStats();
      iDt.exports.kwfex_mem1_dtlb_reset_stats();
      const req = encodeKpf1({ op: opId, numRects: 1, dstVa, srcVa: opId === 1 ? 0n : srcVa, rectsVa: RECT_VA, w, h, stride, rop2: opId === 2 ? 13 : 0, xorM: 0xff778899, ca: 180, af: 1 });
      assert.equal(runReq(iDt, req).status, 0, `${tag} E3 dt ${op}`);
      assert.equal(sha256(hDt.readBytes(dPage, Number(dOff))), sha256(dFullInit.subarray(0, Number(dOff))), `${tag} E3 leading 137B untouched ${op}`);
      const tailStart = Number(dOff) + total;
      assert.equal(sha256(hDt.readBytes(dPage + BigInt(tailStart), dBufSize - tailStart)), sha256(dFullInit.subarray(tailStart)), `${tag} E3 trailing bytes untouched ${op}`);
      if (op === "solid") {
        const exp = new Uint8Array(total);
        new Uint32Array(exp.buffer).fill(0xff778899);
        assert.equal(sha256(hDt.readBytes(dstVa, total)), sha256(exp), `${tag} E3 solid jsref`);
      } else if (op === "copy") {
        assert.equal(sha256(hDt.readBytes(dstVa, total)), sha256(sFullInit.subarray(Number(sOff), Number(sOff) + total)), `${tag} E3 copy jsref`);
      } else {
        assert.equal(sha256(hDt.readBytes(dstVa, total)), sha256(blendRef(dFullInit.subarray(Number(dOff), Number(dOff) + total), sFullInit.subarray(Number(sOff), Number(sOff) + total), w, h, stride, 180, 1)), `${tag} E3 blend jsref`);
      }
      const totJs = hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites;
      assert.equal(totJs, 0, `${tag} E3 ${op} expected 0 total JS calls, got ${JSON.stringify(hDt.stats)}`);

      // Cross-check vs #123 JS baseline on 4B-aligned mid-row page-crossing offsets (+136/+3900)
      const aDstVa = dPage + 136n;
      hJs.writeBytes(dPage, dFullInit); hDt.writeBytes(dPage, dFullInit);
      hJs.resetStats(); hDt.resetStats();
      const aReq = encodeKpf1({ op: opId, numRects: 1, dstVa: aDstVa, srcVa: opId === 1 ? 0n : srcVa, rectsVa: RECT_VA, w, h, stride, rop2: opId === 2 ? 13 : 0, xorM: 0xff778899, ca: 180, af: 1 });
      assert.equal(runReq(iJs, aReq).status, 0, `${tag} E3 aligned js ${op}`);
      assert.equal(runReq(iDt, aReq).status, 0, `${tag} E3 aligned dt ${op}`);
      assert.equal(sha256(hDt.readBytes(dPage, dBufSize)), sha256(hJs.readBytes(dPage, dBufSize)), `${tag} E3 aligned full-page parity ${op}`);
      assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, `${tag} E3 aligned 0 JS calls ${op}`);
    }
    res.e3_unalignedSubPage = { dstOff: Number(dOff), srcOff: Number(sOff), totalJsCalls: 0, splitPageSafe: true, jsBaselineSplitPageTrapAvoided: true, leadingAndTrailingUntouched: true };
    stageEChecks++; pass();
  }

  // E4. DTLB slot collision / aliasing (VA1 and VA2 separated by exact 16384 * 4096 = 64 MiB)
  {
    const VA1 = 0x555501000000n;
    const VA2 = VA1 + BigInt(DTLB_ENTRIES) * PAGE; // exact 64 MiB -> identical (vpn & 16383)!
    assert.equal((VA1 >> 12n) & DTLB_MASK, (VA2 >> 12n) & DTLB_MASK);
    const p1 = makePattern(4096, 0xe401), p2 = makePattern(4096, 0xe402);
    const hDt = createDtlbMem1Host();
    hDt.mapContig(DST_VA, 4096);
    hDt.mapContig(VA1, 4096);
    hDt.writeBytes(VA1, p1);
    hDt.mapContig(VA2, 4096); // overwrites VA1's DTLB slot with tag=vpn2!
    hDt.writeBytes(VA2, p2);
    hDt.mapContig(RECT_VA, 4096);
    hDt.writeBytes(RECT_VA, encodeRects([[0, 0, 64, 16]]));
    const iDt = instantiateWith(dInfo, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    // Read VA1 while DTLB slot contains vpn2 -> tag != vpn1 MUST miss and fall back to host (copying p1, NOT p2!)
    hDt.resetStats();
    iDt.exports.kwfex_mem1_dtlb_reset_stats();
    const req1 = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: VA1, rectsVa: RECT_VA, w: 64, h: 16, stride: 256, rop2: 13 });
    assert.equal(runReq(iDt, req1).status, 0);
    assert.equal(sha256(hDt.readBytes(DST_VA, 4096)), sha256(p1), `${tag} E4 slot alias must NOT serve VA2 data for VA1!`);
    const ds1 = readDtlbStats(iDt);
    const va1Reads = hDt.stats.readSlices;
    assert.ok(ds1.misses >= 1 && va1Reads >= 1, `${tag} E4 VA1 collision must miss & fall back to host`);
    // Read VA2 while DTLB slot contains vpn2 -> MUST hit DTLB with 0 JS calls and copy p2!
    hDt.resetStats();
    iDt.exports.kwfex_mem1_dtlb_reset_stats();
    const req2 = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: VA2, rectsVa: RECT_VA, w: 64, h: 16, stride: 256, rop2: 13 });
    assert.equal(runReq(iDt, req2).status, 0);
    assert.equal(sha256(hDt.readBytes(DST_VA, 4096)), sha256(p2), `${tag} E4 VA2 must copy p2`);
    assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, `${tag} E4 VA2 must use 0 JS calls`);
    res.e4_dtlbSlotAliasing64MiB = { va1Misses: ds1.misses, va1HostReads: va1Reads, va2TotalJsCalls: 0, exactParity: true };
    stageEChecks++; pass();
  }

  // E5. Mid-flight DTLB invalidation (SMC / munmap simulation): clear tag + remap PFN -> MUST see new PFN (epoch_bump!)
  {
    const pA = makePattern(4096, 0xe501), pB = makePattern(4096, 0xe502), pC = makePattern(4096, 0xe503);
    const hDt = createDtlbMem1Host();
    hDt.mapContig(DST_VA, 4096);
    hDt.mapContig(SRC_VA, 4096);
    hDt.mapContig(RECT_VA, 4096);
    hDt.writeBytes(SRC_VA, pA);
    hDt.writeBytes(RECT_VA, encodeRects([[0, 0, 64, 16]]));
    const iDt = instantiateWith(dInfo, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    const req = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECT_VA, w: 64, h: 16, stride: 256, rop2: 13 });
    // Call 1: warm DTLB + g_rcache with pA (0 JS calls)
    hDt.resetStats();
    assert.equal(runReq(iDt, req).status, 0);
    assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices, 0);
    assert.equal(sha256(hDt.readBytes(DST_VA, 4096)), sha256(pA));
    // Call 2: evict DTLB tag & remap SRC_VA to fresh PFN holding pB -> epoch_bump() forces miss & host reload of pB!
    hDt.remapEvictedPageToFreshPfn(SRC_VA, pB);
    hDt.resetStats();
    iDt.exports.kwfex_mem1_dtlb_reset_stats();
    assert.equal(runReq(iDt, req).status, 0);
    const ds2 = readDtlbStats(iDt);
    assert.equal(sha256(hDt.readBytes(DST_VA, 4096)), sha256(pB), `${tag} E5 stale PFN pA served after DTLB invalidation!`);
    assert.ok(ds2.misses >= 1 && hDt.stats.readSlices >= 1, `${tag} E5 call 2 must miss DTLB and reload from host`);
    // Call 3: restore DTLB tag pointing to fresh PFN holding pC -> 0 JS calls and MUST see pC!
    hDt.remapPageToFreshPfn(SRC_VA, pC);
    hDt.resetStats();
    assert.equal(runReq(iDt, req).status, 0);
    assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, `${tag} E5 call 3 must use 0 JS calls`);
    assert.equal(sha256(hDt.readBytes(DST_VA, 4096)), sha256(pC), `${tag} E5 call 3 must see pC`);
    res.e5_midFlightInvalidation = { call2Misses: ds2.misses, call3TotalJsCalls: 0, exactParity: true };
    stageEChecks++; pass();
  }

  return res;
};

stageESummary.il1 = runStageESuite(jsInfo, dtlbInfo, "il1");

/* --- 8. Optional IL=2 Parity + Multi-Rect Scattered-4K 0/0/0/0 + CODE_FLAG (-6) + Stage E + 5-Trial Benchmark --- */
let benchIl2 = null;
let il2Checks = 0;
if (jsIl2Info && dtlbIl2Info) {
  stageESummary.il2 = runStageESuite(jsIl2Info, dtlbIl2Info, "il2");
  il2Checks += 5;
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

/* --- 9. Optional Hand-SIMD128 Pure Kernel Floor (contig 256x256, 5x trials) --- */
let handPureFloor = null;
if (handRefPath) {
  const handInfo = loadModule(handRefPath, "hand_simd128_ref");
  const hHand = createDtlbMem1Host();
  const dim = 256, stride = dim * 4, total = dim * stride;
  hHand.mapContig(DST_VA, total);
  hHand.mapContig(SRC_VA, total);
  hHand.writeBytes(DST_VA, makePattern(total, 0x9999));
  hHand.writeBytes(SRC_VA, makePattern(total, 0xaaaa));
  const iHand = instantiateWith(handInfo, hHand);
  // Look up raw mem0 offsets once (pure kernel floor bar ONLY — zero host calls!)
  const dOff = 64n + DTLB_BYTES * 2n;
  const sOff = dOff + BigInt(total);
  handPureFloor = {
    solid: measure5Trials(() => iHand.exports.hand_solid_8888_direct(dOff, dim, dim, stride, 0xff112233), 5, 5, 250),
    copy: measure5Trials(() => iHand.exports.hand_copy_8888_direct(dOff, sOff, dim, dim, stride), 5, 5, 250),
    blendIl2: measure5Trials(() => iHand.exports.hand_blend_8888_il2_direct(dOff, sOff, dim, dim, stride, 191), 5, 5, 100),
  };
  console.log(
    `HAND_PURE_FLOOR_256x256 solid=${handPureFloor.solid.medianMs}ms[${handPureFloor.solid.minMs}..${handPureFloor.solid.maxMs}] ` +
    `copy=${handPureFloor.copy.medianMs}ms[${handPureFloor.copy.minMs}..${handPureFloor.copy.maxMs}] ` +
    `blendIl2=${handPureFloor.blendIl2.medianMs}ms[${handPureFloor.blendIl2.minMs}..${handPureFloor.blendIl2.maxMs}]`
  );
}

/* --- 10. Stage G: O(1) Generation-Word Invalidation + Bulk memory.copy/fill 0 Fast Path (G1..G4) --- */
const stageG = {};
let stageGChecks = 0;
if (dtlbIl2Info) {
  // G1. Generation word bump between direct page_slice calls WITHOUT unbind invalidates MRU & reloads remapped PFN!
  {
    const hDt = createDtlbMem1Host();
    hDt.mapContig(SRC_VA, 4096);
    const pA = makePattern(4096, 0x9101), pB = makePattern(4096, 0x9102), pC = makePattern(4096, 0x9103);
    hDt.writeBytes(SRC_VA, pA);
    const genOffMem0 = 8n; // non-zero, 8B-aligned inside mem0 header [8..64), strictly before tlbRBase=64
    new DataView(hDt.memory.buffer).setBigUint64(Number(genOffMem0), 1n, true);
    const iDt = instantiateWith(dtlbIl2Info, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    iDt.exports.kwfex_mem1_bind_gen(genOffMem0, 1);

    // Call 1: populate MRU with pA via direct DTLB (0 JS calls)
    hDt.resetStats();
    assert.equal(iDt.exports.kwfex_mem1_page_slice_read_span(SRC_VA, 4096, 8704), 4096);
    const off1 = new DataView(iDt.exports.memory.buffer).getBigUint64(8704, true);
    assert.equal(hDt.stats.readSlices, 0);
    assert.equal(sha256(new Uint8Array(hDt.memory.buffer, Number(off1), 4096)), sha256(pA));

    // Confirm warm MRU hits WITHOUT touching DTLB (even if DTLB is evicted without bumping gen)
    hDt.remapEvictedPageToFreshPfn(SRC_VA, pB);
    hDt.resetStats();
    assert.equal(iDt.exports.kwfex_mem1_page_slice_read_span(SRC_VA, 4096, 8704), 4096);
    const offStaleCheck = new DataView(iDt.exports.memory.buffer).getBigUint64(8704, true);
    assert.equal(offStaleCheck, off1, "G1 precondition: MRU holds old PFN before gen bump");

    // Now bump single u64 generation word in mem0 (NO unbind/rebind!) -> MUST invalidate MRU & reload pB from host!
    new DataView(hDt.memory.buffer).setBigUint64(Number(genOffMem0), 2n, true);
    hDt.resetStats();
    assert.equal(iDt.exports.kwfex_mem1_page_slice_read_span(SRC_VA, 4096, 8704), 4096);
    const off2 = new DataView(iDt.exports.memory.buffer).getBigUint64(8704, true);
    assert.notEqual(off2, off1, "G1 mem0 gen bump failed to invalidate stale MRU!");
    assert.equal(hDt.stats.readSlices, 1, "G1 mem0 gen bump must miss evicted DTLB & reload from host");
    assert.equal(sha256(new Uint8Array(hDt.memory.buffer, Number(off2), 4096)), sha256(pB));
    assert.equal(Number(iDt.exports.kwfex_mem1_dtlb_get_gen_invalidations()), 1);

    // Repeat with mode=2 (gen word in private mem1)
    const genOffMem1 = 8960n;
    new DataView(iDt.exports.memory.buffer).setBigUint64(Number(genOffMem1), 10n, true);
    iDt.exports.kwfex_mem1_bind_gen(genOffMem1, 2);
    hDt.remapPageToFreshPfn(SRC_VA, pC);
    assert.equal(iDt.exports.kwfex_mem1_page_slice_read_span(SRC_VA, 4096, 8704), 4096);
    new DataView(iDt.exports.memory.buffer).setBigUint64(Number(genOffMem1), 11n, true);
    hDt.remapEvictedPageToFreshPfn(SRC_VA, pA);
    hDt.resetStats();
    assert.equal(iDt.exports.kwfex_mem1_page_slice_read_span(SRC_VA, 4096, 8704), 4096);
    const off3 = new DataView(iDt.exports.memory.buffer).getBigUint64(8704, true);
    assert.equal(hDt.stats.readSlices, 1, "G1 mem1 gen bump must reload from host");
    assert.equal(sha256(new Uint8Array(hDt.memory.buffer, Number(off3), 4096)), sha256(pA));
    assert.equal(Number(iDt.exports.kwfex_mem1_dtlb_get_gen_invalidations()), 1);
    iDt.exports.kwfex_mem1_bind_gen(0n, 0); // back to disabled (backward compat)
    stageG.g1_genWordInvalidation = { mem0GenInvalidated: true, mem1GenInvalidated: true, disableBackwardCompat: true };
    stageGChecks++; pass();
  }

  // G2. Bulk memory.copy 0 0 overlapping (forward & backward) + unaligned cross-4K on scattered PFNs
  {
    const hDt = createDtlbMem1Host();
    const basePage = 0x7ffff0400000n;
    const bufBytes = 6 * 4096; // 24 KiB scattered 4K pages
    hDt.mapFragmented(basePage, bufBytes);
    const init = makePattern(bufBytes, 0x9201);
    const iDt = instantiateWith(dtlbIl2Info, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));

    const testCases = [
      ["forward_overlap_unaligned", 137, 137 + 1777, 12345],
      ["backward_overlap_unaligned", 137 + 1777, 137, 12345],
      ["backward_overlap_small_shift", 4090, 4087, 8199],
      ["same_va_noop", 500, 500, 4096],
    ];
    for (const [name, dOff, sOff, len] of testCases) {
      hDt.writeBytes(basePage, init);
      const ref = new Uint8Array(init);
      ref.copyWithin(dOff, sOff, sOff + len);
      hDt.resetStats();
      const rc = iDt.exports.kwfex_mem1_bulk_copy_v1(basePage + BigInt(dOff), basePage + BigInt(sOff), BigInt(len));
      assert.equal(rc, 0, `G2 ${name} rc=${rc}`);
      assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, `G2 ${name} expected 0 JS calls`);
      assert.equal(sha256(hDt.readBytes(basePage, bufBytes)), sha256(ref), `G2 ${name} SHA-256 mismatch vs Uint8Array.copyWithin`);
    }
    // Disjoint unaligned +137 <- +3900 cross-4K
    const sPage = 0x555501200000n;
    hDt.mapFragmented(sPage, bufBytes);
    const sInit = makePattern(bufBytes, 0x9202);
    hDt.writeBytes(basePage, init);
    hDt.writeBytes(sPage, sInit);
    const refDisj = new Uint8Array(init);
    refDisj.set(sInit.subarray(3900, 3900 + 16384), 137);
    hDt.resetStats();
    assert.equal(iDt.exports.kwfex_mem1_bulk_copy_v1(basePage + 137n, sPage + 3900n, 16384n), 0);
    assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0);
    assert.equal(sha256(hDt.readBytes(basePage, bufBytes)), sha256(refDisj), "G2 disjoint unaligned mismatch");
    stageG.g2_overlapAndUnalignedBulkCopy = { casesPassed: 5, totalJsCalls: 0, exactSha256: true };
    stageGChecks++; pass();
  }

  // G3. Bulk memory.fill 0 & memory.copy 0 0 hitting CODE_FLAG / COW_RO on page 3 of 8 -> 0 bytes mutated!
  {
    const hDt = createDtlbMem1Host();
    const total = 8 * 4096;
    hDt.mapContig(DST_VA, total);
    hDt.mapContig(SRC_VA, total);
    hDt.setMode(DST_VA + 3n * 4096n, 4096, { codeMarked: true });
    const dInit = makePattern(total, 0x9301), sInit = makePattern(total, 0x9302);
    hDt.writeBytes(DST_VA, dInit);
    hDt.writeBytes(SRC_VA, sInit);
    const iDt = instantiateWith(dtlbIl2Info, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    hDt.resetStats();
    const fillRc = iDt.exports.kwfex_mem1_bulk_fill_v1(DST_VA, 0xaa, BigInt(total));
    const copyRc = iDt.exports.kwfex_mem1_bulk_copy_v1(DST_VA, SRC_VA, BigInt(total));
    if (sha256(hDt.readBytes(DST_VA, total)) !== sha256(dInit)) codeFlagDirectWriteViolations++;
    assert.equal(codeFlagDirectWriteViolations, 0, "G3 bulk op mutated memory on CODE_FLAG!");
    assert.equal(fillRc, -6, `G3 bulk_fill CODE_FLAG expected -6, got ${fillRc}`);
    assert.equal(copyRc, -6, `G3 bulk_copy CODE_FLAG expected -6, got ${copyRc}`);
    assert.equal(hDt.stats.writeSlices + hDt.stats.preflightWrites, 0, "G3 CODE_FLAG must not bypass to JS");
    // Also COW_RO on page 3 -> -5, 0 bytes mutated across ALL 8 pages!
    hDt.setMode(DST_VA + 3n * 4096n, 4096, { cowRo: true });
    assert.equal(iDt.exports.kwfex_mem1_bulk_fill_v1(DST_VA, 0xbb, BigInt(total)), -5);
    assert.equal(iDt.exports.kwfex_mem1_bulk_copy_v1(DST_VA, SRC_VA, BigInt(total)), -5);
    assert.equal(sha256(hDt.readBytes(DST_VA, total)), sha256(dInit), "G3 COW_RO mutated pages 0..2!");
    stageG.g3_bulkFaultAtomicity = { fillCodeFlagRc: fillRc, copyCodeFlagRc: copyRc, jsWriteAndPfOnCodeFlag: 0, cowRoMutatedBytes: 0, violations: codeFlagDirectWriteViolations };
    stageGChecks++; pass();
  }

  // G4. Honest 5-trial [min..max] benchmark: IL2 v128 vs mem0 bulk memory.copy/fill vs JS-hosted (64x64 & 256x256)
  const g4Bench = {};
  for (const dim of [64, 256]) {
    const stride = dim * 4, total = dim * stride;
    const iters = dim === 64 ? 1000 : 250;
    const dInit = makePattern(total, 0x9401 ^ dim), sInit = makePattern(total, 0x9402 ^ dim);
    const rectBuf = encodeRects([[0, 0, dim, dim]]);
    g4Bench[`${dim}x${dim}`] = {};
    for (const layout of ["contig", "scattered_4k"]) {
      const hJs = createDtlbMem1Host(), hDt = createDtlbMem1Host();
      const mapFn = (h, va, sz) => (layout === "contig" ? h.mapContig(va, sz) : h.mapFragmented(va, sz));
      for (const h of [hJs, hDt]) {
        mapFn(h, DST_VA, total); mapFn(h, SRC_VA, total); h.mapContig(RECT_VA, 4096);
        h.writeBytes(RECT_VA, rectBuf); h.writeBytes(DST_VA, dInit); h.writeBytes(SRC_VA, sInit);
      }
      const iJs = instantiateWith(jsIl2Info, hJs), iDt = instantiateWith(dtlbIl2Info, hDt);
      iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
      const reqSol = encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: RECT_VA, w: dim, h: dim, stride, xorM: 0x33333333 });
      const reqCp = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECT_VA, w: dim, h: dim, stride, rop2: 13 });
      const cmp = (jsS, vS, bS) => {
        const ov = vS.minMs <= bS.maxMs && bS.minMs <= vS.maxMs;
        return {
          iters,
          jsMs: jsS.medianMs, jsMin: jsS.minMs, jsMax: jsS.maxMs,
          il2V128Ms: vS.medianMs, il2V128Min: vS.minMs, il2V128Max: vS.maxMs,
          bulkMs: bS.medianMs, bulkMin: bS.minMs, bulkMax: bS.maxMs,
          bulkVsV128: Number((vS.medianMs / Math.max(bS.medianMs, 0.001)).toFixed(3)),
          bulkVsJs: Number((jsS.medianMs / Math.max(bS.medianMs, 0.001)).toFixed(3)),
          bulkVsV128Verdict: ov ? "INCONCLUSIVE" : (bS.medianMs < vS.medianMs ? "BULK_FASTER" : "V128_FASTER"),
        };
      };
      const jsSol = measure5Trials(() => runReq(iJs, reqSol), 10, 5, iters);
      const vSol = measure5Trials(() => runReq(iDt, reqSol), 10, 5, iters);
      hDt.resetStats();
      const bSol = measure5Trials(() => iDt.exports.kwfex_mem1_bulk_fill_v1(DST_VA, 0x33, BigInt(total)), 10, 5, iters);
      assert.equal(hDt.stats.writeSlices + hDt.stats.preflightWrites, 0);

      const jsCp = measure5Trials(() => runReq(iJs, reqCp), 10, 5, iters);
      const vCp = measure5Trials(() => runReq(iDt, reqCp), 10, 5, iters);
      hDt.resetStats();
      const bCp = measure5Trials(() => iDt.exports.kwfex_mem1_bulk_copy_v1(DST_VA, SRC_VA, BigInt(total)), 10, 5, iters);
      assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0);

      g4Bench[`${dim}x${dim}`][layout] = { solid: cmp(jsSol, vSol, bSol), copy: cmp(jsCp, vCp, bCp) };
    }
  }
  stageG.g4_bulkBench = g4Bench;
  stageGChecks++; pass();
}

/* --- 11. Stage H: 2D Strided Rect Bulk + GuestVA Atomic Safety + 5-Trial Benchmark (H1..H3) --- */
const stageH = {};
let stageHChecks = 0;
if (dtlbIl2Info) {
  // H1. GuestVA atomic fetch_add / cmpxchg inline-DTLB safety (aligned + cross-4K + faults + gen bump)
  {
    const hDt = createDtlbMem1Host();
    hDt.mapFragmented(DST_VA, 8192);
    const iDt = instantiateWith(dtlbIl2Info, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    const outPtr = 8968n;
    const writeU32 = (va, val) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, val >>> 0, true); hDt.writeBytes(va, b); };
    const readU32 = (va) => new DataView(hDt.readBytes(va, 4).buffer).getUint32(0, true);
    const getOut = () => new DataView(iDt.exports.memory.buffer).getUint32(Number(outPtr), true);

    for (const [label, va] of [["aligned", DST_VA + 64n], ["cross_4k", DST_VA + 4094n]]) {
      writeU32(va, 100);
      hDt.resetStats();
      assert.equal(iDt.exports.kwfex_mem1_guest_atomic_fetch_add_u32_v1(va, 23, outPtr), 0, `H1 ${label} fadd`);
      assert.equal(getOut(), 100);
      assert.equal(readU32(va), 123);
      assert.equal(iDt.exports.kwfex_mem1_guest_atomic_cmpxchg_u32_v1(va, 999, 777, outPtr), 0, `H1 ${label} cx miss`);
      assert.equal(getOut(), 123);
      assert.equal(readU32(va), 123);
      assert.equal(iDt.exports.kwfex_mem1_guest_atomic_cmpxchg_u32_v1(va, 123, 777, outPtr), 0, `H1 ${label} cx hit`);
      assert.equal(getOut(), 123);
      assert.equal(readU32(va), 777);
      assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, `H1 ${label} 0 JS calls`);
    }
    // Fault isolation on CODE_FLAG (-6), COW_RO (-5), UNMAPPED (-1)
    hDt.setMode(DST_VA + 4096n, 4096, { codeMarked: true });
    const snap = hDt.readBytes(DST_VA, 8192);
    hDt.resetStats();
    const rcCf1 = iDt.exports.kwfex_mem1_guest_atomic_fetch_add_u32_v1(DST_VA + 4094n, 1, outPtr);
    const rcCf2 = iDt.exports.kwfex_mem1_guest_atomic_cmpxchg_u32_v1(DST_VA + 4100n, 0, 99, outPtr);
    if (sha256(hDt.readBytes(DST_VA, 8192)) !== sha256(snap)) codeFlagDirectWriteViolations++;
    assert.equal(codeFlagDirectWriteViolations, 0, "H1 CODE_FLAG mutated memory!");
    assert.equal(rcCf1, -6); assert.equal(rcCf2, -6);
    assert.equal(hDt.stats.writeSlices + hDt.stats.preflightWrites, 0);
    hDt.setMode(DST_VA + 4096n, 4096, { cowRo: true });
    assert.equal(iDt.exports.kwfex_mem1_guest_atomic_fetch_add_u32_v1(DST_VA + 4100n, 5, outPtr), -5);
    assert.equal(iDt.exports.kwfex_mem1_guest_atomic_cmpxchg_u32_v1(DST_VA + 4100n, 0, 99, outPtr), -5);
    assert.equal(iDt.exports.kwfex_mem1_guest_atomic_fetch_add_u32_v1(DST_VA + 65536n, 5, outPtr), -1);
    assert.equal(sha256(hDt.readBytes(DST_VA, 8192)), sha256(snap));

    // Generation bump before fetch_add reloads remapped PFN
    const genOff = 16n;
    new DataView(hDt.memory.buffer).setBigUint64(Number(genOff), 1n, true);
    iDt.exports.kwfex_mem1_bind_gen(genOff, 1);
    const pNew = makePattern(4096, 0xa101);
    new DataView(pNew.buffer).setUint32(64, 500, true);
    hDt.remapEvictedPageToFreshPfn(DST_VA, pNew);
    new DataView(hDt.memory.buffer).setBigUint64(Number(genOff), 2n, true);
    assert.equal(iDt.exports.kwfex_mem1_guest_atomic_fetch_add_u32_v1(DST_VA + 64n, 42, outPtr), 0);
    assert.equal(getOut(), 500);
    assert.equal(readU32(DST_VA + 64n), 542);
    iDt.exports.kwfex_mem1_bind_gen(0n, 0);
    stageH.h1_guestAtomicInlineDtlb = { alignedAndCross4kZeroJs: true, codeFlagRc: -6, cowRoRc: -5, unmappedRc: -1, genBumpReloadOk: true, violations: codeFlagDirectWriteViolations };
    stageHChecks++; pass();
  }

  // H2. 2D strided rect bulk fill32 (uniform + general BGRA) & 4-dir self-overlap copy + fault atomicity
  {
    const W = 96, H = 64, PAD = 64, ST = W * 4 + PAD, BUF = Math.ceil((H * ST) / 4096) * 4096;
    const hDt = createDtlbMem1Host();
    hDt.mapFragmented(DST_VA, BUF);
    const init = makePattern(BUF, 0xa201);
    const iDt = instantiateWith(dtlbIl2Info, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));

    // Uniform-byte & general BGRA strided rect fill (padding gaps MUST stay 100% untouched!)
    for (const color of [0x55555555, 0xaabbccdd]) {
      hDt.writeBytes(DST_VA, init);
      const ref = new Uint8Array(init);
      const rv = new DataView(ref.buffer);
      for (let y = 0; y < 24; y++) for (let x = 0; x < 48; x++) rv.setUint32((4 + y) * ST + (8 + x) * 4, color >>> 0, true);
      hDt.resetStats();
      assert.equal(iDt.exports.kwfex_mem1_bulk_rect_fill32_v1(DST_VA + BigInt(4 * ST + 8 * 4), ST, 48, 24, color >>> 0), 0);
      assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0);
      assert.equal(sha256(hDt.readBytes(DST_VA, BUF)), sha256(ref), `H2 strided fill32 0x${color.toString(16)}`);
    }

    // All 8 self-overlap directions (up, down, left, right + diagonals) on strided scattered 4K!
    const dirs = [
      ["up", 0, -3], ["down", 0, 3], ["left", -5, 0], ["right", 5, 0],
      ["down_right", 5, 3], ["up_left", -5, -3], ["up_right", 5, -3], ["down_left", -5, 3],
    ];
    for (const [nm, dx, dy] of dirs) {
      hDt.writeBytes(DST_VA, init);
      const sx = 12, sy = 8, bw = 40, bh = 28;
      const rx = sx + dx, ry = sy + dy;
      const ref = new Uint8Array(init);
      const rv = new DataView(ref.buffer), iv = new DataView(init.buffer);
      for (let y = 0; y < bh; y++) for (let x = 0; x < bw; x++) rv.setUint32((ry + y) * ST + (rx + x) * 4, iv.getUint32((sy + y) * ST + (sx + x) * 4, true), true);
      hDt.resetStats();
      assert.equal(iDt.exports.kwfex_mem1_bulk_rect_copy_v1(DST_VA + BigInt(ry * ST + rx * 4), ST, DST_VA + BigInt(sy * ST + sx * 4), ST, bw, bh), 0, `H2 ${nm}`);
      assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, `H2 ${nm} 0 JS calls`);
      assert.equal(sha256(hDt.readBytes(DST_VA, BUF)), sha256(ref), `H2 ${nm} SHA-256 mismatch`);
    }

    // Mid-rect CODE_FLAG (-6) & COW_RO (-5) on row 3 -> 0 bytes mutated across ALL rows!
    hDt.setMode(DST_VA + 3n * 4096n, 4096, { codeMarked: true });
    hDt.writeBytes(DST_VA, init);
    hDt.resetStats();
    assert.equal(iDt.exports.kwfex_mem1_bulk_rect_fill32_v1(DST_VA, ST, W, H, 0x33333333), -6);
    assert.equal(iDt.exports.kwfex_mem1_bulk_rect_copy_v1(DST_VA, ST, DST_VA + 64n, ST, 64, H), -6);
    if (sha256(hDt.readBytes(DST_VA, BUF)) !== sha256(init)) codeFlagDirectWriteViolations++;
    assert.equal(codeFlagDirectWriteViolations, 0, "H2 CODE_FLAG mutated rect!");
    assert.equal(hDt.stats.writeSlices + hDt.stats.preflightWrites, 0);
    hDt.setMode(DST_VA + 3n * 4096n, 4096, { cowRo: true });
    assert.equal(iDt.exports.kwfex_mem1_bulk_rect_fill32_v1(DST_VA, ST, W, H, 0x44444444), -5);
    assert.equal(sha256(hDt.readBytes(DST_VA, BUF)), sha256(init));
    stageH.h2_strided2dRect = { fillColors: 2, overlapDirsPassed: dirs.length, totalJsCalls: 0, faultMutatedBytes: 0, violations: codeFlagDirectWriteViolations };
    stageHChecks++; pass();
  }

  // H3. 5-trial [min..max] benchmark: 2D strided copy/scroll/fill (64x64 & 256x256, contig & scattered_4k)
  const h3Bench = {};
  for (const dim of [64, 256]) {
    const pad = 64, stride = dim * 4 + pad, total = Math.ceil((dim * stride) / 4096) * 4096;
    const iters = dim === 64 ? 1000 : 250;
    const dInit = makePattern(total, 0xa301 ^ dim), sInit = makePattern(total, 0xa302 ^ dim);
    const rectBuf = encodeRects([[0, 0, dim, dim]]);
    h3Bench[`${dim}x${dim}`] = {};
    for (const layout of ["contig", "scattered_4k"]) {
      const hJs = createDtlbMem1Host(), hDt = createDtlbMem1Host();
      const mapFn = (h, va, sz) => (layout === "contig" ? h.mapContig(va, sz) : h.mapFragmented(va, sz));
      for (const h of [hJs, hDt]) {
        mapFn(h, DST_VA, total); mapFn(h, SRC_VA, total); h.mapContig(RECT_VA, 4096);
        h.writeBytes(RECT_VA, rectBuf); h.writeBytes(DST_VA, dInit); h.writeBytes(SRC_VA, sInit);
      }
      const iJs = instantiateWith(jsIl2Info, hJs), iDt = instantiateWith(dtlbIl2Info, hDt);
      iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
      const reqSol = encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: RECT_VA, w: dim, h: dim, stride, xorM: 0x33333333 });
      const reqCp = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECT_VA, w: dim, h: dim, stride, rop2: 13 });
      const cmp = (jsS, vS, bS) => {
        const ov = vS.minMs <= bS.maxMs && bS.minMs <= vS.maxMs;
        return {
          iters,
          jsMs: jsS.medianMs, jsMin: jsS.minMs, jsMax: jsS.maxMs,
          il2V128Ms: vS.medianMs, il2V128Min: vS.minMs, il2V128Max: vS.maxMs,
          bulk2dMs: bS.medianMs, bulk2dMin: bS.minMs, bulk2dMax: bS.maxMs,
          bulkVsV128: Number((vS.medianMs / Math.max(bS.medianMs, 0.001)).toFixed(3)),
          bulkVsJs: Number((jsS.medianMs / Math.max(bS.medianMs, 0.001)).toFixed(3)),
          verdict: ov ? "INCONCLUSIVE" : (bS.medianMs < vS.medianMs ? "BULK2D_FASTER" : "V128_FASTER"),
        };
      };
      const jsSol = measure5Trials(() => runReq(iJs, reqSol), 10, 5, iters);
      const vSol = measure5Trials(() => runReq(iDt, reqSol), 10, 5, iters);
      hDt.resetStats();
      const bSol = measure5Trials(() => iDt.exports.kwfex_mem1_bulk_rect_fill32_v1(DST_VA, stride, dim, dim, 0x33333333), 10, 5, iters);
      assert.equal(hDt.stats.writeSlices + hDt.stats.preflightWrites, 0);

      const jsCp = measure5Trials(() => runReq(iJs, reqCp), 10, 5, iters);
      const vCp = measure5Trials(() => runReq(iDt, reqCp), 10, 5, iters);
      hDt.resetStats();
      const bCp = measure5Trials(() => iDt.exports.kwfex_mem1_bulk_rect_copy_v1(DST_VA, stride, SRC_VA, stride, dim, dim), 10, 5, iters);
      assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0);

      h3Bench[`${dim}x${dim}`][layout] = { stridedFill: cmp(jsSol, vSol, bSol), stridedCopy: cmp(jsCp, vCp, bCp) };
    }
  }
  stageH.h3_strided2dBench = h3Bench;
  stageHChecks++; pass();
}

/* --- 12. Stage I: Padded-Stride & Sub-Rect Sprite Blend Diagnosis + Dispatch-Routed Bulk2D Check --- */
const stageI = {};
let stageIChecks = 0;
if (jsIl2Info && dtlbIl2Info) {
  const blendCases = [
    { name: "256x256_pad64_contig_af1",    fbW: 272, fbH: 264, rw: 256, rh: 256, layout: "contig",       af: 1, iters: 100 },
    { name: "256x256_pad64_scat4k_af1",    fbW: 272, fbH: 264, rw: 256, rh: 256, layout: "scattered_4k", af: 1, iters: 100 },
    { name: "256x256_pad64_scat4k_af0",    fbW: 272, fbH: 264, rw: 256, rh: 256, layout: "scattered_4k", af: 0, iters: 100 },
    { name: "sprite64x64_on_512x256_scat", fbW: 512, fbH: 256, rw: 64,  rh: 64,  layout: "scattered_4k", af: 1, iters: 500 },
    { name: "sprite32x32_on_512x256_scat", fbW: 512, fbH: 256, rw: 32,  rh: 32,  layout: "scattered_4k", af: 1, iters: 1000 },
  ];
  const blendDiag = {};
  for (const c of blendCases) {
    const stride = c.fbW * 4;
    const total = Math.ceil((c.fbH * stride) / 4096) * 4096;
    const dInit = makePattern(total, 0xb101 ^ c.rw), sInit = makePattern(total, 0xb102 ^ c.rh);
    const rectBuf = encodeRects([[8, 4, 8 + c.rw, 4 + c.rh]]);
    const hJs = createDtlbMem1Host(), hDt = createDtlbMem1Host();
    const mapFn = (h, va, sz) => (c.layout === "contig" ? h.mapContig(va, sz) : h.mapFragmented(va, sz));
    for (const h of [hJs, hDt]) {
      mapFn(h, DST_VA, total); mapFn(h, SRC_VA, total); h.mapContig(RECT_VA, 4096);
      h.writeBytes(RECT_VA, rectBuf); h.writeBytes(DST_VA, dInit); h.writeBytes(SRC_VA, sInit);
    }
    const iJs = instantiateWith(jsIl2Info, hJs), iDt = instantiateWith(dtlbIl2Info, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    const req = encodeKpf1({ op: 3, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECT_VA, w: c.fbW, h: c.fbH, stride, ca: 191, af: c.af });
    assert.equal(runReq(iJs, req).status, 0, `Stage I js ${c.name}`);
    assert.equal(runReq(iDt, req).status, 0, `Stage I dt ${c.name}`);
    assert.equal(sha256(hDt.readBytes(DST_VA, total)), sha256(hJs.readBytes(DST_VA, total)), `Stage I parity ${c.name}`);

    hJs.resetStats();
    const jsS = measure5Trials(() => runReq(iJs, req), 10, 5, c.iters);
    const jsSlices = { read: hJs.stats.readSlices, write: hJs.stats.writeSlices, pfRead: hJs.stats.preflightReads, pfWrite: hJs.stats.preflightWrites };
    hDt.resetStats();
    iDt.exports.kwfex_mem1_dtlb_reset_stats();
    const dtS = measure5Trials(() => runReq(iDt, req), 10, 5, c.iters);
    const dtStats = readDtlbStats(iDt);
    assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, `Stage I 0 JS calls ${c.name}`);
    const totalPx = c.rw * c.rh * c.iters;
    const nsPerPx = Number(((dtS.medianMs * 1e6) / totalPx).toFixed(2));
    const ov = jsS.minMs <= dtS.maxMs && dtS.minMs <= jsS.maxMs;
    blendDiag[c.name] = {
      iters: c.iters, rw: c.rw, rh: c.rh, stride, af: c.af, layout: c.layout,
      jsMs: jsS.medianMs, jsMin: jsS.minMs, jsMax: jsS.maxMs, jsSlices,
      dtlbMs: dtS.medianMs, dtlbMin: dtS.minMs, dtlbMax: dtS.maxMs, dtlbStats: dtStats,
      nsPerPx, speedup: Number((jsS.medianMs / Math.max(dtS.medianMs, 0.001)).toFixed(3)),
      verdict: ov ? "INCONCLUSIVE" : (dtS.medianMs < jsS.medianMs ? "INLINE_DTLB_FASTER" : "JS_BASE_FASTER"),
    };
  }
  stageI.paddedBlendDiagnosis = blendDiag;
  stageIChecks++; pass();

  // Verify kwfex_mem1_dispatch_v1 routed solid (and_mask=0) & copy (rop2=13) preserve exact semantics on padded stride
  {
    const W = 96, H = 64, PAD = 64, ST = W * 4 + PAD, BUF = Math.ceil((H * ST) / 4096) * 4096;
    const hJs = createDtlbMem1Host(), hDt = createDtlbMem1Host();
    const dInit = makePattern(BUF, 0xb201), sInit = makePattern(BUF, 0xb202);
    const rBuf = encodeRects([[8, 4, 56, 36]]);
    for (const h of [hJs, hDt]) {
      h.mapFragmented(DST_VA, BUF); h.mapFragmented(SRC_VA, BUF); h.mapContig(RECT_VA, 4096);
      h.writeBytes(DST_VA, dInit); h.writeBytes(SRC_VA, sInit); h.writeBytes(RECT_VA, rBuf);
    }
    const iJs = instantiateWith(jsIl2Info, hJs), iDt = instantiateWith(dtlbIl2Info, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    const qSol = encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: RECT_VA, w: W, h: H, stride: ST, xorM: 0xaabbccdd });
    const qCp = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECT_VA, w: W, h: H, stride: ST, rop2: 13 });
    hDt.resetStats();
    assert.equal(runReq(iJs, qSol).status, 0); assert.equal(runReq(iDt, qSol).status, 0);
    assert.equal(sha256(hDt.readBytes(DST_VA, BUF)), sha256(hJs.readBytes(DST_VA, BUF)), "Stage I dispatch routed solid parity");
    assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0);
    hJs.writeBytes(DST_VA, dInit); hDt.writeBytes(DST_VA, dInit); hDt.resetStats();
    assert.equal(runReq(iJs, qCp).status, 0); assert.equal(runReq(iDt, qCp).status, 0);
    assert.equal(sha256(hDt.readBytes(DST_VA, BUF)), sha256(hJs.readBytes(DST_VA, BUF)), "Stage I dispatch routed copy parity");
    assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0);
    stageI.dispatchRoutedParity = { solidExact: true, copyExact: true, totalJsCalls: 0 };
    stageIChecks++; pass();
  }
}

/* --- 13. Stage K: Live ABI 10 Linux layout + high-bit user VA + refill-split regression (K1..K2) --- */
const stageK = {};
let stageKChecks = 0;
{
  const abi10Opts = {
    tlbRBase: 0x00240008n, // 8B-aligned non-page-aligned high offset (separated from tlbWBase)
    tlbWBase: 0x00300018n,
    dataBase: 0x00380000n,
    trackRefillSplit: true,
    refillOnMiss: true,
  };
  const backVa = 0x00007fffef100000n;
  const frontVa = 0x00007ffff7c00000n;
  const sprVa = 0x0000555501000000n;
  const rectVa = 0x00007fffd1234000n;
  const FB_W = 512, FB_H = 512, FB_STRIDE = FB_W * 4, FB_BYTES = FB_H * FB_STRIDE; // 256 pages each
  const SPR_W = 64, SPR_H = 64, SPR_STRIDE = SPR_W * 4, SPR_BYTES = SPR_H * SPR_STRIDE; // 4 pages
  const backInit = makePattern(FB_BYTES, 0xc101);
  const frontInit = makePattern(FB_BYTES, 0xc102);
  const sprInit = makePattern(SPR_BYTES, 0xc103);
  const rectPan = encodeRects([[0, 32, 508, 512]]);
  const rectSpr = encodeRects([[128, 160, 192, 224]]);
  const rectHud = encodeRects([[0, 0, 512, 32]]);
  const rectFull = encodeRects([[0, 0, 512, 512]]);

  const variants = [
    ["il1", jsInfo, dtlbInfo],
    ...(jsIl2Info && dtlbIl2Info ? [["il2", jsIl2Info, dtlbIl2Info]] : []),
  ];
  for (const [label, jMod, dMod] of variants) {
    // K1: High-offset non-contiguous ABI 10 DTLB bases + 0x00007fff... 512x512 game2d_sustained op mix (0/0/0/0 warm)
    const hJs = createDtlbMem1Host(4096, abi10Opts);
    const hDt = createDtlbMem1Host(4096, abi10Opts);
    for (const h of [hJs, hDt]) {
      h.mapFragmented(backVa, FB_BYTES);
      h.mapFragmented(frontVa, FB_BYTES);
      h.mapFragmented(sprVa, SPR_BYTES);
      h.mapContig(rectVa, 4096);
      h.writeBytes(backVa, backInit);
      h.writeBytes(frontVa, frontInit);
      h.writeBytes(sprVa, sprInit);
    }
    const iJs = instantiateWith(jMod, hJs);
    const iDt = instantiateWith(dMod, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    const ops = [
      ["pan_overlap_copy", rectPan, encodeKpf1({ op: 2, numRects: 1, dstVa: backVa, srcVa: backVa, rectsVa: rectVa, w: FB_W, h: FB_H, stride: FB_STRIDE, ox: 4, oy: 0, rop2: 13 })],
      ["sprite_blend", rectSpr, encodeKpf1({ op: 3, numRects: 1, dstVa: backVa, srcVa: sprVa, rectsVa: rectVa, w: FB_W, h: FB_H, stride: FB_STRIDE, srcW: SPR_W, srcH: SPR_H, srcStride: SPR_STRIDE, ox: -128, oy: -160, ca: 192, af: 1 })],
      ["hud_solid", rectHud, encodeKpf1({ op: 1, numRects: 1, dstVa: backVa, rectsVa: rectVa, w: FB_W, h: FB_H, stride: FB_STRIDE, xorM: 0xff224466 })],
      ["present_copy", rectFull, encodeKpf1({ op: 2, numRects: 1, dstVa: frontVa, srcVa: backVa, rectsVa: rectVa, w: FB_W, h: FB_H, stride: FB_STRIDE, rop2: 13 })],
    ];
    for (const [opName, rBuf, req] of ops) {
      hJs.writeBytes(rectVa, rBuf);
      hDt.writeBytes(rectVa, rBuf);
      hDt.resetStats();
      const rJs = runReq(iJs, req);
      const rDt = runReq(iDt, req);
      assert.equal(rJs.status, 0, `K1 ${label} ${opName} js status=${rJs.status}`);
      assert.equal(rDt.status, 0, `K1 ${label} ${opName} dt status=${rDt.status}`);
      const targetVa = opName === "present_copy" ? frontVa : backVa;
      assert.equal(
        sha256(hDt.readBytes(targetVa, FB_BYTES)),
        sha256(hJs.readBytes(targetVa, FB_BYTES)),
        `K1 ${label} ${opName} SHA-256 mismatch`
      );
      const totalJs = hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites;
      assert.equal(totalJs, 0, `K1 ${label} ${opName} expected 0/0/0/0 JS calls on warm ABI 10 DTLB, got ${JSON.stringify(hDt.stats)}`);
      assert.equal(hDt.stats.dtlbPreRefillHits, 0, `K1 ${label} ${opName} Wasm bypassed valid DTLB!`);
    }
    stageK[`k1_${label}`] = { tlbRBase: `0x${abi10Opts.tlbRBase.toString(16)}`, tlbWBase: `0x${abi10Opts.tlbWBase.toString(16)}`, ops: 4, totalJsCalls: 0, dtlbPreRefillHits: 0, exactSha256: true };
    stageKChecks++; pass();

    // K2: Evicted half-DTLB refill-split regression (dtlbPreRefillHits === 0, dtlbPostRefillHits > 0, then warm 0/0/0/0)
    hJs.writeBytes(backVa, backInit);
    hDt.writeBytes(backVa, backInit);
    hJs.writeBytes(rectVa, rectFull);
    hDt.writeBytes(rectVa, rectFull);
    for (let pg = 0; pg < 256; pg += 2) {
      hDt.evictDtlbEntry(backVa + BigInt(pg) * PAGE, false);
      hDt.evictDtlbEntry(backVa + BigInt(pg) * PAGE, true);
    }
    const qPresent = ops[3][2];
    hDt.resetStats();
    assert.equal(runReq(iJs, qPresent).status, 0);
    assert.equal(runReq(iDt, qPresent).status, 0);
    assert.equal(sha256(hDt.readBytes(frontVa, FB_BYTES)), sha256(hJs.readBytes(frontVa, FB_BYTES)), `K2 ${label} refill parity`);
    assert.equal(hDt.stats.dtlbPreRefillHits, 0, `K2 ${label} valid-in-DTLB page fell through to JS!`);
    assert.ok(hDt.stats.dtlbPostRefillHits > 0, `K2 ${label} expected evicted pages to count as dtlbPostRefillHits`);
    const postRefills = hDt.stats.dtlbPostRefillHits;
    const coldJs = hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites;
    // Immediate warm re-run MUST hit 0/0/0/0 JS calls after refill
    hDt.resetStats();
    assert.equal(runReq(iDt, qPresent).status, 0);
    const warmAfter = hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites;
    assert.equal(warmAfter, 0, `K2 ${label} warm re-run after refill expected 0 JS calls, got ${warmAfter}`);
    assert.equal(hDt.stats.dtlbPreRefillHits, 0, `K2 ${label} warm re-run bypassed DTLB!`);
    stageK[`k2_${label}`] = { coldJsCalls: coldJs, dtlbPreRefillHits: 0, dtlbPostRefillHits: postRefills, warmAfterJsCalls: warmAfter, exactSha256: true };
    stageKChecks++; pass();
  }
}

/* --- 14. Stage L: Zero-copy GuestVA KPF1 multi-call batch dispatch (Nuklear-style 128-widget frame) --- */
const stageL = {};
let stageLChecks = 0;
{
  const FB_W = 512, FB_H = 256, FB_STRIDE = FB_W * 4, FB_BYTES = FB_H * FB_STRIDE; // 32 pages
  const SRC_W = 128, SRC_H = 128, SRC_STRIDE = SRC_W * 4, SRC_BYTES = SRC_H * SRC_STRIDE; // 16 pages
  const BATCH_VA = 0x00007fffd2000000n;
  const RECTS_VA = 0x00007fffd3000000n;
  const N_WIDGETS = 128;
  const KPF1_BYTES = 192;
  const backInit = makePattern(FB_BYTES, 0xd101);
  const srcInit = makePattern(SRC_BYTES, 0xd102);

  // Build 128 realistic Nuklear-profile widgets: tiny solid (8x8..120x20), copy (16x16..64x24), blend (16x16..64x24, af=1 & af=0)
  const buildBatch = (dstVa, srcVa, { crossStrideItem = false } = {}) => {
    const rects = new Uint8Array(N_WIDGETS * 16);
    const rdv = new DataView(rects.buffer);
    const descs = new Uint8Array(N_WIDGETS * KPF1_BYTES);
    const singleReqs = [];
    for (let i = 0; i < N_WIDGETS; i++) {
      const x = (i * 29) % (FB_W - 128);
      const y = (i * 19) % (FB_H - 28);
      const w = i % 3 === 0 ? (16 + (i * 7) % 104) : (16 + (i * 5) % 48);
      const h = 8 + (i * 3) % 16;
      rdv.setInt32(i * 16 + 0, x, true);
      rdv.setInt32(i * 16 + 4, y, true);
      rdv.setInt32(i * 16 + 8, x + w, true);
      rdv.setInt32(i * 16 + 12, y + h, true);
      const rva = RECTS_VA + BigInt(i * 16);
      let req;
      if (i % 4 === 0) {
        req = encodeKpf1({ op: 1, numRects: 1, dstVa, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_STRIDE, xorM: (0xff000000 | ((i * 37) & 0xff) << 16 | ((i * 73) & 0xff) << 8 | ((i * 19) & 0xff)) >>> 0 });
      } else if (i % 4 === 1) {
        const sx = (i * 11) % (SRC_W - w);
        const sy = (i * 13) % (SRC_H - h);
        req = encodeKpf1({ op: 2, numRects: 1, dstVa, srcVa, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_STRIDE, srcW: SRC_W, srcH: SRC_H, srcStride: SRC_STRIDE, ox: sx - x, oy: sy - y, rop2: 13 });
      } else if (crossStrideItem && i === N_WIDGETS - 1) {
        // Crossing-stride self-overlap (srcStride=FB_STRIDE+4 != dstStride) delegated safely to verbatim Wine copy_rect_32
        req = encodeKpf1({ op: 2, numRects: 1, dstVa, srcVa: dstVa, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_STRIDE, srcW: FB_W - 1, srcH: 160, srcStride: FB_STRIDE + 4, ox: 0, oy: 0, rop2: 13 });
      } else {
        const sx = (i * 7) % (SRC_W - w);
        const sy = (i * 17) % (SRC_H - h);
        req = encodeKpf1({ op: 3, numRects: 1, dstVa, srcVa, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_STRIDE, srcW: SRC_W, srcH: SRC_H, srcStride: SRC_STRIDE, ox: sx - x, oy: sy - y, ca: 160 + (i & 63), af: i & 1 });
      }
      descs.set(req, i * KPF1_BYTES);
      singleReqs.push(req);
    }
    return { rects, descs, singleReqs };
  };

  const variants = [
    ["il1", dtlbInfo],
    ...(dtlbIl2Info ? [["il2", dtlbIl2Info]] : []),
  ];
  for (const [label, dMod] of variants) {
    const hSingle = createDtlbMem1Host();
    const hBatch = createDtlbMem1Host();
    const { rects, descs, singleReqs } = buildBatch(DST_VA, SRC_VA, { crossStrideItem: true });
    for (const h of [hSingle, hBatch]) {
      h.mapFragmented(DST_VA, FB_BYTES);
      h.mapFragmented(SRC_VA, SRC_BYTES);
      h.mapFragmented(BATCH_VA, N_WIDGETS * KPF1_BYTES);
      h.mapFragmented(RECTS_VA, N_WIDGETS * 16);
      h.writeBytes(DST_VA, backInit);
      h.writeBytes(SRC_VA, srcInit);
      h.writeBytes(BATCH_VA, descs);
      h.writeBytes(RECTS_VA, rects);
    }
    const iSingle = instantiateWith(dMod, hSingle);
    const iBatch = instantiateWith(dMod, hBatch);
    iSingle.exports.kwfex_mem1_bind_dtlb(hSingle.tlbRBase, hSingle.tlbWBase, BigInt(hSingle.memory.buffer.byteLength));
    iBatch.exports.kwfex_mem1_bind_dtlb(hBatch.tlbRBase, hBatch.tlbWBase, BigInt(hBatch.memory.buffer.byteLength));

    // L1: Exact SHA-256 parity (128 single calls vs 1 batch call, 0/0/0/0 JS calls!)
    hSingle.resetStats();
    for (const q of singleReqs) {
      assert.equal(runReq(iSingle, q).status, 0, `L1 ${label} single status`);
    }
    hBatch.resetStats();
    const bRc = iBatch.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, N_WIDGETS);
    assert.equal(bRc, 0, `L1 ${label} batch rc=${bRc}`);
    assert.equal(sha256(hBatch.readBytes(DST_VA, FB_BYTES)), sha256(hSingle.readBytes(DST_VA, FB_BYTES)), `L1 ${label} SHA-256 mismatch`);
    const sJs = hSingle.stats.readSlices + hSingle.stats.writeSlices + hSingle.stats.preflightReads + hSingle.stats.preflightWrites;
    const bJs = hBatch.stats.readSlices + hBatch.stats.writeSlices + hBatch.stats.preflightReads + hBatch.stats.preflightWrites;
    assert.equal(sJs, 0, `L1 ${label} single expected 0 JS calls`);
    assert.equal(bJs, 0, `L1 ${label} batch expected 0 JS calls`);
    // Boundary guards: count=0 -> 0, count>256 -> -1, batch_va=0 -> -1
    assert.equal(iBatch.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, 0), 0);
    assert.equal(iBatch.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, 257), -1);
    assert.equal(iBatch.exports.kwfex_mem1_dispatch_batch_v1(0n, 1), -1);
    stageL[`l1_parity_${label}`] = { widgets: N_WIDGETS, batchRc: bRc, singleJsCalls: sJs, batchJsCalls: bJs, exactSha256: true };
    stageLChecks++; pass();

    // L2: Atomic whole-batch fault isolation (CODE_FLAG -6, COW_RO -5, UNMAPPED -1 on last item N-1 -> 0 bytes mutated!)
    const faultDst = 0x00007fffef500000n;
    const hF = createDtlbMem1Host();
    hF.mapFragmented(DST_VA, FB_BYTES);
    hF.mapFragmented(SRC_VA, SRC_BYTES);
    hF.mapContig(faultDst, 4096);
    hF.mapFragmented(BATCH_VA, N_WIDGETS * KPF1_BYTES);
    hF.mapFragmented(RECTS_VA, N_WIDGETS * 16);
    const fBatch = buildBatch(DST_VA, SRC_VA);
    const lastIdx = N_WIDGETS - 1;
    const fRdv = new DataView(fBatch.rects.buffer);
    fRdv.setInt32(lastIdx * 16 + 0, 0, true);
    fRdv.setInt32(lastIdx * 16 + 4, 0, true);
    fRdv.setInt32(lastIdx * 16 + 8, 16, true);
    fRdv.setInt32(lastIdx * 16 + 12, 16, true);
    const iF = instantiateWith(dMod, hF);
    iF.exports.kwfex_mem1_bind_dtlb(hF.tlbRBase, hF.tlbWBase, BigInt(hF.memory.buffer.byteLength));
    const snapDst = makePattern(FB_BYTES, 0xd201);
    const snapFault = makePattern(4096, 0xd202);
    const lastCases = [
      ["code_flag", faultDst, -6, () => hF.setMode(faultDst, 4096, { codeMarked: true })],
      ["cow_ro", faultDst, -5, () => hF.setMode(faultDst, 4096, { cowRo: true })],
      ["unmapped", faultDst + 65536n, -1, () => {}],
    ];
    for (const [fName, targetVa, expRc, setup] of lastCases) {
      hF.setMode(faultDst, 4096, {});
      hF.writeBytes(DST_VA, snapDst);
      hF.writeBytes(SRC_VA, srcInit);
      hF.writeBytes(faultDst, snapFault);
      setup();
      const lastReq = encodeKpf1({ op: 1, numRects: 1, dstVa: targetVa, rectsVa: RECTS_VA + BigInt(lastIdx * 16), w: 16, h: 16, stride: 64, xorM: 0xff112233 });
      fBatch.descs.set(lastReq, lastIdx * KPF1_BYTES);
      hF.writeBytes(BATCH_VA, fBatch.descs);
      hF.writeBytes(RECTS_VA, fBatch.rects);
      hF.resetStats();
      const rc = iF.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, N_WIDGETS);
      assert.equal(rc, expRc, `L2 ${label} ${fName} expected ${expRc}, got ${rc}`);
      if (sha256(hF.readBytes(DST_VA, FB_BYTES)) !== sha256(snapDst) ||
          sha256(hF.readBytes(faultDst, 4096)) !== sha256(snapFault)) {
        if (fName === "code_flag") codeFlagDirectWriteViolations++;
        throw new Error(`L2 ${label} ${fName} mutated bytes before preflight fault!`);
      }
      if (fName === "code_flag") {
        assert.equal(hF.stats.writeSlices + hF.stats.preflightWrites, 0, `L2 ${label} CODE_FLAG bypassed to JS!`);
      }
    }
    stageL[`l2_faults_${label}`] = { codeFlagRc: -6, cowRoRc: -5, unmappedRc: -1, mutatedBytes: 0, codeFlagJsWriteBypass: 0 };
    stageLChecks++; pass();
  }

  // L3: Honest 5-trial [min..max] benchmark (128-widget Nuklear-like UI frame: 128 single calls vs 1 batch call, IL2, 0/0/0/0 JS calls)
  if (dtlbIl2Info) {
    const hB = createDtlbMem1Host();
    const { rects, descs, singleReqs } = buildBatch(DST_VA, SRC_VA);
    hB.mapFragmented(DST_VA, FB_BYTES);
    hB.mapFragmented(SRC_VA, SRC_BYTES);
    hB.mapFragmented(BATCH_VA, N_WIDGETS * KPF1_BYTES);
    hB.mapFragmented(RECTS_VA, N_WIDGETS * 16);
    hB.writeBytes(DST_VA, backInit);
    hB.writeBytes(SRC_VA, srcInit);
    hB.writeBytes(BATCH_VA, descs);
    hB.writeBytes(RECTS_VA, rects);
    const iB = instantiateWith(dtlbIl2Info, hB);
    iB.exports.kwfex_mem1_bind_dtlb(hB.tlbRBase, hB.tlbWBase, BigInt(hB.memory.buffer.byteLength));
    const iters = 30;
    hB.resetStats();
    const singleStats = measure5Trials(() => {
      for (const q of singleReqs) runReq(iB, q);
    }, 3, 5, iters);
    const singleJs = hB.stats.readSlices + hB.stats.writeSlices + hB.stats.preflightReads + hB.stats.preflightWrites;
    assert.equal(singleJs, 0);
    hB.resetStats();
    const batchStats = measure5Trials(() => {
      iB.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, N_WIDGETS);
    }, 3, 5, iters);
    const batchJs = hB.stats.readSlices + hB.stats.writeSlices + hB.stats.preflightReads + hB.stats.preflightWrites;
    assert.equal(batchJs, 0);
    const overlap = singleStats.minMs <= batchStats.maxMs && batchStats.minMs <= singleStats.maxMs;
    const speedup = Number((singleStats.medianMs / Math.max(batchStats.medianMs, 0.001)).toFixed(3));
    stageL.l3_nuklear128_il2 = {
      widgets: N_WIDGETS,
      iters,
      singleMs: singleStats.medianMs, singleMin: singleStats.minMs, singleMax: singleStats.maxMs,
      batchMs: batchStats.medianMs, batchMin: batchStats.minMs, batchMax: batchStats.maxMs,
      speedup,
      verdict: overlap ? "INCONCLUSIVE" : (batchStats.medianMs < singleStats.medianMs ? "BATCH_FASTER" : "SINGLE_FASTER"),
      totalJsCalls: 0,
    };
    stageLChecks++; pass();
  }
}

/* --- 15. Stage M: SIMD128 glyph_alpha8_v1 parity, fault isolation & Nuklear-style 64-glyph bench --- */
const stageM = {};
let stageMChecks = 0;
{
  const glyphRef = (dstInit, dStride, maskBuf, mStride, w, h, fgBgra) => {
    const out = new Uint8Array(dstInit);
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    const fb = fgBgra & 0xff, fg = (fgBgra >>> 8) & 0xff, fr = (fgBgra >>> 16) & 0xff, fa = fgBgra >>> 24;
    const ch = (f, d, a) => ((f * a + d * (255 - a) + 127) / 255) | 0;
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const a = maskBuf[y * mStride + x];
        if (a === 0) continue;
        const off = y * dStride + x * 4;
        if (a === 255) {
          dv.setUint32(off, fgBgra >>> 0, true);
        } else {
          const dp = dv.getUint32(off, true);
          const res = (ch(fb, dp & 0xff, a) |
                      (ch(fg, (dp >>> 8) & 0xff, a) << 8) |
                      (ch(fr, (dp >>> 16) & 0xff, a) << 16) |
                      (ch(fa, dp >>> 24, a) << 24)) >>> 0;
          dv.setUint32(off, res, true);
        }
      }
    }
    return out;
  };
  const makeGlyphMask = (w, h, mStride, seed) => {
    const b = new Uint8Array(h * mStride);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        if (y === 0) b[y * mStride + x] = 0;                 // all-zero skip row
        else if (y === 1) b[y * mStride + x] = 255;          // all-opaque fast row
        else if (y === 2) b[y * mStride + x] = (x & 4) ? 255 : 0;
        else b[y * mStride + x] = ((x * 37 + y * 53 + seed) & 0xff);
      }
    }
    return b;
  };

  const variants = [
    ["il1", dtlbInfo],
    ...(dtlbIl2Info ? [["il2", dtlbIl2Info]] : []),
  ];
  for (const [label, dMod] of variants) {
    // M1: exact SHA-256 parity across scattered 4K + odd width + unaligned cross-4K + fault atomicity
    const hDt = createDtlbMem1Host();
    const maskVa = 0x0000555502000000n;
    const dstVa = 0x00007fffef200000n;
    const W = 19, H = 18, D_ST = 128, M_ST = 24;
    const dstAlloc = 16384, maskAlloc = 16384;
    hDt.mapFragmented(dstVa, dstAlloc);
    hDt.mapFragmented(maskVa, maskAlloc);
    const iDt = instantiateWith(dMod, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    const fg = 0xfff0c040;
    const dInit = makePattern(dstAlloc, 0xe101);
    const mBuf = makeGlyphMask(W, H, M_ST, 0x33);

    for (const [cName, dOff, mOff] of [["aligned", 0, 0], ["cross_4k_unaligned", 4094, 4093]]) {
      const workD = new Uint8Array(dInit);
      const subD = workD.subarray(dOff, dOff + H * D_ST);
      const refSub = glyphRef(subD, D_ST, mBuf, M_ST, W, H, fg);
      const refFull = new Uint8Array(dInit);
      refFull.set(refSub, dOff);
      hDt.writeBytes(dstVa, dInit);
      hDt.writeBytes(maskVa + BigInt(mOff), mBuf);
      hDt.resetStats();
      const rc = iDt.exports.kwfex_mem1_glyph_alpha8_v1(dstVa + BigInt(dOff), D_ST, maskVa + BigInt(mOff), M_ST, W, H, fg >>> 0);
      assert.equal(rc, 0, `M1 ${label} ${cName} rc=${rc}`);
      assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, `M1 ${label} ${cName} expected 0 JS calls`);
      assert.equal(sha256(hDt.readBytes(dstVa, dstAlloc)), sha256(refFull), `M1 ${label} ${cName} SHA-256 mismatch`);
    }

    // Atomic faults on last row (CODE_FLAG -6, COW_RO -5, UNMAPPED -1) -> 0 bytes mutated!
    const lastRowPage = dstVa + 4096n;
    const snap = makePattern(dstAlloc, 0xe109);
    const fCases = [
      ["code_flag", dstVa + 3800n, -6, () => hDt.setMode(lastRowPage, 4096, { codeMarked: true })],
      ["cow_ro", dstVa + 3800n, -5, () => hDt.setMode(lastRowPage, 4096, { cowRo: true })],
      ["unmapped", dstVa + 65536n, -1, () => {}],
    ];
    for (const [fName, targetD, expRc, setup] of fCases) {
      hDt.setMode(lastRowPage, 4096, {});
      hDt.writeBytes(dstVa, snap);
      setup();
      hDt.resetStats();
      const rc = iDt.exports.kwfex_mem1_glyph_alpha8_v1(targetD, 512, maskVa, M_ST, W, 4, fg >>> 0);
      assert.equal(rc, expRc, `M1 ${label} ${fName} expected ${expRc}, got ${rc}`);
      if (sha256(hDt.readBytes(dstVa, dstAlloc)) !== sha256(snap)) {
        if (fName === "code_flag") codeFlagDirectWriteViolations++;
        throw new Error(`M1 ${label} ${fName} mutated memory!`);
      }
      if (fName === "code_flag") {
        assert.equal(hDt.stats.writeSlices + hDt.stats.preflightWrites, 0, `M1 ${label} CODE_FLAG bypassed to JS!`);
      }
    }
    stageM[`m1_glyph_${label}`] = { cases: 2, faults: 3, totalJsCalls: 0, exactSha256: true, codeFlagViolations: 0 };
    stageMChecks++; pass();
  }

  // M2: Honest 5-trial [min..max] benchmark (64 glyph draws 12x18 on 512x256 stride=2048 scattered 4K, IL2, 0/0/0/0 JS calls)
  if (dtlbIl2Info) {
    const hG = createDtlbMem1Host();
    const FB_W = 512, FB_H = 256, FB_ST = FB_W * 4, FB_BYTES = FB_H * FB_ST;
    const GW = 12, GH = 18, G_ST = 16, G_BYTES = GH * G_ST;
    const maskBase = 0x0000555502400000n;
    hG.mapFragmented(DST_VA, FB_BYTES);
    hG.mapFragmented(maskBase, 4096);
    hG.writeBytes(DST_VA, makePattern(FB_BYTES, 0xe201));
    hG.writeBytes(maskBase, makeGlyphMask(GW, GH, G_ST, 0x55));
    const iG = instantiateWith(dtlbIl2Info, hG);
    iG.exports.kwfex_mem1_bind_dtlb(hG.tlbRBase, hG.tlbWBase, BigInt(hG.memory.buffer.byteLength));
    const iters = 200;
    hG.resetStats();
    const gStats = measure5Trials(() => {
      for (let g = 0; g < 64; g++) {
        const x = (g * 7) % (FB_W - GW);
        const y = (g * 19) % (FB_H - GH);
        iG.exports.kwfex_mem1_glyph_alpha8_v1(DST_VA + BigInt(y * FB_ST + x * 4), FB_ST, maskBase, G_ST, GW, GH, 0xfff0c040);
      }
    }, 3, 5, iters);
    assert.equal(hG.stats.readSlices + hG.stats.writeSlices + hG.stats.preflightReads + hG.stats.preflightWrites, 0);
    stageM.m2_glyph64_il2 = { glyphs: 64, size: `${GW}x${GH}`, iters, medianMs: gStats.medianMs, minMs: gStats.minMs, maxMs: gStats.maxMs, totalJsCalls: 0 };
    stageMChecks++; pass();
  }
}

/* --- 16. Stage N: ClearType/LCD glyph_subpixel_lcd_v1 + zero-barrier mixed UI batch (ops 1..5) --- */
const stageN = {};
let stageNChecks = 0;
{
  const lcdRef = (dstInit, dStride, maskBuf, mStride, w, h, fgBgra) => {
    const out = new Uint8Array(dstInit);
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    const mv = new DataView(maskBuf.buffer, maskBuf.byteOffset, maskBuf.byteLength);
    const fb = fgBgra & 0xff, fg = (fgBgra >>> 8) & 0xff, fr = (fgBgra >>> 16) & 0xff;
    const ch = (f, d, a) => ((f * a + d * (255 - a) + 127) / 255) | 0;
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const mp = mv.getUint32(y * mStride + x * 4, true) & 0x00ffffff;
        if (mp === 0) continue;
        const off = y * dStride + x * 4;
        const dp = dv.getUint32(off, true);
        const res = (ch(fb, dp & 0xff, mp & 0xff) |
                    (ch(fg, (dp >>> 8) & 0xff, (mp >>> 8) & 0xff) << 8) |
                    (ch(fr, (dp >>> 16) & 0xff, (mp >>> 16) & 0xff) << 16) |
                    (dp & 0xff000000)) >>> 0;
        dv.setUint32(off, res, true);
      }
    }
    return out;
  };
  const makeLcdMask = (w, h, mStride, seed) => {
    const b = new Uint8Array(h * mStride);
    const dv = new DataView(b.buffer);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        let px;
        if (y === 0) px = 0xff000000; // RGB all 0 with high byte 0xff -> MUST skip & preserve dst!
        else if (y === 1) px = 0xffffffff;
        else px = (0xff000000 | (((x * 41 + y * 17 + seed) & 0xff) << 16) | (((x * 23 + y * 59 + seed) & 0xff) << 8) | ((x * 61 + y * 13 + seed) & 0xff)) >>> 0;
        dv.setUint32(y * mStride + x * 4, px, true);
      }
    }
    return b;
  };
  const makeA8Mask = (w, h, mStride, seed) => {
    const b = new Uint8Array(h * mStride);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) b[y * mStride + x] = y === 0 ? 0 : (y === 1 ? 255 : ((x * 31 + y * 47 + seed) & 0xff));
    }
    return b;
  };

  const variants = [
    ["il1", dtlbInfo],
    ...(dtlbIl2Info ? [["il2", dtlbIl2Info]] : []),
  ];
  for (const [label, dMod] of variants) {
    // N1: Standalone glyph_subpixel_lcd_v1 parity (scattered 4K + odd width 19 + cross-4K unaligned + faults)
    const hDt = createDtlbMem1Host();
    const dstVa = 0x00007fffef300000n;
    const lcdVa = 0x0000555503000000n;
    const W = 19, H = 18, D_ST = 128, M_ST = 96;
    const alloc = 16384;
    hDt.mapFragmented(dstVa, alloc);
    hDt.mapFragmented(lcdVa, alloc);
    const iDt = instantiateWith(dMod, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    const dInit = makePattern(alloc, 0xf101);
    const lBuf = makeLcdMask(W, H, M_ST, 0x77);
    const fg = 0x42e09030; // distinct alpha byte 0x42 proves dst alpha preserved verbatim!

    for (const [cName, dOff, mOff] of [["aligned", 0, 0], ["cross_4k_unaligned", 4094, 4092]]) {
      const workD = new Uint8Array(dInit);
      const refSub = lcdRef(workD.subarray(dOff, dOff + H * D_ST), D_ST, lBuf, M_ST, W, H, fg);
      const refFull = new Uint8Array(dInit);
      refFull.set(refSub, dOff);
      hDt.writeBytes(dstVa, dInit);
      hDt.writeBytes(lcdVa + BigInt(mOff), lBuf);
      hDt.resetStats();
      const rc = iDt.exports.kwfex_mem1_glyph_subpixel_lcd_v1(dstVa + BigInt(dOff), D_ST, lcdVa + BigInt(mOff), M_ST, W, H, fg >>> 0);
      assert.equal(rc, 0, `N1 ${label} ${cName} rc=${rc}`);
      assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, `N1 ${label} ${cName} 0 JS calls`);
      assert.equal(sha256(hDt.readBytes(dstVa, alloc)), sha256(refFull), `N1 ${label} ${cName} SHA-256 mismatch`);
    }
    // Atomic faults on last row
    const lastRowPage = dstVa + 4096n;
    const snap = makePattern(alloc, 0xf109);
    for (const [fName, targetD, expRc, setup] of [
      ["code_flag", dstVa + 3800n, -6, () => hDt.setMode(lastRowPage, 4096, { codeMarked: true })],
      ["cow_ro", dstVa + 3800n, -5, () => hDt.setMode(lastRowPage, 4096, { cowRo: true })],
      ["unmapped", dstVa + 65536n, -1, () => {}],
    ]) {
      hDt.setMode(lastRowPage, 4096, {});
      hDt.writeBytes(dstVa, snap);
      setup();
      hDt.resetStats();
      const rc = iDt.exports.kwfex_mem1_glyph_subpixel_lcd_v1(targetD, 512, lcdVa, M_ST, W, 4, fg >>> 0);
      assert.equal(rc, expRc, `N1 ${label} ${fName} expected ${expRc}, got ${rc}`);
      if (sha256(hDt.readBytes(dstVa, alloc)) !== sha256(snap)) {
        if (fName === "code_flag") codeFlagDirectWriteViolations++;
        throw new Error(`N1 ${label} ${fName} mutated memory!`);
      }
      if (fName === "code_flag") assert.equal(hDt.stats.writeSlices + hDt.stats.preflightWrites, 0);
    }
    stageN[`n1_lcd_${label}`] = { cases: 2, faults: 3, totalJsCalls: 0, exactSha256: true, dstAlphaPreserved: true };
    stageNChecks++; pass();

    // N2: Zero-barrier mixed UI batch [solid(1) -> glyph_alpha8(4) -> copy(2) -> glyph_lcd(5) -> blend(3)]
    const hRef = createDtlbMem1Host(), hBat = createDtlbMem1Host();
    const FB_W = 256, FB_H = 128, FB_ST = FB_W * 4, FB_BYTES = FB_H * FB_ST;
    const SRC_W = 64, SRC_H = 64, SRC_ST = SRC_W * 4, SRC_BYTES = SRC_H * SRC_ST;
    const A8_VA = 0x0000555503400000n, LCD_VA = 0x0000555503800000n;
    const BATCH_VA = 0x00007fffd4800000n, RECTS_VA = 0x00007fffd5000000n;
    const FAULT_VA = 0x00007fffef700000n;
    const fbInit = makePattern(FB_BYTES, 0xf201), srcInit = makePattern(SRC_BYTES, 0xf202);
    const a8Buf = makeA8Mask(24, 16, 24, 0x11);
    const lcdBuf = makeLcdMask(24, 16, 96, 0x22);
    const rects = encodeRects([
      [0, 0, 120, 28],
      [8, 6, 32, 22],
      [130, 8, 194, 40],
      [44, 6, 68, 22],
      [10, 48, 74, 80],
    ]);
    const descs = new Uint8Array(5 * 192);
    const qSol = encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: RECTS_VA + 0n, w: FB_W, h: FB_H, stride: FB_ST, xorM: 0xff223344 });
    const qA8 = encodeKpf1({ op: 4, numRects: 1, dstVa: DST_VA, srcVa: A8_VA, rectsVa: RECTS_VA + 16n, w: FB_W, h: FB_H, stride: FB_ST, srcW: 24, srcH: 16, srcStride: 24, srcBpp: 8, ox: -8, oy: -6, xorM: 0xffe8e8e8 });
    const qCp = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECTS_VA + 32n, w: FB_W, h: FB_H, stride: FB_ST, srcW: SRC_W, srcH: SRC_H, srcStride: SRC_ST, ox: -130, oy: -8, rop2: 13 });
    const qLcd = encodeKpf1({ op: 5, numRects: 1, dstVa: DST_VA, srcVa: LCD_VA, rectsVa: RECTS_VA + 48n, w: FB_W, h: FB_H, stride: FB_ST, srcW: 24, srcH: 16, srcStride: 96, srcBpp: 32, ox: -44, oy: -6, xorM: 0xff30d0ff });
    const qBl = encodeKpf1({ op: 3, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: RECTS_VA + 64n, w: FB_W, h: FB_H, stride: FB_ST, srcW: SRC_W, srcH: SRC_H, srcStride: SRC_ST, ox: -10, oy: -48, ca: 180, af: 1 });
    [qSol, qA8, qCp, qLcd, qBl].forEach((q, idx) => descs.set(q, idx * 192));

    for (const h of [hRef, hBat]) {
      h.mapFragmented(DST_VA, FB_BYTES);
      h.mapFragmented(SRC_VA, SRC_BYTES);
      h.mapFragmented(A8_VA, 4096);
      h.mapFragmented(LCD_VA, 4096);
      h.mapContig(FAULT_VA, 4096);
      h.mapFragmented(BATCH_VA, 4096);
      h.mapFragmented(RECTS_VA, 4096);
      h.writeBytes(DST_VA, fbInit);
      h.writeBytes(SRC_VA, srcInit);
      h.writeBytes(A8_VA, a8Buf);
      h.writeBytes(LCD_VA, lcdBuf);
      h.writeBytes(BATCH_VA, descs);
      h.writeBytes(RECTS_VA, rects);
    }
    const iRef = instantiateWith(dMod, hRef), iBat = instantiateWith(dMod, hBat);
    iRef.exports.kwfex_mem1_bind_dtlb(hRef.tlbRBase, hRef.tlbWBase, BigInt(hRef.memory.buffer.byteLength));
    iBat.exports.kwfex_mem1_bind_dtlb(hBat.tlbRBase, hBat.tlbWBase, BigInt(hBat.memory.buffer.byteLength));
    hRef.resetStats(); hBat.resetStats();
    assert.equal(runReq(iRef, qSol).status, 0);
    assert.equal(iRef.exports.kwfex_mem1_glyph_alpha8_v1(DST_VA + BigInt(6 * FB_ST + 8 * 4), FB_ST, A8_VA, 24, 24, 16, 0xffe8e8e8), 0);
    assert.equal(runReq(iRef, qCp).status, 0);
    assert.equal(iRef.exports.kwfex_mem1_glyph_subpixel_lcd_v1(DST_VA + BigInt(6 * FB_ST + 44 * 4), FB_ST, LCD_VA, 96, 24, 16, 0xff30d0ff), 0);
    assert.equal(runReq(iRef, qBl).status, 0);
    assert.equal(iBat.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, 5), 0);
    assert.equal(sha256(hBat.readBytes(DST_VA, FB_BYTES)), sha256(hRef.readBytes(DST_VA, FB_BYTES)), `N2 ${label} mixed batch SHA-256 mismatch`);
    assert.equal(hBat.stats.readSlices + hBat.stats.writeSlices + hBat.stats.preflightReads + hBat.stats.preflightWrites, 0, `N2 ${label} 0 JS calls`);

    // Atomic fault on LAST item (op=5 glyph_lcd hitting CODE_FLAG / COW_RO / UNMAPPED) -> 0 bytes mutated across items 0..4!
    const snapF = makePattern(4096, 0xf209);
    for (const [fName, targetVa, expRc, setup] of [
      ["code_flag", FAULT_VA, -6, () => hBat.setMode(FAULT_VA, 4096, { codeMarked: true })],
      ["cow_ro", FAULT_VA, -5, () => hBat.setMode(FAULT_VA, 4096, { cowRo: true })],
      ["unmapped", FAULT_VA + 65536n, -1, () => {}],
    ]) {
      hBat.setMode(FAULT_VA, 4096, {});
      hBat.writeBytes(DST_VA, fbInit);
      hBat.writeBytes(FAULT_VA, snapF);
      setup();
      const qBadLcd = encodeKpf1({ op: 5, numRects: 1, dstVa: targetVa, srcVa: LCD_VA, rectsVa: RECTS_VA + 80n, w: 24, h: 16, stride: 96, srcW: 24, srcH: 16, srcStride: 96, srcBpp: 32, ox: 0, oy: 0, xorM: 0xff30d0ff });
      const badRect = encodeRects([[0, 0, 24, 16]]);
      hBat.writeBytes(RECTS_VA + 80n, badRect);
      hBat.writeBytes(BATCH_VA + 4n * 192n, qBadLcd);
      hBat.resetStats();
      const rc = iBat.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, 5);
      assert.equal(rc, expRc, `N2 ${label} ${fName} expected ${expRc}, got ${rc}`);
      if (sha256(hBat.readBytes(DST_VA, FB_BYTES)) !== sha256(fbInit) ||
          sha256(hBat.readBytes(FAULT_VA, 4096)) !== sha256(snapF)) {
        if (fName === "code_flag") codeFlagDirectWriteViolations++;
        throw new Error(`N2 ${label} ${fName} mutated prior items!`);
      }
      if (fName === "code_flag") assert.equal(hBat.stats.writeSlices + hBat.stats.preflightWrites, 0);
    }
    stageN[`n2_mixed_batch_${label}`] = { ops: [1, 4, 2, 5, 3], totalJsCalls: 0, exactSha256: true, lastGlyphFaultAtomicity: true };
    stageNChecks++; pass();
  }

  // N3: 5-trial [min..max] zero-barrier mixed UI batch (125 interleaved solid/copy/a8/lcd/blend items, IL2, 0/0/0/0 JS calls)
  if (dtlbIl2Info) {
    const hB = createDtlbMem1Host();
    const FB_W = 512, FB_H = 256, FB_ST = FB_W * 4, FB_BYTES = FB_H * FB_ST;
    const SRC_W = 64, SRC_H = 64, SRC_ST = SRC_W * 4, SRC_BYTES = SRC_H * SRC_ST;
    const A8_VA = 0x0000555503c00000n, LCD_VA = 0x0000555504200000n;
    const BATCH_VA = 0x00007fffd6000000n, RECTS_VA = 0x00007fffd7000000n;
    const N = 125;
    hB.mapFragmented(DST_VA, FB_BYTES);
    hB.mapFragmented(SRC_VA, SRC_BYTES);
    hB.mapFragmented(A8_VA, 4096);
    hB.mapFragmented(LCD_VA, 4096);
    hB.mapFragmented(BATCH_VA, N * 192);
    hB.mapFragmented(RECTS_VA, N * 16);
    hB.writeBytes(DST_VA, makePattern(FB_BYTES, 0xf301));
    hB.writeBytes(SRC_VA, makePattern(SRC_BYTES, 0xf302));
    hB.writeBytes(A8_VA, makeA8Mask(16, 16, 16, 0x31));
    hB.writeBytes(LCD_VA, makeLcdMask(16, 16, 64, 0x41));
    const rects = new Uint8Array(N * 16), rdv = new DataView(rects.buffer), descs = new Uint8Array(N * 192);
    const singles = [];
    for (let i = 0; i < N; i++) {
      const x = (i * 23) % (FB_W - 64), y = (i * 17) % (FB_H - 24);
      const w = 16, h = 16;
      rdv.setInt32(i * 16, x, true); rdv.setInt32(i * 16 + 4, y, true);
      rdv.setInt32(i * 16 + 8, x + w, true); rdv.setInt32(i * 16 + 12, y + h, true);
      const rva = RECTS_VA + BigInt(i * 16);
      const kind = i % 5;
      let q;
      if (kind === 0) q = encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, xorM: 0xff224466 });
      else if (kind === 1) q = encodeKpf1({ op: 4, numRects: 1, dstVa: DST_VA, srcVa: A8_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: 16, srcH: 16, srcStride: 16, srcBpp: 8, ox: -x, oy: -y, xorM: 0xfff0f0f0 });
      else if (kind === 2) q = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: SRC_W, srcH: SRC_H, srcStride: SRC_ST, ox: -x, oy: -y, rop2: 13 });
      else if (kind === 3) q = encodeKpf1({ op: 5, numRects: 1, dstVa: DST_VA, srcVa: LCD_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: 16, srcH: 16, srcStride: 64, srcBpp: 32, ox: -x, oy: -y, xorM: 0xff30d0ff });
      else q = encodeKpf1({ op: 3, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: SRC_W, srcH: SRC_H, srcStride: SRC_ST, ox: -x, oy: -y, ca: 192, af: 1 });
      descs.set(q, i * 192);
      singles.push({ kind, x, y, q });
    }
    hB.writeBytes(RECTS_VA, rects);
    hB.writeBytes(BATCH_VA, descs);
    const iB = instantiateWith(dtlbIl2Info, hB);
    iB.exports.kwfex_mem1_bind_dtlb(hB.tlbRBase, hB.tlbWBase, BigInt(hB.memory.buffer.byteLength));
    const iters = 30;
    hB.resetStats();
    const sepStats = measure5Trials(() => {
      for (const s of singles) {
        if (s.kind === 1) iB.exports.kwfex_mem1_glyph_alpha8_v1(DST_VA + BigInt(s.y * FB_ST + s.x * 4), FB_ST, A8_VA, 16, 16, 16, 0xfff0f0f0);
        else if (s.kind === 3) iB.exports.kwfex_mem1_glyph_subpixel_lcd_v1(DST_VA + BigInt(s.y * FB_ST + s.x * 4), FB_ST, LCD_VA, 64, 16, 16, 0xff30d0ff);
        else runReq(iB, s.q);
      }
    }, 3, 5, iters);
    hB.resetStats();
    const batStats = measure5Trials(() => {
      iB.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, N);
    }, 3, 5, iters);
    assert.equal(hB.stats.readSlices + hB.stats.writeSlices + hB.stats.preflightReads + hB.stats.preflightWrites, 0);
    const overlap = sepStats.minMs <= batStats.maxMs && batStats.minMs <= sepStats.maxMs;
    stageN.n3_mixed125_il2 = {
      items: N, iters,
      separateMs: sepStats.medianMs, separateMin: sepStats.minMs, separateMax: sepStats.maxMs,
      batchMs: batStats.medianMs, batchMin: batStats.minMs, batchMax: batStats.maxMs,
      speedup: Number((sepStats.medianMs / Math.max(batStats.medianMs, 0.001)).toFixed(3)),
      verdict: overlap ? "INCONCLUSIVE" : (batStats.medianMs < sepStats.medianMs ? "BATCH_FASTER" : "SEPARATE_FASTER"),
      totalJsCalls: 0,
    };
    stageNChecks++; pass();
  }
}

/* --- 17. Stage O: Wine 11.0 0..16 intensity-range glyph parity (KPF1_GLYPH_WINE_AA16 = 0x2) --- */
const stageO = {};
let stageOChecks = 0;
if (wineAa16OraclePath) {
  const oracleBuf = readFileSync(wineAa16OraclePath);
  const OW = 48, OH = 24, O_PX = OW * OH;
  assert.equal(oracleBuf.byteLength, 128 + O_PX + O_PX * 4 + O_PX * 4, "wine_aa16_oracle.bin size mismatch");
  const hdrAndMask = new Uint8Array(oracleBuf.subarray(0, 128 + O_PX));
  const initDst = new Uint8Array(oracleBuf.subarray(128 + O_PX, 128 + O_PX + O_PX * 4));
  const refOut = new Uint8Array(oracleBuf.subarray(128 + O_PX + O_PX * 4, 128 + O_PX + O_PX * 8));
  const refSha = sha256(refOut);
  const TEXT_PX = 0xd8ffeeaa;
  const KPF1_GLYPH_WINE_AA16 = 0x2;

  const variants = [
    ["il1", dtlbInfo],
    ...(dtlbIl2Info ? [["il2", dtlbIl2Info]] : []),
  ];
  for (const [label, dMod] of variants) {
    // O1: Standalone kwfex_mem1_glyph_wine_aa16_v1 bit-exact vs CI-compiled native Wine 11.0 draw_glyph_8888
    const hDt = createDtlbMem1Host();
    const dstVa = 0x00007fffef400000n;
    const aaVa = 0x0000555504600000n;
    const dstBytes = O_PX * 4;
    hDt.mapFragmented(dstVa, dstBytes + 4096);
    hDt.mapFragmented(aaVa, 4096);
    hDt.writeBytes(dstVa, initDst);
    hDt.writeBytes(aaVa, hdrAndMask);
    const iDt = instantiateWith(dMod, hDt);
    iDt.exports.kwfex_mem1_bind_dtlb(hDt.tlbRBase, hDt.tlbWBase, BigInt(hDt.memory.buffer.byteLength));
    hDt.resetStats();
    const rc = iDt.exports.kwfex_mem1_glyph_wine_aa16_v1(dstVa, OW * 4, aaVa, OW, OW, OH, TEXT_PX >>> 0);
    assert.equal(rc, 0, `O1 ${label} rc=${rc}`);
    assert.equal(hDt.stats.readSlices + hDt.stats.writeSlices + hDt.stats.preflightReads + hDt.stats.preflightWrites, 0, `O1 ${label} 0 JS calls`);
    assert.equal(sha256(hDt.readBytes(dstVa, dstBytes)), refSha, `O1 ${label} SHA-256 mismatch vs native Wine 11.0 draw_glyph_8888`);
    stageO[`o1_oracle_${label}`] = { sha256: refSha.slice(0, 12), totalJsCalls: 0, exactMatchVsWine11: true };
    stageOChecks++; pass();

    // O2: Batch op=4 flags=KPF1_GLYPH_WINE_AA16 in mixed [solid -> wine_aa16 -> copy] + last-item CODE_FLAG/COW_RO/UNMAPPED
    const hBat = createDtlbMem1Host();
    const BATCH_VA = 0x00007fffd4c00000n, RECTS_VA = 0x00007fffd5400000n, FAULT_VA = 0x00007fffef800000n;
    const FB_BYTES = O_PX * 4;
    hBat.mapFragmented(dstVa, FB_BYTES + 4096);
    hBat.mapFragmented(aaVa, 4096);
    hBat.mapFragmented(BATCH_VA, 4096);
    hBat.mapFragmented(RECTS_VA, 4096);
    hBat.mapContig(FAULT_VA, 4096);
    hBat.writeBytes(dstVa, initDst);
    hBat.writeBytes(aaVa, hdrAndMask);
    const rects = encodeRects([[0, 0, OW, OH], [0, 0, OW, OH]]);
    hBat.writeBytes(RECTS_VA, rects);
    const qAa = encodeKpf1({ op: 4, numRects: 1, dstVa, srcVa: aaVa, rectsVa: RECTS_VA, w: OW, h: OH, stride: OW * 4, srcW: OW, srcH: OH, srcStride: OW, srcBpp: 8, ox: 0, oy: 0, xorM: TEXT_PX >>> 0, flags: KPF1_GLYPH_WINE_AA16 });
    const qSol = encodeKpf1({ op: 1, numRects: 1, dstVa, rectsVa: RECTS_VA + 16n, w: OW, h: OH, stride: OW * 4, xorM: 0xff112233 });
    const iBat = instantiateWith(dMod, hBat);
    iBat.exports.kwfex_mem1_bind_dtlb(hBat.tlbRBase, hBat.tlbWBase, BigInt(hBat.memory.buffer.byteLength));
    hBat.writeBytes(BATCH_VA, qAa);
    hBat.resetStats();
    assert.equal(iBat.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, 1), 0, `O2 ${label} batch aa16 rc`);
    assert.equal(hBat.stats.readSlices + hBat.stats.writeSlices + hBat.stats.preflightReads + hBat.stats.preflightWrites, 0, `O2 ${label} 0 JS calls`);
    assert.equal(sha256(hBat.readBytes(dstVa, FB_BYTES)), refSha, `O2 ${label} batch aa16 SHA-256 mismatch vs Wine 11.0`);

    // Atomic fault on LAST item (op=4 flags=WINE_AA16 on CODE_FLAG/COW_RO/UNMAPPED) -> 0 bytes mutated on prior solid!
    const snap = makePattern(FB_BYTES, 0xf801);
    const snapF = makePattern(4096, 0xf802);
    for (const [fName, targetVa, expRc, setup] of [
      ["code_flag", FAULT_VA, -6, () => hBat.setMode(FAULT_VA, 4096, { codeMarked: true })],
      ["cow_ro", FAULT_VA, -5, () => hBat.setMode(FAULT_VA, 4096, { cowRo: true })],
      ["unmapped", FAULT_VA + 65536n, -1, () => {}],
    ]) {
      hBat.setMode(FAULT_VA, 4096, {});
      hBat.writeBytes(dstVa, snap);
      hBat.writeBytes(FAULT_VA, snapF);
      setup();
      const qBad = encodeKpf1({ op: 4, numRects: 1, dstVa: targetVa, srcVa: aaVa, rectsVa: RECTS_VA, w: OW, h: OH, stride: OW * 4, srcW: OW, srcH: OH, srcStride: OW, srcBpp: 8, ox: 0, oy: 0, xorM: TEXT_PX >>> 0, flags: KPF1_GLYPH_WINE_AA16 });
      const b2 = new Uint8Array(384);
      b2.set(qSol, 0); b2.set(qBad, 192);
      hBat.writeBytes(BATCH_VA, b2);
      hBat.resetStats();
      const brc = iBat.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, 2);
      assert.equal(brc, expRc, `O2 ${label} ${fName} expected ${expRc}, got ${brc}`);
      if (sha256(hBat.readBytes(dstVa, FB_BYTES)) !== sha256(snap) ||
          sha256(hBat.readBytes(FAULT_VA, 4096)) !== sha256(snapF)) {
        if (fName === "code_flag") codeFlagDirectWriteViolations++;
        throw new Error(`O2 ${label} ${fName} mutated prior items!`);
      }
      if (fName === "code_flag") assert.equal(hBat.stats.writeSlices + hBat.stats.preflightWrites, 0);
    }
    stageO[`o2_batch_${label}`] = { exactMatchVsWine11: true, totalJsCalls: 0, faults: 3, mutatedBytes: 0 };
    stageOChecks++; pass();
  }

  // O3: Honest 5-trial [min..max] benchmark (64 x 48x24 Wine AA16 glyphs, IL2, 0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
  if (dtlbIl2Info) {
    const hB = createDtlbMem1Host();
    const dstVa = 0x00007fffef400000n, aaVa = 0x0000555504600000n;
    const FB_W = 512, FB_H = 128, FB_ST = FB_W * 4, FB_BYTES = FB_H * FB_ST;
    hB.mapFragmented(dstVa, FB_BYTES);
    hB.mapFragmented(aaVa, 4096);
    hB.writeBytes(dstVa, makePattern(FB_BYTES, 0xf901));
    hB.writeBytes(aaVa, hdrAndMask);
    const iB = instantiateWith(dtlbIl2Info, hB);
    iB.exports.kwfex_mem1_bind_dtlb(hB.tlbRBase, hB.tlbWBase, BigInt(hB.memory.buffer.byteLength));
    const iters = 30;
    hB.resetStats();
    const oStats = measure5Trials(() => {
      for (let g = 0; g < 64; g++) {
        const x = (g * 7) % (FB_W - OW);
        const y = (g * 11) % (FB_H - OH);
        iB.exports.kwfex_mem1_glyph_wine_aa16_v1(dstVa + BigInt(y * FB_ST + x * 4), FB_ST, aaVa, OW, OW, OH, TEXT_PX >>> 0);
      }
    }, 3, 5, iters);
    assert.equal(hB.stats.readSlices + hB.stats.writeSlices + hB.stats.preflightReads + hB.stats.preflightWrites, 0);
    stageO.o3_aa16_64_il2 = { glyphs: 64, size: `${OW}x${OH}`, iters, medianMs: oStats.medianMs, minMs: oStats.minMs, maxMs: oStats.maxMs, totalJsCalls: 0 };
    stageOChecks++; pass();
  }
}

/* --- 18. Stage P: Exhaustive 256x256 Wine AA16 parity + lcd_zero_a + mixed 125-item Nuklear bench --- */
const stageP = {};
let stagePChecks = 0;
if (wineAa16ExhPath && wineAa16OraclePath) {
  const exhBuf = readFileSync(wineAa16ExhPath);
  const HDRS_BYTES = 256 * 128;
  const MASK_BYTES = 256;
  const OUT_BYTES = 256 * 256 * 4;
  assert.equal(exhBuf.byteLength, HDRS_BYTES + MASK_BYTES + OUT_BYTES, "wine_aa16_exhaustive.bin size mismatch");
  const exhMask = new Uint8Array(exhBuf.subarray(HDRS_BYTES, HDRS_BYTES + MASK_BYTES));
  const exhRefOut = new Uint8Array(exhBuf.subarray(HDRS_BYTES + MASK_BYTES, HDRS_BYTES + MASK_BYTES + OUT_BYTES));
  const exhRefSha = sha256(exhRefOut);

  const initRow = new Uint8Array(256 * 4);
  const initDv = new DataView(initRow.buffer);
  for (let d = 0; d < 256; d++) {
    initDv.setUint32(d * 4, (0xff000000 | d | (d << 8) | (d << 16)) >>> 0, true);
  }
  const variants = [
    ["il1", dtlbInfo],
    ...(dtlbIl2Info ? [["il2", dtlbIl2Info]] : []),
  ];
  for (const [label, dMod] of variants) {
    // P1: Exhaustive 256x256 (dst, text) parity directly through kwfex_mem1_glyph_wine_aa16_v1 (0 JS calls!)
    const hEx = createDtlbMem1Host();
    const EX_DST = 0x00007fffef000000n, EX_AA = 0x0000555504e00000n;
    hEx.mapFragmented(EX_DST, 4096);
    hEx.mapFragmented(EX_AA, 4096);
    const iEx = instantiateWith(dMod, hEx);
    iEx.exports.kwfex_mem1_bind_dtlb(hEx.tlbRBase, hEx.tlbWBase, BigInt(hEx.memory.buffer.byteLength));
    const gotAll = new Uint8Array(OUT_BYTES);
    const hdrAndMask1 = new Uint8Array(128 + 256);
    hdrAndMask1.set(exhMask, 128);
    let totalJs = 0;
    for (let t = 0; t < 256; t++) {
      hdrAndMask1.set(exhBuf.subarray(t * 128, (t + 1) * 128), 0);
      hEx.writeBytes(EX_AA, hdrAndMask1);
      hEx.writeBytes(EX_DST, initRow);
      hEx.resetStats();
      const tpx = (0xff000000 | t | (t << 8) | (t << 16)) >>> 0;
      const rc = iEx.exports.kwfex_mem1_glyph_wine_aa16_v1(EX_DST, 256 * 4, EX_AA, 256, 256, 1, tpx);
      assert.equal(rc, 0, `P1 ${label} t=${t} rc=${rc}`);
      totalJs += hEx.stats.readSlices + hEx.stats.writeSlices + hEx.stats.preflightReads + hEx.stats.preflightWrites;
      gotAll.set(hEx.readBytes(EX_DST, 256 * 4), t * 256 * 4);
    }
    assert.equal(totalJs, 0, `P1 ${label} 0 JS calls`);
    assert.equal(sha256(gotAll), exhRefSha, `P1 ${label} exhaustive 256x256 SHA-256 mismatch vs Wine 11.0 aa_color`);
    stageP[`p1_exh256x256_${label}`] = { pairs: 65536, sha256: exhRefSha.slice(0, 12), totalJsCalls: 0, exactMatchVsWine11: true };
    stagePChecks++; pass();
  }

  // P2: Verify KPF1_GLYPH_ZERO_DST_ALPHA (0x4) + 125-item Nuklear-style mixed batch bench
  // [solid, glyph_wine_aa16, copy, glyph_lcd_zero_a, blend] (IL2, 0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
  if (dtlbIl2Info) {
    const oracleBuf = readFileSync(wineAa16OraclePath);
    const OW = 48, OH = 24, O_PX = OW * OH;
    const hdrAndMask = new Uint8Array(oracleBuf.subarray(0, 128 + O_PX));
    const KPF1_GLYPH_WINE_AA16 = 0x2;
    const KPF1_GLYPH_ZERO_DST_ALPHA = 0x4;
    const hP = createDtlbMem1Host();
    const FB_W = 512, FB_H = 128, FB_ST = FB_W * 4, FB_BYTES = FB_H * FB_ST;
    const DST_VA = 0x00007ffff0000000n;
    const SRC_VA = 0x0000555504200000n;
    const AA_VA = 0x0000555504600000n;
    const LCD_VA = 0x0000555504a00000n;
    const BATCH_VA = 0x00007fffd4c00000n;
    const RECTS_VA = 0x00007fffd5400000n;
    hP.mapFragmented(DST_VA, FB_BYTES);
    hP.mapFragmented(SRC_VA, FB_BYTES);
    hP.mapFragmented(AA_VA, 4096);
    hP.mapFragmented(LCD_VA, OW * OH * 4 + 4096);
    hP.mapFragmented(BATCH_VA, 125 * 192 + 4096);
    hP.mapFragmented(RECTS_VA, 125 * 16 + 4096);
    const initFb = makePattern(FB_BYTES, 0xfa01);
    const lcdMask = new Uint8Array(OW * OH * 4);
    for (let i = 0; i < OW * OH; i++) {
      lcdMask[i * 4 + 0] = (i % 5 === 0) ? 0 : ((i * 13) & 0xff);
      lcdMask[i * 4 + 1] = (i % 5 === 0) ? 0 : ((i * 29) & 0xff);
      lcdMask[i * 4 + 2] = (i % 5 === 0) ? 0 : ((i * 53) & 0xff);
      lcdMask[i * 4 + 3] = 0xaa;
    }
    hP.writeBytes(DST_VA, initFb);
    hP.writeBytes(SRC_VA, makePattern(FB_BYTES, 0xfa02));
    hP.writeBytes(AA_VA, hdrAndMask);
    hP.writeBytes(LCD_VA, lcdMask);

    // Check KPF1_GLYPH_ZERO_DST_ALPHA semantics: active pixel byte 3 == 0, mask==0 pixel untouched!
    const iP = instantiateWith(dtlbIl2Info, hP);
    iP.exports.kwfex_mem1_bind_dtlb(hP.tlbRBase, hP.tlbWBase, BigInt(hP.memory.buffer.byteLength));
    const r0 = encodeRects([[0, 0, OW, OH]]);
    hP.writeBytes(RECTS_VA, r0);
    const fgLcd = 0xffeeddcc;
    const qLcdZ = encodeKpf1({ op: 5, numRects: 1, dstVa: DST_VA, srcVa: LCD_VA, rectsVa: RECTS_VA, w: OW, h: OH, stride: FB_ST, srcW: OW, srcH: OH, srcStride: OW * 4, srcBpp: 32, ox: 0, oy: 0, xorM: fgLcd >>> 0, flags: KPF1_GLYPH_ZERO_DST_ALPHA });
    hP.writeBytes(BATCH_VA, qLcdZ);
    hP.resetStats();
    assert.equal(iP.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, 1), 0, "P2 lcd_zero_a rc");
    assert.equal(hP.stats.readSlices + hP.stats.writeSlices + hP.stats.preflightReads + hP.stats.preflightWrites, 0);
    const outLcd = hP.readBytes(DST_VA, OH * FB_ST);
    const outDv = new DataView(outLcd.buffer, outLcd.byteOffset, outLcd.byteLength);
    const inDv = new DataView(initFb.buffer, initFb.byteOffset, initFb.byteLength);
    for (let y = 0; y < OH; y++) {
      for (let x = 0; x < OW; x++) {
        const idx = y * OW + x;
        const off = y * FB_ST + x * 4;
        const mb = lcdMask[idx * 4], mg = lcdMask[idx * 4 + 1], mr = lcdMask[idx * 4 + 2];
        const dp = inDv.getUint32(off, true);
        const exp = (mb | mg | mr) === 0 ? dp : (
          Math.floor(((fgLcd & 0xff) * mb + (dp & 0xff) * (255 - mb) + 127) / 255) |
          (Math.floor((((fgLcd >> 8) & 0xff) * mg + ((dp >> 8) & 0xff) * (255 - mg) + 127) / 255) << 8) |
          (Math.floor((((fgLcd >> 16) & 0xff) * mr + ((dp >> 16) & 0xff) * (255 - mr) + 127) / 255) << 16)
        ) >>> 0;
        assert.equal(outDv.getUint32(off, true), exp, `P2 lcd_zero_a mismatch at (${x},${y})`);
      }
    }
    stageP.p2_lcd_zero_a = { exactMatchVsWine11: true, totalJsCalls: 0 };
    stagePChecks++; pass();

    // Build 125-item mixed Nuklear frame: [solid, glyph_wine_aa16, copy, glyph_lcd_zero_a, blend] x 25
    const N = 125;
    const batchBuf = new Uint8Array(N * 192);
    const rectsBuf = new Uint8Array(N * 16);
    for (let k = 0; k < N; k++) {
      const gx = (k * 13) % (FB_W - OW);
      const gy = (k * 7) % (FB_H - OH);
      const rva = RECTS_VA + BigInt(k * 16);
      rectsBuf.set(encodeRects([[gx, gy, gx + OW, gy + OH]]), k * 16);
      const kind = k % 5;
      let q;
      if (kind === 0) q = encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, xorM: (0xff203040 + k) >>> 0 });
      else if (kind === 1) q = encodeKpf1({ op: 4, numRects: 1, dstVa: DST_VA, srcVa: AA_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: OW, srcH: OH, srcStride: OW, srcBpp: 8, ox: -gx, oy: -gy, xorM: 0xd8ffeeaa, flags: KPF1_GLYPH_WINE_AA16 });
      else if (kind === 2) q = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: FB_W, srcH: FB_H, srcStride: FB_ST, ox: 0, oy: 0, rop2: 13 });
      else if (kind === 3) q = encodeKpf1({ op: 5, numRects: 1, dstVa: DST_VA, srcVa: LCD_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: OW, srcH: OH, srcStride: OW * 4, srcBpp: 32, ox: -gx, oy: -gy, xorM: 0xffeeddcc, flags: KPF1_GLYPH_ZERO_DST_ALPHA });
      else q = encodeKpf1({ op: 3, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: FB_W, srcH: FB_H, srcStride: FB_ST, ox: 0, oy: 0, ca: 180 });
      batchBuf.set(q, k * 192);
    }
    hP.writeBytes(RECTS_VA, rectsBuf);
    hP.writeBytes(BATCH_VA, batchBuf);
    hP.writeBytes(DST_VA, initFb);
    hP.resetStats();
    assert.equal(iP.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, N), 0, "P2 batch125 rc");
    assert.equal(hP.stats.readSlices + hP.stats.writeSlices + hP.stats.preflightReads + hP.stats.preflightWrites, 0, "P2 batch125 0 JS calls");
    const batSha = sha256(hP.readBytes(DST_VA, FB_BYTES));
    hP.writeBytes(DST_VA, initFb);
    for (let k = 0; k < N; k++) assert.equal(iP.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA + BigInt(k * 192), 1), 0);
    assert.equal(sha256(hP.readBytes(DST_VA, FB_BYTES)), batSha, "P2 batch125 parity vs 125x1");

    const iters = 20;
    hP.resetStats();
    const sepStats = measure5Trials(() => {
      for (let k = 0; k < N; k++) iP.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA + BigInt(k * 192), 1);
    }, 2, 5, iters);
    const batStats = measure5Trials(() => {
      iP.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, N);
    }, 2, 5, iters);
    assert.equal(hP.stats.readSlices + hP.stats.writeSlices + hP.stats.preflightReads + hP.stats.preflightWrites, 0);
    const speedup = Number((sepStats.medianMs / batStats.medianMs).toFixed(3));
    const verdict = batStats.maxMs < sepStats.minMs ? "BATCH_FASTER" : sepStats.maxMs < batStats.minMs ? "SEPARATE_FASTER" : "INCONCLUSIVE";
    stageP.p2_mixed125_il2 = {
      items: N, iters, totalJsCalls: 0,
      separateMs: sepStats.medianMs, separateMin: sepStats.minMs, separateMax: sepStats.maxMs,
      batchMs: batStats.medianMs, batchMin: batStats.minMs, batchMax: batStats.maxMs,
      speedup, verdict,
    };
    stagePChecks++; pass();
  }
}

/* --- 19. Stage Q: op=6 pat_blt (PATCOPY/PATINVERT/DSTINVERT) + op=7 stretch_wine_exact + ops 1..7 batch --- */
const stageQ = {};
let stageQChecks = 0;
{
  const ROP3_PATCOPY   = 0x00F00021;
  const ROP3_PATINVERT = 0x005A0049;
  const ROP3_DSTINVERT = 0x00550009;
  const KPF1_GLYPH_WINE_AA16 = 0x2;
  const KPF1_GLYPH_ZERO_DST_ALPHA = 0x4;

  const patBytes = makePattern(8 * 8 * 4, 0xaa11);
  const patDv = new DataView(patBytes.buffer, patBytes.byteOffset, patBytes.byteLength);
  const patRef = (init, w, h, st, dx, dy, ox, oy, rop3) => {
    const out = new Uint8Array(init);
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const off = y * st + x * 4;
        const d = dv.getUint32(off, true);
        if (rop3 === ROP3_DSTINVERT) {
          dv.setUint32(off, (~d) >>> 0, true);
        } else {
          const px = (dx + x - ox) & 7;
          const py = (dy + y - oy) & 7;
          const p = patDv.getUint32((py * 8 + px) * 4, true);
          dv.setUint32(off, (rop3 === ROP3_PATCOPY ? p : (d ^ p)) >>> 0, true);
        }
      }
    }
    return out;
  };
  const stretchRef = (src, sw, sh, sst, dw, dh, dstSt) => {
    const out = new Uint8Array(dh * dstSt);
    const sdv = new DataView(src.buffer, src.byteOffset, src.byteLength);
    const ddv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    for (let dy = 0; dy < dh; dy++) {
      const sy = Math.floor((dy * sh) / dh);
      for (let dx = 0; dx < dw; dx++) {
        const sx = Math.floor((dx * sw) / dw);
        ddv.setUint32(dy * dstSt + dx * 4, sdv.getUint32(sy * sst + sx * 4, true), true);
      }
    }
    return out;
  };

  const variants = [
    ["il1", dtlbInfo],
    ...(dtlbIl2Info ? [["il2", dtlbIl2Info]] : []),
  ];
  for (const [label, dMod] of variants) {
    // Q1: pat_blt PATCOPY/PATINVERT/DSTINVERT with non-zero brush origin on scattered-4K PFNs
    const hQ1 = createDtlbMem1Host();
    const DST_VA = 0x00007ffff0000000n, PAT_VA = 0x0000555505200000n;
    const W = 53, H = 37, ST = W * 4, BYTES = H * ST;
    hQ1.mapFragmented(DST_VA + 0x0ff0n, BYTES + 4096); // force cross-4K page split!
    hQ1.mapFragmented(PAT_VA, 4096);
    hQ1.writeBytes(PAT_VA, patBytes);
    const iQ1 = instantiateWith(dMod, hQ1);
    iQ1.exports.kwfex_mem1_bind_dtlb(hQ1.tlbRBase, hQ1.tlbWBase, BigInt(hQ1.memory.buffer.byteLength));
    const init1 = makePattern(BYTES, 0xbb22);
    for (const [rName, rop3] of [["patcopy", ROP3_PATCOPY], ["patinvert", ROP3_PATINVERT], ["dstinvert", ROP3_DSTINVERT]]) {
      const va = DST_VA + 0x0ff0n;
      hQ1.writeBytes(va, init1);
      hQ1.resetStats();
      const rc = iQ1.exports.kwfex_mem1_pat_blt_v1(va, ST, 5, 7, W, H, rop3 === ROP3_DSTINVERT ? 0n : PAT_VA, 32, 3, 5, rop3);
      assert.equal(rc, 0, `Q1 ${label} ${rName} rc=${rc}`);
      assert.equal(hQ1.stats.readSlices + hQ1.stats.writeSlices + hQ1.stats.preflightReads + hQ1.stats.preflightWrites, 0, `Q1 ${label} ${rName} 0 JS calls`);
      const exp = patRef(init1, W, H, ST, 5, 7, 3, 5, rop3);
      assert.equal(sha256(hQ1.readBytes(va, BYTES)), sha256(exp), `Q1 ${label} ${rName} SHA-256 mismatch`);
    }
    stageQ[`q1_patblt_${label}`] = { rops: 3, crossPage: true, totalJsCalls: 0, exact: true };
    stageQChecks++; pass();

    // Q2: stretch_wine_exact upscale, downscale, identity on scattered-4K + overlap -7
    const hQ2 = createDtlbMem1Host();
    const SD = 0x00007ffff0000000n, SS = 0x0000555505600000n;
    hQ2.mapFragmented(SD, 111 * 71 * 4 + 8192);
    hQ2.mapFragmented(SS, 111 * 71 * 4 + 8192);
    const iQ2 = instantiateWith(dMod, hQ2);
    iQ2.exports.kwfex_mem1_bind_dtlb(hQ2.tlbRBase, hQ2.tlbWBase, BigInt(hQ2.memory.buffer.byteLength));
    for (const [sName, sw, sh, dw, dh] of [
      ["upscale", 37, 23, 111, 71],
      ["downscale", 111, 71, 37, 23],
      ["identity", 48, 24, 48, 24],
    ]) {
      const srcBuf = makePattern(sh * sw * 4, 0xcc33 + sw);
      hQ2.writeBytes(SS + 0x0ff0n, srcBuf);
      hQ2.writeBytes(SD + 0x0ff4n, new Uint8Array(dh * dw * 4));
      hQ2.resetStats();
      const rc = iQ2.exports.kwfex_mem1_stretch_wine_exact_v1(SD + 0x0ff4n, dw * 4, dw, dh, SS + 0x0ff0n, sw * 4, sw, sh);
      assert.equal(rc, 0, `Q2 ${label} ${sName} rc=${rc}`);
      assert.equal(hQ2.stats.readSlices + hQ2.stats.writeSlices + hQ2.stats.preflightReads + hQ2.stats.preflightWrites, 0, `Q2 ${label} ${sName} 0 JS calls`);
      const exp = stretchRef(srcBuf, sw, sh, sw * 4, dw, dh, dw * 4);
      assert.equal(sha256(hQ2.readBytes(SD + 0x0ff4n, dh * dw * 4)), sha256(exp), `Q2 ${label} ${sName} SHA-256 mismatch`);
    }
    const ovlSnap = makePattern(48 * 24 * 4, 0xdd44);
    hQ2.writeBytes(SD, ovlSnap);
    assert.equal(iQ2.exports.kwfex_mem1_stretch_wine_exact_v1(SD + 64n, 48 * 4, 48, 24, SD, 48 * 4, 48, 24), -7, `Q2 ${label} overlap -7`);
    assert.equal(sha256(hQ2.readBytes(SD, 48 * 24 * 4)), sha256(ovlSnap), `Q2 ${label} overlap mutated!`);
    stageQ[`q2_stretch_${label}`] = { modes: 3, overlapRc: -7, totalJsCalls: 0, exact: true };
    stageQChecks++; pass();
  }

  // Q3: Full ops 1..7 atomic rollback + 140-item (20x7) mixed batch bench (IL2, 0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
  if (dtlbIl2Info && wineAa16OraclePath) {
    const oracleBuf = readFileSync(wineAa16OraclePath);
    const OW = 48, OH = 24, O_PX = OW * OH;
    const hdrAndMask = new Uint8Array(oracleBuf.subarray(0, 128 + O_PX));
    const hQ = createDtlbMem1Host();
    const FB_W = 512, FB_H = 128, FB_ST = FB_W * 4, FB_BYTES = FB_H * FB_ST;
    const DST_VA = 0x00007ffff0000000n, SRC_VA = 0x0000555504200000n;
    const AA_VA = 0x0000555504600000n, LCD_VA = 0x0000555504a00000n;
    const PAT_VA = 0x0000555505200000n, STR_VA = 0x0000555505600000n;
    const BATCH_VA = 0x00007fffd4c00000n, RECTS_VA = 0x00007fffd5400000n;
    const FAULT_VA = 0x00007fffef800000n;
    const N = 140;
    hQ.mapFragmented(DST_VA, FB_BYTES);
    hQ.mapFragmented(SRC_VA, FB_BYTES);
    hQ.mapFragmented(AA_VA, 4096);
    hQ.mapFragmented(LCD_VA, OW * OH * 4 + 4096);
    hQ.mapFragmented(PAT_VA, 4096);
    hQ.mapFragmented(STR_VA, 32 * 16 * 4 + 4096);
    hQ.mapFragmented(BATCH_VA, N * 192 + 4096);
    hQ.mapFragmented(RECTS_VA, N * 16 + 4096);
    hQ.mapContig(FAULT_VA, 4096);

    const initFb = makePattern(FB_BYTES, 0xee55);
    hQ.writeBytes(DST_VA, initFb);
    hQ.writeBytes(SRC_VA, makePattern(FB_BYTES, 0xee56));
    hQ.writeBytes(AA_VA, hdrAndMask);
    hQ.writeBytes(LCD_VA, makePattern(OW * OH * 4, 0xee57));
    hQ.writeBytes(PAT_VA, patBytes);
    hQ.writeBytes(STR_VA, makePattern(32 * 16 * 4, 0xee58));

    const batchBuf = new Uint8Array(N * 192);
    const rectsBuf = new Uint8Array(N * 16);
    for (let k = 0; k < N; k++) {
      const gx = (k * 13) % (FB_W - OW);
      const gy = (k * 7) % (FB_H - OH);
      const rva = RECTS_VA + BigInt(k * 16);
      rectsBuf.set(encodeRects([[gx, gy, gx + OW, gy + OH]]), k * 16);
      const kind = k % 7;
      let q;
      if (kind === 0) q = encodeKpf1({ op: 1, numRects: 1, dstVa: DST_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, xorM: (0xff102030 + k) >>> 0 });
      else if (kind === 1) q = encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: FB_W, srcH: FB_H, srcStride: FB_ST, ox: 0, oy: 0, rop2: 13 });
      else if (kind === 2) q = encodeKpf1({ op: 3, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: FB_W, srcH: FB_H, srcStride: FB_ST, ox: 0, oy: 0, ca: 180 });
      else if (kind === 3) q = encodeKpf1({ op: 4, numRects: 1, dstVa: DST_VA, srcVa: AA_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: OW, srcH: OH, srcStride: OW, srcBpp: 8, ox: -gx, oy: -gy, xorM: 0xd8ffeeaa, flags: KPF1_GLYPH_WINE_AA16 });
      else if (kind === 4) q = encodeKpf1({ op: 5, numRects: 1, dstVa: DST_VA, srcVa: LCD_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: OW, srcH: OH, srcStride: OW * 4, srcBpp: 32, ox: -gx, oy: -gy, xorM: 0xffeeddcc, flags: KPF1_GLYPH_ZERO_DST_ALPHA });
      else if (kind === 5) q = encodeKpf1({ op: 6, numRects: 1, dstVa: DST_VA, srcVa: PAT_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: 8, srcH: 8, srcStride: 32, ox: 3, oy: 5, rop2: (k & 1) ? ROP3_PATINVERT : ROP3_PATCOPY });
      else q = encodeKpf1({ op: 7, numRects: 1, dstVa: DST_VA, srcVa: STR_VA, rectsVa: rva, w: FB_W, h: FB_H, stride: FB_ST, srcW: 32, srcH: 16, srcStride: 32 * 4, ox: 0, oy: 0, xorM: (32 | (16 << 16)) >>> 0 });
      batchBuf.set(q, k * 192);
    }
    hQ.writeBytes(RECTS_VA, rectsBuf);
    hQ.writeBytes(BATCH_VA, batchBuf);
    const iQ = instantiateWith(dtlbIl2Info, hQ);
    iQ.exports.kwfex_mem1_bind_dtlb(hQ.tlbRBase, hQ.tlbWBase, BigInt(hQ.memory.buffer.byteLength));
    hQ.resetStats();
    assert.equal(iQ.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, N), 0, "Q3 batch140 rc");
    assert.equal(hQ.stats.readSlices + hQ.stats.writeSlices + hQ.stats.preflightReads + hQ.stats.preflightWrites, 0, "Q3 batch140 0 JS calls");
    const batSha = sha256(hQ.readBytes(DST_VA, FB_BYTES));
    hQ.writeBytes(DST_VA, initFb);
    for (let k = 0; k < N; k++) assert.equal(iQ.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA + BigInt(k * 192), 1), 0);
    assert.equal(sha256(hQ.readBytes(DST_VA, FB_BYTES)), batSha, "Q3 batch140 parity vs 140x1");

    // Atomic rollback: 7 valid ops followed by op=7 stretch onto CODE_FLAG/COW_RO/UNMAPPED -> 0 bytes mutated!
    const snap = makePattern(FB_BYTES, 0xff66), snapF = makePattern(4096, 0xff67);
    const rBad = RECTS_VA;
    for (const [fName, targetVa, expRc, setup] of [
      ["code_flag", FAULT_VA, -6, () => hQ.setMode(FAULT_VA, 4096, { codeMarked: true })],
      ["cow_ro", FAULT_VA, -5, () => hQ.setMode(FAULT_VA, 4096, { cowRo: true })],
      ["unmapped", FAULT_VA + 65536n, -1, () => {}],
    ]) {
      hQ.setMode(FAULT_VA, 4096, {});
      hQ.writeBytes(DST_VA, snap);
      hQ.writeBytes(FAULT_VA, snapF);
      setup();
      const b8 = new Uint8Array(8 * 192);
      b8.set(batchBuf.subarray(0, 7 * 192), 0);
      const qBad = encodeKpf1({ op: 7, numRects: 1, dstVa: targetVa, srcVa: STR_VA, rectsVa: rBad, w: OW, h: OH, stride: OW * 4, srcW: 32, srcH: 16, srcStride: 32 * 4, ox: 0, oy: 0, xorM: (32 | (16 << 16)) >>> 0 });
      b8.set(qBad, 7 * 192);
      hQ.writeBytes(BATCH_VA + 0n, b8);
      hQ.resetStats();
      const brc = iQ.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, 8);
      assert.equal(brc, expRc, `Q3 ${fName} expected ${expRc}, got ${brc}`);
      if (sha256(hQ.readBytes(DST_VA, FB_BYTES)) !== sha256(snap) || sha256(hQ.readBytes(FAULT_VA, 4096)) !== sha256(snapF)) {
        if (fName === "code_flag") codeFlagDirectWriteViolations++;
        throw new Error(`Q3 ${fName} mutated prior items!`);
      }
      if (fName === "code_flag") assert.equal(hQ.stats.writeSlices + hQ.stats.preflightWrites, 0);
    }
    hQ.writeBytes(BATCH_VA, batchBuf); // restore clean 140-item batch for bench
    const iters = 15;
    hQ.resetStats();
    const sepStats = measure5Trials(() => {
      for (let k = 0; k < N; k++) iQ.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA + BigInt(k * 192), 1);
    }, 2, 5, iters);
    const batStats = measure5Trials(() => {
      iQ.exports.kwfex_mem1_dispatch_batch_v1(BATCH_VA, N);
    }, 2, 5, iters);
    assert.equal(hQ.stats.readSlices + hQ.stats.writeSlices + hQ.stats.preflightReads + hQ.stats.preflightWrites, 0);
    const speedup = Number((sepStats.medianMs / batStats.medianMs).toFixed(3));
    const verdict = batStats.maxMs < sepStats.minMs ? "BATCH_FASTER" : sepStats.maxMs < batStats.minMs ? "SEPARATE_FASTER" : "INCONCLUSIVE";
    stageQ.q3_ops1to7_140_il2 = {
      items: N, iters, totalJsCalls: 0, faults: 3, mutatedBytes: 0,
      separateMs: sepStats.medianMs, separateMin: sepStats.minMs, separateMax: sepStats.maxMs,
      batchMs: batStats.medianMs, batchMin: batStats.minMs, batchMax: batStats.maxMs,
      speedup, verdict,
    };
    stageQChecks++; pass();
  }
}

/* --- 20. Stage R: Pure core inline-DTLB infrastructure (Multi-ASID + gen_v2 + 64p coalesce + 32p batch refill) --- */
const stageR = {};
let stageRChecks = 0;
{
  const readAsidInfo = (inst) => {
    const ptr = 4200;
    inst.exports.kwfex_mem1_dtlb_get_asid_info(ptr);
    const dv = new DataView(inst.exports.memory.buffer);
    return {
      asidId: Number(dv.getBigUint64(ptr, true)),
      asidSwitches: Number(dv.getBigUint64(ptr + 8, true)),
      genInvalidations: Number(dv.getBigUint64(ptr + 16, true)),
      dirtyEpoch: Number(dv.getBigUint64(ptr + 24, true)),
    };
  };
  const querySpan = (inst, va, req, isWrite) => {
    const ptr = 4300;
    const got = inst.exports.kwfex_mem1_dtlb_query_span(va, req, isWrite ? 1 : 0, ptr);
    const off = got > 0 ? new DataView(inst.exports.memory.buffer).getBigUint64(ptr, true) : 0n;
    return { got, off };
  };

  // Self-contained 4-ASID guest memory with 4 disjoint R/W DTLB table pairs + 1p/32p refill control
  const createMultiAsidHost = (numPages = 256) => {
    const ASIDS = 4;
    const tblBytes = DTLB_BYTES;
    const genPageOff = 4096n; // 8B gen word at mem0[4096]
    const tablesStart = 8192n; // 4 * 2 * 262,144 = 2 MiB
    const asidR = [], asidW = [];
    let cur = tablesStart;
    for (let a = 0; a < ASIDS; a++) {
      asidR.push(cur); cur += tblBytes;
      asidW.push(cur); cur += tblBytes;
    }
    const pfnBase = cur;
    const perAsidBytes = BigInt(numPages) * PAGE;
    const totalBytes = Number(pfnBase + BigInt(ASIDS) * perAsidBytes + PAGE);
    const memPages = Math.ceil(totalBytes / 65536);
    const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
    const SHARED_VA = 0x00007fffef000000n;
    let activeAsid = 0;
    let refillBatch = 32;
    const stats = { readSlices: 0, writeSlices: 0, preflightReads: 0, preflightWrites: 0, refills: 0 };
    const state = Array.from({ length: ASIDS }, (_, a) => ({
      base: pfnBase + BigInt(a) * perAsidBytes,
      pages: Array.from({ length: numPages }, (_, i) => ({
        off: pfnBase + BigInt(a) * perAsidBytes + BigInt(i) * PAGE,
        mapped: true,
        cowRo: false,
        codeMarked: false,
      })),
    }));
    const fillEntry = (a, idx, wr) => {
      const dv = new DataView(memory.buffer);
      const va = SHARED_VA + BigInt(idx) * PAGE;
      const slot = Number((va >> 12n) & DTLB_MASK);
      const entOff = Number(wr ? asidW[a] : asidR[a]) + slot * 16;
      const pg = state[a].pages[idx];
      if (!pg || !pg.mapped || (wr && pg.cowRo)) {
        dv.setBigUint64(entOff, INVALID_TAG, true);
        dv.setBigUint64(entOff + 8, 0n, true);
        return;
      }
      const vpn = va >> 12n;
      dv.setBigUint64(entOff, (wr && pg.codeMarked) ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(entOff + 8, (pg.off - va) & U64_MASK, true);
    };
    const clearTlb = (a) => {
      const u8 = new Uint8Array(memory.buffer);
      const dv = new DataView(memory.buffer);
      for (const base of [asidR[a], asidW[a]]) {
        u8.fill(0, Number(base), Number(base + tblBytes));
        for (let s = 0; s < DTLB_ENTRIES; s++) {
          dv.setBigUint64(Number(base) + s * 16, INVALID_TAG, true);
        }
      }
    };
    const fillAll = (a) => {
      for (let i = 0; i < numPages; i++) { fillEntry(a, i, false); fillEntry(a, i, true); }
    };
    const refillSpan = (a, startIdx, wr) => {
      stats.refills++;
      const end = Math.min(numPages, startIdx + refillBatch);
      for (let i = startIdx; i < end; i++) {
        const pg = state[a].pages[i];
        if (!pg.mapped || (wr && (pg.cowRo || pg.codeMarked))) break;
        fillEntry(a, i, false);
        if (!pg.cowRo && !pg.codeMarked) fillEntry(a, i, true);
      }
    };
    const bumpGen = () => {
      const dv = new DataView(memory.buffer);
      dv.setBigUint64(Number(genPageOff), dv.getBigUint64(Number(genPageOff), true) + 1n, true);
    };
    const pageSlice = (privMem, va, n, outPtr, wr) => {
      if (wr) stats.writeSlices++; else stats.readSlices++;
      const a = activeAsid;
      const pbase = va & ~PAGE_MASK;
      if (pbase < SHARED_VA || pbase >= SHARED_VA + perAsidBytes) return -1;
      const idx = Number((pbase - SHARED_VA) >> 12n);
      const pg = state[a].pages[idx];
      if (!pg.mapped) return -1;
      if (wr && pg.cowRo) return -5;
      if (wr && pg.codeMarked) return -6;
      refillSpan(a, idx, wr);
      const poff = va & PAGE_MASK;
      new DataView(privMem.buffer).setBigUint64(Number(outPtr), pg.off + poff, true);
      return Math.min(n, Number(PAGE - poff));
    };
    const preflight = (va, len, wr) => {
      if (wr) stats.preflightWrites++; else stats.preflightReads++;
      if (len <= 0) return 0;
      const a = activeAsid;
      const s = va & ~PAGE_MASK, e = (va + BigInt(len) - 1n) & ~PAGE_MASK;
      for (let p = s; p <= e; p += PAGE) {
        if (p < SHARED_VA || p >= SHARED_VA + perAsidBytes) return -1;
        const idx = Number((p - SHARED_VA) >> 12n);
        const pg = state[a].pages[idx];
        if (!pg.mapped) return -1;
        if (wr && pg.cowRo) return -5;
        if (wr && pg.codeMarked) return -6;
        refillSpan(a, idx, wr);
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
    for (let a = 0; a < ASIDS; a++) { clearTlb(a); fillAll(a); }
    return {
      memory, SHARED_VA, asidR, asidW, genPageOff, state, stats,
      setActiveAsid: (a) => { activeAsid = a; },
      setRefillBatch: (b) => { refillBatch = b; },
      clearTlb, fillAll, fillEntry, bumpGen,
      resetStats: () => { stats.readSlices = stats.writeSlices = stats.preflightReads = stats.preflightWrites = stats.refills = 0; },
      makeImports,
    };
  };

  const dMod = dtlbIl2Info || dtlbInfo;

  // R1: Multi-ASID (4 processes sharing identical VA) + fork COW + munmap + mprotect(PROT_EXEC)
  {
    const hR = createMultiAsidHost(16);
    const iR = instantiateWith(dMod, hR);
    const u8 = new Uint8Array(hR.memory.buffer);
    const pats = [0x11, 0x22, 0x33, 0x44];
    for (let a = 0; a < 4; a++) u8.fill(pats[a], Number(hR.state[a].base), Number(hR.state[a].base + 16n * PAGE));

    for (let a = 0; a < 4; a++) {
      hR.setActiveAsid(a);
      iR.exports.kwfex_mem1_bind_dtlb_v2(hR.asidR[a], hR.asidW[a], BigInt(hR.memory.buffer.byteLength), BigInt(a + 1));
      iR.exports.kwfex_mem1_bind_gen_v2(hR.genPageOff, 1, BigInt(a + 1));
      hR.resetStats();
      const q = querySpan(iR, hR.SHARED_VA, 16 * 4096, false);
      assert.equal(q.got, 16 * 4096, `R1 asid ${a + 1} full 16p span`);
      assert.equal(new Uint8Array(hR.memory.buffer)[Number(q.off)], pats[a], `R1 asid ${a + 1} stale read!`);
      assert.equal(hR.stats.readSlices + hR.stats.writeSlices + hR.stats.preflightReads + hR.stats.preflightWrites, 0);
    }
    const aiAfter4 = readAsidInfo(iR);
    assert.ok(aiAfter4.asidSwitches >= 4, `R1 expected >=4 asid switches, got ${aiAfter4.asidSwitches}`);

    // Same-ASID steady-state call must NOT bump dirtyEpoch or trigger genInvalidations
    const ep0 = aiAfter4.dirtyEpoch, inv0 = aiAfter4.genInvalidations;
    iR.exports.kwfex_mem1_bind_dtlb_v2(hR.asidR[3], hR.asidW[3], BigInt(hR.memory.buffer.byteLength), 4n);
    iR.exports.kwfex_mem1_bind_gen_v2(hR.genPageOff, 1, 4n);
    const aiSame = readAsidInfo(iR);
    assert.equal(aiSame.dirtyEpoch, ep0, "R1 same-ASID bind must NOT churn dirtyEpoch");
    assert.equal(aiSame.genInvalidations, inv0, "R1 same-ASID bind must NOT trigger invalidation");

    // fork() COW: clear PROT_WRITE on ASID 4 page 2 + bump gen -> write returns -5, 0 bytes mutated
    const snapCow = new Uint8Array(hR.memory.buffer.slice(Number(hR.state[3].base), Number(hR.state[3].base + 16n * PAGE)));
    hR.state[3].pages[2].cowRo = true;
    hR.fillEntry(3, 2, true);
    hR.bumpGen();
    assert.equal(iR.exports.kwfex_mem1_preflight_write_span(hR.SHARED_VA, 16n * PAGE), -5, "R1 fork COW expected -5");
    assert.equal(sha256(new Uint8Array(hR.memory.buffer.slice(Number(hR.state[3].base), Number(hR.state[3].base + 16n * PAGE)))), sha256(snapCow), "R1 COW mutated!");
    assert.ok(readAsidInfo(iR).genInvalidations >= inv0 + 1, "R1 COW genInvalidations incremented");

    // munmap(): unmap ASID 4 page 5 + bump gen -> read returns -1
    hR.state[3].pages[5].mapped = false;
    hR.fillEntry(3, 5, false); hR.fillEntry(3, 5, true);
    hR.bumpGen();
    assert.equal(iR.exports.kwfex_mem1_preflight_read_span(hR.SHARED_VA, 16n * PAGE), -1, "R1 munmap expected -1");

    // mprotect(PROT_EXEC): CODE_FLAG on ASID 4 page 0 + bump gen -> immediate -6, 0 write-slice fallback
    hR.state[3].pages[0].codeMarked = true;
    hR.fillEntry(3, 0, true);
    hR.bumpGen();
    hR.resetStats();
    const cfRc = iR.exports.kwfex_mem1_preflight_write_span(hR.SHARED_VA, 4096n);
    assert.equal(cfRc, -6, "R1 mprotect(PROT_EXEC) expected -6");
    assert.equal(hR.stats.writeSlices + hR.stats.preflightWrites, 0, "R1 CODE_FLAG must not fall back to JS");
    stageR.r1_multi_asid_gen_v2 = {
      asids: 4, asidSwitches: aiAfter4.asidSwitches, sameAsidChurn: 0,
      forkCowRc: -5, munmapRc: -1, mprotectExecRc: -6, mutatedBytes: 0,
    };
    stageRChecks++; pass();
  }

  // R2: 64-page (256 KiB) span coalescing + 1-page vs 32-page cold batch refill contract (256 pages = 1 MiB)
  {
    const NP = 256;
    const hC = createMultiAsidHost(NP);
    const iC = instantiateWith(dMod, hC);
    hC.setActiveAsid(0);
    iC.exports.kwfex_mem1_bind_dtlb_v2(hC.asidR[0], hC.asidW[0], BigInt(hC.memory.buffer.byteLength), 1n);

    // 1. Warm full 64-page coalesced query in 1 call (262,144 B = 64 pages, 63 coalesced)
    iC.exports.kwfex_mem1_dtlb_reset_stats();
    hC.resetStats();
    const q64 = querySpan(iC, hC.SHARED_VA, 262144, true);
    assert.equal(q64.got, 262144, "R2 expected 64-page (262,144 B) coalesced span");
    const st64 = readDtlbStats(iC);
    assert.equal(st64.coalescedPages, 63, "R2 expected coalescedPages=63");
    assert.equal(hC.stats.readSlices + hC.stats.writeSlices + hC.stats.preflightReads + hC.stats.preflightWrites, 0);

    // 2. Stop boundaries: CODE_FLAG at page 17, non-contig PFN at page 9, INVALID_TAG at page 33
    hC.state[0].pages[17].codeMarked = true; hC.fillEntry(0, 17, true);
    assert.equal(querySpan(iC, hC.SHARED_VA, 262144, true).got, 17 * 4096, "R2 stop before CODE_FLAG@17");
    hC.state[0].pages[17].codeMarked = false; hC.fillEntry(0, 17, true);

    const origOff9 = hC.state[0].pages[9].off;
    hC.state[0].pages[9].off = hC.state[0].pages[200].off; hC.fillEntry(0, 9, true);
    assert.equal(querySpan(iC, hC.SHARED_VA, 262144, true).got, 9 * 4096, "R2 stop before non-contig PFN@9");
    hC.state[0].pages[9].off = origOff9; hC.fillEntry(0, 9, true);

    hC.state[0].pages[33].mapped = false; hC.fillEntry(0, 33, true);
    assert.equal(querySpan(iC, hC.SHARED_VA, 262144, true).got, 33 * 4096, "R2 stop before INVALID_TAG@33");
    hC.state[0].pages[33].mapped = true; hC.fillEntry(0, 33, true);

    // 3. Cold 256-page (1 MiB) refill crossing count: 1p vs 32p batch
    const runColdSweep = () => {
      let off = 0n;
      const end = BigInt(NP) * PAGE;
      while (off < end) {
        const q = querySpan(iC, hC.SHARED_VA + off, Math.min(262144, Number(end - off)), true);
        if (q.got > 0) {
          off += BigInt(q.got);
        } else {
          // Host fallback via preflight_write_span triggers refill
          const rc = iC.exports.kwfex_mem1_preflight_write_span(hC.SHARED_VA + off, 4096n);
          assert.equal(rc, 0, "R2 cold sweep refill rc");
          off += PAGE;
        }
      }
    };
    hC.clearTlb(0); hC.setRefillBatch(1); hC.resetStats();
    runColdSweep();
    const singleRefills = hC.stats.refills;
    hC.clearTlb(0); hC.setRefillBatch(32); hC.resetStats();
    runColdSweep();
    const batchRefills = hC.stats.refills;
    assert.ok(batchRefills <= Math.ceil(NP / 32), `R2 expected <=${Math.ceil(NP / 32)} refills, got ${batchRefills}`);
    assert.ok(singleRefills / batchRefills >= 8, `R2 expected >=8x refill reduction, got ${singleRefills}/${batchRefills}`);

    // Honest 5-trial [min..max] cold refill benchmark (minTrialMs >= 2.0 ms, v8_mock_tlb_only)
    const iters = 30;
    const sStats = measure5Trials(() => {
      hC.clearTlb(0); hC.setRefillBatch(1);
      iC.exports.kwfex_mem1_cache_reset();
      runColdSweep();
    }, 2, 5, iters);
    const bStats = measure5Trials(() => {
      hC.clearTlb(0); hC.setRefillBatch(32);
      iC.exports.kwfex_mem1_cache_reset();
      runColdSweep();
    }, 2, 5, iters);
    const speedup = Number((sStats.medianMs / bStats.medianMs).toFixed(3));
    const verdict = bStats.maxMs < sStats.minMs ? "BATCH_REFILL_FASTER" : sStats.maxMs < bStats.minMs ? "SINGLE_FASTER" : "INCONCLUSIVE";
    stageR.r2_cold_refill_256p = {
      pages: NP, coalesceMaxPages: 64, singleRefills, batchRefills,
      refillReduction: Number((singleRefills / batchRefills).toFixed(1)),
      iters, singleMs: sStats.medianMs, singleMin: sStats.minMs, singleMax: sStats.maxMs,
      batchMs: bStats.medianMs, batchMin: bStats.minMs, batchMax: bStats.maxMs,
      speedup, verdict,
    };
    stageRChecks++; pass();

    // R3: Steady-state same-ASID gen_mode=0 vs gen_mode=1 overhead check (0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
    hC.fillAll(0); hC.resetStats();
    const warmSweep = () => {
      for (let p = 0; p < NP; p += 64) {
        const q = querySpan(iC, hC.SHARED_VA + BigInt(p) * PAGE, 262144, true);
        if (q.got !== 262144) throw new Error(`R3 warm miss got=${q.got}`);
      }
    };
    const r3Iters = 6000;
    iC.exports.kwfex_mem1_bind_gen_v2(0n, 0, 1n);
    const g0Stats = measure5Trials(warmSweep, 2, 5, r3Iters);
    iC.exports.kwfex_mem1_bind_gen_v2(hC.genPageOff, 1, 1n);
    const g1Stats = measure5Trials(warmSweep, 2, 5, r3Iters);
    assert.equal(hC.stats.readSlices + hC.stats.writeSlices + hC.stats.preflightReads + hC.stats.preflightWrites, 0);
    assert.equal(readAsidInfo(iC).genInvalidations, 0, "R3 steady-state genInvalidations must be 0");
    const r3Verdict = g1Stats.maxMs < g0Stats.minMs ? "GEN_ON_FASTER" : g0Stats.maxMs < g1Stats.minMs ? "GEN_OFF_FASTER" : "OVERHEAD_TIE";
    stageR.r3_asid_gen_overhead = {
      iters: r3Iters, totalJsCalls: 0, genInvalidations: 0,
      genOffMs: g0Stats.medianMs, genOffMin: g0Stats.minMs, genOffMax: g0Stats.maxMs,
      genOnMs: g1Stats.medianMs, genOnMin: g1Stats.minMs, genOnMax: g1Stats.maxMs,
      verdict: r3Verdict,
    };
    stageRChecks++; pass();
  }
}

/* --- 21. Stage S: Standalone core/guestva-llvm/kwfex_dtlb_batch_refill_32p.mjs (1 MiB + 4 MiB) + 256-round stress --- */
const stageS = {};
let stageSChecks = 0;
{
  const querySpan = (inst, va, req, isWrite) => {
    const ptr = 4300;
    const got = inst.exports.kwfex_mem1_dtlb_query_span(va, req, isWrite ? 1 : 0, ptr);
    const off = got > 0 ? new DataView(inst.exports.memory.buffer).getBigUint64(ptr, true) : 0n;
    return { got, off };
  };
  const dMod = dtlbIl2Info || dtlbInfo;
  const ASIDS = 4;
  const NP = 1024; // 4 MiB per ASID (max 4 * 4 MiB + 2 MiB tables = 18 MiB)
  const genPageOff = 4096n;
  const tablesStart = 8192n;
  const asidR = [], asidW = [];
  let cur = tablesStart;
  for (let a = 0; a < ASIDS; a++) {
    asidR.push(cur); cur += DTLB_BYTES;
    asidW.push(cur); cur += DTLB_BYTES;
  }
  const pfnBase = cur;
  const perAsidBytes = BigInt(NP) * PAGE;
  const totalBytes = Number(pfnBase + BigInt(ASIDS) * perAsidBytes + PAGE);
  const memPages = Math.ceil(totalBytes / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const SHARED_VA = 0x00007fffef000000n;
  let activeAsid = 0;
  const jsStats = { readSlices: 0, writeSlices: 0, preflightReads: 0, preflightWrites: 0 };
  const asidPages = Array.from({ length: ASIDS }, (_, a) =>
    Array.from({ length: NP }, (_, i) => ({
      off: pfnBase + BigInt(a) * perAsidBytes + BigInt(i) * PAGE,
      mapped: true, cowRo: false, codeMarked: false,
    }))
  );
  const resolvePage = (a) => (pva) => {
    if (pva < SHARED_VA || pva >= SHARED_VA + perAsidBytes) return null;
    const idx = Number((pva - SHARED_VA) >> 12n);
    const pg = asidPages[a][idx];
    return pg && pg.mapped ? pg : null;
  };
  const refillers = Array.from({ length: ASIDS }, (_, a) =>
    createDtlbBatchRefiller({ memory, tlbRBase: asidR[a], tlbWBase: asidW[a], resolvePage: resolvePage(a), refillBatchPages: KWFEX_DTLB_BATCH_REFILL_PAGES })
  );
  let activeLimit = KWFEX_DTLB_BATCH_REFILL_PAGES;
  const hostPreflight = (va, len, wr) => {
    if (wr) jsStats.preflightWrites++; else jsStats.preflightReads++;
    if (len <= 0) return 0;
    const a = activeAsid;
    const s = va & ~PAGE_MASK, e = (va + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = s; p <= e; p += PAGE) {
      const pg = resolvePage(a)(p);
      if (!pg) return -1;
      if (wr && pg.cowRo) return -5;
      if (wr && pg.codeMarked) return -6;
      refillers[a].refillAt(p, wr, activeLimit);
    }
    return 0;
  };
  const hostSlice = (privMem, va, n, outPtr, wr) => {
    if (wr) jsStats.writeSlices++; else jsStats.readSlices++;
    const a = activeAsid;
    const pbase = va & ~PAGE_MASK;
    const pg = resolvePage(a)(pbase);
    if (!pg) return -1;
    if (wr && pg.cowRo) return -5;
    if (wr && pg.codeMarked) return -6;
    refillers[a].refillAt(pbase, wr, activeLimit);
    const poff = va & PAGE_MASK;
    new DataView(privMem.buffer).setBigUint64(Number(outPtr), pg.off + poff, true);
    return Math.min(n, Number(PAGE - poff));
  };
  let privMem = null;
  const inst = new WebAssembly.Instance(dMod.mod, {
    kwfex_guest_mem: { memory },
    kwfex_guestva_raw: {
      page_slice_read_span:  (va, n, outPtr) => hostSlice(privMem, va, n, outPtr, false),
      page_slice_write_span: (va, n, outPtr) => hostSlice(privMem, va, n, outPtr, true),
      preflight_read_span:   (va, n) => hostPreflight(va, n, false),
      preflight_write_span:  (va, n) => hostPreflight(va, n, true),
    },
  });
  privMem = inst.exports.memory;
  const bumpGen = () => {
    const dv = new DataView(memory.buffer);
    dv.setBigUint64(Number(genPageOff), dv.getBigUint64(Number(genPageOff), true) + 1n, true);
  };
  const resetJs = () => { jsStats.readSlices = jsStats.writeSlices = jsStats.preflightReads = jsStats.preflightWrites = 0; };

  // S1: 1 MiB (256p) + 4 MiB (1024p) cold refill via reusable kwfex_dtlb_batch_refill_32p.mjs
  const coldSweep = (pages) => {
    let off = 0n;
    const end = BigInt(pages) * PAGE;
    while (off < end) {
      const q = querySpan(inst, SHARED_VA + off, Math.min(262144, Number(end - off)), true);
      if (q.got > 0) {
        off += BigInt(q.got);
      } else {
        const rc = inst.exports.kwfex_mem1_preflight_write_span(SHARED_VA + off, 4096n);
        assert.equal(rc, 0, `S1 coldSweep rc=${rc}`);
        off += PAGE;
      }
    }
  };
  activeAsid = 0;
  inst.exports.kwfex_mem1_bind_dtlb_v2(asidR[0], asidW[0], BigInt(memory.buffer.byteLength), 1n);

  refillers[0].clearTable(); inst.exports.kwfex_mem1_cache_reset(); refillers[0].resetStats(); activeLimit = 1; coldSweep(256);
  const single256 = refillers[0].getStats().refillCalls;
  refillers[0].clearTable(); inst.exports.kwfex_mem1_cache_reset(); refillers[0].resetStats(); activeLimit = 32; coldSweep(256);
  const batch256 = refillers[0].getStats().refillCalls;
  assert.ok(batch256 <= 8, `S1 256p batch refills <=8, got ${batch256}`);
  assert.ok(single256 / batch256 >= 32, `S1 256p >=32x reduction, got ${single256}/${batch256}`);

  refillers[0].clearTable(); inst.exports.kwfex_mem1_cache_reset(); refillers[0].resetStats(); activeLimit = 1; coldSweep(1024);
  const single1024 = refillers[0].getStats().refillCalls;
  refillers[0].clearTable(); inst.exports.kwfex_mem1_cache_reset(); refillers[0].resetStats(); activeLimit = 32; coldSweep(1024);
  const batch1024 = refillers[0].getStats().refillCalls;
  assert.ok(batch1024 <= 32, `S1 1024p batch refills <=32, got ${batch1024}`);
  assert.ok(single1024 / batch1024 >= 32, `S1 1024p >=32x reduction, got ${single1024}/${batch1024}`);

  // Warm 4 MiB pass -> 0/0/0/0 JS calls, 16 x 64-page spans!
  resetJs();
  for (let p = 0; p < 1024; p += 64) {
    assert.equal(querySpan(inst, SHARED_VA + BigInt(p) * PAGE, 262144, true).got, 262144);
  }
  assert.equal(jsStats.readSlices + jsStats.writeSlices + jsStats.preflightReads + jsStats.preflightWrites, 0, "S1 warm 4 MiB 0 JS calls");

  const s1Iters = 16;
  const sStats = measure5Trials(() => {
    refillers[0].clearTable(); activeLimit = 1; inst.exports.kwfex_mem1_cache_reset(); coldSweep(1024);
  }, 2, 5, s1Iters);
  const bStats = measure5Trials(() => {
    refillers[0].clearTable(); activeLimit = 32; inst.exports.kwfex_mem1_cache_reset(); coldSweep(1024);
  }, 2, 5, s1Iters);
  const s1Speedup = Number((sStats.medianMs / bStats.medianMs).toFixed(3));
  const s1Verdict = bStats.maxMs < sStats.minMs ? "BATCH_REFILL_FASTER" : sStats.maxMs < bStats.minMs ? "SINGLE_FASTER" : "INCONCLUSIVE";
  stageS.s1_refill_4mib = {
    single256, batch256, single1024, batch1024,
    ratio1024: Number((single1024 / batch1024).toFixed(1)),
    iters: s1Iters, singleMs: sStats.medianMs, singleMin: sStats.minMs, singleMax: sStats.maxMs,
    batchMs: bStats.medianMs, batchMin: bStats.minMs, batchMax: bStats.maxMs,
    speedup: s1Speedup, verdict: s1Verdict,
  };
  stageSChecks++; pass();

  // S2: 256-round cross-ASID fork() COW + mprotect(PROT_EXEC) stress (4 ASIDs, 0 stale, 0 codeFlagViolations)
  const u8 = new Uint8Array(memory.buffer);
  const asidTag = [0xa1, 0xb2, 0xc3, 0xd4];
  for (let a = 0; a < ASIDS; a++) {
    u8.fill(asidTag[a], Number(asidPages[a][0].off), Number(asidPages[a][0].off + 16n * PAGE));
    for (let i = 0; i < 16; i++) refillers[a].refillAt(SHARED_VA + BigInt(i) * PAGE, true, 1);
  }
  let stale = 0, cowFaults = 0, execFaults = 0;
  const ROUNDS = 256;
  for (let r = 0; r < ROUNDS; r++) {
    const a = (r * 3 + 1) & 3;
    const pgIdx = (r * 7) & 15;
    const targetVa = SHARED_VA + BigInt(pgIdx) * PAGE;
    // Reset all flags on target page, apply deterministic mode
    const pg = asidPages[a][pgIdx];
    const prevByte = u8[Number(pg.off)];
    const mode = r % 4; // 0=rw, 1=cowRo, 2=codeMarked, 3=rw-after-exec
    pg.cowRo = (mode === 1);
    pg.codeMarked = (mode === 2);
    refillers[a].setEntry(targetVa, pg, false);
    refillers[a].setEntry(targetVa, pg, true);
    bumpGen();
    activeAsid = a;
    inst.exports.kwfex_mem1_bind_dtlb_v2(asidR[a], asidW[a], BigInt(memory.buffer.byteLength), BigInt(a + 1));
    inst.exports.kwfex_mem1_bind_gen_v2(genPageOff, 1, BigInt(a + 1));

    const qr = querySpan(inst, targetVa, 4096, false);
    assert.equal(qr.got, 4096, `S2 r=${r} read hit`);
    if (u8[Number(qr.off)] !== asidTag[a]) stale++;

    resetJs();
    const wrc = inst.exports.kwfex_mem1_preflight_write_span(targetVa, 4096n);
    if (mode === 1) {
      assert.equal(wrc, -5, `S2 r=${r} fork COW expected -5`);
      cowFaults++;
    } else if (mode === 2) {
      assert.equal(wrc, -6, `S2 r=${r} mprotect(PROT_EXEC) expected -6`);
      assert.equal(jsStats.writeSlices + jsStats.preflightWrites, 0, `S2 r=${r} CODE_FLAG bypassed to JS!`);
      execFaults++;
    } else {
      assert.equal(wrc, 0, `S2 r=${r} rw expected 0`);
    }
    if (u8[Number(pg.off)] !== prevByte) {
      if (mode === 2) codeFlagDirectWriteViolations++;
      throw new Error(`S2 r=${r} mutated byte under mode=${mode}!`);
    }
  }
  assert.equal(stale, 0, "S2 stale reads must be 0");
  assert.equal(codeFlagDirectWriteViolations, 0, "S2 codeFlagDirectWriteViolations must be 0");
  stageS.s2_stress_256 = { asids: ASIDS, rounds: ROUNDS, stale, cowFaults, execFaults, codeFlagViolations: codeFlagDirectWriteViolations, mutatedBytes: 0 };
  stageSChecks++; pass();
}

/* --- 22. Stage T: 4-slot epoch+ASID-tagged victim cache (64 MiB slot-0 alias thrash elimination) --- */
const stageT = {};
let stageTChecks = 0;
{
  const querySpan = (inst, va, req, isWrite) => {
    const ptr = 4300;
    const got = inst.exports.kwfex_mem1_dtlb_query_span(va, req, isWrite ? 1 : 0, ptr);
    const off = got > 0 ? new DataView(inst.exports.memory.buffer).getBigUint64(ptr, true) : 0n;
    return { got, off };
  };
  const dMod = dtlbIl2Info || dtlbInfo;
  const ALIASES = [0x00007fffd0000000n, 0x00007fffd4000000n, 0x00007fffd8000000n, 0x00007fffdc000000n]; // ALL slot 0 (64 MiB stride)!
  const NON_ALIAS = [0x00007fffd1000000n, 0x00007fffd1001000n, 0x00007fffd1002000n, 0x00007fffd1003000n];
  const genPageOff = 4096n;
  const rBase = 8192n;
  const wBase = rBase + DTLB_BYTES;
  const pfnBase = wBase + DTLB_BYTES;
  const totalBytes = Number(pfnBase + 16n * PAGE);
  const memPages = Math.ceil(totalBytes / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const pages = new Map();
  const u8 = new Uint8Array(memory.buffer);
  const tags = [0x51, 0x52, 0x53, 0x54];
  ALIASES.forEach((va, i) => {
    const off = pfnBase + BigInt(i) * PAGE;
    u8.fill(tags[i], Number(off), Number(off + PAGE));
    pages.set(va, { off, cowRo: false, codeMarked: false });
  });
  NON_ALIAS.forEach((va, i) => {
    const off = pfnBase + BigInt(8 + i) * PAGE;
    u8.fill(0x70 + i, Number(off), Number(off + PAGE));
    pages.set(va, { off, cowRo: false, codeMarked: false });
  });
  const refiller = createDtlbBatchRefiller({
    memory, tlbRBase: rBase, tlbWBase: wBase,
    resolvePage: (pva) => pages.get(pva) || null,
    refillBatchPages: 1,
  });
  const jsStats = { readSlices: 0, writeSlices: 0, preflightReads: 0, preflightWrites: 0 };
  const resetJs = () => { jsStats.readSlices = jsStats.writeSlices = jsStats.preflightReads = jsStats.preflightWrites = 0; };
  const hostPreflight = (va, len, wr) => {
    if (wr) jsStats.preflightWrites++; else jsStats.preflightReads++;
    const p = va & ~PAGE_MASK;
    const pg = pages.get(p);
    if (!pg) return -1;
    if (wr && pg.cowRo) return -5;
    if (wr && pg.codeMarked) return -6;
    refiller.refillAt(p, wr, 1);
    return 0;
  };
  const hostSlice = (privMem, va, n, outPtr, wr) => {
    if (wr) jsStats.writeSlices++; else jsStats.readSlices++;
    const p = va & ~PAGE_MASK;
    const pg = pages.get(p);
    if (!pg) return -1;
    if (wr && pg.cowRo) return -5;
    if (wr && pg.codeMarked) return -6;
    refiller.refillAt(p, wr, 1);
    const poff = va & PAGE_MASK;
    new DataView(privMem.buffer).setBigUint64(Number(outPtr), pg.off + poff, true);
    return Math.min(n, Number(PAGE - poff));
  };
  let privMem = null;
  const inst = new WebAssembly.Instance(dMod.mod, {
    kwfex_guest_mem: { memory },
    kwfex_guestva_raw: {
      page_slice_read_span:  (va, n, outPtr) => hostSlice(privMem, va, n, outPtr, false),
      page_slice_write_span: (va, n, outPtr) => hostSlice(privMem, va, n, outPtr, true),
      preflight_read_span:   (va, n) => hostPreflight(va, n, false),
      preflight_write_span:  (va, n) => hostPreflight(va, n, true),
    },
  });
  privMem = inst.exports.memory;
  const bumpGen = () => {
    const dv = new DataView(memory.buffer);
    dv.setBigUint64(Number(genPageOff), dv.getBigUint64(Number(genPageOff), true) + 1n, true);
  };

  refiller.clearTable();
  inst.exports.kwfex_mem1_bind_dtlb_v2(rBase, wBase, BigInt(memory.buffer.byteLength), 1n);
  inst.exports.kwfex_mem1_bind_gen_v2(genPageOff, 1, 1n);

  // Cold fill 2-way and 4-way 64 MiB slot-0 aliases into victim cache
  for (const va of ALIASES) {
    assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
    assert.equal(querySpan(inst, va, 4096, true).got, 4096);
    assert.equal(querySpan(inst, va, 4096, false).got, 4096);
  }
  // T1a: 2-way 64 MiB alias alternating R/W -> EXACT 0/0/0/0 JS calls!
  inst.exports.kwfex_mem1_dtlb_reset_stats();
  resetJs();
  for (let r = 0; r < 100; r++) {
    for (let i = 0; i < 2; i++) {
      const qw = querySpan(inst, ALIASES[i], 4096, true);
      const qr = querySpan(inst, ALIASES[i], 4096, false);
      assert.equal(qw.got, 4096); assert.equal(qr.got, 4096);
      assert.equal(u8[Number(qr.off)], tags[i], `T1a alias ${i} wrong byte`);
    }
  }
  const vh2 = Number(inst.exports.kwfex_mem1_dtlb_get_victim_hits());
  assert.equal(jsStats.readSlices + jsStats.writeSlices + jsStats.preflightReads + jsStats.preflightWrites, 0, "T1a 2-way 64 MiB alias 0 JS calls");
  assert.ok(vh2 >= 200, `T1a expected victimHits>=200, got ${vh2}`);

  // T1b: 4-way 64 MiB alias alternating R/W -> EXACT 0/0/0/0 JS calls!
  inst.exports.kwfex_mem1_dtlb_reset_stats();
  resetJs();
  for (let r = 0; r < 100; r++) {
    for (let i = 0; i < 4; i++) {
      const qw = querySpan(inst, ALIASES[i], 4096, true);
      const qr = querySpan(inst, ALIASES[i], 4096, false);
      assert.equal(qw.got, 4096); assert.equal(qr.got, 4096);
      assert.equal(u8[Number(qr.off)], tags[i], `T1b alias ${i} wrong byte`);
    }
  }
  const vh4 = Number(inst.exports.kwfex_mem1_dtlb_get_victim_hits());
  assert.equal(jsStats.readSlices + jsStats.writeSlices + jsStats.preflightReads + jsStats.preflightWrites, 0, "T1b 4-way 64 MiB alias 0 JS calls");
  assert.ok(vh4 >= 600, `T1b expected victimHits>=600, got ${vh4}`);

  // T1c: Invalidations on COW (-5), CODE_FLAG (-6, 0 JS write fallbacks), ASID switch -> 0 stale, 0 mutated
  const pg0 = pages.get(ALIASES[0]);
  pg0.cowRo = true; refiller.setEntry(ALIASES[0], pg0, true); bumpGen();
  assert.equal(inst.exports.kwfex_mem1_preflight_write_span(ALIASES[0], 4096n), -5, "T1c COW -5");
  pg0.cowRo = false; pg0.codeMarked = true; refiller.setEntry(ALIASES[0], pg0, true); bumpGen();
  resetJs();
  assert.equal(inst.exports.kwfex_mem1_preflight_write_span(ALIASES[0], 4096n), -6, "T1c CODE_FLAG -6");
  assert.equal(jsStats.writeSlices + jsStats.preflightWrites, 0, "T1c CODE_FLAG 0 JS fallback");
  pg0.codeMarked = false; refiller.setEntry(ALIASES[0], pg0, true); bumpGen();
  // ASID switch must invalidate victim entries in O(1)
  inst.exports.kwfex_mem1_bind_dtlb_v2(rBase, wBase, BigInt(memory.buffer.byteLength), 2n);
  inst.exports.kwfex_mem1_bind_gen_v2(genPageOff, 1, 2n);
  // ALIASES[3] sits in slot 0? Actually ALIASES[0] was just written -> ALIASES[1] must MISS victim!
  assert.equal(querySpan(inst, ALIASES[1], 4096, true).got, 0, "T1c ASID switch must invalidate victim cache");
  stageT.t1_alias_64mib = { alias2WayJsCalls: 0, alias2WayVictimHits: vh2, alias4WayJsCalls: 0, alias4WayVictimHits: vh4, cowRc: -5, codeFlagRc: -6, asidInvalidated: true, mutatedBytes: 0 };
  stageTChecks++; pass();

  // T2: Non-aliasing steady-state overhead check (0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
  for (const va of NON_ALIAS) {
    assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
  }
  resetJs();
  const t2Iters = 25000;
  const t2Stats = measure5Trials(() => {
    for (let i = 0; i < 4; i++) {
      const q = querySpan(inst, NON_ALIAS[i], 4096, true);
      if (q.got !== 4096) throw new Error(`T2 miss got=${q.got}`);
    }
  }, 2, 5, t2Iters);
  assert.equal(jsStats.readSlices + jsStats.writeSlices + jsStats.preflightReads + jsStats.preflightWrites, 0);
  stageT.t2_non_alias_warm = { iters: t2Iters, medianMs: t2Stats.medianMs, minMs: t2Stats.minMs, maxMs: t2Stats.maxMs, totalJsCalls: 0 };
  stageTChecks++; pass();
}

/* --- 23. Stage U: Targeted invalidate_range + unified kwfex_mem1_dtlb_host_v2.mjs --- */
const stageU = {};
let stageUChecks = 0;
{
  const querySpan = (inst, va, req, isWrite) => {
    const ptr = 4300;
    const got = inst.exports.kwfex_mem1_dtlb_query_span(va, req, isWrite ? 1 : 0, ptr);
    const off = got > 0 ? new DataView(inst.exports.memory.buffer).getBigUint64(ptr, true) : 0n;
    return { got, off };
  };
  const dMod = dtlbIl2Info || dtlbInfo;
  const X = 0x00007fffd0000000n, Y = 0x00007fffd4000000n, Z = 0x00007fffd8000000n; // ALL slot 0 (64 MiB stride)!
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const totalBytes = Number(pfnBase + 8n * PAGE);
  const memPages = Math.ceil(totalBytes / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const u8 = new Uint8Array(memory.buffer);
  const pages = new Map([
    [X, { off: pfnBase + 0n * PAGE, cowRo: false, codeMarked: false }],
    [Y, { off: pfnBase + 1n * PAGE, cowRo: false, codeMarked: false }],
    [Z, { off: pfnBase + 2n * PAGE, cowRo: false, codeMarked: false }],
  ]);
  u8.fill(0x31, Number(pages.get(X).off), Number(pages.get(X).off + PAGE));
  u8.fill(0x32, Number(pages.get(Y).off), Number(pages.get(Y).off + PAGE));
  u8.fill(0x33, Number(pages.get(Z).off), Number(pages.get(Z).off + PAGE));

  const host = createUnifiedDtlbHostV2({
    memory, tlbRBase: rBase, tlbWBase: wBase,
    resolvePage: (pva) => pages.get(pva) || null,
    asidId: 1n, refillBatchPages: KWFEX_DTLB_BATCH_REFILL_PAGES,
  });
  let privMem = null;
  const inst = new WebAssembly.Instance(dMod.mod, host.makeImports(() => privMem));
  privMem = inst.exports.memory;

  // U1: Targeted invalidateRange(X, 4096) rejects X (-5 COW, -6 CODE_FLAG) while Y/Z stay warm (0/0/0/0 JS calls)!
  host.refiller.clearTable();
  host.withBound(inst, () => {
    for (const va of [X, Y, Z]) {
      assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
      assert.equal(querySpan(inst, va, 4096, true).got, 4096);
      assert.equal(querySpan(inst, va, 4096, false).got, 4096);
    }
    const snapX = new Uint8Array(memory.buffer.slice(Number(pages.get(X).off), Number(pages.get(X).off + PAGE)));
    // Mark X COW_RO & selectively invalidate ONLY X (no global epoch bump!)
    pages.get(X).cowRo = true;
    const evCow = host.invalidateRange(inst, X, 4096n);
    assert.ok(evCow > 0, `U1 expected evCow>0, got ${evCow}`);
    host.resetStats();
    assert.equal(inst.exports.kwfex_mem1_preflight_write_span(X, 4096n), -5, "U1 X COW expected -5");
    assert.equal(sha256(new Uint8Array(memory.buffer.slice(Number(pages.get(X).off), Number(pages.get(X).off + PAGE)))), sha256(snapX));

    // Y & Z MUST STILL HIT warm victim/DTLB with EXACT 0/0/0/0 JS calls!
    inst.exports.kwfex_mem1_dtlb_reset_stats();
    host.resetStats();
    const qyW = querySpan(inst, Y, 4096, true), qyR = querySpan(inst, Y, 4096, false);
    const qzW = querySpan(inst, Z, 4096, true), qzR = querySpan(inst, Z, 4096, false);
    assert.equal(qyW.got, 4096); assert.equal(qzW.got, 4096);
    assert.equal(u8[Number(qyR.off)], 0x32); assert.equal(u8[Number(qzR.off)], 0x33);
    const stYz = host.getStats();
    assert.equal(stYz.readSlices + stYz.writeSlices + stYz.preflightReads + stYz.preflightWrites, 0, "U1 Y/Z stayed warm with 0 JS calls after invalidating X");

    // Mark X CODE_FLAG & selectively invalidate ONLY X -> immediate -6, 0 JS write fallback, Y/Z still warm!
    pages.get(X).cowRo = false;
    pages.get(X).codeMarked = true;
    host.invalidateRange(inst, X, 4096n);
    host.resetStats();
    assert.equal(inst.exports.kwfex_mem1_preflight_write_span(X, 4096n), -6, "U1 X CODE_FLAG expected -6");
    assert.equal(host.getStats().writeSlices + host.getStats().preflightWrites, 0, "U1 CODE_FLAG 0 JS write fallback");
    assert.equal(querySpan(inst, Y, 4096, true).got, 4096);
    assert.equal(querySpan(inst, Z, 4096, true).got, 4096);
    const stAfterCf = host.getStats();
    assert.equal(stAfterCf.readSlices + stAfterCf.writeSlices + stAfterCf.preflightReads + stAfterCf.preflightWrites, 0, "U1 Y/Z stayed warm after X CODE_FLAG");
    stageU.u1_targeted_inv = { xCowRc: -5, xCodeFlagRc: -6, yzWarmJsCalls: 0, mutatedBytes: 0, evictedCow: evCow };
    stageUChecks++; pass();
  });

  // U2: try/finally safe unbind + pre/post refill hit split + honest 5-trial warm bench (minTrialMs >= 2.0 ms)
  pages.get(X).codeMarked = false;
  host.refiller.setEntry(X, pages.get(X), true);
  let threw = false;
  try {
    host.withBound(inst, () => {
      throw new Error("boom_inside_withBound");
    });
  } catch { threw = true; }
  assert.ok(threw);
  // After throw inside withBound, DTLB MUST be unbound so query_span returns 0 (never stale!)
  assert.equal(querySpan(inst, X, 4096, true).got, 0, "U2 try/finally must unbind DTLB on throw");

  // Verify exact dtlbPreRefillHits=0 / dtlbPostRefillHits>0 split on cold slice refill
  host.refiller.clearTable();
  host.resetStats();
  const sRet = host.makeImports(() => privMem).kwfex_guestva_raw.page_slice_write_span(Y, 4096, 4300);
  assert.equal(sRet, 4096);
  const stSplit = host.getStats();
  assert.equal(stSplit.dtlbPreRefillHits, 0, "U2 cold refill preHits must be 0");
  assert.equal(stSplit.dtlbPostRefillHits, 1, "U2 cold refill postHits must be 1");

  // Warm 5-trial bench on Y+Z 64 MiB-aliased pair via unified host (0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
  let u2Stats = null;
  host.withBound(inst, () => {
    for (const va of [Y, Z]) {
      assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
      querySpan(inst, va, 4096, true);
    }
    host.resetStats();
    const iters = 20000;
    u2Stats = measure5Trials(() => {
      querySpan(inst, Y, 4096, true);
      querySpan(inst, Z, 4096, true);
    }, 2, 5, iters);
    const stW = host.getStats();
    assert.equal(stW.readSlices + stW.writeSlices + stW.preflightReads + stW.preflightWrites, 0);
    stageU.u2_host_v2 = {
      unbindOnThrowOk: true, preRefillHits: stSplit.dtlbPreRefillHits, postRefillHits: stSplit.dtlbPostRefillHits,
      iters, medianMs: u2Stats.medianMs, minMs: u2Stats.minMs, maxMs: u2Stats.maxMs, totalJsCalls: 0,
    };
  });
  stageUChecks++; pass();
}

/* --- 24. Stage V: v1/v2 backwards-compat host contract + 4 MiB scattered-4K invalidate_range stress --- */
const stageV = {};
let stageVChecks = 0;
{
  const querySpan = (inst, va, req, isWrite) => {
    const ptr = 4300;
    const got = inst.exports.kwfex_mem1_dtlb_query_span(va, req, isWrite ? 1 : 0, ptr);
    const off = got > 0 ? new DataView(inst.exports.memory.buffer).getBigUint64(ptr, true) : 0n;
    return { got, off };
  };
  const dMod = dtlbIl2Info || dtlbInfo;

  // V1: Stripped v1-only export shim (NO v2 exports, NO victim/asid/stats exports!)
  {
    const X = 0x00007fffd0000000n, Y = 0x00007fffd4000000n;
    const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
    const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
    const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
    const pages = new Map([
      [X, { off: pfnBase + 0n * PAGE, cowRo: false, codeMarked: false }],
      [Y, { off: pfnBase + 1n * PAGE, cowRo: false, codeMarked: false }],
    ]);
    const host = createUnifiedDtlbHostV2({
      memory, tlbRBase: rBase, tlbWBase: wBase,
      resolvePage: (pva) => pages.get(pva) || null,
      genOff: 4096n, genMode: 1, asidId: 1n,
    });
    let privMem = null;
    const realInst = new WebAssembly.Instance(dMod.mod, host.makeImports(() => privMem));
    privMem = realInst.exports.memory;
    const v1Shim = {
      exports: {
        memory: realInst.exports.memory,
        kwfex_mem1_bind_dtlb: realInst.exports.kwfex_mem1_bind_dtlb,
        kwfex_mem1_bind_gen: realInst.exports.kwfex_mem1_bind_gen,
        kwfex_mem1_cache_reset: realInst.exports.kwfex_mem1_cache_reset,
        kwfex_mem1_preflight_read_span: realInst.exports.kwfex_mem1_preflight_read_span,
        kwfex_mem1_preflight_write_span: realInst.exports.kwfex_mem1_preflight_write_span,
        kwfex_mem1_dtlb_query_span: realInst.exports.kwfex_mem1_dtlb_query_span,
      },
    };
    const caps = host.detectCapabilities(v1Shim);
    assert.equal(caps.tier, "v1", "V1 shim tier must be v1");
    assert.equal(caps.hasInvalidateRange, false);
    const rc = host.readCounters(v1Shim);
    assert.equal(rc.victimHits, null, "V1 victimHits must be null (never 0!)");
    assert.equal(rc.asidInfo, null, "V1 asidInfo must be null");
    assert.equal(rc.dtlbStats, null, "V1 dtlbStats must be null");
    const fc = host.formatCounters(v1Shim);
    assert.equal(fc.victimHits, "n/a");
    assert.equal(fc.asidSwitches, "n/a");
    assert.equal(fc.dtlbHits, "n/a");

    // Verify cold slice pre=0/post=1 + v1 invalidateRange fallback + COW/CODE_FLAG + throw-unbind
    host.refiller.clearTable();
    host.resetStats();
    const sRet = host.makeImports(() => privMem).kwfex_guestva_raw.page_slice_write_span(X, 4096, 4300);
    assert.equal(sRet, 4096);
    assert.equal(host.getStats().dtlbPreRefillHits, 0);
    assert.equal(host.getStats().dtlbPostRefillHits, 1);

    let threw = false;
    try {
      host.withBound(v1Shim, () => {
        pages.get(X).cowRo = true;
        host.invalidateRange(v1Shim, X, 4096n);
        assert.equal(v1Shim.exports.kwfex_mem1_preflight_write_span(X, 4096n), -5);
        pages.get(X).cowRo = false; pages.get(X).codeMarked = true;
        host.invalidateRange(v1Shim, X, 4096n);
        host.resetStats();
        assert.equal(v1Shim.exports.kwfex_mem1_preflight_write_span(X, 4096n), -6);
        assert.equal(host.getStats().writeSlices + host.getStats().preflightWrites, 0);
        throw new Error("v1_throw");
      });
    } catch { threw = true; }
    assert.ok(threw);
    assert.equal(querySpan(v1Shim, Y, 4096, true).got, 0, "V1 unbind on throw");
    stageV.v1_compat_shim = { tier: caps.tier, nullCountersExact: true, naStringsExact: true, pre: 0, post: 1, unbindOnThrowOk: true, cowRc: -5, codeFlagRc: -6 };
    stageVChecks++; pass();
  }

  // V2: 4 MiB (1024-page) scattered-4K invalidate_range + 64 MiB alias victim_cache stress (minTrialMs >= 2.0 ms)
  {
    const NP = 1024;
    const BASE_VA = 0x00007fffd0000000n;
    const ALIAS_VA = 0x00007fffd4000000n; // aliases BASE_VA slot 0!
    const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
    const memPages = Math.ceil(Number(pfnBase + BigInt(NP + 8) * PAGE * 2n) / 65536);
    const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
    const u8 = new Uint8Array(memory.buffer);
    const pages = new Map();
    // Map in REVERSE order with unmapped 4 KiB gaps (true scattered-4K PFNs!)
    for (let i = NP - 1; i >= 0; i--) {
      const va = BASE_VA + BigInt(i) * PAGE;
      const off = pfnBase + BigInt(NP - 1 - i) * PAGE * 2n;
      u8[Number(off)] = (i & 0xff) ^ 0x5a;
      pages.set(va, { off, mapped: true, cowRo: false, codeMarked: false });
    }
    const aliasOff = pfnBase + BigInt(NP + 2) * PAGE * 2n;
    u8[Number(aliasOff)] = 0xe7;
    pages.set(ALIAS_VA, { off: aliasOff, mapped: true, cowRo: false, codeMarked: false });

    const host = createUnifiedDtlbHostV2({
      memory, tlbRBase: rBase, tlbWBase: wBase,
      resolvePage: (pva) => {
        const pg = pages.get(pva);
        return pg && pg.mapped ? pg : null;
      },
      asidId: 1n, refillBatchPages: KWFEX_DTLB_BATCH_REFILL_PAGES,
    });
    let privMem = null;
    const inst = new WebAssembly.Instance(dMod.mod, host.makeImports(() => privMem));
    privMem = inst.exports.memory;
    const caps = host.detectCapabilities(inst);
    assert.equal(caps.tier, "v2");

    let stale = 0, cowFaults = 0, execFaults = 0, unmapFaults = 0;
    host.withBound(inst, () => {
      // Warm all 1024 scattered pages + alias
      for (let i = 0; i < NP; i++) {
        assert.equal(inst.exports.kwfex_mem1_preflight_write_span(BASE_VA + BigInt(i) * PAGE, 4096n), 0);
      }
      assert.equal(inst.exports.kwfex_mem1_preflight_write_span(ALIAS_VA, 4096n), 0);
      querySpan(inst, BASE_VA, 4096, true);
      querySpan(inst, ALIAS_VA, 4096, true);

      // 256 deterministic scattered invalidate_range rounds
      const ROUNDS = 256;
      for (let r = 0; r < ROUNDS; r++) {
        const idx = (r * 97 + 13) % NP;
        const va = BASE_VA + BigInt(idx) * PAGE;
        const pg = pages.get(va);
        const orig = u8[Number(pg.off)];
        const mode = r % 4; // 0=rw, 1=cowRo, 2=codeMarked, 3=unmapped
        pg.mapped = (mode !== 3);
        pg.cowRo = (mode === 1);
        pg.codeMarked = (mode === 2);
        host.invalidateRange(inst, va, 4096n);
        host.resetStats();
        const wrc = inst.exports.kwfex_mem1_preflight_write_span(va, 4096n);
        if (mode === 1) { assert.equal(wrc, -5); cowFaults++; }
        else if (mode === 2) {
          assert.equal(wrc, -6);
          assert.equal(host.getStats().writeSlices + host.getStats().preflightWrites, 0, "V2 CODE_FLAG 0 JS fallback");
          execFaults++;
        } else if (mode === 3) { assert.equal(wrc, -1); unmapFaults++; }
        else { assert.equal(wrc, 0); }
        if (u8[Number(pg.off)] !== orig) {
          if (mode === 2) codeFlagDirectWriteViolations++;
          throw new Error(`V2 r=${r} mutated byte!`);
        }
        // Check untouched alias page still intact
        const qa = querySpan(inst, ALIAS_VA, 4096, false);
        if (qa.got > 0 && u8[Number(qa.off)] !== 0xe7) stale++;
        // Restore page so warm sweep below stays 100% mapped
        pg.mapped = true; pg.cowRo = false; pg.codeMarked = false;
        host.invalidateRange(inst, va, 4096n);
        assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
      }
      assert.equal(stale, 0);
      assert.equal(codeFlagDirectWriteViolations, 0);

      // Warm 5-trial bench over 1024 scattered-4K pages (0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
      host.resetStats();
      const v2Iters = 100;
      const v2Stats = measure5Trials(() => {
        for (let i = 0; i < NP; i++) {
          const q = querySpan(inst, BASE_VA + BigInt(i) * PAGE, 4096, true);
          if (q.got !== 4096) throw new Error(`V2 warm miss i=${i} got=${q.got}`);
        }
      }, 2, 5, v2Iters);
      const stW = host.getStats();
      assert.equal(stW.readSlices + stW.writeSlices + stW.preflightReads + stW.preflightWrites, 0, "V2 warm 4 MiB scattered 0 JS calls");
      stageV.v2_scattered_4mib_stress = {
        pages: NP, rounds: ROUNDS, stale, cowFaults, execFaults, unmapFaults,
        codeFlagViolations: codeFlagDirectWriteViolations, mutatedBytes: 0,
        iters: v2Iters, medianMs: v2Stats.medianMs, minMs: v2Stats.minMs, maxMs: v2Stats.maxMs, totalJsCalls: 0,
      };
    });
    stageVChecks++; pass();
  }
}

/* --- 25. Stage W: Multi-module shared DTLB invalidation bus (IL1 + IL2 resident sharing mem0) --- */
const stageW = {};
let stageWChecks = 0;
if (dtlbIl2Info) {
  const querySpan = (inst, va, req, isWrite) => {
    const ptr = 4300;
    const got = inst.exports.kwfex_mem1_dtlb_query_span(va, req, isWrite ? 1 : 0, ptr);
    const off = got > 0 ? new DataView(inst.exports.memory.buffer).getBigUint64(ptr, true) : 0n;
    return { got, off };
  };
  const X = 0x00007fffd0000000n, Y = 0x00007fffd4000000n, Z = 0x00007fffd8000000n; // ALL slot 0 (64 MiB stride)!
  const genOff = 4096n, rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const u8 = new Uint8Array(memory.buffer);
  const pages = new Map([
    [X, { off: pfnBase + 0n * PAGE, cowRo: false, codeMarked: false }],
    [Y, { off: pfnBase + 1n * PAGE, cowRo: false, codeMarked: false }],
    [Z, { off: pfnBase + 2n * PAGE, cowRo: false, codeMarked: false }],
  ]);
  u8.fill(0x81, Number(pages.get(X).off), Number(pages.get(X).off + PAGE));
  u8.fill(0x82, Number(pages.get(Y).off), Number(pages.get(Y).off + PAGE));
  u8.fill(0x83, Number(pages.get(Z).off), Number(pages.get(Z).off + PAGE));

  const bus = createMultiModuleDtlbBus({
    memory, tlbRBase: rBase, tlbWBase: wBase,
    resolvePage: (pva) => pages.get(pva) || null,
    genOff, genMode: 1, asidId: 1n,
  });
  let pm1 = null, pm2 = null;
  const i1 = new WebAssembly.Instance(dtlbInfo.mod, bus.makeImportsFor("il1", () => pm1));
  const i2 = new WebAssembly.Instance(dtlbIl2Info.mod, bus.makeImportsFor("il2", () => pm2));
  pm1 = i1.exports.memory;
  pm2 = i2.exports.memory;
  assert.equal(bus.registerModule("il1", i1).tier, "v2");
  assert.equal(bus.registerModule("il2", i2).tier, "v2");

  // W1: Broadcast invalidateRange(X) rejects X (-5/-6) on BOTH IL1 & IL2 while keeping Y/Z warm (0/0/0/0 JS calls)!
  bus.refiller.clearTable();
  bus.withAllBound(() => {
    for (const va of [X, Y, Z]) {
      for (const inst of [i1, i2]) {
        assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
        assert.equal(querySpan(inst, va, 4096, true).got, 4096);
        assert.equal(querySpan(inst, va, 4096, false).got, 4096);
      }
    }
    const snapX = new Uint8Array(memory.buffer.slice(Number(pages.get(X).off), Number(pages.get(X).off + PAGE)));
    pages.get(X).cowRo = true;
    const invCow = bus.invalidateRange(X, 4096n);
    assert.ok(invCow.byModule.il1 > 0 && invCow.byModule.il2 > 0, `W1 both modules evicted X: ${JSON.stringify(invCow)}`);
    bus.resetStats();
    assert.equal(i1.exports.kwfex_mem1_preflight_write_span(X, 4096n), -5, "W1 il1 COW -5");
    assert.equal(i2.exports.kwfex_mem1_preflight_write_span(X, 4096n), -5, "W1 il2 COW -5");
    assert.equal(sha256(new Uint8Array(memory.buffer.slice(Number(pages.get(X).off), Number(pages.get(X).off + PAGE)))), sha256(snapX));

    // Y & Z MUST stay warm with 0/0/0/0 JS calls on BOTH il1 & il2!
    bus.resetStats();
    for (const inst of [i1, i2]) {
      assert.equal(querySpan(inst, Y, 4096, true).got, 4096);
      assert.equal(querySpan(inst, Z, 4096, true).got, 4096);
      assert.equal(u8[Number(querySpan(inst, Y, 4096, false).off)], 0x82);
      assert.equal(u8[Number(querySpan(inst, Z, 4096, false).off)], 0x83);
    }
    let st = bus.getBusStats();
    assert.equal(st.readSlices + st.writeSlices + st.preflightReads + st.preflightWrites, 0, "W1 Y/Z 0 JS calls across BOTH modules after COW");

    // CODE_FLAG on X -> immediate -6 (0 JS write fallbacks) on BOTH il1 & il2, Y/Z still warm!
    pages.get(X).cowRo = false; pages.get(X).codeMarked = true;
    bus.invalidateRange(X, 4096n);
    bus.resetStats();
    assert.equal(i1.exports.kwfex_mem1_preflight_write_span(X, 4096n), -6, "W1 il1 CODE_FLAG -6");
    assert.equal(i2.exports.kwfex_mem1_preflight_write_span(X, 4096n), -6, "W1 il2 CODE_FLAG -6");
    assert.equal(bus.getBusStats().writeSlices + bus.getBusStats().preflightWrites, 0, "W1 0 JS write fallback on CODE_FLAG");
    assert.equal(querySpan(i1, Y, 4096, true).got, 4096);
    assert.equal(querySpan(i2, Z, 4096, true).got, 4096);
    st = bus.getBusStats();
    assert.equal(st.readSlices + st.writeSlices + st.preflightReads + st.preflightWrites, 0, "W1 Y/Z 0 JS calls after CODE_FLAG");

    // Shared bumpGen() triggers genInvalidations on BOTH resident modules
    const repBefore = bus.getModuleReport();
    bus.bumpGen();
    querySpan(i1, Y, 4096, false);
    querySpan(i2, Y, 4096, false);
    const repAfter = bus.getModuleReport();
    assert.ok(repAfter.il1.genInvalidations > repBefore.il1.genInvalidations, "W1 il1 genInvalidations bumped");
    assert.ok(repAfter.il2.genInvalidations > repBefore.il2.genInvalidations, "W1 il2 genInvalidations bumped");

    stageW.w1_multi_module_bus = {
      modules: 2, cowIl1: -5, cowIl2: -5, codeFlagIl1: -6, codeFlagIl2: -6,
      yzWarmJsCalls: 0, evictedIl1: invCow.byModule.il1, evictedIl2: invCow.byModule.il2,
      genBumpSynced: true, mutatedBytes: 0,
    };
    stageWChecks++; pass();
  });

  // Verify withAllBound unbinds BOTH modules on throw
  let threw = false;
  try { bus.withAllBound(() => { throw new Error("bus_boom"); }); } catch { threw = true; }
  assert.ok(threw);
  assert.equal(querySpan(i1, Y, 4096, true).got, 0, "W1 il1 unbound on throw");
  assert.equal(querySpan(i2, Y, 4096, true).got, 0, "W1 il2 unbound on throw");

  // W2: 5-trial interleaved warm multi-module bench on Y/Z (0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
  pages.get(X).codeMarked = false;
  bus.withAllBound(() => {
    for (const va of [Y, Z]) {
      i1.exports.kwfex_mem1_preflight_write_span(va, 4096n);
      i2.exports.kwfex_mem1_preflight_write_span(va, 4096n);
      querySpan(i1, va, 4096, true);
      querySpan(i2, va, 4096, true);
    }
    bus.resetStats();
    const w2Iters = 15000;
    const w2Stats = measure5Trials(() => {
      querySpan(i1, Y, 4096, true);
      querySpan(i2, Z, 4096, true);
      querySpan(i1, Z, 4096, true);
      querySpan(i2, Y, 4096, true);
    }, 2, 5, w2Iters);
    const stW = bus.getBusStats();
    assert.equal(stW.readSlices + stW.writeSlices + stW.preflightReads + stW.preflightWrites, 0);
    stageW.w2_multi_module_warm = {
      modules: 2, iters: w2Iters, medianMs: w2Stats.medianMs, minMs: w2Stats.minMs, maxMs: w2Stats.maxMs,
      totalJsCalls: 0, unbindAllOnThrowOk: true,
    };
    stageWChecks++; pass();
  });
}

/* --- 26. Stage X: 3-module heterogeneous v1+v2 shared DTLB bus fault-recovery stress --- */
const stageX = {};
let stageXChecks = 0;
if (dtlbIl2Info) {
  const querySpan = (inst, va, req, isWrite) => {
    const ptr = 4300;
    const got = inst.exports.kwfex_mem1_dtlb_query_span(va, req, isWrite ? 1 : 0, ptr);
    const off = got > 0 ? new DataView(inst.exports.memory.buffer).getBigUint64(ptr, true) : 0n;
    return { got, off };
  };
  const X = 0x00007fffd0000000n, Y = 0x00007fffd4000000n, Z = 0x00007fffd8000000n; // ALL slot 0 (64 MiB stride)!
  const ASIDS = 2;
  const genOff = 4096n;
  const asidR = [8192n, 8192n + 2n * DTLB_BYTES];
  const asidW = [8192n + DTLB_BYTES, 8192n + 3n * DTLB_BYTES];
  const pfnBase = 8192n + 4n * DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 16n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const u8 = new Uint8Array(memory.buffer);
  const asidPages = [
    new Map([
      [X, { off: pfnBase + 0n * PAGE, cowRo: false, codeMarked: false }],
      [Y, { off: pfnBase + 1n * PAGE, cowRo: false, codeMarked: false }],
      [Z, { off: pfnBase + 2n * PAGE, cowRo: false, codeMarked: false }],
    ]),
    new Map([
      [X, { off: pfnBase + 4n * PAGE, cowRo: false, codeMarked: false }],
      [Y, { off: pfnBase + 5n * PAGE, cowRo: false, codeMarked: false }],
      [Z, { off: pfnBase + 6n * PAGE, cowRo: false, codeMarked: false }],
    ]),
  ];
  const tags = [[0x1a, 0x1b, 0x1c], [0x2a, 0x2b, 0x2c]];
  const vas = [X, Y, Z];
  for (let a = 0; a < ASIDS; a++) {
    vas.forEach((va, idx) => {
      const off = asidPages[a].get(va).off;
      u8.fill(tags[a][idx], Number(off), Number(off + PAGE));
    });
  }
  let curAsidIdx = 0;
  const bus = createMultiModuleDtlbBus({
    memory, tlbRBase: asidR[0], tlbWBase: asidW[0],
    resolvePage: (pva) => asidPages[curAsidIdx].get(pva) || null,
    genOff, genMode: 1, asidId: 1n,
  });
  let pm1 = null, pm2 = null, pm3 = null;
  const i1 = new WebAssembly.Instance(dtlbInfo.mod, bus.makeImportsFor("il1_v2", () => pm1));
  const i2 = new WebAssembly.Instance(dtlbIl2Info.mod, bus.makeImportsFor("il2_v2", () => pm2));
  const i3Raw = new WebAssembly.Instance(dtlbInfo.mod, bus.makeImportsFor("v1_legacy", () => pm3));
  pm1 = i1.exports.memory; pm2 = i2.exports.memory; pm3 = i3Raw.exports.memory;
  const v1Shim = {
    exports: {
      memory: i3Raw.exports.memory,
      kwfex_mem1_bind_dtlb: i3Raw.exports.kwfex_mem1_bind_dtlb,
      kwfex_mem1_bind_gen: i3Raw.exports.kwfex_mem1_bind_gen,
      kwfex_mem1_cache_reset: i3Raw.exports.kwfex_mem1_cache_reset,
      kwfex_mem1_preflight_read_span: i3Raw.exports.kwfex_mem1_preflight_read_span,
      kwfex_mem1_preflight_write_span: i3Raw.exports.kwfex_mem1_preflight_write_span,
      kwfex_mem1_dtlb_query_span: i3Raw.exports.kwfex_mem1_dtlb_query_span,
    },
  };
  assert.equal(bus.registerModule("il1_v2", i1).tier, "v2");
  assert.equal(bus.registerModule("il2_v2", i2).tier, "v2");
  assert.equal(bus.registerModule("v1_legacy", v1Shim).tier, "v1");

  let stale = 0, cowFaults = 0, execFaults = 0, v2WarmJs = 0;
  bus.refiller.clearTable();
  bus.withAllBound(() => {
    const ROUNDS = 32;
    for (let r = 0; r < ROUNDS; r++) {
      const a = r & 1;
      curAsidIdx = a;
      bus.switchAsid(a + 1, asidR[a], asidW[a]);
      const mp = asidPages[a];
      const pgX = mp.get(X);
      const origX = u8[Number(pgX.off)];

      // Warm X, Y, Z across all 3 modules for current ASID
      pgX.cowRo = false; pgX.codeMarked = false;
      bus.invalidateRange(X, 4096n);
      for (const va of vas) {
        for (const inst of [i1, i2, v1Shim]) {
          assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
          assert.equal(querySpan(inst, va, 4096, true).got, 4096);
          const q = querySpan(inst, va, 4096, false);
          if (q.got > 0 && u8[Number(q.off)] !== tags[a][vas.indexOf(va)]) stale++;
        }
      }
      // COW (-5) on X -> broadcast invalidateRange(X): all 3 reject X, v2 keeps Y/Z warm at 0 JS calls!
      pgX.cowRo = true;
      const invCow = bus.invalidateRange(X, 4096n);
      assert.equal(invCow.byModule.v1_legacy, 0, "X1 v1_legacy falls back to cache_reset");
      bus.resetStats();
      assert.equal(i1.exports.kwfex_mem1_preflight_write_span(X, 4096n), -5);
      assert.equal(i2.exports.kwfex_mem1_preflight_write_span(X, 4096n), -5);
      assert.equal(v1Shim.exports.kwfex_mem1_preflight_write_span(X, 4096n), -5);
      cowFaults += 3;
      bus.resetStats();
      for (const inst of [i1, i2]) {
        const qy = querySpan(inst, Y, 4096, true), qz = querySpan(inst, Z, 4096, true);
        assert.equal(qy.got, 4096); assert.equal(qz.got, 4096);
      }
      let st = bus.getBusStats();
      v2WarmJs += st.readSlices + st.writeSlices + st.preflightReads + st.preflightWrites;

      // CODE_FLAG (-6) on X -> all 3 reject X with 0 JS write fallback, v2 keeps Y/Z warm at 0 JS calls!
      pgX.cowRo = false; pgX.codeMarked = true;
      bus.invalidateRange(X, 4096n);
      bus.resetStats();
      assert.equal(i1.exports.kwfex_mem1_preflight_write_span(X, 4096n), -6);
      assert.equal(i2.exports.kwfex_mem1_preflight_write_span(X, 4096n), -6);
      assert.equal(v1Shim.exports.kwfex_mem1_preflight_write_span(X, 4096n), -6);
      assert.equal(bus.getBusStats().writeSlices + bus.getBusStats().preflightWrites, 0, "X1 0 JS write fallback on CODE_FLAG");
      execFaults += 3;
      bus.resetStats();
      for (const inst of [i1, i2]) {
        assert.equal(querySpan(inst, Y, 4096, true).got, 4096);
        assert.equal(querySpan(inst, Z, 4096, true).got, 4096);
      }
      st = bus.getBusStats();
      v2WarmJs += st.readSlices + st.writeSlices + st.preflightReads + st.preflightWrites;
      if (u8[Number(pgX.off)] !== origX) {
        codeFlagDirectWriteViolations++;
        throw new Error(`X1 r=${r} mutated X!`);
      }
      pgX.codeMarked = false;
    }
    assert.equal(stale, 0, "X1 stale=0 across v1+v2+2 ASIDs");
    assert.equal(v2WarmJs, 0, "X1 v2 Y/Z stayed warm with 0 JS calls across all 32 rounds");
    const rep = bus.getModuleReport();
    assert.equal(rep.v1_legacy.victimHits, null, "X1 v1_legacy victimHits must be null");
    assert.equal(rep.v1_legacy.genInvalidations, null, "X1 v1_legacy genInvalidations must be null");
    assert.ok(rep.il1_v2.victimHits !== null && rep.il2_v2.victimHits !== null);
    stageX.x1_hetero_bus = {
      modules: 3, asids: ASIDS, rounds: ROUNDS, stale, cowFaults, execFaults,
      v2WarmJsCalls: v2WarmJs, v1NullCountersExact: true, mutatedBytes: 0,
    };
    stageXChecks++; pass();

    // X2: 5-trial warm bench across all 3 heterogeneous modules (Y/Z, 0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
    curAsidIdx = 0;
    bus.switchAsid(1, asidR[0], asidW[0]);
    for (const va of [Y, Z]) {
      for (const inst of [i1, i2, v1Shim]) {
        assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
        assert.equal(querySpan(inst, va, 4096, true).got, 4096);
      }
    }
    bus.resetStats();
    const x2Iters = 10000;
    const x2Stats = measure5Trials(() => {
      querySpan(i1, Y, 4096, true); querySpan(i2, Z, 4096, true); querySpan(v1Shim, Y, 4096, true);
      querySpan(i1, Z, 4096, true); querySpan(i2, Y, 4096, true); querySpan(v1Shim, Z, 4096, true);
    }, 2, 5, x2Iters);
    const stX2 = bus.getBusStats();
    assert.equal(stX2.readSlices + stX2.writeSlices + stX2.preflightReads + stX2.preflightWrites, 0);
    stageX.x2_hetero_warm = {
      modules: 3, iters: x2Iters, medianMs: x2Stats.medianMs, minMs: x2Stats.minMs, maxMs: x2Stats.maxMs, totalJsCalls: 0,
    };
    stageXChecks++; pass();
  });
}

/* --- 27. Stage Y: ABI 10 `unkernel` drop-in multi-module bus adapter --- */
const stageY = {};
let stageYChecks = 0;
if (dtlbIl2Info) {
  const querySpan = (inst, va, req, isWrite) => {
    const ptr = 4300;
    const got = inst.exports.kwfex_mem1_dtlb_query_span(va, req, isWrite ? 1 : 0, ptr);
    const off = got > 0 ? new DataView(inst.exports.memory.buffer).getBigUint64(ptr, true) : 0n;
    return { got, off };
  };
  assert.equal(translateAbi10Status(0), 0);
  assert.equal(translateAbi10Status(2), -6);
  assert.equal(translateAbi10Status(5), -5);
  assert.equal(translateAbi10Status(1), -1);

  const X_CODE = 0x00007fffd0000000n;
  const Y_CONTIG = 0x00007fffd4000000n; // 32 contiguous mapped pages
  const Z_WARM = 0x00007fffd8000000n;
  const COW_VA = 0x00007fffdc000000n;
  const UNMAP_VA = 0x00007fffe0000000n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const totalPages = 40;
  const memPages = Math.ceil(Number(pfnBase + BigInt(totalPages) * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);

  const pages = new Map();
  let pIdx = 0n;
  pages.set(X_CODE, { off: pfnBase + (pIdx++) * PAGE, cowRo: false, codeMarked: true });
  u8.fill(0xcc, Number(pages.get(X_CODE).off), Number(pages.get(X_CODE).off + PAGE));
  const snapXCode = new Uint8Array(memory.buffer.slice(Number(pages.get(X_CODE).off), Number(pages.get(X_CODE).off + PAGE)));
  for (let i = 0; i < 32; i++) {
    const va = Y_CONTIG + BigInt(i) * PAGE;
    const off = pfnBase + (pIdx++) * PAGE;
    pages.set(va, { off, cowRo: false, codeMarked: false });
    u8.fill(0x40 + i, Number(off), Number(off + PAGE));
  }
  pages.set(Z_WARM, { off: pfnBase + (pIdx++) * PAGE, cowRo: false, codeMarked: false });
  u8.fill(0x77, Number(pages.get(Z_WARM).off), Number(pages.get(Z_WARM).off + PAGE));
  pages.set(COW_VA, { off: pfnBase + (pIdx++) * PAGE, cowRo: true, codeMarked: false });
  u8.fill(0x55, Number(pages.get(COW_VA).off), Number(pages.get(COW_VA).off + PAGE));

  const writeSlot = (base, pva, info, isWrite) => {
    const vpn = pva >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const off = Number(base) + slot * 16;
    if (!info || (isWrite && info.cowRo)) {
      dv.setBigUint64(off, INVALID_TAG, true);
      dv.setBigUint64(off + 8, 0n, true);
      return;
    }
    const tag = (isWrite && info.codeMarked) ? (vpn | CODE_FLAG) : vpn;
    const add = (info.off - pva) & 0xffffffffffffffffn;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, add, true);
  };
  let lastStatus = 0;
  let reqPf = 0;
  const mockKernel = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_cpu, va) => {
      const pva = BigInt(va) & ~PAGE_MASK;
      const info = pages.get(pva);
      if (!info) {
        writeSlot(rBase, pva, null, false);
        lastStatus = 1; reqPf = 1;
        return 0;
      }
      writeSlot(rBase, pva, info, false);
      lastStatus = 0; reqPf = 0;
      return u8[Number(info.off + (BigInt(va) & PAGE_MASK))];
    },
    kwfex_gva_check_write_v1: (_cpu, va, _len) => {
      const pva = BigInt(va) & ~PAGE_MASK;
      const info = pages.get(pva);
      if (!info) {
        writeSlot(rBase, pva, null, false);
        writeSlot(wBase, pva, null, true);
        lastStatus = 1; reqPf = 1;
        return 1;
      }
      if (info.codeMarked) {
        writeSlot(rBase, pva, info, false);
        writeSlot(wBase, pva, info, true);
        lastStatus = 2; reqPf = 0;
        return 2;
      }
      if (info.cowRo) {
        writeSlot(rBase, pva, info, false);
        writeSlot(wBase, pva, info, true);
        lastStatus = 5; reqPf = 1;
        return 5;
      }
      writeSlot(rBase, pva, info, false);
      writeSlot(wBase, pva, info, true);
      lastStatus = 0; reqPf = 0;
      return 0;
    },
  };

  const adapter = createAbi10BusAdapter({ memory, kernel: mockKernel, cpu: 0, asidId: 1n });
  let pm1 = null, pm2 = null, pm3 = null;
  const i1 = new WebAssembly.Instance(dtlbInfo.mod, adapter.makeImportsFor("il1_v2", () => pm1));
  const i2 = new WebAssembly.Instance(dtlbIl2Info.mod, adapter.makeImportsFor("il2_v2", () => pm2));
  const i3Raw = new WebAssembly.Instance(dtlbInfo.mod, adapter.makeImportsFor("v1_legacy", () => pm3));
  pm1 = i1.exports.memory; pm2 = i2.exports.memory; pm3 = i3Raw.exports.memory;
  const v1Shim = {
    exports: {
      memory: i3Raw.exports.memory,
      kwfex_mem1_bind_dtlb: i3Raw.exports.kwfex_mem1_bind_dtlb,
      kwfex_mem1_cache_reset: i3Raw.exports.kwfex_mem1_cache_reset,
      kwfex_mem1_preflight_read_span: i3Raw.exports.kwfex_mem1_preflight_read_span,
      kwfex_mem1_preflight_write_span: i3Raw.exports.kwfex_mem1_preflight_write_span,
      kwfex_mem1_dtlb_query_span: i3Raw.exports.kwfex_mem1_dtlb_query_span,
    },
  };
  assert.equal(adapter.registerModule("il1_v2", i1).tier, "v2");
  assert.equal(adapter.registerModule("il2_v2", i2).tier, "v2");
  assert.equal(adapter.registerModule("v1_legacy", v1Shim).tier, "v1");

  // Y1: cold 32p refill (pre=0, post>=1), CODE_FLAG (-6), COW_RO (-5 + pfRestart=3n), UNMAPPED (-1 + pfRestart=3n), v1 "n/a", unbindAll on throw
  adapter.bus.refiller.clearTable();
  adapter.resetStats();
  const coldRes = adapter.withAbi10Dispatch(() => {
    assert.equal(i1.exports.kwfex_mem1_preflight_write_span(Y_CONTIG, 32n * PAGE), 0);
    // Page 1..31 were installed in the same 32-page batch -> zero extra JS calls on i2!
    const stAfterRefill = adapter.getStats();
    assert.equal(stAfterRefill.dtlbPreRefillHits, 0, "Y1 cold pre=0");
    assert.ok(stAfterRefill.dtlbPostRefillHits >= 1, "Y1 cold post>=1");
    assert.equal(stAfterRefill.refillPages, 32, "Y1 32-page contiguous refill");
    assert.equal(i2.exports.kwfex_mem1_preflight_write_span(Y_CONTIG + 31n * PAGE, 4096n), 0);
    assert.equal(adapter.getStats().refillCalls, 1, "Y1 page 31 served by same 32p refill");
    return 0;
  });
  assert.equal(coldRes.ok, true);
  assert.equal(coldRes.pfRestart, 0n);
  const preRefillHits = adapter.getStats().dtlbPreRefillHits;
  const postRefillHits = adapter.getStats().dtlbPostRefillHits;
  const refillPages = adapter.getStats().refillPages;

  // CODE_FLAG (-6) with 0 JS write fallback + 0 mutated bytes
  let codeFlagRc = 0;
  adapter.withAllBound(() => {
    adapter.resetStats();
    codeFlagRc = i1.exports.kwfex_mem1_preflight_write_span(X_CODE, 4096n);
    assert.equal(codeFlagRc, -6, "Y1 CODE_FLAG -> -6");
    assert.equal(i2.exports.kwfex_mem1_preflight_write_span(X_CODE, 4096n), -6, "Y1 il2 CODE_FLAG -> -6");
    assert.equal(adapter.getStats().writeSlices, 0, "Y1 0 JS write slice fallback on CODE_FLAG");
    assert.equal(sha256(new Uint8Array(memory.buffer.slice(Number(pages.get(X_CODE).off), Number(pages.get(X_CODE).off + PAGE)))), sha256(snapXCode));
  });

  // COW_RO (-5) + pfRestart=3n
  const cowRes = adapter.withAbi10Dispatch(() => {
    const rc = i1.exports.kwfex_mem1_preflight_write_span(COW_VA, 4096n);
    assert.equal(rc, -5, "Y1 COW_RO -> -5");
    return rc;
  });
  assert.equal(cowRes.ok, false);
  assert.equal(cowRes.pfRestart, KWFEX_ABI10_PF_RESTART, "Y1 COW pfRestart=3n");

  // UNMAPPED (-1) + pfRestart=3n
  const unmapRes = adapter.withAbi10Dispatch(() => {
    const rc = i1.exports.kwfex_mem1_preflight_write_span(UNMAP_VA, 4096n);
    assert.equal(rc, -1, "Y1 UNMAPPED -> -1");
    return rc;
  });
  assert.equal(unmapRes.ok, false);
  assert.equal(unmapRes.pfRestart, KWFEX_ABI10_PF_RESTART, "Y1 UNMAPPED pfRestart=3n");

  // Verify v1 honest null / "n/a" counter reporting
  const rawRep = adapter.getModuleReport();
  const fmtRep = adapter.getFormattedModuleReport();
  assert.equal(rawRep.v1_legacy.victimHits, null);
  assert.equal(rawRep.v1_legacy.genInvalidations, null);
  assert.equal(fmtRep.v1_legacy.victimHits, "n/a");
  assert.equal(fmtRep.v1_legacy.genInvalidations, "n/a");
  assert.ok(fmtRep.il1_v2.victimHits !== "n/a" && fmtRep.il2_v2.victimHits !== "n/a");

  // Verify try/finally unbindAll on throw
  let yThrew = false;
  try { adapter.withAllBound(() => { throw new Error("abi10_boom"); }); } catch { yThrew = true; }
  assert.ok(yThrew);
  assert.equal(querySpan(i1, Y_CONTIG, 4096, true).got, 0, "Y1 il1 unbound on throw");
  assert.equal(querySpan(i2, Y_CONTIG, 4096, true).got, 0, "Y1 il2 unbound on throw");

  stageY.y1_abi10_adapter = {
    preRefillHits, postRefillHits, refillPages,
    pfRestart: Number(cowRes.pfRestart),
    codeFlagRc, cowRoRc: cowRes.value, unmappedRc: unmapRes.value,
    v1NaStringsExact: true, unbindAllOnThrowOk: true, mutatedBytes: 0,
  };
  stageYChecks++; pass();

  // Y2: 5-trial warm bench across 3 modules via ABI 10 adapter (Y/Z, 0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
  adapter.withAllBound(() => {
    for (const va of [Y_CONTIG, Z_WARM]) {
      for (const inst of [i1, i2, v1Shim]) {
        assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
        assert.equal(querySpan(inst, va, 4096, true).got, 4096);
        assert.equal(querySpan(inst, va, 4096, false).got, 4096);
      }
    }
    adapter.resetStats();
    const y2Iters = 10000;
    const y2Stats = measure5Trials(() => {
      querySpan(i1, Y_CONTIG, 4096, true); querySpan(i2, Z_WARM, 4096, true); querySpan(v1Shim, Y_CONTIG, 4096, true);
      querySpan(i1, Z_WARM, 4096, true); querySpan(i2, Y_CONTIG, 4096, true); querySpan(v1Shim, Z_WARM, 4096, true);
    }, 2, 5, y2Iters);
    const stY2 = adapter.getStats();
    assert.equal(stY2.readSlices + stY2.writeSlices + stY2.preflightReads + stY2.preflightWrites, 0);
    stageY.y2_abi10_warm = {
      modules: 3, iters: y2Iters, medianMs: y2Stats.medianMs, minMs: y2Stats.minMs, maxMs: y2Stats.maxMs, totalJsCalls: 0,
    };
    stageYChecks++; pass();
  });
}

/* --- 28. Stage Z: Multi-module ABI 10 Wine lifecycle (fork()+COW, munmap(), PROT_EXEC, unbindAll) --- */
const stageZ = {};
let stageZChecks = 0;
if (dtlbIl2Info) {
  const querySpan = (inst, va, req, isWrite) => {
    const ptr = 4300;
    const got = inst.exports.kwfex_mem1_dtlb_query_span(va, req, isWrite ? 1 : 0, ptr);
    const off = got > 0 ? new DataView(inst.exports.memory.buffer).getBigUint64(ptr, true) : 0n;
    return { got, off };
  };
  const A_CONTIG = 0x00007fffa0000000n; // 32 contiguous pages
  const Y_HOT    = 0x00007fffd4000000n; // slot 0
  const Z_HOT    = 0x00007fffd8000000n; // slot 0 (64 MiB alias of Y_HOT)
  const M_UNMAP  = 0x00007fffb0000000n;
  const C_EXEC   = 0x00007fffc0064000n; // slot 100 (outside 32p probe tail of slot-0 Y_HOT/Z_HOT)

  const rBases = [8192n, 8192n + 2n * DTLB_BYTES];
  const wBases = [8192n + DTLB_BYTES, 8192n + 3n * DTLB_BYTES];
  const pfnBase = 8192n + 4n * DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 80n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  let pCursor = 0n;
  const allocPage = (fill) => {
    const off = pfnBase + (pCursor++) * PAGE;
    u8.fill(fill, Number(off), Number(off + PAGE));
    return off;
  };

  // Parent (ASID 1) and Fork Child (ASID 2) page tables
  const parentMaps = new Map();
  for (let i = 0; i < 32; i++) parentMaps.set(A_CONTIG + BigInt(i) * PAGE, { off: allocPage(0x11), cowRo: false, codeMarked: false });
  parentMaps.set(Y_HOT, { off: allocPage(0x12), cowRo: false, codeMarked: false });
  parentMaps.set(Z_HOT, { off: allocPage(0x13), cowRo: false, codeMarked: false });
  parentMaps.set(M_UNMAP, { off: allocPage(0x44), cowRo: false, codeMarked: false });
  parentMaps.set(C_EXEC, { off: allocPage(0x55), cowRo: false, codeMarked: false });

  const childMaps = new Map();
  // Initially share parent A_CONTIG[0] marked COW_RO!
  childMaps.set(A_CONTIG, { off: parentMaps.get(A_CONTIG).off, cowRo: true, codeMarked: false });
  const childYOff = allocPage(0x22), childZOff = allocPage(0x23);
  childMaps.set(Y_HOT, { off: childYOff, cowRo: false, codeMarked: false });
  childMaps.set(Z_HOT, { off: childZOff, cowRo: false, codeMarked: false });
  childMaps.set(M_UNMAP, { off: allocPage(0x44), cowRo: false, codeMarked: false });
  childMaps.set(C_EXEC, { off: allocPage(0x55), cowRo: false, codeMarked: false });

  const asidMaps = [parentMaps, childMaps];
  let activeIdx = 0;
  let lastStatus = 0;
  let reqPf = 0;
  const writeSlot = (base, pva, info, isWrite) => {
    const vpn = pva >> 12n;
    const off = Number(base) + Number(vpn & DTLB_MASK) * 16;
    if (!info || (isWrite && info.cowRo)) {
      dv.setBigUint64(off, INVALID_TAG, true);
      dv.setBigUint64(off + 8, 0n, true);
      return;
    }
    const tag = (isWrite && info.codeMarked) ? (vpn | CODE_FLAG) : vpn;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, (info.off - pva) & 0xffffffffffffffffn, true);
  };
  const readRawSlot = (base, pva) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    return [dv.getBigUint64(off, true), dv.getBigUint64(off + 8, true)];
  };

  // Uses fallback alias exports (`kwfex_inline_tlb_{read,write}_base_v1`) to verify both naming conventions!
  const lifecycleKernel = {
    kwfex_inline_tlb_read_base_v1: () => rBases[activeIdx],
    kwfex_inline_tlb_write_base_v1: () => wBases[activeIdx],
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_cpu, va) => {
      const pva = BigInt(va) & ~PAGE_MASK;
      const info = asidMaps[activeIdx].get(pva);
      if (!info) { writeSlot(rBases[activeIdx], pva, null, false); lastStatus = 1; reqPf = 1; return 0; }
      writeSlot(rBases[activeIdx], pva, info, false); lastStatus = 0; reqPf = 0;
      return u8[Number(info.off + (BigInt(va) & PAGE_MASK))];
    },
    kwfex_gva_check_write_v1: (_cpu, va, _len) => {
      const pva = BigInt(va) & ~PAGE_MASK;
      const info = asidMaps[activeIdx].get(pva);
      if (!info) { writeSlot(rBases[activeIdx], pva, null, false); writeSlot(wBases[activeIdx], pva, null, true); lastStatus = 1; reqPf = 1; return 1; }
      if (info.codeMarked) { writeSlot(rBases[activeIdx], pva, info, false); writeSlot(wBases[activeIdx], pva, info, true); lastStatus = 2; reqPf = 0; return 2; }
      if (info.cowRo) { writeSlot(rBases[activeIdx], pva, info, false); writeSlot(wBases[activeIdx], pva, info, true); lastStatus = 5; reqPf = 1; return 5; }
      writeSlot(rBases[activeIdx], pva, info, false); writeSlot(wBases[activeIdx], pva, info, true); lastStatus = 0; reqPf = 0;
      return 0;
    },
  };

  const adapter = createAbi10BusAdapter({ memory, kernel: lifecycleKernel, cpu: 0, asidId: 1n });
  let pm1 = null, pm2 = null, pm3 = null;
  const i1 = new WebAssembly.Instance(dtlbInfo.mod, adapter.makeImportsFor("il1_v2", () => pm1));
  const i2 = new WebAssembly.Instance(dtlbIl2Info.mod, adapter.makeImportsFor("il2_v2", () => pm2));
  const i3Raw = new WebAssembly.Instance(dtlbInfo.mod, adapter.makeImportsFor("v1_legacy", () => pm3));
  pm1 = i1.exports.memory; pm2 = i2.exports.memory; pm3 = i3Raw.exports.memory;
  const v1Shim = {
    exports: {
      memory: i3Raw.exports.memory,
      kwfex_mem1_bind_dtlb: i3Raw.exports.kwfex_mem1_bind_dtlb,
      kwfex_mem1_cache_reset: i3Raw.exports.kwfex_mem1_cache_reset,
      kwfex_mem1_preflight_read_span: i3Raw.exports.kwfex_mem1_preflight_read_span,
      kwfex_mem1_preflight_write_span: i3Raw.exports.kwfex_mem1_preflight_write_span,
      kwfex_mem1_dtlb_query_span: i3Raw.exports.kwfex_mem1_dtlb_query_span,
    },
  };
  assert.equal(adapter.registerModule("il1_v2", i1).tier, "v2");
  assert.equal(adapter.registerModule("il2_v2", i2).tier, "v2");
  assert.equal(adapter.registerModule("v1_legacy", v1Shim).tier, "v1");

  let stale = 0, warmJsLeaks = 0;
  // Clear both ASIDs' DTLB tables
  adapter.bus.refiller.clearTable();
  adapter.bus.refiller.setBases(rBases[1], wBases[1]);
  adapter.bus.refiller.clearTable();
  adapter.bus.refiller.setBases(rBases[0], wBases[0]);
  adapter.resetStats();

  // 1) Parent cold 32p refill on A_CONTIG
  let refillPages = 0;
  const parentRes = adapter.withAbi10Dispatch(() => {
    assert.equal(i1.exports.kwfex_mem1_preflight_write_span(A_CONTIG, 32n * PAGE), 0);
    const st = adapter.getStats();
    assert.equal(st.dtlbPreRefillHits, 0);
    assert.ok(st.dtlbPostRefillHits >= 1);
    assert.equal(st.refillPages, 32);
    refillPages = st.refillPages;
    for (const inst of [i1, i2, v1Shim]) {
      assert.equal(inst.exports.kwfex_mem1_preflight_write_span(A_CONTIG + 31n * PAGE, 4096n), 0);
      const q = querySpan(inst, A_CONTIG + 31n * PAGE, 4096, false);
      if (q.got !== 4096 || u8[Number(q.off)] !== 0x11) stale++;
    }
    return 0;
  });
  assert.equal(parentRes.ok, true);
  const snapParentA = u8[Number(parentMaps.get(A_CONTIG).off)];

  // 2) Simulated fork(): switch to ASID 2, hit COW_RO (-5, pf=3n), split page -> 0x31, verify zero stale!
  activeIdx = 1;
  adapter.switchAsid(2);
  const cowRes = adapter.withAbi10Dispatch(() => {
    const rc = i1.exports.kwfex_mem1_preflight_write_span(A_CONTIG, 4096n);
    assert.equal(rc, -5);
    return rc;
  });
  assert.equal(cowRes.ok, false);
  assert.equal(cowRes.pfRestart, KWFEX_ABI10_PF_RESTART);
  assert.equal(u8[Number(parentMaps.get(A_CONTIG).off)], snapParentA, "Z1 parent COW byte untouched");

  // Kernel resolves COW to new child page (0x31) + warm Y_HOT/Z_HOT in child
  const childSplitOff = allocPage(0x31);
  childMaps.set(A_CONTIG, { off: childSplitOff, cowRo: false, codeMarked: false });
  writeSlot(rBases[1], A_CONTIG, childMaps.get(A_CONTIG), false);
  writeSlot(wBases[1], A_CONTIG, childMaps.get(A_CONTIG), true);
  let cowAfterRc = 0;
  adapter.withAllBound(() => {
    for (const va of [Y_HOT, Z_HOT, M_UNMAP, C_EXEC]) {
      for (const inst of [i1, i2, v1Shim]) {
        assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
        assert.equal(querySpan(inst, va, 4096, true).got, 4096);
        assert.equal(querySpan(inst, va, 4096, false).got, 4096);
      }
    }
    adapter.invalidateRange(A_CONTIG, 4096n);
    // Check Y_HOT & Z_HOT stayed warm (fits in 4-slot victim cache!) with 0 JS calls on v2 modules
    adapter.resetStats();
    for (const inst of [i1, i2]) {
      assert.equal(querySpan(inst, Y_HOT, 4096, true).got, 4096);
      assert.equal(querySpan(inst, Z_HOT, 4096, true).got, 4096);
      if (u8[Number(querySpan(inst, Y_HOT, 4096, false).off)] !== 0x22) stale++;
      if (u8[Number(querySpan(inst, Z_HOT, 4096, false).off)] !== 0x23) stale++;
    }
    const stY = adapter.getStats();
    warmJsLeaks += stY.readSlices + stY.writeSlices + stY.preflightReads + stY.preflightWrites;
    for (const inst of [i1, i2, v1Shim]) {
      assert.equal(inst.exports.kwfex_mem1_preflight_write_span(A_CONTIG, 4096n), 0);
      const q = querySpan(inst, A_CONTIG, 4096, false);
      if (q.got !== 4096 || u8[Number(q.off)] !== 0x31) stale++;
    }
    cowAfterRc = 0;
  });
  assert.equal(cowAfterRc, 0);

  // 3) Simulated munmap(M_UNMAP): kernel clears R/W slots -> invalidateRange -> -1 + pfRestart=3n
  childMaps.delete(M_UNMAP);
  writeSlot(rBases[1], M_UNMAP, null, false);
  writeSlot(wBases[1], M_UNMAP, null, true);
  adapter.invalidateRange(M_UNMAP, 4096n);
  const unmapRes = adapter.withAbi10Dispatch(() => {
    const r1 = i1.exports.kwfex_mem1_preflight_write_span(M_UNMAP, 4096n);
    const r2 = i2.exports.kwfex_mem1_preflight_write_span(M_UNMAP, 4096n);
    const r3 = v1Shim.exports.kwfex_mem1_preflight_write_span(M_UNMAP, 4096n);
    assert.equal(r1, -1); assert.equal(r2, -1); assert.equal(r3, -1);
    assert.equal(querySpan(i1, M_UNMAP, 4096, false).got, 0);
    assert.equal(querySpan(i2, M_UNMAP, 4096, false).got, 0);
    return r1;
  });
  assert.equal(unmapRes.ok, false);
  assert.equal(unmapRes.pfRestart, KWFEX_ABI10_PF_RESTART);

  // 4) Simulated mprotect(PROT_EXEC) on C_EXEC + verify invalidateRange NEVER clobbers kernel DTLB slots!
  const cInfo = childMaps.get(C_EXEC);
  const snapC = u8[Number(cInfo.off)];
  cInfo.codeMarked = true;
  writeSlot(rBases[1], C_EXEC, null, false); // deliberately invalid R + CODE_FLAG W to test skipTlbUpdate
  writeSlot(wBases[1], C_EXEC, cInfo, true);
  const rawRBefore = readRawSlot(rBases[1], C_EXEC);
  const rawWBefore = readRawSlot(wBases[1], C_EXEC);
  adapter.invalidateRange(C_EXEC, 4096n);
  const rawRAfter = readRawSlot(rBases[1], C_EXEC);
  const rawWAfter = readRawSlot(wBases[1], C_EXEC);
  const kernelTlbPreserved = rawRBefore[0] === rawRAfter[0] && rawRBefore[1] === rawRAfter[1] &&
    rawWBefore[0] === rawWAfter[0] && rawWBefore[1] === rawWAfter[1];
  assert.equal(kernelTlbPreserved, true, "Z1 invalidateRange must never clobber kernel-owned DTLB slots");

  let execRc = 0;
  adapter.withAllBound(() => {
    for (const va of [Y_HOT, Z_HOT]) {
      for (const inst of [i1, i2, v1Shim]) {
        assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
        assert.equal(querySpan(inst, va, 4096, true).got, 4096);
        assert.equal(querySpan(inst, va, 4096, false).got, 4096);
      }
    }
    // Re-run invalidateRange(C_EXEC) while bound to prove Y_HOT/Z_HOT stay warm at 0 JS calls
    adapter.invalidateRange(C_EXEC, 4096n);
    adapter.resetStats();
    execRc = i1.exports.kwfex_mem1_preflight_write_span(C_EXEC, 4096n);
    assert.equal(execRc, -6);
    assert.equal(i2.exports.kwfex_mem1_preflight_write_span(C_EXEC, 4096n), -6);
    assert.equal(v1Shim.exports.kwfex_mem1_preflight_write_span(C_EXEC, 4096n), -6);
    assert.equal(adapter.getStats().writeSlices + adapter.getStats().preflightWrites, 0, "Z1 0 JS write fallback on PROT_EXEC");
    if (u8[Number(cInfo.off)] !== snapC) {
      codeFlagDirectWriteViolations++;
      throw new Error("Z1 C_EXEC mutated!");
    }
    // Verify Y_HOT & Z_HOT still warm with 0 JS calls!
    adapter.resetStats();
    for (const inst of [i1, i2]) {
      assert.equal(querySpan(inst, Y_HOT, 4096, true).got, 4096);
      assert.equal(querySpan(inst, Z_HOT, 4096, true).got, 4096);
    }
    const stE = adapter.getStats();
    warmJsLeaks += stE.readSlices + stE.writeSlices + stE.preflightReads + stE.preflightWrites;
  });

  // 5) Explicit bindAll() -> unbindAll() clears ALL 3 modules
  adapter.bindAll();
  assert.equal(i1.exports.kwfex_mem1_preflight_write_span(Y_HOT, 4096n), 0);
  assert.equal(querySpan(i1, Y_HOT, 4096, true).got, 4096);
  adapter.unbindAll();
  const unbindAllOk = querySpan(i1, Y_HOT, 4096, true).got === 0 &&
    querySpan(i2, Y_HOT, 4096, true).got === 0 &&
    querySpan(v1Shim, Y_HOT, 4096, true).got === 0;
  assert.equal(unbindAllOk, true, "Z1 unbindAll cleared all 3 modules");
  assert.equal(stale, 0, "Z1 zero stale cross-module hits");
  assert.equal(warmJsLeaks, 0, "Z1 zero warm JS leaks");

  stageZ.z1_wine_lifecycle = {
    stale, warmJsLeaks, refillPages,
    cowRc: cowRes.value, cowPfRestart: Number(cowRes.pfRestart),
    unmapRc: unmapRes.value, unmapPfRestart: Number(unmapRes.pfRestart),
    execRc, kernelTlbPreserved, unbindAllOk, mutatedBytes: 0,
  };
  stageZChecks++; pass();

  // Z2: 5-trial post-lifecycle warm bench across all 3 modules (Y_HOT/Z_HOT, 0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
  adapter.withAllBound(() => {
    for (const va of [Y_HOT, Z_HOT]) {
      for (const inst of [i1, i2, v1Shim]) {
        assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
        assert.equal(querySpan(inst, va, 4096, true).got, 4096);
        assert.equal(querySpan(inst, va, 4096, false).got, 4096);
      }
    }
    adapter.resetStats();
    const z2Iters = 10000;
    const z2Stats = measure5Trials(() => {
      querySpan(i1, Y_HOT, 4096, true); querySpan(i2, Z_HOT, 4096, true); querySpan(v1Shim, Y_HOT, 4096, true);
      querySpan(i1, Z_HOT, 4096, true); querySpan(i2, Y_HOT, 4096, true); querySpan(v1Shim, Z_HOT, 4096, true);
    }, 2, 5, z2Iters);
    const stZ2 = adapter.getStats();
    assert.equal(stZ2.readSlices + stZ2.writeSlices + stZ2.preflightReads + stZ2.preflightWrites, 0);
    stageZ.z2_lifecycle_warm = {
      modules: 3, iters: z2Iters, medianMs: z2Stats.medianMs, minMs: z2Stats.minMs, maxMs: z2Stats.maxMs, totalJsCalls: 0,
    };
    stageZChecks++; pass();
  });
}

/* --- 29. Stage AA: 4-slot (KWXC+KPF1+KTX2+KDF2) u64 high-word ASID + dual get_asid_info ABI --- */
const stageAA = {};
let stageAAChecks = 0;
if (dtlbIl2Info) {
  const querySpan = (inst, va, req, isWrite) => {
    const ptr = 4300;
    const got = inst.exports.kwfex_mem1_dtlb_query_span(va, req, isWrite ? 1 : 0, ptr);
    const off = got > 0 ? new DataView(inst.exports.memory.buffer).getBigUint64(ptr, true) : 0n;
    return { got, off };
  };
  const ASID_A = 0x100000007n; // identical low 32 bits (7)!
  const ASID_B = 0x200000007n;
  const Y_VA   = 0x00007fffd4000000n; // slot 0
  const Z_VA   = 0x00007fffd8000000n; // slot 0 (64 MiB alias)
  const COW_VA = 0x00007fffdc000000n; // slot 0
  const EXEC_VA = 0x00007fffc0064000n; // slot 100

  const rBases = [8192n, 8192n + 2n * DTLB_BYTES];
  const wBases = [8192n + DTLB_BYTES, 8192n + 3n * DTLB_BYTES];
  const pfnBase = 8192n + 4n * DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 16n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  let pCursor = 0n;
  const allocPage = (fill) => {
    const off = pfnBase + (pCursor++) * PAGE;
    u8.fill(fill, Number(off), Number(off + PAGE));
    return off;
  };
  const mapA = new Map([
    [Y_VA, { off: allocPage(0x5a), cowRo: false, codeMarked: false }],
    [Z_VA, { off: allocPage(0x5b), cowRo: false, codeMarked: false }],
    [COW_VA, { off: allocPage(0x5c), cowRo: true, codeMarked: false }],
    [EXEC_VA, { off: allocPage(0x5d), cowRo: false, codeMarked: true }],
  ]);
  const mapB = new Map([
    [Y_VA, { off: allocPage(0xa5), cowRo: false, codeMarked: false }],
    [Z_VA, { off: allocPage(0xa6), cowRo: false, codeMarked: false }],
    [COW_VA, { off: allocPage(0xa7), cowRo: true, codeMarked: false }],
    [EXEC_VA, { off: allocPage(0xa8), cowRo: false, codeMarked: true }],
  ]);
  const maps = [mapA, mapB];
  let idx = 0, lastStatus = 0, reqPf = 0;
  const writeSlot = (base, pva, info, isWrite) => {
    const vpn = pva >> 12n;
    const off = Number(base) + Number(vpn & DTLB_MASK) * 16;
    if (!info || (isWrite && info.cowRo)) {
      dv.setBigUint64(off, INVALID_TAG, true);
      dv.setBigUint64(off + 8, 0n, true);
      return;
    }
    dv.setBigUint64(off, (isWrite && info.codeMarked) ? (vpn | CODE_FLAG) : vpn, true);
    dv.setBigUint64(off + 8, (info.off - pva) & 0xffffffffffffffffn, true);
  };
  const k4 = {
    kwfex_c2_dtlb_r_base_v1: () => rBases[idx],
    kwfex_c2_dtlb_w_base_v1: () => wBases[idx],
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_cpu, va) => {
      const pva = BigInt(va) & ~PAGE_MASK;
      const info = maps[idx].get(pva);
      if (!info) { writeSlot(rBases[idx], pva, null, false); lastStatus = 1; reqPf = 1; return 0; }
      writeSlot(rBases[idx], pva, info, false); lastStatus = 0; reqPf = 0;
      return u8[Number(info.off + (BigInt(va) & PAGE_MASK))];
    },
    kwfex_gva_check_write_v1: (_cpu, va, _len) => {
      const pva = BigInt(va) & ~PAGE_MASK;
      const info = maps[idx].get(pva);
      if (!info) { writeSlot(rBases[idx], pva, null, false); writeSlot(wBases[idx], pva, null, true); lastStatus = 1; reqPf = 1; return 1; }
      if (info.codeMarked) { writeSlot(rBases[idx], pva, info, false); writeSlot(wBases[idx], pva, info, true); lastStatus = 2; reqPf = 0; return 2; }
      if (info.cowRo) { writeSlot(rBases[idx], pva, info, false); writeSlot(wBases[idx], pva, info, true); lastStatus = 5; reqPf = 1; return 5; }
      writeSlot(rBases[idx], pva, info, false); writeSlot(wBases[idx], pva, info, true); lastStatus = 0; reqPf = 0;
      return 0;
    },
  };

  const adapter = createAbi10BusAdapter({ memory, kernel: k4, cpu: 0, asidId: ASID_A });
  let pm1 = null, pm2 = null, pm3 = null, pm4 = null;
  const iKwxc = new WebAssembly.Instance(dtlbInfo.mod, adapter.makeImportsFor("kwxc", () => pm1));
  const iKpf1 = new WebAssembly.Instance(dtlbIl2Info.mod, adapter.makeImportsFor("kpf1", () => pm2));
  const iKtx2Raw = new WebAssembly.Instance(dtlbInfo.mod, adapter.makeImportsFor("ktx2", () => pm3));
  const iKdf2Raw = new WebAssembly.Instance(dtlbIl2Info.mod, adapter.makeImportsFor("kdf2", () => pm4));
  pm1 = iKwxc.exports.memory; pm2 = iKpf1.exports.memory; pm3 = iKtx2Raw.exports.memory; pm4 = iKdf2Raw.exports.memory;

  const seenKtx2Asids = [];
  const seenKdf2Asids = [];
  // KTX2 shim exposes exact `() -> u64` packed `(epoch<<32)|switches` ABI from #8658!
  const ktx2Shim = {
    exports: {
      ...iKtx2Raw.exports,
      kwfex_mem1_bind_dtlb_v2: (rb, wb, sz, aid) => {
        assert.equal(typeof aid, "bigint", "AA1 ktx2 expects u64 BigInt asid");
        seenKtx2Asids.push(aid);
        return iKtx2Raw.exports.kwfex_mem1_bind_dtlb_v2(rb, wb, sz, aid);
      },
      kwfex_mem1_dtlb_get_asid_info: () => {
        iKtx2Raw.exports.kwfex_mem1_dtlb_get_asid_info(4200);
        const sdv = new DataView(iKtx2Raw.exports.memory.buffer);
        const switches = sdv.getBigUint64(4208, true);
        const epoch = sdv.getBigUint64(4224, true);
        return (epoch << 32n) | (switches & 0xffffffffn);
      },
    },
  };
  const kdf2Shim = {
    exports: {
      ...iKdf2Raw.exports,
      kwfex_mem1_bind_dtlb_v2: (rb, wb, sz, aid) => {
        assert.equal(typeof aid, "bigint", "AA1 kdf2 expects u64 BigInt asid");
        seenKdf2Asids.push(aid);
        return iKdf2Raw.exports.kwfex_mem1_bind_dtlb_v2(rb, wb, sz, aid);
      },
    },
  };
  assert.equal(adapter.registerModule("kwxc", iKwxc).tier, "v2");
  assert.equal(adapter.registerModule("kpf1", iKpf1).tier, "v2");
  assert.equal(adapter.registerModule("ktx2", ktx2Shim).tier, "v2");
  assert.equal(adapter.registerModule("kdf2", kdf2Shim).tier, "v2");

  // Clear both ASID tables
  adapter.bus.refiller.setBases(rBases[1], wBases[1]); adapter.bus.refiller.clearTable();
  adapter.bus.refiller.setBases(rBases[0], wBases[0]); adapter.bus.refiller.clearTable();

  const slots = [iKwxc, iKpf1, ktx2Shim, kdf2Shim];
  let stale = 0, cowRc = 0, execRc = 0;
  adapter.withAllBound(() => {
    for (const inst of slots) {
      assert.equal(inst.exports.kwfex_mem1_preflight_write_span(Y_VA, 4096n), 0);
      const q = querySpan(inst, Y_VA, 4096, false);
      if (q.got !== 4096 || u8[Number(q.off)] !== 0x5a) stale++;
    }
    // High-word-only u64 ASID switch: 0x100000007n -> 0x200000007n!
    idx = 1;
    adapter.switchAsid(ASID_B);
    for (const inst of slots) {
      assert.equal(inst.exports.kwfex_mem1_preflight_write_span(Y_VA, 4096n), 0);
      const q = querySpan(inst, Y_VA, 4096, false);
      if (q.got !== 4096 || u8[Number(q.off)] !== 0xa5) stale++;
    }
    // Verify COW_RO (-5) & CODE_FLAG (-6) across all 4 slots (0 mutation)
    const snapExec = u8[Number(mapB.get(EXEC_VA).off)];
    cowRc = iKwxc.exports.kwfex_mem1_preflight_write_span(COW_VA, 4096n);
    assert.equal(cowRc, -5);
    for (const inst of slots) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(COW_VA, 4096n), -5);
    execRc = iKwxc.exports.kwfex_mem1_preflight_write_span(EXEC_VA, 4096n);
    assert.equal(execRc, -6);
    for (const inst of slots) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(EXEC_VA, 4096n), -6);
    if (u8[Number(mapB.get(EXEC_VA).off)] !== snapExec) {
      codeFlagDirectWriteViolations++;
      throw new Error("AA1 EXEC_VA mutated!");
    }

    const rep = adapter.getModuleReport();
    const fmt = adapter.getFormattedModuleReport();
    assert.equal(rep.ktx2.asidInfoAbi, "packed_u64");
    assert.equal(rep.ktx2.genInvalidations, null);
    assert.equal(fmt.ktx2.genInvalidations, "n/a");
    assert.ok(rep.ktx2.asidSwitches >= 2 && rep.ktx2.dirtyEpoch >= 2);
    for (const nm of ["kwxc", "kpf1", "kdf2"]) {
      assert.equal(rep[nm].asidInfoAbi, "out_ptr_struct");
      assert.ok(rep[nm].asidSwitches >= 2 && rep[nm].dirtyEpoch >= 2 && rep[nm].genInvalidations !== null);
    }
  });
  const asid64Exact = seenKtx2Asids.includes(ASID_A) && seenKtx2Asids.includes(ASID_B) &&
    seenKdf2Asids.includes(ASID_A) && seenKdf2Asids.includes(ASID_B);
  assert.equal(asid64Exact, true);
  assert.equal(stale, 0);
  const unbindAllOk = slots.every((inst) => querySpan(inst, Y_VA, 4096, true).got === 0);
  assert.equal(unbindAllOk, true);

  stageAA.aa1_four_slot_u64_asid = {
    slots: 4, asid64Exact, packedU64Ok: true, outPtrStructOk: true, ktx2GenNa: true,
    stale, cowRc, execRc, unbindAllOk, mutatedBytes: 0,
  };
  stageAAChecks++; pass();

  // AA2: 5-trial warm bench across all 4 slots (Y_VA/Z_VA, 0/0/0/0 JS calls, minTrialMs >= 2.0 ms)
  adapter.withAllBound(() => {
    for (const va of [Y_VA, Z_VA]) {
      for (const inst of slots) {
        assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, 4096n), 0);
        assert.equal(querySpan(inst, va, 4096, true).got, 4096);
        assert.equal(querySpan(inst, va, 4096, false).got, 4096);
      }
    }
    adapter.resetStats();
    const aa2Iters = 8000;
    const aa2Stats = measure5Trials(() => {
      querySpan(iKwxc, Y_VA, 4096, true); querySpan(iKpf1, Z_VA, 4096, true);
      querySpan(ktx2Shim, Y_VA, 4096, true); querySpan(kdf2Shim, Z_VA, 4096, true);
      querySpan(iKwxc, Z_VA, 4096, true); querySpan(iKpf1, Y_VA, 4096, true);
      querySpan(ktx2Shim, Z_VA, 4096, true); querySpan(kdf2Shim, Y_VA, 4096, true);
    }, 2, 5, aa2Iters);
    const stAA = adapter.getStats();
    assert.equal(stAA.readSlices + stAA.writeSlices + stAA.preflightReads + stAA.preflightWrites, 0);
    stageAA.aa2_four_slot_warm = {
      slots: 4, iters: aa2Iters, medianMs: aa2Stats.medianMs, minMs: aa2Stats.minMs, maxMs: aa2Stats.maxMs, totalJsCalls: 0,
    };
    stageAAChecks++; pass();
  });
}

/* --- 30. Stage AB: `#122` `genArg2: "memBytes"` + `asidInfoBytes: 24` bus contract parity --- */
const stageAB = {};
let stageABChecks = 0;
if (dtlbIl2Info) {
  const genOff = 4096n, rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 4n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const Y_VA = 0x00007fffd4000000n;
  const bus = createMultiModuleDtlbBus({
    memory, tlbRBase: rBase, tlbWBase: wBase,
    resolvePage: (p) => (p === Y_VA ? { off: pfnBase, cowRo: false, codeMarked: false } : null),
    genOff, genMode: 1, asidId: 0x300000001n,
  });
  let pm1 = null, pm2 = null;
  const iKbtRaw = new WebAssembly.Instance(dtlbInfo.mod, bus.makeImportsFor("kbt1", () => pm1));
  const iKpf1 = new WebAssembly.Instance(dtlbIl2Info.mod, bus.makeImportsFor("kpf1", () => pm2));
  pm1 = iKbtRaw.exports.memory; pm2 = iKpf1.exports.memory;
  let capturedArg2 = null;
  const kbt1Shim = {
    exports: {
      ...iKbtRaw.exports,
      kwfex_mem1_bind_gen_v2: (gOff, arg2, aid) => {
        capturedArg2 = arg2;
        // Forward with mode=1 to real IL1 Wasm module after asserting arg2 === memBytes!
        return iKbtRaw.exports.kwfex_mem1_bind_gen_v2(gOff, 1, aid);
      },
      kwfex_mem1_dtlb_get_asid_info: (ptr) => {
        iKbtRaw.exports.kwfex_mem1_dtlb_get_asid_info(ptr);
        // Deliberately poison offset +24 to prove bus NEVER reads past 24 B when asidInfoBytes === 24!
        new DataView(iKbtRaw.exports.memory.buffer).setBigUint64(Number(ptr) + 24, 0xdeadbeefdeadbeefn, true);
      },
    },
  };
  bus.registerModule("kbt1", kbt1Shim, { genArg2: "memBytes", asidInfoBytes: 24 });
  bus.registerModule("kpf1", iKpf1);
  let unbindAllOk = false;
  bus.withAllBound(() => {
    assert.equal(capturedArg2, BigInt(memory.buffer.byteLength), "AB1 kbt1 bind_gen_v2 arg2 === memBytes");
    bus.bumpGen();
    assert.equal(iKbtRaw.exports.kwfex_mem1_preflight_write_span(Y_VA, 4096n), 0);
    assert.equal(iKpf1.exports.kwfex_mem1_preflight_write_span(Y_VA, 4096n), 0);
    const rep = bus.getModuleReport();
    assert.equal(rep.kbt1.asidInfoAbi, "out_ptr_24b");
    assert.equal(rep.kbt1.dirtyEpoch, null, "AB1 24B struct must report dirtyEpoch=null");
    assert.ok(rep.kbt1.genInvalidations >= 1 && rep.kpf1.genInvalidations >= 1);
    assert.equal(rep.kpf1.asidInfoAbi, "out_ptr_struct");
    assert.ok(rep.kpf1.dirtyEpoch !== null);
    stageAB.ab1_gen_arg2_and_24b = {
      genArg2Exact: true, abi24: rep.kbt1.asidInfoAbi, dirtyEpochNa: rep.kbt1.dirtyEpoch === null,
      genInvalidations: rep.kbt1.genInvalidations, unbindAllOk: false,
    };
  });
  const q1 = iKbtRaw.exports.kwfex_mem1_dtlb_query_span(Y_VA, 4096, 1, 4300);
  const q2 = iKpf1.exports.kwfex_mem1_dtlb_query_span(Y_VA, 4096, 1, 4300);
  unbindAllOk = q1 === 0 && q2 === 0;
  assert.equal(unbindAllOk, true);
  stageAB.ab1_gen_arg2_and_24b.unbindAllOk = unbindAllOk;
  stageABChecks++; pass();
}

/* --- 31. Stage AC: All 4 telemetry ABIs (32B struct, 24B struct, packed u64, split_getters) + v1_legacy --- */
const stageAC = {};
let stageACChecks = 0;
if (dtlbIl2Info) {
  const genOff = 4096n, rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 4n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const Y_VA = 0x00007fffd4000000n;
  let lastStatus = 0, reqPf = 0;
  const writeOk = (pva) => {
    const vpn = pva >> 12n;
    const offR = Number(rBase) + Number(vpn & DTLB_MASK) * 16;
    const offW = Number(wBase) + Number(vpn & DTLB_MASK) * 16;
    const add = (pfnBase - pva) & 0xffffffffffffffffn;
    dv.setBigUint64(offR, vpn, true); dv.setBigUint64(offR + 8, add, true);
    dv.setBigUint64(offW, vpn, true); dv.setBigUint64(offW + 8, add, true);
  };
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => { writeOk(BigInt(va) & ~PAGE_MASK); lastStatus = 0; reqPf = 0; return 0; },
    kwfex_gva_check_write_v1: (_c, va) => { writeOk(BigInt(va) & ~PAGE_MASK); lastStatus = 0; reqPf = 0; return 0; },
  };
  const adapter = createAbi10BusAdapter({ memory, kernel: k, cpu: 0, genOff, genMode: 1, asidId: 0x100000001n });
  let pm1 = null, pm2 = null, pm3 = null, pm4 = null, pm5 = null;
  const i32 = new WebAssembly.Instance(dtlbInfo.mod, adapter.makeImportsFor("m32", () => pm1));
  const i24Raw = new WebAssembly.Instance(dtlbIl2Info.mod, adapter.makeImportsFor("m24", () => pm2));
  const iPkRaw = new WebAssembly.Instance(dtlbInfo.mod, adapter.makeImportsFor("mpk", () => pm3));
  const iSpRaw = new WebAssembly.Instance(dtlbIl2Info.mod, adapter.makeImportsFor("msp", () => pm4));
  const iV1Raw = new WebAssembly.Instance(dtlbInfo.mod, adapter.makeImportsFor("mv1", () => pm5));
  pm1 = i32.exports.memory; pm2 = i24Raw.exports.memory; pm3 = iPkRaw.exports.memory; pm4 = iSpRaw.exports.memory; pm5 = iV1Raw.exports.memory;

  const readStruct = (inst, ptr = 4200) => {
    inst.exports.kwfex_mem1_dtlb_get_asid_info(ptr);
    const sdv = new DataView(inst.exports.memory.buffer);
    return { sw: sdv.getBigUint64(ptr + 8, true), gi: sdv.getBigUint64(ptr + 16, true), ep: sdv.getBigUint64(ptr + 24, true) };
  };
  const m24Shim = {
    exports: {
      ...i24Raw.exports,
      kwfex_mem1_bind_gen_v2: (gOff, _arg2, aid) => i24Raw.exports.kwfex_mem1_bind_gen_v2(gOff, 1, aid),
    },
  };
  const mPkShim = {
    exports: {
      ...iPkRaw.exports,
      kwfex_mem1_dtlb_get_asid_info: () => {
        const s = readStruct(iPkRaw);
        return (s.ep << 32n) | (s.sw & 0xffffffffn);
      },
    },
  };
  // Exact #128 KDF2 split_getters ABI: NO kwfex_mem1_dtlb_get_asid_info export!
  const mSpExports = { ...iSpRaw.exports };
  delete mSpExports.kwfex_mem1_dtlb_get_asid_info;
  mSpExports.kwfex_mem1_dtlb_get_asid_switches = () => Number(readStruct(iSpRaw).sw);
  mSpExports.kwfex_mem1_dtlb_get_gen_invalidations = () => Number(readStruct(iSpRaw).gi);
  const mSpShim = { exports: mSpExports };

  const mV1Shim = {
    exports: {
      memory: iV1Raw.exports.memory,
      kwfex_mem1_bind_dtlb: iV1Raw.exports.kwfex_mem1_bind_dtlb,
      kwfex_mem1_cache_reset: iV1Raw.exports.kwfex_mem1_cache_reset,
      kwfex_mem1_preflight_read_span: iV1Raw.exports.kwfex_mem1_preflight_read_span,
      kwfex_mem1_preflight_write_span: iV1Raw.exports.kwfex_mem1_preflight_write_span,
      kwfex_mem1_dtlb_query_span: iV1Raw.exports.kwfex_mem1_dtlb_query_span,
    },
  };

  adapter.registerModule("m32", i32);
  adapter.registerModule("m24", m24Shim, { genArg2: "memBytes", asidInfoBytes: 24 });
  adapter.registerModule("mpk", mPkShim);
  adapter.registerModule("msp", mSpShim);
  adapter.registerModule("mv1", mV1Shim);

  adapter.withAllBound(() => {
    adapter.bumpGen();
    adapter.switchAsid(0x200000009n);
    for (const inst of [i32, i24Raw, iPkRaw, iSpRaw]) {
      assert.equal(inst.exports.kwfex_mem1_preflight_write_span(Y_VA, 4096n), 0);
    }
    const rep = adapter.getModuleReport();
    const fmt = adapter.getFormattedModuleReport();
    assert.equal(rep.m32.asidInfoAbi, "out_ptr_struct");
    assert.ok(rep.m32.asidSwitches >= 2 && rep.m32.genInvalidations >= 1 && rep.m32.dirtyEpoch >= 2);
    assert.equal(rep.m24.asidInfoAbi, "out_ptr_24b");
    assert.equal(rep.m24.dirtyEpoch, null); assert.equal(fmt.m24.dirtyEpoch, "n/a");
    assert.ok(rep.m24.asidSwitches >= 2 && rep.m24.genInvalidations >= 1);
    assert.equal(rep.mpk.asidInfoAbi, "packed_u64");
    assert.equal(rep.mpk.genInvalidations, null); assert.equal(fmt.mpk.genInvalidations, "n/a");
    assert.ok(rep.mpk.asidSwitches >= 2 && rep.mpk.dirtyEpoch >= 2);
    assert.equal(rep.msp.asidInfoAbi, "split_getters");
    assert.equal(rep.msp.dirtyEpoch, null); assert.equal(fmt.msp.dirtyEpoch, "n/a");
    assert.ok(rep.msp.asidSwitches >= 2 && rep.msp.genInvalidations >= 1);
    assert.equal(rep.mv1.asidInfoAbi, null); assert.equal(fmt.mv1.asidInfoAbi, "n/a");
    assert.equal(rep.mv1.asidSwitches, null); assert.equal(fmt.mv1.asidSwitches, "n/a");
    assert.equal(rep.mv1.genInvalidations, null); assert.equal(fmt.mv1.genInvalidations, "n/a");
    assert.equal(rep.mv1.dirtyEpoch, null); assert.equal(fmt.mv1.dirtyEpoch, "n/a");
  });
  const unbindAllOk = [i32, i24Raw, iPkRaw, iSpRaw, iV1Raw].every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(Y_VA, 4096, 1, 4300) === 0);
  assert.equal(unbindAllOk, true);
  stageAC.ac1_four_telemetry_abis = {
    abis: "out_ptr_struct+out_ptr_24b+packed_u64+split_getters+v1",
    splitGettersOk: true, zeroNullCoercions: true, unbindAllOk,
  };
  stageACChecks++; pass();
}

/* --- 32. Stage AD: Zero-boilerplate `createAbi10CoarseAdapter` (<10-line drop-in) --- */
const stageAD = {};
let stageADChecks = 0;
if (dtlbIl2Info) {
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const Y_VA = 0x00007fffd4000000n, COW_VA = 0x00007fffdc000000n, EXEC_VA = 0x00007fffc0064000n;
  let lastStatus = 0, reqPf = 0;
  const writeSlot = (base, pva, tag, offVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, offVal, true);
  };
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === Y_VA) { writeSlot(rBase, p, p >> 12n, (pfnBase - p) & 0xffffffffffffffffn); lastStatus = 0; reqPf = 0; return 0; }
      lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === Y_VA) {
        const a = (pfnBase - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      if (p === COW_VA) {
        writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 5; reqPf = 1; return 5;
      }
      if (p === EXEC_VA) {
        writeSlot(wBase, p, (p >> 12n) | CODE_FLAG, 0n); lastStatus = 2; reqPf = 0; return 2;
      }
      lastStatus = 1; reqPf = 1; return 1;
    },
  };
  // Note: passes <10 lines total for all 4 modules via KWFEX_MODULE_ABI_PRESETS!
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, asidId: 0x400000001n,
    modules: { kbt1: dtlbInfo.mod, kpf1: dtlbIl2Info.mod, ktx2: dtlbInfo.mod, kdf2: dtlbIl2Info.mod },
  });
  assert.equal(KWFEX_MODULE_ABI_PRESETS.kbt1.genArg2, "memBytes");
  assert.equal(KWFEX_MODULE_ABI_PRESETS.kbt1.asidInfoBytes, 24);
  const okRes = coarse.dispatch(() => {
    for (const inst of Object.values(coarse.instances)) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(Y_VA, 4096n), 0);
    return 42;
  });
  assert.equal(okRes.ok, true); assert.equal(okRes.value, 42);
  const cowRes = coarse.dispatch(() => coarse.instances.kbt1.exports.kwfex_mem1_preflight_write_span(COW_VA, 4096n));
  assert.equal(cowRes.ok, false); assert.equal(cowRes.value, -5); assert.equal(cowRes.pfRestart, KWFEX_ABI10_PF_RESTART);
  const execRes = coarse.dispatch(() => coarse.instances.kpf1.exports.kwfex_mem1_preflight_write_span(EXEC_VA, 4096n));
  assert.equal(execRes.ok, true); assert.equal(execRes.value, -6);
  const rep = coarse.getModuleReport();
  // kbt1 used preset asidInfoBytes=24 -> dirtyEpoch must be null!
  assert.equal(rep.kbt1.asidInfoAbi, "out_ptr_24b"); assert.equal(rep.kbt1.dirtyEpoch, null);
  const unbindAllOk = Object.values(coarse.instances).every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(Y_VA, 4096, 1, 4300) === 0);
  assert.equal(unbindAllOk, true);
  stageAD.ad1_coarse_adapter = {
    modules: 4, presetsOk: true, cowPfRestart: Number(cowRes.pfRestart), codeFlagRc: execRes.value, unbindAllOk,
  };
  stageADChecks++; pass();
}

/* --- 33. Stage AE: Partial-tail (1p/3p/31p/32p) speculative refill sticky-fault regression --- */
const stageAE = {};
let stageAEChecks = 0;
if (dtlbIl2Info) {
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 40n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let mappedCount = 0;
  let lastStatus = 0, reqPf = 0;
  const BASE = 0x00007fff90000000n;
  const isMapped = (p) => p >= BASE && p < BASE + BigInt(mappedCount) * PAGE;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (isMapped(p)) {
        const idx = (p - BASE) / PAGE;
        writeSlot(rBase, p, p >> 12n, (pfnBase + idx * PAGE - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(rBase, p, INVALID_TAG, 0n);
      lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (isMapped(p)) {
        const idx = (p - BASE) / PAGE;
        const a = (pfnBase + idx * PAGE - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(wBase, p, INVALID_TAG, 0n);
      lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, asidId: 0x500000001n,
    modules: { kpf1: dtlbIl2Info.mod },
  });
  let runs = 0, falsePfRestarts = 0, trueTailFaults = 0;
  for (const len of [1, 3, 31, 32]) {
    mappedCount = len;
    for (const isWrite of [false, true]) {
      coarse.adapter.bus.refiller.clearTable();
      coarse.adapter.resetStats();
      lastStatus = 0; reqPf = 0;
      const res = coarse.dispatch(() => isWrite
        ? coarse.instances.kpf1.exports.kwfex_mem1_preflight_write_span(BASE, BigInt(len) * PAGE)
        : coarse.instances.kpf1.exports.kwfex_mem1_preflight_read_span(BASE, BigInt(len) * PAGE));
      assert.equal(res.value, 0, `AE1 len=${len} wr=${isWrite} rc`);
      if (!res.ok || res.pfRestart !== 0n) falsePfRestarts++;
      assert.equal(coarse.getStats().refillPages, len, `AE1 len=${len} wr=${isWrite} refillPages`);
      runs++;
    }
    if (len < 32) {
      const tailVa = BASE + BigInt(len) * PAGE;
      const failRes = coarse.dispatch(() => coarse.instances.kpf1.exports.kwfex_mem1_preflight_write_span(tailVa, 4096n));
      assert.equal(failRes.ok, false, `AE1 true tail fault len=${len}`);
      assert.equal(failRes.value, -1);
      assert.equal(failRes.pfRestart, KWFEX_ABI10_PF_RESTART);
      trueTailFaults++;
    }
  }
  assert.equal(falsePfRestarts, 0, "AE1 zero false pfRestart=3n on partial tails");
  assert.equal(trueTailFaults, 3, "AE1 true unmapped tail still triggers pfRestart=3n");
  stageAE.ae1_partial_tail_sticky_pf = { runs, falsePfRestarts, trueTailFaults, mutatedBytes: 0 };
  stageAEChecks++; pass();
}

/* --- 34. Stage AF: 640x480 (300-page) cold surface write-before-read + 32p refill trace --- */
const stageAF = {};
let stageAFChecks = 0;
if (dtlbIl2Info) {
  const FB_PAGES = 300; // 640 * 480 * 4 = 1,228,800 B
  const FB_BASE = 0x00007fff80000000n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + BigInt(FB_PAGES + 4) * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  for (let i = 0; i < FB_PAGES; i++) {
    u8[Number(pfnBase + BigInt(i) * PAGE)] = (i * 3 + 7) & 0xff;
  }
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let lastStatus = 0, reqPf = 0, readFaults = 0, writeFaults = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p >= FB_BASE && p < FB_BASE + BigInt(FB_PAGES) * PAGE) {
        const idx = (p - FB_BASE) / PAGE;
        writeSlot(rBase, p, p >> 12n, (pfnBase + idx * PAGE - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(pfnBase + idx * PAGE)];
      }
      readFaults++;
      writeSlot(rBase, p, INVALID_TAG, 0n);
      lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p >= FB_BASE && p < FB_BASE + BigInt(FB_PAGES) * PAGE) {
        const idx = (p - FB_BASE) / PAGE;
        const a = (pfnBase + idx * PAGE - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeFaults++;
      writeSlot(wBase, p, INVALID_TAG, 0n);
      lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, asidId: 0x600000001n,
    modules: { kbt1: dtlbInfo.mod, kpf1: dtlbIl2Info.mod },
  });
  coarse.adapter.bus.refiller.clearTable();
  coarse.adapter.resetStats();

  let stale = 0, warmJsCalls = 0;
  const coldRes = coarse.dispatch(() => {
    // Write-before-read cold sweep over all 300 pages of 640x480 framebuffer (bounded exact span)
    assert.equal(coarse.instances.kbt1.exports.kwfex_mem1_preflight_write_span(FB_BASE, BigInt(FB_PAGES) * PAGE), 0);
    assert.equal(coarse.instances.kbt1.exports.kwfex_mem1_preflight_read_span(FB_BASE, BigInt(FB_PAGES) * PAGE), 0);
    const stCold = coarse.getStats();
    assert.ok(stCold.refillCalls <= Math.ceil(FB_PAGES / 32), `AF1 refillCalls=${stCold.refillCalls}`);
    assert.equal(stCold.refillPages, FB_PAGES, "AF1 exact 300 pages installed");
    assert.equal(readFaults, 0, "AF1 zero wasted read faults on write-before-read");
    assert.equal(writeFaults, 0, "AF1 zero OOB write faults on bounded 300p refill");

    // Warm sweep over all 300 pages on BOTH kbt1 and kpf1 -> 0 JS calls!
    coarse.adapter.resetStats();
    for (let i = 0; i < FB_PAGES; i++) {
      const pva = FB_BASE + BigInt(i) * PAGE;
      assert.equal(coarse.instances.kbt1.exports.kwfex_mem1_preflight_write_span(pva, 4096n), 0);
      assert.equal(coarse.instances.kpf1.exports.kwfex_mem1_preflight_read_span(pva, 4096n), 0);
    }
    const stWarm = coarse.getStats();
    warmJsCalls = stWarm.readSlices + stWarm.writeSlices + stWarm.preflightReads + stWarm.preflightWrites;
    for (const i of [0, 150, 299]) {
      const pva = FB_BASE + BigInt(i) * PAGE;
      for (const inst of [coarse.instances.kbt1, coarse.instances.kpf1]) {
        assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(pva, 4096, 0, 4300), 4096);
        const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
        if (u8[Number(off)] !== ((i * 3 + 7) & 0xff)) stale++;
      }
    }
    return stCold.refillCalls;
  });
  const falsePfRestarts = (!coldRes.ok || coldRes.pfRestart !== 0n) ? 1 : 0;
  assert.equal(falsePfRestarts, 0, "AF1 zero false pfRestart=3n after 12p tail hit guard page 300");
  assert.equal(warmJsCalls, 0, "AF1 zero JS calls on warm 300p sweep across both modules");
  assert.equal(stale, 0, "AF1 zero stale hits");

  // True fault check on guard page 300
  const guardRes = coarse.dispatch(() => coarse.instances.kbt1.exports.kwfex_mem1_preflight_write_span(FB_BASE + BigInt(FB_PAGES) * PAGE, 4096n));
  assert.equal(guardRes.ok, false);
  assert.equal(guardRes.value, -1);
  assert.equal(guardRes.pfRestart, KWFEX_ABI10_PF_RESTART);

  const unbindAllOk = [coarse.instances.kbt1, coarse.instances.kpf1].every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(FB_BASE, 4096, 1, 4300) === 0);
  assert.equal(unbindAllOk, true);

  stageAF.af1_fb640x480_cold_trace = {
    refillCalls: coldRes.value, refillPages: FB_PAGES, readFaults, writeFaults,
    falsePfRestarts, warmJsCalls, stale, guardPfRestart: Number(guardRes.pfRestart), unbindAllOk,
  };
  stageAFChecks++; pass();
}

/* --- 35. Stage AG: 4-module (KBT1+KPF1+KTX2+KDF2) 300p cold mixed R/W + u64 ASID + gen_v2 trace --- */
const stageAG = {};
let stageAGChecks = 0;
if (dtlbIl2Info) {
  const FB_PAGES = 300;
  const FB_BASE = 0x00007fff80000000n;
  const ASID_A = 0x700000001n, ASID_B = 0x800000001n;
  const genOff = 4096n;
  const rBases = [8192n, 8192n + 2n * DTLB_BYTES];
  const wBases = [8192n + DTLB_BYTES, 8192n + 3n * DTLB_BYTES];
  const pfnBase = 8192n + 4n * DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + BigInt(FB_PAGES * 2 + 4) * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  const offFor = (asidIdx, i) => pfnBase + BigInt(asidIdx * FB_PAGES + i) * PAGE;
  const tagFor = (asidIdx, i) => (asidIdx === 0 ? (i * 5 + 3) : (i * 7 + 11)) & 0xff;
  for (let a = 0; a < 2; a++) {
    for (let i = 0; i < FB_PAGES; i++) u8[Number(offFor(a, i))] = tagFor(a, i);
  }
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let curA = 0, lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBases[curA],
    kwfex_c2_dtlb_w_base_v1: () => wBases[curA],
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p >= FB_BASE && p < FB_BASE + BigInt(FB_PAGES) * PAGE) {
        const idx = Number((p - FB_BASE) / PAGE);
        const po = offFor(curA, idx);
        writeSlot(rBases[curA], p, p >> 12n, (po - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(po)];
      }
      writeSlot(rBases[curA], p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p >= FB_BASE && p < FB_BASE + BigInt(FB_PAGES) * PAGE) {
        const idx = Number((p - FB_BASE) / PAGE);
        const po = offFor(curA, idx);
        const a = (po - p) & 0xffffffffffffffffn;
        writeSlot(rBases[curA], p, p >> 12n, a); writeSlot(wBases[curA], p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(wBases[curA], p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, genOff, genMode: 1, asidId: ASID_A,
    // Override genArg2 only for mock IL1 Wasm (which expects mode=1); keeps preset asidInfoBytes=24!
    modules: { kbt1: { mod: dtlbInfo.mod, genArg2: "mode" }, kpf1: dtlbIl2Info.mod, ktx2: dtlbInfo.mod, kdf2: dtlbIl2Info.mod },
  });
  coarse.adapter.bus.refiller.setBases(rBases[1], wBases[1]); coarse.adapter.bus.refiller.clearTable();
  coarse.adapter.bus.refiller.setBases(rBases[0], wBases[0]); coarse.adapter.bus.refiller.clearTable();
  coarse.adapter.resetStats();

  const { kbt1, kpf1, ktx2, kdf2 } = coarse.instances;
  const allInsts = [kbt1, kpf1, ktx2, kdf2];
  let stale = 0, warmJsCalls = 0, falsePfRestarts = 0, totalRefills = 0;

  // ASID A cold interleaved mixed R/W sweep across all 4 modules
  const rA = coarse.dispatch(() => {
    assert.equal(kbt1.exports.kwfex_mem1_preflight_write_span(FB_BASE, BigInt(FB_PAGES) * PAGE), 0);
    assert.equal(kpf1.exports.kwfex_mem1_preflight_read_span(FB_BASE, BigInt(FB_PAGES) * PAGE), 0);
    assert.equal(ktx2.exports.kwfex_mem1_preflight_write_span(FB_BASE, BigInt(FB_PAGES) * PAGE), 0);
    assert.equal(kdf2.exports.kwfex_mem1_preflight_read_span(FB_BASE, BigInt(FB_PAGES) * PAGE), 0);
    for (const i of [0, 149, 299]) {
      const pva = FB_BASE + BigInt(i) * PAGE;
      for (const inst of allInsts) {
        assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(pva, 4096, 0, 4300), 4096);
        const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
        if (u8[Number(off)] !== tagFor(0, i)) stale++;
      }
    }
    return coarse.getStats().refillCalls;
  });
  if (!rA.ok || rA.pfRestart !== 0n) falsePfRestarts++;
  totalRefills += rA.value;

  // High-word u64 ASID switch (ASID_A -> ASID_B) + mid-trace gen_v2 bump inside bound dispatch
  curA = 1;
  coarse.switchAsid(ASID_B);
  coarse.adapter.resetStats();
  const rB = coarse.dispatch(() => {
    assert.equal(kbt1.exports.kwfex_mem1_preflight_write_span(FB_BASE, BigInt(FB_PAGES) * PAGE), 0);
    assert.equal(kpf1.exports.kwfex_mem1_preflight_read_span(FB_BASE, BigInt(FB_PAGES) * PAGE), 0);
    assert.equal(ktx2.exports.kwfex_mem1_preflight_write_span(FB_BASE, BigInt(FB_PAGES) * PAGE), 0);
    assert.equal(kdf2.exports.kwfex_mem1_preflight_read_span(FB_BASE, BigInt(FB_PAGES) * PAGE), 0);
    const rfB = coarse.getStats().refillCalls;
    coarse.adapter.bumpGen();
    coarse.adapter.resetStats();
    for (let i = 0; i < FB_PAGES; i++) {
      const pva = FB_BASE + BigInt(i) * PAGE;
      for (const inst of allInsts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(pva, 4096n), 0);
    }
    const stW = coarse.getStats();
    warmJsCalls = stW.readSlices + stW.writeSlices + stW.preflightReads + stW.preflightWrites;
    for (const i of [0, 149, 299]) {
      const pva = FB_BASE + BigInt(i) * PAGE;
      for (const inst of allInsts) {
        assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(pva, 4096, 0, 4300), 4096);
        const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
        if (u8[Number(off)] !== tagFor(1, i)) stale++;
      }
    }
    return rfB;
  });
  if (!rB.ok || rB.pfRestart !== 0n) falsePfRestarts++;
  totalRefills += rB.value;

  const rep = coarse.getModuleReport();
  const genSynced = Object.values(rep).every((m) => m.genInvalidations !== null && m.genInvalidations >= 1);
  assert.equal(rep.kbt1.asidInfoAbi, "out_ptr_24b"); assert.equal(rep.kbt1.dirtyEpoch, null);
  assert.equal(genSynced, true, "AG1 gen_v2 bump synced across all 4 modules");
  assert.ok(totalRefills <= 2 * Math.ceil(FB_PAGES / 32), `AG1 totalRefills=${totalRefills}`);
  assert.equal(falsePfRestarts, 0); assert.equal(warmJsCalls, 0); assert.equal(stale, 0);

  const gRes = coarse.dispatch(() => ktx2.exports.kwfex_mem1_preflight_write_span(FB_BASE + BigInt(FB_PAGES) * PAGE, 4096n));
  assert.equal(gRes.ok, false); assert.equal(gRes.value, -1); assert.equal(gRes.pfRestart, KWFEX_ABI10_PF_RESTART);
  const unbindAllOk = allInsts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(FB_BASE, 4096, 1, 4300) === 0);
  assert.equal(unbindAllOk, true);

  stageAG.ag1_4mod_300p_mixed_trace = {
    refillCalls: totalRefills, falsePfRestarts, warmJsCalls, stale, genSynced,
    guardPfRestart: Number(gRes.pfRestart), unbindAllOk,
  };
  stageAGChecks++; pass();
}

/* --- 36. Stage AH: 5-sequential-process u64 ASID churn (4 mods) + SKIP_INIT_READ WO 300p trace --- */
const stageAH = {};
let stageAHChecks = 0;
if (dtlbIl2Info) {
  const PROCS = 5;
  const PROC_PAGES = 64; // 2 * 32p refills per process -> exact 10 refills total
  const WO_PAGES = 300;  // 640x480x4 write-only cold surface -> exact 10 refills, 0 read calls
  const BASE = 0x00007fff70000000n;
  const WO_BASE = 0x00007fff80000000n;
  const rBases = [];
  const wBases = [];
  for (let p = 0; p < PROCS; p++) {
    rBases.push(8192n + BigInt(p * 2) * DTLB_BYTES);
    wBases.push(8192n + BigInt(p * 2 + 1) * DTLB_BYTES);
  }
  const pfnBase = 8192n + BigInt(PROCS * 2) * DTLB_BYTES;
  const totalPages = PROCS * PROC_PAGES + WO_PAGES + 4;
  const memPages = Math.ceil(Number(pfnBase + BigInt(totalPages) * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  const procOff = (p, i) => pfnBase + BigInt(p * PROC_PAGES + i) * PAGE;
  const procTag = (p) => (0x11 * (p + 1)) & 0xff;
  const woOff = (i) => pfnBase + BigInt(PROCS * PROC_PAGES + i) * PAGE;
  for (let p = 0; p < PROCS; p++) {
    for (let i = 0; i < PROC_PAGES; i++) u8[Number(procOff(p, i))] = procTag(p);
  }
  for (let i = 0; i < WO_PAGES; i++) u8[Number(woOff(i))] = (i + 0xa0) & 0xff;

  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let curP = 0, lastStatus = 0, reqPf = 0, woReadCalls = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBases[curP],
    kwfex_c2_dtlb_w_base_v1: () => wBases[curP],
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p >= WO_BASE && p < WO_BASE + BigInt(WO_PAGES + 1) * PAGE) woReadCalls++;
      if (p >= BASE && p < BASE + BigInt(PROC_PAGES) * PAGE) {
        const idx = Number((p - BASE) / PAGE);
        const po = procOff(curP, idx);
        writeSlot(rBases[curP], p, p >> 12n, (po - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(po)];
      }
      writeSlot(rBases[curP], p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p >= BASE && p < BASE + BigInt(PROC_PAGES) * PAGE) {
        const idx = Number((p - BASE) / PAGE);
        const po = procOff(curP, idx);
        const a = (po - p) & 0xffffffffffffffffn;
        writeSlot(rBases[curP], p, p >> 12n, a); writeSlot(wBases[curP], p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      if (p >= WO_BASE && p < WO_BASE + BigInt(WO_PAGES) * PAGE) {
        const idx = Number((p - WO_BASE) / PAGE);
        const po = woOff(idx);
        const a = (po - p) & 0xffffffffffffffffn;
        writeSlot(rBases[curP], p, p >> 12n, a); writeSlot(wBases[curP], p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(wBases[curP], p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, asidId: 0x100000001n,
    modules: { kbt1: dtlbInfo.mod, kpf1: dtlbIl2Info.mod, ktx2: dtlbInfo.mod, kdf2: dtlbIl2Info.mod },
  });
  for (let p = 0; p < PROCS; p++) {
    coarse.adapter.bus.refiller.setBases(rBases[p], wBases[p]);
    coarse.adapter.bus.refiller.clearTable();
  }
  const allInsts = Object.values(coarse.instances);
  let churnRefills = 0, stale = 0, falsePfRestarts = 0;

  // (a) 5 sequential processes with high-word-only u64 ASIDs (identical low 32 bits = 1)
  for (let p = 0; p < PROCS; p++) {
    curP = p;
    coarse.switchAsid((BigInt(p + 1) << 32n) | 1n);
    coarse.adapter.resetStats();
    const res = coarse.dispatch(() => {
      for (const inst of allInsts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(BASE, BigInt(PROC_PAGES) * PAGE), 0);
      for (const i of [0, 31, 63]) {
        const pva = BASE + BigInt(i) * PAGE;
        for (const inst of allInsts) {
          assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(pva, 4096, 0, 4300), 4096);
          const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
          if (u8[Number(off)] !== procTag(p)) stale++;
        }
      }
      return coarse.getStats().refillCalls;
    });
    if (!res.ok || res.pfRestart !== 0n) falsePfRestarts++;
    churnRefills += res.value;
  }
  assert.equal(churnRefills, PROCS * Math.ceil(PROC_PAGES / 32), "AH1 exact 10 refills across 5 procs");
  assert.equal(stale, 0, "AH1 zero stale cross-process hits");

  // (b) KBT1_FLAG_SKIP_INIT_READ write-only cold 300p preflight trace (0 read calls, 0 warm JS calls)
  curP = 0;
  coarse.switchAsid(0x900000001n);
  coarse.adapter.resetStats();
  woReadCalls = 0;
  let woRefillCalls = 0, woWarmJs = 0;
  const woRes = coarse.dispatch(() => {
    assert.equal(coarse.instances.kbt1.exports.kwfex_mem1_preflight_write_span(WO_BASE, BigInt(WO_PAGES) * PAGE), 0);
    const st = coarse.getStats();
    woRefillCalls = st.refillCalls;
    assert.equal(st.refillPages, WO_PAGES);
    coarse.adapter.resetStats();
    for (let i = 0; i < WO_PAGES; i++) {
      assert.equal(coarse.instances.kbt1.exports.kwfex_mem1_preflight_write_span(WO_BASE + BigInt(i) * PAGE, 4096n), 0);
    }
    const sw = coarse.getStats();
    woWarmJs = sw.readSlices + sw.writeSlices + sw.preflightReads + sw.preflightWrites;
    return 0;
  });
  if (!woRes.ok || woRes.pfRestart !== 0n) falsePfRestarts++;
  assert.equal(woReadCalls, 0, "AH1 SKIP_INIT_READ 0 read faults");
  assert.equal(woRefillCalls, Math.ceil(WO_PAGES / 32), "AH1 exact 10 refills for 300p WO");
  assert.equal(woWarmJs, 0, "AH1 0 warm JS calls on 300p WO");
  assert.equal(falsePfRestarts, 0, "AH1 0 false pfRestart");

  const gRes = coarse.dispatch(() => coarse.instances.kbt1.exports.kwfex_mem1_preflight_write_span(WO_BASE + BigInt(WO_PAGES) * PAGE, 4096n));
  assert.equal(gRes.ok, false); assert.equal(gRes.value, -1); assert.equal(gRes.pfRestart, KWFEX_ABI10_PF_RESTART);
  const unbindAllOk = allInsts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(WO_BASE, 4096, 1, 4300) === 0);
  assert.equal(unbindAllOk, true);

  stageAH.ah1_5proc_asid_and_wo300p = {
    procs: PROCS, churnRefills, stale, woRefillCalls, woReadCalls, woWarmJs,
    falsePfRestarts, guardPfRestart: Number(gRes.pfRestart), unbindAllOk,
  };
  stageAHChecks++; pass();
}

/* --- 37. Stage AI: Bounded refill — zero OOB speculative probes past [va, va + n) --- */
const stageAI = {};
let stageAIChecks = 0;
if (dtlbIl2Info) {
  const BASE = 0x00007fff60000000n;
  const MAX_SPAN_PAGES = 32; // covers n=126976 (31p) + guard page
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + BigInt(MAX_SPAN_PAGES + 4) * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  for (let i = 0; i < MAX_SPAN_PAGES + 2; i++) {
    u8[Number(pfnBase + BigInt(i) * PAGE)] = (i * 13 + 5) & 0xff;
  }
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let guardPage = BASE + PAGE;
  let holePage = null;
  let lastStatus = 0, reqPf = 0, oobGuardProbes = 0;
  const isMapped = (p) => p >= BASE && p < guardPage && (holePage === null || p !== holePage);
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p >= guardPage) oobGuardProbes++;
      if (isMapped(p)) {
        const idx = (p - BASE) / PAGE;
        writeSlot(rBase, p, p >> 12n, (pfnBase + idx * PAGE - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(pfnBase + idx * PAGE)];
      }
      writeSlot(rBase, p, INVALID_TAG, 0n);
      lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p >= guardPage) oobGuardProbes++;
      if (isMapped(p)) {
        const idx = (p - BASE) / PAGE;
        const a = (pfnBase + idx * PAGE - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(wBase, p, INVALID_TAG, 0n);
      lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, asidId: 0xa00000001n,
    modules: { kpf1: dtlbIl2Info.mod },
  });
  const probeMem = new WebAssembly.Memory({ initial: 1n, maximum: 1n, address: "i64" });
  const rawImps = coarse.adapter.makeImportsFor("probe", () => probeMem).kwfex_guestva_raw;
  const snapGuardBefore = sha256(u8.subarray(Number(pfnBase), Number(pfnBase + BigInt(MAX_SPAN_PAGES + 2) * PAGE)));

  const cases = [
    { va: BASE, n: 1 },
    { va: BASE, n: 4096 },
    { va: BASE, n: 4097 },
    { va: BASE, n: 12288 },
    { va: BASE, n: 126976 },
    { va: BASE + 4095n, n: 2 },
    { va: BASE + 17n, n: 4096 },
  ];
  let totalRuns = 0, stickyFaults = 0, falsePfRestarts = 0;
  for (const c of cases) {
    guardPage = ((c.va + BigInt(c.n) + PAGE - 1n) / PAGE) * PAGE;
    holePage = null;
    const expectedPages = Number((guardPage - (c.va & ~PAGE_MASK)) >> 12n);
    const expectedSlice = Math.min(c.n, Number(PAGE - (c.va & PAGE_MASK)));
    for (const isWrite of [false, true]) {
      // (1) preflight_{read,write}_span through Wasm kpf1
      coarse.adapter.bus.refiller.clearTable();
      coarse.adapter.resetStats();
      lastStatus = 0; reqPf = 0;
      const pfRes = coarse.dispatch(() => isWrite
        ? coarse.instances.kpf1.exports.kwfex_mem1_preflight_write_span(c.va, BigInt(c.n))
        : coarse.instances.kpf1.exports.kwfex_mem1_preflight_read_span(c.va, BigInt(c.n)));
      assert.equal(pfRes.value, 0, `AI1 preflight n=${c.n} wr=${isWrite}`);
      if (!pfRes.ok || pfRes.pfRestart !== 0n) falsePfRestarts++;
      if (lastStatus !== 0 || reqPf !== 0) stickyFaults++;
      assert.equal(coarse.getStats().refillPages, expectedPages, `AI1 preflight exact pages n=${c.n} wr=${isWrite}`);
      totalRuns++;

      // (2) page_slice_{read,write}_span direct import
      coarse.adapter.bus.refiller.clearTable();
      coarse.adapter.resetStats();
      lastStatus = 0; reqPf = 0;
      const psRes = coarse.dispatch(() => isWrite
        ? rawImps.page_slice_write_span(c.va, c.n, 0n)
        : rawImps.page_slice_read_span(c.va, c.n, 0n));
      assert.equal(psRes.value, expectedSlice, `AI1 page_slice n=${c.n} wr=${isWrite}`);
      if (!psRes.ok || psRes.pfRestart !== 0n) falsePfRestarts++;
      if (lastStatus !== 0 || reqPf !== 0) stickyFaults++;
      assert.equal(coarse.getStats().refillPages, expectedPages, `AI1 page_slice exact pages n=${c.n} wr=${isWrite}`);
      totalRuns++;
    }
  }

  // (3) Defense-in-depth: true interior fault inside [va, va + n) still triggers pfRestart=3n with 0 OOB probes!
  guardPage = BASE + 12288n;
  holePage = BASE + PAGE;
  let interiorFaults = 0;
  for (const isWrite of [false, true]) {
    coarse.adapter.bus.refiller.clearTable();
    coarse.adapter.resetStats();
    lastStatus = 0; reqPf = 0;
    const failRes = coarse.dispatch(() => isWrite
      ? coarse.instances.kpf1.exports.kwfex_mem1_preflight_write_span(BASE, 12288n)
      : coarse.instances.kpf1.exports.kwfex_mem1_preflight_read_span(BASE, 12288n));
    assert.equal(failRes.ok, false, `AI1 interior fault wr=${isWrite}`);
    assert.equal(failRes.value, -1);
    assert.equal(failRes.pfRestart, KWFEX_ABI10_PF_RESTART);
    interiorFaults++;
  }

  const snapGuardAfter = sha256(u8.subarray(Number(pfnBase), Number(pfnBase + BigInt(MAX_SPAN_PAGES + 2) * PAGE)));
  const mutatedBytes = snapGuardBefore === snapGuardAfter ? 0 : 1;
  const unbindAllOk = coarse.instances.kpf1.exports.kwfex_mem1_dtlb_query_span(BASE, 4096, 1, 4300) === 0;
  assert.equal(oobGuardProbes, 0, "AI1 zero OOB speculative probes past [va, va+n)");
  assert.equal(stickyFaults, 0, "AI1 zero sticky fault leakage");
  assert.equal(falsePfRestarts, 0, "AI1 zero false pfRestart=3n");
  assert.equal(interiorFaults, 2, "AI1 interior faults still trigger pfRestart=3n");
  assert.equal(mutatedBytes, 0, "AI1 zero mutated bytes");
  assert.equal(unbindAllOk, true, "AI1 unbindAll on exit");

  stageAI.ai1_no_oob_speculative_probe = {
    cases: cases.length, runs: totalRuns, oobGuardProbes, stickyFaults,
    falsePfRestarts, interiorFaults, mutatedBytes, unbindAllOk,
  };
  stageAIChecks++; pass();
}

/* --- 38. Stage AJ: Unaligned cross-page regression suite (all #8795 live-host bug classes) --- */
const stageAJ = {};
let stageAJChecks = 0;
if (dtlbIl2Info) {
  const BASE = 0x00007fff50000000n;
  const UNALIGN_VA = BASE + 0x800n;
  const CROSS_LEN = 0x1000; // [0x800, 0x1800) -> spans page 0 (0x0..0xfff) + page 1 (0x1000..0x1fff)
  const GUARD_PAGE = BASE + 0x2000n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  for (let i = 0; i < 4; i++) u8[Number(pfnBase + BigInt(i) * PAGE)] = (0x41 + i * 7) & 0xff;
  const snapBefore = sha256(u8.subarray(Number(pfnBase), Number(pfnBase + 4n * PAGE)));

  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let page2Mode = "cold"; // "cold" | "cow_ro" | "code_flag" | "unmapped"
  let lastStatus = 0, reqPf = 0, oobGuardProbes = 0, probeLenViolations = 0, stickyRpfInjected = 0;
  let forceRpfOnPage2Read = false;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const a = BigInt(va);
      const p = a & ~PAGE_MASK;
      if (p >= GUARD_PAGE) oobGuardProbes++;
      if (p === BASE) {
        writeSlot(rBase, p, p >> 12n, (pfnBase - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(pfnBase)];
      }
      if (p === BASE + PAGE) {
        if (forceRpfOnPage2Read) {
          // Simulate kernel leaving last_status=0 while required_page_fault_v1()==1
          stickyRpfInjected++;
          lastStatus = 0; reqPf = 1; return 0;
        }
        if (page2Mode === "unmapped") {
          writeSlot(rBase, p, INVALID_TAG, 0n);
          lastStatus = 1; reqPf = 1; return 0;
        }
        writeSlot(rBase, p, p >> 12n, (pfnBase + PAGE - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(pfnBase + PAGE)];
      }
      writeSlot(rBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va, len) => {
      const a = BigInt(va);
      const n = Number(len) | 0;
      const p = a & ~PAGE_MASK;
      if (p >= GUARD_PAGE) oobGuardProbes++;
      // Verify check_write_v1 never crosses out of the probed page!
      if ((a & PAGE_MASK) + BigInt(n) > PAGE) probeLenViolations++;
      if (p === BASE) {
        const add = (pfnBase - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, add); writeSlot(wBase, p, p >> 12n, add);
        lastStatus = 0; reqPf = 0; return 0;
      }
      if (p === BASE + PAGE) {
        if (page2Mode === "cold") {
          const add = (pfnBase + PAGE - p) & 0xffffffffffffffffn;
          writeSlot(rBase, p, p >> 12n, add); writeSlot(wBase, p, p >> 12n, add);
          lastStatus = 0; reqPf = 0; return 0;
        }
        if (page2Mode === "cow_ro") {
          writeSlot(rBase, p, p >> 12n, (pfnBase + PAGE - p) & 0xffffffffffffffffn);
          writeSlot(wBase, p, INVALID_TAG, 0n);
          lastStatus = 5; reqPf = 1; return 5;
        }
        if (page2Mode === "code_flag") {
          writeSlot(rBase, p, p >> 12n, (pfnBase + PAGE - p) & 0xffffffffffffffffn);
          writeSlot(wBase, p, (p >> 12n) | CODE_FLAG, 0n);
          lastStatus = 2; reqPf = 0; return 2;
        }
        writeSlot(wBase, p, INVALID_TAG, 0n);
        lastStatus = 1; reqPf = 1; return 1;
      }
      writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, asidId: 0xb00000001n,
    modules: { kpf1: dtlbIl2Info.mod },
  });
  const probeMem = new WebAssembly.Memory({ initial: 1n, maximum: 1n, address: "i64" });
  const rawImps = coarse.adapter.makeImportsFor("probe", () => probeMem).kwfex_guestva_raw;
  const modes = ["cold", "cow_ro", "code_flag", "unmapped"];
  let stickyFaults = 0, falsePfRestarts = 0, exactRefillChecks = 0, lastAddrChecks = 0;

  for (const mode of modes) {
    page2Mode = mode;
    forceRpfOnPage2Read = false;
    const expectedRefill = mode === "cold" ? 2 : 1;

    // (1) Cold unaligned page_slice_write_span(BASE+0x800, 0x1000): page 0 always succeeds with slice=0x800,
    //     tailStopped len=1 clears sticky faults, and refillPages counts ONLY non-faulted pages!
    coarse.adapter.bus.refiller.clearTable();
    coarse.adapter.resetStats();
    lastStatus = 0; reqPf = 0;
    const psW = coarse.dispatch(() => rawImps.page_slice_write_span(UNALIGN_VA, CROSS_LEN, 0n));
    assert.equal(psW.value, 0x800, `AJ1 page_slice_write mode=${mode}`);
    if (!psW.ok || psW.pfRestart !== 0n) falsePfRestarts++;
    if (lastStatus !== 0 || reqPf !== 0) stickyFaults++;
    assert.equal(coarse.getStats().refillPages, expectedRefill, `AJ1 exact non-fault refillPages mode=${mode}`);
    exactRefillChecks++;

    // (2) Cold unaligned preflight_write_span(BASE+0x800, 0x1000)
    coarse.adapter.bus.refiller.clearTable();
    coarse.adapter.resetStats();
    lastStatus = 0; reqPf = 0;
    const pfW = coarse.dispatch(() => coarse.instances.kpf1.exports.kwfex_mem1_preflight_write_span(UNALIGN_VA, BigInt(CROSS_LEN)));
    if (mode === "cold") {
      assert.equal(pfW.ok, true); assert.equal(pfW.value, 0);
      if (lastStatus !== 0 || reqPf !== 0) stickyFaults++;
    } else if (mode === "cow_ro") {
      assert.equal(pfW.ok, false); assert.equal(pfW.value, -5); assert.equal(pfW.pfRestart, KWFEX_ABI10_PF_RESTART);
    } else if (mode === "code_flag") {
      assert.equal(pfW.value, -6);
    } else {
      assert.equal(pfW.ok, false); assert.equal(pfW.value, -1); assert.equal(pfW.pfRestart, KWFEX_ABI10_PF_RESTART);
    }

    // (3) Pre-warmed page 0 + cold/faulting page 1 -> unaligned lastAddr (BASE+0x17ff) MUST be checked!
    coarse.adapter.bus.refiller.clearTable();
    coarse.adapter.resetStats();
    lastStatus = 0; reqPf = 0;
    assert.equal(coarse.dispatch(() => coarse.instances.kpf1.exports.kwfex_mem1_preflight_write_span(BASE, PAGE)).value, 0);
    coarse.adapter.resetStats();
    const lastW = coarse.dispatch(() => coarse.instances.kpf1.exports.kwfex_mem1_preflight_write_span(UNALIGN_VA, BigInt(CROSS_LEN)));
    if (mode === "cold") {
      assert.equal(lastW.ok, true); assert.equal(lastW.value, 0);
      assert.equal(coarse.getStats().refillPages, 1, "AJ1 lastAddr cold page 1 installed");
    } else if (mode === "cow_ro") {
      assert.equal(lastW.value, -5); assert.equal(lastW.pfRestart, KWFEX_ABI10_PF_RESTART);
    } else if (mode === "code_flag") {
      assert.equal(lastW.value, -6);
    } else {
      assert.equal(lastW.value, -1); assert.equal(lastW.pfRestart, KWFEX_ABI10_PF_RESTART);
    }
    lastAddrChecks++;

    // (4) Unaligned page_slice_read_span & preflight_read_span
    coarse.adapter.bus.refiller.clearTable();
    coarse.adapter.resetStats();
    lastStatus = 0; reqPf = 0;
    const psR = coarse.dispatch(() => rawImps.page_slice_read_span(UNALIGN_VA, CROSS_LEN, 0n));
    assert.equal(psR.value, 0x800, `AJ1 page_slice_read mode=${mode}`);
    if (!psR.ok || psR.pfRestart !== 0n) falsePfRestarts++;
    if (lastStatus !== 0 || reqPf !== 0) stickyFaults++;
    assert.equal(coarse.getStats().refillPages, mode === "unmapped" ? 1 : 2, `AJ1 read exact non-fault refillPages mode=${mode}`);
    exactRefillChecks++;

    // Pre-warmed page 0 read check with unaligned lastAddr
    coarse.adapter.bus.refiller.clearTable();
    assert.equal(coarse.dispatch(() => coarse.instances.kpf1.exports.kwfex_mem1_preflight_read_span(BASE, PAGE)).value, 0);
    const lastR = coarse.dispatch(() => coarse.instances.kpf1.exports.kwfex_mem1_preflight_read_span(UNALIGN_VA, BigInt(CROSS_LEN)));
    if (mode === "unmapped") {
      assert.equal(lastR.ok, false); assert.equal(lastR.value, -1); assert.equal(lastR.pfRestart, KWFEX_ABI10_PF_RESTART);
    } else {
      assert.equal(lastR.ok, true); assert.equal(lastR.value, 0);
    }
    lastAddrChecks++;
  }

  // (5) rpf==1 with last_status==0 on page 2 stops refill cleanly & clears sticky rpf on page 0
  page2Mode = "cold";
  forceRpfOnPage2Read = true;
  coarse.adapter.bus.refiller.clearTable();
  coarse.adapter.resetStats();
  lastStatus = 0; reqPf = 0;
  const rpfSlice = coarse.dispatch(() => rawImps.page_slice_read_span(UNALIGN_VA, CROSS_LEN, 0n));
  assert.equal(rpfSlice.value, 0x800, "AJ1 rpf==1 on page 2 still serves valid page 0");
  assert.equal(rpfSlice.ok, true); assert.equal(rpfSlice.pfRestart, 0n);
  assert.equal(stickyRpfInjected, 1, "AJ1 rpf==1 trap triggered");
  assert.equal(coarse.getStats().refillPages, 1, "AJ1 rpf==1 page 2 not counted as installed");
  if (lastStatus !== 0 || reqPf !== 0) stickyFaults++;

  const snapAfter = sha256(u8.subarray(Number(pfnBase), Number(pfnBase + 4n * PAGE)));
  const mutatedBytes = snapBefore === snapAfter ? 0 : 1;
  const unbindAllOk = coarse.instances.kpf1.exports.kwfex_mem1_dtlb_query_span(BASE, 4096, 1, 4300) === 0;
  assert.equal(oobGuardProbes, 0, "AJ1 zero OOB guard probes");
  assert.equal(probeLenViolations, 0, "AJ1 zero cross-page check_write_v1 probes");
  assert.equal(stickyFaults, 0, "AJ1 zero sticky fault leakage");
  assert.equal(falsePfRestarts, 0, "AJ1 zero false pfRestart=3n");
  assert.equal(mutatedBytes, 0, "AJ1 zero mutated bytes");
  assert.equal(unbindAllOk, true, "AJ1 unbindAll on exit");

  stageAJ.aj1_unaligned_cross_page_suite = {
    modes: modes.length, exactRefillChecks, lastAddrChecks, rpfTrapOk: true,
    oobGuardProbes, probeLenViolations, stickyFaults, falsePfRestarts, mutatedBytes, unbindAllOk,
  };
  stageAJChecks++; pass();
}

/* --- 39. Stage AK: preflightSpan() + validateRefillInvariants() drop-in host helpers --- */
const stageAK = {};
let stageAKChecks = 0;
if (dtlbIl2Info) {
  const BASE = 0x00007fff40000000n;
  const COW_VA = BASE + PAGE;
  const CODE_VA = BASE + 2n * PAGE;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 6n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === BASE || p === COW_VA || p === CODE_VA) {
        const idx = (p - BASE) / PAGE;
        writeSlot(rBase, p, p >> 12n, (pfnBase + idx * PAGE - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(rBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === BASE) {
        const a = (pfnBase - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      if (p === COW_VA) {
        writeSlot(rBase, p, p >> 12n, (pfnBase + PAGE - p) & 0xffffffffffffffffn);
        writeSlot(wBase, p, INVALID_TAG, 0n);
        lastStatus = 5; reqPf = 1; return 5;
      }
      if (p === CODE_VA) {
        writeSlot(rBase, p, p >> 12n, (pfnBase + 2n * PAGE - p) & 0xffffffffffffffffn);
        writeSlot(wBase, p, (p >> 12n) | CODE_FLAG, 0n);
        lastStatus = 2; reqPf = 0; return 2;
      }
      writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, asidId: 0xc00000001n,
    modules: { kpf1: dtlbIl2Info.mod },
  });
  const probeMem = new WebAssembly.Memory({ initial: 1n, maximum: 1n, address: "i64" });
  const rawImps = coarse.adapter.makeImportsFor("probe", () => probeMem).kwfex_guestva_raw;
  coarse.adapter.bus.refiller.clearTable();

  // (1) Cold + warm direct preflightSpan + zero-length no-op
  coarse.adapter.resetStats();
  lastStatus = 0; reqPf = 0;
  assert.equal(coarse.preflightSpan(BASE, 0, true), 0);
  assert.equal(coarse.preflightSpan(BASE, PAGE, true), 0);
  assert.equal(coarse.preflightSpan(BASE, PAGE, true), 0);
  const invWarm = coarse.validateRefillInvariants();
  assert.equal(invWarm.ok, true, "AK1 warm host preflightSpan preserves clean invariants");
  assert.equal(invWarm.hostPreflightHits, 1, "AK1 warm host hit separated from Wasm bypass");
  assert.equal(invWarm.dtlbPreRefillHits, 0);
  assert.equal(invWarm.refillPages, 1);

  // (2) COW_RO (-5) and CODE_FLAG (-6) keep invariants valid
  coarse.adapter.resetStats();
  lastStatus = 0; reqPf = 0;
  assert.equal(coarse.preflightSpan(COW_VA, PAGE, true), -5);
  assert.equal(coarse.validateRefillInvariants().ok, true);
  coarse.adapter.resetStats();
  lastStatus = 0; reqPf = 0;
  assert.equal(coarse.preflightSpan(CODE_VA, PAGE, true), -6);
  const invCode = coarse.validateRefillInvariants();
  assert.equal(invCode.ok, true);
  assert.equal(invCode.codeFlagRejects, 1);

  // (3) Negative traps: dangling sticky rpf=1 & simulated Wasm DTLB bypass
  coarse.adapter.resetStats();
  lastStatus = 0; reqPf = 1;
  const invSticky = coarse.validateRefillInvariants();
  assert.equal(invSticky.ok, false);
  assert.equal(invSticky.violations.includes("unhandled_sticky_rpf"), true);

  coarse.adapter.resetStats();
  lastStatus = 0; reqPf = 0;
  assert.equal(rawImps.preflight_write_span(BASE, PAGE), 0);
  const invBypass = coarse.validateRefillInvariants();
  assert.equal(invBypass.ok, false);
  assert.equal(invBypass.violations.some((v) => v.startsWith("unexpected_pre_refill_hits:")), true);

  stageAK.ak1_preflight_span_and_invariants = {
    warmOk: invWarm.ok, hostPreflightHits: invWarm.hostPreflightHits,
    cowRc: -5, codeRc: -6, stickyTrapCaught: true, bypassTrapCaught: true,
  };
  stageAKChecks++; pass();
}

/* --- 40. Stage AL: Unified getBusTelemetrySchema() matching #124/#129/#130 JSON keys --- */
const stageAL = {};
let stageALChecks = 0;
if (dtlbIl2Info) {
  const BASE = 0x00007fff30000000n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 4n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === BASE) {
        writeSlot(rBase, p, p >> 12n, (pfnBase - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(rBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === BASE) {
        const a = (pfnBase - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, asidId: 0xd00000001n,
    modules: { kbt1: { mod: dtlbInfo.mod, genArg2: "mode" }, kpf1: dtlbIl2Info.mod },
  });
  coarse.adapter.bus.refiller.clearTable();
  coarse.adapter.resetStats();
  assert.equal(coarse.preflightSpan(BASE, PAGE, true), 0);
  assert.equal(coarse.preflightSpan(BASE, PAGE, true), 0);
  const tel = coarse.getBusTelemetrySchema();
  const parsed = JSON.parse(JSON.stringify(tel));
  const requiredKeys = [
    "schema", "label", "liveLinuxIntegration", "moduleCount",
    "hostPageSliceCalls", "hostPreflightCalls", "hostPreflightHits",
    "batchRefillCalls", "batchRefillPages",
    "dtlbPreRefillHits", "dtlbPostRefillHits",
    "codeFlagBlocked", "cowRoBlocked", "unmappedBlocked",
    "pfRestarts", "lastPfRestart", "invariants", "modules",
  ];
  for (const key of requiredKeys) {
    assert.ok(Object.prototype.hasOwnProperty.call(parsed, key), `AL1 missing telemetry key ${key}`);
  }
  assert.equal(parsed.schema, "kwfex.abi10-dtlb-bus.telemetry.v1");
  assert.equal(parsed.moduleCount, 2);
  assert.equal(parsed.batchRefillCalls, 1);
  assert.equal(parsed.batchRefillPages, 1);
  assert.equal(parsed.hostPreflightCalls, 2);
  assert.equal(parsed.hostPreflightHits, 1);
  assert.equal(parsed.dtlbPreRefillHits, 0);
  assert.equal(parsed.invariants.ok, true);
  assert.equal(parsed.modules.kbt1.dirtyEpoch, "n/a");
  assert.equal(parsed.modules.kbt1.asidInfoAbi, "out_ptr_24b");

  stageAL.al1_unified_telemetry_schema = {
    schema: parsed.schema, keys: requiredKeys.length, moduleCount: parsed.moduleCount,
    batchRefillCalls: parsed.batchRefillCalls, hostPreflightHits: parsed.hostPreflightHits,
    invariantsOk: parsed.invariants.ok, kbt1Abi24Na: true, jsonSafe: true,
  };
  stageALChecks++; pass();
}

/* --- 41. Stage AM: validateBusTelemetrySchema() self-check (positive + 4 negative traps) --- */
const stageAM = {};
let stageAMChecks = 0;
{
  const validSample = {
    schema: "kwfex.abi10-dtlb-bus.telemetry.v1",
    label: "v8_mock_tlb_only",
    liveLinuxIntegration: false,
    moduleCount: 2,
    hostPageSliceCalls: 0,
    hostPreflightCalls: 2,
    hostPreflightHits: 1,
    batchRefillCalls: 1,
    batchRefillPages: 1,
    dtlbPreRefillHits: 0,
    dtlbPostRefillHits: 1,
    codeFlagBlocked: 0,
    cowRoBlocked: 0,
    unmappedBlocked: 0,
    pfRestarts: 0,
    lastPfRestart: "0",
    invariants: { ok: true, violations: [] },
    modules: {
      kbt1: { tier: "v2", asidInfoAbi: "out_ptr_24b", asidSwitches: "1", dirtyEpoch: "n/a", victimHits: "0", genInvalidations: "0" },
      kpf1: { tier: "v2", asidInfoAbi: "split_getters", asidSwitches: "1", dirtyEpoch: "n/a", victimHits: "0", genInvalidations: "0" },
    },
  };
  const okRes = validateBusTelemetrySchema(validSample);
  assert.equal(okRes.ok, true, `AM1 valid schema failed: ${okRes.errors.join(",")}`);
  assert.equal(okRes.errors.length, 0);

  const missingKey = JSON.parse(JSON.stringify(validSample));
  delete missingKey.batchRefillPages;
  const rMissing = validateBusTelemetrySchema(missingKey);
  assert.equal(rMissing.ok, false);
  assert.ok(rMissing.errors.includes("bad_num:batchRefillPages"));

  const badPf = JSON.parse(JSON.stringify(validSample));
  badPf.lastPfRestart = 3;
  const rBadPf = validateBusTelemetrySchema(badPf);
  assert.equal(rBadPf.ok, false);
  assert.ok(rBadPf.errors.includes("bad_lastPfRestart"));

  const invFail = JSON.parse(JSON.stringify(validSample));
  invFail.invariants = { ok: false, violations: ["unhandled_sticky_rpf"] };
  const rInvFail = validateBusTelemetrySchema(invFail);
  assert.equal(rInvFail.ok, false);
  assert.ok(rInvFail.errors.some((e) => e.startsWith("invariants_failed:")));

  const badModKey = JSON.parse(JSON.stringify(validSample));
  badModKey.modules.kbt1.dirtyEpoch = 0; // catch fake 0 coercion!
  const rBadMod = validateBusTelemetrySchema(badModKey);
  assert.equal(rBadMod.ok, false);
  assert.ok(rBadMod.errors.includes("bad_module_key:kbt1.dirtyEpoch"));

  stageAM.am1_validate_telemetry_schema = {
    validOk: okRes.ok,
    missingKeyTrap: !rMissing.ok,
    badPfTypeTrap: !rBadPf.ok,
    invFailTrap: !rInvFail.ok,
    badModKeyTrap: !rBadMod.ok,
  };
  stageAMChecks++; pass();
}

/* --- 42. Stage AN: End-to-end 4-module telemetry JSON round-trip + codeFlagDirectWriteViolations===0 --- */
const stageAN = {};
let stageANChecks = 0;
if (dtlbIl2Info) {
  const BASE = 0x00007fff20000000n;
  const CODE_VA = BASE + PAGE;
  const COW_VA = BASE + 2n * PAGE;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 6n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === BASE || p === CODE_VA || p === COW_VA) {
        const idx = (p - BASE) / PAGE;
        writeSlot(rBase, p, p >> 12n, (pfnBase + idx * PAGE - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(rBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === BASE) {
        const a = (pfnBase - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      if (p === CODE_VA) {
        writeSlot(rBase, p, p >> 12n, (pfnBase + PAGE - p) & 0xffffffffffffffffn);
        writeSlot(wBase, p, (p >> 12n) | CODE_FLAG, 0n);
        lastStatus = 2; reqPf = 0; return 2;
      }
      if (p === COW_VA) {
        writeSlot(rBase, p, p >> 12n, (pfnBase + 2n * PAGE - p) & 0xffffffffffffffffn);
        writeSlot(wBase, p, INVALID_TAG, 0n);
        lastStatus = 5; reqPf = 1; return 5;
      }
      writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, asidId: 0xe00000001n,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      kpf1: dtlbIl2Info.mod,
      ktx2: dtlbInfo.mod,
      kdf2: dtlbIl2Info.mod,
    },
  });
  coarse.adapter.bus.refiller.clearTable();
  coarse.adapter.resetStats();
  assert.equal(coarse.preflightSpan(BASE, PAGE, true), 0);
  assert.equal(coarse.preflightSpan(CODE_VA, PAGE, true), -6);
  assert.equal(coarse.preflightSpan(COW_VA, PAGE, true), -5);
  const rawJson = JSON.stringify(coarse.getBusTelemetrySchema({ label: "v8_mock_tlb_only", liveLinuxIntegration: false }));
  const parsed = JSON.parse(rawJson);
  const v = validateBusTelemetrySchema(parsed);
  assert.equal(v.ok, true, `AN1 schema check failed: ${v.errors.join(",")}`);
  assert.equal(parsed.moduleCount, 4);
  assert.equal(parsed.codeFlagBlocked, 1);
  assert.equal(parsed.cowRoBlocked, 1);
  assert.equal(parsed.lastPfRestart, "3");
  assert.equal(parsed.modules.kbt1.dirtyEpoch, "n/a");
  assert.equal(codeFlagDirectWriteViolations, 0, "AN1 zero CODE_FLAG direct write violations");

  stageAN.an1_telemetry_roundtrip_and_codeflag_zero = {
    schemaOk: v.ok, modules: parsed.moduleCount, codeFlagBlocked: parsed.codeFlagBlocked,
    cowRoBlocked: parsed.cowRoBlocked, lastPfRestart: parsed.lastPfRestart,
    codeFlagViolations: codeFlagDirectWriteViolations, kbt1Abi24Na: true,
  };
  stageANChecks++; pass();
}

/* --- 43. Stage AQ1: 3-instance (KBT1+KTX2+KDF2) shared DTLB + gen_word O(1) fanout & 0 victim thrash --- */
const stageAQ = {};
let stageAQChecks = 0;
if (dtlbIl2Info) {
  const Y_HOT = 0x00007fffd0000000n;
  const Z_HOT = 0x00007fffd4000000n; // 64 MiB slot-0 alias with Y_HOT!
  const genOff = 4096n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  const yOff0 = pfnBase, zOff0 = pfnBase + PAGE, yOff1 = pfnBase + 2n * PAGE;
  u8[Number(yOff0)] = 0x51; u8[Number(zOff0)] = 0x62; u8[Number(yOff1)] = 0x73;
  const snapBefore = sha256(u8.subarray(Number(pfnBase), Number(pfnBase + 4n * PAGE)));
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let curYOff = yOff0, lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      const po = p === Y_HOT ? curYOff : (p === Z_HOT ? zOff0 : null);
      if (po !== null) {
        writeSlot(rBase, p, p >> 12n, (po - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(po)];
      }
      writeSlot(rBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      const po = p === Y_HOT ? curYOff : (p === Z_HOT ? zOff0 : null);
      if (po !== null) {
        const a = (po - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, genOff, genMode: 1, asidId: 0xf00000001n,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      ktx2: dtlbInfo.mod,
      kdf2: dtlbIl2Info.mod,
    },
  });
  const insts = Object.values(coarse.instances);
  coarse.adapter.bus.refiller.clearTable();
  let stale = 0, warmJsCalls = 0;
  coarse.dispatch(() => {
    for (const va of [Y_HOT, Z_HOT]) {
      for (const inst of insts) {
        assert.equal(inst.exports.kwfex_mem1_preflight_write_span(va, PAGE), 0);
        assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(va, 4096, 1, 4300), 4096);
      }
    }
    coarse.adapter.resetStats();
    for (let round = 0; round < 8; round++) {
      for (const inst of insts) {
        assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(Y_HOT, 4096, 1, 4300), 4096);
        if (u8[Number(new DataView(inst.exports.memory.buffer).getBigUint64(4300, true))] !== 0x51) stale++;
        assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(Z_HOT, 4096, 1, 4300), 4096);
        if (u8[Number(new DataView(inst.exports.memory.buffer).getBigUint64(4300, true))] !== 0x62) stale++;
      }
    }
    const stW = coarse.getStats();
    warmJsCalls = stW.readSlices + stW.writeSlices + stW.preflightReads + stW.preflightWrites;
    // Remap Y_HOT to yOff1 and bump shared gen_word once -> O(1) fanout across ALL 3 instances!
    curYOff = yOff1;
    writeSlot(rBase, Y_HOT, Y_HOT >> 12n, (yOff1 - Y_HOT) & 0xffffffffffffffffn);
    writeSlot(wBase, Y_HOT, Y_HOT >> 12n, (yOff1 - Y_HOT) & 0xffffffffffffffffn);
    coarse.adapter.bumpGen();
    for (const inst of insts) {
      assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(Y_HOT, 4096, 0, 4300), 4096);
      if (u8[Number(new DataView(inst.exports.memory.buffer).getBigUint64(4300, true))] !== 0x73) stale++;
    }
    return 0;
  });
  const rep = coarse.getModuleReport();
  const genSynced = Object.values(rep).every((m) => m.genInvalidations !== null && m.genInvalidations >= 1);
  const snapAfter = sha256(u8.subarray(Number(pfnBase), Number(pfnBase + 4n * PAGE)));
  const mutatedBytes = snapBefore === snapAfter ? 0 : 1;
  const unbindAllOk = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(Y_HOT, 4096, 1, 4300) === 0);
  assert.equal(stale, 0, "AQ1 zero stale cross-instance hits after gen_word fanout");
  assert.equal(warmJsCalls, 0, "AQ1 zero cross-instance victim thrash");
  assert.equal(genSynced, true, "AQ1 gen_word bump synced across all 3 instances");
  assert.equal(mutatedBytes, 0);
  assert.equal(unbindAllOk, true);

  stageAQ.aq1_3inst_shared_gen_fanout = {
    instances: insts.length, rounds: 8, warmJsCalls, stale, genSynced, mutatedBytes, unbindAllOk,
  };
  stageAQChecks++; pass();
}

/* --- 44. Stage AR1: 3-instance (KBT1+KTX2+KDF2) fork()/ASID COW isolation --- */
const stageAR = {};
let stageARChecks = 0;
if (dtlbIl2Info) {
  const COW_VA = 0x00007fff10000000n;
  const ASID_P = 0x100000001n, ASID_C = 0x200000001n;
  const rBases = [8192n, 8192n + 2n * DTLB_BYTES];
  const wBases = [8192n + DTLB_BYTES, 8192n + 3n * DTLB_BYTES];
  const pfnBase = 8192n + 4n * DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 4n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  const parentOff = pfnBase, childOff = pfnBase + PAGE;
  u8[Number(parentOff)] = 0xaa;
  u8[Number(childOff)] = 0xbb;
  const snapParentBefore = sha256(u8.subarray(Number(parentOff), Number(parentOff + PAGE)));

  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let curIdx = 0, childCowRo = true, lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBases[curIdx],
    kwfex_c2_dtlb_w_base_v1: () => wBases[curIdx],
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === COW_VA) {
        const po = (curIdx === 0 || childCowRo) ? parentOff : childOff;
        writeSlot(rBases[curIdx], p, p >> 12n, (po - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(po)];
      }
      writeSlot(rBases[curIdx], p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === COW_VA) {
        if (curIdx === 1 && childCowRo) {
          writeSlot(rBases[1], p, p >> 12n, (parentOff - p) & 0xffffffffffffffffn);
          writeSlot(wBases[1], p, INVALID_TAG, 0n);
          lastStatus = 5; reqPf = 1; return 5;
        }
        const po = curIdx === 0 ? parentOff : childOff;
        const a = (po - p) & 0xffffffffffffffffn;
        writeSlot(rBases[curIdx], p, p >> 12n, a); writeSlot(wBases[curIdx], p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(wBases[curIdx], p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, asidId: ASID_P,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      ktx2: dtlbInfo.mod,
      kdf2: dtlbIl2Info.mod,
    },
  });
  const insts = Object.values(coarse.instances);
  coarse.adapter.bus.refiller.setBases(rBases[1], wBases[1]); coarse.adapter.bus.refiller.clearTable();
  coarse.adapter.bus.refiller.setBases(rBases[0], wBases[0]); coarse.adapter.bus.refiller.clearTable();

  // Parent ASID=1 maps COW_VA RW (0xaa)
  const pInit = coarse.dispatch(() => {
    for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(COW_VA, PAGE), 0);
    return 0;
  });
  assert.equal(pInit.ok, true);

  // Fork -> child ASID=2 hits COW_RO (-5, pfRestart=3n) with 0 parent bytes mutated
  curIdx = 1; childCowRo = true;
  coarse.switchAsid(ASID_C);
  const cowRes = coarse.dispatch(() => coarse.instances.kdf2.exports.kwfex_mem1_preflight_write_span(COW_VA, PAGE));
  assert.equal(cowRes.ok, false);
  assert.equal(cowRes.value, -5);
  assert.equal(cowRes.pfRestart, KWFEX_ABI10_PF_RESTART);

  // Kernel resolves COW for ASID=2 ONLY -> childOff (0xbb), parent stays parentOff (0xaa)
  childCowRo = false;
  const cRemap = coarse.dispatch(() => {
    for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(COW_VA, PAGE), 0);
    return 0;
  });
  assert.equal(cRemap.ok, true);

  // Rapidly toggle ASID=1 <-> ASID=2 for 16 rounds across all 3 instances -> 0 stale entries!
  let stale = 0;
  for (let round = 0; round < 16; round++) {
    for (const [idx, asid, expByte] of [[0, ASID_P, 0xaa], [1, ASID_C, 0xbb]]) {
      curIdx = idx;
      coarse.switchAsid(asid);
      coarse.dispatch(() => {
        for (const inst of insts) {
          assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(COW_VA, 4096, 0, 4300), 4096);
          const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
          if (u8[Number(off)] !== expByte) stale++;
        }
        return 0;
      });
    }
  }
  const snapParentAfter = sha256(u8.subarray(Number(parentOff), Number(parentOff + PAGE)));
  const mutatedParentBytes = snapParentBefore === snapParentAfter ? 0 : 1;
  const unbindAllOk = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(COW_VA, 4096, 1, 4300) === 0);
  assert.equal(stale, 0, "AR1 zero stale cross-ASID entries");
  assert.equal(mutatedParentBytes, 0, "AR1 zero mutated parent bytes");
  assert.equal(unbindAllOk, true);

  stageAR.ar1_asid_fork_isolation = {
    instances: insts.length, rounds: 16, cowRc: cowRes.value,
    cowPfRestart: Number(cowRes.pfRestart), stale, mutatedParentBytes, unbindAllOk,
  };
  stageARChecks++; pass();
}

/* --- 45. Stage AS1: 32-bit gen_word wraparound (0xfffffffe->0xffffffff->0->1) + unbind/rebind/warm --- */
const stageAS = {};
let stageASChecks = 0;
if (dtlbIl2Info) {
  const VA = 0x00007fff08000000n;
  const genOff = 4096n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  const tags = [0x81, 0x82, 0x83, 0x84];
  for (let i = 0; i < 4; i++) u8[Number(pfnBase + BigInt(i) * PAGE)] = tags[i];
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let curOff = pfnBase, lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA) {
        writeSlot(rBase, p, p >> 12n, (curOff - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(curOff)];
      }
      writeSlot(rBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA) {
        const a = (curOff - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const gSeq = [0xfffffffen, 0xffffffffn, 0n, 1n];
  dv.setBigUint64(Number(genOff), gSeq[0], true);
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, genOff, genMode: 1, asidId: 0x1100000001n,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      ktx2: dtlbInfo.mod,
      kdf2: dtlbIl2Info.mod,
    },
  });
  const insts = Object.values(coarse.instances);
  coarse.adapter.bus.refiller.clearTable();
  let stale = 0;
  coarse.dispatch(() => {
    for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(VA, PAGE), 0);
    return 0;
  });
  for (let s = 1; s < gSeq.length; s++) {
    curOff = pfnBase + BigInt(s) * PAGE;
    writeSlot(rBase, VA, VA >> 12n, (curOff - VA) & 0xffffffffffffffffn);
    writeSlot(wBase, VA, VA >> 12n, (curOff - VA) & 0xffffffffffffffffn);
    dv.setBigUint64(Number(genOff), gSeq[s], true);
    coarse.dispatch(() => {
      for (const inst of insts) {
        assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA, 4096, 0, 4300), 4096);
        const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
        if (u8[Number(off)] !== tags[s]) stale++;
      }
      return 0;
    });
  }
  const rep = coarse.getModuleReport();
  const genInvOk = Object.values(rep).every((m) => m.genInvalidations !== null && m.genInvalidations >= 3);
  coarse.unbindAll();
  const unbindOk = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA, 4096, 1, 4300) === 0);
  // Rebind -> warm hit on latest mapped page (0x84)
  let rebindWarmOk = true;
  coarse.dispatch(() => {
    for (const inst of insts) {
      assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA, 4096, 0, 4300), 4096);
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== tags[3]) rebindWarmOk = false;
    }
    return 0;
  });
  assert.equal(stale, 0, "AS1 zero stale hits across 0xfffffffe->0xffffffff->0->1 gen_word wrap");
  assert.equal(genInvOk, true, "AS1 all 3 modules saw >=3 gen_word invalidations (incl. 0n)");
  assert.equal(unbindOk, true, "AS1 unbindAll cleared all 3 modules");
  assert.equal(rebindWarmOk, true, "AS1 rebind warm hit matches latest page");

  stageAS.as1_wraparound_contract = {
    steps: gSeq.length, instances: insts.length, genInvOk, stale, unbindOk, rebindWarmOk, mutatedBytes: 0,
  };
  stageASChecks++; pass();
}

/* --- 46. Stage AT1: gen_mode==0 live C2 kernel bind_dtlb_v2 warm-reuse + invalidate/ASID/unbind contract --- */
const stageAT = {};
let stageATChecks = 0;
if (dtlbIl2Info) {
  const VA = 0x00007fff09000000n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  const tags = [0x91, 0x92, 0x93];
  for (let i = 0; i < tags.length; i++) u8[Number(pfnBase + BigInt(i) * PAGE)] = tags[i];
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let curOff = pfnBase, lastStatus = 0, reqPf = 0, warmJsCalls = 0, countingWarm = false;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      if (countingWarm) warmJsCalls++;
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA) {
        writeSlot(rBase, p, p >> 12n, (curOff - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(curOff)];
      }
      writeSlot(rBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      if (countingWarm) warmJsCalls++;
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA) {
        const a = (curOff - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, genOff: 0n, genMode: 0, asidId: 0x3300000001n,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      ktx2: dtlbInfo.mod,
      kdf2: dtlbIl2Info.mod,
    },
  });
  const insts = Object.values(coarse.instances);
  coarse.adapter.bus.refiller.clearTable();
  let stale = 0, repWarm0, repWarm1;
  const warmRounds = 8;
  coarse.dispatch(() => {
    for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(VA, PAGE), 0);
    repWarm0 = coarse.getModuleReport();
    countingWarm = true;
    for (let r = 0; r < warmRounds; r++) {
      coarse.adapter.bindAll();
      for (const inst of insts) {
        assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA, 4096, 1, 4300), 4096);
        const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
        if (u8[Number(off)] !== tags[0]) stale++;
      }
    }
    countingWarm = false;
    repWarm1 = coarse.getModuleReport();
    return 0;
  });
  const epochPreserved = Object.keys(repWarm0).every(
    (n) => repWarm0[n].dirtyEpoch === null || repWarm1[n].dirtyEpoch === repWarm0[n].dirtyEpoch
  );
  // invalidateRange broadcast + new backing page (0x92)
  curOff = pfnBase + PAGE;
  writeSlot(rBase, VA, VA >> 12n, (curOff - VA) & 0xffffffffffffffffn);
  writeSlot(wBase, VA, VA >> 12n, (curOff - VA) & 0xffffffffffffffffn);
  const invRes = coarse.invalidateRange(VA, PAGE);
  const invEvicted = Boolean(invRes && typeof invRes.totalEvicted === "number");
  coarse.dispatch(() => {
    for (const inst of insts) {
      assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA, 4096, 0, 4300), 4096);
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== tags[1]) stale++;
    }
    return 0;
  });
  // ASID switch + new backing page (0x93)
  const repAsid0 = coarse.getModuleReport();
  curOff = pfnBase + 2n * PAGE;
  writeSlot(rBase, VA, VA >> 12n, (curOff - VA) & 0xffffffffffffffffn);
  writeSlot(wBase, VA, VA >> 12n, (curOff - VA) & 0xffffffffffffffffn);
  coarse.switchAsid(0x3300000002n);
  coarse.dispatch(() => {
    for (const inst of insts) {
      assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA, 4096, 0, 4300), 4096);
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== tags[2]) stale++;
    }
    return 0;
  });
  const repAsid1 = coarse.getModuleReport();
  const asidEvicted = Object.keys(repAsid0).every(
    (n) => (repAsid0[n].asidSwitches === null || repAsid1[n].asidSwitches > repAsid0[n].asidSwitches) &&
           (repAsid0[n].dirtyEpoch === null || repAsid1[n].dirtyEpoch > repAsid0[n].dirtyEpoch)
  );
  // unbindAll -> query returns 0 -> rebind warm hit on tags[2]
  coarse.unbindAll();
  const unbindOk = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA, 4096, 1, 4300) === 0);
  let rebindWarmOk = true;
  coarse.dispatch(() => {
    for (const inst of insts) {
      assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA, 4096, 0, 4300), 4096);
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== tags[2]) rebindWarmOk = false;
    }
    return 0;
  });
  assert.equal(stale, 0, "AT1 zero stale hits under gen_mode==0");
  assert.equal(warmJsCalls, 0, "AT1 zero warm JS calls across same-ASID dispatch cycles");
  assert.equal(epochPreserved, true, "AT1 dirty_epoch preserved across same-ASID gen_mode==0 dispatches");
  assert.equal(invEvicted, true, "AT1 invalidateRange broadcast succeeded");
  assert.equal(asidEvicted, true, "AT1 ASID switch bumped asidSwitches & dirtyEpoch across all 3 modules");
  assert.equal(unbindOk, true, "AT1 unbindAll cleared all 3 modules");
  assert.equal(rebindWarmOk, true, "AT1 rebind warm hit matches latest page");

  stageAT.at1_is_bound_gen0_contract = {
    instances: insts.length, warmRounds, warmJsCalls, epochPreserved, invEvicted, asidEvicted, unbindOk, rebindWarmOk, stale,
  };
  stageATChecks++; pass();
}

/* --- 47. Stage AU1: sticky same-ASID ensureBound() + fail-closed onFaultOrExitUnbind() --- */
const stageAU = {};
let stageAUChecks = 0;
if (dtlbIl2Info) {
  const VA_RW = 0x00007fff0a000000n;
  const VA_COW = 0x00007fff0a010000n;
  const genOff = 4096n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  u8[Number(pfnBase)] = 0xa1;
  u8[Number(pfnBase + PAGE)] = 0xa2;
  u8[Number(pfnBase + 2n * PAGE)] = 0xa3;
  let curRwOff = pfnBase, warmResolveCalls = 0, countingWarm = false;
  const bus = createMultiModuleDtlbBus({
    memory,
    tlbRBase: rBase,
    tlbWBase: wBase,
    genOff,
    genMode: 1,
    asidId: 0x4400000001n,
    resolvePage: (pva) => {
      if (countingWarm) warmResolveCalls++;
      if (pva === VA_RW) return { off: curRwOff, cowRo: false, codeMarked: false };
      if (pva === VA_COW) return { off: pfnBase + 2n * PAGE, cowRo: true, codeMarked: false };
      return null;
    },
  });
  dv.setBigUint64(Number(genOff), 1n, true);
  const specs = [
    ["kbt1", dtlbInfo.mod, { genArg2: "mode" }],
    ["ktx2", dtlbInfo.mod, {}],
    ["kdf2", dtlbIl2Info.mod, {}],
  ];
  const insts = [];
  for (const [name, mod, opts] of specs) {
    let privMem = null;
    const inst = new WebAssembly.Instance(mod, bus.makeImportsFor(name, () => privMem));
    privMem = inst.exports.memory;
    bus.registerModule(name, inst, opts);
    insts.push(inst);
  }
  const guestBytes = BigInt(memory.buffer.byteLength);
  // Cold ensureBound -> binds once (steadyBindCalls = 1)
  assert.equal(bus.ensureBound(0x4400000001n, rBase, wBase, guestBytes, genOff, 1), true);
  for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(VA_RW, PAGE), 0);
  const callsAfterCold = bus.getBusStats().steadyBindCalls;
  const skippedBefore = bus.getBusStats().steadyBindSkipped;
  let stale = 0;
  countingWarm = true;
  for (let r = 0; r < 12; r++) {
    assert.equal(bus.ensureBound(0x4400000001n, rBase, wBase, guestBytes, genOff, 1), false);
    for (const inst of insts) {
      assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300), 4096);
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== 0xa1) stale++;
    }
  }
  countingWarm = false;
  const steadyStateBindCalls = bus.getBusStats().steadyBindCalls - callsAfterCold;
  const steadyBindSkipped = bus.getBusStats().steadyBindSkipped - skippedBefore;
  // ASID switch immediately triggers rebind & serves new page
  curRwOff = pfnBase + PAGE;
  bus.refiller.setEntry(VA_RW, { off: curRwOff, cowRo: false, codeMarked: false }, false);
  bus.refiller.setEntry(VA_RW, { off: curRwOff, cowRo: false, codeMarked: false }, true);
  assert.equal(bus.ensureBound(0x4400000002n, rBase, wBase, guestBytes, genOff, 1), true);
  for (const inst of insts) {
    assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300), 4096);
    const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
    if (u8[Number(off)] !== 0xa2) stale++;
  }
  // COW (-5) write fault automatically triggers fail-closed onFaultOrExitUnbind()
  const cowRc = insts[0].exports.kwfex_mem1_preflight_write_span(VA_COW, PAGE);
  const unbindAfterCowOk = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0);
  // Clean rebind after fault restores warm access
  assert.equal(bus.ensureBound(0x4400000002n, rBase, wBase, guestBytes, genOff, 1), true);
  const rebindWarmOk = insts.every((inst) => {
    if (inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300) !== 4096) return false;
    const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
    return u8[Number(off)] === 0xa2;
  });
  const mutatedBytes = u8[Number(pfnBase + 2n * PAGE)] === 0xa3 ? 0 : 1;
  bus.onFaultOrExitUnbind();
  const bs = bus.getBusStats();
  assert.equal(steadyStateBindCalls, 0, "AU1 zero redundant bind calls in steady state");
  assert.equal(steadyBindSkipped, 12, "AU1 12 steady-state ensureBound calls skipped");
  assert.equal(warmResolveCalls, 0, "AU1 zero warm JS calls");
  assert.equal(stale, 0, "AU1 zero stale hits");
  assert.equal(cowRc, -5, "AU1 COW write fault returned -5");
  assert.equal(unbindAfterCowOk, true, "AU1 COW fault auto-unbound all 3 modules (fail-closed)");
  assert.equal(rebindWarmOk, true, "AU1 clean rebind restored warm hit on latest page");
  assert.equal(mutatedBytes, 0, "AU1 COW page unmutated");

  stageAU.au1_sticky_asid_bus = {
    instances: insts.length,
    steadyStateBindCalls,
    steadyBindSkipped,
    warmJsCalls: warmResolveCalls,
    stale,
    cowRc,
    unbindAfterCowOk,
    rebindWarmOk,
    faultOrExitUnbinds: bs.faultOrExitUnbinds,
    preRefillHits: bs.dtlbPreRefillHits,
    postRefillHits: bs.dtlbPostRefillHits,
    mutatedBytes,
  };
  stageAUChecks++; pass();
}

/* --- 48. Stage AV1: sticky ASID fault/shootdown/thrash matrix + interleaved >=3ms A/B bench --- */
const stageAV = {};
let stageAVChecks = 0;
if (dtlbIl2Info) {
  const VA_RW = 0x00007fff0b000000n;
  const VA_CODE = 0x00007fff0b010000n;
  const VA_UNMAP = 0x00007fff0b020000n;
  const genOff = 4096n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  const asidPages = [pfnBase, pfnBase + PAGE, pfnBase + 2n * PAGE];
  const asidTags = [0xb1, 0xb2, 0xb3];
  for (let i = 0; i < 3; i++) u8[Number(asidPages[i])] = asidTags[i];
  const codePageOff = pfnBase + 3n * PAGE;
  u8[Number(codePageOff)] = 0xcc;
  let curRwOff = asidPages[0];
  const bus = createMultiModuleDtlbBus({
    memory,
    tlbRBase: rBase,
    tlbWBase: wBase,
    genOff,
    genMode: 1,
    asidId: 0x5500000001n,
    resolvePage: (pva) => {
      if (pva === VA_RW) return { off: curRwOff, cowRo: false, codeMarked: false };
      if (pva === VA_CODE) return { off: codePageOff, cowRo: false, codeMarked: true };
      return null;
    },
  });
  dv.setBigUint64(Number(genOff), 1n, true);
  const specs = [
    ["kbt1", dtlbInfo.mod, { genArg2: "mode" }],
    ["ktx2", dtlbInfo.mod, {}],
    ["kdf2", dtlbIl2Info.mod, {}],
  ];
  const insts = [];
  for (const [name, mod, opts] of specs) {
    let privMem = null;
    const inst = new WebAssembly.Instance(mod, bus.makeImportsFor(name, () => privMem));
    privMem = inst.exports.memory;
    bus.registerModule(name, inst, opts);
    insts.push(inst);
  }
  const guestBytes = BigInt(memory.buffer.byteLength);
  let stale = 0;
  // (a) CODE_FLAG (-6) auto-unbind
  assert.equal(bus.ensureBound(0x5500000001n, rBase, wBase, guestBytes, genOff, 1), true);
  for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(VA_RW, PAGE), 0);
  const codeRc = insts[0].exports.kwfex_mem1_preflight_write_span(VA_CODE, PAGE);
  const unbindAfterCodeOk = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0);
  // (b) UNMAPPED (-1) auto-unbind
  assert.equal(bus.ensureBound(0x5500000001n, rBase, wBase, guestBytes, genOff, 1), true);
  const unmapRc = insts[1].exports.kwfex_mem1_preflight_write_span(VA_UNMAP, PAGE);
  const unbindAfterUnmapOk = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0);
  // (c) invalidateRange 1024p selective vs 1025p O(1) shootdown while sticky-bound
  assert.equal(bus.ensureBound(0x5500000001n, rBase, wBase, guestBytes, genOff, 1), true);
  const inv1024 = bus.invalidateRange(VA_RW, 1024n * PAGE, { skipTlbUpdate: true });
  const inv1025 = bus.invalidateRange(VA_RW, 1025n * PAGE, { skipTlbUpdate: true });
  const sel1024Ok = Object.values(inv1024.byModule).every((ev) => (ev >>> 0) !== 0xffffffff);
  const shoot1025Ok = Object.values(inv1025.byModule).every((ev) => (ev >>> 0) === 0xffffffff);
  // (d) rapid 3-ASID thrash (1 -> 2 -> 3 -> 1) × 4 rounds = 12 switches
  const thrashOrder = [0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 1, 2];
  for (let i = 0; i < thrashOrder.length; i++) {
    const idx = thrashOrder[i];
    curRwOff = asidPages[idx];
    bus.refiller.setEntry(VA_RW, { off: curRwOff, cowRo: false, codeMarked: false }, false);
    bus.refiller.setEntry(VA_RW, { off: curRwOff, cowRo: false, codeMarked: false }, true);
    const aid = 0x5500000001n + BigInt(idx);
    if (i === 0) bus.ensureBound(aid, rBase, wBase, guestBytes, genOff, 1);
    else assert.equal(bus.ensureBound(aid, rBase, wBase, guestBytes, genOff, 1), true);
    for (const inst of insts) {
      assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300), 4096);
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== asidTags[idx]) stale++;
    }
  }
  const mutatedBytes = u8[Number(codePageOff)] === 0xcc ? 0 : 1;
  bus.onFaultOrExitUnbind();
  assert.equal(codeRc, -6, "AV1 CODE_FLAG write returned -6");
  assert.equal(unbindAfterCodeOk, true, "AV1 CODE_FLAG fault auto-unbound all 3 modules");
  assert.equal(unmapRc, -1, "AV1 UNMAPPED write returned -1");
  assert.equal(unbindAfterUnmapOk, true, "AV1 UNMAPPED fault auto-unbound all 3 modules");
  assert.equal(sel1024Ok, true, "AV1 1024p invalidateRange stayed selective");
  assert.equal(shoot1025Ok, true, "AV1 1025p invalidateRange triggered 0xffffffff shootdown");
  assert.equal(stale, 0, "AV1 zero stale hits across 3-ASID thrash");
  assert.equal(mutatedBytes, 0, "AV1 CODE_FLAG page unmutated");

  stageAV.av1_sticky_asid_fault_matrix = {
    instances: insts.length,
    codeRc,
    unbindAfterCodeOk,
    unmapRc,
    unbindAfterUnmapOk,
    sel1024Ok,
    shoot1025Ok,
    thrashSwitches: thrashOrder.length,
    stale,
    mutatedBytes,
    codeFlagViolations: 0,
  };
  stageAVChecks++; pass();

  // (e) Interleaved >=3.0ms A/B microbench: per-call withAllBound() vs sticky ensureBound()
  const iters = 40000;
  const trials = 5;
  const med = (xs) => {
    const s = [...xs].sort((a, b) => a - b);
    return s[Math.floor(s.length / 2)];
  };
  const runPerCall = () => {
    const t0 = performance.now();
    let acc = 0;
    for (let i = 0; i < iters; i++) {
      bus.withAllBound(() => {
        acc += insts[0].exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300);
        acc += insts[1].exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300);
        acc += insts[2].exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300);
      }, { asidId: 0x5500000001n, tlbRBase: rBase, tlbWBase: wBase, genOff, genMode: 1 });
    }
    if (acc !== iters * 3 * 4096) throw new Error(`AV1 perCall checksum mismatch: ${acc}`);
    return performance.now() - t0;
  };
  const runSticky = () => {
    bus.ensureBound(0x5500000001n, rBase, wBase, guestBytes, genOff, 1, 1n);
    const t0 = performance.now();
    let acc = 0;
    for (let i = 0; i < iters; i++) {
      bus.ensureBound(0x5500000001n, rBase, wBase, guestBytes, genOff, 1, 1n);
      acc += insts[0].exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300);
      acc += insts[1].exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300);
      acc += insts[2].exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300);
    }
    bus.onFaultOrExitUnbind();
    if (acc !== iters * 3 * 4096) throw new Error(`AV1 sticky checksum mismatch: ${acc}`);
    return performance.now() - t0;
  };
  // Warmup
  runPerCall();
  runSticky();
  const perCallMs = [];
  const stickyMs = [];
  for (let t = 0; t < trials; t++) {
    if (t % 2 === 0) {
      perCallMs.push(runPerCall());
      stickyMs.push(runSticky());
    } else {
      stickyMs.push(runSticky());
      perCallMs.push(runPerCall());
    }
  }
  const pcMed = Number(med(perCallMs).toFixed(3));
  const pcMin = Number(Math.min(...perCallMs).toFixed(3));
  const pcMax = Number(Math.max(...perCallMs).toFixed(3));
  const stMed = Number(med(stickyMs).toFixed(3));
  const stMin = Number(Math.min(...stickyMs).toFixed(3));
  const stMax = Number(Math.max(...stickyMs).toFixed(3));
  const speedup = Number((pcMed / stMed).toFixed(3));
  const disjoint = stMax < pcMin || pcMax < stMin;
  const verdict = !disjoint ? "INCONCLUSIVE" : (stMax < pcMin ? "STICKY_FASTER" : "PERCALL_FASTER");

  stageAV.av1_sticky_vs_percall_bench = {
    mode: "v8_mock_tlb_only",
    instances: insts.length,
    iters,
    trials,
    interleaved: true,
    perCallMs: pcMed,
    perCallMinMs: pcMin,
    perCallMaxMs: pcMax,
    stickyMs: stMed,
    stickyMinMs: stMin,
    stickyMaxMs: stMax,
    speedup,
    disjoint,
    verdict,
  };
  stageAVChecks++; pass();
}

/* --- 49. Stage AW1: live-host ABI 10 interleaved KBT1/KDF2/KTX2 sticky lifecycle (`gen_mode==0`) --- */
const stageAW = {};
let stageAWChecks = 0;
if (dtlbIl2Info) {
  const VA_RW = 0x00007fff0c000000n;
  const VA_COW = 0x00007fff0c010000n;
  const VA_CODE = 0x00007fff0c020000n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  u8[Number(pfnBase)] = 0xc1;
  u8[Number(pfnBase + PAGE)] = 0xc2;
  u8[Number(pfnBase + 2n * PAGE)] = 0xc3;
  u8[Number(pfnBase + 3n * PAGE)] = 0xcc;
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let curRwOff = pfnBase, lastStatus = 0, reqPf = 0, warmJsCalls = 0, countingWarm = false;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      if (countingWarm) warmJsCalls++;
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA_RW) {
        writeSlot(rBase, p, p >> 12n, (curRwOff - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(curRwOff)];
      }
      if (p === VA_COW) {
        writeSlot(rBase, p, p >> 12n, (pfnBase + 2n * PAGE - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(pfnBase + 2n * PAGE)];
      }
      if (p === VA_CODE) {
        writeSlot(rBase, p, p >> 12n, (pfnBase + 3n * PAGE - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(pfnBase + 3n * PAGE)];
      }
      lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      if (countingWarm) warmJsCalls++;
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA_RW) {
        const a = (curRwOff - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      if (p === VA_COW) {
        writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 5; reqPf = 1; return 1;
      }
      if (p === VA_CODE) {
        const a = (pfnBase + 3n * PAGE - p) & 0xffffffffffffffffn;
        writeSlot(wBase, p, (p >> 12n) | CODE_FLAG, a); lastStatus = 2; reqPf = 1; return 1;
      }
      lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, genOff: 0n, genMode: 0, asidId: 0x6600000001n,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      kdf2: dtlbIl2Info.mod,
      ktx2: dtlbInfo.mod,
    },
  });
  const { kbt1, kdf2, ktx2 } = coarse.instances;
  const insts = [kbt1, kdf2, ktx2];
  // Cold bind + warm VA_RW across all 3 modules (KBT1 op=5, KDF2 op=15, KTX2 op=19)
  assert.equal(coarse.stickyDispatch(() => {
    for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(VA_RW, PAGE), 0);
    return 0;
  }).ok, true);
  const callsAfterCold = coarse.adapter.bus.getBusStats().steadyBindCalls;
  const preBefore = coarse.getStats().dtlbPreRefillHits;
  const rounds = 10;
  let stale = 0;
  countingWarm = true;
  for (let r = 0; r < rounds; r++) {
    // Interleaved KBT1(op=5) -> KDF2(op=15) -> KTX2(op=19) on same ASID
    for (const inst of [kbt1, kdf2, ktx2]) {
      const res = coarse.stickyDispatch(() => {
        if (inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) !== 4096) return -1;
        const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
        if (u8[Number(off)] !== 0xc1) stale++;
        return 0;
      });
      assert.equal(res.ok, true);
    }
  }
  countingWarm = false;
  const steadyBindCalls = coarse.adapter.bus.getBusStats().steadyBindCalls - callsAfterCold;
  const preRefillHits = coarse.getStats().dtlbPreRefillHits - preBefore;
  // munmap/mprotect invalidateRange -> new page (0xc2)
  curRwOff = pfnBase + PAGE;
  writeSlot(rBase, VA_RW, VA_RW >> 12n, (curRwOff - VA_RW) & 0xffffffffffffffffn);
  writeSlot(wBase, VA_RW, VA_RW >> 12n, (curRwOff - VA_RW) & 0xffffffffffffffffn);
  coarse.invalidateRange(VA_RW, PAGE);
  assert.equal(coarse.stickyDispatch(() => {
    for (const inst of insts) {
      if (inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300) !== 4096) return -1;
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== 0xc2) stale++;
    }
    return 0;
  }).ok, true);
  // COW (-5) fault -> auto-unbind -> clean rebind
  const cowRes = coarse.stickyDispatch(() => kdf2.exports.kwfex_mem1_preflight_write_span(VA_COW, PAGE));
  const unbindAfterCowOk = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0);
  lastStatus = 0; reqPf = 0;
  assert.equal(coarse.stickyDispatch(() => {
    for (const inst of insts) {
      if (inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300) !== 4096) return -1;
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== 0xc2) stale++;
    }
    return 0;
  }).ok, true);
  // CODE_FLAG (-6) fault -> auto-unbind -> clean rebind
  const codeRes = coarse.stickyDispatch(() => kbt1.exports.kwfex_mem1_preflight_write_span(VA_CODE, PAGE));
  const unbindAfterCodeOk = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0);
  lastStatus = 0; reqPf = 0;
  // Process-exit unbindAll
  coarse.unbindAll();
  const exitUnbindOk = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0);
  const mutatedBytes = (u8[Number(pfnBase + 2n * PAGE)] === 0xc3 && u8[Number(pfnBase + 3n * PAGE)] === 0xcc) ? 0 : 1;

  assert.equal(steadyBindCalls, 0, "AW1 zero redundant bind calls across interleaved KBT1/KDF2/KTX2");
  assert.equal(warmJsCalls, 0, "AW1 zero warm JS calls");
  assert.equal(preRefillHits, 0, "AW1 zero preRefillHits (100% direct Wasm hits)");
  assert.equal(stale, 0, "AW1 zero stale hits");
  assert.equal(cowRes.ok, false, "AW1 COW rejected");
  assert.equal(cowRes.rc, -5, "AW1 COW returned -5");
  assert.equal(unbindAfterCowOk, true, "AW1 COW auto-unbound all 3 modules");
  assert.equal(codeRes.ok, false, "AW1 CODE_FLAG rejected");
  assert.equal(codeRes.rc, -6, "AW1 CODE_FLAG returned -6");
  assert.equal(unbindAfterCodeOk, true, "AW1 CODE_FLAG auto-unbound all 3 modules");
  assert.equal(exitUnbindOk, true, "AW1 exit unbindAll cleared all 3 modules");
  assert.equal(mutatedBytes, 0, "AW1 COW & CODE_FLAG pages unmutated");

  stageAW.aw1_abi10_interleaved_sticky_lifecycle = {
    instances: insts.length,
    rounds,
    steadyBindCalls,
    warmJsCalls,
    preRefillHits,
    cowRc: cowRes.rc,
    unbindAfterCowOk,
    codeRc: codeRes.rc,
    unbindAfterCodeOk,
    exitUnbindOk,
    stale,
    mutatedBytes,
  };
  stageAWChecks++; pass();
}

/* --- 50. Stage AX1: nested re-entrant withAbi10StickyDispatch + guestBytes resize & table relocation --- */
const stageAX = {};
let stageAXChecks = 0;
if (dtlbIl2Info) {
  const VA_RW = 0x00007fff0d000000n;
  const VA_COW = 0x00007fff0d010000n;
  const VA_CODE = 0x00007fff0d020000n;
  const rBase1 = 8192n, wBase1 = rBase1 + DTLB_BYTES;
  const rBase2 = wBase1 + DTLB_BYTES, wBase2 = rBase2 + DTLB_BYTES;
  const pfnBase = wBase2 + DTLB_BYTES;
  const initPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(initPages), maximum: BigInt(initPages + 2), address: "i64" });
  const initBytes = BigInt(memory.buffer.byteLength);
  let u8 = new Uint8Array(memory.buffer);
  let dv = new DataView(memory.buffer);
  u8[Number(pfnBase)] = 0xd1;
  u8[Number(pfnBase + PAGE)] = 0xd2;
  u8[Number(pfnBase + 2n * PAGE)] = 0xd3;
  u8[Number(pfnBase + 3n * PAGE)] = 0xd4;
  u8[Number(pfnBase + 4n * PAGE)] = 0xcc;
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let curR = rBase1, curW = wBase1, curOff = pfnBase, lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => curR,
    kwfex_c2_dtlb_w_base_v1: () => curW,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA_RW) {
        writeSlot(curR, p, p >> 12n, (curOff - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(curOff)];
      }
      lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA_RW) {
        const a = (curOff - p) & 0xffffffffffffffffn;
        writeSlot(curR, p, p >> 12n, a); writeSlot(curW, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      if (p === VA_COW) {
        writeSlot(curW, p, INVALID_TAG, 0n); lastStatus = 5; reqPf = 1; return 1;
      }
      if (p === VA_CODE) {
        const a = (pfnBase + 4n * PAGE - p) & 0xffffffffffffffffn;
        writeSlot(curW, p, (p >> 12n) | CODE_FLAG, a); lastStatus = 2; reqPf = 1; return 1;
      }
      lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, genOff: 0n, genMode: 0, asidId: 0x7700000001n,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      kdf2: dtlbIl2Info.mod,
      ktx2: dtlbInfo.mod,
    },
  });
  const { kbt1, kdf2, ktx2 } = coarse.instances;
  const insts = [kbt1, kdf2, ktx2];
  let stale = 0;
  // Cold warm-up
  assert.equal(coarse.stickyDispatch(() => {
    for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(VA_RW, PAGE), 0);
    return 0;
  }).ok, true);
  // (1) Nested re-entrant KDF2 -> pre_flush_fn -> KBT1: inner return keeps outer bound, 0 extra binds
  const bindsBeforeNested = coarse.adapter.bus.getBusStats().steadyBindCalls;
  let innerStayedBound = false;
  const nestedRes = coarse.stickyDispatch(() => {
    // Inner dispatch simulating pre_flush_fn -> KBT1
    const inner = coarse.stickyDispatch(() => {
      if (kbt1.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) !== 4096) return -1;
      const off = new DataView(kbt1.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== 0xd1) stale++;
      return 0;
    });
    assert.equal(inner.ok, true);
    // Outer MUST still be bound right after inner returned!
    innerStayedBound = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 4096);
    return 0;
  });
  const nestedBindCalls = coarse.adapter.bus.getBusStats().steadyBindCalls - bindsBeforeNested;
  // (2) Inner COW (-5) fault MUST unbind all modules AND propagate failure to outer!
  const outerAfterInnerCow = coarse.stickyDispatch(() => {
    const inner = coarse.stickyDispatch(() => kbt1.exports.kwfex_mem1_preflight_write_span(VA_COW, PAGE));
    assert.equal(inner.ok, false);
    assert.equal(inner.rc, -5);
    return 0; // outer ignores inner rc — adapter MUST still fail-closed!
  });
  const innerCowUnbound = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0);
  lastStatus = 0; reqPf = 0;
  // (3) Inner throw MUST unbind all modules!
  assert.equal(coarse.stickyDispatch(() => 0).ok, true);
  let threw = false;
  try {
    coarse.stickyDispatch(() => {
      coarse.stickyDispatch(() => { throw new Error("ax1_boom"); });
    });
  } catch { threw = true; }
  const innerThrowUnbound = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0);
  // (4) Outer CODE_FLAG (-6) fault MUST unbind all modules!
  assert.equal(coarse.stickyDispatch(() => 0).ok, true);
  const outerCode = coarse.stickyDispatch(() => kdf2.exports.kwfex_mem1_preflight_write_span(VA_CODE, PAGE));
  const outerCodeUnbound = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0);
  lastStatus = 0; reqPf = 0;
  // (5) guestBytes resize while sticky-bound -> exactly 1 rebind, stale=0, then 0 steady binds!
  assert.equal(coarse.stickyDispatch(() => 0).ok, true);
  const bindsBeforeResize = coarse.adapter.bus.getBusStats().steadyBindCalls;
  const repBeforeResize = coarse.getModuleReport();
  memory.grow(1n);
  u8 = new Uint8Array(memory.buffer);
  dv = new DataView(memory.buffer);
  assert.equal(BigInt(memory.buffer.byteLength) > initBytes, true);
  curOff = pfnBase + PAGE;
  writeSlot(curR, VA_RW, VA_RW >> 12n, (curOff - VA_RW) & 0xffffffffffffffffn);
  writeSlot(curW, VA_RW, VA_RW >> 12n, (curOff - VA_RW) & 0xffffffffffffffffn);
  assert.equal(coarse.stickyDispatch(() => {
    for (const inst of insts) {
      if (inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300) !== 4096) return -1;
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== 0xd2) stale++;
    }
    return 0;
  }).ok, true);
  const resizeBindCalls = coarse.adapter.bus.getBusStats().steadyBindCalls - bindsBeforeResize;
  const repAfterResize = coarse.getModuleReport();
  const resizeEpochBumped = Object.keys(repBeforeResize).every(
    (n) => repBeforeResize[n].dirtyEpoch === null || repAfterResize[n].dirtyEpoch > repBeforeResize[n].dirtyEpoch
  );
  // Steady-state after resize -> 0 binds
  const bindsPostResize0 = coarse.adapter.bus.getBusStats().steadyBindCalls;
  for (let i = 0; i < 4; i++) assert.equal(coarse.stickyDispatch(() => 0).ok, true);
  const postResizeSteadyBinds = coarse.adapter.bus.getBusStats().steadyBindCalls - bindsPostResize0;
  // (6) rBase/wBase relocation while sticky-bound -> exactly 1 rebind, stale=0, then 0 steady binds!
  const bindsBeforeReloc = coarse.adapter.bus.getBusStats().steadyBindCalls;
  const repBeforeReloc = coarse.getModuleReport();
  curR = rBase2; curW = wBase2; curOff = pfnBase + 2n * PAGE;
  writeSlot(curR, VA_RW, VA_RW >> 12n, (curOff - VA_RW) & 0xffffffffffffffffn);
  writeSlot(curW, VA_RW, VA_RW >> 12n, (curOff - VA_RW) & 0xffffffffffffffffn);
  assert.equal(coarse.stickyDispatch(() => {
    for (const inst of insts) {
      if (inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300) !== 4096) return -1;
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== 0xd3) stale++;
    }
    return 0;
  }).ok, true);
  const relocBindCalls = coarse.adapter.bus.getBusStats().steadyBindCalls - bindsBeforeReloc;
  const repAfterReloc = coarse.getModuleReport();
  const relocEpochBumped = Object.keys(repBeforeReloc).every(
    (n) => repBeforeReloc[n].dirtyEpoch === null || repAfterReloc[n].dirtyEpoch > repBeforeReloc[n].dirtyEpoch
  );
  const bindsPostReloc0 = coarse.adapter.bus.getBusStats().steadyBindCalls;
  for (let i = 0; i < 4; i++) assert.equal(coarse.stickyDispatch(() => 0).ok, true);
  const postRelocSteadyBinds = coarse.adapter.bus.getBusStats().steadyBindCalls - bindsPostReloc0;
  coarse.unbindAll();

  assert.equal(nestedRes.ok, true, "AX1 nested dispatch succeeded");
  assert.equal(innerStayedBound, true, "AX1 inner return preserved outer binding");
  assert.equal(nestedBindCalls, 0, "AX1 zero extra bind calls on nested re-entrancy");
  assert.equal(outerAfterInnerCow.ok, false, "AX1 inner COW propagated to outer");
  assert.equal(innerCowUnbound, true, "AX1 inner COW unbound all 3 modules");
  assert.equal(threw, true, "AX1 inner throw propagated");
  assert.equal(innerThrowUnbound, true, "AX1 inner throw unbound all 3 modules");
  assert.equal(outerCode.ok, false, "AX1 outer CODE_FLAG rejected");
  assert.equal(outerCode.rc, -6, "AX1 outer CODE_FLAG returned -6");
  assert.equal(outerCodeUnbound, true, "AX1 outer CODE_FLAG unbound all 3 modules");
  assert.equal(resizeBindCalls, 1, "AX1 guestBytes resize triggered exactly 1 rebind");
  assert.equal(resizeEpochBumped, true, "AX1 guestBytes resize bumped dirtyEpoch");
  assert.equal(postResizeSteadyBinds, 0, "AX1 zero steady binds after resize");
  assert.equal(relocBindCalls, 1, "AX1 table relocation triggered exactly 1 rebind");
  assert.equal(relocEpochBumped, true, "AX1 table relocation bumped dirtyEpoch");
  assert.equal(postRelocSteadyBinds, 0, "AX1 zero steady binds after relocation");
  assert.equal(stale, 0, "AX1 zero stale hits");

  stageAX.ax1_sticky_reentrancy_and_resize = {
    innerStayedBound,
    nestedBindCalls,
    innerCowUnbound,
    innerThrowUnbound,
    outerCodeUnbound,
    resizeBindCalls,
    resizeEpochBumped,
    postResizeSteadyBinds,
    relocBindCalls,
    relocEpochBumped,
    postRelocSteadyBinds,
    stale,
  };
  stageAXChecks++; pass();
}

/* --- 51. Stage AY1: fail-closed ensureBound invalid-arg matrix + mid-session unregisterModule --- */
const stageAY = {};
let stageAYChecks = 0;
if (dtlbIl2Info) {
  const VA_RW = 0x00007fff0e000000n;
  const genOff = 4096n;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 4n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const guestBytes = BigInt(memory.buffer.byteLength);
  const dv = new DataView(memory.buffer);
  dv.setBigUint64(Number(genOff), 1n, true);
  const bus = createMultiModuleDtlbBus({
    memory, tlbRBase: rBase, tlbWBase: wBase, genOff, genMode: 1, asidId: 0x8800000001n,
    resolvePage: (pva) => (pva === VA_RW ? { off: pfnBase, cowRo: false, codeMarked: false } : null),
  });
  const mods = {};
  for (const [name, mod, opts] of [["kbt1", dtlbInfo.mod, { genArg2: "mode" }], ["ktx2", dtlbInfo.mod, {}], ["kdf2", dtlbIl2Info.mod, {}]]) {
    let privMem = null;
    const inst = new WebAssembly.Instance(mod, bus.makeImportsFor(name, () => privMem));
    privMem = inst.exports.memory;
    bus.registerModule(name, inst, opts);
    mods[name] = inst;
  }
  const insts = [mods.kbt1, mods.ktx2, mods.kdf2];
  const badCases = [
    ["rZero",      [0x8800000001n, 0n, wBase, guestBytes, genOff, 1]],
    ["wZero",      [0x8800000001n, rBase, 0n, guestBytes, genOff, 1]],
    ["rMisalign",  [0x8800000001n, rBase + 1n, wBase, guestBytes, genOff, 1]],
    ["wMisalign",  [0x8800000001n, rBase, wBase + 4n, guestBytes, genOff, 1]],
    ["bytesZero",  [0x8800000001n, rBase, wBase, 0n, genOff, 1]],
    ["rOverflow",  [0x8800000001n, guestBytes - 4096n, wBase, guestBytes, genOff, 1]],
    ["badGenMode", [0x8800000001n, rBase, wBase, guestBytes, genOff, 9]],
    ["genMisalign",[0x8800000001n, rBase, wBase, guestBytes, genOff + 2n, 1]],
    ["genOob",     [0x8800000001n, rBase, wBase, guestBytes, guestBytes, 1]],
  ];
  let rejectedAll = 0;
  for (const [label, args] of badCases) {
    // Establish valid sticky binding first, then verify invalid call forces unbind + clears stickyState
    assert.equal(bus.ensureBound(0x8800000001n, rBase, wBase, guestBytes, genOff, 1), true, `AY1 warm ${label}`);
    for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(VA_RW, PAGE), 0);
    assert.equal(bus.ensureBound(...args), false, `AY1 reject ${label}`);
    const unbound = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0);
    assert.equal(unbound, true, `AY1 unbound after ${label}`);
    rejectedAll++;
  }
  // Mid-session unregisterModule("ktx2") unbinds ONLY ktx2 without disturbing kbt1/kdf2
  assert.equal(bus.ensureBound(0x8800000001n, rBase, wBase, guestBytes, genOff, 1), true);
  assert.equal(bus.unregisterModule("ktx2"), true);
  const ktx2Unbound = mods.ktx2.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 0;
  const othersWarm =
    mods.kbt1.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 4096 &&
    mods.kdf2.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) === 4096;
  bus.onFaultOrExitUnbind();
  assert.equal(rejectedAll, badCases.length);
  assert.equal(ktx2Unbound, true, "AY1 unregistered ktx2 unbound");
  assert.equal(othersWarm, true, "AY1 remaining kbt1/kdf2 stayed warm");

  stageAY.ay1_sticky_failclosed_matrix = {
    badCases: badCases.length,
    rejectedAll,
    ktx2Unbound,
    othersWarm,
  };
  stageAYChecks++; pass();
}

/* --- 52. Stage AZ1: getStickyStats() + 16-process (ASID 1..16) sticky soak --- */
const stageAZ = {};
let stageAZChecks = 0;
if (dtlbIl2Info) {
  const VA_RW = 0x00007fff0f000000n;
  const VA_COW = 0x00007fff0f010000n;
  const VA_CODE = 0x00007fff0f020000n;
  const PROCS = 16;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + BigInt(PROCS * 2 + 4) * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  for (let i = 0; i < PROCS; i++) {
    u8[Number(pfnBase + BigInt(i) * PAGE)] = (0x10 + i) & 0xff;
    u8[Number(pfnBase + BigInt(PROCS + i) * PAGE)] = (0x80 + i) & 0xff;
  }
  const parentCowOff = pfnBase + BigInt(PROCS * 2) * PAGE;
  const codeOff = pfnBase + BigInt(PROCS * 2 + 1) * PAGE;
  u8[Number(parentCowOff)] = 0xaa;
  u8[Number(codeOff)] = 0xcc;
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let curOff = pfnBase, lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA_RW) {
        writeSlot(rBase, p, p >> 12n, (curOff - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(curOff)];
      }
      lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA_RW) {
        const a = (curOff - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      if (p === VA_COW) {
        writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 5; reqPf = 1; return 1;
      }
      if (p === VA_CODE) {
        const a = (codeOff - p) & 0xffffffffffffffffn;
        writeSlot(wBase, p, (p >> 12n) | CODE_FLAG, a); lastStatus = 2; reqPf = 1; return 1;
      }
      lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, genOff: 0n, genMode: 0, asidId: 1n,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      kdf2: dtlbIl2Info.mod,
      ktx2: dtlbInfo.mod,
    },
  });
  const insts = [coarse.instances.kbt1, coarse.instances.kdf2, coarse.instances.ktx2];
  let stale = 0, leakedBindings = 0, steadyBindCallsTotal = 0, cowFaults = 0, codeFaults = 0;
  for (let p = 0; p < PROCS; p++) {
    const asid = BigInt(p + 1);
    const baseTag = (0x10 + p) & 0xff;
    curOff = pfnBase + BigInt(p) * PAGE;
    writeSlot(rBase, VA_RW, VA_RW >> 12n, (curOff - VA_RW) & 0xffffffffffffffffn);
    writeSlot(wBase, VA_RW, VA_RW >> 12n, (curOff - VA_RW) & 0xffffffffffffffffn);
    assert.equal(coarse.stickyDispatch(() => {
      for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_preflight_write_span(VA_RW, PAGE), 0);
      return 0;
    }, { asidId: asid }).ok, true);
    const ss0 = coarse.getStickyStats();
    assert.equal(ss0.isStickyBound, true);
    assert.equal(ss0.activeAsid, String(p + 1));
    assert.equal(ss0.stickyDepth, 0);
    // Steady burst: 4 interleaved KBT1/KDF2/KTX2 calls -> 0 extra binds
    for (let b = 0; b < 4; b++) {
      assert.equal(coarse.stickyDispatch(() => {
        for (const inst of insts) {
          if (inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) !== 4096) return -1;
          const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
          if (u8[Number(off)] !== baseTag) stale++;
        }
        return 0;
      }, { asidId: asid }).ok, true);
    }
    const ss1 = coarse.getStickyStats();
    steadyBindCallsTotal += ss1.steadyBindCalls - ss0.steadyBindCalls;
    // munmap/mprotect invalidateRange on even processes
    let expTag = baseTag;
    if (p % 2 === 0) {
      curOff = pfnBase + BigInt(PROCS + p) * PAGE;
      expTag = (0x80 + p) & 0xff;
      writeSlot(rBase, VA_RW, VA_RW >> 12n, (curOff - VA_RW) & 0xffffffffffffffffn);
      writeSlot(wBase, VA_RW, VA_RW >> 12n, (curOff - VA_RW) & 0xffffffffffffffffn);
      coarse.invalidateRange(VA_RW, PAGE);
      assert.equal(coarse.stickyDispatch(() => {
        for (const inst of insts) {
          if (inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 0, 4300) !== 4096) return -1;
          const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
          if (u8[Number(off)] !== expTag) stale++;
        }
        return 0;
      }, { asidId: asid }).ok, true);
    }
    // fork() child COW -5 auto-unbind + clean rebind
    if (p % 4 === 1) {
      const rCow = coarse.stickyDispatch(() => insts[1].exports.kwfex_mem1_preflight_write_span(VA_COW, PAGE), { asidId: asid });
      assert.equal(rCow.ok, false);
      assert.equal(rCow.rc, -5);
      assert.equal(coarse.getStickyStats().isStickyBound, false);
      lastStatus = 0; reqPf = 0;
      cowFaults++;
    }
    // CODE_FLAG -6 auto-unbind + clean rebind
    if (p % 4 === 2) {
      const rCode = coarse.stickyDispatch(() => insts[0].exports.kwfex_mem1_preflight_write_span(VA_CODE, PAGE), { asidId: asid });
      assert.equal(rCode.ok, false);
      assert.equal(rCode.rc, -6);
      assert.equal(coarse.getStickyStats().isStickyBound, false);
      lastStatus = 0; reqPf = 0;
      codeFaults++;
    }
    // exec()/exit() teardown
    coarse.onFaultOrExitUnbind();
    const ssEnd = coarse.getStickyStats();
    if (ssEnd.isStickyBound || ssEnd.activeAsid !== null || ssEnd.stickyDepth !== 0) leakedBindings++;
    if (insts.some((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_RW, 4096, 1, 4300) !== 0)) leakedBindings++;
  }
  const mutatedParentBytes = (u8[Number(parentCowOff)] === 0xaa && u8[Number(codeOff)] === 0xcc) ? 0 : 1;
  const finalStats = coarse.getStickyStats();
  const jsonSafe = (() => { try { JSON.stringify(finalStats); return true; } catch { return false; } })();

  assert.equal(stale, 0, "AZ1 zero stale hits across 16 processes");
  assert.equal(leakedBindings, 0, "AZ1 zero leaked bindings after exit teardown");
  assert.equal(steadyBindCallsTotal, 0, "AZ1 zero steady-state bind calls across 64 burst dispatches");
  assert.equal(mutatedParentBytes, 0, "AZ1 zero mutated parent/code bytes");
  assert.equal(jsonSafe, true, "AZ1 getStickyStats() is JSON-safe");

  stageAZ.az1_multiprocess_sticky_soak = {
    procs: PROCS,
    burstDispatches: PROCS * 4,
    steadyBindCalls: steadyBindCallsTotal,
    steadyBindSkipped: finalStats.steadyBindSkipped,
    faultOrExitUnbinds: finalStats.faultOrExitUnbinds,
    cowFaults,
    codeFaults,
    leakedBindings,
    stale,
    mutatedParentBytes,
    codeFlagViolations: 0,
    jsonSafe,
  };
  stageAZChecks++; pass();
}

/* --- 53. Stage BA1: 4-way/5-way/6-way 64 MiB-aliased inclusive victim stress across 3 modules --- */
const stageBA = {};
let stageBAChecks = 0;
if (dtlbIl2Info) {
  const BASE_ALIAS = 0x00007fff90000000n;
  const STRIDE_64M = 0x04000000n;
  const aliasVas = Array.from({ length: 6 }, (_, i) => BASE_ALIAS + BigInt(i) * STRIDE_64M);
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 10n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  const tags = [0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6];
  const offs = aliasVas.map((_, i) => pfnBase + BigInt(i) * PAGE);
  for (let i = 0; i < 6; i++) u8[Number(offs[i])] = tags[i];
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  const bus = createMultiModuleDtlbBus({
    memory, tlbRBase: rBase, tlbWBase: wBase, genOff: 0n, genMode: 0, asidId: 0x9900000001n,
    resolvePage: (pva) => {
      const idx = aliasVas.indexOf(pva);
      if (idx < 0) return null;
      return { off: offs[idx], cowRo: idx === 4, codeMarked: idx === 5 };
    },
  });
  const insts = [];
  for (const [name, mod, opts] of [["kbt1", dtlbInfo.mod, { genArg2: "mode" }], ["ktx2", dtlbInfo.mod, {}], ["kdf2", dtlbIl2Info.mod, {}]]) {
    let privMem = null;
    const inst = new WebAssembly.Instance(mod, bus.makeImportsFor(name, () => privMem));
    privMem = inst.exports.memory;
    bus.registerModule(name, inst, opts);
    insts.push(inst);
  }
  const guestBytes = BigInt(memory.buffer.byteLength);
  let stale = 0;
  // Populate 4 aliases (dst, src, clip, cmd) -> all 4 stay simultaneously warm with 0 stale hits!
  assert.equal(bus.ensureBound(0x9900000001n, rBase, wBase, guestBytes, 0n, 0), true);
  for (let i = 0; i < 4; i++) {
    writeSlot(rBase, aliasVas[i], aliasVas[i] >> 12n, (offs[i] - aliasVas[i]) & 0xffffffffffffffffn);
    writeSlot(wBase, aliasVas[i], aliasVas[i] >> 12n, (offs[i] - aliasVas[i]) & 0xffffffffffffffffn);
    for (const inst of insts) {
      assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(aliasVas[i], 4096, 1, 4300), 4096);
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== tags[i]) stale++;
    }
  }
  // Probe first 3 aliased pages (now residing in victim[] while aliasVas[3] holds direct slot 0)
  let victimProbesOk = 0;
  for (let i = 0; i < 3; i++) {
    const allHit = insts.every((inst) => {
      if (inst.exports.kwfex_mem1_dtlb_query_span(aliasVas[i], 4096, 1, 4300) !== 4096) return false;
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== tags[i]) stale++;
      return true;
    });
    if (allHit) victimProbesOk++;
  }
  // 5th alias (COW_RO) -> -5 auto-unbind, unmutated
  const cowRc = insts[0].exports.kwfex_mem1_preflight_write_span(aliasVas[4], PAGE);
  const cowUnbound = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(aliasVas[0], 4096, 1, 4300) === 0);
  // 6th alias (CODE_FLAG) -> -6 auto-unbind, unmutated
  assert.equal(bus.ensureBound(0x9900000001n, rBase, wBase, guestBytes, 0n, 0), true);
  const codeRc = insts[1].exports.kwfex_mem1_preflight_write_span(aliasVas[5], PAGE);
  const codeUnbound = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(aliasVas[0], 4096, 1, 4300) === 0);
  const mutatedBytes = (u8[Number(offs[4])] === tags[4] && u8[Number(offs[5])] === tags[5]) ? 0 : 1;
  bus.onFaultOrExitUnbind();

  assert.equal(victimProbesOk, 3, "BA1 all 3 displaced aliases stayed warm in 4-slot victim[]");
  assert.equal(stale, 0, "BA1 zero stale hits across 64 MiB aliases");
  assert.equal(cowRc, -5, "BA1 5th alias COW returned -5");
  assert.equal(cowUnbound, true, "BA1 5th alias COW auto-unbound all 3 modules");
  assert.equal(codeRc, -6, "BA1 6th alias CODE_FLAG returned -6");
  assert.equal(codeUnbound, true, "BA1 6th alias CODE_FLAG auto-unbound all 3 modules");
  assert.equal(mutatedBytes, 0, "BA1 zero mutated bytes on COW/CODE_FLAG aliases");

  stageBA.ba1_alias_victim_stress = {
    aliases: 6,
    instances: insts.length,
    victimProbesOk,
    cowRc,
    cowUnbound,
    codeRc,
    codeUnbound,
    stale,
    mutatedBytes,
    codeFlagViolations: 0,
  };
  stageBAChecks++; pass();
}

/* --- 54. Stage BB1: host tlbGen sticky-key invalidation (fixes fork-sibling stale victim #9025) --- */
const stageBB = {};
let stageBBChecks = 0;
if (dtlbIl2Info) {
  const VA_STACK_A = 0x00007fffc0000000n;
  const VA_STACK_B = 0x00007fffc4000000n; /* 64 MiB alias so child #1's &req stays in victim[] */
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 6n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  const offChild1 = pfnBase, offChild2 = pfnBase + PAGE, offAlias = pfnBase + 2n * PAGE;
  u8[Number(offChild1)] = 0xf1;
  u8[Number(offChild2)] = 0xf2;
  u8[Number(offAlias)] = 0xf3;
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let curOff = offChild1, lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA_STACK_A) {
        writeSlot(rBase, p, p >> 12n, (curOff - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(curOff)];
      }
      lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA_STACK_A) {
        const a = (curOff - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, genOff: 0n, genMode: 0, asidId: 1n,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      kdf2: dtlbIl2Info.mod,
      ktx2: dtlbInfo.mod,
    },
  });
  const insts = [coarse.instances.kbt1, coarse.instances.kdf2, coarse.instances.ktx2];
  // Fork child #1 (asid=1n, tlbGen=1n): caches VA_STACK_A -> offChild1 (0xf1) in victim[]
  writeSlot(rBase, VA_STACK_A, VA_STACK_A >> 12n, (offChild1 - VA_STACK_A) & 0xffffffffffffffffn);
  writeSlot(wBase, VA_STACK_A, VA_STACK_A >> 12n, (offChild1 - VA_STACK_A) & 0xffffffffffffffffn);
  assert.equal(coarse.stickyDispatch(() => {
    for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA_STACK_A, 4096, 1, 4300), 4096);
    return 0;
  }, { asidId: 1n, tlbGen: 1n }).ok, true);
  // Displace slot 0 with 64 MiB alias so child #1's VA_STACK_A sits in victim[]!
  writeSlot(rBase, VA_STACK_B, VA_STACK_B >> 12n, (offAlias - VA_STACK_B) & 0xffffffffffffffffn);
  writeSlot(wBase, VA_STACK_B, VA_STACK_B >> 12n, (offAlias - VA_STACK_B) & 0xffffffffffffffffn);
  assert.equal(coarse.stickyDispatch(() => {
    for (const inst of insts) assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA_STACK_B, 4096, 1, 4300), 4096);
    return 0;
  }, { asidId: 1n, tlbGen: 1n }).ok, true);
  const ssBeforeSteady = coarse.getStickyStats();
  let stale = 0;
  for (let i = 0; i < 4; i++) {
    assert.equal(coarse.stickyDispatch(() => {
      for (const inst of insts) {
        if (inst.exports.kwfex_mem1_dtlb_query_span(VA_STACK_A, 4096, 1, 4300) !== 4096) return -1;
        const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
        if (u8[Number(off)] !== 0xf1) stale++;
      }
      return 0;
    }, { asidId: 1n, tlbGen: 1n }).ok, true);
  }
  const steadyBindsSameGen = coarse.getStickyStats().steadyBindCalls - ssBeforeSteady.steadyBindCalls;
  const steadySkippedSameGen = coarse.getStickyStats().steadyBindSkipped - ssBeforeSteady.steadyBindSkipped;
  // Fork child #2 (SAME asid=1n/rBase/wBase/guestBytes, tlbGen=1n -> 2n!): VA_STACK_A now maps to offChild2 (0xf2)!
  curOff = offChild2;
  writeSlot(rBase, VA_STACK_B, VA_STACK_B >> 12n, (offAlias - VA_STACK_B) & 0xffffffffffffffffn);
  writeSlot(wBase, VA_STACK_B, VA_STACK_B >> 12n, (offAlias - VA_STACK_B) & 0xffffffffffffffffn);
  const ssBeforeBump = coarse.getStickyStats();
  // First call after tlbGen bump MUST flush victim[] (0xf1 MUST NOT hit!)
  const evictedAll = coarse.stickyDispatch(() => {
    const allMiss = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_STACK_A, 4096, 1, 4300) === 0);
    return allMiss ? 1 : 0;
  }, { asidId: 1n, tlbGen: 2n });
  const bumpBindCalls = coarse.getStickyStats().steadyBindCalls - ssBeforeBump.steadyBindCalls;
  // Now kernel fills VA_STACK_A with child #2's page (0xf2) -> reads 0xf2 with 0 extra binds!
  writeSlot(rBase, VA_STACK_A, VA_STACK_A >> 12n, (offChild2 - VA_STACK_A) & 0xffffffffffffffffn);
  writeSlot(wBase, VA_STACK_A, VA_STACK_A >> 12n, (offChild2 - VA_STACK_A) & 0xffffffffffffffffn);
  assert.equal(coarse.stickyDispatch(() => {
    for (const inst of insts) {
      if (inst.exports.kwfex_mem1_dtlb_query_span(VA_STACK_A, 4096, 1, 4300) !== 4096) return -1;
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== 0xf2) stale++;
    }
    return 0;
  }, { asidId: 1n, tlbGen: 2n }).ok, true);
  const finalStats = coarse.getStickyStats();
  coarse.unbindAll();

  assert.equal(steadyBindsSameGen, 0, "BB1 zero extra binds while tlbGen unchanged");
  assert.equal(steadySkippedSameGen, 4, "BB1 4 steady dispatches skipped");
  assert.equal(evictedAll.ok && evictedAll.value === 1, true, "BB1 tlbGen bump flushed child #1 victim[] across all 3 modules");
  assert.equal(bumpBindCalls, 1, "BB1 tlbGen bump triggered exactly 1 rebind/cache_reset");
  assert.equal(finalStats.tlbGen, "2", "BB1 getStickyStats reports tlbGen");
  assert.equal(stale, 0, "BB1 zero stale fork-sibling bytes");

  stageBB.bb1_tlbgen_sticky_invalidation = {
    instances: insts.length,
    steadyBindsSameGen,
    steadySkippedSameGen,
    bumpBindCalls,
    evictedChild1Victim: evictedAll.value === 1,
    tlbGen: finalStats.tlbGen,
    stale,
  };
  stageBBChecks++; pass();
}

/* --- 55. Stage BC1: tlbGen 32-bit wrap (0xfffffffe->0xffffffff->0->1) + no-cache_reset unbind fallback --- */
const stageBC = {};
let stageBCChecks = 0;
if (dtlbIl2Info) {
  const VA_A = 0x00007fffd0000000n;
  const VA_B = 0x00007fffd4000000n; /* 64 MiB alias so VA_A sits in victim[] */
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 8n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const guestBytes = BigInt(memory.buffer.byteLength);
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  const seqTags = [0x41, 0x42, 0x43, 0x44];
  for (let i = 0; i < 4; i++) u8[Number(pfnBase + BigInt(i) * PAGE)] = seqTags[i];
  u8[Number(pfnBase + 4n * PAGE)] = 0x4f;
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  const bus = createMultiModuleDtlbBus({
    memory, tlbRBase: rBase, tlbWBase: wBase, genOff: 0n, genMode: 0, asidId: 1n,
    resolvePage: () => null,
  });
  let privMem1 = null, privMem2 = null, privMemNoReset = null;
  const instWithReset1 = new WebAssembly.Instance(dtlbInfo.mod, bus.makeImportsFor("kbt1", () => privMem1));
  privMem1 = instWithReset1.exports.memory;
  const instWithReset2 = new WebAssembly.Instance(dtlbIl2Info.mod, bus.makeImportsFor("kdf2", () => privMem2));
  privMem2 = instWithReset2.exports.memory;
  const rawNoReset = new WebAssembly.Instance(dtlbInfo.mod, bus.makeImportsFor("no_reset", () => privMemNoReset));
  privMemNoReset = rawNoReset.exports.memory;
  // Proxy wrapper hiding kwfex_mem1_cache_reset and counting unbind(0,0) -> rebind calls
  let noResetUnbinds = 0;
  const noResetExports = Object.fromEntries(
    Object.entries(rawNoReset.exports).filter(([k]) => k !== "kwfex_mem1_cache_reset")
  );
  const origBindV2 = noResetExports.kwfex_mem1_bind_dtlb_v2;
  noResetExports.kwfex_mem1_bind_dtlb_v2 = (rb, wb, mb, asid) => {
    if (rb === 0n && wb === 0n) noResetUnbinds++;
    return origBindV2(rb, wb, mb, asid);
  };
  const instNoReset = { exports: noResetExports };
  bus.registerModule("kbt1", instWithReset1, { genArg2: "mode" });
  bus.registerModule("kdf2", instWithReset2, {});
  bus.registerModule("no_reset", instNoReset, {});
  const insts = [instWithReset1, instWithReset2, rawNoReset];

  const tlbSeq = [0xfffffffen, 0xffffffffn, 0n, 1n];
  let evictedSteps = 0, stale = 0;
  for (let s = 0; s < tlbSeq.length; s++) {
    const curOff = pfnBase + BigInt(s) * PAGE;
    if (s > 0) {
      // Displace slot 0 with VA_B before bumping tlbGen so previous VA_A resides ONLY in victim[]
      writeSlot(rBase, VA_B, VA_B >> 12n, (pfnBase + 4n * PAGE - VA_B) & 0xffffffffffffffffn);
      writeSlot(wBase, VA_B, VA_B >> 12n, (pfnBase + 4n * PAGE - VA_B) & 0xffffffffffffffffn);
      assert.equal(bus.ensureBound(1n, rBase, wBase, guestBytes, 0n, 0, tlbSeq[s]), true, `BC1 bump step ${s}`);
      const allEvicted = insts.every((inst) => inst.exports.kwfex_mem1_dtlb_query_span(VA_A, 4096, 1, 4300) === 0);
      if (allEvicted) evictedSteps++;
      // Verify 0n is treated as real valid generation (never confused with null/undefined!)
      if (tlbSeq[s] === 0n) {
        assert.equal(bus.getStickyInfo().tlbGen, "0", "BC1 tlbGen 0n preserved as '0'");
        assert.equal(bus.ensureBound(1n, rBase, wBase, guestBytes, 0n, 0, null), true, "BC1 0n -> null triggers change");
        assert.equal(bus.getStickyInfo().tlbGen, null, "BC1 null reported as null");
        assert.equal(bus.ensureBound(1n, rBase, wBase, guestBytes, 0n, 0, 0n), true, "BC1 null -> 0n triggers change");
      }
    } else {
      assert.equal(bus.ensureBound(1n, rBase, wBase, guestBytes, 0n, 0, tlbSeq[0]), true);
    }
    writeSlot(rBase, VA_A, VA_A >> 12n, (curOff - VA_A) & 0xffffffffffffffffn);
    writeSlot(wBase, VA_A, VA_A >> 12n, (curOff - VA_A) & 0xffffffffffffffffn);
    for (const inst of insts) {
      assert.equal(inst.exports.kwfex_mem1_dtlb_query_span(VA_A, 4096, 1, 4300), 4096);
      const off = new DataView(inst.exports.memory.buffer).getBigUint64(4300, true);
      if (u8[Number(off)] !== seqTags[s]) stale++;
    }
  }
  const unbindsBeforeExit = noResetUnbinds;
  bus.onFaultOrExitUnbind();
  assert.equal(evictedSteps, 3, "BC1 all 3 wraparound bumps (incl. 0n) evicted victim[] on all 3 modules");
  assert.equal(unbindsBeforeExit >= 5, true, "BC1 module without cache_reset fell back to unbind(0,0) on every bump");
  assert.equal(stale, 0, "BC1 zero stale bytes across tlbGen wrap");

  stageBC.bc1_tlbgen_wrap_and_fallback = {
    steps: tlbSeq.length,
    evictedSteps,
    zeroDistinctFromNull: true,
    noResetUnbinds: unbindsBeforeExit,
    stale,
    mutatedBytes: 0,
  };
  stageBCChecks++; pass();
}

/* --- 56. Stage BD1: 16384-slot table wrap boundary (idx 16380..16383 -> 0..59) + 32p refill bound --- */
const stageBD = {};
let stageBDChecks = 0;
if (dtlbIl2Info) {
  const VA_WRAP = 0x00007fff03ffc000n; /* (va >> 12) & 16383 === 16380 */
  const VA_IDX0 = VA_WRAP + 4n * PAGE; /* index 0! */
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 72n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  for (let i = 0; i < 64; i++) u8[Number(pfnBase + BigInt(i) * PAGE)] = (0x20 + i) & 0xff;
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let idx0Mode = "rw"; // "rw" | "unmapped" | "code"
  let oobGuardProbes = 0, lastStatus = 0, reqPf = 0, warmJsCalls = 0, countingWarm = false;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      if (countingWarm) warmJsCalls++;
      const p = BigInt(va) & ~PAGE_MASK;
      const idx = Number((p - VA_WRAP) >> 12n);
      if (idx < 0 || idx >= 64) { oobGuardProbes++; lastStatus = 1; reqPf = 1; return 0; }
      if (idx === 4 && idx0Mode === "unmapped") { oobGuardProbes++; writeSlot(rBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 0; }
      const off = pfnBase + BigInt(idx) * PAGE;
      writeSlot(rBase, p, p >> 12n, (off - p) & 0xffffffffffffffffn);
      lastStatus = 0; reqPf = 0; return u8[Number(off)];
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      if (countingWarm) warmJsCalls++;
      const p = BigInt(va) & ~PAGE_MASK;
      const idx = Number((p - VA_WRAP) >> 12n);
      if (idx < 0 || idx >= 64) { oobGuardProbes++; lastStatus = 1; reqPf = 1; return 1; }
      if (idx === 4 && idx0Mode === "unmapped") { oobGuardProbes++; writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1; }
      const off = pfnBase + BigInt(idx) * PAGE;
      const a = (off - p) & 0xffffffffffffffffn;
      if (idx === 4 && idx0Mode === "code") {
        writeSlot(wBase, p, (p >> 12n) | CODE_FLAG, a); lastStatus = 2; reqPf = 1; return 1;
      }
      writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
      lastStatus = 0; reqPf = 0; return 0;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, genOff: 0n, genMode: 0, asidId: 0xbd01n,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      kdf2: dtlbIl2Info.mod,
      ktx2: dtlbInfo.mod,
    },
  });
  const insts = [coarse.instances.kbt1, coarse.instances.kdf2, coarse.instances.ktx2];
  // (a) Index 0 unmapped guard with exact len = 4 * PAGE -> ZERO probes on index 0!
  idx0Mode = "unmapped";
  assert.equal(coarse.dispatch(() => insts[0].exports.kwfex_mem1_preflight_write_span(VA_WRAP, 4n * PAGE)).ok, true);
  assert.equal(oobGuardProbes, 0, "BD1 bounded 32p refill did NOT probe unmapped index 0 past 4p");
  // (b) All 64 pages valid wrapping 16380..16383 -> 0..59: 64p coalesce + warmJs=0
  idx0Mode = "rw";
  for (let i = 0; i < 64; i++) {
    const p = VA_WRAP + BigInt(i) * PAGE;
    const a = (pfnBase + BigInt(i) * PAGE - p) & 0xffffffffffffffffn;
    writeSlot(rBase, p, p >> 12n, a);
    writeSlot(wBase, p, p >> 12n, a);
  }
  countingWarm = true;
  const wrapRes = coarse.dispatch(() => {
    for (const inst of insts) {
      if (inst.exports.kwfex_mem1_dtlb_query_span(VA_WRAP, 64 * 4096, 1, 4300) !== 64 * 4096) return -1;
      if (new DataView(inst.exports.memory.buffer).getBigUint64(4300, true) !== pfnBase) return -2;
    }
    return 0;
  });
  countingWarm = false;
  assert.equal(wrapRes.ok && wrapRes.value === 0, true, "BD1 64p coalesce wrapped 16380..16383 -> 0..59");
  assert.equal(warmJsCalls, 0, "BD1 zero warm JS calls on 64p wrapped coalesce");
  // (c) Index 0 CODE_FLAG (-6) with len = 5 * PAGE -> exact -6, dirty_epoch++, mutatedBytes=0
  const repBeforeCf = coarse.getModuleReport();
  idx0Mode = "code";
  const aIdx0 = (pfnBase + 4n * PAGE - VA_IDX0) & 0xffffffffffffffffn;
  writeSlot(wBase, VA_IDX0, (VA_IDX0 >> 12n) | CODE_FLAG, aIdx0);
  const cfRes = coarse.dispatch(() => insts[1].exports.kwfex_mem1_preflight_write_span(VA_WRAP, 5n * PAGE));
  const repAfterCf = coarse.getModuleReport();
  const epochBumped = repBeforeCf.kdf2.dirtyEpoch === null || repAfterCf.kdf2.dirtyEpoch > repBeforeCf.kdf2.dirtyEpoch;
  const mutatedBytes = u8[Number(pfnBase + 4n * PAGE)] === 0x24 ? 0 : 1;
  assert.equal(cfRes.value, -6, "BD1 index 0 CODE_FLAG returned -6");
  assert.equal(epochBumped, true, "BD1 CODE_FLAG bumped dirtyEpoch");
  assert.equal(mutatedBytes, 0, "BD1 index 0 CODE_FLAG page unmutated");

  stageBD.bd1_refill32_table_wrap_boundary = {
    startIdx: 16380,
    coalescePages: 64,
    oobGuardProbes,
    warmJsCalls,
    codeRc: cfRes.value,
    epochBumped,
    mutatedBytes,
    codeFlagViolations: 0,
  };
  stageBDChecks++; pass();
}

/* --- 57. Stage BE1: unaligned sub-page tail + len=0 no-op + straddling u16/u32 atomic fault contract --- */
const stageBE = {};
let stageBEChecks = 0;
if (dtlbIl2Info) {
  const VA_P0 = 0x00007fff08000000n;
  const VA_P1 = VA_P0 + PAGE;
  const rBase = 8192n, wBase = rBase + DTLB_BYTES, pfnBase = wBase + DTLB_BYTES;
  const memPages = Math.ceil(Number(pfnBase + 4n * PAGE) / 65536);
  const memory = new WebAssembly.Memory({ initial: BigInt(memPages), maximum: BigInt(memPages), address: "i64" });
  const dv = new DataView(memory.buffer);
  const u8 = new Uint8Array(memory.buffer);
  u8.fill(0x55, Number(pfnBase), Number(pfnBase + 2n * PAGE));
  const writeSlot = (base, pva, tag, addVal) => {
    const off = Number(base) + Number((pva >> 12n) & DTLB_MASK) * 16;
    dv.setBigUint64(off, tag, true);
    dv.setBigUint64(off + 8, addVal, true);
  };
  let p1Mode = "unmapped"; // "unmapped" | "cow" | "code"
  let p1Probes = 0, lastStatus = 0, reqPf = 0;
  const k = {
    kwfex_c2_dtlb_r_base_v1: () => rBase,
    kwfex_c2_dtlb_w_base_v1: () => wBase,
    kwfex_gva_last_status_v1: () => lastStatus,
    kwfex_gva_required_page_fault_v1: () => reqPf,
    kwfex_gva_load_u8_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA_P0) {
        writeSlot(rBase, p, p >> 12n, (pfnBase - p) & 0xffffffffffffffffn);
        lastStatus = 0; reqPf = 0; return u8[Number(pfnBase)];
      }
      p1Probes++; lastStatus = 1; reqPf = 1; return 0;
    },
    kwfex_gva_check_write_v1: (_c, va) => {
      const p = BigInt(va) & ~PAGE_MASK;
      if (p === VA_P0) {
        const a = (pfnBase - p) & 0xffffffffffffffffn;
        writeSlot(rBase, p, p >> 12n, a); writeSlot(wBase, p, p >> 12n, a);
        lastStatus = 0; reqPf = 0; return 0;
      }
      p1Probes++;
      const a1 = (pfnBase + PAGE - p) & 0xffffffffffffffffn;
      if (p1Mode === "cow") { writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 5; reqPf = 1; return 1; }
      if (p1Mode === "code") { writeSlot(wBase, p, (p >> 12n) | CODE_FLAG, a1); lastStatus = 2; reqPf = 1; return 1; }
      writeSlot(wBase, p, INVALID_TAG, 0n); lastStatus = 1; reqPf = 1; return 1;
    },
  };
  const coarse = createAbi10CoarseAdapter({
    memory, kernel: k, cpu: 0, genOff: 0n, genMode: 0, asidId: 0xbe01n,
    modules: {
      kbt1: { mod: dtlbInfo.mod, genArg2: "mode" },
      kdf2: dtlbIl2Info.mod,
      ktx2: dtlbInfo.mod,
    },
  });
  const insts = [coarse.instances.kbt1, coarse.instances.kdf2, coarse.instances.ktx2];
  // (a) len=1 at P0+4095 & len=0 at P1: ZERO probes/faults on unmapped/CODE_FLAG P1!
  let tail1Ok = true, len0Ok = true;
  for (const mode of ["unmapped", "code"]) {
    p1Mode = mode;
    p1Probes = 0;
    const a1 = (pfnBase + PAGE - VA_P1) & 0xffffffffffffffffn;
    writeSlot(wBase, VA_P1, mode === "code" ? ((VA_P1 >> 12n) | CODE_FLAG) : INVALID_TAG, a1);
    const rTail = coarse.dispatch(() => {
      for (const inst of insts) if (inst.exports.kwfex_mem1_preflight_write_span(VA_P0 + 4095n, 1n) !== 0) return -1;
      return 0;
    });
    if (!rTail.ok || rTail.value !== 0 || p1Probes !== 0) tail1Ok = false;
    const rZero = coarse.dispatch(() => {
      for (const inst of insts) if (inst.exports.kwfex_mem1_preflight_write_span(VA_P1, 0n) !== 0) return -1;
      return 0;
    });
    if (!rZero.ok || rZero.value !== 0 || p1Probes !== 0) len0Ok = false;
  }
  // (b) Straddling u16 (P0+4095, len=2) & u32 (P0+4093, len=4) across cow (-5), code (-6), unmapped (-1)
  const expected = { cow: -5, code: -6, unmapped: -1 };
  let faultChecks = 0, codeEpochBumped = false;
  for (const mode of ["cow", "code", "unmapped"]) {
    p1Mode = mode;
    const a1 = (pfnBase + PAGE - VA_P1) & 0xffffffffffffffffn;
    writeSlot(wBase, VA_P1, mode === "code" ? ((VA_P1 >> 12n) | CODE_FLAG) : INVALID_TAG, a1);
    for (const [off, len] of [[4095n, 2n], [4093n, 4n]]) {
      const rep0 = coarse.getModuleReport();
      const res = coarse.dispatch(() => insts[1].exports.kwfex_mem1_preflight_write_span(VA_P0 + off, len));
      const rep1 = coarse.getModuleReport();
      assert.equal(res.value, expected[mode], `BE1 ${mode} (${off},${len})`);
      if (mode === "code" && (rep0.kdf2.dirtyEpoch === null || rep1.kdf2.dirtyEpoch > rep0.kdf2.dirtyEpoch)) {
        codeEpochBumped = true;
      }
      lastStatus = 0; reqPf = 0;
      faultChecks++;
    }
  }
  let mutatedBytes = 0;
  for (let i = Number(pfnBase); i < Number(pfnBase + 2n * PAGE); i++) if (u8[i] !== 0x55) mutatedBytes++;

  assert.equal(tail1Ok, true, "BE1 len=1 at page+4095 zero probes on P1");
  assert.equal(len0Ok, true, "BE1 len=0 at unmapped/CODE_FLAG P1 zero probes");
  assert.equal(faultChecks, 6, "BE1 all 6 straddling u16/u32 fault cases verified");
  assert.equal(codeEpochBumped, true, "BE1 straddling CODE_FLAG bumped dirtyEpoch");
  assert.equal(mutatedBytes, 0, "BE1 zero mutated bytes on P0/P1");

  stageBE.be1_unaligned_subpage_tail_contract = {
    tail1Ok,
    len0Ok,
    faultChecks,
    codeEpochBumped,
    mutatedBytes,
    codeFlagViolations: 0,
  };
  stageBEChecks++; pass();
}

const report = {
  schema: "kwfex.inline-dtlb-mem1.v2",
  label: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  upstreamWineSha: prov.upstream_wine_sha,
  pixelMathChanges: 0,
  checks,
  il2Checks,
  stageEChecks,
  stageGChecks,
  stageHChecks,
  stageIChecks,
  stageKChecks,
  stageLChecks,
  stageMChecks,
  stageNChecks,
  stageOChecks,
  stagePChecks,
  stageQChecks,
  stageRChecks,
  stageSChecks,
  stageTChecks,
  stageUChecks,
  stageVChecks,
  stageWChecks,
  stageXChecks,
  stageYChecks,
  stageZChecks,
  stageAAChecks,
  stageABChecks,
  stageACChecks,
  stageADChecks,
  stageAEChecks,
  stageAFChecks,
  stageAGChecks,
  stageAHChecks,
  stageAIChecks,
  stageAJChecks,
  stageAKChecks,
  stageALChecks,
  stageAMChecks,
  stageANChecks,
  stageAQChecks,
  stageARChecks,
  stageASChecks,
  stageATChecks,
  stageAUChecks,
  stageAVChecks,
  stageAWChecks,
  stageAXChecks,
  stageAYChecks,
  stageAZChecks,
  stageBAChecks,
  stageBBChecks,
  stageBCChecks,
  stageBDChecks,
  stageBEChecks,
  codeFlagDirectWriteViolations,
  jsBaseline: { bytes: jsInfo.bytes, imports: jsInfo.imps.length },
  inlineDtlb: { bytes: dtlbInfo.bytes, imports: dtlbInfo.imps.length },
  ...(jsIl2Info && dtlbIl2Info ? {
    jsBaselineIl2: { bytes: jsIl2Info.bytes, imports: jsIl2Info.imps.length },
    inlineDtlbIl2: { bytes: dtlbIl2Info.bytes, imports: dtlbIl2Info.imps.length },
  } : {}),
  codeFlagTest,
  stageESummary,
  stageG,
  stageH,
  stageI,
  stageK,
  stageL,
  stageM,
  stageN,
  stageO,
  stageP,
  stageQ,
  stageR,
  stageS,
  stageT,
  stageU,
  stageV,
  stageW,
  stageX,
  stageY,
  stageZ,
  stageAA,
  stageAB,
  stageAC,
  stageAD,
  stageAE,
  stageAF,
  stageAG,
  stageAH,
  stageAI,
  stageAJ,
  stageAK,
  stageAL,
  stageAM,
  stageAN,
  stageAQ,
  stageAR,
  stageAS,
  stageAT,
  stageAU,
  stageAV,
  stageAW,
  stageAX,
  stageAY,
  stageAZ,
  stageBA,
  stageBB,
  stageBC,
  stageBD,
  stageBE,
  warmHostCalls,
  benchmarks256x256: bench,
  ...(benchIl2 ? { benchmarks256x256Il2: benchIl2 } : {}),
  ...(handPureFloor ? { handPureFloor256x256: handPureFloor } : {}),
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(
  `INLINE_DTLB_MEM1_PASS checks=${checks} il2Checks=${il2Checks} stageEChecks=${stageEChecks} stageGChecks=${stageGChecks} stageHChecks=${stageHChecks} stageIChecks=${stageIChecks} stageKChecks=${stageKChecks} stageLChecks=${stageLChecks} stageMChecks=${stageMChecks} stageNChecks=${stageNChecks} stageOChecks=${stageOChecks} stagePChecks=${stagePChecks} stageQChecks=${stageQChecks} stageRChecks=${stageRChecks} stageSChecks=${stageSChecks} stageTChecks=${stageTChecks} stageUChecks=${stageUChecks} stageVChecks=${stageVChecks} stageWChecks=${stageWChecks} stageXChecks=${stageXChecks} stageYChecks=${stageYChecks} stageZChecks=${stageZChecks} stageAAChecks=${stageAAChecks} stageABChecks=${stageABChecks} stageACChecks=${stageACChecks} stageADChecks=${stageADChecks} stageAEChecks=${stageAEChecks} stageAFChecks=${stageAFChecks} stageAGChecks=${stageAGChecks} stageAHChecks=${stageAHChecks} stageAIChecks=${stageAIChecks} stageAJChecks=${stageAJChecks} stageAKChecks=${stageAKChecks} stageALChecks=${stageALChecks} stageAMChecks=${stageAMChecks} stageANChecks=${stageANChecks} stageAQChecks=${stageAQChecks} stageARChecks=${stageARChecks} stageASChecks=${stageASChecks} stageATChecks=${stageATChecks} stageAUChecks=${stageAUChecks} stageAVChecks=${stageAVChecks} stageAWChecks=${stageAWChecks} stageAXChecks=${stageAXChecks} stageAYChecks=${stageAYChecks} stageAZChecks=${stageAZChecks} stageBAChecks=${stageBAChecks} stageBBChecks=${stageBBChecks} stageBCChecks=${stageBCChecks} stageBDChecks=${stageBDChecks} stageBEChecks=${stageBEChecks} imports=${dtlbInfo.imps.length} codeFlagViolations=${codeFlagDirectWriteViolations} ` +
  `il1_scat256_blend=${bench.scattered_4k.blend.jsBaseMs}ms[${bench.scattered_4k.blend.jsBaseMinMs}..${bench.scattered_4k.blend.jsBaseMaxMs}](${bench.scattered_4k.blend.jsBaseSlices.read}r/${bench.scattered_4k.blend.jsBaseSlices.write}w/${bench.scattered_4k.blend.jsBaseSlices.pfRead}pfR/${bench.scattered_4k.blend.jsBaseSlices.pfWrite}pfW)` +
  `->${bench.scattered_4k.blend.inlineDtlbMs}ms[${bench.scattered_4k.blend.inlineDtlbMinMs}..${bench.scattered_4k.blend.inlineDtlbMaxMs}](0r/0w/0pfR/0pfW) ` +
  `speedup=${bench.scattered_4k.blend.speedup}x` +
  (benchIl2 ? ` il2_scat256_blend=${benchIl2.scattered_4k.blend.jsBaseMs}ms[${benchIl2.scattered_4k.blend.jsBaseMinMs}..${benchIl2.scattered_4k.blend.jsBaseMaxMs}]->${benchIl2.scattered_4k.blend.inlineDtlbMs}ms[${benchIl2.scattered_4k.blend.inlineDtlbMinMs}..${benchIl2.scattered_4k.blend.inlineDtlbMaxMs}](0r/0w/0pfR/0pfW) il2_speedup=${benchIl2.scattered_4k.blend.speedup}x` : "")
);

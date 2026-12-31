#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Coarse-grained per-page-slice safepoint verification & 256 KiB cost check:
 *   (a) Default safepoint=off: exact 12 imports, 0 extra overhead, layout_info(8/9)=0/0.
 *   (b) Opt-in --emit-safepoint (import & inline_backing_load at backing[0]):
 *       fires at page-slice boundaries only (once per 4 KiB page, never per pixel!),
 *       leaves fault_code=0 (distinct non-fault yield sentinel!), yields cleanly
 *       after page 2 of a 6-page loop with zero partial-page corruption, and
 *       resumes to bit-exact SHA-256 parity. Also verifies read2 & copy_overlap.
 *   (c) Mock-TLB 256 KiB (64 scattered pages) timing comparison:
 *       safepoint=off vs inline_backing_load vs import.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import {
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
  emitGuestVAVariants,
  encSection,
  encStr,
  encU32,
  encU64,
  encVec,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) throw new Error("usage: test_page_slice_safepoint.mjs --input <group_e_c.wasm> [--report json]");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const SP_Y = INLINE_STATS_INDICES.safepoint_yields;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const PS_M = INLINE_STATS_INDICES.page_slice_misses;
const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");

function makeBuf(seed, len) {
  const b = new Uint8Array(len);
  const dv = new DataView(b.buffer);
  let x = seed >>> 0;
  for (let i = 0; i < len; i += 4) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    dv.setUint32(i, x, true);
  }
  return b;
}

function measure(fn, warmup = 30, iters = 120) {
  for (let i = 0; i < warmup; i++) fn();
  const s = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    s.push((performance.now() - t0) * 1000);
  }
  s.sort((a, b) => a - b);
  return {
    medianUs: Number(s[s.length >> 1].toFixed(3)),
    minUs: Number(s[0].toFixed(3)),
    p95Us: Number(s[Math.min(s.length - 1, Math.floor(s.length * 0.95))].toFixed(3)),
  };
}

function buildRead2OverlapRaw() {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [[TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])]];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_read2"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_copy_overlap"), 0x00, 0],
  ];
  const funcs = [encU32(0), encU32(0)];
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("ps_read2"), 0x00, 2],
    [...encStr("ps_copy_overlap"), 0x00, 3],
  ];
  const bodies = [
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 0, 0x0b]),
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 1, 0x0b]),
  ];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec(bodies)),
  ]);
}

class MockHost {
  constructor(isMem64) {
    this.memory = new WebAssembly.Memory(isMem64 ? { initial: 32n, address: "i64" } : { initial: 32 });
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.safepointFn = () => 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapPage(vaBase, { write = true, init = null } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    this.nextFrame += PAGE_SIZE;
    const off = this.nextFrame;
    this.nextFrame += PAGE_SIZE;
    if (init) this.bytes().set(init, Number(off));
    this.pageMap.set(base, off);
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (off - base) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    if (write) {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    }
  }
  readPages(vaBase, n) {
    const out = new Uint8Array(n * 4096);
    const b = this.bytes();
    for (let p = 0; p < n; p++) {
      const off = Number(this.pageMap.get(vaBase + BigInt(p) * PAGE_SIZE));
      out.set(b.subarray(off, off + 4096), p * 4096);
    }
    return out;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: () => 0, load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => 0, store_u16: () => 0, store_u32: () => 0, store_u64: () => 0,
        last_status: () => 0,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
        safepoint_pending: () => this.safepointFn(),
      },
    };
  }
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const raw = new Uint8Array(readFileSync(inputPath));
const r2Raw = buildRead2OverlapRaw();
const src6 = makeBuf(0x12345678, 6 * 4096);
const exp6 = src6.map((b) => b ^ 0x5a);
const exp6Hash = sha256(exp6);
const vaDst = 0x80_0000_0000n, vaSrc = 0x80_0010_0000n;

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false],
];

const summary = {};
for (const [label, layout, isMem64] of variants) {
  /* (a) Default safepoint=off: exact 12 imports, layout_info(8/9)=0/0 */
  const offOut = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  const offImps = WebAssembly.Module.imports(new WebAssembly.Module(offOut.d.wasm)).filter((i) => i.kind === "function");
  ok(offImps.length === 12 && !offImps.some((i) => i.name === "safepoint_pending"),
    `${label}: default safepoint=off keeps exact 12 imports`);
  const hOff = new MockHost(isMem64);
  const eOff = new WebAssembly.Instance(new WebAssembly.Module(offOut.d.wasm), hOff.imports()).exports;
  ok(eOff.kwfex_inline_layout_info(8) === 0 && eOff.kwfex_inline_layout_info(9) === 0,
    `${label}: default safepoint=off layout_info(8/9)=0/0`);

  /* (b) Import safepoint: 6-page IRQ yield after page 2, fault_code=0, resume bit-exact! */
  const impOut = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, emitSafepoint: true,
  });
  const hImp = new MockHost(isMem64);
  const eImp = new WebAssembly.Instance(new WebAssembly.Module(impOut.d.wasm), hImp.imports()).exports;
  for (let p = 0; p < 6; p++) {
    hImp.mapPage(vaDst + BigInt(p) * PAGE_SIZE, { write: true, init: new Uint8Array(4096).fill(0xee) });
    hImp.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, { write: false, init: src6.subarray(p * 4096, (p + 1) * 4096) });
  }
  let spCalls = 0;
  hImp.safepointFn = () => (++spCalls === 3 ? 1 : 0);
  eImp.kwfex_inline_reset_stats();
  const rcYield = eImp.c_group_e_copy_xor_v128(vaDst, vaSrc, 6 * 1024);
  const midSnap = hImp.readPages(vaDst, 6);
  ok(rcYield === 1 &&
     eImp.kwfex_guestva_fault_code() === 0 &&
     Number(eImp.kwfex_inline_stats(SP_Y)) === 1 &&
     Number(eImp.kwfex_inline_stats(PS_H)) === 2 &&
     Number(eImp.kwfex_inline_stats(PS_M)) === 1 &&
     sha256(midSnap.subarray(0, 2 * 4096)) === sha256(exp6.subarray(0, 2 * 4096)) &&
     midSnap.subarray(2 * 4096).every((b) => b === 0xee),
    `${label}: import safepoint yields cleanly after page 2 (fault=0, yields=1, hits=2, misses=1, zero partial)`);
  hImp.safepointFn = () => 0;
  eImp.kwfex_inline_reset_stats();
  ok(eImp.c_group_e_copy_xor_v128(vaDst + 2n * PAGE_SIZE, vaSrc + 2n * PAGE_SIZE, 4 * 1024) === 0 &&
     Number(eImp.kwfex_inline_stats(SP_Y)) === 0 &&
     Number(eImp.kwfex_inline_stats(PS_H)) === 4 &&
     Number(eImp.kwfex_inline_stats(PS_M)) === 0 &&
     sha256(hImp.readPages(vaDst, 6)) === exp6Hash,
    `${label}: import safepoint resume produces bit-exact 6-page SHA-256`);

  /* (b2) Inline backing[0] safepoint (zero extra imports!) on read2 & copy_overlap */
  const r2Sp = emitGuestVAVariants(r2Raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, emitSafepoint: true, safepointOffset: 0,
  });
  const r2Imps = WebAssembly.Module.imports(new WebAssembly.Module(r2Sp.d.wasm)).filter((i) => i.kind === "function");
  ok(r2Imps.length === 12, `${label}: inline safepoint adds ZERO extra imports on read2/copy_overlap`);
  const hr2 = new MockHost(isMem64);
  const er2 = new WebAssembly.Instance(new WebAssembly.Module(r2Sp.d.wasm), hr2.imports()).exports;
  hr2.mapPage(vaDst, { write: true, init: new Uint8Array(4096).fill(0xaa) });
  hr2.mapPage(vaSrc, { write: false, init: src6.subarray(0, 4096) });
  hr2.dv().setUint32(0, 1, true);
  er2.kwfex_inline_reset_stats();
  ok(er2.ps_read2(vaSrc, vaSrc, 4096, 64) === 0 &&
     er2.ps_copy_overlap(vaDst, vaSrc, 4096, 64) === 0 &&
     er2.kwfex_guestva_fault_code() === 0 &&
     Number(er2.kwfex_inline_stats(SP_Y)) === 2 &&
     Number(er2.kwfex_inline_stats(PS_H)) === 0 &&
     Number(er2.kwfex_inline_stats(PS_M)) === 2 &&
     hr2.readPages(vaDst, 1).every((b) => b === 0xaa),
    `${label}: inline safepoint blocks read2 & copy_overlap cleanly (fault=0, yields=2, misses=2, 0 mutated)`);

  /* (c) 256 KiB (64 scattered pages) timing: off vs inline_backing_load vs import */
  const inlOut = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: false, emitPageSliceHelpers: true, emitSafepoint: true, safepointOffset: 0,
  });
  const offNc = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: false, emitPageSliceHelpers: true,
  });
  const impNc = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: false, emitPageSliceHelpers: true, emitSafepoint: true,
  });
  const bigSrc = makeBuf(0x9abcdef0, 64 * 4096);
  const run256k = (wasm) => {
    const h = new MockHost(isMem64);
    for (let p = 0; p < 64; p++) {
      h.mapPage(vaDst + BigInt(p) * PAGE_SIZE, { write: true });
      h.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, { write: false, init: bigSrc.subarray(p * 4096, (p + 1) * 4096) });
    }
    const ex = new WebAssembly.Instance(new WebAssembly.Module(wasm), h.imports()).exports;
    assert.equal(ex.c_group_e_copy_xor_v128(vaDst, vaSrc, 64 * 1024), 0);
    return measure(() => ex.c_group_e_copy_xor_v128(vaDst, vaSrc, 64 * 1024));
  };
  const tOff = run256k(offNc.d.wasm);
  const tInl = run256k(inlOut.d.wasm);
  const tImp = run256k(impNc.d.wasm);
  summary[label] = {
    off: tOff,
    inlineBackingLoad: tInl,
    importMode: tImp,
    inlineOverheadPct: Number((((tInl.medianUs - tOff.medianUs) / tOff.medianUs) * 100).toFixed(2)),
    importOverheadPct: Number((((tImp.medianUs - tOff.medianUs) / tOff.medianUs) * 100).toFixed(2)),
  };
}

const report = {
  schema: "kwfex-z3-page-slice-safepoint-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_PAGE_SLICE_SAFEPOINT] checks=${checks} up64_off=${summary.up64.off.medianUs}us up64_inl=${summary.up64.inlineBackingLoad.medianUs}us (${summary.up64.inlineOverheadPct}%) up64_imp=${summary.up64.importMode.medianUs}us (${summary.up64.importOverheadPct}%) up32_off=${summary.up32.off.medianUs}us up32_inl=${summary.up32.inlineBackingLoad.medianUs}us (${summary.up32.inlineOverheadPct}%)`);

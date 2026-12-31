#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Adversarial & 256 KiB Benchmark Test for Multi-Page Contiguous-Span Coalescing:
 *   - kwfex_guestva_raw.page_slice_read_span   (max 8 pages = 32 KiB/call)
 *   - kwfex_guestva_raw.page_slice_write_span  (max 8 pages = 32 KiB/call)
 *   - kwfex_guestva_raw.page_slice_rw_span     (max 8 pages = 32 KiB/call)
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared):
 *   1. Contiguous 8-page (32 KiB) coalesced in 1 call; 10 pages clamp to 32 KiB.
 *   2. Non-contiguous gap at page 3 stops cleanly at exact 12 KiB.
 *   3. code_flag=1<<63 or COW_RO on page 2 stops cleanly after page 1 (0 violations).
 *   4. Coalesced-span physical overlap hazard (src starts +4 KiB after dst, both
 *      contiguous) stops cleanly at 4096 B before overlapping!
 *   5. Same-page overlap (dst = src ± 4) returns 0 (hits=0, misses=1).
 *   6. Unaligned mismatched offsets coalesce safely across page boundaries.
 *   7. 256 KiB mock-TLB scan benchmark: 1-page page_slice_rw vs 8-page page_slice_rw_span
 *      on contiguous vs scattered buffers.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import {
  BACKING_RAW_MODULE,
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
  emitGuestVAVariants,
  encSection,
  encS32,
  encStr,
  encU32,
  encU64,
  encVec,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const PS_M = INLINE_STATS_INDICES.page_slice_misses;
const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");

function measure(fn, warmup = 30, iters = 120) {
  for (let i = 0; i < warmup; i++) fn();
  const s = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    s.push((performance.now() - t0) * 1000);
  }
  s.sort((a, b) => a - b);
  return { medianUs: Number(s[s.length >> 1].toFixed(3)), minUs: Number(s[0].toFixed(3)) };
}

function buildRaw() {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],         /* 0: ps_{read,write}_span */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 1: ps_rw{,_span} */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])],                   /* 2: copy_b2b */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])],          /* 3: scan_copy */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 4: ps_rw3_span */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_read_span"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_write_span"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_rw_span"), 0x00, 1],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_rw"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("copy_b2b"), 0x00, 2],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_copy_overlap_span"), 0x00, 1],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_read2_span"), 0x00, 1],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_rw3_span"), 0x00, 4],
  ];
  const funcs = [encU32(0), encU32(0), encU32(1), encU32(1), encU32(3), encU32(3), encU32(1), encU32(3), encU32(1), encU32(4)];
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("ps_read_span"), 0x00, 8],
    [...encStr("ps_write_span"), 0x00, 9],
    [...encStr("ps_rw_span"), 0x00, 10],
    [...encStr("ps_rw"), 0x00, 11],
    [...encStr("scan_copy_1p"), 0x00, 12],
    [...encStr("scan_copy_8p"), 0x00, 13],
    [...encStr("ps_copy_overlap_span"), 0x00, 14],
    [...encStr("copy_overlap_8p"), 0x00, 15],
    [...encStr("ps_read2_span"), 0x00, 16],
    [...encStr("ps_rw3_span"), 0x00, 17],
  ];
  const makeScanBody = (psIdx) => encBody([{ count: 1, type: VAL_I32 }], [
    0x03, 0x40,
      0x20, 2, 0x41, 0x00, 0x4a, /* rem >s 0 */
      0x04, 0x40,
        0x20, 0, 0x20, 1, 0x20, 2, 0x41, ...encS32(64), 0x10, psIdx,
        0x22, 3, 0x41, 0x00, 0x4c, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
        0x41, ...encS32(64), 0x29, 0x03, 0x00,
        0x41, ...encS32(72), 0x29, 0x03, 0x00,
        0x20, 3, 0x10, 4, /* copy_b2b */
        0x20, 0, 0x20, 3, 0xad, 0x7c, 0x21, 0,
        0x20, 1, 0x20, 3, 0xad, 0x7c, 0x21, 1,
        0x20, 2, 0x20, 3, 0x6b, 0x21, 2,
        0x0c, 1,
      0x0b,
    0x0b,
    0x41, 0x00, 0x0b,
  ]);
  const bodies = [
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x10, 0, 0x0b]),
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x10, 1, 0x0b]),
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 2, 0x0b]),
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 3, 0x0b]),
    makeScanBody(3), /* scan_copy_1p uses page_slice_rw */
    makeScanBody(2), /* scan_copy_8p uses page_slice_rw_span */
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 5, 0x0b]),
    makeScanBody(5), /* copy_overlap_8p uses page_slice_copy_overlap_span */
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 6, 0x0b]),
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x20, 4, 0x10, 7, 0x0b]),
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
  constructor(isMem64, shared, pages, maxPages) {
    const opts = isMem64
      ? { initial: BigInt(pages), address: "i64", ...(maxPages !== null ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: pages, ...(maxPages !== null ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  allocContig(nPages) {
    const base = this.nextFrame;
    this.nextFrame += BigInt(nPages) * PAGE_SIZE;
    return base;
  }
  mapPage(vaBase, hostOff, { write = true, cowRo = false, codeMarked = false, fillByte = null } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    if (fillByte !== null) this.bytes().fill(fillByte, Number(hostOff), Number(hostOff + PAGE_SIZE));
    this.pageMap.set(base, hostOff);
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (hostOff - base) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    if (write && !cowRo) {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
  }
  readPage(vaBase) {
    const off = Number(this.pageMap.get(BigInt(vaBase) & ~PAGE_MASK));
    return this.bytes().slice(off, off + 4096);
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
      },
    };
  }
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const raw = buildRaw();

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];

const summary = {};
for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  ok(d.report.rawPageSliceImportsLowered === 7 && d.report.backingRawImportsLowered === 1,
    `${label}: lowered all 6 *_span + rw + copy_b2b`);
  const fnImps = WebAssembly.Module.imports(new WebAssembly.Module(d.wasm)).filter((i) => i.kind === "function");
  ok(fnImps.length === 12, `${label}: exact 12-import ABI preserved`);

  const h = new MockHost(isMem64, shared, 64, maxPages);
  const ex = new WebAssembly.Instance(new WebAssembly.Module(d.wasm), h.imports()).exports;

  /* 1. Contiguous 10-page buffers -> 8-page (32 KiB) cap in 1 call! */
  const vaDst = 0x80_0000_0000n, vaSrc = 0x80_0010_0000n;
  const dBase = h.allocContig(10), sBase = h.allocContig(10);
  for (let p = 0; p < 10; p++) {
    h.mapPage(vaDst + BigInt(p) * PAGE_SIZE, dBase + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0x00 });
    h.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, sBase + BigInt(p) * PAGE_SIZE, { write: false, fillByte: 0x40 + p });
  }
  ex.kwfex_inline_reset_stats();
  ok(ex.ps_read_span(vaSrc, 10 * 4096, 64) === 8 * 4096 &&
     ex.ps_write_span(vaDst, 10 * 4096, 64) === 8 * 4096 &&
     ex.ps_rw_span(vaDst, vaSrc, 10 * 4096, 64) === 8 * 4096 &&
     ex.ps_read2_span(vaSrc, vaSrc, 10 * 4096, 64) === 8 * 4096 &&
     ex.ps_read2_span(vaDst, vaSrc, 10 * 4096, 64) === 8 * 4096 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 5 &&
     Number(ex.kwfex_inline_stats(PS_M)) === 0,
    `${label}: contiguous 10-page coalesces to exact 8-page (32 KiB) cap in 1 call`);

  /* 2. Non-contiguous gap at page 3 -> stops cleanly at exact 12 KiB! */
  const vaGap = 0x80_0020_0000n;
  const g0 = h.allocContig(3);
  h.allocContig(1); /* deliberate gap */
  const g3 = h.allocContig(2);
  for (let p = 0; p < 3; p++) h.mapPage(vaGap + BigInt(p) * PAGE_SIZE, g0 + BigInt(p) * PAGE_SIZE, { write: true });
  h.mapPage(vaGap + 3n * PAGE_SIZE, g3, { write: true });
  ok(ex.ps_read_span(vaGap, 4 * 4096, 64) === 3 * 4096 &&
     ex.ps_write_span(vaGap, 4 * 4096, 64) === 3 * 4096 &&
     ex.ps_read2_span(vaGap, vaSrc, 4 * 4096, 64) === 3 * 4096 &&
     ex.ps_read2_span(vaSrc, vaGap, 4 * 4096, 64) === 3 * 4096,
    `${label}: non-contiguous page 3 stops cleanly at exact 12 KiB`);

  /* 3. code_flag=1<<63 or COW_RO on page 2 -> stops cleanly after page 1 (0 violations)! */
  const vaCode2 = 0x80_0030_0000n, vaCow2 = 0x80_0040_0000n;
  const cBase = h.allocContig(4), wBase = h.allocContig(4);
  h.mapPage(vaCode2, cBase, { write: true, fillByte: 0x11 });
  h.mapPage(vaCode2 + PAGE_SIZE, cBase + PAGE_SIZE, { write: true, codeMarked: true, fillByte: 0x77 });
  h.mapPage(vaCow2, wBase, { write: true, fillByte: 0x22 });
  h.mapPage(vaCow2 + PAGE_SIZE, wBase + PAGE_SIZE, { write: true, cowRo: true, fillByte: 0xee });
  ok(ex.ps_write_span(vaCode2, 2 * 4096, 64) === 4096 &&
     ex.ps_rw_span(vaCode2, vaSrc, 2 * 4096, 64) === 4096 &&
     ex.ps_write_span(vaCow2, 2 * 4096, 64) === 4096 &&
     ex.ps_rw_span(vaCow2, vaSrc, 2 * 4096, 64) === 4096 &&
     h.readPage(vaCode2 + PAGE_SIZE).every((b) => b === 0x77) &&
     h.readPage(vaCow2 + PAGE_SIZE).every((b) => b === 0xee),
    `${label}: code_flag & COW_RO on page 2 stop cleanly after page 1 (0 violations)`);

  /* 4. Coalesced-span overlap hazard: src starts +4 KiB after dst, both contiguous! */
  const vaOvD = 0x80_0050_0000n, vaOvS = 0x80_0060_0000n;
  const ovBase = h.allocContig(5);
  for (let p = 0; p < 4; p++) {
    h.mapPage(vaOvD + BigInt(p) * PAGE_SIZE, ovBase + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaOvS + BigInt(p) * PAGE_SIZE, ovBase + BigInt(p + 1) * PAGE_SIZE, { write: true });
  }
  ok(ex.ps_rw_span(vaOvD, vaOvS, 4 * 4096, 64) === 4096,
    `${label}: coalesced overlap hazard (src = dst + 4 KiB) stops cleanly at 4096 B!`);
  ok(ex.ps_rw3_span(vaDst, vaSrc, vaSrc, 10 * 4096, 64) === 8 * 4096 &&
     ex.ps_rw3_span(vaOvD, vaOvS, vaSrc, 4 * 4096, 64) === 4096 &&
     ex.ps_rw3_span(vaOvD, vaSrc, vaOvS, 4 * 4096, 64) === 4096 &&
     ex.ps_rw3_span(vaCode2, vaSrc, vaSrc, 2 * 4096, 64) === 4096 &&
     ex.ps_rw3_span(vaCow2, vaSrc, vaSrc, 2 * 4096, 64) === 4096 &&
     ex.ps_rw3_span(vaDst, vaSrc, vaGap, 4 * 4096, 64) === 3 * 4096,
    `${label}: page_slice_rw3_span alias ok, dst-vs-src{1,2} overlap stop, code_flag/COW_RO/gap stop!`);
  /* page_slice_copy_overlap_span permits full coalesced overlap for memory.copy (fwd & bwd)! */
  ok(ex.ps_copy_overlap_span(vaOvD, vaOvS, 4 * 4096, 64) === 4 * 4096 &&
     ex.ps_copy_overlap_span(vaOvS, vaOvD, 4 * 4096, 64) === 4 * 4096 &&
     ex.ps_copy_overlap_span(vaOvD + 4n, vaOvD, 1024, 64) === 1024,
    `${label}: page_slice_copy_overlap_span coalesces fwd/bwd/same-page overlap!`);
  const initOv = new Uint8Array(5 * 4096);
  for (let i = 0; i < initOv.length; i++) initOv[i] = (i * 17 + 3) & 0xff;
  h.bytes().set(initOv, Number(ovBase));
  const expFwd = initOv.slice();
  expFwd.copyWithin(0, 4096, 5 * 4096);
  ok(ex.copy_overlap_8p(vaOvD, vaOvS, 4 * 4096) === 0 &&
     Buffer.compare(h.bytes().subarray(Number(ovBase), Number(ovBase + 5n * PAGE_SIZE)), expFwd) === 0,
    `${label}: copy_overlap_8p forward 16 KiB overlap bit-exact!`);
  h.bytes().set(initOv, Number(ovBase));
  const expBwd = initOv.slice();
  expBwd.copyWithin(4096, 0, 4 * 4096);
  ok(ex.copy_overlap_8p(vaOvS, vaOvD, 4 * 4096) === 0 &&
     Buffer.compare(h.bytes().subarray(Number(ovBase), Number(ovBase + 5n * PAGE_SIZE)), expBwd) === 0,
    `${label}: copy_overlap_8p backward 16 KiB overlap bit-exact!`);
  ok(ex.ps_copy_overlap_span(vaCode2, vaSrc, 2 * 4096, 64) === 4096 &&
     ex.ps_copy_overlap_span(vaCow2, vaSrc, 2 * 4096, 64) === 4096 &&
     ex.ps_copy_overlap_span(vaGap, vaSrc, 4 * 4096, 64) === 3 * 4096 &&
     h.readPage(vaCode2 + PAGE_SIZE).every((b) => b === 0x77) &&
     h.readPage(vaCow2 + PAGE_SIZE).every((b) => b === 0xee),
    `${label}: copy_overlap_span stops cleanly on code_flag/COW_RO page 2 & gap page 3 (0 violations)!`);
  ex.kwfex_inline_reset_stats();
  ok(ex.ps_rw_span(vaOvD + 4n, vaOvD, 64, 64) === 0 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) === 1,
    `${label}: same-page overlap dst=src+4 rejected (hits=0, misses=1)`);

  /* 5. Unaligned mismatched offsets coalesce safely across page boundaries */
  ok(ex.ps_rw_span(vaDst + 4080n, vaSrc + 16n, 2 * 4096, 64) === 2 * 4096,
    `${label}: unaligned mismatched offsets coalesce cleanly across page boundary`);

  summary[label] = { ok: true, wasmBytes: d.wasm.length };
}

/* 6. 256 KiB (64-page) mock-TLB scan benchmark: 1p vs 8p on contiguous vs scattered (UP64 & UP32) */
const bench = {};
for (const [label, layout, isMem64] of [["up64", { ...DEFAULT_TLB_LAYOUT }, true], ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false]]) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: false, emitPageSliceHelpers: true });
  const h = new MockHost(isMem64, false, 64, null);
  const ex = new WebAssembly.Instance(new WebAssembly.Module(d.wasm), h.imports()).exports;
  const vaCD = 0x80_0100_0000n, vaCS = 0x80_0200_0000n;
  const vaSD = 0x80_0300_0000n, vaSS = 0x80_0400_0000n;
  const cD = h.allocContig(64), cS = h.allocContig(64);
  for (let p = 0; p < 64; p++) {
    h.mapPage(vaCD + BigInt(p) * PAGE_SIZE, cD + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaCS + BigInt(p) * PAGE_SIZE, cS + BigInt(p) * PAGE_SIZE, { write: false, fillByte: p & 0xff });
  }
  const sD = [], sS = [];
  for (let p = 0; p < 64; p++) {
    sD.push(h.allocContig(1)); h.allocContig(1);
    sS.push(h.allocContig(1)); h.allocContig(1);
    h.mapPage(vaSD + BigInt(p) * PAGE_SIZE, sD[p], { write: true });
    h.mapPage(vaSS + BigInt(p) * PAGE_SIZE, sS[p], { write: false, fillByte: (p * 3) & 0xff });
  }
  assert.equal(ex.scan_copy_1p(vaCD, vaCS, 64 * 4096), 0);
  const c1Hash = sha256(h.bytes().subarray(Number(cD), Number(cD + 64n * PAGE_SIZE)));
  assert.equal(ex.scan_copy_8p(vaCD, vaCS, 64 * 4096), 0);
  assert.equal(sha256(h.bytes().subarray(Number(cD), Number(cD + 64n * PAGE_SIZE))), c1Hash);

  const c1 = measure(() => ex.scan_copy_1p(vaCD, vaCS, 64 * 4096));
  const c8 = measure(() => ex.scan_copy_8p(vaCD, vaCS, 64 * 4096));
  const s1 = measure(() => ex.scan_copy_1p(vaSD, vaSS, 64 * 4096));
  const s8 = measure(() => ex.scan_copy_8p(vaSD, vaSS, 64 * 4096));
  bench[label] = {
    contiguous_1p: c1,
    contiguous_8p: c8,
    contiguousSpeedup: Number((c1.medianUs / c8.medianUs).toFixed(2)),
    scattered_1p: s1,
    scattered_8p: s8,
  };
}

/* 7. Z3_SPAN_DEPTH_BENCH (1 vs 4 vs 8 vs 16 pages) + Z3_C1_SPAN_UPGRADE_CONTRACT. */
const spanDepthBench = {};
let contractChecks = 0;
const okC = (cond, msg) => { ok(cond, msg); contractChecks++; };

/* Verify safe clamping (0 -> 1, 99 -> 32) and bad-value rejection. */
okC(emitGuestVAVariants(raw, { tlbLayout: { ...DEFAULT_TLB_LAYOUT }, emitPageSliceHelpers: true, maxSpanPages: 0 }).d.report.maxSpanPages === 1,
  "maxSpanPages=0 clamps safely to 1");
okC(emitGuestVAVariants(raw, { tlbLayout: { ...DEFAULT_TLB_LAYOUT }, emitPageSliceHelpers: true, maxSpanPages: 99 }).d.report.maxSpanPages === 32,
  "maxSpanPages=99 clamps safely to 32");
okC(emitGuestVAVariants(raw, { tlbLayout: { ...DEFAULT_TLB_LAYOUT }, emitPageSliceHelpers: true }).d.report.maxSpanPages === 8,
  "maxSpanPages defaults to 8 (backward-compatible)");

for (const [label, layout, isMem64] of [["up64", { ...DEFAULT_TLB_LAYOUT }, true], ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false]]) {
  const h = new MockHost(isMem64, false, 64, null);
  const vaCD = 0x80_0100_0000n, vaCS = 0x80_0200_0000n;
  const vaAD = 0x80_0500_0000n, vaAS = 0x80_0600_0000n;
  const vaSD = 0x80_0300_0000n, vaSS = 0x80_0400_0000n;
  const cD = h.allocContig(64), cS = h.allocContig(64);
  for (let p = 0; p < 64; p++) {
    h.mapPage(vaCD + BigInt(p) * PAGE_SIZE, cD + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaCS + BigInt(p) * PAGE_SIZE, cS + BigInt(p) * PAGE_SIZE, { write: false, fillByte: (p * 5 + 1) & 0xff });
  }
  /* Alternating-contiguous: 16 runs of 4 contiguous pages separated by 1-page physical gap */
  for (let run = 0; run < 16; run++) {
    const ad = h.allocContig(4); h.allocContig(1);
    const as = h.allocContig(4); h.allocContig(1);
    for (let k = 0; k < 4; k++) {
      const p = run * 4 + k;
      h.mapPage(vaAD + BigInt(p) * PAGE_SIZE, ad + BigInt(k) * PAGE_SIZE, { write: true });
      h.mapPage(vaAS + BigInt(p) * PAGE_SIZE, as + BigInt(k) * PAGE_SIZE, { write: false, fillByte: (p * 7 + 3) & 0xff });
    }
  }
  /* Fully scattered: every page separated by 1-page physical gap */
  for (let p = 0; p < 64; p++) {
    const sd = h.allocContig(1); h.allocContig(1);
    const ss = h.allocContig(1); h.allocContig(1);
    h.mapPage(vaSD + BigInt(p) * PAGE_SIZE, sd, { write: true });
    h.mapPage(vaSS + BigInt(p) * PAGE_SIZE, ss, { write: false, fillByte: (p * 3) & 0xff });
  }
  /* Contract pages: code_flag on p=2, COW_RO on p=2, and 16-page overlap hazard (src = dst + 8 pages) */
  const vaC1Code = 0x80_0700_0000n, vaC1Cow = 0x80_0800_0000n;
  const vaOv16D = 0x80_0900_0000n, vaOv16S = 0x80_0a00_0000n;
  const cfBase = h.allocContig(4), cwBase = h.allocContig(4), ov16Base = h.allocContig(24);
  for (let p = 0; p < 4; p++) {
    h.mapPage(vaC1Code + BigInt(p) * PAGE_SIZE, cfBase + BigInt(p) * PAGE_SIZE, { write: true, codeMarked: p === 2, fillByte: 0xaa });
    h.mapPage(vaC1Cow + BigInt(p) * PAGE_SIZE, cwBase + BigInt(p) * PAGE_SIZE, { write: true, cowRo: p === 2, fillByte: 0xbb });
  }
  for (let p = 0; p < 16; p++) {
    h.mapPage(vaOv16D + BigInt(p) * PAGE_SIZE, ov16Base + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaOv16S + BigInt(p) * PAGE_SIZE, ov16Base + BigInt(p + 8) * PAGE_SIZE, { write: true });
  }

  spanDepthBench[label] = {};
  for (const depth of [1, 4, 8, 16]) {
    const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: depth });
    const mod = new WebAssembly.Module(d.wasm);
    const fnImps = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
    okC(fnImps.length === 12, `${label} depth=${depth}: exact 12 default imports (C2 ABI preserved)`);
    const ex = new WebAssembly.Instance(mod, h.imports()).exports;
    okC(ex.kwfex_inline_layout_info(7) === 1, `${label} depth=${depth}: layout_info(7)===1`);

    /* Contiguous hits check */
    ex.kwfex_inline_reset_stats();
    okC(ex.scan_copy_8p(vaCD, vaCS, 64 * 4096) === 0, `${label} depth=${depth}: contig copy ok`);
    const cHits = Number(ex.kwfex_inline_stats(PS_H));
    const cMiss = Number(ex.kwfex_inline_stats(PS_M));
    okC(cHits === 64 / depth && cMiss === 0, `${label} depth=${depth}: contig hits=${cHits} === ${64 / depth}, misses=0`);

    /* Alternating-contiguous (4-page runs) hits check */
    ex.kwfex_inline_reset_stats();
    okC(ex.scan_copy_8p(vaAD, vaAS, 64 * 4096) === 0, `${label} depth=${depth}: alt-contig copy ok`);
    const expAltHits = Math.max(16, 64 / depth);
    const aHits = Number(ex.kwfex_inline_stats(PS_H));
    okC(aHits === expAltHits && Number(ex.kwfex_inline_stats(PS_M)) === 0,
      `${label} depth=${depth}: alt-contig hits=${aHits} === ${expAltHits}`);

    /* Scattered hits check */
    ex.kwfex_inline_reset_stats();
    okC(ex.scan_copy_8p(vaSD, vaSS, 64 * 4096) === 0, `${label} depth=${depth}: scattered copy ok`);
    const sHits = Number(ex.kwfex_inline_stats(PS_H));
    okC(sHits === 64 && Number(ex.kwfex_inline_stats(PS_M)) === 0, `${label} depth=${depth}: scattered hits=64`);

    /* Contract: code_flag, COW_RO, alias reject, and 16-page overlap hazard */
    const expCodeStop = Math.min(depth, 2) * 4096;
    const expOv16Stop = Math.min(depth, 8) * 4096;
    ex.kwfex_inline_reset_stats();
    okC(ex.ps_write_span(vaC1Code, 4 * 4096, 64) === expCodeStop &&
        ex.ps_rw_span(vaC1Cow, vaCS, 4 * 4096, 64) === expCodeStop &&
        ex.ps_rw_span(vaOv16D, vaOv16S, 16 * 4096, 64) === expOv16Stop &&
        h.readPage(vaC1Code + 2n * PAGE_SIZE).every((b) => b === 0xaa) &&
        h.readPage(vaC1Cow + 2n * PAGE_SIZE).every((b) => b === 0xbb),
      `${label} depth=${depth}: code_flag/COW_RO stop=${expCodeStop}, ov16 stop=${expOv16Stop}`);
    ex.kwfex_inline_reset_stats();
    okC(ex.ps_rw_span(vaOv16D + 4n, vaOv16D, 64, 64) === 0 &&
        Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
        Number(ex.kwfex_inline_stats(PS_M)) === 1,
      `${label} depth=${depth}: same-physical-page alias rejected (hits=0, misses=1)`);

    spanDepthBench[label][`d${depth}`] = {
      contigHits: cHits,
      contigUs: measure(() => ex.scan_copy_8p(vaCD, vaCS, 64 * 4096), 20, 80).medianUs,
      altContigHits: aHits,
      altContigUs: measure(() => ex.scan_copy_8p(vaAD, vaAS, 64 * 4096), 20, 80).medianUs,
      scatteredHits: sHits,
      scatteredUs: measure(() => ex.scan_copy_8p(vaSD, vaSS, 64 * 4096), 20, 80).medianUs,
    };
  }
}

const report = {
  schema: "kwfex-z3-page-slice-span-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  contractChecks,
  variants: summary,
  bench256k: bench,
  spanDepthBench,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_PAGE_SLICE_SPAN] checks=${checks} up64_contig=${bench.up64.contiguous_1p.medianUs}us->${bench.up64.contiguous_8p.medianUs}us (${bench.up64.contiguousSpeedup}x) up32_contig=${bench.up32.contiguous_1p.medianUs}us->${bench.up32.contiguous_8p.medianUs}us (${bench.up32.contiguousSpeedup}x) overlap_stopped=true`);
console.log(`PASS [Z3_SPAN_DEPTH_BENCH] up64_contig_hits=64/16/8/4 up64_us=${spanDepthBench.up64.d1.contigUs}/${spanDepthBench.up64.d4.contigUs}/${spanDepthBench.up64.d8.contigUs}/${spanDepthBench.up64.d16.contigUs} up32_us=${spanDepthBench.up32.d1.contigUs}/${spanDepthBench.up32.d4.contigUs}/${spanDepthBench.up32.d8.contigUs}/${spanDepthBench.up32.d16.contigUs} alt_d4_hits=${spanDepthBench.up64.d4.altContigHits} scat_hits=${spanDepthBench.up64.d16.scatteredHits}`);
console.log(`PASS [Z3_C1_SPAN_UPGRADE_CONTRACT] checks=${contractChecks} depths=1,4,8,16 clamp=0->1,99->32 default=8 imports=12 code_flag_violations=0 alias_rejected=true`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Zero-extra-import inline TLB preflight test for:
 *   - kwfex_guestva_raw.preflight_read_span(va: i64, len: i64) -> i32
 *   - kwfex_guestva_raw.preflight_write_span(va: i64, len: i64) -> i32
 *
 * Proves:
 *   1. Exact 12 C2 #118 non-memory imports preserved (ZERO extra imports!).
 *   2. Multi-page contiguous & non-contiguous spans walk cleanly (warm = 0 C calls).
 *   3. Fault on page k (COW_RO=-5, UNMAPPED=-1, PROT_NONE=-2, OVERFLOW=-3, code_flag=-6)
 *      returns exact negative code with ZERO bytes mutated & ZERO dummy store_u8 probes.
 *   4. After mock Linux resolves COW/remap on page k, re-running preflight_write_span
 *      returns 0 and leaves all pages warm in TLB for a subsequent Group E loop (0 C calls).
 *
 * Strictly labeled: generated_code_and_mock_tlb_parity_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import {
  DEFAULT_TLB_LAYOUT,
  RAW_MEM_MODULE,
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
  emitGuestVAVariants,
  encSection,
  encStr,
  encU32,
  encVec,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = PAGE_SIZE - 1n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const ST_OK = 0;
const ST_UNMAPPED = 1;
const ST_PROT = 2;
const sha256Hex = (u8) => createHash("sha256").update(u8).digest("hex");

function buildPreflightRaw() {
  /* Imports: f0=preflight_read_span, f1=preflight_write_span, f2=page_slice_write
   * Defined: f3=check_read, f4=check_write, f5=blend_row_preflight (atomic non-idempotent alpha-style add!) */
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([[VAL_I32]])],           /* 0: preflight_* */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 1: page_slice_write */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([[VAL_I32]])],           /* 2: blend_preflight(dst, len) */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_read_span"), 0x00, ...encU32(0)],  /* f0 */
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_write_span"), 0x00, ...encU32(0)], /* f1 */
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_write"), 0x00, ...encU32(1)],     /* f2 */
  ];
  const funcs = [encU32(0), encU32(0), encU32(2)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, ...encU32(0)],
    [...encStr("check_read"), 0x00, ...encU32(3)],
    [...encStr("check_write"), 0x00, ...encU32(4)],
    [...encStr("preflight_then_slice"), 0x00, ...encU32(5)],
  ];
  const bRead = [0x00, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x0b];
  const bWrite = [0x00, 0x20, 0x00, 0x20, 0x01, 0x10, 0x01, 0x0b];
  /* preflight_then_slice(dst, len): if preflight_write_span(dst, len) < 0 return rc; return page_slice_write(dst, len, 1024) */
  const bCombo = [
    0x01, 0x01, VAL_I32,
    0x20, 0x00, 0x20, 0x01, 0x10, 0x01, 0x22, 0x02,
    0x41, 0x00, 0x48, /* rc <s 0 */
    0x04, 0x40, 0x20, 0x02, 0x0f, 0x0b,
    0x20, 0x00, 0x20, 0x01, 0xa7, 0x41, ...encU32(1024),
    0x10, 0x02,
    0x0b,
  ];
  const encBody = (b) => [...encU32(b.length), ...b];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec([encBody(bRead), encBody(bWrite), encBody(bCombo)])),
  ]);
}

class MockHost {
  constructor(isMemory64, shared = false, maxPages = null) {
    const opts = isMemory64
      ? { initial: 64n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 64, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastStatus = ST_OK;
    this.cCalls = { loads: 0, stores: 0, status: 0, checkWrites: 0 };
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  resetCounters() { this.cCalls = { loads: 0, stores: 0, status: 0, checkWrites: 0 }; }
  mapPage(vaBase, { read = true, write = true, cowRo = false, codeMarked = false, fillRead = false, fillWrite = false, fill = 0 } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    this.nextFrame += 2n * PAGE_SIZE; /* noncontiguous gap */
    const off = this.nextFrame;
    this.nextFrame += PAGE_SIZE;
    if (fill) this.bytes().fill(fill, Number(off), Number(off + PAGE_SIZE));
    this.pageMap.set(base, { hostOff: off, read, write, cowRo, codeMarked });
    this.invalidate(base);
    if (fillRead) this.fillTlb(base, false);
    if (fillWrite) this.fillTlb(base, true);
    return off;
  }
  invalidate(base) {
    const slot = Number((base >> 12n) & DTLB_MASK);
    this.dv().setBigUint64(Number(this.tlbRBase) + slot * 16, INVALID_TAG, true);
    this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
  }
  fillTlb(base, writable) {
    const p = this.pageMap.get(base);
    if (!p) return;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (p.hostOff - base) & 0xffffffffffffffffn;
    if (writable) {
      if (!p.write || p.cowRo) return;
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, p.codeMarked ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      if (!p.read) return;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    }
  }
  readPage(vaBase) {
    const p = this.pageMap.get(vaBase & ~PAGE_MASK);
    return this.bytes().subarray(Number(p.hostOff), Number(p.hostOff + PAGE_SIZE));
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: (va) => {
          this.cCalls.loads++;
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pageMap.get(base);
          if (!p) { this.lastStatus = ST_UNMAPPED; return 0; }
          if (!p.read) { this.lastStatus = ST_PROT; return 0; }
          this.fillTlb(base, false);
          this.lastStatus = ST_OK;
          return this.bytes()[Number(p.hostOff)];
        },
        load_u16: () => { this.cCalls.loads++; return 0; },
        load_u32: () => { this.cCalls.loads++; return 0; },
        load_u64: () => { this.cCalls.loads++; return 0n; },
        store_u8: () => { this.cCalls.stores++; return 0; },
        store_u16: () => { this.cCalls.stores++; return 0; },
        store_u32: () => { this.cCalls.stores++; return 0; },
        store_u64: () => { this.cCalls.stores++; return 0; },
        last_status: () => { this.cCalls.status++; return this.lastStatus; },
        check_write: (va) => {
          this.cCalls.checkWrites++;
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pageMap.get(base);
          if (!p) { this.lastStatus = ST_UNMAPPED; return ST_UNMAPPED; }
          if (!p.read && !p.write) { this.lastStatus = ST_PROT; return ST_PROT; }
          if (p.cowRo) { this.lastStatus = 5; return 5; }
          if (!p.write) { this.lastStatus = ST_PROT; return ST_PROT; }
          this.fillTlb(base, true);
          this.lastStatus = ST_OK;
          return ST_OK;
        },
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

const raw = buildPreflightRaw();
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];

const summary = {};
for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  const fnImports = WebAssembly.Module.imports(new WebAssembly.Module(d.wasm)).filter((i) => i.kind === "function");
  ok(fnImports.length === 12, `${label}: EXACT 12 C2 non-memory imports preserved (got ${fnImports.length})`);
  ok(d.report.hoistMru === false, `${label}: default D0 no-MRU preserved`);

  const h = new MockHost(isMem64, shared, maxPages);
  const inst = new WebAssembly.Instance(new WebAssembly.Module(d.wasm), h.imports());

  const vaR = 0x80_0000_0000n; /* 3 noncontiguous readable pages */
  for (let p = 0; p < 3; p++) h.mapPage(vaR + BigInt(p) * PAGE_SIZE, { read: true, write: false, fill: 0x11 + p });
  const vaUnmap = 0x80_0001_0000n;
  h.mapPage(vaUnmap, { read: true, write: true, fill: 0xaa });
  /* vaUnmap + PAGE_SIZE intentionally UNMAPPED! */
  const vaProt = 0x80_0002_0000n;
  h.mapPage(vaProt, { read: true, write: true, fill: 0xbb });
  h.mapPage(vaProt + PAGE_SIZE, { read: false, write: false, fill: 0xcc });

  /* 1. preflight_read_span: cold fills 3 pages -> warm hits with 0 C calls! */
  h.resetCounters();
  ok(inst.exports.check_read(vaR, 3n * PAGE_SIZE) === 0 && h.cCalls.loads === 3 && h.cCalls.stores === 0,
    `${label}: cold preflight_read_span fills 3 noncontiguous pages with 0 stores`);
  h.resetCounters();
  ok(inst.exports.check_read(vaR, 3n * PAGE_SIZE) === 0 && h.cCalls.loads === 0 && h.cCalls.stores === 0,
    `${label}: warm preflight_read_span hits TLB with 0 C calls`);
  ok(inst.exports.check_read(vaUnmap, 2n * PAGE_SIZE) === -ST_UNMAPPED,
    `${label}: preflight_read_span returns -1 (-ST_UNMAPPED) on page 1`);
  ok(inst.exports.check_read(vaProt, 2n * PAGE_SIZE) === -ST_PROT,
    `${label}: preflight_read_span returns -2 (-ST_PROT) on page 1`);
  ok(inst.exports.check_read(0xfffffffffffffff8n, 16n) === -3,
    `${label}: preflight_read_span returns -3 (-ST_OVERFLOW) on 64-bit wrap`);

  /* 2. preflight_write_span: 3-page rect where page 2 is COW_RO -> returns -5 with 0 bytes mutated & 0 dummy stores! */
  const vaW = 0x80_0003_0000n;
  h.mapPage(vaW, { write: true, fillWrite: true, fill: 0xaa });
  h.mapPage(vaW + PAGE_SIZE, { write: true, fillWrite: true, fill: 0xbb });
  const parentCowOff = h.mapPage(vaW + 2n * PAGE_SIZE, { write: true, cowRo: true, fill: 0xdd });
  const parentCowHash = sha256Hex(h.bytes().subarray(Number(parentCowOff), Number(parentCowOff + PAGE_SIZE)));

  h.resetCounters();
  ok(inst.exports.preflight_then_slice(vaW, 3n * PAGE_SIZE) === -5 &&
     h.cCalls.stores === 0 &&
     h.readPage(vaW).every((b) => b === 0xaa) &&
     h.readPage(vaW + PAGE_SIZE).every((b) => b === 0xbb) &&
     sha256Hex(h.bytes().subarray(Number(parentCowOff), Number(parentCowOff + PAGE_SIZE))) === parentCowHash,
    `${label}: COW_RO on page 2 returns -5 with 0 dummy stores and 0 bytes mutated in pages 0..2`);

  /* 3. Simulate Linux COW resolution on page 2 -> retry succeeds with 0 and leaves all 3 pages writable in TLB! */
  h.mapPage(vaW + 2n * PAGE_SIZE, { write: true, cowRo: false, fillWrite: true, fill: 0xdd });
  h.resetCounters();
  ok(inst.exports.preflight_then_slice(vaW, 3n * PAGE_SIZE) === 4096 &&
     h.cCalls.loads === 0 && h.cCalls.stores === 0 &&
     sha256Hex(h.bytes().subarray(Number(parentCowOff), Number(parentCowOff + PAGE_SIZE))) === parentCowHash,
    `${label}: after COW resolution, retry returns 4096 B slice with 0 C calls & parent frame untouched`);

  /* 4. code_flag=1<<63 on page 1 -> returns -6 without masking bit 63 or writing a dummy byte! */
  const vaCode = 0x80_0004_0000n;
  h.mapPage(vaCode, { write: true, fillWrite: true, fill: 0x11 });
  h.mapPage(vaCode + PAGE_SIZE, { write: true, codeMarked: true, fillWrite: true, fill: 0x22 });
  h.resetCounters();
  inst.exports.kwfex_inline_reset_stats();
  ok(inst.exports.check_write(vaCode, 2n * PAGE_SIZE) === -6 &&
     h.cCalls.stores === 0 &&
     Number(inst.exports.kwfex_inline_stats(3)) === 1 &&
     h.readPage(vaCode).every((b) => b === 0x11) &&
     h.readPage(vaCode + PAGE_SIZE).every((b) => b === 0x22),
    `${label}: code_flag=1<<63 returns -6 with 0 dummy stores and code_page_slow_writes=1`);

  /* 5. Cold writable page (no tlbW entry) fails closed -5 with 0 dummy stores. */
  h.resetCounters();
  const rcColdW = inst.exports.check_write(vaUnmap, PAGE_SIZE);
  ok(rcColdW === -5 && h.cCalls.stores === 0,
    `${label}: cold write TLB returns -5 with 0 dummy stores (rc=${rcColdW} stores=${h.cCalls.stores} last=${h.lastStatus})`);

  /* 6. Warm page 0 + unmapped page 1 in preflight_write_span -> -1 (-ST_UNMAPPED) */
  h.fillTlb(vaUnmap, true);
  h.resetCounters();
  const rcUnmapW = inst.exports.check_write(vaUnmap, 2n * PAGE_SIZE);
  ok(rcUnmapW === -ST_UNMAPPED && h.cCalls.stores === 0,
    `${label}: unmapped page 1 returns -1 (-ST_UNMAPPED) with 0 stores (rc=${rcUnmapW} stores=${h.cCalls.stores} last=${h.lastStatus})`);

  /* 7. Opt-in --emit-write-probe-import (13 imports, wired to C2 kwfex_gva_check_write_v1!) */
  ok(inst.exports.kwfex_inline_layout_info(10) === 0, `${label}: default WRITE_PROBE capability bit (10) = 0`);
  const wpOut = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, emitWriteProbeImport: true,
  });
  const wpFnImports = WebAssembly.Module.imports(new WebAssembly.Module(wpOut.d.wasm)).filter((i) => i.kind === "function");
  ok(wpFnImports.length === 13 && wpFnImports.some((i) => i.name === "check_write"),
    `${label}: --emit-write-probe-import emits exact 13 imports incl. check_write`);
  ok(wpOut.d.report.emitWriteProbeImport === true, `${label}: emitWriteProbeImport reflected in report`);

  const hWp = new MockHost(isMem64, shared, maxPages);
  const iWp = new WebAssembly.Instance(new WebAssembly.Module(wpOut.d.wasm), hWp.imports());
  ok(iWp.exports.kwfex_inline_layout_info(10) === 1, `${label}: kwfex_inline_layout_info(10) advertises WRITE_PROBE=1`);

  /* 7a. Cold writable page resolves in-place via check_write with 0 stores and leaves TLB warm! */
  const vaWpCold = 0x80_0005_0000n;
  hWp.mapPage(vaWpCold, { write: true, fillWrite: false, fill: 0x33 });
  hWp.mapPage(vaWpCold + PAGE_SIZE, { write: true, fillWrite: false, fill: 0x44 });
  hWp.resetCounters();
  ok(iWp.exports.preflight_then_slice(vaWpCold, 2n * PAGE_SIZE) === 4096 &&
     hWp.cCalls.checkWrites === 2 && hWp.cCalls.stores === 0,
    `${label}: write-probe resolves 2 cold writable pages via check_write with 0 stores`);
  hWp.resetCounters();
  ok(iWp.exports.preflight_then_slice(vaWpCold, 2n * PAGE_SIZE) === 4096 &&
     hWp.cCalls.checkWrites === 0 && hWp.cCalls.stores === 0,
    `${label}: retry after check_write hits warm TLB with 0 check_write / 0 store calls`);

  /* 7b. COW-RO page 1 returns -5 with 0 stores & 0 bytes mutated; post-COW retry succeeds! */
  const vaWpCow = 0x80_0006_0000n;
  hWp.mapPage(vaWpCow, { write: true, fillWrite: false, fill: 0xaa });
  const wpParentOff = hWp.mapPage(vaWpCow + PAGE_SIZE, { write: true, cowRo: true, fill: 0xdd });
  const wpParentHash = sha256Hex(hWp.bytes().subarray(Number(wpParentOff), Number(wpParentOff + PAGE_SIZE)));
  hWp.resetCounters();
  ok(iWp.exports.check_write(vaWpCow, 2n * PAGE_SIZE) === -5 &&
     hWp.cCalls.stores === 0 &&
     hWp.readPage(vaWpCow).every((b) => b === 0xaa) &&
     sha256Hex(hWp.bytes().subarray(Number(wpParentOff), Number(wpParentOff + PAGE_SIZE))) === wpParentHash,
    `${label}: write-probe COW_RO returns -5 with 0 stores and 0 bytes mutated`);
  hWp.mapPage(vaWpCow + PAGE_SIZE, { write: true, cowRo: false, fillWrite: false, fill: 0xdd });
  hWp.resetCounters();
  ok(iWp.exports.check_write(vaWpCow, 2n * PAGE_SIZE) === 0 &&
     hWp.cCalls.checkWrites === 1 && hWp.cCalls.stores === 0 &&
     sha256Hex(hWp.bytes().subarray(Number(wpParentOff), Number(wpParentOff + PAGE_SIZE))) === wpParentHash,
    `${label}: write-probe resolves COW page after Linux copy without touching parent frame`);

  /* 7c. code_flag=1<<63 STILL caught inline before check_write (0 checkWrites, 0 stores, -6)! */
  const vaWpCode = 0x80_0007_0000n;
  hWp.mapPage(vaWpCode, { write: true, codeMarked: true, fillWrite: true, fill: 0x77 });
  hWp.resetCounters();
  iWp.exports.kwfex_inline_reset_stats();
  ok(iWp.exports.check_write(vaWpCode, PAGE_SIZE) === -6 &&
     hWp.cCalls.checkWrites === 0 && hWp.cCalls.stores === 0 &&
     Number(iWp.exports.kwfex_inline_stats(3)) === 1,
    `${label}: write-probe preserves unmasked code_flag=-6 before calling check_write`);

  summary[label] = { ok: true, wasmBytes: d.wasm.length, nonMemoryImports: 12, writeProbeImports: 13 };
}

const report = {
  schema: "kwfex-z3-preflight-span-report/v1",
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  c2Existing12ImportsVerified: true,
  c2HasTlbFillWriteImport: false,
  c2ExistingProbeExport: "kwfex_gva_check_write_v1 (kwemu_inline_guestva.zig:130)",
  checks,
  variants: summary,
};
/* 8. Z3_PREFLIGHT_RECT_2D: Wasm-internal page-deduplicated 2D strided rect preflight
 *    across up64, up64_shared, up32, up32_shared (positive & negative stride, COW/code/unmapped,
 *    and 256x256 timing vs 256 per-row JS->Wasm preflight calls). */
function buildRectRaw() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 0: preflight_rect_rw */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([[VAL_I32]])], /* 1: preflight_{read,write}_span */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_rect_rw"), 0x00, ...encU32(0)],    /* f0 */
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_read_span"), 0x00, ...encU32(1)],  /* f1 */
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_write_span"), 0x00, ...encU32(1)], /* f2 */
  ];
  const funcs = [encU32(0), encU32(1), encU32(1)];
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"), 0x02, ...encU32(0)],
    [...encStr("pf_rect_rw"), 0x00, ...encU32(3)],
    [...encStr("pf_read_span"), 0x00, ...encU32(4)],
    [...encStr("pf_write_span"), 0x00, ...encU32(5)],
  ];
  const bRect = [0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x20, 4, 0x20, 5, 0x10, 0, 0x0b];
  const bR = [0x00, 0x20, 0, 0x20, 1, 0x10, 1, 0x0b];
  const bW = [0x00, 0x20, 0, 0x20, 1, 0x10, 2, 0x0b];
  const encBody = (b) => [...encU32(b.length), ...b];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec([encBody(bRect), encBody(bR), encBody(bW)])),
  ]);
}

function measureUs(fn, warmup = 30, iters = 120) {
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

const rectRaw = buildRectRaw();
const rectVariants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];
let rectChecks = 0;
const okR = (cond, msg) => { ok(cond, msg); rectChecks++; };
const rectSummary = {};

for (const [label, layout, isMem64, shared, maxPages] of rectVariants) {
  const { d } = emitGuestVAVariants(rectRaw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  const mod = new WebAssembly.Module(d.wasm);
  const fnImps = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  okR(fnImps.length === 12, `${label} rect2d: exact 12 default imports`);
  const hr = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, hr.imports()).exports;

  /* Strictly disjoint 1 MiB VA spacing inside one 64 MiB DTLB window */
  const vaRDst = 0x80_0100_0000n, vaRSrc = 0x80_0110_0000n;
  const vaRCow = 0x80_0120_0000n, vaRCode = 0x80_0130_0000n, vaRUnmap = 0x80_0140_0000n;
  for (let p = 0; p < 64; p++) {
    hr.mapPage(vaRDst + BigInt(p) * PAGE_SIZE, { write: true, fillWrite: true, fill: 0x11 });
    hr.mapPage(vaRSrc + BigInt(p) * PAGE_SIZE, { read: true, write: false, fillRead: true, fill: 0x22 });
  }
  for (let p = 0; p < 4; p++) {
    hr.mapPage(vaRCow + BigInt(p) * PAGE_SIZE, { write: true, cowRo: p === 2, fillWrite: p !== 2, fill: 0x33 });
    hr.mapPage(vaRCode + BigInt(p) * PAGE_SIZE, { write: true, codeMarked: p === 2, fillWrite: true, fill: 0x44 });
  }
  hr.mapPage(vaRUnmap, { write: true, fillWrite: true, fill: 0x55 });

  /* 1. 64x64 & 256x256 positive stride -> 0, zero C calls, zero stores */
  hr.resetCounters();
  okR(ex.pf_rect_rw(vaRDst, 256n, vaRSrc, 256n, 256, 64) === 0 &&
      hr.cCalls.loads === 0 && hr.cCalls.stores === 0,
    `${label} rect2d: 64x64 positive stride warm ok (0 C calls, 0 stores)`);
  hr.resetCounters();
  okR(ex.pf_rect_rw(vaRDst, 1024n, vaRSrc, 1024n, 1024, 256) === 0 &&
      hr.cCalls.loads === 0 && hr.cCalls.stores === 0,
    `${label} rect2d: 256x256 positive stride warm ok (0 C calls, 0 stores)`);

  /* 2. 256x256 negative stride (bottom-up DIB) -> 0, zero C calls, zero stores */
  hr.resetCounters();
  okR(ex.pf_rect_rw(vaRDst + 255n * 1024n, -1024n, vaRSrc + 255n * 1024n, -1024n, 1024, 256) === 0 &&
      hr.cCalls.loads === 0 && hr.cCalls.stores === 0,
    `${label} rect2d: 256x256 negative stride warm ok (0 C calls, 0 stores)`);

  /* 3. Unaligned start & page-straddling rows (+4080, row_bytes=64, h=8, stride=1024) */
  hr.resetCounters();
  okR(ex.pf_rect_rw(vaRDst + 4080n, 1024n, vaRSrc + 4080n, 1024n, 64, 8) === 0 &&
      hr.cCalls.loads === 0 && hr.cCalls.stores === 0,
    `${label} rect2d: unaligned page-straddling rows ok`);

  /* 4. Mid-rect COW_RO=-5, code_flag=-6, unmapped=-1 on dst & src (0 dummy stores, 0 mutations!) */
  hr.resetCounters();
  okR(ex.pf_rect_rw(vaRCow, 1024n, vaRSrc, 1024n, 1024, 16) === -5 &&
      hr.cCalls.stores === 0 &&
      hr.readPage(vaRCow + 2n * PAGE_SIZE).every((b) => b === 0x33),
    `${label} rect2d: mid-rect COW_RO returns -5 (0 stores, 0 mutated)`);
  hr.resetCounters();
  ex.kwfex_inline_reset_stats();
  okR(ex.pf_rect_rw(vaRCode, 1024n, vaRSrc, 1024n, 1024, 16) === -6 &&
      hr.cCalls.stores === 0 &&
      Number(ex.kwfex_inline_stats(3)) === 1 &&
      hr.readPage(vaRCode + 2n * PAGE_SIZE).every((b) => b === 0x44),
    `${label} rect2d: mid-rect code_flag returns -6 (0 stores, code_slow=1, 0 mutated)`);
  hr.resetCounters();
  okR(ex.pf_rect_rw(vaRDst, 1024n, vaRUnmap, 1024n, 1024, 8) === -1 &&
      hr.cCalls.stores === 0,
    `${label} rect2d: mid-rect unmapped src returns -1 (0 stores)`);
  hr.resetCounters();
  okR(ex.pf_rect_rw(vaRDst, 1024n, vaRSrc, 1024n, -4, 4) === -3 &&
      ex.pf_rect_rw(vaRDst, 1024n, vaRSrc, 1024n, 4, -1) === -3 &&
      ex.pf_rect_rw(vaRDst, 1024n, vaRSrc, 1024n, 0, 16) === 0 &&
      ex.pf_rect_rw(vaRDst, 1024n, vaRSrc, 1024n, 16, 0) === 0,
    `${label} rect2d: negative dims return -3, zero dims return 0`);

  /* 5. Timing: 1 Wasm preflight_rect_rw vs 256 per-row JS->Wasm preflight calls (256x256 BGRA) */
  ex.kwfex_inline_bind_tlb(hr.tlbRBase, hr.tlbWBase, 1);
  const wasmRect = measureUs(() => ex.pf_rect_rw(vaRDst, 1024n, vaRSrc, 1024n, 1024, 256), 20, 100);
  const jsRows = measureUs(() => {
    for (let y = 0; y < 256; y++) {
      const off = BigInt(y * 1024);
      ex.pf_write_span(vaRDst + off, 1024n);
      ex.pf_read_span(vaRSrc + off, 1024n);
    }
  }, 20, 100);
  ex.kwfex_inline_unbind_tlb();
  rectSummary[label] = {
    wasmRect2dUs: wasmRect.medianUs,
    jsPerRowUs: jsRows.medianUs,
    speedup: Number((jsRows.medianUs / wasmRect.medianUs).toFixed(2)),
  };
}

report.checks = checks;
report.rect2d = { checks: rectChecks, variants: rectSummary };

/* 9. Z3_PREFLIGHT_RECT_WRITE_AND_RW3: 1-stream write-only & 3-stream asymmetric 2D rect preflight
 *    across up64, up64_shared, up32, up32_shared. */
function buildRectW3Raw() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 0: preflight_rect_write */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 1: preflight_rect_rw3 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([[VAL_I32]])], /* 2: preflight_{read,write}_span */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_rect_write"), 0x00, ...encU32(0)], /* f0 */
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_rect_rw3"), 0x00, ...encU32(1)],   /* f1 */
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_read_span"), 0x00, ...encU32(2)],  /* f2 */
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_write_span"), 0x00, ...encU32(2)], /* f3 */
  ];
  const funcs = [encU32(0), encU32(1), encU32(2), encU32(2)];
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"), 0x02, ...encU32(0)],
    [...encStr("pf_rect_w"), 0x00, ...encU32(4)],
    [...encStr("pf_rect_rw3"), 0x00, ...encU32(5)],
    [...encStr("pf_r_span"), 0x00, ...encU32(6)],
    [...encStr("pf_w_span"), 0x00, ...encU32(7)],
  ];
  const bW = [0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 0, 0x0b];
  const b3 = [0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x20, 4, 0x20, 5, 0x20, 6, 0x20, 7, 0x20, 8, 0x20, 9, 0x10, 1, 0x0b];
  const bRS = [0x00, 0x20, 0, 0x20, 1, 0x10, 2, 0x0b];
  const bWS = [0x00, 0x20, 0, 0x20, 1, 0x10, 3, 0x0b];
  const encBody = (b) => [...encU32(b.length), ...b];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec([encBody(bW), encBody(b3), encBody(bRS), encBody(bWS)])),
  ]);
}

const w3Raw = buildRectW3Raw();
let w3Checks = 0;
const okW3 = (cond, msg) => { ok(cond, msg); w3Checks++; };
const w3Summary = {};

for (const [label, layout, isMem64, shared, maxPages] of rectVariants) {
  const { d } = emitGuestVAVariants(w3Raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  const mod = new WebAssembly.Module(d.wasm);
  okW3(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} rect_w/rw3: exact 12 default imports`);
  const hw = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, hw.imports()).exports;

  /* Strictly disjoint 1 MiB VA spacing (64+64+16+4+4+1 = 153 mapPage * 3 = 459 -> 28.7 + 8 = 36.7 < 64 Wasm pages!) */
  const vaWD = 0x80_0100_0000n, vaWS1 = 0x80_0110_0000n, vaWS2 = 0x80_0120_0000n;
  const vaWCow = 0x80_0130_0000n, vaWCode = 0x80_0140_0000n, vaWUnmap = 0x80_0150_0000n;
  for (let p = 0; p < 64; p++) {
    hw.mapPage(vaWD + BigInt(p) * PAGE_SIZE, { write: true, fillWrite: true, fill: 0x11 });
    hw.mapPage(vaWS1 + BigInt(p) * PAGE_SIZE, { read: true, write: false, fillRead: true, fill: 0x22 });
  }
  for (let p = 0; p < 16; p++) {
    hw.mapPage(vaWS2 + BigInt(p) * PAGE_SIZE, { read: true, write: false, fillRead: true, fill: 0x55 });
  }
  for (let p = 0; p < 4; p++) {
    hw.mapPage(vaWCow + BigInt(p) * PAGE_SIZE, { write: true, cowRo: p === 2, fillWrite: p !== 2, fill: 0x33 });
    hw.mapPage(vaWCode + BigInt(p) * PAGE_SIZE, { write: true, codeMarked: p === 2, fillWrite: true, fill: 0x44 });
  }
  hw.mapPage(vaWUnmap, { write: true, fillWrite: true, fill: 0x66 });

  /* 1. preflight_rect_write: 256x256 pos & neg stride + page straddle + COW/code/unmap/neg-dims */
  hw.resetCounters();
  okW3(ex.pf_rect_w(vaWD, 1024n, 1024, 256) === 0 &&
       ex.pf_rect_w(vaWD + 255n * 1024n, -1024n, 1024, 256) === 0 &&
       ex.pf_rect_w(vaWD + 4080n, 1024n, 64, 8) === 0 &&
       hw.cCalls.loads === 0 && hw.cCalls.stores === 0,
    `${label} rect_write: pos/neg stride & +4080 straddle ok (0 C calls, 0 stores)`);
  hw.resetCounters();
  ex.kwfex_inline_reset_stats();
  okW3(ex.pf_rect_w(vaWCow, 1024n, 1024, 16) === -5 &&
       ex.pf_rect_w(vaWCode, 1024n, 1024, 16) === -6 &&
       ex.pf_rect_w(vaWUnmap, 1024n, 1024, 8) === -1 &&
       ex.pf_rect_w(vaWD, 1024n, -4, 4) === -3 &&
       ex.pf_rect_w(vaWD, 1024n, 0, 16) === 0 &&
       hw.cCalls.stores === 0 &&
       Number(ex.kwfex_inline_stats(3)) === 1 &&
       hw.readPage(vaWCow + 2n * PAGE_SIZE).every((b) => b === 0x33) &&
       hw.readPage(vaWCode + 2n * PAGE_SIZE).every((b) => b === 0x44),
    `${label} rect_write: COW=-5, code=-6, unmap=-1, neg=-3, zero=0 (0 stores, 0 mutated)`);

  /* 2. preflight_rect_rw3: asymmetric 256x256 (dst=1024 B, src1=1024 B, mask=256 B) pos/neg stride + straddle */
  hw.resetCounters();
  okW3(ex.pf_rect_rw3(vaWD, 1024n, vaWS1, 1024n, vaWS2, 256n, 1024, 1024, 256, 256) === 0 &&
       ex.pf_rect_rw3(vaWD + 255n * 1024n, -1024n, vaWS1 + 255n * 1024n, -1024n, vaWS2 + 255n * 256n, -256n, 1024, 1024, 256, 256) === 0 &&
       ex.pf_rect_rw3(vaWD + 4080n, 1024n, vaWS1 + 4080n, 1024n, vaWS2 + 4080n, 256n, 64, 64, 32, 8) === 0 &&
       ex.pf_rect_rw3(vaWD, 1024n, vaWS1, 1024n, 0x80_0900_0000n, 256n, 1024, 1024, 0, 16) === 0 &&
       hw.cCalls.loads === 0 && hw.cCalls.stores === 0,
    `${label} rect_rw3: asymmetric pos/neg/straddle/skip-stream ok (0 C calls, 0 stores)`);
  hw.resetCounters();
  ex.kwfex_inline_reset_stats();
  okW3(ex.pf_rect_rw3(vaWCow, 1024n, vaWS1, 1024n, vaWS2, 256n, 1024, 1024, 256, 16) === -5 &&
       ex.pf_rect_rw3(vaWCode, 1024n, vaWS1, 1024n, vaWS2, 256n, 1024, 1024, 256, 16) === -6 &&
       ex.pf_rect_rw3(vaWD, 1024n, vaWS1, 1024n, vaWUnmap, 256n, 1024, 1024, 256, 32) === -1 &&
       ex.pf_rect_rw3(vaWD, 1024n, vaWS1, 1024n, vaWS2, 256n, 1024, -1, 256, 4) === -3 &&
       hw.cCalls.stores === 0 &&
       Number(ex.kwfex_inline_stats(3)) === 1,
    `${label} rect_rw3: COW=-5, code=-6, unmap-src2=-1, neg=-3 (0 stores)`);

  /* 3. Timing: 1 Wasm call vs 256 per-row JS->Wasm preflight calls */
  ex.kwfex_inline_bind_tlb(hw.tlbRBase, hw.tlbWBase, 1);
  const wWasm = measureUs(() => ex.pf_rect_w(vaWD, 1024n, 1024, 256), 20, 100);
  const wJs = measureUs(() => {
    for (let y = 0; y < 256; y++) ex.pf_w_span(vaWD + BigInt(y * 1024), 1024n);
  }, 20, 100);
  const rw3Wasm = measureUs(() => ex.pf_rect_rw3(vaWD, 1024n, vaWS1, 1024n, vaWS2, 256n, 1024, 1024, 256, 256), 20, 100);
  const rw3Js = measureUs(() => {
    for (let y = 0; y < 256; y++) {
      const o = BigInt(y * 1024);
      ex.pf_w_span(vaWD + o, 1024n);
      ex.pf_r_span(vaWS1 + o, 1024n);
      ex.pf_r_span(vaWS2 + BigInt(y * 256), 256n);
    }
  }, 20, 100);
  ex.kwfex_inline_unbind_tlb();
  w3Summary[label] = {
    rectW: { wasmUs: wWasm.medianUs, jsUs: wJs.medianUs, speedup: Number((wJs.medianUs / wWasm.medianUs).toFixed(2)) },
    rectRw3: { wasmUs: rw3Wasm.medianUs, jsUs: rw3Js.medianUs, speedup: Number((rw3Js.medianUs / rw3Wasm.medianUs).toFixed(2)) },
  };
}

report.checks = checks;
report.rectW3 = { checks: w3Checks, variants: w3Summary };

/* 10. Z3_PREFLIGHT_RECT_READ_2D: 1-stream read-only 2D strided rect preflight. */
function buildRectReadRaw() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([[VAL_I32]])],
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_rect_read"), 0x00, ...encU32(0)],
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_read_span"), 0x00, ...encU32(1)],
  ];
  const funcs = [encU32(0), encU32(1)];
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"), 0x02, ...encU32(0)],
    [...encStr("pf_rect_r"), 0x00, ...encU32(2)],
    [...encStr("pf_r_span2"), 0x00, ...encU32(3)],
  ];
  const bR = [0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 0, 0x0b];
  const bS = [0x00, 0x20, 0, 0x20, 1, 0x10, 1, 0x0b];
  const encBody = (b) => [...encU32(b.length), ...b];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec([encBody(bR), encBody(bS)])),
  ]);
}
const rrRaw = buildRectReadRaw();
let rrChecks = 0;
const okRR = (cond, msg) => { ok(cond, msg); rrChecks++; };
const rrSummary = {};
for (const [label, layout, isMem64, shared, maxPages] of rectVariants) {
  const { d } = emitGuestVAVariants(rrRaw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  const mod = new WebAssembly.Module(d.wasm);
  okRR(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12, `${label} rect_read: exact 12 imports`);
  const hr = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, hr.imports()).exports;
  const vaRR = 0x80_0100_0000n, vaRRU = 0x80_0110_0000n;
  for (let p = 0; p < 64; p++) hr.mapPage(vaRR + BigInt(p) * PAGE_SIZE, { read: true, write: false, fillRead: true, fill: 0x22 });
  hr.mapPage(vaRRU, { read: true, write: false, fillRead: true, fill: 0x33 });
  hr.resetCounters();
  okRR(ex.pf_rect_r(vaRR, 1024n, 1024, 256) === 0 &&
       ex.pf_rect_r(vaRR + 255n * 1024n, -1024n, 1024, 256) === 0 &&
       ex.pf_rect_r(vaRR + 4080n, 1024n, 64, 8) === 0 &&
       ex.pf_rect_r(vaRR, 1024n, 0, 16) === 0 &&
       ex.pf_rect_r(vaRR, 1024n, 16, 0) === 0 &&
       hr.cCalls.loads === 0 && hr.cCalls.stores === 0,
    `${label} rect_read: pos/neg/straddle/zero ok (0 C calls, 0 stores)`);
  okRR(ex.pf_rect_r(vaRRU, 1024n, 1024, 8) === -1 &&
       ex.pf_rect_r(vaRR, 1024n, -4, 4) === -3 &&
       ex.pf_rect_r(vaRR, 1024n, 4, -1) === -3,
    `${label} rect_read: unmapped=-1, neg=-3`);
  ex.kwfex_inline_bind_tlb(hr.tlbRBase, hr.tlbWBase, 1);
  const rrWasm = measureUs(() => ex.pf_rect_r(vaRR, 1024n, 1024, 256), 20, 100);
  const rrJs = measureUs(() => {
    for (let y = 0; y < 256; y++) ex.pf_r_span2(vaRR + BigInt(y * 1024), 1024n);
  }, 20, 100);
  ex.kwfex_inline_unbind_tlb();
  rrSummary[label] = { wasmUs: rrWasm.medianUs, jsUs: rrJs.medianUs, speedup: Number((rrJs.medianUs / rrWasm.medianUs).toFixed(2)) };
}
report.checks = checks;
report.rectRead = { checks: rrChecks, variants: rrSummary };

/* 11. Z3_C1_PREFLIGHT_SPAN_CONTRACT: C1-style module importing preflight_rect_rw + page_slice_rw_span
 *     at --max-span-pages=16 (exact 12 default imports, 4 hits on 256 KiB, COW/code/alias fail-closed). */
function buildC1ContractRaw() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 0: preflight_rect_rw */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 1: page_slice_rw_span */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 2: c1_scan_256k */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_rect_rw"), 0x00, ...encU32(0)],  /* f0 */
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_rw_span"), 0x00, ...encU32(1)], /* f1 */
  ];
  const funcs = [encU32(0), encU32(1), encU32(2)];
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"), 0x02, ...encU32(0)],
    [...encStr("c1_pf_rect"), 0x00, ...encU32(2)],
    [...encStr("c1_rw_span"), 0x00, ...encU32(3)],
    [...encStr("c1_scan_rw"), 0x00, ...encU32(4)],
  ];
  const bPf = [0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x20, 4, 0x20, 5, 0x10, 0, 0x0b];
  const bRw = [0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 1, 0x0b];
  /* c1_scan_rw(dst, src, len): upfront preflight_rect_rw(dst, 1024, src, 1024, 1024, len/1024),
   * then loop page_slice_rw_span(dst, src, rem, 64) advancing by n. */
  const bScan = [
    0x01, 0x01, VAL_I32,
    0x20, 0, 0x42, 0x80, 0x08, /* dst, 1024 (s64: 0x80 0x08) */
    0x20, 1, 0x42, 0x80, 0x08, /* src, 1024 */
    0x41, 0x80, 0x08,          /* row_bytes = 1024 */
    0x20, 2, 0x41, 0x0a, 0x76, /* h = len >>u 10 */
    0x10, 0, 0x22, 3,
    0x41, 0x00, 0x48, 0x04, 0x40, 0x20, 3, 0x0f, 0x0b,
    0x03, 0x40,
      0x20, 2, 0x41, 0x00, 0x4a,
      0x04, 0x40,
        0x20, 0, 0x20, 1, 0x20, 2, 0x41, 0xc0, 0x00, 0x10, 1,
        0x22, 3, 0x41, 0x00, 0x4c, 0x04, 0x40, 0x41, 0x7d, 0x0f, 0x0b,
        0x20, 0, 0x20, 3, 0xad, 0x7c, 0x21, 0,
        0x20, 1, 0x20, 3, 0xad, 0x7c, 0x21, 1,
        0x20, 2, 0x20, 3, 0x6b, 0x21, 2,
        0x0c, 1,
      0x0b,
    0x0b,
    0x41, 0x00, 0x0b,
  ];
  const encBody = (b) => [...encU32(b.length), ...b];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec([encBody(bPf), encBody(bRw), encBody(bScan)])),
  ]);
}
const c1Raw = buildC1ContractRaw();
let c1Checks = 0;
const okC1 = (cond, msg) => { ok(cond, msg); c1Checks++; };
for (const [label, layout, isMem64, shared, maxPages] of rectVariants) {
  const { d } = emitGuestVAVariants(c1Raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16 });
  const mod = new WebAssembly.Module(d.wasm);
  okC1(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12 &&
       d.report.rawPageSliceImportsLowered === 2 &&
       d.report.maxSpanPages === 16,
    `${label} c1_contract: exact 12 imports, 2 lowered, maxSpanPages=16`);
  const hc = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, hc.imports()).exports;
  okC1(ex.kwfex_inline_layout_info(7) === 1, `${label} c1_contract: layout_info(7)===1`);

  /* Contiguous 64-page buffers (override MockHost's gap allocator for contiguous layout!) */
  const c1D = 0x80_0100_0000n, c1S = 0x80_0110_0000n;
  const c1Cow = 0x80_0120_0000n, c1Code = 0x80_0130_0000n;
  const dStart = hc.nextFrame;
  hc.nextFrame += 64n * PAGE_SIZE;
  const sStart = hc.nextFrame;
  hc.nextFrame += 64n * PAGE_SIZE;
  for (let p = 0; p < 64; p++) {
    const db = c1D + BigInt(p) * PAGE_SIZE, sb = c1S + BigInt(p) * PAGE_SIZE;
    hc.pageMap.set(db, { hostOff: dStart + BigInt(p) * PAGE_SIZE, read: true, write: true, cowRo: false, codeMarked: false });
    hc.pageMap.set(sb, { hostOff: sStart + BigInt(p) * PAGE_SIZE, read: true, write: false, cowRo: false, codeMarked: false });
    hc.fillTlb(db, false); hc.fillTlb(db, true); hc.fillTlb(sb, false);
  }
  for (let p = 0; p < 4; p++) {
    hc.mapPage(c1Cow + BigInt(p) * PAGE_SIZE, { write: true, cowRo: p === 3, fillWrite: p !== 3, fill: 0x33 });
    hc.mapPage(c1Code + BigInt(p) * PAGE_SIZE, { write: true, codeMarked: p === 3, fillWrite: true, fill: 0x44 });
  }
  hc.resetCounters();
  ex.kwfex_inline_reset_stats();
  okC1(ex.c1_scan_rw(c1D, c1S, 64 * 4096) === 0 &&
       Number(ex.kwfex_inline_stats(8)) === 4 &&
       Number(ex.kwfex_inline_stats(9)) === 0 &&
       hc.cCalls.stores === 0,
    `${label} c1_contract: 256 KiB contig executes in exact 4 hits, 0 misses, 0 stores`);
  hc.resetCounters();
  okC1(ex.c1_scan_rw(c1Cow, c1S, 4 * 4096) === -5 &&
       ex.c1_scan_rw(c1Code, c1S, 4 * 4096) === -6 &&
       ex.c1_scan_rw(c1D, 0x80_0900_0000n, 4 * 4096) === -1 &&
       hc.cCalls.stores === 0,
    `${label} c1_contract: COW_RO=-5, code_flag=-6, unmapped=-1 (0 stores)`);
  ex.kwfex_inline_reset_stats();
  okC1(ex.c1_scan_rw(c1D + 4n, c1D, 1024) === -3 &&
       Number(ex.kwfex_inline_stats(8)) === 0 &&
       Number(ex.kwfex_inline_stats(9)) > 0,
    `${label} c1_contract: same-page alias rejected (hits=0, misses>0)`);
}
report.checks = checks;
report.c1PreflightSpanContract = { checks: c1Checks, maxSpanPages: 16 };
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_PREFLIGHT_SPAN] checks=${checks} exact_12_imports=true dummy_writes=0 variants=up64,up64_shared,up32_shared`);
console.log(`PASS [Z3_PREFLIGHT_RECT_2D] checks=${rectChecks} up64=${rectSummary.up64.jsPerRowUs}us->${rectSummary.up64.wasmRect2dUs}us (${rectSummary.up64.speedup}x) up32=${rectSummary.up32.jsPerRowUs}us->${rectSummary.up32.wasmRect2dUs}us (${rectSummary.up32.speedup}x) dummy_writes=0 variants=up64,up64_shared,up32,up32_shared`);
console.log(`PASS [Z3_PREFLIGHT_RECT_WRITE_AND_RW3] checks=${w3Checks} w_up64=${w3Summary.up64.rectW.jsUs}us->${w3Summary.up64.rectW.wasmUs}us (${w3Summary.up64.rectW.speedup}x) w_up32=${w3Summary.up32.rectW.speedup}x rw3_up64=${w3Summary.up64.rectRw3.jsUs}us->${w3Summary.up64.rectRw3.wasmUs}us (${w3Summary.up64.rectRw3.speedup}x) rw3_up32=${w3Summary.up32.rectRw3.speedup}x dummy_writes=0 variants=up64,up64_shared,up32,up32_shared`);
console.log(`PASS [Z3_PREFLIGHT_RECT_READ_2D] checks=${rrChecks} up64=${rrSummary.up64.jsUs}us->${rrSummary.up64.wasmUs}us (${rrSummary.up64.speedup}x) up32=${rrSummary.up32.jsUs}us->${rrSummary.up32.wasmUs}us (${rrSummary.up32.speedup}x) dummy_writes=0 variants=up64,up64_shared,up32,up32_shared`);
console.log(`PASS [Z3_C1_PREFLIGHT_SPAN_CONTRACT] checks=${c1Checks} max_span_pages=16 contig_256k_hits=4 imports=12 code_flag_violations=0 alias_rejected=true variants=up64,up64_shared,up32,up32_shared`);

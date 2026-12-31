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
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_PREFLIGHT_SPAN] checks=${checks} exact_12_imports=true dummy_writes=0 variants=up64,up64_shared,up32_shared`);

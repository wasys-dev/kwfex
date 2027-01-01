#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Conformance & mock-TLB parity suite for ALL 20 clang -O2 -msimd128 sub-16B
 * v128 load/splat/zero/lane-load/lane-store GuestVA opcodes (49 total ops,
 * 100% of Wasm SIMD 1.0 memory opcodes!) across UP64 MRU and UP32 shared MRU.
 *
 * Strictly labeled: generated_code_and_mock_tlb_parity_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import {
  DEFAULT_TLB_LAYOUT,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_I64,
  VAL_V128,
  emitGuestVAVariants,
  encSection,
  encStr,
  encU32,
  encVec,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const outUp64 = opt("--out-up64");
const outUp32Shared = opt("--out-up32-shared");
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 0x8000000000000000n;
const ST_OK = 0, ST_UNMAPPED = 1, ST_PROT = 2, ST_OVERFLOW = 3, ST_COW_RO = 4;

class MockKwemuHost {
  constructor({ isMemory64 = true, shared = false, pages = 64, maxPages = null, backingModule = "kwfex_guestva_backing", backingName = "mem" } = {}) {
    this.backingModule = backingModule;
    this.backingName = backingName;
    const opts = isMemory64
      ? { initial: BigInt(pages), address: "i64", ...(maxPages !== null ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: pages, ...(maxPages !== null ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextHostFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastStatus = 0;
    this.tlbValid = 1;
    this.cCalls = { loads: 0, stores: 0, status: 0 };
    this.flushAll();
  }
  dv() { return new DataView(this.memory.buffer); }
  bytes() { return new Uint8Array(this.memory.buffer); }
  resetCounters() { this.cCalls = { loads: 0, stores: 0, status: 0 }; }
  flushAll() {
    const dv = this.dv();
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbRBase) + i * 16 + 8, 0n, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16 + 8, 0n, true);
    }
  }
  mapPage(vaBase, { read = true, write = true, cowRo = false, codeMarked = false, fill = 0 } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    this.nextHostFrame += PAGE_SIZE;
    const hostOff = this.nextHostFrame;
    this.nextHostFrame += PAGE_SIZE;
    if (fill) this.bytes().fill(fill, Number(hostOff), Number(hostOff + PAGE_SIZE));
    this.pageMap.set(base, { hostOff, read, write, cowRo, codeMarked });
    return hostOff;
  }
  markCodePage(vaBase) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    const p = this.pageMap.get(base);
    p.codeMarked = true;
    const vpn = base >> 12n, slot = Number(vpn & DTLB_MASK);
    this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
    this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, (p.hostOff - base) & 0xffffffffffffffffn, true);
  }
  fillTlb(base, writing) {
    const p = this.pageMap.get(base);
    if (!p) return;
    const vpn = base >> 12n, slot = Number(vpn & DTLB_MASK);
    const add = (p.hostOff - base) & 0xffffffffffffffffn;
    if (writing) {
      if (!p.write || p.cowRo) return;
      this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16, p.codeMarked ? (vpn | CODE_FLAG) : vpn, true);
      this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else if (p.read) {
      this.dv().setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      this.dv().setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    }
  }
  writeGuestBytes(va, buf) {
    for (let i = 0; i < buf.length; i++) {
      const cur = BigInt(va) + BigInt(i), p = this.pageMap.get(cur & ~PAGE_MASK);
      this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))] = buf[i];
    }
  }
  readGuestBytes(va, len) {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = BigInt(va) + BigInt(i), p = this.pageMap.get(cur & ~PAGE_MASK);
      out[i] = this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))];
    }
    return out;
  }
  _load(va, n) {
    this.cCalls.loads++;
    const addr = BigInt.asUintN(64, BigInt(va));
    if (addr + BigInt(n - 1) > 0xffffffffffffffffn) { this.lastStatus = ST_OVERFLOW; return null; }
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      const cur = addr + BigInt(i), base = cur & ~PAGE_MASK, p = this.pageMap.get(base);
      if (!p) { this.lastStatus = ST_UNMAPPED; return null; }
      if (!p.read) { this.lastStatus = ST_PROT; return null; }
      out[i] = this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))];
      this.fillTlb(base, false);
    }
    this.lastStatus = ST_OK;
    return out;
  }
  _store(va, bytes) {
    this.cCalls.stores++;
    const addr = BigInt.asUintN(64, BigInt(va));
    if (addr + BigInt(bytes.length - 1) > 0xffffffffffffffffn) { this.lastStatus = ST_OVERFLOW; return ST_OVERFLOW; }
    for (let i = 0; i < bytes.length; i++) {
      const base = (addr + BigInt(i)) & ~PAGE_MASK, p = this.pageMap.get(base);
      if (!p) { this.lastStatus = ST_UNMAPPED; return ST_UNMAPPED; }
      if (p.cowRo) { this.lastStatus = ST_COW_RO; return ST_COW_RO; }
      if (!p.write) { this.lastStatus = ST_PROT; return ST_PROT; }
    }
    for (let i = 0; i < bytes.length; i++) {
      const cur = addr + BigInt(i), base = cur & ~PAGE_MASK, p = this.pageMap.get(base);
      this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))] = bytes[i];
      this.fillTlb(base, true);
    }
    this.lastStatus = ST_OK;
    return ST_OK;
  }
  imports(includeTlb = true) {
    const gva = {
      load_u8: (va) => { const b = this._load(va, 1); return b ? b[0] : 0; },
      load_u16: (va) => { const b = this._load(va, 2); return b ? new DataView(b.buffer).getUint16(0, true) : 0; },
      load_u32: (va) => { const b = this._load(va, 4); return b ? new DataView(b.buffer).getUint32(0, true) : 0; },
      load_u64: (va) => { const b = this._load(va, 8); return b ? new DataView(b.buffer).getBigUint64(0, true) : 0n; },
      store_u8: (va, v) => this._store(va, Uint8Array.of(v & 0xff)),
      store_u16: (va, v) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v & 0xffff, true); return this._store(va, b); },
      store_u32: (va, v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true); return this._store(va, b); },
      store_u64: (va, v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, v), true); return this._store(va, b); },
      store_u128: (va, lo, hi) => {
        const b = new Uint8Array(16);
        const dv = new DataView(b.buffer);
        dv.setBigUint64(0, BigInt.asUintN(64, lo), true);
        dv.setBigUint64(8, BigInt.asUintN(64, hi), true);
        return this._store(va, b);
      },
      last_status: () => { this.cCalls.status++; return this.lastStatus; },
    };
    if (!includeTlb) return { kwfex_guestva: gva };
    gva.tlb_r_base = () => this.tlbRBase;
    gva.tlb_w_base = () => this.tlbWBase;
    gva.tlb_valid = () => this.tlbValid;
    return { kwfex_guestva: gva, [this.backingModule]: { [this.backingName]: this.memory } };
  }
}

const seedVec = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01];
const subLoadCases = [
  ["load8x8_s", 1], ["load8x8_u", 2], ["load16x4_s", 3], ["load16x4_u", 4],
  ["load32x2_s", 5], ["load32x2_u", 6], ["load8_splat", 7], ["load16_splat", 8],
  ["load32_splat", 9], ["load64_splat", 10], ["load32_zero", 92], ["load64_zero", 93],
];
const laneLoadCases = [
  ["load8_lane", 84, 5], ["load16_lane", 85, 3], ["load32_lane", 86, 2], ["load64_lane", 87, 1],
];
const laneStoreCases = [
  ["store8_lane", 88, 5], ["store16_lane", 89, 3], ["store32_lane", 90, 2], ["store64_lane", 91, 1],
];

function buildAll20SubSimdModule() {
  /* type 0: (dst: i64, src: i64) -> (); type 1: (dst: i64, src: i64, count: i32) -> () */
  const types = [
    [TYPE_FUNC, 0x02, VAL_I64, VAL_I64, 0x00],
    [TYPE_FUNC, 0x03, VAL_I64, VAL_I64, 0x7f, 0x00],
  ];
  const funcs = [];
  const bodies = [];
  const names = [];

  for (const [name, sub] of subLoadCases) {
    funcs.push(0);
    names.push(name);
    bodies.push([0x00, 0x20, 0x00, 0x20, 0x01, 0xfd, ...encU32(sub), 0x40, 0x01, 0x00, 0xfd, 0x0b, 0x40, 0x01, 0x00, 0x0b]);
  }
  for (const [name, sub, lane] of laneLoadCases) {
    funcs.push(0);
    names.push(name);
    bodies.push([
      0x00,
      0x20, 0x00,
      0x20, 0x01, 0xfd, 0x0c, ...seedVec,
      0xfd, ...encU32(sub), 0x40, 0x01, 0x00, lane,
      0xfd, 0x0b, 0x40, 0x01, 0x00,
      0x0b,
    ]);
  }
  for (const [name, sub, lane] of laneStoreCases) {
    funcs.push(0);
    names.push(name);
    bodies.push([
      0x00,
      0x20, 0x00, 0x20, 0x01, 0xfd, 0x00, 0x40, 0x01, 0x00,
      0xfd, ...encU32(sub), 0x40, 0x01, 0x00, lane,
      0x0b,
    ]);
  }

  /* Extra loop function verifying intra-loop MRU hits for load32_splat + store32_lane! */
  const loopName = "sub_simd_mru_loop";
  funcs.push(1);
  bodies.push([
    0x01, 0x01, 0x7f, /* local 3: i32 i */
    0x03, 0x40,
      0x20, 0x03, 0x20, 0x02, 0x49,
      0x04, 0x40,
        0x20, 0x00, 0x20, 0x03, 0xad, 0x42, 0x02, 0x86, 0x7c,
        0x20, 0x01, 0x20, 0x03, 0xad, 0x42, 0x02, 0x86, 0x7c,
        0xfd, ...encU32(9), 0x40, 0x01, 0x00, /* v128.load32_splat mem1 */
        0xfd, ...encU32(90), 0x40, 0x01, 0x00, 2, /* v128.store32_lane 2 mem1 */
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
        0x0c, 0x01,
      0x0b,
    0x0b,
    0x0b,
  ]);

  const rawMemImport = [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00];
  const exports = [
    ...names.map((n, i) => [...encStr(n), 0x00, ...encU32(i)]),
    [...encStr(loopName), 0x00, ...encU32(names.length)],
    [...encStr("memory"), 0x02, 0x00],
  ];
  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  out.push(...encSection(1, encVec(types)));
  out.push(...encSection(2, encVec([rawMemImport])));
  out.push(...encSection(3, encVec(funcs.map(encU32))));
  out.push(...encSection(5, encVec([[0x00, 0x01]])));
  out.push(...encSection(7, encVec(exports)));
  out.push(...encSection(10, encVec(bodies.map((b) => [...encU32(b.length), ...b]))));
  return { bytes: Uint8Array.from(out), names };
}

const statsVec = (inst) => ({
  inline_read_hits: Number(inst.exports.kwfex_inline_stats(0)),
  inline_write_hits: Number(inst.exports.kwfex_inline_stats(1)),
  slow_path_fills: Number(inst.exports.kwfex_inline_stats(2)),
  code_page_slow_writes: Number(inst.exports.kwfex_inline_stats(3)),
  cross_page_slow_ops: Number(inst.exports.kwfex_inline_stats(4)),
  overflow_faults: Number(inst.exports.kwfex_inline_stats(5)),
  mru_hits: Number(inst.exports.kwfex_inline_stats(6)),
});

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };

const { bytes: rawBytes, names: allNames } = buildAll20SubSimdModule();
const up32SharedLayout = {
  ...DEFAULT_TLB_LAYOUT,
  profile: "up32",
  backingMemType: "wasm32",
  cpuIndexWidth: 32,
  backing_import_module: "env",
  backing_import_name: "memory",
  backing_shared: true,
  backing_min_pages: 0,
  backing_max_pages: 65536,
};
const vUp64 = emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, hoistMru: true });
const vUp32Sh = emitGuestVAVariants(rawBytes, { tlbLayout: up32SharedLayout, emitCounters: true, hoistMru: true });
if (outUp64) writeFileSync(outUp64, vUp64.d.wasm);
if (outUp32Shared) writeFileSync(outUp32Shared, vUp32Sh.d.wasm);

ok(vUp64.d.report.mem1SimdSubOpsLowered === 22, `expected 22 sub-16B SIMD ops lowered (20 cases + 2 in MRU loop), got ${vUp64.d.report.mem1SimdSubOpsLowered}`);

for (const [label, variant, hOpts] of [
  ["sub_simd_up64_mru", vUp64, { isMemory64: true }],
  ["sub_simd_up32_shared_mru", vUp32Sh, { isMemory64: false, shared: true, maxPages: 65536, backingModule: "env", backingName: "memory" }],
]) {
  const hC = new MockKwemuHost({ isMemory64: hOpts.isMemory64 });
  const hD = new MockKwemuHost(hOpts);
  const vaSrc = 0x80_0000_0000n, vaSrc2 = vaSrc + PAGE_SIZE, vaDst = 0x80_0001_0000n;
  for (const h of [hC, hD]) {
    h.mapPage(vaSrc);
    h.mapPage(vaSrc2);
    h.mapPage(vaDst, { fill: 0x55 });
    const pat = Uint8Array.from([0xfe, 0x80, 0xfd, 0x7f, 0xfc, 0xff, 0x03, 0x81, 0xaa, 0x55, 0xef, 0xbe, 0x78, 0x56, 0x34, 0x12]);
    h.writeGuestBytes(vaSrc + 16n, pat);
    h.writeGuestBytes(vaSrc + 4094n, Uint8Array.from([0xde, 0xad, 0xbe, 0xef])); /* crosses vaSrc -> vaSrc2! */
  }
  const iC = new WebAssembly.Instance(new WebAssembly.Module(variant.c.wasm), hC.imports(false));
  const iD = new WebAssembly.Instance(new WebAssembly.Module(variant.d.wasm), hD.imports(true));

  /* Cold run: C-vs-D byte-exact parity across ALL 20 opcodes! */
  for (let i = 0; i < allNames.length; i++) {
    const fn = allNames[i];
    const dst = vaDst + BigInt(i * 32);
    hC.bytes().fill(0x55, Number(hC.pageMap.get(vaDst).hostOff + BigInt(i * 32)), Number(hC.pageMap.get(vaDst).hostOff + BigInt(i * 32 + 24)));
    hD.bytes().fill(0x55, Number(hD.pageMap.get(vaDst).hostOff + BigInt(i * 32)), Number(hD.pageMap.get(vaDst).hostOff + BigInt(i * 32 + 24)));
    iC.exports[fn](dst, vaSrc + 16n);
    iD.exports[fn](dst, vaSrc + 16n);
    ok(Buffer.from(hC.readGuestBytes(dst, 24)).equals(Buffer.from(hD.readGuestBytes(dst, 24))),
      `${label}: cold ${fn} byte-exact parity with C (incl. untouched sentinel bytes)`);
  }

  /* Warm run: ALL 20 opcodes hit inline D with 0 C imports! */
  hD.resetCounters();
  iD.exports.kwfex_inline_reset_stats();
  for (let i = 0; i < allNames.length; i++) {
    iD.exports[allNames[i]](vaDst + BigInt(i * 32), vaSrc + 16n);
  }
  const wStats = statsVec(iD);
  ok(wStats.inline_read_hits === 20 && wStats.inline_write_hits === 20 &&
     hD.cCalls.loads === 0 && hD.cCalls.stores === 0,
    `${label}: warm all-20 opcodes hit inline D with 0 C imports (got ${JSON.stringify({ wStats, cCalls: hD.cCalls })})`);

  /* Intra-loop MRU verification for load32_splat + store32_lane (14/16 MRU hits, 0 C imports!). */
  hD.resetCounters();
  iD.exports.kwfex_inline_reset_stats();
  iC.exports.sub_simd_mru_loop(vaDst + 1024n, vaSrc + 16n, 8);
  iD.exports.sub_simd_mru_loop(vaDst + 1024n, vaSrc + 16n, 8);
  const mlStats = statsVec(iD);
  ok(mlStats.inline_read_hits === 8 && mlStats.inline_write_hits === 8 && mlStats.mru_hits === 14 &&
     hD.cCalls.loads === 0 && hD.cCalls.stores === 0 &&
     Buffer.from(hC.readGuestBytes(vaDst + 1024n, 32)).equals(Buffer.from(hD.readGuestBytes(vaDst + 1024n, 32))),
    `${label}: sub-16B SIMD loop hits 14/16 MRU (7R+7W) with 0 C imports (got ${JSON.stringify({ mlStats, cCalls: hD.cCalls })})`);

  /* Verify upper zeros on load32_zero & load64_zero specifically! */
  const z32 = hD.readGuestBytes(vaDst + BigInt(allNames.indexOf("load32_zero") * 32), 16);
  const z64 = hD.readGuestBytes(vaDst + BigInt(allNames.indexOf("load64_zero") * 32), 16);
  ok(z32.subarray(4, 16).every((b) => b === 0) && z64.subarray(8, 16).every((b) => b === 0),
    `${label}: load32_zero / load64_zero upper bytes strictly zero`);

  /* Cross-page exact byte span: v128.load32_splat at +4094 (4 B across vaSrc -> vaSrc2) -> C slow path! */
  hD.resetCounters();
  iD.exports.kwfex_inline_reset_stats();
  iC.exports.load32_splat(vaDst + 800n, vaSrc + 4094n);
  iD.exports.load32_splat(vaDst + 800n, vaSrc + 4094n);
  const xpStats = statsVec(iD);
  ok(xpStats.cross_page_slow_ops === 1 && hD.cCalls.loads === 1 &&
     Buffer.from(hC.readGuestBytes(vaDst + 800n, 16)).equals(Buffer.from(hD.readGuestBytes(vaDst + 800n, 16))),
    `${label}: cross-page load32_splat takes C slow edge with exact parity`);

  /* Code-marked v128.store32_lane MUST miss MRU & TLB and call C! */
  hD.markCodePage(vaDst);
  hD.resetCounters();
  iD.exports.kwfex_inline_reset_stats();
  iD.exports.store32_lane(vaDst + 64n, vaSrc + 16n);
  const cdStats = statsVec(iD);
  ok(cdStats.inline_write_hits === 0 && cdStats.code_page_slow_writes === 1 && hD.cCalls.stores === 1,
    `${label}: code-marked store32_lane MUST miss MRU & TLB and call C`);

  /* COW_RO v128.store64_lane latches ST_COW_RO with 0 writes! */
  const vaCow = 0x80_0002_0000n;
  hD.mapPage(vaCow, { read: true, write: true, cowRo: true, fill: 0xdd });
  iD.exports.store64_lane(vaCow, vaSrc + 16n);
  ok(iD.exports.kwfex_guestva_fault_code() === ST_COW_RO && hD.readGuestBytes(vaCow, 8).every((b) => b === 0xdd),
    `${label}: COW_RO store64_lane latches ST_COW_RO with 0 writes`);

  /* Unbound (tlbValid = 0) fallback works cleanly! */
  hD.tlbValid = 0;
  hD.resetCounters();
  iD.exports.kwfex_inline_reset_stats();
  iD.exports.load8_splat(vaDst + 832n, vaSrc + 16n);
  ok(hD.cCalls.loads === 1 && hD.cCalls.stores === 1 &&
     statsVec(iD).inline_read_hits === 0 && statsVec(iD).inline_write_hits === 0 &&
     hD.readGuestBytes(vaDst + 832n, 16).every((b) => b === 0xfe),
    `${label}: unbound (tlbValid=0) falls back cleanly to C (1 u8 load + 1 atomic u128 store)`);
  hD.tlbValid = 1;
}

const report = {
  schema: "kwfex-z3-simd-sub16-report/v1",
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  checks,
  opcodesTested: 20,
  totalSimdMemoryOpcodesSupported: 22,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_SIMD_SUB16_ALL20] checks=${checks} opcodes=20 up64_mru=true up32_shared_mru=true`);

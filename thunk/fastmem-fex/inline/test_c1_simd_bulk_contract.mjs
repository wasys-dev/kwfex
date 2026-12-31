#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * C1 SIMD + Bulk + Scalar-FP Handoff Contract Test (default D0 no-MRU).
 * Verifies a raw C1-style marked module containing memidx=1:
 *   - v128.load / v128.store (with atomic preflighted store_u128!)
 *   - memory.copy 1 1 & memory.fill 1
 *   - f32.load / f32.store / f64.load / f64.store
 * lowers cleanly in default D0 (hoistMru=false) across Amendment V1.1
 * (backing=0, private=1) for up64, up64_shared, and up32_shared.
 *
 * Strictly labeled: generated_code_and_mock_tlb_parity_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import {
  DEFAULT_TLB_LAYOUT,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_F32,
  VAL_F64,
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
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = PAGE_SIZE - 1n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const ST_OK = 0;
const ST_UNMAPPED = 1;
const ST_COW_RO = 5;

const encFuncBody = (locals, expr) => {
  const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
  return [...encU32(b.length), ...b];
};
const encMemArg = (align, memidx, off = 0n) =>
  memidx === 0 ? [align, ...encU64(off)] : [align | 0x40, ...encU32(memidx), ...encU64(off)];
const sha256Hex = (u8) => createHash("sha256").update(u8).digest("hex");

function buildC1SimdBulkRaw() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([])],                       /* 0: v128_copy */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64]]), ...encVec([])],            /* 1: bulk_copy */
    [TYPE_FUNC, ...encVec([[VAL_I64], [0x7f], [VAL_I64]]), ...encVec([])],               /* 2: bulk_fill */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_F32]]), ...encVec([])],                       /* 3: fp32_store */
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_F32]])],                         /* 4: fp32_load */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_F64]]), ...encVec([])],                       /* 5: fp64_store */
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_F64]])],                         /* 6: fp64_load */
  ];
  const imports = [[...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)]];
  const funcs = types.map((_, i) => encU32(i));
  const mems = [[0x00, ...encU32(2)]];
  const names = ["v128_copy", "bulk_copy", "bulk_fill", "fp32_store", "fp32_load", "fp64_store", "fp64_load"];
  const exports = [
    [...encStr("memory"), 0x02, ...encU32(0)],
    ...names.map((n, i) => [...encStr(n), 0x00, ...encU32(i)]),
  ];
  const bodies = [
    encFuncBody([], [0x20, 0x00, 0x20, 0x01, 0xfd, 0x00, ...encMemArg(0, 1, 0n), 0xfd, 0x0b, ...encMemArg(0, 1, 0n), 0x0b]),
    encFuncBody([], [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0a, 0x01, 0x01, 0x0b]),
    encFuncBody([], [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0b, 0x01, 0x0b]),
    encFuncBody([], [0x20, 0x00, 0x20, 0x01, 0x38, ...encMemArg(2, 1, 0n), 0x0b]),
    encFuncBody([], [0x20, 0x00, 0x2a, ...encMemArg(2, 1, 0n), 0x0b]),
    encFuncBody([], [0x20, 0x00, 0x20, 0x01, 0x39, ...encMemArg(3, 1, 0n), 0x0b]),
    encFuncBody([], [0x20, 0x00, 0x2b, ...encMemArg(3, 1, 0n), 0x0b]),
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
  constructor({ isMemory64 = true, shared = false, pages = 64, maxPages = null } = {}) {
    const opts = isMemory64
      ? { initial: BigInt(pages), address: "i64", ...(maxPages !== null ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: pages, ...(maxPages !== null ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastStatus = ST_OK;
    this.cCalls = { loads: 0, stores: 0, status: 0 };
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  resetCounters() { this.cCalls = { loads: 0, stores: 0, status: 0 }; }
  mapPage(vaBase, { write = true, cowRo = false, fill = 0 } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    this.nextFrame += PAGE_SIZE;
    const off = this.nextFrame;
    this.nextFrame += PAGE_SIZE;
    if (fill) this.bytes().fill(fill, Number(off), Number(off + PAGE_SIZE));
    this.pageMap.set(base, { hostOff: off, write, cowRo });
    return off;
  }
  fillTlb(va, writable) {
    const base = va & ~PAGE_MASK;
    const p = this.pageMap.get(base);
    if (!p) return;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (p.hostOff - base) & 0xffffffffffffffffn;
    if (writable) {
      if (!p.write || p.cowRo) return;
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    }
  }
  readBytes(va, n) {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      const a = va + BigInt(i), p = this.pageMap.get(a & ~PAGE_MASK);
      out[i] = this.bytes()[Number(p.hostOff + (a & PAGE_MASK))];
    }
    return out;
  }
  _load(va, n) {
    this.cCalls.loads++;
    const a = BigInt.asUintN(64, BigInt(va));
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      const cur = a + BigInt(i), base = cur & ~PAGE_MASK, p = this.pageMap.get(base);
      if (!p) { this.lastStatus = ST_UNMAPPED; return null; }
      out[i] = this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))];
      this.fillTlb(base, false);
    }
    this.lastStatus = ST_OK;
    return out;
  }
  _store(va, arr) {
    this.cCalls.stores++;
    const a = BigInt.asUintN(64, BigInt(va));
    for (let i = 0; i < arr.length; i++) {
      const base = (a + BigInt(i)) & ~PAGE_MASK, p = this.pageMap.get(base);
      if (!p) { this.lastStatus = ST_UNMAPPED; return ST_UNMAPPED; }
      if (p.cowRo) { this.lastStatus = ST_COW_RO; return ST_COW_RO; }
    }
    for (let i = 0; i < arr.length; i++) {
      const cur = a + BigInt(i), base = cur & ~PAGE_MASK, p = this.pageMap.get(base);
      this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))] = arr[i];
      this.fillTlb(base, true);
    }
    this.lastStatus = ST_OK;
    return ST_OK;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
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
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

const raw = buildC1SimdBulkRaw();
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];

const summary = {};
for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true });
  ok(d.report.hoistMru === false, `${label}: default Mode D is D0 (no-MRU)`);
  ok(d.report.privateMemIdx === 1 && d.report.backingMemIdx === 0, `${label}: Amendment V1.1 (backing=0, private=1)`);
  ok(d.report.resolverImportsAdded.includes("store_u128"), `${label}: atomic store_u128 imported for mem1SimdStores > 0`);
  ok(d.report.mem1SimdLoadsLowered === 1 && d.report.mem1SimdStoresLowered === 1 && d.report.mem1BulkOpsLowered === 2 && d.report.mem1FpOpsLowered === 4,
    `${label}: lowered v128 + bulk + f32/f64 ops cleanly`);

  const h = new MockHost({ isMemory64: isMem64, shared, maxPages });
  const inst = new WebAssembly.Instance(new WebAssembly.Module(d.wasm), h.imports());
  const vaSrc = 0x80_0000_0000n, vaDst = 0x80_0001_0000n;
  const vaXp0 = 0x80_0002_0000n, vaXp1 = vaXp0 + PAGE_SIZE;
  h.mapPage(vaSrc, { fill: 0x3a });
  h.mapPage(vaDst, { fill: 0x00 });
  h.mapPage(vaXp0, { fill: 0xaa });
  h.mapPage(vaXp1, { cowRo: true, fill: 0xbb });

  /* Warm v128 + bulk + scalar FP in D0 (0 C imports after warmup) */
  inst.exports.v128_copy(vaDst, vaSrc);
  inst.exports.bulk_fill(vaDst + 64n, 0x5c, 256n);
  inst.exports.bulk_copy(vaDst + 512n, vaDst + 64n, 256n);
  inst.exports.fp32_store(vaDst + 1024n, 3.25);
  inst.exports.fp64_store(vaDst + 1040n, -12.75);
  h.resetCounters();
  inst.exports.v128_copy(vaDst + 16n, vaSrc + 16n);
  inst.exports.bulk_fill(vaDst + 64n, 0x7e, 128n);
  inst.exports.bulk_copy(vaDst + 512n, vaDst + 64n, 128n);
  ok(h.cCalls.loads === 0 && h.cCalls.stores === 0, `${label}: D0 warm v128 + bulk = 0 C imports`);
  ok(inst.exports.fp32_load(vaDst + 1024n) === 3.25 && inst.exports.fp64_load(vaDst + 1040n) === -12.75,
    `${label}: scalar FP f32/f64 round-trip parity`);
  ok(sha256Hex(h.readBytes(vaDst + 512n, 128)) === sha256Hex(new Uint8Array(128).fill(0x7e)),
    `${label}: bulk_fill + bulk_copy SHA-256 parity`);

  /* Cross-page v128.store atomic zero-partial-write (writable P0 -> COW_RO P1) */
  h.resetCounters();
  inst.exports.v128_copy(vaXp0 + 4088n, vaSrc);
  ok(inst.exports.kwfex_guestva_fault_code() === ST_COW_RO &&
     h.cCalls.stores === 1 &&
     h.readBytes(vaXp0 + 4088n, 8).every((b) => b === 0xaa) &&
     h.readBytes(vaXp1, 8).every((b) => b === 0xbb),
    `${label}: atomic store_u128 commits 0 bytes on cross-page COW_RO fault`);

  summary[label] = { ok: true, wasmBytes: d.wasm.length, hoistMru: false };
}

const report = {
  schema: "kwfex-z3-c1-simd-bulk-contract/v1",
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_C1_SIMD_BULK_CONTRACT] checks=${checks} default_mode=D0 variants=up64,up64_shared,up32_shared atomic_store_u128=true`);

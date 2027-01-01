#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_CROSSPAGE_WRITE_ATOMICITY_CHECK — Adversarial Cross-Page Unaligned Write-Atomicity Proof:
 *
 * Across BOTH UP64 and UP32 (every boundary offset 4096 - k, k = 1..15) where:
 *   - Page 0 is writable RW non-code (filled with 0xaa sentinel)
 *   - Page 1 is one of { cow_ro, code_flag, unmapped }
 *
 * Tests EVERY multi-byte & v128 store path:
 *   - i16.store (k = 1)
 *   - i32.store (k = 1..3)
 *   - i64.store (k = 1..7)
 *   - f32.store (k = 1..3)
 *   - f64.store (k = 1..7)
 *   - v128.store (k = 1..15)
 *   - v128.store16_lane (k = 1)
 *   - v128.store32_lane (k = 1..3)
 *   - v128.store64_lane (k = 1..7)
 *   - memory.fill (k = 1..15) on default 12-import ABI (unmapped) AND --emit-write-probe-import (cow_ro, code_flag, unmapped)
 *   - memory.copy g2g & p2g (k = 1..15) on default 12-import ABI (unmapped) AND --emit-write-probe-import (cow_ro, code_flag, unmapped)
 *
 * Asserts bytes_mutated === 0 across the ENTIRE 4096-byte page 0 AND exact fault status!
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  DEFAULT_TLB_LAYOUT,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_F32,
  VAL_F64,
  VAL_I32,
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
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const ST_OK = 0, ST_UNMAPPED = 1, ST_COW_RO = 5, ST_CODE_PAGE = 6;

/* Wasm section order: 1 (Type), 2 (Import), 3 (Function), 5 (Memory), 7 (Export), 10 (Code). */
function buildRawAtomicityModuleOrdered() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_F32]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_F64]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_V128]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I64]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32]]), ...encVec([[VAL_V128]])], /* 8: make_v128(lo, seed) helper? Use priv mem! */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00],
  ];
  /* Store v128 loaded from private mem0[srcOff] to guestva mem1[dstVa] */
  const funcSpec = [
    ["st_i16", 0, [0x00, 0x20, 0, 0x20, 1, 0x3b, 0x40, 1, 0x00, 0x0b]],
    ["st_i32", 0, [0x00, 0x20, 0, 0x20, 1, 0x36, 0x40, 1, 0x00, 0x0b]],
    ["st_i64", 1, [0x00, 0x20, 0, 0x20, 1, 0x37, 0x40, 1, 0x00, 0x0b]],
    ["st_f32", 2, [0x00, 0x20, 0, 0x20, 1, 0x38, 0x40, 1, 0x00, 0x0b]],
    ["st_f64", 3, [0x00, 0x20, 0, 0x20, 1, 0x39, 0x40, 1, 0x00, 0x0b]],
    ["st_v128", 0, [0x00, 0x20, 0, 0x20, 1, 0xfd, 0x00, 0x00, 0x00, 0xfd, 0x0b, 0x40, 1, 0x00, 0x0b]],
    ["st_lane16", 0, [0x00, 0x20, 0, 0x20, 1, 0xfd, 0x00, 0x00, 0x00, 0xfd, 0x59, 0x40, 1, 0x00, 0x00, 0x0b]],
    ["st_lane32", 0, [0x00, 0x20, 0, 0x20, 1, 0xfd, 0x00, 0x00, 0x00, 0xfd, 0x5a, 0x40, 1, 0x00, 0x00, 0x0b]],
    ["st_lane64", 0, [0x00, 0x20, 0, 0x20, 1, 0xfd, 0x00, 0x00, 0x00, 0xfd, 0x5b, 0x40, 1, 0x00, 0x00, 0x0b]],
    ["bulk_fill", 5, [0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0xfc, 11, 1, 0x0b]],
    ["bulk_copy_g2g", 6, [0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0xfc, 10, 1, 1, 0x0b]],
    ["bulk_copy_p2g", 7, [0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0xfc, 10, 1, 0, 0x0b]],
  ];
  const funcs = funcSpec.map(([, t]) => encU32(t));
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    ...funcSpec.map(([nm], i) => [...encStr(nm), 0x00, i]),
  ];
  const encBody = (b) => [...encU32(b.length), ...b];
  const bodies = funcSpec.map(([, , b]) => encBody(b));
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

class AdversarialHost {
  constructor(isMem64) {
    this.memory = new WebAssembly.Memory(isMem64 ? { initial: 64n, address: "i64" } : { initial: 64 });
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.lastSt = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapPage(vaBase, { kind = "rw", fill = 0xaa } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    const off = this.nextFrame;
    this.nextFrame += PAGE_SIZE;
    this.bytes().fill(fill, Number(off), Number(off + PAGE_SIZE));
    this.pages.set(base, { off, kind });
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const add = (off - base) & 0xffffffffffffffffn;
    const dv = this.dv();
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    if (kind === "rw") {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else if (kind === "code") {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
  }
  checkZeroMutated(vaBase, fill) {
    const p = this.pages.get(BigInt(vaBase) & ~PAGE_MASK);
    const slice = this.bytes().subarray(Number(p.off), Number(p.off + PAGE_SIZE));
    for (let i = 0; i < 4096; i++) {
      if (slice[i] !== fill) return i;
    }
    return -1;
  }
  _preflightAndStore(va, data) {
    const addr = BigInt.asUintN(64, BigInt(va));
    /* Atomic strict fail-closed host: rejects cow_ro (-5), code_flag (-6), unmapped (-1) BEFORE any write! */
    for (let i = 0; i < data.length; i++) {
      const p = this.pages.get((addr + BigInt(i)) & ~PAGE_MASK);
      if (!p) { this.lastSt = ST_UNMAPPED; return ST_UNMAPPED; }
      if (p.kind === "cow") { this.lastSt = ST_COW_RO; return ST_COW_RO; }
      if (p.kind === "code") { this.lastSt = ST_CODE_PAGE; return ST_CODE_PAGE; }
    }
    const u8 = this.bytes();
    for (let i = 0; i < data.length; i++) {
      const cur = addr + BigInt(i);
      const p = this.pages.get(cur & ~PAGE_MASK);
      u8[Number(p.off + (cur & PAGE_MASK))] = data[i];
    }
    this.lastSt = ST_OK;
    return ST_OK;
  }
  imports(withProbe) {
    const gva = {
      load_u8: (va) => {
        const p = this.pages.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
        if (!p) { this.lastSt = ST_UNMAPPED; return 0; }
        this.lastSt = ST_OK;
        return this.bytes()[Number(p.off + (BigInt(va) & PAGE_MASK))];
      },
      load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
      store_u8: (va, v) => this._preflightAndStore(va, Uint8Array.of(v & 0xff)),
      store_u16: (va, v) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v & 0xffff, true); return this._preflightAndStore(va, b); },
      store_u32: (va, v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true); return this._preflightAndStore(va, b); },
      store_u64: (va, v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, v), true); return this._preflightAndStore(va, b); },
      store_u128: (va, lo, hi) => {
        const b = new Uint8Array(16);
        const dv = new DataView(b.buffer);
        dv.setBigUint64(0, BigInt.asUintN(64, lo), true);
        dv.setBigUint64(8, BigInt.asUintN(64, hi), true);
        return this._preflightAndStore(va, b);
      },
      last_status: () => this.lastSt,
      tlb_r_base: () => this.tlbRBase,
      tlb_w_base: () => this.tlbWBase,
      tlb_valid: () => 1,
    };
    if (withProbe) {
      gva.check_write = (va) => {
        const p = this.pages.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
        if (!p) return ST_UNMAPPED;
        if (p.kind === "cow") return ST_COW_RO;
        if (p.kind === "code") return ST_CODE_PAGE;
        return ST_OK;
      };
    }
    return { kwfex_guestva_backing: { mem: this.memory }, kwfex_guestva: gva };
  }
}

const raw = buildRawAtomicityModuleOrdered();
let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const profiles = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false],
];
const faultKinds = [
  ["cow", ST_COW_RO],
  ["code", ST_CODE_PAGE],
  ["unmapped", ST_UNMAPPED],
];
const summary = {};

for (const [label, layout, isMem64] of profiles) {
  for (const withProbe of [false, true]) {
    const modeTag = `${label}_${withProbe ? "probe" : "default"}`;
    const { d } = emitGuestVAVariants(raw, {
      tlbLayout: layout, emitCounters: true, emitWriteProbeImport: withProbe,
    });
    const mod = new WebAssembly.Module(d.wasm);
    const scalarOps = [
      ["st_i16", 2, (ex, va) => ex.st_i16(va, 0x55aa)],
      ["st_i32", 4, (ex, va) => ex.st_i32(va, 0x55aa1122)],
      ["st_i64", 8, (ex, va) => ex.st_i64(va, 0x55aa112233445566n)],
      ["st_f32", 4, (ex, va) => ex.st_f32(va, 3.25)],
      ["st_f64", 8, (ex, va) => ex.st_f64(va, 3.141592653589793)],
      ["st_v128", 16, (ex, va) => ex.st_v128(va, 64)],
      ["st_lane16", 2, (ex, va) => ex.st_lane16(va, 64)],
      ["st_lane32", 4, (ex, va) => ex.st_lane32(va, 64)],
      ["st_lane64", 8, (ex, va) => ex.st_lane64(va, 64)],
    ];

    /* 1. Multi-byte & v128 stores crossing page boundary 4096 - k (k = 1..size-1) */
    for (const [fk, expCode] of faultKinds) {
      for (const [opName, size, fn] of scalarOps) {
        for (let k = 1; k < size; k++) {
          const h = new AdversarialHost(isMem64);
          const ex = new WebAssembly.Instance(mod, h.imports(withProbe)).exports;
          new Uint8Array(ex.memory.buffer).fill(0x5a, 64, 80);
          const va0 = 0x80_0100_0000n;
          h.mapPage(va0, { kind: "rw", fill: 0xaa });
          if (fk !== "unmapped") h.mapPage(va0 + PAGE_SIZE, { kind: fk, fill: 0xbb });
          fn(ex, va0 + PAGE_SIZE - BigInt(k));
          ok(ex.kwfex_guestva_fault_code() === expCode,
            `${modeTag} ${opName} k=${k} p1=${fk}: fault=${ex.kwfex_guestva_fault_code()} expected=${expCode}`);
          ok(h.checkZeroMutated(va0, 0xaa) === -1,
            `${modeTag} ${opName} k=${k} p1=${fk}: page 0 MUST have 0 mutated bytes!`);
        }
      }
    }

    /* 2. Bulk memory.fill / memory.copy (g2g & p2g) crossing 4096 - k (k = 1..15) */
    const bulkCases = withProbe ? faultKinds : [["unmapped", ST_UNMAPPED]];
    const bulkOps = [
      ["bulk_fill", (ex, va, srcVa) => ex.bulk_fill(va, 0x55, 32n)],
      ["bulk_copy_g2g", (ex, va, srcVa) => ex.bulk_copy_g2g(va, srcVa, 32n)],
      ["bulk_copy_p2g", (ex, va) => ex.bulk_copy_p2g(va, 64, 32)],
    ];
    for (const [fk, expCode] of bulkCases) {
      for (const [opName, fn] of bulkOps) {
        for (let k = 1; k <= 15; k++) {
          const h = new AdversarialHost(isMem64);
          const ex = new WebAssembly.Instance(mod, h.imports(withProbe)).exports;
          new Uint8Array(ex.memory.buffer).fill(0x5a, 64, 128);
          const va0 = 0x80_0100_0000n;
          const vaSrc = 0x80_0120_0000n;
          h.mapPage(va0, { kind: "rw", fill: 0xaa });
          h.mapPage(vaSrc, { kind: "rw", fill: 0x77 });
          if (fk !== "unmapped") h.mapPage(va0 + PAGE_SIZE, { kind: fk, fill: 0xbb });
          fn(ex, va0 + PAGE_SIZE - BigInt(k), vaSrc);
          ok(ex.kwfex_guestva_fault_code() === expCode,
            `${modeTag} ${opName} k=${k} p1=${fk}: fault=${ex.kwfex_guestva_fault_code()} expected=${expCode}`);
          ok(h.checkZeroMutated(va0, 0xaa) === -1,
            `${modeTag} ${opName} k=${k} p1=${fk}: page 0 MUST have 0 mutated bytes!`);
        }
      }
    }

    summary[modeTag] = { ok: true, writeProbe: withProbe, scalarOps: scalarOps.length, bulkFaultsTested: bulkCases.map(([k]) => k) };
  }
}

const report = {
  schema: "kwfex-z3-crosspage-write-atomicity/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  bytesMutatedOnPage0: 0,
  profiles: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_CROSSPAGE_WRITE_ATOMICITY_CHECK] checks=${checks} bytes_mutated=0 k_range=1..15 faults=cow,code,unmapped profiles=up64,up32 modes=default,write_probe`);

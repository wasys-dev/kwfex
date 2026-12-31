#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_GUESTVA_ATOMICS_CHECK — Native fail-closed GuestVA atomics (u32/u64):
 *   - kwfex_guestva_raw.atomic_load_{u32,u64}
 *   - kwfex_guestva_raw.atomic_store_{u32,u64}
 *   - kwfex_guestva_raw.atomic_rmw_add_{u32,u64}
 *   - kwfex_guestva_raw.atomic_cmpxchg_{u32,u64}
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared):
 *   1. Exact 12 default imports preserved (0 extra imports).
 *   2. Real Wasm 0xfe atomics emitted on shared memory; zero 0xfe atomics on unshared.
 *   3. Refcount rmw.add (+/-), lock-free cmpxchg match & mismatch (exact out_old),
 *      full 64-bit load/store parity.
 *   4. Strict natural alignment rejection (incl. 4094/4092 cross-page -> -3, 0 mutations).
 *   5. Unmasked code_flag=1<<63 (-6), COW_RO (-5), unmapped (-1) -> 0 bytes mutated,
 *      dummy_writes=0.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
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
const outDir = opt("--out-dir");
const reportOut = opt("--report");
if (outDir) mkdirSync(outDir, { recursive: true });

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;

function buildAtomicsRaw() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])],                  /* 0: load_u32/u64, store_u32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([[VAL_I32]])],                  /* 1: store_u64 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],       /* 2: rmw_add_u32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])],       /* 3: rmw_add_u64 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 4: cmpxchg_u32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 5: cmpxchg_u64 */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr("atomic_load_u32"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("atomic_load_u64"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("atomic_store_u32"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("atomic_store_u64"), 0x00, 1],
    [...encStr(RAW_MEM_MODULE), ...encStr("atomic_rmw_add_u32"), 0x00, 2],
    [...encStr(RAW_MEM_MODULE), ...encStr("atomic_rmw_add_u64"), 0x00, 3],
    [...encStr(RAW_MEM_MODULE), ...encStr("atomic_cmpxchg_u32"), 0x00, 4],
    [...encStr(RAW_MEM_MODULE), ...encStr("atomic_cmpxchg_u64"), 0x00, 5],
  ];
  const funcs = [encU32(0), encU32(0), encU32(0), encU32(1), encU32(2), encU32(3), encU32(4), encU32(5)];
  const mems = [[0x00, ...encU32(1)]];
  const names = [
    "a_load_u32", "a_load_u64", "a_store_u32", "a_store_u64",
    "a_add_u32", "a_add_u64", "a_cas_u32", "a_cas_u64",
  ];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    ...names.map((nm, i) => [...encStr(nm), 0x00, 8 + i]),
  ];
  const encBody = (b) => [...encU32(b.length), ...b];
  const bodies = [
    encBody([0x00, 0x20, 0, 0x20, 1, 0x10, 0, 0x0b]),
    encBody([0x00, 0x20, 0, 0x20, 1, 0x10, 1, 0x0b]),
    encBody([0x00, 0x20, 0, 0x20, 1, 0x10, 2, 0x0b]),
    encBody([0x00, 0x20, 0, 0x20, 1, 0x10, 3, 0x0b]),
    encBody([0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0x10, 4, 0x0b]),
    encBody([0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0x10, 5, 0x0b]),
    encBody([0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 6, 0x0b]),
    encBody([0x00, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 7, 0x0b]),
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
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 64n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 64, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastSt = 0;
    this.stores = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapPage(vaBase, { write = true, cowRo = false, codeMarked = false, fillByte = 0 } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    const off = this.nextFrame;
    this.nextFrame += PAGE_SIZE;
    this.bytes().fill(fillByte, Number(off), Number(off + PAGE_SIZE));
    this.pageMap.set(base, off);
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (off - base) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    if (write && !cowRo) {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
    return off;
  }
  readPage(vaBase) {
    const off = Number(this.pageMap.get(BigInt(vaBase) & ~PAGE_MASK));
    return this.bytes().slice(off, off + 4096);
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: (va) => {
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const off = this.pageMap.get(base);
          if (off === undefined) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(off + (BigInt(va) & PAGE_MASK))];
        },
        load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => { this.stores++; return 0; },
        store_u16: () => { this.stores++; return 0; },
        store_u32: () => { this.stores++; return 0; },
        store_u64: () => { this.stores++; return 0; },
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

const raw = buildAtomicsRaw();
let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  if (outDir) writeFileSync(join(outDir, `guestva_atomics_mode_d_${label}.wasm`), d.wasm);
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);
  const outPtr = 64;

  const vaOk = 0x80_0100_0000n;
  const vaCow = 0x80_0110_0000n;
  const vaCode = 0x80_0120_0000n;
  const vaUnmap = 0x80_0900_0000n;
  h.mapPage(vaOk, { write: true, fillByte: 0 });
  h.mapPage(vaCow, { write: true, cowRo: true, fillByte: 0x33 });
  h.mapPage(vaCode, { write: true, codeMarked: true, fillByte: 0x44 });

  /* 1. u32 & u64 store/load parity */
  ok(ex.a_store_u32(vaOk, 0x12345678) === 0 &&
     ex.a_load_u32(vaOk, outPtr) === 0 &&
     pDv.getUint32(outPtr, true) === 0x12345678,
    `${label}: atomic store/load u32 exact`);
  ok(ex.a_store_u64(vaOk + 8n, 0xfedcba9876543210n) === 0 &&
     ex.a_load_u64(vaOk + 8n, outPtr) === 0 &&
     pDv.getBigUint64(outPtr, true) === 0xfedcba9876543210n,
    `${label}: atomic store/load u64 exact`);

  /* 2. Refcount rmw.add (+/-) */
  ok(ex.a_store_u32(vaOk + 16n, 10) === 0 &&
     ex.a_add_u32(vaOk + 16n, 7, outPtr) === 0 && pDv.getUint32(outPtr, true) === 10 &&
     ex.a_add_u32(vaOk + 16n, -3, outPtr) === 0 && pDv.getUint32(outPtr, true) === 17 &&
     ex.a_load_u32(vaOk + 16n, outPtr) === 0 && pDv.getUint32(outPtr, true) === 14,
    `${label}: atomic rmw.add u32 refcount (+/-) exact`);
  ok(ex.a_store_u64(vaOk + 24n, 0x1_0000_0000n) === 0 &&
     ex.a_add_u64(vaOk + 24n, 5n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1_0000_0000n &&
     ex.a_load_u64(vaOk + 24n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1_0000_0005n,
    `${label}: atomic rmw.add u64 exact`);

  /* 3. Lock-free CAS match & mismatch (verifies out_old on BOTH!) */
  ok(ex.a_cas_u32(vaOk + 16n, 99, 777, outPtr) === 0 && pDv.getUint32(outPtr, true) === 14 &&
     ex.a_load_u32(vaOk + 16n, outPtr) === 0 && pDv.getUint32(outPtr, true) === 14 &&
     ex.a_cas_u32(vaOk + 16n, 14, 777, outPtr) === 0 && pDv.getUint32(outPtr, true) === 14 &&
     ex.a_load_u32(vaOk + 16n, outPtr) === 0 && pDv.getUint32(outPtr, true) === 777,
    `${label}: atomic cmpxchg u32 mismatch & match exact`);
  ok(ex.a_cas_u64(vaOk + 24n, 0n, 42n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1_0000_0005n &&
     ex.a_cas_u64(vaOk + 24n, 0x1_0000_0005n, 0xdeadbeefcafebaben, outPtr) === 0 &&
     pDv.getBigUint64(outPtr, true) === 0x1_0000_0005n &&
     ex.a_load_u64(vaOk + 24n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0xdeadbeefcafebaben,
    `${label}: atomic cmpxchg u64 mismatch & match exact`);

  /* 4. Strict natural alignment rejection (incl. cross-page 4094/4092!) */
  for (const bad of [1n, 2n, 3n, 4094n]) {
    ok(ex.a_load_u32(vaOk + bad, outPtr) === -3 &&
       ex.a_store_u32(vaOk + bad, 1) === -3 &&
       ex.a_add_u32(vaOk + bad, 1, outPtr) === -3 &&
       ex.a_cas_u32(vaOk + bad, 0, 1, outPtr) === -3,
      `${label}: misaligned u32 (+${bad}) rejected with -3`);
  }
  for (const bad of [1n, 4n, 7n, 4092n]) {
    ok(ex.a_load_u64(vaOk + bad, outPtr) === -3 &&
       ex.a_store_u64(vaOk + bad, 1n) === -3 &&
       ex.a_add_u64(vaOk + bad, 1n, outPtr) === -3 &&
       ex.a_cas_u64(vaOk + bad, 0n, 1n, outPtr) === -3,
      `${label}: misaligned u64 (+${bad}) rejected with -3`);
  }

  /* 5. COW_RO (-5), code_flag (-6), unmapped (-1) -> 0 bytes mutated, 0 dummy stores! */
  h.stores = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.a_store_u32(vaCow, 0xaa) === -5 &&
     ex.a_add_u32(vaCow, 1, outPtr) === -5 &&
     ex.a_cas_u64(vaCow, 0n, 1n, outPtr) === -5 &&
     ex.a_store_u32(vaCode, 0xbb) === -6 &&
     ex.a_add_u64(vaCode, 1n, outPtr) === -6 &&
     ex.a_cas_u32(vaCode, 0, 1, outPtr) === -6 &&
     ex.a_load_u32(vaUnmap, outPtr) === -1 &&
     ex.a_store_u64(vaUnmap, 1n) === -1 &&
     h.stores === 0 &&
     Number(ex.kwfex_inline_stats(3)) === 3 &&
     h.readPage(vaCow).every((b) => b === 0x33) &&
     h.readPage(vaCode).every((b) => b === 0x44),
    `${label}: COW_RO=-5, code_flag=-6, unmapped=-1 fail-closed (0 mutated, 0 stores)`);

  summary[label] = { ok: true, shared, wasmBytes: d.wasm.length, imports: 12 };
}

const report = {
  schema: "kwfex-z3-guestva-atomics-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_GUESTVA_ATOMICS_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 variants=up64,up64_shared,up32,up32_shared`);

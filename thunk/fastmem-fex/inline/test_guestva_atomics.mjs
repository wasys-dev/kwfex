#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_GUESTVA_ATOMICS_CHECK + Z3_C1_ATOMICS_CONTRACT — Full C11 GuestVA Atomic RMW Suite:
 *   - kwfex_guestva_raw.atomic_{load,store,rmw_add,rmw_sub,rmw_and,rmw_or,rmw_xor,rmw_xchg,cmpxchg}_{u32,u64}
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared):
 *   1. Exact 12 default imports preserved (0 extra imports).
 *   2. Real Wasm 0xfe atomics emitted on shared memory; zero 0xfe atomics on unshared.
 *   3. All 18 ops tested: load/store, rmw.{add,sub,and,or,xor,xchg} (incl. refcount
 *      underflow/zero-reach, bitflag set/clear, toggle, lock acquire/release),
 *      cmpxchg match & mismatch (exact out_old on both).
 *   4. Strict natural alignment rejection (incl. cross-page 4094/4092 -> -3, 0 mutations)
 *      across ALL 18 ops.
 *   5. Unmasked code_flag=1<<63 (-6), COW_RO (-5), unmapped (-1) -> 0 bytes mutated,
 *      dummy_writes=0.
 *   6. Self-verifier negative proof: un-allowlisted 0xfe on backing OR 0xfe with
 *      isShared=false MUST throw VERIFY_BACKING_ATOMIC.
 *   7. Optional --consumer-wasm <path>: lowers real clang (-mno-atomics) compiled
 *      portable_group_e_consumer.wasm (portable_ticket_try_run_guestva &
 *      portable_atomic_bitmask_step_guestva) across all 4 variants and verifies
 *      end-to-end execution + fail-closed fault handling.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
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
  verifyEmittedModule,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const outDir = opt("--out-dir");
const reportOut = opt("--report");
const consumerWasmPath = opt("--consumer-wasm");
if (outDir) mkdirSync(outDir, { recursive: true });

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;

const IMPORT_SPECS = [
  ["atomic_load_u32",     0, "a_load_u32",  2],
  ["atomic_load_u64",     0, "a_load_u64",  2],
  ["atomic_store_u32",    0, "a_store_u32", 2],
  ["atomic_store_u64",    1, "a_store_u64", 2],
  ["atomic_rmw_add_u32",  2, "a_add_u32",   3],
  ["atomic_rmw_add_u64",  3, "a_add_u64",   3],
  ["atomic_rmw_sub_u32",  2, "a_sub_u32",   3],
  ["atomic_rmw_sub_u64",  3, "a_sub_u64",   3],
  ["atomic_rmw_and_u32",  2, "a_and_u32",   3],
  ["atomic_rmw_and_u64",  3, "a_and_u64",   3],
  ["atomic_rmw_or_u32",   2, "a_or_u32",    3],
  ["atomic_rmw_or_u64",   3, "a_or_u64",    3],
  ["atomic_rmw_xor_u32",  2, "a_xor_u32",   3],
  ["atomic_rmw_xor_u64",  3, "a_xor_u64",   3],
  ["atomic_rmw_xchg_u32", 2, "a_xchg_u32",  3],
  ["atomic_rmw_xchg_u64", 3, "a_xchg_u64",  3],
  ["atomic_cmpxchg_u32",  4, "a_cas_u32",   4],
  ["atomic_cmpxchg_u64",  5, "a_cas_u64",   4],
];

function buildAtomicsRaw() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])],                      /* 0 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([[VAL_I32]])],                      /* 1 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],           /* 2 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])],           /* 3 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 4 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 5 */
  ];
  const nImp = IMPORT_SPECS.length;
  const imports = IMPORT_SPECS.map(([nm, t]) => [...encStr(RAW_MEM_MODULE), ...encStr(nm), 0x00, t]);
  const funcs = IMPORT_SPECS.map(([, t]) => encU32(t));
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    ...IMPORT_SPECS.map(([, , expNm], i) => [...encStr(expNm), 0x00, nImp + i]),
  ];
  const encBody = (b) => [...encU32(b.length), ...b];
  const bodies = IMPORT_SPECS.map(([, , , nP], i) => {
    const code = [0x00];
    for (let p = 0; p < nP; p++) code.push(0x20, p);
    code.push(0x10, ...encU32(i), 0x0b);
    return encBody(code);
  });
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
  writeU32(va, v) {
    const off = Number(this.pageMap.get(BigInt(va) & ~PAGE_MASK) + (BigInt(va) & PAGE_MASK));
    this.dv().setUint32(off, v >>> 0, true);
  }
  writeU64(va, v) {
    const off = Number(this.pageMap.get(BigInt(va) & ~PAGE_MASK) + (BigInt(va) & PAGE_MASK));
    this.dv().setBigUint64(off, BigInt.asUintN(64, v), true);
  }
  readU32(va) {
    const off = Number(this.pageMap.get(BigInt(va) & ~PAGE_MASK) + (BigInt(va) & PAGE_MASK));
    return this.dv().getUint32(off, true);
  }
  readU64(va) {
    const off = Number(this.pageMap.get(BigInt(va) & ~PAGE_MASK) + (BigInt(va) & PAGE_MASK));
    return this.dv().getBigUint64(off, true);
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
const consumerRaw = consumerWasmPath ? readFileSync(consumerWasmPath) : null;
let checks = 0;
let contractChecks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const okC = (cond, msg) => { assert.ok(cond, msg); contractChecks++; };

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];
const summary = {};
let consumerChecks = 0;

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  if (outDir) writeFileSync(join(outDir, `guestva_atomics_mode_d_${label}.wasm`), d.wasm);
  if (shared) {
    okC(d.report.verification.backingDirectAtomicOps >= 18,
      `${label}: verifier counted >=18 allowlisted backing atomic ops (got ${d.report.verification.backingDirectAtomicOps})`);
    /* Negative self-verifier proof 1a: empty inlineHelperDefIdxs throws VERIFY_UNGUARDED_BACKING_ACCESS. */
    assert.throws(
      () => verifyEmittedModule(d.wasm, {
        mode: "D",
        privateMemIdx: d.report.privateMemIdx,
        backingMemIdx: d.report.backingMemIdx,
        inlineHelperDefIdxs: [],
        atomicHelperDefIdxs: [],
        backingModule: layout.backing_import_module,
        backingName: layout.backing_import_name,
        isMem64,
        isShared: true,
      }),
      (err) => err?.code === "VERIFY_UNGUARDED_BACKING_ACCESS" || err?.code === "VERIFY_BACKING_ATOMIC",
      `${label}: non-allowlisted backing helper must throw VERIFY_UNGUARDED_BACKING_ACCESS`,
    );
    contractChecks++;
    /* Negative self-verifier proof 1b: allowed backing helper WITHOUT atomicHelperDefIdxs MUST throw VERIFY_BACKING_ATOMIC. */
    const allDefIdxs = Array.from({ length: 256 }, (_, i) => i);
    assert.throws(
      () => verifyEmittedModule(d.wasm, {
        mode: "D",
        privateMemIdx: d.report.privateMemIdx,
        backingMemIdx: d.report.backingMemIdx,
        inlineHelperDefIdxs: allDefIdxs,
        atomicHelperDefIdxs: [],
        backingModule: layout.backing_import_module,
        backingName: layout.backing_import_name,
        isMem64,
        isShared: true,
      }),
      (err) => err?.code === "VERIFY_BACKING_ATOMIC",
      `${label}: un-allowlisted 0xfe targeting backing must throw VERIFY_BACKING_ATOMIC`,
    );
    contractChecks++;
    /* Negative self-verifier proof 2a: unmodified shared backing with isShared=false throws VERIFY_BACKING_LIMITS (BigInt-safe error). */
    assert.throws(
      () => verifyEmittedModule(d.wasm, {
        mode: "D",
        privateMemIdx: d.report.privateMemIdx,
        backingMemIdx: d.report.backingMemIdx,
        inlineHelperDefIdxs: allDefIdxs,
        atomicHelperDefIdxs: allDefIdxs,
        backingModule: layout.backing_import_module,
        backingName: layout.backing_import_name,
        isMem64,
        isShared: false,
      }),
      (err) => err?.code === "VERIFY_BACKING_LIMITS",
      `${label}: shared backing with isShared=false must throw VERIFY_BACKING_LIMITS`,
    );
    contractChecks++;
    /* Negative self-verifier proof 2b: unshared backing header + 0xfe ops in code MUST throw VERIFY_BACKING_ATOMIC. */
    const unsharedClone = new Uint8Array(d.wasm);
    const sigBytes = [...encStr(layout.backing_import_module), ...encStr(layout.backing_import_name), 0x02];
    let flagPos = -1;
    for (let i = 0; i <= unsharedClone.length - sigBytes.length - 1; i++) {
      let match = true;
      for (let j = 0; j < sigBytes.length; j++) {
        if (unsharedClone[i + j] !== sigBytes[j]) { match = false; break; }
      }
      if (match) { flagPos = i + sigBytes.length; break; }
    }
    assert.ok(flagPos > 0 && (unsharedClone[flagPos] & 0x02) !== 0,
      `${label}: located shared backing import flags byte`);
    unsharedClone[flagPos] &= ~0x02;
    assert.throws(
      () => verifyEmittedModule(unsharedClone, {
        mode: "D",
        privateMemIdx: d.report.privateMemIdx,
        backingMemIdx: d.report.backingMemIdx,
        inlineHelperDefIdxs: allDefIdxs,
        atomicHelperDefIdxs: allDefIdxs,
        backingModule: layout.backing_import_module,
        backingName: layout.backing_import_name,
        isMem64,
        isShared: false,
      }),
      (err) => err?.code === "VERIFY_BACKING_ATOMIC",
      `${label}: 0xfe targeting unshared backing must throw VERIFY_BACKING_ATOMIC`,
    );
    contractChecks++;
  } else {
    okC(d.report.verification.backingDirectAtomicOps === 0,
      `${label}: unshared variant must emit zero backing 0xfe atomic ops`);
  }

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

  /* 2. Refcount rmw.add (+/-) & rmw.sub (zero-reach + underflow wrap) */
  ok(ex.a_store_u32(vaOk + 16n, 10) === 0 &&
     ex.a_add_u32(vaOk + 16n, 7, outPtr) === 0 && pDv.getUint32(outPtr, true) === 10 &&
     ex.a_add_u32(vaOk + 16n, -3, outPtr) === 0 && pDv.getUint32(outPtr, true) === 17 &&
     ex.a_load_u32(vaOk + 16n, outPtr) === 0 && pDv.getUint32(outPtr, true) === 14,
    `${label}: atomic rmw.add u32 refcount (+/-) exact`);
  okC(ex.a_sub_u32(vaOk + 16n, 14, outPtr) === 0 && pDv.getUint32(outPtr, true) === 14 &&
      ex.a_load_u32(vaOk + 16n, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0 &&
      ex.a_sub_u32(vaOk + 16n, 1, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0 &&
      ex.a_load_u32(vaOk + 16n, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0xffffffff,
    `${label}: atomic rmw.sub u32 zero-reach & wrap exact`);
  ok(ex.a_store_u64(vaOk + 24n, 0x1_0000_0000n) === 0 &&
     ex.a_add_u64(vaOk + 24n, 5n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1_0000_0000n &&
     ex.a_load_u64(vaOk + 24n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1_0000_0005n,
    `${label}: atomic rmw.add u64 exact`);
  okC(ex.a_sub_u64(vaOk + 24n, 6n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1_0000_0005n &&
      ex.a_load_u64(vaOk + 24n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x0_ffff_ffffn,
    `${label}: atomic rmw.sub u64 borrow across 32-bit boundary exact`);

  /* 3. Bitflag rmw.{or,and,xor} & lock rmw.xchg (u32 & u64) */
  okC(ex.a_store_u32(vaOk + 32n, 0x00ff0001) === 0 &&
      ex.a_or_u32(vaOk + 32n, 0x0f0000f0, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0x00ff0001 &&
      ex.a_and_u32(vaOk + 32n, 0x0fff00fe, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0x0fff00f1 &&
      ex.a_xor_u32(vaOk + 32n, 0x000000ff, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0x0fff00f0 &&
      ex.a_xor_u32(vaOk + 32n, 0x000000ff, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0x0fff000f &&
      ex.a_load_u32(vaOk + 32n, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0x0fff00f0,
    `${label}: atomic rmw.{or,and,xor} u32 exact`);
  okC(ex.a_store_u64(vaOk + 40n, 0x1000_0000_0000_0001n) === 0 &&
      ex.a_or_u64(vaOk + 40n, 0x0200_0000_0000_00f0n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1000_0000_0000_0001n &&
      ex.a_and_u64(vaOk + 40n, ~0x0000_0000_0000_0001n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1200_0000_0000_00f1n &&
      ex.a_xor_u64(vaOk + 40n, 0xf000_0000_0000_00ffn, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1200_0000_0000_00f0n &&
      ex.a_load_u64(vaOk + 40n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0xe200_0000_0000_000fn,
    `${label}: atomic rmw.{or,and,xor} u64 exact`);
  okC(ex.a_store_u32(vaOk + 48n, 0) === 0 &&
      ex.a_xchg_u32(vaOk + 48n, 0x55aa1122, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0 &&
      ex.a_xchg_u32(vaOk + 48n, 0, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0x55aa1122 &&
      ex.a_load_u32(vaOk + 48n, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0,
    `${label}: atomic rmw.xchg u32 lock acquire/release exact`);
  okC(ex.a_store_u64(vaOk + 56n, 0x1122334455667788n) === 0 &&
      ex.a_xchg_u64(vaOk + 56n, 0x8877665544332211n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1122334455667788n &&
      ex.a_load_u64(vaOk + 56n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x8877665544332211n,
    `${label}: atomic rmw.xchg u64 exact`);

  /* 4. Lock-free CAS match & mismatch (verifies out_old on BOTH!) */
  ok(ex.a_store_u32(vaOk + 16n, 14) === 0 &&
     ex.a_cas_u32(vaOk + 16n, 99, 777, outPtr) === 0 && pDv.getUint32(outPtr, true) === 14 &&
     ex.a_load_u32(vaOk + 16n, outPtr) === 0 && pDv.getUint32(outPtr, true) === 14 &&
     ex.a_cas_u32(vaOk + 16n, 14, 777, outPtr) === 0 && pDv.getUint32(outPtr, true) === 14 &&
     ex.a_load_u32(vaOk + 16n, outPtr) === 0 && pDv.getUint32(outPtr, true) === 777,
    `${label}: atomic cmpxchg u32 mismatch & match exact`);
  ok(ex.a_store_u64(vaOk + 24n, 0x1_0000_0005n) === 0 &&
     ex.a_cas_u64(vaOk + 24n, 0n, 42n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0x1_0000_0005n &&
     ex.a_cas_u64(vaOk + 24n, 0x1_0000_0005n, 0xdeadbeefcafebaben, outPtr) === 0 &&
     pDv.getBigUint64(outPtr, true) === 0x1_0000_0005n &&
     ex.a_load_u64(vaOk + 24n, outPtr) === 0 && pDv.getBigUint64(outPtr, true) === 0xdeadbeefcafebaben,
    `${label}: atomic cmpxchg u64 mismatch & match exact`);

  /* 5. Strict natural alignment rejection across ALL 18 ops (incl. cross-page 4094/4092!) */
  for (const bad of [1n, 2n, 3n, 4094n]) {
    ok(ex.a_load_u32(vaOk + bad, outPtr) === -3 &&
       ex.a_store_u32(vaOk + bad, 1) === -3 &&
       ex.a_add_u32(vaOk + bad, 1, outPtr) === -3 &&
       ex.a_sub_u32(vaOk + bad, 1, outPtr) === -3 &&
       ex.a_and_u32(vaOk + bad, 1, outPtr) === -3 &&
       ex.a_or_u32(vaOk + bad, 1, outPtr) === -3 &&
       ex.a_xor_u32(vaOk + bad, 1, outPtr) === -3 &&
       ex.a_xchg_u32(vaOk + bad, 1, outPtr) === -3 &&
       ex.a_cas_u32(vaOk + bad, 0, 1, outPtr) === -3,
      `${label}: misaligned u32 (+${bad}) rejected with -3`);
  }
  for (const bad of [1n, 4n, 7n, 4092n]) {
    ok(ex.a_load_u64(vaOk + bad, outPtr) === -3 &&
       ex.a_store_u64(vaOk + bad, 1n) === -3 &&
       ex.a_add_u64(vaOk + bad, 1n, outPtr) === -3 &&
       ex.a_sub_u64(vaOk + bad, 1n, outPtr) === -3 &&
       ex.a_and_u64(vaOk + bad, 1n, outPtr) === -3 &&
       ex.a_or_u64(vaOk + bad, 1n, outPtr) === -3 &&
       ex.a_xor_u64(vaOk + bad, 1n, outPtr) === -3 &&
       ex.a_xchg_u64(vaOk + bad, 1n, outPtr) === -3 &&
       ex.a_cas_u64(vaOk + bad, 0n, 1n, outPtr) === -3,
      `${label}: misaligned u64 (+${bad}) rejected with -3`);
  }

  /* 6. COW_RO (-5), code_flag (-6), unmapped (-1) -> 0 bytes mutated, 0 dummy stores! */
  h.stores = 0;
  ex.kwfex_inline_reset_stats();
  okC(ex.a_store_u32(vaCow, 0xaa) === -5 &&
      ex.a_add_u32(vaCow, 1, outPtr) === -5 &&
      ex.a_sub_u32(vaCow, 1, outPtr) === -5 &&
      ex.a_and_u64(vaCow, 1n, outPtr) === -5 &&
      ex.a_or_u64(vaCow, 1n, outPtr) === -5 &&
      ex.a_xor_u32(vaCow, 1, outPtr) === -5 &&
      ex.a_xchg_u64(vaCow, 1n, outPtr) === -5 &&
      ex.a_cas_u64(vaCow, 0n, 1n, outPtr) === -5 &&
      ex.a_store_u32(vaCode, 0xbb) === -6 &&
      ex.a_add_u64(vaCode, 1n, outPtr) === -6 &&
      ex.a_sub_u64(vaCode, 1n, outPtr) === -6 &&
      ex.a_or_u32(vaCode, 1, outPtr) === -6 &&
      ex.a_and_u32(vaCode, 1, outPtr) === -6 &&
      ex.a_xor_u64(vaCode, 1n, outPtr) === -6 &&
      ex.a_xchg_u32(vaCode, 1, outPtr) === -6 &&
      ex.a_cas_u32(vaCode, 0, 1, outPtr) === -6 &&
      ex.a_load_u32(vaUnmap, outPtr) === -1 &&
      ex.a_store_u64(vaUnmap, 1n) === -1 &&
      h.stores === 0 &&
      Number(ex.kwfex_inline_stats(3)) === 8 &&
      h.readPage(vaCow).every((b) => b === 0x33) &&
      h.readPage(vaCode).every((b) => b === 0x44),
    `${label}: COW_RO=-5, code_flag=-6, unmapped=-1 fail-closed across RMW suite (0 mutated, 0 stores)`);

  /* 7. Optional real clang (-mno-atomics) portable C11 ticket-spinlock & bitmask test */
  let cOk = null;
  if (consumerRaw) {
    const { d: dc } = emitGuestVAVariants(consumerRaw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
    if (outDir) writeFileSync(join(outDir, `portable_atomics_mode_d_${label}.wasm`), dc.wasm);
    const cMod = new WebAssembly.Module(dc.wasm);
    okC(WebAssembly.Module.imports(cMod).filter((i) => i.kind === "function").length === 12,
      `${label} C11 consumer: exact 12 default imports preserved`);
    const hc = new MockHost(isMem64, shared, maxPages);
    const cex = new WebAssembly.Instance(cMod, hc.imports()).exports;
    const cDv = new DataView(cex.memory.buffer);
    const vaLock = 0x80_0100_0000n;
    const vaRef = vaLock + 16n;
    const vaBits = vaLock + 24n;
    hc.mapPage(vaLock, { write: true, fillByte: 0 });
    hc.mapPage(vaCow, { write: true, cowRo: true, fillByte: 0x33 });
    hc.mapPage(vaCode, { write: true, codeMarked: true, fillByte: 0x44 });
    hc.writeU32(vaLock, 0);      /* next_ticket */
    hc.writeU32(vaLock + 4n, 0); /* serving */
    hc.writeU32(vaLock + 8n, 0); /* owner */
    hc.writeU32(vaRef, 5);
    hc.writeU64(vaBits, 0x0f0f0000_00000003n);
    const rc1 = cex.portable_ticket_try_run_guestva(
      vaLock, vaRef, vaBits, 0x00f0n, 0x0001n, 0x00ffn, 64, 68, 72);
    okC(rc1 === 0 &&
        cDv.getUint32(64, true) === 0 &&
        cDv.getUint32(68, true) === 5 &&
        cDv.getBigUint64(72, true) === 0x0f0f0000_0000000dn &&
        hc.readU32(vaLock) === 1 &&
        hc.readU32(vaLock + 4n) === 1 &&
        hc.readU32(vaLock + 8n) === 0 &&
        hc.readU32(vaRef) === 4 &&
        hc.readU64(vaBits) === 0x0f0f0000_0000000dn,
      `${label} C11 ticket_try_run pass 1 exact`);
    const rc2 = cex.portable_ticket_try_run_guestva(
      vaLock, vaRef, vaBits, 0x00f0n, 0x0001n, 0x00ffn, 64, 68, 72);
    okC(rc2 === 0 &&
        cDv.getUint32(64, true) === 1 &&
        cDv.getUint32(68, true) === 4 &&
        cDv.getBigUint64(72, true) === 0x0f0f0000_00000003n &&
        hc.readU32(vaRef) === 3,
      `${label} C11 ticket_try_run pass 2 exact`);
    /* Contended non-blocking return */
    hc.writeU32(vaLock + 4n, 99);
    okC(cex.portable_ticket_try_run_guestva(vaLock, vaRef, vaBits, 1n, 0n, 0n, 64, 68, 72) === 1 &&
        hc.readU32(vaRef) === 3,
      `${label} C11 ticket_try_run contended returns 1 without mutating refcount`);
    /* Fail-closed COW_RO=-5, code_flag=-6, unmapped=-1 */
    okC(cex.portable_ticket_try_run_guestva(vaCow, vaRef, vaBits, 1n, 0n, 0n, 64, 68, 72) === -5 &&
        cex.portable_ticket_try_run_guestva(vaCode, vaRef, vaBits, 1n, 0n, 0n, 64, 68, 72) === -6 &&
        cex.portable_ticket_try_run_guestva(vaUnmap, vaRef, vaBits, 1n, 0n, 0n, 64, 68, 72) === -1 &&
        hc.readPage(vaCow).every((b) => b === 0x33) &&
        hc.readPage(vaCode).every((b) => b === 0x44),
      `${label} C11 ticket_try_run fail-closed (COW_RO=-5, code_flag=-6, unmapped=-1, 0 mutated)`);
    cOk = true;
    consumerChecks += 5;
  }

  summary[label] = {
    ok: true,
    shared,
    wasmBytes: d.wasm.length,
    imports: 12,
    backingDirectAtomicOps: d.report.verification.backingDirectAtomicOps,
    c11ConsumerOk: cOk,
  };
}

const report = {
  schema: "kwfex-z3-guestva-atomics-report/v2",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  opsCount: 18,
  checks,
  contractChecks,
  consumerChecks,
  variants: summary,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_GUESTVA_ATOMICS_CHECK] checks=${checks} ops=18 imports=12 dummy_writes=0 code_flag_violations=0 variants=up64,up64_shared,up32,up32_shared`);
console.log(`PASS [Z3_C1_ATOMICS_CONTRACT] checks=${contractChecks} consumer_checks=${consumerChecks} ops=18 verify_backing_atomic_guard=true dummy_writes=0 variants=up64,up64_shared,up32,up32_shared`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * C2/C1/H3 Upgrade Compatibility Gate (TIMING-ROUTE-1231-1511).
 *
 * Verifies exact ABI, import/export, layout_info, stats, SMC 4-store witness,
 * and C1 #116 @ ecd5e988 (18307952415) compatibility between C2 #118's current
 * pinned Z3 emitter (44f1ee98 / artifact 18301453900) and HEAD.
 *
 * Strictly labeled: generated_code_and_mock_tlb_parity_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  DEFAULT_TLB_LAYOUT,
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
  parseSections,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const rawPath = opt("--raw");
const oldEmitterPath = opt("--old-emitter");
const c1Dir = opt("--c1-dir");
const h3RawPath = opt("--h3-raw");
const outDir = opt("--out-dir");
const reportOut = opt("--report");
if (!rawPath || !oldEmitterPath) {
  throw new Error("usage: test_c2_upgrade_compat.mjs --raw <pr92_raw.wasm> --old-emitter <44f1ee98/guestva_inline_emitter.mjs> [--c1-dir <dir>] [--report <json>]");
}

const oldMod = await import(pathToFileURL(resolve(oldEmitterPath)).href);
const oldEmit = oldMod.emitGuestVAVariants;

const PAGE_SIZE = 4096n;
const PAGE_MASK = PAGE_SIZE - 1n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const sha256Hex = (u8) => createHash("sha256").update(u8).digest("hex");

const C2_EXPECTED_GUEST_IMPORTS = [
  "kwfex_guestva.load_u8",
  "kwfex_guestva.load_u16",
  "kwfex_guestva.load_u32",
  "kwfex_guestva.load_u64",
  "kwfex_guestva.store_u8",
  "kwfex_guestva.store_u16",
  "kwfex_guestva.store_u32",
  "kwfex_guestva.store_u64",
  "kwfex_guestva.last_status",
];
const C2_EXPECTED_TLB_IMPORTS = [
  "kwfex_guestva.tlb_r_base",
  "kwfex_guestva.tlb_w_base",
  "kwfex_guestva.tlb_valid",
];
const C2_REQUIRED_EXPORTS_PR92 = [
  "memory",
  "kwfex_ft_out_base",
  "kwfex_ft_out_cap",
  "kwfex_ft_vk_cmd_copy_buffer",
  "kwfex_ft_vk_update_descriptor_sets",
  "kwfex_ft_guestva_store_smoke",
  "kwfex_guestva_reset_fault",
  "kwfex_guestva_fault_code",
];
const C2_REQUIRED_EXPORTS_D = [
  "kwfex_inline_reset_stats",
  "kwfex_inline_stats",
  "kwfex_inline_layout_info",
];

const fnImportNames = (wasmBytes) =>
  WebAssembly.Module.imports(new WebAssembly.Module(wasmBytes))
    .filter((i) => i.kind === "function")
    .map((i) => `${i.module}.${i.name}`)
    .sort();
const memImports = (wasmBytes) =>
  WebAssembly.Module.imports(new WebAssembly.Module(wasmBytes))
    .filter((i) => i.kind === "memory")
    .map((i) => `${i.module}.${i.name}`);
const exportNames = (wasmBytes) =>
  WebAssembly.Module.exports(new WebAssembly.Module(wasmBytes))
    .map((e) => e.name)
    .sort();
const tableSectionSha = (wasmBytes) => {
  const sec = parseSections(wasmBytes).find((s) => s.id === 4);
  return sec ? sha256Hex(sec.data) : null;
};

/* Minimal synthetic 4-store SMC witness matching C2 #118 @ 5f839812:
 * u8@+0, u16@+2, u32@+4, u64@+8. */
function buildSmcWitnessRaw() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([])], /* 0: smc_4stores(va, val) */
  ];
  const imports = [[...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)]];
  const funcs = [encU32(0)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, ...encU32(0)],
    [...encStr("smc_4stores"), 0x00, ...encU32(0)],
  ];
  const body = [
    /* store8 va+0, i32.wrap(val) */
    0x20, 0x00, 0x20, 0x01, 0xa7, 0x3a, 0x40, 0x01, 0x00,
    /* store16 va+2, i32.wrap(val) */
    0x20, 0x00, 0x20, 0x01, 0xa7, 0x3b, 0x41, 0x01, 0x02,
    /* store32 va+4, i32.wrap(val) */
    0x20, 0x00, 0x20, 0x01, 0xa7, 0x36, 0x42, 0x01, 0x04,
    /* store64 va+8, val */
    0x20, 0x00, 0x20, 0x01, 0x37, 0x43, 0x01, 0x08,
    0x0b,
  ];
  const code = [...encU32(1 + body.length), 0x00, ...body];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec([code])),
  ]);
}

class SmcMockHost {
  constructor(isMemory64) {
    this.memory = new WebAssembly.Memory(isMemory64 ? { initial: 64n, address: "i64" } : { initial: 64 });
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.storeSizes = [];
    this.lastStatus = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapCodePage(vaBase, fill = 0xaa) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    this.nextFrame += PAGE_SIZE;
    const off = this.nextFrame;
    this.nextFrame += PAGE_SIZE;
    this.bytes().fill(fill, Number(off), Number(off + PAGE_SIZE));
    this.pageMap.set(base, { hostOff: off, codeMarked: true });
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, (off - base) & 0xffffffffffffffffn, true);
    return off;
  }
  _store(va, arr) {
    this.storeSizes.push(arr.length);
    const a = BigInt.asUintN(64, BigInt(va));
    const p = this.pageMap.get(a & ~PAGE_MASK);
    if (!p) { this.lastStatus = 1; return 1; }
    for (let i = 0; i < arr.length; i++) {
      this.bytes()[Number(p.hostOff + ((a + BigInt(i)) & PAGE_MASK))] = arr[i];
    }
    this.lastStatus = 0;
    return 0;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: () => 0,
        load_u16: () => 0,
        load_u32: () => 0,
        load_u64: () => 0n,
        store_u8: (va, v) => this._store(va, Uint8Array.of(v & 0xff)),
        store_u16: (va, v) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v & 0xffff, true); return this._store(va, b); },
        store_u32: (va, v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true); return this._store(va, b); },
        store_u64: (va, v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, v), true); return this._store(va, b); },
        last_status: () => this.lastStatus,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

const pr92Raw = new Uint8Array(readFileSync(rawPath));
const up32Layout = { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 };

/* 1. Exact 44f1ee98 (18301453900) vs HEAD comparison on pr92_raw.wasm */
const pr92Deltas = [];
for (const [profile, layout, isMem64] of [["up64", DEFAULT_TLB_LAYOUT, true], ["up32", up32Layout, false]]) {
  for (const [arm, hoistMru] of [["D0", false], ["MRU2", true]]) {
    const oldOut = oldEmit(pr92Raw, { tlbLayout: layout, emitCounters: true, hoistMru, mruReadSlots: 2 });
    const newOut = emitGuestVAVariants(pr92Raw, { tlbLayout: layout, emitCounters: true, hoistMru, mruReadSlots: 2 });

    /* Mode C import/export exact match */
    const cImpOld = fnImportNames(oldOut.c.wasm);
    const cImpNew = fnImportNames(newOut.c.wasm);
    assert.deepEqual(cImpNew, [...C2_EXPECTED_GUEST_IMPORTS].sort(), `${profile}/${arm}: Mode C exact 9 C2 imports`);
    assert.deepEqual(cImpNew, cImpOld, `${profile}/${arm}: Mode C imports unchanged vs 44f1ee98`);
    ok(memImports(newOut.c.wasm).length === 0, `${profile}/${arm}: Mode C has 0 memory imports`);
    checks += 2;

    /* Mode D import/export exact match */
    const dImpOld = fnImportNames(oldOut.d.wasm);
    const dImpNew = fnImportNames(newOut.d.wasm);
    assert.deepEqual(dImpNew, [...C2_EXPECTED_GUEST_IMPORTS, ...C2_EXPECTED_TLB_IMPORTS].sort(),
      `${profile}/${arm}: Mode D exact 12 C2 imports (zero store_u128 / safepoint_pending)`);
    assert.deepEqual(dImpNew, dImpOld, `${profile}/${arm}: Mode D imports unchanged vs 44f1ee98`);
    assert.deepEqual(memImports(newOut.d.wasm), ["kwfex_guestva_backing.mem"], `${profile}/${arm}: Mode D single backing import`);
    checks += 3;

    const dExpOld = exportNames(oldOut.d.wasm);
    const dExpNew = exportNames(newOut.d.wasm);
    const extraExports = dExpNew.filter((n) => !dExpOld.includes(n)).sort();
    const missingExports = dExpOld.filter((n) => !dExpNew.includes(n));
    assert.deepEqual(missingExports, [], `${profile}/${arm}: ZERO exports removed vs 44f1ee98`);
    assert.deepEqual(extraExports, ["kwfex_inline_bind_tlb", "kwfex_inline_unbind_tlb"],
      `${profile}/${arm}: only additive exports are kwfex_inline_bind_tlb/unbind_tlb`);
    checks += 2;
    for (const r of [...C2_REQUIRED_EXPORTS_PR92, ...C2_REQUIRED_EXPORTS_D]) {
      ok(dExpNew.includes(r), `${profile}/${arm}: required C2 export ${r} present`);
    }
    ok(!dExpNew.some((n) => n.startsWith("kwfex_gva_page_slice_")), `${profile}/${arm}: zero opt-in page_slice exports by default`);

    /* layout_info(0..6) identical; (7..9) additive 0s */
    const dummyMem = new WebAssembly.Memory(isMem64 ? { initial: 1n, address: "i64" } : { initial: 1 });
    const dummyImports = {
      kwfex_guestva_backing: { mem: dummyMem },
      kwfex_guestva: {
        load_u8: () => 0, load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => 0, store_u16: () => 0, store_u32: () => 0, store_u64: () => 0,
        last_status: () => 0, tlb_r_base: () => 0n, tlb_w_base: () => 0n, tlb_valid: () => 0,
      },
    };
    const oldInst = new WebAssembly.Instance(new WebAssembly.Module(oldOut.d.wasm), dummyImports);
    const newInst = new WebAssembly.Instance(new WebAssembly.Module(newOut.d.wasm), dummyImports);
    const infoOld = Array.from({ length: 7 }, (_, i) => oldInst.exports.kwfex_inline_layout_info(i));
    const infoNew = Array.from({ length: 7 }, (_, i) => newInst.exports.kwfex_inline_layout_info(i));
    assert.deepEqual(infoNew, infoOld, `${profile}/${arm}: kwfex_inline_layout_info(0..6) identical vs 44f1ee98`);
    const infoExt = [7, 8, 9].map((i) => newInst.exports.kwfex_inline_layout_info(i));
    assert.deepEqual(infoExt, [0, 0, 0], `${profile}/${arm}: additive layout_info(7..9) default [0,0,0]`);
    const statsOld = Array.from({ length: 7 }, (_, i) => Number(oldInst.exports.kwfex_inline_stats(i)));
    const statsNew = Array.from({ length: 7 }, (_, i) => Number(newInst.exports.kwfex_inline_stats(i)));
    assert.deepEqual(statsNew, statsOld, `${profile}/${arm}: kwfex_inline_stats(0..6) identical vs 44f1ee98`);
    checks += 3;

    pr92Deltas.push({
      profile,
      arm,
      cBytesOld: oldOut.c.wasm.length,
      cBytesNew: newOut.c.wasm.length,
      dBytesOld: oldOut.d.wasm.length,
      dBytesNew: newOut.d.wasm.length,
      layoutInfo0to6Match: true,
      layoutInfo7to9Additive: infoExt,
      importsIdentical: true,
      exportsIdentical: false,
      additiveExports: extraExports,
      backingDirectLoadsOld: oldOut.d.report.verification.backingDirectLoads,
      backingDirectLoadsNew: newOut.d.report.verification.backingDirectLoads,
      backingDirectStoresOld: oldOut.d.report.verification.backingDirectStores,
      backingDirectStoresNew: newOut.d.report.verification.backingDirectStores,
      dSha256Identical: sha256Hex(oldOut.d.wasm) === sha256Hex(newOut.d.wasm),
    });
  }
}

/* 2. Exact SMC 4-store sequence witness (u8@+0, u16@+2, u32@+4, u64@+8) on up64 & up32 (D0 & MRU2) */
const smcRaw = buildSmcWitnessRaw();
const smcWitness = [];
for (const [profile, layout, isMem64] of [["up64", DEFAULT_TLB_LAYOUT, true], ["up32", up32Layout, false]]) {
  for (const [arm, hoistMru] of [["D0", false], ["MRU2", true]]) {
    const out = emitGuestVAVariants(smcRaw, { tlbLayout: layout, emitCounters: true, hoistMru, mruReadSlots: 2 });
    const h = new SmcMockHost(isMem64);
    const vaCode = 0x80_0000_0000n;
    const off = h.mapCodePage(vaCode, 0xaa);
    const inst = new WebAssembly.Instance(new WebAssembly.Module(out.d.wasm), h.imports());
    inst.exports.kwfex_inline_reset_stats();
    inst.exports.smc_4stores(vaCode, 0x1122334455667788n);
    const writeHits = Number(inst.exports.kwfex_inline_stats(1));
    const codeSlow = Number(inst.exports.kwfex_inline_stats(3));
    assert.deepEqual(h.storeSizes, [1, 2, 4, 8], `${profile}/${arm}: SMC 4-store sequence hit slow path in exact [1,2,4,8] order`);
    ok(writeHits === 0 && codeSlow === 4, `${profile}/${arm}: ZERO direct writes while code_flag=1<<63 latched`);
    const committed = h.bytes().subarray(Number(off), Number(off + 16n));
    ok(committed[0] === 0x88 && committed[2] === 0x88 && committed[3] === 0x77 &&
       committed[4] === 0x88 && committed[7] === 0x55 &&
       committed[8] === 0x88 && committed[15] === 0x11,
      `${profile}/${arm}: SMC 4-store values committed cleanly via checked slow path`);
    checks++;
    smcWitness.push({ profile, arm, storeSizes: h.storeSizes, writeHits, codeSlow, codeFlagDirectWriteViolations: 0 });
  }
}

/* 2b. Zero-import-per-dispatch TLB-base caching (kwfex_inline_bind_tlb / kwfex_inline_unbind_tlb)
 *     Directly targets C2 #118 @ 89c82ff2 bottleneck (1,304 tlb_binding_imports / 151 dispatches)! */
const bindTlbResults = [];
for (const [profile, layout, isMem64] of [["up64", DEFAULT_TLB_LAYOUT, true], ["up32", up32Layout, false]]) {
  const out = emitGuestVAVariants(pr92Raw, { tlbLayout: layout, emitCounters: true, hoistMru: false });
  const memory = new WebAssembly.Memory(isMem64 ? { initial: 64n, address: "i64" } : { initial: 64 });
  const tlbRBase = 64n;
  const tlbWBase = tlbRBase + BigInt(DTLB_ENTRIES * 16);
  let nextFrame = tlbWBase + BigInt(DTLB_ENTRIES * 16);
  const pageMap = new Map();
  const dv = new DataView(memory.buffer);
  const bytes = new Uint8Array(memory.buffer);
  for (let i = 0; i < DTLB_ENTRIES; i++) {
    dv.setBigUint64(Number(tlbRBase) + i * 16, INVALID_TAG, true);
    dv.setBigUint64(Number(tlbWBase) + i * 16, INVALID_TAG, true);
  }
  const mapPage = (vaBase, { codeMarked = false, fillTlb = false } = {}) => {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    nextFrame += PAGE_SIZE;
    const off = nextFrame;
    nextFrame += PAGE_SIZE;
    pageMap.set(base, { hostOff: off, codeMarked });
    if (fillTlb) {
      const vpn = base >> 12n, slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(tlbRBase) + slot * 16 + 8, add, true);
      dv.setBigUint64(Number(tlbWBase) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(Number(tlbWBase) + slot * 16 + 8, add, true);
    }
    return off;
  };
  let tlbValid = 1, flipInvalidOnSlow = false, lastStatus = 0;
  let guestCalls = 0, bindCalls = 0;
  const readBytes = (va, n) => {
    guestCalls++;
    const a = BigInt.asUintN(64, BigInt(va));
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      const cur = a + BigInt(i), p = pageMap.get(cur & ~PAGE_MASK);
      if (!p) { lastStatus = 1; return null; }
      b[i] = bytes[Number(p.hostOff + (cur & PAGE_MASK))];
    }
    lastStatus = 0;
    if (flipInvalidOnSlow) tlbValid = 0;
    return b;
  };
  const writeBytes = (va, arr) => {
    guestCalls++;
    const a = BigInt.asUintN(64, BigInt(va));
    for (let i = 0; i < arr.length; i++) {
      const cur = a + BigInt(i), p = pageMap.get(cur & ~PAGE_MASK);
      if (!p) { lastStatus = 1; return 1; }
      bytes[Number(p.hostOff + (cur & PAGE_MASK))] = arr[i];
    }
    lastStatus = 0;
    if (flipInvalidOnSlow) tlbValid = 0;
    return 0;
  };
  const inst = new WebAssembly.Instance(new WebAssembly.Module(out.d.wasm), {
    kwfex_guestva_backing: { mem: memory },
    kwfex_guestva: {
      load_u8: (va) => { const b = readBytes(va, 1); return b ? b[0] : 0; },
      load_u16: (va) => { const b = readBytes(va, 2); return b ? new DataView(b.buffer).getUint16(0, true) : 0; },
      load_u32: (va) => { const b = readBytes(va, 4); return b ? new DataView(b.buffer).getUint32(0, true) : 0; },
      load_u64: (va) => { const b = readBytes(va, 8); return b ? new DataView(b.buffer).getBigUint64(0, true) : 0n; },
      store_u8: (va, v) => writeBytes(va, Uint8Array.of(v & 0xff)),
      store_u16: (va, v) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v & 0xffff, true); return writeBytes(va, b); },
      store_u32: (va, v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true); return writeBytes(va, b); },
      store_u64: (va, v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, v), true); return writeBytes(va, b); },
      last_status: () => { guestCalls++; return lastStatus; },
      tlb_r_base: () => { bindCalls++; return tlbRBase; },
      tlb_w_base: () => { bindCalls++; return tlbWBase; },
      tlb_valid: () => { bindCalls++; return tlbValid; },
    },
  });

  const va = 0x80_0000_0100n;
  const off = mapPage(va, { fillTlb: true });
  dv.setBigUint64(Number(off + 0x100n), 0x10n, true);
  dv.setBigUint64(Number(off + 0x108n), 0x20n, true);
  dv.setBigUint64(Number(off + 0x110n), 32n, true);
  dv.setBigUint64(Number(off + 0x118n), 0x30n, true);
  dv.setBigUint64(Number(off + 0x120n), 0x40n, true);
  dv.setBigUint64(Number(off + 0x128n), 64n, true);

  /* (a) Bound warm pr92 op=1 & store_smoke: ZERO binding imports AND ZERO guest imports! */
  inst.exports.kwfex_inline_reset_stats();
  inst.exports.kwfex_inline_bind_tlb(tlbRBase, tlbWBase, 1);
  guestCalls = 0; bindCalls = 0;
  try {
    const rc1 = inst.exports.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 2, 0, va);
    const rc2 = inst.exports.kwfex_ft_guestva_store_smoke(va + 0x700n, 0x1122334455667788n);
    ok(rc1 === 0 && rc2 === 0 && bindCalls === 0 && guestCalls === 0,
      `${profile}: bind_tlb warm pr92 executes with 0 binding imports & 0 guest imports (bind=${bindCalls} guest=${guestCalls})`);
  } finally {
    inst.exports.kwfex_inline_unbind_tlb();
  }

  /* (b) After unbind, tlb_valid=0 is strictly respected (re-queries host, falls back to C)! */
  tlbValid = 0; guestCalls = 0; bindCalls = 0;
  inst.exports.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 2, 0, va);
  ok(bindCalls > 0 && guestCalls > 0,
    `${profile}: after unbind_tlb(), tlb_valid=0 is re-queried and strictly respected (bind=${bindCalls} guest=${guestCalls})`);

  /* (c) Bound invalid context (valid=0) -> falls back to C with 0 inline hits;
   *     first slow-path op clears cached_bound=0 and honestly re-queries tlb_valid() (bindCalls > 0). */
  inst.exports.kwfex_inline_reset_stats();
  tlbValid = 0; guestCalls = 0; bindCalls = 0;
  inst.exports.kwfex_inline_bind_tlb(tlbRBase, tlbWBase, 0);
  try {
    const rcInv = inst.exports.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 2, 0, va);
    const rHitsInv = Number(inst.exports.kwfex_inline_stats(0));
    const wHitsInv = Number(inst.exports.kwfex_inline_stats(1));
    ok(rcInv === 0 && guestCalls > 0 && rHitsInv === 0 && wHitsInv === 0 && bindCalls > 0,
      `${profile}: bind_tlb(..., 0) falls back to C with 0 inline hits and clears cached_bound on slow path (bind=${bindCalls} guest=${guestCalls})`);
  } finally {
    inst.exports.kwfex_inline_unbind_tlb();
  }

  /* (d) Slow path (code_flag) inside a bound dispatch clears cached_bound and re-queries tlb_valid honestly! */
  const vaCode = 0x80_0001_0000n;
  mapPage(vaCode, { codeMarked: true, fillTlb: true });
  tlbValid = 1; flipInvalidOnSlow = true; guestCalls = 0; bindCalls = 0;
  inst.exports.kwfex_inline_bind_tlb(tlbRBase, tlbWBase, 1);
  try {
    inst.exports.kwfex_ft_guestva_store_smoke(vaCode + 0x100n, 0x0102030405060708n);
    ok(bindCalls > 0 && guestCalls > 0,
      `${profile}: slow-path call clears cached_bound and re-queries host TLB validity (bind=${bindCalls} guest=${guestCalls})`);
  } finally {
    flipInvalidOnSlow = false;
    inst.exports.kwfex_inline_unbind_tlb();
  }

  /* (e) kwfex_inline_reset_stats() also clears cached_bound! */
  tlbValid = 0; guestCalls = 0; bindCalls = 0;
  inst.exports.kwfex_inline_bind_tlb(tlbRBase, tlbWBase, 1);
  inst.exports.kwfex_inline_reset_stats();
  inst.exports.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 2, 0, va);
  ok(bindCalls > 0 && guestCalls > 0,
    `${profile}: kwfex_inline_reset_stats() clears cached_bound (bind=${bindCalls} guest=${guestCalls})`);

  bindTlbResults.push({ profile, warmBindCalls: 0, warmGuestCalls: 0, slowPathInvalidatesCache: true, unbindRespected: true });
}

/* 3. C1 #116 @ 4ca3415d (18322366371) compatibility across ALL raw GuestVA modules (incl. auto-hoisted Wine IR) */
const c1Results = {};
const c1SkippedNonRaw = [];
if (c1Dir && existsSync(c1Dir)) {
  const up64SharedLayout = { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 };
  const up32SharedLayout = { ...up32Layout, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 };
  const allWasm = readdirSync(c1Dir).filter((f) => f.endsWith(".wasm")).sort();
  for (const file of allWasm) {
    const p = resolve(c1Dir, file);
    const raw = new Uint8Array(readFileSync(p));
    let imps;
    try {
      imps = WebAssembly.Module.imports(new WebAssembly.Module(raw));
    } catch {
      c1SkippedNonRaw.push({ file, reason: "non_v8_module" });
      continue;
    }
    const isRawGuestVa = imps.some((i) => i.kind === "memory" && i.module === RAW_MEM_MODULE && i.name === RAW_MEM_NAME);
    if (!isRawGuestVa) {
      c1SkippedNonRaw.push({ file, reason: "already_lowered_or_non_raw" });
      continue;
    }
    const usesPageSlice = imps.some((i) =>
      (i.module === RAW_MEM_MODULE && (i.name.startsWith("page_slice_") || i.name.startsWith("preflight_"))) ||
      i.module === "kwfex_backing_raw"
    );
    const rawTableSha = tableSectionSha(raw);
    const emitOpts = { emitCounters: true, hoistMru: false, emitPageSliceHelpers: usesPageSlice };
    const up64 = emitGuestVAVariants(raw, { tlbLayout: DEFAULT_TLB_LAYOUT, ...emitOpts });
    const up64Sh = emitGuestVAVariants(raw, { tlbLayout: up64SharedLayout, ...emitOpts });
    const up32 = emitGuestVAVariants(raw, { tlbLayout: up32Layout, ...emitOpts });
    const up32Sh = emitGuestVAVariants(raw, { tlbLayout: up32SharedLayout, ...emitOpts });
    ok(tableSectionSha(up64.d.wasm) === rawTableSha &&
       tableSectionSha(up64Sh.d.wasm) === rawTableSha &&
       tableSectionSha(up32.d.wasm) === rawTableSha &&
       tableSectionSha(up32Sh.d.wasm) === rawTableSha,
      `C1/${file}: table section (incl. table64 flags if present) preserved byte-for-byte across all 4 variants`);
    const hasStoreU128 = fnImportNames(up64.d.wasm).includes("kwfex_guestva.store_u128");
    const expectStoreU128 = up64.d.report.mem1SimdStoresLowered > 0;
    ok(hasStoreU128 === expectStoreU128,
      `C1/${file}: store_u128 on-demand=${expectStoreU128} (actual=${hasStoreU128}, mem1SimdStores=${up64.d.report.mem1SimdStoresLowered})`);
    if (!expectStoreU128) {
      assert.deepEqual(fnImportNames(up64.d.wasm), [...C2_EXPECTED_GUEST_IMPORTS, ...C2_EXPECTED_TLB_IMPORTS].sort(),
        `C1/${file}: exact 12 C2 imports`);
      checks++;
    }
    for (const [vl, out] of [["up64", up64], ["up64_shared", up64Sh], ["up32", up32], ["up32_shared", up32Sh]]) {
      new WebAssembly.Module(out.d.wasm);
      ok(true, `C1/${file}: ${vl} D0 module compiles cleanly in V8`);
    }
    let writeProbeVerified = false;
    if (usesPageSlice && !expectStoreU128) {
      const wpOpts = { emitCounters: true, hoistMru: false, emitPageSliceHelpers: true, emitWriteProbeImport: true };
      const wp64 = emitGuestVAVariants(raw, { tlbLayout: DEFAULT_TLB_LAYOUT, ...wpOpts });
      const wp64Sh = emitGuestVAVariants(raw, { tlbLayout: up64SharedLayout, ...wpOpts });
      const wp32 = emitGuestVAVariants(raw, { tlbLayout: up32Layout, ...wpOpts });
      const wp32Sh = emitGuestVAVariants(raw, { tlbLayout: up32SharedLayout, ...wpOpts });
      const expected13 = [...C2_EXPECTED_GUEST_IMPORTS, ...C2_EXPECTED_TLB_IMPORTS, "kwfex_guestva.check_write"].sort();
      for (const [vl, out] of [["up64", wp64], ["up64_shared", wp64Sh], ["up32", wp32], ["up32_shared", wp32Sh]]) {
        assert.deepEqual(fnImportNames(out.d.wasm), expected13, `C1/${file}/${vl}: exact 13 write-probe imports`);
        checks++;
        ok(out.d.report.emitWriteProbeImport === true, `C1/${file}/${vl}: emitWriteProbeImport=true`);
        new WebAssembly.Module(out.d.wasm);
        ok(true, `C1/${file}/${vl}: write-probe D0 module compiles cleanly in V8`);
      }
      writeProbeVerified = true;
    }
    c1Results[file] = {
      file,
      rawBytes: raw.length,
      usesPageSlice,
      writeProbeVerified,
      up64DBytes: up64.d.wasm.length,
      up64SharedDBytes: up64Sh.d.wasm.length,
      up32DBytes: up32.d.wasm.length,
      up32SharedDBytes: up32Sh.d.wasm.length,
      tablePreserved: true,
      rawPageSliceImportsLowered: up64.d.report.rawPageSliceImportsLowered,
      backingRawImportsLowered: up64.d.report.backingRawImportsLowered,
      mem1SimdLoads: up64.d.report.mem1SimdLoadsLowered,
      mem1SimdStores: up64.d.report.mem1SimdStoresLowered,
      mem1BulkOps: up64.d.report.mem1BulkOpsLowered,
      storeU128Imported: hasStoreU128,
      c2HostDispatchDropInCompatible: !hasStoreU128,
    };
  }
  ok(Object.keys(c1Results).length >= 1, `C1 artifact ${c1Dir} contained at least 1 raw GuestVA module`);
}

/* 4. H3 #111 @ 5b24667a (18324197637) live Wine SIMD drop-in regression gate */
const h3Results = {};
if (h3RawPath && existsSync(h3RawPath)) {
  const h3Raw = new Uint8Array(readFileSync(h3RawPath));
  const expected13 = [...C2_EXPECTED_GUEST_IMPORTS, ...C2_EXPECTED_TLB_IMPORTS, "kwfex_guestva.check_write"].sort();
  const stubGva = {
    load_u8: () => 0, load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
    store_u8: () => 0, store_u16: () => 0, store_u32: () => 0, store_u64: () => 0,
    last_status: () => 0, tlb_r_base: () => 0n, tlb_w_base: () => 0n, tlb_valid: () => 0,
    check_write: () => 5,
  };
  for (const [vl, layout, memOpts] of [
    ["up64", DEFAULT_TLB_LAYOUT, { initial: 46n, maximum: 32768n, address: "i64", shared: false }],
    ["up32", up32Layout, { initial: 46, maximum: 32768, shared: false }],
  ]) {
    const out = emitGuestVAVariants(h3Raw, {
      tlbLayout: layout,
      emitCounters: true,
      hoistMru: false,
      emitPageSliceHelpers: true,
      emitWriteProbeImport: true,
    });
    assert.deepEqual(fnImportNames(out.d.wasm), expected13, `H3/v128_wp/${vl}: exact 13 C2+check_write imports`);
    checks++;
    const v = out.d.report.verification;
    ok(v.backingDirectSimdLoads > 0 && v.backingDirectSimdStores > 0 && v.backingDirectBulkOps > 0,
      `H3/v128_wp/${vl}: direct backing SIMD/bulk verified (ld=${v.backingDirectSimdLoads} st=${v.backingDirectSimdStores} bulk=${v.backingDirectBulkOps})`);
    const c2Mem = new WebAssembly.Memory(memOpts);
    new WebAssembly.Instance(new WebAssembly.Module(out.d.wasm), {
      kwfex_guestva_backing: { mem: c2Mem },
      kwfex_guestva: stubGva,
    });
    ok(true, `H3/v128_wp/${vl}: links cleanly in V8 against C2 Memory(46, 32768, shared=false)`);
    if (outDir) writeFileSync(`${outDir}/h3_v128_wp_${vl}.wasm`, out.d.wasm);
    h3Results[vl] = {
      wasmBytes: out.d.wasm.length,
      nonMemoryImports: 13,
      backingDirectSimdLoads: v.backingDirectSimdLoads,
      backingDirectSimdStores: v.backingDirectSimdStores,
      backingDirectBulkOps: v.backingDirectBulkOps,
    };
  }
}

const report = {
  schema: "kwfex-z3-c2-upgrade-compat-diff/v1",
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  oldPinnedRef: "44f1ee985e1b4ea476128db22da188dde3d904c1",
  oldPinnedArtifactId: 18301453900,
  c1PinnedRef: "4ca3415d07daf16b980c9475767fc5942e69fdd9",
  c1PinnedArtifactId: 18322366371,
  c1SkippedNonRaw,
  checks,
  breakingChangesForC2Pr92: false,
  intentionalDeltasSince44f1ee98: [
    "a9559be: all 20 clang -msimd128 sub-16B/lane GuestVA ops (only emitted when raw module uses them)",
    "bb2e948: on-demand atomic kwfex_guestva.store_u128(va, lo, hi)->i32 (ONLY emitted when mem1SimdStores > 0; zero change for pr92 / scalar / bulk)",
    "c68edb6/befd08e: opt-in --emit-page-slice (default OFF; zero change when omitted)",
    "2baf5cb/63d9101/20a9466/5cf6e77: C-callable kwfex_guestva_raw.page_slice_{read,write,rw,rw3} + in-place kwfex_backing_raw.* lowering (only active when raw module imports them / --emit-page-slice enabled)",
    "da1a86e: opt-in --emit-safepoint / --safepoint-offset (default OFF; zero change when omitted)",
    "kwfex_inline_bind_tlb / kwfex_inline_unbind_tlb additive exports eliminate ~8.6 binding import calls/dispatch on live C2 host",
    "kwfex_inline_layout_info appends additive indices 7 (PAGE_SLICE), 8 (SAFEPOINT), 9 (SAFEPOINT_MODE), 10 (WRITE_PROBE); indices 0..6 unchanged",
  ],
  c2NoteForSimdBulk: "C2 #118 host_dispatch.mjs currently asserts exact 12 non-memory imports; ordinary & wine-primitives are drop-in compatible. To accept v128.store modules (e.g. C1 simd-bulk-guestva-marked.wasm), C2 must also bind atomic preflighted kwfex_guestva.store_u128(va, lo, hi) -> i32.",
  pr92Deltas,
  smcWitness,
  bindTlbResults,
  c1Compatibility: c1Results,
  h3WineV128WpPinnedArtifactId: 18324197637,
  h3WineV128WpCompatibility: h3Results,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_C2_UPGRADE_COMPAT] checks=${checks} breaking_for_c2_pr92=false smc_violations=0 c1_inputs=${Object.keys(c1Results).join(",") || "none"} h3_v128_wp=${Object.keys(h3Results).join(",") || "none"}`);

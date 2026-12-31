#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * End-to-end verification of Z3 #115 generic inline paged FastMem (D) + checked
 * slow path (C) emitter against pinned C1 #116 (b596d620, artifact 18298883939)
 * LLVM-compiled ordinary-C marked Wasm (guestva-marked.wasm).
 *
 * Strictly labeled: generated_code_and_mock_tlb_parity_only (liveLinuxIntegration: false).
 * Zero C1 source copied into Z3; consumes the binary artifact read-only.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inPath = opt("--input");
const outDir = opt("--out-dir") ?? ".";
const reportOut = opt("--report");
if (!inPath) throw new Error("usage: test_c1_frontend_parity.mjs --input guestva-marked.wasm [--out-dir dir] [--report json]");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 0x8000000000000000n;
const ST_OK = 0, ST_UNMAPPED = 1, ST_PROT = 2, ST_OVERFLOW = 3, ST_COW_RO = 4;

const sha256 = (b) => createHash("sha256").update(b).digest("hex");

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
  mapPage(vaBase, { read = true, write = true, cowRo = false, codeMarked = false } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    this.nextHostFrame += PAGE_SIZE; /* noncontiguous gap page! */
    const hostOff = this.nextHostFrame;
    this.nextHostFrame += PAGE_SIZE;
    this.pageMap.set(base, { hostOff, read, write, cowRo, codeMarked });
    return hostOff;
  }
  markCodePage(vaBase) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    const p = this.pageMap.get(base);
    p.codeMarked = true;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
    this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, (p.hostOff - base) & 0xffffffffffffffffn, true);
  }
  fillTlb(base, writing) {
    const p = this.pageMap.get(base);
    if (!p) return;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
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
      const cur = BigInt(va) + BigInt(i);
      const p = this.pageMap.get(cur & ~PAGE_MASK);
      this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))] = buf[i];
    }
  }
  readGuestBytes(va, len) {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = BigInt(va) + BigInt(i);
      const p = this.pageMap.get(cur & ~PAGE_MASK);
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
      last_status: () => { this.cCalls.status++; return this.lastStatus; },
    };
    if (!includeTlb) return { kwfex_guestva: gva };
    gva.tlb_r_base = () => this.tlbRBase;
    gva.tlb_w_base = () => this.tlbWBase;
    gva.tlb_valid = () => this.tlbValid;
    return { kwfex_guestva: gva, [this.backingModule]: { [this.backingName]: this.memory } };
  }
}

const rawBytes = new Uint8Array(readFileSync(inPath));
const rawSha = sha256(rawBytes);

const up32Layout = { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 };
const up32SharedLayout = {
  ...up32Layout,
  backing_import_module: "env",
  backing_import_name: "memory",
  backing_shared: true,
  backing_min_pages: 0,
  backing_max_pages: 65536,
};
const up64SharedLayout = {
  ...DEFAULT_TLB_LAYOUT,
  backing_import_module: "env",
  backing_import_name: "memory",
  backing_shared: true,
  backing_min_pages: 0,
  backing_max_pages: 65536,
};

const outUp64 = emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true });
const outUp32 = emitGuestVAVariants(rawBytes, { tlbLayout: up32Layout, emitCounters: true });
const outUp64Mru = emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, hoistMru: true });
const outUp32Mru = emitGuestVAVariants(rawBytes, { tlbLayout: up32Layout, emitCounters: true, hoistMru: true });
const outUp32SharedMru = emitGuestVAVariants(rawBytes, { tlbLayout: up32SharedLayout, emitCounters: true, hoistMru: true });
const outUp64Shared = emitGuestVAVariants(rawBytes, { tlbLayout: up64SharedLayout, emitCounters: true });
const outUp64SharedMru = emitGuestVAVariants(rawBytes, { tlbLayout: up64SharedLayout, emitCounters: true, hoistMru: true });

writeFileSync(`${outDir}/c1_mode_c.wasm`, outUp64.c.wasm);
writeFileSync(`${outDir}/c1_mode_d_up64.wasm`, outUp64.d.wasm);
writeFileSync(`${outDir}/c1_mode_d_up32.wasm`, outUp32.d.wasm);
writeFileSync(`${outDir}/c1_mode_d_up64_mru.wasm`, outUp64Mru.d.wasm);
writeFileSync(`${outDir}/c1_mode_d_up32_mru.wasm`, outUp32Mru.d.wasm);
writeFileSync(`${outDir}/c1_mode_d_up32_shared_mru.wasm`, outUp32SharedMru.d.wasm);
writeFileSync(`${outDir}/c1_mode_d_up64_shared.wasm`, outUp64Shared.d.wasm);
writeFileSync(`${outDir}/c1_mode_d_up64_shared_mru.wasm`, outUp64SharedMru.d.wasm);

const statsVec = (inst) => ({
  inline_read_hits: Number(inst.exports.kwfex_inline_stats(0)),
  inline_write_hits: Number(inst.exports.kwfex_inline_stats(1)),
  slow_path_fills: Number(inst.exports.kwfex_inline_stats(2)),
  code_page_slow_writes: Number(inst.exports.kwfex_inline_stats(3)),
  cross_page_slow_ops: Number(inst.exports.kwfex_inline_stats(4)),
  overflow_faults: Number(inst.exports.kwfex_inline_stats(5)),
  mru_hits: Number(inst.exports.kwfex_inline_stats(6)),
});

function setupCase(host, inst, { allocate = true } = {}) {
  const vaRoot = 0x80_0000_0000n;
  const vaNext = 0x80_0000_0020n;
  const vaNested = 0x80_0000_0040n;
  if (allocate) host.mapPage(vaRoot);
  const b0 = new Uint8Array(24);
  new DataView(b0.buffer).setBigUint64(0, vaNext, true);
  host.writeGuestBytes(vaRoot, b0);
  const b1 = new Uint8Array(24);
  const dv1 = new DataView(b1.buffer);
  dv1.setUint8(8, 0xfd); // signed -3
  dv1.setUint16(10, 0x1234, true);
  dv1.setUint32(12, 0x00112233, true);
  dv1.setBigUint64(16, 0x0102030405060708n, true);
  host.writeGuestBytes(vaNext, b1);
  host.writeGuestBytes(vaNested + 16n, Uint8Array.of(0x77));

  /* Private memory is memory64 (2 pages = 128 KiB); place ctx struct at offset 256. */
  const pmDv = new DataView(inst.exports.memory.buffer);
  pmDv.setBigUint64(256, vaNested, true);
  pmDv.setBigUint64(264, 16n, true);
  return { vaRoot, vaNext, vaNested, privCtx: 256n };
}

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };

const hostC = new MockKwemuHost({ isMemory64: true });
const instC = new WebAssembly.Instance(new WebAssembly.Module(outUp64.c.wasm), hostC.imports(false));
const ctxC = setupCase(hostC, instC);
const retC = instC.exports.kwfex_guestva_frontend_case(ctxC.vaRoot, ctxC.privCtx, 1);
const snapC = Buffer.from(hostC.readGuestBytes(ctxC.vaRoot, 128));

const variants = [
  ["up64", outUp64.d, { isMemory64: true }],
  ["up32", outUp32.d, { isMemory64: false }],
  ["up64_mru", outUp64Mru.d, { isMemory64: true }],
  ["up32_mru", outUp32Mru.d, { isMemory64: false }],
  ["up32_shared_mru", outUp32SharedMru.d, { isMemory64: false, shared: true, maxPages: 65536, backingModule: "env", backingName: "memory" }],
];
const results = {};
for (const [label, v, hostOpts] of variants) {
  const hostD = new MockKwemuHost(hostOpts);
  const instD = new WebAssembly.Instance(new WebAssembly.Module(v.wasm), hostD.imports(true));
  const ctxD = setupCase(hostD, instD);

  /* Cold run: exact parity with Mode C! */
  const retCold = instD.exports.kwfex_guestva_frontend_case(ctxD.vaRoot, ctxD.privCtx, 1);
  const snapCold = Buffer.from(hostD.readGuestBytes(ctxD.vaRoot, 128));
  ok(retCold === retC, `${label}: cold return parity C=${retC} D=${retCold}`);
  ok(snapCold.equals(snapC), `${label}: cold guest memory byte-exact parity with C`);
  ok(instD.exports.kwfex_inline_layout_info(0) === 1 && instD.exports.kwfex_inline_layout_info(1) === 0,
    `${label}: privateMemIdx=1, backingMemIdx=0`);

  /* Reseed the SAME mapped frame (keeps TLB warm!) & rerun warm with 0 C imports! */
  setupCase(hostD, instD, { allocate: false });
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  const retWarm = instD.exports.kwfex_guestva_frontend_case(ctxD.vaRoot, ctxD.privCtx, 1);
  const warmStats = statsVec(instD);
  ok(retWarm === retC, `${label}: warm return parity C=${retC} D=${retWarm}`);
  ok(warmStats.inline_read_hits >= 5 && warmStats.inline_write_hits >= 2 &&
     hostD.cCalls.loads === 0 && hostD.cCalls.stores === 0,
    `${label}: warm C1 frontend case hits inline D with 0 C imports (got ${JSON.stringify({ warmStats, cCalls: hostD.cCalls })})`);
  if (label.endsWith("_mru")) {
    ok(warmStats.mru_hits >= 4,
      `${label}: pure GuestVA leaf calls MUST preserve MRU (got mru_hits=${warmStats.mru_hits}, stats=${JSON.stringify(warmStats)})`);
  }

  /* Verify code_flag safety on C1-emitted store! */
  setupCase(hostD, instD, { allocate: false });
  hostD.markCodePage(ctxD.vaRoot);
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  instD.exports.kwfex_guestva_frontend_case(ctxD.vaRoot, ctxD.privCtx, 1);
  const codeStats = statsVec(instD);
  ok(codeStats.inline_write_hits === 0 && codeStats.code_page_slow_writes >= 2 && hostD.cCalls.stores >= 2,
    `${label}: code-marked C1 stores MUST miss inline D and call C`);

  results[label] = { ret: String(retWarm), warmStats, wasmBytes: v.wasm.length, directLoads: v.report.verification.backingDirectLoads, directStores: v.report.verification.backingDirectStores };
}

const report = {
  schema: "kwfex-z3-c1-frontend-parity/v1",
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  c1InputSha256: rawSha,
  checks,
  modeCRet: String(retC),
  modeCBytes: outUp64.c.wasm.length,
  up64SharedValidatedBytes: outUp64Shared.d.wasm.length,
  up64SharedMruValidatedBytes: outUp64SharedMru.d.wasm.length,
  variants: results,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_C1_FRONTEND_PARITY] checks=${checks} c1_sha=${rawSha.slice(0, 12)} up64_r=${results.up64.warmStats.inline_read_hits} up64_w=${results.up64.warmStats.inline_write_hits} up64_mru=${results.up64_mru.warmStats.mru_hits} up32_mru=${results.up32_mru.warmStats.mru_hits} up32_sh_mru=${results.up32_shared_mru.warmStats.mru_hits}`);

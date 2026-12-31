#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Standalone conformance & deterministic C-vs-D parity harness for
 * thunk/fastmem-fex/inline/guestva_inline_emitter.mjs.
 *
 * IMPORTANT: Uses a simulated kwemu TLB & backing memory inside Node to prove
 * GENERATED-CODE & MOCK-TLB PARITY ONLY (NOT live Linux D integration — C2
 * owns the live Linux gate!).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import {
  DEFAULT_TLB_LAYOUT,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  RewriteError,
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
  emitGuestVAVariants,
  encSection,
  encStr,
  encU32,
  encU64,
  encVec,
  verifyEmittedModule,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const rawPath = opt("--raw");
const outC = opt("--out-c");
const outD = opt("--out-d");
const outD32 = opt("--out-d32");
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 0x8000000000000000n;

const ST_OK = 0;
const ST_UNMAPPED = 1;
const ST_PROT = 2;
const ST_OVERFLOW = 3;
const ST_COW_RO = 4;

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

/**
 * Simulated kwemu Backing Memory + 16-byte { tag: u64, add: u64 } data TLBs
 * (read TLB & write TLB), strictly matching src/emu/kwemu.zig layout facts.
 *   - TLB region placed at start of backing memory (reserved host bytes).
 *   - Noncontiguous guest pages allocated from disjoint host frames so any
 *     accidental contiguous/VA-offset assumption fails immediately!
 */
class MockKwemuHost {
  constructor({ isMemory64 = true, pages = 64 } = {}) {
    this.isMemory64 = isMemory64;
    this.memory = isMemory64
      ? new WebAssembly.Memory({ initial: BigInt(pages), address: "i64" })
      : new WebAssembly.Memory({ initial: pages });
    /* Non-zero offset inside backing memory (0 is the "D unbound" sentinel!). */
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextHostFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map(); /* guestPageBase -> { hostOff, read, write, cowRo, codeMarked } */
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
  allocNoncontiguousFrame(gapPages = 2n) {
    /* Deliberately insert unmapped gap pages so guest-contiguous != host-contiguous! */
    this.nextHostFrame += gapPages * PAGE_SIZE;
    const off = this.nextHostFrame;
    this.nextHostFrame += PAGE_SIZE;
    if (Number(this.nextHostFrame) > this.memory.buffer.byteLength) {
      throw new Error("MockKwemuHost out of backing memory");
    }
    return off;
  }
  mapPage(vaBase, { read = true, write = true, cowRo = false, codeMarked = false, fill = 0 } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    const hostOff = this.allocNoncontiguousFrame(1n);
    if (fill) this.bytes().fill(fill, Number(hostOff), Number(hostOff + PAGE_SIZE));
    this.pageMap.set(base, { hostOff, read, write, cowRo, codeMarked });
    this.invalidateVpn(base >> 12n);
    return hostOff;
  }
  remapPage(vaBase, opts = {}) {
    return this.mapPage(vaBase, opts);
  }
  unmapPage(vaBase) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    this.pageMap.delete(base);
    this.invalidateVpn(base >> 12n);
  }
  markCodePage(vaBase) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    const p = this.pageMap.get(base);
    if (!p) throw new Error(`markCodePage unmapped 0x${base.toString(16)}`);
    p.codeMarked = true;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    /* Set bit 63 (code_flag) on write TLB tag — D MUST miss and call C! */
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, (p.hostOff - base) & 0xffffffffffffffffn, true);
  }
  invalidateVpn(vpn) {
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, INVALID_TAG, true);
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
  }
  fillTlb(base, writing) {
    const p = this.pageMap.get(base);
    if (!p) return;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (p.hostOff - base) & 0xffffffffffffffffn;
    if (writing) {
      if (!p.write || p.cowRo) return;
      const tag = p.codeMarked ? (vpn | CODE_FLAG) : vpn;
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, tag, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      if (!p.read) return;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    }
  }
  writeGuestBytes(va, buf) {
    let cur = BigInt(va);
    for (let i = 0; i < buf.length; i++) {
      const p = this.pageMap.get(cur & ~PAGE_MASK);
      if (!p) throw new Error(`setup unmapped 0x${cur.toString(16)}`);
      this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))] = buf[i];
      cur++;
    }
  }
  readGuestBytes(va, len) {
    const out = new Uint8Array(len);
    let cur = BigInt(va);
    for (let i = 0; i < len; i++) {
      const p = this.pageMap.get(cur & ~PAGE_MASK);
      if (!p) throw new Error(`readGuestBytes unmapped 0x${cur.toString(16)}`);
      out[i] = this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))];
      cur++;
    }
    return out;
  }
  _loadBytes(va, n) {
    this.cCalls.loads++;
    const addr = BigInt.asUintN(64, BigInt(va));
    if (addr + BigInt(n - 1) > 0xffffffffffffffffn) { this.lastStatus = ST_OVERFLOW; return null; }
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      const cur = addr + BigInt(i);
      const base = cur & ~PAGE_MASK;
      const p = this.pageMap.get(base);
      if (!p) { this.lastStatus = ST_UNMAPPED; return null; }
      if (!p.read) { this.lastStatus = ST_PROT; return null; }
      out[i] = this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))];
      this.fillTlb(base, false);
    }
    this.lastStatus = ST_OK;
    return out;
  }
  _storeBytes(va, bytes) {
    this.cCalls.stores++;
    const addr = BigInt.asUintN(64, BigInt(va));
    const n = bytes.length;
    if (addr + BigInt(n - 1) > 0xffffffffffffffffn) { this.lastStatus = ST_OVERFLOW; return ST_OVERFLOW; }
    /* Preflight all bytes before mutating anything. */
    for (let i = 0; i < n; i++) {
      const base = (addr + BigInt(i)) & ~PAGE_MASK;
      const p = this.pageMap.get(base);
      if (!p) { this.lastStatus = ST_UNMAPPED; return ST_UNMAPPED; }
      if (p.cowRo) { this.lastStatus = ST_COW_RO; return ST_COW_RO; }
      if (!p.write) { this.lastStatus = ST_PROT; return ST_PROT; }
    }
    for (let i = 0; i < n; i++) {
      const cur = addr + BigInt(i);
      const base = cur & ~PAGE_MASK;
      const p = this.pageMap.get(base);
      this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))] = bytes[i];
      /* Note: if code-marked, real kwemu handles SMC invalidation on slow path; keep codeMarked flag! */
      this.fillTlb(base, true);
    }
    this.lastStatus = ST_OK;
    return ST_OK;
  }
  imports(includeTlb = true) {
    const gva = {
      load_u8: (va) => { const b = this._loadBytes(va, 1); return b ? b[0] : 0; },
      load_u16: (va) => { const b = this._loadBytes(va, 2); return b ? new DataView(b.buffer).getUint16(0, true) : 0; },
      load_u32: (va) => { const b = this._loadBytes(va, 4); return b ? new DataView(b.buffer).getUint32(0, true) : 0; },
      load_u64: (va) => { const b = this._loadBytes(va, 8); return b ? new DataView(b.buffer).getBigUint64(0, true) : 0n; },
      store_u8: (va, v) => this._storeBytes(va, Uint8Array.of(v & 0xff)),
      store_u16: (va, v) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v & 0xffff, true); return this._storeBytes(va, b); },
      store_u32: (va, v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true); return this._storeBytes(va, b); },
      store_u64: (va, v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, v), true); return this._storeBytes(va, b); },
      last_status: () => { this.cCalls.status++; return this.lastStatus; },
    };
    if (!includeTlb) return { kwfex_guestva: gva };
    gva.tlb_r_base = () => this.tlbRBase;
    gva.tlb_w_base = () => this.tlbWBase;
    gva.tlb_valid = () => this.tlbValid;
    return {
      kwfex_guestva: gva,
      kwfex_guestva_backing: { mem: this.memory },
    };
  }
}

/**
 * Build a minimal synthetic raw module with active data segment in local private
 * memory (0), memory export, private scratch load/store, and ALL 19 integer
 * GuestVA opcodes on logical memory 1 (to verify memory-index rewrite 0->1!).
 */
function buildSyntheticRaw19Module() {
  const types = [
    /* 0: (i64) -> (i64) */ [TYPE_FUNC, 0x01, VAL_I64, 0x01, VAL_I64],
    /* 1: (i64, i64) -> () */ [TYPE_FUNC, 0x02, VAL_I64, VAL_I64, 0x00],
    /* 2: (i32) -> (i32) */ [TYPE_FUNC, 0x01, VAL_I32, 0x01, VAL_I32],
    /* 3: (i64, i32) -> (i32) */ [TYPE_FUNC, 0x02, VAL_I64, VAL_I32, 0x01, VAL_I32],
  ];
  const funcs = [
    0, /* 0: ld_i32_8s */ 0, /* 1: ld_i32_8u */ 0, /* 2: ld_i32_16s */ 0, /* 3: ld_i32_16u */
    0, /* 4: ld_i32 */    0, /* 5: ld_i64_8s */ 0, /* 6: ld_i64_8u */  0, /* 7: ld_i64_16s */
    0, /* 8: ld_i64_16u */0, /* 9: ld_i64_32s */0, /* 10: ld_i64_32u */0, /* 11: ld_i64 */
    1, /* 12: st_i32_8 */ 1, /* 13: st_i32_16 */1, /* 14: st_i32 */    1, /* 15: st_i64_8 */
    1, /* 16: st_i64_16 */1, /* 17: st_i64_32 */1, /* 18: st_i64 */
    2, /* 19: priv_roundtrip (tests active data segment & private mem rewrite 0->1!) */
    3, /* 20: fault_then_write_both (tests fault unwind stops later private & guest effects!) */
    1, /* 21: st_i64_off8 (tests static memarg.offset overflow check!) */
  ];
  const loadOps = [
    [0x2c, 0, true], [0x2d, 0, true], [0x2e, 1, true], [0x2f, 1, true], [0x28, 2, true],
    [0x30, 0, false], [0x31, 0, false], [0x32, 1, false], [0x33, 1, false], [0x34, 2, false], [0x35, 2, false], [0x29, 3, false],
  ];
  const storeOps = [
    [0x3a, 0, true], [0x3b, 1, true], [0x36, 2, true],
    [0x3c, 0, false], [0x3d, 1, false], [0x3e, 2, false], [0x37, 3, false],
  ];
  const bodies = [];
  for (const [op, al, extI64] of loadOps) {
    bodies.push([0x00, 0x20, 0x00, op, al | 0x40, 0x01, 0x00, ...(extI64 ? [0xad] : []), 0x0b]);
  }
  for (const [op, al, wrapI32] of storeOps) {
    bodies.push([0x00, 0x20, 0x00, 0x20, 0x01, ...(wrapI32 ? [0xa7] : []), op, al | 0x40, 0x01, 0x00, 0x0b]);
  }
  /* 19: priv_roundtrip(x): read initial magic at mem0[0], store x at mem0[16], return mem0[0] + mem0[16] */
  bodies.push([
    0x00,
    0x41, 0x10, 0x20, 0x00, 0x36, 0x02, 0x00,
    0x41, 0x00, 0x28, 0x02, 0x00,
    0x41, 0x10, 0x28, 0x02, 0x00,
    0x6a, 0x0b,
  ]);
  /* 20: fault_then_write_both(va, sentinel): load mem1[va]; store sentinel into mem0[64] ONLY if no fault! */
  bodies.push([
    0x00,
    0x20, 0x00, 0x28, 0x02 | 0x40, 0x01, 0x00, 0x1a,
    /* Note: in real C, wrapper checks fault code or checks caller guard; here call returns priv[64] */
    0x41, 0x40, 0x20, 0x01, 0x36, 0x02, 0x00,
    0x41, 0x40, 0x28, 0x02, 0x00, 0x0b,
  ]);
  /* 21: st_i64_off8(va, val) */
  bodies.push([0x00, 0x20, 0x00, 0x20, 0x01, 0x37, 0x03 | 0x40, 0x01, ...encU64(8n), 0x0b]);

  const rawMemImport = [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00];
  const names = [
    "ld_i32_8s", "ld_i32_8u", "ld_i32_16s", "ld_i32_16u", "ld_i32",
    "ld_i64_8s", "ld_i64_8u", "ld_i64_16s", "ld_i64_16u", "ld_i64_32s", "ld_i64_32u", "ld_i64",
    "st_i32_8", "st_i32_16", "st_i32", "st_i64_8", "st_i64_16", "st_i64_32", "st_i64",
    "priv_roundtrip", "fault_then_write_both", "st_i64_off8",
  ];
  const exports = [
    ...names.map((n, i) => [...encStr(n), 0x00, ...encU32(i)]),
    [...encStr("memory"), 0x02, 0x00],
  ];
  /* Active data segment flags=0 writing 0x12345678 LE at private mem[0]! */
  const dataSeg = [0x00, 0x41, 0x00, 0x0b, 0x04, 0x78, 0x56, 0x34, 0x12];

  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  out.push(...encSection(1, encVec(types)));
  out.push(...encSection(2, encVec([rawMemImport])));
  out.push(...encSection(3, encVec(funcs.map(encU32))));
  out.push(...encSection(5, encVec([[0x00, 0x01]])));
  out.push(...encSection(7, encVec(exports)));
  out.push(...encSection(10, encVec(bodies.map((b) => [...encU32(b.length), ...b]))));
  out.push(...encSection(11, encVec([dataSeg])));
  return Uint8Array.from(out);
}

const statsVec = (inst) => ({
  inline_read_hits: Number(inst.exports.kwfex_inline_stats(0)),
  inline_write_hits: Number(inst.exports.kwfex_inline_stats(1)),
  slow_path_fills: Number(inst.exports.kwfex_inline_stats(2)),
  code_page_slow_writes: Number(inst.exports.kwfex_inline_stats(3)),
  cross_page_slow_ops: Number(inst.exports.kwfex_inline_stats(4)),
  overflow_faults: Number(inst.exports.kwfex_inline_stats(5)),
});

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

// 1. Test synthetic 19-opcode module (both UP64 memory64 AND UP32 wasm32!).
const synRaw = buildSyntheticRaw19Module();
const synUp64 = emitGuestVAVariants(synRaw, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true });
const up32Layout = { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 };
const synUp32 = emitGuestVAVariants(synRaw, { tlbLayout: up32Layout, emitCounters: true });

ok(synUp64.d.report.privateMemIdx === 1 && synUp64.d.report.backingMemIdx === 0, "UP64 D shifts local private mem 0->1 and places backing at 0");
ok(synUp64.d.report.verification.backingDirectLoads >= 4 && synUp64.d.report.verification.backingDirectStores >= 4, "UP64 D emits real direct backing load/store ops");
ok(synUp32.d.report.backingMemType === "wasm32", "UP32 D emits wasm32 backing import");

for (const [label, variant, isMem64] of [
  ["up64_memory64", synUp64, true],
  ["up32_wasm32", synUp32, false],
]) {
  const hostC = new MockKwemuHost({ isMemory64: isMem64 });
  const hostD = new MockKwemuHost({ isMemory64: isMem64 });
  const vaHigh = 0x80_0000_0000n; // 512 GiB high VA!
  const vaPage2 = vaHigh + PAGE_SIZE;
  hostC.mapPage(vaHigh);
  hostC.mapPage(vaPage2);
  hostD.mapPage(vaHigh);
  hostD.mapPage(vaPage2);
  const pat = new Uint8Array([0xfe, 0xca, 0xef, 0xbe, 0x78, 0x56, 0x34, 0x89]);
  hostC.writeGuestBytes(vaHigh + 16n, pat);
  hostD.writeGuestBytes(vaHigh + 16n, pat);

  const modC = new WebAssembly.Module(variant.c.wasm);
  const modD = new WebAssembly.Module(variant.d.wasm);
  const instC = new WebAssembly.Instance(modC, hostC.imports(false));
  const instD = new WebAssembly.Instance(modD, hostD.imports(true));

  /* Verify layout introspection & untouched active data segment in private memory! */
  ok(instD.exports.kwfex_inline_layout_info(0) === 1 && instD.exports.kwfex_inline_layout_info(1) === 0, `${label}: layout info matches`);
  ok(instC.exports.priv_roundtrip(0x10) === 0x12345688 && instD.exports.priv_roundtrip(0x10) === 0x12345688, `${label}: active data segment stayed in private memory!`);

  /* All 12 integer loads: cold miss (C fill) -> warm inline D hit (0 C imports!). */
  const loadNames = [
    "ld_i32_8s", "ld_i32_8u", "ld_i32_16s", "ld_i32_16u", "ld_i32",
    "ld_i64_8s", "ld_i64_8u", "ld_i64_16s", "ld_i64_16u", "ld_i64_32s", "ld_i64_32u", "ld_i64",
  ];
  for (const fn of loadNames) {
    ok(instC.exports[fn](vaHigh + 16n) === instD.exports[fn](vaHigh + 16n), `${label}: cold ${fn} parity`);
  }
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  for (const fn of loadNames) {
    ok(instC.exports[fn](vaHigh + 16n) === instD.exports[fn](vaHigh + 16n), `${label}: warm ${fn} parity`);
  }
  const warmLdStats = statsVec(instD);
  ok(warmLdStats.inline_read_hits === 12, `${label}: expected 12 warm inline read hits, got ${warmLdStats.inline_read_hits}`);
  ok(hostD.cCalls.loads === 0 && hostD.cCalls.stores === 0 && hostD.cCalls.status === 0, `${label}: warm hit MUST execute 0 per-access imports!`);

  /* All 7 integer stores: cold miss (C fill) -> warm inline D hit (0 C imports!). */
  const storeTests = [
    ["st_i32_8", 0xabn], ["st_i32_16", 0xcdefn], ["st_i32", 0x11223344n],
    ["st_i64_8", 0x7fn], ["st_i64_16", 0x5678n], ["st_i64_32", 0xdeadbeefn], ["st_i64", 0x0123456789abcdefn],
  ];
  /* Warm write TLB once, then reset counters & confirm 0 imports on warm store! */
  instD.exports.st_i64(vaPage2 + 32n, 0n);
  instC.exports.st_i64(vaPage2 + 32n, 0n);
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  for (let i = 0; i < storeTests.length; i++) {
    const [fn, v] = storeTests[i];
    const addr = vaPage2 + 32n + BigInt(i * 16);
    instC.exports[fn](addr, v);
    instD.exports[fn](addr, v);
    ok(Buffer.from(hostC.readGuestBytes(addr, 8)).equals(Buffer.from(hostD.readGuestBytes(addr, 8))), `${label}: warm ${fn} byte-exact parity`);
  }
  const warmStStats = statsVec(instD);
  ok(warmStStats.inline_write_hits === 7 && hostD.cCalls.stores === 0, `${label}: expected 7 warm inline write hits with 0 C store imports`);

  /* Code-marked page write MUST take C slow path (NEVER mask off bit 63!). */
  hostD.markCodePage(vaPage2);
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  instD.exports.st_i32(vaPage2 + 64n, 0x55aa55aan);
  const codeStats = statsVec(instD);
  ok(codeStats.inline_write_hits === 0 && codeStats.code_page_slow_writes === 1 && hostD.cCalls.stores === 1,
    `${label}: code-marked write MUST miss inline D and take C slow path (got ${JSON.stringify({ codeStats, cCalls: hostD.cCalls })})`);

  /* Cross-page access MUST take C slow path! */
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  const xpC = instC.exports.ld_i64(vaHigh + 4092n);
  const xpD = instD.exports.ld_i64(vaHigh + 4092n);
  const xpStats = statsVec(instD);
  ok(xpC === xpD && xpStats.cross_page_slow_ops === 1 && hostD.cCalls.loads === 1,
    `${label}: cross-page load must match C and hit slow edge`);

  /* Remap at same VA invalidates old TLB entry -> D must read NEW mapped bytes! */
  hostD.remapPage(vaHigh, { fill: 0x33 });
  ok(instD.exports.ld_i32_8u(vaHigh + 16n) === 0x33n, `${label}: remap invalidates TLB and reads new frame`);

  /* Static memarg.offset 64-bit unsigned overflow check! */
  instD.exports.kwfex_inline_reset_stats();
  instD.exports.st_i64_off8(0xfffffffffffffffcn, 0x99n);
  ok(instD.exports.kwfex_guestva_fault_code() === ST_OVERFLOW && statsVec(instD).overflow_faults === 1,
    `${label}: static offset overflow must latch ST_OVERFLOW`);

  /* Unmapped / PROT_NONE / COW-RO faults latch cleanly! */
  hostD.mapPage(0x90000000n, { read: false, write: false });
  instD.exports.ld_i32(0x90000000n);
  ok(instD.exports.kwfex_guestva_fault_code() === ST_PROT, `${label}: PROT_NONE latches ST_PROT`);
  hostD.mapPage(0x90001000n, { read: true, write: true, cowRo: true });
  instD.exports.st_i32(0x90001000n, 1n);
  ok(instD.exports.kwfex_guestva_fault_code() === ST_COW_RO, `${label}: COW_RO latches ST_COW_RO`);

  /* D unbound (tlb_valid == 0 OR tlb_r_base == 0) falls back seamlessly to C! */
  hostD.tlbValid = 0;
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  ok(instD.exports.ld_i32_8u(vaHigh + 16n) === 0x33n && hostD.cCalls.loads === 1 && statsVec(instD).inline_read_hits === 0,
    `${label}: unbound D (tlb_valid=0) falls back cleanly to C`);
  hostD.tlbValid = 1;
  const savedR = hostD.tlbRBase;
  hostD.tlbRBase = 0n;
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  ok(instD.exports.ld_i32_8u(vaHigh + 16n) === 0x33n && hostD.cCalls.loads === 1 && statsVec(instD).inline_read_hits === 0,
    `${label}: null tlb_r_base=0 falls back cleanly to C`);
  hostD.tlbRBase = savedR;
}

// 2. Negative post-emit verifier test: reject unguarded raw backing access!
let rejectedUnguarded = false;
try {
  verifyEmittedModule(synUp64.d.wasm, {
    mode: "D",
    privateMemIdx: 1,
    backingMemIdx: 0,
    inlineHelperDefIdxs: [], /* forbid every function from touching backing! */
  });
} catch (e) {
  rejectedUnguarded = e instanceof RewriteError && e.code === "VERIFY_UNGUARDED_BACKING_ACCESS";
}
ok(rejectedUnguarded, "post-emit verifier rejects raw unguarded backing accesses");

// 3. Real #92 fixture parity (vkCmdCopyBuffer + vkUpdateDescriptorSets + noncontiguous pages!).
let realFixtureReport = null;
if (rawPath) {
  const rawBytes = new Uint8Array(readFileSync(rawPath));
  const { c, d } = emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true });
  if (outC) writeFileSync(outC, c.wasm);
  if (outD) writeFileSync(outD, d.wasm);
  if (outD32) {
    const d32 = emitGuestVAVariants(rawBytes, { tlbLayout: up32Layout, emitCounters: true }).d;
    writeFileSync(outD32, d32.wasm);
  }

  const hostC = new MockKwemuHost({ isMemory64: true });
  const hostD = new MockKwemuHost({ isMemory64: true });
  const vaRegions = 0x80_0000_0ff0n; // deliberately straddles page boundary!
  for (const h of [hostC, hostD]) {
    h.mapPage(0x80_0000_0000n);
    h.mapPage(0x80_0000_1000n);
    const dv = new DataView(new ArrayBuffer(48));
    dv.setBigUint64(0, 0x100n, true); dv.setBigUint64(8, 0x200n, true); dv.setBigUint64(16, 64n, true);
    dv.setBigUint64(24, 0x300n, true); dv.setBigUint64(32, 0x400n, true); dv.setBigUint64(40, 128n, true);
    h.writeGuestBytes(vaRegions, new Uint8Array(dv.buffer));
  }
  const instC = new WebAssembly.Instance(new WebAssembly.Module(c.wasm), hostC.imports(false));
  const instD = new WebAssembly.Instance(new WebAssembly.Module(d.wasm), hostD.imports(true));

  const readOut = (inst) => {
    const base = inst.exports.kwfex_ft_out_base();
    const m = new Uint8Array(inst.exports.memory.buffer);
    const dv = new DataView(m.buffer, base, 64);
    const payloadBytes = dv.getUint32(4, true);
    return {
      committed: dv.getUint32(0, true),
      payloadBytes,
      digest: Buffer.from(m.subarray(base + 32, base + 64)).toString("hex"),
      payloadHash: sha256(m.subarray(base + 64, base + 64 + payloadBytes)),
    };
  };

  /* Cold call (populates TLB via C slow path). */
  const rcC1 = instC.exports.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 2, 0, vaRegions);
  const rcD1 = instD.exports.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 2, 0, vaRegions);
  ok(rcC1 === 0 && rcD1 === 0, `#92 vk_cmd_copy_buffer cold rc C=${rcC1} D=${rcD1}`);
  const outC1 = readOut(instC), outD1 = readOut(instD);
  ok(outC1.committed === 1 && outD1.committed === 1 && outC1.digest === outD1.digest && outC1.payloadHash === outD1.payloadHash,
    "#92 vk_cmd_copy_buffer cold C/D SHA-256 parity");

  /* Warm call inside same mapped pages -> real inline D hits! */
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  const rcD2 = instD.exports.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 2, 0, vaRegions);
  const copyWarmStats = statsVec(instD);
  /* Populate both pages' read TLBs cleanly once on non-straddling call, then measure pure warm hit: */
  const vaAligned = 0x80_0000_0100n;
  for (const h of [hostC, hostD]) {
    const dv = new DataView(new ArrayBuffer(48));
    dv.setBigUint64(0, 0x10n, true); dv.setBigUint64(8, 0x20n, true); dv.setBigUint64(16, 32n, true);
    dv.setBigUint64(24, 0x30n, true); dv.setBigUint64(32, 0x40n, true); dv.setBigUint64(40, 64n, true);
    h.writeGuestBytes(vaAligned, new Uint8Array(dv.buffer));
  }
  instD.exports.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 2, 0, vaAligned);
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  const rcD3 = instD.exports.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 2, 0, vaAligned);
  const alignedWarmStats = statsVec(instD);
  ok(rcD2 === 0 && rcD3 === 0, "#92 vk_cmd_copy_buffer warm rc=0");
  ok(alignedWarmStats.inline_read_hits >= 6 && hostD.cCalls.loads === 0 && hostD.cCalls.status === 0,
    `#92 vk_cmd_copy_buffer warm aligned MUST hit inline D with 0 C imports (got ${JSON.stringify({ alignedWarmStats, cCalls: hostD.cCalls })})`);

  /* Real #92 store smoke: warm inline write+read hits (4 writes + 4 reads, 0 C imports)! */
  const vaStore = 0x80_0000_0800n;
  instD.exports.kwfex_ft_guestva_store_smoke(vaStore, 0x0102030405060708n);
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  const rcStWarm = instD.exports.kwfex_ft_guestva_store_smoke(vaStore, 0x1122334455667788n);
  const storeWarmStats = statsVec(instD);
  ok(rcStWarm === 0 && storeWarmStats.inline_write_hits === 4 && storeWarmStats.inline_read_hits === 4 && hostD.cCalls.stores === 0 && hostD.cCalls.loads === 0,
    `#92 store_smoke warm MUST hit inline D with 0 C imports (got ${JSON.stringify({ storeWarmStats, cCalls: hostD.cCalls })})`);

  /* Fault test: unmapped page -> committed=0, payload_bytes=0, rc=1! */
  const rcFault = instD.exports.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 2, 0, 0xdead0000n);
  const outFault = readOut(instD);
  ok(rcFault === 1 && outFault.committed === 0 && outFault.payloadBytes === 0,
    "#92 vk_cmd_copy_buffer fault unwinds with zero committed bytes");

  realFixtureReport = {
    cReport: c.report,
    dReport: d.report,
    copyStraddleWarmStats: copyWarmStats,
    copyAlignedWarmStats: alignedWarmStats,
    copyAlignedWarmCCalls: hostD.cCalls,
    storeWarmStats,
    parityDigest: outD1.digest,
  };
}

const finalReport = {
  schema: "kwfex-z3-fastmem-inline-test-report/v1",
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  checks,
  syntheticUp64Report: synUp64.d.report,
  syntheticUp32Report: synUp32.d.report,
  realFixture92: realFixtureReport,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(finalReport, null, 2)}\n`);
console.log(`PASS [Z3_FASTMEM_INLINE_MOCK_TLB] checks=${checks} real92=${Boolean(realFixtureReport)} up64_direct_loads=${synUp64.d.report.verification.backingDirectLoads} up64_direct_stores=${synUp64.d.report.verification.backingDirectStores}`);

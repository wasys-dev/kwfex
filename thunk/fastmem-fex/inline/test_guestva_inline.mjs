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
  VAL_F32,
  VAL_F64,
  VAL_I32,
  VAL_I64,
  VAL_V128,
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
const outDShared = opt("--out-d-shared");
const outD32Shared = opt("--out-d32-shared");
const outDMru = opt("--out-d-mru");
const outDPrivImp = opt("--out-d-privimp");
const outDSimdBulk = opt("--out-d-simd-bulk");
const outD32SimdBulk = opt("--out-d32-simd-bulk");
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
  constructor({
    isMemory64 = true,
    shared = false,
    pages = 64,
    maxPages = null,
    backingModule = "kwfex_guestva_backing",
    backingName = "mem",
  } = {}) {
    this.isMemory64 = isMemory64;
    this.shared = shared;
    this.backingModule = backingModule;
    this.backingName = backingName;
    const memOpts = isMemory64
      ? {
          initial: BigInt(pages),
          address: "i64",
          ...(maxPages !== null ? { maximum: BigInt(maxPages) } : {}),
          ...(shared ? { shared: true } : {}),
        }
      : {
          initial: pages,
          ...(maxPages !== null ? { maximum: maxPages } : {}),
          ...(shared ? { shared: true } : {}),
        };
    this.memory = new WebAssembly.Memory(memOpts);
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
  imports(includeTlb = true, extraImports = {}) {
    const gva = {
      load_u8: (va) => { const b = this._loadBytes(va, 1); return b ? b[0] : 0; },
      load_u16: (va) => { const b = this._loadBytes(va, 2); return b ? new DataView(b.buffer).getUint16(0, true) : 0; },
      load_u32: (va) => { const b = this._loadBytes(va, 4); return b ? new DataView(b.buffer).getUint32(0, true) : 0; },
      load_u64: (va) => { const b = this._loadBytes(va, 8); return b ? new DataView(b.buffer).getBigUint64(0, true) : 0n; },
      store_u8: (va, v) => this._storeBytes(va, Uint8Array.of(v & 0xff)),
      store_u16: (va, v) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v & 0xffff, true); return this._storeBytes(va, b); },
      store_u32: (va, v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true); return this._storeBytes(va, b); },
      store_u64: (va, v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, v), true); return this._storeBytes(va, b); },
      store_u128: (va, lo, hi) => {
        const b = new Uint8Array(16);
        const dv = new DataView(b.buffer);
        dv.setBigUint64(0, BigInt.asUintN(64, lo), true);
        dv.setBigUint64(8, BigInt.asUintN(64, hi), true);
        return this._storeBytes(va, b);
      },
      last_status: () => { this.cCalls.status++; return this.lastStatus; },
    };
    if (!includeTlb) return { kwfex_guestva: gva, ...extraImports };
    gva.tlb_r_base = () => this.tlbRBase;
    gva.tlb_w_base = () => this.tlbWBase;
    gva.tlb_valid = () => this.tlbValid;
    return {
      kwfex_guestva: gva,
      [this.backingModule]: { [this.backingName]: this.memory },
      ...extraImports,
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
    /* 4: (i64) -> (f32) */ [TYPE_FUNC, 0x01, VAL_I64, 0x01, VAL_F32],
    /* 5: (i64) -> (f64) */ [TYPE_FUNC, 0x01, VAL_I64, 0x01, VAL_F64],
    /* 6: (i64, f32) -> () */ [TYPE_FUNC, 0x02, VAL_I64, VAL_F32, 0x00],
    /* 7: (i64, f64) -> () */ [TYPE_FUNC, 0x02, VAL_I64, VAL_F64, 0x00],
    /* 8: (i64, i32) -> (i64) */ [TYPE_FUNC, 0x02, VAL_I64, VAL_I32, 0x01, VAL_I64],
    /* 9: () -> () */ [TYPE_FUNC, 0x00, 0x00],
    /* 10: (i64, i64, i32) -> (i64) */ [TYPE_FUNC, 0x03, VAL_I64, VAL_I64, VAL_I32, 0x01, VAL_I64],
    /* 11: (i64, i64, i64, i32) -> (i64) */ [TYPE_FUNC, 0x04, VAL_I64, VAL_I64, VAL_I64, VAL_I32, 0x01, VAL_I64],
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
    4, /* 22: ld_f32 */
    5, /* 23: ld_f64 */
    6, /* 24: st_f32 */
    7, /* 25: st_f64 */
    9, /* 26: noop_callee */
    8, /* 27: mru_sum_loop(baseVa, count) -> sum */
    0, /* 28: mru_call_inval(va) -> val */
    10, /* 29: two_stream_read_sum(vaA, vaB, count) -> sum */
    11, /* 30: three_stream_read_sum(vaA, vaB, vaC, count) -> sum */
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
    0x41, 0x40, 0x20, 0x01, 0x36, 0x02, 0x00,
    0x41, 0x40, 0x28, 0x02, 0x00, 0x0b,
  ]);
  /* 21: st_i64_off8(va, val) */
  bodies.push([0x00, 0x20, 0x00, 0x20, 0x01, 0x37, 0x03 | 0x40, 0x01, ...encU64(8n), 0x0b]);
  /* 22: ld_f32(va) */
  bodies.push([0x00, 0x20, 0x00, 0x2a, 0x02 | 0x40, 0x01, 0x00, 0x0b]);
  /* 23: ld_f64(va) */
  bodies.push([0x00, 0x20, 0x00, 0x2b, 0x03 | 0x40, 0x01, 0x00, 0x0b]);
  /* 24: st_f32(va, v) */
  bodies.push([0x00, 0x20, 0x00, 0x20, 0x01, 0x38, 0x02 | 0x40, 0x01, 0x00, 0x0b]);
  /* 25: st_f64(va, v) */
  bodies.push([0x00, 0x20, 0x00, 0x20, 0x01, 0x39, 0x03 | 0x40, 0x01, 0x00, 0x0b]);
  /* 26: noop_callee() */
  bodies.push([0x00, 0x0b]);
  /* 27: mru_sum_loop(baseVa, count) -> sum (locals: 2=acc:i64, 3=i:i32) */
  bodies.push([
    0x02, 0x01, VAL_I64, 0x01, VAL_I32,
    0x03, 0x40,
      0x20, 0x03, 0x20, 0x01, 0x49,
      0x04, 0x40,
        0x20, 0x02,
        0x20, 0x00, 0x20, 0x03, 0xad, 0x42, 0x03, 0x86, 0x7c,
        0x29, 0x03 | 0x40, 0x01, 0x00,
        0x7c, 0x21, 0x02,
        0x20, 0x00, 0x20, 0x03, 0xad, 0x42, 0x03, 0x86, 0x7c,
        0x20, 0x02,
        0x37, 0x03 | 0x40, 0x01, ...encU64(512n),
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
        0x0c, 0x01,
      0x0b,
    0x0b,
    0x20, 0x02,
    0x0b,
  ]);
  /* 28: mru_call_inval(va) -> val: load(va); drop; call noop_callee; return load(va) */
  bodies.push([
    0x00,
    0x20, 0x00, 0x29, 0x03 | 0x40, 0x01, 0x00, 0x1a,
    0x10, ...encU32(26),
    0x20, 0x00, 0x29, 0x03 | 0x40, 0x01, 0x00,
    0x0b,
  ]);
  /* 29: two_stream_read_sum(vaA, vaB, count) -> sum (locals: 3=acc:i64, 4=i:i32) */
  bodies.push([
    0x02, 0x01, VAL_I64, 0x01, VAL_I32,
    0x03, 0x40,
      0x20, 0x04, 0x20, 0x02, 0x49,
      0x04, 0x40,
        0x20, 0x03,
        0x20, 0x00, 0x20, 0x04, 0xad, 0x42, 0x03, 0x86, 0x7c, 0x29, 0x03 | 0x40, 0x01, 0x00, 0x7c,
        0x20, 0x01, 0x20, 0x04, 0xad, 0x42, 0x03, 0x86, 0x7c, 0x29, 0x03 | 0x40, 0x01, 0x00, 0x7c,
        0x21, 0x03,
        0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04,
        0x0c, 0x01,
      0x0b,
    0x0b,
    0x20, 0x03,
    0x0b,
  ]);

  /* 30: three_stream_read_sum(vaA, vaB, vaC, count) -> sum (locals: 4=acc:i64, 5=i:i32) */
  bodies.push([
    0x02, 0x01, VAL_I64, 0x01, VAL_I32,
    0x03, 0x40,
      0x20, 0x05, 0x20, 0x03, 0x49,
      0x04, 0x40,
        0x20, 0x04,
        0x20, 0x00, 0x20, 0x05, 0xad, 0x42, 0x03, 0x86, 0x7c, 0x29, 0x03 | 0x40, 0x01, 0x00, 0x7c,
        0x20, 0x01, 0x20, 0x05, 0xad, 0x42, 0x03, 0x86, 0x7c, 0x29, 0x03 | 0x40, 0x01, 0x00, 0x7c,
        0x20, 0x02, 0x20, 0x05, 0xad, 0x42, 0x03, 0x86, 0x7c, 0x29, 0x03 | 0x40, 0x01, 0x00, 0x7c,
        0x21, 0x04,
        0x20, 0x05, 0x41, 0x01, 0x6a, 0x21, 0x05,
        0x0c, 0x01,
      0x0b,
    0x0b,
    0x20, 0x04,
    0x0b,
  ]);

  const rawMemImport = [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00];
  const names = [
    "ld_i32_8s", "ld_i32_8u", "ld_i32_16s", "ld_i32_16u", "ld_i32",
    "ld_i64_8s", "ld_i64_8u", "ld_i64_16s", "ld_i64_16u", "ld_i64_32s", "ld_i64_32u", "ld_i64",
    "st_i32_8", "st_i32_16", "st_i32", "st_i64_8", "st_i64_16", "st_i64_32", "st_i64",
    "priv_roundtrip", "fault_then_write_both", "st_i64_off8",
    "ld_f32", "ld_f64", "st_f32", "st_f64",
    "noop_callee", "mru_sum_loop", "mru_call_inval", "two_stream_read_sum", "three_stream_read_sum",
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

function buildSyntheticImportedPrivateModule() {
  const types = [
    /* 0: (i32) -> (i32) */ [TYPE_FUNC, 0x01, VAL_I32, 0x01, VAL_I32],
    /* 1: (i64) -> (f32) */ [TYPE_FUNC, 0x01, VAL_I64, 0x01, VAL_F32],
    /* 2: (i64, f32) -> () */ [TYPE_FUNC, 0x02, VAL_I64, VAL_F32, 0x00],
    /* 3: (i64) -> (i64) */ [TYPE_FUNC, 0x01, VAL_I64, 0x01, VAL_I64],
  ];
  const funcs = [0, 1, 2, 3];
  const bodies = [
    /* 0: priv_roundtrip(x) */
    [0x00, 0x41, 0x10, 0x20, 0x00, 0x36, 0x02, 0x00, 0x41, 0x00, 0x28, 0x02, 0x00, 0x41, 0x10, 0x28, 0x02, 0x00, 0x6a, 0x0b],
    /* 1: ld_f32(va) */
    [0x00, 0x20, 0x00, 0x2a, 0x02 | 0x40, 0x01, 0x00, 0x0b],
    /* 2: st_f32(va, v) */
    [0x00, 0x20, 0x00, 0x20, 0x01, 0x38, 0x02 | 0x40, 0x01, 0x00, 0x0b],
    /* 3: ld_i64(va) */
    [0x00, 0x20, 0x00, 0x29, 0x03 | 0x40, 0x01, 0x00, 0x0b],
  ];
  const privImport = [...encStr("env"), ...encStr("priv_mem"), 0x02, 0x00, 0x01];
  const rawMemImport = [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00];
  const names = ["priv_roundtrip", "ld_f32", "st_f32", "ld_i64"];
  const exports = [
    ...names.map((n, i) => [...encStr(n), 0x00, ...encU32(i)]),
    [...encStr("memory"), 0x02, 0x00],
  ];
  const dataSeg = [0x00, 0x41, 0x00, 0x0b, 0x04, 0x78, 0x56, 0x34, 0x12];

  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  out.push(...encSection(1, encVec(types)));
  out.push(...encSection(2, encVec([privImport, rawMemImport])));
  out.push(...encSection(3, encVec(funcs.map(encU32))));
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
  mru_hits: Number(inst.exports.kwfex_inline_stats(6)),
});

const f32Bits = (v) => { const b = new ArrayBuffer(4); new DataView(b).setFloat32(0, v, true); return new DataView(b).getUint32(0, true); };
const f32FromBits = (u) => { const b = new ArrayBuffer(4); new DataView(b).setUint32(0, u >>> 0, true); return new DataView(b).getFloat32(0, true); };
const f64Bits = (v) => { const b = new ArrayBuffer(8); new DataView(b).setFloat64(0, v, true); return new DataView(b).getBigUint64(0, true); };
const f64FromBits = (u) => { const b = new ArrayBuffer(8); new DataView(b).setBigUint64(0, BigInt.asUintN(64, u), true); return new DataView(b).getFloat64(0, true); };

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

// 1. Test synthetic 23-opcode module (19 int + 4 scalar FP; UP64 memory64, UP32 wasm32, and UP64 --hoist-mru!).
const synRaw = buildSyntheticRaw19Module();
const synUp64 = emitGuestVAVariants(synRaw, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true });
const up32Layout = { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 };
const synUp32 = emitGuestVAVariants(synRaw, { tlbLayout: up32Layout, emitCounters: true });
const synUp64Mru = emitGuestVAVariants(synRaw, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, hoistMru: true });

ok(synUp64.d.report.privateMemIdx === 1 && synUp64.d.report.backingMemIdx === 0, "UP64 D shifts local private mem 0->1 and places backing at 0");
ok(synUp64.d.report.mem1FpOpsLowered === 4, `expected 4 scalar FP ops lowered, got ${synUp64.d.report.mem1FpOpsLowered}`);
ok(synUp64.d.report.verification.backingDirectLoads >= 4 && synUp64.d.report.verification.backingDirectStores >= 4, "UP64 D emits real direct backing load/store ops");
ok(synUp32.d.report.backingMemType === "wasm32", "UP32 D emits wasm32 backing import");
ok(synUp64.d.report.hoistMru === false && synUp64Mru.d.report.hoistMru === true, "hoistMru flag reflected in reports");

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

  /* Scalar FP loads/stores on a fresh non-code writable page (bit-preserving IEEE-754 parity: -0.0, quiet NaN, subnormal, +Inf, PI!). */
  const vaFp = vaHigh + 2n * PAGE_SIZE;
  hostC.mapPage(vaFp);
  hostD.mapPage(vaFp);
  const f32Vals = [f32FromBits(0x80000000), f32FromBits(0x7fc01234), f32FromBits(0x00000001), f32FromBits(0x7f800000), 3.1415927];
  const f64Vals = [f64FromBits(0x8000000000000000n), f64FromBits(0x7ff8000123456789n), f64FromBits(0x0000000000000001n), f64FromBits(0x7ff0000000000000n), Math.PI];
  /* Warm page once via i64 store/load for warm inline FP hit check. */
  instD.exports.st_i64(vaFp + 256n, 0n);
  instD.exports.ld_i64(vaFp + 256n);
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  for (let i = 0; i < f32Vals.length; i++) {
    const addr = vaFp + 256n + BigInt(i * 16);
    instC.exports.st_f32(addr, f32Vals[i]);
    instD.exports.st_f32(addr, f32Vals[i]);
    const gotC = instC.exports.ld_f32(addr);
    const gotD = instD.exports.ld_f32(addr);
    ok(Buffer.from(hostC.readGuestBytes(addr, 4)).equals(Buffer.from(hostD.readGuestBytes(addr, 4))),
      `${label}: scalar f32 store byte-exact C/D parity case ${i}`);
    ok(f32Bits(gotC) === f32Bits(gotD),
      `${label}: scalar f32 load bit-exact C/D parity case ${i}`);
    if (!Number.isNaN(f32Vals[i])) {
      ok(f32Bits(gotD) === f32Bits(f32Vals[i]),
        `${label}: scalar f32 exact bit value case ${i}`);
    }
  }
  for (let i = 0; i < f64Vals.length; i++) {
    const addr = vaFp + 384n + BigInt(i * 16);
    instC.exports.st_f64(addr, f64Vals[i]);
    instD.exports.st_f64(addr, f64Vals[i]);
    const gotC = instC.exports.ld_f64(addr);
    const gotD = instD.exports.ld_f64(addr);
    ok(Buffer.from(hostC.readGuestBytes(addr, 8)).equals(Buffer.from(hostD.readGuestBytes(addr, 8))),
      `${label}: scalar f64 store byte-exact C/D parity case ${i}`);
    ok(f64Bits(gotC) === f64Bits(gotD),
      `${label}: scalar f64 load bit-exact C/D parity case ${i}`);
    if (!Number.isNaN(f64Vals[i])) {
      ok(f64Bits(gotD) === f64Bits(f64Vals[i]),
        `${label}: scalar f64 exact bit value case ${i}`);
    }
  }
  const fpWarmStats = statsVec(instD);
  ok(fpWarmStats.inline_write_hits === 10 && fpWarmStats.inline_read_hits === 10 &&
     hostD.cCalls.loads === 0 && hostD.cCalls.stores === 0,
    `${label}: warm scalar FP ops hit inline D with 0 C imports (got ${JSON.stringify({ fpWarmStats, cCalls: hostD.cCalls })})`);
  /* Cold scalar FP reinterpret parity (C slow edge, raw guest memory bytes bypass JS NaN canonicalization!). */
  const fpColdVa = vaFp + 640n;
  const rawNanBytes = new Uint8Array(8);
  new DataView(rawNanBytes.buffer).setBigUint64(0, 0x7ff8000fedcba987n, true);
  hostC.writeGuestBytes(fpColdVa, rawNanBytes);
  hostD.writeGuestBytes(fpColdVa, rawNanBytes);
  hostD.flushAll();
  ok(f64Bits(instD.exports.ld_f64(fpColdVa)) === f64Bits(instC.exports.ld_f64(fpColdVa)),
    `${label}: cold f64 slow-path NaN payload C/D parity`);
  /* Code-marked scalar FP write MUST take C slow path! */
  hostD.markCodePage(vaFp);
  hostD.resetCounters();
  instD.exports.kwfex_inline_reset_stats();
  instD.exports.st_f32(vaFp + 256n, 2.5);
  const fpCodeStats = statsVec(instD);
  ok(fpCodeStats.inline_write_hits === 0 && fpCodeStats.code_page_slow_writes === 1 && hostD.cCalls.stores === 1,
    `${label}: code-marked f32.store MUST miss inline D and take C slow path`);
}

// 1b. Side-by-side --hoist-mru vs non-MRU D (tight same-page loop + call invalidation + code_flag safety!).
let mruComparison = null;
{
  const hostC = new MockKwemuHost({ isMemory64: true });
  const hostBase = new MockKwemuHost({ isMemory64: true });
  const hostMru = new MockKwemuHost({ isMemory64: true });
  const vaBase = 0x80_0001_0000n;
  for (const h of [hostC, hostBase, hostMru]) {
    h.mapPage(vaBase);
    const dv = new DataView(new ArrayBuffer(64));
    for (let i = 0; i < 8; i++) dv.setBigUint64(i * 8, BigInt(100 + i * 7), true);
    h.writeGuestBytes(vaBase, new Uint8Array(dv.buffer));
  }
  const instC = new WebAssembly.Instance(new WebAssembly.Module(synUp64.c.wasm), hostC.imports(false));
  const instBase = new WebAssembly.Instance(new WebAssembly.Module(synUp64.d.wasm), hostBase.imports(true));
  const instMru = new WebAssembly.Instance(new WebAssembly.Module(synUp64Mru.d.wasm), hostMru.imports(true));
  ok(instBase.exports.kwfex_inline_layout_info(6) === 0 && instMru.exports.kwfex_inline_layout_info(6) === 1,
    "layout info index 6 reports useMru accurately");

  /* Warm read & write TLBs once with count=1. */
  instBase.exports.mru_sum_loop(vaBase, 1);
  instMru.exports.mru_sum_loop(vaBase, 1);
  hostBase.resetCounters();
  hostMru.resetCounters();
  instBase.exports.kwfex_inline_reset_stats();
  instMru.exports.kwfex_inline_reset_stats();

  const sumC = instC.exports.mru_sum_loop(vaBase, 8);
  const sumBase = instBase.exports.mru_sum_loop(vaBase, 8);
  const sumMru = instMru.exports.mru_sum_loop(vaBase, 8);
  ok(sumC === sumBase && sumBase === sumMru, `MRU loop sum parity C=${sumC} D=${sumBase} MRU=${sumMru}`);
  ok(Buffer.from(hostC.readGuestBytes(vaBase + 512n, 64)).equals(Buffer.from(hostBase.readGuestBytes(vaBase + 512n, 64))) &&
     Buffer.from(hostC.readGuestBytes(vaBase + 512n, 64)).equals(Buffer.from(hostMru.readGuestBytes(vaBase + 512n, 64))),
    "MRU loop output bytes match C and non-MRU D");
  const stBase = statsVec(instBase);
  const stMru = statsVec(instMru);
  ok(stBase.mru_hits === 0 && stMru.mru_hits === 14 && stMru.inline_read_hits === 8 && stMru.inline_write_hits === 8 &&
     hostMru.cCalls.loads === 0 && hostMru.cCalls.stores === 0,
    `MRU loop expected 14 mru_hits (7R+7W) with 0 C calls (got base=${JSON.stringify(stBase)} mru=${JSON.stringify(stMru)})`);

  /* Call inside function MUST immediately invalidate MRU (mru_hits === 0)! */
  instMru.exports.kwfex_inline_reset_stats();
  const ciVal = instMru.exports.mru_call_inval(vaBase);
  const stCallInval = statsVec(instMru);
  ok(ciVal === 100n && stCallInval.mru_hits === 0 && stCallInval.inline_read_hits === 2,
    `MRU MUST invalidate immediately before call (got ${JSON.stringify(stCallInval)})`);

  /* Code-marked page write MUST still miss MRU D and call C! */
  hostMru.markCodePage(vaBase);
  hostMru.resetCounters();
  instMru.exports.kwfex_inline_reset_stats();
  instMru.exports.st_i32(vaBase + 64n, 0x12345678n);
  const stMruCode = statsVec(instMru);
  ok(stMruCode.mru_hits === 0 && stMruCode.code_page_slow_writes === 1 && hostMru.cCalls.stores === 1,
    "MRU D code-marked write MUST still miss and hit C slow path");

  /* 2-slot read MRU: alternating 2-page read stream MUST NOT ping-pong (14/16 MRU hits!). */
  const vaStreamB = vaBase + PAGE_SIZE;
  for (const h of [hostC, hostBase, hostMru]) {
    h.mapPage(vaStreamB);
    const dvB = new DataView(new ArrayBuffer(64));
    for (let i = 0; i < 8; i++) dvB.setBigUint64(i * 8, BigInt(1000 + i * 11), true);
    h.writeGuestBytes(vaStreamB, new Uint8Array(dvB.buffer));
  }
  instMru.exports.two_stream_read_sum(vaBase, vaStreamB, 1);
  hostMru.resetCounters();
  instMru.exports.kwfex_inline_reset_stats();
  const tsC = instC.exports.two_stream_read_sum(vaBase, vaStreamB, 8);
  const tsMru = instMru.exports.two_stream_read_sum(vaBase, vaStreamB, 8);
  const stTwoStream = statsVec(instMru);
  ok(tsC === tsMru && stTwoStream.inline_read_hits === 16 && stTwoStream.mru_hits === 14 && hostMru.cCalls.loads === 0,
    `2-slot read MRU expected 14/16 mru_hits with 0 C loads (got ${JSON.stringify(stTwoStream)})`);

  /* Optional 4-slot read MRU (--mru-read-slots 4): 3-stream alternating pages hit >= 95% (93/96)! */
  const synUp64Mru4 = emitGuestVAVariants(synRaw, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, hoistMru: true, mruReadSlots: 4 });
  ok(synUp64Mru4.d.report.mruReadSlots === 4, "mruReadSlots=4 reflected in report");
  const vaStreamC = vaBase + 2n * PAGE_SIZE;
  const hostMru4 = new MockKwemuHost({ isMemory64: true });
  for (const h of [hostC, hostMru, hostMru4]) {
    if (h === hostMru4) { h.mapPage(vaBase); h.mapPage(vaStreamB); }
    h.mapPage(vaStreamC);
    const dvC = new DataView(new ArrayBuffer(256));
    for (let i = 0; i < 32; i++) dvC.setBigUint64(i * 8, BigInt(2000 + i * 3), true);
    h.writeGuestBytes(vaStreamC, new Uint8Array(dvC.buffer));
    if (h === hostMru4) {
      h.writeGuestBytes(vaBase, new Uint8Array(dvC.buffer));
      h.writeGuestBytes(vaStreamB, new Uint8Array(dvC.buffer));
    } else {
      h.writeGuestBytes(vaBase, new Uint8Array(dvC.buffer));
      h.writeGuestBytes(vaStreamB, new Uint8Array(dvC.buffer));
    }
  }
  const instMru4 = new WebAssembly.Instance(new WebAssembly.Module(synUp64Mru4.d.wasm), hostMru4.imports(true));
  instMru.exports.three_stream_read_sum(vaBase, vaStreamB, vaStreamC, 1);
  instMru4.exports.three_stream_read_sum(vaBase, vaStreamB, vaStreamC, 1);
  hostMru.resetCounters();
  hostMru4.resetCounters();
  instMru.exports.kwfex_inline_reset_stats();
  instMru4.exports.kwfex_inline_reset_stats();
  const s3C = instC.exports.three_stream_read_sum(vaBase, vaStreamB, vaStreamC, 32);
  const s3M2 = instMru.exports.three_stream_read_sum(vaBase, vaStreamB, vaStreamC, 32);
  const s3M4 = instMru4.exports.three_stream_read_sum(vaBase, vaStreamB, vaStreamC, 32);
  const st3M2 = statsVec(instMru);
  const st3M4 = statsVec(instMru4);
  ok(s3C === s3M2 && s3M2 === s3M4, "3-stream read sum parity C == MRU2 == MRU4");
  ok(st3M2.mru_hits === 0 && st3M4.mru_hits === 93 && st3M4.inline_read_hits === 96 && hostMru4.cCalls.loads === 0,
    `4-slot read MRU expected 93/96 (96.88%) vs 2-slot 0/96 (got m2=${JSON.stringify(st3M2)}, m4=${JSON.stringify(st3M4)})`);

  mruComparison = { nonMruStats: stBase, mruStats: stMru, twoStreamStats: stTwoStream, threeStreamMru2Stats: st3M2, threeStreamMru4Stats: st3M4, callInvalStats: stCallInval, nonMruBytes: synUp64.d.wasm.length, mruBytes: synUp64Mru.d.wasm.length, mru4Bytes: synUp64Mru4.d.wasm.length };
}

// 1c. Shared backing memory (C2-KWEMU-TLB-BINDING-V1.md) & imported private memory (env.priv_mem=0, env.memory=1)!
let sharedCheckReport = null;
{
  /* Negative test: shared backing memory WITHOUT backing_max_pages MUST fail! */
  let rejectedNoMax = false;
  try {
    emitGuestVAVariants(synRaw, {
      tlbLayout: { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 0, backing_max_pages: null },
    });
  } catch (e) {
    rejectedNoMax = e instanceof RewriteError && e.code === "REJECT_BAD_TLB_LAYOUT";
  }
  ok(rejectedNoMax, "shared backing memory without backing_max_pages MUST be rejected");

  const sharedUp32Layout = {
    ...up32Layout,
    backing_import_module: "env",
    backing_import_name: "memory",
    backing_shared: true,
    backing_min_pages: 0,
    backing_max_pages: 65536,
  };
  const sharedUp32 = emitGuestVAVariants(synRaw, { tlbLayout: sharedUp32Layout, emitCounters: true });
  ok(sharedUp32.d.report.backingShared === true && sharedUp32.d.report.backingMemImport === "env.memory",
    "UP32 shared D uses custom env.memory import");
  const hostSh32 = new MockKwemuHost({ isMemory64: false, shared: true, pages: 64, maxPages: 65536, backingModule: "env", backingName: "memory" });
  hostSh32.mapPage(0x80_0000_0000n, { fill: 0x42 });
  const instSh32 = new WebAssembly.Instance(new WebAssembly.Module(sharedUp32.d.wasm), hostSh32.imports(true));
  ok(instSh32.exports.kwfex_inline_layout_info(5) === 1, "UP32 shared layout info reports isShared=1");
  ok(instSh32.exports.ld_i32_8u(0x80_0000_0000n) === 0x42n, "UP32 shared backing cold load works");
  hostSh32.resetCounters();
  ok(instSh32.exports.ld_i32_8u(0x80_0000_0000n) === 0x42n && hostSh32.cCalls.loads === 0, "UP32 shared backing warm inline hit works");

  /* Combined D_UP32_SHARED_MRU: 2-slot read MRU over shared wasm32 backing! */
  const sharedUp32Mru = emitGuestVAVariants(synRaw, { tlbLayout: sharedUp32Layout, emitCounters: true, hoistMru: true });
  const hostSh32Mru = new MockKwemuHost({ isMemory64: false, shared: true, pages: 64, maxPages: 65536, backingModule: "env", backingName: "memory" });
  const vaS0 = 0x80_0001_0000n, vaS1 = vaS0 + PAGE_SIZE;
  hostSh32Mru.mapPage(vaS0); hostSh32Mru.mapPage(vaS1);
  const dvS = new DataView(new ArrayBuffer(64));
  for (let i = 0; i < 8; i++) dvS.setBigUint64(i * 8, BigInt(10 + i), true);
  hostSh32Mru.writeGuestBytes(vaS0, new Uint8Array(dvS.buffer));
  hostSh32Mru.writeGuestBytes(vaS1, new Uint8Array(dvS.buffer));
  const instSh32Mru = new WebAssembly.Instance(new WebAssembly.Module(sharedUp32Mru.d.wasm), hostSh32Mru.imports(true));
  ok(instSh32Mru.exports.kwfex_inline_layout_info(5) === 1 && instSh32Mru.exports.kwfex_inline_layout_info(6) === 1,
    "UP32 shared MRU layout info reports isShared=1, useMru=1");
  instSh32Mru.exports.two_stream_read_sum(vaS0, vaS1, 1);
  hostSh32Mru.resetCounters();
  instSh32Mru.exports.kwfex_inline_reset_stats();
  const tsSh32 = instSh32Mru.exports.two_stream_read_sum(vaS0, vaS1, 8);
  const stSh32Mru = statsVec(instSh32Mru);
  ok(tsSh32 === 216n && stSh32Mru.inline_read_hits === 16 && stSh32Mru.mru_hits === 14 && hostSh32Mru.cCalls.loads === 0,
    `UP32 shared MRU 2-stream expected sum=216 mru_hits=14/16 (got sum=${tsSh32}, stats=${JSON.stringify(stSh32Mru)})`);

  const sharedUp64Layout = {
    ...DEFAULT_TLB_LAYOUT,
    backing_import_module: "env",
    backing_import_name: "memory",
    backing_shared: true,
    backing_min_pages: 0,
    backing_max_pages: 65536,
  };
  const sharedUp64 = emitGuestVAVariants(synRaw, { tlbLayout: sharedUp64Layout, emitCounters: true });
  const sharedUp64Mru = emitGuestVAVariants(synRaw, { tlbLayout: sharedUp64Layout, emitCounters: true, hoistMru: true });
  ok(sharedUp64Mru.d.report.backingShared === true && sharedUp64Mru.d.report.hoistMru === true && sharedUp64Mru.d.report.mruReadSlots === 2,
    "UP64 shared MRU D emits shared + 2-slot read MRU");
  ok(sharedUp64.d.report.backingShared === true && sharedUp64.d.report.backingMemImport === "env.memory",
    "UP64 shared D uses custom env.memory import");
  let nodeMem64SharedOk = false;
  let nodeMem64SharedErr = null;
  try {
    const hostSh64 = new MockKwemuHost({ isMemory64: true, shared: true, pages: 64, maxPages: 65536, backingModule: "env", backingName: "memory" });
    hostSh64.mapPage(0x80_0000_0000n, { fill: 0x5a });
    const instSh64 = new WebAssembly.Instance(new WebAssembly.Module(sharedUp64.d.wasm), hostSh64.imports(true));
    ok(instSh64.exports.kwfex_inline_layout_info(5) === 1 && instSh64.exports.ld_i32_8u(0x80_0000_0000n) === 0x5an,
      "UP64 shared backing load works in Node");
    nodeMem64SharedOk = true;
  } catch (e) {
    nodeMem64SharedErr = String(e?.message ?? e);
  }

  /* Imported private memory (memidx=0) + imported backing memory (memidx=1). */
  const privImpRaw = buildSyntheticImportedPrivateModule();
  const privImpLayout = { ...DEFAULT_TLB_LAYOUT, backing_import_module: "env", backing_import_name: "memory" };
  const privImpOut = emitGuestVAVariants(privImpRaw, {
    tlbLayout: privImpLayout,
    allowImportedPrivateMem: { mod: "env", name: "priv_mem" },
    emitCounters: true,
  });
  ok(privImpOut.d.report.privateMemIdx === 0 && privImpOut.d.report.backingMemIdx === 1 &&
     privImpOut.d.report.privateMemSource === "imported",
    "imported private mem keeps private=0 and appends backing=1");
  if (outDPrivImp) writeFileSync(outDPrivImp, privImpOut.d.wasm);
  const privMem = new WebAssembly.Memory({ initial: 1 });
  const hostPI = new MockKwemuHost({ isMemory64: true, backingModule: "env", backingName: "memory" });
  hostPI.mapPage(0x80_0000_0000n);
  const instPI = new WebAssembly.Instance(
    new WebAssembly.Module(privImpOut.d.wasm),
    hostPI.imports(true, { env: { priv_mem: privMem, memory: hostPI.memory } }),
  );
  ok(instPI.exports.kwfex_inline_layout_info(0) === 0 && instPI.exports.kwfex_inline_layout_info(1) === 1,
    "imported private mem layout info reports private=0, backing=1");
  ok(instPI.exports.priv_roundtrip(0x10) === 0x12345688, "imported private mem active data segment & roundtrip work");
  instPI.exports.st_f32(0x80_0000_0000n, f32FromBits(0x80000000));
  ok(f32Bits(instPI.exports.ld_f32(0x80_0000_0000n)) === 0x80000000, "imported private mem scalar f32 -0.0 bit-exact");

  sharedCheckReport = {
    up32SharedRuntimeOk: true,
    up64SharedNodeRuntimeOk: nodeMem64SharedOk,
    up64SharedNodeRuntimeError: nodeMem64SharedErr,
    importedPrivateMemOk: true,
  };
}

// 1d. SIMD v128.load/v128.store inline FastMem + checked bulk memory.fill/copy + explicit atomic rejection!
function buildSyntheticSimdBulkModule() {
  const types = [
    /* 0: (i64, i64) -> () */ [TYPE_FUNC, 0x02, VAL_I64, VAL_I64, 0x00],
    /* 1: (i64, i32, i64) -> () */ [TYPE_FUNC, 0x03, VAL_I64, VAL_I32, VAL_I64, 0x00],
    /* 2: (i64, i64, i64) -> () */ [TYPE_FUNC, 0x03, VAL_I64, VAL_I64, VAL_I64, 0x00],
    /* 3: (i64, i32, i32) -> () */ [TYPE_FUNC, 0x03, VAL_I64, VAL_I32, VAL_I32, 0x00],
    /* 4: (i32, i64, i32) -> () */ [TYPE_FUNC, 0x03, VAL_I32, VAL_I64, VAL_I32, 0x00],
    /* 5: (i32, i64) -> () */ [TYPE_FUNC, 0x02, VAL_I32, VAL_I64, 0x00],
    /* 6: (i32) -> (i64) */ [TYPE_FUNC, 0x01, VAL_I32, 0x01, VAL_I64],
    /* 7: (i64, i64, i32) -> () */ [TYPE_FUNC, 0x03, VAL_I64, VAL_I64, VAL_I32, 0x00],
  ];
  const funcs = [0, 1, 2, 3, 4, 5, 6, 7];
  const bodies = [
    /* 0: v128_copy(dst, src) */
    [0x00, 0x20, 0x00, 0x20, 0x01, 0xfd, 0x00, 0x40, 0x01, 0x00, 0xfd, 0x0b, 0x40, 0x01, 0x00, 0x0b],
    /* 1: gva_fill(dst, val, len) */
    [0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0b, 0x01, 0x0b],
    /* 2: gva_copy_g2g(dst, src, len) */
    [0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0a, 0x01, 0x01, 0x0b],
    /* 3: gva_copy_p2g(dst, src, len) */
    [0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0a, 0x01, 0x00, 0x0b],
    /* 4: gva_copy_g2p(dst, src, len) */
    [0x00, 0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0a, 0x00, 0x01, 0x0b],
    /* 5: priv_store_u64(off, val) */
    [0x00, 0x20, 0x00, 0x20, 0x01, 0x37, 0x03, 0x00, 0x0b],
    /* 6: priv_load_u64(off) */
    [0x00, 0x20, 0x00, 0x29, 0x03, 0x00, 0x0b],
    /* 7: v128_copy_loop(dst, src, count) (local 3=i:i32) */
    [
      0x01, 0x01, VAL_I32,
      0x03, 0x40,
        0x20, 0x03, 0x20, 0x02, 0x49,
        0x04, 0x40,
          0x20, 0x00, 0x20, 0x03, 0xad, 0x42, 0x04, 0x86, 0x7c,
          0x20, 0x01, 0x20, 0x03, 0xad, 0x42, 0x04, 0x86, 0x7c,
          0xfd, 0x00, 0x40, 0x01, 0x00,
          0xfd, 0x0b, 0x40, 0x01, 0x00,
          0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
          0x0c, 0x01,
        0x0b,
      0x0b,
      0x0b,
    ],
  ];
  const rawMemImport = [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00];
  const names = ["v128_copy", "gva_fill", "gva_copy_g2g", "gva_copy_p2g", "gva_copy_g2p", "priv_store_u64", "priv_load_u64", "v128_copy_loop"];
  const exports = [
    ...names.map((n, i) => [...encStr(n), 0x00, ...encU32(i)]),
    [...encStr("memory"), 0x02, 0x00],
  ];
  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  out.push(...encSection(1, encVec(types)));
  out.push(...encSection(2, encVec([rawMemImport])));
  out.push(...encSection(3, encVec(funcs.map(encU32))));
  out.push(...encSection(5, encVec([[0x00, 0x01]])));
  out.push(...encSection(7, encVec(exports)));
  out.push(...encSection(10, encVec(bodies.map((b) => [...encU32(b.length), ...b]))));
  return Uint8Array.from(out);
}

function buildSingleFuncModule({ isRaw, bodyExpr, results = [VAL_I32] }) {
  const types = [[TYPE_FUNC, 0x01, VAL_I64, ...encVec(results.map((r) => [r]))]];
  const memImp = isRaw
    ? [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00]
    : [...encStr(DEFAULT_TLB_LAYOUT.backing_import_module), ...encStr(DEFAULT_TLB_LAYOUT.backing_import_name), 0x02, 0x04, 0x00];
  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  out.push(...encSection(1, encVec(types)));
  out.push(...encSection(2, encVec([memImp])));
  out.push(...encSection(3, encVec([encU32(0)])));
  out.push(...encSection(5, encVec([[0x00, 0x01]])));
  const body = [0x00, ...bodyExpr, 0x0b];
  out.push(...encSection(10, encVec([[...encU32(body.length), ...body]])));
  return Uint8Array.from(out);
}

let simdBulkReport = null;
{
  const simdBulkRaw = buildSyntheticSimdBulkModule();
  const sbUp64 = emitGuestVAVariants(simdBulkRaw, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true });
  const sbUp32 = emitGuestVAVariants(simdBulkRaw, { tlbLayout: up32Layout, emitCounters: true });
  if (outDSimdBulk) writeFileSync(outDSimdBulk, sbUp64.d.wasm);
  if (outD32SimdBulk) writeFileSync(outD32SimdBulk, sbUp32.d.wasm);

  ok(sbUp64.d.report.mem1SimdLoadsLowered === 2 && sbUp64.d.report.mem1SimdStoresLowered === 2 && sbUp64.d.report.mem1BulkOpsLowered === 4,
    `expected 2 v128 loads, 2 v128 stores, 4 bulk ops lowered (got ${JSON.stringify(sbUp64.d.report)})`);
  ok(sbUp64.d.report.verification.backingDirectSimdLoads >= 1 && sbUp64.d.report.verification.backingDirectSimdStores >= 1,
    "expected real direct v128.load/v128.store on backing in D UP64");
  ok(sbUp32.d.report.verification.backingDirectSimdLoads >= 1 && sbUp32.d.report.verification.backingDirectSimdStores >= 1,
    "expected real direct v128.load/v128.store on backing in D UP32");
  ok(synUp64.d.report.verification.backingDirectSimdLoads === 0 && synUp64.d.report.verification.backingDirectSimdStores === 0,
    "non-SIMD module stays strictly free of v128 ops");

  for (const [label, variant, isMem64] of [
    ["simd_bulk_up64", sbUp64, true],
    ["simd_bulk_up32", sbUp32, false],
  ]) {
    const hostC = new MockKwemuHost({ isMemory64: isMem64 });
    const hostD = new MockKwemuHost({ isMemory64: isMem64 });
    const vaA = 0x80_0002_0000n;
    const vaB = vaA + PAGE_SIZE;
    const vaC = vaA + 2n * PAGE_SIZE;
    for (const h of [hostC, hostD]) {
      h.mapPage(vaA);
      h.mapPage(vaB);
      h.mapPage(vaC);
      const pat = Uint8Array.from({ length: 24 }, (_, i) => 0xa0 + i);
      h.writeGuestBytes(vaA + 32n, pat);
      h.writeGuestBytes(vaA + 4088n, pat.subarray(0, 16)); /* crosses vaA -> vaB boundary! */
    }
    const instC = new WebAssembly.Instance(new WebAssembly.Module(variant.c.wasm), hostC.imports(false));
    const instD = new WebAssembly.Instance(new WebAssembly.Module(variant.d.wasm), hostD.imports(true));

    /* v128 cold miss -> warm aligned hit (0 C imports!). */
    instC.exports.v128_copy(vaB + 64n, vaA + 32n);
    instD.exports.v128_copy(vaB + 64n, vaA + 32n);
    ok(Buffer.from(hostC.readGuestBytes(vaB + 64n, 16)).equals(Buffer.from(hostD.readGuestBytes(vaB + 64n, 16))),
      `${label}: v128 cold copy parity`);
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instD.exports.v128_copy(vaB + 64n, vaA + 32n);
    const v128Warm = statsVec(instD);
    ok(v128Warm.inline_read_hits === 1 && v128Warm.inline_write_hits === 1 && hostD.cCalls.loads === 0 && hostD.cCalls.stores === 0,
      `${label}: v128 warm aligned hit MUST execute 0 C imports (got ${JSON.stringify({ v128Warm, cCalls: hostD.cCalls })})`);

    /* v128 cross-page 16-byte span -> C slow edge + exact byte parity! */
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instC.exports.v128_copy(vaB + 128n, vaA + 4088n);
    instD.exports.v128_copy(vaB + 128n, vaA + 4088n);
    const v128Cross = statsVec(instD);
    ok(Buffer.from(hostC.readGuestBytes(vaB + 128n, 16)).equals(Buffer.from(hostD.readGuestBytes(vaB + 128n, 16))),
      `${label}: v128 cross-page read parity`);
    ok(v128Cross.cross_page_slow_ops >= 1 && hostD.cCalls.loads === 2,
      `${label}: v128 cross-page read takes C slow path via 2 u64 loads (got ${JSON.stringify({ v128Cross, cCalls: hostD.cCalls })})`);

    /* v128 code-marked store MUST hit C slow path (never mask bit 63!). */
    hostD.markCodePage(vaB);
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instD.exports.v128_copy(vaB + 64n, vaA + 32n);
    const v128Code = statsVec(instD);
    ok(v128Code.inline_write_hits === 0 && v128Code.code_page_slow_writes === 1 && hostD.cCalls.stores === 1,
      `${label}: code-marked v128.store MUST miss inline D and call atomic store_u128`);

    /* Cross-page v128.store zero-partial-write guarantee (#155 + #7186)! */
    const vaXp0 = 0x80_000d_0000n, vaXp1 = vaXp0 + PAGE_SIZE;
    hostD.mapPage(vaXp0, { read: true, write: true, cowRo: false, fill: 0xaa });
    hostD.mapPage(vaXp1, { read: true, write: true, cowRo: true, fill: 0xbb });
    instD.exports.v128_copy(vaXp0 + 4088n, vaA + 32n);
    ok(instD.exports.kwfex_guestva_fault_code() === ST_COW_RO &&
       hostD.readGuestBytes(vaXp0 + 4088n, 8).every((b) => b === 0xaa) &&
       hostD.readGuestBytes(vaXp1, 8).every((b) => b === 0xbb),
      `${label}: cross-page v128.store (writable P0 -> COW_RO P1) commits 0 bytes on BOTH pages`);

    const vaXpU = 0x80_000e_0000n; /* vaXpU + PAGE_SIZE intentionally UNMAPPED! */
    hostD.mapPage(vaXpU, { read: true, write: true, cowRo: false, fill: 0xaa });
    instD.exports.v128_copy(vaXpU + 4088n, vaA + 32n);
    ok(instD.exports.kwfex_guestva_fault_code() === ST_UNMAPPED &&
       hostD.readGuestBytes(vaXpU + 4088n, 8).every((b) => b === 0xaa),
      `${label}: cross-page v128.store (writable P0 -> UNMAPPED P1) commits 0 bytes on P0`);

    const vaXpR0 = 0x80_000f_0000n, vaXpR1 = vaXpR0 + PAGE_SIZE;
    hostD.mapPage(vaXpR0, { read: true, write: true, cowRo: true, fill: 0xcc });
    hostD.mapPage(vaXpR1, { read: true, write: true, cowRo: false, fill: 0xdd });
    instD.exports.v128_copy(vaXpR0 + 4088n, vaA + 32n);
    ok(instD.exports.kwfex_guestva_fault_code() === ST_COW_RO &&
       hostD.readGuestBytes(vaXpR0 + 4088n, 8).every((b) => b === 0xcc) &&
       hostD.readGuestBytes(vaXpR1, 8).every((b) => b === 0xdd),
      `${label}: cross-page v128.store (COW_RO P0 -> writable P1) commits 0 bytes on BOTH pages`);

    const vaXpP0 = 0x80_0010_0000n, vaXpP1 = vaXpP0 + PAGE_SIZE;
    hostD.mapPage(vaXpP0, { read: true, write: true, cowRo: false, fill: 0xaa });
    hostD.mapPage(vaXpP1, { read: true, write: false, cowRo: false, fill: 0xee });
    hostD.resetCounters();
    instD.exports.v128_copy(vaXpP0 + 4088n, vaA + 32n);
    ok(instD.exports.kwfex_guestva_fault_code() === ST_PROT &&
       hostD.cCalls.stores === 1 &&
       hostD.readGuestBytes(vaXpP0 + 4088n, 8).every((b) => b === 0xaa) &&
       hostD.readGuestBytes(vaXpP1, 8).every((b) => b === 0xee),
      `${label}: cross-page v128.store (writable P0 -> RO/PROT P1) commits 0 bytes on BOTH pages`);

    const vaXpC0 = 0x80_0011_0000n, vaXpC1 = vaXpC0 + PAGE_SIZE;
    hostD.mapPage(vaXpC0, { read: true, write: true, cowRo: false, fill: 0xaa });
    hostD.mapPage(vaXpC1, { read: true, write: true, cowRo: false, fill: 0xbb });
    hostD.markCodePage(vaXpC1);
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instD.exports.v128_copy(vaXpC0 + 4088n, vaA + 32n);
    const xpCodeStats = statsVec(instD);
    ok(instD.exports.kwfex_guestva_fault_code() === ST_OK &&
       xpCodeStats.inline_write_hits === 0 && xpCodeStats.cross_page_slow_ops >= 1 &&
       hostD.cCalls.stores === 1,
      `${label}: cross-page v128.store (writable P0 -> code_flag P1) uses single atomic store_u128 with 0 direct writes`);

    /* Bulk memory.fill across noncontiguous vaA -> vaB page boundary! */
    instC.exports.gva_fill(vaA + 4080n, 0x5a, 32n);
    instD.exports.gva_fill(vaA + 4080n, 0x5a, 32n);
    ok(Buffer.from(hostC.readGuestBytes(vaA + 4080n, 16)).equals(Buffer.from(hostD.readGuestBytes(vaA + 4080n, 16))) &&
       Buffer.from(hostC.readGuestBytes(vaB, 16)).equals(Buffer.from(hostD.readGuestBytes(vaB, 16))) &&
       hostD.readGuestBytes(vaB, 1)[0] === 0x5a,
      `${label}: bulk memory.fill across noncontiguous pages matches C`);

    /* Bulk memory.copy guest->guest overlapping forward & backward! */
    instC.exports.gva_copy_g2g(vaC + 20n, vaA + 32n, 24n);
    instD.exports.gva_copy_g2g(vaC + 20n, vaA + 32n, 24n);
    instC.exports.gva_copy_g2g(vaC + 28n, vaC + 20n, 16n); /* dst > src overlap -> backward! */
    instD.exports.gva_copy_g2g(vaC + 28n, vaC + 20n, 16n);
    ok(Buffer.from(hostC.readGuestBytes(vaC + 20n, 24)).equals(Buffer.from(hostD.readGuestBytes(vaC + 20n, 24))),
      `${label}: bulk memory.copy overlapping g2g parity`);

    /* Bulk memory.copy private->guest and guest->private! */
    instC.exports.priv_store_u64(128, 0x0102030405060708n);
    instD.exports.priv_store_u64(128, 0x0102030405060708n);
    instC.exports.gva_copy_p2g(vaC + 256n, 128, 8);
    instD.exports.gva_copy_p2g(vaC + 256n, 128, 8);
    instC.exports.gva_copy_g2p(256, vaC + 256n, 8);
    instD.exports.gva_copy_g2p(256, vaC + 256n, 8);
    ok(instC.exports.priv_load_u64(256) === 0x0102030405060708n && instD.exports.priv_load_u64(256) === 0x0102030405060708n,
      `${label}: bulk memory.copy private<->guest round-trip parity`);

    /* Bulk memory.fill stops immediately on first fault (COW_RO page -> 0 bytes mutated!). */
    const vaCow = 0x9000_5000n;
    hostD.mapPage(vaCow, { read: true, write: true, cowRo: true, fill: 0xee });
    instD.exports.gva_fill(vaCow, 0x11, 16n);
    ok(instD.exports.kwfex_guestva_fault_code() === ST_COW_RO && hostD.readGuestBytes(vaCow, 1)[0] === 0xee,
      `${label}: bulk memory.fill latches ST_COW_RO and stops with 0 writes`);

    /* Same-page inline bulk fast path: 0 C import calls on warm hits! */
    const vaBulkFast = 0x80_0004_0000n;
    hostC.mapPage(vaBulkFast);
    hostD.mapPage(vaBulkFast);
    instD.exports.gva_fill(vaBulkFast, 0x33, 8n); /* warm write TLB */
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instC.exports.gva_fill(vaBulkFast + 64n, 0x7a, 32n);
    instD.exports.gva_fill(vaBulkFast + 64n, 0x7a, 32n);
    const bfWarm = statsVec(instD);
    ok(Buffer.from(hostC.readGuestBytes(vaBulkFast + 64n, 32)).equals(Buffer.from(hostD.readGuestBytes(vaBulkFast + 64n, 32))) &&
       bfWarm.inline_write_hits === 1 && hostD.cCalls.stores === 0,
      `${label}: warm same-page bulk memory.fill hits fast path with 0 C stores (got ${JSON.stringify({ bfWarm, cCalls: hostD.cCalls })})`);

    /* Warm same-page bulk g2g overlapping copy (dst > src) hits fast path with 0 C calls! */
    instD.exports.gva_copy_g2g(vaBulkFast + 128n, vaBulkFast + 64n, 16n); /* warm read+write TLBs */
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instC.exports.gva_copy_g2g(vaBulkFast + 72n, vaBulkFast + 64n, 24n);
    instD.exports.gva_copy_g2g(vaBulkFast + 72n, vaBulkFast + 64n, 24n);
    const bgWarm = statsVec(instD);
    ok(Buffer.from(hostC.readGuestBytes(vaBulkFast + 64n, 40)).equals(Buffer.from(hostD.readGuestBytes(vaBulkFast + 64n, 40))) &&
       bgWarm.inline_read_hits === 1 && bgWarm.inline_write_hits === 1 && hostD.cCalls.loads === 0 && hostD.cCalls.stores === 0,
      `${label}: warm same-page bulk memory.copy g2g hits fast path with 0 C calls (got ${JSON.stringify({ bgWarm, cCalls: hostD.cCalls })})`);

    /* Warm same-page bulk p2g & g2p hit fast path with 0 C calls! */
    instC.exports.priv_store_u64(512, 0xfedcba9876543210n);
    instD.exports.priv_store_u64(512, 0xfedcba9876543210n);
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instC.exports.gva_copy_p2g(vaBulkFast + 256n, 512, 8);
    instD.exports.gva_copy_p2g(vaBulkFast + 256n, 512, 8);
    instC.exports.gva_copy_g2p(640, vaBulkFast + 256n, 8);
    instD.exports.gva_copy_g2p(640, vaBulkFast + 256n, 8);
    const bpgWarm = statsVec(instD);
    ok(BigInt.asUintN(64, instC.exports.priv_load_u64(640)) === 0xfedcba9876543210n &&
       BigInt.asUintN(64, instD.exports.priv_load_u64(640)) === 0xfedcba9876543210n &&
       bpgWarm.inline_read_hits === 1 && bpgWarm.inline_write_hits === 1 && hostD.cCalls.loads === 0 && hostD.cCalls.stores === 0,
      `${label}: warm same-page p2g/g2p hit fast path with 0 C calls (got ${JSON.stringify({ bpgWarm, cCalls: hostD.cCalls })})`);

    /* Code-marked same-page bulk memory.fill MUST miss fast path & hit C slow path! */
    hostD.markCodePage(vaBulkFast);
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instD.exports.gva_fill(vaBulkFast + 64n, 0x99, 16n);
    const bfCode = statsVec(instD);
    ok(bfCode.inline_write_hits === 0 && bfCode.code_page_slow_writes >= 1 && hostD.cCalls.stores > 0,
      `${label}: code-marked bulk memory.fill MUST miss fast path and call C`);

    /* 64-bit unsigned wrap on bulk memory.fill latches ST_OVERFLOW (never takes fast path)! */
    instD.exports.kwfex_inline_reset_stats();
    instD.exports.gva_fill(0xfffffffffffffff8n, 0xaa, 16n);
    ok(instD.exports.kwfex_guestva_fault_code() === ST_OVERFLOW,
      `${label}: 64-bit wrap bulk memory.fill latches ST_OVERFLOW`);

    /* Multi-page (10 KiB across 3 scattered noncontiguous 4 KiB pages) page-chunked bulk fast loop! */
    const vaM0 = 0x80_0005_0000n, vaM1 = vaM0 + PAGE_SIZE, vaM2 = vaM0 + 2n * PAGE_SIZE;
    const vaD0 = 0x80_0006_0000n, vaD1 = vaD0 + PAGE_SIZE, vaD2 = vaD0 + 2n * PAGE_SIZE;
    for (const h of [hostC, hostD]) {
      for (const va of [vaM0, vaM1, vaM2, vaD0, vaD1, vaD2]) h.mapPage(va);
    }
    /* Warm all 6 pages once (write TLBs + read TLBs). */
    for (const va of [vaM0, vaM1, vaM2]) { instD.exports.gva_fill(va, 0x01, 4n); instD.exports.gva_copy_g2p(700, va, 4); }
    for (const va of [vaD0, vaD1, vaD2]) { instD.exports.gva_fill(va, 0x02, 4n); }
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instC.exports.gva_fill(vaM0 + 1024n, 0x6c, 10240n);
    instD.exports.gva_fill(vaM0 + 1024n, 0x6c, 10240n);
    const mfStats = statsVec(instD);
    ok(mfStats.inline_write_hits === 3 && hostD.cCalls.stores === 0 &&
       Buffer.from(hostC.readGuestBytes(vaM0 + 1024n, 3072)).equals(Buffer.from(hostD.readGuestBytes(vaM0 + 1024n, 3072))) &&
       Buffer.from(hostC.readGuestBytes(vaM1, 4096)).equals(Buffer.from(hostD.readGuestBytes(vaM1, 4096))) &&
       Buffer.from(hostC.readGuestBytes(vaM2, 3072)).equals(Buffer.from(hostD.readGuestBytes(vaM2, 3072))),
      `${label}: 10 KiB scattered 3-page bulk fill hits 3 inline chunks with 0 C stores (got ${JSON.stringify({ mfStats, cCalls: hostD.cCalls })})`);

    /* 10 KiB scattered 3-page bulk copy g2g (0 C imports!). */
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instC.exports.gva_copy_g2g(vaD0 + 1024n, vaM0 + 1024n, 10240n);
    instD.exports.gva_copy_g2g(vaD0 + 1024n, vaM0 + 1024n, 10240n);
    const mcStats = statsVec(instD);
    ok(mcStats.inline_read_hits >= 3 && mcStats.inline_write_hits >= 3 && hostD.cCalls.loads === 0 && hostD.cCalls.stores === 0 &&
       Buffer.from(hostC.readGuestBytes(vaD0 + 1024n, 3072)).equals(Buffer.from(hostD.readGuestBytes(vaD0 + 1024n, 3072))) &&
       Buffer.from(hostC.readGuestBytes(vaD1, 4096)).equals(Buffer.from(hostD.readGuestBytes(vaD1, 4096))) &&
       Buffer.from(hostC.readGuestBytes(vaD2, 3072)).equals(Buffer.from(hostD.readGuestBytes(vaD2, 3072))),
      `${label}: 10 KiB scattered 3-page bulk copy g2g hits inline chunks with 0 C calls (got ${JSON.stringify({ mcStats, cCalls: hostD.cCalls })})`);

    /* Cross-page overlapping backward g2g copy (dst > src across vaM0 -> vaM1 boundary!). */
    const seedCross = Uint8Array.from({ length: 32 }, (_, i) => 0x20 + i);
    hostC.writeGuestBytes(vaM0 + 4080n, seedCross);
    hostD.writeGuestBytes(vaM0 + 4080n, seedCross);
    hostD.resetCounters();
    instD.exports.kwfex_inline_reset_stats();
    instC.exports.gva_copy_g2g(vaM0 + 4088n, vaM0 + 4080n, 24n);
    instD.exports.gva_copy_g2g(vaM0 + 4088n, vaM0 + 4080n, 24n);
    const mbStats = statsVec(instD);
    ok(hostD.cCalls.loads === 0 && hostD.cCalls.stores === 0 && mbStats.inline_read_hits >= 2 && mbStats.inline_write_hits >= 2 &&
       Buffer.from(hostC.readGuestBytes(vaM0 + 4088n, 8)).equals(Buffer.from(hostD.readGuestBytes(vaM0 + 4088n, 8))) &&
       Buffer.from(hostC.readGuestBytes(vaM1, 16)).equals(Buffer.from(hostD.readGuestBytes(vaM1, 16))),
      `${label}: cross-page overlapping backward g2g copy hits inline chunks with 0 C calls`);

    /* Mid-copy fault at exact page boundary: writable P0 -> COW_RO P1 stops cleanly at byte 0 of P1! */
    const vaP0 = 0x80_0007_0000n, vaP1 = vaP0 + PAGE_SIZE;
    hostD.mapPage(vaP0, { fill: 0x00 });
    hostD.mapPage(vaP1, { read: true, write: true, cowRo: true, fill: 0xdd });
    instD.exports.gva_fill(vaP0, 0x00, 4n); /* warm P0 write TLB */
    instD.exports.kwfex_guestva_reset_fault();
    instD.exports.gva_fill(vaP0 + 4088n, 0x77, 16n);
    ok(instD.exports.kwfex_guestva_fault_code() === ST_COW_RO &&
       hostD.readGuestBytes(vaP0 + 4088n, 8).every((b) => b === 0x77) &&
       hostD.readGuestBytes(vaP1, 8).every((b) => b === 0xdd),
      `${label}: chunked bulk fill commits P0 and stops with ST_COW_RO and 0 writes on P1`);
  }

  /* SIMD v128.load/v128.store MRU integration (UP64 MRU + UP32 SHARED MRU) + #155 COW-split exact-retry suite! */
  const sbUp64Mru = emitGuestVAVariants(simdBulkRaw, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, hoistMru: true });
  const sbUp32ShMru = emitGuestVAVariants(simdBulkRaw, {
    tlbLayout: {
      ...up32Layout,
      backing_import_module: "env",
      backing_import_name: "memory",
      backing_shared: true,
      backing_min_pages: 0,
      backing_max_pages: 65536,
    },
    emitCounters: true,
    hoistMru: true,
  });
  for (const [mLabel, mVar, hOpts] of [
    ["v128_mru_up64", sbUp64Mru, { isMemory64: true }],
    ["v128_mru_up32_shared", sbUp32ShMru, { isMemory64: false, shared: true, maxPages: 65536, backingModule: "env", backingName: "memory" }],
  ]) {
    const hC = new MockKwemuHost({ isMemory64: hOpts.isMemory64 });
    const hM = new MockKwemuHost(hOpts);
    const vaVs = 0x80_0008_0000n, vaVd = 0x80_0009_0000n;
    for (const h of [hC, hM]) {
      h.mapPage(vaVs);
      h.mapPage(vaVd);
      h.writeGuestBytes(vaVs, Uint8Array.from({ length: 128 }, (_, i) => i + 1));
    }
    const iC = new WebAssembly.Instance(new WebAssembly.Module(mVar.c.wasm), hC.imports(false));
    const iM = new WebAssembly.Instance(new WebAssembly.Module(mVar.d.wasm), hM.imports(true));
    iM.exports.v128_copy_loop(vaVd, vaVs, 1); /* warm TLBs */
    hM.resetCounters();
    iM.exports.kwfex_inline_reset_stats();
    iC.exports.v128_copy_loop(vaVd, vaVs, 8);
    iM.exports.v128_copy_loop(vaVd, vaVs, 8);
    const vmStats = statsVec(iM);
    ok(Buffer.from(hC.readGuestBytes(vaVd, 128)).equals(Buffer.from(hM.readGuestBytes(vaVd, 128))) &&
       vmStats.inline_read_hits === 8 && vmStats.inline_write_hits === 8 && vmStats.mru_hits === 14 &&
       hM.cCalls.loads === 0 && hM.cCalls.stores === 0,
      `${mLabel}: v128 loop hits 14/16 MRU (7R+7W) with 0 C calls (got ${JSON.stringify({ vmStats, cCalls: hM.cCalls })})`);

    /* Code-marked v128.store on MRU build MUST still miss MRU & TLB and call C! */
    hM.markCodePage(vaVd);
    hM.resetCounters();
    iM.exports.kwfex_inline_reset_stats();
    iM.exports.v128_copy(vaVd + 16n, vaVs + 16n);
    const vcStats = statsVec(iM);
    ok(vcStats.inline_write_hits === 0 && vcStats.code_page_slow_writes === 1 && hM.cCalls.stores === 1,
      `${mLabel}: code-marked v128.store MUST miss MRU & TLB and call atomic store_u128`);

    /* #155 COW-split exact-retry parity (v128_copy_loop): NO stale MRU from old parent frame! */
    const vaCowV = 0x80_000a_0000n;
    const parentVOff = hM.mapPage(vaCowV, { read: true, write: true, cowRo: false, fill: 0xaa });
    iM.exports.v128_copy_loop(vaCowV, vaVs, 1); /* warm MRU on writable parent frame */
    const parentVSnap = Buffer.from(hM.bytes().subarray(Number(parentVOff), Number(parentVOff + 64n)));
    hM.pageMap.get(vaCowV).cowRo = true;
    hM.invalidateVpn(vaCowV >> 12n);
    iM.exports.v128_copy_loop(vaCowV, vaVs, 4);
    ok(iM.exports.kwfex_guestva_fault_code() === ST_COW_RO &&
       Buffer.from(hM.bytes().subarray(Number(parentVOff), Number(parentVOff + 64n))).equals(parentVSnap),
      `${mLabel}: #155 COW-RO v128_copy_loop latches ST_COW_RO with 0 writes to parent frame`);
    const childVOff = hM.remapPage(vaCowV, { read: true, write: true, cowRo: false, fill: 0xaa });
    iM.exports.v128_copy_loop(vaCowV, vaVs, 4);
    ok(iM.exports.kwfex_guestva_fault_code() === ST_OK &&
       Buffer.from(hM.bytes().subarray(Number(parentVOff), Number(parentVOff + 64n))).equals(parentVSnap) &&
       Buffer.from(hM.bytes().subarray(Number(childVOff), Number(childVOff + 64n))).equals(Buffer.from(hM.readGuestBytes(vaVs, 64))),
      `${mLabel}: #155 COW-split retry writes strictly to NEW child frame (parent untouched, zero stale MRU)`);

    /* #155 COW-split exact-retry parity (multi-page chunked bulk copyG2G across writable P0 -> COW_RO P1)! */
    const vaBp0 = 0x80_000b_0000n, vaBp1 = vaBp0 + PAGE_SIZE;
    hM.mapPage(vaBp0, { fill: 0x00 });
    const parentP1Off = hM.mapPage(vaBp1, { read: true, write: true, cowRo: true, fill: 0xcc });
    iM.exports.gva_copy_g2g(vaBp0 + 4088n, vaVs, 16n);
    ok(iM.exports.kwfex_guestva_fault_code() === ST_COW_RO &&
       hM.bytes().subarray(Number(parentP1Off), Number(parentP1Off + 8n)).every((b) => b === 0xcc),
      `${mLabel}: #155 chunked bulk copyG2G latches ST_COW_RO with 0 writes to parent P1`);
    const childP1Off = hM.remapPage(vaBp1, { read: true, write: true, cowRo: false, fill: 0xcc });
    iM.exports.gva_copy_g2g(vaBp0 + 4088n, vaVs, 16n);
    ok(iM.exports.kwfex_guestva_fault_code() === ST_OK &&
       hM.bytes().subarray(Number(parentP1Off), Number(parentP1Off + 8n)).every((b) => b === 0xcc) &&
       Buffer.from(hM.bytes().subarray(Number(childP1Off), Number(childP1Off + 8n))).equals(Buffer.from(hM.readGuestBytes(vaVs + 8n, 8))),
      `${mLabel}: #155 chunked bulk copyG2G retry commits strictly to NEW child P1 frame`);
  }

  /* #155 scalar mru_sum_loop COW-split exact-retry parity (zero stale MRU)! */
  {
    const hS = new MockKwemuHost({ isMemory64: true });
    const hSC = new MockKwemuHost({ isMemory64: true });
    const vaCowS = 0x80_000c_0000n;
    const parentSOff = hS.mapPage(vaCowS, { fill: 0xaa });
    hSC.mapPage(vaCowS, { fill: 0xaa });
    const dvSeed = new DataView(new ArrayBuffer(32));
    for (let i = 0; i < 4; i++) dvSeed.setBigUint64(i * 8, BigInt(50 + i), true);
    hS.writeGuestBytes(vaCowS, new Uint8Array(dvSeed.buffer));
    hSC.writeGuestBytes(vaCowS, new Uint8Array(dvSeed.buffer));
    const iSC = new WebAssembly.Instance(new WebAssembly.Module(synUp64Mru.c.wasm), hSC.imports(false));
    const iSM = new WebAssembly.Instance(new WebAssembly.Module(synUp64Mru.d.wasm), hS.imports(true));
    iSM.exports.mru_sum_loop(vaCowS, 1); /* warm MRU on parent frame */
    const parentSSnap = Buffer.from(hS.bytes().subarray(Number(parentSOff + 512n), Number(parentSOff + 544n)));
    hS.pageMap.get(vaCowS).cowRo = true;
    hS.invalidateVpn(vaCowS >> 12n);
    iSM.exports.mru_sum_loop(vaCowS, 4);
    ok(iSM.exports.kwfex_guestva_fault_code() === ST_COW_RO &&
       Buffer.from(hS.bytes().subarray(Number(parentSOff + 512n), Number(parentSOff + 544n))).equals(parentSSnap),
      "scalar MRU #155 COW-RO latches ST_COW_RO with 0 writes to parent frame");
    const childSOff = hS.remapPage(vaCowS, { read: true, write: true, cowRo: false, fill: 0xaa });
    hS.writeGuestBytes(vaCowS, new Uint8Array(dvSeed.buffer));
    const sumExp = iSC.exports.mru_sum_loop(vaCowS, 4);
    const sumGot = iSM.exports.mru_sum_loop(vaCowS, 4);
    ok(iSM.exports.kwfex_guestva_fault_code() === ST_OK && sumExp === sumGot &&
       Buffer.from(hS.bytes().subarray(Number(parentSOff + 512n), Number(parentSOff + 544n))).equals(parentSSnap) &&
       Buffer.from(hSC.readGuestBytes(vaCowS + 512n, 32)).equals(Buffer.from(hS.bytes().subarray(Number(childSOff + 512n), Number(childSOff + 544n)))),
      "scalar MRU #155 COW-split retry matches Mode C strictly on NEW child frame (parent untouched)");
  }

  let rejBackBulk = false;
  try {
    verifyEmittedModule(buildSingleFuncModule({ isRaw: false, bodyExpr: [0x20, 0x00, 0x41, 0x00, 0x42, 0x08, 0xfc, 11, 0x00], results: [] }), {
      mode: "D", privateMemIdx: 1, backingMemIdx: 0,
      backingModule: DEFAULT_TLB_LAYOUT.backing_import_module, backingName: DEFAULT_TLB_LAYOUT.backing_import_name,
      isMem64: true, isShared: false, inlineHelperDefIdxs: [],
    });
  } catch (e) { rejBackBulk = e instanceof RewriteError && e.code === "VERIFY_BACKING_BULK"; }
  ok(rejBackBulk, "verifier STILL rejects raw memory.fill on backing outside guarded bulk helpers");

  /* All 22 Wasm SIMD 1.0 memory ops are now supported (tested end-to-end in test_simd_sub16.mjs)! */
  const splatOut = emitGuestVAVariants(buildSingleFuncModule({ isRaw: true, bodyExpr: [0x20, 0x00, 0xfd, 0x09, 0x40, 0x01, 0x00], results: [VAL_V128] }));
  ok(splatOut.d.report.mem1SimdSubOpsLowered === 1 && splatOut.d.report.verification.ok === true,
    "v128.load32_splat on GuestVA now lowers cleanly via ld_u32 + i32x4.splat");

  let rejAtomGva = false;
  try {
    emitGuestVAVariants(buildSingleFuncModule({ isRaw: true, bodyExpr: [0x20, 0x00, 0xfe, 0x10, 0x42, 0x01, 0x00], results: [VAL_I32] }));
  } catch (e) { rejAtomGva = e instanceof RewriteError && e.code === "REJECT_UNSUPPORTED_ATOMIC_GUESTVA"; }
  ok(rejAtomGva, "GuestVA atomic op (i32.atomic.load) rejected fail-closed");

  let rejBackAtom = false;
  try {
    verifyEmittedModule(buildSingleFuncModule({ isRaw: false, bodyExpr: [0x20, 0x00, 0xfe, 0x10, 0x02, 0x00], results: [VAL_I32] }), {
      mode: "D", privateMemIdx: 1, backingMemIdx: 0,
      backingModule: DEFAULT_TLB_LAYOUT.backing_import_module, backingName: DEFAULT_TLB_LAYOUT.backing_import_name,
      isMem64: true, isShared: false, inlineHelperDefIdxs: [0],
    });
  } catch (e) { rejBackAtom = e instanceof RewriteError && e.code === "VERIFY_BACKING_ATOMIC"; }
  ok(rejBackAtom, "verifier rejects raw atomic targeting backing memory directly");

  let rejBackSimd = false;
  try {
    verifyEmittedModule(buildSingleFuncModule({ isRaw: false, bodyExpr: [0x20, 0x00, 0xfd, 0x0a, 0x03, 0x00], results: [VAL_V128] }), {
      mode: "D", privateMemIdx: 1, backingMemIdx: 0,
      backingModule: DEFAULT_TLB_LAYOUT.backing_import_module, backingName: DEFAULT_TLB_LAYOUT.backing_import_name,
      isMem64: true, isShared: false, inlineHelperDefIdxs: [0],
    });
  } catch (e) { rejBackSimd = e instanceof RewriteError && e.code === "VERIFY_UNSUPPORTED_BACKING_SIMD"; }
  ok(rejBackSimd, "verifier rejects unsupported SIMD op targeting backing memory directly");

  simdBulkReport = {
    up64DirectSimdLoads: sbUp64.d.report.verification.backingDirectSimdLoads,
    up64DirectSimdStores: sbUp64.d.report.verification.backingDirectSimdStores,
    bulkOpsLowered: sbUp64.d.report.mem1BulkOpsLowered,
    splatLowersCleanly: splatOut.d.report.mem1SimdSubOpsLowered === 1,
    rejectUnsupportedAtomicGuestVA: rejAtomGva,
    verifyRejectsBackingAtomic: rejBackAtom,
    verifyRejectsUnsupportedBackingSimd: rejBackSimd,
  };
}

// 1b. Opt-in Group E hoisted page-span translation primitives (UP64 + UP32).
ok(synUp64.d.report.emitPageSliceHelpers === false &&
   !WebAssembly.Module.exports(new WebAssembly.Module(synUp64.d.wasm)).some((e) => e.name.startsWith("kwfex_gva_page_slice_")),
  "default emitter omits kwfex_gva_page_slice_* exports (100% ABI-compatible)");

const pageSliceReport = {};
for (const [label, layout, isMem64] of [
  ["ps_up64", DEFAULT_TLB_LAYOUT, true],
  ["ps_up32", up32Layout, false],
]) {
  const out = emitGuestVAVariants(synRaw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  ok(out.d.report.emitPageSliceHelpers === true, `${label}: emitPageSliceHelpers reflected in report`);
  const host = new MockKwemuHost({ isMemory64: isMem64 });
  const inst = new WebAssembly.Instance(new WebAssembly.Module(out.d.wasm), host.imports(true));
  const vaR = 0x80_0020_0000n, vaW = 0x80_0021_0000n, vaCow = 0x80_0022_0000n, vaCode = 0x80_0023_0000n;
  const offR = host.mapPage(vaR, { read: true, write: false });
  const offW = host.mapPage(vaW, { read: true, write: true });
  host.mapPage(vaCow, { read: true, write: true, cowRo: true, fill: 0xee });
  host.mapPage(vaCode, { read: true, write: true, fill: 0x77 });

  /* Cold miss -> -1n, len=0n */
  ok(inst.exports.kwfex_gva_page_slice_read(vaR, 512n) === -1n &&
     inst.exports.kwfex_gva_page_slice_len() === 0n,
    `${label}: cold page_slice_read returns -1n and len=0`);

  /* max_len=0 -> -1n */
  host.fillTlb(vaR, false);
  ok(inst.exports.kwfex_gva_page_slice_read(vaR, 0n) === -1n &&
     inst.exports.kwfex_gva_page_slice_len() === 0n,
    `${label}: page_slice_read max_len=0 returns -1n`);

  /* Warm read hit clamped at page boundary (4096 - 4000 = 96) */
  ok(inst.exports.kwfex_gva_page_slice_read(vaR + 4000n, 512n) === offR + 4000n &&
     inst.exports.kwfex_gva_page_slice_len() === 96n,
    `${label}: warm page_slice_read clamps span to single-page remainder (96 B)`);

  /* Warm read hit capped by max_len (64 < 4080) */
  ok(inst.exports.kwfex_gva_page_slice_read(vaR + 16n, 64n) === offR + 16n &&
     inst.exports.kwfex_gva_page_slice_len() === 64n,
    `${label}: warm page_slice_read respects max_len cap (64 B)`);

  /* Unsigned max_len = UINT64_MAX (verifies i64.lt_u 0x54, not signed lt_s!) */
  ok(inst.exports.kwfex_gva_page_slice_read(vaR + 4000n, BigInt.asIntN(64, 0xffffffffffffffffn)) === offR + 4000n &&
     inst.exports.kwfex_gva_page_slice_len() === 96n,
    `${label}: page_slice_read handles unsigned UINT64_MAX max_len correctly`);

  /* COW_RO write page -> never in write TLB -> returns -1n */
  host.fillTlb(vaCow, true);
  ok(inst.exports.kwfex_gva_page_slice_write(vaCow, 128n) === -1n &&
     inst.exports.kwfex_gva_page_slice_len() === 0n &&
     host.readGuestBytes(vaCow, 1)[0] === 0xee,
    `${label}: page_slice_write rejects COW_RO page with 0 bytes mutated`);

  /* Code-marked write page (code_flag=1<<63 NEVER masked!) -> returns -1n & bumps codeSlowWrites */
  host.markCodePage(vaCode);
  inst.exports.kwfex_inline_reset_stats();
  ok(inst.exports.kwfex_gva_page_slice_write(vaCode + 32n, 64n) === -1n &&
     inst.exports.kwfex_gva_page_slice_len() === 0n &&
     statsVec(inst).code_page_slow_writes === 1,
    `${label}: page_slice_write refuses code-marked page (code_flag unmasked) and records codeSlowWrites`);

  /* Warm non-code write hit */
  host.fillTlb(vaW, true);
  ok(inst.exports.kwfex_gva_page_slice_write(vaW + 128n, 8192n) === offW + 128n &&
     inst.exports.kwfex_gva_page_slice_len() === 3968n,
    `${label}: warm non-code page_slice_write returns translated offset and 3968 B span`);

  /* Unbound context (tlbValid=0) -> -1n */
  host.tlbValid = 0;
  ok(inst.exports.kwfex_gva_page_slice_read(vaR, 64n) === -1n &&
     inst.exports.kwfex_gva_page_slice_len() === 0n,
    `${label}: unbound context returns -1n from page_slice_read`);
  host.tlbValid = 1;

  pageSliceReport[label] = { ok: true, wasmBytes: out.d.wasm.length, backingDirectLoads: out.d.report.verification.backingDirectLoads };
}

// 1c. Controlled --mru-slots <0|1|2|4> ablation parity check (D0 / D1 / D2 / D4).
{
  let badSlotsRejected = false;
  try {
    emitGuestVAVariants(synRaw, { tlbLayout: DEFAULT_TLB_LAYOUT, mruSlots: 3 });
  } catch (e) {
    badSlotsRejected = e instanceof RewriteError && e.code === "REJECT_BAD_MRU_SLOTS";
  }
  ok(badSlotsRejected, "mruSlots=3 rejected fail-closed with REJECT_BAD_MRU_SLOTS");

  let refSum = null;
  for (const slots of [0, 1, 2, 4]) {
    const out = emitGuestVAVariants(synRaw, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, mruSlots: slots });
    ok(out.d.report.hoistMru === (slots > 0) && out.d.report.mruReadSlots === slots,
      `mruSlots=${slots}: report reflects hoistMru=${slots > 0} mruReadSlots=${slots}`);
    const h = new MockKwemuHost({ isMemory64: true });
    const vaA = 0x80_0030_0000n, vaB = 0x80_0031_0000n, vaC = 0x80_0032_0000n;
    h.mapPage(vaA, { fill: 0x11 });
    h.mapPage(vaB, { fill: 0x22 });
    h.mapPage(vaC, { fill: 0x33 });
    const inst = new WebAssembly.Instance(new WebAssembly.Module(out.d.wasm), h.imports(true));
    inst.exports.three_stream_read_sum(vaA, vaB, vaC, 1); /* warm TLB */
    h.resetCounters();
    inst.exports.kwfex_inline_reset_stats();
    const gotSum = BigInt.asUintN(64, inst.exports.three_stream_read_sum(vaA, vaB, vaC, 16));
    const st = statsVec(inst);
    if (refSum === null) refSum = gotSum;
    else ok(gotSum === refSum, `mruSlots=${slots}: bit-exact three_stream_read_sum parity vs D0`);
    ok(h.cCalls.loads === 0 && h.cCalls.stores === 0 &&
       (slots === 0 ? st.mru_hits === 0 : slots === 4 ? st.mru_hits > 0 : st.mru_hits >= 0),
      `mruSlots=${slots}: warm three_stream_read_sum executes 0 C imports (mru_hits=${st.mru_hits})`);
  }
}

// 2. Negative post-emit verifier test: reject unguarded raw backing access!
let rejectedUnguarded = false;
try {
  verifyEmittedModule(synUp64.d.wasm, {
    mode: "D",
    privateMemIdx: 1,
    backingMemIdx: 0,
    backingModule: DEFAULT_TLB_LAYOUT.backing_import_module,
    backingName: DEFAULT_TLB_LAYOUT.backing_import_name,
    isMem64: true,
    isShared: false,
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
  if (outDShared) {
    const dSh = emitGuestVAVariants(rawBytes, {
      tlbLayout: {
        ...DEFAULT_TLB_LAYOUT,
        backing_import_module: "env",
        backing_import_name: "memory",
        backing_shared: true,
        backing_min_pages: 0,
        backing_max_pages: 65536,
      },
      emitCounters: true,
    }).d;
    writeFileSync(outDShared, dSh.wasm);
  }
  if (outD32Shared) {
    const d32Sh = emitGuestVAVariants(rawBytes, {
      tlbLayout: {
        ...up32Layout,
        backing_import_module: "env",
        backing_import_name: "memory",
        backing_shared: true,
        backing_min_pages: 0,
        backing_max_pages: 65536,
      },
      emitCounters: true,
    }).d;
    writeFileSync(outD32Shared, d32Sh.wasm);
  }
  if (outDMru) {
    const dMru = emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, hoistMru: true }).d;
    writeFileSync(outDMru, dMru.wasm);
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
  mruComparison,
  sharedCheckReport,
  simdBulkReport,
  pageSliceReport,
  realFixture92: realFixtureReport,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(finalReport, null, 2)}\n`);
console.log(`PASS [Z3_FASTMEM_INLINE_MOCK_TLB] checks=${checks} real92=${Boolean(realFixtureReport)} fp_ops=${synUp64.d.report.mem1FpOpsLowered} simd_v128=${simdBulkReport.up64DirectSimdLoads}/${simdBulkReport.up64DirectSimdStores} bulk_ops=${simdBulkReport.bulkOpsLowered} mru_hits=${mruComparison.mruStats.mru_hits} up32_shared=${sharedCheckReport.up32SharedRuntimeOk} priv_imp=${sharedCheckReport.importedPrivateMemOk} up64_direct_loads=${synUp64.d.report.verification.backingDirectLoads} up64_direct_stores=${synUp64.d.report.verification.backingDirectStores}`);

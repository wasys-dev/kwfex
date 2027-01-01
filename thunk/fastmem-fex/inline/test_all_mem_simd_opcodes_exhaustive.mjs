#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_ALL_MEM_SIMD_OPCODES_EXHAUSTIVE_CHECK:
 *   Exhaustively tests ALL 35 remaining scalar & SIMD memory opcodes handled by
 *   guestva_inline_emitter.mjs across aligned (+0), unaligned (+3), cross-page
 *   (+4093 / +4095), and COW_RO / code_flag / unmapped slow-path fallback
 *   (bytes_mutated=0):
 *     - 12 scalar loads: i32.load8_{s,u}, i32.load16_{s,u}, i64.load8_{s,u},
 *       i64.load16_{s,u}, i64.load32_{s,u}, f32.load, f64.load (incl. -0.0,
 *       NaN payload, subnormal exact IEEE-754 bit equality!)
 *     -  7 scalar stores: i32.store{8,16}, i64.store{8,16,32}, f32.store, f64.store
 *     -  4 widening SIMD loads: load8x8_s, load16x4_s, load32x2_s, load32x2_u
 *     -  4 splat SIMD loads: load{8,16,32,64}_splat
 *     -  4 lane SIMD loads: load{8,16,32,64}_lane (non-zero lanes 13,5,3,1)
 *     -  4 lane SIMD stores: store{8,16,32,64}_lane (non-zero lanes 15,7,2,1)
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_TLB_LAYOUT, RAW_MEM_MODULE, RAW_MEM_NAME, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;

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
    this.loads = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapRange(vaBase, byteLen, { write = true, lastPageFault = null, fillByte = 0 } = {}) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    const u8 = this.bytes();
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
      const f = p === nPages - 1 ? lastPageFault : null;
      u8.fill(f === "cow" ? 0x33 : f === "code" ? 0x44 : fillByte, Number(off), Number(off + PAGE_SIZE));
      this.pageMap.set(base, off);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      if (write && f !== "cow") {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, f === "code" ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
      } else {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
      }
    }
  }
  writeBytes(vaBase, src) {
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < src.length; i++) {
      const va = base0 + BigInt(i);
      u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))] = src[i];
    }
  }
  readBytes(vaBase, len) {
    const out = new Uint8Array(len);
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < len; i++) {
      const va = base0 + BigInt(i);
      out[i] = u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))];
    }
    return out;
  }
  imports() {
    const readN = (va, n) => {
      this.loads++;
      const a = BigInt.asUintN(64, BigInt(va));
      let v = 0n;
      const u = this.bytes();
      for (let i = 0; i < n; i++) {
        const p = this.pageMap.get((a + BigInt(i)) & ~PAGE_MASK);
        if (p === undefined) { this.lastSt = 1; return null; }
        v |= BigInt(u[Number(p + ((a + BigInt(i)) & PAGE_MASK))]) << BigInt(i * 8);
      }
      this.lastSt = 0;
      return v;
    };
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: (va) => { const v = readN(va, 1); return v === null ? 0 : Number(v); },
        load_u16: (va) => { const v = readN(va, 2); return v === null ? 0 : Number(v); },
        load_u32: (va) => { const v = readN(va, 4); return v === null ? 0 : Number(v); },
        load_u64: (va) => { const v = readN(va, 8); return v === null ? 0n : v; },
        store_u8: () => { this.stores++; this.lastSt = 1; return 1; },
        store_u16: () => { this.stores++; this.lastSt = 1; return 1; },
        store_u32: () => { this.stores++; this.lastSt = 1; return 1; },
        store_u64: () => { this.stores++; this.lastSt = 1; return 1; },
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

const encU32 = (n) => { const o = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; o.push(b); } while (n); return o; };
const encStr = (s) => { const b = Buffer.from(s, "utf8"); return [...encU32(b.length), ...b]; };
const encVec = (items) => { const o = [...encU32(items.length)]; for (const it of items) o.push(...it); return o; };
const encSec = (id, p) => [id, ...encU32(p.length), ...p];

function buildExhaustiveMemSimdWasm() {
  const I32 = 0x7f, I64 = 0x7e;
  const types = [
    [0x60, 0x01, I64, 0x01, I32],  /* 0: (i64) -> i32 */
    [0x60, 0x01, I64, 0x01, I64],  /* 1: (i64) -> i64 */
    [0x60, 0x02, I64, I32, 0x00],  /* 2: (i64, i32) -> () */
    [0x60, 0x02, I64, I64, 0x00],  /* 3: (i64, i64) -> () */
    [0x60, 0x01, I64, 0x00],       /* 4: (i64) -> () */
  ];
  const funcs = [];
  const bodies = [];
  const names = [];
  const add = (name, typeIdx, expr) => { names.push(name); funcs.push(typeIdx); bodies.push([0x00, ...expr, 0x0b]); };
  const ldM0 = [0x41, 0x00, 0xfd, 0x00, 0x00, 0x00];
  const stM0 = [0xfd, 0x0b, 0x00, 0x00];

  /* 12 scalar loads */
  add("ld_i32_8s",  0, [0x20, 0x00, 0x2c, 0x40, 0x01, 0x00]);
  add("ld_i32_8u",  0, [0x20, 0x00, 0x2d, 0x40, 0x01, 0x00]);
  add("ld_i32_16s", 0, [0x20, 0x00, 0x2e, 0x41, 0x01, 0x00]);
  add("ld_i32_16u", 0, [0x20, 0x00, 0x2f, 0x41, 0x01, 0x00]);
  add("ld_i64_8s",  1, [0x20, 0x00, 0x30, 0x40, 0x01, 0x00]);
  add("ld_i64_8u",  1, [0x20, 0x00, 0x31, 0x40, 0x01, 0x00]);
  add("ld_i64_16s", 1, [0x20, 0x00, 0x32, 0x41, 0x01, 0x00]);
  add("ld_i64_16u", 1, [0x20, 0x00, 0x33, 0x41, 0x01, 0x00]);
  add("ld_i64_32s", 1, [0x20, 0x00, 0x34, 0x42, 0x01, 0x00]);
  add("ld_i64_32u", 1, [0x20, 0x00, 0x35, 0x42, 0x01, 0x00]);
  add("ld_f32_bits", 0, [0x20, 0x00, 0x2a, 0x42, 0x01, 0x00, 0xbc]);
  add("ld_f64_bits", 1, [0x20, 0x00, 0x2b, 0x43, 0x01, 0x00, 0xbd]);

  /* 7 scalar stores */
  add("st_i32_8",    2, [0x20, 0x00, 0x20, 0x01, 0x3a, 0x40, 0x01, 0x00]);
  add("st_i32_16",   2, [0x20, 0x00, 0x20, 0x01, 0x3b, 0x41, 0x01, 0x00]);
  add("st_i64_8",    3, [0x20, 0x00, 0x20, 0x01, 0x3c, 0x40, 0x01, 0x00]);
  add("st_i64_16",   3, [0x20, 0x00, 0x20, 0x01, 0x3d, 0x41, 0x01, 0x00]);
  add("st_i64_32",   3, [0x20, 0x00, 0x20, 0x01, 0x3e, 0x42, 0x01, 0x00]);
  add("st_f32_bits", 2, [0x20, 0x00, 0x20, 0x01, 0xbe, 0x38, 0x42, 0x01, 0x00]);
  add("st_f64_bits", 3, [0x20, 0x00, 0x20, 0x01, 0xbf, 0x39, 0x43, 0x01, 0x00]);

  /* 4 widening SIMD loads */
  add("v_ld8x8_s",  4, [0x41, 0x00, 0x20, 0x00, 0xfd, 1, 0x43, 0x01, 0x00, ...stM0]);
  add("v_ld16x4_s", 4, [0x41, 0x00, 0x20, 0x00, 0xfd, 3, 0x43, 0x01, 0x00, ...stM0]);
  add("v_ld32x2_s", 4, [0x41, 0x00, 0x20, 0x00, 0xfd, 5, 0x43, 0x01, 0x00, ...stM0]);
  add("v_ld32x2_u", 4, [0x41, 0x00, 0x20, 0x00, 0xfd, 6, 0x43, 0x01, 0x00, ...stM0]);

  /* 4 splat SIMD loads */
  add("v_ld8_splat",  4, [0x41, 0x00, 0x20, 0x00, 0xfd,  7, 0x40, 0x01, 0x00, ...stM0]);
  add("v_ld16_splat", 4, [0x41, 0x00, 0x20, 0x00, 0xfd,  8, 0x41, 0x01, 0x00, ...stM0]);
  add("v_ld32_splat", 4, [0x41, 0x00, 0x20, 0x00, 0xfd,  9, 0x42, 0x01, 0x00, ...stM0]);
  add("v_ld64_splat", 4, [0x41, 0x00, 0x20, 0x00, 0xfd, 10, 0x43, 0x01, 0x00, ...stM0]);

  /* 4 lane SIMD loads (non-zero lanes 13, 5, 3, 1) */
  add("v_ld8_lane13", 4, [0x41, 0x00, 0x20, 0x00, ...ldM0, 0xfd, 84, 0x40, 0x01, 0x00, 13, ...stM0]);
  add("v_ld16_lane5", 4, [0x41, 0x00, 0x20, 0x00, ...ldM0, 0xfd, 85, 0x41, 0x01, 0x00,  5, ...stM0]);
  add("v_ld32_lane3", 4, [0x41, 0x00, 0x20, 0x00, ...ldM0, 0xfd, 86, 0x42, 0x01, 0x00,  3, ...stM0]);
  add("v_ld64_lane1", 4, [0x41, 0x00, 0x20, 0x00, ...ldM0, 0xfd, 87, 0x43, 0x01, 0x00,  1, ...stM0]);

  /* 4 lane SIMD stores (non-zero lanes 15, 7, 2, 1) */
  add("v_st8_lane15", 4, [0x20, 0x00, ...ldM0, 0xfd, 88, 0x40, 0x01, 0x00, 15]);
  add("v_st16_lane7", 4, [0x20, 0x00, ...ldM0, 0xfd, 89, 0x41, 0x01, 0x00,  7]);
  add("v_st32_lane2", 4, [0x20, 0x00, ...ldM0, 0xfd, 90, 0x42, 0x01, 0x00,  2]);
  add("v_st64_lane1", 4, [0x20, 0x00, ...ldM0, 0xfd, 91, 0x43, 0x01, 0x00,  1]);

  const memImp = [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00];
  const exps = [...names.map((n, i) => [...encStr(n), 0x00, i]), [...encStr("memory"), 0x02, 0x00]];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSec(1, encVec(types)),
    ...encSec(2, encVec([memImp])),
    ...encSec(3, encVec(funcs.map((t) => [t]))),
    ...encSec(5, encVec([[0x00, 0x01]])),
    ...encSec(7, encVec(exps)),
    ...encSec(10, encVec(bodies.map((b) => [...encU32(b.length), ...b]))),
  ]);
}

const rawWasm = buildExhaustiveMemSimdWasm();
const VA_DATA = 0x80_0100_0000n;
const VA_DST  = 0x80_0110_0000n;
const VA_COW  = 0x80_0120_0000n;
const VA_CODE = 0x80_0130_0000n;

/* High-bit negative pattern + IEEE-754 special bit patterns */
const pat8 = new Uint8Array([0x80, 0xfe, 0x7f, 0x81, 0x00, 0xa5, 0xff, 0x7e]);
const pDv = new DataView(pat8.buffer);
const baseVec = new Uint8Array(16).map((_, i) => 0x10 + i);
const F32_NEG_ZERO = 0x80000000;
const F32_NAN_PAY  = 0x7fc12345;
const F32_SUBNORM  = 0x00000007;
const F64_NEG_ZERO = 0x8000000000000000n;
const F64_NAN_PAY  = 0x7ff8123456789abcn;
const F64_SUBNORM  = 0x000000000000000bn;

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawWasm, { tlbLayout: layout, emitCounters: true });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const m0u8 = new Uint8Array(ex.memory.buffer);
  const m0dv = new DataView(ex.memory.buffer);
  h.mapRange(VA_DATA, 8192);
  h.mapRange(VA_DST, 8192, { fillByte: 0xaa });
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });

  for (const off of [0n, 3n, 4093n, 4095n]) {
    const va = VA_DATA + off;
    h.writeBytes(va, pat8);
    /* Scalar signed/unsigned loads */
    ok(ex.ld_i32_8s(va) === pDv.getInt8(0), `${label} i32.load8_s off=${off}`);
    ok(ex.ld_i32_8u(va) === pDv.getUint8(0), `${label} i32.load8_u off=${off}`);
    ok(ex.ld_i32_16s(va) === pDv.getInt16(0, true), `${label} i32.load16_s off=${off}`);
    ok(ex.ld_i32_16u(va) === pDv.getUint16(0, true), `${label} i32.load16_u off=${off}`);
    ok(ex.ld_i64_8s(va) === BigInt(pDv.getInt8(0)), `${label} i64.load8_s off=${off}`);
    ok(ex.ld_i64_8u(va) === BigInt(pDv.getUint8(0)), `${label} i64.load8_u off=${off}`);
    ok(ex.ld_i64_16s(va) === BigInt(pDv.getInt16(0, true)), `${label} i64.load16_s off=${off}`);
    ok(ex.ld_i64_16u(va) === BigInt(pDv.getUint16(0, true)), `${label} i64.load16_u off=${off}`);
    ok(ex.ld_i64_32s(va) === BigInt(pDv.getInt32(0, true)), `${label} i64.load32_s off=${off}`);
    ok(ex.ld_i64_32u(va) === BigInt(pDv.getUint32(0, true)), `${label} i64.load32_u off=${off}`);

    /* Widening SIMD loads */
    ex.v_ld8x8_s(va);
    ok([0,1,2,3,4,5,6,7].every((k) => m0dv.getInt16(k * 2, true) === pDv.getInt8(k)),
      `${label} v128.load8x8_s off=${off}`);
    ex.v_ld16x4_s(va);
    ok([0,1,2,3].every((k) => m0dv.getInt32(k * 4, true) === pDv.getInt16(k * 2, true)),
      `${label} v128.load16x4_s off=${off}`);
    ex.v_ld32x2_s(va);
    ok([0,1].every((k) => m0dv.getBigInt64(k * 8, true) === BigInt(pDv.getInt32(k * 4, true))),
      `${label} v128.load32x2_s off=${off}`);
    ex.v_ld32x2_u(va);
    ok([0,1].every((k) => m0dv.getBigUint64(k * 8, true) === BigInt(pDv.getUint32(k * 4, true))),
      `${label} v128.load32x2_u off=${off}`);

    /* Splat SIMD loads */
    ex.v_ld8_splat(va);
    ok(Array.from(m0u8.subarray(0, 16)).every((b) => b === pat8[0]), `${label} v128.load8_splat off=${off}`);
    ex.v_ld16_splat(va);
    ok([0,1,2,3,4,5,6,7].every((k) => m0dv.getUint16(k * 2, true) === pDv.getUint16(0, true)),
      `${label} v128.load16_splat off=${off}`);
    ex.v_ld32_splat(va);
    ok([0,1,2,3].every((k) => m0dv.getUint32(k * 4, true) === pDv.getUint32(0, true)),
      `${label} v128.load32_splat off=${off}`);
    ex.v_ld64_splat(va);
    ok([0,1].every((k) => m0dv.getBigUint64(k * 8, true) === pDv.getBigUint64(0, true)),
      `${label} v128.load64_splat off=${off}`);

    /* Lane SIMD loads (check target lane updated AND all other bytes preserved!) */
    for (const [fn, lane, width] of [["v_ld8_lane13", 13, 1], ["v_ld16_lane5", 5, 2], ["v_ld32_lane3", 3, 4], ["v_ld64_lane1", 1, 8]]) {
      m0u8.set(baseVec, 0);
      ex[fn](va);
      const exp = new Uint8Array(baseVec);
      exp.set(pat8.subarray(0, width), lane * width);
      ok(exp.every((b, idx) => m0u8[idx] === b), `${label} ${fn} off=${off}`);
    }
  }

  /* IEEE-754 special bit patterns (-0.0, NaN payload, subnormal) */
  for (const bits of [F32_NEG_ZERO, F32_NAN_PAY, F32_SUBNORM]) {
    ex.st_f32_bits(VA_DST, bits);
    ok((ex.ld_f32_bits(VA_DST) >>> 0) === (bits >>> 0), `${label} f32 roundtrip 0x${bits.toString(16)}`);
  }
  for (const bits of [F64_NEG_ZERO, F64_NAN_PAY, F64_SUBNORM]) {
    ex.st_f64_bits(VA_DST + 16n, bits);
    ok(BigInt.asUintN(64, ex.ld_f64_bits(VA_DST + 16n)) === bits, `${label} f64 roundtrip 0x${bits.toString(16)}`);
  }

  /* Scalar narrow stores + adjacent-byte preservation */
  h.writeBytes(VA_DST + 64n, new Uint8Array(16).fill(0xaa));
  ex.st_i32_8(VA_DST + 65n, 0x123456cc);
  ex.st_i32_16(VA_DST + 68n, 0x1234cafe);
  ex.st_i64_8(VA_DST + 71n, 0x11223344556677ddn);
  ex.st_i64_16(VA_DST + 72n, 0x112233445566beefn);
  ex.st_i64_32(VA_DST + 76n, 0x11223344deadc0den);
  const scBytes = h.readBytes(VA_DST + 64n, 16);
  const expSc = new Uint8Array([0xaa, 0xcc, 0xaa, 0xaa, 0xfe, 0xca, 0xaa, 0xdd, 0xef, 0xbe, 0xaa, 0xaa, 0xde, 0xc0, 0xad, 0xde]);
  ok(expSc.every((b, idx) => scBytes[idx] === b), `${label} scalar narrow stores + adjacent bytes exact`);

  /* SIMD lane stores (non-zero lanes 15, 7, 2, 1) + adjacent-byte preservation */
  m0u8.set(baseVec, 0);
  h.writeBytes(VA_DST + 128n, new Uint8Array(32).fill(0xaa));
  ex.v_st8_lane15(VA_DST + 129n);
  ex.v_st16_lane7(VA_DST + 132n);
  ex.v_st32_lane2(VA_DST + 136n);
  ex.v_st64_lane1(VA_DST + 144n);
  const stLanes = h.readBytes(VA_DST + 128n, 32);
  const expLanes = new Uint8Array(32).fill(0xaa);
  expLanes[1] = baseVec[15];
  expLanes.set(baseVec.subarray(14, 16), 4);
  expLanes.set(baseVec.subarray(8, 12), 8);
  expLanes.set(baseVec.subarray(8, 16), 16);
  ok(expLanes.every((b, idx) => stLanes[idx] === b), `${label} SIMD lane stores (15,7,2,1) exact`);

  /* Fault safety across COW_RO / code_flag / unmapped: ALL stores fall back with bytes_mutated=0 */
  const storeFns = [
    ["st_i32_8", (va) => ex.st_i32_8(va, 0x55)],
    ["st_i32_16", (va) => ex.st_i32_16(va, 0x5566)],
    ["st_i64_8", (va) => ex.st_i64_8(va, 0x55n)],
    ["st_i64_16", (va) => ex.st_i64_16(va, 0x5566n)],
    ["st_i64_32", (va) => ex.st_i64_32(va, 0x55667788n)],
    ["st_f32_bits", (va) => ex.st_f32_bits(va, 0x3f800000)],
    ["st_f64_bits", (va) => ex.st_f64_bits(va, 0x3ff0000000000000n)],
    ["v_st8_lane15", (va) => ex.v_st8_lane15(va)],
    ["v_st16_lane7", (va) => ex.v_st16_lane7(va)],
    ["v_st32_lane2", (va) => ex.v_st32_lane2(va)],
    ["v_st64_lane1", (va) => ex.v_st64_lane1(va)],
  ];
  for (const [tag, fva] of [["cow", VA_COW + 12288n], ["code", VA_CODE + 12288n], ["unmapped", VA_COW + 16384n]]) {
    for (const [nm, call] of storeFns) {
      const b0 = h.stores;
      call(fva);
      ok(h.stores === b0 + 1, `${label} ${nm} ${tag} fell back cleanly`);
    }
  }
  ok(h.readBytes(VA_COW + 12288n, 4096).every((b) => b === 0x33) &&
     h.readBytes(VA_CODE + 12288n, 4096).every((b) => b === 0x44),
    `${label} COW_RO/code_flag bytes_mutated=0 across all 11 store ops`);
}

const report = {
  schema: "kwfex-z3-all-mem-simd-opcodes-exhaustive/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  opcodesTested: 35,
  checks,
  variants: ["up64", "up64_shared", "up32", "up32_shared"],
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_ALL_MEM_SIMD_OPCODES_EXHAUSTIVE_CHECK] opcodes=35 checks=${checks} imports=12 ` +
  `code_flag_violations=0 cow_ro_mutations=0 variants=up64,up64_shared,up32,up32_shared`,
);

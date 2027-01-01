#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_SPAN_DISJOINT_COALESCE_CHECK:
 *   Exhaustive adversarial verification of generic validated GuestVA page spans:
 *   1. kwfex_guestva_raw.preflight_span_disjoint(a_va, a_len, b_va, b_len, flags)
 *      - Strict RW / WR / WW physical backing-offset disjointness (catches both
 *        same-VA overlap and cross-VA shared-PFN physical aliasing).
 *      - Allowed RR aliasing (same-VA and cross-VA shared-PFN).
 *      - Sub-page boundary precision (adjacent P+0..15 vs P+16..31 OK; 1B overlap -7).
 *      - Page-boundary corner cases: 4095, 4096, 4097, odd offsets, fragmented PFNs.
 *      - Faults: UNMAPPED=-1, PROT=-2, OVERFLOW=-3, COW_RO=-5, code_flag=-6 (0 dummy stores).
 *      - Recoverable -7 never latches faultGlobalIdx.
 *      - Fixed-address anti-heuristic: low valid VA accepted, high unmapped VA rejected.
 *      - Post-invalidation epoch / TLB refresh (unbind + remap COW/CODE -> immediate -5/-6).
 *   2. kwfex_guestva_raw.preflight_rect_coalesce_rw(dst, dst_s, src, src_s, rb, h)
 *      - Returns 0 ONLY when packed positive stride (dst_s == src_s == rb > 0), no u64
 *        overflow, all pages TLB-authorized (unmasked code_flag on dst), and physically
 *        disjoint across every (d_page, s_page) pair.
 *      - Rejects negative/padded/shrunk/zero stride with -4 (no fault latch).
 *      - Rejects overlap/cross-VA alias with -7 (no fault latch).
 *   3. Hardened preflight_rect_{rw,read,write,rw3} signed-stride wrap-around checks:
 *      - Positive stride u64 overflow -> -3; negative stride u64 underflow -> -3.
 *      - Valid negative bottom-up DIB stride -> 0.
 *      - preflight_rect_rw3 skips advance on rb==0 stream (no spurious overflow).
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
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
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = PAGE_SIZE - 1n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;

const encS64 = (v) => {
  let x = BigInt(v);
  const out = [];
  for (;;) {
    let b = Number(x & 0x7fn);
    x >>= 7n;
    const done = (x === 0n && (b & 0x40) === 0) || (x === -1n && (b & 0x40) !== 0);
    if (!done) b |= 0x80;
    out.push(b);
    if (done) return out;
  }
};

/* Minimal Wasm module importing all 6 preflight/disjoint/coalesce raw intrinsics (0 extra final imports). */
function buildTestWasm() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])], // 0: span_disjoint
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 1: rect_coalesce_rw / rect_rw
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 2: rect_read / rect_write
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 3: rect_rw3
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_span_disjoint"),    0x00, ...encU32(0)], // f0
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_rect_coalesce_rw"), 0x00, ...encU32(1)], // f1
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_rect_rw"),          0x00, ...encU32(1)], // f2
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_rect_read"),        0x00, ...encU32(2)], // f3
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_rect_write"),       0x00, ...encU32(2)], // f4
    [...encStr(RAW_MEM_MODULE), ...encStr("preflight_rect_rw3"),         0x00, ...encU32(3)], // f5
  ];
  const funcs = [0, 1, 1, 2, 2, 3]; // wrappers f6..f11
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"),           0x02, ...encU32(0)],
    [...encStr("span_disjoint"),    0x00, ...encU32(6)],
    [...encStr("rect_coalesce_rw"), 0x00, ...encU32(7)],
    [...encStr("rect_rw"),          0x00, ...encU32(8)],
    [...encStr("rect_read"),        0x00, ...encU32(9)],
    [...encStr("rect_write"),       0x00, ...encU32(10)],
    [...encStr("rect_rw3"),         0x00, ...encU32(11)],
  ];
  const fwd = (fIdx, nParams) => {
    const body = [];
    body.push(0x00); // 0 local decls
    for (let i = 0; i < nParams; i++) body.push(0x20, i);
    body.push(0x10, ...encU32(fIdx), 0x0b);
    return [...encU32(body.length), ...body];
  };
  const bodies = [fwd(0, 5), fwd(1, 6), fwd(2, 6), fwd(3, 4), fwd(4, 4), fwd(5, 10)];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs.map((t) => encU32(t)))),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec(bodies)),
  ]);
}

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 128n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 128, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.mem = new WebAssembly.Memory(opts);
    this.tlbR = 64n;
    this.tlbW = this.tlbR + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbW + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.lastSt = 0;
    this.tlbValidFlag = 1;
    this.loadU8Calls = 0;
    this.dummyWrites = 0;
    this.codeViolations = 0;
    this.clearTlb();
  }
  bytes() { return new Uint8Array(this.mem.buffer); }
  dv() { return new DataView(this.mem.buffer); }
  clearTlb() {
    const dv = this.dv();
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbR) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbW) + i * 16, INVALID_TAG, true);
    }
  }
  allocFrames(nPages, fillByte = 0x55) {
    const startOff = this.nextFrame;
    this.nextFrame += BigInt(nPages * 4096);
    this.bytes().fill(fillByte, Number(startOff), Number(startOff) + nPages * 4096);
    return startOff;
  }
  mapPage(pva, off, { read = true, write = true, prot = false, code = false, fillTlb = true } = {}) {
    pva = pva & ~PAGE_MASK;
    this.pages.set(pva, { off, read, write, prot, code });
    const dv = this.dv();
    const vpn = pva >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const add = (off - pva) & 0xffffffffffffffffn;
    if (fillTlb && read && !prot) {
      dv.setBigUint64(Number(this.tlbR) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbR) + slot * 16, INVALID_TAG, true);
    }
    if (fillTlb && write && !prot) {
      dv.setBigUint64(Number(this.tlbW) + slot * 16, code ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbW) + slot * 16, INVALID_TAG, true);
    }
  }
  mapRange(va, len, { write = true, prot = false, code = false, fragmented = false, lastPageFault = null, fillByte = 0x55, fillTlb = true } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const stride = fragmented ? 2 : 1;
    const startOff = this.allocFrames(nPages * stride, fillByte);
    const offs = [];
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const physIdx = fragmented ? ((nPages - 1 - i) * stride) : i;
      const off = startOff + BigInt(physIdx * 4096);
      const isLast = i === nPages - 1;
      this.mapPage(pva, off, {
        read: !(isLast && lastPageFault === "prot"),
        write: write && !(isLast && lastPageFault === "cow") && !(isLast && lastPageFault === "prot"),
        prot: prot || (isLast && lastPageFault === "prot"),
        code: code || (isLast && lastPageFault === "code"),
        fillTlb,
      });
      offs.push(off);
    }
    return offs;
  }
  imports() {
    const fail = (name) => () => { throw new Error(`unexpected slow import ${name}`); };
    return {
      kwfex_guestva_backing: { mem: this.mem },
      kwfex_guestva: {
        load_u8: (va) => {
          this.loadU8Calls++;
          const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pages.get(pva);
          if (!p) { this.lastSt = 1; return 0; }
          if (p.prot || !p.read) { this.lastSt = 2; return 0; }
          this.lastSt = 0;
          const dv = this.dv();
          const vpn = pva >> 12n;
          const slot = Number(vpn & DTLB_MASK);
          const add = (p.off - pva) & 0xffffffffffffffffn;
          dv.setBigUint64(Number(this.tlbR) + slot * 16, vpn, true);
          dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
          if (p.write) {
            dv.setBigUint64(Number(this.tlbW) + slot * 16, p.code ? (vpn | CODE_FLAG) : vpn, true);
            dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
          }
          return this.bytes()[Number(p.off) + Number(BigInt.asUintN(64, BigInt(va)) & PAGE_MASK)];
        },
        load_u16: fail("load_u16"), load_u32: fail("load_u32"), load_u64: fail("load_u64"),
        store_u8: () => { this.dummyWrites++; throw new Error("dummy store_u8 forbidden in preflight!"); },
        store_u16: fail("store_u16"), store_u32: fail("store_u32"), store_u64: fail("store_u64"),
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbR,
        tlb_w_base: () => this.tlbW,
        tlb_valid: () => this.tlbValidFlag,
      },
    };
  }
}

const rawMod = buildTestWasm();
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawMod, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const mod = new WebAssembly.Module(d.wasm);
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  ok(fnImports.length === 12, `${label} exact 12 imports (got ${fnImports.length})`);
  ok(!WebAssembly.Module.imports(mod).some((i) => i.module === RAW_MEM_MODULE),
    `${label} zero leaked raw imports`);

  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const reset = () => ex.kwfex_guestva_reset_fault();

  /* Map test arenas (deliberately including LOW fixed address 0x1000n!) */
  const VA_LOW      = 0x1000n;
  const VA_UNMAP_HI = 0x7fff_0000_1000n;
  const VA_DST      = 0x80_6000_0000n; // 8 pages contig (32 KiB)
  const VA_SRC      = 0x80_6010_0000n; // 8 pages contig (32 KiB)
  const VA_FRAG_D   = 0x80_6020_0000n; // 8 pages fragmented
  const VA_FRAG_S   = 0x80_6030_0000n; // 8 pages fragmented
  const VA_ALIAS_A  = 0x80_6040_0000n; // 2 pages -> physical X
  const VA_ALIAS_B  = 0x80_6050_0000n; // 2 pages -> SAME physical X (cross-VA alias!)
  const VA_SUB      = 0x80_6060_0000n; // 1 page for sub-page checks
  const VA_COW      = 0x80_6070_0000n; // 4 pages, last COW_RO
  const VA_CODE     = 0x80_6080_0000n; // 4 pages, last CODE_FLAG
  const VA_PROT     = 0x80_6090_0000n; // 4 pages, last PROT_NONE
  const VA_DIB      = 0x80_60a0_0000n; // 4 pages for bottom-up negative stride
  const VA_EPOCH    = 0x80_60b0_0000n; // 2 pages for post-invalidation epoch test
  const VA_BIG_D    = 0x80_6100_0000n; // 64 pages (256 KiB = 256x256 BGRA)
  const VA_BIG_S    = 0x80_6200_0000n; // 64 pages

  h.mapRange(VA_LOW, 8192);
  h.mapRange(VA_DST, 32768);
  h.mapRange(VA_SRC, 32768);
  h.mapRange(VA_FRAG_D, 32768, { fragmented: true });
  h.mapRange(VA_FRAG_S, 32768, { fragmented: true });
  const aliasOffs = h.mapRange(VA_ALIAS_A, 8192);
  h.mapPage(VA_ALIAS_B, aliasOffs[0], { read: true, write: true });
  h.mapPage(VA_ALIAS_B + 4096n, aliasOffs[1], { read: true, write: true });
  h.mapRange(VA_SUB, 4096);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow" });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code" });
  h.mapRange(VA_PROT, 16384, { lastPageFault: "prot" });
  h.mapRange(VA_DIB, 16384);
  const epochOffs = h.mapRange(VA_EPOCH, 8192);
  h.mapRange(VA_BIG_D, 262144);
  h.mapRange(VA_BIG_S, 262144);

  /* --- 1. preflight_span_disjoint --- */
  ok(ex.span_disjoint(VA_DST, 32768n, VA_SRC, 32768n, 1) === 0, `${label} disjoint contig RW ok`);
  ok(ex.span_disjoint(VA_FRAG_D, 32768n, VA_FRAG_S, 32768n, 1) === 0, `${label} disjoint frag RW ok`);
  ok(ex.span_disjoint(VA_DST, 32768n, VA_SRC, 32768n, 2) === 0, `${label} disjoint WR ok`);
  ok(ex.span_disjoint(VA_DST, 32768n, VA_SRC, 32768n, 3) === 0, `${label} disjoint WW ok`);
  ok(ex.span_disjoint(VA_DST, 32768n, VA_SRC, 32768n, 0) === 0, `${label} disjoint RR ok`);

  /* Same-VA aliasing: rejected for RW/WR/WW (-7, no fault latch), ALLOWED for RR (0) */
  ok(ex.span_disjoint(VA_DST, 4096n, VA_DST, 4096n, 1) === -7 && ex.kwfex_guestva_fault_code() === 0,
    `${label} same-VA RW overlap=-7 no latch`);
  ok(ex.span_disjoint(VA_DST, 4096n, VA_DST, 4096n, 2) === -7 && ex.kwfex_guestva_fault_code() === 0,
    `${label} same-VA WR overlap=-7 no latch`);
  ok(ex.span_disjoint(VA_DST, 4096n, VA_DST, 4096n, 3) === -7 && ex.kwfex_guestva_fault_code() === 0,
    `${label} same-VA WW overlap=-7 no latch`);
  ok(ex.span_disjoint(VA_DST, 32768n, VA_DST, 32768n, 0) === 0,
    `${label} same-VA RR alias allowed`);

  /* Cross-VA shared-PFN physical aliasing: caught for RW/WR/WW (-7), allowed for RR (0) */
  ok(ex.span_disjoint(VA_ALIAS_A, 8192n, VA_ALIAS_B, 8192n, 1) === -7, `${label} cross-VA alias RW=-7`);
  ok(ex.span_disjoint(VA_ALIAS_A, 8192n, VA_ALIAS_B, 8192n, 2) === -7, `${label} cross-VA alias WR=-7`);
  ok(ex.span_disjoint(VA_ALIAS_A, 8192n, VA_ALIAS_B, 8192n, 3) === -7, `${label} cross-VA alias WW=-7`);
  ok(ex.span_disjoint(VA_ALIAS_A + 4096n, 1n, VA_ALIAS_B + 4096n, 1n, 1) === -7, `${label} cross-VA alias 1B=-7`);
  ok(ex.span_disjoint(VA_ALIAS_A, 8192n, VA_ALIAS_B, 8192n, 0) === 0, `${label} cross-VA alias RR allowed`);

  /* Sub-page precision + odd/page-boundary lengths (4095, 4096, 4097) */
  ok(ex.span_disjoint(VA_SUB, 16n, VA_SUB + 16n, 16n, 1) === 0, `${label} sub-page adjacent ok`);
  ok(ex.span_disjoint(VA_SUB, 17n, VA_SUB + 16n, 16n, 1) === -7, `${label} sub-page 1B overlap=-7`);
  ok(ex.span_disjoint(VA_SUB + 13n, 4083n, VA_SUB, 13n, 3) === 0, `${label} sub-page odd split WW ok`);
  ok(ex.span_disjoint(VA_DST + 1n, 4095n, VA_DST + 4096n, 4096n, 1) === 0, `${label} 4095/4096 boundary ok`);
  ok(ex.span_disjoint(VA_DST, 4097n, VA_DST + 4096n, 4096n, 1) === -7, `${label} 4097 straddle overlap=-7`);
  ok(ex.span_disjoint(VA_DST, 4096n, VA_DST + 4096n, 4096n, 1) === 0, `${label} exact 4096 adjacent ok`);
  ok(ex.span_disjoint(VA_DST + 13n, 4097n, VA_SRC + 7n, 4095n, 1) === 0, `${label} odd straddle disjoint ok`);

  /* Fixed-address anti-heuristic: low valid OK, high unmapped rejected */
  ok(ex.span_disjoint(VA_LOW, 4096n, VA_SRC, 4096n, 1) === 0, `${label} low valid VA accepted`);
  ok(ex.span_disjoint(VA_UNMAP_HI, 4096n, VA_SRC, 4096n, 1) === -1, `${label} high unmapped VA=-1`);
  reset();
  ok(ex.span_disjoint(VA_LOW, 4096n, VA_UNMAP_HI, 4096n, 1) === -1, `${label} high unmapped src=-1`);
  reset();

  /* Fault codes (0 dummy writes!) + overflow */
  ok(ex.span_disjoint(VA_COW, 16384n, VA_SRC, 16384n, 1) === -5, `${label} RW COW_RO=-5`);
  ok(ex.span_disjoint(VA_CODE, 16384n, VA_SRC, 16384n, 1) === -6, `${label} RW code_flag=-6`);
  ok(ex.span_disjoint(VA_SRC, 16384n, VA_CODE, 16384n, 2) === -6, `${label} WR code_flag=-6`);
  ok(ex.span_disjoint(VA_PROT, 16384n, VA_SRC, 16384n, 1) === -2, `${label} RW prot=-2`);
  reset();
  ok(ex.span_disjoint(0xfffffffffffff800n, 4096n, VA_SRC, 4096n, 1) === -3, `${label} u64 wrap overflow=-3`);
  reset();
  ok(ex.span_disjoint(VA_DST, 0n, VA_SRC, 0n, 1) === 0, `${label} empty spans=0`);
  ok(ex.span_disjoint(VA_DST, 0n, VA_UNMAP_HI, 4096n, 1) === -1, `${label} empty A still validates B`);
  reset();

  /* Post-invalidation epoch / TLB refresh */
  ok(ex.span_disjoint(VA_EPOCH, 8192n, VA_SRC, 8192n, 1) === 0, `${label} pre-invalidation ok`);
  h.mapPage(VA_EPOCH + 4096n, epochOffs[1], { read: true, write: false }); // downgrade to COW_RO
  ex.kwfex_inline_unbind_tlb();
  h.tlbValidFlag = 0;
  ok(ex.span_disjoint(VA_EPOCH, 8192n, VA_SRC, 8192n, 1) === -5, `${label} invalid tlb_valid=0 fails closed`);
  h.tlbValidFlag = 1;
  ok(ex.span_disjoint(VA_EPOCH, 8192n, VA_SRC, 8192n, 1) === -5, `${label} post-invalidation COW_RO=-5`);
  h.mapPage(VA_EPOCH + 4096n, epochOffs[1], { read: true, write: true, code: true }); // mark code
  ok(ex.span_disjoint(VA_EPOCH, 8192n, VA_SRC, 8192n, 1) === -6, `${label} post-invalidation code_flag=-6`);
  h.mapPage(VA_EPOCH + 4096n, epochOffs[1], { read: true, write: true }); // restore RW
  ok(ex.span_disjoint(VA_EPOCH, 8192n, VA_SRC, 8192n, 1) === 0, `${label} restored RW ok`);

  /* --- 2. preflight_rect_coalesce_rw --- */
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_SRC, 1024n, 1024, 32) === 0, `${label} coalesce packed 32x1024 ok`);
  ok(ex.rect_coalesce_rw(VA_FRAG_D, 4096n, VA_FRAG_S, 4096n, 4096, 8) === 0, `${label} coalesce frag 8x4096 ok`);
  ok(ex.rect_coalesce_rw(VA_BIG_D, 1024n, VA_BIG_S, 1024n, 1024, 256) === 0, `${label} coalesce 256x256 BGRA ok`);
  ok(ex.rect_coalesce_rw(VA_DST, 4095n, VA_SRC, 4095n, 4095, 4) === 0, `${label} coalesce 4095B stride ok`);
  ok(ex.rect_coalesce_rw(VA_DST, 4097n, VA_SRC, 4097n, 4097, 4) === 0, `${label} coalesce 4097B stride ok`);
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_SRC, 1024n, 0, 16) === 0, `${label} coalesce empty rb=0 ok`);
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_SRC, 1024n, 1024, 0) === 0, `${label} coalesce empty h=0 ok`);

  /* Reject non-packed / negative / padded / shrunk / zero stride with -4 (no fault latch!) */
  for (const [tag, ds, ss, rb, ht] of [
    ["neg_dst_stride", -1024n, 1024n, 1024, 4],
    ["neg_src_stride", 1024n, -1024n, 1024, 4],
    ["pad_dst_stride", 1028n, 1024n, 1024, 4],
    ["pad_src_stride", 1024n, 1040n, 1024, 4],
    ["shrunk_stride",  1020n, 1020n, 1024, 4],
    ["zero_stride",    0n,    0n,    1024, 2],
  ]) {
    ok(ex.rect_coalesce_rw(VA_DST, ds, VA_SRC, ss, rb, ht) === -4 && ex.kwfex_guestva_fault_code() === 0,
      `${label} coalesce reject ${tag}=-4 no latch`);
  }
  /* Reject overlap / cross-VA alias with -7 (no fault latch!) */
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_DST, 1024n, 1024, 4) === -7 && ex.kwfex_guestva_fault_code() === 0,
    `${label} coalesce same-VA=-7 no latch`);
  ok(ex.rect_coalesce_rw(VA_DST, 4096n, VA_DST + 4095n, 4096n, 4096, 1) === -7,
    `${label} coalesce 1B boundary overlap=-7`);
  ok(ex.rect_coalesce_rw(VA_ALIAS_A, 1024n, VA_ALIAS_B, 1024n, 1024, 8) === -7,
    `${label} coalesce cross-VA alias=-7`);
  /* Faults & negative dims & wrap-around */
  ok(ex.rect_coalesce_rw(VA_COW, 4096n, VA_SRC, 4096n, 4096, 4) === -5, `${label} coalesce COW_RO=-5`);
  ok(ex.rect_coalesce_rw(VA_CODE, 4096n, VA_SRC, 4096n, 4096, 4) === -6, `${label} coalesce code_flag=-6`);
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_SRC, 1024n, -1, 4) === -3, `${label} coalesce neg rb=-3`);
  reset();
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_SRC, 1024n, 1024, -1) === -3, `${label} coalesce neg h=-3`);
  reset();
  ok(ex.rect_coalesce_rw(0xfffffffffffff000n, 4096n, VA_SRC, 4096n, 4096, 2) === -3, `${label} coalesce u64 wrap=-3`);
  reset();

  /* --- 3. Hardened signed-stride overflow/underflow in preflight_rect_{rw,read,write,rw3} --- */
  ok(ex.rect_rw(VA_DIB + 12288n, -4096n, VA_DIB + 12288n, -4096n, 4096, 4) === 0,
    `${label} rect_rw valid bottom-up neg stride ok`);
  ok(ex.rect_rw(0xfffffffffffff800n, 0x1000n, VA_SRC, 64n, 64, 2) === -3,
    `${label} rect_rw pos stride u64 wrap=-3`);
  reset();
  ok(ex.rect_rw(0x100n, -0x200n, VA_SRC, 64n, 64, 2) === -3,
    `${label} rect_rw neg stride u64 underflow=-3`);
  reset();
  ok(ex.rect_write(0xfffffffffffff800n, 0x1000n, 64, 2) === -3,
    `${label} rect_write pos stride u64 wrap=-3`);
  reset();
  ok(ex.rect_write(0x100n, -0x200n, 64, 2) === -3,
    `${label} rect_write neg stride u64 underflow=-3`);
  reset();
  ok(ex.rect_read(0xfffffffffffff800n, 0x1000n, 64, 2) === -3,
    `${label} rect_read pos stride u64 wrap=-3`);
  reset();
  ok(ex.rect_read(0x100n, -0x200n, 64, 2) === -3,
    `${label} rect_read neg stride u64 underflow=-3`);
  reset();
  ok(ex.rect_rw3(VA_DST, 1024n, VA_SRC, 1024n, 0xfffffffffffffff0n, 0x1000n, 1024, 1024, 0, 4) === 0,
    `${label} rect_rw3 skipped rb=0 stream skips stride advance`);
  ok(ex.rect_rw3(VA_DST, 1024n, VA_SRC, 1024n, 0x100n, -0x200n, 1024, 1024, 64, 2) === -3,
    `${label} rect_rw3 active neg stride underflow=-3`);
  reset();

  ok(h.dummyWrites === 0 && h.codeViolations === 0, `${label} zero dummy writes & code violations`);
  summary[label] = { ok: true, imports: fnImports.length, dummyWrites: h.dummyWrites, codeViolations: h.codeViolations };
}

const report = {
  schema: "kwfex-z3-span-disjoint-coalesce-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_SPAN_DISJOINT_COALESCE_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared imports=12 dummy_writes=0 code_flag_violations=0 cross_va_alias_rejected=true non_packed_rejected=true stride_wrap_rejected=true post_inv_refresh=true`);

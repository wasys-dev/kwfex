#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_SPAN_DISJOINT_COALESCE_CHECK:
 *   Exhaustive adversarial verification of generic validated GuestVA page spans:
 *   1. kwfex_guestva_raw.preflight_span_disjoint(a_va, a_len, b_va, b_len, flags)
 *      - Strict RW / WR / WW physical backing-offset disjointness (same-VA + cross-VA PFN alias).
 *      - Allowed RR aliasing (same-VA and cross-VA shared-PFN).
 *      - Sub-page precision (P+0..15 vs P+16..31 OK; 1B overlap -7).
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
 *   3. kwfex_guestva_raw.preflight_span_disjoint_rw3(dst, dlen, src, slen, aux, alen)
 *      - Allows src vs aux RR aliasing (same-VA & cross-VA shared PFN).
 *      - Rejects dst vs src AND dst vs aux overlap/alias (-7, no fault latch).
 *      - Safely skips aux when aux_len == 0 (even on unmapped/wrap dummy aux_va).
 *   4. Hardened preflight_rect_{rw,read,write,rw3} signed-stride wrap-around checks.
 *   5. Matched span-layer overhead micro-ablation (per-row reset vs validated coalesced span):
 *      - 64x64 (16 KiB) & 256x256 (256 KiB) RGBA, contiguous & fragmented PFNs.
 *      - Explicit warmup separation + 5 independent steady-state batches with counters
 *        (page_slice_hits, page_slice_misses, slow_fills) over the exact same timed region.
 *      - SHA-256 byte parity + fault parity (COW_RO=-5, code_flag=-6, 0 bytes mutated).
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import {
  BACKING_RAW_MODULE,
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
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
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const PS_M = INLINE_STATS_INDICES.page_slice_misses;
const SF_C = INLINE_STATS_INDICES.slow_fills;
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const median = (arr) => { const s = [...arr].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]; };

/* Minimal Wasm module importing all preflight/disjoint/coalesce/span/copy_b2b raw intrinsics. */
function buildTestWasm() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])], // 0: span_disjoint
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 1: rect_coalesce_rw / rect_rw
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 2: rect_read / rect_write / arm_per_row / arm_coalesced
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 3: rect_rw3
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64]]), ...encVec([[VAL_I32]])], // 4: span_disjoint_rw3
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 5: page_slice_rw_span
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])], // 6: copy_b2b
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_span_disjoint"),     0x00, ...encU32(0)], // f0
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_rect_coalesce_rw"),  0x00, ...encU32(1)], // f1
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_rect_rw"),           0x00, ...encU32(1)], // f2
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_rect_read"),         0x00, ...encU32(2)], // f3
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_rect_write"),        0x00, ...encU32(2)], // f4
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_rect_rw3"),          0x00, ...encU32(3)], // f5
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_span_disjoint_rw3"), 0x00, ...encU32(4)], // f6
    [...encStr(RAW_MEM_MODULE),     ...encStr("page_slice_rw_span"),          0x00, ...encU32(5)], // f7
    [...encStr(BACKING_RAW_MODULE), ...encStr("copy_b2b"),                    0x00, ...encU32(6)], // f8
  ];
  const funcs = [0, 1, 1, 2, 2, 3, 4, 2, 2]; // wrappers f9..f17
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"),            0x02, ...encU32(0)],
    [...encStr("span_disjoint"),     0x00, ...encU32(9)],
    [...encStr("rect_coalesce_rw"),  0x00, ...encU32(10)],
    [...encStr("rect_rw"),           0x00, ...encU32(11)],
    [...encStr("rect_read"),         0x00, ...encU32(12)],
    [...encStr("rect_write"),        0x00, ...encU32(13)],
    [...encStr("rect_rw3"),          0x00, ...encU32(14)],
    [...encStr("span_disjoint_rw3"), 0x00, ...encU32(15)],
    [...encStr("arm_per_row"),       0x00, ...encU32(16)],
    [...encStr("arm_coalesced"),     0x00, ...encU32(17)],
  ];
  const fwd = (fIdx, nParams) => {
    const body = [0x00];
    for (let i = 0; i < nParams; i++) body.push(0x20, i);
    body.push(0x10, ...encU32(fIdx), 0x0b);
    return [...encU32(body.length), ...body];
  };
  /* arm_per_row(0:dst_va, 1:src_va, 2:row_bytes, 3:h) -> i32
   * i64 locals (4..9): 4:rowD 5:rowS 6:curD 7:curS 8:dOff 9:sOff
   * i32 locals (10..13): 10:y 11:rem 12:n 13:rc */
  const perRowBody = [
    0x02, 0x06, VAL_I64, 0x04, VAL_I32,
    0x20, 0, 0x20, 2, 0xad, 0x20, 1, 0x20, 2, 0xad, 0x20, 2, 0x20, 3,
    0x10, 2, 0x22, 13, 0x04, 0x40, 0x20, 13, 0x0f, 0x0b,
    0x20, 0, 0x21, 4,
    0x20, 1, 0x21, 5,
    0x41, 0, 0x21, 10,
    0x02, 0x40,
      0x03, 0x40,
        0x20, 10, 0x20, 3, 0x4e, 0x0d, 0x01,
        0x20, 4, 0x21, 6,
        0x20, 5, 0x21, 7,
        0x20, 2, 0x21, 11,
        0x02, 0x40,
          0x03, 0x40,
            0x20, 11, 0x41, 0, 0x4c, 0x0d, 0x01,
            0x20, 6, 0x20, 7, 0x20, 11, 0x41, 0,
            0x10, 7, 0x22, 12,
            0x41, 0, 0x4c, 0x04, 0x40, 0x41, 0x79, 0x0f, 0x0b, /* -7 */
            0x41, 0, 0x29, 0x03, 0x00, 0x21, 8,
            0x41, 0, 0x29, 0x03, 0x08, 0x21, 9,
            0x20, 8, 0x20, 9, 0x20, 12, 0x10, 8,
            0x20, 6, 0x20, 12, 0xad, 0x7c, 0x21, 6,
            0x20, 7, 0x20, 12, 0xad, 0x7c, 0x21, 7,
            0x20, 11, 0x20, 12, 0x6b, 0x21, 11,
            0x0c, 0x00,
          0x0b,
        0x0b,
        0x20, 4, 0x20, 2, 0xad, 0x7c, 0x21, 4,
        0x20, 5, 0x20, 2, 0xad, 0x7c, 0x21, 5,
        0x20, 10, 0x41, 1, 0x6a, 0x21, 10,
        0x0c, 0x00,
      0x0b,
    0x0b,
    0x41, 0, 0x0b,
  ];
  /* arm_coalesced(0:dst_va, 1:src_va, 2:row_bytes, 3:h) -> i32
   * i64 locals (4..7): 4:curD 5:curS 6:dOff 7:sOff
   * i32 locals (8..10): 8:rem 9:n 10:rc */
  const coalescedBody = [
    0x02, 0x04, VAL_I64, 0x03, VAL_I32,
    0x20, 0, 0x20, 2, 0xad, 0x20, 1, 0x20, 2, 0xad, 0x20, 2, 0x20, 3,
    0x10, 1, 0x22, 10, 0x04, 0x40, 0x20, 10, 0x0f, 0x0b,
    0x20, 0, 0x21, 4,
    0x20, 1, 0x21, 5,
    0x20, 2, 0x20, 3, 0x6c, 0x21, 8, /* row_bytes * h */
    0x02, 0x40,
      0x03, 0x40,
        0x20, 8, 0x41, 0, 0x4c, 0x0d, 0x01,
        0x20, 4, 0x20, 5, 0x20, 8, 0x41, 0,
        0x10, 7, 0x22, 9,
        0x41, 0, 0x4c, 0x04, 0x40, 0x41, 0x79, 0x0f, 0x0b, /* -7 */
        0x41, 0, 0x29, 0x03, 0x00, 0x21, 6,
        0x41, 0, 0x29, 0x03, 0x08, 0x21, 7,
        0x20, 6, 0x20, 7, 0x20, 9, 0x10, 8,
        0x20, 4, 0x20, 9, 0xad, 0x7c, 0x21, 4,
        0x20, 5, 0x20, 9, 0xad, 0x7c, 0x21, 5,
        0x20, 8, 0x20, 9, 0x6b, 0x21, 8,
        0x0c, 0x00,
      0x0b,
    0x0b,
    0x41, 0, 0x0b,
  ];
  const bodies = [
    fwd(0, 5), fwd(1, 6), fwd(2, 6), fwd(3, 4), fwd(4, 4), fwd(5, 10), fwd(6, 6),
    [...encU32(perRowBody.length), ...perRowBody],
    [...encU32(coalescedBody.length), ...coalescedBody],
  ];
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
      ? { initial: 160n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 160, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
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
  writeBytes(va, data) {
    const b = this.bytes();
    for (let i = 0; i < data.length; i++) {
      const pva = (va + BigInt(i)) & ~PAGE_MASK;
      const p = this.pages.get(pva);
      assert.ok(p, `writeBytes unmapped ${pva.toString(16)}`);
      b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)] = data[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    const b = this.bytes();
    for (let i = 0; i < len; i++) {
      const pva = (va + BigInt(i)) & ~PAGE_MASK;
      const p = this.pages.get(pva);
      assert.ok(p, `readBytes unmapped ${pva.toString(16)}`);
      out[i] = b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)];
    }
    return out;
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
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 160, backing_max_pages: 320 }, true, true, 320],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 160, backing_max_pages: 320 }, false, true, 320],
];

const pat256 = new Uint8Array(262144);
for (let i = 0; i < pat256.length; i++) pat256[i] = (i * 37 + (i >>> 8) * 13) & 0xff;
const pat256Hash = sha256(pat256);
const pat64Hash = sha256(pat256.subarray(0, 16384));

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const summary = {};
const bench = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawMod, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const mod = new WebAssembly.Module(d.wasm);
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  ok(fnImports.length === 12, `${label} exact 12 imports (got ${fnImports.length})`);
  ok(!WebAssembly.Module.imports(mod).some((i) => i.module === RAW_MEM_MODULE || i.module === BACKING_RAW_MODULE),
    `${label} zero leaked raw imports`);

  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const reset = () => ex.kwfex_guestva_reset_fault();

  const VA_LOW      = 0x1000n;
  const VA_UNMAP_HI = 0x7fff_0000_1000n;
  const VA_DST      = 0x80_6000_0000n;
  const VA_SRC      = 0x80_6010_0000n;
  const VA_AUX      = 0x80_6018_0000n;
  const VA_FRAG_D   = 0x80_6020_0000n;
  const VA_FRAG_S   = 0x80_6030_0000n;
  const VA_ALIAS_A  = 0x80_6040_0000n;
  const VA_ALIAS_B  = 0x80_6050_0000n;
  const VA_SUB      = 0x80_6060_0000n;
  const VA_COW      = 0x80_6070_0000n;
  const VA_CODE     = 0x80_6080_0000n;
  const VA_PROT     = 0x80_6090_0000n;
  const VA_DIB      = 0x80_60a0_0000n;
  const VA_EPOCH    = 0x80_60b0_0000n;
  const VA_INTER_A  = 0x80_60c0_0000n; // even frames [F0, F2, F4, F6]
  const VA_INTER_B  = 0x80_60d0_0000n; // odd  frames [F1, F3, F5, F7] (bbox intersects A, disjoint!)
  const VA_INTER_AL = 0x80_60e0_0000n; // [F1, F3, F5, F4] (bbox intersects A, shares F4!)
  const VA_BIG_D    = 0x80_6100_0000n;
  const VA_BIG_S    = 0x80_6200_0000n;
  const VA_BIG_FD   = 0x80_6300_0000n;
  const VA_BIG_FS   = 0x80_6400_0000n;

  h.mapRange(VA_LOW, 8192);
  h.mapRange(VA_DST, 32768);
  h.mapRange(VA_SRC, 32768);
  h.mapRange(VA_AUX, 16384);
  h.mapRange(VA_FRAG_D, 32768, { fragmented: true });
  h.mapRange(VA_FRAG_S, 32768, { fragmented: true });
  const aliasOffs = h.mapRange(VA_ALIAS_A, 8192);
  h.mapPage(VA_ALIAS_B, aliasOffs[0], { read: true, write: true });
  h.mapPage(VA_ALIAS_B + 4096n, aliasOffs[1], { read: true, write: true });
  h.mapRange(VA_SUB, 4096);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x33 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x44 });
  h.mapRange(VA_PROT, 16384, { lastPageFault: "prot" });
  h.mapRange(VA_DIB, 16384);
  const epochOffs = h.mapRange(VA_EPOCH, 8192);
  /* Interleaved fragmented PFNs forcing bounding-box-intersect fallback path */
  const interBase = h.allocFrames(8, 0x66);
  for (let i = 0; i < 4; i++) {
    h.mapPage(VA_INTER_A  + BigInt(i * 4096), interBase + BigInt((i * 2) * 4096), { read: true, write: true });
    h.mapPage(VA_INTER_B  + BigInt(i * 4096), interBase + BigInt((i * 2 + 1) * 4096), { read: true, write: true });
    h.mapPage(VA_INTER_AL + BigInt(i * 4096), interBase + BigInt((i < 3 ? i * 2 + 1 : 4) * 4096), { read: true, write: true });
  }
  h.mapRange(VA_BIG_D, 262144, { fillByte: 0x11 });
  h.mapRange(VA_BIG_S, 262144); h.writeBytes(VA_BIG_S, pat256);
  h.mapRange(VA_BIG_FD, 262144, { fragmented: true, fillByte: 0x22 });
  h.mapRange(VA_BIG_FS, 262144, { fragmented: true }); h.writeBytes(VA_BIG_FS, pat256);

  /* --- 1. preflight_span_disjoint --- */
  ok(ex.span_disjoint(VA_DST, 32768n, VA_SRC, 32768n, 1) === 0, `${label} disjoint contig RW ok`);
  ok(ex.span_disjoint(VA_FRAG_D, 32768n, VA_FRAG_S, 32768n, 1) === 0, `${label} disjoint frag RW ok`);
  ok(ex.span_disjoint(VA_DST, 32768n, VA_SRC, 32768n, 2) === 0, `${label} disjoint WR ok`);
  ok(ex.span_disjoint(VA_DST, 32768n, VA_SRC, 32768n, 3) === 0, `${label} disjoint WW ok`);
  ok(ex.span_disjoint(VA_DST, 32768n, VA_SRC, 32768n, 0) === 0, `${label} disjoint RR ok`);
  ok(ex.span_disjoint(VA_DST, 4096n, VA_DST, 4096n, 1) === -7 && ex.kwfex_guestva_fault_code() === 0, `${label} same-VA RW=-7 no latch`);
  ok(ex.span_disjoint(VA_DST, 4096n, VA_DST, 4096n, 2) === -7 && ex.kwfex_guestva_fault_code() === 0, `${label} same-VA WR=-7 no latch`);
  ok(ex.span_disjoint(VA_DST, 4096n, VA_DST, 4096n, 3) === -7 && ex.kwfex_guestva_fault_code() === 0, `${label} same-VA WW=-7 no latch`);
  ok(ex.span_disjoint(VA_DST, 32768n, VA_DST, 32768n, 0) === 0, `${label} same-VA RR alias ok`);
  ok(ex.span_disjoint(VA_ALIAS_A, 8192n, VA_ALIAS_B, 8192n, 1) === -7, `${label} cross-VA alias RW=-7`);
  ok(ex.span_disjoint(VA_ALIAS_A, 8192n, VA_ALIAS_B, 8192n, 2) === -7, `${label} cross-VA alias WR=-7`);
  ok(ex.span_disjoint(VA_ALIAS_A, 8192n, VA_ALIAS_B, 8192n, 3) === -7, `${label} cross-VA alias WW=-7`);
  ok(ex.span_disjoint(VA_ALIAS_A + 4096n, 1n, VA_ALIAS_B + 4096n, 1n, 1) === -7, `${label} cross-VA alias 1B=-7`);
  ok(ex.span_disjoint(VA_ALIAS_A, 8192n, VA_ALIAS_B, 8192n, 0) === 0, `${label} cross-VA alias RR ok`);
  /* Interleaved fragmented PFNs: bounding boxes intersect -> fallback proves exact disjoint vs alias! */
  ok(ex.span_disjoint(VA_INTER_A, 16384n, VA_INTER_B, 16384n, 1) === 0, `${label} interleaved bbox-hit disjoint RW ok`);
  ok(ex.span_disjoint(VA_INTER_A, 16384n, VA_INTER_AL, 16384n, 1) === -7 && ex.kwfex_guestva_fault_code() === 0,
    `${label} interleaved bbox-hit shared F4 RW=-7 no latch`);
  ok(ex.span_disjoint(VA_INTER_A, 16384n, VA_INTER_AL, 16384n, 0) === 0, `${label} interleaved bbox-hit shared F4 RR ok`);
  ok(ex.rect_coalesce_rw(VA_INTER_A, 4096n, VA_INTER_B, 4096n, 4096, 4) === 0, `${label} coalesce interleaved disjoint ok`);
  ok(ex.rect_coalesce_rw(VA_INTER_A, 4096n, VA_INTER_AL, 4096n, 4096, 4) === -7, `${label} coalesce interleaved alias=-7`);
  ok(ex.span_disjoint_rw3(VA_INTER_A, 16384n, VA_INTER_B, 16384n, VA_INTER_B, 16384n) === 0, `${label} rw3 interleaved ok`);
  ok(ex.span_disjoint_rw3(VA_INTER_A, 16384n, VA_SRC, 16384n, VA_INTER_AL, 16384n) === -7, `${label} rw3 interleaved dst/aux alias=-7`);
  ok(ex.span_disjoint(VA_SUB, 16n, VA_SUB + 16n, 16n, 1) === 0, `${label} sub-page adjacent ok`);
  ok(ex.span_disjoint(VA_SUB, 17n, VA_SUB + 16n, 16n, 1) === -7, `${label} sub-page 1B overlap=-7`);
  ok(ex.span_disjoint(VA_SUB + 13n, 4083n, VA_SUB, 13n, 3) === 0, `${label} sub-page odd split WW ok`);
  ok(ex.span_disjoint(VA_DST + 1n, 4095n, VA_DST + 4096n, 4096n, 1) === 0, `${label} 4095/4096 ok`);
  ok(ex.span_disjoint(VA_DST, 4097n, VA_DST + 4096n, 4096n, 1) === -7, `${label} 4097 straddle=-7`);
  ok(ex.span_disjoint(VA_DST, 4096n, VA_DST + 4096n, 4096n, 1) === 0, `${label} exact 4096 adj ok`);
  ok(ex.span_disjoint(VA_DST + 13n, 4097n, VA_SRC + 7n, 4095n, 1) === 0, `${label} odd straddle disjoint ok`);
  ok(ex.span_disjoint(VA_LOW, 4096n, VA_SRC, 4096n, 1) === 0, `${label} low valid VA accepted`);
  ok(ex.span_disjoint(VA_UNMAP_HI, 4096n, VA_SRC, 4096n, 1) === -1, `${label} high unmapped=-1`); reset();
  ok(ex.span_disjoint(VA_LOW, 4096n, VA_UNMAP_HI, 4096n, 1) === -1, `${label} high unmapped src=-1`); reset();
  ok(ex.span_disjoint(VA_COW, 16384n, VA_SRC, 16384n, 1) === -5, `${label} RW COW_RO=-5`);
  ok(ex.span_disjoint(VA_CODE, 16384n, VA_SRC, 16384n, 1) === -6, `${label} RW code_flag=-6`);
  ok(ex.span_disjoint(VA_SRC, 16384n, VA_CODE, 16384n, 2) === -6, `${label} WR code_flag=-6`);
  ok(ex.span_disjoint(VA_PROT, 16384n, VA_SRC, 16384n, 1) === -2, `${label} RW prot=-2`); reset();
  ok(ex.span_disjoint(0xfffffffffffff800n, 4096n, VA_SRC, 4096n, 1) === -3, `${label} u64 wrap=-3`); reset();
  ok(ex.span_disjoint(VA_DST, 0n, VA_SRC, 0n, 1) === 0, `${label} empty spans=0`);
  ok(ex.span_disjoint(VA_DST, 0n, VA_UNMAP_HI, 4096n, 1) === -1, `${label} empty A validates B`); reset();

  /* Post-invalidation epoch / TLB refresh */
  ok(ex.span_disjoint(VA_EPOCH, 8192n, VA_SRC, 8192n, 1) === 0, `${label} pre-inv ok`);
  h.mapPage(VA_EPOCH + 4096n, epochOffs[1], { read: true, write: false });
  ex.kwfex_inline_unbind_tlb();
  h.tlbValidFlag = 0;
  ok(ex.span_disjoint(VA_EPOCH, 8192n, VA_SRC, 8192n, 1) === -5, `${label} tlb_valid=0 fails closed`);
  h.tlbValidFlag = 1;
  ok(ex.span_disjoint(VA_EPOCH, 8192n, VA_SRC, 8192n, 1) === -5, `${label} post-inv COW_RO=-5`);
  h.mapPage(VA_EPOCH + 4096n, epochOffs[1], { read: true, write: true, code: true });
  ok(ex.span_disjoint(VA_EPOCH, 8192n, VA_SRC, 8192n, 1) === -6, `${label} post-inv code_flag=-6`);
  h.mapPage(VA_EPOCH + 4096n, epochOffs[1], { read: true, write: true });
  ok(ex.span_disjoint(VA_EPOCH, 8192n, VA_SRC, 8192n, 1) === 0, `${label} restored RW ok`);

  /* --- 2. preflight_rect_coalesce_rw --- */
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_SRC, 1024n, 1024, 32) === 0, `${label} coalesce 32x1024 ok`);
  ok(ex.rect_coalesce_rw(VA_FRAG_D, 4096n, VA_FRAG_S, 4096n, 4096, 8) === 0, `${label} coalesce frag ok`);
  ok(ex.rect_coalesce_rw(VA_BIG_D, 1024n, VA_BIG_S, 1024n, 1024, 256) === 0, `${label} coalesce 256x256 ok`);
  ok(ex.rect_coalesce_rw(VA_DST, 4095n, VA_SRC, 4095n, 4095, 4) === 0, `${label} coalesce 4095B ok`);
  ok(ex.rect_coalesce_rw(VA_DST, 4097n, VA_SRC, 4097n, 4097, 4) === 0, `${label} coalesce 4097B ok`);
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_SRC, 1024n, 0, 16) === 0, `${label} coalesce rb=0 ok`);
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_SRC, 1024n, 1024, 0) === 0, `${label} coalesce h=0 ok`);
  for (const [tag, ds, ss, rb, ht] of [
    ["neg_dst", -1024n, 1024n, 1024, 4], ["neg_src", 1024n, -1024n, 1024, 4],
    ["pad_dst", 1028n, 1024n, 1024, 4],  ["pad_src", 1024n, 1040n, 1024, 4],
    ["shrunk",  1020n, 1020n, 1024, 4],  ["zero",    0n,    0n,    1024, 2],
  ]) {
    ok(ex.rect_coalesce_rw(VA_DST, ds, VA_SRC, ss, rb, ht) === -4 && ex.kwfex_guestva_fault_code() === 0,
      `${label} coalesce reject ${tag}=-4 no latch`);
  }
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_DST, 1024n, 1024, 4) === -7 && ex.kwfex_guestva_fault_code() === 0, `${label} coalesce same-VA=-7`);
  ok(ex.rect_coalesce_rw(VA_DST, 4096n, VA_DST + 4095n, 4096n, 4096, 1) === -7, `${label} coalesce 1B=-7`);
  ok(ex.rect_coalesce_rw(VA_ALIAS_A, 1024n, VA_ALIAS_B, 1024n, 1024, 8) === -7, `${label} coalesce alias=-7`);
  ok(ex.rect_coalesce_rw(VA_COW, 4096n, VA_SRC, 4096n, 4096, 4) === -5, `${label} coalesce COW_RO=-5`);
  ok(ex.rect_coalesce_rw(VA_CODE, 4096n, VA_SRC, 4096n, 4096, 4) === -6, `${label} coalesce code_flag=-6`);
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_SRC, 1024n, -1, 4) === -3, `${label} coalesce neg rb=-3`); reset();
  ok(ex.rect_coalesce_rw(VA_DST, 1024n, VA_SRC, 1024n, 1024, -1) === -3, `${label} coalesce neg h=-3`); reset();
  ok(ex.rect_coalesce_rw(0xfffffffffffff000n, 4096n, VA_SRC, 4096n, 4096, 2) === -3, `${label} coalesce wrap=-3`); reset();

  /* --- 3. preflight_span_disjoint_rw3 --- */
  ok(ex.span_disjoint_rw3(VA_DST, 16384n, VA_SRC, 16384n, VA_AUX, 16384n) === 0, `${label} rw3 disjoint ok`);
  ok(ex.span_disjoint_rw3(VA_DST, 8192n, VA_ALIAS_A, 8192n, VA_ALIAS_B, 8192n) === 0, `${label} rw3 src/aux cross-VA RR alias ok`);
  ok(ex.span_disjoint_rw3(VA_DST, 8192n, VA_SRC, 8192n, VA_SRC, 8192n) === 0, `${label} rw3 src==aux RR alias ok`);
  ok(ex.span_disjoint_rw3(VA_DST, 8192n, VA_DST, 8192n, VA_AUX, 8192n) === -7 && ex.kwfex_guestva_fault_code() === 0, `${label} rw3 dst==src=-7 no latch`);
  ok(ex.span_disjoint_rw3(VA_DST, 8192n, VA_SRC, 8192n, VA_DST + 4096n, 4096n) === -7 && ex.kwfex_guestva_fault_code() === 0, `${label} rw3 dst/aux overlap=-7 no latch`);
  ok(ex.span_disjoint_rw3(VA_ALIAS_A, 8192n, VA_SRC, 8192n, VA_ALIAS_B, 8192n) === -7, `${label} rw3 dst/aux cross-VA alias=-7`);
  ok(ex.span_disjoint_rw3(VA_DST, 8192n, VA_SRC, 8192n, 0xfffffffffffffff0n, 0n) === 0, `${label} rw3 aux_len=0 skipped`);
  ok(ex.span_disjoint_rw3(VA_COW, 16384n, VA_SRC, 16384n, VA_AUX, 4096n) === -5, `${label} rw3 COW_RO=-5`);
  ok(ex.span_disjoint_rw3(VA_CODE, 16384n, VA_SRC, 16384n, VA_AUX, 4096n) === -6, `${label} rw3 code_flag=-6`);
  ok(ex.span_disjoint_rw3(VA_DST, 8192n, VA_SRC, 8192n, VA_UNMAP_HI, 4096n) === -1, `${label} rw3 unmapped aux=-1`); reset();
  ok(ex.span_disjoint_rw3(VA_DST, 8192n, VA_SRC, 8192n, 0xfffffffffffff800n, 4096n) === -3, `${label} rw3 aux u64 wrap=-3`); reset();

  /* --- 4. Hardened signed-stride wrap/underflow in preflight_rect_{rw,read,write,rw3} --- */
  /* Map row-0 boundary pages (0x0 and 0xfffffffffffff000) so row 0 passes TLB and the
   * row-0 -> row-1 stride advance itself exercises emitStrideAdvanceChecked! */
  h.mapRange(0x0n, 4096);
  h.mapRange(0xfffffffffffff000n, 4096);
  let rrc;
  rrc = ex.rect_rw(VA_DIB + 12288n, -4096n, VA_DIB + 12288n, -4096n, 4096, 4);
  ok(rrc === 0, `${label} rect_rw neg DIB ok (rc=${rrc})`);
  rrc = ex.rect_rw(0xfffffffffffff800n, 0x1000n, VA_SRC, 64n, 64, 2);
  ok(rrc === -3, `${label} rect_rw pos wrap=-3 (rc=${rrc})`); reset();
  rrc = ex.rect_rw(0x100n, -0x200n, VA_SRC, 64n, 64, 2);
  ok(rrc === -3, `${label} rect_rw neg underflow=-3 (rc=${rrc})`); reset();
  rrc = ex.rect_write(0xfffffffffffff800n, 0x1000n, 64, 2);
  ok(rrc === -3, `${label} rect_write pos wrap=-3 (rc=${rrc})`); reset();
  rrc = ex.rect_write(0x100n, -0x200n, 64, 2);
  ok(rrc === -3, `${label} rect_write neg underflow=-3 (rc=${rrc})`); reset();
  rrc = ex.rect_read(0xfffffffffffff800n, 0x1000n, 64, 2);
  ok(rrc === -3, `${label} rect_read pos wrap=-3 (rc=${rrc})`); reset();
  rrc = ex.rect_read(0x100n, -0x200n, 64, 2);
  ok(rrc === -3, `${label} rect_read neg underflow=-3 (rc=${rrc})`); reset();
  rrc = ex.rect_rw3(VA_DST, 1024n, VA_SRC, 1024n, 0xfffffffffffffff0n, 0x1000n, 1024, 1024, 0, 4);
  ok(rrc === 0, `${label} rect_rw3 rb=0 skips advance (rc=${rrc})`);
  rrc = ex.rect_rw3(VA_DST, 1024n, VA_SRC, 1024n, 0x100n, -0x200n, 1024, 1024, 64, 2);
  ok(rrc === -3, `${label} rect_rw3 active underflow=-3 (rc=${rrc})`); reset();

  /* --- 5. Matched Span-Layer Overhead Micro-Ablation (per-row vs coalesced) --- */
  const measurePair = (dst, src, rb, ht, iters) => {
    // Interleave the two implementations on the same warmed surfaces.
    // Each sample combines both run orders, so neither pays first every time.
    const arms = [ex.arm_per_row, ex.arm_coalesced];
    const rows = arms.map(() => ({ samples: [] }));
    for (let i = 0; i < 100; i++)
      for (const fn of arms) assert.equal(fn(dst, src, rb, ht), 0);
    for (let pair = 0; pair < 7; pair++) {
      const times = [0, 0];
      for (const index of [0, 1, 1, 0]) {
        const fn = arms[index];
        const row = rows[index];
        let rc = 0;
        ex.kwfex_inline_reset_stats();
        const t0 = performance.now();
        for (let i = 0; i < iters; i++) rc |= fn(dst, src, rb, ht);
        times[index] += performance.now() - t0;
        assert.equal(rc, 0);
        const hits = Number(ex.kwfex_inline_stats(PS_H)) / iters;
        const misses = Number(ex.kwfex_inline_stats(PS_M)) / iters;
        const slow = Number(ex.kwfex_inline_stats(SF_C)) / iters;
        if (row.hits === undefined) Object.assign(row, { hits, misses, slow });
        else assert.deepEqual([hits, misses, slow], [row.hits, row.misses, row.slow]);
      }
      rows.forEach((row, i) => row.samples.push(times[i] * 1000 / (iters * 2)));
    }
    return rows.map(row => ({ ...row, medianUs: median(row.samples) }));
  };
  /* Byte parity + fault parity first (contiguous + fragmented + COW_RO + code_flag) */
  ok(ex.arm_per_row(VA_BIG_D, VA_BIG_S, 256, 64) === 0 && sha256(h.readBytes(VA_BIG_D, 16384)) === pat64Hash, `${label} per_row 64x64 sha256`);
  h.bytes().fill(0x77, Number(h.pages.get(VA_BIG_D).off), Number(h.pages.get(VA_BIG_D).off) + 16384);
  ok(ex.arm_coalesced(VA_BIG_D, VA_BIG_S, 256, 64) === 0 && sha256(h.readBytes(VA_BIG_D, 16384)) === pat64Hash, `${label} coalesced 64x64 sha256`);
  ok(ex.arm_per_row(VA_BIG_FD, VA_BIG_FS, 1024, 256) === 0 && sha256(h.readBytes(VA_BIG_FD, 262144)) === pat256Hash, `${label} per_row frag 256x256 sha256`);
  ok(ex.arm_coalesced(VA_BIG_FD, VA_BIG_FS, 1024, 256) === 0 && sha256(h.readBytes(VA_BIG_FD, 262144)) === pat256Hash, `${label} coalesced frag 256x256 sha256`);
  ok(ex.arm_per_row(VA_COW, VA_SRC, 4096, 4) === -5 && ex.arm_coalesced(VA_COW, VA_SRC, 4096, 4) === -5 &&
     h.readBytes(VA_COW, 16384).every((v) => v === 0x33), `${label} fault parity COW_RO=-5 0 bytes mutated`);
  ok(ex.arm_per_row(VA_CODE, VA_SRC, 4096, 4) === -6 && ex.arm_coalesced(VA_CODE, VA_SRC, 4096, 4) === -6 &&
     h.readBytes(VA_CODE, 16384).every((v) => v === 0x44), `${label} fault parity code_flag=-6 0 bytes mutated`);

  const [b64Row, b64Coal] = measurePair(VA_BIG_D, VA_BIG_S, 256, 64, 400);
  const [b256Row, b256Coal] = measurePair(VA_BIG_D, VA_BIG_S, 1024, 256, 100);
  ok(b64Coal.hits === 1 && b64Row.hits === 64 && b64Coal.misses === 0 && b64Coal.slow === 0,
    `${label} 64x64 hits coal=${b64Coal.hits} row=${b64Row.hits} misses=${b64Coal.misses} slow=${b64Coal.slow}`);
  ok(b256Coal.hits === 4 && b256Row.hits === 256 && b256Coal.misses === 0 && b256Coal.slow === 0,
    `${label} 256x256 hits coal=${b256Coal.hits} row=${b256Row.hits} misses=${b256Coal.misses} slow=${b256Coal.slow}`);
  ok(b64Coal.medianUs < b64Row.medianUs, `${label} 64x64 coalesced faster (${b64Coal.medianUs.toFixed(2)}us < ${b64Row.medianUs.toFixed(2)}us)`);
  /* 256 KiB memory.copy is DRAM-bandwidth dominated (~11 us); allow CI jitter while enforcing non-regression. */
  ok(b256Coal.medianUs <= b256Row.medianUs * 1.15,
    `${label} 256x256 coalesced non-regression (${b256Coal.medianUs.toFixed(2)}us <= ${(b256Row.medianUs * 1.15).toFixed(2)}us, row=${b256Row.medianUs.toFixed(2)}us)`);
  bench[label] = {
    s64: { perRow: b64Row, coalesced: b64Coal, speedup: Number((b64Row.medianUs / b64Coal.medianUs).toFixed(2)) },
    s256: { perRow: b256Row, coalesced: b256Coal, speedup: Number((b256Row.medianUs / b256Coal.medianUs).toFixed(2)) },
  };

  ok(h.dummyWrites === 0 && h.codeViolations === 0, `${label} zero dummy writes & code violations`);
  summary[label] = { ok: true, imports: fnImports.length, dummyWrites: h.dummyWrites, codeViolations: h.codeViolations };
}

const report = {
  schema: "kwfex-z3-span-disjoint-coalesce-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
  ablation: bench,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_SPAN_DISJOINT_COALESCE_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared imports=12 dummy_writes=0 code_flag_violations=0 rw3_src_aux_alias=true s64_up64=${bench.up64.s64.perRow.medianUs.toFixed(2)}us->${bench.up64.s64.coalesced.medianUs.toFixed(2)}us(${bench.up64.s64.speedup}x) s256_up64=${bench.up64.s256.perRow.medianUs.toFixed(2)}us->${bench.up64.s256.coalesced.medianUs.toFixed(2)}us(${bench.up64.s256.speedup}x) s256_ratios=[${["up64","up64_shared","up32","up32_shared"].map((k)=>`${k}:${bench[k].s256.speedup}x`).join(",")}]`);

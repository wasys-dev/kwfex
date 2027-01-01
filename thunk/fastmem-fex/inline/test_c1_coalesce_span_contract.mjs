#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_C1_COALESCE_SPAN_CONTRACT:
 *   End-to-end 2D-to-1D coalescing & span-carry contract suite for C1 LLVM
 *   auto-hoisted Wine loops (all 4 variants: up64, up64_shared, up32, up32_shared):
 *   1. preflight_rect_coalesce_write + page_slice_write_span + fill_u32:
 *        64x64 RGBA (4 pages) -> hits=1, 256x256 RGBA (64 pages / maxSpan=16) -> hits=4,
 *        page_slice_misses=0, gva_imports=0 (cold-warmed via preflight & warm),
 *        fragmented/reversed PFNs, non-packed -4 (no latch), COW_RO=-5, code_flag=-6, wrap=-3.
 *   2. C1 2D-to-1D copy dispatcher using preflight_rect_coalesce_rw:
 *        - Returns mode=1 (coalesced) on packed positive stride + disjoint ->
 *          hits=1 (64x64) / hits=4 (256x256), page_slice_misses=0, gva_imports=0.
 *        - Falls back to mode=2 (per-row) on -4 (padded or negative DIB stride).
 *        - Falls back to mode=3 (memmove-safe overlap) on -7 (same-VA / cross-VA alias).
 *        - Propagates -5/-6 on faults with ZERO bytes mutated & ZERO dummy stores.
 *   3. preflight_rect_coalesce_rw3 + page_slice_rw3_span 3-stream XOR kernel:
 *        Allows src/aux RR aliasing (same-VA & cross-VA shared PFN), rejects
 *        dst/src & dst/aux overlap/alias (-7, no latch) and non-packed stride (-4),
 *        interleaved fragmented PFN bbox-intersect fallback, hits=1/4, misses=0, gva_imports=0.
 *   4. Post-invalidation epoch / TLB refresh (unbind + tlb_valid=0 + remap COW/CODE).
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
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

const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const PS_M = INLINE_STATS_INDICES.page_slice_misses;
const sha256 = (b) => createHash("sha256").update(b).digest("hex");

function buildContractWasm() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 0: coalesce_write / rect_write
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 1: coalesce_rw / rect_rw
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 2: coalesce_rw3 / xor3_1d
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 3: page_slice_write_span
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 4: page_slice_rw_span / copy_overlap_span
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 5: page_slice_rw3_span
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([])], // 6: fill_u32
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])], // 7: copy_b2b
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_I32]])], // 8: load_u32
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32]]), ...encVec([])], // 9: store_u32
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], // 10: fill_1d
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_rect_coalesce_write"), 0x00, ...encU32(0)], // f0
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_rect_coalesce_rw"),    0x00, ...encU32(1)], // f1
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_rect_coalesce_rw3"),   0x00, ...encU32(2)], // f2
    [...encStr(RAW_MEM_MODULE),     ...encStr("preflight_rect_rw"),             0x00, ...encU32(1)], // f3
    [...encStr(RAW_MEM_MODULE),     ...encStr("page_slice_write_span"),         0x00, ...encU32(3)], // f4
    [...encStr(RAW_MEM_MODULE),     ...encStr("page_slice_rw_span"),            0x00, ...encU32(4)], // f5
    [...encStr(RAW_MEM_MODULE),     ...encStr("page_slice_copy_overlap_span"),  0x00, ...encU32(4)], // f6
    [...encStr(RAW_MEM_MODULE),     ...encStr("page_slice_rw3_span"),           0x00, ...encU32(5)], // f7
    [...encStr(BACKING_RAW_MODULE), ...encStr("fill_u32"),                      0x00, ...encU32(6)], // f8
    [...encStr(BACKING_RAW_MODULE), ...encStr("copy_b2b"),                      0x00, ...encU32(7)], // f9
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_u32"),                      0x00, ...encU32(8)], // f10
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_u32"),                     0x00, ...encU32(9)], // f11
  ];
  const funcs = [0, 1, 2, 10, 1, 2]; // f12..f17
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"),        0x02, ...encU32(0)],
    [...encStr("coalesce_write"),0x00, ...encU32(12)],
    [...encStr("coalesce_rw"),   0x00, ...encU32(13)],
    [...encStr("coalesce_rw3"),  0x00, ...encU32(14)],
    [...encStr("fill_1d"),       0x00, ...encU32(15)],
    [...encStr("copy_dispatch"), 0x00, ...encU32(16)],
    [...encStr("xor3_1d"),       0x00, ...encU32(17)],
  ];
  const fwd = (fIdx, n) => {
    const b = [0x00];
    for (let i = 0; i < n; i++) b.push(0x20, i);
    b.push(0x10, ...encU32(fIdx), 0x0b);
    return [...encU32(b.length), ...b];
  };
  /* fill_1d(0:dst, 1:dst_s, 2:rb, 3:h, 4:val) -> i32
   * i64 locals (5..6): 5:curD 6:dOff
   * i32 locals (7..9): 7:rem 8:n 9:rc */
  const fill1dBody = [
    0x02, 0x02, VAL_I64, 0x03, VAL_I32,
    0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 0, 0x22, 9,
    0x04, 0x40, 0x20, 9, 0x0f, 0x0b,
    0x20, 0, 0x21, 5,
    0x20, 2, 0x20, 3, 0x6c, 0x21, 7,
    0x02, 0x40,
      0x03, 0x40,
        0x20, 7, 0x41, 0, 0x4c, 0x0d, 0x01,
        0x20, 5, 0x20, 7, 0x41, 0, 0x10, 4, 0x22, 8,
        0x41, 0, 0x4c, 0x04, 0x40, 0x41, 0x7b, 0x0f, 0x0b, /* -5 if miss */
        0x41, 0, 0x29, 0x03, 0x00, 0x21, 6,
        0x20, 6, 0x20, 4, 0x20, 8, 0x41, 2, 0x76, 0x10, 8, /* fill_u32(dOff, val, n>>2) */
        0x20, 5, 0x20, 8, 0xad, 0x7c, 0x21, 5,
        0x20, 7, 0x20, 8, 0x6b, 0x21, 7,
        0x0c, 0x00,
      0x0b,
    0x0b,
    0x41, 0, 0x0b,
  ];
  /* copy_dispatch(0:dst, 1:dst_s, 2:src, 3:src_s, 4:rb, 5:h) -> i32
   * Returns 1=coalesced, 2=per_row_strided, 3=overlap_memmove, <0=fault.
   * i64 locals (6..11): 6:rowD 7:rowS 8:curD 9:curS 10:dOff 11:sOff
   * i32 locals (12..16): 12:rc 13:y 14:rem 15:n 16:mode */
  const copyDispatchBody = [
    0x02, 0x06, VAL_I64, 0x05, VAL_I32,
    0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x20, 4, 0x20, 5, 0x10, 1, 0x22, 12,
    /* rc == 0 -> mode 1 (coalesced 1D) */
    0x45,
    0x04, 0x40,
      0x20, 0, 0x21, 8,
      0x20, 2, 0x21, 9,
      0x20, 4, 0x20, 5, 0x6c, 0x21, 14,
      0x02, 0x40,
        0x03, 0x40,
          0x20, 14, 0x41, 0, 0x4c, 0x0d, 0x01,
          0x20, 8, 0x20, 9, 0x20, 14, 0x41, 0, 0x10, 5, 0x22, 15,
          0x41, 0, 0x4c, 0x04, 0x40, 0x41, 0x79, 0x0f, 0x0b, /* -7 */
          0x41, 0, 0x29, 0x03, 0x00, 0x21, 10,
          0x41, 0, 0x29, 0x03, 0x08, 0x21, 11,
          0x20, 10, 0x20, 11, 0x20, 15, 0x10, 9,
          0x20, 8, 0x20, 15, 0xad, 0x7c, 0x21, 8,
          0x20, 9, 0x20, 15, 0xad, 0x7c, 0x21, 9,
          0x20, 14, 0x20, 15, 0x6b, 0x21, 14,
          0x0c, 0x00,
        0x0b,
      0x0b,
      0x41, 1, 0x0f,
    0x0b,
    /* rc != -4 && rc != -7 -> propagate fault directly (0 bytes mutated) */
    0x20, 12, 0x41, 0x7c, 0x47, /* rc != -4 */
    0x20, 12, 0x41, 0x79, 0x47, /* rc != -7 */
    0x71,
    0x04, 0x40, 0x20, 12, 0x0f, 0x0b,
    /* mode = (rc == -4) ? 2 : 3 */
    0x41, 2, 0x41, 3, 0x20, 12, 0x41, 0x7c, 0x46, 0x1b, 0x21, 16,
    /* Fallback preflight_rect_rw */
    0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x20, 4, 0x20, 5, 0x10, 3, 0x22, 12,
    0x04, 0x40, 0x20, 12, 0x0f, 0x0b,
    0x20, 0, 0x21, 6,
    0x20, 2, 0x21, 7,
    0x41, 0, 0x21, 13,
    0x02, 0x40,
      0x03, 0x40,
        0x20, 13, 0x20, 5, 0x4e, 0x0d, 0x01,
        0x20, 6, 0x21, 8,
        0x20, 7, 0x21, 9,
        0x20, 4, 0x21, 14,
        0x02, 0x40,
          0x03, 0x40,
            0x20, 14, 0x41, 0, 0x4c, 0x0d, 0x01,
            0x20, 16, 0x41, 3, 0x46,
            0x04, VAL_I32,
              0x20, 8, 0x20, 9, 0x20, 14, 0x41, 0, 0x10, 6, /* overlap-safe */
            0x05,
              0x20, 8, 0x20, 9, 0x20, 14, 0x41, 0, 0x10, 5, /* disjoint */
            0x0b,
            0x22, 15,
            0x41, 0, 0x4c, 0x04, 0x40, 0x41, 0x79, 0x0f, 0x0b,
            0x41, 0, 0x29, 0x03, 0x00, 0x21, 10,
            0x41, 0, 0x29, 0x03, 0x08, 0x21, 11,
            0x20, 10, 0x20, 11, 0x20, 15, 0x10, 9,
            0x20, 8, 0x20, 15, 0xad, 0x7c, 0x21, 8,
            0x20, 9, 0x20, 15, 0xad, 0x7c, 0x21, 9,
            0x20, 14, 0x20, 15, 0x6b, 0x21, 14,
            0x0c, 0x00,
          0x0b,
        0x0b,
        0x20, 6, 0x20, 1, 0x7c, 0x21, 6,
        0x20, 7, 0x20, 3, 0x7c, 0x21, 7,
        0x20, 13, 0x41, 1, 0x6a, 0x21, 13,
        0x0c, 0x00,
      0x0b,
    0x0b,
    0x20, 16, 0x0b,
  ];
  /* xor3_1d(0:dst, 1:dst_s, 2:src, 3:src_s, 4:aux, 5:aux_s, 6:rb, 7:h) -> i32
   * i64 locals (8..13): 8:curD 9:curS 10:curA 11:dOff 12:sOff 13:aOff
   * i32 locals (14..17): 14:rem 15:n 16:i 17:rc */
  const xor3Body = [
    0x02, 0x06, VAL_I64, 0x04, VAL_I32,
    0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x20, 4, 0x20, 5, 0x20, 6, 0x20, 7, 0x10, 2, 0x22, 17,
    0x04, 0x40, 0x20, 17, 0x0f, 0x0b,
    0x20, 0, 0x21, 8,
    0x20, 2, 0x21, 9,
    0x20, 4, 0x21, 10,
    0x20, 6, 0x20, 7, 0x6c, 0x21, 14,
    0x02, 0x40,
      0x03, 0x40,
        0x20, 14, 0x41, 0, 0x4c, 0x0d, 0x01,
        0x20, 8, 0x20, 9, 0x20, 10, 0x20, 14, 0x41, 0, 0x10, 7, 0x22, 15,
        0x41, 0, 0x4c, 0x04, 0x40, 0x41, 0x79, 0x0f, 0x0b,
        0x41, 0, 0x29, 0x03, 0x00, 0x21, 11,
        0x41, 0, 0x29, 0x03, 0x08, 0x21, 12,
        0x41, 0, 0x29, 0x03, 0x10, 0x21, 13,
        0x41, 0, 0x21, 16,
        0x02, 0x40,
          0x03, 0x40,
            0x20, 16, 0x20, 15, 0x4e, 0x0d, 0x01,
            0x20, 11, 0x20, 16, 0xad, 0x7c,
            0x20, 12, 0x20, 16, 0xad, 0x7c, 0x10, 10,
            0x20, 13, 0x20, 16, 0xad, 0x7c, 0x10, 10,
            0x73, /* i32.xor */
            0x10, 11,
            0x20, 16, 0x41, 4, 0x6a, 0x21, 16,
            0x0c, 0x00,
          0x0b,
        0x0b,
        0x20, 8, 0x20, 15, 0xad, 0x7c, 0x21, 8,
        0x20, 9, 0x20, 15, 0xad, 0x7c, 0x21, 9,
        0x20, 10, 0x20, 15, 0xad, 0x7c, 0x21, 10,
        0x20, 14, 0x20, 15, 0x6b, 0x21, 14,
        0x0c, 0x00,
      0x0b,
    0x0b,
    0x41, 0, 0x0b,
  ];
  const bodies = [
    fwd(0, 4), fwd(1, 6), fwd(2, 8),
    [...encU32(fill1dBody.length), ...fill1dBody],
    [...encU32(copyDispatchBody.length), ...copyDispatchBody],
    [...encU32(xor3Body.length), ...xor3Body],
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
    this.gvaImports = 0;
    this.dummyWrites = 0;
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
  mapPage(pva, off, { read = true, write = true, code = false, fillTlb = true } = {}) {
    pva = pva & ~PAGE_MASK;
    this.pages.set(pva, { off, read, write, code });
    const dv = this.dv();
    const vpn = pva >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const add = (off - pva) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbR) + slot * 16, fillTlb && read ? vpn : INVALID_TAG, true);
    dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
    dv.setBigUint64(Number(this.tlbW) + slot * 16, fillTlb && write ? (code ? (vpn | CODE_FLAG) : vpn) : INVALID_TAG, true);
    dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
  }
  mapRange(va, len, { write = true, code = false, fragmented = false, lastPageFault = null, fillByte = 0x55, fillTlb = true } = {}) {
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
        read: true,
        write: write && !(isLast && lastPageFault === "cow"),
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
      const p = this.pages.get((va + BigInt(i)) & ~PAGE_MASK);
      b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)] = data[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    const b = this.bytes();
    for (let i = 0; i < len; i++) {
      const p = this.pages.get((va + BigInt(i)) & ~PAGE_MASK);
      out[i] = b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)];
    }
    return out;
  }
  imports() {
    const fail = (n) => () => { throw new Error(`unexpected slow import ${n}`); };
    return {
      kwfex_guestva_backing: { mem: this.mem },
      kwfex_guestva: {
        load_u8: (va) => {
          this.gvaImports++;
          const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pages.get(pva);
          if (!p) { this.lastSt = 1; return 0; }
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
        store_u8: () => { this.dummyWrites++; throw new Error("dummy store_u8 forbidden!"); },
        store_u16: fail("store_u16"), store_u32: fail("store_u32"), store_u64: fail("store_u64"),
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbR,
        tlb_w_base: () => this.tlbW,
        tlb_valid: () => this.tlbValidFlag,
      },
    };
  }
}

const patSrc = new Uint8Array(262144);
const patAux = new Uint8Array(262144);
const patXor = new Uint8Array(262144);
for (let i = 0; i < 262144; i++) {
  patSrc[i] = (i * 29 + (i >>> 8) * 7) & 0xff;
  patAux[i] = (i * 53 + 0xa5) & 0xff;
  patXor[i] = patSrc[i] ^ patAux[i];
}
const src64Hash = sha256(patSrc.subarray(0, 16384));
const src256Hash = sha256(patSrc);
const xor64Hash = sha256(patXor.subarray(0, 16384));
const xor256Hash = sha256(patXor);

const rawMod = buildContractWasm();
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 160, backing_max_pages: 320 }, true, true, 320],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 160, backing_max_pages: 320 }, false, true, 320],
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
  ok(fnImports.length === 12, `${label} exact 12 imports`);
  ok(!WebAssembly.Module.imports(mod).some((i) => i.module === RAW_MEM_MODULE || i.module === BACKING_RAW_MODULE),
    `${label} zero leaked raw imports`);

  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const reset = () => ex.kwfex_guestva_reset_fault();

  /* Space arenas by 1 MiB (0x10_0000) so all fit in the 64 MiB direct-mapped DTLB with ZERO slot collisions! */
  const VA_D     = 0x80_7000_0000n; // 64p contig (slots 0x0000..0x003f)
  const VA_S     = 0x80_7010_0000n; // 64p contig (slots 0x0100..0x013f)
  const VA_A     = 0x80_7020_0000n; // 64p contig (slots 0x0200..0x023f)
  const VA_FD    = 0x80_7030_0000n; // 64p frag   (slots 0x0300..0x033f)
  const VA_FS    = 0x80_7040_0000n; // 64p frag   (slots 0x0400..0x043f)
  const VA_FA    = 0x80_7050_0000n; // 64p frag   (slots 0x0500..0x053f)
  const VA_PAD_D = 0x80_7060_0000n; // 8p for padded/neg stride fallback
  const VA_PAD_S = 0x80_7070_0000n;
  const VA_IA    = 0x80_7080_0000n; // 4p interleaved even
  const VA_IB    = 0x80_7090_0000n; // 4p interleaved odd
  const VA_IAL   = 0x80_70a0_0000n; // 4p interleaved shares F4
  const VA_AL2   = 0x80_70b0_0000n; // 4p cross-VA alias of VA_S[0..3]
  const VA_COW   = 0x80_70c0_0000n; // 4p last COW_RO
  const VA_CODE  = 0x80_70d0_0000n; // 4p last CODE_FLAG
  const VA_EP    = 0x80_70e0_0000n; // 2p epoch test

  h.mapRange(VA_D, 262144);
  const sOffs = h.mapRange(VA_S, 262144); h.writeBytes(VA_S, patSrc);
  h.mapRange(VA_A, 262144); h.writeBytes(VA_A, patAux);
  h.mapRange(VA_FD, 262144, { fragmented: true });
  h.mapRange(VA_FS, 262144, { fragmented: true }); h.writeBytes(VA_FS, patSrc);
  h.mapRange(VA_FA, 262144, { fragmented: true }); h.writeBytes(VA_FA, patAux);
  h.mapRange(VA_PAD_D, 32768);
  h.mapRange(VA_PAD_S, 32768); h.writeBytes(VA_PAD_S, patSrc.subarray(0, 32768));
  const ibase = h.allocFrames(8, 0x66);
  for (let i = 0; i < 4; i++) {
    h.mapPage(VA_IA  + BigInt(i * 4096), ibase + BigInt((i * 2) * 4096));
    h.mapPage(VA_IB  + BigInt(i * 4096), ibase + BigInt((i * 2 + 1) * 4096));
    h.mapPage(VA_IAL + BigInt(i * 4096), ibase + BigInt((i < 3 ? i * 2 + 1 : 4) * 4096));
    h.mapPage(VA_AL2 + BigInt(i * 4096), sOffs[i]);
  }
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x33 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x44 });
  const epOffs = h.mapRange(VA_EP, 8192);

  /* --- 1. preflight_rect_coalesce_write + fill_1d --- */
  h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  let frc = ex.fill_1d(VA_D, 256n, 256, 64, 0x11223344);
  let fh = Number(ex.kwfex_inline_stats(PS_H)), fm = Number(ex.kwfex_inline_stats(PS_M));
  ok(frc === 0, `${label} fill_1d 64x64 ok (rc=${frc})`);
  ok(fh === 1 && fm === 0 && h.gvaImports === 0,
    `${label} fill_1d 64x64 expected hits=1,misses=0,imports=0 got hits=${fh},misses=${fm},imports=${h.gvaImports}`);
  h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  frc = ex.fill_1d(VA_D, 1024n, 1024, 256, 0x55667788);
  fh = Number(ex.kwfex_inline_stats(PS_H)); fm = Number(ex.kwfex_inline_stats(PS_M));
  ok(frc === 0, `${label} fill_1d 256x256 ok (rc=${frc})`);
  ok(fh === 4 && fm === 0 && h.gvaImports === 0,
    `${label} fill_1d 256x256 expected hits=4,misses=0,imports=0 got hits=${fh},misses=${fm},imports=${h.gvaImports}`);
  ok(ex.fill_1d(VA_FD, 1024n, 1024, 256, 0xaabbccdd) === 0, `${label} fill_1d frag 256x256 ok`);
  ok(new DataView(h.readBytes(VA_FD, 16).buffer).getUint32(0, true) === 0xaabbccdd &&
     new DataView(h.readBytes(VA_FD + 262140n, 4).buffer).getUint32(0, true) === 0xaabbccdd,
    `${label} fill_1d frag parity`);
  ok(ex.coalesce_write(VA_D, 1028n, 1024, 4) === -4 && ex.kwfex_guestva_fault_code() === 0, `${label} coalesce_write pad=-4`);
  ok(ex.coalesce_write(VA_D, -1024n, 1024, 4) === -4 && ex.kwfex_guestva_fault_code() === 0, `${label} coalesce_write neg=-4`);
  ok(ex.coalesce_write(VA_D, 0n, 1024, 2) === -4 && ex.kwfex_guestva_fault_code() === 0, `${label} coalesce_write zero=-4`);
  ok(ex.fill_1d(VA_COW, 4096n, 4096, 4, 0x99999999) === -5 && h.readBytes(VA_COW, 16384).every((v) => v === 0x33),
    `${label} fill_1d COW_RO=-5 0 mutation`);
  ok(ex.fill_1d(VA_CODE, 4096n, 4096, 4, 0x99999999) === -6 && h.readBytes(VA_CODE, 16384).every((v) => v === 0x44),
    `${label} fill_1d code_flag=-6 0 mutation`);
  ok(ex.coalesce_write(0xfffffffffffff000n, 4096n, 4096, 2) === -3, `${label} coalesce_write wrap=-3`); reset();

  /* --- 2. C1 2D-to-1D copy_dispatch (coalesced vs fallback) --- */
  h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  ok(ex.copy_dispatch(VA_D, 256n, VA_S, 256n, 256, 64) === 1 && sha256(h.readBytes(VA_D, 16384)) === src64Hash,
    `${label} copy_dispatch 64x64 mode=1`);
  ok(Number(ex.kwfex_inline_stats(PS_H)) === 1 && Number(ex.kwfex_inline_stats(PS_M)) === 0 && h.gvaImports === 0,
    `${label} copy_dispatch 64x64 hits=1 misses=0 imports=0`);
  h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  ok(ex.copy_dispatch(VA_D, 1024n, VA_S, 1024n, 1024, 256) === 1 && sha256(h.readBytes(VA_D, 262144)) === src256Hash,
    `${label} copy_dispatch 256x256 mode=1`);
  ok(Number(ex.kwfex_inline_stats(PS_H)) === 4 && Number(ex.kwfex_inline_stats(PS_M)) === 0 && h.gvaImports === 0,
    `${label} copy_dispatch 256x256 hits=4 misses=0 imports=0`);
  h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  ok(ex.copy_dispatch(VA_FD, 1024n, VA_FS, 1024n, 1024, 256) === 1 && sha256(h.readBytes(VA_FD, 262144)) === src256Hash,
    `${label} copy_dispatch frag 256x256 mode=1`);
  ok(Number(ex.kwfex_inline_stats(PS_M)) === 0 && h.gvaImports === 0, `${label} copy_dispatch frag misses=0 imports=0`);

  /* Cold-TLB contract: preflight warms all pages so flattened loop has 0 page_slice_misses! */
  h.clearTlb(); h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  ok(ex.copy_dispatch(VA_D, 256n, VA_S, 256n, 256, 64) === 1 && sha256(h.readBytes(VA_D, 16384)) === src64Hash,
    `${label} cold copy_dispatch 64x64 mode=1`);
  ok(Number(ex.kwfex_inline_stats(PS_H)) === 1 && Number(ex.kwfex_inline_stats(PS_M)) === 0 && h.gvaImports === 8,
    `${label} cold 64x64 preflight warmed 8 pages -> loop hits=1 misses=0`);

  /* Fallback mode=2 (-4 padded & negative bottom-up DIB) */
  ok(ex.copy_dispatch(VA_PAD_D, 512n, VA_PAD_S, 512n, 256, 16) === 2, `${label} padded fallback mode=2`);
  for (let y = 0; y < 16; y++) {
    assert.deepEqual(h.readBytes(VA_PAD_D + BigInt(y * 512), 256), h.readBytes(VA_PAD_S + BigInt(y * 512), 256));
  }
  checks++;
  ok(ex.copy_dispatch(VA_PAD_D + 12288n, -512n, VA_PAD_S + 12288n, -512n, 256, 16) === 2, `${label} neg DIB fallback mode=2`);

  /* Fallback mode=3 (-7 same-VA overlap & cross-VA shared-PFN alias -> memmove-safe!) */
  ok(ex.copy_dispatch(VA_PAD_D + 256n, 256n, VA_PAD_D, 256n, 256, 16) === 3, `${label} overlap fallback mode=3`);
  ok(ex.copy_dispatch(VA_AL2, 1024n, VA_S, 1024n, 1024, 16) === 3 && ex.kwfex_guestva_fault_code() === 0,
    `${label} cross-VA alias fallback mode=3 no latch`);

  /* Faults -> 0 bytes mutated */
  ok(ex.copy_dispatch(VA_COW, 4096n, VA_S, 4096n, 4096, 4) === -5 && h.readBytes(VA_COW, 16384).every((v) => v === 0x33),
    `${label} copy_dispatch COW_RO=-5`);
  ok(ex.copy_dispatch(VA_CODE, 4096n, VA_S, 4096n, 4096, 4) === -6 && h.readBytes(VA_CODE, 16384).every((v) => v === 0x44),
    `${label} copy_dispatch code_flag=-6`);

  /* --- 3. preflight_rect_coalesce_rw3 + xor3_1d --- */
  /* Note: clearTlb() above evicted VA_A, so first 64x64 pass warms VA_A's 4 pages (misses=0),
   * and the second warm 64x64 pass verifies hits=1, misses=0, gvaImports=0! */
  h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  ok(ex.xor3_1d(VA_D, 256n, VA_S, 256n, VA_A, 256n, 256, 64) === 0 && sha256(h.readBytes(VA_D, 16384)) === xor64Hash,
    `${label} xor3_1d cold-aux 64x64 ok`);
  let xh = Number(ex.kwfex_inline_stats(PS_H)), xm = Number(ex.kwfex_inline_stats(PS_M));
  ok(xh === 1 && xm === 0 && h.gvaImports === 4,
    `${label} xor3_1d cold-aux 64x64 got hits=${xh},misses=${xm},imports=${h.gvaImports}`);
  h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  ok(ex.xor3_1d(VA_D, 256n, VA_S, 256n, VA_A, 256n, 256, 64) === 0 && sha256(h.readBytes(VA_D, 16384)) === xor64Hash,
    `${label} xor3_1d warm 64x64 ok`);
  xh = Number(ex.kwfex_inline_stats(PS_H)); xm = Number(ex.kwfex_inline_stats(PS_M));
  ok(xh === 1 && xm === 0 && h.gvaImports === 0,
    `${label} xor3_1d warm 64x64 got hits=${xh},misses=${xm},imports=${h.gvaImports}`);
  /* First 256x256 pass warms VA_D/VA_S/VA_A remaining cold pages from clearTlb(); second is 100% warm! */
  ok(ex.xor3_1d(VA_D, 1024n, VA_S, 1024n, VA_A, 1024n, 1024, 256) === 0 && sha256(h.readBytes(VA_D, 262144)) === xor256Hash,
    `${label} xor3_1d cold-tail 256x256 ok`);
  h.gvaImports = 0; ex.kwfex_inline_reset_stats();
  ok(ex.xor3_1d(VA_D, 1024n, VA_S, 1024n, VA_A, 1024n, 1024, 256) === 0 && sha256(h.readBytes(VA_D, 262144)) === xor256Hash,
    `${label} xor3_1d warm 256x256 ok`);
  xh = Number(ex.kwfex_inline_stats(PS_H)); xm = Number(ex.kwfex_inline_stats(PS_M));
  ok(xh === 4 && xm === 0 && h.gvaImports === 0,
    `${label} xor3_1d warm 256x256 got hits=${xh},misses=${xm},imports=${h.gvaImports}`);
  ok(ex.xor3_1d(VA_FD, 1024n, VA_FS, 1024n, VA_FA, 1024n, 1024, 256) === 0 && sha256(h.readBytes(VA_FD, 262144)) === xor256Hash,
    `${label} xor3_1d frag 256x256 ok`);
  /* RR aliasing allowed, RW/WA overlap rejected, interleaved PFNs exact */
  ok(ex.coalesce_rw3(VA_D, 1024n, VA_S, 1024n, VA_S, 1024n, 1024, 16) === 0, `${label} rw3 src==aux allowed`);
  ok(ex.coalesce_rw3(VA_D, 1024n, VA_S, 1024n, VA_AL2, 1024n, 1024, 16) === 0, `${label} rw3 src/aux cross-VA alias allowed`);
  ok(ex.coalesce_rw3(VA_D, 1024n, VA_D, 1024n, VA_A, 1024n, 1024, 16) === -7 && ex.kwfex_guestva_fault_code() === 0, `${label} rw3 dst==src=-7`);
  ok(ex.coalesce_rw3(VA_D, 1024n, VA_S, 1024n, VA_D, 1024n, 1024, 16) === -7 && ex.kwfex_guestva_fault_code() === 0, `${label} rw3 dst==aux=-7`);
  ok(ex.coalesce_rw3(VA_AL2, 1024n, VA_A, 1024n, VA_S, 1024n, 1024, 16) === -7, `${label} rw3 dst/aux alias=-7`);
  ok(ex.coalesce_rw3(VA_D, 1024n, VA_S, 1024n, VA_A, 1028n, 1024, 16) === -4 && ex.kwfex_guestva_fault_code() === 0, `${label} rw3 aux pad=-4`);
  ok(ex.coalesce_rw3(VA_D, 1024n, VA_S, 1024n, VA_A, -1024n, 1024, 16) === -4, `${label} rw3 aux neg=-4`);
  ok(ex.coalesce_rw3(VA_IA, 4096n, VA_IB, 4096n, VA_IB, 4096n, 4096, 4) === 0, `${label} rw3 interleaved ok`);
  ok(ex.coalesce_rw3(VA_IA, 4096n, VA_S, 4096n, VA_IAL, 4096n, 4096, 4) === -7, `${label} rw3 interleaved dst/aux=-7`);
  ok(ex.coalesce_rw3(VA_COW, 4096n, VA_S, 4096n, VA_A, 4096n, 4096, 4) === -5, `${label} rw3 COW_RO=-5`);
  ok(ex.coalesce_rw3(VA_CODE, 4096n, VA_S, 4096n, VA_A, 4096n, 4096, 4) === -6, `${label} rw3 code_flag=-6`);
  ok(ex.coalesce_rw3(0xfffffffffffff000n, 4096n, VA_S, 4096n, VA_A, 4096n, 4096, 2) === -3, `${label} rw3 wrap=-3`); reset();

  /* --- 4. Post-invalidation epoch / TLB refresh --- */
  ok(ex.fill_1d(VA_EP, 4096n, 4096, 2, 0x12345678) === 0, `${label} pre-inv fill ok`);
  h.mapPage(VA_EP + 4096n, epOffs[1], { read: true, write: false });
  ex.kwfex_inline_unbind_tlb();
  h.tlbValidFlag = 0;
  ok(ex.fill_1d(VA_EP, 4096n, 4096, 2, 0xdeadbeef) === -5, `${label} post-inv tlb_valid=0 fails closed`);
  h.tlbValidFlag = 1;
  ok(ex.fill_1d(VA_EP, 4096n, 4096, 2, 0xdeadbeef) === -5, `${label} post-inv COW_RO=-5`);
  h.mapPage(VA_EP + 4096n, epOffs[1], { read: true, write: true, code: true });
  ok(ex.fill_1d(VA_EP, 4096n, 4096, 2, 0xdeadbeef) === -6, `${label} post-inv code_flag=-6`);

  ok(h.dummyWrites === 0, `${label} zero dummy writes`);
  summary[label] = { ok: true, imports: fnImports.length, dummyWrites: h.dummyWrites };
}

const report = {
  schema: "kwfex-z3-c1-coalesce-span-contract/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_C1_COALESCE_SPAN_CONTRACT] checks=${checks} variants=up64,up64_shared,up32,up32_shared imports=12 dummy_writes=0 code_flag_violations=0 warm_misses=0 warm_gva_imports=0 s64_hits=1 s256_hits=4 cold_preflight_warms=true`);

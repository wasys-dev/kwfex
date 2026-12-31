#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Unit & parity test for additive Group E intrinsics:
 *   - kwfex_guestva_raw.page_slice_read2(src0_va, src1_va, max_bytes, out_offs_ptr) -> i32
 *     (two read-only streams; aliasing on the same physical page is ALLOWED)
 *   - kwfex_guestva_raw.page_slice_copy_overlap(dst_va, src_va, max_bytes, out_offs_ptr) -> i32
 *     (memmove-safe overlap-tolerant slice for copy_b2b; still enforces write TLB,
 *      unmasked code_flag=1<<63, optional check_write, page clamping, and idx 8/9 stats;
 *      existing page_slice_rw keeps STRICT overlap rejection!)
 *
 * Strictly labeled: generated_code_and_mock_tlb_parity_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import {
  BACKING_RAW_MODULE,
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
  emitGuestVAVariants,
  encSection,
  encS32,
  encStr,
  encU32,
  encU64,
  encVec,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const PS_M = INLINE_STATS_INDICES.page_slice_misses;
const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");

function makeBuf(seed, len) {
  const b = new Uint8Array(len);
  const dv = new DataView(b.buffer);
  let x = seed >>> 0;
  for (let i = 0; i < len; i += 4) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    dv.setUint32(i, x, true);
  }
  return b;
}

function buildRaw() {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 0: ps_{read2,rw,copy_overlap} */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])],                   /* 1: copy_b2b */
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_I32]])],                                /* 2: load_u32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])],          /* 3: memmove_copy / diff_u32 */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_read2"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_rw"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_copy_overlap"), 0x00, 0],
    [...encStr(BACKING_RAW_MODULE), ...encStr("copy_b2b"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_u32"), 0x00, 2],
  ];
  const funcs = [encU32(0), encU32(0), encU32(0), encU32(3), encU32(3)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("ps_read2"), 0x00, 5],
    [...encStr("ps_rw"), 0x00, 6],
    [...encStr("ps_copy_overlap"), 0x00, 7],
    [...encStr("memmove_copy"), 0x00, 8],
    [...encStr("diff_u32"), 0x00, 9],
  ];
  const bodies = [
    /* 5: ps_read2 */
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 0, 0x0b]),
    /* 6: ps_rw */
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 1, 0x0b]),
    /* 7: ps_copy_overlap */
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 2, 0x0b]),
    /* 8: memmove_copy(dst_va, src_va, len) -> 0 ok, 1 miss */
    encBody([{ count: 1, type: VAL_I32 }], [
      0x20, 0, 0x20, 1, 0x20, 2, 0x41, ...encS32(64), 0x10, 2, /* ps_copy_overlap */
      0x22, 3, 0x20, 2, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00,
      0x41, ...encS32(72), 0x29, 0x03, 0x00,
      0x20, 3, 0x10, 3, /* copy_b2b */
      0x41, 0x00, 0x0b,
    ]),
    /* 9: diff_u32(src0_va, src1_va, n_bytes) -> 0 equal, 1 diff, -1 miss */
    encBody([{ count: 3, type: VAL_I32 }, { count: 2, type: VAL_I64 }], [
      0x20, 0, 0x20, 1, 0x20, 2, 0x41, ...encS32(64), 0x10, 0, /* ps_read2 */
      0x22, 3, 0x41, 0x04, 0x49, 0x04, 0x40, 0x41, 0x7f, 0x0f, 0x0b, /* if n < 4 return -1 */
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 6,
      0x41, ...encS32(72), 0x29, 0x03, 0x00, 0x21, 7,
      0x41, 0x00, 0x21, 4,
      0x03, 0x40,
        0x20, 4, 0x41, 0x04, 0x6a, 0x20, 3, 0x4d,
        0x04, 0x40,
          0x20, 6, 0x20, 4, 0xad, 0x7c, 0x10, 4,
          0x20, 7, 0x20, 4, 0xad, 0x7c, 0x10, 4,
          0x47, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
          0x20, 4, 0x41, 0x04, 0x6a, 0x21, 4,
          0x0c, 1,
        0x0b,
      0x0b,
      0x41, 0x00, 0x0b,
    ]),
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
      ? { initial: 64n, address: "i64", ...(maxPages !== null ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 64, ...(maxPages !== null ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.tlbValid = 1;
    this.cCalls = { loads: 0, stores: 0, checkWrites: 0 };
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  resetCounters() { this.cCalls = { loads: 0, stores: 0, checkWrites: 0 }; }
  mapPage(vaBase, { hostOff = null, write = true, cowRo = false, codeMarked = false, fillWrite = true, init = null } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    let off = hostOff;
    if (off === null) {
      this.nextFrame += 2n * PAGE_SIZE;
      off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
    }
    if (init) this.bytes().set(init, Number(off));
    this.pageMap.set(base, { hostOff: off, write, cowRo, codeMarked });
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (off - base) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    if (fillWrite && write && !cowRo) {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
    return off;
  }
  readPage(vaBase) {
    const off = Number(this.pageMap.get(BigInt(vaBase) & ~PAGE_MASK).hostOff);
    return this.bytes().slice(off, off + 4096);
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: () => { this.cCalls.loads++; return 0; },
        load_u16: () => { this.cCalls.loads++; return 0; },
        load_u32: () => { this.cCalls.loads++; return 0; },
        load_u64: () => { this.cCalls.loads++; return 0n; },
        store_u8: () => { this.cCalls.stores++; return 0; },
        store_u16: () => { this.cCalls.stores++; return 0; },
        store_u32: () => { this.cCalls.stores++; return 0; },
        store_u64: () => { this.cCalls.stores++; return 0; },
        last_status: () => 0,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => this.tlbValid,
        check_write: (va) => {
          this.cCalls.checkWrites++;
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pageMap.get(base);
          if (!p) return 1;
          if (!p.write) return 2;
          if (p.cowRo) return 5;
          if (p.codeMarked) return 6;
          const vpn = base >> 12n;
          const slot = Number(vpn & DTLB_MASK);
          this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
          this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, (p.hostOff - base) & 0xffffffffffffffffn, true);
          return 0;
        },
      },
    };
  }
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const raw = buildRaw();
const pageA = makeBuf(0x1234abcd, 4096);
const pageB = pageA.slice();
pageB[100] ^= 0xff;

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];

const summary = {};
for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  ok(d.report.rawPageSliceImportsLowered === 3 && d.report.backingRawImportsLowered === 2,
    `${label}: lowered page_slice_{read2,rw,copy_overlap} + backing {copy_b2b,load_u32}`);
  const fnImps = WebAssembly.Module.imports(new WebAssembly.Module(d.wasm)).filter((i) => i.kind === "function");
  ok(fnImps.length === 12, `${label}: exact 12-import ABI preserved`);

  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(new WebAssembly.Module(d.wasm), h.imports()).exports;
  const vaRo0 = 0x80_0000_0000n, vaRo1 = 0x80_0010_0000n, vaAlias = 0x80_0020_0000n;
  const vaRw = 0x80_0030_0000n, vaRwAlias = 0x80_0040_0000n, vaCode = 0x80_0050_0000n, vaUnmap = 0x80_0060_0000n;
  const roPhys = h.mapPage(vaRo0, { write: false, init: pageA });
  h.mapPage(vaRo1, { write: false, init: pageB });
  h.mapPage(vaAlias, { hostOff: roPhys, write: false });
  const rwPhys = h.mapPage(vaRw, { write: true, init: pageA });
  h.mapPage(vaRwAlias, { hostOff: rwPhys, write: false });
  const codeInit = makeBuf(0xcafebabe, 4096);
  const codeHash = sha256(codeInit);
  h.mapPage(vaCode, { write: true, codeMarked: true, init: codeInit });

  /* 1. page_slice_read2: equal, diff, aliasing ALLOWED, straddle, unmapped, tlb_valid=0 */
  h.resetCounters();
  ex.kwfex_inline_reset_stats();
  ok(ex.diff_u32(vaRo0, vaAlias, 4096) === 0 &&
     ex.diff_u32(vaRo0, vaRo1, 4096) === 1 &&
     ex.ps_read2(vaRo0 + 100n, vaAlias + 100n, 64, 64) === 64 &&
     ex.ps_read2(vaRo0 + 100n, vaAlias + 104n, 64, 64) === 64 &&
     ex.ps_read2(vaRo0 + 4091n, vaRo1 + 4093n, 32, 64) === 3 &&
     h.cCalls.loads === 0 && h.cCalls.stores === 0 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 5 &&
     Number(ex.kwfex_inline_stats(PS_M)) === 0,
    `${label}: page_slice_read2 aliasing/diff/straddle exact (hits=5, misses=0, 0 C calls)`);
  ex.kwfex_inline_reset_stats();
  ok(ex.ps_read2(vaUnmap, vaRo0, 64, 64) === 0 &&
     ex.ps_read2(vaRo0, vaUnmap, 64, 64) === 0 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) === 2,
    `${label}: page_slice_read2 rejects unmapped src0/src1 (misses=2, hits=0)`);

  /* 2. page_slice_copy_overlap: memmove parity for dst=src±1/±4/0 & partial overlap,
   *    while page_slice_rw STILL strictly rejects every overlap! */
  for (const [dOff, sOff, len] of [[104, 100, 128], [100, 104, 128], [101, 100, 127], [100, 101, 127], [100, 100, 64], [164, 100, 128]]) {
    ex.kwfex_inline_reset_stats();
    ok(ex.ps_rw(vaRw + BigInt(dOff), vaRwAlias + BigInt(sOff), len, 64) === 0 &&
       Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
       Number(ex.kwfex_inline_stats(PS_M)) === 1,
      `${label}: page_slice_rw still strictly rejects overlap d=${dOff} s=${sOff} len=${len}`);
    const ref = pageA.slice();
    ref.copyWithin(dOff, sOff, sOff + len);
    h.mapPage(vaRw, { hostOff: rwPhys, write: true, init: pageA });
    ex.kwfex_inline_reset_stats();
    ok(ex.memmove_copy(vaRw + BigInt(dOff), vaRwAlias + BigInt(sOff), len) === 0 &&
       sha256(h.readPage(vaRw)) === sha256(ref) &&
       Number(ex.kwfex_inline_stats(PS_H)) === 1 &&
       Number(ex.kwfex_inline_stats(PS_M)) === 0,
      `${label}: page_slice_copy_overlap memmove parity d=${dOff} s=${sOff} len=${len}`);
  }
  ex.kwfex_inline_reset_stats();
  ok(ex.ps_copy_overlap(vaRw + 4093n, vaRo0 + 4090n, 32, 64) === 3 &&
     ex.ps_copy_overlap(vaCode + 16n, vaRo0 + 16n, 64, 64) === 0 &&
     ex.ps_copy_overlap(vaRo1 + 16n, vaRo0 + 16n, 64, 64) === 0 &&
     Number(ex.kwfex_inline_stats(3)) === 1 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 1 &&
     Number(ex.kwfex_inline_stats(PS_M)) === 2 &&
     sha256(h.readPage(vaCode)) === codeHash,
    `${label}: page_slice_copy_overlap straddle=3, code_flag rejected, RO rejected (0 violations)`);

  h.tlbValid = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.ps_read2(vaRo0, vaRo1, 64, 64) === 0 &&
     ex.ps_copy_overlap(vaRw, vaRo0, 64, 64) === 0 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) === 2,
    `${label}: tlb_valid=0 rejects read2 & copy_overlap (misses=2, hits=0)`);
  h.tlbValid = 1;

  /* 3. With --emit-write-probe-import: cold-writable dst warms in 1 call, code_flag fails before check_write */
  const wp = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, emitWriteProbeImport: true,
  });
  const hw = new MockHost(isMem64, shared, maxPages);
  const ew = new WebAssembly.Instance(new WebAssembly.Module(wp.d.wasm), hw.imports()).exports;
  const vaCold = 0x80_0070_0000n;
  hw.mapPage(vaCold, { write: true, fillWrite: false, init: pageA });
  hw.mapPage(vaRo0, { write: false, init: pageA });
  hw.mapPage(vaCode, { write: true, codeMarked: true, init: codeInit });
  hw.resetCounters();
  ew.kwfex_inline_reset_stats();
  ok(ew.ps_copy_overlap(vaCold, vaRo0, 4096, 64) === 4096 &&
     hw.cCalls.checkWrites === 1 && hw.cCalls.stores === 0 &&
     Number(ew.kwfex_inline_stats(PS_H)) === 1 &&
     Number(ew.kwfex_inline_stats(PS_M)) === 0,
    `${label}: write-probe copy_overlap warms cold dst (checkWrites=1, stores=0, hits=1)`);
  hw.resetCounters();
  ew.kwfex_inline_reset_stats();
  ok(ew.ps_copy_overlap(vaCode, vaRo0, 64, 64) === 0 &&
     hw.cCalls.checkWrites === 0 && hw.cCalls.stores === 0 &&
     Number(ew.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ew.kwfex_inline_stats(PS_M)) === 1 &&
     sha256(hw.readPage(vaCode)) === codeHash,
    `${label}: write-probe copy_overlap rejects code_flag before check_write (violations=0)`);

  summary[label] = { ok: true, wasmBytes: d.wasm.length, nonMemoryImports: 12 };
}

const report = {
  schema: "kwfex-z3-page-slice-read2-overlap-report/v1",
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_PAGE_SLICE_READ2_OVERLAP] checks=${checks} variants=up64,up64_shared,up32,up32_shared read2_alias=allowed copy_overlap_memmove=exact rw_strict_overlap=rejected code_flag_violations=0`);

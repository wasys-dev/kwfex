#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_SQLITE_CAMELLIA_BILATERAL_LTO_CHECK (SUITE #32):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_sqlite_btree_varint_guestva:
 *        SQLite3 4 KiB B-Tree Leaf Table Page (0x0d) builder (mode=1, 16 pages
 *        x 64 rows = 1024 rows = 64 KiB), strict validator (mode=0, corrupt=-2),
 *        and rowid range scan + column aggregate (mode=2, exact vs JS ref,
 *        hits <= 2, fragmented + COW_RO=-5 / code_flag=-6 zero mutation).
 *   2. portable_camellia128_ctr_guestva:
 *        RFC 3713 Appendix A Camellia-128 official KAT vector
 *        (0123456789abcdeffedcba9876543210 -> 67673138549669730857065648eabe43)
 *        + CTR+CMAC-128 64 KiB seal/open + tamper=-8 (zero dst write),
 *        hits <= 4 zero slow calls, fragmented + COW_RO=-5 / code_flag=-6.
 *   3. portable_bilateral_3x3_f32x4_guestva:
 *        4-pixel f32x4 SIMD 3x3 Edge-Preserving Bilateral Filter (256x256 u8
 *        = 64 KiB), bit-exact vs JS Math.fround ref, zero extract_lane /
 *        replace_lane, hits <= 2, fragmented + COW_RO=-5 / code_flag=-6.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_sqlite_camellia_bilateral_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const rawConsumer = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 192n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 192, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.mem = new WebAssembly.Memory(opts);
    this.tlbR = 64n;
    this.tlbW = this.tlbR + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbW + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.lastSt = 0;
    this.loadU8Calls = 0;
    this.stores = 0;
    const dv = new DataView(this.mem.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbR) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbW) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.mem.buffer); }
  dv() { return new DataView(this.mem.buffer); }
  mapRange(va, len, { lastPageFault = null, fillByte = 0, fragmented = false } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const dv = this.dv();
    const b = this.bytes();
    const startOff = this.nextFrame;
    const stride = fragmented ? 2 : 1;
    this.nextFrame += BigInt(nPages * stride * 4096);
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const physIdx = fragmented ? ((nPages - 1 - i) * stride) : i;
      const off = startOff + BigInt(physIdx * 4096);
      const isLast = i === nPages - 1;
      const cowRo = isLast && lastPageFault === "cow";
      const codeMarked = isLast && lastPageFault === "code";
      const fill = isLast && lastPageFault === "cow" ? 0x33 : (isLast && lastPageFault === "code" ? 0x44 : fillByte);
      b.fill(fill, Number(off), Number(off) + 4096);
      this.pages.set(pva, { off, write: !cowRo, cowRo, codeMarked });
      const vpn = pva >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - pva) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbR) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
      if (!cowRo) {
        dv.setBigUint64(Number(this.tlbW) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
      }
    }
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
          const p = this.pages.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
          if (!p) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(p.off) + Number(BigInt.asUintN(64, BigInt(va)) & PAGE_MASK)];
        },
        load_u16: fail("load_u16"), load_u32: fail("load_u32"), load_u64: fail("load_u64"),
        store_u8: () => { this.stores++; throw new Error("unexpected slow store_u8"); },
        store_u16: fail("store_u16"), store_u32: fail("store_u32"), store_u64: fail("store_u64"),
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbR,
        tlb_w_base: () => this.tlbW,
        tlb_valid: () => 1,
      },
    };
  }
}

/* 1. SQLite3 B-Tree leaf table expected range aggregate (rowid 200..750) */
const SQ_ROWS = 1024, SQ_LO = 200n, SQ_HI = 750n;
const sqSpec = Buffer.alloc(4); sqSpec.writeUInt32LE(SQ_ROWS, 0);
let sqExpCnt = 0n, sqExpS0 = 0n, sqExpS1 = 0n;
for (let rid = 1n; rid <= BigInt(SQ_ROWS); rid++) {
  if (rid >= SQ_LO && rid <= SQ_HI) {
    sqExpCnt++;
    sqExpS0 += BigInt((Number(rid) * 37 - 500) | 0);
    sqExpS1 += rid * 1009n - 12345n;
  }
}

/* 2. RFC 3713 Appendix A Camellia-128 KAT + 64 KiB CTR+CMAC payload */
const CAM_KEY = Buffer.from("0123456789abcdeffedcba9876543210", "hex");
const CAM_PT  = Buffer.from("0123456789abcdeffedcba9876543210", "hex");
const CAM_EXP = Buffer.from("67673138549669730857065648eabe43", "hex");
const CAM_NONCE = Buffer.from("f0e1d2c3b4a5968778695a4b3c2d1e0f", "hex");
const CAM_KN  = Buffer.concat([CAM_KEY, CAM_NONCE]);
const camBigPt = Buffer.alloc(65520);
{
  let s = 0x37130032 >>> 0;
  for (let i = 0; i < camBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; camBigPt[i] = (s >>> 24) & 0xff; }
}
const camBigPtSha = sha256Hex(camBigPt);

/* 3. 3x3 Bilateral Filter (256x256 u8 = 64 KiB) */
const BW = 256, BH = 256, B_SIGMA = Math.fround(25.0);
const bSrc = new Uint8Array(BW * BH);
for (let y = 0; y < BH; y++) {
  for (let x = 0; x < BW; x++) {
    const edge = (x >= 80 && x <= 180 && y >= 60 && y <= 190) ? 200 : 40;
    const noise = ((x * 17 + y * 31) % 15) - 7;
    bSrc[y * BW + x] = Math.max(0, Math.min(255, edge + noise));
  }
}
const bExp = (() => {
  const out = new Uint8Array(bSrc);
  const isr2 = Math.fround(1.0 / Math.fround(B_SIGMA * B_SIGMA));
  const dy = [-1,-1,-1, 0,0,0, 1,1,1];
  const dx = [-1, 0, 1,-1,0,1,-1,0,1];
  const ws = [1,2,1, 2,4,2, 1,2,1];
  for (let y = 1; y < BH - 1; y++) {
    for (let x = 1; x < BW - 1; x++) {
      const cf = Math.fround(bSrc[y * BW + x]);
      let num = 0, den = 0;
      for (let k = 0; k < 9; k++) {
        const nf = Math.fround(bSrc[(y + dy[k]) * BW + x + dx[k]]);
        const df = Math.fround(nf - cf);
        const w = Math.fround(Math.fround(ws[k]) / Math.fround(1.0 + Math.fround(Math.fround(df * df) * isr2)));
        num = Math.fround(num + Math.fround(w * nf));
        den = Math.fround(den + w);
      }
      const iv = Math.trunc(Math.fround(Math.fround(num / den) + 0.5));
      out[y * BW + x] = iv < 0 ? 0 : (iv > 255 ? 255 : iv);
    }
  }
  return out;
})();
const bExpSha = sha256Hex(bExp);

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 192, backing_max_pages: 384 }, true, true, 384],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 192, backing_max_pages: 384 }, false, true, 384],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} consumer exact 12 imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  const VA_QS   = 0x80_2600_0000n;
  const VA_QD   = 0x80_2610_0000n;
  const VA_QF   = 0x80_2630_0000n;
  const VA_QO   = 0x80_2650_0000n;
  const VA_CK   = 0x80_2660_0000n;
  const VA_CP   = 0x80_2670_0000n;
  const VA_CF   = 0x80_2690_0000n;
  const VA_CC   = 0x80_26b0_0000n;
  const VA_CO   = 0x80_26d0_0000n;
  const VA_BS   = 0x80_26f0_0000n;
  const VA_BF   = 0x80_2710_0000n;
  const VA_BD   = 0x80_2730_0000n;
  const VA_COW  = 0x80_2750_0000n;
  const VA_CODE = 0x80_2760_0000n;

  h.mapRange(VA_QS, 4096); h.writeBytes(VA_QS, sqSpec);
  h.mapRange(VA_QD, 65536);
  h.mapRange(VA_QF, 65536, { fragmented: true });
  h.mapRange(VA_QO, 4096);
  h.mapRange(VA_CK, 4096); h.writeBytes(VA_CK, CAM_KN);
  h.mapRange(VA_CP, 65536);
  h.mapRange(VA_CF, 65536, { fragmented: true }); h.writeBytes(VA_CF, camBigPt);
  h.mapRange(VA_CC, 65536);
  h.mapRange(VA_CO, 65536);
  h.mapRange(VA_BS, 65536); h.writeBytes(VA_BS, bSrc);
  h.mapRange(VA_BF, 65536, { fragmented: true }); h.writeBytes(VA_BF, bSrc);
  h.mapRange(VA_BD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. SQLite3 B-Tree leaf table build -> validate -> range scan aggregate */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sqlite_btree_varint_guestva(VA_QD, 65536, VA_QS, 4, 1, 0n, 0n) === 65536,
    `${label} sqlite btree 16p build ok`);
  const qHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(qHits <= 2 && h.loadU8Calls === 0, `${label} sqlite hits=${qHits} <= 2`);
  h.writeBytes(VA_QF, h.readBytes(VA_QD, 65536));
  ok(ex.portable_sqlite_btree_varint_guestva(VA_QO, 4, VA_QD, 65536, 0, 0n, 0n) === 4 &&
     new DataView(h.readBytes(VA_QO, 4).buffer).getUint32(0, true) === SQ_ROWS,
    `${label} sqlite validate rows=${SQ_ROWS}`);
  ok(ex.portable_sqlite_btree_varint_guestva(VA_QO, 24, VA_QF, 65536, 2, SQ_LO, SQ_HI) === 24,
    `${label} sqlite fragmented range scan ok`);
  const qdv = new DataView(h.readBytes(VA_QO, 24).buffer);
  ok(qdv.getBigUint64(0, true) === sqExpCnt &&
     qdv.getBigInt64(8, true) === sqExpS0 &&
     qdv.getBigInt64(16, true) === sqExpS1,
    `${label} sqlite agg exact cnt=${sqExpCnt}`);
  h.writeBytes(VA_QD, Uint8Array.from([0x05])); // invalid page type (not 0x0d leaf)
  ok(ex.portable_sqlite_btree_varint_guestva(VA_QO, 4, VA_QD, 65536, 0, 0n, 0n) === -2 &&
     ex.portable_sqlite_btree_varint_guestva(VA_COW, 16384, VA_QS, 4, 1, 0n, 0n) === -5 &&
     ex.portable_sqlite_btree_varint_guestva(VA_CODE, 16384, VA_QS, 4, 1, 0n, 0n) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} sqlite corrupt=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. RFC 3713 Camellia-128 KAT + CTR+CMAC-128 64 KiB + tamper=-8 */
  h.writeBytes(VA_CP, CAM_PT);
  ok(ex.portable_camellia128_ctr_guestva(VA_CC, VA_CP, 16, VA_CK, 0) === 0 &&
     Buffer.from(h.readBytes(VA_CC, 16)).equals(CAM_EXP),
    `${label} rfc3713 camellia-128 KAT exact`);
  h.writeBytes(VA_CP, camBigPt);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_camellia128_ctr_guestva(VA_CC, VA_CP, camBigPt.length, VA_CK, 1) === 0,
    `${label} camellia-128 ctr+cmac 64K seal ok`);
  const cHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(cHits <= 4 && h.loadU8Calls === 0, `${label} camellia hits=${cHits} <= 4 zero slow calls`);
  ok(ex.portable_camellia128_ctr_guestva(VA_CO, VA_CC, 65536, VA_CK, 2) === 0 &&
     sha256Hex(h.readBytes(VA_CO, camBigPt.length)) === camBigPtSha,
    `${label} camellia-128 ctr+cmac 64K open exact`);
  const cRef = Buffer.from(h.readBytes(VA_CC, 65536));
  ok(ex.portable_camellia128_ctr_guestva(VA_CC, VA_CF, camBigPt.length, VA_CK, 1) === 0 &&
     Buffer.from(h.readBytes(VA_CC, 65536)).equals(cRef),
    `${label} camellia-128 fragmented 64K seal exact`);
  h.writeBytes(VA_CC + 50n, Uint8Array.from([cRef[50] ^ 0x04]));
  h.writeBytes(VA_CO, Uint8Array.from([0x12, 0x34, 0x56, 0x78]));
  ok(ex.portable_camellia128_ctr_guestva(VA_CO, VA_CC, 65536, VA_CK, 2) === -8 &&
     Buffer.from(h.readBytes(VA_CO, 4)).equals(Buffer.from([0x12, 0x34, 0x56, 0x78])),
    `${label} camellia-128 tamper=-8 zero write`);
  ok(ex.portable_camellia128_ctr_guestva(VA_COW, VA_CP, 16368, VA_CK, 1) === -5 &&
     ex.portable_camellia128_ctr_guestva(VA_CODE, VA_CP, 16368, VA_CK, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} camellia-128 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 4-px f32x4 SIMD 3x3 Bilateral Filter (256x256 u8 = 64 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bilateral_3x3_f32x4_guestva(VA_BD, VA_BS, BW, BH, B_SIGMA) === 0,
    `${label} bilateral ok`);
  const bHits = Number(ex.kwfex_inline_stats(PS_H));
  const bGot = h.readBytes(VA_BD, BW * BH);
  let bMaxDiff = 0;
  for (let i = 0; i < bGot.length; i++) {
    const d = Math.abs(bGot[i] - bExp[i]);
    if (d > bMaxDiff) bMaxDiff = d;
  }
  ok(bMaxDiff === 0 && bHits <= 2 && h.loadU8Calls === 0,
    `${label} bilateral 256x256 bit-exact (maxDiff=${bMaxDiff}) hits=${bHits} <= 2`);
  ok(ex.portable_bilateral_3x3_f32x4_guestva(VA_BD, VA_BF, BW, BH, B_SIGMA) === 0 &&
     sha256Hex(h.readBytes(VA_BD, BW * BH)) === bExpSha,
    `${label} bilateral fragmented 256x256 exact`);
  ok(ex.portable_bilateral_3x3_f32x4_guestva(VA_COW, VA_BS, 128, 128, B_SIGMA) === -5 &&
     ex.portable_bilateral_3x3_f32x4_guestva(VA_CODE, VA_BS, 128, 128, B_SIGMA) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} bilateral COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, qHits, cHits, bHits, bMaxDiff };
}

const report = {
  schema: "kwfex-z3-sqlite-camellia-bilateral-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_SQLITE_CAMELLIA_BILATERAL_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared sqlite_16p(rows=${SQ_ROWS},hits=${summary.up64.qHits}) camellia128_64k(rfc3713=ok,hits=${summary.up64.cHits}) bilateral_256x256(maxDiff=${summary.up64.bMaxDiff},hits=${summary.up64.bHits}) imports=12`);

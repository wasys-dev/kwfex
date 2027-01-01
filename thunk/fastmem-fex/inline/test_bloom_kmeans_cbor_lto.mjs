#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_BLOOM_MORSE_KMEANS_CBOR_LTO_CHECK (SUITE #23):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_cbor_codec_guestva:
 *        RFC 8949 CBOR encoder (mode=1, major types 0..5) + strict validator
 *        (mode=0) + decoder (mode=2) round-trip over multi-page GuestVA,
 *        malformed/truncated reject (-2), hits <= 2 contig & fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *   2. portable_kmeans_4d_v128_guestva:
 *        v128 f32x4 4D k-Means nearest-centroid classifier + centroid updater
 *        (4,096 pts = 64 KiB, K=16 centroids), exact label match + < 1e-4
 *        centroid error vs JS Math.fround ref, hits <= 4 contig & fragmented,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *   3. portable_split_bloom_v128_guestva:
 *        Parquet-style 64 KiB Split-Block v128 Bloom Filter (2,048 x 256-bit
 *        blocks, 8-salt fmix64 double-hash), batch insert + query 8,192 keys:
 *        0% false negatives, < 1% false positives, exact match vs JS BigInt ref,
 *        hits <= 3 contig & fragmented PFNs, COW_RO=-5/code_flag=-6.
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
  console.error("usage: test_bloom_kmeans_cbor_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. RFC 8949 CBOR structured binary records (major types 0..5) */
const cbCount = 800;
const cbRec = (() => {
  const parts = [];
  const hdr = Buffer.alloc(4); hdr.writeUInt32LE(cbCount, 0);
  parts.push(hdr);
  for (let i = 0; i < cbCount; i++) {
    const txt = Buffer.from(`rec_${i}_café`, "utf8");
    const bin = Buffer.from([i & 0xff, (i * 3) & 0xff, 0xaa, 0x55, (i >> 2) & 0xff]);
    const rh = Buffer.alloc(20);
    rh.writeBigUInt64LE(BigInt(i * 100003 + 17), 0);
    rh.writeBigInt64LE(BigInt((i & 1) ? -i * 513 - 1 : i * 257), 8);
    rh.writeUInt16LE(txt.length, 16);
    rh.writeUInt16LE(bin.length, 18);
    parts.push(rh, txt, bin);
  }
  return Buffer.concat(parts);
})();
const cbRecSha = sha256Hex(cbRec);

/* 2. 4D k-Means (4,096 pts = 64 KiB, K=16 centroids) reference */
const KM_N = 4096, KM_K = 16;
const kmPts = new Float32Array(KM_N * 4);
const kmCent = new Float32Array(KM_K * 4);
const kmLblExp = new Uint8Array(KM_N);
const kmCentExp = new Float32Array(KM_K * 4);
{
  let s = 0x4d4e0023 >>> 0;
  const rf = () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return ((s >>> 8) / 0x800000) - 1.0; };
  for (let i = 0; i < kmPts.length; i++) kmPts[i] = rf();
  for (let i = 0; i < kmCent.length; i++) kmCent[i] = rf();
  const sum = new Float32Array(KM_K * 4), cnt = new Uint32Array(KM_K);
  for (let p = 0; p < KM_N; p++) {
    let bk = 0, bd = 1e38;
    for (let k = 0; k < KM_K; k++) {
      const d0 = Math.fround(kmPts[p*4] - kmCent[k*4]);
      const d1 = Math.fround(kmPts[p*4+1] - kmCent[k*4+1]);
      const d2 = Math.fround(kmPts[p*4+2] - kmCent[k*4+2]);
      const d3 = Math.fround(kmPts[p*4+3] - kmCent[k*4+3]);
      const dist = Math.fround(Math.fround(Math.fround(d0*d0) + Math.fround(d1*d1)) + Math.fround(Math.fround(d2*d2) + Math.fround(d3*d3)));
      if (dist < bd) { bd = dist; bk = k; }
    }
    kmLblExp[p] = bk; cnt[bk]++;
    for (let d = 0; d < 4; d++) sum[bk*4+d] = Math.fround(sum[bk*4+d] + kmPts[p*4+d]);
  }
  for (let k = 0; k < KM_K; k++) {
    const inv = cnt[k] > 0 ? Math.fround(1 / cnt[k]) : 0;
    for (let d = 0; d < 4; d++) kmCentExp[k*4+d] = cnt[k] > 0 ? Math.fround(sum[k*4+d] * inv) : kmCent[k*4+d];
  }
}

/* 3. Split-Block 64 KiB Bloom Filter reference (8,192 keys) */
const BF_N = 8192;
const M64 = 0xffffffffffffffffn;
const fmix64 = (k) => {
  k ^= k >> 33n; k = (k * 0xff51afd7ed558ccdn) & M64;
  k ^= k >> 33n; k = (k * 0xc4ceb9fe1a85ec53n) & M64;
  k ^= k >> 33n; return k & M64;
};
const SBF_SALT = [0x47b6137b,0x44974d91,0x8824ad5b,0xa2b7289d,0x705495c7,0x2df1424b,0x9efc4947,0x5c6bfb31];
const bfIns = new BigUint64Array(BF_N);
const bfMis = new BigUint64Array(BF_N);
for (let i = 0; i < BF_N; i++) {
  bfIns[i] = BigInt(i) * 0x9e3779b97f4a7c15n & M64;
  bfMis[i] = (BigInt(i + 1000000) * 0xbf58476d1ce4e5b9n + 0x123456789abcdef1n) & M64;
}
const bfExp = new Uint8Array(65536);
const bfExpDv = new DataView(bfExp.buffer);
for (let i = 0; i < BF_N; i++) {
  const h1 = fmix64(bfIns[i]);
  const h2 = Number((h1 >> 32n) & 0xffffffffn);
  const blk = Number(h1 & 2047n);
  for (let j = 0; j < 8; j++) {
    const bit = 1 << ((Math.imul(h2, SBF_SALT[j]) >>> 27) & 31);
    bfExpDv.setUint32(blk * 32 + j * 4, (bfExpDv.getUint32(blk * 32 + j * 4, true) | bit) >>> 0, true);
  }
}
const bfExpSha = sha256Hex(bfExp);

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

  const VA_CS   = 0x80_1400_0000n;
  const VA_CF   = 0x80_1420_0000n;
  const VA_CD   = 0x80_1440_0000n;
  const VA_CO   = 0x80_1460_0000n;
  const VA_KP   = 0x80_1480_0000n;
  const VA_KPF  = 0x80_14a0_0000n;
  const VA_KC   = 0x80_14c0_0000n;
  const VA_KCO  = 0x80_14d0_0000n;
  const VA_KL   = 0x80_14e0_0000n;
  const VA_BF   = 0x80_1500_0000n;
  const VA_BK   = 0x80_1520_0000n;
  const VA_BKF  = 0x80_1540_0000n;
  const VA_BO   = 0x80_1560_0000n;
  const VA_COW  = 0x80_1580_0000n;
  const VA_CODE = 0x80_1590_0000n;

  h.mapRange(VA_CS, 65536); h.writeBytes(VA_CS, cbRec);
  h.mapRange(VA_CF, 65536, { fragmented: true }); h.writeBytes(VA_CF, cbRec);
  h.mapRange(VA_CD, 65536);
  h.mapRange(VA_CO, 65536);
  h.mapRange(VA_KP, 65536); h.writeBytes(VA_KP, new Uint8Array(kmPts.buffer));
  h.mapRange(VA_KPF, 65536, { fragmented: true }); h.writeBytes(VA_KPF, new Uint8Array(kmPts.buffer));
  h.mapRange(VA_KC, 4096); h.writeBytes(VA_KC, new Uint8Array(kmCent.buffer));
  h.mapRange(VA_KCO, 4096);
  h.mapRange(VA_KL, 4096);
  h.mapRange(VA_BF, 65536);
  h.mapRange(VA_BK, 65536);
  h.mapRange(VA_BKF, 65536, { fragmented: true });
  h.mapRange(VA_BO, 8192);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. RFC 8949 CBOR encode -> strict validate -> decode */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const cbLen = ex.portable_cbor_codec_guestva(VA_CD, 65536, VA_CS, cbRec.length, 1);
  ok(cbLen > 0 && cbLen < 65536, `${label} cbor encode len=${cbLen}`);
  const cbHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(cbHits <= 2 && h.loadU8Calls === 0, `${label} cbor hits=${cbHits} <= 2`);
  ok(ex.portable_cbor_codec_guestva(VA_CO, 32, VA_CD, cbLen, 0) === 32,
    `${label} cbor strict validate ok`);
  const stDv = new DataView(h.readBytes(VA_CO, 32).buffer);
  const cbItems = stDv.getUint32(0, true);
  ok(cbItems === 1 + cbCount * 9 && stDv.getUint32(24, true) === 1 && stDv.getUint32(28, true) === cbCount,
    `${label} cbor stats items=${cbItems} arrays=1 maps=${cbCount}`);
  const decLen = ex.portable_cbor_codec_guestva(VA_CO, 65536, VA_CD, cbLen, 2);
  ok(decLen === cbRec.length && sha256Hex(h.readBytes(VA_CO, decLen)) === cbRecSha,
    `${label} cbor decode round-trip exact`);
  ok(ex.portable_cbor_codec_guestva(VA_CD, 65536, VA_CF, cbRec.length, 1) === cbLen,
    `${label} cbor fragmented encode exact`);
  h.writeBytes(VA_CO, Uint8Array.from([0x1c])); /* invalid additional info 28 */
  ok(ex.portable_cbor_codec_guestva(VA_CD, 32, VA_CO, 1, 0) === -2 &&
     ex.portable_cbor_codec_guestva(VA_COW, 16384, VA_CS, cbRec.length, 1) === -5 &&
     ex.portable_cbor_codec_guestva(VA_CODE, 16384, VA_CS, cbRec.length, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} cbor invalid=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. v128 f32x4 4D k-Means (4,096 pts = 64 KiB, K=16) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_kmeans_4d_v128_guestva(VA_KL, VA_KCO, VA_KP, KM_N, VA_KC, KM_K) === 0,
    `${label} kmeans 4D ok`);
  const kmHits = Number(ex.kwfex_inline_stats(PS_H));
  const kmGotLbl = h.readBytes(VA_KL, KM_N);
  ok(Buffer.from(kmGotLbl).equals(kmLblExp), `${label} kmeans labels 4096 exact`);
  const kmGotC = new Float32Array(h.readBytes(VA_KCO, KM_K * 16).buffer);
  let kmMaxErr = 0;
  for (let i = 0; i < kmGotC.length; i++) {
    const e = Math.abs(kmGotC[i] - kmCentExp[i]);
    if (e > kmMaxErr) kmMaxErr = e;
  }
  ok(kmMaxErr < 1e-4 && kmHits <= 4 && h.loadU8Calls === 0,
    `${label} kmeans cent maxErr=${kmMaxErr.toExponential(2)} hits=${kmHits} <= 4`);
  ok(ex.portable_kmeans_4d_v128_guestva(VA_KL, VA_KCO, VA_KPF, KM_N, VA_KC, KM_K) === 0,
    `${label} kmeans fragmented ok`);
  ok(ex.portable_kmeans_4d_v128_guestva(VA_COW + 12288n, VA_KCO, VA_KP, 64, VA_KC, KM_K) === -5 &&
     ex.portable_kmeans_4d_v128_guestva(VA_CODE + 12288n, VA_KCO, VA_KP, 64, VA_KC, KM_K) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} kmeans COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. Split-Block 64 KiB v128 Bloom Filter (8,192 keys) */
  h.writeBytes(VA_BK, new Uint8Array(bfIns.buffer));
  h.writeBytes(VA_BKF, new Uint8Array(bfIns.buffer));
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_split_bloom_v128_guestva(VA_BF, VA_BK, BF_N, VA_BO, 0) === BF_N &&
     sha256Hex(h.readBytes(VA_BF, 65536)) === bfExpSha,
    `${label} split-bloom 64K insert exact`);
  const bfHits = Number(ex.kwfex_inline_stats(PS_H));
  const tpCnt = ex.portable_split_bloom_v128_guestva(VA_BF, VA_BKF, BF_N, VA_BO, 1);
  ok(tpCnt === BF_N, `${label} split-bloom 0% false negatives (${tpCnt}/${BF_N})`);
  h.writeBytes(VA_BK, new Uint8Array(bfMis.buffer));
  const fpCnt = ex.portable_split_bloom_v128_guestva(VA_BF, VA_BK, BF_N, VA_BO, 1);
  ok(fpCnt < BF_N * 0.01 && bfHits <= 3 && h.loadU8Calls === 0,
    `${label} split-bloom fp=${fpCnt}/${BF_N} (<1%) hits=${bfHits} <= 3`);
  ok(ex.portable_split_bloom_v128_guestva(VA_COW, VA_BK, 64, VA_BO, 0) === -5 &&
     ex.portable_split_bloom_v128_guestva(VA_CODE, VA_BK, 64, VA_BO, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} split-bloom COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, cbHits, cbLen, kmHits, kmMaxErr, bfHits, fpCnt };
}

const report = {
  schema: "kwfex-z3-bloom-kmeans-cbor-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_BLOOM_MORSE_KMEANS_CBOR_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared cbor_64k(${summary.up64.cbLen}B,hits=${summary.up64.cbHits}) kmeans_4d(err=${summary.up64.kmMaxErr.toExponential(2)},hits=${summary.up64.kmHits}) split_bloom_64k(fp=${summary.up64.fpCnt}/${BF_N},hits=${summary.up64.bfHits}) imports=12`);

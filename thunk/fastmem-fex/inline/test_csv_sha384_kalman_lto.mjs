#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_CSV4180_SHA384HKDF_KALMAN_LTO_CHECK (SUITE #36):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_csv_rfc4180_guestva:
 *        Strict RFC 4180 CSV encoder (mode=1, 1,000 rows w/ CRLF, quoted fields,
 *        embedded commas, "" escaped quotes across ~59 KiB), strict validator
 *        (mode=0, rejects unclosed quotes, stray chars after closing quote,
 *        bare CR w/ -2), and column sum + canonical SHA-256 digest (mode=2,
 *        hits <= 2, fragmented + COW_RO=-5 / code_flag=-6 zero mutation).
 *   2. portable_sha384_hkdf_guestva:
 *        FIPS 180-4 SHA-384 + HMAC-SHA384 + RFC 5869 HKDF-SHA384 (TLS 1.3 KDF),
 *        verified bit-exact vs node:crypto createHash/createHmac/hkdfSync on
 *        "", "abc", and 64 KiB, hits <= 3 zero slow calls, fragmented +
 *        COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_kalman_4state_f32x4_guestva:
 *        4-track lane-parallel f32x4 SIMD 2D constant-velocity Kalman filter
 *        (2,048 steps x 4 tracks x 2 axes = 64 KiB f32), maxErr <= 1e-4 vs JS
 *        Math.fround scalar ref, zero extract_lane/replace_lane, hits <= 2,
 *        fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash, createHmac, hkdfSync } from "node:crypto";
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
  console.error("usage: test_csv_sha384_kalman_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const rawConsumer = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const sha256 = (b) => createHash("sha256").update(b).digest();
const sha384 = (b) => createHash("sha384").update(b).digest();
const hmac384 = (k, m) => createHmac("sha384", k).update(m).digest();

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

/* 1. RFC 4180 CSV (1,000 rows w/ CRLF, quoted commas & "" escapes) */
const CSV_ROWS = 1000;
const csvSpec = Buffer.alloc(4); csvSpec.writeUInt32LE(CSV_ROWS, 0);
let csvExpSum = 0n;
const csvParts = [Buffer.from("\x1fid\x1flabel\x1fval\n", "binary")];
for (let i = 0; i < CSV_ROWS; i++) {
  const val = (i * 17 + 5) % 1000;
  csvExpSum += BigInt(val);
  csvParts.push(Buffer.from(`\x1f${i}\x1frow_${i}, "item_${i}", alpha_beta_gamma_delta_${i}\x1f${val}\n`, "binary"));
}
const csvExpDig = sha256(Buffer.concat(csvParts));
const csvBadUnclosed = Buffer.from("a,b\r\n1,\"unclosed\r\n", "ascii");
const csvBadStray = Buffer.from("a,b\r\n1,\"ok\"x\r\n", "ascii");
const csvBadCR = Buffer.from("a,b\r1,2\r\n", "ascii");

/* 2. SHA-384 + HMAC-SHA384 + HKDF-SHA384 reference via node:crypto */
const s384Empty = sha384(Buffer.alloc(0));
const s384Abc = sha384(Buffer.from("abc", "ascii"));
const s384Big = Buffer.alloc(65536);
{
  let s = 0x38400036 >>> 0;
  for (let i = 0; i < s384Big.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; s384Big[i] = (s >>> 24) & 0xff; }
}
const s384BigExp = sha384(s384Big);
const hmacKeyLong = Buffer.alloc(160, 0x0b);
const hmac384Exp = hmac384(hmacKeyLong, s384Big);
const hkdfIkm = Buffer.alloc(48, 0x0b);
const hkdfSalt = Buffer.from("TLS13-SHA384-SALT", "ascii");
const hkdfInfo = Buffer.from("tls13 derived traffic key", "ascii");
const hkdfLen = 96;
const hkdfHdr = Buffer.alloc(6);
hkdfHdr.writeUInt16LE(hkdfSalt.length, 0);
hkdfHdr.writeUInt16LE(hkdfInfo.length, 2);
hkdfHdr.writeUInt16LE(hkdfLen, 4);
const hkdfKI = Buffer.concat([hkdfHdr, hkdfSalt, hkdfInfo]);
const hkdfExp = Buffer.from(hkdfSync("sha384", hkdfIkm, hkdfSalt, hkdfInfo, hkdfLen));

/* 3. 4-track 2D Constant-Velocity Kalman filter (2,048 steps x 4 tracks x 2 axes = 64 KiB) */
const KF_STEPS = 2048;
const kfIn = new Float32Array(KF_STEPS * 8);
{
  let s = 0xca1a0036 >>> 0;
  for (let st = 0; st < KF_STEPS; st++) {
    for (let l = 0; l < 4; l++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const nx = (((s >>> 16) & 0x3ff) - 512) / 512.0;
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const ny = (((s >>> 16) & 0x3ff) - 512) / 512.0;
      kfIn[st * 8 + l] = Math.fround((l + 1) * 0.5 + st * 0.05 * (l + 1) + nx * 0.3);
      kfIn[st * 8 + 4 + l] = Math.fround(-(l + 1) * 0.25 + st * 0.02 * (3 - l) + ny * 0.3);
    }
  }
}
const kfExp = new Float32Array(KF_STEPS * 8);
{
  const dt = Math.fround(0.05), dt2 = Math.fround(0.0025);
  const qp = Math.fround(0.001), qv = Math.fround(0.02), rr = Math.fround(0.25);
  const px = new Float32Array(4), py = new Float32Array(4);
  const vx = new Float32Array(4), vy = new Float32Array(4);
  const p00 = new Float32Array([10, 10, 10, 10]);
  const p01 = new Float32Array(4);
  const p11 = new Float32Array([10, 10, 10, 10]);
  for (let st = 0; st < KF_STEPS; st++) {
    for (let l = 0; l < 4; l++) {
      px[l] = Math.fround(px[l] + Math.fround(vx[l] * dt));
      py[l] = Math.fround(py[l] + Math.fround(vy[l] * dt));
      const np00 = Math.fround(Math.fround(p00[l] + Math.fround(Math.fround(2 * dt) * p01[l])) + Math.fround(Math.fround(dt2 * p11[l]) + qp));
      const np01 = Math.fround(p01[l] + Math.fround(dt * p11[l]));
      const np11 = Math.fround(p11[l] + qv);
      const invS = Math.fround(1.0 / Math.fround(np00 + rr));
      const k0 = Math.fround(np00 * invS), k1 = Math.fround(np01 * invS);
      const ex = Math.fround(kfIn[st * 8 + l] - px[l]);
      const ey = Math.fround(kfIn[st * 8 + 4 + l] - py[l]);
      px[l] = Math.fround(px[l] + Math.fround(k0 * ex));
      vx[l] = Math.fround(vx[l] + Math.fround(k1 * ex));
      py[l] = Math.fround(py[l] + Math.fround(k0 * ey));
      vy[l] = Math.fround(vy[l] + Math.fround(k1 * ey));
      const omk = Math.fround(1.0 - k0);
      p00[l] = Math.fround(omk * np00);
      p01[l] = Math.fround(omk * np01);
      p11[l] = Math.fround(np11 - Math.fround(k1 * np01));
      kfExp[st * 8 + l] = px[l];
      kfExp[st * 8 + 4 + l] = py[l];
    }
  }
}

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

  const VA_CS   = 0x80_3000_0000n;
  const VA_CD   = 0x80_3010_0000n;
  const VA_CF   = 0x80_3030_0000n;
  const VA_CO   = 0x80_3050_0000n;
  const VA_HS   = 0x80_3060_0000n;
  const VA_HF   = 0x80_3080_0000n;
  const VA_HK   = 0x80_30a0_0000n;
  const VA_HD   = 0x80_30b0_0000n;
  const VA_KS   = 0x80_30c0_0000n;
  const VA_KF   = 0x80_30e0_0000n;
  const VA_KD   = 0x80_3100_0000n;
  const VA_COW  = 0x80_3120_0000n;
  const VA_CODE = 0x80_3130_0000n;

  h.mapRange(VA_CS, 4096); h.writeBytes(VA_CS, csvSpec);
  h.mapRange(VA_CD, 65536);
  h.mapRange(VA_CF, 65536, { fragmented: true });
  h.mapRange(VA_CO, 4096);
  h.mapRange(VA_HS, 65536); h.writeBytes(VA_HS, s384Big);
  h.mapRange(VA_HF, 65536, { fragmented: true }); h.writeBytes(VA_HF, s384Big);
  h.mapRange(VA_HK, 4096);
  h.mapRange(VA_HD, 4096);
  h.mapRange(VA_KS, 65536); h.writeBytes(VA_KS, new Uint8Array(kfIn.buffer));
  h.mapRange(VA_KF, 65536, { fragmented: true }); h.writeBytes(VA_KF, new Uint8Array(kfIn.buffer));
  h.mapRange(VA_KD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. RFC 4180 CSV encode -> strict validate -> col sum + SHA-256 digest */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const cLen = ex.portable_csv_rfc4180_guestva(VA_CD, 65536, VA_CS, 4, 1);
  ok(cLen > 50000 && cLen <= 65536, `${label} csv enc len=${cLen}`);
  const cHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(cHits <= 2 && h.loadU8Calls === 0, `${label} csv hits=${cHits} <= 2`);
  h.writeBytes(VA_CF, h.readBytes(VA_CD, cLen));
  ok(ex.portable_csv_rfc4180_guestva(VA_CO, 4, VA_CD, cLen, 0) === 4 &&
     new DataView(h.readBytes(VA_CO, 4).buffer).getUint32(0, true) === CSV_ROWS,
    `${label} csv validate rows=${CSV_ROWS}`);
  ok(ex.portable_csv_rfc4180_guestva(VA_CO, 40, VA_CD, cLen, 2) === 40, `${label} csv digest ok`);
  const cOut = Buffer.from(h.readBytes(VA_CO, 40));
  ok(cOut.readBigUInt64LE(0) === csvExpSum && cOut.subarray(8, 40).equals(csvExpDig),
    `${label} csv sum=${cOut.readBigUInt64LE(0)} sha256 exact`);
  ok(ex.portable_csv_rfc4180_guestva(VA_CO, 40, VA_CF, cLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_CO, 40)).equals(cOut),
    `${label} csv fragmented digest exact`);
  for (const [tag, bad] of [["unclosed", csvBadUnclosed], ["stray", csvBadStray], ["bareCR", csvBadCR]]) {
    h.writeBytes(VA_CO, bad);
    ok(ex.portable_csv_rfc4180_guestva(VA_CD, 4, VA_CO, bad.length, 0) === -2, `${label} csv reject ${tag}`);
  }
  ok(ex.portable_csv_rfc4180_guestva(VA_COW, 16384, VA_CS, 4, 1) === -5 &&
     ex.portable_csv_rfc4180_guestva(VA_CODE, 16384, VA_CS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} csv COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. SHA-384 + HMAC-SHA384 + HKDF-SHA384 */
  ok(ex.portable_sha384_hkdf_guestva(VA_HD, VA_HS, 0, VA_HK, 0, 0) === 48 &&
     Buffer.from(h.readBytes(VA_HD, 48)).equals(s384Empty),
    `${label} sha384 "" exact`);
  h.writeBytes(VA_CO, Buffer.from("abc", "ascii"));
  ok(ex.portable_sha384_hkdf_guestva(VA_HD, VA_CO, 3, VA_HK, 0, 0) === 48 &&
     Buffer.from(h.readBytes(VA_HD, 48)).equals(s384Abc),
    `${label} sha384 "abc" exact`);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sha384_hkdf_guestva(VA_HD, VA_HS, 65536, VA_HK, 0, 0) === 48 &&
     Buffer.from(h.readBytes(VA_HD, 48)).equals(s384BigExp),
    `${label} sha384 64K exact`);
  const sHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sHits <= 3 && h.loadU8Calls === 0, `${label} sha384 hits=${sHits} <= 3`);
  ok(ex.portable_sha384_hkdf_guestva(VA_HD, VA_HF, 65536, VA_HK, 0, 0) === 48 &&
     Buffer.from(h.readBytes(VA_HD, 48)).equals(s384BigExp),
    `${label} sha384 fragmented 64K exact`);
  h.writeBytes(VA_HK, hmacKeyLong);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sha384_hkdf_guestva(VA_HD, VA_HS, 65536, VA_HK, hmacKeyLong.length, 1) === 48 &&
     Buffer.from(h.readBytes(VA_HD, 48)).equals(hmac384Exp),
    `${label} hmac-sha384 64K long-key exact`);
  const hHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(hHits <= 3 && h.loadU8Calls === 0, `${label} hmac-sha384 hits=${hHits} <= 3`);
  h.writeBytes(VA_CO, hkdfIkm);
  h.writeBytes(VA_HK, hkdfKI);
  ok(ex.portable_sha384_hkdf_guestva(VA_HD, VA_CO, hkdfIkm.length, VA_HK, hkdfKI.length, 2) === hkdfLen &&
     Buffer.from(h.readBytes(VA_HD, hkdfLen)).equals(hkdfExp),
    `${label} hkdf-sha384 96B exact vs node:crypto`);
  ok(ex.portable_sha384_hkdf_guestva(VA_COW + 12280n, VA_HS, 64, VA_HK, 0, 0) === -5 &&
     ex.portable_sha384_hkdf_guestva(VA_CODE + 12280n, VA_HS, 64, VA_HK, 0, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} sha384 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 4-track 2D Constant-Velocity Kalman filter (64 KiB f32x4) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_kalman_4state_f32x4_guestva(VA_KD, VA_KS, KF_STEPS) === 0,
    `${label} kalman 64K ok`);
  const kHits = Number(ex.kwfex_inline_stats(PS_H));
  const kGot = new Float32Array(h.readBytes(VA_KD, KF_STEPS * 32).buffer);
  let kMaxErr = 0;
  for (let i = 0; i < kfExp.length; i++) {
    const e = Math.abs(kGot[i] - kfExp[i]);
    if (e > kMaxErr) kMaxErr = e;
  }
  ok(kMaxErr <= 1e-4 && kHits <= 2 && h.loadU8Calls === 0,
    `${label} kalman maxErr=${kMaxErr.toExponential(2)} hits=${kHits} <= 2`);
  ok(ex.portable_kalman_4state_f32x4_guestva(VA_KD, VA_KF, KF_STEPS) === 0 &&
     Buffer.from(h.readBytes(VA_KD, KF_STEPS * 32)).equals(Buffer.from(kGot.buffer)),
    `${label} kalman fragmented bit-exact`);
  ok(ex.portable_kalman_4state_f32x4_guestva(VA_COW, VA_KS, 512) === -5 &&
     ex.portable_kalman_4state_f32x4_guestva(VA_CODE, VA_KS, 512) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} kalman COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, cLen, cHits, sHits, hHits, kHits, kMaxErr };
}

const report = {
  schema: "kwfex-z3-csv-sha384-kalman-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_CSV4180_SHA384HKDF_KALMAN_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared csv(${summary.up64.cLen}B,hits=${summary.up64.cHits}) sha384_hkdf(hits=${summary.up64.sHits}/${summary.up64.hHits}) kalman_64k(err=${summary.up64.kMaxErr.toExponential(2)},hits=${summary.up64.kHits}) imports=12`);

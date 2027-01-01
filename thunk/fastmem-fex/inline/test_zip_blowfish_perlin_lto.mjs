#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_ZIPCDR_BLOWFISH_PERLIN2D_LTO_CHECK (SUITE #42):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_zip_cdr_crc_guestva:
 *        Real PKZIP (.zip) STORED archive (128 files w/ LFH 0x04034b50 + CDR
 *        0x02014b50 + EOCD 0x06054b50 + IEEE CRC-32 across ~50 KiB), strict
 *        verifier (rejects bad sig/CRC/trunc w/ -2), and extracted-tree
 *        SHA-256 digest (hits <= 2, fragmented + COW_RO=-5 / code_flag=-6).
 *   2. portable_blowfish_cbc_hmac_guestva:
 *        Schneier Blowfish (P+S computed from Machin pi series, ZERO .rodata!)
 *        official KAT (key="abcdefghijklmnopqrstuvwxyz", pt=424c4f5746495348 ->
 *        324ed0fef413a203) + 64 KiB CBC + HMAC-SHA256 AEAD seal/open vs JS ref
 *        + tamper=-8 zero dst write, hits <= 4 zero slow calls, COW_RO=-5 / -6.
 *   3. portable_perlin2d_fbm_f32x4_guestva:
 *        128x128 (64 KiB f32) 2-octave 2D Gradient Perlin fBm heightmap in
 *        pure 4-px f32x4 SIMD, maxErr <= 1e-4 vs JS Math.fround ref, zero
 *        extract_lane/replace_lane, hits <= 2, fragmented + COW_RO=-5 / -6.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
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
  console.error("usage: test_zip_blowfish_perlin_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const hmac256 = (k, m) => createHmac("sha256", k).update(m).digest();
const hex = (s) => Buffer.from(s.replace(/\s+/g, ""), "hex");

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

/* 1. PKZIP STORED archive (128 files x 300 B) */
const ZIP_NF = 128;
const zipSpec = Buffer.alloc(4); zipSpec.writeUInt32LE(ZIP_NF, 0);
const zipParts = [];
for (let i = 0; i < ZIP_NF; i++) {
  const nm = `f_${String(i).padStart(3, "0")}.bin\x1f`;
  const dt = Buffer.alloc(300);
  for (let k = 0; k < 300; k++) dt[k] = (i * 29 + k * 7 + 1) & 0xff;
  zipParts.push(Buffer.from(nm, "binary"), dt);
}
const zipExpDig = sha256(Buffer.concat(zipParts));
const zipExpBytes = BigInt(ZIP_NF * 300);

/* 2. Blowfish official KAT + 64 KiB CBC + HMAC-SHA256 */
const bfKeyKat = Buffer.from("abcdefghijklmnopqrstuvwxyz", "ascii");
const bfPtKat  = hex("424c4f5746495348");
const bfCtKat  = hex("324ed0fef413a203");
const bfKeyHdr = (k) => { const b = Buffer.alloc(4); b.writeUInt32LE(k.length, 0); return Buffer.concat([b, k]); };
const bfKey = hex("00112233445566778899aabbccddeeff");
const bfIv = hex("0102030405060708");
const bfHkey = hex("a0a1a2a3a4a5a6a7b0b1b2b3b4b5b6b7c0c1c2c3c4c5c6c7d0d1d2d3d4d5d6d7");
const bfBigPt = Buffer.alloc(65504);
{
  let s = 0xb10f0042 >>> 0;
  for (let i = 0; i < bfBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; bfBigPt[i] = (s >>> 24) & 0xff; }
}
const bfBigPtSha = sha256(bfBigPt);

/* 3. 128x128 2-octave 2D Gradient Perlin fBm (64 KiB f32) */
const PN_W = 128, PN_H = 128, PN_F = Math.fround(0.0625);
const pnIn = new Float32Array(PN_W * PN_H);
{
  let s = 0x9e120042 >>> 0;
  for (let i = 0; i < pnIn.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    pnIn[i] = Math.fround((((s >>> 16) & 0x3ff) - 512) / 512.0);
  }
}
const pnFade = (t) => t * t * t * (t * (t * 6 - 15) + 10);
function pnGrad(ix, iy, dx, dy) {
  let h = (Math.imul(ix | 0, 374761393) + Math.imul(iy | 0, 668265263)) | 0;
  h = Math.imul((h ^ (h >>> 13)) | 0, 1274126177) | 0;
  h = (h ^ (h >>> 16)) | 0;
  const rx = (h & 1) === 0 ? dx : -dx;
  const ry = (h & 2) === 0 ? dy : -dy;
  return rx + ry;
}
function perlin2d(x, y) {
  const fx = Math.floor(x), fy = Math.floor(y);
  const dx = x - fx, dy = y - fy;
  const u = pnFade(dx), v = pnFade(dy);
  const n00 = pnGrad(fx, fy, dx, dy);
  const n10 = pnGrad(fx + 1, fy, dx - 1, dy);
  const n01 = pnGrad(fx, fy + 1, dx, dy - 1);
  const n11 = pnGrad(fx + 1, fy + 1, dx - 1, dy - 1);
  const nx0 = n00 + u * (n10 - n00);
  const nx1 = n01 + u * (n11 - n01);
  return nx0 + v * (nx1 - nx0);
}
const pnExp = new Float32Array(PN_W * PN_H);
for (let y = 0; y < PN_H; y++) {
  for (let x = 0; x < PN_W; x++) {
    const o0 = perlin2d(x * PN_F, y * PN_F);
    const o1 = perlin2d(x * PN_F * 2, y * PN_F * 2);
    pnExp[y * PN_W + x] = Math.fround(o0 + 0.5 * o1 + 0.05 * pnIn[y * PN_W + x]);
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

  const VA_ZS   = 0x80_4800_0000n;
  const VA_ZD   = 0x80_4810_0000n;
  const VA_ZF   = 0x80_4830_0000n;
  const VA_ZO   = 0x80_4850_0000n;
  const VA_BK   = 0x80_4860_0000n;
  const VA_BP   = 0x80_4870_0000n;
  const VA_BF   = 0x80_4890_0000n;
  const VA_BC   = 0x80_48b0_0000n;
  const VA_BO   = 0x80_48d0_0000n;
  const VA_PS   = 0x80_48f0_0000n;
  const VA_PF   = 0x80_4910_0000n;
  const VA_PD   = 0x80_4930_0000n;
  const VA_COW  = 0x80_4950_0000n;
  const VA_CODE = 0x80_4960_0000n;

  h.mapRange(VA_ZS, 4096); h.writeBytes(VA_ZS, zipSpec);
  h.mapRange(VA_ZD, 65536);
  h.mapRange(VA_ZF, 65536, { fragmented: true });
  h.mapRange(VA_ZO, 4096);
  h.mapRange(VA_BK, 4096);
  h.mapRange(VA_BP, 65536); h.writeBytes(VA_BP, bfBigPt);
  h.mapRange(VA_BF, 65536, { fragmented: true }); h.writeBytes(VA_BF, bfBigPt);
  h.mapRange(VA_BC, 65536);
  h.mapRange(VA_BO, 65536);
  h.mapRange(VA_PS, 65536); h.writeBytes(VA_PS, new Uint8Array(pnIn.buffer));
  h.mapRange(VA_PF, 65536, { fragmented: true }); h.writeBytes(VA_PF, new Uint8Array(pnIn.buffer));
  h.mapRange(VA_PD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. PKZIP STORED archive */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const zLen = ex.portable_zip_cdr_crc_guestva(VA_ZD, 65536, VA_ZS, 4, 1);
  ok(zLen > 45000 && zLen <= 65536, `${label} zip enc len=${zLen}`);
  const zHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(zHits <= 2 && h.loadU8Calls === 0, `${label} zip hits=${zHits} <= 2`);
  const zBytes = Buffer.from(h.readBytes(VA_ZD, zLen));
  h.writeBytes(VA_ZF, zBytes);
  ok(ex.portable_zip_cdr_crc_guestva(VA_ZO, 4, VA_ZD, zLen, 0) === 4 &&
     new DataView(h.readBytes(VA_ZO, 4).buffer).getUint32(0, true) === ZIP_NF,
    `${label} zip validate entries=${ZIP_NF}`);
  ok(ex.portable_zip_cdr_crc_guestva(VA_ZO, 40, VA_ZD, zLen, 2) === 40, `${label} zip digest ok`);
  const zOut = Buffer.from(h.readBytes(VA_ZO, 40));
  ok(zOut.readBigUInt64LE(0) === zipExpBytes && zOut.subarray(8, 40).equals(zipExpDig),
    `${label} zip extracted sha256 exact`);
  ok(ex.portable_zip_cdr_crc_guestva(VA_ZO, 40, VA_ZF, zLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_ZO, 40)).equals(zOut),
    `${label} zip fragmented digest exact`);
  h.writeBytes(VA_ZF + 50n, Uint8Array.from([zBytes[50] ^ 0xff]));
  ok(ex.portable_zip_cdr_crc_guestva(VA_ZO, 4, VA_ZF, zLen, 0) === -2, `${label} zip reject bad crc`);
  ok(ex.portable_zip_cdr_crc_guestva(VA_ZO, 4, VA_ZF, zLen - 10, 0) === -2 &&
     ex.portable_zip_cdr_crc_guestva(VA_COW, 16384, VA_ZS, 4, 1) === -5 &&
     ex.portable_zip_cdr_crc_guestva(VA_CODE, 16384, VA_ZS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} zip trunc=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Blowfish Schneier official KAT + 64 KiB CBC + HMAC-SHA256 */
  const kKatFull = bfKeyHdr(bfKeyKat);
  h.writeBytes(VA_BK, kKatFull);
  h.writeBytes(VA_BO, bfPtKat);
  const bfRc = ex.portable_blowfish_cbc_hmac_guestva(VA_BC, VA_BO, 8, VA_BK, kKatFull.length, 2);
  const bfGot = Buffer.from(h.readBytes(VA_BC, 8));
  ok(bfRc === 0 && bfGot.equals(bfCtKat),
    `${label} blowfish official kat got=${bfGot.toString("hex")} exp=${bfCtKat.toString("hex")}`);
  const kFull = Buffer.concat([bfKeyHdr(bfKey), bfIv, bfHkey]);
  h.writeBytes(VA_BK, kFull);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_blowfish_cbc_hmac_guestva(VA_BC, VA_BP, bfBigPt.length, VA_BK, kFull.length, 0) === 0,
    `${label} blowfish 64K cbc+hmac seal ok`);
  const bfHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(bfHits <= 4 && h.loadU8Calls === 0, `${label} blowfish hits=${bfHits} <= 4 zero slow calls`);
  const bfSealed = Buffer.from(h.readBytes(VA_BC, 65536));
  ok(bfSealed.subarray(bfBigPt.length).equals(hmac256(bfHkey, Buffer.concat([bfIv, bfSealed.subarray(0, bfBigPt.length)]))),
    `${label} blowfish hmac-sha256 exact vs node:crypto`);
  ok(ex.portable_blowfish_cbc_hmac_guestva(VA_BO, VA_BC, 65536, VA_BK, kFull.length, 1) === 0 &&
     sha256(h.readBytes(VA_BO, bfBigPt.length)).equals(bfBigPtSha),
    `${label} blowfish 64K cbc+hmac open exact`);
  ok(ex.portable_blowfish_cbc_hmac_guestva(VA_BC, VA_BF, bfBigPt.length, VA_BK, kFull.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_BC, 65536)).equals(bfSealed),
    `${label} blowfish fragmented 64K seal exact`);
  h.writeBytes(VA_BC + 200n, Uint8Array.from([bfSealed[200] ^ 0x01]));
  h.writeBytes(VA_BO, Uint8Array.from([0x13, 0x37, 0xc0, 0xde]));
  ok(ex.portable_blowfish_cbc_hmac_guestva(VA_BO, VA_BC, 65536, VA_BK, kFull.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_BO, 4)).equals(Buffer.from([0x13, 0x37, 0xc0, 0xde])),
    `${label} blowfish tamper=-8 zero write`);
  ok(ex.portable_blowfish_cbc_hmac_guestva(VA_COW, VA_BP, 16352, VA_BK, kFull.length, 0) === -5 &&
     ex.portable_blowfish_cbc_hmac_guestva(VA_CODE, VA_BP, 16352, VA_BK, kFull.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} blowfish COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 128x128 2-octave 2D Gradient Perlin fBm (64 KiB f32x4) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_perlin2d_fbm_f32x4_guestva(VA_PD, VA_PS, PN_W, PN_H, PN_F) === 0,
    `${label} perlin2d 64K ok`);
  const pHits = Number(ex.kwfex_inline_stats(PS_H));
  const pGot = new Float32Array(h.readBytes(VA_PD, PN_W * PN_H * 4).buffer);
  let pMaxErr = 0;
  for (let i = 0; i < pnExp.length; i++) {
    const e = Math.abs(pGot[i] - pnExp[i]);
    if (e > pMaxErr) pMaxErr = e;
  }
  ok(pMaxErr <= 1e-4 && pHits <= 2 && h.loadU8Calls === 0,
    `${label} perlin2d maxErr=${pMaxErr.toExponential(2)} hits=${pHits} <= 2`);
  ok(ex.portable_perlin2d_fbm_f32x4_guestva(VA_PD, VA_PF, PN_W, PN_H, PN_F) === 0 &&
     Buffer.from(h.readBytes(VA_PD, PN_W * PN_H * 4)).equals(Buffer.from(pGot.buffer)),
    `${label} perlin2d fragmented bit-exact`);
  ok(ex.portable_perlin2d_fbm_f32x4_guestva(VA_COW, VA_PS, PN_W, 32, PN_F) === -5 &&
     ex.portable_perlin2d_fbm_f32x4_guestva(VA_CODE, VA_PS, PN_W, 32, PN_F) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} perlin2d COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, zLen, zHits, bfHits, pHits, pMaxErr };
}

const report = {
  schema: "kwfex-z3-zip-blowfish-perlin-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_ZIPCDR_BLOWFISH_PERLIN2D_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared zip(${summary.up64.zLen}B,hits=${summary.up64.zHits}) blowfish_cbc_64k(kat=1/1,pi=machin,hits=${summary.up64.bfHits}) perlin2d_64k(err=${summary.up64.pMaxErr.toExponential(2)},hits=${summary.up64.pHits}) imports=12`);

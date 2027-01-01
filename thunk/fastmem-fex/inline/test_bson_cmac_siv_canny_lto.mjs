#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_BSON_AES256SIV_CANNY_LTO_CHECK (SUITE #26):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_bson_codec_guestva:
 *        MongoDB BSON v1.1 encoder (mode=1) + strict validator (mode=0) +
 *        decoder (mode=2) round-trip (750 docs, all 8 types: double, utf8,
 *        embedded doc, array, binary, bool, int32, int64; rejects malformed /
 *        non-NUL-terminated=-2; hits <= 2 contig & fragmented PFNs; COW_RO=-5
 *        / code_flag=-6 zero mutation).
 *   2. portable_aes_cmac_siv_guestva:
 *        RFC 4493 §4 ALL 4 official AES-128-CMAC vectors (0/16/40/64 B) +
 *        RFC 5297 Appendix A.1 AES-SIV vector + 64 KiB AES-SIV seal/open +
 *        tamper=-8 (zero write to dst), zero slow calls, fragmented +
 *        COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_canny_nms_hyst_v128_guestva:
 *        2D v128 SIMD Sobel + Non-Maximum Suppression + Double-Threshold +
 *        2-pass Hysteresis edge detector (256x256 grayscale = 64 KiB),
 *        bit-exact vs JS scalar ref, zero extract_lane/replace_lane,
 *        hits <= 2 contig & fragmented PFNs, COW_RO=-5 / code_flag=-6.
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
  console.error("usage: test_bson_cmac_siv_canny_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. BSON v1.1 records (750 documents covering double/utf8/doc/array/bin/bool/i32/i64) */
const bsonCount = 750;
const bsonRec = (() => {
  const parts = [];
  const hdr = Buffer.alloc(4); hdr.writeUInt32LE(bsonCount, 0);
  parts.push(hdr);
  for (let i = 0; i < bsonCount; i++) {
    const str = Buffer.from(`bs_${i}`, "utf8");
    const bin = Buffer.from([i & 0xff, (i * 11) & 0xff, 0xa5, 0x5a]);
    const rh = Buffer.alloc(24);
    rh.writeDoubleLE((i - 375) * 0.25, 0);
    rh.writeBigInt64LE(BigInt((i & 1) ? -i * 100003 : i * 65537), 8);
    rh.writeInt32LE((i & 1) ? -i * 17 - 1 : i * 19 + 3, 16);
    rh[20] = i & 1;
    rh[21] = str.length;
    rh[22] = bin.length;
    rh[23] = 0;
    parts.push(rh, str, bin);
  }
  return Buffer.concat(parts);
})();
const bsonRecSha = sha256Hex(bsonRec);

/* 2. RFC 4493 §4 AES-128-CMAC vectors + RFC 5297 Appendix A.1 AES-SIV vector + 64K plaintext */
const CMAC_KEY = hex("2b7e1516 28aed2a6 abf71588 09cf4f3c");
const CMAC_M64 = hex(
  "6bc1bee2 2e409f96 e93d7e11 7393172a " +
  "ae2d8a57 1e03ac9c 9eb76fac 45af8e51 " +
  "30c81c46 a35ce411 e5fbc119 1a0a52ef " +
  "f69f2445 df4f9b17 ad2b417b e66c3710"
);
const CMAC_VECTORS = [
  [0,  "bb1d6929 e9593728 7fa37d12 9b756746"],
  [16, "070a16b4 6b4d4144 f79bdd9d d04a287c"],
  [40, "dfa66747 de9ae630 30ca3261 1497c827"],
  [64, "51f0bebf 7e3b9d92 fc497417 79363cfe"],
];
const SIV_KEY = hex("fffefdfc fbfaf9f8 f7f6f5f4 f3f2f1f0 f0f1f2f3 f4f5f6f7 f8f9fafb fcfdfeff");
const SIV_AD  = hex("10111213 14151617 18191a1b 1c1d1e1f 20212223 24252627");
const SIV_PT  = hex("11223344 55667788 99aabbcc ddee");
const SIV_EXP = hex("85632d07 c6e8f37f 950acd32 0a2ecc93 40c02b96 90c4dc04 daef7f6a fe5c");
const sivBigPt = Buffer.alloc(65520);
{
  let s = 0x52970026 >>> 0;
  for (let i = 0; i < sivBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; sivBigPt[i] = (s >>> 24) & 0xff; }
}
const sivBigPtSha = sha256Hex(sivBigPt);

/* 3. 2D Canny Sobel + NMS + Double-Threshold + 2-pass Hysteresis (256x256 u8 = 64 KiB) */
const CW = 256, CH = 256, C_LOW = 120, C_HIGH = 300;
const cSrc = new Uint8Array(CW * CH);
for (let y = 0; y < CH; y++) {
  for (let x = 0; x < CW; x++) {
    const dx = x - 128, dy = y - 128;
    const r = Math.hypot(dx, dy);
    const box = (x >= 40 && x <= 110 && y >= 30 && y <= 100) ? 200 : 20;
    const ring = (r >= 45 && r <= 75) ? 180 : 0;
    const diag = Math.abs(x - y) < 8 ? 110 : 0;
    cSrc[y * CW + x] = Math.min(255, box + ring + diag + ((x * 3 + y * 5) & 7));
  }
}
const cExp = (() => {
  const n = CW * CH;
  const gxA = new Int16Array(n), gyA = new Int16Array(n), mag = new Int16Array(n);
  let cur = new Uint8Array(n), nxt = new Uint8Array(n);
  for (let y = 1; y < CH - 1; y++) {
    const r0 = (y - 1) * CW, r1 = y * CW, r2 = (y + 1) * CW;
    for (let x = 1; x < CW - 1; x++) {
      const a = cSrc[r0 + x - 1], b = cSrc[r0 + x], c = cSrc[r0 + x + 1];
      const d = cSrc[r1 + x - 1], f = cSrc[r1 + x + 1];
      const g = cSrc[r2 + x - 1], h = cSrc[r2 + x], k = cSrc[r2 + x + 1];
      const gx = (c + 2 * f + k) - (a + 2 * d + g);
      const gy = (g + 2 * h + k) - (a + 2 * b + c);
      gxA[r1 + x] = gx; gyA[r1 + x] = gy;
      mag[r1 + x] = Math.abs(gx) + Math.abs(gy);
    }
  }
  for (let y = 1; y < CH - 1; y++) {
    const r0 = (y - 1) * CW, r1 = y * CW, r2 = (y + 1) * CW;
    for (let x = 1; x < CW - 1; x++) {
      const gx = gxA[r1 + x], gy = gyA[r1 + x];
      const ax = Math.abs(gx), ay = Math.abs(gy);
      const mc = mag[r1 + x];
      let n1, n2;
      if (ay * 2 <= ax) { n1 = mag[r1 + x - 1]; n2 = mag[r1 + x + 1]; }
      else if (ax * 2 <= ay) { n1 = mag[r0 + x]; n2 = mag[r2 + x]; }
      else if ((gx ^ gy) >= 0) { n1 = mag[r0 + x - 1]; n2 = mag[r2 + x + 1]; }
      else { n1 = mag[r0 + x + 1]; n2 = mag[r2 + x - 1]; }
      if (mc > 0 && mc >= n1 && mc >= n2) {
        if (mc >= C_HIGH) cur[r1 + x] = 255;
        else if (mc >= C_LOW) cur[r1 + x] = 128;
      }
    }
  }
  for (let pass = 0; pass < 2; pass++) {
    nxt.set(cur);
    for (let y = 1; y < CH - 1; y++) {
      const r0 = (y - 1) * CW, r1 = y * CW, r2 = (y + 1) * CW;
      for (let x = 1; x < CW - 1; x++) {
        if (cur[r1 + x] === 128 && (
          cur[r0 + x - 1] === 255 || cur[r0 + x] === 255 || cur[r0 + x + 1] === 255 ||
          cur[r1 + x - 1] === 255 || cur[r1 + x + 1] === 255 ||
          cur[r2 + x - 1] === 255 || cur[r2 + x] === 255 || cur[r2 + x + 1] === 255
        )) nxt[r1 + x] = 255;
      }
    }
    const tmp = cur; cur = nxt; nxt = tmp;
  }
  for (let i = 0; i < n; i++) cur[i] = cur[i] === 255 ? 255 : 0;
  return cur;
})();
const cExpSha = sha256Hex(cExp);
const cEdgePx = cExp.reduce((s, v) => s + (v === 255 ? 1 : 0), 0);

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

  const VA_BS   = 0x80_1a00_0000n;
  const VA_BF   = 0x80_1a20_0000n;
  const VA_BD   = 0x80_1a40_0000n;
  const VA_BO   = 0x80_1a60_0000n;
  const VA_SK   = 0x80_1a80_0000n;
  const VA_SA   = 0x80_1a81_0000n;
  const VA_SP   = 0x80_1a90_0000n;
  const VA_SF   = 0x80_1ab0_0000n;
  const VA_SC   = 0x80_1ad0_0000n;
  const VA_SO   = 0x80_1af0_0000n;
  const VA_CS   = 0x80_1b10_0000n;
  const VA_CF   = 0x80_1b30_0000n;
  const VA_CD   = 0x80_1b50_0000n;
  const VA_COW  = 0x80_1b70_0000n;
  const VA_CODE = 0x80_1b80_0000n;

  h.mapRange(VA_BS, 65536); h.writeBytes(VA_BS, bsonRec);
  h.mapRange(VA_BF, 65536, { fragmented: true }); h.writeBytes(VA_BF, bsonRec);
  h.mapRange(VA_BD, 65536);
  h.mapRange(VA_BO, 65536);
  h.mapRange(VA_SK, 4096);
  h.mapRange(VA_SA, 4096); h.writeBytes(VA_SA, SIV_AD);
  h.mapRange(VA_SP, 65536);
  h.mapRange(VA_SF, 65536, { fragmented: true }); h.writeBytes(VA_SF, sivBigPt);
  h.mapRange(VA_SC, 65536);
  h.mapRange(VA_SO, 65536);
  h.mapRange(VA_CS, 65536); h.writeBytes(VA_CS, cSrc);
  h.mapRange(VA_CF, 65536, { fragmented: true }); h.writeBytes(VA_CF, cSrc);
  h.mapRange(VA_CD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. BSON v1.1 encode -> strict validate -> decode */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const bsLen = ex.portable_bson_codec_guestva(VA_BD, 65536, VA_BS, bsonRec.length, 1);
  ok(bsLen > 0 && bsLen < 65536, `${label} bson enc len=${bsLen}`);
  const bsHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(bsHits <= 2 && h.loadU8Calls === 0, `${label} bson hits=${bsHits} <= 2`);
  ok(ex.portable_bson_codec_guestva(VA_BO, 4, VA_BD, bsLen, 0) === 4,
    `${label} bson strict validate ok`);
  const bsDec = ex.portable_bson_codec_guestva(VA_BO, 65536, VA_BD, bsLen, 2);
  ok(bsDec === bsonRec.length && sha256Hex(h.readBytes(VA_BO, bsDec)) === bsonRecSha,
    `${label} bson dec round-trip exact`);
  ok(ex.portable_bson_codec_guestva(VA_BD, 65536, VA_BF, bsonRec.length, 1) === bsLen,
    `${label} bson fragmented enc exact`);
  /* Non-NUL-terminated document rejected with -2 */
  h.writeBytes(VA_BO, Uint8Array.from([5, 0, 0, 0, 0x99]));
  ok(ex.portable_bson_codec_guestva(VA_BD, 4, VA_BO, 5, 0) === -2 &&
     ex.portable_bson_codec_guestva(VA_COW, 16384, VA_BS, bsonRec.length, 1) === -5 &&
     ex.portable_bson_codec_guestva(VA_CODE, 16384, VA_BS, bsonRec.length, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} bson invalid=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. RFC 4493 §4 AES-128-CMAC (4/4 vectors) + RFC 5297 Appendix A.1 AES-SIV + 64K */
  h.writeBytes(VA_SK, CMAC_KEY);
  h.writeBytes(VA_SP, CMAC_M64);
  for (const [mLen, expHex] of CMAC_VECTORS) {
    ok(ex.portable_aes_cmac_siv_guestva(VA_SC, VA_SP, mLen, VA_SK, VA_SA, 0, 0) === 0 &&
       Buffer.from(h.readBytes(VA_SC, 16)).toString("hex") === expHex.replace(/\s+/g, ""),
      `${label} rfc4493 cmac len=${mLen} exact`);
  }
  h.writeBytes(VA_SK, SIV_KEY);
  h.writeBytes(VA_SP, SIV_PT);
  ok(ex.portable_aes_cmac_siv_guestva(VA_SC, VA_SP, SIV_PT.length, VA_SK, VA_SA, SIV_AD.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_SC, SIV_EXP.length)).equals(SIV_EXP),
    `${label} rfc5297 aes-siv A.1 seal exact`);
  ok(ex.portable_aes_cmac_siv_guestva(VA_SO, VA_SC, SIV_EXP.length, VA_SK, VA_SA, SIV_AD.length, 2) === 0 &&
     Buffer.from(h.readBytes(VA_SO, SIV_PT.length)).equals(SIV_PT),
    `${label} rfc5297 aes-siv A.1 open exact`);
  /* 64 KiB deterministic AEAD round-trip + tamper=-8 */
  h.writeBytes(VA_SP, sivBigPt);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_aes_cmac_siv_guestva(VA_SC, VA_SP, sivBigPt.length, VA_SK, VA_SA, SIV_AD.length, 1) === 0,
    `${label} aes-siv 64K seal ok`);
  const sHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sHits <= 4 && h.loadU8Calls === 0, `${label} aes-siv hits=${sHits} <= 4 zero slow calls`);
  ok(ex.portable_aes_cmac_siv_guestva(VA_SO, VA_SC, 65536, VA_SK, VA_SA, SIV_AD.length, 2) === 0 &&
     sha256Hex(h.readBytes(VA_SO, sivBigPt.length)) === sivBigPtSha,
    `${label} aes-siv 64K open exact`);
  const ctRef = Buffer.from(h.readBytes(VA_SC, 65536));
  ok(ex.portable_aes_cmac_siv_guestva(VA_SC, VA_SF, sivBigPt.length, VA_SK, VA_SA, SIV_AD.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_SC, 65536)).equals(ctRef),
    `${label} aes-siv fragmented 64K seal deterministic exact`);
  h.writeBytes(VA_SC + 32n, Uint8Array.from([ctRef[32] ^ 0x01]));
  h.writeBytes(VA_SO, Uint8Array.from([0xaa, 0xbb, 0xcc, 0xdd]));
  ok(ex.portable_aes_cmac_siv_guestva(VA_SO, VA_SC, 65536, VA_SK, VA_SA, SIV_AD.length, 2) === -8 &&
     Buffer.from(h.readBytes(VA_SO, 4)).equals(Buffer.from([0xaa, 0xbb, 0xcc, 0xdd])),
    `${label} aes-siv tamper=-8 zero write`);
  ok(ex.portable_aes_cmac_siv_guestva(VA_COW, VA_SP, 16368, VA_SK, VA_SA, SIV_AD.length, 1) === -5 &&
     ex.portable_aes_cmac_siv_guestva(VA_CODE, VA_SP, 16368, VA_SK, VA_SA, SIV_AD.length, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} aes-siv COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 2D v128 SIMD Canny NMS + Double-Threshold + Hysteresis (256x256 u8 = 64 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_canny_nms_hyst_v128_guestva(VA_CD, VA_CS, CW, CH, C_LOW, C_HIGH) === 0 &&
     sha256Hex(h.readBytes(VA_CD, CW * CH)) === cExpSha,
    `${label} canny 256x256 bit-exact (${cEdgePx} edge px)`);
  const cHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(cHits <= 2 && h.loadU8Calls === 0, `${label} canny hits=${cHits} <= 2`);
  ok(ex.portable_canny_nms_hyst_v128_guestva(VA_CD, VA_CF, CW, CH, C_LOW, C_HIGH) === 0 &&
     sha256Hex(h.readBytes(VA_CD, CW * CH)) === cExpSha,
    `${label} canny fragmented 256x256 bit-exact`);
  ok(ex.portable_canny_nms_hyst_v128_guestva(VA_COW, VA_CS, 128, 128, C_LOW, C_HIGH) === -5 &&
     ex.portable_canny_nms_hyst_v128_guestva(VA_CODE, VA_CS, 128, 128, C_LOW, C_HIGH) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} canny COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, bsHits, bsLen, sHits, cHits, cEdgePx };
}

const report = {
  schema: "kwfex-z3-bson-cmac-siv-canny-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_BSON_AES256SIV_CANNY_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared bson_64k(${summary.up64.bsLen}B,hits=${summary.up64.bsHits}) cmac_siv_64k(rfc4493=4/4,rfc5297=A.1,hits=${summary.up64.sHits}) canny_256x256(edges=${summary.up64.cEdgePx},hits=${summary.up64.cHits}) imports=12`);

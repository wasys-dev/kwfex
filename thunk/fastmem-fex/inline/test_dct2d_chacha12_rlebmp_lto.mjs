#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_DCT2D_CHACHA8_RLEBMP_LTO_CHECK (SUITE #21):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_jpeg_fdct_idct_quant_v128_guestva:
 *        2D 8x8 JPEG FDCT + Quant/Dequant (Q50 Annex K.1) + IDCT (v128 i32x4
 *        SIMD, 256x256 grayscale = 64 KiB), bit-exact vs JS scalar ref +
 *        PSNR > 30 dB (Q50), hits <= 2 contig & 100% fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *   2. portable_bi_rle8_guestva:
 *        Windows BI_RLE8 BMP codec (encoded, abs+word-align pad, EOL 00 00,
 *        EOB 00 01, delta 00 02 dx dy, 64 KiB), round-trip exact + malformed
 *        reject (-2), hits <= 2 contig & fragmented PFNs, COW_RO=-5/code=-6.
 *   3. portable_shake256_guestva:
 *        FIPS 202 SHAKE256 XOF (0/3/"abc"/65536 B -> 256 B digest) verified
 *        bit-exact vs node:crypto.createHash('shake256', { outputLength: 256 }),
 *        hits <= 2 contig & fragmented PFNs, COW_RO=-5/code_flag=-6.
 *   4. portable_xchacha12_guestva:
 *        12-round XChaCha12 (HChaCha12 + ChaCha12) 64 KiB stream cipher
 *        verified bit-exact vs JS ref, hits <= 3 contig & fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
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
  console.error("usage: test_dct2d_chacha12_rlebmp_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const shake256Hex = (buf, outLen = 256) => createHash("shake256", { outputLength: outLen }).update(buf).digest("hex");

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

/* 1. 2D 8x8 JPEG FDCT + Q50 Quant/Dequant + IDCT (256x256 grayscale) */
const JDCT_T = [
  [ 362,  362,  362,  362,  362,  362,  362,  362],
  [ 502,  426,  284,   99,  -99, -284, -426, -502],
  [ 473,  196, -196, -473, -473, -196,  196,  473],
  [ 426,  -99, -502, -284,  284,  502,   99, -426],
  [ 362, -362, -362,  362,  362, -362, -362,  362],
  [ 284, -502,   99,  426, -426,  -99,  502, -284],
  [ 196, -473,  473, -196, -196,  473, -473,  196],
  [  99, -284,  426, -502,  502, -426,  284,  -99],
];
const Q50 = [
  16, 11, 10, 16,  24,  40,  51,  61,
  12, 12, 14, 19,  26,  58,  60,  55,
  14, 13, 16, 24,  40,  57,  69,  56,
  14, 17, 22, 29,  51,  87,  80,  62,
  18, 22, 37, 56,  68, 109, 103,  77,
  24, 35, 55, 64,  81, 104, 113,  92,
  49, 64, 78, 87, 103, 121, 120, 101,
  72, 92, 95, 98, 112, 100, 103,  99,
];
const JW = 256, JH = 256;
const jImg = new Uint8Array(JW * JH);
for (let y = 0; y < JH; y++) {
  for (let x = 0; x < JW; x++) {
    jImg[y * JW + x] = Math.round(128 + 60 * Math.sin(x * 0.08) * Math.cos(y * 0.07) + 40 * Math.cos((x + y) * 0.05));
  }
}
function refJpegDct(src, w, h, quant) {
  const out = new Uint8Array(w * h);
  let mse = 0;
  for (let by = 0; by < h; by += 8) {
    for (let bx = 0; bx < w; bx += 8) {
      const blk = [], tmp = [], freq = [], itmp = [];
      for (let r = 0; r < 8; r++) {
        blk[r] = new Int32Array(8); tmp[r] = new Int32Array(8);
        freq[r] = new Int32Array(8); itmp[r] = new Int32Array(8);
        for (let c = 0; c < 8; c++) blk[r][c] = src[(by + r) * w + bx + c] - 128;
      }
      for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) {
        let s = 512; for (let k = 0; k < 8; k++) s += JDCT_T[r][k] * blk[k][c]; tmp[r][c] = s >> 10;
      }
      for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) {
        let s = 512; for (let k = 0; k < 8; k++) s += tmp[r][k] * JDCT_T[c][k];
        let v = s >> 10;
        if (quant) { const q = Q50[r * 8 + c]; v = Math.trunc((v >= 0 ? v + (q >> 1) : v - (q >> 1)) / q) * q; }
        freq[r][c] = v;
      }
      for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) {
        let s = 512; for (let k = 0; k < 8; k++) s += JDCT_T[k][r] * freq[k][c]; itmp[r][c] = s >> 10;
      }
      for (let r = 0; r < 8; r++) for (let c = 0; c < 8; c++) {
        let s = 512; for (let k = 0; k < 8; k++) s += itmp[r][k] * JDCT_T[k][c];
        const v = Math.max(0, Math.min(255, (s >> 10) + 128));
        out[(by + r) * w + bx + c] = v;
        const d = v - src[(by + r) * w + bx + c];
        mse += d * d;
      }
    }
  }
  const psnr = 10 * Math.log10((255 * 255) / (mse / (w * h)));
  return { sha: sha256Hex(out), psnr };
}
const jM0 = refJpegDct(jImg, JW, JH, false);
const jM1 = refJpegDct(jImg, JW, JH, true);

/* 2. Windows BI_RLE8 structured 256x256 image + explicit delta escape test */
const rleImg = new Uint8Array(65536);
for (let y = 0; y < 256; y++) {
  for (let x = 0; x < 256; x++) {
    /* Mix long runs (encoded) and short varied spans (absolute mode w/ odd & even padding) */
    rleImg[y * 256 + x] = (x % 64 < 40) ? ((y + (x >> 6)) & 0xff) : ((x * 7 + y * 3) & 0xff);
  }
}
const rleImgSha = sha256Hex(rleImg);
const rleDeltaVec = Uint8Array.from([
  0x03, 0xaa,             /* (0,0..2) = 0xaa */
  0x00, 0x02, 0x02, 0x01, /* delta (+2, +1) -> (5, 1) */
  0x00, 0x03, 0x11, 0x22, 0x33, 0x00, /* abs 3 + odd pad -> (5..7, 1) */
  0x00, 0x01,             /* EOB */
]);
const rleDeltaExp = new Uint8Array(8 * 4);
rleDeltaExp[0] = 0xaa; rleDeltaExp[1] = 0xaa; rleDeltaExp[2] = 0xaa;
rleDeltaExp[8 + 5] = 0x11; rleDeltaExp[8 + 6] = 0x22; rleDeltaExp[8 + 7] = 0x33;

/* 3. SHAKE256 vectors via node:crypto */
const data64k = new Uint8Array(65536);
{
  let s = 0x54a2e256 >>> 0;
  for (let i = 0; i < 65536; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; data64k[i] = (s >>> 24) & 0xff; }
}
const shakeVecs = [
  ["empty", Buffer.alloc(0)],
  ["abc", Buffer.from("abc")],
  ["64K", Buffer.from(data64k)],
].map(([n, b]) => [n, b, shake256Hex(b, 256)]);

/* 4. 12-round XChaCha12 JS ref */
const xKey = Buffer.from(data64k.subarray(0, 32));
const xNonce = Buffer.from(data64k.subarray(32, 56));
const xCtrl = Buffer.concat([xKey, xNonce]);
function refXChaCha12(pt, key, nonce24) {
  const rotl = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;
  const qr = (x, a, b, c, d) => {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 7);
  };
  const hx = new Uint32Array(16);
  hx[0] = 0x61707865; hx[1] = 0x3320646e; hx[2] = 0x79622d32; hx[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) hx[4 + i] = key.readUInt32LE(i * 4);
  for (let i = 0; i < 4; i++) hx[12 + i] = nonce24.readUInt32LE(i * 4);
  for (let r = 0; r < 6; r++) {
    qr(hx, 0,4,8,12); qr(hx, 1,5,9,13); qr(hx, 2,6,10,14); qr(hx, 3,7,11,15);
    qr(hx, 0,5,10,15); qr(hx, 1,6,11,12); qr(hx, 2,7,8,13); qr(hx, 3,4,9,14);
  }
  const subk = [hx[0], hx[1], hx[2], hx[3], hx[12], hx[13], hx[14], hx[15]];
  const n1 = nonce24.readUInt32LE(16), n2 = nonce24.readUInt32LE(20);
  const out = Buffer.from(pt);
  const ks = Buffer.alloc(64);
  let ctr = 0;
  for (let pos = 0; pos < out.length; pos += 64) {
    const st = new Uint32Array([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, ...subk, ctr++, 0, n1, n2]);
    const w = new Uint32Array(st);
    for (let r = 0; r < 6; r++) {
      qr(w, 0,4,8,12); qr(w, 1,5,9,13); qr(w, 2,6,10,14); qr(w, 3,7,11,15);
      qr(w, 0,5,10,15); qr(w, 1,6,11,12); qr(w, 2,7,8,13); qr(w, 3,4,9,14);
    }
    for (let i = 0; i < 16; i++) ks.writeUInt32LE((w[i] + st[i]) >>> 0, i * 4);
    const take = Math.min(64, out.length - pos);
    for (let i = 0; i < take; i++) out[pos + i] ^= ks[i];
  }
  return sha256Hex(out);
}
const xCtExpSha = refXChaCha12(data64k, xKey, xNonce);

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

  const VA_JS   = 0x80_1000_0000n;
  const VA_JF   = 0x80_1020_0000n;
  const VA_JD   = 0x80_1040_0000n;
  const VA_RS   = 0x80_1060_0000n;
  const VA_RF   = 0x80_1080_0000n;
  const VA_RC   = 0x80_10a0_0000n;
  const VA_RO   = 0x80_10c0_0000n;
  const VA_SS   = 0x80_10e0_0000n;
  const VA_SF   = 0x80_1100_0000n;
  const VA_SD   = 0x80_1120_0000n;
  const VA_XC   = 0x80_1130_0000n;
  const VA_COW  = 0x80_1140_0000n;
  const VA_CODE = 0x80_1150_0000n;

  h.mapRange(VA_JS, 65536); h.writeBytes(VA_JS, jImg);
  h.mapRange(VA_JF, 65536, { fragmented: true }); h.writeBytes(VA_JF, jImg);
  h.mapRange(VA_JD, 65536);
  h.mapRange(VA_RS, 65536); h.writeBytes(VA_RS, rleImg);
  h.mapRange(VA_RF, 65536, { fragmented: true }); h.writeBytes(VA_RF, rleImg);
  h.mapRange(VA_RC, 65536);
  h.mapRange(VA_RO, 65536);
  h.mapRange(VA_SS, 65536);
  h.mapRange(VA_SF, 65536, { fragmented: true }); h.writeBytes(VA_SF, data64k);
  h.mapRange(VA_SD, 65536);
  h.mapRange(VA_XC, 4096); h.writeBytes(VA_XC, xCtrl);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. 2D 8x8 JPEG FDCT + Q50 Quant/Dequant + IDCT */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_jpeg_fdct_idct_quant_v128_guestva(VA_JD, VA_JS, JW, JH, 0) === 0 &&
     sha256Hex(h.readBytes(VA_JD, 65536)) === jM0.sha && jM0.psnr > 40,
    `${label} jpeg fdct+idct m0 exact psnr=${jM0.psnr.toFixed(1)}dB`);
  const jHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(jHits <= 2 && h.loadU8Calls === 0, `${label} jpeg hits=${jHits} <= 2`);
  ok(ex.portable_jpeg_fdct_idct_quant_v128_guestva(VA_JD, VA_JF, JW, JH, 1) === 0 &&
     sha256Hex(h.readBytes(VA_JD, 65536)) === jM1.sha && jM1.psnr > 30,
    `${label} jpeg Q50 (fragmented) exact psnr=${jM1.psnr.toFixed(1)}dB`);
  ok(ex.portable_jpeg_fdct_idct_quant_v128_guestva(VA_COW, VA_JS, 256, 64, 0) === -5 &&
     ex.portable_jpeg_fdct_idct_quant_v128_guestva(VA_CODE, VA_JS, 256, 64, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} jpeg COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Windows BI_RLE8 codec */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const rleLen = ex.portable_bi_rle8_guestva(VA_RC, 65536, VA_RS, 65536, 256, 256, 0);
  ok(rleLen > 0 && rleLen < 65536, `${label} bi_rle8 enc len=${rleLen}`);
  const rHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(rHits <= 2 && h.loadU8Calls === 0, `${label} bi_rle8 hits=${rHits} <= 2`);
  ok(ex.portable_bi_rle8_guestva(VA_RO, 65536, VA_RC, rleLen, 256, 256, 1) === 65536 &&
     sha256Hex(h.readBytes(VA_RO, 65536)) === rleImgSha,
    `${label} bi_rle8 dec round-trip exact`);
  ok(ex.portable_bi_rle8_guestva(VA_RC, 65536, VA_RF, 65536, 256, 256, 0) === rleLen,
    `${label} bi_rle8 fragmented enc exact`);
  h.writeBytes(VA_RC, rleDeltaVec);
  ok(ex.portable_bi_rle8_guestva(VA_RO, 32, VA_RC, rleDeltaVec.length, 8, 4, 1) === 32 &&
     Buffer.from(h.readBytes(VA_RO, 32)).equals(rleDeltaExp),
    `${label} bi_rle8 delta escape + abs odd pad exact`);
  h.writeBytes(VA_RC, Uint8Array.from([0x05, 0xaa])); /* missing EOB */
  ok(ex.portable_bi_rle8_guestva(VA_RO, 32, VA_RC, 2, 8, 4, 1) === -2,
    `${label} bi_rle8 malformed stream rejected`);
  ok(ex.portable_bi_rle8_guestva(VA_COW, 16384, VA_RS, 16384, 256, 64, 0) === -5 &&
     ex.portable_bi_rle8_guestva(VA_CODE, 16384, VA_RS, 16384, 256, 64, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} bi_rle8 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. FIPS 202 SHAKE256 XOF (256 B output) vs node:crypto */
  let sHits = 0;
  for (const [name, buf, expHex] of shakeVecs) {
    if (buf.length > 0) h.writeBytes(VA_SS, buf);
    h.loadU8Calls = 0;
    ex.kwfex_inline_reset_stats();
    ok(ex.portable_shake256_guestva(VA_SD, 256, VA_SS, buf.length) === 0 &&
       Buffer.from(h.readBytes(VA_SD, 256)).toString("hex") === expHex,
      `${label} shake256 ${name} -> 256B matches node:crypto`);
    sHits = Math.max(sHits, Number(ex.kwfex_inline_stats(PS_H)));
  }
  ok(sHits <= 2 && h.loadU8Calls === 0, `${label} shake256 hits=${sHits} <= 2`);
  ok(ex.portable_shake256_guestva(VA_SD, 256, VA_SF, 65536) === 0 &&
     Buffer.from(h.readBytes(VA_SD, 256)).toString("hex") === shakeVecs[2][2],
    `${label} shake256 fragmented 64K exact`);
  ok(ex.portable_shake256_guestva(VA_COW + 12288n, 256, VA_SS, 64) === -5 &&
     ex.portable_shake256_guestva(VA_CODE + 12288n, 256, VA_SS, 64) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} shake256 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 4. 12-round XChaCha12 64 KiB */
  h.writeBytes(VA_SS, data64k);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_xchacha12_guestva(VA_SD, VA_SS, 65536, VA_XC) === 0 &&
     sha256Hex(h.readBytes(VA_SD, 65536)) === xCtExpSha,
    `${label} xchacha12 64K exact`);
  const xHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(xHits <= 3 && h.loadU8Calls === 0, `${label} xchacha12 hits=${xHits} <= 3`);
  ok(ex.portable_xchacha12_guestva(VA_SD, VA_SF, 65536, VA_XC) === 0 &&
     sha256Hex(h.readBytes(VA_SD, 65536)) === xCtExpSha,
    `${label} xchacha12 fragmented 64K exact`);
  ok(ex.portable_xchacha12_guestva(VA_COW, VA_SS, 16384, VA_XC) === -5 &&
     ex.portable_xchacha12_guestva(VA_CODE, VA_SS, 16384, VA_XC) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} xchacha12 COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, jHits, jPsnr0: jM0.psnr, jPsnr1: jM1.psnr, rHits, rleLen, sHits, xHits };
}

const report = {
  schema: "kwfex-z3-dct2d-chacha12-rlebmp-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_DCT2D_CHACHA8_RLEBMP_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared jpeg_q50_256(psnr=${summary.up64.jPsnr1.toFixed(1)}dB,hits=${summary.up64.jHits}) bi_rle8_64k(${summary.up64.rleLen}B,hits=${summary.up64.rHits}) shake256_64k(hits=${summary.up64.sHits}) xchacha12_64k(hits=${summary.up64.xHits}) imports=12`);

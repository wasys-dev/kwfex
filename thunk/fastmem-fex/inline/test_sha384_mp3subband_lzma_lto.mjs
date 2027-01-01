#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_SHA384_MP3SUBBAND_LZMA_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_sha384_guestva:
 *        FIPS 180-4 SHA-384 (reusing sha512_compress) vs node:crypto on
 *        empty, 111/112/127/128/129 B boundaries, and 64 KiB contig &
 *        fragmented (hits <= 2, COW_RO=-5/code=-6).
 *   2. portable_mp3_subband32_v128_guestva:
 *        MPEG-1 Layer III 32-band polyphase synthesis filterbank (f32x4 v128
 *        SIMD, 256 frames -> 8,192 PCM samples, err < 1e-4 vs JS float64 ref,
 *        hits <= 3, COW_RO=-5/code=-6).
 *   3. portable_lzma_rep_decode_guestva:
 *        LZMA-style binary adaptive range-coded literal + rep0..rep3 match
 *        stream decoder (64 KiB output, overlapping RLE matches, truncated/
 *        corrupt reject=-8, hits <= 3, COW_RO=-5/code=-6).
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
  console.error("usage: test_sha384_mp3subband_lzma_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const sha384Hex = (buf) => createHash("sha384").update(buf).digest("hex");
const hexOf = (u8) => Buffer.from(u8).toString("hex");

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

/* 1. SHA-384 datasets */
const buf64k = new Uint8Array(65536);
{
  let s = 0x38402027 >>> 0;
  for (let i = 0; i < buf64k.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    buf64k[i] = (s >>> 24) & 0xff;
  }
}
const sha384Vecs = [0, 111, 112, 127, 128, 129, 65536].map((n) => [n, sha384Hex(buf64k.subarray(0, n))]);

/* 2. MP3 32-band polyphase synthesis filterbank reference */
const MP3_FRAMES = 256;
const mp3Cos = new Float32Array(64 * 32);
for (let i = 0; i < 64; i++) {
  for (let k = 0; k < 32; k++) {
    mp3Cos[i * 32 + k] = Math.cos(((16 + i) * (2 * k + 1) * Math.PI) / 64);
  }
}
const mp3Win = new Float32Array(512);
for (let i = 0; i < 512; i++) mp3Win[i] = Math.sin(((i + 0.5) * Math.PI) / 512) / 16;
const mp3Sb = new Float32Array(MP3_FRAMES * 32);
for (let f = 0; f < MP3_FRAMES; f++) {
  for (let k = 0; k < 32; k++) {
    mp3Sb[f * 32 + k] = Math.sin(0.15 * f * (k + 1) + 0.3 * k) / (k + 1);
  }
}
const mp3Exp = new Float32Array(MP3_FRAMES * 32);
{
  const V = new Float64Array(1024);
  const U = new Float64Array(512);
  const W = new Float64Array(512);
  for (let f = 0; f < MP3_FRAMES; f++) {
    for (let i = 1023; i >= 64; i--) V[i] = V[i - 64];
    for (let i = 0; i < 64; i++) {
      let sum = 0;
      for (let k = 0; k < 32; k++) sum += mp3Cos[i * 32 + k] * mp3Sb[f * 32 + k];
      V[i] = sum;
    }
    for (let i = 0; i < 8; i++) {
      for (let j = 0; j < 32; j++) {
        U[i * 64 + j] = V[i * 128 + j];
        U[i * 64 + 32 + j] = V[i * 128 + 96 + j];
      }
    }
    for (let i = 0; i < 512; i++) W[i] = U[i] * mp3Win[i];
    for (let j = 0; j < 32; j++) {
      let sum = 0;
      for (let i = 0; i < 16; i++) sum += W[i * 32 + j];
      mp3Exp[f * 32 + j] = sum;
    }
  }
}

/* 3. LZMA-style binary adaptive range coder with rep0..rep3 + RLE matches */
const LZ_LEN = 65536;
const lzOrig = new Uint8Array(LZ_LEN);
{
  const dict = Buffer.from("KWFEX_Z3_INLINE_FASTMEM_GROUP_E_LZMA_REP0123_TEST_PATTERN!!");
  for (let i = 0; i < LZ_LEN; i++) {
    if ((i & 511) >= 480) lzOrig[i] = 0x5a; /* RLE run (dist=1 overlapping!) */
    else if ((i & 255) < 192) lzOrig[i] = dict[(i + (i >> 8) * 3) % dict.length];
    else lzOrig[i] = (i * 37 + (i >> 5) * 13) & 0xff;
  }
}
const lzOrigSha = sha256Hex(lzOrig);
const lzEnc = (() => {
  let low = 0n, range = 0xffffffffn, cache = 0, cacheSize = 1n;
  const out = [
    LZ_LEN & 0xff, (LZ_LEN >>> 8) & 0xff, (LZ_LEN >>> 16) & 0xff, (LZ_LEN >>> 24) & 0xff,
  ];
  const shiftLow = () => {
    if ((low >> 32n) !== 0n || low < 0xff000000n) {
      let temp = cache;
      do {
        out.push((temp + Number(low >> 32n)) & 0xff);
        temp = 0xff;
        cacheSize -= 1n;
      } while (cacheSize !== 0n);
      cache = Number((low >> 24n) & 0xffn);
    }
    cacheSize += 1n;
    low = (low & 0x00ffffffn) << 8n;
  };
  const encBit = (arr, idx, bit) => {
    const p = arr[idx];
    const bound = (range >> 11n) * BigInt(p);
    if (bit === 0) {
      range = bound;
      arr[idx] = p + ((2048 - p) >> 5);
    } else {
      low += bound;
      range -= bound;
      arr[idx] = p - (p >> 5);
    }
    if (range < 0x01000000n) { range <<= 8n; shiftLow(); }
  };
  const encTree = (arr, nbits, val) => {
    let m = 1;
    for (let i = nbits - 1; i >= 0; i--) {
      const bit = (val >>> i) & 1;
      encBit(arr, m, bit);
      m = (m << 1) | bit;
    }
  };
  const encDirect = (val, nbits) => {
    for (let i = nbits - 1; i >= 0; i--) {
      range >>= 1n;
      if (((val >>> i) & 1) === 1) low += range;
      if (range < 0x01000000n) { range <<= 8n; shiftLow(); }
    }
  };
  const pIsMatch = new Uint16Array(16).fill(1024);
  const pIsRep = new Uint16Array(1).fill(1024);
  const pRepIdx = new Uint16Array(2).fill(1024);
  const pLit = new Uint16Array(256).fill(1024);
  const pLen = new Uint16Array(16).fill(1024);
  const pRLen = new Uint16Array(16).fill(1024);
  const pDSlot = new Uint16Array(16).fill(1024);
  const rep = [1, 1, 1, 1];
  const distSlotOf = (d0) => {
    if (d0 < 4) return [d0, 0, 0];
    const msb = 31 - Math.clz32(d0);
    const slot = (msb << 1) | ((d0 >>> (msb - 1)) & 1);
    const eb = msb - 1;
    return [slot, d0 & ((1 << eb) - 1), eb];
  };

  let pos = 0;
  while (pos < LZ_LEN) {
    /* 1. Try rep0..rep3 match first */
    let bestR = -1, bestRL = 1;
    for (let r = 0; r < 4; r++) {
      const d = rep[r];
      if (d <= pos) {
        let l = 0;
        const maxL = Math.min(17, LZ_LEN - pos);
        while (l < maxL && lzOrig[pos + l] === lzOrig[pos - d + l]) l++;
        if (l >= 2 && l > bestRL) { bestRL = l; bestR = r; }
      }
    }
    if (bestR >= 0) {
      encBit(pIsMatch, pos & 15, 1);
      encBit(pIsRep, 0, 1);
      encBit(pRepIdx, 0, (bestR >>> 1) & 1);
      encBit(pRepIdx, 1, bestR & 1);
      const d = rep[bestR];
      for (let j = bestR; j > 0; j--) rep[j] = rep[j - 1];
      rep[0] = d;
      encTree(pRLen, 4, bestRL - 2);
      pos += bestRL;
      continue;
    }
    /* 2. Search short window (up to 255 B) for new match */
    let bestL = 1, bestD = 1;
    const maxW = Math.min(pos, 255);
    const maxL = Math.min(17, LZ_LEN - pos);
    for (let d = 1; d <= maxW; d++) {
      let l = 0;
      while (l < maxL && lzOrig[pos + l] === lzOrig[pos - d + l]) l++;
      if (l >= 3 && l > bestL) { bestL = l; bestD = d; if (l === 17) break; }
    }
    if (bestL >= 3) {
      encBit(pIsMatch, pos & 15, 1);
      encBit(pIsRep, 0, 0);
      encTree(pLen, 4, bestL - 2);
      const [slot, extra, eb] = distSlotOf(bestD - 1);
      encTree(pDSlot, 4, slot);
      if (eb > 0) encDirect(extra, eb);
      rep[3] = rep[2]; rep[2] = rep[1]; rep[1] = rep[0]; rep[0] = bestD;
      pos += bestL;
      continue;
    }
    /* 3. Literal byte */
    encBit(pIsMatch, pos & 15, 0);
    encTree(pLit, 8, lzOrig[pos]);
    pos++;
  }
  for (let i = 0; i < 5; i++) shiftLow();
  return Uint8Array.from(out);
})();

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

  const VA_S64   = 0x80_0100_0000n;
  const VA_SF64  = 0x80_0120_0000n;
  const VA_DIG   = 0x80_0140_0000n;
  const VA_TBL   = 0x80_0150_0000n; /* cos@+0 (8192B), win@+8192 (2048B) */
  const VA_SB    = 0x80_0160_0000n;
  const VA_PCM   = 0x80_0170_0000n;
  const VA_LZ_S  = 0x80_0190_0000n;
  const VA_LZ_D  = 0x80_01b0_0000n;
  const VA_LZ_DF = 0x80_01d0_0000n;
  const VA_COW   = 0x80_01f0_0000n;
  const VA_CODE  = 0x80_0200_0000n;

  h.mapRange(VA_S64, 65536); h.writeBytes(VA_S64, buf64k);
  h.mapRange(VA_SF64, 65536, { fragmented: true }); h.writeBytes(VA_SF64, buf64k);
  h.mapRange(VA_DIG, 4096);
  h.mapRange(VA_TBL, 16384);
  h.writeBytes(VA_TBL, new Uint8Array(mp3Cos.buffer));
  h.writeBytes(VA_TBL + 8192n, new Uint8Array(mp3Win.buffer));
  h.mapRange(VA_SB, MP3_FRAMES * 32 * 4); h.writeBytes(VA_SB, new Uint8Array(mp3Sb.buffer));
  h.mapRange(VA_PCM, MP3_FRAMES * 32 * 4);
  h.mapRange(VA_LZ_S, 66048); h.writeBytes(VA_LZ_S, lzEnc);
  h.mapRange(VA_LZ_D, LZ_LEN);
  h.mapRange(VA_LZ_DF, LZ_LEN, { fragmented: true });
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* SHA-384 */
  h.loadU8Calls = 0;
  for (const [n, exp] of sha384Vecs) {
    ex.kwfex_inline_reset_stats();
    ok(ex.portable_sha384_guestva(VA_DIG, VA_S64, n) === 0 &&
       hexOf(h.readBytes(VA_DIG, 48)) === exp, `${label} sha384 len=${n} exact`);
  }
  const s384Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(s384Hits <= 2 && h.loadU8Calls === 0, `${label} sha384 64K hits=${s384Hits} <= 2`);
  ok(ex.portable_sha384_guestva(VA_DIG, VA_SF64, 65536) === 0 &&
     hexOf(h.readBytes(VA_DIG, 48)) === sha384Vecs[sha384Vecs.length - 1][1],
    `${label} sha384 64K fragmented exact`);
  ok(ex.portable_sha384_guestva(VA_COW + 12288n, VA_S64, 1024) === -5 &&
     ex.portable_sha384_guestva(VA_CODE + 12288n, VA_S64, 1024) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} sha384 COW_RO=-5 code_flag=-6 zero mutation`);

  /* MP3 32-band polyphase synthesis filterbank */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_mp3_subband32_v128_guestva(VA_PCM, VA_SB, VA_TBL, VA_TBL + 8192n, MP3_FRAMES) === 0,
    `${label} mp3 subband32 ok`);
  const mp3Hits = Number(ex.kwfex_inline_stats(PS_H));
  const gotPcm = new Float32Array(h.readBytes(VA_PCM, MP3_FRAMES * 32 * 4).buffer);
  let mp3Err = 0;
  for (let i = 0; i < mp3Exp.length; i++) {
    const e = Math.abs(gotPcm[i] - mp3Exp[i]);
    if (e > mp3Err) mp3Err = e;
  }
  ok(mp3Err < 1e-4 && mp3Hits <= 3 && h.loadU8Calls === 0,
    `${label} mp3 subband32 err=${mp3Err.toExponential(2)} < 1e-4 hits=${mp3Hits} <= 3`);
  ok(ex.portable_mp3_subband32_v128_guestva(VA_COW, VA_SB, VA_TBL, VA_TBL + 8192n, 128) === -5 &&
     ex.portable_mp3_subband32_v128_guestva(VA_CODE, VA_SB, VA_TBL, VA_TBL + 8192n, 128) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} mp3 subband32 COW_RO=-5 code_flag=-6 zero mutation`);

  /* LZMA-style rep0..rep3 range-coded decoder */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const lzDecLen = ex.portable_lzma_rep_decode_guestva(VA_LZ_D, LZ_LEN, VA_LZ_S, lzEnc.length);
  const lzHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(lzDecLen === LZ_LEN && sha256Hex(h.readBytes(VA_LZ_D, LZ_LEN)) === lzOrigSha,
    `${label} lzma_rep 64K exact`);
  ok(lzHits <= 3 && h.loadU8Calls === 0 && h.stores === 0, `${label} lzma_rep hits=${lzHits} <= 3`);
  ok(ex.portable_lzma_rep_decode_guestva(VA_LZ_DF, LZ_LEN, VA_LZ_S, lzEnc.length) === LZ_LEN &&
     sha256Hex(h.readBytes(VA_LZ_DF, LZ_LEN)) === lzOrigSha,
    `${label} lzma_rep 64K fragmented exact`);
  ok(ex.portable_lzma_rep_decode_guestva(VA_LZ_D, LZ_LEN, VA_LZ_S, 4) === -8 &&
     ex.portable_lzma_rep_decode_guestva(VA_LZ_D, LZ_LEN, VA_LZ_S, lzEnc.length - 16) === -8,
    `${label} lzma_rep truncated reject=-8`);
  ok(ex.portable_lzma_rep_decode_guestva(VA_COW, 16384, VA_LZ_S, lzEnc.length) === -5 &&
     ex.portable_lzma_rep_decode_guestva(VA_CODE, 16384, VA_LZ_S, lzEnc.length) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} lzma_rep COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, s384Hits, mp3Err, mp3Hits, lzBytes: lzEnc.length, lzHits };
}

const report = {
  schema: "kwfex-z3-sha384-mp3subband-lzma-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_SHA384_MP3SUBBAND_LZMA_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared sha384_64k(hits=${summary.up64.s384Hits}) mp3_subband32(err=${summary.up64.mp3Err.toExponential(2)},hits=${summary.up64.mp3Hits}) lzma_rep_64k(${summary.up64.lzBytes}B->65536B,hits=${summary.up64.lzHits}) imports=12`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_SIPHASH_FLAC_SOBEL_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_siphash24_guestva:
 *        Official Aumasson-Bernstein SipHash-2-4 across ALL 64 vectors len=0..63
 *        (anchored to official len=15 = 0xa129ca6149be45e5n) + 64 KiB streaming
 *        MAC (hits <= 2, COW_RO=-5/code=-6).
 *   2. portable_flac_lpc8_rice_decode_guestva:
 *        FLAC-style Order-8 LPC + MSB-first Rice residual decoder -> 16,384
 *        i16 PCM samples (hits <= 3, trunc/corrupt=-8, COW_RO=-5/code=-6).
 *   3. portable_sobel3x3_v128_guestva:
 *        128x128 3x3 Sobel gradient magnitude (u8 -> u8, v128 i16x8 SIMD
 *        load_v8x8_u + i16x8.abs + store_v64), contiguous (hits <= 3) &
 *        100% fragmented PFNs, COW_RO=-5/code=-6 zero mutation.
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
  console.error("usage: test_siphash_flac_sobel_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
      ? { initial: 160n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 160, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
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

/* 1. SipHash-2-4 BigInt reference (anchored to official Aumasson-Bernstein len=15) */
const M64 = 0xffffffffffffffffn;
const rotl64 = (x, s) => ((x << BigInt(s)) | (x >> BigInt(64 - s))) & M64;
function refSipHash24(k0, k1, msg) {
  let v0 = 0x736f6d6570736575n ^ k0;
  let v1 = 0x646f72616e646f6dn ^ k1;
  let v2 = 0x6c7967656e657261n ^ k0;
  let v3 = 0x7465646279746573n ^ k1;
  const sipround = () => {
    v0 = (v0 + v1) & M64; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32);
    v2 = (v2 + v3) & M64; v3 = rotl64(v3, 16); v3 ^= v2;
    v0 = (v0 + v3) & M64; v3 = rotl64(v3, 21); v3 ^= v0;
    v2 = (v2 + v1) & M64; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32);
  };
  let p = 0;
  while (p + 8 <= msg.length) {
    let m = 0n;
    for (let k = 0; k < 8; k++) m |= BigInt(msg[p + k]) << BigInt(k * 8);
    v3 ^= m; sipround(); sipround(); v0 ^= m;
    p += 8;
  }
  let b = BigInt(msg.length & 0xff) << 56n;
  for (let k = 0; p + k < msg.length; k++) b |= BigInt(msg[p + k]) << BigInt(k * 8);
  v3 ^= b; sipround(); sipround(); v0 ^= b;
  v2 ^= 0xffn; sipround(); sipround(); sipround(); sipround();
  return (v0 ^ v1 ^ v2 ^ v3) & M64;
}
const SIP_K0 = 0x0706050403020100n;
const SIP_K1 = 0x0f0e0d0c0b0a0908n;
const sipVec = new Uint8Array(64);
for (let i = 0; i < 64; i++) sipVec[i] = i;
assert.equal(refSipHash24(SIP_K0, SIP_K1, sipVec.subarray(0, 15)), 0xa129ca6149be45e5n, "official SipHash-2-4 len=15");
const sip64k = new Uint8Array(65536);
{
  let s = 0x20270999 >>> 0;
  for (let i = 0; i < sip64k.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    sip64k[i] = (s >>> 24) & 0xff;
  }
}
const sip64kExp = refSipHash24(SIP_K0, SIP_K1, sip64k);

/* 2. FLAC Order-8 LPC + Rice encoder (16,384 i16 samples) */
const FLAC_N = 16384;
const FLAC_ORD = 8;
const FLAC_SHIFT = 10;
const FLAC_RICE_K = 11;
const flacCoefs = new Int16Array([1024, -128, 64, -32, 16, -8, 4, -2]);
const flacPcm = new Int16Array(FLAC_N);
for (let i = 0; i < FLAC_N; i++) {
  flacPcm[i] = Math.round(12000 * Math.sin(2 * Math.PI * 330 * i / 48000) +
                          4000 * Math.cos(2 * Math.PI * 1100 * i / 48000));
}
const flacEnc = (() => {
  const bytes = new Array(40).fill(0);
  const hdv = new DataView(new ArrayBuffer(40));
  hdv.setUint32(0, FLAC_N, true);
  hdv.setUint8(4, FLAC_ORD);
  hdv.setUint8(5, FLAC_SHIFT);
  hdv.setUint8(6, FLAC_RICE_K);
  for (let j = 0; j < 8; j++) hdv.setInt16(8 + j * 2, flacCoefs[j], true);
  for (let j = 0; j < FLAC_ORD; j++) hdv.setInt16(24 + j * 2, flacPcm[j], true);
  const hb = new Uint8Array(hdv.buffer);
  for (let i = 0; i < 40; i++) bytes[i] = hb[i];

  let curByte = 0, curBits = 0;
  const pushBit = (b) => {
    curByte = (curByte << 1) | (b & 1);
    curBits++;
    if (curBits === 8) { bytes.push(curByte); curByte = 0; curBits = 0; }
  };
  for (let i = FLAC_ORD; i < FLAC_N; i++) {
    let sum = 0n;
    for (let j = 0; j < FLAC_ORD; j++) sum += BigInt(flacCoefs[j]) * BigInt(flacPcm[i - 1 - j]);
    const pred = Number(sum >> BigInt(FLAC_SHIFT));
    const res = flacPcm[i] - pred;
    const u = res >= 0 ? (res * 2) : (-res * 2 - 1);
    const q = u >>> FLAC_RICE_K;
    const r = u & ((1 << FLAC_RICE_K) - 1);
    for (let z = 0; z < q; z++) pushBit(0);
    pushBit(1);
    for (let b = FLAC_RICE_K - 1; b >= 0; b--) pushBit((r >>> b) & 1);
  }
  if (curBits > 0) bytes.push(curByte << (8 - curBits));
  return Uint8Array.from(bytes);
})();
const flacPcmSha = sha256Hex(new Uint8Array(flacPcm.buffer));

/* 3. Sobel 3x3 128x128 reference */
const SOB_W = 128, SOB_H = 128;
const sobSrc = new Uint8Array(SOB_W * SOB_H);
const sobExp = new Uint8Array(SOB_W * SOB_H);
{
  let s = 0x50b31234 >>> 0;
  for (let i = 0; i < sobSrc.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    sobSrc[i] = (s >>> 24) & 0xff;
  }
  for (let y = 1; y < SOB_H - 1; y++) {
    for (let x = 1; x < SOB_W - 1; x++) {
      const tl = sobSrc[(y - 1) * SOB_W + x - 1], t = sobSrc[(y - 1) * SOB_W + x], tr = sobSrc[(y - 1) * SOB_W + x + 1];
      const l  = sobSrc[y * SOB_W + x - 1],                                       r  = sobSrc[y * SOB_W + x + 1];
      const bl = sobSrc[(y + 1) * SOB_W + x - 1], b = sobSrc[(y + 1) * SOB_W + x], br = sobSrc[(y + 1) * SOB_W + x + 1];
      const gx = (tr - tl) + 2 * (r - l) + (br - bl);
      const gy = (bl - tl) + 2 * (b - t) + (br - tr);
      const mag = Math.abs(gx) + Math.abs(gy);
      sobExp[y * SOB_W + x] = mag > 255 ? 255 : mag;
    }
  }
}
const sobExpSha = sha256Hex(sobExp);

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 160, backing_max_pages: 320 }, true, true, 320],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 160, backing_max_pages: 320 }, false, true, 320],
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

  const VA_SIP_S = 0x80_0100_0000n;
  const VA_OUT8  = 0x80_0120_0000n;
  const VA_FL_S  = 0x80_0130_0000n;
  const VA_FL_D  = 0x80_0150_0000n;
  const VA_SOB_S = 0x80_0170_0000n;
  const VA_SOB_D = 0x80_0180_0000n;
  const VA_SOB_F = 0x80_0190_0000n;
  const VA_COW   = 0x80_01a0_0000n;
  const VA_CODE  = 0x80_01b0_0000n;

  h.mapRange(VA_SIP_S, 65536); h.writeBytes(VA_SIP_S, sip64k);
  h.mapRange(VA_OUT8, 4096);
  h.mapRange(VA_FL_S, 65536); h.writeBytes(VA_FL_S, flacEnc);
  h.mapRange(VA_FL_D, FLAC_N * 2);
  h.mapRange(VA_SOB_S, SOB_W * SOB_H); h.writeBytes(VA_SOB_S, sobSrc);
  h.mapRange(VA_SOB_D, SOB_W * SOB_H);
  h.mapRange(VA_SOB_F, SOB_W * SOB_H, { fragmented: true });
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };
  const readU64LE = (va) => new DataView(h.readBytes(va, 8).buffer).getBigUint64(0, true);

  /* SipHash-2-4 (all 64 official vectors len=0..63 + 64 KiB) */
  h.loadU8Calls = 0;
  h.writeBytes(VA_OUT8 + 64n, sipVec);
  for (let n = 0; n < 64; n++) {
    const exp = refSipHash24(SIP_K0, SIP_K1, sipVec.subarray(0, n));
    ok(ex.portable_siphash24_guestva(VA_OUT8, SIP_K0, SIP_K1, VA_OUT8 + 64n, n) === 0 &&
       readU64LE(VA_OUT8) === exp, `${label} siphash len=${n} exact`);
  }
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_siphash24_guestva(VA_OUT8, SIP_K0, SIP_K1, VA_SIP_S, 65536) === 0 &&
     readU64LE(VA_OUT8) === sip64kExp, `${label} siphash 64K exact`);
  const sipHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sipHits <= 2 && h.loadU8Calls === 0, `${label} siphash 64K hits=${sipHits} <= 2`);
  ok(ex.portable_siphash24_guestva(VA_COW + 12288n, SIP_K0, SIP_K1, VA_SIP_S, 1024) === -5 &&
     ex.portable_siphash24_guestva(VA_CODE + 12288n, SIP_K0, SIP_K1, VA_SIP_S, 1024) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} siphash COW_RO=-5 code_flag=-6 zero mutation`);

  /* FLAC Order-8 LPC + Rice (16,384 i16 samples) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_flac_lpc8_rice_decode_guestva(VA_FL_D, FLAC_N, VA_FL_S, flacEnc.length) === FLAC_N &&
     sha256Hex(h.readBytes(VA_FL_D, FLAC_N * 2)) === flacPcmSha,
    `${label} flac_lpc8_rice 16K exact`);
  const flacHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(flacHits <= 3 && h.loadU8Calls === 0, `${label} flac hits=${flacHits} <= 3`);
  ok(ex.portable_flac_lpc8_rice_decode_guestva(VA_FL_D, FLAC_N, VA_FL_S, 20) === -8 &&
     ex.portable_flac_lpc8_rice_decode_guestva(VA_FL_D, FLAC_N, VA_FL_S, flacEnc.length - 8) === -8,
    `${label} flac truncated reject=-8`);
  ok(ex.portable_flac_lpc8_rice_decode_guestva(VA_COW, 8192, VA_FL_S, flacEnc.length) === -5 &&
     ex.portable_flac_lpc8_rice_decode_guestva(VA_CODE, 8192, VA_FL_S, flacEnc.length) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} flac COW_RO=-5 code_flag=-6 zero mutation`);

  /* Sobel 3x3 128x128 v128 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sobel3x3_v128_guestva(VA_SOB_D, VA_SOB_S, SOB_W, SOB_H) === 0 &&
     sha256Hex(h.readBytes(VA_SOB_D, SOB_W * SOB_H)) === sobExpSha,
    `${label} sobel3x3 128x128 contiguous exact`);
  const sobHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sobHits <= 3 && h.loadU8Calls === 0 && h.stores === 0, `${label} sobel hits=${sobHits} <= 3`);
  ok(ex.portable_sobel3x3_v128_guestva(VA_SOB_F, VA_SOB_S, SOB_W, SOB_H) === 0 &&
     sha256Hex(h.readBytes(VA_SOB_F, SOB_W * SOB_H)) === sobExpSha,
    `${label} sobel3x3 128x128 fragmented exact`);
  ok(ex.portable_sobel3x3_v128_guestva(VA_COW, VA_SOB_S, SOB_W, SOB_H) === -5 &&
     ex.portable_sobel3x3_v128_guestva(VA_CODE, VA_SOB_S, SOB_W, SOB_H) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} sobel COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, sipHits, flacBytes: flacEnc.length, flacHits, sobHits };
}

const report = {
  schema: "kwfex-z3-siphash-flac-sobel-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_SIPHASH_FLAC_SOBEL_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared siphash24(64vecs+64k,hits=${summary.up64.sipHits}) flac_lpc8_16k(${summary.up64.flacBytes}B->32768B,hits=${summary.up64.flacHits}) sobel3x3_128(hits=${summary.up64.sobHits}) imports=12`);

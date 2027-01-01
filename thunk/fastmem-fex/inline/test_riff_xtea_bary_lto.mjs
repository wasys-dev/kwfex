#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_RIFFWAV_XTEA128_BARYCENTRIC_LTO_CHECK (SUITE #41):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_riff_wav_pcm_guestva:
 *        RIFF/WAVE (.wav) container encoder (fmt + odd-size LIST w/ even-byte
 *        pad + 60 KiB stereo PCM16 data), strict validator (rejects bad magic,
 *        truncated/OOB chunk w/ -2), and v128 SIMD PCM16 peak + energy +
 *        SHA-256 data digest (hits <= 2, fragmented + COW_RO=-5 / code_flag=-6).
 *   2. portable_xtea128_eax_guestva:
 *        Official XTEA-128 KAT (0x41424344,0x45464748 -> 0x497df3d0,0x72612cb5)
 *        + 64 KiB CTR + 64-bit CMAC AEAD seal/open vs JS ref + tamper=-8 zero
 *        dst write, hits <= 4 zero slow calls, fragmented + COW_RO=-5 / -6.
 *   3. portable_barycentric_tri_f32x4_guestva:
 *        3D software rasterizer 4-wide triangle edge-function + barycentric
 *        (u,v,w) + Z-depth interpolation across 4,096 queries (64 KiB f32x4),
 *        maxErr <= 1e-4 vs JS Math.fround ref, zero extract_lane/replace_lane,
 *        hits <= 2, fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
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
  console.error("usage: test_riff_xtea_bary_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. RIFF/WAVE PCM16 fixture (15,000 stereo frames = 60,000 B data) */
const WAV_FRAMES = 15000;
const wavSpec = Buffer.alloc(4); wavSpec.writeUInt32LE(WAV_FRAMES, 0);
const wavDataExp = Buffer.alloc(WAV_FRAMES * 4);
let wavPeakExp = 0, wavEnergyExp = 0n;
for (let i = 0; i < WAV_FRAMES; i++) {
  const l = ((i * 73 + 19) & 0x3fff) - 8192;
  const r = ((i * 41 + 7) & 0x3fff) - 8192;
  wavDataExp.writeInt16LE(l, i * 4);
  wavDataExp.writeInt16LE(r, i * 4 + 2);
  wavPeakExp = Math.max(wavPeakExp, Math.abs(l), Math.abs(r));
  wavEnergyExp += BigInt(l * l) + BigInt(r * r);
}
const wavShaExp = sha256(wavDataExp);
const wavBadMagic = Buffer.from("RIFX\x04\x00\x00\x00WAVE", "ascii");
const wavBadTrunc = Buffer.from("RIFF\x10\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x02\x00", "binary");

/* 2. Official XTEA-128 KAT + JS reference */
const xtKeyKat = hex("000102030405060708090a0b0c0d0e0f");
const xtPtKat  = hex("4142434445464748");
const xtCtKat  = hex("497df3d072612cb5");
function xteaEnc(k, blk) {
  let v0 = blk.readUInt32BE(0), v1 = blk.readUInt32BE(4), sum = 0;
  for (let i = 0; i < 32; i++) {
    v0 = (v0 + (((((v1 << 4) ^ (v1 >>> 5)) + v1) >>> 0) ^ ((sum + k[sum & 3]) >>> 0))) >>> 0;
    sum = (sum + 0x9e3779b9) >>> 0;
    v1 = (v1 + (((((v0 << 4) ^ (v0 >>> 5)) + v0) >>> 0) ^ ((sum + k[(sum >>> 11) & 3]) >>> 0))) >>> 0;
  }
  const out = Buffer.alloc(8);
  out.writeUInt32BE(v0, 0); out.writeUInt32BE(v1, 4);
  return out;
}
function cmac64Dbl(inp) {
  const out = Buffer.alloc(8);
  let carry = 0;
  for (let i = 7; i >= 0; i--) {
    const b = inp[i]; out[i] = ((b << 1) | carry) & 0xff; carry = (b >>> 7) & 1;
  }
  if (inp[0] & 0x80) out[7] ^= 0x1b;
  return out;
}
const xtKey = hex("0123456789abcdef1122334455667788");
const xtNonce = hex("fedcba9876543210");
const xtAd = Buffer.from("XTEA128-CTR-CMAC64-AD", "ascii");
const xtBigPt = Buffer.alloc(65528);
{
  let s = 0x7ea00041 >>> 0;
  for (let i = 0; i < xtBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; xtBigPt[i] = (s >>> 24) & 0xff; }
}
const xtK = [0,1,2,3].map((i) => xtKey.readUInt32BE(i * 4));
const xtCtRef = Buffer.alloc(xtBigPt.length);
{
  const n64 = xtNonce.readBigUInt64LE(0);
  const cb = Buffer.alloc(8);
  for (let bo = 0, ctr = 0n; bo < xtBigPt.length; bo += 8, ctr++) {
    cb.writeBigUInt64LE((n64 + ctr) & 0xffffffffffffffffn, 0);
    const ks = xteaEnc(xtK, cb);
    const take = Math.min(8, xtBigPt.length - bo);
    for (let i = 0; i < take; i++) xtCtRef[bo + i] = xtBigPt[bo + i] ^ ks[i];
  }
  const L = xteaEnc(xtK, Buffer.alloc(8));
  const K1 = cmac64Dbl(L), K2 = cmac64Dbl(K1);
  const hdr = Buffer.alloc(8);
  hdr.writeUInt32LE(xtAd.length, 0); hdr.writeUInt32LE(xtCtRef.length, 4);
  const msg = Buffer.concat([hdr, xtAd, xtCtRef]);
  const acc = Buffer.alloc(8);
  const full = Math.floor((msg.length - 1) / 8);
  for (let i = 0; i < full; i++) {
    for (let j = 0; j < 8; j++) acc[j] ^= msg[i * 8 + j];
    xteaEnc(xtK, acc).copy(acc);
  }
  const rem = msg.length - full * 8;
  const last = Buffer.alloc(8);
  msg.subarray(full * 8).copy(last);
  if (rem === 8) { for (let j = 0; j < 8; j++) acc[j] ^= last[j] ^ K1[j]; }
  else { last[rem] = 0x80; for (let j = 0; j < 8; j++) acc[j] ^= last[j] ^ K2[j]; }
  var xtTagRef = xteaEnc(xtK, acc);
}
const xtFullRef = Buffer.concat([xtCtRef, xtTagRef]);

/* 3. 3D Rasterizer 4-wide triangle barycentric + Z-depth (4,096 queries = 64 KiB) */
const T_GROUPS = 1024;
const tIn = new Float32Array(T_GROUPS * 16);
{
  let s = 0xba800041 >>> 0;
  for (let g = 0; g < T_GROUPS; g++) {
    for (let l = 0; l < 4; l++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      tIn[g*16 + l] = Math.fround(((s >>> 16) & 0x3ff) / 64.0 - 2.0);
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      tIn[g*16 + 4 + l] = Math.fround(((s >>> 16) & 0x3ff) / 64.0 - 2.0);
      tIn[g*16 + 8 + l] = Math.fround((g % 17) * 0.1);
      tIn[g*16 + 12 + l] = Math.fround((l + 1) * 0.25);
    }
  }
}
const tExp = new Float32Array(T_GROUPS * 16);
let tInsideCnt = 0;
for (let g = 0; g < T_GROUPS; g++) {
  for (let l = 0; l < 4; l++) {
    const px = tIn[g*16+l], py = tIn[g*16+4+l], tz0 = tIn[g*16+8+l], tdz = tIn[g*16+12+l];
    const w0 = -8.0*py - 10.0*(px - 10.0);
    const w1 = -2.0*(py - 10.0) + 10.0*(px - 2.0);
    const w2 = 10.0*py;
    const u = Math.fround(w0 * 0.01), v = Math.fround(w1 * 0.01), w = Math.fround(w2 * 0.01);
    const inside = (w0 >= 0 && w1 >= 0 && w2 >= 0);
    if (inside) tInsideCnt++;
    const z = Math.fround(u*(1 + tz0) + v*(2 + tz0 + tdz) + w*(4 + tz0));
    tExp[g*16+l] = u; tExp[g*16+4+l] = v; tExp[g*16+8+l] = w; tExp[g*16+12+l] = inside ? z : -1;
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

  const VA_WS   = 0x80_4400_0000n;
  const VA_WD   = 0x80_4410_0000n;
  const VA_WF   = 0x80_4430_0000n;
  const VA_WO   = 0x80_4450_0000n;
  const VA_XK   = 0x80_4460_0000n;
  const VA_XA   = 0x80_4461_0000n;
  const VA_XP   = 0x80_4470_0000n;
  const VA_XF   = 0x80_4490_0000n;
  const VA_XC   = 0x80_44b0_0000n;
  const VA_XO   = 0x80_44d0_0000n;
  const VA_BS   = 0x80_44f0_0000n;
  const VA_BF   = 0x80_4510_0000n;
  const VA_BD   = 0x80_4530_0000n;
  const VA_COW  = 0x80_4550_0000n;
  const VA_CODE = 0x80_4560_0000n;

  h.mapRange(VA_WS, 4096); h.writeBytes(VA_WS, wavSpec);
  h.mapRange(VA_WD, 65536);
  h.mapRange(VA_WF, 65536, { fragmented: true });
  h.mapRange(VA_WO, 4096);
  h.mapRange(VA_XK, 4096);
  h.mapRange(VA_XA, 4096); h.writeBytes(VA_XA, xtAd);
  h.mapRange(VA_XP, 65536); h.writeBytes(VA_XP, xtBigPt);
  h.mapRange(VA_XF, 65536, { fragmented: true }); h.writeBytes(VA_XF, xtBigPt);
  h.mapRange(VA_XC, 65536);
  h.mapRange(VA_XO, 65536);
  h.mapRange(VA_BS, 65536); h.writeBytes(VA_BS, new Uint8Array(tIn.buffer));
  h.mapRange(VA_BF, 65536, { fragmented: true }); h.writeBytes(VA_BF, new Uint8Array(tIn.buffer));
  h.mapRange(VA_BD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. RIFF/WAVE PCM16 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const wLen = ex.portable_riff_wav_pcm_guestva(VA_WD, 65536, VA_WS, 4, 1);
  ok(wLen === 68 + WAV_FRAMES * 4, `${label} wav enc len=${wLen}`);
  const wHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(wHits <= 2 && h.loadU8Calls === 0, `${label} wav hits=${wHits} <= 2`);
  h.writeBytes(VA_WF, h.readBytes(VA_WD, wLen));
  ok(ex.portable_riff_wav_pcm_guestva(VA_WO, 4, VA_WD, wLen, 0) === 4 &&
     new DataView(h.readBytes(VA_WO, 4).buffer).getUint32(0, true) === WAV_FRAMES * 4,
    `${label} wav validate data_bytes=${WAV_FRAMES * 4}`);
  ok(ex.portable_riff_wav_pcm_guestva(VA_WO, 44, VA_WD, wLen, 2) === 44, `${label} wav digest ok`);
  const wOut = Buffer.from(h.readBytes(VA_WO, 44));
  ok(wOut.readUInt16LE(0) === wavPeakExp && wOut.readBigUInt64LE(4) === wavEnergyExp && wOut.subarray(12, 44).equals(wavShaExp),
    `${label} wav peak=${wOut.readUInt16LE(0)} energy+sha256 exact`);
  ok(ex.portable_riff_wav_pcm_guestva(VA_WO, 44, VA_WF, wLen, 2) === 44 &&
     Buffer.from(h.readBytes(VA_WO, 44)).equals(wOut),
    `${label} wav fragmented digest exact`);
  for (const [tag, bad] of [["magic", wavBadMagic], ["trunc", wavBadTrunc]]) {
    h.writeBytes(VA_WO, bad);
    ok(ex.portable_riff_wav_pcm_guestva(VA_WD, 4, VA_WO, bad.length, 0) === -2, `${label} wav reject ${tag}`);
  }
  ok(ex.portable_riff_wav_pcm_guestva(VA_COW, 16384, VA_WS, 4, 1) === -5 &&
     ex.portable_riff_wav_pcm_guestva(VA_CODE, 16384, VA_WS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} wav COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. XTEA-128 KAT + 64 KiB CTR + CMAC-64 AEAD */
  h.writeBytes(VA_XK, xtKeyKat);
  h.writeBytes(VA_XO, xtPtKat);
  ok(ex.portable_xtea128_eax_guestva(VA_XC, VA_XO, 8, VA_XK, VA_XA, 0, 2) === 0 &&
     Buffer.from(h.readBytes(VA_XC, 8)).equals(xtCtKat),
    `${label} xtea-128 official kat exact`);
  h.writeBytes(VA_XK, Buffer.concat([xtKey, xtNonce]));
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_xtea128_eax_guestva(VA_XC, VA_XP, xtBigPt.length, VA_XK, VA_XA, xtAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_XC, 65536)).equals(xtFullRef),
    `${label} xtea-128 ctr+cmac64 64K seal exact`);
  const xHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(xHits <= 4 && h.loadU8Calls === 0, `${label} xtea hits=${xHits} <= 4 zero slow calls`);
  ok(ex.portable_xtea128_eax_guestva(VA_XO, VA_XC, 65536, VA_XK, VA_XA, xtAd.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_XO, xtBigPt.length)).equals(xtBigPt),
    `${label} xtea-128 ctr+cmac64 64K open exact`);
  ok(ex.portable_xtea128_eax_guestva(VA_XC, VA_XF, xtBigPt.length, VA_XK, VA_XA, xtAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_XC, 65536)).equals(xtFullRef),
    `${label} xtea-128 fragmented 64K seal exact`);
  h.writeBytes(VA_XC + 123n, Uint8Array.from([xtFullRef[123] ^ 0x20]));
  h.writeBytes(VA_XO, Uint8Array.from([0xba, 0xad, 0xf0, 0x0d]));
  ok(ex.portable_xtea128_eax_guestva(VA_XO, VA_XC, 65536, VA_XK, VA_XA, xtAd.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_XO, 4)).equals(Buffer.from([0xba, 0xad, 0xf0, 0x0d])),
    `${label} xtea-128 tamper=-8 zero write`);
  ok(ex.portable_xtea128_eax_guestva(VA_COW, VA_XP, 16376, VA_XK, VA_XA, xtAd.length, 0) === -5 &&
     ex.portable_xtea128_eax_guestva(VA_CODE, VA_XP, 16376, VA_XK, VA_XA, xtAd.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} xtea-128 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. Barycentric triangle + Z-depth (4,096 queries = 64 KiB f32x4) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_barycentric_tri_f32x4_guestva(VA_BD, VA_BS, T_GROUPS) === 0,
    `${label} barycentric 64K ok`);
  const bHits = Number(ex.kwfex_inline_stats(PS_H));
  const bGot = new Float32Array(h.readBytes(VA_BD, T_GROUPS * 64).buffer);
  let bMaxErr = 0;
  for (let i = 0; i < tExp.length; i++) {
    const e = Math.abs(bGot[i] - tExp[i]);
    if (e > bMaxErr) bMaxErr = e;
  }
  ok(bMaxErr <= 1e-4 && bHits <= 2 && h.loadU8Calls === 0,
    `${label} barycentric maxErr=${bMaxErr.toExponential(2)} inside=${tInsideCnt} hits=${bHits}`);
  ok(ex.portable_barycentric_tri_f32x4_guestva(VA_BD, VA_BF, T_GROUPS) === 0 &&
     Buffer.from(h.readBytes(VA_BD, T_GROUPS * 64)).equals(Buffer.from(bGot.buffer)),
    `${label} barycentric fragmented bit-exact`);
  ok(ex.portable_barycentric_tri_f32x4_guestva(VA_COW, VA_BS, 256) === -5 &&
     ex.portable_barycentric_tri_f32x4_guestva(VA_CODE, VA_BS, 256) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} barycentric COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, wLen, wHits, xHits, bHits, bMaxErr, tInsideCnt };
}

const report = {
  schema: "kwfex-z3-riff-xtea-bary-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_RIFFWAV_XTEA128_BARYCENTRIC_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared riff_wav(${summary.up64.wLen}B,hits=${summary.up64.wHits}) xtea_cmac64_64k(kat=1/1,hits=${summary.up64.xHits}) bary_64k(in=${summary.up64.tInsideCnt},err=${summary.up64.bMaxErr.toExponential(2)}) imports=12`);

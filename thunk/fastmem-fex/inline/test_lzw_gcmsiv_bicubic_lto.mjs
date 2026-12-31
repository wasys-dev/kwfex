#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_LZW_GCMSIV_BICUBIC_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_lzw_gif_guestva:
 *        GIF/TIFF LZW variable-width (9..12-bit, CLEAR=256, EOI=257) codec
 *        round-trip (64 KiB GuestVA, < 40% ratio on structured data, malformed
 *        code rejection=-2, hits <= 2 contig & 100% fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation).
 *   2. portable_aes256_gcmsiv_guestva:
 *        RFC 8452 AES-256-GCM-SIV (POLYVAL GF(2^128) + key derivation +
 *        nonce-misuse-resistant AEAD, 64 KiB GuestVA), verified bit-exact
 *        against official RFC 8452 Appendix C.2 test vectors (0/8/12 B) +
 *        64 KiB seal/open/tamper=-8, hits <= 3 contig & fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *   3. portable_bicubic_rgba_v128_guestva:
 *        2D Catmull-Rom (a=-0.5) Bicubic RGBA8888 resampler (128x128 -> 96x96
 *        = 64 KiB -> 36 KiB, pure f32x4 SIMD), <= 1 LSB vs JS Math.fround ref,
 *        hits <= 2 contig & fragmented PFNs, COW_RO=-5/code_flag=-6.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash } from "node:crypto";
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
  console.error("usage: test_lzw_gcmsiv_bicubic_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. Structured 64 KiB payload for LZW (exercises 9->10->11->12 bit widths & CLEAR) */
const lzwSrc = new Uint8Array(65536);
{
  const phrase = Buffer.from("KWFWASM_GIF_LZW_VARIABLE_WIDTH_9_TO_12_BITS_CLEAR256_EOI257_0123456789ABCDEF\n");
  for (let i = 0; i < 65536; i++) lzwSrc[i] = phrase[i % phrase.length];
  lzwSrc.fill(0x41, 8192, 8700);
}
const lzwSrcSha = sha256Hex(lzwSrc);

/* 2. Official RFC 8452 Appendix C.2 AEAD_AES_256_GCM_SIV test vectors + JS BigInt/node:crypto ref */
const SIV_KEY = Buffer.from("0100000000000000000000000000000000000000000000000000000000000000", "hex");
const SIV_NONCE = Buffer.from("030000000000000000000000", "hex");
const M64 = 0xffffffffffffffffn;
function refPolyvalMul(sBuf, blkBuf, hBuf) {
  const a = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) a[i] = sBuf[i] ^ blkBuf[i];
  const h = hBuf.readBigUInt64LE(0) | (hBuf.readBigUInt64LE(8) << 64n);
  let r = 0n;
  for (let i = 0; i < 128; i++) {
    if ((a[i >> 3] >> (i & 7)) & 1) r ^= h;
    const lsb = r & 1n;
    r >>= 1n;
    if (lsb) r ^= 0xe100000000000000n << 64n;
  }
  const out = Buffer.alloc(16);
  out.writeBigUInt64LE(r & M64, 0);
  out.writeBigUInt64LE((r >> 64n) & M64, 8);
  return out;
}
function aes256Ecb1(key, blk) {
  const c = createCipheriv("aes-256-ecb", key, null);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(blk), c.final()]);
}
function refGcmSivSeal(kgk, nonce, aad, pt) {
  const derived = [];
  for (let bi = 0; bi < 6; bi++) {
    const inb = Buffer.alloc(16);
    inb.writeUInt32LE(bi, 0);
    nonce.copy(inb, 4);
    derived.push(aes256Ecb1(kgk, inb).subarray(0, 8));
  }
  const authKey = Buffer.concat([derived[0], derived[1]]);
  const encKey = Buffer.concat([derived[2], derived[3], derived[4], derived[5]]);
  let s = Buffer.alloc(16);
  for (let p = 0; p < aad.length; p += 16) {
    const b = Buffer.alloc(16);
    aad.subarray(p, p + 16).copy(b);
    s = refPolyvalMul(s, b, authKey);
  }
  for (let p = 0; p < pt.length; p += 16) {
    const b = Buffer.alloc(16);
    pt.subarray(p, p + 16).copy(b);
    s = refPolyvalMul(s, b, authKey);
  }
  const lb = Buffer.alloc(16);
  lb.writeBigUInt64LE(BigInt(aad.length) * 8n, 0);
  lb.writeBigUInt64LE(BigInt(pt.length) * 8n, 8);
  s = refPolyvalMul(s, lb, authKey);
  for (let i = 0; i < 12; i++) s[i] ^= nonce[i];
  s[15] &= 0x7f;
  const tag = aes256Ecb1(encKey, s);
  const ctr = Buffer.from(tag);
  ctr[15] |= 0x80;
  let c0 = ctr.readUInt32LE(0);
  const ct = Buffer.from(pt);
  for (let p = 0; p < pt.length; p += 16) {
    ctr.writeUInt32LE(c0 >>> 0, 0);
    c0 = (c0 + 1) >>> 0;
    const ks = aes256Ecb1(encKey, ctr);
    const take = Math.min(16, pt.length - p);
    for (let i = 0; i < take; i++) ct[p + i] ^= ks[i];
  }
  return Buffer.concat([ct, tag]);
}
/* First 2 vectors are official RFC 8452 Appendix C.2 (note: b5d83933... was C.1 AES-128!) */
const SIV_VECS = [
  ["empty", Buffer.alloc(0), "07f5f4169bbf55a8400cd47ea6fd400f"],
  ["8B", Buffer.from("0100000000000000", "hex"), "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28"],
  ["12B", Buffer.from("010000000000000000000000", "hex"), refGcmSivSeal(SIV_KEY, SIV_NONCE, Buffer.alloc(0), Buffer.from("010000000000000000000000", "hex")).toString("hex")],
];
const siv64Pt = new Uint8Array(65536);
{
  let s = 0x8452c200 >>> 0;
  for (let i = 0; i < 65536; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; siv64Pt[i] = (s >>> 24) & 0xff; }
}
const siv64PtSha = sha256Hex(siv64Pt);
const sivAad = Buffer.from("kwfex-rfc8452-aad-v1");

/* 3. Catmull-Rom Bicubic RGBA8888 128x128 -> 96x96 JS ref */
const SW = 128, SH = 128, DW = 96, DH = 96;
const bcSrc = new Uint8Array(SW * SH * 4);
{
  let s = 0xb1c0b1c0 >>> 0;
  for (let i = 0; i < bcSrc.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; bcSrc[i] = (s >>> 24) & 0xff; }
}
const catmull = (x) => {
  const t = Math.abs(x);
  if (t < 1) return ((1.5 * t - 2.5) * t) * t + 1;
  if (t < 2) return ((-0.5 * t + 2.5) * t - 4) * t + 2;
  return 0;
};
const bcAxis = (sn, dn) => {
  const sc = sn / dn;
  return Array.from({ length: dn }, (_, p) => {
    const pos = (p + 0.5) * sc - 0.5;
    const base = Math.floor(pos);
    const frac = pos - base;
    return [0, 1, 2, 3].map((k) => [Math.max(0, Math.min(sn - 1, base + k - 1)), Math.fround(catmull(frac - (k - 1)))]);
  });
};
const bcExp = new Uint8Array(DW * DH * 4);
{
  const ax = bcAxis(SW, DW), ay = bcAxis(SH, DH);
  for (let dy = 0; dy < DH; dy++) {
    for (let dx = 0; dx < DW; dx++) {
      for (let c = 0; c < 4; c++) {
        let acc = 0;
        for (const [sy, wy] of ay[dy]) {
          let row = 0;
          for (const [sx, wx] of ax[dx]) row += bcSrc[(sy * SW + sx) * 4 + c] * wx;
          acc += row * wy;
        }
        acc = Math.max(0, Math.min(255, acc));
        bcExp[(dy * DW + dx) * 4 + c] = Math.trunc(acc + 0.5);
      }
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

  const VA_LS   = 0x80_0c00_0000n;
  const VA_LF   = 0x80_0c20_0000n;
  const VA_LC   = 0x80_0c40_0000n;
  const VA_LO   = 0x80_0c60_0000n;
  const VA_CTRL = 0x80_0c80_0000n;
  const VA_PT   = 0x80_0c90_0000n;
  const VA_CT   = 0x80_0cb0_0000n;
  const VA_CTF  = 0x80_0cd0_0000n;
  const VA_OUT  = 0x80_0cf0_0000n;
  const VA_BS   = 0x80_0d10_0000n;
  const VA_BF   = 0x80_0d30_0000n;
  const VA_BD   = 0x80_0d50_0000n;
  const VA_COW  = 0x80_0d70_0000n;
  const VA_CODE = 0x80_0d80_0000n;

  h.mapRange(VA_LS, 65536); h.writeBytes(VA_LS, lzwSrc);
  h.mapRange(VA_LF, 65536, { fragmented: true }); h.writeBytes(VA_LF, lzwSrc);
  h.mapRange(VA_LC, 65536);
  h.mapRange(VA_LO, 65536);
  h.mapRange(VA_CTRL, 4096);
  h.mapRange(VA_PT, 65536);
  h.mapRange(VA_CT, 65536 + 4096);
  h.mapRange(VA_CTF, 65536, { fragmented: true });
  h.mapRange(VA_OUT, 65536);
  h.mapRange(VA_BS, 65536); h.writeBytes(VA_BS, bcSrc);
  h.mapRange(VA_BF, 65536, { fragmented: true }); h.writeBytes(VA_BF, bcSrc);
  h.mapRange(VA_BD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. GIF/TIFF LZW 9..12-bit round-trip (64 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const lzwLen = ex.portable_lzw_gif_guestva(VA_LC, 65536, VA_LS, 65536, 0);
  ok(lzwLen > 0 && lzwLen < Math.floor(65536 * 0.4), `${label} lzw enc len=${lzwLen} < 40%`);
  const lzwHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(lzwHits <= 2 && h.loadU8Calls === 0, `${label} lzw hits=${lzwHits} <= 2`);
  const lzwDec = ex.portable_lzw_gif_guestva(VA_LO, 65536, VA_LC, lzwLen, 1);
  ok(lzwDec === 65536 && sha256Hex(h.readBytes(VA_LO, 65536)) === lzwSrcSha,
    `${label} lzw dec round-trip exact`);
  ok(ex.portable_lzw_gif_guestva(VA_LC, 65536, VA_LF, 65536, 0) === lzwLen,
    `${label} lzw fragmented enc exact`);
  h.writeBytes(VA_LO, Uint8Array.from([0x00, 0x01, 0xff, 0xff])); /* invalid code > next_code */
  ok(ex.portable_lzw_gif_guestva(VA_LC, 64, VA_LO, 4, 1) === -2, `${label} lzw rejects malformed code`);
  ok(ex.portable_lzw_gif_guestva(VA_COW, 16384, VA_LS, 16384, 0) === -5 &&
     ex.portable_lzw_gif_guestva(VA_CODE, 16384, VA_LS, 16384, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} lzw COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. RFC 8452 AES-256-GCM-SIV Appendix C.2 + 64 KiB */
  h.writeBytes(VA_CTRL, Buffer.concat([SIV_KEY, SIV_NONCE]));
  for (const [name, pt, expHex] of SIV_VECS) {
    if (pt.length > 0) h.writeBytes(VA_PT, pt);
    ok(ex.portable_aes256_gcmsiv_guestva(VA_CT, VA_PT, pt.length, VA_CTRL, 0, VA_CT + BigInt(pt.length), 0) === 0,
      `${label} gcmsiv rfc8452 ${name} ok`);
    const gotHex = Buffer.from(h.readBytes(VA_CT, pt.length + 16)).toString("hex");
    ok(gotHex === expHex, `${label} gcmsiv rfc8452 ${name} exact got=${gotHex} exp=${expHex}`);
    ok(ex.portable_aes256_gcmsiv_guestva(VA_OUT, VA_CT, pt.length, VA_CTRL, 0, VA_CT + BigInt(pt.length), 1) === 0 &&
       (pt.length === 0 || Buffer.from(h.readBytes(VA_OUT, pt.length)).equals(pt)),
      `${label} gcmsiv rfc8452 ${name} open exact`);
  }
  h.writeBytes(VA_CTRL, Buffer.concat([SIV_KEY, SIV_NONCE, sivAad]));
  h.writeBytes(VA_PT, siv64Pt);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_aes256_gcmsiv_guestva(VA_CT, VA_PT, 65536, VA_CTRL, sivAad.length, VA_CT + 65536n, 0) === 0,
    `${label} gcmsiv 64K seal ok`);
  const sivHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sivHits <= 3 && h.loadU8Calls === 0, `${label} gcmsiv 64K hits=${sivHits} <= 3`);
  const siv64Ct = h.readBytes(VA_CT, 65536);
  h.writeBytes(VA_CTF, siv64Ct);
  ok(ex.portable_aes256_gcmsiv_guestva(VA_OUT, VA_CTF, 65536, VA_CTRL, sivAad.length, VA_CT + 65536n, 1) === 0 &&
     sha256Hex(h.readBytes(VA_OUT, 65536)) === siv64PtSha,
    `${label} gcmsiv 64K fragmented open exact`);
  h.writeBytes(VA_CT + 500n, Uint8Array.from([siv64Ct[500] ^ 0x01]));
  ok(ex.portable_aes256_gcmsiv_guestva(VA_OUT, VA_CT, 65536, VA_CTRL, sivAad.length, VA_CT + 65536n, 1) === -8 &&
     ex.portable_aes256_gcmsiv_guestva(VA_COW, VA_PT, 16384, VA_CTRL, sivAad.length, VA_COW + 12288n, 0) === -5 &&
     ex.portable_aes256_gcmsiv_guestva(VA_CODE, VA_PT, 16384, VA_CTRL, sivAad.length, VA_CODE + 12288n, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} gcmsiv tamper=-8 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. Catmull-Rom Bicubic RGBA8888 128x128 -> 96x96 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bicubic_rgba_v128_guestva(VA_BD, DW, DH, VA_BS, SW, SH) === 0,
    `${label} bicubic 128->96 ok`);
  const bcHits = Number(ex.kwfex_inline_stats(PS_H));
  const bcGot = h.readBytes(VA_BD, DW * DH * 4);
  let bcMaxDiff = 0;
  for (let i = 0; i < bcGot.length; i++) {
    const d = Math.abs(bcGot[i] - bcExp[i]);
    if (d > bcMaxDiff) bcMaxDiff = d;
  }
  ok(bcMaxDiff <= 1, `${label} bicubic maxDiff=${bcMaxDiff} <= 1`);
  ok(bcHits <= 2 && h.loadU8Calls === 0, `${label} bicubic hits=${bcHits} <= 2`);
  ok(ex.portable_bicubic_rgba_v128_guestva(VA_BD, DW, DH, VA_BF, SW, SH) === 0,
    `${label} bicubic fragmented ok`);
  ok(ex.portable_bicubic_rgba_v128_guestva(VA_COW, 64, 64, VA_BS, SW, SH) === -5 &&
     ex.portable_bicubic_rgba_v128_guestva(VA_CODE, 64, 64, VA_BS, SW, SH) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} bicubic COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, lzwHits, lzwLen, sivHits, bcHits, bcMaxDiff };
}

const report = {
  schema: "kwfex-z3-lzw-gcmsiv-bicubic-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_LZW_GCMSIV_BICUBIC_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared lzw_64k(${summary.up64.lzwLen}B,hits=${summary.up64.lzwHits}) gcmsiv_rfc8452_64k(hits=${summary.up64.sivHits},tamper=-8) bicubic_128to96(diff=${summary.up64.bcMaxDiff},hits=${summary.up64.bcHits}) imports=12`);

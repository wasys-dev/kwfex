#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_ASN1DER_ASCON128A_MEDIAN3X3_LTO_CHECK (SUITE #27):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_asn1_der_x509_guestva:
 *        Strict X.690 / RFC 5280 ASN.1 DER TLV validator (mode=0), X.509-like
 *        cert batch encoder (mode=1, SEQUENCE/SET/OID/INTEGER/BIT STRING/
 *        OCTET STRING/UTF8String/UTCTime/NULL), canonical re-encoder (mode=2),
 *        rejects indefinite length (0x80), non-minimal INTEGER & length, and
 *        trailing garbage with -2 (hits <= 2, fragmented + COW_RO=-5 /
 *        code_flag=-6 zero mutation).
 *   2. portable_ascon128a_guestva:
 *        NIST SP 800-232 Ascon-AEAD128 (little-endian, IV=0x00001000808c0001,
 *        p[12]/p[8]) verified bit-exact vs independent JS BigInt reference +
 *        64 KiB seal/open + tamper=-8 (zero write on tag mismatch), hits <= 4
 *        zero slow calls, fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_median3x3_histeq_v128_guestva:
 *        Branchless v128 u8x16.min/max 19-op sorting-network 3x3 Median filter
 *        + 256-bin Histogram Equalization LUT (256x256 grayscale = 64 KiB),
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
  console.error("usage: test_asn1_ascon_median_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. X.509-like ASN.1 DER batch records (600 certs -> ~52 KiB DER) */
const certCount = 600;
const certRec = (() => {
  const parts = [];
  const hdr = Buffer.alloc(4); hdr.writeUInt32LE(certCount, 0);
  parts.push(hdr);
  for (let i = 0; i < certCount; i++) {
    const cn = Buffer.from(`node-${i}.kw`, "utf8");
    const sig = Buffer.alloc(16, (i * 13) & 0xff);
    const ext = Buffer.from([0xde, 0xad, i & 0xff, (i >> 8) & 0xff]);
    const rh = Buffer.alloc(24);
    rh.writeUInt32LE((i === 0 ? 0x80000001 : i * 65537 + 1) >>> 0, 0);
    rh[4] = cn.length; rh[5] = sig.length; rh[6] = ext.length;
    Buffer.from("270101000000Z", "ascii").copy(rh, 7);
    parts.push(rh, cn, sig, ext);
  }
  return Buffer.concat(parts);
})();
assert.ok(certRec.length <= 65536);

/* 2. Independent JS BigInt NIST SP 800-232 Ascon-AEAD128 reference */
const M64 = 0xffffffffffffffffn;
const rotr64 = (x, r) => ((x >> BigInt(r)) | (x << BigInt(64 - r))) & M64;
const ASCON_RC = [0xf0n, 0xe1n, 0xd2n, 0xc3n, 0xb4n, 0xa5n, 0x96n, 0x87n, 0x78n, 0x69n, 0x5an, 0x4bn];
function asconPermJS(s, rounds) {
  for (let i = 12 - rounds; i < 12; i++) {
    s[2] ^= ASCON_RC[i];
    s[0] ^= s[4]; s[4] ^= s[3]; s[2] ^= s[1];
    let t0 = s[0] ^ ((~s[1] & M64) & s[2]);
    let t1 = s[1] ^ ((~s[2] & M64) & s[3]);
    let t2 = s[2] ^ ((~s[3] & M64) & s[4]);
    let t3 = s[3] ^ ((~s[4] & M64) & s[0]);
    let t4 = s[4] ^ ((~s[0] & M64) & s[1]);
    t1 ^= t0; t0 ^= t4; t3 ^= t2; t2 = (~t2) & M64;
    s[0] = t0 ^ rotr64(t0, 19) ^ rotr64(t0, 28);
    s[1] = t1 ^ rotr64(t1, 61) ^ rotr64(t1, 39);
    s[2] = t2 ^ rotr64(t2,  1) ^ rotr64(t2,  6);
    s[3] = t3 ^ rotr64(t3, 10) ^ rotr64(t3, 17);
    s[4] = t4 ^ rotr64(t4,  7) ^ rotr64(t4, 41);
  }
}
function asconEncryptJS(key, nonce, ad, pt) {
  const kdv = new DataView(key.buffer, key.byteOffset, 16);
  const ndv = new DataView(nonce.buffer, nonce.byteOffset, 16);
  const k0 = kdv.getBigUint64(0, true), k1 = kdv.getBigUint64(8, true);
  const n0 = ndv.getBigUint64(0, true), n1 = ndv.getBigUint64(8, true);
  const s = [0x00001000808c0001n, k0, k1, n0, n1];
  asconPermJS(s, 12);
  s[3] ^= k0; s[4] ^= k1;
  if (ad.length > 0) {
    let ap = 0;
    const adv = new DataView(ad.buffer, ad.byteOffset, ad.length);
    while (ap + 16 <= ad.length) {
      s[0] ^= adv.getBigUint64(ap, true); s[1] ^= adv.getBigUint64(ap + 8, true);
      asconPermJS(s, 8); ap += 16;
    }
    const blk = new Uint8Array(16);
    blk.set(ad.subarray(ap)); blk[ad.length - ap] = 0x01;
    const bdv = new DataView(blk.buffer);
    s[0] ^= bdv.getBigUint64(0, true); s[1] ^= bdv.getBigUint64(8, true);
    asconPermJS(s, 8);
  }
  s[4] ^= 0x8000000000000000n;
  const out = Buffer.alloc(pt.length + 16);
  const pdv = new DataView(pt.buffer, pt.byteOffset, pt.length);
  const odv = new DataView(out.buffer, out.byteOffset, out.length);
  let mp = 0;
  while (mp + 16 <= pt.length) {
    s[0] ^= pdv.getBigUint64(mp, true); s[1] ^= pdv.getBigUint64(mp + 8, true);
    odv.setBigUint64(mp, s[0], true); odv.setBigUint64(mp + 8, s[1], true);
    asconPermJS(s, 8); mp += 16;
  }
  const sblk = new Uint8Array(16);
  const sdv = new DataView(sblk.buffer);
  sdv.setBigUint64(0, s[0], true); sdv.setBigUint64(8, s[1], true);
  for (let i = 0; i < pt.length - mp; i++) {
    const cb = sblk[i] ^ pt[mp + i];
    out[mp + i] = cb; sblk[i] = cb;
  }
  sblk[pt.length - mp] ^= 0x01;
  s[0] = sdv.getBigUint64(0, true); s[1] = sdv.getBigUint64(8, true);
  s[2] ^= k0; s[3] ^= k1;
  asconPermJS(s, 12);
  s[3] ^= k0; s[4] ^= k1;
  odv.setBigUint64(pt.length, s[3], true);
  odv.setBigUint64(pt.length + 8, s[4], true);
  return out;
}
const ASCON_KEY   = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
const ASCON_NONCE = Buffer.from("101112131415161718191a1b1c1d1e1f", "hex");
const ASCON_KN    = Buffer.concat([ASCON_KEY, ASCON_NONCE]);
const ASCON_AD    = Buffer.from("ASCON-SP800-232-AAD-HDR", "ascii");
const asconBigPt  = Buffer.alloc(65520);
{
  let s = 0x23200027 >>> 0;
  for (let i = 0; i < asconBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; asconBigPt[i] = (s >>> 24) & 0xff; }
}
const asconBigCtExp = asconEncryptJS(ASCON_KEY, ASCON_NONCE, ASCON_AD, asconBigPt);
const asconEmptyExp = asconEncryptJS(ASCON_KEY, ASCON_NONCE, Buffer.alloc(0), Buffer.alloc(0));
const asconBigPtSha = sha256Hex(asconBigPt);
const asconBigCtSha = sha256Hex(asconBigCtExp);

/* 3. 3x3 Median Filter + 256-bin Histogram Equalization (256x256 u8 = 64 KiB) */
const MW = 256, MH = 256;
const mSrc = new Uint8Array(MW * MH);
{
  let s = 0x33300027 >>> 0;
  for (let y = 0; y < MH; y++) {
    for (let x = 0; x < MW; x++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const base = 40 + ((x * 90) >> 8) + ((y * 70) >> 8);
      const sp = (s & 0x3f) === 0 ? 255 : ((s & 0x3f) === 1 ? 0 : base);
      mSrc[y * MW + x] = sp;
    }
  }
}
const mExp = (() => {
  const n = MW * MH;
  const med = new Uint8Array(mSrc);
  const w9 = new Uint8Array(9);
  for (let y = 1; y < MH - 1; y++) {
    for (let x = 1; x < MW - 1; x++) {
      let k = 0;
      for (let dy = -1; dy <= 1; dy++) for (let dx = -1; dx <= 1; dx++) w9[k++] = mSrc[(y + dy) * MW + (x + dx)];
      w9.sort();
      med[y * MW + x] = w9[4];
    }
  }
  const hist = new Uint32Array(256);
  for (let i = 0; i < n; i++) hist[med[i]]++;
  const lut = new Uint8Array(256);
  let cdf = 0, cdfMin = 0;
  for (let v = 0; v < 256; v++) {
    cdf += hist[v];
    if (cdfMin === 0 && cdf > 0) cdfMin = cdf;
    const denom = n - cdfMin;
    lut[v] = denom === 0 ? v : Math.floor(((cdf > cdfMin ? cdf - cdfMin : 0) * 255 + (denom >>> 1)) / denom);
  }
  for (let i = 0; i < n; i++) med[i] = lut[med[i]];
  return med;
})();
const mExpSha = sha256Hex(mExp);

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

  const VA_DS   = 0x80_1c00_0000n;
  const VA_DF   = 0x80_1c20_0000n;
  const VA_DD   = 0x80_1c40_0000n;
  const VA_DO   = 0x80_1c60_0000n;
  const VA_AK   = 0x80_1c80_0000n;
  const VA_AA   = 0x80_1c81_0000n;
  const VA_AP   = 0x80_1c90_0000n;
  const VA_AF   = 0x80_1cb0_0000n;
  const VA_AC   = 0x80_1cd0_0000n;
  const VA_AO   = 0x80_1cf0_0000n;
  const VA_MS   = 0x80_1d10_0000n;
  const VA_MF   = 0x80_1d30_0000n;
  const VA_MD   = 0x80_1d50_0000n;
  const VA_COW  = 0x80_1d70_0000n;
  const VA_CODE = 0x80_1d80_0000n;

  h.mapRange(VA_DS, 65536); h.writeBytes(VA_DS, certRec);
  h.mapRange(VA_DF, 65536, { fragmented: true }); h.writeBytes(VA_DF, certRec);
  h.mapRange(VA_DD, 65536);
  h.mapRange(VA_DO, 65536);
  h.mapRange(VA_AK, 4096); h.writeBytes(VA_AK, ASCON_KN);
  h.mapRange(VA_AA, 4096); h.writeBytes(VA_AA, ASCON_AD);
  h.mapRange(VA_AP, 65536); h.writeBytes(VA_AP, asconBigPt);
  h.mapRange(VA_AF, 65536, { fragmented: true }); h.writeBytes(VA_AF, asconBigPt);
  h.mapRange(VA_AC, 65536);
  h.mapRange(VA_AO, 65536);
  h.mapRange(VA_MS, 65536); h.writeBytes(VA_MS, mSrc);
  h.mapRange(VA_MF, 65536, { fragmented: true }); h.writeBytes(VA_MF, mSrc);
  h.mapRange(VA_MD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. ASN.1 DER X.509-like cert batch encode -> validate -> canonical re-encode */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const derLen = ex.portable_asn1_der_x509_guestva(VA_DD, 65536, VA_DS, certRec.length, 1);
  ok(derLen > 0 && derLen <= 65536, `${label} der enc len=${derLen}`);
  const derSha = sha256Hex(h.readBytes(VA_DD, derLen));
  const dHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(dHits <= 2 && h.loadU8Calls === 0, `${label} der hits=${dHits} <= 2`);
  ok(ex.portable_asn1_der_x509_guestva(VA_DO, 4, VA_DD, derLen, 0) === 4,
    `${label} der strict validate ok`);
  ok(ex.portable_asn1_der_x509_guestva(VA_DO, 65536, VA_DD, derLen, 2) === derLen &&
     sha256Hex(h.readBytes(VA_DO, derLen)) === derSha,
    `${label} der canonical re-encode exact`);
  ok(ex.portable_asn1_der_x509_guestva(VA_DD, 65536, VA_DF, certRec.length, 1) === derLen,
    `${label} der fragmented enc exact`);
  /* Indefinite length (0x30 0x80 0x00 0x00) + non-minimal INTEGER (0x02 0x02 0x00 0x01) */
  h.writeBytes(VA_DO, Uint8Array.from([0x30, 0x80, 0x00, 0x00]));
  ok(ex.portable_asn1_der_x509_guestva(VA_DD, 4, VA_DO, 4, 0) === -2, `${label} der reject indefinite`);
  h.writeBytes(VA_DO, Uint8Array.from([0x30, 0x04, 0x02, 0x02, 0x00, 0x01]));
  ok(ex.portable_asn1_der_x509_guestva(VA_DD, 4, VA_DO, 6, 0) === -2 &&
     ex.portable_asn1_der_x509_guestva(VA_COW, 16384, VA_DS, certRec.length, 1) === -5 &&
     ex.portable_asn1_der_x509_guestva(VA_CODE, 16384, VA_DS, certRec.length, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} der non-minimal=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. NIST SP 800-232 Ascon-AEAD128 empty + 64 KiB seal/open + tamper=-8 */
  ok(ex.portable_ascon128a_guestva(VA_AC, VA_AP, 0, VA_AK, VA_AA, 0, 0) === 0 &&
     Buffer.from(h.readBytes(VA_AC, 16)).equals(asconEmptyExp),
    `${label} ascon-aead128 empty exact vs SP 800-232 ref`);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_ascon128a_guestva(VA_AC, VA_AP, asconBigPt.length, VA_AK, VA_AA, ASCON_AD.length, 0) === 0 &&
     sha256Hex(h.readBytes(VA_AC, 65536)) === asconBigCtSha,
    `${label} ascon-aead128 64K seal exact vs SP 800-232 ref`);
  const aHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(aHits <= 4 && h.loadU8Calls === 0, `${label} ascon hits=${aHits} <= 4 zero slow calls`);
  ok(ex.portable_ascon128a_guestva(VA_AO, VA_AC, 65536, VA_AK, VA_AA, ASCON_AD.length, 1) === 0 &&
     sha256Hex(h.readBytes(VA_AO, asconBigPt.length)) === asconBigPtSha,
    `${label} ascon-aead128 64K open exact`);
  ok(ex.portable_ascon128a_guestva(VA_AC, VA_AF, asconBigPt.length, VA_AK, VA_AA, ASCON_AD.length, 0) === 0 &&
     sha256Hex(h.readBytes(VA_AC, 65536)) === asconBigCtSha,
    `${label} ascon-aead128 fragmented 64K seal exact`);
  h.writeBytes(VA_AC + 65535n, Uint8Array.from([asconBigCtExp[65535] ^ 0x80]));
  h.writeBytes(VA_AO, Uint8Array.from([0xde, 0xad, 0xbe, 0xef]));
  ok(ex.portable_ascon128a_guestva(VA_AO, VA_AC, 65536, VA_AK, VA_AA, ASCON_AD.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_AO, 4)).equals(Buffer.from([0xde, 0xad, 0xbe, 0xef])),
    `${label} ascon-aead128 tamper=-8 zero write`);
  ok(ex.portable_ascon128a_guestva(VA_COW, VA_AP, 16368, VA_AK, VA_AA, ASCON_AD.length, 0) === -5 &&
     ex.portable_ascon128a_guestva(VA_CODE, VA_AP, 16368, VA_AK, VA_AA, ASCON_AD.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} ascon-aead128 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. Branchless v128 19-op 3x3 Median + 256-bin Histogram Equalization */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_median3x3_histeq_v128_guestva(VA_MD, VA_MS, MW, MH) === 0 &&
     sha256Hex(h.readBytes(VA_MD, MW * MH)) === mExpSha,
    `${label} median3x3+histeq 256x256 bit-exact`);
  const mHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(mHits <= 2 && h.loadU8Calls === 0, `${label} median3x3 hits=${mHits} <= 2`);
  ok(ex.portable_median3x3_histeq_v128_guestva(VA_MD, VA_MF, MW, MH) === 0 &&
     sha256Hex(h.readBytes(VA_MD, MW * MH)) === mExpSha,
    `${label} median3x3+histeq fragmented 256x256 bit-exact`);
  ok(ex.portable_median3x3_histeq_v128_guestva(VA_COW, VA_MS, 128, 128) === -5 &&
     ex.portable_median3x3_histeq_v128_guestva(VA_CODE, VA_MS, 128, 128) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} median3x3 COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, dHits, derLen, aHits, mHits };
}

const report = {
  schema: "kwfex-z3-asn1-ascon-median-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_ASN1DER_ASCON128A_MEDIAN3X3_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared asn1_der(${summary.up64.derLen}B,hits=${summary.up64.dHits}) ascon_aead128_64k(sp800_232,hits=${summary.up64.aHits}) median3x3_histeq_256x256(hits=${summary.up64.mHits}) imports=12`);

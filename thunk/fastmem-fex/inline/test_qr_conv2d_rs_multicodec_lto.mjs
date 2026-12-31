#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_QR_CONV2D_ECC_RS_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_rs255_223_guestva:
 *        Reed-Solomon RS(255,223) GF(2^8) (poly 0x11d, FCR=0, t=16) encoder +
 *        Berlekamp-Massey/Chien/Forney decoder over 256 codewords (65,280 B),
 *        corrects 1..16 byte random & burst errors, rejects 17-error cw (-8),
 *        hits <= 2 contig & 100% fragmented PFNs, COW_RO=-5/code_flag=-6.
 *   2. portable_conv2d_gauss5_64k_v128_guestva:
 *        Separable 5x5 Gaussian blur [1,4,6,4,1]/16 over 128x128 RGBA8888
 *        (64 KiB GuestVA, v128 SIMD), bit-exact vs scalar JS ref, hits <= 2
 *        contig & 100% fragmented PFNs, COW_RO=-5/code_flag=-6.
 *   3. portable_multicodec_guestva:
 *        RFC 4648 Base32 (0/1) + Ascii85 incl. 'z' shorthand (2/3) + RFC 3986
 *        URL percent-codec (4/5) streaming over 64 KiB GuestVA, bit-exact vs
 *        JS ref, rejects invalid inputs (-2), hits <= 2 contig & fragmented,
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
  console.error("usage: test_qr_conv2d_rs_multicodec_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. Reed-Solomon RS(255,223) GF(2^8) reference encoder + corruption */
const RS_N = 256;
const rsExp = new Uint8Array(512), rsLog = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    rsExp[i] = x; rsLog[x] = i;
    x <<= 1; if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) rsExp[i] = rsExp[i - 255];
}
const rsMul = (a, b) => (a && b ? rsExp[rsLog[a] + rsLog[b]] : 0);
const rsGen = new Uint8Array(33); rsGen[32] = 1;
for (let i = 0; i < 32; i++) {
  const r = rsExp[i];
  for (let j = 0; j < 32; j++) rsGen[j] = rsGen[j + 1] ^ rsMul(rsGen[j], r);
  rsGen[32] = rsMul(rsGen[32], r);
}
const rsData = new Uint8Array(RS_N * 223);
const rsClean = new Uint8Array(RS_N * 255);
const rsCorrupt = new Uint8Array(RS_N * 255);
let rsTotalErrs = 0;
{
  let s = 0x25522300 >>> 0;
  for (let i = 0; i < rsData.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; rsData[i] = (s >>> 24) & 0xff; }
  for (let c = 0; c < RS_N; c++) {
    const rem = new Uint8Array(32);
    for (let i = 0; i < 223; i++) {
      const b = rsData[c * 223 + i];
      rsClean[c * 255 + i] = b;
      const fb = b ^ rem[0];
      for (let j = 0; j < 31; j++) rem[j] = rem[j + 1] ^ rsMul(fb, rsGen[j + 1]);
      rem[31] = rsMul(fb, rsGen[32]);
    }
    rsClean.set(rem, c * 255 + 223);
    rsCorrupt.set(rsClean.subarray(c * 255, (c + 1) * 255), c * 255);
    /* Inject 1..16 byte errors (mix burst & scattered across data + parity) */
    const nErr = (c % 16) + 1;
    if (c % 2 === 0) {
      const start = (c * 13) % (255 - nErr);
      for (let k = 0; k < nErr; k++) rsCorrupt[c * 255 + start + k] ^= ((k * 37 + c + 1) & 0xff) || 1;
    } else {
      for (let k = 0; k < nErr; k++) rsCorrupt[c * 255 + ((k * 15 + c) % 255)] ^= ((k * 73 + 19) & 0xff) || 1;
    }
    rsTotalErrs += nErr;
  }
}
const rsCleanSha = sha256Hex(rsClean);
const rsBad17 = new Uint8Array(rsClean.subarray(0, 255));
for (let k = 0; k < 17; k++) rsBad17[k * 14] ^= 0x55;

/* 2. Separable 5x5 Gaussian blur 128x128 RGBA8888 (64 KiB) */
const G_W = 128, G_H = 128;
const gSrc = new Uint8Array(G_W * G_H * 4);
{
  let s = 0x6a055202 >>> 0;
  for (let i = 0; i < gSrc.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; gSrc[i] = (s >>> 24) & 0xff; }
}
const gExpSha = (() => {
  const rb = G_W * 4;
  const tmp = new Uint8Array(G_W * G_H * 4);
  const out = new Uint8Array(G_W * G_H * 4);
  const cl = (v, hi) => (v < 0 ? 0 : v > hi ? hi : v);
  for (let y = 0; y < G_H; y++) {
    for (let x = 0; x < G_W; x++) {
      for (let ch = 0; ch < 4; ch++) {
        const s = gSrc[y * rb + cl(x - 2, G_W - 1) * 4 + ch]
                + 4 * gSrc[y * rb + cl(x - 1, G_W - 1) * 4 + ch]
                + 6 * gSrc[y * rb + x * 4 + ch]
                + 4 * gSrc[y * rb + cl(x + 1, G_W - 1) * 4 + ch]
                + gSrc[y * rb + cl(x + 2, G_W - 1) * 4 + ch] + 8;
        tmp[y * rb + x * 4 + ch] = s >>> 4;
      }
    }
  }
  for (let y = 0; y < G_H; y++) {
    for (let i = 0; i < rb; i++) {
      const s = tmp[cl(y - 2, G_H - 1) * rb + i]
              + 4 * tmp[cl(y - 1, G_H - 1) * rb + i]
              + 6 * tmp[y * rb + i]
              + 4 * tmp[cl(y + 1, G_H - 1) * rb + i]
              + tmp[cl(y + 2, G_H - 1) * rb + i] + 8;
      out[y * rb + i] = s >>> 4;
    }
  }
  return sha256Hex(out);
})();

/* 3. Base32 + Ascii85 + URL percent-codec reference */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function refB32Enc(buf) {
  const out = [];
  for (let i = 0; i < buf.length; i += 5) {
    const rem = buf.length - i;
    let v = 0n;
    for (let k = 0; k < 5; k++) v = (v << 8n) | BigInt(k < rem ? buf[i + k] : 0);
    const chars = rem >= 5 ? 8 : (rem === 4 ? 7 : (rem === 3 ? 5 : (rem === 2 ? 4 : 2)));
    for (let k = 0; k < 8; k++) out.push(k < chars ? B32.charCodeAt(Number((v >> BigInt(35 - k * 5)) & 31n)) : 61);
  }
  return Uint8Array.from(out);
}
function refA85Enc(buf) {
  const out = [];
  for (let i = 0; i < buf.length; i += 4) {
    const take = Math.min(4, buf.length - i);
    let v = 0;
    for (let k = 0; k < 4; k++) v = (v * 256) + (k < take ? buf[i + k] : 0);
    if (take === 4 && v === 0) { out.push(122); continue; }
    const enc = new Array(5);
    for (let k = 4; k >= 0; k--) { enc[k] = (v % 85) + 33; v = Math.floor(v / 85); }
    for (let k = 0; k < (take === 4 ? 5 : take + 1); k++) out.push(enc[k]);
  }
  return Uint8Array.from(out);
}
function refUrlEnc(buf) {
  const HEX = "0123456789ABCDEF";
  const out = [];
  for (const c of buf) {
    const unres = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 45 || c === 95 || c === 46 || c === 126;
    if (unres) out.push(c);
    else out.push(37, HEX.charCodeAt(c >> 4), HEX.charCodeAt(c & 15));
  }
  return Uint8Array.from(out);
}
const b32Raw = new Uint8Array(38403);
const a85Raw = new Uint8Array(49154);
const urlRaw = new Uint8Array(21000);
{
  let s = 0xb32a8500 >>> 0;
  for (let i = 0; i < b32Raw.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; b32Raw[i] = (s >>> 24) & 0xff; }
  for (let i = 0; i < a85Raw.length; i++) {
    if (((i >> 2) & 15) === 0 && i + 4 <= a85Raw.length) { a85Raw[i] = 0; }
    else { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; a85Raw[i] = (s >>> 24) & 0xff; }
  }
  for (let i = 0; i < urlRaw.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; urlRaw[i] = (s >>> 24) & 0xff; }
}
const b32EncExp = refB32Enc(b32Raw);
const a85EncExp = refA85Enc(a85Raw);
const urlEncExp = refUrlEnc(urlRaw);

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

  const VA_RS_S  = 0x80_0800_0000n;
  const VA_RS_F  = 0x80_0820_0000n;
  const VA_RS_D  = 0x80_0840_0000n;
  const VA_GS    = 0x80_0860_0000n;
  const VA_GF    = 0x80_0880_0000n;
  const VA_GD    = 0x80_08a0_0000n;
  const VA_MS    = 0x80_08c0_0000n;
  const VA_MF    = 0x80_08e0_0000n;
  const VA_MD    = 0x80_0900_0000n;
  const VA_M2    = 0x80_0920_0000n;
  const VA_COW   = 0x80_0940_0000n;
  const VA_CODE  = 0x80_0950_0000n;

  h.mapRange(VA_RS_S, 65536);
  h.mapRange(VA_RS_F, 65536, { fragmented: true });
  h.mapRange(VA_RS_D, 65536);
  h.mapRange(VA_GS, 65536); h.writeBytes(VA_GS, gSrc);
  h.mapRange(VA_GF, 65536, { fragmented: true }); h.writeBytes(VA_GF, gSrc);
  h.mapRange(VA_GD, 65536);
  h.mapRange(VA_MS, 65536);
  h.mapRange(VA_MF, 65536, { fragmented: true });
  h.mapRange(VA_MD, 65536);
  h.mapRange(VA_M2, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. Reed-Solomon RS(255,223) 256 codewords (65,280 B) */
  h.writeBytes(VA_RS_S, rsData);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_rs255_223_guestva(VA_RS_D, VA_RS_S, RS_N, 0) === 0 &&
     sha256Hex(h.readBytes(VA_RS_D, RS_N * 255)) === rsCleanSha,
    `${label} rs255_223 encode 256 cw exact`);
  const rsHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(rsHits <= 2 && h.loadU8Calls === 0, `${label} rs255_223 encode hits=${rsHits} <= 2`);
  h.writeBytes(VA_RS_S, rsCorrupt);
  h.writeBytes(VA_RS_F, rsCorrupt);
  ok(ex.portable_rs255_223_guestva(VA_RS_D, VA_RS_S, RS_N, 1) === rsTotalErrs &&
     sha256Hex(h.readBytes(VA_RS_D, RS_N * 255)) === rsCleanSha,
    `${label} rs255_223 decode corrected ${rsTotalErrs} errors across 256 cw exact`);
  ok(ex.portable_rs255_223_guestva(VA_RS_D, VA_RS_F, RS_N, 1) === rsTotalErrs &&
     sha256Hex(h.readBytes(VA_RS_D, RS_N * 255)) === rsCleanSha,
    `${label} rs255_223 decode fragmented exact`);
  h.writeBytes(VA_RS_S, rsBad17);
  ok(ex.portable_rs255_223_guestva(VA_RS_D, VA_RS_S, 1, 1) === -8 &&
     ex.portable_rs255_223_guestva(VA_COW, VA_RS_F, 64, 1) === -5 &&
     ex.portable_rs255_223_guestva(VA_CODE, VA_RS_F, 64, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} rs255_223 uncorrectable=-8 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Separable 5x5 Gaussian blur 128x128 RGBA8888 (64 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_conv2d_gauss5_64k_v128_guestva(VA_GD, VA_GS, G_W, G_H) === 0 &&
     sha256Hex(h.readBytes(VA_GD, 65536)) === gExpSha,
    `${label} gauss5 128x128 RGBA exact`);
  const gHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(gHits <= 2 && h.loadU8Calls === 0, `${label} gauss5 hits=${gHits} <= 2`);
  ok(ex.portable_conv2d_gauss5_64k_v128_guestva(VA_GD, VA_GF, G_W, G_H) === 0 &&
     sha256Hex(h.readBytes(VA_GD, 65536)) === gExpSha,
    `${label} gauss5 fragmented exact`);
  ok(ex.portable_conv2d_gauss5_64k_v128_guestva(VA_COW, VA_GS, 128, 32) === -5 &&
     ex.portable_conv2d_gauss5_64k_v128_guestva(VA_CODE, VA_GS, 128, 32) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} gauss5 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. Base32 + Ascii85 + URL percent-codec */
  let mcHits = 0;
  for (const [name, raw, encExp, em, dm] of [
    ["base32", b32Raw, b32EncExp, 0, 1],
    ["ascii85", a85Raw, a85EncExp, 2, 3],
    ["url", urlRaw, urlEncExp, 4, 5],
  ]) {
    h.writeBytes(VA_MS, raw);
    h.writeBytes(VA_MF, raw);
    h.loadU8Calls = 0;
    ex.kwfex_inline_reset_stats();
    const el = ex.portable_multicodec_guestva(VA_MD, 65536, VA_MS, raw.length, em);
    ok(el === encExp.length && sha256Hex(h.readBytes(VA_MD, el)) === sha256Hex(encExp),
      `${label} ${name} enc len=${el} exact`);
    mcHits = Math.max(mcHits, Number(ex.kwfex_inline_stats(PS_H)));
    const dl = ex.portable_multicodec_guestva(VA_M2, 65536, VA_MD, el, dm);
    ok(dl === raw.length && sha256Hex(h.readBytes(VA_M2, dl)) === sha256Hex(raw),
      `${label} ${name} dec round-trip exact`);
    ok(ex.portable_multicodec_guestva(VA_MD, 65536, VA_MF, raw.length, em) === encExp.length,
      `${label} ${name} fragmented enc ok`);
  }
  ok(mcHits <= 2 && h.loadU8Calls === 0, `${label} multicodec hits=${mcHits} <= 2`);
  h.writeBytes(VA_MS, Buffer.from("!!!!")); /* ok */
  h.writeBytes(VA_MS, Buffer.from("bad!bad!"));
  ok(ex.portable_multicodec_guestva(VA_MD, 64, VA_MS, 8, 1) === -2, `${label} base32 rejects invalid`);
  h.writeBytes(VA_MS, Buffer.from("zzzzzzzzzzzzzzzz"));
  h.writeBytes(VA_MS, Buffer.from('s8W-"'));
  ok(ex.portable_multicodec_guestva(VA_MD, 64, VA_MS, 5, 3) === -2, `${label} ascii85 rejects overflow`);
  h.writeBytes(VA_MS, Buffer.from("%ZZ"));
  ok(ex.portable_multicodec_guestva(VA_MD, 64, VA_MS, 3, 5) === -2, `${label} url rejects bad hex`);
  ok(ex.portable_multicodec_guestva(VA_COW, 16384, VA_MS, 3, 4) === -5 &&
     ex.portable_multicodec_guestva(VA_CODE, 16384, VA_MS, 3, 4) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} multicodec COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, rsHits, rsTotalErrs, gHits, mcHits };
}

const report = {
  schema: "kwfex-z3-qr-conv2d-rs-multicodec-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_QR_CONV2D_ECC_RS_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared rs255_223(256cw,${rsTotalErrs}errs,hits=${summary.up64.rsHits}) gauss5_64k(hits=${summary.up64.gHits}) multicodec(b32+a85+url,hits=${summary.up64.mcHits}) imports=12`);

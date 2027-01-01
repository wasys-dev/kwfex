#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_YUV420_SNAPPY_SHA512_LTO_CHECK:
 *   1. 3-Plane YUV420P -> RGBA8888 BT.709 Q5 v128 SIMD
 *      (portable_yuv420_to_rgba_v128_guestva):
 *        256x256 (Y=64 KiB, U=16 KiB, V=16 KiB, RGBA=256 KiB / 64 pages) +
 *        odd-multiple-of-2 34x18 frame, 0 extract_lane/replace_lane,
 *        bit-exact SHA-256 parity vs JS reference, COW_RO=-5 / code_flag=-6!
 *   2. Snappy Block Decompressor + Fused Masked CRC32C LTO Pipeline
 *      (portable_snappy_crc32c_lto_guestva):
 *        Decodes varint + literal + tag 1/2/4-byte copies (including
 *        overlapping off=1,2,4 RLE and cross-page back-references) into 64 KiB
 *        GuestVA output, fused masked Castagnoli CRC32C exact vs JS oracle,
 *        corrupt/truncated/bad-offset streams -> -8, COW_RO=-5 / code_flag=-6!
 *   3. FIPS 180-4 SHA-512 Direct on GuestVA (portable_sha512_guestva):
 *        Cross-checked bit-for-bit against node:crypto.createHash('sha512') on
 *        empty, 111 B, 112 B, 128 B padding boundary edges, and 64 KiB
 *        multi-page GuestVA, plus COW_RO=-5 / code_flag=-6 zero mutation!
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_yuv420_snappy_sha512_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");
const sha512Hex = (buf) => createHash("sha512").update(buf).digest("hex");

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 128n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 128, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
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
  mapRange(va, len, { lastPageFault = null, fillByte = 0 } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const dv = this.dv();
    const b = this.bytes();
    const startOff = this.nextFrame;
    this.nextFrame += BigInt(nPages * 4096);
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const off = startOff + BigInt(i * 4096);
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

/* --- 1. YUV420P -> RGBA8888 BT.709 Q5 JS Reference --- */
function refYuv420(yBuf, uBuf, vBuf, w, h) {
  const out = new Uint8Array(w * h * 4);
  const uvW = w >> 1;
  const cl = (x) => (x < 0 ? 0 : (x > 255 ? 255 : x));
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const C = yBuf[y * w + x] - 16;
      const D = uBuf[(y >> 1) * uvW + (x >> 1)] - 128;
      const E = vBuf[(y >> 1) * uvW + (x >> 1)] - 128;
      const yt = 37 * C + 16;
      const idx = (y * w + x) * 4;
      out[idx + 0] = cl((yt + 57 * E) >> 5);
      out[idx + 1] = cl((yt - 7 * D - 17 * E) >> 5);
      out[idx + 2] = cl((yt + 68 * D) >> 5);
      out[idx + 3] = 255;
    }
  }
  return out;
}

const YW = 256, YH = 256;
const y256 = new Uint8Array(YW * YH);
const u256 = new Uint8Array((YW >> 1) * (YH >> 1));
const v256 = new Uint8Array((YW >> 1) * (YH >> 1));
{
  let s = 0x51a2b3c4 >>> 0;
  for (let i = 0; i < y256.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; y256[i] = (s >>> 24) & 0xff; }
  for (let i = 0; i < u256.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; u256[i] = (s >>> 24) & 0xff; }
  for (let i = 0; i < v256.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; v256[i] = (s >>> 24) & 0xff; }
}
const expYuv256Sha = sha256Hex(refYuv420(y256, u256, v256, YW, YH));
const expYuv34Sha = sha256Hex(refYuv420(y256.subarray(0, 34 * 18), u256.subarray(0, 17 * 9), v256.subarray(0, 17 * 9), 34, 18));

/* --- 2. Snappy Block Encoder + Masked Castagnoli CRC32C Reference --- */
function crc32cMasked(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let b = 0; b < 8; b++) c = (c & 1) ? ((c >>> 1) ^ 0x82f63b78) : (c >>> 1);
  }
  const rawC = (~c) >>> 0;
  return (((rawC >>> 15) | (rawC << 17)) + 0xa282ead8) >>> 0;
}

function encodeSnappyBlock() {
  const plain = [];
  const enc = [];
  const pushVarint = (n) => { while (n >= 0x80) { enc.push((n & 0x7f) | 0x80); n >>>= 7; } enc.push(n); };
  const emitLit = (bytes) => {
    const L = bytes.length;
    if (L <= 60) enc.push(((L - 1) << 2) | 0);
    else if (L <= 256) { enc.push((60 << 2) | 0, L - 1); }
    else { enc.push((61 << 2) | 0, (L - 1) & 0xff, ((L - 1) >>> 8) & 0xff); }
    for (const b of bytes) { enc.push(b); plain.push(b); }
  };
  const emitCopy1 = (len, off) => {
    enc.push((((off >>> 8) & 7) << 5) | ((len - 4) << 2) | 1, off & 0xff);
    for (let i = 0; i < len; i++) plain.push(plain[plain.length - off]);
  };
  const emitCopy2 = (len, off) => {
    enc.push(((len - 1) << 2) | 2, off & 0xff, (off >>> 8) & 0xff);
    for (let i = 0; i < len; i++) plain.push(plain[plain.length - off]);
  };
  const emitCopy4 = (len, off) => {
    enc.push(((len - 1) << 2) | 3, off & 0xff, (off >>> 8) & 0xff, (off >>> 16) & 0xff, (off >>> 24) & 0xff);
    for (let i = 0; i < len; i++) plain.push(plain[plain.length - off]);
  };
  /* Reserve 3 bytes for varint(65536) = [0x80, 0x80, 0x04] */
  const hdr = [];
  let v = 65536;
  while (v >= 0x80) { hdr.push((v & 0x7f) | 0x80); v >>>= 7; }
  hdr.push(v);

  /* Seed 300B literal (exercises 2-byte literal length code 61) */
  const seed = [];
  for (let i = 0; i < 300; i++) seed.push((i * 17 + 0x31) & 0xff);
  emitLit(seed);
  /* Overlapping RLE off=1, off=2, off=4 */
  emitCopy1(11, 1);
  emitCopy2(48, 2);
  emitCopy2(64, 4);
  /* Cross-page copies up to exact 65,536 B using tag 1, 2, and 4 */
  while (plain.length < 65536) {
    const rem = 65536 - plain.length;
    if (rem <= 60) {
      const tail = [];
      for (let i = 0; i < rem; i++) tail.push((i ^ 0x5a) & 0xff);
      emitLit(tail);
    } else if (plain.length > 5000 && (plain.length % 3 === 0)) {
      emitCopy4(Math.min(64, rem), 4213); /* cross-page copy with 4-byte offset! */
    } else if (plain.length > 1200 && (plain.length % 2 === 0)) {
      emitCopy2(Math.min(60, rem), 1031);
    } else {
      emitCopy1(Math.min(10, rem), 37);
    }
  }
  const plainU8 = Uint8Array.from(plain);
  const compU8 = Uint8Array.from([...hdr, ...enc]);
  return { plainU8, compU8, maskedCrc: crc32cMasked(plainU8) };
}
const snappy = encodeSnappyBlock();
const expSnappySha = sha256Hex(snappy.plainU8);
const snappyTrunc = snappy.compU8.subarray(0, snappy.compU8.length - 10);
const snappyBadOff = Uint8Array.from([4, (3 << 2) | 1, 200]); /* offset 200 > dst_pos=0 -> -8 */

/* --- 3. FIPS 180-4 SHA-512 Test Vectors --- */
const sha512Buf64k = new Uint8Array(65536);
for (let i = 0; i < 65536; i++) sha512Buf64k[i] = ((i * 73 + 19) ^ (i >> 6)) & 0xff;
const sha512Cases = [
  ["empty", new Uint8Array(0)],
  ["111B", sha512Buf64k.subarray(0, 111)],
  ["112B", sha512Buf64k.subarray(0, 112)],
  ["128B", sha512Buf64k.subarray(0, 128)],
  ["64KiB", sha512Buf64k],
].map(([name, buf]) => [name, buf, sha512Hex(buf)]);

const VA_YUV_Y     = 0x80_0100_0000n;
const VA_YUV_U     = 0x80_0110_0000n;
const VA_YUV_V     = 0x80_0120_0000n;
const VA_YUV_DST   = 0x80_0130_0000n;
const VA_SNAP_SRC  = 0x80_0140_0000n;
const VA_SNAP_DST  = 0x80_0150_0000n;
const VA_SNAP_CRC  = 0x80_0160_0000n;
const VA_SHA_SRC   = 0x80_0170_0000n;
const VA_SHA_OUT   = 0x80_0180_0000n;
const VA_COW_BUF   = 0x80_0190_0000n;
const VA_CODE_BUF  = 0x80_01a0_0000n;

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  h.mapRange(VA_YUV_Y, 65536); h.writeBytes(VA_YUV_Y, y256);
  h.mapRange(VA_YUV_U, 16384); h.writeBytes(VA_YUV_U, u256);
  h.mapRange(VA_YUV_V, 16384); h.writeBytes(VA_YUV_V, v256);
  h.mapRange(VA_YUV_DST, 262144);
  h.mapRange(VA_SNAP_SRC, 65536); h.writeBytes(VA_SNAP_SRC, snappy.compU8);
  h.mapRange(VA_SNAP_DST, 65536);
  h.mapRange(VA_SNAP_CRC, 4096);
  h.mapRange(VA_SHA_SRC, 65536); h.writeBytes(VA_SHA_SRC, sha512Buf64k);
  h.mapRange(VA_SHA_OUT, 4096);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. YUV420P -> RGBA8888 BT.709 Q5 --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_yuv420_to_rgba_v128_guestva(VA_YUV_DST, VA_YUV_Y, VA_YUV_U, VA_YUV_V, YW, YH) === 0 &&
     sha256Hex(h.readBytes(VA_YUV_DST, 262144)) === expYuv256Sha,
    `${label} YUV420P 256x256 BT.709 exact`);
  const yuvHits = Number(ex.kwfex_inline_stats(8));
  ok(yuvHits <= 8 && h.loadU8Calls === 0, `${label} YUV420P 256x256 slice hits (${yuvHits}) <= 8, load_u8=0`);
  ok(ex.portable_yuv420_to_rgba_v128_guestva(VA_YUV_DST, VA_YUV_Y, VA_YUV_U, VA_YUV_V, 34, 18) === 0 &&
     sha256Hex(h.readBytes(VA_YUV_DST, 34 * 18 * 4)) === expYuv34Sha,
    `${label} YUV420P odd 34x18 exact`);
  ok(ex.portable_yuv420_to_rgba_v128_guestva(VA_COW_BUF, VA_YUV_Y, VA_YUV_U, VA_YUV_V, 64, 64) === -5 &&
     ex.portable_yuv420_to_rgba_v128_guestva(VA_CODE_BUF, VA_YUV_Y, VA_YUV_U, VA_YUV_V, 64, 64) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} YUV420P COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 2. Snappy + Fused Masked CRC32C LTO --- */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const decLen = ex.portable_snappy_crc32c_lto_guestva(VA_SNAP_DST, 65536, VA_SNAP_SRC, snappy.compU8.length, VA_SNAP_CRC);
  const gotCrc = new DataView(h.readBytes(VA_SNAP_CRC, 4).buffer).getUint32(0, true);
  const snapHits = Number(ex.kwfex_inline_stats(8));
  ok(decLen === 65536 &&
     sha256Hex(h.readBytes(VA_SNAP_DST, 65536)) === expSnappySha &&
     gotCrc === snappy.maskedCrc,
    `${label} Snappy 64KiB + masked CRC32C exact (len=${decLen}, crc=0x${gotCrc.toString(16)})`);
  ok(snapHits <= 6 && h.loadU8Calls === 0, `${label} Snappy 64KiB slice hits (${snapHits}) <= 6, load_u8=0`);
  h.writeBytes(VA_SNAP_SRC, snappyTrunc);
  ok(ex.portable_snappy_crc32c_lto_guestva(VA_SNAP_DST, 65536, VA_SNAP_SRC, snappyTrunc.length, VA_SNAP_CRC) === -8,
    `${label} Snappy truncated stream rejected (-8)`);
  h.writeBytes(VA_SNAP_SRC, snappyBadOff);
  ok(ex.portable_snappy_crc32c_lto_guestva(VA_SNAP_DST, 65536, VA_SNAP_SRC, snappyBadOff.length, VA_SNAP_CRC) === -8,
    `${label} Snappy bad offset rejected (-8)`);
  h.writeBytes(VA_SNAP_SRC, snappy.compU8);
  ok(ex.portable_snappy_crc32c_lto_guestva(VA_COW_BUF, 65536, VA_SNAP_SRC, snappy.compU8.length, VA_SNAP_CRC) === -5 &&
     ex.portable_snappy_crc32c_lto_guestva(VA_CODE_BUF, 65536, VA_SNAP_SRC, snappy.compU8.length, VA_SNAP_CRC) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} Snappy COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 3. FIPS 180-4 SHA-512 --- */
  h.loadU8Calls = 0;
  let sha64kHits = 0;
  for (const [name, buf, expHex] of sha512Cases) {
    ex.kwfex_inline_reset_stats();
    ok(ex.portable_sha512_guestva(VA_SHA_SRC, buf.length, VA_SHA_OUT) === 0 &&
       Buffer.from(h.readBytes(VA_SHA_OUT, 64)).toString("hex") === expHex,
      `${label} SHA-512 ${name} === node:crypto`);
    if (name === "64KiB") sha64kHits = Number(ex.kwfex_inline_stats(8));
  }
  ok(sha64kHits <= 3 && h.loadU8Calls === 0 && h.stores === 0,
    `${label} SHA-512 64KiB slice hits (${sha64kHits}) <= 3, load_u8=0, stores=0`);
  ok(ex.portable_sha512_guestva(VA_SHA_SRC, 128, VA_COW_BUF + 12288n) === -5 &&
     ex.portable_sha512_guestva(VA_SHA_SRC, 128, VA_CODE_BUF + 12288n) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} SHA-512 COW_RO=-5 / code_flag=-6 zero mutation`);

  summary[label] = {
    ok: true,
    yuvHits,
    snapInBytes: snappy.compU8.length,
    snapHits,
    snapMaskedCrc: `0x${gotCrc.toString(16)}`,
    sha64kHits,
  };
}

const report = {
  schema: "kwfex-z3-yuv420-snappy-sha512-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_YUV420_SNAPPY_SHA512_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared yuv256(hits=${summary.up64.yuvHits}) snappy64k(${snappy.compU8.length}B->65536B,hits=${summary.up64.snapHits},crc=${summary.up64.snapMaskedCrc}) sha512_64k(hits=${summary.up64.sha64kHits}) imports=12`);

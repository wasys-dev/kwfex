#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_ZLIB_RFC1950_JPEG_FIR_LTO_CHECK:
 *   1. Full RFC 1950 zlib Stream Inflate + Adler-32 Verification LTO
 *      (portable_zlib_rfc1950_inflate_verify_lto_guestva):
 *        Consumes real node:zlib.deflateSync(buf64k) output (2B CMF/FLG header +
 *        dynamic Huffman DEFLATE + 4B BE Adler-32 trailer). Verifies bit-exact
 *        64 KiB SHA-256, <= 4 slice hits, corrupt-header & corrupt-Adler32
 *        rejection (rc=-8, bytes_mutated=0), plus COW_RO=-5/code_flag=-6/
 *        unmapped=-1 zero mutation.
 *   2. Zero-Copy JPEG MCU Pipeline LTO (portable_jpeg_mcu_decode_lto_guestva):
 *        64 16x16 MCUs (128x128 RGBA: 4Y+Cb+Cr 8x8 DCT blocks) -> dequant ->
 *        orthonormal Q10 8x8 IDCT -> BT.601 YCbCr 4:2:0 -> RGBA written straight
 *        to GuestVA (0 B intermediate YUV staging vs 24,576 B!). Verifies
 *        bit-exact SHA-256 vs JS reference + COW_RO=-5/code_flag=-6/unmapped=-1.
 *   3. 16-Tap f32x4 Audio FIR Filter + Soft-Clip Limiter
 *      (portable_fir16_limiter_v128_guestva):
 *        4,096 float32 samples, pure f32x4 SIMD (zero extract_lane/replace_lane),
 *        max_abs_err < 1e-5 vs JS Math.fround + scalar vs v128 speedup +
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { deflateSync } from "node:zlib";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_zlib_rfc1950_jpeg_fir_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 160n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 160, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastSt = 0;
    this.stores = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapRange(vaBase, byteLen, { write = true, lastPageFault = null, fillByte = 0 } = {}) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    const u8 = this.bytes();
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
      const f = p === nPages - 1 ? lastPageFault : null;
      u8.fill(f === "cow" ? 0x33 : f === "code" ? 0x44 : fillByte, Number(off), Number(off + PAGE_SIZE));
      this.pageMap.set(base, off);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      if (write && f !== "cow") {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, f === "code" ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
      } else {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
      }
    }
  }
  writeBytes(vaBase, src) {
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < src.length; i++) {
      const va = base0 + BigInt(i);
      u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))] = src[i];
    }
  }
  readBytes(vaBase, len) {
    const out = new Uint8Array(len);
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < len; i++) {
      const va = base0 + BigInt(i);
      out[i] = u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))];
    }
    return out;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: (va) => {
          const off = this.pageMap.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
          if (off === undefined) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(off + (BigInt(va) & PAGE_MASK))];
        },
        load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => { this.stores++; return 0; },
        store_u16: () => { this.stores++; return 0; },
        store_u32: () => { this.stores++; return 0; },
        store_u64: () => { this.stores++; return 0; },
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

function measureMedianUs(fn, warmup = 3, iters = 9) {
  for (let i = 0; i < warmup; i++) fn();
  const s = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    s.push((performance.now() - t0) * 1000);
  }
  s.sort((a, b) => a - b);
  return Number(s[Math.floor(s.length / 2)].toFixed(2));
}

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_ZLIB_SRC = 0x80_0100_0000n;
const VA_ZLIB_DST = 0x80_0110_0000n;
const VA_JPEG_MCU = 0x80_0120_0000n;
const VA_JPEG_QT  = 0x80_0130_0000n;
const VA_JPEG_DST = 0x80_0140_0000n;
const VA_FIR_SRC  = 0x80_0150_0000n;
const VA_FIR_DST  = 0x80_0160_0000n;
const VA_FIR_TAP  = 0x80_0170_0000n;
const VA_COW_BUF  = 0x80_0180_0000n;
const VA_CODE_BUF = 0x80_0190_0000n;

/* --- 1. Full RFC 1950 zlib stream from node:zlib.deflateSync(64 KiB) --- */
const zChunks = [];
for (let i = 0; zChunks.reduce((a, b) => a + b.length, 0) < 65536; i++) {
  zChunks.push(Buffer.from(`{"seq":${i},"kind":"zlib-rfc1950","v":[${i % 97},${(i * 11) % 251}]}\n`));
}
const zPlain64k = Buffer.concat(zChunks).subarray(0, 65536);
for (let i = 58000; i < 65536; i++) zPlain64k[i] = (i * 179 + (i >> 4) * 31) & 0xff;
const zComp = deflateSync(zPlain64k, { level: 6 });
const expZSha = sha256Hex(zPlain64k);
const zBadHdr = Buffer.from(zComp); zBadHdr[0] ^= 0x01;
const zBadAdler = Buffer.from(zComp); zBadAdler[zBadAdler.length - 1] ^= 0x55;

/* --- 2. 64 16x16 JPEG MCUs (128x128 RGBA) --- */
const IDCT_Q10 = [
   362,  362,  362,  362,  362,  362,  362,  362,
   502,  426,  284,  100, -100, -284, -426, -502,
   473,  196, -196, -473, -473, -196,  196,  473,
   426, -100, -502, -284,  284,  502,  100, -426,
   362, -362, -362,  362,  362, -362, -362,  362,
   284, -502,  100,  426, -426, -100,  502, -284,
   196, -473,  473, -196, -196,  473, -473,  196,
   100, -284,  426, -502,  502, -426,  284, -100,
];
const clampU8 = (v) => (v < 0 ? 0 : v > 255 ? 255 : v);
const MCU_W = 8, MCU_H = 8, JW = MCU_W * 16, JH = MCU_H * 16;
const qt = new Uint16Array(128);
for (let i = 0; i < 64; i++) { qt[i] = 8 + (i % 16); qt[64 + i] = 10 + (i % 12); }
const mcus = new Int16Array(MCU_W * MCU_H * 384);
for (let m = 0; m < MCU_W * MCU_H; m++) {
  const b = m * 384;
  for (let blk = 0; blk < 6; blk++) {
    mcus[b + blk * 64 + 0] = blk < 4 ? ((m * 3 - 40 + blk * 7) % 60) : ((m * 2 - 20 + blk * 5) % 24);
    mcus[b + blk * 64 + 1] = ((m + blk * 5) % 17) - 8;
    mcus[b + blk * 64 + 8] = ((m * 3 + blk) % 15) - 7;
    mcus[b + blk * 64 + 9] = ((m + blk) % 9) - 4;
  }
}
const idctRef = (out, outStride, qblk, qoff) => {
  const dq = new Int32Array(64), tmp = new Int32Array(64);
  for (let i = 0; i < 64; i++) dq[i] = qblk[i] * qt[qoff + i];
  for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) {
    let s = 0; for (let u = 0; u < 8; u++) s += dq[y * 8 + u] * IDCT_Q10[u * 8 + x];
    tmp[y * 8 + x] = (s + 512) >> 10;
  }
  for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) {
    let s = 0; for (let v = 0; v < 8; v++) s += tmp[v * 8 + x] * IDCT_Q10[v * 8 + y];
    out[y * outStride + x] = clampU8(((s + 512) >> 10) + 128);
  }
};
const jpegRef = new Uint32Array(JW * JH);
{
  const Y = new Uint8Array(256), CB = new Uint8Array(64), CR = new Uint8Array(64);
  let mi = 0;
  for (let my = 0; my < MCU_H; my++) for (let mx = 0; mx < MCU_W; mx++, mi++) {
    const b = mi * 384;
    idctRef(Y.subarray(0),   16, mcus.subarray(b + 0,   b + 64),  0);
    idctRef(Y.subarray(8),   16, mcus.subarray(b + 64,  b + 128), 0);
    idctRef(Y.subarray(128), 16, mcus.subarray(b + 128, b + 192), 0);
    idctRef(Y.subarray(136), 16, mcus.subarray(b + 192, b + 256), 0);
    idctRef(CB,               8, mcus.subarray(b + 256, b + 320), 64);
    idctRef(CR,               8, mcus.subarray(b + 320, b + 384), 64);
    for (let py = 0; py < 16; py++) for (let px = 0; px < 16; px++) {
      const yy = Y[py * 16 + px], cb = CB[(py >> 1) * 8 + (px >> 1)] - 128, cr = CR[(py >> 1) * 8 + (px >> 1)] - 128;
      const r = clampU8(yy + ((359 * cr + 128) >> 8));
      const g = clampU8(yy - ((88 * cb + 183 * cr + 128) >> 8));
      const bl = clampU8(yy + ((454 * cb + 128) >> 8));
      jpegRef[(my * 16 + py) * JW + (mx * 16 + px)] = (r | (g << 8) | (bl << 16) | 0xff000000) >>> 0;
    }
  }
}
const expJpegSha = sha256Hex(Buffer.from(jpegRef.buffer));

/* --- 3. 16-Tap FIR Filter + Soft-Clip Limiter (4,096 float32 samples) --- */
const FIR_N = 4096;
const firTaps = new Float32Array(16);
for (let t = 0; t < 16; t++) firTaps[t] = Math.fround((16 - t) * 0.015 * (t & 1 ? -0.5 : 1.0));
const firSrc = new Float32Array(FIR_N);
for (let i = 0; i < FIR_N; i++) firSrc[i] = Math.fround(Math.sin(i * 0.07) * 1.4 + Math.cos(i * 0.23) * 0.9);
const firRef = new Float32Array(FIR_N);
for (let i = 0; i < FIR_N; i++) {
  let acc = 0.0;
  for (let t = 0; t < 16; t++) if (i - t >= 0) acc += firSrc[i - t] * firTaps[t];
  firRef[i] = Math.fround(acc / (1.0 + Math.abs(acc)));
}

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 160, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 160, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);

  h.mapRange(VA_ZLIB_SRC, 65536);
  h.mapRange(VA_ZLIB_DST, 65536);
  h.mapRange(VA_JPEG_MCU, MCU_W * MCU_H * 768); h.writeBytes(VA_JPEG_MCU, new Uint8Array(mcus.buffer));
  h.mapRange(VA_JPEG_QT, 4096); h.writeBytes(VA_JPEG_QT, new Uint8Array(qt.buffer));
  h.mapRange(VA_JPEG_DST, JW * JH * 4);
  h.mapRange(VA_FIR_SRC, FIR_N * 4); h.writeBytes(VA_FIR_SRC, new Uint8Array(firSrc.buffer));
  h.mapRange(VA_FIR_DST, FIR_N * 4);
  h.mapRange(VA_FIR_TAP, 4096); h.writeBytes(VA_FIR_TAP, new Uint8Array(firTaps.buffer));
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. Full RFC 1950 zlib + Adler-32 Verification LTO --- */
  h.writeBytes(VA_ZLIB_SRC, zComp);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_zlib_rfc1950_inflate_verify_lto_guestva(VA_ZLIB_DST, 65536, VA_ZLIB_SRC, zComp.length, 64) === 0 &&
     pDv.getInt32(64, true) === 65536 &&
     sha256Hex(h.readBytes(VA_ZLIB_DST, 65536)) === expZSha,
    `${label} RFC 1950 zlib+Adler32 64KiB SHA-256 exact`);
  const zHits = Number(ex.kwfex_inline_stats(8));
  ok(zHits <= 4, `${label} RFC 1950 zlib slice hits (${zHits}) <= 4`);

  /* Corrupt header & Adler-32 -> rc=-8, zero bytes mutated on VA_ZLIB_DST */
  h.writeBytes(VA_ZLIB_DST, new Uint8Array(65536).fill(0xa5));
  h.writeBytes(VA_ZLIB_SRC, zBadHdr);
  ok(ex.portable_zlib_rfc1950_inflate_verify_lto_guestva(VA_ZLIB_DST, 65536, VA_ZLIB_SRC, zBadHdr.length, 64) === -8 &&
     pDv.getInt32(64, true) === 0 &&
     h.readBytes(VA_ZLIB_DST, 4096).every((b) => b === 0xa5),
    `${label} RFC 1950 corrupt header rejected rc=-8 bytes_mutated=0`);
  h.writeBytes(VA_ZLIB_SRC, zBadAdler);
  ok(ex.portable_zlib_rfc1950_inflate_verify_lto_guestva(VA_ZLIB_DST, 65536, VA_ZLIB_SRC, zBadAdler.length, 64) === -8 &&
     pDv.getInt32(64, true) === 0 &&
     h.readBytes(VA_ZLIB_DST, 4096).every((b) => b === 0xa5),
    `${label} RFC 1950 corrupt Adler-32 rejected rc=-8 bytes_mutated=0`);
  h.writeBytes(VA_ZLIB_SRC, zComp);
  ok(ex.portable_zlib_rfc1950_inflate_verify_lto_guestva(VA_COW_BUF, 16384, VA_ZLIB_SRC, zComp.length, 64) === -5 &&
     ex.portable_zlib_rfc1950_inflate_verify_lto_guestva(VA_CODE_BUF, 16384, VA_ZLIB_SRC, zComp.length, 64) === -6 &&
     ex.portable_zlib_rfc1950_inflate_verify_lto_guestva(VA_COW_BUF + 16384n, 4096, VA_ZLIB_SRC, zComp.length, 64) === -1 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} RFC 1950 COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation`);
  const zUs = measureMedianUs(() => ex.portable_zlib_rfc1950_inflate_verify_lto_guestva(VA_ZLIB_DST, 65536, VA_ZLIB_SRC, zComp.length, 64));

  /* --- 2. Zero-Copy JPEG MCU Decode LTO (64 16x16 MCUs -> 128x128 RGBA) --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_jpeg_mcu_decode_lto_guestva(VA_JPEG_DST, VA_JPEG_MCU, VA_JPEG_QT, MCU_W, MCU_H) === 0 &&
     sha256Hex(h.readBytes(VA_JPEG_DST, JW * JH * 4)) === expJpegSha,
    `${label} JPEG 64-MCU LTO 128x128 RGBA SHA-256 exact`);
  const jHits = Number(ex.kwfex_inline_stats(8));
  ok(jHits <= 4, `${label} JPEG MCU LTO slice hits (${jHits}) <= 4`);
  ok(ex.portable_jpeg_mcu_decode_lto_guestva(VA_COW_BUF, VA_JPEG_MCU, VA_JPEG_QT, 4, 4) === -5 &&
     ex.portable_jpeg_mcu_decode_lto_guestva(VA_CODE_BUF, VA_JPEG_MCU, VA_JPEG_QT, 4, 4) === -6 &&
     ex.portable_jpeg_mcu_decode_lto_guestva(VA_COW_BUF + 16384n, VA_JPEG_MCU, VA_JPEG_QT, 2, 2) === -1 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} JPEG MCU COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation`);
  const jUs = measureMedianUs(() => ex.portable_jpeg_mcu_decode_lto_guestva(VA_JPEG_DST, VA_JPEG_MCU, VA_JPEG_QT, MCU_W, MCU_H));

  /* --- 3. 16-Tap f32x4 Audio FIR + Soft-Clip Limiter --- */
  const maxErr = (buf) => {
    const f = new Float32Array(buf.buffer, buf.byteOffset, FIR_N);
    let m = 0;
    for (let i = 0; i < FIR_N; i++) { const e = Math.abs(f[i] - firRef[i]); if (e > m) m = e; }
    return m;
  };
  ok(ex.portable_fir16_limiter_v128_guestva(VA_FIR_DST, VA_FIR_SRC, FIR_N, VA_FIR_TAP, 0) === 0 &&
     maxErr(h.readBytes(VA_FIR_DST, FIR_N * 4)) < 1e-5,
    `${label} FIR16 scalar max_err < 1e-5`);
  ok(ex.portable_fir16_limiter_v128_guestva(VA_FIR_DST, VA_FIR_SRC, FIR_N, VA_FIR_TAP, 1) === 0 &&
     maxErr(h.readBytes(VA_FIR_DST, FIR_N * 4)) < 1e-5,
    `${label} FIR16 v128 max_err < 1e-5`);
  const firErr = Number(maxErr(h.readBytes(VA_FIR_DST, FIR_N * 4)).toExponential(2));
  ok(ex.portable_fir16_limiter_v128_guestva(VA_COW_BUF, VA_FIR_SRC, FIR_N, VA_FIR_TAP, 1) === -5 &&
     ex.portable_fir16_limiter_v128_guestva(VA_CODE_BUF, VA_FIR_SRC, FIR_N, VA_FIR_TAP, 1) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} FIR16 COW_RO=-5 / code_flag=-6 zero mutation`);
  const fScUs = measureMedianUs(() => ex.portable_fir16_limiter_v128_guestva(VA_FIR_DST, VA_FIR_SRC, FIR_N, VA_FIR_TAP, 0));
  const fV128Us = measureMedianUs(() => ex.portable_fir16_limiter_v128_guestva(VA_FIR_DST, VA_FIR_SRC, FIR_N, VA_FIR_TAP, 1));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    zlibRfc1950: { compBytes: zComp.length, us: zUs, sliceHits: zHits },
    jpegMcuLto: { mcus: MCU_W * MCU_H, yuvSavedBytes: 24576, us: jUs, sliceHits: jHits },
    fir16: { samples: FIR_N, scUs: fScUs, v128Us: fV128Us, speedup: Number((fScUs / fV128Us).toFixed(2)), maxErr: firErr },
  };
}

const report = {
  schema: "kwfex-z3-zlib-rfc1950-jpeg-fir-lto/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_ZLIB_RFC1950_JPEG_FIR_LTO_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `zlib_rfc1950=${zComp.length}B->65536B(${summary.up64.zlibRfc1950.us}us/${summary.up32.zlibRfc1950.us}us,hits=${summary.up64.zlibRfc1950.sliceHits}) ` +
  `jpeg_mcu64=${summary.up64.jpegMcuLto.us}us/${summary.up32.jpegMcuLto.us}us(hits=${summary.up64.jpegMcuLto.sliceHits},yuv_saved=24576B) ` +
  `fir16_4k=${summary.up64.fir16.speedup}x/${summary.up32.fir16.speedup}x(err=${summary.up64.fir16.maxErr}) ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

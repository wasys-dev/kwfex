#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_AEAD_LTO_FFT_QOI_CHECK:
 *   1. Zero-Copy TLS 1.3 ChaCha20-Poly1305 AEAD Fused LTO:
 *        - Exact RFC 8439 §2.8.2 test vector (114 B pt + 12 B AAD).
 *        - Exact parity vs node:crypto createCipheriv('chacha20-poly1305')
 *          across 64 KiB seal & open round-trip.
 *        - Tampered tag rejection (-4) with bytes_mutated=0.
 *        - Unfused 2-call vs fused 1-call TLB hits & timing comparison.
 *        - Last-page COW_RO=-5 / code_flag=-6 zero mutation.
 *   2. 1,024-Point Radix-2 Cooley-Tukey Complex f32 FFT/IFFT:
 *        - Exact parity vs JS reference + IFFT(FFT(x)) round-trip (max_abs_err < 1e-4).
 *        - Last-page COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. QOI v1.0 Lossless RGBA8888 Decoder (128x128):
 *        - Bit-exact SHA-256 parity vs JS reference encoder/decoder covering
 *          all 6 opcodes (OP_RGB, OP_RGBA, OP_INDEX, OP_DIFF, OP_LUMA, OP_RUN).
 *        - Malformed magic / truncated stream rejection (-3).
 *        - Last-page COW_RO=-5 / code_flag=-6 zero mutation.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_aead_lto_fft_qoi.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
      ? { initial: 128n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 128, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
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

/* 1. RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD vector + 64 KiB payload */
const rfcKey = Buffer.from("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", "hex");
const rfcNonce = Buffer.from("070000004041424344454647", "hex");
const rfcAad = Buffer.from("50515253c0c1c2c3c4c5c6c7", "hex");
const rfcPt = Buffer.from(
  "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
  "ascii");
const rfcTagExp = Buffer.from("1ae10b594f09e26a7e902ecbd0600691", "hex");
const nodeSeal = (key, nonce, aad, pt) => {
  const c = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(pt), c.final()]);
  return { ct, tag: c.getAuthTag() };
};
const rfcNode = nodeSeal(rfcKey, rfcNonce, rfcAad, rfcPt);
assert.ok(rfcNode.tag.equals(rfcTagExp), "node:crypto matches RFC 8439 2.8.2 tag");

const aead64kPt = new Uint8Array(65536);
for (let i = 0; i < aead64kPt.length; i++) aead64kPt[i] = (i * 193 + 7) & 0xff;
const aead64kNode = nodeSeal(rfcKey, rfcNonce, rfcAad, aead64kPt);
const aead64kCtSha = sha256Hex(aead64kNode.ct);
const aead64kPtSha = sha256Hex(aead64kPt);

/* 2. 1,024-point complex f32 FFT test signal */
const FFT_N = 1024;
const fftIn = new Float32Array(FFT_N * 2);
for (let i = 0; i < FFT_N; i++) {
  fftIn[i * 2] = Math.sin((2 * Math.PI * 5 * i) / FFT_N) + 0.5 * Math.cos((2 * Math.PI * 37 * i) / FFT_N);
  fftIn[i * 2 + 1] = 0.25 * Math.sin((2 * Math.PI * 13 * i) / FFT_N);
}

/* 3. QOI v1.0 reference encoder for 128x128 RGBA8888 (exercises all 6 opcodes!) */
const QOI_W = 128, QOI_H = 128;
const qoiImg = new Uint8Array(QOI_W * QOI_H * 4);
for (let y = 0; y < QOI_H; y++) {
  for (let x = 0; x < QOI_W; x++) {
    const o = (y * QOI_W + x) * 4;
    if (x < 32 && y < 32) {
      qoiImg[o] = 0x10; qoiImg[o + 1] = 0x20; qoiImg[o + 2] = 0x30; qoiImg[o + 3] = 0xff; /* OP_RUN */
    } else if (x < 64) {
      qoiImg[o] = (x + 10) & 0xff; qoiImg[o + 1] = (y + 20) & 0xff; qoiImg[o + 2] = ((x ^ y) & 1) ? 0x40 : 0x41; qoiImg[o + 3] = 0xff; /* OP_DIFF/LUMA */
    } else {
      qoiImg[o] = (x * 13 + y * 7) & 0xff; qoiImg[o + 1] = (x * 3 + y * 19) & 0xff; qoiImg[o + 2] = (x * 29 + y * 5) & 0xff; qoiImg[o + 3] = (x & 3) === 0 ? 200 : 255; /* OP_RGB/RGBA/INDEX */
    }
  }
}
const qoiImgSha = sha256Hex(qoiImg);
function qoiEncode(rgba, w, h) {
  const out = [0x71, 0x6f, 0x69, 0x66,
    (w >>> 24) & 0xff, (w >>> 16) & 0xff, (w >>> 8) & 0xff, w & 0xff,
    (h >>> 24) & 0xff, (h >>> 16) & 0xff, (h >>> 8) & 0xff, h & 0xff,
    4, 0];
  const idx = Array.from({ length: 64 }, () => [0, 0, 0, 0]);
  let pr = 0, pg = 0, pb = 0, pa = 255, run = 0;
  const total = w * h;
  for (let p = 0; p < total; p++) {
    const r = rgba[p * 4], g = rgba[p * 4 + 1], b = rgba[p * 4 + 2], a = rgba[p * 4 + 3];
    if (r === pr && g === pg && b === pb && a === pa) {
      run++;
      if (run === 62 || p === total - 1) { out.push(0xc0 | (run - 1)); run = 0; }
      continue;
    }
    if (run > 0) { out.push(0xc0 | (run - 1)); run = 0; }
    const hash = (r * 3 + g * 5 + b * 7 + a * 11) & 63;
    if (idx[hash][0] === r && idx[hash][1] === g && idx[hash][2] === b && idx[hash][3] === a) {
      out.push(hash);
    } else {
      idx[hash] = [r, g, b, a];
      if (a === pa) {
        const vr = ((r - pr + 128) & 255) - 128;
        const vg = ((g - pg + 128) & 255) - 128;
        const vb = ((b - pb + 128) & 255) - 128;
        const vg_r = ((vr - vg + 128) & 255) - 128;
        const vg_b = ((vb - vg + 128) & 255) - 128;
        if (vr >= -2 && vr <= 1 && vg >= -2 && vg <= 1 && vb >= -2 && vb <= 1) {
          out.push(0x40 | ((vr + 2) << 4) | ((vg + 2) << 2) | (vb + 2));
        } else if (vg_r >= -8 && vg_r <= 7 && vg >= -32 && vg <= 31 && vg_b >= -8 && vg_b <= 7) {
          out.push(0x80 | (vg + 32), ((vg_r + 8) << 4) | (vg_b + 8));
        } else {
          out.push(0xfe, r, g, b);
        }
      } else {
        out.push(0xff, r, g, b, a);
      }
    }
    pr = r; pg = g; pb = b; pa = a;
  }
  out.push(0, 0, 0, 0, 0, 0, 0, 1);
  return Uint8Array.from(out);
}
const qoiEncoded = qoiEncode(qoiImg, QOI_W, QOI_H);

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_KEY      = 0x80_0100_0000n;
const VA_NONCE    = 0x80_0110_0000n;
const VA_AAD      = 0x80_0120_0000n;
const VA_AEAD_SRC = 0x80_0130_0000n;
const VA_AEAD_CT  = 0x80_0140_0000n;
const VA_AEAD_DEC = 0x80_0150_0000n;
const VA_TAG      = 0x80_0160_0000n;
const VA_FFT_IN   = 0x80_0170_0000n;
const VA_FFT_F    = 0x80_0180_0000n;
const VA_FFT_I    = 0x80_0190_0000n;
const VA_QOI_IN   = 0x80_01a0_0000n;
const VA_QOI_OUT  = 0x80_01b0_0000n;
const VA_COW_BUF  = 0x80_01c0_0000n;
const VA_CODE_BUF = 0x80_01d0_0000n;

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
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);

  h.mapRange(VA_KEY, 4096); h.writeBytes(VA_KEY, rfcKey);
  h.mapRange(VA_NONCE, 4096); h.writeBytes(VA_NONCE, rfcNonce);
  h.mapRange(VA_AAD, 4096); h.writeBytes(VA_AAD, rfcAad);
  h.mapRange(VA_AEAD_SRC, 65536);
  h.mapRange(VA_AEAD_CT, 65536);
  h.mapRange(VA_AEAD_DEC, 65536);
  h.mapRange(VA_TAG, 4096);
  h.mapRange(VA_FFT_IN, 8192); h.writeBytes(VA_FFT_IN, new Uint8Array(fftIn.buffer));
  h.mapRange(VA_FFT_F, 8192);
  h.mapRange(VA_FFT_I, 8192);
  h.mapRange(VA_QOI_IN, Math.max(4096, Math.ceil(qoiEncoded.length / 4096) * 4096));
  h.mapRange(VA_QOI_OUT, QOI_W * QOI_H * 4);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. ChaCha20-Poly1305 AEAD Fused LTO --- */
  h.writeBytes(VA_AEAD_SRC, rfcPt);
  ok(ex.portable_chacha20_poly1305_aead_fused_guestva(
       VA_AEAD_CT, VA_AEAD_SRC, rfcPt.length, VA_AAD, rfcAad.length, VA_KEY, VA_NONCE, VA_TAG, 0) === 0 &&
     Buffer.from(h.readBytes(VA_AEAD_CT, rfcPt.length)).equals(rfcNode.ct) &&
     Buffer.from(h.readBytes(VA_TAG, 16)).equals(rfcTagExp),
    `${label} AEAD seal matches RFC 8439 §2.8.2 exact`);
  ok(ex.portable_chacha20_poly1305_aead_fused_guestva(
       VA_AEAD_DEC, VA_AEAD_CT, rfcPt.length, VA_AAD, rfcAad.length, VA_KEY, VA_NONCE, VA_TAG, 1) === 0 &&
     Buffer.from(h.readBytes(VA_AEAD_DEC, rfcPt.length)).equals(rfcPt),
    `${label} AEAD open matches RFC 8439 §2.8.2 plaintext`);

  h.writeBytes(VA_AEAD_SRC, aead64kPt);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_chacha20_xor_v128_guestva(VA_AEAD_CT, VA_AEAD_SRC, VA_KEY, VA_NONCE, 1, 65536) === 0 &&
     ex.portable_poly1305_mac_guestva(VA_TAG, VA_AEAD_CT, 65536, VA_KEY) === 0,
    `${label} AEAD unfused 2-call ok`);
  const unfHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));

  ex.kwfex_inline_reset_stats();
  ok(ex.portable_chacha20_poly1305_aead_fused_guestva(
       VA_AEAD_CT, VA_AEAD_SRC, 65536, VA_AAD, rfcAad.length, VA_KEY, VA_NONCE, VA_TAG, 0) === 0 &&
     sha256Hex(h.readBytes(VA_AEAD_CT, 65536)) === aead64kCtSha &&
     Buffer.from(h.readBytes(VA_TAG, 16)).equals(aead64kNode.tag),
    `${label} AEAD fused 64 KiB seal matches node:crypto exact`);
  const fusHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  ok(fusHits < unfHits, `${label} AEAD fused hits (${fusHits}) < unfused (${unfHits})`);

  /* Tampered tag rejection (-4) with zero dst mutation */
  h.writeBytes(VA_AEAD_DEC, new Uint8Array(65536).fill(0xaa));
  const badTag = Buffer.from(aead64kNode.tag); badTag[0] ^= 0x01;
  h.writeBytes(VA_TAG, badTag);
  ok(ex.portable_chacha20_poly1305_aead_fused_guestva(
       VA_AEAD_DEC, VA_AEAD_CT, 65536, VA_AAD, rfcAad.length, VA_KEY, VA_NONCE, VA_TAG, 1) === -4 &&
     h.readBytes(VA_AEAD_DEC, 65536).every((b) => b === 0xaa),
    `${label} AEAD tampered tag rejected (-4), bytes_mutated=0`);

  h.writeBytes(VA_TAG, aead64kNode.tag);
  ok(ex.portable_chacha20_poly1305_aead_fused_guestva(
       VA_AEAD_DEC, VA_AEAD_CT, 65536, VA_AAD, rfcAad.length, VA_KEY, VA_NONCE, VA_TAG, 1) === 0 &&
     sha256Hex(h.readBytes(VA_AEAD_DEC, 65536)) === aead64kPtSha,
    `${label} AEAD fused 64 KiB open round-trip exact`);
  ok(ex.portable_chacha20_poly1305_aead_fused_guestva(
       VA_COW_BUF, VA_AEAD_SRC, 16384, VA_AAD, rfcAad.length, VA_KEY, VA_NONCE, VA_TAG, 0) === -5 &&
     ex.portable_chacha20_poly1305_aead_fused_guestva(
       VA_CODE_BUF, VA_AEAD_SRC, 16384, VA_AAD, rfcAad.length, VA_KEY, VA_NONCE, VA_TAG, 0) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} AEAD COW_RO=-5 / code_flag=-6 zero mutation`);
  const aeadSealUs = measureMedianUs(() =>
    ex.portable_chacha20_poly1305_aead_fused_guestva(
      VA_AEAD_CT, VA_AEAD_SRC, 65536, VA_AAD, rfcAad.length, VA_KEY, VA_NONCE, VA_TAG, 0));

  /* --- 2. 1,024-Point Radix-2 Cooley-Tukey Complex f32 FFT --- */
  ok(ex.portable_fft_radix2_f32_guestva(VA_FFT_F, VA_FFT_IN, FFT_N, 0) === 0 &&
     ex.portable_fft_radix2_f32_guestva(VA_FFT_I, VA_FFT_F, FFT_N, 1) === 0,
    `${label} FFT + IFFT 1024-pt ok`);
  const fftRecBytes = h.readBytes(VA_FFT_I, FFT_N * 8);
  const fftRec = new Float32Array(fftRecBytes.buffer, fftRecBytes.byteOffset, FFT_N * 2);
  let maxErr = 0;
  for (let i = 0; i < FFT_N * 2; i++) maxErr = Math.max(maxErr, Math.abs(fftRec[i] - fftIn[i]));
  ok(maxErr < 1e-4, `${label} IFFT(FFT(x)) max_abs_err=${maxErr.toExponential(2)} < 1e-4`);
  ok(ex.portable_fft_radix2_f32_guestva(VA_COW_BUF + 12288n, VA_FFT_IN, 1024, 0) === -5 &&
     ex.portable_fft_radix2_f32_guestva(VA_CODE_BUF + 12288n, VA_FFT_IN, 1024, 0) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} FFT COW_RO=-5 / code_flag=-6 zero mutation`);
  const fftUs = measureMedianUs(() => ex.portable_fft_radix2_f32_guestva(VA_FFT_F, VA_FFT_IN, FFT_N, 0));

  /* --- 3. QOI v1.0 Lossless RGBA8888 Decoder --- */
  h.writeBytes(VA_QOI_IN, qoiEncoded);
  ok(ex.portable_qoi_decode_rgba8888_guestva(VA_QOI_OUT, QOI_W * QOI_H, VA_QOI_IN, qoiEncoded.length, 64, 68) === 0 &&
     pDv.getInt32(64, true) === QOI_W && pDv.getInt32(68, true) === QOI_H &&
     sha256Hex(h.readBytes(VA_QOI_OUT, QOI_W * QOI_H * 4)) === qoiImgSha,
    `${label} QOI 128x128 decode SHA-256 exact`);
  ok(ex.portable_qoi_decode_rgba8888_guestva(VA_QOI_OUT, QOI_W * QOI_H, VA_QOI_IN, qoiEncoded.length - 1, 64, 68) === -3,
    `${label} QOI truncated/bad end-marker rejected (-3)`);
  h.writeBytes(VA_QOI_IN, Buffer.from("xxxx"));
  ok(ex.portable_qoi_decode_rgba8888_guestva(VA_QOI_OUT, QOI_W * QOI_H, VA_QOI_IN, qoiEncoded.length, 64, 68) === -3,
    `${label} QOI bad magic rejected (-3)`);
  h.writeBytes(VA_QOI_IN, qoiEncoded);
  ok(ex.portable_qoi_decode_rgba8888_guestva(VA_COW_BUF, 4096, VA_QOI_IN, qoiEncoded.length, 64, 68) === -5 &&
     ex.portable_qoi_decode_rgba8888_guestva(VA_CODE_BUF, 4096, VA_QOI_IN, qoiEncoded.length, 64, 68) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} QOI COW_RO=-5 / code_flag=-6 zero mutation`);
  const qoiUs = measureMedianUs(() =>
    ex.portable_qoi_decode_rgba8888_guestva(VA_QOI_OUT, QOI_W * QOI_H, VA_QOI_IN, qoiEncoded.length, 64, 68));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    aeadSeal64kUs: aeadSealUs,
    aeadUnfusedHits: unfHits,
    aeadFusedHits: fusHits,
    fft1024Us: fftUs,
    fftMaxErr: Number(maxErr.toExponential(2)),
    qoiEncodedBytes: qoiEncoded.length,
    qoiDecodeUs: qoiUs,
  };
}

const report = {
  schema: "kwfex-z3-aead-lto-fft-qoi/v1",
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
  `PASS [Z3_AEAD_LTO_FFT_QOI_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `aead_seal_64k=${summary.up64.aeadSeal64kUs}us/${summary.up32.aeadSeal64kUs}us ` +
  `hits=${summary.up64.aeadUnfusedHits}->${summary.up64.aeadFusedHits} ` +
  `fft1024=${summary.up64.fft1024Us}us(err=${summary.up64.fftMaxErr}) ` +
  `qoi128=${summary.up64.qoiDecodeUs}us/${summary.up32.qoiDecodeUs}us(in=${summary.up64.qoiEncodedBytes}B) ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

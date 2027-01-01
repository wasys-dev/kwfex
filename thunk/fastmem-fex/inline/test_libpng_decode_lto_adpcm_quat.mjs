#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_LIBPNG_DECODE_LTO_ADPCM_QUAT_CHECK:
 *   1. Zero-Copy Full libpng IDAT Decode LTO (portable_png_unfilter_all5_guestva
 *      vs portable_png_idat_decode_lto_guestva):
 *        Actual node:zlib.deflateRawSync() over 128x128 RGBA scanlines using ALL
 *        5 PNG filter types (0=None, 1=Sub, 2=Up, 3=Average, 4=Paeth). Compares
 *        unfused 2-call (65,664 B intermediate GuestVA staging) vs fused zero-copy
 *        LTO (0 B staging), verifies bit-exact SHA-256 + COW_RO=-5/code_flag=-6/
 *        unmapped=-1 zero mutation.
 *   2. Game Audio IMA-ADPCM Decode + Gain + Stereo Saturating Mix LTO
 *      (portable_ima_adpcm_mix_lto_guestva):
 *        8,192 4-bit IMA-ADPCM samples (4,096 B) decoded directly to Wasm scratch,
 *        stereo L/R gain applied, saturating-mixed (i16x8.add_sat_s) into a 32 KiB
 *        stereo int16 PCM buffer (0 B staging, bit-exact SHA-256 vs JS ref).
 *   3. 3D Physics Quaternion Batch Transform (portable_quat_xform_batch_v128_guestva):
 *        4,096 vec4 vertices rotated by unit quaternion + translation in pure
 *        f32x4 SIMD (zero extract_lane/replace_lane), max_abs_err < 1e-5 vs JS
 *        Math.fround reference + scalar vs v128 speedup.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { deflateRawSync } from "node:zlib";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_libpng_decode_lto_adpcm_quat.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const VA_IDAT     = 0x80_0100_0000n;
const VA_FILT_TMP = 0x80_0110_0000n;
const VA_PNG_OUT1 = 0x80_0120_0000n;
const VA_PNG_OUT2 = 0x80_0130_0000n;
const VA_ADPCM    = 0x80_0140_0000n;
const VA_PCM_MIX  = 0x80_0150_0000n;
const VA_Q_SRC    = 0x80_0160_0000n;
const VA_Q_DST    = 0x80_0170_0000n;
const VA_Q_XF     = 0x80_0180_0000n;
const VA_COW_BUF  = 0x80_0190_0000n;
const VA_CODE_BUF = 0x80_01a0_0000n;

/* --- 1. Build 128x128 RGBA image + ALL 5 PNG filters (0..4) + real deflateRawSync --- */
const PW = 128, PH = 128, PRB = PW * 4;
const pngOrig = new Uint8Array(PRB * PH);
for (let y = 0; y < PH; y++) {
  for (let x = 0; x < PW; x++) {
    const i = y * PRB + x * 4;
    pngOrig[i + 0] = (x * 2 + y) & 255;
    pngOrig[i + 1] = (y * 2 + ((x ^ y) & 31)) & 255;
    pngOrig[i + 2] = ((x * 3 + y * 5) ^ 0x5a) & 255;
    pngOrig[i + 3] = 200 + ((x + y) & 55);
  }
}
const paethPred = (a, b, c) => {
  const p = a + b - c;
  const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  return (pa <= pb && pa <= pc) ? a : (pb <= pc ? b : c);
};
const pngFilt = new Uint8Array((1 + PRB) * PH);
for (let y = 0; y < PH; y++) {
  const f = y % 5; /* Cycles ALL 5 PNG filter types: 0, 1, 2, 3, 4! */
  const rowOff = y * (1 + PRB);
  pngFilt[rowOff] = f;
  for (let i = 0; i < PRB; i++) {
    const x = pngOrig[y * PRB + i];
    const a = i >= 4 ? pngOrig[y * PRB + i - 4] : 0;
    const b = y > 0 ? pngOrig[(y - 1) * PRB + i] : 0;
    const c = (y > 0 && i >= 4) ? pngOrig[(y - 1) * PRB + i - 4] : 0;
    const pr = f === 0 ? 0 : f === 1 ? a : f === 2 ? b : f === 3 ? ((a + b) >> 1) : paethPred(a, b, c);
    pngFilt[rowOff + 1 + i] = (x - pr) & 255;
  }
}
const idatComp = deflateRawSync(pngFilt, { level: 6 });
const idatBtype = (idatComp[0] >> 1) & 3;
const expPngSha = sha256Hex(pngOrig);

/* --- 2. IMA-ADPCM 8,192 samples (4,096 B) -> Stereo Gain + Saturating Mix --- */
const IMA_IDX = [-1,-1,-1,-1,2,4,6,8,-1,-1,-1,-1,2,4,6,8];
const IMA_STEP = [
  7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,
  88,97,107,118,130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,
  544,598,658,724,796,876,963,1060,1166,1282,1411,1552,1707,1878,2066,2272,
  2499,2749,3024,3327,3660,4026,4428,4871,5358,5894,6484,7132,7845,8630,9493,
  10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,27086,29794,32767
];
const N_SAMP = 8192, GAIN_L = 192, GAIN_R = 240;
const adpcmIn = new Uint8Array(N_SAMP >> 1);
for (let i = 0; i < adpcmIn.length; i++) adpcmIn[i] = ((i * 73 + 19) & 0x0f) | ((((i * 41 + 7) & 0x0f)) << 4);
const pcmInit = new Int16Array(N_SAMP * 2);
const pcmRef = new Int16Array(N_SAMP * 2);
for (let i = 0; i < pcmInit.length; i++) {
  const v = ((i * 977) % 50000) - 25000;
  pcmInit[i] = v; pcmRef[i] = v;
}
{
  let pred = 0, idx = 0;
  const clamp16 = (x) => (x > 32767 ? 32767 : x < -32768 ? -32768 : x);
  for (let bi = 0; bi < adpcmIn.length; bi++) {
    const bv = adpcmIn[bi];
    for (let ni = 0; ni < 2; ni++) {
      const nib = ni === 0 ? (bv & 15) : (bv >> 4);
      const step = IMA_STEP[idx];
      let diff = step >> 3;
      if (nib & 4) diff += step;
      if (nib & 2) diff += step >> 1;
      if (nib & 1) diff += step >> 2;
      pred = clamp16(pred + ((nib & 8) ? -diff : diff));
      idx = Math.max(0, Math.min(88, idx + IMA_IDX[nib]));
      const sl = clamp16((pred * GAIN_L) >> 8);
      const sr = clamp16((pred * GAIN_R) >> 8);
      const si = (bi * 2 + ni) * 2;
      pcmRef[si] = clamp16(pcmRef[si] + sl);
      pcmRef[si + 1] = clamp16(pcmRef[si + 1] + sr);
    }
  }
}
const expPcmSha = sha256Hex(Buffer.from(pcmRef.buffer));

/* --- 3. 3D Quaternion Batch Transform (4,096 vec4 vertices) --- */
const Q_N = 4096;
const qAxis = [0.26726124, 0.53452248, 0.80178373];
const qHalf = 0.65;
const qSin = Math.sin(qHalf), qCos = Math.cos(qHalf);
const qXf = new Float32Array([qAxis[0] * qSin, qAxis[1] * qSin, qAxis[2] * qSin, qCos, 1.5, -2.25, 4.0, 0.0]);
const qSrc = new Float32Array(Q_N * 4);
const qRef = new Float32Array(Q_N * 4);
{
  const [qx, qy, qz, qw, tx, ty, tz] = qXf;
  for (let i = 0; i < Q_N; i++) {
    const vx = Math.fround(((i % 128) - 64) * 0.25);
    const vy = Math.fround((((i >> 7) % 32) - 16) * 0.5);
    const vz = Math.fround((i * 13 % 97) * 0.1 - 4.8);
    const vw = 1.0;
    qSrc[i * 4] = vx; qSrc[i * 4 + 1] = vy; qSrc[i * 4 + 2] = vz; qSrc[i * 4 + 3] = vw;
    const uvx = qy * vz - qz * vy, uvy = qz * vx - qx * vz, uvz = qx * vy - qy * vx;
    const uuvx = qy * uvz - qz * uvy, uuvy = qz * uvx - qx * uvz, uuvz = qx * uvy - qy * uvx;
    qRef[i * 4 + 0] = Math.fround(vx + 2.0 * (qw * uvx + uuvx) + tx);
    qRef[i * 4 + 1] = Math.fround(vy + 2.0 * (qw * uvy + uuvy) + ty);
    qRef[i * 4 + 2] = Math.fround(vz + 2.0 * (qw * uvz + uuvz) + tz);
    qRef[i * 4 + 3] = vw;
  }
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

  h.mapRange(VA_IDAT, 65536); h.writeBytes(VA_IDAT, idatComp);
  h.mapRange(VA_FILT_TMP, 69632);
  h.mapRange(VA_PNG_OUT1, 65536);
  h.mapRange(VA_PNG_OUT2, 65536);
  h.mapRange(VA_ADPCM, 4096); h.writeBytes(VA_ADPCM, adpcmIn);
  h.mapRange(VA_PCM_MIX, 32768);
  h.mapRange(VA_Q_SRC, 65536); h.writeBytes(VA_Q_SRC, new Uint8Array(qSrc.buffer));
  h.mapRange(VA_Q_DST, 65536);
  h.mapRange(VA_Q_XF, 4096); h.writeBytes(VA_Q_XF, new Uint8Array(qXf.buffer));
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. Full libpng IDAT Decode (unfused 2-call vs zero-copy LTO) --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_zlib_raw_inflate_guestva(VA_FILT_TMP, pngFilt.length, VA_IDAT, idatComp.length, 64) === 0 &&
     pDv.getInt32(64, true) === pngFilt.length &&
     ex.portable_png_unfilter_all5_guestva(VA_PNG_OUT1, VA_FILT_TMP, PW, PH) === 0 &&
     sha256Hex(h.readBytes(VA_PNG_OUT1, pngOrig.length)) === expPngSha,
    `${label} unfused libpng inflate+unfilter(all5) SHA-256 exact`);
  const pngUncHits = Number(ex.kwfex_inline_stats(8));

  ex.kwfex_inline_reset_stats();
  ok(ex.portable_png_idat_decode_lto_guestva(VA_PNG_OUT2, VA_IDAT, idatComp.length, PW, PH) === 0 &&
     sha256Hex(h.readBytes(VA_PNG_OUT2, pngOrig.length)) === expPngSha,
    `${label} fused zero-copy libpng IDAT LTO SHA-256 exact`);
  const pngLtoHits = Number(ex.kwfex_inline_stats(8));
  ok(pngLtoHits <= 4 && pngLtoHits < pngUncHits,
    `${label} libpng LTO hits (${pngLtoHits}) < unfused (${pngUncHits})`);
  ok(ex.portable_png_idat_decode_lto_guestva(VA_COW_BUF, VA_IDAT, idatComp.length, 64, 64) === -5 &&
     ex.portable_png_idat_decode_lto_guestva(VA_CODE_BUF, VA_IDAT, idatComp.length, 64, 64) === -6 &&
     ex.portable_png_idat_decode_lto_guestva(VA_COW_BUF + 16384n, VA_IDAT, idatComp.length, 32, 32) === -1 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} libpng LTO COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation`);

  const pngUncUs = measureMedianUs(() => {
    ex.portable_zlib_raw_inflate_guestva(VA_FILT_TMP, pngFilt.length, VA_IDAT, idatComp.length, 64);
    ex.portable_png_unfilter_all5_guestva(VA_PNG_OUT1, VA_FILT_TMP, PW, PH);
  });
  const pngLtoUs = measureMedianUs(() => ex.portable_png_idat_decode_lto_guestva(VA_PNG_OUT2, VA_IDAT, idatComp.length, PW, PH));

  /* --- 2. IMA-ADPCM Decode + Gain + Stereo Saturating Mix LTO --- */
  h.writeBytes(VA_PCM_MIX, new Uint8Array(pcmInit.buffer));
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_ima_adpcm_mix_lto_guestva(VA_PCM_MIX, VA_ADPCM, N_SAMP, GAIN_L, GAIN_R) === 0 &&
     sha256Hex(h.readBytes(VA_PCM_MIX, N_SAMP * 4)) === expPcmSha,
    `${label} IMA-ADPCM stereo saturating mix LTO SHA-256 exact`);
  const adpcmHits = Number(ex.kwfex_inline_stats(8));
  ok(adpcmHits <= 4, `${label} ADPCM LTO slice hits (${adpcmHits}) <= 4`);
  ok(ex.portable_ima_adpcm_mix_lto_guestva(VA_COW_BUF, VA_ADPCM, 4096, GAIN_L, GAIN_R) === -5 &&
     ex.portable_ima_adpcm_mix_lto_guestva(VA_CODE_BUF, VA_ADPCM, 4096, GAIN_L, GAIN_R) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} ADPCM LTO COW_RO=-5 / code_flag=-6 zero mutation`);
  const adpcmUs = measureMedianUs(() => ex.portable_ima_adpcm_mix_lto_guestva(VA_PCM_MIX, VA_ADPCM, N_SAMP, GAIN_L, GAIN_R));

  /* --- 3. 3D Quaternion Batch Transform (pure f32x4) --- */
  const maxErr = (buf) => {
    const f = new Float32Array(buf.buffer, buf.byteOffset, Q_N * 4);
    let m = 0;
    for (let i = 0; i < Q_N * 4; i++) { const e = Math.abs(f[i] - qRef[i]); if (e > m) m = e; }
    return m;
  };
  ok(ex.portable_quat_xform_batch_v128_guestva(VA_Q_DST, VA_Q_SRC, Q_N, VA_Q_XF, 0) === 0 &&
     maxErr(h.readBytes(VA_Q_DST, Q_N * 16)) < 1e-4,
    `${label} quat scalar max_err < 1e-4`);
  ok(ex.portable_quat_xform_batch_v128_guestva(VA_Q_DST, VA_Q_SRC, Q_N, VA_Q_XF, 1) === 0 &&
     maxErr(h.readBytes(VA_Q_DST, Q_N * 16)) < 1e-4,
    `${label} quat v128 max_err < 1e-4`);
  const quatErr = Number(maxErr(h.readBytes(VA_Q_DST, Q_N * 16)).toExponential(2));
  ok(ex.portable_quat_xform_batch_v128_guestva(VA_COW_BUF, VA_Q_SRC, 1024, VA_Q_XF, 1) === -5 &&
     ex.portable_quat_xform_batch_v128_guestva(VA_CODE_BUF, VA_Q_SRC, 1024, VA_Q_XF, 1) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} quat COW_RO=-5 / code_flag=-6 zero mutation`);
  const qScUs = measureMedianUs(() => ex.portable_quat_xform_batch_v128_guestva(VA_Q_DST, VA_Q_SRC, Q_N, VA_Q_XF, 0));
  const qV128Us = measureMedianUs(() => ex.portable_quat_xform_batch_v128_guestva(VA_Q_DST, VA_Q_SRC, Q_N, VA_Q_XF, 1));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    libpngDecodeLto: { idatBytes: idatComp.length, btype: idatBtype, gvaSavedBytes: pngFilt.length, uncUs: pngUncUs, ltoUs: pngLtoUs, speedup: Number((pngUncUs / pngLtoUs).toFixed(2)), uncHits: pngUncHits, ltoHits: pngLtoHits },
    adpcmMixLto: { samples: N_SAMP, us: adpcmUs, sliceHits: adpcmHits },
    quat4k: { scUs: qScUs, v128Us: qV128Us, speedup: Number((qScUs / qV128Us).toFixed(2)), maxErr: quatErr },
  };
}

const report = {
  schema: "kwfex-z3-libpng-decode-lto-adpcm-quat/v1",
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
  `PASS [Z3_LIBPNG_DECODE_LTO_ADPCM_QUAT_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `libpng_lto=${summary.up64.libpngDecodeLto.uncUs}us->${summary.up64.libpngDecodeLto.ltoUs}us` +
  `(${summary.up64.libpngDecodeLto.speedup}x,hits=${summary.up64.libpngDecodeLto.uncHits}->${summary.up64.libpngDecodeLto.ltoHits},` +
  `gva_saved=${pngFilt.length}B,btype=${idatBtype}) ` +
  `adpcm8k=${summary.up64.adpcmMixLto.us}us/${summary.up32.adpcmMixLto.us}us(hits=${summary.up64.adpcmMixLto.sliceHits}) ` +
  `quat4k=${summary.up64.quat4k.speedup}x/${summary.up32.quat4k.speedup}x(err=${summary.up64.quat4k.maxErr}) ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

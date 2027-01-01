#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_FFT1024_ADPCM_AES256CBC_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_fft1024_batch8_v128_guestva:
 *        Radix-2 Cooley-Tukey 1024-pt complex f32 FFT (8 frames = 64 KiB
 *        GuestVA, pure f32x4 SIMD), max_abs_err < 1e-4 vs JS ref FFT,
 *        hits <= 2 contig & 100% fragmented PFNs, COW_RO=-5/code_flag=-6.
 *   2. portable_ima_adpcm_stereo_64k_guestva:
 *        Official IMA-ADPCM 4-bit stereo decoder (16 KiB -> 64 KiB PCM16),
 *        bit-exact vs JS reference step_table[89]/index_table[16], hits <= 2
 *        contig & 100% fragmented PFNs, COW_RO=-5/code_flag=-6.
 *   3. portable_aes256_cbc_hmac_guestva:
 *        TLS Encrypt-then-MAC AES-256-CBC (PKCS#7 pad/unpad + inverse AES-256)
 *        + HMAC-SHA256 (65,513 B -> 65,520 B & 65,520 B -> 65,536 B), bit-exact
 *        vs node:crypto createCipheriv('aes-256-cbc') + createHmac('sha256'),
 *        tamper=-8 before dst write, hits <= 3 contig & fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash, createHmac } from "node:crypto";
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
  console.error("usage: test_fft1024_adpcm_aes256cbc_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. 8 x 1024-pt complex f32 FFT reference (64 KiB) */
const FFT_FRAMES = 8, FFT_N = 1024;
const fftIn = new Float32Array(FFT_FRAMES * FFT_N * 2);
{
  let s = 0xff102027 >>> 0;
  for (let i = 0; i < fftIn.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    fftIn[i] = ((s >>> 8) / 0x800000) - 1.0;
  }
}
const fftExp = new Float64Array(fftIn.length);
for (let f = 0; f < FFT_FRAMES; f++) {
  const re = new Float64Array(FFT_N), im = new Float64Array(FFT_N);
  const base = f * FFT_N * 2;
  for (let i = 0; i < FFT_N; i++) {
    let x = i, r = 0;
    for (let b = 0; b < 10; b++) { r = (r << 1) | (x & 1); x >>>= 1; }
    re[r] = fftIn[base + i * 2]; im[r] = fftIn[base + i * 2 + 1];
  }
  for (let len = 2; len <= FFT_N; len <<= 1) {
    const half = len >> 1;
    const ang = -2 * Math.PI / len;
    for (let i = 0; i < FFT_N; i += len) {
      for (let j = 0; j < half; j++) {
        const wr = Math.cos(ang * j), wi = Math.sin(ang * j);
        const xr = re[i + j + half], xi = im[i + j + half];
        const tr = wr * xr - wi * xi, ti = wr * xi + wi * xr;
        re[i + j + half] = re[i + j] - tr; im[i + j + half] = im[i + j] - ti;
        re[i + j] += tr; im[i + j] += ti;
      }
    }
  }
  for (let i = 0; i < FFT_N; i++) { fftExp[base + i * 2] = re[i]; fftExp[base + i * 2 + 1] = im[i]; }
}

/* 2. Official IMA-ADPCM 4-bit stereo reference (16 KiB -> 64 KiB) */
const IMA_IDX = [-1,-1,-1,-1,2,4,6,8,-1,-1,-1,-1,2,4,6,8];
const IMA_STEP = [
      7,    8,    9,   10,   11,   12,   13,   14,   16,   17,
     19,   21,   23,   25,   28,   31,   34,   37,   41,   45,
     50,   55,   60,   66,   73,   80,   88,   97,  107,  118,
    130,  143,  157,  173,  190,  209,  230,  253,  279,  307,
    337,  371,  408,  449,  494,  544,  598,  658,  724,  796,
    876,  963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066,
   2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358,
   5894, 6484, 7132, 7845, 8630, 9493,10442,11487,12635,13899,
  15289,16818,18500,20350,22385,24623,27086,29794,32767,
];
const imaIn = new Uint8Array(16384);
{
  let s = 0xad9c2027 >>> 0;
  for (let i = 0; i < imaIn.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; imaIn[i] = (s >>> 24) & 0xff; }
}
const imaExp = new Int16Array(32768);
{
  let pl = 0, il = 0, pr = 0, ir = 0;
  const dec = (nib, st) => {
    const step = IMA_STEP[st.i];
    let diff = step >> 3;
    if (nib & 4) diff += step;
    if (nib & 2) diff += step >> 1;
    if (nib & 1) diff += step >> 2;
    let p = st.p + ((nib & 8) ? -diff : diff);
    p = Math.max(-32768, Math.min(32767, p));
    let ni = Math.max(0, Math.min(88, st.i + IMA_IDX[nib & 15]));
    st.p = p; st.i = ni;
    return p;
  };
  const sl = { p: pl, i: il }, sr = { p: pr, i: ir };
  for (let i = 0; i < imaIn.length; i++) {
    imaExp[i * 2] = dec(imaIn[i] & 0x0f, sl);
    imaExp[i * 2 + 1] = dec((imaIn[i] >> 4) & 0x0f, sr);
  }
}
const imaExpSha = sha256Hex(new Uint8Array(imaExp.buffer));

/* 3. TLS Encrypt-then-MAC AES-256-CBC (PKCS#7) + HMAC-SHA256 via node:crypto */
const encKey = createHash("sha256").update("kwfex-aes256-cbc-enc-key").digest();
const macKey = createHash("sha256").update("kwfex-aes256-cbc-mac-key").digest();
const cbcIv  = createHash("sha256").update("kwfex-aes256-cbc-iv").digest().subarray(0, 16);
const cbcCtrl = Buffer.concat([encKey, macKey, cbcIv]);
const mkPt = (len) => {
  const buf = Buffer.alloc(len);
  let s = 0xcbc20270 ^ len;
  for (let i = 0; i < len; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; buf[i] = (s >>> 24) & 0xff; }
  return buf;
};
const makeCbcRef = (ptLen) => {
  const pt = mkPt(ptLen);
  const c = createCipheriv("aes-256-cbc", encKey, cbcIv);
  const ct = Buffer.concat([c.update(pt), c.final()]);
  const tag = createHmac("sha256", macKey).update(cbcIv).update(ct).digest();
  return { pt, ptSha: sha256Hex(pt), ct, ctSha: sha256Hex(ct), tag, tagHex: tag.toString("hex") };
};
const cbcFull = makeCbcRef(65520); /* -> 65536 B full block PKCS#7 pad */
const cbcOdd  = makeCbcRef(65513); /* -> 65520 B partial PKCS#7 pad (0x07) */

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

  const VA_FS    = 0x80_0600_0000n;
  const VA_FF    = 0x80_0620_0000n;
  const VA_FD    = 0x80_0640_0000n;
  const VA_IS    = 0x80_0660_0000n;
  const VA_IF    = 0x80_0670_0000n;
  const VA_ID    = 0x80_0690_0000n;
  const VA_CTRL  = 0x80_06b0_0000n;
  const VA_PT    = 0x80_06c0_0000n;
  const VA_CT    = 0x80_06e0_0000n;
  const VA_CTF   = 0x80_0700_0000n;
  const VA_OUT   = 0x80_0720_0000n;
  const VA_COW   = 0x80_0740_0000n;
  const VA_CODE  = 0x80_0750_0000n;

  h.mapRange(VA_FS, 65536); h.writeBytes(VA_FS, new Uint8Array(fftIn.buffer));
  h.mapRange(VA_FF, 65536, { fragmented: true }); h.writeBytes(VA_FF, new Uint8Array(fftIn.buffer));
  h.mapRange(VA_FD, 65536);
  h.mapRange(VA_IS, 16384); h.writeBytes(VA_IS, imaIn);
  h.mapRange(VA_IF, 16384, { fragmented: true }); h.writeBytes(VA_IF, imaIn);
  h.mapRange(VA_ID, 65536);
  h.mapRange(VA_CTRL, 4096); h.writeBytes(VA_CTRL, cbcCtrl);
  h.mapRange(VA_PT, 65536); h.writeBytes(VA_PT, cbcFull.pt);
  h.mapRange(VA_CT, 65536 + 4096);
  h.mapRange(VA_CTF, 65536, { fragmented: true });
  h.mapRange(VA_OUT, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. Radix-2 Cooley-Tukey 8 x 1024-pt complex f32 FFT */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_fft1024_batch8_v128_guestva(VA_FD, VA_FS, FFT_FRAMES) === 0,
    `${label} fft1024 batch8 ok`);
  const fHits = Number(ex.kwfex_inline_stats(PS_H));
  const fGot = new Float32Array(h.readBytes(VA_FD, 65536).buffer);
  let fMaxErr = 0;
  for (let i = 0; i < fGot.length; i++) {
    const e = Math.abs(fGot[i] - fftExp[i]);
    if (e > fMaxErr) fMaxErr = e;
  }
  ok(fMaxErr < 1e-4, `${label} fft1024 batch8 max_abs_err=${fMaxErr.toExponential(2)} < 1e-4`);
  ok(fHits <= 2 && h.loadU8Calls === 0, `${label} fft1024 batch8 hits=${fHits} <= 2`);
  ok(ex.portable_fft1024_batch8_v128_guestva(VA_FD, VA_FF, FFT_FRAMES) === 0,
    `${label} fft1024 batch8 fragmented ok`);
  ok(ex.portable_fft1024_batch8_v128_guestva(VA_COW, VA_FS, 2) === -5 &&
     ex.portable_fft1024_batch8_v128_guestva(VA_CODE, VA_FS, 2) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} fft1024 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Official IMA-ADPCM 4-bit stereo (16 KiB -> 64 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_ima_adpcm_stereo_64k_guestva(VA_ID, VA_IS, 16384) === 0 &&
     sha256Hex(h.readBytes(VA_ID, 65536)) === imaExpSha,
    `${label} ima-adpcm stereo 16K->64K exact`);
  const iHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(iHits <= 2 && h.loadU8Calls === 0, `${label} ima-adpcm hits=${iHits} <= 2`);
  ok(ex.portable_ima_adpcm_stereo_64k_guestva(VA_ID, VA_IF, 16384) === 0 &&
     sha256Hex(h.readBytes(VA_ID, 65536)) === imaExpSha,
    `${label} ima-adpcm fragmented exact`);
  ok(ex.portable_ima_adpcm_stereo_64k_guestva(VA_COW, VA_IS, 4096) === -5 &&
     ex.portable_ima_adpcm_stereo_64k_guestva(VA_CODE, VA_IS, 4096) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} ima-adpcm COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. TLS Encrypt-then-MAC AES-256-CBC (PKCS#7) + HMAC-SHA256 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_aes256_cbc_hmac_guestva(VA_CT, VA_PT, 65520, VA_CTRL, VA_CT + 65536n, 0) === 0,
    `${label} aes256-cbc+hmac seal 65520->65536 ok`);
  const cHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(cHits <= 3 && h.loadU8Calls === 0, `${label} aes256-cbc+hmac hits=${cHits} <= 3`);
  ok(sha256Hex(h.readBytes(VA_CT, 65536)) === cbcFull.ctSha &&
     Buffer.from(h.readBytes(VA_CT + 65536n, 32)).toString("hex") === cbcFull.tagHex,
    `${label} aes256-cbc+hmac 65520 seal matches node:crypto`);
  ok(ex.portable_aes256_cbc_hmac_guestva(VA_OUT, VA_CT, 65536, VA_CTRL, VA_CT + 65536n, 1) === 65520 &&
     sha256Hex(h.readBytes(VA_OUT, 65520)) === cbcFull.ptSha,
    `${label} aes256-cbc+hmac 65536 open round-trip exact`);
  h.writeBytes(VA_CTF, cbcFull.ct);
  ok(ex.portable_aes256_cbc_hmac_guestva(VA_OUT, VA_CTF, 65536, VA_CTRL, VA_CT + 65536n, 1) === 65520 &&
     sha256Hex(h.readBytes(VA_OUT, 65520)) === cbcFull.ptSha,
    `${label} aes256-cbc+hmac fragmented open exact`);
  h.writeBytes(VA_PT, cbcOdd.pt);
  ok(ex.portable_aes256_cbc_hmac_guestva(VA_CT, VA_PT, 65513, VA_CTRL, VA_CT + 65520n, 0) === 0 &&
     sha256Hex(h.readBytes(VA_CT, 65520)) === cbcOdd.ctSha &&
     Buffer.from(h.readBytes(VA_CT + 65520n, 32)).toString("hex") === cbcOdd.tagHex &&
     ex.portable_aes256_cbc_hmac_guestva(VA_OUT, VA_CT, 65520, VA_CTRL, VA_CT + 65520n, 1) === 65513 &&
     sha256Hex(h.readBytes(VA_OUT, 65513)) === cbcOdd.ptSha,
    `${label} aes256-cbc+hmac odd-len PKCS#7 65513->65520 round-trip exact`);
  h.writeBytes(VA_CT + 100n, Uint8Array.from([cbcOdd.ct[100] ^ 0x01]));
  ok(ex.portable_aes256_cbc_hmac_guestva(VA_OUT, VA_CT, 65520, VA_CTRL, VA_CT + 65520n, 1) === -8 &&
     ex.portable_aes256_cbc_hmac_guestva(VA_COW, VA_PT, 16384, VA_CTRL, VA_COW + 12288n, 0) === -5 &&
     ex.portable_aes256_cbc_hmac_guestva(VA_CODE, VA_PT, 16384, VA_CTRL, VA_CODE + 12288n, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} aes256-cbc+hmac tamper=-8 COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, fHits, fMaxErr, iHits, cHits };
}

const report = {
  schema: "kwfex-z3-fft1024-adpcm-aes256cbc-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_FFT1024_ADPCM_AES256CBC_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared fft1024_b8(err=${summary.up64.fMaxErr.toExponential(2)},hits=${summary.up64.fHits}) ima_adpcm_64k(hits=${summary.up64.iHits}) aes256_cbc_hmac_64k(hits=${summary.up64.cHits},tamper=-8) imports=12`);

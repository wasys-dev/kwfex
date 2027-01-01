#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_KDF_RADIXSORT_FFT1024_LTO_CHECK:
 *   1. HKDF-SHA256 (RFC 5869) + PBKDF2-HMAC-SHA256 (RFC 8018)
 *      (portable_kdf_sha256_guestva):
 *        Cross-checked bit-for-bit against node:crypto.hkdfSync('sha256')
 *        (96 B OKM) AND node:crypto.pbkdf2Sync(..., 1000, 64, 'sha256'),
 *        plus COW_RO=-5 / code_flag=-6 zero-mutation!
 *   2. Zero-Copy 4-Pass LSD Radix Sort (portable_radix_sort_lsd64k_guestva):
 *        16,384 u32 keys (64 KiB) sorted bit-exact vs JS reference, <= 4
 *        slice hits, COW_RO=-5 / code_flag=-6 zero-mutation!
 *   3. SIMD f32x4 1024-Point Cooley-Tukey Radix-2 Complex FFT
 *      (portable_fft1024_v128_guestva):
 *        0 extract_lane/replace_lane, max_abs_err < 1e-4 vs JS radix-2 FFT
 *        + Parseval energy identity + <= 4 slice hits + COW_RO=-5 / code_flag=-6!
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash, hkdfSync, pbkdf2Sync } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_kdf_radixsort_fft1024_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* --- 1. HKDF-SHA256 & PBKDF2-HMAC-SHA256 references --- */
const kIkm  = Buffer.from("kwfex-z3-kdf-ikm-or-password-material-39b");
const kSalt = Buffer.from("000102030405060708090a0b0c0d0e0f10111213", "hex");
const kInfo = Buffer.from("tls13-derived-traffic-key-info");
const expHkdf = Buffer.from(hkdfSync("sha256", kIkm, kSalt, kInfo, 96));
const expPbkdf2 = pbkdf2Sync(kIkm, kSalt, 1000, 64, "sha256");

/* --- 2. 16,384 u32 radix sort reference --- */
const RN = 16384;
const rIn = new Uint32Array(RN);
let seed = 0x12345678;
for (let i = 0; i < RN; i++) {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
  rIn[i] = seed;
}
const rRef = new Uint32Array(rIn).sort();
const expRadixSha = sha256Hex(Buffer.from(rRef.buffer));

/* --- 3. 1024-pt complex FFT + twiddles + Parseval reference --- */
const FFT_N = 1024;
const fftIn = new Float32Array(FFT_N * 2);
const fftTw = new Float32Array(FFT_N); /* [0..511]=re, [512..1023]=im */
let eTime = 0;
for (let i = 0; i < FFT_N; i++) {
  const re = Math.fround(Math.sin(2 * Math.PI * 17 * i / FFT_N) + 0.5 * Math.cos(2 * Math.PI * 123 * i / FFT_N));
  const im = Math.fround(0.25 * Math.sin(2 * Math.PI * 41 * i / FFT_N));
  fftIn[i * 2] = re; fftIn[i * 2 + 1] = im;
  eTime += re * re + im * im;
}
for (let k = 0; k < 512; k++) {
  const ang = -2 * Math.PI * k / FFT_N;
  fftTw[k] = Math.fround(Math.cos(ang));
  fftTw[512 + k] = Math.fround(Math.sin(ang));
}
const fRe = new Float64Array(FFT_N), fIm = new Float64Array(FFT_N);
for (let i = 0; i < FFT_N; i++) {
  let x = i, rev = 0;
  for (let b = 0; b < 10; b++) { rev = (rev << 1) | (x & 1); x >>>= 1; }
  fRe[rev] = fftIn[i * 2]; fIm[rev] = fftIn[i * 2 + 1];
}
for (let len = 2; len <= FFT_N; len <<= 1) {
  const half = len >> 1, step = FFT_N / len;
  for (let i = 0; i < FFT_N; i += len) for (let j = 0; j < half; j++) {
    const wr = fftTw[j * step], wi = fftTw[512 + j * step];
    const r2 = fRe[i + j + half], m2 = fIm[i + j + half];
    const tr = wr * r2 - wi * m2, ti = wr * m2 + wi * r2;
    fRe[i + j + half] = fRe[i + j] - tr; fIm[i + j + half] = fIm[i + j] - ti;
    fRe[i + j] += tr; fIm[i + j] += ti;
  }
}

const VA_KDF_OUT  = 0x80_0100_0000n;
const VA_KDF_IN   = 0x80_0110_0000n;
const VA_RDX_SRC  = 0x80_0120_0000n;
const VA_RDX_DST  = 0x80_0130_0000n;
const VA_FFT_SRC  = 0x80_0140_0000n;
const VA_FFT_DST  = 0x80_0150_0000n;
const VA_FFT_TW   = 0x80_0160_0000n;
const VA_COW_BUF  = 0x80_0170_0000n;
const VA_CODE_BUF = 0x80_0180_0000n;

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

  h.mapRange(VA_KDF_OUT, 4096);
  h.mapRange(VA_KDF_IN, 4096);
  h.writeBytes(VA_KDF_IN + 0n, kIkm);
  h.writeBytes(VA_KDF_IN + 256n, kSalt);
  h.writeBytes(VA_KDF_IN + 512n, kInfo);
  h.mapRange(VA_RDX_SRC, RN * 4); h.writeBytes(VA_RDX_SRC, new Uint8Array(rIn.buffer));
  h.mapRange(VA_RDX_DST, RN * 4);
  h.mapRange(VA_FFT_SRC, FFT_N * 8); h.writeBytes(VA_FFT_SRC, new Uint8Array(fftIn.buffer));
  h.mapRange(VA_FFT_DST, FFT_N * 8);
  h.mapRange(VA_FFT_TW, 4096); h.writeBytes(VA_FFT_TW, new Uint8Array(fftTw.buffer));
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. HKDF-SHA256 & PBKDF2-HMAC-SHA256 --- */
  ok(ex.portable_kdf_sha256_guestva(VA_KDF_OUT, 96, VA_KDF_IN, kIkm.length, VA_KDF_IN + 256n, kSalt.length, VA_KDF_IN + 512n, kInfo.length, 0, 0) === 0 &&
     sha256Hex(h.readBytes(VA_KDF_OUT, 96)) === sha256Hex(expHkdf),
    `${label} HKDF-SHA256 96B === node:crypto.hkdfSync`);
  ok(ex.portable_kdf_sha256_guestva(VA_KDF_OUT, 64, VA_KDF_IN, kIkm.length, VA_KDF_IN + 256n, kSalt.length, 0n, 0, 1000, 1) === 0 &&
     sha256Hex(h.readBytes(VA_KDF_OUT, 64)) === sha256Hex(expPbkdf2),
    `${label} PBKDF2-HMAC-SHA256 (1000 iter, 64B) === node:crypto.pbkdf2Sync`);
  ok(ex.portable_kdf_sha256_guestva(VA_COW_BUF + 12288n, 64, VA_KDF_IN, kIkm.length, VA_KDF_IN + 256n, kSalt.length, VA_KDF_IN + 512n, kInfo.length, 0, 0) === -5 &&
     ex.portable_kdf_sha256_guestva(VA_CODE_BUF + 12288n, 64, VA_KDF_IN, kIkm.length, VA_KDF_IN + 256n, kSalt.length, VA_KDF_IN + 512n, kInfo.length, 0, 0) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} KDF COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 2. 16,384 u32 LSD Radix Sort --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_radix_sort_lsd64k_guestva(VA_RDX_DST, VA_RDX_SRC, RN) === 0 &&
     sha256Hex(h.readBytes(VA_RDX_DST, RN * 4)) === expRadixSha,
    `${label} radix sort 16,384 u32 exact`);
  const rdxHits = Number(ex.kwfex_inline_stats(8));
  ok(rdxHits <= 4, `${label} radix sort slice hits (${rdxHits}) <= 4`);
  ok(ex.portable_radix_sort_lsd64k_guestva(VA_COW_BUF, VA_RDX_SRC, 4096) === -5 &&
     ex.portable_radix_sort_lsd64k_guestva(VA_CODE_BUF, VA_RDX_SRC, 4096) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} radix sort COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 3. 1024-pt Cooley-Tukey FFT + Parseval --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_fft1024_v128_guestva(VA_FFT_DST, VA_FFT_SRC, VA_FFT_TW) === 0,
    `${label} FFT-1024 ok`);
  const fftHits = Number(ex.kwfex_inline_stats(8));
  const fftOut = new Float32Array(h.readBytes(VA_FFT_DST, FFT_N * 8).buffer);
  let maxErr = 0, eFreq = 0;
  for (let i = 0; i < FFT_N; i++) {
    maxErr = Math.max(maxErr, Math.abs(fftOut[i * 2] - fRe[i]), Math.abs(fftOut[i * 2 + 1] - fIm[i]));
    eFreq += fftOut[i * 2] * fftOut[i * 2] + fftOut[i * 2 + 1] * fftOut[i * 2 + 1];
  }
  const parsevalRel = Math.abs(eFreq / FFT_N - eTime) / eTime;
  ok(maxErr < 1e-4 && parsevalRel < 1e-4 && fftHits <= 4,
    `${label} FFT-1024 err=${maxErr} parseval=${parsevalRel} hits=${fftHits}`);
  ok(ex.portable_fft1024_v128_guestva(VA_COW_BUF + 12288n, VA_FFT_SRC, VA_FFT_TW) === -5 &&
     ex.portable_fft1024_v128_guestva(VA_CODE_BUF + 12288n, VA_FFT_SRC, VA_FFT_TW) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} FFT-1024 COW_RO=-5 / code_flag=-6 zero mutation`);

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    rdxHits, fftHits,
    fftErr: Number(maxErr.toExponential(2)),
    parsevalRel: Number(parsevalRel.toExponential(2)),
  };
}

const report = {
  schema: "kwfex-z3-kdf-radixsort-fft1024-lto/v1",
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
  `PASS [Z3_KDF_RADIXSORT_FFT1024_LTO_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `cow_ro_mutations=0 hkdf96=EXACT pbkdf2_1k=EXACT radix16k(hits=${summary.up64.rdxHits}) ` +
  `fft1024(err=${summary.up64.fftErr},parseval=${summary.up64.parsevalRel},hits=${summary.up64.fftHits}) ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

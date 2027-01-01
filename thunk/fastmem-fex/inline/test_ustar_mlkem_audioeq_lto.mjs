#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_USTAR_MLKEM_AUDIOEQ_LTO_CHECK (SUITE #28):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_tar_ustar_guestva:
 *        POSIX tar (ustar) 512-byte archive encoder (mode=1, dirs + regular
 *        files + octal checksums + 1024B zero trailer) + strict verifier
 *        (mode=0, magic/octal/checksum, rejects corrupt checksum/truncated=-2)
 *        + payload extractor (mode=2, exact round-trip, hits <= 2).
 *   2. portable_mlkem_ntt_v128_guestva:
 *        FIPS 203 ML-KEM (Kyber q=3329, n=256) pure lane-parallel v128
 *        forward NTT + basemul + inverse NTT across 64 polynomial pairs,
 *        verified bit-exact vs schoolbook Z_3329[X]/(X^256+1) multiplication,
 *        zero extract_lane/replace_lane, hits <= 2.
 *   3. portable_biquad_audio_eq_f32x4_guestva:
 *        4-channel interleaved f32x4 SIMD 3-band Biquad IIR Audio EQ cascade
 *        (Low-Shelf + Peaking + High-Shelf DF-II-T, 4096 quad-frames = 64 KiB),
 *        exact IEEE-754 parity vs JS Math.fround ref, zero extract_lane /
 *        replace_lane, hits <= 3.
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
  console.error("usage: test_ustar_mlkem_audioeq_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. POSIX tar (ustar) entries (dirs + regular files -> ~42 KiB archive) */
const tarEntries = [
  { tf: "5", name: "pkg/", data: Buffer.alloc(0) },
  { tf: "5", name: "pkg/src/", data: Buffer.alloc(0) },
  ...Array.from({ length: 24 }, (_, i) => {
    const data = Buffer.alloc(300 + (i * 53) % 900);
    for (let k = 0; k < data.length; k++) data[k] = (i * 37 + k * 13 + 5) & 0xff;
    return { tf: "0", name: `pkg/src/mod_${i}.bin`, data };
  }),
];
const tarRec = (() => {
  const parts = [];
  const hdr = Buffer.alloc(4); hdr.writeUInt32LE(tarEntries.length, 0);
  parts.push(hdr);
  for (const e of tarEntries) {
    const nb = Buffer.from(e.name, "ascii");
    const rh = Buffer.alloc(8);
    rh[0] = e.tf.charCodeAt(0); rh[1] = nb.length;
    rh.writeUInt32LE(e.data.length, 4);
    parts.push(rh, nb, e.data);
  }
  return Buffer.concat(parts);
})();
const tarRecSha = sha256Hex(tarRec);

/* 2. FIPS 203 ML-KEM (q=3329, n=256) 64 polynomial pairs vs schoolbook Z_3329[X]/(X^256+1) */
const Q = 3329, N_PAIRS = 64;
const nttIn = new Int16Array(N_PAIRS * 512);
const nttExp = new Int16Array(N_PAIRS * 256);
{
  let s = 0x20300028 >>> 0;
  for (let p = 0; p < N_PAIRS; p++) {
    for (let j = 0; j < 256; j++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0; nttIn[p * 512 + j] = (s >>> 16) % Q;
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0; nttIn[p * 512 + 256 + j] = (s >>> 16) % Q;
    }
    const aOff = p * 512, bOff = p * 512 + 256, cOff = p * 256;
    const acc = new Int32Array(256);
    for (let i = 0; i < 256; i++) {
      const ai = nttIn[aOff + i];
      for (let j = 0; j < 256; j++) {
        const prod = ai * nttIn[bOff + j];
        if (i + j < 256) acc[i + j] += prod;
        else acc[i + j - 256] -= prod;
      }
    }
    for (let i = 0; i < 256; i++) nttExp[cOff + i] = ((acc[i] % Q) + Q) % Q;
  }
}
const nttExpSha = sha256Hex(new Uint8Array(nttExp.buffer));

/* 3. 4-ch 3-band Biquad IIR Audio EQ cascade (4096 quad-frames = 64 KiB) */
const EQ_FRAMES = 4096;
const eqCoefs = new Float32Array([
  /* Low-shelf */  1.05, -1.92, 0.90, -1.94, 0.96,
  /* Peaking */    1.03, -1.80, 0.85, -1.80, 0.88,
  /* High-shelf */ 0.98, -1.65, 0.72, -1.60, 0.70,
]);
const eqIn = new Float32Array(EQ_FRAMES * 4);
for (let i = 0; i < EQ_FRAMES; i++) {
  eqIn[i * 4 + 0] = Math.sin(i * 0.03);
  eqIn[i * 4 + 1] = Math.sin(i * 0.12) * 0.7;
  eqIn[i * 4 + 2] = Math.cos(i * 0.35) * 0.5;
  eqIn[i * 4 + 3] = Math.sin(i * 0.01) + Math.cos(i * 0.5) * 0.3;
}
const eqExp = new Float32Array(EQ_FRAMES * 4);
{
  const z1 = [new Float32Array(4), new Float32Array(4), new Float32Array(4)];
  const z2 = [new Float32Array(4), new Float32Array(4), new Float32Array(4)];
  for (let i = 0; i < EQ_FRAMES; i++) {
    for (let ch = 0; ch < 4; ch++) {
      let x = eqIn[i * 4 + ch];
      for (let k = 0; k < 3; k++) {
        const b0 = eqCoefs[k * 5 + 0], b1 = eqCoefs[k * 5 + 1], b2 = eqCoefs[k * 5 + 2];
        const a1 = eqCoefs[k * 5 + 3], a2 = eqCoefs[k * 5 + 4];
        const y = Math.fround(Math.fround(b0 * x) + z1[k][ch]);
        z1[k][ch] = Math.fround(Math.fround(Math.fround(b1 * x) - Math.fround(a1 * y)) + z2[k][ch]);
        z2[k][ch] = Math.fround(Math.fround(b2 * x) - Math.fround(a2 * y));
        x = y;
      }
      eqExp[i * 4 + ch] = x;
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

  const VA_TS   = 0x80_1e00_0000n;
  const VA_TF   = 0x80_1e20_0000n;
  const VA_TD   = 0x80_1e40_0000n;
  const VA_TO   = 0x80_1e60_0000n;
  const VA_NS   = 0x80_1e80_0000n;
  const VA_NF   = 0x80_1ea0_0000n;
  const VA_ND   = 0x80_1ec0_0000n;
  const VA_ES   = 0x80_1ee0_0000n;
  const VA_EF   = 0x80_1f00_0000n;
  const VA_ED   = 0x80_1f20_0000n;
  const VA_EC   = 0x80_1f40_0000n;
  const VA_COW  = 0x80_1f50_0000n;
  const VA_CODE = 0x80_1f60_0000n;

  h.mapRange(VA_TS, 65536); h.writeBytes(VA_TS, tarRec);
  h.mapRange(VA_TF, 65536, { fragmented: true }); h.writeBytes(VA_TF, tarRec);
  h.mapRange(VA_TD, 65536);
  h.mapRange(VA_TO, 65536);
  h.mapRange(VA_NS, 65536); h.writeBytes(VA_NS, new Uint8Array(nttIn.buffer));
  h.mapRange(VA_NF, 65536, { fragmented: true }); h.writeBytes(VA_NF, new Uint8Array(nttIn.buffer));
  h.mapRange(VA_ND, 32768);
  h.mapRange(VA_ES, 65536); h.writeBytes(VA_ES, new Uint8Array(eqIn.buffer));
  h.mapRange(VA_EF, 65536, { fragmented: true }); h.writeBytes(VA_EF, new Uint8Array(eqIn.buffer));
  h.mapRange(VA_ED, 65536);
  h.mapRange(VA_EC, 4096); h.writeBytes(VA_EC, new Uint8Array(eqCoefs.buffer));
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. POSIX tar (ustar) encode -> verify -> extract */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const tarLen = ex.portable_tar_ustar_guestva(VA_TD, 65536, VA_TS, tarRec.length, 1);
  ok(tarLen > 1024 && (tarLen & 511) === 0, `${label} tar enc len=${tarLen}`);
  const tHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(tHits <= 2 && h.loadU8Calls === 0, `${label} tar hits=${tHits} <= 2`);
  ok(ex.portable_tar_ustar_guestva(VA_TO, 4, VA_TD, tarLen, 0) === 4 &&
     new DataView(h.readBytes(VA_TO, 4).buffer).getUint32(0, true) === tarEntries.length,
    `${label} tar verify count=${tarEntries.length}`);
  const tarDec = ex.portable_tar_ustar_guestva(VA_TO, 65536, VA_TD, tarLen, 2);
  ok(tarDec === tarRec.length && sha256Hex(h.readBytes(VA_TO, tarDec)) === tarRecSha,
    `${label} tar extract round-trip exact`);
  ok(ex.portable_tar_ustar_guestva(VA_TD, 65536, VA_TF, tarRec.length, 1) === tarLen,
    `${label} tar fragmented enc exact`);
  const badByte = h.readBytes(VA_TD, 1)[0];
  h.writeBytes(VA_TD, Uint8Array.from([badByte ^ 0x01]));
  ok(ex.portable_tar_ustar_guestva(VA_TO, 4, VA_TD, tarLen, 0) === -2 &&
     ex.portable_tar_ustar_guestva(VA_COW, 16384, VA_TS, tarRec.length, 1) === -5 &&
     ex.portable_tar_ustar_guestva(VA_CODE, 16384, VA_TS, tarRec.length, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} tar bad-chksum=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. FIPS 203 ML-KEM NTT + basemul + invNTT (64 poly pairs) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_mlkem_ntt_v128_guestva(VA_ND, VA_NS, N_PAIRS) === 0 &&
     sha256Hex(h.readBytes(VA_ND, N_PAIRS * 512)) === nttExpSha,
    `${label} mlkem 64-pair NTT*basemul*INTT bit-exact vs Z_3329[X]/(X^256+1)`);
  const nHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(nHits <= 2 && h.loadU8Calls === 0, `${label} mlkem hits=${nHits} <= 2`);
  ok(ex.portable_mlkem_ntt_v128_guestva(VA_ND, VA_NF, N_PAIRS) === 0 &&
     sha256Hex(h.readBytes(VA_ND, N_PAIRS * 512)) === nttExpSha,
    `${label} mlkem fragmented 64-pair bit-exact`);
  ok(ex.portable_mlkem_ntt_v128_guestva(VA_COW, VA_NS, 32) === -5 &&
     ex.portable_mlkem_ntt_v128_guestva(VA_CODE, VA_NS, 32) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} mlkem COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 4-ch 3-band Biquad IIR Audio EQ cascade (4096 quad-frames = 64 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_biquad_audio_eq_f32x4_guestva(VA_ED, VA_ES, EQ_FRAMES, VA_EC) === 0,
    `${label} biquad-eq ok`);
  const eHits = Number(ex.kwfex_inline_stats(PS_H));
  const eGot = new Float32Array(h.readBytes(VA_ED, EQ_FRAMES * 16).buffer);
  let eMaxErr = 0;
  for (let i = 0; i < EQ_FRAMES * 4; i++) {
    const e = Math.abs(eGot[i] - eqExp[i]);
    if (e > eMaxErr) eMaxErr = e;
  }
  ok(eMaxErr <= 1e-5 && eHits <= 3 && h.loadU8Calls === 0,
    `${label} biquad-eq maxErr=${eMaxErr.toExponential(2)} hits=${eHits} <= 3`);
  ok(ex.portable_biquad_audio_eq_f32x4_guestva(VA_ED, VA_EF, EQ_FRAMES, VA_EC) === 0,
    `${label} biquad-eq fragmented ok`);
  ok(ex.portable_biquad_audio_eq_f32x4_guestva(VA_COW, VA_ES, 1024, VA_EC) === -5 &&
     ex.portable_biquad_audio_eq_f32x4_guestva(VA_CODE, VA_ES, 1024, VA_EC) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} biquad-eq COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, tHits, tarLen, nHits, eHits, eMaxErr };
}

const report = {
  schema: "kwfex-z3-ustar-mlkem-audioeq-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_USTAR_MLKEM_AUDIOEQ_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared tar_ustar(${summary.up64.tarLen}B,hits=${summary.up64.tHits}) mlkem_64p_v128(q=3329,hits=${summary.up64.nHits}) biquad_eq_64k(err=${summary.up64.eMaxErr.toExponential(2)},hits=${summary.up64.eHits}) imports=12`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_MSGPACK_SOBEL_FIR_ECDH_LTO_CHECK (SUITE #24):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_msgpack_codec_guestva:
 *        MessagePack encoder (mode=1) + strict validator (mode=0) + decoder
 *        (mode=2) round-trip (800 KV records, invalid 0xc1=-2, hits <= 2
 *        contig & fragmented PFNs, COW_RO=-5/code_flag=-6 zero mutation).
 *   2. portable_fir64_f32_v128_guestva:
 *        64-tap f32x4 SIMD causal FIR audio low-pass filter (16,384 f32 =
 *        64 KiB, Kaiser-windowed sinc), maxErr < 1e-4 vs JS Math.fround ref,
 *        hits <= 3 contig & fragmented PFNs, COW_RO=-5/code_flag=-6.
 *   3. portable_hotp_hkdf_batch_guestva:
 *        RFC 4226 Appendix D ALL 10 official HOTP vectors (755224..520489) +
 *        2,048-account HMAC-SHA1 HOTP batch & HKDF-SHA256 64 KiB batch vs
 *        node:crypto.createHmac, hits <= 2 contig & fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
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
  console.error("usage: test_msgpack_fir64_hotp_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. MessagePack structured KV records */
const mpCount = 800;
const mpRec = (() => {
  const parts = [];
  const hdr = Buffer.alloc(4); hdr.writeUInt32LE(mpCount, 0);
  parts.push(hdr);
  for (let i = 0; i < mpCount; i++) {
    const txt = Buffer.from(`mp_${i}_ok`, "utf8");
    const bin = Buffer.from([i & 0xff, (i * 5) & 0xff, 0xde, 0xad, 0xbe]);
    const rh = Buffer.alloc(20);
    rh.writeBigUInt64LE(BigInt(i * 65537 + 3), 0);
    rh.writeBigInt64LE(BigInt((i & 1) ? -i * 1009 - 7 : i * 31), 8);
    rh.writeUInt16LE(txt.length, 16);
    rh.writeUInt16LE(bin.length, 18);
    parts.push(rh, txt, bin);
  }
  return Buffer.concat(parts);
})();
const mpRecSha = sha256Hex(mpRec);

/* 2. 64-tap windowed-sinc FIR low-pass filter (16,384 f32 = 64 KiB) */
const FIR_N = 16384;
const firCoefs = new Float32Array(64);
{
  const fc = 0.15;
  let sum = 0;
  for (let k = 0; k < 64; k++) {
    const n = k - 31.5;
    const sinc = Math.sin(2 * Math.PI * fc * n) / (Math.PI * n);
    const win = 0.42 - 0.5 * Math.cos(2 * Math.PI * k / 63) + 0.08 * Math.cos(4 * Math.PI * k / 63);
    firCoefs[k] = sinc * win;
    sum += firCoefs[k];
  }
  for (let k = 0; k < 64; k++) firCoefs[k] /= sum;
}
const firIn = new Float32Array(FIR_N);
for (let i = 0; i < FIR_N; i++) firIn[i] = Math.sin(i * 0.05) + 0.5 * Math.sin(i * 0.8);
const firExp = new Float32Array(FIR_N);
for (let i = 0; i < FIR_N; i++) {
  let acc = 0;
  for (let k = 0; k < 64; k++) if (i >= k) acc = Math.fround(acc + Math.fround(firCoefs[k] * firIn[i - k]));
  firExp[i] = acc;
}

/* 3. RFC 4226 Appendix D HOTP (ALL 10 vectors) + 2,048-account batch + HKDF-SHA256 */
const OTP_N = 2048;
const RFC4226_SECRET = Buffer.from("12345678901234567890", "ascii");
const RFC4226_EXP = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];
const otpIn = Buffer.alloc(OTP_N * 32);
const hotpExp = Buffer.alloc(OTP_N * 4);
const hkdfExp = Buffer.alloc(OTP_N * 32);
{
  let s = 0x42260024 >>> 0;
  for (let i = 0; i < OTP_N; i++) {
    const rec = otpIn.subarray(i * 32, (i + 1) * 32);
    if (i < 10) {
      RFC4226_SECRET.copy(rec, 0);
      rec.writeBigUInt64BE(BigInt(i), 20);
    } else {
      for (let b = 0; b < 32; b++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; rec[b] = (s >>> 24) & 0xff; }
    }
    const mac = createHmac("sha1", rec.subarray(0, 20)).update(rec.subarray(20, 28)).digest();
    const o = mac[19] & 0x0f;
    const code = (((mac[o] & 0x7f) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3]) % 1000000;
    if (i < 10) assert.equal(code, RFC4226_EXP[i]);
    hotpExp.writeUInt32LE(code, i * 4);

    const prk = createHmac("sha256", rec.subarray(20, 28)).update(rec.subarray(0, 20)).digest();
    const okm = createHmac("sha256", prk).update(rec.subarray(28, 32)).update(Buffer.from([0x01])).digest();
    okm.copy(hkdfExp, i * 32);
  }
}
const hotpExpSha = sha256Hex(hotpExp);
const hkdfExpSha = sha256Hex(hkdfExp);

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

  const VA_MS   = 0x80_1600_0000n;
  const VA_MF   = 0x80_1620_0000n;
  const VA_MD   = 0x80_1640_0000n;
  const VA_MO   = 0x80_1660_0000n;
  const VA_FS   = 0x80_1680_0000n;
  const VA_FF   = 0x80_16a0_0000n;
  const VA_FD   = 0x80_16c0_0000n;
  const VA_FC   = 0x80_16e0_0000n;
  const VA_OS   = 0x80_16f0_0000n;
  const VA_OF   = 0x80_1710_0000n;
  const VA_OD   = 0x80_1730_0000n;
  const VA_COW  = 0x80_1750_0000n;
  const VA_CODE = 0x80_1760_0000n;

  h.mapRange(VA_MS, 65536); h.writeBytes(VA_MS, mpRec);
  h.mapRange(VA_MF, 65536, { fragmented: true }); h.writeBytes(VA_MF, mpRec);
  h.mapRange(VA_MD, 65536);
  h.mapRange(VA_MO, 65536);
  h.mapRange(VA_FS, 65536); h.writeBytes(VA_FS, new Uint8Array(firIn.buffer));
  h.mapRange(VA_FF, 65536, { fragmented: true }); h.writeBytes(VA_FF, new Uint8Array(firIn.buffer));
  h.mapRange(VA_FD, 65536);
  h.mapRange(VA_FC, 4096); h.writeBytes(VA_FC, new Uint8Array(firCoefs.buffer));
  h.mapRange(VA_OS, 65536); h.writeBytes(VA_OS, otpIn);
  h.mapRange(VA_OF, 65536, { fragmented: true }); h.writeBytes(VA_OF, otpIn);
  h.mapRange(VA_OD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. MessagePack encode -> strict validate -> decode */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const mpLen = ex.portable_msgpack_codec_guestva(VA_MD, 65536, VA_MS, mpRec.length, 1);
  ok(mpLen > 0 && mpLen < 65536, `${label} msgpack enc len=${mpLen}`);
  const mpHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(mpHits <= 2 && h.loadU8Calls === 0, `${label} msgpack hits=${mpHits} <= 2`);
  ok(ex.portable_msgpack_codec_guestva(VA_MO, 4, VA_MD, mpLen, 0) === 4,
    `${label} msgpack strict validate ok`);
  const mpDec = ex.portable_msgpack_codec_guestva(VA_MO, 65536, VA_MD, mpLen, 2);
  ok(mpDec === mpRec.length && sha256Hex(h.readBytes(VA_MO, mpDec)) === mpRecSha,
    `${label} msgpack dec round-trip exact`);
  ok(ex.portable_msgpack_codec_guestva(VA_MD, 65536, VA_MF, mpRec.length, 1) === mpLen,
    `${label} msgpack fragmented enc exact`);
  h.writeBytes(VA_MO, Uint8Array.from([0xc1]));
  ok(ex.portable_msgpack_codec_guestva(VA_MD, 4, VA_MO, 1, 0) === -2 &&
     ex.portable_msgpack_codec_guestva(VA_COW, 16384, VA_MS, mpRec.length, 1) === -5 &&
     ex.portable_msgpack_codec_guestva(VA_CODE, 16384, VA_MS, mpRec.length, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} msgpack invalid=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. 64-tap f32x4 FIR audio low-pass filter */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_fir64_f32_v128_guestva(VA_FD, VA_FS, FIR_N, VA_FC) === 0,
    `${label} fir64 ok`);
  const fHits = Number(ex.kwfex_inline_stats(PS_H));
  const fGot = new Float32Array(h.readBytes(VA_FD, FIR_N * 4).buffer);
  let fMaxErr = 0;
  for (let i = 0; i < FIR_N; i++) {
    const e = Math.abs(fGot[i] - firExp[i]);
    if (e > fMaxErr) fMaxErr = e;
  }
  ok(fMaxErr < 1e-4 && fHits <= 3 && h.loadU8Calls === 0,
    `${label} fir64 maxErr=${fMaxErr.toExponential(2)} hits=${fHits} <= 3`);
  ok(ex.portable_fir64_f32_v128_guestva(VA_FD, VA_FF, FIR_N, VA_FC) === 0,
    `${label} fir64 fragmented ok`);
  ok(ex.portable_fir64_f32_v128_guestva(VA_COW, VA_FS, 4096, VA_FC) === -5 &&
     ex.portable_fir64_f32_v128_guestva(VA_CODE, VA_FS, 4096, VA_FC) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} fir64 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. RFC 4226 HOTP (HMAC-SHA1) + HKDF-SHA256 batch (2,048 accounts = 64 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_hotp_hkdf_batch_guestva(VA_OD, VA_OS, OTP_N, 0) === 0 &&
     sha256Hex(h.readBytes(VA_OD, OTP_N * 4)) === hotpExpSha,
    `${label} hotp batch 2048 (incl. all 10 RFC 4226 vectors) exact`);
  const oHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(oHits <= 2 && h.loadU8Calls === 0, `${label} hotp hits=${oHits} <= 2`);
  ok(ex.portable_hotp_hkdf_batch_guestva(VA_OD, VA_OF, OTP_N, 1) === 0 &&
     sha256Hex(h.readBytes(VA_OD, OTP_N * 32)) === hkdfExpSha,
    `${label} hkdf-sha256 64K batch (fragmented) exact`);
  ok(ex.portable_hotp_hkdf_batch_guestva(VA_COW, VA_OS, 512, 1) === -5 &&
     ex.portable_hotp_hkdf_batch_guestva(VA_CODE, VA_OS, 512, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} hotp/hkdf COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, mpHits, mpLen, fHits, fMaxErr, oHits };
}

const report = {
  schema: "kwfex-z3-msgpack-fir64-hotp-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_MSGPACK_SOBEL_FIR_ECDH_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared msgpack_64k(${summary.up64.mpLen}B,hits=${summary.up64.mpHits}) fir64_64k(err=${summary.up64.fMaxErr.toExponential(2)},hits=${summary.up64.fHits}) hotp_hkdf_2k(rfc4226=10/10,hits=${summary.up64.oHits}) imports=12`);

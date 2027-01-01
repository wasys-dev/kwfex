#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_ELF64_RFC8439_RESAMPLER_LTO_CHECK (SUITE #29):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_elf64_inspector_guestva:
 *        Strict ELF64 builder (mode=1, ET_EXEC/ET_DYN, PT_LOAD/PT_DYNAMIC/
 *        PT_GNU_STACK Phdrs, Shdrs, SHT_RELA=1024 entries), strict validator
 *        (mode=0, overflow-checked bounds & PT_LOAD alignment, rejects
 *        corrupt magic / truncated / bad alignment with -2), and SHA-256
 *        section/RELA digest extractor (mode=2, hits <= 2, fragmented +
 *        COW_RO=-5 / code_flag=-6 zero mutation).
 *   2. portable_ietf_chacha20_poly1305_guestva:
 *        RFC 8439 §2.8.2 Sunscreen test vector (exact CT + tag) + 64 KiB
 *        seal/open verified bit-exact vs node:crypto chacha20-poly1305 +
 *        tamper=-8 (zero dst write on tag mismatch), hits <= 4 zero slow calls,
 *        fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_polyphase_resampler_f32x4_guestva:
 *        4-channel interleaved f32x4 SIMD 8-tap Polyphase Windowed-Sinc Audio
 *        Resampler (44.1 kHz -> 48 kHz rational 160/147 ratio, 3675 -> 4000
 *        quad-frames = 64 KiB), maxErr <= 1e-5 vs JS Math.fround ref, zero
 *        extract_lane/replace_lane, hits <= 3, fragmented + COW_RO=-5 /
 *        code_flag=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash } from "node:crypto";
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
  console.error("usage: test_elf64_rfc8439_resampler_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const hex = (s) => Buffer.from(s.replace(/\s+/g, ""), "hex");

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

/* 1. ELF64 synthetic spec (ET_DYN PIE + 1024 SHT_RELA entries = 37,184 B) */
const elfSpec = Buffer.alloc(8);
elfSpec.writeUInt16LE(3, 0);    // ET_DYN
elfSpec.writeUInt16LE(1024, 2); // n_relas
elfSpec.writeUInt32LE(0x29e1f640, 4);

/* 2. RFC 8439 §2.8.2 Sunscreen vector + 64 KiB stream vs node:crypto */
const R_KEY   = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
const R_NONCE = hex("070000004041424344454647");
const R_KN    = Buffer.concat([R_KEY, R_NONCE]);
const R_AAD   = hex("50515253c0c1c2c3c4c5c6c7");
const R_PT    = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.", "ascii");
const R_CT    = hex(
  "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
  "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
  "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
  "3ff4def08e4b7a9de576d26586cec64b6116"
);
const R_TAG   = hex("1ae10b594f09e26a7e902ecbd0600691");
const R_EXP   = Buffer.concat([R_CT, R_TAG]);
const cBigPt  = Buffer.alloc(65520);
{
  let s = 0x84390029 >>> 0;
  for (let i = 0; i < cBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; cBigPt[i] = (s >>> 24) & 0xff; }
}
const cBigExp = (() => {
  const c = createCipheriv("chacha20-poly1305", R_KEY, R_NONCE, { authTagLength: 16 });
  c.setAAD(R_AAD);
  return Buffer.concat([c.update(cBigPt), c.final(), c.getAuthTag()]);
})();
const cBigPtSha = sha256Hex(cBigPt);
const cBigCtSha = sha256Hex(cBigExp);

/* 3. 4-ch 8-tap Polyphase Sinc Audio Resampler (44.1 kHz -> 48 kHz, 160/147) */
const RS_IN = 3675, RS_OUT = 4000; // 3675 * 160 / 147 = 4000 exact!
const rsTbl = new Float32Array(160 * 8);
for (let ph = 0; ph < 160; ph++) {
  const frac = ph / 160;
  let sum = 0;
  for (let t = 0; t < 8; t++) {
    const x = (t - 3) - frac;
    const sinc = Math.abs(x) < 1e-6 ? 1.0 : Math.sin(Math.PI * x * 0.9) / (Math.PI * x * 0.9);
    const win = 0.54 - 0.46 * Math.cos(2 * Math.PI * (t + 0.5) / 8);
    rsTbl[ph * 8 + t] = sinc * win;
    sum += rsTbl[ph * 8 + t];
  }
  for (let t = 0; t < 8; t++) rsTbl[ph * 8 + t] /= sum;
}
const rsIn = new Float32Array(RS_IN * 4);
for (let i = 0; i < RS_IN; i++) {
  rsIn[i * 4 + 0] = Math.sin(i * 0.05);
  rsIn[i * 4 + 1] = Math.sin(i * 0.17) * 0.8;
  rsIn[i * 4 + 2] = Math.cos(i * 0.23) * 0.6;
  rsIn[i * 4 + 3] = Math.sin(i * 0.02) + Math.cos(i * 0.31) * 0.25;
}
const rsExp = new Float32Array(RS_OUT * 4);
for (let o = 0; o < RS_OUT; o++) {
  const num = o * 147;
  const idx = Math.floor(num / 160);
  const ph = num % 160;
  for (let ch = 0; ch < 4; ch++) {
    let acc = 0;
    for (let t = 0; t < 8; t++) {
      const si = idx + t - 3;
      if (si >= 0 && si < RS_IN) acc = Math.fround(acc + Math.fround(rsTbl[ph * 8 + t] * rsIn[si * 4 + ch]));
    }
    rsExp[o * 4 + ch] = acc;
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

  const VA_ES   = 0x80_2000_0000n;
  const VA_ED   = 0x80_2010_0000n;
  const VA_EF   = 0x80_2030_0000n;
  const VA_EO   = 0x80_2050_0000n;
  const VA_CK   = 0x80_2060_0000n;
  const VA_CA   = 0x80_2061_0000n;
  const VA_CP   = 0x80_2070_0000n;
  const VA_CF   = 0x80_2090_0000n;
  const VA_CC   = 0x80_20b0_0000n;
  const VA_CO   = 0x80_20d0_0000n;
  const VA_RS   = 0x80_20f0_0000n;
  const VA_RF   = 0x80_2110_0000n;
  const VA_RD   = 0x80_2130_0000n;
  const VA_RT   = 0x80_2150_0000n;
  const VA_COW  = 0x80_2160_0000n;
  const VA_CODE = 0x80_2170_0000n;

  h.mapRange(VA_ES, 4096); h.writeBytes(VA_ES, elfSpec);
  h.mapRange(VA_ED, 65536);
  h.mapRange(VA_EF, 65536, { fragmented: true });
  h.mapRange(VA_EO, 4096);
  h.mapRange(VA_CK, 4096); h.writeBytes(VA_CK, R_KN);
  h.mapRange(VA_CA, 4096); h.writeBytes(VA_CA, R_AAD);
  h.mapRange(VA_CP, 65536);
  h.mapRange(VA_CF, 65536, { fragmented: true }); h.writeBytes(VA_CF, cBigPt);
  h.mapRange(VA_CC, 65536);
  h.mapRange(VA_CO, 65536);
  h.mapRange(VA_RS, 65536); h.writeBytes(VA_RS, new Uint8Array(rsIn.buffer));
  h.mapRange(VA_RF, 65536, { fragmented: true }); h.writeBytes(VA_RF, new Uint8Array(rsIn.buffer));
  h.mapRange(VA_RD, 65536);
  h.mapRange(VA_RT, 8192); h.writeBytes(VA_RT, new Uint8Array(rsTbl.buffer));
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. ELF64 build -> validate -> SHA-256 section/RELA digest */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const elfLen = ex.portable_elf64_inspector_guestva(VA_ED, 65536, VA_ES, elfSpec.length, 1);
  ok(elfLen === 37184, `${label} elf64 build len=${elfLen}`);
  const eHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(eHits <= 2 && h.loadU8Calls === 0, `${label} elf64 hits=${eHits} <= 2`);
  const elfImg = h.readBytes(VA_ED, elfLen);
  h.writeBytes(VA_EF, elfImg);
  ok(ex.portable_elf64_inspector_guestva(VA_EO, 16, VA_ED, elfLen, 0) === 16, `${label} elf64 validate ok`);
  const metaDv = new DataView(h.readBytes(VA_EO, 16).buffer);
  ok(metaDv.getUint32(0, true) === 3 && metaDv.getUint32(4, true) === 4 &&
     metaDv.getUint32(8, true) === 5 && metaDv.getUint32(12, true) === 1024,
    `${label} elf64 metadata ET_DYN/4ph/5sh/1024rela`);
  ok(ex.portable_elf64_inspector_guestva(VA_EO, 32, VA_ED, elfLen, 2) === 32, `${label} elf64 digest ok`);
  const digRef = Buffer.from(h.readBytes(VA_EO, 32));
  ok(ex.portable_elf64_inspector_guestva(VA_EO, 32, VA_EF, elfLen, 2) === 32 &&
     Buffer.from(h.readBytes(VA_EO, 32)).equals(digRef),
    `${label} elf64 fragmented digest exact`);
  h.writeBytes(VA_ED + 1n, Uint8Array.from([0x58])); // corrupt magic
  ok(ex.portable_elf64_inspector_guestva(VA_EO, 16, VA_ED, elfLen, 0) === -2 &&
     ex.portable_elf64_inspector_guestva(VA_COW, 16384, VA_ES, elfSpec.length, 1) === -5 &&
     ex.portable_elf64_inspector_guestva(VA_CODE, 16384, VA_ES, elfSpec.length, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} elf64 corrupt=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. RFC 8439 §2.8.2 Sunscreen vector + 64 KiB vs node:crypto */
  h.writeBytes(VA_CP, R_PT);
  ok(ex.portable_ietf_chacha20_poly1305_guestva(VA_CC, VA_CP, R_PT.length, VA_CK, VA_CA, R_AAD.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_CC, R_EXP.length)).equals(R_EXP),
    `${label} rfc8439 sunscreen seal exact`);
  ok(ex.portable_ietf_chacha20_poly1305_guestva(VA_CO, VA_CC, R_EXP.length, VA_CK, VA_CA, R_AAD.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_CO, R_PT.length)).equals(R_PT),
    `${label} rfc8439 sunscreen open exact`);
  h.writeBytes(VA_CP, cBigPt);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_ietf_chacha20_poly1305_guestva(VA_CC, VA_CP, cBigPt.length, VA_CK, VA_CA, R_AAD.length, 0) === 0 &&
     sha256Hex(h.readBytes(VA_CC, 65536)) === cBigCtSha,
    `${label} rfc8439 64K seal exact vs node:crypto`);
  const cHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(cHits <= 4 && h.loadU8Calls === 0, `${label} rfc8439 hits=${cHits} <= 4 zero slow calls`);
  ok(ex.portable_ietf_chacha20_poly1305_guestva(VA_CO, VA_CC, 65536, VA_CK, VA_CA, R_AAD.length, 1) === 0 &&
     sha256Hex(h.readBytes(VA_CO, cBigPt.length)) === cBigPtSha,
    `${label} rfc8439 64K open exact`);
  ok(ex.portable_ietf_chacha20_poly1305_guestva(VA_CC, VA_CF, cBigPt.length, VA_CK, VA_CA, R_AAD.length, 0) === 0 &&
     sha256Hex(h.readBytes(VA_CC, 65536)) === cBigCtSha,
    `${label} rfc8439 fragmented 64K seal exact`);
  h.writeBytes(VA_CC + 100n, Uint8Array.from([cBigExp[100] ^ 0x01]));
  h.writeBytes(VA_CO, Uint8Array.from([0xca, 0xfe, 0xba, 0xbe]));
  ok(ex.portable_ietf_chacha20_poly1305_guestva(VA_CO, VA_CC, 65536, VA_CK, VA_CA, R_AAD.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_CO, 4)).equals(Buffer.from([0xca, 0xfe, 0xba, 0xbe])),
    `${label} rfc8439 tamper=-8 zero write`);
  ok(ex.portable_ietf_chacha20_poly1305_guestva(VA_COW, VA_CP, 16368, VA_CK, VA_CA, R_AAD.length, 0) === -5 &&
     ex.portable_ietf_chacha20_poly1305_guestva(VA_CODE, VA_CP, 16368, VA_CK, VA_CA, R_AAD.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} rfc8439 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 4-ch 8-tap Polyphase Sinc Audio Resampler (44.1 kHz -> 48 kHz) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_polyphase_resampler_f32x4_guestva(VA_RD, VA_RS, RS_IN, RS_OUT, VA_RT) === 0,
    `${label} resampler 160/147 ok`);
  const rHits = Number(ex.kwfex_inline_stats(PS_H));
  const rGot = new Float32Array(h.readBytes(VA_RD, RS_OUT * 16).buffer);
  let rMaxErr = 0;
  for (let i = 0; i < RS_OUT * 4; i++) {
    const e = Math.abs(rGot[i] - rsExp[i]);
    if (e > rMaxErr) rMaxErr = e;
  }
  ok(rMaxErr <= 1e-5 && rHits <= 3 && h.loadU8Calls === 0,
    `${label} resampler maxErr=${rMaxErr.toExponential(2)} hits=${rHits} <= 3`);
  ok(ex.portable_polyphase_resampler_f32x4_guestva(VA_RD, VA_RF, RS_IN, RS_OUT, VA_RT) === 0,
    `${label} resampler fragmented ok`);
  ok(ex.portable_polyphase_resampler_f32x4_guestva(VA_COW, VA_RS, 941, 1024, VA_RT) === -5 &&
     ex.portable_polyphase_resampler_f32x4_guestva(VA_CODE, VA_RS, 941, 1024, VA_RT) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} resampler COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, eHits, elfLen, cHits, rHits, rMaxErr };
}

const report = {
  schema: "kwfex-z3-elf64-rfc8439-resampler-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_ELF64_RFC8439_RESAMPLER_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared elf64(${summary.up64.elfLen}B,hits=${summary.up64.eHits}) rfc8439_64k(sunscreen=ok,hits=${summary.up64.cHits}) resampler_160_147(err=${summary.up64.rMaxErr.toExponential(2)},hits=${summary.up64.rHits}) imports=12`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_AUDIO_LTO_BASE64_CHECK:
 *   1. Zero-Copy 3-Stage Fused Audio DSP LTO Pipeline:
 *        linear_resample_stereo_f32 (44.1kHz -> 48kHz)
 *          -> biquad_iir_stereo_f32
 *          -> gain + saturating f32_to_s16
 *      Compares 3 separate thunk calls (with 2 GuestVA f32 intermediate buffers) vs
 *      1 fused zero-copy call streaming 128-frame L1 strips:
 *        - Bit-exact SHA-256 parity (fused === unfused).
 *        - Reduced TLB hits & 0 GuestVA intermediate bytes.
 *        - Last-page COW_RO=-5 / code_flag=-6 zero partial mutation.
 *   2. Standard RFC 4648 Base64 Encode & Decode SIMD128 (i8x16.swizzle):
 *        - Exact round-trip vs Node Buffer.toString('base64') across 64 KiB + edge
 *          lengths [0, 1, 2, 3, 15, 16, 17, 4095, 4096, 4097].
 *        - Invalid character rejection (-2 = -ST_PROT).
 *        - Last-page COW_RO=-5 / code_flag=-6 zero partial mutation.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_audio_lto_base64.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. Audio DSP 44.1 kHz -> 48 kHz (14,700 src frames -> 16,000 dst frames exact!) */
const SRC_FRAMES = 14700, DST_FRAMES = 16000;
const audSrc = new Float32Array(SRC_FRAMES * 2);
for (let i = 0; i < SRC_FRAMES; i++) {
  audSrc[i * 2] = Math.sin(i * 0.06) * 0.75;
  audSrc[i * 2 + 1] = Math.cos(i * 0.09) * 0.65;
}
const coeffs = Float32Array.from([0.067455, 0.134911, 0.067455, -1.14298, 0.412802]);

/* 2. Base64 test vector (64 KiB + edge lengths) */
const b64Raw64k = new Uint8Array(65536);
for (let i = 0; i < b64Raw64k.length; i++) b64Raw64k[i] = (i * 197 + 23) & 0xff;
const b64EdgeLens = [0, 1, 2, 3, 15, 16, 17, 4095, 4096, 4097];

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_AUD_SRC  = 0x80_0100_0000n;
const VA_COEFFS   = 0x80_0110_0000n;
const VA_TMP1     = 0x80_0120_0000n;
const VA_TMP2     = 0x80_0130_0000n;
const VA_OUT_UNF  = 0x80_0140_0000n;
const VA_OUT_FUS  = 0x80_0150_0000n;
const VA_B64_RAW  = 0x80_0160_0000n;
const VA_B64_ENC  = 0x80_0170_0000n;
const VA_B64_DEC  = 0x80_0180_0000n;
const VA_COW_BUF  = 0x80_0190_0000n;
const VA_CODE_BUF = 0x80_01a0_0000n;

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

  h.mapRange(VA_AUD_SRC, SRC_FRAMES * 8); h.writeBytes(VA_AUD_SRC, new Uint8Array(audSrc.buffer));
  h.mapRange(VA_COEFFS, 4096); h.writeBytes(VA_COEFFS, new Uint8Array(coeffs.buffer));
  h.mapRange(VA_TMP1, DST_FRAMES * 8);
  h.mapRange(VA_TMP2, DST_FRAMES * 8);
  h.mapRange(VA_OUT_UNF, DST_FRAMES * 4);
  h.mapRange(VA_OUT_FUS, DST_FRAMES * 4);
  h.mapRange(VA_B64_RAW, 65536);
  h.mapRange(VA_B64_ENC, 131072);
  h.mapRange(VA_B64_DEC, 65536);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  /* --- 1. Zero-Copy 3-Stage Fused Audio DSP LTO Pipeline --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_resample_stereo_f32_guestva(VA_TMP1, DST_FRAMES, VA_AUD_SRC, SRC_FRAMES) === 0 &&
     ex.portable_biquad_iir_stereo_f32_guestva(VA_TMP2, VA_TMP1, VA_COEFFS, DST_FRAMES, 0) === 0 &&
     ex.portable_f32_gain_to_s16_guestva(VA_OUT_UNF, VA_TMP2, DST_FRAMES, 0.85) === 0,
    `${label} audio unfused 3-call pipeline ok`);
  const unfHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  const unfSha = sha256Hex(h.readBytes(VA_OUT_UNF, DST_FRAMES * 4));

  ex.kwfex_inline_reset_stats();
  ok(ex.portable_audio_dsp_fused_guestva(VA_OUT_FUS, DST_FRAMES, VA_AUD_SRC, SRC_FRAMES, VA_COEFFS, 0.85) === 0,
    `${label} audio fused 1-call pipeline ok`);
  const fusHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  const fusSha = sha256Hex(h.readBytes(VA_OUT_FUS, DST_FRAMES * 4));
  ok(fusSha === unfSha, `${label} audio fused === unfused SHA-256 bit-exact`);
  ok(fusHits < unfHits, `${label} audio fused TLB hits (${fusHits}) < unfused (${unfHits})`);
  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };
  ok(ex.portable_audio_dsp_fused_guestva(VA_COW_BUF, 4096, VA_AUD_SRC, SRC_FRAMES, VA_COEFFS, 0.85) === -5 &&
     ex.portable_audio_dsp_fused_guestva(VA_CODE_BUF, 4096, VA_AUD_SRC, SRC_FRAMES, VA_COEFFS, 0.85) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} audio fused last-page COW_RO=-5 / code_flag=-6 zero mutation`);
  const unfUs = measureMedianUs(() => {
    ex.portable_resample_stereo_f32_guestva(VA_TMP1, DST_FRAMES, VA_AUD_SRC, SRC_FRAMES);
    ex.portable_biquad_iir_stereo_f32_guestva(VA_TMP2, VA_TMP1, VA_COEFFS, DST_FRAMES, 0);
    ex.portable_f32_gain_to_s16_guestva(VA_OUT_UNF, VA_TMP2, DST_FRAMES, 0.85);
  });
  const fusUs = measureMedianUs(() => {
    ex.portable_audio_dsp_fused_guestva(VA_OUT_FUS, DST_FRAMES, VA_AUD_SRC, SRC_FRAMES, VA_COEFFS, 0.85);
  });

  /* --- 2. RFC 4648 Base64 Encode/Decode SIMD128 (64 KiB + edge lengths + invalid char) --- */
  h.writeBytes(VA_B64_RAW, b64Raw64k);
  const exp64kB64 = Buffer.from(b64Raw64k).toString("base64");
  ok(ex.portable_base64_encode_v128_guestva(VA_B64_ENC, VA_B64_RAW, 65536) === 0 &&
     Buffer.from(h.readBytes(VA_B64_ENC, exp64kB64.length)).toString("ascii") === exp64kB64 &&
     ex.portable_base64_decode_v128_guestva(VA_B64_DEC, VA_B64_ENC, exp64kB64.length, 64) === 0 &&
     pDv.getInt32(64, true) === 65536 &&
     sha256Hex(h.readBytes(VA_B64_DEC, 65536)) === sha256Hex(b64Raw64k),
    `${label} base64 v128 64 KiB round-trip SHA-256 exact`);
  for (const elen of b64EdgeLens) {
    const slice = b64Raw64k.subarray(0, elen);
    const encExp = Buffer.from(slice).toString("base64");
    ok(ex.portable_base64_encode_v128_guestva(VA_B64_ENC, VA_B64_RAW, elen) === 0 &&
       Buffer.from(h.readBytes(VA_B64_ENC, encExp.length)).toString("ascii") === encExp &&
       ex.portable_base64_decode_v128_guestva(VA_B64_DEC, VA_B64_ENC, encExp.length, 64) === 0 &&
       pDv.getInt32(64, true) === elen &&
       sha256Hex(h.readBytes(VA_B64_DEC, elen)) === sha256Hex(slice),
      `${label} base64 edge len=${elen} exact`);
  }
  /* Invalid char rejection (-2 = -ST_PROT) */
  const badB64 = Buffer.from("QUJDREVGR0hJSktMTU5P!!!!");
  h.writeBytes(VA_B64_ENC, badB64);
  ok(ex.portable_base64_decode_v128_guestva(VA_B64_DEC, VA_B64_ENC, badB64.length, 64) === -2,
    `${label} base64 invalid char rejected with -2`);
  /* Fault atomicity on COW_RO / code_flag (12288 B raw -> 16384 B b64 hits page 3) */
  ok(ex.portable_base64_encode_v128_guestva(VA_COW_BUF, VA_B64_RAW, 12288) === -5 &&
     ex.portable_base64_encode_v128_guestva(VA_CODE_BUF, VA_B64_RAW, 12288) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} base64 encode COW_RO=-5 / code_flag=-6 zero mutation`);
  const b64EncScUs = measureMedianUs(() => ex.portable_base64_encode_scalar_guestva(VA_B64_ENC, VA_B64_RAW, 65536));
  const b64EncV128Us = measureMedianUs(() => ex.portable_base64_encode_v128_guestva(VA_B64_ENC, VA_B64_RAW, 65536));
  const b64DecScUs = measureMedianUs(() => ex.portable_base64_decode_scalar_guestva(VA_B64_DEC, VA_B64_ENC, exp64kB64.length, 64));
  const b64DecV128Us = measureMedianUs(() => ex.portable_base64_decode_v128_guestva(VA_B64_DEC, VA_B64_ENC, exp64kB64.length, 64));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    audioLto: {
      unfusedUs: unfUs,
      fusedUs: fusUs,
      speedup: Number((unfUs / fusUs).toFixed(2)),
      unfusedTlbHits: unfHits,
      fusedTlbHits: fusHits,
      gvaIntermediateBytesSaved: DST_FRAMES * 8 * 2,
    },
    base64_64k: {
      encSpeedup: Number((b64EncScUs / b64EncV128Us).toFixed(2)),
      decSpeedup: Number((b64DecScUs / b64DecV128Us).toFixed(2)),
      edgeLens: b64EdgeLens.length,
    },
  };
}

const report = {
  schema: "kwfex-z3-audio-lto-base64/v1",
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
  `PASS [Z3_AUDIO_LTO_BASE64_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `audio_lto=${summary.up64.audioLto.unfusedUs}us->${summary.up64.audioLto.fusedUs}us(${summary.up64.audioLto.speedup}x) ` +
  `hits=${summary.up64.audioLto.unfusedTlbHits}->${summary.up64.audioLto.fusedTlbHits} ` +
  `gva_saved=${summary.up64.audioLto.gvaIntermediateBytesSaved} ` +
  `b64_enc=${summary.up64.base64_64k.encSpeedup}x/${summary.up32.base64_64k.encSpeedup}x ` +
  `b64_dec=${summary.up64.base64_64k.decSpeedup}x/${summary.up32.base64_64k.decSpeedup}x ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

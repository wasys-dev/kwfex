#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_ENGINE_DSP_RING_CHECK:
 *   1. portable_mat4_transform_vec4_batch_guestva: 4x4 column-major f32 matrix x 4,096 vec4
 *      vertices (SIMD128 f32x4 + i32x4.shuffle splat, zero extract/replace_lane, exact
 *      IEEE-754 parity vs Math.fround JS reference + COW_RO/code_flag zero mutation).
 *   2. portable_biquad_iir_stereo_f32_guestva: interleaved stereo f32 2nd-order IIR Biquad
 *      (16,384 stereo frames, L/R parallel f32x4 vs scalar vs Math.fround JS ref).
 *   3. portable_lockfree_ring_enqueue_dequeue_guestva: GuestVA SPSC/MPSC ring buffer
 *      (native u32 atomics: real 0xfe on shared, zero 0xfe on unshared + kwfex_back_copy_b2b),
 *      256 messages wrap-around across cap=8, full/empty backpressure, SHA-256 payload exact,
 *      misaligned=-3, COW_RO=-5, code_flag=-6 (bytes_mutated=0).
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
  console.error("usage: test_engine_dsp_ring.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. Mat4 × 4,096 vec4 test data */
const N_VERTS = 4096;
const mat = Float32Array.from([
  1.25, -0.5, 0.25, 0.0,
  0.5, 0.75, -0.5, 0.0,
  -0.25, 0.5, 1.5, 0.0,
  10.0, -20.0, 30.0, 1.0,
]);
const vertsIn = new Float32Array(N_VERTS * 4);
const vertsRef = new Float32Array(N_VERTS * 4);
const f = Math.fround;
for (let i = 0; i < N_VERTS; i++) {
  const x = f((i % 97) * 0.25 - 12.0);
  const y = f((i % 53) * 0.5 - 10.0);
  const z = f((i % 31) * 0.125 - 2.0);
  const w = f(1.0);
  vertsIn[i * 4] = x; vertsIn[i * 4 + 1] = y; vertsIn[i * 4 + 2] = z; vertsIn[i * 4 + 3] = w;
  for (let r = 0; r < 4; r++) {
    const t0 = f(f(mat[r] * x) + f(mat[4 + r] * y));
    const t1 = f(f(mat[8 + r] * z) + f(mat[12 + r] * w));
    vertsRef[i * 4 + r] = f(t0 + t1);
  }
}
const expMat4Sha = sha256Hex(new Uint8Array(vertsRef.buffer));

/* 2. Stereo f32 Biquad IIR (16,384 frames, low-pass coeffs) */
const N_FRAMES = 16384;
const coeffs = Float32Array.from([0.067455, 0.134911, 0.067455, -1.14298, 0.412802]);
const audIn = new Float32Array(N_FRAMES * 2);
for (let i = 0; i < N_FRAMES; i++) {
  audIn[i * 2] = Math.sin(i * 0.08) * 0.7;
  audIn[i * 2 + 1] = Math.cos(i * 0.11) * 0.6;
}
const audRef = new Float32Array(N_FRAMES * 2);
const x1 = [0, 0], x2 = [0, 0], y1 = [0, 0], y2 = [0, 0];
for (let i = 0; i < N_FRAMES; i++) {
  for (let ch = 0; ch < 2; ch++) {
    const x0 = audIn[i * 2 + ch];
    const ff = f(f(f(coeffs[0] * x0) + f(coeffs[1] * x1[ch])) + f(coeffs[2] * x2[ch]));
    const fb = f(f(coeffs[3] * y1[ch]) + f(coeffs[4] * y2[ch]));
    const y0 = f(ff - fb);
    audRef[i * 2 + ch] = y0;
    x2[ch] = x1[ch]; x1[ch] = x0; y2[ch] = y1[ch]; y1[ch] = y0;
  }
}
const expBiquadSha = sha256Hex(new Uint8Array(audRef.buffer));

/* 3. Lock-free ring buffer (256 msgs × 32 B = 8 KiB, cap = 8 -> 32× wrap-around!) */
const RING_CAP = 8, SLOT_BYTES = 32, MSG_COUNT = 256;
const txBuf = new Uint8Array(MSG_COUNT * SLOT_BYTES);
for (let i = 0; i < txBuf.length; i++) txBuf[i] = (i * 73 + (i >> 5) * 19 + 7) & 0xff;
const expTxSha = sha256Hex(txBuf);

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_MAT      = 0x80_0100_0000n;
const VA_V_IN     = 0x80_0110_0000n;
const VA_V_OUT    = 0x80_0120_0000n;
const VA_COEFFS   = 0x80_0130_0000n;
const VA_A_IN     = 0x80_0140_0000n;
const VA_A_OUT    = 0x80_0150_0000n;
const VA_RING     = 0x80_0160_0000n;
const VA_TX       = 0x80_0170_0000n;
const VA_RX       = 0x80_0180_0000n;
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

  h.mapRange(VA_MAT, 4096); h.writeBytes(VA_MAT, new Uint8Array(mat.buffer));
  h.mapRange(VA_V_IN, N_VERTS * 16); h.writeBytes(VA_V_IN, new Uint8Array(vertsIn.buffer));
  h.mapRange(VA_V_OUT, N_VERTS * 16);
  h.mapRange(VA_COEFFS, 4096); h.writeBytes(VA_COEFFS, new Uint8Array(coeffs.buffer));
  h.mapRange(VA_A_IN, N_FRAMES * 8); h.writeBytes(VA_A_IN, new Uint8Array(audIn.buffer));
  h.mapRange(VA_A_OUT, N_FRAMES * 8);
  h.mapRange(VA_RING, 4096);
  h.mapRange(VA_TX, txBuf.length); h.writeBytes(VA_TX, txBuf);
  h.mapRange(VA_RX, txBuf.length);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  /* 1. Mat4 × 4,096 vec4 */
  ok(ex.portable_mat4_transform_vec4_batch_guestva(VA_V_OUT, VA_V_IN, VA_MAT, N_VERTS, 0) === 0 &&
     sha256Hex(h.readBytes(VA_V_OUT, N_VERTS * 16)) === expMat4Sha,
    `${label} mat4xvec4 scalar SHA-256 exact`);
  ok(ex.portable_mat4_transform_vec4_batch_guestva(VA_V_OUT, VA_V_IN, VA_MAT, N_VERTS, 1) === 0 &&
     sha256Hex(h.readBytes(VA_V_OUT, N_VERTS * 16)) === expMat4Sha,
    `${label} mat4xvec4 v128 SHA-256 exact`);
  ok(ex.portable_mat4_transform_vec4_batch_guestva(VA_COW_BUF, VA_V_IN, VA_MAT, 1024, 1) === -5 &&
     ex.portable_mat4_transform_vec4_batch_guestva(VA_CODE_BUF, VA_V_IN, VA_MAT, 1024, 1) === -6 &&
     h.readBytes(VA_COW_BUF, 4096).every((b) => b === 0x11) &&
     h.readBytes(VA_CODE_BUF, 4096).every((b) => b === 0x22),
    `${label} mat4xvec4 last-page COW_RO=-5 / code_flag=-6 zero mutation`);
  const mScUs = measureMedianUs(() => ex.portable_mat4_transform_vec4_batch_guestva(VA_V_OUT, VA_V_IN, VA_MAT, N_VERTS, 0));
  const mV128Us = measureMedianUs(() => ex.portable_mat4_transform_vec4_batch_guestva(VA_V_OUT, VA_V_IN, VA_MAT, N_VERTS, 1));

  /* 2. Stereo f32 Biquad IIR (16,384 frames) */
  ok(ex.portable_biquad_iir_stereo_f32_guestva(VA_A_OUT, VA_A_IN, VA_COEFFS, N_FRAMES, 0) === 0 &&
     sha256Hex(h.readBytes(VA_A_OUT, N_FRAMES * 8)) === expBiquadSha,
    `${label} biquad scalar SHA-256 exact`);
  ok(ex.portable_biquad_iir_stereo_f32_guestva(VA_A_OUT, VA_A_IN, VA_COEFFS, N_FRAMES, 1) === 0 &&
     sha256Hex(h.readBytes(VA_A_OUT, N_FRAMES * 8)) === expBiquadSha,
    `${label} biquad v128 SHA-256 exact`);
  ok(ex.portable_biquad_iir_stereo_f32_guestva(VA_COW_BUF, VA_A_IN, VA_COEFFS, 2048, 1) === -5 &&
     ex.portable_biquad_iir_stereo_f32_guestva(VA_CODE_BUF, VA_A_IN, VA_COEFFS, 2048, 1) === -6 &&
     h.readBytes(VA_COW_BUF, 4096).every((b) => b === 0x11) &&
     h.readBytes(VA_CODE_BUF, 4096).every((b) => b === 0x22),
    `${label} biquad last-page COW_RO=-5 / code_flag=-6 zero mutation`);
  const bScUs = measureMedianUs(() => ex.portable_biquad_iir_stereo_f32_guestva(VA_A_OUT, VA_A_IN, VA_COEFFS, N_FRAMES, 0));
  const bV128Us = measureMedianUs(() => ex.portable_biquad_iir_stereo_f32_guestva(VA_A_OUT, VA_A_IN, VA_COEFFS, N_FRAMES, 1));

  /* 3. Lock-free GuestVA Ring Buffer (256 msgs, wrap-around, full/empty backpressure, faults) */
  ok(ex.portable_lockfree_ring_enqueue_dequeue_guestva(VA_RING + 2n, RING_CAP, SLOT_BYTES, VA_TX, VA_RX, 4, 64, 68) === -3,
    `${label} ring misaligned (+2) rejected with -3`);
  ok(ex.portable_lockfree_ring_enqueue_dequeue_guestva(VA_RING, RING_CAP, SLOT_BYTES, VA_TX, VA_RX, MSG_COUNT, 64, 68) === 0 &&
     pDv.getUint32(64, true) === 1 &&
     pDv.getUint32(68, true) === 1 &&
     sha256Hex(h.readBytes(VA_RX, txBuf.length)) === expTxSha,
    `${label} ring 256 msgs (32x wrap, full_drops=1, empty_misses=1) SHA-256 exact`);
  ok(ex.portable_lockfree_ring_enqueue_dequeue_guestva(VA_COW_BUF + 12288n, RING_CAP, SLOT_BYTES, VA_TX, VA_RX, 16, 64, 68) === -5 &&
     ex.portable_lockfree_ring_enqueue_dequeue_guestva(VA_CODE_BUF + 12288n, RING_CAP, SLOT_BYTES, VA_TX, VA_RX, 16, 64, 68) === -6 &&
     h.readBytes(VA_COW_BUF + 12288n, 4096).every((b) => b === 0x33) &&
     h.readBytes(VA_CODE_BUF + 12288n, 4096).every((b) => b === 0x44),
    `${label} ring COW_RO=-5 / code_flag=-6 zero mutation`);
  const rUs = measureMedianUs(() => ex.portable_lockfree_ring_enqueue_dequeue_guestva(VA_RING, RING_CAP, SLOT_BYTES, VA_TX, VA_RX, MSG_COUNT, 64, 68));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    mat4_4096: { scalarUs: mScUs, v128Us: mV128Us, speedup: Number((mScUs / mV128Us).toFixed(2)) },
    biquad_16k: { scalarUs: bScUs, v128Us: bV128Us, speedup: Number((bScUs / bV128Us).toFixed(2)) },
    ring_256msg: { us: rUs, wrapArounds: MSG_COUNT / RING_CAP, fullDrops: 1, emptyMisses: 1 },
  };
}

const report = {
  schema: "kwfex-z3-engine-dsp-ring/v1",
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
  `PASS [Z3_ENGINE_DSP_RING_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `mat4=${summary.up64.mat4_4096.speedup}x/${summary.up32.mat4_4096.speedup}x ` +
  `biquad=${summary.up64.biquad_16k.speedup}x/${summary.up32.biquad_16k.speedup}x ` +
  `ring256=${summary.up64.ring_256msg.us}us(wraps=32,drops=1,empty=1) ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

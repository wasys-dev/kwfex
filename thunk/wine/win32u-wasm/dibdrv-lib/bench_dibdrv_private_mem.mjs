#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Controlled 4th arm of C3's 5-way attribution matrix:
 *   "upstream Wine 11.0 dibdrv component + private linear memory"
 * Measures steady-state solid_rects, copy_rect, and blend_rects_8888 (runtime alpha 191)
 * on 64x64 and 256x256 in BOTH wasm32 and wasm64 LP64 full_prims components (imports=0).
 *
 * Honest evidenceLabel: "v8_standalone_linear_memory" (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";

const [w32Path, w64Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: bench_dibdrv_private_mem.mjs <full_prims_w32.wasm> <full_prims_w64.wasm> <out.json>");
}

const WARMUP = 20, REPEATS = 9;
const statsOf = (arr) => {
  const s = [...arr].sort((a, b) => a - b);
  const q = (p) => {
    const pos = (s.length - 1) * p, lo = Math.floor(pos), hi = Math.ceil(pos);
    return lo === hi ? s[lo] : s[lo] + (s[hi] - s[lo]) * (pos - lo);
  };
  return { min: +s[0].toFixed(4), median: +q(0.5).toFixed(4), max: +s[s.length - 1].toFixed(4), iqr: +(q(0.75) - q(0.25)).toFixed(4) };
};
const fillPattern = (buf, seed) => {
  let s = seed >>> 0;
  for (let i = 0; i < buf.length; i += 4) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    buf[i] = s & 0xff; buf[i + 1] = (s >>> 8) & 0xff; buf[i + 2] = (s >>> 16) & 0xff; buf[i + 3] = (s >>> 24) & 0xff;
  }
};
const encodeReq8888 = (w, h, stride, ca, af) => {
  const b = Buffer.alloc(136);
  b.writeUInt32LE(0x44424c4e, 0); b.writeUInt32LE(1, 4); b.writeUInt32LE(1, 8); b.writeUInt32LE(1, 12);
  b.writeUInt8(ca, 34); b.writeUInt8(af, 35);
  for (const off of [40, 88]) {
    b.writeInt32LE(w, off + 8); b.writeInt32LE(h, off + 12); b.writeInt32LE(stride, off + 16);
    b.writeUInt32LE(32, off + 20); b.writeUInt32LE(0, off + 24);
    b.writeUInt32LE(0x00ff0000, off + 28); b.writeUInt32LE(0x0000ff00, off + 32); b.writeUInt32LE(0x000000ff, off + 36);
    b.writeUInt8(16, off + 40); b.writeUInt8(8, off + 41); b.writeUInt8(0, off + 42);
    b.writeUInt8(8, off + 43); b.writeUInt8(8, off + 44); b.writeUInt8(8, off + 45);
  }
  return b;
};

function benchOneWasm(wasmPath, label) {
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  assert.equal(WebAssembly.Module.imports(mod).length, 0);
  const ex = new WebAssembly.Instance(mod, {}).exports;
  const srcPtr = Number(ex.kwfex_dib_src_ptr());
  const dstPtr = Number(ex.kwfex_dib_dst_ptr());
  const rectsPtr = Number(ex.kwfex_dib_rects_ptr());
  const reqPtr = Number(ex.kwfex_dib_req_ptr());
  const mem = () => Buffer.from(ex.memory.buffer);
  const results = {};

  for (const [w, h, iters] of [[64, 64, 80], [256, 256, 16]]) {
    const st = w * 4, len = st * h;
    const dst = Buffer.alloc(len), src = Buffer.alloc(len);
    fillPattern(dst, 0x11223344 ^ w); fillPattern(src, 0x55667788 ^ h);
    const rc = Buffer.alloc(16); rc.writeInt32LE(w, 8); rc.writeInt32LE(h, 12);
    const req = encodeReq8888(w, h, st, 191, 1);
    dst.copy(mem(), dstPtr); src.copy(mem(), srcPtr); rc.copy(mem(), rectsPtr); req.copy(mem(), reqPtr);

    const runOp = (name, fn) => {
      for (let i = 0; i < WARMUP; i++) assert.equal(fn(), 0);
      const samples = [];
      for (let r = 0; r < REPEATS; r++) {
        const t0 = performance.now();
        for (let k = 0; k < iters; k++) fn();
        samples.push(performance.now() - t0);
      }
      const stObj = statsOf(samples);
      results[`${name}_${w}x${h}`] = { ...stObj, iters, us_per_call: +((stObj.median * 1000) / iters).toFixed(2) };
    };
    runOp("solid_rects_8888", () => ex.kwfex_dib_fp_solid_rects(0, 0, w, h, st, 1, 0, 0x00123456));
    runOp("copy_rect_8888",   () => ex.kwfex_dib_fp_copy_rect(0, 0, w, h, st, 0, w, h, st, 0, 0, w, h, 0, 0, 13));
    runOp("blend_rects_8888", () => ex.kwfex_dib_fp_blend_rects(0, 0, 0));
  }
  return { label, results };
}

const w32 = benchOneWasm(w32Path, "wasm32_private_mem");
const w64 = benchOneWasm(w64Path, "wasm64_lp64_private_mem");
writeFileSync(outJson, JSON.stringify({
  schema: "kwfex.dibdrv-private-mem-bench.v1",
  evidenceLabel: "v8_standalone_linear_memory",
  liveLinuxIntegration: false,
  warmup: WARMUP, repeats: REPEATS,
  variants: { wasm32: w32, wasm64: w64 },
}, null, 2) + "\n");
console.log(
  `H3_DIBDRV_PRIVATE_MEM_BENCH=PASS ` +
  `w32_64=[sol=${w32.results.solid_rects_8888_64x64.us_per_call}us,cp=${w32.results.copy_rect_8888_64x64.us_per_call}us,bl=${w32.results.blend_rects_8888_64x64.us_per_call}us] ` +
  `w32_256=[sol=${w32.results.solid_rects_8888_256x256.us_per_call}us,cp=${w32.results.copy_rect_8888_256x256.us_per_call}us,bl=${w32.results.blend_rects_8888_256x256.us_per_call}us] ` +
  `w64_256=[sol=${w64.results.solid_rects_8888_256x256.us_per_call}us,cp=${w64.results.copy_rect_8888_256x256.us_per_call}us,bl=${w64.results.blend_rects_8888_256x256.us_per_call}us]`
);

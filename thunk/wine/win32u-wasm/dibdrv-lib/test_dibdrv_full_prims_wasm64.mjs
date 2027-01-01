#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Executes unmodified upstream Wine 11.0 `dlls/win32u/dibdrv/primitives.c`
 * compiled to real `wasm64` LP64 (`sizeof(void*)==sizeof(long)==8`,
 * `sizeof(primitive_funcs)==144`, `imports===0`) directly in Node 26 V8
 * (`memory64`), verifying byte-exact parity against native x86-64 GCC oracle!
 *
 * Honest evidenceLabel: "v8_wasm64_lp64_standalone" (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [wasmPath, nativeOraclePath, reportOut] = process.argv.slice(2);
if (!reportOut) {
  throw new Error("usage: test_dibdrv_full_prims_wasm64.mjs <full_prims_wasm64.wasm> <dibdrv_oracle_gcc> <report.json>");
}

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const u32le = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0, 0); return b; };
const i32le = (v) => { const b = Buffer.alloc(4); b.writeInt32LE(v | 0, 0); return b; };
const makePattern = (n, seed) => {
  const b = Buffer.alloc(n);
  let x = (0x9e3779b9 ^ seed) >>> 0;
  for (let i = 0; i < n; i++) { x = (Math.imul(x, 1664525) + 1013904223) >>> 0; b[i] = (x >>> 24) & 0xff; }
  return b;
};
const encodeRects = (rects) => {
  const b = Buffer.alloc(rects.length * 16);
  rects.forEach((rc, i) => {
    b.writeInt32LE(rc.l, i * 16); b.writeInt32LE(rc.t, i * 16 + 4);
    b.writeInt32LE(rc.r, i * 16 + 8); b.writeInt32LE(rc.b, i * 16 + 12);
  });
  return b;
};
const encodeReq = (req) => {
  const b = Buffer.alloc(136);
  b.writeUInt32LE(req.magic, 0); b.writeUInt32LE(req.version, 4); b.writeUInt32LE(req.variant, 8);
  b.writeUInt32LE(req.numRects, 12); b.writeBigUInt64LE(req.rectsVa, 16);
  b.writeInt32LE(req.offsetX, 24); b.writeInt32LE(req.offsetY, 28);
  b.writeUInt8(req.blendOp, 32); b.writeUInt8(req.blendFlags, 33);
  b.writeUInt8(req.sourceConstantAlpha, 34); b.writeUInt8(req.alphaFormat, 35);
  b.writeUInt32LE(req.flags || 0, 36);
  const ws = (off, s) => {
    b.writeBigUInt64LE(s.bitsVa, off); b.writeInt32LE(s.width, off + 8); b.writeInt32LE(s.height, off + 12);
    b.writeInt32LE(s.stride, off + 16); b.writeUInt32LE(s.bitCount, off + 20); b.writeUInt32LE(s.compression, off + 24);
    b.writeUInt32LE(s.redMask, off + 28); b.writeUInt32LE(s.greenMask, off + 32); b.writeUInt32LE(s.blueMask, off + 36);
    b.writeUInt8(s.redShift, off + 40); b.writeUInt8(s.greenShift, off + 41); b.writeUInt8(s.blueShift, off + 42);
    b.writeUInt8(s.redLen, off + 43); b.writeUInt8(s.greenLen, off + 44); b.writeUInt8(s.blueLen, off + 45);
    b.writeUInt16LE(s.reserved, off + 46);
  };
  ws(40, req.dst); ws(88, req.src);
  return b;
};
const callNative = (parts) => {
  const out = execFileSync(nativeOraclePath, [], { input: Buffer.concat(parts), maxBuffer: 8 * 1024 * 1024 });
  return { rc: out.readUInt32LE(0), data: out.subarray(4) };
};

const wasmBytes = readFileSync(wasmPath);
const mod = new WebAssembly.Module(wasmBytes);
const imps = WebAssembly.Module.imports(mod);
assert.equal(imps.length, 0, `wasm64 full_prims must have 0 imports, got ${JSON.stringify(imps)}`);
const ex = new WebAssembly.Instance(mod, {}).exports;

const tableCount = ex.kwfex_dib_table_count() >>> 0;
const structSize = ex.kwfex_dib_struct_size() >>> 0;
assert.equal(tableCount, 8);
assert.equal(structSize, 144, `wasm64 LP64 sizeof(primitive_funcs) must be 144 (18*8), got ${structSize}`);

const seen = new Set();
for (let i = 0; i < 8; i++) {
  const p = BigInt(ex.kwfex_dib_funcs_table_ptr(i));
  assert.ok(p > 0n, `wasm64 table ${i} must be non-null`);
  assert.ok(!seen.has(p), `wasm64 table ${i} must be distinct`);
  seen.add(p);
}

const srcPtr = Number(ex.kwfex_dib_src_ptr());
const dstPtr = Number(ex.kwfex_dib_dst_ptr());
const rectsPtr = Number(ex.kwfex_dib_rects_ptr());
const reqPtr = Number(ex.kwfex_dib_req_ptr());
const ropOutPtr = Number(ex.kwfex_dib_rop_out_ptr());
const memView = () => Buffer.from(ex.memory.buffer);

let checks = 0;
const BGRA8 = { compression: 0, redMask: 0x00ff0000, greenMask: 0x0000ff00, blueMask: 0x000000ff, redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32, reserved: 0 };
const RGBA8 = { compression: 3, redMask: 0x000000ff, greenMask: 0x0000ff00, blueMask: 0x00ff0000, redShift: 0, greenShift: 8, blueShift: 16, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32, reserved: 0 };
const BGR24 = { compression: 0, redMask: 0x00ff0000, greenMask: 0x0000ff00, blueMask: 0x000000ff, redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 24, reserved: 0 };
const RGB555_16 = { compression: 0, redMask: 0x7c00, greenMask: 0x03e0, blueMask: 0x001f, redShift: 10, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 5, blueLen: 5, bitCount: 16, reserved: 0 };
const RGB565_16 = { compression: 3, redMask: 0xf800, greenMask: 0x07e0, blueMask: 0x001f, redShift: 11, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 6, blueLen: 5, bitCount: 16, reserved: 0 };

for (const [fmtId, variant, dstFmt, bppB, ca, af] of [
  [0, 1, BGRA8, 4, 191, 1], [1, 2, RGBA8, 4, 145, 0], [2, 3, BGR24, 3, 173, 1],
  [3, 4, RGB555_16, 2, 199, 1], [4, 5, RGB565_16, 2, 211, 0],
]) {
  const w = 24, h = 16, dStride = w * bppB + 4, sStride = w * 4 + 8;
  const dstInit = makePattern(dStride * h, 0x701 + fmtId);
  const srcInit = makePattern(sStride * h, 0x802 + fmtId);
  const rcBuf = encodeRects([{ l: 2, t: 1, r: 22, b: 14 }]);
  const reqBuf = encodeReq({
    magic: 0x44424c4e, version: 1, variant, numRects: 1, rectsVa: 0n,
    offsetX: 0, offsetY: 0, blendOp: 0, blendFlags: 0, sourceConstantAlpha: ca, alphaFormat: af, flags: 0,
    dst: { bitsVa: 0n, width: w, height: h, stride: dStride, ...dstFmt },
    src: { bitsVa: 0n, width: w, height: h, stride: sStride, ...BGRA8 },
  });
  const exp = callNative([u32le(1), reqBuf, u32le(srcInit.length), u32le(dstInit.length), u32le(0), u32le(0), rcBuf, srcInit, dstInit]);
  assert.equal(exp.rc, 0);
  reqBuf.copy(memView(), reqPtr); rcBuf.copy(memView(), rectsPtr);
  srcInit.copy(memView(), srcPtr); dstInit.copy(memView(), dstPtr);
  assert.equal(ex.kwfex_dib_fp_blend_rects(fmtId, 0, 0), 0);
  assert.equal(sha256(memView().subarray(dstPtr, dstPtr + dstInit.length)), sha256(exp.data), `wasm64 blend fmt=${fmtId}`);
  checks++;
}

/* solid_rects, copy_rect, get_rop_codes, get_default_color_table + 8-format R2_XORPEN involution */
{
  const w = 24, h = 16, st = w * 4 + 8, dstInit = makePattern(st * h, 0x999);
  const rcBuf = encodeRects([{ l: 1, t: 2, r: 20, b: 13 }]);
  const exp = callNative([u32le(2), i32le(w), i32le(h), i32le(st), u32le(1), u32le(0xffffffff), u32le(0x00abcdef), u32le(0), u32le(dstInit.length), rcBuf, dstInit]);
  rcBuf.copy(memView(), rectsPtr); dstInit.copy(memView(), dstPtr);
  assert.equal(ex.kwfex_dib_fp_solid_rects(0, 0, w, h, st, 1, 0xffffffff, 0x00abcdef), 0);
  assert.equal(sha256(memView().subarray(dstPtr, dstPtr + dstInit.length)), sha256(exp.data));
  checks++;

  const srcInit = makePattern(st * h, 0xaaa);
  const expCp = callNative([u32le(3), i32le(w), i32le(h), i32le(st), u32le(0), u32le(dstInit.length), i32le(w), i32le(h), i32le(st), u32le(0), u32le(srcInit.length), i32le(2), i32le(1), i32le(21), i32le(14), i32le(0), i32le(0), i32le(7), srcInit, dstInit]);
  srcInit.copy(memView(), srcPtr); dstInit.copy(memView(), dstPtr);
  assert.equal(ex.kwfex_dib_fp_copy_rect(0, 0, w, h, st, 0, w, h, st, 2, 1, 21, 14, 0, 0, 7), 0);
  assert.equal(sha256(memView().subarray(dstPtr, dstPtr + dstInit.length)), sha256(expCp.data));
  checks++;

  for (const rop of [1, 7, 13, 16]) {
    const eo = callNative([u32le(4), i32le(rop)]);
    ex.kwfex_dib_fp_get_rop_codes(rop);
    assert.equal(sha256(memView().subarray(ropOutPtr, ropOutPtr + 16)), sha256(eo.data));
    checks++;
  }
  for (const bpp of [1, 4, 8]) {
    const eo = callNative([u32le(5), i32le(bpp)]);
    const p = Number(ex.kwfex_dib_fp_get_default_color_table(bpp));
    assert.ok(p > 0);
    assert.equal(sha256(memView().subarray(p, p + (1 << bpp) * 4)), sha256(eo.data));
    checks++;
  }
}

for (const [fmtId, strideFn] of [
  [0, (w) => w * 4], [1, (w) => w * 4], [2, (w) => w * 3], [3, (w) => w * 2],
  [4, (w) => w * 2], [5, (w) => w], [6, (w) => (w + 1) >> 1], [7, (w) => (w + 7) >> 3],
]) {
  const w = 32, h = 16, st = strideFn(w), len = st * h;
  const dstInit = makePattern(len, 0xb00 + fmtId), srcInit = makePattern(len, 0xc00 + fmtId);
  const dstSha = sha256(dstInit);
  dstInit.copy(memView(), dstPtr); srcInit.copy(memView(), srcPtr);
  assert.equal(ex.kwfex_dib_fp_copy_rect(fmtId, 0, w, h, st, 0, w, h, st, 0, 0, w, h, 0, 0, 7), 0);
  assert.equal(ex.kwfex_dib_fp_copy_rect(fmtId, 0, w, h, st, 0, w, h, st, 0, 0, w, h, 0, 0, 7), 0);
  assert.equal(sha256(memView().subarray(dstPtr, dstPtr + len)), dstSha, `wasm64 copy xor involution fmt=${fmtId}`);
  checks++;
}

writeFileSync(reportOut, JSON.stringify({
  schema: "kwfex.dibdrv-full-prims-wasm64.v1",
  evidenceLabel: "v8_wasm64_lp64_standalone",
  liveLinuxIntegration: false,
  imports: 0, tableCount, primitiveFuncsStructSize: structSize, checks, wasmBytes: wasmBytes.length,
}, null, 2) + "\n");
console.log(`H3_DIBDRV_WASM64_EXEC_PARITY=PASS tables=8 struct_bytes=${structSize} checks=${checks} imports=0 wasm_bytes=${wasmBytes.length}`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Byte-exact parity test for the FULL original Wine 11.0 (db11d0fe)
 * dlls/win32u/dibdrv/primitives.c TU compiled to Wasm (kwfex_wine_win32u_full_tu.wasm).
 *
 * ZERO fake success stubs: EVERY imported dependency from `primitives.o` is bound
 * to a loud throwing trap so we prove mathematically which imports are/aren't
 * invoked by funcs_8888.blend_rects & funcs_32.blend_rects!
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [fullTuWasmPath, nativeOraclePath, reportOut] = process.argv.slice(2);
if (!fullTuWasmPath || !nativeOraclePath || !reportOut) {
  throw new Error("usage: test_full_tu_parity.mjs <full_tu.wasm> <native_blend_ref> <report.json>");
}

let checks = 0;
function assert(cond, msg) {
  checks++;
  if (!cond) throw new Error(`ASSERT FAIL: ${msg}`);
}
function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function makePattern(n, seed) {
  const b = Buffer.alloc(n);
  let x = (0x9e3779b9 ^ seed) >>> 0;
  for (let i = 0; i < n; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    b[i] = (x >>> 24) & 0xff;
  }
  return b;
}
function makePremulPixels(n, seed) {
  const b = Buffer.alloc(n);
  let x = (0x12345678 ^ seed) >>> 0;
  for (let i = 0; i + 3 < n; i += 4) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    const a = (x >>> 24) & 0xff;
    b[i + 0] = Math.floor((((x >>> 0) & 0xff) * a) / 255);
    b[i + 1] = Math.floor((((x >>> 8) & 0xff) * a) / 255);
    b[i + 2] = Math.floor((((x >>> 16) & 0xff) * a) / 255);
    b[i + 3] = a;
  }
  return b;
}
function encodeReq(req) {
  const b = Buffer.alloc(136);
  b.writeUInt32LE(req.magic, 0);
  b.writeUInt32LE(req.version, 4);
  b.writeUInt32LE(req.variant, 8);
  b.writeUInt32LE(req.numRects, 12);
  b.writeBigUInt64LE(req.rectsVa, 16);
  b.writeInt32LE(req.offsetX, 24);
  b.writeInt32LE(req.offsetY, 28);
  b.writeUInt8(req.blendOp, 32);
  b.writeUInt8(req.blendFlags, 33);
  b.writeUInt8(req.sourceConstantAlpha, 34);
  b.writeUInt8(req.alphaFormat, 35);
  b.writeUInt32LE(req.flags || 0, 36);
  const ws = (off, s) => {
    b.writeBigUInt64LE(s.bitsVa, off);
    b.writeInt32LE(s.width, off + 8);
    b.writeInt32LE(s.height, off + 12);
    b.writeInt32LE(s.stride, off + 16);
    b.writeUInt32LE(s.bitCount, off + 20);
    b.writeUInt32LE(s.compression, off + 24);
    b.writeUInt32LE(s.redMask, off + 28);
    b.writeUInt32LE(s.greenMask, off + 32);
    b.writeUInt32LE(s.blueMask, off + 36);
    b.writeUInt8(s.redShift, off + 40);
    b.writeUInt8(s.greenShift, off + 41);
    b.writeUInt8(s.blueShift, off + 42);
    b.writeUInt8(s.redLen, off + 43);
    b.writeUInt8(s.greenLen, off + 44);
    b.writeUInt8(s.blueLen, off + 45);
    b.writeUInt16LE(s.reserved, off + 46);
  };
  ws(40, req.dst);
  ws(88, req.src);
  return b;
}
function encodeRects(rects) {
  const b = Buffer.alloc(rects.length * 16);
  rects.forEach((rc, i) => {
    b.writeInt32LE(rc.l, i * 16 + 0);
    b.writeInt32LE(rc.t, i * 16 + 4);
    b.writeInt32LE(rc.r, i * 16 + 8);
    b.writeInt32LE(rc.b, i * 16 + 12);
  });
  return b;
}
function runNativeOracle(req, rects, srcBuf, dstBuf, srcRow0Off, dstRow0Off) {
  const hdr = Buffer.alloc(16);
  hdr.writeUInt32LE(srcBuf.length, 0);
  hdr.writeUInt32LE(dstBuf.length, 4);
  hdr.writeUInt32LE(srcRow0Off, 8);
  hdr.writeUInt32LE(dstRow0Off, 12);
  const input = Buffer.concat([encodeReq(req), hdr, encodeRects(rects), srcBuf, dstBuf]);
  const out = execFileSync(nativeOraclePath, [], { input, maxBuffer: 8 * 1024 * 1024 });
  return { rc: out.readUInt32LE(0), dst: out.subarray(4) };
}

const wasmBytes = readFileSync(fullTuWasmPath);
const mod = new WebAssembly.Module(wasmBytes);
const importsList = WebAssembly.Module.imports(mod);

/* Bind every real unresolved dependency import to a LOUD THROW (zero dummy success!). */
const invokedImports = [];
const importObj = {};
for (const imp of importsList) {
  if (!importObj[imp.module]) importObj[imp.module] = {};
  if (imp.kind === "function") {
    importObj[imp.module][imp.name] = (..._args) => {
      invokedImports.push(`${imp.module}.${imp.name}`);
      throw new Error(`UNEXPECTED_REAL_IMPORT_CALLED: ${imp.module}.${imp.name}`);
    };
  } else {
    throw new Error(`unexpected non-function import: ${JSON.stringify(imp)}`);
  }
}

const inst = new WebAssembly.Instance(mod, importObj);
const ex = inst.exports;
const srcPtr = ex.kwfex_tu_src_ptr() >>> 0;
const dstPtr = ex.kwfex_tu_dst_ptr() >>> 0;
const rectsPtr = ex.kwfex_tu_rects_ptr() >>> 0;
const reqPtr = ex.kwfex_tu_req_ptr() >>> 0;
assert((ex.kwfex_tu_funcs_8888_ptr() >>> 0) !== 0, "funcs_8888 table linked from full primitives.o");
assert((ex.kwfex_tu_funcs_32_ptr() >>> 0) !== 0, "funcs_32 table linked from full primitives.o");

const BGRA8 = { compression: 0, redMask: 0x00ff0000, greenMask: 0x0000ff00, blueMask: 0x000000ff, redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32, reserved: 0 };
const RGBA8 = { compression: 3, redMask: 0x000000ff, greenMask: 0x0000ff00, blueMask: 0x00ff0000, redShift: 0, greenShift: 8, blueShift: 16, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32, reserved: 0 };
const RGB565_32 = { compression: 3, redMask: 0x0000f800, greenMask: 0x000007e0, blueMask: 0x0000001f, redShift: 11, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 6, blueLen: 5, bitCount: 32, reserved: 0 };

const cases = [
  { name: "8888_td_alpha_255", variant: 1, w: 32, h: 20, dstStride: 32 * 4 + 16, srcW: 40, srcH: 24, srcStride: 40 * 4 + 12, dstFmt: BGRA8, srcFmt: BGRA8, sca: 255, af: 1, ox: 3, oy: 2, rects: [{ l: 2, t: 1, r: 15, b: 9 }, { l: 17, t: 10, r: 30, b: 19 }] },
  { name: "8888_bu_alpha_137", variant: 1, w: 28, h: 18, dstStride: -(28 * 4 + 12), srcW: 36, srcH: 22, srcStride: -(36 * 4 + 8), dstFmt: BGRA8, srcFmt: BGRA8, sca: 137, af: 1, ox: 4, oy: 1, rects: [{ l: 0, t: 0, r: 12, b: 10 }, { l: 14, t: 8, r: 27, b: 17 }] },
  { name: "8888_mixed_const_alpha", variant: 1, w: 24, h: 16, dstStride: 24 * 4 + 8, srcW: 30, srcH: 20, srcStride: -(30 * 4 + 16), dstFmt: BGRA8, srcFmt: BGRA8, sca: 91, af: 0, ox: 2, oy: 3, rects: [{ l: 3, t: 2, r: 20, b: 14 }] },
  { name: "8888_bf_no_src_alpha", variant: 1, w: 20, h: 12, dstStride: -(20 * 4 + 4), srcW: 24, srcH: 16, srcStride: 24 * 4 + 8, dstFmt: RGBA8, srcFmt: RGBA8, sca: 200, af: 0, ox: 1, oy: 2, rects: [{ l: 1, t: 1, r: 19, b: 11 }] },
  { name: "32_888_td_alpha", variant: 2, w: 30, h: 18, dstStride: 30 * 4 + 12, srcW: 34, srcH: 22, srcStride: 34 * 4 + 4, dstFmt: RGBA8, srcFmt: BGRA8, sca: 180, af: 1, ox: 2, oy: 1, rects: [{ l: 4, t: 3, r: 25, b: 15 }] },
  { name: "32_888_bu_const", variant: 2, w: 26, h: 14, dstStride: -(26 * 4 + 16), srcW: 30, srcH: 18, srcStride: -(30 * 4 + 12), dstFmt: BGRA8, srcFmt: BGRA8, sca: 73, af: 0, ox: 3, oy: 2, rects: [{ l: 0, t: 2, r: 11, b: 12 }, { l: 13, t: 0, r: 26, b: 14 }] },
  { name: "32_565_masks_bu", variant: 2, w: 22, h: 15, dstStride: -(22 * 4 + 8), srcW: 26, srcH: 18, srcStride: 26 * 4 + 8, dstFmt: RGB565_32, srcFmt: BGRA8, sca: 160, af: 1, ox: 2, oy: 1, rects: [{ l: 2, t: 2, r: 20, b: 13 }] },
  /* Exact live Z2 #112 blend_rects_32 shape: smaller temp src (49x51 stride=196) + negative ox/oy! */
  { name: "32_z2_live_temp_src_neg_off", variant: 2, w: 64, h: 64, dstStride: 256, srcW: 49, srcH: 51, srcStride: 196, dstFmt: RGBA8, srcFmt: BGRA8, sca: 200, af: 0, ox: -7, oy: -5, rects: [{ l: 7, t: 5, r: 56, b: 56 }] },
];

const results = [];
for (let idx = 0; idx < cases.length; idx++) {
  const tc = cases[idx];
  const dstLen = (tc.h - 1) * Math.abs(tc.dstStride) + tc.w * 4;
  const srcLen = (tc.srcH - 1) * Math.abs(tc.srcStride) + tc.srcW * 4;
  const dstRow0Off = tc.dstStride > 0 ? 0 : (tc.h - 1) * Math.abs(tc.dstStride);
  const srcRow0Off = tc.srcStride > 0 ? 0 : (tc.srcH - 1) * Math.abs(tc.srcStride);
  const srcInit = tc.af ? makePremulPixels(srcLen, 100 + idx) : makePattern(srcLen, 200 + idx);
  const dstInit = tc.af ? makePremulPixels(dstLen, 300 + idx) : makePattern(dstLen, 400 + idx);

  const req = {
    magic: 0x44424c4e, version: 1, variant: tc.variant, numRects: tc.rects.length,
    rectsVa: 0x8000030000n, offsetX: tc.ox, offsetY: tc.oy,
    blendOp: 0, blendFlags: 0, sourceConstantAlpha: tc.sca, alphaFormat: tc.af, flags: 0,
    dst: { bitsVa: 0x7fffff430000n + BigInt(dstRow0Off), width: tc.w, height: tc.h, stride: tc.dstStride, ...tc.dstFmt },
    src: { bitsVa: 0x55555f05e900n + BigInt(srcRow0Off), width: tc.srcW, height: tc.srcH, stride: tc.srcStride, ...tc.srcFmt },
  };
  const nat = runNativeOracle(req, tc.rects, srcInit, dstInit, srcRow0Off, dstRow0Off);
  assert(nat.rc === 0, `${tc.name}: native rc=${nat.rc}`);

  const u8 = new Uint8Array(ex.memory.buffer);
  u8.set(srcInit, srcPtr);
  u8.set(dstInit, dstPtr);
  u8.set(encodeRects(tc.rects), rectsPtr);
  u8.set(encodeReq(req), reqPtr);

  const wrc = ex.kwfex_tu_dispatch_req(dstRow0Off >>> 0, srcRow0Off >>> 0) >>> 0;
  assert(wrc === 0, `${tc.name}: full-tu wasm rc=${wrc}`);
  const got = Buffer.from(new Uint8Array(ex.memory.buffer, dstPtr, dstLen));
  assert(got.equals(nat.dst), `${tc.name}: full-tu wasm != native oracle`);
  results.push({ name: tc.name, variant: tc.variant, sha256: sha256(got), match: true });
}

assert(invokedImports.length === 0, "blend_rects_8888 & blend_rects_32 invoked zero unresolved external imports");
assert((ex.kwfex_tu_call_count() >>> 0) === cases.length, "single resident instance reused across all cases");

const report = {
  schema: "kwfex.wine-win32u-full-tu.parity.v1",
  wine_commit: "db11d0fe6a169c457e23d007e20404643d067aa8",
  wasm_bytes: wasmBytes.length,
  wasm_sha256: sha256(wasmBytes),
  imported_dependencies: importsList,
  invoked_imports_during_blend: invokedImports,
  actually_executed_coverage: [
    "funcs_8888.blend_rects -> blend_rects_8888",
    "funcs_32.blend_rects -> blend_rects_32",
  ],
  checks,
  cases: results,
};
writeFileSync(reportOut, JSON.stringify(report, null, 2));
console.log(`PASS [H3_WINE_FULL_TU_PARITY] checks=${checks} cases=${cases.length}/${cases.length} imports=${importsList.length} invoked_imports=0 instances=1 wasm_bytes=${wasmBytes.length}`);

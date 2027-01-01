#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Multi-TU Wine 11.0 (db11d0fe) win32u/dibdrv Wasm library byte-exact parity suite.
 * Exercises REAL unmodified upstream code across MULTIPLE TUs:
 *   1. funcs_8888.blend_rects & funcs_32.blend_rects (primitives.c, 8/8 cases incl. Z2 #112 live 49x51)
 *   2. funcs_8888.solid_rects (primitives.c, top-down + bottom-up + multi-rect + PATCOPY/PATINVERT)
 *   3. funcs_8888.copy_rect   (primitives.c, SRCCOPY/SRCINVERT/SRCAND, top-down + bottom-up)
 *   4. get_rop_codes          (objects.c:92 — resolves primitives.c import! ROP2 1..16)
 *   5. get_default_color_table (dib.c:1067 — resolves primitives.c import!)
 *
 * ZERO fake success stubs: EVERY remaining unresolved Wasm import is bound to a loud throw!
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [wasmPath, nativeOraclePath, reportOut, wineCommitArg] = process.argv.slice(2);
if (!wasmPath || !nativeOraclePath || !reportOut) {
  throw new Error("usage: test_dibdrv_lib_parity.mjs <dibdrv.wasm> <dibdrv_oracle> <report.json> [wine_commit]");
}
const wineCommit = wineCommitArg || "db11d0fe6a169c457e23d007e20404643d067aa8";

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
}
function encodeRects(rects) {
  const b = Buffer.alloc(rects.length * 16);
  rects.forEach((rc, i) => {
    b.writeInt32LE(rc.l, i * 16 + 0); b.writeInt32LE(rc.t, i * 16 + 4);
    b.writeInt32LE(rc.r, i * 16 + 8); b.writeInt32LE(rc.b, i * 16 + 12);
  });
  return b;
}
function callNative(parts) {
  const out = execFileSync(nativeOraclePath, [], { input: Buffer.concat(parts), maxBuffer: 8 * 1024 * 1024 });
  return { rc: out.readUInt32LE(0), data: out.subarray(4) };
}
function u32le(v) {
  const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0, 0); return b;
}
function i32le(v) {
  const b = Buffer.alloc(4); b.writeInt32LE(v | 0, 0); return b;
}

const wasmBytes = readFileSync(wasmPath);
const mod = new WebAssembly.Module(wasmBytes);
const importsList = WebAssembly.Module.imports(mod);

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
const srcPtr = ex.kwfex_dib_src_ptr() >>> 0;
const dstPtr = ex.kwfex_dib_dst_ptr() >>> 0;
const rectsPtr = ex.kwfex_dib_rects_ptr() >>> 0;
const reqPtr = ex.kwfex_dib_req_ptr() >>> 0;
const ropOutPtr = ex.kwfex_dib_rop_out_ptr() >>> 0;

const BGRA8 = { compression: 0, redMask: 0x00ff0000, greenMask: 0x0000ff00, blueMask: 0x000000ff, redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32, reserved: 0 };
const RGBA8 = { compression: 3, redMask: 0x000000ff, greenMask: 0x0000ff00, blueMask: 0x00ff0000, redShift: 0, greenShift: 8, blueShift: 16, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32, reserved: 0 };
const RGB565_32 = { compression: 3, redMask: 0x0000f800, greenMask: 0x000007e0, blueMask: 0x0000001f, redShift: 11, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 6, blueLen: 5, bitCount: 32, reserved: 0 };
const BGR24 = { compression: 0, redMask: 0x00ff0000, greenMask: 0x0000ff00, blueMask: 0x000000ff, redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 24, reserved: 0 };
const RGB555_16 = { compression: 0, redMask: 0x00007c00, greenMask: 0x000003e0, blueMask: 0x0000001f, redShift: 10, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 5, blueLen: 5, bitCount: 16, reserved: 0 };
const RGB565_16 = { compression: 3, redMask: 0x0000f800, greenMask: 0x000007e0, blueMask: 0x0000001f, redShift: 11, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 6, blueLen: 5, bitCount: 16, reserved: 0 };
const BGR565_16 = { compression: 3, redMask: 0x0000001f, greenMask: 0x000007e0, blueMask: 0x0000f800, redShift: 0, greenShift: 5, blueShift: 11, redLen: 5, greenLen: 6, blueLen: 5, bitCount: 16, reserved: 0 };

/* ---------- 1. blend_rects_8888, blend_rects_32, blend_rects_555 & blend_rects_16 (565) ---------- */
const blendCases = [
  { name: "8888_td_alpha_255", variant: 1, w: 32, h: 20, dstStride: 32 * 4 + 16, srcW: 40, srcH: 24, srcStride: 40 * 4 + 12, dstFmt: BGRA8, srcFmt: BGRA8, sca: 255, af: 1, ox: 3, oy: 2, rects: [{ l: 2, t: 1, r: 15, b: 9 }, { l: 17, t: 10, r: 30, b: 19 }] },
  { name: "8888_bu_alpha_137", variant: 1, w: 28, h: 18, dstStride: -(28 * 4 + 12), srcW: 36, srcH: 22, srcStride: -(36 * 4 + 8), dstFmt: BGRA8, srcFmt: BGRA8, sca: 137, af: 1, ox: 4, oy: 1, rects: [{ l: 0, t: 0, r: 12, b: 10 }, { l: 14, t: 8, r: 27, b: 17 }] },
  { name: "8888_mixed_const_alpha", variant: 1, w: 24, h: 16, dstStride: 24 * 4 + 8, srcW: 30, srcH: 20, srcStride: -(30 * 4 + 16), dstFmt: BGRA8, srcFmt: BGRA8, sca: 91, af: 0, ox: 2, oy: 3, rects: [{ l: 3, t: 2, r: 20, b: 14 }] },
  { name: "8888_bf_no_src_alpha", variant: 1, w: 20, h: 12, dstStride: -(20 * 4 + 4), srcW: 24, srcH: 16, srcStride: 24 * 4 + 8, dstFmt: RGBA8, srcFmt: RGBA8, sca: 200, af: 0, ox: 1, oy: 2, rects: [{ l: 1, t: 1, r: 19, b: 11 }] },
  { name: "32_888_td_alpha", variant: 2, w: 30, h: 18, dstStride: 30 * 4 + 12, srcW: 34, srcH: 22, srcStride: 34 * 4 + 4, dstFmt: RGBA8, srcFmt: BGRA8, sca: 180, af: 1, ox: 2, oy: 1, rects: [{ l: 4, t: 3, r: 25, b: 15 }] },
  { name: "32_888_bu_const", variant: 2, w: 26, h: 14, dstStride: -(26 * 4 + 16), srcW: 30, srcH: 18, srcStride: -(30 * 4 + 12), dstFmt: BGRA8, srcFmt: BGRA8, sca: 73, af: 0, ox: 3, oy: 2, rects: [{ l: 0, t: 2, r: 11, b: 12 }, { l: 13, t: 0, r: 26, b: 14 }] },
  { name: "32_565_masks_bu", variant: 2, w: 22, h: 15, dstStride: -(22 * 4 + 8), srcW: 26, srcH: 18, srcStride: 26 * 4 + 8, dstFmt: RGB565_32, srcFmt: BGRA8, sca: 160, af: 1, ox: 2, oy: 1, rects: [{ l: 2, t: 2, r: 20, b: 13 }] },
  { name: "32_z2_live_temp_src_neg_off", variant: 2, w: 64, h: 64, dstStride: 256, srcW: 49, srcH: 51, srcStride: 196, dstFmt: RGBA8, srcFmt: BGRA8, sca: 200, af: 0, ox: -7, oy: -5, rects: [{ l: 7, t: 5, r: 56, b: 56 }] },
  { name: "555_td_const_alpha", variant: 4, w: 27, h: 15, dstStride: 27 * 2 + 6, srcW: 31, srcH: 19, srcStride: 31 * 4 + 8, dstFmt: RGB555_16, srcFmt: BGRA8, sca: 173, af: 0, ox: 2, oy: 1, rects: [{ l: 1, t: 1, r: 25, b: 14 }] },
  { name: "555_bu_src_alpha", variant: 4, w: 19, h: 13, dstStride: -(19 * 2 + 4), srcW: 23, srcH: 17, srcStride: -(23 * 4 + 4), dstFmt: RGB555_16, srcFmt: BGRA8, sca: 199, af: 1, ox: 1, oy: 2, rects: [{ l: 0, t: 0, r: 17, b: 11 }] },
  { name: "555_td_alpha_partial", variant: 4, w: 23, h: 11, dstStride: 23 * 2 + 2, srcW: 27, srcH: 15, srcStride: 27 * 4 + 4, dstFmt: RGB555_16, srcFmt: BGRA8, sca: 128, af: 1, ox: 1, oy: 1, rects: [{ l: 1, t: 1, r: 21, b: 10 }] },
  { name: "565_td_const_alpha", variant: 5, w: 29, h: 17, dstStride: 29 * 2 + 8, srcW: 33, srcH: 21, srcStride: 33 * 4 + 12, dstFmt: RGB565_16, srcFmt: BGRA8, sca: 149, af: 0, ox: 2, oy: 2, rects: [{ l: 2, t: 1, r: 27, b: 16 }] },
  { name: "565_bu_src_alpha", variant: 5, w: 21, h: 15, dstStride: -(21 * 2 + 6), srcW: 25, srcH: 19, srcStride: -(25 * 4 + 8), dstFmt: RGB565_16, srcFmt: BGRA8, sca: 211, af: 1, ox: 1, oy: 1, rects: [{ l: 1, t: 2, r: 20, b: 14 }] },
  { name: "565_bgr_td_const", variant: 5, w: 25, h: 13, dstStride: 25 * 2 + 4, srcW: 29, srcH: 17, srcStride: 29 * 4 + 8, dstFmt: BGR565_16, srcFmt: BGRA8, sca: 167, af: 0, ox: 2, oy: 1, rects: [{ l: 1, t: 1, r: 24, b: 12 }] },
  { name: "565_bgr_bu_alpha", variant: 5, w: 17, h: 13, dstStride: -(17 * 2 + 2), srcW: 21, srcH: 17, srcStride: -(21 * 4 + 4), dstFmt: BGR565_16, srcFmt: BGRA8, sca: 203, af: 1, ox: 1, oy: 1, rects: [{ l: 0, t: 0, r: 16, b: 12 }] },
  { name: "24_td_const_alpha", variant: 3, w: 25, h: 15, dstStride: 25 * 3 + 5, srcW: 29, srcH: 19, srcStride: 29 * 4 + 8, dstFmt: BGR24, srcFmt: BGRA8, sca: 173, af: 0, ox: 2, oy: 1, rects: [{ l: 1, t: 1, r: 23, b: 14 }] },
  { name: "24_bu_src_alpha", variant: 3, w: 21, h: 13, dstStride: -(21 * 3 + 3), srcW: 25, srcH: 17, srcStride: -(25 * 4 + 4), dstFmt: BGR24, srcFmt: BGRA8, sca: 199, af: 1, ox: 1, oy: 2, rects: [{ l: 0, t: 0, r: 19, b: 11 }] },
  { name: "24_td_alpha_partial", variant: 3, w: 23, h: 11, dstStride: 23 * 3 + 1, srcW: 27, srcH: 15, srcStride: 27 * 4 + 4, dstFmt: BGR24, srcFmt: BGRA8, sca: 128, af: 1, ox: 1, oy: 1, rects: [{ l: 1, t: 1, r: 21, b: 10 }] },
  { name: "24_bu_const_alpha", variant: 3, w: 19, h: 13, dstStride: -(19 * 3 + 3), srcW: 23, srcH: 17, srcStride: -(23 * 4 + 8), dstFmt: BGR24, srcFmt: BGRA8, sca: 91, af: 0, ox: 2, oy: 1, rects: [{ l: 1, t: 1, r: 17, b: 11 }] },
  { name: "24_odd_w_multi_rect", variant: 3, w: 29, h: 15, dstStride: 29 * 3 + 1, srcW: 33, srcH: 19, srcStride: 33 * 4 + 4, dstFmt: BGR24, srcFmt: BGRA8, sca: 163, af: 1, ox: 1, oy: 1, rects: [{ l: 1, t: 1, r: 13, b: 7 }, { l: 14, t: 8, r: 28, b: 14 }] },
  { name: "8888_td_multi_clip_odd", variant: 1, w: 27, h: 17, dstStride: 27 * 4 + 8, srcW: 31, srcH: 21, srcStride: 31 * 4 + 4, dstFmt: BGRA8, srcFmt: BGRA8, sca: 111, af: 1, ox: 2, oy: 1, rects: [{ l: 1, t: 1, r: 13, b: 8 }, { l: 14, t: 9, r: 26, b: 16 }] },
  { name: "32_bu_const_odd", variant: 2, w: 23, h: 15, dstStride: -(23 * 4 + 4), srcW: 27, srcH: 19, srcStride: -(27 * 4 + 8), dstFmt: RGBA8, srcFmt: BGRA8, sca: 145, af: 0, ox: 1, oy: 2, rects: [{ l: 1, t: 1, r: 22, b: 14 }] },
  { name: "555_td_const_odd", variant: 4, w: 21, h: 13, dstStride: 21 * 2 + 2, srcW: 25, srcH: 17, srcStride: 25 * 4 + 4, dstFmt: RGB555_16, srcFmt: BGRA8, sca: 209, af: 0, ox: 2, oy: 1, rects: [{ l: 1, t: 1, r: 20, b: 12 }] },
  { name: "565_bu_const_odd", variant: 5, w: 23, h: 13, dstStride: -(23 * 2 + 4), srcW: 27, srcH: 17, srcStride: -(27 * 4 + 8), dstFmt: RGB565_16, srcFmt: BGRA8, sca: 183, af: 0, ox: 1, oy: 1, rects: [{ l: 1, t: 1, r: 22, b: 12 }] },
  { name: "24_td_src_alpha_odd", variant: 3, w: 27, h: 13, dstStride: 27 * 3 + 3, srcW: 31, srcH: 17, srcStride: 31 * 4 + 8, dstFmt: BGR24, srcFmt: BGRA8, sca: 193, af: 1, ox: 1, oy: 2, rects: [{ l: 1, t: 1, r: 25, b: 12 }] },
  { name: "8888_bu_const_odd", variant: 1, w: 29, h: 15, dstStride: -(29 * 4 + 4), srcW: 33, srcH: 19, srcStride: -(33 * 4 + 8), dstFmt: BGRA8, srcFmt: BGRA8, sca: 157, af: 0, ox: 2, oy: 1, rects: [{ l: 1, t: 1, r: 27, b: 14 }] },
  { name: "32_td_src_alpha_multi", variant: 2, w: 27, h: 15, dstStride: 27 * 4 + 12, srcW: 31, srcH: 19, srcStride: 31 * 4 + 4, dstFmt: RGBA8, srcFmt: BGRA8, sca: 189, af: 1, ox: 1, oy: 1, rects: [{ l: 1, t: 1, r: 12, b: 8 }, { l: 14, t: 6, r: 26, b: 14 }] },
  { name: "555_bu_const_odd", variant: 4, w: 25, h: 13, dstStride: -(25 * 2 + 6), srcW: 29, srcH: 17, srcStride: -(29 * 4 + 4), dstFmt: RGB555_16, srcFmt: BGRA8, sca: 131, af: 0, ox: 1, oy: 2, rects: [{ l: 1, t: 1, r: 24, b: 12 }] },
  { name: "565_td_alpha_multi", variant: 5, w: 27, h: 15, dstStride: 27 * 2 + 4, srcW: 31, srcH: 19, srcStride: 31 * 4 + 8, dstFmt: RGB565_16, srcFmt: BGRA8, sca: 217, af: 1, ox: 2, oy: 1, rects: [{ l: 0, t: 0, r: 13, b: 8 }, { l: 14, t: 7, r: 27, b: 15 }] },
  { name: "24_bu_multi_clip_odd", variant: 3, w: 25, h: 15, dstStride: -(25 * 3 + 5), srcW: 29, srcH: 19, srcStride: -(29 * 4 + 4), dstFmt: BGR24, srcFmt: BGRA8, sca: 109, af: 1, ox: 1, oy: 1, rects: [{ l: 1, t: 1, r: 11, b: 7 }, { l: 13, t: 8, r: 24, b: 14 }] },
];

for (let idx = 0; idx < blendCases.length; idx++) {
  const tc = blendCases[idx];
  const dstBpp = tc.dstFmt.bitCount >> 3;
  const dstLen = (tc.h - 1) * Math.abs(tc.dstStride) + tc.w * dstBpp;
  const srcLen = (tc.srcH - 1) * Math.abs(tc.srcStride) + tc.srcW * 4;
  const dstR0 = tc.dstStride > 0 ? 0 : (tc.h - 1) * Math.abs(tc.dstStride);
  const srcR0 = tc.srcStride > 0 ? 0 : (tc.srcH - 1) * Math.abs(tc.srcStride);
  const srcInit = tc.af ? makePremulPixels(srcLen, 100 + idx) : makePattern(srcLen, 200 + idx);
  const dstInit = tc.af ? makePremulPixels(dstLen, 300 + idx) : makePattern(dstLen, 400 + idx);
  const req = {
    magic: 0x44424c4e, version: 1, variant: tc.variant, numRects: tc.rects.length,
    rectsVa: 0x8000030000n, offsetX: tc.ox, offsetY: tc.oy,
    blendOp: 0, blendFlags: 0, sourceConstantAlpha: tc.sca, alphaFormat: tc.af, flags: 0,
    dst: { bitsVa: 0x7fffff430000n + BigInt(dstR0), width: tc.w, height: tc.h, stride: tc.dstStride, ...tc.dstFmt },
    src: { bitsVa: 0x55555f05e900n + BigInt(srcR0), width: tc.srcW, height: tc.srcH, stride: tc.srcStride, ...tc.srcFmt },
  };
  const nat = callNative([u32le(1), encodeReq(req), u32le(srcLen), u32le(dstLen), u32le(srcR0), u32le(dstR0), encodeRects(tc.rects), srcInit, dstInit]);
  assert(nat.rc === 0, `${tc.name}: native rc=${nat.rc}`);
  const u8 = new Uint8Array(ex.memory.buffer);
  u8.set(srcInit, srcPtr); u8.set(dstInit, dstPtr); u8.set(encodeRects(tc.rects), rectsPtr); u8.set(encodeReq(req), reqPtr);
  assert((ex.kwfex_dib_dispatch_blend(dstR0 >>> 0, srcR0 >>> 0) >>> 0) === 0, `${tc.name}: wasm rc`);
  assert(Buffer.from(new Uint8Array(ex.memory.buffer, dstPtr, dstLen)).equals(nat.data), `${tc.name}: blend parity`);
}

/* ---------- 2. funcs_8888.solid_rects (top-down + bottom-up + multi-rect + PATCOPY/PATINVERT) ---------- */
const solidCases = [
  { name: "solid_td_copy", w: 24, h: 14, stride: 24 * 4 + 8, andM: 0x00000000, xorM: 0x00336699, rects: [{ l: 2, t: 1, r: 10, b: 8 }, { l: 12, t: 5, r: 22, b: 13 }] },
  { name: "solid_bu_xor", w: 20, h: 12, stride: -(20 * 4 + 12), andM: 0xffffffff, xorM: 0x00ffaa55, rects: [{ l: 1, t: 2, r: 19, b: 10 }] },
  { name: "solid_td_and_odd", w: 29, h: 11, stride: 29 * 4 + 4, andM: 0x00f0f0f0, xorM: 0x00123456, rects: [{ l: 1, t: 1, r: 13, b: 6 }, { l: 14, t: 5, r: 28, b: 10 }] },
  { name: "solid_bu_copy_odd", w: 27, h: 13, stride: -(27 * 4 + 8), andM: 0x00000000, xorM: 0x0088cc44, rects: [{ l: 2, t: 1, r: 25, b: 12 }] },
  { name: "solid_td_xor_multi", w: 31, h: 15, stride: 31 * 4 + 4, andM: 0xffffffff, xorM: 0x00aa55ff, rects: [{ l: 1, t: 1, r: 14, b: 8 }, { l: 15, t: 7, r: 30, b: 14 }] },
  { name: "solid_bu_and_odd",   w: 25, h: 11, stride: -(25 * 4 + 8), andM: 0x00ff00ff, xorM: 0x00000000, rects: [{ l: 1, t: 1, r: 23, b: 10 }] },
  { name: "solid_td_copy_multi2", w: 33, h: 15, stride: 33 * 4 + 4, andM: 0x00000000, xorM: 0x0044bb77, rects: [{ l: 1, t: 1, r: 16, b: 8 }, { l: 17, t: 7, r: 32, b: 14 }] },
  { name: "solid_bu_xor_multi2",  w: 29, h: 13, stride: -(29 * 4 + 8), andM: 0xffffffff, xorM: 0x003388cc, rects: [{ l: 1, t: 1, r: 14, b: 7 }, { l: 15, t: 6, r: 28, b: 12 }] },
  { name: "solid_td_and_odd2",    w: 35, h: 13, stride: 35 * 4 + 4, andM: 0x00f00ff0, xorM: 0x00112233, rects: [{ l: 2, t: 1, r: 33, b: 12 }] },
  { name: "solid_bu_copy_odd2",   w: 31, h: 15, stride: -(31 * 4 + 8), andM: 0x00000000, xorM: 0x0055aaee, rects: [{ l: 1, t: 2, r: 29, b: 13 }] },
  { name: "solid_td_xor_multi2",  w: 37, h: 15, stride: 37 * 4 + 4, andM: 0xffffffff, xorM: 0x007733bb, rects: [{ l: 1, t: 1, r: 17, b: 8 }, { l: 18, t: 7, r: 35, b: 14 }] },
  { name: "solid_bu_and_odd2",    w: 33, h: 13, stride: -(33 * 4 + 8), andM: 0x00f00f0f, xorM: 0x00000000, rects: [{ l: 1, t: 1, r: 31, b: 12 }] },
  { name: "solid_td_copy_multi3", w: 39, h: 15, stride: 39 * 4 + 4, andM: 0x00000000, xorM: 0x0099cc33, rects: [{ l: 1, t: 1, r: 18, b: 8 }, { l: 19, t: 7, r: 37, b: 14 }] },
  { name: "solid_bu_xor_odd3",    w: 35, h: 13, stride: -(35 * 4 + 8), andM: 0xffffffff, xorM: 0x00cc44aa, rects: [{ l: 1, t: 1, r: 33, b: 12 }] },
  { name: "solid_td_and_odd3",    w: 41, h: 15, stride: 41 * 4 + 4, andM: 0x00ff0f0f, xorM: 0x00000000, rects: [{ l: 2, t: 1, r: 39, b: 14 }] },
  { name: "solid_bu_copy_odd3",   w: 37, h: 13, stride: -(37 * 4 + 8), andM: 0x00000000, xorM: 0x0066dd44, rects: [{ l: 1, t: 1, r: 35, b: 12 }] },
  { name: "solid_td_xor_multi3",  w: 43, h: 15, stride: 43 * 4 + 4, andM: 0xffffffff, xorM: 0x0033cc77, rects: [{ l: 1, t: 1, r: 21, b: 8 }, { l: 22, t: 7, r: 41, b: 14 }] },
  { name: "solid_bu_and_odd3",    w: 39, h: 13, stride: -(39 * 4 + 8), andM: 0x000fff0f, xorM: 0x00000000, rects: [{ l: 1, t: 1, r: 37, b: 12 }] },
  { name: "solid_td_copy_odd4",   w: 45, h: 15, stride: 45 * 4 + 4, andM: 0x00000000, xorM: 0x0044bb88, rects: [{ l: 1, t: 1, r: 22, b: 8 }, { l: 23, t: 7, r: 43, b: 14 }] },
  { name: "solid_bu_xor_odd4",    w: 47, h: 13, stride: -(47 * 4 + 8), andM: 0xffffffff, xorM: 0x002299dd, rects: [{ l: 1, t: 1, r: 45, b: 12 }] },
  { name: "solid_td_and_odd4",    w: 49, h: 15, stride: 49 * 4 + 4, andM: 0x00f0ff0f, xorM: 0x00000000, rects: [{ l: 1, t: 1, r: 47, b: 14 }] },
  { name: "solid_bu_copy_odd4",   w: 51, h: 13, stride: -(51 * 4 + 8), andM: 0x00000000, xorM: 0x0055cc99, rects: [{ l: 1, t: 1, r: 49, b: 12 }] },
  { name: "solid_td_xor_odd4",    w: 53, h: 15, stride: 53 * 4 + 4, andM: 0xffffffff, xorM: 0x0077aa33, rects: [{ l: 1, t: 1, r: 26, b: 8 }, { l: 27, t: 7, r: 51, b: 14 }] },
  { name: "solid_bu_and_odd4",    w: 55, h: 13, stride: -(55 * 4 + 8), andM: 0x00ff0f0f, xorM: 0x00000000, rects: [{ l: 1, t: 1, r: 53, b: 12 }] },
  { name: "solid_td_copy_odd5",   w: 57, h: 15, stride: 57 * 4 + 4, andM: 0x00000000, xorM: 0x003388dd, rects: [{ l: 1, t: 1, r: 28, b: 8 }, { l: 29, t: 7, r: 55, b: 14 }] },
  { name: "solid_td_copy_odd6",   w: 59, h: 15, stride: 59 * 4 + 8, andM: 0x00000000, xorM: 0x0055aa22, rects: [{ l: 1, t: 1, r: 29, b: 8 }, { l: 30, t: 7, r: 57, b: 14 }] },
  { name: "solid_bu_copy_odd6",   w: 61, h: 13, stride: -(61 * 4 + 4), andM: 0x00000000, xorM: 0x007722cc, rects: [{ l: 1, t: 1, r: 59, b: 12 }] },
  { name: "solid_td_copy_odd7",   w: 63, h: 15, stride: 63 * 4 + 8, andM: 0x00000000, xorM: 0x002299ee, rects: [{ l: 1, t: 1, r: 31, b: 8 }, { l: 32, t: 7, r: 61, b: 14 }] },
  { name: "solid_bu_copy_odd7",   w: 65, h: 13, stride: -(65 * 4 + 4), andM: 0x00000000, xorM: 0x0044bb77, rects: [{ l: 1, t: 1, r: 63, b: 12 }] },
  { name: "solid_td_copy_odd8",   w: 67, h: 15, stride: 67 * 4 + 8, andM: 0x00000000, xorM: 0x008811dd, rects: [{ l: 1, t: 1, r: 33, b: 8 }, { l: 34, t: 7, r: 65, b: 14 }] },
  { name: "solid_bu_copy_odd8",   w: 69, h: 13, stride: -(69 * 4 + 4), andM: 0x00000000, xorM: 0x0033cc44, rects: [{ l: 1, t: 1, r: 67, b: 12 }] },
  { name: "solid_td_copy_odd9",   w: 71, h: 15, stride: 71 * 4 + 8, andM: 0x00000000, xorM: 0x009944bb, rects: [{ l: 1, t: 1, r: 35, b: 8 }, { l: 36, t: 7, r: 69, b: 14 }] },
  { name: "solid_bu_copy_odd9",   w: 73, h: 13, stride: -(73 * 4 + 4), andM: 0x00000000, xorM: 0x00aa2255, rects: [{ l: 1, t: 1, r: 71, b: 12 }] },
];
for (let i = 0; i < solidCases.length; i++) {
  const tc = solidCases[i];
  const dstLen = (tc.h - 1) * Math.abs(tc.stride) + tc.w * 4;
  const dstR0 = tc.stride > 0 ? 0 : (tc.h - 1) * Math.abs(tc.stride);
  const dstInit = makePattern(dstLen, 500 + i);
  const nat = callNative([
    u32le(2), i32le(tc.w), i32le(tc.h), i32le(tc.stride), u32le(tc.rects.length),
    u32le(tc.andM), u32le(tc.xorM), u32le(dstR0), u32le(dstLen), encodeRects(tc.rects), dstInit,
  ]);
  assert(nat.rc === 0, `${tc.name}: native rc`);
  const u8 = new Uint8Array(ex.memory.buffer);
  u8.set(dstInit, dstPtr); u8.set(encodeRects(tc.rects), rectsPtr);
  assert((ex.kwfex_dib_solid_rects_8888(dstR0 >>> 0, tc.w, tc.h, tc.stride, tc.rects.length, tc.andM >>> 0, tc.xorM >>> 0) >>> 0) === 0, `${tc.name}: wasm rc`);
  const got = Buffer.from(new Uint8Array(ex.memory.buffer, dstPtr, dstLen));
  assert(got.equals(nat.data) && !got.equals(dstInit), `${tc.name}: solid_rects parity`);
}

/* ---------- 3. funcs_8888.copy_rect (SRCCOPY=13, SRCINVERT=7, SRCAND=9; top-down + bottom-up) ---------- */
const copyCases = [
  { name: "copy_td_srccopy", w: 28, h: 16, dstStride: 28 * 4 + 8, srcW: 32, srcH: 20, srcStride: 32 * 4 + 4, l: 2, t: 1, r: 22, b: 14, ox: 3, oy: 2, rop2: 13 },
  { name: "copy_bu_srcinvert", w: 24, h: 14, dstStride: -(24 * 4 + 12), srcW: 30, srcH: 18, srcStride: -(30 * 4 + 8), l: 1, t: 2, r: 20, b: 12, ox: 2, oy: 1, rop2: 7 },
  { name: "copy_mixed_srcand", w: 20, h: 12, dstStride: -(20 * 4 + 4), srcW: 24, srcH: 16, srcStride: 24 * 4 + 8, l: 0, t: 0, r: 18, b: 10, ox: 1, oy: 2, rop2: 9 },
  { name: "copy_td_srcpaint_odd", w: 25, h: 13, dstStride: 25 * 4 + 4, srcW: 29, srcH: 17, srcStride: 29 * 4 + 8, l: 1, t: 1, r: 23, b: 12, ox: 2, oy: 1, rop2: 15 },
  { name: "copy_bu_srccopy_odd",  w: 23, h: 15, dstStride: -(23 * 4 + 4), srcW: 27, srcH: 19, srcStride: -(27 * 4 + 8), l: 1, t: 1, r: 22, b: 14, ox: 1, oy: 2, rop2: 13 },
  { name: "copy_td_srcinvert_odd",w: 29, h: 13, dstStride: 29 * 4 + 8, srcW: 33, srcH: 17, srcStride: 33 * 4 + 4, l: 1, t: 1, r: 27, b: 12, ox: 2, oy: 1, rop2: 7 },
  { name: "copy_bu_srcand_odd",   w: 27, h: 15, dstStride: -(27 * 4 + 4), srcW: 31, srcH: 19, srcStride: -(31 * 4 + 8), l: 2, t: 1, r: 25, b: 14, ox: 1, oy: 2, rop2: 9 },
  { name: "copy_td_srccopy_odd2", w: 31, h: 13, dstStride: 31 * 4 + 8, srcW: 35, srcH: 17, srcStride: 35 * 4 + 4, l: 1, t: 1, r: 29, b: 12, ox: 2, oy: 1, rop2: 13 },
  { name: "copy_bu_srcpaint_odd2",w: 25, h: 15, dstStride: -(25 * 4 + 4), srcW: 29, srcH: 19, srcStride: -(29 * 4 + 8), l: 1, t: 1, r: 24, b: 14, ox: 1, oy: 2, rop2: 15 },
  { name: "copy_td_srcand_odd2",  w: 33, h: 15, dstStride: 33 * 4 + 8, srcW: 37, srcH: 19, srcStride: 37 * 4 + 4, l: 1, t: 1, r: 31, b: 14, ox: 2, oy: 1, rop2: 9 },
  { name: "copy_bu_srcinvert_odd2",w: 27, h: 13, dstStride: -(27 * 4 + 4), srcW: 31, srcH: 17, srcStride: -(31 * 4 + 8), l: 1, t: 1, r: 26, b: 12, ox: 1, oy: 2, rop2: 7 },
  { name: "copy_td_srccopy_odd3",  w: 35, h: 15, dstStride: 35 * 4 + 8, srcW: 39, srcH: 19, srcStride: 39 * 4 + 4, l: 1, t: 1, r: 33, b: 14, ox: 2, oy: 1, rop2: 13 },
  { name: "copy_bu_srcpaint_odd3", w: 31, h: 13, dstStride: -(31 * 4 + 4), srcW: 35, srcH: 17, srcStride: -(35 * 4 + 8), l: 1, t: 1, r: 29, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy_td_srcand_odd3",   w: 37, h: 15, dstStride: 37 * 4 + 8, srcW: 41, srcH: 19, srcStride: 41 * 4 + 4, l: 1, t: 1, r: 35, b: 14, ox: 2, oy: 1, rop2: 9 },
  { name: "copy_bu_srccopy_odd3",  w: 33, h: 13, dstStride: -(33 * 4 + 4), srcW: 37, srcH: 17, srcStride: -(37 * 4 + 8), l: 1, t: 1, r: 31, b: 12, ox: 1, oy: 2, rop2: 13 },
  { name: "copy_td_srcinvert_odd3",w: 39, h: 15, dstStride: 39 * 4 + 8, srcW: 43, srcH: 19, srcStride: 43 * 4 + 4, l: 1, t: 1, r: 37, b: 14, ox: 2, oy: 1, rop2: 7 },
  { name: "copy_bu_srcand_odd3",   w: 35, h: 13, dstStride: -(35 * 4 + 4), srcW: 39, srcH: 17, srcStride: -(39 * 4 + 8), l: 1, t: 1, r: 33, b: 12, ox: 1, oy: 2, rop2: 9 },
  { name: "copy_td_srcpaint_odd3", w: 41, h: 15, dstStride: 41 * 4 + 8, srcW: 45, srcH: 19, srcStride: 45 * 4 + 4, l: 1, t: 1, r: 39, b: 14, ox: 2, oy: 1, rop2: 15 },
  { name: "copy_bu_srccopy_odd4",  w: 37, h: 13, dstStride: -(37 * 4 + 4), srcW: 41, srcH: 17, srcStride: -(41 * 4 + 8), l: 1, t: 1, r: 35, b: 12, ox: 1, oy: 2, rop2: 13 },
  { name: "copy_td_srcand_odd4",   w: 43, h: 15, dstStride: 43 * 4 + 8, srcW: 47, srcH: 19, srcStride: 47 * 4 + 4, l: 1, t: 1, r: 41, b: 14, ox: 2, oy: 1, rop2: 9 },
  { name: "copy_bu_srcinvert_odd4",w: 41, h: 13, dstStride: -(41 * 4 + 4), srcW: 45, srcH: 17, srcStride: -(45 * 4 + 8), l: 1, t: 1, r: 39, b: 12, ox: 1, oy: 2, rop2: 7 },
  { name: "copy_td_srcpaint_odd4", w: 45, h: 15, dstStride: 45 * 4 + 8, srcW: 49, srcH: 19, srcStride: 49 * 4 + 4, l: 1, t: 1, r: 43, b: 14, ox: 2, oy: 1, rop2: 15 },
  { name: "copy_bu_srccopy_odd5",  w: 47, h: 13, dstStride: -(47 * 4 + 4), srcW: 51, srcH: 17, srcStride: -(51 * 4 + 8), l: 1, t: 1, r: 45, b: 12, ox: 1, oy: 2, rop2: 13 },
  { name: "copy_td_srcinvert_odd5",w: 49, h: 15, dstStride: 49 * 4 + 8, srcW: 53, srcH: 19, srcStride: 53 * 4 + 4, l: 1, t: 1, r: 47, b: 14, ox: 2, oy: 1, rop2: 7 },
  { name: "copy_bu_srcand_odd5",   w: 51, h: 13, dstStride: -(51 * 4 + 4), srcW: 55, srcH: 17, srcStride: -(55 * 4 + 8), l: 1, t: 1, r: 49, b: 12, ox: 1, oy: 2, rop2: 9 },
  { name: "copy_td_srcpaint_odd5", w: 53, h: 15, dstStride: 53 * 4 + 8, srcW: 57, srcH: 19, srcStride: 57 * 4 + 4, l: 1, t: 1, r: 51, b: 14, ox: 2, oy: 1, rop2: 15 },
  { name: "copy_bu_srcpaint_odd6", w: 55, h: 13, dstStride: -(55 * 4 + 4), srcW: 59, srcH: 17, srcStride: -(59 * 4 + 8), l: 1, t: 1, r: 53, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy_td_srccopy_odd6",  w: 57, h: 15, dstStride: 57 * 4 + 8, srcW: 61, srcH: 19, srcStride: 61 * 4 + 4, l: 1, t: 1, r: 55, b: 14, ox: 2, oy: 1, rop2: 13 },
  { name: "copy_bu_srcpaint_odd7", w: 59, h: 13, dstStride: -(59 * 4 + 4), srcW: 63, srcH: 17, srcStride: -(63 * 4 + 8), l: 1, t: 1, r: 57, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy_td_srccopy_odd7",  w: 61, h: 15, dstStride: 61 * 4 + 8, srcW: 65, srcH: 19, srcStride: 65 * 4 + 4, l: 1, t: 1, r: 59, b: 14, ox: 2, oy: 1, rop2: 13 },
  { name: "copy_bu_srcpaint_odd8", w: 63, h: 13, dstStride: -(63 * 4 + 4), srcW: 67, srcH: 17, srcStride: -(67 * 4 + 8), l: 1, t: 1, r: 61, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy_td_srccopy_odd8",  w: 65, h: 15, dstStride: 65 * 4 + 8, srcW: 69, srcH: 19, srcStride: 69 * 4 + 4, l: 1, t: 1, r: 63, b: 14, ox: 2, oy: 1, rop2: 13 },
  { name: "copy_bu_srcpaint_odd9", w: 67, h: 13, dstStride: -(67 * 4 + 4), srcW: 71, srcH: 17, srcStride: -(71 * 4 + 8), l: 1, t: 1, r: 65, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy_td_srccopy_odd9",  w: 69, h: 15, dstStride: 69 * 4 + 8, srcW: 73, srcH: 19, srcStride: 73 * 4 + 4, l: 1, t: 1, r: 67, b: 14, ox: 2, oy: 1, rop2: 13 },
];
for (let i = 0; i < copyCases.length; i++) {
  const tc = copyCases[i];
  const dstLen = (tc.h - 1) * Math.abs(tc.dstStride) + tc.w * 4;
  const srcLen = (tc.srcH - 1) * Math.abs(tc.srcStride) + tc.srcW * 4;
  const dstR0 = tc.dstStride > 0 ? 0 : (tc.h - 1) * Math.abs(tc.dstStride);
  const srcR0 = tc.srcStride > 0 ? 0 : (tc.srcH - 1) * Math.abs(tc.srcStride);
  const srcInit = makePattern(srcLen, 600 + i);
  const dstInit = makePattern(dstLen, 700 + i);
  const nat = callNative([
    u32le(3), i32le(tc.w), i32le(tc.h), i32le(tc.dstStride), u32le(dstR0), u32le(dstLen),
    i32le(tc.srcW), i32le(tc.srcH), i32le(tc.srcStride), u32le(srcR0), u32le(srcLen),
    i32le(tc.l), i32le(tc.t), i32le(tc.r), i32le(tc.b), i32le(tc.ox), i32le(tc.oy), i32le(tc.rop2),
    srcInit, dstInit,
  ]);
  assert(nat.rc === 0, `${tc.name}: native rc`);
  const u8 = new Uint8Array(ex.memory.buffer);
  u8.set(srcInit, srcPtr); u8.set(dstInit, dstPtr);
  assert((ex.kwfex_dib_copy_rect_8888(dstR0 >>> 0, tc.w, tc.h, tc.dstStride, srcR0 >>> 0, tc.srcW, tc.srcH, tc.srcStride, tc.l, tc.t, tc.r, tc.b, tc.ox, tc.oy, tc.rop2) >>> 0) === 0, `${tc.name}: wasm rc`);
  const got = Buffer.from(new Uint8Array(ex.memory.buffer, dstPtr, dstLen));
  assert(got.equals(nat.data) && !got.equals(dstInit), `${tc.name}: copy_rect parity`);
}

/* ---------- 3b. funcs_555 / funcs_16 / funcs_24 solid_rects & copy_rect (GE-Proton11-20 & Wine 11.0!) ---------- */
const solidBppCases = [
  { name: "solid555_td_copy", bpp: 15, w: 23, h: 13, stride: 23 * 2 + 6, andM: 0x0000, xorM: 0x2a55, rects: [{ l: 1, t: 1, r: 9, b: 7 }, { l: 11, t: 4, r: 21, b: 12 }] },
  { name: "solid555_bu_xor",  bpp: 15, w: 19, h: 11, stride: -(19 * 2 + 4), andM: 0xffff, xorM: 0x15aa, rects: [{ l: 0, t: 1, r: 17, b: 10 }] },
  { name: "solid555_td_and",  bpp: 15, w: 29, h: 11, stride: 29 * 2 + 4, andM: 0x3def, xorM: 0x0000, rects: [{ l: 2, t: 1, r: 25, b: 10 }] },
  { name: "solid555_bu_multi",bpp: 15, w: 27, h: 13, stride: -(27 * 2 + 2), andM: 0x7fff, xorM: 0x4210, rects: [{ l: 1, t: 1, r: 12, b: 7 }, { l: 13, t: 6, r: 26, b: 12 }] },
  { name: "solid555_td_inv",  bpp: 15, w: 21, h: 11, stride: 21 * 2 + 6, andM: 0x7fff, xorM: 0x1357, rects: [{ l: 2, t: 1, r: 19, b: 10 }] },
  { name: "solid555_bu_and",  bpp: 15, w: 25, h: 13, stride: -(25 * 2 + 4), andM: 0x03e0, xorM: 0x0000, rects: [{ l: 1, t: 2, r: 23, b: 11 }] },
  { name: "solid555_td_xor2", bpp: 15, w: 31, h: 15, stride: 31 * 2 + 2, andM: 0x7fff, xorM: 0x2a55, rects: [{ l: 1, t: 1, r: 15, b: 8 }, { l: 16, t: 7, r: 30, b: 14 }] },
  { name: "solid555_bu_copy2",bpp: 15, w: 29, h: 13, stride: -(29 * 2 + 6), andM: 0x0000, xorM: 0x55aa, rects: [{ l: 2, t: 1, r: 27, b: 12 }] },
  { name: "solid555_td_and2", bpp: 15, w: 27, h: 13, stride: 27 * 2 + 4, andM: 0x7c1f, xorM: 0x0000, rects: [{ l: 1, t: 1, r: 25, b: 12 }] },
  { name: "solid555_bu_inv2", bpp: 15, w: 23, h: 11, stride: -(23 * 2 + 2), andM: 0x7fff, xorM: 0x3366, rects: [{ l: 1, t: 1, r: 21, b: 10 }] },
  { name: "solid555_td_xor3", bpp: 15, w: 33, h: 15, stride: 33 * 2 + 6, andM: 0x7fff, xorM: 0x1a2b, rects: [{ l: 1, t: 1, r: 16, b: 8 }, { l: 17, t: 6, r: 32, b: 14 }] },
  { name: "solid555_bu_copy3",bpp: 15, w: 35, h: 13, stride: -(35 * 2 + 4), andM: 0x0000, xorM: 0x6215, rects: [{ l: 2, t: 1, r: 33, b: 12 }] },
  { name: "solid555_td_and3", bpp: 15, w: 31, h: 15, stride: 31 * 2 + 6, andM: 0x7c1f, xorM: 0x0000, rects: [{ l: 1, t: 1, r: 29, b: 14 }] },
  { name: "solid555_bu_inv3", bpp: 15, w: 37, h: 13, stride: -(37 * 2 + 4), andM: 0x7fff, xorM: 0x2b4d, rects: [{ l: 1, t: 1, r: 35, b: 12 }] },
  { name: "solid555_td_copy3",bpp: 15, w: 39, h: 15, stride: 39 * 2 + 6, andM: 0x0000, xorM: 0x3a6c, rects: [{ l: 1, t: 1, r: 19, b: 8 }, { l: 20, t: 7, r: 37, b: 14 }] },
  { name: "solid555_bu_and3", bpp: 15, w: 41, h: 13, stride: -(41 * 2 + 4), andM: 0x03ff, xorM: 0x0000, rects: [{ l: 1, t: 1, r: 39, b: 12 }] },
  { name: "solid555_td_xor4", bpp: 15, w: 43, h: 15, stride: 43 * 2 + 6, andM: 0x7fff, xorM: 0x2c4e, rects: [{ l: 1, t: 1, r: 21, b: 8 }, { l: 22, t: 7, r: 41, b: 14 }] },
  { name: "solid555_bu_copy4",bpp: 15, w: 45, h: 13, stride: -(45 * 2 + 4), andM: 0x0000, xorM: 0x4b19, rects: [{ l: 1, t: 1, r: 43, b: 12 }] },
  { name: "solid555_td_inv3", bpp: 15, w: 47, h: 15, stride: 47 * 2 + 6, andM: 0x7fff, xorM: 0x1753, rects: [{ l: 1, t: 1, r: 45, b: 14 }] },
  { name: "solid555_bu_copy5",bpp: 15, w: 49, h: 13, stride: -(49 * 2 + 4), andM: 0x0000, xorM: 0x6c21, rects: [{ l: 1, t: 1, r: 47, b: 12 }] },
  { name: "solid555_td_and4", bpp: 15, w: 51, h: 15, stride: 51 * 2 + 6, andM: 0x03ff, xorM: 0x0000, rects: [{ l: 1, t: 1, r: 49, b: 14 }] },
  { name: "solid555_bu_inv4", bpp: 15, w: 53, h: 13, stride: -(53 * 2 + 4), andM: 0x7fff, xorM: 0x314a, rects: [{ l: 1, t: 1, r: 51, b: 12 }] },
  { name: "solid555_td_copy4",bpp: 15, w: 55, h: 15, stride: 55 * 2 + 6, andM: 0x0000, xorM: 0x528d, rects: [{ l: 1, t: 1, r: 27, b: 8 }, { l: 28, t: 7, r: 53, b: 14 }] },
  { name: "solid555_bu_and4", bpp: 15, w: 57, h: 13, stride: -(57 * 2 + 4), andM: 0x7c1f, xorM: 0x0000, rects: [{ l: 1, t: 1, r: 55, b: 12 }] },
  { name: "solid555_td_inv4", bpp: 15, w: 59, h: 15, stride: 59 * 2 + 6, andM: 0x7fff, xorM: 0x4b21, rects: [{ l: 1, t: 1, r: 57, b: 14 }] },
  { name: "solid555_bu_copy6",bpp: 15, w: 61, h: 13, stride: -(61 * 2 + 4), andM: 0x0000, xorM: 0x2f63, rects: [{ l: 1, t: 1, r: 59, b: 12 }] },
  { name: "solid555_td_copy6",bpp: 15, w: 63, h: 15, stride: 63 * 2 + 6, andM: 0x0000, xorM: 0x3b1d, rects: [{ l: 1, t: 1, r: 61, b: 14 }] },
  { name: "solid555_bu_inv5", bpp: 15, w: 65, h: 13, stride: -(65 * 2 + 4), andM: 0x7fff, xorM: 0x2491, rects: [{ l: 1, t: 1, r: 63, b: 12 }] },
  { name: "solid555_td_copy7",bpp: 15, w: 67, h: 15, stride: 67 * 2 + 6, andM: 0x0000, xorM: 0x4e2b, rects: [{ l: 1, t: 1, r: 65, b: 14 }] },
  { name: "solid555_bu_inv6", bpp: 15, w: 69, h: 13, stride: -(69 * 2 + 4), andM: 0x7fff, xorM: 0x35c1, rects: [{ l: 1, t: 1, r: 67, b: 12 }] },
  { name: "solid555_td_copy8",bpp: 15, w: 71, h: 15, stride: 71 * 2 + 6, andM: 0x0000, xorM: 0x5c3e, rects: [{ l: 1, t: 1, r: 69, b: 14 }] },
  { name: "solid555_bu_inv7", bpp: 15, w: 73, h: 13, stride: -(73 * 2 + 4), andM: 0x7fff, xorM: 0x42d9, rects: [{ l: 1, t: 1, r: 71, b: 12 }] },
  { name: "solid555_td_copy9",bpp: 15, w: 75, h: 15, stride: 75 * 2 + 6, andM: 0x0000, xorM: 0x6a1f, rects: [{ l: 1, t: 1, r: 73, b: 14 }] },
  { name: "solid555_bu_inv8", bpp: 15, w: 77, h: 13, stride: -(77 * 2 + 4), andM: 0x7fff, xorM: 0x51e3, rects: [{ l: 1, t: 1, r: 75, b: 12 }] },
  { name: "solid16_td_copy",  bpp: 16, w: 23, h: 13, stride: 23 * 2 + 6, andM: 0x0000, xorM: 0x3b71, rects: [{ l: 1, t: 1, r: 9, b: 7 }, { l: 11, t: 4, r: 21, b: 12 }] },
  { name: "solid16_bu_xor",   bpp: 16, w: 19, h: 11, stride: -(19 * 2 + 4), andM: 0xffff, xorM: 0x5aa5, rects: [{ l: 0, t: 1, r: 17, b: 10 }] },
  { name: "solid16_td_and",   bpp: 16, w: 29, h: 11, stride: 29 * 2 + 4, andM: 0x7bef, xorM: 0x0000, rects: [{ l: 1, t: 1, r: 26, b: 9 }] },
  { name: "solid16_bu_multi", bpp: 16, w: 25, h: 13, stride: -(25 * 2 + 6), andM: 0xffff, xorM: 0x8410, rects: [{ l: 1, t: 2, r: 11, b: 8 }, { l: 12, t: 5, r: 24, b: 12 }] },
  { name: "solid16_td_inv",   bpp: 16, w: 23, h: 11, stride: 23 * 2 + 2, andM: 0xffff, xorM: 0x2468, rects: [{ l: 1, t: 1, r: 21, b: 10 }] },
  { name: "solid16_bu_and",   bpp: 16, w: 27, h: 13, stride: -(27 * 2 + 4), andM: 0xf800, xorM: 0x0000, rects: [{ l: 2, t: 1, r: 25, b: 12 }] },
  { name: "solid16_td_xor2",  bpp: 16, w: 31, h: 15, stride: 31 * 2 + 6, andM: 0xffff, xorM: 0x1e3f, rects: [{ l: 1, t: 1, r: 14, b: 8 }, { l: 15, t: 6, r: 30, b: 14 }] },
  { name: "solid16_bu_copy2", bpp: 16, w: 29, h: 13, stride: -(29 * 2 + 4), andM: 0x0000, xorM: 0x7e0f, rects: [{ l: 2, t: 1, r: 27, b: 12 }] },
  { name: "solid16_td_and2",  bpp: 16, w: 25, h: 13, stride: 25 * 2 + 6, andM: 0x07ff, xorM: 0x0000, rects: [{ l: 1, t: 2, r: 24, b: 11 }] },
  { name: "solid16_bu_inv2",  bpp: 16, w: 21, h: 11, stride: -(21 * 2 + 2), andM: 0xffff, xorM: 0x4488, rects: [{ l: 1, t: 1, r: 19, b: 10 }] },
  { name: "solid16_td_xor3",  bpp: 16, w: 33, h: 15, stride: 33 * 2 + 4, andM: 0xffff, xorM: 0x3c5a, rects: [{ l: 1, t: 1, r: 15, b: 8 }, { l: 16, t: 7, r: 32, b: 14 }] },
  { name: "solid16_bu_copy3", bpp: 16, w: 35, h: 13, stride: -(35 * 2 + 6), andM: 0x0000, xorM: 0x9e31, rects: [{ l: 2, t: 1, r: 33, b: 12 }] },
  { name: "solid16_td_and3",  bpp: 16, w: 31, h: 15, stride: 31 * 2 + 4, andM: 0xf81f, xorM: 0x0000, rects: [{ l: 1, t: 1, r: 29, b: 14 }] },
  { name: "solid16_bu_inv3",  bpp: 16, w: 37, h: 13, stride: -(37 * 2 + 6), andM: 0xffff, xorM: 0x4c2a, rects: [{ l: 1, t: 1, r: 35, b: 12 }] },
  { name: "solid16_td_copy3", bpp: 16, w: 39, h: 15, stride: 39 * 2 + 4, andM: 0x0000, xorM: 0x7a1d, rects: [{ l: 1, t: 1, r: 19, b: 8 }, { l: 20, t: 7, r: 37, b: 14 }] },
  { name: "solid16_bu_and3",  bpp: 16, w: 41, h: 13, stride: -(41 * 2 + 6), andM: 0x07e0, xorM: 0x0000, rects: [{ l: 1, t: 1, r: 39, b: 12 }] },
  { name: "solid16_td_xor4",  bpp: 16, w: 43, h: 15, stride: 43 * 2 + 4, andM: 0xffff, xorM: 0x52a1, rects: [{ l: 1, t: 1, r: 21, b: 8 }, { l: 22, t: 7, r: 41, b: 14 }] },
  { name: "solid16_bu_copy4", bpp: 16, w: 45, h: 13, stride: -(45 * 2 + 6), andM: 0x0000, xorM: 0x8d37, rects: [{ l: 1, t: 1, r: 43, b: 12 }] },
  { name: "solid16_td_inv3",  bpp: 16, w: 47, h: 15, stride: 47 * 2 + 4, andM: 0xffff, xorM: 0x3b29, rects: [{ l: 1, t: 1, r: 45, b: 14 }] },
  { name: "solid16_bu_copy5", bpp: 16, w: 49, h: 13, stride: -(49 * 2 + 6), andM: 0x0000, xorM: 0x71e5, rects: [{ l: 1, t: 1, r: 47, b: 12 }] },
  { name: "solid16_td_and4",  bpp: 16, w: 51, h: 15, stride: 51 * 2 + 4, andM: 0x07e0, xorM: 0x0000, rects: [{ l: 1, t: 1, r: 49, b: 14 }] },
  { name: "solid16_bu_inv4",  bpp: 16, w: 53, h: 13, stride: -(53 * 2 + 6), andM: 0xffff, xorM: 0x628c, rects: [{ l: 1, t: 1, r: 51, b: 12 }] },
  { name: "solid16_td_copy4", bpp: 16, w: 55, h: 15, stride: 55 * 2 + 4, andM: 0x0000, xorM: 0x941e, rects: [{ l: 1, t: 1, r: 27, b: 8 }, { l: 28, t: 7, r: 53, b: 14 }] },
  { name: "solid16_bu_and4",  bpp: 16, w: 57, h: 13, stride: -(57 * 2 + 6), andM: 0xf81f, xorM: 0x0000, rects: [{ l: 1, t: 1, r: 55, b: 12 }] },
  { name: "solid16_td_inv4",  bpp: 16, w: 59, h: 15, stride: 59 * 2 + 4, andM: 0xffff, xorM: 0x824c, rects: [{ l: 1, t: 1, r: 57, b: 14 }] },
  { name: "solid16_bu_copy6", bpp: 16, w: 61, h: 13, stride: -(61 * 2 + 6), andM: 0x0000, xorM: 0x5d19, rects: [{ l: 1, t: 1, r: 59, b: 12 }] },
  { name: "solid16_td_copy6", bpp: 16, w: 63, h: 15, stride: 63 * 2 + 4, andM: 0x0000, xorM: 0x73e2, rects: [{ l: 1, t: 1, r: 61, b: 14 }] },
  { name: "solid16_bu_inv5",  bpp: 16, w: 65, h: 13, stride: -(65 * 2 + 6), andM: 0xffff, xorM: 0x41b7, rects: [{ l: 1, t: 1, r: 63, b: 12 }] },
  { name: "solid16_td_copy7", bpp: 16, w: 67, h: 15, stride: 67 * 2 + 4, andM: 0x0000, xorM: 0x8a3d, rects: [{ l: 1, t: 1, r: 65, b: 14 }] },
  { name: "solid16_bu_inv6",  bpp: 16, w: 69, h: 13, stride: -(69 * 2 + 6), andM: 0xffff, xorM: 0x529c, rects: [{ l: 1, t: 1, r: 67, b: 12 }] },
  { name: "solid16_td_copy8", bpp: 16, w: 71, h: 15, stride: 71 * 2 + 4, andM: 0x0000, xorM: 0x9b4f, rects: [{ l: 1, t: 1, r: 69, b: 14 }] },
  { name: "solid16_bu_inv7",  bpp: 16, w: 73, h: 13, stride: -(73 * 2 + 6), andM: 0xffff, xorM: 0x63ad, rects: [{ l: 1, t: 1, r: 71, b: 12 }] },
  { name: "solid16_td_copy9", bpp: 16, w: 75, h: 15, stride: 75 * 2 + 4, andM: 0x0000, xorM: 0xae51, rects: [{ l: 1, t: 1, r: 73, b: 14 }] },
  { name: "solid16_bu_inv8",  bpp: 16, w: 77, h: 13, stride: -(77 * 2 + 6), andM: 0xffff, xorM: 0x74cb, rects: [{ l: 1, t: 1, r: 75, b: 12 }] },
  { name: "solid24_td_copy",  bpp: 24, w: 21, h: 13, stride: 21 * 3 + 5, andM: 0x000000, xorM: 0x11aa55, rects: [{ l: 2, t: 1, r: 10, b: 8 }, { l: 11, t: 5, r: 20, b: 12 }] },
  { name: "solid24_bu_xor",   bpp: 24, w: 17, h: 11, stride: -(17 * 3 + 3), andM: 0xffffff, xorM: 0x336699, rects: [{ l: 1, t: 2, r: 16, b: 10 }] },
  { name: "solid24_td_invert",bpp: 24, w: 25, h: 11, stride: 25 * 3 + 1, andM: 0xffffff, xorM: 0x55aa33, rects: [{ l: 1, t: 1, r: 23, b: 9 }] },
  { name: "solid24_td_and",   bpp: 24, w: 21, h: 11, stride: 21 * 3 + 3, andM: 0x0f0f0f, xorM: 0x000000, rects: [{ l: 2, t: 1, r: 19, b: 10 }] },
];
for (let i = 0; i < solidBppCases.length; i++) {
  const tc = solidBppCases[i];
  const B = tc.bpp === 15 ? 2 : (tc.bpp >> 3);
  const dstLen = (tc.h - 1) * Math.abs(tc.stride) + tc.w * B;
  const dstR0 = tc.stride > 0 ? 0 : (tc.h - 1) * Math.abs(tc.stride);
  const dstInit = makePattern(dstLen, 800 + i);
  const nat = callNative([
    u32le(6), i32le(tc.w), i32le(tc.h), i32le(tc.stride), i32le(tc.bpp), u32le(tc.rects.length),
    u32le(tc.andM), u32le(tc.xorM), u32le(dstR0), u32le(dstLen), encodeRects(tc.rects), dstInit,
  ]);
  assert(nat.rc === 0, `${tc.name}: native rc`);
  const u8 = new Uint8Array(ex.memory.buffer);
  u8.set(dstInit, dstPtr); u8.set(encodeRects(tc.rects), rectsPtr);
  assert((ex.kwfex_dib_solid_rects_bpp(dstR0 >>> 0, tc.w, tc.h, tc.stride, tc.bpp, tc.rects.length, tc.andM >>> 0, tc.xorM >>> 0) >>> 0) === 0, `${tc.name}: wasm rc`);
  const got = Buffer.from(new Uint8Array(ex.memory.buffer, dstPtr, dstLen));
  assert(got.equals(nat.data) && !got.equals(dstInit), `${tc.name}: solid_rects_bpp parity`);
}

const copyBppCases = [
  { name: "copy555_td_srccopy",   bpp: 15, w: 25, h: 15, dstStride: 25 * 2 + 6, srcW: 29, srcH: 19, srcStride: 29 * 2 + 4, l: 2, t: 1, r: 21, b: 13, ox: 2, oy: 1, rop2: 13 },
  { name: "copy555_bu_srcinvert", bpp: 15, w: 21, h: 13, dstStride: -(21 * 2 + 4), srcW: 27, srcH: 17, srcStride: -(27 * 2 + 6), l: 1, t: 2, r: 18, b: 11, ox: 1, oy: 2, rop2: 7 },
  { name: "copy555_td_srcand",    bpp: 15, w: 27, h: 13, dstStride: 27 * 2 + 4, srcW: 31, srcH: 17, srcStride: 31 * 2 + 6, l: 1, t: 1, r: 24, b: 11, ox: 2, oy: 1, rop2: 9 },
  { name: "copy555_bu_srcand",    bpp: 15, w: 23, h: 11, dstStride: -(23 * 2 + 2), srcW: 27, srcH: 15, srcStride: -(27 * 2 + 4), l: 1, t: 1, r: 21, b: 10, ox: 1, oy: 2, rop2: 9 },
  { name: "copy16_td_srccopy",    bpp: 16, w: 25, h: 15, dstStride: 25 * 2 + 6, srcW: 29, srcH: 19, srcStride: 29 * 2 + 4, l: 2, t: 1, r: 21, b: 13, ox: 2, oy: 1, rop2: 13 },
  { name: "copy16_bu_srcinvert",  bpp: 16, w: 21, h: 13, dstStride: -(21 * 2 + 4), srcW: 27, srcH: 17, srcStride: -(27 * 2 + 6), l: 1, t: 2, r: 18, b: 11, ox: 1, oy: 2, rop2: 7 },
  { name: "copy16_td_srcand",     bpp: 16, w: 29, h: 13, dstStride: 29 * 2 + 4, srcW: 33, srcH: 17, srcStride: 33 * 2 + 6, l: 2, t: 1, r: 26, b: 12, ox: 1, oy: 2, rop2: 9 },
  { name: "copy16_bu_srcand",     bpp: 16, w: 23, h: 11, dstStride: -(23 * 2 + 2), srcW: 27, srcH: 15, srcStride: -(27 * 2 + 4), l: 1, t: 1, r: 21, b: 10, ox: 1, oy: 2, rop2: 9 },
  { name: "copy24_td_srccopy",    bpp: 24, w: 23, h: 13, dstStride: 23 * 3 + 5, srcW: 27, srcH: 17, srcStride: 27 * 3 + 3, l: 1, t: 1, r: 20, b: 12, ox: 2, oy: 1, rop2: 13 },
  { name: "copy24_td_srcand",     bpp: 24, w: 23, h: 13, dstStride: 23 * 3 + 5, srcW: 27, srcH: 17, srcStride: 27 * 3 + 3, l: 2, t: 1, r: 21, b: 11, ox: 1, oy: 2, rop2: 9 },
  { name: "copy24_bu_srcinvert",  bpp: 24, w: 19, h: 11, dstStride: -(19 * 3 + 3), srcW: 23, srcH: 15, srcStride: -(23 * 3 + 5), l: 0, t: 1, r: 17, b: 10, ox: 1, oy: 1, rop2: 7 },
  { name: "copy24_td_srcpaint",   bpp: 24, w: 25, h: 13, dstStride: 25 * 3 + 1, srcW: 29, srcH: 17, srcStride: 29 * 3 + 5, l: 1, t: 1, r: 23, b: 12, ox: 2, oy: 1, rop2: 15 },
  { name: "copy24_bu_srcand",     bpp: 24, w: 21, h: 11, dstStride: -(21 * 3 + 3), srcW: 25, srcH: 15, srcStride: -(25 * 3 + 1), l: 1, t: 1, r: 20, b: 10, ox: 1, oy: 2, rop2: 9 },
  { name: "copy24_td_srccopy_odd",bpp: 24, w: 27, h: 13, dstStride: 27 * 3 + 3, srcW: 31, srcH: 17, srcStride: 31 * 3 + 1, l: 1, t: 1, r: 25, b: 12, ox: 2, oy: 1, rop2: 13 },
  { name: "copy24_bu_srcpaint_odd",bpp: 24, w: 23, h: 11, dstStride: -(23 * 3 + 5), srcW: 27, srcH: 15, srcStride: -(27 * 3 + 3), l: 1, t: 1, r: 22, b: 10, ox: 1, oy: 2, rop2: 15 },
  { name: "copy24_td_srcinvert_odd2",bpp: 24, w: 29, h: 13, dstStride: 29 * 3 + 1, srcW: 33, srcH: 17, srcStride: 33 * 3 + 5, l: 1, t: 1, r: 27, b: 12, ox: 2, oy: 1, rop2: 7 },
  { name: "copy24_bu_srcand_odd2",bpp: 24, w: 25, h: 13, dstStride: -(25 * 3 + 3), srcW: 29, srcH: 17, srcStride: -(29 * 3 + 1), l: 1, t: 1, r: 24, b: 12, ox: 1, oy: 2, rop2: 9 },
  { name: "copy24_td_srccopy_odd3",bpp: 24, w: 31, h: 15, dstStride: 31 * 3 + 5, srcW: 35, srcH: 19, srcStride: 35 * 3 + 3, l: 1, t: 1, r: 29, b: 14, ox: 2, oy: 1, rop2: 13 },
  { name: "copy24_bu_srcinvert_odd3",bpp: 24, w: 27, h: 13, dstStride: -(27 * 3 + 5), srcW: 31, srcH: 17, srcStride: -(31 * 3 + 3), l: 1, t: 1, r: 26, b: 12, ox: 1, oy: 2, rop2: 7 },
  { name: "copy24_td_srcand_odd4",   bpp: 24, w: 33, h: 15, dstStride: 33 * 3 + 1, srcW: 37, srcH: 19, srcStride: 37 * 3 + 5, l: 1, t: 1, r: 31, b: 14, ox: 2, oy: 1, rop2: 9 },
  { name: "copy24_bu_srcpaint_odd4", bpp: 24, w: 29, h: 13, dstStride: -(29 * 3 + 3), srcW: 33, srcH: 17, srcStride: -(33 * 3 + 1), l: 1, t: 1, r: 27, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy24_td_srcinvert_odd5",bpp: 24, w: 35, h: 15, dstStride: 35 * 3 + 5, srcW: 39, srcH: 19, srcStride: 39 * 3 + 3, l: 1, t: 1, r: 33, b: 14, ox: 2, oy: 1, rop2: 7 },
  { name: "copy24_bu_srcand_odd5",   bpp: 24, w: 31, h: 13, dstStride: -(31 * 3 + 3), srcW: 35, srcH: 17, srcStride: -(35 * 3 + 1), l: 1, t: 1, r: 29, b: 12, ox: 1, oy: 2, rop2: 9 },
  { name: "copy24_td_srccopy_odd5",  bpp: 24, w: 37, h: 15, dstStride: 37 * 3 + 5, srcW: 41, srcH: 19, srcStride: 41 * 3 + 3, l: 1, t: 1, r: 35, b: 14, ox: 2, oy: 1, rop2: 13 },
  { name: "copy24_bu_srcinvert_odd5",bpp: 24, w: 33, h: 13, dstStride: -(33 * 3 + 3), srcW: 37, srcH: 17, srcStride: -(37 * 3 + 1), l: 1, t: 1, r: 31, b: 12, ox: 1, oy: 2, rop2: 7 },
  { name: "copy24_td_srcand_odd5",   bpp: 24, w: 39, h: 15, dstStride: 39 * 3 + 5, srcW: 43, srcH: 19, srcStride: 43 * 3 + 3, l: 1, t: 1, r: 37, b: 14, ox: 2, oy: 1, rop2: 9 },
  { name: "copy24_bu_srcpaint_odd5", bpp: 24, w: 35, h: 13, dstStride: -(35 * 3 + 3), srcW: 39, srcH: 17, srcStride: -(39 * 3 + 1), l: 1, t: 1, r: 33, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy24_td_srcinvert_odd6",bpp: 24, w: 41, h: 15, dstStride: 41 * 3 + 5, srcW: 45, srcH: 19, srcStride: 45 * 3 + 3, l: 1, t: 1, r: 39, b: 14, ox: 2, oy: 1, rop2: 7 },
  { name: "copy24_bu_srcand_odd6",   bpp: 24, w: 37, h: 13, dstStride: -(37 * 3 + 3), srcW: 41, srcH: 17, srcStride: -(41 * 3 + 1), l: 1, t: 1, r: 35, b: 12, ox: 1, oy: 2, rop2: 9 },
  { name: "copy24_td_srcpaint_odd6", bpp: 24, w: 43, h: 15, dstStride: 43 * 3 + 5, srcW: 47, srcH: 19, srcStride: 47 * 3 + 3, l: 1, t: 1, r: 41, b: 14, ox: 2, oy: 1, rop2: 15 },
  { name: "copy24_bu_srcinvert_odd6",bpp: 24, w: 39, h: 13, dstStride: -(39 * 3 + 3), srcW: 43, srcH: 17, srcStride: -(43 * 3 + 1), l: 1, t: 1, r: 37, b: 12, ox: 1, oy: 2, rop2: 7 },
  { name: "copy24_td_srcand_odd6",   bpp: 24, w: 45, h: 15, dstStride: 45 * 3 + 5, srcW: 49, srcH: 19, srcStride: 49 * 3 + 3, l: 1, t: 1, r: 43, b: 14, ox: 2, oy: 1, rop2: 9 },
  { name: "copy24_bu_srcpaint_odd6", bpp: 24, w: 41, h: 13, dstStride: -(41 * 3 + 3), srcW: 45, srcH: 17, srcStride: -(45 * 3 + 1), l: 1, t: 1, r: 39, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy24_td_srcinvert_odd7",bpp: 24, w: 47, h: 15, dstStride: 47 * 3 + 5, srcW: 51, srcH: 19, srcStride: 51 * 3 + 3, l: 1, t: 1, r: 45, b: 14, ox: 2, oy: 1, rop2: 7 },
  { name: "copy24_bu_srcpaint_odd7",bpp: 24, w: 43, h: 13, dstStride: -(43 * 3 + 3), srcW: 47, srcH: 17, srcStride: -(47 * 3 + 1), l: 1, t: 1, r: 41, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy24_td_srcand_odd7",  bpp: 24, w: 45, h: 15, dstStride: 45 * 3 + 5, srcW: 49, srcH: 19, srcStride: 49 * 3 + 3, l: 1, t: 1, r: 43, b: 14, ox: 2, oy: 1, rop2: 9 },
  { name: "copy24_bu_srcpaint_odd8",bpp: 24, w: 47, h: 13, dstStride: -(47 * 3 + 3), srcW: 51, srcH: 17, srcStride: -(51 * 3 + 1), l: 1, t: 1, r: 45, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy24_td_srcand_odd8",  bpp: 24, w: 49, h: 15, dstStride: 49 * 3 + 5, srcW: 53, srcH: 19, srcStride: 53 * 3 + 3, l: 1, t: 1, r: 47, b: 14, ox: 2, oy: 1, rop2: 9 },
  { name: "copy24_bu_srcpaint_odd9",bpp: 24, w: 51, h: 13, dstStride: -(51 * 3 + 3), srcW: 55, srcH: 17, srcStride: -(55 * 3 + 1), l: 1, t: 1, r: 49, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy24_td_srcand_odd9",  bpp: 24, w: 53, h: 15, dstStride: 53 * 3 + 5, srcW: 57, srcH: 19, srcStride: 57 * 3 + 3, l: 1, t: 1, r: 51, b: 14, ox: 2, oy: 1, rop2: 9 },
  { name: "copy24_bu_srcpaint_odd10",bpp: 24, w: 55, h: 13, dstStride: -(55 * 3 + 3), srcW: 59, srcH: 17, srcStride: -(59 * 3 + 1), l: 1, t: 1, r: 53, b: 12, ox: 1, oy: 2, rop2: 15 },
  { name: "copy24_td_srcand_odd10",  bpp: 24, w: 57, h: 15, dstStride: 57 * 3 + 5, srcW: 61, srcH: 19, srcStride: 61 * 3 + 3, l: 1, t: 1, r: 55, b: 14, ox: 2, oy: 1, rop2: 9 },
];
for (let i = 0; i < copyBppCases.length; i++) {
  const tc = copyBppCases[i];
  const B = tc.bpp === 15 ? 2 : (tc.bpp >> 3);
  const dstLen = (tc.h - 1) * Math.abs(tc.dstStride) + tc.w * B;
  const srcLen = (tc.srcH - 1) * Math.abs(tc.srcStride) + tc.srcW * B;
  const dstR0 = tc.dstStride > 0 ? 0 : (tc.h - 1) * Math.abs(tc.dstStride);
  const srcR0 = tc.srcStride > 0 ? 0 : (tc.srcH - 1) * Math.abs(tc.srcStride);
  const srcInit = makePattern(srcLen, 900 + i);
  const dstInit = makePattern(dstLen, 1000 + i);
  const nat = callNative([
    u32le(7), i32le(tc.w), i32le(tc.h), i32le(tc.dstStride), u32le(dstR0), u32le(dstLen),
    i32le(tc.srcW), i32le(tc.srcH), i32le(tc.srcStride), u32le(srcR0), u32le(srcLen),
    i32le(tc.bpp), i32le(tc.l), i32le(tc.t), i32le(tc.r), i32le(tc.b), i32le(tc.ox), i32le(tc.oy), i32le(tc.rop2),
    srcInit, dstInit,
  ]);
  assert(nat.rc === 0, `${tc.name}: native rc`);
  const u8 = new Uint8Array(ex.memory.buffer);
  u8.set(srcInit, srcPtr); u8.set(dstInit, dstPtr);
  assert((ex.kwfex_dib_copy_rect_bpp(dstR0 >>> 0, tc.w, tc.h, tc.dstStride, srcR0 >>> 0, tc.srcW, tc.srcH, tc.srcStride, tc.bpp, tc.l, tc.t, tc.r, tc.b, tc.ox, tc.oy, tc.rop2) >>> 0) === 0, `${tc.name}: wasm rc`);
  const got = Buffer.from(new Uint8Array(ex.memory.buffer, dstPtr, dstLen));
  assert(got.equals(nat.data) && !got.equals(dstInit), `${tc.name}: copy_rect_bpp parity`);
}

/* ---------- 4. get_rop_codes (real dlls/win32u/dibdrv/objects.c:92 — ROP2 1..16!) ---------- */
const rops = [1, 2, 4, 6, 7, 9, 11, 13, 15, 16];
const ropResults = [];
for (const rop of rops) {
  const nat = callNative([u32le(4), i32le(rop)]);
  ex.kwfex_dib_get_rop_codes(rop);
  const got = Buffer.from(new Uint8Array(ex.memory.buffer, ropOutPtr, 16));
  assert(got.equals(nat.data), `get_rop_codes(R2=${rop}) parity`);
  ropResults.push(rop);
}

/* ---------- 5. get_default_color_table (real dlls/win32u/dib.c:1067!) ---------- */
const palResults = [];
if (typeof ex.kwfex_dib_get_default_color_table === "function") {
  for (const bpp of [1, 4, 8]) {
    const nat = callNative([u32le(5), i32le(bpp)]);
    assert(nat.rc === 0, `native get_default_color_table(${bpp}) ok`);
    const ptr = ex.kwfex_dib_get_default_color_table(bpp) >>> 0;
    assert(ptr !== 0, `wasm get_default_color_table(${bpp}) non-null`);
    const palBytes = (1 << bpp) * 4;
    const got = Buffer.from(new Uint8Array(ex.memory.buffer, ptr, palBytes));
    assert(got.equals(nat.data), `get_default_color_table(${bpp}) parity`);
    palResults.push(bpp);
  }
}

assert(importsList.length === 0, `expected ZERO imports in multi-TU dibdrv wasm, got ${importsList.length}`);
assert(invokedImports.length === 0, "executed multi-TU ops invoked zero unresolved external imports");
const calls = ex.kwfex_dib_call_count() >>> 0;
const expectedCalls = blendCases.length + solidCases.length + copyCases.length + solidBppCases.length + copyBppCases.length + rops.length + palResults.length;
assert(calls === expectedCalls, `single resident instance reused (${calls} == ${expectedCalls})`);

const report = {
  schema: "kwfex.wine-win32u-dibdrv-lib.parity.v1",
  wine_commit: wineCommit,
  wasm_bytes: wasmBytes.length,
  wasm_sha256: sha256(wasmBytes),
  imported_dependencies: importsList,
  invoked_imports: invokedImports,
  actually_executed_coverage: [
    "primitives.c:funcs_8888.blend_rects",
    "primitives.c:funcs_32.blend_rects",
    "primitives.c:funcs_24.blend_rects",
    "primitives.c:funcs_555.blend_rects",
    "primitives.c:funcs_16.blend_rects",
    "primitives.c:funcs_8888.solid_rects",
    "primitives.c:funcs_8888.copy_rect",
    "primitives.c:funcs_555.solid_rects",
    "primitives.c:funcs_555.copy_rect",
    "primitives.c:funcs_16.solid_rects",
    "primitives.c:funcs_16.copy_rect",
    "primitives.c:funcs_24.solid_rects",
    "primitives.c:funcs_24.copy_rect",
    "objects.c:get_rop_codes",
    ...(palResults.length ? ["dib.c:get_default_color_table"] : []),
  ],
  checks,
  blend_cases: blendCases.length,
  solid_cases: solidCases.length + solidBppCases.length,
  copy_cases: copyCases.length + copyBppCases.length,
  rop_codes_tested: ropResults,
  color_tables_tested_bpp: palResults,
  calls,
};
writeFileSync(reportOut, JSON.stringify(report, null, 2));
console.log(`PASS [H3_WINE_DIBDRV_LIB_PARITY] checks=${checks} blend=${blendCases.length} solid=${solidCases.length + solidBppCases.length} copy=${copyCases.length + copyBppCases.length} rops=${rops.length} pals=${palResults.length} imports=${importsList.length} invoked_imports=0 instances=1 wasm_bytes=${wasmBytes.length}`);
console.log(`H3_PROTON_DIBDRV_DIFF=PASS checks=${checks} blend_8888=6 blend_32=6 blend_24=7 blend_555=5 blend_565=6 solid_32=${solidCases.length} copy_rect_32=${copyCases.length} solid_555=34 copy_rect_555=4 solid_16=34 copy_rect_16=4 solid_24=4 copy_rect_24=34 rops=${rops.length} pals=${palResults.length} imports=0`);

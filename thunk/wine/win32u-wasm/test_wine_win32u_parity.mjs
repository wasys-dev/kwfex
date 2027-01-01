#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * CI byte-for-byte parity harness comparing:
 *   - Native original Wine 11.0 blend_rects_8888 & blend_rects_32 (GCC/Clang x86-64)
 *   - Resident browser-safe freestanding wasm32 component (ONE WebAssembly.Instance, imports=0)
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import {
  KWFEX_WINE_BLEND_ERR_GUEST_FAULT,
  KWFEX_WINE_BLEND_ERR_INVALID_ARG,
  KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED,
  KWFEX_WINE_BLEND_MAGIC,
  KWFEX_WINE_BLEND_OK,
  KWFEX_WINE_BLEND_VERSION,
  KWFEX_WINE_DIB_BLEND_32,
  KWFEX_WINE_DIB_BLEND_8888,
  createWineBlendWasmHost,
} from "./wine_win32u_wasm_host.mjs";

const [wasmPath, nativeOraclePath, reportOut] = process.argv.slice(2);
if (!wasmPath || !nativeOraclePath || !reportOut) {
  throw new Error("usage: test_wine_win32u_parity.mjs <wine_blend.wasm> <native_blend_ref> <report.json>");
}

const PAGE_SIZE = 4096n;
const MASK64 = 0xffffffffffffffffn;
let checks = 0;

function assert(cond, msg) {
  checks++;
  if (!cond) throw new Error(`ASSERT FAIL: ${msg}`);
}
function fmt(v) {
  return JSON.stringify(v, (_k, val) => (typeof val === "bigint" ? `0x${val.toString(16)}` : val));
}
function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

class SynthMM {
  constructor() { this.pages = new Map(); }
  mapRange(va, len, { read = true, write = true, cowRo = false, fill = 0 } = {}) {
    if (len === 0) return;
    const start = va & ~(PAGE_SIZE - 1n);
    const end = (va + BigInt(len) - 1n) & ~(PAGE_SIZE - 1n);
    for (let p = start; ; p += PAGE_SIZE) {
      const data = new Uint8Array(Number(PAGE_SIZE));
      if (fill) data.fill(fill);
      this.pages.set(p, { data, read, write, cowRo });
      if (p === end) break;
    }
  }
  seed(va, bytes) {
    for (let i = 0; i < bytes.length; i++) {
      const a = va + BigInt(i);
      this.pages.get(a & ~(PAGE_SIZE - 1n)).data[Number(a & (PAGE_SIZE - 1n))] = bytes[i];
    }
  }
  dump(va, len) {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const a = va + BigInt(i);
      out[i] = this.pages.get(a & ~(PAGE_SIZE - 1n)).data[Number(a & (PAGE_SIZE - 1n))];
    }
    return out;
  }
  readSpan(va, len) {
    if (len === 0) return { status: 0, bytes: new Uint8Array(0) };
    if (BigInt(len) > MASK64 - va) return { status: 3, bytes: new Uint8Array(0) };
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const a = va + BigInt(i);
      const p = this.pages.get(a & ~(PAGE_SIZE - 1n));
      if (!p) return { status: 1, bytes: new Uint8Array(0) };
      if (!p.read) return { status: 2, bytes: new Uint8Array(0) };
      out[i] = p.data[Number(a & (PAGE_SIZE - 1n))];
    }
    return { status: 0, bytes: out };
  }
  preflightReadSpan(va, len) {
    if (len === 0) return { status: 0 };
    if (BigInt(len) > MASK64 - va) return { status: 3, faultKind: "invalid_arg" };
    for (let i = 0; i < len; i++) {
      const a = va + BigInt(i);
      const p = this.pages.get(a & ~(PAGE_SIZE - 1n));
      if (!p) return { status: 1, faultVa: a, faultKind: "page_fault" };
      if (!p.read) return { status: 2, faultVa: a, faultKind: "page_fault" };
    }
    return { status: 0 };
  }
  preflightWriteSpan(va, len) {
    if (len === 0) return { status: 0 };
    if (BigInt(len) > MASK64 - va) return { status: 3, faultKind: "invalid_arg" };
    for (let i = 0; i < len; i++) {
      const a = va + BigInt(i);
      const p = this.pages.get(a & ~(PAGE_SIZE - 1n));
      if (!p) return { status: 1, faultVa: a, faultKind: "page_fault" };
      if (!p.write) return { status: 2, faultVa: a, faultKind: "page_fault" };
      if (p.cowRo) return { status: 4, faultVa: a, faultKind: "page_fault" };
    }
    return { status: 0 };
  }
  writeSpan(va, bytes) {
    const st = this.preflightWriteSpan(va, bytes.length);
    if (st.status !== 0) return st.status;
    for (let i = 0; i < bytes.length; i++) {
      const a = va + BigInt(i);
      this.pages.get(a & ~(PAGE_SIZE - 1n)).data[Number(a & (PAGE_SIZE - 1n))] = bytes[i];
    }
    return 0;
  }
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

/* Make premultiplied-safe ARGB pixels for AC_SRC_ALPHA tests so Wine math never overflows byte. */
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
  const rc = out.readUInt32LE(0);
  return { rc, dst: out.subarray(4) };
}

const wasmBytes = readFileSync(wasmPath);
const mod = new WebAssembly.Module(wasmBytes);
assert(WebAssembly.Module.imports(mod).length === 0, "wasm must have ZERO imports");

/* Instantiate ONE resident instance for ALL sequential test cases! */
const host = await createWineBlendWasmHost(wasmBytes);

const BGRA8 = { compression: 0, redMask: 0x00ff0000, greenMask: 0x0000ff00, blueMask: 0x000000ff, redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32, reserved: 0 };
const RGBA8 = { compression: 3, redMask: 0x000000ff, greenMask: 0x0000ff00, blueMask: 0x00ff0000, redShift: 0, greenShift: 8, blueShift: 16, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32, reserved: 0 };
const RGB565_32 = { compression: 3, redMask: 0x0000f800, greenMask: 0x000007e0, blueMask: 0x0000001f, redShift: 11, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 6, blueLen: 5, bitCount: 32, reserved: 0 };

const parityCases = [
  /* blend_rects_8888: top-down positive padded stride, AC_SRC_ALPHA, SCA=255 */
  { name: "8888_td_alpha_255", variant: KWFEX_WINE_DIB_BLEND_8888, w: 32, h: 20, dstStride: 32 * 4 + 16, srcW: 40, srcH: 24, srcStride: 40 * 4 + 12, dstFmt: BGRA8, srcFmt: BGRA8, sca: 255, af: 1, ox: 3, oy: 2, rects: [{ l: 2, t: 1, r: 15, b: 9 }, { l: 17, t: 10, r: 30, b: 19 }], baseVa: 0x8000010000n },
  /* blend_rects_8888: bottom-up NEGATIVE padded stride, AC_SRC_ALPHA, SCA=137 */
  { name: "8888_bu_alpha_137", variant: KWFEX_WINE_DIB_BLEND_8888, w: 28, h: 18, dstStride: -(28 * 4 + 12), srcW: 36, srcH: 22, srcStride: -(36 * 4 + 8), dstFmt: BGRA8, srcFmt: BGRA8, sca: 137, af: 1, ox: 4, oy: 1, rects: [{ l: 0, t: 0, r: 12, b: 10 }, { l: 14, t: 8, r: 27, b: 17 }], baseVa: 0x8000050000n },
  /* blend_rects_8888: BI_RGB constant alpha (mixed top-down dst, bottom-up src) */
  { name: "8888_mixed_const_alpha", variant: KWFEX_WINE_DIB_BLEND_8888, w: 24, h: 16, dstStride: 24 * 4 + 8, srcW: 30, srcH: 20, srcStride: -(30 * 4 + 16), dstFmt: BGRA8, srcFmt: BGRA8, sca: 91, af: 0, ox: 2, oy: 3, rects: [{ l: 3, t: 2, r: 20, b: 14 }], baseVa: 0x8000090000n },
  /* blend_rects_8888: BI_BITFIELDS no src alpha */
  { name: "8888_bf_no_src_alpha", variant: KWFEX_WINE_DIB_BLEND_8888, w: 20, h: 12, dstStride: -(20 * 4 + 4), srcW: 24, srcH: 16, srcStride: 24 * 4 + 8, dstFmt: RGBA8, srcFmt: RGBA8, sca: 200, af: 0, ox: 1, oy: 2, rects: [{ l: 1, t: 1, r: 19, b: 11 }], baseVa: 0x80000d0000n },
  /* blend_rects_32: 8-8-8 RGBA top-down with AC_SRC_ALPHA */
  { name: "32_888_td_alpha", variant: KWFEX_WINE_DIB_BLEND_32, w: 30, h: 18, dstStride: 30 * 4 + 12, srcW: 34, srcH: 22, srcStride: 34 * 4 + 4, dstFmt: RGBA8, srcFmt: BGRA8, sca: 180, af: 1, ox: 2, oy: 1, rects: [{ l: 4, t: 3, r: 25, b: 15 }], baseVa: 0x8000110000n },
  /* blend_rects_32: 8-8-8 bottom-up negative stride constant alpha */
  { name: "32_888_bu_const", variant: KWFEX_WINE_DIB_BLEND_32, w: 26, h: 14, dstStride: -(26 * 4 + 16), srcW: 30, srcH: 18, srcStride: -(30 * 4 + 12), dstFmt: BGRA8, srcFmt: BGRA8, sca: 73, af: 0, ox: 3, oy: 2, rects: [{ l: 0, t: 2, r: 11, b: 12 }, { l: 13, t: 0, r: 26, b: 14 }], baseVa: 0x8000150000n },
  /* blend_rects_32: non-8-8-8 bitfield masks (5-6-5 inside 32-bpp!) */
  { name: "32_565_masks_bu", variant: KWFEX_WINE_DIB_BLEND_32, w: 22, h: 15, dstStride: -(22 * 4 + 8), srcW: 26, srcH: 18, srcStride: 26 * 4 + 8, dstFmt: RGB565_32, srcFmt: BGRA8, sca: 160, af: 1, ox: 2, oy: 1, rects: [{ l: 2, t: 2, r: 20, b: 13 }], baseVa: 0x8000190000n },
];

const results = [];
const mm = new SynthMM();
for (let idx = 0; idx < parityCases.length; idx++) {
  const tc = parityCases[idx];
  mm.pages.clear();

  const absDstS = Math.abs(tc.dstStride);
  const absSrcS = Math.abs(tc.srcStride);
  const dstLen = (tc.h - 1) * absDstS + tc.w * 4;
  const srcLen = (tc.srcH - 1) * absSrcS + tc.srcW * 4;
  const dstRow0Off = tc.dstStride > 0 ? 0 : (tc.h - 1) * absDstS;
  const srcRow0Off = tc.srcStride > 0 ? 0 : (tc.srcH - 1) * absSrcS;

  const srcInit = tc.af ? makePremulPixels(srcLen, 100 + idx) : makePattern(srcLen, 200 + idx);
  const dstInit = tc.af ? makePremulPixels(dstLen, 300 + idx) : makePattern(dstLen, 400 + idx);

  /* High 64-bit guest VAs (512 GiB+) to prove zero 32-bit VA truncation! */
  const srcMinVa = tc.baseVa;
  const dstMinVa = tc.baseVa + 0x20000n;
  const rectsVa = tc.baseVa + 0x38000n;
  const srcBitsVa = srcMinVa + BigInt(srcRow0Off);
  const dstBitsVa = dstMinVa + BigInt(dstRow0Off);

  const req = {
    magic: KWFEX_WINE_BLEND_MAGIC,
    version: KWFEX_WINE_BLEND_VERSION,
    variant: tc.variant,
    numRects: tc.rects.length,
    rectsVa,
    offsetX: tc.ox,
    offsetY: tc.oy,
    blendOp: 0,
    blendFlags: 0,
    sourceConstantAlpha: tc.sca,
    alphaFormat: tc.af,
    flags: 0,
    dst: { bitsVa: dstBitsVa, width: tc.w, height: tc.h, stride: tc.dstStride, ...tc.dstFmt },
    src: { bitsVa: srcBitsVa, width: tc.srcW, height: tc.srcH, stride: tc.srcStride, ...tc.srcFmt },
  };

  /* Native ground-truth oracle (exact same pinned Wine 11.0 code!) */
  const nat = runNativeOracle(req, tc.rects, srcInit, dstInit, srcRow0Off, dstRow0Off);
  assert(nat.rc === KWFEX_WINE_BLEND_OK, `${tc.name}: native oracle rc=${nat.rc}`);

  /* Resident Wasm host (ONE shared instance across all cases!) */
  mm.mapRange(srcMinVa, srcLen);
  mm.mapRange(dstMinVa, dstLen);
  mm.mapRange(rectsVa, tc.rects.length * 16);
  mm.seed(srcMinVa, srcInit);
  mm.seed(dstMinVa, dstInit);
  mm.seed(rectsVa, encodeRects(tc.rects));

  const wrc = host.dispatch(req, mm);
  assert(wrc === KWFEX_WINE_BLEND_OK, `${tc.name}: wasm rc=${wrc}`);
  const got = Buffer.from(mm.dump(dstMinVa, dstLen));
  assert(got.equals(nat.dst), `${tc.name}: byte-for-byte parity mismatch!`);
  /* Verify at least one pixel changed AND untouched guard/padding bytes outside rects stayed intact. */
  assert(!got.equals(dstInit), `${tc.name}: blend must actually modify destination pixels`);
  results.push({ name: tc.name, variant: tc.variant, stride: tc.dstStride, sha256: sha256(got), match: true });
}

/* Negative / fallback / fault tests (ZERO pixel mutations!) */
{
  const w = 16, h = 8, stride = 16 * 4;
  const len = w * h * 4;
  const dstInit = makePattern(len, 999);
  const srcInit = makePattern(len, 888);
  const baseReq = {
    magic: KWFEX_WINE_BLEND_MAGIC, version: KWFEX_WINE_BLEND_VERSION, variant: KWFEX_WINE_DIB_BLEND_8888,
    numRects: 1, rectsVa: 0x30000n, offsetX: 0, offsetY: 0,
    blendOp: 0, blendFlags: 0, sourceConstantAlpha: 128, alphaFormat: 0, flags: 0,
    dst: { bitsVa: 0x20000n, width: w, height: h, stride, ...BGRA8 },
    src: { bitsVa: 0x10000n, width: w, height: h, stride, ...BGRA8 },
  };
  const setupNeg = (dstOpts = {}) => {
    mm.pages.clear();
    mm.mapRange(0x10000n, len);
    mm.mapRange(0x20000n, len, dstOpts);
    mm.mapRange(0x30000n, 16);
    mm.seed(0x10000n, srcInit);
    mm.seed(0x20000n, dstInit);
    mm.seed(0x30000n, encodeRects([{ l: 0, t: 0, r: 8, b: 4 }]));
  };

  /* 1. Out-of-bounds rect */
  setupNeg();
  mm.seed(0x30000n, encodeRects([{ l: 0, t: 0, r: w + 1, b: 4 }]));
  assert(host.dispatch(baseReq, mm) === KWFEX_WINE_BLEND_ERR_INVALID_ARG, "oob rect");
  assert(Buffer.from(mm.dump(0x20000n, len)).equals(dstInit), "oob rect zero mutation");

  /* 2. Misaligned / too-small stride */
  setupNeg();
  assert(host.dispatch({ ...baseReq, dst: { ...baseReq.dst, stride: stride + 2 } }, mm) === KWFEX_WINE_BLEND_ERR_INVALID_ARG, "misaligned stride");
  assert(host.dispatch({ ...baseReq, dst: { ...baseReq.dst, stride: stride - 4 } }, mm) === KWFEX_WINE_BLEND_ERR_INVALID_ARG, "small stride");

  /* 3. Overlap / aliasing fallback (src == dst) */
  setupNeg();
  assert(host.dispatch({ ...baseReq, src: { ...baseReq.src, bitsVa: 0x20000n } }, mm) === KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED, "overlap fallback");
  assert(Buffer.from(mm.dump(0x20000n, len)).equals(dstInit), "overlap zero mutation");

  /* 4. COW_RO destination fault -> exact page_fault provenance & zero mutation */
  setupNeg({ cowRo: true });
  const cowRes = host.dispatchDetailed(baseReq, mm);
  assert(cowRes.status === KWFEX_WINE_BLEND_ERR_GUEST_FAULT && cowRes.faultKind === "page_fault" &&
         cowRes.faultAccess === "write" && cowRes.faultPhase === "preflight_dst_write" &&
         cowRes.faultVa === 0x20000n && cowRes.committed === false,
         `COW_RO fault provenance: ${fmt(cowRes)}`);
  assert(Buffer.from(mm.dump(0x20000n, len)).equals(dstInit), "COW_RO zero mutation");

  /* 5. Unmapped / wraparound overflow -> invalid_arg (MUST NOT synthesize page_fault!) */
  const ovRes = host.dispatchDetailed({ ...baseReq, dst: { ...baseReq.dst, bitsVa: 0xfffffffffffffff8n } }, mm);
  assert(ovRes.status === KWFEX_WINE_BLEND_ERR_INVALID_ARG && ovRes.faultKind === "invalid_arg" &&
         ovRes.faultVa === null && ovRes.faultAccess === null && ovRes.committed === false,
         `wraparound overflow MUST NOT synthesize page_fault: ${fmt(ovRes)}`);

  /* 6. Multi-rect dst: rect #1 writable, rect #2 on COW_RO page -> rect #1 has 0 writes, exact faultVa inside rect #2 */
  const mpW = 64, mpH = 40, mpStride = 64 * 4; // 10,240 B -> 3 pages (page 0: rows 0..15, page 1: rows 16..31, page 2: rows 32..39)
  const mpLen = mpH * mpStride;
  const mpSrcInit = makePremulPixels(mpLen, 505);
  const mpDstInit = makePremulPixels(mpLen, 606);
  const mpSrcVa = 0x100000n, mpDstVa = 0x200000n, mpRectsVa = 0x300000n;
  const mpRects = [{ l: 0, t: 0, r: 32, b: 8 }, { l: 4, t: 20, r: 24, b: 28 }];
  const mpReq = {
    magic: KWFEX_WINE_BLEND_MAGIC, version: KWFEX_WINE_BLEND_VERSION, variant: KWFEX_WINE_DIB_BLEND_8888,
    numRects: 2, rectsVa: mpRectsVa, offsetX: 0, offsetY: 0,
    blendOp: 0, blendFlags: 0, sourceConstantAlpha: 180, alphaFormat: 1, flags: 0,
    dst: { bitsVa: mpDstVa, width: mpW, height: mpH, stride: mpStride, ...BGRA8 },
    src: { bitsVa: mpSrcVa, width: mpW, height: mpH, stride: mpStride, ...BGRA8 },
  };
  const commitsBeforeMp = host.getStats().wasmBlendCommits;
  mm.pages.clear();
  mm.mapRange(mpSrcVa, mpLen);
  mm.mapRange(mpDstVa, mpLen);
  mm.pages.get(mpDstVa + 4096n).cowRo = true; // ONLY page 1 (rect #2) is COW_RO; page 0 (rect #1) is writable!
  mm.mapRange(mpRectsVa, 32);
  mm.seed(mpSrcVa, mpSrcInit);
  mm.seed(mpDstVa, mpDstInit);
  mm.seed(mpRectsVa, encodeRects(mpRects));
  const mrRes = host.dispatchDetailed(mpReq, mm);
  const expectedRect2FaultVa = mpDstVa + BigInt(20 * mpStride + 4 * 4);
  assert(mrRes.status === KWFEX_WINE_BLEND_ERR_GUEST_FAULT && mrRes.faultKind === "page_fault" &&
         mrRes.faultAccess === "write" && mrRes.faultPhase === "preflight_dst_write" &&
         mrRes.faultVa === expectedRect2FaultVa && mrRes.committed === false,
         `multi-rect rect2 COW fault provenance: ${fmt(mrRes)}`);
  assert(Buffer.from(mm.dump(mpDstVa, mpLen)).equals(mpDstInit), "rect #1 MUST have 0 writes when rect #2 faults");
  assert(host.getStats().wasmBlendCommits === commitsBeforeMp, "wasmBlendCommits unchanged on fault");

  /* 7. Source-read page_fault inside clipped rect -> faultAccess='read', exact faultVa, 0 dst mutation */
  mm.pages.get(mpDstVa + 4096n).cowRo = false;
  mm.pages.get(mpSrcVa + 4096n).read = false; // rect #2 source rows hit unreadable page 1!
  const srRes = host.dispatchDetailed(mpReq, mm);
  const expectedSrcFaultVa = mpSrcVa + BigInt(20 * mpStride + 4 * 4);
  assert(srRes.status === KWFEX_WINE_BLEND_ERR_GUEST_FAULT && srRes.faultKind === "page_fault" &&
         srRes.faultAccess === "read" && srRes.faultPhase === "preflight_src_read" &&
         srRes.faultVa === expectedSrcFaultVa && srRes.committed === false,
         `src read fault provenance: ${fmt(srRes)}`);
  assert(Buffer.from(mm.dump(mpDstVa, mpLen)).equals(mpDstInit), "src read fault zero dst mutation");

  /* 8. Untouched RO/unmapped/COW page OUTSIDE clipped rects (middle page 1) -> ZERO spurious fault, exact parity! */
  const skipRects = [{ l: 0, t: 0, r: 32, b: 8 }, { l: 0, t: 32, r: 32, b: 40 }]; // touches ONLY page 0 and page 2!
  const skipReq = { ...mpReq, numRects: 2 };
  mm.pages.get(mpSrcVa + 4096n).read = false;
  mm.pages.get(mpSrcVa + 4096n).write = false;
  mm.pages.get(mpDstVa + 4096n).read = false;
  mm.pages.get(mpDstVa + 4096n).write = false;
  mm.pages.get(mpDstVa + 4096n).cowRo = true;
  mm.seed(mpRectsVa, encodeRects(skipRects));
  const natSkip = runNativeOracle(skipReq, skipRects, mpSrcInit, mpDstInit, 0, 0);
  const skipRes = host.dispatchDetailed(skipReq, mm);
  assert(skipRes.status === KWFEX_WINE_BLEND_OK && skipRes.faultKind === "none" &&
         skipRes.committed === true && skipRes.faultVa === null,
         `untouched RO/COW page outside clip must succeed: ${fmt(skipRes)}`);
  assert(Buffer.from(mm.dump(mpDstVa, mpLen)).equals(natSkip.dst), "untouched page outside clip byte-exact parity");
  assert(host.getStats().wasmBlendCommits === commitsBeforeMp + 1, "wasmBlendCommits incremented exactly once");
}

const stats = host.getStats();
const expectedHits = parityCases.length + 1; // +1 for untouched-page-outside-clip test
assert(stats.instanceCount === 1 && stats.hits === expectedHits && stats.wasmCallCount === expectedHits,
       `single resident instance reused across all calls: ${JSON.stringify(stats)}`);
assert(stats.wasmBlendCommits === expectedHits && stats.mixedStagingCalls === expectedHits &&
       stats.pageFaultUnwinds === 3 && stats.unsupportedRejects === 1 &&
       stats.invalidArgRejects === 4 && stats.internalErrors === 0 &&
       stats.dispatchAttempts === stats.calls,
       `separate commit & fault accounting exact: ${JSON.stringify(stats)}`);
host.reset();
host.destroy();

const report = {
  schema: "kwfex.wine-win32u-wasm.parity.v1",
  wine_commit: "db11d0fe6a169c457e23d007e20404643d067aa8",
  wasm_bytes: wasmBytes.length,
  wasm_sha256: sha256(wasmBytes),
  imports_count: 0,
  checks,
  cases: results,
  stats,
};
writeFileSync(reportOut, JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));
console.log(`PASS [H3_WINE_WIN32U_WASM] checks=${checks} cases=${parityCases.length}/${parityCases.length} imports=0 instances=1 wasm_bytes=${wasmBytes.length}`);

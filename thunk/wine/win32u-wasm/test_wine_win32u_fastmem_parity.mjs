#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * CI 3-way byte-for-byte parity + fault/invalidation harness for Stage 2 Scoped FastMem:
 *   Native Wine 11.0 (GCC/Clang) == Stage 1 Mixed Wasm (imports=0) == Stage 2 Scoped FastMem Wasm (env.memory ONLY)
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import {
  KWFEX_WINE_BLEND_ERR_GUEST_FAULT,
  KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED,
  KWFEX_WINE_BLEND_MAGIC,
  KWFEX_WINE_BLEND_OK,
  KWFEX_WINE_BLEND_VERSION,
  KWFEX_WINE_DIB_BLEND_32,
  KWFEX_WINE_DIB_BLEND_8888,
  createWineBlendWasmHost,
} from "./wine_win32u_wasm_host.mjs";
import {
  KWFEX_WINE_BLEND_FLAG_FASTMEM,
  KWFEX_WINE_FM_PERM_COWRO,
  KWFEX_WINE_FM_PERM_READ,
  KWFEX_WINE_FM_PERM_WRITE,
  KWFEX_WINE_FM_REASON_NONCONTIG,
  KWFEX_WINE_FM_REASON_OVERLAP_MEM,
  KWFEX_WINE_FM_REASON_OVERLAP_VA,
  KWFEX_WINE_FM_REASON_PERM_FAULT,
  KWFEX_WINE_FM_REASON_PRIVATE_GUARD,
  KWFEX_WINE_FM_REASON_STALE_EPOCH,
  createWineBlendFastMemHost,
} from "./wine_win32u_fastmem_host.mjs";

const [mixedWasmPath, fastmemWasmPath, nativeOraclePath, reportOut] = process.argv.slice(2);
if (!mixedWasmPath || !fastmemWasmPath || !nativeOraclePath || !reportOut) {
  throw new Error("usage: test_wine_win32u_fastmem_parity.mjs <mixed.wasm> <fastmem.wasm> <native_ref> <report.json>");
}

const PAGE_SIZE = 4096;
const PAGE_BIG = 4096n;
const MASK64 = 0xffffffffffffffffn;
let checks = 0;

function assert(cond, msg) {
  checks++;
  if (!cond) throw new Error(`ASSERT FAIL: ${msg}`);
}
function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

class SynthMM {
  constructor() { this.pages = new Map(); }
  mapRange(va, len, { read = true, write = true, cowRo = false, fill = 0 } = {}) {
    if (len === 0) return;
    const start = va & ~(PAGE_BIG - 1n);
    const end = (va + BigInt(len) - 1n) & ~(PAGE_BIG - 1n);
    for (let p = start; ; p += PAGE_BIG) {
      const data = new Uint8Array(PAGE_SIZE);
      if (fill) data.fill(fill);
      this.pages.set(p, { data, read, write, cowRo });
      if (p === end) break;
    }
  }
  seed(va, bytes) {
    for (let i = 0; i < bytes.length; i++) {
      const a = va + BigInt(i);
      this.pages.get(a & ~(PAGE_BIG - 1n)).data[Number(a & (PAGE_BIG - 1n))] = bytes[i];
    }
  }
  dump(va, len) {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const a = va + BigInt(i);
      out[i] = this.pages.get(a & ~(PAGE_BIG - 1n)).data[Number(a & (PAGE_BIG - 1n))];
    }
    return out;
  }
  readSpan(va, len) {
    if (len === 0) return { status: 0, bytes: new Uint8Array(0) };
    if (BigInt(len) > MASK64 - va) return { status: 3, bytes: new Uint8Array(0) };
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const a = va + BigInt(i);
      const p = this.pages.get(a & ~(PAGE_BIG - 1n));
      if (!p) return { status: 1, bytes: new Uint8Array(0) };
      if (!p.read) return { status: 2, bytes: new Uint8Array(0) };
      out[i] = p.data[Number(a & (PAGE_BIG - 1n))];
    }
    return { status: 0, bytes: out };
  }
  preflightWriteSpan(va, len) {
    if (len === 0) return 0;
    if (BigInt(len) > MASK64 - va) return 3;
    for (let i = 0; i < len; i++) {
      const a = va + BigInt(i);
      const p = this.pages.get(a & ~(PAGE_BIG - 1n));
      if (!p) return 1;
      if (!p.write) return 2;
      if (p.cowRo) return 4;
    }
    return 0;
  }
  writeSpan(va, bytes) {
    const st = this.preflightWriteSpan(va, bytes.length);
    if (st !== 0) return st;
    for (let i = 0; i < bytes.length; i++) {
      const a = va + BigInt(i);
      this.pages.get(a & ~(PAGE_BIG - 1n)).data[Number(a & (PAGE_BIG - 1n))] = bytes[i];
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

function buildPageTlb(gvaBase, memBase, numPages, perms, epoch) {
  const entries = [];
  for (let p = 0; p < numPages; p++) {
    entries.push({
      gvaBase: gvaBase + BigInt(p * PAGE_SIZE),
      memOff: memBase + p * PAGE_SIZE,
      len: PAGE_SIZE,
      perms,
      epoch,
    });
  }
  return entries;
}

const mixedBytes = readFileSync(mixedWasmPath);
const fastmemBytes = readFileSync(fastmemWasmPath);

/* Verify exact import invariants before running anything! */
const mixedMod = new WebAssembly.Module(mixedBytes);
const fmMod = new WebAssembly.Module(fastmemBytes);
const mixedImports = WebAssembly.Module.imports(mixedMod);
const fmImports = WebAssembly.Module.imports(fmMod);
assert(mixedImports.length === 0, "Stage 1 mixed wasm must have 0 imports");
assert(
  fmImports.length === 1 &&
  fmImports[0].module === "env" &&
  fmImports[0].name === "memory" &&
  fmImports[0].kind === "memory",
  "Stage 2 fastmem wasm must import ONLY env.memory (0 function imports!)",
);

/* Shared guest WebAssembly.Memory: 16 pages (1 MiB) initial, max 64 pages (4 MiB). */
const guestMemory = new WebAssembly.Memory({ initial: 16, maximum: 64 });
const mixedRefHost = await createWineBlendWasmHost(mixedBytes);
const fmHost = await createWineBlendFastMemHost(fastmemBytes, mixedBytes, {
  guestMemory,
  initialEpoch: 1,
  allowMixedFallback: true,
});

const privEnd = fmHost.getStats().privateEnd;
const SRC_MEM_BASE = Math.max(privEnd, 0x20000); // 128 KiB+
const DST_MEM_BASE = SRC_MEM_BASE + 0x20000;    // 256 KiB+
assert(SRC_MEM_BASE >= privEnd, "guest src region strictly disjoint from Wasm private region");
assert(DST_MEM_BASE >= SRC_MEM_BASE + 0x20000, "guest dst region strictly disjoint from src");

const BGRA8 = { compression: 0, redMask: 0x00ff0000, greenMask: 0x0000ff00, blueMask: 0x000000ff, redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32, reserved: 0 };
const RGBA8 = { compression: 3, redMask: 0x000000ff, greenMask: 0x0000ff00, blueMask: 0x00ff0000, redShift: 0, greenShift: 8, blueShift: 16, redLen: 8, greenLen: 8, blueLen: 8, bitCount: 32, reserved: 0 };
const RGB565_32 = { compression: 3, redMask: 0x0000f800, greenMask: 0x000007e0, blueMask: 0x0000001f, redShift: 11, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 6, blueLen: 5, bitCount: 32, reserved: 0 };

const parityCases = [
  { name: "8888_td_alpha_255", variant: KWFEX_WINE_DIB_BLEND_8888, w: 32, h: 20, dstStride: 32 * 4 + 16, srcW: 40, srcH: 24, srcStride: 40 * 4 + 12, dstFmt: BGRA8, srcFmt: BGRA8, sca: 255, af: 1, ox: 3, oy: 2, rects: [{ l: 2, t: 1, r: 15, b: 9 }, { l: 17, t: 10, r: 30, b: 19 }], baseVa: 0x8000010000n },
  { name: "8888_bu_alpha_137", variant: KWFEX_WINE_DIB_BLEND_8888, w: 28, h: 18, dstStride: -(28 * 4 + 12), srcW: 36, srcH: 22, srcStride: -(36 * 4 + 8), dstFmt: BGRA8, srcFmt: BGRA8, sca: 137, af: 1, ox: 4, oy: 1, rects: [{ l: 0, t: 0, r: 12, b: 10 }, { l: 14, t: 8, r: 27, b: 17 }], baseVa: 0x8000050000n },
  { name: "8888_mixed_const_alpha", variant: KWFEX_WINE_DIB_BLEND_8888, w: 24, h: 16, dstStride: 24 * 4 + 8, srcW: 30, srcH: 20, srcStride: -(30 * 4 + 16), dstFmt: BGRA8, srcFmt: BGRA8, sca: 91, af: 0, ox: 2, oy: 3, rects: [{ l: 3, t: 2, r: 20, b: 14 }], baseVa: 0x8000090000n },
  { name: "8888_bf_no_src_alpha", variant: KWFEX_WINE_DIB_BLEND_8888, w: 20, h: 12, dstStride: -(20 * 4 + 4), srcW: 24, srcH: 16, srcStride: 24 * 4 + 8, dstFmt: RGBA8, srcFmt: RGBA8, sca: 200, af: 0, ox: 1, oy: 2, rects: [{ l: 1, t: 1, r: 19, b: 11 }], baseVa: 0x80000d0000n },
  { name: "32_888_td_alpha", variant: KWFEX_WINE_DIB_BLEND_32, w: 30, h: 18, dstStride: 30 * 4 + 12, srcW: 34, srcH: 22, srcStride: 34 * 4 + 4, dstFmt: RGBA8, srcFmt: BGRA8, sca: 180, af: 1, ox: 2, oy: 1, rects: [{ l: 4, t: 3, r: 25, b: 15 }], baseVa: 0x8000110000n },
  { name: "32_888_bu_const", variant: KWFEX_WINE_DIB_BLEND_32, w: 26, h: 14, dstStride: -(26 * 4 + 16), srcW: 30, srcH: 18, srcStride: -(30 * 4 + 12), dstFmt: BGRA8, srcFmt: BGRA8, sca: 73, af: 0, ox: 3, oy: 2, rects: [{ l: 0, t: 2, r: 11, b: 12 }, { l: 13, t: 0, r: 26, b: 14 }], baseVa: 0x8000150000n },
  { name: "32_565_masks_bu", variant: KWFEX_WINE_DIB_BLEND_32, w: 22, h: 15, dstStride: -(22 * 4 + 8), srcW: 26, srcH: 18, srcStride: 26 * 4 + 8, dstFmt: RGB565_32, srcFmt: BGRA8, sca: 160, af: 1, ox: 2, oy: 1, rects: [{ l: 2, t: 2, r: 20, b: 13 }], baseVa: 0x8000190000n },
  /* Cross-page multi-4KiB-page DIB rows (64 x 64 = 16 KiB + padding = 5 pages!) */
  { name: "8888_crosspage_5pages_td", variant: KWFEX_WINE_DIB_BLEND_8888, w: 64, h: 64, dstStride: 64 * 4 + 16, srcW: 64, srcH: 64, srcStride: 64 * 4 + 16, dstFmt: BGRA8, srcFmt: BGRA8, sca: 211, af: 1, ox: 0, oy: 0, rects: [{ l: 0, t: 0, r: 64, b: 64 }], baseVa: 0x8000200000n },
  { name: "32_crosspage_5pages_bu", variant: KWFEX_WINE_DIB_BLEND_32, w: 64, h: 64, dstStride: -(64 * 4 + 16), srcW: 64, srcH: 64, srcStride: -(64 * 4 + 16), dstFmt: RGBA8, srcFmt: BGRA8, sca: 149, af: 1, ox: 0, oy: 0, rects: [{ l: 3, t: 5, r: 61, b: 59 }], baseVa: 0x8000300000n },
];

const results = [];
const mm = new SynthMM();
const epoch1 = 1;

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

  const srcMinVa = tc.baseVa;
  const dstMinVa = tc.baseVa + 0x20000n;
  const rectsVa = tc.baseVa + 0x40000n;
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
    flags: KWFEX_WINE_BLEND_FLAG_FASTMEM,
    dst: { bitsVa: dstMinVa + BigInt(dstRow0Off), width: tc.w, height: tc.h, stride: tc.dstStride, ...tc.dstFmt },
    src: { bitsVa: srcMinVa + BigInt(srcRow0Off), width: tc.srcW, height: tc.srcH, stride: tc.srcStride, ...tc.srcFmt },
  };
  const rectBytes = encodeRects(tc.rects);

  /* 1. Native Wine 11.0 oracle */
  const nat = runNativeOracle(req, tc.rects, srcInit, dstInit, srcRow0Off, dstRow0Off);
  assert(nat.rc === KWFEX_WINE_BLEND_OK, `${tc.name}: native rc=${nat.rc}`);

  /* 2. Stage 1 Mixed MM Wasm (imports=0) */
  mm.mapRange(srcMinVa, srcLen);
  mm.mapRange(dstMinVa, dstLen);
  mm.mapRange(rectsVa, rectBytes.length);
  mm.seed(srcMinVa, srcInit);
  mm.seed(dstMinVa, dstInit);
  mm.seed(rectsVa, rectBytes);
  const mrc = mixedRefHost.dispatch(req, mm);
  assert(mrc === KWFEX_WINE_BLEND_OK, `${tc.name}: mixed rc=${mrc}`);
  const mixedGot = Buffer.from(mm.dump(dstMinVa, dstLen));
  assert(mixedGot.equals(nat.dst), `${tc.name}: mixed != native`);

  /* 3. Stage 2 Scoped FastMem Wasm (ZERO pixel copies — multi-page 4 KiB TLB entries!) */
  const srcPages = Math.ceil(srcLen / PAGE_SIZE);
  const dstPages = Math.ceil(dstLen / PAGE_SIZE);
  const u8 = new Uint8Array(guestMemory.buffer);
  u8.fill(0xaa, SRC_MEM_BASE, SRC_MEM_BASE + srcPages * PAGE_SIZE);
  u8.fill(0x55, DST_MEM_BASE, DST_MEM_BASE + dstPages * PAGE_SIZE);
  u8.set(srcInit, SRC_MEM_BASE);
  u8.set(dstInit, DST_MEM_BASE);

  const tlb = [
    ...buildPageTlb(srcMinVa, SRC_MEM_BASE, srcPages, KWFEX_WINE_FM_PERM_READ, epoch1),
    ...buildPageTlb(dstMinVa, DST_MEM_BASE, dstPages, KWFEX_WINE_FM_PERM_READ | KWFEX_WINE_FM_PERM_WRITE, epoch1),
  ];
  fmHost.setTlbEntries(tlb, epoch1);

  const beforeCopy = fmHost.getStats().copiedPixelBytes;
  const fmRes = fmHost.dispatch(req, null, { rectsBytes: rectBytes, allowMixedFallback: false });
  const afterCopy = fmHost.getStats().copiedPixelBytes;
  assert(fmRes.status === KWFEX_WINE_BLEND_OK && fmRes.mode === "fastmem", `${tc.name}: fastmem res=${JSON.stringify(fmRes)}`);
  assert(afterCopy === beforeCopy, `${tc.name}: FastMem hit MUST have copiedPixelBytes == 0`);

  const fmGot = Buffer.from(new Uint8Array(guestMemory.buffer, DST_MEM_BASE, dstLen));
  assert(fmGot.equals(nat.dst), `${tc.name}: fastmem != native`);
  assert(fmGot.equals(mixedGot), `${tc.name}: fastmem != mixed`);
  assert(!fmGot.equals(dstInit), `${tc.name}: dst must actually change`);
  /* Guard bytes immediately past dstLen in mapped page must stay untouched (0x55). */
  if (dstLen < dstPages * PAGE_SIZE) {
    const tail = new Uint8Array(guestMemory.buffer, DST_MEM_BASE + dstLen, dstPages * PAGE_SIZE - dstLen);
    assert(tail.every((b) => b === 0x55), `${tc.name}: trailing guard bytes untouched`);
  }

  results.push({
    name: tc.name,
    variant: tc.variant,
    srcPages,
    dstPages,
    sha256: sha256(fmGot),
    threeWayMatch: true,
    copiedPixelBytes: 0,
  });
}

const afterEligibleStats = fmHost.getStats();
assert(afterEligibleStats.fastmemSpanHits === parityCases.length, "all eligible cases hit FastMem");
assert(afterEligibleStats.copiedPixelBytes === 0, "ZERO pixel bytes copied across all FastMem hits");

/* ---------- Fault, Invalidation & Non-Contiguous Fallback Tests ---------- */
const w = 64, h = 40, stride = 64 * 4;
const len = w * h * 4; // 10,240 B -> spans 3 pages!
const numP = Math.ceil(len / PAGE_SIZE);
const srcInit = makePremulPixels(len, 777);
const dstInit = makePremulPixels(len, 888);
const srcVa = 0x9000010000n;
const dstVa = 0x9000030000n;
const rectsVa = 0x9000050000n;
const rects = [{ l: 0, t: 0, r: 64, b: 40 }];
const rectBytes = encodeRects(rects);
const baseReq = {
  magic: KWFEX_WINE_BLEND_MAGIC, version: KWFEX_WINE_BLEND_VERSION, variant: KWFEX_WINE_DIB_BLEND_8888,
  numRects: 1, rectsVa, offsetX: 0, offsetY: 0,
  blendOp: 0, blendFlags: 0, sourceConstantAlpha: 190, alphaFormat: 1, flags: KWFEX_WINE_BLEND_FLAG_FASTMEM,
  dst: { bitsVa: dstVa, width: w, height: h, stride, ...BGRA8 },
  src: { bitsVa: srcVa, width: w, height: h, stride, ...BGRA8 },
};
const natCross = runNativeOracle(baseReq, rects, srcInit, dstInit, 0, 0);
assert(natCross.rc === KWFEX_WINE_BLEND_OK, "natCross ok");

const seedMem = () => {
  const u8 = new Uint8Array(guestMemory.buffer);
  u8.set(srcInit, SRC_MEM_BASE);
  u8.set(dstInit, DST_MEM_BASE);
  u8.set(dstInit, DST_MEM_BASE + 0x10000);
};

/* Test 1: Epoch invalidation / remap -> rejected BEFORE mutation (0 copied bytes) */
seedMem();
fmHost.setTlbEntries([
  ...buildPageTlb(srcVa, SRC_MEM_BASE, numP, KWFEX_WINE_FM_PERM_READ, 10),
  ...buildPageTlb(dstVa, DST_MEM_BASE, numP, KWFEX_WINE_FM_PERM_READ | KWFEX_WINE_FM_PERM_WRITE, 10),
], 10);
fmHost.invalidateEpoch(11);
function fmt(v) {
  return JSON.stringify(v, (_k, val) => (typeof val === "bigint" ? `0x${val.toString(16)}` : val));
}
const staleRes = fmHost.dispatch(baseReq, null, { rectsBytes: rectBytes, allowMixedFallback: false });
assert(staleRes.status === KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED && staleRes.reason === KWFEX_WINE_FM_REASON_STALE_EPOCH &&
       staleRes.faultKind === "unsupported" && staleRes.faultVa === null && staleRes.committed === false,
       `stale epoch reject: ${fmt(staleRes)}`);
assert(Buffer.from(new Uint8Array(guestMemory.buffer, DST_MEM_BASE, len)).equals(dstInit), "stale epoch zero mutation");

/* Test 2: COW_RO destination page on middle page -> FAULT before mutation (0 fallback!) */
seedMem();
const cowTlb = buildPageTlb(dstVa, DST_MEM_BASE, numP, KWFEX_WINE_FM_PERM_READ | KWFEX_WINE_FM_PERM_WRITE, 11);
cowTlb[1].perms |= KWFEX_WINE_FM_PERM_COWRO; // page 1 (middle 4 KiB page) is COW_RO!
fmHost.setTlbEntries([
  ...buildPageTlb(srcVa, SRC_MEM_BASE, numP, KWFEX_WINE_FM_PERM_READ, 11),
  ...cowTlb,
], 11);
const cowRes = fmHost.dispatch(baseReq, mm, { rectsBytes: rectBytes, allowMixedFallback: true });
assert(cowRes.status === KWFEX_WINE_BLEND_ERR_GUEST_FAULT && cowRes.reason === KWFEX_WINE_FM_REASON_PERM_FAULT,
       `COW_RO fault: ${JSON.stringify(cowRes)}`);
assert(Buffer.from(new Uint8Array(guestMemory.buffer, DST_MEM_BASE, len)).equals(dstInit), "COW_RO zero mutation");

/* Test 3: Private-region guard violation (memOff < privateEnd) -> FAULT before mutation */
seedMem();
fmHost.setTlbEntries([
  ...buildPageTlb(srcVa, SRC_MEM_BASE, numP, KWFEX_WINE_FM_PERM_READ, 12),
  ...buildPageTlb(dstVa, 0, numP, KWFEX_WINE_FM_PERM_READ | KWFEX_WINE_FM_PERM_WRITE, 12),
], 12);
const privRes = fmHost.dispatch(baseReq, null, { rectsBytes: rectBytes, allowMixedFallback: false });
assert(privRes.status === KWFEX_WINE_BLEND_ERR_GUEST_FAULT && privRes.reason === KWFEX_WINE_FM_REASON_PRIVATE_GUARD,
       `private guard: ${JSON.stringify(privRes)}`);

/* Test 4: VA overlap fallback (src == dst) */
seedMem();
fmHost.setTlbEntries(
  buildPageTlb(dstVa, DST_MEM_BASE, numP, KWFEX_WINE_FM_PERM_READ | KWFEX_WINE_FM_PERM_WRITE, 13),
  13,
);
const ovVaRes = fmHost.dispatch({ ...baseReq, src: { ...baseReq.src, bitsVa: dstVa } }, null, { rectsBytes: rectBytes, allowMixedFallback: false });
assert(ovVaRes.status === KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED && ovVaRes.reason === KWFEX_WINE_FM_REASON_OVERLAP_VA,
       `overlap VA: ${JSON.stringify(ovVaRes)}`);
assert(Buffer.from(new Uint8Array(guestMemory.buffer, DST_MEM_BASE, len)).equals(dstInit), "overlap VA zero mutation");

/* Test 5: Dual-VA physical alias overlap (different guest VAs -> SAME env.memory offset!) */
seedMem();
fmHost.setTlbEntries([
  ...buildPageTlb(srcVa, DST_MEM_BASE, numP, KWFEX_WINE_FM_PERM_READ, 14),
  ...buildPageTlb(dstVa, DST_MEM_BASE, numP, KWFEX_WINE_FM_PERM_READ | KWFEX_WINE_FM_PERM_WRITE, 14),
], 14);
const ovMemRes = fmHost.dispatch(baseReq, null, { rectsBytes: rectBytes, allowMixedFallback: false });
assert(ovMemRes.status === KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED && ovMemRes.reason === KWFEX_WINE_FM_REASON_OVERLAP_MEM,
       `overlap MEM: ${JSON.stringify(ovMemRes)}`);
assert(Buffer.from(new Uint8Array(guestMemory.buffer, DST_MEM_BASE, len)).equals(dstInit), "overlap MEM zero mutation");

/* Test 6: Non-contiguous 4 KiB pages -> honest FastMem miss -> Stage 1 Mixed MM fallback -> exact parity! */
mm.pages.clear();
mm.mapRange(srcVa, len);
mm.mapRange(dstVa, len);
mm.mapRange(rectsVa, rectBytes.length);
mm.seed(srcVa, srcInit);
mm.seed(dstVa, dstInit);
mm.seed(rectsVa, rectBytes);
const ncDstTlb = buildPageTlb(dstVa, DST_MEM_BASE, numP, KWFEX_WINE_FM_PERM_READ | KWFEX_WINE_FM_PERM_WRITE, 15);
ncDstTlb[1].memOff = DST_MEM_BASE + 0x10000; // break contiguity on middle page!
fmHost.setTlbEntries([
  ...buildPageTlb(srcVa, SRC_MEM_BASE, numP, KWFEX_WINE_FM_PERM_READ, 15),
  ...ncDstTlb,
], 15);
const ncRes = fmHost.dispatch(baseReq, mm, { allowMixedFallback: true });
assert(ncRes.status === KWFEX_WINE_BLEND_OK && ncRes.mode === "mixed_fallback" && ncRes.reason === KWFEX_WINE_FM_REASON_NONCONTIG,
       `non-contiguous fallback: ${JSON.stringify(ncRes)}`);
assert(Buffer.from(mm.dump(dstVa, len)).equals(natCross.dst), "non-contiguous fallback == native oracle");

const finalStats = fmHost.getStats();
assert(finalStats.fastmemInstanceCount === 1 && finalStats.mixedInstanceCount === 1, "single resident instances");
assert(finalStats.fastmemSpanHits === parityCases.length, "exact fastmemSpanHits");
assert(finalStats.mixedStagedFallbacks === 1 && finalStats.mixedStagingCalls === 1, "exact mixedStagingCalls");
assert(finalStats.wasmBlendCommits === parityCases.length + 1, "exact wasmBlendCommits");
assert(finalStats.pageFaultUnwinds === 1, `only genuine COW_RO increments pageFaultUnwinds (NOT miss/private/stale!): ${JSON.stringify(finalStats)}`);
assert(finalStats.internalErrors === 1, "private guard counted as internalError (NOT page_fault!)");
assert(finalStats.copiedPixelBytes > 0, "copiedPixelBytes truthfully accounts for Mixed fallback");
assert(finalStats.epochRejects === 1, "epochRejects tracked");
assert(finalStats.permFaults === 2, "permFaults tracked (COW_RO + private guard)");
assert(finalStats.overlapRejects === 2, "overlapRejects tracked (VA + dual-VA phys)");

mixedRefHost.destroy();
fmHost.destroy();

const report = {
  schema: "kwfex.wine-win32u-wasm.fastmem-parity.v1",
  wine_commit: "db11d0fe6a169c457e23d007e20404643d067aa8",
  stage1_wasm_bytes: mixedBytes.length,
  stage1_wasm_sha256: sha256(mixedBytes),
  stage1_imports: mixedImports,
  stage2_wasm_bytes: fastmemBytes.length,
  stage2_wasm_sha256: sha256(fastmemBytes),
  stage2_imports: fmImports,
  checks,
  eligible_cases: results,
  eligible_copied_pixel_bytes: 0,
  final_stats: finalStats,
};
writeFileSync(reportOut, JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));
console.log(`PASS [H3_WINE_WIN32U_FASTMEM] checks=${checks} cases=${parityCases.length}/${parityCases.length} fastmem_span_hits=${finalStats.fastmemSpanHits} mixed_staged_fallbacks=${finalStats.mixedStagedFallbacks} eligible_copied_pixel_bytes=0 fallback_copied_pixel_bytes=${finalStats.copiedPixelBytes} imports=env.memory instances=1 wasm_bytes=${fastmemBytes.length}`);

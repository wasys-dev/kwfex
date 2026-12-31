#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_REAL_LIBS_SUITE — Real-World Multi-Library Native-C Adoption Proof &
 * Unified Machine-Readable Capability/Performance Matrix (out/z3-real-libs-summary.json):
 *
 * Covers 10 real-world game/asset/audio/library workloads compiled from pure portable C11 against ONLY
 * kwfex_guestva_group_e.h (exact 12 default imports, --max-span-pages=16, dummy_writes=0):
 *   1. Compression (zlib-style)    : adler32, crc32_ieee, lz_match_copy (64 KiB)
 *   2. Image Codec (libpng-style)  : PNG Sub/Up/Avg/Paeth unfilter + rgba_to_gray (256x256)
 *   3. 2D Compositing (pixman)     : Porter-Duff SRC_OVER + atomic 2D preflight (256x256)
 *   4. Text/Web (utf8/b64/sha/json): UTF-8 validate, Base64 round-trip, JSON scan, SHA-256 (64 KiB)
 *   5. Concurrency (libc/pthread)  : ticket-spinlock + atomic bitmask + bounded lock-free queue
 *   6. Game Textures (DXT1/BC1)    : S3TC 4x4 block decoder -> RGBA8888 (256x256, hoisted v128)
 *   7. Audio Mixer (mmdevapi/FMOD) : stereo f32 mix + gain -> saturating i16 (SIMD128 + dual cursor)
 *   8. Video/JPEG (8x8 2D IDCT)    : fixed-point Q10 separable 8x8 IDCT (64 blocks, SIMD128 i32x4)
 *   9. Game Textures (BC3/DXT5)    : S3TC 8-level + 6-level alpha + RGB -> RGBA8888 (256x256, v128)
 *  10. Archive Inflate (RFC 1951)  : fixed-Huffman (BTYPE=01) + stored (BTYPE=00) DEFLATE inflate
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared):
 *   - Exact SHA-256 / pixel / byte / numeric parity vs scalar & JS reference.
 *   - Exact 12 default imports preserved, 0 code_flag violations, 0 dummy writes.
 *   - Last-page COW_RO=-5, code_flag=-6, unmapped=-1 fail-closed (0 bytes mutated).
 *   - Honest V8 mock-TLB speedups (D0 span1/scalar vs Group E span16/v128).
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { constants as zlibConst, deflateRawSync } from "node:zlib";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_real_libs_suite.mjs --input <portable_group_e_consumer.wasm> [--report <out/z3-real-libs-summary.json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;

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
  mapRange(vaBase, byteLen, { write = true, cowRo = false, codeMarked = false, lastPageFault = null, fillByte = 0 } = {}) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    const u8 = this.bytes();
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
      const isLast = p === nPages - 1;
      const f = isLast ? lastPageFault : null;
      const fill = f === "cow" ? 0x33 : f === "code" ? 0x44 : fillByte;
      u8.fill(fill, Number(off), Number(off + PAGE_SIZE));
      this.pageMap.set(base, off);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      const isCow = cowRo || f === "cow";
      const isCode = codeMarked || f === "code";
      if (write && !isCow) {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, isCode ? (vpn | CODE_FLAG) : vpn, true);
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
      const off = this.pageMap.get(va & ~PAGE_MASK);
      u8[Number(off + (va & PAGE_MASK))] = src[i];
    }
  }
  readBytes(vaBase, len) {
    const out = new Uint8Array(len);
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < len; i++) {
      const va = base0 + BigInt(i);
      const off = this.pageMap.get(va & ~PAGE_MASK);
      out[i] = u8[Number(off + (va & PAGE_MASK))];
    }
    return out;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: (va) => {
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const off = this.pageMap.get(base);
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
  const samples = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    samples.push((performance.now() - t0) * 1000);
  }
  samples.sort((a, b) => a - b);
  return Number(samples[Math.floor(samples.length / 2)].toFixed(2));
}

function adler32Ref(buf) {
  let s1 = 1, s2 = 0;
  for (let i = 0; i < buf.length; i++) {
    s1 = (s1 + buf[i]) % 65521;
    s2 = (s2 + s1) % 65521;
  }
  return ((s2 << 16) | s1) >>> 0;
}

function crc32Ref(buf, init = 0) {
  let c = (init ^ 0xffffffff) >>> 0;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) >>> 0 : (c >>> 1);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function paeth(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function pngUnfilterRef(img, filters, rowBytes, h) {
  const out = new Uint8Array(img);
  for (let y = 0; y < h; y++) {
    const f = filters[y];
    const row = y * rowBytes;
    const prev = row - rowBytes;
    for (let x = 0; x < rowBytes; x++) {
      const a = x >= 4 ? out[row + x - 4] : 0;
      const b = y > 0 ? out[prev + x] : 0;
      const c = (y > 0 && x >= 4) ? out[prev + x - 4] : 0;
      let p = 0;
      if (f === 1) p = a;
      else if (f === 2) p = b;
      else if (f === 3) p = (a + b) >> 1;
      else if (f === 4) p = paeth(a, b, c);
      out[row + x] = (out[row + x] + p) & 0xff;
    }
  }
  return out;
}

function pixmanSrcOverRef(dst, src) {
  const out = new Uint8Array(dst.length);
  for (let i = 0; i < dst.length; i += 4) {
    const invA = 255 - src[i + 3];
    for (let c = 0; c < 4; c++) {
      const x = dst[i + c] * invA + 128;
      const v = src[i + c] + ((x + (x >> 8)) >> 8);
      out[i + c] = v > 255 ? 255 : v;
    }
  }
  return out;
}

function queueRef(nOps) {
  let head = 0, tail = 0, sum = 0;
  const cap = 8, mask = cap - 1;
  const slots = new Uint32Array(cap);
  for (let i = 0; i < nOps; i++) {
    const item = (Math.imul(i, 2654435761) + 17) >>> 0;
    slots[head & mask] = item;
    head = (head + 1) >>> 0;
    if (((head - tail) >>> 0) >= 2 || i === nOps - 1) {
      while (tail < head) {
        const val = slots[tail & mask];
        sum = (Math.imul(sum, 16777619) ^ val) >>> 0;
        tail = (tail + 1) >>> 0;
        if (i !== nOps - 1) break;
      }
    }
  }
  return sum >>> 0;
}

function dxt1Rgb565(c) {
  const r5 = (c >> 11) & 0x1f, g6 = (c >> 5) & 0x3f, b5 = c & 0x1f;
  const r = (r5 << 3) | (r5 >> 2), g = (g6 << 2) | (g6 >> 4), b = (b5 << 3) | (b5 >> 2);
  return (r | (g << 8) | (b << 16) | 0xff000000) >>> 0;
}
function dxt1Lerp(c0, c1, w0, w1, div) {
  const r = Math.floor(((c0 & 0xff) * w0 + (c1 & 0xff) * w1) / div);
  const g = Math.floor((((c0 >>> 8) & 0xff) * w0 + ((c1 >>> 8) & 0xff) * w1) / div);
  const b = Math.floor((((c0 >>> 16) & 0xff) * w0 + ((c1 >>> 16) & 0xff) * w1) / div);
  return (r | (g << 8) | (b << 16) | 0xff000000) >>> 0;
}
function dxt1DecodeRef(src, bxCount, byCount) {
  const stride = bxCount * 16;
  const out = new Uint8Array(stride * byCount * 4);
  const dv = new DataView(out.buffer);
  let si = 0;
  for (let by = 0; by < byCount; by++) {
    for (let bx = 0; bx < bxCount; bx++) {
      const c0 = src[si] | (src[si + 1] << 8);
      const c1 = src[si + 2] | (src[si + 3] << 8);
      let bits = (src[si + 4] | (src[si + 5] << 8) | (src[si + 6] << 16) | (src[si + 7] << 24)) >>> 0;
      si += 8;
      const p0 = dxt1Rgb565(c0), p1 = dxt1Rgb565(c1);
      const pal = c0 > c1
        ? [p0, p1, dxt1Lerp(p0, p1, 2, 1, 3), dxt1Lerp(p0, p1, 1, 2, 3)]
        : [p0, p1, dxt1Lerp(p0, p1, 1, 1, 2), 0];
      for (let py = 0; py < 4; py++) {
        for (let px = 0; px < 4; px++) {
          dv.setUint32(((by * 4 + py) * stride) + bx * 16 + px * 4, pal[bits & 3], true);
          bits >>>= 2;
        }
      }
    }
  }
  return out;
}

const IDCT_Q10 = [
   724,   724,   724,   724,   724,   724,   724,   724,
  1004,   851,   569,   200,  -200,  -569,  -851, -1004,
   946,   392,  -392,  -946,  -946,  -392,   392,   946,
   851,  -200, -1004,  -569,   569,  1004,   200,  -851,
   724,  -724,  -724,   724,   724,  -724,  -724,   724,
   569, -1004,   200,   851,  -851,  -200,  1004,  -569,
   392,  -946,   946,  -392,  -392,   946,  -946,   392,
   200,  -569,   851, -1004,  1004,  -851,   569,  -200,
];
function idct8x8Ref(srcBytes, numBlocks) {
  const sDv = new DataView(srcBytes.buffer, srcBytes.byteOffset, srcBytes.byteLength);
  const out = new Uint8Array(numBlocks * 128);
  const dDv = new DataView(out.buffer);
  const tmp = new Int32Array(64);
  for (let b = 0; b < numBlocks; b++) {
    const bo = b * 128;
    for (let y = 0; y < 8; y++) {
      for (let x = 0; x < 8; x++) {
        let s = 0;
        for (let u = 0; u < 8; u++) s += sDv.getInt16(bo + (y * 8 + u) * 2, true) * IDCT_Q10[u * 8 + x];
        tmp[y * 8 + x] = (s + 512) >> 10;
      }
    }
    for (let x = 0; x < 8; x++) {
      for (let y = 0; y < 8; y++) {
        let s = 0;
        for (let v = 0; v < 8; v++) s += tmp[v * 8 + x] * IDCT_Q10[v * 8 + y];
        let val = ((s + 2048) >> 12) + 128;
        if (val < 0) val = 0; else if (val > 255) val = 255;
        dDv.setInt16(bo + (y * 8 + x) * 2, val, true);
      }
    }
  }
  return out;
}

const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

function bc3DecodeRef(src, bxCount, byCount) {
  const stride = bxCount * 16;
  const out = new Uint8Array(stride * byCount * 4);
  const dv = new DataView(out.buffer);
  let si = 0;
  for (let by = 0; by < byCount; by++) {
    for (let bx = 0; bx < bxCount; bx++) {
      const a0 = src[si], a1 = src[si + 1];
      const ap = new Uint32Array(8);
      ap[0] = a0; ap[1] = a1;
      if (a0 > a1) {
        for (let i = 2; i < 8; i++) ap[i] = Math.floor(((8 - i) * a0 + (i - 1) * a1) / 7);
      } else {
        for (let i = 2; i < 6; i++) ap[i] = Math.floor(((6 - i) * a0 + (i - 1) * a1) / 5);
        ap[6] = 0; ap[7] = 255;
      }
      let abits = 0n;
      for (let i = 0; i < 6; i++) abits |= BigInt(src[si + 2 + i]) << BigInt(i * 8);
      const c0 = src[si + 8] | (src[si + 9] << 8);
      const c1 = src[si + 10] | (src[si + 11] << 8);
      let cbits = (src[si + 12] | (src[si + 13] << 8) | (src[si + 14] << 16) | (src[si + 15] << 24)) >>> 0;
      si += 16;
      const p0 = dxt1Rgb565(c0) & 0x00ffffff;
      const p1 = dxt1Rgb565(c1) & 0x00ffffff;
      const cp = [
        p0,
        p1,
        dxt1Lerp(p0, p1, 2, 1, 3) & 0x00ffffff,
        dxt1Lerp(p0, p1, 1, 2, 3) & 0x00ffffff,
      ];
      for (let py = 0; py < 4; py++) {
        for (let px = 0; px < 4; px++) {
          const alpha = ap[Number(abits & 7n)];
          const rgba = (cp[cbits & 3] | ((alpha << 24) >>> 0)) >>> 0;
          dv.setUint32(((by * 4 + py) * stride) + bx * 16 + px * 4, rgba, true);
          cbits >>>= 2;
          abits >>= 3n;
        }
      }
    }
  }
  return out;
}

/* Deterministic test payloads */
const data64k = new Uint8Array(65536);
for (let i = 0; i < data64k.length; i++) data64k[i] = (i * 131 + 17) & 0xff;
const expAdler64k = adler32Ref(data64k);
const expCrc64k = crc32Ref(data64k, 0);
const expSha64k = createHash("sha256").update(data64k).digest();

const b64Src48k = Buffer.from(data64k.subarray(0, 49152));
const b64Enc64k = new Uint8Array(Buffer.from(b64Src48k.toString("base64"), "ascii"));
const utf8_64k = new Uint8Array(65536);
for (let i = 0; i < utf8_64k.length; i++) utf8_64k[i] = 0x20 + (i % 95);
const json64k = new Uint8Array(65536);
const jsonPat = Buffer.from('{"k":"v","a":[1,2,3],"s":"x\\\\y"}\n');
for (let i = 0; i < json64k.length; i++) json64k[i] = jsonPat[i % jsonPat.length];

const W = 256, H = 256, RB = W * 4, IMG_BYTES = RB * H; /* 256 KiB */
const pngRaw = new Uint8Array(IMG_BYTES);
const pngFilters = new Uint8Array(H);
for (let y = 0; y < H; y++) pngFilters[y] = y % 5;
for (let i = 0; i < IMG_BYTES; i++) pngRaw[i] = (i * 37 + (i >> 8) * 13) & 0xff;
const expPng = pngUnfilterRef(pngRaw, pngFilters, RB, H);

const pixDst0 = new Uint8Array(IMG_BYTES);
const pixSrc0 = new Uint8Array(IMG_BYTES);
for (let i = 0; i < IMG_BYTES; i += 4) {
  const sa = (i * 7) & 0xff;
  pixSrc0[i] = Math.min(sa, (i * 11) & 0xff);
  pixSrc0[i + 1] = Math.min(sa, (i * 13) & 0xff);
  pixSrc0[i + 2] = Math.min(sa, (i * 17) & 0xff);
  pixSrc0[i + 3] = sa;
  const da = (i * 3 + 91) & 0xff;
  pixDst0[i] = Math.min(da, (i * 5) & 0xff);
  pixDst0[i + 1] = Math.min(da, (i * 19) & 0xff);
  pixDst0[i + 2] = Math.min(da, (i * 23) & 0xff);
  pixDst0[i + 3] = da;
}
const expPixman = pixmanSrcOverRef(pixDst0, pixSrc0);
const expQueueSum = queueRef(128);

/* 6. DXT1/BC1 64x64 blocks -> 256x256 RGBA8888 (32 KiB src, 256 KiB dst; tests BOTH c0>c1 and c0<=c1 modes!) */
const DXT_BX = 64, DXT_BY = 64, DXT_SRC_BYTES = DXT_BX * DXT_BY * 8;
const dxtSrc = new Uint8Array(DXT_SRC_BYTES);
for (let i = 0; i < DXT_BX * DXT_BY; i++) {
  const o = i * 8;
  const c0 = (i & 1) ? 0xf800 : 0x07e0;
  const c1 = (i & 1) ? 0x001f : 0xffe0;
  dxtSrc[o] = c0 & 0xff; dxtSrc[o + 1] = c0 >> 8;
  dxtSrc[o + 2] = c1 & 0xff; dxtSrc[o + 3] = c1 >> 8;
  dxtSrc[o + 4] = (i * 29 + 3) & 0xff;
  dxtSrc[o + 5] = (i * 53 + 7) & 0xff;
  dxtSrc[o + 6] = (i * 97 + 11) & 0xff;
  dxtSrc[o + 7] = (i * 131 + 13) & 0xff;
}
const expDxtSha = sha256Hex(dxt1DecodeRef(dxtSrc, DXT_BX, DXT_BY));

/* 7. Stereo f32 PCM mixer -> saturating i16 (16384 samples = 8192 stereo frames; 64 KiB + 64 KiB -> 32 KiB) */
const PCM_SAMPLES = 16384;
const pcmS0Bytes = new Uint8Array(PCM_SAMPLES * 4);
const pcmS1Bytes = new Uint8Array(PCM_SAMPLES * 4);
const pcmS0Dv = new DataView(pcmS0Bytes.buffer);
const pcmS1Dv = new DataView(pcmS1Bytes.buffer);
for (let i = 0; i < PCM_SAMPLES; i++) {
  pcmS0Dv.setFloat32(i * 4, Math.sin(i * 0.03125) * 1.15, true);
  pcmS1Dv.setFloat32(i * 4, Math.cos(i * 0.047) * 0.85, true);
}

/* 8. Fixed-point Q10 8x8 2D IDCT (64 blocks = 8192 B src/dst) */
const IDCT_BLOCKS = 64;
const idctSrc = new Uint8Array(IDCT_BLOCKS * 128);
const idctSrcDv = new DataView(idctSrc.buffer);
for (let i = 0; i < IDCT_BLOCKS * 64; i++) {
  const v = ((i % 64) === 0) ? ((i * 3) & 0xff) - 64 : (((i * 73) & 0x3f) - 32);
  idctSrcDv.setInt16(i * 2, v, true);
}
const expIdctSha = sha256Hex(idct8x8Ref(idctSrc, IDCT_BLOCKS));

/* 9. BC3/DXT5 64x64 blocks -> 256x256 RGBA8888 (64 KiB src, 256 KiB dst; BOTH a0>a1 & a0<=a1 modes!) */
const BC3_SRC_BYTES = DXT_BX * DXT_BY * 16;
const bc3Src = new Uint8Array(BC3_SRC_BYTES);
for (let i = 0; i < DXT_BX * DXT_BY; i++) {
  const o = i * 16;
  bc3Src[o] = (i & 1) ? 240 : 40;
  bc3Src[o + 1] = (i & 1) ? 20 : 210;
  for (let k = 2; k < 8; k++) bc3Src[o + k] = (i * 41 + k * 19) & 0xff;
  const c0 = (i & 1) ? 0xf800 : 0x07e0;
  const c1 = (i & 1) ? 0x001f : 0xffe0;
  bc3Src[o + 8] = c0 & 0xff; bc3Src[o + 9] = c0 >> 8;
  bc3Src[o + 10] = c1 & 0xff; bc3Src[o + 11] = c1 >> 8;
  bc3Src[o + 12] = (i * 29 + 3) & 0xff;
  bc3Src[o + 13] = (i * 53 + 7) & 0xff;
  bc3Src[o + 14] = (i * 97 + 11) & 0xff;
  bc3Src[o + 15] = (i * 131 + 13) & 0xff;
}
const expBc3Sha = sha256Hex(bc3DecodeRef(bc3Src, DXT_BX, DXT_BY));

/* 10. RFC 1951 Fixed-Huffman DEFLATE (real node:zlib Z_FIXED stream: literals, RLE, overlapping matches!) */
const lzPlain = new Uint8Array(32768);
const lzMotif = Buffer.from("KWFEX-Z3-FAST-MEM-INLINE-PACK-ARCHIVE-ENTRY-0123456789ABCDEF!");
for (let i = 0; i < lzPlain.length; i++) {
  if (i >= 4096 && i < 6144) lzPlain[i] = 0x5a; /* dist=1 RLE run */
  else if (i >= 8192 && i < 12288) lzPlain[i] = (i * 7 + 3) & 0xff; /* high-entropy literals (0..255) */
  else lzPlain[i] = lzMotif[i % lzMotif.length];
}
const lzComp = new Uint8Array(deflateRawSync(lzPlain, { strategy: zlibConst.Z_FIXED, level: 6 }));
/* Also build a deterministic stored BTYPE=00 block (uncompressed) to verify both block types! */
const lzStoredPlain = new Uint8Array(lzPlain.subarray(0, 1024));
const lzStored = new Uint8Array(5 + lzStoredPlain.length);
lzStored[0] = 0x01; /* BFINAL=1, BTYPE=00 */
lzStored[1] = lzStoredPlain.length & 0xff;
lzStored[2] = (lzStoredPlain.length >> 8) & 0xff;
const lzNlen = (~lzStoredPlain.length) & 0xffff;
lzStored[3] = lzNlen & 0xff;
lzStored[4] = (lzNlen >> 8) & 0xff;
lzStored.set(lzStoredPlain, 5);
const expLzSha = sha256Hex(lzPlain);
const expLzStoredSha = sha256Hex(lzStoredPlain);

/* Direct-mapped DTLB-safe 1 MiB spacing inside one 64 MiB window */
const VA_DATA64   = 0x80_0100_0000n;
const VA_LZ       = 0x80_0110_0000n;
const VA_B64_ENC  = 0x80_0120_0000n;
const VA_B64_DEC  = 0x80_0130_0000n;
const VA_UTF8     = 0x80_0140_0000n;
const VA_JSON     = 0x80_0150_0000n;
const VA_SHA_OUT  = 0x80_0160_0000n;
const VA_PNG      = 0x80_0170_0000n;
const VA_PNG_FILT = 0x80_0180_0000n;
const VA_GRAY_OUT = 0x80_0190_0000n;
const VA_PIX_DST  = 0x80_01a0_0000n;
const VA_PIX_SRC  = 0x80_01b0_0000n;
const VA_LOCK     = 0x80_01c0_0000n;
const VA_QUEUE    = 0x80_01d0_0000n;
const VA_COW_RECT = 0x80_01e0_0000n;
const VA_CODE_RECT = 0x80_01f0_0000n;
const VA_DXT_SRC  = 0x80_0200_0000n;
const VA_DXT_DST  = 0x80_0210_0000n;
const VA_PCM_S0   = 0x80_0220_0000n;
const VA_PCM_S1   = 0x80_0230_0000n;
const VA_PCM_DST  = 0x80_0240_0000n;
const VA_IDCT_SRC = 0x80_0250_0000n;
const VA_IDCT_DST = 0x80_0260_0000n;
const VA_BC3_SRC  = 0x80_0270_0000n;
const VA_BC3_DST  = 0x80_0280_0000n;
const VA_LZ_IN    = 0x80_0290_0000n;
const VA_LZ_OUT   = 0x80_02a0_0000n;
const VA_LZ_ST_IN = 0x80_02b0_0000n;

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];

const results = {};
for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d: d16 } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const { d: d1 } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 1,
  });
  const mod16 = new WebAssembly.Module(d16.wasm);
  const mod1 = new WebAssembly.Module(d1.wasm);
  ok(WebAssembly.Module.imports(mod16).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved (span16)`);
  ok(WebAssembly.Module.imports(mod1).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved (span1)`);

  const h16 = new MockHost(isMem64, shared, maxPages);
  const h1 = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod16, h16.imports()).exports;
  const ex1 = new WebAssembly.Instance(mod1, h1.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);
  const pDv1 = new DataView(ex1.memory.buffer);

  for (const h of [h16, h1]) {
    h.mapRange(VA_DATA64, 65536);
    h.writeBytes(VA_DATA64, data64k);
    h.mapRange(VA_LZ, 65536);
    h.mapRange(VA_B64_ENC, 65536);
    h.writeBytes(VA_B64_ENC, b64Enc64k);
    h.mapRange(VA_B64_DEC, 65536);
    h.mapRange(VA_UTF8, 65536);
    h.writeBytes(VA_UTF8, utf8_64k);
    h.mapRange(VA_JSON, 65536);
    h.writeBytes(VA_JSON, json64k);
    h.mapRange(VA_SHA_OUT, 4096);
    h.mapRange(VA_PNG, IMG_BYTES);
    h.mapRange(VA_PNG_FILT, 4096);
    h.writeBytes(VA_PNG_FILT, pngFilters);
    h.mapRange(VA_GRAY_OUT, 65536);
    h.mapRange(VA_PIX_DST, IMG_BYTES);
    h.mapRange(VA_PIX_SRC, IMG_BYTES);
    h.writeBytes(VA_PIX_SRC, pixSrc0);
    h.mapRange(VA_LOCK, 4096);
    h.mapRange(VA_QUEUE, 4096);
    h.mapRange(VA_COW_RECT, IMG_BYTES, { lastPageFault: "cow", fillByte: 0x11 });
    h.mapRange(VA_CODE_RECT, IMG_BYTES, { lastPageFault: "code", fillByte: 0x22 });
    h.mapRange(VA_DXT_SRC, DXT_SRC_BYTES);
    h.writeBytes(VA_DXT_SRC, dxtSrc);
    h.mapRange(VA_DXT_DST, IMG_BYTES);
    h.mapRange(VA_PCM_S0, PCM_SAMPLES * 4);
    h.writeBytes(VA_PCM_S0, pcmS0Bytes);
    h.mapRange(VA_PCM_S1, PCM_SAMPLES * 4);
    h.writeBytes(VA_PCM_S1, pcmS1Bytes);
    h.mapRange(VA_PCM_DST, PCM_SAMPLES * 2);
    h.mapRange(VA_IDCT_SRC, IDCT_BLOCKS * 128);
    h.writeBytes(VA_IDCT_SRC, idctSrc);
    h.mapRange(VA_IDCT_DST, IDCT_BLOCKS * 128);
    h.mapRange(VA_BC3_SRC, BC3_SRC_BYTES);
    h.writeBytes(VA_BC3_SRC, bc3Src);
    h.mapRange(VA_BC3_DST, IMG_BYTES);
    h.mapRange(VA_LZ_IN, Math.max(4096, lzComp.length));
    h.writeBytes(VA_LZ_IN, lzComp);
    h.mapRange(VA_LZ_OUT, 65536);
    h.mapRange(VA_LZ_ST_IN, Math.max(4096, lzStored.length));
    h.writeBytes(VA_LZ_ST_IN, lzStored);
  }

  /* 1. Compression (zlib-style): Adler-32 + CRC-32 + overlapping LZ match copy */
  ok(ex.portable_adler32(VA_DATA64, 65536, 64) === 0 && pDv.getUint32(64, true) === expAdler64k,
    `${label} zlib: adler32 scalar exact`);
  ok(ex.portable_adler32_v128_guestva(VA_DATA64, 65536, 64) === 0 && pDv.getUint32(64, true) === expAdler64k,
    `${label} zlib: adler32 v128 span16 exact`);
  ok(ex.portable_crc32_ieee(VA_DATA64, 65536, 0, 64) === 0 && pDv.getUint32(64, true) === expCrc64k,
    `${label} zlib: crc32_ieee exact`);
  h16.writeBytes(VA_LZ, new Uint8Array([0x41, 0x42, 0x43]));
  ok(ex.portable_lz_match_copy(VA_LZ + 3n, 3, 1000) === 0, `${label} zlib: lz_match_copy dist=3 ok`);
  const lzGot = h16.readBytes(VA_LZ, 1003);
  ok(lzGot.every((b, idx) => b === [0x41, 0x42, 0x43][idx % 3]),
    `${label} zlib: lz_match_copy repeating back-reference exact`);
  const adlerBaseUs = measureMedianUs(() => ex1.portable_adler32(VA_DATA64, 65536, 64));
  const adlerFastUs = measureMedianUs(() => ex.portable_adler32_v128_guestva(VA_DATA64, 65536, 64));

  /* 2. Image Codec (libpng-style): PNG unfilter (0..4) + RGBA->Gray (256x256) */
  h16.writeBytes(VA_PNG, pngRaw);
  ok(ex.portable_png_unfilter_image(VA_PNG, VA_PNG_FILT, RB, H) === 0 &&
     Buffer.compare(Buffer.from(h16.readBytes(VA_PNG, IMG_BYTES)), Buffer.from(expPng)) === 0,
    `${label} libpng: unfilter_image 256x256 (Sub/Up/Avg/Paeth) exact`);
  ex1.portable_rgba_to_gray_scalar_guestva(VA_GRAY_OUT, VA_PIX_SRC, W * H);
  const grayRef = h1.readBytes(VA_GRAY_OUT, W * H);
  ex.portable_rgba_to_gray_v128_guestva(VA_GRAY_OUT, VA_PIX_SRC, W * H);
  const grayGot = h16.readBytes(VA_GRAY_OUT, W * H);
  ok(Buffer.compare(Buffer.from(grayGot), Buffer.from(grayRef)) === 0,
    `${label} libpng: rgba_to_gray 256x256 v128 == scalar exact`);
  const grayBaseUs = measureMedianUs(() => ex1.portable_rgba_to_gray_scalar_guestva(VA_GRAY_OUT, VA_PIX_SRC, W * H));
  const grayFastUs = measureMedianUs(() => ex.portable_rgba_to_gray_v128_guestva(VA_GRAY_OUT, VA_PIX_SRC, W * H));

  /* 3. 2D Compositing (pixman-style): Porter-Duff SRC_OVER + atomic 2D preflight */
  h1.writeBytes(VA_PIX_DST, pixDst0);
  ok(ex1.portable_pixman_src_over_2d_guestva(VA_PIX_DST, BigInt(RB), VA_PIX_SRC, BigInt(RB), W, H, 0) === 0,
    `${label} pixman: src_over scalar ok`);
  h16.writeBytes(VA_PIX_DST, pixDst0);
  ok(ex.portable_pixman_src_over_2d_guestva(VA_PIX_DST, BigInt(RB), VA_PIX_SRC, BigInt(RB), W, H, 1) === 0,
    `${label} pixman: src_over v128 span16 ok`);
  const pixGot = h16.readBytes(VA_PIX_DST, IMG_BYTES);
  ok(Buffer.compare(Buffer.from(pixGot), Buffer.from(expPixman)) === 0 &&
     Buffer.compare(Buffer.from(h1.readBytes(VA_PIX_DST, IMG_BYTES)), Buffer.from(expPixman)) === 0,
    `${label} pixman: src_over 256x256 v128 == scalar == JS reference exact`);
  /* Atomic last-page COW_RO (-5) & code_flag (-6) -> 0 bytes mutated in page 0! */
  ok(ex.portable_pixman_src_over_2d_guestva(VA_COW_RECT, BigInt(RB), VA_PIX_SRC, BigInt(RB), W, H, 1) === -5 &&
     ex.portable_pixman_src_over_2d_guestva(VA_CODE_RECT, BigInt(RB), VA_PIX_SRC, BigInt(RB), W, H, 1) === -6 &&
     h16.readBytes(VA_COW_RECT, 4096).every((b) => b === 0x11) &&
     h16.readBytes(VA_CODE_RECT, 4096).every((b) => b === 0x22),
    `${label} pixman: last-row COW_RO=-5 / code_flag=-6 zero partial mutation`);
  const pixBaseUs = measureMedianUs(() => {
    ex1.portable_pixman_src_over_2d_guestva(VA_PIX_DST, BigInt(RB), VA_PIX_SRC, BigInt(RB), W, H, 0);
  });
  const pixFastUs = measureMedianUs(() => {
    ex.portable_pixman_src_over_2d_guestva(VA_PIX_DST, BigInt(RB), VA_PIX_SRC, BigInt(RB), W, H, 1);
  });

  /* 4. Text/Web: UTF-8 + Base64 decode + JSON scan + SHA-256 (64 KiB) */
  ok(ex.portable_utf8_validate_v128_guestva(VA_UTF8, 65536, 64) === 0 && pDv.getInt32(64, true) === 1,
    `${label} text: utf8_validate 64k v128 valid`);
  ok(ex.portable_base64_decode_v128_guestva(VA_B64_DEC, VA_B64_ENC, b64Enc64k.length, 64) === 0 &&
     pDv.getInt32(64, true) === b64Src48k.length &&
     Buffer.compare(Buffer.from(h16.readBytes(VA_B64_DEC, b64Src48k.length)), b64Src48k) === 0,
    `${label} text: base64_decode 64k->48k round-trip exact`);
  ex1.portable_json_scan_scalar_guestva(VA_JSON, 65536, 80);
  ex.portable_json_scan_v128_guestva(VA_JSON, 65536, 64);
  ok([0, 4, 8, 12].every((o) => pDv.getInt32(64 + o, true) === pDv1.getInt32(80 + o, true)),
    `${label} text: json_scan 64k v128 == scalar exact`);
  ok(ex.portable_sha256_guestva(VA_DATA64, 65536, VA_SHA_OUT) === 0 &&
     Buffer.compare(Buffer.from(h16.readBytes(VA_SHA_OUT, 32)), expSha64k) === 0,
    `${label} crypto: sha256 64k matches node:crypto exact`);
  const shaFastUs = measureMedianUs(() => ex.portable_sha256_guestva(VA_DATA64, 65536, VA_SHA_OUT));
  const utf8BaseUs = measureMedianUs(() => ex1.portable_utf8_validate_scalar_guestva(VA_UTF8, 65536, 64));
  const utf8FastUs = measureMedianUs(() => ex.portable_utf8_validate_v128_guestva(VA_UTF8, 65536, 64));

  /* 5. Concurrency (libc/pthread-style): ticket-spinlock + atomic bounded queue */
  h16.writeBytes(VA_LOCK, new Uint8Array(64));
  h16.dv().setUint32(Number(h16.pageMap.get(VA_LOCK) + 16n), 7, true);
  ok(ex.portable_ticket_try_run_guestva(VA_LOCK, VA_LOCK + 16n, VA_LOCK + 24n, 0xf0n, 0x01n, 0xffn, 64, 68, 72) === 0 &&
     pDv.getUint32(64, true) === 0 && pDv.getUint32(68, true) === 7,
    `${label} atomics: ticket_try_run exact`);
  ok(ex.portable_atomic_queue_run_guestva(VA_QUEUE, 8, 128, 64, 68) === 0 &&
     pDv.getUint32(64, true) === expQueueSum &&
     pDv.getUint32(68, true) === 0,
    `${label} atomics: bounded lock-free queue 128 ops checksum exact`);
  ok(ex.portable_atomic_queue_run_guestva(VA_COW_RECT + BigInt(IMG_BYTES - 4096), 8, 16, 64, 68) === -5 &&
     ex.portable_atomic_queue_run_guestva(VA_CODE_RECT + BigInt(IMG_BYTES - 4096), 8, 16, 64, 68) === -6 &&
     h16.readBytes(VA_COW_RECT + BigInt(IMG_BYTES - 4096), 64).every((b) => b === 0x33) &&
     h16.readBytes(VA_CODE_RECT + BigInt(IMG_BYTES - 4096), 64).every((b) => b === 0x44),
    `${label} atomics: queue COW_RO=-5 / code_flag=-6 zero mutation`);
  const qFastUs = measureMedianUs(() => ex.portable_atomic_queue_run_guestva(VA_QUEUE, 8, 128, 64, 68));

  /* 6. Game Textures (DXT1/BC1 -> 256x256 RGBA8888, exact SHA-256 + atomic last-row fault) */
  ok(ex.portable_dxt1_decode_rgba8888_guestva(VA_DXT_DST, BigInt(DXT_BX * 16), VA_DXT_SRC, DXT_BX, DXT_BY) === 0 &&
     sha256Hex(h16.readBytes(VA_DXT_DST, IMG_BYTES)) === expDxtSha,
    `${label} dxt1: 64x64 BC1 blocks -> RGBA8888 SHA-256 exact`);
  ok(ex.portable_dxt1_decode_rgba8888_guestva(VA_COW_RECT, BigInt(DXT_BX * 16), VA_DXT_SRC, DXT_BX, DXT_BY) === -5 &&
     ex.portable_dxt1_decode_rgba8888_guestva(VA_CODE_RECT, BigInt(DXT_BX * 16), VA_DXT_SRC, DXT_BX, DXT_BY) === -6 &&
     h16.readBytes(VA_COW_RECT, 4096).every((b) => b === 0x11) &&
     h16.readBytes(VA_CODE_RECT, 4096).every((b) => b === 0x22),
    `${label} dxt1: last-row COW_RO=-5 / code_flag=-6 zero partial mutation`);
  const dxtBaseUs = measureMedianUs(() => ex1.portable_dxt1_decode_rgba8888_guestva(VA_DXT_DST, BigInt(DXT_BX * 16), VA_DXT_SRC, DXT_BX, DXT_BY));
  const dxtFastUs = measureMedianUs(() => ex.portable_dxt1_decode_rgba8888_guestva(VA_DXT_DST, BigInt(DXT_BX * 16), VA_DXT_SRC, DXT_BX, DXT_BY));

  /* 7. Audio Mixer (stereo f32 + gain -> saturating i16, SIMD128 == scalar SHA-256 exact + fault) */
  ok(ex1.portable_pcm_mix_f32_to_s16_guestva(VA_PCM_DST, VA_PCM_S0, VA_PCM_S1, PCM_SAMPLES, 0.75, 0.65, 0) === 0,
    `${label} pcm_mix: scalar ok`);
  ok(ex.portable_pcm_mix_f32_to_s16_guestva(VA_PCM_DST, VA_PCM_S0, VA_PCM_S1, PCM_SAMPLES, 0.75, 0.65, 1) === 0,
    `${label} pcm_mix: v128 span16 ok`);
  ok(sha256Hex(h16.readBytes(VA_PCM_DST, PCM_SAMPLES * 2)) === sha256Hex(h1.readBytes(VA_PCM_DST, PCM_SAMPLES * 2)),
    `${label} pcm_mix: 16384 stereo samples v128 == scalar SHA-256 exact`);
  ok(ex.portable_pcm_mix_f32_to_s16_guestva(VA_COW_RECT + BigInt(IMG_BYTES - 8192), VA_PCM_S0, VA_PCM_S1, 4096, 0.75, 0.65, 1) === -5 &&
     ex.portable_pcm_mix_f32_to_s16_guestva(VA_CODE_RECT + BigInt(IMG_BYTES - 8192), VA_PCM_S0, VA_PCM_S1, 4096, 0.75, 0.65, 1) === -6 &&
     h16.readBytes(VA_COW_RECT + BigInt(IMG_BYTES - 8192), 4096).every((b) => b === 0x11) &&
     h16.readBytes(VA_CODE_RECT + BigInt(IMG_BYTES - 8192), 4096).every((b) => b === 0x22),
    `${label} pcm_mix: last-page COW_RO=-5 / code_flag=-6 zero partial mutation`);
  const pcmBaseUs = measureMedianUs(() => ex1.portable_pcm_mix_f32_to_s16_guestva(VA_PCM_DST, VA_PCM_S0, VA_PCM_S1, PCM_SAMPLES, 0.75, 0.65, 0));
  const pcmFastUs = measureMedianUs(() => ex.portable_pcm_mix_f32_to_s16_guestva(VA_PCM_DST, VA_PCM_S0, VA_PCM_S1, PCM_SAMPLES, 0.75, 0.65, 1));

  /* 8. Video/JPEG (fixed-point Q10 8x8 2D IDCT, 64 blocks, exact SHA-256 + atomic fault) */
  ok(ex.portable_idct8x8_block_guestva(VA_IDCT_DST, VA_IDCT_SRC, IDCT_BLOCKS) === 0 &&
     sha256Hex(h16.readBytes(VA_IDCT_DST, IDCT_BLOCKS * 128)) === expIdctSha,
    `${label} idct8x8: 64 blocks Q10 2D IDCT SHA-256 exact`);
  ok(ex.portable_idct8x8_block_guestva(VA_COW_RECT + BigInt(IMG_BYTES - 8192), VA_IDCT_SRC, 64) === -5 &&
     ex.portable_idct8x8_block_guestva(VA_CODE_RECT + BigInt(IMG_BYTES - 8192), VA_IDCT_SRC, 64) === -6 &&
     h16.readBytes(VA_COW_RECT + BigInt(IMG_BYTES - 8192), 4096).every((b) => b === 0x11) &&
     h16.readBytes(VA_CODE_RECT + BigInt(IMG_BYTES - 8192), 4096).every((b) => b === 0x22),
    `${label} idct8x8: last-page COW_RO=-5 / code_flag=-6 zero partial mutation`);
  const idctBaseUs = measureMedianUs(() => ex1.portable_idct8x8_block_guestva(VA_IDCT_DST, VA_IDCT_SRC, IDCT_BLOCKS));
  const idctFastUs = measureMedianUs(() => ex.portable_idct8x8_block_guestva(VA_IDCT_DST, VA_IDCT_SRC, IDCT_BLOCKS));

  /* 9. Game Textures (BC3/DXT5 -> 256x256 RGBA8888, 8-level & 6-level alpha + RGB, SHA-256 exact) */
  ok(ex.portable_bc3_dxt5_decode_rgba8888_guestva(VA_BC3_DST, BigInt(DXT_BX * 16), VA_BC3_SRC, DXT_BX, DXT_BY) === 0 &&
     sha256Hex(h16.readBytes(VA_BC3_DST, IMG_BYTES)) === expBc3Sha,
    `${label} bc3_dxt5: 64x64 blocks -> RGBA8888 SHA-256 exact`);
  ok(ex.portable_bc3_dxt5_decode_rgba8888_guestva(VA_COW_RECT, BigInt(DXT_BX * 16), VA_BC3_SRC, DXT_BX, DXT_BY) === -5 &&
     ex.portable_bc3_dxt5_decode_rgba8888_guestva(VA_CODE_RECT, BigInt(DXT_BX * 16), VA_BC3_SRC, DXT_BX, DXT_BY) === -6 &&
     h16.readBytes(VA_COW_RECT, 4096).every((b) => b === 0x11) &&
     h16.readBytes(VA_CODE_RECT, 4096).every((b) => b === 0x22),
    `${label} bc3_dxt5: last-row COW_RO=-5 / code_flag=-6 zero partial mutation`);
  const bc3BaseUs = measureMedianUs(() => ex1.portable_bc3_dxt5_decode_rgba8888_guestva(VA_BC3_DST, BigInt(DXT_BX * 16), VA_BC3_SRC, DXT_BX, DXT_BY));
  const bc3FastUs = measureMedianUs(() => ex.portable_bc3_dxt5_decode_rgba8888_guestva(VA_BC3_DST, BigInt(DXT_BX * 16), VA_BC3_SRC, DXT_BX, DXT_BY));

  /* 10. Archive Inflate (RFC 1951 fixed-Huffman BTYPE=01 via node:zlib Z_FIXED + stored BTYPE=00!) */
  ok((lzComp[0] & 6) === 2, `${label} lz77_inflate: node:zlib Z_FIXED produced BTYPE=01`);
  ok(ex.portable_lz77_inflate_fixed_guestva(VA_LZ_OUT, 65536, VA_LZ_IN, lzComp.length, 64) === 0 &&
     pDv.getInt32(64, true) === lzPlain.length &&
     sha256Hex(h16.readBytes(VA_LZ_OUT, lzPlain.length)) === expLzSha,
    `${label} lz77_inflate: 32 KiB fixed-Huffman (RLE + overlaps + literals) SHA-256 exact`);
  ok(ex.portable_lz77_inflate_fixed_guestva(VA_LZ_OUT, 65536, VA_LZ_ST_IN, lzStored.length, 64) === 0 &&
     pDv.getInt32(64, true) === lzStoredPlain.length &&
     sha256Hex(h16.readBytes(VA_LZ_OUT, lzStoredPlain.length)) === expLzStoredSha,
    `${label} lz77_inflate: 1 KiB stored BTYPE=00 block SHA-256 exact`);
  ok(ex.portable_lz77_inflate_fixed_guestva(VA_COW_RECT + BigInt(IMG_BYTES - 8192), 8192, VA_LZ_IN, lzComp.length, 64) === -5 &&
     ex.portable_lz77_inflate_fixed_guestva(VA_CODE_RECT + BigInt(IMG_BYTES - 8192), 8192, VA_LZ_IN, lzComp.length, 64) === -6 &&
     h16.readBytes(VA_COW_RECT + BigInt(IMG_BYTES - 8192), 4096).every((b) => b === 0x11) &&
     h16.readBytes(VA_CODE_RECT + BigInt(IMG_BYTES - 8192), 4096).every((b) => b === 0x22),
    `${label} lz77_inflate: last-page COW_RO=-5 / code_flag=-6 zero partial mutation`);
  const lzBaseUs = measureMedianUs(() => ex1.portable_lz77_inflate_fixed_guestva(VA_LZ_OUT, 65536, VA_LZ_IN, lzComp.length, 64));
  const lzFastUs = measureMedianUs(() => ex.portable_lz77_inflate_fixed_guestva(VA_LZ_OUT, 65536, VA_LZ_IN, lzComp.length, 64));

  ok(h16.stores === 0 && h1.stores === 0, `${label}: zero host fallback dummy stores`);
  results[label] = {
    shared,
    imports: 12,
    dummyWrites: h16.stores,
    backingDirectAtomicOps: d16.report.verification.backingDirectAtomicOps,
    families: {
      zlib_adler32_64k: { span1ScalarUs: adlerBaseUs, span16V128Us: adlerFastUs, speedup: Number((adlerBaseUs / adlerFastUs).toFixed(2)) },
      libpng_gray_256x256: { span1ScalarUs: grayBaseUs, span16V128Us: grayFastUs, speedup: Number((grayBaseUs / grayFastUs).toFixed(2)) },
      pixman_src_over_256x256: { span1ScalarUs: pixBaseUs, span16V128Us: pixFastUs, speedup: Number((pixBaseUs / pixFastUs).toFixed(2)) },
      text_utf8_64k: { span1ScalarUs: utf8BaseUs, span16V128Us: utf8FastUs, speedup: Number((utf8BaseUs / utf8FastUs).toFixed(2)) },
      crypto_sha256_64k: { span16Us: shaFastUs },
      pthread_queue_128ops: { span16Us: qFastUs },
      dxt1_decode_256x256: { span1Us: dxtBaseUs, span16V128Us: dxtFastUs, speedup: Number((dxtBaseUs / dxtFastUs).toFixed(2)), sha256: expDxtSha.slice(0, 16) },
      pcm_mix_f32_to_s16_16k: { span1ScalarUs: pcmBaseUs, span16V128Us: pcmFastUs, speedup: Number((pcmBaseUs / pcmFastUs).toFixed(2)) },
      idct8x8_64blocks: { span1Us: idctBaseUs, span16V128Us: idctFastUs, speedup: Number((idctBaseUs / idctFastUs).toFixed(2)), sha256: expIdctSha.slice(0, 16) },
      bc3_dxt5_decode_256x256: { span1Us: bc3BaseUs, span16V128Us: bc3FastUs, speedup: Number((bc3BaseUs / bc3FastUs).toFixed(2)), sha256: expBc3Sha.slice(0, 16) },
      lz77_inflate_fixed_32k: { span1Us: lzBaseUs, span16Us: lzFastUs, speedup: Number((lzBaseUs / lzFastUs).toFixed(2)), compressedBytes: lzComp.length, sha256: expLzSha.slice(0, 16) },
    },
  };
}

const report = {
  schema: "kwfex-z3-real-libs-summary/v3",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  workloadCount: 10,
  maxSpanPages: 16,
  checks,
  variants: results,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_REAL_LIBS_SUITE] workloads=10 checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `zlib_adler=${results.up64.families.zlib_adler32_64k.speedup}x/${results.up32.families.zlib_adler32_64k.speedup}x ` +
  `libpng_gray=${results.up64.families.libpng_gray_256x256.speedup}x/${results.up32.families.libpng_gray_256x256.speedup}x ` +
  `pixman_over=${results.up64.families.pixman_src_over_256x256.speedup}x/${results.up32.families.pixman_src_over_256x256.speedup}x ` +
  `utf8=${results.up64.families.text_utf8_64k.speedup}x/${results.up32.families.text_utf8_64k.speedup}x ` +
  `dxt1=${results.up64.families.dxt1_decode_256x256.span16V128Us}us(${results.up64.families.dxt1_decode_256x256.speedup}x) ` +
  `bc3=${results.up64.families.bc3_dxt5_decode_256x256.span16V128Us}us(${results.up64.families.bc3_dxt5_decode_256x256.speedup}x) ` +
  `pcm_mix=${results.up64.families.pcm_mix_f32_to_s16_16k.speedup}x/${results.up32.families.pcm_mix_f32_to_s16_16k.speedup}x ` +
  `idct8x8=${results.up64.families.idct8x8_64blocks.span16V128Us}us(${results.up64.families.idct8x8_64blocks.speedup}x) ` +
  `lz77=${results.up64.families.lz77_inflate_fixed_32k.span16Us}us(${results.up64.families.lz77_inflate_fixed_32k.speedup}x) ` +
  `sha256_64k=${results.up64.families.crypto_sha256_64k.span16Us}us ` +
  `queue128=${results.up64.families.pthread_queue_128ops.span16Us}us ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

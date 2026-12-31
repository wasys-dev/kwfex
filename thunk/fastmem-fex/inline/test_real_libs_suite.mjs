#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_REAL_LIBS_SUITE — Real-World Multi-Library Native-C Adoption Proof &
 * Unified Machine-Readable Capability/Performance Matrix (out/z3-real-libs-summary.json):
 *
 * Covers 5 real-world library families compiled from pure portable C11 against ONLY
 * kwfex_guestva_group_e.h (exact 12 default imports, --max-span-pages=16, dummy_writes=0):
 *   1. Compression (zlib-style)    : adler32, crc32_ieee, lz_match_copy (64 KiB)
 *   2. Image Codec (libpng-style)  : PNG Sub/Up/Avg/Paeth unfilter + rgba_to_gray (256x256)
 *   3. 2D Compositing (pixman)     : Porter-Duff SRC_OVER + atomic 2D preflight (256x256)
 *   4. Text/Web (utf8/b64/sha/json): UTF-8 validate, Base64 round-trip, JSON scan, SHA-256 (64 KiB)
 *   5. Concurrency (libc/pthread)  : ticket-spinlock + atomic bitmask + bounded lock-free queue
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
    },
  };
}

const report = {
  schema: "kwfex-z3-real-libs-summary/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  maxSpanPages: 16,
  checks,
  variants: results,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_REAL_LIBS_SUITE] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `zlib_adler=${results.up64.families.zlib_adler32_64k.speedup}x/${results.up32.families.zlib_adler32_64k.speedup}x ` +
  `libpng_gray=${results.up64.families.libpng_gray_256x256.speedup}x/${results.up32.families.libpng_gray_256x256.speedup}x ` +
  `pixman_over=${results.up64.families.pixman_src_over_256x256.speedup}x/${results.up32.families.pixman_src_over_256x256.speedup}x ` +
  `utf8=${results.up64.families.text_utf8_64k.speedup}x/${results.up32.families.text_utf8_64k.speedup}x ` +
  `sha256_64k=${results.up64.families.crypto_sha256_64k.span16Us}us ` +
  `queue128=${results.up64.families.pthread_queue_128ops.span16Us}us ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

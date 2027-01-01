#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Verification Test for Portable Header Consumer Example:
 *   thunk/fastmem-fex/inline/examples/portable_group_e_consumer.c
 *
 * Proves that a non-Wine C11 library compiled solely against
 *   #include "../kwfex_guestva_group_e.h"
 * (zero custom Wasm glue):
 *   1. Rewrites cleanly via guestva_inline_emitter.mjs across up64 & up32.
 *   2. Preserves the exact default 12-import ABI (0 kwfex_guestva_raw.* /
 *      0 kwfex_backing_raw.* imports remaining).
 *   3. Passes bit-exact parity for portable_memset (incl. 10-page span loop),
 *      portable_memcmp (incl. unsigned high-byte sign & VA aliasing),
 *      portable_memmove (incl. same-page & cross-page backward overlap), and
 *      portable_adler32 (RFC 1950 + 24 KiB all-0xff overflow stress).
 *   4. Fails closed with zero partial mutation on COW_RO (-5), code_flag (-6),
 *      and unmapped (-1) pages.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import {
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const outDir = opt("--out-dir");
const reportOut = opt("--report");
if (!inputPath) {
  throw new Error("usage: test_header_consumer_example.mjs --input portable_group_e_consumer.wasm [--out-dir dir] [--report out.json]");
}

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const PS_M = INLINE_STATS_INDICES.page_slice_misses;

function adler32Ref(u8) {
  let s1 = 1, s2 = 0;
  for (let i = 0; i < u8.length; i++) {
    s1 = (s1 + u8[i]) % 65521;
    s2 = (s2 + s1) % 65521;
  }
  return ((s2 << 16) | s1) >>> 0;
}

function crc32Ref(u8, init = 0) {
  let c = (~init) >>> 0;
  for (let i = 0; i < u8.length; i++) {
    c ^= u8[i];
    for (let k = 0; k < 8; k++) c = (c & 1) ? ((0xedb88320 ^ (c >>> 1)) >>> 0) : (c >>> 1);
  }
  return (~c) >>> 0;
}

function paethRef(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function ycbcrToRgbaRef(yBuf, cbBuf, crBuf) {
  const out = new Uint8Array(yBuf.length * 4);
  const clamp = (v) => v < 0 ? 0 : (v > 255 ? 255 : v);
  for (let i = 0; i < yBuf.length; i++) {
    const y = yBuf[i], cb = cbBuf[i] - 128, cr = crBuf[i] - 128;
    out[i * 4 + 0] = clamp(y + ((22970 * cr + 8192) >> 14));
    out[i * 4 + 1] = clamp(y - ((5638 * cb + 11700 * cr + 8192) >> 14));
    out[i * 4 + 2] = clamp(y + ((29032 * cb + 8192) >> 14));
    out[i * 4 + 3] = 255;
  }
  return out;
}

function boxDownsample2x2Ref(src, w, h) {
  const dw = w >> 1, dh = h >> 1;
  const out = new Uint8Array(dw * dh * 4);
  const avgr = (a, b) => (a + b + 1) >> 1;
  for (let y = 0; y < dh; y++) {
    for (let x = 0; x < dw; x++) {
      const i00 = ((y * 2) * w + x * 2) * 4;
      const i01 = i00 + 4;
      const i10 = i00 + w * 4;
      const i11 = i10 + 4;
      const di = (y * dw + x) * 4;
      for (let ch = 0; ch < 4; ch++) {
        out[di + ch] = avgr(avgr(src[i00 + ch], src[i01 + ch]), avgr(src[i10 + ch], src[i11 + ch]));
      }
    }
  }
  return out;
}

function pngUnfilterImageRef(buf, filters, rowBytes, height) {
  const out = buf.slice();
  for (let y = 0; y < height; y++) {
    const f = filters[y];
    const row = y * rowBytes;
    const prev = row - rowBytes;
    for (let x = 0; x < rowBytes; x++) {
      const a = x >= 4 ? out[row + x - 4] : 0;
      const b = y > 0 ? out[prev + x] : 0;
      const c = (y > 0 && x >= 4) ? out[prev + x - 4] : 0;
      const v = out[row + x];
      if (f === 1) out[row + x] = (v + a) & 0xff;
      else if (f === 2) out[row + x] = (v + b) & 0xff;
      else if (f === 3) out[row + x] = (v + ((a + b) >> 1)) & 0xff;
      else if (f === 4) out[row + x] = (v + paethRef(a, b, c)) & 0xff;
    }
  }
  return out;
}

function measure(fn, warmup = 30, iters = 120) {
  for (let i = 0; i < warmup; i++) fn();
  const s = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    s.push((performance.now() - t0) * 1000);
  }
  s.sort((a, b) => a - b);
  return { medianUs: Number(s[s.length >> 1].toFixed(3)), minUs: Number(s[0].toFixed(3)) };
}

class MockHost {
  constructor(isMem64, pages, shared = false, maxPages = null) {
    const opts = isMem64
      ? { initial: BigInt(pages), address: "i64", ...(maxPages !== null ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: pages, ...(maxPages !== null ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastSt = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  allocContig(nPages) {
    const base = this.nextFrame;
    this.nextFrame += BigInt(nPages) * PAGE_SIZE;
    return base;
  }
  mapPage(vaBase, hostOff, { write = true, cowRo = false, codeMarked = false, fillByte = null } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    if (fillByte !== null) this.bytes().fill(fillByte, Number(hostOff), Number(hostOff + PAGE_SIZE));
    this.pageMap.set(base, hostOff);
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (hostOff - base) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    if (write && !cowRo) {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
  }
  writeBytes(va, u8) {
    const b = this.bytes();
    for (let i = 0; i < u8.length; i++) {
      const a = BigInt(va) + BigInt(i);
      const off = this.pageMap.get(a & ~PAGE_MASK);
      assert.ok(off !== undefined, `writeBytes unmapped VA 0x${a.toString(16)}`);
      b[Number(off + (a & PAGE_MASK))] = u8[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    const b = this.bytes();
    for (let i = 0; i < len; i++) {
      const a = BigInt(va) + BigInt(i);
      const off = this.pageMap.get(a & ~PAGE_MASK);
      assert.ok(off !== undefined, `readBytes unmapped VA 0x${a.toString(16)}`);
      out[i] = b[Number(off + (a & PAGE_MASK))];
    }
    return out;
  }
  imports() {
    const readHostByte = (va) => {
      const a = BigInt(va);
      const off = this.pageMap.get(a & ~PAGE_MASK);
      if (off === undefined) { this.lastSt = 1; return 0; }
      this.lastSt = 0;
      return this.bytes()[Number(off + (a & PAGE_MASK))];
    };
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: readHostByte,
        load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => 0, store_u16: () => 0, store_u32: () => 0, store_u64: () => 0,
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

const raw = new Uint8Array(readFileSync(inputPath));
if (outDir) mkdirSync(outDir, { recursive: true });

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false],
];
const summary = {};

for (const [label, layout, isMem64] of variants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  if (outDir) writeFileSync(join(outDir, `portable_group_e_mode_d_${label}.wasm`), d.wasm);

  const mod = new WebAssembly.Module(d.wasm);
  const imps = WebAssembly.Module.imports(mod);
  const fnImps = imps.filter((i) => i.kind === "function");
  ok(fnImps.length === 12, `${label}: exact 12 default function imports`);
  ok(imps.every((i) => i.module !== "kwfex_guestva_raw" && i.module !== "kwfex_backing_raw"),
    `${label}: zero raw imports remaining`);

  const h = new MockHost(isMem64, 64);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pMem = new Uint8Array(ex.memory.buffer);
  const pDv = new DataView(ex.memory.buffer);
  const outPtr = 64; /* safely inside private mem */

  /* 1. portable_memset: 10-page contiguous (>8-page cap!), unaligned, zero-len, COW_RO, code_flag */
  const vaSet = 0x80_0000_0000n;
  const setBase = h.allocContig(10);
  for (let p = 0; p < 10; p++) h.mapPage(vaSet + BigInt(p) * PAGE_SIZE, setBase + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0x00 });
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_memset(vaSet, 0xab, 10 * 4096) === 0 &&
     h.readBytes(vaSet, 10 * 4096).every((b) => b === 0xab),
    `${label}: portable_memset 10-page span loop exact`);
  ok(Number(ex.kwfex_inline_stats(PS_H)) === 2 && Number(ex.kwfex_inline_stats(PS_M)) === 0,
    `${label}: portable_memset 40 KiB coalesced into exactly 2 page_slice_write_span calls`);
  ok(ex.portable_memset(vaSet + 13n, 0x5c, 12345) === 0 &&
     h.readBytes(vaSet + 12n, 1)[0] === 0xab &&
     h.readBytes(vaSet + 13n, 12345).every((b) => b === 0x5c) &&
     h.readBytes(vaSet + 13n + 12345n, 1)[0] === 0xab,
    `${label}: portable_memset unaligned cross-page boundaries exact`);
  ok(ex.portable_memset(vaSet, 0xff, 0) === 0, `${label}: portable_memset len=0 ok`);

  const vaSetCow = 0x80_0010_0000n;
  const scBase = h.allocContig(4);
  for (let p = 0; p < 4; p++) {
    h.mapPage(vaSetCow + BigInt(p) * PAGE_SIZE, scBase + BigInt(p) * PAGE_SIZE, { write: true, cowRo: p === 3, fillByte: 0x33 });
  }
  ok(ex.portable_memset(vaSetCow, 0x99, 4 * 4096) === -5 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33),
    `${label}: portable_memset COW_RO on page 3 returns -5 with zero bytes mutated`);

  const vaSetCode = 0x80_0020_0000n;
  const sdBase = h.allocContig(3);
  for (let p = 0; p < 3; p++) {
    h.mapPage(vaSetCode + BigInt(p) * PAGE_SIZE, sdBase + BigInt(p) * PAGE_SIZE, { write: true, codeMarked: p === 2, fillByte: 0x44 });
  }
  ok(ex.portable_memset(vaSetCode, 0x88, 3 * 4096) === -6 &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: portable_memset code_flag on page 2 returns -6 with zero bytes mutated`);

  /* 2. portable_memcmp: equal, <, >, unsigned 0xfe > 0x01, VA alias, unmapped */
  const vaCmpA = 0x80_0030_0000n, vaCmpB = 0x80_0040_0000n, vaCmpAlias = 0x80_0050_0000n;
  const caBase = h.allocContig(4), cbBase = h.allocContig(4);
  for (let p = 0; p < 4; p++) {
    h.mapPage(vaCmpA + BigInt(p) * PAGE_SIZE, caBase + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaCmpB + BigInt(p) * PAGE_SIZE, cbBase + BigInt(p) * PAGE_SIZE, { write: true });
  }
  h.mapPage(vaCmpAlias, caBase, { write: false });
  const cmpPat = new Uint8Array(12288);
  for (let i = 0; i < cmpPat.length; i++) cmpPat[i] = (i * 37 + 11) & 0xff;
  h.writeBytes(vaCmpA + 17n, cmpPat);
  h.writeBytes(vaCmpB + 17n, cmpPat);
  ok(ex.portable_memcmp(vaCmpA + 17n, vaCmpB + 17n, cmpPat.length, outPtr) === 0 && pDv.getInt32(outPtr, true) === 0,
    `${label}: portable_memcmp equal 12 KiB unaligned cross-page`);
  h.writeBytes(vaCmpB + 17n + 12287n, Uint8Array.from([(cmpPat[12287] + 1) & 0xff]));
  const expSign = cmpPat[12287] < ((cmpPat[12287] + 1) & 0xff) ? -1 : 1;
  ok(ex.portable_memcmp(vaCmpA + 17n, vaCmpB + 17n, cmpPat.length, outPtr) === 0 && pDv.getInt32(outPtr, true) === expSign,
    `${label}: portable_memcmp last-byte mismatch sign exact`);
  h.writeBytes(vaCmpA, Uint8Array.from([0xfe]));
  h.writeBytes(vaCmpB, Uint8Array.from([0x01]));
  ok(ex.portable_memcmp(vaCmpA, vaCmpB, 1, outPtr) === 0 && pDv.getInt32(outPtr, true) === 1,
    `${label}: portable_memcmp unsigned high-byte 0xfe > 0x01`);
  ok(ex.portable_memcmp(vaCmpA, vaCmpAlias, 4096, outPtr) === 0 && pDv.getInt32(outPtr, true) === 0,
    `${label}: portable_memcmp same-physical-page VA alias allowed`);
  ok(ex.portable_memcmp(vaCmpA, 0x80_0900_0000n, 64, outPtr) === -1,
    `${label}: portable_memcmp unmapped returns -1`);

  /* 3. portable_memmove: non-overlapping, same-page fwd/bwd overlap, cross-page bwd overlap, COW_RO, code_flag */
  const vaMv = 0x80_0060_0000n;
  const mvBase = h.allocContig(5);
  for (let p = 0; p < 5; p++) h.mapPage(vaMv + BigInt(p) * PAGE_SIZE, mvBase + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0x00 });
  const pat5 = new Uint8Array(5 * 4096);
  for (let i = 0; i < pat5.length; i++) pat5[i] = (i * 13 + 7) & 0xff;
  h.writeBytes(vaMv, pat5);
  const expSameFwd = pat5.slice();
  expSameFwd.copyWithin(100, 117, 117 + 1024);
  ok(ex.portable_memmove(vaMv + 100n, vaMv + 117n, 1024) === 0 &&
     Buffer.compare(h.readBytes(vaMv, pat5.length), expSameFwd) === 0,
    `${label}: portable_memmove same-page forward overlap bit-exact`);
  const expSameBwd = expSameFwd.slice();
  expSameBwd.copyWithin(117, 100, 100 + 1024);
  ok(ex.portable_memmove(vaMv + 117n, vaMv + 100n, 1024) === 0 &&
     Buffer.compare(h.readBytes(vaMv, pat5.length), expSameBwd) === 0,
    `${label}: portable_memmove same-page backward overlap bit-exact`);
  const expCrossBwd = expSameBwd.slice();
  expCrossBwd.copyWithin(4096 + 37, 0, 12288);
  ok(ex.portable_memmove(vaMv + 4096n + 37n, vaMv, 12288) === 0 &&
     Buffer.compare(h.readBytes(vaMv, pat5.length), expCrossBwd) === 0,
    `${label}: portable_memmove cross-page backward overlap 12 KiB bit-exact`);
  ok(ex.portable_memmove(vaSetCow, vaMv, 4 * 4096) === -5 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33),
    `${label}: portable_memmove COW_RO returns -5 with zero bytes mutated`);
  ok(ex.portable_memmove(vaSetCode, vaMv, 3 * 4096) === -6 &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: portable_memmove code_flag returns -6 with zero bytes mutated`);

  /* 4. portable_adler32: empty, "Wikipedia", 24 KiB all-0xff overflow stress, 10-page pseudo-random */
  ok(ex.portable_adler32(vaMv, 0, outPtr) === 0 && pDv.getUint32(outPtr, true) === 1,
    `${label}: portable_adler32 empty == 1`);
  const wiki = new TextEncoder().encode("Wikipedia");
  h.writeBytes(vaMv, wiki);
  ok(ex.portable_adler32(vaMv, wiki.length, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0x11e60398,
    `${label}: portable_adler32("Wikipedia") == 0x11e60398`);

  const vaAd = 0x80_0070_0000n;
  const adBase = h.allocContig(10);
  for (let p = 0; p < 10; p++) h.mapPage(vaAd + BigInt(p) * PAGE_SIZE, adBase + BigInt(p) * PAGE_SIZE, { write: false, fillByte: 0xff });
  const stressLen = 24576;
  const stressRef = adler32Ref(new Uint8Array(stressLen).fill(0xff));
  ok(ex.portable_adler32(vaAd + 19n, stressLen, outPtr) === 0 && pDv.getUint32(outPtr, true) === stressRef,
    `${label}: portable_adler32 24 KiB unaligned all-0xff overflow stress exact`);

  const vaAd2 = 0x80_0080_0000n;
  const ad2Base = h.allocContig(10);
  const randBuf = new Uint8Array(10 * 4096);
  for (let i = 0; i < randBuf.length; i++) randBuf[i] = (i * 73 + (i >> 3) * 19 + 5) & 0xff;
  for (let p = 0; p < 10; p++) h.mapPage(vaAd2 + BigInt(p) * PAGE_SIZE, ad2Base + BigInt(p) * PAGE_SIZE, { write: false });
  h.writeBytes(vaAd2, randBuf);
  ok(ex.portable_adler32(vaAd2, randBuf.length, outPtr) === 0 && pDv.getUint32(outPtr, true) === adler32Ref(randBuf),
    `${label}: portable_adler32 10-page 40 KiB buffer bit-exact`);
  ok(Number(ex.kwfex_inline_stats(PS_H)) > 0 && Number(ex.kwfex_inline_stats(PS_M)) === 0,
    `${label}: page_slice_hits > 0 && page_slice_misses == 0`);

  /* 5. SIMD128 portable_memcmp_v128 & portable_memchr_v128 parity + mock-TLB timing vs scalar. */
  const vaSimdA = 0x80_00a0_0000n, vaSimdB = 0x80_00b0_0000n;
  const sABase = h.allocContig(8), sBBase = h.allocContig(8);
  const simdLen = 8 * 4096;
  const sBuf = new Uint8Array(simdLen).fill(0x2a);
  for (let p = 0; p < 8; p++) {
    h.mapPage(vaSimdA + BigInt(p) * PAGE_SIZE, sABase + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaSimdB + BigInt(p) * PAGE_SIZE, sBBase + BigInt(p) * PAGE_SIZE, { write: true });
  }
  h.writeBytes(vaSimdA, sBuf);
  h.writeBytes(vaSimdB, sBuf);
  ok(ex.portable_memcmp_v128(vaSimdA, vaSimdB, simdLen, outPtr) === 0 && pDv.getInt32(outPtr, true) === 0,
    `${label}: portable_memcmp_v128 equal 32 KiB`);
  ok(ex.portable_memcmp_v128(vaCmpA, vaCmpAlias, 4096, outPtr) === 0 && pDv.getInt32(outPtr, true) === 0,
    `${label}: portable_memcmp_v128 same-physical-page VA alias allowed`);
  ok(ex.portable_memcmp_v128(vaSimdA, 0x80_0900_0000n, 64, outPtr) === -1,
    `${label}: portable_memcmp_v128 unmapped returns -1`);
  for (const lane of [0, 1, 7, 15, 4095, 4096, simdLen - 1]) {
    h.writeBytes(vaSimdB + BigInt(lane), Uint8Array.from([0xfe]));
    ok(ex.portable_memcmp_v128(vaSimdA, vaSimdB, simdLen, outPtr) === 0 && pDv.getInt32(outPtr, true) === -1,
      `${label}: portable_memcmp_v128 first-diff lane ${lane} < 0`);
    ok(ex.portable_memcmp_v128(vaSimdB, vaSimdA, simdLen, outPtr) === 0 && pDv.getInt32(outPtr, true) === 1,
      `${label}: portable_memcmp_v128 first-diff lane ${lane} > 0`);
    h.writeBytes(vaSimdB + BigInt(lane), Uint8Array.from([0x2a]));
  }
  ok(ex.portable_memchr_v128(vaSimdA, 0x7e, 0, outPtr) === 0 && pDv.getInt32(outPtr, true) === -1,
    `${label}: portable_memchr_v128 empty == -1`);
  ok(ex.portable_memchr_v128(vaSimdA, 0x7e, simdLen, outPtr) === 0 && pDv.getInt32(outPtr, true) === -1,
    `${label}: portable_memchr_v128 not-found 32 KiB == -1`);
  ok(ex.portable_memchr_v128(0x80_0900_0000n, 0x7e, 64, outPtr) === -1,
    `${label}: portable_memchr_v128 unmapped returns -1`);
  for (const pos of [0, 1, 15, 16, 4095, 4096, 20003, simdLen - 1]) {
    h.writeBytes(vaSimdA + BigInt(pos), Uint8Array.from([0x7e]));
    ok(ex.portable_memchr_v128(vaSimdA, 0x7e, simdLen, outPtr) === 0 && pDv.getInt32(outPtr, true) === pos,
      `${label}: portable_memchr_v128 hit at ${pos}`);
    ok(ex.portable_memchr(vaSimdA, 0x7e, simdLen, outPtr) === 0 && pDv.getInt32(outPtr, true) === pos,
      `${label}: portable_memchr scalar hit at ${pos}`);
    h.writeBytes(vaSimdA + BigInt(pos), Uint8Array.from([0x2a]));
  }
  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const cmpScalar = measure(() => ex.portable_memcmp(vaSimdA, vaSimdB, simdLen, outPtr));
  const cmpV128 = measure(() => ex.portable_memcmp_v128(vaSimdA, vaSimdB, simdLen, outPtr));
  const chrScalar = measure(() => ex.portable_memchr(vaSimdA, 0x7e, simdLen, outPtr));
  const chrV128 = measure(() => ex.portable_memchr_v128(vaSimdA, 0x7e, simdLen, outPtr));
  ex.kwfex_inline_unbind_tlb();

  /* 6. LZ77 match copy (dist=1 RLE, dist>=len non-overlap, 1<dist<len doubling) + CRC-32 IEEE slicing-by-4. */
  const vaLz = 0x80_00c0_0000n;
  const lzBase = h.allocContig(10);
  for (let p = 0; p < 10; p++) h.mapPage(vaLz + BigInt(p) * PAGE_SIZE, lzBase + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0x00 });
  /* 6a. dist == 1 (RLE repeat across 3 pages) */
  h.writeBytes(vaLz, Uint8Array.from([0xa5]));
  ok(ex.portable_lz_match_copy(vaLz + 1n, 1, 12000) === 0 &&
     h.readBytes(vaLz, 12001).every((b) => b === 0xa5),
    `${label}: portable_lz_match_copy dist=1 RLE exact across pages`);
  /* 6b. dist >= len (non-overlapping 8 KiB back-reference) */
  const lzSeed = new Uint8Array(8192);
  for (let i = 0; i < lzSeed.length; i++) lzSeed[i] = (i * 41 + 9) & 0xff;
  h.writeBytes(vaLz, lzSeed);
  ok(ex.portable_lz_match_copy(vaLz + 12288n, 12288, 8192) === 0 &&
     Buffer.compare(h.readBytes(vaLz + 12288n, 8192), lzSeed) === 0,
    `${label}: portable_lz_match_copy dist>=len exact`);
  /* 6c. 1 < dist < len (period-3, period-10, period-257 across multiple pages!) */
  for (const dist of [3, 10, 257]) {
    const pat = new Uint8Array(dist);
    for (let i = 0; i < dist; i++) pat[i] = (i * 53 + 17) & 0xff;
    h.bytes().fill(0, Number(lzBase), Number(lzBase + 10n * PAGE_SIZE));
    h.writeBytes(vaLz, pat);
    const copyLen = 12345;
    const exp = new Uint8Array(dist + copyLen);
    exp.set(pat, 0);
    for (let i = 0; i < copyLen; i++) exp[dist + i] = exp[i];
    ok(ex.portable_lz_match_copy(vaLz + BigInt(dist), dist, copyLen) === 0 &&
       Buffer.compare(h.readBytes(vaLz, dist + copyLen), exp) === 0,
      `${label}: portable_lz_match_copy dist=${dist} len=${copyLen} bit-exact`);
  }
  ok(ex.portable_lz_match_copy(vaSetCow + 16n, 8, 4 * 4096 - 16) === -5 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33),
    `${label}: portable_lz_match_copy COW_RO returns -5 with 0 bytes mutated`);
  ok(ex.portable_lz_match_copy(vaSetCode + 16n, 8, 3 * 4096 - 16) === -6 &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: portable_lz_match_copy code_flag returns -6 with 0 bytes mutated`);

  /* 6d. portable_crc32_ieee: empty, canonical "123456789" == 0xcbf43926, unaligned 32 KiB+13, unmapped -1 */
  ok(ex.portable_crc32_ieee(vaLz, 0, 0x12345678, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0x12345678,
    `${label}: portable_crc32_ieee empty preserves init`);
  const digits = new TextEncoder().encode("123456789");
  h.writeBytes(vaLz, digits);
  ok(ex.portable_crc32_ieee(vaLz, digits.length, 0, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0xcbf43926,
    `${label}: portable_crc32_ieee("123456789") == 0xcbf43926`);
  const crcBuf = new Uint8Array(32781);
  for (let i = 0; i < crcBuf.length; i++) crcBuf[i] = (i * 97 + (i >> 4) * 23 + 1) & 0xff;
  h.writeBytes(vaLz + 13n, crcBuf);
  ok(ex.portable_crc32_ieee(vaLz + 13n, crcBuf.length, 0, outPtr) === 0 && pDv.getUint32(outPtr, true) === crc32Ref(crcBuf),
    `${label}: portable_crc32_ieee 32 KiB+13 unaligned cross-page bit-exact`);
  ok(ex.portable_crc32_ieee(0x80_0900_0000n, 64, 0, outPtr) === -1,
    `${label}: portable_crc32_ieee unmapped returns -1`);
  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const crc32k = measure(() => ex.portable_crc32_ieee(vaLz, 32768, 0, outPtr));
  ex.kwfex_inline_unbind_tlb();

  /* 7. RFC 2083 PNG scanline unfilter (Sub/Up/Average/Paeth, bpp=4, widths 1..256 + page straddle + fail-closed + 256x256 timing). */
  const vaPngImg = 0x80_00d0_0000n, vaPngFilt = 0x80_00e0_0000n, vaPngStr = 0x80_00f0_0000n;
  const pngBase = h.allocContig(64), filtBase = h.allocContig(1), strBase = h.allocContig(4);
  for (let p = 0; p < 64; p++) h.mapPage(vaPngImg + BigInt(p) * PAGE_SIZE, pngBase + BigInt(p) * PAGE_SIZE, { write: true });
  h.mapPage(vaPngFilt, filtBase, { write: true });
  for (let p = 0; p < 4; p++) h.mapPage(vaPngStr + BigInt(p) * PAGE_SIZE, strBase + BigInt(p) * PAGE_SIZE, { write: true });

  for (const w of [1, 3, 5, 15, 64, 256]) {
    const rb = w * 4;
    const rows = w === 256 ? 256 : 10;
    const imgBuf = new Uint8Array(rb * rows);
    for (let i = 0; i < imgBuf.length; i++) imgBuf[i] = (i * 31 + (i >> 3) * 13 + 7) & 0xff;
    const fltBuf = new Uint8Array(rows);
    for (let y = 0; y < rows; y++) fltBuf[y] = y % 5; /* None, Sub, Up, Average, Paeth */
    const expPng = pngUnfilterImageRef(imgBuf, fltBuf, rb, rows);
    h.writeBytes(vaPngImg, imgBuf);
    h.writeBytes(vaPngFilt, fltBuf);
    ok(ex.portable_png_unfilter_image(vaPngImg, vaPngFilt, rb, rows) === 0 &&
       Buffer.compare(h.readBytes(vaPngImg, imgBuf.length), expPng) === 0,
      `${label}: PNG unfilter w=${w} rows=${rows} all 5 filters bit-exact`);
  }
  /* Page-straddling scanline starting at +4094 (mid-pixel 4 KiB split across all 4 filters!) */
  for (let f = 1; f <= 4; f++) {
    const rb = 60, rows = 3;
    const imgBuf = new Uint8Array(rb * rows);
    for (let i = 0; i < imgBuf.length; i++) imgBuf[i] = (i * 59 + f * 17) & 0xff;
    const fltBuf = Uint8Array.from([f, f, f]);
    const expStr = pngUnfilterImageRef(imgBuf, fltBuf, rb, rows);
    h.writeBytes(vaPngStr + 4094n, imgBuf);
    h.writeBytes(vaPngFilt, fltBuf);
    ok(ex.portable_png_unfilter_image(vaPngStr + 4094n, vaPngFilt, rb, rows) === 0 &&
       Buffer.compare(h.readBytes(vaPngStr + 4094n, imgBuf.length), expStr) === 0,
      `${label}: PNG unfilter page-straddle +4094 filter=${f} bit-exact`);
  }
  /* Fail-closed checks: COW_RO=-5, code_flag=-6, unmapped=-1, invalid filter byte -> -3 (0 bytes mutated!) */
  ok(ex.portable_png_unfilter_image(vaSetCow, vaPngFilt, 1024, 16) === -5 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33),
    `${label}: PNG unfilter COW_RO returns -5 with 0 bytes mutated`);
  ok(ex.portable_png_unfilter_image(vaSetCode, vaPngFilt, 1024, 12) === -6 &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: PNG unfilter code_flag returns -6 with 0 bytes mutated`);
  ok(ex.portable_png_unfilter_image(0x80_0900_0000n, vaPngFilt, 64, 2) === -1,
    `${label}: PNG unfilter unmapped returns -1`);
  h.writeBytes(vaPngImg, new Uint8Array(256).fill(0x21));
  h.writeBytes(vaPngFilt, Uint8Array.from([0, 9]));
  ok(ex.portable_png_unfilter_image(vaPngImg, vaPngFilt, 128, 2) === -3 &&
     h.readBytes(vaPngImg, 256).every((b) => b === 0x21),
    `${label}: PNG unfilter invalid filter byte=9 returns -3 with 0 bytes mutated`);

  /* 256x256 RGBA Up-filter mock-TLB timing: SIMD128 (i8x16.add) vs scalar */
  const upFlt = new Uint8Array(256).fill(2);
  upFlt[0] = 0;
  h.writeBytes(vaPngFilt, upFlt);
  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const pngUpSimd = measure(() => ex.portable_png_unfilter_image(vaPngImg, vaPngFilt, 1024, 256), 15, 60);
  const pngUpScalar = measure(() => {
    for (let y = 1; y < 256; y++) {
      const r = vaPngImg + BigInt(y * 1024);
      ex.portable_png_unfilter_up_scalar(r, r - 1024n, 1024);
    }
  }, 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 8. BT.601 YCbCr -> RGBA (page-straddle + widths 1..256 + fail-closed + 256x256 timing). */
  const vaY = 0x80_0100_0000n, vaCb = 0x80_0110_0000n, vaCr = 0x80_0120_0000n, vaRgba = 0x80_0130_0000n, vaMipDst = 0x80_0140_0000n;
  const yBase = h.allocContig(16), cbPlaneBase = h.allocContig(16), crPlaneBase = h.allocContig(16), rgBase = h.allocContig(64), mdBase = h.allocContig(16);
  for (let p = 0; p < 16; p++) {
    h.mapPage(vaY + BigInt(p) * PAGE_SIZE, yBase + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaCb + BigInt(p) * PAGE_SIZE, cbPlaneBase + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaCr + BigInt(p) * PAGE_SIZE, crPlaneBase + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaMipDst + BigInt(p) * PAGE_SIZE, mdBase + BigInt(p) * PAGE_SIZE, { write: true });
  }
  for (let p = 0; p < 64; p++) h.mapPage(vaRgba + BigInt(p) * PAGE_SIZE, rgBase + BigInt(p) * PAGE_SIZE, { write: true });

  const fullCnt = 256 * 256;
  const yFull = new Uint8Array(fullCnt), cbFull = new Uint8Array(fullCnt), crFull = new Uint8Array(fullCnt);
  for (let i = 0; i < fullCnt; i++) {
    yFull[i] = (i * 29 + (i >> 8) * 11) & 0xff;
    cbFull[i] = (i * 43 + 17) & 0xff;
    crFull[i] = (i * 61 + 53) & 0xff;
  }
  h.writeBytes(vaY, yFull);
  h.writeBytes(vaCb, cbFull);
  h.writeBytes(vaCr, crFull);
  for (const w of [1, 3, 5, 15, 64, 256]) {
    const cnt = w === 256 ? fullCnt : w;
    const exp = ycbcrToRgbaRef(yFull.subarray(0, cnt), cbFull.subarray(0, cnt), crFull.subarray(0, cnt));
    ok(ex.portable_ycbcr_to_rgba(vaRgba, vaY, vaCb, vaCr, cnt) === 0 &&
       Buffer.compare(h.readBytes(vaRgba, cnt * 4), exp) === 0,
      `${label}: YCbCr->RGBA SIMD128 cnt=${cnt} bit-exact`);
  }
  /* Mid-pixel page-straddle check (+4094 on dst, +4095 on Y/Cb/Cr) */
  const strCnt = 19;
  const expYStr = ycbcrToRgbaRef(yFull.subarray(0, strCnt), cbFull.subarray(0, strCnt), crFull.subarray(0, strCnt));
  h.writeBytes(vaY + 4095n, yFull.subarray(0, strCnt));
  h.writeBytes(vaCb + 4095n, cbFull.subarray(0, strCnt));
  h.writeBytes(vaCr + 4095n, crFull.subarray(0, strCnt));
  ok(ex.portable_ycbcr_to_rgba(vaRgba + 4094n, vaY + 4095n, vaCb + 4095n, vaCr + 4095n, strCnt) === 0 &&
     Buffer.compare(h.readBytes(vaRgba + 4094n, strCnt * 4), expYStr) === 0,
    `${label}: YCbCr->RGBA page-straddle +4094/+4095 bit-exact`);
  ok(ex.portable_ycbcr_to_rgba(vaSetCow, vaY, vaCb, vaCr, 4 * 1024) === -5 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33),
    `${label}: YCbCr->RGBA COW_RO returns -5 with 0 bytes mutated`);
  ok(ex.portable_ycbcr_to_rgba(vaSetCode, vaY, vaCb, vaCr, 3 * 1024) === -6 &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: YCbCr->RGBA code_flag returns -6 with 0 bytes mutated`);
  ok(ex.portable_ycbcr_to_rgba(vaRgba, 0x80_0900_0000n, vaCb, vaCr, 16) === -1,
    `${label}: YCbCr->RGBA unmapped returns -1`);

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const yuvScalar = measure(() => ex.portable_ycbcr_to_rgba_scalar(vaRgba, vaY, vaCb, vaCr, fullCnt), 15, 60);
  const yuvV128 = measure(() => ex.portable_ycbcr_to_rgba(vaRgba, vaY, vaCb, vaCr, fullCnt), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 9. 2x2 Box-Filter RGBA mipmap downsampler (page_slice_rw3_span + wasm_u8x16_avgr). */
  for (const [sw, sh] of [[1, 1], [3, 3], [5, 5], [15, 15], [64, 64], [256, 256]]) {
    const srcImg = new Uint8Array(sw * sh * 4);
    for (let i = 0; i < srcImg.length; i++) srcImg[i] = (i * 47 + (i >> 2) * 19 + 3) & 0xff;
    h.writeBytes(vaPngImg, srcImg);
    const dw = sw >> 1, dh = sh >> 1;
    const expMip = boxDownsample2x2Ref(srcImg, sw, sh);
    ok(ex.portable_box_downsample_2x2_rgba(vaMipDst, vaPngImg, sw, sh) === 0 &&
       (dw === 0 || Buffer.compare(h.readBytes(vaMipDst, expMip.length), expMip) === 0),
      `${label}: box_downsample_2x2 ${sw}x${sh}->${dw}x${dh} SIMD128 bit-exact`);
  }
  /* Page-straddle check on dst (+4094) and src (+4093) */
  const strSrc = new Uint8Array(10 * 4 * 4);
  for (let i = 0; i < strSrc.length; i++) strSrc[i] = (i * 83 + 21) & 0xff;
  h.writeBytes(vaPngStr + 4093n, strSrc);
  const expMipStr = boxDownsample2x2Ref(strSrc, 10, 4);
  ok(ex.portable_box_downsample_2x2_rgba(vaMipDst + 4094n, vaPngStr + 4093n, 10, 4) === 0 &&
     Buffer.compare(h.readBytes(vaMipDst + 4094n, expMipStr.length), expMipStr) === 0,
    `${label}: box_downsample_2x2 page-straddle +4094/+4093 bit-exact`);
  ok(ex.portable_box_downsample_2x2_rgba(vaSetCow, vaPngImg, 128, 128) === -5 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33),
    `${label}: box_downsample_2x2 COW_RO returns -5 with 0 bytes mutated`);
  ok(ex.portable_box_downsample_2x2_rgba(vaSetCode, vaPngImg, 128, 128) === -6 &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: box_downsample_2x2 code_flag returns -6 with 0 bytes mutated`);
  ok(ex.portable_box_downsample_2x2_rgba(vaMipDst, 0x80_0900_0000n, 16, 16) === -1,
    `${label}: box_downsample_2x2 unmapped returns -1`);

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const mipScalar = measure(() => ex.portable_box_downsample_2x2_rgba_scalar(vaMipDst, vaPngImg, 256, 256), 15, 60);
  const mipV128 = measure(() => ex.portable_box_downsample_2x2_rgba(vaMipDst, vaPngImg, 256, 256), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 10. Out-of-place PNG Sub/Average/Paeth + same-physical-alias reject + SIMD128 Adler-32. */
  const vaPngOut = 0x80_0150_0000n, vaPngIn = 0x80_0160_0000n;
  const pngOutBase = h.allocContig(16), pngInBase = h.allocContig(16);
  for (let p = 0; p < 16; p++) {
    h.mapPage(vaPngOut + BigInt(p) * PAGE_SIZE, pngOutBase + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaPngIn + BigInt(p) * PAGE_SIZE, pngInBase + BigInt(p) * PAGE_SIZE, { write: true });
  }
  for (const w of [1, 3, 5, 15, 64, 256]) {
    const rb = w * 4;
    const rowCur = new Uint8Array(rb), rowPrev = new Uint8Array(rb);
    for (let i = 0; i < rb; i++) { rowCur[i] = (i * 37 + 19) & 0xff; rowPrev[i] = (i * 71 + 5) & 0xff; }
    h.writeBytes(vaPngIn, rowCur);
    h.writeBytes(vaPngFilt, rowPrev);
    const subExp = pngUnfilterImageRef(rowCur, Uint8Array.from([1]), rb, 1);
    const avgExp = pngUnfilterImageRef(new Uint8Array([...rowPrev, ...rowCur]), Uint8Array.from([0, 3]), rb, 2).subarray(rb);
    const paethExp = pngUnfilterImageRef(new Uint8Array([...rowPrev, ...rowCur]), Uint8Array.from([0, 4]), rb, 2).subarray(rb);
    ok(ex.portable_png_sub_rgba_guestva(vaPngOut, vaPngIn, rb) === 0 &&
       Buffer.compare(h.readBytes(vaPngOut, rb), subExp) === 0,
      `${label}: PNG out-of-place Sub w=${w} bit-exact`);
    ok(ex.portable_png_avg_rgba_guestva(vaPngOut, vaPngIn, vaPngFilt, rb) === 0 &&
       Buffer.compare(h.readBytes(vaPngOut, rb), avgExp) === 0,
      `${label}: PNG out-of-place Average w=${w} bit-exact`);
    ok(ex.portable_png_paeth_rgba_guestva(vaPngOut, vaPngIn, vaPngFilt, rb) === 0 &&
       Buffer.compare(h.readBytes(vaPngOut, rb), paethExp) === 0,
      `${label}: PNG out-of-place Paeth w=${w} bit-exact`);
    /* Read-read alias (src == prev) allowed on Average & Paeth! */
    const avgAliasExp = pngUnfilterImageRef(new Uint8Array([...rowCur, ...rowCur]), Uint8Array.from([0, 3]), rb, 2).subarray(rb);
    ok(ex.portable_png_avg_rgba_guestva(vaPngOut, vaPngIn, vaPngIn, rb) === 0 &&
       Buffer.compare(h.readBytes(vaPngOut, rb), avgAliasExp) === 0,
      `${label}: PNG Average src==prev alias allowed w=${w}`);
  }
  /* Same-physical-alias rejection (hits=0, misses>0, 0 bytes mutated!) */
  const aliasSeed = new Uint8Array(256).fill(0x55);
  h.writeBytes(vaPngOut, aliasSeed);
  for (const [nm, fn] of [
    ["Sub", () => ex.portable_png_sub_rgba_guestva(vaPngOut + 4n, vaPngOut, 64)],
    ["Avg", () => ex.portable_png_avg_rgba_guestva(vaPngOut + 4n, vaPngOut, vaPngIn, 64)],
    ["Paeth", () => ex.portable_png_paeth_rgba_guestva(vaPngOut + 4n, vaPngOut, vaPngIn, 64)],
  ]) {
    ex.kwfex_inline_reset_stats();
    ok(fn() === -3 &&
       Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
       Number(ex.kwfex_inline_stats(PS_M)) > 0 &&
       h.readBytes(vaPngOut, 256).every((b) => b === 0x55),
      `${label}: PNG ${nm} same-physical-alias rejected (hits=0, misses>0, 0 mutated)`);
  }
  ok(ex.portable_png_sub_rgba_guestva(vaSetCow, vaPngIn, 4 * 4096) === -5 &&
     ex.portable_png_avg_rgba_guestva(vaSetCode, vaPngIn, vaPngFilt, 3 * 4096) === -6 &&
     ex.portable_png_paeth_rgba_guestva(vaSetCow, vaPngIn, vaPngFilt, 4 * 4096) === -5 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: PNG Sub/Avg/Paeth COW_RO/code_flag fail-closed (0 bytes mutated)`);

  /* 10b. SIMD128 Adler-32: empty, Wikipedia, lengths 1..65, 24K & 40K all-0xff overflow stress, 32K timing */
  ok(ex.portable_adler32_v128_guestva(vaPngIn, 0, outPtr) === 0 && pDv.getUint32(outPtr, true) === 1,
    `${label}: adler32_v128 empty == 1`);
  h.writeBytes(vaPngIn, wiki);
  ok(ex.portable_adler32_v128_guestva(vaPngIn, wiki.length, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0x11e60398,
    `${label}: adler32_v128("Wikipedia") == 0x11e60398`);
  const adlBytes = new Uint8Array(65);
  for (let i = 0; i < adlBytes.length; i++) adlBytes[i] = (i * 43 + 9) & 0xff;
  h.writeBytes(vaPngIn, adlBytes);
  for (let l = 1; l <= 65; l++) {
    ok(ex.portable_adler32_v128_guestva(vaPngIn, l, outPtr) === 0 &&
       pDv.getUint32(outPtr, true) === adler32Ref(adlBytes.subarray(0, l)),
      `${label}: adler32_v128 len=${l} exact`);
  }
  const adlMaxStress = new Uint8Array(10 * 4096).fill(0xff);
  h.writeBytes(vaPngIn, adlMaxStress);
  ok(ex.portable_adler32_v128_guestva(vaPngIn, adlMaxStress.length, outPtr) === 0 &&
     pDv.getUint32(outPtr, true) === adler32Ref(adlMaxStress),
    `${label}: adler32_v128 40 KiB all-0xff overflow stress exact`);
  ok(ex.portable_adler32_v128_guestva(vaAd2, randBuf.length, outPtr) === 0 &&
     pDv.getUint32(outPtr, true) === adler32Ref(randBuf),
    `${label}: adler32_v128 40 KiB pseudo-random exact`);
  ok(ex.portable_adler32_v128_guestva(0x80_0900_0000n, 64, outPtr) === -1,
    `${label}: adler32_v128 unmapped returns -1`);

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const adlScalar = measure(() => ex.portable_adler32(vaAd2, 32768, outPtr), 15, 60);
  const adlV128 = measure(() => ex.portable_adler32_v128_guestva(vaAd2, 32768, outPtr), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 11. PCM Audio Pipeline (i16->f32, f32 mix->sat i16) & Branchless ASCII tolower (SIMD128). */
  const vaPcmI16 = 0x80_0170_0000n, vaPcmF32A = 0x80_0180_0000n, vaPcmF32B = 0x80_0190_0000n, vaPcmOutI16 = 0x80_01a0_0000n;
  const vaTxtSrc = 0x80_01b0_0000n, vaTxtDst = 0x80_01c0_0000n;
  const pI16Base = h.allocContig(8), pFA = h.allocContig(16), pFB = h.allocContig(16), pOI16 = h.allocContig(8);
  const txtSBase = h.allocContig(8), txtDBase = h.allocContig(8);
  for (let p = 0; p < 8; p++) {
    h.mapPage(vaPcmI16 + BigInt(p) * PAGE_SIZE, pI16Base + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaPcmOutI16 + BigInt(p) * PAGE_SIZE, pOI16 + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaTxtSrc + BigInt(p) * PAGE_SIZE, txtSBase + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaTxtDst + BigInt(p) * PAGE_SIZE, txtDBase + BigInt(p) * PAGE_SIZE, { write: true });
  }
  for (let p = 0; p < 16; p++) {
    h.mapPage(vaPcmF32A + BigInt(p) * PAGE_SIZE, pFA + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaPcmF32B + BigInt(p) * PAGE_SIZE, pFB + BigInt(p) * PAGE_SIZE, { write: true });
  }

  /* 11a. portable_pcm_i16_to_f32_v128_guestva (exact IEEE-754 parity vs scalar & JS ref) */
  const nSmp = 16384;
  const pcmI16 = new Int16Array(nSmp);
  pcmI16[0] = -32768; pcmI16[1] = -1; pcmI16[2] = 0; pcmI16[3] = 1; pcmI16[4] = 32767;
  for (let i = 5; i < nSmp; i++) pcmI16[i] = ((i * 25173 + 13849) & 0xffff) - 32768;
  const pcmF32Exp = new Float32Array(nSmp);
  for (let i = 0; i < nSmp; i++) pcmF32Exp[i] = Math.fround(pcmI16[i] * (1.0 / 32768.0));
  h.writeBytes(vaPcmI16, new Uint8Array(pcmI16.buffer));
  for (const cnt of [1, 7, 8, 15, nSmp]) {
    ok(ex.portable_pcm_i16_to_f32_v128_guestva(vaPcmF32A, vaPcmI16, cnt) === 0 &&
       Buffer.compare(h.readBytes(vaPcmF32A, cnt * 4), new Uint8Array(pcmF32Exp.buffer, 0, cnt * 4)) === 0,
      `${label}: pcm_i16_to_f32_v128 cnt=${cnt} bit-exact IEEE-754`);
  }
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_pcm_i16_to_f32_v128_guestva(vaPcmI16 + 4n, vaPcmI16, 64) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: pcm_i16_to_f32_v128 alias rejected (hits=0, misses>0)`);
  ok(ex.portable_pcm_i16_to_f32_v128_guestva(vaSetCow, vaPcmI16, 4 * 1024) === -5 &&
     ex.portable_pcm_i16_to_f32_v128_guestva(vaSetCode, vaPcmI16, 3 * 1024) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: pcm_i16_to_f32_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  /* 11b. portable_pcm_f32_mix_i16_v128_guestva (incl. clip, NaN->0, +/-Inf, read-read alias) */
  const mixA = new Float32Array(nSmp), mixB = new Float32Array(nSmp);
  for (let i = 0; i < nSmp; i++) {
    mixA[i] = pcmF32Exp[i];
    mixB[i] = Math.fround(((i % 17) - 8) * 0.25);
  }
  mixA[0] = -2.5; mixB[0] = -1.0; /* clip to -32768 */
  mixA[1] = 2.5;  mixB[1] = 1.0;  /* clip to 32767 */
  mixA[2] = NaN;  mixB[2] = 0.5;  /* NaN -> 0 */
  mixA[3] = Infinity; mixB[3] = 0.0; /* +Inf -> 32767 */
  mixA[4] = -Infinity; mixB[4] = 0.0; /* -Inf -> -32768 */
  h.writeBytes(vaPcmF32A, new Uint8Array(mixA.buffer));
  h.writeBytes(vaPcmF32B, new Uint8Array(mixB.buffer));
  const gaVal = Math.fround(0.75), gbVal = Math.fround(0.5);
  for (const cnt of [1, 7, 8, 15, nSmp]) {
    ok(ex.portable_pcm_f32_mix_i16_scalar_guestva(vaPcmOutI16, vaPcmF32A, vaPcmF32B, cnt, gaVal, gbVal) === 0,
      `${label}: pcm_mix scalar cnt=${cnt} ok`);
    const scalarMixBytes = h.readBytes(vaPcmOutI16, cnt * 2);
    ok(ex.portable_pcm_f32_mix_i16_v128_guestva(vaPcmOutI16, vaPcmF32A, vaPcmF32B, cnt, gaVal, gbVal) === 0 &&
       Buffer.compare(h.readBytes(vaPcmOutI16, cnt * 2), scalarMixBytes) === 0,
      `${label}: pcm_mix v128 cnt=${cnt} bit-exact vs scalar (incl. NaN/Inf/clip)`);
  }
  ok(ex.portable_pcm_f32_mix_i16_v128_guestva(vaPcmOutI16, vaPcmF32A, vaPcmF32A, 128, gaVal, gbVal) === 0,
    `${label}: pcm_mix read-read alias (a==b) allowed`);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_pcm_f32_mix_i16_v128_guestva(vaPcmF32A + 4n, vaPcmF32A, vaPcmF32B, 64, gaVal, gbVal) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: pcm_mix dst-vs-src alias rejected (hits=0, misses>0)`);
  ok(ex.portable_pcm_f32_mix_i16_v128_guestva(vaSetCow, vaPcmF32A, vaPcmF32B, 8 * 1024, gaVal, gbVal) === -5 &&
     ex.portable_pcm_f32_mix_i16_v128_guestva(vaSetCode, vaPcmF32A, vaPcmF32B, 6 * 1024, gaVal, gbVal) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: pcm_mix COW_RO/code_flag fail-closed (0 mutated)`);

  /* 11c. portable_ascii_tolower_v128_guestva (all 256 byte values + 32 KiB UTF-8/mixed parity + alias) */
  const txtLen = 32768;
  const txtSrc = new Uint8Array(txtLen);
  const txtExp = new Uint8Array(txtLen);
  for (let i = 0; i < txtLen; i++) {
    const ch = i & 0xff;
    txtSrc[i] = ch;
    txtExp[i] = (ch >= 65 && ch <= 90) ? (ch | 0x20) : ch;
  }
  h.writeBytes(vaTxtSrc, txtSrc);
  for (const len of [1, 15, 16, 63, 64, txtLen]) {
    ok(ex.portable_ascii_tolower_v128_guestva(vaTxtDst, vaTxtSrc, len) === 0 &&
       Buffer.compare(h.readBytes(vaTxtDst, len), txtExp.subarray(0, len)) === 0,
      `${label}: ascii_tolower_v128 len=${len} bit-exact (preserves 0x80..0xff)`);
  }
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_ascii_tolower_v128_guestva(vaTxtDst + 4n, vaTxtDst, 64) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: ascii_tolower_v128 alias rejected (hits=0, misses>0)`);
  ok(ex.portable_ascii_tolower_v128_guestva(vaSetCow, vaTxtSrc, 4 * 4096) === -5 &&
     ex.portable_ascii_tolower_v128_guestva(vaSetCode, vaTxtSrc, 3 * 4096) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: ascii_tolower_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const pcmCvtScalar = measure(() => ex.portable_pcm_i16_to_f32_scalar_guestva(vaPcmF32A, vaPcmI16, nSmp), 15, 60);
  const pcmCvtV128 = measure(() => ex.portable_pcm_i16_to_f32_v128_guestva(vaPcmF32A, vaPcmI16, nSmp), 15, 60);
  const pcmMixScalar = measure(() => ex.portable_pcm_f32_mix_i16_scalar_guestva(vaPcmOutI16, vaPcmF32A, vaPcmF32B, nSmp, gaVal, gbVal), 15, 60);
  const pcmMixV128 = measure(() => ex.portable_pcm_f32_mix_i16_v128_guestva(vaPcmOutI16, vaPcmF32A, vaPcmF32B, nSmp, gaVal, gbVal), 15, 60);
  const tolScalar = measure(() => ex.portable_ascii_tolower_scalar_guestva(vaTxtDst, vaTxtSrc, txtLen), 15, 60);
  const tolV128 = measure(() => ex.portable_ascii_tolower_v128_guestva(vaTxtDst, vaTxtSrc, txtLen), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 12. RFC 3629 UTF-8 Validator (SIMD128 ASCII fast-path) & 64 B/iter memset32. */
  const vaMset32 = 0x80_01d0_0000n, vaUtfStr = 0x80_01e0_0000n;
  const ms32Base = h.allocContig(16), utfStrBase = h.allocContig(4);
  for (let p = 0; p < 16; p++) h.mapPage(vaMset32 + BigInt(p) * PAGE_SIZE, ms32Base + BigInt(p) * PAGE_SIZE, { write: true });
  for (let p = 0; p < 4; p++) h.mapPage(vaUtfStr + BigInt(p) * PAGE_SIZE, utfStrBase + BigInt(p) * PAGE_SIZE, { write: true });

  /* 12a. UTF-8 valid vectors (empty, 32K pure ASCII, mixed 2/3/4-byte, page-straddling 2/3/4-byte) */
  ok(ex.portable_utf8_validate_v128_guestva(vaTxtSrc, 0, outPtr) === 0 && pDv.getInt32(outPtr, true) === 1,
    `${label}: utf8 empty valid`);
  const asciiBuf = new Uint8Array(txtLen);
  for (let i = 0; i < txtLen; i++) asciiBuf[i] = 32 + (i % 95);
  h.writeBytes(vaTxtSrc, asciiBuf);
  ok(ex.portable_utf8_validate_v128_guestva(vaTxtSrc, txtLen, outPtr) === 0 && pDv.getInt32(outPtr, true) === 1,
    `${label}: utf8 32 KiB pure ASCII valid`);
  const utfMixed = new TextEncoder().encode("Hello café 你好世界 🚀😀 — U+D7FF:\uD7FF U+E000:\uE000 U+10FFFF:\u{10FFFF}");
  h.writeBytes(vaUtfStr + 4095n, utfMixed);
  ok(ex.portable_utf8_validate_v128_guestva(vaUtfStr + 4095n, utfMixed.length, outPtr) === 0 && pDv.getInt32(outPtr, true) === 1,
    `${label}: utf8 mixed multibyte valid`);
  for (const [nm, seq, expValid] of [
    ["2B_split_valid",   [0xc3, 0xa9], 1],             /* é (U+00E9) */
    ["3B_split_valid",   [0xe4, 0xb8, 0xad], 1],       /* 中 (U+4E2D) */
    ["4B_split_valid",   [0xf0, 0x9f, 0x9a, 0x80], 1], /* 🚀 (U+1F680) */
    ["overlong_2B",      [0xc0, 0x80], 0],
    ["overlong_2B_c1",   [0xc1, 0xbf], 0],
    ["overlong_3B",      [0xe0, 0x9f, 0xbf], 0],
    ["surrogate_d800",   [0xed, 0xa0, 0x80], 0],
    ["surrogate_dfff",   [0xed, 0xbf, 0xbf], 0],
    ["overlong_4B",      [0xf0, 0x8f, 0xbf, 0xbf], 0],
    ["above_10ffff",     [0xf4, 0x90, 0x80, 0x80], 0],
    ["invalid_f5",       [0xf5, 0x80, 0x80, 0x80], 0],
    ["lone_cont",        [0x80], 0],
    ["truncated_3B",     [0xe4, 0xb8], 0],
    ["truncated_4B",     [0xf0, 0x9f, 0x9a], 0],
  ]) {
    const u = Uint8Array.from(seq);
    h.writeBytes(vaUtfStr + 4095n, u); /* splits right across 4 KiB page boundary! */
    ok(ex.portable_utf8_validate_v128_guestva(vaUtfStr + 4095n, u.length, outPtr) === 0 &&
       pDv.getInt32(outPtr, true) === expValid,
      `${label}: utf8_v128 page-split ${nm} == ${expValid}`);
    ok(ex.portable_utf8_validate_scalar_guestva(vaUtfStr + 4095n, u.length, outPtr) === 0 &&
       pDv.getInt32(outPtr, true) === expValid,
      `${label}: utf8_scalar page-split ${nm} == ${expValid}`);
  }
  ok(ex.portable_utf8_validate_v128_guestva(0x80_0900_0000n, 64, outPtr) === -1,
    `${label}: utf8_v128 unmapped returns -1`);

  /* 12b. portable_memset32_v128_guestva (aligned 64K, mid-word page-split +4094, COW_RO/code_flag) */
  const msVal = 0x11223344;
  const msExp = new Uint8Array(16384 * 4);
  const msExpDv = new DataView(msExp.buffer);
  for (let i = 0; i < 16384; i++) msExpDv.setUint32(i * 4, msVal, true);
  ok(ex.portable_memset32_v128_guestva(vaMset32, msVal, 16384) === 0 &&
     Buffer.compare(h.readBytes(vaMset32, 16384 * 4), msExp) === 0,
    `${label}: memset32_v128 64 KiB aligned bit-exact`);
  ok(ex.portable_memset32_v128_guestva(vaUtfStr + 4094n, msVal, 33) === 0 &&
     Buffer.compare(h.readBytes(vaUtfStr + 4094n, 33 * 4), msExp.subarray(0, 33 * 4)) === 0,
    `${label}: memset32_v128 mid-word page-split +4094 bit-exact`);
  ok(ex.portable_memset32_v128_guestva(vaSetCow, msVal, 4 * 1024) === -5 &&
     ex.portable_memset32_v128_guestva(vaSetCode, msVal, 3 * 1024) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: memset32_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const utfScalar = measure(() => ex.portable_utf8_validate_scalar_guestva(vaTxtSrc, txtLen, outPtr), 15, 60);
  const utfV128 = measure(() => ex.portable_utf8_validate_v128_guestva(vaTxtSrc, txtLen, outPtr), 15, 60);
  const ms32Scalar = measure(() => ex.portable_memset32_scalar_guestva(vaMset32, msVal, 16384), 15, 60);
  const ms32V128 = measure(() => ex.portable_memset32_v128_guestva(vaMset32, msVal, 16384), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 13. SIMD128 i8x16.swizzle Hex & Base64 encoders (0..65, 32 KiB, COW_RO/code_flag, alias). */
  const encSrc = new Uint8Array(txtLen);
  for (let i = 0; i < txtLen; i++) encSrc[i] = (i * 53 + (i >> 3) * 11 + 7) & 0xff;
  h.writeBytes(vaTxtSrc, encSrc);
  const hexExpFull = Buffer.from(Buffer.from(encSrc).toString("hex"), "ascii");
  for (const len of [0, 1, 15, 16, 17, 32, 65, txtLen]) {
    ok(ex.portable_hex_encode_v128_guestva(vaMset32, vaTxtSrc, len) === 0 &&
       Buffer.compare(h.readBytes(vaMset32, len * 2), hexExpFull.subarray(0, len * 2)) === 0,
      `${label}: hex_encode_v128 len=${len} bit-exact`);
  }
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_hex_encode_v128_guestva(vaMset32 + 4n, vaMset32, 64) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: hex_encode_v128 alias rejected (hits=0, misses>0)`);
  ok(ex.portable_hex_encode_v128_guestva(vaSetCow, vaTxtSrc, 2 * 4096) === -5 &&
     ex.portable_hex_encode_v128_guestva(vaSetCode, vaTxtSrc, 3 * 2048) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: hex_encode_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  for (const len of [0, 1, 2, 3, 4, 11, 12, 13, 15, 16, 24, 65, txtLen]) {
    const b64Exp = Buffer.from(Buffer.from(encSrc.subarray(0, len)).toString("base64"), "ascii");
    ok(ex.portable_base64_encode_v128_guestva(vaMset32, vaTxtSrc, len) === 0 &&
       Buffer.compare(h.readBytes(vaMset32, b64Exp.length), b64Exp) === 0,
      `${label}: base64_encode_v128 len=${len} bit-exact`);
  }
  const manBytes = new TextEncoder().encode("Man");
  h.writeBytes(vaUtfStr + 4095n, manBytes);
  ok(ex.portable_base64_encode_v128_guestva(vaMset32, vaUtfStr + 4095n, 3) === 0 &&
     new TextDecoder().decode(h.readBytes(vaMset32, 4)) === "TWFu",
    `${label}: base64_encode_v128 page-split "Man" == "TWFu"`);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_base64_encode_v128_guestva(vaMset32 + 4n, vaMset32, 64) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: base64_encode_v128 alias rejected (hits=0, misses>0)`);
  ok(ex.portable_base64_encode_v128_guestva(vaSetCow, vaTxtSrc, 3 * 4096) === -5 &&
     ex.portable_base64_encode_v128_guestva(vaSetCode, vaTxtSrc, 9 * 1024) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: base64_encode_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const hexScalar = measure(() => ex.portable_hex_encode_scalar_guestva(vaMset32, vaTxtSrc, txtLen), 15, 60);
  const hexV128 = measure(() => ex.portable_hex_encode_v128_guestva(vaMset32, vaTxtSrc, txtLen), 15, 60);
  const b64Scalar = measure(() => ex.portable_base64_encode_scalar_guestva(vaMset32, vaTxtSrc, txtLen), 15, 60);
  const b64V128 = measure(() => ex.portable_base64_encode_v128_guestva(vaMset32, vaTxtSrc, txtLen), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 14. Strict RFC 4648 Base64 Decoder (i8x16.swizzle) & SIMD128 JSON Structural Scanner. */
  for (const len of [0, 1, 2, 3, 4, 11, 12, 13, 15, 16, 24, 65, txtLen]) {
    const srcSlice = encSrc.subarray(0, len);
    const b64Bytes = Buffer.from(Buffer.from(srcSlice).toString("base64"), "ascii");
    h.writeBytes(vaMset32, b64Bytes);
    ok(ex.portable_base64_decode_v128_guestva(vaTxtDst, vaMset32, b64Bytes.length, outPtr) === 0 &&
       pDv.getInt32(outPtr, true) === len &&
       Buffer.compare(h.readBytes(vaTxtDst, len), srcSlice) === 0,
      `${label}: base64_decode_v128 round-trip len=${len} bit-exact`);
  }
  h.writeBytes(vaUtfStr + 4095n, new TextEncoder().encode("TWFu"));
  ok(ex.portable_base64_decode_v128_guestva(vaTxtDst, vaUtfStr + 4095n, 4, outPtr) === 0 &&
     pDv.getInt32(outPtr, true) === 3 &&
     new TextDecoder().decode(h.readBytes(vaTxtDst, 3)) === "Man",
    `${label}: base64_decode_v128 page-split "TWFu" == "Man"`);
  for (const [nm, bad] of [
    ["bad_len", "abc"],
    ["bad_char", "TWF$"],
    ["interior_pad", "TW=u"],
    ["bad_pad_order", "T=Fu"],
    ["nonzero_pad2", "TB=="],
    ["nonzero_pad1", "TWF="],
    ["bad_char_vec", "TWFuTWFuTWFuTWFuTWF$TWFu"],
    ["bad_char_simd0", "TWF$TWFuTWFuTWFuTWFu"],
  ]) {
    const bb = new TextEncoder().encode(bad);
    h.writeBytes(vaMset32, bb);
    ok(ex.portable_base64_decode_v128_guestva(vaTxtDst, vaMset32, bb.length, outPtr) === -2 &&
       ex.portable_base64_decode_scalar_guestva(vaTxtDst, vaMset32, bb.length, outPtr) === -2,
      `${label}: base64_decode rejects ${nm} with -2`);
  }
  const b64Full = Buffer.from(Buffer.from(encSrc).toString("base64"), "ascii");
  h.writeBytes(vaMset32, b64Full);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_base64_decode_v128_guestva(vaMset32 + 4n, vaMset32, 64, outPtr) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: base64_decode_v128 alias rejected (hits=0, misses>0)`);
  ok(ex.portable_base64_decode_v128_guestva(vaSetCow, vaMset32, 22000, outPtr) === -5 &&
     ex.portable_base64_decode_v128_guestva(vaSetCode, vaMset32, 16384, outPtr) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: base64_decode_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  /* 14b. JSON structural scanner parity (empty, 32 KiB realistic payload, page-split, unmapped) */
  const jsonChunk = '{"id":42,"msg":"hi \\"world\\"\\n","arr":[1,2,3],"ok":true}\n';
  const jsonStr = jsonChunk.repeat(Math.ceil(txtLen / jsonChunk.length)).slice(0, txtLen);
  const jsonBytes = new TextEncoder().encode(jsonStr);
  h.writeBytes(vaTxtSrc, jsonBytes);
  const jExp = [0, 0, 0, 0];
  for (let i = 0; i < jsonBytes.length; i++) {
    const ch = jsonBytes[i];
    if (ch === 123 || ch === 125 || ch === 91 || ch === 93 || ch === 58 || ch === 44) jExp[0]++;
    else if (ch === 34) jExp[1]++;
    else if (ch === 92) jExp[2]++;
    else if (ch < 32) jExp[3]++;
  }
  ok(ex.portable_json_scan_v128_guestva(vaTxtSrc, 0, outPtr) === 0 &&
     pDv.getInt32(outPtr, true) === 0 && pDv.getInt32(outPtr + 12, true) === 0,
    `${label}: json_scan empty == 0`);
  ok(ex.portable_json_scan_v128_guestva(vaTxtSrc, txtLen, outPtr) === 0 &&
     pDv.getInt32(outPtr, true) === jExp[0] &&
     pDv.getInt32(outPtr + 4, true) === jExp[1] &&
     pDv.getInt32(outPtr + 8, true) === jExp[2] &&
     pDv.getInt32(outPtr + 12, true) === jExp[3],
    `${label}: json_scan_v128 32 KiB exact [${jExp.join(",")}]`);
  ok(ex.portable_json_scan_scalar_guestva(vaTxtSrc, txtLen, outPtr) === 0 &&
     pDv.getInt32(outPtr, true) === jExp[0] && pDv.getInt32(outPtr + 12, true) === jExp[3],
    `${label}: json_scan_scalar 32 KiB exact`);
  ok(ex.portable_json_scan_v128_guestva(0x80_0900_0000n, 64, outPtr) === -1,
    `${label}: json_scan_v128 unmapped returns -1`);

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const b64dScalar = measure(() => ex.portable_base64_decode_scalar_guestva(vaTxtDst, vaMset32, b64Full.length, outPtr), 15, 60);
  const b64dV128 = measure(() => ex.portable_base64_decode_v128_guestva(vaTxtDst, vaMset32, b64Full.length, outPtr), 15, 60);
  const jsnScalar = measure(() => ex.portable_json_scan_scalar_guestva(vaTxtSrc, txtLen, outPtr), 15, 60);
  const jsnV128 = measure(() => ex.portable_json_scan_v128_guestva(vaTxtSrc, txtLen, outPtr), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 15. RFC 8439 ChaCha20 Stream Cipher & SIMD128 i8x16.popcnt Bitmap Population Count. */
  const vaKey = vaPngFilt, vaNonce = vaPngFilt + 64n;
  const rfcKey = Uint8Array.from({ length: 32 }, (_, i) => i);
  const rfcNonce = Uint8Array.from([0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0]);
  const rfcPt = new TextEncoder().encode("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
  const rfcCtHex =
    "6e2e359a2568f98041ba0728dd0d6981" +
    "e97e7aec1d4360c20a27afccfd9fae0b" +
    "f91b65c5524733ab8f593dabcd62b357" +
    "1639d624e65152ab8f530c359f0861d8" +
    "07ca0dbf500d6a6156a38e088a22b65e" +
    "52bc514d16ccf806818ce91ab7793736" +
    "5af90bbf74a35be6b40b8eedf2785e42" +
    "874d";
  const rfcCtExp = Buffer.from(rfcCtHex, "hex");
  h.writeBytes(vaKey, rfcKey);
  h.writeBytes(vaNonce, rfcNonce);
  h.writeBytes(vaTxtSrc, rfcPt);
  ok(ex.portable_chacha20_xor_v128_guestva(vaTxtDst, vaTxtSrc, vaKey, vaNonce, 1, rfcPt.length) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst, rfcPt.length), rfcCtExp) === 0,
    `${label}: chacha20_v128 matches official RFC 8439 §2.4.2 vector byte-for-byte`);
  ok(ex.portable_chacha20_xor_scalar_guestva(vaTxtDst, vaTxtSrc, vaKey, vaNonce, 1, rfcPt.length) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst, rfcPt.length), rfcCtExp) === 0,
    `${label}: chacha20_scalar matches official RFC 8439 §2.4.2 vector byte-for-byte`);
  /* In-place cross-page 64-byte block straddle (+4080) round-trip! */
  h.writeBytes(vaUtfStr + 4080n, rfcPt);
  ok(ex.portable_chacha20_xor_v128_guestva(vaUtfStr + 4080n, vaUtfStr + 4080n, vaKey, vaNonce, 1, rfcPt.length) === 0 &&
     Buffer.compare(h.readBytes(vaUtfStr + 4080n, rfcPt.length), rfcCtExp) === 0 &&
     ex.portable_chacha20_xor_v128_guestva(vaUtfStr + 4080n, vaUtfStr + 4080n, vaKey, vaNonce, 1, rfcPt.length) === 0 &&
     Buffer.compare(h.readBytes(vaUtfStr + 4080n, rfcPt.length), rfcPt) === 0,
    `${label}: chacha20_v128 in-place page-split round-trip exact`);
  /* 32 KiB out-of-place encrypt -> decrypt round-trip + parity vs scalar */
  h.writeBytes(vaTxtSrc, encSrc);
  ok(ex.portable_chacha20_xor_v128_guestva(vaTxtDst, vaTxtSrc, vaKey, vaNonce, 7, txtLen) === 0 &&
     ex.portable_chacha20_xor_v128_guestva(vaTxtDst, vaTxtDst, vaKey, vaNonce, 7, txtLen) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst, txtLen), encSrc) === 0,
    `${label}: chacha20_v128 32 KiB round-trip exact`);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_chacha20_xor_v128_guestva(vaTxtDst + 4n, vaTxtDst, vaKey, vaNonce, 1, 64) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: chacha20_v128 alias rejected (hits=0, misses>0)`);
  ok(ex.portable_chacha20_xor_v128_guestva(vaSetCow, vaTxtSrc, vaKey, vaNonce, 1, 4 * 4096) === -5 &&
     ex.portable_chacha20_xor_v128_guestva(vaSetCode, vaTxtSrc, vaKey, vaNonce, 1, 3 * 4096) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: chacha20_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  /* 15b. SIMD128 Bitmap Popcount (64 KiB + unaligned len=0..65 + unmapped -1) */
  const bmLen = 65536;
  const bmBuf = new Uint8Array(bmLen);
  let bmPopExp = 0;
  for (let i = 0; i < bmLen; i++) {
    const v = (i * 131 + (i >> 5) * 17 + 3) & 0xff;
    bmBuf[i] = v;
    let x = v;
    while (x) { bmPopExp += x & 1; x >>>= 1; }
  }
  h.writeBytes(vaMset32, bmBuf);
  ok(ex.portable_bitmap_popcnt_v128_guestva(vaMset32, 0, outPtr) === 0 && pDv.getUint32(outPtr, true) === 0,
    `${label}: bitmap_popcnt empty == 0`);
  ok(ex.portable_bitmap_popcnt_v128_guestva(vaMset32, bmLen, outPtr) === 0 && pDv.getUint32(outPtr, true) === bmPopExp,
    `${label}: bitmap_popcnt_v128 64 KiB exact (${bmPopExp})`);
  ok(ex.portable_bitmap_popcnt_scalar_guestva(vaMset32, bmLen, outPtr) === 0 && pDv.getUint32(outPtr, true) === bmPopExp,
    `${label}: bitmap_popcnt_scalar 64 KiB exact`);
  ok(ex.portable_bitmap_popcnt_v128_guestva(0x80_0900_0000n, 64, outPtr) === -1,
    `${label}: bitmap_popcnt_v128 unmapped returns -1`);

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const ccScalar = measure(() => ex.portable_chacha20_xor_scalar_guestva(vaTxtDst, vaTxtSrc, vaKey, vaNonce, 1, txtLen), 15, 60);
  const ccV128 = measure(() => ex.portable_chacha20_xor_v128_guestva(vaTxtDst, vaTxtSrc, vaKey, vaNonce, 1, txtLen), 15, 60);
  const bmScalar = measure(() => ex.portable_bitmap_popcnt_scalar_guestva(vaMset32, bmLen, outPtr), 15, 60);
  const bmV128 = measure(() => ex.portable_bitmap_popcnt_v128_guestva(vaMset32, bmLen, outPtr), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 16. FIPS 180-4 SHA-256 Streaming GuestVA Hash & RFC 6455 WebSocket 4-byte XOR Unmask. */
  const vaDig = vaPngFilt + 128n;
  for (const [nm, msg, expHex] of [
    ["empty", "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    ["abc", "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
    ["fips_56b", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"],
  ]) {
    const mb = new TextEncoder().encode(msg);
    if (mb.length > 0) h.writeBytes(vaTxtSrc, mb);
    ok(ex.portable_sha256_guestva(vaTxtSrc, mb.length, vaDig) === 0 &&
       Buffer.from(h.readBytes(vaDig, 32)).toString("hex") === expHex,
      `${label}: sha256 NIST vector ${nm} exact`);
  }
  const shaExp32k = createHash("sha256").update(encSrc).digest("hex");
  h.writeBytes(vaTxtSrc, encSrc);
  ok(ex.portable_sha256_guestva(vaTxtSrc, txtLen, vaDig) === 0 &&
     Buffer.from(h.readBytes(vaDig, 32)).toString("hex") === shaExp32k,
    `${label}: sha256 32 KiB matches Node crypto`);
  h.writeBytes(vaUtfStr + 4080n, new TextEncoder().encode("abc"));
  ok(ex.portable_sha256_guestva(vaUtfStr + 4080n, 3, vaUtfStr + 4080n) === 0 &&
     Buffer.from(h.readBytes(vaUtfStr + 4080n, 32)).toString("hex") === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    `${label}: sha256 page-split out-digest & src==out exact`);
  ok(ex.portable_sha256_guestva(vaTxtSrc, 32, vaSetCow + 3n * 4096n) === -5 &&
     ex.portable_sha256_guestva(vaTxtSrc, 32, vaSetCode + 2n * 4096n) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: sha256 COW_RO/code_flag on out32_va fail-closed (0 mutated)`);

  /* 16b. RFC 6455 WebSocket 4-byte XOR Unmask (out-of-place, in-place, +4094 mid-word split, alias, COW/code) */
  const wsMask = 0x37fa213d;
  const wsExp = new Uint8Array(txtLen);
  for (let i = 0; i < txtLen; i++) wsExp[i] = encSrc[i] ^ ((wsMask >>> ((i & 3) * 8)) & 0xff);
  h.writeBytes(vaTxtSrc, encSrc);
  ok(ex.portable_ws_unmask_v128_guestva(vaTxtDst, vaTxtSrc, txtLen, wsMask) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst, txtLen), wsExp) === 0,
    `${label}: ws_unmask_v128 32 KiB out-of-place exact`);
  ok(ex.portable_ws_unmask_v128_guestva(vaTxtDst, vaTxtDst, txtLen, wsMask) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst, txtLen), encSrc) === 0,
    `${label}: ws_unmask_v128 32 KiB in-place round-trip exact`);
  h.writeBytes(vaUtfStr + 4094n, encSrc.subarray(0, 131));
  ok(ex.portable_ws_unmask_v128_guestva(vaUtfStr + 4094n, vaUtfStr + 4094n, 131, wsMask) === 0 &&
     Buffer.compare(h.readBytes(vaUtfStr + 4094n, 131), wsExp.subarray(0, 131)) === 0,
    `${label}: ws_unmask_v128 mid-word page-split +4094 exact`);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_ws_unmask_v128_guestva(vaTxtDst + 4n, vaTxtDst, 64, wsMask) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: ws_unmask_v128 alias rejected (hits=0, misses>0)`);
  ok(ex.portable_ws_unmask_v128_guestva(vaSetCow, vaTxtSrc, 4 * 4096, wsMask) === -5 &&
     ex.portable_ws_unmask_v128_guestva(vaSetCode, vaTxtSrc, 3 * 4096, wsMask) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: ws_unmask_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const sha32k = measure(() => ex.portable_sha256_guestva(vaTxtSrc, txtLen, vaDig), 15, 60);
  const wsScalar = measure(() => ex.portable_ws_unmask_scalar_guestva(vaTxtDst, vaTxtSrc, txtLen, wsMask), 15, 60);
  const wsV128 = measure(() => ex.portable_ws_unmask_v128_guestva(vaTxtDst, vaTxtSrc, txtLen, wsMask), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 17. Image / Canvas Primitives: BT.601 RGBA->u8 grayscale (4:1) & 3-tap [1,2,1]/4 horizontal blur. */
  const grayPxCount = 32768;
  const rgbaSrcBuf = new Uint8Array(grayPxCount * 4);
  for (let i = 0; i < rgbaSrcBuf.length; i++) rgbaSrcBuf[i] = (i * 53 + (i >> 5) * 19 + 11) & 0xff;
  const grayExp = new Uint8Array(grayPxCount);
  for (let i = 0; i < grayPxCount; i++) {
    const r = rgbaSrcBuf[i * 4], g = rgbaSrcBuf[i * 4 + 1], b = rgbaSrcBuf[i * 4 + 2];
    grayExp[i] = (77 * r + 150 * g + 29 * b + 128) >> 8;
  }
  h.writeBytes(vaPngImg, rgbaSrcBuf);
  for (const n of [0, 1, 3, 7, 15, 16, 17, 31, 32, 33, 131, grayPxCount]) {
    ok(ex.portable_rgba_to_gray_v128_guestva(vaTxtDst, vaPngImg, n) === 0 &&
       Buffer.compare(h.readBytes(vaTxtDst, n), grayExp.subarray(0, n)) === 0,
      `${label}: rgba_to_gray_v128 len=${n} exact`);
  }
  ok(ex.portable_rgba_to_gray_scalar_guestva(vaTxtDst, vaPngImg, grayPxCount) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst, grayPxCount), grayExp) === 0,
    `${label}: rgba_to_gray_scalar 32K px exact`);
  h.writeBytes(vaUtfStr + 4094n, rgbaSrcBuf.subarray(0, 131 * 4));
  ok(ex.portable_rgba_to_gray_v128_guestva(vaTxtDst, vaUtfStr + 4094n, 131) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst, 131), grayExp.subarray(0, 131)) === 0,
    `${label}: rgba_to_gray_v128 mid-pixel page-split +4094 exact`);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_rgba_to_gray_v128_guestva(vaPngImg + 4n, vaPngImg, 64) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: rgba_to_gray_v128 alias rejected (hits=0, misses>0)`);
  ok(ex.portable_rgba_to_gray_v128_guestva(vaSetCow, vaPngImg, 4 * 4096) === -5 &&
     ex.portable_rgba_to_gray_v128_guestva(vaSetCode, vaPngImg, 3 * 4096) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: rgba_to_gray_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  /* 17b. 3-tap [1, 2, 1] / 4 horizontal box blur: avgr(avgr(L, R), C), clamp-to-edge. */
  const avgrBlur = (a, b) => (a + b + 1) >> 1;
  const blur1dRef = (src) => {
    const out = new Uint8Array(src.length);
    for (let i = 0; i < src.length; i++) {
      const c = src[i];
      const l = i > 0 ? src[i - 1] : c;
      const r = i + 1 < src.length ? src[i + 1] : c;
      out[i] = avgrBlur(avgrBlur(l, r), c);
    }
    return out;
  };
  h.writeBytes(vaTxtSrc, encSrc);
  for (const n of [0, 1, 2, 3, 15, 16, 17, 31, 47, 48, 49, 64, 131, txtLen]) {
    const bExp = blur1dRef(encSrc.subarray(0, n));
    ok(ex.portable_box_blur_1d_u8_v128_guestva(vaTxtDst, vaTxtSrc, n) === 0 &&
       Buffer.compare(h.readBytes(vaTxtDst, n), bExp) === 0,
      `${label}: box_blur_1d_u8_v128 len=${n} exact`);
  }
  const blurExp32k = blur1dRef(encSrc);
  ok(ex.portable_box_blur_1d_u8_scalar_guestva(vaTxtDst, vaTxtSrc, txtLen) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst, txtLen), blurExp32k) === 0,
    `${label}: box_blur_1d_u8_scalar 32 KiB exact`);
  h.writeBytes(vaUtfStr + 4090n, encSrc.subarray(0, 131));
  ok(ex.portable_box_blur_1d_u8_v128_guestva(vaTxtDst + 4090n, vaUtfStr + 4090n, 131) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst + 4090n, 131), blur1dRef(encSrc.subarray(0, 131))) === 0,
    `${label}: box_blur_1d_u8_v128 dual page-split +4090 exact`);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_box_blur_1d_u8_v128_guestva(vaTxtDst + 4n, vaTxtDst, 64) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: box_blur_1d_u8_v128 alias rejected (hits=0, misses>0)`);
  ok(ex.portable_box_blur_1d_u8_v128_guestva(vaSetCow, vaTxtSrc, 4 * 4096) === -5 &&
     ex.portable_box_blur_1d_u8_v128_guestva(vaSetCode, vaTxtSrc, 3 * 4096) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: box_blur_1d_u8_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const grayScalar = measure(() => ex.portable_rgba_to_gray_scalar_guestva(vaTxtDst, vaPngImg, grayPxCount), 15, 60);
  const grayV128 = measure(() => ex.portable_rgba_to_gray_v128_guestva(vaTxtDst, vaPngImg, grayPxCount), 15, 60);
  const blurScalar = measure(() => ex.portable_box_blur_1d_u8_scalar_guestva(vaTxtDst, vaTxtSrc, txtLen), 15, 60);
  const blurV128 = measure(() => ex.portable_box_blur_1d_u8_v128_guestva(vaTxtDst, vaTxtSrc, txtLen), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  /* 18. BLAS / DSP / libc Primitives: f32_dot (read2_span), f32_axpy (rw_span), memrchr (reverse scan). */
  const f32Count = 8192; /* 32 KiB */
  const f32A = new Float32Array(f32Count);
  const f32B = new Float32Array(f32Count);
  let dotIntExp = 0;
  for (let i = 0; i < f32Count; i++) {
    f32A[i] = ((i % 17) - 8);
    f32B[i] = ((i % 13) - 6);
    dotIntExp += f32A[i] * f32B[i];
  }
  const dotSelfExp = f32A.reduce((s, x) => s + x * x, 0);
  h.writeBytes(vaTxtSrc, new Uint8Array(f32A.buffer));
  h.writeBytes(vaTxtDst, new Uint8Array(f32B.buffer));
  const vaF32Out = vaPngFilt + 256n;
  ok(ex.portable_f32_dot_v128_guestva(vaTxtSrc, vaTxtDst, f32Count, vaF32Out) === 0 &&
     new DataView(h.readBytes(vaF32Out, 4).buffer).getFloat32(0, true) === dotIntExp,
    `${label}: f32_dot_v128 exact integer-float parity (${dotIntExp})`);
  ok(ex.portable_f32_dot_scalar_guestva(vaTxtSrc, vaTxtDst, f32Count, vaF32Out) === 0 &&
     new DataView(h.readBytes(vaF32Out, 4).buffer).getFloat32(0, true) === dotIntExp,
    `${label}: f32_dot_scalar exact integer-float parity`);
  ok(ex.portable_f32_dot_v128_guestva(vaTxtSrc, vaTxtSrc, f32Count, vaF32Out) === 0 &&
     new DataView(h.readBytes(vaF32Out, 4).buffer).getFloat32(0, true) === dotSelfExp,
    `${label}: f32_dot_v128 a==b read-read alias allowed (${dotSelfExp})`);
  /* Fractional dot product with bounded relative tolerance + page-split out_f32_va at +4094 */
  const f32AF = new Float32Array(f32Count);
  const f32BF = new Float32Array(f32Count);
  let dotFRef = 0;
  for (let i = 0; i < f32Count; i++) {
    f32AF[i] = Math.fround(((i % 29) - 14) * 0.125);
    f32BF[i] = Math.fround(((i % 23) - 11) * 0.25);
    dotFRef += f32AF[i] * f32BF[i];
  }
  h.writeBytes(vaTxtSrc, new Uint8Array(f32AF.buffer));
  h.writeBytes(vaTxtDst, new Uint8Array(f32BF.buffer));
  ok(ex.portable_f32_dot_v128_guestva(vaTxtSrc, vaTxtDst, f32Count, vaUtfStr + 4094n) === 0 &&
     Math.abs(new DataView(h.readBytes(vaUtfStr + 4094n, 4).buffer).getFloat32(0, true) - dotFRef) <= 1e-3,
    `${label}: f32_dot_v128 fractional + page-split out_f32_va exact within tolerance`);
  ok(ex.portable_f32_dot_v128_guestva(vaTxtSrc, vaTxtDst, 16, vaSetCow + 3n * 4096n) === -5 &&
     ex.portable_f32_dot_v128_guestva(vaTxtSrc, vaTxtDst, 16, vaSetCode + 2n * 4096n) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: f32_dot_v128 COW_RO/code_flag on out_f32_va fail-closed (0 mutated)`);

  /* 18b. BLAS f32_axpy: dst[i] = alpha * src[i] + dst[i] */
  const alpha = 2.5;
  const axpyExp = new Float32Array(f32Count);
  for (let i = 0; i < f32Count; i++) axpyExp[i] = Math.fround(alpha * f32AF[i] + f32BF[i]);
  h.writeBytes(vaTxtSrc, new Uint8Array(f32AF.buffer));
  h.writeBytes(vaTxtDst, new Uint8Array(f32BF.buffer));
  ok(ex.portable_f32_axpy_v128_guestva(vaTxtDst, vaTxtSrc, f32Count, alpha) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst, f32Count * 4), new Uint8Array(axpyExp.buffer)) === 0,
    `${label}: f32_axpy_v128 8192 floats bit-exact`);
  h.writeBytes(vaTxtDst, new Uint8Array(f32BF.buffer));
  ok(ex.portable_f32_axpy_scalar_guestva(vaTxtDst, vaTxtSrc, f32Count, alpha) === 0 &&
     Buffer.compare(h.readBytes(vaTxtDst, f32Count * 4), new Uint8Array(axpyExp.buffer)) === 0,
    `${label}: f32_axpy_scalar 8192 floats bit-exact`);
  /* Mid-float page split +4094 (in-place dst == src: dst = (alpha+1)*dst) */
  const axpyInExp = new Float32Array(33);
  for (let i = 0; i < 33; i++) axpyInExp[i] = Math.fround(alpha * f32AF[i] + f32AF[i]);
  h.writeBytes(vaUtfStr + 4094n, new Uint8Array(f32AF.buffer, 0, 33 * 4));
  ok(ex.portable_f32_axpy_v128_guestva(vaUtfStr + 4094n, vaUtfStr + 4094n, 33, alpha) === 0 &&
     Buffer.compare(h.readBytes(vaUtfStr + 4094n, 33 * 4), new Uint8Array(axpyInExp.buffer)) === 0,
    `${label}: f32_axpy_v128 in-place mid-float page-split +4094 exact`);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_f32_axpy_v128_guestva(vaTxtDst + 4n, vaTxtDst, 64, alpha) === -3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) > 0,
    `${label}: f32_axpy_v128 alias rejected (hits=0, misses>0)`);
  ok(ex.portable_f32_axpy_v128_guestva(vaSetCow, vaTxtSrc, 4 * 1024, alpha) === -5 &&
     ex.portable_f32_axpy_v128_guestva(vaSetCode, vaTxtSrc, 3 * 1024, alpha) === -6 &&
     h.readBytes(vaSetCow, 4 * 4096).every((b) => b === 0x33) &&
     h.readBytes(vaSetCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: f32_axpy_v128 COW_RO/code_flag fail-closed (0 mutated)`);

  /* 18c. libc reverse memrchr across 32 KiB + page boundaries */
  const mrBuf = new Uint8Array(txtLen).fill(0x22);
  h.writeBytes(vaTxtSrc, mrBuf);
  ok(ex.portable_memrchr_v128_guestva(vaTxtSrc, txtLen, 0xee, outPtr) === 0 && pDv.getInt32(outPtr, true) === -1,
    `${label}: memrchr_v128 32 KiB miss returns -1`);
  ok(ex.portable_memrchr_v128_guestva(vaTxtSrc, 0, 0x22, outPtr) === 0 && pDv.getInt32(outPtr, true) === -1,
    `${label}: memrchr_v128 len=0 returns -1`);
  for (const pos of [0, 1, 15, 16, 4095, 4096, 16383, txtLen - 1]) {
    h.writeBytes(vaTxtSrc + BigInt(pos), Uint8Array.from([0xee]));
    ok(ex.portable_memrchr_v128_guestva(vaTxtSrc, txtLen, 0xee, outPtr) === 0 && pDv.getInt32(outPtr, true) === pos,
      `${label}: memrchr_v128 finds last hit at ${pos}`);
    ok(ex.portable_memrchr_scalar_guestva(vaTxtSrc, txtLen, 0xee, outPtr) === 0 && pDv.getInt32(outPtr, true) === pos,
      `${label}: memrchr_scalar finds last hit at ${pos}`);
  }
  /* Cross-page slice unaligned end (+4095, len=131, needle at index 0 & 130) */
  const mrSmall = new Uint8Array(131).fill(0x11);
  mrSmall[0] = 0xdd;
  h.writeBytes(vaUtfStr + 4095n, mrSmall);
  ok(ex.portable_memrchr_v128_guestva(vaUtfStr + 4095n, 131, 0xdd, outPtr) === 0 && pDv.getInt32(outPtr, true) === 0,
    `${label}: memrchr_v128 unaligned cross-page hit at index 0`);
  ok(ex.portable_memrchr_v128_guestva(0x80_0900_0000n, 64, 0xdd, outPtr) === -1,
    `${label}: memrchr_v128 unmapped returns -1`);
  /* Restore miss pattern for worst-case full-32-KiB reverse scan timing */
  h.writeBytes(vaTxtSrc, mrBuf);
  h.writeBytes(vaTxtSrc, Uint8Array.from([0xee])); /* hit at index 0 -> forces full scan */

  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const dotScalar = measure(() => ex.portable_f32_dot_scalar_guestva(vaTxtSrc, vaTxtDst, f32Count, vaF32Out), 15, 60);
  const dotV128 = measure(() => ex.portable_f32_dot_v128_guestva(vaTxtSrc, vaTxtDst, f32Count, vaF32Out), 15, 60);
  const axpyScalar = measure(() => ex.portable_f32_axpy_scalar_guestva(vaTxtDst, vaTxtSrc, f32Count, alpha), 15, 60);
  const axpyV128 = measure(() => ex.portable_f32_axpy_v128_guestva(vaTxtDst, vaTxtSrc, f32Count, alpha), 15, 60);
  const mrScalar = measure(() => ex.portable_memrchr_scalar_guestva(vaTxtSrc, txtLen, 0xee, outPtr), 15, 60);
  const mrV128 = measure(() => ex.portable_memrchr_v128_guestva(vaTxtSrc, txtLen, 0xee, outPtr), 15, 60);
  ex.kwfex_inline_unbind_tlb();

  void pMem;
  summary[label] = {
    ok: true,
    wasmBytes: d.wasm.length,
    rawPageSliceImportsLowered: d.report.rawPageSliceImportsLowered,
    backingRawImportsLowered: d.report.backingRawImportsLowered,
    memcmp32kScalarVsV128: { scalar: cmpScalar, v128: cmpV128, speedup: Number((cmpScalar.medianUs / cmpV128.medianUs).toFixed(2)) },
    memchr32kScalarVsV128: { scalar: chrScalar, v128: chrV128, speedup: Number((chrScalar.medianUs / chrV128.medianUs).toFixed(2)) },
    crc32_32k: crc32k,
    adler32_32k: { scalar: adlScalar, v128: adlV128, speedup: Number((adlScalar.medianUs / adlV128.medianUs).toFixed(2)) },
    pngUp256x256: { scalar: pngUpScalar, v128: pngUpSimd, speedup: Number((pngUpScalar.medianUs / pngUpSimd.medianUs).toFixed(2)) },
    ycbcr256x256: { scalar: yuvScalar, v128: yuvV128, speedup: Number((yuvScalar.medianUs / yuvV128.medianUs).toFixed(2)) },
    mip2x2_256x256: { scalar: mipScalar, v128: mipV128, speedup: Number((mipScalar.medianUs / mipV128.medianUs).toFixed(2)) },
    pcmI16ToF32_16k: { scalar: pcmCvtScalar, v128: pcmCvtV128, speedup: Number((pcmCvtScalar.medianUs / pcmCvtV128.medianUs).toFixed(2)) },
    pcmMixF32ToI16_16k: { scalar: pcmMixScalar, v128: pcmMixV128, speedup: Number((pcmMixScalar.medianUs / pcmMixV128.medianUs).toFixed(2)) },
    asciiTolower_32k: { scalar: tolScalar, v128: tolV128, speedup: Number((tolScalar.medianUs / tolV128.medianUs).toFixed(2)) },
    utf8Ascii_32k: { scalar: utfScalar, v128: utfV128, speedup: Number((utfScalar.medianUs / utfV128.medianUs).toFixed(2)) },
    memset32_64k: { scalar: ms32Scalar, v128: ms32V128, speedup: Number((ms32Scalar.medianUs / ms32V128.medianUs).toFixed(2)) },
    hexEncode_32k: { scalar: hexScalar, v128: hexV128, speedup: Number((hexScalar.medianUs / hexV128.medianUs).toFixed(2)) },
    base64Encode_32k: { scalar: b64Scalar, v128: b64V128, speedup: Number((b64Scalar.medianUs / b64V128.medianUs).toFixed(2)) },
    base64Decode_32k: { scalar: b64dScalar, v128: b64dV128, speedup: Number((b64dScalar.medianUs / b64dV128.medianUs).toFixed(2)) },
    jsonScan_32k: { scalar: jsnScalar, v128: jsnV128, speedup: Number((jsnScalar.medianUs / jsnV128.medianUs).toFixed(2)) },
    chacha20_32k: { scalar: ccScalar, v128: ccV128, speedup: Number((ccScalar.medianUs / ccV128.medianUs).toFixed(2)) },
    bitmapPopcnt_64k: { scalar: bmScalar, v128: bmV128, speedup: Number((bmScalar.medianUs / bmV128.medianUs).toFixed(2)) },
    sha256_32k: sha32k,
    wsUnmask_32k: { scalar: wsScalar, v128: wsV128, speedup: Number((wsScalar.medianUs / wsV128.medianUs).toFixed(2)) },
    rgbaToGray_32kpx: { scalar: grayScalar, v128: grayV128, speedup: Number((grayScalar.medianUs / grayV128.medianUs).toFixed(2)) },
    boxBlur1d_32k: { scalar: blurScalar, v128: blurV128, speedup: Number((blurScalar.medianUs / blurV128.medianUs).toFixed(2)) },
    f32Dot_8k: { scalar: dotScalar, v128: dotV128, speedup: Number((dotScalar.medianUs / dotV128.medianUs).toFixed(2)) },
    f32Axpy_8k: { scalar: axpyScalar, v128: axpyV128, speedup: Number((axpyScalar.medianUs / axpyV128.medianUs).toFixed(2)) },
    memrchr_32k: { scalar: mrScalar, v128: mrV128, speedup: Number((mrScalar.medianUs / mrV128.medianUs).toFixed(2)) },
  };
}

/* 19. Z3_ATOMIC_2D_PREFLIGHT_PROOF: all-or-nothing restartability on last-row COW_RO / code_flag / unmapped
 *     across up64, up64_shared, up32, up32_shared. */
const sha256Hex = (u8) => createHash("sha256").update(u8).digest("hex");
const atomicVariants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];
let atomicChecks = 0;
const okA = (cond, msg) => { ok(cond, msg); atomicChecks++; };
const atomicSummary = {};

const aw = 256, ah = 256;
const ayLen = aw * ah;
const ayBuf = new Uint8Array(ayLen), acbBuf = new Uint8Array(ayLen), acrBuf = new Uint8Array(ayLen);
for (let i = 0; i < ayLen; i++) {
  ayBuf[i] = (i * 29 + (i >> 8) * 7 + 3) & 0xff;
  acbBuf[i] = (i * 13 + (i >> 8) * 19 + 5) & 0xff;
  acrBuf[i] = (i * 41 + (i >> 8) * 11 + 9) & 0xff;
}
const ayExp = ycbcrToRgbaRef(ayBuf, acbBuf, acrBuf);
const ayExpHash = sha256Hex(ayExp);
const amipExp = boxDownsample2x2Ref(ayExp, aw, ah);
const amipExpHash = sha256Hex(amipExp);

for (const [label, layout, isMem64, shared, maxPages] of atomicVariants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  const mod = new WebAssembly.Module(d.wasm);
  okA(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} atomic2d: exact 12 default imports`);
  const ha = new MockHost(isMem64, 64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, ha.imports()).exports;

  const vaADst = 0x80_0100_0000n, vaAY = 0x80_0110_0000n, vaACb = 0x80_0120_0000n, vaACr = 0x80_0130_0000n;
  const vaAMipDst = 0x80_0140_0000n;
  const aDstBase = ha.allocContig(64), aYBase = ha.allocContig(16), aCbBase = ha.allocContig(16), aCrBase = ha.allocContig(16);
  const aMipBase = ha.allocContig(16);
  for (let p = 0; p < 64; p++) ha.mapPage(vaADst + BigInt(p) * PAGE_SIZE, aDstBase + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0xa5 });
  for (let p = 0; p < 16; p++) {
    ha.mapPage(vaAY + BigInt(p) * PAGE_SIZE, aYBase + BigInt(p) * PAGE_SIZE, { write: true });
    ha.mapPage(vaACb + BigInt(p) * PAGE_SIZE, aCbBase + BigInt(p) * PAGE_SIZE, { write: true });
    ha.mapPage(vaACr + BigInt(p) * PAGE_SIZE, aCrBase + BigInt(p) * PAGE_SIZE, { write: true });
    ha.mapPage(vaAMipDst + BigInt(p) * PAGE_SIZE, aMipBase + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0x5a });
  }
  ha.writeBytes(vaAY, ayBuf);
  ha.writeBytes(vaACb, acbBuf);
  ha.writeBytes(vaACr, acrBuf);
  const dstInitHash = sha256Hex(ha.readBytes(vaADst, aw * ah * 4));
  const mipInitHash = sha256Hex(ha.readBytes(vaAMipDst, (aw >> 1) * (ah >> 1) * 4));

  /* 1. YCbCr atomic: last-row (page 63) COW_RO=-5 -> 0 bytes mutated across ALL 256 KiB! */
  ha.mapPage(vaADst + 63n * PAGE_SIZE, aDstBase + 63n * PAGE_SIZE, { write: true, cowRo: true, fillByte: 0xa5 });
  okA(ex.portable_2d_ycbcr_atomic_v128_guestva(vaADst, BigInt(aw * 4), vaAY, BigInt(aw), vaACb, BigInt(aw), vaACr, BigInt(aw), aw, ah) === -5 &&
      sha256Hex(ha.readBytes(vaADst, aw * ah * 4)) === dstInitHash,
    `${label} atomic2d ycbcr: last-row COW_RO=-5 leaves ALL 256 KiB unchanged (0 mutated)`);
  /* 2. YCbCr atomic: last-row (page 63) code_flag=-6 -> 0 bytes mutated across ALL 256 KiB! */
  ha.mapPage(vaADst + 63n * PAGE_SIZE, aDstBase + 63n * PAGE_SIZE, { write: true, codeMarked: true, fillByte: 0xa5 });
  okA(ex.portable_2d_ycbcr_atomic_v128_guestva(vaADst, BigInt(aw * 4), vaAY, BigInt(aw), vaACb, BigInt(aw), vaACr, BigInt(aw), aw, ah) === -6 &&
      sha256Hex(ha.readBytes(vaADst, aw * ah * 4)) === dstInitHash,
    `${label} atomic2d ycbcr: last-row code_flag=-6 leaves ALL 256 KiB unchanged (0 mutated)`);
  /* 3. Simulate Linux COW resolution -> retry at exact same args succeeds with bit-exact SHA-256! */
  ha.mapPage(vaADst + 63n * PAGE_SIZE, aDstBase + 63n * PAGE_SIZE, { write: true, fillByte: 0xa5 });
  okA(ex.portable_2d_ycbcr_atomic_v128_guestva(vaADst, BigInt(aw * 4), vaAY, BigInt(aw), vaACb, BigInt(aw), vaACr, BigInt(aw), aw, ah) === 0 &&
      sha256Hex(ha.readBytes(vaADst, aw * ah * 4)) === ayExpHash,
    `${label} atomic2d ycbcr: post-COW restart succeeds bit-exact SHA-256`);

  /* 4. Mipmap atomic: last-row (page 15) COW_RO=-5 & code_flag=-6 -> 0 bytes mutated across ALL 64 KiB! */
  ha.mapPage(vaAMipDst + 15n * PAGE_SIZE, aMipBase + 15n * PAGE_SIZE, { write: true, cowRo: true, fillByte: 0x5a });
  okA(ex.portable_2d_mip_atomic_v128_guestva(vaAMipDst, BigInt((aw >> 1) * 4), vaADst, BigInt(aw * 4), aw, ah) === -5 &&
      sha256Hex(ha.readBytes(vaAMipDst, (aw >> 1) * (ah >> 1) * 4)) === mipInitHash,
    `${label} atomic2d mip: last-row COW_RO=-5 leaves ALL 64 KiB unchanged (0 mutated)`);
  ha.mapPage(vaAMipDst + 15n * PAGE_SIZE, aMipBase + 15n * PAGE_SIZE, { write: true, codeMarked: true, fillByte: 0x5a });
  okA(ex.portable_2d_mip_atomic_v128_guestva(vaAMipDst, BigInt((aw >> 1) * 4), vaADst, BigInt(aw * 4), aw, ah) === -6 &&
      sha256Hex(ha.readBytes(vaAMipDst, (aw >> 1) * (ah >> 1) * 4)) === mipInitHash,
    `${label} atomic2d mip: last-row code_flag=-6 leaves ALL 64 KiB unchanged (0 mutated)`);
  ha.mapPage(vaAMipDst + 15n * PAGE_SIZE, aMipBase + 15n * PAGE_SIZE, { write: true, fillByte: 0x5a });
  okA(ex.portable_2d_mip_atomic_v128_guestva(vaAMipDst, BigInt((aw >> 1) * 4), vaADst, BigInt(aw * 4), aw, ah) === 0 &&
      sha256Hex(ha.readBytes(vaAMipDst, (aw >> 1) * (ah >> 1) * 4)) === amipExpHash,
    `${label} atomic2d mip: post-COW restart succeeds bit-exact SHA-256`);

  /* 5. Unmapped last-row src (y=255 -> 256th row) -> -1 with 0 dst bytes mutated! */
  ha.writeBytes(vaAMipDst, new Uint8Array((aw >> 1) * (ah >> 1) * 4).fill(0x7c));
  const mipUnmapHash = sha256Hex(ha.readBytes(vaAMipDst, (aw >> 1) * (ah >> 1) * 4));
  okA(ex.portable_2d_mip_atomic_v128_guestva(vaAMipDst, BigInt((aw >> 1) * 4), vaADst + 4096n, BigInt(aw * 4), aw, ah) === -1 &&
      sha256Hex(ha.readBytes(vaAMipDst, (aw >> 1) * (ah >> 1) * 4)) === mipUnmapHash,
    `${label} atomic2d mip: unmapped last-row src=-1 leaves ALL 64 KiB unchanged`);

  ex.kwfex_inline_bind_tlb(ha.tlbRBase, ha.tlbWBase, 1);
  const mipBaseUs = measure(() => ex.portable_box_downsample_2x2_rgba(vaAMipDst, vaADst, aw, ah), 15, 60).medianUs;
  const mipAtomUs = measure(() => ex.portable_2d_mip_atomic_v128_guestva(vaAMipDst, BigInt((aw >> 1) * 4), vaADst, BigInt(aw * 4), aw, ah), 15, 60).medianUs;
  const yuvAtomUs = measure(() => ex.portable_2d_ycbcr_atomic_v128_guestva(vaADst, BigInt(aw * 4), vaAY, BigInt(aw), vaACb, BigInt(aw), vaACr, BigInt(aw), aw, ah), 15, 60).medianUs;
  ex.kwfex_inline_unbind_tlb();
  atomicSummary[label] = {
    mipBaseUs,
    mipAtomicUs: mipAtomUs,
    mipPreflightOverheadUs: Number((mipAtomUs - mipBaseUs).toFixed(3)),
    ycbcrAtomicUs: yuvAtomUs,
  };
}

/* 20. Z3_DUAL_CURSOR_HEADER_CHECK: kwfex_gva_dual_cursor_t across up64, up64_shared, up32, up32_shared
 *     with --max-span-pages=16 (proves Zeno decay eliminated on scattered & contiguous buffers,
 *     plus cross-VA physical-page alias overlap, COW_RO, code_flag, unmapped, and +4094 straddle). */
let dcChecks = 0;
const okDC = (cond, msg) => { ok(cond, msg); dcChecks++; };
const dcSummary = {};
const dcPx = 32768; /* 128 KiB RGBA src -> 32 KiB u8 gray dst */
const dcRgba = new Uint8Array(dcPx * 4);
for (let i = 0; i < dcRgba.length; i++) dcRgba[i] = (i * 37 + (i >> 6) * 17 + 5) & 0xff;
const dcGrayExp = new Uint8Array(dcPx);
for (let i = 0; i < dcPx; i++) {
  dcGrayExp[i] = (77 * dcRgba[i * 4] + 150 * dcRgba[i * 4 + 1] + 29 * dcRgba[i * 4 + 2] + 128) >> 8;
}
const dcGrayHash = sha256Hex(dcGrayExp);
const dcIn16k = dcRgba.subarray(0, 16384);
const dcHexExp = Buffer.from(dcIn16k).toString("hex");
const dcB64Exp = Buffer.from(dcIn16k).toString("base64");
const dcPcmI16 = new Int16Array(8192);
for (let i = 0; i < dcPcmI16.length; i++) dcPcmI16[i] = ((i * 257) % 65536) - 32768;
const dcPcmExp = new Float32Array(dcPcmI16.length);
for (let i = 0; i < dcPcmI16.length; i++) dcPcmExp[i] = Math.fround(dcPcmI16[i] * (1 / 32768));

for (const [label, layout, isMem64, shared, maxPages] of atomicVariants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16 });
  const mod = new WebAssembly.Module(d.wasm);
  okDC(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} dual_cursor: exact 12 default imports preserved`);
  okDC(d.report.maxSpanPages === 16, `${label} dual_cursor: maxSpanPages=16 active`);
  const hd = new MockHost(isMem64, 64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, hd.imports()).exports;

  const vaDcSDst = 0x80_0100_0000n, vaDcSSrc = 0x80_0110_0000n;
  const vaDcCDst = 0x80_0120_0000n, vaDcCSrc = 0x80_0130_0000n;
  const vaDcAliasD = 0x80_0140_0000n, vaDcAliasS = 0x80_0150_0000n;
  const vaDcCow = 0x80_0160_0000n, vaDcCode = 0x80_0170_0000n;
  /* Scattered 8 dst + 32 src pages (every page separated by physical gap) */
  for (let p = 0; p < 8; p++) {
    const f = hd.allocContig(1); hd.allocContig(1);
    hd.mapPage(vaDcSDst + BigInt(p) * PAGE_SIZE, f, { write: true, fillByte: 0x00 });
  }
  for (let p = 0; p < 32; p++) {
    const f = hd.allocContig(1); hd.allocContig(1);
    hd.mapPage(vaDcSSrc + BigInt(p) * PAGE_SIZE, f, { write: true });
  }
  /* Contiguous 8 dst + 32 src pages */
  const cDstB = hd.allocContig(8), cSrcB = hd.allocContig(32);
  for (let p = 0; p < 8; p++) hd.mapPage(vaDcCDst + BigInt(p) * PAGE_SIZE, cDstB + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0x00 });
  for (let p = 0; p < 32; p++) hd.mapPage(vaDcCSrc + BigInt(p) * PAGE_SIZE, cSrcB + BigInt(p) * PAGE_SIZE, { write: true });
  /* Cross-VA physical-page alias (distinct VAs pointing to exact same physical frames!) */
  const alB = hd.allocContig(4);
  for (let p = 0; p < 4; p++) {
    hd.mapPage(vaDcAliasD + BigInt(p) * PAGE_SIZE, alB + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0x77 });
    hd.mapPage(vaDcAliasS + BigInt(p) * PAGE_SIZE, alB + BigInt(p) * PAGE_SIZE, { write: true });
  }
  /* Mid-buffer COW_RO & code_flag */
  const cwB = hd.allocContig(4), cfB = hd.allocContig(4);
  for (let p = 0; p < 4; p++) {
    hd.mapPage(vaDcCow + BigInt(p) * PAGE_SIZE, cwB + BigInt(p) * PAGE_SIZE, { write: true, cowRo: p === 2, fillByte: 0x33 });
    hd.mapPage(vaDcCode + BigInt(p) * PAGE_SIZE, cfB + BigInt(p) * PAGE_SIZE, { write: true, codeMarked: p === 2, fillByte: 0x44 });
  }

  /* 1. RGBA->gray 4:1 Zeno check: scattered <= 55 hits, contiguous <= 6 hits! */
  hd.writeBytes(vaDcSSrc, dcRgba);
  hd.writeBytes(vaDcCSrc, dcRgba);
  ex.kwfex_inline_reset_stats();
  okDC(ex.portable_rgba_to_gray_v128_guestva(vaDcSDst, vaDcSSrc, dcPx) === 0 &&
       sha256Hex(hd.readBytes(vaDcSDst, dcPx)) === dcGrayHash,
    `${label} dual_cursor rgba_to_gray scattered 32K px exact`);
  const scatHits = Number(ex.kwfex_inline_stats(PS_H));
  okDC(scatHits <= 55, `${label} dual_cursor rgba_to_gray scattered hits=${scatHits} <= 55 (no Zeno decay!)`);

  ex.kwfex_inline_reset_stats();
  okDC(ex.portable_rgba_to_gray_v128_guestva(vaDcCDst, vaDcCSrc, dcPx) === 0 &&
       sha256Hex(hd.readBytes(vaDcCDst, dcPx)) === dcGrayHash,
    `${label} dual_cursor rgba_to_gray contig 32K px exact`);
  const contigHits = Number(ex.kwfex_inline_stats(PS_H));
  okDC(contigHits <= 6, `${label} dual_cursor rgba_to_gray contig hits=${contigHits} <= 6 (16-page span!)`);

  /* 2. hex_encode 1:2, base64_encode 3:4, pcm_i16_to_f32 1:2 on scattered buffers + cross-page +4094 */
  hd.writeBytes(vaDcSSrc, dcIn16k);
  okDC(ex.portable_hex_encode_v128_guestva(vaDcCDst, vaDcSSrc, dcIn16k.length) === 0 &&
       Buffer.from(hd.readBytes(vaDcCDst, dcIn16k.length * 2)).toString("ascii") === dcHexExp,
    `${label} dual_cursor hex_encode 1:2 scattered exact`);
  okDC(ex.portable_base64_encode_v128_guestva(vaDcCDst, vaDcSSrc, dcIn16k.length) === 0 &&
       Buffer.from(hd.readBytes(vaDcCDst, ((dcIn16k.length + 2) / 3 | 0) * 4)).toString("ascii") === dcB64Exp,
    `${label} dual_cursor base64_encode 3:4 scattered exact`);
  hd.writeBytes(vaDcSSrc, new Uint8Array(dcPcmI16.buffer));
  okDC(ex.portable_pcm_i16_to_f32_v128_guestva(vaDcCDst, vaDcSSrc, dcPcmI16.length) === 0 &&
       Buffer.compare(hd.readBytes(vaDcCDst, dcPcmI16.length * 4), new Uint8Array(dcPcmExp.buffer)) === 0,
    `${label} dual_cursor pcm_i16_to_f32 1:2 scattered exact`);
  hd.writeBytes(vaDcCSrc + 4094n, dcRgba.subarray(0, 131 * 4));
  okDC(ex.portable_rgba_to_gray_v128_guestva(vaDcSDst + 4094n, vaDcCSrc + 4094n, 131) === 0 &&
       Buffer.compare(hd.readBytes(vaDcSDst + 4094n, 131), dcGrayExp.subarray(0, 131)) === 0,
    `${label} dual_cursor cross-page straddle +4094 exact`);

  /* 3. Adversarial cross-VA physical-page alias overlap (dst_va != src_va -> exact same physical frame!) */
  const alHash = sha256Hex(hd.readBytes(vaDcAliasD, 4 * 4096));
  okDC(ex.portable_rgba_to_gray_v128_guestva(vaDcAliasD, vaDcAliasS, 1024) === -3 &&
       ex.portable_hex_encode_v128_guestva(vaDcAliasD, vaDcAliasS, 1024) === -3 &&
       ex.portable_base64_encode_v128_guestva(vaDcAliasD, vaDcAliasS, 1024) === -3 &&
       ex.portable_pcm_i16_to_f32_v128_guestva(vaDcAliasD, vaDcAliasS, 512) === -3 &&
       sha256Hex(hd.readBytes(vaDcAliasD, 4 * 4096)) === alHash,
    `${label} dual_cursor cross-VA physical alias strictly rejected across all 4 kernels (0 mutated)`);

  /* 4. Mid-buffer COW_RO (-5), code_flag (-6), unmapped (-1) -> 0 bytes mutated! */
  okDC(ex.portable_rgba_to_gray_v128_guestva(vaDcCow, vaDcCSrc, 4 * 4096) === -5 &&
       ex.portable_rgba_to_gray_v128_guestva(vaDcCode, vaDcCSrc, 4 * 4096) === -6 &&
       ex.portable_rgba_to_gray_v128_guestva(vaDcCDst, 0x80_0900_0000n, 64) === -1 &&
       hd.readBytes(vaDcCow, 4 * 4096).every((b) => b === 0x33) &&
       hd.readBytes(vaDcCode, 4 * 4096).every((b) => b === 0x44),
    `${label} dual_cursor COW_RO=-5 / code_flag=-6 / unmapped=-1 fail-closed (0 mutated)`);

  ex.kwfex_inline_bind_tlb(hd.tlbRBase, hd.tlbWBase, 1);
  const dcScatUs = measure(() => ex.portable_rgba_to_gray_v128_guestva(vaDcSDst, vaDcSSrc, dcPx), 15, 60).medianUs;
  const dcContigUs = measure(() => ex.portable_rgba_to_gray_v128_guestva(vaDcCDst, vaDcCSrc, dcPx), 15, 60).medianUs;
  ex.kwfex_inline_unbind_tlb();
  dcSummary[label] = { scatHits, contigHits, scatUs: dcScatUs, contigUs: dcContigUs };
}

/* 21. Z3_PREFLIGHT_CLIP_RECTS_2D: Wasm-internal multi-rect clip list preflight (n=0,1,4,8,16,
 *     empty-rect skip, +4090 page-straddling RECT, src_dx/src_dy, pos/neg stride, last-rect
 *     last-row COW_RO=-5 / code_flag=-6 / unmapped=-1, and timing vs JS per-rect loop). */
let clipChecks = 0;
const okCL = (cond, msg) => { ok(cond, msg); clipChecks++; };
const clipSummary = {};
const writeClipRects = (host, va, rects) => {
  const b = new Uint8Array(rects.length * 16);
  const dv = new DataView(b.buffer);
  for (let i = 0; i < rects.length; i++) {
    dv.setInt32(i * 16 + 0, rects[i][0], true);
    dv.setInt32(i * 16 + 4, rects[i][1], true);
    dv.setInt32(i * 16 + 8, rects[i][2], true);
    dv.setInt32(i * 16 + 12, rects[i][3], true);
  }
  host.writeBytes(va, b);
};

for (const [label, layout, isMem64, shared, maxPages] of atomicVariants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16 });
  const mod = new WebAssembly.Module(d.wasm);
  okCL(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} clip2d: exact 12 default imports`);
  const hc = new MockHost(isMem64, 64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, hc.imports()).exports;

  const vaClDst = 0x80_0100_0000n, vaClSrc = 0x80_0110_0000n, vaClList = 0x80_0120_0000n;
  const vaClCow = 0x80_0130_0000n, vaClCode = 0x80_0140_0000n, vaClUnmap = 0x80_0150_0000n;
  /* Scattered 64 dst + 64 src pages (16+16 Wasm pages = 32? Wait: allocate contiguous so <<64!) */
  const clDstB = hc.allocContig(64), clSrcB = hc.allocContig(64), clListB = hc.allocContig(4);
  const clCowB = hc.allocContig(4), clCodeB = hc.allocContig(4), clUnB = hc.allocContig(1);
  for (let p = 0; p < 64; p++) {
    hc.mapPage(vaClDst + BigInt(p) * PAGE_SIZE, clDstB + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0x11 });
    hc.mapPage(vaClSrc + BigInt(p) * PAGE_SIZE, clSrcB + BigInt(p) * PAGE_SIZE, { write: false, fillByte: 0x22 });
  }
  for (let p = 0; p < 4; p++) {
    hc.mapPage(vaClList + BigInt(p) * PAGE_SIZE, clListB + BigInt(p) * PAGE_SIZE, { write: true });
    hc.mapPage(vaClCow + BigInt(p) * PAGE_SIZE, clCowB + BigInt(p) * PAGE_SIZE, { write: true, cowRo: p === 3, fillByte: 0x33 });
    hc.mapPage(vaClCode + BigInt(p) * PAGE_SIZE, clCodeB + BigInt(p) * PAGE_SIZE, { write: true, codeMarked: p === 3, fillByte: 0x44 });
  }
  hc.mapPage(vaClUnmap, clUnB, { write: true, fillByte: 0x55 });

  /* Build 16 non-empty + empty clip rects inside 256x256 BGRA (stride=1024 B) */
  const rects16 = [];
  for (let i = 0; i < 16; i++) rects16.push([8, i * 16, 248, i * 16 + 15]);
  for (const n of [0, 1, 4, 8, 16]) {
    writeClipRects(hc, vaClList, rects16.slice(0, Math.max(1, n)));
    okCL(ex.portable_preflight_clip_rects_write_guestva(vaClDst, 1024n, 4, vaClList, n) === 0 &&
         ex.portable_preflight_clip_rects_rw_guestva(vaClDst, 1024n, vaClSrc, 1024n, 0, 0, 4, vaClList, n) === 0,
      `${label} clip2d: n=${n} clip rects write & rw ok`);
  }
  /* Empty rect skipped + src_dx/src_dy offset + page-straddling RECT at +4090n */
  const strRects = [
    [10, 10, 10, 20],   /* empty: right <= left */
    [20, 30, 50, 30],   /* empty: bottom <= top */
    [4, 4, 60, 20],     /* valid with src_dx=2, src_dy=3 */
  ];
  writeClipRects(hc, vaClList + 4090n, strRects);
  okCL(ex.portable_preflight_clip_rects_rw_guestva(vaClDst, 1024n, vaClSrc, 1024n, 2, 3, 4, vaClList + 4090n, 3) === 0,
    `${label} clip2d: empty-skip + src_dx/src_dy + page-straddling RECT (+4090) ok`);

  /* Negative stride (bottom-up DIB) */
  okCL(ex.portable_preflight_clip_rects_write_guestva(vaClDst + 255n * 1024n, -1024n, 4, vaClList + 4090n, 3) === 0,
    `${label} clip2d: negative stride ok`);

  /* Last-rect last-row COW_RO=-5, code_flag=-6, unmapped=-1 (0 bytes mutated!) */
  const faultRects = [
    [0, 0, 64, 4],   /* page 0 (ok) */
    [0, 4, 64, 8],   /* page 1 (ok) */
    [0, 8, 64, 16],  /* pages 2..3 (last row hits page 3 fault!) */
  ];
  writeClipRects(hc, vaClList, faultRects);
  okCL(ex.portable_preflight_clip_rects_write_guestva(vaClCow, 1024n, 4, vaClList, 3) === -5 &&
       ex.portable_preflight_clip_rects_rw_guestva(vaClCow, 1024n, vaClSrc, 1024n, 0, 0, 4, vaClList, 3) === -5 &&
       ex.portable_preflight_clip_rects_write_guestva(vaClCode, 1024n, 4, vaClList, 3) === -6 &&
       ex.portable_preflight_clip_rects_rw_guestva(vaClCode, 1024n, vaClSrc, 1024n, 0, 0, 4, vaClList, 3) === -6 &&
       ex.portable_preflight_clip_rects_write_guestva(vaClUnmap, 1024n, 4, vaClList, 3) === -1 &&
       ex.portable_preflight_clip_rects_rw_guestva(vaClDst, 1024n, vaClUnmap, 1024n, 0, 0, 4, vaClList, 3) === -1 &&
       hc.readBytes(vaClCow, 4 * 4096).every((b) => b === 0x33) &&
       hc.readBytes(vaClCode, 4 * 4096).every((b) => b === 0x44),
    `${label} clip2d: last-rect last-row COW_RO=-5 / code_flag=-6 / unmapped=-1 (0 mutated)`);
  okCL(ex.portable_preflight_clip_rects_write_guestva(vaClDst, 1024n, 4, vaClList, -1) === -3 &&
       ex.portable_preflight_clip_rects_write_guestva(vaClDst, 1024n, 0, vaClList, 1) === -3,
    `${label} clip2d: negative clip_count & bpp<=0 return -3`);

  /* Timing: 1 Wasm clip_rects call (16 rects) vs 16 JS per-rect Wasm calls */
  writeClipRects(hc, vaClList, rects16);
  ex.kwfex_inline_bind_tlb(hc.tlbRBase, hc.tlbWBase, 1);
  const clipWasmUs = measure(() => ex.portable_preflight_clip_rects_rw_guestva(vaClDst, 1024n, vaClSrc, 1024n, 0, 0, 4, vaClList, 16), 20, 80).medianUs;
  const clipJsUs = measure(() => {
    for (let i = 0; i < 16; i++) {
      const r = rects16[i];
      const off = BigInt(r[1] * 1024 + r[0] * 4);
      ex.portable_preflight_clip_rects_rw_guestva(vaClDst + off, 1024n, vaClSrc + off, 1024n, 0, 0, 4, vaClList + BigInt(i * 16), 1);
    }
  }, 20, 80).medianUs;
  ex.kwfex_inline_unbind_tlb();
  clipSummary[label] = {
    clip16WasmUs: clipWasmUs,
    clip16JsPerRectUs: clipJsUs,
    speedup: Number((clipJsUs / clipWasmUs).toFixed(2)),
  };
}

const report = {
  schema: "kwfex-z3-header-consumer-example-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
  atomic2dProof: { checks: atomicChecks, variants: atomicSummary },
  dualCursorCheck: { checks: dcChecks, variants: dcSummary },
  clipRects2d: { checks: clipChecks, variants: clipSummary },
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_HEADER_CONSUMER_EXAMPLE] checks=${checks} up64_bytes=${summary.up64.wasmBytes} up32_bytes=${summary.up32.wasmBytes} dot_8k=${summary.up64.f32Dot_8k.speedup}x/${summary.up32.f32Dot_8k.speedup}x axpy_8k=${summary.up64.f32Axpy_8k.speedup}x/${summary.up32.f32Axpy_8k.speedup}x memrchr_32k=${summary.up64.memrchr_32k.speedup}x/${summary.up32.memrchr_32k.speedup}x blur1d_32k=${summary.up64.boxBlur1d_32k.speedup}x/${summary.up32.boxBlur1d_32k.speedup}x gray_32kpx=${summary.up64.rgbaToGray_32kpx.speedup}x/${summary.up32.rgbaToGray_32kpx.speedup}x imports=12 fail_closed=true`);
console.log(`PASS [Z3_ATOMIC_2D_PREFLIGHT_PROOF] checks=${atomicChecks} mip256_up64=${atomicSummary.up64.mipBaseUs}us->${atomicSummary.up64.mipAtomicUs}us (+${atomicSummary.up64.mipPreflightOverheadUs}us) mip256_up32=${atomicSummary.up32.mipBaseUs}us->${atomicSummary.up32.mipAtomicUs}us (+${atomicSummary.up32.mipPreflightOverheadUs}us) ycbcr256_up64=${atomicSummary.up64.ycbcrAtomicUs}us zero_partial_mutation=true variants=up64,up64_shared,up32,up32_shared`);
console.log(`PASS [Z3_DUAL_CURSOR_HEADER_CHECK] checks=${dcChecks} up64_hits=scat:${dcSummary.up64.scatHits},contig:${dcSummary.up64.contigHits} up64_us=scat:${dcSummary.up64.scatUs},contig:${dcSummary.up64.contigUs} up32_hits=scat:${dcSummary.up32.scatHits},contig:${dcSummary.up32.contigHits} alias_rejected=true variants=up64,up64_shared,up32,up32_shared`);
console.log(`PASS [Z3_PREFLIGHT_CLIP_RECTS_2D] checks=${clipChecks} up64=${clipSummary.up64.clip16JsPerRectUs}us->${clipSummary.up64.clip16WasmUs}us (${clipSummary.up64.speedup}x) up32=${clipSummary.up32.clip16JsPerRectUs}us->${clipSummary.up32.clip16WasmUs}us (${clipSummary.up32.speedup}x) dummy_writes=0 variants=up64,up64_shared,up32,up32_shared`);

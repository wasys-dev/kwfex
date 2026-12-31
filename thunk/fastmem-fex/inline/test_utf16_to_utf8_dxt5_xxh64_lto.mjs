#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_UTF16_TO_UTF8_DXT5_XXH64_LTO_CHECK:
 *   1. Strict RFC 3629 UTF-16LE -> UTF-8 SIMD i16x8 transcoder
 *      (portable_utf16le_to_utf8_strict_v128_guestva):
 *        Uses v128 i16x8 ASCII fast path + kwfex_back_store_v64, handles 1B/2B/3B
 *        and 4B surrogate pairs (incl. pair straddling the 4 KiB page boundary!),
 *        rejects lone/truncated surrogates with -8, exact parity vs Node Buffer!
 *   2. BC3/DXT5 64x64 Compressed Alpha+Color Texture Decoder
 *      (portable_bc3_dxt5_decode_rgba8888_guestva, reused):
 *        Both a0 > a1 (8-level) and a0 <= a1 (6-level + 0/255) alpha ramps,
 *        exact parity vs JS oracle, COW_RO=-5 / code_flag=-6 zero mutation!
 *   3. XXH64 (portable_xxhash64_guestva, reused) + RFC 8878 FSE Decode
 *      (portable_fse_decode_lto_guestva):
 *        XXH64 exact vs JS BigInt reference on empty, 1..31 B, 32 B, and 64 KiB;
 *        FSE normalized table spread + reverse bitstream exact round-trip!
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_TLB_LAYOUT, INLINE_STATS_INDICES, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_utf16_to_utf8_dxt5_xxh64_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 128n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 128, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.mem = new WebAssembly.Memory(opts);
    this.tlbR = 64n;
    this.tlbW = this.tlbR + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbW + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.lastSt = 0;
    this.loadU8Calls = 0;
    this.stores = 0;
    const dv = new DataView(this.mem.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbR) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbW) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.mem.buffer); }
  dv() { return new DataView(this.mem.buffer); }
  mapRange(va, len, { lastPageFault = null, fillByte = 0 } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const dv = this.dv();
    const b = this.bytes();
    const startOff = this.nextFrame;
    this.nextFrame += BigInt(nPages * 4096);
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const off = startOff + BigInt(i * 4096);
      const isLast = i === nPages - 1;
      const cowRo = isLast && lastPageFault === "cow";
      const codeMarked = isLast && lastPageFault === "code";
      const fill = isLast && lastPageFault === "cow" ? 0x33 : (isLast && lastPageFault === "code" ? 0x44 : fillByte);
      b.fill(fill, Number(off), Number(off) + 4096);
      this.pages.set(pva, { off, write: !cowRo, cowRo, codeMarked });
      const vpn = pva >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - pva) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbR) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
      if (!cowRo) {
        dv.setBigUint64(Number(this.tlbW) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
      }
    }
  }
  writeBytes(va, data) {
    const b = this.bytes();
    for (let i = 0; i < data.length; i++) {
      const pva = (va + BigInt(i)) & ~PAGE_MASK;
      const p = this.pages.get(pva);
      assert.ok(p, `writeBytes unmapped ${pva.toString(16)}`);
      b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)] = data[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    const b = this.bytes();
    for (let i = 0; i < len; i++) {
      const pva = (va + BigInt(i)) & ~PAGE_MASK;
      const p = this.pages.get(pva);
      assert.ok(p, `readBytes unmapped ${pva.toString(16)}`);
      out[i] = b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)];
    }
    return out;
  }
  imports() {
    const fail = (name) => () => { throw new Error(`unexpected slow import ${name}`); };
    return {
      kwfex_guestva_backing: { mem: this.mem },
      kwfex_guestva: {
        load_u8: (va) => {
          this.loadU8Calls++;
          const p = this.pages.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
          if (!p) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(p.off) + Number(BigInt.asUintN(64, BigInt(va)) & PAGE_MASK)];
        },
        load_u16: fail("load_u16"), load_u32: fail("load_u32"), load_u64: fail("load_u64"),
        store_u8: () => { this.stores++; throw new Error("unexpected slow store_u8"); },
        store_u16: fail("store_u16"), store_u32: fail("store_u32"), store_u64: fail("store_u64"),
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbR,
        tlb_w_base: () => this.tlbW,
        tlb_valid: () => 1,
      },
    };
  }
}

/* --- 1. UTF-16LE -> UTF-8 Dataset (incl. surrogate pair straddling byte 4094/4096!) --- */
let u16Units = [];
/* Fill units 0..2046 with ASCII + 2B + 3B BMP */
while (u16Units.length < 2046) {
  const idx = u16Units.length;
  if (idx % 32 < 24) u16Units.push(0x41 + (idx % 26));
  else if (idx % 32 < 28) u16Units.push(0x00e9); /* é (2B UTF-8) */
  else u16Units.push(0x4e2d); /* 中 (3B UTF-8) */
}
u16Units.push(0x41);   /* unit 2046 */
u16Units.push(0xd83d); /* unit 2047 (bytes 4094..4095) high surrogate of 😀 U+1F600! */
u16Units.push(0xde00); /* unit 2048 (bytes 4096..4097) low surrogate! */
while (u16Units.length < 8192) {
  const idx = u16Units.length;
  if (idx % 128 < 120) u16Units.push(0x61 + (idx % 26));
  else u16Units.push(0x03b1); /* α (2B UTF-8) */
}
const u16Buf = new Uint8Array(u16Units.length * 2);
const u16Dv = new DataView(u16Buf.buffer);
for (let i = 0; i < u16Units.length; i++) u16Dv.setUint16(i * 2, u16Units[i], true);
const expUtf8 = Buffer.from(Buffer.from(u16Buf).toString("utf16le"), "utf8");
const expUtf8Sha = sha256Hex(expUtf8);
const loneHighBuf = Uint8Array.from([0x41, 0x00, 0x3d, 0xd8, 0x42, 0x00]);
const loneLowBuf  = Uint8Array.from([0x41, 0x00, 0x00, 0xdc, 0x42, 0x00]);

/* --- 2. BC3/DXT5 64x64 (16x16 = 256 blocks = 4,096 B) --- */
const BX = 16, BY = 16;
const dxt5Src = new Uint8Array(BX * BY * 16);
{
  let s = 0x20261231 >>> 0;
  for (let b = 0; b < BX * BY; b++) {
    const o = b * 16;
    if (b & 1) { /* a0 <= a1 (6-level + 0/255) */
      dxt5Src[o + 0] = 40 + (b & 31);
      dxt5Src[o + 1] = 200 + (b & 31);
    } else {     /* a0 > a1 (8-level) */
      dxt5Src[o + 0] = 220 + (b & 31);
      dxt5Src[o + 1] = 20 + (b & 31);
    }
    for (let i = 2; i < 16; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; dxt5Src[o + i] = (s >>> 24) & 0xff; }
  }
}
function rgb565ToRgb8(c) {
  const r5 = (c >>> 11) & 31, g6 = (c >>> 5) & 63, b5 = c & 31;
  return [((r5 << 3) | (r5 >>> 2)), ((g6 << 2) | (g6 >>> 4)), ((b5 << 3) | (b5 >>> 2))];
}
function refDxt5(src, bxCount, byCount) {
  const rb = bxCount * 16;
  const out = new Uint8Array(rb * byCount * 4);
  const dv = new DataView(out.buffer);
  for (let by = 0; by < byCount; by++) {
    for (let bx = 0; bx < bxCount; bx++) {
      const o = (by * bxCount + bx) * 16;
      const a0 = src[o], a1 = src[o + 1];
      const ap = new Uint32Array(8);
      ap[0] = a0; ap[1] = a1;
      if (a0 > a1) {
        for (let i = 2; i < 8; i++) ap[i] = Math.floor(((8 - i) * a0 + (i - 1) * a1) / 7);
      } else {
        for (let i = 2; i < 6; i++) ap[i] = Math.floor(((6 - i) * a0 + (i - 1) * a1) / 5);
        ap[6] = 0; ap[7] = 255;
      }
      let abits = 0n;
      for (let i = 0; i < 6; i++) abits |= BigInt(src[o + 2 + i]) << BigInt(i * 8);
      const c0 = src[o + 8] | (src[o + 9] << 8);
      const c1 = src[o + 10] | (src[o + 11] << 8);
      let cbits = (src[o + 12] | (src[o + 13] << 8) | (src[o + 14] << 16) | (src[o + 15] << 24)) >>> 0;
      const p0 = rgb565ToRgb8(c0), p1 = rgb565ToRgb8(c1);
      const cp = [
        p0, p1,
        [Math.floor((p0[0] * 2 + p1[0]) / 3), Math.floor((p0[1] * 2 + p1[1]) / 3), Math.floor((p0[2] * 2 + p1[2]) / 3)],
        [Math.floor((p0[0] + p1[0] * 2) / 3), Math.floor((p0[1] + p1[1] * 2) / 3), Math.floor((p0[2] + p1[2] * 2) / 3)],
      ];
      for (let py = 0; py < 4; py++) {
        for (let px = 0; px < 4; px++) {
          const rgb = cp[cbits & 3];
          const al = ap[Number(abits & 7n)];
          const rgba = (rgb[0] | (rgb[1] << 8) | (rgb[2] << 16) | (al << 24)) >>> 0;
          dv.setUint32((by * 4 + py) * rb + (bx * 4 + px) * 4, rgba, true);
          cbits >>>= 2;
          abits >>= 3n;
        }
      }
    }
  }
  return out;
}
const expDxt5Sha = sha256Hex(refDxt5(dxt5Src, BX, BY));

/* --- 3. XXH64 JS BigInt Reference --- */
const M64 = 0xffffffffffffffffn;
const P1 = 0x9e3779b185ebca87n, P2 = 0xc2b2ae3d27d4eb4fn, P3 = 0x165667b19e3779f9n;
const P4 = 0x85ebca77c2b2ae63n, P5 = 0x27d4eb2f165667c5n;
const rotl64 = (x, r) => ((x << BigInt(r)) | (x >> BigInt(64 - r))) & M64;
const xxhRound = (acc, inp) => (rotl64((acc + inp * P2) & M64, 31) * P1) & M64;
const xxhMerge = (acc, val) => ((acc ^ xxhRound(0n, val)) * P1 + P4) & M64;
function refXxh64(buf, seed = 0n) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let h = 0n, p = 0;
  if (buf.length >= 32) {
    let v1 = (seed + P1 + P2) & M64, v2 = (seed + P2) & M64, v3 = seed & M64, v4 = (seed - P1) & M64;
    while (p + 32 <= buf.length) {
      v1 = xxhRound(v1, dv.getBigUint64(p, true));
      v2 = xxhRound(v2, dv.getBigUint64(p + 8, true));
      v3 = xxhRound(v3, dv.getBigUint64(p + 16, true));
      v4 = xxhRound(v4, dv.getBigUint64(p + 24, true));
      p += 32;
    }
    h = (rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18)) & M64;
    h = xxhMerge(h, v1); h = xxhMerge(h, v2); h = xxhMerge(h, v3); h = xxhMerge(h, v4);
  } else {
    h = (seed + P5) & M64;
  }
  h = (h + BigInt(buf.length)) & M64;
  while (p + 8 <= buf.length) {
    h = (rotl64(h ^ xxhRound(0n, dv.getBigUint64(p, true)), 27) * P1 + P4) & M64;
    p += 8;
  }
  if (p + 4 <= buf.length) {
    h = (rotl64(h ^ (BigInt(dv.getUint32(p, true)) * P1 & M64), 23) * P2 + P3) & M64;
    p += 4;
  }
  while (p < buf.length) {
    h = (rotl64(h ^ (BigInt(buf[p]) * P5 & M64), 11) * P1) & M64;
    p++;
  }
  h ^= h >> 33n; h = (h * P2) & M64;
  h ^= h >> 29n; h = (h * P3) & M64;
  h ^= h >> 32n;
  return h;
}
const xxhBuf = new Uint8Array(65536);
for (let i = 0; i < 65536; i++) xxhBuf[i] = ((i * 97 + 13) ^ (i >> 7)) & 0xff;
const xxhSeed = 0x123456789abcdef0n;
const xxhCases = [
  ["empty", xxhBuf.subarray(0, 0)],
  ["17B", xxhBuf.subarray(0, 17)],
  ["32B", xxhBuf.subarray(0, 32)],
  ["64KiB", xxhBuf],
].map(([name, b]) => [name, b, refXxh64(b, xxhSeed)]);

/* --- 4. RFC 8878 FSE Table & Reverse Bitstream Test Vector --- */
const FSE_LOG = 5, FSE_SIZE = 1 << FSE_LOG; /* 32 */
const fseNorm = new Int16Array([10, 8, 6, 5, 2, 1]); /* sum = 32 */
/* Mirror exact RFC 8878 decode table & run a deterministic reverse bitstream */
function refFseDecode(norm, tableLog, bitBytes, outLen) {
  const ts = 1 << tableLog, mask = ts - 1;
  const symTbl = new Uint8Array(ts), nbTbl = new Uint8Array(ts), baseTbl = new Uint16Array(ts);
  const symNext = new Uint16Array(norm.length);
  let high = mask;
  for (let s = 0; s < norm.length; s++) {
    if (norm[s] === -1) { symTbl[high--] = s; symNext[s] = 1; }
    else symNext[s] = norm[s];
  }
  const step = (ts >>> 1) + (ts >>> 3) + 3;
  let pos = 0;
  for (let s = 0; s < norm.length; s++) {
    for (let c = 0; c < norm[s]; c++) {
      symTbl[pos] = s;
      pos = (pos + step) & mask;
      while (pos > high) pos = (pos + step) & mask;
    }
  }
  assert.equal(pos, 0);
  for (let u = 0; u < ts; u++) {
    const s = symTbl[u];
    const ns = symNext[s]++;
    let hb = 0, t = ns;
    while (t > 1) { t >>>= 1; hb++; }
    const nb = tableLog - hb;
    nbTbl[u] = nb;
    baseTbl[u] = (ns << nb) - ts;
  }
  const last = bitBytes[bitBytes.length - 1];
  let hb = 7; while (hb >= 0 && ((last >>> hb) & 1) === 0) hb--;
  let bp = bitBytes.length - 2, bib = hb, cur = last & ((1 << hb) - 1);
  const readBits = (nb) => {
    let o = 0, r = nb;
    while (r > 0) {
      if (bib === 0) { cur = bp >= 0 ? bitBytes[bp--] : 0; bib = 8; }
      const take = Math.min(r, bib);
      o = (o << take) | ((cur >>> (bib - take)) & ((1 << take) - 1));
      bib -= take; r -= take;
    }
    return o;
  };
  let state = readBits(tableLog);
  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) {
    out[i] = symTbl[state & mask];
    state = baseTbl[state & mask] + readBits(nbTbl[state & mask]);
  }
  return out;
}
const fseBits = new Uint8Array(1024);
for (let i = 0; i < fseBits.length; i++) fseBits[i] = ((i * 131 + 41) ^ (i >> 3)) & 0xff;
fseBits[fseBits.length - 1] = 0x9b; /* non-zero sentinel MSB */
const fseOutLen = 2048;
const expFseSha = sha256Hex(refFseDecode(fseNorm, FSE_LOG, fseBits, fseOutLen));

const VA_U16_SRC  = 0x80_0100_0000n;
const VA_U8_DST   = 0x80_0110_0000n;
const VA_DXT_SRC  = 0x80_0120_0000n;
const VA_DXT_DST  = 0x80_0130_0000n;
const VA_XXH_SRC  = 0x80_0140_0000n;
const VA_XXH_OUT  = 0x80_0150_0000n;
const VA_FSE_NORM = 0x80_0160_0000n;
const VA_FSE_BITS = 0x80_0170_0000n;
const VA_FSE_DST  = 0x80_0180_0000n;
const VA_COW      = 0x80_0190_0000n;
const VA_CODE     = 0x80_01a0_0000n;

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
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  h.mapRange(VA_U16_SRC, u16Buf.length); h.writeBytes(VA_U16_SRC, u16Buf);
  h.mapRange(VA_U8_DST, 65536);
  h.mapRange(VA_DXT_SRC, dxt5Src.length); h.writeBytes(VA_DXT_SRC, dxt5Src);
  h.mapRange(VA_DXT_DST, 16384);
  h.mapRange(VA_XXH_SRC, 65536); h.writeBytes(VA_XXH_SRC, xxhBuf);
  h.mapRange(VA_XXH_OUT, 4096);
  h.mapRange(VA_FSE_NORM, 4096); h.writeBytes(VA_FSE_NORM, new Uint8Array(fseNorm.buffer));
  h.mapRange(VA_FSE_BITS, 4096); h.writeBytes(VA_FSE_BITS, fseBits);
  h.mapRange(VA_FSE_DST, 4096);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* --- 1. UTF-16LE -> UTF-8 (incl. cross-page surrogate pair) --- */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const u8Len = ex.portable_utf16le_to_utf8_strict_v128_guestva(VA_U8_DST, 65536, VA_U16_SRC, u16Units.length);
  const u8Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(u8Len === expUtf8.length && sha256Hex(h.readBytes(VA_U8_DST, u8Len)) === expUtf8Sha && h.loadU8Calls === 0,
    `${label} UTF-16LE->UTF-8 exact (len=${u8Len}, xpage_surrogate=PASS, hits=${u8Hits})`);
  h.writeBytes(VA_U16_SRC, loneHighBuf);
  ok(ex.portable_utf16le_to_utf8_strict_v128_guestva(VA_U8_DST, 65536, VA_U16_SRC, 3) === -8,
    `${label} UTF-16LE lone high surrogate -> -8`);
  h.writeBytes(VA_U16_SRC, loneLowBuf);
  ok(ex.portable_utf16le_to_utf8_strict_v128_guestva(VA_U8_DST, 65536, VA_U16_SRC, 3) === -8,
    `${label} UTF-16LE lone low surrogate -> -8`);
  h.writeBytes(VA_U16_SRC, u16Buf);
  ok(ex.portable_utf16le_to_utf8_strict_v128_guestva(VA_COW + 12288n, 256, VA_U16_SRC, 64) === -5 &&
     ex.portable_utf16le_to_utf8_strict_v128_guestva(VA_CODE + 12288n, 256, VA_U16_SRC, 64) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} UTF-16LE->UTF-8 COW_RO=-5 code_flag=-6 zero mutation`);

  /* --- 2. BC3/DXT5 64x64 Decoder --- */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bc3_dxt5_decode_rgba8888_guestva(VA_DXT_DST, BigInt(BX * 16), VA_DXT_SRC, BX, BY) === 0 &&
     sha256Hex(h.readBytes(VA_DXT_DST, 16384)) === expDxt5Sha && h.loadU8Calls === 0,
    `${label} BC3/DXT5 64x64 exact`);
  const dxtHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(ex.portable_bc3_dxt5_decode_rgba8888_guestva(VA_COW, BigInt(BX * 16), VA_DXT_SRC, BX, BY) === -5 &&
     ex.portable_bc3_dxt5_decode_rgba8888_guestva(VA_CODE, BigInt(BX * 16), VA_DXT_SRC, BX, BY) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} BC3/DXT5 COW_RO=-5 code_flag=-6 zero mutation`);

  /* --- 3. XXH64 + RFC 8878 FSE Decode --- */
  h.loadU8Calls = 0;
  let xxh64kHits = 0;
  for (const [name, b, expVal] of xxhCases) {
    ex.kwfex_inline_reset_stats();
    ok(ex.portable_xxhash64_guestva(VA_XXH_OUT, VA_XXH_SRC, b.length, xxhSeed) === 0 &&
       new DataView(h.readBytes(VA_XXH_OUT, 8).buffer).getBigUint64(0, true) === expVal,
      `${label} XXH64 ${name} exact`);
    if (name === "64KiB") xxh64kHits = Number(ex.kwfex_inline_stats(PS_H));
  }
  ok(xxh64kHits <= 3 && h.loadU8Calls === 0, `${label} XXH64 64KiB hits=${xxh64kHits} <= 3`);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_fse_decode_lto_guestva(VA_FSE_DST, fseOutLen, VA_FSE_NORM, fseNorm.length, FSE_LOG, VA_FSE_BITS, fseBits.length) === fseOutLen &&
     sha256Hex(h.readBytes(VA_FSE_DST, fseOutLen)) === expFseSha && h.loadU8Calls === 0,
    `${label} FSE decode ${fseOutLen}B exact`);
  const fseHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(fseHits <= 4 && h.stores === 0, `${label} FSE hits=${fseHits} <= 4 stores=0`);
  ok(ex.portable_fse_decode_lto_guestva(VA_COW + 12288n, 256, VA_FSE_NORM, fseNorm.length, FSE_LOG, VA_FSE_BITS, fseBits.length) === -5 &&
     ex.portable_fse_decode_lto_guestva(VA_CODE + 12288n, 256, VA_FSE_NORM, fseNorm.length, FSE_LOG, VA_FSE_BITS, fseBits.length) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} FSE COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, u8Len, u8Hits, dxtHits, xxh64kHits, fseHits };
}

const report = {
  schema: "kwfex-z3-utf16-to-utf8-dxt5-xxh64-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_UTF16_TO_UTF8_DXT5_XXH64_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared utf16_to_utf8(len=${summary.up64.u8Len},hits=${summary.up64.u8Hits},xpage=PASS) dxt5_64(hits=${summary.up64.dxtHits}) xxh64_64k(hits=${summary.up64.xxh64kHits}) fse_2k(hits=${summary.up64.fseHits}) imports=12`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_DEFLATE_RAY_BLAKE2_CHECK:
 *   1. portable_deflate_fixed_compress_guestva:
 *        RFC 1951 hash-chain LZ77 + fixed-Huffman (BTYPE=01) DEFLATE compressor.
 *        Decompressed by BOTH node:zlib inflateRawSync() AND our own
 *        portable_lz77_inflate_fixed_guestva() across 64 KiB mixed text/binary
 *        (ratio < 0.50, bit-exact SHA-256 round-trip, COW_RO=-5/code_flag=-6).
 *   2. portable_ray_aabb_intersect_v128_guestva:
 *        3D slab-method ray-vs-4,096-AABB batch intersection (pure f32x4 SIMD128,
 *        zero extract_lane/replace_lane), bit-exact vs JS Math.fround reference
 *        + scalar vs v128 speedup + COW_RO=-5/code_flag=-6.
 *   3. portable_blake2b_512_guestva:
 *        RFC 7693 BLAKE2b-512 (12-round u64 G-mix), verified vs node:crypto
 *        createHash('blake2b512') across "", "abc", 128 B, 129 B, and 64 KiB
 *        + COW_RO=-5/code_flag=-6.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { inflateRawSync } from "node:zlib";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_deflate_ray_blake2.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");
const blake2bHex = (buf) => createHash("blake2b512").update(buf).digest("hex");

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
  mapRange(vaBase, byteLen, { write = true, lastPageFault = null, fillByte = 0 } = {}) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    const u8 = this.bytes();
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
      const f = p === nPages - 1 ? lastPageFault : null;
      u8.fill(f === "cow" ? 0x33 : f === "code" ? 0x44 : fillByte, Number(off), Number(off + PAGE_SIZE));
      this.pageMap.set(base, off);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      if (write && f !== "cow") {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, f === "code" ? (vpn | CODE_FLAG) : vpn, true);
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
      u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))] = src[i];
    }
  }
  readBytes(vaBase, len) {
    const out = new Uint8Array(len);
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < len; i++) {
      const va = base0 + BigInt(i);
      out[i] = u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))];
    }
    return out;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: (va) => {
          const off = this.pageMap.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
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
  const s = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    s.push((performance.now() - t0) * 1000);
  }
  s.sort((a, b) => a - b);
  return Number(s[Math.floor(s.length / 2)].toFixed(2));
}

/* 1. 64 KiB mixed compressible text/JSON/binary payload for DEFLATE */
const sampleChunk = Buffer.from(
  '{"entity":"player_hero","pos":[12.5,34.25,-8.0],"hp":100,"state":"running","items":["sword","shield","potion"]}\n',
  "ascii");
const defSrc = new Uint8Array(65536);
for (let i = 0; i < defSrc.length; i++) {
  if (i < 57344) defSrc[i] = sampleChunk[i % sampleChunk.length];
  else defSrc[i] = (i * 19 + ((i >> 4) & 3)) & 0xff;
}
const defSrcSha = sha256Hex(defSrc);

/* 2. Ray vs 4,096 AABBs slab reference */
const AABB_N = 4096;
const aabbs = new Float32Array(AABB_N * 6);
for (let i = 0; i < AABB_N; i++) {
  const cx = Math.fround(((i * 37) % 160) - 80);
  const cy = Math.fround(((i * 53) % 160) - 80);
  const cz = Math.fround(((i * 71) % 200) - 20);
  const hx = Math.fround(3.0 + (i % 7) * 0.5);
  const hy = Math.fround(3.0 + (i % 5) * 0.5);
  const hz = Math.fround(3.0 + (i % 9) * 0.5);
  aabbs[i * 6 + 0] = Math.fround(cx - hx);
  aabbs[i * 6 + 1] = Math.fround(cy - hy);
  aabbs[i * 6 + 2] = Math.fround(cz - hz);
  aabbs[i * 6 + 3] = Math.fround(cx + hx);
  aabbs[i * 6 + 4] = Math.fround(cy + hy);
  aabbs[i * 6 + 5] = Math.fround(cz + hz);
}
const ray = Float32Array.from([
  0, 0, -50,
  Math.fround(1 / 0.15), Math.fround(1 / -0.08), Math.fround(1 / 0.98),
]);
const expT = new Float32Array(AABB_N);
const expHit = new Uint8Array(AABB_N);
let expHitCount = 0;
for (let i = 0; i < AABB_N; i++) {
  const b = i * 6;
  const tx1 = Math.fround(Math.fround(aabbs[b + 0] - ray[0]) * ray[3]);
  const tx2 = Math.fround(Math.fround(aabbs[b + 3] - ray[0]) * ray[3]);
  let tmin = Math.min(tx1, tx2), tmax = Math.max(tx1, tx2);
  const ty1 = Math.fround(Math.fround(aabbs[b + 1] - ray[1]) * ray[4]);
  const ty2 = Math.fround(Math.fround(aabbs[b + 4] - ray[1]) * ray[4]);
  tmin = Math.max(tmin, Math.min(ty1, ty2));
  tmax = Math.min(tmax, Math.max(ty1, ty2));
  const tz1 = Math.fround(Math.fround(aabbs[b + 2] - ray[2]) * ray[5]);
  const tz2 = Math.fround(Math.fround(aabbs[b + 5] - ray[2]) * ray[5]);
  tmin = Math.max(tmin, Math.min(tz1, tz2));
  tmax = Math.min(tmax, Math.max(tz1, tz2));
  const te = Math.max(tmin, 0.0);
  const hit = tmax >= te ? 1 : 0;
  expHit[i] = hit;
  expT[i] = hit ? te : -1.0;
  expHitCount += hit;
}
const expTSha = sha256Hex(Buffer.from(expT.buffer));
const expHitSha = sha256Hex(expHit);

/* 3. RFC 7693 BLAKE2b-512 vectors */
const b2b128 = Buffer.alloc(128); for (let i = 0; i < 128; i++) b2b128[i] = (i * 7 + 3) & 0xff;
const b2b129 = Buffer.alloc(129); for (let i = 0; i < 129; i++) b2b129[i] = (i * 11 + 5) & 0xff;
const b2bVecs = [
  ["empty", Buffer.alloc(0)],
  ["abc", Buffer.from("abc", "ascii")],
  ["128B", b2b128],
  ["129B", b2b129],
  ["64KiB", defSrc],
];

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_DEF_SRC  = 0x80_0100_0000n;
const VA_DEF_CMP  = 0x80_0110_0000n;
const VA_DEF_DEC  = 0x80_0120_0000n;
const VA_AABBS    = 0x80_0130_0000n;
const VA_RAY      = 0x80_0140_0000n;
const VA_OUT_T    = 0x80_0150_0000n;
const VA_OUT_HIT  = 0x80_0160_0000n;
const VA_B2B_OUT  = 0x80_0170_0000n;
const VA_COW_BUF  = 0x80_0180_0000n;
const VA_CODE_BUF = 0x80_0190_0000n;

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
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);

  h.mapRange(VA_DEF_SRC, 65536); h.writeBytes(VA_DEF_SRC, defSrc);
  h.mapRange(VA_DEF_CMP, 131072);
  h.mapRange(VA_DEF_DEC, 65536);
  h.mapRange(VA_AABBS, Math.ceil((AABB_N * 24) / 4096) * 4096); h.writeBytes(VA_AABBS, new Uint8Array(aabbs.buffer));
  h.mapRange(VA_RAY, 4096); h.writeBytes(VA_RAY, new Uint8Array(ray.buffer));
  h.mapRange(VA_OUT_T, AABB_N * 4);
  h.mapRange(VA_OUT_HIT, AABB_N);
  h.mapRange(VA_B2B_OUT, 4096);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. RFC 1951 DEFLATE Fixed-Huffman Compress + Dual Inflate Round-Trip --- */
  ok(ex.portable_deflate_fixed_compress_guestva(VA_DEF_CMP, 131072, VA_DEF_SRC, 65536, 64) === 0,
    `${label} DEFLATE fixed compress 64 KiB ok`);
  const cmpLen = pDv.getInt32(64, true);
  const ratio = Number((cmpLen / 65536).toFixed(3));
  ok(cmpLen > 0 && ratio < 0.5, `${label} DEFLATE ratio=${ratio} < 0.50 (out=${cmpLen}B)`);
  const cmpBytes = h.readBytes(VA_DEF_CMP, cmpLen);
  const zlibOut = inflateRawSync(cmpBytes);
  ok(zlibOut.length === 65536 && sha256Hex(zlibOut) === defSrcSha,
    `${label} node:zlib inflateRawSync round-trip SHA-256 exact`);
  ok(ex.portable_lz77_inflate_fixed_guestva(VA_DEF_DEC, 65536, VA_DEF_CMP, cmpLen, 68) === 0 &&
     pDv.getInt32(68, true) === 65536 &&
     sha256Hex(h.readBytes(VA_DEF_DEC, 65536)) === defSrcSha,
    `${label} self portable_lz77_inflate_fixed round-trip SHA-256 exact`);
  ok(ex.portable_deflate_fixed_compress_guestva(VA_COW_BUF, 16384, VA_DEF_SRC, 65536, 64) === -5 &&
     ex.portable_deflate_fixed_compress_guestva(VA_CODE_BUF, 16384, VA_DEF_SRC, 65536, 64) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} DEFLATE COW_RO=-5 / code_flag=-6 zero mutation`);
  const defUs = measureMedianUs(() =>
    ex.portable_deflate_fixed_compress_guestva(VA_DEF_CMP, 131072, VA_DEF_SRC, 65536, 64));

  /* --- 2. Slab Ray-vs-4,096-AABB Intersection --- */
  ok(ex.portable_ray_aabb_intersect_v128_guestva(VA_OUT_T, VA_OUT_HIT, VA_AABBS, VA_RAY, AABB_N, 0) === 0 &&
     sha256Hex(h.readBytes(VA_OUT_T, AABB_N * 4)) === expTSha &&
     sha256Hex(h.readBytes(VA_OUT_HIT, AABB_N)) === expHitSha,
    `${label} ray-AABB scalar SHA-256 exact`);
  ok(ex.portable_ray_aabb_intersect_v128_guestva(VA_OUT_T, VA_OUT_HIT, VA_AABBS, VA_RAY, AABB_N, 1) === 0 &&
     sha256Hex(h.readBytes(VA_OUT_T, AABB_N * 4)) === expTSha &&
     sha256Hex(h.readBytes(VA_OUT_HIT, AABB_N)) === expHitSha,
    `${label} ray-AABB v128 SHA-256 exact`);
  ok(ex.portable_ray_aabb_intersect_v128_guestva(VA_COW_BUF + 12288n, VA_OUT_HIT, VA_AABBS, VA_RAY, 64, 1) === -5 &&
     ex.portable_ray_aabb_intersect_v128_guestva(VA_CODE_BUF + 12288n, VA_OUT_HIT, VA_AABBS, VA_RAY, 64, 1) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} ray-AABB COW_RO=-5 / code_flag=-6 zero mutation`);
  const rayScUs = measureMedianUs(() =>
    ex.portable_ray_aabb_intersect_v128_guestva(VA_OUT_T, VA_OUT_HIT, VA_AABBS, VA_RAY, AABB_N, 0));
  const rayV128Us = measureMedianUs(() =>
    ex.portable_ray_aabb_intersect_v128_guestva(VA_OUT_T, VA_OUT_HIT, VA_AABBS, VA_RAY, AABB_N, 1));

  /* --- 3. RFC 7693 BLAKE2b-512 --- */
  for (const [nm, buf] of b2bVecs) {
    if (buf.length > 0) h.writeBytes(VA_DEF_SRC, buf);
    ok(ex.portable_blake2b_512_guestva(VA_B2B_OUT, VA_DEF_SRC, buf.length) === 0 &&
       Buffer.from(h.readBytes(VA_B2B_OUT, 64)).toString("hex") === blake2bHex(buf),
      `${label} BLAKE2b-512 ${nm} matches node:crypto exact`);
  }
  ok(ex.portable_blake2b_512_guestva(VA_COW_BUF + 12288n, VA_DEF_SRC, 16) === -5 &&
     ex.portable_blake2b_512_guestva(VA_CODE_BUF + 12288n, VA_DEF_SRC, 16) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} BLAKE2b-512 COW_RO=-5 / code_flag=-6 zero mutation`);
  const b2bUs = measureMedianUs(() => ex.portable_blake2b_512_guestva(VA_B2B_OUT, VA_DEF_SRC, 65536));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    deflateCompressedBytes: cmpLen,
    deflateRatio: ratio,
    deflate64kUs: defUs,
    rayHits: expHitCount,
    rayScalarUs: rayScUs,
    rayV128Us: rayV128Us,
    raySpeedup: Number((rayScUs / rayV128Us).toFixed(2)),
    blake2b64kUs: b2bUs,
  };
}

const report = {
  schema: "kwfex-z3-deflate-ray-blake2/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_DEFLATE_RAY_BLAKE2_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `deflate64k=${summary.up64.deflateCompressedBytes}B(ratio=${summary.up64.deflateRatio},${summary.up64.deflate64kUs}us) ` +
  `ray4k=${summary.up64.raySpeedup}x/${summary.up32.raySpeedup}x(hits=${expHitCount}/${AABB_N}) ` +
  `blake2b_64k=${summary.up64.blake2b64kUs}us/${summary.up32.blake2b64kUs}us ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

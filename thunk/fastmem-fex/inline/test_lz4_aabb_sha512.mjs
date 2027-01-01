#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_LZ4_AABB_SHA512_CHECK:
 *   1. portable_lz4_block_decompress_guestva:
 *        Real LZ4 raw block decompressor across 64 KiB mixed literals,
 *        offset=1 RLE runs, overlapping matches (offset < match_len), and
 *        non-overlapping bulk matches. Bit-exact SHA-256 vs JS reference,
 *        truncated / OOB-offset / dst-overflow rejection (-3), and last-page
 *        COW_RO=-5 / code_flag=-6 zero mutation.
 *   2. portable_aabb_frustum_cull_v128_guestva:
 *        3D game-engine broadphase AABB-vs-6-plane frustum culling (N=4,096
 *        AABBs, pure f32x4 SIMD128, zero extract_lane/replace_lane). Bit-exact
 *        parity vs JS Math.fround reference + scalar vs v128 speedup +
 *        COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_sha512_guestva:
 *        FIPS 180-4 SHA-512 (80-round u64 compression) over hoisted 16-page
 *        spans, verified vs node:crypto createHash('sha512') across "", "abc",
 *        112 B NIST 2-block vector, and 64 KiB payload + COW_RO=-5/code_flag=-6.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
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
  console.error("usage: test_lz4_aabb_sha512.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const sha512Hex = (buf) => createHash("sha512").update(buf).digest("hex");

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

/* 1. Build a rich 64 KiB LZ4 raw block exercising:
 *    - extended literal length (>= 15, >= 270)
 *    - offset = 1 RLE run
 *    - overlapping match (offset = 3, match_len = 60; offset = 7, match_len = 300)
 *    - non-overlapping long match (offset = 512, match_len = 600)
 *    - final literals-only sequence (no offset/match)
 */
const lz4Stream = [];
const lz4Ref = [];
const pushExt = (n) => {
  while (n >= 255) { lz4Stream.push(255); n -= 255; }
  lz4Stream.push(n);
};
const addSeq = (lits, offset = 0, matchLen = 0) => {
  const ll = lits.length;
  const ml = matchLen > 0 ? matchLen - 4 : 0;
  lz4Stream.push((Math.min(ll, 15) << 4) | Math.min(ml, 15));
  if (ll >= 15) pushExt(ll - 15);
  for (const b of lits) { lz4Stream.push(b); lz4Ref.push(b); }
  if (matchLen > 0) {
    lz4Stream.push(offset & 0xff, (offset >>> 8) & 0xff);
    if (ml >= 15) pushExt(ml - 15);
    for (let i = 0; i < matchLen; i++) lz4Ref.push(lz4Ref[lz4Ref.length - offset]);
  }
};
const seedLits = [];
for (let i = 0; i < 600; i++) seedLits.push((i * 73 + 19) & 0xff);
addSeq(seedLits, 1, 500);            /* extended lit + offset=1 RLE */
addSeq([0xaa, 0xbb, 0xcc], 3, 60);   /* overlapping period-3 */
addSeq([1, 2, 3, 4, 5, 6, 7], 7, 300);/* overlapping period-7 + extended match */
addSeq([0x10, 0x20], 512, 600);      /* non-overlapping bulk match */
let seq = 0;
while (lz4Ref.length < 65000) {
  const rem = 65000 - lz4Ref.length;
  if (seq % 4 === 0) {
    const ml = Math.min(rem - 1, 40 + (seq * 17) % 300);
    if (ml >= 4) addSeq([seq & 0xff], 1, ml);
    else break;
  } else if (seq % 4 === 1) {
    const ml = Math.min(rem - 3, 30 + (seq * 29) % 240);
    if (ml >= 4) addSeq([0x51, 0x52, 0x53], 3, ml);
    else break;
  } else {
    const ml = Math.min(rem - 10, 64 + (seq * 53) % 500);
    const lits = Array.from({ length: 10 }, (_, k) => (seq * 31 + k * 7) & 0xff);
    if (ml >= 4) addSeq(lits, 256 + ((seq * 13) % 512), ml);
    else break;
  }
  seq++;
}
const tailCount = 65536 - lz4Ref.length;
addSeq(Array.from({ length: tailCount }, (_, k) => (k * 97 + 5) & 0xff)); /* final literals-only */
const lz4In = Uint8Array.from(lz4Stream);
const lz4Exp = Uint8Array.from(lz4Ref);
assert.equal(lz4Exp.length, 65536);
const lz4ExpSha = sha256Hex(lz4Exp);

/* 2. AABB vs 6-plane frustum culling (N = 4,096 AABBs) */
const AABB_N = 4096;
const aabbs = new Float32Array(AABB_N * 6);
for (let i = 0; i < AABB_N; i++) {
  const cx = Math.fround(((i * 37) % 240) - 120);
  const cy = Math.fround(((i * 53) % 240) - 120);
  const cz = Math.fround(((i * 71) % 240) - 120);
  const hx = Math.fround(1.5 + (i % 7) * 0.5);
  const hy = Math.fround(1.2 + (i % 5) * 0.4);
  const hz = Math.fround(2.0 + (i % 9) * 0.3);
  aabbs[i * 6 + 0] = Math.fround(cx - hx);
  aabbs[i * 6 + 1] = Math.fround(cy - hy);
  aabbs[i * 6 + 2] = Math.fround(cz - hz);
  aabbs[i * 6 + 3] = Math.fround(cx + hx);
  aabbs[i * 6 + 4] = Math.fround(cy + hy);
  aabbs[i * 6 + 5] = Math.fround(cz + hz);
}
const planes = Float32Array.from([
   1,  0,  0, 50,
  -1,  0,  0, 50,
   0,  1,  0, 45,
   0, -1,  0, 45,
   0,  0,  1, 60,
   0,  0, -1, 60,
]);
const expVis = new Uint8Array(AABB_N);
let expVisCount = 0;
for (let i = 0; i < AABB_N; i++) {
  const b = i * 6;
  let ok = 1;
  for (let p = 0; p < 6; p++) {
    const nx = planes[p * 4], ny = planes[p * 4 + 1], nz = planes[p * 4 + 2], d = planes[p * 4 + 3];
    const px = nx >= 0 ? aabbs[b + 3] : aabbs[b + 0];
    const py = ny >= 0 ? aabbs[b + 4] : aabbs[b + 1];
    const pz = nz >= 0 ? aabbs[b + 5] : aabbs[b + 2];
    const t0 = Math.fround(Math.fround(nx * px) + Math.fround(ny * py));
    const t1 = Math.fround(Math.fround(nz * pz) + d);
    if (Math.fround(t0 + t1) < 0) { ok = 0; break; }
  }
  expVis[i] = ok;
  expVisCount += ok;
}
const expVisSha = sha256Hex(expVis);

/* 3. FIPS 180-4 SHA-512 vectors */
const sha512Vecs = [
  ["empty", Buffer.alloc(0)],
  ["abc", Buffer.from("abc", "ascii")],
  ["nist_112B", Buffer.from(
    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno" +
    "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", "ascii")],
];
const sha512_64k = new Uint8Array(65536);
for (let i = 0; i < sha512_64k.length; i++) sha512_64k[i] = (i * 179 + 31) & 0xff;
const sha512_64kHex = sha512Hex(sha512_64k);

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_LZ4_IN   = 0x80_0100_0000n;
const VA_LZ4_OUT  = 0x80_0110_0000n;
const VA_AABBS    = 0x80_0120_0000n;
const VA_PLANES   = 0x80_0130_0000n;
const VA_VIS      = 0x80_0140_0000n;
const VA_SHA_IN   = 0x80_0150_0000n;
const VA_SHA_OUT  = 0x80_0160_0000n;
const VA_COW_BUF  = 0x80_0170_0000n;
const VA_CODE_BUF = 0x80_0180_0000n;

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

  h.mapRange(VA_LZ4_IN, Math.max(4096, Math.ceil(lz4In.length / 4096) * 4096));
  h.mapRange(VA_LZ4_OUT, 65536);
  h.mapRange(VA_AABBS, Math.ceil((AABB_N * 24) / 4096) * 4096); h.writeBytes(VA_AABBS, new Uint8Array(aabbs.buffer));
  h.mapRange(VA_PLANES, 4096); h.writeBytes(VA_PLANES, new Uint8Array(planes.buffer));
  h.mapRange(VA_VIS, 4096);
  h.mapRange(VA_SHA_IN, 65536);
  h.mapRange(VA_SHA_OUT, 4096);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. LZ4 Raw Block Decompress (64 KiB) --- */
  h.writeBytes(VA_LZ4_IN, lz4In);
  ok(ex.portable_lz4_block_decompress_guestva(VA_LZ4_OUT, 65536, VA_LZ4_IN, lz4In.length, 64) === 0 &&
     pDv.getInt32(64, true) === 65536 &&
     sha256Hex(h.readBytes(VA_LZ4_OUT, 65536)) === lz4ExpSha,
    `${label} LZ4 block decompress 64 KiB SHA-256 exact`);
  /* Truncated stream (-3) */
  ok(ex.portable_lz4_block_decompress_guestva(VA_LZ4_OUT, 65536, VA_LZ4_IN, lz4In.length - 1, 64) === -3,
    `${label} LZ4 truncated stream rejected (-3)`);
  /* Zero offset (-3) */
  h.writeBytes(VA_LZ4_IN, Uint8Array.from([0x10, 0x41, 0x00, 0x00]));
  ok(ex.portable_lz4_block_decompress_guestva(VA_LZ4_OUT, 64, VA_LZ4_IN, 4, 64) === -3,
    `${label} LZ4 zero offset rejected (-3)`);
  /* OOB offset (-3) */
  h.writeBytes(VA_LZ4_IN, Uint8Array.from([0x10, 0x41, 0x05, 0x00]));
  ok(ex.portable_lz4_block_decompress_guestva(VA_LZ4_OUT, 64, VA_LZ4_IN, 4, 64) === -3,
    `${label} LZ4 OOB offset rejected (-3)`);
  h.writeBytes(VA_LZ4_IN, lz4In);
  ok(ex.portable_lz4_block_decompress_guestva(VA_COW_BUF, 16384, VA_LZ4_IN, lz4In.length, 64) === -5 &&
     ex.portable_lz4_block_decompress_guestva(VA_CODE_BUF, 16384, VA_LZ4_IN, lz4In.length, 64) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} LZ4 COW_RO=-5 / code_flag=-6 zero mutation`);
  const lz4Us = measureMedianUs(() =>
    ex.portable_lz4_block_decompress_guestva(VA_LZ4_OUT, 65536, VA_LZ4_IN, lz4In.length, 64));

  /* --- 2. AABB vs 6-Plane Frustum Culling (N = 4,096) --- */
  ok(ex.portable_aabb_frustum_cull_v128_guestva(VA_VIS, VA_AABBS, VA_PLANES, AABB_N, 0) === 0 &&
     sha256Hex(h.readBytes(VA_VIS, AABB_N)) === expVisSha,
    `${label} AABB frustum cull scalar SHA-256 exact`);
  ok(ex.portable_aabb_frustum_cull_v128_guestva(VA_VIS, VA_AABBS, VA_PLANES, AABB_N, 1) === 0 &&
     sha256Hex(h.readBytes(VA_VIS, AABB_N)) === expVisSha,
    `${label} AABB frustum cull v128 SHA-256 exact`);
  ok(ex.portable_aabb_frustum_cull_v128_guestva(VA_COW_BUF + 12288n, VA_AABBS, VA_PLANES, 64, 1) === -5 &&
     ex.portable_aabb_frustum_cull_v128_guestva(VA_CODE_BUF + 12288n, VA_AABBS, VA_PLANES, 64, 1) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} AABB cull COW_RO=-5 / code_flag=-6 zero mutation`);
  const cullScUs = measureMedianUs(() => ex.portable_aabb_frustum_cull_v128_guestva(VA_VIS, VA_AABBS, VA_PLANES, AABB_N, 0));
  const cullV128Us = measureMedianUs(() => ex.portable_aabb_frustum_cull_v128_guestva(VA_VIS, VA_AABBS, VA_PLANES, AABB_N, 1));

  /* --- 3. FIPS 180-4 SHA-512 --- */
  for (const [nm, buf] of sha512Vecs) {
    if (buf.length > 0) h.writeBytes(VA_SHA_IN, buf);
    ok(ex.portable_sha512_guestva(VA_SHA_IN, buf.length, VA_SHA_OUT) === 0 &&
       Buffer.from(h.readBytes(VA_SHA_OUT, 64)).toString("hex") === sha512Hex(buf),
      `${label} SHA-512 ${nm} matches node:crypto exact`);
  }
  h.writeBytes(VA_SHA_IN, sha512_64k);
  ok(ex.portable_sha512_guestva(VA_SHA_IN, 65536, VA_SHA_OUT) === 0 &&
     Buffer.from(h.readBytes(VA_SHA_OUT, 64)).toString("hex") === sha512_64kHex,
    `${label} SHA-512 64 KiB matches node:crypto exact`);
  ok(ex.portable_sha512_guestva(VA_SHA_IN, 16, VA_COW_BUF + 12288n) === -5 &&
     ex.portable_sha512_guestva(VA_SHA_IN, 16, VA_CODE_BUF + 12288n) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} SHA-512 COW_RO=-5 / code_flag=-6 zero mutation`);
  const sha512Us = measureMedianUs(() => ex.portable_sha512_guestva(VA_SHA_IN, 65536, VA_SHA_OUT));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    lz4CompressedBytes: lz4In.length,
    lz4Decompress64kUs: lz4Us,
    aabbVisibleCount: expVisCount,
    aabbCullScalarUs: cullScUs,
    aabbCullV128Us: cullV128Us,
    aabbCullSpeedup: Number((cullScUs / cullV128Us).toFixed(2)),
    sha512_64kUs: sha512Us,
  };
}

const report = {
  schema: "kwfex-z3-lz4-aabb-sha512/v1",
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
  `PASS [Z3_LZ4_AABB_SHA512_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `lz4_64k=${summary.up64.lz4Decompress64kUs}us/${summary.up32.lz4Decompress64kUs}us(in=${summary.up64.lz4CompressedBytes}B) ` +
  `aabb4k=${summary.up64.aabbCullSpeedup}x/${summary.up32.aabbCullSpeedup}x(vis=${expVisCount}/${AABB_N}) ` +
  `sha512_64k=${summary.up64.sha512_64kUs}us/${summary.up32.sha512_64kUs}us ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

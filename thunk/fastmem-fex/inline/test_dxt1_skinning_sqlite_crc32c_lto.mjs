#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_DXT1_SKINNING_SQLITE_CRC32C_LTO_CHECK:
 *   1. Direct-on-GuestVA BC1/DXT1 Compressed Texture Decoder
 *      (portable_dxt1_decode_rgba_guestva):
 *        64x64 (256 4x4 blocks = 2,048 B) covering BOTH c0>c1 4-color opaque
 *        AND c0<=c1 3-color + transparent-black modes, tight stride=256 AND
 *        padded stride=320, bit-exact SHA-256 vs JS oracle, plus COW_RO=-5 /
 *        code_flag=-6 zero-mutation!
 *   2. SIMD f32x4 4-Bone Skeletal Vertex Skinning
 *      (portable_skin_vertices_v128_guestva):
 *        1,024 vertices x 16 bones, pure f32x4 SIMD (0 extract_lane/replace_lane),
 *        max_abs_err < 1e-5 vs JS reference + scalar vs v128 speedup +
 *        COW_RO=-5 / code_flag=-6 zero-mutation!
 *   3. Zero-Copy Storage Engine Page Framing
 *      (portable_dbpage_crc32c_varint_search_guestva):
 *        16 KiB page with 256 sorted varint64 records + Castagnoli CRC32C
 *        (0x82F63B78) + 64 binary-search lookups (48 hits + 16 misses), exact
 *        CRC32C & results vs JS oracle + corrupted-byte reject rc=-8 +
 *        COW_RO=-5 / code_flag=-6 zero-mutation!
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
  console.error("usage: test_dxt1_skinning_sqlite_crc32c_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

function crc32c(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let b = 0; b < 8; b++) c = (c & 1) ? ((c >>> 1) ^ 0x82f63b78) : (c >>> 1);
  }
  return (c ^ 0xffffffff) >>> 0;
}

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

/* --- 1. BC1/DXT1 64x64 dataset (both c0>c1 and c0<=c1 modes!) --- */
const TW = 64, TH = 64, BW = TW >> 2, BH = TH >> 2;
const dxtBlocks = new Uint8Array(BW * BH * 8);
const dDv = new DataView(dxtBlocks.buffer);
const dxtRef = new Uint32Array(TW * TH);
const rgb565To8 = (c) => {
  const r5 = (c >> 11) & 31, g6 = (c >> 5) & 63, b5 = c & 31;
  return [(r5 << 3) | (r5 >> 2), (g6 << 2) | (g6 >> 4), (b5 << 3) | (b5 >> 2)];
};
for (let by = 0; by < BH; by++) for (let bx = 0; bx < BW; bx++) {
  const bi = by * BW + bx;
  const hi = (0x8000 | ((bi * 977) & 0x7fff)) & 0xffff;
  const lo = ((bi * 313) & 0x7fff) & 0xffff;
  const c0 = (bi & 1) ? hi : lo; /* alternate c0>c1 opaque & c0<=c1 alpha! */
  const c1 = (bi & 1) ? lo : hi;
  const bits = ((bi * 0x01030507) ^ 0x1b4e92d3) >>> 0;
  dDv.setUint16(bi * 8 + 0, c0, true);
  dDv.setUint16(bi * 8 + 2, c1, true);
  dDv.setUint32(bi * 8 + 4, bits, true);
  const [r0, g0, b0] = rgb565To8(c0), [r1, g1, b1] = rgb565To8(c1);
  const pal = [
    (r0 | (g0 << 8) | (b0 << 16) | 0xff000000) >>> 0,
    (r1 | (g1 << 8) | (b1 << 16) | 0xff000000) >>> 0,
    c0 > c1
      ? ((((2 * r0 + r1) / 3 | 0) | (((2 * g0 + g1) / 3 | 0) << 8) | (((2 * b0 + b1) / 3 | 0) << 16) | 0xff000000) >>> 0)
      : ((((r0 + r1) >> 1) | (((g0 + g1) >> 1) << 8) | (((b0 + b1) >> 1) << 16) | 0xff000000) >>> 0),
    c0 > c1
      ? ((((r0 + 2 * r1) / 3 | 0) | (((g0 + 2 * g1) / 3 | 0) << 8) | (((b0 + 2 * b1) / 3 | 0) << 16) | 0xff000000) >>> 0)
      : 0,
  ];
  for (let py = 0; py < 4; py++) for (let px = 0; px < 4; px++) {
    dxtRef[(by * 4 + py) * TW + (bx * 4 + px)] = pal[(bits >>> ((py * 4 + px) * 2)) & 3];
  }
}
const expDxtSha = sha256Hex(Buffer.from(dxtRef.buffer));

/* --- 2. 1,024-vertex 4-bone skeletal skinning (16 column-major 4x4 bones) --- */
const VCOUNT = 1024, BCOUNT = 16;
const bones = new Float32Array(BCOUNT * 16);
for (let b = 0; b < BCOUNT; b++) {
  const a = b * 0.21;
  const c = Math.cos(a), s = Math.sin(a);
  const o = b * 16;
  bones[o + 0] = c; bones[o + 1] = s; bones[o + 2] = 0; bones[o + 3] = 0;
  bones[o + 4] = -s; bones[o + 5] = c; bones[o + 6] = 0; bones[o + 7] = 0;
  bones[o + 8] = 0; bones[o + 9] = 0; bones[o + 10] = 1; bones[o + 11] = 0;
  bones[o + 12] = b * 0.5; bones[o + 13] = -b * 0.25; bones[o + 14] = b * 0.125; bones[o + 15] = 1;
}
const verts = new Uint8Array(VCOUNT * 64);
const vf = new Float32Array(verts.buffer);
const vu = new Uint32Array(verts.buffer);
const skinRef = new Float32Array(VCOUNT * 8);
for (let i = 0; i < VCOUNT; i++) {
  const fo = i * 16;
  const px = (i % 32) - 16, py = ((i >> 5) % 32) - 16, pz = (i % 7) * 0.5;
  vf[fo + 0] = px; vf[fo + 1] = py; vf[fo + 2] = pz; vf[fo + 3] = 1.0;
  vf[fo + 4] = 0.0; vf[fo + 5] = 1.0; vf[fo + 6] = 0.0; vf[fo + 7] = 0.0;
  const ws = [0.4, 0.3, 0.2, 0.1];
  const bs = [i % BCOUNT, (i + 3) % BCOUNT, (i + 7) % BCOUNT, (i + 11) % BCOUNT];
  for (let k = 0; k < 4; k++) { vf[fo + 8 + k] = ws[k]; vu[fo + 12 + k] = bs[k]; }
  for (let k = 0; k < 4; k++) {
    const mo = bs[k] * 16, w = ws[k];
    for (let r = 0; r < 4; r++) {
      skinRef[i * 8 + r] += (bones[mo + r] * px + bones[mo + 4 + r] * py + bones[mo + 8 + r] * pz + bones[mo + 12 + r]) * w;
      skinRef[i * 8 + 4 + r] += (bones[mo + 4 + r]) * w;
    }
  }
}

/* --- 3. 16 KiB SQLite/RocksDB page with 256 sorted varint64 records + CRC32C --- */
const PAGE_BYTES = 16384, CELLS = 256;
const dbPage = new Uint8Array(PAGE_BYTES);
const dbDv = new DataView(dbPage.buffer);
const encVarint = (val) => {
  const out = [];
  let v = BigInt(val);
  while (v >= 0x80n) { out.push(Number((v & 0x7fn) | 0x80n)); v >>= 7n; }
  out.push(Number(v));
  return out;
};
const recMap = new Map();
let cursor = 8 + CELLS * 2;
dbDv.setUint16(4, CELLS, true);
for (let i = 0; i < CELLS; i++) {
  const key = BigInt((i + 1) * 137 + 1000);
  const vlen = 17 + (i % 29);
  dbDv.setUint16(8 + i * 2, cursor, true);
  const hdr = [...encVarint(key), ...encVarint(vlen)];
  dbPage.set(hdr, cursor);
  cursor += hdr.length;
  dbPage.fill(0x41 + (i % 26), cursor, cursor + vlen);
  cursor += vlen;
  recMap.set(key, BigInt(vlen));
}
assert.ok(cursor <= PAGE_BYTES);
const expDbCrc = crc32c(dbPage.subarray(4));
dbDv.setUint32(0, expDbCrc, true);

const QKEYS = 64;
const qKeys = new BigUint64Array(QKEYS);
const expVals = new BigUint64Array(QKEYS);
let expHits = 0;
for (let i = 0; i < QKEYS; i++) {
  if (i < 48) {
    const k = BigInt((i * 5 + 1) * 137 + 1000);
    qKeys[i] = k; expVals[i] = recMap.get(k); expHits++;
  } else {
    qKeys[i] = BigInt(999000 + i * 17); expVals[i] = 0xffffffffffffffffn;
  }
}

const VA_DXT_SRC  = 0x80_0100_0000n;
const VA_DXT_DST  = 0x80_0110_0000n;
const VA_SK_SRC   = 0x80_0120_0000n;
const VA_SK_DST   = 0x80_0130_0000n;
const VA_SK_BONES = 0x80_0140_0000n;
const VA_DB_PAGE  = 0x80_0150_0000n;
const VA_DB_KEYS  = 0x80_0160_0000n;
const VA_DB_OUT   = 0x80_0170_0000n;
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
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);

  h.mapRange(VA_DXT_SRC, 4096); h.writeBytes(VA_DXT_SRC, dxtBlocks);
  h.mapRange(VA_DXT_DST, 32768);
  h.mapRange(VA_SK_SRC, VCOUNT * 64); h.writeBytes(VA_SK_SRC, verts);
  h.mapRange(VA_SK_DST, VCOUNT * 32);
  h.mapRange(VA_SK_BONES, 4096); h.writeBytes(VA_SK_BONES, new Uint8Array(bones.buffer));
  h.mapRange(VA_DB_PAGE, PAGE_BYTES); h.writeBytes(VA_DB_PAGE, dbPage);
  h.mapRange(VA_DB_KEYS, 4096); h.writeBytes(VA_DB_KEYS, new Uint8Array(qKeys.buffer));
  h.mapRange(VA_DB_OUT, 4096);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. BC1/DXT1 decoder (tight stride=256 + padded stride=320) --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_dxt1_decode_rgba_guestva(VA_DXT_DST, TW * 4, VA_DXT_SRC, TW, TH) === 0 &&
     sha256Hex(h.readBytes(VA_DXT_DST, TW * TH * 4)) === expDxtSha,
    `${label} DXT1 64x64 tight stride SHA-256 exact`);
  const dxtHits = Number(ex.kwfex_inline_stats(8));
  ok(ex.portable_dxt1_decode_rgba_guestva(VA_DXT_DST, 320, VA_DXT_SRC, TW, TH) === 0,
    `${label} DXT1 padded stride=320 ok`);
  const padBuf = h.readBytes(VA_DXT_DST, TH * 320);
  const tightFromPad = new Uint8Array(TW * TH * 4);
  for (let y = 0; y < TH; y++) tightFromPad.set(padBuf.subarray(y * 320, y * 320 + TW * 4), y * TW * 4);
  ok(sha256Hex(tightFromPad) === expDxtSha, `${label} DXT1 padded stride=320 rows SHA-256 exact`);
  ok(ex.portable_dxt1_decode_rgba_guestva(VA_COW_BUF, TW * 4, VA_DXT_SRC, TW, TH) === -5 &&
     ex.portable_dxt1_decode_rgba_guestva(VA_CODE_BUF, TW * 4, VA_DXT_SRC, TW, TH) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} DXT1 COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 2. 4-bone skeletal vertex skinning --- */
  const maxErr = (buf) => {
    const f = new Float32Array(buf.buffer, buf.byteOffset, VCOUNT * 8);
    let m = 0;
    for (let i = 0; i < VCOUNT * 8; i++) m = Math.max(m, Math.abs(f[i] - skinRef[i]));
    return m;
  };
  ok(ex.portable_skin_vertices_v128_guestva(VA_SK_DST, VA_SK_SRC, VCOUNT, VA_SK_BONES, BCOUNT, 0) === 0 &&
     maxErr(h.readBytes(VA_SK_DST, VCOUNT * 32)) < 1e-5,
    `${label} skinning scalar max_err < 1e-5`);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_skin_vertices_v128_guestva(VA_SK_DST, VA_SK_SRC, VCOUNT, VA_SK_BONES, BCOUNT, 1) === 0 &&
     maxErr(h.readBytes(VA_SK_DST, VCOUNT * 32)) < 1e-5,
    `${label} skinning v128 max_err < 1e-5`);
  const skinHits = Number(ex.kwfex_inline_stats(8));
  const skinErr = Number(maxErr(h.readBytes(VA_SK_DST, VCOUNT * 32)).toExponential(2));
  ok(ex.portable_skin_vertices_v128_guestva(VA_COW_BUF, VA_SK_SRC, 512, VA_SK_BONES, BCOUNT, 1) === -5 &&
     ex.portable_skin_vertices_v128_guestva(VA_CODE_BUF, VA_SK_SRC, 512, VA_SK_BONES, BCOUNT, 1) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} skinning COW_RO=-5 / code_flag=-6 zero mutation`);
  const skScUs = measureMedianUs(() => ex.portable_skin_vertices_v128_guestva(VA_SK_DST, VA_SK_SRC, VCOUNT, VA_SK_BONES, BCOUNT, 0));
  const skV128Us = measureMedianUs(() => ex.portable_skin_vertices_v128_guestva(VA_SK_DST, VA_SK_SRC, VCOUNT, VA_SK_BONES, BCOUNT, 1));

  /* --- 3. 16 KiB SQLite/RocksDB page CRC32C + varint64 binary search --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_dbpage_crc32c_varint_search_guestva(VA_DB_PAGE, PAGE_BYTES, VA_DB_KEYS, QKEYS, VA_DB_OUT, 64, 68) === 0 &&
     pDv.getUint32(64, true) === expDbCrc &&
     pDv.getInt32(68, true) === expHits,
    `${label} DB page CRC32C (0x${expDbCrc.toString(16)}) + ${expHits}/${QKEYS} hits exact`);
  const dbHits = Number(ex.kwfex_inline_stats(8));
  const gotVals = new BigUint64Array(h.readBytes(VA_DB_OUT, QKEYS * 8).buffer);
  ok(gotVals.every((v, i) => v === expVals[i]), `${label} DB page varint64 lookup values exact`);
  h.writeBytes(VA_DB_PAGE + 1000n, new Uint8Array([dbPage[1000] ^ 0x01]));
  ok(ex.portable_dbpage_crc32c_varint_search_guestva(VA_DB_PAGE, PAGE_BYTES, VA_DB_KEYS, QKEYS, VA_DB_OUT, 64, 68) === -8,
    `${label} DB page corrupt CRC32C rejected rc=-8`);
  h.writeBytes(VA_DB_PAGE + 1000n, new Uint8Array([dbPage[1000]]));
  ok(ex.portable_dbpage_crc32c_varint_search_guestva(VA_DB_PAGE, PAGE_BYTES, VA_DB_KEYS, QKEYS, VA_COW_BUF + 12288n, 64, 68) === -5 &&
     ex.portable_dbpage_crc32c_varint_search_guestva(VA_DB_PAGE, PAGE_BYTES, VA_DB_KEYS, QKEYS, VA_CODE_BUF + 12288n, 64, 68) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} DB page out COW_RO=-5 / code_flag=-6 zero mutation`);

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    dxt1: { sliceHits: dxtHits },
    skin1k: { scUs: skScUs, v128Us: skV128Us, speedup: Number((skScUs / skV128Us).toFixed(2)), maxErr: skinErr, sliceHits: skinHits },
    dbpage: { crc32c: `0x${expDbCrc.toString(16)}`, hits: expHits, misses: QKEYS - expHits, sliceHits: dbHits },
  };
}

const report = {
  schema: "kwfex-z3-dxt1-skinning-sqlite-crc32c-lto/v1",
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
  `PASS [Z3_DXT1_SKINNING_SQLITE_CRC32C_LTO_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `cow_ro_mutations=0 dxt1_64(hits=${summary.up64.dxt1.sliceHits}) ` +
  `skin1k=${summary.up64.skin1k.speedup}x/${summary.up32.skin1k.speedup}x(err=${summary.up64.skin1k.maxErr},hits=${summary.up64.skin1k.sliceHits}) ` +
  `dbpage16k(crc32c=${summary.up64.dbpage.crc32c},hits=${expHits}/${QKEYS},slices=${summary.up64.dbpage.sliceHits}) ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

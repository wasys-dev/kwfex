#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_MEDIA_VERTEX_CRYPTO_CHECK:
 *   1. portable_yuv420p_to_rgba8888_bt709_guestva (3-plane YUV420p -> RGBA8888 BT.709,
 *      SIMD128 i32x4 vs scalar vs JS reference SHA-256 parity + 4-plane fault atomicity).
 *   2. portable_f16_to_f32_vertex_guestva (IEEE-754 binary16 -> binary32 via dual cursor +
 *      SIMD128 fast path; exhaustively verifies ALL 65,536 possible f16 bit patterns —
 *      normals, subnormals, +0/-0, +Inf/-Inf, NaN — bit-exact!).
 *   3. portable_crc32c_castagnoli_guestva (0x82F63B78 slicing-by-8 vs bytewise; verifies
 *      RFC 3720 "123456789" === 0xe3069283 + 64 KiB payload + unmapped fault).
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
  console.error("usage: test_media_vertex_crypto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

function yuvBt709Ref(yBuf, uBuf, vBuf, w, h) {
  const cw = w >> 1;
  const out = new Uint8Array(w * h * 4);
  const dv = new DataView(out.buffer);
  for (let row = 0; row < h; row++) {
    for (let x = 0; x < w; x++) {
      const c = yBuf[row * w + x] - 16;
      const d = uBuf[(row >> 1) * cw + (x >> 1)] - 128;
      const e = vBuf[(row >> 1) * cw + (x >> 1)] - 128;
      let r = (298 * c + 459 * e + 128) >> 8;
      let g = (298 * c - 55 * d - 136 * e + 128) >> 8;
      let b = (298 * c + 541 * d + 128) >> 8;
      if (r < 0) r = 0; else if (r > 255) r = 255;
      if (g < 0) g = 0; else if (g > 255) g = 255;
      if (b < 0) b = 0; else if (b > 255) b = 255;
      dv.setUint32((row * w + x) * 4, (r | (g << 8) | (b << 16) | 0xff000000) >>> 0, true);
    }
  }
  return out;
}

function f16ToF32BitsRef(h) {
  const sign = ((h & 0x8000) << 16) >>> 0;
  const exp = (h >>> 10) & 0x1f;
  let mant = h & 0x03ff;
  if (exp === 0) {
    if (mant === 0) return sign;
    let e = -14;
    while ((mant & 0x0400) === 0) { mant <<= 1; e--; }
    mant &= 0x03ff;
    return (sign | ((e + 127) << 23) | (mant << 13)) >>> 0;
  }
  if (exp === 31) return (sign | 0x7f800000 | (mant << 13)) >>> 0;
  return (sign | ((exp + 112) << 23) | (mant << 13)) >>> 0;
}

function crc32cRef(buf, init = 0) {
  let c = (init ^ 0xffffffff) >>> 0;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c & 1) ? ((c >>> 1) ^ 0x82f63b78) >>> 0 : (c >>> 1);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/* Test payloads */
const W = 256, H = 256, CW = W >> 1, CH = H >> 1, IMG_BYTES = W * H * 4;
const yBuf = new Uint8Array(W * H);
const uBuf = new Uint8Array(CW * CH);
const vBuf = new Uint8Array(CW * CH);
for (let i = 0; i < yBuf.length; i++) yBuf[i] = (i * 29 + 16) & 0xff;
for (let i = 0; i < uBuf.length; i++) uBuf[i] = (i * 43 + 31) & 0xff;
for (let i = 0; i < vBuf.length; i++) vBuf[i] = (i * 67 + 19) & 0xff;
const expYuvSha = sha256Hex(yuvBt709Ref(yBuf, uBuf, vBuf, W, H));

/* Exhaustive ALL 65,536 IEEE-754 binary16 bit patterns! */
const f16All = new Uint8Array(65536 * 2);
const f16AllDv = new DataView(f16All.buffer);
const f32AllRef = new Uint8Array(65536 * 4);
const f32AllRefDv = new DataView(f32AllRef.buffer);
for (let i = 0; i < 65536; i++) {
  f16AllDv.setUint16(i * 2, i, true);
  f32AllRefDv.setUint32(i * 4, f16ToF32BitsRef(i), true);
}
const expF16AllSha = sha256Hex(f32AllRef);
/* Normal-only vertex buffer for SIMD128 fast-path benchmarking (65,536 halves) */
const f16Norm = new Uint8Array(65536 * 2);
const f16NormDv = new DataView(f16Norm.buffer);
for (let i = 0; i < 65536; i++) {
  const exp = 1 + (i % 30);
  const mant = (i * 37) & 0x3ff;
  f16NormDv.setUint16(i * 2, ((i & 1) << 15) | (exp << 10) | mant, true);
}

const rfcVec = Buffer.from("123456789", "ascii");
const data64k = new Uint8Array(65536);
for (let i = 0; i < data64k.length; i++) data64k[i] = (i * 173 + 29) & 0xff;
const expCrc64k = crc32cRef(data64k, 0);

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_YUV_Y    = 0x80_0100_0000n;
const VA_YUV_U    = 0x80_0110_0000n;
const VA_YUV_V    = 0x80_0120_0000n;
const VA_YUV_DST  = 0x80_0130_0000n;
const VA_F16_ALL  = 0x80_0140_0000n;
const VA_F16_NORM = 0x80_0150_0000n;
const VA_F32_DST  = 0x80_0160_0000n;
const VA_CRC_RFC  = 0x80_0170_0000n;
const VA_CRC_64K  = 0x80_0180_0000n;
const VA_COW_RECT = 0x80_0190_0000n;
const VA_CODE_RECT = 0x80_01a0_0000n;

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

  h.mapRange(VA_YUV_Y, W * H); h.writeBytes(VA_YUV_Y, yBuf);
  h.mapRange(VA_YUV_U, CW * CH); h.writeBytes(VA_YUV_U, uBuf);
  h.mapRange(VA_YUV_V, CW * CH); h.writeBytes(VA_YUV_V, vBuf);
  h.mapRange(VA_YUV_DST, IMG_BYTES);
  h.mapRange(VA_F16_ALL, 65536 * 2); h.writeBytes(VA_F16_ALL, f16All);
  h.mapRange(VA_F16_NORM, 65536 * 2); h.writeBytes(VA_F16_NORM, f16Norm);
  h.mapRange(VA_F32_DST, 65536 * 4);
  h.mapRange(VA_CRC_RFC, 4096); h.writeBytes(VA_CRC_RFC, rfcVec);
  h.mapRange(VA_CRC_64K, 65536); h.writeBytes(VA_CRC_64K, data64k);
  h.mapRange(VA_COW_RECT, IMG_BYTES, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_RECT, IMG_BYTES, { lastPageFault: "code", fillByte: 0x22 });

  /* 1. BT.709 YUV420p -> RGBA8888 (scalar + SIMD128 SHA-256 exact + 4-plane fault atomicity) */
  ok(ex.portable_yuv420p_to_rgba8888_bt709_guestva(VA_YUV_DST, BigInt(W * 4), VA_YUV_Y, BigInt(W), VA_YUV_U, BigInt(CW), VA_YUV_V, BigInt(CW), W, H, 0) === 0 &&
     sha256Hex(h.readBytes(VA_YUV_DST, IMG_BYTES)) === expYuvSha,
    `${label} yuv420p bt709 scalar SHA-256 exact`);
  ok(ex.portable_yuv420p_to_rgba8888_bt709_guestva(VA_YUV_DST, BigInt(W * 4), VA_YUV_Y, BigInt(W), VA_YUV_U, BigInt(CW), VA_YUV_V, BigInt(CW), W, H, 1) === 0 &&
     sha256Hex(h.readBytes(VA_YUV_DST, IMG_BYTES)) === expYuvSha,
    `${label} yuv420p bt709 v128 SHA-256 exact`);
  ok(ex.portable_yuv420p_to_rgba8888_bt709_guestva(VA_COW_RECT, BigInt(W * 4), VA_YUV_Y, BigInt(W), VA_YUV_U, BigInt(CW), VA_YUV_V, BigInt(CW), W, H, 1) === -5 &&
     ex.portable_yuv420p_to_rgba8888_bt709_guestva(VA_CODE_RECT, BigInt(W * 4), VA_YUV_Y, BigInt(W), VA_YUV_U, BigInt(CW), VA_YUV_V, BigInt(CW), W, H, 1) === -6 &&
     h.readBytes(VA_COW_RECT, 4096).every((b) => b === 0x11) &&
     h.readBytes(VA_CODE_RECT, 4096).every((b) => b === 0x22),
    `${label} yuv420p last-row COW_RO=-5 / code_flag=-6 zero partial mutation`);
  const yuvScUs = measureMedianUs(() => ex.portable_yuv420p_to_rgba8888_bt709_guestva(VA_YUV_DST, BigInt(W * 4), VA_YUV_Y, BigInt(W), VA_YUV_U, BigInt(CW), VA_YUV_V, BigInt(CW), W, H, 0));
  const yuvV128Us = measureMedianUs(() => ex.portable_yuv420p_to_rgba8888_bt709_guestva(VA_YUV_DST, BigInt(W * 4), VA_YUV_Y, BigInt(W), VA_YUV_U, BigInt(CW), VA_YUV_V, BigInt(CW), W, H, 1));

  /* 2. Exhaustive ALL 65,536 IEEE-754 f16 -> f32 bit patterns + SIMD128 speedup on normals */
  ok(ex.portable_f16_to_f32_vertex_guestva(VA_F32_DST, VA_F16_ALL, 65536, 0) === 0 &&
     sha256Hex(h.readBytes(VA_F32_DST, 65536 * 4)) === expF16AllSha,
    `${label} f16->f32 scalar all 65,536 bit patterns SHA-256 exact`);
  ok(ex.portable_f16_to_f32_vertex_guestva(VA_F32_DST, VA_F16_ALL, 65536, 1) === 0 &&
     sha256Hex(h.readBytes(VA_F32_DST, 65536 * 4)) === expF16AllSha,
    `${label} f16->f32 v128 all 65,536 bit patterns SHA-256 exact`);
  ok(ex.portable_f16_to_f32_vertex_guestva(VA_COW_RECT + BigInt(IMG_BYTES - 8192), VA_F16_NORM, 2048, 1) === -5 &&
     ex.portable_f16_to_f32_vertex_guestva(VA_CODE_RECT + BigInt(IMG_BYTES - 8192), VA_F16_NORM, 2048, 1) === -6 &&
     h.readBytes(VA_COW_RECT + BigInt(IMG_BYTES - 8192), 4096).every((b) => b === 0x11) &&
     h.readBytes(VA_CODE_RECT + BigInt(IMG_BYTES - 8192), 4096).every((b) => b === 0x22),
    `${label} f16->f32 last-page COW_RO=-5 / code_flag=-6 zero partial mutation`);
  const f16ScUs = measureMedianUs(() => ex.portable_f16_to_f32_vertex_guestva(VA_F32_DST, VA_F16_NORM, 65536, 0));
  const f16V128Us = measureMedianUs(() => ex.portable_f16_to_f32_vertex_guestva(VA_F32_DST, VA_F16_NORM, 65536, 1));

  /* 3. Castagnoli CRC32C (RFC 3720 "123456789" === 0xe3069283 + 64 KiB slicing-by-8 speedup) */
  ok(ex.portable_crc32c_castagnoli_guestva(VA_CRC_RFC, 9, 0, 64, 0) === 0 && pDv.getUint32(64, true) === 0xe3069283 &&
     ex.portable_crc32c_castagnoli_guestva(VA_CRC_RFC, 9, 0, 64, 1) === 0 && pDv.getUint32(64, true) === 0xe3069283,
    `${label} crc32c RFC 3720 vector 0xe3069283 exact`);
  ok(ex.portable_crc32c_castagnoli_guestva(VA_CRC_64K, 65536, 0, 64, 0) === 0 && pDv.getUint32(64, true) === expCrc64k &&
     ex.portable_crc32c_castagnoli_guestva(VA_CRC_64K, 65536, 0, 64, 1) === 0 && pDv.getUint32(64, true) === expCrc64k,
    `${label} crc32c 64 KiB bytewise == slice8 == JS ref exact`);
  const crcScUs = measureMedianUs(() => ex.portable_crc32c_castagnoli_guestva(VA_CRC_64K, 65536, 0, 64, 0));
  const crcS8Us = measureMedianUs(() => ex.portable_crc32c_castagnoli_guestva(VA_CRC_64K, 65536, 0, 64, 1));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    yuv420p_bt709_256x256: { scalarUs: yuvScUs, v128Us: yuvV128Us, speedup: Number((yuvScUs / yuvV128Us).toFixed(2)) },
    f16_to_f32_64k_norm: { scalarUs: f16ScUs, v128Us: f16V128Us, speedup: Number((f16ScUs / f16V128Us).toFixed(2)), exhaustive65536: true },
    crc32c_64k: { byteUs: crcScUs, slice8Us: crcS8Us, speedup: Number((crcScUs / crcS8Us).toFixed(2)) },
  };
}

const report = {
  schema: "kwfex-z3-media-vertex-crypto/v1",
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
  `PASS [Z3_MEDIA_VERTEX_CRYPTO_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `yuv420p=${summary.up64.yuv420p_bt709_256x256.speedup}x/${summary.up32.yuv420p_bt709_256x256.speedup}x ` +
  `f16_to_f32=${summary.up64.f16_to_f32_64k_norm.speedup}x/${summary.up32.f16_to_f32_64k_norm.speedup}x(65536_exact=true) ` +
  `crc32c=${summary.up64.crc32c_64k.speedup}x/${summary.up32.crc32c_64k.speedup}x ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

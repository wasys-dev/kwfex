#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_IOVEC_LZ4_AUDIO_MIXER_LTO_CHECK:
 *   1. Scatter-Gather iovec GuestVA DMA (kwfex_gva_iovec_t):
 *        - portable_iovec_scatter_copy_guestva: two-phase atomic preflight
 *          across 4 non-contiguous multi-page segments (COW_RO=-5, code_flag=-6,
 *          unmapped=-1, 64-bit wraparound=-3 on segment #2 -> 0 bytes written
 *          to segments 0..1!).
 *        - portable_iovec_gather_crc32_guestva: streaming IEEE CRC-32 across
 *          non-contiguous segments (matches JS CRC-32 exact).
 *        - portable_iovec_scatter_resumable_guestva: mid-vector COW_RO fault
 *          at segment #2 -> out_done_idx===2, resolve COW -> resume from #2 ->
 *          exact full parity!
 *   2. Zero-Copy LZ4 Block Decompress + Fused xxHash32 LTO
 *      (portable_lz4_xxh32_lto_guestva):
 *        Real LZ4 block (extended 255 lit/match lengths, dist=1 RLE, dist=2,3,4,8
 *        overlaps, multi-page matches) across 64 KiB -> bit-exact SHA-256 +
 *        xxHash32 (seed=0) vs independent JS oracle + <= 4 slice hits +
 *        COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation!
 *   3. SIMD f32x4 Circular Ring-Buffer Audio Mixer & Linear Resampler
 *      (portable_audio_ring_mixer_v128_guestva):
 *        4 stereo f32 voices with per-voice gain + Q16.16 linear resampling +
 *        [-1, 1] clamp wrapping across end-to-start boundary of a GuestVA ring
 *        buffer (2-segment wrap split!), max_abs_err < 1e-6 vs JS ref,
 *        COW_RO=-5 / code_flag=-6 ring-page protection!
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_iovec_lz4_audio_mixer_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

function crc32Ieee(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let b = 0; b < 8; b++) c = (c & 1) ? ((c >>> 1) ^ 0xedb88320) : (c >>> 1);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function xxHash32(buf) {
  const P1 = 0x9e3779b1, P2 = 0x85ebca77, P3 = 0xc2b2ae3d, P4 = 0x27d4eb2f, P5 = 0x165667b1;
  const rotl = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;
  const mul = Math.imul;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let i = 0, h;
  if (buf.length >= 16) {
    let v1 = (P1 + P2) >>> 0, v2 = P2, v3 = 0, v4 = (-P1) >>> 0;
    while (i + 16 <= buf.length) {
      v1 = mul(rotl((v1 + mul(dv.getUint32(i + 0, true), P2)) >>> 0, 13), P1) >>> 0;
      v2 = mul(rotl((v2 + mul(dv.getUint32(i + 4, true), P2)) >>> 0, 13), P1) >>> 0;
      v3 = mul(rotl((v3 + mul(dv.getUint32(i + 8, true), P2)) >>> 0, 13), P1) >>> 0;
      v4 = mul(rotl((v4 + mul(dv.getUint32(i + 12, true), P2)) >>> 0, 13), P1) >>> 0;
      i += 16;
    }
    h = (rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18)) >>> 0;
  } else {
    h = P5;
  }
  h = (h + buf.length) >>> 0;
  while (i + 4 <= buf.length) {
    h = mul(rotl((h + mul(dv.getUint32(i, true), P3)) >>> 0, 17), P4) >>> 0;
    i += 4;
  }
  while (i < buf.length) {
    h = mul(rotl((h + mul(buf[i], P5)) >>> 0, 11), P1) >>> 0;
    i++;
  }
  h = mul(h ^ (h >>> 15), P2) >>> 0;
  h = mul(h ^ (h >>> 13), P3) >>> 0;
  return (h ^ (h >>> 16)) >>> 0;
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
  setRangeMode(vaBase, byteLen, mode) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const off = this.pageMap.get(base);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      if (mode === "cow") dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
      else if (mode === "code") {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
      } else {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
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

/* Build deterministic LZ4 block hitting RLE dist=1, overlap dist=2,3,4,8, extended 255 lengths, & multi-page dist=8192 */
function buildLz4Block64k() {
  const out = [];
  const raw = [];
  const emitSeq = (lits, matchDist, matchLen) => {
    const lCode = Math.min(15, lits.length);
    const mCode = matchDist > 0 ? Math.min(15, matchLen - 4) : 0;
    out.push((lCode << 4) | mCode);
    if (lCode === 15) { let r = lits.length - 15; while (r >= 255) { out.push(255); r -= 255; } out.push(r); }
    for (const b of lits) { out.push(b); raw.push(b); }
    if (matchDist > 0) {
      out.push(matchDist & 0xff, (matchDist >>> 8) & 0xff);
      if (mCode === 15) { let r = matchLen - 4 - 15; while (r >= 255) { out.push(255); r -= 255; } out.push(r); }
      for (let i = 0; i < matchLen; i++) raw.push(raw[raw.length - matchDist]);
    }
  };
  /* Initial 300B literals (extended length > 255!) */
  const l0 = Array.from({ length: 300 }, (_, i) => (i * 29 + 13) & 0xff);
  emitSeq(l0, 1, 1024);          /* dist=1 RLE extended match */
  emitSeq([0xaa, 0xbb], 2, 512); /* dist=2 overlap */
  emitSeq([0x11, 0x22, 0x33], 3, 512); /* dist=3 overlap */
  emitSeq([0xde, 0xad, 0xbe, 0xef], 4, 1024); /* dist=4 overlap */
  emitSeq([1, 2, 3, 4, 5, 6, 7, 8], 8, 2048); /* dist=8 overlap */
  while (raw.length + 4096 < 65536) emitSeq([0x55, (raw.length >> 8) & 0xff], Math.min(4096, raw.length), 4094);
  const rem = 65536 - raw.length;
  emitSeq(Array.from({ length: rem }, (_, i) => (i * 17 + 3) & 0xff), 0, 0);
  return { comp: new Uint8Array(out), plain: new Uint8Array(raw) };
}
const { comp: lz4Comp, plain: lz4Plain } = buildLz4Block64k();
assert.equal(lz4Plain.length, 65536);
const expLz4Sha = sha256Hex(lz4Plain);
const expLz4Xxh = xxHash32(lz4Plain);

/* iovec scatter-gather source payload (4 non-contiguous segments totaling 16,384 B) */
const segLens = [3000, 4096, 5120, 4168];
const iovSrc = new Uint8Array(16384);
for (let i = 0; i < iovSrc.length; i++) iovSrc[i] = (i * 37 + (i >> 6) * 19 + 7) & 0xff;
const expIovCrc = crc32Ieee(iovSrc);

/* 4-voice audio mixer reference */
const RING_FRAMES = 1024, WRITE_FRAME = 900, OUT_FRAMES = 256, IN_FRAMES = 512;
const vGains = [0.6, 0.45, 0.5, 0.35];
const vSteps = [65536, 49152, 81920, 32768];
const voices = Array.from({ length: 4 }, (_, v) => {
  const arr = new Float32Array(IN_FRAMES * 2);
  for (let f = 0; f < IN_FRAMES; f++) {
    arr[f * 2 + 0] = Math.fround(Math.sin(f * (0.05 + v * 0.03)));
    arr[f * 2 + 1] = Math.fround(Math.cos(f * (0.07 + v * 0.02)));
  }
  return arr;
});
const mixRef = new Float32Array(OUT_FRAMES * 2);
for (let v = 0; v < 4; v++) {
  let pos = 0;
  for (let f = 0; f < OUT_FRAMES; f++) {
    const i0 = Math.min(IN_FRAMES - 2, pos >>> 16);
    const frac = (pos & 0xffff) / 65536;
    mixRef[f * 2 + 0] += (voices[v][i0 * 2 + 0] + (voices[v][i0 * 2 + 2] - voices[v][i0 * 2 + 0]) * frac) * vGains[v];
    mixRef[f * 2 + 1] += (voices[v][i0 * 2 + 1] + (voices[v][i0 * 2 + 3] - voices[v][i0 * 2 + 1]) * frac) * vGains[v];
    pos += vSteps[v];
  }
}
for (let i = 0; i < mixRef.length; i++) mixRef[i] = Math.fround(Math.max(-1, Math.min(1, mixRef[i])));

const VA_IOV_TBL  = 0x80_0100_0000n;
const VA_IOV_SRC  = 0x80_0110_0000n;
const VA_SEG0     = 0x80_0120_0000n;
const VA_SEG1     = 0x80_0130_0000n;
const VA_SEG2     = 0x80_0140_0000n;
const VA_SEG3     = 0x80_0150_0000n;
const VA_LZ4_SRC  = 0x80_0160_0000n;
const VA_LZ4_DST  = 0x80_0170_0000n;
const VA_AUD_RING = 0x80_0180_0000n;
const VA_AUD_CFG  = 0x80_0190_0000n;
const VA_V0       = 0x80_01a0_0000n;
const VA_COW_BUF  = 0x80_01e0_0000n;
const VA_CODE_BUF = 0x80_01f0_0000n;

const makeIovTable = (segs) => {
  const b = new Uint8Array(segs.length * 16);
  const dv = new DataView(b.buffer);
  segs.forEach(([va, len], i) => {
    dv.setBigUint64(i * 16, va, true);
    dv.setBigUint64(i * 16 + 8, BigInt(len), true);
  });
  return b;
};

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

  h.mapRange(VA_IOV_TBL, 4096);
  h.mapRange(VA_IOV_SRC, 16384); h.writeBytes(VA_IOV_SRC, iovSrc);
  h.mapRange(VA_SEG0, 8192, { fillByte: 0xaa });
  h.mapRange(VA_SEG1, 8192, { fillByte: 0xaa });
  h.mapRange(VA_SEG2, 8192, { fillByte: 0xaa });
  h.mapRange(VA_SEG3, 8192, { fillByte: 0xaa });
  h.mapRange(VA_LZ4_SRC, 65536); h.writeBytes(VA_LZ4_SRC, lz4Comp);
  h.mapRange(VA_LZ4_DST, 65536);
  h.mapRange(VA_AUD_RING, RING_FRAMES * 8, { fillByte: 0 });
  h.mapRange(VA_AUD_CFG, 4096);
  const cfgBytes = new Uint8Array(64);
  const cfgDv = new DataView(cfgBytes.buffer);
  for (let v = 0; v < 4; v++) {
    const vva = VA_V0 + BigInt(v * 0x10000);
    h.mapRange(vva, IN_FRAMES * 8);
    h.writeBytes(vva, new Uint8Array(voices[v].buffer));
    cfgDv.setBigUint64(v * 16, vva, true);
    cfgDv.setFloat32(v * 16 + 8, vGains[v], true);
    cfgDv.setUint32(v * 16 + 12, vSteps[v], true);
  }
  h.writeBytes(VA_AUD_CFG, cfgBytes);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. Scatter-gather iovec DMA --- */
  const segs = [[VA_SEG0, segLens[0]], [VA_SEG1, segLens[1]], [VA_SEG2, segLens[2]], [VA_SEG3, segLens[3]]];
  h.writeBytes(VA_IOV_TBL, makeIovTable(segs));
  ok(ex.portable_iovec_scatter_copy_guestva(VA_IOV_TBL, 4, VA_IOV_SRC, 16384n, 64) === 0 &&
     pDv.getBigUint64(64, true) === 16384n,
    `${label} iovec scatter copy 4 segments ok`);
  ok(ex.portable_iovec_gather_crc32_guestva(VA_IOV_TBL, 4, 64, 72) === 0 &&
     pDv.getUint32(64, true) === expIovCrc &&
     pDv.getBigUint64(72, true) === 16384n,
    `${label} iovec gather CRC-32 exact (0x${expIovCrc.toString(16)})`);

  /* Two-phase atomic fault on segment #2 -> 0 bytes written to seg0/seg1! */
  for (const [mode, expRc] of [["cow", -5], ["code", -6]]) {
    h.writeBytes(VA_SEG0, new Uint8Array(8192).fill(0xcc));
    h.writeBytes(VA_SEG1, new Uint8Array(8192).fill(0xcc));
    h.setRangeMode(VA_SEG2, 8192, mode);
    ok(ex.portable_iovec_scatter_copy_guestva(VA_IOV_TBL, 4, VA_IOV_SRC, 16384n, 64) === expRc &&
       h.readBytes(VA_SEG0, 4096).every((b) => b === 0xcc) &&
       h.readBytes(VA_SEG1, 4096).every((b) => b === 0xcc),
      `${label} iovec atomic two-phase fault (${mode}) zero partial mutation`);
  }
  /* 64-bit wraparound on segment #2 */
  h.writeBytes(VA_IOV_TBL, makeIovTable([[VA_SEG0, 4096], [VA_SEG1, 4096], [0xffff_ffff_ffff_f800n, 4096], [VA_SEG3, 4096]]));
  ok(ex.portable_iovec_scatter_copy_guestva(VA_IOV_TBL, 4, VA_IOV_SRC, 16384n, 64) === -3 &&
     h.readBytes(VA_SEG0, 4096).every((b) => b === 0xcc),
    `${label} iovec wraparound (-3) zero partial mutation`);

  /* Resumable mode: fault at #2 -> out_done_idx===2 -> resolve -> resume from #2 */
  h.writeBytes(VA_IOV_TBL, makeIovTable(segs));
  h.setRangeMode(VA_SEG2, 8192, "cow");
  ok(ex.portable_iovec_scatter_resumable_guestva(VA_IOV_TBL, 4, VA_IOV_SRC, 16384n, 0, 64) === -5 &&
     pDv.getInt32(64, true) === 2,
    `${label} iovec resumable stopped cleanly at seg #2`);
  h.setRangeMode(VA_SEG2, 8192, "rw");
  ok(ex.portable_iovec_scatter_resumable_guestva(VA_IOV_TBL, 4, VA_IOV_SRC, 16384n, 2, 64) === 0 &&
     pDv.getInt32(64, true) === 4 &&
     ex.portable_iovec_gather_crc32_guestva(VA_IOV_TBL, 4, 64, 72) === 0 &&
     pDv.getUint32(64, true) === expIovCrc,
    `${label} iovec resumable resume(2) -> full CRC-32 exact`);

  /* --- 2. Zero-copy LZ4 + Fused xxHash32 LTO --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_lz4_xxh32_lto_guestva(VA_LZ4_DST, 65536, VA_LZ4_SRC, lz4Comp.length, 64, 68) === 0 &&
     pDv.getInt32(64, true) === 65536 &&
     pDv.getUint32(68, true) === expLz4Xxh &&
     sha256Hex(h.readBytes(VA_LZ4_DST, 65536)) === expLz4Sha,
    `${label} LZ4+xxHash32 LTO 64KiB exact (xxh=0x${expLz4Xxh.toString(16)})`);
  const lz4Hits = Number(ex.kwfex_inline_stats(8));
  ok(lz4Hits <= 4, `${label} LZ4+xxHash32 slice hits (${lz4Hits}) <= 4`);
  ok(ex.portable_lz4_xxh32_lto_guestva(VA_COW_BUF, 16384, VA_LZ4_SRC, lz4Comp.length, 64, 68) === -5 &&
     ex.portable_lz4_xxh32_lto_guestva(VA_CODE_BUF, 16384, VA_LZ4_SRC, lz4Comp.length, 64, 68) === -6 &&
     ex.portable_lz4_xxh32_lto_guestva(VA_COW_BUF + 16384n, 4096, VA_LZ4_SRC, lz4Comp.length, 64, 68) === -1 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} LZ4+xxHash32 COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation`);

  /* --- 3. SIMD f32x4 Circular Ring-Buffer Audio Mixer + Linear Resampler --- */
  ok(ex.portable_audio_ring_mixer_v128_guestva(VA_AUD_RING, RING_FRAMES, WRITE_FRAME, OUT_FRAMES, VA_AUD_CFG, IN_FRAMES) === 0,
    `${label} audio ring mixer wrapped write ok`);
  const seg1 = RING_FRAMES - WRITE_FRAME; /* 124 frames at end */
  const seg2 = OUT_FRAMES - seg1;         /* 132 frames wrapped to start */
  const gotRing = new Float32Array(OUT_FRAMES * 2);
  gotRing.set(new Float32Array(h.readBytes(VA_AUD_RING + BigInt(WRITE_FRAME * 8), seg1 * 8).buffer), 0);
  gotRing.set(new Float32Array(h.readBytes(VA_AUD_RING, seg2 * 8).buffer), seg1 * 2);
  let maxErr = 0;
  for (let i = 0; i < OUT_FRAMES * 2; i++) maxErr = Math.max(maxErr, Math.abs(gotRing[i] - mixRef[i]));
  ok(maxErr < 1e-6, `${label} audio ring mixer maxErr=${maxErr} < 1e-6`);
  h.setRangeMode(VA_AUD_RING, 4096, "cow");
  ok(ex.portable_audio_ring_mixer_v128_guestva(VA_AUD_RING, RING_FRAMES, WRITE_FRAME, OUT_FRAMES, VA_AUD_CFG, IN_FRAMES) === -5,
    `${label} audio ring mixer wrap COW_RO (-5) rejected`);
  h.setRangeMode(VA_AUD_RING, 4096, "code");
  ok(ex.portable_audio_ring_mixer_v128_guestva(VA_AUD_RING, RING_FRAMES, WRITE_FRAME, OUT_FRAMES, VA_AUD_CFG, IN_FRAMES) === -6,
    `${label} audio ring mixer wrap code_flag (-6) rejected`);
  h.setRangeMode(VA_AUD_RING, 4096, "rw");

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    lz4Xxh32: { compBytes: lz4Comp.length, sliceHits: lz4Hits, xxh32: `0x${expLz4Xxh.toString(16)}` },
    audioMixer: { maxErr: Number(maxErr.toExponential(2)) },
  };
}

const report = {
  schema: "kwfex-z3-iovec-lz4-audio-mixer-lto/v1",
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
  `PASS [Z3_IOVEC_LZ4_AUDIO_MIXER_LTO_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `cow_ro_mutations=0 iovec_crc=0x${expIovCrc.toString(16)} ` +
  `lz4_xxh32=${lz4Comp.length}B->65536B(hits=${summary.up64.lz4Xxh32.sliceHits},xxh=${summary.up64.lz4Xxh32.xxh32}) ` +
  `audio_mixer_err=${summary.up64.audioMixer.maxErr} variants=up64,up64_shared,up32,up32_shared`,
);

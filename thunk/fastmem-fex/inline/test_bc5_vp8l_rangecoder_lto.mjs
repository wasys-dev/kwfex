#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_BC5_VP8L_RANGECODER_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_bc5_rgtc2_decode_guestva:
 *        128x128 16-byte 4x4 BC5/RGTC2 dual-channel normal-map decoder ->
 *        RGBA8888 (R=rx, G=gy, B=reconstructed Z, A=255), v128 store_v128,
 *        contiguous (hits <= 3) & 100% fragmented PFNs, COW_RO=-5/code=-6.
 *   2. portable_vp8l_inverse_guestva:
 *        RFC 9649 WebP Lossless inverse pipeline (all 14 spatial predictors
 *        0..13 + cross-color + subtract-green), 128x128 (hits <= 3),
 *        COW_RO=-5/code=-6 zero mutation.
 *   3. portable_rangecoder_codec_guestva:
 *        Subbotin carryless order-0 adaptive range coder 64 KiB compress +
 *        decompress round-trip (hits <= 4), truncated/corrupt reject (-8),
 *        COW_RO=-5/code=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_bc5_vp8l_rangecoder_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const rawConsumer = readFileSync(inputPath);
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
      ? { initial: 192n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 192, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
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
  mapRange(va, len, { lastPageFault = null, fillByte = 0, fragmented = false } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const dv = this.dv();
    const b = this.bytes();
    const startOff = this.nextFrame;
    const stride = fragmented ? 2 : 1;
    this.nextFrame += BigInt(nPages * stride * 4096);
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const physIdx = fragmented ? ((nPages - 1 - i) * stride) : i;
      const off = startOff + BigInt(physIdx * 4096);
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

/* 1. BC5 / RGTC2 reference */
function isqrtU32(n) {
  n = n >>> 0;
  let res = 0, bit = 1 << 30;
  while (bit > n) bit >>>= 2;
  while (bit !== 0) {
    if (n >= res + bit) { n -= res + bit; res = (res >>> 1) + bit; }
    else res >>>= 1;
    bit >>>= 2;
  }
  return res >>> 0;
}
function bc4Pal(a0, a1) {
  const p = new Uint8Array(8);
  p[0] = a0; p[1] = a1;
  if (a0 > a1) {
    for (let k = 1; k <= 6; k++) p[k + 1] = Math.floor(((7 - k) * a0 + k * a1) / 7);
  } else {
    for (let k = 1; k <= 4; k++) p[k + 1] = Math.floor(((5 - k) * a0 + k * a1) / 5);
    p[6] = 0; p[7] = 255;
  }
  return p;
}
const BC5_W = 128, BC5_H = 128;
const bc5Src = new Uint8Array((BC5_W / 4) * (BC5_H / 4) * 16);
const bc5Exp = new Uint8Array(BC5_W * BC5_H * 4);
{
  let s = 0xbc552027 >>> 0;
  for (let i = 0; i < bc5Src.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    bc5Src[i] = (s >>> 24) & 0xff;
  }
  const bxN = BC5_W >> 2, byN = BC5_H >> 2;
  for (let by = 0; by < byN; by++) {
    for (let bx = 0; bx < bxN; bx++) {
      const off = (by * bxN + bx) * 16;
      const rpal = bc4Pal(bc5Src[off], bc5Src[off + 1]);
      const gpal = bc4Pal(bc5Src[off + 8], bc5Src[off + 9]);
      let rbits = 0n, gbits = 0n;
      for (let k = 0; k < 6; k++) {
        rbits |= BigInt(bc5Src[off + 2 + k]) << BigInt(k * 8);
        gbits |= BigInt(bc5Src[off + 10 + k]) << BigInt(k * 8);
      }
      for (let r = 0; r < 4; r++) {
        for (let c = 0; c < 4; c++) {
          const sh = BigInt((r * 4 + c) * 3);
          const rx = rpal[Number((rbits >> sh) & 7n)];
          const gy = gpal[Number((gbits >> sh) & 7n)];
          const nx = rx * 2 - 255, ny = gy * 2 - 255;
          const rem = 65025 - (nx * nx + ny * ny);
          const nz = rem > 0 ? isqrtU32(rem) : 0;
          const o = ((by * 4 + r) * BC5_W + (bx * 4 + c)) * 4;
          bc5Exp[o] = rx; bc5Exp[o + 1] = gy; bc5Exp[o + 2] = (nz + 255) >> 1; bc5Exp[o + 3] = 255;
        }
      }
    }
  }
}
const bc5ExpSha = sha256Hex(bc5Exp);

/* 2. VP8L forward encoder (exact RFC 9649 inverse of SubtractGreen -> CrossColor -> SpatialPred) */
const avg2 = (a, b) => (((a & b) + (((a ^ b) & 0xfefefefe) >>> 1))) >>> 0;
const clampU8 = (x) => x < 0 ? 0 : (x > 255 ? 255 : x);
function vp8lPredict(mode, l, t, tl, tr) {
  switch (mode) {
    case 0: return 0xff000000;
    case 1: return l >>> 0;
    case 2: return t >>> 0;
    case 3: return tr >>> 0;
    case 4: return tl >>> 0;
    case 5: return avg2(avg2(l, tr), t);
    case 6: return avg2(l, tl);
    case 7: return avg2(l, t);
    case 8: return avg2(tl, t);
    case 9: return avg2(t, tr);
    case 10: return avg2(avg2(l, tl), avg2(t, tr));
    case 11: {
      let pa = 0, pb = 0;
      for (let sh = 0; sh < 32; sh += 8) {
        const cl = (l >>> sh) & 0xff, ct = (t >>> sh) & 0xff, ctl = (tl >>> sh) & 0xff;
        pa += Math.abs(ct - ctl);
        pb += Math.abs(cl - ctl);
      }
      return (pa <= pb ? l : t) >>> 0;
    }
    case 12: {
      let res = 0;
      for (let sh = 0; sh < 32; sh += 8) {
        const v = ((l >>> sh) & 0xff) + ((t >>> sh) & 0xff) - ((tl >>> sh) & 0xff);
        res |= clampU8(v) << sh;
      }
      return res >>> 0;
    }
    case 13: {
      const avg = avg2(l, t);
      let res = 0;
      for (let sh = 0; sh < 32; sh += 8) {
        const ac = (avg >>> sh) & 0xff, tc = (tl >>> sh) & 0xff;
        res |= clampU8(ac + Math.trunc((ac - tc) / 2)) << sh;
      }
      return res >>> 0;
    }
    default: return 0xff000000;
  }
}
const s8 = (v) => (v << 24) >> 24;
function vp8lForward(orig, w, h, predMode, gToR, gToB, rToB) {
  const stage = new Uint32Array(w * h);
  for (let i = 0; i < w * h; i++) {
    let b = orig[i * 4], g = orig[i * 4 + 1], r = orig[i * 4 + 2], a = orig[i * 4 + 3];
    /* Forward Subtract-Green */
    r = (r - g) & 0xff;
    b = (b - g) & 0xff;
    /* Forward Cross-Color */
    const sg = s8(g), sr = s8(r);
    b = (b - ((s8(gToB) * sg) >> 5) - ((s8(rToB) * sr) >> 5)) & 0xff;
    r = (r - ((s8(gToR) * sg) >> 5)) & 0xff;
    stage[i] = (b | (g << 8) | (r << 16) | (a << 24)) >>> 0;
  }
  const out = new Uint32Array(w * h);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      let pred;
      if (y === 0 && x === 0) pred = 0xff000000;
      else if (y === 0) pred = stage[x - 1];
      else if (x === 0) pred = stage[(y - 1) * w];
      else {
        const tr = x + 1 < w ? stage[(y - 1) * w + x + 1] : stage[y * w];
        pred = vp8lPredict(predMode, stage[y * w + x - 1], stage[(y - 1) * w + x], stage[(y - 1) * w + x - 1], tr);
      }
      const px = stage[y * w + x];
      let res = 0;
      for (let sh = 0; sh < 32; sh += 8) {
        res |= (((px >>> sh) - (pred >>> sh)) & 0xff) << sh;
      }
      out[y * w + x] = res >>> 0;
    }
  }
  return new Uint8Array(out.buffer);
}
const VP_W = 128, VP_H = 128;
const vpOrig = new Uint8Array(VP_W * VP_H * 4);
{
  let s = 0x77482027 >>> 0;
  for (let i = 0; i < vpOrig.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    vpOrig[i] = (s >>> 24) & 0xff;
  }
}
const vpOrigSha = sha256Hex(vpOrig);
const vpEnc128 = vp8lForward(vpOrig, VP_W, VP_H, 11, 23, -17, 13);
const vpSmallOrig = vpOrig.subarray(0, 16 * 16 * 4);
const vpSmallSha = sha256Hex(vpSmallOrig);
const vpSmallEncs = Array.from({ length: 14 }, (_, m) => vp8lForward(vpSmallOrig, 16, 16, m, 23, -17, 13));

/* 3. Range coder 64 KiB compressible dataset */
const RC_LEN = 65536;
const rcOrig = new Uint8Array(RC_LEN);
{
  let s = 0x55443322 >>> 0;
  for (let i = 0; i < RC_LEN; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    rcOrig[i] = ((i & 63) < 40) ? (((s >>> 28) & 0x07) + 0x41) : ((s >>> 24) & 0xff);
  }
}
const rcOrigSha = sha256Hex(rcOrig);

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 192, backing_max_pages: 384 }, true, true, 384],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 192, backing_max_pages: 384 }, false, true, 384],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} consumer exact 12 imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  const VA_BC5_S = 0x80_0100_0000n;
  const VA_BC5_D = 0x80_0120_0000n;
  const VA_BC5_F = 0x80_0140_0000n;
  const VA_VP_S  = 0x80_0160_0000n;
  const VA_VP_D  = 0x80_0180_0000n;
  const VA_RC_S  = 0x80_01a0_0000n;
  const VA_RC_C  = 0x80_01c0_0000n;
  const VA_RC_O  = 0x80_01e0_0000n;
  const VA_COW   = 0x80_0200_0000n;
  const VA_CODE  = 0x80_0220_0000n;

  h.mapRange(VA_BC5_S, bc5Src.length); h.writeBytes(VA_BC5_S, bc5Src);
  h.mapRange(VA_BC5_D, BC5_W * BC5_H * 4);
  h.mapRange(VA_BC5_F, BC5_W * BC5_H * 4, { fragmented: true });
  h.mapRange(VA_VP_S, vpEnc128.length);
  h.mapRange(VA_VP_D, vpOrig.length);
  h.mapRange(VA_RC_S, RC_LEN); h.writeBytes(VA_RC_S, rcOrig);
  h.mapRange(VA_RC_C, 66048);
  h.mapRange(VA_RC_O, RC_LEN);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* BC5 / RGTC2 128x128 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bc5_rgtc2_decode_guestva(VA_BC5_D, VA_BC5_S, BC5_W, BC5_H) === 0 &&
     sha256Hex(h.readBytes(VA_BC5_D, BC5_W * BC5_H * 4)) === bc5ExpSha,
    `${label} bc5 128x128 contiguous exact`);
  const bc5Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(bc5Hits <= 3 && h.loadU8Calls === 0, `${label} bc5 hits=${bc5Hits} <= 3`);
  ok(ex.portable_bc5_rgtc2_decode_guestva(VA_BC5_F, VA_BC5_S, BC5_W, BC5_H) === 0 &&
     sha256Hex(h.readBytes(VA_BC5_F, BC5_W * BC5_H * 4)) === bc5ExpSha,
    `${label} bc5 128x128 fragmented exact`);
  ok(ex.portable_bc5_rgtc2_decode_guestva(VA_COW, VA_BC5_S, 64, 64) === -5 &&
     ex.portable_bc5_rgtc2_decode_guestva(VA_CODE, VA_BC5_S, 64, 64) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} bc5 COW_RO=-5 code_flag=-6 zero mutation`);

  /* VP8L inverse (all 14 modes + 128x128) */
  for (let m = 0; m < 14; m++) {
    h.writeBytes(VA_VP_S, vpSmallEncs[m]);
    ok(ex.portable_vp8l_inverse_guestva(VA_VP_D, VA_VP_S, 16, 16, m, 23, -17, 13) === 0 &&
       sha256Hex(h.readBytes(VA_VP_D, 16 * 16 * 4)) === vpSmallSha,
      `${label} vp8l mode=${m} exact`);
  }
  h.writeBytes(VA_VP_S, vpEnc128);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_vp8l_inverse_guestva(VA_VP_D, VA_VP_S, VP_W, VP_H, 11, 23, -17, 13) === 0 &&
     sha256Hex(h.readBytes(VA_VP_D, vpOrig.length)) === vpOrigSha,
    `${label} vp8l 128x128 mode=11 exact`);
  const vpHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(vpHits <= 3 && h.loadU8Calls === 0, `${label} vp8l hits=${vpHits} <= 3`);
  ok(ex.portable_vp8l_inverse_guestva(VA_COW, VA_VP_S, 64, 64, 11, 23, -17, 13) === -5 &&
     ex.portable_vp8l_inverse_guestva(VA_CODE, VA_VP_S, 64, 64, 11, 23, -17, 13) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} vp8l COW_RO=-5 code_flag=-6 zero mutation`);

  /* Carryless range coder (64 KiB compress + decompress + corrupt/trunc -8) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const rcEncLen = ex.portable_rangecoder_codec_guestva(VA_RC_C, 66048, VA_RC_S, RC_LEN, 0);
  const rcEncHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(rcEncLen > 8 && rcEncLen < RC_LEN, `${label} rangecoder compressed ${RC_LEN} -> ${rcEncLen}`);
  ex.kwfex_inline_reset_stats();
  const rcDecLen = ex.portable_rangecoder_codec_guestva(VA_RC_O, RC_LEN, VA_RC_C, rcEncLen, 1);
  const rcDecHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(rcDecLen === RC_LEN && sha256Hex(h.readBytes(VA_RC_O, RC_LEN)) === rcOrigSha,
    `${label} rangecoder 64K round-trip exact`);
  ok(rcEncHits + rcDecHits <= 4 && h.loadU8Calls === 0 && h.stores === 0,
    `${label} rangecoder hits=${rcEncHits}+${rcDecHits} <= 4`);
  ok(ex.portable_rangecoder_codec_guestva(VA_RC_O, RC_LEN, VA_RC_C, 4, 1) === -8 &&
     ex.portable_rangecoder_codec_guestva(VA_RC_O, RC_LEN, VA_RC_C, rcEncLen - 16, 1) === -8,
    `${label} rangecoder truncated reject=-8`);
  ok(ex.portable_rangecoder_codec_guestva(VA_COW, 16384, VA_RC_S, 4096, 0) === -5 &&
     ex.portable_rangecoder_codec_guestva(VA_CODE, 16384, VA_RC_S, 4096, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} rangecoder COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, bc5Hits, vpHits, rcEncLen, rcEncHits, rcDecHits };
}

const report = {
  schema: "kwfex-z3-bc5-vp8l-rangecoder-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_BC5_VP8L_RANGECODER_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared bc5_128(hits=${summary.up64.bc5Hits}) vp8l_128(14modes,hits=${summary.up64.vpHits}) rangecoder_64k(${summary.up64.rcEncLen}B->65536B,hits=${summary.up64.rcEncHits}+${summary.up64.rcDecHits}) imports=12`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_H264DEBLOCK_SHA1_DEFLATE_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_h264_deblock_luma_v128_guestva:
 *        ISO/IEC 14496-10 §8.7.2.2-§8.7.2.3 4x4 luma in-loop deblocking filter
 *        (normal bS=2 & strong bS=4, 256x256 frame, v128 i16x8 SIMD horizontal
 *        edges), bit-exact vs JS scalar ref on contig (hits <= 2) & fragmented
 *        PFNs, COW_RO=-5/code=-6 zero mutation.
 *   2. portable_sha1_guestva:
 *        RFC 3174 / FIPS 180-4 SHA-1 vs node:crypto on FIPS vectors,
 *        55/56/63/64/65 B boundaries, and 64 KiB contig (hits <= 2) &
 *        fragmented, COW_RO=-5/code=-6 zero mutation.
 *   3. portable_deflate_dynamic_compress_guestva:
 *        RFC 1951 DEFLATE dynamic-Huffman (BTYPE=10) compressor (64 KiB LZ77
 *        + canonical length-limited Huffman trees), round-tripped through
 *        node:zlib.inflateRawSync (< 50% raw size), contig & fragmented PFNs,
 *        COW_RO=-5/code=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { inflateRawSync } from "node:zlib";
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
  console.error("usage: test_h264deblock_sha1_deflate_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const sha1Hex = (buf) => createHash("sha1").update(buf).digest("hex");
const hexOf = (u8) => Buffer.from(u8).toString("hex");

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

/* 1. H.264 deblock scalar reference (256x256) */
const clip = (lo, hi, v) => v < lo ? lo : (v > hi ? hi : v);
function refH264Deblock(src, w, h, bs, alpha, beta, tc0) {
  const img = new Uint8Array(src);
  const filt = (i3, i2, i1, i0, j0, j1, j2, j3) => {
    const P3 = img[i3], P2 = img[i2], P1 = img[i1], P0 = img[i0];
    const Q0 = img[j0], Q1 = img[j1], Q2 = img[j2], Q3 = img[j3];
    const d0 = Math.abs(P0 - Q0), dp = Math.abs(P1 - P0), dq = Math.abs(Q1 - Q0);
    if (!(d0 < alpha && dp < beta && dq < beta)) return;
    const ap = Math.abs(P2 - P0) < beta, aq = Math.abs(Q2 - Q0) < beta;
    if (bs === 4) {
      const strong = d0 < ((alpha >> 2) + 2);
      if (strong && ap) {
        img[i0] = (P2 + 2 * P1 + 2 * P0 + 2 * Q0 + Q1 + 4) >> 3;
        img[i1] = (P2 + P1 + P0 + Q0 + 2) >> 2;
        img[i2] = (2 * P3 + 3 * P2 + P1 + P0 + Q0 + 4) >> 3;
      } else {
        img[i0] = (2 * P1 + P0 + Q1 + 2) >> 2;
      }
      if (strong && aq) {
        img[j0] = (P1 + 2 * P0 + 2 * Q0 + 2 * Q1 + Q2 + 4) >> 3;
        img[j1] = (P0 + Q0 + Q1 + Q2 + 2) >> 2;
        img[j2] = (2 * Q3 + 3 * Q2 + Q1 + Q0 + P0 + 4) >> 3;
      } else {
        img[j0] = (2 * Q1 + Q0 + P1 + 2) >> 2;
      }
    } else {
      let tc = tc0;
      if (ap) { img[i1] = clip(0, 255, P1 + clip(-tc0, tc0, (P2 + ((P0 + Q0 + 1) >> 1) - (P1 << 1)) >> 1)); tc++; }
      if (aq) { img[j1] = clip(0, 255, Q1 + clip(-tc0, tc0, (Q2 + ((P0 + Q0 + 1) >> 1) - (Q1 << 1)) >> 1)); tc++; }
      const d = clip(-tc, tc, (((Q0 - P0) << 2) + (P1 - Q1) + 4) >> 3);
      img[i0] = clip(0, 255, P0 + d);
      img[j0] = clip(0, 255, Q0 - d);
    }
  };
  for (let x = 4; x < w; x += 4) {
    for (let y = 0; y < h; y++) {
      const r = y * w;
      filt(r + x - 4, r + x - 3, r + x - 2, r + x - 1, r + x, r + x + 1, r + x + 2, r + x + 3);
    }
  }
  for (let y = 4; y < h; y += 4) {
    for (let x = 0; x < w; x++) {
      filt((y - 4) * w + x, (y - 3) * w + x, (y - 2) * w + x, (y - 1) * w + x,
           y * w + x, (y + 1) * w + x, (y + 2) * w + x, (y + 3) * w + x);
    }
  }
  return img;
}
const H264_W = 256, H264_H = 256;
const h264Src = new Uint8Array(H264_W * H264_H);
{
  let s = 0x26402027 >>> 0;
  for (let y = 0; y < H264_H; y++) {
    for (let x = 0; x < H264_W; x++) {
      /* Mix smooth blocks + step edges so normal & strong filters fire heavily */
      const blk = ((x >> 2) * 19 + (y >> 2) * 13) & 0xff;
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      h264Src[y * H264_W + x] = clip(0, 255, blk + ((s >>> 28) - 8));
    }
  }
}
const h264Bs2Sha = sha256Hex(refH264Deblock(h264Src, H264_W, H264_H, 2, 60, 12, 4));
const h264Bs4Sha = sha256Hex(refH264Deblock(h264Src, H264_W, H264_H, 4, 80, 14, 4));

/* 2. SHA-1 test vectors */
const sha1Buf64k = new Uint8Array(65536);
{
  let s = 0x1a1a2027 >>> 0;
  for (let i = 0; i < 65536; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    sha1Buf64k[i] = (s >>> 24) & 0xff;
  }
}
const sha1Abc = Buffer.from("abc");
const sha1Fips = Buffer.from("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
const sha1Vecs = [0, 55, 56, 63, 64, 65, 65536].map((n) => [n, sha1Hex(sha1Buf64k.subarray(0, n))]);

/* 3. DEFLATE dynamic-Huffman 64 KiB structured dataset */
const defSrc = new Uint8Array(65536);
{
  const tmpl = Buffer.from('{"module":"kwfex-fastmem-inline","group":"E","status":"ok","zero_copy":true,"vec":"v128"}\n');
  for (let i = 0; i < 65536; i++) defSrc[i] = tmpl[(i + ((i >> 10) & 3)) % tmpl.length];
}
const defSrcSha = sha256Hex(defSrc);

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

  const VA_H264  = 0x80_0100_0000n;
  const VA_H264F = 0x80_0120_0000n;
  const VA_S1    = 0x80_0140_0000n;
  const VA_S1F   = 0x80_0160_0000n;
  const VA_DIG   = 0x80_0180_0000n;
  const VA_DEF_S = 0x80_0190_0000n;
  const VA_DEF_F = 0x80_01b0_0000n;
  const VA_DEF_D = 0x80_01d0_0000n;
  const VA_COW   = 0x80_0200_0000n;
  const VA_CODE  = 0x80_0220_0000n;

  h.mapRange(VA_H264, 65536);
  h.mapRange(VA_H264F, 65536, { fragmented: true });
  h.mapRange(VA_S1, 65536); h.writeBytes(VA_S1, sha1Buf64k);
  h.mapRange(VA_S1F, 65536, { fragmented: true }); h.writeBytes(VA_S1F, sha1Buf64k);
  h.mapRange(VA_DIG, 4096);
  h.mapRange(VA_DEF_S, 65536); h.writeBytes(VA_DEF_S, defSrc);
  h.mapRange(VA_DEF_F, 65536, { fragmented: true }); h.writeBytes(VA_DEF_F, defSrc);
  h.mapRange(VA_DEF_D, 73728);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* H.264 deblock bS=2 (normal) & bS=4 (strong) */
  h.loadU8Calls = 0;
  h.writeBytes(VA_H264, h264Src);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_h264_deblock_luma_v128_guestva(VA_H264, H264_W, H264_H, 2, 60, 12, 4) === 0 &&
     sha256Hex(h.readBytes(VA_H264, 65536)) === h264Bs2Sha,
    `${label} h264 deblock bS=2 exact`);
  const h264Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(h264Hits <= 2 && h.loadU8Calls === 0, `${label} h264 hits=${h264Hits} <= 2`);

  h.writeBytes(VA_H264, h264Src);
  ok(ex.portable_h264_deblock_luma_v128_guestva(VA_H264, H264_W, H264_H, 4, 80, 14, 4) === 0 &&
     sha256Hex(h.readBytes(VA_H264, 65536)) === h264Bs4Sha,
    `${label} h264 deblock bS=4 exact`);
  h.writeBytes(VA_H264F, h264Src);
  ok(ex.portable_h264_deblock_luma_v128_guestva(VA_H264F, H264_W, H264_H, 4, 80, 14, 4) === 0 &&
     sha256Hex(h.readBytes(VA_H264F, 65536)) === h264Bs4Sha,
    `${label} h264 deblock bS=4 fragmented exact`);
  ok(ex.portable_h264_deblock_luma_v128_guestva(VA_COW, 128, 128, 4, 80, 14, 4) === -5 &&
     ex.portable_h264_deblock_luma_v128_guestva(VA_CODE, 128, 128, 4, 80, 14, 4) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} h264 COW_RO=-5 code_flag=-6 zero mutation`);

  /* SHA-1 */
  h.loadU8Calls = 0;
  h.writeBytes(VA_DIG + 64n, sha1Abc);
  ok(ex.portable_sha1_guestva(VA_DIG, VA_DIG + 64n, sha1Abc.length) === 0 &&
     hexOf(h.readBytes(VA_DIG, 20)) === sha1Hex(sha1Abc), `${label} sha1 abc exact`);
  h.writeBytes(VA_DIG + 64n, sha1Fips);
  ok(ex.portable_sha1_guestva(VA_DIG, VA_DIG + 64n, sha1Fips.length) === 0 &&
     hexOf(h.readBytes(VA_DIG, 20)) === sha1Hex(sha1Fips), `${label} sha1 fips exact`);
  for (const [n, exp] of sha1Vecs) {
    ex.kwfex_inline_reset_stats();
    ok(ex.portable_sha1_guestva(VA_DIG, VA_S1, n) === 0 &&
       hexOf(h.readBytes(VA_DIG, 20)) === exp, `${label} sha1 len=${n} exact`);
  }
  const s1Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(s1Hits <= 2 && h.loadU8Calls === 0, `${label} sha1 64K hits=${s1Hits} <= 2`);
  ok(ex.portable_sha1_guestva(VA_DIG, VA_S1F, 65536) === 0 &&
     hexOf(h.readBytes(VA_DIG, 20)) === sha1Vecs[sha1Vecs.length - 1][1],
    `${label} sha1 64K fragmented exact`);
  ok(ex.portable_sha1_guestva(VA_COW + 12288n, VA_S1, 1024) === -5 &&
     ex.portable_sha1_guestva(VA_CODE + 12288n, VA_S1, 1024) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} sha1 COW_RO=-5 code_flag=-6 zero mutation`);

  /* DEFLATE dynamic-Huffman compressor (verified via node:zlib.inflateRawSync) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const defLen = ex.portable_deflate_dynamic_compress_guestva(VA_DEF_D, 73728, VA_DEF_S, 65536);
  const defHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(defLen > 0 && defLen < 32768, `${label} deflate_dyn compressed 65536 -> ${defLen} (<50%)`);
  const defOut = h.readBytes(VA_DEF_D, defLen);
  const inflated = inflateRawSync(defOut);
  ok(sha256Hex(inflated) === defSrcSha && defHits <= 3 && h.loadU8Calls === 0 && h.stores === 0,
    `${label} deflate_dyn zlib.inflateRawSync exact hits=${defHits} <= 3`);
  const defFragLen = ex.portable_deflate_dynamic_compress_guestva(VA_DEF_D, 73728, VA_DEF_F, 65536);
  ok(defFragLen === defLen && sha256Hex(inflateRawSync(h.readBytes(VA_DEF_D, defFragLen))) === defSrcSha,
    `${label} deflate_dyn fragmented exact`);
  ok(ex.portable_deflate_dynamic_compress_guestva(VA_COW, 16384, VA_DEF_S, 4096) === -5 &&
     ex.portable_deflate_dynamic_compress_guestva(VA_CODE, 16384, VA_DEF_S, 4096) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} deflate_dyn COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, h264Hits, s1Hits, defLen, defHits };
}

const report = {
  schema: "kwfex-z3-h264deblock-sha1-deflate-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_H264DEBLOCK_SHA1_DEFLATE_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared h264_256(hits=${summary.up64.h264Hits}) sha1_64k(hits=${summary.up64.s1Hits}) deflate_dyn_64k(${summary.up64.defLen}B->65536B,hits=${summary.up64.defHits}) imports=12`);

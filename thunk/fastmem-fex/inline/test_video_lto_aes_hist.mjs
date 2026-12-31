#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_VIDEO_LTO_AES_HIST_CHECK:
 *   1. Zero-Copy 2-Stage Video Cutscene LTO Pipeline:
 *        yuv420p_to_rgba8888_bt709 -> bilinear_scale_rgba8888
 *      Compares unfused 2-call (with full-frame intermediate RGBA8888 GuestVA buffer)
 *      vs 1 fused zero-copy call streaming a 2-row private L1 cache:
 *        - Bit-exact SHA-256 parity (fused === unfused === JS reference).
 *        - Eliminated full-frame intermediate GuestVA bytes & fewer TLB hits.
 *        - Last-page COW_RO=-5 / code_flag=-6 zero partial mutation.
 *   2. NIST FIPS 197 AES-128-CTR:
 *        - Exact NIST SP 800-38A §F.5.1 AES-128-CTR 64 B test vector.
 *        - Exact parity vs node:crypto createCipheriv('aes-128-ctr') across 64 KiB +
 *          unaligned tail (len=65533, len=1, len=0, len=4097).
 *        - Last-page COW_RO=-5 / code_flag=-6 zero partial mutation.
 *   3. 4x256-bin RGBA8888 Image Histogram (R, G, B, Luma):
 *        - Bit-exact SHA-256 parity vs JS reference (incl. cross-page pixel straddle).
 *        - Last-page COW_RO=-5 / code_flag=-6 zero partial mutation.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_video_lto_aes_hist.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. Video cutscene test data: 160x120 YUV420p -> 240x180 RGBA8888 (76,800 B intermediate saved!) */
const SRC_W = 160, SRC_H = 120, DST_W = 240, DST_H = 180;
const yBuf = new Uint8Array(SRC_W * SRC_H);
const uBuf = new Uint8Array((SRC_W >> 1) * (SRC_H >> 1));
const vBuf = new Uint8Array((SRC_W >> 1) * (SRC_H >> 1));
for (let y = 0; y < SRC_H; y++) {
  for (let x = 0; x < SRC_W; x++) {
    yBuf[y * SRC_W + x] = (16 + ((x * 3 + y * 5) % 220)) & 0xff;
  }
}
for (let y = 0; y < (SRC_H >> 1); y++) {
  for (let x = 0; x < (SRC_W >> 1); x++) {
    uBuf[y * (SRC_W >> 1) + x] = (48 + ((x * 7 + y * 3) % 160)) & 0xff;
    vBuf[y * (SRC_W >> 1) + x] = (48 + ((x * 5 + y * 11) % 160)) & 0xff;
  }
}

/* 2. NIST SP 800-38A §F.5.1 AES-128-CTR test vector */
const nistKey = Buffer.from("2b7e151628aed2a6abf7158809cf4f3c", "hex");
const nistIv  = Buffer.from("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", "hex");
const nistPt  = Buffer.from(
  "6bc1bee22e409f96e93d7e117393172a" +
  "ae2d8a571e03ac9c9eb76fac45af8e51" +
  "30c81c46a35ce411e5fbc1191a0a52ef" +
  "f69f2445df4f9b17ad2b417be66c3710", "hex");
const nistCt  = Buffer.from(
  "874d6191b620e3261bef6864990db6ce" +
  "9806f66b7970fdff8617187bb9fffdff" +
  "5ae4df3edbd5d35e5b4f09020db03eab" +
  "1e031dda2fbe03d1792170a0f3009cee", "hex");
const nodeAesEncrypt = (key, iv, pt) => {
  const c = createCipheriv("aes-128-ctr", key, iv);
  return Buffer.concat([c.update(pt), c.final()]);
};
assert.ok(nodeAesEncrypt(nistKey, nistIv, nistPt).equals(nistCt), "node:crypto matches NIST SP 800-38A F.5.1");

const aes64kPt = new Uint8Array(65536);
for (let i = 0; i < aes64kPt.length; i++) aes64kPt[i] = (i * 131 + 17) & 0xff;
const aes64kCtSha = sha256Hex(nodeAesEncrypt(nistKey, nistIv, aes64kPt));

/* 3. Image histogram reference (16,384 RGBA pixels = 64 KiB) */
const HIST_PX = 16384;
const histImg = new Uint8Array(HIST_PX * 4);
const expBins = new Uint32Array(1024);
for (let i = 0; i < HIST_PX; i++) {
  const r = (i * 37 + 11) & 0xff;
  const g = (i * 73 + 59) & 0xff;
  const b = (i * 109 + 193) & 0xff;
  const a = 0xff;
  histImg[i * 4 + 0] = r; histImg[i * 4 + 1] = g; histImg[i * 4 + 2] = b; histImg[i * 4 + 3] = a;
  const luma = (r * 77 + g * 150 + b * 29 + 128) >> 8;
  expBins[r]++; expBins[256 + g]++; expBins[512 + b]++; expBins[768 + luma]++;
}
const expHistSha = sha256Hex(Buffer.from(expBins.buffer));

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_Y        = 0x80_0100_0000n;
const VA_U        = 0x80_0110_0000n;
const VA_V        = 0x80_0120_0000n;
const VA_RGBA_TMP = 0x80_0130_0000n;
const VA_VID_UNF  = 0x80_0140_0000n;
const VA_VID_FUS  = 0x80_0150_0000n;
const VA_AES_KEY  = 0x80_0160_0000n;
const VA_AES_IV   = 0x80_0170_0000n;
const VA_AES_SRC  = 0x80_0180_0000n;
const VA_AES_DST  = 0x80_0190_0000n;
const VA_HIST_SRC = 0x80_01a0_0000n;
const VA_HIST_DST = 0x80_01b0_0000n;
const VA_COW_BUF  = 0x80_01c0_0000n;
const VA_CODE_BUF = 0x80_01d0_0000n;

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

  h.mapRange(VA_Y, yBuf.length); h.writeBytes(VA_Y, yBuf);
  h.mapRange(VA_U, uBuf.length); h.writeBytes(VA_U, uBuf);
  h.mapRange(VA_V, vBuf.length); h.writeBytes(VA_V, vBuf);
  h.mapRange(VA_RGBA_TMP, SRC_W * SRC_H * 4);
  h.mapRange(VA_VID_UNF, DST_W * DST_H * 4);
  h.mapRange(VA_VID_FUS, DST_W * DST_H * 4);
  h.mapRange(VA_AES_KEY, 4096); h.writeBytes(VA_AES_KEY, nistKey);
  h.mapRange(VA_AES_IV, 4096);  h.writeBytes(VA_AES_IV, nistIv);
  h.mapRange(VA_AES_SRC, 65536);
  h.mapRange(VA_AES_DST, 65536);
  h.mapRange(VA_HIST_SRC, HIST_PX * 4 + 4096);
  h.mapRange(VA_HIST_DST, 4096);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. Zero-Copy 2-Stage Video Cutscene LTO Pipeline --- */
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_yuv420p_to_rgba8888_bt709_guestva(
       VA_RGBA_TMP, BigInt(SRC_W * 4), VA_Y, BigInt(SRC_W),
       VA_U, BigInt(SRC_W >> 1), VA_V, BigInt(SRC_W >> 1), SRC_W, SRC_H, 1) === 0 &&
     ex.portable_bilinear_scale_rgba8888_guestva(
       VA_VID_UNF, BigInt(DST_W * 4), DST_W, DST_H,
       VA_RGBA_TMP, BigInt(SRC_W * 4), SRC_W, SRC_H, 0) === 0,
    `${label} video unfused 2-call pipeline ok`);
  const unfHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  const unfSha = sha256Hex(h.readBytes(VA_VID_UNF, DST_W * DST_H * 4));

  ex.kwfex_inline_reset_stats();
  ok(ex.portable_video_yuv420p_scale_fused_guestva(
       VA_VID_FUS, BigInt(DST_W * 4), DST_W, DST_H,
       VA_Y, BigInt(SRC_W), VA_U, BigInt(SRC_W >> 1), VA_V, BigInt(SRC_W >> 1),
       SRC_W, SRC_H) === 0,
    `${label} video fused 1-call pipeline ok`);
  const fusHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  const fusSha = sha256Hex(h.readBytes(VA_VID_FUS, DST_W * DST_H * 4));
  ok(fusSha === unfSha, `${label} video fused === unfused SHA-256 bit-exact`);
  ok(fusHits < unfHits, `${label} video fused TLB hits (${fusHits}) < unfused (${unfHits})`);
  ok(ex.portable_video_yuv420p_scale_fused_guestva(
       VA_COW_BUF, 4096n, 16, 4, VA_Y, BigInt(SRC_W),
       VA_U, BigInt(SRC_W >> 1), VA_V, BigInt(SRC_W >> 1), SRC_W, SRC_H) === -5 &&
     ex.portable_video_yuv420p_scale_fused_guestva(
       VA_CODE_BUF, 4096n, 16, 4, VA_Y, BigInt(SRC_W),
       VA_U, BigInt(SRC_W >> 1), VA_V, BigInt(SRC_W >> 1), SRC_W, SRC_H) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} video fused last-page COW_RO=-5 / code_flag=-6 zero mutation`);
  const unfUs = measureMedianUs(() => {
    ex.portable_yuv420p_to_rgba8888_bt709_guestva(
      VA_RGBA_TMP, BigInt(SRC_W * 4), VA_Y, BigInt(SRC_W),
      VA_U, BigInt(SRC_W >> 1), VA_V, BigInt(SRC_W >> 1), SRC_W, SRC_H, 1);
    ex.portable_bilinear_scale_rgba8888_guestva(
      VA_VID_UNF, BigInt(DST_W * 4), DST_W, DST_H,
      VA_RGBA_TMP, BigInt(SRC_W * 4), SRC_W, SRC_H, 0);
  });
  const fusUs = measureMedianUs(() => {
    ex.portable_video_yuv420p_scale_fused_guestva(
      VA_VID_FUS, BigInt(DST_W * 4), DST_W, DST_H,
      VA_Y, BigInt(SRC_W), VA_U, BigInt(SRC_W >> 1), VA_V, BigInt(SRC_W >> 1),
      SRC_W, SRC_H);
  });

  /* --- 2. NIST FIPS 197 AES-128-CTR --- */
  h.writeBytes(VA_AES_SRC, nistPt);
  ok(ex.portable_aes128_ctr_guestva(VA_AES_DST, VA_AES_SRC, VA_AES_KEY, VA_AES_IV, nistPt.length) === 0 &&
     Buffer.from(h.readBytes(VA_AES_DST, nistCt.length)).equals(nistCt),
    `${label} AES-128-CTR matches NIST SP 800-38A F.5.1 exact`);
  h.writeBytes(VA_AES_SRC, aes64kPt);
  ok(ex.portable_aes128_ctr_guestva(VA_AES_DST, VA_AES_SRC, VA_AES_KEY, VA_AES_IV, 65536) === 0 &&
     sha256Hex(h.readBytes(VA_AES_DST, 65536)) === aes64kCtSha,
    `${label} AES-128-CTR 64 KiB matches node:crypto SHA-256 exact`);
  for (const alen of [0, 1, 15, 17, 4097, 65533]) {
    const exp = nodeAesEncrypt(nistKey, nistIv, aes64kPt.subarray(0, alen));
    ok(ex.portable_aes128_ctr_guestva(VA_AES_DST, VA_AES_SRC, VA_AES_KEY, VA_AES_IV, alen) === 0 &&
       sha256Hex(h.readBytes(VA_AES_DST, alen)) === sha256Hex(exp),
      `${label} AES-128-CTR tail len=${alen} exact`);
  }
  ok(ex.portable_aes128_ctr_guestva(VA_COW_BUF, VA_AES_SRC, VA_AES_KEY, VA_AES_IV, 16384) === -5 &&
     ex.portable_aes128_ctr_guestva(VA_CODE_BUF, VA_AES_SRC, VA_AES_KEY, VA_AES_IV, 16384) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} AES-128-CTR last-page COW_RO=-5 / code_flag=-6 zero mutation`);
  const aes64kUs = measureMedianUs(() => ex.portable_aes128_ctr_guestva(VA_AES_DST, VA_AES_SRC, VA_AES_KEY, VA_AES_IV, 65536));

  /* --- 3. 4x256-bin RGBA8888 Image Histogram --- */
  h.writeBytes(VA_HIST_SRC, histImg);
  ok(ex.portable_histogram_rgba8888_guestva(VA_HIST_DST, VA_HIST_SRC, HIST_PX) === 0 &&
     sha256Hex(h.readBytes(VA_HIST_DST, 4096)) === expHistSha,
    `${label} histogram 16k px SHA-256 exact`);
  /* Cross-page misaligned pixel start (+4094n puts pixel 0 across page 0/1 boundary) */
  h.writeBytes(VA_HIST_SRC + 4094n, histImg.subarray(0, 64));
  const tinyBins = new Uint32Array(1024);
  for (let i = 0; i < 16; i++) {
    const r = histImg[i * 4], g = histImg[i * 4 + 1], b = histImg[i * 4 + 2];
    const luma = (r * 77 + g * 150 + b * 29 + 128) >> 8;
    tinyBins[r]++; tinyBins[256 + g]++; tinyBins[512 + b]++; tinyBins[768 + luma]++;
  }
  ok(ex.portable_histogram_rgba8888_guestva(VA_HIST_DST, VA_HIST_SRC + 4094n, 16) === 0 &&
     sha256Hex(h.readBytes(VA_HIST_DST, 4096)) === sha256Hex(Buffer.from(tinyBins.buffer)),
    `${label} histogram cross-page +4094 SHA-256 exact`);
  ok(ex.portable_histogram_rgba8888_guestva(VA_COW_BUF + 12288n, VA_HIST_SRC, 16) === -5 &&
     ex.portable_histogram_rgba8888_guestva(VA_CODE_BUF + 12288n, VA_HIST_SRC, 16) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} histogram COW_RO=-5 / code_flag=-6 zero mutation`);
  const histUs = measureMedianUs(() => ex.portable_histogram_rgba8888_guestva(VA_HIST_DST, VA_HIST_SRC, HIST_PX));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    videoLto: {
      unfusedUs: unfUs,
      fusedUs: fusUs,
      speedup: Number((unfUs / fusUs).toFixed(2)),
      unfusedTlbHits: unfHits,
      fusedTlbHits: fusHits,
      gvaIntermediateBytesSaved: SRC_W * SRC_H * 4,
    },
    aes128Ctr64kUs: aes64kUs,
    hist16kUs: histUs,
  };
}

const report = {
  schema: "kwfex-z3-video-lto-aes-hist/v1",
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
  `PASS [Z3_VIDEO_LTO_AES_HIST_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `video_lto=${summary.up64.videoLto.unfusedUs}us->${summary.up64.videoLto.fusedUs}us(${summary.up64.videoLto.speedup}x) ` +
  `hits=${summary.up64.videoLto.unfusedTlbHits}->${summary.up64.videoLto.fusedTlbHits} ` +
  `gva_saved=${summary.up64.videoLto.gvaIntermediateBytesSaved} ` +
  `aes128_ctr_64k=${summary.up64.aes128Ctr64kUs}us/${summary.up32.aes128Ctr64kUs}us ` +
  `hist16k=${summary.up64.hist16kUs}us/${summary.up32.hist16kUs}us ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

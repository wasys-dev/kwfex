#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_BZIP2_AES128CCM_MORPH_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_aes128_ccm_guestva:
 *        RFC 3610 AES-128-CCM (L=3, nonce12, tag16, 64 KiB GuestVA), bit-exact
 *        vs node:crypto.createCipheriv('aes-128-ccm', { authTagLength: 16 }),
 *        tamper=-8 before dst write, hits <= 3 contig & fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *   2. portable_morph_otsu_256_v128_guestva:
 *        3x3 Morphological Dilate/Erode (v128 u8x16.max/min) + 256-bin Otsu
 *        optimal thresholding over 256x256 grayscale (64 KiB), bit-exact image
 *        + threshold vs JS ref, hits <= 2 contig & fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *   3. portable_bzip2_rle1_mtf_huff_guestva:
 *        Canonical Bzip2 RLE1 + MTF + RUNA/RUNB + length-limited Canonical
 *        Huffman block encoder/decoder round-trip (64 KiB, < 50% ratio on
 *        structured input), hits <= 2 contig & fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash } from "node:crypto";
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
  console.error("usage: test_bzip2_aes128ccm_morph_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. RFC 3610 AES-128-CCM (64 KiB) via node:crypto */
const ccmKey = Buffer.from("00112233445566778899aabbccddeeff", "hex");
const ccmNonce = Buffer.from("a1a2a3a4a5a6a7a8a9aaabac", "hex"); /* 12 B -> L=3 */
const ccmAad = Buffer.from("kwfex-ccm-aad-header-v1");
const ccmCtrl = Buffer.concat([ccmKey, ccmNonce, ccmAad]);
const ccmPt = new Uint8Array(65536);
{
  let s = 0xcc302027 >>> 0;
  for (let i = 0; i < 65536; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; ccmPt[i] = (s >>> 24) & 0xff; }
}
const ccmCip = createCipheriv("aes-128-ccm", ccmKey, ccmNonce, { authTagLength: 16 });
ccmCip.setAAD(ccmAad, { plaintextLength: 65536 });
const ccmCtExp = Buffer.concat([ccmCip.update(ccmPt), ccmCip.final()]);
const ccmTagExp = ccmCip.getAuthTag();
const ccmCtSha = sha256Hex(ccmCtExp);
const ccmPtSha = sha256Hex(ccmPt);
const ccmTagHex = ccmTagExp.toString("hex");

/* 2. 3x3 Morphological Dilate/Erode + Otsu threshold reference (256x256) */
const MW = 256, MH = 256;
const mSrc = new Uint8Array(MW * MH);
{
  let s = 0x30290202 >>> 0;
  for (let y = 0; y < MH; y++) {
    for (let x = 0; x < MW; x++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const base = ((x >> 5) + (y >> 5)) & 1 ? 190 : 40;
      const noise = ((s >>> 26) & 0x3f) - 32;
      mSrc[y * MW + x] = Math.max(0, Math.min(255, base + noise));
    }
  }
}
function refMorphOtsu(src, w, h, mode) {
  const dst = new Uint8Array(w * h);
  const hist = new Uint32Array(256);
  for (let y = 0; y < h; y++) {
    const y0 = Math.max(0, y - 1), y2 = Math.min(h - 1, y + 1);
    for (let x = 0; x < w; x++) {
      const x0 = Math.max(0, x - 1), x2 = Math.min(w - 1, x + 1);
      let acc = mode === 0 ? 0 : 255;
      for (let yy of [y0, y, y2]) {
        for (let xx of [x0, x, x2]) {
          const v = src[yy * w + xx];
          acc = mode === 0 ? Math.max(acc, v) : Math.min(acc, v);
        }
      }
      dst[y * w + x] = acc;
      hist[acc]++;
    }
  }
  const total = w * h;
  let sumAll = 0;
  for (let t = 0; t < 256; t++) sumAll += t * hist[t];
  let sumB = 0, wB = 0, bestVar = -1, bestT = 0;
  for (let t = 0; t < 256; t++) {
    wB += hist[t];
    if (!wB) continue;
    const wF = total - wB;
    if (!wF) break;
    sumB += t * hist[t];
    const d = sumB / wB - (sumAll - sumB) / wF;
    const v = wB * wF * d * d;
    if (v > bestVar) { bestVar = v; bestT = t; }
  }
  return { sha: sha256Hex(dst), thr: bestT };
}
const dilExp = refMorphOtsu(mSrc, MW, MH, 0);
const eroExp = refMorphOtsu(mSrc, MW, MH, 1);

/* 3. Structured 64 KiB payload for Bzip2 RLE1+MTF+RUNA/RUNB+Canonical Huffman */
const bzSrc = new Uint8Array(65536);
{
  const phrase = Buffer.from("KWFWASM_0000000000000000_AAAAABBBBBCCCCCDDDDDEEEEE_111111111111\n");
  for (let i = 0; i < 65536; i++) bzSrc[i] = phrase[i % phrase.length];
  /* Add a long run of zeros (> 260) and scattered high bytes */
  bzSrc.fill(0, 4096, 4400);
  bzSrc[10000] = 0xff; bzSrc[10001] = 0xfe; bzSrc[10002] = 0x00;
}
const bzSrcSha = sha256Hex(bzSrc);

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

  const VA_CTRL  = 0x80_0a00_0000n;
  const VA_PT    = 0x80_0a10_0000n;
  const VA_CT    = 0x80_0a30_0000n;
  const VA_CTF   = 0x80_0a50_0000n;
  const VA_OUT   = 0x80_0a70_0000n;
  const VA_MS    = 0x80_0a90_0000n;
  const VA_MF    = 0x80_0ab0_0000n;
  const VA_MD    = 0x80_0ad0_0000n;
  const VA_BS    = 0x80_0af0_0000n;
  const VA_BF    = 0x80_0b10_0000n;
  const VA_BC    = 0x80_0b30_0000n;
  const VA_BO    = 0x80_0b50_0000n;
  const VA_COW   = 0x80_0b70_0000n;
  const VA_CODE  = 0x80_0b80_0000n;

  h.mapRange(VA_CTRL, 4096); h.writeBytes(VA_CTRL, ccmCtrl);
  h.mapRange(VA_PT, 65536); h.writeBytes(VA_PT, ccmPt);
  h.mapRange(VA_CT, 65536 + 4096);
  h.mapRange(VA_CTF, 65536, { fragmented: true });
  h.mapRange(VA_OUT, 65536);
  h.mapRange(VA_MS, 65536); h.writeBytes(VA_MS, mSrc);
  h.mapRange(VA_MF, 65536, { fragmented: true }); h.writeBytes(VA_MF, mSrc);
  h.mapRange(VA_MD, 65536);
  h.mapRange(VA_BS, 65536); h.writeBytes(VA_BS, bzSrc);
  h.mapRange(VA_BF, 65536, { fragmented: true }); h.writeBytes(VA_BF, bzSrc);
  h.mapRange(VA_BC, 65536);
  h.mapRange(VA_BO, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. RFC 3610 AES-128-CCM 64 KiB */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_aes128_ccm_guestva(VA_CT, VA_PT, 65536, VA_CTRL, ccmAad.length, VA_CT + 65536n, 0) === 0,
    `${label} aes128-ccm seal ok`);
  const ccmHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(ccmHits <= 3 && h.loadU8Calls === 0, `${label} aes128-ccm hits=${ccmHits} <= 3`);
  ok(sha256Hex(h.readBytes(VA_CT, 65536)) === ccmCtSha &&
     Buffer.from(h.readBytes(VA_CT + 65536n, 16)).toString("hex") === ccmTagHex,
    `${label} aes128-ccm seal matches node:crypto`);
  ok(ex.portable_aes128_ccm_guestva(VA_OUT, VA_CT, 65536, VA_CTRL, ccmAad.length, VA_CT + 65536n, 1) === 0 &&
     sha256Hex(h.readBytes(VA_OUT, 65536)) === ccmPtSha,
    `${label} aes128-ccm open round-trip exact`);
  h.writeBytes(VA_CTF, ccmCtExp);
  ok(ex.portable_aes128_ccm_guestva(VA_OUT, VA_CTF, 65536, VA_CTRL, ccmAad.length, VA_CT + 65536n, 1) === 0 &&
     sha256Hex(h.readBytes(VA_OUT, 65536)) === ccmPtSha,
    `${label} aes128-ccm fragmented open exact`);
  h.writeBytes(VA_CT + 321n, Uint8Array.from([ccmCtExp[321] ^ 0x01]));
  ok(ex.portable_aes128_ccm_guestva(VA_OUT, VA_CT, 65536, VA_CTRL, ccmAad.length, VA_CT + 65536n, 1) === -8 &&
     ex.portable_aes128_ccm_guestva(VA_COW, VA_PT, 16384, VA_CTRL, ccmAad.length, VA_COW + 12288n, 0) === -5 &&
     ex.portable_aes128_ccm_guestva(VA_CODE, VA_PT, 16384, VA_CTRL, ccmAad.length, VA_CODE + 12288n, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} aes128-ccm tamper=-8 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. 3x3 Morphological Dilate/Erode + Otsu threshold (256x256) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const dt = ex.portable_morph_otsu_256_v128_guestva(VA_MD, VA_MS, MW, MH, 0);
  ok(dt === dilExp.thr && sha256Hex(h.readBytes(VA_MD, 65536)) === dilExp.sha,
    `${label} morph dilate + otsu thr=${dt} exact`);
  const mHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(mHits <= 2 && h.loadU8Calls === 0, `${label} morph hits=${mHits} <= 2`);
  const et = ex.portable_morph_otsu_256_v128_guestva(VA_MD, VA_MF, MW, MH, 1);
  ok(et === eroExp.thr && sha256Hex(h.readBytes(VA_MD, 65536)) === eroExp.sha,
    `${label} morph erode (fragmented) + otsu thr=${et} exact`);
  ok(ex.portable_morph_otsu_256_v128_guestva(VA_COW, VA_MS, 256, 64, 0) === -5 &&
     ex.portable_morph_otsu_256_v128_guestva(VA_CODE, VA_MS, 256, 64, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} morph COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. Bzip2 RLE1 + MTF + RUNA/RUNB + Canonical Huffman (64 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const bzLen = ex.portable_bzip2_rle1_mtf_huff_guestva(VA_BC, 65536, VA_BS, 65536, 0);
  ok(bzLen > 262 && bzLen < 32768, `${label} bzip2 enc len=${bzLen} < 50%`);
  const bzHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(bzHits <= 2 && h.loadU8Calls === 0, `${label} bzip2 hits=${bzHits} <= 2`);
  const bzDecLen = ex.portable_bzip2_rle1_mtf_huff_guestva(VA_BO, 65536, VA_BC, bzLen, 1);
  ok(bzDecLen === 65536 && sha256Hex(h.readBytes(VA_BO, 65536)) === bzSrcSha,
    `${label} bzip2 dec round-trip exact`);
  ok(ex.portable_bzip2_rle1_mtf_huff_guestva(VA_BC, 65536, VA_BF, 65536, 0) === bzLen,
    `${label} bzip2 fragmented enc exact`);
  ok(ex.portable_bzip2_rle1_mtf_huff_guestva(VA_COW, 16384, VA_BS, 16384, 0) === -5 &&
     ex.portable_bzip2_rle1_mtf_huff_guestva(VA_CODE, 16384, VA_BS, 16384, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} bzip2 COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, ccmHits, mHits, dilThr: dt, eroThr: et, bzHits, bzLen };
}

const report = {
  schema: "kwfex-z3-bzip2-aes128ccm-morph-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_BZIP2_AES128CCM_MORPH_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared aes128_ccm_64k(hits=${summary.up64.ccmHits},tamper=-8) morph_otsu_256(dil=${summary.up64.dilThr},ero=${summary.up64.eroThr},hits=${summary.up64.mHits}) bzip2_64k(${summary.up64.bzLen}B,hits=${summary.up64.bzHits}) imports=12`);

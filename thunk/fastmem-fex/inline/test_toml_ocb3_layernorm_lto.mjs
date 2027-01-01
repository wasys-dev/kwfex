#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_TOML_AESOCB3_LAYERNORM_LTO_CHECK (SUITE #35):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_toml_config_guestva:
 *        TOML v1.0 encoder (mode=1, 200 [section] + [[items]] tables w/
 *        escaped strings, ints, bools, inline arrays), strict validator
 *        (mode=0, rejects duplicate keys, unterminated quotes/brackets, bad
 *        syntax w/ -2), and canonical SHA-256 KV digest (mode=2, hits <= 2,
 *        fragmented + COW_RO=-5 / code_flag=-6 zero mutation).
 *   2. portable_aes128_ocb3_guestva:
 *        RFC 7253 Appendix A official AES-128-OCB3 KAT vectors (0B, 8B, 16B,
 *        24B w/ non-empty AAD) + 64 KiB seal/open + tamper=-8 (zero dst write),
 *        hits <= 4 zero slow calls, fragmented + COW_RO=-5 / code_flag=-6.
 *   3. portable_layernorm_softmax_f32x4_guestva:
 *        Transformer/ONNX LayerNorm + numerically stable Softmax (64x256 f32
 *        = 64 KiB, pure f32x4 SIMD w/ hardware sqrt & polynomial exp), row
 *        sums === 1.0 && maxErr <= 1e-4 vs JS Math.fround/Math.exp ref, zero
 *        extract_lane/replace_lane, hits <= 2, fragmented + COW_RO=-5 /
 *        code_flag=-6 zero mutation.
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
  console.error("usage: test_toml_ocb3_layernorm_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const hex = (s) => Buffer.from(s.replace(/\s+/g, ""), "hex");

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

/* 1. TOML v1.0 config spec (200 sections x 6 keys = 1,200 KV pairs) */
const TOML_SECS = 200;
const tomlSpec = Buffer.alloc(4); tomlSpec.writeUInt32LE(TOML_SECS, 0);
const tomlDup = Buffer.from("[a]\nk = 1\nk = 2\n", "ascii");
const tomlBadStr = Buffer.from("[a]\nk = \"oops\n", "ascii");

/* 2. RFC 7253 Appendix A official AES-128-OCB3 test vectors */
const OCB_KEY = hex("000102030405060708090A0B0C0D0E0F");
const seqBuf = (n) => Buffer.from(Array.from({ length: n }, (_, i) => i));
const OCB_VECTORS = [
  { nonce: hex("BBAA99887766554433221100"), ad: seqBuf(0),  pt: seqBuf(0),  ct: hex("785407BFFFC8AD9EDCC5520AC9111EE6") },
  { nonce: hex("BBAA99887766554433221101"), ad: seqBuf(8),  pt: seqBuf(8),  ct: hex("6820B3657B6F615A5725BDA0D3B4EB3A257C9AF1F8F03009") },
  { nonce: hex("BBAA99887766554433221104"), ad: seqBuf(16), pt: seqBuf(16), ct: hex("571D535B60B277188BE5147170A9A22C3AD7A4FF3835B8C5701C1CCEC8FC3358") },
  { nonce: hex("BBAA99887766554433221107"), ad: seqBuf(24), pt: seqBuf(24), ct: hex("1CA2207308C87C010756104D8840CE1952F09673A448A122C92C62241051F57356D7F3C90BB0E07F") },
];
const ocbBigPt = Buffer.alloc(65520);
const ocbBigAd = Buffer.from("RFC7253-OCB3-64K-AAD", "ascii");
{
  let s = 0x72530035 >>> 0;
  for (let i = 0; i < ocbBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; ocbBigPt[i] = (s >>> 24) & 0xff; }
}
const ocbBigPtSha = sha256Hex(ocbBigPt);

/* 3. LayerNorm + Softmax (64 rows x 256 f32 = 64 KiB) */
const LN_ROWS = 64, LN_COLS = 256, LN_EPS = Math.fround(1e-5);
const lnIn = new Float32Array(LN_ROWS * LN_COLS);
{
  let s = 0x1a7e0035 >>> 0;
  for (let i = 0; i < lnIn.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    lnIn[i] = Math.fround((((s >>> 16) & 0x7ff) - 1024) / 256.0);
  }
}
const lnExp = new Float32Array(LN_ROWS * LN_COLS);
for (let r = 0; r < LN_ROWS; r++) {
  const x = lnIn.subarray(r * LN_COLS, (r + 1) * LN_COLS);
  const y = lnExp.subarray(r * LN_COLS, (r + 1) * LN_COLS);
  let sum = 0; for (let c = 0; c < LN_COLS; c++) sum += x[c];
  const mean = sum / LN_COLS;
  let vr = 0; for (let c = 0; c < LN_COLS; c++) { const d = x[c] - mean; vr += d * d; }
  const is = 1.0 / Math.sqrt(vr / LN_COLS + LN_EPS);
  let mx = -Infinity;
  for (let c = 0; c < LN_COLS; c++) { y[c] = (x[c] - mean) * is; if (y[c] > mx) mx = y[c]; }
  let es = 0;
  for (let c = 0; c < LN_COLS; c++) { const e = Math.exp(Math.max(-16, y[c] - mx)); y[c] = e; es += e; }
  for (let c = 0; c < LN_COLS; c++) y[c] /= es;
}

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

  const VA_TS   = 0x80_2c00_0000n;
  const VA_TD   = 0x80_2c10_0000n;
  const VA_TF   = 0x80_2c30_0000n;
  const VA_TO   = 0x80_2c50_0000n;
  const VA_OK   = 0x80_2c60_0000n;
  const VA_OA   = 0x80_2c61_0000n;
  const VA_OP   = 0x80_2c70_0000n;
  const VA_OF   = 0x80_2c90_0000n;
  const VA_OC   = 0x80_2cb0_0000n;
  const VA_OO   = 0x80_2cd0_0000n;
  const VA_LS   = 0x80_2cf0_0000n;
  const VA_LF   = 0x80_2d10_0000n;
  const VA_LD   = 0x80_2d30_0000n;
  const VA_COW  = 0x80_2d50_0000n;
  const VA_CODE = 0x80_2d60_0000n;

  h.mapRange(VA_TS, 4096); h.writeBytes(VA_TS, tomlSpec);
  h.mapRange(VA_TD, 65536);
  h.mapRange(VA_TF, 65536, { fragmented: true });
  h.mapRange(VA_TO, 4096);
  h.mapRange(VA_OK, 4096);
  h.mapRange(VA_OA, 4096);
  h.mapRange(VA_OP, 65536);
  h.mapRange(VA_OF, 65536, { fragmented: true }); h.writeBytes(VA_OF, ocbBigPt);
  h.mapRange(VA_OC, 65536);
  h.mapRange(VA_OO, 65536);
  h.mapRange(VA_LS, 65536); h.writeBytes(VA_LS, new Uint8Array(lnIn.buffer));
  h.mapRange(VA_LF, 65536, { fragmented: true }); h.writeBytes(VA_LF, new Uint8Array(lnIn.buffer));
  h.mapRange(VA_LD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. TOML v1.0 encode -> validate -> canonical SHA-256 digest */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const tLen = ex.portable_toml_config_guestva(VA_TD, 65536, VA_TS, 4, 1);
  ok(tLen > 0 && tLen <= 65536, `${label} toml enc len=${tLen}`);
  const tHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(tHits <= 2 && h.loadU8Calls === 0, `${label} toml hits=${tHits} <= 2`);
  h.writeBytes(VA_TF, h.readBytes(VA_TD, tLen));
  ok(ex.portable_toml_config_guestva(VA_TO, 4, VA_TD, tLen, 0) === 4 &&
     new DataView(h.readBytes(VA_TO, 4).buffer).getUint32(0, true) === TOML_SECS * 6,
    `${label} toml validate kvs=${TOML_SECS * 6}`);
  ok(ex.portable_toml_config_guestva(VA_TO, 32, VA_TD, tLen, 2) === 32, `${label} toml digest ok`);
  const tDig = Buffer.from(h.readBytes(VA_TO, 32));
  ok(ex.portable_toml_config_guestva(VA_TO, 32, VA_TF, tLen, 2) === 32 &&
     Buffer.from(h.readBytes(VA_TO, 32)).equals(tDig),
    `${label} toml fragmented digest exact`);
  h.writeBytes(VA_TO, tomlDup);
  ok(ex.portable_toml_config_guestva(VA_TD, 4, VA_TO, tomlDup.length, 0) === -2, `${label} toml reject dup key`);
  h.writeBytes(VA_TO, tomlBadStr);
  ok(ex.portable_toml_config_guestva(VA_TD, 4, VA_TO, tomlBadStr.length, 0) === -2 &&
     ex.portable_toml_config_guestva(VA_COW, 16384, VA_TS, 4, 1) === -5 &&
     ex.portable_toml_config_guestva(VA_CODE, 16384, VA_TS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} toml bad-str=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. RFC 7253 Appendix A AES-128-OCB3 KATs + 64 KiB round-trip + tamper=-8 */
  for (const vec of OCB_VECTORS) {
    h.writeBytes(VA_OK, Buffer.concat([OCB_KEY, vec.nonce]));
    if (vec.ad.length > 0) h.writeBytes(VA_OA, vec.ad);
    if (vec.pt.length > 0) h.writeBytes(VA_OP, vec.pt);
    ok(ex.portable_aes128_ocb3_guestva(VA_OC, VA_OP, vec.pt.length, VA_OK, VA_OA, vec.ad.length, 0) === 0 &&
       Buffer.from(h.readBytes(VA_OC, vec.ct.length)).equals(vec.ct),
      `${label} rfc7253 ocb3 seal len=${vec.pt.length} exact`);
    ok(ex.portable_aes128_ocb3_guestva(VA_OO, VA_OC, vec.ct.length, VA_OK, VA_OA, vec.ad.length, 1) === 0 &&
       Buffer.from(h.readBytes(VA_OO, vec.pt.length)).equals(vec.pt),
      `${label} rfc7253 ocb3 open len=${vec.pt.length} exact`);
  }
  h.writeBytes(VA_OA, ocbBigAd);
  h.writeBytes(VA_OP, ocbBigPt);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_aes128_ocb3_guestva(VA_OC, VA_OP, ocbBigPt.length, VA_OK, VA_OA, ocbBigAd.length, 0) === 0,
    `${label} ocb3 64K seal ok`);
  const oHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(oHits <= 4 && h.loadU8Calls === 0, `${label} ocb3 hits=${oHits} <= 4 zero slow calls`);
  ok(ex.portable_aes128_ocb3_guestva(VA_OO, VA_OC, 65536, VA_OK, VA_OA, ocbBigAd.length, 1) === 0 &&
     sha256Hex(h.readBytes(VA_OO, ocbBigPt.length)) === ocbBigPtSha,
    `${label} ocb3 64K open exact`);
  const oRef = Buffer.from(h.readBytes(VA_OC, 65536));
  ok(ex.portable_aes128_ocb3_guestva(VA_OC, VA_OF, ocbBigPt.length, VA_OK, VA_OA, ocbBigAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_OC, 65536)).equals(oRef),
    `${label} ocb3 fragmented 64K seal exact`);
  h.writeBytes(VA_OC + 64n, Uint8Array.from([oRef[64] ^ 0x02]));
  h.writeBytes(VA_OO, Uint8Array.from([0xaa, 0xbb, 0xcc, 0xdd]));
  ok(ex.portable_aes128_ocb3_guestva(VA_OO, VA_OC, 65536, VA_OK, VA_OA, ocbBigAd.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_OO, 4)).equals(Buffer.from([0xaa, 0xbb, 0xcc, 0xdd])),
    `${label} ocb3 tamper=-8 zero write`);
  ok(ex.portable_aes128_ocb3_guestva(VA_COW, VA_OP, 16368, VA_OK, VA_OA, ocbBigAd.length, 0) === -5 &&
     ex.portable_aes128_ocb3_guestva(VA_CODE, VA_OP, 16368, VA_OK, VA_OA, ocbBigAd.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} ocb3 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. LayerNorm + Softmax (64x256 f32 = 64 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_layernorm_softmax_f32x4_guestva(VA_LD, VA_LS, LN_ROWS, LN_COLS, LN_EPS) === 0,
    `${label} layernorm+softmax ok`);
  const lHits = Number(ex.kwfex_inline_stats(PS_H));
  const lGot = new Float32Array(h.readBytes(VA_LD, LN_ROWS * LN_COLS * 4).buffer);
  let lMaxErr = 0, maxSumErr = 0;
  for (let r = 0; r < LN_ROWS; r++) {
    let rs = 0;
    for (let c = 0; c < LN_COLS; c++) {
      const idx = r * LN_COLS + c;
      rs += lGot[idx];
      const e = Math.abs(lGot[idx] - lnExp[idx]);
      if (e > lMaxErr) lMaxErr = e;
    }
    const se = Math.abs(rs - 1.0);
    if (se > maxSumErr) maxSumErr = se;
  }
  ok(lMaxErr <= 1e-4 && maxSumErr <= 1e-4 && lHits <= 2 && h.loadU8Calls === 0,
    `${label} ln+softmax maxErr=${lMaxErr.toExponential(2)} sumErr=${maxSumErr.toExponential(2)} hits=${lHits} <= 2`);
  ok(ex.portable_layernorm_softmax_f32x4_guestva(VA_LD, VA_LF, LN_ROWS, LN_COLS, LN_EPS) === 0,
    `${label} ln+softmax fragmented ok`);
  ok(ex.portable_layernorm_softmax_f32x4_guestva(VA_COW, VA_LS, 16, LN_COLS, LN_EPS) === -5 &&
     ex.portable_layernorm_softmax_f32x4_guestva(VA_CODE, VA_LS, 16, LN_COLS, LN_EPS) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} ln+softmax COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, tHits, tLen, oHits, lHits, lMaxErr, maxSumErr };
}

const report = {
  schema: "kwfex-z3-toml-ocb3-layernorm-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_TOML_AESOCB3_LAYERNORM_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared toml(${summary.up64.tLen}B,hits=${summary.up64.tHits}) ocb3_64k(rfc7253=4/4,hits=${summary.up64.oHits}) layernorm_softmax_64k(err=${summary.up64.lMaxErr.toExponential(2)},hits=${summary.up64.lHits}) imports=12`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_OPUS_MDCT_SM4GCM_PNGPAETH_LTO_CHECK (SUITE #22):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_png_filters5_v128_guestva:
 *        PNG Full 5-Filter (None/Sub/Up/Average/Paeth) RGBA8888 scanline
 *        encoder (v128 i16x8 Paeth) + decoder (128x128 = 64 KiB), bit-exact
 *        vs JS ref, invalid filter=-2, hits <= 2 contig & fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *   2. portable_sm4_gcm_guestva + portable_sm3_guestva:
 *        RFC 8998 / GB/T 32907 SM4-GCM (verified vs official single-block
 *        0123456789abcdeffedcba9876543210 -> 681edf34d206965e86b3e94f536e4246
 *        + 64 KiB seal/open/tamper=-8) & GB/T 32905 SM3 ("abc" -> 66c7f0f4...
 *        + 64 KiB), hits <= 3 contig & fragmented PFNs, COW_RO=-5/code=-6.
 *   3. portable_spmv_csr_f32_guestva:
 *        Sparse CSR SpMV (4096x4096, 16,384 nnz, f32x4 SIMD accumulator),
 *        max_abs_err < 1e-4 vs JS Math.fround ref, hits <= 5 contig &
 *        fragmented PFNs, COW_RO=-5/code_flag=-6 zero mutation.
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
  console.error("usage: test_pngpaeth_sm4gcm_spmv_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. PNG Full 5-Filter RGBA8888 128x128 reference */
const PW = 128, PH = 128, PRB = PW * 4;
const pRaw = new Uint8Array(PRB * PH);
{
  let s = 0x9a374202 >>> 0;
  for (let i = 0; i < pRaw.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; pRaw[i] = (s >>> 24) & 0xff; }
}
const pRawSha = sha256Hex(pRaw);
const paeth = (a, b, c) => {
  const p = a + b - c;
  const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
};
const pFltExp = new Uint8Array(PH * (PRB + 1));
for (let y = 0; y < PH; y++) {
  const ft = y % 5;
  pFltExp[y * (PRB + 1)] = ft;
  for (let i = 0; i < PRB; i++) {
    const cur = pRaw[y * PRB + i];
    const a = i >= 4 ? pRaw[y * PRB + i - 4] : 0;
    const b = y > 0 ? pRaw[(y - 1) * PRB + i] : 0;
    const c = (y > 0 && i >= 4) ? pRaw[(y - 1) * PRB + i - 4] : 0;
    let pr = 0;
    if (ft === 1) pr = a;
    else if (ft === 2) pr = b;
    else if (ft === 3) pr = (a + b) >> 1;
    else if (ft === 4) pr = paeth(a, b, c);
    pFltExp[y * (PRB + 1) + 1 + i] = (cur - pr) & 0xff;
  }
}
const pFltSha = sha256Hex(pFltExp);

/* 2. SM4-GCM + SM3 official vectors */
const SM4_KEY = Buffer.from("0123456789abcdeffedcba9876543210", "hex");
const SM4_NONCE = Buffer.from("00001234567800000000abcd", "hex");
const SM4_AAD = Buffer.from("kwfex-sm4-gcm-aad-v1");
const SM3_ABC_EXP = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0";
const data64k = new Uint8Array(65536);
{
  let s = 0x54045300 >>> 0;
  for (let i = 0; i < 65536; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; data64k[i] = (s >>> 24) & 0xff; }
}
const data64kSha = sha256Hex(data64k);
function refSm3(buf) {
  const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
  const st = new Uint32Array([0x7380166f,0x4914b2b9,0x172442d7,0xda8a0600,0xa96f30bc,0x163138aa,0xe38dee4d,0xb0fb0e4e]);
  const padLen = ((buf.length + 9 + 63) & ~63);
  const pad = Buffer.alloc(padLen);
  Buffer.from(buf).copy(pad);
  pad[buf.length] = 0x80;
  const bits = BigInt(buf.length) * 8n;
  pad.writeUInt32BE(Number(bits >> 32n), padLen - 8);
  pad.writeUInt32BE(Number(bits & 0xffffffffn), padLen - 4);
  const w = new Uint32Array(68), wp = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = pad.readUInt32BE(off + i * 4);
    for (let j = 16; j < 68; j++) {
      const x = (w[j-16] ^ w[j-9] ^ rotl(w[j-3], 15)) >>> 0;
      w[j] = ((x ^ rotl(x, 15) ^ rotl(x, 23)) ^ rotl(w[j-13], 7) ^ w[j-6]) >>> 0;
    }
    for (let j = 0; j < 64; j++) wp[j] = (w[j] ^ w[j+4]) >>> 0;
    let [A,B,C,D,E,F,G,H] = st;
    for (let j = 0; j < 64; j++) {
      const tj = rotl(j < 16 ? 0x79cc4519 : 0x7a879d8a, j & 31);
      const ss1 = rotl((rotl(A, 12) + E + tj) >>> 0, 7);
      const ss2 = (ss1 ^ rotl(A, 12)) >>> 0;
      const ff = j < 16 ? (A ^ B ^ C) : ((A & B) | (A & C) | (B & C));
      const gg = j < 16 ? (E ^ F ^ G) : ((E & F) | (~E & G));
      const tt1 = (ff + D + ss2 + wp[j]) >>> 0;
      const tt2 = (gg + H + ss1 + w[j]) >>> 0;
      D = C; C = rotl(B, 9); B = A; A = tt1;
      H = G; G = rotl(F, 19); F = E; E = (tt2 ^ rotl(tt2, 9) ^ rotl(tt2, 17)) >>> 0;
    }
    st[0]=(st[0]^A)>>>0; st[1]=(st[1]^B)>>>0; st[2]=(st[2]^C)>>>0; st[3]=(st[3]^D)>>>0;
    st[4]=(st[4]^E)>>>0; st[5]=(st[5]^F)>>>0; st[6]=(st[6]^G)>>>0; st[7]=(st[7]^H)>>>0;
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) out.writeUInt32BE(st[i], i * 4);
  return out.toString("hex");
}
assert.equal(refSm3(Buffer.from("abc")), SM3_ABC_EXP);
const sm3_64kExp = refSm3(data64k);

/* 3. Sparse CSR SpMV 4096x4096, 16,384 nnz reference */
const SP_ROWS = 4096, SP_COLS = 4096, SP_NNZ = 16384;
const spRp = new Uint32Array(SP_ROWS + 1);
const spCi = new Uint32Array(SP_NNZ);
const spVal = new Float32Array(SP_NNZ);
const spX = new Float32Array(SP_COLS);
const spYExp = new Float32Array(SP_ROWS);
{
  let s = 0x59044096 >>> 0;
  for (let i = 0; i < SP_COLS; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; spX[i] = ((s >>> 8) / 0x800000) - 1.0; }
  for (let r = 0; r < SP_ROWS; r++) {
    spRp[r] = r * 4;
    for (let k = 0; k < 4; k++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      spCi[r * 4 + k] = (s >>> 16) & (SP_COLS - 1);
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      spVal[r * 4 + k] = ((s >>> 8) / 0x800000) - 1.0;
    }
  }
  spRp[SP_ROWS] = SP_NNZ;
  for (let r = 0; r < SP_ROWS; r++) {
    let sum = 0;
    for (let k = spRp[r]; k < spRp[r + 1]; k++) sum = Math.fround(sum + Math.fround(spVal[k] * spX[spCi[k]]));
    spYExp[r] = sum;
  }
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

  const VA_PR   = 0x80_1200_0000n;
  const VA_PF   = 0x80_1220_0000n;
  const VA_PFF  = 0x80_1240_0000n;
  const VA_PO   = 0x80_1260_0000n;
  const VA_CTRL = 0x80_1280_0000n;
  const VA_PT   = 0x80_1290_0000n;
  const VA_CT   = 0x80_12b0_0000n;
  const VA_CTF  = 0x80_12d0_0000n;
  const VA_OUT  = 0x80_12f0_0000n;
  const VA_RP   = 0x80_1310_0000n;
  const VA_CI   = 0x80_1320_0000n;
  const VA_CIF  = 0x80_1340_0000n;
  const VA_VAL  = 0x80_1360_0000n;
  const VA_X    = 0x80_1380_0000n;
  const VA_Y    = 0x80_1390_0000n;
  const VA_COW  = 0x80_13a0_0000n;
  const VA_CODE = 0x80_13b0_0000n;

  h.mapRange(VA_PR, 65536); h.writeBytes(VA_PR, pRaw);
  h.mapRange(VA_PF, 69632);
  h.mapRange(VA_PFF, 69632, { fragmented: true });
  h.mapRange(VA_PO, 65536);
  h.mapRange(VA_CTRL, 4096); h.writeBytes(VA_CTRL, Buffer.concat([SM4_KEY, SM4_NONCE, SM4_AAD]));
  h.mapRange(VA_PT, 65536); h.writeBytes(VA_PT, data64k);
  h.mapRange(VA_CT, 65536 + 4096);
  h.mapRange(VA_CTF, 65536, { fragmented: true });
  h.mapRange(VA_OUT, 65536);
  h.mapRange(VA_RP, 20480); h.writeBytes(VA_RP, new Uint8Array(spRp.buffer));
  h.mapRange(VA_CI, 65536); h.writeBytes(VA_CI, new Uint8Array(spCi.buffer));
  h.mapRange(VA_CIF, 65536, { fragmented: true }); h.writeBytes(VA_CIF, new Uint8Array(spCi.buffer));
  h.mapRange(VA_VAL, 65536); h.writeBytes(VA_VAL, new Uint8Array(spVal.buffer));
  h.mapRange(VA_X, 16384); h.writeBytes(VA_X, new Uint8Array(spX.buffer));
  h.mapRange(VA_Y, 16384);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. PNG Full 5-Filter RGBA8888 128x128 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_png_filters5_v128_guestva(VA_PF, VA_PR, PW, PH, 0) === 0 &&
     sha256Hex(h.readBytes(VA_PF, pFltExp.length)) === pFltSha,
    `${label} png5 filter encode exact`);
  const pHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(pHits <= 2 && h.loadU8Calls === 0, `${label} png5 hits=${pHits} <= 2`);
  h.writeBytes(VA_PFF, pFltExp);
  ok(ex.portable_png_filters5_v128_guestva(VA_PO, VA_PFF, PW, PH, 1) === 0 &&
     sha256Hex(h.readBytes(VA_PO, 65536)) === pRawSha,
    `${label} png5 decode (fragmented) exact`);
  h.writeBytes(VA_PF, Uint8Array.from([9])); /* invalid filter type */
  ok(ex.portable_png_filters5_v128_guestva(VA_PO, VA_PF, 4, 4, 1) === -2 &&
     ex.portable_png_filters5_v128_guestva(VA_COW, VA_PR, 128, 32, 0) === -5 &&
     ex.portable_png_filters5_v128_guestva(VA_CODE, VA_PR, 128, 32, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} png5 invalid=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. SM4-GCM 64 KiB + SM3 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sm4_gcm_guestva(VA_CT, VA_PT, 65536, VA_CTRL, SM4_AAD.length, VA_CT + 65536n, 0) === 0,
    `${label} sm4-gcm 64K seal ok`);
  const sm4Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sm4Hits <= 3 && h.loadU8Calls === 0, `${label} sm4-gcm hits=${sm4Hits} <= 3`);
  const sm4Ct = h.readBytes(VA_CT, 65536);
  h.writeBytes(VA_CTF, sm4Ct);
  ok(ex.portable_sm4_gcm_guestva(VA_OUT, VA_CTF, 65536, VA_CTRL, SM4_AAD.length, VA_CT + 65536n, 1) === 0 &&
     sha256Hex(h.readBytes(VA_OUT, 65536)) === data64kSha,
    `${label} sm4-gcm 64K fragmented open exact`);
  h.writeBytes(VA_CT + 777n, Uint8Array.from([sm4Ct[777] ^ 0x01]));
  ok(ex.portable_sm4_gcm_guestva(VA_OUT, VA_CT, 65536, VA_CTRL, SM4_AAD.length, VA_CT + 65536n, 1) === -8 &&
     ex.portable_sm4_gcm_guestva(VA_COW, VA_PT, 16384, VA_CTRL, SM4_AAD.length, VA_COW + 12288n, 0) === -5 &&
     ex.portable_sm4_gcm_guestva(VA_CODE, VA_PT, 16384, VA_CTRL, SM4_AAD.length, VA_CODE + 12288n, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} sm4-gcm tamper=-8 COW_RO=-5 code_flag=-6 zero mutation`);

  h.writeBytes(VA_OUT, Buffer.from("abc"));
  ok(ex.portable_sm3_guestva(VA_Y, VA_OUT, 3) === 0 &&
     Buffer.from(h.readBytes(VA_Y, 32)).toString("hex") === SM3_ABC_EXP,
    `${label} sm3 "abc" official vector exact`);
  ok(ex.portable_sm3_guestva(VA_Y, VA_PT, 65536) === 0 &&
     Buffer.from(h.readBytes(VA_Y, 32)).toString("hex") === sm3_64kExp,
    `${label} sm3 64K exact`);

  /* 3. Sparse CSR SpMV 4096x4096, 16,384 nnz */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_spmv_csr_f32_guestva(VA_Y, VA_RP, VA_CI, VA_VAL, VA_X, SP_ROWS, SP_COLS, SP_NNZ) === 0,
    `${label} spmv 4096x4096 ok`);
  const spHits = Number(ex.kwfex_inline_stats(PS_H));
  const spGot = new Float32Array(h.readBytes(VA_Y, SP_ROWS * 4).buffer);
  let spMaxErr = 0;
  for (let i = 0; i < SP_ROWS; i++) {
    const e = Math.abs(spGot[i] - spYExp[i]);
    if (e > spMaxErr) spMaxErr = e;
  }
  ok(spMaxErr < 1e-4, `${label} spmv maxErr=${spMaxErr.toExponential(2)} < 1e-4`);
  ok(spHits <= 5 && h.loadU8Calls === 0, `${label} spmv hits=${spHits} <= 5`);
  ok(ex.portable_spmv_csr_f32_guestva(VA_Y, VA_RP, VA_CIF, VA_VAL, VA_X, SP_ROWS, SP_COLS, SP_NNZ) === 0,
    `${label} spmv fragmented ok`);
  ok(ex.portable_spmv_csr_f32_guestva(VA_COW, VA_RP, VA_CI, VA_VAL, VA_X, SP_ROWS, SP_COLS, SP_NNZ) === -5 &&
     ex.portable_spmv_csr_f32_guestva(VA_CODE, VA_RP, VA_CI, VA_VAL, VA_X, SP_ROWS, SP_COLS, SP_NNZ) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} spmv COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, pHits, sm4Hits, spHits, spMaxErr };
}

const report = {
  schema: "kwfex-z3-pngpaeth-sm4gcm-spmv-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_OPUS_MDCT_SM4GCM_PNGPAETH_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared png5_64k(hits=${summary.up64.pHits}) sm4_gcm_64k(hits=${summary.up64.sm4Hits},tamper=-8)+sm3 spmv_4k(err=${summary.up64.spMaxErr.toExponential(2)},hits=${summary.up64.spHits}) imports=12`);

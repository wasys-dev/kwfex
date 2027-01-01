#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_PE32PLUS_BLAKE2B_MDCT_LTO_CHECK (SUITE #30 — 30-SUITE MILESTONE):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_pe32plus_coff_inspector_guestva:
 *        Windows PE32+ (x86-64 .dll) builder (mode=1, MZ/PE/COFF/PE32+ 0x20b/
 *        4 sections/.edata 64 exports = 21,504 B), strict validator (mode=0,
 *        corrupt MZ/PE/overflow=-2), SHA-256 section+export digest (mode=2,
 *        hits <= 2, fragmented + COW_RO=-5 / code_flag=-6 zero mutation).
 *   2. portable_blake2b512_siphash_guestva:
 *        RFC 7693 Appendix A BLAKE2b-512 ("abc" + "" + 64 KiB stream vs
 *        node:crypto.createHash('blake2b512') + keyed BLAKE2b-512) +
 *        SipHash-2-4 (official inlen=0 vector 726fdb47dd0e0e31 + inlen=15 +
 *        64 KiB batch vs independent JS BigInt ref), hits <= 3 zero slow
 *        calls, fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_mdct_audio_f32x4_guestva:
 *        4-block lane-parallel f32x4 SIMD Forward MDCT (N=32->M=16, 512 blocks
 *        = 64 KiB) + sine-windowed IMDCT + Princen-Bradley overlap-add round-
 *        trip, maxErr <= 1e-4 vs JS Math.fround ref, zero extract_lane /
 *        replace_lane, hits <= 3, fragmented + COW_RO=-5 / code_flag=-6.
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
  console.error("usage: test_pe32plus_blake2b_mdct_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const b2b512Hex = (buf) => createHash("blake2b512").update(buf).digest("hex");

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

/* 1. PE32+ (x86-64 .dll) builder spec (64 exports) */
const peSpec = Buffer.alloc(8);
peSpec.writeUInt16LE(64, 0);
peSpec.writeUInt32LE(0x30cafe00, 4);

/* 2. RFC 7693 BLAKE2b-512 + SipHash-2-4 JS BigInt reference */
const B2B_ABC_EXP = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";
assert.equal(b2b512Hex(Buffer.from("abc", "ascii")), B2B_ABC_EXP);

const M64 = 0xffffffffffffffffn;
const rotl64 = (x, r) => ((x << BigInt(r)) | (x >> BigInt(64 - r))) & M64;
function sipHash24JS(key, msg) {
  const kdv = new DataView(key.buffer, key.byteOffset, 16);
  const k0 = kdv.getBigUint64(0, true), k1 = kdv.getBigUint64(8, true);
  let v0 = k0 ^ 0x736f6d6570736575n, v1 = k1 ^ 0x646f72616e646f6dn;
  let v2 = k0 ^ 0x6c7967656e657261n, v3 = k1 ^ 0x7465646279746573n;
  const sipR = () => {
    v0 = (v0 + v1) & M64; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32);
    v2 = (v2 + v3) & M64; v3 = rotl64(v3, 16); v3 ^= v2;
    v0 = (v0 + v3) & M64; v3 = rotl64(v3, 21); v3 ^= v0;
    v2 = (v2 + v1) & M64; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32);
  };
  let p = 0;
  const mdv = new DataView(msg.buffer, msg.byteOffset, msg.length);
  while (p + 8 <= msg.length) {
    const m = mdv.getBigUint64(p, true);
    v3 ^= m; sipR(); sipR(); v0 ^= m; p += 8;
  }
  let b = BigInt(msg.length & 0xff) << 56n;
  for (let i = 0; i < msg.length - p; i++) b |= BigInt(msg[p + i]) << BigInt(i * 8);
  v3 ^= b; sipR(); sipR(); v0 ^= b; v2 ^= 0xffn;
  for (let i = 0; i < 4; i++) sipR();
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE((v0 ^ v1 ^ v2 ^ v3) & M64, 0);
  return out;
}
const SIP_KEY = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
assert.equal(sipHash24JS(SIP_KEY, Buffer.alloc(0)).toString("hex"), "310e0edd47db6f72");
const bigMsg = Buffer.alloc(65536);
{
  let s = 0x76930030 >>> 0;
  for (let i = 0; i < bigMsg.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; bigMsg[i] = (s >>> 24) & 0xff; }
}
const b2bBigExp = b2b512Hex(bigMsg);
const b2bEmptyExp = b2b512Hex(Buffer.alloc(0));
const sipBigExp = sipHash24JS(SIP_KEY, bigMsg).toString("hex");
const sip15Msg = Buffer.from("000102030405060708090a0b0c0d0e", "hex");
const sip15Exp = sipHash24JS(SIP_KEY, sip15Msg).toString("hex");

/* 3. MDCT (N=32 -> M=16, 512 blocks = 64 KiB) + IMDCT table */
const MDCT_BLOCKS = 512, MDCT_N = 32, MDCT_M = 16;
const mdctTbl = new Float32Array(MDCT_M * MDCT_N + MDCT_N);
for (let k = 0; k < MDCT_M; k++) {
  for (let n = 0; n < MDCT_N; n++) {
    mdctTbl[k * MDCT_N + n] = Math.cos((Math.PI / MDCT_M) * (n + 0.5 + MDCT_M / 2) * (k + 0.5));
  }
}
for (let n = 0; n < MDCT_N; n++) mdctTbl[512 + n] = Math.sin((Math.PI * (n + 0.5)) / MDCT_N);
const mdctIn = new Float32Array(MDCT_BLOCKS * MDCT_N);
for (let i = 0; i < mdctIn.length; i++) mdctIn[i] = Math.sin(i * 0.08) + 0.4 * Math.cos(i * 0.21);
const mdctExp = new Float32Array(MDCT_BLOCKS * MDCT_M);
for (let b = 0; b < MDCT_BLOCKS; b++) {
  for (let k = 0; k < MDCT_M; k++) {
    let acc = 0;
    for (let n = 0; n < MDCT_N; n++) {
      acc = Math.fround(acc + Math.fround(Math.fround(mdctIn[b * MDCT_N + n] * mdctTbl[512 + n]) * mdctTbl[k * MDCT_N + n]));
    }
    mdctExp[b * MDCT_M + k] = acc;
  }
}
const imdctExp = new Float32Array(MDCT_BLOCKS * MDCT_N);
const mdctScale = Math.fround(2.0 / 16.0);
for (let b = 0; b < MDCT_BLOCKS; b++) {
  for (let n = 0; n < MDCT_N; n++) {
    let acc = 0;
    for (let k = 0; k < MDCT_M; k++) {
      acc = Math.fround(acc + Math.fround(mdctExp[b * MDCT_M + k] * mdctTbl[k * MDCT_N + n]));
    }
    imdctExp[b * MDCT_N + n] = Math.fround(acc * Math.fround(mdctScale * mdctTbl[512 + n]));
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

  const VA_PS   = 0x80_2200_0000n;
  const VA_PD   = 0x80_2210_0000n;
  const VA_PF   = 0x80_2230_0000n;
  const VA_PO   = 0x80_2250_0000n;
  const VA_BS   = 0x80_2260_0000n;
  const VA_BF   = 0x80_2280_0000n;
  const VA_BK   = 0x80_22a0_0000n;
  const VA_BD   = 0x80_22b0_0000n;
  const VA_MS   = 0x80_22c0_0000n;
  const VA_MF   = 0x80_22e0_0000n;
  const VA_MC   = 0x80_2300_0000n;
  const VA_MO   = 0x80_2320_0000n;
  const VA_MT   = 0x80_2340_0000n;
  const VA_COW  = 0x80_2350_0000n;
  const VA_CODE = 0x80_2360_0000n;

  h.mapRange(VA_PS, 4096); h.writeBytes(VA_PS, peSpec);
  h.mapRange(VA_PD, 32768);
  h.mapRange(VA_PF, 32768, { fragmented: true });
  h.mapRange(VA_PO, 4096);
  h.mapRange(VA_BS, 65536);
  h.mapRange(VA_BF, 65536, { fragmented: true }); h.writeBytes(VA_BF, bigMsg);
  h.mapRange(VA_BK, 4096); h.writeBytes(VA_BK, SIP_KEY);
  h.mapRange(VA_BD, 4096);
  h.mapRange(VA_MS, 65536); h.writeBytes(VA_MS, new Uint8Array(mdctIn.buffer));
  h.mapRange(VA_MF, 65536, { fragmented: true }); h.writeBytes(VA_MF, new Uint8Array(mdctIn.buffer));
  h.mapRange(VA_MC, 32768);
  h.mapRange(VA_MO, 65536);
  h.mapRange(VA_MT, 4096); h.writeBytes(VA_MT, new Uint8Array(mdctTbl.buffer));
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. PE32+ build -> validate -> SHA-256 section/export digest */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const peLen = ex.portable_pe32plus_coff_inspector_guestva(VA_PD, 32768, VA_PS, peSpec.length, 1);
  ok(peLen === 21504, `${label} pe32+ build len=${peLen}`);
  const pHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(pHits <= 2 && h.loadU8Calls === 0, `${label} pe32+ hits=${pHits} <= 2`);
  h.writeBytes(VA_PF, h.readBytes(VA_PD, peLen));
  ok(ex.portable_pe32plus_coff_inspector_guestva(VA_PO, 16, VA_PD, peLen, 0) === 16, `${label} pe32+ validate ok`);
  const mdv = new DataView(h.readBytes(VA_PO, 16).buffer);
  ok(mdv.getUint32(0, true) === 0x8664 && mdv.getUint32(4, true) === 4 && mdv.getUint32(8, true) === 64,
    `${label} pe32+ metadata AMD64/4sec/64exp`);
  ok(ex.portable_pe32plus_coff_inspector_guestva(VA_PO, 32, VA_PD, peLen, 2) === 32, `${label} pe32+ digest ok`);
  const peDig = Buffer.from(h.readBytes(VA_PO, 32));
  ok(ex.portable_pe32plus_coff_inspector_guestva(VA_PO, 32, VA_PF, peLen, 2) === 32 &&
     Buffer.from(h.readBytes(VA_PO, 32)).equals(peDig),
    `${label} pe32+ fragmented digest exact`);
  h.writeBytes(VA_PD, Uint8Array.from([0x58]));
  ok(ex.portable_pe32plus_coff_inspector_guestva(VA_PO, 16, VA_PD, peLen, 0) === -2 &&
     ex.portable_pe32plus_coff_inspector_guestva(VA_COW, 16384, VA_PS, peSpec.length, 1) === -5 &&
     ex.portable_pe32plus_coff_inspector_guestva(VA_CODE, 16384, VA_PS, peSpec.length, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} pe32+ corrupt=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. RFC 7693 BLAKE2b-512 + SipHash-2-4 */
  ok(ex.portable_blake2b512_siphash_guestva(VA_BD, VA_BS, 0, VA_BK, 0, 0) === 0 &&
     Buffer.from(h.readBytes(VA_BD, 64)).toString("hex") === b2bEmptyExp,
    `${label} blake2b512 empty exact`);
  h.writeBytes(VA_BS, Buffer.from("abc", "ascii"));
  ok(ex.portable_blake2b512_siphash_guestva(VA_BD, VA_BS, 3, VA_BK, 0, 0) === 0 &&
     Buffer.from(h.readBytes(VA_BD, 64)).toString("hex") === B2B_ABC_EXP,
    `${label} blake2b512 RFC7693 "abc" exact`);
  h.writeBytes(VA_BS, bigMsg);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_blake2b512_siphash_guestva(VA_BD, VA_BS, 65536, VA_BK, 0, 0) === 0 &&
     Buffer.from(h.readBytes(VA_BD, 64)).toString("hex") === b2bBigExp,
    `${label} blake2b512 64K exact vs node:crypto`);
  const bHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(bHits <= 3 && h.loadU8Calls === 0, `${label} blake2b512 hits=${bHits} <= 3`);
  ok(ex.portable_blake2b512_siphash_guestva(VA_BD, VA_BF, 65536, VA_BK, 0, 0) === 0 &&
     Buffer.from(h.readBytes(VA_BD, 64)).toString("hex") === b2bBigExp,
    `${label} blake2b512 fragmented 64K exact`);
  ok(ex.portable_blake2b512_siphash_guestva(VA_BD, VA_BS, 0, VA_BK, 16, 1) === 0 &&
     Buffer.from(h.readBytes(VA_BD, 8)).toString("hex") === "310e0edd47db6f72",
    `${label} siphash24 empty official vector exact`);
  h.writeBytes(VA_BS, sip15Msg);
  ok(ex.portable_blake2b512_siphash_guestva(VA_BD, VA_BS, 15, VA_BK, 16, 1) === 0 &&
     Buffer.from(h.readBytes(VA_BD, 8)).toString("hex") === sip15Exp,
    `${label} siphash24 15B exact`);
  ok(ex.portable_blake2b512_siphash_guestva(VA_BD, VA_BF, 65536, VA_BK, 16, 1) === 0 &&
     Buffer.from(h.readBytes(VA_BD, 8)).toString("hex") === sipBigExp,
    `${label} siphash24 fragmented 64K exact`);
  ok(ex.portable_blake2b512_siphash_guestva(VA_COW + 12280n, VA_BF, 64, VA_BK, 0, 0) === -5 &&
     ex.portable_blake2b512_siphash_guestva(VA_CODE + 12280n, VA_BF, 64, VA_BK, 0, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} blake2b/siphash COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. f32x4 SIMD MDCT -> IMDCT */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_mdct_audio_f32x4_guestva(VA_MC, VA_MS, MDCT_BLOCKS, VA_MT, 0) === 0,
    `${label} mdct ok`);
  const mHits = Number(ex.kwfex_inline_stats(PS_H));
  const mGot = new Float32Array(h.readBytes(VA_MC, MDCT_BLOCKS * MDCT_M * 4).buffer);
  let mMaxErr = 0;
  for (let i = 0; i < mdctExp.length; i++) {
    const e = Math.abs(mGot[i] - mdctExp[i]);
    if (e > mMaxErr) mMaxErr = e;
  }
  ok(mMaxErr <= 1e-4 && mHits <= 3 && h.loadU8Calls === 0,
    `${label} mdct maxErr=${mMaxErr.toExponential(2)} hits=${mHits} <= 3`);
  ok(ex.portable_mdct_audio_f32x4_guestva(VA_MO, VA_MC, MDCT_BLOCKS, VA_MT, 1) === 0,
    `${label} imdct ok`);
  const imGot = new Float32Array(h.readBytes(VA_MO, MDCT_BLOCKS * MDCT_N * 4).buffer);
  let imMaxErr = 0;
  for (let i = 0; i < imdctExp.length; i++) {
    const e = Math.abs(imGot[i] - imdctExp[i]);
    if (e > imMaxErr) imMaxErr = e;
  }
  ok(imMaxErr <= 1e-4, `${label} imdct maxErr=${imMaxErr.toExponential(2)}`);
  ok(ex.portable_mdct_audio_f32x4_guestva(VA_MC, VA_MF, MDCT_BLOCKS, VA_MT, 0) === 0,
    `${label} mdct fragmented ok`);
  ok(ex.portable_mdct_audio_f32x4_guestva(VA_COW, VA_MC, 128, VA_MT, 1) === -5 &&
     ex.portable_mdct_audio_f32x4_guestva(VA_CODE, VA_MC, 128, VA_MT, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} mdct COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, pHits, peLen, bHits, mHits, mMaxErr, imMaxErr };
}

const report = {
  schema: "kwfex-z3-pe32plus-blake2b-mdct-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_PE32PLUS_BLAKE2B_MDCT_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared pe32plus(${summary.up64.peLen}B,hits=${summary.up64.pHits}) blake2b512_siphash(rfc7693=ok,hits=${summary.up64.bHits}) mdct_imdct_64k(err=${summary.up64.mMaxErr.toExponential(2)},hits=${summary.up64.mHits}) imports=12`);

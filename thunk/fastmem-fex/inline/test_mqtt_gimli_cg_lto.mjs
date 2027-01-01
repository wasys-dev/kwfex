#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_MQTT311_GIMLI24_CG_LTO_CHECK (SUITE #45):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_mqtt311_packet_guestva:
 *        OASIS MQTT 3.1.1 batch encoder (CONNECT + 360 PUBLISH QoS0/1,
 *        SUBSCRIBE, PUBACK w/ 1..2B Remaining Length varints across ~38 KiB),
 *        strict validator (rejects QoS=3, zero PacketId, bad varint w/ -2),
 *        and PUBLISH topic+payload SHA-256 digest (hits <= 2, COW_RO=-5 / -6).
 *   2. portable_gimli24_aead_guestva:
 *        Gimli-24 384-bit permutation (ZERO .rodata!) official Gimli-Hash
 *        KATs ("" + Dwarf quote) + 64 KiB Gimli-Cipher sponge AEAD seal/open
 *        vs JS ref + tamper=-8 zero dst write, hits <= 4 zero slow calls, -5/-6.
 *   3. portable_cg_solver_f32x4_guestva:
 *        4-system batched Conjugate Gradient (CG) SPD tridiagonal solver
 *        (N=1,024 unknowns x 4 lanes = 4,096 f32, 16 iters, pure f32x4 SIMD),
 *        maxErr <= 1e-4 vs JS Math.fround ref, zero extract_lane/replace_lane,
 *        hits <= 2, fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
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
  console.error("usage: test_mqtt_gimli_cg_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const rawConsumer = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const sha256 = (b) => createHash("sha256").update(b).digest();
const hex = (s) => Buffer.from(s.replace(/\s+/g, ""), "hex");
const rotl32 = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;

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

/* 1. OASIS MQTT 3.1.1 batch fixture (CONNECT + 360 packets) */
const MQ_NP = 360;
const mqSpec = Buffer.alloc(4); mqSpec.writeUInt32LE(MQ_NP, 0);
const mqParts = [];
let mqPubExp = 0;
for (let i = 0; i < MQ_NP; i++) {
  const k = i % 3;
  const d3 = String(i % 1000).padStart(3, "0");
  if (k === 0) {
    const pl = Buffer.alloc(96);
    for (let j = 0; j < 96; j++) pl[j] = (i * 11 + j * 3) & 0xff;
    mqParts.push(Buffer.from(`s/t_${d3}\x1f`, "binary"), pl, Buffer.from("\n"));
    mqPubExp++;
  } else if (k === 1) {
    const pl = Buffer.alloc(128);
    for (let j = 0; j < 128; j++) pl[j] = (0x5a ^ (i + j)) & 0xff;
    mqParts.push(Buffer.from(`e/v_${d3}\x1f`, "binary"), pl, Buffer.from("\n"));
    mqPubExp++;
  }
}
const mqExpDig = sha256(Buffer.concat(mqParts));
const mqBadQos3 = Buffer.from([0x36, 0x04, 0x00, 0x01, 0x61, 0x00]);
const mqBadZeroPid = Buffer.from([0x40, 0x02, 0x00, 0x00]);
const mqBadRem = Buffer.from([0x30, 0x80, 0x80, 0x80, 0x80]);

/* 2. Gimli-24 official Gimli-Hash KATs + Gimli-Cipher AEAD JS reference */
const gmEmptyExp = hex("b0634b2c0b082aedc5c0a2fe4ee3adcfc989ec05de6f00addb04b3aaac271f67");
const gmQuote = Buffer.from("There's plenty for the both of us, may the best Dwarf win.", "ascii");
const gmQuoteExp = hex("4afb3ff784c7ad6943d49cf5da79facfa7c4434e1ce44f5dd4b28f91a84d22c8");

function gimliPermute(sb) {
  const s = new Uint32Array(12);
  for (let i = 0; i < 12; i++) s[i] = sb.readUInt32LE(i * 4);
  for (let r = 24; r > 0; r--) {
    for (let c = 0; c < 4; c++) {
      const x = rotl32(s[c], 24), y = rotl32(s[4 + c], 9), z = s[8 + c];
      s[8 + c] = (x ^ (z << 1) ^ ((y & z) << 2)) >>> 0;
      s[4 + c] = (y ^ x ^ ((x | z) << 1)) >>> 0;
      s[c] = (z ^ y ^ ((x & y) << 3)) >>> 0;
    }
    if ((r & 3) === 0) {
      [s[0], s[1]] = [s[1], s[0]]; [s[2], s[3]] = [s[3], s[2]];
      s[0] = (s[0] ^ (0x9e377900 | r)) >>> 0;
    }
    if ((r & 3) === 2) { [s[0], s[2]] = [s[2], s[0]]; [s[1], s[3]] = [s[3], s[1]]; }
  }
  for (let i = 0; i < 12; i++) sb.writeUInt32LE(s[i], i * 4);
}
const gmKey = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 7 + 1) & 0xff));
const gmNonce = Buffer.from(Array.from({ length: 16 }, (_, i) => (0xf0 - i) & 0xff));
const gmAd = Buffer.from("GIMLI24-SPONGE-AEAD-AD", "ascii");
const gmBigPt = Buffer.alloc(65520);
{
  let s = 0x61a10045 >>> 0;
  for (let i = 0; i < gmBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; gmBigPt[i] = (s >>> 24) & 0xff; }
}
const gmFullRef = Buffer.alloc(65536);
{
  const sb = Buffer.alloc(48);
  gmNonce.copy(sb, 0); gmKey.copy(sb, 16);
  gimliPermute(sb);
  let ap = 0;
  while (ap + 16 <= gmAd.length) { for (let i = 0; i < 16; i++) sb[i] ^= gmAd[ap + i]; gimliPermute(sb); ap += 16; }
  for (let i = 0; i < gmAd.length - ap; i++) sb[i] ^= gmAd[ap + i];
  sb[gmAd.length - ap] ^= 0x1f; sb[47] ^= 0x80; gimliPermute(sb);
  let mp = 0;
  while (mp + 16 <= gmBigPt.length) {
    for (let i = 0; i < 16; i++) { sb[i] ^= gmBigPt[mp + i]; gmFullRef[mp + i] = sb[i]; }
    gimliPermute(sb); mp += 16;
  }
  const mrem = gmBigPt.length - mp;
  for (let i = 0; i < mrem; i++) { sb[i] ^= gmBigPt[mp + i]; gmFullRef[mp + i] = sb[i]; }
  sb[mrem] ^= 0x1f; sb[47] ^= 0x80; gimliPermute(sb);
  sb.subarray(0, 16).copy(gmFullRef, gmBigPt.length);
}

/* 3. 4-system batched Conjugate Gradient SPD tridiagonal solver (N=1024 x 4 lanes) */
const CG_N = 1024, CG_IT = 16;
const cgB = new Float32Array(CG_N * 4);
for (let i = 0; i < CG_N; i++) {
  for (let l = 0; l < 4; l++) {
    cgB[i * 4 + l] = Math.fround(Math.sin((i + 1) * (l + 1) * 0.05) + 0.25 * (l + 1));
  }
}
const cgExp = new Float32Array(CG_N * 4);
{
  const r = Float32Array.from(cgB), p = Float32Array.from(cgB), ap = new Float32Array(CG_N * 4);
  const rsOld = new Float32Array(4);
  for (let i = 0; i < CG_N; i++) for (let l = 0; l < 4; l++) rsOld[l] = Math.fround(rsOld[l] + Math.fround(r[i*4+l]*r[i*4+l]));
  for (let it = 0; it < CG_IT; it++) {
    const pAp = new Float32Array(4);
    for (let i = 0; i < CG_N; i++) for (let l = 0; l < 4; l++) {
      const pc = p[i*4+l], pl = i > 0 ? p[(i-1)*4+l] : 0, pr = i + 1 < CG_N ? p[(i+1)*4+l] : 0;
      const av = Math.fround(Math.fround(4 * pc) - Math.fround(pl + pr));
      ap[i*4+l] = av;
      pAp[l] = Math.fround(pAp[l] + Math.fround(pc * av));
    }
    const alpha = new Float32Array(4);
    for (let l = 0; l < 4; l++) alpha[l] = Math.fround(rsOld[l] / Math.max(pAp[l], 1e-20));
    const rsNew = new Float32Array(4);
    for (let i = 0; i < CG_N; i++) for (let l = 0; l < 4; l++) {
      cgExp[i*4+l] = Math.fround(cgExp[i*4+l] + Math.fround(alpha[l] * p[i*4+l]));
      const rv = Math.fround(r[i*4+l] - Math.fround(alpha[l] * ap[i*4+l]));
      r[i*4+l] = rv;
      rsNew[l] = Math.fround(rsNew[l] + Math.fround(rv * rv));
    }
    const beta = new Float32Array(4);
    for (let l = 0; l < 4; l++) beta[l] = Math.fround(rsNew[l] / Math.max(rsOld[l], 1e-20));
    for (let i = 0; i < CG_N; i++) for (let l = 0; l < 4; l++) p[i*4+l] = Math.fround(r[i*4+l] + Math.fround(beta[l] * p[i*4+l]));
    rsOld.set(rsNew);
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

  const VA_MS   = 0x80_5400_0000n;
  const VA_MD   = 0x80_5410_0000n;
  const VA_MF   = 0x80_5430_0000n;
  const VA_MO   = 0x80_5450_0000n;
  const VA_GK   = 0x80_5460_0000n;
  const VA_GA   = 0x80_5461_0000n;
  const VA_GP   = 0x80_5470_0000n;
  const VA_GF   = 0x80_5490_0000n;
  const VA_GC   = 0x80_54b0_0000n;
  const VA_GO   = 0x80_54d0_0000n;
  const VA_CS   = 0x80_54f0_0000n;
  const VA_CF   = 0x80_5500_0000n;
  const VA_CD   = 0x80_5510_0000n;
  const VA_COW  = 0x80_5520_0000n;
  const VA_CODE = 0x80_5530_0000n;

  h.mapRange(VA_MS, 4096); h.writeBytes(VA_MS, mqSpec);
  h.mapRange(VA_MD, 65536);
  h.mapRange(VA_MF, 65536, { fragmented: true });
  h.mapRange(VA_MO, 4096);
  h.mapRange(VA_GK, 4096); h.writeBytes(VA_GK, Buffer.concat([gmKey, gmNonce]));
  h.mapRange(VA_GA, 4096); h.writeBytes(VA_GA, gmAd);
  h.mapRange(VA_GP, 65536); h.writeBytes(VA_GP, gmBigPt);
  h.mapRange(VA_GF, 65536, { fragmented: true }); h.writeBytes(VA_GF, gmBigPt);
  h.mapRange(VA_GC, 65536);
  h.mapRange(VA_GO, 65536);
  h.mapRange(VA_CS, 16384); h.writeBytes(VA_CS, new Uint8Array(cgB.buffer));
  h.mapRange(VA_CF, 16384, { fragmented: true }); h.writeBytes(VA_CF, new Uint8Array(cgB.buffer));
  h.mapRange(VA_CD, 16384);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. OASIS MQTT 3.1.1 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const mLen = ex.portable_mqtt311_packet_guestva(VA_MD, 65536, VA_MS, 4, 1);
  ok(mLen > 30000 && mLen <= 65536, `${label} mqtt enc len=${mLen}`);
  const mHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(mHits <= 2 && h.loadU8Calls === 0, `${label} mqtt hits=${mHits} <= 2`);
  h.writeBytes(VA_MF, h.readBytes(VA_MD, mLen));
  ok(ex.portable_mqtt311_packet_guestva(VA_MO, 4, VA_MD, mLen, 0) === 4 &&
     new DataView(h.readBytes(VA_MO, 4).buffer).getUint32(0, true) === 1 + MQ_NP + 120,
    `${label} mqtt validate pkts=${1 + MQ_NP + 120}`);
  ok(ex.portable_mqtt311_packet_guestva(VA_MO, 40, VA_MD, mLen, 2) === 40, `${label} mqtt digest ok`);
  const mOut = Buffer.from(h.readBytes(VA_MO, 40));
  ok(mOut.readBigUInt64LE(0) === BigInt(mqPubExp) && mOut.subarray(8, 40).equals(mqExpDig),
    `${label} mqtt pub sha256 exact`);
  ok(ex.portable_mqtt311_packet_guestva(VA_MO, 40, VA_MF, mLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_MO, 40)).equals(mOut),
    `${label} mqtt fragmented digest exact`);
  for (const [tag, bad] of [["qos3", mqBadQos3], ["zeroPid", mqBadZeroPid], ["rem", mqBadRem]]) {
    h.writeBytes(VA_MO, bad);
    ok(ex.portable_mqtt311_packet_guestva(VA_MD, 4, VA_MO, bad.length, 0) === -2, `${label} mqtt reject ${tag}`);
  }
  ok(ex.portable_mqtt311_packet_guestva(VA_COW, 16384, VA_MS, 4, 1) === -5 &&
     ex.portable_mqtt311_packet_guestva(VA_CODE, 16384, VA_MS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} mqtt COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Gimli-24 official Hash KATs + 64 KiB Gimli-Cipher AEAD */
  const gmEmptyRc = ex.portable_gimli24_aead_guestva(VA_GO, VA_GP, 0, VA_GK, VA_GA, 0, 2);
  const gmEmptyGot = Buffer.from(h.readBytes(VA_GO, 32));
  ok(gmEmptyRc === 0 && gmEmptyGot.equals(gmEmptyExp),
    `${label} gimli-hash "" official kat exact (got=${gmEmptyGot.toString("hex")})`);
  h.writeBytes(VA_GO, gmQuote);
  const gmQuoteRc = ex.portable_gimli24_aead_guestva(VA_GC, VA_GO, gmQuote.length, VA_GK, VA_GA, 0, 2);
  const gmQuoteGot = Buffer.from(h.readBytes(VA_GC, 32));
  ok(gmQuoteRc === 0 && gmQuoteGot.equals(gmQuoteExp),
    `${label} gimli-hash dwarf quote official kat exact (got=${gmQuoteGot.toString("hex")})`);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_gimli24_aead_guestva(VA_GC, VA_GP, gmBigPt.length, VA_GK, VA_GA, gmAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_GC, 65536)).equals(gmFullRef),
    `${label} gimli-cipher 64K seal exact`);
  const gHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(gHits <= 4 && h.loadU8Calls === 0, `${label} gimli hits=${gHits} <= 4 zero slow calls`);
  ok(ex.portable_gimli24_aead_guestva(VA_GO, VA_GC, 65536, VA_GK, VA_GA, gmAd.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_GO, gmBigPt.length)).equals(gmBigPt),
    `${label} gimli-cipher 64K open exact`);
  ok(ex.portable_gimli24_aead_guestva(VA_GC, VA_GF, gmBigPt.length, VA_GK, VA_GA, gmAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_GC, 65536)).equals(gmFullRef),
    `${label} gimli-cipher fragmented 64K seal exact`);
  h.writeBytes(VA_GC + 160n, Uint8Array.from([gmFullRef[160] ^ 0x04]));
  h.writeBytes(VA_GO, Uint8Array.from([0x11, 0x22, 0x33, 0x44]));
  ok(ex.portable_gimli24_aead_guestva(VA_GO, VA_GC, 65536, VA_GK, VA_GA, gmAd.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_GO, 4)).equals(Buffer.from([0x11, 0x22, 0x33, 0x44])),
    `${label} gimli-cipher tamper=-8 zero write`);
  ok(ex.portable_gimli24_aead_guestva(VA_COW, VA_GP, 16368, VA_GK, VA_GA, gmAd.length, 0) === -5 &&
     ex.portable_gimli24_aead_guestva(VA_CODE, VA_GP, 16368, VA_GK, VA_GA, gmAd.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} gimli-cipher COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 4-system batched Conjugate Gradient (CG) solver (N=1024 x 4 lanes) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_cg_solver_f32x4_guestva(VA_CD, VA_CS, CG_N, CG_IT) === 0,
    `${label} cg solver ok`);
  const cHits = Number(ex.kwfex_inline_stats(PS_H));
  const cGot = new Float32Array(h.readBytes(VA_CD, CG_N * 16).buffer);
  let cMaxErr = 0;
  for (let i = 0; i < cgExp.length; i++) {
    const e = Math.abs(cGot[i] - cgExp[i]);
    if (e > cMaxErr) cMaxErr = e;
  }
  ok(cMaxErr <= 1e-4 && cHits <= 2 && h.loadU8Calls === 0,
    `${label} cg maxErr=${cMaxErr.toExponential(2)} hits=${cHits} <= 2`);
  ok(ex.portable_cg_solver_f32x4_guestva(VA_CD, VA_CF, CG_N, CG_IT) === 0 &&
     Buffer.from(h.readBytes(VA_CD, CG_N * 16)).equals(Buffer.from(cGot.buffer)),
    `${label} cg fragmented bit-exact`);
  ok(ex.portable_cg_solver_f32x4_guestva(VA_COW, VA_CS, CG_N, CG_IT) === -5 &&
     ex.portable_cg_solver_f32x4_guestva(VA_CODE, VA_CS, CG_N, CG_IT) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} cg COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, mLen, mHits, gHits, cHits, cMaxErr };
}

const report = {
  schema: "kwfex-z3-mqtt-gimli-cg-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_MQTT311_GIMLI24_CG_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared mqtt(${summary.up64.mLen}B,hits=${summary.up64.mHits}) gimli24_64k(hash=2/2,hits=${summary.up64.gHits}) cg_4sys_16k(err=${summary.up64.cMaxErr.toExponential(2)},hits=${summary.up64.cHits}) imports=12`);

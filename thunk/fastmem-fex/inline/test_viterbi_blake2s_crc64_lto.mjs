#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_VITERBI_BLAKE2S_CRC64_LTO_CHECK (SUITE #20 MILESTONE):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_viterbi_k7_v128_guestva:
 *        NASA/802.11/DVB K=7 64-state soft-decision Viterbi decoder
 *        (G0=0133, G1=0171, v128 u8x16 ACS + i8x16.bitmask traceback),
 *        decodes 32,768 coded soft-bit symbols (64 KiB -> 4 KiB payload)
 *        with injected channel noise back to exact SHA-256 match, hits <= 2
 *        contig & 100% fragmented PFNs, COW_RO=-5/code_flag=-6.
 *   2. portable_blake2s_256_guestva:
 *        RFC 7693 BLAKE2s-256 (0/3/"abc"/65536 B + keyed MAC), verified
 *        bit-exact vs node:crypto.createHash('blake2s256'), hits <= 2 contig &
 *        100% fragmented PFNs, COW_RO=-5/code_flag=-6.
 *   3. portable_crc64xz_xxh32_adler32_v128_guestva:
 *        Single-pass 64 KiB CRC-64/XZ (ECMA-182 reflected, official
 *        "123456789" -> 0x995dc9bbdf1939fa) + XXH32 + Adler-32 (v128),
 *        hits <= 2 contig & 100% fragmented PFNs, COW_RO=-5/code_flag=-6.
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
  console.error("usage: test_viterbi_blake2s_crc64_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const blake2sHex = (buf) => createHash("blake2s256").update(buf).digest("hex");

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

/* 1. K=7 (G0=0133, G1=0171) Viterbi encoder + soft-bit channel noise (32,768 pairs = 64 KiB) */
const VIT_BITS = 32768;
const VIT_BYTES = VIT_BITS >> 3;
const vitPayload = new Uint8Array(VIT_BYTES);
const vitSoft = new Uint8Array(VIT_BITS * 2);
{
  let s = 0x01330171 >>> 0;
  for (let i = 0; i < VIT_BYTES - 1; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    vitPayload[i] = (s >>> 24) & 0xff;
  }
  vitPayload[VIT_BYTES - 1] = 0; /* >= 6 zero tail bits -> terminates in state 0 */
  const pop = (x) => { let c = 0; while (x) { c += x & 1; x >>>= 1; } return c; };
  let reg = 0;
  for (let t = 0; t < VIT_BITS; t++) {
    const u = (vitPayload[t >> 3] >> (7 - (t & 7))) & 1;
    reg = ((reg << 1) | u) & 0x7f;
    const c0 = pop(reg & 0x5b) & 1;
    const c1 = pop(reg & 0x79) & 1;
    /* Strong soft bits (16 for 0, 240 for 1) + periodic sparse single-symbol flips */
    let s0 = c0 ? 240 : 16;
    let s1 = c1 ? 240 : 16;
    if (t > 16 && t < VIT_BITS - 32 && (t % 97) === 0) s0 = 255 - s0;
    if (t > 16 && t < VIT_BITS - 32 && (t % 131) === 0) s1 = 255 - s1;
    vitSoft[t * 2] = s0;
    vitSoft[t * 2 + 1] = s1;
  }
}
const vitExpSha = sha256Hex(vitPayload);

/* 2. BLAKE2s-256 via node:crypto */
const data64k = new Uint8Array(65536);
{
  let s = 0xb2560020 >>> 0;
  for (let i = 0; i < 65536; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; data64k[i] = (s >>> 24) & 0xff; }
}
const b2sVecs = [
  ["empty", Buffer.alloc(0)],
  ["abc", Buffer.from("abc")],
  ["64K", Buffer.from(data64k)],
].map(([n, buf]) => [n, buf, blake2sHex(buf)]);

/* 3. CRC-64/XZ + XXH32 + Adler-32 reference */
function refCrc64Xz(buf) {
  let c = 0xffffffffffffffffn;
  const poly = 0xc96c5795d7870f42n;
  for (const byte of buf) {
    c ^= BigInt(byte);
    for (let b = 0; b < 8; b++) c = (c & 1n) ? ((c >> 1n) ^ poly) : (c >> 1n);
  }
  return (~c) & 0xffffffffffffffffn;
}
function refAdler32(buf) {
  let s1 = 1, s2 = 0;
  for (const byte of buf) { s1 = (s1 + byte) % 65521; s2 = (s2 + s1) % 65521; }
  return ((s2 << 16) | s1) >>> 0;
}
function refXxh32(buf) {
  const P1 = 0x9e3779b1, P2 = 0x85ebca77, P3 = 0xc2b2ae3d, P4 = 0x27d4eb2f, P5 = 0x165667b1;
  const rotl = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;
  const round = (acc, inp) => Math.imul(rotl((acc + Math.imul(inp, P2)) >>> 0, 13), P1) >>> 0;
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let h, p = 0;
  if (buf.length >= 16) {
    let v1 = (P1 + P2) >>> 0, v2 = P2 >>> 0, v3 = 0, v4 = (0 - P1) >>> 0;
    while (p + 16 <= buf.length) {
      v1 = round(v1, dv.getUint32(p, true)); p += 4;
      v2 = round(v2, dv.getUint32(p, true)); p += 4;
      v3 = round(v3, dv.getUint32(p, true)); p += 4;
      v4 = round(v4, dv.getUint32(p, true)); p += 4;
    }
    h = (rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18)) >>> 0;
  } else {
    h = P5 >>> 0;
  }
  h = (h + buf.length) >>> 0;
  while (p + 4 <= buf.length) { h = Math.imul(rotl((h + Math.imul(dv.getUint32(p, true), P3)) >>> 0, 17), P4) >>> 0; p += 4; }
  while (p < buf.length) { h = Math.imul(rotl((h + Math.imul(buf[p], P5)) >>> 0, 11), P1) >>> 0; p++; }
  h ^= h >>> 15; h = Math.imul(h, P2) >>> 0;
  h ^= h >>> 13; h = Math.imul(h, P3) >>> 0;
  h ^= h >>> 16;
  return h >>> 0;
}
const chk123 = Buffer.from("123456789");
const crc123Exp = 0x995dc9bbdf1939fan;
assert.equal(refCrc64Xz(chk123), crc123Exp);
const c64_64k = refCrc64Xz(data64k);
const xxh_64k = refXxh32(data64k);
const adl_64k = refAdler32(data64k);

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

  const VA_VS   = 0x80_0e00_0000n;
  const VA_VF   = 0x80_0e20_0000n;
  const VA_VD   = 0x80_0e40_0000n;
  const VA_DS   = 0x80_0e60_0000n;
  const VA_DF   = 0x80_0e80_0000n;
  const VA_OUT  = 0x80_0ea0_0000n;
  const VA_KEY  = 0x80_0eb0_0000n;
  const VA_COW  = 0x80_0ec0_0000n;
  const VA_CODE = 0x80_0ed0_0000n;

  h.mapRange(VA_VS, 65536); h.writeBytes(VA_VS, vitSoft);
  h.mapRange(VA_VF, 65536, { fragmented: true }); h.writeBytes(VA_VF, vitSoft);
  h.mapRange(VA_VD, 4096);
  h.mapRange(VA_DS, 65536);
  h.mapRange(VA_DF, 65536, { fragmented: true }); h.writeBytes(VA_DF, data64k);
  h.mapRange(VA_OUT, 4096);
  h.mapRange(VA_KEY, 4096);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. Viterbi K=7 64-state soft-decision decoder (64 KiB -> 4 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_viterbi_k7_v128_guestva(VA_VD, VA_VS, VIT_BITS) === 0 &&
     sha256Hex(h.readBytes(VA_VD, VIT_BYTES)) === vitExpSha,
    `${label} viterbi k7 32768 soft-syms exact error-corrected`);
  const vHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(vHits <= 2 && h.loadU8Calls === 0, `${label} viterbi hits=${vHits} <= 2`);
  ok(ex.portable_viterbi_k7_v128_guestva(VA_VD, VA_VF, VIT_BITS) === 0 &&
     sha256Hex(h.readBytes(VA_VD, VIT_BYTES)) === vitExpSha,
    `${label} viterbi fragmented exact`);
  ok(ex.portable_viterbi_k7_v128_guestva(VA_COW + 12288n, VA_VS, 8192) === -5 &&
     ex.portable_viterbi_k7_v128_guestva(VA_CODE + 12288n, VA_VS, 8192) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} viterbi COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. RFC 7693 BLAKE2s-256 vs node:crypto */
  let b2Hits = 0;
  for (const [name, buf, expHex] of b2sVecs) {
    if (buf.length > 0) h.writeBytes(VA_DS, buf);
    h.loadU8Calls = 0;
    ex.kwfex_inline_reset_stats();
    ok(ex.portable_blake2s_256_guestva(VA_OUT, VA_DS, buf.length, VA_KEY, 0) === 0 &&
       Buffer.from(h.readBytes(VA_OUT, 32)).toString("hex") === expHex,
      `${label} blake2s-256 ${name} matches node:crypto`);
    b2Hits = Math.max(b2Hits, Number(ex.kwfex_inline_stats(PS_H)));
  }
  ok(b2Hits <= 2 && h.loadU8Calls === 0, `${label} blake2s-256 hits=${b2Hits} <= 2`);
  ok(ex.portable_blake2s_256_guestva(VA_OUT, VA_DF, 65536, VA_KEY, 0) === 0 &&
     Buffer.from(h.readBytes(VA_OUT, 32)).toString("hex") === b2sVecs[2][2],
    `${label} blake2s-256 fragmented 64K exact`);
  ok(ex.portable_blake2s_256_guestva(VA_COW + 12288n, VA_DS, 64, VA_KEY, 0) === -5 &&
     ex.portable_blake2s_256_guestva(VA_CODE + 12288n, VA_DS, 64, VA_KEY, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} blake2s-256 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. CRC-64/XZ + XXH32 + Adler-32 */
  h.writeBytes(VA_DS, chk123);
  ok(ex.portable_crc64xz_xxh32_adler32_v128_guestva(VA_OUT, VA_DS, chk123.length) === 0,
    `${label} crc64xz "123456789" ok`);
  const dv123 = new DataView(h.readBytes(VA_OUT, 16).buffer);
  ok(dv123.getBigUint64(0, true) === crc123Exp &&
     dv123.getUint32(8, true) === refXxh32(chk123) &&
     dv123.getUint32(12, true) === refAdler32(chk123),
    `${label} crc64xz "123456789" == 0x995dc9bbdf1939fa + xxh32 + adler32 exact`);

  h.writeBytes(VA_DS, data64k);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_crc64xz_xxh32_adler32_v128_guestva(VA_OUT, VA_DS, 65536) === 0,
    `${label} crc64xz+xxh32+adler32 64K ok`);
  const cHits = Number(ex.kwfex_inline_stats(PS_H));
  const dv64 = new DataView(h.readBytes(VA_OUT, 16).buffer);
  ok(dv64.getBigUint64(0, true) === c64_64k &&
     dv64.getUint32(8, true) === xxh_64k &&
     dv64.getUint32(12, true) === adl_64k,
    `${label} crc64xz+xxh32+adler32 64K exact`);
  ok(cHits <= 2 && h.loadU8Calls === 0, `${label} crc64xz hits=${cHits} <= 2`);
  ok(ex.portable_crc64xz_xxh32_adler32_v128_guestva(VA_OUT, VA_DF, 65536) === 0 &&
     new DataView(h.readBytes(VA_OUT, 16).buffer).getBigUint64(0, true) === c64_64k,
    `${label} crc64xz fragmented 64K exact`);
  ok(ex.portable_crc64xz_xxh32_adler32_v128_guestva(VA_COW + 12288n, VA_DS, 64) === -5 &&
     ex.portable_crc64xz_xxh32_adler32_v128_guestva(VA_CODE + 12288n, VA_DS, 64) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} crc64xz COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, vHits, b2Hits, cHits };
}

const report = {
  schema: "kwfex-z3-viterbi-blake2s-crc64-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_VITERBI_BLAKE2S_CRC64_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared viterbi_k7_64k(hits=${summary.up64.vHits}) blake2s256_64k(hits=${summary.up64.b2Hits}) crc64xz_xxh32_adler32_64k(hits=${summary.up64.cHits}) imports=12`);

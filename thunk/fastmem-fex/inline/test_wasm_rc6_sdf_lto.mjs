#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_WASMBIN_RC6_SDFRAYMARCH_LTO_CHECK (SUITE #43):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_wasm_bin_inspector_guestva:
 *        Real WebAssembly binary (.wasm) 250-function module builder (~49 KiB,
 *        directly validated by V8 WebAssembly.validate()!), strict section /
 *        ULEB128 validator (rejects bad magic/out-of-order/trunc w/ -2), and
 *        code-section SHA-256 digest + func count (hits <= 2, COW_RO=-5 / -6).
 *   2. portable_rc6_128_ctr_guestva:
 *        Official Rivest RC6-32/20/16 KAT (key=0123..6778, pt=0213..e0f1 ->
 *        524e192f4715c6231f51f6367ea43f18) + 64 KiB CTR + CMAC-128 AEAD vs JS
 *        ref + tamper=-8 zero dst write, hits <= 4 zero slow calls, -5 / -6.
 *   3. portable_sdf_raymarch_f32x4_guestva:
 *        128x128 (64 KiB f32) 16-step SDF sphere-tracing raymarcher (sphere +
 *        box + plane CSG union) in pure 4-px f32x4 SIMD, maxErr <= 1e-4 vs JS
 *        Math.fround ref, zero extract_lane/replace_lane, hits <= 2, -5 / -6.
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
  console.error("usage: test_wasm_rc6_sdf_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. WebAssembly binary (.wasm) fixture (250 valid funcs) */
const W_FUNCS = 250;
const wSpec = Buffer.alloc(4); wSpec.writeUInt32LE(W_FUNCS, 0);
const wBadMagic = Buffer.from([0x00, 0x61, 0x73, 0x6e, 0x01, 0x00, 0x00, 0x00]);
const wBadOrder = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 3, 1, 0, 1, 1, 0]);
const wBadLeb = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 1, 0x80]);

/* 2. Official RC6-32/20/16 KAT + JS reference */
const rc6KeyKat = hex("0123456789abcdef0112233445566778");
const rc6PtKat  = hex("02132435465768798a9bacbdcedfe0f1");
const rc6CtKat  = hex("524e192f4715c6231f51f6367ea43f18");
const rotl32 = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;
function rc6Expand(keyBuf) {
  const l = new Uint32Array(4);
  for (let i = 0; i < 4; i++) l[i] = keyBuf.readUInt32LE(i * 4);
  const s = new Uint32Array(44);
  s[0] = 0xb7e15163;
  for (let i = 1; i < 44; i++) s[i] = (s[i - 1] + 0x9e3779b9) >>> 0;
  let a = 0, b = 0, i = 0, j = 0;
  for (let k = 0; k < 132; k++) {
    a = s[i] = rotl32((s[i] + a + b) >>> 0, 3);
    b = l[j] = rotl32((l[j] + a + b) >>> 0, (a + b) & 31);
    i = (i + 1) % 44; j = (j + 1) & 3;
  }
  return s;
}
function rc6Enc(s, blk) {
  let a = blk.readUInt32LE(0), b = (blk.readUInt32LE(4) + s[0]) >>> 0;
  let c = blk.readUInt32LE(8), d = (blk.readUInt32LE(12) + s[1]) >>> 0;
  for (let r = 1; r <= 20; r++) {
    const t = rotl32(Math.imul(b, (2 * b + 1) >>> 0) >>> 0, 5);
    const u = rotl32(Math.imul(d, (2 * d + 1) >>> 0) >>> 0, 5);
    a = (rotl32((a ^ t) >>> 0, u & 31) + s[2 * r]) >>> 0;
    c = (rotl32((c ^ u) >>> 0, t & 31) + s[2 * r + 1]) >>> 0;
    [a, b, c, d] = [b, c, d, a];
  }
  a = (a + s[42]) >>> 0; c = (c + s[43]) >>> 0;
  const out = Buffer.alloc(16);
  out.writeUInt32LE(a, 0); out.writeUInt32LE(b, 4); out.writeUInt32LE(c, 8); out.writeUInt32LE(d, 12);
  return out;
}
function cmacDbl(inp) {
  const out = Buffer.alloc(16);
  let carry = 0;
  for (let i = 15; i >= 0; i--) { const b = inp[i]; out[i] = ((b << 1) | carry) & 0xff; carry = (b >>> 7) & 1; }
  if (inp[0] & 0x80) out[15] ^= 0x87;
  return out;
}
const rc6Key = hex("0f1e2d3c4b5a69788796a5b4c3d2e1f0");
const rc6Nonce = hex("a1b2c3d4e5f60718293a4b5c6d7e8f00");
const rc6Ad = Buffer.from("RC6-128-CTR-CMAC-AD", "ascii");
const rc6BigPt = Buffer.alloc(65520);
{
  let s = 0x8c600043 >>> 0;
  for (let i = 0; i < rc6BigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; rc6BigPt[i] = (s >>> 24) & 0xff; }
}
const rc6S = rc6Expand(rc6Key);
const rc6CtRef = Buffer.alloc(rc6BigPt.length);
{
  const nlo = rc6Nonce.readBigUInt64LE(0), nhi = rc6Nonce.readBigUInt64LE(8);
  const cb = Buffer.alloc(16);
  for (let bo = 0, ctr = 0n; bo < rc6BigPt.length; bo += 16, ctr++) {
    cb.writeBigUInt64LE((nlo + ctr) & 0xffffffffffffffffn, 0); cb.writeBigUInt64LE(nhi, 8);
    const ks = rc6Enc(rc6S, cb);
    const take = Math.min(16, rc6BigPt.length - bo);
    for (let i = 0; i < take; i++) rc6CtRef[bo + i] = rc6BigPt[bo + i] ^ ks[i];
  }
  const L = rc6Enc(rc6S, Buffer.alloc(16));
  const K1 = cmacDbl(L), K2 = cmacDbl(K1);
  const hdr = Buffer.alloc(16);
  hdr.writeBigUInt64LE(BigInt(rc6Ad.length), 0); hdr.writeBigUInt64LE(BigInt(rc6CtRef.length), 8);
  const msg = Buffer.concat([hdr, rc6Ad, rc6CtRef]);
  const acc = Buffer.alloc(16);
  const full = Math.floor((msg.length - 1) / 16);
  for (let i = 0; i < full; i++) { for (let j = 0; j < 16; j++) acc[j] ^= msg[i * 16 + j]; rc6Enc(rc6S, acc).copy(acc); }
  const rem = msg.length - full * 16;
  const last = Buffer.alloc(16); msg.subarray(full * 16).copy(last);
  if (rem === 16) { for (let j = 0; j < 16; j++) acc[j] ^= last[j] ^ K1[j]; }
  else { last[rem] = 0x80; for (let j = 0; j < 16; j++) acc[j] ^= last[j] ^ K2[j]; }
  var rc6TagRef = rc6Enc(rc6S, acc);
}
const rc6FullRef = Buffer.concat([rc6CtRef, rc6TagRef]);

/* 3. 128x128 16-step SDF sphere-tracing raymarcher (64 KiB f32) */
const SD_W = 128, SD_H = 128;
const sdIn = new Float32Array(SD_W * SD_H);
{
  let s = 0x5df00043 >>> 0;
  for (let i = 0; i < sdIn.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; sdIn[i] = Math.fround(((s >>> 16) & 0xff) / 255.0); }
}
function sdfScene(px, py, pz) {
  const sy = py - 0.6;
  const ds = Math.sqrt(px * px + sy * sy + pz * pz) - 1.0;
  const qx = Math.abs(px - 1.5) - 0.6, qy = Math.abs(py - 0.3) - 0.6, qz = Math.abs(pz - 0.5) - 0.6;
  const mx = Math.max(qx, 0), my = Math.max(qy, 0), mz = Math.max(qz, 0);
  const db = Math.sqrt(mx * mx + my * my + mz * mz) + Math.min(Math.max(qx, qy, qz), 0);
  const dp = py + 0.5;
  return Math.min(ds, db, dp);
}
const sdExp = new Float32Array(SD_W * SD_H);
for (let y = 0; y < SD_H; y++) {
  const rdy0 = (64 - y) / 64.0;
  for (let x = 0; x < SD_W; x++) {
    const rdx0 = (x - 64) / 64.0, rdz0 = 1.5;
    const invl = 1.0 / Math.sqrt(rdx0 * rdx0 + rdy0 * rdy0 + rdz0 * rdz0);
    const rdx = rdx0 * invl, rdy = rdy0 * invl, rdz = rdz0 * invl;
    let t = Math.max(sdIn[y * SD_W + x] * 0.05, 0);
    for (let st = 0; st < 16; st++) {
      const d = sdfScene(rdx * t, 0.5 + rdy * t, -4.0 + rdz * t);
      t = Math.min(t + Math.max(d, 0), 20.0);
    }
    sdExp[y * SD_W + x] = Math.fround(t);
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

  const VA_WS   = 0x80_4c00_0000n;
  const VA_WD   = 0x80_4c10_0000n;
  const VA_WF   = 0x80_4c30_0000n;
  const VA_WO   = 0x80_4c50_0000n;
  const VA_RK   = 0x80_4c60_0000n;
  const VA_RA   = 0x80_4c61_0000n;
  const VA_RP   = 0x80_4c70_0000n;
  const VA_RF   = 0x80_4c90_0000n;
  const VA_RC   = 0x80_4cb0_0000n;
  const VA_RO   = 0x80_4cd0_0000n;
  const VA_SS   = 0x80_4cf0_0000n;
  const VA_SF   = 0x80_4d10_0000n;
  const VA_SD   = 0x80_4d30_0000n;
  const VA_COW  = 0x80_4d50_0000n;
  const VA_CODE = 0x80_4d60_0000n;

  h.mapRange(VA_WS, 4096); h.writeBytes(VA_WS, wSpec);
  h.mapRange(VA_WD, 65536);
  h.mapRange(VA_WF, 65536, { fragmented: true });
  h.mapRange(VA_WO, 4096);
  h.mapRange(VA_RK, 4096);
  h.mapRange(VA_RA, 4096); h.writeBytes(VA_RA, rc6Ad);
  h.mapRange(VA_RP, 65536); h.writeBytes(VA_RP, rc6BigPt);
  h.mapRange(VA_RF, 65536, { fragmented: true }); h.writeBytes(VA_RF, rc6BigPt);
  h.mapRange(VA_RC, 65536);
  h.mapRange(VA_RO, 65536);
  h.mapRange(VA_SS, 65536); h.writeBytes(VA_SS, new Uint8Array(sdIn.buffer));
  h.mapRange(VA_SF, 65536, { fragmented: true }); h.writeBytes(VA_SF, new Uint8Array(sdIn.buffer));
  h.mapRange(VA_SD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. WebAssembly binary (.wasm) module builder + validator + V8 validate() */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const wLen = ex.portable_wasm_bin_inspector_guestva(VA_WD, 65536, VA_WS, 4, 1);
  ok(wLen > 45000 && wLen <= 65536, `${label} wasm bin enc len=${wLen}`);
  const wHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(wHits <= 2 && h.loadU8Calls === 0, `${label} wasm bin hits=${wHits} <= 2`);
  const wBytes = Buffer.from(h.readBytes(VA_WD, wLen));
  ok(WebAssembly.validate(wBytes), `${label} V8 WebAssembly.validate(generated 250-func module) === true`);
  h.writeBytes(VA_WF, wBytes);
  ok(ex.portable_wasm_bin_inspector_guestva(VA_WO, 4, VA_WD, wLen, 0) === 4 &&
     new DataView(h.readBytes(VA_WO, 4).buffer).getUint32(0, true) === W_FUNCS,
    `${label} wasm bin validate funcs=${W_FUNCS}`);
  ok(ex.portable_wasm_bin_inspector_guestva(VA_WO, 40, VA_WD, wLen, 2) === 40, `${label} wasm bin digest ok`);
  const wOut = Buffer.from(h.readBytes(VA_WO, 40));
  ok(ex.portable_wasm_bin_inspector_guestva(VA_WO, 40, VA_WF, wLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_WO, 40)).equals(wOut),
    `${label} wasm bin fragmented digest exact`);
  for (const [tag, bad] of [["magic", wBadMagic], ["order", wBadOrder], ["leb", wBadLeb]]) {
    h.writeBytes(VA_WO, bad);
    ok(ex.portable_wasm_bin_inspector_guestva(VA_WD, 4, VA_WO, bad.length, 0) === -2, `${label} wasm bin reject ${tag}`);
  }
  ok(ex.portable_wasm_bin_inspector_guestva(VA_COW, 16384, VA_WS, 4, 1) === -5 &&
     ex.portable_wasm_bin_inspector_guestva(VA_CODE, 16384, VA_WS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} wasm bin COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. RC6-32/20/16 official KAT + 64 KiB CTR+CMAC AEAD */
  h.writeBytes(VA_RK, rc6KeyKat);
  h.writeBytes(VA_RO, rc6PtKat);
  ok(ex.portable_rc6_128_ctr_guestva(VA_RC, VA_RO, 16, VA_RK, VA_RA, 0, 2) === 0 &&
     Buffer.from(h.readBytes(VA_RC, 16)).equals(rc6CtKat),
    `${label} rc6-32/20/16 official kat exact`);
  h.writeBytes(VA_RK, Buffer.concat([rc6Key, rc6Nonce]));
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_rc6_128_ctr_guestva(VA_RC, VA_RP, rc6BigPt.length, VA_RK, VA_RA, rc6Ad.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_RC, 65536)).equals(rc6FullRef),
    `${label} rc6-128 ctr+cmac 64K seal exact`);
  const rHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(rHits <= 4 && h.loadU8Calls === 0, `${label} rc6 hits=${rHits} <= 4 zero slow calls`);
  ok(ex.portable_rc6_128_ctr_guestva(VA_RO, VA_RC, 65536, VA_RK, VA_RA, rc6Ad.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_RO, rc6BigPt.length)).equals(rc6BigPt),
    `${label} rc6-128 ctr+cmac 64K open exact`);
  ok(ex.portable_rc6_128_ctr_guestva(VA_RC, VA_RF, rc6BigPt.length, VA_RK, VA_RA, rc6Ad.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_RC, 65536)).equals(rc6FullRef),
    `${label} rc6-128 fragmented 64K seal exact`);
  h.writeBytes(VA_RC + 42n, Uint8Array.from([rc6FullRef[42] ^ 0x40]));
  h.writeBytes(VA_RO, Uint8Array.from([0xfe, 0xed, 0xfa, 0xce]));
  ok(ex.portable_rc6_128_ctr_guestva(VA_RO, VA_RC, 65536, VA_RK, VA_RA, rc6Ad.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_RO, 4)).equals(Buffer.from([0xfe, 0xed, 0xfa, 0xce])),
    `${label} rc6-128 tamper=-8 zero write`);
  ok(ex.portable_rc6_128_ctr_guestva(VA_COW, VA_RP, 16368, VA_RK, VA_RA, rc6Ad.length, 0) === -5 &&
     ex.portable_rc6_128_ctr_guestva(VA_CODE, VA_RP, 16368, VA_RK, VA_RA, rc6Ad.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} rc6-128 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 128x128 16-step SDF sphere-tracing raymarcher (64 KiB f32x4) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sdf_raymarch_f32x4_guestva(VA_SD, VA_SS, SD_W, SD_H) === 0,
    `${label} sdf raymarch 64K ok`);
  const sHits = Number(ex.kwfex_inline_stats(PS_H));
  const sGot = new Float32Array(h.readBytes(VA_SD, SD_W * SD_H * 4).buffer);
  let sMaxErr = 0;
  for (let i = 0; i < sdExp.length; i++) {
    const e = Math.abs(sGot[i] - sdExp[i]);
    if (e > sMaxErr) sMaxErr = e;
  }
  ok(sMaxErr <= 1e-4 && sHits <= 2 && h.loadU8Calls === 0,
    `${label} sdf maxErr=${sMaxErr.toExponential(2)} hits=${sHits} <= 2`);
  ok(ex.portable_sdf_raymarch_f32x4_guestva(VA_SD, VA_SF, SD_W, SD_H) === 0 &&
     Buffer.from(h.readBytes(VA_SD, SD_W * SD_H * 4)).equals(Buffer.from(sGot.buffer)),
    `${label} sdf fragmented bit-exact`);
  ok(ex.portable_sdf_raymarch_f32x4_guestva(VA_COW, VA_SS, SD_W, 32) === -5 &&
     ex.portable_sdf_raymarch_f32x4_guestva(VA_CODE, VA_SS, SD_W, 32) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} sdf COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, wLen, wHits, rHits, sHits, sMaxErr };
}

const report = {
  schema: "kwfex-z3-wasm-rc6-sdf-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_WASMBIN_RC6_SDFRAYMARCH_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared wasm_bin(${summary.up64.wLen}B,v8_ok=true,hits=${summary.up64.wHits}) rc6_cmac_64k(kat=1/1,hits=${summary.up64.rHits}) sdf_64k(err=${summary.up64.sMaxErr.toExponential(2)},hits=${summary.up64.sHits}) imports=12`);

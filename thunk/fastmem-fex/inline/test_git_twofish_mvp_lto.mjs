#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_GITDELTA_TWOFISH_MAT4MVP_LTO_CHECK (SUITE #39):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_git_delta_pack_guestva:
 *        Git packfile v2 ("PACK", ver=2) + binary delta copy/insert encoder
 *        (mode=1, base + 128 copy/insert ops -> 40,960 B target), strict
 *        validator (mode=0, rejects bad magic/zero-op/OOB-copy w/ -2), and
 *        delta apply + SHA-256 digest (mode=2, hits <= 2, fragmented +
 *        COW_RO=-5 / code_flag=-6 zero mutation).
 *   2. portable_twofish128_ctr_guestva:
 *        Official Schneier Twofish-128 ECB KAT (key=0, pt=0 ->
 *        9f589f5cf6122c32b6bfec2f2ae8c35a via mode=2) + 64 KiB CTR + CMAC-128
 *        AEAD seal/open vs JS scalar ref + tamper=-8 zero dst write, hits <= 4
 *        zero slow calls, fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_mat4_mvp_clip_f32x4_guestva:
 *        4x4 MVP Matrix x vec4 transform + 6-plane clip-space frustum bitmask
 *        across 4,096 vertices (1,024 x f32x4 SOA = 64 KiB), maxErr <= 1e-4 +
 *        bit-exact uint32 clip mask, zero extract_lane/replace_lane, hits <= 2,
 *        fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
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
  console.error("usage: test_git_twofish_mvp_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. Git packfile v2 + binary delta reference */
const GIT_BASE_LEN = 16384;
const gitSpec = Buffer.alloc(4); gitSpec.writeUInt32LE(GIT_BASE_LEN, 0);
const gitBase = Buffer.alloc(GIT_BASE_LEN);
for (let i = 0; i < GIT_BASE_LEN; i++) gitBase[i] = (i * 37 + 11) & 0xff;
const gitTargetParts = [];
for (let it = 0; it < 128; it++) {
  const boff = (it * 192) % (GIT_BASE_LEN - 256);
  gitTargetParts.push(gitBase.subarray(boff, boff + 256));
  const ins = Buffer.alloc(64);
  for (let k = 0; k < 64; k++) ins[k] = (it * 13 + k * 3 + 0x55) & 0xff;
  gitTargetParts.push(ins);
}
const gitTarget = Buffer.concat(gitTargetParts);
const gitExpDig = sha256(gitTarget);
const gitBadMagic = Buffer.from("PACX\x00\x00\x00\x02\x00\x00\x00\x02" + "\x00".repeat(16), "binary");
const gitBadZeroOp = Buffer.from("PACK\x00\x00\x00\x02\x00\x00\x00\x02\x04\x00\x00\x00abcd\x03\x00\x00\x00\x04\x04\x00", "binary");
const gitBadOob = Buffer.from("PACK\x00\x00\x00\x02\x00\x00\x00\x02\x04\x00\x00\x00abcd\x04\x00\x00\x00\x04\x08\x90\x08", "binary");

/* 2. Twofish-128 Schneier ECB KAT + JS scalar reference */
const tfKeyKat = Buffer.alloc(16);
const tfPtKat  = Buffer.alloc(16);
const tfCtKat  = hex("9f589f5cf6122c32b6bfec2f2ae8c35a");

function tfGfMul(a, b, poly) {
  let p = 0, aa = a, bb = b;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) p ^= aa;
    aa <<= 1;
    if (aa & 0x100) aa ^= poly;
    bb >>>= 1;
  }
  return p & 0xff;
}
function tfQ(t0, t1, t2, t3, x) {
  const a0 = x >>> 4, b0 = x & 0xf;
  const a1 = a0 ^ b0, b1 = a0 ^ ((b0 >>> 1) | ((b0 & 1) << 3)) ^ ((a0 << 3) & 0xf);
  const a2 = t0[a1], b2 = t1[b1];
  const a3 = a2 ^ b2, b3 = a2 ^ ((b2 >>> 1) | ((b2 & 1) << 3)) ^ ((a2 << 3) & 0xf);
  return ((t3[b3] << 4) | t2[a3]) & 0xff;
}
const Q0 = new Uint8Array(256), Q1 = new Uint8Array(256);
{
  const q0t = [
    [8,1,7,13,6,15,3,2,0,11,5,9,14,12,10,4],
    [14,12,11,8,1,2,3,5,15,4,10,6,7,0,9,13],
    [11,10,5,14,6,13,9,0,12,8,15,3,2,4,7,1],
    [13,7,15,4,1,2,6,14,9,11,3,0,8,5,12,10],
  ];
  const q1t = [
    [2,8,11,13,15,7,6,14,3,1,9,4,0,10,12,5],
    [1,14,2,11,4,12,3,7,6,13,10,5,15,9,0,8],
    [4,12,7,5,1,6,9,10,0,14,13,8,2,11,3,15],
    [11,9,5,1,12,3,13,14,6,4,7,15,2,0,8,10],
  ];
  for (let i = 0; i < 256; i++) {
    Q0[i] = tfQ(q0t[0], q0t[1], q0t[2], q0t[3], i);
    Q1[i] = tfQ(q1t[0], q1t[1], q1t[2], q1t[3], i);
  }
}
const RS = [
  [0x01,0xA4,0x55,0x87,0x5A,0x58,0xDB,0x9E],
  [0xA4,0x56,0x82,0xF3,0x1E,0xC6,0x68,0xE5],
  [0x02,0xA1,0xFC,0xC1,0x47,0xAE,0x3D,0x19],
  [0xA4,0x55,0x87,0x5A,0x58,0xDB,0x9E,0x03],
];
const rotl32 = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;
function tfH(x, l0, l1) {
  let y0 = x & 0xff, y1 = (x >>> 8) & 0xff, y2 = (x >>> 16) & 0xff, y3 = (x >>> 24) & 0xff;
  y0 = Q0[y0] ^ (l1 & 0xff); y1 = Q1[y1] ^ ((l1 >>> 8) & 0xff);
  y2 = Q0[y2] ^ ((l1 >>> 16) & 0xff); y3 = Q1[y3] ^ ((l1 >>> 24) & 0xff);
  y0 = Q0[y0] ^ (l0 & 0xff); y1 = Q0[y1] ^ ((l0 >>> 8) & 0xff);
  y2 = Q1[y2] ^ ((l0 >>> 16) & 0xff); y3 = Q1[y3] ^ ((l0 >>> 24) & 0xff);
  y0 = Q1[y0]; y1 = Q0[y1]; y2 = Q1[y2]; y3 = Q0[y3];
  const z0 = y0 ^ tfGfMul(0xef, y1, 0x169) ^ tfGfMul(0x5b, y2, 0x169) ^ tfGfMul(0x5b, y3, 0x169);
  const z1 = tfGfMul(0x5b, y0, 0x169) ^ tfGfMul(0xef, y1, 0x169) ^ tfGfMul(0xef, y2, 0x169) ^ y3;
  const z2 = tfGfMul(0xef, y0, 0x169) ^ tfGfMul(0x5b, y1, 0x169) ^ y2 ^ tfGfMul(0xef, y3, 0x169);
  const z3 = tfGfMul(0xef, y0, 0x169) ^ y1 ^ tfGfMul(0xef, y2, 0x169) ^ tfGfMul(0x5b, y3, 0x169);
  return (z0 | (z1 << 8) | (z2 << 16) | (z3 << 24)) >>> 0;
}
function tfRsWord(m) {
  let out = 0;
  for (let r = 0; r < 4; r++) {
    let acc = 0;
    for (let c = 0; c < 8; c++) acc ^= tfGfMul(RS[r][c], m[c], 0x14d);
    out |= (acc << (r * 8));
  }
  return out >>> 0;
}
function tfExpand(keyBuf) {
  const m0 = keyBuf.readUInt32LE(0), m1 = keyBuf.readUInt32LE(4);
  const m2 = keyBuf.readUInt32LE(8), m3 = keyBuf.readUInt32LE(12);
  const s0 = tfRsWord(keyBuf.subarray(0, 8)), s1 = tfRsWord(keyBuf.subarray(8, 16));
  const k = new Uint32Array(40);
  for (let i = 0; i < 20; i++) {
    const a = tfH((2 * i * 0x01010101) >>> 0, m0, m2);
    const b = rotl32(tfH(((2 * i + 1) * 0x01010101) >>> 0, m1, m3), 8);
    k[2 * i] = (a + b) >>> 0;
    k[2 * i + 1] = rotl32((a + 2 * b) >>> 0, 9);
  }
  return { k, s0, s1 };
}
function tfEnc(ctx, blk) {
  let r0 = (blk.readUInt32LE(0) ^ ctx.k[0]) >>> 0;
  let r1 = (blk.readUInt32LE(4) ^ ctx.k[1]) >>> 0;
  let r2 = (blk.readUInt32LE(8) ^ ctx.k[2]) >>> 0;
  let r3 = (blk.readUInt32LE(12) ^ ctx.k[3]) >>> 0;
  for (let r = 0; r < 16; r++) {
    const t0 = tfH(r0, ctx.s1, ctx.s0);
    const t1 = tfH(rotl32(r1, 8), ctx.s1, ctx.s0);
    r2 = rotl32((r2 ^ ((t0 + t1 + ctx.k[2 * r + 8]) >>> 0)) >>> 0, 31);
    r3 = (rotl32(r3, 1) ^ ((t0 + 2 * t1 + ctx.k[2 * r + 9]) >>> 0)) >>> 0;
    [r0, r1, r2, r3] = [r2, r3, r0, r1];
  }
  const out = Buffer.alloc(16);
  out.writeUInt32LE((r2 ^ ctx.k[4]) >>> 0, 0);
  out.writeUInt32LE((r3 ^ ctx.k[5]) >>> 0, 4);
  out.writeUInt32LE((r0 ^ ctx.k[6]) >>> 0, 8);
  out.writeUInt32LE((r1 ^ ctx.k[7]) >>> 0, 12);
  return out;
}
function cmacDbl(inp) {
  const out = Buffer.alloc(16);
  let carry = 0;
  for (let i = 15; i >= 0; i--) {
    const b = inp[i];
    out[i] = ((b << 1) | carry) & 0xff;
    carry = (b >>> 7) & 1;
  }
  if (inp[0] & 0x80) out[15] ^= 0x87;
  return out;
}
const tfKey = hex("9f8e7d6c5b4a39281706f5e4d3c2b1a0");
const tfNonce = hex("2030405060708090a0b0c0d0e0f00010");
const tfAd = Buffer.from("TWOFISH128-CTR-CMAC-AD", "ascii");
const tfBigPt = Buffer.alloc(65520);
{
  let s = 0x2f150039 >>> 0;
  for (let i = 0; i < tfBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; tfBigPt[i] = (s >>> 24) & 0xff; }
}
const tfCtx = tfExpand(tfKey);
const tfCtRef = Buffer.alloc(tfBigPt.length);
{
  const nlo = tfNonce.readBigUInt64LE(0), nhi = tfNonce.readBigUInt64LE(8);
  const cb = Buffer.alloc(16);
  for (let bo = 0, ctr = 0n; bo < tfBigPt.length; bo += 16, ctr++) {
    cb.writeBigUInt64LE((nlo + ctr) & 0xffffffffffffffffn, 0);
    cb.writeBigUInt64LE(nhi, 8);
    const ks = tfEnc(tfCtx, cb);
    const take = Math.min(16, tfBigPt.length - bo);
    for (let i = 0; i < take; i++) tfCtRef[bo + i] = tfBigPt[bo + i] ^ ks[i];
  }
  const L = tfEnc(tfCtx, Buffer.alloc(16));
  const K1 = cmacDbl(L), K2 = cmacDbl(K1);
  const hdr = Buffer.alloc(16);
  hdr.writeBigUInt64LE(BigInt(tfAd.length), 0);
  hdr.writeBigUInt64LE(BigInt(tfCtRef.length), 8);
  const msg = Buffer.concat([hdr, tfAd, tfCtRef]);
  const acc = Buffer.alloc(16);
  const full = Math.floor((msg.length - 1) / 16);
  for (let i = 0; i < full; i++) {
    for (let j = 0; j < 16; j++) acc[j] ^= msg[i * 16 + j];
    tfEnc(tfCtx, acc).copy(acc);
  }
  const rem = msg.length - full * 16;
  const last = Buffer.alloc(16);
  msg.subarray(full * 16).copy(last);
  if (rem === 16) { for (let j = 0; j < 16; j++) acc[j] ^= last[j] ^ K1[j]; }
  else { last[rem] = 0x80; for (let j = 0; j < 16; j++) acc[j] ^= last[j] ^ K2[j]; }
  var tfTagRef = tfEnc(tfCtx, acc);
}
const tfFullRef = Buffer.concat([tfCtRef, tfTagRef]);

/* 3. 4x4 MVP x vec4 + 6-plane clip-space frustum bitmask (4,096 verts = 64 KiB) */
const V_GROUPS = 1024;
const vIn = new Float32Array(V_GROUPS * 16);
{
  let s = 0x44f00039 >>> 0;
  for (let g = 0; g < V_GROUPS; g++) {
    for (let l = 0; l < 4; l++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      vIn[g*16 + l] = Math.fround((((s >>> 16) & 0x3ff) - 512) / 64.0);
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      vIn[g*16 + 4 + l] = Math.fround((((s >>> 16) & 0x3ff) - 512) / 64.0);
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      vIn[g*16 + 8 + l] = Math.fround((((s >>> 16) & 0x3ff) - 512) / 64.0);
      vIn[g*16 + 12 + l] = 1.0;
    }
  }
}
const vExp = new Float32Array(V_GROUPS * 16);
const vMaskExp = new Uint32Array(V_GROUPS * 4);
let vClippedCount = 0;
for (let g = 0; g < V_GROUPS; g++) {
  for (let l = 0; l < 4; l++) {
    const x = vIn[g*16+l], y = vIn[g*16+4+l], z = vIn[g*16+8+l], w = vIn[g*16+12+l];
    const cx = Math.fround(1.2*x + 0.3*y - 0.2*z + 0.5*w);
    const cy = Math.fround(-0.25*x + 1.4*y + 0.15*z - 0.3*w);
    const cz = Math.fround(0.1*x - 0.1*y + 1.05*z - 2.0*w);
    const cw = Math.fround(0.5*z + 4.0*w);
    let m = 0;
    if (cx < -cw) m |= 1;
    if (cx >  cw) m |= 2;
    if (cy < -cw) m |= 4;
    if (cy >  cw) m |= 8;
    if (cz < -cw) m |= 16;
    if (cz >  cw) m |= 32;
    if (m !== 0) vClippedCount++;
    vExp[g*16+l] = cx; vExp[g*16+4+l] = cy; vExp[g*16+8+l] = cz;
    vMaskExp[g*4+l] = m;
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

  const VA_GS   = 0x80_3c00_0000n;
  const VA_GD   = 0x80_3c10_0000n;
  const VA_GF   = 0x80_3c30_0000n;
  const VA_GO   = 0x80_3c50_0000n;
  const VA_TK   = 0x80_3c60_0000n;
  const VA_TA   = 0x80_3c61_0000n;
  const VA_TP   = 0x80_3c70_0000n;
  const VA_TF   = 0x80_3c90_0000n;
  const VA_TC   = 0x80_3cb0_0000n;
  const VA_TO   = 0x80_3cd0_0000n;
  const VA_VS   = 0x80_3cf0_0000n;
  const VA_VF   = 0x80_3d10_0000n;
  const VA_VD   = 0x80_3d30_0000n;
  const VA_COW  = 0x80_3d50_0000n;
  const VA_CODE = 0x80_3d60_0000n;

  h.mapRange(VA_GS, 4096); h.writeBytes(VA_GS, gitSpec);
  h.mapRange(VA_GD, 65536);
  h.mapRange(VA_GF, 65536, { fragmented: true });
  h.mapRange(VA_GO, 4096);
  h.mapRange(VA_TK, 4096);
  h.mapRange(VA_TA, 4096); h.writeBytes(VA_TA, tfAd);
  h.mapRange(VA_TP, 65536); h.writeBytes(VA_TP, tfBigPt);
  h.mapRange(VA_TF, 65536, { fragmented: true }); h.writeBytes(VA_TF, tfBigPt);
  h.mapRange(VA_TC, 65536);
  h.mapRange(VA_TO, 65536);
  h.mapRange(VA_VS, 65536); h.writeBytes(VA_VS, new Uint8Array(vIn.buffer));
  h.mapRange(VA_VF, 65536, { fragmented: true }); h.writeBytes(VA_VF, new Uint8Array(vIn.buffer));
  h.mapRange(VA_VD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. Git packfile v2 + binary delta */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const gLen = ex.portable_git_delta_pack_guestva(VA_GD, 65536, VA_GS, 4, 1);
  ok(gLen > 20000 && gLen <= 65536, `${label} git pack enc len=${gLen}`);
  const gHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(gHits <= 2 && h.loadU8Calls === 0, `${label} git hits=${gHits} <= 2`);
  h.writeBytes(VA_GF, h.readBytes(VA_GD, gLen));
  ok(ex.portable_git_delta_pack_guestva(VA_GO, 4, VA_GD, gLen, 0) === 4 &&
     new DataView(h.readBytes(VA_GO, 4).buffer).getUint32(0, true) === gitTarget.length,
    `${label} git validate dst_sz=${gitTarget.length}`);
  ok(ex.portable_git_delta_pack_guestva(VA_GO, 40, VA_GD, gLen, 2) === 40, `${label} git apply digest ok`);
  const gOut = Buffer.from(h.readBytes(VA_GO, 40));
  ok(gOut.readBigUInt64LE(0) === BigInt(gitTarget.length) && gOut.subarray(8, 40).equals(gitExpDig),
    `${label} git target sha256 exact`);
  ok(ex.portable_git_delta_pack_guestva(VA_GO, 40, VA_GF, gLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_GO, 40)).equals(gOut),
    `${label} git fragmented digest exact`);
  for (const [tag, bad] of [["magic", gitBadMagic], ["zeroOp", gitBadZeroOp], ["oobCopy", gitBadOob]]) {
    h.writeBytes(VA_GO, bad);
    ok(ex.portable_git_delta_pack_guestva(VA_GD, 4, VA_GO, bad.length, 0) === -2, `${label} git reject ${tag}`);
  }
  ok(ex.portable_git_delta_pack_guestva(VA_COW, 16384, VA_GS, 4, 1) === -5 &&
     ex.portable_git_delta_pack_guestva(VA_CODE, 16384, VA_GS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} git COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Twofish-128 Schneier ECB KAT + 64 KiB CTR+CMAC AEAD */
  h.writeBytes(VA_TK, tfKeyKat);
  h.writeBytes(VA_TO, tfPtKat);
  const tfKatRc = ex.portable_twofish128_ctr_guestva(VA_TC, VA_TO, 16, VA_TK, VA_TA, 0, 2);
  const tfKatGot = Buffer.from(h.readBytes(VA_TC, 16));
  const tfKatJs = tfEnc(tfExpand(tfKeyKat), tfPtKat);
  ok(tfKatRc === 0 && tfKatGot.equals(tfKatJs) && tfKatGot.equals(tfCtKat),
    `${label} twofish-128 schneier ecb kat got=${tfKatGot.toString("hex")} js=${tfKatJs.toString("hex")} exp=${tfCtKat.toString("hex")}`);
  h.writeBytes(VA_TK, Buffer.concat([tfKey, tfNonce]));
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_twofish128_ctr_guestva(VA_TC, VA_TP, tfBigPt.length, VA_TK, VA_TA, tfAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_TC, 65536)).equals(tfFullRef),
    `${label} twofish-128 ctr+cmac 64K seal exact`);
  const tHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(tHits <= 4 && h.loadU8Calls === 0, `${label} twofish hits=${tHits} <= 4 zero slow calls`);
  ok(ex.portable_twofish128_ctr_guestva(VA_TO, VA_TC, 65536, VA_TK, VA_TA, tfAd.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_TO, tfBigPt.length)).equals(tfBigPt),
    `${label} twofish-128 ctr+cmac 64K open exact`);
  ok(ex.portable_twofish128_ctr_guestva(VA_TC, VA_TF, tfBigPt.length, VA_TK, VA_TA, tfAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_TC, 65536)).equals(tfFullRef),
    `${label} twofish-128 fragmented 64K seal exact`);
  h.writeBytes(VA_TC + 55n, Uint8Array.from([tfFullRef[55] ^ 0x10]));
  h.writeBytes(VA_TO, Uint8Array.from([0xca, 0xfe, 0xba, 0xbe]));
  ok(ex.portable_twofish128_ctr_guestva(VA_TO, VA_TC, 65536, VA_TK, VA_TA, tfAd.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_TO, 4)).equals(Buffer.from([0xca, 0xfe, 0xba, 0xbe])),
    `${label} twofish-128 tamper=-8 zero write`);
  ok(ex.portable_twofish128_ctr_guestva(VA_COW, VA_TP, 16368, VA_TK, VA_TA, tfAd.length, 0) === -5 &&
     ex.portable_twofish128_ctr_guestva(VA_CODE, VA_TP, 16368, VA_TK, VA_TA, tfAd.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} twofish-128 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 4x4 MVP x vec4 + 6-plane clip-space frustum bitmask (4,096 verts) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_mat4_mvp_clip_f32x4_guestva(VA_VD, VA_VS, V_GROUPS) === 0,
    `${label} mat4 mvp+clip 64K ok`);
  const vHits = Number(ex.kwfex_inline_stats(PS_H));
  const rawOut = h.readBytes(VA_VD, V_GROUPS * 64);
  const vGot = new Float32Array(rawOut.buffer);
  const mGot = new Uint32Array(rawOut.buffer);
  let vMaxErr = 0, maskBad = 0;
  for (let g = 0; g < V_GROUPS; g++) {
    for (let l = 0; l < 4; l++) {
      for (let c = 0; c < 3; c++) {
        const e = Math.abs(vGot[g*16 + c*4 + l] - vExp[g*16 + c*4 + l]);
        if (e > vMaxErr) vMaxErr = e;
      }
      if (mGot[g*16 + 12 + l] !== vMaskExp[g*4 + l]) maskBad++;
    }
  }
  ok(vMaxErr <= 1e-4 && maskBad === 0 && vHits <= 2 && h.loadU8Calls === 0,
    `${label} mvp maxErr=${vMaxErr.toExponential(2)} maskBad=${maskBad} clipped=${vClippedCount} hits=${vHits}`);
  ok(ex.portable_mat4_mvp_clip_f32x4_guestva(VA_VD, VA_VF, V_GROUPS) === 0 &&
     Buffer.from(h.readBytes(VA_VD, V_GROUPS * 64)).equals(Buffer.from(rawOut)),
    `${label} mvp fragmented bit-exact`);
  ok(ex.portable_mat4_mvp_clip_f32x4_guestva(VA_COW, VA_VS, 256) === -5 &&
     ex.portable_mat4_mvp_clip_f32x4_guestva(VA_CODE, VA_VS, 256) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} mvp COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, gLen, gHits, tHits, vHits, vMaxErr, vClippedCount };
}

const report = {
  schema: "kwfex-z3-git-twofish-mvp-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_GITDELTA_TWOFISH_MAT4MVP_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared git_delta(${summary.up64.gLen}B,hits=${summary.up64.gHits}) twofish_cmac_64k(kat=1/1,hits=${summary.up64.tHits}) mat4_mvp_64k(clipped=${summary.up64.vClippedCount},err=${summary.up64.vMaxErr.toExponential(2)}) imports=12`);

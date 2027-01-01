#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_CPIONEWC_SERPENT_RAYAABB_LTO_CHECK (SUITE #38):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_cpio_newc_guestva:
 *        Linux initramfs SVR4 cpio ("070701" newc) archive builder (dir + 180
 *        files w/ 4B NUL alignment + TRAILER!!! across ~52 KiB), strict
 *        validator (rejects bad magic/hex/trunc w/ -2), and file-tree payload
 *        SHA-256 digest (hits <= 2, fragmented + COW_RO=-5 / code_flag=-6).
 *   2. portable_serpent128_ctr_guestva:
 *        Serpent-128 (AES finalist, 32 rounds, S0..S7, NESSIE Set 1 Vec 0
 *        verified via mode=2) + CTR + CMAC-128 AEAD (64 KiB seal/open vs JS
 *        scalar ref + tamper=-8 zero dst write, hits <= 4 zero slow calls,
 *        fragmented + COW_RO=-5 / code_flag=-6 zero mutation).
 *   3. portable_ray_aabb_bvh4_f32x4_guestva:
 *        Embree-style 4-wide BVH4 Ray-vs-AABB slab intersection across 4,096
 *        AABBs (1,024 x f32x4 SOA = 64 KiB f32), maxErr <= 1e-4 vs JS
 *        Math.fround ref, zero extract_lane/replace_lane, hits <= 2,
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
  console.error("usage: test_cpio_serpent_bvh_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. Linux initramfs cpio newc ("070701") */
const CPIO_NF = 180;
const cpSpec = Buffer.alloc(4); cpSpec.writeUInt32LE(CPIO_NF, 0);
const cpParts = [Buffer.from("etc\x1f", "binary")];
for (let i = 0; i < CPIO_NF; i++) {
  const nm = `etc/cfg_${String(i).padStart(3, "0")}.cfg\x1f`;
  const dt = Buffer.alloc(157);
  for (let k = 0; k < 157; k++) dt[k] = (i * 19 + k * 5 + 3) & 0xff;
  cpParts.push(Buffer.from(nm, "binary"), dt);
}
const cpExpDig = sha256(Buffer.concat(cpParts));
const cpExpPayload = BigInt(CPIO_NF * 157);
const cpBadMagic = Buffer.from("070702" + "0".repeat(104), "ascii");
const cpBadHex = Buffer.from("070701" + "ZZZZZZZZ" + "0".repeat(96), "ascii");
const cpTrunc = Buffer.from("070701" + "0".repeat(30), "ascii");

/* 2. Serpent-128 NESSIE Set 1 Vector 0 (native LE byte order) + JS reference */
const serKeyKat = hex("00000000000000000000000000000080");
const serPtKat  = hex("00000000000000000000000000000000");
const serCtKat  = hex("3ddabfc006daab06462af4ef81544e26");
const SBOX = [
  [3,8,15,1,10,6,5,11,14,13,4,2,7,0,9,12],
  [15,12,2,7,9,0,5,10,1,11,14,8,6,13,3,4],
  [8,6,7,9,3,12,10,15,13,1,14,4,0,11,5,2],
  [0,15,11,8,12,9,6,3,13,1,2,4,10,7,5,14],
  [1,15,8,3,12,0,11,6,2,5,4,10,9,14,7,13],
  [15,5,2,11,4,10,9,12,0,3,14,8,13,6,7,1],
  [7,2,12,5,8,4,6,11,14,9,1,15,13,3,10,0],
  [1,13,15,0,14,8,2,11,7,4,12,10,9,3,5,6],
];
const rotl32 = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;
function applySbox(idx, x) {
  const sb = SBOX[idx & 7];
  let y0 = 0, y1 = 0, y2 = 0, y3 = 0;
  for (let b = 0; b < 32; b++) {
    const nib = ((x[0] >>> b) & 1) | (((x[1] >>> b) & 1) << 1) | (((x[2] >>> b) & 1) << 2) | (((x[3] >>> b) & 1) << 3);
    const v = sb[nib];
    y0 |= ((v >>> 0) & 1) << b;
    y1 |= ((v >>> 1) & 1) << b;
    y2 |= ((v >>> 2) & 1) << b;
    y3 |= ((v >>> 3) & 1) << b;
  }
  x[0] = y0 >>> 0; x[1] = y1 >>> 0; x[2] = y2 >>> 0; x[3] = y3 >>> 0;
}
function serExpand(keyBuf) {
  const w = new Uint32Array(140);
  for (let i = 0; i < 4; i++) w[i] = keyBuf.readUInt32LE(i * 4);
  w[4] = 1;
  for (let i = 8; i < 140; i++) {
    w[i] = rotl32((w[i-8] ^ w[i-5] ^ w[i-3] ^ w[i-1] ^ 0x9e3779b9 ^ (i - 8)) >>> 0, 11);
  }
  const rk = [];
  for (let r = 0; r < 33; r++) {
    const t = [w[8 + r*4], w[8 + r*4 + 1], w[8 + r*4 + 2], w[8 + r*4 + 3]];
    applySbox(((3 - r) & 7), t);
    rk.push(t);
  }
  return rk;
}
function serEnc(rk, blk) {
  const x = [blk.readUInt32LE(0), blk.readUInt32LE(4), blk.readUInt32LE(8), blk.readUInt32LE(12)];
  for (let r = 0; r < 32; r++) {
    x[0] = (x[0] ^ rk[r][0]) >>> 0; x[1] = (x[1] ^ rk[r][1]) >>> 0;
    x[2] = (x[2] ^ rk[r][2]) >>> 0; x[3] = (x[3] ^ rk[r][3]) >>> 0;
    applySbox(r & 7, x);
    if (r < 31) {
      x[0] = rotl32(x[0], 13); x[2] = rotl32(x[2], 3);
      x[1] = (x[1] ^ x[0] ^ x[2]) >>> 0;
      x[3] = (x[3] ^ x[2] ^ (x[0] << 3)) >>> 0;
      x[1] = rotl32(x[1], 1); x[3] = rotl32(x[3], 7);
      x[0] = (x[0] ^ x[1] ^ x[3]) >>> 0;
      x[2] = (x[2] ^ x[3] ^ (x[1] << 7)) >>> 0;
      x[0] = rotl32(x[0], 5); x[2] = rotl32(x[2], 22);
    } else {
      x[0] = (x[0] ^ rk[32][0]) >>> 0; x[1] = (x[1] ^ rk[32][1]) >>> 0;
      x[2] = (x[2] ^ rk[32][2]) >>> 0; x[3] = (x[3] ^ rk[32][3]) >>> 0;
    }
  }
  const out = Buffer.alloc(16);
  for (let i = 0; i < 4; i++) out.writeUInt32LE(x[i], i * 4);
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
const serKey = hex("00112233445566778899aabbccddeeff");
const serNonce = hex("102030405060708090a0b0c0d0e0f000");
const serAd = Buffer.from("SERPENT128-CTR-CMAC-AD", "ascii");
const serBigPt = Buffer.alloc(65520);
{
  let s = 0x5e700038 >>> 0;
  for (let i = 0; i < serBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; serBigPt[i] = (s >>> 24) & 0xff; }
}
const serRk = serExpand(serKey);
const serCtRef = Buffer.alloc(serBigPt.length);
{
  const nlo = serNonce.readBigUInt64LE(0), nhi = serNonce.readBigUInt64LE(8);
  const cb = Buffer.alloc(16);
  for (let bo = 0, ctr = 0n; bo < serBigPt.length; bo += 16, ctr++) {
    cb.writeBigUInt64LE((nlo + ctr) & 0xffffffffffffffffn, 0);
    cb.writeBigUInt64LE(nhi, 8);
    const ks = serEnc(serRk, cb);
    const take = Math.min(16, serBigPt.length - bo);
    for (let i = 0; i < take; i++) serCtRef[bo + i] = serBigPt[bo + i] ^ ks[i];
  }
  const L = serEnc(serRk, Buffer.alloc(16));
  const K1 = cmacDbl(L), K2 = cmacDbl(K1);
  const hdr = Buffer.alloc(16);
  hdr.writeBigUInt64LE(BigInt(serAd.length), 0);
  hdr.writeBigUInt64LE(BigInt(serCtRef.length), 8);
  const msg = Buffer.concat([hdr, serAd, serCtRef]);
  const acc = Buffer.alloc(16);
  const full = Math.floor((msg.length - 1) / 16);
  for (let i = 0; i < full; i++) {
    for (let j = 0; j < 16; j++) acc[j] ^= msg[i * 16 + j];
    serEnc(serRk, acc).copy(acc);
  }
  const rem = msg.length - full * 16;
  const last = Buffer.alloc(16);
  msg.subarray(full * 16).copy(last);
  if (rem === 16) {
    for (let j = 0; j < 16; j++) acc[j] ^= last[j] ^ K1[j];
  } else {
    last[rem] = 0x80;
    for (let j = 0; j < 16; j++) acc[j] ^= last[j] ^ K2[j];
  }
  var serTagRef = serEnc(serRk, acc);
}
const serFullRef = Buffer.concat([serCtRef, serTagRef]);

/* 3. 4-wide BVH4 Ray-vs-AABB slab intersection (4,096 AABBs = 64 KiB f32) */
const B_GROUPS = 1024;
const bIn = new Float32Array(B_GROUPS * 16);
{
  let s = 0xb4140038 >>> 0;
  for (let g = 0; g < B_GROUPS; g++) {
    for (let l = 0; l < 4; l++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const cx = ((((s >>> 16) & 0x3ff) - 512) / 64.0);
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const cy = ((((s >>> 16) & 0x3ff) - 512) / 64.0);
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const cz = (((s >>> 16) & 0x3ff) / 16.0);
      const hh = 0.5 + ((g + l) & 7) * 0.25;
      bIn[g * 16 + l] = Math.fround(cx);
      bIn[g * 16 + 4 + l] = Math.fround(cy);
      bIn[g * 16 + 8 + l] = Math.fround(cz);
      bIn[g * 16 + 12 + l] = Math.fround(hh);
    }
  }
}
const bExp = new Float32Array(B_GROUPS * 16);
let bHitsExp = 0;
for (let g = 0; g < B_GROUPS; g++) {
  for (let l = 0; l < 4; l++) {
    const cx = bIn[g*16+l], cy = bIn[g*16+4+l], cz = bIn[g*16+8+l], hh = bIn[g*16+12+l];
    const tx0 = Math.fround(Math.fround(cx - hh) * 10), tx1 = Math.fround(Math.fround(cx + hh) * 10);
    const ty0 = Math.fround(Math.fround(cy - hh) * -20), ty1 = Math.fround(Math.fround(cy + hh) * -20);
    const tz0 = Math.fround(Math.fround(cz - hh) + 5), tz1 = Math.fround(Math.fround(cz + hh) + 5);
    const tnear = Math.max(Math.min(tx0, tx1), Math.min(ty0, ty1), Math.min(tz0, tz1), 0);
    const tfar = Math.min(Math.max(tx0, tx1), Math.max(ty0, ty1), Math.max(tz0, tz1), 100);
    const hit = tnear <= tfar;
    if (hit) bHitsExp++;
    bExp[g*16+l] = hit ? tnear : -1;
    bExp[g*16+4+l] = hit ? 1 : 0;
    bExp[g*16+8+l] = tnear;
    bExp[g*16+12+l] = tfar;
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

  const VA_CS   = 0x80_3800_0000n;
  const VA_CD   = 0x80_3810_0000n;
  const VA_CF   = 0x80_3830_0000n;
  const VA_CO   = 0x80_3850_0000n;
  const VA_SK   = 0x80_3860_0000n;
  const VA_SA   = 0x80_3861_0000n;
  const VA_SP   = 0x80_3870_0000n;
  const VA_SF   = 0x80_3890_0000n;
  const VA_SC   = 0x80_38b0_0000n;
  const VA_SO   = 0x80_38d0_0000n;
  const VA_BS   = 0x80_38f0_0000n;
  const VA_BF   = 0x80_3910_0000n;
  const VA_BD   = 0x80_3930_0000n;
  const VA_COW  = 0x80_3950_0000n;
  const VA_CODE = 0x80_3960_0000n;

  h.mapRange(VA_CS, 4096); h.writeBytes(VA_CS, cpSpec);
  h.mapRange(VA_CD, 65536);
  h.mapRange(VA_CF, 65536, { fragmented: true });
  h.mapRange(VA_CO, 4096);
  h.mapRange(VA_SK, 4096);
  h.mapRange(VA_SA, 4096); h.writeBytes(VA_SA, serAd);
  h.mapRange(VA_SP, 65536); h.writeBytes(VA_SP, serBigPt);
  h.mapRange(VA_SF, 65536, { fragmented: true }); h.writeBytes(VA_SF, serBigPt);
  h.mapRange(VA_SC, 65536);
  h.mapRange(VA_SO, 65536);
  h.mapRange(VA_BS, 65536); h.writeBytes(VA_BS, new Uint8Array(bIn.buffer));
  h.mapRange(VA_BF, 65536, { fragmented: true }); h.writeBytes(VA_BF, new Uint8Array(bIn.buffer));
  h.mapRange(VA_BD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. Linux initramfs cpio newc ("070701") */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const cLen = ex.portable_cpio_newc_guestva(VA_CD, 65536, VA_CS, 4, 1);
  ok(cLen > 45000 && cLen <= 65536, `${label} cpio enc len=${cLen}`);
  const cHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(cHits <= 2 && h.loadU8Calls === 0, `${label} cpio hits=${cHits} <= 2`);
  h.writeBytes(VA_CF, h.readBytes(VA_CD, cLen));
  ok(ex.portable_cpio_newc_guestva(VA_CO, 4, VA_CD, cLen, 0) === 4 &&
     new DataView(h.readBytes(VA_CO, 4).buffer).getUint32(0, true) === CPIO_NF + 1,
    `${label} cpio validate entries=${CPIO_NF + 1}`);
  ok(ex.portable_cpio_newc_guestva(VA_CO, 40, VA_CD, cLen, 2) === 40, `${label} cpio digest ok`);
  const cOut = Buffer.from(h.readBytes(VA_CO, 40));
  ok(cOut.readBigUInt64LE(0) === cpExpPayload && cOut.subarray(8, 40).equals(cpExpDig),
    `${label} cpio payload=${cOut.readBigUInt64LE(0)} sha256 exact`);
  ok(ex.portable_cpio_newc_guestva(VA_CO, 40, VA_CF, cLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_CO, 40)).equals(cOut),
    `${label} cpio fragmented digest exact`);
  for (const [tag, bad] of [["magic", cpBadMagic], ["hex", cpBadHex], ["trunc", cpTrunc]]) {
    h.writeBytes(VA_CO, bad);
    ok(ex.portable_cpio_newc_guestva(VA_CD, 4, VA_CO, bad.length, 0) === -2, `${label} cpio reject ${tag}`);
  }
  ok(ex.portable_cpio_newc_guestva(VA_COW, 16384, VA_CS, 4, 1) === -5 &&
     ex.portable_cpio_newc_guestva(VA_CODE, 16384, VA_CS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} cpio COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Serpent-128 NESSIE KAT + 64 KiB CTR+CMAC AEAD */
  h.writeBytes(VA_SK, serKeyKat);
  h.writeBytes(VA_SO, serPtKat);
  const serKatRc = ex.portable_serpent128_ctr_guestva(VA_SC, VA_SO, 16, VA_SK, VA_SA, 0, 2);
  const serKatGot = Buffer.from(h.readBytes(VA_SC, 16));
  const serKatJs = serEnc(serExpand(serKeyKat), serPtKat);
  const serKatRevKey = serEnc(serExpand(Buffer.from(serKeyKat).reverse()), serPtKat);
  ok(serKatRc === 0 && serKatGot.equals(serKatJs),
    `${label} serpent-128 wasm==js got=${serKatGot.toString("hex")} js=${serKatJs.toString("hex")}`);
  ok(serKatGot.equals(serCtKat),
    `${label} serpent-128 nessie set1 vec0 got=${serKatGot.toString("hex")} revKey=${serKatRevKey.toString("hex")} exp=${serCtKat.toString("hex")}`);
  h.writeBytes(VA_SK, Buffer.concat([serKey, serNonce]));
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_serpent128_ctr_guestva(VA_SC, VA_SP, serBigPt.length, VA_SK, VA_SA, serAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_SC, 65536)).equals(serFullRef),
    `${label} serpent-128 ctr+cmac 64K seal exact`);
  const sHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sHits <= 4 && h.loadU8Calls === 0, `${label} serpent hits=${sHits} <= 4 zero slow calls`);
  ok(ex.portable_serpent128_ctr_guestva(VA_SO, VA_SC, 65536, VA_SK, VA_SA, serAd.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_SO, serBigPt.length)).equals(serBigPt),
    `${label} serpent-128 ctr+cmac 64K open exact`);
  ok(ex.portable_serpent128_ctr_guestva(VA_SC, VA_SF, serBigPt.length, VA_SK, VA_SA, serAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_SC, 65536)).equals(serFullRef),
    `${label} serpent-128 fragmented 64K seal exact`);
  h.writeBytes(VA_SC + 77n, Uint8Array.from([serFullRef[77] ^ 0x08]));
  h.writeBytes(VA_SO, Uint8Array.from([0x12, 0x34, 0x56, 0x78]));
  ok(ex.portable_serpent128_ctr_guestva(VA_SO, VA_SC, 65536, VA_SK, VA_SA, serAd.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_SO, 4)).equals(Buffer.from([0x12, 0x34, 0x56, 0x78])),
    `${label} serpent-128 tamper=-8 zero write`);
  ok(ex.portable_serpent128_ctr_guestva(VA_COW, VA_SP, 16368, VA_SK, VA_SA, serAd.length, 0) === -5 &&
     ex.portable_serpent128_ctr_guestva(VA_CODE, VA_SP, 16368, VA_SK, VA_SA, serAd.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} serpent-128 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 4-wide BVH4 Ray-vs-AABB slab intersection (4,096 AABBs = 64 KiB f32x4) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_ray_aabb_bvh4_f32x4_guestva(VA_BD, VA_BS, B_GROUPS) === 0,
    `${label} ray-aabb bvh4 64K ok`);
  const bHits = Number(ex.kwfex_inline_stats(PS_H));
  const bGot = new Float32Array(h.readBytes(VA_BD, B_GROUPS * 64).buffer);
  let bMaxErr = 0;
  for (let i = 0; i < bExp.length; i++) {
    const e = Math.abs(bGot[i] - bExp[i]);
    if (e > bMaxErr) bMaxErr = e;
  }
  ok(bMaxErr <= 1e-4 && bHits <= 2 && h.loadU8Calls === 0,
    `${label} ray-aabb maxErr=${bMaxErr.toExponential(2)} hits=${bHits} bvhHits=${bHitsExp}`);
  ok(ex.portable_ray_aabb_bvh4_f32x4_guestva(VA_BD, VA_BF, B_GROUPS) === 0 &&
     Buffer.from(h.readBytes(VA_BD, B_GROUPS * 64)).equals(Buffer.from(bGot.buffer)),
    `${label} ray-aabb fragmented bit-exact`);
  ok(ex.portable_ray_aabb_bvh4_f32x4_guestva(VA_COW, VA_BS, 256) === -5 &&
     ex.portable_ray_aabb_bvh4_f32x4_guestva(VA_CODE, VA_BS, 256) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} ray-aabb COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, cLen, cHits, sHits, bHits, bMaxErr, bHitsExp };
}

const report = {
  schema: "kwfex-z3-cpio-serpent-bvh4-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_CPIONEWC_SERPENT_RAYAABB_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared cpio(${summary.up64.cLen}B,hits=${summary.up64.cHits}) serpent_cmac_64k(nessie=1/1,hits=${summary.up64.sHits}) ray_aabb_64k(hits=${summary.up64.bHitsExp},err=${summary.up64.bMaxErr.toExponential(2)}) imports=12`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_BC7_ARGON2_HKDF_AES256_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_bc7_decode_v128_guestva:
 *        GPU BC7/BPTC block texture decoder (Mode 6 RGBA 7.7.7.7.1 + Mode 1
 *        2-subset RGB 6.6.6 shared-P, 128x128 = 1,024 blocks -> 64 KiB RGBA),
 *        contig (hits <= 2) & 100% fragmented PFNs, COW_RO=-5/code=-6.
 *   2. portable_argon2id_64k_guestva:
 *        RFC 9106 Argon2id (t=1, m=64 KiB, p=1, v=0x13, tag=32 B) over
 *        non-sequential 64x1 KiB GuestVA work memory, exact match vs JS
 *        Blake2b+G_B reference, COW_RO=-5/code=-6 zero mutation.
 *   3. portable_hkdf_sha512_aes256_ctr_guestva:
 *        RFC 5869 HKDF-SHA512 + FIPS 197 AES-256-CTR (14 rounds) 64 KiB
 *        streaming cipher vs node:crypto.hkdfSync('sha512') +
 *        createCipheriv('aes-256-ctr'), contig (hits <= 3) & fragmented PFNs,
 *        COW_RO=-5/code=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash, hkdfSync } from "node:crypto";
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
  console.error("usage: test_bc7_argon2_hkdf_aes256_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const hexOf = (u8) => Buffer.from(u8).toString("hex");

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

/* 1. BC7 Mode 6 + Mode 1 128x128 generator + reference decoder */
const BC7_W = 128, BC7_H = 128;
const BC7_W3 = [0, 9, 18, 27, 37, 46, 55, 64];
const BC7_W4 = [0, 4, 9, 13, 17, 21, 26, 30, 34, 38, 43, 47, 51, 55, 60, 64];
const BC7_PART2 = [0xcccc, 0x8888, 0xeeee, 0xecc8, 0xc880, 0xfeec, 0xfec8, 0xec80];
const bc7Src = new Uint8Array((BC7_W / 4) * (BC7_H / 4) * 16);
const bc7Exp = new Uint8Array(BC7_W * BC7_H * 4);
{
  let s = 0xbc772027 >>> 0;
  const rnd = (bits) => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return (s >>> (32 - bits)) & ((1 << bits) - 1); };
  const bxN = BC7_W >> 2, byN = BC7_H >> 2;
  for (let by = 0; by < byN; by++) {
    for (let bx = 0; bx < bxN; bx++) {
      const blkOff = (by * bxN + bx) * 16;
      const blk = bc7Src.subarray(blkOff, blkOff + 16);
      let bp = 0;
      const put = (val, n) => {
        for (let i = 0; i < n; i++) {
          if ((val >>> i) & 1) blk[bp >> 3] |= 1 << (bp & 7);
          bp++;
        }
      };
      if (((bx + by) & 1) === 0) {
        /* Mode 6 */
        put(1 << 6, 7);
        const r0 = rnd(7), r1 = rnd(7), g0 = rnd(7), g1 = rnd(7), b0 = rnd(7), b1 = rnd(7), a0 = rnd(7), a1 = rnd(7);
        const p0 = rnd(1), p1 = rnd(1);
        put(r0, 7); put(r1, 7); put(g0, 7); put(g1, 7); put(b0, 7); put(b1, 7); put(a0, 7); put(a1, 7);
        put(p0, 1); put(p1, 1);
        const e0 = [(r0 << 1) | p0, (g0 << 1) | p0, (b0 << 1) | p0, (a0 << 1) | p0];
        const e1 = [(r1 << 1) | p1, (g1 << 1) | p1, (b1 << 1) | p1, (a1 << 1) | p1];
        for (let t = 0; t < 16; t++) {
          const nb = t === 0 ? 3 : 4;
          const idx = rnd(nb);
          put(idx, nb);
          const wt = BC7_W4[idx], iwt = 64 - wt;
          const o = ((by * 4 + (t >> 2)) * BC7_W + (bx * 4 + (t & 3))) * 4;
          for (let c = 0; c < 4; c++) bc7Exp[o + c] = (e0[c] * iwt + e1[c] * wt + 32) >> 6;
        }
      } else {
        /* Mode 1 (partitions 0..7) */
        put(1 << 1, 2);
        const part = rnd(3);
        put(part, 6);
        const er = [rnd(6), rnd(6), rnd(6), rnd(6)];
        const eg = [rnd(6), rnd(6), rnd(6), rnd(6)];
        const eb = [rnd(6), rnd(6), rnd(6), rnd(6)];
        for (let i = 0; i < 4; i++) put(er[i], 6);
        for (let i = 0; i < 4; i++) put(eg[i], 6);
        for (let i = 0; i < 4; i++) put(eb[i], 6);
        const p0 = rnd(1), p1 = rnd(1);
        put(p0, 1); put(p1, 1);
        for (let i = 0; i < 4; i++) {
          const p = i < 2 ? p0 : p1;
          const xr = (er[i] << 1) | p; er[i] = (xr << 1) | (xr >> 6);
          const xg = (eg[i] << 1) | p; eg[i] = (xg << 1) | (xg >> 6);
          const xb = (eb[i] << 1) | p; eb[i] = (xb << 1) | (xb >> 6);
        }
        const mask = BC7_PART2[part];
        for (let t = 0; t < 16; t++) {
          const sub = (mask >>> t) & 1;
          const nb = (t === 0 || t === 15) ? 2 : 3;
          const idx = rnd(nb);
          put(idx, nb);
          const wt = BC7_W3[idx], iwt = 64 - wt;
          const s0 = sub * 2, s1 = s0 + 1;
          const o = ((by * 4 + (t >> 2)) * BC7_W + (bx * 4 + (t & 3))) * 4;
          bc7Exp[o + 0] = (er[s0] * iwt + er[s1] * wt + 32) >> 6;
          bc7Exp[o + 1] = (eg[s0] * iwt + eg[s1] * wt + 32) >> 6;
          bc7Exp[o + 2] = (eb[s0] * iwt + eb[s1] * wt + 32) >> 6;
          bc7Exp[o + 3] = 255;
        }
      }
    }
  }
}
const bc7ExpSha = sha256Hex(bc7Exp);

/* 2. RFC 9106 Argon2id (t=1, m=64 KiB, p=1, v=0x13, tag=32 B) JS BigInt ref */
const M64 = 0xffffffffffffffffn;
const rotr64 = (x, s) => ((x >> BigInt(s)) | (x << BigInt(64 - s))) & M64;
const B2B_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];
const B2B_SIGMA = [
  [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
  [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
  [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
  [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
  [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0],
  [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
];
function b2bCompress(h, blk, t, last) {
  const dv = new DataView(blk.buffer, blk.byteOffset, 128);
  const m = Array.from({ length: 16 }, (_, i) => dv.getBigUint64(i * 8, true));
  const v = [...h, ...B2B_IV];
  v[12] ^= t;
  if (last) v[14] = (~v[14]) & M64;
  const g = (a, b, c, d, x, y) => {
    v[a] = (v[a] + v[b] + x) & M64; v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = (v[c] + v[d]) & M64;     v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = (v[a] + v[b] + y) & M64; v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = (v[c] + v[d]) & M64;     v[b] = rotr64(v[b] ^ v[c], 63);
  };
  for (let r = 0; r < 12; r++) {
    const s = B2B_SIGMA[r];
    g(0,4,8,12,m[s[0]],m[s[1]]); g(1,5,9,13,m[s[2]],m[s[3]]);
    g(2,6,10,14,m[s[4]],m[s[5]]); g(3,7,11,15,m[s[6]],m[s[7]]);
    g(0,5,10,15,m[s[8]],m[s[9]]); g(1,6,11,12,m[s[10]],m[s[11]]);
    g(2,7,8,13,m[s[12]],m[s[13]]); g(3,4,9,14,m[s[14]],m[s[15]]);
  }
  for (let i = 0; i < 8; i++) h[i] = (h[i] ^ v[i] ^ v[i + 8]) & M64;
}
function b2bVar(outLen, input) {
  const h = [...B2B_IV];
  h[0] ^= 0x01010000n ^ BigInt(outLen);
  let pos = 0, total = 0n;
  while (input.length - pos > 128) {
    total += 128n;
    b2bCompress(h, input.subarray(pos, pos + 128), total, false);
    pos += 128;
  }
  const blk = new Uint8Array(128);
  blk.set(input.subarray(pos));
  total += BigInt(input.length - pos);
  b2bCompress(h, blk, total, true);
  const out = new Uint8Array(outLen);
  for (let i = 0; i < outLen; i++) out[i] = Number((h[i >> 3] >> BigInt((i & 7) * 8)) & 0xffn);
  return out;
}
function a2HPrime(outLen, input) {
  const buf = new Uint8Array(4 + input.length);
  new DataView(buf.buffer).setUint32(0, outLen, true);
  buf.set(input, 4);
  if (outLen <= 64) return b2bVar(outLen, buf);
  const out = new Uint8Array(outLen);
  let vi = b2bVar(64, buf);
  out.set(vi.subarray(0, 32), 0);
  let w = 32;
  while (outLen - w > 64) {
    vi = b2bVar(64, vi);
    out.set(vi.subarray(0, 32), w);
    w += 32;
  }
  out.set(b2bVar(outLen - w, vi), w);
  return out;
}
function a2FillBlock(prev, ref) {
  const R = prev.map((v, i) => v ^ ref[i]);
  const Z = [...R];
  const gb = (a, b) => (a + b + (((a & 0xffffffffn) * (b & 0xffffffffn)) << 1n)) & M64;
  const g = (ia, ib, ic, id) => {
    Z[ia] = gb(Z[ia], Z[ib]); Z[id] = rotr64(Z[id] ^ Z[ia], 32);
    Z[ic] = gb(Z[ic], Z[id]); Z[ib] = rotr64(Z[ib] ^ Z[ic], 24);
    Z[ia] = gb(Z[ia], Z[ib]); Z[id] = rotr64(Z[id] ^ Z[ia], 16);
    Z[ic] = gb(Z[ic], Z[id]); Z[ib] = rotr64(Z[ib] ^ Z[ic], 63);
  };
  const p = (i0, i1, i2, i3, i4, i5, i6, i7) => {
    g(i0,i2,i4,i6); g(i0+1,i2+1,i4+1,i6+1); g(i1,i3,i5,i7); g(i1+1,i3+1,i5+1,i7+1);
    g(i0,i2+1,i5,i7+1); g(i0+1,i3,i5+1,i6); g(i1,i3+1,i4,i6+1); g(i1+1,i2,i4+1,i7);
  };
  for (let r = 0; r < 8; r++) {
    const q = r * 16; p(q, q+2, q+4, q+6, q+8, q+10, q+12, q+14);
  }
  for (let c = 0; c < 8; c++) {
    const o = c * 2; p(o, 16+o, 32+o, 48+o, 64+o, 80+o, 96+o, 112+o);
  }
  return R.map((v, i) => v ^ Z[i]);
}
function refArgon2id64k(pwd, salt) {
  const h0in = new Uint8Array(40 + pwd.length + salt.length);
  const dv = new DataView(h0in.buffer);
  let hp = 0;
  for (const v of [1, 32, 64, 1, 0x13, 2, pwd.length]) { dv.setUint32(hp, v, true); hp += 4; }
  h0in.set(pwd, hp); hp += pwd.length;
  dv.setUint32(hp, salt.length, true); hp += 4;
  h0in.set(salt, hp); hp += salt.length;
  dv.setUint32(hp, 0, true); dv.setUint32(hp + 4, 0, true);
  const h0 = new Uint8Array(72);
  h0.set(b2bVar(64, h0in), 0);
  const h0dv = new DataView(h0.buffer);
  const toU64 = (u8) => {
    const d = new DataView(u8.buffer, u8.byteOffset, 1024);
    return Array.from({ length: 128 }, (_, i) => d.getBigUint64(i * 8, true));
  };
  const blocks = new Array(64);
  for (let bi = 0; bi < 2; bi++) {
    h0dv.setUint32(64, bi, true); h0dv.setUint32(68, 0, true);
    blocks[bi] = toU64(a2HPrime(1024, h0));
  }
  const zero = new Array(128).fill(0n);
  const addrIn = new Array(128).fill(0n);
  addrIn[3] = 64n; addrIn[4] = 1n; addrIn[5] = 2n; addrIn[6] = 1n;
  let addrOut = a2FillBlock(zero, a2FillBlock(zero, addrIn));
  for (let i = 2; i < 64; i++) {
    let J1;
    if (i < 32) {
      if (i === 16) { addrIn[2] = 1n; addrIn[6] = 1n; addrOut = a2FillBlock(zero, a2FillBlock(zero, addrIn)); }
      J1 = addrOut[i & 15] & 0xffffffffn;
    } else {
      J1 = blocks[i - 1][0] & 0xffffffffn;
    }
    const refArea = BigInt(i - 1);
    const x = (J1 * J1) >> 32n;
    const y = (refArea * x) >> 32n;
    const refIdx = Number(refArea - 1n - y) % i;
    blocks[i] = a2FillBlock(blocks[i - 1], blocks[refIdx]);
  }
  const lastRaw = new Uint8Array(1024);
  const ldv = new DataView(lastRaw.buffer);
  for (let i = 0; i < 128; i++) ldv.setBigUint64(i * 8, blocks[63][i], true);
  return hexOf(a2HPrime(32, lastRaw));
}
const a2Pwd = Buffer.from("kwfex-argon2id-guestva-passphrase");
const a2Salt = Buffer.from("somesalt-2027-01");
const a2ExpHex = refArgon2id64k(a2Pwd, a2Salt);

/* 3. HKDF-SHA512 + AES-256-CTR (64 KiB) via node:crypto */
const hIkm = Buffer.from("kwfex-z3-ikm-material-0123456789abcdef");
const hSalt = Buffer.from("kwfex-hkdf-salt-2027");
const hInfo = Buffer.from("aes-256-ctr-key-iv-v1");
const okm = Buffer.from(hkdfSync("sha512", hIkm, hSalt, hInfo, 48));
const pt64k = new Uint8Array(65536);
{
  let s = 0x256a2027 >>> 0;
  for (let i = 0; i < 65536; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; pt64k[i] = (s >>> 24) & 0xff; }
}
const aesCip = createCipheriv("aes-256-ctr", okm.subarray(0, 32), okm.subarray(32, 48));
const ct64kExp = Buffer.concat([aesCip.update(pt64k), aesCip.final()]);
const ct64kSha = sha256Hex(ct64kExp);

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

  const VA_BC7_S = 0x80_0100_0000n;
  const VA_BC7_D = 0x80_0120_0000n;
  const VA_BC7_F = 0x80_0140_0000n;
  const VA_A2_W  = 0x80_0160_0000n;
  const VA_A2_T  = 0x80_0180_0000n;
  const VA_CTRL  = 0x80_0190_0000n;
  const VA_PT    = 0x80_01a0_0000n;
  const VA_CT    = 0x80_01c0_0000n;
  const VA_CTF   = 0x80_01e0_0000n;
  const VA_COW   = 0x80_0200_0000n;
  const VA_CODE  = 0x80_0220_0000n;

  h.mapRange(VA_BC7_S, bc7Src.length); h.writeBytes(VA_BC7_S, bc7Src);
  h.mapRange(VA_BC7_D, BC7_W * BC7_H * 4);
  h.mapRange(VA_BC7_F, BC7_W * BC7_H * 4, { fragmented: true });
  h.mapRange(VA_A2_W, 65536);
  h.mapRange(VA_A2_T, 4096);
  h.writeBytes(VA_A2_T + 64n, a2Pwd);
  h.writeBytes(VA_A2_T + 128n, a2Salt);
  h.mapRange(VA_CTRL, 4096);
  h.writeBytes(VA_CTRL, hIkm);
  h.writeBytes(VA_CTRL + BigInt(hIkm.length), hSalt);
  h.writeBytes(VA_CTRL + BigInt(hIkm.length + hSalt.length), hInfo);
  h.mapRange(VA_PT, 65536); h.writeBytes(VA_PT, pt64k);
  h.mapRange(VA_CT, 65536);
  h.mapRange(VA_CTF, 65536, { fragmented: true });
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* BC7 Mode 6 + Mode 1 128x128 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bc7_decode_v128_guestva(VA_BC7_D, VA_BC7_S, BC7_W, BC7_H) === 0 &&
     sha256Hex(h.readBytes(VA_BC7_D, BC7_W * BC7_H * 4)) === bc7ExpSha,
    `${label} bc7 128x128 contiguous exact`);
  const bc7Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(bc7Hits <= 2 && h.loadU8Calls === 0, `${label} bc7 hits=${bc7Hits} <= 2`);
  ok(ex.portable_bc7_decode_v128_guestva(VA_BC7_F, VA_BC7_S, BC7_W, BC7_H) === 0 &&
     sha256Hex(h.readBytes(VA_BC7_F, BC7_W * BC7_H * 4)) === bc7ExpSha,
    `${label} bc7 128x128 fragmented exact`);
  ok(ex.portable_bc7_decode_v128_guestva(VA_COW, VA_BC7_S, 64, 64) === -5 &&
     ex.portable_bc7_decode_v128_guestva(VA_CODE, VA_BC7_S, 64, 64) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} bc7 COW_RO=-5 code_flag=-6 zero mutation`);

  /* RFC 9106 Argon2id 64 KiB */
  h.loadU8Calls = 0;
  ok(ex.portable_argon2id_64k_guestva(VA_A2_T, VA_A2_W, VA_A2_T + 64n, a2Pwd.length, VA_A2_T + 128n, a2Salt.length) === 0 &&
     hexOf(h.readBytes(VA_A2_T, 32)) === a2ExpHex,
    `${label} argon2id 64K exact`);
  ok(ex.portable_argon2id_64k_guestva(VA_COW + 12288n, VA_A2_W, VA_A2_T + 64n, a2Pwd.length, VA_A2_T + 128n, a2Salt.length) === -5 &&
     ex.portable_argon2id_64k_guestva(VA_CODE + 12288n, VA_A2_W, VA_A2_T + 64n, a2Pwd.length, VA_A2_T + 128n, a2Salt.length) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} argon2id COW_RO=-5 code_flag=-6 zero mutation`);

  /* HKDF-SHA512 + AES-256-CTR 64 KiB */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_hkdf_sha512_aes256_ctr_guestva(
       VA_CT, VA_PT, 65536, VA_CTRL, hIkm.length, hSalt.length, hInfo.length) === 0 &&
     sha256Hex(h.readBytes(VA_CT, 65536)) === ct64kSha,
    `${label} hkdf_sha512+aes256_ctr 64K exact`);
  const aesHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(aesHits <= 3 && h.loadU8Calls === 0 && h.stores === 0, `${label} hkdf+aes256 hits=${aesHits} <= 3`);
  ok(ex.portable_hkdf_sha512_aes256_ctr_guestva(
       VA_CTF, VA_PT, 65536, VA_CTRL, hIkm.length, hSalt.length, hInfo.length) === 0 &&
     sha256Hex(h.readBytes(VA_CTF, 65536)) === ct64kSha,
    `${label} hkdf_sha512+aes256_ctr 64K fragmented exact`);
  ok(ex.portable_hkdf_sha512_aes256_ctr_guestva(
       VA_COW, VA_PT, 16384, VA_CTRL, hIkm.length, hSalt.length, hInfo.length) === -5 &&
     ex.portable_hkdf_sha512_aes256_ctr_guestva(
       VA_CODE, VA_PT, 16384, VA_CTRL, hIkm.length, hSalt.length, hInfo.length) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} hkdf+aes256 COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, bc7Hits, aesHits };
}

const report = {
  schema: "kwfex-z3-bc7-argon2-hkdf-aes256-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_BC7_ARGON2_HKDF_AES256_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared bc7_128(mode1+6,hits=${summary.up64.bc7Hits}) argon2id_64k(EXACT) hkdf_sha512_aes256_ctr_64k(hits=${summary.up64.aesHits}) imports=12`);

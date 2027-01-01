#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_QUIC_SPECK128_QUATSKIN_LTO_CHECK (SUITE #37):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_quic_frame_codec_guestva:
 *        RFC 9000 QUIC 1/2/4/8-byte VLQ + STREAM/ACK/CRYPTO/PADDING batch
 *        encoder (mode=1, 512 frames across ~60 KiB), strict validator (mode=0,
 *        rejects truncated VLQ, OOB frame len, invalid frame type w/ -2), and
 *        reassembled STREAM payload SHA-256 digest (mode=2, hits <= 2,
 *        fragmented + COW_RO=-5 / code_flag=-6 zero mutation).
 *   2. portable_speck128_poly1305_guestva:
 *        Official IACR 2013/404 Speck-128/256 test vector (mode=2) + 64 KiB
 *        Speck-128/256-CTR + Poly1305 AEAD seal/open vs JS BigInt reference +
 *        tamper=-8 (zero dst write), hits <= 4 zero slow calls, fragmented +
 *        COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_quat_slerp_skin_f32x4_guestva:
 *        4,096 skeletal bone transforms (1,024 x f32x4 SOA = 64 KiB f32):
 *        quaternion normalize + shortest-arc NLERP + q*v*q^-1 rotation,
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
  console.error("usage: test_quic_speck_quat_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const MASK64 = 0xffffffffffffffffn;
const rotl64 = (x, r) => ((x << BigInt(r)) | (x >> BigInt(64 - r))) & MASK64;
const rotr64 = (x, r) => ((x >> BigInt(r)) | (x << BigInt(64 - r))) & MASK64;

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

/* 1. RFC 9000 QUIC frame batch (512 frames: 256 STREAM x 144 B + 128 CRYPTO + 128 ACK/PAD) */
const Q_FRAMES = 512;
const qSpec = Buffer.alloc(4); qSpec.writeUInt32LE(Q_FRAMES, 0);
const qStreamParts = [];
for (let i = 0; i < Q_FRAMES; i++) {
  if ((i & 3) === 0 || (i & 3) === 1) {
    const p = Buffer.alloc(144);
    for (let k = 0; k < 144; k++) p[k] = (i * 13 + k * 7) & 0xff;
    qStreamParts.push(p);
  }
}
const qStreamAll = Buffer.concat(qStreamParts);
const qExpDig = sha256(qStreamAll);
const qBadVlq = Buffer.from([0x06, 0x80, 0x01]);
const qBadLen = Buffer.from([0x06, 0x00, 0x10, 0xaa, 0xbb]);
const qBadType = Buffer.from([0x7f, 0x00]);

/* 2. Speck-128/256 IACR 2013/404 test vector + JS BigInt reference */
const spKey = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const spPtKat = Buffer.alloc(16);
spPtKat.writeBigUInt64LE(0x202e72656e6f6f70n, 0);
spPtKat.writeBigUInt64LE(0x65736f6874206e49n, 8);
const spCtKat = Buffer.alloc(16);
spCtKat.writeBigUInt64LE(0x4eeeb48d9c188f43n, 0);
spCtKat.writeBigUInt64LE(0x4109010405c0f53en, 8);

function speck128Expand(keyBuf) {
  const rk = new Array(34);
  const l = new Array(36);
  rk[0] = keyBuf.readBigUInt64LE(0);
  l[0] = keyBuf.readBigUInt64LE(8);
  l[1] = keyBuf.readBigUInt64LE(16);
  l[2] = keyBuf.readBigUInt64LE(24);
  for (let i = 0; i < 33; i++) {
    const t = ((rotr64(l[i], 8) + rk[i]) & MASK64) ^ BigInt(i);
    l[i + 3] = t;
    rk[i + 1] = rotl64(rk[i], 3) ^ t;
  }
  return rk;
}
function speck128Enc(rk, blk) {
  let y = blk.readBigUInt64LE(0);
  let x = blk.readBigUInt64LE(8);
  for (let i = 0; i < 34; i++) {
    x = ((rotr64(x, 8) + y) & MASK64) ^ rk[i];
    y = rotl64(y, 3) ^ x;
  }
  const out = Buffer.alloc(16);
  out.writeBigUInt64LE(y, 0);
  out.writeBigUInt64LE(x, 8);
  return out;
}
function poly1305(otk, msg) {
  let r = 0n, s = 0n;
  for (let i = 0; i < 16; i++) r |= BigInt(otk[i]) << BigInt(i * 8);
  r &= 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  for (let i = 0; i < 16; i++) s |= BigInt(otk[16 + i]) << BigInt(i * 8);
  const P = (1n << 130n) - 5n;
  let a = 0n;
  for (let i = 0; i < msg.length; i += 16) {
    let n = 0n;
    const take = Math.min(16, msg.length - i);
    for (let j = 0; j < take; j++) n |= BigInt(msg[i + j]) << BigInt(j * 8);
    n |= 1n << BigInt(take * 8);
    a = ((a + n) * r) % P;
  }
  a = (a + s) & ((1n << 128n) - 1n);
  const tag = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) tag[i] = Number((a >> BigInt(i * 8)) & 0xffn);
  return tag;
}
const spNonce = Buffer.from("01020304050607081112131415161718", "hex");
const spAd = Buffer.from("QUIC-SPECK128-POLY1305-AD", "ascii");
const spBigPt = Buffer.alloc(65520);
{
  let s = 0x5ecc0037 >>> 0;
  for (let i = 0; i < spBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; spBigPt[i] = (s >>> 24) & 0xff; }
}
const spRk = speck128Expand(spKey);
const spCtRef = Buffer.alloc(spBigPt.length);
{
  const nlo = spNonce.readBigUInt64LE(0), nhi = spNonce.readBigUInt64LE(8);
  const cb = Buffer.alloc(16);
  cb.writeBigUInt64LE(nlo, 0); cb.writeBigUInt64LE(nhi, 8);
  const otk0 = speck128Enc(spRk, cb);
  cb.writeBigUInt64LE((nlo + 1n) & MASK64, 0);
  const otk1 = speck128Enc(spRk, cb);
  for (let bo = 0, ctr = 2n; bo < spBigPt.length; bo += 16, ctr++) {
    cb.writeBigUInt64LE((nlo + ctr) & MASK64, 0);
    const ks = speck128Enc(spRk, cb);
    const take = Math.min(16, spBigPt.length - bo);
    for (let i = 0; i < take; i++) spCtRef[bo + i] = spBigPt[bo + i] ^ ks[i];
  }
  const pad16 = (n) => (n & 15) === 0 ? Buffer.alloc(0) : Buffer.alloc(16 - (n & 15));
  const lens = Buffer.alloc(16);
  lens.writeBigUInt64LE(BigInt(spAd.length), 0);
  lens.writeBigUInt64LE(BigInt(spBigPt.length), 8);
  var spTagRef = poly1305(Buffer.concat([otk0, otk1]), Buffer.concat([spAd, pad16(spAd.length), spCtRef, pad16(spCtRef.length), lens]));
}
const spFullRef = Buffer.concat([spCtRef, spTagRef]);

/* 3. 4,096 skeletal bone transforms (1,024 x f32x4 SOA = 64 KiB) */
const Q_GROUPS = 1024;
const Q_T = Math.fround(0.37);
const qtIn = new Float32Array(Q_GROUPS * 16);
{
  let s = 0x9aa70037 >>> 0;
  for (let i = 0; i < qtIn.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const v = ((((s >>> 16) & 0x3ff) - 512) / 256.0);
    qtIn[i] = Math.fround(Math.abs(v) < 0.05 ? 0.25 : v);
  }
}
const qtExp = new Float32Array(Q_GROUPS * 16);
for (let g = 0; g < Q_GROUPS; g++) {
  const bi = g * 16;
  for (let l = 0; l < 4; l++) {
    let qx = qtIn[bi + l], qy = qtIn[bi + 4 + l], qz = qtIn[bi + 8 + l], qw = qtIn[bi + 12 + l];
    const n0 = Math.fround(1.0 / Math.sqrt(qx*qx + qy*qy + qz*qz + qw*qw));
    qx = Math.fround(qx * n0); qy = Math.fround(qy * n0); qz = Math.fround(qz * n0); qw = Math.fround(qw * n0);
    let tx = Math.fround(qy + 0.3), ty = Math.fround(qz - 0.2), tz = Math.fround(qw + 0.1), tw = Math.fround(-qx + 0.5);
    const n1 = Math.fround(1.0 / Math.sqrt(tx*tx + ty*ty + tz*tz + tw*tw));
    tx = Math.fround(tx * n1); ty = Math.fround(ty * n1); tz = Math.fround(tz * n1); tw = Math.fround(tw * n1);
    if (qx*tx + qy*ty + qz*tz + qw*tw < 0) { tx = -tx; ty = -ty; tz = -tz; tw = -tw; }
    const om = 1.0 - Q_T;
    let rx = om*qx + Q_T*tx, ry = om*qy + Q_T*ty, rz = om*qz + Q_T*tz, rw = om*qw + Q_T*tw;
    const nr = 1.0 / Math.sqrt(rx*rx + ry*ry + rz*rz + rw*rw);
    rx *= nr; ry *= nr; rz *= nr; rw *= nr;
    const vx = 1.0, vy = 0.5, vz = -0.25;
    const cx = 2.0*(ry*vz - rz*vy), cy = 2.0*(rz*vx - rx*vz), cz = 2.0*(rx*vy - ry*vx);
    qtExp[bi + l] = Math.fround(vx + rw*cx + (ry*cz - rz*cy));
    qtExp[bi + 4 + l] = Math.fround(vy + rw*cy + (rz*cx - rx*cz));
    qtExp[bi + 8 + l] = Math.fround(vz + rw*cz + (rx*cy - ry*cx));
    qtExp[bi + 12 + l] = Math.fround(rw);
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

  const VA_QS   = 0x80_3400_0000n;
  const VA_QD   = 0x80_3410_0000n;
  const VA_QF   = 0x80_3430_0000n;
  const VA_QO   = 0x80_3450_0000n;
  const VA_SK   = 0x80_3460_0000n;
  const VA_SA   = 0x80_3461_0000n;
  const VA_SP   = 0x80_3470_0000n;
  const VA_SF   = 0x80_3490_0000n;
  const VA_SC   = 0x80_34b0_0000n;
  const VA_SO   = 0x80_34d0_0000n;
  const VA_TS   = 0x80_34f0_0000n;
  const VA_TF   = 0x80_3510_0000n;
  const VA_TD   = 0x80_3530_0000n;
  const VA_COW  = 0x80_3550_0000n;
  const VA_CODE = 0x80_3560_0000n;

  h.mapRange(VA_QS, 4096); h.writeBytes(VA_QS, qSpec);
  h.mapRange(VA_QD, 65536);
  h.mapRange(VA_QF, 65536, { fragmented: true });
  h.mapRange(VA_QO, 4096);
  h.mapRange(VA_SK, 4096); h.writeBytes(VA_SK, Buffer.concat([spKey, spNonce]));
  h.mapRange(VA_SA, 4096); h.writeBytes(VA_SA, spAd);
  h.mapRange(VA_SP, 65536); h.writeBytes(VA_SP, spBigPt);
  h.mapRange(VA_SF, 65536, { fragmented: true }); h.writeBytes(VA_SF, spBigPt);
  h.mapRange(VA_SC, 65536);
  h.mapRange(VA_SO, 65536);
  h.mapRange(VA_TS, 65536); h.writeBytes(VA_TS, new Uint8Array(qtIn.buffer));
  h.mapRange(VA_TF, 65536, { fragmented: true }); h.writeBytes(VA_TF, new Uint8Array(qtIn.buffer));
  h.mapRange(VA_TD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. RFC 9000 QUIC frame codec */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const qLen = ex.portable_quic_frame_codec_guestva(VA_QD, 65536, VA_QS, 4, 1);
  ok(qLen > 50000 && qLen <= 65536, `${label} quic enc len=${qLen}`);
  const qHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(qHits <= 2 && h.loadU8Calls === 0, `${label} quic hits=${qHits} <= 2`);
  h.writeBytes(VA_QF, h.readBytes(VA_QD, qLen));
  ok(ex.portable_quic_frame_codec_guestva(VA_QO, 4, VA_QD, qLen, 0) === 4 &&
     new DataView(h.readBytes(VA_QO, 4).buffer).getUint32(0, true) === Q_FRAMES + 128,
    `${label} quic validate frames=${Q_FRAMES + 128}`);
  ok(ex.portable_quic_frame_codec_guestva(VA_QO, 40, VA_QD, qLen, 2) === 40, `${label} quic stream digest ok`);
  const qOut = Buffer.from(h.readBytes(VA_QO, 40));
  ok(qOut.readBigUInt64LE(0) === BigInt(qStreamAll.length) && qOut.subarray(8, 40).equals(qExpDig),
    `${label} quic stream bytes=${qOut.readBigUInt64LE(0)} sha256 exact`);
  ok(ex.portable_quic_frame_codec_guestva(VA_QO, 40, VA_QF, qLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_QO, 40)).equals(qOut),
    `${label} quic fragmented digest exact`);
  for (const [tag, bad] of [["vlq", qBadVlq], ["oob", qBadLen], ["type", qBadType]]) {
    h.writeBytes(VA_QO, bad);
    ok(ex.portable_quic_frame_codec_guestva(VA_QD, 4, VA_QO, bad.length, 0) === -2, `${label} quic reject ${tag}`);
  }
  ok(ex.portable_quic_frame_codec_guestva(VA_COW, 16384, VA_QS, 4, 1) === -5 &&
     ex.portable_quic_frame_codec_guestva(VA_CODE, 16384, VA_QS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} quic COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Speck-128/256 IACR 2013/404 KAT + 64 KiB CTR+Poly1305 AEAD */
  h.writeBytes(VA_SO, spPtKat);
  ok(ex.portable_speck128_poly1305_guestva(VA_SC, VA_SO, 16, VA_SK, VA_SA, 0, 2) === 0 &&
     Buffer.from(h.readBytes(VA_SC, 16)).equals(spCtKat),
    `${label} speck128/256 iacr 2013/404 kat exact`);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_speck128_poly1305_guestva(VA_SC, VA_SP, spBigPt.length, VA_SK, VA_SA, spAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_SC, 65536)).equals(spFullRef),
    `${label} speck128-poly1305 64K seal exact vs js bigint ref`);
  const sHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sHits <= 4 && h.loadU8Calls === 0, `${label} speck hits=${sHits} <= 4 zero slow calls`);
  ok(ex.portable_speck128_poly1305_guestva(VA_SO, VA_SC, 65536, VA_SK, VA_SA, spAd.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_SO, spBigPt.length)).equals(spBigPt),
    `${label} speck128-poly1305 64K open exact`);
  ok(ex.portable_speck128_poly1305_guestva(VA_SC, VA_SF, spBigPt.length, VA_SK, VA_SA, spAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_SC, 65536)).equals(spFullRef),
    `${label} speck128-poly1305 fragmented 64K seal exact`);
  h.writeBytes(VA_SC + 100n, Uint8Array.from([spFullRef[100] ^ 0x04]));
  h.writeBytes(VA_SO, Uint8Array.from([0xde, 0xad, 0xbe, 0xef]));
  ok(ex.portable_speck128_poly1305_guestva(VA_SO, VA_SC, 65536, VA_SK, VA_SA, spAd.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_SO, 4)).equals(Buffer.from([0xde, 0xad, 0xbe, 0xef])),
    `${label} speck128-poly1305 tamper=-8 zero write`);
  ok(ex.portable_speck128_poly1305_guestva(VA_COW, VA_SP, 16368, VA_SK, VA_SA, spAd.length, 0) === -5 &&
     ex.portable_speck128_poly1305_guestva(VA_CODE, VA_SP, 16368, VA_SK, VA_SA, spAd.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} speck128-poly1305 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 4,096 skeletal bone transforms (f32x4 quat normalize + NLERP + rotate) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_quat_slerp_skin_f32x4_guestva(VA_TD, VA_TS, Q_GROUPS, Q_T) === 0,
    `${label} quat skin 64K ok`);
  const tHits = Number(ex.kwfex_inline_stats(PS_H));
  const tGot = new Float32Array(h.readBytes(VA_TD, Q_GROUPS * 64).buffer);
  let tMaxErr = 0;
  for (let i = 0; i < qtExp.length; i++) {
    const e = Math.abs(tGot[i] - qtExp[i]);
    if (e > tMaxErr) tMaxErr = e;
  }
  ok(tMaxErr <= 1e-4 && tHits <= 2 && h.loadU8Calls === 0,
    `${label} quat maxErr=${tMaxErr.toExponential(2)} hits=${tHits} <= 2`);
  ok(ex.portable_quat_slerp_skin_f32x4_guestva(VA_TD, VA_TF, Q_GROUPS, Q_T) === 0 &&
     Buffer.from(h.readBytes(VA_TD, Q_GROUPS * 64)).equals(Buffer.from(tGot.buffer)),
    `${label} quat fragmented bit-exact`);
  ok(ex.portable_quat_slerp_skin_f32x4_guestva(VA_COW, VA_TS, 256, Q_T) === -5 &&
     ex.portable_quat_slerp_skin_f32x4_guestva(VA_CODE, VA_TS, 256, Q_T) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} quat COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, qLen, qHits, sHits, tHits, tMaxErr };
}

const report = {
  schema: "kwfex-z3-quic-speck-quat-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_QUIC_SPECK128_QUATSKIN_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared quic(${summary.up64.qLen}B,hits=${summary.up64.qHits}) speck_poly_64k(iacr=1/1,hits=${summary.up64.sHits}) quat_skin_64k(err=${summary.up64.tMaxErr.toExponential(2)},hits=${summary.up64.tHits}) imports=12`);

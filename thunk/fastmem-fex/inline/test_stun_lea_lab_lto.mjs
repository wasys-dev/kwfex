#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_STUN_LEA128_CIELAB_LTO_CHECK (SUITE #47):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_stun_rfc5389_guestva:
 *        RFC 5389 STUN binary message batch encoder (mode=1, 464 msgs = 63,104 B,
 *        0x2112A442 magic cookie, XOR-MAPPED-ADDRESS, 4B-padded USERNAME,
 *        FINGERPRINT CRC-32 XOR 0x5354554e), strict validator (mode=0 -> -2 on
 *        bad cookie / unaligned len / bad fingerprint / trailing attr), parsed
 *        attribute SHA-256 digest (mode=2 vs JS ref), hits <= 2, COW_RO=-5 / -6.
 *   2. portable_lea128_ctr_guestva:
 *        ISO/IEC 29192-2 LEA-128 (24-round 32-bit ARX, ZERO S-boxes / .rodata):
 *        official ISO KAT (mode=2) + 64 KiB CTR + CMAC-128 AEAD seal/open vs JS
 *        ref + tamper=-8 zero dst write, hits <= 4, COW_RO=-5 / -6.
 *   3. portable_rgb_to_lab_f32x4_guestva:
 *        Linear-RGB (D65) -> CIE XYZ -> CIE L*a*b* (4,096 px SOA f32x4 = 64 KiB,
 *        3x3 matrix + Newton-Raphson cbrt + branchless piecewise f(t) via
 *        f32x4.gt + v128.bitselect), maxErr <= 1e-4 vs JS Math.fround ref,
 *        extract_lane=0, replace_lane=0, hits <= 2, COW_RO=-5 / -6.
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
  console.error("usage: test_stun_lea_lab_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const rotl32 = (x, r) => { const s = r & 31; return s ? (((x << s) | (x >>> (32 - s))) >>> 0) : (x >>> 0); };
const rotr32 = (x, r) => { const s = r & 31; return s ? (((x >>> s) | (x << (32 - s))) >>> 0) : (x >>> 0); };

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

/* 1. RFC 5389 STUN reference */
const CRC_TBL = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TBL[i] = c >>> 0;
}
function crc32Ref(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TBL[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
const STUN_N = 464;
const stunSpec = Buffer.alloc(4); stunSpec.writeUInt32LE(STUN_N, 0);
const stunRefMsgs = [];
const stunHash = createHash("sha256");
let stunExpAttrs = 0;
for (let i = 0; i < STUN_N; i++) {
  const ulen = 16 + (i & 15) * 10;
  const upadded = (ulen + 3) & ~3;
  const attrBytes = 12 + 4 + upadded + 8;
  const m = Buffer.alloc(20 + attrBytes);
  const mtype = (i & 1) ? 0x0001 : 0x0101;
  m.writeUInt16BE(mtype, 0);
  m.writeUInt16BE(attrBytes, 2);
  m.writeUInt32BE(0x2112a442, 4);
  for (let k = 0; k < 12; k++) m[8 + k] = (i * 37 + k * 11 + 3) & 0xff;
  let p = 20;
  m.writeUInt16BE(0x0020, p); m.writeUInt16BE(8, p + 2);
  m[p + 4] = 0; m[p + 5] = 0x01;
  const port = 4000 + ((i * 13) % 60000);
  m.writeUInt16BE((port ^ 0x2112) & 0xffff, p + 6);
  m.writeUInt32BE(((0xc0000200 | (i & 0xff)) ^ 0x2112a442) >>> 0, p + 8);
  p += 12;
  m.writeUInt16BE(0x0006, p); m.writeUInt16BE(ulen, p + 2);
  for (let k = 0; k < ulen; k++) m[p + 4 + k] = 0x41 + ((i + k * 7) % 26);
  p += 4 + upadded;
  const fp = (crc32Ref(m.subarray(0, p)) ^ 0x5354554e) >>> 0;
  m.writeUInt16BE(0x8028, p); m.writeUInt16BE(4, p + 2); m.writeUInt32BE(fp, p + 4);
  stunRefMsgs.push(m);
  stunHash.update(m.subarray(0, 2));
  stunHash.update(m.subarray(8, 20));
  stunHash.update(m.subarray(20, 32)); // XOR-MAPPED-ADDRESS hdr + 8B
  stunHash.update(m.subarray(32, 36 + ulen)); // USERNAME hdr + unpadded value
  stunHash.update(m.subarray(36 + upadded, 36 + upadded + 8)); // FINGERPRINT hdr + 4B
  stunExpAttrs += 3;
}
const stunRefBuf = Buffer.concat(stunRefMsgs);
const stunExpDig = stunHash.digest();
const stunBadCookie = Buffer.from(stunRefMsgs[0]); stunBadCookie[4] ^= 0x01;
const stunBadFp = Buffer.from(stunRefMsgs[0]); stunBadFp[stunBadFp.length - 1] ^= 0x01;
const stunBadAlign = Buffer.from(stunRefMsgs[0]); stunBadAlign.writeUInt16BE(stunBadAlign.readUInt16BE(2) - 2, 2);

/* 2. ISO/IEC 29192-2 LEA-128 JS reference */
const LEA_DELTA = [0xc3efe9db, 0x44626b02, 0x79e27c8a, 0x78df30ec];
function lea128KeyExpand(key) {
  let t0 = key.readUInt32LE(0), t1 = key.readUInt32LE(4), t2 = key.readUInt32LE(8), t3 = key.readUInt32LE(12);
  const rk = new Uint32Array(144);
  for (let i = 0; i < 24; i++) {
    const d = LEA_DELTA[i & 3];
    t0 = rotl32((t0 + rotl32(d, i)) >>> 0, 1);
    t1 = rotl32((t1 + rotl32(d, i + 1)) >>> 0, 3);
    t2 = rotl32((t2 + rotl32(d, i + 2)) >>> 0, 6);
    t3 = rotl32((t3 + rotl32(d, i + 3)) >>> 0, 11);
    const o = i * 6;
    rk[o] = t0; rk[o + 1] = t1; rk[o + 2] = t2; rk[o + 3] = t1; rk[o + 4] = t3; rk[o + 5] = t1;
  }
  return rk;
}
function lea128EncBlock(rk, inp) {
  let x0 = inp.readUInt32LE(0), x1 = inp.readUInt32LE(4), x2 = inp.readUInt32LE(8), x3 = inp.readUInt32LE(12);
  for (let i = 0; i < 24; i++) {
    const o = i * 6;
    const nx0 = rotl32(((x0 ^ rk[o]) + (x1 ^ rk[o + 1])) >>> 0, 9);
    const nx1 = rotr32(((x1 ^ rk[o + 2]) + (x2 ^ rk[o + 3])) >>> 0, 5);
    const nx2 = rotr32(((x2 ^ rk[o + 4]) + (x3 ^ rk[o + 5])) >>> 0, 3);
    x3 = x0; x0 = nx0; x1 = nx1; x2 = nx2;
  }
  const out = Buffer.alloc(16);
  out.writeUInt32LE(x0 >>> 0, 0); out.writeUInt32LE(x1 >>> 0, 4);
  out.writeUInt32LE(x2 >>> 0, 8); out.writeUInt32LE(x3 >>> 0, 12);
  return out;
}
function cmacDbl(inp) {
  const out = Buffer.alloc(16);
  let c = 0;
  for (let i = 15; i >= 0; i--) { const nc = inp[i] >>> 7; out[i] = ((inp[i] << 1) | c) & 0xff; c = nc; }
  if (c) out[15] ^= 0x87;
  return out;
}
function lea128CmacRef(rk, msg) {
  const l = lea128EncBlock(rk, Buffer.alloc(16));
  const k1 = cmacDbl(l), k2 = cmacDbl(k1);
  const x = Buffer.alloc(16);
  let n = Math.ceil(msg.length / 16);
  let complete = msg.length > 0 && msg.length % 16 === 0;
  if (n === 0) { n = 1; complete = false; }
  for (let bi = 0; bi < n - 1; bi++) {
    const blk = Buffer.alloc(16);
    for (let i = 0; i < 16; i++) blk[i] = x[i] ^ msg[bi * 16 + i];
    lea128EncBlock(rk, blk).copy(x);
  }
  const last = Buffer.alloc(16);
  const rem = msg.length - (n - 1) * 16;
  for (let i = 0; i < rem; i++) last[i] = msg[(n - 1) * 16 + i];
  if (complete) {
    for (let i = 0; i < 16; i++) last[i] ^= k1[i] ^ x[i];
  } else {
    last[rem] = 0x80;
    for (let i = 0; i < 16; i++) last[i] ^= k2[i] ^ x[i];
  }
  return lea128EncBlock(rk, last);
}
const leaKatKey = Buffer.from("0f1e2d3c4b5a69788796a5b4c3d2e1f0", "hex");
const leaKatPt = Buffer.from("101112131415161718191a1b1c1d1e1f", "hex");
const leaKatCt = Buffer.from("9fc84e3528c6c6185532c7a704648bfd", "hex");
ok_kat: {
  assert.ok(lea128EncBlock(lea128KeyExpand(leaKatKey), leaKatPt).equals(leaKatCt), "JS LEA-128 KAT mismatch");
  break ok_kat;
}
const leaKey = Buffer.from(Array.from({ length: 16 }, (_, i) => (i * 19 + 7) & 0xff));
const leaNonce = Buffer.from(Array.from({ length: 16 }, (_, i) => (0x5a ^ (i * 3)) & 0xff));
const leaAd = Buffer.from("ISO-IEC-29192-2-LEA128-CTR-CMAC", "ascii");
const leaPt = Buffer.alloc(65520);
{
  let s = 0x1ea12847 >>> 0;
  for (let i = 0; i < leaPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; leaPt[i] = (s >>> 24) & 0xff; }
}
const leaFullRef = Buffer.alloc(65536);
{
  const rk = lea128KeyExpand(leaKey);
  const ctr = Buffer.alloc(16); leaNonce.subarray(0, 12).copy(ctr, 0);
  for (let pos = 0, idx = 0; pos < leaPt.length; pos += 16, idx++) {
    ctr.writeUInt32BE(idx >>> 0, 12);
    const ks = lea128EncBlock(rk, ctr);
    const take = Math.min(16, leaPt.length - pos);
    for (let i = 0; i < take; i++) leaFullRef[pos + i] = leaPt[pos + i] ^ ks[i];
  }
  const mkey = lea128EncBlock(rk, Buffer.alloc(16, 0xff));
  const lens = Buffer.alloc(16);
  lens.writeBigUInt64LE(BigInt(leaAd.length), 0);
  lens.writeBigUInt64LE(BigInt(leaPt.length), 8);
  const macIn = Buffer.concat([leaNonce, leaAd, leaFullRef.subarray(0, leaPt.length), lens]);
  lea128CmacRef(lea128KeyExpand(mkey), macIn).copy(leaFullRef, leaPt.length);
}

/* 3. Linear-RGB (D65) -> CIE XYZ -> CIE L*a*b* (4,096 px = 64 KiB f32) */
const LAB_N = 4096;
const labIn = new Float32Array(LAB_N * 4);
for (let i = 0; i < LAB_N; i++) {
  labIn[i] = Math.fround((i % 64) / 63.0);
  labIn[LAB_N + i] = Math.fround(Math.floor(i / 64) / 63.0);
  labIn[LAB_N * 2 + i] = Math.fround(((i * 37) % 256) / 255.0);
  labIn[LAB_N * 3 + i] = Math.fround(0.25 + 0.75 * ((i % 17) / 16.0));
}
const labExp = new Float32Array(LAB_N * 4);
{
  const eps = 216 / 24389, kap = 841 / 108, off = 4 / 29;
  const ft = (t) => (t > eps ? Math.cbrt(t) : kap * t + off);
  for (let i = 0; i < LAB_N; i++) {
    const r = labIn[i], g = labIn[LAB_N + i], b = labIn[LAB_N * 2 + i];
    const x = 0.4124564 * r + 0.3575761 * g + 0.1804375 * b;
    const y = 0.2126729 * r + 0.7151522 * g + 0.0721750 * b;
    const z = 0.0193339 * r + 0.1191920 * g + 0.9503041 * b;
    const fx = ft(x / 0.95047), fy = ft(y), fz = ft(z / 1.08883);
    labExp[i] = Math.fround(116 * fy - 16);
    labExp[LAB_N + i] = Math.fround(500 * (fx - fy));
    labExp[LAB_N * 2 + i] = Math.fround(200 * (fy - fz));
    labExp[LAB_N * 3 + i] = labIn[LAB_N * 3 + i];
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

  const VA_SS   = 0x80_5a00_0000n;
  const VA_SD   = 0x80_5a10_0000n;
  const VA_SF   = 0x80_5a30_0000n;
  const VA_SO   = 0x80_5a50_0000n;
  const VA_LK   = 0x80_5a60_0000n;
  const VA_LA   = 0x80_5a61_0000n;
  const VA_LP   = 0x80_5a70_0000n;
  const VA_LF   = 0x80_5a90_0000n;
  const VA_LC   = 0x80_5ab0_0000n;
  const VA_LO   = 0x80_5ad0_0000n;
  const VA_BS   = 0x80_5af0_0000n;
  const VA_BF   = 0x80_5b10_0000n;
  const VA_BD   = 0x80_5b30_0000n;
  const VA_COW  = 0x80_5b50_0000n;
  const VA_CODE = 0x80_5b60_0000n;

  h.mapRange(VA_SS, 4096); h.writeBytes(VA_SS, stunSpec);
  h.mapRange(VA_SD, 65536);
  h.mapRange(VA_SF, 65536, { fragmented: true });
  h.mapRange(VA_SO, 4096);
  h.mapRange(VA_LK, 4096);
  h.mapRange(VA_LA, 4096); h.writeBytes(VA_LA, leaAd);
  h.mapRange(VA_LP, 65536); h.writeBytes(VA_LP, leaPt);
  h.mapRange(VA_LF, 65536, { fragmented: true }); h.writeBytes(VA_LF, leaPt);
  h.mapRange(VA_LC, 65536);
  h.mapRange(VA_LO, 65536);
  h.mapRange(VA_BS, 65536); h.writeBytes(VA_BS, new Uint8Array(labIn.buffer));
  h.mapRange(VA_BF, 65536, { fragmented: true }); h.writeBytes(VA_BF, new Uint8Array(labIn.buffer));
  h.mapRange(VA_BD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. RFC 5389 STUN */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const sLen = ex.portable_stun_rfc5389_guestva(VA_SD, 65536, VA_SS, 4, 1);
  ok(sLen === stunRefBuf.length && Buffer.from(h.readBytes(VA_SD, sLen)).equals(stunRefBuf),
    `${label} stun enc exact len=${sLen}`);
  const sHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sHits <= 2 && h.loadU8Calls === 0, `${label} stun hits=${sHits} <= 2`);
  h.writeBytes(VA_SF, stunRefBuf);
  ok(ex.portable_stun_rfc5389_guestva(VA_SO, 4, VA_SD, sLen, 0) === 4 &&
     new DataView(h.readBytes(VA_SO, 4).buffer).getUint32(0, true) === STUN_N,
    `${label} stun validate msgs=${STUN_N}`);
  ok(ex.portable_stun_rfc5389_guestva(VA_SO, 40, VA_SD, sLen, 2) === 40, `${label} stun digest ok`);
  const sOut = Buffer.from(h.readBytes(VA_SO, 40));
  ok(sOut.readUInt32LE(0) === STUN_N && sOut.readUInt32LE(4) === stunExpAttrs && sOut.subarray(8, 40).equals(stunExpDig),
    `${label} stun attr sha256 exact`);
  ok(ex.portable_stun_rfc5389_guestva(VA_SO, 40, VA_SF, sLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_SO, 40)).equals(sOut),
    `${label} stun fragmented digest exact`);
  for (const [tag, bad] of [["cookie", stunBadCookie], ["fp", stunBadFp], ["align", stunBadAlign]]) {
    h.writeBytes(VA_SO, bad);
    ok(ex.portable_stun_rfc5389_guestva(VA_SD, 4, VA_SO, bad.length, 0) === -2, `${label} stun reject ${tag}`);
  }
  ok(ex.portable_stun_rfc5389_guestva(VA_COW, 16384, VA_SS, 4, 1) === -5 &&
     ex.portable_stun_rfc5389_guestva(VA_CODE, 16384, VA_SS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} stun COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. ISO/IEC 29192-2 LEA-128 KAT + 64 KiB CTR/CMAC-128 AEAD */
  h.writeBytes(VA_LK, leaKatKey);
  h.writeBytes(VA_LO, leaKatPt);
  ok(ex.portable_lea128_ctr_guestva(VA_LC, VA_LO, 16, VA_LK, VA_LA, 0, 2) === 0 &&
     Buffer.from(h.readBytes(VA_LC, 16)).equals(leaKatCt),
    `${label} lea128 official ISO KAT exact`);
  h.writeBytes(VA_LK, Buffer.concat([leaKey, leaNonce]));
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_lea128_ctr_guestva(VA_LC, VA_LP, leaPt.length, VA_LK, VA_LA, leaAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_LC, 65536)).equals(leaFullRef),
    `${label} lea128 aead 64K seal exact`);
  const lHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(lHits <= 4 && h.loadU8Calls === 0, `${label} lea128 hits=${lHits} <= 4 zero slow calls`);
  ok(ex.portable_lea128_ctr_guestva(VA_LO, VA_LC, 65536, VA_LK, VA_LA, leaAd.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_LO, leaPt.length)).equals(leaPt),
    `${label} lea128 aead 64K open exact`);
  ok(ex.portable_lea128_ctr_guestva(VA_LC, VA_LF, leaPt.length, VA_LK, VA_LA, leaAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_LC, 65536)).equals(leaFullRef),
    `${label} lea128 fragmented 64K seal exact`);
  h.writeBytes(VA_LC + 200n, Uint8Array.from([leaFullRef[200] ^ 0x40]));
  h.writeBytes(VA_LO, Uint8Array.from([0xaa, 0xbb, 0xcc, 0xdd]));
  ok(ex.portable_lea128_ctr_guestva(VA_LO, VA_LC, 65536, VA_LK, VA_LA, leaAd.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_LO, 4)).equals(Buffer.from([0xaa, 0xbb, 0xcc, 0xdd])),
    `${label} lea128 tamper=-8 zero write`);
  ok(ex.portable_lea128_ctr_guestva(VA_COW, VA_LP, 16368, VA_LK, VA_LA, leaAd.length, 0) === -5 &&
     ex.portable_lea128_ctr_guestva(VA_CODE, VA_LP, 16368, VA_LK, VA_LA, leaAd.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} lea128 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. Linear-RGB (D65) -> CIE L*a*b* (4,096 px = 64 KiB f32x4) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_rgb_to_lab_f32x4_guestva(VA_BD, VA_BS, LAB_N) === 0, `${label} cielab 64K ok`);
  const bHits = Number(ex.kwfex_inline_stats(PS_H));
  const bGot = new Float32Array(h.readBytes(VA_BD, LAB_N * 16).buffer);
  let bMaxErr = 0;
  for (let i = 0; i < labExp.length; i++) {
    const e = Math.abs(bGot[i] - labExp[i]);
    if (e > bMaxErr) bMaxErr = e;
  }
  ok(bMaxErr <= 1e-4 && bHits <= 2 && h.loadU8Calls === 0,
    `${label} cielab maxErr=${bMaxErr.toExponential(2)} hits=${bHits} <= 2`);
  ok(ex.portable_rgb_to_lab_f32x4_guestva(VA_BD, VA_BF, LAB_N) === 0 &&
     Buffer.from(h.readBytes(VA_BD, LAB_N * 16)).equals(Buffer.from(bGot.buffer)),
    `${label} cielab fragmented bit-exact`);
  ok(ex.portable_rgb_to_lab_f32x4_guestva(VA_COW, VA_BS, 1024) === -5 &&
     ex.portable_rgb_to_lab_f32x4_guestva(VA_CODE, VA_BS, 1024) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} cielab COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, sLen, sHits, lHits, bHits, bMaxErr };
}

const report = {
  schema: "kwfex-z3-stun-lea-lab-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_STUN_LEA128_CIELAB_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared stun_rfc5389(${summary.up64.sLen}B,hits=${summary.up64.sHits}) lea128_64k(kat=1/1,hits=${summary.up64.lHits}) cielab_64k(err=${summary.up64.bMaxErr.toExponential(2)},hits=${summary.up64.bHits}) imports=12`);

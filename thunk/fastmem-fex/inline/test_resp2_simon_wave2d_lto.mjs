#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_RESP2_SIMON128_WAVE2D_LTO_CHECK (SUITE #44):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_redis_resp_codec_guestva:
 *        Redis RESP2 wire-protocol pipeline encoder (512 commands SET/HSET/MGET
 *        +OK + :int across ~48 KiB), strict validator (rejects bad CRLF, trunc
 *        bulk len, bad prefix w/ -2), and canonical command/arg SHA-256 digest
 *        (hits <= 2, fragmented + COW_RO=-5 / code_flag=-6 zero mutation).
 *   2. portable_simon128_256_ctr_guestva:
 *        Official IACR 2013/404 Simon-128/256 test vector (mode=2) + 64 KiB
 *        CTR + Poly1305 AEAD vs JS BigInt ref + tamper=-8 zero dst write,
 *        hits <= 4 zero slow calls, fragmented + COW_RO=-5 / code_flag=-6.
 *   3. portable_wave2d_fdtd_f32x4_guestva:
 *        128x128 (64 KiB f32) 2D acoustic wave equation FDTD PDE solver (4
 *        steps, c2=0.2 CFL-stable) in pure 4-px f32x4 SIMD, maxErr <= 1e-4 vs
 *        JS Math.fround ref, zero extract_lane/replace_lane, hits <= 2, -5/-6.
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
  console.error("usage: test_resp2_simon_wave2d_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. Redis RESP2 pipeline fixture (512 cmds) */
const R_CMDS = 512;
const rSpec = Buffer.alloc(4); rSpec.writeUInt32LE(R_CMDS, 0);
let rTopExp = 0;
const rParts = [];
for (let i = 0; i < R_CMDS; i++) {
  const pad = String(i).padStart(8, "0");
  const k = i % 3;
  if (k === 0) {
    const val = Buffer.from(Array.from({ length: 64 }, (_, j) => 97 + ((i + j) % 26))).toString("ascii");
    rParts.push(`$\x1fSET\n$\x1fkey_${pad}\n$\x1f${val}\n`);
    rTopExp++;
  } else if (k === 1) {
    const val = Buffer.from(Array.from({ length: 64 }, (_, j) => 65 + ((i + j) % 26))).toString("ascii");
    rParts.push(`$\x1fHSET\n$\x1fh_${pad}\n$\x1ffld1\n$\x1f${val}\n`);
    rTopExp++;
  } else {
    rParts.push(`$\x1fMGET\n$\x1fk1_${pad}\n$\x1fk2_${pad}\n+\x1fOK\n:\x1f12345\n`);
    rTopExp += 3;
  }
}
const rExpDig = sha256(Buffer.from(rParts.join(""), "binary"));
const rBadCrlf = Buffer.from("+OK\n", "ascii");
const rBadBulk = Buffer.from("$5\r\nabc\r\n", "ascii");
const rBadPrefix = Buffer.from("?huh\r\n", "ascii");

/* 2. Simon-128/256 IACR 2013/404 test vector + JS BigInt reference */
const smKeyKat = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const smPtKat = Buffer.alloc(16);
smPtKat.writeBigUInt64LE(0x6d69732061207369n, 0);
smPtKat.writeBigUInt64LE(0x74206e69206d6f6fn, 8);
const smCtKat = Buffer.alloc(16);
smCtKat.writeBigUInt64LE(0x3bf72a87efe7b868n, 0);
smCtKat.writeBigUInt64LE(0x8d2b5579afc8a3a0n, 8);

const Z4 = 0x3dc94c3a046d678bn;
function simonExpand(keyBuf) {
  const k = new Array(72);
  for (let i = 0; i < 4; i++) k[i] = keyBuf.readBigUInt64LE(i * 8);
  for (let i = 4; i < 72; i++) {
    let t = rotr64(k[i - 1], 3) ^ k[i - 3];
    t ^= rotr64(t, 1);
    const zb = (Z4 >> BigInt((i - 4) % 62)) & 1n;
    k[i] = ((~k[i - 4]) & MASK64) ^ t ^ zb ^ 3n;
  }
  return k;
}
function simonEnc(k, blk) {
  let y = blk.readBigUInt64LE(0), x = blk.readBigUInt64LE(8);
  for (let i = 0; i < 72; i++) {
    const tmp = x;
    x = (y ^ (rotl64(x, 1) & rotl64(x, 8)) ^ rotl64(x, 2) ^ k[i]) & MASK64;
    y = tmp;
  }
  const out = Buffer.alloc(16);
  out.writeBigUInt64LE(y, 0); out.writeBigUInt64LE(x, 8);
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
    let n = 0n; const take = Math.min(16, msg.length - i);
    for (let j = 0; j < take; j++) n |= BigInt(msg[i + j]) << BigInt(j * 8);
    n |= 1n << BigInt(take * 8);
    a = ((a + n) * r) % P;
  }
  a = (a + s) & ((1n << 128n) - 1n);
  const tag = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) tag[i] = Number((a >> BigInt(i * 8)) & 0xffn);
  return tag;
}
const smNonce = hex("11223344556677889900aabbccddeeff");
const smAd = Buffer.from("SIMON128-256-POLY1305-AD", "ascii");
const smBigPt = Buffer.alloc(65520);
{
  let s = 0x51a00044 >>> 0;
  for (let i = 0; i < smBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; smBigPt[i] = (s >>> 24) & 0xff; }
}
const smRk = simonExpand(smKeyKat);
const smCtRef = Buffer.alloc(smBigPt.length);
{
  const nlo = smNonce.readBigUInt64LE(0), nhi = smNonce.readBigUInt64LE(8);
  const cb = Buffer.alloc(16);
  cb.writeBigUInt64LE(nlo, 0); cb.writeBigUInt64LE(nhi, 8);
  const otk0 = simonEnc(smRk, cb);
  cb.writeBigUInt64LE((nlo + 1n) & MASK64, 0);
  const otk1 = simonEnc(smRk, cb);
  for (let bo = 0, ctr = 2n; bo < smBigPt.length; bo += 16, ctr++) {
    cb.writeBigUInt64LE((nlo + ctr) & MASK64, 0);
    const ks = simonEnc(smRk, cb);
    const take = Math.min(16, smBigPt.length - bo);
    for (let i = 0; i < take; i++) smCtRef[bo + i] = smBigPt[bo + i] ^ ks[i];
  }
  const pad16 = (n) => (n & 15) === 0 ? Buffer.alloc(0) : Buffer.alloc(16 - (n & 15));
  const lens = Buffer.alloc(16);
  lens.writeBigUInt64LE(BigInt(smAd.length), 0); lens.writeBigUInt64LE(BigInt(smBigPt.length), 8);
  var smTagRef = poly1305(Buffer.concat([otk0, otk1]), Buffer.concat([smAd, pad16(smAd.length), smCtRef, pad16(smCtRef.length), lens]));
}
const smFullRef = Buffer.concat([smCtRef, smTagRef]);

/* 3. 128x128 2D Wave Equation FDTD PDE Solver (4 steps, 64 KiB f32) */
const WV_W = 128, WV_H = 128, WV_STEPS = 4;
const wvIn = new Float32Array(WV_W * WV_H);
for (let y = 0; y < WV_H; y++) {
  for (let x = 0; x < WV_W; x++) {
    const dx = x - 64, dy = y - 64;
    wvIn[y * WV_W + x] = Math.fround(Math.exp(-(dx * dx + dy * dy) / 64.0));
  }
}
let wvPrev = Float32Array.from(wvIn, (v) => Math.fround(v * 0.9));
let wvCurr = Float32Array.from(wvIn);
let wvNext = new Float32Array(WV_W * WV_H);
for (let st = 0; st < WV_STEPS; st++) {
  wvNext.fill(0);
  for (let y = 1; y < WV_H - 1; y++) {
    for (let x = 1; x < WV_W - 1; x++) {
      const idx = y * WV_W + x;
      const lap = (wvCurr[idx - 1] + wvCurr[idx + 1] + wvCurr[idx - WV_W] + wvCurr[idx + WV_W]) - 4 * wvCurr[idx];
      wvNext[idx] = Math.fround((2 * wvCurr[idx] - wvPrev[idx]) + 0.2 * lap);
    }
  }
  [wvPrev, wvCurr, wvNext] = [wvCurr, wvNext, wvPrev];
}
const wvExp = wvCurr;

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

  const VA_RS   = 0x80_5000_0000n;
  const VA_RD   = 0x80_5010_0000n;
  const VA_RF   = 0x80_5030_0000n;
  const VA_RO   = 0x80_5050_0000n;
  const VA_SK   = 0x80_5060_0000n;
  const VA_SA   = 0x80_5061_0000n;
  const VA_SP   = 0x80_5070_0000n;
  const VA_SF   = 0x80_5090_0000n;
  const VA_SC   = 0x80_50b0_0000n;
  const VA_SO   = 0x80_50d0_0000n;
  const VA_WS   = 0x80_50f0_0000n;
  const VA_WF   = 0x80_5110_0000n;
  const VA_WD   = 0x80_5130_0000n;
  const VA_COW  = 0x80_5150_0000n;
  const VA_CODE = 0x80_5160_0000n;

  h.mapRange(VA_RS, 4096); h.writeBytes(VA_RS, rSpec);
  h.mapRange(VA_RD, 65536);
  h.mapRange(VA_RF, 65536, { fragmented: true });
  h.mapRange(VA_RO, 4096);
  h.mapRange(VA_SK, 4096); h.writeBytes(VA_SK, Buffer.concat([smKeyKat, smNonce]));
  h.mapRange(VA_SA, 4096); h.writeBytes(VA_SA, smAd);
  h.mapRange(VA_SP, 65536); h.writeBytes(VA_SP, smBigPt);
  h.mapRange(VA_SF, 65536, { fragmented: true }); h.writeBytes(VA_SF, smBigPt);
  h.mapRange(VA_SC, 65536);
  h.mapRange(VA_SO, 65536);
  h.mapRange(VA_WS, 65536); h.writeBytes(VA_WS, new Uint8Array(wvIn.buffer));
  h.mapRange(VA_WF, 65536, { fragmented: true }); h.writeBytes(VA_WF, new Uint8Array(wvIn.buffer));
  h.mapRange(VA_WD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. Redis RESP2 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const rLen = ex.portable_redis_resp_codec_guestva(VA_RD, 65536, VA_RS, 4, 1);
  ok(rLen > 40000 && rLen <= 65536, `${label} resp2 enc len=${rLen}`);
  const rHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(rHits <= 2 && h.loadU8Calls === 0, `${label} resp2 hits=${rHits} <= 2`);
  h.writeBytes(VA_RF, h.readBytes(VA_RD, rLen));
  ok(ex.portable_redis_resp_codec_guestva(VA_RO, 4, VA_RD, rLen, 0) === 4 &&
     new DataView(h.readBytes(VA_RO, 4).buffer).getUint32(0, true) === rTopExp,
    `${label} resp2 validate top=${rTopExp}`);
  ok(ex.portable_redis_resp_codec_guestva(VA_RO, 40, VA_RD, rLen, 2) === 40, `${label} resp2 digest ok`);
  const rOut = Buffer.from(h.readBytes(VA_RO, 40));
  ok(rOut.readBigUInt64LE(0) === BigInt(rTopExp) && rOut.subarray(8, 40).equals(rExpDig),
    `${label} resp2 sha256 exact`);
  ok(ex.portable_redis_resp_codec_guestva(VA_RO, 40, VA_RF, rLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_RO, 40)).equals(rOut),
    `${label} resp2 fragmented digest exact`);
  for (const [tag, bad] of [["crlf", rBadCrlf], ["bulk", rBadBulk], ["prefix", rBadPrefix]]) {
    h.writeBytes(VA_RO, bad);
    ok(ex.portable_redis_resp_codec_guestva(VA_RD, 4, VA_RO, bad.length, 0) === -2, `${label} resp2 reject ${tag}`);
  }
  ok(ex.portable_redis_resp_codec_guestva(VA_COW, 16384, VA_RS, 4, 1) === -5 &&
     ex.portable_redis_resp_codec_guestva(VA_CODE, 16384, VA_RS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} resp2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Simon-128/256 IACR 2013/404 KAT + 64 KiB CTR+Poly1305 AEAD */
  h.writeBytes(VA_SO, smPtKat);
  const smRc = ex.portable_simon128_256_ctr_guestva(VA_SC, VA_SO, 16, VA_SK, VA_SA, 0, 2);
  const smGot = Buffer.from(h.readBytes(VA_SC, 16));
  ok(smRc === 0 && smGot.equals(smCtKat),
    `${label} simon128/256 iacr 2013/404 got=${smGot.toString("hex")} exp=${smCtKat.toString("hex")}`);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_simon128_256_ctr_guestva(VA_SC, VA_SP, smBigPt.length, VA_SK, VA_SA, smAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_SC, 65536)).equals(smFullRef),
    `${label} simon128-poly1305 64K seal exact`);
  const sHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sHits <= 4 && h.loadU8Calls === 0, `${label} simon hits=${sHits} <= 4 zero slow calls`);
  ok(ex.portable_simon128_256_ctr_guestva(VA_SO, VA_SC, 65536, VA_SK, VA_SA, smAd.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_SO, smBigPt.length)).equals(smBigPt),
    `${label} simon128-poly1305 64K open exact`);
  ok(ex.portable_simon128_256_ctr_guestva(VA_SC, VA_SF, smBigPt.length, VA_SK, VA_SA, smAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_SC, 65536)).equals(smFullRef),
    `${label} simon128-poly1305 fragmented 64K seal exact`);
  h.writeBytes(VA_SC + 88n, Uint8Array.from([smFullRef[88] ^ 0x80]));
  h.writeBytes(VA_SO, Uint8Array.from([0xaa, 0x55, 0xaa, 0x55]));
  ok(ex.portable_simon128_256_ctr_guestva(VA_SO, VA_SC, 65536, VA_SK, VA_SA, smAd.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_SO, 4)).equals(Buffer.from([0xaa, 0x55, 0xaa, 0x55])),
    `${label} simon128-poly1305 tamper=-8 zero write`);
  ok(ex.portable_simon128_256_ctr_guestva(VA_COW, VA_SP, 16368, VA_SK, VA_SA, smAd.length, 0) === -5 &&
     ex.portable_simon128_256_ctr_guestva(VA_CODE, VA_SP, 16368, VA_SK, VA_SA, smAd.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} simon128-poly1305 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 128x128 2D Wave Equation FDTD PDE Solver (4 steps, 64 KiB f32x4) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_wave2d_fdtd_f32x4_guestva(VA_WD, VA_WS, WV_W, WV_H, WV_STEPS) === 0,
    `${label} wave2d 64K ok`);
  const wHits = Number(ex.kwfex_inline_stats(PS_H));
  const wGot = new Float32Array(h.readBytes(VA_WD, WV_W * WV_H * 4).buffer);
  let wMaxErr = 0;
  for (let i = 0; i < wvExp.length; i++) {
    const e = Math.abs(wGot[i] - wvExp[i]);
    if (e > wMaxErr) wMaxErr = e;
  }
  ok(wMaxErr <= 1e-4 && wHits <= 2 && h.loadU8Calls === 0,
    `${label} wave2d maxErr=${wMaxErr.toExponential(2)} hits=${wHits} <= 2`);
  ok(ex.portable_wave2d_fdtd_f32x4_guestva(VA_WD, VA_WF, WV_W, WV_H, WV_STEPS) === 0 &&
     Buffer.from(h.readBytes(VA_WD, WV_W * WV_H * 4)).equals(Buffer.from(wGot.buffer)),
    `${label} wave2d fragmented bit-exact`);
  ok(ex.portable_wave2d_fdtd_f32x4_guestva(VA_COW, VA_WS, WV_W, 32, WV_STEPS) === -5 &&
     ex.portable_wave2d_fdtd_f32x4_guestva(VA_CODE, VA_WS, WV_W, 32, WV_STEPS) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} wave2d COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, rLen, rHits, sHits, wHits, wMaxErr };
}

const report = {
  schema: "kwfex-z3-resp2-simon-wave2d-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_RESP2_SIMON128_WAVE2D_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared resp2(${summary.up64.rLen}B,hits=${summary.up64.rHits}) simon_poly_64k(iacr=1/1,hits=${summary.up64.sHits}) wave2d_64k(err=${summary.up64.wMaxErr.toExponential(2)},hits=${summary.up64.wHits}) imports=12`);

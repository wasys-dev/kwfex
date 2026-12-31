#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_DWT53_AES256GCM_HASHBATCH_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_dwt53_2d_v128_guestva:
 *        ISO 15444-1 JPEG 2000 2D reversible Le Gall 5/3 lifting wavelet
 *        (forward & exact lossless inverse, 128x128 i16, v128 i16x8 column
 *        pass), exact subband match vs JS ref + lossless inv(fwd(x))==x,
 *        contig (hits <= 2) & 100% fragmented PFNs, COW_RO=-5/code=-6.
 *   2. portable_pbkdf2_aes256_gcm_guestva:
 *        RFC 8018 PBKDF2-HMAC-SHA256 + AES-256-GCM 64 KiB AEAD (seal/open +
 *        tamper=-8 before any dst write), bit-exact vs node:crypto.pbkdf2Sync
 *        + createCipheriv('aes-256-gcm'), hits <= 3, COW_RO=-5/code=-6.
 *   3. portable_hash_batch3_guestva:
 *        Single-pass 64 KiB MurmurHash3_x64_128 + FNV-1a-64 + CRC32C batch
 *        checksummer (0/15/16/65536 B), contig (hits <= 2) & fragmented PFNs,
 *        COW_RO=-5/code=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash, pbkdf2Sync } from "node:crypto";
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
  console.error("usage: test_dwt53_aes256gcm_hashbatch_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. DWT 5/3 128x128 i16 reference */
const DWT_N = 128;
const dwtSrc = new Int16Array(DWT_N * DWT_N);
{
  let s = 0xd5302027 >>> 0;
  for (let i = 0; i < dwtSrc.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    dwtSrc[i] = ((s >>> 20) & 0x0fff) - 2048;
  }
}
const dwtSrcSha = sha256Hex(new Uint8Array(dwtSrc.buffer));
const dwtFwdExp = (() => {
  const img = new Int16Array(dwtSrc);
  const half = DWT_N >> 1;
  const ev = new Int16Array(half), od = new Int16Array(half);
  for (let r = 0; r < DWT_N; r++) {
    for (let k = 0; k < half; k++) { ev[k] = img[r * DWT_N + k * 2]; od[k] = img[r * DWT_N + k * 2 + 1]; }
    for (let k = 0; k < half; k++) od[k] -= (ev[k] + ev[k + 1 < half ? k + 1 : k]) >> 1;
    for (let k = 0; k < half; k++) ev[k] += (od[k > 0 ? k - 1 : 0] + od[k] + 2) >> 2;
    for (let k = 0; k < half; k++) { img[r * DWT_N + k] = ev[k]; img[r * DWT_N + half + k] = od[k]; }
  }
  const ev2 = new Int16Array(half * DWT_N), od2 = new Int16Array(half * DWT_N);
  for (let r = 0; r < half; r++) {
    for (let c = 0; c < DWT_N; c++) { ev2[r * DWT_N + c] = img[r * 2 * DWT_N + c]; od2[r * DWT_N + c] = img[(r * 2 + 1) * DWT_N + c]; }
  }
  for (let r = 0; r < half; r++) {
    const r1 = r + 1 < half ? r + 1 : r;
    for (let c = 0; c < DWT_N; c++) od2[r * DWT_N + c] -= (ev2[r * DWT_N + c] + ev2[r1 * DWT_N + c]) >> 1;
  }
  for (let r = 0; r < half; r++) {
    const r0 = r > 0 ? r - 1 : 0;
    for (let c = 0; c < DWT_N; c++) ev2[r * DWT_N + c] += (od2[r0 * DWT_N + c] + od2[r * DWT_N + c] + 2) >> 2;
  }
  for (let r = 0; r < half; r++) {
    for (let c = 0; c < DWT_N; c++) { img[r * DWT_N + c] = ev2[r * DWT_N + c]; img[(half + r) * DWT_N + c] = od2[r * DWT_N + c]; }
  }
  return img;
})();
const dwtFwdSha = sha256Hex(new Uint8Array(dwtFwdExp.buffer));

/* 2. PBKDF2-HMAC-SHA256 + AES-256-GCM 64 KiB via node:crypto */
const gPwd = Buffer.from("kwfex-pbkdf2-aes256-gcm-pwd");
const gSalt = Buffer.from("salt-2027-01-01!");
const gIv = Buffer.from([0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b]);
const gAad = Buffer.from("kwfex-gcm-aad-header-v1");
const gIters = 16;
const gKey = pbkdf2Sync(gPwd, gSalt, gIters, 32, "sha256");
const gPt = new Uint8Array(65536);
{
  let s = 0x9c0a2027 >>> 0;
  for (let i = 0; i < 65536; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; gPt[i] = (s >>> 24) & 0xff; }
}
const gCip = createCipheriv("aes-256-gcm", gKey, gIv);
gCip.setAAD(gAad);
const gCtExp = Buffer.concat([gCip.update(gPt), gCip.final()]);
const gTagExp = gCip.getAuthTag();
const gCtSha = sha256Hex(gCtExp);
const gPtSha = sha256Hex(gPt);
const gTagHex = gTagExp.toString("hex");

/* 3. MurmurHash3_x64_128 + FNV-1a-64 + CRC32C JS BigInt ref */
const M64 = 0xffffffffffffffffn;
const rotl64 = (x, s) => ((x << BigInt(s)) | (x >> BigInt(64 - s))) & M64;
const fmix64 = (k) => {
  k ^= k >> 33n; k = (k * 0xff51afd7ed558ccdn) & M64;
  k ^= k >> 33n; k = (k * 0xc4ceb9fe1a85ec53n) & M64;
  k ^= k >> 33n; return k & M64;
};
function refHashBatch3(data, seed) {
  const c1 = 0x87c37b91114253d5n, c2 = 0x4cf5ad432745937fn;
  let h1 = BigInt(seed >>> 0), h2 = BigInt(seed >>> 0);
  let fnv = 0xcbf29ce484222325n;
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    fnv = ((fnv ^ BigInt(data[i])) * 0x100000001b3n) & M64;
    crc ^= data[i];
    for (let b = 0; b < 8; b++) crc = (crc & 1) ? ((crc >>> 1) ^ 0x82f63b78) >>> 0 : (crc >>> 1);
  }
  const nblocks = data.length >>> 4;
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  for (let i = 0; i < nblocks; i++) {
    let k1 = dv.getBigUint64(i * 16, true);
    let k2 = dv.getBigUint64(i * 16 + 8, true);
    k1 = (k1 * c1) & M64; k1 = rotl64(k1, 31); k1 = (k1 * c2) & M64; h1 ^= k1;
    h1 = rotl64(h1, 27); h1 = (h1 + h2) & M64; h1 = (h1 * 5n + 0x52dce729n) & M64;
    k2 = (k2 * c2) & M64; k2 = rotl64(k2, 33); k2 = (k2 * c1) & M64; h2 ^= k2;
    h2 = rotl64(h2, 31); h2 = (h2 + h1) & M64; h2 = (h2 * 5n + 0x38495ab5n) & M64;
  }
  const tail = data.subarray(nblocks * 16);
  let k1 = 0n, k2 = 0n;
  for (let i = Math.min(tail.length, 15) - 1; i >= 8; i--) k2 = (k2 << 8n) | BigInt(tail[i]);
  if (tail.length > 8) { k2 = (k2 * c2) & M64; k2 = rotl64(k2, 33); k2 = (k2 * c1) & M64; h2 ^= k2; }
  for (let i = Math.min(tail.length, 8) - 1; i >= 0; i--) k1 = (k1 << 8n) | BigInt(tail[i]);
  if (tail.length > 0) { k1 = (k1 * c1) & M64; k1 = rotl64(k1, 31); k1 = (k1 * c2) & M64; h1 ^= k1; }
  h1 ^= BigInt(data.length); h2 ^= BigInt(data.length);
  h1 = (h1 + h2) & M64; h2 = (h2 + h1) & M64;
  h1 = fmix64(h1); h2 = fmix64(h2);
  h1 = (h1 + h2) & M64; h2 = (h2 + h1) & M64;
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setBigUint64(0, h1, true);
  odv.setBigUint64(8, h2, true);
  odv.setBigUint64(16, fnv, true);
  odv.setUint32(24, (~crc) >>> 0, true);
  return Buffer.from(out).toString("hex");
}
const hbSeed = 0x13572468;
const hbVecs = [0, 15, 16, 65536].map((n) => [n, refHashBatch3(gPt.subarray(0, n), hbSeed)]);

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

  const VA_DWT_S = 0x80_0100_0000n;
  const VA_DWT_D = 0x80_0110_0000n;
  const VA_DWT_F = 0x80_0120_0000n;
  const VA_CTRL  = 0x80_0140_0000n;
  const VA_PT    = 0x80_0150_0000n;
  const VA_PTF   = 0x80_0170_0000n;
  const VA_CT    = 0x80_0190_0000n;
  const VA_OUT   = 0x80_01b0_0000n;
  const VA_H32   = 0x80_01d0_0000n;
  const VA_COW   = 0x80_01e0_0000n;
  const VA_CODE  = 0x80_01f0_0000n;

  h.mapRange(VA_DWT_S, DWT_N * DWT_N * 2); h.writeBytes(VA_DWT_S, new Uint8Array(dwtSrc.buffer));
  h.mapRange(VA_DWT_D, DWT_N * DWT_N * 2);
  h.mapRange(VA_DWT_F, DWT_N * DWT_N * 2, { fragmented: true });
  h.mapRange(VA_CTRL, 4096);
  h.writeBytes(VA_CTRL, gPwd);
  h.writeBytes(VA_CTRL + BigInt(gPwd.length), gSalt);
  h.writeBytes(VA_CTRL + BigInt(gPwd.length + gSalt.length), gIv);
  h.writeBytes(VA_CTRL + BigInt(gPwd.length + gSalt.length + 12), gAad);
  h.mapRange(VA_PT, 65536); h.writeBytes(VA_PT, gPt);
  h.mapRange(VA_PTF, 65536, { fragmented: true }); h.writeBytes(VA_PTF, gPt);
  h.mapRange(VA_CT, 65536 + 4096); /* dst||tag */
  h.mapRange(VA_OUT, 65536);
  h.mapRange(VA_H32, 4096);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* DWT 5/3 forward + exact lossless inverse */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_dwt53_2d_v128_guestva(VA_DWT_D, VA_DWT_S, DWT_N, DWT_N, 0) === 0 &&
     sha256Hex(h.readBytes(VA_DWT_D, DWT_N * DWT_N * 2)) === dwtFwdSha,
    `${label} dwt53 fwd exact`);
  const dwtHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(dwtHits <= 2 && h.loadU8Calls === 0, `${label} dwt53 hits=${dwtHits} <= 2`);
  ok(ex.portable_dwt53_2d_v128_guestva(VA_DWT_F, VA_DWT_D, DWT_N, DWT_N, 1) === 0 &&
     sha256Hex(h.readBytes(VA_DWT_F, DWT_N * DWT_N * 2)) === dwtSrcSha,
    `${label} dwt53 inv lossless round-trip (fragmented) exact`);
  ok(ex.portable_dwt53_2d_v128_guestva(VA_COW, VA_DWT_S, 64, 128, 0) === -5 &&
     ex.portable_dwt53_2d_v128_guestva(VA_CODE, VA_DWT_S, 64, 128, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} dwt53 COW_RO=-5 code_flag=-6 zero mutation`);

  /* PBKDF2-HMAC-SHA256 + AES-256-GCM 64 KiB */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_pbkdf2_aes256_gcm_guestva(
       VA_CT, VA_PT, 65536, VA_CTRL, gPwd.length, gSalt.length, gAad.length,
       VA_CT + 65536n, gIters, 0) === 0,
    `${label} pbkdf2+aes256-gcm seal ok`);
  const gcmHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(gcmHits <= 3 && h.loadU8Calls === 0, `${label} pbkdf2+aes256-gcm hits=${gcmHits} <= 3`);
  ok(sha256Hex(h.readBytes(VA_CT, 65536)) === gCtSha &&
     Buffer.from(h.readBytes(VA_CT + 65536n, 16)).toString("hex") === gTagHex,
    `${label} pbkdf2+aes256-gcm seal matches node:crypto`);
  ok(ex.portable_pbkdf2_aes256_gcm_guestva(
       VA_OUT, VA_CT, 65536, VA_CTRL, gPwd.length, gSalt.length, gAad.length,
       VA_CT + 65536n, gIters, 1) === 0 &&
     sha256Hex(h.readBytes(VA_OUT, 65536)) === gPtSha,
    `${label} pbkdf2+aes256-gcm open round-trip exact`);
  h.writeBytes(VA_CT + 200n, Uint8Array.from([gCtExp[200] ^ 0x01]));
  ok(ex.portable_pbkdf2_aes256_gcm_guestva(
       VA_OUT, VA_CT, 65536, VA_CTRL, gPwd.length, gSalt.length, gAad.length,
       VA_CT + 65536n, gIters, 1) === -8 &&
     ex.portable_pbkdf2_aes256_gcm_guestva(
       VA_COW, VA_PT, 16384, VA_CTRL, gPwd.length, gSalt.length, gAad.length,
       VA_COW + 12288n, gIters, 0) === -5 &&
     ex.portable_pbkdf2_aes256_gcm_guestva(
       VA_CODE, VA_PT, 16384, VA_CTRL, gPwd.length, gSalt.length, gAad.length,
       VA_CODE + 12288n, gIters, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} pbkdf2+aes256-gcm tamper=-8 COW_RO=-5 code_flag=-6 zero mutation`);

  /* MurmurHash3_x64_128 + FNV-1a-64 + CRC32C batch checksummer */
  h.loadU8Calls = 0;
  for (const [n, exp] of hbVecs) {
    ex.kwfex_inline_reset_stats();
    ok(ex.portable_hash_batch3_guestva(VA_H32, VA_PT, n, hbSeed) === 0 &&
       Buffer.from(h.readBytes(VA_H32, 32)).toString("hex") === exp,
      `${label} hash_batch3 len=${n} exact`);
  }
  const hbHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(hbHits <= 2 && h.loadU8Calls === 0 && h.stores === 0, `${label} hash_batch3 64K hits=${hbHits} <= 2`);
  ok(ex.portable_hash_batch3_guestva(VA_H32, VA_PTF, 65536, hbSeed) === 0 &&
     Buffer.from(h.readBytes(VA_H32, 32)).toString("hex") === hbVecs[hbVecs.length - 1][1],
    `${label} hash_batch3 64K fragmented exact`);
  ok(ex.portable_hash_batch3_guestva(VA_COW + 12288n, VA_PT, 1024, hbSeed) === -5 &&
     ex.portable_hash_batch3_guestva(VA_CODE + 12288n, VA_PT, 1024, hbSeed) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} hash_batch3 COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, dwtHits, gcmHits, hbHits };
}

const report = {
  schema: "kwfex-z3-dwt53-aes256gcm-hashbatch-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_DWT53_AES256GCM_HASHBATCH_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared dwt53_128(hits=${summary.up64.dwtHits}) pbkdf2_aes256_gcm_64k(hits=${summary.up64.gcmHits},tamper=-8) hash_batch3_64k(hits=${summary.up64.hbHits}) imports=12`);

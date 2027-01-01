#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_BENCODE_BLAKE3_VERLET_LTO_CHECK (SUITE #40 — MILESTONE!):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_bencode_torrent_guestva:
 *        Strict BEP-3 Bencode canonical encoder (250 file dicts across ~45 KiB),
 *        strict validator (rejects i01e, i-0e, unsorted dict keys, truncated
 *        byte-strings w/ -2), and canonical SHA-256 infohash + item count
 *        (hits <= 2, fragmented + COW_RO=-5 / code_flag=-6 zero mutation).
 *   2. portable_blake3_tree_guestva:
 *        Official BLAKE3-256 (1024 B chunks + binary Merkle tree) verified
 *        bit-exact on len=0, len=3 (00 01 02), len=1025 (i%251), and 64 KiB
 *        (64-chunk Merkle tree) vs JS scalar reference, hits <= 2 zero slow
 *        calls, fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_verlet_particles_f32x4_guestva:
 *        4,096 particles (1,024 x f32x4 SOA = 64 KiB) Velocity-Verlet
 *        integrator + branchless box reflection & damping (8 substeps),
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
  console.error("usage: test_bencode_blake3_verlet_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. BEP-3 Bencode canonical fixture (250 file dicts) */
const BEN_NF = 250;
const benSpec = Buffer.alloc(4); benSpec.writeUInt32LE(BEN_NF, 0);
const benBadLead0 = Buffer.from("i01e", "ascii");
const benBadNeg0 = Buffer.from("i-0e", "ascii");
const benBadUnsorted = Buffer.from("d1:bi1e1:ai2ee", "ascii");
const benBadTrunc = Buffer.from("10:abc", "ascii");

/* 2. Official BLAKE3-256 test vectors + JS scalar reference */
const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const B3_PERM = [2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8];
const rotr32 = (x, s) => ((x >>> s) | (x << (32 - s))) >>> 0;
function b3G(s, a, b, c, d, mx, my) {
  s[a] = (s[a] + s[b] + mx) >>> 0; s[d] = rotr32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;      s[b] = rotr32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) >>> 0; s[d] = rotr32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;      s[b] = rotr32(s[b] ^ s[c], 7);
}
function b3Compress(cv, mIn, blen, ctr, flags) {
  const s = new Uint32Array(16);
  s.set(cv, 0); s.set(B3_IV.subarray(0, 4), 8);
  s[12] = ctr >>> 0; s[13] = Math.floor(ctr / 2**32) >>> 0;
  s[14] = blen >>> 0; s[15] = flags >>> 0;
  let m = Uint32Array.from(mIn);
  for (let r = 0; r < 7; r++) {
    b3G(s,0,4,8,12,m[0],m[1]); b3G(s,1,5,9,13,m[2],m[3]);
    b3G(s,2,6,10,14,m[4],m[5]); b3G(s,3,7,11,15,m[6],m[7]);
    b3G(s,0,5,10,15,m[8],m[9]); b3G(s,1,6,11,12,m[10],m[11]);
    b3G(s,2,7,8,13,m[12],m[13]); b3G(s,3,4,9,14,m[14],m[15]);
    if (r < 6) { const t = new Uint32Array(16); for (let i = 0; i < 16; i++) t[i] = m[B3_PERM[i]]; m = t; }
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i++) out[i] = (s[i] ^ s[i + 8]) >>> 0;
  return out;
}
function blake3Ref(buf) {
  const nChunks = buf.length === 0 ? 1 : Math.ceil(buf.length / 1024);
  const stack = [];
  let cv;
  for (let c = 0; c < nChunks; c++) {
    cv = new Uint32Array(B3_IV);
    const coff = c * 1024;
    const clen = buf.length === 0 ? 0 : Math.min(1024, buf.length - coff);
    const nBlk = clen === 0 ? 1 : Math.ceil(clen / 64);
    for (let b = 0; b < nBlk; b++) {
      const boff = coff + b * 64;
      const blen = clen === 0 ? 0 : Math.min(64, clen - b * 64);
      const blk = Buffer.alloc(64);
      if (blen > 0) buf.copy(blk, 0, boff, boff + blen);
      const m = new Uint32Array(16);
      for (let i = 0; i < 16; i++) m[i] = blk.readUInt32LE(i * 4);
      const fl = (b === 0 ? 1 : 0) | (b === nBlk - 1 ? 2 : 0) | ((nChunks === 1 && b === nBlk - 1) ? 8 : 0);
      cv = b3Compress(cv, m, blen, c, fl);
    }
    if (c < nChunks - 1) {
      let tc = c + 1;
      while ((tc & 1) === 0 && stack.length > 0) {
        const left = stack.pop();
        const pm = new Uint32Array(16); pm.set(left, 0); pm.set(cv, 8);
        cv = b3Compress(B3_IV, pm, 64, 0, 4);
        tc >>>= 1;
      }
      stack.push(cv);
    } else {
      while (stack.length > 0) {
        const left = stack.pop();
        const pm = new Uint32Array(16); pm.set(left, 0); pm.set(cv, 8);
        cv = b3Compress(B3_IV, pm, 64, 0, stack.length === 0 ? 12 : 4);
      }
    }
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) out.writeUInt32LE(cv[i], i * 4);
  return out;
}
const b3EmptyExp = hex("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
const b3In3 = Buffer.from([0, 1, 2]);
const b3In3Exp = hex("e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f");
const b3In1025 = Buffer.from(Array.from({ length: 1025 }, (_, i) => i % 251));
const b3In1025Exp = hex("d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444");
const b3Big = Buffer.from(Array.from({ length: 65536 }, (_, i) => i % 251));
const b3BigExp = blake3Ref(b3Big);

/* 3. Velocity-Verlet particle integrator (4,096 particles = 64 KiB, 8 substeps) */
const P_GROUPS = 1024, P_SUB = 8;
const pIn = new Float32Array(P_GROUPS * 16);
{
  let s = 0x40400040 >>> 0;
  for (let g = 0; g < P_GROUPS; g++) {
    for (let l = 0; l < 4; l++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      pIn[g*16 + l] = Math.fround((((s >>> 16) & 0x3ff) - 512) / 64.0);
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      pIn[g*16 + 4 + l] = Math.fround((((s >>> 16) & 0x3ff) - 512) / 64.0);
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      pIn[g*16 + 8 + l] = Math.fround((((s >>> 16) & 0x3ff) - 512) / 32.0);
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      pIn[g*16 + 12 + l] = Math.fround((((s >>> 16) & 0x3ff) - 512) / 32.0);
    }
  }
}
const pExp = new Float32Array(P_GROUPS * 16);
{
  const dt = Math.fround(0.016), gy = Math.fround(-9.81);
  const h = Math.fround(0.5 * dt * dt * gy), gdt = Math.fround(gy * dt);
  const bmin = Math.fround(-10.0), bmax = Math.fround(10.0), damp = Math.fround(-0.85);
  for (let g = 0; g < P_GROUPS; g++) {
    for (let l = 0; l < 4; l++) {
      let px = pIn[g*16+l], py = pIn[g*16+4+l], vx = pIn[g*16+8+l], vy = pIn[g*16+12+l];
      for (let s = 0; s < P_SUB; s++) {
        px = Math.fround(px + Math.fround(vx * dt));
        py = Math.fround(Math.fround(py + Math.fround(vy * dt)) + h);
        vy = Math.fround(vy + gdt);
        if (px < bmin) { px = bmin; vx = Math.fround(vx * damp); }
        if (px > bmax) { px = bmax; vx = Math.fround(vx * damp); }
        if (py < bmin) { py = bmin; vy = Math.fround(vy * damp); }
        if (py > bmax) { py = bmax; vy = Math.fround(vy * damp); }
      }
      pExp[g*16+l] = px; pExp[g*16+4+l] = py; pExp[g*16+8+l] = vx; pExp[g*16+12+l] = vy;
    }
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

  const VA_BS   = 0x80_4000_0000n;
  const VA_BD   = 0x80_4010_0000n;
  const VA_BF   = 0x80_4030_0000n;
  const VA_BO   = 0x80_4050_0000n;
  const VA_H3S  = 0x80_4060_0000n;
  const VA_H3F  = 0x80_4080_0000n;
  const VA_H3D  = 0x80_40a0_0000n;
  const VA_PS   = 0x80_40b0_0000n;
  const VA_PF   = 0x80_40d0_0000n;
  const VA_PD   = 0x80_40f0_0000n;
  const VA_COW  = 0x80_4110_0000n;
  const VA_CODE = 0x80_4120_0000n;

  h.mapRange(VA_BS, 4096); h.writeBytes(VA_BS, benSpec);
  h.mapRange(VA_BD, 65536);
  h.mapRange(VA_BF, 65536, { fragmented: true });
  h.mapRange(VA_BO, 4096);
  h.mapRange(VA_H3S, 65536); h.writeBytes(VA_H3S, b3Big);
  h.mapRange(VA_H3F, 65536, { fragmented: true }); h.writeBytes(VA_H3F, b3Big);
  h.mapRange(VA_H3D, 4096);
  h.mapRange(VA_PS, 65536); h.writeBytes(VA_PS, new Uint8Array(pIn.buffer));
  h.mapRange(VA_PF, 65536, { fragmented: true }); h.writeBytes(VA_PF, new Uint8Array(pIn.buffer));
  h.mapRange(VA_PD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. BEP-3 Bencode */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const bLen = ex.portable_bencode_torrent_guestva(VA_BD, 65536, VA_BS, 4, 1);
  ok(bLen > 40000 && bLen <= 65536, `${label} bencode enc len=${bLen}`);
  const bHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(bHits <= 2 && h.loadU8Calls === 0, `${label} bencode hits=${bHits} <= 2`);
  const bBytes = Buffer.from(h.readBytes(VA_BD, bLen));
  h.writeBytes(VA_BF, bBytes);
  ok(ex.portable_bencode_torrent_guestva(VA_BO, 4, VA_BD, bLen, 0) === 4, `${label} bencode validate ok`);
  const bItems = new DataView(h.readBytes(VA_BO, 4).buffer).getUint32(0, true);
  ok(ex.portable_bencode_torrent_guestva(VA_BO, 40, VA_BD, bLen, 2) === 40, `${label} bencode digest ok`);
  const bOut = Buffer.from(h.readBytes(VA_BO, 40));
  ok(bOut.readBigUInt64LE(0) === BigInt(bItems) && bOut.subarray(8, 40).equals(sha256(bBytes)),
    `${label} bencode infohash exact items=${bItems}`);
  ok(ex.portable_bencode_torrent_guestva(VA_BO, 40, VA_BF, bLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_BO, 40)).equals(bOut),
    `${label} bencode fragmented digest exact`);
  for (const [tag, bad] of [["i01e", benBadLead0], ["i-0e", benBadNeg0], ["unsorted", benBadUnsorted], ["trunc", benBadTrunc]]) {
    h.writeBytes(VA_BO, bad);
    ok(ex.portable_bencode_torrent_guestva(VA_BD, 4, VA_BO, bad.length, 0) === -2, `${label} bencode reject ${tag}`);
  }
  ok(ex.portable_bencode_torrent_guestva(VA_COW, 16384, VA_BS, 4, 1) === -5 &&
     ex.portable_bencode_torrent_guestva(VA_CODE, 16384, VA_BS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} bencode COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Official BLAKE3-256 Merkle tree */
  ok(ex.portable_blake3_tree_guestva(VA_H3D, VA_H3S, 0) === 32 &&
     Buffer.from(h.readBytes(VA_H3D, 32)).equals(b3EmptyExp),
    `${label} blake3 len=0 official kat exact`);
  h.writeBytes(VA_BO, b3In3);
  ok(ex.portable_blake3_tree_guestva(VA_H3D, VA_BO, 3) === 32 &&
     Buffer.from(h.readBytes(VA_H3D, 32)).equals(b3In3Exp),
    `${label} blake3 len=3 official kat exact`);
  ok(ex.portable_blake3_tree_guestva(VA_H3D, VA_H3S, 1025) === 32 &&
     Buffer.from(h.readBytes(VA_H3D, 32)).equals(b3In1025Exp),
    `${label} blake3 len=1025 official 2-chunk kat exact`);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_blake3_tree_guestva(VA_H3D, VA_H3S, 65536) === 32 &&
     Buffer.from(h.readBytes(VA_H3D, 32)).equals(b3BigExp),
    `${label} blake3 64K 64-chunk tree exact`);
  const h3Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(h3Hits <= 2 && h.loadU8Calls === 0, `${label} blake3 hits=${h3Hits} <= 2 zero slow calls`);
  ok(ex.portable_blake3_tree_guestva(VA_H3D, VA_H3F, 65536) === 32 &&
     Buffer.from(h.readBytes(VA_H3D, 32)).equals(b3BigExp),
    `${label} blake3 fragmented 64K exact`);
  ok(ex.portable_blake3_tree_guestva(VA_COW + 12280n, VA_H3S, 64) === -5 &&
     ex.portable_blake3_tree_guestva(VA_CODE + 12280n, VA_H3S, 64) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} blake3 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. Velocity-Verlet particle integrator (4,096 particles, 8 substeps, 64 KiB f32x4) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_verlet_particles_f32x4_guestva(VA_PD, VA_PS, P_GROUPS, P_SUB) === 0,
    `${label} verlet 64K ok`);
  const pHits = Number(ex.kwfex_inline_stats(PS_H));
  const pGot = new Float32Array(h.readBytes(VA_PD, P_GROUPS * 64).buffer);
  let pMaxErr = 0;
  for (let i = 0; i < pExp.length; i++) {
    const e = Math.abs(pGot[i] - pExp[i]);
    if (e > pMaxErr) pMaxErr = e;
  }
  ok(pMaxErr <= 1e-4 && pHits <= 2 && h.loadU8Calls === 0,
    `${label} verlet maxErr=${pMaxErr.toExponential(2)} hits=${pHits} <= 2`);
  ok(ex.portable_verlet_particles_f32x4_guestva(VA_PD, VA_PF, P_GROUPS, P_SUB) === 0 &&
     Buffer.from(h.readBytes(VA_PD, P_GROUPS * 64)).equals(Buffer.from(pGot.buffer)),
    `${label} verlet fragmented bit-exact`);
  ok(ex.portable_verlet_particles_f32x4_guestva(VA_COW, VA_PS, 256, P_SUB) === -5 &&
     ex.portable_verlet_particles_f32x4_guestva(VA_CODE, VA_PS, 256, P_SUB) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} verlet COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, bLen, bHits, bItems, h3Hits, pHits, pMaxErr };
}

const report = {
  schema: "kwfex-z3-bencode-blake3-verlet-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_BENCODE_BLAKE3_VERLET_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared bencode(${summary.up64.bLen}B,items=${summary.up64.bItems},hits=${summary.up64.bHits}) blake3_tree_64k(kat=3/3,hits=${summary.up64.h3Hits}) verlet_64k(err=${summary.up64.pMaxErr.toExponential(2)},hits=${summary.up64.pHits}) imports=12`);

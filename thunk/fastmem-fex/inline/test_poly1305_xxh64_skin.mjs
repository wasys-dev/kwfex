#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_POLY1305_XXH64_SKIN_CHECK:
 *   1. portable_poly1305_mac_guestva:
 *        RFC 8439 Poly1305 one-time authenticator (26-bit limb donna-32).
 *        Verified vs exact RFC 8439 §2.5.2 test vector AND JS BigInt exact
 *        mod (2^130 - 5) across 64 KiB + partial tail + COW_RO=-5/code_flag=-6.
 *   2. portable_xxhash64_guestva:
 *        XXH64 4-stripe parallel 64-bit hash over hoisted 16-page spans.
 *        Verified vs exact JS BigInt XXH64 reference (and official empty-string
 *        digest ef46db3751d8e999) across "", "abc", 64 KiB (seed=0 and
 *        seed=0x9e3779b185ebca87) + COW_RO=-5/code_flag=-6.
 *   3. portable_skinned_mesh_4bone_v128_guestva:
 *        3D game-engine 4-bone linear-blend skeletal animation skinning
 *        (N=2,048 vertices, 64 bones, f32x4 SIMD128, zero extract/replace_lane).
 *        Bit-exact SHA-256 parity vs JS Math.fround reference + speedup +
 *        OOB bone index rejection (-3) + COW_RO=-5/code_flag=-6.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_poly1305_xxh64_skin.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 128n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 128, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastSt = 0;
    this.stores = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapRange(vaBase, byteLen, { write = true, lastPageFault = null, fillByte = 0 } = {}) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    const u8 = this.bytes();
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
      const f = p === nPages - 1 ? lastPageFault : null;
      u8.fill(f === "cow" ? 0x33 : f === "code" ? 0x44 : fillByte, Number(off), Number(off + PAGE_SIZE));
      this.pageMap.set(base, off);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      if (write && f !== "cow") {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, f === "code" ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
      } else {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
      }
    }
  }
  writeBytes(vaBase, src) {
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < src.length; i++) {
      const va = base0 + BigInt(i);
      u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))] = src[i];
    }
  }
  readBytes(vaBase, len) {
    const out = new Uint8Array(len);
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < len; i++) {
      const va = base0 + BigInt(i);
      out[i] = u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))];
    }
    return out;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: (va) => {
          const off = this.pageMap.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
          if (off === undefined) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(off + (BigInt(va) & PAGE_MASK))];
        },
        load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => { this.stores++; return 0; },
        store_u16: () => { this.stores++; return 0; },
        store_u32: () => { this.stores++; return 0; },
        store_u64: () => { this.stores++; return 0; },
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

function measureMedianUs(fn, warmup = 3, iters = 9) {
  for (let i = 0; i < warmup; i++) fn();
  const s = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    s.push((performance.now() - t0) * 1000);
  }
  s.sort((a, b) => a - b);
  return Number(s[Math.floor(s.length / 2)].toFixed(2));
}

/* 1. Exact BigInt Poly1305 reference + RFC 8439 §2.5.2 vector */
function poly1305Ref(msg, key) {
  const leBig = (buf) => {
    let x = 0n;
    for (let i = buf.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(buf[i]);
    return x;
  };
  const rBytes = Uint8Array.from(key.subarray(0, 16));
  rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
  rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
  const r = leBig(rBytes);
  const s = leBig(key.subarray(16, 32));
  const P = (1n << 130n) - 5n;
  let a = 0n;
  for (let i = 0; i < msg.length; i += 16) {
    const chunk = msg.subarray(i, Math.min(i + 16, msg.length));
    const blk = new Uint8Array(chunk.length + 1);
    blk.set(chunk, 0);
    blk[chunk.length] = 1;
    a = ((a + leBig(blk)) * r) % P;
  }
  a = (a + s) & ((1n << 128n) - 1n);
  const out = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) out[i] = Number((a >> BigInt(i * 8)) & 0xffn);
  return out;
}
const rfc8439Key = Buffer.from("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", "hex");
const rfc8439Msg = Buffer.from("Cryptographic Forum Research Group", "ascii");
const rfc8439Tag = "a8061dc1305136c6c22b8baf0c0127a9";
assert.equal(poly1305Ref(rfc8439Msg, rfc8439Key).toString("hex"), rfc8439Tag, "Poly1305 ref matches RFC 8439 2.5.2");
const payload64k = new Uint8Array(65536);
for (let i = 0; i < payload64k.length; i++) payload64k[i] = (i * 157 + 29) & 0xff;
const poly64kHex = poly1305Ref(payload64k, rfc8439Key).toString("hex");
const polyTailHex = poly1305Ref(payload64k.subarray(0, 65533), rfc8439Key).toString("hex");

/* 2. Exact BigInt XXH64 reference */
const M64 = (1n << 64n) - 1n;
const rotl64 = (x, n) => (((x << n) | (x >> (64n - n))) & M64);
const XX_P1 = 0x9E3779B185EBCA87n;
const XX_P2 = 0xC2B2AE3D27D4EB4Fn;
const XX_P3 = 0x165667B19E3779F9n;
const XX_P4 = 0x85EBCA77C2B2AE63n;
const XX_P5 = 0x27D4EB2F165667C5n;
const xxRound = (acc, inp) => (rotl64((acc + ((inp * XX_P2) & M64)) & M64, 31n) * XX_P1) & M64;
const xxMerge = (acc, val) => ((((acc ^ xxRound(0n, val)) * XX_P1) & M64) + XX_P4) & M64;
function xxh64Ref(buf, seed) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let p = 0;
  let h;
  if (buf.length >= 32) {
    let v1 = (seed + XX_P1 + XX_P2) & M64;
    let v2 = (seed + XX_P2) & M64;
    let v3 = seed & M64;
    let v4 = (seed - XX_P1) & M64;
    while (p + 32 <= buf.length) {
      v1 = xxRound(v1, dv.getBigUint64(p, true)); p += 8;
      v2 = xxRound(v2, dv.getBigUint64(p, true)); p += 8;
      v3 = xxRound(v3, dv.getBigUint64(p, true)); p += 8;
      v4 = xxRound(v4, dv.getBigUint64(p, true)); p += 8;
    }
    h = (rotl64(v1, 1n) + rotl64(v2, 7n) + rotl64(v3, 12n) + rotl64(v4, 18n)) & M64;
    h = xxMerge(h, v1); h = xxMerge(h, v2); h = xxMerge(h, v3); h = xxMerge(h, v4);
  } else {
    h = (seed + XX_P5) & M64;
  }
  h = (h + BigInt(buf.length)) & M64;
  while (p + 8 <= buf.length) {
    h ^= xxRound(0n, dv.getBigUint64(p, true));
    h = (((rotl64(h, 27n) * XX_P1) & M64) + XX_P4) & M64;
    p += 8;
  }
  if (p + 4 <= buf.length) {
    h ^= (BigInt(dv.getUint32(p, true)) * XX_P1) & M64;
    h = (((rotl64(h, 23n) * XX_P2) & M64) + XX_P3) & M64;
    p += 4;
  }
  while (p < buf.length) {
    h ^= (BigInt(buf[p]) * XX_P5) & M64;
    h = (rotl64(h, 11n) * XX_P1) & M64;
    p++;
  }
  h ^= h >> 33n; h = (h * XX_P2) & M64;
  h ^= h >> 29n; h = (h * XX_P3) & M64;
  h ^= h >> 32n;
  return h;
}
assert.equal(xxh64Ref(Buffer.alloc(0), 0n).toString(16), "ef46db3751d8e999", "XXH64 ref empty seed=0");
const xxSeed2 = 0x9e3779b185ebca87n;
const xxVecs = [
  ["empty_s0", Buffer.alloc(0), 0n],
  ["empty_s2", Buffer.alloc(0), xxSeed2],
  ["abc_s0", Buffer.from("abc", "ascii"), 0n],
  ["64k_s0", payload64k, 0n],
  ["64k_s2", payload64k, xxSeed2],
];

/* 3. 4-bone skeletal skinning reference (N = 2,048 vertices, 64 bones) */
const VERT_N = 2048, BONE_N = 64;
const bones = new Float32Array(BONE_N * 16);
for (let b = 0; b < BONE_N; b++) {
  const ang = b * 0.13;
  const c = Math.fround(Math.cos(ang)), s = Math.fround(Math.sin(ang));
  const o = b * 16;
  bones[o + 0] = c;  bones[o + 1] = s;  bones[o + 2] = 0; bones[o + 3] = 0;
  bones[o + 4] = -s; bones[o + 5] = c;  bones[o + 6] = 0; bones[o + 7] = 0;
  bones[o + 8] = 0;  bones[o + 9] = 0;  bones[o + 10] = 1; bones[o + 11] = 0;
  bones[o + 12] = Math.fround(b * 0.25); bones[o + 13] = Math.fround(b * -0.1);
  bones[o + 14] = Math.fround(b * 0.05); bones[o + 15] = 1;
}
const vertsBuf = new ArrayBuffer(VERT_N * 36);
const vertsU8 = new Uint8Array(vertsBuf);
const vertsDv = new DataView(vertsBuf);
const expPos = new Float32Array(VERT_N * 4);
for (let i = 0; i < VERT_N; i++) {
  const base = i * 36;
  const px = Math.fround(((i % 64) - 32) * 0.5);
  const py = Math.fround((((i >> 6) % 32) - 16) * 0.75);
  const pz = Math.fround((i % 19) * 0.25);
  const pw = 1.0;
  vertsDv.setFloat32(base + 0, px, true);
  vertsDv.setFloat32(base + 4, py, true);
  vertsDv.setFloat32(base + 8, pz, true);
  vertsDv.setFloat32(base + 12, pw, true);
  const bi = [i & 63, (i * 3 + 7) & 63, (i * 5 + 13) & 63, (i * 7 + 29) & 63];
  const wt = [Math.fround(0.5), Math.fround(0.25), Math.fround(0.15), Math.fround(0.1)];
  for (let k = 0; k < 4; k++) {
    vertsU8[base + 16 + k] = bi[k];
    vertsDv.setFloat32(base + 20 + k * 4, wt[k], true);
  }
  const acc = [0, 0, 0, 0];
  for (let k = 0; k < 4; k++) {
    const m = bi[k] * 16;
    const wk = wt[k];
    for (let r = 0; r < 4; r++) {
      const t0 = Math.fround(Math.fround(bones[m + r] * px) + Math.fround(bones[m + 4 + r] * py));
      const t1 = Math.fround(Math.fround(bones[m + 8 + r] * pz) + Math.fround(bones[m + 12 + r] * pw));
      acc[r] = Math.fround(acc[r] + Math.fround(Math.fround(t0 + t1) * wk));
    }
  }
  expPos[i * 4 + 0] = acc[0]; expPos[i * 4 + 1] = acc[1];
  expPos[i * 4 + 2] = acc[2]; expPos[i * 4 + 3] = acc[3];
}
const expSkinSha = sha256Hex(Buffer.from(expPos.buffer));

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_MSG      = 0x80_0100_0000n;
const VA_KEY      = 0x80_0110_0000n;
const VA_OUT      = 0x80_0120_0000n;
const VA_BONES    = 0x80_0130_0000n;
const VA_VERTS    = 0x80_0140_0000n;
const VA_SKIN_OUT = 0x80_0150_0000n;
const VA_COW_BUF  = 0x80_0160_0000n;
const VA_CODE_BUF = 0x80_0170_0000n;

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  h.mapRange(VA_MSG, 65536);
  h.mapRange(VA_KEY, 4096); h.writeBytes(VA_KEY, rfc8439Key);
  h.mapRange(VA_OUT, 4096);
  h.mapRange(VA_BONES, 4096); h.writeBytes(VA_BONES, new Uint8Array(bones.buffer));
  h.mapRange(VA_VERTS, Math.ceil((VERT_N * 36) / 4096) * 4096); h.writeBytes(VA_VERTS, vertsU8);
  h.mapRange(VA_SKIN_OUT, VERT_N * 16);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. RFC 8439 Poly1305 --- */
  h.writeBytes(VA_MSG, rfc8439Msg);
  ok(ex.portable_poly1305_mac_guestva(VA_OUT, VA_MSG, rfc8439Msg.length, VA_KEY) === 0 &&
     Buffer.from(h.readBytes(VA_OUT, 16)).toString("hex") === rfc8439Tag,
    `${label} Poly1305 matches RFC 8439 §2.5.2 exact`);
  h.writeBytes(VA_MSG, payload64k);
  ok(ex.portable_poly1305_mac_guestva(VA_OUT, VA_MSG, 65536, VA_KEY) === 0 &&
     Buffer.from(h.readBytes(VA_OUT, 16)).toString("hex") === poly64kHex,
    `${label} Poly1305 64 KiB matches BigInt ref exact`);
  ok(ex.portable_poly1305_mac_guestva(VA_OUT, VA_MSG, 65533, VA_KEY) === 0 &&
     Buffer.from(h.readBytes(VA_OUT, 16)).toString("hex") === polyTailHex,
    `${label} Poly1305 65533 B tail matches BigInt ref exact`);
  ok(ex.portable_poly1305_mac_guestva(VA_COW_BUF + 12288n, VA_MSG, 32, VA_KEY) === -5 &&
     ex.portable_poly1305_mac_guestva(VA_CODE_BUF + 12288n, VA_MSG, 32, VA_KEY) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} Poly1305 COW_RO=-5 / code_flag=-6 zero mutation`);
  const polyUs = measureMedianUs(() => ex.portable_poly1305_mac_guestva(VA_OUT, VA_MSG, 65536, VA_KEY));

  /* --- 2. XXH64 --- */
  for (const [nm, buf, seed] of xxVecs) {
    if (buf.length > 0) h.writeBytes(VA_MSG, buf);
    const exp = xxh64Ref(buf, seed);
    ok(ex.portable_xxhash64_guestva(VA_OUT, VA_MSG, buf.length, seed) === 0 &&
       new DataView(h.readBytes(VA_OUT, 8).buffer).getBigUint64(0, true) === exp,
      `${label} XXH64 ${nm} exact`);
  }
  ok(ex.portable_xxhash64_guestva(VA_COW_BUF + 12288n, VA_MSG, 32, 0n) === -5 &&
     ex.portable_xxhash64_guestva(VA_CODE_BUF + 12288n, VA_MSG, 32, 0n) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} XXH64 COW_RO=-5 / code_flag=-6 zero mutation`);
  const xxUs = measureMedianUs(() => ex.portable_xxhash64_guestva(VA_OUT, VA_MSG, 65536, 0n));

  /* --- 3. 4-Bone Linear-Blend Skeletal Skinning --- */
  ok(ex.portable_skinned_mesh_4bone_v128_guestva(VA_SKIN_OUT, VA_VERTS, VA_BONES, VERT_N, BONE_N, 0) === 0 &&
     sha256Hex(h.readBytes(VA_SKIN_OUT, VERT_N * 16)) === expSkinSha,
    `${label} skin4bone scalar SHA-256 exact`);
  ok(ex.portable_skinned_mesh_4bone_v128_guestva(VA_SKIN_OUT, VA_VERTS, VA_BONES, VERT_N, BONE_N, 1) === 0 &&
     sha256Hex(h.readBytes(VA_SKIN_OUT, VERT_N * 16)) === expSkinSha,
    `${label} skin4bone v128 SHA-256 exact`);
  /* OOB bone index check: bone_count=16 rejects vertices referencing bone >= 16 with -3 */
  ok(ex.portable_skinned_mesh_4bone_v128_guestva(VA_SKIN_OUT, VA_VERTS, VA_BONES, 64, 16, 1) === -3,
    `${label} skin4bone OOB bone index rejected (-3)`);
  ok(ex.portable_skinned_mesh_4bone_v128_guestva(VA_COW_BUF, VA_VERTS, VA_BONES, 1024, BONE_N, 1) === -5 &&
     ex.portable_skinned_mesh_4bone_v128_guestva(VA_CODE_BUF, VA_VERTS, VA_BONES, 1024, BONE_N, 1) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} skin4bone COW_RO=-5 / code_flag=-6 zero mutation`);
  const skinScUs = measureMedianUs(() => ex.portable_skinned_mesh_4bone_v128_guestva(VA_SKIN_OUT, VA_VERTS, VA_BONES, VERT_N, BONE_N, 0));
  const skinV128Us = measureMedianUs(() => ex.portable_skinned_mesh_4bone_v128_guestva(VA_SKIN_OUT, VA_VERTS, VA_BONES, VERT_N, BONE_N, 1));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    poly1305_64kUs: polyUs,
    xxhash64_64kUs: xxUs,
    skinScalarUs: skinScUs,
    skinV128Us: skinV128Us,
    skinSpeedup: Number((skinScUs / skinV128Us).toFixed(2)),
  };
}

const report = {
  schema: "kwfex-z3-poly1305-xxh64-skin/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_POLY1305_XXH64_SKIN_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `poly1305_64k=${summary.up64.poly1305_64kUs}us/${summary.up32.poly1305_64kUs}us ` +
  `xxhash64_64k=${summary.up64.xxhash64_64kUs}us/${summary.up32.xxhash64_64kUs}us ` +
  `skin2k=${summary.up64.skinSpeedup}x/${summary.up32.skinSpeedup}x ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

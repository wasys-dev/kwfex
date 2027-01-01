#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_WS6455_XOODYAK_CLOTH_LTO_CHECK (SUITE #46):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_ws_rfc6455_frame_guestva:
 *        RFC 6455 WebSocket masked frame batch encoder (240 frames w/ 7-bit &
 *        16-bit extended len across ~51.6 KiB using v128 16B XOR mask), strict
 *        validator (rejects RSV!=0, bad opcode, non-minimal len, trunc w/ -2),
 *        and v128 XOR unmask + SHA-256 digest (hits <= 2, COW_RO=-5 / -6).
 *   2. portable_xoodyak_aead_guestva:
 *        NIST LWC Finalist Xoodyak / Xoodoo-384 (12 rounds, ZERO .rodata!):
 *        Hash ("" & "abc" vs JS ref) + 64 KiB keyed Cyclist sponge AEAD
 *        seal/open vs JS ref + tamper=-8 zero dst write, hits <= 4, -5 / -6.
 *   3. portable_spring_cloth_f32x4_guestva:
 *        64x64 (4,096 nodes = 64 KiB f32) mass-spring cloth solver (structural
 *        H+V Hooke springs + gravity + damping + pinned top row, 8 substeps),
 *        maxErr <= 1e-4 vs JS Math.fround ref, zero extract/replace, hits <= 2.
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
  console.error("usage: test_ws_xoodyak_cloth_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const rotl32 = (x, r) => ((x << r) | (x >>> (32 - r))) >>> 0;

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

/* 1. RFC 6455 WebSocket masked frame batch (240 frames) */
const WS_NF = 240;
const wsSpec = Buffer.alloc(4); wsSpec.writeUInt32LE(WS_NF, 0);
const wsParts = [];
let wsTotalExp = 0n;
for (let i = 0; i < WS_NF; i++) {
  const plen = (i & 1) ? 320 : 96;
  const p = Buffer.alloc(plen);
  for (let k = 0; k < plen; k++) p[k] = (i * 17 + k * 5) & 0xff;
  wsParts.push(p);
  wsTotalExp += BigInt(plen);
}
const wsExpDig = sha256(Buffer.concat(wsParts));
const wsBadRsv = Buffer.from([0x91, 0x00]);
const wsBadOp = Buffer.from([0x83, 0x00]);
const wsBadNonMin = Buffer.from([0x81, 126, 0x00, 0x10]);

/* 2. Xoodyak / Xoodoo-384 JS reference */
const XO_RC = [0x058, 0x038, 0x3c0, 0x0d0, 0x120, 0x014, 0x060, 0x02c, 0x380, 0x0f0, 0x1a0, 0x012];
function xoodooPermute(sb) {
  const a = new Uint32Array(12), b = new Uint32Array(12), p = new Uint32Array(4), e = new Uint32Array(4);
  for (let i = 0; i < 12; i++) a[i] = sb.readUInt32LE(i * 4);
  for (let r = 0; r < 12; r++) {
    for (let x = 0; x < 4; x++) p[x] = (a[x] ^ a[4 + x] ^ a[8 + x]) >>> 0;
    for (let x = 0; x < 4; x++) { const px = p[(x + 3) & 3]; e[x] = (rotl32(px, 5) ^ rotl32(px, 14)) >>> 0; }
    for (let i = 0; i < 12; i++) a[i] = (a[i] ^ e[i & 3]) >>> 0;
    const t = a[7]; a[7] = a[6]; a[6] = a[5]; a[5] = a[4]; a[4] = t;
    for (let x = 0; x < 4; x++) a[8 + x] = rotl32(a[8 + x], 11);
    a[0] = (a[0] ^ XO_RC[r]) >>> 0;
    for (let x = 0; x < 4; x++) {
      b[x] = (~a[4 + x] & a[8 + x]) >>> 0;
      b[4 + x] = (~a[8 + x] & a[x]) >>> 0;
      b[8 + x] = (~a[x] & a[4 + x]) >>> 0;
    }
    for (let i = 0; i < 12; i++) a[i] = (a[i] ^ b[i]) >>> 0;
    for (let x = 0; x < 4; x++) a[4 + x] = rotl32(a[4 + x], 1);
    const t0 = a[8], t1 = a[9];
    a[8] = rotl32(a[10], 8); a[9] = rotl32(a[11], 8);
    a[10] = rotl32(t0, 8); a[11] = rotl32(t1, 8);
  }
  for (let i = 0; i < 12; i++) sb.writeUInt32LE(a[i], i * 4);
}
function xoodyakHashRef(msg) {
  const sb = Buffer.alloc(48);
  let p = 0, cd = 0x01;
  do {
    const take = Math.min(16, msg.length - p);
    for (let i = 0; i < take; i++) sb[i] ^= msg[p + i];
    sb[take] ^= 0x01; sb[47] ^= cd; cd = 0x00;
    xoodooPermute(sb); p += take;
  } while (p < msg.length);
  const out = Buffer.alloc(32);
  sb.subarray(0, 16).copy(out, 0);
  sb[0] ^= 0x01; xoodooPermute(sb);
  sb.subarray(0, 16).copy(out, 16);
  return out;
}
const xoEmptyRef = xoodyakHashRef(Buffer.alloc(0));
const xoAbcRef = xoodyakHashRef(Buffer.from("abc", "ascii"));
const xoKey = Buffer.from(Array.from({ length: 16 }, (_, i) => (i * 13 + 5) & 0xff));
const xoNonce = Buffer.from(Array.from({ length: 16 }, (_, i) => (0xaa ^ i) & 0xff));
const xoAd = Buffer.from("XOODYAK-NIST-LWC-AD", "ascii");
const xoBigPt = Buffer.alloc(65520);
{
  let s = 0x700d0046 >>> 0;
  for (let i = 0; i < xoBigPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; xoBigPt[i] = (s >>> 24) & 0xff; }
}
const xoFullRef = Buffer.alloc(65536);
{
  const sb = Buffer.alloc(48);
  xoKey.copy(sb, 0); xoNonce.copy(sb, 16); sb[32] ^= 0x01; sb[47] ^= 0x02; xoodooPermute(sb);
  let ap = 0, cd = 0x03;
  do {
    const take = Math.min(24, xoAd.length - ap);
    for (let i = 0; i < take; i++) sb[i] ^= xoAd[ap + i];
    sb[take] ^= 0x01; sb[47] ^= cd; cd = 0x00; xoodooPermute(sb); ap += take;
  } while (ap < xoAd.length);
  let mp = 0; cd = 0x80;
  do {
    const take = Math.min(24, xoBigPt.length - mp);
    for (let i = 0; i < take; i++) { const pb = xoBigPt[mp + i]; xoFullRef[mp + i] = pb ^ sb[i]; sb[i] ^= pb; }
    sb[take] ^= 0x01; sb[47] ^= cd; cd = 0x00; xoodooPermute(sb); mp += take;
  } while (mp < xoBigPt.length);
  sb.subarray(0, 16).copy(xoFullRef, xoBigPt.length);
}

/* 3. 64x64 Mass-Spring Cloth Solver (4,096 nodes = 64 KiB f32) */
const CL_W = 64, CL_H = 64, CL_SUB = 8, CL_N = CL_W * CL_H;
const clIn = new Float32Array(CL_N * 4);
for (let y = 0; y < CL_H; y++) {
  for (let x = 0; x < CL_W; x++) {
    const i = y * CL_W + x;
    clIn[i] = Math.fround(x * 0.1);
    clIn[CL_N + i] = Math.fround(-y * 0.1 + 0.02 * Math.sin(x * 0.25));
    clIn[CL_N * 2 + i] = 0;
    clIn[CL_N * 3 + i] = 0;
  }
}
const clExp = new Float32Array(CL_N * 4);
{
  const px = clIn.slice(0, CL_N), py = clIn.slice(CL_N, CL_N * 2);
  const vx = clIn.slice(CL_N * 2, CL_N * 3), vy = clIn.slice(CL_N * 3, CL_N * 4);
  const nx = new Float32Array(CL_N), ny = new Float32Array(CL_N), nvx = new Float32Array(CL_N), nvy = new Float32Array(CL_N);
  const k = Math.fround(80), dt = Math.fround(0.01), gy = Math.fround(-9.81), d = Math.fround(0.98);
  for (let st = 0; st < CL_SUB; st++) {
    for (let x = 0; x < CL_W; x++) { nx[x] = px[x]; ny[x] = py[x]; nvx[x] = 0; nvy[x] = 0; }
    for (let y = 1; y < CL_H; y++) {
      const row = y * CL_W, ydn = (y + 1 < CL_H) ? (y + 1) * CL_W : row, yup = (y - 1) * CL_W;
      nx[row] = px[row]; ny[row] = py[row]; nvx[row] = 0; nvy[row] = 0;
      for (let x = 1; x < CL_W - 1; x++) {
        const i = row + x;
        const fx = Math.fround(k * Math.fround(Math.fround(Math.fround(px[i-1] + px[i+1]) + Math.fround(px[yup+x] + px[ydn+x])) - Math.fround(4 * px[i])));
        const fy = Math.fround(Math.fround(k * Math.fround(Math.fround(Math.fround(py[i-1] + py[i+1]) + Math.fround(py[yup+x] + py[ydn+x])) - Math.fround(4 * py[i]))) + gy);
        nvx[i] = Math.fround(Math.fround(vx[i] + Math.fround(fx * dt)) * d);
        nvy[i] = Math.fround(Math.fround(vy[i] + Math.fround(fy * dt)) * d);
        nx[i] = Math.fround(px[i] + Math.fround(nvx[i] * dt));
        ny[i] = Math.fround(py[i] + Math.fround(nvy[i] * dt));
      }
      nx[row + CL_W - 1] = px[row + CL_W - 1]; ny[row + CL_W - 1] = py[row + CL_W - 1]; nvx[row + CL_W - 1] = 0; nvy[row + CL_W - 1] = 0;
    }
    px.set(nx); py.set(ny); vx.set(nvx); vy.set(nvy);
  }
  clExp.set(px, 0); clExp.set(py, CL_N); clExp.set(vx, CL_N * 2); clExp.set(vy, CL_N * 3);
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

  const VA_WS   = 0x80_5800_0000n;
  const VA_WD   = 0x80_5810_0000n;
  const VA_WF   = 0x80_5830_0000n;
  const VA_WO   = 0x80_5850_0000n;
  const VA_XK   = 0x80_5860_0000n;
  const VA_XA   = 0x80_5861_0000n;
  const VA_XP   = 0x80_5870_0000n;
  const VA_XF   = 0x80_5890_0000n;
  const VA_XC   = 0x80_58b0_0000n;
  const VA_XO   = 0x80_58d0_0000n;
  const VA_CS   = 0x80_58f0_0000n;
  const VA_CF   = 0x80_5910_0000n;
  const VA_CD   = 0x80_5930_0000n;
  const VA_COW  = 0x80_5950_0000n;
  const VA_CODE = 0x80_5960_0000n;

  h.mapRange(VA_WS, 4096); h.writeBytes(VA_WS, wsSpec);
  h.mapRange(VA_WD, 65536);
  h.mapRange(VA_WF, 65536, { fragmented: true });
  h.mapRange(VA_WO, 4096);
  h.mapRange(VA_XK, 4096); h.writeBytes(VA_XK, Buffer.concat([xoKey, xoNonce]));
  h.mapRange(VA_XA, 4096); h.writeBytes(VA_XA, xoAd);
  h.mapRange(VA_XP, 65536); h.writeBytes(VA_XP, xoBigPt);
  h.mapRange(VA_XF, 65536, { fragmented: true }); h.writeBytes(VA_XF, xoBigPt);
  h.mapRange(VA_XC, 65536);
  h.mapRange(VA_XO, 65536);
  h.mapRange(VA_CS, 65536); h.writeBytes(VA_CS, new Uint8Array(clIn.buffer));
  h.mapRange(VA_CF, 65536, { fragmented: true }); h.writeBytes(VA_CF, new Uint8Array(clIn.buffer));
  h.mapRange(VA_CD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. RFC 6455 WebSocket */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const wLen = ex.portable_ws_rfc6455_frame_guestva(VA_WD, 65536, VA_WS, 4, 1);
  ok(wLen > 45000 && wLen <= 65536, `${label} ws enc len=${wLen}`);
  const wHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(wHits <= 2 && h.loadU8Calls === 0, `${label} ws hits=${wHits} <= 2`);
  h.writeBytes(VA_WF, h.readBytes(VA_WD, wLen));
  ok(ex.portable_ws_rfc6455_frame_guestva(VA_WO, 4, VA_WD, wLen, 0) === 4 &&
     new DataView(h.readBytes(VA_WO, 4).buffer).getUint32(0, true) === WS_NF,
    `${label} ws validate frames=${WS_NF}`);
  ok(ex.portable_ws_rfc6455_frame_guestva(VA_WO, 40, VA_WD, wLen, 2) === 40, `${label} ws digest ok`);
  const wOut = Buffer.from(h.readBytes(VA_WO, 40));
  ok(wOut.readBigUInt64LE(0) === wsTotalExp && wOut.subarray(8, 40).equals(wsExpDig),
    `${label} ws unmask sha256 exact`);
  ok(ex.portable_ws_rfc6455_frame_guestva(VA_WO, 40, VA_WF, wLen, 2) === 40 &&
     Buffer.from(h.readBytes(VA_WO, 40)).equals(wOut),
    `${label} ws fragmented digest exact`);
  for (const [tag, bad] of [["rsv", wsBadRsv], ["op", wsBadOp], ["nonmin", wsBadNonMin]]) {
    h.writeBytes(VA_WO, bad);
    ok(ex.portable_ws_rfc6455_frame_guestva(VA_WD, 4, VA_WO, bad.length, 0) === -2, `${label} ws reject ${tag}`);
  }
  ok(ex.portable_ws_rfc6455_frame_guestva(VA_COW, 16384, VA_WS, 4, 1) === -5 &&
     ex.portable_ws_rfc6455_frame_guestva(VA_CODE, 16384, VA_WS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} ws COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. Xoodyak / Xoodoo-384 Hash + 64 KiB keyed AEAD */
  ok(ex.portable_xoodyak_aead_guestva(VA_XO, VA_XP, 0, VA_XK, VA_XA, 0, 2) === 0 &&
     Buffer.from(h.readBytes(VA_XO, 32)).equals(xoEmptyRef),
    `${label} xoodyak hash "" exact`);
  h.writeBytes(VA_XO, Buffer.from("abc", "ascii"));
  ok(ex.portable_xoodyak_aead_guestva(VA_XC, VA_XO, 3, VA_XK, VA_XA, 0, 2) === 0 &&
     Buffer.from(h.readBytes(VA_XC, 32)).equals(xoAbcRef),
    `${label} xoodyak hash "abc" exact`);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_xoodyak_aead_guestva(VA_XC, VA_XP, xoBigPt.length, VA_XK, VA_XA, xoAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_XC, 65536)).equals(xoFullRef),
    `${label} xoodyak aead 64K seal exact`);
  const xHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(xHits <= 4 && h.loadU8Calls === 0, `${label} xoodyak hits=${xHits} <= 4 zero slow calls`);
  ok(ex.portable_xoodyak_aead_guestva(VA_XO, VA_XC, 65536, VA_XK, VA_XA, xoAd.length, 1) === 0 &&
     Buffer.from(h.readBytes(VA_XO, xoBigPt.length)).equals(xoBigPt),
    `${label} xoodyak aead 64K open exact`);
  ok(ex.portable_xoodyak_aead_guestva(VA_XC, VA_XF, xoBigPt.length, VA_XK, VA_XA, xoAd.length, 0) === 0 &&
     Buffer.from(h.readBytes(VA_XC, 65536)).equals(xoFullRef),
    `${label} xoodyak fragmented 64K seal exact`);
  h.writeBytes(VA_XC + 144n, Uint8Array.from([xoFullRef[144] ^ 0x08]));
  h.writeBytes(VA_XO, Uint8Array.from([0x99, 0x88, 0x77, 0x66]));
  ok(ex.portable_xoodyak_aead_guestva(VA_XO, VA_XC, 65536, VA_XK, VA_XA, xoAd.length, 1) === -8 &&
     Buffer.from(h.readBytes(VA_XO, 4)).equals(Buffer.from([0x99, 0x88, 0x77, 0x66])),
    `${label} xoodyak tamper=-8 zero write`);
  ok(ex.portable_xoodyak_aead_guestva(VA_COW, VA_XP, 16368, VA_XK, VA_XA, xoAd.length, 0) === -5 &&
     ex.portable_xoodyak_aead_guestva(VA_CODE, VA_XP, 16368, VA_XK, VA_XA, xoAd.length, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} xoodyak COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 64x64 Mass-Spring Cloth Solver (64 KiB f32x4) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_spring_cloth_f32x4_guestva(VA_CD, VA_CS, CL_W, CL_H, CL_SUB) === 0,
    `${label} cloth 64K ok`);
  const cHits = Number(ex.kwfex_inline_stats(PS_H));
  const cGot = new Float32Array(h.readBytes(VA_CD, CL_N * 16).buffer);
  let cMaxErr = 0;
  for (let i = 0; i < clExp.length; i++) {
    const e = Math.abs(cGot[i] - clExp[i]);
    if (e > cMaxErr) cMaxErr = e;
  }
  ok(cMaxErr <= 1e-4 && cHits <= 2 && h.loadU8Calls === 0,
    `${label} cloth maxErr=${cMaxErr.toExponential(2)} hits=${cHits} <= 2`);
  ok(ex.portable_spring_cloth_f32x4_guestva(VA_CD, VA_CF, CL_W, CL_H, CL_SUB) === 0 &&
     Buffer.from(h.readBytes(VA_CD, CL_N * 16)).equals(Buffer.from(cGot.buffer)),
    `${label} cloth fragmented bit-exact`);
  ok(ex.portable_spring_cloth_f32x4_guestva(VA_COW, VA_CS, CL_W, 16, CL_SUB) === -5 &&
     ex.portable_spring_cloth_f32x4_guestva(VA_CODE, VA_CS, CL_W, 16, CL_SUB) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} cloth COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, wLen, wHits, xHits, cHits, cMaxErr };
}

const report = {
  schema: "kwfex-z3-ws-xoodyak-cloth-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_WS6455_XOODYAK_CLOTH_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared ws6455(${summary.up64.wLen}B,hits=${summary.up64.wHits}) xoodyak_64k(hits=${summary.up64.xHits}) cloth_64k(err=${summary.up64.cMaxErr.toExponential(2)},hits=${summary.up64.cHits}) imports=12`);

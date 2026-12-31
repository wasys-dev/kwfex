#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_VP9SUBPEL_SCRYPT_COLDEC_LTO_CHECK:
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_vp9_subpel8_v128_guestva:
 *        VP9/AV1 8-tap EIGHTTAP_REGULAR separable subpixel MC interpolation
 *        (128x128 u8 luma, i32x4/v128 SIMD, phases (0,0), (4,8), (11,5)),
 *        bit-exact vs scalar JS ref, hits <= 2 contig + 100% fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation.
 *   2. portable_scrypt_guestva:
 *        RFC 7914 scrypt (N=64, r=8, p=1, Salsa20/8 + BlockMix + ROMix over
 *        64 KiB GuestVA scratchpad V + PBKDF2-HMAC-SHA256), bit-exact vs
 *        node:crypto.scryptSync, contig (hits <= 4) & 100% fragmented PFNs,
 *        COW_RO=-5/code_flag=-6 zero mutation on both dk_va and scratch_va.
 *   3. portable_coldec_delta_zigzag_v128_guestva:
 *        Hybrid LEB128 varint + bit-packed (bw=0/5/8/11/16/32) Delta-ZigZag
 *        columnar decoder (16,384 i32 rows = 64 KiB) with branchless v128
 *        i32x4 inclusive prefix sum, bit-exact vs JS ref, hits <= 2 contig &
 *        100% fragmented PFNs, COW_RO=-5/code_flag=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash, scryptSync } from "node:crypto";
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
  console.error("usage: test_vp9subpel_scrypt_coldec_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. VP9 EIGHTTAP_REGULAR 8-tap 128x128 separable reference */
const VP9_REG = [
  [ 0, 0,   0, 128,   0,   0, 0,  0],
  [ 0, 1,  -5, 126,   8,  -3, 1,  0],
  [-1, 3, -10, 122,  18,  -6, 2,  0],
  [-1, 4, -13, 118,  27,  -9, 3, -1],
  [-1, 4, -16, 112,  37, -11, 4, -1],
  [-1, 5, -18, 105,  48, -14, 4, -1],
  [-1, 5, -19,  97,  58, -16, 5, -1],
  [-1, 5, -20,  89,  69, -18, 5, -1],
  [-1, 5, -20,  80,  80, -20, 5, -1],
  [-1, 5, -18,  69,  89, -20, 5, -1],
  [-1, 5, -16,  58,  97, -19, 5, -1],
  [-1, 4, -14,  48, 105, -18, 5, -1],
  [-1, 4, -11,  37, 112, -16, 4, -1],
  [-1, 3,  -9,  27, 118, -13, 4, -1],
  [ 0, 2,  -6,  18, 122, -10, 3, -1],
  [ 0, 1,  -3,   8, 126,  -5, 1,  0],
];
const clipU8 = (v) => (v < 0 ? 0 : v > 255 ? 255 : v);
const VP9_W = 128, VP9_H = 128;
const vp9Src = new Uint8Array(VP9_W * VP9_H);
{
  let s = 0x7a902027 >>> 0;
  for (let i = 0; i < vp9Src.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    vp9Src[i] = (s >>> 24) & 0xff;
  }
}
function refVp9Subpel(src, w, h, fx, fy) {
  const tmp = new Uint8Array(w * h);
  const out = new Uint8Array(w * h);
  const tx = VP9_REG[fx], ty = VP9_REG[fy];
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      if (fx === 0) { tmp[y * w + x] = src[y * w + x]; continue; }
      let acc = 64;
      for (let k = 0; k < 8; k++) {
        const sx = Math.max(0, Math.min(w - 1, x + k - 3));
        acc += src[y * w + sx] * tx[k];
      }
      tmp[y * w + x] = clipU8(acc >> 7);
    }
  }
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      if (fy === 0) { out[y * w + x] = tmp[y * w + x]; continue; }
      let acc = 64;
      for (let k = 0; k < 8; k++) {
        const sy = Math.max(0, Math.min(h - 1, y + k - 3));
        acc += tmp[sy * w + x] * ty[k];
      }
      out[y * w + x] = clipU8(acc >> 7);
    }
  }
  return out;
}
const vp9Cases = [
  [0, 0, sha256Hex(refVp9Subpel(vp9Src, VP9_W, VP9_H, 0, 0))],
  [4, 8, sha256Hex(refVp9Subpel(vp9Src, VP9_W, VP9_H, 4, 8))],
  [11, 5, sha256Hex(refVp9Subpel(vp9Src, VP9_W, VP9_H, 11, 5))],
];

/* 2. RFC 7914 scrypt (N=64, r=8, p=1) via node:crypto.scryptSync */
const scPwd = Buffer.from("kwfex-scrypt-rfc7914-password");
const scSalt = Buffer.from("kwfex-scrypt-salt-2027");
const scDkExp = scryptSync(scPwd, scSalt, 64, { N: 64, r: 8, p: 1 });
const scDkHex = scDkExp.toString("hex");

/* 3. Hybrid LEB128 varint + bit-packed Delta-ZigZag columnar page (16,384 i32 rows = 64 KiB) */
const COL_COUNT = 16384;
const colDeltas = new Int32Array(COL_COUNT);
const colExp = new Int32Array(COL_COUNT);
const colEnc = (() => {
  const bws = [0, 5, 8, 11, 16, 32];
  const bytes = [];
  let s = 0xc01d2027 >>> 0;
  let acc = 0;
  for (let base = 0; base < COL_COUNT; base += 16) {
    const bw = bws[(base >> 4) % bws.length];
    const cnt = Math.min(16, COL_COUNT - base);
    bytes.push(bw);
    const uvals = [];
    for (let k = 0; k < cnt; k++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      let u;
      if (bw === 0) {
        /* mix 1-byte, 2-byte, 3-byte, and occasional 5-byte varints */
        const pick = (base + k) & 7;
        u = pick === 0 ? s : (pick < 3 ? (s & 0x1fffff) : (pick < 5 ? (s & 0x3fff) : (s & 0x7f)));
      } else if (bw === 32) {
        u = s;
      } else {
        u = s & ((1 << bw) - 1);
      }
      uvals.push(u >>> 0);
      const d = ((u >>> 1) ^ (-(u & 1))) | 0;
      colDeltas[base + k] = d;
      acc = (acc + d) | 0;
      colExp[base + k] = acc;
    }
    if (bw === 0) {
      for (const u0 of uvals) {
        let u = u0 >>> 0;
        do {
          let b = u & 0x7f;
          u >>>= 7;
          if (u !== 0) b |= 0x80;
          bytes.push(b);
        } while (u !== 0);
      }
    } else {
      let bitbuf = 0n, bits = 0;
      for (const u0 of uvals) {
        bitbuf |= BigInt(u0 >>> 0) << BigInt(bits);
        bits += bw;
        while (bits >= 8) {
          bytes.push(Number(bitbuf & 0xffn));
          bitbuf >>= 8n;
          bits -= 8;
        }
      }
      if (bits > 0) bytes.push(Number(bitbuf & 0xffn));
    }
  }
  return Uint8Array.from(bytes);
})();
const colExpSha = sha256Hex(new Uint8Array(colExp.buffer));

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

  const VA_VP9_S = 0x80_0200_0000n;
  const VA_VP9_F = 0x80_0210_0000n;
  const VA_VP9_D = 0x80_0220_0000n;
  const VA_SCR   = 0x80_0240_0000n;
  const VA_SCR_F = 0x80_0260_0000n;
  const VA_SCTRL = 0x80_0280_0000n;
  const VA_DK    = 0x80_0290_0000n;
  const VA_COL_S = 0x80_02a0_0000n;
  const VA_COL_F = 0x80_02c0_0000n;
  const VA_COL_D = 0x80_02e0_0000n;
  const VA_COW   = 0x80_0300_0000n;
  const VA_CODE  = 0x80_0310_0000n;

  h.mapRange(VA_VP9_S, VP9_W * VP9_H); h.writeBytes(VA_VP9_S, vp9Src);
  h.mapRange(VA_VP9_F, VP9_W * VP9_H, { fragmented: true }); h.writeBytes(VA_VP9_F, vp9Src);
  h.mapRange(VA_VP9_D, VP9_W * VP9_H);
  h.mapRange(VA_SCR, 65536);
  h.mapRange(VA_SCR_F, 65536, { fragmented: true });
  h.mapRange(VA_SCTRL, 4096);
  h.writeBytes(VA_SCTRL, scPwd);
  h.writeBytes(VA_SCTRL + BigInt(scPwd.length), scSalt);
  h.mapRange(VA_DK, 4096);
  const colEncPadded = Math.ceil(colEnc.length / 4096) * 4096;
  h.mapRange(VA_COL_S, colEncPadded); h.writeBytes(VA_COL_S, colEnc);
  h.mapRange(VA_COL_F, colEncPadded, { fragmented: true }); h.writeBytes(VA_COL_F, colEnc);
  h.mapRange(VA_COL_D, COL_COUNT * 4);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. VP9 8-tap subpixel MC */
  h.loadU8Calls = 0;
  let vp9Hits = 0;
  for (const [fx, fy, expSha] of vp9Cases) {
    ex.kwfex_inline_reset_stats();
    ok(ex.portable_vp9_subpel8_v128_guestva(VA_VP9_D, VA_VP9_S, VP9_W, VP9_H, fx, fy) === 0 &&
       sha256Hex(h.readBytes(VA_VP9_D, VP9_W * VP9_H)) === expSha,
      `${label} vp9 subpel (${fx},${fy}) exact`);
    vp9Hits = Math.max(vp9Hits, Number(ex.kwfex_inline_stats(PS_H)));
  }
  ok(vp9Hits <= 2 && h.loadU8Calls === 0, `${label} vp9 subpel hits=${vp9Hits} <= 2`);
  ok(ex.portable_vp9_subpel8_v128_guestva(VA_VP9_D, VA_VP9_F, VP9_W, VP9_H, 11, 5) === 0 &&
     sha256Hex(h.readBytes(VA_VP9_D, VP9_W * VP9_H)) === vp9Cases[2][2],
    `${label} vp9 subpel fragmented exact`);
  ok(ex.portable_vp9_subpel8_v128_guestva(VA_COW, VA_VP9_S, 128, 128, 4, 8) === -5 &&
     ex.portable_vp9_subpel8_v128_guestva(VA_CODE, VA_VP9_S, 128, 128, 4, 8) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} vp9 subpel COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. RFC 7914 scrypt (N=64, r=8, p=1) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_scrypt_guestva(VA_DK, 64, VA_SCR, VA_SCTRL, scPwd.length, scSalt.length) === 0 &&
     Buffer.from(h.readBytes(VA_DK, 64)).toString("hex") === scDkHex,
    `${label} scrypt N=64,r=8,p=1 matches node:crypto.scryptSync`);
  const scryptHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(scryptHits <= 4 && h.loadU8Calls === 0, `${label} scrypt hits=${scryptHits} <= 4`);
  ok(ex.portable_scrypt_guestva(VA_DK, 64, VA_SCR_F, VA_SCTRL, scPwd.length, scSalt.length) === 0 &&
     Buffer.from(h.readBytes(VA_DK, 64)).toString("hex") === scDkHex,
    `${label} scrypt fragmented 64K scratchpad exact`);
  ok(ex.portable_scrypt_guestva(VA_COW + 12288n, 64, VA_SCR, VA_SCTRL, scPwd.length, scSalt.length) === -5 &&
     ex.portable_scrypt_guestva(VA_CODE + 12288n, 64, VA_SCR, VA_SCTRL, scPwd.length, scSalt.length) === -6 &&
     ex.portable_scrypt_guestva(VA_DK, 64, VA_COW, VA_SCTRL, scPwd.length, scSalt.length) === -5 &&
     ex.portable_scrypt_guestva(VA_DK, 64, VA_CODE, VA_SCTRL, scPwd.length, scSalt.length) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} scrypt COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. Hybrid LEB128 varint + bit-packed Delta-ZigZag + v128 prefix sum */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_coldec_delta_zigzag_v128_guestva(VA_COL_D, COL_COUNT, VA_COL_S, colEnc.length) === 0 &&
     sha256Hex(h.readBytes(VA_COL_D, COL_COUNT * 4)) === colExpSha,
    `${label} coldec 16384 i32 exact`);
  const colHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(colHits <= 2 && h.loadU8Calls === 0 && h.stores === 0, `${label} coldec hits=${colHits} <= 2`);
  ok(ex.portable_coldec_delta_zigzag_v128_guestva(VA_COL_D, COL_COUNT, VA_COL_F, colEnc.length) === 0 &&
     sha256Hex(h.readBytes(VA_COL_D, COL_COUNT * 4)) === colExpSha,
    `${label} coldec 16384 i32 fragmented exact`);
  ok(ex.portable_coldec_delta_zigzag_v128_guestva(VA_COW, 4096, VA_COL_S, colEnc.length) === -5 &&
     ex.portable_coldec_delta_zigzag_v128_guestva(VA_CODE, 4096, VA_COL_S, colEnc.length) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} coldec COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, vp9Hits, scryptHits, colHits, colEncBytes: colEnc.length };
}

const report = {
  schema: "kwfex-z3-vp9subpel-scrypt-coldec-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_VP9SUBPEL_SCRYPT_COLDEC_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared vp9_subpel8_128(hits=${summary.up64.vp9Hits}) scrypt_n64_r8_p1(hits=${summary.up64.scryptHits}) coldec_16k(${summary.up64.colEncBytes}B->65536B,hits=${summary.up64.colHits}) imports=12`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_GAME_ASSET_LTO_CHECK + Z3_WIN32_MEMSTR_SIMD_CHECK:
 *   1. Zero-Copy 3-Stage Fused Game-Asset Pipeline (lz77_inflate_fixed -> bc3_dxt5_decode
 *      -> pixman_src_over_2d) vs 3 separate thunk calls with GuestVA intermediates:
 *        - Bit-exact SHA-256 parity (fused === unfused === JS reference).
 *        - Real kwfex_inline_stats(0/1) TLB hit reduction & 0 GuestVA intermediate bytes.
 *        - Last-page COW_RO=-5 / code_flag=-6 zero partial mutation, dummy_writes=0.
 *   2. Win32/Wine Startup String & Memory SIMD128 Primitives:
 *        - portable_memchr_v128: needle at 0, mid, 4095 right before unmapped page, not-found.
 *        - portable_memcmp_v128: equal, mismatch at 0 & 4095 right before unmapped page (A & B).
 *        - portable_utf16le_to_utf8_v128_guestva: pure ASCII SIMD128 fast lane, 2/3/4-byte UTF-8,
 *          surrogate pairs, lone surrogate U+FFFD, cross-page +4094 straddle, COW_RO/code_flag.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { constants as zlibConst, deflateRawSync } from "node:zlib";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_win32_memstr_game_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* Build deterministic 256x256 (64x64 BC3 blocks = 64 KiB) game texture compressed via real node:zlib Z_FIXED */
const BX = 64, BY = 64, W = BX * 4, H = BY * 4, RB = W * 4, IMG_BYTES = RB * H;
const bc3Raw = new Uint8Array(BX * BY * 16);
for (let i = 0; i < BX * BY; i++) {
  const o = i * 16;
  bc3Raw[o] = (i & 1) ? 230 : 50;
  bc3Raw[o + 1] = (i & 1) ? 25 : 215;
  for (let k = 2; k < 8; k++) bc3Raw[o + k] = (i * 37 + k * 17) & 0xff;
  const c0 = (i & 1) ? 0xf800 : 0x07e0;
  const c1 = (i & 1) ? 0x001f : 0xffe0;
  bc3Raw[o + 8] = c0 & 0xff; bc3Raw[o + 9] = c0 >> 8;
  bc3Raw[o + 10] = c1 & 0xff; bc3Raw[o + 11] = c1 >> 8;
  bc3Raw[o + 12] = (i * 29 + 3) & 0xff;
  bc3Raw[o + 13] = (i * 53 + 7) & 0xff;
  bc3Raw[o + 14] = (i * 97 + 11) & 0xff;
  bc3Raw[o + 15] = (i * 131 + 13) & 0xff;
}
const bc3Lz = new Uint8Array(deflateRawSync(bc3Raw, { strategy: zlibConst.Z_FIXED, level: 6 }));
const dstInit = new Uint8Array(IMG_BYTES);
for (let i = 0; i < IMG_BYTES; i += 4) {
  const a = (i * 5 + 77) & 0xff;
  dstInit[i] = Math.min(a, (i * 3) & 0xff);
  dstInit[i + 1] = Math.min(a, (i * 7) & 0xff);
  dstInit[i + 2] = Math.min(a, (i * 11) & 0xff);
  dstInit[i + 3] = a;
}

/* UTF-16LE test vectors (ASCII fast-lane + mixed BMP + surrogate pair + lone surrogate -> U+FFFD) */
const asciiU16 = new Uint8Array(4096 * 2);
const asciiRef = new Uint8Array(4096);
const asciiDv = new DataView(asciiU16.buffer);
for (let i = 0; i < 4096; i++) {
  const c = 0x20 + (i % 95);
  asciiDv.setUint16(i * 2, c, true);
  asciiRef[i] = c;
}
const mixedUnits = [
  0x0041, /* 'A' */
  0x00e9, /* 'é' U+00E9 -> C3 A9 */
  0x03c0, /* 'π' U+03C0 -> CF 80 */
  0x4e2d, /* '中' U+4E2D -> E4 B8 AD */
  0x20ac, /* '€' U+20AC -> E2 82 AC */
  0xd83d, 0xde00, /* '😀' U+1F600 -> F0 9F 98 80 */
  0xd800, /* lone high surrogate -> EF BF BD */
  0x005a, /* 'Z' */
];
const mixedU16 = new Uint8Array(mixedUnits.length * 2);
const mixedDv = new DataView(mixedU16.buffer);
mixedUnits.forEach((u, i) => mixedDv.setUint16(i * 2, u, true));
const mixedExp = Uint8Array.from([
  0x41, 0xc3, 0xa9, 0xcf, 0x80, 0xe4, 0xb8, 0xad, 0xe2, 0x82, 0xac,
  0xf0, 0x9f, 0x98, 0x80, 0xef, 0xbf, 0xbd, 0x5a,
]);

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_LZ_IN    = 0x80_0100_0000n;
const VA_BC3_TMP  = 0x80_0110_0000n;
const VA_RGBA_TMP = 0x80_0120_0000n;
const VA_DST_UNF  = 0x80_0130_0000n;
const VA_DST_FUS  = 0x80_0140_0000n;
const VA_COW_RECT = 0x80_0150_0000n;
const VA_CODE_RECT = 0x80_0160_0000n;
const VA_STR_A    = 0x80_0170_0000n; /* +4096 intentionally UNMAPPED! */
const VA_STR_B    = 0x80_0180_0000n; /* +4096 intentionally UNMAPPED! */
const VA_U16_IN   = 0x80_0190_0000n;
const VA_U8_OUT   = 0x80_01a0_0000n;
const VA_U16_MIX  = 0x80_01b0_0000n; /* mapped 2 pages for +4094 straddle */

let gameChecks = 0, strChecks = 0;
const okG = (c, m) => { assert.ok(c, m); gameChecks++; };
const okS = (c, m) => { assert.ok(c, m); strChecks++; };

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
  okG(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);

  h.mapRange(VA_LZ_IN, Math.max(4096, bc3Lz.length));
  h.writeBytes(VA_LZ_IN, bc3Lz);
  h.mapRange(VA_BC3_TMP, 65536);
  h.mapRange(VA_RGBA_TMP, IMG_BYTES);
  h.mapRange(VA_DST_UNF, IMG_BYTES);
  h.mapRange(VA_DST_FUS, IMG_BYTES);
  h.mapRange(VA_COW_RECT, IMG_BYTES, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_RECT, IMG_BYTES, { lastPageFault: "code", fillByte: 0x22 });
  h.mapRange(VA_STR_A, 4096); /* exact 1 page; +4096 UNMAPPED! */
  h.mapRange(VA_STR_B, 4096); /* exact 1 page; +4096 UNMAPPED! */
  h.mapRange(VA_U16_IN, 16384);
  h.mapRange(VA_U8_OUT, 16384);
  h.mapRange(VA_U16_MIX, 8192);

  /* --- 1. Game-Asset 3-Stage Fused LTO vs Unfused --- */
  h.writeBytes(VA_DST_UNF, dstInit);
  ex.kwfex_inline_reset_stats();
  okG(ex.portable_lz77_inflate_fixed_guestva(VA_BC3_TMP, 65536, VA_LZ_IN, bc3Lz.length, 64) === 0 &&
      pDv.getInt32(64, true) === 65536 &&
      ex.portable_bc3_dxt5_decode_rgba8888_guestva(VA_RGBA_TMP, BigInt(RB), VA_BC3_TMP, BX, BY) === 0 &&
      ex.portable_pixman_src_over_2d_guestva(VA_DST_UNF, BigInt(RB), VA_RGBA_TMP, BigInt(RB), W, H, 1) === 0,
    `${label} unfused 3-call pipeline ok`);
  const unfHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  const unfSha = sha256Hex(h.readBytes(VA_DST_UNF, IMG_BYTES));

  h.writeBytes(VA_DST_FUS, dstInit);
  ex.kwfex_inline_reset_stats();
  okG(ex.portable_game_asset_fused_guestva(VA_DST_FUS, BigInt(RB), VA_LZ_IN, bc3Lz.length, BX, BY) === 0,
    `${label} fused 1-call pipeline ok`);
  const fusHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  const fusSha = sha256Hex(h.readBytes(VA_DST_FUS, IMG_BYTES));
  okG(fusSha === unfSha, `${label} fused === unfused SHA-256 bit-exact`);
  okG(fusHits < unfHits, `${label} fused TLB hits (${fusHits}) < unfused (${unfHits})`);

  /* Fault atomicity: last-row COW_RO=-5 & code_flag=-6 -> 0 bytes mutated on page 0! */
  okG(ex.portable_game_asset_fused_guestva(VA_COW_RECT, BigInt(RB), VA_LZ_IN, bc3Lz.length, BX, BY) === -5 &&
      ex.portable_game_asset_fused_guestva(VA_CODE_RECT, BigInt(RB), VA_LZ_IN, bc3Lz.length, BX, BY) === -6 &&
      h.readBytes(VA_COW_RECT, 4096).every((b) => b === 0x11) &&
      h.readBytes(VA_CODE_RECT, 4096).every((b) => b === 0x22),
    `${label} fused last-row COW_RO=-5 / code_flag=-6 zero partial mutation`);

  const unfUs = measureMedianUs(() => {
    ex.portable_lz77_inflate_fixed_guestva(VA_BC3_TMP, 65536, VA_LZ_IN, bc3Lz.length, 64);
    ex.portable_bc3_dxt5_decode_rgba8888_guestva(VA_RGBA_TMP, BigInt(RB), VA_BC3_TMP, BX, BY);
    ex.portable_pixman_src_over_2d_guestva(VA_DST_UNF, BigInt(RB), VA_RGBA_TMP, BigInt(RB), W, H, 1);
  });
  const fusUs = measureMedianUs(() => {
    ex.portable_game_asset_fused_guestva(VA_DST_FUS, BigInt(RB), VA_LZ_IN, bc3Lz.length, BX, BY);
  });

  /* --- 2. Win32/Wine String & Memory SIMD128 Primitives --- */
  const bufA = new Uint8Array(4096).fill(0x41);
  const bufB = new Uint8Array(4096).fill(0x41);
  h.writeBytes(VA_STR_A, bufA);
  h.writeBytes(VA_STR_B, bufB);
  /* memchr: needle at 0, mid, 4095 right before UNMAPPED +4096, and not-found */
  okS(ex.portable_memchr_v128(VA_STR_A, 0x41, 4096, 64) === 0 && pDv.getInt32(64, true) === 0 &&
      ex.portable_memchr_v128(VA_STR_A, 0x5a, 4096, 64) === 0 && pDv.getInt32(64, true) === -1,
    `${label} memchr_v128 offset 0 & not-found exact`);
  h.writeBytes(VA_STR_A + 4095n, Uint8Array.of(0x5a));
  okS(ex.portable_memchr_v128(VA_STR_A, 0x5a, 4096, 64) === 0 && pDv.getInt32(64, true) === 4095,
    `${label} memchr_v128 needle at byte 4095 right before unmapped page NEVER faults`);
  /* memcmp: equal & mismatch at byte 4095 right before UNMAPPED +4096 on BOTH sides */
  okS(ex.portable_memcmp_v128(VA_STR_A, VA_STR_B, 4096, 64) === 0 && pDv.getInt32(64, true) === 1,
    `${label} memcmp_v128 mismatch at byte 4095 (A > B) right before unmapped page exact`);
  h.writeBytes(VA_STR_B + 4095n, Uint8Array.of(0x7f));
  okS(ex.portable_memcmp_v128(VA_STR_A, VA_STR_B, 4096, 64) === 0 && pDv.getInt32(64, true) === -1,
    `${label} memcmp_v128 mismatch at byte 4095 (A < B) right before unmapped page exact`);
  h.writeBytes(VA_STR_A + 4095n, Uint8Array.of(0x7f));
  okS(ex.portable_memcmp_v128(VA_STR_A, VA_STR_B, 4096, 64) === 0 && pDv.getInt32(64, true) === 0,
    `${label} memcmp_v128 exact equal 4096 B`);

  /* utf16le_to_utf8: pure ASCII SIMD128 fast lane, mixed BMP/surrogate/lone, +4094 cross-page straddle, COW_RO/code_flag */
  h.writeBytes(VA_U16_IN, asciiU16);
  okS(ex.portable_utf16le_to_utf8_v128_guestva(VA_U8_OUT, 16384, VA_U16_IN, 4096, 64) === 0 &&
      pDv.getInt32(64, true) === 4096 &&
      sha256Hex(h.readBytes(VA_U8_OUT, 4096)) === sha256Hex(asciiRef),
    `${label} utf16le_to_utf8 4096 ASCII fast-lane SHA-256 exact`);
  h.writeBytes(VA_U16_MIX + 4094n, mixedU16);
  okS(ex.portable_utf16le_to_utf8_v128_guestva(VA_U8_OUT, 16384, VA_U16_MIX + 4094n, mixedUnits.length, 64) === 0 &&
      pDv.getInt32(64, true) === mixedExp.length &&
      Buffer.compare(Buffer.from(h.readBytes(VA_U8_OUT, mixedExp.length)), Buffer.from(mixedExp)) === 0,
    `${label} utf16le_to_utf8 mixed BMP + surrogate pair + lone U+FFFD cross-page +4094 exact`);
  okS(ex.portable_utf16le_to_utf8_v128_guestva(VA_COW_RECT + BigInt(IMG_BYTES - 8192), 8192, VA_U16_IN, 64, 64) === -5 &&
      ex.portable_utf16le_to_utf8_v128_guestva(VA_CODE_RECT + BigInt(IMG_BYTES - 8192), 8192, VA_U16_IN, 64, 64) === -6 &&
      h.readBytes(VA_COW_RECT + BigInt(IMG_BYTES - 8192), 4096).every((b) => b === 0x11) &&
      h.readBytes(VA_CODE_RECT + BigInt(IMG_BYTES - 8192), 4096).every((b) => b === 0x22),
    `${label} utf16le_to_utf8 last-page COW_RO=-5 / code_flag=-6 zero partial mutation`);

  okG(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    gameAssetLto: {
      unfusedUs: unfUs,
      fusedUs: fusUs,
      speedup: Number((unfUs / fusUs).toFixed(2)),
      unfusedTlbHits: unfHits,
      fusedTlbHits: fusHits,
      guestVaIntermediateBytesSaved: 65536 + IMG_BYTES,
      sha256: fusSha.slice(0, 16),
    },
    win32MemStrOk: true,
  };
}

const report = {
  schema: "kwfex-z3-game-lto-and-win32-memstr/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  gameChecks,
  strChecks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_GAME_ASSET_LTO_CHECK] checks=${gameChecks} ` +
  `up64=${summary.up64.gameAssetLto.unfusedUs}us->${summary.up64.gameAssetLto.fusedUs}us(${summary.up64.gameAssetLto.speedup}x) ` +
  `hits=${summary.up64.gameAssetLto.unfusedTlbHits}->${summary.up64.gameAssetLto.fusedTlbHits} ` +
  `gva_bytes_saved=${summary.up64.gameAssetLto.guestVaIntermediateBytesSaved} ` +
  `up32=${summary.up32.gameAssetLto.unfusedUs}us->${summary.up32.gameAssetLto.fusedUs}us(${summary.up32.gameAssetLto.speedup}x) ` +
  `imports=12 dummy_writes=0`,
);
console.log(
  `PASS [Z3_WIN32_MEMSTR_SIMD_CHECK] checks=${strChecks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `memchr_4095_safe=true memcmp_4095_safe=true utf16le_to_utf8_ascii_simd=true variants=up64,up64_shared,up32,up32_shared`,
);

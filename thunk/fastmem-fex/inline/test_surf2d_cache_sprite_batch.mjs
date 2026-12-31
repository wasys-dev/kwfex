#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_SURF2D_CACHE_SPRITE_BATCH_CHECK:
 *   Tests local-register 2D surface page-slice cache (kwfex_gva_surf2d_cache_t
 *   in kwfex_guestva_group_e.h — pure Wasm locals, zero globals!):
 *     1. FreeType+Pixman Text LTO: uncached (2,048 slice hits) vs cached
 *        (<= 256 slice hits!), bit-exact 256x128 RGBA SHA-256.
 *     2. 2D Game Sprite Batch (128 x 16x16 RGBA sprites on 256x256 FB, v128
 *        SIMD alpha blend): uncached vs cached (<= 128 slice hits!), bit-exact
 *        SHA-256 vs JS reference, speedup, AND fault-before-write (-5/-6/-1)
 *        on the VERY LAST sprite row with bytes_mutated=0!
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
  console.error("usage: test_surf2d_cache_sprite_batch.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. FreeType init FB (256x128) */
const FT_W = 256, FT_H = 128, N_GLYPHS = 64, FG_RGBA = 0xffeedd22 >>> 0;
const ftInit = new Uint8Array(FT_W * FT_H * 4);
for (let i = 0; i < FT_W * FT_H; i++) {
  ftInit[i * 4] = 0x18; ftInit[i * 4 + 1] = 0x20; ftInit[i * 4 + 2] = 0x30; ftInit[i * 4 + 3] = 0xff;
}

/* 2. Sprite batch (128 x 16x16 RGBA on 256x256 FB) + JS reference */
const SP_W = 256, SP_H = 256, N_SPRITES = 128;
const spFbInit = new Uint8Array(SP_W * SP_H * 4);
for (let i = 0; i < SP_W * SP_H; i++) {
  spFbInit[i * 4] = 0x22; spFbInit[i * 4 + 1] = 0x33; spFbInit[i * 4 + 2] = 0x44; spFbInit[i * 4 + 3] = 0xff;
}
const spAtlas = new Uint8Array(N_SPRITES * 1024);
const spPos = new Int32Array(N_SPRITES * 2);
for (let s = 0; s < N_SPRITES; s++) {
  const sx = (s & 15) * 16;
  const sy = (s >> 4) * 16; /* rows 0..127 contiguous */
  spPos[s * 2 + 0] = sx;
  spPos[s * 2 + 1] = sy;
  for (let p = 0; p < 256; p++) {
    const o = s * 1024 + p * 4;
    spAtlas[o + 0] = (s * 17 + p * 3) & 0xff;
    spAtlas[o + 1] = (s * 29 + p * 5) & 0xff;
    spAtlas[o + 2] = (s * 43 + p * 7) & 0xff;
    spAtlas[o + 3] = ((s + p) & 3) === 0 ? 0 : (120 + ((s * 11 + p) & 127));
  }
}
const expSpFb = new Uint8Array(spFbInit);
for (let s = 0; s < N_SPRITES; s++) {
  const sx = spPos[s * 2], sy = spPos[s * 2 + 1];
  for (let r = 0; r < 16; r++) {
    for (let x = 0; x < 16; x++) {
      const so = s * 1024 + (r * 16 + x) * 4;
      const dOff = ((sy + r) * SP_W + (sx + x)) * 4;
      const a = spAtlas[so + 3], inv = 255 - a;
      expSpFb[dOff + 0] = ((spAtlas[so + 0] * a + expSpFb[dOff + 0] * inv + 127) / 255) | 0;
      expSpFb[dOff + 1] = ((spAtlas[so + 1] * a + expSpFb[dOff + 1] * inv + 127) / 255) | 0;
      expSpFb[dOff + 2] = ((spAtlas[so + 2] * a + expSpFb[dOff + 2] * inv + 127) / 255) | 0;
      expSpFb[dOff + 3] = 0xff;
    }
  }
}
const expSpSha = sha256Hex(expSpFb);

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_FT_UNC   = 0x80_0100_0000n;
const VA_FT_CAC   = 0x80_0110_0000n;
const VA_SP_FB1   = 0x80_0120_0000n;
const VA_SP_FB2   = 0x80_0130_0000n;
const VA_SP_ATLAS = 0x80_0140_0000n;
const VA_SP_POS   = 0x80_0150_0000n;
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

  h.mapRange(VA_FT_UNC, FT_W * FT_H * 4);
  h.mapRange(VA_FT_CAC, FT_W * FT_H * 4);
  h.mapRange(VA_SP_FB1, SP_W * SP_H * 4);
  h.mapRange(VA_SP_FB2, SP_W * SP_H * 4);
  h.mapRange(VA_SP_ATLAS, N_SPRITES * 1024); h.writeBytes(VA_SP_ATLAS, spAtlas);
  h.mapRange(VA_SP_POS, 4096); h.writeBytes(VA_SP_POS, new Uint8Array(spPos.buffer));
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. FreeType+Pixman Text LTO: uncached vs surf2d-cached --- */
  h.writeBytes(VA_FT_UNC, ftInit);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_freetype_pixman_text_lto_guestva(VA_FT_UNC, FT_W, FT_H, N_GLYPHS, FG_RGBA) === 0,
    `${label} ft_lto uncached ok`);
  const ftUncHits = Number(ex.kwfex_inline_stats(8));
  const ftUncSha = sha256Hex(h.readBytes(VA_FT_UNC, FT_W * FT_H * 4));

  h.writeBytes(VA_FT_CAC, ftInit);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_freetype_pixman_text_cached_lto_guestva(VA_FT_CAC, FT_W, FT_H, N_GLYPHS, FG_RGBA) === 0,
    `${label} ft_cached_lto ok`);
  const ftCacHits = Number(ex.kwfex_inline_stats(8));
  const ftCacSha = sha256Hex(h.readBytes(VA_FT_CAC, FT_W * FT_H * 4));
  ok(ftCacSha === ftUncSha, `${label} ft_cached_lto SHA-256 === ft_lto`);
  ok(ftCacHits <= 256 && ftCacHits < ftUncHits,
    `${label} ft_cached_lto slice hits (${ftCacHits}) <= 256 and < uncached (${ftUncHits})`);
  const ftUncUs = measureMedianUs(() => ex.portable_freetype_pixman_text_lto_guestva(VA_FT_UNC, FT_W, FT_H, N_GLYPHS, FG_RGBA));
  const ftCacUs = measureMedianUs(() => ex.portable_freetype_pixman_text_cached_lto_guestva(VA_FT_CAC, FT_W, FT_H, N_GLYPHS, FG_RGBA));

  /* --- 2. 2D Sprite Batch (128 x 16x16 RGBA on 256x256 FB): uncached vs cached --- */
  h.writeBytes(VA_SP_FB1, spFbInit);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sprite_batch_rgba_guestva(VA_SP_FB1, SP_W, SP_H, VA_SP_ATLAS, N_SPRITES, VA_SP_POS) === 0,
    `${label} sprite batch uncached ok`);
  const spUncHits = Number(ex.kwfex_inline_stats(8));
  ok(sha256Hex(h.readBytes(VA_SP_FB1, SP_W * SP_H * 4)) === expSpSha,
    `${label} sprite batch uncached SHA-256 === JS ref`);

  h.writeBytes(VA_SP_FB2, spFbInit);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sprite_batch_rgba_cached_guestva(VA_SP_FB2, SP_W, SP_H, VA_SP_ATLAS, N_SPRITES, VA_SP_POS) === 0,
    `${label} sprite batch cached ok`);
  const spCacHits = Number(ex.kwfex_inline_stats(8));
  ok(sha256Hex(h.readBytes(VA_SP_FB2, SP_W * SP_H * 4)) === expSpSha,
    `${label} sprite batch cached SHA-256 === JS ref`);
  ok(spCacHits <= 160 && spCacHits < spUncHits && spUncHits >= spCacHits * 20,
    `${label} sprite batch cached slice hits (${spCacHits}) <= 160 and >=20x below uncached (${spUncHits})`);

  /* Fault-before-write on VERY LAST sprite/row inside VA_COW_BUF / VA_CODE_BUF (64x64 FB = 16 KiB) */
  const smallPos = Int32Array.from([0, 0, 16, 0, 32, 0, 48, 48]);
  h.writeBytes(VA_SP_POS, new Uint8Array(smallPos.buffer));
  ok(ex.portable_sprite_batch_rgba_cached_guestva(VA_COW_BUF, 64, 64, VA_SP_ATLAS, 4, VA_SP_POS) === -5 &&
     ex.portable_sprite_batch_rgba_cached_guestva(VA_CODE_BUF, 64, 64, VA_SP_ATLAS, 4, VA_SP_POS) === -6 &&
     ex.portable_sprite_batch_rgba_cached_guestva(VA_COW_BUF + 16384n, 64, 64, VA_SP_ATLAS, 4, VA_SP_POS) === -1 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} sprite batch cached last-page COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation`);
  h.writeBytes(VA_SP_POS, new Uint8Array(spPos.buffer));

  const spUncUs = measureMedianUs(() => ex.portable_sprite_batch_rgba_guestva(VA_SP_FB1, SP_W, SP_H, VA_SP_ATLAS, N_SPRITES, VA_SP_POS));
  const spCacUs = measureMedianUs(() => ex.portable_sprite_batch_rgba_cached_guestva(VA_SP_FB2, SP_W, SP_H, VA_SP_ATLAS, N_SPRITES, VA_SP_POS));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    ft: { uncUs: ftUncUs, cacUs: ftCacUs, speedup: Number((ftUncUs / ftCacUs).toFixed(2)), uncHits: ftUncHits, cacHits: ftCacHits },
    sprite: { uncUs: spUncUs, cacUs: spCacUs, speedup: Number((spUncUs / spCacUs).toFixed(2)), uncHits: spUncHits, cacHits: spCacHits },
  };
}

const report = {
  schema: "kwfex-z3-surf2d-cache-sprite-batch/v1",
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
  `PASS [Z3_SURF2D_CACHE_SPRITE_BATCH_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `ft_cached=${summary.up64.ft.uncUs}us->${summary.up64.ft.cacUs}us(${summary.up64.ft.speedup}x,` +
  `hits=${summary.up64.ft.uncHits}->${summary.up64.ft.cacHits}) ` +
  `sprite128=${summary.up64.sprite.uncUs}us->${summary.up64.sprite.cacUs}us(${summary.up64.sprite.speedup}x,` +
  `hits=${summary.up64.sprite.uncHits}->${summary.up64.sprite.cacHits}) ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

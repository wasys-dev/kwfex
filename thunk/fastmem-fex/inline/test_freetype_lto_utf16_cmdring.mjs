#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_FREETYPE_LTO_UTF16_CMDRING_CHECK:
 *   1. Zero-Copy FreeType Quadratic Bézier Glyph Rasterizer + Pixman RGBA LTO:
 *        Unfused 2-call (65,536 B GuestVA atlas) vs Fused 1-call
 *        portable_freetype_pixman_text_lto_guestva (0 B intermediate atlas).
 *        Bit-exact 256x128 RGBA SHA-256 across unfused, fused, and JS reference
 *        + fusHits < unfHits + COW_RO=-5 / code_flag=-6.
 *   2. Win32 MultiByteToWideChar UTF-8 -> UTF-16LE SIMD128 Converter:
 *        v128 16B->32B ASCII fast path + 2/3/4-byte surrogate pairs + invalid
 *        UTF-8 -> U+FFFD + +4095 page-tail safety across 64 KiB mixed text
 *        vs Buffer.from(str, 'utf16le') + COW_RO=-5 / code_flag=-6.
 *   3. Lock-Free Atomic Command Ring (portable_atomic_cmd_ring_guestva):
 *        u32/u64 atomics (cmpxchg, rmw_add) over shared GuestVA memory across
 *        wrap-arounds, exact BigInt checksum parity, misaligned (-3),
 *        COW_RO=-5 / code_flag=-6.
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
  console.error("usage: test_freetype_lto_utf16_cmdring.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. JS Reference for 64x32x32 Bézier glyphs composited onto 256x128 RGBA */
const FB_W = 256, FB_H = 128, N_GLYPHS = 64, FG_RGBA = 0xffeedd22 >>> 0;
const fbInit = new Uint8Array(FB_W * FB_H * 4);
for (let i = 0; i < FB_W * FB_H; i++) {
  fbInit[i * 4 + 0] = 0x18; fbInit[i * 4 + 1] = 0x20; fbInit[i * 4 + 2] = 0x30; fbInit[i * 4 + 3] = 0xff;
}
function refRenderGlyphs() {
  const fb = new Uint8Array(fbInit);
  const fr = FG_RGBA & 0xff, fg = (FG_RGBA >>> 8) & 0xff, fb_c = (FG_RGBA >>> 16) & 0xff;
  for (let g = 0; g < N_GLYPHS; g++) {
    const p0x = 4 + ((g * 3) & 7), p0y = 4 + ((g * 5) & 7);
    const p1x = 16 + ((g * 7) % 12) - 6, p1y = 16 + ((g * 11) % 12) - 6;
    const p2x = 27 - ((g * 2) & 7), p2y = 27 - ((g * 3) & 7);
    const bx = [], by = [];
    for (let s = 0; s <= 16; s++) {
      const u = 16 - s, w0 = u * u, w1 = 2 * u * s, w2 = s * s;
      bx.push((w0 * p0x + w1 * p1x + w2 * p2x + 128) >> 8);
      by.push((w0 * p0y + w1 * p1y + w2 * p2y + 128) >> 8);
    }
    const gx = (g & 7) * 32, gy = ((g >> 3) & 3) * 32;
    for (let y = 0; y < 32; y++) {
      for (let x = 0; x < 32; x++) {
        let best = 9999;
        for (let s = 0; s <= 16; s++) {
          const dx = x - bx[s], dy = y - by[s], d2 = dx * dx + dy * dy;
          if (d2 < best) best = d2;
        }
        const a = Math.max(0, 255 - best * 10);
        if (a === 0) continue;
        const o = ((gy + y) * FB_W + (gx + x)) * 4;
        const inv = 255 - a;
        fb[o + 0] = ((fr * a + fb[o + 0] * inv + 127) / 255) | 0;
        fb[o + 1] = ((fg * a + fb[o + 1] * inv + 127) / 255) | 0;
        fb[o + 2] = ((fb_c * a + fb[o + 2] * inv + 127) / 255) | 0;
        fb[o + 3] = 0xff;
      }
    }
  }
  return fb;
}
const expFbSha = sha256Hex(refRenderGlyphs());

/* 2. UTF-8 -> UTF-16LE test data (64 KiB mixed ASCII + CJK + Emoji + Latin-1) */
const utfSample = "Hello, Wine11+Wasm! café 日本語🚀✨ FastMem-SIMD128 ";
const utfStr = utfSample.repeat(1000);
const utf8Buf = Buffer.from(utfStr, "utf8");
const utf16ExpBuf = Buffer.from(utfStr, "utf16le");
const utf16ExpSha = sha256Hex(utf16ExpBuf);

/* 3. Atomic command ring test vector (256 u64 commands, cap=32 -> 8 wraps!) */
const RING_CAP = 32, CMD_COUNT = 256;
const cmdBuf = new BigUint64Array(CMD_COUNT);
let expCmdSum = 0n;
for (let i = 0; i < CMD_COUNT; i++) {
  const v = (BigInt(i) * 0x123456789abcdef1n + 0x42n) & 0xffffffffffffffffn;
  cmdBuf[i] = v;
  expCmdSum = (expCmdSum + v) & 0xffffffffffffffffn;
}

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_FB_UNF   = 0x80_0100_0000n;
const VA_FB_FUS   = 0x80_0110_0000n;
const VA_ATLAS    = 0x80_0120_0000n;
const VA_UTF8     = 0x80_0130_0000n;
const VA_UTF16    = 0x80_0140_0000n;
const VA_RING     = 0x80_0150_0000n;
const VA_CMDS     = 0x80_0160_0000n;
const VA_COW_BUF  = 0x80_0170_0000n;
const VA_CODE_BUF = 0x80_0180_0000n;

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
  const pDv = new DataView(ex.memory.buffer);

  h.mapRange(VA_FB_UNF, FB_W * FB_H * 4);
  h.mapRange(VA_FB_FUS, FB_W * FB_H * 4);
  h.mapRange(VA_ATLAS, N_GLYPHS * 1024);
  h.mapRange(VA_UTF8, Math.ceil((utf8Buf.length + 4096) / 4096) * 4096);
  h.mapRange(VA_UTF16, Math.ceil((utf16ExpBuf.length + 4096) / 4096) * 4096);
  h.mapRange(VA_RING, 4096);
  h.mapRange(VA_CMDS, 4096); h.writeBytes(VA_CMDS, new Uint8Array(cmdBuf.buffer));
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. FreeType+Pixman Zero-Copy Text LTO --- */
  h.writeBytes(VA_FB_UNF, fbInit);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_glyph_bezier_raster_guestva(VA_ATLAS, N_GLYPHS) === 0 &&
     ex.portable_glyph_atlas_blend_rgba_guestva(VA_FB_UNF, FB_W, FB_H, VA_ATLAS, N_GLYPHS, FG_RGBA) === 0,
    `${label} FreeType unfused 2-call ok`);
  const unfHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  ok(sha256Hex(h.readBytes(VA_FB_UNF, FB_W * FB_H * 4)) === expFbSha,
    `${label} FreeType unfused SHA-256 === JS ref`);

  h.writeBytes(VA_FB_FUS, fbInit);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_freetype_pixman_text_lto_guestva(VA_FB_FUS, FB_W, FB_H, N_GLYPHS, FG_RGBA) === 0,
    `${label} FreeType fused LTO ok`);
  const fusHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  ok(sha256Hex(h.readBytes(VA_FB_FUS, FB_W * FB_H * 4)) === expFbSha,
    `${label} FreeType fused SHA-256 === JS ref`);
  ok(fusHits < unfHits, `${label} FreeType fused hits (${fusHits}) < unfused (${unfHits})`);
  ok(ex.portable_freetype_pixman_text_lto_guestva(VA_COW_BUF, 64, 64, 4, FG_RGBA) === -5 &&
     ex.portable_freetype_pixman_text_lto_guestva(VA_CODE_BUF, 64, 64, 4, FG_RGBA) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} FreeType LTO COW_RO=-5 / code_flag=-6 zero mutation`);
  const unfUs = measureMedianUs(() => {
    ex.portable_glyph_bezier_raster_guestva(VA_ATLAS, N_GLYPHS);
    ex.portable_glyph_atlas_blend_rgba_guestva(VA_FB_UNF, FB_W, FB_H, VA_ATLAS, N_GLYPHS, FG_RGBA);
  });
  const fusUs = measureMedianUs(() =>
    ex.portable_freetype_pixman_text_lto_guestva(VA_FB_FUS, FB_W, FB_H, N_GLYPHS, FG_RGBA));

  /* --- 2. UTF-8 -> UTF-16LE SIMD128 --- */
  h.writeBytes(VA_UTF8, utf8Buf);
  const utf16Units = utf16ExpBuf.length >> 1;
  const uRc = ex.portable_utf8_to_utf16le_guestva(VA_UTF16, utf16Units, VA_UTF8, utf8Buf.length, 64);
  const uGot = pDv.getInt32(64, true);
  ok(uRc === 0 && uGot === utf16Units &&
     sha256Hex(h.readBytes(VA_UTF16, utf16ExpBuf.length)) === utf16ExpSha,
    `${label} UTF-8->UTF-16LE ${utf8Buf.length}B mixed SHA-256 exact (rc=${uRc} got=${uGot} exp=${utf16Units})`);
  /* +4095 page-boundary emoji + invalid byte -> U+FFFD */
  const splitUtf8 = Buffer.from([0xf0, 0x9f, 0x9a, 0x80, 0xff, 0x41]); /* 🚀 + invalid + 'A' */
  h.writeBytes(VA_UTF8 + 4095n, splitUtf8);
  ok(ex.portable_utf8_to_utf16le_guestva(VA_UTF16, 16, VA_UTF8 + 4095n, splitUtf8.length, 64) === 0 &&
     pDv.getInt32(64, true) === 4 &&
     Buffer.from(h.readBytes(VA_UTF16, 8)).toString("hex") === "3dd880defdff4100",
    `${label} UTF-8->UTF-16LE +4095 emoji + invalid->U+FFFD exact`);
  ok(ex.portable_utf8_to_utf16le_guestva(VA_COW_BUF, 8192, VA_UTF8, 64, 64) === -5 &&
     ex.portable_utf8_to_utf16le_guestva(VA_CODE_BUF, 8192, VA_UTF8, 64, 64) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} UTF-8->UTF-16LE COW_RO=-5 / code_flag=-6 zero mutation`);
  const utfUs = measureMedianUs(() =>
    ex.portable_utf8_to_utf16le_guestva(VA_UTF16, utf16Units, VA_UTF8, utf8Buf.length, 64));

  /* --- 3. Lock-Free Atomic Command Ring --- */
  ok(ex.portable_atomic_cmd_ring_guestva(VA_RING, RING_CAP, VA_CMDS, CMD_COUNT, 64, 72) === 0 &&
     pDv.getBigUint64(64, true) === expCmdSum &&
     pDv.getUint32(72, true) === CMD_COUNT / RING_CAP,
    `${label} atomic cmd ring 256 cmds / 8 wraps exact checksum`);
  ok(ex.portable_atomic_cmd_ring_guestva(VA_RING + 4n, RING_CAP, VA_CMDS, 8, 64, 72) === -3,
    `${label} atomic cmd ring misaligned rejected (-3)`);
  ok(ex.portable_atomic_cmd_ring_guestva(VA_COW_BUF + 12288n, RING_CAP, VA_CMDS, 8, 64, 72) === -5 &&
     ex.portable_atomic_cmd_ring_guestva(VA_CODE_BUF + 12288n, RING_CAP, VA_CMDS, 8, 64, 72) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} atomic cmd ring COW_RO=-5 / code_flag=-6 zero mutation`);
  const ringUs = measureMedianUs(() =>
    ex.portable_atomic_cmd_ring_guestva(VA_RING, RING_CAP, VA_CMDS, CMD_COUNT, 64, 72));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    freetypeLto: { unfusedUs: unfUs, fusedUs: fusUs, speedup: Number((unfUs / fusUs).toFixed(2)), unfHits, fusHits, gvaSaved: N_GLYPHS * 1024 },
    utf8To16Us: utfUs,
    cmdRing256Us: ringUs,
  };
}

const report = {
  schema: "kwfex-z3-freetype-lto-utf16-cmdring/v1",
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
  `PASS [Z3_FREETYPE_LTO_UTF16_CMDRING_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `ft_lto=${summary.up64.freetypeLto.unfusedUs}us->${summary.up64.freetypeLto.fusedUs}us(${summary.up64.freetypeLto.speedup}x,` +
  `hits=${summary.up64.freetypeLto.unfHits}->${summary.up64.freetypeLto.fusHits},gva_saved=${N_GLYPHS * 1024}) ` +
  `utf8_16=${summary.up64.utf8To16Us}us/${summary.up32.utf8To16Us}us ` +
  `cmdring256=${summary.up64.cmdRing256Us}us/${summary.up32.cmdRing256Us}us ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

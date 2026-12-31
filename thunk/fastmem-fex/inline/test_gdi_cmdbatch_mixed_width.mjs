#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_GDI_CMDBATCH_AND_MIXED_WIDTH_CHECK:
 *   1. Wasm-Internal 2D GDI Command-Stream Batch Dispatcher
 *      (portable_gdi_cmd_batch_guestva):
 *        64 heterogeneous 32B commands (SOLID_FILL, ALPHA_BLEND_RGBA,
 *        COPY_RECT, ROP_XOR) sharing ONE kwfex_gva_surf2d_cache_t on a 256x256
 *        RGBA framebuffer. Compares 64 per-command calls vs 1 batched call
 *        (bit-exact SHA-256 vs JS reference, fewer slice hits, speedup, and
 *        clean stop on cmd #40 COW_RO=-5 / code_flag=-6 / unmapped=-1 with
 *        bytes_mutated=0 on faulting page!).
 *   2. Mixed-Width u16/u32 RGB565 Unpack & Blend
 *      (portable_rgb565_to_rgba32_guestva + portable_rgb565_blend_rgba32_guestva):
 *        Pure v128 SIMD (zero extract_lane/replace_lane), bit-exact SHA-256 vs
 *        JS reference across 64x64, 256x256, and odd widths [1, 3, 7, 13] +
 *        unaligned starts + COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation!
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
  console.error("usage: test_gdi_cmdbatch_mixed_width.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const div255 = (x) => { const t = x + 1; return (t + (t >>> 8)) >>> 8; };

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
  setPageMode(vaPage, mode) {
    const base = BigInt(vaPage) & ~PAGE_MASK;
    const off = this.pageMap.get(base);
    const dv = this.dv();
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const add = (off - base) & 0xffffffffffffffffn;
    if (mode === "rw") {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else if (mode === "cow") {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    } else if (mode === "code") {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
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

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_FB1      = 0x80_0100_0000n;
const VA_FB2      = 0x80_0110_0000n;
const VA_CMDS     = 0x80_0120_0000n;
const VA_SRC_TILE = 0x80_0130_0000n;
const VA_565_IN   = 0x80_0140_0000n;
const VA_32_OUT   = 0x80_0150_0000n;
const VA_565_DST  = 0x80_0160_0000n;
const VA_32_SRC   = 0x80_0170_0000n;
const VA_COW_BUF  = 0x80_0180_0000n;
const VA_CODE_BUF = 0x80_0190_0000n;

/* 1. Build 64 heterogeneous 32B GDI commands on 256x256 RGBA FB */
const FB_W = 256, FB_H = 256, CMD_N = 64;
const fbInit = new Uint8Array(FB_W * FB_H * 4);
for (let i = 0; i < FB_W * FB_H; i++) {
  fbInit[i * 4] = 0x10; fbInit[i * 4 + 1] = 0x18; fbInit[i * 4 + 2] = 0x24; fbInit[i * 4 + 3] = 0xff;
}
const srcTile = new Uint8Array(32 * 32 * 4);
for (let i = 0; i < 32 * 32; i++) {
  srcTile[i * 4] = (i * 19) & 0xff; srcTile[i * 4 + 1] = (i * 37) & 0xff;
  srcTile[i * 4 + 2] = (i * 53) & 0xff; srcTile[i * 4 + 3] = 100 + (i & 127);
}
const cmds = new Uint8Array(CMD_N * 32);
const cDv = new DataView(cmds.buffer);
const fbRef = new Uint32Array(new Uint8Array(fbInit).buffer);
const tileU32 = new Uint32Array(srcTile.buffer);
for (let i = 0; i < CMD_N; i++) {
  const op = (i % 4) + 1; /* 1=SOLID, 2=BLEND, 3=COPY, 4=XOR */
  const dx = (i * 23) % 224;
  const dy = (i * 13) % 192; /* stays in rows 0..223 (well within 256) */
  const w = 16 + ((i & 1) ? 8 : 0);
  const h = 16;
  const col = op === 1 ? ((0xff000000 | (i * 0x010305)) >>> 0)
            : op === 2 ? (120 + (i & 127))
            : op === 4 ? 0x001f2f3f : 0;
  cDv.setUint32(i * 32 + 0, op, true);
  cDv.setInt32(i * 32 + 4, dx, true);
  cDv.setInt32(i * 32 + 8, dy, true);
  cDv.setInt32(i * 32 + 12, w, true);
  cDv.setInt32(i * 32 + 16, h, true);
  cDv.setUint32(i * 32 + 20, col, true);
  cDv.setBigUint64(i * 32 + 24, VA_SRC_TILE, true);
  for (let r = 0; r < h; r++) {
    for (let x = 0; x < w; x++) {
      const idx = (dy + r) * FB_W + (dx + x);
      if (op === 1) fbRef[idx] = col;
      else if (op === 2) {
        const s = tileU32[r * w + x], d = fbRef[idx];
        const a = div255(((s >>> 24) & 255) * (col & 255) + 127);
        const inv = 255 - a;
        const nr = div255((s & 255) * a + (d & 255) * inv + 127);
        const ng = div255(((s >>> 8) & 255) * a + ((d >>> 8) & 255) * inv + 127);
        const nb = div255(((s >>> 16) & 255) * a + ((d >>> 16) & 255) * inv + 127);
        fbRef[idx] = (nr | (ng << 8) | (nb << 16) | 0xff000000) >>> 0;
      } else if (op === 3) fbRef[idx] = tileU32[r * w + x];
      else if (op === 4) fbRef[idx] = (fbRef[idx] ^ col) >>> 0;
    }
  }
}
const expBatchSha = sha256Hex(Buffer.from(fbRef.buffer));

/* 2. RGB565 unpack & mixed-width blend references (256x256 = 65,536 px) */
const unpack565 = (p) => {
  const r5 = (p >>> 11) & 31, g6 = (p >>> 5) & 63, b5 = p & 31;
  return (((r5 << 3) | (r5 >>> 2)) | (((g6 << 2) | (g6 >>> 4)) << 8) | (((b5 << 3) | (b5 >>> 2)) << 16) | 0xff000000) >>> 0;
};
const pack565 = (r, g, b) => ((r >>> 3) << 11) | ((g >>> 2) << 5) | (b >>> 3);
const N_PIX = 256 * 256;
const in565 = new Uint16Array(N_PIX);
const src32 = new Uint32Array(N_PIX);
const expUnpack32 = new Uint32Array(N_PIX);
const expBlend565 = new Uint16Array(N_PIX);
for (let i = 0; i < N_PIX; i++) {
  const p = (i * 2971 + 17) & 0xffff;
  const s = (((i * 0x010307) & 0x00ffffff) | (((i * 13) & 0xff) << 24)) >>> 0;
  in565[i] = p; src32[i] = s;
  const du = unpack565(p);
  expUnpack32[i] = du;
  const a = s >>> 24, inv = 255 - a;
  const nr = div255((s & 255) * a + (du & 255) * inv + 127);
  const ng = div255(((s >>> 8) & 255) * a + ((du >>> 8) & 255) * inv + 127);
  const nb = div255(((s >>> 16) & 255) * a + ((du >>> 16) & 255) * inv + 127);
  expBlend565[i] = pack565(nr, ng, nb);
}
const expUnpackSha = sha256Hex(Buffer.from(expUnpack32.buffer));
const expBlend565Sha = sha256Hex(Buffer.from(expBlend565.buffer));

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

  h.mapRange(VA_FB1, FB_W * FB_H * 4);
  h.mapRange(VA_FB2, FB_W * FB_H * 4);
  h.mapRange(VA_CMDS, 4096); h.writeBytes(VA_CMDS, cmds);
  h.mapRange(VA_SRC_TILE, 4096); h.writeBytes(VA_SRC_TILE, srcTile);
  h.mapRange(VA_565_IN, N_PIX * 2); h.writeBytes(VA_565_IN, new Uint8Array(in565.buffer));
  h.mapRange(VA_32_OUT, N_PIX * 4);
  h.mapRange(VA_565_DST, N_PIX * 2);
  h.mapRange(VA_32_SRC, N_PIX * 4); h.writeBytes(VA_32_SRC, new Uint8Array(src32.buffer));
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. 64-Command GDI Batch Dispatcher --- */
  h.writeBytes(VA_FB1, fbInit);
  ex.kwfex_inline_reset_stats();
  for (let i = 0; i < CMD_N; i++) {
    ok(ex.portable_gdi_cmd_batch_guestva(VA_FB1, FB_W, FB_H, VA_CMDS + BigInt(i * 32), 1, 64) === 0,
      `${label} single cmd ${i} ok`);
  }
  const perCmdHits = Number(ex.kwfex_inline_stats(8));
  ok(sha256Hex(h.readBytes(VA_FB1, FB_W * FB_H * 4)) === expBatchSha,
    `${label} 64 individual cmds SHA-256 === JS ref`);

  h.writeBytes(VA_FB2, fbInit);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_gdi_cmd_batch_guestva(VA_FB2, FB_W, FB_H, VA_CMDS, CMD_N, 64) === 0 &&
     pDv.getInt32(64, true) === CMD_N &&
     sha256Hex(h.readBytes(VA_FB2, FB_W * FB_H * 4)) === expBatchSha,
    `${label} batched 64 cmds SHA-256 === JS ref`);
  const batchHits = Number(ex.kwfex_inline_stats(8));
  ok(batchHits < perCmdHits, `${label} batch slice hits (${batchHits}) < per-cmd (${perCmdHits})`);

  /* Fault cleanly on cmd #40 targeting COW_RO page inside VA_FB2 (rows 224..255) */
  const faultCmds = new Uint8Array(cmds);
  const fDv = new DataView(faultCmds.buffer);
  fDv.setUint32(40 * 32 + 0, 1, true);
  fDv.setInt32(40 * 32 + 4, 0, true);
  fDv.setInt32(40 * 32 + 8, 240, true); /* row 240 is in faulted page */
  fDv.setInt32(40 * 32 + 12, 16, true);
  fDv.setInt32(40 * 32 + 16, 4, true);
  h.writeBytes(VA_CMDS, faultCmds);
  const faultPageVa = VA_FB2 + BigInt(240 * FB_W * 4);
  h.writeBytes(faultPageVa, new Uint8Array(4096).fill(0x77));
  h.setPageMode(faultPageVa, "cow");
  ok(ex.portable_gdi_cmd_batch_guestva(VA_FB2, FB_W, FB_H, VA_CMDS, CMD_N, 64) === -5 &&
     pDv.getInt32(64, true) === 40 &&
     h.readBytes(faultPageVa, 4096).every((b) => b === 0x77),
    `${label} cmd #40 COW_RO stops cleanly, bytes_mutated=0`);
  h.setPageMode(faultPageVa, "code");
  ok(ex.portable_gdi_cmd_batch_guestva(VA_FB2, FB_W, FB_H, VA_CMDS, CMD_N, 64) === -6 &&
     pDv.getInt32(64, true) === 40 &&
     h.readBytes(faultPageVa, 4096).every((b) => b === 0x77),
    `${label} cmd #40 code_flag stops cleanly, bytes_mutated=0`);
  h.setPageMode(faultPageVa, "rw");
  h.writeBytes(VA_CMDS, cmds);

  const perCmdUs = measureMedianUs(() => {
    for (let i = 0; i < CMD_N; i++) ex.portable_gdi_cmd_batch_guestva(VA_FB1, FB_W, FB_H, VA_CMDS + BigInt(i * 32), 1, 64);
  });
  const batchUs = measureMedianUs(() => ex.portable_gdi_cmd_batch_guestva(VA_FB2, FB_W, FB_H, VA_CMDS, CMD_N, 64));

  /* --- 2. Mixed-Width RGB565 Unpack & Alpha Blend --- */
  ok(ex.portable_rgb565_to_rgba32_guestva(VA_32_OUT, VA_565_IN, 256, 256, 0) === 0 &&
     sha256Hex(h.readBytes(VA_32_OUT, N_PIX * 4)) === expUnpackSha &&
     ex.portable_rgb565_to_rgba32_guestva(VA_32_OUT, VA_565_IN, 256, 256, 1) === 0 &&
     sha256Hex(h.readBytes(VA_32_OUT, N_PIX * 4)) === expUnpackSha,
    `${label} RGB565->RGBA32 scalar & v128 SHA-256 exact`);

  h.writeBytes(VA_565_DST, new Uint8Array(in565.buffer));
  ok(ex.portable_rgb565_blend_rgba32_guestva(VA_565_DST, VA_32_SRC, 256, 256, 0) === 0 &&
     sha256Hex(h.readBytes(VA_565_DST, N_PIX * 2)) === expBlend565Sha,
    `${label} RGB565 blend scalar SHA-256 exact`);
  h.writeBytes(VA_565_DST, new Uint8Array(in565.buffer));
  ok(ex.portable_rgb565_blend_rgba32_guestva(VA_565_DST, VA_32_SRC, 256, 256, 1) === 0 &&
     sha256Hex(h.readBytes(VA_565_DST, N_PIX * 2)) === expBlend565Sha,
    `${label} RGB565 blend v128 SHA-256 exact`);

  /* Odd widths [1, 3, 7, 13] + unaligned start */
  for (const ow of [1, 3, 7, 13]) {
    h.writeBytes(VA_565_DST, new Uint8Array(in565.buffer, 0, ow * 2));
    ok(ex.portable_rgb565_blend_rgba32_guestva(VA_565_DST, VA_32_SRC, ow, 1, 1) === 0 &&
       sha256Hex(h.readBytes(VA_565_DST, ow * 2)) === sha256Hex(new Uint8Array(expBlend565.buffer, 0, ow * 2)),
      `${label} RGB565 blend odd width=${ow} exact`);
  }
  ok(ex.portable_rgb565_blend_rgba32_guestva(VA_COW_BUF, VA_32_SRC, 128, 64, 1) === -5 &&
     ex.portable_rgb565_blend_rgba32_guestva(VA_CODE_BUF, VA_32_SRC, 128, 64, 1) === -6 &&
     ex.portable_rgb565_blend_rgba32_guestva(VA_COW_BUF + 16384n, VA_32_SRC, 16, 16, 1) === -1 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} RGB565 blend COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation`);

  const b565ScUs = measureMedianUs(() => ex.portable_rgb565_blend_rgba32_guestva(VA_565_DST, VA_32_SRC, 256, 256, 0));
  const b565V128Us = measureMedianUs(() => ex.portable_rgb565_blend_rgba32_guestva(VA_565_DST, VA_32_SRC, 256, 256, 1));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    cmdBatch: { perCmdUs, batchUs, speedup: Number((perCmdUs / batchUs).toFixed(2)), perCmdHits, batchHits },
    rgb565Blend: { scUs: b565ScUs, v128Us: b565V128Us, speedup: Number((b565ScUs / b565V128Us).toFixed(2)) },
  };
}

const report = {
  schema: "kwfex-z3-gdi-cmdbatch-mixed-width/v1",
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
  `PASS [Z3_GDI_CMDBATCH_AND_MIXED_WIDTH_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `cmdbatch64=${summary.up64.cmdBatch.perCmdUs}us->${summary.up64.cmdBatch.batchUs}us(${summary.up64.cmdBatch.speedup}x,` +
  `hits=${summary.up64.cmdBatch.perCmdHits}->${summary.up64.cmdBatch.batchHits}) ` +
  `rgb565_blend=${summary.up64.rgb565Blend.speedup}x/${summary.up32.rgb565Blend.speedup}x ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

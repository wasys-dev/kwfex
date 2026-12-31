#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_SPAN2_ZBUF_DYNINFLATE_CHECK:
 *   1. 2-Slot Windowed Span Cache (kwfex_gva_span2_cache_t) + Re-bench of
 *      64-op GDI Batch (portable_gdi_cmd_batch_span2_guestva):
 *        With maxSpanPages=32 (128 KiB/window), 2 slots hold the ENTIRE
 *        256x256 RGBA framebuffer (256 KiB) simultaneously! Verifies bit-exact
 *        SHA-256 parity vs JS reference + massive hit drop vs per-command
 *        calls (<= 32 slice hits) + cmd #40 COW_RO=-5 / code_flag=-6 (0 bytes mutated).
 *   2. 3-Surface Software Z-Buffer Textured Triangle Batch
 *      (portable_zbuf_tex_tri_batch_guestva):
 *        32 overlapping textured triangles rasterized onto 128x128 RGBA color
 *        + 128x128 u16 Z-buffer from a 64x64 RGBA texture (exact integer
 *        barycentric interpolation). Verifies bit-exact color + Z SHA-256 vs
 *        JS BigInt reference + atomic COW_RO=-5 (color AND zbuf) / code_flag=-6 /
 *        unmapped=-1 with bytes_mutated=0.
 *   3. Full RFC 1951 Dynamic Huffman Inflate (portable_zlib_raw_inflate_guestva):
 *        Supports BTYPE=00 (stored), BTYPE=01 (fixed Huffman), and BTYPE=10
 *        (dynamic canonical Huffman). Verified directly against real
 *        node:zlib.deflateRawSync() output on 64 KiB mixed JSON/code/binary
 *        (asserts BTYPE=10 dynamic block header!) + COW_RO=-5 / code_flag=-6 /
 *        unmapped=-1 with bytes_mutated=0.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { deflateRawSync } from "node:zlib";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_span2_zbuf_dyninflate.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
      ? { initial: 160n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 160, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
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
const VA_ZCOLOR   = 0x80_0140_0000n;
const VA_ZBUF     = 0x80_0150_0000n;
const VA_ZTEX     = 0x80_0160_0000n;
const VA_ZTRIS    = 0x80_0170_0000n;
const VA_INF_SRC  = 0x80_0180_0000n;
const VA_INF_DST  = 0x80_0190_0000n;
const VA_COW_BUF  = 0x80_01a0_0000n;
const VA_CODE_BUF = 0x80_01b0_0000n;

/* --- 1. 64-op GDI Batch Reference (identical to cmdbatch64) --- */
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
  const op = (i % 4) + 1;
  const dx = (i * 23) % 224;
  const dy = (i * 13) % 192;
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

/* --- 2. 32-Triangle Z-Buffer Textured Rasterizer Reference (128x128, 64x64 tex) --- */
const ZW = 128, ZH = 128, TW = 64, TH = 64, TRI_N = 32;
const zTex = new Uint32Array(TW * TH);
for (let y = 0; y < TH; y++) {
  for (let x = 0; x < TW; x++) {
    const chk = ((x >> 3) ^ (y >> 3)) & 1;
    const r = (chk ? 220 : 40) ^ ((x * 3) & 31);
    const g = (y * 4) & 255;
    const b = (chk ? 80 : 210) ^ ((x * 2) & 31);
    zTex[y * TW + x] = (r | (g << 8) | (b << 16) | 0xff000000) >>> 0;
  }
}
const tris = new Uint8Array(TRI_N * 64);
const tDv = new DataView(tris.buffer);
const zColRef = new Uint32Array(ZW * ZH).fill(0xff101820);
const zBufRef = new Uint16Array(ZW * ZH).fill(0xffff);
const edge2d = (ax, ay, bx, by, px, py) => BigInt(bx - ax) * BigInt(py - ay) - BigInt(by - ay) * BigInt(px - ax);
let expPxDrawn = 0;
for (let i = 0; i < TRI_N; i++) {
  const cx = 16 + ((i * 29) % 96);
  const cy = 16 + ((i * 37) % 96);
  const rad = 14 + (i % 18);
  const baseZ = 5000 + ((i * 1931) % 50000);
  let v0 = [cx - rad, cy - rad / 2 | 0, baseZ, 0, 0];
  let v1 = [cx + rad, cy - (i % 9) + 4, baseZ + 2000, 63 << 8, (i & 3) << 11];
  let v2 = [cx + ((i & 1) ? -6 : 6), cy + rad, baseZ + 4000, 32 << 8, 63 << 8];
  const off = i * 64;
  [v0, v1, v2].forEach((v, vi) => v.forEach((c, ci) => tDv.setInt32(off + vi * 20 + ci * 4, c, true)));
  tDv.setUint32(off + 60, 0, true);
  let area = edge2d(v0[0], v0[1], v1[0], v1[1], v2[0], v2[1]);
  if (area === 0n) continue;
  if (area < 0n) { [v1, v2] = [v2, v1]; area = -area; }
  const minx = Math.max(0, Math.min(v0[0], v1[0], v2[0]));
  const maxx = Math.min(ZW - 1, Math.max(v0[0], v1[0], v2[0]));
  const miny = Math.max(0, Math.min(v0[1], v1[1], v2[1]));
  const maxy = Math.min(ZH - 1, Math.max(v0[1], v1[1], v2[1]));
  for (let py = miny; py <= maxy; py++) {
    for (let px = minx; px <= maxx; px++) {
      const w0 = edge2d(v1[0], v1[1], v2[0], v2[1], px, py);
      const w1 = edge2d(v2[0], v2[1], v0[0], v0[1], px, py);
      const w2 = edge2d(v0[0], v0[1], v1[0], v1[1], px, py);
      if (w0 < 0n || w1 < 0n || w2 < 0n) continue;
      let zv = Number((w0 * BigInt(v0[2]) + w1 * BigInt(v1[2]) + w2 * BigInt(v2[2])) / area);
      if (zv > 65535) zv = 65535;
      const idx = py * ZW + px;
      if (zv >= zBufRef[idx]) continue;
      const u = Number((w0 * BigInt(v0[3]) + w1 * BigInt(v1[3]) + w2 * BigInt(v2[3])) / area);
      const v = Number((w0 * BigInt(v0[4]) + w1 * BigInt(v1[4]) + w2 * BigInt(v2[4])) / area);
      zBufRef[idx] = zv;
      zColRef[idx] = zTex[((v >>> 8) & (TH - 1)) * TW + ((u >>> 8) & (TW - 1))];
      expPxDrawn++;
    }
  }
}
const expZColSha = sha256Hex(Buffer.from(zColRef.buffer));
const expZBufSha = sha256Hex(Buffer.from(zBufRef.buffer));

/* --- 3. Real RFC 1951 Dynamic Huffman Payload from node:zlib.deflateRawSync --- */
const parts = [];
for (let i = 0; parts.reduce((a, b) => a + b.length, 0) < 65536; i++) {
  parts.push(Buffer.from(`{"frame":${i},"op":"ALPHA_BLEND","rect":[${i % 256},${(i * 7) % 192},32,16],"tag":"kwfex-z3-span2-huffman-${i % 13}"}\n`));
}
const dynPlain64k = Buffer.concat(parts).subarray(0, 65536);
/* Inject pseudo-random binary tail so zlib chooses rich dynamic code lengths */
for (let i = 56000; i < 65536; i++) dynPlain64k[i] = (i * 131 + ((i >> 3) ^ (i >> 7)) * 29) & 0xff;
const dynComp = deflateRawSync(dynPlain64k, { level: 6 });
const dynBtype = (dynComp[0] >> 1) & 3;
assert.equal(dynBtype, 2, `expected node:zlib.deflateRawSync to emit BTYPE=10 dynamic Huffman, got ${dynBtype}`);
const expDynSha = sha256Hex(dynPlain64k);

/* Also test BTYPE=00 stored block + BTYPE=01 fixed Huffman block */
const storedPlain = Buffer.from("KWFEX_Z3_STORED_BLOCK_RFC1951_OK!");
const storedComp = deflateRawSync(storedPlain, { level: 0 });
assert.equal((storedComp[0] >> 1) & 3, 0, "expected BTYPE=00 stored block");
const fixedPlain = Buffer.from("AB");
/* Minimal hand-crafted valid BTYPE=01 fixed Huffman block for "AB": BFINAL=1, BTYPE=01 */
const fixedBits = [];
const pushBits = (val, n) => { for (let i = 0; i < n; i++) fixedBits.push((val >> i) & 1); };
const pushRev = (val, n) => { for (let i = n - 1; i >= 0; i--) fixedBits.push((val >> i) & 1); };
pushBits(1, 1); pushBits(1, 2); /* BFINAL=1, BTYPE=01 */
pushRev(0x30 + 65, 8); pushRev(0x30 + 66, 8); pushRev(0, 7); /* 'A', 'B', EOB */
const fixedComp = new Uint8Array(Math.ceil(fixedBits.length / 8));
fixedBits.forEach((b, i) => { fixedComp[i >> 3] |= b << (i & 7); });

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 160, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 160, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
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
  h.mapRange(VA_ZCOLOR, ZW * ZH * 4);
  h.mapRange(VA_ZBUF, ZW * ZH * 2);
  h.mapRange(VA_ZTEX, TW * TH * 4); h.writeBytes(VA_ZTEX, new Uint8Array(zTex.buffer));
  h.mapRange(VA_ZTRIS, 4096); h.writeBytes(VA_ZTRIS, tris);
  h.mapRange(VA_INF_SRC, 65536);
  h.mapRange(VA_INF_DST, 65536);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. 2-Slot Span Cache GDI 64-op Batch --- */
  h.writeBytes(VA_FB1, fbInit);
  ex.kwfex_inline_reset_stats();
  for (let i = 0; i < CMD_N; i++) {
    ok(ex.portable_gdi_cmd_batch_guestva(VA_FB1, FB_W, FB_H, VA_CMDS + BigInt(i * 32), 1, 64) === 0,
      `${label} single cmd ${i} ok`);
  }
  const perCmdHits = Number(ex.kwfex_inline_stats(8));
  ok(sha256Hex(h.readBytes(VA_FB1, FB_W * FB_H * 4)) === expBatchSha,
    `${label} 64 single cmds SHA-256 exact`);

  h.writeBytes(VA_FB2, fbInit);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_gdi_cmd_batch_span2_guestva(VA_FB2, FB_W, FB_H, VA_CMDS, CMD_N, 64) === 0 &&
     pDv.getInt32(64, true) === CMD_N &&
     sha256Hex(h.readBytes(VA_FB2, FB_W * FB_H * 4)) === expBatchSha,
    `${label} span2 batched 64 cmds SHA-256 === JS ref`);
  const span2Hits = Number(ex.kwfex_inline_stats(8));
  ok(span2Hits <= 32 && span2Hits < perCmdHits,
    `${label} span2 slice hits (${span2Hits}) <= 32 << per-cmd (${perCmdHits})`);

  const faultCmds = new Uint8Array(cmds);
  const fDv = new DataView(faultCmds.buffer);
  fDv.setUint32(40 * 32 + 0, 1, true);
  fDv.setInt32(40 * 32 + 4, 0, true);
  fDv.setInt32(40 * 32 + 8, 240, true);
  fDv.setInt32(40 * 32 + 12, 16, true);
  fDv.setInt32(40 * 32 + 16, 4, true);
  h.writeBytes(VA_CMDS, faultCmds);
  const faultPageVa = VA_FB2 + BigInt(240 * FB_W * 4);
  h.writeBytes(faultPageVa, new Uint8Array(4096).fill(0x77));
  h.setPageMode(faultPageVa, "cow");
  ok(ex.portable_gdi_cmd_batch_span2_guestva(VA_FB2, FB_W, FB_H, VA_CMDS, CMD_N, 64) === -5 &&
     pDv.getInt32(64, true) === 40 &&
     h.readBytes(faultPageVa, 4096).every((b) => b === 0x77),
    `${label} span2 cmd #40 COW_RO=-5 bytes_mutated=0`);
  h.setPageMode(faultPageVa, "code");
  ok(ex.portable_gdi_cmd_batch_span2_guestva(VA_FB2, FB_W, FB_H, VA_CMDS, CMD_N, 64) === -6 &&
     pDv.getInt32(64, true) === 40 &&
     h.readBytes(faultPageVa, 4096).every((b) => b === 0x77),
    `${label} span2 cmd #40 code_flag=-6 bytes_mutated=0`);
  h.setPageMode(faultPageVa, "rw");
  h.writeBytes(VA_CMDS, cmds);

  const perCmdUs = measureMedianUs(() => {
    for (let i = 0; i < CMD_N; i++) ex.portable_gdi_cmd_batch_guestva(VA_FB1, FB_W, FB_H, VA_CMDS + BigInt(i * 32), 1, 64);
  });
  const span2Us = measureMedianUs(() => ex.portable_gdi_cmd_batch_span2_guestva(VA_FB2, FB_W, FB_H, VA_CMDS, CMD_N, 64));

  /* --- 2. 3-Surface Z-Buffer Textured Triangle Batch --- */
  h.writeBytes(VA_ZCOLOR, new Uint8Array(new Uint32Array(ZW * ZH).fill(0xff101820).buffer));
  h.writeBytes(VA_ZBUF, new Uint8Array(new Uint16Array(ZW * ZH).fill(0xffff).buffer));
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_zbuf_tex_tri_batch_guestva(VA_ZCOLOR, VA_ZBUF, ZW, ZH, VA_ZTEX, TW, TH, VA_ZTRIS, TRI_N, 64) === 0 &&
     pDv.getInt32(64, true) === expPxDrawn &&
     sha256Hex(h.readBytes(VA_ZCOLOR, ZW * ZH * 4)) === expZColSha &&
     sha256Hex(h.readBytes(VA_ZBUF, ZW * ZH * 2)) === expZBufSha,
    `${label} Z-buf 32 tris color+Z SHA-256 exact (px=${expPxDrawn})`);
  const zbufHits = Number(ex.kwfex_inline_stats(8));
  ok(zbufHits <= 8, `${label} Z-buf 3-surface slice hits (${zbufHits}) <= 8`);
  ok(ex.portable_zbuf_tex_tri_batch_guestva(VA_COW_BUF, VA_ZBUF, 64, 64, VA_ZTEX, TW, TH, VA_ZTRIS, TRI_N, 64) === -5 &&
     ex.portable_zbuf_tex_tri_batch_guestva(VA_ZCOLOR, VA_COW_BUF, 128, 64, VA_ZTEX, TW, TH, VA_ZTRIS, TRI_N, 64) === -5 &&
     ex.portable_zbuf_tex_tri_batch_guestva(VA_CODE_BUF, VA_ZBUF, 64, 64, VA_ZTEX, TW, TH, VA_ZTRIS, TRI_N, 64) === -6 &&
     ex.portable_zbuf_tex_tri_batch_guestva(VA_COW_BUF + 16384n, VA_ZBUF, 32, 32, VA_ZTEX, TW, TH, VA_ZTRIS, TRI_N, 64) === -1 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} Z-buf COW_RO(col+z)=-5 / code_flag=-6 / unmapped=-1 zero mutation`);
  const zbufUs = measureMedianUs(() => ex.portable_zbuf_tex_tri_batch_guestva(VA_ZCOLOR, VA_ZBUF, ZW, ZH, VA_ZTEX, TW, TH, VA_ZTRIS, TRI_N, 64));

  /* --- 3. Full RFC 1951 Inflate (stored + fixed + dynamic node:zlib) --- */
  h.writeBytes(VA_INF_SRC, storedComp);
  ok(ex.portable_zlib_raw_inflate_guestva(VA_INF_DST, 65536, VA_INF_SRC, storedComp.length, 64) === 0 &&
     pDv.getInt32(64, true) === storedPlain.length &&
     sha256Hex(h.readBytes(VA_INF_DST, storedPlain.length)) === sha256Hex(storedPlain),
    `${label} inflate BTYPE=00 stored exact`);

  h.writeBytes(VA_INF_SRC, fixedComp);
  ok(ex.portable_zlib_raw_inflate_guestva(VA_INF_DST, 65536, VA_INF_SRC, fixedComp.length, 64) === 0 &&
     pDv.getInt32(64, true) === fixedPlain.length &&
     sha256Hex(h.readBytes(VA_INF_DST, fixedPlain.length)) === sha256Hex(fixedPlain),
    `${label} inflate BTYPE=01 fixed exact`);

  h.writeBytes(VA_INF_SRC, dynComp);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_zlib_raw_inflate_guestva(VA_INF_DST, 65536, VA_INF_SRC, dynComp.length, 64) === 0 &&
     pDv.getInt32(64, true) === 65536 &&
     sha256Hex(h.readBytes(VA_INF_DST, 65536)) === expDynSha,
    `${label} inflate BTYPE=10 dynamic node:zlib 64KiB SHA-256 exact`);
  const dynHits = Number(ex.kwfex_inline_stats(8));
  ok(dynHits <= 8, `${label} inflate 64KiB slice hits (${dynHits}) <= 8`);
  ok(ex.portable_zlib_raw_inflate_guestva(VA_COW_BUF, 16384, VA_INF_SRC, dynComp.length, 64) === -5 &&
     ex.portable_zlib_raw_inflate_guestva(VA_CODE_BUF, 16384, VA_INF_SRC, dynComp.length, 64) === -6 &&
     ex.portable_zlib_raw_inflate_guestva(VA_COW_BUF + 16384n, 4096, VA_INF_SRC, dynComp.length, 64) === -1 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} inflate COW_RO=-5 / code_flag=-6 / unmapped=-1 zero mutation`);
  const dynUs = measureMedianUs(() => ex.portable_zlib_raw_inflate_guestva(VA_INF_DST, 65536, VA_INF_SRC, dynComp.length, 64));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    span2CmdBatch: { perCmdUs, span2Us, speedup: Number((perCmdUs / span2Us).toFixed(2)), perCmdHits, span2Hits },
    zbuf32: { pxDrawn: expPxDrawn, us: zbufUs, sliceHits: zbufHits },
    dynInflate64k: { compBytes: dynComp.length, btype: dynBtype, us: dynUs, sliceHits: dynHits },
  };
}

const report = {
  schema: "kwfex-z3-span2-zbuf-dyninflate/v1",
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
  `PASS [Z3_SPAN2_ZBUF_DYNINFLATE_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `span2_cmd64=${summary.up64.span2CmdBatch.perCmdUs}us->${summary.up64.span2CmdBatch.span2Us}us` +
  `(${summary.up64.span2CmdBatch.speedup}x,hits=${summary.up64.span2CmdBatch.perCmdHits}->${summary.up64.span2CmdBatch.span2Hits}) ` +
  `zbuf32=${summary.up64.zbuf32.us}us/${summary.up32.zbuf32.us}us(px=${expPxDrawn},hits=${summary.up64.zbuf32.sliceHits}) ` +
  `dyn_inflate64k=${dynComp.length}B->65536B(${summary.up64.dynInflate64k.us}us/${summary.up32.dynInflate64k.us}us,` +
  `btype=${dynBtype},hits=${summary.up64.dynInflate64k.sliceHits}) variants=up64,up64_shared,up32,up32_shared`,
);

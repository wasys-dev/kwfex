#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Realistic 24-draw 640x480 multi-window Win32 desktop composition benchmark
 * comparing 24 individual kwfex_z3e_* calls vs 1-call kwfex_z3e_dibdrv_dispatch_batch_v2
 * on BOTH UP64 and UP32 (exact 101 exports, 13 C2 imports):
 *   - Background StretchBlt, overlapping translucent windows (AlphaBlend AC_SRC_ALPHA),
 *     titlebar GradientFill (H/V), RoundRect, BevelFrame, ExtTextOutW (AA8 + ClearType LCD),
 *     clipped SolidRects, RopXor selection box, overlapping BitBlt memmove scroll,
 *     TransparentBlt cursor (op 27).
 *   - Mid-batch COW_RO=-5 recovery at draw index 12 (out_done===12 -> host resolves COW
 *     to fresh backing pages -> resume 12..23 -> bit-exact match + parent_intact=1)
 *   - Mid-session RW -> code_flag=-6 downgrade (bytes_mutated=0, dummy_writes=0)
 *
 * Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_wine_desktop_640x480_batch_compare.mjs <up64.wasm> <up32.wasm> <out.json>");
}

const W = 640, H = 480, STRIDE = W * 4, FB_BYTES = STRIDE * H; /* 1,228,800 B = 300 pages exact */
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;

/* Strictly disjoint DTLB slots spaced 4 MiB apart inside 64 MiB ring (max buffer 1.17 MiB). */
const FB_VA      = 0x00007ffff0000000n; /*  0 MiB */
const BG_VA      = 0x0000555500400000n; /*  4 MiB */
const WIN_A_VA   = 0x0000555500800000n; /*  8 MiB */
const WIN_B_VA   = 0x0000555500c00000n; /* 12 MiB */
const CURSOR_VA  = 0x0000555501000000n; /* 16 MiB */
const AA_MASK_VA = 0x0000555501400000n; /* 20 MiB */
const LCD_MSK_VA = 0x0000555501800000n; /* 24 MiB */
const RECTS_VA   = 0x0000555501c00000n; /* 28 MiB */
const DESC_VA    = 0x0000555502000000n; /* 32 MiB */
const DONE_VA    = 0x0000555502400000n; /* 36 MiB */
const COW_FB_VA  = 0x0000555502800000n; /* 40 MiB */
const XOR_VA     = 0x0000555502c00000n; /* 44 MiB */

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
const fillPattern = (buf, seed) => {
  let s = seed >>> 0;
  for (let i = 0; i < buf.length; i += 4) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    buf[i] = s & 0xff;
    if (i + 1 < buf.length) buf[i + 1] = (s >>> 8) & 0xff;
    if (i + 2 < buf.length) buf[i + 2] = (s >>> 16) & 0xff;
    if (i + 3 < buf.length) buf[i + 3] = (s >>> 24) & 0xff;
  }
};

class MockHost {
  constructor(isMem64) {
    this.isMem64 = isMem64;
    this.memory = new WebAssembly.Memory(
      isMem64
        ? { initial: 1536n, maximum: 32768n, address: "i64", shared: false }
        : { initial: 1536, maximum: 32768, shared: false }
    );
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextHost = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.tlbValid = 1;
    this.lastStatus = 0;
    this.storeCalls = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  mapContig(startVa, len) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = first; p <= last; p += PAGE_SIZE) {
      this.pages.set(p, { off: this.nextHost, cowRo: false, codeMarked: false });
      this.nextHost += PAGE_SIZE;
      this.fillTlb(p, false);
      this.fillTlb(p, true);
    }
  }
  setRangeMode(startVa, len, { cowRo = false, codeMarked = false }) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    const dv = new DataView(this.memory.buffer);
    for (let p = first; p <= last; p += PAGE_SIZE) {
      const e = this.pages.get(p);
      e.cowRo = cowRo;
      e.codeMarked = codeMarked;
      this.fillTlb(p, false);
      if (cowRo) {
        const slot = Number((p >> 12n) & DTLB_MASK);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
      } else {
        this.fillTlb(p, true);
      }
    }
  }
  cowResolveRange(startVa, len) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    const u8 = new Uint8Array(this.memory.buffer);
    const saved = [];
    for (let p = first; p <= last; p += PAGE_SIZE) {
      const oldOff = Number(this.pages.get(p).off);
      const newOff = this.nextHost;
      this.nextHost += PAGE_SIZE;
      u8.copyWithin(Number(newOff), oldOff, oldOff + Number(PAGE_SIZE));
      saved.push(oldOff);
      this.pages.set(p, { off: newOff, cowRo: false, codeMarked: false });
      this.fillTlb(p, false);
      this.fillTlb(p, true);
    }
    this.lastStatus = 0;
    return saved;
  }
  snapOld(saved) {
    const u8 = new Uint8Array(this.memory.buffer);
    const out = new Uint8Array(saved.length * Number(PAGE_SIZE));
    saved.forEach((off, i) => out.set(u8.subarray(off, off + Number(PAGE_SIZE)), i * Number(PAGE_SIZE)));
    return out;
  }
  fillTlb(base, wr) {
    const p = this.pages.get(base);
    if (!p || (wr && p.cowRo)) return;
    const vpn = base >> 12n, slot = Number(vpn & DTLB_MASK);
    const dv = new DataView(this.memory.buffer);
    const tBase = Number(wr ? this.tlbWBase : this.tlbRBase) + slot * 16;
    const tag = (wr && p.codeMarked) ? (vpn | CODE_FLAG) : vpn;
    dv.setBigUint64(tBase, tag, true);
    dv.setBigUint64(tBase + 8, (p.off - base) & 0xffffffffffffffffn, true);
  }
  writeBytes(va, buf) {
    const u8 = new Uint8Array(this.memory.buffer);
    for (let i = 0; i < buf.length; i++) {
      const cur = va + BigInt(i);
      u8[Number(this.pages.get(cur & ~PAGE_MASK).off + (cur & PAGE_MASK))] = buf[i];
    }
  }
  readBytes(va, len) {
    const u8 = new Uint8Array(this.memory.buffer), out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = va + BigInt(i);
      out[i] = u8[Number(this.pages.get(cur & ~PAGE_MASK).off + (cur & PAGE_MASK))];
    }
    return out;
  }
  readU32(va) {
    const b = this.readBytes(va, 4);
    return new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true);
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => this.tlbValid,
        load_u8: (va) => {
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pages.get(base);
          if (!p) { this.lastStatus = 1; return 0; }
          this.fillTlb(base, false);
          this.lastStatus = 0;
          return new Uint8Array(this.memory.buffer)[Number(p.off + (BigInt.asUintN(64, BigInt(va)) & PAGE_MASK))];
        },
        load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => { this.storeCalls++; return 1; },
        store_u16: () => { this.storeCalls++; return 1; },
        store_u32: () => { this.storeCalls++; return 1; },
        store_u64: () => { this.storeCalls++; return 1; },
        last_status: () => this.lastStatus,
        check_write: (va) => {
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pages.get(base);
          if (!p) { this.lastStatus = 1; return 1; }
          if (p.cowRo) { this.lastStatus = 5; return 5; }
          if (p.codeMarked) { this.lastStatus = 6; return 6; }
          this.fillTlb(base, true);
          this.lastStatus = 0;
          return 0;
        },
      },
    };
  }
}

const encDesc = (d) => {
  const b = new Uint8Array(128), dv = new DataView(b.buffer);
  dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, d.op, true);
  dv.setBigUint64(0x10, d.dst ?? 0n, true); dv.setBigUint64(0x18, d.src ?? 0n, true);
  dv.setBigUint64(0x28, d.rects ?? 0n, true);
  dv.setInt32(0x30, d.ds ?? 0, true); dv.setInt32(0x34, d.ss ?? 0, true);
  dv.setInt32(0x3c, d.w ?? 0, true); dv.setInt32(0x40, d.h ?? 0, true);
  dv.setInt32(0x44, d.sw ?? 0, true); dv.setInt32(0x48, d.sh ?? 0, true);
  dv.setUint32(0x4c, d.rcnt ?? 0, true);
  dv.setUint32(0x50, (d.ca ?? 0) >>> 0, true);
  dv.setUint32(0x54, (d.res0 ?? 0) >>> 0, true);
  const aux = d.aux ?? [];
  for (let i = 0; i < 8; i++) dv.setInt32(0x58 + i * 4, aux[i] ?? 0, true);
  return b;
};

const packRects = (rects) => {
  const b = new Uint8Array(rects.length * 16), dv = new DataView(b.buffer);
  rects.forEach(([l, t, r, bt], i) => {
    dv.setInt32(i * 16, l, true); dv.setInt32(i * 16 + 4, t, true);
    dv.setInt32(i * 16 + 8, r, true); dv.setInt32(i * 16 + 12, bt, true);
  });
  return b;
};

const BG_W = 320, BG_H = 240;
const AA_W = 160, AA_H = 16;
const LCD_W = 160, LCD_H = 16;
const CUR_W = 32, CUR_H = 32;
const XOR_W = 128, XOR_H = 64;
const TRANS_KEY = 0x00ff00ff;

const bgBuf = new Uint8Array(BG_W * BG_H * 4); fillPattern(bgBuf, 0x10203040);
const winABuf = new Uint8Array(STRIDE * 240); fillPattern(winABuf, 0x55aa77cc);
const winBBuf = new Uint8Array(STRIDE * 200); fillPattern(winBBuf, 0x336699ee);
const curBuf = new Uint8Array(CUR_W * CUR_H * 4); fillPattern(curBuf, 0x12345678);
/* Stamp transparent key pixels onto cursor */
for (let i = 0; i < curBuf.length; i += 8) {
  curBuf[i] = 0xff; curBuf[i + 1] = 0x00; curBuf[i + 2] = 0xff; curBuf[i + 3] = 0x00;
}
const aaBuf = new Uint8Array(AA_W * AA_H); fillPattern(aaBuf, 0xa5a55a5a);
const lcdBuf = new Uint8Array(LCD_W * 3 * LCD_H); fillPattern(lcdBuf, 0xdeadbeef);
const xorBuf = new Uint8Array(XOR_W * XOR_H * 4); fillPattern(xorBuf, 0xfeedface);
const rects = [[12, 444, 108, 476], [116, 444, 212, 476], [220, 444, 316, 476], [520, 444, 628, 476]];

const px = (base, x, y) => base + BigInt((y * W + x) * 4);

function buildDesktop24(base, faultAt12 = base) {
  return [
    /* 0..11: Wallpaper + Window A + taskbar */
    { op: 7,  dst: base, ds: STRIDE, src: BG_VA, ss: BG_W * 4, w: W, h: H, sw: BG_W, sh: BG_H },
    { op: 12, dst: px(base, 24, 24), ds: STRIDE, w: 320, h: 240, ca: 0xff1e293b, aux: [10, 10] },
    { op: 8,  dst: px(base, 24, 24), ds: STRIDE, w: 320, h: 28, ca: 0xff0f172a, aux: [0xff2563eb, 0] },
    { op: 24, dst: px(base, 24, 24), ds: STRIDE, w: 320, h: 240, aux: [2, 0xffffffff | 0, 0xff475569 | 0] },
    { op: 1,  dst: px(base, 32, 60), ds: STRIDE, src: WIN_A_VA, ss: STRIDE, w: 304, h: 196, ca: 210, aux: [1, 0] },
    { op: 10, dst: px(base, 36, 30), ds: STRIDE, src: AA_MASK_VA, ss: AA_W, w: AA_W, h: AA_H, ca: 0x00f8fafc },
    { op: 11, dst: px(base, 40, 220), ds: STRIDE, src: LCD_MSK_VA, ss: LCD_W * 3, w: LCD_W, h: LCD_H, ca: 0x0038bdf8, aux: [3] },
    { op: 9,  dst: px(base, 0, 440), ds: STRIDE, w: W, h: 40, ca: 0xff0f172a, aux: [0xff1e293b, 1] },
    { op: 3,  dst: base, ds: STRIDE, rects: RECTS_VA, rcnt: rects.length, res0: 0, ca: 0x00334155 },
    { op: 6,  dst: px(base, 40, 80), ds: STRIDE, src: XOR_VA, ss: XOR_W * 4, w: XOR_W, h: XOR_H },
    { op: 5,  dst: px(base, 56, 92), ds: STRIDE, src: px(base, 40, 80), ss: STRIDE, w: 120, h: 56 },
    { op: 14, dst: px(base, 580, 450), ds: STRIDE, w: 20, h: 20, ca: 0xff22c55e },
    /* 12..23: Window B (overlapping AC_SRC_ALPHA) + UI details + TransparentBlt cursor */
    { op: 12, dst: px(faultAt12, 220, 120), ds: STRIDE, w: 340, h: 260, ca: 0xff111827, aux: [12, 12] },
    { op: 8,  dst: px(faultAt12, 220, 120), ds: STRIDE, w: 340, h: 30, ca: 0xff1e1b4b, aux: [0xff7c3aed, 0] },
    { op: 24, dst: px(faultAt12, 220, 120), ds: STRIDE, w: 340, h: 260, aux: [2, 0xffe2e8f0 | 0, 0xff334155 | 0] },
    { op: 1,  dst: px(faultAt12, 230, 158), ds: STRIDE, src: WIN_B_VA, ss: STRIDE, w: 320, h: 196, ca: 185, aux: [1, 0] },
    { op: 10, dst: px(faultAt12, 236, 126), ds: STRIDE, src: AA_MASK_VA, ss: AA_W, w: AA_W, h: AA_H, ca: 0x00ffffff },
    { op: 11, dst: px(faultAt12, 236, 356), ds: STRIDE, src: LCD_MSK_VA, ss: LCD_W * 3, w: LCD_W, h: LCD_H, ca: 0x00facc15, aux: [3] },
    { op: 13, dst: faultAt12, ds: STRIDE, w: W, h: H, ca: 0xff38bdf8, aux: [230, 150, 550, 150] },
    { op: 22, dst: px(faultAt12, 260, 180), ds: STRIDE, src: XOR_VA, ss: XOR_W * 4, w: XOR_W, h: XOR_H, ca: 140 },
    { op: 23, dst: px(faultAt12, 410, 210), ds: STRIDE, src: XOR_VA, ss: XOR_W * 4, w: XOR_W, h: XOR_H },
    { op: 5,  dst: px(faultAt12, 240, 280), ds: STRIDE, src: px(faultAt12, 230, 270), ss: STRIDE, w: 160, h: 64 },
    { op: 24, dst: px(faultAt12, 8, 444), ds: STRIDE, w: 104, h: 32, aux: [1, 0xff94a3b8 | 0, 0xff0f172a | 0] },
    { op: 27, dst: px(faultAt12, 300, 220), ds: STRIDE, src: CURSOR_VA, ss: CUR_W * 4, w: 48, h: 48, sw: CUR_W, sh: CUR_H, ca: TRANS_KEY },
  ];
}

function run24Indiv(x, base) {
  x.kwfex_z3e_stretch_blit_32(base, STRIDE, BG_VA, BG_W * 4, W, H, BG_W, BG_H);
  x.kwfex_z3e_roundrect_fill_32(px(base, 24, 24), STRIDE, 320, 240, 10, 10, 0xff1e293b);
  x.kwfex_z3e_gradient_fill_rect_32(px(base, 24, 24), STRIDE, 320, 28, 0xff0f172a, 0xff2563eb, 0);
  x.kwfex_z3e_draw_bevel_frame_32(px(base, 24, 24), STRIDE, 320, 240, 2, 0xffffffff, 0xff475569);
  x.kwfex_z3e_blend_8888(px(base, 32, 60), WIN_A_VA, 304, 196, STRIDE, 210, 1, 0);
  x.kwfex_z3e_text_aa_8_to_32(px(base, 36, 30), STRIDE, AA_MASK_VA, AA_W, AA_W, AA_H, 0x00f8fafc);
  x.kwfex_z3e_text_lcd_subpixel_32(px(base, 40, 220), STRIDE, LCD_MSK_VA, LCD_W * 3, LCD_W, LCD_H, 0x0038bdf8, 3);
  x.kwfex_z3e_gradient_fill_rect_32(px(base, 0, 440), STRIDE, W, 40, 0xff0f172a, 0xff1e293b, 1);
  x.kwfex_z3e_solid_rects_32(base, STRIDE, RECTS_VA, rects.length, 0, 0x00334155);
  x.kwfex_z3e_rop_xor_32(px(base, 40, 80), XOR_VA, XOR_W, XOR_H, STRIDE, XOR_W * 4);
  x.kwfex_z3e_copy_rect_32_memmove(px(base, 56, 92), px(base, 40, 80), 120, 56, STRIDE, STRIDE);
  x.kwfex_z3e_ellipse_fill_32(px(base, 580, 450), STRIDE, 20, 20, 0xff22c55e);

  x.kwfex_z3e_roundrect_fill_32(px(base, 220, 120), STRIDE, 340, 260, 12, 12, 0xff111827);
  x.kwfex_z3e_gradient_fill_rect_32(px(base, 220, 120), STRIDE, 340, 30, 0xff1e1b4b, 0xff7c3aed, 0);
  x.kwfex_z3e_draw_bevel_frame_32(px(base, 220, 120), STRIDE, 340, 260, 2, 0xffe2e8f0, 0xff334155);
  x.kwfex_z3e_blend_8888(px(base, 230, 158), WIN_B_VA, 320, 196, STRIDE, 185, 1, 0);
  x.kwfex_z3e_text_aa_8_to_32(px(base, 236, 126), STRIDE, AA_MASK_VA, AA_W, AA_W, AA_H, 0x00ffffff);
  x.kwfex_z3e_text_lcd_subpixel_32(px(base, 236, 356), STRIDE, LCD_MSK_VA, LCD_W * 3, LCD_W, LCD_H, 0x00facc15, 3);
  x.kwfex_z3e_line_bresenham_32(base, STRIDE, W, H, 230, 150, 550, 150, 0xff38bdf8);
  x.kwfex_z3e_blend_additive_32(px(base, 260, 180), STRIDE, XOR_VA, XOR_W * 4, XOR_W, XOR_H, 140);
  x.kwfex_z3e_blend_multiply_32(px(base, 410, 210), STRIDE, XOR_VA, XOR_W * 4, XOR_W, XOR_H);
  x.kwfex_z3e_copy_rect_32_memmove(px(base, 240, 280), px(base, 230, 270), 160, 64, STRIDE, STRIDE);
  x.kwfex_z3e_draw_bevel_frame_32(px(base, 8, 444), STRIDE, 104, 32, 1, 0xff94a3b8, 0xff0f172a);
  x.kwfex_z3e_transparent_stretch_32(px(base, 300, 220), STRIDE, CURSOR_VA, CUR_W * 4, 48, 48, CUR_W, CUR_H, TRANS_KEY);
}

const median = (arr) => {
  const s = arr.slice().sort((a, b) => a - b);
  return s[s.length >> 1];
};

const results = {};
const refHashes = {};
for (const [profile, wasmPath, isMem64] of [["up64", up64Path, true], ["up32", up32Path, false]]) {
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  assert.equal(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length, 13, `${profile} imports===13`);
  const z3eExports = WebAssembly.Module.exports(mod).filter((e) => e.kind === "function" && e.name.startsWith("kwfex_z3e_"));
  assert.equal(z3eExports.length, 101, `${profile} exports===101`);

  const h = new MockHost(isMem64);
  h.mapContig(FB_VA, FB_BYTES);
  h.mapContig(BG_VA, bgBuf.length);
  h.mapContig(WIN_A_VA, winABuf.length);
  h.mapContig(WIN_B_VA, winBBuf.length);
  h.mapContig(CURSOR_VA, curBuf.length);
  h.mapContig(AA_MASK_VA, aaBuf.length);
  h.mapContig(LCD_MSK_VA, lcdBuf.length);
  h.mapContig(XOR_VA, xorBuf.length);
  h.mapContig(RECTS_VA, rects.length * 16);
  h.mapContig(DESC_VA, 24 * 128);
  h.mapContig(DONE_VA, 4096);
  h.mapContig(COW_FB_VA, FB_BYTES);

  h.writeBytes(BG_VA, bgBuf);
  h.writeBytes(WIN_A_VA, winABuf);
  h.writeBytes(WIN_B_VA, winBBuf);
  h.writeBytes(CURSOR_VA, curBuf);
  h.writeBytes(AA_MASK_VA, aaBuf);
  h.writeBytes(LCD_MSK_VA, lcdBuf);
  h.writeBytes(XOR_VA, xorBuf);
  h.writeBytes(RECTS_VA, packRects(rects));

  const descs24 = buildDesktop24(FB_VA);
  assert.equal(descs24.length, 24);
  const packed24 = new Uint8Array(24 * 128);
  descs24.forEach((d, i) => packed24.set(encDesc(d), i * 128));
  h.writeBytes(DESC_VA, packed24);

  const x = new WebAssembly.Instance(mod, h.imports()).exports;

  /* Per-op hit breakdown on a clean frame (UP64 & UP32) */
  const opCalls = [
    ["0:str", () => x.kwfex_z3e_stretch_blit_32(FB_VA, STRIDE, BG_VA, BG_W * 4, W, H, BG_W, BG_H)],
    ["1:rrA", () => x.kwfex_z3e_roundrect_fill_32(px(FB_VA, 24, 24), STRIDE, 320, 240, 10, 10, 0xff1e293b)],
    ["2:grA", () => x.kwfex_z3e_gradient_fill_rect_32(px(FB_VA, 24, 24), STRIDE, 320, 28, 0xff0f172a, 0xff2563eb, 0)],
    ["3:bvA", () => x.kwfex_z3e_draw_bevel_frame_32(px(FB_VA, 24, 24), STRIDE, 320, 240, 2, 0xffffffff, 0xff475569)],
    ["4:blA", () => x.kwfex_z3e_blend_8888(px(FB_VA, 32, 60), WIN_A_VA, 304, 196, STRIDE, 210, 1, 0)],
    ["5:aaA", () => x.kwfex_z3e_text_aa_8_to_32(px(FB_VA, 36, 30), STRIDE, AA_MASK_VA, AA_W, AA_W, AA_H, 0x00f8fafc)],
    ["6:lcA", () => x.kwfex_z3e_text_lcd_subpixel_32(px(FB_VA, 40, 220), STRIDE, LCD_MSK_VA, LCD_W * 3, LCD_W, LCD_H, 0x0038bdf8, 3)],
    ["7:grT", () => x.kwfex_z3e_gradient_fill_rect_32(px(FB_VA, 0, 440), STRIDE, W, 40, 0xff0f172a, 0xff1e293b, 1)],
    ["8:sol", () => x.kwfex_z3e_solid_rects_32(FB_VA, STRIDE, RECTS_VA, rects.length, 0, 0x00334155)],
    ["9:xor", () => x.kwfex_z3e_rop_xor_32(px(FB_VA, 40, 80), XOR_VA, XOR_W, XOR_H, STRIDE, XOR_W * 4)],
    ["10:mvA", () => x.kwfex_z3e_copy_rect_32_memmove(px(FB_VA, 56, 92), px(FB_VA, 40, 80), 120, 56, STRIDE, STRIDE)],
    ["11:ell", () => x.kwfex_z3e_ellipse_fill_32(px(FB_VA, 580, 450), STRIDE, 20, 20, 0xff22c55e)],
    ["12:rrB", () => x.kwfex_z3e_roundrect_fill_32(px(FB_VA, 220, 120), STRIDE, 340, 260, 12, 12, 0xff111827)],
    ["13:grB", () => x.kwfex_z3e_gradient_fill_rect_32(px(FB_VA, 220, 120), STRIDE, 340, 30, 0xff1e1b4b, 0xff7c3aed, 0)],
    ["14:bvB", () => x.kwfex_z3e_draw_bevel_frame_32(px(FB_VA, 220, 120), STRIDE, 340, 260, 2, 0xffe2e8f0, 0xff334155)],
    ["15:blB", () => x.kwfex_z3e_blend_8888(px(FB_VA, 230, 158), WIN_B_VA, 320, 196, STRIDE, 185, 1, 0)],
    ["16:aaB", () => x.kwfex_z3e_text_aa_8_to_32(px(FB_VA, 236, 126), STRIDE, AA_MASK_VA, AA_W, AA_W, AA_H, 0x00ffffff)],
    ["17:lcB", () => x.kwfex_z3e_text_lcd_subpixel_32(px(FB_VA, 236, 356), STRIDE, LCD_MSK_VA, LCD_W * 3, LCD_W, LCD_H, 0x00facc15, 3)],
    ["18:lnH", () => x.kwfex_z3e_line_bresenham_32(FB_VA, STRIDE, W, H, 230, 150, 550, 150, 0xff38bdf8)],
    ["19:add", () => x.kwfex_z3e_blend_additive_32(px(FB_VA, 260, 180), STRIDE, XOR_VA, XOR_W * 4, XOR_W, XOR_H, 140)],
    ["20:mul", () => x.kwfex_z3e_blend_multiply_32(px(FB_VA, 410, 210), STRIDE, XOR_VA, XOR_W * 4, XOR_W, XOR_H)],
    ["21:mvB", () => x.kwfex_z3e_copy_rect_32_memmove(px(FB_VA, 240, 280), px(FB_VA, 230, 270), 160, 64, STRIDE, STRIDE)],
    ["22:bvT", () => x.kwfex_z3e_draw_bevel_frame_32(px(FB_VA, 8, 444), STRIDE, 104, 32, 1, 0xff94a3b8, 0xff0f172a)],
    ["23:trs", () => x.kwfex_z3e_transparent_stretch_32(px(FB_VA, 300, 220), STRIDE, CURSOR_VA, CUR_W * 4, 48, 48, CUR_W, CUR_H, TRANS_KEY)],
  ];
  const indivOpHits = {};
  for (const [label, fn] of opCalls) {
    x.kwfex_inline_reset_stats();
    x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
    fn();
    indivOpHits[label] = Number(x.kwfex_inline_stats(8));
  }
  if (profile === "up64") {
    console.log("H3_WINE_DESKTOP_OP_HITS " + Object.entries(indivOpHits).map(([k, v]) => `${k}=${v}`).join(" "));
  }
  assert.ok(indivOpHits["10:mvA"] <= 16, `${profile} standalone mvA hits=${indivOpHits["10:mvA"]} must be <= 16`);
  assert.ok(indivOpHits["21:mvB"] <= 16, `${profile} standalone mvB hits=${indivOpHits["21:mvB"]} must be <= 16`);

  /* Parity check: 24 individual calls vs 1-call dispatch_batch_v2 */
  h.writeBytes(FB_VA, new Uint8Array(FB_BYTES));
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  run24Indiv(x, FB_VA);
  const indivSha = sha256(h.readBytes(FB_VA, FB_BYTES));

  h.writeBytes(FB_VA, new Uint8Array(FB_BYTES));
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, 24, DONE_VA), 0, `${profile} batch24 rc=0`);
  assert.equal(h.readU32(DONE_VA), 24, `${profile} batch24 done===24`);
  const batchSha = sha256(h.readBytes(FB_VA, FB_BYTES));
  assert.equal(batchSha, indivSha, `${profile} batch24 SHA-256 === indiv24`);

  /* Bench 10 iterations (indiv24 vs batch24) */
  const tInd = [];
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  for (let i = 0; i < 10; i++) {
    const t0 = performance.now();
    run24Indiv(x, FB_VA);
    tInd.push(performance.now() - t0);
  }
  const indHits10 = Number(x.kwfex_inline_stats(8));
  const indMisses = Number(x.kwfex_inline_stats(9));
  assert.equal(indMisses, 0, `${profile} indiv misses===0`);

  const tBat = [];
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  for (let i = 0; i < 10; i++) {
    const t0 = performance.now();
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, 24, DONE_VA), 0);
    tBat.push(performance.now() - t0);
  }
  const batHits10 = Number(x.kwfex_inline_stats(8));
  const batMisses = Number(x.kwfex_inline_stats(9));
  assert.equal(batMisses, 0, `${profile} batch misses===0`);

  /* Mid-batch COW_RO=-5 recovery at draw index 12 -> resolve -> resume 12..23 */
  const preZero = new Uint8Array(FB_BYTES);
  h.writeBytes(FB_VA, preZero);
  h.writeBytes(COW_FB_VA, preZero);
  const cowDescs = buildDesktop24(FB_VA, COW_FB_VA);
  const cowPacked = new Uint8Array(24 * 128);
  cowDescs.forEach((d, i) => cowPacked.set(encDesc(d), i * 128));
  h.writeBytes(DESC_VA, cowPacked);
  h.setRangeMode(COW_FB_VA, FB_BYTES, { cowRo: true });
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, 24, DONE_VA), -5, `${profile} mid-batch cow_ro=-5`);
  assert.equal(h.readU32(DONE_VA), 12, `${profile} mid-batch out_done===12`);
  assert.equal(sha256(h.readBytes(COW_FB_VA, FB_BYTES)), sha256(preZero), `${profile} COW_FB_VA bytes_mutated=0`);

  const savedOld = h.cowResolveRange(COW_FB_VA, FB_BYTES);
  const oldSnap = h.snapOld(savedOld);
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA + 12n * 128n, 12, DONE_VA), 0, `${profile} resume 12..23 rc=0`);
  assert.equal(h.readU32(DONE_VA), 12, `${profile} resume out_done===12`);
  assert.equal(sha256(h.snapOld(savedOld)), sha256(oldSnap), `${profile} parent_intact=1`);

  /* Exact bit-exact resume on FB_VA itself at index 12 */
  h.writeBytes(FB_VA, preZero);
  h.writeBytes(DESC_VA, packed24);
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, 12, DONE_VA), 0);
  const post11 = h.readBytes(FB_VA, FB_BYTES);
  h.setRangeMode(FB_VA, FB_BYTES, { cowRo: true });
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA + 12n * 128n, 12, DONE_VA), -5);
  assert.equal(h.readU32(DONE_VA), 0);
  assert.equal(sha256(h.readBytes(FB_VA, FB_BYTES)), sha256(post11), `${profile} FB_VA cow bytes_mutated=0`);
  const savedFb = h.cowResolveRange(FB_VA, FB_BYTES);
  const oldFb = h.snapOld(savedFb);
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA + 12n * 128n, 12, DONE_VA), 0);
  assert.equal(sha256(h.readBytes(FB_VA, FB_BYTES)), batchSha, `${profile} resumed 24-draw SHA-256 bit-exact`);
  assert.equal(sha256(h.snapOld(savedFb)), sha256(oldFb), `${profile} FB_VA parent_intact=1`);

  /* Mid-session RW -> code_flag (-6) rejection on SAME instance */
  h.setRangeMode(FB_VA, FB_BYTES, { codeMarked: true });
  h.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, 24, DONE_VA), -6, `${profile} code_flag=-6`);
  assert.equal(h.readU32(DONE_VA), 0);
  assert.equal(sha256(h.readBytes(FB_VA, FB_BYTES)), batchSha, `${profile} code_flag bytes_mutated=0`);
  assert.equal(h.storeCalls, 0, `${profile} dummy_writes=0`);
  x.kwfex_inline_unbind_tlb();

  const indMed = median(tInd), batMed = median(tBat);
  refHashes[profile] = batchSha;
  results[profile] = {
    draws: 24,
    sha256: batchSha,
    indivMedianMs: Number(indMed.toFixed(3)),
    batchMedianMs: Number(batMed.toFixed(3)),
    speedup: Number((indMed / Math.max(0.001, batMed)).toFixed(2)),
    indivHits10: indHits10,
    batchHits10: batHits10,
    indivOpHits,
    misses: 0,
    cowResumeDone: 12,
    parentIntact: 1,
    codeFlagRc: -6,
    bytesMutated: 0,
    dummyWrites: 0,
    exportCount: z3eExports.length,
    imports: 13,
  };
}

assert.equal(refHashes.up64, refHashes.up32, "UP64 and UP32 24-draw 640x480 SHA-256 must match bit-exact");

const report = {
  schema: "kwfex.h3-wine-desktop-640x480-batch-compare.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18358784493,
  frameSize: `${W}x${H}`,
  draws: 24,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_WINE_DESKTOP_640X480_BATCH_COMPARE=PASS draws=24 up64_indiv_ms=${results.up64.indivMedianMs} up64_batch_ms=${results.up64.batchMedianMs} up64_speedup=${results.up64.speedup}x up32_indiv_ms=${results.up32.indivMedianMs} up32_batch_ms=${results.up32.batchMedianMs} up32_speedup=${results.up32.speedup}x up64_ind_hits10=${results.up64.indivHits10} up64_batch_hits10=${results.up64.batchHits10} up32_ind_hits10=${results.up32.indivHits10} up32_batch_hits10=${results.up32.batchHits10} cow_done=12 parent_intact=1 code_flag_rc=-6 sha256=${refHashes.up64.slice(0, 12)} exports=101`);

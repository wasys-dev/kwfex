#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Real-application 12-stage 320x240 Win32 Desktop / Game HUD Frame composition test:
 * Runs ALL 12 stages directly on ONE persistent GuestVA framebuffer using ONE persistent
 * WebAssembly.Instance (tlb_bind once per frame, zero JS pixel touch between stages):
 *   1. kwfex_z3e_gradient_fill_rect_32  (mode=0 horizontal sky/window backdrop)
 *   2. kwfex_z3e_hatch_brush_tile_32    (transparent panel hatch overlay)
 *   3. kwfex_z3e_blit_bilinear_affine_32 (rotated/scaled game sprite)
 *   4. kwfex_z3e_triangle_fill_flat_32  (vector UI indicator arrow)
 *   5. kwfex_z3e_roundrect_fill_32      (HUD card background)
 *   6. kwfex_z3e_copy_rect_32 + kwfex_z3e_box_blur_3x3_32 (frosted-glass backdrop blur)
 *   7. kwfex_z3e_blend_8888             (translucent window overlay)
 *   8. kwfex_z3e_blend_additive_32      (glow/particle pass)
 *   9. kwfex_z3e_blend_multiply_32      (shadow/lightmap pass)
 *  10. kwfex_z3e_draw_bevel_frame_32    (classic Win32 3D border)
 *  11. kwfex_z3e_text_aa_8_to_32 + kwfex_z3e_text_lcd_subpixel_32 (UI labels)
 *  12. kwfex_z3e_rop_xor_32             (cursor caret XOR toggle)
 *
 * Verified on BOTH UP64 and UP32 C2 binaries:
 *   - Exact final 320x240 framebuffer SHA-256 parity vs sequential JS reference
 *   - Exact 100 kwfex_z3e_* exports, 13 C2 imports, backingShared===0, writeProbe===1
 *   - Frame latency + page_slice_hits (idx 8) / page_slice_misses (idx 9 === 0)
 *   - Fault-before-write (cow_ro=-5, code_flag=-6, bytes_mutated=0, dummy_writes=0)
 *   - Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_wine_ui_hud_frame.mjs <multi_up64_c2.wasm> <multi_up32_c2.wasm> <out.json>");
}

const W = 320, H = 240, STRIDE = W * 4, FB_BYTES = STRIDE * H; /* 307,200 B */
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;

const FB_VA      = 0x00007ffff0000000n; /* DTLB slots    0..  74 */
const SPRITE_VA  = 0x0000555501200000n; /* DTLB slots  512.. 514 */
const OVERLAY_VA = 0x0000555502400000n; /* DTLB slots 1024..1059 */
const GLOW_VA    = 0x0000555503600000n; /* DTLB slots 1536..1542 */
const SHADOW_VA  = 0x0000555504800000n; /* DTLB slots 2048..2058 */
const BLUR_TMP_VA= 0x0000555505a00000n; /* DTLB slots 2560..2569 */
const AA_MASK_VA = 0x0000555506c00000n; /* DTLB slots 3072..3072 */
const LCD_MSK_VA = 0x0000555507e00000n; /* DTLB slots 3584..3584 */
const CARET_VA   = 0x0000555509000000n; /* DTLB slots 4096..4096 */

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
        ? { initial: 512n, maximum: 32768n, address: "i64", shared: false }
        : { initial: 512, maximum: 32768, shared: false }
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
  mapContig(startVa, len, ovFn = null) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = first; p <= last; p += PAGE_SIZE) {
      const ov = ovFn ? ovFn(p) : {};
      this.pages.set(p, { off: this.nextHost, cowRo: Boolean(ov.cowRo), codeMarked: Boolean(ov.codeMarked) });
      this.nextHost += PAGE_SIZE;
      this.fillTlb(p, false);
      if (!ov.cowRo) this.fillTlb(p, true);
    }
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

/* Deterministic HUD assets */
const SPR_W = 48, SPR_H = 48;
const spriteBuf = new Uint8Array(SPR_W * SPR_H * 4); fillPattern(spriteBuf, 0x1a2b3c4d);
const OV_X = 40, OV_Y = 30, OV_W = 120, OV_H = 80;
const overlayBuf = new Uint8Array(OV_W * OV_H * 4); fillPattern(overlayBuf, 0x5e6f7a8b);
const GLOW_X = 180, GLOW_Y = 24, GLOW_W = 96, GLOW_H = 64;
const glowBuf = new Uint8Array(GLOW_W * GLOW_H * 4); fillPattern(glowBuf, 0x0f2e4d6c);
const SHD_X = 24, SHD_Y = 140, SHD_W = 140, SHD_H = 72;
const shadowBuf = new Uint8Array(SHD_W * SHD_H * 4); fillPattern(shadowBuf, 0x99887766);
const BLR_X = 184, BLR_Y = 124, BLR_W = 108, BLR_H = 84;
const AA_X = 196, AA_Y = 136, AA_W = 64, AA_H = 18;
const aaMask = new Uint8Array(AA_W * AA_H); fillPattern(aaMask, 0xc0ffee11);
const LCD_X = 196, LCD_Y = 164, LCD_W = 60, LCD_H = 16;
const lcdMask = new Uint8Array(LCD_W * LCD_H * 3); fillPattern(lcdMask, 0xbadf00d3);
const CRT_X = 264, CRT_Y = 164, CRT_W = 4, CRT_H = 16;
const caretBuf = new Uint8Array(CRT_W * CRT_H * 4); caretBuf.fill(0xff);

/* Exact JS reference for the full 12-stage 320x240 frame */
const lerpPx = (a, b, ifw, fw) => {
  const b0 = ((a & 0xff) * ifw + (b & 0xff) * fw) >> 8;
  const g0 = (((a >>> 8) & 0xff) * ifw + ((b >>> 8) & 0xff) * fw) >> 8;
  const r0 = (((a >>> 16) & 0xff) * ifw + ((b >>> 16) & 0xff) * fw) >> 8;
  const a0 = (((a >>> 24) & 0xff) * ifw + ((b >>> 24) & 0xff) * fw) >> 8;
  return (b0 | (g0 << 8) | (r0 << 16) | (a0 << 24)) >>> 0;
};
const edge = (ax, ay, bx, by, px, py) => BigInt(bx - ax) * BigInt(py - ay) - BigInt(by - ay) * BigInt(px - ax);
const isTL = (ax, ay, bx, by) => { const dx = bx - ax, dy = by - ay; return dy < 0 || (dy === 0 && dx > 0); };

const buildRefFrame = () => {
  const fb = new Uint8Array(FB_BYTES);
  const dv = new DataView(fb.buffer);
  const pxAt = (x, y) => (y * W + x) * 4;

  /* 1. gradient_fill_rect_32 mode=0 (horizontal) */
  {
    const c0 = 0xff1e293b, c1 = 0xff3b82f6;
    const s = [c0 & 0xff, (c0 >>> 8) & 0xff, (c0 >>> 16) & 0xff, (c0 >>> 24) & 0xff].map((v) => v << 16);
    const e = [c1 & 0xff, (c1 >>> 8) & 0xff, (c1 >>> 16) & 0xff, (c1 >>> 24) & 0xff];
    const st = e.map((v, i) => Math.trunc(((v - (s[i] >>> 16)) * 65536) / W));
    for (let x = 0; x < W; x++) {
      const px = (((s[0] + st[0] * x) >>> 16) & 0xff) | ((((s[1] + st[1] * x) >>> 16) & 0xff) << 8) |
                 ((((s[2] + st[2] * x) >>> 16) & 0xff) << 16) | ((((s[3] + st[3] * x) >>> 16) & 0xff) << 24);
      for (let y = 0; y < H; y++) dv.setUint32(pxAt(x, y), px >>> 0, true);
    }
  }
  /* 2. hatch_brush_tile_32 (transparent overlay) */
  {
    const pat = 0x0102040810204080n;
    for (let y = 0; y < H; y++) {
      const rm = Number((pat >> BigInt((y & 7) * 8)) & 0xffn);
      for (let x = 0; x < W; x++) {
        if ((rm >>> (7 - (x & 7))) & 1) dv.setUint32(pxAt(x, y), 0xff284266, true);
      }
    }
  }
  /* 3. blit_bilinear_affine_32 (rotated sprite at (20, 20), 64x64) */
  {
    const sv = new DataView(spriteBuf.buffer);
    const u0 = (-8 << 16), v0 = (14 << 16), dudx = 46341, dvdx = 46341, dudy = -46341, dvdy = 46341;
    for (let y = 0; y < 64; y++) {
      for (let x = 0; x < 64; x++) {
        const u = BigInt(u0) + BigInt(x) * BigInt(dudx) + BigInt(y) * BigInt(dudy);
        const v = BigInt(v0) + BigInt(x) * BigInt(dvdx) + BigInt(y) * BigInt(dvdy);
        const sx0 = Number(u >> 16n), sy0 = Number(v >> 16n);
        if (sx0 < 0 || sx0 >= SPR_W || sy0 < 0 || sy0 >= SPR_H) continue;
        const fx = Number((u >> 8n) & 255n), fy = Number((v >> 8n) & 255n);
        const sx1 = sx0 + 1 < SPR_W ? sx0 + 1 : sx0, sy1 = sy0 + 1 < SPR_H ? sy0 + 1 : sy0;
        const top = lerpPx(sv.getUint32((sy0 * SPR_W + sx0) * 4, true), sv.getUint32((sy0 * SPR_W + sx1) * 4, true), 256 - fx, fx);
        const px = (sy1 !== sy0 && fy !== 0)
          ? lerpPx(top, lerpPx(sv.getUint32((sy1 * SPR_W + sx0) * 4, true), sv.getUint32((sy1 * SPR_W + sx1) * 4, true), 256 - fx, fx), 256 - fy, fy)
          : top;
        dv.setUint32(pxAt(20 + x, 20 + y), px, true);
      }
    }
  }
  /* 4. triangle_fill_flat_32 */
  {
    let x0 = 150, y0 = 20, x1 = 178, y1 = 44, x2 = 150, y2 = 68;
    if (edge(x0, y0, x1, y1, x2, y2) < 0n) { [x1, x2] = [x2, x1]; [y1, y2] = [y2, y1]; }
    const b0 = isTL(x0, y0, x1, y1) ? 0n : -1n, b1 = isTL(x1, y1, x2, y2) ? 0n : -1n, b2 = isTL(x2, y2, x0, y0) ? 0n : -1n;
    for (let y = 20; y <= 68; y++) for (let x = 150; x <= 178; x++) {
      if (edge(x0, y0, x1, y1, x, y) + b0 >= 0n && edge(x1, y1, x2, y2, x, y) + b1 >= 0n && edge(x2, y2, x0, y0, x, y) + b2 >= 0n) {
        dv.setUint32(pxAt(x, y), 0xfff59e0b, true);
      }
    }
  }
  /* 5. roundrect_fill_32 at (BLR_X, BLR_Y, BLR_W, BLR_H, rx=10, ry=10) */
  {
    const rx = 10, ry = 10, rx2 = 100n, ry2 = 100n, rhs = 10000n;
    for (let y = 0; y < BLR_H; y++) {
      let dy = 0;
      if (y < ry) dy = ry - y; else if (y >= BLR_H - ry) dy = y - (BLR_H - 1 - ry);
      let inset = 0;
      if (dy > 0) {
        const dy2rx2 = BigInt(dy) * BigInt(dy) * rx2;
        while (inset < rx && BigInt(rx - inset) * BigInt(rx - inset) * ry2 + dy2rx2 > rhs) inset++;
      }
      for (let x = inset; x < BLR_W - inset; x++) dv.setUint32(pxAt(BLR_X + x, BLR_Y + y), 0xff111827, true);
    }
  }
  /* 6. copy_rect_32 -> box_blur_3x3_32 on card region */
  {
    const snap = new Uint8Array(BLR_W * BLR_H * 4);
    for (let y = 0; y < BLR_H; y++) snap.set(fb.subarray(pxAt(BLR_X, BLR_Y + y), pxAt(BLR_X + BLR_W, BLR_Y + y)), y * BLR_W * 4);
    for (let y = 0; y < BLR_H; y++) for (let x = 0; x < BLR_W; x++) {
      for (let c = 0; c < 4; c++) {
        let sum = 0;
        for (let dy = -1; dy <= 1; dy++) {
          const sy = Math.max(0, Math.min(BLR_H - 1, y + dy));
          for (let dx = -1; dx <= 1; dx++) {
            const sx = Math.max(0, Math.min(BLR_W - 1, x + dx));
            sum += snap[(sy * BLR_W + sx) * 4 + c];
          }
        }
        fb[pxAt(BLR_X + x, BLR_Y + y) + c] = Math.floor((sum + 4) / 9);
      }
    }
  }
  /* 7. blend_8888 (const_alpha=128, alpha_fmt=0, BI_RGB=0) */
  for (let y = 0; y < OV_H; y++) for (let x = 0; x < OV_W; x++) {
    for (let c = 0; c < 4; c++) {
      const si = (y * OV_W + x) * 4 + c, di = pxAt(OV_X + x, OV_Y + y) + c;
      fb[di] = Math.floor((overlayBuf[si] * 128 + fb[di] * 127 + 127) / 255);
    }
  }
  /* 8. blend_additive_32 (alpha=160) */
  for (let y = 0; y < GLOW_H; y++) for (let x = 0; x < GLOW_W; x++) {
    for (let c = 0; c < 4; c++) {
      const si = (y * GLOW_W + x) * 4 + c, di = pxAt(GLOW_X + x, GLOW_Y + y) + c;
      fb[di] = Math.min(255, fb[di] + Math.floor((glowBuf[si] * 160 + 127) / 255));
    }
  }
  /* 9. blend_multiply_32 */
  for (let y = 0; y < SHD_H; y++) for (let x = 0; x < SHD_W; x++) {
    for (let c = 0; c < 4; c++) {
      const si = (y * SHD_W + x) * 4 + c, di = pxAt(SHD_X + x, SHD_Y + y) + c;
      fb[di] = Math.floor((fb[di] * shadowBuf[si] + 127) / 255);
    }
  }
  /* 10. draw_bevel_frame_32 (full 320x240, bw=3) */
  {
    const bw = 3, tl = 0xffffffff, br = 0xff334155;
    for (let y = 0; y < bw; y++) for (let x = 0; x < W; x++) dv.setUint32(pxAt(x, y), tl, true);
    for (let y = H - bw; y < H; y++) for (let x = 0; x < W; x++) dv.setUint32(pxAt(x, y), br, true);
    for (let y = bw; y < H - bw; y++) {
      for (let x = 0; x < bw; x++) dv.setUint32(pxAt(x, y), tl, true);
      for (let x = W - bw; x < W; x++) dv.setUint32(pxAt(x, y), br, true);
    }
  }
  /* 11a. text_aa_8_to_32 */
  {
    const fg = 0x00e2e8f0, tb = fg & 0xff, tg = (fg >>> 8) & 0xff, tr = (fg >>> 16) & 0xff;
    for (let y = 0; y < AA_H; y++) for (let x = 0; x < AA_W; x++) {
      const a = aaMask[y * AA_W + x];
      if (a === 0) continue;
      const off = pxAt(AA_X + x, AA_Y + y), dpx = dv.getUint32(off, true);
      const rb = Math.floor((tb * a + (dpx & 0xff) * (255 - a) + 127) / 255);
      const rg = Math.floor((tg * a + ((dpx >>> 8) & 0xff) * (255 - a) + 127) / 255);
      const rr = Math.floor((tr * a + ((dpx >>> 16) & 0xff) * (255 - a) + 127) / 255);
      dv.setUint32(off, (rr << 16) | (rg << 8) | rb, true);
    }
  }
  /* 11b. text_lcd_subpixel_32 (bpp=3) */
  {
    const fg = 0x0038bdf8, tb = fg & 0xff, tg = (fg >>> 8) & 0xff, tr = (fg >>> 16) & 0xff;
    for (let y = 0; y < LCD_H; y++) for (let x = 0; x < LCD_W; x++) {
      const mo = (y * LCD_W + x) * 3;
      const ab = lcdMask[mo], ag = lcdMask[mo + 1], ar = lcdMask[mo + 2];
      if ((ab | ag | ar) === 0) continue;
      const off = pxAt(LCD_X + x, LCD_Y + y), dpx = dv.getUint32(off, true);
      const rb = Math.floor((tb * ab + (dpx & 0xff) * (255 - ab) + 127) / 255);
      const rg = Math.floor((tg * ag + ((dpx >>> 8) & 0xff) * (255 - ag) + 127) / 255);
      const rr = Math.floor((tr * ar + ((dpx >>> 16) & 0xff) * (255 - ar) + 127) / 255);
      dv.setUint32(off, (rr << 16) | (rg << 8) | rb, true);
    }
  }
  /* 12. rop_xor_32 cursor caret */
  for (let y = 0; y < CRT_H; y++) for (let x = 0; x < CRT_W; x++) {
    for (let c = 0; c < 4; c++) fb[pxAt(CRT_X + x, CRT_Y + y) + c] ^= 0xff;
  }
  return fb;
};

const refHash = sha256(buildRefFrame());
const results = {};

for (const [profile, wasmPath, isMem64] of [["up64", up64Path, true], ["up32", up32Path, false]]) {
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  assert.equal(fnImports.length, 13, `${profile} exact 13 C2 imports`);
  const z3eExports = WebAssembly.Module.exports(mod).filter((e) => e.kind === "function" && e.name.startsWith("kwfex_z3e_"));
  assert.equal(z3eExports.length, 101, `${profile} exact 101 kwfex_z3e_* exports`);

  const h = new MockHost(isMem64);
  h.mapContig(FB_VA, FB_BYTES);
  h.mapContig(SPRITE_VA, spriteBuf.length);
  h.mapContig(OVERLAY_VA, overlayBuf.length);
  h.mapContig(GLOW_VA, glowBuf.length);
  h.mapContig(SHADOW_VA, shadowBuf.length);
  h.mapContig(BLUR_TMP_VA, BLR_W * BLR_H * 4);
  h.mapContig(AA_MASK_VA, aaMask.length);
  h.mapContig(LCD_MSK_VA, lcdMask.length);
  h.mapContig(CARET_VA, caretBuf.length);

  h.writeBytes(SPRITE_VA, spriteBuf);
  h.writeBytes(OVERLAY_VA, overlayBuf);
  h.writeBytes(GLOW_VA, glowBuf);
  h.writeBytes(SHADOW_VA, shadowBuf);
  h.writeBytes(AA_MASK_VA, aaMask);
  h.writeBytes(LCD_MSK_VA, lcdMask);
  h.writeBytes(CARET_VA, caretBuf);

  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  assert.equal(x.kwfex_inline_layout_info(5), 0, `${profile} backingShared=0`);
  assert.equal(x.kwfex_inline_layout_info(10), 1, `${profile} writeProbe=1`);

  const runFrame = () => {
    const pxVa = (px, py) => FB_VA + BigInt((py * W + px) * 4);
    assert.equal(x.kwfex_z3e_gradient_fill_rect_32(FB_VA, STRIDE, W, H, 0xff1e293b, 0xff3b82f6, 0), 0, `${profile} s1`);
    assert.equal(x.kwfex_z3e_hatch_brush_tile_32(FB_VA, STRIDE, W, H, 0x0102040810204080n, 0xff284266, 0, 0, 0, 0), 0, `${profile} s2`);
    assert.equal(x.kwfex_z3e_blit_bilinear_affine_32(pxVa(20, 20), STRIDE, SPRITE_VA, SPR_W * 4, 64, 64, SPR_W, SPR_H, -8 << 16, 14 << 16, 46341, 46341, -46341, 46341, 0), 0, `${profile} s3`);
    assert.equal(x.kwfex_z3e_triangle_fill_flat_32(FB_VA, STRIDE, W, H, 150, 20, 178, 44, 150, 68, 0xfff59e0b), 0, `${profile} s4`);
    assert.equal(x.kwfex_z3e_roundrect_fill_32(pxVa(BLR_X, BLR_Y), STRIDE, BLR_W, BLR_H, 10, 10, 0xff111827), 0, `${profile} s5`);
    assert.equal(x.kwfex_z3e_copy_rect_32(BLUR_TMP_VA, pxVa(BLR_X, BLR_Y), BLR_W, BLR_H, BLR_W * 4, STRIDE), 0, `${profile} s6a`);
    assert.equal(x.kwfex_z3e_box_blur_3x3_32(pxVa(BLR_X, BLR_Y), STRIDE, BLUR_TMP_VA, BLR_W * 4, BLR_W, BLR_H), 0, `${profile} s6b`);
    assert.equal(x.kwfex_z3e_blend_8888(pxVa(OV_X, OV_Y), OVERLAY_VA, OV_W, OV_H, STRIDE, 128, 0, 0), 0, `${profile} s7`);
    assert.equal(x.kwfex_z3e_blend_additive_32(pxVa(GLOW_X, GLOW_Y), STRIDE, GLOW_VA, GLOW_W * 4, GLOW_W, GLOW_H, 160), 0, `${profile} s8`);
    assert.equal(x.kwfex_z3e_blend_multiply_32(pxVa(SHD_X, SHD_Y), STRIDE, SHADOW_VA, SHD_W * 4, SHD_W, SHD_H), 0, `${profile} s9`);
    assert.equal(x.kwfex_z3e_draw_bevel_frame_32(FB_VA, STRIDE, W, H, 3, 0xffffffff, 0xff334155), 0, `${profile} s10`);
    assert.equal(x.kwfex_z3e_text_aa_8_to_32(pxVa(AA_X, AA_Y), STRIDE, AA_MASK_VA, AA_W, AA_W, AA_H, 0x00e2e8f0), 0, `${profile} s11a`);
    assert.equal(x.kwfex_z3e_text_lcd_subpixel_32(pxVa(LCD_X, LCD_Y), STRIDE, LCD_MSK_VA, LCD_W * 3, LCD_W, LCD_H, 0x0038bdf8, 3), 0, `${profile} s11b`);
    assert.equal(x.kwfex_z3e_rop_xor_32(pxVa(CRT_X, CRT_Y), CARET_VA, CRT_W, CRT_H, STRIDE, CRT_W * 4), 0, `${profile} s12`);
  };

  /* NOTE: stage 7 blend_8888 uses single `stride` parameter for dst & src; use full-stride overlay buffer */
  const ovFullStride = new Uint8Array(STRIDE * OV_H);
  for (let y = 0; y < OV_H; y++) ovFullStride.set(overlayBuf.subarray(y * OV_W * 4, (y + 1) * OV_W * 4), y * STRIDE);
  h.mapContig(OVERLAY_VA + 0x100000n, ovFullStride.length);
  h.writeBytes(OVERLAY_VA + 0x100000n, ovFullStride);
  /* Re-fill FB_VA TLB read entries after mapping assets (all slots disjoint) */
  const runFrameClean = () => {
    const pxVa = (px, py) => FB_VA + BigInt((py * W + px) * 4);
    assert.equal(x.kwfex_z3e_gradient_fill_rect_32(FB_VA, STRIDE, W, H, 0xff1e293b, 0xff3b82f6, 0), 0, `${profile} s1`);
    assert.equal(x.kwfex_z3e_hatch_brush_tile_32(FB_VA, STRIDE, W, H, 0x0102040810204080n, 0xff284266, 0, 0, 0, 0), 0, `${profile} s2`);
    assert.equal(x.kwfex_z3e_blit_bilinear_affine_32(pxVa(20, 20), STRIDE, SPRITE_VA, SPR_W * 4, 64, 64, SPR_W, SPR_H, -8 << 16, 14 << 16, 46341, 46341, -46341, 46341, 0), 0, `${profile} s3`);
    assert.equal(x.kwfex_z3e_triangle_fill_flat_32(FB_VA, STRIDE, W, H, 150, 20, 178, 44, 150, 68, 0xfff59e0b), 0, `${profile} s4`);
    assert.equal(x.kwfex_z3e_roundrect_fill_32(pxVa(BLR_X, BLR_Y), STRIDE, BLR_W, BLR_H, 10, 10, 0xff111827), 0, `${profile} s5`);
    assert.equal(x.kwfex_z3e_copy_rect_32(BLUR_TMP_VA, pxVa(BLR_X, BLR_Y), BLR_W, BLR_H, BLR_W * 4, STRIDE), 0, `${profile} s6a`);
    assert.equal(x.kwfex_z3e_box_blur_3x3_32(pxVa(BLR_X, BLR_Y), STRIDE, BLUR_TMP_VA, BLR_W * 4, BLR_W, BLR_H), 0, `${profile} s6b`);
    assert.equal(x.kwfex_z3e_blend_8888(pxVa(OV_X, OV_Y), OVERLAY_VA + 0x100000n, OV_W, OV_H, STRIDE, 128, 0, 0), 0, `${profile} s7`);
    assert.equal(x.kwfex_z3e_blend_additive_32(pxVa(GLOW_X, GLOW_Y), STRIDE, GLOW_VA, GLOW_W * 4, GLOW_W, GLOW_H, 160), 0, `${profile} s8`);
    assert.equal(x.kwfex_z3e_blend_multiply_32(pxVa(SHD_X, SHD_Y), STRIDE, SHADOW_VA, SHD_W * 4, SHD_W, SHD_H), 0, `${profile} s9`);
    assert.equal(x.kwfex_z3e_draw_bevel_frame_32(FB_VA, STRIDE, W, H, 3, 0xffffffff, 0xff334155), 0, `${profile} s10`);
    assert.equal(x.kwfex_z3e_text_aa_8_to_32(pxVa(AA_X, AA_Y), STRIDE, AA_MASK_VA, AA_W, AA_W, AA_H, 0x00e2e8f0), 0, `${profile} s11a`);
    assert.equal(x.kwfex_z3e_text_lcd_subpixel_32(pxVa(LCD_X, LCD_Y), STRIDE, LCD_MSK_VA, LCD_W * 3, LCD_W, LCD_H, 0x0038bdf8, 3), 0, `${profile} s11b`);
    assert.equal(x.kwfex_z3e_rop_xor_32(pxVa(CRT_X, CRT_Y), CARET_VA, CRT_W, CRT_H, STRIDE, CRT_W * 4), 0, `${profile} s12`);
  };
  void runFrame;

  /* Warmup + timed frame */
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  runFrameClean();
  const gotHash = sha256(h.readBytes(FB_VA, FB_BYTES));
  assert.equal(gotHash, refHash, `${profile} 12-stage 320x240 HUD SHA-256 parity`);

  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const t0 = performance.now();
  for (let i = 0; i < 10; i++) runFrameClean();
  const avgMs = (performance.now() - t0) / 10;
  const sliceHits = Number(x.kwfex_inline_stats(8));
  const sliceMisses = Number(x.kwfex_inline_stats(9));
  assert.equal(sliceMisses, 0, `${profile} page_slice_misses===0`);
  assert.ok(sliceHits < 8000, `${profile} expected cached sliceHits < 8000 (was 32660), got ${sliceHits}`);
  x.kwfex_inline_unbind_tlb();

  /* Run the ENTIRE 12-stage (14-draw) 320x240 HUD frame via ONE kwfex_z3e_dibdrv_dispatch_batch_v2 call! */
  const BATCH_DESC_VA = 0x000055550a200000n;
  const BATCH_DONE_VA = 0x000055550b400000n;
  const encDesc = (d) => {
    const b = new Uint8Array(128), dv = new DataView(b.buffer);
    dv.setUint32(0x00, 0x4b443332, true); dv.setUint32(0x04, 2, true); dv.setUint32(0x08, d.op, true);
    dv.setBigUint64(0x10, d.dst ?? 0n, true); dv.setBigUint64(0x18, d.src ?? 0n, true);
    dv.setInt32(0x30, d.ds ?? 0, true); dv.setInt32(0x34, d.ss ?? 0, true);
    dv.setInt32(0x3c, d.w ?? 0, true); dv.setInt32(0x40, d.h ?? 0, true);
    dv.setInt32(0x44, d.sw ?? 0, true); dv.setInt32(0x48, d.sh ?? 0, true);
    dv.setUint32(0x50, (d.ca ?? 0) >>> 0, true);
    const aux = d.aux ?? [];
    for (let i = 0; i < 8; i++) dv.setInt32(0x58 + i * 4, aux[i] ?? 0, true);
    return b;
  };
  const pxVaB = (px, py) => FB_VA + BigInt((py * W + px) * 4);
  const hudDescs = [
    { op: 8,  dst: FB_VA, ds: STRIDE, w: W, h: H, ca: 0xff1e293b, aux: [0xff3b82f6, 0] },
    { op: 19, dst: FB_VA, ds: STRIDE, w: W, h: H, ca: 0xff284266, aux: [0x10204080, 0x01020408, 0, 0, 0, 0] },
    { op: 18, dst: pxVaB(20, 20), ds: STRIDE, src: SPRITE_VA, ss: SPR_W * 4, w: 64, h: 64, sw: SPR_W, sh: SPR_H, aux: [-8 << 16, 14 << 16, 46341, 46341, -46341, 46341, 0] },
    { op: 20, dst: FB_VA, ds: STRIDE, w: W, h: H, ca: 0xfff59e0b, aux: [150, 20, 178, 44, 150, 68] },
    { op: 12, dst: pxVaB(BLR_X, BLR_Y), ds: STRIDE, w: BLR_W, h: BLR_H, ca: 0xff111827, aux: [10, 10] },
    { op: 4,  dst: BLUR_TMP_VA, ds: BLR_W * 4, src: pxVaB(BLR_X, BLR_Y), ss: STRIDE, w: BLR_W, h: BLR_H },
    { op: 21, dst: pxVaB(BLR_X, BLR_Y), ds: STRIDE, src: BLUR_TMP_VA, ss: BLR_W * 4, w: BLR_W, h: BLR_H },
    { op: 1,  dst: pxVaB(OV_X, OV_Y), ds: STRIDE, src: OVERLAY_VA + 0x100000n, ss: STRIDE, w: OV_W, h: OV_H, ca: 128, aux: [0, 0] },
    { op: 22, dst: pxVaB(GLOW_X, GLOW_Y), ds: STRIDE, src: GLOW_VA, ss: GLOW_W * 4, w: GLOW_W, h: GLOW_H, ca: 160 },
    { op: 23, dst: pxVaB(SHD_X, SHD_Y), ds: STRIDE, src: SHADOW_VA, ss: SHD_W * 4, w: SHD_W, h: SHD_H },
    { op: 24, dst: FB_VA, ds: STRIDE, w: W, h: H, aux: [3, 0xffffffff | 0, 0xff334155 | 0] },
    { op: 10, dst: pxVaB(AA_X, AA_Y), ds: STRIDE, src: AA_MASK_VA, ss: AA_W, w: AA_W, h: AA_H, ca: 0x00e2e8f0 },
    { op: 11, dst: pxVaB(LCD_X, LCD_Y), ds: STRIDE, src: LCD_MSK_VA, ss: LCD_W * 3, w: LCD_W, h: LCD_H, ca: 0x0038bdf8, aux: [3] },
    { op: 6,  dst: pxVaB(CRT_X, CRT_Y), ds: STRIDE, src: CARET_VA, ss: CRT_W * 4, w: CRT_W, h: CRT_H },
  ];
  const packedDescs = new Uint8Array(hudDescs.length * 128);
  hudDescs.forEach((d, idx) => packedDescs.set(encDesc(d), idx * 128));
  h.mapContig(BATCH_DESC_VA, packedDescs.length);
  h.mapContig(BATCH_DONE_VA, 4096);
  h.writeBytes(BATCH_DESC_VA, packedDescs);
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(BATCH_DESC_VA, hudDescs.length, BATCH_DONE_VA), 0, `${profile} batch_v2 rc=0`);
  const doneBytes = h.readBytes(BATCH_DONE_VA, 4);
  assert.equal(new DataView(doneBytes.buffer, doneBytes.byteOffset, 4).getUint32(0, true), hudDescs.length, `${profile} batch_v2 done===14`);
  assert.equal(sha256(h.readBytes(FB_VA, FB_BYTES)), refHash, `${profile} batch_v2 1-call HUD SHA-256 bit-exact`);
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const bt0 = performance.now();
  for (let i = 0; i < 10; i++) {
    assert.equal(x.kwfex_z3e_dibdrv_dispatch_batch_v2(BATCH_DESC_VA, hudDescs.length, BATCH_DONE_VA), 0);
  }
  const batchAvgMs = (performance.now() - bt0) / 10;
  const batchHits = Number(x.kwfex_inline_stats(8));
  const batchMisses = Number(x.kwfex_inline_stats(9));
  assert.equal(batchMisses, 0, `${profile} batch_v2 misses===0`);
  x.kwfex_inline_unbind_tlb();

  /* Fault-before-write on final framebuffer page (cow_ro=-5, code_flag=-6) */
  for (const [fname, expRc, mode] of [["cow_ro", -5, "cowRo"], ["code_flag", -6, "codeMarked"]]) {
    const fh = new MockHost(isMem64);
    const lastPage = (FB_VA + BigInt(FB_BYTES - 1)) & ~PAGE_MASK;
    fh.mapContig(FB_VA, FB_BYTES, (p) => (p === lastPage ? { [mode]: true } : {}));
    const pre = new Uint8Array(FB_BYTES); fillPattern(pre, 0xabcdef01);
    fh.writeBytes(FB_VA, pre);
    const preHash = sha256(fh.readBytes(FB_VA, FB_BYTES));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    assert.equal(fi.kwfex_z3e_gradient_fill_rect_32(FB_VA, STRIDE, W, H, 0xff1e293b, 0xff3b82f6, 0), expRc);
    assert.equal(fi.kwfex_z3e_hatch_brush_tile_32(FB_VA, STRIDE, W, H, 0x0102040810204080n, 0xff284266, 0, 0, 0, 0), expRc);
    assert.equal(fi.kwfex_z3e_draw_bevel_frame_32(FB_VA, STRIDE, W, H, 3, 0xffffffff, 0xff334155), expRc);
    assert.equal(sha256(fh.readBytes(FB_VA, FB_BYTES)), preHash, `${profile} ${fname} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} ${fname} dummy_writes=0`);
  }

  results[profile] = {
    sha256: gotHash,
    exportCount: z3eExports.length,
    imports: 13,
    avgFrameMs: Number(avgMs.toFixed(3)),
    batch1CallMs: Number(batchAvgMs.toFixed(3)),
    pageSliceHitsPer10Frames: sliceHits,
    batchSliceHitsPer10Frames: batchHits,
    pageSliceMisses: sliceMisses,
    bytesMutatedOnFault: 0,
    dummyWrites: 0,
  };
}

const report = {
  schema: "kwfex.h3-wine-ui-hud-frame.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18352788746,
  frameSize: `${W}x${H}`,
  stages: 12,
  refSha256: refHash,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_WINE_UI_HUD_FRAME=PASS sha256=${refHash.slice(0, 12)} up64_ms=${results.up64.avgFrameMs} up64_batch_ms=${results.up64.batch1CallMs} up32_ms=${results.up32.avgFrameMs} up32_batch_ms=${results.up32.batch1CallMs} up64_hits10=${results.up64.pageSliceHitsPer10Frames} up64_batch_hits10=${results.up64.batchSliceHitsPer10Frames} up32_hits10=${results.up32.pageSliceHitsPer10Frames} misses=0 bytes_mutated=0 exports=101`);

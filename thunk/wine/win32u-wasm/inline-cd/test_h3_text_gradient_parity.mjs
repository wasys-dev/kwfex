#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Parity & strict fault-before-write test suite for the 4 Wine 2D UI/text/gradient exports:
 *   - kwfex_z3e_text_aa_8_to_32
 *   - kwfex_z3e_text_mono_1_to_32
 *   - kwfex_z3e_text_lcd_subpixel_32 (mask_bpp=3 & mask_bpp=4)
 *   - kwfex_z3e_gradient_fill_rect_32 (mode=0 H & mode=1 V)
 *
 * Verified across BOTH UP64 (memory64) and UP32 (memory32) C2 binaries:
 *   - Exact SHA-256 parity vs independent JS scalar reference across:
 *       odd/multi-page sizes, negative strides, unaligned mask start (+0xffd),
 *       bit_offset=0/3/7/11, opaque=0/1, zero-mask byte-3 preservation
 *   - Strict fault-before-write (bytes_mutated===0, dummy_writes===0):
 *       last dst page cow_ro (-5), code_flag (-6), unmapped (-1)
 *       src_mask / src_bits unmapped (-1)
 *   - Exact 13 C2 imports, backingShared===0, writeProbe===1
 *   - Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_text_gradient_parity.mjs <multi_up64_c2.wasm> <multi_up32_c2.wasm> <out.json>");
}

const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;
const DST_VA = 0x00007ffff0000000n;
const SRC_VA = 0x0000555501235000n;
const UNMAPPED_VA = 0x0000333300000000n;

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
        ? { initial: 256n, maximum: 32768n, address: "i64", shared: false }
        : { initial: 256, maximum: 32768, shared: false }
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
  mapScattered(startVa, len, ovFn = null) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = first; p <= last; p += PAGE_SIZE) {
      this.nextHost += PAGE_SIZE;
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

/* Independent scalar references */
const refAa8 = (dst, mask, w, h, fg, neg) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  const tb = fg & 0xff, tg = (fg >>> 8) & 0xff, tr = (fg >>> 16) & 0xff;
  for (let y = 0; y < h; y++) {
    const dy = neg ? (h - 1 - y) : y;
    for (let x = 0; x < w; x++) {
      const a = mask[y * w + x];
      if (a === 0) continue;
      const off = (dy * w + x) * 4;
      const dpx = dv.getUint32(off, true);
      const rb = Math.floor((tb * a + (dpx & 0xff) * (255 - a) + 127) / 255);
      const rg = Math.floor((tg * a + ((dpx >>> 8) & 0xff) * (255 - a) + 127) / 255);
      const rr = Math.floor((tr * a + ((dpx >>> 16) & 0xff) * (255 - a) + 127) / 255);
      dv.setUint32(off, (rr << 16) | (rg << 8) | rb, true);
    }
  }
  return out;
};

const refMono1 = (dst, bits, bStride, bitOff, w, h, fg, bg, opaque, neg) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  for (let y = 0; y < h; y++) {
    const dy = neg ? (h - 1 - y) : y;
    for (let x = 0; x < w; x++) {
      const bi = bitOff + x;
      const on = (bits[y * bStride + (bi >> 3)] & (0x80 >>> (bi & 7))) !== 0;
      if (on) dv.setUint32((dy * w + x) * 4, fg >>> 0, true);
      else if (opaque) dv.setUint32((dy * w + x) * 4, bg >>> 0, true);
    }
  }
  return out;
};

const refLcd = (dst, mask, w, h, fg, bpp, neg) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  const tb = fg & 0xff, tg = (fg >>> 8) & 0xff, tr = (fg >>> 16) & 0xff;
  for (let y = 0; y < h; y++) {
    const dy = neg ? (h - 1 - y) : y;
    for (let x = 0; x < w; x++) {
      const mo = (y * w + x) * bpp;
      const ab = mask[mo], ag = mask[mo + 1], ar = mask[mo + 2];
      if ((ab | ag | ar) === 0) continue;
      const off = (dy * w + x) * 4;
      const dpx = dv.getUint32(off, true);
      const rb = Math.floor((tb * ab + (dpx & 0xff) * (255 - ab) + 127) / 255);
      const rg = Math.floor((tg * ag + ((dpx >>> 8) & 0xff) * (255 - ag) + 127) / 255);
      const rr = Math.floor((tr * ar + ((dpx >>> 16) & 0xff) * (255 - ar) + 127) / 255);
      dv.setUint32(off, (rr << 16) | (rg << 8) | rb, true);
    }
  }
  return out;
};

const refGrad = (w, h, c0, c1, mode, neg) => {
  const out = new Uint8Array(w * h * 4), dv = new DataView(out.buffer);
  const n = mode ? h : w;
  const s = [c0 & 0xff, (c0 >>> 8) & 0xff, (c0 >>> 16) & 0xff, (c0 >>> 24) & 0xff].map((v) => v << 16);
  const e = [c1 & 0xff, (c1 >>> 8) & 0xff, (c1 >>> 16) & 0xff, (c1 >>> 24) & 0xff];
  const st = e.map((v, i) => Math.trunc(((v - (s[i] >>> 16)) * 65536) / n));
  for (let y = 0; y < h; y++) {
    const dy = neg ? (h - 1 - y) : y;
    for (let x = 0; x < w; x++) {
      const t = mode ? y : x;
      const px =
        (((s[0] + st[0] * t) >>> 16) & 0xff) |
        ((((s[1] + st[1] * t) >>> 16) & 0xff) << 8) |
        ((((s[2] + st[2] * t) >>> 16) & 0xff) << 16) |
        ((((s[3] + st[3] * t) >>> 16) & 0xff) << 24);
      dv.setUint32((dy * w + x) * 4, px >>> 0, true);
    }
  }
  return out;
};

const results = {};
for (const [profile, wasmPath, isMem64] of [["up64", up64Path, true], ["up32", up32Path, false]]) {
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  assert.equal(fnImports.length, 13, `${profile} exact 13 C2 imports`);

  const h = new MockHost(isMem64);
  const MAX_B = 256 * 256 * 4;
  h.mapScattered(DST_VA, MAX_B + 4096);
  h.mapScattered(SRC_VA, MAX_B + 8192);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  assert.equal(x.kwfex_inline_layout_info(2), isMem64 ? 1 : 0, `${profile} isMem64`);
  assert.equal(x.kwfex_inline_layout_info(5), 0, `${profile} backingShared=0`);
  assert.equal(x.kwfex_inline_layout_info(10), 1, `${profile} writeProbe=1`);
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  const fg = 0x0012a8e4, bg = 0x00e0d0c0;
  let checks = 0;

  /* 1. text_aa_8_to_32 */
  for (const [w, hh, mOff, neg] of [[1,1,0,false],[3,5,0,false],[15,9,0xffdn,false],[64,64,0,true],[256,256,0,false]]) {
    const ds = w * 4, dB = ds * hh;
    const dst = new Uint8Array(dB); fillPattern(dst, 0x1111 ^ w);
    const mask = new Uint8Array(w * hh); fillPattern(mask, 0x2222 ^ hh);
    mask[0] = 0; if (mask.length > 1) mask[1] = 255;
    const sVa = SRC_VA + BigInt(mOff);
    h.writeBytes(DST_VA, dst); h.writeBytes(sVa, mask);
    const dVa = neg ? (DST_VA + BigInt((hh - 1) * ds)) : DST_VA;
    assert.equal(x.kwfex_z3e_text_aa_8_to_32(dVa, neg ? -ds : ds, sVa, w, w, hh, fg), 0, `${profile} aa8 ${w}x${hh}`);
    assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(refAa8(dst, mask, w, hh, fg, neg)), `${profile} aa8 parity ${w}x${hh}`);
    checks++;
  }

  /* 2. text_mono_1_to_32 */
  for (const [w, hh, bitOff, opaque, mOff, neg] of [
    [1,1,0,1,0,false],[7,5,3,0,0,false],[17,9,7,1,0xffdn,false],[17,9,11,0,0,true],[64,32,0,1,0,false],[64,32,5,0,0,false],
  ]) {
    const ds = w * 4, dB = ds * hh;
    const bs = ((bitOff & 7) + w + 7 >> 3) + (bitOff >> 3);
    const dst = new Uint8Array(dB); fillPattern(dst, 0x3333 ^ w ^ opaque);
    const bits = new Uint8Array(bs * hh); fillPattern(bits, 0x4444 ^ hh ^ bitOff);
    const sVa = SRC_VA + BigInt(mOff);
    h.writeBytes(DST_VA, dst); h.writeBytes(sVa, bits);
    const dVa = neg ? (DST_VA + BigInt((hh - 1) * ds)) : DST_VA;
    assert.equal(x.kwfex_z3e_text_mono_1_to_32(dVa, neg ? -ds : ds, sVa, bs, bitOff, w, hh, fg, bg, opaque), 0, `${profile} mono ${w}x${hh} bo=${bitOff} op=${opaque}`);
    assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(refMono1(dst, bits, bs, bitOff, w, hh, fg, bg, opaque, neg)), `${profile} mono parity ${w}x${hh}`);
    checks++;
  }

  /* 3. text_lcd_subpixel_32 (mask_bpp=3 & mask_bpp=4) */
  for (const bpp of [3, 4]) {
    for (const [w, hh, mOff, neg] of [[1,1,0,false],[3,5,0,false],[15,9,0xffdn,false],[64,64,0,true],[128,128,0,false]]) {
      const ds = w * 4, dB = ds * hh, ms = w * bpp;
      const dst = new Uint8Array(dB); fillPattern(dst, 0x5555 ^ w ^ bpp);
      const mask = new Uint8Array(ms * hh); fillPattern(mask, 0x6666 ^ hh ^ bpp);
      for (let c = 0; c < bpp; c++) mask[c] = 0; /* explicit zero-mask pixel preserves dst byte 3! */
      const sVa = SRC_VA + BigInt(mOff);
      h.writeBytes(DST_VA, dst); h.writeBytes(sVa, mask);
      const dVa = neg ? (DST_VA + BigInt((hh - 1) * ds)) : DST_VA;
      assert.equal(x.kwfex_z3e_text_lcd_subpixel_32(dVa, neg ? -ds : ds, sVa, ms, w, hh, fg, bpp), 0, `${profile} lcd bpp=${bpp} ${w}x${hh}`);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(refLcd(dst, mask, w, hh, fg, bpp, neg)), `${profile} lcd parity bpp=${bpp} ${w}x${hh}`);
      checks++;
    }
  }
  assert.equal(x.kwfex_z3e_text_lcd_subpixel_32(DST_VA, 32, SRC_VA, 32, 8, 1, fg, 2), 2, `${profile} lcd invalid bpp=2`);

  /* 4. gradient_fill_rect_32 (mode=0 H & mode=1 V) */
  const c0 = 0x1020e005, c1 = 0xfe8811fa;
  for (const mode of [0, 1]) {
    for (const [w, hh, neg] of [[1,1,false],[7,5,false],[15,9,true],[64,64,false],[256,256,false]]) {
      const ds = w * 4, dB = ds * hh;
      const dVa = neg ? (DST_VA + BigInt((hh - 1) * ds)) : DST_VA;
      assert.equal(x.kwfex_z3e_gradient_fill_rect_32(dVa, neg ? -ds : ds, w, hh, c0, c1, mode), 0, `${profile} grad mode=${mode} ${w}x${hh}`);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(refGrad(w, hh, c0, c1, mode, neg)), `${profile} grad parity mode=${mode} ${w}x${hh}`);
      checks++;
    }
  }
  assert.equal(x.kwfex_z3e_gradient_fill_rect_32(DST_VA, 32, 8, 1, c0, c1, 2), 2, `${profile} grad invalid mode=2`);

  /* 5. Strict fault-before-write (bytes_mutated===0, dummy_writes===0) on last page cow_ro / code_flag / unmapped + unmapped src_mask */
  const PW = 256, PH = 256, PS = PW * 4, PB = PS * PH;
  const LAST_PAGE = DST_VA + 63n * PAGE_SIZE;
  const dInit = new Uint8Array(PB); fillPattern(dInit, 0xaaaa5555);
  const dInitSha = sha256(dInit);

  for (const [fLabel, ovFn, expRc, mapLen] of [
    ["cow_ro", (p) => (p === LAST_PAGE ? { cowRo: true } : {}), -5, PB],
    ["code_flag", (p) => (p === LAST_PAGE ? { codeMarked: true } : {}), -6, PB],
    ["unmapped_dst", null, -1, PB - 4096],
  ]) {
    const hf = new MockHost(isMem64);
    hf.mapScattered(DST_VA, mapLen, ovFn);
    hf.mapScattered(SRC_VA, PB);
    const saved = dInit.subarray(0, mapLen);
    hf.writeBytes(DST_VA, saved);
    const savedSha = sha256(hf.readBytes(DST_VA, mapLen));
    const inf = new WebAssembly.Instance(mod, hf.imports());
    const fx = inf.exports;
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(hf.tlbRBase, hf.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_text_aa_8_to_32(DST_VA, PS, SRC_VA, PW, PW, PH, fg), expRc, `${profile} aa8 ${fLabel}`);
    assert.equal(fx.kwfex_z3e_text_mono_1_to_32(DST_VA, PS, SRC_VA, 32, 0, PW, PH, fg, bg, 1), expRc, `${profile} mono ${fLabel}`);
    assert.equal(fx.kwfex_z3e_text_lcd_subpixel_32(DST_VA, PS, SRC_VA, PW * 3, PW, PH, fg, 3), expRc, `${profile} lcd3 ${fLabel}`);
    assert.equal(fx.kwfex_z3e_text_lcd_subpixel_32(DST_VA, PS, SRC_VA, PS, PW, PH, fg, 4), expRc, `${profile} lcd4 ${fLabel}`);
    assert.equal(fx.kwfex_z3e_gradient_fill_rect_32(DST_VA, PS, PW, PH, c0, c1, 0), expRc, `${profile} grad0 ${fLabel}`);
    assert.equal(fx.kwfex_z3e_gradient_fill_rect_32(DST_VA, PS, PW, PH, c0, c1, 1), expRc, `${profile} grad1 ${fLabel}`);
    assert.equal(sha256(hf.readBytes(DST_VA, mapLen)), savedSha, `${profile} ${fLabel} bytes_mutated===0`);
    assert.equal(hf.storeCalls, 0, `${profile} ${fLabel} dummy_writes===0`);
    checks += 6;
  }

  /* Unmapped src_mask / src_bits returns -1 with 0 bytes mutated */
  {
    const hu = new MockHost(isMem64);
    hu.mapScattered(DST_VA, PB);
    hu.writeBytes(DST_VA, dInit);
    const inu = new WebAssembly.Instance(mod, hu.imports());
    const ux = inu.exports;
    ux.kwfex_inline_reset_stats();
    ux.kwfex_inline_bind_tlb(hu.tlbRBase, hu.tlbWBase, 1);
    assert.equal(ux.kwfex_z3e_text_aa_8_to_32(DST_VA, PS, UNMAPPED_VA, PW, PW, PH, fg), -1, `${profile} aa8 unmapped src`);
    assert.equal(ux.kwfex_z3e_text_mono_1_to_32(DST_VA, PS, UNMAPPED_VA, 32, 0, PW, PH, fg, bg, 1), -1, `${profile} mono unmapped src`);
    assert.equal(ux.kwfex_z3e_text_lcd_subpixel_32(DST_VA, PS, UNMAPPED_VA, PW * 3, PW, PH, fg, 3), -1, `${profile} lcd3 unmapped src`);
    assert.equal(ux.kwfex_z3e_text_lcd_subpixel_32(DST_VA, PS, UNMAPPED_VA, PS, PW, PH, fg, 4), -1, `${profile} lcd4 unmapped src`);
    assert.equal(sha256(hu.readBytes(DST_VA, PB)), dInitSha, `${profile} unmapped src bytes_mutated===0`);
    assert.equal(hu.storeCalls, 0, `${profile} unmapped src dummy_writes===0`);
    checks += 4;
  }

  results[profile] = { checks, imports: fnImports.length, zero_partial_mutation: true, dummy_writes: 0 };
}

const report = {
  schema: "kwfex.h3-text-gradient-parity.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  exports: [
    "kwfex_z3e_text_aa_8_to_32",
    "kwfex_z3e_text_mono_1_to_32",
    "kwfex_z3e_text_lcd_subpixel_32",
    "kwfex_z3e_gradient_fill_rect_32",
  ],
  profiles: results,
};
writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`);
console.log("H3_TEXT_GRADIENT_CHECK=PASS exports=4 profiles=up64,up32 checks=" + (results.up64.checks + results.up32.checks) + " zero_partial_mutation=true dummy_writes=0 liveLinuxIntegration=false");

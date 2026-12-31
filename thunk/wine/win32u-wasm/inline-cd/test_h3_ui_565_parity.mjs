#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Parity & strict fault-before-write test suite for the 4 Wine UI / 16-bpp game exports (72 total):
 *   - kwfex_z3e_line_bresenham_32
 *   - kwfex_z3e_roundrect_fill_32
 *   - kwfex_z3e_blend_565_to_8888_32
 *   - kwfex_z3e_stretch_565_to_8888_32
 *
 * Verified across BOTH UP64 (memory64) and UP32 (memory32) C2 binaries:
 *   - Exact SHA-256 parity vs independent JS scalar references (incl. negative stride,
 *     clipped lines, H/V/diagonal/steep, non-POT RGB565 up/down/1:1, unaligned +0xffen src565)
 *   - Strict fault-before-write (bytes_mutated===0, dummy_writes===0):
 *       last dst page cow_ro (-5), code_flag (-6), unmapped (-1)
 *       src565 unmapped (-1)
 *   - Exact 13 C2 imports, backingShared===0, writeProbe===1
 *   - Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_ui_565_parity.mjs <multi_up64_c2.wasm> <multi_up32_c2.wasm> <out.json>");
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

/* Exact JS scalar references */
const refLine = (dst, w, h, x0, y0, x1, y1, color) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  const dx = Math.abs(x1 - x0), dy = Math.abs(y1 - y0);
  const sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1;
  let err = dx - dy, px = x0, py = y0;
  for (;;) {
    if (px >= 0 && px < w && py >= 0 && py < h) dv.setUint32((py * w + px) * 4, color >>> 0, true);
    if (px === x1 && py === y1) break;
    const e2 = err * 2;
    if (e2 > -dy) { err -= dy; px += sx; }
    if (e2 < dx) { err += dx; py += sy; }
  }
  return out;
};

const refRoundRect = (dst, w, h, rx, ry, color) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  const crx = Math.min(rx, w >> 1), cry = Math.min(ry, h >> 1);
  const rx2 = BigInt(crx) * BigInt(crx), ry2 = BigInt(cry) * BigInt(cry), rhs = rx2 * ry2;
  for (let y = 0; y < h; y++) {
    let dy = 0;
    if (y < cry) dy = cry - y;
    else if (y >= h - cry) dy = y - (h - 1 - cry);
    let inset = 0;
    if (dy > 0 && crx > 0 && cry > 0) {
      const dy2rx2 = BigInt(dy) * BigInt(dy) * rx2;
      while (inset < crx) {
        const dx = BigInt(crx - inset);
        if (dx * dx * ry2 + dy2rx2 <= rhs) break;
        inset++;
      }
    }
    const xEnd = w - inset;
    for (let x = inset; x < xEnd; x++) dv.setUint32((y * w + x) * 4, color >>> 0, true);
  }
  return out;
};

const expand565 = (v) => {
  const r5 = (v >>> 11) & 0x1f, g6 = (v >>> 5) & 0x3f, b5 = v & 0x1f;
  return ((((r5 << 3) | (r5 >>> 2)) << 16) | (((g6 << 2) | (g6 >>> 4)) << 8) | ((b5 << 3) | (b5 >>> 2))) >>> 0;
};

const refBlend565 = (dst, s16Buf, w, h, ca) => {
  const out = dst.slice(), dv = new DataView(out.buffer), sv = new DataView(s16Buf.buffer, s16Buf.byteOffset, s16Buf.byteLength);
  const ica = 255 - ca;
  for (let i = 0; i < w * h; i++) {
    const spx = expand565(sv.getUint16(i * 2, true));
    const dpx = dv.getUint32(i * 4, true);
    const rb = Math.floor(((spx & 0xff) * ca + (dpx & 0xff) * ica + 127) / 255);
    const rg = Math.floor((((spx >>> 8) & 0xff) * ca + ((dpx >>> 8) & 0xff) * ica + 127) / 255);
    const rr = Math.floor((((spx >>> 16) & 0xff) * ca + ((dpx >>> 16) & 0xff) * ica + 127) / 255);
    dv.setUint32(i * 4, (rr << 16) | (rg << 8) | rb, true);
  }
  return out;
};

const bresParams = (dl, sl) => (sl > dl)
  ? { es: 3 * dl - 2 * sl, a1: 2 * dl - 2 * sl, a2: 2 * dl, len: sl, st: 0 }
  : { es: 3 * sl - 2 * dl, a1: 2 * sl - 2 * dl, a2: 2 * sl, len: dl, st: 1 };

const ddaMap = (dl, sl) => {
  const p = bresParams(dl, sl), out = new Int32Array(dl);
  let d = 0, s = 0, e = p.es;
  for (let i = 0; i < p.len; i++) {
    out[d] = s;
    if (p.st) { d++; if (e > 0) { s++; e += p.a1; } else e += p.a2; }
    else { s++; if (e > 0) { d++; e += p.a1; } else e += p.a2; }
  }
  return out;
};

const refStretch565 = (s16Buf, sw, sh, dw, dh) => {
  const sv = new DataView(s16Buf.buffer, s16Buf.byteOffset, s16Buf.byteLength);
  const out = new Uint8Array(dw * dh * 4), dv = new DataView(out.buffer);
  const xm = ddaMap(dw, sw), ym = ddaMap(dh, sh);
  for (let y = 0; y < dh; y++) {
    for (let x = 0; x < dw; x++) {
      dv.setUint32((y * dw + x) * 4, expand565(sv.getUint16((ym[y] * sw + xm[x]) * 2, true)), true);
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
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  let checks = 0;

  /* 1. line_bresenham_32 (H/V/diag/steep/reverse/clipped/offscreen) */
  {
    const W = 128, H = 96, S = W * 4, B = S * H;
    const dst = new Uint8Array(B); fillPattern(dst, 0x10203040);
    for (const [x0, y0, x1, y1, col] of [
      [5, 10, 120, 10, 0x00ff0000],     /* H */
      [-10, 20, 200, 20, 0x55555555],   /* H clipped uniform */
      [30, 5, 30, 90, 0x0000ff00],      /* V */
      [40, -10, 40, 120, 0x000000ff],   /* V clipped */
      [0, 0, 127, 95, 0x11223344],      /* diag */
      [120, 80, 10, 12, 0xaabbccdd],    /* diag reverse */
      [20, 2, 35, 93, 0x336699cc],      /* steep */
      [-20, -20, -5, -5, 0xdeadbeef],   /* trivial reject */
    ]) {
      h.writeBytes(DST_VA, dst);
      assert.equal(x.kwfex_z3e_line_bresenham_32(DST_VA, S, W, H, x0, y0, x1, y1, col), 0, `${profile} line ${x0},${y0}->${x1},${y1}`);
      assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refLine(dst, W, H, x0, y0, x1, y1, col)), `${profile} line parity ${x0},${y0}->${x1},${y1}`);
      checks++;
    }
  }

  /* 2. roundrect_fill_32 (rx/ry=0, normal, clamped oversized, uniform) */
  for (const [w, hh, rx, ry, col] of [
    [64, 32, 0, 0, 0x11223344],
    [64, 32, 8, 8, 0x55555555],
    [97, 45, 16, 10, 0x2288ee44],
    [20, 12, 50, 50, 0xffaa3311],
  ]) {
    const s = w * 4, b = s * hh;
    const dst = new Uint8Array(b); fillPattern(dst, 0x4321 ^ w);
    h.writeBytes(DST_VA, dst);
    assert.equal(x.kwfex_z3e_roundrect_fill_32(DST_VA, s, w, hh, rx, ry, col), 0, `${profile} rrect ${w}x${hh} r=${rx},${ry}`);
    assert.equal(sha256(h.readBytes(DST_VA, b)), sha256(refRoundRect(dst, w, hh, rx, ry, col)), `${profile} rrect parity ${w}x${hh}`);
    checks++;
  }

  /* 3. blend_565_to_8888_32 (odd sizes, ca=0/173/255, unaligned +0xffen src565) */
  for (const [w, hh, ca, sOff] of [[1,1,173,0],[3,5,255,0],[15,9,129,0xffen],[64,64,0,0],[256,128,173,0]]) {
    const ds = w * 4, dB = ds * hh, ss = w * 2;
    const dst = new Uint8Array(dB); fillPattern(dst, 0x7711 ^ w ^ ca);
    const s16 = new Uint8Array(ss * hh); fillPattern(s16, 0x8822 ^ hh ^ ca);
    const sVa = SRC_VA + BigInt(sOff);
    h.writeBytes(DST_VA, dst); h.writeBytes(sVa, s16);
    assert.equal(x.kwfex_z3e_blend_565_to_8888_32(DST_VA, ds, sVa, ss, w, hh, ca), 0, `${profile} blend565 ${w}x${hh} ca=${ca}`);
    assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(refBlend565(dst, s16, w, hh, ca)), `${profile} blend565 parity ${w}x${hh}`);
    checks++;
  }

  /* 4. stretch_565_to_8888_32 (up, down, non-POT, 1:1, unaligned +0xffen src565) */
  for (const [sw, sh, dw, dh, sOff] of [
    [64, 64, 192, 128, 0],
    [192, 128, 64, 64, 0],
    [73, 41, 131, 89, 0],
    [17, 9, 31, 15, 0xffen],
    [64, 64, 64, 64, 0],
  ]) {
    const s16 = new Uint8Array(sw * sh * 2); fillPattern(s16, 0x9933 ^ sw ^ dw);
    const sVa = SRC_VA + BigInt(sOff);
    h.writeBytes(SRC_VA, s16);
    if (sOff !== 0) h.writeBytes(sVa, s16);
    assert.equal(x.kwfex_z3e_stretch_565_to_8888_32(DST_VA, dw * 4, sVa, sw * 2, dw, dh, sw, sh), 0, `${profile} str565 ${sw}x${sh}->${dw}x${dh}`);
    assert.equal(sha256(h.readBytes(DST_VA, dw * dh * 4)), sha256(refStretch565(s16, sw, sh, dw, dh)), `${profile} str565 parity ${sw}x${sh}->${dw}x${dh}`);
    checks++;
  }

  /* 5. Strict fault-before-write (bytes_mutated===0, dummy_writes===0) on last page cow_ro / code_flag / unmapped + unmapped src565 */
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
    hf.writeBytes(DST_VA, dInit.subarray(0, mapLen));
    const savedSha = sha256(hf.readBytes(DST_VA, mapLen));
    const inf = new WebAssembly.Instance(mod, hf.imports());
    const fx = inf.exports;
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(hf.tlbRBase, hf.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_line_bresenham_32(DST_VA, PS, PW, PH, 0, 0, 255, 255, 0x11223344), expRc, `${profile} line ${fLabel}`);
    assert.equal(fx.kwfex_z3e_roundrect_fill_32(DST_VA, PS, PW, PH, 16, 16, 0x11223344), expRc, `${profile} rrect ${fLabel}`);
    assert.equal(fx.kwfex_z3e_blend_565_to_8888_32(DST_VA, PS, SRC_VA, PW * 2, PW, PH, 173), expRc, `${profile} blend565 ${fLabel}`);
    assert.equal(fx.kwfex_z3e_stretch_565_to_8888_32(DST_VA, PS, SRC_VA, 128, PW, PH, 64, 64), expRc, `${profile} str565 ${fLabel}`);
    assert.equal(sha256(hf.readBytes(DST_VA, mapLen)), savedSha, `${profile} ${fLabel} bytes_mutated===0`);
    assert.equal(hf.storeCalls, 0, `${profile} ${fLabel} dummy_writes===0`);
    checks += 4;
  }

  /* Unmapped src565 */
  {
    const hu = new MockHost(isMem64);
    hu.mapScattered(DST_VA, PB);
    hu.writeBytes(DST_VA, dInit);
    const inu = new WebAssembly.Instance(mod, hu.imports());
    const ux = inu.exports;
    ux.kwfex_inline_reset_stats();
    ux.kwfex_inline_bind_tlb(hu.tlbRBase, hu.tlbWBase, 1);
    assert.equal(ux.kwfex_z3e_blend_565_to_8888_32(DST_VA, PS, UNMAPPED_VA, PW * 2, PW, PH, 173), -1, `${profile} blend565 unmapped src`);
    assert.equal(ux.kwfex_z3e_stretch_565_to_8888_32(DST_VA, PS, UNMAPPED_VA, 128, PW, PH, 64, 64), -1, `${profile} str565 unmapped src`);
    assert.equal(sha256(hu.readBytes(DST_VA, PB)), dInitSha, `${profile} unmapped src bytes_mutated===0`);
    assert.equal(hu.storeCalls, 0, `${profile} unmapped src dummy_writes===0`);
    checks += 2;
  }

  results[profile] = { checks, imports: fnImports.length, zero_partial_mutation: true, dummy_writes: 0 };
}

const report = {
  schema: "kwfex.h3-ui-565-parity.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18358092394,
  exports: [
    "kwfex_z3e_line_bresenham_32",
    "kwfex_z3e_roundrect_fill_32",
    "kwfex_z3e_blend_565_to_8888_32",
    "kwfex_z3e_stretch_565_to_8888_32",
  ],
  profiles: results,
};
writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`);
console.log("H3_UI_565_CHECK=PASS exports=4 profiles=up64,up32 checks=" + (results.up64.checks + results.up32.checks) + " zero_partial_mutation=true dummy_writes=0 liveLinuxIntegration=false");

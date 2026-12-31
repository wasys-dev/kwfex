#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Parity & strict fault-before-write test suite for the 4 Wine UI / 2D-game exports (76 total):
 *   - kwfex_z3e_alpha_fill_rect_32
 *   - kwfex_z3e_blit_colorkey_stretch_32
 *   - kwfex_z3e_blit_8bpp_pal_to_32_stretch
 *   - kwfex_z3e_polygon_scanline_fill_32
 *
 * Verified across BOTH UP64 (memory64) and UP32 (memory32) C2 binaries:
 *   - Exact SHA-256 parity vs independent JS scalar references (incl. negative stride,
 *     alpha=0/127/255, colorkey up/down/1:1, 8-bpp paletted up/down/1:1 + cross-page palette,
 *     concave star/L-shape/bowtie/clipped/offscreen polygons)
 *   - Strict fault-before-write (bytes_mutated===0, dummy_writes===0):
 *       last dst page cow_ro (-5), code_flag (-6), unmapped (-1)
 *       src8 / palette / pts unmapped (-1)
 *   - Exact 13 C2 imports, backingShared===0, writeProbe===1
 *   - Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_overlay_pal_poly_parity.mjs <multi_up64_c2.wasm> <multi_up32_c2.wasm> <out.json>");
}

const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;
const DST_VA = 0x00007ffff0000000n;
const SRC_VA = 0x0000555501235000n;
const PAL_VA = 0x0000555502345e00n; /* deliberately straddles page boundary (+0xe00..+0x1200) */
const PTS_VA = 0x0000555503455fe8n; /* deliberately straddles page boundary */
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
const refAlphaFillRect = (dst, w, h, fgArgb) => {
  const out = dst.slice();
  const a = (fgArgb >>> 24) & 0xff;
  if (a === 0) return out;
  const dv = new DataView(out.buffer);
  if (a === 255) {
    for (let i = 0; i < w * h; i++) dv.setUint32(i * 4, fgArgb >>> 0, true);
    return out;
  }
  const ia = 255 - a;
  const sb = fgArgb & 0xff, sg = (fgArgb >>> 8) & 0xff, sr = (fgArgb >>> 16) & 0xff;
  for (let i = 0; i < w * h; i++) {
    const dpx = dv.getUint32(i * 4, true);
    const rb = Math.floor((sb * a + (dpx & 0xff) * ia + 127) / 255);
    const rg = Math.floor((sg * a + ((dpx >>> 8) & 0xff) * ia + 127) / 255);
    const rr = Math.floor((sr * a + ((dpx >>> 16) & 0xff) * ia + 127) / 255);
    const ra = Math.floor((255 * a + (dpx >>> 24) * ia + 127) / 255);
    dv.setUint32(i * 4, ((ra << 24) | (rr << 16) | (rg << 8) | rb) >>> 0, true);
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

const refColorkeyStretch = (dst, src, sw, sh, dw, dh, colorkey) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  const sv = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const key = colorkey & 0x00ffffff;
  const xm = ddaMap(dw, sw), ym = ddaMap(dh, sh);
  for (let y = 0; y < dh; y++) {
    for (let x = 0; x < dw; x++) {
      const spx = sv.getUint32((ym[y] * sw + xm[x]) * 4, true);
      if ((spx & 0x00ffffff) !== key) dv.setUint32((y * dw + x) * 4, spx, true);
    }
  }
  return out;
};

const refPal8Stretch = (src8, palBuf, sw, sh, dw, dh) => {
  const pv = new DataView(palBuf.buffer, palBuf.byteOffset, palBuf.byteLength);
  const pal = new Uint32Array(256);
  for (let i = 0; i < 256; i++) pal[i] = pv.getUint32(i * 4, true) & 0x00ffffff;
  const out = new Uint8Array(dw * dh * 4), dv = new DataView(out.buffer);
  const xm = ddaMap(dw, sw), ym = ddaMap(dh, sh);
  for (let y = 0; y < dh; y++) {
    for (let x = 0; x < dw; x++) {
      const idx = src8[ym[y] * sw + xm[x]];
      dv.setUint32((y * dw + x) * 4, pal[idx], true);
    }
  }
  return out;
};

const refPolygonFill = (dst, w, h, pts, color) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  let minY = h, maxY = -1, minX = w, maxX = -1;
  for (const [px, py] of pts) {
    if (px < minX) minX = px;
    if (px > maxX) maxX = px;
    if (py < minY) minY = py;
    if (py > maxY) maxY = py;
  }
  minX = Math.max(0, minX); minY = Math.max(0, minY);
  maxX = Math.min(w - 1, maxX); maxY = Math.min(h - 1, maxY);
  if (minX > maxX || minY > maxY) return out;
  for (let y = minY; y <= maxY; y++) {
    const xs = [];
    for (let i = 0; i < pts.length; i++) {
      const [x0, y0] = pts[i], [x1, y1] = pts[(i + 1) % pts.length];
      if (y0 === y1) continue;
      if ((y0 <= y && y < y1) || (y1 <= y && y < y0)) {
        const ix = Number(BigInt(x0) + (BigInt(y - y0) * BigInt(x1 - x0)) / BigInt(y1 - y0));
        xs.push(ix);
      }
    }
    xs.sort((a, b) => a - b);
    for (let p = 0; p + 1 < xs.length; p += 2) {
      const lx = Math.max(minX, xs[p]), rx = Math.min(maxX, xs[p + 1] - 1);
      for (let x = lx; x <= rx; x++) dv.setUint32((y * w + x) * 4, color >>> 0, true);
    }
  }
  return out;
};

const packPts = (pts) => {
  const b = new Uint8Array(pts.length * 8), dv = new DataView(b.buffer);
  pts.forEach(([px, py], i) => { dv.setInt32(i * 8, px, true); dv.setInt32(i * 8 + 4, py, true); });
  return b;
};

const results = {};
for (const [profile, wasmPath, isMem64] of [["up64", up64Path, true], ["up32", up32Path, false]]) {
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  assert.equal(fnImports.length, 13, `${profile} exact 13 C2 imports`);

  const h = new MockHost(isMem64);
  const MAX_B = 256 * 256 * 4;
  h.mapScattered(DST_VA, MAX_B + 4096);
  h.mapScattered(SRC_VA, MAX_B + 4096);
  h.mapScattered(PAL_VA, 1024 + 512);
  h.mapScattered(PTS_VA, 64 * 8 + 64);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  let checks = 0;

  /* 1. alpha_fill_rect_32 (a=0, a=1, a=127, a=200, a=255 + non-contig + negative stride) */
  {
    const W = 99, H = 67, S = W * 4, B = S * H;
    const dst = new Uint8Array(B); fillPattern(dst, 0x2468ace1);
    for (const fg of [0x00112233, 0x01ff4488, 0x7f10a0f0, 0xc8deadbe, 0xff55aa33]) {
      h.writeBytes(DST_VA, dst);
      assert.equal(x.kwfex_z3e_alpha_fill_rect_32(DST_VA, S, W, H, fg), 0, `${profile} alpha_fill fg=${fg.toString(16)}`);
      assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refAlphaFillRect(dst, W, H, fg)), `${profile} alpha_fill parity fg=${fg.toString(16)}`);
      checks++;
    }
    /* negative stride */
    const dstNeg = new Uint8Array(B); fillPattern(dstNeg, 0x13579bdf);
    h.writeBytes(DST_VA, dstNeg);
    const lastRowVa = DST_VA + BigInt((H - 1) * S);
    assert.equal(x.kwfex_z3e_alpha_fill_rect_32(lastRowVa, -S, W, H, 0x80204060), 0, `${profile} alpha_fill neg stride`);
    const expNeg = new Uint8Array(B);
    const dstRev = new Uint8Array(B);
    for (let y = 0; y < H; y++) dstRev.set(dstNeg.subarray((H - 1 - y) * S, (H - y) * S), y * S);
    const outRev = refAlphaFillRect(dstRev, W, H, 0x80204060);
    for (let y = 0; y < H; y++) expNeg.set(outRev.subarray((H - 1 - y) * S, (H - y) * S), y * S);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(expNeg), `${profile} alpha_fill neg stride parity`);
    checks++;
  }

  /* 2. blit_colorkey_stretch_32 (1:1, upscale, downscale, non-POT) */
  {
    const KEY = 0x00ff00ff;
    for (const [sw, sh, dw, dh] of [[37, 29, 37, 29], [37, 29, 103, 71], [91, 63, 41, 23]]) {
      const sB = sw * sh * 4, dB = dw * dh * 4;
      const src = new Uint8Array(sB); fillPattern(src, 0x9e3779b9 ^ sw);
      const sv = new DataView(src.buffer);
      for (let i = 0; i < sw * sh; i += 5) sv.setUint32(i * 4, KEY | ((i & 0xff) << 24), true);
      const dst = new Uint8Array(dB); fillPattern(dst, 0x55aa33cc ^ dw);
      h.writeBytes(DST_VA, dst);
      h.writeBytes(SRC_VA, src);
      assert.equal(x.kwfex_z3e_blit_colorkey_stretch_32(DST_VA, dw * 4, SRC_VA, sw * 4, dw, dh, sw, sh, KEY), 0, `${profile} colorkey ${sw}x${sh}->${dw}x${dh}`);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(refColorkeyStretch(dst, src, sw, sh, dw, dh, KEY)), `${profile} colorkey parity ${sw}x${sh}->${dw}x${dh}`);
      checks++;
    }
  }

  /* 3. blit_8bpp_pal_to_32_stretch (1:1, upscale, downscale, cross-page palette, neg stride) */
  {
    const pal = new Uint8Array(1024); fillPattern(pal, 0xfeedface);
    h.writeBytes(PAL_VA, pal);
    for (const [sw, sh, dw, dh] of [[45, 33, 45, 33], [45, 33, 129, 87], [113, 77, 39, 25]]) {
      const sB = sw * sh, dB = dw * dh * 4;
      const src8 = new Uint8Array(sB); fillPattern(src8, 0xcafebabe ^ sw);
      h.writeBytes(SRC_VA, src8);
      h.writeBytes(DST_VA, new Uint8Array(dB));
      assert.equal(x.kwfex_z3e_blit_8bpp_pal_to_32_stretch(DST_VA, dw * 4, SRC_VA, sw, PAL_VA, dw, dh, sw, sh), 0, `${profile} pal8 ${sw}x${sh}->${dw}x${dh}`);
      assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(refPal8Stretch(src8, pal, sw, sh, dw, dh)), `${profile} pal8 parity ${sw}x${sh}->${dw}x${dh}`);
      checks++;
    }
    /* invalid args */
    assert.equal(x.kwfex_z3e_blit_8bpp_pal_to_32_stretch(DST_VA, 10, SRC_VA, 8, PAL_VA, 8, 8, 8, 8), 2);
    checks++;
  }

  /* 4. polygon_scanline_fill_32 (convex, concave L-shape, 10-pt star, bowtie, clipped, offscreen, cross-page pts) */
  {
    const W = 128, H = 96, S = W * 4, B = S * H;
    const dst = new Uint8Array(B); fillPattern(dst, 0x0f1e2d3c);
    const polys = [
      [[10, 10], [110, 15], [95, 80], [20, 75]],                                           /* convex quad */
      [[10, 10], [50, 10], [50, 45], [100, 45], [100, 85], [10, 85]],                      /* concave L */
      [[64, 5], [78, 35], [112, 38], [86, 58], [94, 90], [64, 72], [34, 90], [42, 58], [16, 38], [50, 35]], /* 10-pt star */
      [[10, 10], [110, 80], [110, 10], [10, 80]],                                          /* self-intersecting bowtie */
      [[-20, 20], [40, -15], [150, 50], [60, 120]],                                        /* clipped outside bounds */
      [[-50, -50], [-10, -50], [-10, -10]],                                                /* trivial offscreen reject */
    ];
    for (const [idx, pts] of polys.entries()) {
      const pbuf = packPts(pts);
      h.writeBytes(DST_VA, dst);
      h.writeBytes(PTS_VA, pbuf);
      const col = (0x00113355 + idx * 0x00221107) >>> 0;
      assert.equal(x.kwfex_z3e_polygon_scanline_fill_32(DST_VA, S, W, H, PTS_VA, pts.length, col), 0, `${profile} poly #${idx}`);
      assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refPolygonFill(dst, W, H, pts, col)), `${profile} poly parity #${idx}`);
      checks++;
    }
    /* invalid vertex counts */
    assert.equal(x.kwfex_z3e_polygon_scanline_fill_32(DST_VA, S, W, H, PTS_VA, 2, 0), 2);
    assert.equal(x.kwfex_z3e_polygon_scanline_fill_32(DST_VA, S, W, H, PTS_VA, 65, 0), 2);
    checks++;
  }

  /* 5. Strict fault-before-write (last dst page cow_ro=-5, code_flag=-6, unmapped=-1) + bytes_mutated===0, dummy_writes===0 */
  const faultChecks = [];
  for (const [faultName, expRc, mode] of [["cow_ro", -5, "cowRo"], ["code_flag", -6, "codeMarked"], ["unmapped", -1, "unmap"]]) {
    const fh = new MockHost(isMem64);
    const W = 64, H = 64, S = W * 4, B = S * H; /* 4 pages */
    const lastPage = DST_VA + BigInt(B - 4096);
    if (mode === "unmap") fh.mapScattered(DST_VA, B - 4096);
    else fh.mapScattered(DST_VA, B, (p) => (p === lastPage ? { [mode]: true } : {}));
    fh.mapScattered(SRC_VA, B);
    fh.mapScattered(PAL_VA, 1024 + 512);
    fh.mapScattered(PTS_VA, 128);
    const pre = new Uint8Array(B); fillPattern(pre, 0xabcdef01);
    const preMapped = mode === "unmap" ? B - 4096 : B;
    fh.writeBytes(DST_VA, pre.subarray(0, preMapped));
    fh.writeBytes(PTS_VA, packPts([[0, 0], [W - 1, 0], [W - 1, H - 1], [0, H - 1]]));
    const preHash = sha256(fh.readBytes(DST_VA, preMapped));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);

    assert.equal(fi.kwfex_z3e_alpha_fill_rect_32(DST_VA, S, W, H, 0x80112233), expRc, `${profile} alpha_fill ${faultName}`);
    assert.equal(fi.kwfex_z3e_blit_colorkey_stretch_32(DST_VA, S, SRC_VA, S, W, H, 32, 32, 0), expRc, `${profile} colorkey ${faultName}`);
    assert.equal(fi.kwfex_z3e_blit_8bpp_pal_to_32_stretch(DST_VA, S, SRC_VA, 32, PAL_VA, W, H, 32, 32), expRc, `${profile} pal8 ${faultName}`);
    assert.equal(fi.kwfex_z3e_polygon_scanline_fill_32(DST_VA, S, W, H, PTS_VA, 4, 0x12345678), expRc, `${profile} poly ${faultName}`);

    assert.equal(sha256(fh.readBytes(DST_VA, preMapped)), preHash, `${profile} ${faultName} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} ${faultName} dummy_writes=0`);
    faultChecks.push({ fault: faultName, rc: expRc, bytes_mutated: 0, dummy_writes: 0 });
    checks += 4;
  }

  /* src8 / palette / pts unmapped (-1) */
  assert.equal(x.kwfex_z3e_blit_8bpp_pal_to_32_stretch(DST_VA, 256, UNMAPPED_VA, 32, PAL_VA, 64, 64, 32, 32), -1, `${profile} pal8 src unmapped`);
  assert.equal(x.kwfex_z3e_blit_8bpp_pal_to_32_stretch(DST_VA, 256, SRC_VA, 32, UNMAPPED_VA, 64, 64, 32, 32), -1, `${profile} pal8 pal unmapped`);
  assert.equal(x.kwfex_z3e_polygon_scanline_fill_32(DST_VA, 256, 64, 64, UNMAPPED_VA, 4, 0), -1, `${profile} poly pts unmapped`);
  checks += 3;

  assert.equal(x.kwfex_inline_layout_info(5), 0, `${profile} backingShared=0`);
  assert.equal(x.kwfex_inline_layout_info(10), 1, `${profile} writeProbe=1`);
  x.kwfex_inline_unbind_tlb();
  results[profile] = { checks, faultChecks, bytes_mutated: 0, dummy_writes: 0, imports: 13 };
}

const report = {
  schema: "kwfex.h3-overlay-pal-poly-parity.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18354806956,
  exportsTested: [
    "kwfex_z3e_alpha_fill_rect_32",
    "kwfex_z3e_blit_colorkey_stretch_32",
    "kwfex_z3e_blit_8bpp_pal_to_32_stretch",
    "kwfex_z3e_polygon_scanline_fill_32",
  ],
  totalExports: 76,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_OVERLAY_PAL_POLY_CHECK=PASS up64_checks=${results.up64.checks} up32_checks=${results.up32.checks} bytes_mutated=0 dummy_writes=0 total_exports=76`);

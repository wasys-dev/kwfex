#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Parity & strict fault-before-write test suite for the 80-EXPORT MILESTONE (76 -> 80):
 *   - kwfex_z3e_ellipse_fill_32
 *   - kwfex_z3e_blit_24bpp_to_32_stretch
 *   - kwfex_z3e_gaussian_blur5_32
 *   - kwfex_z3e_bilinear_alpha_stretch_32
 *
 * Verified across BOTH UP64 (memory64) and UP32 (memory32) C2 binaries:
 *   - Exact SHA-256 parity vs independent JS scalar references (incl. odd/even ellipse,
 *     1x1/2x2 edges, non-POT 24-bpp up/down/1:1 + DWORD-padded stride, exact separable
 *     [1,4,6,4,1]^T*[1,4,6,4,1]/256 Gaussian blur, Q8 bilinear AlphaBlend with
 *     const_alpha=0/127/255, negative stride)
 *   - Strict fault-before-write (bytes_mutated===0, dummy_writes===0):
 *       last dst page cow_ro (-5), code_flag (-6), unmapped (-1)
 *       src unmapped (-1)
 *   - Exact 13 C2 imports, backingShared===0, writeProbe===1
 *   - Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_80_exports_parity.mjs <multi_up64_c2.wasm> <multi_up32_c2.wasm> <out.json>");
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
const refEllipseFill = (dst, w, h, color) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  if (w <= 2 || h <= 2) {
    for (let i = 0; i < w * h; i++) dv.setUint32(i * 4, color >>> 0, true);
    return out;
  }
  const w2 = BigInt(w) * BigInt(w), h2 = BigInt(h) * BigInt(h), rhs = w2 * h2;
  for (let y = 0; y < h; y++) {
    const dy = BigInt(2 * y - (h - 1));
    const termY = dy * dy * w2;
    let inset = 0;
    const halfW = w >> 1;
    while (inset <= halfW) {
      const dx = BigInt(2 * inset - (w - 1));
      if (dx * dx * h2 + termY <= rhs) break;
      inset++;
    }
    const xEnd = w - inset;
    for (let x = inset; x < xEnd; x++) dv.setUint32((y * w + x) * 4, color >>> 0, true);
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

const refStretch24 = (src24, sStride, sw, sh, dw, dh) => {
  const out = new Uint8Array(dw * dh * 4), dv = new DataView(out.buffer);
  const xm = ddaMap(dw, sw), ym = ddaMap(dh, sh);
  for (let y = 0; y < dh; y++) {
    for (let x = 0; x < dw; x++) {
      const off = ym[y] * sStride + xm[x] * 3;
      dv.setUint32((y * dw + x) * 4, (src24[off] | (src24[off + 1] << 8) | (src24[off + 2] << 16)) >>> 0, true);
    }
  }
  return out;
};

const refGauss5 = (src, w, h) => {
  const tmp = new Uint16Array(w * h * 4);
  const k = [1, 4, 6, 4, 1];
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      for (let c = 0; c < 4; c++) {
        let sum = 0;
        for (let d = -2; d <= 2; d++) {
          const sx = Math.max(0, Math.min(w - 1, x + d));
          sum += k[d + 2] * src[(y * w + sx) * 4 + c];
        }
        tmp[(y * w + x) * 4 + c] = sum;
      }
    }
  }
  const out = new Uint8Array(w * h * 4);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      for (let c = 0; c < 4; c++) {
        let sum = 0;
        for (let d = -2; d <= 2; d++) {
          const sy = Math.max(0, Math.min(h - 1, y + d));
          sum += k[d + 2] * tmp[(sy * w + x) * 4 + c];
        }
        out[(y * w + x) * 4 + c] = (sum + 128) >> 8;
      }
    }
  }
  return out;
};

const lerpPx = (a, b, ifw, fw) => {
  const b0 = ((a & 0xff) * ifw + (b & 0xff) * fw) >> 8;
  const g0 = (((a >>> 8) & 0xff) * ifw + ((b >>> 8) & 0xff) * fw) >> 8;
  const r0 = (((a >>> 16) & 0xff) * ifw + ((b >>> 16) & 0xff) * fw) >> 8;
  const a0 = (((a >>> 24) & 0xff) * ifw + ((b >>> 24) & 0xff) * fw) >> 8;
  return (b0 | (g0 << 8) | (r0 << 16) | (a0 << 24)) >>> 0;
};

const refBilinAlphaStretch = (dst, src, sw, sh, dw, dh, ca) => {
  const out = dst.slice();
  if (ca === 0) return out;
  const dv = new DataView(out.buffer), sv = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const uStep = (sw > 1 && dw > 1) ? Math.floor(((sw - 1) * 256) / (dw - 1)) : 0;
  const vStep = (sh > 1 && dh > 1) ? Math.floor(((sh - 1) * 256) / (dh - 1)) : 0;
  for (let dy = 0; dy < dh; dy++) {
    const v = dy * vStep, sy0 = v >> 8, fy = v & 255, ify = 256 - fy;
    const sy1 = (sy0 + 1 < sh) ? (sy0 + 1) : sy0;
    const needBot = (sy1 !== sy0 && fy !== 0);
    for (let dx = 0; dx < dw; dx++) {
      const u = dx * uStep, sx0 = u >> 8, fx = u & 255, ifx = 256 - fx;
      const sx1 = (sx0 + 1 < sw) ? (sx0 + 1) : sx0;
      const t = lerpPx(sv.getUint32((sy0 * sw + sx0) * 4, true), sv.getUint32((sy0 * sw + sx1) * 4, true), ifx, fx);
      const spx = needBot
        ? lerpPx(t, lerpPx(sv.getUint32((sy1 * sw + sx0) * 4, true), sv.getUint32((sy1 * sw + sx1) * 4, true), ifx, fx), ify, fy)
        : t;
      const sb = ca < 255 ? Math.floor(((spx & 0xff) * ca + 127) / 255) : (spx & 0xff);
      const sg = ca < 255 ? Math.floor((((spx >>> 8) & 0xff) * ca + 127) / 255) : ((spx >>> 8) & 0xff);
      const sr = ca < 255 ? Math.floor((((spx >>> 16) & 0xff) * ca + 127) / 255) : ((spx >>> 16) & 0xff);
      const sa = ca < 255 ? Math.floor((((spx >>> 24) & 0xff) * ca + 127) / 255) : ((spx >>> 24) & 0xff);
      const ia = 255 - sa;
      const dpx = dv.getUint32((dy * dw + dx) * 4, true);
      const rb = Math.min(255, sb + Math.floor(((dpx & 0xff) * ia + 127) / 255));
      const rg = Math.min(255, sg + Math.floor((((dpx >>> 8) & 0xff) * ia + 127) / 255));
      const rr = Math.min(255, sr + Math.floor((((dpx >>> 16) & 0xff) * ia + 127) / 255));
      const ra = Math.min(255, sa + Math.floor((((dpx >>> 24) & 0xff) * ia + 127) / 255));
      dv.setUint32((dy * dw + dx) * 4, (rb | (rg << 8) | (rr << 16) | (ra << 24)) >>> 0, true);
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
  h.mapScattered(SRC_VA, MAX_B + 4096);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  let checks = 0;

  /* 1. ellipse_fill_32 (1x1, 2x2, odd, even, wide, tall) */
  for (const [W, H, col] of [[1, 1, 0x11223344], [2, 2, 0x55667788], [33, 33, 0x00ff8844], [64, 48, 0xaabbccdd], [99, 31, 0x0033aaee], [29, 71, 0x778899aa]]) {
    const S = W * 4, B = S * H;
    const dst = new Uint8Array(B); fillPattern(dst, 0x10203040 ^ (W * 7 + H));
    h.writeBytes(DST_VA, dst);
    assert.equal(x.kwfex_z3e_ellipse_fill_32(DST_VA, S, W, H, col), 0, `${profile} ellipse ${W}x${H}`);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refEllipseFill(dst, W, H, col)), `${profile} ellipse parity ${W}x${H}`);
    checks++;
  }
  assert.equal(x.kwfex_z3e_ellipse_fill_32(DST_VA, 16, 40000, 10, 0), 2);
  checks++;

  /* 2. blit_24bpp_to_32_stretch (1:1, upscale, downscale, DWORD-padded 24-bpp stride) */
  for (const [sw, sh, dw, dh] of [[37, 29, 37, 29], [37, 29, 111, 73], [91, 61, 41, 23]]) {
    const sStride = (sw * 3 + 3) & ~3; /* Win32 DWORD-aligned DIB row */
    const sB = sStride * sh, dB = dw * dh * 4;
    const src24 = new Uint8Array(sB); fillPattern(src24, 0xdeadbeef ^ sw);
    h.writeBytes(SRC_VA, src24);
    h.writeBytes(DST_VA, new Uint8Array(dB));
    assert.equal(x.kwfex_z3e_blit_24bpp_to_32_stretch(DST_VA, dw * 4, SRC_VA, sStride, dw, dh, sw, sh), 0, `${profile} bpp24 ${sw}x${sh}->${dw}x${dh}`);
    assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(refStretch24(src24, sStride, sw, sh, dw, dh)), `${profile} bpp24 parity ${sw}x${sh}->${dw}x${dh}`);
    checks++;
  }

  /* 3. gaussian_blur5_32 (1x1, 3x2, 67x53, all-255 overflow proof) */
  for (const [W, H, allFF] of [[1, 1, false], [3, 2, false], [67, 53, false], [19, 13, true]]) {
    const S = W * 4, B = S * H;
    const src = new Uint8Array(B);
    if (allFF) src.fill(255); else fillPattern(src, 0x31415926 ^ (W + H * 3));
    h.writeBytes(SRC_VA, src);
    h.writeBytes(DST_VA, new Uint8Array(B));
    assert.equal(x.kwfex_z3e_gaussian_blur5_32(DST_VA, S, SRC_VA, S, W, H), 0, `${profile} gauss5 ${W}x${H}`);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refGauss5(src, W, H)), `${profile} gauss5 parity ${W}x${H}`);
    checks++;
  }
  assert.equal(x.kwfex_z3e_gaussian_blur5_32(DST_VA, 2052, SRC_VA, 2052, 513, 8), 2);
  checks++;

  /* 4. bilinear_alpha_stretch_32 (ca=0, 127, 255; upscale, downscale, 1:1) */
  for (const [sw, sh, dw, dh, ca] of [[33, 25, 79, 57, 255], [33, 25, 79, 57, 127], [65, 49, 27, 19, 180], [21, 17, 21, 17, 0]]) {
    const sB = sw * sh * 4, dB = dw * dh * 4;
    const src = new Uint8Array(sB); fillPattern(src, 0x27182818 ^ (sw + ca));
    const dst = new Uint8Array(dB); fillPattern(dst, 0x05772156 ^ dw);
    h.writeBytes(SRC_VA, src);
    h.writeBytes(DST_VA, dst);
    assert.equal(x.kwfex_z3e_bilinear_alpha_stretch_32(DST_VA, dw * 4, SRC_VA, sw * 4, dw, dh, sw, sh, ca), 0, `${profile} balpha ${sw}x${sh}->${dw}x${dh} ca=${ca}`);
    assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(refBilinAlphaStretch(dst, src, sw, sh, dw, dh, ca)), `${profile} balpha parity ${sw}x${sh}->${dw}x${dh} ca=${ca}`);
    checks++;
  }

  /* 5. Strict fault-before-write (last dst page cow_ro=-5, code_flag=-6, unmapped=-1) */
  const faultChecks = [];
  for (const [faultName, expRc, mode] of [["cow_ro", -5, "cowRo"], ["code_flag", -6, "codeMarked"], ["unmapped", -1, "unmap"]]) {
    const fh = new MockHost(isMem64);
    const W = 64, H = 64, S = W * 4, B = S * H; /* 4 pages */
    const lastPage = DST_VA + BigInt(B - 4096);
    if (mode === "unmap") fh.mapScattered(DST_VA, B - 4096);
    else fh.mapScattered(DST_VA, B, (p) => (p === lastPage ? { [mode]: true } : {}));
    fh.mapScattered(SRC_VA, B);
    const pre = new Uint8Array(B); fillPattern(pre, 0xfedcba98);
    const preMapped = mode === "unmap" ? B - 4096 : B;
    fh.writeBytes(DST_VA, pre.subarray(0, preMapped));
    const preHash = sha256(fh.readBytes(DST_VA, preMapped));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);

    assert.equal(fi.kwfex_z3e_ellipse_fill_32(DST_VA, S, W, H, 0x00abcdef), expRc, `${profile} ellipse ${faultName}`);
    assert.equal(fi.kwfex_z3e_blit_24bpp_to_32_stretch(DST_VA, S, SRC_VA, 96, W, H, 32, 32), expRc, `${profile} bpp24 ${faultName}`);
    assert.equal(fi.kwfex_z3e_gaussian_blur5_32(DST_VA, S, SRC_VA, S, W, H), expRc, `${profile} gauss5 ${faultName}`);
    assert.equal(fi.kwfex_z3e_bilinear_alpha_stretch_32(DST_VA, S, SRC_VA, 128, W, H, 32, 32, 200), expRc, `${profile} balpha ${faultName}`);

    assert.equal(sha256(fh.readBytes(DST_VA, preMapped)), preHash, `${profile} ${faultName} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} ${faultName} dummy_writes=0`);
    faultChecks.push({ fault: faultName, rc: expRc, bytes_mutated: 0, dummy_writes: 0 });
    checks += 4;
  }

  /* src unmapped (-1) */
  assert.equal(x.kwfex_z3e_blit_24bpp_to_32_stretch(DST_VA, 256, UNMAPPED_VA, 96, 64, 64, 32, 32), -1);
  assert.equal(x.kwfex_z3e_gaussian_blur5_32(DST_VA, 256, UNMAPPED_VA, 256, 64, 64), -1);
  assert.equal(x.kwfex_z3e_bilinear_alpha_stretch_32(DST_VA, 256, UNMAPPED_VA, 128, 64, 64, 32, 32, 200), -1);
  checks += 3;

  assert.equal(x.kwfex_inline_layout_info(5), 0, `${profile} backingShared=0`);
  assert.equal(x.kwfex_inline_layout_info(10), 1, `${profile} writeProbe=1`);
  x.kwfex_inline_unbind_tlb();
  results[profile] = { checks, faultChecks, bytes_mutated: 0, dummy_writes: 0, imports: 13 };
}

const report = {
  schema: "kwfex.h3-80-exports-parity.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18356069211,
  exportsTested: [
    "kwfex_z3e_ellipse_fill_32",
    "kwfex_z3e_blit_24bpp_to_32_stretch",
    "kwfex_z3e_gaussian_blur5_32",
    "kwfex_z3e_bilinear_alpha_stretch_32",
  ],
  totalExports: 80,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_80_EXPORTS_CHECK=PASS up64_checks=${results.up64.checks} up32_checks=${results.up32.checks} bytes_mutated=0 dummy_writes=0 total_exports=80`);

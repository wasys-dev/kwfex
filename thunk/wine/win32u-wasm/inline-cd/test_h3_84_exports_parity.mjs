#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Parity & strict fault-before-write test suite for the 84-EXPORT MILESTONE (80 -> 84):
 *   - kwfex_z3e_blit_16bpp_555_to_32_stretch
 *   - kwfex_z3e_blit_32_to_24bpp_convert
 *   - kwfex_z3e_radial_gradient_32
 *   - kwfex_z3e_poly_bezier_stroke_32
 *
 * Verified across BOTH UP64 (memory64) and UP32 (memory32) C2 binaries:
 *   - Exact SHA-256 parity vs independent JS scalar references (incl. non-POT RGB555
 *     up/down/1:1, DWORD-padded 24-bpp output stride, radial gradients w/ off-center
 *     & clamped origins, cubic Bezier S-curve/loop/clipped/offscreen)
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
  throw new Error("usage: test_h3_84_exports_parity.mjs <multi_up64_c2.wasm> <multi_up32_c2.wasm> <out.json>");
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
const expand555 = (v) => {
  const r5 = (v >>> 10) & 0x1f, g5 = (v >>> 5) & 0x1f, b5 = v & 0x1f;
  return ((((r5 << 3) | (r5 >>> 2)) << 16) | (((g5 << 3) | (g5 >>> 2)) << 8) | ((b5 << 3) | (b5 >>> 2))) >>> 0;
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

const refStretch555 = (s16Buf, sw, sh, dw, dh) => {
  const sv = new DataView(s16Buf.buffer, s16Buf.byteOffset, s16Buf.byteLength);
  const out = new Uint8Array(dw * dh * 4), dv = new DataView(out.buffer);
  const xm = ddaMap(dw, sw), ym = ddaMap(dh, sh);
  for (let y = 0; y < dh; y++) {
    for (let x = 0; x < dw; x++) {
      dv.setUint32((y * dw + x) * 4, expand555(sv.getUint16((ym[y] * sw + xm[x]) * 2, true)), true);
    }
  }
  return out;
};

const ref32To24 = (src32, sStride, dstInit, dStride, w, h) => {
  const out = dstInit.slice();
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const si = y * sStride + x * 4;
      const di = y * dStride + x * 3;
      out[di] = src32[si];
      out[di + 1] = src32[si + 1];
      out[di + 2] = src32[si + 2];
    }
  }
  return out;
};

const isqrtBig = (n) => {
  if (n < 2n) return n;
  let bit = 1n << 62n;
  while (bit > n) bit >>= 2n;
  let res = 0n;
  while (bit !== 0n) {
    if (n >= res + bit) { n -= res + bit; res = (res >> 1n) + bit; }
    else res >>= 1n;
    bit >>= 2n;
  }
  return res;
};

const refRadialGrad = (w, h, cx, cy, radius, inner, outer) => {
  const out = new Uint8Array(w * h * 4), dv = new DataView(out.buffer);
  const r = BigInt(radius), r2 = r * r;
  const ib = inner & 0xff, ig = (inner >>> 8) & 0xff, ir = (inner >>> 16) & 0xff, ia = (inner >>> 24) & 0xff;
  const ob = outer & 0xff, og = (outer >>> 8) & 0xff, or_ = (outer >>> 16) & 0xff, oa = (outer >>> 24) & 0xff;
  for (let y = 0; y < h; y++) {
    const dy = BigInt(y - cy), dy2 = dy * dy;
    for (let x = 0; x < w; x++) {
      const dx = BigInt(x - cx), dx2 = dx * dx;
      const d2 = dx2 + dy2;
      let px;
      if (d2 >= r2) px = outer >>> 0;
      else if (d2 === 0n) px = inner >>> 0;
      else {
        let t = Number(isqrtBig(d2 << 16n) / r);
        if (t > 256) t = 256;
        const it = 256 - t;
        const b = (ib * it + ob * t) >> 8;
        const g = (ig * it + og * t) >> 8;
        const rc = (ir * it + or_ * t) >> 8;
        const a = (ia * it + oa * t) >> 8;
        px = (b | (g << 8) | (rc << 16) | (a << 24)) >>> 0;
      }
      dv.setUint32((y * w + x) * 4, px, true);
    }
  }
  return out;
};

const refLine = (out, w, h, x0, y0, x1, y1, color) => {
  const dv = new DataView(out.buffer);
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
};

const refBezier = (dst, w, h, x0, y0, x1, y1, x2, y2, x3, y3, color) => {
  const out = dst.slice();
  const px = [], py = [];
  for (let i = 0; i <= 32; i++) {
    const t = BigInt(i), u = BigInt(32 - i);
    const w0 = u * u * u, w1 = 3n * u * u * t, w2 = 3n * u * t * t, w3 = t * t * t;
    const nx = w0 * BigInt(x0) + w1 * BigInt(x1) + w2 * BigInt(x2) + w3 * BigInt(x3);
    const ny = w0 * BigInt(y0) + w1 * BigInt(y1) + w2 * BigInt(y2) + w3 * BigInt(y3);
    px.push(Number((nx + (nx >= 0n ? 16384n : -16384n)) / 32768n));
    py.push(Number((ny + (ny >= 0n ? 16384n : -16384n)) / 32768n));
  }
  for (let i = 0; i < 32; i++) refLine(out, w, h, px[i], py[i], px[i + 1], py[i + 1], color);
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

  /* 1. blit_16bpp_555_to_32_stretch (1:1, upscale, downscale) */
  for (const [sw, sh, dw, dh] of [[37, 29, 37, 29], [37, 29, 113, 71], [91, 63, 41, 25]]) {
    const sB = sw * sh * 2, dB = dw * dh * 4;
    const s16 = new Uint8Array(sB); fillPattern(s16, 0xabcdef12 ^ sw);
    h.writeBytes(SRC_VA, s16);
    h.writeBytes(DST_VA, new Uint8Array(dB));
    assert.equal(x.kwfex_z3e_blit_16bpp_555_to_32_stretch(DST_VA, dw * 4, SRC_VA, sw * 2, dw, dh, sw, sh), 0, `${profile} 555 ${sw}x${sh}->${dw}x${dh}`);
    assert.equal(sha256(h.readBytes(DST_VA, dB)), sha256(refStretch555(s16, sw, sh, dw, dh)), `${profile} 555 parity ${sw}x${sh}->${dw}x${dh}`);
    checks++;
  }

  /* 2. blit_32_to_24bpp_convert (tight + DWORD-padded dst stride) */
  for (const [W, H, pad] of [[33, 27, false], [41, 31, true], [7, 5, true]]) {
    const dStride = pad ? ((W * 3 + 3) & ~3) : (W * 3);
    const sStride = W * 4;
    const src = new Uint8Array(sStride * H); fillPattern(src, 0x42424242 ^ W);
    const dstInit = new Uint8Array(dStride * H); dstInit.fill(0xaa);
    h.writeBytes(SRC_VA, src);
    h.writeBytes(DST_VA, dstInit);
    assert.equal(x.kwfex_z3e_blit_32_to_24bpp_convert(DST_VA, dStride, SRC_VA, sStride, W, H), 0, `${profile} 32->24 ${W}x${H}`);
    assert.equal(sha256(h.readBytes(DST_VA, dStride * H)), sha256(ref32To24(src, sStride, dstInit, dStride, W, H)), `${profile} 32->24 parity ${W}x${H}`);
    checks++;
  }

  /* 3. radial_gradient_32 (centered, off-center, clipped outside origin) */
  for (const [W, H, cx, cy, r, c0, c1] of [
    [65, 65, 32, 32, 30, 0xffffffff, 0x00112233],
    [79, 53, 20, 40, 45, 0xff00ff88, 0x80220044],
    [40, 32, -10, -5, 60, 0x12345678, 0xfedcba98],
  ]) {
    const S = W * 4, B = S * H;
    h.writeBytes(DST_VA, new Uint8Array(B));
    assert.equal(x.kwfex_z3e_radial_gradient_32(DST_VA, S, W, H, cx, cy, r, c0, c1), 0, `${profile} radial ${W}x${H}`);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refRadialGrad(W, H, cx, cy, r, c0, c1)), `${profile} radial parity ${W}x${H}`);
    checks++;
  }
  assert.equal(x.kwfex_z3e_radial_gradient_32(DST_VA, 256, 64, 64, 32, 32, 0, 0, 0), 2);
  checks++;

  /* 4. poly_bezier_stroke_32 (S-curve, loop, clipped, offscreen reject) */
  {
    const W = 128, H = 96, S = W * 4, B = S * H;
    const dst = new Uint8Array(B); fillPattern(dst, 0x01020304);
    for (const [p, col] of [
      [[10, 80, 40, 5, 85, 90, 118, 15], 0x00ff4422],    /* S-curve */
      [[20, 50, 110, 10, 10, 10, 100, 50], 0x0022ff88],  /* self-loop */
      [[-20, 10, 40, -25, 90, 120, 145, 70], 0xaabbccdd], /* clipped */
      [[-50, -50, -40, -40, -30, -30, -20, -20], 0xdeadbeef], /* offscreen */
    ]) {
      h.writeBytes(DST_VA, dst);
      assert.equal(x.kwfex_z3e_poly_bezier_stroke_32(DST_VA, S, W, H, ...p, col), 0, `${profile} bezier`);
      assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refBezier(dst, W, H, ...p, col)), `${profile} bezier parity`);
      checks++;
    }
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
    const pre = new Uint8Array(B); fillPattern(pre, 0x13572468);
    const preMapped = mode === "unmap" ? B - 4096 : B;
    fh.writeBytes(DST_VA, pre.subarray(0, preMapped));
    const preHash = sha256(fh.readBytes(DST_VA, preMapped));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);

    assert.equal(fi.kwfex_z3e_blit_16bpp_555_to_32_stretch(DST_VA, S, SRC_VA, 64, W, H, 32, 32), expRc, `${profile} 555 ${faultName}`);
    assert.equal(fi.kwfex_z3e_blit_32_to_24bpp_convert(DST_VA, 256, SRC_VA, 256, 64, 64), expRc, `${profile} 32->24 ${faultName}`);
    assert.equal(fi.kwfex_z3e_radial_gradient_32(DST_VA, S, W, H, 32, 32, 30, 0xffffffff, 0), expRc, `${profile} radial ${faultName}`);
    assert.equal(fi.kwfex_z3e_poly_bezier_stroke_32(DST_VA, S, W, H, 0, 0, 63, 0, 0, 63, 63, 63, 0x00ff0000), expRc, `${profile} bezier ${faultName}`);

    assert.equal(sha256(fh.readBytes(DST_VA, preMapped)), preHash, `${profile} ${faultName} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} ${faultName} dummy_writes=0`);
    faultChecks.push({ fault: faultName, rc: expRc, bytes_mutated: 0, dummy_writes: 0 });
    checks += 4;
  }

  /* src unmapped (-1) */
  assert.equal(x.kwfex_z3e_blit_16bpp_555_to_32_stretch(DST_VA, 256, UNMAPPED_VA, 64, 64, 64, 32, 32), -1);
  assert.equal(x.kwfex_z3e_blit_32_to_24bpp_convert(DST_VA, 192, UNMAPPED_VA, 256, 64, 64), -1);
  checks += 2;

  assert.equal(x.kwfex_inline_layout_info(5), 0, `${profile} backingShared=0`);
  assert.equal(x.kwfex_inline_layout_info(10), 1, `${profile} writeProbe=1`);
  x.kwfex_inline_unbind_tlb();
  results[profile] = { checks, faultChecks, bytes_mutated: 0, dummy_writes: 0, imports: 13 };
}

const report = {
  schema: "kwfex.h3-84-exports-parity.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18358766777,
  exportsTested: [
    "kwfex_z3e_blit_16bpp_555_to_32_stretch",
    "kwfex_z3e_blit_32_to_24bpp_convert",
    "kwfex_z3e_radial_gradient_32",
    "kwfex_z3e_poly_bezier_stroke_32",
  ],
  totalExports: 84,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_84_EXPORTS_CHECK=PASS up64_checks=${results.up64.checks} up32_checks=${results.up32.checks} bytes_mutated=0 dummy_writes=0 total_exports=84`);

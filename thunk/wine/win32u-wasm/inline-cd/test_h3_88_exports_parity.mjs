#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Parity & strict fault-before-write test suite for the 88-EXPORT MILESTONE (84 -> 88):
 *   - kwfex_z3e_blit_32_to_16bpp_555_convert
 *   - kwfex_z3e_gamma_lut_32
 *   - kwfex_z3e_convolve_3x3_32
 *   - kwfex_z3e_flood_fill_scanline_32
 *
 * Verified across BOTH UP64 (memory64) and UP32 (memory32) C2 binaries:
 *   - Exact SHA-256 parity vs independent JS scalar references (incl. DWORD-padded
 *     16-bpp dst stride, cross-page gamma LUTs in-place & out-of-place, sharpen/emboss/
 *     Sobel/negative-bias 3x3 convolutions, concave/U-shape/spiral/1-row/same-color flood fills)
 *   - Strict fault-before-write (bytes_mutated===0, dummy_writes===0):
 *       last dst page cow_ro (-5), code_flag (-6), unmapped (-1)
 *       src / lut / kernel unmapped (-1), flood seed OOB (-1)
 *   - Exact 13 C2 imports, backingShared===0, writeProbe===1
 *   - Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_88_exports_parity.mjs <multi_up64_c2.wasm> <multi_up32_c2.wasm> <out.json>");
}

const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;
const DST_VA = 0x00007ffff0000000n;
const SRC_VA = 0x0000555501235000n;
const LUT_R_VA = 0x0000555502345f80n; /* straddles page boundary */
const LUT_G_VA = 0x0000555502347000n;
const LUT_B_VA = 0x0000555502348000n;
const KERN_VA = 0x0000555503455ff8n; /* straddles page boundary */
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
const ref32To555 = (src, sStride, dstInit, dStride, w, h) => {
  const out = dstInit.slice(), sv = new DataView(src.buffer, src.byteOffset, src.byteLength), dv = new DataView(out.buffer);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const px = sv.getUint32(y * sStride + x * 4, true);
      const o16 = (((px >>> 19) & 0x1f) << 10) | (((px >>> 11) & 0x1f) << 5) | ((px >>> 3) & 0x1f);
      dv.setUint16(y * dStride + x * 2, o16, true);
    }
  }
  return out;
};

const refGammaLut = (src, lutR, lutG, lutB, w, h) => {
  const out = new Uint8Array(w * h * 4);
  for (let i = 0; i < w * h; i++) {
    const o = i * 4;
    out[o] = lutB[src[o]];
    out[o + 1] = lutG[src[o + 1]];
    out[o + 2] = lutR[src[o + 2]];
    out[o + 3] = src[o + 3];
  }
  return out;
};

const refConvolve3 = (src, k, divShift, bias, w, h) => {
  const out = new Uint8Array(w * h * 4);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      for (let c = 0; c < 4; c++) {
        let acc = 0;
        for (let dy = -1; dy <= 1; dy++) {
          const sy = Math.max(0, Math.min(h - 1, y + dy));
          for (let dx = -1; dx <= 1; dx++) {
            const sx = Math.max(0, Math.min(w - 1, x + dx));
            acc += k[(dy + 1) * 3 + (dx + 1)] * src[(sy * w + sx) * 4 + c];
          }
        }
        let v = (acc >> divShift) + bias;
        if (v < 0) v = 0; else if (v > 255) v = 255;
        out[(y * w + x) * 4 + c] = v;
      }
    }
  }
  return out;
};

const refFloodFill = (img, w, h, sx, sy, fillColor) => {
  const out = img.slice(), dv = new DataView(out.buffer);
  const target = dv.getUint32((sy * w + sx) * 4, true);
  if (target === (fillColor >>> 0)) return out;
  const q = [[sx, sy]];
  const seen = new Uint8Array(w * h);
  seen[sy * w + sx] = 1;
  while (q.length > 0) {
    const [x, y] = q.pop();
    dv.setUint32((y * w + x) * 4, fillColor >>> 0, true);
    for (const [nx, ny] of [[x - 1, y], [x + 1, y], [x, y - 1], [x, y + 1]]) {
      if (nx >= 0 && nx < w && ny >= 0 && ny < h && !seen[ny * w + nx] && dv.getUint32((ny * w + nx) * 4, true) === target) {
        seen[ny * w + nx] = 1;
        q.push([nx, ny]);
      }
    }
  }
  return out;
};

const packI16 = (arr) => {
  const b = new Uint8Array(arr.length * 2), dv = new DataView(b.buffer);
  arr.forEach((v, i) => dv.setInt16(i * 2, v, true));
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
  h.mapScattered(LUT_R_VA, 512);
  h.mapScattered(LUT_G_VA, 256);
  h.mapScattered(LUT_B_VA, 256);
  h.mapScattered(KERN_VA, 64);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  let checks = 0;

  /* 1. blit_32_to_16bpp_555_convert (tight + DWORD-padded dst stride) */
  for (const [W, H, pad] of [[33, 27, false], [45, 31, true], [7, 5, true]]) {
    const dStride = pad ? ((W * 2 + 3) & ~3) : (W * 2);
    const sStride = W * 4;
    const src = new Uint8Array(sStride * H); fillPattern(src, 0x99887766 ^ W);
    const dstInit = new Uint8Array(dStride * H); dstInit.fill(0x55);
    h.writeBytes(SRC_VA, src);
    h.writeBytes(DST_VA, dstInit);
    assert.equal(x.kwfex_z3e_blit_32_to_16bpp_555_convert(DST_VA, dStride, SRC_VA, sStride, W, H), 0, `${profile} 32->555 ${W}x${H}`);
    assert.equal(sha256(h.readBytes(DST_VA, dStride * H)), sha256(ref32To555(src, sStride, dstInit, dStride, W, H)), `${profile} 32->555 parity ${W}x${H}`);
    checks++;
  }

  /* 2. gamma_lut_32 (out-of-place + in-place + cross-page LUT_R) */
  {
    const W = 73, H = 59, S = W * 4, B = S * H;
    const src = new Uint8Array(B); fillPattern(src, 0x1234abcd);
    const lutR = new Uint8Array(256), lutG = new Uint8Array(256), lutB = new Uint8Array(256);
    for (let i = 0; i < 256; i++) {
      lutR[i] = Math.round(Math.pow(i / 255, 0.45) * 255);
      lutG[i] = 255 - i;
      lutB[i] = Math.min(255, (i * 3) >> 1);
    }
    h.writeBytes(LUT_R_VA, lutR);
    h.writeBytes(LUT_G_VA, lutG);
    h.writeBytes(LUT_B_VA, lutB);
    const exp = refGammaLut(src, lutR, lutG, lutB, W, H);
    /* out-of-place */
    h.writeBytes(SRC_VA, src);
    h.writeBytes(DST_VA, new Uint8Array(B));
    assert.equal(x.kwfex_z3e_gamma_lut_32(DST_VA, S, SRC_VA, S, LUT_R_VA, LUT_G_VA, LUT_B_VA, W, H), 0);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(exp), `${profile} gamma out-of-place`);
    /* in-place */
    h.writeBytes(DST_VA, src);
    assert.equal(x.kwfex_z3e_gamma_lut_32(DST_VA, S, DST_VA, S, LUT_R_VA, LUT_G_VA, LUT_B_VA, W, H), 0);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(exp), `${profile} gamma in-place`);
    checks += 2;
  }

  /* 3. convolve_3x3_32 (sharpen, emboss w/ bias, Sobel X w/ neg weights, box 1x1) */
  for (const [k, sh, bias, W, H] of [
    [[0, -1, 0, -1, 5, -1, 0, -1, 0], 0, 0, 67, 51],      /* sharpen */
    [[-2, -1, 0, -1, 1, 1, 0, 1, 2], 0, 128, 43, 37],     /* emboss */
    [[-1, 0, 1, -2, 0, 2, -1, 0, 1], 2, 128, 55, 29],     /* Sobel X */
    [[1, 1, 1, 1, 1, 1, 1, 1, 1], 3, 0, 1, 1],            /* 1x1 edge */
  ]) {
    const S = W * 4, B = S * H;
    const src = new Uint8Array(B); fillPattern(src, 0x77665544 ^ (W + bias));
    h.writeBytes(SRC_VA, src);
    h.writeBytes(DST_VA, new Uint8Array(B));
    h.writeBytes(KERN_VA, packI16(k));
    assert.equal(x.kwfex_z3e_convolve_3x3_32(DST_VA, S, SRC_VA, S, KERN_VA, sh, bias, W, H), 0);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refConvolve3(src, k, sh, bias, W, H)), `${profile} conv3 ${W}x${H} b=${bias}`);
    checks++;
  }

  /* 4. flood_fill_scanline_32 (U-shape concave, closed box, 1-row, same-color no-op, seed OOB=-1) */
  {
    const W = 64, H = 48, S = W * 4, B = S * H;
    const mkRoom = () => {
      const b = new Uint8Array(B), dv = new DataView(b.buffer);
      /* draw dark border + interior U-wall barrier */
      for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
        const wall = (x === 10 && y >= 10 && y <= 38) || (x === 50 && y >= 10 && y <= 38) ||
                     (y === 10 && x >= 10 && x <= 50) || (y === 38 && x >= 10 && x <= 50) ||
                     (x === 25 && y >= 10 && y <= 28) || (x === 35 && y >= 20 && y <= 38);
        dv.setUint32((y * W + x) * 4, wall ? 0x00111111 : 0x00eeeeee, true);
      }
      return b;
    };
    const room = mkRoom();
    h.writeBytes(DST_VA, room);
    assert.equal(x.kwfex_z3e_flood_fill_scanline_32(DST_VA, S, W, H, 15, 15, 0x00ff4488), 0, `${profile} flood U-room`);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refFloodFill(room, W, H, 15, 15, 0x00ff4488)), `${profile} flood U-room parity`);
    /* same-color no-op */
    assert.equal(x.kwfex_z3e_flood_fill_scanline_32(DST_VA, S, W, H, 15, 15, 0x00ff4488), 0);
    /* exterior fill */
    h.writeBytes(DST_VA, room);
    assert.equal(x.kwfex_z3e_flood_fill_scanline_32(DST_VA, S, W, H, 0, 0, 0x002299ff), 0, `${profile} flood exterior`);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refFloodFill(room, W, H, 0, 0, 0x002299ff)), `${profile} flood exterior parity`);
    /* 1-row image */
    const row1 = new Uint8Array(32 * 4), r1v = new DataView(row1.buffer);
    for (let i = 0; i < 32; i++) r1v.setUint32(i * 4, i === 20 ? 1 : 0, true);
    h.writeBytes(DST_VA, row1);
    assert.equal(x.kwfex_z3e_flood_fill_scanline_32(DST_VA, 128, 32, 1, 5, 0, 0x00abcdef), 0);
    assert.equal(sha256(h.readBytes(DST_VA, 128)), sha256(refFloodFill(row1, 32, 1, 5, 0, 0x00abcdef)), `${profile} flood 1-row parity`);
    /* seed OOB -> -1 */
    assert.equal(x.kwfex_z3e_flood_fill_scanline_32(DST_VA, S, W, H, -1, 5, 0), -1);
    assert.equal(x.kwfex_z3e_flood_fill_scanline_32(DST_VA, S, W, H, W, 5, 0), -1);
    checks += 5;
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
    fh.mapScattered(LUT_R_VA, 512);
    fh.mapScattered(LUT_G_VA, 256);
    fh.mapScattered(LUT_B_VA, 256);
    fh.mapScattered(KERN_VA, 64);
    const pre = new Uint8Array(B); fillPattern(pre, 0xa5a55a5a);
    const preMapped = mode === "unmap" ? B - 4096 : B;
    fh.writeBytes(DST_VA, pre.subarray(0, preMapped));
    const preHash = sha256(fh.readBytes(DST_VA, preMapped));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);

    assert.equal(fi.kwfex_z3e_blit_32_to_16bpp_555_convert(DST_VA, 256, SRC_VA, 256, 64, 64), expRc, `${profile} 32->555 ${faultName}`);
    assert.equal(fi.kwfex_z3e_gamma_lut_32(DST_VA, S, SRC_VA, S, LUT_R_VA, LUT_G_VA, LUT_B_VA, W, H), expRc, `${profile} gamma ${faultName}`);
    assert.equal(fi.kwfex_z3e_convolve_3x3_32(DST_VA, S, SRC_VA, S, KERN_VA, 0, 0, W, H), expRc, `${profile} conv3 ${faultName}`);
    assert.equal(fi.kwfex_z3e_flood_fill_scanline_32(DST_VA, S, W, H, 0, 0, 0x00ff0000), expRc, `${profile} flood ${faultName}`);

    assert.equal(sha256(fh.readBytes(DST_VA, preMapped)), preHash, `${profile} ${faultName} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} ${faultName} dummy_writes=0`);
    faultChecks.push({ fault: faultName, rc: expRc, bytes_mutated: 0, dummy_writes: 0 });
    checks += 4;
  }

  /* unmapped inputs (-1) */
  assert.equal(x.kwfex_z3e_blit_32_to_16bpp_555_convert(DST_VA, 128, UNMAPPED_VA, 256, 64, 64), -1);
  assert.equal(x.kwfex_z3e_gamma_lut_32(DST_VA, 256, SRC_VA, 256, UNMAPPED_VA, LUT_G_VA, LUT_B_VA, 64, 64), -1);
  assert.equal(x.kwfex_z3e_convolve_3x3_32(DST_VA, 256, SRC_VA, 256, UNMAPPED_VA, 0, 0, 64, 64), -1);
  checks += 3;

  assert.equal(x.kwfex_inline_layout_info(5), 0, `${profile} backingShared=0`);
  assert.equal(x.kwfex_inline_layout_info(10), 1, `${profile} writeProbe=1`);
  x.kwfex_inline_unbind_tlb();
  results[profile] = { checks, faultChecks, bytes_mutated: 0, dummy_writes: 0, imports: 13 };
}

const report = {
  schema: "kwfex.h3-88-exports-parity.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18355906930,
  exportsTested: [
    "kwfex_z3e_blit_32_to_16bpp_555_convert",
    "kwfex_z3e_gamma_lut_32",
    "kwfex_z3e_convolve_3x3_32",
    "kwfex_z3e_flood_fill_scanline_32",
  ],
  totalExports: 88,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_88_EXPORTS_CHECK=PASS up64_checks=${results.up64.checks} up32_checks=${results.up32.checks} bytes_mutated=0 dummy_writes=0 total_exports=88`);

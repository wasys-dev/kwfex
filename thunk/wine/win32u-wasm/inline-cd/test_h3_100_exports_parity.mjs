#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * CENTURY 100-EXPORT MILESTONE Parity & strict fault-before-write test suite (96 -> 100):
 *   - kwfex_z3e_triangle_fill_flat_32
 *   - kwfex_z3e_blit_bilinear_affine_32
 *   - kwfex_z3e_blend_additive_32
 *   - kwfex_z3e_blend_multiply_32
 *
 * Explicitly asserts exact 100 kwfex_z3e_* production exports on BOTH UP64 and UP32!
 * Verified across BOTH UP64 (memory64) and UP32 (memory32) C2 binaries:
 *   - Exact SHA-256 parity vs independent JS scalar references (incl. CW/CCW/degenerate/
 *     clipped/offscreen triangles, smooth bilinear affine rotation/scale/shear w/ skip &
 *     clamp, saturating additive alpha=0/128/255 in-place & out-of-place, multiply
 *     shadow/lightmap blend in-place & out-of-place)
 *   - Strict fault-before-write (bytes_mutated===0, dummy_writes===0):
 *       last dst page cow_ro (-5), code_flag (-6), unmapped (-1)
 *       unmapped src (-1)
 *   - Exact 13 C2 imports, backingShared===0, writeProbe===1
 *   - Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_100_exports_parity.mjs <multi_up64_c2.wasm> <multi_up32_c2.wasm> <out.json>");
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
const edge = (ax, ay, bx, by, px, py) => BigInt(bx - ax) * BigInt(py - ay) - BigInt(by - ay) * BigInt(px - ax);
const isTL = (ax, ay, bx, by) => {
  const dx = bx - ax, dy = by - ay;
  return dy < 0 || (dy === 0 && dx > 0);
};
const refTriFill = (dst, w, h, x0, y0, x1, y1, x2, y2, color) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  const area = edge(x0, y0, x1, y1, x2, y2);
  if (area === 0n) return out;
  if (area < 0n) { [x1, x2] = [x2, x1]; [y1, y2] = [y2, y1]; }
  const minX = Math.max(0, Math.min(x0, x1, x2)), maxX = Math.min(w - 1, Math.max(x0, x1, x2));
  const minY = Math.max(0, Math.min(y0, y1, y2)), maxY = Math.min(h - 1, Math.max(y0, y1, y2));
  const b0 = isTL(x0, y0, x1, y1) ? 0n : -1n;
  const b1 = isTL(x1, y1, x2, y2) ? 0n : -1n;
  const b2 = isTL(x2, y2, x0, y0) ? 0n : -1n;
  for (let y = minY; y <= maxY; y++) {
    for (let x = minX; x <= maxX; x++) {
      if (edge(x0, y0, x1, y1, x, y) + b0 >= 0n &&
          edge(x1, y1, x2, y2, x, y) + b1 >= 0n &&
          edge(x2, y2, x0, y0, x, y) + b2 >= 0n) {
        dv.setUint32((y * w + x) * 4, color >>> 0, true);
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

const refBilinAffine = (dst, src, dw, dh, sw, sh, u0, v0, dudx, dvdx, dudy, dvdy, oobMode) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  const sv = new DataView(src.buffer, src.byteOffset, src.byteLength);
  for (let y = 0; y < dh; y++) {
    for (let x = 0; x < dw; x++) {
      const u = BigInt(u0) + BigInt(x) * BigInt(dudx) + BigInt(y) * BigInt(dudy);
      const v = BigInt(v0) + BigInt(x) * BigInt(dvdx) + BigInt(y) * BigInt(dvdy);
      let sx0 = Number(u >> 16n), sy0 = Number(v >> 16n);
      const fx = Number((u >> 8n) & 255n), fy = Number((v >> 8n) & 255n);
      if (oobMode === 0) {
        if (sx0 < 0 || sx0 >= sw || sy0 < 0 || sy0 >= sh) continue;
      } else {
        if (sx0 < 0) sx0 = 0; else if (sx0 >= sw) sx0 = sw - 1;
        if (sy0 < 0) sy0 = 0; else if (sy0 >= sh) sy0 = sh - 1;
      }
      const sx1 = (sx0 + 1 < sw) ? (sx0 + 1) : sx0;
      const sy1 = (sy0 + 1 < sh) ? (sy0 + 1) : sy0;
      const top = lerpPx(sv.getUint32((sy0 * sw + sx0) * 4, true), sv.getUint32((sy0 * sw + sx1) * 4, true), 256 - fx, fx);
      const px = (sy1 !== sy0 && fy !== 0)
        ? lerpPx(top, lerpPx(sv.getUint32((sy1 * sw + sx0) * 4, true), sv.getUint32((sy1 * sw + sx1) * 4, true), 256 - fx, fx), 256 - fy, fy)
        : top;
      dv.setUint32((y * dw + x) * 4, px, true);
    }
  }
  return out;
};

const refAdditive = (dst, src, alpha) => {
  const out = dst.slice();
  if (alpha === 0) return out;
  for (let i = 0; i < out.length; i++) {
    const sc = src[i];
    out[i] = Math.min(255, dst[i] + (alpha === 255 ? sc : Math.floor((sc * alpha + 127) / 255)));
  }
  return out;
};

const refMultiply = (dst, src) => {
  const out = new Uint8Array(dst.length);
  for (let i = 0; i < out.length; i++) out[i] = Math.floor((dst[i] * src[i] + 127) / 255);
  return out;
};

const results = {};
for (const [profile, wasmPath, isMem64] of [["up64", up64Path, true], ["up32", up32Path, false]]) {
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  assert.equal(fnImports.length, 13, `${profile} exact 13 C2 imports`);
  const z3eExports = WebAssembly.Module.exports(mod).filter((e) => e.kind === "function" && e.name.startsWith("kwfex_z3e_"));
  assert.equal(z3eExports.length, 100, `${profile} exact CENTURY 100 kwfex_z3e_* exports`);

  const h = new MockHost(isMem64);
  const MAX_B = 256 * 256 * 4;
  h.mapScattered(DST_VA, MAX_B + 4096);
  h.mapScattered(SRC_VA, MAX_B + 4096);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  let checks = 0;

  /* 1. triangle_fill_flat_32 (CW, CCW, clipped, degenerate, offscreen) */
  {
    const W = 96, H = 72, S = W * 4, B = S * H;
    const dst = new Uint8Array(B); fillPattern(dst, 0x11223344);
    for (const [v, col] of [
      [[10, 8, 85, 16, 30, 65], 0x00ff6622],      /* CW */
      [[10, 8, 30, 65, 85, 16], 0x0022ff88],      /* CCW */
      [[-15, 20, 50, -12, 110, 60], 0xaabbccdd],  /* clipped */
      [[10, 10, 30, 30, 50, 50], 0xdeadbeef],     /* degenerate collinear */
      [[-40, -40, -10, -40, -10, -10], 0x123456], /* offscreen */
    ]) {
      h.writeBytes(DST_VA, dst);
      assert.equal(x.kwfex_z3e_triangle_fill_flat_32(DST_VA, S, W, H, ...v, col), 0);
      assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refTriFill(dst, W, H, ...v, col)), `${profile} tri ${v}`);
      checks++;
    }
  }

  /* 2. blit_bilinear_affine_32 (rotation+scale+shear, oob skip=0 & clamp=1) */
  {
    const SW = 32, SH = 32, DW = 64, DH = 48;
    const src = new Uint8Array(SW * SH * 4); fillPattern(src, 0xfeedface);
    const dst = new Uint8Array(DW * DH * 4); fillPattern(dst, 0x10203040);
    for (const [args, oob] of [
      [[(-6 << 16), (10 << 16), 46341, 46341, -46341, 46341], 0],
      [[(-6 << 16), (10 << 16), 46341, 46341, -46341, 46341], 1],
      [[0, 0, 32768, 8192, 4096, 49152], 0],
    ]) {
      h.writeBytes(SRC_VA, src);
      h.writeBytes(DST_VA, dst);
      assert.equal(x.kwfex_z3e_blit_bilinear_affine_32(DST_VA, DW * 4, SRC_VA, SW * 4, DW, DH, SW, SH, ...args, oob), 0);
      assert.equal(sha256(h.readBytes(DST_VA, DW * DH * 4)), sha256(refBilinAffine(dst, src, DW, DH, SW, SH, ...args, oob)), `${profile} baffine oob=${oob}`);
      checks++;
    }
  }

  /* 3. blend_additive_32 (alpha=0/128/255, out-of-place & in-place) */
  for (const [alpha, inPlace] of [[0, false], [128, false], [255, false], [180, true], [255, true]]) {
    const W = 71, H = 43, S = W * 4, B = S * H;
    const dst = new Uint8Array(B); fillPattern(dst, 0xaa55aa55 ^ alpha);
    const src = inPlace ? dst : new Uint8Array(B);
    if (!inPlace) fillPattern(src, 0x778899aa ^ alpha);
    const exp = refAdditive(dst, src, alpha);
    h.writeBytes(DST_VA, dst);
    if (!inPlace) h.writeBytes(SRC_VA, src);
    assert.equal(x.kwfex_z3e_blend_additive_32(DST_VA, S, inPlace ? DST_VA : SRC_VA, S, W, H, alpha), 0);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(exp), `${profile} add a=${alpha} ip=${inPlace}`);
    checks++;
  }

  /* 4. blend_multiply_32 (out-of-place & in-place) */
  for (const inPlace of [false, true]) {
    const W = 73, H = 41, S = W * 4, B = S * H;
    const dst = new Uint8Array(B); fillPattern(dst, 0x31415926 ^ (inPlace ? 1 : 0));
    const src = inPlace ? dst : new Uint8Array(B);
    if (!inPlace) fillPattern(src, 0x27182818);
    const exp = refMultiply(dst, src);
    h.writeBytes(DST_VA, dst);
    if (!inPlace) h.writeBytes(SRC_VA, src);
    assert.equal(x.kwfex_z3e_blend_multiply_32(DST_VA, S, inPlace ? DST_VA : SRC_VA, S, W, H), 0);
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(exp), `${profile} mul ip=${inPlace}`);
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
    const pre = new Uint8Array(B); fillPattern(pre, 0xdeadbeef);
    const preMapped = mode === "unmap" ? B - 4096 : B;
    fh.writeBytes(DST_VA, pre.subarray(0, preMapped));
    const preHash = sha256(fh.readBytes(DST_VA, preMapped));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);

    assert.equal(fi.kwfex_z3e_triangle_fill_flat_32(DST_VA, S, W, H, 0, 0, W - 1, 0, 0, H - 1, 0xff0000), expRc, `${profile} tri ${faultName}`);
    assert.equal(fi.kwfex_z3e_blit_bilinear_affine_32(DST_VA, S, SRC_VA, 128, W, H, 32, 32, 0, 0, 65536, 0, 0, 65536, 0), expRc, `${profile} baffine ${faultName}`);
    assert.equal(fi.kwfex_z3e_blend_additive_32(DST_VA, S, SRC_VA, S, W, H, 200), expRc, `${profile} add ${faultName}`);
    assert.equal(fi.kwfex_z3e_blend_multiply_32(DST_VA, S, SRC_VA, S, W, H), expRc, `${profile} mul ${faultName}`);

    assert.equal(sha256(fh.readBytes(DST_VA, preMapped)), preHash, `${profile} ${faultName} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} ${faultName} dummy_writes=0`);
    faultChecks.push({ fault: faultName, rc: expRc, bytes_mutated: 0, dummy_writes: 0 });
    checks += 4;
  }

  /* unmapped src (-1) */
  assert.equal(x.kwfex_z3e_blit_bilinear_affine_32(DST_VA, 256, UNMAPPED_VA, 128, 64, 64, 32, 32, 0, 0, 65536, 0, 0, 65536, 0), -1);
  assert.equal(x.kwfex_z3e_blend_additive_32(DST_VA, 256, UNMAPPED_VA, 256, 64, 64, 128), -1);
  assert.equal(x.kwfex_z3e_blend_multiply_32(DST_VA, 256, UNMAPPED_VA, 256, 64, 64), -1);
  checks += 3;

  assert.equal(x.kwfex_inline_layout_info(5), 0, `${profile} backingShared=0`);
  assert.equal(x.kwfex_inline_layout_info(10), 1, `${profile} writeProbe=1`);
  x.kwfex_inline_unbind_tlb();
  results[profile] = { checks, exportCount: z3eExports.length, faultChecks, bytes_mutated: 0, dummy_writes: 0, imports: 13 };
}

const report = {
  schema: "kwfex.h3-100-exports-parity.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18349745468,
  exportsTested: [
    "kwfex_z3e_triangle_fill_flat_32",
    "kwfex_z3e_blit_bilinear_affine_32",
    "kwfex_z3e_blend_additive_32",
    "kwfex_z3e_blend_multiply_32",
  ],
  totalExports: 100,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_CENTURY_100_EXPORTS_CHECK=PASS up64_exports=${results.up64.exportCount} up32_exports=${results.up32.exportCount} up64_checks=${results.up64.checks} up32_checks=${results.up32.checks} bytes_mutated=0 dummy_writes=0`);

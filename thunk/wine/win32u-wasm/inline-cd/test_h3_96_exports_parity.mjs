#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Parity & strict fault-before-write test suite for the 96-EXPORT MILESTONE (92 -> 96):
 *   - kwfex_z3e_yuy2_to_xrgb8888_bt709
 *   - kwfex_z3e_hatch_brush_tile_32
 *   - kwfex_z3e_draw_bevel_frame_32
 *   - kwfex_z3e_blit_affine_nn_32
 *
 * Verified across BOTH UP64 (memory64) and UP32 (memory32) C2 binaries:
 *   - Exact SHA-256 parity vs independent JS scalar references (incl. odd-height &
 *     padded YUY2 BT.709, opaque/transparent hatch brushes w/ signed negative origins,
 *     bevel frames w/ zero interior overwrite & bw=0/bw>half, 2D affine Q16 rotation/
 *     scale/shear w/ oob skip & clamp)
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
  throw new Error("usage: test_h3_96_exports_parity.mjs <multi_up64_c2.wasm> <multi_up32_c2.wasm> <out.json>");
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
const refYuy2Bt709 = (src, sStride, w, h) => {
  const out = new Uint8Array(w * h * 4), dv = new DataView(out.buffer);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x += 2) {
      const so = y * sStride + x * 2;
      const Y0 = src[so] - 16, D = src[so + 1] - 128, Y1 = src[so + 2] - 16, E = src[so + 3] - 128;
      const dR = 459 * E, dG = -55 * D - 136 * E, dB = 541 * D;
      for (let i = 0; i < 2; i++) {
        const C = 298 * (i === 0 ? Y0 : Y1) + 128;
        const r = Math.max(0, Math.min(255, (C + dR) >> 8));
        const g = Math.max(0, Math.min(255, (C + dG) >> 8));
        const b = Math.max(0, Math.min(255, (C + dB) >> 8));
        dv.setUint32((y * w + x + i) * 4, (b | (g << 8) | (r << 16)) >>> 0, true);
      }
    }
  }
  return out;
};

const refHatchTile = (dst, w, h, pat64, fg, bg, opaque, orgX, orgY) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  for (let y = 0; y < h; y++) {
    const ry = (y - orgY) & 7;
    const rowMask = Number((pat64 >> BigInt(ry * 8)) & 0xffn);
    for (let x = 0; x < w; x++) {
      const cx = (x - orgX) & 7;
      const bit = (rowMask >>> (7 - cx)) & 1;
      if (bit) dv.setUint32((y * w + x) * 4, fg >>> 0, true);
      else if (opaque) dv.setUint32((y * w + x) * 4, bg >>> 0, true);
    }
  }
  return out;
};

const refBevelFrame = (dst, w, h, bw, tl, br) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  if (bw === 0) return out;
  const topH = Math.min(bw, h);
  for (let y = 0; y < topH; y++) for (let x = 0; x < w; x++) dv.setUint32((y * w + x) * 4, tl >>> 0, true);
  const botY = Math.max(h - bw, topH);
  for (let y = botY; y < h; y++) for (let x = 0; x < w; x++) dv.setUint32((y * w + x) * 4, br >>> 0, true);
  const leftW = Math.min(bw, w), rightX = Math.max(w - bw, leftW);
  for (let y = topH; y < botY; y++) {
    for (let x = 0; x < leftW; x++) dv.setUint32((y * w + x) * 4, tl >>> 0, true);
    for (let x = rightX; x < w; x++) dv.setUint32((y * w + x) * 4, br >>> 0, true);
  }
  return out;
};

const refAffineNn = (dst, src, dw, dh, sw, sh, u0, v0, dudx, dvdx, dudy, dvdy, oobMode) => {
  const out = dst.slice(), dv = new DataView(out.buffer);
  const sv = new DataView(src.buffer, src.byteOffset, src.byteLength);
  for (let y = 0; y < dh; y++) {
    for (let x = 0; x < dw; x++) {
      let sx = Number((BigInt(u0) + BigInt(x) * BigInt(dudx) + BigInt(y) * BigInt(dudy)) >> 16n);
      let sy = Number((BigInt(v0) + BigInt(x) * BigInt(dvdx) + BigInt(y) * BigInt(dvdy)) >> 16n);
      if (oobMode === 0) {
        if (sx < 0 || sx >= sw || sy < 0 || sy >= sh) continue;
      } else {
        if (sx < 0) sx = 0; else if (sx >= sw) sx = sw - 1;
        if (sy < 0) sy = 0; else if (sy >= sh) sy = sh - 1;
      }
      dv.setUint32((y * dw + x) * 4, sv.getUint32((sy * sw + sx) * 4, true), true);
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

  /* 1. yuy2_to_xrgb8888_bt709 (tight + padded + odd height + non-mult-of-4 even width) */
  for (const [W, H, pad] of [[64, 48, false], [74, 37, true], [6, 5, false]]) {
    const sS = W * 2 + (pad ? 6 : 0);
    const src = new Uint8Array(sS * H); fillPattern(src, 0x31415926 ^ W);
    h.writeBytes(SRC_VA, src);
    h.writeBytes(DST_VA, new Uint8Array(W * 4 * H));
    assert.equal(x.kwfex_z3e_yuy2_to_xrgb8888_bt709(DST_VA, W * 4, SRC_VA, sS, W, H), 0);
    assert.equal(sha256(h.readBytes(DST_VA, W * 4 * H)), sha256(refYuy2Bt709(src, sS, W, H)), `${profile} yuy2 ${W}x${H}`);
    checks++;
  }
  assert.equal(x.kwfex_z3e_yuy2_to_xrgb8888_bt709(DST_VA, 28, SRC_VA, 14, 7, 4), 2); /* odd w rejected */
  checks++;

  /* 2. hatch_brush_tile_32 (opaque/transparent, positive/negative signed origins) */
  {
    const W = 71, H = 43, S = W * 4, B = S * H;
    const pat = 0x0102040810204080n; /* classic diagonal hatch HS_BDIAGONAL */
    const dst = new Uint8Array(B); fillPattern(dst, 0x55aa33cc);
    for (const [opaque, ox, oy] of [[1, 0, 0], [1, -3, 5], [0, 3, -2], [0, -13, -7]]) {
      h.writeBytes(DST_VA, dst);
      assert.equal(x.kwfex_z3e_hatch_brush_tile_32(DST_VA, S, W, H, pat, 0x00ff4411, 0x00223344, opaque, ox, oy), 0);
      assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refHatchTile(dst, W, H, pat, 0x00ff4411, 0x00223344, opaque, ox, oy)), `${profile} hatch op=${opaque} org=${ox},${oy}`);
      checks++;
    }
  }

  /* 3. draw_bevel_frame_32 (bw=0, bw=3, bw=20, bw>half) */
  {
    const W = 64, H = 48, S = W * 4, B = S * H;
    const dst = new Uint8Array(B); fillPattern(dst, 0x0f0e0d0c);
    for (const bw of [0, 1, 3, 20, 40]) {
      h.writeBytes(DST_VA, dst);
      assert.equal(x.kwfex_z3e_draw_bevel_frame_32(DST_VA, S, W, H, bw, 0x00ffffff, 0x00404040), 0);
      assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(refBevelFrame(dst, W, H, bw, 0x00ffffff, 0x00404040)), `${profile} bevel bw=${bw}`);
      checks++;
    }
  }

  /* 4. blit_affine_nn_32 (rotation+scale+shear, oob skip=0 & clamp=1) */
  {
    const SW = 32, SH = 32, DW = 64, DH = 48;
    const src = new Uint8Array(SW * SH * 4); fillPattern(src, 0xcafebabe);
    const dst = new Uint8Array(DW * DH * 4); fillPattern(dst, 0x10203040);
    for (const [args, oob] of [
      [[(-8 << 16), (12 << 16), 46341, 46341, -46341, 46341], 0], /* ~45deg rotation, skip OOB */
      [[(-8 << 16), (12 << 16), 46341, 46341, -46341, 46341], 1], /* ~45deg rotation, clamp OOB */
      [[(0 << 16), (0 << 16), 32768, 8192, 4096, 49152], 0],       /* scale + shear */
    ]) {
      h.writeBytes(SRC_VA, src);
      h.writeBytes(DST_VA, dst);
      assert.equal(x.kwfex_z3e_blit_affine_nn_32(DST_VA, DW * 4, SRC_VA, SW * 4, DW, DH, SW, SH, ...args, oob), 0);
      assert.equal(sha256(h.readBytes(DST_VA, DW * DH * 4)), sha256(refAffineNn(dst, src, DW, DH, SW, SH, ...args, oob)), `${profile} affine oob=${oob}`);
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
    const pre = new Uint8Array(B); fillPattern(pre, 0xabcdef99);
    const preMapped = mode === "unmap" ? B - 4096 : B;
    fh.writeBytes(DST_VA, pre.subarray(0, preMapped));
    const preHash = sha256(fh.readBytes(DST_VA, preMapped));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);

    assert.equal(fi.kwfex_z3e_yuy2_to_xrgb8888_bt709(DST_VA, S, SRC_VA, W * 2, W, H), expRc, `${profile} yuy2 ${faultName}`);
    assert.equal(fi.kwfex_z3e_hatch_brush_tile_32(DST_VA, S, W, H, 0xaa55aa55aa55aa55n, 0xff0000, 0x00ff00, 1, 0, 0), expRc, `${profile} hatch ${faultName}`);
    assert.equal(fi.kwfex_z3e_draw_bevel_frame_32(DST_VA, S, W, H, 4, 0xffffff, 0x404040), expRc, `${profile} bevel ${faultName}`);
    assert.equal(fi.kwfex_z3e_blit_affine_nn_32(DST_VA, S, SRC_VA, 128, W, H, 32, 32, 0, 0, 65536, 0, 0, 65536, 0), expRc, `${profile} affine ${faultName}`);

    assert.equal(sha256(fh.readBytes(DST_VA, preMapped)), preHash, `${profile} ${faultName} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} ${faultName} dummy_writes=0`);
    faultChecks.push({ fault: faultName, rc: expRc, bytes_mutated: 0, dummy_writes: 0 });
    checks += 4;
  }

  /* unmapped src (-1) */
  assert.equal(x.kwfex_z3e_yuy2_to_xrgb8888_bt709(DST_VA, 256, UNMAPPED_VA, 128, 64, 64), -1);
  assert.equal(x.kwfex_z3e_blit_affine_nn_32(DST_VA, 256, UNMAPPED_VA, 128, 64, 64, 32, 32, 0, 0, 65536, 0, 0, 65536, 0), -1);
  checks += 2;

  assert.equal(x.kwfex_inline_layout_info(5), 0, `${profile} backingShared=0`);
  assert.equal(x.kwfex_inline_layout_info(10), 1, `${profile} writeProbe=1`);
  x.kwfex_inline_unbind_tlb();
  results[profile] = { checks, faultChecks, bytes_mutated: 0, dummy_writes: 0, imports: 13 };
}

const report = {
  schema: "kwfex.h3-96-exports-parity.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18348339124,
  exportsTested: [
    "kwfex_z3e_yuy2_to_xrgb8888_bt709",
    "kwfex_z3e_hatch_brush_tile_32",
    "kwfex_z3e_draw_bevel_frame_32",
    "kwfex_z3e_blit_affine_nn_32",
  ],
  totalExports: 96,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_96_EXPORTS_CHECK=PASS up64_checks=${results.up64.checks} up32_checks=${results.up32.checks} bytes_mutated=0 dummy_writes=0 total_exports=96`);

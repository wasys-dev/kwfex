#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Parity & strict fault-before-write test suite for the 92-EXPORT MILESTONE (88 -> 92):
 *   - kwfex_z3e_mask_blt_2src_32
 *   - kwfex_z3e_nv12_to_xrgb8888_bt709
 *   - kwfex_z3e_blit_32_to_luma8
 *   - kwfex_z3e_desaturate_tint_32
 *
 * Verified across BOTH UP64 (memory64) and UP32 (memory32) C2 binaries:
 *   - Exact SHA-256 parity vs independent JS scalar references (incl. odd-width
 *     MaskBlt 2-src, odd/even NV12 BT.709 limited-range, padded luma8, in-place &
 *     out-of-place desaturate+tint w/ amount=0/128/255)
 *   - Strict fault-before-write (bytes_mutated===0, dummy_writes===0):
 *       last dst page cow_ro (-5), code_flag (-6), unmapped (-1)
 *       unmapped src / mask / y / uv (-1)
 *   - Exact 13 C2 imports, backingShared===0, writeProbe===1
 *   - Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_92_exports_parity.mjs <multi_up64_c2.wasm> <multi_up32_c2.wasm> <out.json>");
}

const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;
const DST_VA = 0x00007ffff0000000n;
const SRC1_VA = 0x0000555501235000n;
const SRC2_VA = 0x0000555502345000n;
const AUX_VA = 0x0000555503455000n;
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
const refMaskBlt2 = (fg, bg, mask, mStride, w, h) => {
  const out = new Uint8Array(w * h * 4);
  const fv = new DataView(fg.buffer, fg.byteOffset, fg.byteLength);
  const bv = new DataView(bg.buffer, bg.byteOffset, bg.byteLength);
  const ov = new DataView(out.buffer);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const bit = (mask[y * mStride + (x >> 3)] >>> (7 - (x & 7))) & 1;
      ov.setUint32((y * w + x) * 4, bit ? fv.getUint32((y * w + x) * 4, true) : bv.getUint32((y * w + x) * 4, true), true);
    }
  }
  return out;
};

const refNv12Bt709 = (yBuf, yStride, uvBuf, uvStride, w, h) => {
  const out = new Uint8Array(w * h * 4), dv = new DataView(out.buffer);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const Y = yBuf[y * yStride + x] - 16;
      const uvo = (y >> 1) * uvStride + (x >> 1) * 2;
      const D = uvBuf[uvo] - 128;
      const E = uvBuf[uvo + 1] - 128;
      const C = 298 * Y + 128;
      const r = Math.max(0, Math.min(255, (C + 459 * E) >> 8));
      const g = Math.max(0, Math.min(255, (C - 55 * D - 136 * E) >> 8));
      const b = Math.max(0, Math.min(255, (C + 541 * D) >> 8));
      dv.setUint32((y * w + x) * 4, (b | (g << 8) | (r << 16)) >>> 0, true);
    }
  }
  return out;
};

const refLuma8 = (src, sStride, dstInit, dStride, w, h) => {
  const out = dstInit.slice();
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const si = y * sStride + x * 4;
      out[y * dStride + x] = (77 * src[si + 2] + 150 * src[si + 1] + 29 * src[si] + 128) >> 8;
    }
  }
  return out;
};

const refDesatTint = (src, w, h, amount, tint) => {
  const out = new Uint8Array(w * h * 4);
  const tb = tint & 0xff, tg = (tint >>> 8) & 0xff, tr = (tint >>> 16) & 0xff;
  const iamt = 255 - amount;
  for (let i = 0; i < w * h; i++) {
    const o = i * 4;
    const sb = src[o], sg = src[o + 1], sr = src[o + 2], sa = src[o + 3];
    const l = (77 * sr + 150 * sg + 29 * sb + 128) >> 8;
    const gb = Math.floor((l * tb + 127) / 255), gg = Math.floor((l * tg + 127) / 255), gr = Math.floor((l * tr + 127) / 255);
    out[o] = Math.floor((gb * amount + sb * iamt + 127) / 255);
    out[o + 1] = Math.floor((gg * amount + sg * iamt + 127) / 255);
    out[o + 2] = Math.floor((gr * amount + sr * iamt + 127) / 255);
    out[o + 3] = sa;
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
  h.mapScattered(SRC1_VA, MAX_B + 4096);
  h.mapScattered(SRC2_VA, MAX_B + 4096);
  h.mapScattered(AUX_VA, MAX_B + 4096);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  let checks = 0;

  /* 1. mask_blt_2src_32 (even + odd width + unaligned mask stride) */
  for (const [W, H] of [[64, 48], [73, 37], [13, 11]]) {
    const S = W * 4, mS = ((W + 7) >> 3) + 1;
    const fg = new Uint8Array(S * H); fillPattern(fg, 0x11223344 ^ W);
    const bg = new Uint8Array(S * H); fillPattern(bg, 0xaabbccdd ^ H);
    const mask = new Uint8Array(mS * H); fillPattern(mask, 0x55aa55aa ^ (W + H));
    h.writeBytes(SRC1_VA, fg);
    h.writeBytes(SRC2_VA, bg);
    h.writeBytes(AUX_VA, mask);
    h.writeBytes(DST_VA, new Uint8Array(S * H));
    assert.equal(x.kwfex_z3e_mask_blt_2src_32(DST_VA, S, SRC1_VA, S, SRC2_VA, S, AUX_VA, mS, W, H), 0);
    assert.equal(sha256(h.readBytes(DST_VA, S * H)), sha256(refMaskBlt2(fg, bg, mask, mS, W, H)), `${profile} mask_blt2 ${W}x${H}`);
    checks++;
  }

  /* 2. nv12_to_xrgb8888_bt709 (even + odd dims + padded strides) */
  for (const [W, H, pad] of [[64, 48, false], [77, 53, true], [5, 3, true]]) {
    const yS = W + (pad ? 5 : 0);
    const uvRb = ((W + 1) >> 1) * 2;
    const uvS = uvRb + (pad ? 4 : 0);
    const uvH = (H + 1) >> 1;
    const yBuf = new Uint8Array(yS * H); fillPattern(yBuf, 0x31415926 ^ W);
    const uvBuf = new Uint8Array(uvS * uvH); fillPattern(uvBuf, 0x27182818 ^ H);
    h.writeBytes(SRC1_VA, yBuf);
    h.writeBytes(SRC2_VA, uvBuf);
    h.writeBytes(DST_VA, new Uint8Array(W * 4 * H));
    assert.equal(x.kwfex_z3e_nv12_to_xrgb8888_bt709(DST_VA, W * 4, SRC1_VA, yS, SRC2_VA, uvS, W, H), 0);
    assert.equal(sha256(h.readBytes(DST_VA, W * 4 * H)), sha256(refNv12Bt709(yBuf, yS, uvBuf, uvS, W, H)), `${profile} nv12 ${W}x${H}`);
    checks++;
  }

  /* 3. blit_32_to_luma8 (tight + padded dst stride + non-multiple-of-16) */
  for (const [W, H, pad] of [[64, 48, false], [83, 31, true], [19, 7, false]]) {
    const sS = W * 4, dS = W + (pad ? 5 : 0);
    const src = new Uint8Array(sS * H); fillPattern(src, 0xfeedface ^ W);
    const dstInit = new Uint8Array(dS * H); dstInit.fill(0x77);
    h.writeBytes(SRC1_VA, src);
    h.writeBytes(DST_VA, dstInit);
    assert.equal(x.kwfex_z3e_blit_32_to_luma8(DST_VA, dS, SRC1_VA, sS, W, H), 0);
    assert.equal(sha256(h.readBytes(DST_VA, dS * H)), sha256(refLuma8(src, sS, dstInit, dS, W, H)), `${profile} luma8 ${W}x${H}`);
    checks++;
  }

  /* 4. desaturate_tint_32 (out-of-place & in-place, amount=0/128/255, neutral & cool tint) */
  for (const [amt, tint, inPlace] of [[0, 0x00ffffff, false], [128, 0x00d0d8e8, false], [255, 0x00ffffff, true], [200, 0x00ffaa88, true]]) {
    const W = 67, H = 43, S = W * 4, B = S * H;
    const src = new Uint8Array(B); fillPattern(src, 0xdeadc0de ^ amt);
    const exp = refDesatTint(src, W, H, amt, tint);
    if (inPlace) {
      h.writeBytes(DST_VA, src);
      assert.equal(x.kwfex_z3e_desaturate_tint_32(DST_VA, S, DST_VA, S, W, H, amt, tint), 0);
    } else {
      h.writeBytes(SRC1_VA, src);
      h.writeBytes(DST_VA, new Uint8Array(B));
      assert.equal(x.kwfex_z3e_desaturate_tint_32(DST_VA, S, SRC1_VA, S, W, H, amt, tint), 0);
    }
    assert.equal(sha256(h.readBytes(DST_VA, B)), sha256(exp), `${profile} desat amt=${amt} ip=${inPlace}`);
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
    fh.mapScattered(SRC1_VA, B);
    fh.mapScattered(SRC2_VA, B);
    fh.mapScattered(AUX_VA, B);
    const pre = new Uint8Array(B); fillPattern(pre, 0x55aa33cc);
    const preMapped = mode === "unmap" ? B - 4096 : B;
    fh.writeBytes(DST_VA, pre.subarray(0, preMapped));
    const preHash = sha256(fh.readBytes(DST_VA, preMapped));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);

    assert.equal(fi.kwfex_z3e_mask_blt_2src_32(DST_VA, S, SRC1_VA, S, SRC2_VA, S, AUX_VA, 8, W, H), expRc, `${profile} mask_blt2 ${faultName}`);
    assert.equal(fi.kwfex_z3e_nv12_to_xrgb8888_bt709(DST_VA, S, SRC1_VA, W, SRC2_VA, W, W, H), expRc, `${profile} nv12 ${faultName}`);
    assert.equal(fi.kwfex_z3e_blit_32_to_luma8(DST_VA, 256, SRC1_VA, S, W, H), expRc, `${profile} luma8 ${faultName}`);
    assert.equal(fi.kwfex_z3e_desaturate_tint_32(DST_VA, S, SRC1_VA, S, W, H, 180, 0x00d0d0ff), expRc, `${profile} desat ${faultName}`);

    assert.equal(sha256(fh.readBytes(DST_VA, preMapped)), preHash, `${profile} ${faultName} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} ${faultName} dummy_writes=0`);
    faultChecks.push({ fault: faultName, rc: expRc, bytes_mutated: 0, dummy_writes: 0 });
    checks += 4;
  }

  /* unmapped inputs (-1) */
  assert.equal(x.kwfex_z3e_mask_blt_2src_32(DST_VA, 256, SRC1_VA, 256, SRC2_VA, 256, UNMAPPED_VA, 8, 64, 64), -1);
  assert.equal(x.kwfex_z3e_nv12_to_xrgb8888_bt709(DST_VA, 256, UNMAPPED_VA, 64, SRC2_VA, 64, 64, 64), -1);
  assert.equal(x.kwfex_z3e_nv12_to_xrgb8888_bt709(DST_VA, 256, SRC1_VA, 64, UNMAPPED_VA, 64, 64, 64), -1);
  assert.equal(x.kwfex_z3e_blit_32_to_luma8(DST_VA, 64, UNMAPPED_VA, 256, 64, 64), -1);
  checks += 4;

  assert.equal(x.kwfex_inline_layout_info(5), 0, `${profile} backingShared=0`);
  assert.equal(x.kwfex_inline_layout_info(10), 1, `${profile} writeProbe=1`);
  x.kwfex_inline_unbind_tlb();
  results[profile] = { checks, faultChecks, bytes_mutated: 0, dummy_writes: 0, imports: 13 };
}

const report = {
  schema: "kwfex.h3-92-exports-parity.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18349729394,
  exportsTested: [
    "kwfex_z3e_mask_blt_2src_32",
    "kwfex_z3e_nv12_to_xrgb8888_bt709",
    "kwfex_z3e_blit_32_to_luma8",
    "kwfex_z3e_desaturate_tint_32",
  ],
  totalExports: 92,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_92_EXPORTS_CHECK=PASS up64_checks=${results.up64.checks} up32_checks=${results.up32.checks} bytes_mutated=0 dummy_writes=0 total_exports=92`);

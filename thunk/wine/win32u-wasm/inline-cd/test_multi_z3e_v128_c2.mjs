#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * End-to-end verification & V8 mock-TLB report for the single unified multi-op
 * live ABI 10 Wine 11.0 (db11d0fe) module:
 *   kwfex_wine_dib_multi_z3e_v128_up64_c2.wasm
 *
 * Verifies:
 *   - Exact C2 #118 13-import ABI (12 C2 + check_write, UP64 non-shared, max=262144)
 *   - ALL 11+ ops exported in ONE resident Wasm instance
 *   - Bit-exact SHA-256 parity vs native GCC Wine 11.0 oracle / reference across:
 *       unaligned widths w = [1, 3, 5, 7, 15, 64, 256]
 *       blend_8888 (v128), blend_32 (v128 RGB/BGR), solid_32, copy_rect_32,
 *       copy_rect_32_memmove (H +/-4/+/-12, V +/-1 row, diagonal overlaps!),
 *       rop_xor_32 (v128), stretch_up_32, shrink_dn_32,
 *       conv_555_8888 (v128), conv_565_8888 (v128), conv_8888_24, conv_8888_565
 *       + lossless round-trips (8888->24->8888, 565->8888->565)
 *   - Z3 #115 (18325563472) kwfex_inline_stats idx 8 (page_slice_hits) & idx 9 (page_slice_misses):
 *       warm valid pages -> hits > 0, misses === 0, bindCalls === 0, cCalls === 0
 *       strict copy_rect_32 alias overlap -> misses > 0, hits === 0, 0 bytes mutated
 *       unmapped (-1), COW_RO (-5), code_flag (-6), tlb_valid=0 (-5) -> 0 bytes mutated
 *   - Cold-writable dst page resolved in-place via check_write (0 restarts, 0 dummy stores)
 *   - Clearly labeled V8 mock-TLB timing table (liveLinuxIntegration: false)
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, statSync, writeFileSync } from "node:fs";

const [multiWasmPath, nativeOracleBin, outJson, textOracleBin, rbPal4OracleBin] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_multi_z3e_v128_c2.mjs <multi_c2.wasm> <inline_oracle_gcc> <out.json> [wine_text_oracle_gcc] [wine_rb_pal4_oracle_gcc]");
}

const MAGIC = 0x44424c4e;
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;
const DST_VA = 0x00007ffff0000800n;
const SRC_VA = 0x0000555501235800n;
const IDX_PS_HITS = 8, IDX_PS_MISSES = 9;

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
const u64 = (v) => BigInt.asUintN(64, typeof v === "bigint" ? v : BigInt(v));

function fillPattern(bytes, seed) {
  let s = seed >>> 0;
  for (let i = 0; i < bytes.length; i += 4) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    bytes[i] = s & 0xff;
    if (i + 1 < bytes.length) bytes[i + 1] = (s >>> 8) & 0xff;
    if (i + 2 < bytes.length) bytes[i + 2] = (s >>> 16) & 0xff;
    if (i + 3 < bytes.length) bytes[i + 3] = (s >>> 24) & 0xff;
  }
}

class MockHost {
  constructor() {
    this.memory = new WebAssembly.Memory({ initial: 96n, maximum: 32768n, address: "i64", shared: false });
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextHost = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.tlbValid = 1;
    this.lastStatus = 0;
    this.cCalls = 0;
    this.bindCalls = 0;
    this.checkWriteCalls = 0;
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
  _ld1(va) {
    this.cCalls++;
    const addr = BigInt.asUintN(64, BigInt(va));
    const base = addr & ~PAGE_MASK;
    const p = this.pages.get(base);
    if (!p) { this.lastStatus = 1; return 0; }
    this.fillTlb(base, false);
    this.lastStatus = 0;
    return new Uint8Array(this.memory.buffer)[Number(p.off + (addr & PAGE_MASK))];
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        tlb_r_base: () => { this.bindCalls++; return this.tlbRBase; },
        tlb_w_base: () => { this.bindCalls++; return this.tlbWBase; },
        tlb_valid: () => { this.bindCalls++; return this.tlbValid; },
        load_u8: (va) => this._ld1(va),
        load_u16: (va) => { this._ld1(va); return 0; },
        load_u32: (va) => { this._ld1(va); return 0; },
        load_u64: (va) => { this._ld1(va); return 0n; },
        store_u8: () => { this.cCalls++; this.storeCalls++; return 1; },
        store_u16: () => { this.cCalls++; this.storeCalls++; return 1; },
        store_u32: () => { this.cCalls++; this.storeCalls++; return 1; },
        store_u64: () => { this.cCalls++; this.storeCalls++; return 1; },
        last_status: () => this.lastStatus,
        check_write: (va) => {
          this.checkWriteCalls++;
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pages.get(base);
          if (!p) { this.lastStatus = 1; return 1; }
          if (p.cowRo) { this.lastStatus = 5; return 5; }
          this.fillTlb(base, true);
          this.lastStatus = 0;
          return 0;
        },
      },
    };
  }
}

function callOracle(variant, w, h, dstBuf, srcBuf, ox = 0, oy = 0, dstFmt = null) {
  const stride = w * 4;
  const hdr = Buffer.alloc(136);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, variant, true); dv.setUint32(12, 1, true);
  dv.setInt32(24, ox, true); dv.setInt32(28, oy, true);
  dv.setUint8(32, 0); dv.setUint8(33, 0); dv.setUint8(34, 173); dv.setUint8(35, 1);
  for (const off of [40, 88]) {
    const fmt = (off === 40 && dstFmt) ? dstFmt : { comp: 0, rs: 16, gs: 8, bs: 0, rl: 8, gl: 8, bl: 8 };
    dv.setInt32(off + 8, w, true); dv.setInt32(off + 12, h, true);
    dv.setInt32(off + 16, stride, true); dv.setUint32(off + 20, 32, true);
    dv.setUint32(off + 24, fmt.comp, true);
    dv.setUint8(off + 40, fmt.rs); dv.setUint8(off + 41, fmt.gs); dv.setUint8(off + 42, fmt.bs);
    dv.setUint8(off + 43, fmt.rl); dv.setUint8(off + 44, fmt.gl); dv.setUint8(off + 45, fmt.bl);
  }
  const meta = Buffer.alloc(16);
  meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
  const rb = Buffer.alloc(16);
  rb.writeInt32LE(0, 0); rb.writeInt32LE(0, 4); rb.writeInt32LE(w, 8); rb.writeInt32LE(h, 12);
  const res = spawnSync(nativeOracleBin, [], { input: Buffer.concat([hdr, meta, rb, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
  assert.equal(res.status, 0, `oracle failed variant=${variant} w=${w} h=${h}`);
  return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
}

function callOracle16(variant, w, h, dstBuf, srcBuf, constAlpha, alphaFmt, dstFmt) {
  const dStride = w * 2, sStride = w * 4;
  const hdr = Buffer.alloc(136);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, variant, true); dv.setUint32(12, 1, true);
  dv.setUint8(32, 0); dv.setUint8(33, 0); dv.setUint8(34, constAlpha); dv.setUint8(35, alphaFmt);
  dv.setInt32(40 + 8, w, true); dv.setInt32(40 + 12, h, true);
  dv.setInt32(40 + 16, dStride, true); dv.setUint32(40 + 20, 16, true);
  dv.setUint32(40 + 24, dstFmt.comp, true);
  dv.setUint8(40 + 40, dstFmt.rs); dv.setUint8(40 + 41, dstFmt.gs); dv.setUint8(40 + 42, dstFmt.bs);
  dv.setUint8(40 + 43, dstFmt.rl); dv.setUint8(40 + 44, dstFmt.gl); dv.setUint8(40 + 45, dstFmt.bl);
  dv.setInt32(88 + 8, w, true); dv.setInt32(88 + 12, h, true);
  dv.setInt32(88 + 16, sStride, true); dv.setUint32(88 + 20, 32, true);
  dv.setUint32(88 + 24, 0, true);
  dv.setUint8(88 + 40, 16); dv.setUint8(88 + 41, 8); dv.setUint8(88 + 42, 0);
  dv.setUint8(88 + 43, 8); dv.setUint8(88 + 44, 8); dv.setUint8(88 + 45, 8);
  const meta = Buffer.alloc(16);
  meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
  const rb = Buffer.alloc(16);
  rb.writeInt32LE(0, 0); rb.writeInt32LE(0, 4); rb.writeInt32LE(w, 8); rb.writeInt32LE(h, 12);
  const res = spawnSync(nativeOracleBin, [], { input: Buffer.concat([hdr, meta, rb, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
  assert.equal(res.status, 0, `oracle16 failed variant=${variant} w=${w} h=${h}`);
  return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
}

function callOracle24(w, h, dStride, dstBuf, srcBuf, constAlpha, alphaFmt) {
  const sStride = w * 4;
  const hdr = Buffer.alloc(136);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, 3, true); dv.setUint32(12, 1, true);
  dv.setUint8(32, 0); dv.setUint8(33, 0); dv.setUint8(34, constAlpha); dv.setUint8(35, alphaFmt);
  dv.setInt32(40 + 8, w, true); dv.setInt32(40 + 12, h, true);
  dv.setInt32(40 + 16, dStride, true); dv.setUint32(40 + 20, 24, true);
  dv.setUint32(40 + 24, 0, true);
  dv.setInt32(88 + 8, w, true); dv.setInt32(88 + 12, h, true);
  dv.setInt32(88 + 16, sStride, true); dv.setUint32(88 + 20, 32, true);
  dv.setUint32(88 + 24, 0, true);
  dv.setUint8(88 + 40, 16); dv.setUint8(88 + 41, 8); dv.setUint8(88 + 42, 0);
  dv.setUint8(88 + 43, 8); dv.setUint8(88 + 44, 8); dv.setUint8(88 + 45, 8);
  const meta = Buffer.alloc(16);
  meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
  const rb = Buffer.alloc(16);
  rb.writeInt32LE(0, 0); rb.writeInt32LE(0, 4); rb.writeInt32LE(w, 8); rb.writeInt32LE(h, 12);
  const res = spawnSync(nativeOracleBin, [], { input: Buffer.concat([hdr, meta, rb, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
  assert.equal(res.status, 0, `oracle24 failed w=${w} h=${h}`);
  return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
}

function callTextOracle(mode, w, h, textPx, dstBuf, maskBuf) {
  const hdr = Buffer.alloc(16);
  hdr.writeUInt32LE(mode, 0); hdr.writeInt32LE(w, 4); hdr.writeInt32LE(h, 8); hdr.writeUInt32LE(textPx >>> 0, 12);
  const res = spawnSync(textOracleBin, [], { input: Buffer.concat([hdr, dstBuf, maskBuf]), maxBuffer: 16 * 1024 * 1024 });
  assert.equal(res.status, 0, `text oracle failed mode=${mode} w=${w} h=${h}`);
  return new Uint8Array(res.stdout);
}

function callRbPal4Oracle(mode, w, h, sStride, payloadBuf, palBuf = null) {
  const hdr = Buffer.alloc(16);
  hdr.writeUInt32LE(mode, 0); hdr.writeInt32LE(w, 4); hdr.writeInt32LE(h, 8); hdr.writeUInt32LE(sStride >>> 0, 12);
  const parts = palBuf ? [hdr, palBuf, payloadBuf] : [hdr, payloadBuf];
  const res = spawnSync(rbPal4OracleBin, [], { input: Buffer.concat(parts), maxBuffer: 16 * 1024 * 1024 });
  assert.equal(res.status, 0, `rb_pal4 oracle failed mode=${mode} w=${w} h=${h}`);
  return new Uint8Array(res.stdout);
}

function bresParams(dl, sl) {
  return (sl > dl)
    ? { es: 3 * dl - 2 * sl, a1: 2 * dl - 2 * sl, a2: 2 * dl, len: sl, st: 0 }
    : { es: 3 * sl - 2 * dl, a1: 2 * sl - 2 * dl, a2: 2 * sl, len: dl, st: 1 };
}
function stretchRef(src, dw, dh, sw, sh) {
  const out = new Uint8Array(dw * dh * 4);
  const sdv = new DataView(src.buffer, src.byteOffset, src.byteLength);
  const odv = new DataView(out.buffer);
  const hp = bresParams(dw, sw), vp = bresParams(dh, sh);
  let dy = 0, sy = 0, ve = vp.es;
  for (let vi = 0; vi < vp.len; vi++) {
    let dx = 0, sx = 0, he = hp.es;
    for (let hi = 0; hi < hp.len; hi++) {
      odv.setUint32((dy * dw + dx) * 4, sdv.getUint32((sy * sw + sx) * 4, true), true);
      if (hp.st) { dx++; if (he > 0) { sx++; he += hp.a1; } else he += hp.a2; }
      else { sx++; if (he > 0) { dx++; he += hp.a1; } else he += hp.a2; }
    }
    if (vp.st) { if (ve > 0) { sy++; ve += vp.a1; } else ve += vp.a2; dy++; }
    else { sy++; if (ve > 0) { dy++; ve += vp.a1; } else ve += vp.a2; }
  }
  return sha256(out);
}

const wasmBytes = readFileSync(multiWasmPath);
const wasmSizeBytes = statSync(multiWasmPath).size;
const mod = new WebAssembly.Module(wasmBytes);
const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
assert.equal(fnImports.length, 13, "multi C2 module must have exact 13 function imports (12 C2 + check_write)");
assert.ok(fnImports.some((i) => i.module === "kwfex_guestva" && i.name === "check_write"));
for (const imp of WebAssembly.Module.imports(mod)) {
  assert.notEqual(imp.module, "kwfex_guestva_raw");
  assert.notEqual(imp.module, "kwfex_backing_raw");
}

const host = new MockHost();
const MAX_BYTES = 256 * 256 * 4;
host.mapScattered(DST_VA, MAX_BYTES);
host.mapScattered(SRC_VA, MAX_BYTES);
const inst = new WebAssembly.Instance(mod, host.imports());
const ex = inst.exports;

assert.equal(ex.kwfex_inline_layout_info(2), 1, "UP64 isMem64=1");
assert.equal(ex.kwfex_inline_layout_info(5), 0, "non-shared backingShared=0");
assert.equal(ex.kwfex_inline_layout_info(7), 1, "hasPageSlice=1");
assert.equal(ex.kwfex_inline_layout_info(10), 1, "writeProbe=1");

for (const sym of [
  "kwfex_z3e_blend_8888", "kwfex_z3e_blend_32", "kwfex_z3e_blend_555", "kwfex_z3e_blend_565", "kwfex_z3e_blend_24",
  "kwfex_z3e_solid_32", "kwfex_z3e_solid_rects_32", "kwfex_z3e_pattern_8x8_32",
  "kwfex_z3e_copy_rect_32", "kwfex_z3e_copy_rect_32_memmove", "kwfex_z3e_rop2_32",
  "kwfex_z3e_transparent_blit_32", "kwfex_z3e_gradient_rect_32",
  "kwfex_z3e_mask_blit_32", "kwfex_z3e_bilinear_stretch_32", "kwfex_z3e_premul_alpha_32",
  "kwfex_z3e_convert_8_to_8888", "kwfex_z3e_flip_y_32",
  "kwfex_z3e_swap_rb_32", "kwfex_z3e_convert_4_to_8888",
  "kwfex_z3e_blend_const_alpha_32", "kwfex_z3e_color_matrix_32",
  "kwfex_z3e_porter_duff_32", "kwfex_z3e_rotate90_32",
  "kwfex_z3e_poly_span_fill_32", "kwfex_z3e_box_blur_3x3_32",
  "kwfex_z3e_alpha_mask_tint_32",
  "kwfex_z3e_preflight_rect_rw", "kwfex_z3e_preflight_rect_write",
  "kwfex_z3e_preflight_rect_read", "kwfex_z3e_preflight_rect_rw3",
  "kwfex_z3e_stretch_blit_32",
  "kwfex_z3e_clipped_solid_32", "kwfex_z3e_clipped_copy_rect_32",
  "kwfex_z3e_clipped_blend_8888", "kwfex_z3e_clipped_blend_32",
  "kwfex_z3e_rop_xor_32", "kwfex_z3e_rop_or_32", "kwfex_z3e_rop_and_32", "kwfex_z3e_rop_not_32",
  "kwfex_z3e_stretch_32", "kwfex_z3e_convert_555_to_8888", "kwfex_z3e_convert_565_to_8888",
  "kwfex_z3e_convert_24_to_8888", "kwfex_z3e_convert_8888_to_24", "kwfex_z3e_convert_8888_to_565",
  "kwfex_z3e_draw_subpixel_glyph_8888", "kwfex_z3e_draw_gray_glyph_8888",
  "kwfex_z3e_convert_1_to_8888_v128",
  "kwfex_inline_bind_tlb", "kwfex_inline_unbind_tlb", "kwfex_inline_stats", "kwfex_inline_reset_stats",
]) {
  assert.equal(typeof ex[sym], "function", `missing export ${sym}`);
}

/* 1. Unaligned widths/tails parity sweep: w = [1, 2, 3, 5, 7, 15, 64, 256] */
const widths = [1, 2, 3, 5, 7, 15, 64, 256];
for (const w of widths) {
  const h = w <= 15 ? 3 : 8;
  const stride = w * 4, bytes = stride * h;
  const dstInit = new Uint8Array(bytes), srcInit = new Uint8Array(bytes);
  fillPattern(dstInit, 0x1111 ^ w); fillPattern(srcInit, 0x2222 ^ w);
  const src16 = new Uint8Array(w * h * 2); fillPattern(src16, 0x5555 ^ w);

  /* Note: Z3 kwfex_inline_reset_stats() resets tlbBound=0, so always bind_tlb AFTER reset_stats! */
  ex.kwfex_inline_reset_stats();
  ex.kwfex_inline_bind_tlb(host.tlbRBase, host.tlbWBase, 1);
  host.cCalls = 0; host.bindCalls = 0; host.checkWriteCalls = 0;

  host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
  assert.equal(ex.kwfex_z3e_blend_8888(DST_VA, SRC_VA, w, h, stride, 173, 1, 0), 0);
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(callOracle(1, w, h, dstInit, srcInit)), `blend_8888 w=${w}`);

  host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_blend_32(DST_VA, SRC_VA, w, h, stride, stride, 16, 8, 0, 8, 8, 8, 173, 1), 0);
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(callOracle(2, w, h, dstInit, srcInit, 0, 0, { comp: 3, rs: 16, gs: 8, bs: 0, rl: 8, gl: 8, bl: 8 })), `blend_32 w=${w}`);

  /* Verbatim Wine 11.0 blend_555 & blend_565 (RGB565 + BGR565) across all 3 alpha branches! */
  const d16Bytes = w * h * 2;
  for (const [ca, af] of [[173, 1], [255, 1], [173, 0]]) {
    host.writeBytes(DST_VA, src16);
    assert.equal(ex.kwfex_z3e_blend_555(DST_VA, SRC_VA, w, h, w * 2, stride, ca, af), 0);
    assert.equal(sha256(host.readBytes(DST_VA, d16Bytes)), sha256(callOracle16(4, w, h, src16, srcInit, ca, af, { comp: 0, rs: 10, gs: 5, bs: 0, rl: 5, gl: 5, bl: 5 })), `blend_555 w=${w} ca=${ca} af=${af}`);

    host.writeBytes(DST_VA, src16);
    assert.equal(ex.kwfex_z3e_blend_565(DST_VA, SRC_VA, w, h, w * 2, stride, 11, 5, 0, ca, af), 0);
    assert.equal(sha256(host.readBytes(DST_VA, d16Bytes)), sha256(callOracle16(5, w, h, src16, srcInit, ca, af, { comp: 3, rs: 11, gs: 5, bs: 0, rl: 5, gl: 6, bl: 5 })), `blend_565 rgb w=${w} ca=${ca} af=${af}`);

    host.writeBytes(DST_VA, src16);
    assert.equal(ex.kwfex_z3e_blend_565(DST_VA, SRC_VA, w, h, w * 2, stride, 0, 5, 11, ca, af), 0);
    assert.equal(sha256(host.readBytes(DST_VA, d16Bytes)), sha256(callOracle16(5, w, h, src16, srcInit, ca, af, { comp: 3, rs: 0, gs: 5, bs: 11, rl: 5, gl: 6, bl: 5 })), `blend_565 bgr w=${w} ca=${ca} af=${af}`);

    /* Verbatim Wine 11.0 blend_24 (tight & DWORD-aligned Win32 stride!) */
    const d24Stride = (w * 3 + 3) & ~3;
    const dst24 = new Uint8Array(d24Stride * h); fillPattern(dst24, 0x8844 ^ w ^ ca);
    host.writeBytes(DST_VA, dst24);
    assert.equal(ex.kwfex_z3e_blend_24(DST_VA, SRC_VA, w, h, d24Stride, stride, ca, af), 0);
    assert.equal(sha256(host.readBytes(DST_VA, dst24.length)), sha256(callOracle24(w, h, d24Stride, dst24, srcInit, ca, af)), `blend_24 padded w=${w} ca=${ca} af=${af}`);
  }
  {
    const dst24T = new Uint8Array(w * 3 * h); fillPattern(dst24T, 0x4488 ^ w);
    host.writeBytes(DST_VA, dst24T);
    assert.equal(ex.kwfex_z3e_blend_24(DST_VA, SRC_VA, w, h, w * 3, stride, 173, 1), 0);
    assert.equal(sha256(host.readBytes(DST_VA, dst24T.length)), sha256(callOracle24(w, h, w * 3, dst24T, srcInit, 173, 1)), `blend_24 tight w=${w}`);
  }

  /* Exhaustive all-16 Win32 GDI ROP2 modes (R2_BLACK=1 .. R2_WHITE=16) via kwfex_z3e_rop2_32! */
  const rop2Fn = [
    null,
    () => 0, (d, s) => ~(d | s), (d, s) => d & ~s, (_d, s) => ~s,
    (d, s) => ~d & s, (d) => ~d, (d, s) => d ^ s, (d, s) => ~(d & s),
    (d, s) => d & s, (d, s) => ~(d ^ s), (d) => d, (d, s) => d | ~s,
    (_d, s) => s, (d, s) => ~d | s, (d, s) => d | s, () => 0xffffffff,
  ];
  const dU32 = new Uint32Array(dstInit.buffer, dstInit.byteOffset, w * h);
  const sU32 = new Uint32Array(srcInit.buffer, srcInit.byteOffset, w * h);
  for (let r2 = 1; r2 <= 16; r2++) {
    host.writeBytes(DST_VA, dstInit);
    const sVa = (r2 === 1 || r2 === 6 || r2 === 16) ? 0n : SRC_VA; /* prove dst-only ops never touch src_va! */
    assert.equal(ex.kwfex_z3e_rop2_32(DST_VA, stride, sVa, stride, w, h, r2), 0, `rop2=${r2} w=${w}`);
    const exp = new Uint8Array(bytes), eU32 = new Uint32Array(exp.buffer);
    for (let i = 0; i < w * h; i++) eU32[i] = rop2Fn[r2](dU32[i], sU32[i]) >>> 0;
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(exp), `rop2=${r2} w=${w}`);
  }

  /* Win32 GdiTransparentBlt 32-bpp color-keyed blit (explicit alpha-byte ignore check!) */
  {
    const keyRgb = 0x00123456;
    const srcK = srcInit.slice(), sKU32 = new Uint32Array(srcK.buffer);
    if (w * h >= 1) sKU32[0] = 0xaa123456; /* matches key ignoring byte 3 (0xaa) -> must preserve dst byte 3! */
    if (w * h >= 2) sKU32[1] = 0x00123456; /* matches key with byte 3 == 0x00 -> must preserve dst byte 3! */
    if (w * h >= 3) sKU32[2] = 0xff123457; /* differs in low bit -> must copy full 0xff123457! */
    const expK = dstInit.slice(), eKU32 = new Uint32Array(expK.buffer);
    for (let i = 0; i < w * h; i++) {
      if ((sKU32[i] & 0x00ffffff) !== keyRgb) eKU32[i] = sKU32[i];
    }
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcK);
    assert.equal(ex.kwfex_z3e_transparent_blit_32(DST_VA, stride, SRC_VA, stride, w, h, 0xff123456), 0, `transparent_blit w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expK), `transparent_blit w=${w}`);
    host.writeBytes(SRC_VA, srcInit);
  }

  /* Win32 GdiGradientFill GRADIENT_FILL_RECT_H & GRADIENT_FILL_RECT_V (Q16 fixed-point!) */
  for (const vertical of [0, 1]) {
    const c0 = 0x1020e005, c1 = 0xfe8811fa;
    const nLen = vertical ? h : w;
    const chRef = (shift) => {
      const a0 = (c0 >>> shift) & 0xff, a1 = (c1 >>> shift) & 0xff;
      return { s: a0 << 16, step: Math.trunc(((a1 - a0) * 65536) / nLen) };
    };
    const rb = chRef(0), rg = chRef(8), rr = chRef(16), ra = chRef(24);
    const expG = new Uint8Array(bytes), gU32 = new Uint32Array(expG.buffer);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        const t = vertical ? y : x;
        const px =
          ((rb.s + rb.step * t) >>> 16) |
          (((rg.s + rg.step * t) >>> 16) << 8) |
          (((rr.s + rr.step * t) >>> 16) << 16) |
          (((ra.s + ra.step * t) >>> 16) << 24);
        gU32[y * w + x] = px >>> 0;
      }
    }
    host.writeBytes(DST_VA, dstInit);
    assert.equal(ex.kwfex_z3e_gradient_rect_32(DST_VA, stride, w, h, c0, c1, vertical), 0, `gradient v=${vertical} w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expG), `gradient v=${vertical} w=${w}`);
  }

  /* Win32 MaskBlt 32-bpp dst/src + 1-bpp MSB-first mask (over Z3 page_slice_rw3_span!) */
  {
    const mStride = (w + 7) >> 3;
    const mask = new Uint8Array(mStride * h); fillPattern(mask, 0x3c5a ^ w);
    const expM = dstInit.slice(), mU32 = new Uint32Array(expM.buffer);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        if (mask[y * mStride + (x >> 3)] & (0x80 >>> (x & 7))) mU32[y * w + x] = sU32[y * w + x];
      }
    }
    const MASK_VA = 0x0000444400200000n; /* DTLB slot 512: disjoint from DST/SRC/RECTS! */
    if (!host.pages.has(MASK_VA)) host.mapScattered(MASK_VA, 256 * 256);
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit); host.writeBytes(MASK_VA, mask);
    assert.equal(ex.kwfex_z3e_mask_blit_32(DST_VA, stride, SRC_VA, stride, MASK_VA, mStride, w, h), 0, `mask_blit w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expM), `mask_blit w=${w}`);
  }

  /* Straight-to-premultiplied BGRA32 alpha conversion (out-of-place & in-place!) */
  {
    const expP = new Uint8Array(bytes), pU32 = new Uint32Array(expP.buffer);
    for (let i = 0; i < w * h; i++) {
      const spx = sU32[i], a = spx >>> 24;
      const b = Math.floor(((spx & 0xff) * a + 127) / 255);
      const g = Math.floor((((spx >>> 8) & 0xff) * a + 127) / 255);
      const r = Math.floor((((spx >>> 16) & 0xff) * a + 127) / 255);
      pU32[i] = (b | (g << 8) | (r << 16) | (a << 24)) >>> 0;
    }
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
    assert.equal(ex.kwfex_z3e_premul_alpha_32(DST_VA, stride, SRC_VA, stride, w, h), 0, `premul out-of-place w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expP), `premul out-of-place w=${w}`);
    host.writeBytes(DST_VA, srcInit);
    assert.equal(ex.kwfex_z3e_premul_alpha_32(DST_VA, stride, DST_VA, stride, w, h), 0, `premul in-place w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expP), `premul in-place w=${w}`);
  }

  /* 8-bpp indexed-palette -> 32-bpp BGRA8888 (rgbReserved masked to 0x00, page-straddling pal_va!) */
  {
    const PAL_VA = 0x0000444400300f00n; /* straddles 4 KiB page boundary! DTLB slots 768..769 disjoint from DST/SRC/RECTS/MASK */
    if (!host.pages.has(PAL_VA & ~PAGE_MASK)) host.mapScattered(PAL_VA & ~PAGE_MASK, 8192);
    const palBytes = new Uint8Array(1024); fillPattern(palBytes, 0x9e3779b9);
    const palU32 = new Uint32Array(palBytes.buffer);
    const idx8 = new Uint8Array(w * h); fillPattern(idx8, 0x517cc1b7 ^ w);
    const exp8 = new Uint8Array(bytes), e8U32 = new Uint32Array(exp8.buffer);
    for (let i = 0; i < w * h; i++) e8U32[i] = (palU32[idx8[i]] & 0x00ffffff) >>> 0;
    host.writeBytes(PAL_VA, palBytes); host.writeBytes(SRC_VA, idx8); host.writeBytes(DST_VA, dstInit);
    assert.equal(ex.kwfex_z3e_convert_8_to_8888(DST_VA, stride, SRC_VA, w, PAL_VA, w, h), 0, `conv_8_8888 w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(exp8), `conv_8_8888 w=${w}`);
  }

  /* Vertical top-down <-> bottom-up 32-bpp DIB flip (out-of-place & in-place!) */
  {
    const expF = new Uint8Array(bytes);
    for (let y = 0; y < h; y++) expF.set(srcInit.subarray((h - 1 - y) * stride, (h - y) * stride), y * stride);
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
    assert.equal(ex.kwfex_z3e_flip_y_32(DST_VA, stride, SRC_VA, stride, w, h), 0, `flip_y oop w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expF), `flip_y oop w=${w}`);
    host.writeBytes(DST_VA, srcInit);
    assert.equal(ex.kwfex_z3e_flip_y_32(DST_VA, stride, DST_VA, stride, w, h), 0, `flip_y inplace w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expF), `flip_y inplace w=${w}`);
  }

  /* BGRA32 <-> RGBA32 channel swap (out-of-place, in-place, negative stride, native GCC oracle parity!) */
  {
    const expSwap = rbPal4OracleBin
      ? callRbPal4Oracle(0, w, h, stride, srcInit)
      : (() => {
          const out = srcInit.slice();
          for (let i = 0; i < out.length; i += 4) { const t = out[i]; out[i] = out[i + 2]; out[i + 2] = t; }
          return out;
        })();
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
    assert.equal(ex.kwfex_z3e_swap_rb_32(DST_VA, stride, SRC_VA, stride, w, h), 0, `swap_rb oop w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expSwap), `swap_rb oop w=${w}`);
    /* Round-trip back in-place must recover exact srcInit! */
    assert.equal(ex.kwfex_z3e_swap_rb_32(DST_VA, stride, DST_VA, stride, w, h), 0, `swap_rb inplace roundtrip w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(srcInit), `swap_rb inplace roundtrip w=${w}`);
    if (w === 15) {
      /* Unaligned mid-pixel cross-page dst/src straddle! */
      const dStr = DST_VA + 0x7fdn, sStr = SRC_VA + 0x7fen;
      host.writeBytes(dStr, dstInit); host.writeBytes(sStr, srcInit);
      assert.equal(ex.kwfex_z3e_swap_rb_32(dStr, stride, sStr, stride, w, h), 0, "swap_rb unaligned straddle oop");
      assert.equal(sha256(host.readBytes(dStr, bytes)), sha256(expSwap), "swap_rb unaligned straddle oop");
      assert.equal(ex.kwfex_z3e_swap_rb_32(dStr, stride, dStr, stride, w, h), 0, "swap_rb unaligned straddle inplace");
      assert.equal(sha256(host.readBytes(dStr, bytes)), sha256(srcInit), "swap_rb unaligned straddle inplace");
    }
  }

  /* 4-bpp 16-color indexed-palette -> 32-bpp BGRA8888 (MSB-first nibbles, rgbReserved->0x00, cross-page pal_va!) */
  {
    const PAL4_VA = 0x0000444400400fe0n; /* straddles 4 KiB boundary mid-palette! DTLB slots 1024..1025 */
    if (!host.pages.has(PAL4_VA & ~PAGE_MASK)) host.mapScattered(PAL4_VA & ~PAGE_MASK, 8192);
    const pal4 = new Uint8Array(64); fillPattern(pal4, 0x243f6a88 ^ w);
    const s4Stride = (w + 1) >> 1;
    const src4 = new Uint8Array(s4Stride * h); fillPattern(src4, 0x85a308d3 ^ w);
    const exp4 = rbPal4OracleBin
      ? callRbPal4Oracle(1, w, h, s4Stride, src4, pal4)
      : (() => {
          const out = new Uint8Array(bytes), o32 = new Uint32Array(out.buffer), p32 = new Uint32Array(pal4.buffer);
          for (let y = 0; y < h; y++) {
            for (let x = 0; x < w; x++) {
              const b = src4[y * s4Stride + (x >> 1)];
              const idx = (x & 1) ? (b & 0xf) : (b >> 4);
              o32[y * w + x] = (p32[idx] & 0x00ffffff) >>> 0;
            }
          }
          return out;
        })();
    host.writeBytes(PAL4_VA, pal4); host.writeBytes(SRC_VA, src4); host.writeBytes(DST_VA, dstInit);
    assert.equal(ex.kwfex_z3e_convert_4_to_8888(DST_VA, stride, SRC_VA, s4Stride, PAL4_VA, w, h), 0, `conv_4_8888 w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(exp4), `conv_4_8888 w=${w}`);
    if (w === 15) {
      /* Simultaneous cross-page pal + src + unaligned dst straddle! */
      const dStr = DST_VA + 0x7fdn, sStr = SRC_VA + 0x7ffn;
      host.writeBytes(PAL4_VA, pal4); host.writeBytes(sStr, src4); host.writeBytes(dStr, dstInit);
      assert.equal(ex.kwfex_z3e_convert_4_to_8888(dStr, stride, sStr, s4Stride, PAL4_VA, w, h), 0, "conv_4_8888 all-straddle");
      assert.equal(sha256(host.readBytes(dStr, bytes)), sha256(exp4), "conv_4_8888 all-straddle");
    }
    host.writeBytes(SRC_VA, srcInit);
  }

  /* Constant-alpha GdiAlphaBlend (AC_SRC_ALPHA==0, exact ((x+1)+((x+1)>>8))>>8, native GCC oracle!) */
  {
    const scas = (w === 15) ? [0, 1, 127, 173, 254, 255] : [173];
    for (const sca of scas) {
      const expC = rbPal4OracleBin
        ? callRbPal4Oracle(2, w, h, sca, srcInit, dstInit)
        : (() => {
            const out = new Uint8Array(bytes), ia = 255 - sca;
            for (let i = 0; i < bytes; i++) {
              const t = srcInit[i] * sca + dstInit[i] * ia + 1;
              out[i] = (t + (t >> 8)) >> 8;
            }
            return out;
          })();
      host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
      assert.equal(ex.kwfex_z3e_blend_const_alpha_32(DST_VA, stride, SRC_VA, stride, w, h, sca), 0, `blend_const_alpha w=${w} sca=${sca}`);
      assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expC), `blend_const_alpha w=${w} sca=${sca}`);
    }
    if (w === 15) {
      const dStr = DST_VA + 0x7fdn, sStr = SRC_VA + 0x7fen;
      const expCS = rbPal4OracleBin ? callRbPal4Oracle(2, w, h, 173, srcInit, dstInit) : null;
      host.writeBytes(dStr, dstInit); host.writeBytes(sStr, srcInit);
      assert.equal(ex.kwfex_z3e_blend_const_alpha_32(dStr, stride, sStr, stride, w, h, 173), 0, "blend_const_alpha straddle");
      if (expCS) assert.equal(sha256(host.readBytes(dStr, bytes)), sha256(expCS), "blend_const_alpha straddle");
    }
  }

  /* 4x4 fixed-point 8.8 signed int16_t[16] BGRA color-matrix transform (cross-page mat_va, native GCC oracle!) */
  {
    const MAT_VA = 0x0000444400500ff0n; /* straddles 4 KiB page boundary mid-matrix (16B + 16B)! DTLB slots 1280..1281 */
    if (!host.pages.has(MAT_VA & ~PAGE_MASK)) host.mapScattered(MAT_VA & ~PAGE_MASK, 8192);
    const mats = (w === 15) ? [
      /* BT.601 grayscale + alpha pass-through */
      [29, 150, 77, 0,  29, 150, 77, 0,  29, 150, 77, 0,  0, 0, 0, 256],
      /* Extreme signed overflow/underflow stress (>1.0, negative, full int16 extremes!) */
      [1024, -512, 2000, -128,  -300, 32767, -32768, 0,  512, 512, -1024, 256,  0, 0, 0, 256],
    ] : [
      /* Mixed negative + >1.0 contrast/tint/channel-remap matrix */
      [300, -80, 120, 0,  -40, 280, 90, 0,  110, 60, 320, 0,  0, 0, 0, 256],
    ];
    for (let mi = 0; mi < mats.length; mi++) {
      const mBuf = new Uint8Array(32), mdv = new DataView(mBuf.buffer);
      for (let k = 0; k < 16; k++) mdv.setInt16(k * 2, mats[mi][k], true);
      const expM = rbPal4OracleBin
        ? callRbPal4Oracle(3, w, h, stride, srcInit, mBuf)
        : (() => {
            const out = new Uint8Array(bytes), o32 = new Uint32Array(out.buffer), s32 = new Uint32Array(srcInit.buffer);
            for (let i = 0; i < w * h; i++) {
              const p = s32[i], c = [p & 0xff, (p >>> 8) & 0xff, (p >>> 16) & 0xff, p >>> 24];
              let op = 0;
              for (let r = 0; r < 4; r++) {
                let acc = 0;
                for (let k = 0; k < 4; k++) acc += mats[mi][r * 4 + k] * c[k];
                let v = acc >> 8;
                if (v < 0) v = 0; else if (v > 255) v = 255;
                op |= (v << (r * 8));
              }
              o32[i] = op >>> 0;
            }
            return out;
          })();
      host.writeBytes(MAT_VA, mBuf); host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
      assert.equal(ex.kwfex_z3e_color_matrix_32(DST_VA, stride, SRC_VA, stride, MAT_VA, w, h), 0, `color_matrix oop w=${w} m=${mi}`);
      assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expM), `color_matrix oop w=${w} m=${mi}`);
      /* In-place dst == src */
      host.writeBytes(DST_VA, srcInit);
      assert.equal(ex.kwfex_z3e_color_matrix_32(DST_VA, stride, DST_VA, stride, MAT_VA, w, h), 0, `color_matrix inplace w=${w} m=${mi}`);
      assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expM), `color_matrix inplace w=${w} m=${mi}`);
      if (w === 15 && mi === 1) {
        const dStr = DST_VA + 0x7fdn, sStr = SRC_VA + 0x7fen;
        host.writeBytes(dStr, dstInit); host.writeBytes(sStr, srcInit);
        assert.equal(ex.kwfex_z3e_color_matrix_32(dStr, stride, sStr, stride, MAT_VA, w, h), 0, "color_matrix all-straddle");
        assert.equal(sha256(host.readBytes(dStr, bytes)), sha256(expM), "color_matrix all-straddle");
      }
    }
    host.writeBytes(SRC_VA, srcInit);
  }

  /* Premultiplied BGRA32 Porter-Duff compositing (modes 0..3: SRC_OVER, DST_OVER, SRC_IN, SRC_OUT) */
  for (let pmode = 0; pmode < 4; pmode++) {
    const expPd = rbPal4OracleBin
      ? callRbPal4Oracle(4, w, h, pmode, srcInit, dstInit)
      : (() => {
          const out = new Uint8Array(bytes);
          for (let i = 0; i < w * h; i++) {
            const sa = srcInit[i * 4 + 3], da = dstInit[i * 4 + 3];
            for (let c = 0; c < 4; c++) {
              const sc = srcInit[i * 4 + c], dc = dstInit[i * 4 + c];
              let t, oc;
              if (pmode === 0) { t = dc * (255 - sa) + 1; oc = sc + ((t + (t >> 8)) >> 8); }
              else if (pmode === 1) { t = sc * (255 - da) + 1; oc = dc + ((t + (t >> 8)) >> 8); }
              else if (pmode === 2) { t = sc * da + 1; oc = (t + (t >> 8)) >> 8; }
              else { t = sc * (255 - da) + 1; oc = (t + (t >> 8)) >> 8; }
              out[i * 4 + c] = oc > 255 ? 255 : oc;
            }
          }
          return out;
        })();
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
    assert.equal(ex.kwfex_z3e_porter_duff_32(DST_VA, stride, SRC_VA, stride, w, h, pmode), 0, `porter_duff mode=${pmode} w=${w}`);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expPd), `porter_duff mode=${pmode} w=${w}`);
    if (w === 15 && pmode === 0) {
      const dStr = DST_VA + 0x7fdn, sStr = SRC_VA + 0x7fen;
      host.writeBytes(dStr, dstInit); host.writeBytes(sStr, srcInit);
      assert.equal(ex.kwfex_z3e_porter_duff_32(dStr, stride, sStr, stride, w, h, 0), 0, "porter_duff straddle");
      assert.equal(sha256(host.readBytes(dStr, bytes)), sha256(expPd), "porter_duff straddle");
    }
  }

  host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_solid_32(DST_VA, w, h, stride, 0, 0x11223344), 0);
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(callOracle(7, w, h, dstInit, srcInit, 0, 0x11223344)), `solid_32 w=${w}`);

  host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_copy_rect_32(DST_VA, SRC_VA, w, h, stride, stride), 0);
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(callOracle(9, w, h, dstInit, srcInit)), `copy_rect_32 w=${w}`);

  host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_rop_xor_32(DST_VA, SRC_VA, w, h, stride, stride), 0);
  const expXor = new Uint8Array(bytes), expOr = new Uint8Array(bytes), expAnd = new Uint8Array(bytes), expNot = new Uint8Array(bytes);
  for (let i = 0; i < bytes; i++) {
    expXor[i] = dstInit[i] ^ srcInit[i];
    expOr[i]  = dstInit[i] | srcInit[i];
    expAnd[i] = dstInit[i] & srcInit[i];
    expNot[i] = (~dstInit[i]) & 0xff;
  }
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expXor), `rop_xor_32 w=${w}`);
  host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_rop_or_32(DST_VA, SRC_VA, w, h, stride, stride), 0);
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expOr), `rop_or_32 w=${w}`);
  host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_rop_and_32(DST_VA, SRC_VA, w, h, stride, stride), 0);
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expAnd), `rop_and_32 w=${w}`);
  host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_rop_not_32(DST_VA, w, h, stride), 0);
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expNot), `rop_not_32 w=${w}`);

  /* Verbatim Wine 11.0 draw_subpixel_glyph_8888 (ClearType RGB mask, byte 3 preserved iff glyph==0!) */
  {
    const textPx = 0x0012a8e4;
    const tr = (textPx >>> 16) & 0xff, tg = (textPx >>> 8) & 0xff, tb = textPx & 0xff;
    const glyph = srcInit.slice();
    const gdv = new DataView(glyph.buffer);
    if (w * h >= 2) gdv.setUint32(0, 0, true); /* explicit glyph == 0 sentinel */
    const expTxt = dstInit.slice();
    const edv = new DataView(expTxt.buffer), ddv = new DataView(dstInit.buffer);
    for (let i = 0; i < w * h; i++) {
      const gpx = gdv.getUint32(i * 4, true);
      if (gpx === 0) continue;
      const dpx = ddv.getUint32(i * 4, true);
      const ab = gpx & 0xff, ag = (gpx >>> 8) & 0xff, ar = (gpx >>> 16) & 0xff;
      const db = dpx & 0xff, dg = (dpx >>> 8) & 0xff, dr = (dpx >>> 16) & 0xff;
      const rb = Math.floor((tb * ab + db * (255 - ab) + 127) / 255);
      const rg = Math.floor((tg * ag + dg * (255 - ag) + 127) / 255);
      const rr = Math.floor((tr * ar + dr * (255 - ar) + 127) / 255);
      edv.setUint32(i * 4, (rr << 16) | (rg << 8) | rb, true);
    }
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, glyph);
    assert.equal(ex.kwfex_z3e_draw_subpixel_glyph_8888(DST_VA, SRC_VA, w, h, stride, stride, textPx), 0);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expTxt), `draw_subpixel_glyph_8888 w=${w}`);
    if (textOracleBin) {
      assert.equal(sha256(expTxt), sha256(callTextOracle(1, w, h, textPx, dstInit, glyph)), `subpixel_oracle w=${w}`);
    }

    /* Verbatim Wine 11.0 8-bit grayscale glyph mask compositing (blend_color / blend_subpixel)! */
    const grayMask = new Uint8Array(w * h); fillPattern(grayMask, 0x6a6a ^ w);
    if (w * h >= 1) grayMask[0] = 0;       /* explicit alpha==0 sentinel (must keep dst byte 3!) */
    if (w * h >= 2) grayMask[1] = 255;     /* explicit alpha==255 sentinel (byte 3 -> 0!) */
    if (w * h >= 8) { grayMask[4] = 0; grayMask[5] = 0; grayMask[6] = 0; grayMask[7] = 0; } /* m4==0 fast skip! */
    const expGray = dstInit.slice();
    const egdv = new DataView(expGray.buffer);
    for (let i = 0; i < w * h; i++) {
      const a = grayMask[i];
      if (a === 0) continue;
      const dpx = ddv.getUint32(i * 4, true);
      const db = dpx & 0xff, dg = (dpx >>> 8) & 0xff, dr = (dpx >>> 16) & 0xff;
      const rb = Math.floor((tb * a + db * (255 - a) + 127) / 255);
      const rg = Math.floor((tg * a + dg * (255 - a) + 127) / 255);
      const rr = Math.floor((tr * a + dr * (255 - a) + 127) / 255);
      egdv.setUint32(i * 4, (rr << 16) | (rg << 8) | rb, true);
    }
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, grayMask);
    assert.equal(ex.kwfex_z3e_draw_gray_glyph_8888(DST_VA, SRC_VA, w, h, stride, w, textPx), 0);
    const gotGray = host.readBytes(DST_VA, bytes);
    assert.equal(sha256(gotGray), sha256(expGray), `draw_gray_glyph_8888 w=${w}`);
    if (textOracleBin) {
      assert.equal(sha256(gotGray), sha256(callTextOracle(0, w, h, textPx, dstInit, grayMask)), `gray_oracle w=${w}`);
    }
    host.writeBytes(SRC_VA, srcInit);
  }

  /* Verbatim Wine 11.0 convert_to_8888 case 1 (1-bpp MSB-first monochrome mask expansion!) */
  {
    const s1Stride = (w + 7) >> 3;
    const src1 = new Uint8Array(s1Stride * h); fillPattern(src1, 0x1b1b ^ w);
    const c0 = 0x00102030, c1 = 0x00d0e0f0;
    const exp1 = new Uint8Array(bytes);
    const e1dv = new DataView(exp1.buffer);
    for (let y = 0; y < h; y++) {
      for (let x = 0; x < w; x++) {
        e1dv.setUint32((y * w + x) * 4, (src1[y * s1Stride + (x >> 3)] & (0x80 >>> (x & 7))) ? c1 : c0, true);
      }
    }
    host.writeBytes(SRC_VA, src1); host.writeBytes(DST_VA, dstInit);
    assert.equal(ex.kwfex_z3e_convert_1_to_8888_v128(DST_VA, SRC_VA, w, h, stride, s1Stride, c0, c1), 0);
    assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(exp1), `conv_1_8888_v128 w=${w}`);
    host.writeBytes(SRC_VA, srcInit);
  }

  /* conv_555 & conv_565 */
  const exp555 = new Uint8Array(bytes), exp565 = new Uint8Array(bytes);
  const dv16 = new DataView(src16.buffer), dvE555 = new DataView(exp555.buffer), dvE565 = new DataView(exp565.buffer);
  for (let i = 0; i < w * h; i++) {
    const v = dv16.getUint16(i * 2, true);
    dvE555.setUint32(i * 4, ((v << 9) & 0xf80000) | ((v << 4) & 0x070000) | ((v << 6) & 0x00f800) | ((v << 1) & 0x000700) | ((v << 3) & 0x0000f8) | ((v >> 2) & 0x000007), true);
    const r5 = (v >> 11) & 0x1f, g6 = (v >> 5) & 0x3f, b5 = v & 0x1f;
    dvE565.setUint32(i * 4, (((r5 << 3) | (r5 >> 2)) << 16) | (((g6 << 2) | (g6 >> 4)) << 8) | ((b5 << 3) | (b5 >> 2)), true);
  }
  host.writeBytes(SRC_VA, src16); host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_convert_555_to_8888(DST_VA, SRC_VA, w, h, stride, w * 2), 0);
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(exp555), `conv_555 w=${w}`);
  host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_convert_565_to_8888(DST_VA, SRC_VA, w, h, stride, w * 2, 11, 5, 0), 0);
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(exp565), `conv_565 w=${w}`);

  /* Round-trips: 565 -> 8888 -> 565 and 8888 -> 24 -> 8888 */
  host.writeBytes(SRC_VA, exp565); host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_convert_8888_to_565(DST_VA, SRC_VA, w, h, w * 2, stride, 11, 5, 0), 0);
  assert.equal(sha256(host.readBytes(DST_VA, w * h * 2)), sha256(src16), `rt_565 w=${w}`);

  host.writeBytes(SRC_VA, srcInit); host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_convert_8888_to_24(DST_VA, SRC_VA, w, h, w * 3, stride), 0);
  const exp24 = new Uint8Array(w * h * 3), expRt = new Uint8Array(bytes);
  for (let i = 0; i < w * h; i++) {
    exp24[i * 3] = srcInit[i * 4]; exp24[i * 3 + 1] = srcInit[i * 4 + 1]; exp24[i * 3 + 2] = srcInit[i * 4 + 2];
    expRt[i * 4] = srcInit[i * 4]; expRt[i * 4 + 1] = srcInit[i * 4 + 1]; expRt[i * 4 + 2] = srcInit[i * 4 + 2]; expRt[i * 4 + 3] = 0;
  }
  assert.equal(sha256(host.readBytes(DST_VA, w * h * 3)), sha256(exp24), `conv_8888_24 w=${w}`);
  host.writeBytes(SRC_VA, exp24); host.writeBytes(DST_VA, dstInit);
  assert.equal(ex.kwfex_z3e_convert_24_to_8888(DST_VA, SRC_VA, w, h, stride, w * 3), 0);
  assert.equal(sha256(host.readBytes(DST_VA, bytes)), sha256(expRt), `rt_24 w=${w}`);

  const psHits = u64(ex.kwfex_inline_stats(IDX_PS_HITS));
  const psMisses = u64(ex.kwfex_inline_stats(IDX_PS_MISSES));
  assert.ok(psHits > 0n, `expected page_slice_hits > 0 at w=${w}`);
  assert.equal(psMisses, 0n, `expected page_slice_misses === 0 at w=${w}, got ${psMisses}`);
  assert.equal(host.cCalls, 0);
  assert.equal(host.bindCalls, 0);
  assert.equal(host.checkWriteCalls, 0);
}

/* 1b. 90-degree CW/CCW rotation parity across odd/non-square dimensions + CW->CCW identity + straddles! */
for (const [sw, sh] of [[1, 1], [3, 5], [7, 4], [15, 9], [64, 64], [256, 256]]) {
  const sStr = sw * 4, dStr = sh * 4, nBytes = sw * sh * 4;
  const srcR = new Uint8Array(nBytes); fillPattern(srcR, 0x71e2d3c4 ^ (sw * 31 + sh));
  const dstZ = new Uint8Array(nBytes);
  for (const cw of [1, 0]) {
    const expR = rbPal4OracleBin
      ? callRbPal4Oracle(cw ? 5 : 6, sw, sh, sStr, srcR)
      : (() => {
          const out = new Uint8Array(nBytes), o32 = new Uint32Array(out.buffer), s32 = new Uint32Array(srcR.buffer);
          for (let y = 0; y < sh; y++) {
            for (let x = 0; x < sw; x++) {
              const dy = cw ? x : (sw - 1 - x), dx = cw ? (sh - 1 - y) : y;
              o32[dy * sh + dx] = s32[y * sw + x];
            }
          }
          return out;
        })();
    host.writeBytes(SRC_VA, srcR); host.writeBytes(DST_VA, dstZ);
    assert.equal(ex.kwfex_z3e_rotate90_32(DST_VA, dStr, SRC_VA, sStr, sw, sh, cw), 0, `rotate90 cw=${cw} ${sw}x${sh}`);
    assert.equal(sha256(host.readBytes(DST_VA, nBytes)), sha256(expR), `rotate90 cw=${cw} ${sw}x${sh}`);
    if (sw === 15 && sh === 9) {
      /* Cross-page unaligned dst/src straddle! */
      const dP = DST_VA + 0x7fdn, sP = SRC_VA + 0x7fen;
      host.writeBytes(dP, dstZ); host.writeBytes(sP, srcR);
      assert.equal(ex.kwfex_z3e_rotate90_32(dP, dStr, sP, sStr, sw, sh, cw), 0, `rotate90 straddle cw=${cw}`);
      assert.equal(sha256(host.readBytes(dP, nBytes)), sha256(expR), `rotate90 straddle cw=${cw}`);
    }
  }
  /* Round-trip CW then CCW must recover exact srcR! */
  host.writeBytes(SRC_VA, srcR);
  assert.equal(ex.kwfex_z3e_rotate90_32(DST_VA, dStr, SRC_VA, sStr, sw, sh, 1), 0, `rot90 rt cw ${sw}x${sh}`);
  host.writeBytes(SRC_VA, dstZ);
  assert.equal(ex.kwfex_z3e_rotate90_32(SRC_VA, sStr, DST_VA, dStr, sh, sw, 0), 0, `rot90 rt ccw ${sw}x${sh}`);
  assert.equal(sha256(host.readBytes(SRC_VA, nBytes)), sha256(srcR), `rot90 CW->CCW identity ${sw}x${sh}`);
}

/* 1c. Batched poly_span_fill_32 (HRGN/Polygon/Ellipse scanlines, page-straddling 12B spans!) & 3x3 box blur! */
const SPANS_VA = 0x0000444400600ff4n; /* splits mid-span across 4 KiB page! DTLB slots 1536..1537 */
if (!host.pages.has(SPANS_VA & ~PAGE_MASK)) host.mapScattered(SPANS_VA & ~PAGE_MASK, 8192);
const packSpans = (list) => {
  const b = new Uint8Array(list.length * 12), dv = new DataView(b.buffer);
  for (let i = 0; i < list.length; i++) {
    dv.setInt32(i * 12, list[i][0], true);
    dv.setInt32(i * 12 + 4, list[i][1], true);
    dv.setInt32(i * 12 + 8, list[i][2], true);
  }
  return b;
};
const POLY_BATCH_64 = [];
for (let y = 0; y < 64; y++) {
  const half = Math.max(1, 31 - Math.abs(y - 31));
  POLY_BATCH_64.push([y, 32 - half, 32 + half]);
}
{
  const RW = 64, RH = 64, RS = RW * 4, RB = RS * RH;
  const dstBase = new Uint8Array(RB); fillPattern(dstBase, 0x31415926);
  const mixSpans = [[0, 0, 1], [1, 5, 5], [2, 10, 9], [3, 1, 63], [17, 7, 45], [63, 2, 19]];
  for (const [label, list, color] of [
    ["mixed_non_uniform", mixSpans, 0x11223344],
    ["mixed_uniform_byte", mixSpans, 0x55555555],
    ["diamond_64", POLY_BATCH_64, 0x77aa33ee],
  ]) {
    const exp = dstBase.slice(), edv = new DataView(exp.buffer);
    for (const [y, x0, x1] of list) {
      for (let x = x0; x < x1; x++) edv.setUint32((y * RW + x) * 4, color >>> 0, true);
    }
    host.writeBytes(DST_VA, dstBase);
    host.writeBytes(SPANS_VA, packSpans(list));
    ex.kwfex_inline_reset_stats();
    ex.kwfex_inline_bind_tlb(host.tlbRBase, host.tlbWBase, 1);
    assert.equal(ex.kwfex_z3e_poly_span_fill_32(DST_VA, RS, SPANS_VA, list.length, color), 0, `poly_span ${label}`);
    assert.equal(sha256(host.readBytes(DST_VA, RB)), sha256(exp), `poly_span ${label}`);
  }
  /* Empty span batch */
  host.writeBytes(DST_VA, dstBase);
  assert.equal(ex.kwfex_z3e_poly_span_fill_32(DST_VA, RS, SPANS_VA, 0, 0xdeadbeef), 0);
  assert.equal(sha256(host.readBytes(DST_VA, RB)), sha256(dstBase));
  /* Keep 64-span diamond resident for batch64 timing below */
  host.writeBytes(SPANS_VA, packSpans(POLY_BATCH_64));
}

/* Exact 3x3 RGBA box blur across odd/non-square/multi-strip (>256px) dimensions + straddles! */
for (const [bw, bh] of [[1, 1], [2, 2], [3, 5], [7, 4], [15, 9], [64, 64], [256, 256], [260, 5]]) {
  const bs = bw * 4, bBytes = bs * bh;
  const srcB = new Uint8Array(bBytes); fillPattern(srcB, 0x27182818 ^ (bw * 17 + bh));
  const dstZ = new Uint8Array(bBytes);
  const expB = rbPal4OracleBin
    ? callRbPal4Oracle(7, bw, bh, bs, srcB)
    : (() => {
        const out = new Uint8Array(bBytes);
        for (let y = 0; y < bh; y++) {
          for (let x = 0; x < bw; x++) {
            const sum = [0, 0, 0, 0];
            for (let dy = -1; dy <= 1; dy++) {
              const sy = Math.min(bh - 1, Math.max(0, y + dy));
              for (let dx = -1; dx <= 1; dx++) {
                const sx = Math.min(bw - 1, Math.max(0, x + dx));
                for (let c = 0; c < 4; c++) sum[c] += srcB[(sy * bw + sx) * 4 + c];
              }
            }
            for (let c = 0; c < 4; c++) out[(y * bw + x) * 4 + c] = Math.floor((sum[c] + 4) / 9);
          }
        }
        return out;
      })();
  host.writeBytes(SRC_VA, srcB); host.writeBytes(DST_VA, dstZ);
  assert.equal(ex.kwfex_z3e_box_blur_3x3_32(DST_VA, bs, SRC_VA, bs, bw, bh), 0, `box_blur_3x3 ${bw}x${bh}`);
  assert.equal(sha256(host.readBytes(DST_VA, bBytes)), sha256(expB), `box_blur_3x3 ${bw}x${bh}`);
  if (bw === 15 && bh === 9) {
    const dP = DST_VA + 0x7fdn, sP = SRC_VA + 0x7fen;
    host.writeBytes(dP, dstZ); host.writeBytes(sP, srcB);
    assert.equal(ex.kwfex_z3e_box_blur_3x3_32(dP, bs, sP, bs, bw, bh), 0, "box_blur_3x3 straddle");
    assert.equal(sha256(host.readBytes(dP, bBytes)), sha256(expB), "box_blur_3x3 straddle");
  }
}

/* Colored 8-bpp alpha-mask glyph/icon tinting onto BGRA32 (native GCC oracle mode 8!) */
for (const [tw, th, colorArgb] of [
  [1, 1, 0xff12a8e4], [3, 5, 0x80ff4422], [7, 4, 0x00112233],
  [15, 9, 0xffe09010], [64, 64, 0xcc22bb88], [256, 256, 0xff3366cc],
]) {
  const ds = tw * 4, dBytes = ds * th;
  const dstT = new Uint8Array(dBytes); fillPattern(dstT, 0x13579bdf ^ tw);
  const maskT = new Uint8Array(tw * th); fillPattern(maskT, 0x2468ace0 ^ th);
  const expT = rbPal4OracleBin
    ? callRbPal4Oracle(8, tw, th, colorArgb, maskT, dstT)
    : (() => {
        const out = dstT.slice(), ca = colorArgb >>> 24;
        const tint = [colorArgb & 0xff, (colorArgb >>> 8) & 0xff, (colorArgb >>> 16) & 0xff, 255];
        for (let i = 0; i < tw * th; i++) {
          const ta = maskT[i] * ca + 1, a = (ta + (ta >> 8)) >> 8, ia = 255 - a;
          for (let c = 0; c < 4; c++) {
            const t = tint[c] * a + dstT[i * 4 + c] * ia + 1;
            out[i * 4 + c] = (t + (t >> 8)) >> 8;
          }
        }
        return out;
      })();
  host.writeBytes(DST_VA, dstT); host.writeBytes(SRC_VA, maskT);
  ex.kwfex_inline_reset_stats();
  ex.kwfex_inline_bind_tlb(host.tlbRBase, host.tlbWBase, 1);
  assert.equal(ex.kwfex_z3e_alpha_mask_tint_32(DST_VA, ds, SRC_VA, tw, tw, th, colorArgb >>> 0), 0, `alpha_mask_tint ${tw}x${th}`);
  assert.equal(sha256(host.readBytes(DST_VA, dBytes)), sha256(expT), `alpha_mask_tint ${tw}x${th}`);
  if (tw === 256 && th === 256) {
    /* On MockHost.mapScattered (65 dst + 17 mask non-contiguous pages): zero Zeno (3/4)^k decay! */
    const scHits = u64(ex.kwfex_inline_stats(IDX_PS_HITS));
    assert.ok(scHits > 0n && scHits <= 90n, `alpha_mask_tint scattered hits=${scHits} expected <=90 (down from 752!)`);
    /* On host-contiguous 64-page dst + 16-page mask: prove 16-page span coalescing (4 dst + 1 mask = 5 hits)! */
    const hContig = new MockHost();
    const cDst = 0x0000444400700000n, cMask = 0x0000444400800000n;
    const mapContig = (va, len) => {
      for (let p = 0n; p < BigInt(len); p += PAGE_SIZE) {
        hContig.pages.set(va + p, { off: hContig.nextHost, cowRo: false, codeMarked: false });
        hContig.nextHost += PAGE_SIZE;
        hContig.fillTlb(va + p, false);
        hContig.fillTlb(va + p, true);
      }
    };
    mapContig(cDst, dBytes);
    mapContig(cMask, tw * th * 2); /* 128 KiB (32 pages): fits both 8-bpp masks and 16-bpp RGB565 buffers! */
    hContig.writeBytes(cDst, dstT);
    hContig.writeBytes(cMask, maskT);
    const iContig = new WebAssembly.Instance(mod, hContig.imports());
    iContig.exports.kwfex_inline_reset_stats();
    iContig.exports.kwfex_inline_bind_tlb(hContig.tlbRBase, hContig.tlbWBase, 1);
    assert.equal(iContig.exports.kwfex_z3e_alpha_mask_tint_32(cDst, ds, cMask, tw, tw, th, colorArgb >>> 0), 0);
    assert.equal(sha256(hContig.readBytes(cDst, dBytes)), sha256(expT), "alpha_mask_tint contig 256x256");
    const cHits = u64(iContig.exports.kwfex_inline_stats(IDX_PS_HITS));
    assert.ok(cHits > 0n && cHits <= 6n, `16-page span coalescing contig hits=${cHits} expected <=6`);
    console.log(`MULTI_Z3E_SPAN16_CHECK alpha_mask_tint_256x256 contig_hits=${cHits} scattered_hits=${scHits}`);

    /* MULTI_Z3E_DUAL_CURSOR_CHECK: prove zero Zeno (r)^k decay across gray_glyph, conv_8, conv_565, conv_8888_565! */
    const cPal = 0x0000444400880000n;
    mapContig(cPal, 4096);
    const palInit = new Uint8Array(1024); fillPattern(palInit, 0x9e3779b9);
    hContig.writeBytes(cPal, palInit);
    const checkDc = (name, fn, maxHits = 8n) => {
      iContig.exports.kwfex_inline_reset_stats();
      iContig.exports.kwfex_inline_bind_tlb(hContig.tlbRBase, hContig.tlbWBase, 1);
      assert.equal(fn(), 0, `dual_cursor ${name}`);
      const h = u64(iContig.exports.kwfex_inline_stats(IDX_PS_HITS));
      assert.ok(h > 0n && h <= maxHits, `dual_cursor ${name} hits=${h} expected <=${maxHits}`);
      return Number(h);
    };
    const dcHits = {
      alpha_mask_tint_32: Number(cHits),
      gray_glyph_8888: checkDc("gray_glyph_8888", () => iContig.exports.kwfex_z3e_draw_gray_glyph_8888(cDst, cMask, 256, 256, 1024, 256, 0x0012a8e4)),
      conv_8_8888: checkDc("conv_8_8888", () => iContig.exports.kwfex_z3e_convert_8_to_8888(cDst, 1024, cMask, 256, cPal, 256, 256)),
      conv_565_8888: checkDc("conv_565_8888", () => iContig.exports.kwfex_z3e_convert_565_to_8888(cDst, cMask, 256, 256, 1024, 512, 11, 5, 0)),
      conv_8888_565: checkDc("conv_8888_565", () => iContig.exports.kwfex_z3e_convert_8888_to_565(cMask, cDst, 256, 256, 512, 1024, 11, 5, 0)),
    };
    console.log("MULTI_Z3E_DUAL_CURSOR_CHECK " + JSON.stringify(dcHits));
  }
  if (tw === 15 && th === 9) {
    const dP = DST_VA + 0x7fdn, mP = SRC_VA + 0x7ffn;
    host.writeBytes(dP, dstT); host.writeBytes(mP, maskT);
    assert.equal(ex.kwfex_z3e_alpha_mask_tint_32(dP, ds, mP, tw, tw, th, colorArgb >>> 0), 0, "alpha_mask_tint straddle");
    assert.equal(sha256(host.readBytes(dP, dBytes)), sha256(expT), "alpha_mask_tint straddle");
  }
}

/* 2. Stretch up & shrink down parity (integer 2x/0.5x v128 + non-integer Wine DDA ratios!) */
{
  const srcBig = new Uint8Array(256 * 256 * 4); fillPattern(srcBig, 0x7777);
  host.writeBytes(SRC_VA, srcBig);
  for (const [dw, dh, sw, sh, lbl] of [
    [256, 256, 128, 128, "stretch_up_32 128->256"],
    [64,  64,  128, 128, "shrink_dn_32 128->64"],
    [128, 128, 256, 256, "shrink_dn_32 256->128"],
    [29,  17,  13,  9,   "stretch_dda 13x9->29x17"],
    [100, 64,  64,  48,  "stretch_dda 64x48->100x64"],
    [173, 99,  256, 128, "shrink_dda 256x128->173x99"],
  ]) {
    assert.equal(ex.kwfex_z3e_stretch_32(DST_VA, SRC_VA, dw, dh, dw * 4, sw, sh, sw * 4), 0, lbl);
    assert.equal(sha256(host.readBytes(DST_VA, dw * dh * 4)), stretchRef(srcBig.subarray(0, sw * sh * 4), dw, dh, sw, sh), lbl);
  }

  /* 2b. 2x2 bilinear 32-bpp BGRA stretch (8.8 fixed-point exact parity!) */
  const bilinLerp = (a, b, ifw, fw) => (
    (((a & 0xff) * ifw + (b & 0xff) * fw) >>> 8) |
    (((((a >>> 8) & 0xff) * ifw + ((b >>> 8) & 0xff) * fw) >>> 8) << 8) |
    (((((a >>> 16) & 0xff) * ifw + ((b >>> 16) & 0xff) * fw) >>> 8) << 16) |
    (((((a >>> 24) & 0xff) * ifw + ((b >>> 24) & 0xff) * fw) >>> 8) << 24)
  ) >>> 0;
  const bilinRef = (src, dw, dh, sw, sh) => {
    const sU = new Uint32Array(src.buffer, src.byteOffset, sw * sh);
    const out = new Uint8Array(dw * dh * 4), oU = new Uint32Array(out.buffer);
    const uStep = (sw > 1 && dw > 1) ? Math.trunc(((sw - 1) * 256) / (dw - 1)) : 0;
    const vStep = (sh > 1 && dh > 1) ? Math.trunc(((sh - 1) * 256) / (dh - 1)) : 0;
    for (let dy = 0; dy < dh; dy++) {
      const v = dy * vStep, sy0 = v >> 8, fy = v & 255, ify = 256 - fy, sy1 = sy0 + 1 < sh ? sy0 + 1 : sy0;
      for (let dx = 0; dx < dw; dx++) {
        const u = dx * uStep, sx0 = u >> 8, fx = u & 255, ifx = 256 - fx, sx1 = sx0 + 1 < sw ? sx0 + 1 : sx0;
        const top = bilinLerp(sU[sy0 * sw + sx0], sU[sy0 * sw + sx1], ifx, fx);
        const bot = bilinLerp(sU[sy1 * sw + sx0], sU[sy1 * sw + sx1], ifx, fx);
        oU[dy * dw + dx] = (sy1 !== sy0 && fy !== 0) ? bilinLerp(top, bot, ify, fy) : top;
      }
    }
    return sha256(out);
  };
  for (const [dw, dh, sw, sh, lbl] of [
    [5, 4, 1, 1, "bilin 1x1->5x4"],
    [29, 17, 13, 9, "bilin 13x9->29x17"],
    [100, 64, 64, 48, "bilin 64x48->100x64"],
    [173, 99, 256, 128, "bilin 256x128->173x99"],
    [256, 256, 128, 128, "bilin 128->256"],
    [128, 128, 256, 256, "bilin 256->128"],
  ]) {
    assert.equal(ex.kwfex_z3e_bilinear_stretch_32(DST_VA, dw * 4, SRC_VA, sw * 4, dw, dh, sw, sh), 0, lbl);
    assert.equal(sha256(host.readBytes(DST_VA, dw * dh * 4)), bilinRef(srcBig.subarray(0, sw * sh * 4), dw, dh, sw, sh), lbl);
  }
}

/* 3. Overlapping copy_rect_32_memmove (H +/-4/+/-12, dst==src, V +/-1 row, diagonal) via Z3 page_slice_copy_overlap! */
const overlapCases = [];
{
  const OW = 64, OH = 32, OS = OW * 4, OB = OS * OH;
  const buf = new Uint8Array(OB + 4096);
  fillPattern(buf, 0x9999);
  const BASE = DST_VA; /* starts at +0x800 so rows span multiple 4 KiB pages! */
  for (const [label, dOff, sOff] of [
    ["Self_exact", 0, 0],
    ["H_right_+4", 4, 0],
    ["H_right_+12", 12, 0],
    ["H_left_-4", 0, 4],
    ["H_left_-12", 0, 12],
    ["V_down_+1row", OS, 0],
    ["V_up_-1row", 0, OS],
    ["Diag_+1row_+4", OS + 4, 0],
    ["Diag_-1row_-4", 0, OS + 4],
  ]) {
    host.writeBytes(BASE, buf);
    const ref = buf.slice();
    const dw = 60, dh = 28;
    const revY = dOff > sOff;
    for (let yi = 0; yi < dh; yi++) {
      const y = revY ? (dh - 1 - yi) : yi;
      const ds = dOff + y * OS, ss = sOff + y * OS;
      ref.copyWithin(ds, ss, ss + dw * 4);
    }
    ex.kwfex_inline_reset_stats();
    ex.kwfex_inline_bind_tlb(host.tlbRBase, host.tlbWBase, 1);
    assert.equal(ex.kwfex_z3e_copy_rect_32_memmove(BASE + BigInt(dOff), BASE + BigInt(sOff), dw, dh, OS, OS), 0, label);
    assert.equal(sha256(host.readBytes(BASE, buf.length)), sha256(ref), `memmove ${label}`);
    if (dOff !== sOff) {
      assert.ok(u64(ex.kwfex_inline_stats(IDX_PS_HITS)) > 0n, `memmove ${label} hits>0`);
    }
    assert.equal(u64(ex.kwfex_inline_stats(IDX_PS_MISSES)), 0n, `memmove ${label} misses===0`);
    overlapCases.push(label);
  }
}

/* 3b. Batch multi-rect solid_rects_32 (clipped GDI fill + page-straddling rects[] + negative stride + atomic fault stop!) */
const RECTS_VA = 0x0000444400100000n; /* DTLB slot 256: disjoint from DST_VA (0..64) & SRC_VA (4661..4725) */
const BATCH_16_RECTS = [
  [0, 0, 12, 8], [16, 2, 30, 10], [32, 4, 48, 12], [50, 0, 64, 6],
  [2, 14, 18, 22], [20, 16, 36, 26], [38, 14, 54, 24], [56, 18, 64, 30],
  [0, 32, 14, 40], [18, 34, 34, 44], [36, 32, 52, 42], [54, 34, 63, 46],
  [1, 48, 17, 56], [19, 50, 35, 60], [37, 48, 53, 58], [55, 50, 64, 64],
];
function packRects(list) {
  const b = new Uint8Array(list.length * 16);
  const dv = new DataView(b.buffer);
  for (let i = 0; i < list.length; i++) {
    dv.setInt32(i * 16, list[i][0], true);
    dv.setInt32(i * 16 + 4, list[i][1], true);
    dv.setInt32(i * 16 + 8, list[i][2], true);
    dv.setInt32(i * 16 + 12, list[i][3], true);
  }
  return b;
}
function solidRectsRef(dstInit, w, h, stride, rects, ropAnd, ropXor) {
  const out = dstInit.slice();
  const dv = new DataView(out.buffer);
  for (const [l, t, r, b] of rects) {
    if (l >= r || t >= b) continue;
    for (let y = t; y < b; y++) {
      for (let x = l; x < r; x++) {
        const off = y * stride + x * 4;
        const cur = dv.getUint32(off, true);
        dv.setUint32(off, ((cur & ropAnd) ^ ropXor) >>> 0, true);
      }
    }
  }
  return sha256(out);
}
{
  const RW = 64, RH = 64, RS = RW * 4, RB = RS * RH;
  const dst64 = new Uint8Array(RB); fillPattern(dst64, 0xabcd1234);
  host.mapScattered(RECTS_VA, 8192);
  /* Clipped mix: valid, empty left>=right, empty top>=bottom, overlapping rects! */
  const clipMix = [[1, 1, 15, 7], [10, 5, 10, 12], [20, 8, 30, 8], [12, 4, 24, 14], [40, 20, 63, 45]];
  const packedMix = packRects(clipMix);
  for (const [lbl, rVa, rAnd, rXor] of [
    ["aligned_nonuniform", RECTS_VA, 0, 0x11223344],
    ["aligned_uniform", RECTS_VA, 0, 0x7a7a7a7a],
    ["aligned_masked_rop", RECTS_VA, 0x00ff00ff, 0x12345678],
    ["straddle_page_0xff8", RECTS_VA + 0xff8n, 0, 0x55aa33cc],
    ["straddle_unaligned_0xffe", RECTS_VA + 0xffen, 0, 0x89abcdef],
  ]) {
    host.writeBytes(DST_VA, dst64);
    host.writeBytes(rVa, packedMix);
    ex.kwfex_inline_reset_stats();
    ex.kwfex_inline_bind_tlb(host.tlbRBase, host.tlbWBase, 1);
    assert.equal(ex.kwfex_z3e_solid_rects_32(DST_VA, RS, rVa, clipMix.length, rAnd, rXor), 0, `solid_rects_32 ${lbl}`);
    assert.equal(sha256(host.readBytes(DST_VA, RB)), solidRectsRef(dst64, RW, RH, RS, clipMix, rAnd, rXor), `solid_rects_32 ${lbl}`);
    assert.equal(u64(ex.kwfex_inline_stats(IDX_PS_MISSES)), 0n, `solid_rects_32 ${lbl} misses===0`);
  }
  /* Empty batch (num_rects == 0) */
  host.writeBytes(DST_VA, dst64);
  assert.equal(ex.kwfex_z3e_solid_rects_32(DST_VA, RS, RECTS_VA, 0, 0, 0xdeadbeef), 0);
  assert.equal(sha256(host.readBytes(DST_VA, RB)), sha256(dst64));

  /* Negative bottom-up stride (row 0 at top byte of last row!) */
  host.writeBytes(DST_VA, dst64);
  const negRects = [[2, 1, 10, 4]];
  host.writeBytes(RECTS_VA, packRects(negRects));
  const row0NegVa = DST_VA + BigInt((RH - 1) * RS);
  assert.equal(ex.kwfex_z3e_solid_rects_32(row0NegVa, -RS, RECTS_VA, 1, 0, 0x22446688), 0);
  const expNeg = dst64.slice();
  const ndv = new DataView(expNeg.buffer);
  for (let y = 1; y < 4; y++) {
    for (let x = 2; x < 10; x++) ndv.setUint32(((RH - 1 - y) * RW + x) * 4, 0x22446688, true);
  }
  assert.equal(sha256(host.readBytes(DST_VA, RB)), sha256(expNeg), "solid_rects_32 negative stride");

  /* Grayscale glyph mask straddling a 4 KiB page boundary (m_va starts at 0x...ffd!) */
  if (textOracleBin) {
    const gw = 17, gh = 5, gs = gw * 4;
    const gm = new Uint8Array(gw * gh); fillPattern(gm, 0x4567); gm[0] = 0; gm[3] = 255;
    const gd = new Uint8Array(gs * gh); fillPattern(gd, 0x7654);
    const mStraddle = RECTS_VA + 0xffdn;
    host.writeBytes(DST_VA, gd); host.writeBytes(mStraddle, gm);
    assert.equal(ex.kwfex_z3e_draw_gray_glyph_8888(DST_VA, mStraddle, gw, gh, gs, gw, 0x0012a8e4), 0);
    assert.equal(sha256(host.readBytes(DST_VA, gd.length)), sha256(callTextOracle(0, gw, gh, 0x0012a8e4, gd, gm)), "gray_glyph straddle");
  }

  /* Write 16-rect batch into RECTS_VA for timing comparison below */
  host.writeBytes(RECTS_VA, packRects(BATCH_16_RECTS));

  /* 8x8 brush PatBlt tile fill (all 4 rop_mode, positive/negative origins, page-straddling pat_va & cross-page dst!) */
  const pat = new Uint8Array(256); fillPattern(pat, 0xfeedface);
  const pdv = new DataView(pat.buffer);
  const patRef = (dstIn, w, h, stride, xOrg, yOrg, mode) => {
    const out = dstIn.slice(), odv = new DataView(out.buffer);
    for (let y = 0; y < h; y++) {
      const py = (y + yOrg) & 7;
      for (let x = 0; x < w; x++) {
        const px = (x + xOrg) & 7;
        const off = y * stride + x * 4;
        const dv = odv.getUint32(off, true), pv = pdv.getUint32((py * 8 + px) * 4, true);
        const nv = mode === 0 ? pv : mode === 1 ? (dv ^ pv) : mode === 2 ? (dv | pv) : (dv & pv);
        odv.setUint32(off, nv >>> 0, true);
      }
    }
    return sha256(out);
  };
  for (const [w, h, pVa, xo, yo, mode] of [
    [1, 3, RECTS_VA, 0, 0, 0],
    [7, 5, RECTS_VA, 3, 5, 1],
    [15, 9, RECTS_VA + 0xff8n, -3, -5, 2],
    [64, 16, RECTS_VA + 0xffen, 5, -2, 3],
    [256, 8, RECTS_VA, -1, 7, 0],
    [256, 8, RECTS_VA, 2, 3, 1],
  ]) {
    const s = w * 4, b = new Uint8Array(s * h); fillPattern(b, 0x2468 ^ w ^ mode);
    host.writeBytes(DST_VA, b); host.writeBytes(pVa, pat);
    ex.kwfex_inline_reset_stats();
    ex.kwfex_inline_bind_tlb(host.tlbRBase, host.tlbWBase, 1);
    assert.equal(ex.kwfex_z3e_pattern_8x8_32(DST_VA, w, h, s, pVa, xo, yo, mode), 0, `pattern_8x8 w=${w} mode=${mode}`);
    assert.equal(sha256(host.readBytes(DST_VA, b.length)), patRef(b, w, h, s, xo, yo, mode), `pattern_8x8 w=${w} xo=${xo} yo=${yo} mode=${mode}`);
    assert.equal(u64(ex.kwfex_inline_stats(IDX_PS_MISSES)), 0n, `pattern_8x8 misses===0`);
  }
  host.writeBytes(RECTS_VA + 512n, pat);
}

/* 4. Negative safety & page_slice_misses accounting checks */
{
  const hNeg = new MockHost();
  const cowPage = (DST_VA + 2n * PAGE_SIZE) & ~PAGE_MASK;
  hNeg.mapScattered(DST_VA, 64 * 64 * 4, (p) => (p === cowPage ? { cowRo: true } : {}));
  hNeg.mapScattered(SRC_VA, 64 * 64 * 4);
  hNeg.mapScattered(RECTS_VA, 4096);
  const dst64 = new Uint8Array(64 * 64 * 4); fillPattern(dst64, 0x3333);
  hNeg.writeBytes(DST_VA, dst64);
  /* Rect 0 hits writable page 0; rect 1 is empty; rect 2 hits COW_RO page 2; rect 3 hits writable page 3! */
  const midBatch = [[0, 0, 8, 4], [2, 2, 2, 6], [0, 32, 8, 36], [0, 48, 8, 52]];
  const midSpans = packSpans([[0, 0, 8], [2, 5, 5], [32, 0, 8], [48, 0, 8]]);
  hNeg.writeBytes(RECTS_VA, packRects(midBatch));
  hNeg.writeBytes(RECTS_VA + 256n, midSpans);
  const iNeg = new WebAssembly.Instance(mod, hNeg.imports());
  const before = sha256(hNeg.readBytes(DST_VA, dst64.length));
  iNeg.exports.kwfex_inline_reset_stats();
  assert.equal(iNeg.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, 64, 64, 256, 173, 1, 0), -5, "COW_RO returns -5");
  assert.equal(sha256(hNeg.readBytes(DST_VA, dst64.length)), before, "COW_RO 0 bytes mutated");
  assert.equal(iNeg.exports.kwfex_z3e_swap_rb_32(cowPage, 32, SRC_VA, 32, 8, 1), -5, "swap_rb COW_RO returns -5");
  assert.equal(iNeg.exports.kwfex_z3e_convert_4_to_8888(cowPage, 32, SRC_VA, 4, RECTS_VA, 8, 1), -5, "conv_4_8888 COW_RO returns -5");
  assert.equal(iNeg.exports.kwfex_z3e_blend_const_alpha_32(cowPage, 32, SRC_VA, 32, 8, 1, 173), -5, "blend_const_alpha COW_RO returns -5");
  assert.equal(iNeg.exports.kwfex_z3e_color_matrix_32(cowPage, 32, SRC_VA, 32, RECTS_VA, 8, 1), -5, "color_matrix COW_RO returns -5");
  assert.equal(iNeg.exports.kwfex_z3e_porter_duff_32(cowPage, 32, SRC_VA, 32, 8, 1, 0), -5, "porter_duff COW_RO returns -5");
  assert.equal(iNeg.exports.kwfex_z3e_rotate90_32(cowPage, 32, SRC_VA, 32, 8, 8, 1), -5, "rotate90 COW_RO returns -5");
  assert.equal(iNeg.exports.kwfex_z3e_poly_span_fill_32(DST_VA, 256, RECTS_VA + 256n, 4, 0x11223344), -5, "poly_span mid-batch COW_RO returns -5");
  assert.equal(iNeg.exports.kwfex_z3e_box_blur_3x3_32(cowPage, 32, SRC_VA, 32, 8, 8), -5, "box_blur COW_RO returns -5");
  assert.equal(iNeg.exports.kwfex_z3e_alpha_mask_tint_32(cowPage, 32, SRC_VA, 8, 8, 1, 0xff12a8e4), -5, "alpha_mask_tint COW_RO returns -5");
  assert.equal(sha256(hNeg.readBytes(DST_VA, dst64.length)), before, "swap_rb/conv_4_8888/blend_const_alpha/color_matrix/porter_duff/rotate90/poly_span/box_blur/alpha_mask_tint COW_RO 0 bytes mutated");
  assert.equal(iNeg.exports.kwfex_z3e_solid_rects_32(DST_VA, 256, RECTS_VA, midBatch.length, 0, 0x11223344), -5, "solid_rects_32 mid-batch COW_RO returns -5");
  assert.equal(sha256(hNeg.readBytes(DST_VA, dst64.length)), before, "solid_rects_32 mid-batch COW_RO 0 bytes mutated (incl. rect 0 & rect 3!)");
  /* Unmapped rects[] page returns -1 with 0 bytes mutated */
  assert.equal(iNeg.exports.kwfex_z3e_solid_rects_32(DST_VA, 256, 0x0000333300000000n, 4, 0, 0x11223344), -1, "solid_rects_32 unmapped rects returns -1");
  assert.equal(sha256(hNeg.readBytes(DST_VA, dst64.length)), before, "solid_rects_32 unmapped rects 0 bytes mutated");

  const hCode = new MockHost();
  const codePage = (DST_VA + 2n * PAGE_SIZE) & ~PAGE_MASK;
  hCode.mapScattered(DST_VA, 64 * 64 * 4, (p) => (p === codePage ? { codeMarked: true } : {}));
  hCode.mapScattered(SRC_VA, 4096);
  hCode.mapScattered(RECTS_VA, 4096);
  hCode.writeBytes(DST_VA, dst64);
  hCode.writeBytes(RECTS_VA, packRects(midBatch));
  hCode.writeBytes(RECTS_VA + 256n, packSpans([[0, 0, 8], [2, 5, 5], [32, 0, 8], [48, 0, 8]]));
  const beforeCode = sha256(hCode.readBytes(DST_VA, dst64.length));
  const iCode = new WebAssembly.Instance(mod, hCode.imports());
  assert.equal(iCode.exports.kwfex_z3e_solid_32(codePage, 8, 1, 32, 0, 0x11223344), -6, "code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_copy_rect_32_memmove(codePage + 4n, codePage, 8, 1, 32, 32), -6, "memmove code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_stretch_32(codePage, SRC_VA, 8, 2, 32, 4, 1, 16), -6, "stretch_32_v128 code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_draw_gray_glyph_8888(codePage, SRC_VA, 8, 1, 32, 8, 0x0012a8e4), -6, "gray_glyph code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_blend_555(codePage, SRC_VA, 8, 1, 16, 32, 173, 1), -6, "blend_555 code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_blend_565(codePage, SRC_VA, 8, 1, 16, 32, 11, 5, 0, 173, 1), -6, "blend_565 code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_blend_24(codePage, SRC_VA, 8, 1, 24, 32, 173, 1), -6, "blend_24 code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_rop2_32(codePage, 32, SRC_VA, 32, 8, 1, 7), -6, "rop2_32 code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_rop2_32(codePage, 32, 0n, 32, 8, 1, 6), -6, "rop2_32 R2_NOT code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_rop2_32(DST_VA, 32, SRC_VA, 32, 8, 1, 0), 2, "rop2_32 invalid rop2=0 returns 2");
  assert.equal(iCode.exports.kwfex_z3e_rop2_32(DST_VA, 32, SRC_VA, 32, 8, 1, 17), 2, "rop2_32 invalid rop2=17 returns 2");
  assert.equal(iCode.exports.kwfex_z3e_transparent_blit_32(codePage, 32, SRC_VA, 32, 8, 1, 0x00123456), -6, "transparent_blit code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_gradient_rect_32(codePage, 32, 8, 2, 0x00112233, 0x00ccbbaa, 0), -6, "gradient_h code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_gradient_rect_32(codePage, 32, 8, 2, 0x00112233, 0x00ccbbaa, 1), -6, "gradient_v code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_mask_blit_32(codePage, 32, SRC_VA, 32, RECTS_VA, 1, 8, 1), -6, "mask_blit code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_bilinear_stretch_32(codePage, 32, SRC_VA, 16, 8, 2, 4, 2), -6, "bilinear_stretch code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_premul_alpha_32(codePage, 32, SRC_VA, 32, 8, 1), -6, "premul_alpha code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_convert_8_to_8888(codePage, 32, SRC_VA, 8, RECTS_VA, 8, 1), -6, "conv_8_8888 code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_flip_y_32(codePage, 32, SRC_VA, 32, 8, 2), -6, "flip_y code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_swap_rb_32(codePage, 32, SRC_VA, 32, 8, 1), -6, "swap_rb code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_swap_rb_32(codePage, 32, codePage, 32, 8, 1), -6, "swap_rb inplace code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_convert_4_to_8888(codePage, 32, SRC_VA, 4, RECTS_VA, 8, 1), -6, "conv_4_8888 code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_blend_const_alpha_32(codePage, 32, SRC_VA, 32, 8, 1, 173), -6, "blend_const_alpha code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_blend_const_alpha_32(DST_VA, 32, SRC_VA, 32, 8, 1, 256), 2, "blend_const_alpha invalid sca=256 returns 2");
  assert.equal(iCode.exports.kwfex_z3e_color_matrix_32(codePage, 32, SRC_VA, 32, RECTS_VA, 8, 1), -6, "color_matrix code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_color_matrix_32(codePage, 32, codePage, 32, RECTS_VA, 8, 1), -6, "color_matrix inplace code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_porter_duff_32(codePage, 32, SRC_VA, 32, 8, 1, 0), -6, "porter_duff code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_porter_duff_32(DST_VA, 32, SRC_VA, 32, 8, 1, 4), -2, "porter_duff invalid mode=4 returns -2");
  assert.equal(iCode.exports.kwfex_z3e_porter_duff_32(DST_VA, 32, SRC_VA, 32, 8, 1, -1), -2, "porter_duff invalid mode=-1 returns -2");
  assert.equal(iCode.exports.kwfex_z3e_rotate90_32(codePage, 32, SRC_VA, 32, 8, 8, 1), -6, "rotate90 code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_poly_span_fill_32(DST_VA, 256, RECTS_VA + 256n, 4, 0x11223344), -6, "poly_span mid-batch code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_box_blur_3x3_32(codePage, 32, SRC_VA, 32, 8, 8), -6, "box_blur code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_alpha_mask_tint_32(codePage, 32, SRC_VA, 8, 8, 1, 0xff12a8e4), -6, "alpha_mask_tint code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_pattern_8x8_32(codePage, 8, 1, 32, RECTS_VA, 0, 0, 0), -6, "pattern_8x8 code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_solid_rects_32(DST_VA, 256, RECTS_VA, midBatch.length, 0, 0x11223344), -6, "solid_rects_32 mid-batch code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_pattern_8x8_32(DST_VA, 8, 1, 32, 0x0000333300000000n, 0, 0, 0), -1, "pattern_8x8 unmapped pat_va returns -1");
  assert.equal(sha256(hCode.readBytes(DST_VA, dst64.length)), beforeCode, "solid_rects_32 mid-batch code_flag 0 bytes mutated (incl. rect 0 & rect 3!)");
  assert.equal(hCode.storeCalls, 0);

  const hAlias = new MockHost();
  hAlias.mapScattered(0x00007fffff900000n, 4096);
  const sharedOff = hAlias.pages.get(0x00007fffff900000n).off;
  hAlias.pages.set(0x000055555f900000n, { off: sharedOff, cowRo: false, codeMarked: false });
  hAlias.fillTlb(0x000055555f900000n, false);
  const iAlias = new WebAssembly.Instance(mod, hAlias.imports());
  iAlias.exports.kwfex_inline_reset_stats();
  assert.equal(iAlias.exports.kwfex_z3e_copy_rect_32(0x00007fffff900000n, 0x000055555f900010n, 8, 1, 32, 32), 1, "strict copy_rect_32 alias reject");
  assert.equal(u64(iAlias.exports.kwfex_inline_stats(IDX_PS_HITS)), 0n, "alias reject hits===0");
  assert.ok(u64(iAlias.exports.kwfex_inline_stats(IDX_PS_MISSES)) > 0n, "alias reject misses>0");
  /* mask_blit_32: dst vs src same-physical-page alias rejected (rc=1) while src==mask read-read alias allowed! */
  assert.equal(iAlias.exports.kwfex_z3e_mask_blit_32(0x00007fffff900000n, 32, 0x000055555f900010n, 32, 0x000055555f900010n, 1, 8, 1), 1, "mask_blit dst alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_bilinear_stretch_32(0x00007fffff900000n, 32, 0x000055555f900010n, 16, 8, 1, 4, 1), 1, "bilinear dst alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_premul_alpha_32(0x00007fffff900000n, 32, 0x000055555f900010n, 32, 8, 1), 1, "premul partial alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_convert_8_to_8888(0x00007fffff900000n, 32, 0x000055555f900010n, 8, 0x000055555f900000n, 8, 1), 1, "conv_8_8888 dst/pal alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_flip_y_32(0x00007fffff900000n, 32, 0x000055555f900010n, 32, 8, 2), 1, "flip_y partial alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_swap_rb_32(0x00007fffff900000n, 32, 0x000055555f900010n, 32, 8, 1), 1, "swap_rb partial alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_convert_4_to_8888(0x00007fffff900000n, 32, 0x000055555f900010n, 4, 0x000055555f900000n, 8, 1), 1, "conv_4_8888 dst/pal alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_convert_4_to_8888(0x00007fffff900000n, 32, 0x000055555f900000n, 4, 0x000055555f900080n, 8, 1), 1, "conv_4_8888 dst/src alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_blend_const_alpha_32(0x00007fffff900000n, 32, 0x000055555f900010n, 32, 8, 1, 173), 1, "blend_const_alpha alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_color_matrix_32(0x00007fffff900000n, 32, 0x000055555f900010n, 32, 0x000055555f900080n, 8, 1), 1, "color_matrix dst/src alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_color_matrix_32(0x00007fffff900000n, 32, 0x000055555f900080n, 32, 0x000055555f900000n, 8, 1), 1, "color_matrix dst/mat alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_porter_duff_32(0x00007fffff900000n, 32, 0x000055555f900010n, 32, 8, 1, 0), 1, "porter_duff alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_rotate90_32(0x00007fffff900000n, 32, 0x000055555f900010n, 32, 8, 8, 1), 1, "rotate90 alias reject");
  hAlias.writeBytes(0x000055555f900000n, packSpans([[0, 0, 8], [0, 0, 0]]));
  assert.equal(iAlias.exports.kwfex_z3e_poly_span_fill_32(0x00007fffff900000n, 32, 0x000055555f900000n, 2, 0x11223344), 1, "poly_span dst/spans alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_box_blur_3x3_32(0x00007fffff900000n, 32, 0x000055555f900010n, 32, 8, 8), 1, "box_blur alias reject");
  assert.equal(iAlias.exports.kwfex_z3e_alpha_mask_tint_32(0x00007fffff900000n, 32, 0x000055555f900010n, 8, 8, 1, 0xff12a8e4), 1, "alpha_mask_tint alias reject");

  /* Cold-writable dst page resolved in-place via check_write */
  const hCold = new MockHost();
  hCold.mapScattered(DST_VA, 64 * 64 * 4);
  hCold.mapScattered(SRC_VA, 64 * 64 * 4);
  const src64 = new Uint8Array(64 * 64 * 4); fillPattern(src64, 0x4444);
  hCold.writeBytes(DST_VA, dst64); hCold.writeBytes(SRC_VA, src64);
  const dv = new DataView(hCold.memory.buffer);
  for (let p = DST_VA & ~PAGE_MASK; p <= ((DST_VA + BigInt(dst64.length) - 1n) & ~PAGE_MASK); p += PAGE_SIZE) {
    dv.setBigUint64(Number(hCold.tlbWBase) + Number((p >> 12n) & DTLB_MASK) * 16, INVALID_TAG, true);
  }
  const iCold = new WebAssembly.Instance(mod, hCold.imports());
  iCold.exports.kwfex_inline_reset_stats();
  assert.equal(iCold.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, 64, 64, 256, 173, 1, 0), 0, "cold writable resolves inline");
  assert.ok(hCold.checkWriteCalls > 0);
  assert.equal(hCold.storeCalls, 0);
  assert.ok(u64(iCold.exports.kwfex_inline_stats(IDX_PS_HITS)) > 0n);
  assert.equal(sha256(hCold.readBytes(DST_VA, dst64.length)), sha256(callOracle(1, 64, 64, dst64, src64)));
}

/* 4b. H3_ATOMIC_2D_PREFLIGHT_CHECK: 256x256 (64-page) last-row y=255 COW_RO / code_flag / unmapped proof! */
let atomicPreflightUs = null;
{
  const PW = 256, PH = 256, PS = PW * 4, PB = PS * PH; /* 262,144 B = exact 64 pages */
  const P_DST = 0x00007ffff0000000n, P_SRC = 0x0000555501235000n, P_MASK = 0x0000444400200000n;
  const LAST_PAGE = P_DST + 63n * PAGE_SIZE; /* exact page holding row y=255! */
  const dInit = new Uint8Array(PB); fillPattern(dInit, 0xaaaa5555);
  const sInit = new Uint8Array(PB); fillPattern(sInit, 0x5555aaaa);
  const mInit = new Uint8Array(PW * PH); fillPattern(mInit, 0x13572468);
  const dInitSha = sha256(dInit);

  /* Clean reference hashes for post-COW restart verification */
  const hRef = new MockHost();
  hRef.mapScattered(P_DST, PB); hRef.mapScattered(P_SRC, PB); hRef.mapScattered(P_MASK, PW * PH);
  const iRef = new WebAssembly.Instance(mod, hRef.imports());
  const rx = iRef.exports;
  rx.kwfex_inline_reset_stats();
  rx.kwfex_inline_bind_tlb(hRef.tlbRBase, hRef.tlbWBase, 1);
  const cleanOps = [
    ["blend_8888", (e) => e.kwfex_z3e_blend_8888(P_DST, P_SRC, PW, PH, PS, 173, 1, 0)],
    ["solid_32", (e) => e.kwfex_z3e_solid_32(P_DST, PW, PH, PS, 0, 0x11223344)],
    ["copy_rect_32", (e) => e.kwfex_z3e_copy_rect_32(P_DST, P_SRC, PW, PH, PS, PS)],
    ["stretch_up_32", (e) => e.kwfex_z3e_stretch_32(P_DST, P_SRC, PW, PH, PS, 128, 128, 512)],
    ["alpha_mask_tint_32", (e) => e.kwfex_z3e_alpha_mask_tint_32(P_DST, PS, P_MASK, PW, PW, PH, 0xff12a8e4)],
    ["mask_blit_32", (e) => e.kwfex_z3e_mask_blit_32(P_DST, PS, P_SRC, PS, P_MASK, 32, PW, PH)],
  ];
  const refShas = {};
  for (const [name, fn] of cleanOps) {
    hRef.writeBytes(P_DST, dInit); hRef.writeBytes(P_SRC, sInit); hRef.writeBytes(P_MASK, mInit);
    assert.equal(fn(rx), 0, `atomic ref ${name}`);
    refShas[name] = sha256(hRef.readBytes(P_DST, PB));
  }

  /* Case A: last-row y=255 COW_RO (-5) -> 0 bytes mutated, then flip writable & prove same-call restart parity! */
  for (const [name, fn] of cleanOps) {
    const h = new MockHost();
    h.mapScattered(P_DST, PB, (p) => (p === LAST_PAGE ? { cowRo: true } : {}));
    h.mapScattered(P_SRC, PB); h.mapScattered(P_MASK, PW * PH);
    h.writeBytes(P_DST, dInit); h.writeBytes(P_SRC, sInit); h.writeBytes(P_MASK, mInit);
    const ins = new WebAssembly.Instance(mod, h.imports());
    ins.exports.kwfex_inline_reset_stats();
    ins.exports.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
    assert.equal(fn(ins.exports), -5, `atomic last-row COW_RO ${name}`);
    assert.equal(sha256(h.readBytes(P_DST, PB)), dInitSha, `atomic COW_RO 0 bytes mutated ${name}`);
    assert.equal(h.storeCalls, 0, `atomic COW_RO dummy_writes=0 ${name}`);
    /* Simulate Linux MM resolving COW on LAST_PAGE, then restart exact same call! */
    h.pages.get(LAST_PAGE).cowRo = false;
    h.fillTlb(LAST_PAGE, true);
    assert.equal(fn(ins.exports), 0, `atomic COW restart ${name}`);
    assert.equal(sha256(h.readBytes(P_DST, PB)), refShas[name], `atomic COW restart parity ${name}`);
  }

  /* Case B: last-row y=255 code_flag (-6) -> 0 bytes mutated, dummy_writes=0 */
  const hCf = new MockHost();
  hCf.mapScattered(P_DST, PB, (p) => (p === LAST_PAGE ? { codeMarked: true } : {}));
  hCf.mapScattered(P_SRC, PB); hCf.mapScattered(P_MASK, PW * PH);
  hCf.writeBytes(P_DST, dInit); hCf.writeBytes(P_SRC, sInit); hCf.writeBytes(P_MASK, mInit);
  const iCf = new WebAssembly.Instance(mod, hCf.imports());
  iCf.exports.kwfex_inline_reset_stats();
  iCf.exports.kwfex_inline_bind_tlb(hCf.tlbRBase, hCf.tlbWBase, 1);
  assert.equal(iCf.exports.kwfex_z3e_preflight_rect_write(P_DST, BigInt(PS), PS, PH), -6, "pf_rect_write code_flag");
  assert.equal(iCf.exports.kwfex_z3e_preflight_rect_rw(P_DST, BigInt(PS), P_SRC, BigInt(PS), PS, PH), -6, "pf_rect_rw code_flag");
  assert.equal(iCf.exports.kwfex_z3e_preflight_rect_rw3(P_DST, BigInt(PS), P_SRC, BigInt(PS), P_MASK, 32n, PS, PS, 32, PH), -6, "pf_rect_rw3 code_flag");
  for (const [name, fn] of cleanOps) {
    assert.equal(fn(iCf.exports), -6, `atomic last-row code_flag ${name}`);
  }
  assert.equal(sha256(hCf.readBytes(P_DST, PB)), dInitSha, "atomic code_flag 0 bytes mutated");
  assert.equal(hCf.storeCalls, 0, "atomic code_flag dummy_writes=0");

  /* Case C: last-row y=255 unmapped (-1) -> 0 bytes mutated, dummy_writes=0 */
  const hUn = new MockHost();
  hUn.mapScattered(P_DST, PB - 4096); /* pages 0..62 mapped, page 63 (y=255) unmapped! */
  hUn.mapScattered(P_SRC, PB); hUn.mapScattered(P_MASK, PW * PH);
  hUn.writeBytes(P_DST, dInit.subarray(0, PB - 4096)); hUn.writeBytes(P_SRC, sInit); hUn.writeBytes(P_MASK, mInit);
  const dUnSha = sha256(hUn.readBytes(P_DST, PB - 4096));
  const iUn = new WebAssembly.Instance(mod, hUn.imports());
  iUn.exports.kwfex_inline_reset_stats();
  iUn.exports.kwfex_inline_bind_tlb(hUn.tlbRBase, hUn.tlbWBase, 1);
  assert.equal(iUn.exports.kwfex_z3e_preflight_rect_read(P_DST, BigInt(PS), PS, PH), -1, "pf_rect_read unmapped");
  assert.equal(iUn.exports.kwfex_z3e_preflight_rect_write(P_DST, BigInt(PS), PS, PH), -1, "pf_rect_write unmapped");
  assert.equal(iUn.exports.kwfex_z3e_preflight_rect_rw(P_DST, BigInt(PS), P_SRC, BigInt(PS), PS, PH), -1, "pf_rect_rw unmapped");
  assert.equal(iUn.exports.kwfex_z3e_preflight_rect_rw3(P_DST, BigInt(PS), P_SRC, BigInt(PS), P_MASK, 32n, PS, PS, 32, PH), -1, "pf_rect_rw3 unmapped");
  for (const [name, fn] of cleanOps) {
    assert.equal(fn(iUn.exports), -1, `atomic last-row unmapped ${name}`);
  }
  assert.equal(sha256(hUn.readBytes(P_DST, PB - 4096)), dUnSha, "atomic unmapped 0 bytes mutated");
  assert.equal(hUn.storeCalls, 0, "atomic unmapped dummy_writes=0");

  /* Warm timing: 1 Wasm 2D preflight call vs 256 per-row JS->Wasm preflight calls (v8_mock_tlb_only!) */
  const tMed = (f, wu = 100, it = 100) => {
    for (let i = 0; i < wu; i++) f();
    const a = [];
    for (let i = 0; i < it; i++) { const t0 = process.hrtime.bigint(); f(); a.push(Number(process.hrtime.bigint() - t0)); }
    a.sort((x, y) => x - y);
    return Number((a[a.length >> 1] / 1e3).toFixed(2));
  };
  assert.equal(rx.kwfex_z3e_preflight_rect_rw(P_DST, BigInt(PS), P_SRC, BigInt(PS), PS, PH), 0);
  const pf1 = tMed(() => rx.kwfex_z3e_preflight_rect_rw(P_DST, BigInt(PS), P_SRC, BigInt(PS), PS, PH));
  const pf256 = tMed(() => {
    for (let y = 0; y < PH; y++) {
      rx.kwfex_z3e_preflight_rect_rw(P_DST + BigInt(y * PS), BigInt(PS), P_SRC + BigInt(y * PS), BigInt(PS), PS, 1);
    }
  });
  atomicPreflightUs = { pf_rect_2d_256x256_us: pf1, pf_per_row_256_us: pf256, speedup: Number((pf256 / Math.max(0.01, pf1)).toFixed(2)) };
  console.log(`H3_ATOMIC_2D_PREFLIGHT_CHECK ops=6 zero_partial_mutation=true dummy_writes=0 pf2d=${pf1}us pf_per_row=${pf256}us speedup=${atomicPreflightUs.speedup}x`);
}

/* 4c. H3_CLIPPED_AND_STRETCH_CHECK: unified stretch_blit_32 + 4 multi-clip-rect atomic GDI ops (50 exports)! */
let clippedStretchUs = null;
{
  const PW = 256, PH = 256, PS = PW * 4, PB = PS * PH;
  const P_DST = 0x00007ffff0000000n, P_SRC = 0x0000555501235000n, P_CLIPS = 0x0000444400100000n;
  const LAST_PAGE = P_DST + 63n * PAGE_SIZE;
  const dInit = new Uint8Array(PB); fillPattern(dInit, 0xfeedbeef);
  const sInit = new Uint8Array(PB); fillPattern(sInit, 0xcafebabe);
  const dInitSha = sha256(dInit);

  const h = new MockHost();
  h.mapScattered(P_DST, PB); h.mapScattered(P_SRC, PB); h.mapScattered(P_CLIPS, 4096);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  /* Unified stretch_blit_32 across integer up/down, non-POT DDA (97x53 -> 173x119), and same-size fast path! */
  for (const [sw, sh, dw, dh] of [[64, 64, 256, 256], [256, 256, 64, 64], [97, 53, 173, 119], [64, 64, 64, 64]]) {
    const sB = sw * sh * 4, dB = dw * dh * 4;
    const sBuf = sInit.subarray(0, sB);
    h.writeBytes(P_SRC, sBuf); h.writeBytes(P_DST, dInit.subarray(0, dB));
    assert.equal(x.kwfex_z3e_stretch_blit_32(P_DST, dw * 4, P_SRC, sw * 4, dw, dh, sw, sh), 0, `stretch_blit ${sw}x${sh}->${dw}x${dh}`);
    const expSha = (sw === dw && sh === dh) ? sha256(sBuf) : stretchRef(sBuf, dw, dh, sw, sh);
    assert.equal(sha256(h.readBytes(P_DST, dB)), expSha, `stretch_blit parity ${sw}x${sh}->${dw}x${dh}`);
  }

  /* Multi-clip-rect atomic ops: clip_count = 0, 1, 4, 8 (incl. empty + negative/OOB clamping!) */
  const clips8 = [
    [-10, -5, 20, 18],      /* clamped to [0,0,20,18] */
    [5, 5, 5, 10],          /* empty -> skipped */
    [32, 16, 80, 48],
    [100, 64, 150, 96],
    [160, 112, 220, 144],
    [24, 160, 96, 192],
    [120, 200, 200, 232],
    [240, 240, 300, 300],   /* clamped to [240,240,256,256] (hits LAST_PAGE!) */
  ];
  const clampR = ([l, t, r, b]) => {
    const cl = Math.max(0, l), ct = Math.max(0, t), cr = Math.min(PW, r), cb = Math.min(PH, b);
    return cr > cl && cb > ct ? [cl, ct, cr - cl, cb - ct] : null;
  };
  for (const n of [0, 1, 4, 8]) {
    const sub = clips8.slice(0, n);
    h.writeBytes(P_CLIPS, packRects(sub));
    const specs = [
      ["clipped_solid_32",
        () => x.kwfex_z3e_clipped_solid_32(P_DST, PS, PW, PH, P_CLIPS, n, 0, 0x336699cc),
        (cl) => x.kwfex_z3e_solid_32(P_DST + BigInt(cl[1] * PS + cl[0] * 4), cl[2], cl[3], PS, 0, 0x336699cc)],
      ["clipped_copy_rect_32",
        () => x.kwfex_z3e_clipped_copy_rect_32(P_DST, PS, P_SRC, PS, PW, PH, P_CLIPS, n),
        (cl) => x.kwfex_z3e_copy_rect_32(P_DST + BigInt(cl[1] * PS + cl[0] * 4), P_SRC + BigInt(cl[1] * PS + cl[0] * 4), cl[2], cl[3], PS, PS)],
      ["clipped_blend_8888",
        () => x.kwfex_z3e_clipped_blend_8888(P_DST, P_SRC, PS, PW, PH, P_CLIPS, n, 173, 1, 0),
        (cl) => x.kwfex_z3e_blend_8888(P_DST + BigInt(cl[1] * PS + cl[0] * 4), P_SRC + BigInt(cl[1] * PS + cl[0] * 4), cl[2], cl[3], PS, 173, 1, 0)],
      ["clipped_blend_32",
        () => x.kwfex_z3e_clipped_blend_32(P_DST, P_SRC, PS, PS, PW, PH, P_CLIPS, n, 16, 8, 0, 8, 8, 8, 173, 1),
        (cl) => x.kwfex_z3e_blend_32(P_DST + BigInt(cl[1] * PS + cl[0] * 4), P_SRC + BigInt(cl[1] * PS + cl[0] * 4), cl[2], cl[3], PS, PS, 16, 8, 0, 8, 8, 8, 173, 1)],
    ];
    for (const [label, fnClip, fnSingle] of specs) {
      h.writeBytes(P_DST, dInit); h.writeBytes(P_SRC, sInit);
      for (const r of sub) { const cl = clampR(r); if (cl) assert.equal(fnSingle(cl), 0); }
      const expSha = sha256(h.readBytes(P_DST, PB));
      h.writeBytes(P_DST, dInit); h.writeBytes(P_SRC, sInit);
      assert.equal(fnClip(), 0, `${label} n=${n}`);
      assert.equal(sha256(h.readBytes(P_DST, PB)), expSha, `${label} parity n=${n}`);
    }
  }

  /* Last-clip-rect & stretch_blit_32 COW_RO (-5) and code_flag (-6) zero-partial-mutation proofs! */
  for (const [faultLabel, ovFn, expRc] of [
    ["COW_RO", (p) => (p === LAST_PAGE ? { cowRo: true } : {}), -5],
    ["code_flag", (p) => (p === LAST_PAGE ? { codeMarked: true } : {}), -6],
  ]) {
    const hf = new MockHost();
    hf.mapScattered(P_DST, PB, ovFn); hf.mapScattered(P_SRC, PB); hf.mapScattered(P_CLIPS, 4096);
    hf.writeBytes(P_DST, dInit); hf.writeBytes(P_SRC, sInit); hf.writeBytes(P_CLIPS, packRects(clips8));
    const inf = new WebAssembly.Instance(mod, hf.imports());
    const fx = inf.exports;
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(hf.tlbRBase, hf.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_stretch_blit_32(P_DST, PS, P_SRC, 256, 256, 256, 64, 64), expRc, `stretch_blit ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_clipped_solid_32(P_DST, PS, PW, PH, P_CLIPS, 8, 0, 0x336699cc), expRc, `clipped_solid ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_clipped_copy_rect_32(P_DST, PS, P_SRC, PS, PW, PH, P_CLIPS, 8), expRc, `clipped_copy ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_clipped_blend_8888(P_DST, P_SRC, PS, PW, PH, P_CLIPS, 8, 173, 1, 0), expRc, `clipped_blend_8888 ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_clipped_blend_32(P_DST, P_SRC, PS, PS, PW, PH, P_CLIPS, 8, 16, 8, 0, 8, 8, 8, 173, 1), expRc, `clipped_blend_32 ${faultLabel}`);
    assert.equal(sha256(hf.readBytes(P_DST, PB)), dInitSha, `clipped/stretch ${faultLabel} 0 bytes mutated`);
    assert.equal(hf.storeCalls, 0, `clipped/stretch ${faultLabel} dummy_writes=0`);
  }

  /* Timing: 1 multi-clip call (8 rects) vs 8 separate solid_32 calls (v8_mock_tlb_only!) */
  const tMed = (f, wu = 100, it = 100) => {
    for (let i = 0; i < wu; i++) f();
    const a = [];
    for (let i = 0; i < it; i++) { const t0 = process.hrtime.bigint(); f(); a.push(Number(process.hrtime.bigint() - t0)); }
    a.sort((p, q) => p - q);
    return Number((a[a.length >> 1] / 1e3).toFixed(2));
  };
  h.writeBytes(P_CLIPS, packRects(clips8));
  const clamped8 = clips8.map(clampR).filter(Boolean);
  const c1Us = tMed(() => x.kwfex_z3e_clipped_solid_32(P_DST, PS, PW, PH, P_CLIPS, 8, 0, 0x336699cc));
  const c8Us = tMed(() => {
    for (const cl of clamped8) x.kwfex_z3e_solid_32(P_DST + BigInt(cl[1] * PS + cl[0] * 4), cl[2], cl[3], PS, 0, 0x336699cc);
  });
  clippedStretchUs = { clipped_solid_8_one_call_us: c1Us, solid_8_separate_us: c8Us };
  console.log(`H3_CLIPPED_AND_STRETCH_CHECK stretch_cases=4 clipped_ops=4 zero_partial_mutation=true dummy_writes=0 clip8_1call=${c1Us}us clip8_8calls=${c8Us}us`);
}

/* 4d. H3_SCALED_ALPHA_TRANSPARENT_CHECK: scaled AlphaBlend 8888/32 + scaled TransparentBlt 32 (53 exports)! */
let scaledAlphaTransOk = false;
{
  const PW = 256, PH = 256, PS = PW * 4, PB = PS * PH;
  const P_DST = 0x00007ffff0000000n, P_SRC = 0x0000555501235000n;
  const LAST_PAGE = P_DST + 63n * PAGE_SIZE;
  const dInit = new Uint8Array(PB); fillPattern(dInit, 0x10293847);
  const sInit = new Uint8Array(PB); fillPattern(sInit, 0x56473829);
  const dInitSha = sha256(dInit);

  /* Exact Wine DDA winning-source-index helper for verification (matches stretchRef!). */
  const ddaMap = (dl, sl) => {
    const p = bresParams(dl, sl);
    const out = new Int32Array(dl);
    let d = 0, s = 0, e = p.es;
    for (let i = 0; i < p.len; i++) {
      out[d] = s;
      if (p.st) { d++; if (e > 0) { s++; e += p.a1; } else e += p.a2; }
      else { s++; if (e > 0) { d++; e += p.a1; } else e += p.a2; }
    }
    return out;
  };
  const sampleSrcScaled = (srcBuf, sw, sh, dw, dh) => {
    const xm = ddaMap(dw, sw), ym = ddaMap(dh, sh);
    const out = new Uint8Array(dw * dh * 4);
    const s32 = new Uint32Array(srcBuf.buffer, srcBuf.byteOffset, sw * sh);
    const o32 = new Uint32Array(out.buffer);
    for (let dy = 0; dy < dh; dy++) {
      const sy = ym[dy] * sw;
      const doff = dy * dw;
      for (let dx = 0; dx < dw; dx++) o32[doff + dx] = s32[sy + xm[dx]];
    }
    return out;
  };
  const transKey = 0x00a55a3c;
  const transRef = (dstBuf, srcBuf, npx, key) => {
    const out = dstBuf.slice();
    const o32 = new Uint32Array(out.buffer);
    const s32 = new Uint32Array(srcBuf.buffer, srcBuf.byteOffset, npx);
    const k = key & 0x00ffffff;
    for (let i = 0; i < npx; i++) {
      if ((s32[i] & 0x00ffffff) !== k) o32[i] = s32[i];
    }
    return out;
  };

  const h = new MockHost();
  h.mapScattered(P_DST, PB); h.mapScattered(P_SRC, PB);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  const scaleCases = [
    [64, 64, 192, 128, "up_64x64_192x128"],
    [192, 128, 64, 64, "dn_192x128_64x64"],
    [73, 41, 131, 89, "npot_73x41_131x89"],
    [64, 64, 64, 64, "eq_64x64"],
  ];
  for (const [sw, sh, dw, dh, lbl] of scaleCases) {
    const sB = sw * sh * 4, dB = dw * dh * 4;
    const sRaw = sInit.subarray(0, sB).slice();
    /* Inject explicit transparent color-key pixels inside sRaw (with varying byte 3!). */
    const s32 = new Uint32Array(sRaw.buffer);
    for (let i = 0; i < sw * sh; i += 7) s32[i] = (transKey | (((i * 37) & 0xff) << 24)) >>> 0;
    const dRaw = dInit.subarray(0, dB);
    const sScaled = (sw === dw && sh === dh) ? sRaw : sampleSrcScaled(sRaw, sw, sh, dw, dh);

    /* 1. blend_stretch_8888 (all 4 branches: AC_SRC_ALPHA ca=255/173, BI_RGB, BI_BITFIELDS!) */
    for (const [ca, af, comp] of [[255, 1, 0], [173, 1, 0], [173, 0, 0], [173, 0, 3]]) {
      h.writeBytes(P_DST, dRaw); h.writeBytes(P_SRC, sScaled);
      assert.equal(x.kwfex_z3e_blend_8888(P_DST, P_SRC, dw, dh, dw * 4, ca, af, comp), 0);
      const expSha = sha256(h.readBytes(P_DST, dB));
      h.writeBytes(P_DST, dRaw); h.writeBytes(P_SRC, sRaw);
      assert.equal(x.kwfex_z3e_blend_stretch_8888(P_DST, dw * 4, P_SRC, sw * 4, dw, dh, sw, sh, ca, af, comp), 0, `blend_stretch_8888 ${lbl} ca=${ca} af=${af} c=${comp}`);
      assert.equal(sha256(h.readBytes(P_DST, dB)), expSha, `blend_stretch_8888 parity ${lbl} ca=${ca} af=${af} c=${comp}`);
    }

    /* 2. blend_stretch_32 (RGB888 & BGR888!) */
    for (const [rs, gs, bs, ca, af] of [[16, 8, 0, 173, 1], [0, 8, 16, 255, 1], [16, 8, 0, 129, 0]]) {
      h.writeBytes(P_DST, dRaw); h.writeBytes(P_SRC, sScaled);
      assert.equal(x.kwfex_z3e_blend_32(P_DST, P_SRC, dw, dh, dw * 4, dw * 4, rs, gs, bs, 8, 8, 8, ca, af), 0);
      const expSha = sha256(h.readBytes(P_DST, dB));
      h.writeBytes(P_DST, dRaw); h.writeBytes(P_SRC, sRaw);
      assert.equal(x.kwfex_z3e_blend_stretch_32(P_DST, dw * 4, P_SRC, sw * 4, dw, dh, sw, sh, rs, gs, bs, 8, 8, 8, ca, af), 0, `blend_stretch_32 ${lbl} rs=${rs}`);
      assert.equal(sha256(h.readBytes(P_DST, dB)), expSha, `blend_stretch_32 parity ${lbl} rs=${rs}`);
    }

    /* 3. transparent_stretch_32 */
    const expTrans = sha256(transRef(dRaw, sScaled, dw * dh, transKey));
    h.writeBytes(P_DST, dRaw); h.writeBytes(P_SRC, sRaw);
    assert.equal(x.kwfex_z3e_transparent_stretch_32(P_DST, dw * 4, P_SRC, sw * 4, dw, dh, sw, sh, transKey), 0, `transparent_stretch_32 ${lbl}`);
    assert.equal(sha256(h.readBytes(P_DST, dB)), expTrans, `transparent_stretch_32 parity ${lbl}`);
  }

  /* Last-row y=255 COW_RO (-5) & code_flag (-6) zero-partial-mutation proofs! */
  for (const [faultLabel, ovFn, expRc] of [
    ["COW_RO", (p) => (p === LAST_PAGE ? { cowRo: true } : {}), -5],
    ["code_flag", (p) => (p === LAST_PAGE ? { codeMarked: true } : {}), -6],
  ]) {
    const hf = new MockHost();
    hf.mapScattered(P_DST, PB, ovFn); hf.mapScattered(P_SRC, PB);
    hf.writeBytes(P_DST, dInit); hf.writeBytes(P_SRC, sInit);
    const inf = new WebAssembly.Instance(mod, hf.imports());
    const fx = inf.exports;
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(hf.tlbRBase, hf.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_blend_stretch_8888(P_DST, PS, P_SRC, 256, 256, 256, 64, 64, 173, 1, 0), expRc, `blend_stretch_8888 ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_blend_stretch_32(P_DST, PS, P_SRC, 256, 256, 256, 64, 64, 16, 8, 0, 8, 8, 8, 173, 1), expRc, `blend_stretch_32 ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_transparent_stretch_32(P_DST, PS, P_SRC, 256, 256, 256, 64, 64, transKey), expRc, `transparent_stretch_32 ${faultLabel}`);
    assert.equal(sha256(hf.readBytes(P_DST, PB)), dInitSha, `scaled alpha/transparent ${faultLabel} 0 bytes mutated`);
    assert.equal(hf.storeCalls, 0, `scaled alpha/transparent ${faultLabel} dummy_writes=0`);
  }

  /* Verify 13-import strict alias rejection on the 3 new scaled ops */
  const ha = new MockHost();
  ha.mapScattered(0x00007fffff900000n, 4096);
  const sOff = ha.pages.get(0x00007fffff900000n).off;
  ha.pages.set(0x000055555f900000n, { off: sOff, cowRo: false, codeMarked: false });
  ha.fillTlb(0x000055555f900000n, false);
  const ia = new WebAssembly.Instance(mod, ha.imports());
  const ax = ia.exports;
  ax.kwfex_inline_reset_stats();
  ax.kwfex_inline_bind_tlb(ha.tlbRBase, ha.tlbWBase, 1);
  assert.equal(ax.kwfex_z3e_blend_stretch_8888(0x00007fffff900000n, 32, 0x000055555f900010n, 16, 8, 1, 4, 1, 173, 1, 0), 1, "blend_stretch_8888 alias");
  assert.equal(ax.kwfex_z3e_blend_stretch_32(0x00007fffff900000n, 32, 0x000055555f900010n, 16, 8, 1, 4, 1, 16, 8, 0, 8, 8, 8, 173, 1), 1, "blend_stretch_32 alias");
  assert.equal(ax.kwfex_z3e_transparent_stretch_32(0x00007fffff900000n, 32, 0x000055555f900010n, 16, 8, 1, 4, 1, transKey), 1, "transparent_stretch_32 alias");

  scaledAlphaTransOk = true;
  console.log("H3_SCALED_ALPHA_TRANSPARENT_CHECK cases=4 ops=3 zero_partial_mutation=true dummy_writes=0 liveLinuxIntegration=false");
}

/* 4e. H3_ROP3_HALFTONE_TILE_CHECK: ROP3 (14 codes), HALFTONE stretch, arbitrary CreatePatternBrush tiling (56 exports)! */
let rop3HalftoneTileOk = false;
{
  const PW = 256, PH = 256, PS = PW * 4, PB = PS * PH;
  const P_DST = 0x00007ffff0000000n, P_SRC = 0x0000555501235000n, P_PAT = 0x0000444400100000n;
  const LAST_PAGE = P_DST + 63n * PAGE_SIZE;
  const dInit = new Uint8Array(PB); fillPattern(dInit, 0x22446688);
  const sInit = new Uint8Array(PB); fillPattern(sInit, 0x99775533);
  const dInitSha = sha256(dInit);

  const h = new MockHost();
  h.mapScattered(P_DST, PB); h.mapScattered(P_SRC, PB); h.mapScattered(P_PAT, 16384);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  /* 1. All 14 Windows GDI ROP3 codes + unsupported fail-closed rc=1 + overlap! */
  const patCol = 0x33aa55cc >>> 0;
  const rop3Ops = [
    [0x00, () => 0],
    [0x11, (d, s) => ~(d | s)],
    [0x33, (d, s) => ~s],
    [0x44, (d, s) => s & ~d],
    [0x55, (d) => ~d],
    [0x5A, (d, s, p) => d ^ p],
    [0x66, (d, s) => d ^ s],
    [0x88, (d, s) => d & s],
    [0xBB, (d, s) => d | ~s],
    [0xC0, (d, s, p) => s & p],
    [0xCC, (d, s) => s],
    [0xEE, (d, s) => d | s],
    [0xF0, (d, s, p) => p],
    [0xFF, () => 0xffffffff],
  ];
  const rw = 67, rh = 31, rs = rw * 4, rb = rs * rh;
  const dR = dInit.subarray(0, rb), sR = sInit.subarray(0, rb);
  const dR32 = new Uint32Array(dR.slice().buffer), sR32 = new Uint32Array(sR.slice().buffer);
  for (const [code, fn] of rop3Ops) {
    const exp = new Uint8Array(rb), e32 = new Uint32Array(exp.buffer);
    for (let i = 0; i < rw * rh; i++) e32[i] = fn(dR32[i], sR32[i], patCol) >>> 0;
    const isDstOnly = (code === 0x00 || code === 0x55 || code === 0x5A || code === 0xF0 || code === 0xFF);
    h.writeBytes(P_DST, dR); h.writeBytes(P_SRC, sR);
    assert.equal(x.kwfex_z3e_rop3_blit_32(P_DST, rs, isDstOnly ? 0n : P_SRC, rs, rw, rh, patCol, code), 0, `rop3 0x${code.toString(16)}`);
    assert.equal(sha256(h.readBytes(P_DST, rb)), sha256(exp), `rop3 parity 0x${code.toString(16)}`);
  }
  /* Unsupported ROP3 fails closed (rc=1, 0 bytes mutated) */
  h.writeBytes(P_DST, dR);
  assert.equal(x.kwfex_z3e_rop3_blit_32(P_DST, rs, P_SRC, rs, rw, rh, patCol, 0x99), 1, "rop3 unsupported 0x99");
  assert.equal(sha256(h.readBytes(P_DST, rb)), sha256(dR), "rop3 unsupported 0 bytes mutated");
  /* Overlapping ROP3: SRCCOPY (0xCC) H+4 & V+1row, plus SRCINVERT (0x66) H+4 & H-4 & self! */
  {
    const ow = 60, oh = 24, os = 64 * 4, ob = os * 28;
    const base = dInit.subarray(0, ob);
    for (const [code, dOff, sOff, lbl] of [
      [0xCC, 4, 0, "0xCC_H+4"],
      [0xCC, os, 0, "0xCC_V+1"],
      [0x66, 4, 0, "0x66_H+4"],
      [0x66, 0, 4, "0x66_H-4"],
      [0x66, 0, 0, "0x66_self"],
    ]) {
      h.writeBytes(P_DST, base);
      const ref = base.slice(), r32 = new Uint32Array(ref.buffer);
      const revY = dOff > sOff;
      for (let yi = 0; yi < oh; yi++) {
        const y = revY ? (oh - 1 - yi) : yi;
        const revX = (y * os + dOff) > (y * os + sOff);
        for (let xi = 0; xi < ow; xi++) {
          const xx = revX ? (ow - 1 - xi) : xi;
          const di = (dOff + y * os) / 4 + xx, si = (sOff + y * os) / 4 + xx;
          r32[di] = code === 0xCC ? r32[si] : (r32[di] ^ r32[si]) >>> 0;
        }
      }
      assert.equal(x.kwfex_z3e_rop3_blit_32(P_DST + BigInt(dOff), os, P_DST + BigInt(sOff), os, ow, oh, patCol, code), 0, `rop3 ov ${lbl}`);
      assert.equal(sha256(h.readBytes(P_DST, ob)), sha256(ref), `rop3 ov parity ${lbl}`);
    }
  }

  /* 2. HALFTONE / bilinear 32-bpp stretch parity (64x64->192x128, 192x128->64x64, 73x41->131x89, 1:1)! */
  const htLerp = (a, b, ifw, fw) => (
    (((a & 0xff) * ifw + (b & 0xff) * fw) >>> 8) |
    (((((a >>> 8) & 0xff) * ifw + ((b >>> 8) & 0xff) * fw) >>> 8) << 8) |
    (((((a >>> 16) & 0xff) * ifw + ((b >>> 16) & 0xff) * fw) >>> 8) << 16) |
    (((((a >>> 24) & 0xff) * ifw + ((b >>> 24) & 0xff) * fw) >>> 8) << 24)
  ) >>> 0;
  const htRef = (src, dw, dh, sw, sh) => {
    if (dw === sw && dh === sh) return sha256(src);
    const sU = new Uint32Array(src.buffer, src.byteOffset, sw * sh);
    const out = new Uint8Array(dw * dh * 4), oU = new Uint32Array(out.buffer);
    const uStep = (sw > 1 && dw > 1) ? Math.trunc(((sw - 1) * 256) / (dw - 1)) : 0;
    const vStep = (sh > 1 && dh > 1) ? Math.trunc(((sh - 1) * 256) / (dh - 1)) : 0;
    for (let dy = 0; dy < dh; dy++) {
      const v = dy * vStep, sy0 = v >> 8, fy = v & 255, ify = 256 - fy, sy1 = sy0 + 1 < sh ? sy0 + 1 : sy0;
      for (let dx = 0; dx < dw; dx++) {
        const u = dx * uStep, sx0 = u >> 8, fx = u & 255, ifx = 256 - fx, sx1 = sx0 + 1 < sw ? sx0 + 1 : sx0;
        const top = htLerp(sU[sy0 * sw + sx0], sU[sy0 * sw + sx1], ifx, fx);
        const bot = htLerp(sU[sy1 * sw + sx0], sU[sy1 * sw + sx1], ifx, fx);
        oU[dy * dw + dx] = (sy1 !== sy0 && fy !== 0) ? htLerp(top, bot, ify, fy) : top;
      }
    }
    return sha256(out);
  };
  for (const [sw, sh, dw, dh] of [[64, 64, 192, 128], [192, 128, 64, 64], [73, 41, 131, 89], [64, 64, 64, 64]]) {
    const sBuf = sInit.subarray(0, sw * sh * 4);
    h.writeBytes(P_SRC, sBuf); h.writeBytes(P_DST, dInit.subarray(0, dw * dh * 4));
    assert.equal(x.kwfex_z3e_halftone_stretch_32(P_DST, dw * 4, P_SRC, sw * 4, dw, dh, sw, sh), 0, `halftone ${sw}x${sh}->${dw}x${dh}`);
    assert.equal(sha256(h.readBytes(P_DST, dw * dh * 4)), htRef(sBuf, dw, dh, sw, sh), `halftone parity ${sw}x${sh}->${dw}x${dh}`);
  }

  /* 3. Arbitrary CreatePatternBrush tile_pattern_32 (13x7 & 32x32, signed org, rop_mode 0..3, negative stride)! */
  const posMod = (a, m) => ((a % m) + m) % m;
  for (const [pw, ph, ox, oy, mode, negStr] of [
    [13, 7, 5, 3, 0, false],
    [13, 7, -3, -5, 1, false],
    [13, 7, 9, -2, 2, true],
    [32, 32, -11, 19, 0, false],
    [32, 32, 7, -13, 3, false],
  ]) {
    const tw = 97, th = 43, ts = tw * 4, tb = ts * th;
    const pBuf = new Uint8Array(pw * ph * 4); fillPattern(pBuf, 0xabcdef01 ^ (pw * 13 + ph));
    const p32 = new Uint32Array(pBuf.buffer);
    const dstBase = dInit.subarray(0, tb);
    const exp = dstBase.slice(), e32 = new Uint32Array(exp.buffer);
    for (let y = 0; y < th; y++) {
      const py = posMod(y + oy, ph);
      const rowIdx = negStr ? (th - 1 - y) : y;
      for (let x0 = 0; x0 < tw; x0++) {
        const px = posMod(x0 + ox, pw);
        const ppx = p32[py * pw + px], di = rowIdx * tw + x0;
        e32[di] = (mode === 0 ? ppx : mode === 1 ? (e32[di] ^ ppx) : mode === 2 ? (e32[di] | ppx) : (e32[di] & ppx)) >>> 0;
      }
    }
    h.writeBytes(P_DST, dstBase); h.writeBytes(P_PAT, pBuf);
    const dVa = negStr ? (P_DST + BigInt((th - 1) * ts)) : P_DST;
    const dSt = negStr ? -ts : ts;
    assert.equal(x.kwfex_z3e_tile_pattern_32(dVa, dSt, tw, th, P_PAT, pw * 4, pw, ph, ox, oy, mode), 0, `tile ${pw}x${ph} mode=${mode} neg=${negStr}`);
    assert.equal(sha256(h.readBytes(P_DST, tb)), sha256(exp), `tile parity ${pw}x${ph} mode=${mode} neg=${negStr}`);
  }

  /* 4. Last-row y=255 COW_RO (-5) & code_flag (-6) zero-partial-mutation proofs! */
  for (const [faultLabel, ovFn, expRc] of [
    ["COW_RO", (p) => (p === LAST_PAGE ? { cowRo: true } : {}), -5],
    ["code_flag", (p) => (p === LAST_PAGE ? { codeMarked: true } : {}), -6],
  ]) {
    const hf = new MockHost();
    hf.mapScattered(P_DST, PB, ovFn); hf.mapScattered(P_SRC, PB); hf.mapScattered(P_PAT, 16384);
    hf.writeBytes(P_DST, dInit); hf.writeBytes(P_SRC, sInit);
    const inf = new WebAssembly.Instance(mod, hf.imports());
    const fx = inf.exports;
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(hf.tlbRBase, hf.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_rop3_blit_32(P_DST, PS, P_SRC, PS, PW, PH, patCol, 0x66), expRc, `rop3 0x66 ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_rop3_blit_32(P_DST, PS, 0n, 0, PW, PH, patCol, 0x5A), expRc, `rop3 0x5A ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_halftone_stretch_32(P_DST, PS, P_SRC, 256, 256, 256, 64, 64), expRc, `halftone ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_tile_pattern_32(P_DST, PS, PW, PH, P_PAT, 52, 13, 7, 3, 2, 0), expRc, `tile ${faultLabel}`);
    assert.equal(sha256(hf.readBytes(P_DST, PB)), dInitSha, `rop3/halftone/tile ${faultLabel} 0 bytes mutated`);
    assert.equal(hf.storeCalls, 0, `rop3/halftone/tile ${faultLabel} dummy_writes=0`);
  }

  rop3HalftoneTileOk = true;
  console.log("H3_ROP3_HALFTONE_TILE_CHECK rop3_codes=14 halftone_cases=4 tile_cases=5 zero_partial_mutation=true dummy_writes=0 liveLinuxIntegration=false");
}

/* 4f. H3_BATCH_SPRITE_AND_16BPP_CHECK: batch_blend_8888, batch_copy_32, solid_16, copy_rect_16 (60 exports)! */
let batchSprite16Us = null;
{
  const PW = 256, PH = 256, PS = PW * 4, PB = PS * PH;
  const P_DST = 0x00007ffff0000000n, P_SRC = 0x0000555501235000n, P_DESC = 0x0000444400100000n;
  const LAST_PAGE = P_DST + 63n * PAGE_SIZE;
  const dInit = new Uint8Array(PB); fillPattern(dInit, 0x31415926);
  const sInit = new Uint8Array(PB); fillPattern(sInit, 0x27182818);
  const dInitSha = sha256(dInit);

  const packDescs = (list) => {
    const b = new Uint8Array(list.length * 24), dv = new DataView(b.buffer);
    for (let i = 0; i < list.length; i++) {
      for (let k = 0; k < 6; k++) dv.setInt32(i * 24 + k * 4, list[i][k], true);
    }
    return b;
  };
  /* 32 sprites across the 256x256 framebuffer (incl. empty w=0 entry; last sprite touches LAST_PAGE!) */
  const sprites32 = [];
  for (let i = 0; i < 32; i++) {
    const col = i & 7, row = i >> 3;
    const w = (i === 5) ? 0 : 16; /* explicit empty sprite skipped cleanly */
    const h = 16;
    const dx = col * 32 + 4, dy = (row === 3) ? 240 : (row * 56 + 4);
    const sx = col * 24, sy = row * 40;
    sprites32.push([dx, dy, sx, sy, w, h]);
  }

  const h = new MockHost();
  h.mapScattered(P_DST, PB); h.mapScattered(P_SRC, PB); h.mapScattered(P_DESC, 16384);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  /* Parity for count = 0, 1, 8, 32 (batch_blend_8888 & batch_copy_32) */
  for (const n of [0, 1, 8, 32]) {
    const sub = sprites32.slice(0, n);
    h.writeBytes(P_DESC, packDescs(sub));

    /* batch_blend_8888 */
    h.writeBytes(P_DST, dInit); h.writeBytes(P_SRC, sInit);
    for (const [dx, dy, sx, sy, w, hh] of sub) {
      if (w <= 0 || hh <= 0) continue;
      assert.equal(x.kwfex_z3e_blend_8888(P_DST + BigInt(dy * PS + dx * 4), P_SRC + BigInt(sy * PS + sx * 4), w, hh, PS, 173, 1, 0), 0);
    }
    const expBlend = sha256(h.readBytes(P_DST, PB));
    h.writeBytes(P_DST, dInit); h.writeBytes(P_SRC, sInit);
    assert.equal(x.kwfex_z3e_batch_blend_8888(P_DST, PS, P_SRC, PS, P_DESC, n, 173, 1, 0), 0, `batch_blend_8888 n=${n}`);
    assert.equal(sha256(h.readBytes(P_DST, PB)), expBlend, `batch_blend_8888 parity n=${n}`);

    /* batch_copy_32 */
    h.writeBytes(P_DST, dInit); h.writeBytes(P_SRC, sInit);
    for (const [dx, dy, sx, sy, w, hh] of sub) {
      if (w <= 0 || hh <= 0) continue;
      assert.equal(x.kwfex_z3e_copy_rect_32(P_DST + BigInt(dy * PS + dx * 4), P_SRC + BigInt(sy * PS + sx * 4), w, hh, PS, PS), 0);
    }
    const expCopy = sha256(h.readBytes(P_DST, PB));
    h.writeBytes(P_DST, dInit); h.writeBytes(P_SRC, sInit);
    assert.equal(x.kwfex_z3e_batch_copy_32(P_DST, PS, P_SRC, PS, P_DESC, n), 0, `batch_copy_32 n=${n}`);
    assert.equal(sha256(h.readBytes(P_DST, PB)), expCopy, `batch_copy_32 parity n=${n}`);
  }

  /* Different src/dst stride test on batch_blend_8888 (e.g. sprite atlas s_stride=512 -> dst d_stride=1024) */
  {
    const sub = [[4, 4, 0, 0, 16, 16], [28, 20, 16, 8, 12, 10]];
    h.writeBytes(P_DESC, packDescs(sub));
    h.writeBytes(P_DST, dInit); h.writeBytes(P_SRC, sInit);
    assert.equal(x.kwfex_z3e_batch_blend_8888(P_DST, PS, P_SRC, 512, P_DESC, 2, 173, 1, 0), 0, "batch_blend diff stride");
    const gotDiff = sha256(h.readBytes(P_DST, PB));
    h.writeBytes(P_DST, dInit); h.writeBytes(P_SRC, sInit);
    for (const [dx, dy, sx, sy, w, hh] of sub) {
      assert.equal(x.kwfex_z3e_blend_stretch_8888(P_DST + BigInt(dy * PS + dx * 4), PS, P_SRC + BigInt(sy * 512 + sx * 4), 512, w, hh, w, hh, 173, 1, 0), 0);
    }
    assert.equal(gotDiff, sha256(h.readBytes(P_DST, PB)), "batch_blend diff stride parity");
  }

  /* 16-bpp solid_16 & copy_rect_16 (disjoint, H+/H-/V+ overlap, odd widths, negative stride!) */
  for (const [w, hh, col] of [[1, 1, 0x1234], [3, 5, 0x5555], [7, 4, 0xf81f], [15, 9, 0x07e0], [64, 32, 0xabcd]]) {
    const s16 = w * 2, b16 = s16 * hh;
    const exp = new Uint8Array(b16), e16 = new Uint16Array(exp.buffer);
    e16.fill(col & 0xffff);
    h.writeBytes(P_DST, dInit.subarray(0, b16));
    assert.equal(x.kwfex_z3e_solid_16(P_DST, s16, w, hh, col), 0, `solid_16 ${w}x${hh}`);
    assert.equal(sha256(h.readBytes(P_DST, b16)), sha256(exp), `solid_16 parity ${w}x${hh}`);
  }
  /* solid_16 negative stride */
  {
    const w = 15, hh = 9, s16 = w * 2, b16 = s16 * hh;
    const exp = new Uint8Array(b16), e16 = new Uint16Array(exp.buffer);
    e16.fill(0x3a5c);
    h.writeBytes(P_DST, dInit.subarray(0, b16));
    assert.equal(x.kwfex_z3e_solid_16(P_DST + BigInt((hh - 1) * s16), -s16, w, hh, 0x3a5c), 0, "solid_16 neg stride");
    assert.equal(sha256(h.readBytes(P_DST, b16)), sha256(exp), "solid_16 neg stride parity");
  }
  /* copy_rect_16 disjoint + H+/H-/V+ overlap + self + negative stride */
  {
    const cw = 60, ch = 20, s16 = 64 * 2, b16 = s16 * 24;
    const buf = dInit.subarray(0, b16);
    for (const [lbl, dOff, sOff, neg] of [
      ["disjoint", -1, -1, false],
      ["H+2", 2, 0, false],
      ["H-2", 0, 2, false],
      ["V+1", s16, 0, false],
      ["self", 0, 0, false],
      ["neg_V+1", 0, s16, true],
    ]) {
      if (lbl === "disjoint") {
        h.writeBytes(P_DST, buf); h.writeBytes(P_SRC, sInit.subarray(0, b16));
        assert.equal(x.kwfex_z3e_copy_rect_16(P_DST, s16, P_SRC, s16, cw, ch), 0, "copy_rect_16 disjoint");
        const exp = buf.slice();
        for (let y = 0; y < ch; y++) exp.set(sInit.subarray(y * s16, y * s16 + cw * 2), y * s16);
        assert.equal(sha256(h.readBytes(P_DST, b16)), sha256(exp), "copy_rect_16 disjoint parity");
      } else {
        h.writeBytes(P_DST, buf);
        const ref = buf.slice();
        const revY = neg ? (dOff < sOff) : (dOff > sOff);
        for (let yi = 0; yi < ch; yi++) {
          const y = revY ? (ch - 1 - yi) : yi;
          const rowBase = neg ? ((ch - 1 - y) * s16) : (y * s16);
          const ds = dOff + rowBase, ss = sOff + rowBase;
          ref.copyWithin(ds, ss, ss + cw * 2);
        }
        const dBase = P_DST + BigInt(dOff + (neg ? (ch - 1) * s16 : 0));
        const sBase = P_DST + BigInt(sOff + (neg ? (ch - 1) * s16 : 0));
        const st = neg ? -s16 : s16;
        assert.equal(x.kwfex_z3e_copy_rect_16(dBase, st, sBase, st, cw, ch), 0, `copy_rect_16 ${lbl}`);
        assert.equal(sha256(h.readBytes(P_DST, b16)), sha256(ref), `copy_rect_16 parity ${lbl}`);
      }
    }
  }

  /* Last-sprite / last-row COW_RO (-5) & code_flag (-6) zero-partial-mutation proofs! */
  for (const [faultLabel, ovFn, expRc] of [
    ["COW_RO", (p) => (p === LAST_PAGE ? { cowRo: true } : {}), -5],
    ["code_flag", (p) => (p === LAST_PAGE ? { codeMarked: true } : {}), -6],
  ]) {
    const hf = new MockHost();
    hf.mapScattered(P_DST, PB, ovFn); hf.mapScattered(P_SRC, PB); hf.mapScattered(P_DESC, 16384);
    hf.writeBytes(P_DST, dInit); hf.writeBytes(P_SRC, sInit); hf.writeBytes(P_DESC, packDescs(sprites32));
    const inf = new WebAssembly.Instance(mod, hf.imports());
    const fx = inf.exports;
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(hf.tlbRBase, hf.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_batch_blend_8888(P_DST, PS, P_SRC, PS, P_DESC, 32, 173, 1, 0), expRc, `batch_blend ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_batch_copy_32(P_DST, PS, P_SRC, PS, P_DESC, 32), expRc, `batch_copy ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_solid_16(P_DST, PS, 256, 256, 0x1234), expRc, `solid_16 ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_copy_rect_16(P_DST, PS, P_SRC, PS, 256, 256), expRc, `copy_rect_16 ${faultLabel}`);
    assert.equal(sha256(hf.readBytes(P_DST, PB)), dInitSha, `batch/16bpp ${faultLabel} 0 bytes mutated`);
    assert.equal(hf.storeCalls, 0, `batch/16bpp ${faultLabel} dummy_writes=0`);
  }

  /* dst vs descs_va alias overlap reject (rc=1) */
  {
    const ha = new MockHost();
    ha.mapScattered(0x00007fffff900000n, 4096);
    ha.mapScattered(P_SRC, 4096);
    const sOff = ha.pages.get(0x00007fffff900000n).off;
    ha.pages.set(0x000055555f900000n, { off: sOff, cowRo: false, codeMarked: false });
    ha.fillTlb(0x000055555f900000n, false);
    ha.writeBytes(0x000055555f900000n, packDescs([[0, 0, 0, 0, 8, 1]]));
    const ia = new WebAssembly.Instance(mod, ha.imports());
    const ax = ia.exports;
    ax.kwfex_inline_reset_stats();
    ax.kwfex_inline_bind_tlb(ha.tlbRBase, ha.tlbWBase, 1);
    assert.equal(ax.kwfex_z3e_batch_blend_8888(0x00007fffff900000n, 32, P_SRC, 32, 0x000055555f900000n, 1, 173, 1, 0), 1, "batch_blend dst/descs alias");
    assert.equal(ax.kwfex_z3e_batch_copy_32(0x00007fffff900000n, 32, P_SRC, 32, 0x000055555f900000n, 1), 1, "batch_copy dst/descs alias");
  }

  /* Warm V8 mock-TLB timing: batch32_1call vs batch32_32calls (liveLinuxIntegration=false!) */
  const tMed = (f, wu = 100, it = 100) => {
    for (let i = 0; i < wu; i++) f();
    const a = [];
    for (let i = 0; i < it; i++) { const t0 = process.hrtime.bigint(); f(); a.push(Number(process.hrtime.bigint() - t0)); }
    a.sort((p, q) => p - q);
    return Number((a[a.length >> 1] / 1e3).toFixed(2));
  };
  h.writeBytes(P_DESC, packDescs(sprites32));
  const liveSprites = sprites32.filter((s) => s[4] > 0 && s[5] > 0);
  const b1 = tMed(() => x.kwfex_z3e_batch_blend_8888(P_DST, PS, P_SRC, PS, P_DESC, 32, 173, 1, 0));
  const b32 = tMed(() => {
    for (const [dx, dy, sx, sy, w, hh] of liveSprites) {
      x.kwfex_z3e_blend_8888(P_DST + BigInt(dy * PS + dx * 4), P_SRC + BigInt(sy * PS + sx * 4), w, hh, PS, 173, 1, 0);
    }
  });
  const c1 = tMed(() => x.kwfex_z3e_batch_copy_32(P_DST, PS, P_SRC, PS, P_DESC, 32));
  const c32 = tMed(() => {
    for (const [dx, dy, sx, sy, w, hh] of liveSprites) {
      x.kwfex_z3e_copy_rect_32(P_DST + BigInt(dy * PS + dx * 4), P_SRC + BigInt(sy * PS + sx * 4), w, hh, PS, PS);
    }
  });
  batchSprite16Us = { blend32_1call_us: b1, blend32_32calls_us: b32, copy32_1call_us: c1, copy32_32calls_us: c32 };
  console.log(`H3_BATCH_SPRITE_AND_16BPP_CHECK sprites=32 blend32_1call=${b1}us blend32_32calls=${b32}us copy32_1call=${c1}us copy32_32calls=${c32}us zero_partial_mutation=true dummy_writes=0 liveLinuxIntegration=false`);
}

/* 4g. H3_24BPP_UNPREMUL_HLINE_CHECK: solid_24, copy_rect_24, unpremul_alpha_32, batch_hline_32 (64 exports)! */
let hline24UnpremulOk = false;
{
  const PW = 256, PH = 256, PS = PW * 4, PB = PS * PH;
  const P_DST = 0x00007ffff0000000n, P_SRC = 0x0000555501235000n, P_SPAN = 0x0000444400100000n;
  const LAST_PAGE = P_DST + 63n * PAGE_SIZE;
  const dInit = new Uint8Array(PB); fillPattern(dInit, 0x1a2b3c4d);
  const sInit = new Uint8Array(PB); fillPattern(sInit, 0x4d3c2b1a);
  const dInitSha = sha256(dInit);

  const h = new MockHost();
  h.mapScattered(P_DST, PB); h.mapScattered(P_SRC, PB); h.mapScattered(P_SPAN, 16384);
  const ins = new WebAssembly.Instance(mod, h.imports());
  const x = ins.exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  /* 1. solid_24 (odd widths, uniform & non-uniform, page-straddling dst, negative stride!) */
  for (const [w, hh, col, off, neg] of [
    [1, 1, 0x112233, 0, false],
    [3, 5, 0x555555, 0, false],
    [17, 7, 0xaa55cc, 0, false],
    [64, 16, 0x123456, 0xffdn, false], /* splits mid-pixel across 4 KiB page! */
    [19, 9, 0x778899, 0, true],
  ]) {
    const s24 = w * 3, b24 = s24 * hh;
    const exp = new Uint8Array(b24);
    for (let i = 0; i < w * hh; i++) {
      exp[i * 3] = col & 0xff; exp[i * 3 + 1] = (col >> 8) & 0xff; exp[i * 3 + 2] = (col >> 16) & 0xff;
    }
    const base = P_DST + BigInt(off);
    h.writeBytes(base, dInit.subarray(0, b24));
    const dVa = neg ? (base + BigInt((hh - 1) * s24)) : base;
    assert.equal(x.kwfex_z3e_solid_24(dVa, neg ? -s24 : s24, w, hh, col), 0, `solid_24 ${w}x${hh} neg=${neg}`);
    assert.equal(sha256(h.readBytes(base, b24)), sha256(exp), `solid_24 parity ${w}x${hh} neg=${neg}`);
  }

  /* 2. copy_rect_24 (disjoint, H+3, H-3, V+1, self, negative stride!) */
  {
    const cw = 61, ch = 19, s24 = 64 * 3, b24 = s24 * 24;
    const buf = dInit.subarray(0, b24);
    for (const [lbl, dOff, sOff, neg] of [
      ["disjoint", -1, -1, false],
      ["H+3", 3, 0, false],
      ["H-3", 0, 3, false],
      ["V+1", s24, 0, false],
      ["self", 0, 0, false],
      ["neg_V+1", 0, s24, true],
    ]) {
      if (lbl === "disjoint") {
        h.writeBytes(P_DST, buf); h.writeBytes(P_SRC, sInit.subarray(0, b24));
        assert.equal(x.kwfex_z3e_copy_rect_24(P_DST, s24, P_SRC, s24, cw, ch), 0, "copy_rect_24 disjoint");
        const exp = buf.slice();
        for (let y = 0; y < ch; y++) exp.set(sInit.subarray(y * s24, y * s24 + cw * 3), y * s24);
        assert.equal(sha256(h.readBytes(P_DST, b24)), sha256(exp), "copy_rect_24 disjoint parity");
      } else {
        h.writeBytes(P_DST, buf);
        const ref = buf.slice();
        const revY = neg ? (dOff < sOff) : (dOff > sOff);
        for (let yi = 0; yi < ch; yi++) {
          const y = revY ? (ch - 1 - yi) : yi;
          const rowBase = neg ? ((ch - 1 - y) * s24) : (y * s24);
          ref.copyWithin(dOff + rowBase, sOff + rowBase, sOff + rowBase + cw * 3);
        }
        const dBase = P_DST + BigInt(dOff + (neg ? (ch - 1) * s24 : 0));
        const sBase = P_DST + BigInt(sOff + (neg ? (ch - 1) * s24 : 0));
        assert.equal(x.kwfex_z3e_copy_rect_24(dBase, neg ? -s24 : s24, sBase, neg ? -s24 : s24, cw, ch), 0, `copy_rect_24 ${lbl}`);
        assert.equal(sha256(h.readBytes(P_DST, b24)), sha256(ref), `copy_rect_24 parity ${lbl}`);
      }
    }
  }

  /* 3. unpremul_alpha_32 (exact parity across edge alphas 0,1,127,128,254,255 + in-place + out-of-place!) */
  {
    const uw = 67, uh = 13, us = uw * 4, ub = us * uh;
    const srcU = sInit.subarray(0, ub).slice();
    const s32 = new Uint32Array(srcU.buffer);
    const edgeA = [0, 1, 127, 128, 254, 255];
    for (let i = 0; i < edgeA.length; i++) {
      s32[i] = ((edgeA[i] << 24) | ((i * 41 + 17) << 16) | (127 << 8) | 255) >>> 0;
    }
    const expU = new Uint8Array(ub), e32 = new Uint32Array(expU.buffer);
    for (let i = 0; i < uw * uh; i++) {
      const p = s32[i], a = p >>> 24;
      if (a === 0) { e32[i] = 0; continue; }
      if (a === 255) { e32[i] = p; continue; }
      const half = a >>> 1;
      const b = Math.min(255, Math.floor(((p & 0xff) * 255 + half) / a));
      const g = Math.min(255, Math.floor((((p >>> 8) & 0xff) * 255 + half) / a));
      const r = Math.min(255, Math.floor((((p >>> 16) & 0xff) * 255 + half) / a));
      e32[i] = (b | (g << 8) | (r << 16) | (a << 24)) >>> 0;
    }
    h.writeBytes(P_SRC, srcU); h.writeBytes(P_DST, dInit.subarray(0, ub));
    assert.equal(x.kwfex_z3e_unpremul_alpha_32(P_DST, us, P_SRC, us, uw, uh), 0, "unpremul out-of-place");
    assert.equal(sha256(h.readBytes(P_DST, ub)), sha256(expU), "unpremul out-of-place parity");
    h.writeBytes(P_DST, srcU);
    assert.equal(x.kwfex_z3e_unpremul_alpha_32(P_DST, us, P_DST, us, uw, uh), 0, "unpremul in-place");
    assert.equal(sha256(h.readBytes(P_DST, ub)), sha256(expU), "unpremul in-place parity");
  }

  /* 4. batch_hline_32 (count=0,1,16,64, clipping, off-bounds, last-span LAST_PAGE!) */
  const packHlines = (list) => {
    const b = new Uint8Array(list.length * 16), dv = new DataView(b.buffer);
    for (let i = 0; i < list.length; i++) {
      dv.setInt32(i * 16, list[i][0], true);
      dv.setInt32(i * 16 + 4, list[i][1], true);
      dv.setInt32(i * 16 + 8, list[i][2], true);
      dv.setUint32(i * 16 + 12, list[i][3] >>> 0, true);
    }
    return b;
  };
  const hlines64 = [];
  for (let i = 0; i < 64; i++) {
    if (i === 2) hlines64.push([10, -1, 20, 0xdeadbeef]);          /* y<0 skipped */
    else if (i === 3) hlines64.push([10, 5, 0, 0xdeadbeef]);      /* len=0 skipped */
    else if (i === 4) hlines64.push([-8, 6, 24, 0x55555555]);     /* left-clipped uniform */
    else if (i === 63) hlines64.push([220, 255, 80, 0x11223344]); /* right-clipped & hits LAST_PAGE! */
    else hlines64.push([(i * 7) % 240, (i * 4) % 254, 24 + (i % 19), (0x10203040 + i * 0x01030507) >>> 0]);
  }
  for (const n of [0, 1, 16, 64]) {
    const sub = hlines64.slice(0, n);
    const exp = dInit.slice(), e32 = new Uint32Array(exp.buffer);
    for (const [sx, sy, len, col] of sub) {
      if (sy < 0 || sy >= PH || len <= 0) continue;
      const x0 = Math.max(0, sx), x1 = Math.min(PW, sx + len);
      for (let xx = x0; xx < x1; xx++) e32[sy * PW + xx] = col >>> 0;
    }
    h.writeBytes(P_DST, dInit); h.writeBytes(P_SPAN, packHlines(sub));
    assert.equal(x.kwfex_z3e_batch_hline_32(P_DST, PS, PW, PH, P_SPAN, n), 0, `batch_hline n=${n}`);
    assert.equal(sha256(h.readBytes(P_DST, PB)), sha256(exp), `batch_hline parity n=${n}`);
  }

  /* 5. Last-row / last-span COW_RO (-5) & code_flag (-6) zero-partial-mutation proofs! */
  for (const [faultLabel, ovFn, expRc] of [
    ["COW_RO", (p) => (p === LAST_PAGE ? { cowRo: true } : {}), -5],
    ["code_flag", (p) => (p === LAST_PAGE ? { codeMarked: true } : {}), -6],
  ]) {
    const hf = new MockHost();
    hf.mapScattered(P_DST, PB, ovFn); hf.mapScattered(P_SRC, PB); hf.mapScattered(P_SPAN, 16384);
    hf.writeBytes(P_DST, dInit); hf.writeBytes(P_SRC, sInit); hf.writeBytes(P_SPAN, packHlines(hlines64));
    const inf = new WebAssembly.Instance(mod, hf.imports());
    const fx = inf.exports;
    fx.kwfex_inline_reset_stats();
    fx.kwfex_inline_bind_tlb(hf.tlbRBase, hf.tlbWBase, 1);
    assert.equal(fx.kwfex_z3e_solid_24(P_DST, PS, 256, 256, 0x112233), expRc, `solid_24 ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_copy_rect_24(P_DST, PS, P_SRC, PS, 256, 256), expRc, `copy_rect_24 ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_unpremul_alpha_32(P_DST, PS, P_SRC, PS, 256, 256), expRc, `unpremul ${faultLabel}`);
    assert.equal(fx.kwfex_z3e_batch_hline_32(P_DST, PS, PW, PH, P_SPAN, 64), expRc, `batch_hline ${faultLabel}`);
    assert.equal(sha256(hf.readBytes(P_DST, PB)), dInitSha, `24bpp/unpremul/hline ${faultLabel} 0 bytes mutated`);
    assert.equal(hf.storeCalls, 0, `24bpp/unpremul/hline ${faultLabel} dummy_writes=0`);
  }

  /* 6. dst vs spans_va alias overlap reject (rc=1) */
  {
    const ha = new MockHost();
    ha.mapScattered(0x00007fffff900000n, 4096);
    const sOff = ha.pages.get(0x00007fffff900000n).off;
    ha.pages.set(0x000055555f900000n, { off: sOff, cowRo: false, codeMarked: false });
    ha.fillTlb(0x000055555f900000n, false);
    ha.writeBytes(0x000055555f900000n, packHlines([[0, 0, 8, 0x11223344]]));
    const ia = new WebAssembly.Instance(mod, ha.imports());
    const ax = ia.exports;
    ax.kwfex_inline_reset_stats();
    ax.kwfex_inline_bind_tlb(ha.tlbRBase, ha.tlbWBase, 1);
    assert.equal(ax.kwfex_z3e_batch_hline_32(0x00007fffff900000n, 32, 8, 1, 0x000055555f900000n, 1), 1, "batch_hline dst/spans alias");
  }

  hline24UnpremulOk = true;
  console.log("H3_24BPP_UNPREMUL_HLINE_CHECK solid24=5 copy24=6 unpremul_edges=6 hline_counts=4 zero_partial_mutation=true dummy_writes=0 liveLinuxIntegration=false");
}

/* 5. V8 mock-TLB report (64x64 & 256x256, clearly labeled v8_mock_tlb_only!) */
const measure = (fn, wu, it) => {
  for (let i = 0; i < wu; i++) fn();
  const ts = [];
  for (let i = 0; i < it; i++) {
    const t0 = process.hrtime.bigint(); fn(); ts.push(Number(process.hrtime.bigint() - t0));
  }
  ts.sort((a, b) => a - b);
  return Number((ts[Math.floor(ts.length / 2)] / 1e3).toFixed(2));
};
const timingsUs = {};
for (const [label, w, h, wu, it] of [["64x64", 64, 64, 100, 100], ["256x256", 256, 256, 20, 30]]) {
  const s = w * 4, hw = w >> 1, hh = h >> 1;
  timingsUs[label] = {
    blend_8888: measure(() => ex.kwfex_z3e_blend_8888(DST_VA, SRC_VA, w, h, s, 173, 1, 0), wu, it),
    blend_32: measure(() => ex.kwfex_z3e_blend_32(DST_VA, SRC_VA, w, h, s, s, 16, 8, 0, 8, 8, 8, 173, 1), wu, it),
    blend_555: measure(() => ex.kwfex_z3e_blend_555(DST_VA, SRC_VA, w, h, w * 2, s, 173, 1), wu, it),
    blend_565: measure(() => ex.kwfex_z3e_blend_565(DST_VA, SRC_VA, w, h, w * 2, s, 11, 5, 0, 173, 1), wu, it),
    blend_24: measure(() => ex.kwfex_z3e_blend_24(DST_VA, SRC_VA, w, h, w * 3, s, 173, 1), wu, it),
    rop2_xor_32: measure(() => ex.kwfex_z3e_rop2_32(DST_VA, s, SRC_VA, s, w, h, 7), wu, it),
    transparent_blit_32: measure(() => ex.kwfex_z3e_transparent_blit_32(DST_VA, s, SRC_VA, s, w, h, 0x00123456), wu, it),
    gradient_h_32: measure(() => ex.kwfex_z3e_gradient_rect_32(DST_VA, s, w, h, 0x1020e005, 0xfe8811fa, 0), wu, it),
    gradient_v_32: measure(() => ex.kwfex_z3e_gradient_rect_32(DST_VA, s, w, h, 0x1020e005, 0xfe8811fa, 1), wu, it),
    mask_blit_32: measure(() => ex.kwfex_z3e_mask_blit_32(DST_VA, s, SRC_VA, s, 0x0000444400200000n, (w + 7) >> 3, w, h), wu, it),
    bilinear_up_32: measure(() => ex.kwfex_z3e_bilinear_stretch_32(DST_VA, s, SRC_VA, hw * 4, w, h, hw, hh), wu, it),
    premul_alpha_32: measure(() => ex.kwfex_z3e_premul_alpha_32(DST_VA, s, SRC_VA, s, w, h), wu, it),
    conv_8_8888: measure(() => ex.kwfex_z3e_convert_8_to_8888(DST_VA, s, SRC_VA, w, 0x0000444400300f00n, w, h), wu, it),
    flip_y_32: measure(() => ex.kwfex_z3e_flip_y_32(DST_VA, s, SRC_VA, s, w, h), wu, it),
    swap_rb_32: measure(() => ex.kwfex_z3e_swap_rb_32(DST_VA, s, SRC_VA, s, w, h), wu, it),
    swap_rb_inplace_32: measure(() => ex.kwfex_z3e_swap_rb_32(DST_VA, s, DST_VA, s, w, h), wu, it),
    conv_4_8888: measure(() => ex.kwfex_z3e_convert_4_to_8888(DST_VA, s, SRC_VA, (w + 1) >> 1, 0x0000444400400fe0n, w, h), wu, it),
    blend_const_alpha_32: measure(() => ex.kwfex_z3e_blend_const_alpha_32(DST_VA, s, SRC_VA, s, w, h, 173), wu, it),
    color_matrix_32: measure(() => ex.kwfex_z3e_color_matrix_32(DST_VA, s, SRC_VA, s, 0x0000444400500ff0n, w, h), wu, it),
    porter_duff_src_over_32: measure(() => ex.kwfex_z3e_porter_duff_32(DST_VA, s, SRC_VA, s, w, h, 0), wu, it),
    rotate90_cw_32: measure(() => ex.kwfex_z3e_rotate90_32(DST_VA, h * 4, SRC_VA, s, w, h, 1), wu, it),
    box_blur_3x3_32: measure(() => ex.kwfex_z3e_box_blur_3x3_32(DST_VA, s, SRC_VA, s, w, h), wu, it),
    alpha_mask_tint_32: measure(() => ex.kwfex_z3e_alpha_mask_tint_32(DST_VA, s, SRC_VA, w, w, h, 0xff12a8e4), wu, it),
    pattern_8x8_32: measure(() => ex.kwfex_z3e_pattern_8x8_32(DST_VA, w, h, s, RECTS_VA + 512n, 0, 0, 0), wu, it),
    solid_32: measure(() => ex.kwfex_z3e_solid_32(DST_VA, w, h, s, 0, 0x11223344), wu, it),
    copy_rect_32: measure(() => ex.kwfex_z3e_copy_rect_32(DST_VA, SRC_VA, w, h, s, s), wu, it),
    copy_rect_32_memmove: measure(() => ex.kwfex_z3e_copy_rect_32_memmove(DST_VA, SRC_VA, w, h, s, s), wu, it),
    rop_xor_32: measure(() => ex.kwfex_z3e_rop_xor_32(DST_VA, SRC_VA, w, h, s, s), wu, it),
    stretch_up_32: measure(() => ex.kwfex_z3e_stretch_32(DST_VA, SRC_VA, w, h, s, hw, hh, hw * 4), wu, it),
    shrink_dn_32: measure(() => ex.kwfex_z3e_stretch_32(DST_VA, SRC_VA, hw, hh, hw * 4, w, h, s), wu, it),
    conv_555_8888: measure(() => ex.kwfex_z3e_convert_555_to_8888(DST_VA, SRC_VA, w, h, s, w * 2), wu, it),
    conv_565_8888: measure(() => ex.kwfex_z3e_convert_565_to_8888(DST_VA, SRC_VA, w, h, s, w * 2, 11, 5, 0), wu, it),
    conv_8888_24: measure(() => ex.kwfex_z3e_convert_8888_to_24(DST_VA, SRC_VA, w, h, w * 3, s), wu, it),
    conv_8888_565: measure(() => ex.kwfex_z3e_convert_8888_to_565(DST_VA, SRC_VA, w, h, w * 2, s, 11, 5, 0), wu, it),
    subpixel_glyph_8888: measure(() => ex.kwfex_z3e_draw_subpixel_glyph_8888(DST_VA, SRC_VA, w, h, s, s, 0x0012a8e4), wu, it),
    gray_glyph_8888: measure(() => ex.kwfex_z3e_draw_gray_glyph_8888(DST_VA, SRC_VA, w, h, s, w, 0x0012a8e4), wu, it),
    rop_or_32: measure(() => ex.kwfex_z3e_rop_or_32(DST_VA, SRC_VA, w, h, s, s), wu, it),
    rop_and_32: measure(() => ex.kwfex_z3e_rop_and_32(DST_VA, SRC_VA, w, h, s, s), wu, it),
    rop_not_32: measure(() => ex.kwfex_z3e_rop_not_32(DST_VA, w, h, s), wu, it),
    conv_1_8888_v128: measure(() => ex.kwfex_z3e_convert_1_to_8888_v128(DST_VA, SRC_VA, w, h, s, (w + 7) >> 3, 0x00102030, 0x00d0e0f0), wu, it),
  };
  console.log(`MULTI_Z3E_V128 ${label}: ` + Object.entries(timingsUs[label]).map(([k, v]) => `${k}=${v}us`).join(" "));
}
const batch16 = {
  solid_rects_32_batch16: measure(() => ex.kwfex_z3e_solid_rects_32(DST_VA, 256, RECTS_VA, BATCH_16_RECTS.length, 0, 0x11223344), 200, 200),
  solid_32_single16: measure(() => {
    for (const [l, t, r, b] of BATCH_16_RECTS) {
      ex.kwfex_z3e_solid_32(DST_VA + BigInt(t * 256 + l * 4), r - l, b - t, 256, 0, 0x11223344);
    }
  }, 200, 200),
};
console.log(`MULTI_Z3E_V128 batch16: batch=${batch16.solid_rects_32_batch16}us single16=${batch16.solid_32_single16}us`);
const polyBatch64 = {
  poly_span_fill_32_batch64: measure(() => ex.kwfex_z3e_poly_span_fill_32(DST_VA, 256, SPANS_VA, POLY_BATCH_64.length, 0x77aa33ee), 100, 100),
  solid_32_single64: measure(() => {
    for (const [y, x0, x1] of POLY_BATCH_64) {
      ex.kwfex_z3e_solid_32(DST_VA + BigInt(y * 256 + x0 * 4), x1 - x0, 1, 256, 0, 0x77aa33ee);
    }
  }, 100, 100),
};
console.log(`MULTI_Z3E_V128 poly_batch64: batch64=${polyBatch64.poly_span_fill_32_batch64}us single64=${polyBatch64.solid_32_single64}us`);

const report = {
  schema: "kwfex.wine-multi-z3e-v128-c2.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18355227522,
  maxSpanPages: 16,
  atomicPreflightUs,
  clippedStretchUs,
  scaledAlphaTransOk,
  rop3HalftoneTileOk,
  batchSprite16Us,
  hline24UnpremulOk,
  wasmSizeBytes,
  functionImportCount: fnImports.length,
  statsIndices: { page_slice_hits: IDX_PS_HITS, page_slice_misses: IDX_PS_MISSES },
  unalignedWidthsTested: widths,
  overlapMemmoveCases: overlapCases,
  timingsUs,
  batch16Us: batch16,
  polyBatch64Us: polyBatch64,
};
writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`);
console.log(`MULTI_Z3E_V128_C2_OK=1 bytes=${wasmSizeBytes} imports=${fnImports.length} widths=${widths.length} overlaps=${overlapCases.length}`);

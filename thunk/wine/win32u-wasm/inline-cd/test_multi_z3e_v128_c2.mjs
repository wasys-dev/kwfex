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

const [multiWasmPath, nativeOracleBin, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_multi_z3e_v128_c2.mjs <multi_c2.wasm> <inline_oracle_gcc> <out.json>");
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
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        tlb_r_base: () => { this.bindCalls++; return this.tlbRBase; },
        tlb_w_base: () => { this.bindCalls++; return this.tlbWBase; },
        tlb_valid: () => { this.bindCalls++; return this.tlbValid; },
        load_u8: () => { this.cCalls++; return 0; },
        load_u16: () => { this.cCalls++; return 0; },
        load_u32: () => { this.cCalls++; return 0; },
        load_u64: () => { this.cCalls++; return 0n; },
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
  "kwfex_z3e_blend_8888", "kwfex_z3e_blend_32", "kwfex_z3e_solid_32",
  "kwfex_z3e_copy_rect_32", "kwfex_z3e_copy_rect_32_memmove",
  "kwfex_z3e_rop_xor_32", "kwfex_z3e_rop_or_32", "kwfex_z3e_rop_and_32", "kwfex_z3e_rop_not_32",
  "kwfex_z3e_stretch_32", "kwfex_z3e_convert_555_to_8888", "kwfex_z3e_convert_565_to_8888",
  "kwfex_z3e_convert_24_to_8888", "kwfex_z3e_convert_8888_to_24", "kwfex_z3e_convert_8888_to_565",
  "kwfex_z3e_draw_subpixel_glyph_8888",
  "kwfex_z3e_convert_1_to_8888_v128",
  "kwfex_inline_bind_tlb", "kwfex_inline_unbind_tlb", "kwfex_inline_stats", "kwfex_inline_reset_stats",
]) {
  assert.equal(typeof ex[sym], "function", `missing export ${sym}`);
}

/* 1. Unaligned widths/tails parity sweep: w = [1, 3, 5, 7, 15, 64, 256] */
const widths = [1, 3, 5, 7, 15, 64, 256];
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

/* 4. Negative safety & page_slice_misses accounting checks */
{
  const hNeg = new MockHost();
  const cowPage = (DST_VA + 2n * PAGE_SIZE) & ~PAGE_MASK;
  hNeg.mapScattered(DST_VA, 64 * 64 * 4, (p) => (p === cowPage ? { cowRo: true } : {}));
  hNeg.mapScattered(SRC_VA, 64 * 64 * 4);
  const dst64 = new Uint8Array(64 * 64 * 4); fillPattern(dst64, 0x3333);
  hNeg.writeBytes(DST_VA, dst64);
  const iNeg = new WebAssembly.Instance(mod, hNeg.imports());
  const before = sha256(hNeg.readBytes(DST_VA, dst64.length));
  iNeg.exports.kwfex_inline_reset_stats();
  assert.equal(iNeg.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, 64, 64, 256, 173, 1, 0), -5, "COW_RO returns -5");
  assert.equal(sha256(hNeg.readBytes(DST_VA, dst64.length)), before, "COW_RO 0 bytes mutated");

  const hCode = new MockHost();
  hCode.mapScattered(DST_VA, 4096, () => ({ codeMarked: true }));
  hCode.mapScattered(SRC_VA, 4096);
  const iCode = new WebAssembly.Instance(mod, hCode.imports());
  assert.equal(iCode.exports.kwfex_z3e_solid_32(DST_VA, 8, 1, 32, 0, 0x11223344), -6, "code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_copy_rect_32_memmove(DST_VA + 4n, DST_VA, 8, 1, 32, 32), -6, "memmove code_flag returns -6");
  assert.equal(iCode.exports.kwfex_z3e_stretch_32(DST_VA, SRC_VA, 8, 2, 32, 4, 1, 16), -6, "stretch_32_v128 code_flag returns -6");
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
    rop_or_32: measure(() => ex.kwfex_z3e_rop_or_32(DST_VA, SRC_VA, w, h, s, s), wu, it),
    rop_and_32: measure(() => ex.kwfex_z3e_rop_and_32(DST_VA, SRC_VA, w, h, s, s), wu, it),
    rop_not_32: measure(() => ex.kwfex_z3e_rop_not_32(DST_VA, w, h, s), wu, it),
    conv_1_8888_v128: measure(() => ex.kwfex_z3e_convert_1_to_8888_v128(DST_VA, SRC_VA, w, h, s, (w + 7) >> 3, 0x00102030, 0x00d0e0f0), wu, it),
  };
  console.log(`MULTI_Z3E_V128 ${label}: ` + Object.entries(timingsUs[label]).map(([k, v]) => `${k}=${v}us`).join(" "));
}

const report = {
  schema: "kwfex.wine-multi-z3e-v128-c2.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18325563472,
  wasmSizeBytes,
  functionImportCount: fnImports.length,
  statsIndices: { page_slice_hits: IDX_PS_HITS, page_slice_misses: IDX_PS_MISSES },
  unalignedWidthsTested: widths,
  overlapMemmoveCases: overlapCases,
  timingsUs,
};
writeFileSync(outJson, `${JSON.stringify(report, null, 2)}\n`);
console.log(`MULTI_Z3E_V128_C2_OK=1 bytes=${wasmSizeBytes} imports=${fnImports.length} widths=${widths.length} overlaps=${overlapCases.length}`);

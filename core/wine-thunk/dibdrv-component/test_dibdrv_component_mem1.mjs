#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Unified whole-component Wine 11.0 `dib_driver` (6/6 TUs) zero-copy `mem1`
 * verification against a native x86-64 verbatim Wine 11.0 `dibdrv` oracle
 * built in the same CI job from pinned Wine 11.0 (db11d0fe).
 *
 * Honest label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [compWasmPath, oraclePath, provPath, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_dibdrv_component_mem1.mjs <component.wasm> <native_oracle> <provenance.json> <report.json>");
}

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
const hasSeq = (bytes, seq) => {
  outer: for (let i = 0; i <= bytes.length - seq.length; i++) {
    for (let j = 0; j < seq.length; j++) if (bytes[i + j] !== seq[j]) continue outer;
    return true;
  }
  return false;
};
const makePattern = (len, seed) => {
  const out = new Uint8Array(len);
  let x = (0x9e3779b9 ^ seed) >>> 0;
  for (let i = 0; i < len; i += 4) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out[i] = x & 0xff; out[i + 1] = (x >>> 8) & 0xff;
    out[i + 2] = (x >>> 16) & 0xff; out[i + 3] = (x >>> 24) & 0xff;
  }
  return out;
};

const PAGE = 4096n;
function createSharedMem1Host(maxPages = 4096) {
  const memory = new WebAssembly.Memory({ initial: 512n, maximum: BigInt(maxPages), address: "i64" });
  const pages = new Map();
  let nextOff = 4096n;
  const mapFragmented = (va, len) => {
    const start = va & ~4095n;
    const end = (va + BigInt(len) - 1n) & ~4095n;
    const list = [];
    for (let p = start; p <= end; p += PAGE) list.push(p);
    for (let i = list.length - 1; i >= 0; i--) {
      pages.set(list[i], { off: nextOff, cowRo: false, codeMarked: false });
      nextOff += PAGE * 2n;
    }
  };
  const setMode = (va, len, { cowRo = false, codeMarked = false } = {}) => {
    const start = va & ~4095n;
    const end = (va + BigInt(len) - 1n) & ~4095n;
    for (let p = start; p <= end; p += PAGE) {
      const e = pages.get(p);
      assert.ok(e, `page not mapped: 0x${p.toString(16)}`);
      e.cowRo = !!cowRo; e.codeMarked = !!codeMarked;
    }
  };
  const writeBytes = (va, bytes) => {
    const u8 = new Uint8Array(memory.buffer);
    let i = 0;
    while (i < bytes.length) {
      const cur = va + BigInt(i);
      const p = pages.get(cur & ~4095n);
      assert.ok(p, `WRITE_UNMAPPED:0x${cur.toString(16)}`);
      const po = Number(cur & 4095n);
      const n = Math.min(bytes.length - i, 4096 - po);
      u8.set(bytes.subarray(i, i + n), Number(p.off) + po);
      i += n;
    }
  };
  const readBytes = (va, len) => {
    const u8 = new Uint8Array(memory.buffer);
    const out = new Uint8Array(len);
    let i = 0;
    while (i < len) {
      const cur = va + BigInt(i);
      const p = pages.get(cur & ~4095n);
      assert.ok(p, `READ_UNMAPPED:0x${cur.toString(16)}`);
      const po = Number(cur & 4095n);
      const n = Math.min(len - i, 4096 - po);
      out.set(u8.subarray(Number(p.off) + po, Number(p.off) + po + n), i);
      i += n;
    }
    return out;
  };
  const checkSpan = (va, maxBytes, isWrite) => {
    if (maxBytes <= 0n) return { status: 0, len: 0, off: 0n };
    const p0 = pages.get(va & ~4095n);
    if (!p0) return { status: -1, len: 0, off: 0n };
    if (isWrite && p0.cowRo) return { status: -5, len: 0, off: 0n };
    if (isWrite && p0.codeMarked) return { status: -6, len: 0, off: 0n };
    const po = va & 4095n;
    const baseOff = p0.off + po;
    let avail = PAGE - po;
    let expectNextOff = p0.off + PAGE;
    let curPage = (va & ~4095n) + PAGE;
    while (avail < maxBytes) {
      const pn = pages.get(curPage);
      if (!pn) break;
      if (isWrite && (pn.cowRo || pn.codeMarked)) break;
      if (pn.off !== expectNextOff) break;
      avail += PAGE;
      expectNextOff += PAGE;
      curPage += PAGE;
    }
    return { status: 0, len: Number(avail < maxBytes ? avail : maxBytes), off: baseOff };
  };
  const preflight = (va, len, isWrite) => {
    if (len <= 0n) return 0;
    const end = va + len - 1n;
    for (let p = va & ~4095n; p <= (end & ~4095n); p += PAGE) {
      const e = pages.get(p);
      if (!e) return -1;
      if (isWrite && e.cowRo) return -5;
      if (isWrite && e.codeMarked) return -6;
    }
    return 0;
  };
  let readSlices = 0, writeSlices = 0, preflightReads = 0, preflightWrites = 0;
  const resetCounts = () => { readSlices = writeSlices = preflightReads = preflightWrites = 0; };
  const getCounts = () => ({ readSlices, writeSlices, preflightReads, preflightWrites });
  const makeRawImports = (privMemGetter) => ({
    page_slice_read_span: (va, maxBytes, outOffPtr) => {
      readSlices++;
      const r = checkSpan(va, BigInt(maxBytes >>> 0), false);
      if (r.status !== 0) return r.status;
      new DataView(privMemGetter().buffer).setBigUint64(outOffPtr >>> 0, r.off, true);
      return r.len;
    },
    page_slice_write_span: (va, maxBytes, outOffPtr) => {
      writeSlices++;
      const r = checkSpan(va, BigInt(maxBytes >>> 0), true);
      if (r.status !== 0) return r.status;
      new DataView(privMemGetter().buffer).setBigUint64(outOffPtr >>> 0, r.off, true);
      return r.len;
    },
    preflight_read_span: (va, len) => { preflightReads++; return preflight(va, len, false); },
    preflight_write_span: (va, len) => { preflightWrites++; return preflight(va, len, true); },
  });
  const writeDtlbTables = (tlbRBase, tlbWBase, overrides = {}) => {
    const dv = new DataView(memory.buffer);
    const INVALID = 0xffffffffffffffffn;
    const CODE_FLAG = 1n << 63n;
    for (let i = 0n; i < 16384n; i++) {
      dv.setBigUint64(Number(tlbRBase + i * 16n), INVALID, true);
      dv.setBigUint64(Number(tlbRBase + i * 16n + 8n), 0n, true);
      dv.setBigUint64(Number(tlbWBase + i * 16n), INVALID, true);
      dv.setBigUint64(Number(tlbWBase + i * 16n + 8n), 0n, true);
    }
    for (const [pageVa, ent] of pages.entries()) {
      const vpn = pageVa >> 12n;
      const idx = vpn & 16383n;
      // C2 #118 ABI 10 slot+8 stores delta `add = host_page_off - page_base` (mod 2^64)!
      const addDelta = BigInt.asUintN(64, ent.off - pageVa);
      dv.setBigUint64(Number(tlbRBase + idx * 16n), vpn, true);
      dv.setBigUint64(Number(tlbRBase + idx * 16n + 8n), addDelta, true);
      const ov = overrides.writeTag ? overrides.writeTag(pageVa, vpn, ent) : undefined;
      if (ov === "INVALID") {
        dv.setBigUint64(Number(tlbWBase + idx * 16n), INVALID, true);
        dv.setBigUint64(Number(tlbWBase + idx * 16n + 8n), 0n, true);
      } else if (ent.codeMarked || ov === "CODE_FLAG") {
        dv.setBigUint64(Number(tlbWBase + idx * 16n), vpn | CODE_FLAG, true);
        dv.setBigUint64(Number(tlbWBase + idx * 16n + 8n), 0n, true);
      } else if (!ent.cowRo) {
        dv.setBigUint64(Number(tlbWBase + idx * 16n), vpn, true);
        dv.setBigUint64(Number(tlbWBase + idx * 16n + 8n), addDelta, true);
      }
    }
  };
  return { memory, mapFragmented, setMode, writeBytes, readBytes, makeRawImports, resetCounts, getCounts, writeDtlbTables, getPageOff: (va) => pages.get(va)?.off };
}

const OP = {
  PATBLT: 1, ALPHABLEND: 2, STRETCHBLT: 3, BITBLT: 4, RECTANGLE: 5,
  LINETO: 6, POLYLINE: 7, ELLIPSE: 8, ROUNDRECT: 9, EXTFLOODFILL: 10,
  SET_CLIP_RGN: 11, SELECT_BRUSH: 12, POLYGON: 13, ARC: 14, CHORD: 15,
  POLYPOLYLINE: 16, PIE: 17, GRADIENT_FILL: 18, GLYPH_ALPHA8: 19,
  GLYPH_LCD: 20, NON32_BATCH: 21,
};
const FLAG_SELF_COPY = 1;
const BS = { SOLID: 0, NULL: 1, HATCHED: 2, PATTERN: 3 };
const PATCOPY = 0x00f00021, PATINVERT = 0x005a0049, DSTINVERT = 0x00550009, SRCCOPY = 0x00cc0020;

const encodeHdr = ({ cmdCount, dstVa, srcVa, w = 64, h = 64, stride = 256, rectScratchVa }) => {
  const b = new Uint8Array(64);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 0x4b444632, true);
  dv.setUint32(4, 1, true);
  dv.setUint32(8, cmdCount, true);
  dv.setBigUint64(16, dstVa, true);
  dv.setBigUint64(24, srcVa, true);
  dv.setInt32(32, w, true);
  dv.setInt32(36, h, true);
  dv.setInt32(40, stride, true);
  dv.setInt32(44, w, true);
  dv.setInt32(48, h, true);
  dv.setInt32(52, stride, true);
  dv.setBigUint64(56, rectScratchVa, true);
  return b;
};

const encodeCmd = (c) => {
  const b = new Uint8Array(128);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, c.op, true);
  dv.setUint32(4, c.flags ?? 0, true);
  dv.setBigUint64(8, c.dstVa ?? 0n, true);
  dv.setBigUint64(16, c.srcVa ?? 0n, true);
  dv.setInt32(24, c.l ?? 0, true);
  dv.setInt32(28, c.t ?? 0, true);
  dv.setInt32(32, c.r ?? 0, true);
  dv.setInt32(36, c.b ?? 0, true);
  dv.setInt32(40, c.sx ?? 0, true);
  dv.setInt32(44, c.sy ?? 0, true);
  dv.setInt32(48, c.sw ?? 0, true);
  dv.setInt32(52, c.sh ?? 0, true);
  dv.setUint32(56, (c.rop ?? 0) >>> 0, true);
  dv.setUint32(60, (c.pen ?? 0) >>> 0, true);
  dv.setUint32(64, (c.brush ?? 0) >>> 0, true);
  dv.setUint32(68, c.brushStyle ?? 0, true);
  dv.setUint32(72, c.brushHatch ?? 0, true);
  dv.setUint32(76, c.aux0 ?? 0, true);
  dv.setUint32(80, c.aux1 ?? 0, true);
  dv.setUint8(84, (c.ca ?? 0) & 0xff);
  dv.setUint8(85, (c.af ?? 0) & 0xff);
  dv.setUint16(86, c.penWidth ?? 0, true);
  dv.setBigUint64(88, c.auxVa ?? 0n, true);
  dv.setUint32(96, c.auxBytes ?? 0, true);
  return b;
};

// 1. Strict binary & import audit
const compBytes = readFileSync(compWasmPath);
const prov = JSON.parse(readFileSync(provPath, "utf8"));
assert.equal(prov.compiled_tus, 6);
assert.equal(prov.blocked_tus, 0);
assert.ok(WebAssembly.validate(compBytes), "component failed WebAssembly.validate");
assert.equal(hasSeq(compBytes, [0xfc, 0x0a, 0x01, 0x00]), false, "forbidden copy_b2p");
assert.equal(hasSeq(compBytes, [0xfc, 0x0a, 0x00, 0x01]), false, "forbidden copy_p2b");
assert.equal(hasSeq(compBytes, [0xfc, 0x0a, 0x00, 0x00]), true, "missing native memory.copy 0 0");
assert.equal(hasSeq(compBytes, [0xfd, 0x95, 0x01]), true, "missing SIMD128 i16x8.mul");

const compMod = new WebAssembly.Module(compBytes);
const compImps = WebAssembly.Module.imports(compMod);
const envImps = compImps.filter((i) => i.module === "env");
const wasiImps = compImps.filter((i) => i.module.startsWith("wasi_"));
const lmmImps = compImps.filter((i) => i.module === "kwfex_lmm");
const trapList = compImps.filter((i) => i.module === "kwfex_win32u_trap").map((i) => i.name).sort();
assert.equal(envImps.length, 0, "env imports forbidden");
assert.equal(wasiImps.length, 0, "wasi imports forbidden");
assert.equal(lmmImps.length, 0, "kwfex_lmm cross-module bridge MUST be 0 (unified component!)");
console.log(`COMP_AUDIT bytes=${compBytes.length} total_imps=${compImps.length} win32u_traps=${trapList.length} [${trapList.join(",")}] env=0 wasi=0 kwfex_lmm=0 copy_b2p=0 copy_p2b=0`);

const host = createSharedMem1Host();
const W = 64, H = 64, ST = 256, LEN = ST * H;
const DST_VA = 0x00007ffff0000000n;
const SRC_VA = 0x0000555500400000n;
const RECTS_VA = 0x0000555501800000n;
const AUX_VA = 0x0000555501900000n;
const UNMAPPED_VA = 0x00007fffd0000000n;
host.mapFragmented(DST_VA, LEN);
host.mapFragmented(SRC_VA, LEN);
host.mapFragmented(RECTS_VA, 8192);
host.mapFragmented(AUX_VA, 4096);

let trapHits = 0;
let ex = null;
const trapImports = {};
for (const name of trapList) {
  trapImports[name] = (...args) => { trapHits++; throw new Error(`UNEXPECTED_WIN32U_TRAP:${name}(${args.map((a) => (typeof a === "bigint" ? "0x" + a.toString(16) : String(a))).join(",")})`); };
}
ex = new WebAssembly.Instance(compMod, {
  kwfex_guest_mem: { memory: host.memory },
  kwfex_guestva_raw: host.makeRawImports(() => ex.memory),
  kwfex_win32u_trap: trapImports,
}).exports;

const hdrPtr = Number(ex.kwfex_comp_kdf2_hdr_ptr());
const cmdsPtr = Number(ex.kwfex_comp_kdf2_cmds_ptr());
const resPtr = Number(ex.kwfex_comp_kdf2_result_ptr());

const tmp = mkdtempSync(join(tmpdir(), "dibdrv-comp-"));
const srcBase = makePattern(LEN, 0x13579bdf);
const dstBase = makePattern(LEN, 0x2468ace0);

const makeRgndata = (rects) => {
  const b = new Uint8Array(32 + rects.length * 16);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 32, true);
  dv.setUint32(4, 1, true); // RDH_RECTANGLES
  dv.setUint32(8, rects.length, true);
  dv.setUint32(12, rects.length * 16, true);
  rects.forEach((r, i) => {
    const o = 32 + i * 16;
    dv.setInt32(o + 0, r[0], true); dv.setInt32(o + 4, r[1], true);
    dv.setInt32(o + 8, r[2], true); dv.setInt32(o + 12, r[3], true);
  });
  return b;
};

const makePolyline = (pts) => {
  const b = new Uint8Array(pts.length * 8);
  const dv = new DataView(b.buffer);
  pts.forEach((p, i) => { dv.setInt32(i * 8, p[0], true); dv.setInt32(i * 8 + 4, p[1], true); });
  return b;
};

const makeChecker8x8 = () => {
  const b = new Uint8Array(64 * 4);
  const dv = new DataView(b.buffer);
  for (let y = 0; y < 8; y++) for (let x = 0; x < 8; x++) {
    dv.setUint32((y * 8 + x) * 4, ((x ^ y) & 1) ? 0x00ffaa22 : 0x00224488, true);
  }
  return b;
};

const makePolyPolyline = (polylines) => {
  const flatPts = polylines.flat();
  const ptsBytes = flatPts.length * 8;
  const b = new Uint8Array(ptsBytes + polylines.length * 4);
  const dv = new DataView(b.buffer);
  flatPts.forEach((p, i) => { dv.setInt32(i * 8, p[0], true); dv.setInt32(i * 8 + 4, p[1], true); });
  polylines.forEach((pl, i) => { dv.setUint32(ptsBytes + i * 4, pl.length, true); });
  return { bytes: b, npts: flatPts.length, npoly: polylines.length };
};

const makeGradientRects = (verts, rects) => {
  const vBytes = verts.length * 16;
  const b = new Uint8Array(vBytes + rects.length * 8);
  const dv = new DataView(b.buffer);
  verts.forEach((v, i) => {
    const o = i * 16;
    dv.setInt32(o + 0, v[0], true);
    dv.setInt32(o + 4, v[1], true);
    dv.setUint16(o + 8, v[2] & 0xffff, true);
    dv.setUint16(o + 10, v[3] & 0xffff, true);
    dv.setUint16(o + 12, v[4] & 0xffff, true);
    dv.setUint16(o + 14, (v[5] ?? 0) & 0xffff, true);
  });
  rects.forEach((r, i) => {
    const o = vBytes + i * 8;
    dv.setUint32(o + 0, r[0], true);
    dv.setUint32(o + 4, r[1], true);
  });
  return { bytes: b, nvert: verts.length, ngrad: rects.length };
};

const gradH = makeGradientRects([
  [4, 4, 0x1000, 0x3000, 0xcc00, 0],
  [60, 30, 0x1000, 0xee00, 0xff00, 0],
], [[0, 1]]);
const gradV = makeGradientRects([
  [4, 34, 0xff00, 0x8800, 0x1100, 0],
  [60, 60, 0xcc00, 0x2200, 0xdd00, 0],
], [[0, 1]]);
const gradHVBytes = new Uint8Array(gradH.bytes.length + gradV.bytes.length);
gradHVBytes.set(gradH.bytes, 0);
gradHVBytes.set(gradV.bytes, gradH.bytes.length);

const makeGlyphAlpha16 = (w, h) => {
  const b = new Uint8Array(w * h);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    b[y * w + x] = (x + y * 2) % 17; // exercises <=1, 2..15, and >=16 branches
  }
  return b;
};
const makeGlyphLcd = (w, h) => {
  const b = new Uint8Array(w * h * 4);
  const dv = new DataView(b.buffer);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const r = (x * 23) & 0xff, g = (y * 23) & 0xff, bl = ((x + y) * 12) & 0xff;
    dv.setUint32((y * w + x) * 4, (x === 0 && y === 0) ? 0 : (x === w - 1 ? 0x00ffffff : ((r << 16) | (g << 8) | bl)), true);
  }
  return b;
};
const glyphAlphaBytes = makeGlyphAlpha16(16, 16);
const glyphLcdBytes = makeGlyphLcd(16, 16);

const nonConvexClipRgn = makeRgndata([
  [4, 4, 24, 58],
  [24, 4, 58, 22],
  [44, 22, 60, 58],
  [24, 42, 44, 58],
]);
const nonConvexAux = new Uint8Array(nonConvexClipRgn.length + glyphAlphaBytes.length + glyphLcdBytes.length);
nonConvexAux.set(nonConvexClipRgn, 0);
nonConvexAux.set(glyphAlphaBytes, nonConvexClipRgn.length);
nonConvexAux.set(glyphLcdBytes, nonConvexClipRgn.length + glyphAlphaBytes.length);
const rgnBytes = makeRgndata([[4, 4, 24, 24], [36, 8, 56, 32], [12, 40, 52, 58]]);
const leftClipRgn = makeRgndata([[19, 12, 50, 50]]);
const starPolyBytes = makePolyline([[32, 6], [48, 56], [8, 24], [56, 24], [16, 56]]);
const polyBytes = makePolyline([[6, 6], [58, 10], [48, 56], [10, 44], [6, 6]]);
const multiStroke = makePolyPolyline([
  [[4, 8], [20, 40], [36, 12], [58, 36]],
  [[8, 54], [32, 30], [56, 56]],
]);
const patBytes = makeChecker8x8();

const scenarios = [
  { name: "patblt_solid_patcopy", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.PATBLT, l: 8, t: 8, r: 56, b: 48, rop: PATCOPY, brush: 0x003366cc }] },
  { name: "patblt_patinvert_rop", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.PATBLT, l: 4, t: 4, r: 60, b: 60, rop: PATINVERT, brush: 0x0055aa33 }] },
  { name: "bitblt_srccopy_disjoint", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.BITBLT, l: 8, t: 8, r: 48, b: 48, sx: 4, sy: 4, rop: SRCCOPY }] },
  { name: "bitblt_srccopy_self_overlap", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.BITBLT, flags: FLAG_SELF_COPY, l: 12, t: 12, r: 44, b: 44, sx: 8, sy: 8, rop: SRCCOPY }] },
  { name: "alphablend_const_alpha", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.ALPHABLEND, l: 8, t: 8, r: 56, b: 56, sx: 4, sy: 4, ca: 160, af: 0 }] },
  { name: "alphablend_ac_src_alpha", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.ALPHABLEND, l: 4, t: 4, r: 60, b: 60, sx: 4, sy: 4, ca: 220, af: 1 }] },
  { name: "stretchblt_scale_up_16_to_48", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.STRETCHBLT, l: 8, t: 8, r: 56, b: 56, sx: 4, sy: 4, sw: 16, sh: 16, rop: SRCCOPY }] },
  { name: "stretchblt_scale_down_48_to_24", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.STRETCHBLT, l: 16, t: 16, r: 40, b: 40, sx: 8, sy: 8, sw: 48, sh: 48, rop: SRCCOPY }] },
  { name: "lineto_diagonal_and_hv", engine: "verbatim_wine_dibdrv", cmds: [
      { op: OP.LINETO, l: 2, t: 2, r: 61, b: 61, pen: 0x0000ff88 },
      { op: OP.LINETO, l: 2, t: 32, r: 61, b: 32, pen: 0x00ff3300 },
      { op: OP.LINETO, l: 32, t: 2, r: 32, b: 61, pen: 0x0000ccff },
    ] },
  { name: "polyline_closed_polygon", engine: "verbatim_wine_dibdrv", aux: polyBytes, cmds: [{ op: OP.POLYLINE, aux0: 5, auxVa: AUX_VA, auxBytes: polyBytes.length, pen: 0x00ffee00 }] },
  { name: "rectangle_pen_and_brush", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.RECTANGLE, l: 6, t: 6, r: 58, b: 54, pen: 0x00eeaa22, brush: 0x00224499 }] },
  { name: "ellipse_pen_and_brush", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.ELLIPSE, l: 8, t: 10, r: 56, b: 54, pen: 0x00ffffff, brush: 0x00992244 }] },
  { name: "roundrect_pen_and_brush", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.ROUNDRECT, l: 6, t: 8, r: 58, b: 56, aux0: 16, aux1: 16, pen: 0x0000ffcc, brush: 0x00334477 }] },
  { name: "extfloodfill_surface", engine: "verbatim_wine_dibdrv", cmds: [
      { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00102030 },
      { op: OP.RECTANGLE, l: 10, t: 10, r: 50, b: 50, pen: 0x00ffffff, brush: 0x00102030 },
      { op: OP.EXTFLOODFILL, l: 24, t: 24, brush: 0x00102030, pen: 0x00ff4422, rop: 1 },
    ] },
  { name: "multirect_rgndata_clip", engine: "verbatim_wine_dibdrv", aux: rgnBytes, cmds: [
      { op: OP.SET_CLIP_RGN, aux0: 3, auxVa: AUX_VA, auxBytes: rgnBytes.length },
      { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x0022bb66 },
      { op: OP.ELLIPSE, l: 4, t: 4, r: 60, b: 60, pen: 0x00ffffff, brush: 0x00dd4411 },
      { op: OP.SET_CLIP_RGN, aux0: 0 },
    ] },
  { name: "hatch_brush_bs_hatched", engine: "verbatim_wine_dibdrv", cmds: [{ op: OP.PATBLT, l: 4, t: 4, r: 60, b: 60, brushStyle: BS.HATCHED, brushHatch: 5, brush: 0x00ee8822 }] },
  { name: "pattern_brush_bs_pattern", engine: "verbatim_wine_dibdrv", aux: patBytes, cmds: [
      { op: OP.SELECT_BRUSH, brushStyle: BS.PATTERN, aux0: 8, aux1: 8, auxVa: AUX_VA, auxBytes: patBytes.length },
      { op: OP.PATBLT, l: 4, t: 4, r: 60, b: 60, brushStyle: BS.PATTERN },
    ] },
  { name: "kdf2_resident_batch", engine: "verbatim_wine_dibdrv", cmds: [
      { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00201008 },
      { op: OP.RECTANGLE, l: 4, t: 4, r: 60, b: 60, pen: 0x00eecc44, brush: 0x00334455 },
      { op: OP.LINETO, l: 4, t: 4, r: 59, b: 59, pen: 0x0000ff88 },
      { op: OP.STRETCHBLT, l: 34, t: 10, r: 58, b: 34, sx: 0, sy: 0, sw: 16, sh: 16, rop: SRCCOPY },
      { op: OP.ALPHABLEND, l: 12, t: 20, r: 44, b: 52, sx: 8, sy: 8, ca: 180, af: 1 },
      { op: OP.BITBLT, flags: FLAG_SELF_COPY, l: 4, t: 40, r: 28, b: 58, sx: 16, sy: 16, rop: SRCCOPY },
    ] },
  { name: "polygon_winding_fill", engine: "verbatim_wine_dibdrv", aux: starPolyBytes, cmds: [
      { op: OP.POLYGON, aux0: 5, aux1: 2, auxVa: AUX_VA, auxBytes: starPolyBytes.length, pen: 0x00ffffff, brush: 0x00cc4422 },
    ] },
  { name: "stretchblt_left_clipped_up_and_down", engine: "verbatim_wine_dibdrv", aux: leftClipRgn, cmds: [
      { op: OP.SET_CLIP_RGN, aux0: 1, auxVa: AUX_VA, auxBytes: leftClipRgn.length },
      { op: OP.STRETCHBLT, l: 8, t: 8, r: 56, b: 56, sx: 4, sy: 4, sw: 16, sh: 16, rop: SRCCOPY },
      { op: OP.STRETCHBLT, l: 8, t: 8, r: 32, b: 32, sx: 8, sy: 8, sw: 48, sh: 48, rop: SRCCOPY },
      { op: OP.SET_CLIP_RGN, aux0: 0 },
    ] },
  { name: "arc_and_chord", engine: "verbatim_wine_dibdrv", cmds: [
      { op: OP.ARC, l: 6, t: 6, r: 42, b: 42, sx: 42, sy: 24, sw: 6, sh: 24, pen: 0x0000ffcc },
      { op: OP.CHORD, l: 22, t: 22, r: 58, b: 58, sx: 58, sy: 40, sw: 22, sh: 22, pen: 0x00ffffff, brush: 0x002266cc },
    ] },
  { name: "polypolyline_multi_stroke", engine: "verbatim_wine_dibdrv", aux: multiStroke.bytes, cmds: [
      { op: OP.POLYPOLYLINE, aux0: multiStroke.npts, aux1: multiStroke.npoly, auxVa: AUX_VA, auxBytes: multiStroke.bytes.length, pen: 0x00ffaa22 },
    ] },
  { name: "pie_wedge_fill", engine: "verbatim_wine_dibdrv", cmds: [
      { op: OP.PIE, l: 8, t: 8, r: 56, b: 56, sx: 56, sy: 32, sw: 20, sh: 8, pen: 0x00ffffff, brush: 0x0033aa66 },
    ] },
  { name: "gradient_fill_h_and_v", engine: "verbatim_wine_dibdrv", aux: gradHVBytes, cmds: [
      { op: OP.GRADIENT_FILL, aux0: gradH.nvert, aux1: gradH.ngrad, rop: 0, auxVa: AUX_VA, auxBytes: gradH.bytes.length },
      { op: OP.GRADIENT_FILL, aux0: gradV.nvert, aux1: gradV.ngrad, rop: 1, auxVa: AUX_VA + BigInt(gradH.bytes.length), auxBytes: gradV.bytes.length },
    ] },
  { name: "glyph_alpha8_wine_aa17", engine: "verbatim_wine_dibdrv", aux: glyphAlphaBytes, cmds: [
      { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00182233 },
      { op: OP.GLYPH_ALPHA8, l: 16, t: 16, aux0: 16, aux1: 16, auxVa: AUX_VA, auxBytes: glyphAlphaBytes.length, pen: 0x00ffeeaa },
    ] },
  { name: "glyph_subpixel_lcd_wine", engine: "verbatim_wine_dibdrv", aux: glyphLcdBytes, cmds: [
      { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00221830 },
      { op: OP.GLYPH_LCD, l: 20, t: 20, aux0: 16, aux1: 16, auxVa: AUX_VA, auxBytes: glyphLcdBytes.length, pen: 0x00ffdd66 },
    ] },
  { name: "glyph_subpixel_lcd_gamma1800", engine: "verbatim_wine_dibdrv", aux: glyphLcdBytes, cmds: [
      { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00221830 },
      { op: OP.GLYPH_LCD, l: 20, t: 20, rop: 1, aux0: 16, aux1: 16, auxVa: AUX_VA, auxBytes: glyphLcdBytes.length, pen: 0x00ffdd66 },
    ] },
  { name: "non32_rgb565_batch", engine: "verbatim_wine_dibdrv", cmds: [
      { op: OP.NON32_BATCH, aux0: 16 },
    ] },
  { name: "non32_rgb888_batch", engine: "verbatim_wine_dibdrv", cmds: [
      { op: OP.NON32_BATCH, aux0: 24 },
    ] },
  { name: "non32_rgb555_batch", engine: "verbatim_wine_dibdrv", cmds: [
      { op: OP.NON32_BATCH, aux0: 15 },
    ] },
  { name: "indexed_8bpp_paletted_to_32bpp", engine: "verbatim_wine_dibdrv", cmds: [
      { op: OP.NON32_BATCH, aux0: 8 },
    ] },
  { name: "mono_1bpp_mask_to_32bpp", engine: "verbatim_wine_dibdrv", cmds: [
      { op: OP.NON32_BATCH, aux0: 1 },
    ] },
  { name: "nonconvex_hrgn_all_ops", engine: "verbatim_wine_dibdrv", aux: nonConvexAux, cmds: [
      { op: OP.SET_CLIP_RGN, aux0: 4, auxVa: AUX_VA, auxBytes: nonConvexClipRgn.length },
      { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x001a283c },
      { op: OP.BITBLT, l: 2, t: 2, r: 60, b: 60, sx: 0, sy: 0, rop: SRCCOPY },
      { op: OP.ALPHABLEND, l: 4, t: 4, r: 60, b: 60, sx: 4, sy: 4, ca: 150, af: 0 },
      { op: OP.ELLIPSE, l: 6, t: 6, r: 58, b: 58, pen: 0x00ffffff, brush: 0x00cc4422 },
      { op: OP.GLYPH_ALPHA8, l: 16, t: 16, aux0: 16, aux1: 16, auxVa: AUX_VA + BigInt(nonConvexClipRgn.length), auxBytes: glyphAlphaBytes.length, pen: 0x00ffeeaa },
      { op: OP.GLYPH_LCD, l: 36, t: 14, rop: 1, aux0: 16, aux1: 16, auxVa: AUX_VA + BigInt(nonConvexClipRgn.length + glyphAlphaBytes.length), auxBytes: glyphLcdBytes.length, pen: 0x00ffdd66 },
      { op: OP.SET_CLIP_RGN, aux0: 0 },
    ] },
];

const results = [];
let totalInModKpf1 = 0;
let totalMem0Ops = 0;

try {
  for (const sc of scenarios) {
    host.setMode(DST_VA, LEN, { cowRo: false, codeMarked: false });
    host.writeBytes(DST_VA, dstBase);
    host.writeBytes(SRC_VA, srcBase);
    if (sc.aux) host.writeBytes(AUX_VA, sc.aux);
    ex.kwfex_comp_reset_state();

    const hdr = encodeHdr({ cmdCount: sc.cmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
    const cmdBytes = sc.cmds.map(encodeCmd);
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(hdr, hdrPtr);
    cmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));

    const rc = ex.kwfex_comp_kdf2_dispatch() | 0;
    assert.equal(rc, 0, `${sc.name}: wasm rc=${rc}`);
    const dv = new DataView(ex.memory.buffer, resPtr, 32);
    const inMod = dv.getUint32(8, true);
    const mem0Ops = dv.getUint32(12, true);
    totalInModKpf1 += inMod;
    totalMem0Ops += mem0Ops;

    const wasmOut = host.readBytes(DST_VA, LEN);
    const wasmSha = sha256(wasmOut);

    // Run native x86-64 oracle on exact same request + inputs!
    const reqBufLen = 64 + sc.cmds.length * 128 + 4 + (sc.aux ? sc.aux.length : 0);
    const reqBuf = new Uint8Array(reqBufLen);
    reqBuf.set(hdr, 0);
    cmdBytes.forEach((cb, i) => reqBuf.set(cb, 64 + i * 128));
    const auxLenOff = 64 + sc.cmds.length * 128;
    new DataView(reqBuf.buffer).setUint32(auxLenOff, sc.aux ? sc.aux.length : 0, true);
    if (sc.aux) reqBuf.set(sc.aux, auxLenOff + 4);

    const pReq = join(tmp, `${sc.name}.req`);
    const pDst = join(tmp, `${sc.name}.dst`);
    const pSrc = join(tmp, `${sc.name}.src`);
    const pOut = join(tmp, `${sc.name}.out`);
    writeFileSync(pReq, reqBuf);
    writeFileSync(pDst, dstBase);
    writeFileSync(pSrc, srcBase);
    execFileSync(oraclePath, [pReq, pDst, pSrc, pOut]);
    const oracleSha = sha256(readFileSync(pOut));

    assert.equal(wasmSha, oracleSha, `${sc.name}: SHA-256 mismatch wasm=${wasmSha} oracle=${oracleSha}`);
    results.push({ name: sc.name, engine: sc.engine, status: "PASS", sha256: wasmSha, inModuleKpf1Calls: inMod, mem0PixelOps: mem0Ops });
    console.log(`SCENARIO_PASS ${sc.name} engine=${sc.engine} sha=${wasmSha.slice(0, 12)} kpf1_inmod=${inMod} mem0_ops=${mem0Ops}`);
  }

  // Fault/soundness tests: ZERO bytes mutated on -5 (COW_RO), -6 (CODE_FLAG), -1 (UNMAPPED)!
  const baseSha = sha256(dstBase);
  const faultTests = [
    { name: "fault_cow_ro_patblt", mode: { cowRo: true }, expect: -5, cmd: { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00ff0000 } },
    { name: "fault_cow_ro_ellipse", mode: { cowRo: true }, expect: -5, cmd: { op: OP.ELLIPSE, l: 8, t: 8, r: 56, b: 56, pen: 0xffffff, brush: 0x00ff00 } },
    { name: "fault_cow_ro_stretchblt", mode: { cowRo: true }, expect: -5, cmd: { op: OP.STRETCHBLT, l: 8, t: 8, r: 56, b: 56, sx: 0, sy: 0, sw: 16, sh: 16, rop: SRCCOPY } },
    { name: "fault_code_flag_rectangle", mode: { codeMarked: true }, expect: -6, cmd: { op: OP.RECTANGLE, l: 4, t: 4, r: 60, b: 60, pen: 0xffffff, brush: 0x112233 } },
    { name: "fault_code_flag_roundrect", mode: { codeMarked: true }, expect: -6, cmd: { op: OP.ROUNDRECT, l: 4, t: 4, r: 60, b: 60, aux0: 12, aux1: 12, pen: 0xffffff, brush: 0x112233 } },
    { name: "fault_code_flag_non32_rgb565", mode: { codeMarked: true }, expect: -6, cmd: { op: OP.NON32_BATCH, aux0: 16 } },
    { name: "fault_unmapped_patblt", unmapped: true, expect: -1, cmd: { op: OP.PATBLT, l: 0, t: 0, r: 16, b: 16, rop: PATCOPY, brush: 0x00ff0000 } },
  ];
  for (const ft of faultTests) {
    host.setMode(DST_VA, LEN, ft.mode ?? {});
    if (!ft.unmapped) host.writeBytes(DST_VA, dstBase);
    ex.kwfex_comp_reset_state();
    const hdr = encodeHdr({ cmdCount: 1, dstVa: ft.unmapped ? UNMAPPED_VA : DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(hdr, hdrPtr);
    m1.set(encodeCmd(ft.cmd), cmdsPtr);
    const rc = ex.kwfex_comp_kdf2_dispatch() | 0;
    assert.equal(rc, ft.expect, `${ft.name}: expected ${ft.expect}, got ${rc}`);
    if (!ft.unmapped) {
      host.setMode(DST_VA, LEN, {});
      assert.equal(sha256(host.readBytes(DST_VA, LEN)), baseSha, `${ft.name}: dst bytes mutated on fault!`);
    }
    console.log(`FAULT_PASS ${ft.name} rc=${rc} bytes_mutated=0`);
  }
  assert.equal(trapHits, 0, `unexpected win32u traps hit: ${trapHits}`);
  assert.ok(totalInModKpf1 > 0, "expected in-module KPF1 calls > 0");

  // Stage C: KDF2_INLINE_DTLB_ZERO_JS (C2 ABI 10 16B direct-mapped inline DTLB!)
  const TLB_R_BASE = BigInt(24 * 1024 * 1024);
  const TLB_W_BASE = BigInt(24 * 1024 * 1024 + 262144);
  const memBytes = BigInt(host.memory.buffer.byteLength);
  const dtlbBatchCmds = [
    { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00201008 },
    { op: OP.RECTANGLE, l: 4, t: 4, r: 60, b: 60, pen: 0x00eecc44, brush: 0x00334455 },
    { op: OP.LINETO, l: 4, t: 4, r: 59, b: 59, pen: 0x0000ff88 },
    { op: OP.ALPHABLEND, l: 12, t: 20, r: 44, b: 52, sx: 8, sy: 8, ca: 180, af: 1 },
    { op: OP.BITBLT, flags: FLAG_SELF_COPY, l: 4, t: 40, r: 28, b: 58, sx: 16, sy: 16, rop: SRCCOPY },
  ];
  // 1. Capture native x86-64 oracle baseline for dtlbBatchCmds
  const dHdr = encodeHdr({ cmdCount: dtlbBatchCmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
  const dCmdBytes = dtlbBatchCmds.map(encodeCmd);
  const dReqBuf = new Uint8Array(64 + dtlbBatchCmds.length * 128 + 4);
  dReqBuf.set(dHdr, 0);
  dCmdBytes.forEach((cb, i) => dReqBuf.set(cb, 64 + i * 128));
  const dpReq = join(tmp, "dtlb.req"), dpDst = join(tmp, "dtlb.dst"), dpSrc = join(tmp, "dtlb.src"), dpOut = join(tmp, "dtlb.out");
  writeFileSync(dpReq, dReqBuf); writeFileSync(dpDst, dstBase); writeFileSync(dpSrc, srcBase);
  execFileSync(oraclePath, [dpReq, dpDst, dpSrc, dpOut]);
  const dOracleSha = sha256(readFileSync(dpOut));

  // 2. Bind C2 inline DTLB and prove 0 JS page_slice_read/write calls!
  host.setMode(DST_VA, LEN, { cowRo: false, codeMarked: false });
  host.writeBytes(DST_VA, dstBase);
  host.writeBytes(SRC_VA, srcBase);
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
  assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0, "bind_dtlb failed");
  ex.kwfex_mem1_dtlb_stats_reset();
  host.resetCounts();
  ex.kwfex_comp_reset_state();
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(dHdr, hdrPtr);
    dCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "KDF2_INLINE_DTLB_ZERO_JS dispatch failed");
  const dtlbCounts = host.getCounts();
  const dtlbHits = ex.kwfex_mem1_dtlb_hits() >>> 0;
  const dtlbMisses = ex.kwfex_mem1_dtlb_misses() >>> 0;
  assert.equal(dtlbCounts.readSlices, 0, `expected 0 JS readSlices, got ${dtlbCounts.readSlices}`);
  assert.equal(dtlbCounts.writeSlices, 0, `expected 0 JS writeSlices, got ${dtlbCounts.writeSlices}`);
  assert.ok(dtlbHits > 0, "expected dtlbHits > 0");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), dOracleSha, "KDF2_INLINE_DTLB_ZERO_JS SHA mismatch");

  // 3. CODE_FLAG -> -6 with 0 JS page_slice calls & 0 bytes mutated!
  host.writeBytes(DST_VA, dstBase);
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE, { writeTag: (p) => (p === DST_VA ? "CODE_FLAG" : undefined) });
  ex.kwfex_mem1_cache_reset();
  ex.kwfex_mem1_dtlb_stats_reset();
  host.resetCounts();
  ex.kwfex_comp_reset_state();
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(encodeHdr({ cmdCount: 1, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA }), hdrPtr);
    m1.set(encodeCmd({ op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00ff0000 }), cmdsPtr);
  }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, -6, "inline DTLB CODE_FLAG must return -6");
  const cfCounts = host.getCounts();
  const cfBlocked = ex.kwfex_mem1_dtlb_code_flag_blocked() >>> 0;
  assert.ok(cfBlocked >= 1, "expected code_flag_blocked >= 1");
  assert.equal(cfCounts.writeSlices, 0, "CODE_FLAG must reject before JS writeSlice");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), baseSha, "CODE_FLAG mutated dst!");

  // 4. INVALID_TAG on COW_RO page -> falls back cleanly to host -> -5, 0 bytes mutated!
  host.setMode(DST_VA, LEN, { cowRo: true });
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE, { writeTag: () => "INVALID" });
  ex.kwfex_mem1_cache_reset();
  ex.kwfex_comp_reset_state();
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(encodeHdr({ cmdCount: 1, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA }), hdrPtr);
    m1.set(encodeCmd({ op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00ff0000 }), cmdsPtr);
  }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, -5, "INVALID_TAG COW_RO fallback must return -5");
  host.setMode(DST_VA, LEN, {});
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), baseSha, "INVALID_TAG COW_RO mutated dst!");

  // 5. Unbind (0,0,0) clears stale entries and falls back cleanly to host page_slice!
  assert.equal(ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n) | 0, 0, "unbind failed");
  host.writeBytes(DST_VA, dstBase);
  host.resetCounts();
  ex.kwfex_comp_reset_state();
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(dHdr, hdrPtr);
    dCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "post-unbind dispatch failed");
  const ubCounts = host.getCounts();
  assert.ok(ubCounts.readSlices > 0 && ubCounts.writeSlices > 0, "post-unbind must use host page_slice");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), dOracleSha, "post-unbind SHA mismatch");

  // 6. Stage D: Mid-span CODE_FLAG on page 1 of a multi-page contiguous write (0 bytes mutated on page 1!)
  host.setMode(DST_VA, LEN, { cowRo: false, codeMarked: false });
  host.writeBytes(DST_VA, dstBase);
  const page1Va = DST_VA + 4096n;
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE, { writeTag: (p) => (p === page1Va ? "CODE_FLAG" : undefined) });
  assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0, "mid-span bind_dtlb failed");
  ex.kwfex_mem1_dtlb_stats_reset();
  host.resetCounts();
  ex.kwfex_comp_reset_state();
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(encodeHdr({ cmdCount: 1, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA }), hdrPtr);
    m1.set(encodeCmd({ op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x000000ff }), cmdsPtr);
  }
  const midRc = ex.kwfex_comp_kdf2_dispatch() | 0;
  assert.equal(midRc, -6, `mid-span CODE_FLAG must return -6, got ${midRc}`);
  assert.equal(sha256(host.readBytes(page1Va, 4096)), sha256(dstBase.subarray(4096, 8192)), "mid-span CODE_FLAG mutated page 1!");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), baseSha, "mid-span CODE_FLAG mutated dst!");
  assert.ok((ex.kwfex_mem1_dtlb_code_flag_blocked() >>> 0) >= 1, "mid-span CODE_FLAG counter must increment");

  // 7. Stage D: Unaligned cross-4K-page u32 LE split read/write (offset +4094 across scattered PFNs, 0 JS calls!)
  host.setMode(DST_VA, LEN, { cowRo: false, codeMarked: false });
  host.writeBytes(DST_VA, dstBase);
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
  assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0, "split bind_dtlb failed");
  host.resetCounts();
  const splitVa = DST_VA + 4094n;
  const splitVal = 0xdeadbeef >>> 0;
  ex.__kwfex_gva_raw_store_u32(splitVa, splitVal);
  const splitGot = ex.__kwfex_gva_raw_load_u32(splitVa) >>> 0;
  assert.equal(splitGot, splitVal, `cross-page split_u32 mismatch got=0x${splitGot.toString(16)}`);
  const splitCounts = host.getCounts();
  assert.equal(splitCounts.readSlices, 0, `split_u32 expected 0 readSlices, got ${splitCounts.readSlices}`);
  assert.equal(splitCounts.writeSlices, 0, `split_u32 expected 0 writeSlices, got ${splitCounts.writeSlices}`);
  ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n);

  console.log(`KDF2_INLINE_DTLB_ZERO_JS_PASS warm_slices=${dtlbCounts.readSlices}r/${dtlbCounts.writeSlices}w warm_pf=${dtlbCounts.preflightReads}r/${dtlbCounts.preflightWrites}w dtlb_hits=${dtlbHits} dtlb_misses=${dtlbMisses} code_flag=-6 blocked=${cfBlocked} invalid_cow_ro=-5 unbind_ok=1 midspan_code_flag=-6 split_u32_ok=1`);

  // 8. Stage E: O(1) kwfex_mem1_bind_gen (mode=1 mem0, mode=2 mem1, mode=0 off)
  const GEN_MEM0_OFF = BigInt(25 * 1024 * 1024);
  const genMem1Ptr = ex.kwfex_mem1_test_gen_word_addr();
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_MEM0_OFF), 10n, true);
  assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0);
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
  assert.equal(ex.kwfex_mem1_bind_gen(GEN_MEM0_OFF, 1) | 0, 0, "bind_gen mode=1 failed");
  const g0 = ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0;
  ex.kwfex_comp_reset_state();
  { const m1 = new Uint8Array(ex.memory.buffer); m1.set(dHdr, hdrPtr); dCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128)); }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0);
  assert.equal(ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0, g0, "unchanged gen0 bumped");
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_MEM0_OFF), 11n, true);
  ex.kwfex_comp_reset_state();
  { const m1 = new Uint8Array(ex.memory.buffer); m1.set(dHdr, hdrPtr); dCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128)); }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0);
  const g1 = ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0;
  assert.equal(g1, g0 + 1, "gen0 bump must invalidate once");
  // mode=2 (mem1)
  new DataView(ex.memory.buffer).setBigUint64(Number(genMem1Ptr), 20n, true);
  assert.equal(ex.kwfex_mem1_bind_gen(genMem1Ptr, 2) | 0, 0, "bind_gen mode=2 failed");
  new DataView(ex.memory.buffer).setBigUint64(Number(genMem1Ptr), 21n, true);
  ex.kwfex_comp_reset_state();
  { const m1 = new Uint8Array(ex.memory.buffer); m1.set(dHdr, hdrPtr); dCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128)); }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0);
  const g2 = ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0;
  assert.equal(g2, g1 + 1, "gen1 bump must invalidate once");
  // mode=0 (off)
  assert.equal(ex.kwfex_mem1_bind_gen(0n, 0) | 0, 0);
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_MEM0_OFF), 999n, true);
  ex.kwfex_comp_reset_state();
  { const m1 = new Uint8Array(ex.memory.buffer); m1.set(dHdr, hdrPtr); dCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128)); }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0);
  assert.equal(ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0, g2, "disabled gen must not bump");

  // 9. Stage E: Padded-stride 64x64 bulk_rect_copy_v1 on 512x256 (stride=2048 scattered 4K)
  // Pick VA bases separated from DST_VA/SRC_VA mod 64 MiB (16384 * 4096) to avoid DTLB slot aliasing!
  const PW = 512, PH = 256, PSTRIDE = PW * 4, PLEN = PSTRIDE * PH;
  const PDST_VA = 0x00007fffc1000000n;
  const PSRC_VA = 0x0000555512000000n;
  host.mapFragmented(PDST_VA, PLEN);
  host.mapFragmented(PSRC_VA, PLEN);
  const pDstInit = new Uint8Array(PLEN);
  const pSrcInit = new Uint8Array(PLEN);
  for (let i = 0; i < PLEN; i++) { pDstInit[i] = (i * 13 + 7) & 0xff; pSrcInit[i] = (i * 29 + 11) & 0xff; }
  host.writeBytes(PDST_VA, pDstInit);
  host.writeBytes(PSRC_VA, pSrcInit);
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
  assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0);
  host.resetCounts();
  assert.equal(ex.kwfex_mem1_bulk_rect_copy_v1(PDST_VA + BigInt(16 * PSTRIDE + 12 * 4), PSTRIDE, PSRC_VA + BigInt(8 * PSTRIDE + 20 * 4), PSTRIDE, 64, 64) | 0, 0);
  const bulkCounts = host.getCounts();
  assert.equal(bulkCounts.readSlices, 0, "bulk_rect_copy_v1 expected 0 readSlices");
  assert.equal(bulkCounts.writeSlices, 0, "bulk_rect_copy_v1 expected 0 writeSlices");
  const pRef = new Uint8Array(pDstInit);
  for (let y = 0; y < 64; y++) {
    const dOff = (16 + y) * PSTRIDE + 12 * 4;
    const sOff = (8 + y) * PSTRIDE + 20 * 4;
    pRef.set(pSrcInit.subarray(sOff, sOff + 64 * 4), dOff);
  }
  assert.equal(sha256(host.readBytes(PDST_VA, PLEN)), sha256(pRef), "bulk_rect_copy_v1 padded-stride SHA mismatch");
  // Self-overlap right+down shift on scattered 4K
  host.writeBytes(PDST_VA, pDstInit);
  assert.equal(ex.kwfex_mem1_bulk_rect_copy_v1(PDST_VA + BigInt(20 * PSTRIDE + 16 * 4), PSTRIDE, PDST_VA + BigInt(16 * PSTRIDE + 12 * 4), PSTRIDE, 64, 64) | 0, 0);
  const pOvlRef = new Uint8Array(pDstInit);
  for (let y = 63; y >= 0; y--) {
    const dOff = (20 + y) * PSTRIDE + 16 * 4;
    const sOff = (16 + y) * PSTRIDE + 12 * 4;
    pOvlRef.set(pOvlRef.subarray(sOff, sOff + 64 * 4), dOff);
  }
  assert.equal(sha256(host.readBytes(PDST_VA, PLEN)), sha256(pOvlRef), "bulk_rect_copy_v1 self-overlap SHA mismatch");
  // CODE_FLAG on mid-rect row -> -6, 0 bytes mutated!
  host.writeBytes(PDST_VA, pDstInit);
  const midPage = PDST_VA + BigInt(32 * PSTRIDE);
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE, { writeTag: (p) => (p === midPage ? "CODE_FLAG" : undefined) });
  assert.equal(ex.kwfex_mem1_bulk_rect_copy_v1(PDST_VA + BigInt(16 * PSTRIDE), PSTRIDE, PSRC_VA, PSTRIDE, 64, 64) | 0, -6);
  assert.equal(sha256(host.readBytes(PDST_VA, PLEN)), sha256(pDstInit), "bulk_rect_copy_v1 CODE_FLAG mutated dst!");
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);

  // 10. Stage E: Honest 5-trial [min..max] benchmark (v8_mock_tlb_only, liveLinuxIntegration=false)
  const benchMedian = (arr) => { const s = [...arr].sort((a, b) => a - b); return { med: s[s.length >> 1], min: s[0], max: s[s.length - 1] }; };
  const runBench = (fn, iters, reps = 5) => {
    for (let i = 0; i < iters; i++) fn(); // full-trial V8 JIT warmup (no outlier dropping)
    const samples = [];
    for (let r = 0; r < reps; r++) {
      const t0 = performance.now();
      for (let i = 0; i < iters; i++) fn();
      samples.push(performance.now() - t0);
    }
    return benchMedian(samples);
  };
  const bIters = 240;
  // KDF2 batch: inline DTLB vs host slice
  assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0);
  const kdf2DtlbStats = runBench(() => {
    ex.kwfex_comp_reset_state();
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(dHdr, hdrPtr);
    dCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
    ex.kwfex_comp_kdf2_dispatch();
  }, bIters);
  assert.equal(ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n) | 0, 0);
  const kdf2HostStats = runBench(() => {
    ex.kwfex_comp_reset_state();
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(dHdr, hdrPtr);
    dCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
    ex.kwfex_comp_kdf2_dispatch();
  }, bIters);
  // Bulk2D padded-stride 64x64 copy on 512x256 scattered 4K
  assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0);
  const bulkCopyStats = runBench(() => {
    ex.kwfex_mem1_bulk_rect_copy_v1(PDST_VA + BigInt(16 * PSTRIDE + 12 * 4), PSTRIDE, PSRC_VA + BigInt(8 * PSTRIDE + 20 * 4), PSTRIDE, 64, 64);
  }, 2400);
  ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n);
  const kdf2Speedup = +(kdf2HostStats.med / kdf2DtlbStats.med).toFixed(3);
  const kdf2Disjoint = kdf2DtlbStats.max < kdf2HostStats.min;
  console.log(`KDF2_STAGE_E_GEN_AND_BULK2D_PASS gen_mode1=1 gen_mode2=1 gen_off=1 bulk2d_0js=1 bulk2d_ovl=1 bulk2d_code_flag=-6 kdf2_host_ms=${kdf2HostStats.med.toFixed(3)}[${kdf2HostStats.min.toFixed(3)}..${kdf2HostStats.max.toFixed(3)}] kdf2_dtlb_ms=${kdf2DtlbStats.med.toFixed(3)}[${kdf2DtlbStats.min.toFixed(3)}..${kdf2DtlbStats.max.toFixed(3)}] speedup=${kdf2Speedup}x verdict=${kdf2Disjoint ? "INLINE_DTLB_FASTER" : "INCONCLUSIVE"} bulk2d_copy_ms=${bulkCopyStats.med.toFixed(3)}[${bulkCopyStats.min.toFixed(3)}..${bulkCopyStats.max.toFixed(3)}]`);

  // 11. Stage F: 20-command real UI/game-frame KDF2 5-trial [min..max] benchmark (minTrialMs >= 2.0 ms)
  const ui20Cmds = [
    { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00181824 },
    { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 10, rop: PATCOPY, brush: 0x00334466 },
    { op: OP.PATBLT, l: 2, t: 12, r: 20, b: 62, rop: PATCOPY, brush: 0x00242434 },
    { op: OP.RECTANGLE, l: 22, t: 12, r: 62, b: 36, pen: 0x008899aa, brush: 0x002a3040 },
    { op: OP.ROUNDRECT, l: 24, t: 38, r: 42, b: 50, aux0: 6, aux1: 6, pen: 0x0000ffcc, brush: 0x00116655 },
    { op: OP.ROUNDRECT, l: 44, t: 38, r: 62, b: 50, aux0: 6, aux1: 6, pen: 0x00ff8844, brush: 0x00663322 },
    { op: OP.ELLIPSE, l: 4, t: 14, r: 18, b: 28, pen: 0x00ffffff, brush: 0x00994422 },
    { op: OP.LINETO, l: 0, t: 10, r: 63, b: 10, pen: 0x00aabbcc },
    { op: OP.LINETO, l: 20, t: 10, r: 20, b: 63, pen: 0x00556677 },
    { op: OP.LINETO, l: 24, t: 18, r: 58, b: 18, pen: 0x00ddeeff },
    { op: OP.PATBLT, l: 24, t: 52, r: 62, b: 60, rop: PATINVERT, brush: 0x00112233 },
    { op: OP.PATBLT, l: 4, t: 32, r: 18, b: 44, brushStyle: BS.HATCHED, brushHatch: 2, brush: 0x0066aaee },
    { op: OP.BITBLT, l: 24, t: 20, r: 40, b: 34, sx: 4, sy: 4, rop: SRCCOPY },
    { op: OP.BITBLT, flags: FLAG_SELF_COPY, l: 42, t: 20, r: 58, b: 34, sx: 24, sy: 20, rop: SRCCOPY },
    { op: OP.ALPHABLEND, l: 24, t: 20, r: 40, b: 34, sx: 8, sy: 8, ca: 180, af: 1 },
    { op: OP.ALPHABLEND, l: 42, t: 20, r: 58, b: 34, sx: 12, sy: 12, ca: 140, af: 0 },
    { op: OP.STRETCHBLT, l: 4, t: 46, r: 18, b: 60, sx: 0, sy: 0, sw: 8, sh: 8, rop: SRCCOPY },
    { op: OP.LINETO, l: 24, t: 56, r: 60, b: 56, pen: 0x0000ff88 },
    { op: OP.RECTANGLE, l: 2, t: 2, r: 62, b: 62, pen: 0x00445566, brush: 0x00000000 },
    { op: OP.PATBLT, l: 56, t: 2, r: 62, b: 8, rop: PATCOPY, brush: 0x00ee3322 },
  ];
  const ui20Hdr = encodeHdr({ cmdCount: ui20Cmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
  const ui20CmdBytes = ui20Cmds.map(encodeCmd);
  // Pre-stage header & commands once (realistic resident KDF2 frame replay)
  { const m1 = new Uint8Array(ex.memory.buffer); m1.set(ui20Hdr, hdrPtr); ui20CmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128)); }
  host.setMode(DST_VA, LEN, { cowRo: false, codeMarked: false });
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
  assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0);
  host.resetCounts();
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "ui20 dtlb warm check failed");
  const ui20Counts = host.getCounts();
  assert.equal(ui20Counts.readSlices, 0, `ui20 expected 0 readSlices, got ${ui20Counts.readSlices}`);
  assert.equal(ui20Counts.writeSlices, 0, `ui20 expected 0 writeSlices, got ${ui20Counts.writeSlices}`);
  const ui20Iters = 240;
  // Explicit full-trial V8 JIT warmup on both paths before interleaved timing (zero outlier dropping)
  let warmErr = 0;
  for (let i = 0; i < ui20Iters; i++) warmErr |= ex.kwfex_comp_kdf2_dispatch() | 0;
  assert.equal(warmErr, 0, `ui20 dtlb warmup failed: ${warmErr}`);
  assert.equal(ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n) | 0, 0);
  warmErr = 0;
  for (let i = 0; i < ui20Iters; i++) warmErr |= ex.kwfex_comp_kdf2_dispatch() | 0;
  assert.equal(warmErr, 0, `ui20 host warmup failed: ${warmErr}`);
  const hostTrials = [], dtlbTrials = [];
  for (let t = 0; t < 5; t++) {
    let err = 0;
    assert.equal(ex.kwfex_mem1_bind_dtlb(0n, 0n, 0n) | 0, 0);
    const th0 = performance.now();
    for (let i = 0; i < ui20Iters; i++) err |= ex.kwfex_comp_kdf2_dispatch() | 0;
    hostTrials.push(performance.now() - th0);
    assert.equal(err, 0, `ui20 host trial ${t} failed: ${err}`);
    err = 0;
    assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0);
    const td0 = performance.now();
    for (let i = 0; i < ui20Iters; i++) err |= ex.kwfex_comp_kdf2_dispatch() | 0;
    dtlbTrials.push(performance.now() - td0);
    assert.equal(err, 0, `ui20 dtlb trial ${t} failed: ${err}`);
  }
  const summarizeTrials = (arr) => {
    const s = [...arr].sort((a, b) => a - b);
    return { min: s[0], med: s[Math.floor(s.length / 2)], max: s[s.length - 1] };
  };
  const ui20HostStats = summarizeTrials(hostTrials);
  const ui20DtlbStats = summarizeTrials(dtlbTrials);
  const ui20Speedup = +(ui20HostStats.med / ui20DtlbStats.med).toFixed(3);
  const ui20MinTrial = Math.min(ui20HostStats.min, ui20DtlbStats.min);
  const ui20Verdict = ui20DtlbStats.max < ui20HostStats.min ? "INLINE_DTLB_FASTER" : (ui20HostStats.max < ui20DtlbStats.min ? "HOST_FASTER" : "INCONCLUSIVE");
  console.log(`KDF2_UI20_BENCH_PASS cmds=20 iters=${ui20Iters} interleaved=1 warm_slices=${ui20Counts.readSlices}r/${ui20Counts.writeSlices}w min_trial_ms=${ui20MinTrial.toFixed(3)} host_ms=${ui20HostStats.med.toFixed(3)}[${ui20HostStats.min.toFixed(3)}..${ui20HostStats.max.toFixed(3)}] dtlb_ms=${ui20DtlbStats.med.toFixed(3)}[${ui20DtlbStats.min.toFixed(3)}..${ui20DtlbStats.max.toFixed(3)}] speedup=${ui20Speedup}x verdict=${ui20Verdict} mode=v8_mock_tlb_only`);

  // 12. Stage K: Mixed-surface + glyph KDF2 batch (NON32 RGB565 + solid + copy + AA17 + gamma1800 LCD)
  const mixAux = new Uint8Array(glyphAlphaBytes.length + glyphLcdBytes.length);
  mixAux.set(glyphAlphaBytes, 0);
  mixAux.set(glyphLcdBytes, glyphAlphaBytes.length);
  const mixCmds = [
    { op: OP.NON32_BATCH, aux0: 16 },
    { op: OP.PATBLT, l: 0, t: 32, r: 64, b: 64, rop: PATCOPY, brush: 0x00182233 },
    { op: OP.BITBLT, l: 4, t: 34, r: 24, b: 54, sx: 2, sy: 2, rop: SRCCOPY },
    { op: OP.GLYPH_ALPHA8, l: 26, t: 38, aux0: 16, aux1: 16, auxVa: AUX_VA, auxBytes: glyphAlphaBytes.length, pen: 0x00ffeeaa },
    { op: OP.GLYPH_LCD, l: 44, t: 38, rop: 1, aux0: 16, aux1: 16, auxVa: AUX_VA + BigInt(glyphAlphaBytes.length), auxBytes: glyphLcdBytes.length, pen: 0x00ffdd66 },
  ];
  const mixHdr = encodeHdr({ cmdCount: mixCmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
  const mixCmdBytes = mixCmds.map(encodeCmd);
  host.setMode(DST_VA, LEN, { cowRo: false, codeMarked: false });
  host.writeBytes(DST_VA, dstBase);
  host.writeBytes(SRC_VA, srcBase);
  host.writeBytes(AUX_VA, mixAux);
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
  { const m1 = new Uint8Array(ex.memory.buffer); m1.set(mixHdr, hdrPtr); mixCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128)); }
  assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0);
  ex.kwfex_comp_reset_state();
  host.resetCounts();
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "mixed surface+glyph batch failed");
  const mixCounts = host.getCounts();
  assert.equal(mixCounts.readSlices, 0, `mix expected 0 readSlices, got ${mixCounts.readSlices}`);
  assert.equal(mixCounts.writeSlices, 0, `mix expected 0 writeSlices, got ${mixCounts.writeSlices}`);
  const mixWasmSha = sha256(host.readBytes(DST_VA, LEN));
  const mixReq = new Uint8Array(64 + mixCmds.length * 128 + 4 + mixAux.length);
  mixReq.set(mixHdr, 0);
  mixCmdBytes.forEach((cb, i) => mixReq.set(cb, 64 + i * 128));
  new DataView(mixReq.buffer).setUint32(64 + mixCmds.length * 128, mixAux.length, true);
  mixReq.set(mixAux, 64 + mixCmds.length * 128 + 4);
  const pMReq = join(tmp, "mix.req"), pMDst = join(tmp, "mix.dst"), pMSrc = join(tmp, "mix.src"), pMOut = join(tmp, "mix.out");
  writeFileSync(pMReq, mixReq); writeFileSync(pMDst, dstBase); writeFileSync(pMSrc, srcBase);
  execFileSync(oraclePath, [pMReq, pMDst, pMSrc, pMOut]);
  assert.equal(mixWasmSha, sha256(readFileSync(pMOut)), "mixed surface+glyph SHA mismatch vs native oracle");
  // Atomic CODE_FLAG (-6) and COW_RO (-5) on mixed batch -> 0 bytes mutated
  for (const [label, mode, expRc] of [["code_flag", { codeMarked: true }, -6], ["cow_ro", { cowRo: true }, -5]]) {
    host.setMode(DST_VA, LEN, mode);
    host.writeBytes(DST_VA, dstBase);
    host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
    ex.kwfex_comp_reset_state();
    assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, expRc, `mix ${label} expected ${expRc}`);
    host.setMode(DST_VA, LEN, {});
    assert.equal(sha256(host.readBytes(DST_VA, LEN)), baseSha, `mix ${label} mutated dst bytes!`);
  }
  console.log(`KDF2_MIXED_SURF_GLYPH_PASS cmds=5 warm_slices=${mixCounts.readSlices}r/${mixCounts.writeSlices}w sha=${mixWasmSha.slice(0, 12)} code_flag=-6 cow_ro=-5 bytes_mutated=0 mode=v8_mock_tlb_only`);

  // 13. Stage L: 4-rect non-convex HRGN clip across solid/copy/AlphaBlend/Ellipse/AA17/LCD-gamma1800
  const ncSc = scenarios.find((s) => s.name === "nonconvex_hrgn_all_ops");
  const ncHdr = encodeHdr({ cmdCount: ncSc.cmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
  const ncCmdBytes = ncSc.cmds.map(encodeCmd);
  host.setMode(DST_VA, LEN, { cowRo: false, codeMarked: false });
  host.writeBytes(DST_VA, dstBase);
  host.writeBytes(SRC_VA, srcBase);
  host.writeBytes(AUX_VA, ncSc.aux);
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
  { const m1 = new Uint8Array(ex.memory.buffer); m1.set(ncHdr, hdrPtr); ncCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128)); }
  assert.equal(ex.kwfex_mem1_bind_dtlb(TLB_R_BASE, TLB_W_BASE, memBytes) | 0, 0);
  ex.kwfex_comp_reset_state();
  host.resetCounts();
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "nonconvex_hrgn DTLB dispatch failed");
  const ncCounts = host.getCounts();
  assert.equal(ncCounts.readSlices, 0, `nonconvex expected 0 readSlices, got ${ncCounts.readSlices}`);
  assert.equal(ncCounts.writeSlices, 0, `nonconvex expected 0 writeSlices, got ${ncCounts.writeSlices}`);
  const ncOut = host.readBytes(DST_VA, LEN);
  const holeOff = (32 * 64 + 34) * 4;
  assert.deepEqual(ncOut.subarray(holeOff, holeOff + 4), dstBase.subarray(holeOff, holeOff + 4), "nonconvex hole pixel was mutated!");
  for (const [label, mode, expRc] of [["code_flag", { codeMarked: true }, -6], ["cow_ro", { cowRo: true }, -5]]) {
    host.setMode(DST_VA, LEN, mode);
    host.writeBytes(DST_VA, dstBase);
    host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
    ex.kwfex_comp_reset_state();
    assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, expRc, `nonconvex ${label} expected ${expRc}`);
    host.setMode(DST_VA, LEN, {});
    assert.equal(sha256(host.readBytes(DST_VA, LEN)), baseSha, `nonconvex ${label} mutated dst bytes!`);
  }
  console.log(`KDF2_NONCONVEX_HRGN_PASS rects=4 ops=6 warm_slices=${ncCounts.readSlices}r/${ncCounts.writeSlices}w hole_untouched=1 code_flag=-6 cow_ro=-5 bytes_mutated=0 mode=v8_mock_tlb_only`);

  // 14. Stage O1: 64 MiB-aliased 3-way victim cache (0r/0w warm) + 4-ASID fork() COW / CODE_FLAG / gen_v2!
  const ALIAS_A = 0x7fffd0000000n;
  const ALIAS_B = 0x7fffd4000000n;
  const ALIAS_C = 0x7fffd8000000n;
  host.mapFragmented(ALIAS_A, 4096);
  host.mapFragmented(ALIAS_B, 4096);
  host.mapFragmented(ALIAS_C, 4096);
  const aInit = new Uint8Array(4096).fill(0xaa);
  const bInit = new Uint8Array(4096).fill(0xbb);
  const cInit = new Uint8Array(4096).fill(0xcc);
  host.writeBytes(ALIAS_A, aInit);
  host.writeBytes(ALIAS_B, bInit);
  host.writeBytes(ALIAS_C, cInit);
  const offA = host.getPageOff(ALIAS_A);
  const offB = host.getPageOff(ALIAS_B);
  const offC = host.getPageOff(ALIAS_C);
  assert.ok(offA !== undefined && offB !== undefined && offC !== undefined, "alias pages mapped");
  const dvTlb = new DataView(host.memory.buffer);
  const setSlot0 = (va, hostOff, writeTagMode) => {
    const vpn = va >> 12n;
    const idx = vpn & 16383n;
    assert.equal(idx, 0n, "64 MiB aliases must collide on slot 0");
    // Exact C2 #118 ABI 10 wrapping delta `add = host_page_off - page_base` (mod 2^64).
    const addDelta = BigInt.asUintN(64, hostOff - va);
    dvTlb.setBigUint64(Number(TLB_R_BASE + idx * 16n), vpn, true);
    dvTlb.setBigUint64(Number(TLB_R_BASE + idx * 16n + 8n), addDelta, true);
    if (writeTagMode === "CODE_FLAG") {
      dvTlb.setBigUint64(Number(TLB_W_BASE + idx * 16n), vpn | (1n << 63n), true);
      dvTlb.setBigUint64(Number(TLB_W_BASE + idx * 16n + 8n), 0n, true);
    } else if (writeTagMode === "INVALID") {
      dvTlb.setBigUint64(Number(TLB_W_BASE + idx * 16n), 0xffffffffffffffffn, true);
      dvTlb.setBigUint64(Number(TLB_W_BASE + idx * 16n + 8n), 0n, true);
    } else {
      dvTlb.setBigUint64(Number(TLB_W_BASE + idx * 16n), vpn, true);
      dvTlb.setBigUint64(Number(TLB_W_BASE + idx * 16n + 8n), addDelta, true);
    }
  };
  assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, 1n) | 0, 0);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, 1n) | 0, 0);
  const asidSw0 = ex.kwfex_mem1_dtlb_get_asid_switches() >>> 0;
  // Same-ASID re-bind must be zero-churn.
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, 1n) | 0, 0);
  assert.equal(ex.kwfex_mem1_dtlb_get_asid_switches() >>> 0, asidSw0, "same-ASID rebind churned");
  ex.kwfex_mem1_dtlb_stats_reset();
  host.resetCounts();
  const outOffPtr = hdrPtr;
  const readAlias = (va) => {
    const got = ex.kwfex_mem1_page_slice_read_span(va, 4096, outOffPtr) | 0;
    assert.equal(got, 4096, `alias read_span failed for 0x${va.toString(16)}: ${got}`);
    return new DataView(ex.memory.buffer).getBigUint64(outOffPtr, true);
  };
  setSlot0(ALIAS_A, offA, "OK");
  assert.equal(readAlias(ALIAS_A), offA);
  setSlot0(ALIAS_B, offB, "OK");
  assert.equal(readAlias(ALIAS_B), offB);
  setSlot0(ALIAS_C, offC, "OK");
  assert.equal(readAlias(ALIAS_C), offC);
  // Now slot 0 ONLY holds ALIAS_C; ALIAS_A and ALIAS_B MUST hit victim/MRU with 0 JS calls!
  assert.equal(readAlias(ALIAS_A), offA, "ALIAS_A victim hit offset mismatch");
  assert.equal(readAlias(ALIAS_B), offB, "ALIAS_B victim hit offset mismatch");
  const aliasCounts = host.getCounts();
  const victimHits = ex.kwfex_mem1_dtlb_victim_hits() >>> 0;
  assert.equal(aliasCounts.readSlices, 0, `expected 0 alias readSlices, got ${aliasCounts.readSlices}`);
  assert.equal(aliasCounts.writeSlices, 0, `expected 0 alias writeSlices, got ${aliasCounts.writeSlices}`);
  assert.ok(victimHits >= 2, `expected victimHits >= 2, got ${victimHits}`);
  // ASID 2: CODE_FLAG write -> -6 with 0 JS writeSlices & 0 bytes mutated (victim cleared!).
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, 2n) | 0, 0);
  assert.equal(ex.kwfex_mem1_dtlb_get_asid_switches() >>> 0, asidSw0 + 1);
  host.setMode(ALIAS_A, 4096, { codeMarked: true });
  setSlot0(ALIAS_A, offA, "CODE_FLAG");
  host.resetCounts();
  assert.equal(ex.kwfex_mem1_page_slice_write_span(ALIAS_A, 4096, outOffPtr) | 0, -6, "ASID2 CODE_FLAG must return -6");
  assert.equal(host.getCounts().writeSlices, 0, "ASID2 CODE_FLAG hit JS writeSlice");
  host.setMode(ALIAS_A, 4096, {});
  assert.equal(sha256(host.readBytes(ALIAS_A, 4096)), sha256(aInit), "ASID2 CODE_FLAG mutated bytes");
  // ASID 3: fork() COW_RO -> -5 with 0 bytes mutated!
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, 3n) | 0, 0);
  host.setMode(ALIAS_A, 4096, { cowRo: true });
  setSlot0(ALIAS_A, offA, "INVALID");
  assert.equal(ex.kwfex_mem1_page_slice_write_span(ALIAS_A, 4096, outOffPtr) | 0, -5, "ASID3 COW_RO must return -5");
  host.setMode(ALIAS_A, 4096, {});
  assert.equal(sha256(host.readBytes(ALIAS_A, 4096)), sha256(aInit), "ASID3 COW_RO mutated bytes");
  // ASID 4 + gen_v2 invalidation clears victim cache cleanly!
  const GEN_V2_OFF = BigInt(28 * 1024 * 1024);
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_V2_OFF), 10n, true);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, 4n) | 0, 0);
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, 4n) | 0, 0);
  const gv0 = ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0;
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_V2_OFF), 11n, true);
  setSlot0(ALIAS_C, offC, "OK");
  assert.equal(readAlias(ALIAS_C), offC);
  assert.equal(ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0, gv0 + 1, "gen_v2 bump did not invalidate");
  assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, 4n) | 0, 0);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
  console.log(`KDF2_DTLB_V2_ALIAS_VICTIM_PASS aliases=3 coalesce_max=64p warm_slices=${aliasCounts.readSlices}r/${aliasCounts.writeSlices}w victim_hits=${victimHits} asid_switches=${(ex.kwfex_mem1_dtlb_get_asid_switches() >>> 0) - asidSw0} code_flag=-6 cow_ro=-5 gen_v2=1 bytes_mutated=0 mode=v8_mock_tlb_only`);

  // 15. Stage P1: Targeted invalidate_range(ALIAS_A, 4096) keeps ALIAS_B/ALIAS_C warm (0r/0w)!
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, 5n) | 0, 0);
  setSlot0(ALIAS_A, offA, "OK"); assert.equal(readAlias(ALIAS_A), offA);
  setSlot0(ALIAS_B, offB, "OK"); assert.equal(readAlias(ALIAS_B), offB);
  setSlot0(ALIAS_C, offC, "OK"); assert.equal(readAlias(ALIAS_C), offC);
  // Selectively invalidate ONLY ALIAS_A; ALIAS_B & ALIAS_C must remain warm at 0r/0w!
  ex.kwfex_mem1_dtlb_stats_reset();
  host.resetCounts();
  ex.kwfex_mem1_dtlb_invalidate_range(ALIAS_A, 4096n);
  assert.equal(readAlias(ALIAS_B), offB, "ALIAS_B evicted by unrelated invalidate_range(ALIAS_A)");
  assert.equal(readAlias(ALIAS_C), offC, "ALIAS_C evicted by unrelated invalidate_range(ALIAS_A)");
  const irWarm = host.getCounts();
  assert.equal(irWarm.readSlices, 0, `expected 0 readSlices for ALIAS_B/C after invalidate_range(A), got ${irWarm.readSlices}`);
  assert.equal(irWarm.writeSlices, 0, `expected 0 writeSlices for ALIAS_B/C after invalidate_range(A), got ${irWarm.writeSlices}`);
  // Now ALIAS_A marked CODE_FLAG must reject immediately with -6 and 0 bytes mutated!
  host.setMode(ALIAS_A, 4096, { codeMarked: true });
  setSlot0(ALIAS_A, offA, "CODE_FLAG");
  assert.equal(ex.kwfex_mem1_page_slice_write_span(ALIAS_A, 4096, outOffPtr) | 0, -6, "invalidated ALIAS_A CODE_FLAG must return -6");
  host.setMode(ALIAS_A, 4096, {});
  assert.equal(sha256(host.readBytes(ALIAS_A, 4096)), sha256(aInit), "invalidated ALIAS_A CODE_FLAG mutated bytes");
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
  console.log(`KDF2_DTLB_INVALIDATE_RANGE_PASS hot_preserved=B,C warm_slices=${irWarm.readSlices}r/${irWarm.writeSlices}w target_code_flag=-6 bytes_mutated=0 mode=v8_mock_tlb_only`);

  // 16. Stage U1: Dual resident Wasm instances sharing one mem0 + DTLB v2 bus protocol (64-bit ASID!)
  let ex2 = null;
  ex2 = new WebAssembly.Instance(compMod, {
    kwfex_guest_mem: { memory: host.memory },
    kwfex_guestva_raw: host.makeRawImports(() => ex2.memory),
    kwfex_win32u_trap: trapImports,
  }).exports;
  const outOffPtr2 = Number(ex2.kwfex_comp_kdf2_hdr_ptr());
  const readAliasOn = (inst, ptr, va) => {
    const got = inst.kwfex_mem1_page_slice_read_span(va, 4096, ptr) | 0;
    assert.equal(got, 4096, `dual-bus read_span failed for 0x${va.toString(16)}: ${got}`);
    return new DataView(inst.memory.buffer).getBigUint64(ptr, true);
  };
  const ASID_A = 0x10000000an;
  const ASID_B = 0x20000000an; // differs ONLY in high 32 bits!
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_A) | 0, 0);
  assert.equal(ex2.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_A) | 0, 0);
  const swA0 = ex.kwfex_mem1_dtlb_get_asid_switches() >>> 0;
  const swB0 = ex2.kwfex_mem1_dtlb_get_asid_switches() >>> 0;
  setSlot0(ALIAS_A, offA, "OK");
  assert.equal(readAliasOn(ex, outOffPtr, ALIAS_A), offA);
  assert.equal(readAliasOn(ex2, outOffPtr2, ALIAS_A), offA);
  setSlot0(ALIAS_B, offB, "OK");
  assert.equal(readAliasOn(ex, outOffPtr, ALIAS_B), offB);
  assert.equal(readAliasOn(ex2, outOffPtr2, ALIAS_B), offB);
  setSlot0(ALIAS_C, offC, "OK");
  assert.equal(readAliasOn(ex, outOffPtr, ALIAS_C), offC);
  assert.equal(readAliasOn(ex2, outOffPtr2, ALIAS_C), offC);
  // Broadcast invalidate_range(ALIAS_A, 4096): BOTH instances keep B & C warm at 0r/0w!
  host.resetCounts();
  ex.kwfex_mem1_dtlb_invalidate_range(ALIAS_A, 4096n);
  ex2.kwfex_mem1_dtlb_invalidate_range(ALIAS_A, 4096n);
  assert.equal(readAliasOn(ex, outOffPtr, ALIAS_B), offB);
  assert.equal(readAliasOn(ex, outOffPtr, ALIAS_C), offC);
  assert.equal(readAliasOn(ex2, outOffPtr2, ALIAS_B), offB);
  assert.equal(readAliasOn(ex2, outOffPtr2, ALIAS_C), offC);
  const busWarm = host.getCounts();
  assert.equal(busWarm.readSlices, 0, `dual-bus expected 0 readSlices, got ${busWarm.readSlices}`);
  assert.equal(busWarm.writeSlices, 0, `dual-bus expected 0 writeSlices, got ${busWarm.writeSlices}`);
  // CODE_FLAG -> BOTH return -6 with 0 writeSlices & 0 bytes mutated!
  host.setMode(ALIAS_A, 4096, { codeMarked: true });
  setSlot0(ALIAS_A, offA, "CODE_FLAG");
  host.resetCounts();
  assert.equal(ex.kwfex_mem1_page_slice_write_span(ALIAS_A, 4096, outOffPtr) | 0, -6);
  assert.equal(ex2.kwfex_mem1_page_slice_write_span(ALIAS_A, 4096, outOffPtr2) | 0, -6);
  assert.equal(host.getCounts().writeSlices, 0);
  host.setMode(ALIAS_A, 4096, {});
  assert.equal(sha256(host.readBytes(ALIAS_A, 4096)), sha256(aInit));
  // High-word-only 64-bit ASID switch ASID_A -> ASID_B + COW_RO -> BOTH bump switches & return -5!
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_B) | 0, 0);
  assert.equal(ex2.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_B) | 0, 0);
  assert.equal(ex.kwfex_mem1_dtlb_get_asid_switches() >>> 0, swA0 + 1, "64-bit ASID high-word switch missed on ex");
  assert.equal(ex2.kwfex_mem1_dtlb_get_asid_switches() >>> 0, swB0 + 1, "64-bit ASID high-word switch missed on ex2");
  host.setMode(ALIAS_A, 4096, { cowRo: true });
  setSlot0(ALIAS_A, offA, "INVALID");
  assert.equal(ex.kwfex_mem1_page_slice_write_span(ALIAS_A, 4096, outOffPtr) | 0, -5);
  assert.equal(ex2.kwfex_mem1_page_slice_write_span(ALIAS_A, 4096, outOffPtr2) | 0, -5);
  host.setMode(ALIAS_A, 4096, {});
  assert.equal(sha256(host.readBytes(ALIAS_A, 4096)), sha256(aInit));
  // Shared gen_v2 bump invalidates BOTH instances cleanly!
  // Also confirm arg2 expects genMode (0/1/2), NOT memBytes (fails closed with -1 on invalid mode).
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 99, ASID_B) | 0, -1, "bind_gen_v2 must reject non-genMode arg2");
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_V2_OFF), 20n, true);
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, ASID_B) | 0, 0);
  assert.equal(ex2.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, ASID_B) | 0, 0);
  const gA0 = ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0;
  const gB0 = ex2.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0;
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_V2_OFF), 21n, true);
  setSlot0(ALIAS_C, offC, "OK");
  assert.equal(readAliasOn(ex, outOffPtr, ALIAS_C), offC);
  assert.equal(readAliasOn(ex2, outOffPtr2, ALIAS_C), offC);
  assert.equal(ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0, gA0 + 1);
  assert.equal(ex2.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0, gB0 + 1);
  // Stage AH (#8871 CORE_V2_HDR parity): same-tuple bind_gen_v2 polls gen word immediately,
  // invalid bind_gen clears g_gen_mode/g_gen_off fail-closed, >=1024p invalidate returns 0xffffffff.
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_V2_OFF), 22n, true);
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, ASID_B) | 0, 0);
  assert.equal(ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0, gA0 + 2, "same-tuple bind_gen_v2 must poll gen word immediately");
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 99, ASID_B) | 0, -1);
  assert.notEqual(ex.kwfex_mem1_dtlb_invalidate_range(ALIAS_A, 1024n * 4096n) >>> 0, 0xffffffff, "1024p range must stay selective");
  assert.equal(ex.kwfex_mem1_dtlb_invalidate_range(ALIAS_A, 1025n * 4096n) >>> 0, 0xffffffff, "1025p range must return O(1) shootdown sentinel");
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, ASID_B) | 0, 0);
  // unbindAll
  assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_B) | 0, 0);
  assert.equal(ex2.kwfex_mem1_bind_gen_v2(0n, 0, ASID_B) | 0, 0);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
  assert.equal(ex2.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
  console.log(`KDF2_DUAL_BUS_COEXIST_PASS insts=2 asid64=1 gen_arg2_mode_check=1 hot_preserved=B,C warm_slices=${busWarm.readSlices}r/${busWarm.writeSlices}w code_flag=-6,-6 cow_ro=-5,-5 gen_v2_synced=1 unbind_all=1 bytes_mutated=0 mode=v8_mock_tlb_only`);

  // 17. Stage AI: tp2-shaped SET_CLIP_RGN + RoundRect(BS_SOLID/BS_NULL) + Ellipse + LineTo
  // 20 back-to-back op=15 batches under bind_dtlb_v2 + bind_gen_v2 (NO reset_state between batches):
  // proves warm_slices=0r/0w, preflight=0r/0w, dtlb_misses=0, same-clip memcmp dedup hits,
  // changed-clip non-dedup, gen_v2 invalidation coherence, and bit-exact SHA-256 vs native oracle.
  const tp2Cmds = [
    { op: OP.SET_CLIP_RGN, aux0: 3, auxVa: AUX_VA, auxBytes: rgnBytes.length },
    { op: OP.ROUNDRECT, l: 6, t: 6, r: 34, b: 30, aux0: 8, aux1: 8, pen: 0x00ffffff, brush: 0x00224466, brushStyle: BS.SOLID },
    { op: OP.ROUNDRECT, l: 20, t: 18, r: 58, b: 56, aux0: 10, aux1: 10, pen: 0x0000ffcc, brush: 0x00ff00ff, brushStyle: BS.NULL },
    { op: OP.ELLIPSE, l: 10, t: 34, r: 36, b: 58, pen: 0x00ffaa22, brush: 0x00442266, brushStyle: BS.SOLID },
    { op: OP.LINETO, l: 4, t: 12, r: 60, b: 52, pen: 0x0066ddff },
  ];
  const tp2AltCmds = [
    { op: OP.SET_CLIP_RGN, aux0: 1, auxVa: AUX_VA, auxBytes: leftClipRgn.length },
    { op: OP.ROUNDRECT, l: 18, t: 12, r: 50, b: 48, aux0: 6, aux1: 6, pen: 0x00ff4488, brush: 0x00113355, brushStyle: BS.SOLID },
    { op: OP.ROUNDRECT, l: 22, t: 16, r: 48, b: 44, aux0: 4, aux1: 4, pen: 0x00ffff00, brush: 0x00123456, brushStyle: BS.NULL },
    { op: OP.ELLIPSE, l: 24, t: 20, r: 46, b: 42, pen: 0x0000ff00, brush: 0x00331144, brushStyle: BS.SOLID },
    { op: OP.LINETO, l: 20, t: 14, r: 49, b: 49, pen: 0x00ffffff },
  ];
  const runTp2Oracle = (tag, cmds, auxBytes, dstInBytes) => {
    const hdrB = encodeHdr({ cmdCount: cmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
    const cBytes = cmds.map(encodeCmd);
    const reqB = new Uint8Array(64 + cmds.length * 128 + 4 + auxBytes.length);
    reqB.set(hdrB, 0);
    cBytes.forEach((cb, i) => reqB.set(cb, 64 + i * 128));
    const auxOff = 64 + cmds.length * 128;
    new DataView(reqB.buffer).setUint32(auxOff, auxBytes.length, true);
    reqB.set(auxBytes, auxOff + 4);
    const pReq = join(tmp, `${tag}.req`), pDst = join(tmp, `${tag}.dst`), pSrc = join(tmp, `${tag}.src`), pOut = join(tmp, `${tag}.out`);
    writeFileSync(pReq, reqB); writeFileSync(pDst, dstInBytes); writeFileSync(pSrc, srcBase);
    execFileSync(oraclePath, [pReq, pDst, pSrc, pOut]);
    return readFileSync(pOut);
  };
  const tp2OracleOut = runTp2Oracle("tp2_clip", tp2Cmds, rgnBytes, dstBase);
  const tp2OracleSha = sha256(tp2OracleOut);
  const tp2AltOracleSha = sha256(runTp2Oracle("tp2_clip_alt", tp2AltCmds, leftClipRgn, tp2OracleOut));

  const tp2Hdr = encodeHdr({ cmdCount: tp2Cmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
  const tp2CmdBytes = tp2Cmds.map(encodeCmd);
  const tp2AltHdr = encodeHdr({ cmdCount: tp2AltCmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
  const tp2AltCmdBytes = tp2AltCmds.map(encodeCmd);
  const ASID_TP2 = 7n;
  host.setMode(DST_VA, LEN, { cowRo: false, codeMarked: false });
  host.writeBytes(DST_VA, dstBase);
  host.writeBytes(SRC_VA, srcBase);
  host.writeBytes(AUX_VA, rgnBytes);
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
  // Restore DST_VA page 0 in DTLB slot 0 (step 14 mapped 64 MiB-aliased ALIAS_A/B/C after DST_VA).
  const dstOff0 = host.getPageOff(DST_VA);
  assert.ok(dstOff0 !== undefined, "tp2 DST_VA page 0 mapped");
  setSlot0(DST_VA, dstOff0, "OK");
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_TP2) | 0, 0, "tp2 bind_dtlb_v2 failed");
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_V2_OFF), 100n, true);
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, ASID_TP2) | 0, 0, "tp2 bind_gen_v2 failed");
  ex.kwfex_comp_reset_state();
  ex.kwfex_comp_clip_dedup_reset();
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(tp2Hdr, hdrPtr);
    tp2CmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  // Cold batch 0 populates DTLB v2 and active clip state
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "tp2 cold batch 0 failed");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), tp2OracleSha, "tp2 cold batch 0 SHA mismatch");
  // Reset counters ONLY (keep DTLB v2 + gen_v2 + active clip warm across 19 back-to-back batches!)
  host.resetCounts();
  ex.kwfex_mem1_dtlb_stats_reset();
  ex.kwfex_comp_clip_dedup_reset();
  const tp2GenBefore = ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0;
  for (let i = 1; i < 20; i++) {
    assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, `tp2 warm batch ${i} failed`);
  }
  const tp2Warm = host.getCounts();
  const tp2Hits = ex.kwfex_mem1_dtlb_hits() >>> 0;
  const tp2Misses = ex.kwfex_mem1_dtlb_misses() >>> 0;
  const tp2DedupHits = ex.kwfex_comp_clip_dedup_hits() >>> 0;
  const tp2GenAfterWarm = ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0;
  assert.equal(tp2Warm.readSlices, 0, `tp2 expected 0 warm readSlices, got ${tp2Warm.readSlices}`);
  assert.equal(tp2Warm.writeSlices, 0, `tp2 expected 0 warm writeSlices, got ${tp2Warm.writeSlices}`);
  assert.equal(tp2Warm.preflightReads, 0, `tp2 expected 0 warm preflightReads, got ${tp2Warm.preflightReads}`);
  assert.equal(tp2Warm.preflightWrites, 0, `tp2 expected 0 warm preflightWrites, got ${tp2Warm.preflightWrites}`);
  assert.equal(tp2Misses, 0, `tp2 expected 0 warm dtlbMisses, got ${tp2Misses}`);
  assert.ok(tp2Hits > 0, "tp2 expected warm dtlbHits > 0");
  assert.equal(tp2DedupHits, 19, `tp2 expected 19 clip dedup hits, got ${tp2DedupHits}`);
  assert.equal(tp2GenAfterWarm, tp2GenBefore, "tp2 unchanged gen_v2 must not invalidate");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), tp2OracleSha, "tp2 warm batch 19 SHA mismatch");
  // Batch 20: changed clip region MUST NOT dedup, and output must match native oracle!
  host.writeBytes(AUX_VA, leftClipRgn);
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(tp2AltHdr, hdrPtr);
    tp2AltCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "tp2 changed-clip batch failed");
  assert.equal(ex.kwfex_comp_clip_dedup_hits() >>> 0, 19, "tp2 changed clip must not increment dedup hits");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), tp2AltOracleSha, "tp2 changed-clip SHA mismatch");
  // Batch 21: gen_v2 bump triggers exactly 1 invalidation and stays bit-exact!
  host.writeBytes(DST_VA, dstBase);
  host.writeBytes(AUX_VA, rgnBytes);
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(tp2Hdr, hdrPtr);
    tp2CmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_V2_OFF), 101n, true);
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "tp2 post-gen-bump batch failed");
  assert.equal(ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0, tp2GenBefore + 1, "tp2 gen_v2 bump must invalidate once");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), tp2OracleSha, "tp2 post-gen-bump SHA mismatch");
  assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_TP2) | 0, 0);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
  console.log(`KDF2_TP2_CLIP_ZERO_SLICE_PASS batches=20 warm_batches=19 warm_slices=${tp2Warm.readSlices}r/${tp2Warm.writeSlices}w warm_pf=${tp2Warm.preflightReads}r/${tp2Warm.preflightWrites}w dtlb_hits=${tp2Hits} dtlb_misses=${tp2Misses} clip_dedup_hits=${tp2DedupHits} changed_clip_ok=1 gen_v2_inv=1 oracle_exact=1 mode=v8_mock_tlb_only`);

  // 17b. Stage AI.2 (#8886/#8888): repeated kwfex_comp_reset_state() + dispatch under gen_v2
  // must NOT wipe DTLB (matches live #124/#129/#130 host call pattern!).
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_TP2) | 0, 0);
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_V2_OFF), 102n, true);
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, ASID_TP2) | 0, 0);
  host.writeBytes(DST_VA, dstBase);
  host.writeBytes(AUX_VA, rgnBytes);
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(tp2Hdr, hdrPtr);
    tp2CmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  ex.kwfex_comp_reset_state();
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0);
  host.resetCounts();
  ex.kwfex_mem1_dtlb_stats_reset();
  for (let i = 0; i < 5; i++) {
    ex.kwfex_comp_reset_state();
    {
      const m1 = new Uint8Array(ex.memory.buffer);
      m1.set(tp2Hdr, hdrPtr);
      tp2CmdBytes.forEach((cb, i2) => m1.set(cb, cmdsPtr + i2 * 128));
    }
    assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, `reset_state warm loop ${i} failed`);
  }
  const rsWarm = host.getCounts();
  const rsHits = ex.kwfex_mem1_dtlb_hits() >>> 0;
  const rsMisses = ex.kwfex_mem1_dtlb_misses() >>> 0;
  assert.equal(rsWarm.readSlices, 0, `reset_state under gen_v2 expected 0 readSlices, got ${rsWarm.readSlices}`);
  assert.equal(rsWarm.writeSlices, 0, `reset_state under gen_v2 expected 0 writeSlices, got ${rsWarm.writeSlices}`);
  assert.equal(rsMisses, 0, `reset_state under gen_v2 expected 0 dtlbMisses, got ${rsMisses}`);
  assert.ok(rsHits > 0, "reset_state under gen_v2 expected dtlbHits > 0");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), tp2OracleSha, "reset_state under gen_v2 SHA mismatch");
  assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_TP2) | 0, 0);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
  console.log(`KDF2_RESET_STATE_PRESERVES_DTLB_PASS calls=5 warm_slices=${rsWarm.readSlices}r/${rsWarm.writeSlices}w dtlb_hits=${rsHits} dtlb_misses=${rsMisses} oracle_exact=1 mode=v8_mock_tlb_only`);

  // 17c. Stage AK: PatBlt(PATCOPY) coalesced into KDF2 batch with overlapping RoundRect/LineTo
  //      under SET_CLIP_RGN + OOB rect clamping [-10,-5,70,70] -> bit-exact vs native oracle, 0r/0w warm!
  const patCoalesceCmds = [
    { op: OP.SET_CLIP_RGN, aux0: 3, auxVa: AUX_VA, auxBytes: rgnBytes.length },
    { op: OP.ROUNDRECT, l: 6, t: 6, r: 34, b: 30, aux0: 8, aux1: 8, pen: 0x00ffffff, brush: 0x00224466, brushStyle: BS.SOLID },
    { op: OP.PATBLT, l: 10, t: 10, r: 28, b: 24, rop: PATCOPY, brush: 0x003388cc, brushStyle: BS.SOLID },
    { op: OP.PATBLT, l: -10, t: -5, r: 70, b: 70, rop: PATCOPY, brush: 0x00112233, brushStyle: BS.SOLID },
    { op: OP.LINETO, l: 4, t: 12, r: 60, b: 52, pen: 0x0066ddff },
  ];
  const patCoalesceOracleSha = sha256(runTp2Oracle("pat_coalesce", patCoalesceCmds, rgnBytes, dstBase));
  const patHdr = encodeHdr({ cmdCount: patCoalesceCmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
  const patCmdBytes = patCoalesceCmds.map(encodeCmd);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_TP2) | 0, 0);
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_V2_OFF), 103n, true);
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, ASID_TP2) | 0, 0);
  host.writeBytes(DST_VA, dstBase);
  host.writeBytes(AUX_VA, rgnBytes);
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(patHdr, hdrPtr);
    patCmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  ex.kwfex_comp_reset_state();
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "pat_coalesce cold failed");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), patCoalesceOracleSha, "pat_coalesce cold SHA mismatch");
  host.resetCounts();
  ex.kwfex_mem1_dtlb_stats_reset();
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "pat_coalesce warm failed");
  const pcWarm = host.getCounts();
  const pcHits = ex.kwfex_mem1_dtlb_hits() >>> 0;
  const pcMisses = ex.kwfex_mem1_dtlb_misses() >>> 0;
  assert.equal(pcWarm.readSlices, 0, `pat_coalesce expected 0 readSlices, got ${pcWarm.readSlices}`);
  assert.equal(pcWarm.writeSlices, 0, `pat_coalesce expected 0 writeSlices, got ${pcWarm.writeSlices}`);
  assert.equal(pcMisses, 0, `pat_coalesce expected 0 dtlbMisses, got ${pcMisses}`);
  assert.ok(pcHits > 0, "pat_coalesce expected dtlbHits > 0");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), patCoalesceOracleSha, "pat_coalesce warm SHA mismatch");
  assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_TP2) | 0, 0);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
  console.log(`KDF2_PATBLT_COALESCE_ORACLE_PASS oob_clamped=1 warm_slices=${pcWarm.readSlices}r/${pcWarm.writeSlices}w dtlb_hits=${pcHits} dtlb_misses=${pcMisses} oracle_exact=1 mode=v8_mock_tlb_only`);

  // 17d. Stage AL (#8930): bind_dtlb_v2 with g_gen_mode == 0 (matches live C2 kernel!)
  //      must preserve warm DTLB across repeated kwfex_comp_reset_state() + dispatch!
  assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_TP2) | 0, 0);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_TP2) | 0, 0);
  host.writeBytes(DST_VA, dstBase);
  host.writeBytes(AUX_VA, rgnBytes);
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(tp2Hdr, hdrPtr);
    tp2CmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  ex.kwfex_comp_reset_state();
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "no-gen cold failed");
  host.resetCounts();
  ex.kwfex_mem1_dtlb_stats_reset();
  for (let i = 0; i < 5; i++) {
    ex.kwfex_comp_reset_state();
    {
      const m1 = new Uint8Array(ex.memory.buffer);
      m1.set(tp2Hdr, hdrPtr);
      tp2CmdBytes.forEach((cb, i2) => m1.set(cb, cmdsPtr + i2 * 128));
    }
    assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, `no-gen warm loop ${i} failed`);
  }
  const ngWarm = host.getCounts();
  const ngHits = ex.kwfex_mem1_dtlb_hits() >>> 0;
  const ngMisses = ex.kwfex_mem1_dtlb_misses() >>> 0;
  assert.equal(ngWarm.readSlices, 0, `no-gen bind_dtlb_v2 expected 0 readSlices, got ${ngWarm.readSlices}`);
  assert.equal(ngWarm.writeSlices, 0, `no-gen bind_dtlb_v2 expected 0 writeSlices, got ${ngWarm.writeSlices}`);
  assert.equal(ngMisses, 0, `no-gen bind_dtlb_v2 expected 0 dtlbMisses, got ${ngMisses}`);
  assert.ok(ngHits > 0, "no-gen bind_dtlb_v2 expected dtlbHits > 0");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), tp2OracleSha, "no-gen bind_dtlb_v2 SHA mismatch");
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
  console.log(`KDF2_DTLB_V2_NO_GEN_PRESERVED_PASS calls=5 gen_mode=0 warm_slices=${ngWarm.readSlices}r/${ngWarm.writeSlices}w dtlb_hits=${ngHits} dtlb_misses=${ngMisses} oracle_exact=1 mode=v8_mock_tlb_only`);

  // 17e. Stage AM (#8945): AS1/AT1 epoch & gen_word wraparound parity + guest_mem_bytes resize + CODE_FLAG epoch bump.
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_TP2) | 0, 0);
  // (a) 32-bit epoch wraparound skips 0u sentinel cleanly!
  ex.kwfex_mem1_dtlb_set_epoch_for_test(0xfffffffe);
  ex.kwfex_mem1_cache_reset();
  assert.equal(ex.kwfex_mem1_dtlb_get_epoch() >>> 0, 0xffffffff, "epoch -> 0xffffffff");
  ex.kwfex_mem1_cache_reset();
  assert.equal(ex.kwfex_mem1_dtlb_get_epoch() >>> 0, 1, "epoch wrap must skip 0u sentinel -> 1");
  // (b) 32-bit gen_word wraparound (0xfffffffe -> 0xffffffff -> 0 -> 1) triggers +4 invalidations!
  const dvG = new DataView(host.memory.buffer);
  dvG.setBigUint64(Number(GEN_V2_OFF), 0xfffffffen, true);
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, ASID_TP2) | 0, 0);
  const gWrap0 = ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0;
  for (const gv of [0xffffffffn, 0n, 1n, 2n]) {
    dvG.setBigUint64(Number(GEN_V2_OFF), gv, true);
    assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, ASID_TP2) | 0, 0);
  }
  assert.equal(ex.kwfex_mem1_dtlb_get_gen_invalidations() >>> 0, gWrap0 + 4, "gen_word 32-bit wrap invalidations");
  // (c) guest_mem_bytes resize bumps epoch even with identical (r, w, asid)!
  const epResize0 = ex.kwfex_mem1_dtlb_get_epoch() >>> 0;
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes - 4096n, ASID_TP2) | 0, 0);
  assert.notEqual(ex.kwfex_mem1_dtlb_get_epoch() >>> 0, epResize0, "guest_mem_bytes resize must bump epoch");
  // (d) CODE_FLAG (-6) bumps epoch immediately and leaves 0 bytes mutated!
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE, { writeTag: (p) => (p === DST_VA ? "CODE_FLAG" : undefined) });
  setSlot0(DST_VA, dstOff0, "CODE_FLAG");
  ex.kwfex_mem1_cache_reset();
  const epCf0 = ex.kwfex_mem1_dtlb_get_epoch() >>> 0;
  assert.equal(ex.kwfex_mem1_page_slice_write_span(DST_VA, 4096, outOffPtr) | 0, -6);
  assert.notEqual(ex.kwfex_mem1_dtlb_get_epoch() >>> 0, epCf0, "CODE_FLAG must bump epoch");
  assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_TP2) | 0, 0);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
  console.log(`KDF2_DTLB_EPOCH_WRAP_PASS epoch_skip0=1 gen_wrap32=4 resize_bump=1 code_flag_bump=1 inv1024p=selective shootdown1025p=0xffffffff mode=v8_mock_tlb_only`);

  // 17f. Stage AO (#8962): 4-rect disjoint Nuklear-pane complex clip region
  //      (SET_CLIP_RGN(nCount=4) + PatBlt + RoundRect(SOLID/NULL) + Ellipse + LineTo):
  //      verifies gutters untouched, warm_slices=0r/0w, oracle bit-exact parity,
  //      and aux_va unmapped / bad RGNDATA / dst COW_RO / dst CODE_FLAG fault safety.
  const disjoint4ClipRgn = makeRgndata([
    [2, 2, 26, 22],
    [36, 2, 62, 22],
    [2, 32, 26, 60],
    [36, 32, 62, 60],
  ]);
  const clip4Cmds = [
    { op: OP.SET_CLIP_RGN, aux0: 4, auxVa: AUX_VA, auxBytes: disjoint4ClipRgn.length },
    { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 64, rop: PATCOPY, brush: 0x00182438, brushStyle: BS.SOLID },
    { op: OP.ROUNDRECT, l: 4, t: 4, r: 60, b: 58, aux0: 10, aux1: 10, pen: 0x00ffffff, brush: 0x00224477, brushStyle: BS.SOLID },
    { op: OP.ROUNDRECT, l: 6, t: 6, r: 58, b: 56, aux0: 8, aux1: 8, pen: 0x0000ffcc, brush: 0x00ff00ff, brushStyle: BS.NULL },
    { op: OP.ELLIPSE, l: 8, t: 8, r: 56, b: 54, pen: 0x00ffaa22, brush: 0x00552244, brushStyle: BS.SOLID },
    { op: OP.LINETO, l: 2, t: 2, r: 62, b: 60, pen: 0x0066eeff },
  ];
  const clip4OracleOut = runTp2Oracle("clip4_panes", clip4Cmds, disjoint4ClipRgn, dstBase);
  const clip4OracleSha = sha256(clip4OracleOut);
  const clip4Hdr = encodeHdr({ cmdCount: clip4Cmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
  const clip4CmdBytes = clip4Cmds.map(encodeCmd);

  host.setMode(DST_VA, LEN, { cowRo: false, codeMarked: false });
  host.writeBytes(DST_VA, dstBase);
  host.writeBytes(AUX_VA, disjoint4ClipRgn);
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
  setSlot0(DST_VA, dstOff0, "OK");
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_TP2) | 0, 0);
  new DataView(host.memory.buffer).setBigUint64(Number(GEN_V2_OFF), 120n, true);
  assert.equal(ex.kwfex_mem1_bind_gen_v2(GEN_V2_OFF, 1, ASID_TP2) | 0, 0);
  ex.kwfex_comp_reset_state();
  ex.kwfex_comp_clip_dedup_reset();
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(clip4Hdr, hdrPtr);
    clip4CmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "clip4 cold dispatch failed");
  const clip4Out = host.readBytes(DST_VA, LEN);
  assert.equal(sha256(clip4Out), clip4OracleSha, "clip4 cold SHA mismatch");
  // Verify vertical gutter (x=26..35) and horizontal gutter (y=22..31) are 100% untouched!
  for (let y = 0; y < 64; y++) {
    for (let x = 0; x < 64; x++) {
      if ((x >= 26 && x < 36) || (y >= 22 && y < 32)) {
        const off = (y * 64 + x) * 4;
        for (let c = 0; c < 4; c++) {
          assert.equal(clip4Out[off + c], dstBase[off + c], `clip4 gutter mutated at (${x},${y})`);
        }
      }
    }
  }
  // Warm repeat: 0r/0w, dtlb_misses=0, clip_dedup_hits=1, oracle bit-exact!
  host.resetCounts();
  ex.kwfex_mem1_dtlb_stats_reset();
  ex.kwfex_comp_clip_dedup_reset();
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "clip4 warm dispatch failed");
  const c4Warm = host.getCounts();
  const c4Hits = ex.kwfex_mem1_dtlb_hits() >>> 0;
  const c4Misses = ex.kwfex_mem1_dtlb_misses() >>> 0;
  assert.equal(c4Warm.readSlices, 0, `clip4 expected 0 readSlices, got ${c4Warm.readSlices}`);
  assert.equal(c4Warm.writeSlices, 0, `clip4 expected 0 writeSlices, got ${c4Warm.writeSlices}`);
  assert.equal(c4Misses, 0, `clip4 expected 0 dtlbMisses, got ${c4Misses}`);
  assert.ok(c4Hits > 0, "clip4 expected dtlbHits > 0");
  assert.equal(ex.kwfex_comp_clip_dedup_hits() >>> 0, 1, "clip4 expected clip_dedup_hits=1");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), clip4OracleSha, "clip4 warm SHA mismatch");

  // Fault safety (a): unmapped aux_va on SET_CLIP_RGN -> rc < 0, 0 dst bytes mutated!
  const AUX_UNMAPPED_VA = 0x00007fffc0000000n;
  host.writeBytes(DST_VA, dstBase);
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(clip4Hdr, hdrPtr);
    m1.set(encodeCmd({ op: OP.SET_CLIP_RGN, aux0: 4, auxVa: AUX_UNMAPPED_VA, auxBytes: disjoint4ClipRgn.length }), cmdsPtr);
    clip4CmdBytes.slice(1).forEach((cb, i) => m1.set(cb, cmdsPtr + (i + 1) * 128));
  }
  const auxUnmapRc = ex.kwfex_comp_kdf2_dispatch() | 0;
  assert.ok(auxUnmapRc < 0, `clip4 unmapped aux_va must return <0, got ${auxUnmapRc}`);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), baseSha, "clip4 unmapped aux_va mutated dst!");

  // Fault safety (b): invalid nCount=5 (>4) -> EINVAL (2), 0 dst bytes mutated!
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(clip4Hdr, hdrPtr);
    m1.set(encodeCmd({ op: OP.SET_CLIP_RGN, aux0: 5, auxVa: AUX_VA, auxBytes: disjoint4ClipRgn.length }), cmdsPtr);
    clip4CmdBytes.slice(1).forEach((cb, i) => m1.set(cb, cmdsPtr + (i + 1) * 128));
  }
  const badRgnRc = ex.kwfex_comp_kdf2_dispatch() | 0;
  assert.equal(badRgnRc, 2, `clip4 nCount=5 must return EINVAL(2), got ${badRgnRc}`);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), baseSha, "clip4 bad RGNDATA mutated dst!");

  // Fault safety (c): COW_RO on dst_va -> -5, 0 dst bytes mutated!
  host.setMode(DST_VA, LEN, { cowRo: true });
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE, { writeTag: () => "INVALID" });
  ex.kwfex_mem1_cache_reset();
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(clip4Hdr, hdrPtr);
    clip4CmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, -5, "clip4 COW_RO dst must return -5");
  host.setMode(DST_VA, LEN, {});
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), baseSha, "clip4 COW_RO mutated dst!");

  // Fault safety (d): CODE_FLAG on dst_va -> -6, 0 dst bytes mutated!
  host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE, { writeTag: (p) => (p === DST_VA ? "CODE_FLAG" : undefined) });
  setSlot0(DST_VA, dstOff0, "CODE_FLAG");
  ex.kwfex_mem1_cache_reset();
  {
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(clip4Hdr, hdrPtr);
    clip4CmdBytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
  }
  assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, -6, "clip4 CODE_FLAG dst must return -6");
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), baseSha, "clip4 CODE_FLAG mutated dst!");

  assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_TP2) | 0, 0);
  assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
  console.log(`KDF2_MULTIRECT_CLIP4_PASS rects=4 ops=5 gutters_untouched=1 warm_slices=${c4Warm.readSlices}r/${c4Warm.writeSlices}w dtlb_hits=${c4Hits} dtlb_misses=${c4Misses} aux_unmapped_rc=${auxUnmapRc} dst_cow_ro=-5 dst_code_flag=-6 bad_rgn_rc=${badRgnRc} bytes_mutated=0 oracle_exact=1 mode=v8_mock_tlb_only`);

  // 17g. Stage AT (#9039): 5-way & 6-way 64 MiB-aliased victim-cache isolation,
  //      selective invalidate_range, and CODE_FLAG (-6) epoch_bump parity.
  {
    const A = Array.from({ length: 6 }, (_, i) => 0x7fffe0000000n + BigInt(i) * 0x04000000n);
    const aBufs = A.map((_, i) => {
      const b = new Uint8Array(4096);
      for (let j = 0; j < 4096; j++) b[j] = (j * 13 + i * 53 + 7) & 0xff;
      return b;
    });
    const aShas = aBufs.map((b) => sha256(b));
    const aOffs = A.map((va, i) => {
      host.mapFragmented(va, 4096);
      host.writeBytes(va, aBufs[i]);
      const o = host.getPageOff(va);
      assert.ok(o !== undefined, `17g alias ${i} mapped`);
      return o;
    });
    const ASID_AT = 17n;
    assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_AT) | 0, 0);
    assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_AT) | 0, 0);
    ex.kwfex_mem1_cache_reset();
    // 5-way: populate A[0..4] (all collide on slot 0)
    for (let i = 0; i < 5; i++) {
      setSlot0(A[i], aOffs[i], "OK");
      assert.equal(readAlias(A[i]), aOffs[i], `17g 5-way cold ${i}`);
    }
    host.resetCounts();
    ex.kwfex_mem1_dtlb_stats_reset();
    for (let i = 0; i < 5; i++) {
      assert.equal(readAlias(A[i]), aOffs[i], `17g 5-way warm ${i}`);
    }
    const w5 = host.getCounts();
    const vHits5 = ex.kwfex_mem1_dtlb_victim_hits() >>> 0;
    assert.equal(w5.readSlices, 0, `17g 5-way readSlices=${w5.readSlices}`);
    assert.equal(w5.writeSlices, 0, `17g 5-way writeSlices=${w5.writeSlices}`);
    assert.equal(ex.kwfex_mem1_dtlb_misses() >>> 0, 0, "17g 5-way expected 0 misses");
    assert.ok(vHits5 > 0, "17g 5-way expected victim hits > 0");
    // Selective invalidate_range(A[1]) keeps A[0], A[2], A[3], A[4] warm!
    host.resetCounts();
    ex.kwfex_mem1_dtlb_invalidate_range(A[1], 4096n);
    for (const i of [0, 2, 3, 4]) {
      assert.equal(readAlias(A[i]), aOffs[i], `17g post-inv A[${i}] mismatch`);
    }
    const wi = host.getCounts();
    assert.equal(wi.readSlices, 0, `17g post-inv readSlices=${wi.readSlices}`);
    assert.equal(wi.writeSlices, 0, `17g post-inv writeSlices=${wi.writeSlices}`);
    // CODE_FLAG (-6) on A[2] bumps epoch and mutates 0 bytes across all 6 aliases!
    host.setMode(A[2], 4096, { codeMarked: true });
    setSlot0(A[2], aOffs[2], "CODE_FLAG");
    ex.kwfex_mem1_dtlb_invalidate_range(A[2], 4096n);
    const epAt0 = ex.kwfex_mem1_dtlb_get_epoch() >>> 0;
    assert.equal(ex.kwfex_mem1_page_slice_write_span(A[2], 4096, outOffPtr) | 0, -6, "17g A[2] CODE_FLAG must return -6");
    assert.notEqual(ex.kwfex_mem1_dtlb_get_epoch() >>> 0, epAt0, "17g CODE_FLAG must bump epoch");
    host.setMode(A[2], 4096, {});
    // 6-way: clean FIFO/LRU rotation with zero corruption or offset mismatch!
    ex.kwfex_mem1_cache_reset();
    for (let i = 0; i < 6; i++) {
      setSlot0(A[i], aOffs[i], "OK");
      assert.equal(readAlias(A[i]), aOffs[i], `17g 6-way cold ${i}`);
    }
    assert.equal(readAlias(A[5]), aOffs[5], "17g 6-way A[5] direct hit");
    for (let i = 0; i < 6; i++) {
      assert.equal(sha256(host.readBytes(A[i], 4096)), aShas[i], `17g alias ${i} mutated!`);
    }
    assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
    console.log(`KDF2_DTLB_5WAY_6WAY_ALIAS_OK ways=5,6 warm_slices=0r/0w victim_hits=${vHits5} inv_isolated=1 code_flag_bump=1 mutated_bytes=0 mode=v8_mock_tlb_only`);
  }

  // 17h. Stage AT (#9039): split-page atomic fault safety across cmd_va, aux_va,
  //      rect_scratch_va, and dst_va (P2 = UNMAPPED -1 / COW_RO -5 / CODE_FLAG -6;
  //      mutated_p1_bytes=0!).
  {
    const mkBytes = (len, seed) => {
      const b = new Uint8Array(len);
      for (let i = 0; i < len; i++) b[i] = (i * 29 + seed) & 0xff;
      return b;
    };
    // Helper: create 4 KiB P1 + unmapped P2 (for -1) and 8 KiB P1+P2 (for -5/-6)
    const runSplitFaults = (tag, baseVa, isWriteDispatch, dispatchKind) => {
      const uVa = baseVa;                 // P1 mapped, P2 unmapped -> -1
      const mVa = baseVa + 0x00100000n;   // P1+P2 mapped -> -5 / -6
      const uP1 = mkBytes(4096, 17);
      const mP1 = mkBytes(4096, 31);
      const mP2 = mkBytes(4096, 47);
      host.mapFragmented(uVa, 4096);
      host.writeBytes(uVa, uP1);
      host.mapFragmented(mVa, 8192);
      host.writeBytes(mVa, mP1);
      host.writeBytes(mVa + 4096n, mP2);
      const uP1Sha = sha256(uP1), mP1Sha = sha256(mP1);
      const runCase = (va, mode, expectRc) => {
        host.setMode(mVa + 4096n, 4096, mode);
        let expectU = uP1Sha, expectM = mP1Sha;
        if (dispatchKind === "aux") {
          const sp = va + 4096n - 16n;
          const rgn = leftClipRgn;
          host.writeBytes(sp, rgn.subarray(0, 16));
          if (va === mVa) host.writeBytes(va + 4096n, rgn.subarray(16));
          expectU = sha256(host.readBytes(uVa, 4096));
          expectM = sha256(host.readBytes(mVa, 4096));
        }
        host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
        assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_TP2) | 0, 0);
        ex.kwfex_mem1_cache_reset();
        let rc = 0;
        if (dispatchKind === "cmd") {
          const sp = va + 4096n - 16n;
          const fn = expectRc === -1
            ? ex.kwfex_mem1_page_slice_read_span
            : ex.kwfex_mem1_page_slice_write_span;
          const first = fn(sp, 64, outOffPtr) | 0;
          assert.equal(first, 16, `17h cmd_va P1 span expected 16, got ${first}`);
          rc = fn(sp + 16n, 48, outOffPtr) | 0;
        } else if (dispatchKind === "aux") {
          const sp = va + 4096n - 16n;
          const rgn = leftClipRgn;
          const hdr = encodeHdr({ cmdCount: 1, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
          const cmd = encodeCmd({ op: OP.SET_CLIP_RGN, aux0: 1, auxVa: sp, auxBytes: rgn.length });
          const m1 = new Uint8Array(ex.memory.buffer);
          m1.set(hdr, hdrPtr);
          m1.set(cmd, cmdsPtr);
          rc = ex.kwfex_comp_kdf2_dispatch() | 0;
        } else if (dispatchKind === "scratch") {
          const sp = va + 4096n - 8n;
          const hdr = encodeHdr({ cmdCount: 1, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: sp });
          const cmd = encodeCmd({ op: OP.PATBLT, l: 0, t: 0, r: 64, b: 32, rop: PATCOPY, brush: 0x00112233 });
          const m1 = new Uint8Array(ex.memory.buffer);
          m1.set(hdr, hdrPtr);
          m1.set(cmd, cmdsPtr);
          rc = ex.kwfex_comp_kdf2_dispatch() | 0;
        } else {
          // dst_va straddling 4 KiB boundary: row 0..15 in P1, row 16..31 in P2 (64*4 = 256 B/row)
          const sp = va;
          const hdr = encodeHdr({ cmdCount: 1, dstVa: sp, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
          const cmd = encodeCmd({ op: OP.PATBLT, l: 0, t: 0, r: 64, b: 32, rop: PATCOPY, brush: 0x00445566 });
          const m1 = new Uint8Array(ex.memory.buffer);
          m1.set(hdr, hdrPtr);
          m1.set(cmd, cmdsPtr);
          rc = ex.kwfex_comp_kdf2_dispatch() | 0;
        }
        assert.equal(rc, expectRc, `17h ${tag} expected ${expectRc}, got ${rc}`);
        host.setMode(mVa + 4096n, 4096, {});
        assert.equal(sha256(host.readBytes(uVa, 4096)), expectU, `17h ${tag} uP1 mutated`);
        assert.equal(sha256(host.readBytes(mVa, 4096)), expectM, `17h ${tag} mP1 mutated`);
      };
      runCase(uVa, {}, -1);
      if (isWriteDispatch) {
        runCase(mVa, { cowRo: true }, -5);
        runCase(mVa, { codeMarked: true }, -6);
      }
    };
    const dstSnapPre = sha256(host.readBytes(DST_VA, LEN));
    runSplitFaults("cmd_va", 0x555502000000n, true, "cmd");
    runSplitFaults("aux_va", 0x555502200000n, false, "aux");
    runSplitFaults("rect_scratch_va", 0x555502400000n, true, "scratch");
    runSplitFaults("dst_va", 0x555502600000n, true, "dst");
    assert.equal(sha256(host.readBytes(DST_VA, LEN)), dstSnapPre, "17h DST_VA mutated");
    assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
    console.log(`KDF2_SPLITPAGE_FAULT_OK regions=cmd,aux,scratch,dst faults=-1,-5,-6 cases=10 mutated_p1_bytes=0 mode=v8_mock_tlb_only`);
  }

  // 17i. Stage AU (#9057): DTLB 16384-slot table wrap boundary (va=0x3ffc000,
  //      index 16380..16383 -> 0..3): contiguous wrap coalescing, unmapped
  //      index 0 guard (0 OOB probes past 16383), and CODE_FLAG (-6) epoch_bump.
  {
    const WRAP_VA = 0x3ffc000n;               // vpn 16380..16387 -> idx 16380..16383, 0..3
    const WRAP_HOST = BigInt(26 * 1024 * 1024);
    assert.ok(WRAP_HOST + 8n * 4096n <= memBytes, "17i WRAP_HOST slab fits in mem0");
    const dvW = new DataView(host.memory.buffer);
    const wrapInit = new Uint8Array(8 * 4096);
    for (let i = 0; i < wrapInit.length; i++) wrapInit[i] = (i * 19 + 3) & 0xff;
    new Uint8Array(host.memory.buffer).set(wrapInit, Number(WRAP_HOST));
    const wrapSha0 = sha256(wrapInit);
    const saveGuard0 = dvW.getBigUint64(Number(TLB_W_BASE + 262144n), true);
    const saveGuard8 = dvW.getBigUint64(Number(TLB_W_BASE + 262144n + 8n), true);
    dvW.setBigUint64(Number(TLB_W_BASE + 262144n), 0xdeadbeefcafebaben, true);
    dvW.setBigUint64(Number(TLB_W_BASE + 262144n + 8n), 0x0123456789abcdefn, true);
    const setWrapEntry = (pageIdx, hostOff, writeMode) => {
      const pva = WRAP_VA + BigInt(pageIdx) * 4096n;
      const vpn = pva >> 12n;
      const idx = vpn & 16383n;
      const addDelta = BigInt.asUintN(64, hostOff - pva);
      dvW.setBigUint64(Number(TLB_R_BASE + idx * 16n), vpn, true);
      dvW.setBigUint64(Number(TLB_R_BASE + idx * 16n + 8n), addDelta, true);
      if (writeMode === "CODE_FLAG") {
        dvW.setBigUint64(Number(TLB_W_BASE + idx * 16n), vpn | (1n << 63n), true);
        dvW.setBigUint64(Number(TLB_W_BASE + idx * 16n + 8n), 0n, true);
      } else if (writeMode === "INVALID") {
        dvW.setBigUint64(Number(TLB_W_BASE + idx * 16n), 0xffffffffffffffffn, true);
        dvW.setBigUint64(Number(TLB_W_BASE + idx * 16n + 8n), 0n, true);
      } else {
        dvW.setBigUint64(Number(TLB_W_BASE + idx * 16n), vpn, true);
        dvW.setBigUint64(Number(TLB_W_BASE + idx * 16n + 8n), addDelta, true);
      }
    };
    const ASID_WRAP = 19n;
    assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_WRAP) | 0, 0);
    assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_WRAP) | 0, 0);
    // (a) All 8 pages contiguous & valid across 16380..16383 -> 0..3: coalesces full 32 KiB with 0 JS calls!
    for (let i = 0; i < 8; i++) setWrapEntry(i, WRAP_HOST + BigInt(i) * 4096n, "OK");
    ex.kwfex_mem1_cache_reset();
    host.resetCounts();
    const gotFull = ex.kwfex_mem1_page_slice_write_span(WRAP_VA, 8 * 4096, outOffPtr) | 0;
    assert.equal(gotFull, 8 * 4096, `17i full wrap coalesce expected 32768, got ${gotFull}`);
    assert.equal(new DataView(ex.memory.buffer).getBigUint64(outOffPtr, true), WRAP_HOST, "17i wrap hostOff mismatch");
    const wcFull = host.getCounts();
    assert.equal(wcFull.readSlices, 0, "17i full wrap readSlices");
    assert.equal(wcFull.writeSlices, 0, "17i full wrap writeSlices");
    // (b) Wrapped index 0 invalid (unmapped guard): stops cleanly at 4*4096, 0 OOB probes past 16383!
    setWrapEntry(4, WRAP_HOST + 4n * 4096n, "INVALID");
    ex.kwfex_mem1_cache_reset();
    const gotHalf = ex.kwfex_mem1_page_slice_write_span(WRAP_VA, 8 * 4096, outOffPtr) | 0;
    assert.equal(gotHalf, 4 * 4096, `17i guard stop expected 16384, got ${gotHalf}`);
    assert.equal(dvW.getBigUint64(Number(TLB_W_BASE + 262144n), true), 0xdeadbeefcafebaben, "17i guard0 clobbered");
    assert.equal(dvW.getBigUint64(Number(TLB_W_BASE + 262144n + 8n), true), 0x0123456789abcdefn, "17i guard8 clobbered");
    // (c) Wrapped index 0 (va=0x4000000) marked CODE_FLAG (-6): bumps epoch & mutates 0 bytes!
    setWrapEntry(4, WRAP_HOST + 4n * 4096n, "CODE_FLAG");
    ex.kwfex_mem1_cache_reset();
    const epWrap0 = ex.kwfex_mem1_dtlb_get_epoch() >>> 0;
    assert.equal(ex.kwfex_mem1_page_slice_write_span(WRAP_VA + 4n * 4096n, 4096, outOffPtr) | 0, -6, "17i wrapped idx0 CODE_FLAG must return -6");
    assert.notEqual(ex.kwfex_mem1_dtlb_get_epoch() >>> 0, epWrap0, "17i CODE_FLAG must bump epoch");
    assert.equal(sha256(new Uint8Array(host.memory.buffer, Number(WRAP_HOST), 8 * 4096)), wrapSha0, "17i wrap slab mutated!");
    dvW.setBigUint64(Number(TLB_W_BASE + 262144n), saveGuard0, true);
    dvW.setBigUint64(Number(TLB_W_BASE + 262144n + 8n), saveGuard8, true);
    assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
    console.log(`KDF2_DTLB_TABLE_WRAP_OK va=0x3ffc000 full_span=32768 warm_slices=0r/0w guard_stop=16384 oob_probes=0 code_flag=-6 code_flag_bump=1 mutated_bytes=0 mode=v8_mock_tlb_only`);
  }

  // 17j. Stage AV (#9066): tp6-shaped 3-cmd PatBlt(PATCOPY, BS_SOLID) batch under
  //      inline DTLB v2 proves KWFEX_KDF2_OP_PATBLT itself has 0r/0w warm slices
  //      and 0 dtlb misses (zero hidden uncached guest accesses).
  {
    host.setMode(DST_VA, LEN, {});
    host.writeBytes(DST_VA, dstBase);
    host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
    setSlot0(DST_VA, dstOff0, "OK");
    assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_TP2) | 0, 0);
    assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_TP2) | 0, 0);
    const tp6Cmds = [
      { op: OP.PATBLT, l: 0, t: 0, r: 64, b: 16, rop: PATCOPY, brush: 0x002d2d2d },
      { op: OP.PATBLT, l: 4, t: 18, r: 60, b: 32, rop: PATCOPY, brush: 0x00557799 },
      { op: OP.PATBLT, l: 8, t: 36, r: 56, b: 48, rop: PATCOPY, brush: 0x00aa8844 },
    ];
    const tp6Hdr = encodeHdr({ cmdCount: tp6Cmds.length, dstVa: DST_VA, srcVa: SRC_VA, rectScratchVa: RECTS_VA });
    const tp6Bytes = tp6Cmds.map(encodeCmd);
    const m1 = new Uint8Array(ex.memory.buffer);
    m1.set(tp6Hdr, hdrPtr);
    tp6Bytes.forEach((cb, i) => m1.set(cb, cmdsPtr + i * 128));
    ex.kwfex_comp_reset_state();
    // Cold batch 0 populates DTLB v2
    assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, "17j cold tp6 PatBlt batch 0 failed");
    const tp6Sha = sha256(host.readBytes(DST_VA, LEN));
    host.resetCounts();
    ex.kwfex_mem1_dtlb_stats_reset();
    for (let i = 1; i <= 5; i++) {
      assert.equal(ex.kwfex_comp_kdf2_dispatch() | 0, 0, `17j warm tp6 PatBlt batch ${i} failed`);
    }
    const tw = host.getCounts();
    const tHits = ex.kwfex_mem1_dtlb_hits() >>> 0;
    const tMiss = ex.kwfex_mem1_dtlb_misses() >>> 0;
    assert.equal(tw.readSlices, 0, `17j tp6 expected 0 readSlices, got ${tw.readSlices}`);
    assert.equal(tw.writeSlices, 0, `17j tp6 expected 0 writeSlices, got ${tw.writeSlices}`);
    assert.equal(tw.preflightReads, 0, `17j tp6 expected 0 preflightReads, got ${tw.preflightReads}`);
    assert.equal(tw.preflightWrites, 0, `17j tp6 expected 0 preflightWrites, got ${tw.preflightWrites}`);
    assert.equal(tMiss, 0, `17j tp6 expected 0 dtlbMisses, got ${tMiss}`);
    assert.equal(sha256(host.readBytes(DST_VA, LEN)), tp6Sha, "17j tp6 PatBlt warm SHA mismatch");
    assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
    console.log(`KDF2_TP6_PATBLT3_ZERO_SLICE_OK cmds=3 warm_batches=5 warm_slices=0r/0w warm_pf=0r/0w dtlb_hits=${tHits} dtlb_misses=0 mode=v8_mock_tlb_only`);
  }

  // 17k. Stage AV (#9066): unaligned sub-page tail & len=0 contract (matches #126 BE1).
  {
    const TAIL_U = 0x555502800000n;     // P1 mapped, P2 unmapped
    const TAIL_M = 0x555502900000n;     // P1+P2 mapped
    const p1u = new Uint8Array(4096);
    const p1m = new Uint8Array(4096);
    for (let i = 0; i < 4096; i++) { p1u[i] = (i * 7 + 5) & 0xff; p1m[i] = (i * 11 + 9) & 0xff; }
    const p1uSha = sha256(p1u), p1mSha = sha256(p1m);
    host.mapFragmented(TAIL_U, 4096);
    host.writeBytes(TAIL_U, p1u);
    host.mapFragmented(TAIL_M, 8192);
    host.writeBytes(TAIL_M, p1m);
    const offTu = host.getPageOff(TAIL_U);
    const offTm = host.getPageOff(TAIL_M);
    const ASID_TAIL = 21n;
    assert.equal(ex.kwfex_mem1_bind_gen_v2(0n, 0, ASID_TAIL) | 0, 0);
    // (a) va=page+4095, len=1 with P2 unmapped AND P2 CODE_FLAG: 0 probes/faults on P2!
    host.setMode(TAIL_M + 4096n, 4096, { codeMarked: true });
    host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
    assert.equal(ex.kwfex_mem1_bind_dtlb_v2(TLB_R_BASE, TLB_W_BASE, memBytes, ASID_TAIL) | 0, 0);
    ex.kwfex_mem1_cache_reset();
    ex.kwfex_mem1_dtlb_stats_reset();
    const cf0 = ex.kwfex_mem1_dtlb_code_flag_blocked() >>> 0;
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_U + 4095n, 1, outOffPtr) | 0, 1);
    assert.equal(new DataView(ex.memory.buffer).getBigUint64(outOffPtr, true), offTu + 4095n);
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_M + 4095n, 1, outOffPtr) | 0, 1);
    assert.equal(new DataView(ex.memory.buffer).getBigUint64(outOffPtr, true), offTm + 4095n);
    assert.equal(ex.kwfex_mem1_dtlb_code_flag_blocked() >>> 0, cf0, "17k len=1 must not probe P2 CODE_FLAG");
    // (b) Straddling u16 (4095, len=2) & u32 (4093, len=4): P1 stops at boundary, P2 returns -1/-5/-6!
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_U + 4095n, 2, outOffPtr) | 0, 1);
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_U + 4096n, 1, outOffPtr) | 0, -1);
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_U + 4093n, 4, outOffPtr) | 0, 3);
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_U + 4096n, 1, outOffPtr) | 0, -1);
    // CODE_FLAG on P2 -> -6 + epoch bump
    const epT0 = ex.kwfex_mem1_dtlb_get_epoch() >>> 0;
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_M + 4095n, 2, outOffPtr) | 0, 1);
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_M + 4096n, 1, outOffPtr) | 0, -6);
    assert.notEqual(ex.kwfex_mem1_dtlb_get_epoch() >>> 0, epT0, "17k P2 CODE_FLAG must bump epoch");
    // COW_RO on P2 -> -5
    host.setMode(TAIL_M + 4096n, 4096, { cowRo: true });
    host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE, { writeTag: (p) => (p === TAIL_M + 4096n ? "INVALID" : undefined) });
    ex.kwfex_mem1_cache_reset();
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_M + 4093n, 4, outOffPtr) | 0, 3);
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_M + 4096n, 1, outOffPtr) | 0, -5);
    // (c) len=0 at unmapped / CODE_FLAG VA -> 0 with 0 probes/faults!
    host.setMode(TAIL_M + 4096n, 4096, { codeMarked: true });
    host.writeDtlbTables(TLB_R_BASE, TLB_W_BASE);
    ex.kwfex_mem1_cache_reset();
    ex.kwfex_mem1_dtlb_stats_reset();
    host.resetCounts();
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_U + 4096n, 0, outOffPtr) | 0, 0);
    assert.equal(ex.kwfex_mem1_page_slice_write_span(TAIL_M + 4096n, 0, outOffPtr) | 0, 0);
    assert.equal(ex.kwfex_mem1_dtlb_hits() >>> 0, 0);
    assert.equal(ex.kwfex_mem1_dtlb_misses() >>> 0, 0);
    assert.equal(ex.kwfex_mem1_dtlb_code_flag_blocked() >>> 0, 0);
    const zc = host.getCounts();
    assert.equal(zc.readSlices + zc.writeSlices, 0, "17k len=0 must not call host");
    host.setMode(TAIL_M + 4096n, 4096, {});
    assert.equal(sha256(host.readBytes(TAIL_U, 4096)), p1uSha, "17k p1u mutated");
    assert.equal(sha256(host.readBytes(TAIL_M, 4096)), p1mSha, "17k p1m mutated");
    assert.equal(ex.kwfex_mem1_bind_dtlb_v2(0n, 0n, 0n, 0n) | 0, 0);
    console.log(`KDF2_SUBPAGE_TAIL_FAULT_OK tail1_ok=2 straddle_faults=-1,-5,-6 len0_noop=2 probes=0 code_flag_bump=1 mutated_p1_bytes=0 mode=v8_mock_tlb_only`);
  }

  const report = {
    schema: "kwfex.dibdrv-component-mem1-report.v1",
    mode: "v8_mock_tlb_only",
    liveLinuxIntegration: false,
    upstreamWineSha: prov.upstream_wine_sha,
    compiledTus: prov.compiled_tus,
    componentBytes: compBytes.length,
    totalImports: compImps.length,
    envImports: 0,
    wasiImports: 0,
    crossModuleKpf1Imports: 0,
    win32uTrapImports: trapList.length,
    win32uTrapSymbols: trapList,
    trapHits,
    copyB2P: 0,
    copyP2B: 0,
    totalInModuleKpf1Calls: totalInModKpf1,
    totalMem0PixelOps: totalMem0Ops,
    inlineDtlbZeroJs: {
      warmReadSlices: dtlbCounts.readSlices,
      warmWriteSlices: dtlbCounts.writeSlices,
      warmPreflightReads: dtlbCounts.preflightReads,
      warmPreflightWrites: dtlbCounts.preflightWrites,
      dtlbHits,
      dtlbMisses,
      codeFlagRc: -6,
      codeFlagBlocked: cfBlocked,
      invalidTagCowRoRc: -5,
      unbindFallbackOk: true,
      midspanCodeFlagRc: midRc,
      splitU32CrossPageOk: true,
    },
    scenariosPassed: results.length,
    scenariosTotal: scenarios.length,
    faultTestsPassed: faultTests.length,
    faultTestsTotal: faultTests.length,
    scenarios: results,
  };
  writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
  console.log(`DIBDRV_COMPONENT_MEM1_ALL_PASS scenarios=${results.length}/${scenarios.length} faults=${faultTests.length}/${faultTests.length} in_module_kpf1=${totalInModKpf1} traps_hit=0`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

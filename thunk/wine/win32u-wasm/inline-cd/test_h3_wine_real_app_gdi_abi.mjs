#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * End-to-end GuestVA descriptor-driven ABI test covering ALL 18 Wine `dibdrv`
 * hooks declared in `wine_dibdrv_dispatch_manifest_v2.json` and specified by
 * `kwfex_wine_dibdrv_z3e_abi.h` (`kwfex_dibdrv_desc_v2_t`, 128 bytes exact).
 *
 * Exercises BOTH `UP64` and `UP32` `multi_z3e_v128` C2 binaries:
 *   1. Cross-checks manifest hook count === 18 & exact export names exist (100 total).
 *   2. Encodes real 128-byte `kwfex_dibdrv_desc_v2_t` structs into GuestVA (`DESC_VA`),
 *      reads them back from GuestVA, and dispatches ALL 18 hooks including:
 *        - Bottom-up DIBs (negative stride) + multi-clip-rect `RECT[]` lists
 *        - Real Win32 app patterns (`GradientFill` H/V, `ExtTextOutW` AA8 + ClearType LCD,
 *          `MaskBlt`, `RoundRect`, `Ellipse`, `Bresenham Line`, `565->8888`, `24->32 stretch`,
 *          `bilinear affine`, plus all 7 existing Z2 ops)
 *   3. Verifies atomic fault-before-write (`cow_ro=-5`, `code_flag=-6`, `unmapped=-1`,
 *      `bytes_mutated=0`, `dummy_writes=0`) through descriptor-driven dispatch.
 *
 * Honest evidenceLabel: "v8_mock_tlb_only", liveLinuxIntegration: false.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [up64Path, up32Path, manifestPath, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_h3_wine_real_app_gdi_abi.mjs <up64.wasm> <up32.wasm> <manifest_v2.json> <out.json>");
}

const DESC_MAGIC = 0x4b443332;
const DESC_VERSION = 2;
const DESC_BYTES = 128;
const FLAG_BU_DST = 1 << 0;
const FLAG_BU_SRC = 1 << 1;
const FLAG_CLIP = 1 << 2;

const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;

/* Strictly disjoint DTLB slots spaced 8 MiB apart (2048 slots each in 64 MiB ring). */
const DST_VA  = 0x00007ffff0000000n;
const SRC_VA  = 0x0000555500800000n;
const BG_VA   = 0x0000555501000000n;
const MASK_VA = 0x0000555501800000n;
const AUX_VA  = 0x0000555502000000n;
const RECT_VA = 0x0000555502800000n;
const DESC_VA = 0x0000555503000000n;
const UNMAPPED_VA = 0x0000555503800000n;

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
        ? { initial: 1024n, maximum: 32768n, address: "i64", shared: false }
        : { initial: 1024, maximum: 32768, shared: false }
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
  mapContig(startVa, len, ovFn = null) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = first; p <= last; p += PAGE_SIZE) {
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

function encodeDescV2(d) {
  const buf = new Uint8Array(DESC_BYTES);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0x00, DESC_MAGIC, true);
  dv.setUint32(0x04, DESC_VERSION, true);
  dv.setUint32(0x08, d.op_id, true);
  dv.setUint32(0x0c, d.flags ?? 0, true);
  dv.setBigUint64(0x10, d.dst_va ?? 0n, true);
  dv.setBigUint64(0x18, d.src_va ?? 0n, true);
  dv.setBigUint64(0x20, d.mask_va ?? 0n, true);
  dv.setBigUint64(0x28, d.rects_va ?? 0n, true);
  dv.setInt32(0x30, d.dst_stride ?? 0, true);
  dv.setInt32(0x34, d.src_stride ?? 0, true);
  dv.setInt32(0x38, d.mask_stride ?? 0, true);
  dv.setInt32(0x3c, d.w ?? 0, true);
  dv.setInt32(0x40, d.h ?? 0, true);
  dv.setInt32(0x44, d.src_w ?? 0, true);
  dv.setInt32(0x48, d.src_h ?? 0, true);
  dv.setUint32(0x4c, d.rect_count ?? 0, true);
  dv.setUint32(0x50, (d.color_or_alpha ?? 0) >>> 0, true);
  dv.setUint32(0x54, (d.reserved0 ?? 0) >>> 0, true);
  const aux = d.aux ?? [];
  for (let i = 0; i < 8; i++) dv.setInt32(0x58 + i * 4, aux[i] ?? 0, true);
  dv.setBigUint64(0x78, d.aux_va ?? 0n, true);
  return buf;
}

function dispatchDescV2(host, x, descVa) {
  const raw = host.readBytes(descVa, DESC_BYTES);
  const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  assert.equal(dv.getUint32(0x00, true), DESC_MAGIC, "desc magic");
  assert.equal(dv.getUint32(0x04, true), DESC_VERSION, "desc version");
  const op = dv.getUint32(0x08, true);
  const dst = dv.getBigUint64(0x10, true);
  const src = dv.getBigUint64(0x18, true);
  const mask = dv.getBigUint64(0x20, true);
  const rects = dv.getBigUint64(0x28, true);
  const dStr = dv.getInt32(0x30, true);
  const sStr = dv.getInt32(0x34, true);
  const mStr = dv.getInt32(0x38, true);
  const w = dv.getInt32(0x3c, true);
  const h = dv.getInt32(0x40, true);
  const sw = dv.getInt32(0x44, true);
  const sh = dv.getInt32(0x48, true);
  const rcnt = dv.getUint32(0x4c, true);
  const ca = dv.getUint32(0x50, true);
  const res0 = dv.getUint32(0x54, true);
  const aux = [];
  for (let i = 0; i < 8; i++) aux.push(dv.getInt32(0x58 + i * 4, true));
  const auxVa = dv.getBigUint64(0x78, true);

  switch (op) {
    case 1:  return x.kwfex_z3e_blend_8888(dst, src, w, h, dStr, ca, aux[0], aux[1]);
    case 2:  return x.kwfex_z3e_blend_32(dst, src, w, h, dStr, sStr, aux[1], aux[2], aux[3], aux[4], aux[5], aux[6], ca, aux[0]);
    case 3:  return x.kwfex_z3e_solid_rects_32(dst, dStr, rects, rcnt, res0, ca);
    case 4:  return x.kwfex_z3e_copy_rect_32(dst, src, w, h, dStr, sStr);
    case 5:  return x.kwfex_z3e_copy_rect_32_memmove(dst, src, w, h, dStr, sStr);
    case 6:  return x.kwfex_z3e_rop_xor_32(dst, src, w, h, dStr, sStr);
    case 7:  return x.kwfex_z3e_stretch_blit_32(dst, dStr, src, sStr, w, h, sw, sh);
    case 8:  return x.kwfex_z3e_gradient_fill_rect_32(dst, dStr, w, h, ca, aux[0], 0);
    case 9:  return x.kwfex_z3e_gradient_fill_rect_32(dst, dStr, w, h, ca, aux[0], 1);
    case 10: return x.kwfex_z3e_text_aa_8_to_32(dst, dStr, src, sStr, w, h, ca);
    case 11: return x.kwfex_z3e_text_lcd_subpixel_32(dst, dStr, src, sStr, w, h, ca, aux[0]);
    case 12: return x.kwfex_z3e_roundrect_fill_32(dst, dStr, w, h, aux[0], aux[1], ca);
    case 13: return x.kwfex_z3e_line_bresenham_32(dst, dStr, w, h, aux[0], aux[1], aux[2], aux[3], ca);
    case 14: return x.kwfex_z3e_ellipse_fill_32(dst, dStr, w, h, ca);
    case 15: return x.kwfex_z3e_blend_565_to_8888_32(dst, dStr, src, sStr, w, h, ca);
    case 16: return x.kwfex_z3e_blit_24bpp_to_32_stretch(dst, dStr, src, sStr, w, h, sw, sh);
    case 17: return x.kwfex_z3e_mask_blt_2src_32(dst, dStr, src, sStr, auxVa, aux[0], mask, mStr, w, h);
    case 18: return x.kwfex_z3e_blit_bilinear_affine_32(dst, dStr, src, sStr, w, h, sw, sh, aux[0], aux[1], aux[2], aux[3], aux[4], aux[5], aux[6]);
    default: throw new Error(`unknown op_id=${op}`);
  }
}

const packRects = (rects) => {
  const b = new Uint8Array(rects.length * 16), dv = new DataView(b.buffer);
  rects.forEach(([l, t, r, bt], i) => {
    dv.setInt32(i * 16, l, true); dv.setInt32(i * 16 + 4, t, true);
    dv.setInt32(i * 16 + 8, r, true); dv.setInt32(i * 16 + 12, bt, true);
  });
  return b;
};

const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
assert.equal(manifest.hooks.length, 18, "manifest v2 must have exactly 18 hooks");
assert.equal(manifest.exportCount, 101, "manifest v2 exportCount must be 101");
assert.equal(manifest.pinnedZ3ArtifactId, 18354806956, "manifest pinnedZ3ArtifactId");

const W = 256, H = 192, STR = W * 4, BYTES = STR * H; /* 196,608 B = 48 pages exact */
const bu = (base, hh, st) => base + BigInt((hh - 1) * st);

const rects = [
  [4, 4, 60, 36],
  [80, 12, 180, 44],
  [12, 96, 124, 152],
  [140, 120, 250, 188],
];

const results = {};
const refHashes = {};
for (const [profile, wasmPath, isMem64] of [["up64", up64Path, true], ["up32", up32Path, false]]) {
  const mod = new WebAssembly.Module(readFileSync(wasmPath));
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  assert.equal(fnImports.length, 13, `${profile} exact 13 C2 imports`);
  const z3eExports = WebAssembly.Module.exports(mod).filter((e) => e.kind === "function" && e.name.startsWith("kwfex_z3e_"));
  assert.equal(z3eExports.length, 101, `${profile} exact 101 kwfex_z3e_* exports`);
  const exportSet = new Set(z3eExports.map((e) => e.name));
  for (const hk of manifest.hooks) {
    assert.ok(exportSet.has(hk.export), `${profile} missing manifest export ${hk.export}`);
  }

  const h = new MockHost(isMem64);
  h.mapContig(DST_VA, BYTES);
  h.mapContig(SRC_VA, BYTES);
  h.mapContig(BG_VA, BYTES);
  h.mapContig(MASK_VA, 32768);
  h.mapContig(AUX_VA, 131072);
  h.mapContig(RECT_VA, 4096);
  h.mapContig(DESC_VA, 4096);

  const dstInit = new Uint8Array(BYTES); fillPattern(dstInit, 0x11223344);
  const srcInit = new Uint8Array(BYTES); fillPattern(srcInit, 0x55aa77cc);
  const bgInit  = new Uint8Array(BYTES); fillPattern(bgInit,  0x336699ee);
  const mInit   = new Uint8Array(32768); fillPattern(mInit,   0xa5a55a5a);
  const auxInit = new Uint8Array(131072); fillPattern(auxInit, 0xdead1234);

  h.writeBytes(DST_VA, dstInit);
  h.writeBytes(SRC_VA, srcInit);
  h.writeBytes(BG_VA, bgInit);
  h.writeBytes(MASK_VA, mInit);
  h.writeBytes(AUX_VA, auxInit);
  h.writeBytes(RECT_VA, packRects(rects));

  const x = new WebAssembly.Instance(mod, h.imports()).exports;
  x.kwfex_inline_reset_stats();
  x.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);

  const descs = [
    { op_id: 1,  flags: FLAG_BU_DST | FLAG_BU_SRC, dst_va: bu(DST_VA, H, STR), src_va: bu(SRC_VA, H, STR), w: 96, h: 64, dst_stride: -STR, src_stride: -STR, color_or_alpha: 180, aux: [1, 0] },
    { op_id: 2,  dst_va: DST_VA + 16n, src_va: SRC_VA, w: 64, h: 48, dst_stride: STR, src_stride: STR, color_or_alpha: 140, aux: [1, 16, 8, 0, 8, 8, 8] },
    { op_id: 3,  flags: FLAG_BU_DST | FLAG_CLIP, dst_va: bu(DST_VA, H, STR), dst_stride: -STR, rects_va: RECT_VA, rect_count: rects.length, reserved0: 0, color_or_alpha: 0x001f2937 },
    { op_id: 4,  flags: FLAG_BU_DST | FLAG_BU_SRC, dst_va: bu(DST_VA, H, STR), src_va: bu(SRC_VA, H, STR), w: 48, h: 32, dst_stride: -STR, src_stride: -STR },
    { op_id: 5,  dst_va: DST_VA + BigInt((16 * W + 12) * 4), src_va: DST_VA + BigInt((8 * W + 4) * 4), w: 80, h: 40, dst_stride: STR, src_stride: STR },
    { op_id: 6,  dst_va: DST_VA + BigInt((40 * W + 40) * 4), src_va: SRC_VA, w: 64, h: 32, dst_stride: STR, src_stride: STR },
    { op_id: 7,  dst_va: DST_VA + BigInt((20 * W + 120) * 4), src_va: SRC_VA, w: 96, h: 64, src_w: 32, src_h: 24, dst_stride: STR, src_stride: 32 * 4 },
    { op_id: 8,  dst_va: DST_VA, dst_stride: STR, w: W, h: 32, color_or_alpha: 0xff0f172a, aux: [0xff2563eb, 0] },
    { op_id: 9,  dst_va: DST_VA + BigInt(32 * STR), dst_stride: STR, w: 80, h: 96, color_or_alpha: 0xff1e293b, aux: [0xff0ea5e9, 1] },
    { op_id: 10, dst_va: DST_VA + BigInt((44 * W + 16) * 4), src_va: MASK_VA, dst_stride: STR, src_stride: 64, w: 64, h: 24, color_or_alpha: 0x00f8fafc },
    { op_id: 11, dst_va: DST_VA + BigInt((72 * W + 16) * 4), src_va: MASK_VA, dst_stride: STR, src_stride: 64 * 4, w: 64, h: 24, color_or_alpha: 0x00e2e8f0, aux: [4] },
    { op_id: 12, dst_va: DST_VA + BigInt((96 * W + 16) * 4), dst_stride: STR, w: 120, h: 64, color_or_alpha: 0xff334155, aux: [10, 10] },
    { op_id: 13, dst_va: DST_VA, dst_stride: STR, w: W, h: H, color_or_alpha: 0xff38bdf8, aux: [4, 4, 251, 187] },
    { op_id: 14, dst_va: DST_VA + BigInt((100 * W + 148) * 4), dst_stride: STR, w: 64, h: 48, color_or_alpha: 0xff22c55e },
    { op_id: 15, dst_va: DST_VA + BigInt((128 * W + 8) * 4), src_va: AUX_VA, dst_stride: STR, src_stride: 64 * 2, w: 64, h: 40, color_or_alpha: 160 },
    { op_id: 16, dst_va: DST_VA + BigInt((110 * W + 88) * 4), src_va: AUX_VA, dst_stride: STR, src_stride: 32 * 3, w: 48, h: 36, src_w: 32, src_h: 24 },
    { op_id: 17, dst_va: DST_VA + BigInt((8 * W + 140) * 4), src_va: SRC_VA, aux_va: BG_VA, mask_va: MASK_VA, dst_stride: STR, src_stride: STR, mask_stride: 8, w: 64, h: 48, aux: [STR] },
    { op_id: 18, dst_va: DST_VA + BigInt((64 * W + 150) * 4), src_va: SRC_VA, dst_stride: STR, src_stride: 32 * 4, w: 64, h: 48, src_w: 32, src_h: 24, aux: [0, 0, 32768, 8192, -8192, 32768, 1] },
  ];
  assert.equal(descs.length, 18, "all 18 hooks must be dispatched");

  const perOpHashes = {};
  for (const d of descs) {
    h.writeBytes(DESC_VA, encodeDescV2(d));
    const rc = dispatchDescV2(h, x, DESC_VA);
    assert.equal(rc, 0, `${profile} hook op_id=${d.op_id} returned ${rc}`);
    perOpHashes[d.op_id] = sha256(h.readBytes(DST_VA, BYTES)).slice(0, 12);
  }
  const finalHash = sha256(h.readBytes(DST_VA, BYTES));
  const misses = Number(x.kwfex_inline_stats(9));
  assert.equal(misses, 0, `${profile} page_slice_misses===0`);
  x.kwfex_inline_unbind_tlb();

  /* Fault-before-write via descriptor dispatch across cow_ro=-5, code_flag=-6, unmapped=-1. */
  const faultOps = [
    { label: "gradient_h", desc: { op_id: 8, dst_va: DST_VA, dst_stride: STR, w: W, h: H, color_or_alpha: 0xff0f172a, aux: [0xff2563eb, 0] } },
    { label: "blend_8888", desc: { op_id: 1, dst_va: DST_VA, src_va: SRC_VA, dst_stride: STR, src_stride: STR, w: W, h: H, color_or_alpha: 160, aux: [1, 0] } },
    { label: "mask_blt_2src", desc: { op_id: 17, dst_va: DST_VA, src_va: SRC_VA, aux_va: BG_VA, mask_va: MASK_VA, dst_stride: STR, src_stride: STR, mask_stride: W >> 3, w: W, h: H, aux: [STR] } },
    { label: "bilinear_affine", desc: { op_id: 18, dst_va: DST_VA, src_va: SRC_VA, dst_stride: STR, src_stride: 64 * 4, w: W, h: H, src_w: 64, src_h: 48, aux: [0, 0, 16384, 4096, -4096, 16384, 1] } },
  ];
  let faultChecks = 0;
  for (const [fname, expRc, mode] of [["cow_ro", -5, "cowRo"], ["code_flag", -6, "codeMarked"], ["unmapped", -1, null]]) {
    const fh = new MockHost(isMem64);
    const lastPage = (DST_VA + BigInt(BYTES - 1)) & ~PAGE_MASK;
    if (mode) {
      fh.mapContig(DST_VA, BYTES, (p) => (p === lastPage ? { [mode]: true } : {}));
    } else {
      fh.mapContig(DST_VA, BYTES);
    }
    fh.mapContig(SRC_VA, BYTES);
    fh.mapContig(BG_VA, BYTES);
    fh.mapContig(MASK_VA, 32768);
    fh.mapContig(DESC_VA, 4096);
    fh.writeBytes(DST_VA, dstInit);
    fh.writeBytes(SRC_VA, srcInit);
    fh.writeBytes(BG_VA, bgInit);
    fh.writeBytes(MASK_VA, mInit);
    const preHash = sha256(fh.readBytes(DST_VA, BYTES));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    for (const fo of faultOps) {
      const desc = mode ? fo.desc : { ...fo.desc, dst_va: UNMAPPED_VA };
      fh.writeBytes(DESC_VA, encodeDescV2(desc));
      assert.equal(dispatchDescV2(fh, fi, DESC_VA), expRc, `${profile} ${fo.label} ${fname}`);
      faultChecks++;
    }
    assert.equal(sha256(fh.readBytes(DST_VA, BYTES)), preHash, `${profile} ${fname} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} ${fname} dummy_writes=0`);
    fi.kwfex_inline_unbind_tlb();
  }

  /* Mid-batch fault isolation via kwfex_z3e_dibdrv_dispatch_batch_v2:
   * stages 0..6 commit onto DST_VA; stage 7 targets faulting FAULT_DST_VA/UNMAPPED_VA ->
   * exact fault code returned, out_done === 7, FAULT_DST_VA bytes_mutated === 0! */
  const FAULT_DST_VA = 0x0000555503400000n;
  const DONE_VA      = 0x0000555503c00000n;
  let midBatchChecks = 0;
  for (const [fname, expRc, mode] of [["cow_ro", -5, "cowRo"], ["code_flag", -6, "codeMarked"], ["unmapped", -1, null]]) {
    const fh = new MockHost(isMem64);
    fh.mapContig(DST_VA, BYTES);
    fh.mapContig(SRC_VA, BYTES);
    fh.mapContig(DESC_VA, 4096);
    fh.mapContig(DONE_VA, 4096);
    const lastPage = (FAULT_DST_VA + BigInt(BYTES - 1)) & ~PAGE_MASK;
    if (mode) fh.mapContig(FAULT_DST_VA, BYTES, (p) => (p === lastPage ? { [mode]: true } : {}));
    fh.writeBytes(DST_VA, dstInit);
    fh.writeBytes(SRC_VA, srcInit);
    if (mode) fh.writeBytes(FAULT_DST_VA, dstInit);
    const faultPreHash = mode ? sha256(fh.readBytes(FAULT_DST_VA, BYTES)) : null;

    const batch = [
      { op_id: 8, dst_va: DST_VA, dst_stride: STR, w: W, h: 16, color_or_alpha: 0xff0f172a, aux: [0xff2563eb, 0] },
      { op_id: 9, dst_va: DST_VA + BigInt(16 * STR), dst_stride: STR, w: 64, h: 32, color_or_alpha: 0xff1e293b, aux: [0xff0ea5e9, 1] },
      { op_id: 12, dst_va: DST_VA + BigInt(48 * STR), dst_stride: STR, w: 64, h: 32, color_or_alpha: 0xff334155, aux: [6, 6] },
      { op_id: 13, dst_va: DST_VA, dst_stride: STR, w: W, h: H, color_or_alpha: 0xff38bdf8, aux: [2, 2, 100, 100] },
      { op_id: 14, dst_va: DST_VA + BigInt((64 * W + 64) * 4), dst_stride: STR, w: 48, h: 32, color_or_alpha: 0xff22c55e },
      { op_id: 6, dst_va: DST_VA + BigInt(100 * STR), src_va: SRC_VA, dst_stride: STR, src_stride: STR, w: 64, h: 24 },
      { op_id: 4, dst_va: DST_VA + BigInt(130 * STR), src_va: SRC_VA, dst_stride: STR, src_stride: STR, w: 64, h: 24 },
      { op_id: 8, dst_va: mode ? FAULT_DST_VA : UNMAPPED_VA, dst_stride: STR, w: W, h: H, color_or_alpha: 0xffef4444, aux: [0xff000000, 0] },
      { op_id: 14, dst_va: DST_VA, dst_stride: STR, w: 32, h: 32, color_or_alpha: 0xffffffff },
      { op_id: 14, dst_va: DST_VA, dst_stride: STR, w: 16, h: 16, color_or_alpha: 0xff000000 },
    ];
    const packed = new Uint8Array(batch.length * DESC_BYTES);
    batch.forEach((d, idx) => packed.set(encodeDescV2(d), idx * DESC_BYTES));
    fh.writeBytes(DESC_VA, packed);
    fh.writeBytes(DONE_VA, new Uint8Array([0xef, 0xbe, 0xad, 0xde]));
    const fi = new WebAssembly.Instance(mod, fh.imports()).exports;
    fi.kwfex_inline_reset_stats();
    fi.kwfex_inline_bind_tlb(fh.tlbRBase, fh.tlbWBase, 1);
    const brc = fi.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA, batch.length, DONE_VA);
    const db = fh.readBytes(DONE_VA, 4);
    const gotDone = new DataView(db.buffer, db.byteOffset, 4).getUint32(0, true);
    const dstChanged = sha256(fh.readBytes(DST_VA, BYTES)) !== sha256(dstInit);
    const faultMutated = mode ? (sha256(fh.readBytes(FAULT_DST_VA, BYTES)) !== faultPreHash) : false;
    assert.equal(brc, expRc, `${profile} mid-batch ${fname} brc=${brc} gotDone=0x${gotDone.toString(16)} dstChanged=${dstChanged} faultMutated=${faultMutated}`);
    if (gotDone !== 7) {
      const indRcs = batch.slice(0, 8).map((_, k) => fi.kwfex_z3e_dibdrv_dispatch_batch_v2(DESC_VA + BigInt(k * DESC_BYTES), 1, 0n));
      assert.fail(`${profile} mid-batch ${fname} done===7 got=${gotDone} (0x${gotDone.toString(16)}) dstChanged=${dstChanged} faultMutated=${faultMutated} indRcs=[${indRcs}] lastStatus=${fh.lastStatus} storeCalls=${fh.storeCalls}`);
    }
    if (mode) assert.equal(sha256(fh.readBytes(FAULT_DST_VA, BYTES)), faultPreHash, `${profile} mid-batch ${fname} bytes_mutated=0`);
    assert.equal(fh.storeCalls, 0, `${profile} mid-batch ${fname} dummy_writes=0`);
    assert.ok(dstChanged, `${profile} mid-batch ${fname} stages 0..6 committed`);
    fi.kwfex_inline_unbind_tlb();
    midBatchChecks++;
  }

  refHashes[profile] = finalHash;
  results[profile] = {
    hooksDispatched: descs.length,
    faultChecks,
    midBatchChecks,
    exportCount: z3eExports.length,
    imports: 13,
    finalSha256: finalHash,
    perOpHashes,
    pageSliceMisses: misses,
    bytesMutatedOnFault: 0,
    dummyWrites: 0,
  };
}

assert.equal(refHashes.up64, refHashes.up32, "UP64 and UP32 18-hook descriptor frame SHA-256 must match bit-exact");

const report = {
  schema: "kwfex.h3-wine-real-app-gdi-abi.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18354806956,
  abiHeader: "kwfex_wine_dibdrv_z3e_abi.h",
  descriptorBytes: DESC_BYTES,
  hooksVerified: 18,
  results,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_WINE_REAL_APP_GDI_ABI=PASS hooks=18 up64_eq_up32=1 sha256=${refHashes.up64.slice(0, 12)} fault_checks=${results.up64.faultChecks} mid_batch_checks=${results.up64.midBatchChecks} misses=0 bytes_mutated=0 exports=101`);

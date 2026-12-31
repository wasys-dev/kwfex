#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_WIDENING_IMDCT_BVH_DEFLATE_LTO_CHECK:
 *   1. Contract test for kwfex_backing_raw::{load_v8x8_u, load_v16x4_u, load_v32x2_u}
 *      (v128.load8x8_u 0xfd 2, v128.load16x4_u 0xfd 4, v128.load32x2_u 0xfd 6):
 *        Exact widening semantics, Mode C safe trap, negative rejections,
 *        WAT check across up64, up64_shared, up32, up32_shared, imports=12.
 *   2. Real widening 8bpp alpha + 16bpp RGB565 unpack consumer
 *      (portable_widening_alpha_rgb565_guestva): exact parity, hits <= 3,
 *      COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. 256-point f32x4 IMDCT audio synthesis (portable_imdct256_v128_guestva):
 *      err < 1e-5 vs JS reference, hits <= 3, COW_RO=-5 / code_flag=-6.
 *   4. 3D AABB BVH ray-vs-scene traversal (portable_bvh_ray_intersect_guestva):
 *      exact nearest-hit tri_id & t parity vs JS reference, hits <= 3.
 *   5. RFC 1951 LZ77 + Fixed-Huffman Deflate >= 64 KiB
 *      (portable_deflate_fixed_compress_guestva, reused):
 *      verified by node:zlib.inflateRawSync bit-exact round-trip + COW/code!
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { inflateRawSync } from "node:zlib";
import {
  BACKING_RAW_MODULE,
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
  VAL_V128,
  emitGuestVAVariants,
  encSection,
  encS32,
  encStr,
  encU32,
  encU64,
  encVec,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const outDir = opt("--out-dir");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_widening_imdct_bvh_deflate_lto.mjs --input <portable_group_e_consumer.wasm> [--out-dir <dir>] [--report <json>]");
  process.exit(2);
}

const rawConsumer = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

function buildWideningRaw({ badSig = false } = {}) {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[badSig ? VAL_I64 : VAL_V128]])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([])],
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_read"), 0x00, 0],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v8x8_u"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v16x4_u"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v32x2_u"), 0x00, 1],
  ];
  const funcs = [encU32(2), encU32(3)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("widen_read_to_priv"), 0x00, 4],
    [...encStr("widen_direct_trap"), 0x00, 5],
  ];
  const bodies = [
    /* widen_read_to_priv(page_va, off, priv_dst, mode: 0=8x8,1=16x4,2=32x2) -> 0 ok, 1 miss */
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, 0x80, 0x20, 0x41, ...encS32(64), 0x10, 0,
      0x41, 0x80, 0x20, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 4,
      0x20, 3, 0x45, 0x04, 0x40, /* mode == 0 */
        0x20, 2, 0x20, 4, 0x20, 1, 0xad, 0x7c, 0x10, 1, 0xfd, 0x0b, 0x00, 0x00, 0x41, 0x00, 0x0f,
      0x0b,
      0x20, 3, 0x41, 0x01, 0x46, 0x04, 0x40, /* mode == 1 */
        0x20, 2, 0x20, 4, 0x20, 1, 0xad, 0x7c, 0x10, 2, 0xfd, 0x0b, 0x00, 0x00, 0x41, 0x00, 0x0f,
      0x0b,
      0x20, 2, 0x20, 4, 0x20, 1, 0xad, 0x7c, 0x10, 3, 0xfd, 0x0b, 0x00, 0x00,
      0x41, 0x00, 0x0b,
    ]),
    /* widen_direct_trap(off) -> () */
    encBody([], [0x20, 0, 0x10, 1, 0x1a, 0x0b]),
  ];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec(bodies)),
  ]);
}

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 128n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 128, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.mem = new WebAssembly.Memory(opts);
    this.tlbR = 64n;
    this.tlbW = this.tlbR + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbW + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.lastSt = 0;
    this.loadU8Calls = 0;
    this.stores = 0;
    const dv = new DataView(this.mem.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbR) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbW) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.mem.buffer); }
  dv() { return new DataView(this.mem.buffer); }
  mapRange(va, len, { lastPageFault = null, fillByte = 0 } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const dv = this.dv();
    const b = this.bytes();
    const startOff = this.nextFrame;
    this.nextFrame += BigInt(nPages * 4096);
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const off = startOff + BigInt(i * 4096);
      const isLast = i === nPages - 1;
      const cowRo = isLast && lastPageFault === "cow";
      const codeMarked = isLast && lastPageFault === "code";
      const fill = isLast && lastPageFault === "cow" ? 0x33 : (isLast && lastPageFault === "code" ? 0x44 : fillByte);
      b.fill(fill, Number(off), Number(off) + 4096);
      this.pages.set(pva, { off, write: !cowRo, cowRo, codeMarked });
      const vpn = pva >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - pva) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbR) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
      if (!cowRo) {
        dv.setBigUint64(Number(this.tlbW) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
      }
    }
  }
  writeBytes(va, data) {
    const b = this.bytes();
    for (let i = 0; i < data.length; i++) {
      const pva = (va + BigInt(i)) & ~PAGE_MASK;
      const p = this.pages.get(pva);
      assert.ok(p, `writeBytes unmapped ${pva.toString(16)}`);
      b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)] = data[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    const b = this.bytes();
    for (let i = 0; i < len; i++) {
      const pva = (va + BigInt(i)) & ~PAGE_MASK;
      const p = this.pages.get(pva);
      assert.ok(p, `readBytes unmapped ${pva.toString(16)}`);
      out[i] = b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)];
    }
    return out;
  }
  imports() {
    const fail = (name) => () => { throw new Error(`unexpected slow import ${name}`); };
    return {
      kwfex_guestva_backing: { mem: this.mem },
      kwfex_guestva: {
        load_u8: (va) => {
          this.loadU8Calls++;
          const p = this.pages.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
          if (!p) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(p.off) + Number(BigInt.asUintN(64, BigInt(va)) & PAGE_MASK)];
        },
        load_u16: fail("load_u16"), load_u32: fail("load_u32"), load_u64: fail("load_u64"),
        store_u8: () => { this.stores++; throw new Error("unexpected slow store_u8"); },
        store_u16: fail("store_u16"), store_u32: fail("store_u32"), store_u64: fail("store_u64"),
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbR,
        tlb_w_base: () => this.tlbW,
        tlb_valid: () => 1,
      },
    };
  }
}

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
if (outDir) mkdirSync(outDir, { recursive: true });

/* 1. Negative emitter rejections */
const synW = buildWideningRaw();
assert.throws(
  () => emitGuestVAVariants(synW, { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: false }),
  (e) => e && e.code === "REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE",
);
checks++;
assert.throws(
  () => emitGuestVAVariants(buildWideningRaw({ badSig: true }), { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: true }),
  (e) => e && e.code === "REJECT_BAD_BACKING_RAW_SIG",
);
checks++;

/* 2. Mode C trap verification */
{
  const { c } = emitGuestVAVariants(synW, {
    tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, emitPageSliceHelpers: true,
  });
  ok(c.report.verification.ok === true, "widening mode_c verifier ok");
  if (outDir) writeFileSync(join(outDir, "backing_widen_mode_c.wasm"), c.wasm);
  const h = new MockHost(true, false, null);
  const ex = new WebAssembly.Instance(new WebAssembly.Module(c.wasm), h.imports()).exports;
  h.mapRange(0x80_0100_0000n, 4096);
  ok(ex.widen_read_to_priv(0x80_0100_0000n, 0, 2048, 0) === 1, "widening mode_c safe miss=1");
  assert.throws(() => ex.widen_direct_trap(0n), WebAssembly.RuntimeError); checks++;
}

/* 3. Reference datasets */
/* 3a. Widening alpha + RGB565 (4096 px -> 16384 B!) */
const WN = 4096;
const wRgb = new Uint16Array(WN);
const wAlp = new Uint8Array(WN);
const expW = new Uint32Array(WN);
{
  let s = 0x55aa1234 >>> 0;
  for (let i = 0; i < WN; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const c = (s >>> 16) & 0xffff;
    const a = (s >>> 8) & 0xff;
    wRgb[i] = c; wAlp[i] = a;
    const r5 = (c >>> 11) & 31, g6 = (c >>> 5) & 63, b5 = c & 31;
    expW[i] = (((r5 << 3) | (r5 >>> 2)) | (((g6 << 2) | (g6 >>> 4)) << 8) | (((b5 << 3) | (b5 >>> 2)) << 16) | (a << 24)) >>> 0;
  }
}
const expWSha = sha256Hex(new Uint8Array(expW.buffer));

/* 3b. 256-point IMDCT */
const imSpec = new Float32Array(128);
const imCos = new Float32Array(1024);
for (let i = 0; i < 1024; i++) imCos[i] = Math.cos(2 * Math.PI * i / 1024.0);
for (let k = 0; k < 128; k++) imSpec[k] = Math.sin(k * 0.37) * 0.5;
const expIm = new Float32Array(256);
for (let n = 0; n < 256; n++) {
  let acc = 0;
  const mn = 2 * n + 129;
  for (let k = 0; k < 128; k++) acc += imSpec[k] * imCos[(mn * (2 * k + 1)) & 1023];
  expIm[n] = acc;
}

/* 3c. 3D AABB BVH (7 nodes: root -> 2 internal -> 4 leaves) */
const bvhNodes = new ArrayBuffer(7 * 32);
const bvhDv = new DataView(bvhNodes);
function setNode(idx, bmin, bmax, leftOrTri, right) {
  const o = idx * 32;
  bvhDv.setFloat32(o + 0, bmin[0], true);
  bvhDv.setFloat32(o + 4, bmin[1], true);
  bvhDv.setFloat32(o + 8, bmin[2], true);
  bvhDv.setInt32(o + 12, leftOrTri, true);
  bvhDv.setFloat32(o + 16, bmax[0], true);
  bvhDv.setFloat32(o + 20, bmax[1], true);
  bvhDv.setFloat32(o + 24, bmax[2], true);
  bvhDv.setInt32(o + 28, right, true);
}
setNode(0, [-10, -10, 0], [10, 10, 50], 1, 2);
setNode(1, [-10, -10, 0], [0, 10, 50], 3, 4);
setNode(2, [0, -10, 0], [10, 10, 50], 5, 6);
setNode(3, [-5, -5, 10], [-1, 5, 15], ~101, 0);
setNode(4, [-4, -4, 4], [-0.5, 4, 8], ~202, 0);
setNode(5, [1, -3, 20], [5, 3, 25], ~303, 0);
setNode(6, [2, -2, 6], [6, 2, 9], ~404, 0);
const rayHit = new Float32Array([-2, 0, 0, 0, 0, 1]); /* hits leaf 4 (tri 202) at t=4.0 before leaf 3 (t=10.0) */
const rayMiss = new Float32Array([0, 20, 0, 0, 0, 1]); /* misses all */

/* 3d. Deflate 64 KiB payload */
const defSrc = new Uint8Array(65536);
for (let i = 0; i < 65536; i++) defSrc[i] = (i % 128 < 96) ? (0x41 + (i % 16)) : ((i * 73) & 0xff);
const expDefSha = sha256Hex(defSrc);

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  /* 4a. Widening synthetic contract */
  {
    const { d } = emitGuestVAVariants(synW, {
      tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true,
    });
    ok(d.report.verification.ok === true, `${label} widen verifier ok`);
    if (outDir) writeFileSync(join(outDir, `backing_widen_mode_d_${label}.wasm`), d.wasm);
    const mod = new WebAssembly.Module(d.wasm);
    ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
      `${label} widen exact 12 imports`);
    const h = new MockHost(isMem64, shared, maxPages);
    const ex = new WebAssembly.Instance(mod, h.imports()).exports;
    const priv = new Uint8Array(ex.memory.buffer);
    const pdv = new DataView(ex.memory.buffer);
    const VA = 0x80_0100_0000n;
    const pat = Uint8Array.from([0x80, 0xff, 0x01, 0x7f, 0xfe, 0x55, 0xaa, 0x99]);
    h.mapRange(VA, 4096);
    h.writeBytes(VA + 3n, pat); /* unaligned +3! */
    /* mode 0: 8x8_u */
    ok(ex.widen_read_to_priv(VA, 3, 2048, 0) === 0, `${label} v128.load8x8_u ok`);
    for (let k = 0; k < 8; k++) ok(pdv.getUint16(2048 + k * 2, true) === pat[k], `${label} 8x8_u lane ${k}`);
    /* mode 1: 16x4_u */
    const patDv = new DataView(pat.buffer);
    ok(ex.widen_read_to_priv(VA, 3, 2048, 1) === 0, `${label} v128.load16x4_u ok`);
    for (let k = 0; k < 4; k++) ok(pdv.getUint32(2048 + k * 4, true) === patDv.getUint16(k * 2, true), `${label} 16x4_u lane ${k}`);
    /* mode 2: 32x2_u */
    ok(ex.widen_read_to_priv(VA, 3, 2048, 2) === 0, `${label} v128.load32x2_u ok`);
    for (let k = 0; k < 2; k++) ok(pdv.getBigUint64(2048 + k * 8, true) === BigInt(patDv.getUint32(k * 4, true)), `${label} 32x2_u lane ${k}`);
    ok(h.loadU8Calls === 0 && h.stores === 0, `${label} widen warm zero slow calls`);
  }

  /* 4b. Real consumer suite */
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} consumer exact 12 imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const privDv = new DataView(ex.memory.buffer);

  const VA_WD_DST = 0x80_0100_0000n;
  const VA_WD_RGB = 0x80_0110_0000n;
  const VA_WD_ALP = 0x80_0120_0000n;
  const VA_IM_DST = 0x80_0130_0000n;
  const VA_IM_SPC = 0x80_0140_0000n;
  const VA_IM_COS = 0x80_0150_0000n;
  const VA_BVH_N  = 0x80_0160_0000n;
  const VA_BVH_R  = 0x80_0170_0000n;
  const VA_BVH_O  = 0x80_0180_0000n;
  const VA_DEF_S  = 0x80_0190_0000n;
  const VA_DEF_D  = 0x80_01a0_0000n;
  const VA_COW    = 0x80_01b0_0000n;
  const VA_CODE   = 0x80_01c0_0000n;

  h.mapRange(VA_WD_DST, WN * 4);
  h.mapRange(VA_WD_RGB, WN * 2); h.writeBytes(VA_WD_RGB, new Uint8Array(wRgb.buffer));
  h.mapRange(VA_WD_ALP, WN); h.writeBytes(VA_WD_ALP, wAlp);
  h.mapRange(VA_IM_DST, 4096);
  h.mapRange(VA_IM_SPC, 4096); h.writeBytes(VA_IM_SPC, new Uint8Array(imSpec.buffer));
  h.mapRange(VA_IM_COS, 4096); h.writeBytes(VA_IM_COS, new Uint8Array(imCos.buffer));
  h.mapRange(VA_BVH_N, 4096); h.writeBytes(VA_BVH_N, new Uint8Array(bvhNodes));
  h.mapRange(VA_BVH_R, 4096);
  h.mapRange(VA_BVH_O, 4096);
  h.mapRange(VA_DEF_S, 65536); h.writeBytes(VA_DEF_S, defSrc);
  h.mapRange(VA_DEF_D, 131072);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* Widening alpha + RGB565 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_widening_alpha_rgb565_guestva(VA_WD_DST, VA_WD_RGB, VA_WD_ALP, WN) === 0 &&
     sha256Hex(h.readBytes(VA_WD_DST, WN * 4)) === expWSha,
    `${label} widening alpha+RGB565 exact`);
  const wdHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(wdHits <= 3 && h.loadU8Calls === 0, `${label} widening hits=${wdHits} <= 3`);
  ok(ex.portable_widening_alpha_rgb565_guestva(VA_COW, VA_WD_RGB, VA_WD_ALP, WN) === -5 &&
     ex.portable_widening_alpha_rgb565_guestva(VA_CODE, VA_WD_RGB, VA_WD_ALP, WN) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} widening COW_RO=-5 code_flag=-6 zero mutation`);

  /* 256-pt IMDCT */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_imdct256_v128_guestva(VA_IM_DST, VA_IM_SPC, VA_IM_COS) === 0, `${label} IMDCT-256 ok`);
  const imHits = Number(ex.kwfex_inline_stats(PS_H));
  const gotIm = new Float32Array(h.readBytes(VA_IM_DST, 1024).buffer);
  let imErr = 0;
  for (let i = 0; i < 256; i++) { const e = Math.abs(gotIm[i] - expIm[i]); if (e > imErr) imErr = e; }
  ok(imErr < 1e-5 && imHits <= 3 && h.loadU8Calls === 0, `${label} IMDCT-256 err=${imErr.toExponential(2)} hits=${imHits} <= 3`);
  ok(ex.portable_imdct256_v128_guestva(VA_COW + 12288n, VA_IM_SPC, VA_IM_COS) === -5 &&
     ex.portable_imdct256_v128_guestva(VA_CODE + 12288n, VA_IM_SPC, VA_IM_COS) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} IMDCT-256 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3D AABB BVH */
  h.loadU8Calls = 0;
  h.writeBytes(VA_BVH_R, new Uint8Array(rayHit.buffer));
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bvh_ray_intersect_guestva(VA_BVH_O, VA_BVH_N, 7, VA_BVH_R) === 0, `${label} BVH hit ok`);
  const bvhHits = Number(ex.kwfex_inline_stats(PS_H));
  const hitDv = new DataView(h.readBytes(VA_BVH_O, 8).buffer);
  ok(hitDv.getInt32(0, true) === 202 && Math.abs(hitDv.getFloat32(4, true) - 4.0) < 1e-6 && bvhHits <= 3,
    `${label} BVH hit id=202 t=4.0 hits=${bvhHits} <= 3`);
  h.writeBytes(VA_BVH_R, new Uint8Array(rayMiss.buffer));
  ok(ex.portable_bvh_ray_intersect_guestva(VA_BVH_O, VA_BVH_N, 7, VA_BVH_R) === 0 &&
     new DataView(h.readBytes(VA_BVH_O, 8).buffer).getInt32(0, true) === -1,
    `${label} BVH miss id=-1`);

  /* RFC 1951 LZ77 + Fixed-Huffman Deflate 64 KiB -> node:zlib.inflateRawSync */
  h.loadU8Calls = 0;
  const OUT_PTR = 1024;
  privDv.setInt32(OUT_PTR, 0, true);
  ok(ex.portable_deflate_fixed_compress_guestva(VA_DEF_D, 131072, VA_DEF_S, 65536, OUT_PTR) === 0,
    `${label} deflate 64KiB ok`);
  const defLen = privDv.getInt32(OUT_PTR, true);
  const inflated = inflateRawSync(h.readBytes(VA_DEF_D, defLen));
  ok(defLen > 0 && defLen < 65536 && sha256Hex(inflated) === expDefSha && h.loadU8Calls === 0,
    `${label} deflate 64KiB -> ${defLen}B inflateRawSync EXACT`);
  ok(ex.portable_deflate_fixed_compress_guestva(VA_COW, 16384, VA_DEF_S, 4096, OUT_PTR) === -5 &&
     ex.portable_deflate_fixed_compress_guestva(VA_CODE, 16384, VA_DEF_S, 4096, OUT_PTR) === -6 &&
     h.stores === 0 && isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} deflate COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, wdHits, imHits, imErr, bvhHits, defLen };
}

const report = {
  schema: "kwfex-z3-widening-imdct-bvh-deflate-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_WIDENING_IMDCT_BVH_DEFLATE_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared widen(v8x8_u,v16x4_u,v32x2_u,hits=${summary.up64.wdHits}) imdct256(err=${summary.up64.imErr.toExponential(2)},hits=${summary.up64.imHits}) bvh(id=202,t=4.0,hits=${summary.up64.bvhHits}) deflate64k(${summary.up64.defLen}B=EXACT) imports=12`);

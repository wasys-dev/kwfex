#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_BULK_BACKING_SHA3_BILINEAR_LTO_CHECK:
 *   1. Contract test for kwfex_backing_raw::{copy, fill} -> Wasm 0xfc 10
 *      (memory.copy backing backing) & 0xfc 11 (memory.fill backing):
 *        - Negative rejections (REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE,
 *          REJECT_BAD_BACKING_RAW_SIG for both copy & fill).
 *        - Mode C safe trap (unreachable) + page_slice miss=1.
 *        - Local private mem (backingMemIdx=0) across up64, up64_shared,
 *          up32, up32_shared AND imported private mem (backingMemIdx=1) across
 *          up64, up32 (verifying memory.copy 1 1 & memory.fill 1!).
 *        - Exact imports=12, warm loadU8Calls=0, stores=0.
 *   2. Real C11 LTO suite on portable_group_e_consumer.wasm (all 4 variants):
 *        - portable_bulk_backing_ops_guestva (64 KiB contiguous & 100%
 *          fragmented/reversed PFNs): memset, memcpy, overlapping forward &
 *          backward memmove, COW_RO=-5 / code_flag=-6 zero mutation.
 *        - portable_sha3_256_guestva: empty, 135/136/137 B rate boundary,
 *          64 KiB contiguous (hits <= 2) & fragmented, bit-exact vs
 *          node:crypto.createHash('sha3-256'), COW_RO=-5 / code_flag=-6.
 *        - portable_bilinear_rgba_v128_guestva: 256x256 -> 160x120 fixed-point
 *          v128 i16x8 Q8 bilinear resize (hits <= 6), 1x1 edge case, bit-exact
 *          vs JS reference, COW_RO=-5 / code_flag=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  BACKING_RAW_MODULE,
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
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
  console.error("usage: test_bulk_backing_sha3_bilinear_lto.mjs --input <portable_group_e_consumer.wasm> [--out-dir <dir>] [--report <json>]");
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
const sha3_256Hex = (buf) => createHash("sha3-256").update(buf).digest("hex");

function readU32LEB(bytes, pos) {
  let val = 0, shift = 0, b;
  do { b = bytes[pos++]; val |= (b & 0x7f) << shift; shift += 7; } while (b & 0x80);
  return [val >>> 0, pos];
}

function codeSectionHasSeq(wasm, seq) {
  let p = 8;
  while (p < wasm.length) {
    const id = wasm[p++];
    const [sz, next] = readU32LEB(wasm, p);
    p = next;
    if (id === 10) {
      const end = p + sz;
      for (let i = p; i + seq.length <= end; i++) {
        let match = true;
        for (let k = 0; k < seq.length; k++) if (wasm[i + k] !== seq[k]) { match = false; break; }
        if (match) return true;
      }
      return false;
    }
    p += sz;
  }
  return false;
}

function buildBulkCopyFillRaw({ badCopySig = false, badFillSig = false, importedPrivate = false } = {}) {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    /* 0: page_slice_write_span(i64, i32, i32) -> i32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    /* 1: page_slice_copy_overlap_span(i64, i64, i32, i32) -> i32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    /* 2: copy(i64, i64, i32) -> () */
    [TYPE_FUNC, ...encVec([[VAL_I64], [badCopySig ? VAL_I32 : VAL_I64], [VAL_I32]]), ...encVec([])],
    /* 3: fill(i64, i32, i32) -> () */
    [TYPE_FUNC, ...encVec([[VAL_I64], [badFillSig ? VAL_I64 : VAL_I32], [VAL_I32]]), ...encVec([])],
    /* 4: test_fill(i64, i32, i32) -> i32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    /* 5: test_copy(i64, i64, i32) -> i32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])],
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    ...(importedPrivate ? [[...encStr("env"), ...encStr("priv_mem"), 0x02, 0x00, ...encU32(1)]] : []),
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_write_span"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_copy_overlap_span"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("copy"), 0x00, 2],
    [...encStr(BACKING_RAW_MODULE), ...encStr("fill"), 0x00, 3],
  ];
  const funcs = [encU32(4), encU32(5), encU32(3), encU32(2)];
  const mems = importedPrivate ? [] : [[0x00, ...encU32(2)]];
  const exports = [
    ...(importedPrivate ? [] : [[...encStr("memory"), 0x02, 0]]),
    [...encStr("test_fill"), 0x00, 4],
    [...encStr("test_copy"), 0x00, 5],
    [...encStr("trap_fill"), 0x00, 6],
    [...encStr("trap_copy"), 0x00, 7],
  ];
  const bodies = [
    /* 4: test_fill(dst_va, byte_val, len) -> status */
    encBody([], [
      0x20, 0, 0x20, 2, 0x41, ...encS32(64), 0x10, 0,
      0x20, 2, 0x47, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00,
      0x20, 1, 0x20, 2, 0x10, 3,
      0x41, 0x00, 0x0b,
    ]),
    /* 5: test_copy(dst_va, src_va, len) -> status */
    encBody([], [
      0x20, 0, 0x20, 1, 0x20, 2, 0x41, ...encS32(64), 0x10, 1,
      0x20, 2, 0x47, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00,
      0x41, ...encS32(72), 0x29, 0x03, 0x00,
      0x20, 2, 0x10, 2,
      0x41, 0x00, 0x0b,
    ]),
    /* 6: trap_fill */
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x10, 3, 0x0b]),
    /* 7: trap_copy */
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0x10, 2, 0x0b]),
  ];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...(mems.length ? encSection(5, encVec(mems)) : []),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec(bodies)),
  ]);
}

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 256n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 256, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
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
  mapRange(va, len, { lastPageFault = null, fillByte = 0, fragmented = false } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const dv = this.dv();
    const b = this.bytes();
    const startOff = this.nextFrame;
    const stride = fragmented ? 2 : 1;
    this.nextFrame += BigInt(nPages * stride * 4096);
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const physIdx = fragmented ? ((nPages - 1 - i) * stride) : i;
      const off = startOff + BigInt(physIdx * 4096);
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
  imports(extraEnv = null) {
    const fail = (name) => () => { throw new Error(`unexpected slow import ${name}`); };
    return {
      ...(extraEnv ? { env: extraEnv } : { kwfex_guestva_backing: { mem: this.mem } }),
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

/* 1. Negative rejections + Mode C */
const synCF = buildBulkCopyFillRaw();
const synCFPrivImp = buildBulkCopyFillRaw({ importedPrivate: true });
assert.throws(
  () => emitGuestVAVariants(synCF, { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: false }),
  (e) => e && e.code === "REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE",
);
checks++;
assert.throws(
  () => emitGuestVAVariants(buildBulkCopyFillRaw({ badCopySig: true }), { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: true }),
  (e) => e && e.code === "REJECT_BAD_BACKING_RAW_SIG",
);
checks++;
assert.throws(
  () => emitGuestVAVariants(buildBulkCopyFillRaw({ badFillSig: true }), { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: true }),
  (e) => e && e.code === "REJECT_BAD_BACKING_RAW_SIG",
);
checks++;
{
  const { c } = emitGuestVAVariants(synCF, {
    tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, emitPageSliceHelpers: true,
  });
  ok(c.report.verification.ok === true, "bulk_cf mode_c verifier ok");
  if (outDir) writeFileSync(join(outDir, "backing_bulk_cf_mode_c.wasm"), c.wasm);
  const h = new MockHost(true, false, null);
  const ex = new WebAssembly.Instance(new WebAssembly.Module(c.wasm), h.imports()).exports;
  h.mapRange(0x80_0100_0000n, 4096);
  ok(ex.test_fill(0x80_0100_0000n, 0xaa, 64) === 1, "bulk_cf mode_c fill miss=1");
  ok(ex.test_copy(0x80_0100_0000n, 0x80_0100_0000n, 64) === 1, "bulk_cf mode_c copy miss=1");
  assert.throws(() => ex.trap_fill(0n, 0xaa, 16), WebAssembly.RuntimeError); checks++;
  assert.throws(() => ex.trap_copy(0n, 0n, 16), WebAssembly.RuntimeError); checks++;
}

/* 2. Reference datasets */
const BULK_LEN = 65536;
const bulkSrc = new Uint8Array(BULK_LEN);
{
  let s = 0x51a72027 >>> 0;
  for (let i = 0; i < BULK_LEN; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    bulkSrc[i] = (s >>> 24) & 0xff;
  }
}
const bulkSrcSha = sha256Hex(bulkSrc);
const bulkFillSha = sha256Hex(new Uint8Array(BULK_LEN).fill(0xa7));

const sha3EmptyExp = sha3_256Hex(new Uint8Array(0));
const sha3_135Exp = sha3_256Hex(bulkSrc.subarray(0, 135));
const sha3_136Exp = sha3_256Hex(bulkSrc.subarray(0, 136));
const sha3_137Exp = sha3_256Hex(bulkSrc.subarray(0, 137));
const sha3_64kExp = sha3_256Hex(bulkSrc);
const hexOf = (u8) => Buffer.from(u8).toString("hex");

/* Bilinear 256x256 -> 160x120 reference (exact Q8 integer formula) */
function refBilinear(src, srcW, srcH, dstW, dstH) {
  const dst = new Uint8Array(dstW * dstH * 4);
  const stepX = (srcW > 1 && dstW > 1) ? Math.floor(((srcW - 1) << 8) / (dstW - 1)) : 0;
  const stepY = (srcH > 1 && dstH > 1) ? Math.floor(((srcH - 1) << 8) / (dstH - 1)) : 0;
  for (let dy = 0; dy < dstH; dy++) {
    const syq = dy * stepY;
    let y0 = syq >> 8;
    let y1 = y0 + 1;
    let fy = syq & 255;
    if (y0 >= srcH - 1) { y0 = srcH - 1; y1 = y0; fy = 0; }
    const ify = 256 - fy;
    for (let dx = 0; dx < dstW; dx++) {
      const sxq = dx * stepX;
      let x0 = sxq >> 8;
      let x1 = x0 + 1;
      let fx = sxq & 255;
      if (x0 >= srcW - 1) { x0 = srcW - 1; x1 = x0; fx = 0; }
      const ifx = 256 - fx;
      for (let c = 0; c < 4; c++) {
        const p00 = src[(y0 * srcW + x0) * 4 + c];
        const p01 = src[(y0 * srcW + x1) * 4 + c];
        const p10 = src[(y1 * srcW + x0) * 4 + c];
        const p11 = src[(y1 * srcW + x1) * 4 + c];
        const top = (p00 * ifx + p01 * fx + 128) >> 8;
        const bot = (p10 * ifx + p11 * fx + 128) >> 8;
        dst[(dy * dstW + dx) * 4 + c] = (top * ify + bot * fy + 128) >> 8;
      }
    }
  }
  return dst;
}
const SRC_W = 256, SRC_H = 256, DST_W = 160, DST_H = 120;
const imgSrc = new Uint8Array(SRC_W * SRC_H * 4);
{
  let s = 0x20270101 >>> 0;
  for (let i = 0; i < imgSrc.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    imgSrc[i] = (s >>> 24) & 0xff;
  }
}
const imgExp = refBilinear(imgSrc, SRC_W, SRC_H, DST_W, DST_H);
const imgExpSha = sha256Hex(imgExp);

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 256, backing_max_pages: 512 }, true, true, 512],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 256, backing_max_pages: 512 }, false, true, 512],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  /* 3a. Synthetic kwfex_backing_raw::{copy, fill} (local priv -> backingMemIdx=0) */
  {
    const { d } = emitGuestVAVariants(synCF, {
      tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
    });
    ok(d.report.verification.ok === true, `${label} bulk_cf verifier ok`);
    ok(d.report.backingMemIdx === 0, `${label} bulk_cf backingMemIdx=0`);
    ok(codeSectionHasSeq(d.wasm, [0xfc, 0x0a, 0x00, 0x00]), `${label} binary has memory.copy 0 0`);
    ok(codeSectionHasSeq(d.wasm, [0xfc, 0x0b, 0x00]), `${label} binary has memory.fill 0`);
    if (outDir) writeFileSync(join(outDir, `backing_bulk_cf_mode_d_${label}.wasm`), d.wasm);
    const mod = new WebAssembly.Module(d.wasm);
    ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
      `${label} bulk_cf exact 12 imports`);
    const h = new MockHost(isMem64, shared, maxPages);
    const ex = new WebAssembly.Instance(mod, h.imports()).exports;
    const VA = 0x80_0100_0000n;
    h.mapRange(VA, 16384);
    ok(ex.test_fill(VA, 0x5c, 4096) === 0, `${label} syn fill ok`);
    const f0 = h.readBytes(VA, 4096);
    ok(f0.every((b) => b === 0x5c), `${label} syn fill exact`);
    const pat = bulkSrc.subarray(0, 4096);
    h.writeBytes(VA, pat);
    ok(ex.test_copy(VA + 13n, VA, 4096) === 0, `${label} syn overlapping backward copy ok`);
    ok(sha256Hex(h.readBytes(VA + 13n, 4096)) === sha256Hex(pat), `${label} syn backward overlap exact`);
    h.writeBytes(VA + 13n, pat);
    ok(ex.test_copy(VA, VA + 13n, 4096) === 0, `${label} syn overlapping forward copy ok`);
    ok(sha256Hex(h.readBytes(VA, 4096)) === sha256Hex(pat), `${label} syn forward overlap exact`);
    ok(h.loadU8Calls === 0 && h.stores === 0, `${label} syn bulk_cf zero slow calls`);
  }

  /* 3b. Imported private memory variant (backingMemIdx=1 -> memory.copy 1 1 & memory.fill 1) */
  if (label === "up64" || label === "up32") {
    const piLayout = { ...layout, backing_import_module: "env", backing_import_name: "memory" };
    const { d } = emitGuestVAVariants(synCFPrivImp, {
      tlbLayout: piLayout,
      allowImportedPrivateMem: { mod: "env", name: "priv_mem" },
      emitCounters: true,
      emitPageSliceHelpers: true,
      maxSpanPages: 32,
    });
    ok(d.report.verification.ok === true, `${label} privimp bulk_cf verifier ok`);
    ok(d.report.privateMemIdx === 0 && d.report.backingMemIdx === 1, `${label} privimp backingMemIdx=1`);
    ok(codeSectionHasSeq(d.wasm, [0xfc, 0x0a, 0x01, 0x01]), `${label} privimp binary has memory.copy 1 1`);
    ok(codeSectionHasSeq(d.wasm, [0xfc, 0x0b, 0x01]), `${label} privimp binary has memory.fill 1`);
    if (outDir) writeFileSync(join(outDir, `backing_bulk_cf_privimp_${label}.wasm`), d.wasm);
    const mod = new WebAssembly.Module(d.wasm);
    ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
      `${label} privimp bulk_cf exact 12 imports`);
    const privMem = new WebAssembly.Memory({ initial: 1 });
    const h = new MockHost(isMem64, false, null);
    const ex = new WebAssembly.Instance(mod, h.imports({ priv_mem: privMem, memory: h.mem })).exports;
    const VA = 0x80_0100_0000n;
    h.mapRange(VA, 8192);
    ok(ex.test_fill(VA, 0xe3, 4096) === 0 && h.readBytes(VA, 4096).every((b) => b === 0xe3),
      `${label} privimp fill 1 exact`);
    const pat = bulkSrc.subarray(0, 4096);
    h.writeBytes(VA, pat);
    ok(ex.test_copy(VA + 17n, VA, 4096) === 0 && sha256Hex(h.readBytes(VA + 17n, 4096)) === sha256Hex(pat),
      `${label} privimp copy 1 1 overlap exact`);
    ok(h.loadU8Calls === 0 && h.stores === 0, `${label} privimp bulk_cf zero slow calls`);
  }

  /* 3c. Real C11 LTO suite on portable_group_e_consumer.wasm */
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} consumer exact 12 imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  const VA_BULK_S  = 0x80_0100_0000n;
  const VA_BULK_D  = 0x80_0120_0000n;
  const VA_BULK_DF = 0x80_0140_0000n;
  const VA_BULK_OV = 0x80_0160_0000n;
  const VA_BULK_OF = 0x80_0180_0000n;
  const VA_DIG     = 0x80_01a0_0000n;
  const VA_IMG_S   = 0x80_0200_0000n;
  const VA_IMG_D   = 0x80_0280_0000n;
  const VA_COW     = 0x80_02c0_0000n;
  const VA_CODE    = 0x80_02e0_0000n;

  h.mapRange(VA_BULK_S, BULK_LEN); h.writeBytes(VA_BULK_S, bulkSrc);
  h.mapRange(VA_BULK_D, BULK_LEN);
  h.mapRange(VA_BULK_DF, BULK_LEN, { fragmented: true });
  h.mapRange(VA_BULK_OV, BULK_LEN + 4096);
  h.mapRange(VA_BULK_OF, BULK_LEN + 4096, { fragmented: true });
  h.mapRange(VA_DIG, 4096);
  h.mapRange(VA_IMG_S, SRC_W * SRC_H * 4); h.writeBytes(VA_IMG_S, imgSrc);
  h.mapRange(VA_IMG_D, DST_W * DST_H * 4);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* Bulk memset/memcpy/memmove (contiguous + 100% fragmented/reversed PFNs) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bulk_backing_ops_guestva(VA_BULK_D, 0n, BULK_LEN, 0, 0xa7) === 0 &&
     sha256Hex(h.readBytes(VA_BULK_D, BULK_LEN)) === bulkFillSha,
    `${label} bulk memset 64K contiguous exact`);
  const fillHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(fillHits <= 2 && h.loadU8Calls === 0, `${label} bulk memset hits=${fillHits} <= 2`);

  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bulk_backing_ops_guestva(VA_BULK_DF, 0n, BULK_LEN, 0, 0xa7) === 0 &&
     sha256Hex(h.readBytes(VA_BULK_DF, BULK_LEN)) === bulkFillSha,
    `${label} bulk memset 64K fragmented exact`);
  const fillFragHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(fillFragHits <= 17, `${label} bulk memset frag hits=${fillFragHits} <= 17`);

  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bulk_backing_ops_guestva(VA_BULK_D, VA_BULK_S, BULK_LEN, 1, 0) === 0 &&
     sha256Hex(h.readBytes(VA_BULK_D, BULK_LEN)) === bulkSrcSha,
    `${label} bulk memcpy 64K contiguous exact`);
  const cpyHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(cpyHits <= 2, `${label} bulk memcpy hits=${cpyHits} <= 2`);

  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bulk_backing_ops_guestva(VA_BULK_DF, VA_BULK_S, BULK_LEN, 1, 0) === 0 &&
     sha256Hex(h.readBytes(VA_BULK_DF, BULK_LEN)) === bulkSrcSha,
    `${label} bulk memcpy 64K fragmented exact`);
  const cpyFragHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(cpyFragHits <= 17, `${label} bulk memcpy frag hits=${cpyFragHits} <= 17`);

  /* Overlapping memmove forward & backward (contiguous + 100% fragmented) */
  h.writeBytes(VA_BULK_OV, bulkSrc);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bulk_backing_ops_guestva(VA_BULK_OV + 13n, VA_BULK_OV, BULK_LEN, 2, 0) === 0 &&
     sha256Hex(h.readBytes(VA_BULK_OV + 13n, BULK_LEN)) === bulkSrcSha,
    `${label} bulk memmove 64K contig backward overlap exact`);
  const mmHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(mmHits <= 2, `${label} bulk memmove contig hits=${mmHits} <= 2`);

  h.writeBytes(VA_BULK_OV + 13n, bulkSrc);
  ok(ex.portable_bulk_backing_ops_guestva(VA_BULK_OV, VA_BULK_OV + 13n, BULK_LEN, 2, 0) === 0 &&
     sha256Hex(h.readBytes(VA_BULK_OV, BULK_LEN)) === bulkSrcSha,
    `${label} bulk memmove 64K contig forward overlap exact`);

  h.writeBytes(VA_BULK_OF, bulkSrc);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bulk_backing_ops_guestva(VA_BULK_OF + 13n, VA_BULK_OF, BULK_LEN, 2, 0) === 0 &&
     sha256Hex(h.readBytes(VA_BULK_OF + 13n, BULK_LEN)) === bulkSrcSha,
    `${label} bulk memmove 64K fragmented backward overlap exact`);
  const mmFragHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(mmFragHits <= 40, `${label} bulk memmove frag hits=${mmFragHits} <= 40`);

  h.writeBytes(VA_BULK_OF + 13n, bulkSrc);
  ok(ex.portable_bulk_backing_ops_guestva(VA_BULK_OF, VA_BULK_OF + 13n, BULK_LEN, 2, 0) === 0 &&
     sha256Hex(h.readBytes(VA_BULK_OF, BULK_LEN)) === bulkSrcSha,
    `${label} bulk memmove 64K fragmented forward overlap exact`);

  for (const op of [0, 1, 2]) {
    ok(ex.portable_bulk_backing_ops_guestva(VA_COW, VA_BULK_S, 16384, op, 0x99) === -5 &&
       ex.portable_bulk_backing_ops_guestva(VA_CODE, VA_BULK_S, 16384, op, 0x99) === -6 &&
       isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
      `${label} bulk op=${op} COW_RO=-5 code_flag=-6 zero mutation`);
  }

  /* SHA3-256 (empty, rate boundaries 135/136/137, 64 KiB contig & fragmented) */
  h.loadU8Calls = 0;
  ok(ex.portable_sha3_256_guestva(VA_DIG, VA_BULK_S, 0) === 0 &&
     hexOf(h.readBytes(VA_DIG, 32)) === sha3EmptyExp, `${label} sha3-256 empty exact`);
  for (const [n, exp] of [[135, sha3_135Exp], [136, sha3_136Exp], [137, sha3_137Exp]]) {
    ok(ex.portable_sha3_256_guestva(VA_DIG, VA_BULK_S, n) === 0 &&
       hexOf(h.readBytes(VA_DIG, 32)) === exp, `${label} sha3-256 len=${n} exact`);
  }
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sha3_256_guestva(VA_DIG, VA_BULK_S, BULK_LEN) === 0 &&
     hexOf(h.readBytes(VA_DIG, 32)) === sha3_64kExp, `${label} sha3-256 64K contig exact`);
  const sha3Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(sha3Hits <= 2 && h.loadU8Calls === 0, `${label} sha3-256 64K hits=${sha3Hits} <= 2`);

  h.writeBytes(VA_BULK_DF, bulkSrc);
  ok(ex.portable_sha3_256_guestva(VA_DIG, VA_BULK_DF, BULK_LEN) === 0 &&
     hexOf(h.readBytes(VA_DIG, 32)) === sha3_64kExp, `${label} sha3-256 64K fragmented exact`);
  ok(ex.portable_sha3_256_guestva(VA_COW + 12288n, VA_BULK_S, 1024) === -5 &&
     ex.portable_sha3_256_guestva(VA_CODE + 12288n, VA_BULK_S, 1024) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} sha3-256 COW_RO=-5 code_flag=-6 zero mutation`);

  /* Bilinear RGBA8888 resize (256x256 -> 160x120 v128 i16x8 Q8) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bilinear_rgba_v128_guestva(VA_IMG_D, DST_W, DST_H, VA_IMG_S, SRC_W, SRC_H) === 0 &&
     sha256Hex(h.readBytes(VA_IMG_D, DST_W * DST_H * 4)) === imgExpSha,
    `${label} bilinear 256x256->160x120 exact`);
  const bilHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(bilHits <= 6 && h.loadU8Calls === 0 && h.stores === 0, `${label} bilinear hits=${bilHits} <= 6`);
  /* 1x1 edge case */
  ok(ex.portable_bilinear_rgba_v128_guestva(VA_IMG_D, 1, 1, VA_IMG_S, 1, 1) === 0 &&
     sha256Hex(h.readBytes(VA_IMG_D, 4)) === sha256Hex(imgSrc.subarray(0, 4)),
    `${label} bilinear 1x1 edge exact`);
  ok(ex.portable_bilinear_rgba_v128_guestva(VA_COW, 64, 64, VA_IMG_S, 64, 64) === -5 &&
     ex.portable_bilinear_rgba_v128_guestva(VA_CODE, 64, 64, VA_IMG_S, 64, 64) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} bilinear COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, fillHits, fillFragHits, cpyHits, cpyFragHits, mmHits, mmFragHits, sha3Hits, bilHits };
}

const report = {
  schema: "kwfex-z3-bulk-backing-sha3-bilinear-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_BULK_BACKING_SHA3_BILINEAR_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared bulk(fill=${summary.up64.fillHits}/${summary.up64.fillFragHits},cpy=${summary.up64.cpyHits}/${summary.up64.cpyFragHits},mm=${summary.up64.mmHits}/${summary.up64.mmFragHits}) sha3_64k(hits=${summary.up64.sha3Hits}) bilinear(256x256->160x120,hits=${summary.up64.bilHits}) imports=12`);

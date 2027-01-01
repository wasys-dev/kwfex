#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_XCHACHA20_BC4_BWT_LTO_CHECK:
 *   1. Modern C1 combined lowering contract self-check:
 *        Single marked Wasm module combining load_v64/store_v64 +
 *        load_v128/store_v128 + load_f32/store_f32 + load_f64/store_f64 +
 *        16-page read-only page_slice_read_span across up64, up64_shared,
 *        up32, up32_shared: Mode C safe trap, exact imports=12, 16-page
 *        contiguous round-trip (hits=1, loadU8Calls=0, stores=0), binary/WAT
 *        opcode audit (0 extract/replace/raw imports).
 *   2. Real C11 LTO suite on portable_group_e_consumer.wasm (all 4 variants):
 *        - portable_xchacha20_poly1305_guestva (IETF 192-bit nonce, HChaCha20
 *          subkey + ChaCha20-Poly1305 64 KiB seal/open + tamper -> -8),
 *          verified vs JS HChaCha20 + node:crypto chacha20-poly1305 (hits <= 3
 *          with co-located ctrl page + dst||tag layout, COW_RO=-5/code=-6).
 *        - portable_bc4_rgtc1_decode_guestva (128x128 8-byte 4x4 BC4/RGTC1
 *          blocks -> u8 alpha/heightmap, v128 store_v32 rows, contiguous
 *          hits <= 3 & 100% fragmented PFNs, COW_RO=-5/code=-6).
 *        - portable_ibwt_mtf_decode_guestva (16 KiB bzip2-style iBWT + iMTF
 *          decode, round-trip vs JS BWT+MTF encoder, contiguous hits <= 4 &
 *          100% fragmented PFNs, COW_RO=-5/code=-6).
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  BACKING_RAW_MODULE,
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_F32,
  VAL_F64,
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
  console.error("usage: test_xchacha20_bc4_bwt_lto.mjs --input <portable_group_e_consumer.wasm> [--out-dir <dir>] [--report <json>]");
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

function buildModernC1Raw() {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    /* 0: page_slice_read_span(i64, i32, i32) -> i32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    /* 1: page_slice_write_span(i64, i32, i32) -> i32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    /* 2: load_v64(i64)->v128 */   [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_V128]])],
    /* 3: store_v64(i64,v128) */   [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_V128]]), ...encVec([])],
    /* 4: load_v128(i64)->v128 */  [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_V128]])],
    /* 5: store_v128(i64,v128) */  [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_V128]]), ...encVec([])],
    /* 6: load_f32(i64)->f32 */    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_F32]])],
    /* 7: store_f32(i64,f32) */    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_F32]]), ...encVec([])],
    /* 8: load_f64(i64)->f64 */    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_F64]])],
    /* 9: store_f64(i64,f64) */    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_F64]]), ...encVec([])],
    /* 10: read16p(src_va: i64, priv_dst: i32) -> i32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])],
    /* 11: copy_combo(dst_va: i64, src_va: i64) -> i32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64]]), ...encVec([[VAL_I32]])],
    /* 12: trap_f32(off: i64) -> f32 */
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_F32]])],
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_read_span"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_write_span"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v64"), 0x00, 2],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v64"), 0x00, 3],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v128"), 0x00, 4],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v128"), 0x00, 5],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_f32"), 0x00, 6],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_f32"), 0x00, 7],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_f64"), 0x00, 8],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_f64"), 0x00, 9],
  ];
  const funcs = [encU32(10), encU32(11), encU32(12)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("read16p"), 0x00, 10],
    [...encStr("copy_combo"), 0x00, 11],
    [...encStr("trap_f32"), 0x00, 12],
  ];
  const bodies = [
    /* 10: read16p(src_va, priv_dst) -> returns span bytes read (65536 on 16p contig) */
    encBody([{ count: 1, type: VAL_I32 }, { count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, ...encS32(65536), 0x41, ...encS32(64), 0x10, 0,
      0x21, 2,
      0x20, 2, 0x41, ...encS32(65536), 0x47, 0x04, 0x40, 0x20, 2, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 3,
      /* store v128 @ priv_dst, v64 @ priv_dst+16, f32 @ priv_dst+24, f64 @ priv_dst+32 */
      0x20, 1, 0x20, 3, 0x10, 4, 0xfd, 0x0b, 0x00, 0x00,
      0x20, 1, 0x20, 3, 0x42, 16, 0x7c, 0x10, 2, 0xfd, 0x0b, 0x00, 16,
      0x20, 1, 0x20, 3, 0x42, 24, 0x7c, 0x10, 6, 0x38, 0x02, 24,
      0x20, 1, 0x20, 3, 0x42, 32, 0x7c, 0x10, 8, 0x39, 0x03, 32,
      0x20, 2, 0x0b,
    ]),
    /* 11: copy_combo(dst_va, src_va) -> copies v128+v64+f32+f64 (40 B) */
    encBody([{ count: 1, type: VAL_I64 }, { count: 1, type: VAL_I64 }], [
      0x20, 1, 0x41, ...encS32(40), 0x41, ...encS32(64), 0x10, 0,
      0x41, ...encS32(40), 0x47, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x20, 0, 0x41, ...encS32(40), 0x41, ...encS32(72), 0x10, 1,
      0x41, ...encS32(40), 0x47, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 2,
      0x41, ...encS32(72), 0x29, 0x03, 0x00, 0x21, 3,
      0x20, 3, 0x20, 2, 0x10, 4, 0x10, 5,
      0x20, 3, 0x42, 16, 0x7c, 0x20, 2, 0x42, 16, 0x7c, 0x10, 2, 0x10, 3,
      0x20, 3, 0x42, 24, 0x7c, 0x20, 2, 0x42, 24, 0x7c, 0x10, 6, 0x10, 7,
      0x20, 3, 0x42, 32, 0x7c, 0x20, 2, 0x42, 32, 0x7c, 0x10, 8, 0x10, 9,
      0x41, 0x00, 0x0b,
    ]),
    /* 12: trap_f32 */
    encBody([], [0x20, 0, 0x10, 6, 0x0b]),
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

/* JS HChaCha20 + node:crypto chacha20-poly1305 oracle */
const rotl32 = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
function hchacha20(key32, nonce16) {
  const kdv = new DataView(key32.buffer, key32.byteOffset, 32);
  const ndv = new DataView(nonce16.buffer, nonce16.byteOffset, 16);
  const s = new Uint32Array([
    0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    kdv.getUint32(0, true), kdv.getUint32(4, true), kdv.getUint32(8, true), kdv.getUint32(12, true),
    kdv.getUint32(16, true), kdv.getUint32(20, true), kdv.getUint32(24, true), kdv.getUint32(28, true),
    ndv.getUint32(0, true), ndv.getUint32(4, true), ndv.getUint32(8, true), ndv.getUint32(12, true),
  ]);
  const qr = (a, b, c, d) => {
    s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
  };
  for (let r = 0; r < 10; r++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, s[0], true); odv.setUint32(4, s[1], true); odv.setUint32(8, s[2], true); odv.setUint32(12, s[3], true);
  odv.setUint32(16, s[12], true); odv.setUint32(20, s[13], true); odv.setUint32(24, s[14], true); odv.setUint32(28, s[15], true);
  return out;
}

/* Reference datasets */
const XCH_LEN = 65536;
const xKey = new Uint8Array(32);
const xNonce = new Uint8Array(24);
const xAad = new Uint8Array(47);
const xPt = new Uint8Array(XCH_LEN);
{
  let s = 0x2027beef >>> 0;
  const fill = (a) => { for (let i = 0; i < a.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; a[i] = (s >>> 24) & 0xff; } };
  fill(xKey); fill(xNonce); fill(xAad); fill(xPt);
}
const subKey = hchacha20(xKey, xNonce.subarray(0, 16));
const subNonce = new Uint8Array(12);
subNonce.set(xNonce.subarray(16, 24), 4);
const cipher = createCipheriv("chacha20-poly1305", subKey, subNonce, { authTagLength: 16 });
cipher.setAAD(xAad);
const xCtExp = Buffer.concat([cipher.update(xPt), cipher.final()]);
const xTagExp = cipher.getAuthTag();
const xCtSha = sha256Hex(xCtExp);
const xPtSha = sha256Hex(xPt);
const xTagHex = xTagExp.toString("hex");

/* BC4 / RGTC1 128x128 reference */
const BC4_W = 128, BC4_H = 128;
const bc4Src = new Uint8Array((BC4_W / 4) * (BC4_H / 4) * 8);
const bc4Exp = new Uint8Array(BC4_W * BC4_H);
{
  let s = 0xbc442027 >>> 0;
  for (let i = 0; i < bc4Src.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    bc4Src[i] = (s >>> 24) & 0xff;
  }
  const bxN = BC4_W >> 2, byN = BC4_H >> 2;
  for (let by = 0; by < byN; by++) {
    for (let bx = 0; bx < bxN; bx++) {
      const off = (by * bxN + bx) * 8;
      const a0 = bc4Src[off], a1 = bc4Src[off + 1];
      const pal = new Uint8Array(8);
      pal[0] = a0; pal[1] = a1;
      if (a0 > a1) {
        for (let k = 1; k <= 6; k++) pal[k + 1] = Math.floor(((7 - k) * a0 + k * a1) / 7);
      } else {
        for (let k = 1; k <= 4; k++) pal[k + 1] = Math.floor(((5 - k) * a0 + k * a1) / 5);
        pal[6] = 0; pal[7] = 255;
      }
      let bits = 0n;
      for (let k = 0; k < 6; k++) bits |= BigInt(bc4Src[off + 2 + k]) << BigInt(k * 8);
      for (let r = 0; r < 4; r++) {
        for (let c = 0; c < 4; c++) {
          const idx = Number((bits >> BigInt((r * 4 + c) * 3)) & 7n);
          bc4Exp[(by * 4 + r) * BC4_W + (bx * 4 + c)] = pal[idx];
        }
      }
    }
  }
}
const bc4ExpSha = sha256Hex(bc4Exp);

/* BWT + MTF encoder for 16 KiB block (fast cyclic comparison with periodic text) */
const BWT_LEN = 16384;
const bwtOrig = new Uint8Array(BWT_LEN);
{
  const phrase = Buffer.from("kwfex-fastmem-inline-group-e-zero-copy-bwt-mtf-roundtrip!");
  for (let i = 0; i < BWT_LEN; i++) bwtOrig[i] = phrase[(i * 7 + (i >> 8)) % phrase.length];
}
const bwtOrigSha = sha256Hex(bwtOrig);
let bwtPrimaryIdx = 0;
const bwtMtfPayload = new Uint8Array(BWT_LEN);
{
  /* Double array so cyclic shift comparison is plain slice */
  const idxs = new Int32Array(BWT_LEN);
  for (let i = 0; i < BWT_LEN; i++) idxs[i] = i;
  idxs.sort((a, b) => {
    for (let k = 0; k < BWT_LEN; k++) {
      const ca = bwtOrig[(a + k) % BWT_LEN];
      const cb = bwtOrig[(b + k) % BWT_LEN];
      if (ca !== cb) return ca - cb;
    }
    return a - b;
  });
  const mtf = new Uint8Array(256);
  for (let i = 0; i < 256; i++) mtf[i] = i;
  for (let i = 0; i < BWT_LEN; i++) {
    const start = idxs[i];
    if (start === 0) bwtPrimaryIdx = i;
    const ch = bwtOrig[(start + BWT_LEN - 1) % BWT_LEN];
    let pos = 0;
    while (mtf[pos] !== ch) pos++;
    bwtMtfPayload[i] = pos;
    for (let j = pos; j > 0; j--) mtf[j] = mtf[j - 1];
    mtf[0] = ch;
  }
}

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
if (outDir) mkdirSync(outDir, { recursive: true });

/* 1. Modern C1 combined Mode C trap */
const synC1 = buildModernC1Raw();
{
  const { c } = emitGuestVAVariants(synC1, {
    tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  ok(c.report.verification.ok === true, "c1_modern mode_c verifier ok");
  if (outDir) writeFileSync(join(outDir, "c1_modern_mode_c.wasm"), c.wasm);
  const h = new MockHost(true, false, null);
  const ex = new WebAssembly.Instance(new WebAssembly.Module(c.wasm), h.imports()).exports;
  assert.throws(() => ex.trap_f32(0n), WebAssembly.RuntimeError); checks++;
}

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  /* 2a. Modern C1 combined lowering contract */
  {
    const { d } = emitGuestVAVariants(synC1, {
      tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
    });
    ok(d.report.verification.ok === true, `${label} c1_modern verifier ok`);
    if (outDir) writeFileSync(join(outDir, `c1_modern_mode_d_${label}.wasm`), d.wasm);
    const mod = new WebAssembly.Module(d.wasm);
    ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
      `${label} c1_modern exact 12 imports`);
    const h = new MockHost(isMem64, shared, maxPages);
    const ex = new WebAssembly.Instance(mod, h.imports()).exports;
    const VA_S = 0x80_0100_0000n;
    const VA_D = 0x80_0120_0000n;
    h.mapRange(VA_S, 65536);
    h.mapRange(VA_D, 4096);
    const pat = new Uint8Array(40);
    const pdv = new DataView(pat.buffer);
    for (let i = 0; i < 24; i++) pat[i] = (i * 7 + 5) & 0xff;
    pdv.setFloat32(24, 3.25, true);
    pdv.setFloat64(32, -123.5, true);
    h.writeBytes(VA_S, pat);
    ex.kwfex_inline_reset_stats();
    ok(ex.read16p(VA_S, 2048) === 65536, `${label} c1_modern 16p read_span=65536`);
    const r16Hits = Number(ex.kwfex_inline_stats(PS_H));
    ok(r16Hits === 1, `${label} c1_modern 16p hits=${r16Hits} === 1`);
    ok(sha256Hex(new Uint8Array(ex.memory.buffer, 2048, 40)) === sha256Hex(pat),
      `${label} c1_modern read16p v128+v64+f32+f64 exact`);
    ok(ex.copy_combo(VA_D, VA_S) === 0 && sha256Hex(h.readBytes(VA_D, 40)) === sha256Hex(pat),
      `${label} c1_modern copy_combo exact`);
    ok(h.loadU8Calls === 0 && h.stores === 0, `${label} c1_modern warm zero slow calls`);
  }

  /* 2b. Real C11 LTO suite */
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} consumer exact 12 imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  const VA_CTRL  = 0x80_0100_0000n; /* key@+0, nonce@+32, aad@+64 */
  const VA_PT    = 0x80_0110_0000n;
  const VA_CT    = 0x80_0130_0000n; /* ct@+0, tag@+65536 (co-located dst||tag!) */
  const VA_OUT   = 0x80_0150_0000n;
  const VA_BC4_S = 0x80_0170_0000n;
  const VA_BC4_D = 0x80_0180_0000n;
  const VA_BC4_F = 0x80_0190_0000n;
  const VA_BWT_S = 0x80_01a0_0000n;
  const VA_BWT_D = 0x80_01b0_0000n;
  const VA_BWT_F = 0x80_01c0_0000n;
  const VA_COW   = 0x80_01e0_0000n;
  const VA_CODE  = 0x80_01f0_0000n;

  h.mapRange(VA_CTRL, 4096);
  h.writeBytes(VA_CTRL + 0n, xKey);
  h.writeBytes(VA_CTRL + 32n, xNonce);
  h.writeBytes(VA_CTRL + 64n, xAad);
  h.mapRange(VA_PT, XCH_LEN); h.writeBytes(VA_PT, xPt);
  h.mapRange(VA_CT, XCH_LEN + 4096);
  h.mapRange(VA_OUT, XCH_LEN);
  h.mapRange(VA_BC4_S, bc4Src.length); h.writeBytes(VA_BC4_S, bc4Src);
  h.mapRange(VA_BC4_D, BC4_W * BC4_H);
  h.mapRange(VA_BC4_F, BC4_W * BC4_H, { fragmented: true });
  h.mapRange(VA_BWT_S, BWT_LEN); h.writeBytes(VA_BWT_S, bwtMtfPayload);
  h.mapRange(VA_BWT_D, BWT_LEN);
  h.mapRange(VA_BWT_F, BWT_LEN, { fragmented: true });
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* XChaCha20-Poly1305 seal + open + tamper (-8) + COW_RO/code_flag */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_xchacha20_poly1305_guestva(
       VA_CT, VA_PT, XCH_LEN, VA_CTRL + 64n, xAad.length,
       VA_CTRL + 0n, VA_CTRL + 32n, VA_CT + BigInt(XCH_LEN), 0) === 0,
    `${label} xchacha20 seal ok`);
  const xchHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(xchHits <= 3 && h.loadU8Calls === 0, `${label} xchacha20 seal hits=${xchHits} <= 3`);
  ok(sha256Hex(h.readBytes(VA_CT, XCH_LEN)) === xCtSha &&
     Buffer.from(h.readBytes(VA_CT + BigInt(XCH_LEN), 16)).toString("hex") === xTagHex,
    `${label} xchacha20 seal matches JS HChaCha20 + node:crypto`);

  ok(ex.portable_xchacha20_poly1305_guestva(
       VA_OUT, VA_CT, XCH_LEN, VA_CTRL + 64n, xAad.length,
       VA_CTRL + 0n, VA_CTRL + 32n, VA_CT + BigInt(XCH_LEN), 1) === 0 &&
     sha256Hex(h.readBytes(VA_OUT, XCH_LEN)) === xPtSha,
    `${label} xchacha20 open round-trip exact`);

  /* Flip 1 byte in ciphertext -> tamper reject -8, zero mutation on VA_COW */
  h.writeBytes(VA_CT + 100n, Uint8Array.from([xCtExp[100] ^ 0x01]));
  ok(ex.portable_xchacha20_poly1305_guestva(
       VA_COW, VA_CT, XCH_LEN, VA_CTRL + 64n, xAad.length,
       VA_CTRL + 0n, VA_CTRL + 32n, VA_CT + BigInt(XCH_LEN), 1) === -5 &&
     ex.portable_xchacha20_poly1305_guestva(
       VA_CODE, VA_CT, XCH_LEN, VA_CTRL + 64n, xAad.length,
       VA_CTRL + 0n, VA_CTRL + 32n, VA_CT + BigInt(XCH_LEN), 1) === -6 &&
     ex.portable_xchacha20_poly1305_guestva(
       VA_OUT, VA_CT, XCH_LEN, VA_CTRL + 64n, xAad.length,
       VA_CTRL + 0n, VA_CTRL + 32n, VA_CT + BigInt(XCH_LEN), 1) === -8 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} xchacha20 tamper=-8 COW_RO=-5 code_flag=-6 zero mutation`);

  /* BC4 / RGTC1 128x128 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_bc4_rgtc1_decode_guestva(VA_BC4_D, VA_BC4_S, BC4_W, BC4_H) === 0 &&
     sha256Hex(h.readBytes(VA_BC4_D, BC4_W * BC4_H)) === bc4ExpSha,
    `${label} bc4 128x128 contiguous exact`);
  const bc4Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(bc4Hits <= 3 && h.loadU8Calls === 0, `${label} bc4 hits=${bc4Hits} <= 3`);
  ok(ex.portable_bc4_rgtc1_decode_guestva(VA_BC4_F, VA_BC4_S, BC4_W, BC4_H) === 0 &&
     sha256Hex(h.readBytes(VA_BC4_F, BC4_W * BC4_H)) === bc4ExpSha,
    `${label} bc4 128x128 fragmented exact`);
  ok(ex.portable_bc4_rgtc1_decode_guestva(VA_COW, VA_BC4_S, BC4_W, BC4_H) === -5 &&
     ex.portable_bc4_rgtc1_decode_guestva(VA_CODE, VA_BC4_S, BC4_W, BC4_H) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} bc4 COW_RO=-5 code_flag=-6 zero mutation`);

  /* iBWT + iMTF 16 KiB */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_ibwt_mtf_decode_guestva(VA_BWT_D, VA_BWT_S, BWT_LEN, bwtPrimaryIdx) === 0 &&
     sha256Hex(h.readBytes(VA_BWT_D, BWT_LEN)) === bwtOrigSha,
    `${label} ibwt_mtf 16K contiguous exact`);
  const bwtHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(bwtHits <= 4 && h.loadU8Calls === 0 && h.stores === 0, `${label} ibwt_mtf hits=${bwtHits} <= 4`);
  ok(ex.portable_ibwt_mtf_decode_guestva(VA_BWT_F, VA_BWT_S, BWT_LEN, bwtPrimaryIdx) === 0 &&
     sha256Hex(h.readBytes(VA_BWT_F, BWT_LEN)) === bwtOrigSha,
    `${label} ibwt_mtf 16K fragmented exact`);
  ok(ex.portable_ibwt_mtf_decode_guestva(VA_COW, VA_BWT_S, BWT_LEN, bwtPrimaryIdx) === -5 &&
     ex.portable_ibwt_mtf_decode_guestva(VA_CODE, VA_BWT_S, BWT_LEN, bwtPrimaryIdx) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} ibwt_mtf COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, xchHits, bc4Hits, bwtHits };
}

const report = {
  schema: "kwfex-z3-xchacha20-bc4-bwt-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_XCHACHA20_BC4_BWT_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared xchacha20_64k(hits=${summary.up64.xchHits},tamper=-8) bc4_128(hits=${summary.up64.bc4Hits}) ibwt_mtf_16k(hits=${summary.up64.bwtHits}) c1_modern(16p=1hit) imports=12`);

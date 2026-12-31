#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_NARROW_STORE_BLAKE3_HMAC_PIXFMT_LTO_CHECK:
 *   1. Contract test for kwfex_backing_raw::{store_v8, store_v16} -> Wasm
 *      0xfd 88 (v128.store8_lane 0) & 0xfd 89 (v128.store16_lane 0):
 *        - Negative rejections (REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE,
 *          REJECT_BAD_BACKING_RAW_SIG for store_v8 & store_v16).
 *        - Mode C safe trap (unreachable) + page_slice miss=1.
 *        - Exact unaligned +3 stores across up64, up64_shared, up32, up32_shared,
 *          binary opcode check (0xfd 0x58 ... 0x00 & 0xfd 0x59 ... 0x00),
 *          exact imports=12, warm loadU8Calls=0, stores=0.
 *   2. Real C11 LTO suite on portable_group_e_consumer.wasm (all 4 variants):
 *        - portable_pixfmt_rgba_convert_v128_guestva (RGBA8888->RGB565 & Gray8)
 *          on odd count=4099 (tests store_v64/v32/v16/v8 narrow tails),
 *          contiguous & 100% fragmented PFNs, COW_RO=-5 / code_flag=-6.
 *        - portable_blake3_guestva (official BLAKE3-256 test vectors for
 *          len=0, 1024, 31744 + JS ref cross-check for len=64, 65536, hits<=2,
 *          COW_RO=-5 / code_flag=-6).
 *        - portable_hmac_sha256_guestva (64 KiB message, short 32B & >64B 96B
 *          keys, bit-exact vs node:crypto.createHmac('sha256', key), hits<=3,
 *          COW_RO=-5 / code_flag=-6).
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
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
  console.error("usage: test_narrow_store_blake3_hmac_pixfmt_lto.mjs --input <portable_group_e_consumer.wasm> [--out-dir <dir>] [--report <json>]");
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
const hexOf = (u8) => Buffer.from(u8).toString("hex");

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

function buildNarrowStoreRaw({ badV8Sig = false, badV16Sig = false } = {}) {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    /* 0: page_slice_write_span(i64, i32, i32) -> i32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    /* 1: store_v8(i64, v128) -> () */
    [TYPE_FUNC, ...encVec([[VAL_I64], [badV8Sig ? VAL_I32 : VAL_V128]]), ...encVec([])],
    /* 2: store_v16(i64, v128) -> () */
    [TYPE_FUNC, ...encVec([[VAL_I64], [badV16Sig ? VAL_I32 : VAL_V128]]), ...encVec([])],
    /* 3: test_store_narrow(va: i64, off_in_page: i32, priv_src: i32, is16: i32) -> i32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_write_span"), 0x00, 0],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v8"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v16"), 0x00, 2],
  ];
  const funcs = [encU32(3), encU32(1), encU32(2)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("test_store_narrow"), 0x00, 3],
    [...encStr("trap_store_v8"), 0x00, 4],
    [...encStr("trap_store_v16"), 0x00, 5],
  ];
  const bodies = [
    /* 3: test_store_narrow */
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, ...encS32(4096), 0x41, ...encS32(64), 0x10, 0,
      0x41, ...encS32(4096), 0x47, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x20, 1, 0xad, 0x7c, 0x21, 4,
      0x20, 3, 0x45, 0x04, 0x40,
        0x20, 4, 0x20, 2, 0xfd, 0x00, 0x00, 0x00, 0x10, 1,
      0x05,
        0x20, 4, 0x20, 2, 0xfd, 0x00, 0x00, 0x00, 0x10, 2,
      0x0b,
      0x41, 0x00, 0x0b,
    ]),
    /* 4: trap_store_v8(off, val_unused) -> unreachable via store_v8 in Mode C */
    encBody([], [0x20, 0, 0x20, 1, 0x10, 1, 0x0b]),
    /* 5: trap_store_v16 */
    encBody([], [0x20, 0, 0x20, 1, 0x10, 2, 0x0b]),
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

function buildNarrowTrapOnlyRaw() {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_V128]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([])],
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_write_span"), 0x00, 0],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v8"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v16"), 0x00, 1],
  ];
  const funcs = [encU32(2), encU32(2)];
  const mems = [[0x00, ...encU32(1)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("trap_v8"), 0x00, 3],
    [...encStr("trap_v16"), 0x00, 4],
  ];
  const zeroV128 = [0xfd, 0x0c, ...new Array(16).fill(0)];
  const bodies = [
    encBody([], [0x20, 0, ...zeroV128, 0x10, 1, 0x0b]),
    encBody([], [0x20, 0, ...zeroV128, 0x10, 2, 0x0b]),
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

/* Pure JS BLAKE3 reference for cross-checking len=64 & len=65536 */
const B3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const B3_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const rotr32 = (x, s) => ((x >>> s) | (x << (32 - s))) >>> 0;
function b3Compress(cv, blockWords, blockLen, counter, flags) {
  const s = new Uint32Array(16);
  for (let i = 0; i < 8; i++) s[i] = cv[i];
  for (let i = 0; i < 4; i++) s[8 + i] = B3_IV[i];
  s[12] = counter >>> 0;
  s[13] = Math.floor(counter / 0x100000000) >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;
  let m = new Uint32Array(blockWords);
  const g = (a, b, c, d, mx, my) => {
    s[a] = (s[a] + s[b] + mx) >>> 0;
    s[d] = rotr32(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0;
    s[b] = rotr32(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b] + my) >>> 0;
    s[d] = rotr32(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0;
    s[b] = rotr32(s[b] ^ s[c], 7);
  };
  for (let r = 0; r < 7; r++) {
    g(0, 4, 8, 12, m[0], m[1]); g(1, 5, 9, 13, m[2], m[3]);
    g(2, 6, 10, 14, m[4], m[5]); g(3, 7, 11, 15, m[6], m[7]);
    g(0, 5, 10, 15, m[8], m[9]); g(1, 6, 11, 12, m[10], m[11]);
    g(2, 7, 8, 13, m[12], m[13]); g(3, 4, 9, 14, m[14], m[15]);
    if (r < 6) {
      const t = new Uint32Array(16);
      for (let i = 0; i < 16; i++) t[i] = m[B3_PERM[i]];
      m = t;
    }
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i++) out[i] = (s[i] ^ s[i + 8]) >>> 0;
  return out;
}
function refBlake3Hex(input) {
  const numChunks = input.length === 0 ? 1 : Math.ceil(input.length / 1024);
  const stack = [];
  let cv = new Uint32Array(B3_IV);
  for (let c = 0; c < numChunks; c++) {
    const start = c * 1024;
    const clen = Math.min(1024, input.length - start);
    const nblk = clen === 0 ? 1 : Math.ceil(clen / 64);
    cv = new Uint32Array(B3_IV);
    for (let b = 0; b < nblk; b++) {
      const bs = start + b * 64;
      const blen = Math.min(64, clen - b * 64);
      const blk = new Uint8Array(64);
      if (blen > 0) blk.set(input.subarray(bs, bs + blen));
      const mw = new Uint32Array(blk.buffer);
      const flags = (b === 0 ? 1 : 0) | (b === nblk - 1 ? 2 : 0) | (numChunks === 1 && b === nblk - 1 ? 8 : 0);
      cv = b3Compress(cv, mw, blen, c, flags);
    }
    if (c + 1 < numChunks) {
      let total = c + 1;
      while ((total & 1) === 0) {
        const left = stack.pop();
        const pm = new Uint32Array(16);
        pm.set(left, 0); pm.set(cv, 8);
        cv = b3Compress(B3_IV, pm, 64, 0, 4);
        total >>>= 1;
      }
      stack.push(cv);
    } else {
      while (stack.length > 0) {
        const left = stack.pop();
        const pm = new Uint32Array(16);
        pm.set(left, 0); pm.set(cv, 8);
        cv = b3Compress(B3_IV, pm, 64, 0, 4 | (stack.length === 0 ? 8 : 0));
      }
    }
  }
  return hexOf(new Uint8Array(cv.buffer));
}

/* Official BLAKE3-team/BLAKE3 test_vectors.json (input[i] = i % 251) */
const b3Seq = new Uint8Array(65536);
for (let i = 0; i < b3Seq.length; i++) b3Seq[i] = i % 251;
const B3_OFFICIAL_EMPTY = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
const B3_OFFICIAL_1024  = "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7";
const B3_OFFICIAL_31744 = "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47";
assert.equal(refBlake3Hex(new Uint8Array(0)), B3_OFFICIAL_EMPTY, "JS ref BLAKE3 empty");
assert.equal(refBlake3Hex(b3Seq.subarray(0, 1024)), B3_OFFICIAL_1024, "JS ref BLAKE3 1024");
assert.equal(refBlake3Hex(b3Seq.subarray(0, 31744)), B3_OFFICIAL_31744, "JS ref BLAKE3 31744");
const B3_EXP_64  = refBlake3Hex(b3Seq.subarray(0, 64));
const B3_EXP_64K = refBlake3Hex(b3Seq);

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
if (outDir) mkdirSync(outDir, { recursive: true });

/* 1. Negative rejections + Mode C */
const synNS = buildNarrowTrapOnlyRaw();
const synNSFull = buildNarrowStoreRaw();
assert.throws(
  () => emitGuestVAVariants(synNS, { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: false }),
  (e) => e && e.code === "REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE",
);
checks++;
assert.throws(
  () => emitGuestVAVariants(buildNarrowStoreRaw({ badV8Sig: true }), { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: true }),
  (e) => e && e.code === "REJECT_BAD_BACKING_RAW_SIG",
);
checks++;
assert.throws(
  () => emitGuestVAVariants(buildNarrowStoreRaw({ badV16Sig: true }), { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: true }),
  (e) => e && e.code === "REJECT_BAD_BACKING_RAW_SIG",
);
checks++;
{
  const { c } = emitGuestVAVariants(synNS, {
    tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, emitPageSliceHelpers: true,
  });
  ok(c.report.verification.ok === true, "narrow_store mode_c verifier ok");
  if (outDir) writeFileSync(join(outDir, "backing_narrow_store_mode_c.wasm"), c.wasm);
  const h = new MockHost(true, false, null);
  const ex = new WebAssembly.Instance(new WebAssembly.Module(c.wasm), h.imports()).exports;
  assert.throws(() => ex.trap_v8(0n), WebAssembly.RuntimeError); checks++;
  assert.throws(() => ex.trap_v16(0n), WebAssembly.RuntimeError); checks++;
}

/* 2. Reference datasets for pixfmt & HMAC-SHA256 */
const PX_N = 4099; /* odd count exercising store_v64/v32/v16/v8 narrow tails! */
const rgbaIn = new Uint8Array(PX_N * 4);
{
  let s = 0x99887766 >>> 0;
  for (let i = 0; i < rgbaIn.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    rgbaIn[i] = (s >>> 24) & 0xff;
  }
}
const exp565 = new Uint8Array(PX_N * 2);
const expGray = new Uint8Array(PX_N);
for (let i = 0; i < PX_N; i++) {
  const r = rgbaIn[i * 4], g = rgbaIn[i * 4 + 1], b = rgbaIn[i * 4 + 2];
  const v = ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3);
  exp565[i * 2] = v & 0xff;
  exp565[i * 2 + 1] = (v >> 8) & 0xff;
  expGray[i] = (r * 77 + g * 150 + b * 29 + 128) >> 8;
}
const exp565Sha = sha256Hex(exp565);
const expGraySha = sha256Hex(expGray);

const keyShort = new Uint8Array(32);
const keyLong = new Uint8Array(96);
for (let i = 0; i < keyShort.length; i++) keyShort[i] = (i * 17 + 3) & 0xff;
for (let i = 0; i < keyLong.length; i++) keyLong[i] = (i * 29 + 11) & 0xff;
const hmacShortExp = createHmac("sha256", keyShort).update(b3Seq).digest("hex");
const hmacLongExp = createHmac("sha256", keyLong).update(b3Seq).digest("hex");

/* Also build a clean test module with JS-callable test_store_narrow (no v128 param!) */
function buildNarrowStoreCallable() {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_V128]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_write_span"), 0x00, 0],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v8"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v16"), 0x00, 1],
  ];
  const funcs = [encU32(2)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("test_store_narrow"), 0x00, 3],
  ];
  const bodies = [
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, ...encS32(4096), 0x41, ...encS32(64), 0x10, 0,
      0x41, ...encS32(4096), 0x47, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x20, 1, 0xad, 0x7c, 0x21, 4,
      0x20, 3, 0x45, 0x04, 0x40,
        0x20, 4, 0x20, 2, 0xfd, 0x00, 0x00, 0x00, 0x10, 1,
      0x05,
        0x20, 4, 0x20, 2, 0xfd, 0x00, 0x00, 0x00, 0x10, 2,
      0x0b,
      0x41, 0x00, 0x0b,
    ]),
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
const synNSCall = buildNarrowStoreCallable();

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  /* 3a. Narrow store synthetic contract */
  {
    const { d } = emitGuestVAVariants(synNSCall, {
      tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true,
    });
    ok(d.report.verification.ok === true, `${label} narrow_store verifier ok`);
    ok(codeSectionHasSeq(d.wasm, [0xfd, 0x58, 0x00, 0x00, 0x00]), `${label} binary has v128.store8_lane 0`);
    ok(codeSectionHasSeq(d.wasm, [0xfd, 0x59, 0x00, 0x00, 0x00]), `${label} binary has v128.store16_lane 0`);
    if (outDir) writeFileSync(join(outDir, `backing_narrow_store_mode_d_${label}.wasm`), d.wasm);
    const mod = new WebAssembly.Module(d.wasm);
    ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
      `${label} narrow_store exact 12 imports`);
    const h = new MockHost(isMem64, shared, maxPages);
    const ex = new WebAssembly.Instance(mod, h.imports()).exports;
    const VA = 0x80_0100_0000n;
    h.mapRange(VA, 4096, { fillByte: 0xcc });
    const pb = new Uint8Array(ex.memory.buffer);
    pb.set([0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], 2048);
    ok(ex.test_store_narrow(VA, 3, 2048, 0) === 0, `${label} store_v8 ok`);
    const r8 = h.readBytes(VA, 8);
    ok(r8[2] === 0xcc && r8[3] === 0xde && r8[4] === 0xcc, `${label} store_v8 unaligned +3 exact no-clobber`);
    ok(ex.test_store_narrow(VA, 7, 2048, 1) === 0, `${label} store_v16 ok`);
    const r16 = h.readBytes(VA, 12);
    ok(r16[6] === 0xcc && r16[7] === 0xde && r16[8] === 0xad && r16[9] === 0xcc, `${label} store_v16 unaligned +7 exact no-clobber`);
    ok(h.loadU8Calls === 0 && h.stores === 0, `${label} narrow_store warm zero slow calls`);
  }

  /* 3b. Real C11 LTO suite */
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} consumer exact 12 imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  const VA_PX_S  = 0x80_0100_0000n;
  const VA_PX_D  = 0x80_0110_0000n;
  const VA_PX_DF = 0x80_0120_0000n;
  const VA_B3_S  = 0x80_0130_0000n;
  const VA_DIG   = 0x80_0150_0000n;
  const VA_KEY   = 0x80_0160_0000n;
  const VA_COW   = 0x80_0170_0000n;
  const VA_CODE  = 0x80_0180_0000n;

  h.mapRange(VA_PX_S, PX_N * 4); h.writeBytes(VA_PX_S, rgbaIn);
  h.mapRange(VA_PX_D, PX_N * 2);
  h.mapRange(VA_PX_DF, PX_N * 2, { fragmented: true });
  h.mapRange(VA_B3_S, 65536); h.writeBytes(VA_B3_S, b3Seq);
  h.mapRange(VA_DIG, 4096);
  h.mapRange(VA_KEY, 4096);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* Pixel format conversion (RGB565 + Gray8, odd count=4099) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_pixfmt_rgba_convert_v128_guestva(VA_PX_D, VA_PX_S, PX_N, 0) === 0 &&
     sha256Hex(h.readBytes(VA_PX_D, PX_N * 2)) === exp565Sha,
    `${label} pixfmt RGBA->RGB565 (4099 px) exact`);
  const px565Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(px565Hits <= 3 && h.loadU8Calls === 0, `${label} pixfmt RGB565 hits=${px565Hits} <= 3`);

  ok(ex.portable_pixfmt_rgba_convert_v128_guestva(VA_PX_DF, VA_PX_S, PX_N, 0) === 0 &&
     sha256Hex(h.readBytes(VA_PX_DF, PX_N * 2)) === exp565Sha,
    `${label} pixfmt RGBA->RGB565 fragmented exact`);

  ex.kwfex_inline_reset_stats();
  ok(ex.portable_pixfmt_rgba_convert_v128_guestva(VA_PX_D, VA_PX_S, PX_N, 1) === 0 &&
     sha256Hex(h.readBytes(VA_PX_D, PX_N)) === expGraySha,
    `${label} pixfmt RGBA->Gray8 (4099 px) exact`);
  const pxGrayHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(pxGrayHits <= 3 && h.loadU8Calls === 0, `${label} pixfmt Gray8 hits=${pxGrayHits} <= 3`);

  ok(ex.portable_pixfmt_rgba_convert_v128_guestva(VA_PX_DF, VA_PX_S, PX_N, 1) === 0 &&
     sha256Hex(h.readBytes(VA_PX_DF, PX_N)) === expGraySha,
    `${label} pixfmt RGBA->Gray8 fragmented exact`);

  ok(ex.portable_pixfmt_rgba_convert_v128_guestva(VA_COW + 8192n, VA_PX_S, 4096, 0) === -5 &&
     ex.portable_pixfmt_rgba_convert_v128_guestva(VA_CODE + 8192n, VA_PX_S, 4096, 0) === -6 &&
     ex.portable_pixfmt_rgba_convert_v128_guestva(VA_COW + 12000n, VA_PX_S, 4096, 1) === -5 &&
     ex.portable_pixfmt_rgba_convert_v128_guestva(VA_CODE + 12000n, VA_PX_S, 4096, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} pixfmt COW_RO=-5 code_flag=-6 zero mutation`);

  /* BLAKE3 (len=0, 64, 1024, 31744, 65536) */
  h.loadU8Calls = 0;
  for (const [n, exp] of [[0, B3_OFFICIAL_EMPTY], [64, B3_EXP_64], [1024, B3_OFFICIAL_1024], [31744, B3_OFFICIAL_31744]]) {
    ok(ex.portable_blake3_guestva(VA_DIG, VA_B3_S, n) === 0 &&
       hexOf(h.readBytes(VA_DIG, 32)) === exp, `${label} blake3 len=${n} exact`);
  }
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_blake3_guestva(VA_DIG, VA_B3_S, 65536) === 0 &&
     hexOf(h.readBytes(VA_DIG, 32)) === B3_EXP_64K, `${label} blake3 64K exact`);
  const b3Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(b3Hits <= 2 && h.loadU8Calls === 0, `${label} blake3 64K hits=${b3Hits} <= 2`);
  ok(ex.portable_blake3_guestva(VA_COW + 12288n, VA_B3_S, 1024) === -5 &&
     ex.portable_blake3_guestva(VA_CODE + 12288n, VA_B3_S, 1024) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} blake3 COW_RO=-5 code_flag=-6 zero mutation`);

  /* HMAC-SHA256 (64 KiB, short 32B & >64B 96B keys) */
  h.loadU8Calls = 0;
  h.writeBytes(VA_KEY, keyShort);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_hmac_sha256_guestva(VA_KEY, keyShort.length, VA_B3_S, 65536, VA_DIG) === 0 &&
     hexOf(h.readBytes(VA_DIG, 32)) === hmacShortExp, `${label} hmac-sha256 short key 64K exact`);
  const hmacHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(hmacHits <= 3 && h.loadU8Calls === 0, `${label} hmac-sha256 short hits=${hmacHits} <= 3`);

  h.writeBytes(VA_KEY, keyLong);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_hmac_sha256_guestva(VA_KEY, keyLong.length, VA_B3_S, 65536, VA_DIG) === 0 &&
     hexOf(h.readBytes(VA_DIG, 32)) === hmacLongExp, `${label} hmac-sha256 long key (>64B) 64K exact`);
  const hmacLongHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(hmacLongHits <= 3 && h.loadU8Calls === 0 && h.stores === 0, `${label} hmac-sha256 long hits=${hmacLongHits} <= 3`);
  ok(ex.portable_hmac_sha256_guestva(VA_KEY, keyShort.length, VA_B3_S, 1024, VA_COW + 12288n) === -5 &&
     ex.portable_hmac_sha256_guestva(VA_KEY, keyShort.length, VA_B3_S, 1024, VA_CODE + 12288n) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} hmac-sha256 COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, px565Hits, pxGrayHits, b3Hits, hmacHits, hmacLongHits };
}

const report = {
  schema: "kwfex-z3-narrow-store-blake3-hmac-pixfmt-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_NARROW_STORE_BLAKE3_HMAC_PIXFMT_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared pixfmt(565=${summary.up64.px565Hits},gray8=${summary.up64.pxGrayHits}) blake3_64k(hits=${summary.up64.b3Hits}) hmac_sha256_64k(short=${summary.up64.hmacHits},long=${summary.up64.hmacLongHits}) imports=12`);

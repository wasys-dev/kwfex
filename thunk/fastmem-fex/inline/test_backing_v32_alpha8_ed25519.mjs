#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_BACKING_V32_AND_ALPHA8_ED25519_CHECK:
 *   1. Contract test for kwfex_backing_raw::load_v32 (v128.load32_zero, 0xfd 0x5c)
 *      and kwfex_backing_raw::store_v32 (v128.store32_lane 0, 0xfd 0x5a) across:
 *        - Mode D: up64, up64_shared, up32, up32_shared
 *        - Mode C: safe miss 1 via page_slice_* + JS-callable unreachable traps
 *        - Negative emitter rejections (missing --emit-page-slice, bad sig)
 *        - Upper 96 bits strictly zeroed on load; neighbor bytes untouched on store
 *   2. Real 8bpp <4 x i8> consumers (portable_alpha8_blend_v32_guestva &
 *      portable_rgba_to_gray8_v32_guestva):
 *        Exact parity vs JS reference (incl. odd count=1027 tail), warm
 *        load_u8=0 / stores=0, COW_RO=-5 / code_flag=-6 zero mutation!
 *   3. Zero-copy RFC 8032 Ed25519 signature verification
 *      (portable_ed25519_verify_guestva):
 *        Cross-checked against node:crypto.generateKeyPairSync('ed25519') +
 *        crypto.sign() on empty, short, and 16 KiB messages (accept rc=0,
 *        reject 1-bit tampered sig/msg/pubkey rc=-8)!
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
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
  console.error("usage: test_backing_v32_alpha8_ed25519.mjs --input <portable_group_e_consumer.wasm> [--out-dir <dir>] [--report <json>]");
  process.exit(2);
}

const rawConsumer = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;

function buildBackingV32Raw({ badLoadSig = false, badStoreSig = false } = {}) {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[badLoadSig ? VAL_I32 : VAL_V128]])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [badStoreSig ? VAL_I32 : VAL_V128]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32]]), ...encVec([])],
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([])],
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_read"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_write"), 0x00, 0],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v32"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v32"), 0x00, 2],
  ];
  const funcs = [encU32(3), encU32(3), encU32(5), encU32(4)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("v32_load_to_priv"), 0x00, 4],
    [...encStr("v32_store_from_priv"), 0x00, 5],
    [...encStr("v32_direct_load_trap"), 0x00, 6],
    [...encStr("v32_direct_store_trap"), 0x00, 7],
  ];
  const bodies = [
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, 0x80, 0x20, 0x41, ...encS32(64), 0x10, 0,
      0x41, 0x80, 0x20, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 3,
      0x20, 2, 0x20, 3, 0x20, 1, 0xad, 0x7c, 0x10, 2, 0xfd, 0x0b, 0x00, 0x00,
      0x41, 0x00, 0x0b,
    ]),
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, 0x80, 0x20, 0x41, ...encS32(64), 0x10, 1,
      0x41, 0x80, 0x20, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 3,
      0x20, 3, 0x20, 1, 0xad, 0x7c, 0x20, 2, 0xfd, 0x00, 0x00, 0x00, 0x10, 3,
      0x41, 0x00, 0x0b,
    ]),
    encBody([], [0x20, 0, 0x10, 2, 0x1a, 0x0b]),
    encBody([], [0x20, 0, 0x20, 1, 0xfd, 0x00, 0x00, 0x00, 0x10, 3, 0x0b]),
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
    return Number(startOff);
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
const synV32 = buildBackingV32Raw();
assert.throws(
  () => emitGuestVAVariants(synV32, { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: false }),
  (e) => e && e.code === "REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE",
);
checks++;
assert.throws(
  () => emitGuestVAVariants(buildBackingV32Raw({ badLoadSig: true }), { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: true }),
  (e) => e && e.code === "REJECT_BAD_BACKING_RAW_SIG",
);
checks++;
assert.throws(
  () => emitGuestVAVariants(buildBackingV32Raw({ badStoreSig: true }), { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: true }),
  (e) => e && e.code === "REJECT_BAD_BACKING_RAW_SIG",
);
checks++;

/* 2. Mode C check for v32 */
{
  const { c } = emitGuestVAVariants(synV32, {
    tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, emitPageSliceHelpers: true,
  });
  ok(c.report.verification.ok === true, "v32 mode_c verification ok");
  if (outDir) writeFileSync(join(outDir, "backing_v32_mode_c.wasm"), c.wasm);
  const h = new MockHost(true, false, null);
  const ex = new WebAssembly.Instance(new WebAssembly.Module(c.wasm), h.imports()).exports;
  h.mapRange(0x80_0100_0000n, 4096);
  ok(ex.v32_load_to_priv(0x80_0100_0000n, 0, 2048) === 1, "v32 mode_c page_slice_read miss=1");
  ok(ex.v32_store_from_priv(0x80_0100_0000n, 0, 1024) === 1, "v32 mode_c page_slice_write miss=1");
  assert.throws(() => ex.v32_direct_load_trap(0n), WebAssembly.RuntimeError); checks++;
  assert.throws(() => ex.v32_direct_store_trap(0n, 1024), WebAssembly.RuntimeError); checks++;
}

/* 3. Reference data for alpha8, gray8, and real Ed25519 */
const PIX_N = 1027; /* odd tail > 1024! */
const a8Init = new Uint8Array(PIX_N * 4);
const a8Mask = new Uint8Array(PIX_N);
const COLOR_RGBA = 0xff33aaee >>> 0;
const CR = COLOR_RGBA & 0xff, CG = (COLOR_RGBA >>> 8) & 0xff, CB = (COLOR_RGBA >>> 16) & 0xff;
const expA8 = new Uint8Array(PIX_N * 4);
const expGray = new Uint8Array(PIX_N);
{
  let s = 0x1234abcd >>> 0;
  for (let i = 0; i < a8Init.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; a8Init[i] = (s >>> 24) & 0xff; }
  for (let i = 0; i < PIX_N; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    const a = (s >>> 24) & 0xff;
    a8Mask[i] = a;
    const ia = 255 - a;
    const r = a8Init[i * 4 + 0], g = a8Init[i * 4 + 1], b = a8Init[i * 4 + 2], al = a8Init[i * 4 + 3];
    let rr = CR * a + r * ia + 128; rr = (rr + (rr >>> 8)) >>> 8;
    let rg = CG * a + g * ia + 128; rg = (rg + (rg >>> 8)) >>> 8;
    let rb = CB * a + b * ia + 128; rb = (rb + (rb >>> 8)) >>> 8;
    expA8[i * 4 + 0] = rr; expA8[i * 4 + 1] = rg; expA8[i * 4 + 2] = rb; expA8[i * 4 + 3] = al;
    expGray[i] = (77 * rr + 150 * rg + 29 * rb + 128) >>> 8;
  }
}

const edKP = generateKeyPairSync("ed25519");
const edPubRaw = edKP.publicKey.export({ format: "der", type: "spki" }).subarray(12);
const edMsg16k = new Uint8Array(16384);
for (let i = 0; i < edMsg16k.length; i++) edMsg16k[i] = ((i * 53 + 7) ^ (i >> 5)) & 0xff;
const edCases = [
  ["empty", new Uint8Array(0)],
  ["short", Buffer.from("kwfex-z3-ed25519-rfc8032-zero-copy")],
  ["16KiB", edMsg16k],
].map(([name, m]) => [name, m, sign(null, m, edKP.privateKey)]);

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  /* 3a. Synthetic v32 contract check */
  {
    const { d } = emitGuestVAVariants(synV32, {
      tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true,
    });
    ok(d.report.verification.ok === true, `${label} v32 verifier ok`);
    if (outDir) writeFileSync(join(outDir, `backing_v32_mode_d_${label}.wasm`), d.wasm);
    const mod = new WebAssembly.Module(d.wasm);
    ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
      `${label} v32 exact 12 imports`);
    const h = new MockHost(isMem64, shared, maxPages);
    const ex = new WebAssembly.Instance(mod, h.imports()).exports;
    const priv = new Uint8Array(ex.memory.buffer);
    const VA = 0x80_0100_0000n;
    const init = new Uint8Array(4096);
    for (let i = 0; i < 4096; i++) init[i] = (i * 29 + 0xa3) & 0xff;
    const rwOff = h.mapRange(VA, 4096);
    h.writeBytes(VA, init);
    for (const off of [0, 1, 3, 7, 15, 4092]) {
      priv.fill(0xff, 2048, 2064);
      ok(ex.v32_load_to_priv(VA, off, 2048) === 0, `${label} load_v32 off=${off} ok`);
      for (let k = 0; k < 4; k++) ok(priv[2048 + k] === init[off + k], `${label} load_v32 byte[${k}]`);
      for (let k = 4; k < 16; k++) ok(priv[2048 + k] === 0, `${label} load_v32 upper byte[${k}] === 0`);
    }
    for (const off of [0, 1, 3, 7, 15, 4092]) {
      const snap = h.bytes().slice(rwOff, rwOff + 4096);
      priv.set([0xaa, 0xbb, 0xcc, 0xdd, 0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8], 1024);
      ok(ex.v32_store_from_priv(VA, off, 1024) === 0, `${label} store_v32 off=${off} ok`);
      const cur = h.bytes();
      for (let k = 0; k < 4; k++) ok(cur[rwOff + off + k] === priv[1024 + k], `${label} store_v32 byte[${k}]`);
      for (let i = 0; i < 4096; i++) {
        if (i >= off && i < off + 4) continue;
        ok(cur[rwOff + i] === snap[i], `${label} store_v32 neighbor[${i}] untouched`);
      }
    }
    ok(h.loadU8Calls === 0 && h.stores === 0, `${label} v32 warm zero slow calls`);
  }

  /* 3b. Real consumer: alpha8, gray8, and RFC 8032 Ed25519 */
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} consumer exact 12 imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  const VA_A8_DST = 0x80_0100_0000n;
  const VA_A8_MSK = 0x80_0110_0000n;
  const VA_GRAY   = 0x80_0120_0000n;
  const VA_ED_PK  = 0x80_0130_0000n;
  const VA_ED_SIG = 0x80_0140_0000n;
  const VA_ED_MSG = 0x80_0150_0000n;
  const VA_COW    = 0x80_0160_0000n;
  const VA_CODE   = 0x80_0170_0000n;

  h.mapRange(VA_A8_DST, 16384); h.writeBytes(VA_A8_DST, a8Init);
  h.mapRange(VA_A8_MSK, 4096);  h.writeBytes(VA_A8_MSK, a8Mask);
  h.mapRange(VA_GRAY, 16384);
  h.mapRange(VA_ED_PK, 4096);
  h.mapRange(VA_ED_SIG, 4096);
  h.mapRange(VA_ED_MSG, 16384);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_alpha8_blend_v32_guestva(VA_A8_DST, VA_A8_MSK, COLOR_RGBA, PIX_N) === 0, `${label} alpha8 ok`);
  ok(Buffer.from(h.readBytes(VA_A8_DST, PIX_N * 4)).equals(Buffer.from(expA8)), `${label} alpha8 exact (incl tail)`);
  ok(ex.portable_rgba_to_gray8_v32_guestva(VA_GRAY, VA_A8_DST, PIX_N) === 0, `${label} gray8 ok`);
  ok(Buffer.from(h.readBytes(VA_GRAY, PIX_N)).equals(Buffer.from(expGray)), `${label} gray8 exact (incl tail)`);
  const gfxHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(gfxHits === 4 && h.loadU8Calls === 0, `${label} alpha8+gray8 hits=${gfxHits} load_u8=0`);
  ok(ex.portable_alpha8_blend_v32_guestva(VA_COW, VA_A8_MSK, COLOR_RGBA, 4096) === -5 &&
     ex.portable_alpha8_blend_v32_guestva(VA_CODE, VA_A8_MSK, COLOR_RGBA, 4096) === -6 &&
     ex.portable_rgba_to_gray8_v32_guestva(VA_COW + 12288n, VA_A8_DST, 64) === -5 &&
     ex.portable_rgba_to_gray8_v32_guestva(VA_CODE + 12288n, VA_A8_DST, 64) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} alpha8/gray8 COW_RO=-5 code_flag=-6 zero mutation`);

  /* Ed25519 verify */
  h.loadU8Calls = 0;
  h.writeBytes(VA_ED_PK, edPubRaw);
  for (const [name, msg, sig] of edCases) {
    h.writeBytes(VA_ED_SIG, sig);
    if (msg.length > 0) h.writeBytes(VA_ED_MSG, msg);
    ok(ex.portable_ed25519_verify_guestva(VA_ED_PK, VA_ED_SIG, VA_ED_MSG, msg.length) === 0,
      `${label} Ed25519 ${name} valid === 0`);
    const badSig = Uint8Array.from(sig); badSig[10] ^= 0x01;
    h.writeBytes(VA_ED_SIG, badSig);
    ok(ex.portable_ed25519_verify_guestva(VA_ED_PK, VA_ED_SIG, VA_ED_MSG, msg.length) === -8,
      `${label} Ed25519 ${name} tampered sig rejected (-8)`);
    h.writeBytes(VA_ED_SIG, sig);
  }
  const badMsg = Uint8Array.from(edMsg16k); badMsg[8191] ^= 0x80;
  h.writeBytes(VA_ED_MSG, badMsg);
  ok(ex.portable_ed25519_verify_guestva(VA_ED_PK, VA_ED_SIG, VA_ED_MSG, badMsg.length) === -8,
    `${label} Ed25519 tampered 16KiB msg rejected (-8)`);
  const badPk = Uint8Array.from(edPubRaw); badPk[5] ^= 0x01;
  h.writeBytes(VA_ED_PK, badPk);
  h.writeBytes(VA_ED_MSG, edMsg16k);
  ok(ex.portable_ed25519_verify_guestva(VA_ED_PK, VA_ED_SIG, VA_ED_MSG, edMsg16k.length) === -8,
    `${label} Ed25519 tampered pubkey rejected (-8)`);
  ok(h.loadU8Calls === 0 && h.stores === 0, `${label} Ed25519 warm zero slow calls`);

  summary[label] = { ok: true, gfxHits, ed25519: "RFC8032+node_crypto_EXACT" };
}

const report = {
  schema: "kwfex-z3-backing-v32-alpha8-ed25519-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_BACKING_V32_AND_ALPHA8_ED25519_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared load_v32=v128.load32_zero store_v32=v128.store32_lane0 alpha8_gray8(hits=${summary.up64.gfxHits}) ed25519=EXACT(tamper=-8) imports=12`);

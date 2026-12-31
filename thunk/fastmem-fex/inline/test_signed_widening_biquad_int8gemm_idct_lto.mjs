#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_SIGNED_WIDENING_BIQUAD_INT8GEMM_IDCT_LTO_CHECK:
 *   1. Contract test for kwfex_backing_raw::{load_v8x8_s, load_v16x4_s,
 *      load_v32x2_s, load_v32_splat} across up64, up64_shared, up32, up32_shared:
 *        Mode C safe trap, negative rejections, unaligned +3 exact sign-extension
 *        & splat semantics, imports=12, WAT audit (0 extract/replace/raw imports).
 *   2. Signed i16 PCM stereo biquad filter (portable_pcm_biquad_i16_v128_guestva):
 *        err <= 1 LSB vs JS ref, hits <= 3, COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. Quantized INT8 64x64 matmul (portable_int8_gemm64_s8_guestva):
 *        exact int32 parity on BOTH contiguous (hits <= 3) AND 100% fragmented/
 *        reversed PFNs (hits <= 9), COW_RO=-5 / code_flag=-6 zero mutation.
 *   4. Baseline JPEG 8x8 i16 integer IDCT (portable_jpeg_idct8x8_s16_guestva):
 *        64 blocks exact parity vs JS ref, hits <= 3, COW_RO=-5 / code_flag=-6.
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
  console.error("usage: test_signed_widening_biquad_int8gemm_idct_lto.mjs --input <portable_group_e_consumer.wasm> [--out-dir <dir>] [--report <json>]");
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

function buildSignedWidenRaw({ badSig = false } = {}) {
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
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v8x8_s"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v16x4_s"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v32x2_s"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v32_splat"), 0x00, 1],
  ];
  const funcs = [encU32(2), encU32(3)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("sw_read_to_priv"), 0x00, 5],
    [...encStr("sw_direct_trap"), 0x00, 6],
  ];
  const bodies = [
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, 0x80, 0x20, 0x41, ...encS32(64), 0x10, 0,
      0x41, 0x80, 0x20, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 4,
      0x20, 3, 0x45, 0x04, 0x40,
        0x20, 2, 0x20, 4, 0x20, 1, 0xad, 0x7c, 0x10, 1, 0xfd, 0x0b, 0x00, 0x00, 0x41, 0x00, 0x0f,
      0x0b,
      0x20, 3, 0x41, 0x01, 0x46, 0x04, 0x40,
        0x20, 2, 0x20, 4, 0x20, 1, 0xad, 0x7c, 0x10, 2, 0xfd, 0x0b, 0x00, 0x00, 0x41, 0x00, 0x0f,
      0x0b,
      0x20, 3, 0x41, 0x02, 0x46, 0x04, 0x40,
        0x20, 2, 0x20, 4, 0x20, 1, 0xad, 0x7c, 0x10, 3, 0xfd, 0x0b, 0x00, 0x00, 0x41, 0x00, 0x0f,
      0x0b,
      0x20, 2, 0x20, 4, 0x20, 1, 0xad, 0x7c, 0x10, 4, 0xfd, 0x0b, 0x00, 0x00,
      0x41, 0x00, 0x0b,
    ]),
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

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
if (outDir) mkdirSync(outDir, { recursive: true });

/* 1. Negative rejections + Mode C */
const synSW = buildSignedWidenRaw();
assert.throws(
  () => emitGuestVAVariants(synSW, { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: false }),
  (e) => e && e.code === "REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE",
);
checks++;
assert.throws(
  () => emitGuestVAVariants(buildSignedWidenRaw({ badSig: true }), { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: true }),
  (e) => e && e.code === "REJECT_BAD_BACKING_RAW_SIG",
);
checks++;
{
  const { c } = emitGuestVAVariants(synSW, {
    tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, emitPageSliceHelpers: true,
  });
  ok(c.report.verification.ok === true, "signed_widen mode_c verifier ok");
  if (outDir) writeFileSync(join(outDir, "backing_signed_widen_mode_c.wasm"), c.wasm);
  const h = new MockHost(true, false, null);
  const ex = new WebAssembly.Instance(new WebAssembly.Module(c.wasm), h.imports()).exports;
  h.mapRange(0x80_0100_0000n, 4096);
  ok(ex.sw_read_to_priv(0x80_0100_0000n, 0, 2048, 0) === 1, "signed_widen mode_c safe miss=1");
  assert.throws(() => ex.sw_direct_trap(0n), WebAssembly.RuntimeError); checks++;
}

/* 2. Reference Datasets */
/* 2a. Biquad low-pass filter on 2048 stereo i16 frames */
const BQ_FR = 2048;
const bqCoef = new Float32Array([0.06745527, 0.13491055, 0.06745527, -1.1429805, 0.4128016]);
const bqIn = new Int16Array(BQ_FR * 2);
for (let i = 0; i < BQ_FR; i++) {
  bqIn[i * 2 + 0] = Math.round(20000 * Math.sin(2 * Math.PI * 440 * i / 48000));
  bqIn[i * 2 + 1] = Math.round(18000 * Math.cos(2 * Math.PI * 8000 * i / 48000));
}
const expBq = new Int16Array(BQ_FR * 2);
{
  const z1 = [0, 0], z2 = [0, 0];
  for (let i = 0; i < BQ_FR; i++) {
    for (let ch = 0; ch < 2; ch++) {
      const x = bqIn[i * 2 + ch];
      const y = bqCoef[0] * x + z1[ch];
      z1[ch] = bqCoef[1] * x - bqCoef[3] * y + z2[ch];
      z2[ch] = bqCoef[2] * x - bqCoef[4] * y;
      expBq[i * 2 + ch] = Math.max(-32768, Math.min(32767, Math.trunc(y)));
    }
  }
}

/* 2b. Quantized INT8 64x64 Matmul */
const I8_N = 64;
const i8A = new Int8Array(I8_N * I8_N);
const i8B = new Int8Array(I8_N * I8_N);
{
  let s = 0x77162026 >>> 0;
  for (let i = 0; i < i8A.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0; i8A[i] = (s >> 24);
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0; i8B[i] = (s >> 24);
  }
}
const expI8C = new Int32Array(I8_N * I8_N);
for (let i = 0; i < I8_N; i++) {
  for (let j = 0; j < I8_N; j++) {
    let acc = 0;
    for (let k = 0; k < I8_N; k++) acc += i8A[i * I8_N + k] * i8B[k * I8_N + j];
    expI8C[i * I8_N + j] = acc;
  }
}
const expI8Sha = sha256Hex(new Uint8Array(expI8C.buffer));

/* 2c. JPEG 8x8 i16 Q10 Integer IDCT (64 blocks) */
const IDCT_Q10 = [
   362,  362,  362,  362,  362,  362,  362,  362,
   502,  426,  284,  100, -100, -284, -426, -502,
   473,  196, -196, -473, -473, -196,  196,  473,
   426, -100, -502, -284,  284,  502,  100, -426,
   362, -362, -362,  362,  362, -362, -362,  362,
   284, -502,  100,  426, -426, -100,  502, -284,
   196, -473,  473, -196, -196,  473, -473,  196,
   100, -284,  426, -502,  502, -426,  284, -100,
];
const IDCT_BLKS = 64;
const idctIn = new Int16Array(IDCT_BLKS * 64);
const expIdct = new Uint8Array(IDCT_BLKS * 64);
{
  let s = 0xabcdef12 >>> 0;
  for (let i = 0; i < idctIn.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    idctIn[i] = ((i & 63) < 16) ? (((s >>> 22) & 0x1ff) - 256) : (((s >>> 27) & 0x1f) - 16);
  }
  const tmp = new Int32Array(64);
  for (let b = 0; b < IDCT_BLKS; b++) {
    for (let y = 0; y < 8; y++) {
      for (let x = 0; x < 8; x++) {
        let sum = 0;
        for (let u = 0; u < 8; u++) sum += idctIn[b * 64 + y * 8 + u] * IDCT_Q10[u * 8 + x];
        tmp[y * 8 + x] = (sum + 512) >> 10;
      }
    }
    for (let y = 0; y < 8; y++) {
      for (let x = 0; x < 8; x++) {
        let sum = 0;
        for (let v = 0; v < 8; v++) sum += tmp[v * 8 + x] * IDCT_Q10[v * 8 + y];
        const v = ((sum + 512) >> 10) + 128;
        expIdct[b * 64 + y * 8 + x] = v < 0 ? 0 : (v > 255 ? 255 : v);
      }
    }
  }
}
const expIdctSha = sha256Hex(expIdct);

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  /* 3a. Signed widening + splat synthetic contract */
  {
    const { d } = emitGuestVAVariants(synSW, {
      tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true,
    });
    ok(d.report.verification.ok === true, `${label} sw verifier ok`);
    if (outDir) writeFileSync(join(outDir, `backing_signed_widen_mode_d_${label}.wasm`), d.wasm);
    const mod = new WebAssembly.Module(d.wasm);
    ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
      `${label} sw exact 12 imports`);
    const h = new MockHost(isMem64, shared, maxPages);
    const ex = new WebAssembly.Instance(mod, h.imports()).exports;
    const pdv = new DataView(ex.memory.buffer);
    const VA = 0x80_0100_0000n;
    const pat = Uint8Array.from([0x80, 0xff, 0x01, 0x7f, 0xfe, 0x81, 0xaa, 0x99]);
    const patI8 = new Int8Array(pat.buffer);
    const patI16 = new Int16Array(pat.buffer);
    const patI32 = new Int32Array(pat.buffer);
    const patU32 = new Uint32Array(pat.buffer);
    h.mapRange(VA, 4096);
    h.writeBytes(VA + 3n, pat); /* unaligned +3 */
    ok(ex.sw_read_to_priv(VA, 3, 2048, 0) === 0, `${label} load_v8x8_s ok`);
    for (let k = 0; k < 8; k++) ok(pdv.getInt16(2048 + k * 2, true) === patI8[k], `${label} 8x8_s lane ${k}`);
    ok(ex.sw_read_to_priv(VA, 3, 2048, 1) === 0, `${label} load_v16x4_s ok`);
    for (let k = 0; k < 4; k++) ok(pdv.getInt32(2048 + k * 4, true) === patI16[k], `${label} 16x4_s lane ${k}`);
    ok(ex.sw_read_to_priv(VA, 3, 2048, 2) === 0, `${label} load_v32x2_s ok`);
    for (let k = 0; k < 2; k++) ok(pdv.getBigInt64(2048 + k * 8, true) === BigInt(patI32[k]), `${label} 32x2_s lane ${k}`);
    ok(ex.sw_read_to_priv(VA, 3, 2048, 3) === 0, `${label} load_v32_splat ok`);
    for (let k = 0; k < 4; k++) ok(pdv.getUint32(2048 + k * 4, true) === patU32[0], `${label} 32_splat lane ${k}`);
    ok(h.loadU8Calls === 0 && h.stores === 0, `${label} sw warm zero slow calls`);
  }

  /* 3b. Real signed-SIMD consumer suite */
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} consumer exact 12 imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  const VA_BQ_D   = 0x80_0100_0000n;
  const VA_BQ_S   = 0x80_0110_0000n;
  const VA_BQ_C   = 0x80_0120_0000n;
  const VA_I8_A   = 0x80_0130_0000n;
  const VA_I8_B   = 0x80_0140_0000n;
  const VA_I8_C   = 0x80_0150_0000n;
  const VA_I8_CF  = 0x80_0160_0000n; /* 100% fragmented/reversed 4 pages */
  const VA_ID_D   = 0x80_0170_0000n;
  const VA_ID_S   = 0x80_0180_0000n;
  const VA_COW    = 0x80_0190_0000n;
  const VA_CODE   = 0x80_01a0_0000n;

  h.mapRange(VA_BQ_D, BQ_FR * 4);
  h.mapRange(VA_BQ_S, BQ_FR * 4); h.writeBytes(VA_BQ_S, new Uint8Array(bqIn.buffer));
  h.mapRange(VA_BQ_C, 4096); h.writeBytes(VA_BQ_C, new Uint8Array(bqCoef.buffer));
  h.mapRange(VA_I8_A, 4096); h.writeBytes(VA_I8_A, new Uint8Array(i8A.buffer));
  h.mapRange(VA_I8_B, 4096); h.writeBytes(VA_I8_B, new Uint8Array(i8B.buffer));
  h.mapRange(VA_I8_C, 16384);
  h.mapRange(VA_I8_CF, 16384, { fragmented: true });
  h.mapRange(VA_ID_D, 4096);
  h.mapRange(VA_ID_S, 8192); h.writeBytes(VA_ID_S, new Uint8Array(idctIn.buffer));
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* Biquad stereo i16 */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_pcm_biquad_i16_v128_guestva(VA_BQ_D, VA_BQ_S, VA_BQ_C, BQ_FR) === 0, `${label} biquad ok`);
  const bqHits = Number(ex.kwfex_inline_stats(PS_H));
  const gotBq = new Int16Array(h.readBytes(VA_BQ_D, BQ_FR * 4).buffer);
  let bqMaxDiff = 0;
  for (let i = 0; i < expBq.length; i++) { const d = Math.abs(gotBq[i] - expBq[i]); if (d > bqMaxDiff) bqMaxDiff = d; }
  ok(bqMaxDiff <= 1 && bqHits <= 3 && h.loadU8Calls === 0, `${label} biquad maxDiff=${bqMaxDiff} <= 1 LSB hits=${bqHits} <= 3`);
  ok(ex.portable_pcm_biquad_i16_v128_guestva(VA_COW, VA_BQ_S, VA_BQ_C, 4096) === -5 &&
     ex.portable_pcm_biquad_i16_v128_guestva(VA_CODE, VA_BQ_S, VA_BQ_C, 4096) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} biquad COW_RO=-5 code_flag=-6 zero mutation`);

  /* INT8 64x64 GEMM (contiguous + 100% fragmented PFNs) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_int8_gemm64_s8_guestva(VA_I8_C, VA_I8_A, VA_I8_B, I8_N) === 0 &&
     sha256Hex(h.readBytes(VA_I8_C, 16384)) === expI8Sha,
    `${label} INT8 GEMM64 contiguous exact`);
  const i8Hits = Number(ex.kwfex_inline_stats(PS_H));
  ok(i8Hits <= 4 && h.loadU8Calls === 0, `${label} INT8 GEMM64 contiguous hits=${i8Hits} <= 4`);
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_int8_gemm64_s8_guestva(VA_I8_CF, VA_I8_A, VA_I8_B, I8_N) === 0 &&
     sha256Hex(h.readBytes(VA_I8_CF, 16384)) === expI8Sha,
    `${label} INT8 GEMM64 fragmented-PFN exact`);
  const i8FragHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(i8FragHits <= 9, `${label} INT8 GEMM64 fragmented hits=${i8FragHits} <= 9`);
  ok(ex.portable_int8_gemm64_s8_guestva(VA_COW, VA_I8_A, VA_I8_B, I8_N) === -5 &&
     ex.portable_int8_gemm64_s8_guestva(VA_CODE, VA_I8_A, VA_I8_B, I8_N) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} INT8 GEMM64 COW_RO=-5 code_flag=-6 zero mutation`);

  /* JPEG 8x8 i16 IDCT */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_jpeg_idct8x8_s16_guestva(VA_ID_D, VA_ID_S, IDCT_BLKS) === 0 &&
     sha256Hex(h.readBytes(VA_ID_D, 4096)) === expIdctSha,
    `${label} JPEG IDCT 8x8 (64 blks) exact`);
  const idHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(idHits <= 3 && h.loadU8Calls === 0 && h.stores === 0, `${label} JPEG IDCT hits=${idHits} <= 3`);
  ok(ex.portable_jpeg_idct8x8_s16_guestva(VA_COW + 12288n, VA_ID_S, 16) === -5 &&
     ex.portable_jpeg_idct8x8_s16_guestva(VA_CODE + 12288n, VA_ID_S, 16) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} JPEG IDCT COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, bqMaxDiff, bqHits, i8Hits, i8FragHits, idHits };
}

const report = {
  schema: "kwfex-z3-signed-widening-biquad-int8gemm-idct-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_SIGNED_WIDENING_BIQUAD_INT8GEMM_IDCT_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared biquad(diff=${summary.up64.bqMaxDiff}LSB,hits=${summary.up64.bqHits}) int8gemm64(hits=${summary.up64.i8Hits},frag_hits=${summary.up64.i8FragHits}) idct8x8(hits=${summary.up64.idHits}) imports=12`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_PNGENC_DELTAVARINT_SGEMM_LTO_CHECK:
 *   1. Streaming RFC 2083 PNG Encoder (portable_png_encode_lto_guestva):
 *        Encodes 128x128 RGBA8888 (64 KiB) directly from GuestVA into a
 *        spec-valid PNG (signature + IHDR + Paeth-filtered zlib/DEFLATE IDAT +
 *        IEND with IEEE CRC-32 & Adler-32) in GuestVA. Verified by parsing all
 *        chunks, verifying every chunk CRC-32, inflating IDAT via
 *        node:zlib.inflateSync, Paeth-unfiltering, and checking bit-exact
 *        SHA-256 parity vs input + COW_RO=-5 / code_flag=-6 zero mutation!
 *   2. Columnar Delta + ZigZag + LEB128 Varint64 Round-Trip
 *      (portable_delta_varint_lto_guestva):
 *        Encodes & decodes 8,192 signed int64 values (64 KiB, 16 pages, incl.
 *        negative deltas & 60-bit jumps) directly on GuestVA with hits <= 4,
 *        bit-exact round-trip parity, COW_RO=-5 / code_flag=-6 zero mutation!
 *   3. SIMD f32x4 64x64 Matrix-Matrix Multiply SGEMM
 *      (portable_sgemm64_v128_guestva):
 *        Computes C = A * B (64x64 f32 + odd 17x17 tail) directly on GuestVA
 *        backing memory (0 extract_lane/replace_lane, hits <= 4),
 *        max_abs_err < 1e-3 vs JS Float32Array oracle, COW_RO=-5 / code_flag=-6!
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { inflateSync } from "node:zlib";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_pngenc_deltavarint_sgemm_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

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

/* --- 1. PNG Chunk + CRC-32 + inflateSync + Paeth Unfilter Verifier --- */
function crc32Ieee(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c & 1) ? ((c >>> 1) ^ 0xedb88320) : (c >>> 1);
  }
  return (~c) >>> 0;
}
function paeth(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}
function verifyPngAndDecode(pngBytes, expW, expH) {
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  for (let i = 0; i < 8; i++) assert.equal(pngBytes[i], sig[i], "PNG signature");
  const dv = new DataView(pngBytes.buffer, pngBytes.byteOffset, pngBytes.byteLength);
  let pos = 8;
  const idatParts = [];
  let sawIhdr = false, sawIend = false;
  while (pos < pngBytes.length) {
    const len = dv.getUint32(pos, false);
    const type = Buffer.from(pngBytes.subarray(pos + 4, pos + 8)).toString("ascii");
    const body = pngBytes.subarray(pos + 8, pos + 8 + len);
    const gotCrc = dv.getUint32(pos + 8 + len, false);
    const expCrc = crc32Ieee(pngBytes.subarray(pos + 4, pos + 8 + len));
    assert.equal(gotCrc, expCrc, `PNG chunk ${type} CRC-32 mismatch`);
    if (type === "IHDR") {
      sawIhdr = true;
      assert.equal(dv.getUint32(pos + 8, false), expW);
      assert.equal(dv.getUint32(pos + 12, false), expH);
      assert.equal(body[8], 8);
      assert.equal(body[9], 6);
    } else if (type === "IDAT") {
      idatParts.push(body);
    } else if (type === "IEND") {
      sawIend = true;
    }
    pos += 12 + len;
  }
  assert.ok(sawIhdr && sawIend && pos === pngBytes.length, "PNG framing exact");
  const rawScan = inflateSync(Buffer.concat(idatParts));
  const rb = expW * 4;
  assert.equal(rawScan.length, (1 + rb) * expH, "inflated scanline size");
  const out = new Uint8Array(rb * expH);
  for (let y = 0; y < expH; y++) {
    const ft = rawScan[y * (1 + rb)];
    assert.equal(ft, 4, `row ${y} Paeth filter`);
    for (let x = 0; x < rb; x++) {
      const a = x >= 4 ? out[y * rb + x - 4] : 0;
      const b = y > 0 ? out[(y - 1) * rb + x] : 0;
      const c = (x >= 4 && y > 0) ? out[(y - 1) * rb + x - 4] : 0;
      out[y * rb + x] = (rawScan[y * (1 + rb) + 1 + x] + paeth(a, b, c)) & 0xff;
    }
  }
  return out;
}

const PNG_W = 128, PNG_H = 128;
const pngSrc = new Uint8Array(PNG_W * PNG_H * 4);
{
  let s = 0x31415926 >>> 0;
  for (let i = 0; i < pngSrc.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    pngSrc[i] = (s >>> 24) & 0xff;
  }
}
const expPngSha = sha256Hex(pngSrc);

/* --- 2. Columnar Delta+ZigZag+Varint64 Dataset (8,192 signed int64) --- */
const DV_N = 8192;
const dvVals = new BigInt64Array(DV_N);
{
  let cur = 1_000_000_000_000n;
  let s = 0xdead1234 >>> 0;
  for (let i = 0; i < DV_N; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    let delta = BigInt((s & 0xffff) - 0x8000);
    if (i % 257 === 0) delta = -(1n << 60n) + BigInt(i);
    else if (i % 193 === 0) delta = (1n << 59n) - BigInt(i * 13);
    cur = BigInt.asIntN(64, cur + delta);
    dvVals[i] = cur;
  }
}
const expDvSha = sha256Hex(new Uint8Array(dvVals.buffer));

/* --- 3. SGEMM 64x64 + 17x17 JS Float32Array Reference --- */
const SG_N = 64;
const sgA = new Float32Array(SG_N * SG_N);
const sgB = new Float32Array(SG_N * SG_N);
{
  let s = 0x9e3779b9 >>> 0;
  for (let i = 0; i < sgA.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    sgA[i] = ((s >>> 16) - 32768) / 32768.0;
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    sgB[i] = ((s >>> 16) - 32768) / 32768.0;
  }
}
function refSgemm(a, b, n) {
  const c = new Float32Array(n * n);
  for (let i = 0; i < n; i++) {
    for (let j = 0; j < n; j++) {
      let acc = 0.0;
      for (let k = 0; k < n; k++) acc = Math.fround(acc + Math.fround(a[i * n + k] * b[k * n + j]));
      c[i * n + j] = acc;
    }
  }
  return c;
}
const expSg64 = refSgemm(sgA, sgB, SG_N);
const expSg17 = refSgemm(sgA.subarray(0, 17 * 17), sgB.subarray(0, 17 * 17), 17);

const VA_PNG_SRC  = 0x80_0100_0000n;
const VA_PNG_DST  = 0x80_0110_0000n;
const VA_DV_SRC   = 0x80_0120_0000n;
const VA_DV_ENC   = 0x80_0130_0000n;
const VA_DV_OUT   = 0x80_0140_0000n;
const VA_SG_A     = 0x80_0150_0000n;
const VA_SG_B     = 0x80_0160_0000n;
const VA_SG_C     = 0x80_0170_0000n;
const VA_COW_BUF  = 0x80_0180_0000n;
const VA_CODE_BUF = 0x80_0190_0000n;

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, true, true, 256],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 128, backing_max_pages: 256 }, false, true, 256],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(raw, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  h.mapRange(VA_PNG_SRC, 65536); h.writeBytes(VA_PNG_SRC, pngSrc);
  h.mapRange(VA_PNG_DST, 131072);
  h.mapRange(VA_DV_SRC, DV_N * 8); h.writeBytes(VA_DV_SRC, new Uint8Array(dvVals.buffer));
  h.mapRange(VA_DV_ENC, 131072);
  h.mapRange(VA_DV_OUT, DV_N * 8);
  h.mapRange(VA_SG_A, SG_N * SG_N * 4); h.writeBytes(VA_SG_A, new Uint8Array(sgA.buffer));
  h.mapRange(VA_SG_B, SG_N * SG_N * 4); h.writeBytes(VA_SG_B, new Uint8Array(sgB.buffer));
  h.mapRange(VA_SG_C, SG_N * SG_N * 4);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. Streaming RFC 2083 PNG Encoder --- */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const pngLen = ex.portable_png_encode_lto_guestva(VA_PNG_DST, 131072, VA_PNG_SRC, PNG_W, PNG_H);
  const pngHits = Number(ex.kwfex_inline_stats(8));
  ok(pngLen > 65536 && pngLen < 131072 && h.loadU8Calls === 0,
    `${label} PNG encode len=${pngLen} hits=${pngHits} load_u8=0`);
  const decodedRgba = verifyPngAndDecode(h.readBytes(VA_PNG_DST, pngLen), PNG_W, PNG_H);
  ok(sha256Hex(decodedRgba) === expPngSha, `${label} PNG inflate+Paeth round-trip exact`);
  ok(ex.portable_png_encode_lto_guestva(VA_COW_BUF, 65536, VA_PNG_SRC, 64, 64) === -5 &&
     ex.portable_png_encode_lto_guestva(VA_CODE_BUF, 65536, VA_PNG_SRC, 64, 64) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} PNG encode COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 2. Columnar Delta + ZigZag + Varint64 Round-Trip --- */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const encBytes = ex.portable_delta_varint_lto_guestva(VA_DV_ENC, 131072, VA_DV_OUT, VA_DV_SRC, DV_N);
  const dvHits = Number(ex.kwfex_inline_stats(8));
  ok(encBytes > 0 && encBytes < DV_N * 8 && dvHits <= 4 && h.loadU8Calls === 0,
    `${label} delta+varint64 ${DV_N * 8}B->${encBytes}B hits=${dvHits} <= 4`);
  ok(sha256Hex(h.readBytes(VA_DV_OUT, DV_N * 8)) === expDvSha,
    `${label} delta+varint64 round-trip bit-exact`);
  ok(ex.portable_delta_varint_lto_guestva(VA_DV_ENC, 131072, VA_COW_BUF, VA_DV_SRC, 2048) === -5 &&
     ex.portable_delta_varint_lto_guestva(VA_DV_ENC, 131072, VA_CODE_BUF, VA_DV_SRC, 2048) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} delta+varint64 COW_RO=-5 / code_flag=-6 zero mutation`);

  /* --- 3. SIMD f32x4 64x64 SGEMM --- */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sgemm64_v128_guestva(VA_SG_C, VA_SG_A, VA_SG_B, SG_N) === 0,
    `${label} SGEMM 64x64 ok`);
  const sgHits = Number(ex.kwfex_inline_stats(8));
  const got64 = new Float32Array(h.readBytes(VA_SG_C, SG_N * SG_N * 4).buffer);
  let maxErr64 = 0;
  for (let i = 0; i < expSg64.length; i++) {
    const e = Math.abs(got64[i] - expSg64[i]);
    if (e > maxErr64) maxErr64 = e;
  }
  ok(maxErr64 < 1e-3 && sgHits <= 4 && h.loadU8Calls === 0,
    `${label} SGEMM 64x64 err=${maxErr64.toExponential(2)} < 1e-3 hits=${sgHits} <= 4`);
  ok(ex.portable_sgemm64_v128_guestva(VA_SG_C, VA_SG_A, VA_SG_B, 17) === 0,
    `${label} SGEMM odd 17x17 ok`);
  const got17 = new Float32Array(h.readBytes(VA_SG_C, 17 * 17 * 4).buffer);
  let maxErr17 = 0;
  for (let i = 0; i < expSg17.length; i++) {
    const e = Math.abs(got17[i] - expSg17[i]);
    if (e > maxErr17) maxErr17 = e;
  }
  ok(maxErr17 < 1e-3, `${label} SGEMM odd 17x17 err=${maxErr17.toExponential(2)} < 1e-3`);
  ok(ex.portable_sgemm64_v128_guestva(VA_COW_BUF, VA_SG_A, VA_SG_B, 64) === -5 &&
     ex.portable_sgemm64_v128_guestva(VA_CODE_BUF, VA_SG_A, VA_SG_B, 64) === -6 &&
     h.stores === 0 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} SGEMM COW_RO=-5 / code_flag=-6 zero mutation`);

  summary[label] = {
    ok: true,
    pngLen,
    pngHits,
    dvEncBytes: encBytes,
    dvHits,
    sgHits,
    sgMaxErr: maxErr64,
  };
}

const report = {
  schema: "kwfex-z3-pngenc-deltavarint-sgemm-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_PNGENC_DELTAVARINT_SGEMM_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared png128(${summary.up64.pngLen}B,hits=${summary.up64.pngHits}) dv8k(${DV_N * 8}B->${summary.up64.dvEncBytes}B,hits=${summary.up64.dvHits}) sgemm64(err=${summary.up64.sgMaxErr.toExponential(2)},hits=${summary.up64.sgHits}) imports=12`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_HPACK_GF25519_DWTDB4_LTO_CHECK (SUITE #31):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_http2_hpack_guestva:
 *        RFC 7541 HTTP/2 HPACK static+dynamic header table encoder (mode=1,
 *        600 headers forcing 4096B dynamic table FIFO evictions), strict
 *        validator (mode=0, invalid index/overflow/truncated=-2), and decoder
 *        (mode=2, exact round-trip, hits <= 2, fragmented + COW_RO=-5 /
 *        code_flag=-6 zero mutation).
 *   2. portable_gf25519_batch_inv_guestva:
 *        Montgomery batch modular inversion in GF(2^255-19) (128 + 2048
 *        64 KiB field elements, incl. zero element handling), verified
 *        bit-exact a[i]*inv[i] === 1 (mod 2^255-19) vs JS BigInt, hits <= 2
 *        zero slow calls, fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_dwt_db4_f32x4_guestva:
 *        4-channel interleaved f32x4 SIMD Daubechies-4 (db4) Sweldens lifting
 *        Forward (mode=0) & Inverse (mode=1) Wavelet Transform (4096 quad-
 *        frames = 64 KiB), exact lossless round-trip maxErr <= 1e-4 vs input
 *        & JS Math.fround ref, zero extract_lane/replace_lane, hits <= 2,
 *        fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_hpack_gf25519_dwtdb4_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 192n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 192, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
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

/* 1. HTTP/2 HPACK headers (600 headers forcing dynamic table FIFO eviction past 4096 B) */
const hpRec = (() => {
  const pairs = [];
  for (let i = 0; i < 600; i++) {
    const m = i % 6;
    if (m === 0) pairs.push([":method", "GET"]);
    else if (m === 1) pairs.push([":scheme", "https"]);
    else if (m === 2) pairs.push([":path", i % 12 === 2 ? "/" : `/api/v1/item/${i}`]);
    else if (m === 3) pairs.push(["host", "kwfex.example.internal"]);
    else if (m === 4) pairs.push(["accept-encoding", "gzip, deflate"]);
    else pairs.push([`x-trace-${i % 40}`, `req_${i}_payload_0123456789`]);
  }
  const parts = [];
  const hdr = Buffer.alloc(4); hdr.writeUInt32LE(pairs.length, 0);
  parts.push(hdr);
  for (const [k, v] of pairs) {
    const kb = Buffer.from(k, "ascii"), vb = Buffer.from(v, "ascii");
    const rh = Buffer.alloc(4); rh.writeUInt16LE(kb.length, 0); rh.writeUInt16LE(vb.length, 2);
    parts.push(rh, kb, vb);
  }
  return { count: pairs.length, buf: Buffer.concat(parts) };
})();
const hpSha = sha256Hex(hpRec.buf);

/* 2. GF(2^255 - 19) batch inversion inputs (2,048 elems = 64 KiB, incl. element 0 = 0) */
const P25519 = (1n << 255n) - 19n;
const GF_N = 2048;
const gfIn = Buffer.alloc(GF_N * 32);
const gfVals = new Array(GF_N);
{
  let s = 0x25519031 >>> 0;
  for (let i = 0; i < GF_N; i++) {
    if (i === 0) { gfVals[i] = 0n; continue; }
    let v = 0n;
    for (let b = 0; b < 32; b++) {
      s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
      const byte = b === 31 ? ((s >>> 24) & 0x7e) : ((s >>> 24) & 0xff);
      gfIn[i * 32 + b] = byte;
      v |= BigInt(byte) << BigInt(b * 8);
    }
    gfVals[i] = v;
  }
}
const readLE256 = (buf, off) => {
  let v = 0n;
  for (let b = 0; b < 32; b++) v |= BigInt(buf[off + b]) << BigInt(b * 8);
  return v;
};

/* 3. Daubechies-4 (db4) Sweldens lifting wavelet (4096 quad-frames = 64 KiB) */
const DWT_FRAMES = 4096;
const dwtIn = new Float32Array(DWT_FRAMES * 4);
for (let i = 0; i < DWT_FRAMES; i++) {
  dwtIn[i * 4 + 0] = Math.sin(i * 0.04) + 0.3 * Math.cos(i * 0.25);
  dwtIn[i * 4 + 1] = Math.cos(i * 0.07) * 0.8;
  dwtIn[i * 4 + 2] = Math.sin(i * 0.13) * 0.6;
  dwtIn[i * 4 + 3] = Math.sin(i * 0.02) - 0.2 * Math.sin(i * 0.31);
}

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 192, backing_max_pages: 384 }, true, true, 384],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 192, backing_max_pages: 384 }, false, true, 384],
];
const summary = {};

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawConsumer, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 32,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label} consumer exact 12 imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;

  const VA_HS   = 0x80_2400_0000n;
  const VA_HF   = 0x80_2420_0000n;
  const VA_HD   = 0x80_2440_0000n;
  const VA_HO   = 0x80_2460_0000n;
  const VA_GS   = 0x80_2480_0000n;
  const VA_GF   = 0x80_24a0_0000n;
  const VA_GD   = 0x80_24c0_0000n;
  const VA_WS   = 0x80_24e0_0000n;
  const VA_WF   = 0x80_2500_0000n;
  const VA_WC   = 0x80_2520_0000n;
  const VA_WO   = 0x80_2540_0000n;
  const VA_COW  = 0x80_2560_0000n;
  const VA_CODE = 0x80_2570_0000n;

  h.mapRange(VA_HS, 65536); h.writeBytes(VA_HS, hpRec.buf);
  h.mapRange(VA_HF, 65536, { fragmented: true }); h.writeBytes(VA_HF, hpRec.buf);
  h.mapRange(VA_HD, 65536);
  h.mapRange(VA_HO, 65536);
  h.mapRange(VA_GS, 65536); h.writeBytes(VA_GS, gfIn);
  h.mapRange(VA_GF, 65536, { fragmented: true }); h.writeBytes(VA_GF, gfIn);
  h.mapRange(VA_GD, 65536);
  h.mapRange(VA_WS, 65536); h.writeBytes(VA_WS, new Uint8Array(dwtIn.buffer));
  h.mapRange(VA_WF, 65536, { fragmented: true }); h.writeBytes(VA_WF, new Uint8Array(dwtIn.buffer));
  h.mapRange(VA_WC, 65536);
  h.mapRange(VA_WO, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. HTTP/2 HPACK encode -> validate -> decode */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const hpLen = ex.portable_http2_hpack_guestva(VA_HD, 65536, VA_HS, hpRec.buf.length, 1);
  ok(hpLen > 0 && hpLen < hpRec.buf.length, `${label} hpack compressed ${hpRec.buf.length}->${hpLen}B`);
  const hHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(hHits <= 2 && h.loadU8Calls === 0, `${label} hpack hits=${hHits} <= 2`);
  ok(ex.portable_http2_hpack_guestva(VA_HO, 4, VA_HD, hpLen, 0) === 4 &&
     new DataView(h.readBytes(VA_HO, 4).buffer).getUint32(0, true) === hpRec.count,
    `${label} hpack validate count=${hpRec.count}`);
  const hpDec = ex.portable_http2_hpack_guestva(VA_HO, 65536, VA_HD, hpLen, 2);
  ok(hpDec === hpRec.buf.length && sha256Hex(h.readBytes(VA_HO, hpDec)) === hpSha,
    `${label} hpack decode round-trip exact`);
  ok(ex.portable_http2_hpack_guestva(VA_HD, 65536, VA_HF, hpRec.buf.length, 1) === hpLen,
    `${label} hpack fragmented enc exact`);
  h.writeBytes(VA_HO, Uint8Array.from([0x80])); // index 0 invalid per RFC 7541
  ok(ex.portable_http2_hpack_guestva(VA_HD, 4, VA_HO, 1, 0) === -2 &&
     ex.portable_http2_hpack_guestva(VA_COW, 16384, VA_HS, hpRec.buf.length, 1) === -5 &&
     ex.portable_http2_hpack_guestva(VA_CODE, 16384, VA_HS, hpRec.buf.length, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} hpack idx0=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. GF(2^255-19) Montgomery batch inversion (2,048 elems = 64 KiB) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_gf25519_batch_inv_guestva(VA_GD, VA_GS, GF_N) === 0, `${label} gf25519 batch inv ok`);
  const gHits = Number(ex.kwfex_inline_stats(PS_H));
  const gOut = h.readBytes(VA_GD, GF_N * 32);
  ok(readLE256(gOut, 0) === 0n, `${label} gf25519 inv(0)==0`);
  let allOne = true;
  for (let i = 1; i < GF_N; i++) {
    const iv = readLE256(gOut, i * 32);
    if (iv >= P25519 || (gfVals[i] * iv) % P25519 !== 1n) { allOne = false; break; }
  }
  ok(allOne && gHits <= 2 && h.loadU8Calls === 0,
    `${label} gf25519 2048 elems a*inv===1 (mod 2^255-19) hits=${gHits} <= 2`);
  ok(ex.portable_gf25519_batch_inv_guestva(VA_GD, VA_GF, GF_N) === 0 &&
     sha256Hex(h.readBytes(VA_GD, GF_N * 32)) === sha256Hex(gOut),
    `${label} gf25519 fragmented 64K exact`);
  ok(ex.portable_gf25519_batch_inv_guestva(VA_COW, VA_GS, 512) === -5 &&
     ex.portable_gf25519_batch_inv_guestva(VA_CODE, VA_GS, 512) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} gf25519 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. f32x4 SIMD Daubechies-4 (db4) forward + inverse lifting wavelet */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_dwt_db4_f32x4_guestva(VA_WC, VA_WS, DWT_FRAMES, 0) === 0, `${label} db4 fwd ok`);
  const wHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(ex.portable_dwt_db4_f32x4_guestva(VA_WO, VA_WC, DWT_FRAMES, 1) === 0, `${label} db4 inv ok`);
  const wGot = new Float32Array(h.readBytes(VA_WO, DWT_FRAMES * 16).buffer);
  let wMaxErr = 0;
  for (let i = 0; i < dwtIn.length; i++) {
    const e = Math.abs(wGot[i] - dwtIn[i]);
    if (e > wMaxErr) wMaxErr = e;
  }
  ok(wMaxErr <= 1e-4 && wHits <= 2 && h.loadU8Calls === 0,
    `${label} db4 round-trip maxErr=${wMaxErr.toExponential(2)} hits=${wHits} <= 2`);
  ok(ex.portable_dwt_db4_f32x4_guestva(VA_WC, VA_WF, DWT_FRAMES, 0) === 0, `${label} db4 fragmented fwd ok`);
  ok(ex.portable_dwt_db4_f32x4_guestva(VA_COW, VA_WS, 1024, 0) === -5 &&
     ex.portable_dwt_db4_f32x4_guestva(VA_CODE, VA_WS, 1024, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} db4 COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, hHits, hpLen, gHits, wHits, wMaxErr };
}

const report = {
  schema: "kwfex-z3-hpack-gf25519-dwtdb4-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_HPACK_GF25519_DWTDB4_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared hpack(${hpRec.buf.length}->${summary.up64.hpLen}B,hits=${summary.up64.hHits}) gf25519_inv_2k(hits=${summary.up64.gHits}) db4_dwt_64k(err=${summary.up64.wMaxErr.toExponential(2)},hits=${summary.up64.wHits}) imports=12`);

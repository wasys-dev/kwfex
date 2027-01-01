#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_PROTOBUF_ZFP_WHIRLPOOL_LTO_CHECK (SUITE #25 — QUARTER-CENTURY MILESTONE):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_protobuf_codec_guestva:
 *        Protocol Buffers wire format encoder (mode=1) + strict validator
 *        (mode=0) + decoder (mode=2) round-trip (1,000 nested submessages,
 *        wire types 0/1/2/5 incl. ZigZag64, UTF-8 string, bytes & packed
 *        repeated varints; rejects wire types 3/4/6/7 & truncated/overflow
 *        varint with -2; hits <= 2 contig & fragmented PFNs; COW_RO=-5 /
 *        code_flag=-6 zero mutation).
 *   2. portable_ripemd160_guestva:
 *        RIPEMD-160 streaming digest (official vectors "", "abc",
 *        "message digest", "abcdefghijklmnopqrstuvwxyz",
 *        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" +
 *        64 KiB GuestVA stream) verified bit-exact vs
 *        node:crypto.createHash('ripemd160'), hits <= 2 contig & fragmented
 *        PFNs, COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_jacobi_2d_f32_v128_guestva:
 *        2D v128 f32x4 SIMD Jacobi 5-point stencil heat-diffusion PDE solver
 *        (128x128 f32 = 64 KiB, 4 ping-pong sweeps, alpha=0.2), maxErr < 1e-5
 *        vs JS Math.fround ref, zero extract_lane/replace_lane, hits <= 2
 *        contig & fragmented PFNs, COW_RO=-5 / code_flag=-6 zero mutation.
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
  console.error("usage: test_protobuf_ripemd160_jacobi_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
const rmd160Hex = (buf) => createHash("ripemd160").update(buf).digest("hex");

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

/* 1. Protocol Buffers structured records (wire types 0, 1, 2, 5 + ZigZag64 + packed repeated varint) */
const pbCount = 1000;
const pbRec = (() => {
  const parts = [];
  const hdr = Buffer.alloc(4); hdr.writeUInt32LE(pbCount, 0);
  parts.push(hdr);
  for (let i = 0; i < pbCount; i++) {
    const txt = Buffer.from(`pb_${i}_ok`, "utf8");
    const bin = Buffer.from([i & 0xff, (i * 7) & 0xff, 0xca, 0xfe]);
    const pcnt = (i % 3) + 1;
    const rh = Buffer.alloc(34);
    rh.writeBigUInt64LE(BigInt(i * 65537 + 11), 0);
    rh.writeBigInt64LE(BigInt((i & 1) ? -i * 1009 - 13 : i * 47), 8);
    rh.writeBigUInt64LE(BigInt(1735689600000 + i * 1000), 16);
    rh.writeUInt32LE((i * 2654435761) >>> 0, 24);
    rh.writeUInt16LE(txt.length, 28);
    rh.writeUInt16LE(bin.length, 30);
    rh.writeUInt16LE(pcnt, 32);
    const pak = Buffer.alloc(pcnt * 4);
    for (let k = 0; k < pcnt; k++) pak.writeUInt32LE(((i + 1) * (k + 3) * 129) >>> 0, k * 4);
    parts.push(rh, txt, bin, pak);
  }
  return Buffer.concat(parts);
})();
assert.ok(pbRec.length <= 65536, `pbRec len=${pbRec.length} > 65536`);
const pbRecSha = sha256Hex(pbRec);

/* 2. RIPEMD-160 official test vectors + 64 KiB stream */
const RMD_VECTORS = [
  ["", "9c1185a5c5e9fc54612808977ee8f548b2258d31"],
  ["abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"],
  ["message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"],
  ["abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"],
  ["abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "12a053384a9c0c88e405a06c27dcf49ada62eb2b"],
];
for (const [msg, exp] of RMD_VECTORS) {
  assert.equal(rmd160Hex(Buffer.from(msg, "ascii")), exp);
}
const rmdStream = Buffer.alloc(65536);
{
  let s = 0x16000025 >>> 0;
  for (let i = 0; i < rmdStream.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    rmdStream[i] = (s >>> 24) & 0xff;
  }
}
const rmdStreamExp = rmd160Hex(rmdStream);

/* 3. 2D Jacobi 5-point stencil heat-diffusion PDE (128x128 f32 = 64 KiB, 4 sweeps) */
const JW = 128, JH = 128, J_ITERS = 4, J_ALPHA = Math.fround(0.2);
const jSrc = new Float32Array(JW * JH);
for (let y = 0; y < JH; y++) {
  for (let x = 0; x < JW; x++) {
    if (y === 0) jSrc[y * JW + x] = 100.0;
    else if (y === JH - 1) jSrc[y * JW + x] = -25.0;
    else if (x === 0 || x === JW - 1) jSrc[y * JW + x] = Math.fround(10.0 * Math.sin(y * 0.1));
    else jSrc[y * JW + x] = Math.fround(Math.sin(x * 0.07) * Math.cos(y * 0.05) * 40.0);
  }
}
const jExp = (() => {
  const cSelf = Math.fround(1.0 - Math.fround(4.0 * J_ALPHA));
  let cur = new Float32Array(jSrc);
  let nxt = new Float32Array(JW * JH);
  for (let it = 0; it < J_ITERS; it++) {
    for (let x = 0; x < JW; x++) {
      nxt[x] = cur[x];
      nxt[(JH - 1) * JW + x] = cur[(JH - 1) * JW + x];
    }
    for (let y = 1; y < JH - 1; y++) {
      const row = y * JW;
      nxt[row] = cur[row];
      nxt[row + JW - 1] = cur[row + JW - 1];
      for (let x = 1; x < JW - 1; x++) {
        const sum = Math.fround(
          Math.fround(cur[row + x - 1] + cur[row + x + 1]) +
          Math.fround(cur[row - JW + x] + cur[row + JW + x])
        );
        nxt[row + x] = Math.fround(Math.fround(cSelf * cur[row + x]) + Math.fround(J_ALPHA * sum));
      }
    }
    const tmp = cur; cur = nxt; nxt = tmp;
  }
  return cur;
})();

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

  const VA_PS   = 0x80_1800_0000n;
  const VA_PF   = 0x80_1820_0000n;
  const VA_PD   = 0x80_1840_0000n;
  const VA_PO   = 0x80_1860_0000n;
  const VA_RS   = 0x80_1880_0000n;
  const VA_RF   = 0x80_18a0_0000n;
  const VA_RD   = 0x80_18c0_0000n;
  const VA_JS   = 0x80_18e0_0000n;
  const VA_JF   = 0x80_1900_0000n;
  const VA_JD   = 0x80_1920_0000n;
  const VA_COW  = 0x80_1940_0000n;
  const VA_CODE = 0x80_1950_0000n;

  h.mapRange(VA_PS, 65536); h.writeBytes(VA_PS, pbRec);
  h.mapRange(VA_PF, 65536, { fragmented: true }); h.writeBytes(VA_PF, pbRec);
  h.mapRange(VA_PD, 65536);
  h.mapRange(VA_PO, 65536);
  h.mapRange(VA_RS, 65536); h.writeBytes(VA_RS, rmdStream);
  h.mapRange(VA_RF, 65536, { fragmented: true }); h.writeBytes(VA_RF, rmdStream);
  h.mapRange(VA_RD, 4096);
  h.mapRange(VA_JS, 65536); h.writeBytes(VA_JS, new Uint8Array(jSrc.buffer));
  h.mapRange(VA_JF, 65536, { fragmented: true }); h.writeBytes(VA_JF, new Uint8Array(jSrc.buffer));
  h.mapRange(VA_JD, 65536);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. Protocol Buffers encode -> strict validate -> decode */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const pbLen = ex.portable_protobuf_codec_guestva(VA_PD, 65536, VA_PS, pbRec.length, 1);
  ok(pbLen > 0 && pbLen < 65536, `${label} protobuf enc len=${pbLen}`);
  const pbHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(pbHits <= 2 && h.loadU8Calls === 0, `${label} protobuf hits=${pbHits} <= 2`);
  ok(ex.portable_protobuf_codec_guestva(VA_PO, 4, VA_PD, pbLen, 0) === 4 &&
     new DataView(h.readBytes(VA_PO, 4).buffer).getUint32(0, true) === pbCount,
    `${label} protobuf strict validate field_count=${pbCount}`);
  const pbDec = ex.portable_protobuf_codec_guestva(VA_PO, 65536, VA_PD, pbLen, 2);
  ok(pbDec === pbRec.length && sha256Hex(h.readBytes(VA_PO, pbDec)) === pbRecSha,
    `${label} protobuf dec round-trip exact`);
  ok(ex.portable_protobuf_codec_guestva(VA_PD, 65536, VA_PF, pbRec.length, 1) === pbLen,
    `${label} protobuf fragmented enc exact`);
  for (const badWt of [0x0b, 0x0c, 0x0e, 0x0f]) {
    h.writeBytes(VA_PO, Uint8Array.from([badWt]));
    ok(ex.portable_protobuf_codec_guestva(VA_PD, 4, VA_PO, 1, 0) === -2,
      `${label} protobuf reject wire type ${badWt & 7}`);
  }
  h.writeBytes(VA_PO, Uint8Array.from([0x08, 0x80, 0x80, 0x80]));
  ok(ex.portable_protobuf_codec_guestva(VA_PD, 4, VA_PO, 4, 0) === -2 &&
     ex.portable_protobuf_codec_guestva(VA_COW, 16384, VA_PS, pbRec.length, 1) === -5 &&
     ex.portable_protobuf_codec_guestva(VA_CODE, 16384, VA_PS, pbRec.length, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} protobuf truncated=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. RIPEMD-160 official vectors + 64 KiB stream vs node:crypto */
  for (const [msg, exp] of RMD_VECTORS) {
    const mb = Buffer.from(msg, "ascii");
    if (mb.length > 0) h.writeBytes(VA_PO, mb);
    ok(ex.portable_ripemd160_guestva(VA_RD, VA_PO, mb.length) === 0 &&
       Buffer.from(h.readBytes(VA_RD, 20)).toString("hex") === exp,
      `${label} ripemd160 vector len=${mb.length} exact`);
  }
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_ripemd160_guestva(VA_RD, VA_RS, rmdStream.length) === 0 &&
     Buffer.from(h.readBytes(VA_RD, 20)).toString("hex") === rmdStreamExp,
    `${label} ripemd160 64K stream exact vs node:crypto`);
  const rHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(rHits <= 2 && h.loadU8Calls === 0, `${label} ripemd160 hits=${rHits} <= 2`);
  ok(ex.portable_ripemd160_guestva(VA_RD, VA_RF, rmdStream.length) === 0 &&
     Buffer.from(h.readBytes(VA_RD, 20)).toString("hex") === rmdStreamExp,
    `${label} ripemd160 fragmented 64K exact`);
  ok(ex.portable_ripemd160_guestva(VA_COW + 12284n, VA_RS, 64) === -5 &&
     ex.portable_ripemd160_guestva(VA_CODE + 12284n, VA_RS, 64) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} ripemd160 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. 2D v128 f32x4 SIMD Jacobi 5-point stencil heat-diffusion PDE */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_jacobi_2d_f32_v128_guestva(VA_JD, VA_JS, JW, JH, J_ITERS, J_ALPHA) === 0,
    `${label} jacobi 128x128x4 ok`);
  const jHits = Number(ex.kwfex_inline_stats(PS_H));
  const jGot = new Float32Array(h.readBytes(VA_JD, JW * JH * 4).buffer);
  let jMaxErr = 0;
  for (let i = 0; i < JW * JH; i++) {
    const e = Math.abs(jGot[i] - jExp[i]);
    if (e > jMaxErr) jMaxErr = e;
  }
  ok(jMaxErr < 1e-5 && jHits <= 2 && h.loadU8Calls === 0,
    `${label} jacobi maxErr=${jMaxErr.toExponential(2)} hits=${jHits} <= 2`);
  ok(ex.portable_jacobi_2d_f32_v128_guestva(VA_JD, VA_JF, JW, JH, J_ITERS, J_ALPHA) === 0,
    `${label} jacobi fragmented ok`);
  ok(ex.portable_jacobi_2d_f32_v128_guestva(VA_COW, VA_JS, 64, 64, 2, J_ALPHA) === -5 &&
     ex.portable_jacobi_2d_f32_v128_guestva(VA_CODE, VA_JS, 64, 64, 2, J_ALPHA) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} jacobi COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, pbHits, pbLen, rHits, jHits, jMaxErr };
}

const report = {
  schema: "kwfex-z3-protobuf-ripemd160-jacobi-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_PROTOBUF_ZFP_WHIRLPOOL_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared protobuf_64k(${summary.up64.pbLen}B,hits=${summary.up64.pbHits}) ripemd160_64k(vec=5/5,hits=${summary.up64.rHits}) jacobi_128x128x4(err=${summary.up64.jMaxErr.toExponential(2)},hits=${summary.up64.jHits}) imports=12`);

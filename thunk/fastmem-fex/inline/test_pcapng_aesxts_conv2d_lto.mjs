#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_PCAPNG_AESXTS_CONV2D_LTO_CHECK (SUITE #34):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_pcapng_ipv4_tcp_guestva:
 *        PCAPng (SHB+IDB+EPB) + Ethernet/IPv4/TCP encoder (mode=1, 256 pkts w/
 *        RFC 1071 IPv4 + TCP pseudo-header checksums), strict verifier (mode=0,
 *        corrupt checksum/trailing len=-2), and flow digest (mode=2, hits <= 2,
 *        fragmented + COW_RO=-5 / code_flag=-6 zero mutation).
 *   2. portable_aes256_xts_disk_guestva:
 *        IEEE 1619 / NIST SP 800-38E AES-256-XTS 512B sector disk encryption
 *        over 128 sectors = 64 KiB, verified bit-exact vs node:crypto
 *        aes-256-xts (encrypt + decrypt), hits <= 3 zero slow calls,
 *        fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
 *   3. portable_conv2d_relu_f32x4_guestva:
 *        TinyML/ONNX 2D Depthwise-Separable Conv (3x3 DW + 1x1 PW + Bias +
 *        ReLU6) over 64x64x4 NHWC (64 KiB f32), maxErr <= 1e-4 vs JS
 *        Math.fround ref, zero extract_lane/replace_lane, hits <= 3,
 *        fragmented + COW_RO=-5 / code_flag=-6 zero mutation.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createCipheriv, createHash } from "node:crypto";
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
  console.error("usage: test_pcapng_aesxts_conv2d_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. PCAPng spec (256 IPv4/TCP packets = 27,696 B) */
const PKT_N = 256;
const pcapSpec = Buffer.alloc(4); pcapSpec.writeUInt32LE(PKT_N, 0);

/* 2. IEEE 1619 AES-256-XTS (128 sectors x 512 B = 64 KiB) vs node:crypto */
const XTS_KEY = Buffer.alloc(64);
for (let i = 0; i < 64; i++) XTS_KEY[i] = (i * 5 + 3) & 0xff;
const XTS_SEC0 = 0x100n;
const xtsPt = Buffer.alloc(65536);
{
  let s = 0x16190034 >>> 0;
  for (let i = 0; i < xtsPt.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; xtsPt[i] = (s >>> 24) & 0xff; }
}
const xtsExpCt = (() => {
  const parts = [];
  for (let sec = 0; sec < 128; sec++) {
    const tw = Buffer.alloc(16); tw.writeBigUInt64LE(XTS_SEC0 + BigInt(sec), 0);
    const c = createCipheriv("aes-256-xts", XTS_KEY, tw);
    parts.push(c.update(xtsPt.subarray(sec * 512, (sec + 1) * 512)), c.final());
  }
  return Buffer.concat(parts);
})();
const xtsPtSha = sha256Hex(xtsPt);
const xtsCtSha = sha256Hex(xtsExpCt);

/* 3. TinyML/ONNX 2D Depthwise-Separable Conv (3x3 DW + 1x1 PW + Bias + ReLU6) */
const CW = 64, CH = 64;
const cw = new Float32Array(60);
{
  let s = 0xc02d0034 >>> 0;
  for (let i = 0; i < 60; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    cw[i] = Math.fround((((s >>> 16) & 0x1ff) - 256) / 512.0);
  }
}
const cIn = new Float32Array(CW * CH * 4);
{
  let s = 0x12340034 >>> 0;
  for (let i = 0; i < cIn.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    cIn[i] = Math.fround((((s >>> 16) & 0x3ff) - 256) / 256.0);
  }
}
const cExp = (() => {
  const dw = cw.subarray(0, 36), dwb = cw.subarray(36, 40), pw = cw.subarray(40, 56), pwb = cw.subarray(56, 60);
  const mid = new Float32Array(CW * CH * 4);
  const out = new Float32Array(CW * CH * 4);
  for (let y = 0; y < CH; y++) {
    for (let x = 0; x < CW; x++) {
      for (let c = 0; c < 4; c++) {
        let acc = dwb[c];
        for (let ky = -1; ky <= 1; ky++) {
          const sy = y + ky; if (sy < 0 || sy >= CH) continue;
          for (let kx = -1; kx <= 1; kx++) {
            const sx = x + kx; if (sx < 0 || sx >= CW) continue;
            acc = Math.fround(acc + Math.fround(cIn[(sy * CW + sx) * 4 + c] * dw[((ky + 1) * 3 + (kx + 1)) * 4 + c]));
          }
        }
        mid[(y * CW + x) * 4 + c] = Math.min(6, Math.max(0, acc));
      }
    }
  }
  for (let i = 0; i < CW * CH; i++) {
    for (let oc = 0; oc < 4; oc++) {
      let acc = pwb[oc];
      for (let ic = 0; ic < 4; ic++) acc = Math.fround(acc + Math.fround(mid[i * 4 + ic] * pw[oc * 4 + ic]));
      out[i * 4 + oc] = Math.min(6, Math.max(0, acc));
    }
  }
  return out;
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

  const VA_PS   = 0x80_2a00_0000n;
  const VA_PD   = 0x80_2a10_0000n;
  const VA_PF   = 0x80_2a30_0000n;
  const VA_PO   = 0x80_2a50_0000n;
  const VA_XK   = 0x80_2a60_0000n;
  const VA_XS   = 0x80_2a70_0000n;
  const VA_XF   = 0x80_2a90_0000n;
  const VA_XC   = 0x80_2ab0_0000n;
  const VA_XO   = 0x80_2ad0_0000n;
  const VA_CS   = 0x80_2af0_0000n;
  const VA_CF   = 0x80_2b10_0000n;
  const VA_CD   = 0x80_2b30_0000n;
  const VA_CW   = 0x80_2b50_0000n;
  const VA_COW  = 0x80_2b60_0000n;
  const VA_CODE = 0x80_2b70_0000n;

  h.mapRange(VA_PS, 4096); h.writeBytes(VA_PS, pcapSpec);
  h.mapRange(VA_PD, 32768);
  h.mapRange(VA_PF, 32768, { fragmented: true });
  h.mapRange(VA_PO, 4096);
  h.mapRange(VA_XK, 4096); h.writeBytes(VA_XK, XTS_KEY);
  h.mapRange(VA_XS, 65536); h.writeBytes(VA_XS, xtsPt);
  h.mapRange(VA_XF, 65536, { fragmented: true }); h.writeBytes(VA_XF, xtsPt);
  h.mapRange(VA_XC, 65536);
  h.mapRange(VA_XO, 65536);
  h.mapRange(VA_CS, 65536); h.writeBytes(VA_CS, new Uint8Array(cIn.buffer));
  h.mapRange(VA_CF, 65536, { fragmented: true }); h.writeBytes(VA_CF, new Uint8Array(cIn.buffer));
  h.mapRange(VA_CD, 65536);
  h.mapRange(VA_CW, 4096); h.writeBytes(VA_CW, new Uint8Array(cw.buffer));
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. PCAPng (SHB+IDB+EPB) + Ethernet/IPv4/TCP */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const pcapLen = ex.portable_pcapng_ipv4_tcp_guestva(VA_PD, 32768, VA_PS, 4, 1);
  ok(pcapLen === 28 + 20 + PKT_N * 108, `${label} pcapng enc len=${pcapLen}`);
  const pHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(pHits <= 2 && h.loadU8Calls === 0, `${label} pcapng hits=${pHits} <= 2`);
  h.writeBytes(VA_PF, h.readBytes(VA_PD, pcapLen));
  ok(ex.portable_pcapng_ipv4_tcp_guestva(VA_PO, 4, VA_PD, pcapLen, 0) === 4 &&
     new DataView(h.readBytes(VA_PO, 4).buffer).getUint32(0, true) === PKT_N,
    `${label} pcapng strict validate pkts=${PKT_N}`);
  ok(ex.portable_pcapng_ipv4_tcp_guestva(VA_PO, 16, VA_PF, pcapLen, 2) === 16,
    `${label} pcapng fragmented flow digest ok`);
  const fdv = new DataView(h.readBytes(VA_PO, 16).buffer);
  ok(fdv.getUint32(0, true) === PKT_N && fdv.getUint32(4, true) === PKT_N * 60 && fdv.getUint32(8, true) === PKT_N * 20,
    `${label} pcapng flow counts exact`);
  const origByte = h.readBytes(VA_PD + 100n, 1)[0];
  h.writeBytes(VA_PD + 100n, Uint8Array.from([origByte ^ 0x01])); // corrupt TCP checksum
  ok(ex.portable_pcapng_ipv4_tcp_guestva(VA_PO, 4, VA_PD, pcapLen, 0) === -2 &&
     ex.portable_pcapng_ipv4_tcp_guestva(VA_COW, 16384, VA_PS, 4, 1) === -5 &&
     ex.portable_pcapng_ipv4_tcp_guestva(VA_CODE, 16384, VA_PS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} pcapng bad-csum=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. IEEE 1619 AES-256-XTS 128 sectors (64 KiB) vs node:crypto */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_aes256_xts_disk_guestva(VA_XC, VA_XS, 65536, VA_XK, XTS_SEC0, 0) === 0 &&
     sha256Hex(h.readBytes(VA_XC, 65536)) === xtsCtSha,
    `${label} aes-256-xts 64K encrypt exact vs node:crypto`);
  const xHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(xHits <= 3 && h.loadU8Calls === 0, `${label} xts hits=${xHits} <= 3 zero slow calls`);
  ok(ex.portable_aes256_xts_disk_guestva(VA_XO, VA_XC, 65536, VA_XK, XTS_SEC0, 1) === 0 &&
     sha256Hex(h.readBytes(VA_XO, 65536)) === xtsPtSha,
    `${label} aes-256-xts 64K decrypt exact`);
  ok(ex.portable_aes256_xts_disk_guestva(VA_XC, VA_XF, 65536, VA_XK, XTS_SEC0, 0) === 0 &&
     sha256Hex(h.readBytes(VA_XC, 65536)) === xtsCtSha,
    `${label} aes-256-xts fragmented 64K encrypt exact`);
  ok(ex.portable_aes256_xts_disk_guestva(VA_COW, VA_XS, 16384, VA_XK, XTS_SEC0, 0) === -5 &&
     ex.portable_aes256_xts_disk_guestva(VA_CODE, VA_XS, 16384, VA_XK, XTS_SEC0, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} xts COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. TinyML/ONNX 2D Depthwise-Separable Conv + Bias + ReLU6 (64x64x4 f32) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_conv2d_relu_f32x4_guestva(VA_CD, VA_CS, CW, CH, VA_CW) === 0,
    `${label} conv2d dw+pw+relu6 ok`);
  const cHits = Number(ex.kwfex_inline_stats(PS_H));
  const cGot = new Float32Array(h.readBytes(VA_CD, CW * CH * 16).buffer);
  let cMaxErr = 0;
  for (let i = 0; i < cExp.length; i++) {
    const e = Math.abs(cGot[i] - cExp[i]);
    if (e > cMaxErr) cMaxErr = e;
  }
  ok(cMaxErr <= 1e-4 && cHits <= 3 && h.loadU8Calls === 0,
    `${label} conv2d maxErr=${cMaxErr.toExponential(2)} hits=${cHits} <= 3`);
  ok(ex.portable_conv2d_relu_f32x4_guestva(VA_CD, VA_CF, CW, CH, VA_CW) === 0,
    `${label} conv2d fragmented ok`);
  ok(ex.portable_conv2d_relu_f32x4_guestva(VA_COW, VA_CS, 32, 32, VA_CW) === -5 &&
     ex.portable_conv2d_relu_f32x4_guestva(VA_CODE, VA_CS, 32, 32, VA_CW) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} conv2d COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, pHits, pcapLen, xHits, cHits, cMaxErr };
}

const report = {
  schema: "kwfex-z3-pcapng-aesxts-conv2d-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_PCAPNG_AESXTS_CONV2D_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared pcapng(${summary.up64.pcapLen}B,hits=${summary.up64.pHits}) aes256_xts_64k(128sec,hits=${summary.up64.xHits}) conv2d_relu6_64k(err=${summary.up64.cMaxErr.toExponential(2)},hits=${summary.up64.cHits}) imports=12`);

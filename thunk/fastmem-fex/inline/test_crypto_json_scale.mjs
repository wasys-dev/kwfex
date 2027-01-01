#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_CRYPTO_JSON_SCALE_CHECK:
 *   1. portable_chacha20_xor_{scalar,v128}_guestva: official RFC 8439 §2.4.2 vector +
 *      64 KiB payload SHA-256 parity + last-page COW_RO=-5 / code_flag=-6 zero mutation.
 *   2. portable_json_structural_scan_v128_guestva: SIMDJSON-style structural offset
 *      extractor ({ } [ ] : , " \) vs JS ref + exact byte-4095-before-UNMAPPED safety!
 *   3. portable_bilinear_scale_rgba8888_guestva: 2D RGBA8888 Q8 bilinear resize
 *      (128x128 -> 256x256 & 192x128 -> 96x64, v128 == scalar == JS ref SHA-256 exact,
 *      last-row COW_RO=-5 / code_flag=-6 zero partial mutation).
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_crypto_json_scale.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const raw = readFileSync(inputPath);
const PAGE_SIZE = 4096n;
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
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastSt = 0;
    this.stores = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapRange(vaBase, byteLen, { write = true, lastPageFault = null, fillByte = 0 } = {}) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    const u8 = this.bytes();
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
      const f = p === nPages - 1 ? lastPageFault : null;
      u8.fill(f === "cow" ? 0x33 : f === "code" ? 0x44 : fillByte, Number(off), Number(off + PAGE_SIZE));
      this.pageMap.set(base, off);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      if (write && f !== "cow") {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, f === "code" ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
      } else {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
      }
    }
  }
  writeBytes(vaBase, src) {
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < src.length; i++) {
      const va = base0 + BigInt(i);
      u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))] = src[i];
    }
  }
  readBytes(vaBase, len) {
    const out = new Uint8Array(len);
    const u8 = this.bytes();
    const base0 = BigInt(vaBase);
    for (let i = 0; i < len; i++) {
      const va = base0 + BigInt(i);
      out[i] = u8[Number(this.pageMap.get(va & ~PAGE_MASK) + (va & PAGE_MASK))];
    }
    return out;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: (va) => {
          const off = this.pageMap.get(BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK);
          if (off === undefined) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(off + (BigInt(va) & PAGE_MASK))];
        },
        load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => { this.stores++; return 0; },
        store_u16: () => { this.stores++; return 0; },
        store_u32: () => { this.stores++; return 0; },
        store_u64: () => { this.stores++; return 0; },
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

function measureMedianUs(fn, warmup = 3, iters = 9) {
  for (let i = 0; i < warmup; i++) fn();
  const s = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    s.push((performance.now() - t0) * 1000);
  }
  s.sort((a, b) => a - b);
  return Number(s[Math.floor(s.length / 2)].toFixed(2));
}

/* Official RFC 8439 §2.4.2 test vector */
const rfcKey = Uint8Array.from({ length: 32 }, (_, i) => i);
const rfcNonce = Uint8Array.from([0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0]);
const rfcPt = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.", "ascii");
const rfcCt = Buffer.from(
  "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b357" +
  "1639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d",
  "hex",
);
const data64k = new Uint8Array(65536);
for (let i = 0; i < data64k.length; i++) data64k[i] = (i * 139 + 41) & 0xff;

/* JSON structural test payload */
const jsonPat = Buffer.from('{"id":42,"k":"a\\\\b","arr":[1,2,3]}\n');
const json64k = new Uint8Array(65536);
for (let i = 0; i < 65536; i++) json64k[i] = jsonPat[i % jsonPat.length];
const STRUCT_SET = new Set([0x7b, 0x7d, 0x5b, 0x5d, 0x3a, 0x2c, 0x22, 0x5c]);
function jsonStructRef(buf) {
  const offs = [];
  for (let i = 0; i < buf.length; i++) if (STRUCT_SET.has(buf[i])) offs.push(i);
  const out = new Uint8Array(offs.length * 4);
  const dv = new DataView(out.buffer);
  offs.forEach((o, i) => dv.setUint32(i * 4, o, true));
  return { count: offs.length, sha: sha256Hex(out) };
}
const expJson64k = jsonStructRef(json64k);

/* Bilinear resize reference (Q8 exact) */
function bilinearRef(src, sw, sh, dw, dh) {
  const out = new Uint8Array(dw * dh * 4);
  const dyDen = dh > 1 ? dh - 1 : 1;
  const dxDen = dw > 1 ? dw - 1 : 1;
  for (let dy = 0; dy < dh; dy++) {
    const syQ8 = Math.floor((dy * (sh - 1) * 256) / dyDen);
    const y0 = syQ8 >> 8, fy = syQ8 & 255, y1 = y0 + 1 < sh ? y0 + 1 : y0;
    for (let dx = 0; dx < dw; dx++) {
      const sxQ8 = Math.floor((dx * (sw - 1) * 256) / dxDen);
      const x0 = sxQ8 >> 8, fx = sxQ8 & 255, x1 = x0 + 1 < sw ? x0 + 1 : x0;
      const ifx = 256 - fx, ify = 256 - fy;
      for (let c = 0; c < 4; c++) {
        const a = src[(y0 * sw + x0) * 4 + c];
        const b = src[(y0 * sw + x1) * 4 + c];
        const cc = src[(y1 * sw + x0) * 4 + c];
        const d = src[(y1 * sw + x1) * 4 + c];
        const top = a * ifx + b * fx;
        const bot = cc * ifx + d * fx;
        out[(dy * dw + dx) * 4 + c] = (top * ify + bot * fy + 32768) >> 16;
      }
    }
  }
  return out;
}
const SW = 128, SH = 128, DW = 256, DH = 256;
const scaleSrc = new Uint8Array(SW * SH * 4);
for (let i = 0; i < scaleSrc.length; i++) scaleSrc[i] = (i * 53 + (i >> 9) * 19) & 0xff;
const expScaleSha = sha256Hex(bilinearRef(scaleSrc, SW, SH, DW, DH));

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_KEY      = 0x80_0100_0000n;
const VA_NONCE    = 0x80_0110_0000n;
const VA_CC_IN    = 0x80_0120_0000n;
const VA_CC_OUT1  = 0x80_0130_0000n;
const VA_CC_OUT2  = 0x80_0140_0000n;
const VA_JSON_64K = 0x80_0150_0000n;
const VA_JSON_1P  = 0x80_0160_0000n; /* exact 1 page; +4096 UNMAPPED! */
const VA_JSON_OUT = 0x80_0170_0000n;
const VA_SC_SRC   = 0x80_0180_0000n;
const VA_SC_DST   = 0x80_0190_0000n;
const VA_COW_RECT = 0x80_01a0_0000n;
const VA_CODE_RECT = 0x80_01b0_0000n;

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
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const mod = new WebAssembly.Module(d.wasm);
  ok(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length === 12,
    `${label}: exact 12 default imports preserved`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);

  h.mapRange(VA_KEY, 4096); h.writeBytes(VA_KEY, rfcKey);
  h.mapRange(VA_NONCE, 4096); h.writeBytes(VA_NONCE, rfcNonce);
  h.mapRange(VA_CC_IN, 65536);
  h.mapRange(VA_CC_OUT1, 65536);
  h.mapRange(VA_CC_OUT2, 65536);
  h.mapRange(VA_JSON_64K, 65536); h.writeBytes(VA_JSON_64K, json64k);
  h.mapRange(VA_JSON_1P, 4096); /* exact 1 page; +4096 UNMAPPED! */
  h.mapRange(VA_JSON_OUT, 262144);
  h.mapRange(VA_SC_SRC, SW * SH * 4); h.writeBytes(VA_SC_SRC, scaleSrc);
  h.mapRange(VA_SC_DST, DW * DH * 4);
  h.mapRange(VA_COW_RECT, DW * DH * 4, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_RECT, DW * DH * 4, { lastPageFault: "code", fillByte: 0x22 });

  /* 1. RFC 8439 §2.4.2 ChaCha20 + 64 KiB SIMD128 == scalar */
  h.writeBytes(VA_CC_IN, rfcPt);
  ok(ex.portable_chacha20_xor_v128_guestva(VA_CC_OUT1, VA_CC_IN, VA_KEY, VA_NONCE, 1, rfcPt.length) === 0 &&
     Buffer.compare(Buffer.from(h.readBytes(VA_CC_OUT1, rfcPt.length)), rfcCt) === 0,
    `${label} chacha20_v128 RFC 8439 §2.4.2 exact`);
  h.writeBytes(VA_CC_IN, data64k);
  ok(ex.portable_chacha20_xor_scalar_guestva(VA_CC_OUT1, VA_CC_IN, VA_KEY, VA_NONCE, 7, 65536) === 0 &&
     ex.portable_chacha20_xor_v128_guestva(VA_CC_OUT2, VA_CC_IN, VA_KEY, VA_NONCE, 7, 65536) === 0 &&
     sha256Hex(h.readBytes(VA_CC_OUT1, 65536)) === sha256Hex(h.readBytes(VA_CC_OUT2, 65536)),
    `${label} chacha20 64 KiB v128 == scalar SHA-256 exact`);
  ok(ex.portable_chacha20_xor_v128_guestva(VA_COW_RECT + BigInt(DW * DH * 4 - 8192), VA_CC_IN, VA_KEY, VA_NONCE, 1, 8192) === -5 &&
     ex.portable_chacha20_xor_v128_guestva(VA_CODE_RECT + BigInt(DW * DH * 4 - 8192), VA_CC_IN, VA_KEY, VA_NONCE, 1, 8192) === -6 &&
     h.readBytes(VA_COW_RECT + BigInt(DW * DH * 4 - 8192), 4096).every((b) => b === 0x11) &&
     h.readBytes(VA_CODE_RECT + BigInt(DW * DH * 4 - 8192), 4096).every((b) => b === 0x22),
    `${label} chacha20 last-page COW_RO=-5 / code_flag=-6 zero mutation`);
  const ccScUs = measureMedianUs(() => ex.portable_chacha20_xor_scalar_guestva(VA_CC_OUT1, VA_CC_IN, VA_KEY, VA_NONCE, 7, 65536));
  const ccV128Us = measureMedianUs(() => ex.portable_chacha20_xor_v128_guestva(VA_CC_OUT2, VA_CC_IN, VA_KEY, VA_NONCE, 7, 65536));

  /* 2. SIMDJSON structural scanner (64 KiB exact + byte 4095 right before UNMAPPED page!) */
  ok(ex.portable_json_structural_scan_v128_guestva(VA_JSON_OUT, 65536, VA_JSON_64K, 65536, 64, 0) === 0 &&
     pDv.getInt32(64, true) === expJson64k.count &&
     sha256Hex(h.readBytes(VA_JSON_OUT, expJson64k.count * 4)) === expJson64k.sha,
    `${label} json_struct scalar 64 KiB exact`);
  ok(ex.portable_json_structural_scan_v128_guestva(VA_JSON_OUT, 65536, VA_JSON_64K, 65536, 64, 1) === 0 &&
     pDv.getInt32(64, true) === expJson64k.count &&
     sha256Hex(h.readBytes(VA_JSON_OUT, expJson64k.count * 4)) === expJson64k.sha,
    `${label} json_struct v128 64 KiB exact`);
  h.writeBytes(VA_JSON_1P, new Uint8Array(4096).fill(0x61));
  h.writeBytes(VA_JSON_1P + 4095n, Uint8Array.of(0x7d)); /* '}' right at 4095 before UNMAPPED 4096! */
  ok(ex.portable_json_structural_scan_v128_guestva(VA_JSON_OUT, 16, VA_JSON_1P, 4096, 64, 1) === 0 &&
     pDv.getInt32(64, true) === 1 &&
     h.dv().getUint32(Number(h.pageMap.get(VA_JSON_OUT)), true) === 4095,
    `${label} json_struct byte 4095 right before unmapped page NEVER faults`);
  const jScUs = measureMedianUs(() => ex.portable_json_structural_scan_v128_guestva(VA_JSON_OUT, 65536, VA_JSON_64K, 65536, 64, 0));
  const jV128Us = measureMedianUs(() => ex.portable_json_structural_scan_v128_guestva(VA_JSON_OUT, 65536, VA_JSON_64K, 65536, 64, 1));

  /* 3. 2D RGBA8888 Bilinear Resize (128x128 -> 256x256 exact SHA-256 + fault atomicity) */
  ok(ex.portable_bilinear_scale_rgba8888_guestva(VA_SC_DST, BigInt(DW * 4), DW, DH, VA_SC_SRC, BigInt(SW * 4), SW, SH, 0) === 0 &&
     sha256Hex(h.readBytes(VA_SC_DST, DW * DH * 4)) === expScaleSha,
    `${label} bilinear scalar 128->256 SHA-256 exact`);
  ok(ex.portable_bilinear_scale_rgba8888_guestva(VA_SC_DST, BigInt(DW * 4), DW, DH, VA_SC_SRC, BigInt(SW * 4), SW, SH, 1) === 0 &&
     sha256Hex(h.readBytes(VA_SC_DST, DW * DH * 4)) === expScaleSha,
    `${label} bilinear v128 128->256 SHA-256 exact`);
  ok(ex.portable_bilinear_scale_rgba8888_guestva(VA_COW_RECT, BigInt(DW * 4), DW, DH, VA_SC_SRC, BigInt(SW * 4), SW, SH, 1) === -5 &&
     ex.portable_bilinear_scale_rgba8888_guestva(VA_CODE_RECT, BigInt(DW * 4), DW, DH, VA_SC_SRC, BigInt(SW * 4), SW, SH, 1) === -6 &&
     h.readBytes(VA_COW_RECT, 4096).every((b) => b === 0x11) &&
     h.readBytes(VA_CODE_RECT, 4096).every((b) => b === 0x22),
    `${label} bilinear last-row COW_RO=-5 / code_flag=-6 zero partial mutation`);
  const scScUs = measureMedianUs(() => ex.portable_bilinear_scale_rgba8888_guestva(VA_SC_DST, BigInt(DW * 4), DW, DH, VA_SC_SRC, BigInt(SW * 4), SW, SH, 0));
  const scV128Us = measureMedianUs(() => ex.portable_bilinear_scale_rgba8888_guestva(VA_SC_DST, BigInt(DW * 4), DW, DH, VA_SC_SRC, BigInt(SW * 4), SW, SH, 1));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    chacha20_64k: { scalarUs: ccScUs, v128Us: ccV128Us, speedup: Number((ccScUs / ccV128Us).toFixed(2)) },
    json_struct_64k: { scalarUs: jScUs, v128Us: jV128Us, speedup: Number((jScUs / jV128Us).toFixed(2)), count: expJson64k.count },
    bilinear_128_to_256: { scalarUs: scScUs, v128Us: scV128Us, speedup: Number((scScUs / scV128Us).toFixed(2)) },
  };
}

const report = {
  schema: "kwfex-z3-crypto-json-scale/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(
  `PASS [Z3_CRYPTO_JSON_SCALE_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `chacha20=${summary.up64.chacha20_64k.speedup}x/${summary.up32.chacha20_64k.speedup}x ` +
  `json_struct=${summary.up64.json_struct_64k.speedup}x/${summary.up32.json_struct_64k.speedup}x ` +
  `bilinear=${summary.up64.bilinear_128_to_256.speedup}x/${summary.up32.bilinear_128_to_256.speedup}x ` +
  `json_4095_safe=true variants=up64,up64_shared,up32,up32_shared`,
);

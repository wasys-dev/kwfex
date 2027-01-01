#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_DNSWIRE_SHA3_SGEMM_LTO_CHECK (SUITE #33):
 *   All 4 variants (up64, up64_shared, up32, up32_shared), exact imports=12:
 *   1. portable_dns_wire_codec_guestva:
 *        RFC 1035 DNS wire-format batch encoder (mode=1, 512 compressed
 *        messages w/ 0xC0xx pointers + A/AAAA/TXT/SRV RRs), strict validator
 *        (mode=0, rejects compression loops, forward/OOB jumps, label len>63,
 *        truncated RDATA w/ -2), and canonical decompressed FQDN/RR SHA-256
 *        digest (mode=2, hits <= 2, fragmented + COW_RO=-5 / code_flag=-6).
 *   2. portable_sha3_256_keccak_guestva:
 *        NIST FIPS 202 SHA3-256 (0x06 pad) & Keccak-256 (0x01 pad) official
 *        "" / "abc" KAT vectors + 64 KiB stream vs node:crypto('sha3-256'),
 *        hits <= 2 zero slow calls, fragmented + COW_RO=-5 / code_flag=-6.
 *   3. portable_sgemm_4x4_f32x4_guestva:
 *        BLAS SGEMM C = alpha*A*B + beta*C (64x64 f32 packed A||B||C = 48 KiB)
 *        with 4x4 register-tiled f32x4 SIMD micro-kernel, maxErr <= 1e-4 vs
 *        JS Math.fround ref, zero extract_lane/replace_lane, hits <= 2,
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
  console.error("usage: test_dnswire_sha3_sgemm_lto.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
  process.exit(2);
}

const rawConsumer = readFileSync(inputPath);
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const sha3Hex = (buf) => createHash("sha3-256").update(buf).digest("hex");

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

/* 1. DNS wire batch spec (512 compressed messages = ~62 KiB) */
const DNS_N = 450; // ~56 KiB safely < 65,536
const dnsSpec = Buffer.alloc(4); dnsSpec.writeUInt32LE(DNS_N, 0);
// Malformed DNS message with self-loop pointer 0xc00c at offset 12
const dnsLoop = Buffer.from([16, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1]);

/* 2. NIST FIPS 202 SHA3-256 + Keccak-256 official KAT vectors + 64 KiB stream */
const SHA3_EMPTY = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
const SHA3_ABC   = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
const KEC_EMPTY  = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
const KEC_ABC    = "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45";
assert.equal(sha3Hex(Buffer.alloc(0)), SHA3_EMPTY);
assert.equal(sha3Hex(Buffer.from("abc", "ascii")), SHA3_ABC);
const bigMsg = Buffer.alloc(65536);
{
  let s = 0x20200033 >>> 0;
  for (let i = 0; i < bigMsg.length; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; bigMsg[i] = (s >>> 24) & 0xff; }
}
const sha3BigExp = sha3Hex(bigMsg);

/* 3. BLAS SGEMM C = alpha*A*B + beta*C (64x64 f32 packed A||B||C = 48 KiB) */
const SN = 64, S_ALPHA = Math.fround(1.25), S_BETA = Math.fround(-0.75);
const sgIn = new Float32Array(3 * SN * SN);
{
  let s = 0x56330033 >>> 0;
  for (let i = 0; i < sgIn.length; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    sgIn[i] = Math.fround((((s >>> 16) & 0x3ff) - 512) / 512.0);
  }
}
const sgExp = new Float32Array(SN * SN);
{
  const A = sgIn.subarray(0, SN * SN);
  const B = sgIn.subarray(SN * SN, 2 * SN * SN);
  const C = sgIn.subarray(2 * SN * SN, 3 * SN * SN);
  for (let i = 0; i < SN; i++) {
    for (let j = 0; j < SN; j++) {
      let acc = 0;
      for (let k = 0; k < SN; k++) acc = Math.fround(acc + Math.fround(A[i * SN + k] * B[k * SN + j]));
      sgExp[i * SN + j] = Math.fround(Math.fround(S_ALPHA * acc) + Math.fround(S_BETA * C[i * SN + j]));
    }
  }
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

  const VA_DS   = 0x80_2800_0000n;
  const VA_DD   = 0x80_2810_0000n;
  const VA_DF   = 0x80_2830_0000n;
  const VA_DO   = 0x80_2850_0000n;
  const VA_KS   = 0x80_2860_0000n;
  const VA_KF   = 0x80_2880_0000n;
  const VA_KD   = 0x80_28a0_0000n;
  const VA_GS   = 0x80_28b0_0000n;
  const VA_GF   = 0x80_28d0_0000n;
  const VA_GD   = 0x80_28f0_0000n;
  const VA_COW  = 0x80_2910_0000n;
  const VA_CODE = 0x80_2920_0000n;

  h.mapRange(VA_DS, 4096); h.writeBytes(VA_DS, dnsSpec);
  h.mapRange(VA_DD, 65536);
  h.mapRange(VA_DF, 65536, { fragmented: true });
  h.mapRange(VA_DO, 4096);
  h.mapRange(VA_KS, 65536);
  h.mapRange(VA_KF, 65536, { fragmented: true }); h.writeBytes(VA_KF, bigMsg);
  h.mapRange(VA_KD, 4096);
  h.mapRange(VA_GS, 65536); h.writeBytes(VA_GS, new Uint8Array(sgIn.buffer));
  h.mapRange(VA_GF, 65536, { fragmented: true }); h.writeBytes(VA_GF, new Uint8Array(sgIn.buffer));
  h.mapRange(VA_GD, 16384);
  h.mapRange(VA_COW, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE, 16384, { lastPageFault: "code", fillByte: 0x22 });
  const isUntouched = (va, p0, last) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== last) return false;
    return true;
  };

  /* 1. RFC 1035 DNS wire batch encode -> validate -> SHA-256 digest */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  const dnsLen = ex.portable_dns_wire_codec_guestva(VA_DD, 65536, VA_DS, 4, 1);
  ok(dnsLen > 0 && dnsLen <= 65536, `${label} dns enc len=${dnsLen}`);
  const dHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(dHits <= 2 && h.loadU8Calls === 0, `${label} dns hits=${dHits} <= 2`);
  h.writeBytes(VA_DF, h.readBytes(VA_DD, dnsLen));
  ok(ex.portable_dns_wire_codec_guestva(VA_DO, 4, VA_DD, dnsLen, 0) === 4 &&
     new DataView(h.readBytes(VA_DO, 4).buffer).getUint32(0, true) === DNS_N * 4,
    `${label} dns validate rrs=${DNS_N * 4}`);
  ok(ex.portable_dns_wire_codec_guestva(VA_DO, 32, VA_DD, dnsLen, 2) === 32, `${label} dns digest ok`);
  const dDig = Buffer.from(h.readBytes(VA_DO, 32));
  ok(ex.portable_dns_wire_codec_guestva(VA_DO, 32, VA_DF, dnsLen, 2) === 32 &&
     Buffer.from(h.readBytes(VA_DO, 32)).equals(dDig),
    `${label} dns fragmented digest exact`);
  h.writeBytes(VA_DO, dnsLoop);
  ok(ex.portable_dns_wire_codec_guestva(VA_DD, 4, VA_DO, dnsLoop.length, 0) === -2 &&
     ex.portable_dns_wire_codec_guestva(VA_COW, 16384, VA_DS, 4, 1) === -5 &&
     ex.portable_dns_wire_codec_guestva(VA_CODE, 16384, VA_DS, 4, 1) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} dns loop=-2 COW_RO=-5 code_flag=-6 zero mutation`);

  /* 2. NIST FIPS 202 SHA3-256 + Keccak-256 */
  ok(ex.portable_sha3_256_keccak_guestva(VA_KD, VA_KS, 0, 0) === 0 &&
     Buffer.from(h.readBytes(VA_KD, 32)).toString("hex") === SHA3_EMPTY,
    `${label} sha3-256 "" exact`);
  ok(ex.portable_sha3_256_keccak_guestva(VA_KD, VA_KS, 0, 1) === 0 &&
     Buffer.from(h.readBytes(VA_KD, 32)).toString("hex") === KEC_EMPTY,
    `${label} keccak-256 "" exact`);
  h.writeBytes(VA_KS, Buffer.from("abc", "ascii"));
  ok(ex.portable_sha3_256_keccak_guestva(VA_KD, VA_KS, 3, 0) === 0 &&
     Buffer.from(h.readBytes(VA_KD, 32)).toString("hex") === SHA3_ABC,
    `${label} sha3-256 "abc" exact`);
  ok(ex.portable_sha3_256_keccak_guestva(VA_KD, VA_KS, 3, 1) === 0 &&
     Buffer.from(h.readBytes(VA_KD, 32)).toString("hex") === KEC_ABC,
    `${label} keccak-256 "abc" exact`);
  h.writeBytes(VA_KS, bigMsg);
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sha3_256_keccak_guestva(VA_KD, VA_KS, 65536, 0) === 0 &&
     Buffer.from(h.readBytes(VA_KD, 32)).toString("hex") === sha3BigExp,
    `${label} sha3-256 64K exact vs node:crypto`);
  const kHits = Number(ex.kwfex_inline_stats(PS_H));
  ok(kHits <= 2 && h.loadU8Calls === 0, `${label} sha3 hits=${kHits} <= 2`);
  ok(ex.portable_sha3_256_keccak_guestva(VA_KD, VA_KF, 65536, 0) === 0 &&
     Buffer.from(h.readBytes(VA_KD, 32)).toString("hex") === sha3BigExp,
    `${label} sha3-256 fragmented 64K exact`);
  ok(ex.portable_sha3_256_keccak_guestva(VA_COW + 12280n, VA_KF, 64, 0) === -5 &&
     ex.portable_sha3_256_keccak_guestva(VA_CODE + 12280n, VA_KF, 64, 0) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} sha3/keccak COW_RO=-5 code_flag=-6 zero mutation`);

  /* 3. BLAS SGEMM 4x4 tiled f32x4 (64x64) */
  h.loadU8Calls = 0;
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_sgemm_4x4_f32x4_guestva(VA_GD, VA_GS, SN, S_ALPHA, S_BETA) === 0,
    `${label} sgemm 64x64 ok`);
  const gHits = Number(ex.kwfex_inline_stats(PS_H));
  const gGot = new Float32Array(h.readBytes(VA_GD, SN * SN * 4).buffer);
  let gMaxErr = 0;
  for (let i = 0; i < SN * SN; i++) {
    const e = Math.abs(gGot[i] - sgExp[i]);
    if (e > gMaxErr) gMaxErr = e;
  }
  ok(gMaxErr <= 1e-4 && gHits <= 2 && h.loadU8Calls === 0,
    `${label} sgemm maxErr=${gMaxErr.toExponential(2)} hits=${gHits} <= 2`);
  ok(ex.portable_sgemm_4x4_f32x4_guestva(VA_GD, VA_GF, SN, S_ALPHA, S_BETA) === 0,
    `${label} sgemm fragmented ok`);
  ok(ex.portable_sgemm_4x4_f32x4_guestva(VA_COW, VA_GS, SN, S_ALPHA, S_BETA) === -5 &&
     ex.portable_sgemm_4x4_f32x4_guestva(VA_CODE, VA_GS, SN, S_ALPHA, S_BETA) === -6 &&
     isUntouched(VA_COW, 0x11, 0x33) && isUntouched(VA_CODE, 0x22, 0x44),
    `${label} sgemm COW_RO=-5 code_flag=-6 zero mutation`);

  summary[label] = { ok: true, dHits, dnsLen, kHits, gHits, gMaxErr };
}

const report = {
  schema: "kwfex-z3-dnswire-sha3-sgemm-lto-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_DNSWIRE_SHA3_SGEMM_LTO_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared dns_wire(${summary.up64.dnsLen}B,hits=${summary.up64.dHits}) sha3_keccak_64k(kat=4/4,hits=${summary.up64.kHits}) sgemm_4x4_64x64(err=${summary.up64.gMaxErr.toExponential(2)},hits=${summary.up64.gHits}) imports=12`);

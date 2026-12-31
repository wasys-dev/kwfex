#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_RADIX_RLE_HMAC_CHECK:
 *   1. portable_radix_sort_u32_guestva:
 *        4-pass 8-bit LSD stable radix sort over N=16,384 uint32 keys (exact 64 KiB
 *        = 16 pages!), bit-exact SHA-256 parity vs JS Uint32Array.sort(), overlap
 *        rejection (-3), last-page COW_RO=-5 / code_flag=-6 zero mutation.
 *   2. portable_tga_rle_decode_rgba8888_guestva:
 *        Truevision TGA type-10 32-bit packet RLE decoder (mixed raw + RLE runs
 *        with v128 4-pixel broadcast fill), SHA-256 parity vs JS reference,
 *        truncated/overflow packet rejection (-3), last-page COW_RO=-5 /
 *        code_flag=-6 zero mutation.
 *   3. portable_hmac_sha256_guestva:
 *        RFC 2104 / FIPS 198-1 HMAC-SHA256 reusing sha256_compress(), verified
 *        against RFC 4231 Test Cases 1-4 AND node:crypto createHmac('sha256')
 *        across 64 KiB + long key (>64 B hashed key) + COW_RO=-5 / code_flag=-6.
 *
 * Across ALL 4 variants (up64, up64_shared, up32, up32_shared).
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { DEFAULT_TLB_LAYOUT, emitGuestVAVariants } from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) {
  console.error("usage: test_radix_rle_hmac.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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

/* 1. Radix sort test vector (N = 16,384 keys = exact 64 KiB = 16 pages) */
const SORT_N = 16384;
const sortUnsorted = new Uint32Array(SORT_N);
let rng = 0x12345678;
for (let i = 0; i < SORT_N; i++) {
  rng ^= rng << 13; rng ^= rng >>> 17; rng ^= rng << 5;
  sortUnsorted[i] = rng >>> 0;
}
const sortExpected = new Uint32Array(sortUnsorted);
sortExpected.sort();
const sortExpSha = sha256Hex(Buffer.from(sortExpected.buffer));

/* 2. TGA type-10 32-bit RLE stream (mixed raw + RLE packets totaling 16,384 px = 64 KiB) */
const RLE_PX = 16384;
const rleExp = new Uint32Array(RLE_PX);
const rlePackets = [];
let pxCursor = 0;
let pktIdx = 0;
while (pxCursor < RLE_PX) {
  const left = RLE_PX - pxCursor;
  if ((pktIdx & 1) === 0) {
    /* RLE run packet (1..128) */
    const count = Math.min(left, 1 + ((pktIdx * 37) % 128));
    const color = (((pktIdx * 0x01010101) ^ 0xff336699) | 0xff000000) >>> 0;
    rlePackets.push(0x80 | (count - 1), color & 0xff, (color >>> 8) & 0xff, (color >>> 16) & 0xff, (color >>> 24) & 0xff);
    for (let k = 0; k < count; k++) rleExp[pxCursor + k] = color;
    pxCursor += count;
  } else {
    /* Raw literal packet (1..32) */
    const count = Math.min(left, 1 + ((pktIdx * 13) % 32));
    rlePackets.push(count - 1);
    for (let k = 0; k < count; k++) {
      const color = (0xff000000 | (((pxCursor + k) * 2654435761) & 0x00ffffff)) >>> 0;
      rlePackets.push(color & 0xff, (color >>> 8) & 0xff, (color >>> 16) & 0xff, (color >>> 24) & 0xff);
      rleExp[pxCursor + k] = color;
    }
    pxCursor += count;
  }
  pktIdx++;
}
const rleStream = Uint8Array.from(rlePackets);
const rleExpSha = sha256Hex(Buffer.from(rleExp.buffer));

/* 3. RFC 4231 HMAC-SHA256 Test Cases 1-4 + long-key (>64 B) 64 KiB message */
const rfc4231 = [
  ["tc1", Buffer.alloc(20, 0x0b), Buffer.from("Hi There", "ascii"),
    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"],
  ["tc2", Buffer.from("Jefe", "ascii"), Buffer.from("what do ya want for nothing?", "ascii"),
    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"],
  ["tc3", Buffer.alloc(20, 0xaa), Buffer.alloc(50, 0xdd),
    "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"],
  ["tc4", Buffer.from("0102030405060708090a0b0c0d0e0f10111213141516171819", "hex"), Buffer.alloc(50, 0xcd),
    "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"],
];
for (const [nm, k, m, exp] of rfc4231) {
  assert.equal(createHmac("sha256", k).update(m).digest("hex"), exp, `node:crypto RFC 4231 ${nm}`);
}
const hmacLongKey = Buffer.alloc(131, 0xaa);
const hmac64kMsg = new Uint8Array(65536);
for (let i = 0; i < hmac64kMsg.length; i++) hmac64kMsg[i] = (i * 89 + 41) & 0xff;
const hmac64kExpHex = createHmac("sha256", hmacLongKey).update(hmac64kMsg).digest("hex");

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_SORT_DATA = 0x80_0100_0000n;
const VA_SORT_SCR  = 0x80_0110_0000n;
const VA_RLE_SRC   = 0x80_0120_0000n;
const VA_RLE_DST   = 0x80_0130_0000n;
const VA_HMAC_KEY  = 0x80_0140_0000n;
const VA_HMAC_MSG  = 0x80_0150_0000n;
const VA_HMAC_OUT  = 0x80_0160_0000n;
const VA_COW_BUF   = 0x80_0170_0000n;
const VA_CODE_BUF  = 0x80_0180_0000n;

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

  h.mapRange(VA_SORT_DATA, SORT_N * 4);
  h.mapRange(VA_SORT_SCR, SORT_N * 4);
  h.mapRange(VA_RLE_SRC, Math.max(4096, Math.ceil(rleStream.length / 4096) * 4096));
  h.mapRange(VA_RLE_DST, RLE_PX * 4);
  h.mapRange(VA_HMAC_KEY, 4096);
  h.mapRange(VA_HMAC_MSG, 65536);
  h.mapRange(VA_HMAC_OUT, 4096);
  h.mapRange(VA_COW_BUF, 16384, { lastPageFault: "cow", fillByte: 0x11 });
  h.mapRange(VA_CODE_BUF, 16384, { lastPageFault: "code", fillByte: 0x22 });

  const isFaultBufUntouched = (va, p0Fill, lastFill) => {
    const b = h.readBytes(va, 16384);
    for (let i = 0; i < 12288; i++) if (b[i] !== p0Fill) return false;
    for (let i = 12288; i < 16384; i++) if (b[i] !== lastFill) return false;
    return true;
  };

  /* --- 1. 4-pass 8-bit LSD Radix Sort u32 (16,384 keys = 64 KiB) --- */
  h.writeBytes(VA_SORT_DATA, new Uint8Array(sortUnsorted.buffer));
  ex.kwfex_inline_reset_stats();
  ok(ex.portable_radix_sort_u32_guestva(VA_SORT_DATA, VA_SORT_SCR, SORT_N) === 0 &&
     sha256Hex(h.readBytes(VA_SORT_DATA, SORT_N * 4)) === sortExpSha,
    `${label} radix sort 16k u32 SHA-256 exact`);
  const sortHits = Number(ex.kwfex_inline_stats(0)) + Number(ex.kwfex_inline_stats(1));
  ok(ex.portable_radix_sort_u32_guestva(VA_SORT_DATA, VA_SORT_DATA + 16n, 64) === -3,
    `${label} radix sort overlap rejected (-3)`);
  ok(ex.portable_radix_sort_u32_guestva(VA_COW_BUF, VA_SORT_SCR, 4096) === -5 &&
     ex.portable_radix_sort_u32_guestva(VA_CODE_BUF, VA_SORT_SCR, 4096) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} radix sort COW_RO=-5 / code_flag=-6 zero mutation`);
  const sortUs = measureMedianUs(() => {
    h.writeBytes(VA_SORT_DATA, new Uint8Array(sortUnsorted.buffer));
    ex.portable_radix_sort_u32_guestva(VA_SORT_DATA, VA_SORT_SCR, SORT_N);
  });

  /* --- 2. TGA type-10 32-bit RLE Decode (16,384 px = 64 KiB) --- */
  h.writeBytes(VA_RLE_SRC, rleStream);
  ok(ex.portable_tga_rle_decode_rgba8888_guestva(VA_RLE_DST, RLE_PX, VA_RLE_SRC, rleStream.length) === 0 &&
     sha256Hex(h.readBytes(VA_RLE_DST, RLE_PX * 4)) === rleExpSha,
    `${label} TGA RLE decode 16k px SHA-256 exact`);
  /* Truncated stream rejected with -3 */
  ok(ex.portable_tga_rle_decode_rgba8888_guestva(VA_RLE_DST, RLE_PX, VA_RLE_SRC, rleStream.length - 1) === -3,
    `${label} TGA RLE truncated stream rejected (-3)`);
  /* Oversized run overflowing dst rejected with -3 */
  h.writeBytes(VA_RLE_SRC, Uint8Array.from([0x83, 1, 2, 3, 4])); /* 4-px RLE into 2-px dst */
  ok(ex.portable_tga_rle_decode_rgba8888_guestva(VA_RLE_DST, 2, VA_RLE_SRC, 5) === -3,
    `${label} TGA RLE dst overflow packet rejected (-3)`);
  h.writeBytes(VA_RLE_SRC, rleStream);
  ok(ex.portable_tga_rle_decode_rgba8888_guestva(VA_COW_BUF, 4096, VA_RLE_SRC, rleStream.length) === -5 &&
     ex.portable_tga_rle_decode_rgba8888_guestva(VA_CODE_BUF, 4096, VA_RLE_SRC, rleStream.length) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} TGA RLE COW_RO=-5 / code_flag=-6 zero mutation`);
  const rleUs = measureMedianUs(() =>
    ex.portable_tga_rle_decode_rgba8888_guestva(VA_RLE_DST, RLE_PX, VA_RLE_SRC, rleStream.length));

  /* --- 3. RFC 2104 / FIPS 198-1 HMAC-SHA256 --- */
  for (const [nm, k, m, expHex] of rfc4231) {
    h.writeBytes(VA_HMAC_KEY, k);
    h.writeBytes(VA_HMAC_MSG, m);
    ok(ex.portable_hmac_sha256_guestva(VA_HMAC_KEY, k.length, VA_HMAC_MSG, m.length, VA_HMAC_OUT) === 0 &&
       Buffer.from(h.readBytes(VA_HMAC_OUT, 32)).toString("hex") === expHex,
      `${label} HMAC-SHA256 RFC 4231 ${nm} exact`);
  }
  h.writeBytes(VA_HMAC_KEY, hmacLongKey);
  h.writeBytes(VA_HMAC_MSG, hmac64kMsg);
  ok(ex.portable_hmac_sha256_guestva(VA_HMAC_KEY, hmacLongKey.length, VA_HMAC_MSG, 65536, VA_HMAC_OUT) === 0 &&
     Buffer.from(h.readBytes(VA_HMAC_OUT, 32)).toString("hex") === hmac64kExpHex,
    `${label} HMAC-SHA256 long-key(131B) 64 KiB matches node:crypto exact`);
  ok(ex.portable_hmac_sha256_guestva(VA_HMAC_KEY, 4, VA_HMAC_MSG, 16, VA_COW_BUF + 12288n) === -5 &&
     ex.portable_hmac_sha256_guestva(VA_HMAC_KEY, 4, VA_HMAC_MSG, 16, VA_CODE_BUF + 12288n) === -6 &&
     isFaultBufUntouched(VA_COW_BUF, 0x11, 0x33) &&
     isFaultBufUntouched(VA_CODE_BUF, 0x22, 0x44),
    `${label} HMAC-SHA256 COW_RO=-5 / code_flag=-6 zero mutation`);
  const hmacUs = measureMedianUs(() =>
    ex.portable_hmac_sha256_guestva(VA_HMAC_KEY, hmacLongKey.length, VA_HMAC_MSG, 65536, VA_HMAC_OUT));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared,
    imports: 12,
    dummyWrites: h.stores,
    radixSort16kUs: sortUs,
    radixSortHits: sortHits,
    tgaRle16kPxUs: rleUs,
    rleCompressedBytes: rleStream.length,
    hmacSha256_64kUs: hmacUs,
  };
}

const report = {
  schema: "kwfex-z3-radix-rle-hmac/v1",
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
  `PASS [Z3_RADIX_RLE_HMAC_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `radix16k=${summary.up64.radixSort16kUs}us/${summary.up32.radixSort16kUs}us(hits=${summary.up64.radixSortHits}) ` +
  `tga_rle16k=${summary.up64.tgaRle16kPxUs}us/${summary.up32.tgaRle16kPxUs}us(in=${summary.up64.rleCompressedBytes}B) ` +
  `hmac_sha256_64k=${summary.up64.hmacSha256_64kUs}us/${summary.up32.hmacSha256_64kUs}us ` +
  `variants=up64,up64_shared,up32,up32_shared`,
);

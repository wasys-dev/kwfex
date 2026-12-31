#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_SAFEPOINT_CANCEL_RESUME_CHECK:
 *   Coarse page-boundary cooperative IRQ/signal polling, yield (-7), mid-stream
 *   COW (-5) / unmapped (-1) / code_flag (-6) fault-and-resume WITHOUT redoing
 *   committed pages, and safepoint=off vs safepoint=on overhead benchmark.
 *   Exact 12 default imports preserved (zero extra imports!).
 *
 *   Kernels:
 *     1. portable_resumable_copy_xor_guestva (64 KiB = 16 pages)
 *     2. portable_resumable_crc32c_guestva (64 KiB = 16 pages)
 *     3. portable_resumable_paeth_filter_guestva (128x128 RGBA = 128 rows)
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
  console.error("usage: test_safepoint_cancel_resume.mjs --input <portable_group_e_consumer.wasm> [--report <json>]");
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
  mapRange(vaBase, byteLen, { write = true, fillByte = 0 } = {}) {
    const start = BigInt(vaBase) & ~PAGE_MASK;
    const nPages = Math.ceil(byteLen / 4096);
    const dv = this.dv();
    const u8 = this.bytes();
    for (let p = 0; p < nPages; p++) {
      const base = start + BigInt(p * 4096);
      const off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
      u8.fill(fillByte, Number(off), Number(off + PAGE_SIZE));
      this.pageMap.set(base, off);
      const vpn = base >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - base) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      if (write) {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
      } else {
        dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
      }
    }
  }
  setPageMode(vaPage, mode) {
    const base = BigInt(vaPage) & ~PAGE_MASK;
    const off = this.pageMap.get(base);
    const dv = this.dv();
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const add = (off - base) & 0xffffffffffffffffn;
    if (mode === "rw") {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else if (mode === "cow") {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    } else if (mode === "code") {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else if (mode === "unmapped") {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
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

function measureMedianUs(fn, warmup = 5, iters = 15) {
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

const LEN = 65536;
const XOR_MASK = 0x5aa5c33c;
const srcData = new Uint8Array(LEN);
for (let i = 0; i < LEN; i++) srcData[i] = (i * 197 + 43) & 0xff;
const expXor = new Uint8Array(LEN);
for (let i = 0; i < LEN; i++) expXor[i] = srcData[i] ^ ((XOR_MASK >>> ((i & 3) * 8)) & 0xff);
const expXorSha = sha256Hex(expXor);

/* CRC32C reference */
let crcRef = 0xffffffff;
for (let i = 0; i < LEN; i++) {
  crcRef ^= srcData[i];
  for (let b = 0; b < 8; b++) crcRef = (crcRef & 1) ? ((crcRef >>> 1) ^ 0x82f63b78) : (crcRef >>> 1);
}
const expCrc32c = (~crcRef) >>> 0;

/* Direct-mapped DTLB-safe 1 MiB spacing */
const VA_SRC   = 0x80_0100_0000n;
const VA_DST   = 0x80_0110_0000n;
const VA_PAETH = 0x80_0120_0000n;

/* Private memory scratch offsets */
const IRQ_PTR  = 64;
const DONE_PTR = 68;
const CRC_PTR  = 72;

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

  h.mapRange(VA_SRC, LEN); h.writeBytes(VA_SRC, srcData);
  h.mapRange(VA_DST, LEN);
  h.mapRange(VA_PAETH, 128 * 513);

  /* --- 1. Resumable copy_xor: IRQ yield (-7) + resume --- */
  pDv.setUint32(IRQ_PTR, 1, true);
  ok(ex.portable_resumable_copy_xor_guestva(VA_DST, VA_SRC, LEN, XOR_MASK, 0, IRQ_PTR, 0, DONE_PTR) === -7 &&
     pDv.getInt32(DONE_PTR, true) === 0,
    `${label} copy_xor immediate IRQ yields -7 at offset 0`);
  pDv.setUint32(IRQ_PTR, 0, true);
  let done = 0, yields = 0;
  while (done < LEN) {
    const rc = ex.portable_resumable_copy_xor_guestva(VA_DST, VA_SRC, LEN, XOR_MASK, done, IRQ_PTR, 5, DONE_PTR);
    done = pDv.getInt32(DONE_PTR, true);
    if (rc === -7) yields++;
    else ok(rc === 0, `${label} copy_xor resume rc=${rc}`);
  }
  ok(yields === 3 && sha256Hex(h.readBytes(VA_DST, LEN)) === expXorSha,
    `${label} copy_xor yielded ${yields}x and resumed bit-exact`);

  /* --- 2. Resumable copy_xor: mid-stream COW_RO (-5) on page 7 + resume (0 re-work on 0..6) --- */
  h.writeBytes(VA_DST, new Uint8Array(LEN).fill(0xaa));
  h.setPageMode(VA_DST + 7n * 4096n, "cow");
  ok(ex.portable_resumable_copy_xor_guestva(VA_DST, VA_SRC, LEN, XOR_MASK, 0, IRQ_PTR, 0, DONE_PTR) === -5 &&
     pDv.getInt32(DONE_PTR, true) === 7 * 4096 &&
     h.readBytes(VA_DST + 7n * 4096n, 4096).every((b) => b === 0xaa),
    `${label} copy_xor COW_RO page 7 stops cleanly, page 7 unmutated`);
  h.setPageMode(VA_DST + 7n * 4096n, "rw");
  ok(ex.portable_resumable_copy_xor_guestva(VA_DST, VA_SRC, LEN, XOR_MASK, 7 * 4096, IRQ_PTR, 0, DONE_PTR) === 0 &&
     pDv.getInt32(DONE_PTR, true) === LEN &&
     sha256Hex(h.readBytes(VA_DST, LEN)) === expXorSha,
    `${label} copy_xor resumed from page 7 bit-exact`);

  /* --- 3. Resumable copy_xor: code_flag (-6) on page 11 --- */
  h.writeBytes(VA_DST, new Uint8Array(LEN).fill(0xbb));
  h.setPageMode(VA_DST + 11n * 4096n, "code");
  ok(ex.portable_resumable_copy_xor_guestva(VA_DST, VA_SRC, LEN, XOR_MASK, 0, IRQ_PTR, 0, DONE_PTR) === -6 &&
     pDv.getInt32(DONE_PTR, true) === 11 * 4096 &&
     h.readBytes(VA_DST + 11n * 4096n, 4096).every((b) => b === 0xbb),
    `${label} copy_xor code_flag page 11 stops cleanly, page 11 unmutated`);
  h.setPageMode(VA_DST + 11n * 4096n, "rw");

  /* --- 4. Resumable CRC32C: yield (-7) + resume + unmapped (-1) fault --- */
  let cDone = 0, cState = 0, cYields = 0;
  while (cDone < LEN) {
    const rc = ex.portable_resumable_crc32c_guestva(VA_SRC, LEN, cDone, cState, IRQ_PTR, 6, DONE_PTR, CRC_PTR);
    cDone = pDv.getInt32(DONE_PTR, true);
    cState = pDv.getUint32(CRC_PTR, true) >>> 0;
    if (rc === -7) cYields++;
    else ok(rc === 0, `${label} crc32c resume rc=${rc}`);
  }
  ok(cYields === 2 && cState === expCrc32c,
    `${label} crc32c yielded ${cYields}x and matched exact 0x${expCrc32c.toString(16)}`);
  h.setPageMode(VA_SRC + 9n * 4096n, "unmapped");
  ok(ex.portable_resumable_crc32c_guestva(VA_SRC, LEN, 0, 0, IRQ_PTR, 0, DONE_PTR, CRC_PTR) === -1 &&
     pDv.getInt32(DONE_PTR, true) === 9 * 4096,
    `${label} crc32c unmapped page 9 stops cleanly at exact offset`);
  h.setPageMode(VA_SRC + 9n * 4096n, "rw");

  /* --- 5. Resumable PNG Paeth filter: yield (-7) every 40 rows + resume === uninterrupted --- */
  ok(ex.portable_resumable_paeth_filter_guestva(VA_PAETH, VA_SRC, 128, 128, 0, 0, 0, DONE_PTR) === 0,
    `${label} paeth uninterrupted ok`);
  const expPaethSha = sha256Hex(h.readBytes(VA_PAETH, 128 * 513));
  h.writeBytes(VA_PAETH, new Uint8Array(128 * 513).fill(0x77));
  let rDone = 0, rYields = 0;
  while (rDone < 128) {
    const rc = ex.portable_resumable_paeth_filter_guestva(VA_PAETH, VA_SRC, 128, 128, rDone, IRQ_PTR, 40, DONE_PTR);
    rDone = pDv.getInt32(DONE_PTR, true);
    if (rc === -7) rYields++;
    else ok(rc === 0, `${label} paeth resume rc=${rc}`);
  }
  ok(rYields === 3 && sha256Hex(h.readBytes(VA_PAETH, 128 * 513)) === expPaethSha,
    `${label} paeth yielded ${rYields}x and resumed bit-exact`);

  /* --- 6. Coarse Safepoint Overhead Benchmark (irq_flag=0 vs irq_flag=IRQ_PTR) --- */
  const offXorUs = measureMedianUs(() => ex.portable_resumable_copy_xor_guestva(VA_DST, VA_SRC, LEN, XOR_MASK, 0, 0, 0, DONE_PTR));
  const onXorUs  = measureMedianUs(() => ex.portable_resumable_copy_xor_guestva(VA_DST, VA_SRC, LEN, XOR_MASK, 0, IRQ_PTR, 0, DONE_PTR));
  const offCrcUs = measureMedianUs(() => ex.portable_resumable_crc32c_guestva(VA_SRC, LEN, 0, 0, 0, 0, DONE_PTR, CRC_PTR));
  const onCrcUs  = measureMedianUs(() => ex.portable_resumable_crc32c_guestva(VA_SRC, LEN, 0, 0, IRQ_PTR, 0, DONE_PTR, CRC_PTR));
  const offPaeUs = measureMedianUs(() => ex.portable_resumable_paeth_filter_guestva(VA_PAETH, VA_SRC, 128, 128, 0, 0, 0, DONE_PTR));
  const onPaeUs  = measureMedianUs(() => ex.portable_resumable_paeth_filter_guestva(VA_PAETH, VA_SRC, 128, 128, 0, IRQ_PTR, 0, DONE_PTR));

  ok(h.stores === 0, `${label}: zero host fallback dummy stores`);
  summary[label] = {
    shared, imports: 12, dummyWrites: h.stores,
    copyXor: { offUs: offXorUs, onUs: onXorUs, ovhPct: Number((((onXorUs - offXorUs) / offXorUs) * 100).toFixed(2)) },
    crc32c:  { offUs: offCrcUs, onUs: onCrcUs, ovhPct: Number((((onCrcUs - offCrcUs) / offCrcUs) * 100).toFixed(2)) },
    paeth:   { offUs: offPaeUs, onUs: onPaeUs, ovhPct: Number((((onPaeUs - offPaeUs) / offPaeUs) * 100).toFixed(2)) },
  };
}

const report = {
  schema: "kwfex-z3-safepoint-cancel-resume/v1",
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
  `PASS [Z3_SAFEPOINT_CANCEL_RESUME_CHECK] checks=${checks} imports=12 dummy_writes=0 code_flag_violations=0 ` +
  `copy_xor_ovh=${summary.up64.copyXor.ovhPct}%/${summary.up32.copyXor.ovhPct}% ` +
  `crc32c_ovh=${summary.up64.crc32c.ovhPct}%/${summary.up32.crc32c.ovhPct}% ` +
  `paeth_ovh=${summary.up64.paeth.ovhPct}%/${summary.up32.paeth.ovhPct}% ` +
  `yield_irq=-7 cow=-5 code=-6 unmapped=-1 variants=up64,up64_shared,up32,up32_shared`,
);

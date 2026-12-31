#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Cross-Library Direct Wasm-to-Wasm LTO Composition Proof:
 *   libportable_group_e.a (examples/portable_group_e_consumer.c, -flto)
 *   + examples/multi_lib_pipeline.c (-flto)
 *   linked via `wasm-ld --lto-O2` -> lowered by Z3 guestva_inline_emitter.mjs.
 *
 * Verifies across UP64 and UP32:
 *   1. Exact 12 default function imports (zero duplicated imports across TUs,
 *      zero kwfex_guestva_raw.* / kwfex_backing_raw.* remaining).
 *   2. ONE kwfex_inline_bind_tlb(tlbR, tlbW, 1) covers calls across BOTH
 *      libraries with ZERO inter-library host/thunk calls and ZERO warm Mode C
 *      callbacks (h.cCalls.total === 0).
 *   3. End-to-end bit-exact parity for pipeline_compose_and_verify (4-stage)
 *      and pipeline_fill_u32_and_hash (TU 2 fill_u32 -> TU 1 adler32).
 *   4. Fail-closed COW_RO (-5), code_flag (-6), and unmapped (-1) fault
 *      propagation across library boundaries (0 bytes mutated).
 *   5. Mock-TLB timing comparison: 1 composed LTO Wasm call vs 4 separate
 *      host-dispatched calls.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import {
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const outDir = opt("--out-dir");
const reportOut = opt("--report");
if (!inputPath) {
  throw new Error("usage: test_multi_lib_lto_pipeline.mjs --input multi_lib_lto_raw.wasm [--out-dir dir] [--report out.json]");
}

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const PS_M = INLINE_STATS_INDICES.page_slice_misses;

function adler32Ref(u8) {
  let s1 = 1, s2 = 0;
  for (let i = 0; i < u8.length; i++) {
    s1 = (s1 + u8[i]) % 65521;
    s2 = (s2 + s1) % 65521;
  }
  return ((s2 << 16) | s1) >>> 0;
}

function measure(fn, warmup = 30, iters = 120) {
  for (let i = 0; i < warmup; i++) fn();
  const s = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    s.push((performance.now() - t0) * 1000);
  }
  s.sort((a, b) => a - b);
  return { medianUs: Number(s[s.length >> 1].toFixed(3)), minUs: Number(s[0].toFixed(3)) };
}

class MockHost {
  constructor(isMem64, pages) {
    const opts = isMem64 ? { initial: BigInt(pages), address: "i64" } : { initial: pages };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastSt = 0;
    this.resetCalls();
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  resetCalls() {
    this.cCalls = { total: 0, loads: 0, stores: 0, status: 0, tlb: 0 };
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  allocContig(nPages) {
    const base = this.nextFrame;
    this.nextFrame += BigInt(nPages) * PAGE_SIZE;
    return base;
  }
  mapPage(vaBase, hostOff, { write = true, cowRo = false, codeMarked = false, fillByte = null } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    if (fillByte !== null) this.bytes().fill(fillByte, Number(hostOff), Number(hostOff + PAGE_SIZE));
    this.pageMap.set(base, hostOff);
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (hostOff - base) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    if (write && !cowRo) {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
  }
  writeBytes(va, u8) {
    const b = this.bytes();
    for (let i = 0; i < u8.length; i++) {
      const a = BigInt(va) + BigInt(i);
      const off = this.pageMap.get(a & ~PAGE_MASK);
      assert.ok(off !== undefined, `writeBytes unmapped VA 0x${a.toString(16)}`);
      b[Number(off + (a & PAGE_MASK))] = u8[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    const b = this.bytes();
    for (let i = 0; i < len; i++) {
      const a = BigInt(va) + BigInt(i);
      const off = this.pageMap.get(a & ~PAGE_MASK);
      assert.ok(off !== undefined, `readBytes unmapped VA 0x${a.toString(16)}`);
      out[i] = b[Number(off + (a & PAGE_MASK))];
    }
    return out;
  }
  imports() {
    const bump = (k) => { this.cCalls.total++; this.cCalls[k]++; };
    const loadU8 = (va) => {
      bump("loads");
      const a = BigInt(va);
      const off = this.pageMap.get(a & ~PAGE_MASK);
      if (off === undefined) { this.lastSt = 1; return 0; }
      this.lastSt = 0;
      return this.bytes()[Number(off + (a & PAGE_MASK))];
    };
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: loadU8,
        load_u16: () => { bump("loads"); return 0; },
        load_u32: () => { bump("loads"); return 0; },
        load_u64: () => { bump("loads"); return 0n; },
        store_u8: () => { bump("stores"); return 0; },
        store_u16: () => { bump("stores"); return 0; },
        store_u32: () => { bump("stores"); return 0; },
        store_u64: () => { bump("stores"); return 0; },
        last_status: () => { bump("status"); return this.lastSt; },
        tlb_r_base: () => { bump("tlb"); return this.tlbRBase; },
        tlb_w_base: () => { bump("tlb"); return this.tlbWBase; },
        tlb_valid: () => { bump("tlb"); return 1; },
      },
    };
  }
}

const raw = new Uint8Array(readFileSync(inputPath));
if (outDir) mkdirSync(outDir, { recursive: true });

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false],
];
const summary = {};

for (const [label, layout, isMem64] of variants) {
  const { d } = emitGuestVAVariants(raw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  if (outDir) writeFileSync(join(outDir, `multi_lib_lto_mode_d_${label}.wasm`), d.wasm);

  const mod = new WebAssembly.Module(d.wasm);
  const imps = WebAssembly.Module.imports(mod);
  const fnImps = imps.filter((i) => i.kind === "function");
  ok(fnImps.length === 12, `${label}: exact 12 default imports (zero duplicate imports across TUs)`);
  ok(imps.every((i) => i.module !== "kwfex_guestva_raw" && i.module !== "kwfex_backing_raw"),
    `${label}: zero raw imports remaining`);

  const h = new MockHost(isMem64, 64);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const pDv = new DataView(ex.memory.buffer);
  const cmpPtr = 64, sumPtr = 72;

  /* Space VAs by 1 MiB (256 pages) so all DTLB slots are strictly disjoint. */
  const vaSrc = 0x80_0000_0000n;
  const vaStage = 0x80_0010_0000n;
  const vaGuard = 0x80_0020_0000n;
  const vaFill = 0x80_0030_0000n;
  const vaGuardCow = 0x80_0040_0000n;
  const vaStageCode = 0x80_0050_0000n;
  const vaFillCode = 0x80_0060_0000n;

  const len32k = 8 * 4096;
  const srcPat = new Uint8Array(len32k);
  for (let i = 0; i < len32k; i++) srcPat[i] = (i * 29 + (i >> 5) * 7 + 3) & 0xff;
  const srcBase = h.allocContig(8), stBase = h.allocContig(8), gdBase = h.allocContig(8);
  for (let p = 0; p < 8; p++) {
    h.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, srcBase + BigInt(p) * PAGE_SIZE, { write: false });
    h.mapPage(vaStage + BigInt(p) * PAGE_SIZE, stBase + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0x00 });
    h.mapPage(vaGuard + BigInt(p) * PAGE_SIZE, gdBase + BigInt(p) * PAGE_SIZE, { write: true, fillByte: 0x00 });
  }
  h.writeBytes(vaSrc, srcPat);
  const expSum = adler32Ref(srcPat);

  /* 1. ONE bind_tlb() covers BOTH libraries with ZERO host/thunk calls! */
  ex.kwfex_inline_reset_stats();
  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  h.resetCalls();
  const rc1 = ex.pipeline_compose_and_verify(vaSrc, vaStage, vaGuard, len32k, 0x5a, cmpPtr, sumPtr);
  ok(rc1 === 0 &&
     pDv.getInt32(cmpPtr, true) === 0 &&
     pDv.getUint32(sumPtr, true) === expSum &&
     Buffer.compare(h.readBytes(vaStage, len32k), srcPat) === 0 &&
     h.readBytes(vaGuard, len32k).every((b) => b === 0x5a),
    `${label}: pipeline_compose_and_verify bit-exact across 4 stages`);
  ok(h.cCalls.total === 0,
    `${label}: ZERO host/thunk callbacks during warm composed LTO call (got ${h.cCalls.total})`);
  ok(Number(ex.kwfex_inline_stats(PS_H)) > 0 && Number(ex.kwfex_inline_stats(PS_M)) === 0,
    `${label}: page_slice_hits > 0 && page_slice_misses === 0`);

  /* 2. TU 2 fill_u32 chained directly into TU 1 portable_adler32 (ZERO host calls!). */
  const flBase = h.allocContig(4);
  for (let p = 0; p < 4; p++) h.mapPage(vaFill + BigInt(p) * PAGE_SIZE, flBase + BigInt(p) * PAGE_SIZE, { write: true });
  const expFill = new Uint8Array(4 * 4096);
  const expFillDv = new DataView(expFill.buffer);
  for (let i = 0; i < 4096; i++) expFillDv.setUint32(i * 4, 0xdeadbeef, true);
  h.resetCalls();
  const rc2 = ex.pipeline_fill_u32_and_hash(vaFill, 0xdeadbeef, 4096, sumPtr);
  ok(rc2 === 0 && pDv.getUint32(sumPtr, true) === adler32Ref(expFill) && h.cCalls.total === 0,
    `${label}: pipeline_fill_u32_and_hash bit-exact with 0 host calls`);

  /* 3. Fail-closed cross-library fault propagation (0 bytes mutated!). */
  const gcBase = h.allocContig(4);
  for (let p = 0; p < 4; p++) {
    h.mapPage(vaGuardCow + BigInt(p) * PAGE_SIZE, gcBase + BigInt(p) * PAGE_SIZE, { write: true, cowRo: p === 2, fillByte: 0x33 });
  }
  const scBase = h.allocContig(3);
  for (let p = 0; p < 3; p++) {
    h.mapPage(vaStageCode + BigInt(p) * PAGE_SIZE, scBase + BigInt(p) * PAGE_SIZE, { write: true, codeMarked: p === 1, fillByte: 0x44 });
  }
  const fcBase = h.allocContig(3);
  for (let p = 0; p < 3; p++) {
    h.mapPage(vaFillCode + BigInt(p) * PAGE_SIZE, fcBase + BigInt(p) * PAGE_SIZE, { write: true, codeMarked: p === 2, fillByte: 0x66 });
  }
  ok(ex.pipeline_compose_and_verify(vaSrc, vaStage, vaGuardCow, 4 * 4096, 0x99, cmpPtr, sumPtr) === -5 &&
     h.readBytes(vaGuardCow, 4 * 4096).every((b) => b === 0x33),
    `${label}: COW_RO (-5) propagates across library boundary with 0 bytes mutated`);
  ok(ex.pipeline_compose_and_verify(vaSrc, vaStageCode, vaGuard, 3 * 4096, 0x99, cmpPtr, sumPtr) === -6 &&
     h.readBytes(vaStageCode, 3 * 4096).every((b) => b === 0x44),
    `${label}: code_flag (-6) propagates across library boundary with 0 bytes mutated`);
  ok(ex.pipeline_fill_u32_and_hash(vaFillCode, 0x11223344, 3 * 1024, sumPtr) === -6 &&
     h.readBytes(vaFillCode, 3 * 4096).every((b) => b === 0x66),
    `${label}: TU 2 fill_u32 code_flag (-6) fails closed with 0 bytes mutated`);
  ok(ex.pipeline_compose_and_verify(0x80_0090_0000n, vaStage, vaGuard, 64, 0x5a, cmpPtr, sumPtr) === -1,
    `${label}: unmapped (-1) propagates cleanly`);

  /* 4. Mock-TLB timing: 1 composed LTO Wasm call vs 4 separate host-dispatched calls. */
  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  const tComposed = measure(() => ex.pipeline_compose_and_verify(vaSrc, vaStage, vaGuard, len32k, 0x5a, cmpPtr, sumPtr));
  const tFourCalls = measure(() => {
    ex.portable_memmove(vaStage, vaSrc, len32k);
    ex.portable_memcmp(vaStage, vaSrc, len32k, cmpPtr);
    ex.portable_adler32(vaStage, len32k, sumPtr);
    ex.portable_memset(vaGuard, 0x5a, len32k);
  });
  ex.kwfex_inline_unbind_tlb();

  summary[label] = {
    ok: true,
    wasmBytes: d.wasm.length,
    composed1Call: tComposed,
    separate4Calls: tFourCalls,
    speedupRatio: Number((tFourCalls.medianUs / tComposed.medianUs).toFixed(3)),
  };
}

const report = {
  schema: "kwfex-z3-multi-lib-lto-pipeline-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_MULTI_LIB_LTO_PIPELINE] checks=${checks} up64=${summary.up64.separate4Calls.medianUs}us->${summary.up64.composed1Call.medianUs}us (${summary.up64.speedupRatio}x) up32=${summary.up32.separate4Calls.medianUs}us->${summary.up32.composed1Call.medianUs}us (${summary.up32.speedupRatio}x) imports=12 host_calls=0`);

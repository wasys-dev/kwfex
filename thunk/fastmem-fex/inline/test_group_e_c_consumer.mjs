#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * End-to-end test for real Clang-compiled C (-target wasm32 -O2 -msimd128)
 * consuming kwfex_guestva_raw.page_slice_{read,write,rw} lowered by
 * guestva_inline_emitter.mjs across UP64, UP64_SHARED, and UP32_SHARED.
 *
 * Strictly labeled: generated_code_and_mock_tlb_parity_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import {
  DEFAULT_TLB_LAYOUT,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const outDir = opt("--out-dir");
const reportOut = opt("--report");
if (!inputPath) throw new Error("usage: test_group_e_c_consumer.mjs --input <group_e_c.wasm> [--out-dir dir] [--report json]");

const PAGE_SIZE = 4096n;
const PAGE_MASK = PAGE_SIZE - 1n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;

class MockHost {
  constructor({ isMemory64 = true, shared = false, pages = 64, maxPages = null } = {}) {
    const opts = isMemory64
      ? { initial: BigInt(pages), address: "i64", ...(maxPages !== null ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: pages, ...(maxPages !== null ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.tlbValid = 1;
    this.cCalls = { loads: 0, stores: 0, status: 0 };
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  dv() { return new DataView(this.memory.buffer); }
  resetCounters() { this.cCalls = { loads: 0, stores: 0, status: 0 }; }
  mapPage(vaBase, { hostOff = null, write = true, cowRo = false, codeMarked = false, fillRead = true, fillWrite = true } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    let off = hostOff;
    if (off === null) {
      this.nextFrame += 2n * PAGE_SIZE; /* deliberate noncontiguous gap */
      off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
    }
    this.pageMap.set(base, { hostOff: off, write, cowRo, codeMarked });
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (off - base) & 0xffffffffffffffffn;
    if (fillRead) {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    }
    if (fillWrite && write && !cowRo) {
      const tag = codeMarked ? (vpn | CODE_FLAG) : vpn;
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, tag, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
    return off;
  }
  imports(includeTlb = true) {
    const gva = {
      load_u8: () => { this.cCalls.loads++; return 0; },
      load_u16: () => { this.cCalls.loads++; return 0; },
      load_u32: () => { this.cCalls.loads++; return 0; },
      load_u64: () => { this.cCalls.loads++; return 0n; },
      store_u8: () => { this.cCalls.stores++; return 0; },
      store_u16: () => { this.cCalls.stores++; return 0; },
      store_u32: () => { this.cCalls.stores++; return 0; },
      store_u64: () => { this.cCalls.stores++; return 0; },
      last_status: () => { this.cCalls.status++; return 0; },
    };
    if (!includeTlb) return { kwfex_guestva: gva };
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        ...gva,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => this.tlbValid,
      },
    };
  }
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

const rawBytes = new Uint8Array(readFileSync(inputPath));
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];

const summary = {};
for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { c, d } = emitGuestVAVariants(rawBytes, { tlbLayout: layout, emitCounters: true });
  ok(d.report.rawPageSliceImportsLowered === 3, `${label}: lowered all 3 page_slice_* imports`);
  ok(d.report.emitPageSliceHelpers === true, `${label}: emitPageSliceHelpers capability true`);
  ok(d.report.privateMemIdx === 1 && d.report.backingMemIdx === 0, `${label}: Amendment V1.1 (backing=0, private=1)`);
  if (outDir) {
    writeFileSync(`${outDir}/group_e_c_mode_d_${label}.wasm`, d.wasm);
    if (label === "up64") writeFileSync(`${outDir}/group_e_c_mode_c.wasm`, c.wasm);
  }

  /* Mode C always returns 0 (safe checked fallback) */
  if (label === "up64") {
    const hC = new MockHost({ isMemory64: true });
    const iC = new WebAssembly.Instance(new WebAssembly.Module(c.wasm), hC.imports(false));
    ok(iC.exports.test_ps_read(0x80_0000_0000n, 64, 1024) === 0, "mode C test_ps_read returns 0");
    ok(iC.exports.test_ps_write(0x80_0000_0000n, 64, 1024) === 0, "mode C test_ps_write returns 0");
    ok(iC.exports.test_ps_rw(0x80_0000_0000n, 0x80_0001_0000n, 64, 1024) === 0, "mode C test_ps_rw returns 0");
  }

  const host = new MockHost({ isMemory64: isMem64, shared, maxPages });
  const inst = new WebAssembly.Instance(new WebAssembly.Module(d.wasm), host.imports(true));
  const privDv = () => new DataView(inst.exports.memory.buffer);
  const privU32 = () => new Uint32Array(inst.exports.memory.buffer);

  /* Advertises PAGE_SLICE capability bit at index 7 of kwfex_inline_layout_info */
  ok(inst.exports.kwfex_inline_layout_info(7) === 1, `${label}: kwfex_inline_layout_info(7) advertises PAGE_SLICE=1`);

  /* Map 5 scattered noncontiguous dst & src pages + alias + code + COW_RO */
  const vaDst = 0x80_0000_0000n;
  const vaSrc = 0x80_0001_0000n;
  const dstOffs = [], srcOffs = [];
  for (let p = 0; p < 5; p++) {
    dstOffs.push(host.mapPage(vaDst + BigInt(p) * PAGE_SIZE, { write: true }));
    srcOffs.push(host.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, { write: false }));
  }
  const vaCode = 0x80_0002_0000n;
  host.mapPage(vaCode, { write: true, codeMarked: true });
  const vaCow = 0x80_0003_0000n;
  host.mapPage(vaCow, { write: true, cowRo: true });
  /* Two DIFFERENT guest VAs aliasing the EXACT SAME physical backing frame! */
  const vaAliasDst = 0x80_0004_0000n;
  const vaAliasSrc = 0x80_0005_0000n;
  const sharedPhysOff = host.mapPage(vaAliasDst, { write: true });
  host.mapPage(vaAliasSrc, { hostOff: sharedPhysOff, write: false });

  /* Use scratch offsets well below default 64 KiB stack top (1024..4096) */
  const OUT_OFF = 1024;
  const LOG_BUF = 1280;
  const COUNTS = 2048;

  /* 1. Scattered 5-page walk_ps_rw with warm_0_c_calls */
  host.resetCounters();
  inst.exports.kwfex_inline_reset_stats();
  const entries = inst.exports.walk_ps_rw(vaDst, vaSrc, 5 * 4096, LOG_BUF, 16, COUNTS);
  const fastChunks = privDv().getInt32(COUNTS, true);
  const fallbacks = privDv().getInt32(COUNTS + 4, true);
  ok(entries === 5 && fastChunks === 5 && fallbacks === 0,
    `${label}: scattered 5-page walk_ps_rw hit 5/5 fast chunks with 0 fallbacks`);
  ok(host.cCalls.loads === 0 && host.cCalls.stores === 0 && host.cCalls.status === 0,
    `${label}: warm_0_c_calls on walk_ps_rw`);
  for (let p = 0; p < 5; p++) {
    const dO = privDv().getBigUint64(LOG_BUF + p * 24, true);
    const sO = privDv().getBigUint64(LOG_BUF + p * 24 + 8, true);
    const n  = privDv().getBigUint64(LOG_BUF + p * 24 + 16, true);
    ok(dO === dstOffs[p] && sO === srcOffs[p] && n === 4096n,
      `${label}: chunk[${p}] exact backing offsets & 4096 B span`);
  }

  /* 2. Unaligned mid-page start + cross-page split */
  const nSplit = inst.exports.test_ps_rw(vaDst + 4000n, vaSrc + 13n, 512, OUT_OFF);
  ok(nSplit === 96 &&
     privDv().getBigUint64(OUT_OFF, true) === dstOffs[0] + 4000n &&
     privDv().getBigUint64(OUT_OFF + 8, true) === srcOffs[0] + 13n,
    `${label}: unaligned cross-page split clamps to 96 B with exact offsets`);

  /* 3. Same-physical-page alias overlap -> MUST return 0! */
  ok(inst.exports.test_ps_rw(vaAliasDst + 64n, vaAliasSrc + 80n, 32, OUT_OFF) === 0,
    `${label}: overlapping same-physical-page alias returns 0 (safe C fallback)`);
  ok(inst.exports.test_ps_rw(vaAliasDst + 64n, vaAliasSrc + 64n, 16, OUT_OFF) === 0,
    `${label}: exact same-physical-page alias returns 0`);
  ok(inst.exports.test_ps_rw(vaAliasDst + 64n, vaAliasSrc + 96n, 32, OUT_OFF) === 32,
    `${label}: non-overlapping ranges on same physical page succeed (32 B)`);

  /* 4. code_flag=1<<63 -> BOTH write and rw MUST return 0! */
  inst.exports.kwfex_inline_reset_stats();
  ok(inst.exports.test_ps_write(vaCode + 32n, 64, OUT_OFF) === 0,
    `${label}: code_flag page_slice_write returns 0`);
  ok(inst.exports.test_ps_rw(vaCode + 32n, vaSrc + 32n, 64, OUT_OFF) === 0,
    `${label}: code_flag page_slice_rw returns 0`);
  ok(Number(inst.exports.kwfex_inline_stats(3)) >= 2,
    `${label}: code_flag rejections recorded in code_page_slow_writes`);

  /* 5. COW_RO -> BOTH write and rw MUST return 0! */
  ok(inst.exports.test_ps_write(vaCow, 64, OUT_OFF) === 0,
    `${label}: COW_RO page_slice_write returns 0`);
  ok(inst.exports.test_ps_rw(vaCow, vaSrc, 64, OUT_OFF) === 0,
    `${label}: COW_RO page_slice_rw returns 0`);

  /* 6. tlb_valid=0 -> ALL 3 MUST return 0! */
  host.tlbValid = 0;
  ok(inst.exports.test_ps_read(vaSrc, 64, OUT_OFF) === 0 &&
     inst.exports.test_ps_write(vaDst, 64, OUT_OFF) === 0 &&
     inst.exports.test_ps_rw(vaDst, vaSrc, 64, OUT_OFF) === 0,
    `${label}: unbound tlb_valid=0 rejects read/write/rw (returns 0)`);
  host.tlbValid = 1;

  /* 7. Companion Clang -O2 -msimd128 private-memory XOR */
  const srcPtr = 4096, dstPtr = 8192;
  privU32()[srcPtr / 4] = 0x12345678;
  privU32()[srcPtr / 4 + 1] = 0xa5a5a5a5;
  inst.exports.simd_xor_private(dstPtr, srcPtr, 2);
  ok(privU32()[dstPtr / 4] === (0x12345678 ^ 0x5a5a5a5a) >>> 0 &&
     privU32()[dstPtr / 4 + 1] === (0xa5a5a5a5 ^ 0x5a5a5a5a) >>> 0,
    `${label}: companion clang -O2 -msimd128 private kernel parity`);

  summary[label] = { ok: true, wasmBytes: d.wasm.length, fastChunks, fallbacks, pageSliceCap: 1 };
}

const report = {
  schema: "kwfex-z3-group-e-c-consumer-report/v1",
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_GROUP_E_C_CONSUMER] checks=${checks} variants=up64,up64_shared,up32_shared alias_overlap=rejected code_flag=rejected cow_ro=rejected tlb_valid0=rejected warm_0_c_calls=true`);

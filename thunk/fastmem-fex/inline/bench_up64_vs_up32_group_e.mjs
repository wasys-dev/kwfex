#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Automated UP64 vs UP32 Group E Attribution Report:
 *   1. Decoded Wasm instruction-count diff (UP64 vs UP32) per Group E function
 *      (page_slice_*, fill_u32, copy_b2b, copy_xor_v128, fill_b).
 *   2. Controlled V8 microbench comparing:
 *      - Pure memory64 vs wasm32 control loops (ZERO page_slice/TLB overhead)
 *      - Full Group E Clang-22 consumers on scattered 256 KiB (256x256 RGBA32)
 *      - Standalone page_slice_{read,write,rw} call overhead
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 * Pure MIT, zero external deps.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import {
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
  VAL_V128,
  encSection,
  encStr,
  encU32,
  encU64,
  encVec,
  encS32,
  encS64,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const up64Path = opt("--up64");
const up32Path = opt("--up32");
const wat64Path = opt("--wat64");
const wat32Path = opt("--wat32");
const reportOut = opt("--report");
if (!up64Path || !up32Path || !wat64Path || !wat32Path) {
  throw new Error("usage: bench_up64_vs_up32_group_e.mjs --up64 a.wasm --up32 b.wasm --wat64 a.wat --wat32 b.wat [--report out.json]");
}

const PAGE_SIZE = 4096n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const BUF_PAGES = 64; /* 64 * 4 KiB = 256 KiB = 256x256 RGBA32 */
const BUF_BYTES = BUF_PAGES * 4096;
const BUF_U32 = BUF_BYTES / 4;
const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");

function stats(samples) {
  const s = [...samples].sort((a, b) => a - b);
  const med = s[s.length >> 1];
  const min = s[0];
  const p95 = s[Math.min(s.length - 1, Math.floor(s.length * 0.95))];
  return { medianUs: Number(med.toFixed(3)), minUs: Number(min.toFixed(3)), p95Us: Number(p95.toFixed(3)) };
}

function measure(fn, warmup = 30, iters = 150) {
  for (let i = 0; i < warmup; i++) fn();
  const samples = [];
  for (let i = 0; i < iters; i++) {
    const t0 = performance.now();
    fn();
    samples.push((performance.now() - t0) * 1000);
  }
  return stats(samples);
}

/* Build minimal zero-TLB control module on pure memory64 or wasm32. */
function buildControlWasm(isMem64) {
  const addrT = isMem64 ? VAL_I64 : VAL_I32;
  const addOp = isMem64 ? 0x7c : 0x6a;
  const cAddr = (n) => isMem64 ? [0x42, ...encS64(BigInt(n))] : [0x41, ...encS32(n)];
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    [TYPE_FUNC, ...encVec([[addrT], [addrT], [addrT]]), ...encVec([])], /* 0: ctrl_copy / ctrl_xor_v128 */
    [TYPE_FUNC, ...encVec([[addrT], [VAL_I32], [addrT]]), ...encVec([])], /* 1: ctrl_fill */
    [TYPE_FUNC, ...encVec([[addrT], [VAL_I32], [VAL_I32]]), ...encVec([])], /* 2: ctrl_fill_u32 */
  ];
  const memImp = isMem64
    ? [...encStr("env"), ...encStr("mem"), 0x02, 0x04, ...encU64(8n)]
    : [...encStr("env"), ...encStr("mem"), 0x02, 0x00, ...encU32(8)];
  const funcs = [encU32(0), encU32(1), encU32(0), encU32(2), encU32(2), encU32(1)];
  const exports = [
    [...encStr("ctrl_copy"), 0x00, 0],
    [...encStr("ctrl_fill"), 0x00, 1],
    [...encStr("ctrl_xor_v128"), 0x00, 2],
    [...encStr("ctrl_fill_u32"), 0x00, 3],
    [...encStr("ctrl_fill_u32_ptr_inc"), 0x00, 4],
    [...encStr("ctrl_fill_u32_64x4k_mfill"), 0x00, 5],
  ];
  const bodies = [
    /* ctrl_copy(dst, src, len) */
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0xfc, 0x0a, 0x00, 0x00, 0x0b]),
    /* ctrl_fill(dst, val, len) */
    encBody([], [0x20, 0, 0x20, 1, 0x20, 2, 0xfc, 0x0b, 0x00, 0x0b]),
    /* ctrl_xor_v128(dst, src, len) */
    encBody([{ count: 1, type: VAL_V128 }], [
      0x41, ...encS32(0x5a5a5a5a), 0xfd, 0x11, 0x21, 3,
      0x03, 0x40,
        0x20, 2, ...cAddr(16), isMem64 ? 0x5a : 0x4f,
        0x04, 0x40,
          0x20, 0, 0x20, 1, 0xfd, 0x00, 0x00, 0x00, 0x20, 3, 0xfd, 0x51, 0xfd, 0x0b, 0x00, 0x00,
          0x20, 0, ...cAddr(16), addOp, 0x21, 0,
          0x20, 1, ...cAddr(16), addOp, 0x21, 1,
          0x20, 2, ...cAddr(16), isMem64 ? 0x7d : 0x6b, 0x21, 2,
          0x0c, 1,
        0x0b,
      0x0b,
      0x0b,
    ]),
    /* ctrl_fill_u32(dst, val, count_u32) — exact same 4x-unrolled v128.store body as Z3 fill_u32 */
    encBody([{ count: 1, type: VAL_V128 }], [
      0x20, 1, 0xfd, 0x11, 0x21, 3,
      0x03, 0x40,
        0x20, 2, 0x41, 0x10, 0x4f,
        0x04, 0x40,
          0x20, 0, 0x20, 3, 0xfd, 0x0b, 0x00, 0x00,
          0x20, 0, 0x20, 3, 0xfd, 0x0b, 0x00, 0x10,
          0x20, 0, 0x20, 3, 0xfd, 0x0b, 0x00, 0x20,
          0x20, 0, 0x20, 3, 0xfd, 0x0b, 0x00, 0x30,
          0x20, 0, ...cAddr(64), addOp, 0x21, 0,
          0x20, 2, 0x41, 0x10, 0x6b, 0x21, 2,
          0x0c, 1,
        0x0b,
      0x0b,
      0x03, 0x40,
        0x20, 2, 0x41, 0x04, 0x4f,
        0x04, 0x40,
          0x20, 0, 0x20, 3, 0xfd, 0x0b, 0x00, 0x00,
          0x20, 0, ...cAddr(16), addOp, 0x21, 0,
          0x20, 2, 0x41, 0x04, 0x6b, 0x21, 2,
          0x0c, 1,
        0x0b,
      0x0b,
      0x0b,
    ]),
    /* ctrl_fill_u32_ptr_inc(dst, val, count_u32) — offset=0 only, ptr += 16 */
    encBody([{ count: 1, type: VAL_V128 }], [
      0x20, 1, 0xfd, 0x11, 0x21, 3,
      0x03, 0x40,
        0x20, 2, 0x41, 0x04, 0x4f,
        0x04, 0x40,
          0x20, 0, 0x20, 3, 0xfd, 0x0b, 0x00, 0x00,
          0x20, 0, ...cAddr(16), addOp, 0x21, 0,
          0x20, 2, 0x41, 0x04, 0x6b, 0x21, 2,
          0x0c, 1,
        0x0b,
      0x0b,
      0x0b,
    ]),
    /* ctrl_fill_u32_64x4k_mfill(dst, val, len) — 64 calls x 4 KiB memory.fill */
    encBody([{ count: 1, type: VAL_I32 }], [
      0x41, ...encS32(64), 0x21, 3,
      0x03, 0x40,
        0x20, 3,
        0x04, 0x40,
          0x20, 0, 0x20, 1, ...cAddr(4096), 0xfc, 0x0b, 0x00,
          0x20, 0, ...cAddr(4096), addOp, 0x21, 0,
          0x20, 3, 0x41, 0x01, 0x6b, 0x21, 3,
          0x0c, 1,
        0x0b,
      0x0b,
      0x0b,
    ]),
  ];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec([memImp])),
    ...encSection(3, encVec(funcs)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec(bodies)),
  ]);
}

/* Parse WAT function instruction counts accurately. */
function analyzeWat(watText) {
  const counts = {
    totalInsns: 0,
    i64Ext: 0,
    i32Wrap: 0,
    i64Ops: 0,
    i32Ops: 0,
    v128Ops: 0,
    bulkOps: 0,
    f32f64MemOps: 0,
  };
  for (const rawLine of watText.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("(;") || line.startsWith(";;") || line.startsWith("(module") || line.startsWith("(type") || line.startsWith("(import") || line.startsWith("(memory") || line.startsWith("(global") || line.startsWith("(export") || line.startsWith("(data") || line.startsWith("(table") || line.startsWith("(elem") || line.startsWith("(func") || line.startsWith("(local ") || line.startsWith("(param ") || line.startsWith("(result ")) continue;
    counts.totalInsns++;
    if (/\bi64\.extend_i32_u\b/.test(line)) counts.i64Ext++;
    if (/\bi32\.wrap_i64\b/.test(line)) counts.i32Wrap++;
    if (/^i64\./.test(line)) counts.i64Ops++;
    if (/^i32\./.test(line)) counts.i32Ops++;
    if (/^(v128|i32x4)\./.test(line)) counts.v128Ops++;
    if (/^memory\.(copy|fill)\b/.test(line)) counts.bulkOps++;
    if (/^(f32|f64)\.(load|store)\b/.test(line)) counts.f32f64MemOps++;
  }
  return counts;
}

class MockHost {
  constructor(isMem64) {
    this.memory = new WebAssembly.Memory(isMem64 ? { initial: 48n, address: "i64" } : { initial: 48 });
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  mapPage(vaBase, { write = true, init = null } = {}) {
    const base = BigInt(vaBase) & ~4095n;
    this.nextFrame += PAGE_SIZE; /* deliberate gap */
    const off = this.nextFrame;
    this.nextFrame += PAGE_SIZE;
    if (init) this.bytes().set(init, Number(off));
    this.pageMap.set(base, off);
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = new DataView(this.memory.buffer);
    const add = (off - base) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    if (write) {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    }
  }
  readPages(vaBase, n) {
    const out = new Uint8Array(n * 4096);
    const b = this.bytes();
    for (let p = 0; p < n; p++) {
      const off = Number(this.pageMap.get(vaBase + BigInt(p) * PAGE_SIZE));
      out.set(b.subarray(off, off + 4096), p * 4096);
    }
    return out;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: () => 0, load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => 0, store_u16: () => 0, store_u32: () => 0, store_u64: () => 0,
        last_status: () => 0,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

function makeBuf(seed, len) {
  const u8 = new Uint8Array(len);
  const dv = new DataView(u8.buffer);
  let x = seed >>> 0;
  for (let i = 0; i < len; i += 4) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    dv.setUint32(i, x, true);
  }
  return u8;
}

const wat64 = analyzeWat(readFileSync(wat64Path, "utf8"));
const wat32 = analyzeWat(readFileSync(wat32Path, "utf8"));
const up64Bytes = new Uint8Array(readFileSync(up64Path));
const up32Bytes = new Uint8Array(readFileSync(up32Path));

/* 1. Pure memory64 vs wasm32 control (ZERO page_slice/TLB overhead) */
const c64Mem = new WebAssembly.Memory({ initial: 8n, address: "i64" });
const c32Mem = new WebAssembly.Memory({ initial: 8 });
const c64 = new WebAssembly.Instance(new WebAssembly.Module(buildControlWasm(true)), { env: { mem: c64Mem } }).exports;
const c32 = new WebAssembly.Instance(new WebAssembly.Module(buildControlWasm(false)), { env: { mem: c32Mem } }).exports;
const srcBuf = makeBuf(0x13579bdf, BUF_BYTES);
const srcBBuf = makeBuf(0x2468ace0, BUF_BYTES);
const srcF32Buf = new Uint8Array(BUF_BYTES);
{
  const dv = new DataView(srcF32Buf.buffer);
  for (let i = 0; i < BUF_U32; i++) dv.setFloat32(i * 4, ((i & 63) - 32) * 0.25, true);
}
new Uint8Array(c64Mem.buffer).set(srcBuf, 0);
new Uint8Array(c32Mem.buffer).set(srcBuf, 0);

const rows = [];
const addRow = (name, category, m64, m32) => {
  const ratio = Number((m64.medianUs / m32.medianUs).toFixed(3));
  rows.push({ name, category, up64: m64, up32: m32, up64OverUp32: ratio });
};

addRow("ctrl_copy_256k", "pure_mem_control",
  measure(() => c64.ctrl_copy(BigInt(BUF_BYTES), 0n, BigInt(BUF_BYTES))),
  measure(() => c32.ctrl_copy(BUF_BYTES, 0, BUF_BYTES)));
addRow("ctrl_fill_256k", "pure_mem_control",
  measure(() => c64.ctrl_fill(BigInt(BUF_BYTES), 0x3c, BigInt(BUF_BYTES))),
  measure(() => c32.ctrl_fill(BUF_BYTES, 0x3c, BUF_BYTES)));
addRow("ctrl_xor_v128_256k", "pure_mem_control",
  measure(() => c64.ctrl_xor_v128(BigInt(BUF_BYTES), 0n, BigInt(BUF_BYTES))),
  measure(() => c32.ctrl_xor_v128(BUF_BYTES, 0, BUF_BYTES)));
addRow("ctrl_fill_u32_256k", "pure_mem_control",
  measure(() => c64.ctrl_fill_u32(BigInt(BUF_BYTES), 0xdeadbeef, BUF_U32)),
  measure(() => c32.ctrl_fill_u32(BUF_BYTES, 0xdeadbeef, BUF_U32)));
addRow("ctrl_fill_u32_64x4k_4x_off", "fill_u32_ablation",
  measure(() => { for (let p = 0; p < BUF_PAGES; p++) c64.ctrl_fill_u32(BigInt(BUF_BYTES + p * 4096), 0xdeadbeef, 1024); }),
  measure(() => { for (let p = 0; p < BUF_PAGES; p++) c32.ctrl_fill_u32(BUF_BYTES + p * 4096, 0xdeadbeef, 1024); }));
addRow("ctrl_fill_u32_64x4k_ptr_inc", "fill_u32_ablation",
  measure(() => { for (let p = 0; p < BUF_PAGES; p++) c64.ctrl_fill_u32_ptr_inc(BigInt(BUF_BYTES + p * 4096), 0xdeadbeef, 1024); }),
  measure(() => { for (let p = 0; p < BUF_PAGES; p++) c32.ctrl_fill_u32_ptr_inc(BUF_BYTES + p * 4096, 0xdeadbeef, 1024); }));
addRow("ctrl_fill_u32_64x4k_mfill", "fill_u32_ablation",
  measure(() => c64.ctrl_fill_u32_64x4k_mfill(BigInt(BUF_BYTES), 0xff, BigInt(BUF_BYTES))),
  measure(() => c32.ctrl_fill_u32_64x4k_mfill(BUF_BYTES, 0xff, BUF_BYTES)));

/* 2. Full Group E scattered 256 KiB (64 pages each, 256x256 RGBA32 equivalent) */
const h64 = new MockHost(true);
const h32 = new MockHost(false);
const i64 = new WebAssembly.Instance(new WebAssembly.Module(up64Bytes), h64.imports()).exports;
const i32 = new WebAssembly.Instance(new WebAssembly.Module(up32Bytes), h32.imports()).exports;
const vaDst = 0x80_0000_0000n, vaSrc = 0x80_0010_0000n, vaB = 0x80_0020_0000n, vaF32 = 0x80_0030_0000n;
for (let p = 0; p < BUF_PAGES; p++) {
  const sA = srcBuf.subarray(p * 4096, (p + 1) * 4096);
  const sB = srcBBuf.subarray(p * 4096, (p + 1) * 4096);
  const sF = srcF32Buf.subarray(p * 4096, (p + 1) * 4096);
  h64.mapPage(vaDst + BigInt(p) * PAGE_SIZE, { write: true });
  h64.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, { write: false, init: sA });
  h64.mapPage(vaB + BigInt(p) * PAGE_SIZE, { write: false, init: sB });
  h64.mapPage(vaF32 + BigInt(p) * PAGE_SIZE, { write: false, init: sF });
  h32.mapPage(vaDst + BigInt(p) * PAGE_SIZE, { write: true });
  h32.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, { write: false, init: sA });
  h32.mapPage(vaB + BigInt(p) * PAGE_SIZE, { write: false, init: sB });
  h32.mapPage(vaF32 + BigInt(p) * PAGE_SIZE, { write: false, init: sF });
}

for (const [name, fn64, fn32] of [
  ["group_e_copy_b2b_256k", () => i64.c_group_e_copy_b2b(vaDst, vaSrc, BUF_BYTES), () => i32.c_group_e_copy_b2b(vaDst, vaSrc, BUF_BYTES)],
  ["group_e_fill_b_256k", () => i64.c_group_e_fill_b(vaDst, 0x3c, BUF_BYTES), () => i32.c_group_e_fill_b(vaDst, 0x3c, BUF_BYTES)],
  ["group_e_fill_u32_256k", () => i64.c_group_e_fill_u32(vaDst, 0xdeadbeef, BUF_U32), () => i32.c_group_e_fill_u32(vaDst, 0xdeadbeef, BUF_U32)],
  ["group_e_fill_u32_uniform_256k", () => i64.c_group_e_fill_u32(vaDst, 0xffffffff, BUF_U32), () => i32.c_group_e_fill_u32(vaDst, 0xffffffff, BUF_U32)],
  ["group_e_copy_xor_v128_256k", () => i64.c_group_e_copy_xor_v128(vaDst, vaSrc, BUF_U32), () => i32.c_group_e_copy_xor_v128(vaDst, vaSrc, BUF_U32)],
  ["group_e_blend_3stream_v128_256k", () => i64.c_group_e_blend_3stream_v128(vaDst, vaSrc, vaB, BUF_U32), () => i32.c_group_e_blend_3stream_v128(vaDst, vaSrc, vaB, BUF_U32)],
  ["group_e_scale_add_f32_256k", () => i64.c_group_e_scale_add_f32(vaDst, vaF32, 1.5, -0.25, BUF_U32), () => i32.c_group_e_scale_add_f32(vaDst, vaF32, 1.5, -0.25, BUF_U32)],
]) {
  assert.equal(fn64(), 0, `${name} up64 ok`);
  assert.equal(fn32(), 0, `${name} up32 ok`);
  assert.equal(sha256(h64.readPages(vaDst, BUF_PAGES)), sha256(h32.readPages(vaDst, BUF_PAGES)), `${name} SHA-256 parity`);
  addRow(name, "group_e_256k", measure(fn64), measure(fn32));
}

/* 3. Standalone page_slice_* translation micro-cost (1000 calls per sample) */
const OUT_OFF = 1024;
addRow("page_slice_read_x1000", "page_slice_call",
  measure(() => { for (let k = 0; k < 1000; k++) i64.test_ps_read(vaSrc, 4096, OUT_OFF); }, 10, 80),
  measure(() => { for (let k = 0; k < 1000; k++) i32.test_ps_read(vaSrc, 4096, OUT_OFF); }, 10, 80));
addRow("page_slice_write_x1000", "page_slice_call",
  measure(() => { for (let k = 0; k < 1000; k++) i64.test_ps_write(vaDst, 4096, OUT_OFF); }, 10, 80),
  measure(() => { for (let k = 0; k < 1000; k++) i32.test_ps_write(vaDst, 4096, OUT_OFF); }, 10, 80));
addRow("page_slice_rw_x1000", "page_slice_call",
  measure(() => { for (let k = 0; k < 1000; k++) i64.test_ps_rw(vaDst, vaSrc, 4096, OUT_OFF); }, 10, 80),
  measure(() => { for (let k = 0; k < 1000; k++) i32.test_ps_rw(vaDst, vaSrc, 4096, OUT_OFF); }, 10, 80));

const report = {
  schema: "kwfex-z3-up64-vs-up32-group-e-attribution/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  nodeVersion: process.version,
  wasmBytes: { up64: up64Bytes.length, up32: up32Bytes.length, deltaUp64MinusUp32: up64Bytes.length - up32Bytes.length },
  watInstructionCounts: { up64: wat64, up32: wat32, deltaUp64MinusUp32: Object.fromEntries(Object.keys(wat64).map((k) => [k, wat64[k] - wat32[k]])) },
  rows,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);

console.log(`### UP64 vs UP32 Group E Attribution (\`v8_mock_tlb_only\`, \`liveLinuxIntegration: false\`, Node \`${process.version}\`)`);
console.log(`- Wasm bytes: UP64=${up64Bytes.length} vs UP32=${up32Bytes.length} (delta=${up64Bytes.length - up32Bytes.length})`);
console.log(`- WAT insns: UP64=${wat64.totalInsns} vs UP32=${wat32.totalInsns} (delta=${wat64.totalInsns - wat32.totalInsns}; i64.extend_i32_u=${wat64.i64Ext}/${wat32.i64Ext}, i32.wrap_i64=${wat64.i32Wrap}/${wat32.i32Wrap}, v128=${wat64.v128Ops}/${wat32.v128Ops}, bulk=${wat64.bulkOps}/${wat32.bulkOps})`);
console.log("| Workload | Category | UP64 med (us) | UP32 med (us) | UP64/UP32 |");
console.log("| --- | --- | ---: | ---: | ---: |");
for (const r of rows) {
  console.log(`| \`${r.name}\` | \`${r.category}\` | ${r.up64.medianUs} | ${r.up32.medianUs} | ${r.up64OverUp32}x |`);
}

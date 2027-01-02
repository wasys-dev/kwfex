#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Generic Inline Paged FastMem (D) + Checked Slow Path (C) Wasm-to-Wasm Emitter.
 *
 * Derived from frozen #92 @ 0edab6353ebd22477ebb108de4b6d5d0e436b138
 * (guestva_rewriter.mjs). Pure MIT, zero external dependencies, zero GPL code.
 * Aligned with C2-KWEMU-TLB-BINDING-V1.md (2026-12-31).
 *
 * Supported GuestVA memory operations (logical memidx=1):
 *   - 12 integer loads + 7 integer stores (exact #92 contract)
 *   - 4 scalar FP loads/stores: f32.load (0x2a), f64.load (0x2b),
 *     f32.store (0x38), f64.store (0x39) with bit-preserving IEEE-754
 *     reinterpret on C slow edges (zero new resolver imports!).
 *
 * Algorithm references (provenance):
 *   - wasys-dev/wafex @ 5caeb7a9 (MIT): BranchOps.cpp (~1247), IRCompiler.cpp
 *     (~2529, ~7064) — entry-hoisted TLB base, tag match, optional intra-loop
 *     single-entry same-page MRU cache (--hoist-mru, invalidated on every
 *     call/call_indirect/slow-path/exit!).
 *   - pithings/unkernel @ 242405bb (read-only layout reference): src/emu/kwemu.zig
 *     — 16-byte Tlb { tag: u64, add: u64 }, dtlb_n=16384, page_shift=12,
 *       code_flag=(1<<63) (NEVER masked off to admit direct writes!).
 */
import { readFileSync, writeFileSync } from "node:fs";

export const RAW_MEM_MODULE = "kwfex_guestva_raw";
export const RAW_MEM_NAME = "mem";
export const RESOLVER_MODULE = "kwfex_guestva";
export const DEFAULT_BACKING_MODULE = "kwfex_guestva_backing";
export const DEFAULT_BACKING_NAME = "mem";

export const INLINE_STATS_INDICES = Object.freeze({
  inline_read_hits: 0,
  inline_write_hits: 1,
  slow_fills: 2,
  code_page_slow_writes: 3,
  cross_page_slow_ops: 4,
  overflow_faults: 5,
  mru_hits: 6,
  safepoint_yields: 7,
  page_slice_hits: 8,
  page_slice_misses: 9,
});

/* Optional C-callable Group E page-slice intrinsics lowered from kwfex_guestva_raw imports. */
const RAW_PAGE_SLICE_SPECS = Object.freeze({
  page_slice_read:         { params: [0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_write:        { params: [0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_read2:             { params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_read2_span:        { params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_rw:           { params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_copy_overlap: { params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_read_span:    { params: [0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_write_span:   { params: [0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_rw_span:           { params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_copy_overlap_span: { params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_rw3:               { params: [0x7e, 0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  page_slice_rw3_span:          { params: [0x7e, 0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  preflight_read_span:     { params: [0x7e, 0x7e], results: [0x7f] },
  preflight_write_span:    { params: [0x7e, 0x7e], results: [0x7f] },
  preflight_rect_rw:       { params: [0x7e, 0x7e, 0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  preflight_rect_read:     { params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  preflight_rect_write:    { params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  preflight_rect_rw3:      { params: [0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7f, 0x7f, 0x7f, 0x7f], results: [0x7f] },
  preflight_span_disjoint:    { params: [0x7e, 0x7e, 0x7e, 0x7e, 0x7f], results: [0x7f] },
  preflight_rect_coalesce_rw:   { params: [0x7e, 0x7e, 0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  preflight_span_disjoint_rw3:  { params: [0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e], results: [0x7f] },
  preflight_rect_coalesce_write:{ params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  preflight_rect_coalesce_rw3:  { params: [0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f] },
  atomic_load_u32:         { params: [0x7e, 0x7f], results: [0x7f] },
  atomic_load_u64:         { params: [0x7e, 0x7f], results: [0x7f] },
  atomic_store_u32:        { params: [0x7e, 0x7f], results: [0x7f] },
  atomic_store_u64:        { params: [0x7e, 0x7e], results: [0x7f] },
  atomic_rmw_add_u32:      { params: [0x7e, 0x7f, 0x7f], results: [0x7f] },
  atomic_rmw_add_u64:      { params: [0x7e, 0x7e, 0x7f], results: [0x7f] },
  atomic_rmw_sub_u32:      { params: [0x7e, 0x7f, 0x7f], results: [0x7f] },
  atomic_rmw_sub_u64:      { params: [0x7e, 0x7e, 0x7f], results: [0x7f] },
  atomic_rmw_and_u32:      { params: [0x7e, 0x7f, 0x7f], results: [0x7f] },
  atomic_rmw_and_u64:      { params: [0x7e, 0x7e, 0x7f], results: [0x7f] },
  atomic_rmw_or_u32:       { params: [0x7e, 0x7f, 0x7f], results: [0x7f] },
  atomic_rmw_or_u64:       { params: [0x7e, 0x7e, 0x7f], results: [0x7f] },
  atomic_rmw_xor_u32:      { params: [0x7e, 0x7f, 0x7f], results: [0x7f] },
  atomic_rmw_xor_u64:      { params: [0x7e, 0x7e, 0x7f], results: [0x7f] },
  atomic_rmw_xchg_u32:     { params: [0x7e, 0x7f, 0x7f], results: [0x7f] },
  atomic_rmw_xchg_u64:     { params: [0x7e, 0x7e, 0x7f], results: [0x7f] },
  atomic_cmpxchg_u32:      { params: [0x7e, 0x7f, 0x7f, 0x7f], results: [0x7f] },
  atomic_cmpxchg_u64:      { params: [0x7e, 0x7e, 0x7e, 0x7f], results: [0x7f] },
});

/* Optional in-place lowered backing-memory intrinsics for authorized Group E C inner loops.
 * Requires --emit-page-slice (emitPageSliceHelpers: true).
 * All scalar/v128 ops emit align=0 (safe for alignments 1..16 on UP64 & UP32);
 * copy_b2b lowers to Wasm memory.copy (exact memmove semantics even if overlapping). */
export const BACKING_RAW_MODULE = "kwfex_backing_raw";
const BACKING_RAW_SPECS = Object.freeze({
  load_u8:    { params: [0x7e], results: [0x7f], kind: "load",  op: 0x2d, align: 0 },
  load_u16:   { params: [0x7e], results: [0x7f], kind: "load",  op: 0x2f, align: 1 },
  load_u32:   { params: [0x7e], results: [0x7f], kind: "load",  op: 0x28, align: 2 },
  load_u64:   { params: [0x7e], results: [0x7e], kind: "load",  op: 0x29, align: 3 },
  load_f32:   { params: [0x7e], results: [0x7d], kind: "load",  op: 0x2a, align: 2 },
  load_f64:   { params: [0x7e], results: [0x7c], kind: "load",  op: 0x2b, align: 3 },
  store_u8:   { params: [0x7e, 0x7f], results: [], kind: "store", op: 0x3a, align: 0, valType: 0x7f },
  store_u16:  { params: [0x7e, 0x7f], results: [], kind: "store", op: 0x3b, align: 1, valType: 0x7f },
  store_u32:  { params: [0x7e, 0x7f], results: [], kind: "store", op: 0x36, align: 2, valType: 0x7f },
  store_u64:  { params: [0x7e, 0x7e], results: [], kind: "store", op: 0x37, align: 3, valType: 0x7e },
  store_f32:  { params: [0x7e, 0x7d], results: [], kind: "store", op: 0x38, align: 2, valType: 0x7d },
  store_f64:  { params: [0x7e, 0x7c], results: [], kind: "store", op: 0x39, align: 3, valType: 0x7c },
  load_v128:  { params: [0x7e], results: [0x7b], kind: "vload",  sub: 0,  align: 0 },
  store_v128: { params: [0x7e, 0x7b], results: [], kind: "vstore", sub: 11, align: 0, valType: 0x7b },
  load_v64:   { params: [0x7e], results: [0x7b], kind: "vload",  sub: 93, align: 0 },
  store_v64:  { params: [0x7e, 0x7b], results: [], kind: "vstore", sub: 91, align: 0, valType: 0x7b, lane: 0 },
  load_v32:     { params: [0x7e], results: [0x7b], kind: "vload",  sub: 92, align: 0 },
  store_v32:    { params: [0x7e, 0x7b], results: [], kind: "vstore", sub: 90, align: 0, valType: 0x7b, lane: 0 },
  store_v16:    { params: [0x7e, 0x7b], results: [], kind: "vstore", sub: 89, align: 0, valType: 0x7b, lane: 0 },
  store_v8:     { params: [0x7e, 0x7b], results: [], kind: "vstore", sub: 88, align: 0, valType: 0x7b, lane: 0 },
  load_v8x8_u:   { params: [0x7e], results: [0x7b], kind: "vload",  sub: 2,  align: 0 },
  load_v16x4_u:  { params: [0x7e], results: [0x7b], kind: "vload",  sub: 4,  align: 0 },
  load_v32x2_u:  { params: [0x7e], results: [0x7b], kind: "vload",  sub: 6,  align: 0 },
  load_v8x8_s:   { params: [0x7e], results: [0x7b], kind: "vload",  sub: 1,  align: 0 },
  load_v16x4_s:  { params: [0x7e], results: [0x7b], kind: "vload",  sub: 3,  align: 0 },
  load_v32x2_s:  { params: [0x7e], results: [0x7b], kind: "vload",  sub: 5,  align: 0 },
  load_v32_splat:{ params: [0x7e], results: [0x7b], kind: "vload",  sub: 9,  align: 0 },
  copy:       { params: [0x7e, 0x7e, 0x7f], results: [], kind: "bcopy" },
  fill:       { params: [0x7e, 0x7f, 0x7f], results: [], kind: "bfill" },
  copy_b2b:   { params: [0x7e, 0x7e, 0x7f], results: [], kind: "bcopy" },
  copy_b2p:   { params: [0x7f, 0x7e, 0x7f], results: [], kind: "copy_b2p" },
  copy_p2b:   { params: [0x7e, 0x7f, 0x7f], results: [], kind: "copy_p2b" },
  fill_b:     { params: [0x7e, 0x7f, 0x7f], results: [], kind: "bfill" },
  fill_u32:   { params: [0x7e, 0x7f, 0x7f], results: [], kind: "fill_u32" },
});

export const ALLOWED_MEM1_LOADS = new Map([
  [0x28, { name: "i32.load",     kind: "u32", size: 4, op: 0x28, align: 2, out: "i32", ext: null }],
  [0x29, { name: "i64.load",     kind: "u64", size: 8, op: 0x29, align: 3, out: "i64", ext: null }],
  [0x2a, { name: "f32.load",     kind: "u32", size: 4, op: 0x2a, align: 2, out: "f32", ext: "f32_reint" }],
  [0x2b, { name: "f64.load",     kind: "u64", size: 8, op: 0x2b, align: 3, out: "f64", ext: "f64_reint" }],
  [0x2c, { name: "i32.load8_s",  kind: "u8",  size: 1, op: 0x2d, align: 0, out: "i32", ext: "i32_8s" }],
  [0x2d, { name: "i32.load8_u",  kind: "u8",  size: 1, op: 0x2d, align: 0, out: "i32", ext: null }],
  [0x2e, { name: "i32.load16_s", kind: "u16", size: 2, op: 0x2f, align: 1, out: "i32", ext: "i32_16s" }],
  [0x2f, { name: "i32.load16_u", kind: "u16", size: 2, op: 0x2f, align: 1, out: "i32", ext: null }],
  [0x30, { name: "i64.load8_s",  kind: "u8",  size: 1, op: 0x2d, align: 0, out: "i64", ext: "i64_8s" }],
  [0x31, { name: "i64.load8_u",  kind: "u8",  size: 1, op: 0x2d, align: 0, out: "i64", ext: "i64_u" }],
  [0x32, { name: "i64.load16_s", kind: "u16", size: 2, op: 0x2f, align: 1, out: "i64", ext: "i64_16s" }],
  [0x33, { name: "i64.load16_u", kind: "u16", size: 2, op: 0x2f, align: 1, out: "i64", ext: "i64_u" }],
  [0x34, { name: "i64.load32_s", kind: "u32", size: 4, op: 0x28, align: 2, out: "i64", ext: "i64_32s" }],
  [0x35, { name: "i64.load32_u", kind: "u32", size: 4, op: 0x28, align: 2, out: "i64", ext: "i64_u" }],
]);

export const ALLOWED_MEM1_STORES = new Map([
  [0x36, { name: "i32.store",   kind: "u32", size: 4, op: 0x36, align: 2, val: "i32" }],
  [0x37, { name: "i64.store",   kind: "u64", size: 8, op: 0x37, align: 3, val: "i64" }],
  [0x38, { name: "f32.store",   kind: "u32", size: 4, op: 0x38, align: 2, val: "f32" }],
  [0x39, { name: "f64.store",   kind: "u64", size: 8, op: 0x39, align: 3, val: "f64" }],
  [0x3a, { name: "i32.store8",  kind: "u8",  size: 1, op: 0x3a, align: 0, val: "i32" }],
  [0x3b, { name: "i32.store16", kind: "u16", size: 2, op: 0x3b, align: 1, val: "i32" }],
  [0x3c, { name: "i64.store8",  kind: "u8",  size: 1, op: 0x3a, align: 0, val: "i64" }],
  [0x3d, { name: "i64.store16", kind: "u16", size: 2, op: 0x3b, align: 1, val: "i64" }],
  [0x3e, { name: "i64.store32", kind: "u32", size: 4, op: 0x36, align: 2, val: "i64" }],
]);

const ALL_MEM_LOAD_STORE_OPS = new Set([
  0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
  0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
  0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e,
]);

export const VAL_I32 = 0x7f;
export const VAL_I64 = 0x7e;
export const VAL_F32 = 0x7d;
export const VAL_F64 = 0x7c;
export const VAL_V128 = 0x7b;
export const TYPE_FUNC = 0x60;

const SIMD_MEMARG_OPS = new Set([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 92, 93]);
const SIMD_MEMARG_LANE_OPS = new Set([84, 85, 86, 87, 88, 89, 90, 91]);
const SIMD_SUB_LOAD_OPS = new Map([
  [1,  { name: "v128.load8x8_s",   kind: "u64", post: [0xfd, ...encU32(0x12), 0xfd, ...encU32(0x87)] }],
  [2,  { name: "v128.load8x8_u",   kind: "u64", post: [0xfd, ...encU32(0x12), 0xfd, ...encU32(0x89)] }],
  [3,  { name: "v128.load16x4_s",  kind: "u64", post: [0xfd, ...encU32(0x12), 0xfd, ...encU32(0xa7)] }],
  [4,  { name: "v128.load16x4_u",  kind: "u64", post: [0xfd, ...encU32(0x12), 0xfd, ...encU32(0xa9)] }],
  [5,  { name: "v128.load32x2_s",  kind: "u64", post: [0xfd, ...encU32(0x12), 0xfd, ...encU32(0xc7)] }],
  [6,  { name: "v128.load32x2_u",  kind: "u64", post: [0xfd, ...encU32(0x12), 0xfd, ...encU32(0xc9)] }],
  [7,  { name: "v128.load8_splat",  kind: "u8",  post: [0xfd, ...encU32(0x0f)] }],
  [8,  { name: "v128.load16_splat", kind: "u16", post: [0xfd, ...encU32(0x10)] }],
  [9,  { name: "v128.load32_splat", kind: "u32", post: [0xfd, ...encU32(0x11)] }],
  [10, { name: "v128.load64_splat", kind: "u64", post: [0xfd, ...encU32(0x12)] }],
  [92, { name: "v128.load32_zero",  kind: "u32", post: [0xad, 0xfd, ...encU32(0x12), 0x42, 0x00, 0xfd, ...encU32(0x1e), 0x01] }],
  [93, { name: "v128.load64_zero",  kind: "u64", post: [0xfd, ...encU32(0x12), 0x42, 0x00, 0xfd, ...encU32(0x1e), 0x01] }],
]);
const SIMD_LANE_LOAD_SPEC = new Map([
  [84, { name: "v128.load8_lane",  kind: "u8",  replaceOp: 0x17 }],
  [85, { name: "v128.load16_lane", kind: "u16", replaceOp: 0x1a }],
  [86, { name: "v128.load32_lane", kind: "u32", replaceOp: 0x1c }],
  [87, { name: "v128.load64_lane", kind: "u64", replaceOp: 0x1e }],
]);
const SIMD_LANE_STORE_SPEC = new Map([
  [88, { name: "v128.store8_lane",  kind: "u8",  extractOp: 0x16 }],
  [89, { name: "v128.store16_lane", kind: "u16", extractOp: 0x19 }],
  [90, { name: "v128.store32_lane", kind: "u32", extractOp: 0x1b }],
  [91, { name: "v128.store64_lane", kind: "u64", extractOp: 0x1d }],
]);
const ATOMIC_MEMARG_OPS = new Set([
  0x00, 0x01, 0x02,
  ...Array.from({ length: 0x4e - 0x10 + 1 }, (_, i) => 0x10 + i),
]);

export const DEFAULT_TLB_LAYOUT = Object.freeze({
  schema: "kwfex-kwemu-tlb-layout/v1",
  unkernelPin: "242405bba3ba617b63044c03e6d7d8ce53bf82f1",
  profile: "up64",
  backingMemModule: DEFAULT_BACKING_MODULE,
  backingMemName: DEFAULT_BACKING_NAME,
  backingMemType: "memory64",
  backing_import_module: DEFAULT_BACKING_MODULE,
  backing_import_name: DEFAULT_BACKING_NAME,
  backing_shared: false,
  backing_min_pages: 0,
  backing_max_pages: null,
  vaWidth: 64,
  cpuIndexWidth: 64,
  pageShift: 12,
  pageSize: 4096,
  entryBytes: 16,
  entryTagOffset: 0,
  entryAddOffset: 8,
  dtlbBits: 14,
  dtlbEntries: 16384,
  indexMask: 16383,
  invalidTag: "0xffffffffffffffff",
  codeFlag: "0x8000000000000000",
  resolverModule: RESOLVER_MODULE,
  tlbReadBaseImport: "tlb_r_base",
  tlbWriteBaseImport: "tlb_w_base",
  tlbContextValidImport: "tlb_valid",
});

export class RewriteError extends Error {
  constructor(code, detail, extra = {}) {
    super(`${code}: ${detail}`);
    this.code = code;
    this.detail = detail;
    Object.assign(this, extra);
  }
}

/* ---------------- LEB128 helpers ---------------- */
export function encU32(v) {
  let n = v >>> 0;
  const out = [];
  do { let b = n & 0x7f; n >>>= 7; if (n !== 0) b |= 0x80; out.push(b); } while (n !== 0);
  return out;
}
export function encU64(v) {
  let n = BigInt(v) & 0xffffffffffffffffn;
  const out = [];
  do { let b = Number(n & 0x7fn); n >>= 7n; if (n !== 0n) b |= 0x80; out.push(b); } while (n !== 0n);
  return out;
}
export function encS64(v) {
  let n = BigInt.asIntN(64, BigInt(v));
  const out = [];
  while (true) {
    const b = Number(n & 0x7fn); n >>= 7n;
    if ((n === 0n && (b & 0x40) === 0) || (n === -1n && (b & 0x40) !== 0)) { out.push(b); break; }
    out.push(b | 0x80);
  }
  return out;
}
export function encS32(v) {
  let n = v | 0;
  const out = [];
  while (true) {
    const b = n & 0x7f; n >>= 7;
    if ((n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0)) { out.push(b); break; }
    out.push(b | 0x80);
  }
  return out;
}
function appendBytes(dst, src) {
  for (let i = 0; i < src.length; i++) dst.push(src[i]);
  return dst;
}
export function encStr(s) { const b = Buffer.from(s, "utf8"); const out = encU32(b.length); appendBytes(out, b); return out; }
export function encVec(items) { const out = encU32(items.length); for (const it of items) appendBytes(out, it); return out; }
export function encSection(id, payload) { const out = [id]; appendBytes(out, encU32(payload.length)); appendBytes(out, payload); return out; }
function encMemArg(align, memidx, offset = 0n) {
  if (memidx === 0) return [...encU32(align), ...encU64(offset)];
  return [...encU32(align | 0x40), ...encU32(memidx), ...encU64(offset)];
}

class Reader {
  constructor(buf) { this.buf = buf; this.pos = 0; }
  eof() { return this.pos >= this.buf.length; }
  u8() { if (this.pos >= this.buf.length) throw new RewriteError("REJECT_MALFORMED_WASM", "unexpected EOF"); return this.buf[this.pos++]; }
  bytes(n) { if (this.pos + n > this.buf.length) throw new RewriteError("REJECT_MALFORMED_WASM", "truncated slice"); const s = this.buf.subarray(this.pos, this.pos + n); this.pos += n; return s; }
  u32() {
    let r = 0, s = 0;
    while (true) { const b = this.u8(); r |= (b & 0x7f) << s; if ((b & 0x80) === 0) return r >>> 0; s += 7; if (s > 35) throw new RewriteError("REJECT_MALFORMED_WASM", "u32 LEB overflow"); }
  }
  u64() {
    let r = 0n, s = 0n;
    while (true) { const b = this.u8(); r |= BigInt(b & 0x7f) << s; if ((b & 0x80) === 0) return r; s += 7n; if (s > 70n) throw new RewriteError("REJECT_MALFORMED_WASM", "u64 LEB overflow"); }
  }
  s33() {
    let r = 0n, s = 0n, b = 0;
    while (true) { b = this.u8(); r |= BigInt(b & 0x7f) << s; s += 7n; if ((b & 0x80) === 0) break; if (s > 40n) throw new RewriteError("REJECT_MALFORMED_WASM", "s33 LEB overflow"); }
    if (s < 64n && (b & 0x40) !== 0) r |= -(1n << s);
    return r;
  }
  str() { return Buffer.from(this.bytes(this.u32())).toString("utf8"); }
  readMemArg() {
    const alignRaw = this.u32();
    const hasMemIdx = (alignRaw & 0x40) !== 0;
    return { alignRaw, align: alignRaw & ~0x40, hasMemIdx, memidx: hasMemIdx ? this.u32() : 0, offset: this.u64() };
  }
  skipInitExpr() {
    const start = this.pos;
    while (true) {
      const op = this.u8();
      if (op === 0x0b) break;
      if (op === 0x41) this.s33();
      else if (op === 0x42) this.u64();
      else if (op === 0x43) this.bytes(4);
      else if (op === 0x44) this.bytes(8);
      else if (op === 0x23 || op === 0xd2) this.u32();
      else if (op === 0xd0) this.u8();
      else if (op === 0x6a || op === 0x6b || op === 0x6c || op === 0x7c || op === 0x7d || op === 0x7e) { /* ext const */ }
      else throw new RewriteError("REJECT_MALFORMED_WASM", `unsupported init expr op 0x${op.toString(16)}`);
    }
    return this.buf.subarray(start, this.pos);
  }
}

export function parseSections(bytes) {
  if (bytes.length < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d || bytes[4] !== 0x01 || bytes[5] !== 0x00 || bytes[6] !== 0x00 || bytes[7] !== 0x00) {
    throw new RewriteError("REJECT_MALFORMED_WASM", "bad wasm magic/version");
  }
  const r = new Reader(bytes); r.pos = 8;
  const sections = [];
  while (!r.eof()) { const id = r.u8(); const size = r.u32(); sections.push({ id, data: r.bytes(size) }); }
  return sections;
}

function readLimits(r) {
  const flags = r.u8();
  const is64 = (flags & 0x04) !== 0;
  const hasMax = (flags & 0x01) !== 0;
  const isShared = (flags & 0x02) !== 0;
  const min = is64 ? r.u64() : BigInt(r.u32());
  const max = hasMax ? (is64 ? r.u64() : BigInt(r.u32())) : null;
  return { flags, is64, hasMax, isShared, min, max };
}

function parseTypes(data) {
  const r = new Reader(data); const n = r.u32(); const out = [];
  for (let i = 0; i < n; i++) {
    const form = r.u8();
    if (form !== TYPE_FUNC) throw new RewriteError("REJECT_UNSUPPORTED_OP", `non-func type form 0x${form.toString(16)}`);
    out.push({ params: [...r.bytes(r.u32())], results: [...r.bytes(r.u32())] });
  }
  return out;
}
function parseImports(data) {
  const r = new Reader(data); const n = r.u32(); const out = [];
  for (let i = 0; i < n; i++) {
    const mod = r.str(), name = r.str(), kind = r.u8(), rawStart = r.pos;
    let desc = {};
    if (kind === 0) desc = { typeIdx: r.u32() };
    else if (kind === 1) desc = { elemType: r.u8(), limits: readLimits(r) };
    else if (kind === 2) desc = { limits: readLimits(r) };
    else if (kind === 3) desc = { valType: r.u8(), mut: r.u8() };
    else throw new RewriteError("REJECT_UNEXPECTED_IMPORT", `unsupported import kind ${kind}`);
    out.push({ mod, name, kind, desc, rawDesc: data.subarray(rawStart, r.pos) });
  }
  return out;
}
function parseFuncs(data) { const r = new Reader(data); const n = r.u32(); const out = []; for (let i = 0; i < n; i++) out.push(r.u32()); return out; }
function parseGlobals(data) {
  const r = new Reader(data); const n = r.u32(); const out = [];
  for (let i = 0; i < n; i++) out.push({ valType: r.u8(), mut: r.u8(), init: r.skipInitExpr() });
  return out;
}
function parseExports(data) { const r = new Reader(data); const n = r.u32(); const out = []; for (let i = 0; i < n; i++) out.push({ name: r.str(), kind: r.u8(), idx: r.u32() }); return out; }
function parseElements(data) {
  const r = new Reader(data); const n = r.u32(); const out = [];
  for (let i = 0; i < n; i++) {
    const flags = r.u32(); const elem = { flags };
    if (flags === 0) { elem.offsetExpr = r.skipInitExpr(); const m = r.u32(); elem.funcIdxs = []; for (let j = 0; j < m; j++) elem.funcIdxs.push(r.u32()); }
    else if (flags === 1 || flags === 3) { elem.elemKind = r.u8(); const m = r.u32(); elem.funcIdxs = []; for (let j = 0; j < m; j++) elem.funcIdxs.push(r.u32()); }
    else if (flags === 2) { elem.tableIdx = r.u32(); elem.offsetExpr = r.skipInitExpr(); elem.elemKind = r.u8(); const m = r.u32(); elem.funcIdxs = []; for (let j = 0; j < m; j++) elem.funcIdxs.push(r.u32()); }
    else throw new RewriteError("REJECT_UNSUPPORTED_OP", `element flags ${flags} not supported`);
    out.push(elem);
  }
  return out;
}
function parseData(data) {
  const r = new Reader(data); const n = r.u32(); const out = [];
  for (let i = 0; i < n; i++) {
    const flags = r.u32(); let memidx = 0, offsetExpr = null;
    if (flags === 0) offsetExpr = r.skipInitExpr();
    else if (flags === 1) { /* passive */ }
    else if (flags === 2) { memidx = r.u32(); offsetExpr = r.skipInitExpr(); }
    else throw new RewriteError("REJECT_MALFORMED_WASM", `unknown data segment flags ${flags}`);
    out.push({ flags, memidx, offsetExpr, init: r.bytes(r.u32()) });
  }
  return out;
}
function parseCodeBodies(data) {
  const r = new Reader(data); const n = r.u32(); const out = [];
  for (let i = 0; i < n; i++) {
    const bb = r.bytes(r.u32()); const br = new Reader(bb);
    const ldc = br.u32(); const locals = [];
    for (let j = 0; j < ldc; j++) locals.push({ count: br.u32(), type: br.u8() });
    out.push({ locals, expr: bb.subarray(br.pos) });
  }
  return out;
}

export function validateTlbLayout(layout) {
  const L = { ...DEFAULT_TLB_LAYOUT, ...(layout ?? {}) };
  if (L.schema !== "kwfex-kwemu-tlb-layout/v1") {
    throw new RewriteError("REJECT_BAD_TLB_LAYOUT", `unsupported schema: ${L.schema}`);
  }
  if (!["memory64", "wasm32"].includes(L.backingMemType)) {
    throw new RewriteError("REJECT_BAD_TLB_LAYOUT", `unsupported backingMemType: ${L.backingMemType}`);
  }
  if ((1 << L.pageShift) !== L.pageSize) {
    throw new RewriteError("REJECT_BAD_TLB_LAYOUT", `pageSize ${L.pageSize} != 1 << ${L.pageShift}`);
  }
  if ((1 << L.dtlbBits) !== L.dtlbEntries || L.indexMask !== L.dtlbEntries - 1) {
    throw new RewriteError("REJECT_BAD_TLB_LAYOUT", "dtlbEntries/indexMask mismatch");
  }
  if (L.entryBytes !== 16 || L.entryTagOffset !== 0 || L.entryAddOffset !== 8) {
    throw new RewriteError("REJECT_BAD_TLB_LAYOUT", "only 16-byte Tlb { tag@0, add@8 } supported");
  }
  /* Normalize snake_case C2 contract keys with legacy camelCase fallback. */
  L.backing_import_module = String(
    layout?.backing_import_module ?? layout?.backingMemModule ?? DEFAULT_TLB_LAYOUT.backing_import_module,
  );
  L.backing_import_name = String(
    layout?.backing_import_name ?? layout?.backingMemName ?? DEFAULT_TLB_LAYOUT.backing_import_name,
  );
  L.backing_shared = Boolean(layout?.backing_shared ?? DEFAULT_TLB_LAYOUT.backing_shared);
  L.backing_min_pages = BigInt(layout?.backing_min_pages ?? DEFAULT_TLB_LAYOUT.backing_min_pages);
  const rawMax = layout?.backing_max_pages !== undefined ? layout.backing_max_pages : DEFAULT_TLB_LAYOUT.backing_max_pages;
  L.backing_max_pages = rawMax === null || rawMax === undefined ? null : BigInt(rawMax);
  if (L.backing_shared && L.backing_max_pages === null) {
    throw new RewriteError("REJECT_BAD_TLB_LAYOUT", "shared backing memory requires backing_max_pages");
  }
  if (L.backing_max_pages !== null && L.backing_max_pages < L.backing_min_pages) {
    throw new RewriteError("REJECT_BAD_TLB_LAYOUT", "backing_max_pages < backing_min_pages");
  }
  return L;
}

function processExpr(expr, funcIdx, opts) {
  const r = new Reader(expr);
  const out = opts ? [] : null;
  const emit = (arr) => { if (out) for (const b of arr) out.push(b); };
  const stats = {
    mem0Ops: 0,
    mem1Loads: 0,
    mem1Stores: 0,
    mem1FpOps: 0,
    mem1SimdLoads: 0,
    mem1SimdStores: 0,
    mem1SimdSubOps: 0,
    mem1BulkFill: 0,
    mem1BulkCopyG2G: 0,
    mem1BulkCopyP2G: 0,
    mem1BulkCopyG2P: 0,
  };

  while (!r.eof()) {
    const op = r.u8();
    if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0b || op === 0x0f || op === 0x1a || op === 0x1b) {
      emit([op]);
    } else if (op === 0x02 || op === 0x03 || op === 0x04) {
      const s = r.pos; r.s33(); emit([op, ...expr.subarray(s, r.pos)]);
    } else if (op === 0x0c || op === 0x0d) {
      emit([op, ...encU32(r.u32())]);
    } else if (op === 0x0e) {
      const n = r.u32(); const targets = []; for (let i = 0; i < n; i++) targets.push(r.u32());
      emit([op, ...encU32(n), ...targets.flatMap(encU32), ...encU32(r.u32())]);
    } else if (op === 0x10) {
      const idx = r.u32();
      if (opts?.tryLowerBackingRaw) {
        const lowered = opts.tryLowerBackingRaw(idx);
        if (lowered) {
          stats.backingRawCallsLowered = (stats.backingRawCallsLowered || 0) + 1;
          emit(lowered);
          continue;
        }
      }
      /* Preserve MRU across provably pure GuestVA leaf stubs (no nested calls/globals/side effects); invalidate on ALL other calls! */
      if (opts?.invalidateMru && !opts.pureLeafSet?.has(idx)) emit(opts.invalidateMru());
      emit([op, ...encU32(opts ? opts.remapFuncIdx(idx) : idx)]);
    } else if (op === 0x11) {
      const t = r.u32(), tbl = r.u32();
      if (opts?.invalidateMru) emit(opts.invalidateMru());
      emit([op, ...encU32(t), ...encU32(tbl)]);
    } else if (op === 0x1c) {
      const n = r.u32(); emit([op, ...encU32(n), ...r.bytes(n)]);
    } else if (op >= 0x20 && op <= 0x26) {
      emit([op, ...encU32(r.u32())]);
    } else if (ALL_MEM_LOAD_STORE_OPS.has(op)) {
      const ma = r.readMemArg();
      if (ma.memidx > 1) throw new RewriteError("REJECT_UNSUPPORTED_OP", `memidx ${ma.memidx} >= 2 unsupported`, { op, memidx: ma.memidx, funcIdx });
      if (ma.memidx === 0) {
        stats.mem0Ops++;
        if (opts) emit([op, ...encMemArg(ma.align, opts.privateMemIdx, ma.offset)]);
      } else if (ALLOWED_MEM1_LOADS.has(op)) {
        const info = ALLOWED_MEM1_LOADS.get(op);
        stats.mem1Loads++;
        if (info.out === "f32" || info.out === "f64") stats.mem1FpOps++;
        if (opts) emit(opts.emitLoad(info, ma.offset));
      } else if (ALLOWED_MEM1_STORES.has(op)) {
        const info = ALLOWED_MEM1_STORES.get(op);
        stats.mem1Stores++;
        if (info.val === "f32" || info.val === "f64") stats.mem1FpOps++;
        if (opts) emit(opts.emitStore(info, ma.offset));
      } else {
        throw new RewriteError("REJECT_UNSUPPORTED_OP", `unsupported load/store 0x${op.toString(16)} on memory 1`, { op, memidx: 1, funcIdx });
      }
    } else if (op === 0x3f || op === 0x40) {
      const memidx = r.u32();
      if (memidx !== 0) throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.${op === 0x3f ? "size" : "grow"} on memory ${memidx} rejected`);
      stats.mem0Ops++;
      if (opts) emit([op, ...encU32(opts.privateMemIdx)]);
    } else if (op === 0x41) { const s = r.pos; r.s33(); emit([op, ...expr.subarray(s, r.pos)]); }
    else if (op === 0x42) { const s = r.pos; r.u64(); emit([op, ...expr.subarray(s, r.pos)]); }
    else if (op === 0x43) emit([op, ...r.bytes(4)]);
    else if (op === 0x44) emit([op, ...r.bytes(8)]);
    else if ((op >= 0x45 && op <= 0xc4) || op === 0xd1) emit([op]);
    else if (op === 0xd0) emit([op, r.u8()]);
    else if (op === 0xd2) emit([op, ...encU32(opts ? opts.remapFuncIdx(r.u32()) : r.u32())]);
    else if (op === 0xfc) {
      const sub = r.u32();
      if (sub <= 7) emit([0xfc, ...encU32(sub)]);
      else if (sub === 8) {
        const d = r.u32(), m = r.u32();
        if (m !== 0) throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.init on memory ${m} rejected`);
        stats.mem0Ops++;
        if (opts) emit([0xfc, ...encU32(sub), ...encU32(d), ...encU32(opts.privateMemIdx)]);
      } else if (sub === 9) emit([0xfc, ...encU32(sub), ...encU32(r.u32())]);
      else if (sub === 10) {
        const d = r.u32(), s = r.u32();
        if (d > 1 || s > 1) throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.copy involving ${d}/${s} rejected`);
        if (d === 0 && s === 0) {
          stats.mem0Ops++;
          if (opts) emit([0xfc, ...encU32(sub), ...encU32(opts.privateMemIdx), ...encU32(opts.privateMemIdx)]);
        } else if (d === 1 && s === 1) {
          stats.mem1BulkCopyG2G++;
          if (opts) {
            if (opts.invalidateMru) emit(opts.invalidateMru());
            emit([0x10, ...encU32(opts.bulkIdx.copyG2G)]);
          }
        } else if (d === 1 && s === 0) {
          stats.mem1BulkCopyP2G++;
          if (opts) {
            if (opts.invalidateMru) emit(opts.invalidateMru());
            emit([0x10, ...encU32(opts.bulkIdx.copyP2G)]);
          }
        } else {
          stats.mem1BulkCopyG2P++;
          if (opts) {
            if (opts.invalidateMru) emit(opts.invalidateMru());
            emit([0x10, ...encU32(opts.bulkIdx.copyG2P)]);
          }
        }
      } else if (sub === 11) {
        const m = r.u32();
        if (m > 1) throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.fill on memory ${m} rejected`);
        if (m === 0) {
          stats.mem0Ops++;
          if (opts) emit([0xfc, ...encU32(sub), ...encU32(opts.privateMemIdx)]);
        } else {
          stats.mem1BulkFill++;
          if (opts) {
            if (opts.invalidateMru) emit(opts.invalidateMru());
            emit([0x10, ...encU32(opts.bulkIdx.fill)]);
          }
        }
      } else if (sub === 12 || sub === 14) emit([0xfc, ...encU32(sub), ...encU32(r.u32()), ...encU32(r.u32())]);
      else if (sub === 13 || (sub >= 15 && sub <= 17)) emit([0xfc, ...encU32(sub), ...encU32(r.u32())]);
      else throw new RewriteError("REJECT_UNSUPPORTED_OP", `unsupported 0xfc sub-opcode ${sub}`);
    } else if (op === 0xfd) {
      const sub = r.u32();
      if (SIMD_MEMARG_OPS.has(sub)) {
        const ma = r.readMemArg();
        if (ma.memidx > 1) throw new RewriteError("REJECT_UNSUPPORTED_OP", `SIMD memidx ${ma.memidx} >= 2 unsupported`);
        if (ma.memidx === 0) {
          stats.mem0Ops++;
          if (opts) emit([0xfd, ...encU32(sub), ...encMemArg(ma.align, opts.privateMemIdx, ma.offset)]);
        } else if (sub === 0) {
          stats.mem1SimdLoads++;
          if (opts) emit(opts.emitV128Load(ma.offset));
        } else if (sub === 11) {
          stats.mem1SimdStores++;
          if (opts) emit(opts.emitV128Store(ma.offset));
        } else if (SIMD_SUB_LOAD_OPS.has(sub)) {
          stats.mem1SimdSubOps++;
          if (opts) emit(opts.emitV128SubLoad(sub, ma.offset));
        } else {
          throw new RewriteError("REJECT_UNSUPPORTED_SIMD_GUESTVA", `unsupported SIMD load/store 0xfd ${sub} on GuestVA memory 1`, { sub, funcIdx });
        }
      } else if (SIMD_MEMARG_LANE_OPS.has(sub)) {
        const ma = r.readMemArg();
        const lane = r.u8();
        if (ma.memidx > 1) throw new RewriteError("REJECT_UNSUPPORTED_OP", `SIMD lane memidx ${ma.memidx} >= 2 unsupported`);
        if (ma.memidx === 0) {
          stats.mem0Ops++;
          if (opts) emit([0xfd, ...encU32(sub), ...encMemArg(ma.align, opts.privateMemIdx, ma.offset), lane]);
        } else if (SIMD_LANE_LOAD_SPEC.has(sub)) {
          stats.mem1SimdSubOps++;
          if (opts) emit(opts.emitV128LoadLane(sub, lane, ma.offset));
        } else if (SIMD_LANE_STORE_SPEC.has(sub)) {
          stats.mem1SimdSubOps++;
          if (opts) emit(opts.emitV128StoreLane(sub, lane, ma.offset));
        } else {
          throw new RewriteError("REJECT_UNSUPPORTED_SIMD_GUESTVA", `unsupported SIMD lane op 0xfd ${sub} on GuestVA memory 1`, { sub, funcIdx });
        }
      } else if (sub === 12 || sub === 13) {
        emit([0xfd, ...encU32(sub), ...r.bytes(16)]);
      } else if (sub >= 21 && sub <= 34) {
        emit([0xfd, ...encU32(sub), r.u8()]);
      } else {
        emit([0xfd, ...encU32(sub)]);
      }
    } else if (op === 0xfe) {
      const sub = r.u32();
      if (sub === 0x03) {
        emit([0xfe, ...encU32(sub), r.u8()]);
      } else if (ATOMIC_MEMARG_OPS.has(sub)) {
        const ma = r.readMemArg();
        if (ma.memidx === 1) {
          throw new RewriteError("REJECT_UNSUPPORTED_ATOMIC_GUESTVA", `atomic op 0xfe 0x${sub.toString(16)} on GuestVA memory 1 rejected (requires checked atomic C ABI)`, { sub, funcIdx });
        }
        if (ma.memidx !== 0) throw new RewriteError("REJECT_UNSUPPORTED_OP", `atomic memidx ${ma.memidx} unsupported`);
        stats.mem0Ops++;
        if (opts) emit([0xfe, ...encU32(sub), ...encMemArg(ma.align, opts.privateMemIdx, ma.offset)]);
      } else {
        throw new RewriteError("REJECT_UNSUPPORTED_OP", `unsupported atomic opcode 0xfe 0x${sub.toString(16)} rejected`);
      }
    }
    else throw new RewriteError("REJECT_UNSUPPORTED_OP", `unsupported opcode 0x${op.toString(16)} rejected before load`);
  }
  return { expr: out ? Uint8Array.from(out) : null, stats };
}

export function validateAndInspect(wasmBytes, opts = {}) {
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  const sections = parseSections(bytes);
  let types = [], imports = [], funcs = [], globals = [], exports = [], elements = [], dataSegs = [], codeBodies = [];
  let hasStart = false, localMemCount = 0, localMemIs64 = false;
  for (const s of sections) {
    if (s.id === 1) types = parseTypes(s.data);
    else if (s.id === 2) imports = parseImports(s.data);
    else if (s.id === 3) funcs = parseFuncs(s.data);
    else if (s.id === 5) {
      const mr = new Reader(s.data);
      localMemCount = mr.u32();
      if (localMemCount > 0) localMemIs64 = readLimits(mr).is64;
    }
    else if (s.id === 6) globals = parseGlobals(s.data);
    else if (s.id === 7) exports = parseExports(s.data);
    else if (s.id === 8) hasStart = true;
    else if (s.id === 9) elements = parseElements(s.data);
    else if (s.id === 10) codeBodies = parseCodeBodies(s.data);
    else if (s.id === 11) dataSegs = parseData(s.data);
  }
  if (hasStart) throw new RewriteError("REJECT_START_SECTION", "start section forbidden before verification");

  let rawMem1ImportIdx = -1, importedPrivateMem = null;
  const rawImportFuncMap = new Map();
  const backingRawImportFuncMap = new Map();
  let rawFuncImportCount = 0;
  const seenRawPageSlices = new Set();
  const seenBackingRaw = new Set();
  for (let i = 0; i < imports.length; i++) {
    const imp = imports[i];
    if (imp.kind === 2 && imp.mod === RAW_MEM_MODULE && imp.name === RAW_MEM_NAME) {
      if (rawMem1ImportIdx >= 0) throw new RewriteError("REJECT_UNEXPECTED_IMPORT", "duplicate kwfex_guestva_raw.mem import");
      rawMem1ImportIdx = i;
    } else if (
      imp.kind === 2 && opts.allowImportedPrivateMem && !importedPrivateMem &&
      imp.mod === opts.allowImportedPrivateMem.mod && imp.name === opts.allowImportedPrivateMem.name
    ) {
      importedPrivateMem = imp;
    } else if (imp.kind === 0 && imp.mod === RAW_MEM_MODULE && Object.hasOwn(RAW_PAGE_SLICE_SPECS, imp.name)) {
      if (seenRawPageSlices.has(imp.name)) {
        throw new RewriteError("REJECT_UNEXPECTED_IMPORT", `duplicate kwfex_guestva_raw.${imp.name} import`);
      }
      const sp = RAW_PAGE_SLICE_SPECS[imp.name];
      const ft = types[imp.desc.typeIdx];
      if (!ft || ft.params.length !== sp.params.length || ft.results.length !== sp.results.length ||
          !ft.params.every((v, k) => v === sp.params[k]) || !ft.results.every((v, k) => v === sp.results[k])) {
        throw new RewriteError("REJECT_BAD_PAGE_SLICE_SIG", `kwfex_guestva_raw.${imp.name} has invalid signature`);
      }
      seenRawPageSlices.add(imp.name);
      rawImportFuncMap.set(rawFuncImportCount, imp.name);
      rawFuncImportCount++;
    } else if (imp.kind === 0 && imp.mod === BACKING_RAW_MODULE && Object.hasOwn(BACKING_RAW_SPECS, imp.name)) {
      if (!opts.emitPageSliceHelpers) {
        throw new RewriteError("REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE", `${BACKING_RAW_MODULE}.${imp.name} requires --emit-page-slice`);
      }
      if (seenBackingRaw.has(imp.name)) {
        throw new RewriteError("REJECT_UNEXPECTED_IMPORT", `duplicate ${BACKING_RAW_MODULE}.${imp.name} import`);
      }
      const sp = BACKING_RAW_SPECS[imp.name];
      const ft = types[imp.desc.typeIdx];
      if (!ft || ft.params.length !== sp.params.length || ft.results.length !== sp.results.length ||
          !ft.params.every((v, k) => v === sp.params[k]) || !ft.results.every((v, k) => v === sp.results[k])) {
        throw new RewriteError("REJECT_BAD_BACKING_RAW_SIG", `${BACKING_RAW_MODULE}.${imp.name} has invalid signature`);
      }
      seenBackingRaw.add(imp.name);
      backingRawImportFuncMap.set(rawFuncImportCount, imp.name);
      rawFuncImportCount++;
    } else {
      throw new RewriteError("REJECT_UNEXPECTED_IMPORT", `unexpected import "${imp.mod}"."${imp.name}" (kind=${imp.kind})`);
    }
  }
  if (rawFuncImportCount > 0) {
    for (const ex of exports) {
      if (ex.kind === 0 && ex.idx < rawFuncImportCount) {
        throw new RewriteError("REJECT_MALFORMED_WASM", `export "${ex.name}" targets raw page-slice import`);
      }
    }
    for (const el of elements) {
      for (const fi of el.funcIdxs) {
        if (fi < rawFuncImportCount) {
          throw new RewriteError("REJECT_MALFORMED_WASM", `element table references raw page-slice import ${fi}`);
        }
      }
    }
  }
  const totalPrivateMems = localMemCount + (importedPrivateMem ? 1 : 0);
  if (totalPrivateMems !== 1) throw new RewriteError("REJECT_MALFORMED_WASM", `expected 1 private memory, got ${totalPrivateMems}`);
  for (const ds of dataSegs) {
    if (ds.flags !== 1 && ds.memidx !== 0) throw new RewriteError("REJECT_GUESTVA_DATA_INIT", `active data segment targets memory ${ds.memidx}`);
  }
  if (funcs.length !== codeBodies.length) throw new RewriteError("REJECT_MALFORMED_WASM", "function/code count mismatch");

  const totalStats = {
    mem0Ops: 0,
    mem1Loads: 0,
    mem1Stores: 0,
    mem1FpOps: 0,
    mem1SimdLoads: 0,
    mem1SimdStores: 0,
    mem1SimdSubOps: 0,
    mem1BulkFill: 0,
    mem1BulkCopyG2G: 0,
    mem1BulkCopyP2G: 0,
    mem1BulkCopyG2P: 0,
  };
  for (let i = 0; i < codeBodies.length; i++) {
    const res = processExpr(codeBodies[i].expr, i, null);
    for (const k of Object.keys(totalStats)) totalStats[k] += res.stats[k];
  }
  const privateMemIs64 = importedPrivateMem ? Boolean(importedPrivateMem.desc.limits.is64) : localMemIs64;
  return { sections, types, imports, funcs, globals, exports, elements, dataSegs, codeBodies, rawMem1ImportIdx, importedPrivateMem, localMemCount, privateMemIs64, rawImportFuncMap, backingRawImportFuncMap, rawFuncImportCount, stats: totalStats };
}

function findOrAddType(types, params, results) {
  for (let i = 0; i < types.length; i++) {
    const t = types[i];
    if (t.params.length === params.length && t.results.length === results.length &&
        t.params.every((v, k) => v === params[k]) && t.results.every((v, k) => v === results[k])) return i;
  }
  types.push({ params, results });
  return types.length - 1;
}
function encFuncBody(locals, expr) {
  const locBytes = encVec(locals.map((l) => [...encU32(l.count), l.type]));
  const out = encU32(locBytes.length + expr.length);
  appendBytes(out, locBytes);
  appendBytes(out, expr);
  return out;
}
function rewriteDataSection(dataSegs, privateMemIdx) {
  if (dataSegs.length === 0) return null;
  const items = dataSegs.map((ds) => {
    const out = [];
    if (ds.flags === 1) out.push(0x01);
    else if (privateMemIdx === 0 && ds.flags === 0) { out.push(0x00); appendBytes(out, ds.offsetExpr); }
    else { out.push(0x02); appendBytes(out, encU32(privateMemIdx)); appendBytes(out, ds.offsetExpr); }
    appendBytes(out, encU32(ds.init.length));
    appendBytes(out, ds.init);
    return out;
  });
  return encSection(11, encVec(items));
}
const bumpGlobal = (gIdx) => [0x23, ...encU32(gIdx), 0x42, 0x01, 0x7c, 0x24, ...encU32(gIdx)];

export function verifyEmittedModule(emittedBytes, spec) {
  const sections = parseSections(emittedBytes);
  let imports = [], exports = [], dataSegs = [], codeBodies = [], funcs = [], localMemCount = 0;
  for (const s of sections) {
    if (s.id === 2) imports = parseImports(s.data);
    else if (s.id === 3) funcs = parseFuncs(s.data);
    else if (s.id === 5) localMemCount = new Reader(s.data).u32();
    else if (s.id === 7) exports = parseExports(s.data);
    else if (s.id === 10) codeBodies = parseCodeBodies(s.data);
    else if (s.id === 11) dataSegs = parseData(s.data);
  }
  const memImports = imports.filter((i) => i.kind === 2);
  const importedFuncCount = imports.filter((i) => i.kind === 0).length;
  if (imports.some((i) => i.mod === RAW_MEM_MODULE || i.mod === BACKING_RAW_MODULE)) {
    throw new RewriteError("VERIFY_RAW_IMPORT_REMAINS", "kwfex_guestva_raw / kwfex_backing_raw import leaked");
  }
  if (spec.mode === "D") {
    if (memImports.length + localMemCount !== 2) throw new RewriteError("VERIFY_MEM_COUNT", `D expects 2 memories, got ${memImports.length}+${localMemCount}`);
    const bImp = memImports[spec.backingMemIdx];
    if (!bImp || bImp.mod !== spec.backingModule || bImp.name !== spec.backingName) {
      throw new RewriteError("VERIFY_BACKING_IMPORT", `unexpected backing import at memidx=${spec.backingMemIdx}`);
    }
    if (bImp.desc.limits.is64 !== spec.isMem64 || bImp.desc.limits.isShared !== spec.isShared) {
      const limStr = JSON.stringify(bImp.desc.limits, (_, v) => (typeof v === "bigint" ? v.toString() : v));
      throw new RewriteError("VERIFY_BACKING_LIMITS", `backing limits mismatch: ${limStr}`);
    }
    for (const ds of dataSegs) {
      if (ds.flags !== 1 && ds.memidx !== spec.privateMemIdx) throw new RewriteError("VERIFY_DATA_ON_BACKING", `active data targets mem ${ds.memidx}`);
    }
    for (const ex of exports) {
      if (ex.kind === 2 && ex.idx !== spec.privateMemIdx) throw new RewriteError("VERIFY_EXPORT_BACKING", `exported memory targets mem ${ex.idx}`);
    }
    const allowedBacking = new Set(spec.inlineHelperDefIdxs);
    const allowedBackingAtomic = new Set(spec.atomicHelperDefIdxs || []);
    const allowedBackingAtomicOps = new Set([
      0x10, 0x11, 0x17, 0x18,
      0x1e, 0x1f, 0x25, 0x26,
      0x2c, 0x2d, 0x33, 0x34,
      0x3a, 0x3b, 0x41, 0x42,
      0x48, 0x49,
    ]);
    let backingLoads = 0, backingStores = 0, backingSimdLoads = 0, backingSimdStores = 0, backingBulkOps = 0, backingAtomicOps = 0, privateOps = 0;
    for (let i = 0; i < codeBodies.length; i++) {
      const r = new Reader(codeBodies[i].expr);
      while (!r.eof()) {
        const op = r.u8();
        if (op === 0x02 || op === 0x03 || op === 0x04) r.s33();
        else if (op === 0x0c || op === 0x0d || op === 0x10 || op === 0xd2 || (op >= 0x20 && op <= 0x26)) r.u32();
        else if (op === 0x0e) { const n = r.u32(); for (let k = 0; k < n; k++) r.u32(); r.u32(); }
        else if (op === 0x11) { r.u32(); r.u32(); }
        else if (op === 0x1c) r.bytes(r.u32());
        else if (op === 0x41) r.s33();
        else if (op === 0x42) r.u64();
        else if (op === 0x43) r.bytes(4);
        else if (op === 0x44) r.bytes(8);
        else if (op === 0xd0) r.u8();
        else if (op === 0x3f || op === 0x40) { if (r.u32() !== spec.privateMemIdx) throw new RewriteError("VERIFY_BACKING_SIZE_GROW", "size/grow targets backing"); privateOps++; }
        else if (ALL_MEM_LOAD_STORE_OPS.has(op)) {
          const ma = r.readMemArg();
          if (ma.memidx === spec.backingMemIdx) {
            if (!allowedBacking.has(i)) throw new RewriteError("VERIFY_UNGUARDED_BACKING_ACCESS", `func def[${i}] touches backing`);
            if (op >= 0x36) backingStores++; else backingLoads++;
          } else if (ma.memidx === spec.privateMemIdx) privateOps++;
          else throw new RewriteError("VERIFY_BAD_MEMIDX", `unexpected memidx ${ma.memidx}`);
        } else if (op === 0xfc) {
          const sub = r.u32();
          if (sub === 8) { r.u32(); if (r.u32() !== spec.privateMemIdx) throw new RewriteError("VERIFY_BACKING_BULK", "memory.init targets backing"); privateOps++; }
          else if (sub === 9 || sub === 13 || (sub >= 15 && sub <= 17)) r.u32();
          else if (sub === 10) {
            const d = r.u32(), s = r.u32();
            if (d === spec.backingMemIdx || s === spec.backingMemIdx) {
              if (!allowedBacking.has(i)) throw new RewriteError("VERIFY_BACKING_BULK", "memory.copy targets backing");
              backingBulkOps++;
            } else if (d !== spec.privateMemIdx || s !== spec.privateMemIdx) {
              throw new RewriteError("VERIFY_BACKING_BULK", "memory.copy targets unexpected memory");
            } else privateOps++;
          } else if (sub === 11) {
            const m = r.u32();
            if (m === spec.backingMemIdx) {
              if (!allowedBacking.has(i)) throw new RewriteError("VERIFY_BACKING_BULK", "memory.fill targets backing");
              backingBulkOps++;
            } else if (m !== spec.privateMemIdx) {
              throw new RewriteError("VERIFY_BACKING_BULK", "memory.fill targets unexpected memory");
            } else privateOps++;
          }
          else if (sub === 12 || sub === 14) { r.u32(); r.u32(); }
        } else if (op === 0xfd) {
          const sub = r.u32();
          if (SIMD_MEMARG_OPS.has(sub)) {
            const ma = r.readMemArg();
            if (ma.memidx === spec.backingMemIdx) {
              if (sub !== 0 && sub !== 1 && sub !== 2 && sub !== 3 && sub !== 4 && sub !== 5 && sub !== 6 && sub !== 9 && sub !== 11 && sub !== 92 && sub !== 93) {
                throw new RewriteError("VERIFY_UNSUPPORTED_BACKING_SIMD", `unsupported SIMD op 0xfd ${sub} targets backing`);
              }
              if (!allowedBacking.has(i)) throw new RewriteError("VERIFY_UNGUARDED_BACKING_ACCESS", `func def[${i}] touches backing via v128`);
              if (sub === 11) backingSimdStores++; else backingSimdLoads++;
            } else if (ma.memidx === spec.privateMemIdx) privateOps++;
            else throw new RewriteError("VERIFY_BAD_MEMIDX", `unexpected SIMD memidx ${ma.memidx}`);
          } else if (SIMD_MEMARG_LANE_OPS.has(sub)) {
            const ma = r.readMemArg();
            const lane = r.u8();
            if (ma.memidx === spec.backingMemIdx) {
              if ((sub !== 88 && sub !== 89 && sub !== 90 && sub !== 91) || lane !== 0) {
                throw new RewriteError("VERIFY_UNSUPPORTED_BACKING_SIMD", `unsupported SIMD lane op 0xfd ${sub} lane=${lane} targets backing`);
              }
              if (!allowedBacking.has(i)) throw new RewriteError("VERIFY_UNGUARDED_BACKING_ACCESS", `func def[${i}] touches backing via v128 lane`);
              backingSimdStores++;
            } else if (ma.memidx === spec.privateMemIdx) privateOps++;
            else throw new RewriteError("VERIFY_BAD_MEMIDX", `unexpected SIMD lane memidx ${ma.memidx}`);
          } else if (sub === 12 || sub === 13) {
            r.bytes(16);
          } else if (sub >= 21 && sub <= 34) {
            r.u8();
          }
        } else if (op === 0xfe) {
          const sub = r.u32();
          if (sub === 0x03) { r.u8(); }
          else if (ATOMIC_MEMARG_OPS.has(sub)) {
            const ma = r.readMemArg();
            if (ma.memidx === spec.backingMemIdx) {
              if (!spec.isShared || !allowedBackingAtomic.has(i) || !allowedBackingAtomicOps.has(sub)) {
                throw new RewriteError("VERIFY_BACKING_ATOMIC", `atomic op 0xfe 0x${sub.toString(16)} targets backing directly`);
              }
              backingAtomicOps++;
            } else if (ma.memidx === spec.privateMemIdx) privateOps++;
            else throw new RewriteError("VERIFY_BAD_MEMIDX", `unexpected atomic memidx ${ma.memidx}`);
          } else {
            throw new RewriteError("VERIFY_BAD_OPCODE", `unknown atomic sub-opcode 0x${sub.toString(16)}`);
          }
        }
      }
    }
    return {
      ok: true,
      importedMemCount: memImports.length,
      localMemCount,
      importedFuncCount,
      definedFuncCount: funcs.length,
      backingDirectLoads: backingLoads,
      backingDirectStores: backingStores,
      backingDirectSimdLoads: backingSimdLoads,
      backingDirectSimdStores: backingSimdStores,
      backingDirectBulkOps: backingBulkOps,
      backingDirectAtomicOps: backingAtomicOps,
      privateMemOps: privateOps,
      backingShared: spec.isShared,
    };
  }
  return {
    ok: true,
    importedMemCount: memImports.length,
    localMemCount,
    importedFuncCount,
    definedFuncCount: funcs.length,
    backingDirectLoads: 0,
    backingDirectStores: 0,
    backingDirectSimdLoads: 0,
    backingDirectSimdStores: 0,
    backingDirectBulkOps: 0,
    backingDirectAtomicOps: 0,
    privateMemOps: null,
    backingShared: false,
  };
}

function buildModule({ info, mode, tlbLayout, emitCounters, hoistMru, mruReadSlots = 2, emitPageSliceHelpers = false, maxSpanPages = 8, emitSafepoint = false, safepointOffset = null, emitWriteProbeImport = false, wrapUserExports }) {
  const L = validateTlbLayout(tlbLayout);
  const isD = mode === "D";
  const isMem64 = L.backingMemType === "memory64";
  const isShared = L.backing_shared;
  const useMru = Boolean(isD && hoistMru);
  const usePageSlice = Boolean(isD && emitPageSliceHelpers);
  const useSafepoint = Boolean(isD && emitSafepoint);
  const useWriteProbe = Boolean(isD && emitWriteProbeImport);
  const rawSpanCap = Number(maxSpanPages);
  if (!Number.isFinite(rawSpanCap)) {
    throw new RewriteError("REJECT_BAD_MAX_SPAN_PAGES", `invalid maxSpanPages=${maxSpanPages}`);
  }
  const spanCapPages = Math.max(1, Math.min(32, Math.trunc(rawSpanCap)));
  const spOff = useSafepoint && safepointOffset !== null && safepointOffset !== undefined ? Number(safepointOffset) : null;
  if (spOff !== null && (!Number.isInteger(spOff) || spOff < 0)) {
    throw new RewriteError("REJECT_BAD_SAFEPOINT_OFFSET", `invalid safepointOffset=${safepointOffset} (expected non-negative integer)`);
  }
  const useSafepointImport = Boolean(useSafepoint && spOff === null);
  const rawFuncImportCount = info.rawFuncImportCount || 0;
  const rawImportFuncMap = info.rawImportFuncMap || new Map();
  const backingRawImportFuncMap = info.backingRawImportFuncMap || new Map();
  const hasRawPageSlice = rawImportFuncMap.size > 0;
  const hasBackingRaw = backingRawImportFuncMap.size > 0;
  const hasPageSlice = Boolean(isD && (usePageSlice || hasRawPageSlice || hasBackingRaw));
  const readSlotCount = useMru ? Number(mruReadSlots) : 0;
  if (useMru && (readSlotCount !== 2 && readSlotCount !== 4 && readSlotCount !== 1)) {
    throw new RewriteError("REJECT_BAD_MRU_SLOTS", `unsupported mruReadSlots=${mruReadSlots} (expected 1, 2, or 4)`);
  }
  const types = info.types.map((t) => ({ params: [...t.params], results: [...t.results] }));

  const hasImportedPrivate = Boolean(info.importedPrivateMem);
  const privateMemIdx = isD ? (hasImportedPrivate ? 0 : 1) : 0;
  const backingMemIdx = isD ? (hasImportedPrivate ? 1 : 0) : -1;

  const newImports = [];
  if (hasImportedPrivate) {
    newImports.push([...encStr(info.importedPrivateMem.mod), ...encStr(info.importedPrivateMem.name), 0x02, ...info.importedPrivateMem.rawDesc]);
  }
  if (isD) {
    const hasMax = L.backing_max_pages !== null;
    const flags = (isMem64 ? 0x04 : 0x00) | (hasMax ? 0x01 : 0x00) | (isShared ? 0x02 : 0x00);
    const encLim = isMem64 ? encU64 : (v) => encU32(Number(v));
    newImports.push([
      ...encStr(L.backing_import_module),
      ...encStr(L.backing_import_name),
      0x02,
      flags,
      ...encLim(L.backing_min_pages),
      ...(hasMax ? encLim(L.backing_max_pages) : []),
    ]);
  }

  const resolverSpecs = [
    { name: "load_u8",     params: [VAL_I64],          results: [VAL_I32] },
    { name: "load_u16",    params: [VAL_I64],          results: [VAL_I32] },
    { name: "load_u32",    params: [VAL_I64],          results: [VAL_I32] },
    { name: "load_u64",    params: [VAL_I64],          results: [VAL_I64] },
    { name: "store_u8",    params: [VAL_I64, VAL_I32], results: [VAL_I32] },
    { name: "store_u16",   params: [VAL_I64, VAL_I32], results: [VAL_I32] },
    { name: "store_u32",   params: [VAL_I64, VAL_I32], results: [VAL_I32] },
    { name: "store_u64",   params: [VAL_I64, VAL_I64], results: [VAL_I32] },
    { name: "last_status", params: [],                 results: [VAL_I32] },
  ];
  if (info.stats.mem1SimdStores > 0) {
    /* Atomic 16-byte preflighted slow-path store (emitted ONLY when v128.store is used!).
     * Guarantees zero partial writes across cross-page faults (Page 0 writable / Page 1 COW_RO or unmapped). */
    resolverSpecs.push({ name: "store_u128", params: [VAL_I64, VAL_I64, VAL_I64], results: [VAL_I32] });
  }
  if (isD) {
    resolverSpecs.push(
      { name: L.tlbReadBaseImport,     params: [], results: [VAL_I64] },
      { name: L.tlbWriteBaseImport,    params: [], results: [VAL_I64] },
      { name: L.tlbContextValidImport, params: [], results: [VAL_I32] },
    );
    if (useSafepointImport) {
      resolverSpecs.push({ name: "safepoint_pending", params: [], results: [VAL_I32] });
    }
    if (useWriteProbe) {
      resolverSpecs.push({ name: "check_write", params: [VAL_I64], results: [VAL_I32] });
    }
  }
  const resIdx = {};
  for (let i = 0; i < resolverSpecs.length; i++) {
    const sp = resolverSpecs[i];
    resIdx[sp.name] = i;
    newImports.push([...encStr(L.resolverModule), ...encStr(sp.name), 0x00, ...encU32(findOrAddType(types, sp.params, sp.results))]);
  }
  const funcShift = resolverSpecs.length;

  const globals = info.globals.map((g) => ({ ...g }));
  const addGlobal = (valType, initBytes) => { const idx = globals.length; globals.push({ valType, mut: 1, init: Uint8Array.from(initBytes) }); return idx; };
  const faultGlobalIdx = addGlobal(VAL_I32, [0x41, 0x00, 0x0b]);
  const tlbRGlobalIdx = isD ? addGlobal(VAL_I64, [0x42, 0x00, 0x0b]) : -1;
  const tlbWGlobalIdx = isD ? addGlobal(VAL_I64, [0x42, 0x00, 0x0b]) : -1;
  const tlbValidGlobalIdx = isD ? addGlobal(VAL_I32, [0x41, 0x00, 0x0b]) : -1;
  const tlbBoundGlobalIdx = isD ? addGlobal(VAL_I32, [0x41, 0x00, 0x0b]) : -1;
  const invalidTagBytes = [0x42, ...encS64(-1n), 0x0b];
  const mruRSlots = useMru
    ? Array.from({ length: readSlotCount }, () => ({
        vpnG: addGlobal(VAL_I64, invalidTagBytes),
        addG: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
      }))
    : [];
  const mruWVpnG = useMru ? addGlobal(VAL_I64, invalidTagBytes) : -1;
  const mruWAddG = useMru ? addGlobal(VAL_I64, [0x42, 0x00, 0x0b]) : -1;
  const pageSliceLenG = usePageSlice ? addGlobal(VAL_I64, [0x42, 0x00, 0x0b]) : -1;
  const cnt = isD && emitCounters ? {
    readHits: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    writeHits: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    slowFills: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    codeSlowWrites: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    crossPageOps: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    overflowFaults: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    mruHits: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    safepointYields: (useSafepoint || hasPageSlice) ? addGlobal(VAL_I64, [0x42, 0x00, 0x0b]) : -1,
    pageSliceHits: hasPageSlice ? addGlobal(VAL_I64, [0x42, 0x00, 0x0b]) : -1,
    pageSliceMisses: hasPageSlice ? addGlobal(VAL_I64, [0x42, 0x00, 0x0b]) : -1,
  } : null;

  const emitSafepointCheck = (retSeq) => {
    if (!useSafepoint) return [];
    const loadFlag = spOff !== null
      ? [...(isMem64 ? [0x42, ...encS64(BigInt(spOff))] : [0x41, ...encS32(spOff)]), 0x28, ...encMemArg(0, backingMemIdx, 0n)]
      : [0x10, ...encU32(resIdx.safepoint_pending)];
    return [
      ...loadFlag,
      0x04, 0x40,
        ...(cnt && cnt.safepointYields >= 0 ? bumpGlobal(cnt.safepointYields) : []),
        ...retSeq, 0x0f,
      0x0b,
    ];
  };

  const invalidateMruSeq = () => useMru ? [
    ...mruRSlots.flatMap((sl) => [0x42, ...encS64(-1n), 0x24, ...encU32(sl.vpnG)]),
    0x42, ...encS64(-1n), 0x24, ...encU32(mruWVpnG),
  ] : [];
  /* Clear cached_bound on any slow-path host call (may fault/COW/mprotect/invalidate TLB!). */
  const clearTlbBoundSeq = () => isD ? [0x41, 0x00, 0x24, ...encU32(tlbBoundGlobalIdx)] : [];
  const refreshTlbAfterSlowSeq = () => isD ? [
    0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, 0x04,
    0x24, ...encU32(tlbValidGlobalIdx),
    0x20, 0x04,
    0x04, 0x40,
      0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x24, ...encU32(tlbRGlobalIdx),
      0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x24, ...encU32(tlbWGlobalIdx),
    0x05,
      0x42, 0x00, 0x24, ...encU32(tlbRGlobalIdx),
      0x42, 0x00, 0x24, ...encU32(tlbWGlobalIdx),
    0x0b,
  ] : [];
  const emitReadMruCheck = (sizeBytes, loadSeq) => useMru ? mruRSlots.flatMap((sl) => [
    0x23, ...encU32(sl.vpnG), 0x20, 0x06, 0x51,
    0x04, 0x40,
      0x20, 0x02, 0x23, ...encU32(sl.addG), 0x7c, 0x21, 0x09,
      ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, sizeBytes), 0x04, 0x40]),
      ...(cnt ? [...bumpGlobal(cnt.mruHits), ...bumpGlobal(cnt.readHits)] : []),
      ...loadSeq, 0x0f,
      ...(isMem64 ? [] : [0x0b]),
    0x0b,
  ]) : [];
  const emitReadMruStore = () => {
    if (!useMru) return [];
    const seq = [0x21, 0x08];
    for (let k = mruRSlots.length - 1; k >= 1; k--) {
      seq.push(
        0x23, ...encU32(mruRSlots[k - 1].vpnG), 0x24, ...encU32(mruRSlots[k].vpnG),
        0x23, ...encU32(mruRSlots[k - 1].addG), 0x24, ...encU32(mruRSlots[k].addG),
      );
    }
    seq.push(
      0x20, 0x06, 0x24, ...encU32(mruRSlots[0].vpnG),
      0x20, 0x08, 0x24, ...encU32(mruRSlots[0].addG),
      0x20, 0x08,
    );
    return seq;
  };

  const funcs = [...info.funcs];
  const nextFuncIdx = () => funcShift + funcs.length;
  const extraBodies = [];
  const inlineHelperDefIdxs = [];
  const atomicHelperDefIdxs = [];
  const hIdx = {};

  const codeFlagSigned = BigInt.asIntN(64, BigInt(L.codeFlag));
  const notCodeFlagSigned = BigInt.asIntN(64, ~BigInt(L.codeFlag) & 0xffffffffffffffffn);
  const pageMask = BigInt(L.pageSize - 1);
  const pageSizeBig = BigInt(L.pageSize);
  const pageShiftBig = BigInt(L.pageShift);
  const indexMaskBig = BigInt(L.indexMask);

  const loadKinds = [
    { kind: "u8",  size: 1, op: 0x2d, align: 0, res: VAL_I32, imp: "load_u8" },
    { kind: "u16", size: 2, op: 0x2f, align: 1, res: VAL_I32, imp: "load_u16" },
    { kind: "u32", size: 4, op: 0x28, align: 2, res: VAL_I32, imp: "load_u32" },
    { kind: "u64", size: 8, op: 0x29, align: 3, res: VAL_I64, imp: "load_u64" },
  ];
  const storeKinds = [
    { kind: "u8",  size: 1, op: 0x3a, align: 0, val: VAL_I32, imp: "store_u8" },
    { kind: "u16", size: 2, op: 0x3b, align: 1, val: VAL_I32, imp: "store_u16" },
    { kind: "u32", size: 4, op: 0x36, align: 2, val: VAL_I32, imp: "store_u32" },
    { kind: "u64", size: 8, op: 0x37, align: 3, val: VAL_I64, imp: "store_u64" },
  ];

  const emitBackingAddrPrep = (localIdx) => isMem64 ? [0x20, ...encU32(localIdx)] : [0x20, ...encU32(localIdx), 0xa7];
  const emitWasm32BoundsCheck = (localIdx, sizeBytes) => {
    if (isMem64) return [];
    return [0x20, ...encU32(localIdx), 0x42, ...encS64(BigInt(0xffffffff) - BigInt(sizeBytes - 1)), 0x58];
  };

  for (const lk of loadKinds) {
    const tIdx = findOrAddType(types, [VAL_I64, VAL_I64], [lk.res]);
    hIdx["ld_" + lk.kind] = nextFuncIdx();
    if (isD) inlineHelperDefIdxs.push(funcs.length);
    funcs.push(tIdx);
    const zeroConst = lk.res === VAL_I64 ? [0x42, 0x00] : [0x41, 0x00];
    const expr = [
      0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...zeroConst, 0x0f, 0x0b,
      0x20, 0x00, 0x20, 0x01, 0x7c, 0x22, 0x02, 0x20, 0x00, 0x54,
      0x04, 0x40, ...(cnt ? bumpGlobal(cnt.overflowFaults) : []), 0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), ...zeroConst, 0x0f, 0x0b,
    ];
    if (lk.size > 1) {
      expr.push(
        0x20, 0x02, 0x42, ...encS64(BigInt(lk.size - 1)), 0x7c, 0x20, 0x02, 0x54,
        0x04, 0x40, ...(cnt ? bumpGlobal(cnt.overflowFaults) : []), 0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), ...zeroConst, 0x0f, 0x0b,
      );
    }
    if (isD) {
      expr.push(
        0x20, 0x02, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x05,
        0x20, 0x02, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x06,
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbRGlobalIdx), 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, 0x05, 0x42, ...encS64(BigInt(lk.size)), 0x7c, 0x42, ...encS64(pageSizeBig), 0x58,
            0x04, 0x40,
              ...emitReadMruCheck(lk.size, [...emitBackingAddrPrep(9), lk.op, ...encMemArg(lk.align, backingMemIdx, 0n)]),
              0x23, ...encU32(tlbRGlobalIdx), 0x20, 0x06, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x07,
              ...(isMem64 ? [] : [...emitWasm32BoundsCheck(7, 16), 0x04, 0x40]),
              ...emitBackingAddrPrep(7), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x08,
              0x20, 0x08, 0x20, 0x06, 0x51,
              0x04, 0x40,
                ...emitBackingAddrPrep(7), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
                ...emitReadMruStore(),
                0x20, 0x02, 0x7c, 0x21, 0x09,
                ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, lk.size), 0x04, 0x40]),
                ...(cnt ? bumpGlobal(cnt.readHits) : []),
                ...emitBackingAddrPrep(9), lk.op, ...encMemArg(lk.align, backingMemIdx, 0n), 0x0f,
                ...(isMem64 ? [] : [0x0b]),
              0x0b,
              ...(isMem64 ? [] : [0x0b]),
            0x0b,
          0x0b,
        0x0b,
      );
      if (cnt) {
        expr.push(0x20, 0x05, 0x42, ...encS64(BigInt(lk.size)), 0x7c, 0x42, ...encS64(pageSizeBig), 0x56, 0x04, 0x40, ...bumpGlobal(cnt.crossPageOps), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b);
      }
      /* Slow path invalidates intra-loop MRU cache before calling C! */
      if (useMru) expr.push(...invalidateMruSeq());
    }
    expr.push(
      ...clearTlbBoundSeq(),
      0x20, 0x02, 0x10, ...encU32(resIdx[lk.imp]), 0x21, 0x03,
      0x10, ...encU32(resIdx.last_status), 0x22, 0x04,
      0x04, 0x40, 0x20, 0x04, 0x24, ...encU32(faultGlobalIdx), ...zeroConst, 0x0f, 0x0b,
      ...refreshTlbAfterSlowSeq(),
      0x20, 0x03, 0x0b,
    );
    extraBodies.push({
      locals: isD
        ? [{ count: 1, type: VAL_I64 }, { count: 1, type: lk.res }, { count: 1, type: VAL_I32 }, { count: 5, type: VAL_I64 }]
        : [{ count: 1, type: VAL_I64 }, { count: 1, type: lk.res }, { count: 1, type: VAL_I32 }],
      expr,
    });
  }

  for (const sk of storeKinds) {
    const tIdx = findOrAddType(types, [VAL_I64, sk.val, VAL_I64], []);
    hIdx["st_" + sk.kind] = nextFuncIdx();
    if (isD) inlineHelperDefIdxs.push(funcs.length);
    funcs.push(tIdx);
    const expr = [
      0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
      0x20, 0x00, 0x20, 0x02, 0x7c, 0x22, 0x03, 0x20, 0x00, 0x54,
      0x04, 0x40, ...(cnt ? bumpGlobal(cnt.overflowFaults) : []), 0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), 0x0f, 0x0b,
    ];
    if (sk.size > 1) {
      expr.push(
        0x20, 0x03, 0x42, ...encS64(BigInt(sk.size - 1)), 0x7c, 0x20, 0x03, 0x54,
        0x04, 0x40, ...(cnt ? bumpGlobal(cnt.overflowFaults) : []), 0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), 0x0f, 0x0b,
      );
    }
    if (isD) {
      expr.push(
        0x20, 0x03, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x05,
        0x20, 0x03, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x06,
        0x42, 0x00, 0x21, 0x08,
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbWGlobalIdx), 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, 0x05, 0x42, ...encS64(BigInt(sk.size)), 0x7c, 0x42, ...encS64(pageSizeBig), 0x58,
            0x04, 0x40,
              ...(useMru ? [
                0x23, ...encU32(mruWVpnG), 0x20, 0x06, 0x51,
                0x04, 0x40,
                  0x20, 0x03, 0x23, ...encU32(mruWAddG), 0x7c, 0x21, 0x09,
                  ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, sk.size), 0x04, 0x40]),
                  ...(cnt ? [...bumpGlobal(cnt.mruHits), ...bumpGlobal(cnt.writeHits)] : []),
                  ...emitBackingAddrPrep(9), 0x20, 0x01, sk.op, ...encMemArg(sk.align, backingMemIdx, 0n), 0x0f,
                  ...(isMem64 ? [] : [0x0b]),
                0x0b,
              ] : []),
              0x23, ...encU32(tlbWGlobalIdx), 0x20, 0x06, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x07,
              ...(isMem64 ? [] : [...emitWasm32BoundsCheck(7, 16), 0x04, 0x40]),
              ...emitBackingAddrPrep(7), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x08,
              /* NEVER mask off code_flag (1<<63)! */
              0x20, 0x08, 0x20, 0x06, 0x51,
              0x04, 0x40,
                ...emitBackingAddrPrep(7), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
                ...(useMru ? [0x22, 0x08, 0x20, 0x06, 0x24, ...encU32(mruWVpnG), 0x20, 0x08, 0x24, ...encU32(mruWAddG)] : []),
                0x20, 0x03, 0x7c, 0x21, 0x09,
                ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, sk.size), 0x04, 0x40]),
                ...(cnt ? bumpGlobal(cnt.writeHits) : []),
                ...emitBackingAddrPrep(9), 0x20, 0x01, sk.op, ...encMemArg(sk.align, backingMemIdx, 0n), 0x0f,
                ...(isMem64 ? [] : [0x0b]),
              0x0b,
              ...(isMem64 ? [] : [0x0b]),
            0x0b,
          0x0b,
        0x0b,
      );
      if (cnt) {
        expr.push(
          0x20, 0x05, 0x42, ...encS64(BigInt(sk.size)), 0x7c, 0x42, ...encS64(pageSizeBig), 0x56,
          0x04, 0x40, ...bumpGlobal(cnt.crossPageOps),
          0x05,
            0x20, 0x08, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
            0x20, 0x08, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 0x06, 0x51,
            0x71,
            0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
          0x0b,
        );
      }
      if (useMru) expr.push(...invalidateMruSeq());
    }
    expr.push(
      ...clearTlbBoundSeq(),
      0x20, 0x03, 0x20, 0x01, 0x10, ...encU32(resIdx[sk.imp]), 0x22, 0x04,
      0x04, 0x40, 0x20, 0x04, 0x24, ...encU32(faultGlobalIdx), 0x0f, 0x0b,
      ...refreshTlbAfterSlowSeq(),
      0x0b,
    );
    extraBodies.push({
      locals: isD
        ? [{ count: 1, type: VAL_I64 }, { count: 1, type: VAL_I32 }, { count: 5, type: VAL_I64 }]
        : [{ count: 1, type: VAL_I64 }, { count: 1, type: VAL_I32 }],
      expr,
    });
  }

  /* Optional SIMD v128.load / v128.store inline paged FastMem D helpers (emitted ONLY when used!). */
  const zeroV128 = [0xfd, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
  if (info.stats.mem1SimdLoads > 0) {
    const tIdx = findOrAddType(types, [VAL_I64, VAL_I64], [VAL_V128]);
    hIdx.ld_v128 = nextFuncIdx();
    if (isD) inlineHelperDefIdxs.push(funcs.length);
    funcs.push(tIdx);
    const slowHi = isD ? 10 : 5;
    const expr = [
      0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...zeroV128, 0x0f, 0x0b,
      0x20, 0x00, 0x20, 0x01, 0x7c, 0x22, 0x02, 0x20, 0x00, 0x54,
      0x04, 0x40, ...(cnt ? bumpGlobal(cnt.overflowFaults) : []), 0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), ...zeroV128, 0x0f, 0x0b,
      0x20, 0x02, 0x42, ...encS64(15n), 0x7c, 0x20, 0x02, 0x54,
      0x04, 0x40, ...(cnt ? bumpGlobal(cnt.overflowFaults) : []), 0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), ...zeroV128, 0x0f, 0x0b,
    ];
    if (isD) {
      expr.push(
        0x20, 0x02, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x05,
        0x20, 0x02, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x06,
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbRGlobalIdx), 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, 0x05, 0x42, ...encS64(16n), 0x7c, 0x42, ...encS64(pageSizeBig), 0x58,
            0x04, 0x40,
              ...emitReadMruCheck(16, [...emitBackingAddrPrep(9), 0xfd, 0x00, ...encMemArg(0, backingMemIdx, 0n)]),
              0x23, ...encU32(tlbRGlobalIdx), 0x20, 0x06, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x07,
              ...(isMem64 ? [] : [...emitWasm32BoundsCheck(7, 16), 0x04, 0x40]),
              ...emitBackingAddrPrep(7), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x08,
              0x20, 0x08, 0x20, 0x06, 0x51,
              0x04, 0x40,
                ...emitBackingAddrPrep(7), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
                ...emitReadMruStore(),
                0x20, 0x02, 0x7c, 0x21, 0x09,
                ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, 16), 0x04, 0x40]),
                ...(cnt ? bumpGlobal(cnt.readHits) : []),
                ...emitBackingAddrPrep(9), 0xfd, 0x00, ...encMemArg(0, backingMemIdx, 0n), 0x0f,
                ...(isMem64 ? [] : [0x0b]),
              0x0b,
              ...(isMem64 ? [] : [0x0b]),
            0x0b,
          0x0b,
        0x0b,
      );
      if (cnt) {
        expr.push(0x20, 0x05, 0x42, ...encS64(16n), 0x7c, 0x42, ...encS64(pageSizeBig), 0x56, 0x04, 0x40, ...bumpGlobal(cnt.crossPageOps), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b);
      }
      if (useMru) expr.push(...invalidateMruSeq());
    }
    expr.push(
      ...clearTlbBoundSeq(),
      0x20, 0x02, 0x10, ...encU32(resIdx.load_u64), 0x21, 0x03,
      0x10, ...encU32(resIdx.last_status), 0x22, 0x04,
      0x04, 0x40, 0x20, 0x04, 0x24, ...encU32(faultGlobalIdx), ...zeroV128, 0x0f, 0x0b,
      0x20, 0x02, 0x42, 0x08, 0x7c, 0x10, ...encU32(resIdx.load_u64), 0x21, ...encU32(slowHi),
      0x10, ...encU32(resIdx.last_status), 0x22, 0x04,
      0x04, 0x40, 0x20, 0x04, 0x24, ...encU32(faultGlobalIdx), ...zeroV128, 0x0f, 0x0b,
      ...refreshTlbAfterSlowSeq(),
      0x20, 0x03, 0xfd, 0x12, 0x20, ...encU32(slowHi), 0xfd, 0x1e, 0x01, 0x0b,
    );
    extraBodies.push({
      locals: isD
        ? [{ count: 2, type: VAL_I64 }, { count: 1, type: VAL_I32 }, { count: 6, type: VAL_I64 }]
        : [{ count: 2, type: VAL_I64 }, { count: 1, type: VAL_I32 }, { count: 1, type: VAL_I64 }],
      expr,
    });
  }

  if (info.stats.mem1SimdStores > 0) {
    const tIdx = findOrAddType(types, [VAL_I64, VAL_V128, VAL_I64], []);
    hIdx.st_v128 = nextFuncIdx();
    if (isD) inlineHelperDefIdxs.push(funcs.length);
    funcs.push(tIdx);
    const expr = [
      0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
      0x20, 0x00, 0x20, 0x02, 0x7c, 0x22, 0x03, 0x20, 0x00, 0x54,
      0x04, 0x40, ...(cnt ? bumpGlobal(cnt.overflowFaults) : []), 0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), 0x0f, 0x0b,
      0x20, 0x03, 0x42, ...encS64(15n), 0x7c, 0x20, 0x03, 0x54,
      0x04, 0x40, ...(cnt ? bumpGlobal(cnt.overflowFaults) : []), 0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), 0x0f, 0x0b,
    ];
    if (isD) {
      expr.push(
        0x20, 0x03, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x05,
        0x20, 0x03, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x06,
        0x42, 0x00, 0x21, 0x08,
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbWGlobalIdx), 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, 0x05, 0x42, ...encS64(16n), 0x7c, 0x42, ...encS64(pageSizeBig), 0x58,
            0x04, 0x40,
              ...(useMru ? [
                0x23, ...encU32(mruWVpnG), 0x20, 0x06, 0x51,
                0x04, 0x40,
                  0x20, 0x03, 0x23, ...encU32(mruWAddG), 0x7c, 0x21, 0x09,
                  ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, 16), 0x04, 0x40]),
                  ...(cnt ? [...bumpGlobal(cnt.mruHits), ...bumpGlobal(cnt.writeHits)] : []),
                  ...emitBackingAddrPrep(9), 0x20, 0x01, 0xfd, 0x0b, ...encMemArg(0, backingMemIdx, 0n), 0x0f,
                  ...(isMem64 ? [] : [0x0b]),
                0x0b,
              ] : []),
              0x23, ...encU32(tlbWGlobalIdx), 0x20, 0x06, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x07,
              ...(isMem64 ? [] : [...emitWasm32BoundsCheck(7, 16), 0x04, 0x40]),
              ...emitBackingAddrPrep(7), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x08,
              /* NEVER mask off code_flag (1<<63)! */
              0x20, 0x08, 0x20, 0x06, 0x51,
              0x04, 0x40,
                ...emitBackingAddrPrep(7), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
                ...(useMru ? [0x22, 0x08, 0x20, 0x06, 0x24, ...encU32(mruWVpnG), 0x20, 0x08, 0x24, ...encU32(mruWAddG)] : []),
                0x20, 0x03, 0x7c, 0x21, 0x09,
                ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, 16), 0x04, 0x40]),
                ...(cnt ? bumpGlobal(cnt.writeHits) : []),
                ...emitBackingAddrPrep(9), 0x20, 0x01, 0xfd, 0x0b, ...encMemArg(0, backingMemIdx, 0n), 0x0f,
                ...(isMem64 ? [] : [0x0b]),
              0x0b,
              ...(isMem64 ? [] : [0x0b]),
            0x0b,
          0x0b,
        0x0b,
      );
      if (cnt) {
        expr.push(
          0x20, 0x05, 0x42, ...encS64(16n), 0x7c, 0x42, ...encS64(pageSizeBig), 0x56,
          0x04, 0x40, ...bumpGlobal(cnt.crossPageOps),
          0x05,
            0x20, 0x08, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
            0x20, 0x08, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 0x06, 0x51,
            0x71,
            0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
          0x0b,
        );
      }
      if (useMru) expr.push(...invalidateMruSeq());
    }
    expr.push(
      ...clearTlbBoundSeq(),
      0x20, 0x03,
      0x20, 0x01, 0xfd, 0x1d, 0x00,
      0x20, 0x01, 0xfd, 0x1d, 0x01,
      0x10, ...encU32(resIdx.store_u128), 0x22, 0x04,
      0x04, 0x40, 0x20, 0x04, 0x24, ...encU32(faultGlobalIdx), 0x0f, 0x0b,
      ...refreshTlbAfterSlowSeq(),
      0x0b,
    );
    extraBodies.push({
      locals: isD
        ? [{ count: 1, type: VAL_I64 }, { count: 1, type: VAL_I32 }, { count: 5, type: VAL_I64 }]
        : [{ count: 1, type: VAL_I64 }, { count: 1, type: VAL_I32 }],
      expr,
    });
  }

  /* Optional checked bulk GuestVA helpers with guarded same-page inline fast path!
   * Outside these guarded helpers, raw backing memory.copy/memory.fill remain STRICTLY forbidden (VERIFY_BACKING_BULK). */
  const emitWasm32RangeCheck = (addrLocal, lenI64Local) => {
    if (isMem64) return [];
    return [
      0x20, ...encU32(addrLocal),
      0x42, ...encS64(0xffffffffn), 0x20, ...encU32(lenI64Local), 0x42, 0x01, 0x7d, 0x7d,
      0x58,
    ];
  };
  const emitBulkWrapCheck = (baseLocal, lenI64Expr) => [
    ...lenI64Expr, 0x42, 0x01, 0x7d, 0x20, ...encU32(baseLocal), 0x7c, 0x20, ...encU32(baseLocal), 0x54,
    0x04, 0x40,
      ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
      0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
      0x0f,
    0x0b,
  ];
  const bulkIdx = {};
  const emitMinI64 = (aLocal, bLocal) => [
    0x20, ...encU32(aLocal), 0x20, ...encU32(bLocal),
    0x20, ...encU32(aLocal), 0x20, ...encU32(bLocal), 0x54,
    0x1b,
  ];
  const emitPageAvail = (offLocal) => [0x42, ...encS64(pageSizeBig), 0x20, ...encU32(offLocal), 0x7d];
  const emitChunkMin = (lenLocal, availExpr, dstLocal) => {
    if (lenLocal === dstLocal) throw new Error("emitChunkMin: lenLocal must differ from dstLocal");
    return [...availExpr, 0x21, ...encU32(dstLocal), ...emitMinI64(lenLocal, dstLocal), 0x21, ...encU32(dstLocal)];
  };
  const emitBulkWritePreflight = (dstLocal, lenI64Expr, lVpn, lEnd, lEnt, lTag, lSt) => {
    if (!isD) return [];
    const refreshTlb = [
      0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, ...encU32(lSt),
      0x24, ...encU32(tlbValidGlobalIdx),
      0x20, ...encU32(lSt),
      0x04, 0x40,
        0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x24, ...encU32(tlbRGlobalIdx),
        0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x24, ...encU32(tlbWGlobalIdx),
      0x05,
        0x42, 0x00, 0x24, ...encU32(tlbRGlobalIdx),
        0x42, 0x00, 0x24, ...encU32(tlbWGlobalIdx),
      0x0b,
    ];
    return [
      0x20, ...encU32(dstLocal), 0x42, ...encS64(pageShiftBig), 0x88, 0x21, ...encU32(lVpn),
      0x20, ...encU32(dstLocal), ...lenI64Expr, 0x7c, 0x42, 0x01, 0x7d,
      0x42, ...encS64(pageShiftBig), 0x88, 0x21, ...encU32(lEnd),
      /* Cross-page check only (single-page already faults before byte 0). */
      0x20, ...encU32(lVpn), 0x20, ...encU32(lEnd), 0x54,
      0x04, 0x40,
        0x03, 0x40,
          0x20, ...encU32(lVpn), 0x20, ...encU32(lEnd), 0x58,
          0x04, 0x40,
            0x42, 0x00, 0x21, ...encU32(lTag),
            0x23, ...encU32(tlbValidGlobalIdx),
            0x23, ...encU32(tlbWGlobalIdx), 0x42, 0x00, 0x52,
            0x71,
            0x04, 0x40,
              0x23, ...encU32(tlbWGlobalIdx), 0x20, ...encU32(lVpn), 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, ...encU32(lEnt),
              ...(isMem64 ? [] : [...emitWasm32BoundsCheck(lEnt, 16), 0x04, 0x40]),
              ...emitBackingAddrPrep(lEnt), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, ...encU32(lTag),
              ...(isMem64 ? [] : [0x0b]),
            0x0b,
            0x20, ...encU32(lTag), 0x20, ...encU32(lVpn), 0x52,
            0x04, 0x40,
              ...(useWriteProbe ? [
                ...clearTlbBoundSeq(),
                0x20, ...encU32(lVpn), 0x42, ...encS64(pageShiftBig), 0x86,
                0x10, ...encU32(resIdx.check_write), 0x22, ...encU32(lSt),
                0x04, 0x40,
                  0x20, ...encU32(lSt), 0x24, ...encU32(faultGlobalIdx),
                  0x0f,
                0x0b,
                ...refreshTlb,
              ] : [
                /* Unmasked code_flag check: leave SMC-marked hits to slow path; probe all other misses with load_u8 (0 dummy writes). */
                0x20, ...encU32(lTag), 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
                0x20, ...encU32(lTag), 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, ...encU32(lVpn), 0x51,
                0x71,
                0x45,
                0x04, 0x40,
                  ...clearTlbBoundSeq(),
                  0x20, ...encU32(lVpn), 0x42, ...encS64(pageShiftBig), 0x86,
                  0x10, ...encU32(resIdx.load_u8), 0x1a,
                  0x10, ...encU32(resIdx.last_status), 0x22, ...encU32(lSt),
                  0x04, 0x40,
                    0x20, ...encU32(lSt), 0x24, ...encU32(faultGlobalIdx),
                    0x0f,
                  0x0b,
                  ...refreshTlb,
                0x0b,
              ]),
            0x0b,
            0x20, ...encU32(lVpn), 0x42, 0x01, 0x7c, 0x21, ...encU32(lVpn),
            0x0c, 0x01,
          0x0b,
        0x0b,
      0x0b,
    ];
  };

  if (info.stats.mem1BulkFill > 0) {
    const tIdx = findOrAddType(types, [VAL_I64, VAL_I32, VAL_I64], []);
    bulkIdx.fill = nextFuncIdx();
    if (isD) inlineHelperDefIdxs.push(funcs.length);
    funcs.push(tIdx);
    const expr = [
      0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
      0x20, 0x02, 0x50, 0x04, 0x40, 0x0f, 0x0b,
      ...emitBulkWrapCheck(0, [0x20, 0x02]),
      ...emitBulkWritePreflight(0, [0x20, 0x02], 10, 11, 12, 13, 14),
    ];
    if (isD) {
      expr.push(
        0x02, 0x40, /* block $miss (depth 1 from loop) */
          0x03, 0x40, /* loop $next (depth 0) */
            0x20, 0x02, 0x50, 0x04, 0x40, 0x0f, 0x0b, /* rem == 0 -> done! */
            0x42, 0x00, 0x21, 0x07, /* tag = 0 */
            0x20, 0x00, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x04,
            0x20, 0x00, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x05,
            ...emitChunkMin(2, emitPageAvail(4), 9), /* chunk = min(rem, 4096 - pageOff) */
            0x23, ...encU32(tlbValidGlobalIdx),
            0x23, ...encU32(tlbWGlobalIdx), 0x42, 0x00, 0x52,
            0x71, 0x45, 0x0d, 0x01,
            0x23, ...encU32(tlbWGlobalIdx), 0x20, 0x05, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x06,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(6, 16), 0x45, 0x0d, 0x01]),
            ...emitBackingAddrPrep(6), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x07,
            /* NEVER mask off code_flag (1<<63)! */
            0x20, 0x07, 0x20, 0x05, 0x52, 0x0d, 0x01,
            ...emitBackingAddrPrep(6), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
            0x20, 0x00, 0x7c, 0x21, 0x08,
            ...(isMem64 ? [] : [...emitWasm32RangeCheck(8, 9), 0x45, 0x0d, 0x01]),
            ...(cnt ? bumpGlobal(cnt.writeHits) : []),
            ...emitBackingAddrPrep(8), 0x20, 0x01, ...emitBackingAddrPrep(9), 0xfc, 11, ...encU32(backingMemIdx),
            0x20, 0x00, 0x20, 0x09, 0x7c, 0x21, 0x00, /* dst += chunk */
            0x20, 0x02, 0x20, 0x09, 0x7d, 0x21, 0x02, /* rem -= chunk */
            0x0c, 0x00,
          0x0b,
        0x0b,
      );
      if (cnt) {
        expr.push(
          0x20, 0x07, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
          0x20, 0x07, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 0x05, 0x51,
          0x71,
          0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
        );
      }
    }
    expr.push(
      0x03, 0x40,
        0x20, 0x03, 0x20, 0x02, 0x54,
        0x04, 0x40,
          0x20, 0x03, 0x20, 0x01, 0x20, 0x00, 0x10, ...encU32(hIdx.st_u8),
          0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
          0x20, 0x03, 0x42, 0x01, 0x7c, 0x21, 0x03,
          0x0c, 0x01,
        0x0b,
      0x0b,
      0x0b,
    );
    extraBodies.push({
      locals: isD ? [{ count: 11, type: VAL_I64 }, { count: 1, type: VAL_I32 }] : [{ count: 1, type: VAL_I64 }],
      expr,
    });
  }
  if (info.stats.mem1BulkCopyG2G > 0) {
    const tIdx = findOrAddType(types, [VAL_I64, VAL_I64, VAL_I64], []);
    bulkIdx.copyG2G = nextFuncIdx();
    if (isD) inlineHelperDefIdxs.push(funcs.length);
    funcs.push(tIdx);
    const expr = [
      0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
      0x20, 0x02, 0x50, 0x04, 0x40, 0x0f, 0x0b,
      ...emitBulkWrapCheck(0, [0x20, 0x02]),
      ...emitBulkWrapCheck(1, [0x20, 0x02]),
      ...emitBulkWritePreflight(0, [0x20, 0x02], 18, 19, 20, 21, 22),
      /* overlapBackward = (dst > src) && (dst - src < len) */
      0x20, 0x00, 0x20, 0x01, 0x56,
      0x20, 0x00, 0x20, 0x01, 0x7d, 0x20, 0x02, 0x54,
      0x71,
      0x45, /* 1 if forward-safe (dst <= src || disjoint), 0 if overlapping backward */
      0x04, 0x40,
    ];
    if (isD) {
      /* Forward chunked fast loop! */
      expr.push(
        0x02, 0x40,
          0x03, 0x40,
            0x20, 0x02, 0x50, 0x04, 0x40, 0x0f, 0x0b,
            0x42, 0x00, 0x21, 0x0b,
            0x20, 0x00, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x05,
            0x20, 0x01, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x06,
            0x20, 0x00, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x07,
            0x20, 0x01, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x08,
            ...emitChunkMin(2, emitPageAvail(5), 15),
            ...emitPageAvail(6), 0x21, 16,
            ...emitMinI64(15, 16), 0x21, 15,
            0x23, ...encU32(tlbValidGlobalIdx),
            0x23, ...encU32(tlbWGlobalIdx), 0x42, 0x00, 0x52, 0x71,
            0x23, ...encU32(tlbRGlobalIdx), 0x42, 0x00, 0x52, 0x71,
            0x45, 0x0d, 0x01,
            0x23, ...encU32(tlbWGlobalIdx), 0x20, 0x07, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x09,
            0x23, ...encU32(tlbRGlobalIdx), 0x20, 0x08, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x0a,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, 16), ...emitWasm32BoundsCheck(10, 16), 0x71, 0x45, 0x0d, 0x01]),
            ...emitBackingAddrPrep(9), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x0b,
            ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x0c,
            0x20, 0x0b, 0x20, 0x07, 0x52, 0x0d, 0x01,
            0x20, 0x0c, 0x20, 0x08, 0x52, 0x0d, 0x01,
            ...emitBackingAddrPrep(9), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)), 0x20, 0x00, 0x7c, 0x21, 0x0d,
            ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)), 0x20, 0x01, 0x7c, 0x21, 0x0e,
            ...(isMem64 ? [] : [...emitWasm32RangeCheck(13, 15), ...emitWasm32RangeCheck(14, 15), 0x71, 0x45, 0x0d, 0x01]),
            ...(cnt ? [...bumpGlobal(cnt.readHits), ...bumpGlobal(cnt.writeHits)] : []),
            ...emitBackingAddrPrep(13), ...emitBackingAddrPrep(14), ...emitBackingAddrPrep(15), 0xfc, 10, ...encU32(backingMemIdx), ...encU32(backingMemIdx),
            0x20, 0x00, 0x20, 0x0f, 0x7c, 0x21, 0x00,
            0x20, 0x01, 0x20, 0x0f, 0x7c, 0x21, 0x01,
            0x20, 0x02, 0x20, 0x0f, 0x7d, 0x21, 0x02,
            0x0c, 0x00,
          0x0b,
        0x0b,
      );
      if (cnt) {
        expr.push(
          0x20, 0x0b, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
          0x20, 0x0b, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 0x07, 0x51,
          0x71,
          0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
        );
      }
    }
    expr.push(
      0x42, 0x00, 0x21, 0x03,
      0x03, 0x40,
        0x20, 0x03, 0x20, 0x02, 0x54,
        0x04, 0x40,
          0x20, 0x03, 0x20, 0x01, 0x10, ...encU32(hIdx.ld_u8), 0x21, 0x04,
          0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
          0x20, 0x03, 0x20, 0x04, 0x20, 0x00, 0x10, ...encU32(hIdx.st_u8),
          0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
          0x20, 0x03, 0x42, 0x01, 0x7c, 0x21, 0x03,
          0x0c, 0x01,
        0x0b,
      0x0b,
      0x05, /* overlapping backward: right-to-left chunked fast loop! */
    );
    if (isD) {
      expr.push(
        0x02, 0x40,
          0x03, 0x40,
            0x20, 0x02, 0x50, 0x04, 0x40, 0x0f, 0x0b,
            0x42, 0x00, 0x21, 0x0b,
            0x20, 0x00, 0x20, 0x02, 0x7c, 0x42, 0x01, 0x7d, 0x42, ...encS64(pageMask), 0x83, 0x42, 0x01, 0x7c, 0x21, 0x05, /* endDstAvail */
            0x20, 0x01, 0x20, 0x02, 0x7c, 0x42, 0x01, 0x7d, 0x42, ...encS64(pageMask), 0x83, 0x42, 0x01, 0x7c, 0x21, 0x06, /* endSrcAvail */
            ...emitMinI64(2, 5), 0x21, 0x0f,
            ...emitMinI64(15, 6), 0x21, 0x0f,
            0x20, 0x00, 0x20, 0x02, 0x20, 0x0f, 0x7d, 0x7c, 0x21, 0x10, /* chunkDst = dst + (rem - chunk) */
            0x20, 0x01, 0x20, 0x02, 0x20, 0x0f, 0x7d, 0x7c, 0x21, 0x11, /* chunkSrc = src + (rem - chunk) */
            0x20, 0x10, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x07,
            0x20, 0x11, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x08,
            0x23, ...encU32(tlbValidGlobalIdx),
            0x23, ...encU32(tlbWGlobalIdx), 0x42, 0x00, 0x52, 0x71,
            0x23, ...encU32(tlbRGlobalIdx), 0x42, 0x00, 0x52, 0x71,
            0x45, 0x0d, 0x01,
            0x23, ...encU32(tlbWGlobalIdx), 0x20, 0x07, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x09,
            0x23, ...encU32(tlbRGlobalIdx), 0x20, 0x08, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x0a,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, 16), ...emitWasm32BoundsCheck(10, 16), 0x71, 0x45, 0x0d, 0x01]),
            ...emitBackingAddrPrep(9), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x0b,
            ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x0c,
            0x20, 0x0b, 0x20, 0x07, 0x52, 0x0d, 0x01,
            0x20, 0x0c, 0x20, 0x08, 0x52, 0x0d, 0x01,
            ...emitBackingAddrPrep(9), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)), 0x20, 0x10, 0x7c, 0x21, 0x0d,
            ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)), 0x20, 0x11, 0x7c, 0x21, 0x0e,
            ...(isMem64 ? [] : [...emitWasm32RangeCheck(13, 15), ...emitWasm32RangeCheck(14, 15), 0x71, 0x45, 0x0d, 0x01]),
            ...(cnt ? [...bumpGlobal(cnt.readHits), ...bumpGlobal(cnt.writeHits)] : []),
            ...emitBackingAddrPrep(13), ...emitBackingAddrPrep(14), ...emitBackingAddrPrep(15), 0xfc, 10, ...encU32(backingMemIdx), ...encU32(backingMemIdx),
            0x20, 0x02, 0x20, 0x0f, 0x7d, 0x21, 0x02,
            0x0c, 0x00,
          0x0b,
        0x0b,
      );
      if (cnt) {
        expr.push(
          0x20, 0x0b, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
          0x20, 0x0b, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 0x07, 0x51,
          0x71,
          0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
        );
      }
    }
    expr.push(
      0x20, 0x02, 0x21, 0x03,
      0x03, 0x40,
        0x20, 0x03, 0x42, 0x00, 0x56,
        0x04, 0x40,
          0x20, 0x03, 0x42, 0x01, 0x7d, 0x21, 0x03,
          0x20, 0x03, 0x20, 0x01, 0x10, ...encU32(hIdx.ld_u8), 0x21, 0x04,
          0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
          0x20, 0x03, 0x20, 0x04, 0x20, 0x00, 0x10, ...encU32(hIdx.st_u8),
          0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
          0x0c, 0x01,
        0x0b,
      0x0b,
      0x0b,
      0x0b,
    );
    extraBodies.push({
      locals: isD
        ? [{ count: 1, type: VAL_I64 }, { count: 1, type: VAL_I32 }, { count: 13, type: VAL_I64 }, { count: 4, type: VAL_I64 }, { count: 1, type: VAL_I32 }]
        : [{ count: 1, type: VAL_I64 }, { count: 1, type: VAL_I32 }],
      expr,
    });
  }
  if (info.stats.mem1BulkCopyP2G > 0) {
    const tIdx = findOrAddType(types, [VAL_I64, VAL_I32, VAL_I32], []);
    bulkIdx.copyP2G = nextFuncIdx();
    const useFastP2G = isD && !info.privateMemIs64;
    if (useFastP2G) inlineHelperDefIdxs.push(funcs.length);
    funcs.push(tIdx);
    const expr = [
      0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
      0x20, 0x02, 0x45, 0x04, 0x40, 0x0f, 0x0b,
      ...emitBulkWrapCheck(0, [0x20, 0x02, 0xad]),
      ...(useFastP2G ? emitBulkWritePreflight(0, [0x20, 0x02, 0xad], 11, 12, 13, 14, 15) : []),
    ];
    if (useFastP2G) {
      expr.push(
        0x02, 0x40,
          0x03, 0x40,
            0x20, 0x02, 0x45, 0x04, 0x40, 0x0f, 0x0b,
            0x20, 0x02, 0xad, 0x21, 0x04,
            0x20, 0x00, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x05,
            0x20, 0x00, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x06,
            ...emitChunkMin(4, emitPageAvail(5), 10),
            0x23, ...encU32(tlbValidGlobalIdx),
            0x23, ...encU32(tlbWGlobalIdx), 0x42, 0x00, 0x52, 0x71, 0x45, 0x0d, 0x01,
            0x23, ...encU32(tlbWGlobalIdx), 0x20, 0x06, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x07,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(7, 16), 0x45, 0x0d, 0x01]),
            ...emitBackingAddrPrep(7), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x08,
            0x20, 0x08, 0x20, 0x06, 0x52, 0x0d, 0x01,
            ...emitBackingAddrPrep(7), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
            0x20, 0x00, 0x7c, 0x21, 0x09,
            ...(isMem64 ? [] : [...emitWasm32RangeCheck(9, 10), 0x45, 0x0d, 0x01]),
            ...(cnt ? bumpGlobal(cnt.writeHits) : []),
            ...emitBackingAddrPrep(9), 0x20, 0x01, 0x20, 0x0a, 0xa7, 0xfc, 10, ...encU32(backingMemIdx), ...encU32(privateMemIdx),
            0x20, 0x00, 0x20, 0x0a, 0x7c, 0x21, 0x00,
            0x20, 0x01, 0x20, 0x0a, 0xa7, 0x6a, 0x21, 0x01,
            0x20, 0x02, 0x20, 0x0a, 0xa7, 0x6b, 0x21, 0x02,
            0x0c, 0x00,
          0x0b,
        0x0b,
      );
    }
    expr.push(
      0x03, 0x40,
        0x20, 0x03, 0x20, 0x02, 0x49,
        0x04, 0x40,
          0x20, 0x03, 0xad,
          0x20, 0x01, 0x20, 0x03, 0x6a, 0x2d, ...encMemArg(0, privateMemIdx, 0n),
          0x20, 0x00, 0x10, ...encU32(hIdx.st_u8),
          0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
          0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
          0x0c, 0x01,
        0x0b,
      0x0b,
      0x0b,
    );
    extraBodies.push({
      locals: useFastP2G ? [{ count: 1, type: VAL_I32 }, { count: 7, type: VAL_I64 }, { count: 4, type: VAL_I64 }, { count: 1, type: VAL_I32 }] : [{ count: 1, type: VAL_I32 }],
      expr,
    });
  }
  if (info.stats.mem1BulkCopyG2P > 0) {
    const tIdx = findOrAddType(types, [VAL_I32, VAL_I64, VAL_I32], []);
    bulkIdx.copyG2P = nextFuncIdx();
    const useFastG2P = isD && !info.privateMemIs64;
    if (useFastG2P) inlineHelperDefIdxs.push(funcs.length);
    funcs.push(tIdx);
    const expr = [
      0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
      0x20, 0x02, 0x45, 0x04, 0x40, 0x0f, 0x0b,
      ...emitBulkWrapCheck(1, [0x20, 0x02, 0xad]),
    ];
    if (useFastG2P) {
      expr.push(
        0x02, 0x40,
          0x03, 0x40,
            0x20, 0x02, 0x45, 0x04, 0x40, 0x0f, 0x0b,
            0x20, 0x02, 0xad, 0x21, 0x05,
            0x20, 0x01, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x06,
            0x20, 0x01, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x07,
            ...emitChunkMin(5, emitPageAvail(6), 11),
            0x23, ...encU32(tlbValidGlobalIdx),
            0x23, ...encU32(tlbRGlobalIdx), 0x42, 0x00, 0x52, 0x71, 0x45, 0x0d, 0x01,
            0x23, ...encU32(tlbRGlobalIdx), 0x20, 0x07, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x08,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(8, 16), 0x45, 0x0d, 0x01]),
            ...emitBackingAddrPrep(8), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x09,
            0x20, 0x09, 0x20, 0x07, 0x52, 0x0d, 0x01,
            ...emitBackingAddrPrep(8), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
            0x20, 0x01, 0x7c, 0x21, 0x0a,
            ...(isMem64 ? [] : [...emitWasm32RangeCheck(10, 11), 0x45, 0x0d, 0x01]),
            ...(cnt ? bumpGlobal(cnt.readHits) : []),
            0x20, 0x00, ...emitBackingAddrPrep(10), 0x20, 0x0b, 0xa7, 0xfc, 10, ...encU32(privateMemIdx), ...encU32(backingMemIdx),
            0x20, 0x00, 0x20, 0x0b, 0xa7, 0x6a, 0x21, 0x00,
            0x20, 0x01, 0x20, 0x0b, 0x7c, 0x21, 0x01,
            0x20, 0x02, 0x20, 0x0b, 0xa7, 0x6b, 0x21, 0x02,
            0x0c, 0x00,
          0x0b,
        0x0b,
      );
    }
    expr.push(
      0x03, 0x40,
        0x20, 0x03, 0x20, 0x02, 0x49,
        0x04, 0x40,
          0x20, 0x03, 0xad, 0x20, 0x01, 0x10, ...encU32(hIdx.ld_u8), 0x21, 0x04,
          0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x0f, 0x0b,
          0x20, 0x00, 0x20, 0x03, 0x6a, 0x20, 0x04, 0x3a, ...encMemArg(0, privateMemIdx, 0n),
          0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
          0x0c, 0x01,
        0x0b,
      0x0b,
      0x0b,
    );
    extraBodies.push({
      locals: useFastG2P ? [{ count: 2, type: VAL_I32 }, { count: 7, type: VAL_I64 }] : [{ count: 2, type: VAL_I32 }],
      expr,
    });
  }

  const isPureGuestVaMemLeaf = (expr) => {
    const r = new Reader(expr);
    let mem1Ops = 0;
    while (!r.eof()) {
      const op = r.u8();
      if (op === 0x0b || op === 0x0f || op === 0x01 || op === 0x1a) continue;
      if (op === 0x20) { r.u32(); continue; }
      if (op === 0x41) { r.s33(); continue; }
      if (op === 0x42) { r.u64(); continue; }
      if (op >= 0x45 && op <= 0xc4) continue;
      if (ALL_MEM_LOAD_STORE_OPS.has(op)) {
        const ma = r.readMemArg();
        if (ma.memidx !== 1) return false;
        mem1Ops++;
        continue;
      }
      if (op === 0xfd) {
        const sub = r.u32();
        if (sub === 0 || sub === 11) {
          const ma = r.readMemArg();
          if (ma.memidx !== 1) return false;
          mem1Ops++;
          continue;
        }
        return false;
      }
      return false;
    }
    return mem1Ops > 0;
  };
  const pureLeafSet = new Set();
  for (let i = 0; i < info.codeBodies.length; i++) {
    if (isPureGuestVaMemLeaf(info.codeBodies[i].expr)) pureLeafSet.add(rawFuncImportCount + i);
  }

  const psHitBump = cnt && cnt.pageSliceHits >= 0 ? bumpGlobal(cnt.pageSliceHits) : [];
  const psMissBump = cnt && cnt.pageSliceMisses >= 0 ? bumpGlobal(cnt.pageSliceMisses) : [];
  const psRet0 = [...psMissBump, 0x41, 0x00, 0x0f];
  const psSpRet0 = [...psMissBump, 0x41, 0x00];
  const psRetNeg1 = [...psMissBump, 0x42, ...encS64(-1n), 0x0f];
  const psSpRetNeg1 = [...psMissBump, 0x42, ...encS64(-1n)];

  /* Lower optional C-callable kwfex_guestva_raw.page_slice_{read,write,rw} imports! */
  const psCIdx = {};
  if (hasRawPageSlice) {
    const emitPrivPtr = (loc, byteOff = 0) => info.privateMemIs64
      ? [0x20, ...encU32(loc), 0xad, ...(byteOff ? [0x42, ...encS64(BigInt(byteOff)), 0x7c] : [])]
      : [0x20, ...encU32(loc), ...(byteOff ? [0x41, ...encS32(byteOff), 0x6a] : [])];
    const emitFetchTlb = (tlbGlob, tlbImp, baseLoc, validLoc) => [
      0x23, ...encU32(tlbValidGlobalIdx),
      0x04, 0x40,
        0x23, ...encU32(tlbGlob), 0x21, baseLoc,
        0x41, 0x01, 0x21, validLoc,
      0x05,
        0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, validLoc,
        0x04, 0x40,
          0x10, ...encU32(resIdx[tlbImp]), 0x21, baseLoc,
        0x0b,
      0x0b,
    ];
    const emitTryWarmWriteViaProbe = (vaLoc, vpnLoc, entryLoc, tagLoc, tlbWLoc, validLoc, tlbRLoc) => {
      const slowBump = cnt ? bumpGlobal(cnt.slowFills) : [];
      const codeCheck = [
        0x20, tagLoc, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
        0x20, tagLoc, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, vpnLoc, 0x51,
        0x71,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.codeSlowWrites) : []),
          ...psRet0,
        0x0b,
      ];
      return [
        /* 1. Unmasked code_flag MUST fail closed BEFORE calling check_write (0 checkWrites, 0 stores). */
        ...codeCheck,
        /* 2. Clear cached bind flag honestly before calling into host. */
        ...clearTlbBoundSeq(),
        /* 3. Zero-mutation write probe: check_write(va & ~pageMask) -> st (0 ok, else fault code). */
        0x20, vaLoc, 0x42, ...encS64(~pageMask), 0x83,
        0x10, ...encU32(resIdx.check_write), 0x22, validLoc,
        0x04, 0x40,
          0x20, validLoc, 0x24, ...encU32(faultGlobalIdx),
          ...slowBump,
          ...psRet0,
        0x0b,
        /* 4. Re-query host TLB validity & base(s) into locals (never retain stale cached_bound!). */
        0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, validLoc,
        0x45, 0x04, 0x40, ...slowBump, ...psRet0, 0x0b,
        0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x22, tlbWLoc,
        0x50, 0x04, 0x40, ...slowBump, ...psRet0, 0x0b,
        ...(tlbRLoc >= 0 ? [
          0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x22, tlbRLoc,
          0x50, 0x04, 0x40, ...slowBump, ...psRet0, 0x0b,
        ] : []),
        /* 5. Recompute tlbW slot & verify exact unmasked tag match. */
        0x20, tlbWLoc, 0x20, vpnLoc, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, entryLoc,
        ...(isMem64 ? [] : [
          ...emitWasm32BoundsCheck(entryLoc, 16), 0x45, 0x04, 0x40, ...slowBump, ...psRet0, 0x0b,
        ]),
        ...emitBackingAddrPrep(entryLoc), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, tagLoc,
        0x20, vpnLoc, 0x52,
        0x04, 0x40,
          ...codeCheck,
          ...slowBump,
          ...psRet0,
        0x0b,
      ];
    };
    const emitPSingle = (isWrite, name) => {
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x0b] });
        return;
      }
      const tlbGlob = isWrite ? tlbWGlobalIdx : tlbRGlobalIdx;
      const tlbImp = isWrite ? L.tlbWriteBaseImport : L.tlbReadBaseImport;
      /* params: 0:va(i64) 1:max_bytes(i32) 2:out_off_ptr(i32)
       * locals: 3:off 4:vpn 5:entry 6:tag/avail 7:span 8:backOff 9:tlbBase (i64), 10:valid (i32) */
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x01, 0x41, 0x00, 0x4c, 0x04, 0x40, ...psRet0, 0x0b,
        ...emitSafepointCheck(psSpRet0),
        ...emitFetchTlb(tlbGlob, tlbImp, 9, 10),
        0x20, 10, 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 9, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x00, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x03,
        0x42, ...encS64(pageSizeBig), 0x20, 0x03, 0x7d, 0x21, 0x06,
        0x20, 0x01, 0xad, 0x22, 0x07, 0x20, 0x06, 0x20, 0x07, 0x20, 0x06, 0x54, 0x1b, 0x21, 0x07,
        0x20, 0x00, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x04,
        0x20, 9, 0x20, 0x04, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x05,
        ...(isMem64 ? [] : [...emitWasm32BoundsCheck(5, 16), 0x04, 0x40]),
        ...emitBackingAddrPrep(5), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 0x06,
        /* Exact unmasked tag match (code_flag=1<<63 NEVER masked off!). */
        0x20, 0x04, 0x51,
        0x04, 0x40,
          ...emitBackingAddrPrep(5), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
          0x20, 0x00, 0x7c, 0x21, 0x08,
          ...(isMem64 ? [] : [
            0x20, 0x08,
            0x42, ...encS64(0xffffffffn), 0x20, 0x07, 0x42, 0x01, 0x7d, 0x7d,
            0x58, 0x04, 0x40,
          ]),
          ...emitPrivPtr(2, 0), 0x20, 0x08, 0x37, ...encMemArg(0, privateMemIdx, 0n),
          ...(cnt ? bumpGlobal(isWrite ? cnt.writeHits : cnt.readHits) : []),
          ...psHitBump,
          0x20, 0x07, 0xa7, 0x0f,
          ...(isMem64 ? [] : [0x0b]),
        0x0b,
        ...(isWrite && useWriteProbe ? [
          ...emitTryWarmWriteViaProbe(0, 4, 5, 6, 9, 10, -1),
          ...emitBackingAddrPrep(5), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
          0x20, 0x00, 0x7c, 0x21, 0x08,
          ...(isMem64 ? [] : [
            0x20, 0x08,
            0x42, ...encS64(0xffffffffn), 0x20, 0x07, 0x42, 0x01, 0x7d, 0x7d,
            0x58, 0x04, 0x40,
          ]),
          ...emitPrivPtr(2, 0), 0x20, 0x08, 0x37, ...encMemArg(0, privateMemIdx, 0n),
          ...(cnt ? bumpGlobal(cnt.writeHits) : []),
          ...psHitBump,
          0x20, 0x07, 0xa7, 0x0f,
          ...(isMem64 ? [] : [0x0b]),
        ] : (cnt ? (isWrite ? [
          0x20, 0x06, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
          0x20, 0x06, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 0x04, 0x51,
          0x71,
          0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
        ] : bumpGlobal(cnt.slowFills)) : [])),
        ...(isMem64 ? [] : [0x0b]),
        ...psMissBump, 0x41, 0x00, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 7, type: VAL_I64 }, { count: 1, type: VAL_I32 }], expr });
    };
    const emitPRwImpl = (name, allowOverlap) => {
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x0b] });
        return;
      }
      /* params: 0:dst_va(i64) 1:src_va(i64) 2:max_bytes(i32) 3:out_offs_ptr(i32)
       * locals: 4:dOff 5:dSpan 6:sOff 7:sSpan 8:n 9:vpn 10:entry 11:tag 12:tlbR 13:tlbW (i64), 14:valid (i32) */
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x02, 0x41, 0x00, 0x4c, 0x04, 0x40, ...psRet0, 0x0b,
        ...emitSafepointCheck(psSpRet0),
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbRGlobalIdx), 0x21, 12,
          0x23, ...encU32(tlbWGlobalIdx), 0x21, 13,
          0x41, 0x01, 0x21, 14,
        0x05,
          0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, 14,
          0x04, 0x40,
            0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x21, 12,
            0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x21, 13,
          0x0b,
        0x0b,
        0x20, 14, 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 13, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 12, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        /* 1. Translate dst_va (write + unmasked code_flag=1<<63). */
        0x42, ...encS64(pageSizeBig), 0x20, 0x00, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x05,
        0x20, 0x00, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 9,
        0x20, 13, 0x20, 9, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 10,
        ...(isMem64 ? [] : [
          ...emitWasm32BoundsCheck(10, 16), 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        ]),
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 11,
        0x20, 9, 0x52,
        0x04, 0x40,
          ...(useWriteProbe
            ? emitTryWarmWriteViaProbe(0, 9, 10, 11, 13, 14, 12)
            : [
              ...(cnt ? [
                0x20, 11, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
                0x20, 11, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 9, 0x51,
                0x71,
                0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
              ] : []),
              ...psRet0,
            ]),
        0x0b,
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, 0x00, 0x7c, 0x21, 0x04,
        /* 2. Translate src_va (read). */
        0x42, ...encS64(pageSizeBig), 0x20, 0x01, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x07,
        0x20, 0x01, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 9,
        0x20, 12, 0x20, 9, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 10,
        ...(isMem64 ? [] : [
          ...emitWasm32BoundsCheck(10, 16), 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        ]),
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
        0x20, 9, 0x52,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.slowFills) : []),
          ...psRet0,
        0x0b,
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, 0x01, 0x7c, 0x21, 0x06,
        /* 3. Clamp n = min_u(min_u(dSpan, sSpan), max_bytes). */
        0x20, 0x05, 0x20, 0x07, 0x20, 0x05, 0x20, 0x07, 0x54, 0x1b, 0x21, 0x08,
        0x20, 0x02, 0xad, 0x22, 0x05, 0x20, 0x08, 0x20, 0x05, 0x20, 0x08, 0x54, 0x1b, 0x21, 0x08,
        ...(isMem64 ? [] : [
          0x20, 0x04, 0x42, ...encS64(0xffffffffn), 0x20, 0x08, 0x42, 0x01, 0x7d, 0x7d, 0x56,
          0x04, 0x40, ...psRet0, 0x0b,
          0x20, 0x06, 0x42, ...encS64(0xffffffffn), 0x20, 0x08, 0x42, 0x01, 0x7d, 0x7d, 0x56,
          0x04, 0x40, ...psRet0, 0x0b,
        ]),
        /* 4. Overflow-free same-physical-page overlap rejection (skipped ONLY for
         *    page_slice_copy_overlap, where caller uses memmove-safe memory.copy!). */
        ...(allowOverlap ? [] : [
          0x20, 0x04, 0x20, 0x06, 0x5a,
          0x04, VAL_I64, 0x20, 0x04, 0x20, 0x06, 0x7d, 0x05, 0x20, 0x06, 0x20, 0x04, 0x7d, 0x0b,
          0x20, 0x08, 0x54,
          0x04, 0x40,
            ...(cnt ? bumpGlobal(cnt.slowFills) : []),
            ...psRet0,
          0x0b,
        ]),
        /* 5. Write [dOff, sOff] to private mem at out_offs_ptr and return n! */
        ...emitPrivPtr(3, 0), 0x20, 0x04, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...emitPrivPtr(3, 8), 0x20, 0x06, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...(cnt ? [...bumpGlobal(cnt.writeHits), ...bumpGlobal(cnt.readHits)] : []),
        ...psHitBump,
        0x20, 0x08, 0xa7, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 10, type: VAL_I64 }, { count: 1, type: VAL_I32 }], expr });
    };
    const emitPRead2 = () => {
      const name = "page_slice_read2";
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x0b] });
        return;
      }
      /* params: 0:src0_va(i64) 1:src1_va(i64) 2:max_bytes(i32) 3:out_offs_ptr(i32)
       * locals: 4:s0Off 5:s0Span 6:s1Off 7:s1Span 8:n 9:vpn 10:entry 11:tlbR (i64), 12:valid (i32)
       * Read-only streams are safe to alias on the same physical page (no overlap rejection). */
      const emitRead = (vaLoc, offLoc, spanLoc) => [
        0x42, ...encS64(pageSizeBig), 0x20, vaLoc, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, spanLoc,
        0x20, vaLoc, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 9,
        0x20, 11, 0x20, 9, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 10,
        ...(isMem64 ? [] : [
          ...emitWasm32BoundsCheck(10, 16), 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        ]),
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
        0x20, 9, 0x52,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.slowFills) : []),
          ...psRet0,
        0x0b,
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, vaLoc, 0x7c, 0x21, offLoc,
      ];
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x02, 0x41, 0x00, 0x4c, 0x04, 0x40, ...psRet0, 0x0b,
        ...emitSafepointCheck(psSpRet0),
        ...emitFetchTlb(tlbRGlobalIdx, L.tlbReadBaseImport, 11, 12),
        0x20, 12, 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 11, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        ...emitRead(0, 4, 5),
        ...emitRead(1, 6, 7),
        0x20, 0x05, 0x20, 0x07, 0x20, 0x05, 0x20, 0x07, 0x54, 0x1b, 0x21, 0x08,
        0x20, 0x02, 0xad, 0x22, 0x05, 0x20, 0x08, 0x20, 0x05, 0x20, 0x08, 0x54, 0x1b, 0x21, 0x08,
        ...(isMem64 ? [] : [
          0x20, 0x04, 0x42, ...encS64(0xffffffffn), 0x20, 0x08, 0x42, 0x01, 0x7d, 0x7d, 0x56,
          0x04, 0x40, ...psRet0, 0x0b,
          0x20, 0x06, 0x42, ...encS64(0xffffffffn), 0x20, 0x08, 0x42, 0x01, 0x7d, 0x7d, 0x56,
          0x04, 0x40, ...psRet0, 0x0b,
        ]),
        ...emitPrivPtr(3, 0), 0x20, 0x04, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...emitPrivPtr(3, 8), 0x20, 0x06, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...(cnt ? [...bumpGlobal(cnt.readHits), ...bumpGlobal(cnt.readHits)] : []),
        ...psHitBump,
        0x20, 0x08, 0xa7, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 8, type: VAL_I64 }, { count: 1, type: VAL_I32 }], expr });
    };
    const emitPRw3 = () => {
      const sp = RAW_PAGE_SLICE_SPECS.page_slice_rw3;
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx.page_slice_rw3 = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x0b] });
        return;
      }
      /* params: 0:dst_va(i64) 1:src1_va(i64) 2:src2_va(i64) 3:max_bytes(i32) 4:out_offs_ptr(i32)
       * locals: 5:dOff 6:dSpan 7:s1Off 8:s1Span 9:s2Off 10:s2Span 11:n 12:vpn 13:entry 14:tag 15:tlbR 16:tlbW (i64), 17:valid (i32) */
      const emitOverlapReject = (dstLoc, srcLoc) => [
        0x20, dstLoc, 0x20, srcLoc, 0x5a,
        0x04, VAL_I64, 0x20, dstLoc, 0x20, srcLoc, 0x7d, 0x05, 0x20, srcLoc, 0x20, dstLoc, 0x7d, 0x0b,
        0x20, 11, 0x54,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.slowFills) : []),
          ...psRet0,
        0x0b,
      ];
      const emitReadStream = (vaLoc, offLoc, spanLoc) => [
        0x42, ...encS64(pageSizeBig), 0x20, vaLoc, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, spanLoc,
        0x20, vaLoc, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 12,
        0x20, 15, 0x20, 12, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 13,
        ...(isMem64 ? [] : [
          ...emitWasm32BoundsCheck(13, 16), 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        ]),
        ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
        0x20, 12, 0x52,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.slowFills) : []),
          ...psRet0,
        0x0b,
        ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, vaLoc, 0x7c, 0x21, offLoc,
      ];
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x03, 0x41, 0x00, 0x4c, 0x04, 0x40, ...psRet0, 0x0b,
        ...emitSafepointCheck(psSpRet0),
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbRGlobalIdx), 0x21, 15,
          0x23, ...encU32(tlbWGlobalIdx), 0x21, 16,
          0x41, 0x01, 0x21, 17,
        0x05,
          0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, 17,
          0x04, 0x40,
            0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x21, 15,
            0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x21, 16,
          0x0b,
        0x0b,
        0x20, 17, 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 16, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 15, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        /* 1. Translate dst_va (write + unmasked code_flag=1<<63). */
        0x42, ...encS64(pageSizeBig), 0x20, 0x00, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x06,
        0x20, 0x00, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 12,
        0x20, 16, 0x20, 12, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 13,
        ...(isMem64 ? [] : [
          ...emitWasm32BoundsCheck(13, 16), 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        ]),
        ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 14,
        0x20, 12, 0x52,
        0x04, 0x40,
          ...(useWriteProbe
            ? emitTryWarmWriteViaProbe(0, 12, 13, 14, 16, 17, 15)
            : [
              ...(cnt ? [
                0x20, 14, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
                0x20, 14, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 12, 0x51,
                0x71,
                0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
              ] : []),
              ...psRet0,
            ]),
        0x0b,
        ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, 0x00, 0x7c, 0x21, 0x05,
        /* 2. Translate src1_va and src2_va (read). */
        ...emitReadStream(1, 7, 8),
        ...emitReadStream(2, 9, 10),
        /* 3. Clamp n = min_u(min_u(dSpan, s1Span), min_u(s2Span, max_bytes)). */
        0x20, 0x06, 0x20, 0x08, 0x20, 0x06, 0x20, 0x08, 0x54, 0x1b, 0x21, 11,
        0x20, 11, 0x20, 10, 0x20, 11, 0x20, 10, 0x54, 0x1b, 0x21, 11,
        0x20, 0x03, 0xad, 0x22, 0x06, 0x20, 11, 0x20, 0x06, 0x20, 11, 0x54, 0x1b, 0x21, 11,
        ...(isMem64 ? [] : [
          0x20, 0x05, 0x42, ...encS64(0xffffffffn), 0x20, 11, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x04, 0x40, ...psRet0, 0x0b,
          0x20, 0x07, 0x42, ...encS64(0xffffffffn), 0x20, 11, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x04, 0x40, ...psRet0, 0x0b,
          0x20, 0x09, 0x42, ...encS64(0xffffffffn), 0x20, 11, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x04, 0x40, ...psRet0, 0x0b,
        ]),
        /* 4. Reject same-physical-page aliasing overlap: dst vs src1 AND dst vs src2. */
        ...emitOverlapReject(5, 7),
        ...emitOverlapReject(5, 9),
        /* 5. Write [dOff, s1Off, s2Off] to private mem at out_offs_ptr and return n. */
        ...emitPrivPtr(4, 0),  0x20, 0x05, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...emitPrivPtr(4, 8),  0x20, 0x07, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...emitPrivPtr(4, 16), 0x20, 0x09, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...(cnt ? [...bumpGlobal(cnt.writeHits), ...bumpGlobal(cnt.readHits), ...bumpGlobal(cnt.readHits)] : []),
        ...psHitBump,
        0x20, 11, 0xa7, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 12, type: VAL_I64 }, { count: 1, type: VAL_I32 }], expr });
    };
    /* Overflow/underflow-safe signed stride row advance for 2D rect preflights.
     * Rejects 64-bit unsigned wrap in either direction with -3 (ST_OVERFLOW). */
    const emitStrideAdvanceChecked = (rowLoc, strideLoc, tmpLoc) => [
      0x20, rowLoc, 0x20, strideLoc, 0x7c, 0x21, tmpLoc, /* tmp = row + stride */
      0x20, strideLoc, 0x42, 0x00, 0x59, /* stride >=s 0 ? */
      0x04, 0x40,
        0x20, tmpLoc, 0x20, rowLoc, 0x54, /* tmp <u row -> overflow */
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
      0x05,
        0x20, tmpLoc, 0x20, rowLoc, 0x56, /* tmp >u row -> underflow */
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
      0x0b,
      0x20, tmpLoc, 0x21, rowLoc,
    ];
    const emitPreflightSpan = (isWrite, name) => {
      /* Zero-extra-import multi-page TLB preflight (preserves C2 #118's exact 12 imports!).
       * NEVER masks code_flag (1<<63), NEVER performs a racy dummy write/store_u8 probe.
       * Returns 0 if every 4 KiB page in [va, va+len) is authorized, else negative fault code:
       *   -1 = ST_UNMAPPED, -2 = ST_PROT, -3 = ST_OVERFLOW, -5 = ST_COW_RO / write-not-in-tlbW,
       *   -6 = code_flag=1<<63 (SMC slow path required; zero bytes mutated). */
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(isWrite ? -5 : -1), 0x0b] });
        return;
      }
      const tlbGlob = isWrite ? tlbWGlobalIdx : tlbRGlobalIdx;
      const tlbImp = isWrite ? L.tlbWriteBaseImport : L.tlbReadBaseImport;
      const notPageMask = ~pageMask;
      /* params: 0:va(i64) 1:len(i64)
       * locals: 2:curPage 3:endPage 4:vpn 5:entry 6:tag 7:tlbBase (i64), 8:valid 9:st (i32) */
      const emitInlineTlbProbe = (onHitBranchDepth) => [
        0x20, 0x08,
        0x04, 0x40,
          0x20, 0x07, 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, 0x07, 0x20, 0x04, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x05,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(5, 16), 0x04, 0x40]),
            ...emitBackingAddrPrep(5), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 0x06,
            0x20, 0x04, 0x51,
            0x04, 0x40,
              0x0c, onHitBranchDepth,
            0x0b,
            ...(isWrite ? [
              /* Unmasked code_flag check: NEVER mask bit 63, NEVER write a dummy byte! */
              0x20, 0x06, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
              0x20, 0x06, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 0x04, 0x51,
              0x71,
              0x04, 0x40,
                ...(cnt ? bumpGlobal(cnt.codeSlowWrites) : []),
                0x41, ...encS32(-6), 0x0f,
              0x0b,
            ] : []),
            ...(isMem64 ? [] : [0x0b]),
          0x0b,
        0x0b,
      ];
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        0x20, 0x01, 0x50, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        /* Overflow check: endVa = va + (len - 1); if endVa <u va -> -ST_OVERFLOW (-3) */
        0x20, 0x00, 0x20, 0x01, 0x42, 0x01, 0x7d, 0x7c, 0x22, 0x03, 0x20, 0x00, 0x54,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
        0x20, 0x00, 0x42, ...encS64(notPageMask), 0x83, 0x21, 0x02,
        0x20, 0x03, 0x42, ...encS64(notPageMask), 0x83, 0x21, 0x03,
        ...emitFetchTlb(tlbGlob, tlbImp, 7, 8),
        0x02, 0x40, /* $done */
          0x03, 0x40, /* $next */
            0x02, 0x40, /* $advance */
              0x20, 0x02, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x04,
              /* 1. Inline TLB check: jump to $advance (depth 3 on UP64, depth 4 on UP32 due to entry bounds if!) */
              ...emitInlineTlbProbe(isMem64 ? 3 : 4),
              /* 2. Miss path: opt-in zero-mutation check_write(va) or default zero-extra-import load_u8 probe. */
              ...clearTlbBoundSeq(),
              ...(isWrite && useWriteProbe ? [
                0x20, 0x02, 0x10, ...encU32(resIdx.check_write), 0x22, 0x09,
                0x04, 0x40,
                  0x20, 0x09, 0x24, ...encU32(faultGlobalIdx),
                  0x41, 0x00, 0x20, 0x09, 0x6b, 0x0f,
                0x0b,
                ...emitFetchTlb(tlbGlob, tlbImp, 7, 8),
                0x20, 0x08, 0x24, ...encU32(tlbValidGlobalIdx),
                0x20, 0x07, 0x24, ...encU32(tlbGlob),
                ...emitInlineTlbProbe(isMem64 ? 3 : 4),
                0x41, ...encS32(-5), 0x0f,
              ] : [
                0x20, 0x02, 0x10, ...encU32(resIdx.load_u8), 0x1a,
                0x10, ...encU32(resIdx.last_status), 0x22, 0x09,
                0x04, 0x40,
                  0x20, 0x09, 0x24, ...encU32(faultGlobalIdx),
                  0x41, 0x00, 0x20, 0x09, 0x6b, 0x0f,
                0x0b,
                ...emitFetchTlb(tlbGlob, tlbImp, 7, 8),
                0x20, 0x08, 0x24, ...encU32(tlbValidGlobalIdx),
                0x20, 0x07, 0x24, ...encU32(tlbGlob),
                ...(isWrite ? [
                  /* Refresh/re-check write TLB once after read probe; if still not writable, fail closed -5 (0 dummy writes!). */
                  ...emitInlineTlbProbe(isMem64 ? 3 : 4),
                  0x41, ...encS32(-5), 0x0f,
                ] : []),
              ]),
            0x0b, /* end $advance */
            0x20, 0x02, 0x20, 0x03, 0x51, 0x0d, 0x01, /* if curPage == endPage break $done */
            0x20, 0x02, 0x42, ...encS64(pageSizeBig), 0x7c, 0x21, 0x02,
            0x0c, 0x00, /* continue $next */
          0x0b, /* end $next */
        0x0b, /* end $done */
        0x41, 0x00, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 6, type: VAL_I64 }, { count: 2, type: VAL_I32 }], expr });
    };
    const emitPreflightRectRw = () => {
      /* Zero-extra-import Wasm-internal 2D strided rectangle TLB preflight (page-deduplicated).
       * Checks every distinct 4 KiB page touched by [dst_va + y*dst_stride, +row_bytes) (write,
       * unmasked code_flag=1<<63) and [src_va + y*src_stride, +row_bytes) (read) for y in [0, h).
       * Performs ZERO writes/dummy stores. Returns 0 if all pages authorized, else -1/-2/-3/-5/-6. */
      const name = "preflight_rect_rw";
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(-5), 0x0b] });
        return;
      }
      const notPageMask = ~pageMask;
      /* params: 0:dst_va(i64) 1:dst_stride(i64) 2:src_va(i64) 3:src_stride(i64) 4:row_bytes(i32) 5:h(i32)
       * locals: 6:rowDst 7:rowSrc 8:lastDstP 9:lastSrcP 10:curP 11:endP 12:vpn 13:entry 14:tag
       *         15:tlbR 16:tlbW 17:rowLenM1 (i64), 18:valid 19:y 20:st 21:hasLastD 22:hasLastS (i32) */
      const emitProbeTlb = (isWrite, tlbLoc, onHitDepth) => [
        0x20, 18,
        0x04, 0x40,
          0x20, tlbLoc, 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, tlbLoc, 0x20, 12, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 13,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(13, 16), 0x04, 0x40]),
            ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 14,
            0x20, 12, 0x51,
            0x04, 0x40,
              0x0c, onHitDepth,
            0x0b,
            ...(isWrite ? [
              0x20, 14, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
              0x20, 14, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 12, 0x51,
              0x71,
              0x04, 0x40,
                ...(cnt ? bumpGlobal(cnt.codeSlowWrites) : []),
                0x41, ...encS32(-6), 0x0f,
              0x0b,
            ] : []),
            ...(isMem64 ? [] : [0x0b]),
          0x0b,
        0x0b,
      ];
      const emitRefreshBothTlbs = () => [
        0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, 18,
        0x04, 0x40,
          0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x21, 15,
          0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x21, 16,
        0x0b,
      ];
      const emitCheckRow = (isWrite) => {
        const rowLoc = isWrite ? 6 : 7;
        const lastLoc = isWrite ? 8 : 9;
        const hasLoc = isWrite ? 21 : 22;
        const tlbLoc = isWrite ? 16 : 15;
        const tlbGlob = isWrite ? tlbWGlobalIdx : tlbRGlobalIdx;
        const hitDepth = isMem64 ? 3 : 4;
        return [
          /* Overflow check: endVa = rowLoc + (row_bytes - 1); if endVa <u rowLoc -> -3 */
          0x20, rowLoc, 0x20, 17, 0x7c, 0x22, 11, 0x20, rowLoc, 0x54,
          0x04, 0x40,
            ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
            0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
            0x41, ...encS32(-3), 0x0f,
          0x0b,
          0x20, rowLoc, 0x42, ...encS64(notPageMask), 0x83, 0x21, 10,
          0x20, 11, 0x42, ...encS64(notPageMask), 0x83, 0x21, 11,
          0x02, 0x40, /* $rowDone */
            0x03, 0x40, /* $rowNext */
              0x02, 0x40, /* $pageOk */
                /* Page deduplication across adjacent rows */
                0x20, hasLoc,
                0x04, 0x40,
                  0x20, 10, 0x20, lastLoc, 0x51, 0x0d, 0x01,
                0x0b,
                0x20, 10, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 12,
                ...emitProbeTlb(isWrite, tlbLoc, hitDepth),
                /* Slow miss path (zero dummy writes!) */
                ...clearTlbBoundSeq(),
                ...(isWrite && useWriteProbe ? [
                  0x20, 10, 0x10, ...encU32(resIdx.check_write), 0x22, 20,
                  0x04, 0x40,
                    0x20, 20, 0x24, ...encU32(faultGlobalIdx),
                    0x41, 0x00, 0x20, 20, 0x6b, 0x0f,
                  0x0b,
                  ...emitRefreshBothTlbs(),
                  0x20, 18, 0x24, ...encU32(tlbValidGlobalIdx),
                  0x20, tlbLoc, 0x24, ...encU32(tlbGlob),
                  ...emitProbeTlb(true, tlbLoc, hitDepth),
                  0x41, ...encS32(-5), 0x0f,
                ] : [
                  0x20, 10, 0x10, ...encU32(resIdx.load_u8), 0x1a,
                  0x10, ...encU32(resIdx.last_status), 0x22, 20,
                  0x04, 0x40,
                    0x20, 20, 0x24, ...encU32(faultGlobalIdx),
                    0x41, 0x00, 0x20, 20, 0x6b, 0x0f,
                  0x0b,
                  ...emitRefreshBothTlbs(),
                  0x20, 18, 0x24, ...encU32(tlbValidGlobalIdx),
                  0x20, tlbLoc, 0x24, ...encU32(tlbGlob),
                  ...(isWrite ? [
                    ...emitProbeTlb(true, tlbLoc, hitDepth),
                    0x41, ...encS32(-5), 0x0f,
                  ] : []),
                ]),
              0x0b, /* end $pageOk */
              0x20, 10, 0x21, lastLoc,
              0x41, 0x01, 0x21, hasLoc,
              0x20, 10, 0x20, 11, 0x51, 0x0d, 0x01, /* if curP == endP break $rowDone */
              0x20, 10, 0x42, ...encS64(pageSizeBig), 0x7c, 0x21, 10,
              0x0c, 0x00,
            0x0b, /* end $rowNext */
          0x0b, /* end $rowDone */
        ];
      };
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        0x20, 4, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
        0x20, 5, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
        0x20, 4, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 5, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        /* rowLenM1 = u64(row_bytes) - 1 */
        0x20, 4, 0xad, 0x42, 0x01, 0x7d, 0x21, 17,
        0x20, 0, 0x21, 6, /* rowDst = dst_va */
        0x20, 2, 0x21, 7, /* rowSrc = src_va */
        0x41, 0x00, 0x21, 19, /* y = 0 */
        0x41, 0x00, 0x21, 21, /* hasLastD = 0 */
        0x41, 0x00, 0x21, 22, /* hasLastS = 0 */
        /* Fetch both TLB bases once (0 imports if already bound!) */
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbRGlobalIdx), 0x21, 15,
          0x23, ...encU32(tlbWGlobalIdx), 0x21, 16,
          0x41, 0x01, 0x21, 18,
        0x05,
          ...emitRefreshBothTlbs(),
        0x0b,
        0x03, 0x40, /* $yLoop */
          ...emitCheckRow(true),
          ...emitCheckRow(false),
          0x20, 19, 0x41, 0x01, 0x6a, 0x22, 19,
          0x20, 5, 0x48,
          0x04, 0x40,
            ...emitStrideAdvanceChecked(6, 1, 10), /* rowDst += dst_stride */
            ...emitStrideAdvanceChecked(7, 3, 10), /* rowSrc += src_stride */
            0x0c, 0x01, /* continue $yLoop */
          0x0b,
        0x0b,
        0x41, 0x00, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 12, type: VAL_I64 }, { count: 5, type: VAL_I32 }], expr });
    };
    const emitPreflightRectWrite = () => {
      /* Zero-extra-import 1-stream write-only 2D strided rectangle TLB preflight (page-dedup). */
      const name = "preflight_rect_write";
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(-5), 0x0b] });
        return;
      }
      const notPageMask = ~pageMask;
      const hitDepth = isMem64 ? 3 : 4;
      /* params: 0:dst_va(i64) 1:dst_stride(i64) 2:row_bytes(i32) 3:h(i32)
       * locals: 4:rowDst 5:lastDstP 6:curP 7:endP 8:vpn 9:entry 10:tag 11:tlbW 12:rowLenM1 (i64),
       *         13:valid 14:y 15:st 16:hasLastD (i32) */
      const emitProbeW = () => [
        0x20, 13,
        0x04, 0x40,
          0x20, 11, 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, 11, 0x20, 8, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 9,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, 16), 0x04, 0x40]),
            ...emitBackingAddrPrep(9), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 10,
            0x20, 8, 0x51,
            0x04, 0x40,
              0x0c, hitDepth,
            0x0b,
            0x20, 10, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
            0x20, 10, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 8, 0x51,
            0x71,
            0x04, 0x40,
              ...(cnt ? bumpGlobal(cnt.codeSlowWrites) : []),
              0x41, ...encS32(-6), 0x0f,
            0x0b,
            ...(isMem64 ? [] : [0x0b]),
          0x0b,
        0x0b,
      ];
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        0x20, 2, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
        0x20, 3, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
        0x20, 2, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 3, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 2, 0xad, 0x42, 0x01, 0x7d, 0x21, 12,
        0x20, 0, 0x21, 4,
        0x41, 0x00, 0x21, 14,
        0x41, 0x00, 0x21, 16,
        ...emitFetchTlb(tlbWGlobalIdx, L.tlbWriteBaseImport, 11, 13),
        0x03, 0x40, /* $yLoop */
          0x20, 4, 0x20, 12, 0x7c, 0x22, 7, 0x20, 4, 0x54,
          0x04, 0x40,
            ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
            0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
            0x41, ...encS32(-3), 0x0f,
          0x0b,
          0x20, 4, 0x42, ...encS64(notPageMask), 0x83, 0x21, 6,
          0x20, 7, 0x42, ...encS64(notPageMask), 0x83, 0x21, 7,
          0x02, 0x40, /* $rowDone */
            0x03, 0x40, /* $rowNext */
              0x02, 0x40, /* $pageOk */
                0x20, 16,
                0x04, 0x40,
                  0x20, 6, 0x20, 5, 0x51, 0x0d, 0x01,
                0x0b,
                0x20, 6, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 8,
                ...emitProbeW(),
                ...clearTlbBoundSeq(),
                ...(useWriteProbe ? [
                  0x20, 6, 0x10, ...encU32(resIdx.check_write), 0x22, 15,
                  0x04, 0x40,
                    0x20, 15, 0x24, ...encU32(faultGlobalIdx),
                    0x41, 0x00, 0x20, 15, 0x6b, 0x0f,
                  0x0b,
                ] : [
                  0x20, 6, 0x10, ...encU32(resIdx.load_u8), 0x1a,
                  0x10, ...encU32(resIdx.last_status), 0x22, 15,
                  0x04, 0x40,
                    0x20, 15, 0x24, ...encU32(faultGlobalIdx),
                    0x41, 0x00, 0x20, 15, 0x6b, 0x0f,
                  0x0b,
                ]),
                ...emitFetchTlb(tlbWGlobalIdx, L.tlbWriteBaseImport, 11, 13),
                0x20, 13, 0x24, ...encU32(tlbValidGlobalIdx),
                0x20, 11, 0x24, ...encU32(tlbWGlobalIdx),
                ...emitProbeW(),
                0x41, ...encS32(-5), 0x0f,
              0x0b, /* end $pageOk */
              0x20, 6, 0x21, 5,
              0x41, 0x01, 0x21, 16,
              0x20, 6, 0x20, 7, 0x51, 0x0d, 0x01,
              0x20, 6, 0x42, ...encS64(pageSizeBig), 0x7c, 0x21, 6,
              0x0c, 0x00,
            0x0b, /* end $rowNext */
          0x0b, /* end $rowDone */
          0x20, 14, 0x41, 0x01, 0x6a, 0x22, 14,
          0x20, 3, 0x48,
          0x04, 0x40,
            ...emitStrideAdvanceChecked(4, 1, 6),
            0x0c, 0x01,
          0x0b,
        0x0b,
        0x41, 0x00, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 9, type: VAL_I64 }, { count: 4, type: VAL_I32 }], expr });
    };
    const emitPreflightRectRead = () => {
      /* Zero-extra-import 1-stream read-only 2D strided rectangle TLB preflight (page-dedup). */
      const name = "preflight_rect_read";
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(-1), 0x0b] });
        return;
      }
      const notPageMask = ~pageMask;
      const hitDepth = isMem64 ? 3 : 4;
      /* params: 0:src_va(i64) 1:src_stride(i64) 2:row_bytes(i32) 3:h(i32)
       * locals: 4:rowSrc 5:lastSrcP 6:curP 7:endP 8:vpn 9:entry 10:tag 11:tlbR 12:rowLenM1 (i64),
       *         13:valid 14:y 15:st 16:hasLastS (i32) */
      const emitProbeR = () => [
        0x20, 13,
        0x04, 0x40,
          0x20, 11, 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, 11, 0x20, 8, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 9,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, 16), 0x04, 0x40]),
            ...emitBackingAddrPrep(9), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 10,
            0x20, 8, 0x51,
            0x04, 0x40,
              0x0c, hitDepth,
            0x0b,
            ...(isMem64 ? [] : [0x0b]),
          0x0b,
        0x0b,
      ];
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        0x20, 2, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
        0x20, 3, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
        0x20, 2, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 3, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 2, 0xad, 0x42, 0x01, 0x7d, 0x21, 12,
        0x20, 0, 0x21, 4,
        0x41, 0x00, 0x21, 14,
        0x41, 0x00, 0x21, 16,
        ...emitFetchTlb(tlbRGlobalIdx, L.tlbReadBaseImport, 11, 13),
        0x03, 0x40, /* $yLoop */
          0x20, 4, 0x20, 12, 0x7c, 0x22, 7, 0x20, 4, 0x54,
          0x04, 0x40,
            ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
            0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
            0x41, ...encS32(-3), 0x0f,
          0x0b,
          0x20, 4, 0x42, ...encS64(notPageMask), 0x83, 0x21, 6,
          0x20, 7, 0x42, ...encS64(notPageMask), 0x83, 0x21, 7,
          0x02, 0x40, /* $rowDone */
            0x03, 0x40, /* $rowNext */
              0x02, 0x40, /* $pageOk */
                0x20, 16,
                0x04, 0x40,
                  0x20, 6, 0x20, 5, 0x51, 0x0d, 0x01,
                0x0b,
                0x20, 6, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 8,
                ...emitProbeR(),
                ...clearTlbBoundSeq(),
                0x20, 6, 0x10, ...encU32(resIdx.load_u8), 0x1a,
                0x10, ...encU32(resIdx.last_status), 0x22, 15,
                0x04, 0x40,
                  0x20, 15, 0x24, ...encU32(faultGlobalIdx),
                  0x41, 0x00, 0x20, 15, 0x6b, 0x0f,
                0x0b,
                ...emitFetchTlb(tlbRGlobalIdx, L.tlbReadBaseImport, 11, 13),
                0x20, 13, 0x24, ...encU32(tlbValidGlobalIdx),
                0x20, 11, 0x24, ...encU32(tlbRGlobalIdx),
              0x0b, /* end $pageOk */
              0x20, 6, 0x21, 5,
              0x41, 0x01, 0x21, 16,
              0x20, 6, 0x20, 7, 0x51, 0x0d, 0x01,
              0x20, 6, 0x42, ...encS64(pageSizeBig), 0x7c, 0x21, 6,
              0x0c, 0x00,
            0x0b, /* end $rowNext */
          0x0b, /* end $rowDone */
          0x20, 14, 0x41, 0x01, 0x6a, 0x22, 14,
          0x20, 3, 0x48,
          0x04, 0x40,
            ...emitStrideAdvanceChecked(4, 1, 6),
            0x0c, 0x01,
          0x0b,
        0x0b,
        0x41, 0x00, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 9, type: VAL_I64 }, { count: 4, type: VAL_I32 }], expr });
    };
    const emitPreflightRectRw3 = () => {
      /* Zero-extra-import 3-stream (dst, src1, src2) 2D strided rectangle TLB preflight (page-dedup).
       * Separate per-stream row_bytes support asymmetric masks/YUV/audio layouts cleanly. */
      const name = "preflight_rect_rw3";
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(-5), 0x0b] });
        return;
      }
      const notPageMask = ~pageMask;
      const hitDepth = isMem64 ? 3 : 4;
      /* params: 0:dst_va 1:dst_stride 2:src1_va 3:src1_stride 4:src2_va 5:src2_stride (i64)
       *         6:rb_dst 7:rb_s1 8:rb_s2 9:h (i32)
       * locals: 10:rowD 11:rowS1 12:rowS2 13:lastD 14:lastS1 15:lastS2 16:curP 17:endP 18:vpn 19:entry 20:tag
       *         21:tlbR 22:tlbW 23:lenDM1 24:lenS1M1 25:lenS2M1 (i64),
       *         26:valid 27:y 28:st 29:hasD 30:hasS1 31:hasS2 (i32) */
      const emitProbeTlb3 = (isWrite, tlbLoc) => [
        0x20, 26,
        0x04, 0x40,
          0x20, tlbLoc, 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, tlbLoc, 0x20, 18, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 19,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(19, 16), 0x04, 0x40]),
            ...emitBackingAddrPrep(19), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 20,
            0x20, 18, 0x51,
            0x04, 0x40,
              0x0c, hitDepth,
            0x0b,
            ...(isWrite ? [
              0x20, 20, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
              0x20, 20, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 18, 0x51,
              0x71,
              0x04, 0x40,
                ...(cnt ? bumpGlobal(cnt.codeSlowWrites) : []),
                0x41, ...encS32(-6), 0x0f,
              0x0b,
            ] : []),
            ...(isMem64 ? [] : [0x0b]),
          0x0b,
        0x0b,
      ];
      const emitRefreshBoth3 = () => [
        0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, 26,
        0x04, 0x40,
          0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x21, 21,
          0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x21, 22,
        0x0b,
      ];
      const emitCheckRow3 = (isWrite, rbParam, rowLoc, lenM1Loc, lastLoc, hasLoc) => {
        const tlbLoc = isWrite ? 22 : 21;
        const tlbGlob = isWrite ? tlbWGlobalIdx : tlbRGlobalIdx;
        return [
          0x20, rbParam,
          0x04, 0x40,
            0x20, rowLoc, 0x20, lenM1Loc, 0x7c, 0x22, 17, 0x20, rowLoc, 0x54,
            0x04, 0x40,
              ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
              0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
              0x41, ...encS32(-3), 0x0f,
            0x0b,
            0x20, rowLoc, 0x42, ...encS64(notPageMask), 0x83, 0x21, 16,
            0x20, 17, 0x42, ...encS64(notPageMask), 0x83, 0x21, 17,
            0x02, 0x40, /* $rowDone */
              0x03, 0x40, /* $rowNext */
                0x02, 0x40, /* $pageOk */
                  0x20, hasLoc,
                  0x04, 0x40,
                    0x20, 16, 0x20, lastLoc, 0x51, 0x0d, 0x01,
                  0x0b,
                  0x20, 16, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 18,
                  ...emitProbeTlb3(isWrite, tlbLoc),
                  ...clearTlbBoundSeq(),
                  ...(isWrite && useWriteProbe ? [
                    0x20, 16, 0x10, ...encU32(resIdx.check_write), 0x22, 28,
                    0x04, 0x40,
                      0x20, 28, 0x24, ...encU32(faultGlobalIdx),
                      0x41, 0x00, 0x20, 28, 0x6b, 0x0f,
                    0x0b,
                  ] : [
                    0x20, 16, 0x10, ...encU32(resIdx.load_u8), 0x1a,
                    0x10, ...encU32(resIdx.last_status), 0x22, 28,
                    0x04, 0x40,
                      0x20, 28, 0x24, ...encU32(faultGlobalIdx),
                      0x41, 0x00, 0x20, 28, 0x6b, 0x0f,
                    0x0b,
                  ]),
                  ...emitRefreshBoth3(),
                  0x20, 26, 0x24, ...encU32(tlbValidGlobalIdx),
                  0x20, tlbLoc, 0x24, ...encU32(tlbGlob),
                  ...(isWrite ? [
                    ...emitProbeTlb3(true, tlbLoc),
                    0x41, ...encS32(-5), 0x0f,
                  ] : []),
                0x0b, /* end $pageOk */
                0x20, 16, 0x21, lastLoc,
                0x41, 0x01, 0x21, hasLoc,
                0x20, 16, 0x20, 17, 0x51, 0x0d, 0x01,
                0x20, 16, 0x42, ...encS64(pageSizeBig), 0x7c, 0x21, 16,
                0x0c, 0x00,
              0x0b, /* end $rowNext */
            0x0b, /* end $rowDone */
          0x0b,
        ];
      };
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        0x20, 6, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
        0x20, 7, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
        0x20, 8, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
        0x20, 9, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
        0x20, 9, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 6, 0xad, 0x42, 0x01, 0x7d, 0x21, 23,
        0x20, 7, 0xad, 0x42, 0x01, 0x7d, 0x21, 24,
        0x20, 8, 0xad, 0x42, 0x01, 0x7d, 0x21, 25,
        0x20, 0, 0x21, 10,
        0x20, 2, 0x21, 11,
        0x20, 4, 0x21, 12,
        0x41, 0x00, 0x21, 27,
        0x41, 0x00, 0x21, 29,
        0x41, 0x00, 0x21, 30,
        0x41, 0x00, 0x21, 31,
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbRGlobalIdx), 0x21, 21,
          0x23, ...encU32(tlbWGlobalIdx), 0x21, 22,
          0x41, 0x01, 0x21, 26,
        0x05,
          ...emitRefreshBoth3(),
        0x0b,
        0x03, 0x40, /* $yLoop */
          ...emitCheckRow3(true,  6, 10, 23, 13, 29),
          ...emitCheckRow3(false, 7, 11, 24, 14, 30),
          ...emitCheckRow3(false, 8, 12, 25, 15, 31),
          0x20, 27, 0x41, 0x01, 0x6a, 0x22, 27,
          0x20, 9, 0x48,
          0x04, 0x40,
            0x20, 6, 0x04, 0x40, ...emitStrideAdvanceChecked(10, 1, 16), 0x0b,
            0x20, 7, 0x04, 0x40, ...emitStrideAdvanceChecked(11, 3, 16), 0x0b,
            0x20, 8, 0x04, 0x40, ...emitStrideAdvanceChecked(12, 5, 16), 0x0b,
            0x0c, 0x01,
          0x0b,
        0x0b,
        0x41, 0x00, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 16, type: VAL_I64 }, { count: 6, type: VAL_I32 }], expr });
    };
    const emitGuestVAAtomicOp = (name, kind, is64) => {
      /* Native fail-closed GuestVA atomics (exact 12 default imports, zero extra imports!):
       *   - Enforces strict natural alignment (4 B for u32, 8 B for u64; never splits pages).
       *   - Enforces exact unmasked code_flag=1<<63 (-6), COW_RO (-5), unmapped (-1).
       *   - Shared memory (up64_shared/up32_shared): REAL Wasm 0xfe atomic instructions.
       *   - Unshared UP memory (up64/up32): aligned single-CPU load/store/RMW (0xfe forbidden by V8). */
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) {
        inlineHelperDefIdxs.push(funcs.length);
        if (isShared) atomicHelperDefIdxs.push(funcs.length);
      }
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      const isWrite = kind !== "load";
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(isWrite ? -5 : -1), 0x0b] });
        return;
      }
      const nParams = sp.params.length;
      const valType = is64 ? VAL_I64 : VAL_I32;
      const alignPow = is64 ? 3 : 2;
      const sizeBytes = is64 ? 8 : 4;
      const alignMask = BigInt(sizeBytes - 1);
      const tlbGlob = isWrite ? tlbWGlobalIdx : tlbRGlobalIdx;
      const tlbImp = isWrite ? L.tlbWriteBaseImport : L.tlbReadBaseImport;

      /* Locals after params (0..nParams-1):
       *   vpn, entry, tag, backOff, tlbBase (5 i64)
       *   valid, st (2 i32)
       *   oldVal (1 valType: u32/u64) */
      const L_VPN = nParams;
      const L_ENT = nParams + 1;
      const L_TAG = nParams + 2;
      const L_OFF = nParams + 3;
      const L_TLB = nParams + 4;
      const L_VAL = nParams + 5;
      const L_ST  = nParams + 6;
      const L_OLD = nParams + 7;

      const emitExecAndReturn = () => {
        const memArgA = encMemArg(alignPow, backingMemIdx, 0n);
        const privStoreOld = (outPtrParam) => [
          ...emitPrivPtr(outPtrParam, 0),
          0x20, L_OLD,
          is64 ? 0x37 : 0x36, ...encMemArg(0, privateMemIdx, 0n),
        ];
        if (kind === "load") {
          return [
            ...emitBackingAddrPrep(L_OFF),
            ...(isShared ? [0xfe, is64 ? 0x11 : 0x10] : [is64 ? 0x29 : 0x28]), ...memArgA,
            0x21, L_OLD,
            ...privStoreOld(1),
            ...(cnt ? bumpGlobal(cnt.readHits) : []),
            0x41, 0x00, 0x0f,
          ];
        }
        if (kind === "store") {
          return [
            ...emitBackingAddrPrep(L_OFF),
            0x20, 1,
            ...(isShared ? [0xfe, is64 ? 0x18 : 0x17] : [is64 ? 0x37 : 0x36]), ...memArgA,
            ...(cnt ? bumpGlobal(cnt.writeHits) : []),
            0x41, 0x00, 0x0f,
          ];
        }
        const rmwSpec = {
          rmw_add:  { sh32: 0x1e, sh64: 0x1f, up32: 0x6a, up64: 0x7c },
          rmw_sub:  { sh32: 0x25, sh64: 0x26, up32: 0x6b, up64: 0x7d },
          rmw_and:  { sh32: 0x2c, sh64: 0x2d, up32: 0x71, up64: 0x83 },
          rmw_or:   { sh32: 0x33, sh64: 0x34, up32: 0x72, up64: 0x84 },
          rmw_xor:  { sh32: 0x3a, sh64: 0x3b, up32: 0x73, up64: 0x85 },
          rmw_xchg: { sh32: 0x41, sh64: 0x42, up32: null, up64: null },
        };
        if (Object.hasOwn(rmwSpec, kind)) {
          const r = rmwSpec[kind];
          const upOp = is64 ? r.up64 : r.up32;
          return [
            ...(isShared ? [
              ...emitBackingAddrPrep(L_OFF),
              0x20, 1,
              0xfe, is64 ? r.sh64 : r.sh32, ...memArgA,
              0x21, L_OLD,
            ] : [
              ...emitBackingAddrPrep(L_OFF),
              is64 ? 0x29 : 0x28, ...memArgA,
              0x21, L_OLD,
              ...emitBackingAddrPrep(L_OFF),
              ...(upOp !== null ? [0x20, L_OLD, 0x20, 1, upOp] : [0x20, 1]),
              is64 ? 0x37 : 0x36, ...memArgA,
            ]),
            ...privStoreOld(2),
            ...(cnt ? bumpGlobal(cnt.writeHits) : []),
            0x41, 0x00, 0x0f,
          ];
        }
        /* cmpxchg(va:0, expected:1, desired:2, out_old_ptr:3) */
        return [
          ...(isShared ? [
            ...emitBackingAddrPrep(L_OFF),
            0x20, 1,
            0x20, 2,
            0xfe, is64 ? 0x49 : 0x48, ...memArgA,
            0x21, L_OLD,
          ] : [
            ...emitBackingAddrPrep(L_OFF),
            is64 ? 0x29 : 0x28, ...memArgA,
            0x22, L_OLD,
            0x20, 1, is64 ? 0x51 : 0x46,
            0x04, 0x40,
              ...emitBackingAddrPrep(L_OFF),
              0x20, 2,
              is64 ? 0x37 : 0x36, ...memArgA,
            0x0b,
          ]),
          ...privStoreOld(3),
          ...(cnt ? bumpGlobal(cnt.writeHits) : []),
          0x41, 0x00, 0x0f,
        ];
      };

      const emitTryHit = () => [
        0x20, L_VAL,
        0x04, 0x40,
          0x20, L_TLB, 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, L_TLB, 0x20, L_VPN, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, L_ENT,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(L_ENT, 16), 0x04, 0x40]),
            ...emitBackingAddrPrep(L_ENT), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, L_TAG,
            0x20, L_VPN, 0x51,
            0x04, 0x40,
              ...emitBackingAddrPrep(L_ENT), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
              0x20, 0, 0x7c, 0x21, L_OFF,
              ...(isMem64 ? [] : [
                0x20, L_OFF,
                0x42, ...encS64(0xffffffffn - BigInt(sizeBytes - 1)),
                0x56, 0x04, 0x40, 0x41, ...encS32(-3), 0x0f, 0x0b,
              ]),
              ...emitExecAndReturn(),
            0x0b,
            ...(isWrite ? [
              0x20, L_TAG, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
              0x20, L_TAG, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, L_VPN, 0x51,
              0x71,
              0x04, 0x40,
                ...(cnt ? bumpGlobal(cnt.codeSlowWrites) : []),
                0x41, ...encS32(-6), 0x0f,
              0x0b,
            ] : []),
            ...(isMem64 ? [] : [0x0b]),
          0x0b,
        0x0b,
      ];

      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        /* Strict natural alignment check (never split across page boundaries!). */
        0x20, 0, 0x42, ...encS64(alignMask), 0x83, 0x42, 0x00, 0x52,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
        0x20, 0, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, L_VPN,
        ...emitFetchTlb(tlbGlob, tlbImp, L_TLB, L_VAL),
        ...emitTryHit(),
        /* Cold miss path (zero dummy writes!). */
        ...clearTlbBoundSeq(),
        ...(isWrite && useWriteProbe ? [
          0x20, 0, 0x10, ...encU32(resIdx.check_write), 0x22, L_ST,
          0x04, 0x40,
            0x20, L_ST, 0x24, ...encU32(faultGlobalIdx),
            0x41, 0x00, 0x20, L_ST, 0x6b, 0x0f,
          0x0b,
        ] : [
          0x20, 0, 0x10, ...encU32(resIdx.load_u8), 0x1a,
          0x10, ...encU32(resIdx.last_status), 0x22, L_ST,
          0x04, 0x40,
            0x20, L_ST, 0x24, ...encU32(faultGlobalIdx),
            0x41, 0x00, 0x20, L_ST, 0x6b, 0x0f,
          0x0b,
        ]),
        ...emitFetchTlb(tlbGlob, tlbImp, L_TLB, L_VAL),
        0x20, L_VAL, 0x24, ...encU32(tlbValidGlobalIdx),
        0x20, L_TLB, 0x24, ...encU32(tlbGlob),
        ...emitTryHit(),
        0x41, ...encS32(isWrite ? -5 : -1), 0x0b,
      ];
      extraBodies.push({
        locals: [{ count: 5, type: VAL_I64 }, { count: 2, type: VAL_I32 }, { count: 1, type: valType }],
        expr,
      });
    };
    const emitPSingleSpan = (isWrite, name) => {
      /* Opportunistic multi-page contiguous backing span (max 8 pages = 32 KiB).
       * Validates page 0 identically to page_slice_{read,write} (unmasked code_flag,
       * optional check_write, safepoint, UP32 bounds), then extends ONLY while each
       * next page is valid in TLB, unmasked non-code (for write), physically contiguous
       * in backing, and within UP32 bounds. Never faults on speculative lookahead! */
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x0b] });
        return;
      }
      const tlbGlob = isWrite ? tlbWGlobalIdx : tlbRGlobalIdx;
      const tlbImp = isWrite ? L.tlbWriteBaseImport : L.tlbReadBaseImport;
      /* params: 0:va(i64) 1:max_bytes(i32) 2:out_off_ptr(i32)
       * locals: 3:curVa 4:vpn 5:entry 6:tag/avail 7:totalN 8:backOff 9:tlbBase 10:maxB 11:addLen (i64),
       *         12:valid 13:pages (i32) */
      const extendLoop = [
        0x41, 0x01, 0x21, 13, /* pages = 1 */
        0x02, 0x40, /* $done */
          0x03, 0x40, /* $next */
            0x20, 13, 0x41, ...encS32(spanCapPages), 0x4f, 0x0d, 0x01, /* if pages >=u maxSpanPages break $done */
            0x20, 0x07, 0x20, 10, 0x5a, 0x0d, 0x01, /* if totalN >=u maxB break $done */
            0x20, 0x00, 0x20, 0x07, 0x7c, 0x22, 0x03, /* curVa = va + totalN */
            0x20, 0x00, 0x54, 0x0d, 0x01, /* if curVa <u va (wrap) break $done */
            0x42, ...encS64(pageSizeBig), 0x20, 0x03, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x06, /* avail */
            0x20, 10, 0x20, 0x07, 0x7d, 0x21, 11, /* rem = maxB - totalN */
            0x20, 0x06, 0x20, 11, 0x20, 0x06, 0x20, 11, 0x54, 0x1b, 0x21, 11, /* addLen = min_u(avail, rem) */
            0x20, 0x03, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x04, /* vpn */
            0x20, 0x09, 0x20, 0x04, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x05, /* entry */
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(5, 16), 0x45, 0x0d, 0x01]),
            ...emitBackingAddrPrep(5), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
            0x20, 0x04, 0x52, 0x0d, 0x01, /* exact unmasked tag != vpn -> stop! */
            ...emitBackingAddrPrep(5), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
            0x20, 0x03, 0x7c, /* nextBackOff */
            0x20, 0x08, 0x20, 0x07, 0x7c, /* backOff + totalN */
            0x52, 0x0d, 0x01, /* not physically contiguous -> stop! */
            ...(isMem64 ? [] : [
              0x20, 0x08,
              0x42, ...encS64(0xffffffffn), 0x20, 0x07, 0x20, 11, 0x7c, 0x42, 0x01, 0x7d, 0x7d,
              0x56, 0x0d, 0x01, /* exceeds wasm32 bounds -> stop! */
            ]),
            0x20, 0x07, 0x20, 11, 0x7c, 0x21, 0x07, /* totalN += addLen */
            0x20, 13, 0x41, 0x01, 0x6a, 0x21, 13, /* pages++ */
            0x0c, 0x00,
          0x0b,
        0x0b,
      ];
      const hitAndReturn = [
        ...extendLoop,
        ...emitPrivPtr(2, 0), 0x20, 0x08, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...(cnt ? bumpGlobal(isWrite ? cnt.writeHits : cnt.readHits) : []),
        ...psHitBump,
        0x20, 0x07, 0xa7, 0x0f,
      ];
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x01, 0x41, 0x00, 0x4c, 0x04, 0x40, ...psRet0, 0x0b,
        ...emitSafepointCheck(psSpRet0),
        ...emitFetchTlb(tlbGlob, tlbImp, 9, 12),
        0x20, 12, 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x09, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x01, 0xad, 0x21, 10, /* maxB = u64(max_bytes) */
        0x20, 0x00, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x03,
        0x42, ...encS64(pageSizeBig), 0x20, 0x03, 0x7d, 0x21, 0x06,
        0x20, 10, 0x20, 0x06, 0x20, 10, 0x20, 0x06, 0x54, 0x1b, 0x21, 0x07, /* totalN = first page span */
        0x20, 0x00, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x04,
        0x20, 0x09, 0x20, 0x04, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x05,
        ...(isMem64 ? [] : [...emitWasm32BoundsCheck(5, 16), 0x04, 0x40]),
        ...emitBackingAddrPrep(5), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 0x06,
        0x20, 0x04, 0x51,
        0x04, 0x40,
          ...emitBackingAddrPrep(5), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
          0x20, 0x00, 0x7c, 0x21, 0x08,
          ...(isMem64 ? [] : [
            0x20, 0x08,
            0x42, ...encS64(0xffffffffn), 0x20, 0x07, 0x42, 0x01, 0x7d, 0x7d,
            0x58, 0x04, 0x40,
          ]),
          ...hitAndReturn,
          ...(isMem64 ? [] : [0x0b]),
        0x0b,
        ...(isWrite && useWriteProbe ? [
          ...emitTryWarmWriteViaProbe(0, 4, 5, 6, 9, 12, -1),
          ...emitBackingAddrPrep(5), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
          0x20, 0x00, 0x7c, 0x21, 0x08,
          ...(isMem64 ? [] : [
            0x20, 0x08,
            0x42, ...encS64(0xffffffffn), 0x20, 0x07, 0x42, 0x01, 0x7d, 0x7d,
            0x58, 0x04, 0x40,
          ]),
          ...hitAndReturn,
          ...(isMem64 ? [] : [0x0b]),
        ] : (cnt ? (isWrite ? [
          0x20, 0x06, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
          0x20, 0x06, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 0x04, 0x51,
          0x71,
          0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
        ] : bumpGlobal(cnt.slowFills)) : [])),
        ...(isMem64 ? [] : [0x0b]),
        ...psMissBump, 0x41, 0x00, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 9, type: VAL_I64 }, { count: 2, type: VAL_I32 }], expr });
    };
    const emitPRwSpanImpl = (name, allowOverlap) => {
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x0b] });
        return;
      }
      /* params: 0:dst_va(i64) 1:src_va(i64) 2:max_bytes(i32) 3:out_offs_ptr(i32)
       * locals: 4:dOff 5:dSpan 6:sOff 7:sSpan 8:totalN 9:vpn 10:entry 11:tag 12:tlbR 13:tlbW 14:maxB 15:curD 16:curS 17:addLen (i64),
       *         18:valid 19:pages (i32) */
      const emitOverlapCheck = (lenLoc) => [
        0x20, 0x04, 0x20, 0x06, 0x5a,
        0x04, VAL_I64, 0x20, 0x04, 0x20, 0x06, 0x7d, 0x05, 0x20, 0x06, 0x20, 0x04, 0x7d, 0x0b,
        0x20, lenLoc, 0x54,
      ];
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x02, 0x41, 0x00, 0x4c, 0x04, 0x40, ...psRet0, 0x0b,
        ...emitSafepointCheck(psSpRet0),
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbRGlobalIdx), 0x21, 12,
          0x23, ...encU32(tlbWGlobalIdx), 0x21, 13,
          0x41, 0x01, 0x21, 18,
        0x05,
          0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, 18,
          0x04, 0x40,
            0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x21, 12,
            0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x21, 13,
          0x0b,
        0x0b,
        0x20, 18, 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 13, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 12, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x02, 0xad, 0x21, 14, /* maxB */
        /* 1. Translate first dst page (write + unmasked code_flag=1<<63). */
        0x42, ...encS64(pageSizeBig), 0x20, 0x00, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x05,
        0x20, 0x00, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 9,
        0x20, 13, 0x20, 9, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 10,
        ...(isMem64 ? [] : [...emitWasm32BoundsCheck(10, 16), 0x45, 0x04, 0x40, ...psRet0, 0x0b]),
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 11,
        0x20, 9, 0x52,
        0x04, 0x40,
          ...(useWriteProbe
            ? emitTryWarmWriteViaProbe(0, 9, 10, 11, 13, 18, 12)
            : [
              ...(cnt ? [
                0x20, 11, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
                0x20, 11, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 9, 0x51,
                0x71,
                0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
              ] : []),
              ...psRet0,
            ]),
        0x0b,
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, 0x00, 0x7c, 0x21, 0x04,
        /* 2. Translate first src page (read). */
        0x42, ...encS64(pageSizeBig), 0x20, 0x01, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x07,
        0x20, 0x01, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 9,
        0x20, 12, 0x20, 9, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 10,
        ...(isMem64 ? [] : [...emitWasm32BoundsCheck(10, 16), 0x45, 0x04, 0x40, ...psRet0, 0x0b]),
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
        0x20, 9, 0x52,
        0x04, 0x40, ...(cnt ? bumpGlobal(cnt.slowFills) : []), ...psRet0, 0x0b,
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, 0x01, 0x7c, 0x21, 0x06,
        /* 3. Clamp first chunk & verify non-overlap. */
        0x20, 0x05, 0x20, 0x07, 0x20, 0x05, 0x20, 0x07, 0x54, 0x1b, 0x21, 0x08,
        0x20, 14, 0x20, 0x08, 0x20, 14, 0x20, 0x08, 0x54, 0x1b, 0x21, 0x08,
        ...(isMem64 ? [] : [
          0x20, 0x04, 0x42, ...encS64(0xffffffffn), 0x20, 0x08, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x04, 0x40, ...psRet0, 0x0b,
          0x20, 0x06, 0x42, ...encS64(0xffffffffn), 0x20, 0x08, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x04, 0x40, ...psRet0, 0x0b,
        ]),
        ...(allowOverlap ? [] : [
          ...emitOverlapCheck(8),
          0x04, 0x40, ...(cnt ? bumpGlobal(cnt.slowFills) : []), ...psRet0, 0x0b,
        ]),
        /* 4. Opportunistically coalesce up to 7 additional contiguous non-overlapping pages (max 8 pages = 32 KiB). */
        0x41, 0x01, 0x21, 19, /* pages = 1 */
        0x02, 0x40, /* $done */
          0x03, 0x40, /* $next */
            0x20, 19, 0x41, ...encS32(spanCapPages), 0x4f, 0x0d, 0x01, /* pages >=u maxSpanPages */
            0x20, 0x08, 0x20, 14, 0x5a, 0x0d, 0x01, /* totalN >=u maxB */
            0x20, 0x00, 0x20, 0x08, 0x7c, 0x22, 15, /* curD */
            0x20, 0x00, 0x54, 0x0d, 0x01,
            0x20, 0x01, 0x20, 0x08, 0x7c, 0x22, 16, /* curS */
            0x20, 0x01, 0x54, 0x0d, 0x01,
            0x42, ...encS64(pageSizeBig), 0x20, 15, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x05, /* dAvail */
            0x42, ...encS64(pageSizeBig), 0x20, 16, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x07, /* sAvail */
            0x20, 0x05, 0x20, 0x07, 0x20, 0x05, 0x20, 0x07, 0x54, 0x1b, 0x21, 17, /* min(dAvail, sAvail) */
            0x20, 14, 0x20, 0x08, 0x7d, 0x21, 0x05, /* rem */
            0x20, 17, 0x20, 0x05, 0x20, 17, 0x20, 0x05, 0x54, 0x1b, 0x21, 17, /* addLen */
            /* Check full coalesced span non-overlap BEFORE extending (skipped ONLY for
             * page_slice_copy_overlap_span, where caller uses memmove-safe memory.copy!). */
            0x20, 0x08, 0x20, 17, 0x7c, 0x21, 0x05, /* candLen = totalN + addLen */
            ...(allowOverlap ? [] : [...emitOverlapCheck(5), 0x0d, 0x01]),
            /* Check UP32 bounds for full candLen */
            ...(isMem64 ? [] : [
              0x20, 0x04, 0x42, ...encS64(0xffffffffn), 0x20, 0x05, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x0d, 0x01,
              0x20, 0x06, 0x42, ...encS64(0xffffffffn), 0x20, 0x05, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x0d, 0x01,
            ]),
            /* Check dst page valid (unmasked code_flag == 0!) & physically contiguous */
            0x20, 15, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 9,
            0x20, 13, 0x20, 9, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 10,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(10, 16), 0x45, 0x0d, 0x01]),
            ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
            0x20, 9, 0x52, 0x0d, 0x01,
            ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
            0x20, 15, 0x7c,
            0x20, 0x04, 0x20, 0x08, 0x7c,
            0x52, 0x0d, 0x01,
            /* Check src page valid & physically contiguous */
            0x20, 16, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 9,
            0x20, 12, 0x20, 9, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 10,
            ...(isMem64 ? [] : [...emitWasm32BoundsCheck(10, 16), 0x45, 0x0d, 0x01]),
            ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
            0x20, 9, 0x52, 0x0d, 0x01,
            ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
            0x20, 16, 0x7c,
            0x20, 0x06, 0x20, 0x08, 0x7c,
            0x52, 0x0d, 0x01,
            /* Commit extended length */
            0x20, 0x05, 0x21, 0x08, /* totalN = candLen */
            0x20, 19, 0x41, 0x01, 0x6a, 0x21, 19, /* pages++ */
            0x0c, 0x00,
          0x0b,
        0x0b,
        /* 5. Write [dOff, sOff] and return totalN. */
        ...emitPrivPtr(3, 0), 0x20, 0x04, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...emitPrivPtr(3, 8), 0x20, 0x06, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...(cnt ? [...bumpGlobal(cnt.writeHits), ...bumpGlobal(cnt.readHits)] : []),
        ...psHitBump,
        0x20, 0x08, 0xa7, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 14, type: VAL_I64 }, { count: 2, type: VAL_I32 }], expr });
    };
    const emitPRead2Span = () => {
      /* Opportunistic multi-page contiguous 2-stream read span (max 8 pages = 32 KiB).
       * Read-only streams are safe to alias on the same physical page (no overlap check). */
      const name = "page_slice_read2_span";
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x0b] });
        return;
      }
      /* params: 0:src0_va(i64) 1:src1_va(i64) 2:max_bytes(i32) 3:out_offs_ptr(i32)
       * locals: 4:s0Off 5:s0Span 6:s1Off 7:s1Span 8:totalN 9:vpn 10:entry 11:tlbR 12:maxB 13:cur0 14:cur1 15:addLen 16:candLen (i64),
       *         17:valid 18:pages (i32) */
      const emitRead = (vaLoc, offLoc, spanLoc) => [
        0x42, ...encS64(pageSizeBig), 0x20, vaLoc, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, spanLoc,
        0x20, vaLoc, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 9,
        0x20, 11, 0x20, 9, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 10,
        ...(isMem64 ? [] : [
          ...emitWasm32BoundsCheck(10, 16), 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        ]),
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
        0x20, 9, 0x52,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.slowFills) : []),
          ...psRet0,
        0x0b,
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, vaLoc, 0x7c, 0x21, offLoc,
      ];
      const emitCheckNext = (curLoc, baseOffLoc) => [
        0x20, curLoc, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 9,
        0x20, 11, 0x20, 9, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 10,
        ...(isMem64 ? [] : [...emitWasm32BoundsCheck(10, 16), 0x45, 0x0d, 0x01]),
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
        0x20, 9, 0x52, 0x0d, 0x01,
        ...emitBackingAddrPrep(10), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, curLoc, 0x7c,
        0x20, baseOffLoc, 0x20, 0x08, 0x7c,
        0x52, 0x0d, 0x01,
      ];
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x02, 0x41, 0x00, 0x4c, 0x04, 0x40, ...psRet0, 0x0b,
        ...emitSafepointCheck(psSpRet0),
        ...emitFetchTlb(tlbRGlobalIdx, L.tlbReadBaseImport, 11, 17),
        0x20, 17, 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 11, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x02, 0xad, 0x21, 12, /* maxB */
        ...emitRead(0, 4, 5),
        ...emitRead(1, 6, 7),
        0x20, 0x05, 0x20, 0x07, 0x20, 0x05, 0x20, 0x07, 0x54, 0x1b, 0x21, 0x08,
        0x20, 12, 0x20, 0x08, 0x20, 12, 0x20, 0x08, 0x54, 0x1b, 0x21, 0x08,
        ...(isMem64 ? [] : [
          0x20, 0x04, 0x42, ...encS64(0xffffffffn), 0x20, 0x08, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x04, 0x40, ...psRet0, 0x0b,
          0x20, 0x06, 0x42, ...encS64(0xffffffffn), 0x20, 0x08, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x04, 0x40, ...psRet0, 0x0b,
        ]),
        0x41, 0x01, 0x21, 18, /* pages = 1 */
        0x02, 0x40, /* $done */
          0x03, 0x40, /* $next */
            0x20, 18, 0x41, ...encS32(spanCapPages), 0x4f, 0x0d, 0x01, /* pages >=u maxSpanPages */
            0x20, 0x08, 0x20, 12, 0x5a, 0x0d, 0x01, /* totalN >=u maxB */
            0x20, 0x00, 0x20, 0x08, 0x7c, 0x22, 13, 0x20, 0x00, 0x54, 0x0d, 0x01, /* cur0 */
            0x20, 0x01, 0x20, 0x08, 0x7c, 0x22, 14, 0x20, 0x01, 0x54, 0x0d, 0x01, /* cur1 */
            0x42, ...encS64(pageSizeBig), 0x20, 13, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x05,
            0x42, ...encS64(pageSizeBig), 0x20, 14, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x07,
            0x20, 0x05, 0x20, 0x07, 0x20, 0x05, 0x20, 0x07, 0x54, 0x1b, 0x21, 15, /* min(s0Span, s1Span) */
            0x20, 12, 0x20, 0x08, 0x7d, 0x21, 0x05, /* rem */
            0x20, 15, 0x20, 0x05, 0x20, 15, 0x20, 0x05, 0x54, 0x1b, 0x21, 15, /* addLen */
            0x20, 0x08, 0x20, 15, 0x7c, 0x21, 16, /* candLen */
            ...(isMem64 ? [] : [
              0x20, 0x04, 0x42, ...encS64(0xffffffffn), 0x20, 16, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x0d, 0x01,
              0x20, 0x06, 0x42, ...encS64(0xffffffffn), 0x20, 16, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x0d, 0x01,
            ]),
            ...emitCheckNext(13, 4),
            ...emitCheckNext(14, 6),
            0x20, 16, 0x21, 0x08,
            0x20, 18, 0x41, 0x01, 0x6a, 0x21, 18,
            0x0c, 0x00,
          0x0b,
        0x0b,
        ...emitPrivPtr(3, 0), 0x20, 0x04, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...emitPrivPtr(3, 8), 0x20, 0x06, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...(cnt ? [...bumpGlobal(cnt.readHits), ...bumpGlobal(cnt.readHits)] : []),
        ...psHitBump,
        0x20, 0x08, 0xa7, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 13, type: VAL_I64 }, { count: 2, type: VAL_I32 }], expr });
    };
    const emitPRw3Span = () => {
      /* Opportunistic multi-page contiguous 3-stream (dst, src1, src2) slice (max 8 pages = 32 KiB).
       * Allows read-read aliasing (src1 vs src2); strictly rejects dst vs src1 and dst vs src2
       * across the ENTIRE coalesced span. Unmasked code_flag=1<<63 enforced on every dst page. */
      const name = "page_slice_rw3_span";
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x0b] });
        return;
      }
      /* params: 0:dst_va(i64) 1:src1_va(i64) 2:src2_va(i64) 3:max_bytes(i32) 4:out_offs_ptr(i32)
       * locals: 5:dOff 6:dSpan/candLen/rem 7:s1Off 8:s1Span 9:s2Off 10:s2Span 11:totalN 12:vpn 13:entry 14:tag
       *         15:tlbR 16:tlbW 17:maxB 18:curD 19:curS1 20:curS2 21:addLen (i64),
       *         22:valid 23:pages (i32) */
      const emitOverlapCond = (dstLoc, srcLoc, lenLoc) => [
        0x20, dstLoc, 0x20, srcLoc, 0x5a,
        0x04, VAL_I64, 0x20, dstLoc, 0x20, srcLoc, 0x7d, 0x05, 0x20, srcLoc, 0x20, dstLoc, 0x7d, 0x0b,
        0x20, lenLoc, 0x54,
      ];
      const emitReadStream0 = (vaLoc, offLoc, spanLoc) => [
        0x42, ...encS64(pageSizeBig), 0x20, vaLoc, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, spanLoc,
        0x20, vaLoc, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 12,
        0x20, 15, 0x20, 12, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 13,
        ...(isMem64 ? [] : [...emitWasm32BoundsCheck(13, 16), 0x45, 0x04, 0x40, ...psRet0, 0x0b]),
        ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
        0x20, 12, 0x52,
        0x04, 0x40, ...(cnt ? bumpGlobal(cnt.slowFills) : []), ...psRet0, 0x0b,
        ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, vaLoc, 0x7c, 0x21, offLoc,
      ];
      const emitCheckNext = (curLoc, tlbLoc, baseOffLoc) => [
        0x20, curLoc, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 12,
        0x20, tlbLoc, 0x20, 12, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 13,
        ...(isMem64 ? [] : [...emitWasm32BoundsCheck(13, 16), 0x45, 0x0d, 0x01]),
        ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)),
        0x20, 12, 0x52, 0x0d, 0x01,
        ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, curLoc, 0x7c,
        0x20, baseOffLoc, 0x20, 11, 0x7c,
        0x52, 0x0d, 0x01,
      ];
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x03, 0x41, 0x00, 0x4c, 0x04, 0x40, ...psRet0, 0x0b,
        ...emitSafepointCheck(psSpRet0),
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbRGlobalIdx), 0x21, 15,
          0x23, ...encU32(tlbWGlobalIdx), 0x21, 16,
          0x41, 0x01, 0x21, 22,
        0x05,
          0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, 22,
          0x04, 0x40,
            0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x21, 15,
            0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x21, 16,
          0x0b,
        0x0b,
        0x20, 22, 0x45, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 16, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 15, 0x50, 0x04, 0x40, ...psRet0, 0x0b,
        0x20, 0x03, 0xad, 0x21, 17, /* maxB */
        /* 1. Translate first dst page (write + unmasked code_flag=1<<63). */
        0x42, ...encS64(pageSizeBig), 0x20, 0x00, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x06,
        0x20, 0x00, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 12,
        0x20, 16, 0x20, 12, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 13,
        ...(isMem64 ? [] : [...emitWasm32BoundsCheck(13, 16), 0x45, 0x04, 0x40, ...psRet0, 0x0b]),
        ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 14,
        0x20, 12, 0x52,
        0x04, 0x40,
          ...(useWriteProbe
            ? emitTryWarmWriteViaProbe(0, 12, 13, 14, 16, 22, 15)
            : [
              ...(cnt ? [
                0x20, 14, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
                0x20, 14, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 12, 0x51,
                0x71,
                0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
              ] : []),
              ...psRet0,
            ]),
        0x0b,
        ...emitBackingAddrPrep(13), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, 0x00, 0x7c, 0x21, 0x05,
        /* 2. Translate first src1 and src2 pages (read). */
        ...emitReadStream0(1, 7, 8),
        ...emitReadStream0(2, 9, 10),
        /* 3. Clamp page 0 & reject dst vs src1 / dst vs src2 overlap. */
        0x20, 0x06, 0x20, 0x08, 0x20, 0x06, 0x20, 0x08, 0x54, 0x1b, 0x21, 11,
        0x20, 11, 0x20, 10, 0x20, 11, 0x20, 10, 0x54, 0x1b, 0x21, 11,
        0x20, 11, 0x20, 17, 0x20, 11, 0x20, 17, 0x54, 0x1b, 0x21, 11,
        ...(isMem64 ? [] : [
          0x20, 0x05, 0x42, ...encS64(0xffffffffn), 0x20, 11, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x04, 0x40, ...psRet0, 0x0b,
          0x20, 0x07, 0x42, ...encS64(0xffffffffn), 0x20, 11, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x04, 0x40, ...psRet0, 0x0b,
          0x20, 0x09, 0x42, ...encS64(0xffffffffn), 0x20, 11, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x04, 0x40, ...psRet0, 0x0b,
        ]),
        ...emitOverlapCond(5, 7, 11), 0x04, 0x40, ...(cnt ? bumpGlobal(cnt.slowFills) : []), ...psRet0, 0x0b,
        ...emitOverlapCond(5, 9, 11), 0x04, 0x40, ...(cnt ? bumpGlobal(cnt.slowFills) : []), ...psRet0, 0x0b,
        /* 4. Extend up to 8 pages (32 KiB) while contiguous & dst non-overlapping with src1/src2. */
        0x41, 0x01, 0x21, 23, /* pages = 1 */
        0x02, 0x40, /* $done */
          0x03, 0x40, /* $next */
            0x20, 23, 0x41, ...encS32(spanCapPages), 0x4f, 0x0d, 0x01, /* pages >=u maxSpanPages */
            0x20, 11, 0x20, 17, 0x5a, 0x0d, 0x01, /* totalN >=u maxB */
            0x20, 0x00, 0x20, 11, 0x7c, 0x22, 18, 0x20, 0x00, 0x54, 0x0d, 0x01, /* curD */
            0x20, 0x01, 0x20, 11, 0x7c, 0x22, 19, 0x20, 0x01, 0x54, 0x0d, 0x01, /* curS1 */
            0x20, 0x02, 0x20, 11, 0x7c, 0x22, 20, 0x20, 0x02, 0x54, 0x0d, 0x01, /* curS2 */
            0x42, ...encS64(pageSizeBig), 0x20, 18, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x06,
            0x42, ...encS64(pageSizeBig), 0x20, 19, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 0x08,
            0x42, ...encS64(pageSizeBig), 0x20, 20, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 10,
            0x20, 0x06, 0x20, 0x08, 0x20, 0x06, 0x20, 0x08, 0x54, 0x1b, 0x21, 21,
            0x20, 21, 0x20, 10, 0x20, 21, 0x20, 10, 0x54, 0x1b, 0x21, 21,
            0x20, 17, 0x20, 11, 0x7d, 0x21, 0x06, /* rem */
            0x20, 21, 0x20, 0x06, 0x20, 21, 0x20, 0x06, 0x54, 0x1b, 0x21, 21, /* addLen */
            0x20, 11, 0x20, 21, 0x7c, 0x21, 0x06, /* candLen = totalN + addLen */
            /* Reject full coalesced span overlap BEFORE extending! */
            ...emitOverlapCond(5, 7, 6), 0x0d, 0x01,
            ...emitOverlapCond(5, 9, 6), 0x0d, 0x01,
            ...(isMem64 ? [] : [
              0x20, 0x05, 0x42, ...encS64(0xffffffffn), 0x20, 0x06, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x0d, 0x01,
              0x20, 0x07, 0x42, ...encS64(0xffffffffn), 0x20, 0x06, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x0d, 0x01,
              0x20, 0x09, 0x42, ...encS64(0xffffffffn), 0x20, 0x06, 0x42, 0x01, 0x7d, 0x7d, 0x56, 0x0d, 0x01,
            ]),
            ...emitCheckNext(18, 16, 5), /* dst (unmasked code_flag == 0!) */
            ...emitCheckNext(19, 15, 7), /* src1 */
            ...emitCheckNext(20, 15, 9), /* src2 */
            0x20, 0x06, 0x21, 11, /* totalN = candLen */
            0x20, 23, 0x41, 0x01, 0x6a, 0x21, 23, /* pages++ */
            0x0c, 0x00,
          0x0b,
        0x0b,
        /* 5. Write [dOff, s1Off, s2Off] and return totalN. */
        ...emitPrivPtr(4, 0), 0x20, 0x05, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...emitPrivPtr(4, 8), 0x20, 0x07, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...emitPrivPtr(4, 16), 0x20, 0x09, 0x37, ...encMemArg(0, privateMemIdx, 0n),
        ...(cnt ? [...bumpGlobal(cnt.writeHits), ...bumpGlobal(cnt.readHits), ...bumpGlobal(cnt.readHits)] : []),
        ...psHitBump,
        0x20, 11, 0xa7, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 17, type: VAL_I64 }, { count: 2, type: VAL_I32 }], expr });
    };
    const emitPreflightSpanDisjoint = () => {
      /* Zero-extra-import generic span authorization + exact physical backing-offset
       * disjointness validator.
       * flags: bit 0 = a_is_write, bit 1 = b_is_write.
       *   - flags == 0 (RR): validates both spans for read; aliasing IS allowed.
       *   - flags != 0 (RW/WR/WW): validates both spans (unmasked code_flag=1<<63 on writes)
       *     and rejects ANY physical backing-offset overlap (incl. cross-VA PFN alias) with
       *     -7 (KWFEX_GVA_ST_OVERLAP) WITHOUT latching faultGlobalIdx. */
      const name = "preflight_span_disjoint";
      if (psCIdx[name] !== undefined) return;
      if (psCIdx.preflight_read_span === undefined) emitPreflightSpan(false, "preflight_read_span");
      if (psCIdx.preflight_write_span === undefined) emitPreflightSpan(true, "preflight_write_span");
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(-5), 0x0b] });
        return;
      }
      /* params: 0:a_va 1:a_len 2:b_va 3:b_len (i64), 4:flags (i32)
       * i64 locals (5..26, 22): 5:aEnd 6:bEnd 7:curA 8:curB 9:availA 10:availB 11:chunkA 12:chunkB
       *                         13:remM1 14:aOff 15:bOff 16:vpn 17:entry 18:tag 19:tlbR 20:tlbW
       *                         21:aOffEnd 22:bOffEnd 23:aMinOff 24:aMaxOff 25:bMinOff 26:bMaxOff
       * i32 locals (27..30, 4): 27:rc 28:valid 29:lastA 30:lastB */
      const emitValidateCall = (vaLoc, lenLoc, isWriteBit) => [
        0x20, 4, 0x41, isWriteBit, 0x71,
        0x04, VAL_I32,
          0x20, vaLoc, 0x20, lenLoc, 0x10, ...encU32(psCIdx.preflight_write_span),
        0x05,
          0x20, vaLoc, 0x20, lenLoc, 0x10, ...encU32(psCIdx.preflight_read_span),
        0x0b,
        0x22, 27,
        0x04, 0x40, 0x20, 27, 0x0f, 0x0b,
      ];
      const emitResolvePhys = (curLoc, isWriteBit, outOffLoc) => [
        0x20, curLoc, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 16, /* vpn */
        /* tlbBase = (flags & isWriteBit) ? tlbW : tlbR */
        0x20, 4, 0x41, isWriteBit, 0x71,
        0x04, VAL_I64, 0x20, 20, 0x05, 0x20, 19, 0x0b,
        0x20, 16, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 17, /* entry */
        ...(isMem64 ? [] : [
          ...emitWasm32BoundsCheck(17, 16), 0x45,
          0x04, 0x40,
            0x20, 4, 0x41, isWriteBit, 0x71,
            0x04, 0x40, 0x41, ...encS32(-5), 0x0f, 0x05, 0x41, ...encS32(-1), 0x0f, 0x0b,
          0x0b,
        ]),
        ...emitBackingAddrPrep(17), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 18,
        0x20, 16, 0x52,
        0x04, 0x40,
          0x20, 4, 0x41, isWriteBit, 0x71,
          0x04, 0x40,
            0x20, 18, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
            0x20, 18, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 16, 0x51,
            0x71,
            0x04, 0x40,
              ...(cnt ? bumpGlobal(cnt.codeSlowWrites) : []),
              0x41, ...encS32(-6), 0x0f,
            0x0b,
            0x41, ...encS32(-5), 0x0f,
          0x05,
            0x41, ...encS32(-1), 0x0f,
          0x0b,
        0x0b,
        ...emitBackingAddrPrep(17), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
        0x20, curLoc, 0x7c, 0x21, outOffLoc,
      ];
      const emitCheckOffEnd = (offLoc, chunkLoc, endLoc) => [
        0x20, offLoc, 0x20, chunkLoc, 0x42, 0x01, 0x7d, 0x7c, 0x22, endLoc,
        0x20, offLoc, 0x54,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
        ...(isMem64 ? [] : [
          0x20, endLoc, 0x42, ...encS64(0xffffffffn), 0x56,
          0x04, 0x40,
            ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
            0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
            0x41, ...encS32(-3), 0x0f,
          0x0b,
        ]),
      ];
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        /* 1. Validate span A and span B against live kwemu TLB (overflow, unmapped, prot, COW, code_flag). */
        ...emitValidateCall(0, 1, 1),
        ...emitValidateCall(2, 3, 2),
        /* 2. Empty or RR-aliasing (flags & 3 == 0): both validated, aliasing allowed -> return 0. */
        0x20, 1, 0x50, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 3, 0x50, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 4, 0x41, 0x03, 0x71, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        /* 3. Compute inclusive VA ends (already overflow-checked in Step 1). */
        0x20, 0, 0x20, 1, 0x42, 0x01, 0x7d, 0x7c, 0x21, 5, /* aEnd */
        0x20, 2, 0x20, 3, 0x42, 0x01, 0x7d, 0x7c, 0x21, 6, /* bEnd */
        /* 4. Fetch live TLB bases (works whether or not kwfex_inline_bind_tlb is active). */
        ...emitFetchTlb(tlbRGlobalIdx, L.tlbReadBaseImport, 19, 28),
        0x20, 28, 0x45, 0x04, 0x40, 0x41, ...encS32(-5), 0x0f, 0x0b,
        ...emitFetchTlb(tlbWGlobalIdx, L.tlbWriteBaseImport, 20, 28),
        0x20, 28, 0x45, 0x04, 0x40, 0x41, ...encS32(-5), 0x0f, 0x0b,
        0x20, 19, 0x50, 0x04, 0x40, 0x41, ...encS32(-5), 0x0f, 0x0b,
        0x20, 20, 0x50, 0x04, 0x40, 0x41, ...encS32(-5), 0x0f, 0x0b,
        /* 5a. O(P_A + P_B) physical backing-offset bounding boxes [aMinOff, aMaxOff] & [bMinOff, bMaxOff]. */
        0x42, ...encS64(-1n), 0x21, 23, /* aMinOff = UINT64_MAX */
        0x42, 0x00, 0x21, 24,           /* aMaxOff = 0 */
        0x20, 0, 0x21, 7, /* curA = a_va */
        0x02, 0x40, /* $aBoxDone */
          0x03, 0x40, /* $aBoxNext */
            0x42, ...encS64(pageSizeBig), 0x20, 7, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 9,
            0x20, 5, 0x20, 7, 0x7d, 0x22, 13,
            0x20, 9, 0x54, 0x22, 29,
            0x04, VAL_I64, 0x20, 13, 0x42, 0x01, 0x7c, 0x05, 0x20, 9, 0x0b,
            0x21, 11,
            ...emitResolvePhys(7, 1, 14),
            ...emitCheckOffEnd(14, 11, 21),
            0x20, 14, 0x20, 23, 0x54, 0x04, 0x40, 0x20, 14, 0x21, 23, 0x0b, /* if aOff <u aMinOff */
            0x20, 21, 0x20, 24, 0x56, 0x04, 0x40, 0x20, 21, 0x21, 24, 0x0b, /* if aOffEnd >u aMaxOff */
            0x20, 29, 0x0d, 0x01,
            0x20, 7, 0x20, 11, 0x7c, 0x21, 7,
            0x0c, 0x00,
          0x0b,
        0x0b,
        0x42, ...encS64(-1n), 0x21, 25, /* bMinOff = UINT64_MAX */
        0x42, 0x00, 0x21, 26,           /* bMaxOff = 0 */
        0x20, 2, 0x21, 8, /* curB = b_va */
        0x02, 0x40, /* $bBoxDone */
          0x03, 0x40, /* $bBoxNext */
            0x42, ...encS64(pageSizeBig), 0x20, 8, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 10,
            0x20, 6, 0x20, 8, 0x7d, 0x22, 13,
            0x20, 10, 0x54, 0x22, 30,
            0x04, VAL_I64, 0x20, 13, 0x42, 0x01, 0x7c, 0x05, 0x20, 10, 0x0b,
            0x21, 12,
            ...emitResolvePhys(8, 2, 15),
            ...emitCheckOffEnd(15, 12, 22),
            0x20, 15, 0x20, 25, 0x54, 0x04, 0x40, 0x20, 15, 0x21, 25, 0x0b, /* if bOff <u bMinOff */
            0x20, 22, 0x20, 26, 0x56, 0x04, 0x40, 0x20, 22, 0x21, 26, 0x0b, /* if bOffEnd >u bMaxOff */
            0x20, 30, 0x0d, 0x01,
            0x20, 8, 0x20, 12, 0x7c, 0x21, 8,
            0x0c, 0x00,
          0x0b,
        0x0b,
        /* O(1) bounding-box fast-accept: guaranteed physically disjoint across all pages! */
        0x20, 24, 0x20, 25, 0x54, /* aMaxOff <u bMinOff */
        0x20, 26, 0x20, 23, 0x54, /* bMaxOff <u aMinOff */
        0x72,
        0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        /* 5b. Bounding boxes intersect (interleaved frag PFNs or shared-PFN alias):
         *     exact overflow-free inclusive interval check across EVERY chunk pair. */
        0x20, 0, 0x21, 7, /* curA = a_va */
        0x02, 0x40, /* $aDone */
          0x03, 0x40, /* $aNext */
            0x42, ...encS64(pageSizeBig), 0x20, 7, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 9, /* availA */
            0x20, 5, 0x20, 7, 0x7d, 0x22, 13, /* remM1 = aEnd - curA */
            0x20, 9, 0x54, 0x22, 29, /* lastA = (remM1 <u availA) */
            0x04, VAL_I64, 0x20, 13, 0x42, 0x01, 0x7c, 0x05, 0x20, 9, 0x0b,
            0x21, 11, /* chunkA */
            ...emitResolvePhys(7, 1, 14),
            ...emitCheckOffEnd(14, 11, 21),
            /* Skip inner B loop when this chunk of A lies strictly outside B's bounding box. */
            0x20, 21, 0x20, 25, 0x54, /* aOffEnd <u bMinOff */
            0x20, 14, 0x20, 26, 0x56, /* aOff >u bMaxOff */
            0x72, 0x45,
            0x04, 0x40,
              0x20, 2, 0x21, 8, /* curB = b_va */
              0x02, 0x40, /* $bDone */
                0x03, 0x40, /* $bNext */
                  0x42, ...encS64(pageSizeBig), 0x20, 8, 0x42, ...encS64(pageMask), 0x83, 0x7d, 0x21, 10, /* availB */
                  0x20, 6, 0x20, 8, 0x7d, 0x22, 13, /* remM1 = bEnd - curB */
                  0x20, 10, 0x54, 0x22, 30, /* lastB = (remM1 <u availB) */
                  0x04, VAL_I64, 0x20, 13, 0x42, 0x01, 0x7c, 0x05, 0x20, 10, 0x0b,
                  0x21, 12, /* chunkB */
                  ...emitResolvePhys(8, 2, 15),
                  ...emitCheckOffEnd(15, 12, 22),
                  /* Inclusive overlap: aOff <=u bOffEnd && bOff <=u aOffEnd -> -7 (no fault latch!) */
                  0x20, 14, 0x20, 22, 0x58,
                  0x20, 15, 0x20, 21, 0x58,
                  0x71,
                  0x04, 0x40,
                    0x41, ...encS32(-7), 0x0f,
                  0x0b,
                  0x20, 30, 0x0d, 0x01, /* if lastB break $bDone */
                  0x20, 8, 0x20, 12, 0x7c, 0x21, 8, /* curB += chunkB */
                  0x0c, 0x00,
                0x0b, /* end $bNext */
              0x0b, /* end $bDone */
            0x0b, /* end if intersects B bbox */
            0x20, 29, 0x0d, 0x01, /* if lastA break $aDone */
            0x20, 7, 0x20, 11, 0x7c, 0x21, 7, /* curA += chunkA */
            0x0c, 0x00,
          0x0b, /* end $aNext */
        0x0b, /* end $aDone */
        0x41, 0x00, 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 22, type: VAL_I64 }, { count: 4, type: VAL_I32 }], expr });
    };
    const emitPreflightRectCoalesceRw = () => {
      /* Generic validated 2D row-coalescing & strict disjointness validator.
       * Safe to coalesce into one contiguous span ONLY when:
       *   row_bytes > 0 && h > 0 && dst_stride == row_bytes && src_stride == row_bytes &&
       *   zero u64 overflow && all pages authorized (unmasked code_flag on dst) &&
       *   exact physical backing-offset disjointness across all (d_page, s_page) pairs.
       * Rejects non-packed/negative/padded stride with -4 (NOT_PACKED) and overlap with -7
       * (OVERLAP) without latching faultGlobalIdx. */
      const name = "preflight_rect_coalesce_rw";
      if (psCIdx[name] !== undefined) return;
      if (psCIdx.preflight_span_disjoint === undefined) emitPreflightSpanDisjoint();
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(-5), 0x0b] });
        return;
      }
      /* params: 0:dst_va(i64) 1:dst_stride(i64) 2:src_va(i64) 3:src_stride(i64) 4:row_bytes(i32) 5:h(i32)
       * locals: 6:total (i64) */
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        0x20, 4, 0x41, 0x00, 0x48, 0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
        0x20, 5, 0x41, 0x00, 0x48, 0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
        0x20, 4, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 5, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        /* Strict packed positive-stride requirement: dst_stride == row_bytes && src_stride == row_bytes. */
        0x20, 1, 0x20, 4, 0xac, 0x52, 0x04, 0x40, 0x41, ...encS32(-4), 0x0f, 0x0b,
        0x20, 3, 0x20, 4, 0xac, 0x52, 0x04, 0x40, 0x41, ...encS32(-4), 0x0f, 0x0b,
        /* total = u64(row_bytes) * u64(h) (guaranteed <= (2^31-1)^2 < 2^62). */
        0x20, 4, 0xad, 0x20, 5, 0xad, 0x7e, 0x21, 6,
        /* Delegate authorization + physical disjointness check to preflight_span_disjoint (RW: flags=1). */
        0x20, 0, 0x20, 6, 0x20, 2, 0x20, 6, 0x41, 0x01,
        0x10, ...encU32(psCIdx.preflight_span_disjoint),
        0x0b,
      ];
      extraBodies.push({ locals: [{ count: 1, type: VAL_I64 }], expr });
    };
    const emitPreflightSpanDisjointRw3 = () => {
      /* Zero-extra-import 3-stream (dst, src, aux) span authorization + physical disjointness.
       * Allows src vs aux read-read aliasing (same VA or shared PFN); strictly rejects dst
       * overlapping either src or aux (-7, no fault latch). Skips aux when aux_len == 0. */
      const name = "preflight_span_disjoint_rw3";
      if (psCIdx[name] !== undefined) return;
      if (psCIdx.preflight_span_disjoint === undefined) emitPreflightSpanDisjoint();
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(-5), 0x0b] });
        return;
      }
      /* params: 0:dst_va 1:dst_len 2:src_va 3:src_len 4:aux_va 5:aux_len (i64)
       * locals: 6:rc (i32) */
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        /* 1. Validate dst (write + unmasked code_flag), src (read), dst vs src physical disjointness. */
        0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0x41, 0x01,
        0x10, ...encU32(psCIdx.preflight_span_disjoint),
        0x22, 0x06,
        0x04, 0x40, 0x20, 0x06, 0x0f, 0x0b,
        /* 2. Skip aux completely when aux_len == 0. */
        0x20, 0x05, 0x50, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        /* 3. Validate aux (read) and dst vs aux physical disjointness (src vs aux RR alias allowed!). */
        0x20, 0x00, 0x20, 0x01, 0x20, 0x04, 0x20, 0x05, 0x41, 0x01,
        0x10, ...encU32(psCIdx.preflight_span_disjoint),
        0x0b,
      ];
      extraBodies.push({ locals: [{ count: 1, type: VAL_I32 }], expr });
    };
    const emitPreflightRectCoalesceWrite = () => {
      /* Single-stream packed write-only 2D coalescing validator (solid/patblt fills).
       * Rejects negative/padded/zero stride with -4 (NOT_PACKED, no fault latch). */
      const name = "preflight_rect_coalesce_write";
      if (psCIdx[name] !== undefined) return;
      if (psCIdx.preflight_write_span === undefined) emitPreflightSpan(true, "preflight_write_span");
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(-5), 0x0b] });
        return;
      }
      /* params: 0:dst_va(i64) 1:dst_stride(i64) 2:row_bytes(i32) 3:h(i32)
       * locals: 4:total(i64) */
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        0x20, 2, 0x41, 0x00, 0x48, 0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
        0x20, 3, 0x41, 0x00, 0x48, 0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
        0x20, 2, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 3, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 1, 0x20, 2, 0xac, 0x52, 0x04, 0x40, 0x41, ...encS32(-4), 0x0f, 0x0b,
        0x20, 2, 0xad, 0x20, 3, 0xad, 0x7e, 0x21, 4,
        0x20, 0, 0x20, 4, 0x10, ...encU32(psCIdx.preflight_write_span), 0x0b,
      ];
      extraBodies.push({ locals: [{ count: 1, type: VAL_I64 }], expr });
    };
    const emitPreflightRectCoalesceRw3 = () => {
      /* 3-stream packed 2D coalescing & physical disjointness validator (dst + src + aux).
       * Reuses preflight_span_disjoint_rw3 (O(P) bbox fast-accept, src/aux RR alias allowed,
       * -4 non-packed / -7 overlap without fault latch). */
      const name = "preflight_rect_coalesce_rw3";
      if (psCIdx[name] !== undefined) return;
      if (psCIdx.preflight_span_disjoint_rw3 === undefined) emitPreflightSpanDisjointRw3();
      const sp = RAW_PAGE_SLICE_SPECS[name];
      const tIdx = findOrAddType(types, sp.params, sp.results);
      const fnIdx = nextFuncIdx();
      if (isD) inlineHelperDefIdxs.push(funcs.length);
      funcs.push(tIdx);
      psCIdx[name] = fnIdx;
      if (!isD) {
        extraBodies.push({ locals: [], expr: [0x41, ...encS32(-5), 0x0b] });
        return;
      }
      /* params: 0:dst_va 1:dst_stride 2:src_va 3:src_stride 4:aux_va 5:aux_stride (i64)
       *         6:row_bytes 7:h (i32)
       * locals: 8:total (i64) */
      const expr = [
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, 0x41, 0x00, 0x23, ...encU32(faultGlobalIdx), 0x6b, 0x0f, 0x0b,
        0x20, 6, 0x41, 0x00, 0x48, 0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
        0x20, 7, 0x41, 0x00, 0x48, 0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
          0x41, ...encS32(-3), 0x0f,
        0x0b,
        0x20, 6, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 7, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
        0x20, 1, 0x20, 6, 0xac, 0x52, 0x04, 0x40, 0x41, ...encS32(-4), 0x0f, 0x0b,
        0x20, 3, 0x20, 6, 0xac, 0x52, 0x04, 0x40, 0x41, ...encS32(-4), 0x0f, 0x0b,
        0x20, 5, 0x20, 6, 0xac, 0x52, 0x04, 0x40, 0x41, ...encS32(-4), 0x0f, 0x0b,
        0x20, 6, 0xad, 0x20, 7, 0xad, 0x7e, 0x21, 8,
        0x20, 0, 0x20, 8, 0x20, 2, 0x20, 8, 0x20, 4, 0x20, 8,
        0x10, ...encU32(psCIdx.preflight_span_disjoint_rw3),
        0x0b,
      ];
      extraBodies.push({ locals: [{ count: 1, type: VAL_I64 }], expr });
    };
    for (const nm of rawImportFuncMap.values()) {
      if (psCIdx[nm] !== undefined) continue;
      if (nm === "page_slice_read") emitPSingle(false, nm);
      else if (nm === "page_slice_write") emitPSingle(true, nm);
      else if (nm === "page_slice_read2") emitPRead2();
      else if (nm === "page_slice_read2_span") emitPRead2Span();
      else if (nm === "page_slice_rw") emitPRwImpl(nm, false);
      else if (nm === "page_slice_copy_overlap") emitPRwImpl(nm, true);
      else if (nm === "page_slice_read_span") emitPSingleSpan(false, nm);
      else if (nm === "page_slice_write_span") emitPSingleSpan(true, nm);
      else if (nm === "page_slice_rw_span") emitPRwSpanImpl(nm, false);
      else if (nm === "page_slice_copy_overlap_span") emitPRwSpanImpl(nm, true);
      else if (nm === "page_slice_rw3") emitPRw3();
      else if (nm === "page_slice_rw3_span") emitPRw3Span();
      else if (nm === "preflight_read_span") emitPreflightSpan(false, nm);
      else if (nm === "preflight_write_span") emitPreflightSpan(true, nm);
      else if (nm === "preflight_rect_rw") emitPreflightRectRw();
      else if (nm === "preflight_rect_read") emitPreflightRectRead();
      else if (nm === "preflight_rect_write") emitPreflightRectWrite();
      else if (nm === "preflight_rect_rw3") emitPreflightRectRw3();
      else if (nm === "preflight_span_disjoint") emitPreflightSpanDisjoint();
      else if (nm === "preflight_rect_coalesce_rw") emitPreflightRectCoalesceRw();
      else if (nm === "preflight_span_disjoint_rw3") emitPreflightSpanDisjointRw3();
      else if (nm === "preflight_rect_coalesce_write") emitPreflightRectCoalesceWrite();
      else if (nm === "preflight_rect_coalesce_rw3") emitPreflightRectCoalesceRw3();
      else if (nm === "atomic_load_u32") emitGuestVAAtomicOp(nm, "load", false);
      else if (nm === "atomic_load_u64") emitGuestVAAtomicOp(nm, "load", true);
      else if (nm === "atomic_store_u32") emitGuestVAAtomicOp(nm, "store", false);
      else if (nm === "atomic_store_u64") emitGuestVAAtomicOp(nm, "store", true);
      else if (nm === "atomic_rmw_add_u32") emitGuestVAAtomicOp(nm, "rmw_add", false);
      else if (nm === "atomic_rmw_add_u64") emitGuestVAAtomicOp(nm, "rmw_add", true);
      else if (nm === "atomic_rmw_sub_u32") emitGuestVAAtomicOp(nm, "rmw_sub", false);
      else if (nm === "atomic_rmw_sub_u64") emitGuestVAAtomicOp(nm, "rmw_sub", true);
      else if (nm === "atomic_rmw_and_u32") emitGuestVAAtomicOp(nm, "rmw_and", false);
      else if (nm === "atomic_rmw_and_u64") emitGuestVAAtomicOp(nm, "rmw_and", true);
      else if (nm === "atomic_rmw_or_u32") emitGuestVAAtomicOp(nm, "rmw_or", false);
      else if (nm === "atomic_rmw_or_u64") emitGuestVAAtomicOp(nm, "rmw_or", true);
      else if (nm === "atomic_rmw_xor_u32") emitGuestVAAtomicOp(nm, "rmw_xor", false);
      else if (nm === "atomic_rmw_xor_u64") emitGuestVAAtomicOp(nm, "rmw_xor", true);
      else if (nm === "atomic_rmw_xchg_u32") emitGuestVAAtomicOp(nm, "rmw_xchg", false);
      else if (nm === "atomic_rmw_xchg_u64") emitGuestVAAtomicOp(nm, "rmw_xchg", true);
      else if (nm === "atomic_cmpxchg_u32") emitGuestVAAtomicOp(nm, "cmpxchg", false);
      else if (nm === "atomic_cmpxchg_u64") emitGuestVAAtomicOp(nm, "cmpxchg", true);
    }
  }

  const laneLoadHelperCache = new Map();
  const getOrAddLaneLoadHelper = (sub, lane) => {
    const key = `${sub}_${lane}`;
    if (laneLoadHelperCache.has(key)) return laneLoadHelperCache.get(key);
    const sp = SIMD_LANE_LOAD_SPEC.get(sub);
    const tIdx = findOrAddType(types, [VAL_I64, VAL_V128, VAL_I64], [VAL_V128]);
    const fnIdx = nextFuncIdx();
    funcs.push(tIdx);
    extraBodies.push({
      locals: [],
      expr: [
        0x20, 0x01,
        0x20, 0x00, 0x20, 0x02, 0x10, ...encU32(hIdx["ld_" + sp.kind]),
        0xfd, ...encU32(sp.replaceOp), lane,
        0x0b,
      ],
    });
    laneLoadHelperCache.set(key, fnIdx);
    return fnIdx;
  };
  let fillU32HelperIdx = -1;
  const getOrAddFillU32Helper = () => {
    if (fillU32HelperIdx >= 0) return fillU32HelperIdx;
    const tIdx = findOrAddType(types, [VAL_I64, VAL_I32, VAL_I32], []);
    const fnIdx = nextFuncIdx();
    /* Directly writes backingMemIdx via v128.store + i32.store; caller must
     * hold a validated page_slice_write span (enforced by fail-closed verifier). */
    if (isD) inlineHelperDefIdxs.push(funcs.length);
    funcs.push(tIdx);
    const addrType = isMem64 ? VAL_I64 : VAL_I32;
    const addOp = isMem64 ? 0x7c : 0x6a;
    const cAddr = (n) => isMem64 ? [0x42, ...encS64(BigInt(n))] : [0x41, ...encS32(n)];
    const ptrLocal = isMem64 ? 0x00 : 0x03;
    const vecLocal = isMem64 ? 0x03 : 0x04;
    const remLocal = isMem64 ? 0x04 : 0x05;
    const helperLocals = isMem64
      ? [{ count: 1, type: VAL_V128 }, { count: 1, type: VAL_I32 }]
      : [{ count: 1, type: VAL_I32 }, { count: 1, type: VAL_V128 }, { count: 1, type: VAL_I32 }];
    /* params: 0:dst_off(i64) 1:val(i32) 2:count_u32(i32)
     * UP64 reuses param 0 directly as ptr (no extra local copy). */
    extraBodies.push({
      locals: helperLocals,
      expr: [
        0x20, 0x02, 0x41, 0x00, 0x4c, 0x04, 0x40, 0x0f, 0x0b,
        /* Fast path for uniform-byte fills (0x00000000, 0xffffffff, 0x80808080, ...):
         * (val & 0xff) * 0x01010101 == val -> direct memory.fill backing (~1.00x UP64/UP32!). */
        0x20, 0x01, 0x41, ...encS32(0xff), 0x71, 0x41, ...encS32(0x01010101), 0x6c, 0x20, 0x01, 0x46,
        0x04, 0x40,
          ...(isMem64
            ? [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xad, 0x42, 0x02, 0x86, 0xfc, 0x0b, ...encU32(backingMemIdx)]
            : [0x20, 0x00, 0xa7, 0x20, 0x01, 0x20, 0x02, 0x41, 0x02, 0x74, 0xfc, 0x0b, ...encU32(backingMemIdx)]),
          0x0f,
        0x0b,
        ...(isMem64 ? [] : [0x20, 0x00, 0xa7, 0x21, ptrLocal]),
        0x20, 0x02, 0x21, remLocal,
        0x20, remLocal, 0x41, 0x04, 0x4f,
        0x04, 0x40,
          0x20, 0x01, 0xfd, 0x11, 0x21, vecLocal,
          0x03, 0x40,
            0x20, remLocal, 0x41, 0x10, 0x4f,
            0x04, 0x40,
              0x20, ptrLocal, 0x20, vecLocal, 0xfd, 0x0b, ...encMemArg(0, backingMemIdx, 0n),
              0x20, ptrLocal, 0x20, vecLocal, 0xfd, 0x0b, ...encMemArg(0, backingMemIdx, 16n),
              0x20, ptrLocal, 0x20, vecLocal, 0xfd, 0x0b, ...encMemArg(0, backingMemIdx, 32n),
              0x20, ptrLocal, 0x20, vecLocal, 0xfd, 0x0b, ...encMemArg(0, backingMemIdx, 48n),
              0x20, ptrLocal, ...cAddr(64), addOp, 0x21, ptrLocal,
              0x20, remLocal, 0x41, 0x10, 0x6b, 0x21, remLocal,
              0x0c, 0x01,
            0x0b,
          0x0b,
          0x03, 0x40,
            0x20, remLocal, 0x41, 0x04, 0x4f,
            0x04, 0x40,
              0x20, ptrLocal, 0x20, vecLocal, 0xfd, 0x0b, ...encMemArg(0, backingMemIdx, 0n),
              0x20, ptrLocal, ...cAddr(16), addOp, 0x21, ptrLocal,
              0x20, remLocal, 0x41, 0x04, 0x6b, 0x21, remLocal,
              0x0c, 0x01,
            0x0b,
          0x0b,
        0x0b,
        0x03, 0x40,
          0x20, remLocal,
          0x04, 0x40,
            0x20, ptrLocal, 0x20, 0x01, 0x36, ...encMemArg(0, backingMemIdx, 0n),
            0x20, ptrLocal, ...cAddr(4), addOp, 0x21, ptrLocal,
            0x20, remLocal, 0x41, 0x01, 0x6b, 0x21, remLocal,
            0x0c, 0x01,
          0x0b,
        0x0b,
        0x0b,
      ],
    });
    fillU32HelperIdx = fnIdx;
    return fnIdx;
  };

  const remapFuncIdx = (idx) => rawImportFuncMap.has(idx) ? psCIdx[rawImportFuncMap.get(idx)] : (idx - rawFuncImportCount + funcShift);
  const rewriteOpts = {
    privateMemIdx,
    bulkIdx,
    pureLeafSet,
    remapFuncIdx,
    invalidateMru: useMru ? invalidateMruSeq : null,
    emitV128Load: (offset) => [0x42, ...encS64(BigInt.asIntN(64, offset)), 0x10, ...encU32(hIdx.ld_v128)],
    emitV128Store: (offset) => [0x42, ...encS64(BigInt.asIntN(64, offset)), 0x10, ...encU32(hIdx.st_v128)],
    emitV128SubLoad: (sub, offset) => {
      const sp = SIMD_SUB_LOAD_OPS.get(sub);
      return [0x42, ...encS64(BigInt.asIntN(64, offset)), 0x10, ...encU32(hIdx["ld_" + sp.kind]), ...sp.post];
    },
    emitV128LoadLane: (sub, lane, offset) => [
      0x42, ...encS64(BigInt.asIntN(64, offset)), 0x10, ...encU32(getOrAddLaneLoadHelper(sub, lane)),
    ],
    emitV128StoreLane: (sub, lane, offset) => {
      const sp = SIMD_LANE_STORE_SPEC.get(sub);
      return [0xfd, ...encU32(sp.extractOp), lane, 0x42, ...encS64(BigInt.asIntN(64, offset)), 0x10, ...encU32(hIdx["st_" + sp.kind])];
    },
    emitLoad: (ld, offset) => {
      const seq = [0x42, ...encS64(BigInt.asIntN(64, offset)), 0x10, ...encU32(hIdx["ld_" + ld.kind])];
      if (ld.ext === "i32_8s") seq.push(0x41, 24, 0x74, 0x41, 24, 0x75);
      else if (ld.ext === "i32_16s") seq.push(0x41, 16, 0x74, 0x41, 16, 0x75);
      else if (ld.ext === "i64_u") seq.push(0xad);
      else if (ld.ext === "i64_8s") seq.push(0xad, 0x42, 56, 0x86, 0x42, 56, 0x87);
      else if (ld.ext === "i64_16s") seq.push(0xad, 0x42, 48, 0x86, 0x42, 48, 0x87);
      else if (ld.ext === "i64_32s") seq.push(0xac);
      else if (ld.ext === "f32_reint") seq.push(0xbe /* f32.reinterpret_i32 */);
      else if (ld.ext === "f64_reint") seq.push(0xbf /* f64.reinterpret_i64 */);
      return seq;
    },
    emitStore: (st, offset) => {
      const seq = [];
      if (st.val === "f32") seq.push(0xbc /* i32.reinterpret_f32 */);
      else if (st.val === "f64") seq.push(0xbd /* i64.reinterpret_f64 */);
      else if (st.val === "i64" && st.kind !== "u64") seq.push(0xa7);
      seq.push(0x42, ...encS64(BigInt.asIntN(64, offset)), 0x10, ...encU32(hIdx["st_" + st.kind]));
      return seq;
    },
  };
  let backingRawCallsLoweredTotal = 0;
  const rewrittenBodies = info.codeBodies.map((cb, bodyIdx) => {
    const bodyLocals = cb.locals.map((l) => ({ ...l }));
    let nextLocal = types[info.funcs[bodyIdx]].params.length + bodyLocals.reduce((s, l) => s + l.count, 0);
    const allocLocal = (type) => {
      const idx = nextLocal++;
      bodyLocals.push({ count: 1, type });
      return idx;
    };
    const tmpByType = new Map();
    const getTmp = (type, slotKey = String(type)) => {
      if (!tmpByType.has(slotKey)) tmpByType.set(slotKey, allocLocal(type));
      return tmpByType.get(slotKey);
    };
    let touchedBackingRaw = false;
    const tryLowerBackingRaw = hasBackingRaw ? (idx) => {
      if (!backingRawImportFuncMap.has(idx)) return null;
      touchedBackingRaw = true;
      if (!isD) return [0x00]; /* Mode C: safe unreachable trap (page_slice_* returns 0) */
      const sp = BACKING_RAW_SPECS[backingRawImportFuncMap.get(idx)];
      if (sp.kind === "load") {
        return [...(isMem64 ? [] : [0xa7]), sp.op, ...encMemArg(0, backingMemIdx, 0n)];
      }
      if (sp.kind === "vload") {
        return [...(isMem64 ? [] : [0xa7]), 0xfd, ...encU32(sp.sub), ...encMemArg(0, backingMemIdx, 0n)];
      }
      if (sp.kind === "store" || sp.kind === "vstore") {
        const memOp = sp.kind === "store"
          ? [sp.op, ...encMemArg(0, backingMemIdx, 0n)]
          : [0xfd, ...encU32(sp.sub), ...encMemArg(0, backingMemIdx, 0n), ...(sp.lane !== undefined ? [sp.lane] : [])];
        if (isMem64) return memOp;
        const tv = getTmp(sp.valType);
        return [0x21, ...encU32(tv), 0xa7, 0x20, ...encU32(tv), ...memOp];
      }
      if (sp.kind === "bcopy") {
        if (isMem64) return [0xad, 0xfc, 0x0a, ...encU32(backingMemIdx), ...encU32(backingMemIdx)];
        const tLen = getTmp(VAL_I32, "i32_len");
        const tSrc = getTmp(VAL_I64, "i64_src");
        return [
          0x21, ...encU32(tLen),
          0x21, ...encU32(tSrc),
          0xa7,
          0x20, ...encU32(tSrc), 0xa7,
          0x20, ...encU32(tLen),
          0xfc, 0x0a, ...encU32(backingMemIdx), ...encU32(backingMemIdx),
        ];
      }
      if (sp.kind === "copy_b2p") {
        /* (priv_dst: i32, back_src: i64, len: i32) -> memory.copy privateMemIdx backingMemIdx */
        const privIs64 = Boolean(info.privateMemIs64);
        if (!privIs64 && isMem64) {
          return [0xfc, 0x0a, ...encU32(privateMemIdx), ...encU32(backingMemIdx)];
        }
        if (!privIs64 && !isMem64) {
          const tLen = getTmp(VAL_I32, "i32_len");
          return [0x21, ...encU32(tLen), 0xa7, 0x20, ...encU32(tLen), 0xfc, 0x0a, ...encU32(privateMemIdx), ...encU32(backingMemIdx)];
        }
        const tLen = getTmp(VAL_I32, "i32_len");
        const tSrc = getTmp(VAL_I64, "i64_src");
        return [
          0x21, ...encU32(tLen),
          0x21, ...encU32(tSrc),
          0xad,
          0x20, ...encU32(tSrc), ...(isMem64 ? [] : [0xa7]),
          0x20, ...encU32(tLen), ...(isMem64 ? [0xad] : []),
          0xfc, 0x0a, ...encU32(privateMemIdx), ...encU32(backingMemIdx),
        ];
      }
      if (sp.kind === "copy_p2b") {
        /* (back_dst: i64, priv_src: i32, len: i32) -> memory.copy backingMemIdx privateMemIdx */
        const privIs64 = Boolean(info.privateMemIs64);
        if (!privIs64 && isMem64) {
          return [0xfc, 0x0a, ...encU32(backingMemIdx), ...encU32(privateMemIdx)];
        }
        if (!privIs64 && !isMem64) {
          const tLen = getTmp(VAL_I32, "i32_len");
          const tSrc = getTmp(VAL_I32, "i32_src");
          return [
            0x21, ...encU32(tLen),
            0x21, ...encU32(tSrc),
            0xa7,
            0x20, ...encU32(tSrc),
            0x20, ...encU32(tLen),
            0xfc, 0x0a, ...encU32(backingMemIdx), ...encU32(privateMemIdx),
          ];
        }
        const tLen = getTmp(VAL_I32, "i32_len");
        const tSrc = getTmp(VAL_I32, "i32_src");
        return [
          0x21, ...encU32(tLen),
          0x21, ...encU32(tSrc),
          ...(isMem64 ? [] : [0xa7]),
          0x20, ...encU32(tSrc), 0xad,
          0x20, ...encU32(tLen), ...(isMem64 ? [0xad] : []),
          0xfc, 0x0a, ...encU32(backingMemIdx), ...encU32(privateMemIdx),
        ];
      }
      if (sp.kind === "bfill") {
        if (isMem64) return [0xad, 0xfc, 0x0b, ...encU32(backingMemIdx)];
        const tLen = getTmp(VAL_I32, "i32_len");
        const tVal = getTmp(VAL_I32, "i32_val");
        return [
          0x21, ...encU32(tLen),
          0x21, ...encU32(tVal),
          0xa7,
          0x20, ...encU32(tVal),
          0x20, ...encU32(tLen),
          0xfc, 0x0b, ...encU32(backingMemIdx),
        ];
      }
      if (sp.kind === "fill_u32") {
        return [0x10, ...encU32(getOrAddFillU32Helper())];
      }
      return null;
    } : null;
    const res = processExpr(cb.expr, bodyIdx, { ...rewriteOpts, tryLowerBackingRaw });
    if (isD && touchedBackingRaw) inlineHelperDefIdxs.push(bodyIdx);
    backingRawCallsLoweredTotal += res.stats.backingRawCallsLowered || 0;
    return { locals: bodyLocals, expr: res.expr };
  });

  const exports = info.exports.map((e) => ({ name: e.name, kind: e.kind, idx: e.kind === 0 ? remapFuncIdx(e.idx) : e.kind === 2 ? privateMemIdx : e.idx }));
  const outBaseExp = exports.find((e) => e.name === "kwfex_ft_out_base" && e.kind === 0);
  const reservedExports = new Set([
    "kwfex_ft_out_base",
    "kwfex_ft_out_cap",
    "kwfex_guestva_reset_fault",
    "kwfex_guestva_fault_code",
    "kwfex_inline_reset_stats",
    "kwfex_inline_stats",
    "kwfex_inline_layout_info",
    "kwfex_inline_bind_tlb",
    "kwfex_inline_unbind_tlb",
    "kwfex_gva_page_slice_read",
    "kwfex_gva_page_slice_write",
    "kwfex_gva_page_slice_len",
  ]);
  const shouldWrap = (e) => e.kind === 0 && !reservedExports.has(e.name) && (e.name.startsWith("kwfex_ft_") || wrapUserExports);

  for (const e of exports) {
    if (!shouldWrap(e)) continue;
    const origFnIdx = e.idx;
    const tIdx = funcs[origFnIdx - funcShift];
    const fType = types[tIdx];
    const isFtOut = Boolean(outBaseExp && e.name.startsWith("kwfex_ft_") && fType.results.length === 1 && fType.results[0] === VAL_I32);
    const wrapIdx = nextFuncIdx();
    funcs.push(tIdx);
    const callArgs = [];
    for (let p = 0; p < fType.params.length; p++) callArgs.push(0x20, ...encU32(p));
    /* Reuse host-bound TLB globals with 0 binding import calls when kwfex_inline_bind_tlb() is active! */
    const entryHoist = isD ? [
      0x23, ...encU32(tlbBoundGlobalIdx), 0x45,
      0x04, 0x40,
        0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x24, ...encU32(tlbRGlobalIdx),
        0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x24, ...encU32(tlbWGlobalIdx),
        0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x24, ...encU32(tlbValidGlobalIdx),
      0x0b,
      ...invalidateMruSeq(),
    ] : [];
    const exitClear = isD ? [
      0x23, ...encU32(tlbBoundGlobalIdx), 0x45,
      0x04, 0x40,
        0x42, 0x00, 0x24, ...encU32(tlbRGlobalIdx),
        0x42, 0x00, 0x24, ...encU32(tlbWGlobalIdx),
        0x41, 0x00, 0x24, ...encU32(tlbValidGlobalIdx),
      0x0b,
      ...invalidateMruSeq(),
    ] : [];
    if (isFtOut) {
      const rcLocal = fType.params.length, baseLocal = rcLocal + 1;
      extraBodies.push({
        locals: [{ count: 2, type: VAL_I32 }],
        expr: [
          0x41, 0x00, 0x24, ...encU32(faultGlobalIdx), ...entryHoist, ...callArgs, 0x10, ...encU32(origFnIdx), 0x21, ...encU32(rcLocal), ...exitClear,
          0x23, ...encU32(faultGlobalIdx), 0x04, 0x40,
            0x10, ...encU32(outBaseExp.idx), 0x22, ...encU32(baseLocal),
            0x41, 0x00, 0x36, ...encMemArg(2, privateMemIdx, 0n),
            0x20, ...encU32(baseLocal), 0x41, 0x00, 0x36, ...encMemArg(2, privateMemIdx, 4n),
            0x23, ...encU32(faultGlobalIdx), 0x41, 0x05, 0x46, 0x04, VAL_I32, 0x41, 0x03, 0x05, 0x41, 0x01, 0x0b, 0x0f,
          0x0b,
          0x20, ...encU32(rcLocal), 0x0b,
        ],
      });
    } else {
      const retLocals = fType.results.map((rt) => ({ count: 1, type: rt }));
      const saveRet = fType.results.map((_, i) => [0x21, ...encU32(fType.params.length + (fType.results.length - 1 - i))]).flat();
      const loadRet = fType.results.map((_, i) => [0x20, ...encU32(fType.params.length + i)]).flat();
      extraBodies.push({ locals: retLocals, expr: [0x41, 0x00, 0x24, ...encU32(faultGlobalIdx), ...entryHoist, ...callArgs, 0x10, ...encU32(origFnIdx), ...saveRet, ...exitClear, ...loadRet, 0x0b] });
    }
    e.idx = wrapIdx;
  }

  const resetT = findOrAddType(types, [], []), resetIdx = nextFuncIdx();
  funcs.push(resetT); extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x24, ...encU32(faultGlobalIdx), 0x0b] });
  exports.push({ name: "kwfex_guestva_reset_fault", kind: 0, idx: resetIdx });

  const codeT = findOrAddType(types, [], [VAL_I32]), codeIdx = nextFuncIdx();
  funcs.push(codeT); extraBodies.push({ locals: [], expr: [0x23, ...encU32(faultGlobalIdx), 0x0b] });
  exports.push({ name: "kwfex_guestva_fault_code", kind: 0, idx: codeIdx });

  if (cnt) {
    const list = [cnt.readHits, cnt.writeHits, cnt.slowFills, cnt.codeSlowWrites, cnt.crossPageOps, cnt.overflowFaults, cnt.mruHits];
    if (cnt.safepointYields >= 0) list.push(cnt.safepointYields);
    if (cnt.pageSliceHits >= 0) list.push(cnt.pageSliceHits, cnt.pageSliceMisses);
    const rStatsIdx = nextFuncIdx(); funcs.push(resetT);
    extraBodies.push({
      locals: [],
      expr: [
        ...list.flatMap((g) => [0x42, 0x00, 0x24, ...encU32(g)]),
        0x42, 0x00, 0x24, ...encU32(tlbRGlobalIdx),
        0x42, 0x00, 0x24, ...encU32(tlbWGlobalIdx),
        0x41, 0x00, 0x24, ...encU32(tlbValidGlobalIdx),
        0x41, 0x00, 0x24, ...encU32(tlbBoundGlobalIdx),
        ...invalidateMruSeq(),
        0x0b,
      ],
    });
    exports.push({ name: "kwfex_inline_reset_stats", kind: 0, idx: rStatsIdx });
    const gStatT = findOrAddType(types, [VAL_I32], [VAL_I64]), gStatIdx = nextFuncIdx(); funcs.push(gStatT);
    const gExpr = [...list.flatMap((g, k) => [0x20, 0x00, 0x41, ...encS32(k), 0x46, 0x04, 0x40, 0x23, ...encU32(g), 0x0f, 0x0b]), 0x42, 0x00, 0x0b];
    extraBodies.push({ locals: [], expr: gExpr });
    exports.push({ name: "kwfex_inline_stats", kind: 0, idx: gStatIdx });
  }
  if (isD) {
    /* Optional zero-import-per-dispatch TLB-base binding (eliminates ~8.6 binding import calls/dispatch).
     * Host calls kwfex_inline_bind_tlb(r, w, valid) on entry and kwfex_inline_unbind_tlb() in finally.
     * Any slow-path host call automatically clears tlbBoundGlobalIdx=0 and re-queries honestly. */
    const bindT = findOrAddType(types, [VAL_I64, VAL_I64, VAL_I32], []), bindIdx = nextFuncIdx();
    funcs.push(bindT);
    extraBodies.push({
      locals: [],
      expr: [
        0x20, 0x00, 0x24, ...encU32(tlbRGlobalIdx),
        0x20, 0x01, 0x24, ...encU32(tlbWGlobalIdx),
        0x20, 0x02, 0x24, ...encU32(tlbValidGlobalIdx),
        0x41, 0x01, 0x24, ...encU32(tlbBoundGlobalIdx),
        ...invalidateMruSeq(),
        0x0b,
      ],
    });
    exports.push({ name: "kwfex_inline_bind_tlb", kind: 0, idx: bindIdx });

    const unbindIdx = nextFuncIdx();
    funcs.push(resetT);
    extraBodies.push({
      locals: [],
      expr: [
        0x42, 0x00, 0x24, ...encU32(tlbRGlobalIdx),
        0x42, 0x00, 0x24, ...encU32(tlbWGlobalIdx),
        0x41, 0x00, 0x24, ...encU32(tlbValidGlobalIdx),
        0x41, 0x00, 0x24, ...encU32(tlbBoundGlobalIdx),
        ...invalidateMruSeq(),
        0x0b,
      ],
    });
    exports.push({ name: "kwfex_inline_unbind_tlb", kind: 0, idx: unbindIdx });

    const infoT = findOrAddType(types, [VAL_I32], [VAL_I32]), infoIdx = nextFuncIdx(); funcs.push(infoT);
    const vals = [
      privateMemIdx, backingMemIdx, isMem64 ? 1 : 0, L.pageShift, L.dtlbEntries,
      isShared ? 1 : 0, useMru ? 1 : 0, hasPageSlice ? 1 : 0,
      useSafepoint ? 1 : 0, useSafepoint ? (spOff !== null ? 2 : 1) : 0,
      useWriteProbe ? 1 : 0,
    ];
    const iExpr = [...vals.flatMap((v, k) => [0x20, 0x00, 0x41, ...encS32(k), 0x46, 0x04, 0x40, 0x41, ...encS32(v), 0x0f, 0x0b]), 0x41, ...encS32(-1), 0x0b];
    extraBodies.push({ locals: [], expr: iExpr });
    exports.push({ name: "kwfex_inline_layout_info", kind: 0, idx: infoIdx });
  }
  if (usePageSlice) {
    /* Opt-in Group E hoisted page-span translation primitives.
     * Returns translated backing offset (i64) and stores remaining single-page
     * byte span in pageSliceLenG (read via kwfex_gva_page_slice_len()) on warm
     * non-code TLB hit; returns -1n (span=0n) on miss, fault, unbound context,
     * or code-marked write page (code_flag=1<<63 NEVER masked!). */
    const sliceT = findOrAddType(types, [VAL_I64, VAL_I64], [VAL_I64]);
    const emitPageSliceFn = (isWrite, expName) => {
      const fnIdx = nextFuncIdx();
      inlineHelperDefIdxs.push(funcs.length);
      funcs.push(sliceT);
      const tlbGlobal = isWrite ? tlbWGlobalIdx : tlbRGlobalIdx;
      const tlbBaseImport = isWrite ? L.tlbWriteBaseImport : L.tlbReadBaseImport;
      const expr = [
        /* global pageSliceLenG = 0 */
        0x42, 0x00, 0x24, ...encU32(pageSliceLenG),
        /* if (fault != 0) return -1 */
        0x23, ...encU32(faultGlobalIdx), 0x04, 0x40, ...psRetNeg1, 0x0b,
        /* if (max_len == 0) return -1 */
        0x20, 0x01, 0x50, 0x04, 0x40, ...psRetNeg1, 0x0b,
        ...emitSafepointCheck(psSpRetNeg1),
        /* Reuse hoisted TLB globals inside wrapped calls (0 imports), or fetch
         * into LOCALS only on standalone calls (never retain stale globals!). */
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbGlobal), 0x21, 0x09,
          0x41, 0x01, 0x21, 0x0a,
        0x05,
          0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x22, 0x0a,
          0x04, 0x40,
            0x10, ...encU32(resIdx[tlbBaseImport]), 0x21, 0x09,
          0x0b,
        0x0b,
        0x20, 0x0a, 0x45, 0x04, 0x40, ...psRetNeg1, 0x0b,
        0x20, 0x09, 0x50, 0x04, 0x40, ...psRetNeg1, 0x0b,
        /* off = va & pageMask; vpn = va >>u pageShift; avail = pageSize - off */
        0x20, 0x00, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x02,
        0x42, ...encS64(pageSizeBig), 0x20, 0x02, 0x7d, 0x21, 0x06,
        0x20, 0x00, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x03,
        /* span = (max_len <u avail) ? max_len : avail (guaranteed in [1, pageSize], no VA wrap!) */
        0x20, 0x01, 0x20, 0x06, 0x20, 0x01, 0x20, 0x06, 0x54, 0x1b, 0x21, 0x08,
        /* entry_off = tlbBase + ((vpn & indexMask) << 4) */
        0x20, 0x09, 0x20, 0x03, 0x42, ...encS64(indexMaskBig), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x04,
        ...(isMem64 ? [] : [...emitWasm32BoundsCheck(4, 16), 0x04, 0x40]),
        ...emitBackingAddrPrep(4), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x22, 0x05,
        /* Exact unmasked tag match (code_flag=1<<63 NEVER masked off!). */
        0x20, 0x03, 0x51,
        0x04, 0x40,
          ...emitBackingAddrPrep(4), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
          0x20, 0x00, 0x7c, 0x21, 0x07,
          ...(isMem64 ? [] : [
            /* backing_off <= 0xffffffff - (span - 1); safe because span in [1, 4096]. */
            0x20, 0x07,
            0x42, ...encS64(0xffffffffn),
            0x20, 0x08, 0x42, 0x01, 0x7d,
            0x7d,
            0x58,
            0x04, 0x40,
          ]),
          0x20, 0x08, 0x24, ...encU32(pageSliceLenG),
          ...(cnt ? bumpGlobal(isWrite ? cnt.writeHits : cnt.readHits) : []),
          ...psHitBump,
          0x20, 0x07, 0x0f,
          ...(isMem64 ? [] : [0x0b]),
        0x0b,
        ...(cnt ? (isWrite ? [
          0x20, 0x05, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
          0x20, 0x05, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 0x03, 0x51,
          0x71,
          0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
        ] : bumpGlobal(cnt.slowFills)) : []),
        ...(isMem64 ? [] : [0x0b]),
        ...psMissBump, 0x42, ...encS64(-1n), 0x0b,
      ];
      /* Locals: 2..9 = 8 i64 (off, vpn, entry_off, tag, avail, backing_off, span, tlbBase), 10 = i32 valid */
      extraBodies.push({ locals: [{ count: 8, type: VAL_I64 }, { count: 1, type: VAL_I32 }], expr });
      exports.push({ name: expName, kind: 0, idx: fnIdx });
    };
    emitPageSliceFn(false, "kwfex_gva_page_slice_read");
    emitPageSliceFn(true, "kwfex_gva_page_slice_write");
    const lenT = findOrAddType(types, [], [VAL_I64]), lenIdx = nextFuncIdx();
    funcs.push(lenT);
    extraBodies.push({ locals: [], expr: [0x23, ...encU32(pageSliceLenG), 0x0b] });
    exports.push({ name: "kwfex_gva_page_slice_len", kind: 0, idx: lenIdx });
  }

  const remappedElems = info.elements.map((el) => {
    const fidxs = el.funcIdxs.map((fi) => remapFuncIdx(fi));
    if (el.flags === 0) return [0x00, ...el.offsetExpr, ...encVec(fidxs.map(encU32))];
    if (el.flags === 1 || el.flags === 3) return [...encU32(el.flags), el.elemKind, ...encVec(fidxs.map(encU32))];
    return [...encU32(el.flags), ...encU32(el.tableIdx), ...el.offsetExpr, el.elemKind, ...encVec(fidxs.map(encU32))];
  });

  const outBytes = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  appendBytes(outBytes, encSection(1, encVec(types.map((t) => [TYPE_FUNC, ...encVec(t.params.map((p) => [p])), ...encVec(t.results.map((r) => [r]))]))));
  appendBytes(outBytes, encSection(2, encVec(newImports)));
  appendBytes(outBytes, encSection(3, encVec(funcs.map(encU32))));
  const origTable = info.sections.find((s) => s.id === 4); if (origTable) appendBytes(outBytes, encSection(4, origTable.data));
  const origMem = info.sections.find((s) => s.id === 5); if (origMem) appendBytes(outBytes, encSection(5, origMem.data));
  appendBytes(outBytes, encSection(6, encVec(globals.map((g) => [g.valType, g.mut, ...g.init]))));
  appendBytes(outBytes, encSection(7, encVec(exports.map((e) => [...encStr(e.name), e.kind, ...encU32(e.idx)]))));
  if (remappedElems.length > 0) appendBytes(outBytes, encSection(9, encVec(remappedElems)));
  const origDataCount = info.sections.find((s) => s.id === 12); if (origDataCount) appendBytes(outBytes, encSection(12, origDataCount.data));
  appendBytes(outBytes, encSection(10, encVec(rewrittenBodies.concat(extraBodies).map((b) => encFuncBody(b.locals, b.expr)))));
  const dataSec = rewriteDataSection(info.dataSegs, privateMemIdx); if (dataSec) appendBytes(outBytes, dataSec);

  const wasm = Uint8Array.from(outBytes);
  const verification = verifyEmittedModule(wasm, {
    mode, privateMemIdx, backingMemIdx, inlineHelperDefIdxs, atomicHelperDefIdxs,
    backingModule: L.backing_import_module, backingName: L.backing_import_name, isMem64, isShared,
  });
  const helperNames = {};
  for (const [k, v] of Object.entries(hIdx)) helperNames[v] = `fastmem_${k}`;
  for (const [k, v] of Object.entries(bulkIdx)) helperNames[v] = `bulk_${k}`;
  for (const [k, v] of Object.entries(psCIdx)) helperNames[v] = k;
  if (fillU32HelperIdx >= 0) helperNames[fillU32HelperIdx] = "backing_fill_u32";
  for (const [k, v] of laneLoadHelperCache.entries()) helperNames[v] = `lane_load_${k}`;
  return {
    wasm,
    report: {
      mode, profile: L.profile, backingMemType: L.backingMemType,
      origFuncRange: [funcShift, funcShift + info.funcs.length],
      checkedStubCount: info.rawFuncImportCount ? 0 : undefined,
      helperNames,
      backingMemImport: isD ? `${L.backing_import_module}.${L.backing_import_name}` : null,
      backingShared: isShared, hoistMru: useMru, mruReadSlots: readSlotCount, emitPageSliceHelpers: hasPageSlice, maxSpanPages: spanCapPages, emitSafepoint: useSafepoint, safepointMode: useSafepoint ? (spOff !== null ? "inline_backing_load" : "import") : "off", safepointOffset: spOff, emitWriteProbeImport: useWriteProbe, rawPageSliceImportsLowered: rawImportFuncMap.size, backingRawImportsLowered: backingRawImportFuncMap.size, backingRawCallsLowered: backingRawCallsLoweredTotal, pureGuestVaLeavesDetected: pureLeafSet.size,
      privateMemIdx, backingMemIdx,
      privateMemSource: hasImportedPrivate ? "imported" : "local_rewritten_0_to_1",
      resolverModule: L.resolverModule, resolverImportsAdded: resolverSpecs.map((s) => s.name),
      mem0PrivateOpsRewritten: info.stats.mem0Ops,
      mem1LoadsLowered: info.stats.mem1Loads,
      mem1StoresLowered: info.stats.mem1Stores,
      mem1FpOpsLowered: info.stats.mem1FpOps,
      mem1SimdLoadsLowered: info.stats.mem1SimdLoads,
      mem1SimdStoresLowered: info.stats.mem1SimdStores,
      mem1SimdSubOpsLowered: info.stats.mem1SimdSubOps,
      mem1BulkOpsLowered: info.stats.mem1BulkFill + info.stats.mem1BulkCopyG2G + info.stats.mem1BulkCopyP2G + info.stats.mem1BulkCopyG2P,
      emitCounters: Boolean(cnt),
      statsLayout: cnt ? {
        inline_read_hits: 0,
        inline_write_hits: 1,
        slow_fills: 2,
        code_page_slow_writes: 3,
        cross_page_slow_ops: 4,
        overflow_faults: 5,
        mru_hits: 6,
        ...(cnt.safepointYields >= 0 ? { safepoint_yields: 7 } : {}),
        ...(cnt.pageSliceHits >= 0 ? { page_slice_hits: 8, page_slice_misses: 9 } : {}),
      } : null,
      faultGlobalIdx, verification, wasmBytes: wasm.length,
    },
  };
}

export function emitGuestVAVariants(wasmBytes, opts = {}) {
  const info = validateAndInspect(wasmBytes, opts);
  let effHoistMru = opts.hoistMru ?? false;
  let effMruReadSlots = opts.mruReadSlots ?? 2;
  if (opts.mruSlots !== undefined && opts.mruSlots !== null) {
    const s = Number(opts.mruSlots);
    if (s === 0) {
      effHoistMru = false;
      effMruReadSlots = 0;
    } else if (s === 1 || s === 2 || s === 4) {
      effHoistMru = true;
      effMruReadSlots = s;
    } else {
      throw new RewriteError("REJECT_BAD_MRU_SLOTS", `unsupported mruSlots=${opts.mruSlots} (expected 0, 1, 2, or 4)`);
    }
  }
  const maxSpanPages = opts.maxSpanPages !== undefined && opts.maxSpanPages !== null ? opts.maxSpanPages : 8;
  const cVariant = buildModule({ info, mode: "C", tlbLayout: opts.tlbLayout, emitCounters: false, hoistMru: false, mruReadSlots: 2, emitPageSliceHelpers: false, maxSpanPages: 8, emitSafepoint: false, safepointOffset: null, emitWriteProbeImport: false, wrapUserExports: opts.wrapUserExports ?? false });
  const dVariant = buildModule({ info, mode: "D", tlbLayout: opts.tlbLayout, emitCounters: opts.emitCounters ?? true, hoistMru: effHoistMru, mruReadSlots: effMruReadSlots, emitPageSliceHelpers: opts.emitPageSliceHelpers ?? false, maxSpanPages, emitSafepoint: opts.emitSafepoint ?? false, safepointOffset: opts.safepointOffset ?? null, emitWriteProbeImport: opts.emitWriteProbeImport ?? false, wrapUserExports: opts.wrapUserExports ?? true });
  return { c: cVariant, d: dVariant };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const opt = (k) => {
    const i = args.indexOf(k);
    if (i >= 0) return args[i + 1];
    const pfx = `${k}=`;
    const eq = args.find((a) => a.startsWith(pfx));
    return eq !== undefined ? eq.slice(pfx.length) : undefined;
  };
  const inPath = args[0];
  const outC = opt("--out-c"), outD = opt("--out-d"), layoutPath = opt("--tlb-layout"), reportPath = opt("--report");
  const privImpArg = opt("--private-memory-import");
  const counters = args.includes("--counters");
  const hoistMru = args.includes("--hoist-mru");
  const emitPageSliceHelpers = args.includes("--emit-page-slice");
  const emitSafepoint = args.includes("--emit-safepoint");
  const emitWriteProbeImport = args.includes("--emit-write-probe-import");
  const safepointOffset = opt("--safepoint-offset") !== undefined ? Number(opt("--safepoint-offset")) : null;
  const mruReadSlots = opt("--mru-read-slots") ? Number(opt("--mru-read-slots")) : 2;
  const mruSlots = opt("--mru-slots") !== undefined ? Number(opt("--mru-slots")) : undefined;
  const maxSpanPages = opt("--max-span-pages") !== undefined ? Number(opt("--max-span-pages")) : 8;
  if (!inPath || (!outC && !outD)) {
    throw new Error("usage: guestva_inline_emitter.mjs <raw.wasm> [--tlb-layout json] [--private-memory-import mod.name] [--out-c c.wasm] [--out-d d.wasm] [--report report.json] [--counters] [--hoist-mru] [--mru-read-slots 1|2|4] [--mru-slots 0|1|2|4] [--emit-page-slice] [--max-span-pages 1..32] [--emit-safepoint] [--safepoint-offset bytes] [--emit-write-probe-import]");
  }
  const baseLayout = layoutPath ? JSON.parse(readFileSync(layoutPath, "utf8")) : { ...DEFAULT_TLB_LAYOUT };
  if (opt("--backing-import-module")) baseLayout.backing_import_module = opt("--backing-import-module");
  if (opt("--backing-import-name")) baseLayout.backing_import_name = opt("--backing-import-name");
  if (args.includes("--backing-shared")) baseLayout.backing_shared = true;
  if (opt("--backing-min-pages")) baseLayout.backing_min_pages = Number(opt("--backing-min-pages"));
  if (opt("--backing-max-pages")) baseLayout.backing_max_pages = Number(opt("--backing-max-pages"));
  const allowImportedPrivateMem = privImpArg ? { mod: privImpArg.split(".")[0], name: privImpArg.split(".")[1] } : undefined;
  const res = emitGuestVAVariants(new Uint8Array(readFileSync(inPath)), { tlbLayout: baseLayout, allowImportedPrivateMem, emitCounters: counters, hoistMru, mruReadSlots, mruSlots, emitPageSliceHelpers, maxSpanPages, emitSafepoint, safepointOffset, emitWriteProbeImport });
  if (outC) writeFileSync(outC, res.c.wasm);
  if (outD) writeFileSync(outD, res.d.wasm);
  if (reportPath) writeFileSync(reportPath, `${JSON.stringify({ c: res.c.report, d: res.d.report }, null, 2)}\n`);
  console.log(`EMIT_OK c_bytes=${res.c.wasm.length} d_bytes=${res.d.wasm.length} shared=${res.d.report.backingShared} mru=${res.d.report.hoistMru} mru_slots=${res.d.report.mruReadSlots} page_slice=${res.d.report.emitPageSliceHelpers} safepoint=${res.d.report.safepointMode} write_probe=${res.d.report.emitWriteProbeImport} fp_ops=${res.d.report.mem1FpOpsLowered} max_span_pages=${res.d.report.maxSpanPages}`);
}

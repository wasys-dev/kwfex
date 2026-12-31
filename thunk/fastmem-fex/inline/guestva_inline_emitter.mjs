#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Generic Inline Paged FastMem (D) + Checked Slow Path (C) Wasm-to-Wasm Emitter.
 *
 * Derived from frozen #92 @ 0edab6353ebd22477ebb108de4b6d5d0e436b138
 * (guestva_rewriter.mjs). Pure MIT, zero external dependencies, zero GPL code.
 *
 * Algorithm references (provenance):
 *   - wasys-dev/wafex @ 5caeb7a9 (MIT): BranchOps.cpp (~1247), IRCompiler.cpp
 *     (~2529, ~7064) — prologue-hoisted TLB base, tag match, direct hit + slow edge.
 *   - pithings/unkernel @ 242405bb (read-only layout reference): src/emu/kwemu.zig
 *     — 16-byte Tlb { tag: u64, add: u64 }, dtlb_n=16384, page_shift=12,
 *       code_flag=(1<<63) (NEVER masked off to admit direct writes!).
 *
 * Memory-index safety (WebAssembly Binary Spec §2.5.3):
 *   - Imported memories always occupy indices 0..importedCount-1; defined memories
 *     follow immediately after.
 *   - If input private memory is LOCAL (Section 5, e.g. #92 raw.wasm):
 *       emitted backingMemIdx = 0 (imported kwfex_guestva_backing.mem)
 *       emitted privateMemIdx = 1 (local memory; ALL private memops, memory.size/
 *                                  grow/init/copy/fill, active data segments
 *                                  flags=0->2, and memory exports explicitly
 *                                  rewritten 0 -> 1!)
 *   - If input private memory is IMPORTED (Section 2):
 *       emitted privateMemIdx = 0 (imported private memory)
 *       emitted backingMemIdx = 1 (imported kwfex_guestva_backing.mem)
 *   - Post-emit verifier checks the emitted binary before returning and rejects
 *     any raw unguarded backing access, active data segment targeting backing,
 *     export targeting backing, or remaining kwfex_guestva_raw.mem import.
 */
import { readFileSync, writeFileSync } from "node:fs";

export const RAW_MEM_MODULE = "kwfex_guestva_raw";
export const RAW_MEM_NAME = "mem";
export const RESOLVER_MODULE = "kwfex_guestva";
export const DEFAULT_BACKING_MODULE = "kwfex_guestva_backing";
export const DEFAULT_BACKING_NAME = "mem";

export const ALLOWED_MEM1_LOADS = new Map([
  [0x28, { name: "i32.load",     kind: "u32", size: 4, op: 0x28, align: 2, out: "i32", ext: null }],
  [0x29, { name: "i64.load",     kind: "u64", size: 8, op: 0x29, align: 3, out: "i64", ext: null }],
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
export const TYPE_FUNC = 0x60;

export const DEFAULT_TLB_LAYOUT = Object.freeze({
  schema: "kwfex-kwemu-tlb-layout/v1",
  unkernelPin: "242405bba3ba617b63044c03e6d7d8ce53bf82f1",
  profile: "up64",
  backingMemModule: DEFAULT_BACKING_MODULE,
  backingMemName: DEFAULT_BACKING_NAME,
  backingMemType: "memory64",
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
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

export function encU64(v) {
  let n = BigInt(v) & 0xffffffffffffffffn;
  const out = [];
  do {
    let b = Number(n & 0x7fn);
    n >>= 7n;
    if (n !== 0n) b |= 0x80;
    out.push(b);
  } while (n !== 0n);
  return out;
}

export function encS64(v) {
  let n = BigInt.asIntN(64, BigInt(v));
  const out = [];
  while (true) {
    const b = Number(n & 0x7fn);
    n >>= 7n;
    if ((n === 0n && (b & 0x40) === 0) || (n === -1n && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

export function encS32(v) {
  let n = v | 0;
  const out = [];
  while (true) {
    const b = n & 0x7f;
    n >>= 7;
    if ((n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

export function encStr(s) {
  const b = Buffer.from(s, "utf8");
  return [...encU32(b.length), ...b];
}

export function encVec(items) {
  const out = [...encU32(items.length)];
  for (const it of items) out.push(...it);
  return out;
}

export function encSection(id, payload) {
  return [id, ...encU32(payload.length), ...payload];
}

function encMemArg(align, memidx, offset = 0n) {
  if (memidx === 0) return [...encU32(align), ...encU64(offset)];
  return [...encU32(align | 0x40), ...encU32(memidx), ...encU64(offset)];
}

class Reader {
  constructor(buf) { this.buf = buf; this.pos = 0; }
  eof() { return this.pos >= this.buf.length; }
  u8() {
    if (this.pos >= this.buf.length) throw new RewriteError("REJECT_MALFORMED_WASM", "unexpected EOF");
    return this.buf[this.pos++];
  }
  bytes(n) {
    if (this.pos + n > this.buf.length) throw new RewriteError("REJECT_MALFORMED_WASM", "truncated slice");
    const s = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }
  u32() {
    let result = 0, shift = 0;
    while (true) {
      const b = this.u8();
      result |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return result >>> 0;
      shift += 7;
      if (shift > 35) throw new RewriteError("REJECT_MALFORMED_WASM", "u32 LEB overflow");
    }
  }
  u64() {
    let result = 0n, shift = 0n;
    while (true) {
      const b = this.u8();
      result |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return result;
      shift += 7n;
      if (shift > 70n) throw new RewriteError("REJECT_MALFORMED_WASM", "u64 LEB overflow");
    }
  }
  s33() {
    let result = 0n, shift = 0n, b = 0;
    while (true) {
      b = this.u8();
      result |= BigInt(b & 0x7f) << shift;
      shift += 7n;
      if ((b & 0x80) === 0) break;
      if (shift > 40n) throw new RewriteError("REJECT_MALFORMED_WASM", "s33 LEB overflow");
    }
    if (shift < 64n && (b & 0x40) !== 0) result |= -(1n << shift);
    return result;
  }
  str() {
    const n = this.u32();
    return Buffer.from(this.bytes(n)).toString("utf8");
  }
  readMemArg() {
    const alignRaw = this.u32();
    const hasMemIdx = (alignRaw & 0x40) !== 0;
    const align = alignRaw & ~0x40;
    const memidx = hasMemIdx ? this.u32() : 0;
    const offset = this.u64();
    return { alignRaw, align, hasMemIdx, memidx, offset };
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
      else if (op === 0x6a || op === 0x6b || op === 0x6c || op === 0x7c || op === 0x7d || op === 0x7e) {
        /* extended const op */
      } else {
        throw new RewriteError("REJECT_MALFORMED_WASM", `unsupported init expr op 0x${op.toString(16)}`);
      }
    }
    return this.buf.subarray(start, this.pos);
  }
}

export function parseSections(bytes) {
  if (bytes.length < 8 ||
      bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d ||
      bytes[4] !== 0x01 || bytes[5] !== 0x00 || bytes[6] !== 0x00 || bytes[7] !== 0x00) {
    throw new RewriteError("REJECT_MALFORMED_WASM", "bad wasm magic/version");
  }
  const r = new Reader(bytes);
  r.pos = 8;
  const sections = [];
  while (!r.eof()) {
    const id = r.u8();
    const size = r.u32();
    const data = r.bytes(size);
    sections.push({ id, data });
  }
  return sections;
}

function readLimits(r) {
  const flags = r.u8();
  const is64 = (flags & 0x04) !== 0;
  const hasMax = (flags & 0x01) !== 0;
  const min = is64 ? r.u64() : BigInt(r.u32());
  const max = hasMax ? (is64 ? r.u64() : BigInt(r.u32())) : null;
  return { flags, is64, hasMax, min, max };
}

function parseTypes(data) {
  const r = new Reader(data);
  const count = r.u32();
  const types = [];
  for (let i = 0; i < count; i++) {
    const form = r.u8();
    if (form !== TYPE_FUNC) throw new RewriteError("REJECT_UNSUPPORTED_OP", `non-func type form 0x${form.toString(16)}`);
    const params = [...r.bytes(r.u32())];
    const results = [...r.bytes(r.u32())];
    types.push({ params, results });
  }
  return types;
}

function parseImports(data) {
  const r = new Reader(data);
  const count = r.u32();
  const imports = [];
  for (let i = 0; i < count; i++) {
    const mod = r.str();
    const name = r.str();
    const kind = r.u8();
    const rawStart = r.pos;
    let desc = {};
    if (kind === 0) desc = { typeIdx: r.u32() };
    else if (kind === 1) desc = { elemType: r.u8(), limits: readLimits(r) };
    else if (kind === 2) desc = { limits: readLimits(r) };
    else if (kind === 3) desc = { valType: r.u8(), mut: r.u8() };
    else throw new RewriteError("REJECT_UNEXPECTED_IMPORT", `unsupported import kind ${kind}`);
    imports.push({ mod, name, kind, desc, rawDesc: data.subarray(rawStart, r.pos) });
  }
  return imports;
}

function parseFuncs(data) {
  const r = new Reader(data);
  const n = r.u32();
  const list = [];
  for (let i = 0; i < n; i++) list.push(r.u32());
  return list;
}

function parseGlobals(data) {
  const r = new Reader(data);
  const n = r.u32();
  const list = [];
  for (let i = 0; i < n; i++) {
    const valType = r.u8();
    const mut = r.u8();
    const init = r.skipInitExpr();
    list.push({ valType, mut, init });
  }
  return list;
}

function parseExports(data) {
  const r = new Reader(data);
  const n = r.u32();
  const list = [];
  for (let i = 0; i < n; i++) list.push({ name: r.str(), kind: r.u8(), idx: r.u32() });
  return list;
}

function parseElements(data) {
  const r = new Reader(data);
  const n = r.u32();
  const items = [];
  for (let i = 0; i < n; i++) {
    const flags = r.u32();
    const elem = { flags };
    if (flags === 0) {
      elem.offsetExpr = r.skipInitExpr();
      const m = r.u32();
      elem.funcIdxs = [];
      for (let j = 0; j < m; j++) elem.funcIdxs.push(r.u32());
    } else if (flags === 1 || flags === 3) {
      elem.elemKind = r.u8();
      const m = r.u32();
      elem.funcIdxs = [];
      for (let j = 0; j < m; j++) elem.funcIdxs.push(r.u32());
    } else if (flags === 2) {
      elem.tableIdx = r.u32();
      elem.offsetExpr = r.skipInitExpr();
      elem.elemKind = r.u8();
      const m = r.u32();
      elem.funcIdxs = [];
      for (let j = 0; j < m; j++) elem.funcIdxs.push(r.u32());
    } else {
      throw new RewriteError("REJECT_UNSUPPORTED_OP", `element flags ${flags} not supported`);
    }
    items.push(elem);
  }
  return items;
}

function parseData(data) {
  const r = new Reader(data);
  const n = r.u32();
  const segs = [];
  for (let i = 0; i < n; i++) {
    const flags = r.u32();
    let memidx = 0;
    let offsetExpr = null;
    if (flags === 0) offsetExpr = r.skipInitExpr();
    else if (flags === 1) { /* passive */ }
    else if (flags === 2) { memidx = r.u32(); offsetExpr = r.skipInitExpr(); }
    else throw new RewriteError("REJECT_MALFORMED_WASM", `unknown data segment flags ${flags}`);
    const init = r.bytes(r.u32());
    segs.push({ flags, memidx, offsetExpr, init });
  }
  return segs;
}

function parseCodeBodies(data) {
  const r = new Reader(data);
  const n = r.u32();
  const bodies = [];
  for (let i = 0; i < n; i++) {
    const bodyBytes = r.bytes(r.u32());
    const br = new Reader(bodyBytes);
    const ldc = br.u32();
    const locals = [];
    for (let j = 0; j < ldc; j++) locals.push({ count: br.u32(), type: br.u8() });
    bodies.push({ locals, expr: bodyBytes.subarray(br.pos) });
  }
  return bodies;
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
  return L;
}

function processExpr(expr, funcIdx, opts) {
  const r = new Reader(expr);
  const out = opts ? [] : null;
  const emit = (arr) => { if (out) for (const b of arr) out.push(b); };
  const stats = { mem0Ops: 0, mem1Loads: 0, mem1Stores: 0 };

  while (!r.eof()) {
    const opStart = r.pos;
    const op = r.u8();
    if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0b || op === 0x0f || op === 0x1a || op === 0x1b) {
      emit([op]);
    } else if (op === 0x02 || op === 0x03 || op === 0x04) {
      const btStart = r.pos; r.s33();
      emit([op, ...expr.subarray(btStart, r.pos)]);
    } else if (op === 0x0c || op === 0x0d) {
      emit([op, ...encU32(r.u32())]);
    } else if (op === 0x0e) {
      const n = r.u32();
      const targets = [];
      for (let i = 0; i < n; i++) targets.push(r.u32());
      const def = r.u32();
      emit([op, ...encU32(n), ...targets.flatMap(encU32), ...encU32(def)]);
    } else if (op === 0x10) {
      const idx = r.u32();
      emit([op, ...encU32(opts ? opts.remapFuncIdx(idx) : idx)]);
    } else if (op === 0x11) {
      emit([op, ...encU32(r.u32()), ...encU32(r.u32())]);
    } else if (op === 0x1c) {
      const n = r.u32();
      emit([op, ...encU32(n), ...r.bytes(n)]);
    } else if (op >= 0x20 && op <= 0x26) {
      emit([op, ...encU32(r.u32())]);
    } else if (ALL_MEM_LOAD_STORE_OPS.has(op)) {
      const ma = r.readMemArg();
      if (ma.memidx > 1) {
        throw new RewriteError("REJECT_UNSUPPORTED_OP", `memidx ${ma.memidx} >= 2 unsupported`, { op, memidx: ma.memidx, funcIdx });
      }
      if (ma.memidx === 0) {
        stats.mem0Ops++;
        if (opts) emit([op, ...encMemArg(ma.align, opts.privateMemIdx, ma.offset)]);
      } else {
        if (ALLOWED_MEM1_LOADS.has(op)) {
          const info = ALLOWED_MEM1_LOADS.get(op);
          stats.mem1Loads++;
          if (opts) emit(opts.emitLoad(info, ma.offset));
        } else if (ALLOWED_MEM1_STORES.has(op)) {
          const info = ALLOWED_MEM1_STORES.get(op);
          stats.mem1Stores++;
          if (opts) emit(opts.emitStore(info, ma.offset));
        } else {
          throw new RewriteError("REJECT_UNSUPPORTED_OP", `non-integer load/store 0x${op.toString(16)} on memory 1`, { op, memidx: 1, funcIdx });
        }
      }
    } else if (op === 0x3f || op === 0x40) {
      const memidx = r.u32();
      if (memidx !== 0) {
        throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.${op === 0x3f ? "size" : "grow"} on memory ${memidx} rejected`, { op, memidx, funcIdx });
      }
      stats.mem0Ops++;
      if (opts) emit([op, ...encU32(opts.privateMemIdx)]);
    } else if (op === 0x41) {
      const s = r.pos; r.s33(); emit([op, ...expr.subarray(s, r.pos)]);
    } else if (op === 0x42) {
      const s = r.pos; r.u64(); emit([op, ...expr.subarray(s, r.pos)]);
    } else if (op === 0x43) {
      emit([op, ...r.bytes(4)]);
    } else if (op === 0x44) {
      emit([op, ...r.bytes(8)]);
    } else if ((op >= 0x45 && op <= 0xc4) || op === 0xd1) {
      emit([op]);
    } else if (op === 0xd0) {
      emit([op, r.u8()]);
    } else if (op === 0xd2) {
      const idx = r.u32();
      emit([op, ...encU32(opts ? opts.remapFuncIdx(idx) : idx)]);
    } else if (op === 0xfc) {
      const sub = r.u32();
      if (sub <= 7) emit([0xfc, ...encU32(sub)]);
      else if (sub === 8) {
        const dataIdx = r.u32(), memidx = r.u32();
        if (memidx !== 0) throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.init on memory ${memidx} rejected`);
        stats.mem0Ops++;
        if (opts) emit([0xfc, ...encU32(sub), ...encU32(dataIdx), ...encU32(opts.privateMemIdx)]);
      } else if (sub === 9) {
        emit([0xfc, ...encU32(sub), ...encU32(r.u32())]);
      } else if (sub === 10) {
        const dstMem = r.u32(), srcMem = r.u32();
        if (dstMem !== 0 || srcMem !== 0) throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.copy involving ${dstMem}/${srcMem} rejected`);
        stats.mem0Ops++;
        if (opts) emit([0xfc, ...encU32(sub), ...encU32(opts.privateMemIdx), ...encU32(opts.privateMemIdx)]);
      } else if (sub === 11) {
        const memidx = r.u32();
        if (memidx !== 0) throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.fill on memory ${memidx} rejected`);
        stats.mem0Ops++;
        if (opts) emit([0xfc, ...encU32(sub), ...encU32(opts.privateMemIdx)]);
      } else if (sub === 12 || sub === 14) {
        emit([0xfc, ...encU32(sub), ...encU32(r.u32()), ...encU32(r.u32())]);
      } else if (sub === 13 || sub === 15 || sub === 16 || sub === 17) {
        emit([0xfc, ...encU32(sub), ...encU32(r.u32())]);
      } else {
        throw new RewriteError("REJECT_UNSUPPORTED_OP", `unsupported 0xfc sub-opcode ${sub}`);
      }
    } else if (op === 0xfd) {
      const sub = r.u32();
      throw new RewriteError("REJECT_UNSUPPORTED_OP", `SIMD opcode 0xfd ${sub} rejected before load`, { op: 0xfd, sub, funcIdx });
    } else if (op === 0xfe) {
      const sub = r.u32();
      throw new RewriteError("REJECT_UNSUPPORTED_OP", `atomic opcode 0xfe ${sub} rejected before load`, { op: 0xfe, sub, funcIdx });
    } else {
      throw new RewriteError("REJECT_UNSUPPORTED_OP", `unsupported opcode 0x${op.toString(16)} rejected before load`, { op, funcIdx });
    }
    void opStart;
  }
  return { expr: out ? Uint8Array.from(out) : null, stats };
}

export function validateAndInspect(wasmBytes, opts = {}) {
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  const sections = parseSections(bytes);
  let types = [], imports = [], funcs = [], globals = [], exports = [], elements = [], dataSegs = [], codeBodies = [];
  let hasStart = false, localMemCount = 0;

  for (const s of sections) {
    if (s.id === 1) types = parseTypes(s.data);
    else if (s.id === 2) imports = parseImports(s.data);
    else if (s.id === 3) funcs = parseFuncs(s.data);
    else if (s.id === 5) localMemCount = new Reader(s.data).u32();
    else if (s.id === 6) globals = parseGlobals(s.data);
    else if (s.id === 7) exports = parseExports(s.data);
    else if (s.id === 8) hasStart = true;
    else if (s.id === 9) elements = parseElements(s.data);
    else if (s.id === 10) codeBodies = parseCodeBodies(s.data);
    else if (s.id === 11) dataSegs = parseData(s.data);
  }
  if (hasStart) throw new RewriteError("REJECT_START_SECTION", "start section forbidden before verification");

  let rawMem1ImportIdx = -1;
  let importedPrivateMem = null;
  for (let i = 0; i < imports.length; i++) {
    const imp = imports[i];
    if (imp.kind === 2 && imp.mod === RAW_MEM_MODULE && imp.name === RAW_MEM_NAME) {
      if (rawMem1ImportIdx >= 0) throw new RewriteError("REJECT_UNEXPECTED_IMPORT", "duplicate kwfex_guestva_raw.mem import");
      rawMem1ImportIdx = i;
    } else if (
      imp.kind === 2 &&
      opts.allowImportedPrivateMem &&
      !importedPrivateMem &&
      imp.mod === opts.allowImportedPrivateMem.mod &&
      imp.name === opts.allowImportedPrivateMem.name
    ) {
      importedPrivateMem = imp;
    } else {
      throw new RewriteError("REJECT_UNEXPECTED_IMPORT", `unexpected import "${imp.mod}"."${imp.name}" (kind=${imp.kind})`);
    }
  }
  const totalPrivateMems = localMemCount + (importedPrivateMem ? 1 : 0);
  if (totalPrivateMems !== 1) {
    throw new RewriteError("REJECT_MALFORMED_WASM", `expected exactly 1 private memory, got ${totalPrivateMems}`);
  }
  for (const ds of dataSegs) {
    if (ds.flags !== 1 && ds.memidx !== 0) {
      throw new RewriteError("REJECT_GUESTVA_DATA_INIT", `active data segment targets memory ${ds.memidx}`);
    }
  }
  if (funcs.length !== codeBodies.length) {
    throw new RewriteError("REJECT_MALFORMED_WASM", "function/code count mismatch");
  }
  const totalStats = { mem0Ops: 0, mem1Loads: 0, mem1Stores: 0 };
  for (let i = 0; i < codeBodies.length; i++) {
    const res = processExpr(codeBodies[i].expr, i, null);
    totalStats.mem0Ops += res.stats.mem0Ops;
    totalStats.mem1Loads += res.stats.mem1Loads;
    totalStats.mem1Stores += res.stats.mem1Stores;
  }
  return {
    sections, types, imports, funcs, globals, exports, elements, dataSegs, codeBodies,
    rawMem1ImportIdx, importedPrivateMem, localMemCount, stats: totalStats,
  };
}

function findOrAddType(types, params, results) {
  for (let i = 0; i < types.length; i++) {
    const t = types[i];
    if (t.params.length === params.length && t.results.length === results.length &&
        t.params.every((v, k) => v === params[k]) &&
        t.results.every((v, k) => v === results[k])) return i;
  }
  types.push({ params, results });
  return types.length - 1;
}

function encFuncBody(locals, expr) {
  const localVec = encVec(locals.map((l) => [...encU32(l.count), l.type]));
  const full = [...localVec, ...expr];
  return [...encU32(full.length), ...full];
}

function rewriteDataSection(dataSegs, privateMemIdx) {
  if (dataSegs.length === 0) return null;
  const items = dataSegs.map((ds) => {
    if (ds.flags === 1) return [0x01, ...encVec([...ds.init].map((b) => [b]))];
    if (privateMemIdx === 0 && ds.flags === 0) {
      return [0x00, ...ds.offsetExpr, ...encU32(ds.init.length), ...ds.init];
    }
    /* Explicit flags=2 active data targeting privateMemIdx (NEVER backing!). */
    return [0x02, ...encU32(privateMemIdx), ...ds.offsetExpr, ...encU32(ds.init.length), ...ds.init];
  });
  return encSection(11, encVec(items));
}

function bumpGlobal(gIdx) {
  return [0x23, ...encU32(gIdx), 0x42, 0x01, 0x7c, 0x24, ...encU32(gIdx)];
}

/**
 * Post-emit structural verifier: proves zero silent memory shifts, zero raw
 * unguarded backing accesses, zero active data or exports targeting backing,
 * and zero remaining kwfex_guestva_raw.mem imports.
 */
export function verifyEmittedModule(emittedBytes, spec) {
  const sections = parseSections(emittedBytes);
  let imports = [], exports = [], dataSegs = [], codeBodies = [], funcs = [];
  let localMemCount = 0;
  for (const s of sections) {
    if (s.id === 2) imports = parseImports(s.data);
    else if (s.id === 3) funcs = parseFuncs(s.data);
    else if (s.id === 5) localMemCount = new Reader(s.data).u32();
    else if (s.id === 7) exports = parseExports(s.data);
    else if (s.id === 10) codeBodies = parseCodeBodies(s.data);
    else if (s.id === 11) dataSegs = parseData(s.data);
  }
  const importedMemCount = imports.filter((i) => i.kind === 2).length;
  const importedFuncCount = imports.filter((i) => i.kind === 0).length;
  if (imports.some((i) => i.mod === RAW_MEM_MODULE)) {
    throw new RewriteError("VERIFY_RAW_IMPORT_REMAINS", "kwfex_guestva_raw import leaked into output");
  }
  if (spec.mode === "D") {
    if (importedMemCount + localMemCount !== 2) {
      throw new RewriteError("VERIFY_MEM_COUNT", `D mode expects 2 memories, got ${importedMemCount}+${localMemCount}`);
    }
    for (const ds of dataSegs) {
      if (ds.flags !== 1 && ds.memidx !== spec.privateMemIdx) {
        throw new RewriteError("VERIFY_DATA_ON_BACKING", `active data segment targets mem ${ds.memidx}, expected private ${spec.privateMemIdx}`);
      }
    }
    for (const ex of exports) {
      if (ex.kind === 2 && ex.idx !== spec.privateMemIdx) {
        throw new RewriteError("VERIFY_EXPORT_BACKING", `exported memory "${ex.name}" targets mem ${ex.idx}, expected private ${spec.privateMemIdx}`);
      }
    }
    const allowedBackingFuncs = new Set(spec.inlineHelperDefIdxs);
    let backingLoads = 0, backingStores = 0, privateOps = 0;
    for (let i = 0; i < codeBodies.length; i++) {
      const r = new Reader(codeBodies[i].expr);
      while (!r.eof()) {
        const op = r.u8();
        if (op === 0x02 || op === 0x03 || op === 0x04) r.s33();
        else if (op === 0x0c || op === 0x0d || op === 0x10 || op === 0xd2 || (op >= 0x20 && op <= 0x26)) r.u32();
        else if (op === 0x0e) { const n = r.u32(); for (let k = 0; k < n; k++) r.u32(); r.u32(); }
        else if (op === 0x11) { r.u32(); r.u32(); }
        else if (op === 0x1c) { r.bytes(r.u32()); }
        else if (op === 0x41) r.s33();
        else if (op === 0x42) r.u64();
        else if (op === 0x43) r.bytes(4);
        else if (op === 0x44) r.bytes(8);
        else if (op === 0xd0) r.u8();
        else if (op === 0x3f || op === 0x40) {
          const m = r.u32();
          if (m !== spec.privateMemIdx) throw new RewriteError("VERIFY_BACKING_SIZE_GROW", `size/grow targets backing mem ${m}`);
          privateOps++;
        } else if (ALL_MEM_LOAD_STORE_OPS.has(op)) {
          const ma = r.readMemArg();
          if (ma.memidx === spec.backingMemIdx) {
            if (!allowedBackingFuncs.has(i)) {
              throw new RewriteError("VERIFY_UNGUARDED_BACKING_ACCESS", `func def[${i}] accesses backing mem ${ma.memidx}`);
            }
            if (op >= 0x36) backingStores++;
            else backingLoads++;
          } else if (ma.memidx === spec.privateMemIdx) {
            privateOps++;
          } else {
            throw new RewriteError("VERIFY_BAD_MEMIDX", `unexpected memidx ${ma.memidx}`);
          }
        } else if (op === 0xfc) {
          const sub = r.u32();
          if (sub === 8) { r.u32(); const m = r.u32(); if (m !== spec.privateMemIdx) throw new RewriteError("VERIFY_BACKING_BULK", "memory.init targets backing"); privateOps++; }
          else if (sub === 9 || sub === 13 || (sub >= 15 && sub <= 17)) r.u32();
          else if (sub === 10) { const d = r.u32(), s = r.u32(); if (d !== spec.privateMemIdx || s !== spec.privateMemIdx) throw new RewriteError("VERIFY_BACKING_BULK", "memory.copy targets backing"); privateOps++; }
          else if (sub === 11) { const m = r.u32(); if (m !== spec.privateMemIdx) throw new RewriteError("VERIFY_BACKING_BULK", "memory.fill targets backing"); privateOps++; }
          else if (sub === 12 || sub === 14) { r.u32(); r.u32(); }
        }
      }
    }
    return {
      ok: true,
      importedMemCount,
      localMemCount,
      importedFuncCount,
      definedFuncCount: funcs.length,
      backingDirectLoads: backingLoads,
      backingDirectStores: backingStores,
      privateMemOps: privateOps,
    };
  }
  return {
    ok: true,
    importedMemCount,
    localMemCount,
    importedFuncCount,
    definedFuncCount: funcs.length,
    backingDirectLoads: 0,
    backingDirectStores: 0,
    privateMemOps: null,
  };
}

function buildModule({ info, mode, tlbLayout, emitCounters, wrapUserExports }) {
  const L = validateTlbLayout(tlbLayout);
  const isD = mode === "D";
  const isMem64 = L.backingMemType === "memory64";
  const types = info.types.map((t) => ({ params: [...t.params], results: [...t.results] }));

  /* Exact memory index assignment (WebAssembly Spec §2.5.3). */
  const hasImportedPrivate = Boolean(info.importedPrivateMem);
  const privateMemIdx = isD ? (hasImportedPrivate ? 0 : 1) : 0;
  const backingMemIdx = isD ? (hasImportedPrivate ? 1 : 0) : -1;

  const newImports = [];
  if (hasImportedPrivate) {
    newImports.push([
      ...encStr(info.importedPrivateMem.mod),
      ...encStr(info.importedPrivateMem.name),
      0x02,
      ...info.importedPrivateMem.rawDesc,
    ]);
  }
  if (isD) {
    const flags = isMem64 ? 0x04 : 0x00;
    newImports.push([
      ...encStr(L.backingMemModule),
      ...encStr(L.backingMemName),
      0x02,
      flags,
      0x00, /* min 0 pages */
    ]);
  }

  /* Checked resolver imports (exact #92 contract + 3 TLB binding imports for D). */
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
  if (isD) {
    resolverSpecs.push(
      { name: L.tlbReadBaseImport,     params: [], results: [VAL_I64] },
      { name: L.tlbWriteBaseImport,    params: [], results: [VAL_I64] },
      { name: L.tlbContextValidImport, params: [], results: [VAL_I32] },
    );
  }
  const resIdx = {};
  for (let i = 0; i < resolverSpecs.length; i++) {
    const sp = resolverSpecs[i];
    const tIdx = findOrAddType(types, sp.params, sp.results);
    resIdx[sp.name] = i;
    newImports.push([...encStr(L.resolverModule), ...encStr(sp.name), 0x00, ...encU32(tIdx)]);
  }
  const funcShift = resolverSpecs.length;

  /* Private globals: $kw_fault (i32), plus D hoisted transient TLB globals + optional counters. */
  const globals = info.globals.map((g) => ({ ...g }));
  const addGlobal = (valType, initBytes) => {
    const idx = globals.length;
    globals.push({ valType, mut: 1, init: Uint8Array.from(initBytes) });
    return idx;
  };
  const faultGlobalIdx = addGlobal(VAL_I32, [0x41, 0x00, 0x0b]);
  const tlbRGlobalIdx = isD ? addGlobal(VAL_I64, [0x42, 0x00, 0x0b]) : -1;
  const tlbWGlobalIdx = isD ? addGlobal(VAL_I64, [0x42, 0x00, 0x0b]) : -1;
  const tlbValidGlobalIdx = isD ? addGlobal(VAL_I32, [0x41, 0x00, 0x0b]) : -1;
  const cnt = isD && emitCounters ? {
    readHits: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    writeHits: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    slowFills: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    codeSlowWrites: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    crossPageOps: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
    overflowFaults: addGlobal(VAL_I64, [0x42, 0x00, 0x0b]),
  } : null;

  const funcs = [...info.funcs];
  const nextFuncIdx = () => funcShift + funcs.length;
  const extraBodies = [];
  const inlineHelperDefIdxs = [];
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

  const emitBackingAddrPrep = (localIdx, sizeBytes) => {
    if (isMem64) return [0x20, ...encU32(localIdx)];
    void sizeBytes;
    return [0x20, ...encU32(localIdx), 0xa7 /* i32.wrap_i64 */];
  };
  const emitWasm32BoundsCheck = (localIdx, sizeBytes) => {
    if (isMem64) return [];
    const maxStart = BigInt(0xffffffff) - BigInt(sizeBytes - 1);
    return [0x20, ...encU32(localIdx), 0x42, ...encS64(maxStart), 0x58 /* i64.le_u */];
  };

  for (const lk of loadKinds) {
    const tIdx = findOrAddType(types, [VAL_I64, VAL_I64], [lk.res]);
    hIdx["ld_" + lk.kind] = nextFuncIdx();
    if (isD) inlineHelperDefIdxs.push(funcs.length);
    funcs.push(tIdx);
    const zeroConst = lk.res === VAL_I64 ? [0x42, 0x00] : [0x41, 0x00];
    const expr = [
      /* if ($kw_fault != 0) return 0; */
      0x23, ...encU32(faultGlobalIdx),
      0x04, 0x40, ...zeroConst, 0x0f, 0x0b,
      /* eff (l2) = va (l0) + off (l1); overflow check */
      0x20, 0x00, 0x20, 0x01, 0x7c, 0x22, 0x02,
      0x20, 0x00, 0x54,
      0x04, 0x40,
        ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
        0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), ...zeroConst, 0x0f,
      0x0b,
    ];
    if (lk.size > 1) {
      /* width wraparound check: eff + (size - 1) <u eff -> overflow fault */
      expr.push(
        0x20, 0x02, 0x42, ...encS64(BigInt(lk.size - 1)), 0x7c,
        0x20, 0x02, 0x54,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), ...zeroConst, 0x0f,
        0x0b,
      );
    }
    if (isD) {
      /* D inline paged FastMem hit path (l5=pageOff, l6=vpn, l7=entryAddr, l8=tag, l9=hostIdx) */
      expr.push(
        /* pageOff = eff & pageMask; vpn = eff >> pageShift */
        0x20, 0x02, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x05,
        0x20, 0x02, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x06,
        /* if ($kw_tlb_valid != 0 && $kw_tlb_r != 0 && pageOff + size <= pageSize) */
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbRGlobalIdx), 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, 0x05, 0x42, ...encS64(BigInt(lk.size)), 0x7c,
            0x42, ...encS64(pageSizeBig), 0x58 /* i64.le_u */,
            0x04, 0x40,
              /* entryAddr = tlb_r + ((vpn & indexMask) << 4) */
              0x23, ...encU32(tlbRGlobalIdx),
              0x20, 0x06, 0x42, ...encS64(indexMaskBig), 0x83,
              0x42, 0x04, 0x86, 0x7c, 0x21, 0x07,
              /* (wasm32 guard if needed) */
              ...(isMem64 ? [] : [...emitWasm32BoundsCheck(7, 16), 0x04, 0x40]),
              /* tag = i64.load(backing, entryAddr + 0) */
              ...emitBackingAddrPrep(7, 16), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x08,
              /* Unmasked exact equality: tag == vpn */
              0x20, 0x08, 0x20, 0x06, 0x51,
              0x04, 0x40,
                /* hostIdx = eff + i64.load(backing, entryAddr + 8) */
                0x20, 0x02,
                ...emitBackingAddrPrep(7, 16), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
                0x7c, 0x21, 0x09,
                ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, lk.size), 0x04, 0x40]),
                ...(cnt ? bumpGlobal(cnt.readHits) : []),
                ...emitBackingAddrPrep(9, lk.size),
                lk.op, ...encMemArg(lk.align, backingMemIdx, 0n),
                0x0f,
                ...(isMem64 ? [] : [0x0b]),
              0x0b,
              ...(isMem64 ? [] : [0x0b]),
            0x0b,
          0x0b,
        0x0b,
      );
      if (cnt) {
        /* Slow-path classification (purely diagnostic) */
        expr.push(
          0x20, 0x05, 0x42, ...encS64(BigInt(lk.size)), 0x7c,
          0x42, ...encS64(pageSizeBig), 0x56 /* i64.gt_u */,
          0x04, 0x40, ...bumpGlobal(cnt.crossPageOps), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
        );
      }
    }
    /* C checked slow path */
    expr.push(
      0x20, 0x02, 0x10, ...encU32(resIdx[lk.imp]), 0x21, 0x03,
      0x10, ...encU32(resIdx.last_status), 0x22, 0x04,
      0x04, 0x40, 0x20, 0x04, 0x24, ...encU32(faultGlobalIdx), ...zeroConst, 0x0f, 0x0b,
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
      /* if ($kw_fault != 0) return; */
      0x23, ...encU32(faultGlobalIdx),
      0x04, 0x40, 0x0f, 0x0b,
      /* eff (l3) = va (l0) + off (l2); overflow check */
      0x20, 0x00, 0x20, 0x02, 0x7c, 0x22, 0x03,
      0x20, 0x00, 0x54,
      0x04, 0x40,
        ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
        0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), 0x0f,
      0x0b,
    ];
    if (sk.size > 1) {
      expr.push(
        0x20, 0x03, 0x42, ...encS64(BigInt(sk.size - 1)), 0x7c,
        0x20, 0x03, 0x54,
        0x04, 0x40,
          ...(cnt ? bumpGlobal(cnt.overflowFaults) : []),
          0x41, 0x03, 0x24, ...encU32(faultGlobalIdx), 0x0f,
        0x0b,
      );
    }
    if (isD) {
      /* l5=pageOff, l6=vpn, l7=entryAddr, l8=tag, l9=hostIdx */
      expr.push(
        0x20, 0x03, 0x42, ...encS64(pageMask), 0x83, 0x21, 0x05,
        0x20, 0x03, 0x42, ...encS64(pageShiftBig), 0x88, 0x21, 0x06,
        /* Initialize tag=0 so code-page slow-write counter never reads stale data */
        0x42, 0x00, 0x21, 0x08,
        0x23, ...encU32(tlbValidGlobalIdx),
        0x04, 0x40,
          0x23, ...encU32(tlbWGlobalIdx), 0x42, 0x00, 0x52,
          0x04, 0x40,
            0x20, 0x05, 0x42, ...encS64(BigInt(sk.size)), 0x7c,
            0x42, ...encS64(pageSizeBig), 0x58 /* i64.le_u */,
            0x04, 0x40,
              0x23, ...encU32(tlbWGlobalIdx),
              0x20, 0x06, 0x42, ...encS64(indexMaskBig), 0x83,
              0x42, 0x04, 0x86, 0x7c, 0x21, 0x07,
              ...(isMem64 ? [] : [...emitWasm32BoundsCheck(7, 16), 0x04, 0x40]),
              ...emitBackingAddrPrep(7, 16), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryTagOffset)), 0x21, 0x08,
              /* CRITICAL: Unmasked exact equality — NEVER mask off code_flag (1<<63)! */
              0x20, 0x08, 0x20, 0x06, 0x51,
              0x04, 0x40,
                0x20, 0x03,
                ...emitBackingAddrPrep(7, 16), 0x29, ...encMemArg(3, backingMemIdx, BigInt(L.entryAddOffset)),
                0x7c, 0x21, 0x09,
                ...(isMem64 ? [] : [...emitWasm32BoundsCheck(9, sk.size), 0x04, 0x40]),
                ...(cnt ? bumpGlobal(cnt.writeHits) : []),
                ...emitBackingAddrPrep(9, sk.size),
                0x20, 0x01,
                sk.op, ...encMemArg(sk.align, backingMemIdx, 0n),
                0x0f,
                ...(isMem64 ? [] : [0x0b]),
              0x0b,
              ...(isMem64 ? [] : [0x0b]),
            0x0b,
          0x0b,
        0x0b,
      );
      if (cnt) {
        /* Slow-path classification (purely diagnostic — code_flag inspected AFTER miss decision!) */
        expr.push(
          0x20, 0x05, 0x42, ...encS64(BigInt(sk.size)), 0x7c,
          0x42, ...encS64(pageSizeBig), 0x56 /* i64.gt_u */,
          0x04, 0x40,
            ...bumpGlobal(cnt.crossPageOps),
          0x05,
            0x20, 0x08, 0x42, ...encS64(codeFlagSigned), 0x83, 0x42, 0x00, 0x52,
            0x20, 0x08, 0x42, ...encS64(notCodeFlagSigned), 0x83, 0x20, 0x06, 0x51,
            0x71 /* i32.and */,
            0x04, 0x40, ...bumpGlobal(cnt.codeSlowWrites), 0x05, ...bumpGlobal(cnt.slowFills), 0x0b,
          0x0b,
        );
      }
    }
    /* C checked slow path */
    expr.push(
      0x20, 0x03, 0x20, 0x01, 0x10, ...encU32(resIdx[sk.imp]), 0x22, 0x04,
      0x04, 0x40, 0x20, 0x04, 0x24, ...encU32(faultGlobalIdx), 0x0b,
      0x0b,
    );
    extraBodies.push({
      locals: isD
        ? [{ count: 1, type: VAL_I64 }, { count: 1, type: VAL_I32 }, { count: 5, type: VAL_I64 }]
        : [{ count: 1, type: VAL_I64 }, { count: 1, type: VAL_I32 }],
      expr,
    });
  }

  /* Rewrite all original defined function bodies (explicit privateMemIdx rewrite!). */
  const rewriteOpts = {
    privateMemIdx,
    remapFuncIdx: (idx) => idx + funcShift,
    emitLoad: (ld, offset) => {
      const seq = [0x42, ...encS64(BigInt.asIntN(64, offset)), 0x10, ...encU32(hIdx["ld_" + ld.kind])];
      if (ld.ext === "i32_8s") seq.push(0x41, 24, 0x74, 0x41, 24, 0x75);
      else if (ld.ext === "i32_16s") seq.push(0x41, 16, 0x74, 0x41, 16, 0x75);
      else if (ld.ext === "i64_u") seq.push(0xad);
      else if (ld.ext === "i64_8s") seq.push(0xad, 0x42, 56, 0x86, 0x42, 56, 0x87);
      else if (ld.ext === "i64_16s") seq.push(0xad, 0x42, 48, 0x86, 0x42, 48, 0x87);
      else if (ld.ext === "i64_32s") seq.push(0xac);
      return seq;
    },
    emitStore: (st, offset) => {
      const seq = [];
      if (st.val === "i64" && st.kind !== "u64") seq.push(0xa7);
      seq.push(0x42, ...encS64(BigInt.asIntN(64, offset)), 0x10, ...encU32(hIdx["st_" + st.kind]));
      return seq;
    },
  };
  const rewrittenBodies = info.codeBodies.map((cb) => ({
    locals: cb.locals,
    expr: processExpr(cb.expr, -1, rewriteOpts).expr,
  }));

  /* Remap exports: functions shift by funcShift; exported memory targets privateMemIdx! */
  const exports = info.exports.map((e) => ({
    name: e.name,
    kind: e.kind,
    idx: e.kind === 0 ? e.idx + funcShift : e.kind === 2 ? privateMemIdx : e.idx,
  }));

  const outBaseExp = exports.find((e) => e.name === "kwfex_ft_out_base" && e.kind === 0);
  const shouldWrap = (e) => {
    if (e.kind !== 0) return false;
    if (e.name === "kwfex_ft_out_base" || e.name === "kwfex_ft_out_cap") return false;
    if (e.name.startsWith("kwfex_guestva_") || e.name.startsWith("kwfex_inline_")) return false;
    if (e.name.startsWith("kwfex_ft_")) return true;
    return wrapUserExports;
  };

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
    const entryHoist = isD ? [
      0x10, ...encU32(resIdx[L.tlbReadBaseImport]), 0x24, ...encU32(tlbRGlobalIdx),
      0x10, ...encU32(resIdx[L.tlbWriteBaseImport]), 0x24, ...encU32(tlbWGlobalIdx),
      0x10, ...encU32(resIdx[L.tlbContextValidImport]), 0x24, ...encU32(tlbValidGlobalIdx),
    ] : [];
    const exitClear = isD ? [
      0x42, 0x00, 0x24, ...encU32(tlbRGlobalIdx),
      0x42, 0x00, 0x24, ...encU32(tlbWGlobalIdx),
      0x41, 0x00, 0x24, ...encU32(tlbValidGlobalIdx),
    ] : [];

    if (isFtOut) {
      const rcLocal = fType.params.length;
      const baseLocal = rcLocal + 1;
      extraBodies.push({
        locals: [{ count: 2, type: VAL_I32 }],
        expr: [
          0x41, 0x00, 0x24, ...encU32(faultGlobalIdx),
          ...entryHoist,
          ...callArgs,
          0x10, ...encU32(origFnIdx),
          0x21, ...encU32(rcLocal),
          ...exitClear,
          0x23, ...encU32(faultGlobalIdx),
          0x04, 0x40,
            0x10, ...encU32(outBaseExp.idx),
            0x22, ...encU32(baseLocal),
            0x41, 0x00, 0x36, ...encMemArg(2, privateMemIdx, 0n),
            0x20, ...encU32(baseLocal),
            0x41, 0x00, 0x36, ...encMemArg(2, privateMemIdx, 4n),
            0x23, ...encU32(faultGlobalIdx),
            0x41, 0x05, 0x46,
            0x04, VAL_I32, 0x41, 0x03, 0x05, 0x41, 0x01, 0x0b,
            0x0f,
          0x0b,
          0x20, ...encU32(rcLocal),
          0x0b,
        ],
      });
    } else {
      const retLocals = fType.results.map((rt) => ({ count: 1, type: rt }));
      const saveRet = fType.results.map((_, i) => [0x21, ...encU32(fType.params.length + (fType.results.length - 1 - i))]).flat();
      const loadRet = fType.results.map((_, i) => [0x20, ...encU32(fType.params.length + i)]).flat();
      extraBodies.push({
        locals: retLocals,
        expr: [
          0x41, 0x00, 0x24, ...encU32(faultGlobalIdx),
          ...entryHoist,
          ...callArgs,
          0x10, ...encU32(origFnIdx),
          ...saveRet,
          ...exitClear,
          ...loadRet,
          0x0b,
        ],
      });
    }
    e.idx = wrapIdx;
  }

  /* Export fault helpers (+ D stats & layout introspection helpers). */
  const resetT = findOrAddType(types, [], []);
  const resetIdx = nextFuncIdx();
  funcs.push(resetT);
  extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x24, ...encU32(faultGlobalIdx), 0x0b] });
  exports.push({ name: "kwfex_guestva_reset_fault", kind: 0, idx: resetIdx });

  const codeT = findOrAddType(types, [], [VAL_I32]);
  const codeIdx = nextFuncIdx();
  funcs.push(codeT);
  extraBodies.push({ locals: [], expr: [0x23, ...encU32(faultGlobalIdx), 0x0b] });
  exports.push({ name: "kwfex_guestva_fault_code", kind: 0, idx: codeIdx });

  if (cnt) {
    const rStatsIdx = nextFuncIdx();
    funcs.push(resetT);
    extraBodies.push({
      locals: [],
      expr: [
        0x42, 0x00, 0x24, ...encU32(cnt.readHits),
        0x42, 0x00, 0x24, ...encU32(cnt.writeHits),
        0x42, 0x00, 0x24, ...encU32(cnt.slowFills),
        0x42, 0x00, 0x24, ...encU32(cnt.codeSlowWrites),
        0x42, 0x00, 0x24, ...encU32(cnt.crossPageOps),
        0x42, 0x00, 0x24, ...encU32(cnt.overflowFaults),
        0x0b,
      ],
    });
    exports.push({ name: "kwfex_inline_reset_stats", kind: 0, idx: rStatsIdx });

    const gStatT = findOrAddType(types, [VAL_I32], [VAL_I64]);
    const gStatIdx = nextFuncIdx();
    funcs.push(gStatT);
    const list = [cnt.readHits, cnt.writeHits, cnt.slowFills, cnt.codeSlowWrites, cnt.crossPageOps, cnt.overflowFaults];
    const gExpr = [];
    for (let k = 0; k < list.length; k++) {
      gExpr.push(0x20, 0x00, 0x41, ...encS32(k), 0x46, 0x04, 0x40, 0x23, ...encU32(list[k]), 0x0f, 0x0b);
    }
    gExpr.push(0x42, 0x00, 0x0b);
    extraBodies.push({ locals: [], expr: gExpr });
    exports.push({ name: "kwfex_inline_stats", kind: 0, idx: gStatIdx });
  }
  if (isD) {
    const infoT = findOrAddType(types, [VAL_I32], [VAL_I32]);
    const infoIdx = nextFuncIdx();
    funcs.push(infoT);
    const vals = [privateMemIdx, backingMemIdx, isMem64 ? 1 : 0, L.pageShift, L.dtlbEntries];
    const iExpr = [];
    for (let k = 0; k < vals.length; k++) {
      iExpr.push(0x20, 0x00, 0x41, ...encS32(k), 0x46, 0x04, 0x40, 0x41, ...encS32(vals[k]), 0x0f, 0x0b);
    }
    iExpr.push(0x41, ...encS32(-1), 0x0b);
    extraBodies.push({ locals: [], expr: iExpr });
    exports.push({ name: "kwfex_inline_layout_info", kind: 0, idx: infoIdx });
  }

  /* Rebuild Element section with shifted function indices. */
  const remappedElems = info.elements.map((el) => {
    const fidxs = el.funcIdxs.map((fi) => fi + funcShift);
    if (el.flags === 0) return [0x00, ...el.offsetExpr, ...encVec(fidxs.map(encU32))];
    if (el.flags === 1 || el.flags === 3) return [...encU32(el.flags), el.elemKind, ...encVec(fidxs.map(encU32))];
    return [...encU32(el.flags), ...encU32(el.tableIdx), ...el.offsetExpr, el.elemKind, ...encVec(fidxs.map(encU32))];
  });

  const outBytes = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  outBytes.push(...encSection(1, encVec(types.map((t) => [TYPE_FUNC, ...encVec(t.params.map((p) => [p])), ...encVec(t.results.map((r) => [r]))]))));
  outBytes.push(...encSection(2, encVec(newImports)));
  outBytes.push(...encSection(3, encVec(funcs.map(encU32))));
  const origTable = info.sections.find((s) => s.id === 4);
  if (origTable) outBytes.push(...encSection(4, [...origTable.data]));
  const origMem = info.sections.find((s) => s.id === 5);
  if (origMem) outBytes.push(...encSection(5, [...origMem.data]));
  outBytes.push(...encSection(6, encVec(globals.map((g) => [g.valType, g.mut, ...g.init]))));
  outBytes.push(...encSection(7, encVec(exports.map((e) => [...encStr(e.name), e.kind, ...encU32(e.idx)]))));
  if (remappedElems.length > 0) outBytes.push(...encSection(9, encVec(remappedElems)));
  const origDataCount = info.sections.find((s) => s.id === 12);
  if (origDataCount) outBytes.push(...encSection(12, [...origDataCount.data]));
  const allBodies = [...rewrittenBodies, ...extraBodies];
  outBytes.push(...encSection(10, encVec(allBodies.map((b) => encFuncBody(b.locals, b.expr)))));
  const dataSec = rewriteDataSection(info.dataSegs, privateMemIdx);
  if (dataSec) outBytes.push(...dataSec);

  const wasm = Uint8Array.from(outBytes);
  const verification = verifyEmittedModule(wasm, {
    mode,
    privateMemIdx,
    backingMemIdx,
    inlineHelperDefIdxs,
  });

  return {
    wasm,
    report: {
      mode,
      profile: L.profile,
      backingMemType: L.backingMemType,
      backingMemImport: isD ? `${L.backingMemModule}.${L.backingMemName}` : null,
      privateMemIdx,
      backingMemIdx,
      privateMemSource: hasImportedPrivate ? "imported" : "local_rewritten_0_to_1",
      resolverModule: L.resolverModule,
      resolverImportsAdded: resolverSpecs.map((s) => s.name),
      mem0PrivateOpsRewritten: info.stats.mem0Ops,
      mem1LoadsLowered: info.stats.mem1Loads,
      mem1StoresLowered: info.stats.mem1Stores,
      emitCounters: Boolean(cnt),
      faultGlobalIdx,
      verification,
      wasmBytes: wasm.length,
    },
  };
}

export function emitGuestVAVariants(wasmBytes, opts = {}) {
  const info = validateAndInspect(wasmBytes, opts);
  const cVariant = buildModule({
    info,
    mode: "C",
    tlbLayout: opts.tlbLayout,
    emitCounters: false,
    wrapUserExports: opts.wrapUserExports ?? false,
  });
  const dVariant = buildModule({
    info,
    mode: "D",
    tlbLayout: opts.tlbLayout,
    emitCounters: opts.emitCounters ?? true,
    wrapUserExports: opts.wrapUserExports ?? true,
  });
  return { c: cVariant, d: dVariant };
}

/* ---------------- Optional CLI ---------------- */
if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
  const inPath = args[0];
  const outC = opt("--out-c");
  const outD = opt("--out-d");
  const layoutPath = opt("--tlb-layout");
  const reportPath = opt("--report");
  const counters = args.includes("--counters");
  if (!inPath || (!outC && !outD)) {
    throw new Error("usage: guestva_inline_emitter.mjs <raw.wasm> [--tlb-layout layout.json] [--out-c c.wasm] [--out-d d.wasm] [--report report.json] [--counters]");
  }
  const tlbLayout = layoutPath ? JSON.parse(readFileSync(layoutPath, "utf8")) : DEFAULT_TLB_LAYOUT;
  const raw = new Uint8Array(readFileSync(inPath));
  const res = emitGuestVAVariants(raw, { tlbLayout, emitCounters: counters });
  if (outC) writeFileSync(outC, res.c.wasm);
  if (outD) writeFileSync(outD, res.d.wasm);
  if (reportPath) writeFileSync(reportPath, `${JSON.stringify({ c: res.c.report, d: res.d.report }, null, 2)}\n`);
  console.log(`EMIT_OK c_bytes=${res.c.wasm.length} d_bytes=${res.d.wasm.length} d_private_mem=${res.d.report.privateMemIdx} d_backing_mem=${res.d.report.backingMemIdx} direct_loads=${res.d.report.verification.backingDirectLoads} direct_stores=${res.d.report.verification.backingDirectStores}`);
}

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Isolated Wasm-to-Wasm GuestVA Integer Load/Store Rewriter + Pre-Load
 * Structural Validator (Group C, FASTMEM-FEX-THUNK-CONTRACT-V1.md §4).
 *
 * Pure MIT, zero external dependencies.
 *
 * Enforces strict address-space separation (ZERO address-height guessing!):
 *   - Memory 0 (private_mem): left 100% untouched.
 *   - Memory 1 (guestva_mem, imported as "kwfex_guestva_raw" "mem"):
 *       1. Pre-load validator rejects (BEFORE any instantiation/side effect!)
 *          any SIMD (0xfd), atomic (0xfe), bulk-memory (0xfc) targeting
 *          Memory 1, memory.size/grow on Memory 1, float load/store on Memory 1,
 *          unexpected imports, start section, or active data targeting Memory 1.
 *       2. Strips raw Memory 1 import and rewrites EVERY Memory 1 integer
 *          load/store (12 loads + 7 stores) — with explicit 64-bit unsigned
 *          static memarg.offset overflow check (va + offset < va) — into calls
 *          to the exact 9 "kwfex_guestva" checked resolver imports.
 *       3. Synthesizes fault latch global ($kw_fault), short-circuit helpers,
 *          exported kwfex_guestva_fault_code()/kwfex_guestva_reset_fault(), and
 *          fail-closed wrappers around exported kwfex_ft_* entry points that
 *          guarantee committed=0, payload_bytes=0 and status 1 (GUEST_FAULT) or
 *          3 (FALLBACK_UNSUPPORTED) on any latched fault.
 */

export const RAW_MEM_MODULE = "kwfex_guestva_raw";
export const RAW_MEM_NAME = "mem";
export const RESOLVER_MODULE = "kwfex_guestva";

/* Allowed Memory 1 integer load/store opcodes (exact 19-opcode contract). */
export const ALLOWED_MEM1_LOADS = new Map([
  [0x28, { name: "i32.load",     kind: "u32", out: "i32", ext: null }],
  [0x29, { name: "i64.load",     kind: "u64", out: "i64", ext: null }],
  [0x2c, { name: "i32.load8_s",  kind: "u8",  out: "i32", ext: "i32_8s" }],
  [0x2d, { name: "i32.load8_u",  kind: "u8",  out: "i32", ext: null }],
  [0x2e, { name: "i32.load16_s", kind: "u16", out: "i32", ext: "i32_16s" }],
  [0x2f, { name: "i32.load16_u", kind: "u16", out: "i32", ext: null }],
  [0x30, { name: "i64.load8_s",  kind: "u8",  out: "i64", ext: "i64_8s" }],
  [0x31, { name: "i64.load8_u",  kind: "u8",  out: "i64", ext: "i64_u" }],
  [0x32, { name: "i64.load16_s", kind: "u16", out: "i64", ext: "i64_16s" }],
  [0x33, { name: "i64.load16_u", kind: "u16", out: "i64", ext: "i64_u" }],
  [0x34, { name: "i64.load32_s", kind: "u32", out: "i64", ext: "i64_32s" }],
  [0x35, { name: "i64.load32_u", kind: "u32", out: "i64", ext: "i64_u" }],
]);

export const ALLOWED_MEM1_STORES = new Map([
  [0x36, { name: "i32.store",   kind: "u32", val: "i32" }],
  [0x37, { name: "i64.store",   kind: "u64", val: "i64" }],
  [0x3a, { name: "i32.store8",  kind: "u8",  val: "i32" }],
  [0x3b, { name: "i32.store16", kind: "u16", val: "i32" }],
  [0x3c, { name: "i64.store8",  kind: "u8",  val: "i64" }],
  [0x3d, { name: "i64.store16", kind: "u16", val: "i64" }],
  [0x3e, { name: "i64.store32", kind: "u32", val: "i64" }],
]);

const ALL_MEM_LOAD_STORE_OPS = new Set([
  0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
  0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
  0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e,
]);

const VAL_I32 = 0x7f;
const VAL_I64 = 0x7e;
const VAL_F32 = 0x7d;
const VAL_F64 = 0x7c;
const TYPE_FUNC = 0x60;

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

class Reader {
  constructor(buf) {
    this.buf = buf;
    this.pos = 0;
  }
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
    let result = 0;
    let shift = 0;
    while (true) {
      const b = this.u8();
      result |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) return result >>> 0;
      shift += 7;
      if (shift > 35) throw new RewriteError("REJECT_MALFORMED_WASM", "u32 LEB overflow");
    }
  }
  u64() {
    let result = 0n;
    let shift = 0n;
    while (true) {
      const b = this.u8();
      result |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return result;
      shift += 7n;
      if (shift > 70n) throw new RewriteError("REJECT_MALFORMED_WASM", "u64 LEB overflow");
    }
  }
  s33() {
    let result = 0n;
    let shift = 0n;
    let b = 0;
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
    const pn = r.u32();
    const params = [...r.bytes(pn)];
    const rn = r.u32();
    const results = [...r.bytes(rn)];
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
    else if (kind === 1) {
      const elemType = r.u8();
      const limits = readLimits(r);
      desc = { elemType, limits };
    } else if (kind === 2) {
      desc = { limits: readLimits(r) };
    } else if (kind === 3) {
      desc = { valType: r.u8(), mut: r.u8() };
    } else {
      throw new RewriteError("REJECT_UNEXPECTED_IMPORT", `unsupported import kind ${kind}`);
    }
    imports.push({ mod, name, kind, desc, rawDesc: data.subarray(rawStart, r.pos) });
  }
  return imports;
}

function parseFuncs(data) {
  const r = new Reader(data);
  const count = r.u32();
  const list = [];
  for (let i = 0; i < count; i++) list.push(r.u32());
  return list;
}

function parseGlobals(data) {
  const r = new Reader(data);
  const count = r.u32();
  const list = [];
  for (let i = 0; i < count; i++) {
    const valType = r.u8();
    const mut = r.u8();
    const init = r.skipInitExpr();
    list.push({ valType, mut, init });
  }
  return list;
}

function parseExports(data) {
  const r = new Reader(data);
  const count = r.u32();
  const list = [];
  for (let i = 0; i < count; i++) {
    const name = r.str();
    const kind = r.u8();
    const idx = r.u32();
    list.push({ name, kind, idx });
  }
  return list;
}

function parseElements(data) {
  const r = new Reader(data);
  const count = r.u32();
  const items = [];
  for (let i = 0; i < count; i++) {
    const flags = r.u32();
    const elem = { flags };
    if (flags === 0) {
      elem.offsetExpr = r.skipInitExpr();
      const n = r.u32();
      elem.funcIdxs = [];
      for (let j = 0; j < n; j++) elem.funcIdxs.push(r.u32());
    } else if (flags === 1 || flags === 3) {
      elem.elemKind = r.u8();
      const n = r.u32();
      elem.funcIdxs = [];
      for (let j = 0; j < n; j++) elem.funcIdxs.push(r.u32());
    } else if (flags === 2) {
      elem.tableIdx = r.u32();
      elem.offsetExpr = r.skipInitExpr();
      elem.elemKind = r.u8();
      const n = r.u32();
      elem.funcIdxs = [];
      for (let j = 0; j < n; j++) elem.funcIdxs.push(r.u32());
    } else {
      throw new RewriteError("REJECT_UNSUPPORTED_OP", `element flags ${flags} not supported`);
    }
    items.push(elem);
  }
  return items;
}

function parseData(data) {
  const r = new Reader(data);
  const count = r.u32();
  const segs = [];
  for (let i = 0; i < count; i++) {
    const flags = r.u32();
    let memidx = 0;
    let offsetExpr = null;
    if (flags === 0) {
      offsetExpr = r.skipInitExpr();
    } else if (flags === 1) {
      /* passive */
    } else if (flags === 2) {
      memidx = r.u32();
      offsetExpr = r.skipInitExpr();
    } else {
      throw new RewriteError("REJECT_MALFORMED_WASM", `unknown data segment flags ${flags}`);
    }
    const len = r.u32();
    const init = r.bytes(len);
    segs.push({ flags, memidx, offsetExpr, init });
  }
  return segs;
}

function parseCodeBodies(data) {
  const r = new Reader(data);
  const count = r.u32();
  const bodies = [];
  for (let i = 0; i < count; i++) {
    const bodySize = r.u32();
    const bodyBytes = r.bytes(bodySize);
    const br = new Reader(bodyBytes);
    const localDeclCount = br.u32();
    const locals = [];
    for (let j = 0; j < localDeclCount; j++) {
      locals.push({ count: br.u32(), type: br.u8() });
    }
    const expr = bodyBytes.subarray(br.pos);
    bodies.push({ locals, expr });
  }
  return bodies;
}

/* Walk instructions: validates EVERY opcode + optionally rewrites body. */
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
      /* block / loop / if: s33 blocktype */
      const btStart = r.pos;
      r.s33();
      emit([op, ...expr.subarray(btStart, r.pos)]);
    } else if (op === 0x0c || op === 0x0d) {
      const idx = r.u32();
      emit([op, ...encU32(idx)]);
    } else if (op === 0x0e) {
      const n = r.u32();
      const targets = [];
      for (let i = 0; i < n; i++) targets.push(r.u32());
      const def = r.u32();
      emit([op, ...encU32(n), ...targets.flatMap(encU32), ...encU32(def)]);
    } else if (op === 0x10) {
      const idx = r.u32();
      const newIdx = opts ? opts.remapFuncIdx(idx) : idx;
      emit([op, ...encU32(newIdx)]);
    } else if (op === 0x11) {
      const typeIdx = r.u32();
      const tableIdx = r.u32();
      emit([op, ...encU32(typeIdx), ...encU32(tableIdx)]);
    } else if (op === 0x1c) {
      const n = r.u32();
      const ts = [...r.bytes(n)];
      emit([op, ...encU32(n), ...ts]);
    } else if (op === 0x20 || op === 0x21 || op === 0x22 || op === 0x23 || op === 0x24 || op === 0x25 || op === 0x26) {
      const idx = r.u32();
      emit([op, ...encU32(idx)]);
    } else if (ALL_MEM_LOAD_STORE_OPS.has(op)) {
      const ma = r.readMemArg();
      if (ma.memidx > 1) {
        throw new RewriteError("REJECT_UNSUPPORTED_OP", `memidx ${ma.memidx} >= 2 unsupported`, { op, memidx: ma.memidx, funcIdx });
      }
      if (ma.memidx === 0) {
        stats.mem0Ops++;
        emit(expr.subarray(opStart, r.pos));
      } else {
        /* Memory 1 (GuestVA): allow ONLY exact 19 integer load/store opcodes. */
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
      emit([op, ...encU32(memidx)]);
    } else if (op === 0x41) {
      const s = r.pos; r.s33();
      emit([op, ...expr.subarray(s, r.pos)]);
    } else if (op === 0x42) {
      const s = r.pos; r.u64();
      emit([op, ...expr.subarray(s, r.pos)]);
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
      const newIdx = opts ? opts.remapFuncIdx(idx) : idx;
      emit([op, ...encU32(newIdx)]);
    } else if (op === 0xfc) {
      const sub = r.u32();
      if (sub <= 7) {
        /* saturating float-to-int trunc */
        emit([0xfc, ...encU32(sub)]);
      } else if (sub === 8) {
        /* memory.init dataidx memidx */
        const dataIdx = r.u32();
        const memidx = r.u32();
        if (memidx !== 0) {
          throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.init on memory ${memidx} rejected`, { op: 0xfc, sub, memidx, funcIdx });
        }
        stats.mem0Ops++;
        emit([0xfc, ...encU32(sub), ...encU32(dataIdx), ...encU32(memidx)]);
      } else if (sub === 9) {
        const dataIdx = r.u32();
        emit([0xfc, ...encU32(sub), ...encU32(dataIdx)]);
      } else if (sub === 10) {
        /* memory.copy dstmem srcmem */
        const dstMem = r.u32();
        const srcMem = r.u32();
        if (dstMem !== 0 || srcMem !== 0) {
          throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.copy involving memory ${dstMem}/${srcMem} rejected`, { op: 0xfc, sub, dstMem, srcMem, funcIdx });
        }
        stats.mem0Ops++;
        emit([0xfc, ...encU32(sub), ...encU32(dstMem), ...encU32(srcMem)]);
      } else if (sub === 11) {
        /* memory.fill memidx */
        const memidx = r.u32();
        if (memidx !== 0) {
          throw new RewriteError("REJECT_UNSUPPORTED_OP", `memory.fill on memory ${memidx} rejected`, { op: 0xfc, sub, memidx, funcIdx });
        }
        stats.mem0Ops++;
        emit([0xfc, ...encU32(sub), ...encU32(memidx)]);
      } else if (sub === 12 || sub === 14) {
        const a = r.u32();
        const b = r.u32();
        emit([0xfc, ...encU32(sub), ...encU32(a), ...encU32(b)]);
      } else if (sub === 13 || sub === 15 || sub === 16 || sub === 17) {
        const a = r.u32();
        emit([0xfc, ...encU32(sub), ...encU32(a)]);
      } else {
        throw new RewriteError("REJECT_UNSUPPORTED_OP", `unsupported 0xfc sub-opcode ${sub}`, { op: 0xfc, sub, funcIdx });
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
  }
  return { expr: out ? Uint8Array.from(out) : null, stats };
}

export function validateAndInspect(wasmBytes) {
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  const sections = parseSections(bytes);

  let types = [];
  let imports = [];
  let funcs = [];
  let globals = [];
  let exports = [];
  let elements = [];
  let dataSegs = [];
  let codeBodies = [];
  let hasStart = false;
  let localMemCount = 0;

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

  if (hasStart) {
    throw new RewriteError("REJECT_START_SECTION", "start section forbidden before verification");
  }

  let rawMem1ImportIdx = -1;
  let importedMemCount = 0;
  let importedFuncCount = 0;
  for (let i = 0; i < imports.length; i++) {
    const imp = imports[i];
    if (imp.kind === 2 && imp.mod === RAW_MEM_MODULE && imp.name === RAW_MEM_NAME) {
      if (rawMem1ImportIdx >= 0) {
        throw new RewriteError("REJECT_UNEXPECTED_IMPORT", "duplicate kwfex_guestva_raw.mem import");
      }
      rawMem1ImportIdx = i;
      importedMemCount++;
    } else {
      throw new RewriteError("REJECT_UNEXPECTED_IMPORT", `unexpected import "${imp.mod}"."${imp.name}" (kind=${imp.kind})`);
    }
  }
  if (localMemCount < 1) {
    throw new RewriteError("REJECT_MALFORMED_WASM", "expected local private memory 0");
  }
  if (localMemCount > 1) {
    throw new RewriteError("REJECT_UNSUPPORTED_OP", "unexpected extra local memory definition");
  }
  for (const ds of dataSegs) {
    if (ds.memidx !== 0) {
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
    sections,
    types,
    imports,
    funcs,
    globals,
    exports,
    elements,
    dataSegs,
    codeBodies,
    rawMem1ImportIdx,
    importedMemCount,
    importedFuncCount,
    stats: totalStats,
  };
}

function findOrAddType(types, params, results) {
  for (let i = 0; i < types.length; i++) {
    const t = types[i];
    if (t.params.length === params.length && t.results.length === results.length &&
        t.params.every((v, k) => v === params[k]) &&
        t.results.every((v, k) => v === results[k])) {
      return i;
    }
  }
  types.push({ params, results });
  return types.length - 1;
}

function encFuncBody(locals, expr) {
  const localVec = encVec(locals.map((l) => [...encU32(l.count), l.type]));
  const full = [...localVec, ...expr];
  return [...encU32(full.length), ...full];
}

export function rewriteGuestVAModule(wasmBytes) {
  const info = validateAndInspect(wasmBytes);
  const types = info.types.map((t) => ({ params: [...t.params], results: [...t.results] }));

  /* Exact 9 Coordinator-contract checked resolver imports ("kwfex_guestva"). */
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
  const resIdx = {};
  const newImports = [];
  for (let i = 0; i < resolverSpecs.length; i++) {
    const sp = resolverSpecs[i];
    const tIdx = findOrAddType(types, sp.params, sp.results);
    resIdx[sp.name] = i;
    newImports.push([
      ...encStr(RESOLVER_MODULE),
      ...encStr(sp.name),
      0x00,
      ...encU32(tIdx),
    ]);
  }
  const funcShift = resolverSpecs.length; /* 9 */

  /* Add 1 private mutable global $kw_fault (i32 = 0) at end of globals. */
  const globals = info.globals.map((g) => ({ ...g }));
  const faultGlobalIdx = globals.length;
  globals.push({
    valType: VAL_I32,
    mut: 1,
    init: Uint8Array.from([0x41, 0x00, 0x0b]),
  });

  /* Helper function indices placed right after shifted original defined funcs. */
  const funcs = [...info.funcs];
  const nextBase = () => funcShift + funcs.length;
  const hIdx = {};

  const loadKinds = [
    { kind: "u8",  res: VAL_I32, imp: "load_u8" },
    { kind: "u16", res: VAL_I32, imp: "load_u16" },
    { kind: "u32", res: VAL_I32, imp: "load_u32" },
    { kind: "u64", res: VAL_I64, imp: "load_u64" },
  ];
  const storeKinds = [
    { kind: "u8",  val: VAL_I32, imp: "store_u8" },
    { kind: "u16", val: VAL_I32, imp: "store_u16" },
    { kind: "u32", val: VAL_I32, imp: "store_u32" },
    { kind: "u64", val: VAL_I64, imp: "store_u64" },
  ];

  const extraBodies = [];
  for (const lk of loadKinds) {
    /* (va: i64, off: i64) -> res; local 2 = eff: i64, local 3 = val: res, local 4 = st: i32 */
    const tIdx = findOrAddType(types, [VAL_I64, VAL_I64], [lk.res]);
    hIdx["ld_" + lk.kind] = nextBase();
    funcs.push(tIdx);
    const zeroConst = lk.res === VAL_I64 ? [0x42, 0x00] : [0x41, 0x00];
    const expr = [
      /* if ($kw_fault != 0) return 0; */
      0x23, ...encU32(faultGlobalIdx),
      0x04, 0x40,
        ...zeroConst,
        0x0f,
      0x0b,
      /* eff = va + off; if (eff <u va) { $kw_fault = 3; return 0; } */
      0x20, 0x00, 0x20, 0x01, 0x7c, 0x22, 0x02,
      0x20, 0x00, 0x54,
      0x04, 0x40,
        0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
        ...zeroConst,
        0x0f,
      0x0b,
      /* val = kwfex_guestva.load_uN(eff); st = kwfex_guestva.last_status(); */
      0x20, 0x02, 0x10, ...encU32(resIdx[lk.imp]), 0x21, 0x03,
      0x10, ...encU32(resIdx.last_status), 0x22, 0x04,
      0x04, 0x40,
        0x20, 0x04, 0x24, ...encU32(faultGlobalIdx),
        ...zeroConst,
        0x0f,
      0x0b,
      0x20, 0x03,
      0x0b,
    ];
    extraBodies.push({
      locals: [
        { count: 1, type: VAL_I64 },
        { count: 1, type: lk.res },
        { count: 1, type: VAL_I32 },
      ],
      expr,
    });
  }

  for (const sk of storeKinds) {
    /* (va: i64, val: T, off: i64) -> (); local 3 = eff: i64, local 4 = st: i32 */
    const tIdx = findOrAddType(types, [VAL_I64, sk.val, VAL_I64], []);
    hIdx["st_" + sk.kind] = nextBase();
    funcs.push(tIdx);
    const expr = [
      /* if ($kw_fault != 0) return; */
      0x23, ...encU32(faultGlobalIdx),
      0x04, 0x40,
        0x0f,
      0x0b,
      /* eff = va + off; if (eff <u va) { $kw_fault = 3; return; } */
      0x20, 0x00, 0x20, 0x02, 0x7c, 0x22, 0x03,
      0x20, 0x00, 0x54,
      0x04, 0x40,
        0x41, 0x03, 0x24, ...encU32(faultGlobalIdx),
        0x0f,
      0x0b,
      /* st = kwfex_guestva.store_uN(eff, val); if (st != 0) $kw_fault = st; */
      0x20, 0x03, 0x20, 0x01, 0x10, ...encU32(resIdx[sk.imp]), 0x22, 0x04,
      0x04, 0x40,
        0x20, 0x04, 0x24, ...encU32(faultGlobalIdx),
      0x0b,
      0x0b,
    ];
    extraBodies.push({
      locals: [
        { count: 1, type: VAL_I64 },
        { count: 1, type: VAL_I32 },
      ],
      expr,
    });
  }

  /* Rewrite all original defined function bodies. */
  const rewriteOpts = {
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
      if (st.val === "i64" && st.kind !== "u64") seq.push(0xa7); /* i32.wrap_i64 */
      seq.push(0x42, ...encS64(BigInt.asIntN(64, offset)), 0x10, ...encU32(hIdx["st_" + st.kind]));
      return seq;
    },
  };

  const rewrittenBodies = info.codeBodies.map((cb) => ({
    locals: cb.locals,
    expr: processExpr(cb.expr, -1, rewriteOpts).expr,
  }));

  /* Export helper getters + wrap exported kwfex_ft_* entry points (except out_base/out_cap). */
  const exports = info.exports.map((e) => ({
    name: e.name,
    kind: e.kind,
    idx: e.kind === 0 ? e.idx + funcShift : e.idx,
  }));

  const outBaseExp = exports.find((e) => e.name === "kwfex_ft_out_base" && e.kind === 0);
  if (outBaseExp) {
    for (const e of exports) {
      if (e.kind !== 0 || !e.name.startsWith("kwfex_ft_")) continue;
      if (e.name === "kwfex_ft_out_base" || e.name === "kwfex_ft_out_cap") continue;
      const origFnIdx = e.idx;
      const tIdx = funcs[origFnIdx - funcShift];
      const fType = types[tIdx];
      if (fType.results.length !== 1 || fType.results[0] !== VAL_I32) continue;

      const wrapIdx = nextBase();
      funcs.push(tIdx);
      const rcLocal = fType.params.length;
      const baseLocal = rcLocal + 1;
      const callArgs = [];
      for (let p = 0; p < fType.params.length; p++) callArgs.push(0x20, ...encU32(p));
      const wrapExpr = [
        /* $kw_fault = 0 */
        0x41, 0x00, 0x24, ...encU32(faultGlobalIdx),
        /* rc = orig_fn(...args) */
        ...callArgs,
        0x10, ...encU32(origFnIdx),
        0x21, ...encU32(rcLocal),
        /* if ($kw_fault != 0) { out->committed=0; out->payload_bytes=0; return ($kw_fault==5 ? 3 : 1); } */
        0x23, ...encU32(faultGlobalIdx),
        0x04, 0x40,
          0x10, ...encU32(outBaseExp.idx),
          0x22, ...encU32(baseLocal),
          0x41, 0x00, 0x36, 0x02, 0x00, /* store committed = 0 at offset 0 */
          0x20, ...encU32(baseLocal),
          0x41, 0x00, 0x36, 0x02, 0x04, /* store payload_bytes = 0 at offset 4 */
          0x23, ...encU32(faultGlobalIdx),
          0x41, 0x05, 0x46,             /* fault == 5 (FALLBACK_UNSUPPORTED) ? */
          0x04, VAL_I32,
            0x41, 0x03,
          0x05,
            0x41, 0x01,
          0x0b,
          0x0f,
        0x0b,
        0x20, ...encU32(rcLocal),
        0x0b,
      ];
      extraBodies.push({
        locals: [{ count: 2, type: VAL_I32 }],
        expr: wrapExpr,
      });
      e.idx = wrapIdx;
    }
  }

  /* Export kwfex_guestva_reset_fault() and kwfex_guestva_fault_code(). */
  const resetT = findOrAddType(types, [], []);
  const resetIdx = nextBase();
  funcs.push(resetT);
  extraBodies.push({ locals: [], expr: [0x41, 0x00, 0x24, ...encU32(faultGlobalIdx), 0x0b] });
  exports.push({ name: "kwfex_guestva_reset_fault", kind: 0, idx: resetIdx });

  const codeT = findOrAddType(types, [], [VAL_I32]);
  const codeIdx = nextBase();
  funcs.push(codeT);
  extraBodies.push({ locals: [], expr: [0x23, ...encU32(faultGlobalIdx), 0x0b] });
  exports.push({ name: "kwfex_guestva_fault_code", kind: 0, idx: codeIdx });

  /* Rebuild Element section with shifted function indices. */
  const remappedElems = info.elements.map((el) => {
    const fidxs = el.funcIdxs.map((fi) => fi + funcShift);
    if (el.flags === 0) return [0x00, ...el.offsetExpr, ...encVec(fidxs.map(encU32))];
    if (el.flags === 1 || el.flags === 3) return [...encU32(el.flags), el.elemKind, ...encVec(fidxs.map(encU32))];
    return [...encU32(el.flags), ...encU32(el.tableIdx), ...el.offsetExpr, el.elemKind, ...encVec(fidxs.map(encU32))];
  });

  /* Re-emit clean single-memory (Memory 0 private ONLY) Wasm module. */
  const outBytes = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  outBytes.push(...encSection(1, encVec(types.map((t) => [TYPE_FUNC, ...encVec(t.params.map((p) => [p])), ...encVec(t.results.map((r) => [r]))]))));
  outBytes.push(...encSection(2, encVec(newImports)));
  outBytes.push(...encSection(3, encVec(funcs.map(encU32))));
  const origTable = info.sections.find((s) => s.id === 4);
  if (origTable) outBytes.push(...encSection(4, [...origTable.data]));
  const origMem = info.sections.find((s) => s.id === 5);
  outBytes.push(...encSection(5, [...origMem.data]));
  outBytes.push(...encSection(6, encVec(globals.map((g) => [g.valType, g.mut, ...g.init]))));
  outBytes.push(...encSection(7, encVec(exports.map((e) => [...encStr(e.name), e.kind, ...encU32(e.idx)]))));
  if (remappedElems.length > 0) outBytes.push(...encSection(9, encVec(remappedElems)));
  const origDataCount = info.sections.find((s) => s.id === 12);
  if (origDataCount) outBytes.push(...encSection(12, [...origDataCount.data]));
  const allBodies = [...rewrittenBodies, ...extraBodies];
  outBytes.push(...encSection(10, encVec(allBodies.map((b) => encFuncBody(b.locals, b.expr)))));
  const origData = info.sections.find((s) => s.id === 11);
  if (origData) outBytes.push(...encSection(11, [...origData.data]));

  return {
    wasm: Uint8Array.from(outBytes),
    report: {
      stripped_raw_mem1_import: `${RAW_MEM_MODULE}.${RAW_MEM_NAME}`,
      resolver_module: RESOLVER_MODULE,
      resolver_imports_added: resolverSpecs.map((s) => s.name),
      mem0_private_ops_untouched: info.stats.mem0Ops,
      mem1_loads_rewritten: info.stats.mem1Loads,
      mem1_stores_rewritten: info.stats.mem1Stores,
      fault_global_idx: faultGlobalIdx,
      remaining_mem1_ops: 0,
    },
  };
}

export { VAL_I32, VAL_I64, VAL_F32, VAL_F64, TYPE_FUNC };

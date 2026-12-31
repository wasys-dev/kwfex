#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Builds the strict scalar-fallback / page-slice import layout used by C1's
// opt-in Group E frontend. Unsupported tables and opcodes fail closed.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [rewriterPath, inPath, outPath] = process.argv.slice(2);
if (![rewriterPath, inPath, outPath].every(Boolean)) {
  throw new Error("usage: build_raw_guestva_hoisted.mjs pinned-rewriter.mjs in.wasm out.wasm");
}
const { encSection, encStr, encU32, encVec, parseSections } =
  await import(pathToFileURL(rewriterPath).href);

const rawMemModule = "kwfex_guestva_raw";
const rawMemName = "mem";
const scalarStubs = new Map([
  ["__kwfex_gva_raw_load_u8", { op: 0x2d, align: 0, result: "load" }],
  ["__kwfex_gva_raw_load_u16", { op: 0x2f, align: 1, result: "load" }],
  ["__kwfex_gva_raw_load_u32", { op: 0x28, align: 2, result: "load" }],
  ["__kwfex_gva_raw_load_u64", { op: 0x29, align: 3, result: "load" }],
  ["__kwfex_gva_raw_store_u8", { op: 0x3a, align: 0, result: "store" }],
  ["__kwfex_gva_raw_store_u16", { op: 0x3b, align: 1, result: "store" }],
  ["__kwfex_gva_raw_store_u32", { op: 0x36, align: 2, result: "store" }],
  ["__kwfex_gva_raw_store_u64", { op: 0x37, align: 3, result: "store" }],
  ["__kwfex_gva_raw_load_v64", { align: 3, result: "load_v64" }],
  ["__kwfex_gva_raw_store_v64", { align: 3, result: "store_v64" }],
]);
const allowedHelpers = new Set([
  "kwfex_guestva_raw.page_slice_write",
  "kwfex_guestva_raw.page_slice_rw",
  "kwfex_guestva_raw.page_slice_read",
  "kwfex_guestva_raw.page_slice_rw_span",
  "kwfex_guestva_raw.page_slice_write_span",
  "kwfex_guestva_raw.page_slice_read_span",
  "kwfex_guestva_raw.preflight_read_span",
  "kwfex_guestva_raw.preflight_write_span",
  "kwfex_guestva_raw.atomic_load_u32",
  "kwfex_guestva_raw.atomic_load_u64",
  "kwfex_guestva_raw.atomic_store_u32",
  "kwfex_guestva_raw.atomic_store_u64",
  "kwfex_guestva_raw.atomic_rmw_add_u32",
  "kwfex_guestva_raw.atomic_rmw_add_u64",
  "kwfex_guestva_raw.atomic_rmw_sub_u32",
  "kwfex_guestva_raw.atomic_rmw_sub_u64",
  "kwfex_guestva_raw.atomic_rmw_and_u32",
  "kwfex_guestva_raw.atomic_rmw_and_u64",
  "kwfex_guestva_raw.atomic_rmw_or_u32",
  "kwfex_guestva_raw.atomic_rmw_or_u64",
  "kwfex_guestva_raw.atomic_rmw_xor_u32",
  "kwfex_guestva_raw.atomic_rmw_xor_u64",
  "kwfex_guestva_raw.atomic_rmw_xchg_u32",
  "kwfex_guestva_raw.atomic_rmw_xchg_u64",
  "kwfex_guestva_raw.atomic_cmpxchg_u32",
  "kwfex_guestva_raw.atomic_cmpxchg_u64",
  "kwfex_backing_raw.load_u8",
  "kwfex_backing_raw.load_u16",
  "kwfex_backing_raw.load_u32",
  "kwfex_backing_raw.load_u64",
  "kwfex_backing_raw.load_f32",
  "kwfex_backing_raw.load_f64",
  "kwfex_backing_raw.load_v128",
  "kwfex_backing_raw.store_u8",
  "kwfex_backing_raw.store_u16",
  "kwfex_backing_raw.store_u32",
  "kwfex_backing_raw.store_u64",
  "kwfex_backing_raw.store_f32",
  "kwfex_backing_raw.store_f64",
  "kwfex_backing_raw.store_v128",
  "kwfex_backing_raw.copy_b2b",
  "kwfex_backing_raw.fill_b",
  "kwfex_backing_raw.copy_b2p",
  "kwfex_backing_raw.copy_p2b",
  "kwfex_backing_raw.fill_u32",
]);
const spanHelperSignatures = new Map([
  ["kwfex_guestva_raw.page_slice_rw_span", {
    params: [0x7e, 0x7e, 0x7f, 0x7f], results: [0x7f],
  }],
  ["kwfex_guestva_raw.page_slice_write_span", {
    params: [0x7e, 0x7f, 0x7f], results: [0x7f],
  }],
  ["kwfex_guestva_raw.page_slice_read_span", {
    params: [0x7e, 0x7f, 0x7f], results: [0x7f],
  }],
]);
const preflightSpanHelperSignatures = new Map([
  ["kwfex_guestva_raw.preflight_read_span", {
    params: [0x7e, 0x7e], results: [0x7f],
  }],
  ["kwfex_guestva_raw.preflight_write_span", {
    params: [0x7e, 0x7e], results: [0x7f],
  }],
]);
const backingScalarHelperSignatures = new Map([
  ...["u8", "u16", "u32"].map((width) => [
    `kwfex_backing_raw.load_${width}`, {
      params: [0x7e], results: [0x7f],
    },
  ]),
  ["kwfex_backing_raw.load_u64", { params: [0x7e], results: [0x7e] }],
  ...["u8", "u16", "u32"].map((width) => [
    `kwfex_backing_raw.store_${width}`, {
      params: [0x7e, 0x7f], results: [],
    },
  ]),
  ["kwfex_backing_raw.store_u64", { params: [0x7e, 0x7e], results: [] }],
]);
const atomicStatus = [0x7f];
const atomicHelperSignatures = new Map([
  ["kwfex_guestva_raw.atomic_load_u32", { params: [0x7e, 0x7f], results: atomicStatus }],
  ["kwfex_guestva_raw.atomic_load_u64", { params: [0x7e, 0x7f], results: atomicStatus }],
  ["kwfex_guestva_raw.atomic_store_u32", { params: [0x7e, 0x7f], results: atomicStatus }],
  ["kwfex_guestva_raw.atomic_store_u64", { params: [0x7e, 0x7e], results: atomicStatus }],
  ...["add", "sub", "and", "or", "xor", "xchg"].flatMap((op) => [
    [`kwfex_guestva_raw.atomic_rmw_${op}_u32`, { params: [0x7e, 0x7f, 0x7f], results: atomicStatus }],
    [`kwfex_guestva_raw.atomic_rmw_${op}_u64`, { params: [0x7e, 0x7e, 0x7f], results: atomicStatus }],
  ]),
  ["kwfex_guestva_raw.atomic_cmpxchg_u32", { params: [0x7e, 0x7f, 0x7f, 0x7f], results: atomicStatus }],
  ["kwfex_guestva_raw.atomic_cmpxchg_u64", { params: [0x7e, 0x7e, 0x7e, 0x7f], results: atomicStatus }],
]);
const helperSignatures = new Map([
  ...spanHelperSignatures, ...preflightSpanHelperSignatures,
  ...backingScalarHelperSignatures, ...atomicHelperSignatures,
]);

function readU32(buf, st) {
  let value = 0;
  let shift = 0;
  for (;;) {
    if (st.p >= buf.length || shift > 28) throw new Error("malformed u32 LEB128");
    const byte = buf[st.p++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return value >>> 0;
    shift += 7;
  }
}
function parseFunctionTypes(data) {
  const st = { p: 0 }, count = readU32(data, st), types = [];
  for (let i = 0; i < count; i++) {
    if (st.p >= data.length || data[st.p++] !== 0x60)
      throw new Error(`unsupported function type form at type ${i}`);
    const paramCount = readU32(data, st), params = [];
    if (st.p + paramCount > data.length) throw new Error(`truncated params for type ${i}`);
    for (let p = 0; p < paramCount; p++) params.push(data[st.p++]);
    const resultCount = readU32(data, st), results = [];
    if (st.p + resultCount > data.length) throw new Error(`truncated results for type ${i}`);
    for (let r = 0; r < resultCount; r++) results.push(data[st.p++]);
    types.push({ params, results });
  }
  if (st.p !== data.length) throw new Error("trailing type-section bytes");
  return types;
}
function skipLeb(buf, st, limit = 10) {
  for (let n = 0; n < limit; n++) {
    if (st.p >= buf.length) throw new Error("truncated LEB128 immediate");
    if ((buf[st.p++] & 0x80) === 0) return;
  }
  throw new Error("oversized LEB128 immediate");
}
function copyMemArg(buf, st, out, label) {
  const begin = st.p;
  const flags = readU32(buf, st);
  if ((flags & ~0x7f) !== 0) throw new Error(`unsupported ${label} memarg flags 0x${flags.toString(16)}`);
  if ((flags & 0x40) !== 0) {
    const memidx = readU32(buf, st);
    if (memidx !== 0) throw new Error(`unexpected ${label} memory index ${memidx}`);
  }
  skipLeb(buf, st, 10); // memory64 byte offset
  // Keep the source memarg encoding consistent with scalar loads/stores above.
  out.push(...buf.subarray(begin, st.p));
}
function copyFixedImmediate(buf, st, out, size, label) {
  if (st.p + size > buf.length) throw new Error(`truncated ${label} immediate`);
  out.push(...buf.subarray(st.p, st.p + size));
  st.p += size;
}
function copyLaneImmediate(buf, st, out, maxLane, label) {
  if (st.p >= buf.length) throw new Error(`truncated ${label} lane immediate`);
  const lane = buf[st.p++];
  if (lane > maxLane) throw new Error(`invalid ${label} lane ${lane} (max ${maxLane})`);
  out.push(lane);
}
function readStr(buf, st) {
  const length = readU32(buf, st);
  if (st.p + length > buf.length) throw new Error("truncated import/export name");
  const value = Buffer.from(buf.subarray(st.p, st.p + length)).toString("utf8");
  st.p += length;
  return value;
}
function encodeImport(mod, name, typeIdx) {
  return [...encStr(mod), ...encStr(name), 0x00, ...encU32(typeIdx)];
}
function mappedFunction(oldIdx, funcMap) {
  const mapped = funcMap.get(oldIdx);
  if (mapped === undefined) throw new Error(`function index ${oldIdx} has no safe remap`);
  return mapped;
}
function skipBlockType(buf, st) { skipLeb(buf, st, 5); }

function readConstExpr(buf, st) {
  const start = st.p;
  for (;;) {
    if (st.p >= buf.length) throw new Error("truncated data-segment offset expression");
    const op = buf[st.p++];
    if (op === 0x0b) return [...buf.subarray(start, st.p)];
    if (op === 0x41) skipLeb(buf, st, 5);       // i32.const
    else if (op === 0x42) skipLeb(buf, st, 10);  // i64.const
    else if (op === 0x23) readU32(buf, st);     // global.get
    else throw new Error(`unsupported data offset opcode 0x${op.toString(16)}`);
  }
}

function rewriteDataSection(data) {
  const st = { p: 0 }, count = readU32(data, st), encoded = [];
  for (let i = 0; i < count; i++) {
    const flags = readU32(data, st);
    let segment = [];
    if (flags === 0) {
      // Keep the pre-emission contract: active data initializes private
      // memory 0. Z3 remaps private memory when it emits the final module.
      segment.push(...encU32(0), ...readConstExpr(data, st));
    } else if (flags === 1) {
      segment.push(...encU32(1)); // passive data has no memory index
    } else if (flags === 2) {
      const oldMemory = readU32(data, st);
      if (oldMemory !== 0) throw new Error(`unexpected active data memory index ${oldMemory}`);
      segment.push(...encU32(2), ...encU32(0), ...readConstExpr(data, st));
    } else {
      throw new Error(`unsupported data segment flags ${flags}`);
    }
    const length = readU32(data, st);
    if (st.p + length > data.length) throw new Error("truncated data segment bytes");
    segment.push(...encU32(length), ...data.subarray(st.p, st.p + length));
    st.p += length;
    encoded.push(segment);
  }
  if (st.p !== data.length) throw new Error("trailing data-section bytes");
  return encSection(11, encVec(encoded));
}

function rewriteBody(body, funcMap) {
  const st = { p: 0 };
  const localCount = readU32(body, st);
  for (let i = 0; i < localCount; i++) {
    readU32(body, st);
    if (st.p >= body.length) throw new Error("truncated local declaration");
    st.p++;
  }
  const out = [...body.subarray(0, st.p)];
  while (st.p < body.length) {
    const op = body[st.p++];
    out.push(op);
    if (op === 0x02 || op === 0x03 || op === 0x04) {
      const begin = st.p;
      skipBlockType(body, st);
      out.push(...body.subarray(begin, st.p));
    } else if (op === 0x0c || op === 0x0d || op === 0x20 || op === 0x21 ||
               op === 0x22 || op === 0x23 || op === 0x24) {
      const begin = st.p;
      readU32(body, st);
      out.push(...body.subarray(begin, st.p));
    } else if (op === 0x0e) {
      const begin = st.p;
      const count = readU32(body, st);
      for (let i = 0; i <= count; i++) readU32(body, st);
      out.push(...body.subarray(begin, st.p));
    } else if (op === 0x10 || op === 0x12) {
      const oldIdx = readU32(body, st);
      out.push(...encU32(mappedFunction(oldIdx, funcMap)));
    } else if (op === 0xd2) {
      throw new Error("ref.func is unsupported in the table-free auto-hoist fixture");
    } else if (op === 0x11 || op === 0x13 || op === 0x14 || op === 0x15) {
      throw new Error("indirect/reference call is unsupported in the auto-hoist fixture");
    } else if (op === 0x1c) {
      const begin = st.p;
      const count = readU32(body, st);
      if (st.p + count > body.length) throw new Error("truncated typed select");
      st.p += count;
      out.push(...body.subarray(begin, st.p));
    } else if (op >= 0x25 && op <= 0x26) {
      throw new Error("table instruction is unsupported in the auto-hoist fixture");
    } else if (op >= 0x28 && op <= 0x3e) {
      copyMemArg(body, st, out, `memory opcode 0x${op.toString(16)}`);
    } else if (op === 0x3f || op === 0x40) {
      const oldMem = readU32(body, st);
      if (oldMem !== 0) throw new Error(`unexpected original memory index ${oldMem}`);
      out.push(...encU32(1)); // the original private memory shifts behind raw memory 1
    } else if (op === 0x41 || op === 0x42) {
      const begin = st.p;
      skipLeb(body, st, op === 0x41 ? 5 : 10);
      out.push(...body.subarray(begin, st.p));
    } else if (op === 0x43 || op === 0x44) {
      const size = op === 0x43 ? 4 : 8;
      if (st.p + size > body.length) throw new Error("truncated float constant");
      out.push(...body.subarray(st.p, st.p + size));
      st.p += size;
    } else if (op === 0xd0) {
      const begin = st.p;
      skipLeb(body, st, 5);
      out.push(...body.subarray(begin, st.p));
    } else if (op === 0xfc) {
      const sub = readU32(body, st);
      out.push(...encU32(sub));
      if (sub <= 7) {
        // Saturating conversions have no immediates.
      } else if (sub === 8) {
        const dataIdx = readU32(body, st);
        const oldMem = readU32(body, st);
        if (oldMem !== 0) throw new Error("memory.init targets an unexpected memory");
        out.push(...encU32(dataIdx), ...encU32(1));
      } else if (sub === 9) {
        out.push(...encU32(readU32(body, st)));
      } else if (sub === 10) {
        const dst = readU32(body, st), src = readU32(body, st);
        if (dst !== 0 || src !== 0) throw new Error("memory.copy targets unexpected memory");
        out.push(...encU32(1), ...encU32(1));
      } else if (sub === 11) {
        const oldMem = readU32(body, st);
        if (oldMem !== 0) throw new Error("memory.fill targets an unexpected memory");
        out.push(...encU32(1));
      } else {
        throw new Error(`table/unsupported 0xfc opcode ${sub} in auto-hoist fixture`);
      }
    } else if (op === 0xfd) {
      const sub = readU32(body, st);
      out.push(...encU32(sub));
      if ((sub >= 0x00 && sub <= 0x0b) ||
          (sub >= 0x54 && sub <= 0x5d)) {
        copyMemArg(body, st, out, `SIMD opcode 0xfd ${sub}`);
        if (sub >= 0x54 && sub <= 0x5b) {
          const laneMax = (sub === 0x54 || sub === 0x58) ? 15
            : (sub === 0x55 || sub === 0x59) ? 7
            : (sub === 0x56 || sub === 0x5a) ? 3 : 1;
          copyLaneImmediate(body, st, out, laneMax, `SIMD lane opcode 0xfd ${sub}`);
        }
      } else if (sub === 0x0c || sub === 0x0d) {
        copyFixedImmediate(body, st, out, 16, `SIMD opcode 0xfd ${sub}`);
      } else if (sub >= 0x15 && sub <= 0x22) {
        const laneMax = sub <= 0x17 ? 15 : sub <= 0x1a ? 7 : sub <= 0x1e ? 3 : 1;
        copyLaneImmediate(body, st, out, laneMax, `SIMD lane opcode 0xfd ${sub}`);
      } else if (!((sub >= 0x0e && sub <= 0x14) ||
                   (sub >= 0x23 && sub <= 0x53) ||
                   (sub >= 0x5e && sub <= 0xff) ||
                   (sub >= 0x100 && sub <= 0x113))) {
        throw new Error(`unsupported SIMD sub-opcode 0xfd ${sub} in auto-hoist fixture`);
      }
      // The remaining recognized core/relaxed SIMD opcodes have no immediates.
    } else if (op === 0xfe || op === 0xfb) {
      throw new Error(`unsupported prefixed opcode 0x${op.toString(16)} in auto-hoist fixture`);
    } else if (op >= 0x45 && op <= 0xc4) {
      // Numeric instructions have no immediates.
    } else if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0b ||
               op === 0x0f || op === 0x1a || op === 0x1b || op === 0xd1) {
      // No-immediate control/reference instructions.
    } else {
      throw new Error(`unsupported opcode 0x${op.toString(16)} in auto-hoist fixture`);
    }
  }
  if (body.length === 0 || body[body.length - 1] !== 0x0b)
    throw new Error("function body has no final end opcode");
  return out;
}

function scalarStubBody(spec) {
  if (spec.result === "load_v64") {
    // v128.load64_zero is SIMD subopcode 0x5d. The 0x40 memarg bit
    // carries the explicit memory index; raw backing memory is memory 1.
    const body = [
      0x00, 0x20, 0x00, 0xfd, ...encU32(0x5d),
      ...encU32(spec.align | 0x40), ...encU32(1), ...encU32(0), 0x0b,
    ];
    return [...encU32(body.length), ...body];
  }
  if (spec.result === "store_v64") {
    // v128.store64_lane is subopcode 0x5b; the lane byte follows memarg.
    const body = [
      0x00, 0x20, 0x00, 0x20, 0x01, 0xfd, ...encU32(0x5b),
      ...encU32(spec.align | 0x40), ...encU32(1), ...encU32(0), 0x00, 0x0b,
    ];
    return [...encU32(body.length), ...body];
  }
  const expr = spec.result === "load"
    ? [0x20, 0x00, spec.op, spec.align | 0x40, 0x01, 0x00, 0x0b]
    : [0x20, 0x00, 0x20, 0x01, spec.op, spec.align | 0x40, 0x01, 0x00, 0x0b];
  const body = [0x00, ...expr];
  return [...encU32(body.length), ...body];
}

const bytes = new Uint8Array(readFileSync(inPath));
const sections = parseSections(bytes);
const section = (id) => sections.find((candidate) => candidate.id === id);
const typeSection = section(1);
const functionTypes = typeSection ? parseFunctionTypes(typeSection.data) : [];
const tableSection = section(4);
if (tableSection) {
  const ts = { p: 0 }, tableCount = readU32(tableSection.data, ts);
  for (let i = 0; i < tableCount; i++) {
    if (ts.p >= tableSection.data.length) throw new Error("truncated table type");
    const refType = tableSection.data[ts.p++];
    if (refType !== 0x70 && refType !== 0x6f) throw new Error("unsupported table reference type");
    const flags = readU32(tableSection.data, ts);
    if ((flags & ~0x05) !== 0) throw new Error(`unsupported table flags 0x${flags.toString(16)}`);
    skipLeb(tableSection.data, ts, (flags & 0x04) !== 0 ? 10 : 5);
    if ((flags & 0x01) !== 0)
      skipLeb(tableSection.data, ts, (flags & 0x04) !== 0 ? 10 : 5);
  }
  if (ts.p !== tableSection.data.length) throw new Error("trailing table section bytes");
}
const elementSection = section(9);
if (elementSection) {
  const es = { p: 0 }, elementCount = readU32(elementSection.data, es);
  if (elementCount !== 0 || es.p !== elementSection.data.length)
    throw new Error("live element segments prevent removal of the auto-hoist table");
}
if (section(8)) throw new Error("start section is unsupported in auto-hoist fixture");
const importSection = section(2), functionSection = section(3), codeSection = section(10);
if (!importSection || !functionSection || !codeSection) throw new Error("missing import/function/code section");

const is = { p: 0 }, oldImportCount = readU32(importSection.data, is);
const retainedImports = [], markerTypes = [], markerSpecs = [], markerNames = [];
const oldFuncImports = [];
for (let i = 0; i < oldImportCount; i++) {
  const start = is.p;
  const mod = readStr(importSection.data, is), name = readStr(importSection.data, is);
  const kind = importSection.data[is.p++];
  if (kind === 0) {
    const typeIdx = readU32(importSection.data, is);
    const helperKey = `${mod}.${name}`;
    if (mod === "env" && scalarStubs.has(name)) {
      markerTypes.push(typeIdx);
      markerSpecs.push(scalarStubs.get(name));
      markerNames.push(name);
      oldFuncImports.push({ kind: "marker", stub: markerTypes.length - 1 });
    } else if (allowedHelpers.has(helperKey)) {
      const expectedSignature = helperSignatures.get(helperKey);
      if (expectedSignature) {
        const actualSignature = functionTypes[typeIdx];
        const matches = actualSignature &&
          actualSignature.params.length === expectedSignature.params.length &&
          actualSignature.results.length === expectedSignature.results.length &&
          actualSignature.params.every((type, index) => type === expectedSignature.params[index]) &&
          actualSignature.results.every((type, index) => type === expectedSignature.results[index]);
        if (!matches)
          throw new Error(`invalid function signature for ${helperKey} at type ${typeIdx}`);
      }
      retainedImports.push([...importSection.data.subarray(start, is.p)]);
      oldFuncImports.push({ kind: "retained", index: retainedImports.length - 1 });
    } else {
      throw new Error(`unexpected function import ${helperKey}`);
    }
  } else {
    throw new Error(`unexpected non-function import ${mod}.${name} kind=${kind}`);
  }
}
if (is.p !== importSection.data.length) throw new Error("trailing import section bytes");

const fs = { p: 0 }, definedCount = readU32(functionSection.data, fs), definedTypes = [];
for (let i = 0; i < definedCount; i++) definedTypes.push(readU32(functionSection.data, fs));
if (fs.p !== functionSection.data.length) throw new Error("trailing function section bytes");
const oldFuncCount = oldFuncImports.length;
const newFuncImportCount = retainedImports.length;
const funcMap = new Map();
for (let i = 0; i < oldFuncImports.length; i++) {
  const item = oldFuncImports[i];
  funcMap.set(i, item.kind === "retained"
    ? item.index : newFuncImportCount + definedCount + item.stub);
}
for (let i = 0; i < definedCount; i++) funcMap.set(oldFuncCount + i, newFuncImportCount + i);

const cs = { p: 0 }, bodyCount = readU32(codeSection.data, cs), rewrittenBodies = [];
if (bodyCount !== definedCount) throw new Error("function/code count mismatch");
for (let i = 0; i < bodyCount; i++) {
  const size = readU32(codeSection.data, cs);
  if (cs.p + size > codeSection.data.length) throw new Error("truncated function body");
  const body = rewriteBody(codeSection.data.subarray(cs.p, cs.p + size), funcMap);
  rewrittenBodies.push([...encU32(body.length), ...body]);
  cs.p += size;
}
if (cs.p !== codeSection.data.length) throw new Error("trailing code section bytes");

const exportSection = section(7);
let rebuiltExports = null;
if (exportSection) {
  const es = { p: 0 }, count = readU32(exportSection.data, es), encoded = [];
  for (let i = 0; i < count; i++) {
    const name = readStr(exportSection.data, es);
    const kind = exportSection.data[es.p++];
    const oldIdx = readU32(exportSection.data, es);
    let newIdx = oldIdx;
    if (kind === 0) newIdx = mappedFunction(oldIdx, funcMap);
    else if (kind === 2) {
      if (oldIdx !== 0) throw new Error(`unexpected exported private memory index ${oldIdx}`);
      newIdx = 1;
    } else if (kind === 1) throw new Error("table export is unsupported in auto-hoist fixture");
    encoded.push([...encStr(name), kind, ...encU32(newIdx)]);
  }
  if (es.p !== exportSection.data.length) throw new Error("trailing export section bytes");
  rebuiltExports = encSection(7, encVec(encoded));
}

const dataSection = section(11);
const rebuiltData = dataSection ? rewriteDataSection(dataSection.data) : null;

const memoryImport = [...encStr(rawMemModule), ...encStr(rawMemName), 0x02, 0x04, 0x00];
const imported = encVec([...retainedImports, memoryImport]);
const rewrittenFunctionTypes = encVec([...definedTypes, ...markerTypes].map((idx) => encU32(idx)));
const stubBodies = markerSpecs.map(scalarStubBody);
const rewrittenCode = encVec([...rewrittenBodies, ...stubBodies]);
const output = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
for (const s of sections) {
  if (s.id === 0) continue; // drop stale linker name/custom-section indices
  if (s.id === 4 || s.id === 9) continue; // table-free source was checked above and code parser rejects table use
  if (s.id === 2) output.push(...encSection(2, imported));
  else if (s.id === 3) output.push(...encSection(3, rewrittenFunctionTypes));
  else if (s.id === 7 && rebuiltExports) output.push(...rebuiltExports);
  else if (s.id === 10) output.push(...encSection(10, rewrittenCode));
  else if (s.id === 11 && rebuiltData) output.push(...rebuiltData);
  else output.push(...encSection(s.id, [...s.data]));
}
writeFileSync(outPath, Uint8Array.from(output));
console.log(`RAW_GUESTVA_HOISTED_MODULE_BUILT helpers=${retainedImports.length} checked_scalar_stubs=${markerNames.length} imports=${retainedImports.length + 1} data_segments=${dataSection ? readU32(dataSection.data, { p: 0 }) : 0} active_data_memidx=0 loops=validated_by_llvm_pass bytes=${output.length}`);

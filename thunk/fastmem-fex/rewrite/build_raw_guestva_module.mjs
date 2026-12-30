#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Binds placeholder __kwfex_gva_raw_* function imports in clang-compiled
 * guestva_call_body.wasm to REAL WebAssembly Memory 1 (memory64, imported as
 * "kwfex_guestva_raw" "mem") integer load/store instructions (including static
 * memarg.offset=8 and offset=16).
 *
 * The resulting guestva_call_body_raw.wasm is then fed directly into the
 * standalone pre-load validator + rewriter (guestva_rewriter.mjs).
 */
import { readFileSync, writeFileSync } from "node:fs";
import {
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  encSection,
  encStr,
  encU32,
  encVec,
  parseSections,
} from "./guestva_rewriter.mjs";

const [inPath, outPath] = process.argv.slice(2);
if (!inPath || !outPath) {
  throw new Error("usage: build_raw_guestva_module.mjs <in.wasm> <out_raw.wasm>");
}

/* Raw Memory 1 opcode specs matching __kwfex_gva_raw_* declarations in guestva_call_body.c. */
const RAW_STUBS = new Map([
  ["__kwfex_gva_raw_load_u8",      { op: 0x2d, align: 0, offset: 0,  isStore: false }],
  ["__kwfex_gva_raw_load_u16",     { op: 0x2f, align: 1, offset: 0,  isStore: false }],
  ["__kwfex_gva_raw_load_u32",     { op: 0x28, align: 2, offset: 0,  isStore: false }],
  ["__kwfex_gva_raw_load_u64",     { op: 0x29, align: 3, offset: 0,  isStore: false }],
  ["__kwfex_gva_raw_load_u64_off8",{ op: 0x29, align: 3, offset: 8,  isStore: false }],
  ["__kwfex_gva_raw_load_u64_off16",{ op: 0x29, align: 3, offset: 16, isStore: false }],
  ["__kwfex_gva_raw_store_u8",     { op: 0x3a, align: 0, offset: 0,  isStore: true }],
  ["__kwfex_gva_raw_store_u16",    { op: 0x3b, align: 1, offset: 0,  isStore: true }],
  ["__kwfex_gva_raw_store_u32",    { op: 0x36, align: 2, offset: 0,  isStore: true }],
  ["__kwfex_gva_raw_store_u64",    { op: 0x37, align: 3, offset: 0,  isStore: true }],
]);

function readU32(buf, st) {
  let r = 0, s = 0;
  while (true) {
    const b = buf[st.p++];
    r |= (b & 0x7f) << s;
    if ((b & 0x80) === 0) return r >>> 0;
    s += 7;
  }
}
function readStr(buf, st) {
  const n = readU32(buf, st);
  const s = Buffer.from(buf.subarray(st.p, st.p + n)).toString("utf8");
  st.p += n;
  return s;
}

const rawBytes = new Uint8Array(readFileSync(inPath));
const sections = parseSections(rawBytes);

const impSec = sections.find((s) => s.id === 2);
const funcSec = sections.find((s) => s.id === 3);
const codeSec = sections.find((s) => s.id === 10);
if (!impSec || !funcSec || !codeSec) {
  throw new Error("expected import, function, and code sections in clang output");
}

/* Parse imports: expect ONLY env.__kwfex_gva_raw_* func imports (and optional memory). */
const ist = { p: 0 };
const impCount = readU32(impSec.data, ist);
const stubTypes = [];
const stubSpecs = [];
const stubNames = [];
for (let i = 0; i < impCount; i++) {
  const mod = readStr(impSec.data, ist);
  const name = readStr(impSec.data, ist);
  const kind = impSec.data[ist.p++];
  if (kind !== 0 || mod !== "env" || !RAW_STUBS.has(name)) {
    throw new Error(`unexpected import from clang output: "${mod}"."${name}" (kind=${kind})`);
  }
  const typeIdx = readU32(impSec.data, ist);
  stubTypes.push(typeIdx);
  stubSpecs.push(RAW_STUBS.get(name));
  stubNames.push(name);
}

/* Note: original func indices 0..stubTypes.length-1 become DEFINED functions
 * placed at the front of the defined function section — so ZERO call-index
 * shifting is needed inside clang's compiled bodies! */
const fst = { p: 0 };
const origDefCount = readU32(funcSec.data, fst);
const origDefTypes = [];
for (let i = 0; i < origDefCount; i++) origDefTypes.push(readU32(funcSec.data, fst));

const cst = { p: 0 };
const origBodyCount = readU32(codeSec.data, cst);
const origBodiesRaw = [];
for (let i = 0; i < origBodyCount; i++) {
  const sz = readU32(codeSec.data, cst);
  origBodiesRaw.push([...encU32(sz), ...codeSec.data.subarray(cst.p, cst.p + sz)]);
  cst.p += sz;
}

/* Emit Memory 1 (memory64: flags=0x04, min=0n) import as ONLY import. */
const mem1Import = [
  ...encStr(RAW_MEM_MODULE),
  ...encStr(RAW_MEM_NAME),
  0x02, /* memory */
  0x04, /* memory64, no max */
  0x00, /* min 0 pages */
];

/* Build real Memory 1 load/store instruction bodies (multi-memory align|0x40, memidx=1, offset). */
const stubBodiesRaw = stubSpecs.map((sp) => {
  const expr = sp.isStore
    ? [0x20, 0x00, 0x20, 0x01, sp.op, sp.align | 0x40, 0x01, ...encU32(sp.offset), 0x0b]
    : [0x20, 0x00, sp.op, sp.align | 0x40, 0x01, ...encU32(sp.offset), 0x0b];
  const body = [0x00 /* 0 local decls */, ...expr];
  return [...encU32(body.length), ...body];
});

const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
for (const s of sections) {
  if (s.id === 2) {
    out.push(...encSection(2, encVec([mem1Import])));
  } else if (s.id === 3) {
    out.push(...encSection(3, encVec([...stubTypes, ...origDefTypes].map(encU32))));
  } else if (s.id === 10) {
    out.push(...encSection(10, encVec([...stubBodiesRaw, ...origBodiesRaw])));
  } else if (s.id === 0) {
    /* strip custom sections */
  } else {
    out.push(...encSection(s.id, [...s.data]));
  }
}

writeFileSync(outPath, Uint8Array.from(out));
console.log(`RAW_GUESTVA_MODULE_BUILT stubs=${stubNames.length} bytes=${out.length} mem1_import=${RAW_MEM_MODULE}.${RAW_MEM_NAME}`);

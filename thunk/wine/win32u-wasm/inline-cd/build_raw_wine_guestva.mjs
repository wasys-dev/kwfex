#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Binds placeholder env.__kwfex_gva_raw_{load,store}_u32 imports in
 * clang-compiled wine_dib_inline_unit.wasm to real WebAssembly Memory 1
 * (memory64, imported as "kwfex_guestva_raw" "mem") load/store instructions,
 * using Z3 #115's exported helpers directly (zero duplicated emitter logic!).
 */
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [emitterPath, inPath, outPath] = process.argv.slice(2);
if (!emitterPath || !inPath || !outPath) {
  throw new Error("usage: build_raw_wine_guestva.mjs <guestva_inline_emitter.mjs> <in.wasm> <out_raw.wasm>");
}

const emitter = await import(pathToFileURL(emitterPath).href);
const { RAW_MEM_MODULE, RAW_MEM_NAME, encSection, encStr, encU32, encVec, parseSections } = emitter;

const RAW_STUBS = new Map([
  ["__kwfex_gva_raw_load_u8",   { kind: "ld", op: 0x2d, align: 0, offset: 0 }],
  ["__kwfex_gva_raw_load_u16",  { kind: "ld", op: 0x2f, align: 1, offset: 0 }],
  ["__kwfex_gva_raw_load_u32",  { kind: "ld", op: 0x28, align: 2, offset: 0 }],
  ["__kwfex_gva_raw_store_u8",  { kind: "st", op: 0x3a, align: 0, offset: 0 }],
  ["__kwfex_gva_raw_store_u16", { kind: "st", op: 0x3b, align: 1, offset: 0 }],
  ["__kwfex_gva_raw_store_u32", { kind: "st", op: 0x36, align: 2, offset: 0 }],
  ["__kwfex_gva_raw_copy_g2g",  { kind: "copy_g2g" }],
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
  stubTypes.push(readU32(impSec.data, ist));
  stubSpecs.push(RAW_STUBS.get(name));
  stubNames.push(name);
}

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

const mem1Import = [
  ...encStr(RAW_MEM_MODULE),
  ...encStr(RAW_MEM_NAME),
  0x02, /* memory */
  0x04, /* memory64, no max */
  0x00, /* min 0 pages */
];

const stubBodiesRaw = stubSpecs.map((sp) => {
  let expr;
  if (sp.kind === "copy_g2g") {
    /* memory.copy dstMem=1 (GuestVA), srcMem=1 (GuestVA): Z3 #115 lowers to bulk inline fast path + checked slow fallback! */
    expr = [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0a, 0x01, 0x01, 0x0b];
  } else if (sp.kind === "st") {
    expr = [0x20, 0x00, 0x20, 0x01, sp.op, sp.align | 0x40, 0x01, ...encU32(sp.offset), 0x0b];
  } else {
    expr = [0x20, 0x00, sp.op, sp.align | 0x40, 0x01, ...encU32(sp.offset), 0x0b];
  }
  const body = [0x00, ...expr];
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
console.log(`WINE_RAW_GUESTVA_BUILT stubs=${stubNames.length} bytes=${out.length} mem1=${RAW_MEM_MODULE}.${RAW_MEM_NAME}`);

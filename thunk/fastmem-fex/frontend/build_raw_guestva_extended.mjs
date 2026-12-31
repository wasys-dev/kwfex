#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// #92-compatible raw memory1 binder for v128 and guest/guest bulk markers.
import { readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [rewriterPath, inPath, outPath] = process.argv.slice(2);
if (![rewriterPath, inPath, outPath].every(Boolean)) {
  throw new Error("usage: build_raw_guestva_extended.mjs pinned-rewriter.mjs in.wasm out.wasm");
}
const { RAW_MEM_MODULE, RAW_MEM_NAME, encSection, encStr, encU32, encVec, parseSections } =
  await import(pathToFileURL(rewriterPath).href);

function readU32(buf, st) {
  let value = 0;
  let shift = 0;
  while (true) {
    if (st.p >= buf.length || shift > 28) throw new Error("malformed import section");
    const byte = buf[st.p++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return value >>> 0;
    shift += 7;
  }
}
function readStr(buf, st) {
  const length = readU32(buf, st);
  if (st.p + length > buf.length) throw new Error("truncated import name");
  const value = Buffer.from(buf.subarray(st.p, st.p + length)).toString("utf8");
  st.p += length;
  return value;
}

const specs = new Map([
  ["__kwfex_gva_raw_load_v128", { kind: "load_v128" }],
  ["__kwfex_gva_raw_store_v128", { kind: "store_v128" }],
  ["__kwfex_gva_raw_memcpy_gg", { kind: "copy_gg" }],
  ["__kwfex_gva_raw_memset_g", { kind: "fill_g" }],
]);
const bytes = new Uint8Array(readFileSync(inPath));
const sections = parseSections(bytes);
const importSection = sections.find((section) => section.id === 2);
const functionSection = sections.find((section) => section.id === 3);
const codeSection = sections.find((section) => section.id === 10);
if (!importSection || !functionSection || !codeSection) {
  throw new Error("expected clang import, function, and code sections");
}

const imports = { p: 0 };
const importCount = readU32(importSection.data, imports);
const stubTypes = [];
const stubSpecs = [];
const stubNames = [];
for (let i = 0; i < importCount; i++) {
  const moduleName = readStr(importSection.data, imports);
  const name = readStr(importSection.data, imports);
  const kind = importSection.data[imports.p++];
  if (kind !== 0 || moduleName !== "env" || !specs.has(name)) {
    throw new Error(`unexpected extended marker import ${moduleName}.${name} kind=${kind}`);
  }
  stubTypes.push(readU32(importSection.data, imports));
  stubSpecs.push(specs.get(name));
  stubNames.push(name);
}
if (imports.p !== importSection.data.length) throw new Error("trailing clang import bytes");

const functionReader = { p: 0 };
const definedCount = readU32(functionSection.data, functionReader);
const definedTypes = [];
for (let i = 0; i < definedCount; i++) definedTypes.push(readU32(functionSection.data, functionReader));
if (functionReader.p !== functionSection.data.length) throw new Error("trailing function section bytes");

const codeReader = { p: 0 };
const bodyCount = readU32(codeSection.data, codeReader);
const originalBodies = [];
for (let i = 0; i < bodyCount; i++) {
  const size = readU32(codeSection.data, codeReader);
  if (codeReader.p + size > codeSection.data.length) throw new Error("truncated function body");
  originalBodies.push([...encU32(size), ...codeSection.data.subarray(codeReader.p, codeReader.p + size)]);
  codeReader.p += size;
}
if (codeReader.p !== codeSection.data.length || bodyCount !== definedCount) {
  throw new Error("function/code count mismatch");
}

const memImport = [
  ...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME),
  0x02, 0x04, 0x00, // memory64, min 0
];
const bodies = stubSpecs.map(({ kind }) => {
  let expr;
  if (kind === "load_v128") {
    expr = [0x20, 0x00, 0xfd, 0x00, 0x44, 0x01, 0x00, 0x0b];
  } else if (kind === "store_v128") {
    expr = [0x20, 0x00, 0x20, 0x01, 0xfd, 0x0b, 0x44, 0x01, 0x00, 0x0b];
  } else if (kind === "copy_gg") {
    expr = [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0a, 0x01, 0x01, 0x0b];
  } else {
    expr = [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 0x0b, 0x01, 0x0b];
  }
  const body = [0x00, ...expr]; // no locals
  return [...encU32(body.length), ...body];
});

const output = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
for (const section of sections) {
  if (section.id === 2) output.push(...encSection(2, encVec([memImport])));
  else if (section.id === 3) output.push(...encSection(3, encVec([...stubTypes, ...definedTypes].map(encU32))));
  else if (section.id === 10) output.push(...encSection(10, encVec([...bodies, ...originalBodies])));
  else if (section.id !== 0) output.push(...encSection(section.id, [...section.data]));
}
writeFileSync(outPath, Uint8Array.from(output));
console.log(`RAW_GUESTVA_EXTENDED_MODULE_BUILT stubs=${stubNames.length} bytes=${output.length} memory1=${RAW_MEM_MODULE}.${RAW_MEM_NAME}`);

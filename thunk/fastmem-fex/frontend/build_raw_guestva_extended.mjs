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
function readU64(buf, st) {
  let value = 0n;
  let shift = 0n;
  for (;;) {
    if (st.p >= buf.length || shift > 63n) throw new Error("malformed table limits");
    const byte = buf[st.p++];
    if (shift === 63n && (byte & 0x7e) !== 0) throw new Error("table limit exceeds u64 encoding");
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return value;
    shift += 7n;
  }
}
function readStr(buf, st) {
  const length = readU32(buf, st);
  if (st.p + length > buf.length) throw new Error("truncated import name");
  const value = Buffer.from(buf.subarray(st.p, st.p + length)).toString("utf8");
  st.p += length;
  return value;
}

function hasTableExport(section) {
  if (!section) return false;
  const st = { p: 0 };
  const count = readU32(section.data, st);
  for (let i = 0; i < count; i++) {
    readStr(section.data, st);
    if (st.p >= section.data.length) throw new Error("truncated export kind");
    const kind = section.data[st.p++];
    readU32(section.data, st);
    if (kind === 1) return true;
  }
  if (st.p !== section.data.length) throw new Error("trailing export section bytes");
  return false;
}

function elementSegmentCount(section) {
  if (!section) return 0;
  const st = { p: 0 };
  const count = readU32(section.data, st);
  if (count === 0 && st.p !== section.data.length) {
    throw new Error("trailing element section bytes");
  }
  return count;
}

function dropEmptyTable64(section, allSections) {
  if (!section) return null;
  const st = { p: 0 };
  const count = readU32(section.data, st);
  let removed = 0;
  let hasOtherTable = false;
  const removedBounds = [];
  for (let i = 0; i < count; i++) {
    if (st.p >= section.data.length) throw new Error("truncated table type");
    const refType = section.data[st.p++];
    if (refType !== 0x70 && refType !== 0x6f) {
      throw new Error(`unsupported reference type in table ${i}: 0x${refType.toString(16)}`);
    }
    const flags = readU32(section.data, st);
    if ((flags & ~0x05) !== 0) throw new Error(`unsupported table limits flags 0x${flags.toString(16)}`);
    const table64 = (flags & 0x04) !== 0;
    const hasMax = (flags & 0x01) !== 0;
    if (!table64) {
      hasOtherTable = true;
      readU32(section.data, st);
      if (hasMax) readU32(section.data, st);
      continue;
    }
    const min = readU64(section.data, st);
    const max = hasMax ? readU64(section.data, st) : null;
    if (max !== null && max < min) throw new Error(`table64 ${i} has invalid bounds min=${min} max=${max}`);
    removed++;
    removedBounds.push(`${min}/${max ?? "none"}`);
  }
  if (st.p !== section.data.length) throw new Error("trailing table section bytes");
  if (removed === 0) return null;
  const exported = hasTableExport(allSections.find((candidate) => candidate.id === 7));
  const elements = elementSegmentCount(allSections.find((candidate) => candidate.id === 9));
  if (hasOtherTable || exported || elements !== 0) {
    const reason = [
      hasOtherTable ? "mixed_table32" : null,
      exported ? "table_export" : null,
      elements !== 0 ? `element_segments=${elements}` : null,
    ].filter(Boolean).join(",");
    console.log(`RAW_GUESTVA_TABLE64_PRESERVED count=${removed} bounds=${removedBounds.join(",")} reason=${reason}`);
    return null;
  }
  console.log(`RAW_GUESTVA_UNUSED_TABLE64_REMOVED count=${removed} bounds=${removedBounds.join(",")} exports=0 elements=0; WABT validates no code references`);
  return true;
}

const specs = new Map([
  ["__kwfex_gva_raw_load_v128", { kind: "load_v128" }],
  ["__kwfex_gva_raw_store_v128", { kind: "store_v128" }],
  ["__kwfex_gva_raw_memcpy_gg", { kind: "copy_gg" }],
  ["__kwfex_gva_raw_memset_g", { kind: "fill_g" }],
]);
const bytes = new Uint8Array(readFileSync(inPath));
const sections = parseSections(bytes);
const dropTable64Section = dropEmptyTable64(
  sections.find((section) => section.id === 4), sections);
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
  else if (section.id === 4 && dropTable64Section) { /* unused linker table64; WABT checks code references */ }
  else if (section.id !== 0) output.push(...encSection(section.id, [...section.data]));
}
writeFileSync(outPath, Uint8Array.from(output));
console.log(`RAW_GUESTVA_EXTENDED_MODULE_BUILT stubs=${stubNames.length} bytes=${output.length} memory1=${RAW_MEM_MODULE}.${RAW_MEM_NAME}`);

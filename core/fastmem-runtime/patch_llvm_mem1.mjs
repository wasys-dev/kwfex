#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Generic pure-Node multi-memory Wasm64 patcher for LLVM GuestVA auto-hoisted
 * modules (zero external dependencies; generalizes `patch_mem1.mjs`).
 *
 * Transforms `wasm-ld-22` output linked with `wine_mem1_runtime_helpers.o`:
 *   1. Inserts imported guest RAM `kwfex_guest_mem.memory` (`memory64`, min=0,
 *      non-shared) at `memidx = 0`.
 *   2. Shifts private memory (loads/stores, bulk memory, SIMD loads/stores,
 *      active data segments, `"memory"` export) `0 -> 1`.
 *   3. Inlines every `kwfex_backing_raw.*` and `kwfex_mem1_raw.*` import call
 *      directly as raw `memidx = 0` Wasm instructions (zero call overhead,
 *      zero `mem0` bounce staging: `copy_b2p=0 copy_p2b=0`).
 *   4. Redirects `kwfex_guestva_raw.page_slice_rw_span` -> in-module
 *      `kwfex_mem1_page_slice_rw_span` and (outside the cache helpers
 *      themselves) `page_slice_{read,write}_span` -> cached in-module wrappers.
 *   5. Validates with Node `WebAssembly.validate()`, exact `5` imports,
 *      `0` `env.*`/`wasi_*` imports, and binary SIMD128 opcode scan.
 */
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inPath = opt("--in");
const outPath = opt("--out");
const requireI16x8Mul = opt("--require-i16x8-mul") !== "0";
const requireV128 = opt("--require-v128") !== "0";
const requireMem0Copy = opt("--require-mem0-copy") === "1";
const passthroughRaw = opt("--passthrough-modules") || "";
const passthroughModules = new Set(
  passthroughRaw.split(",").map((s) => s.trim()).filter(Boolean)
);
for (const pm of passthroughModules) {
  assert.ok(pm !== "env" && !pm.startsWith("wasi_"), `forbidden passthrough module ${pm}`);
}
assert.ok(
  inPath && outPath,
  "usage: patch_llvm_mem1.mjs --in <in.wasm> --out <out.wasm> [--require-i16x8-mul 0|1] [--require-v128 0|1] [--require-mem0-copy 0|1] [--passthrough-modules m1,m2]"
);

const INLINE_OPS = new Map([
  ["load_u8",    [0x2d, 0x00, 0x00]],             /* i32.load8_u  mem0 align=0 off=0 */
  ["load_u16",   [0x2f, 0x00, 0x00]],             /* i32.load16_u mem0 align=0 off=0 */
  ["load_u32",   [0x28, 0x00, 0x00]],             /* i32.load     mem0 align=0 off=0 */
  ["load_u64",   [0x29, 0x00, 0x00]],             /* i64.load     mem0 align=0 off=0 */
  ["store_u8",   [0x3a, 0x00, 0x00]],             /* i32.store8   mem0 align=0 off=0 */
  ["store_u16",  [0x3b, 0x00, 0x00]],             /* i32.store16  mem0 align=0 off=0 */
  ["store_u32",  [0x36, 0x00, 0x00]],             /* i32.store    mem0 align=0 off=0 */
  ["store_u64",  [0x37, 0x00, 0x00]],             /* i64.store    mem0 align=0 off=0 */
  ["load_v64",   [0xfd, 0x5d, 0x00, 0x00]],       /* v128.load64_zero mem0 align=0 off=0 */
  ["store_v64",  [0xfd, 0x5b, 0x00, 0x00, 0x00]], /* v128.store64_lane mem0 align=0 off=0 lane=0 */
  ["load_v128",  [0xfd, 0x00, 0x00, 0x00]],       /* v128.load    mem0 align=0 off=0 */
  ["store_v128", [0xfd, 0x0b, 0x00, 0x00]],       /* v128.store   mem0 align=0 off=0 */
  ["copy_b2b",     [0xad, 0xfc, 0x0a, 0x00, 0x00]], /* i64.extend_i32_u; memory.copy 0 0 */
  ["copy_g2g",     [0xad, 0xfc, 0x0a, 0x00, 0x00]], /* i64.extend_i32_u; memory.copy 0 0 */
  ["memory_copy",  [0xad, 0xfc, 0x0a, 0x00, 0x00]], /* i64.extend_i32_u; memory.copy 0 0 */
  ["fill_b",       [0xad, 0xfc, 0x0b, 0x00]],       /* i64.extend_i32_u; memory.fill 0 */
]);

const KEPT_HOST_IMPORTS = new Set([
  "page_slice_read_span",
  "page_slice_write_span",
  "preflight_read_span",
  "preflight_write_span",
]);

const enc = new TextEncoder();
const dec = new TextDecoder();

function encUleb(val) {
  let v = typeof val === "bigint" ? val : BigInt(val >>> 0);
  const out = [];
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) b |= 0x80;
    out.push(b);
  } while (v !== 0n);
  return out;
}
function encStr(s) {
  const b = enc.encode(s);
  return [...encUleb(b.length), ...b];
}
function makeReader(buf, start = 0, end = buf.length) {
  return { buf, pos: start, end };
}
function readByte(r) {
  assert.ok(r.pos < r.end, "unexpected EOF");
  return r.buf[r.pos++];
}
function readBytes(r, n) {
  assert.ok(r.pos + n <= r.end, "unexpected EOF reading bytes");
  const out = r.buf.subarray(r.pos, r.pos + n);
  r.pos += n;
  return out;
}
function readUleb(r, bits = 32) {
  const start = r.pos;
  let val = 0n, shift = 0n;
  for (let i = 0; i < Math.ceil(bits / 7) + 1; i++) {
    const b = readByte(r);
    val |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { val, raw: r.buf.subarray(start, r.pos) };
    shift += 7n;
  }
  throw new Error("ULEB overflow");
}
function readSleb(r, bits = 64) {
  const start = r.pos;
  for (let i = 0; i < Math.ceil(bits / 7) + 1; i++) {
    const b = readByte(r);
    if ((b & 0x80) === 0) return r.buf.subarray(start, r.pos);
  }
  throw new Error("SLEB overflow");
}
function readStr(r) {
  return dec.decode(readBytes(r, Number(readUleb(r, 32).val)));
}
function readMemArgShiftToMem1(r, out) {
  const flags = Number(readUleb(r, 32).val);
  if ((flags & 0x40) !== 0) {
    assert.equal(Number(readUleb(r, 32).val), 0, "unexpected non-zero memidx in input");
  }
  const offRaw = readUleb(r, 64).raw;
  out.push(...encUleb(flags | 0x40), 0x01, ...offRaw);
}

const src = readFileSync(inPath);
assert.ok(
  src.length >= 8 &&
    src[0] === 0x00 && src[1] === 0x61 && src[2] === 0x73 && src[3] === 0x6d &&
    src[4] === 0x01 && src[5] === 0x00 && src[6] === 0x00 && src[7] === 0x00,
  "invalid Wasm magic/version"
);

const sections = [];
const topR = makeReader(src, 8, src.length);
while (topR.pos < topR.end) {
  const id = readByte(topR);
  const size = Number(readUleb(topR, 32).val);
  sections.push({ id, payload: readBytes(topR, size) });
}

// Pre-scan exports to locate optional in-module cache/helper wrappers
const exportFuncByName = new Map();
const sec7 = sections.find((s) => s.id === 7);
if (sec7) {
  const r = makeReader(sec7.payload);
  const cnt = Number(readUleb(r, 32).val);
  for (let i = 0; i < cnt; i++) {
    const name = readStr(r);
    const kind = readByte(r);
    const idx = Number(readUleb(r, 32).val);
    if (kind === 0) exportFuncByName.set(name, idx);
  }
}

const oldToNewFunc = new Map();
const inlineFuncOps = new Map();
const redirectFuncOldIdx = new Map();
let origFuncImportCount = 0;
let newFuncImportCount = 0;
let oldRawReadSpanIdx = -1;
let oldRawWriteSpanIdx = -1;
let oldRawPreflightReadIdx = -1;
let oldRawPreflightWriteIdx = -1;

const sec2 = sections.find((s) => s.id === 2);
assert.ok(sec2, "missing import section");
const keptImports = [[
  ...encStr("kwfex_guest_mem"),
  ...encStr("memory"),
  0x02, /* memory import */
  0x04, /* memory64 (0x04), non-shared, no max */
  0x00, /* min = 0 pages */
]];
{
  const r = makeReader(sec2.payload);
  const count = Number(readUleb(r, 32).val);
  for (let i = 0; i < count; i++) {
    const start = r.pos;
    const mod = readStr(r);
    const name = readStr(r);
    const kind = readByte(r);
    if (kind === 0x00) {
      readUleb(r, 32);
      const oldIdx = origFuncImportCount++;
      if (mod === "kwfex_backing_raw" || mod === "kwfex_mem1_raw") {
        if (name === "fill_u32" && exportFuncByName.has("kwfex_mem1_fill_u32")) {
          redirectFuncOldIdx.set(oldIdx, exportFuncByName.get("kwfex_mem1_fill_u32"));
        } else {
          const opBytes = INLINE_OPS.get(name);
          assert.ok(opBytes, `unknown inline import ${mod}.${name}`);
          inlineFuncOps.set(oldIdx, opBytes);
        }
      } else if (mod === "kwfex_guestva_raw" && name === "page_slice_rw_span") {
        assert.ok(
          exportFuncByName.has("kwfex_mem1_page_slice_rw_span"),
          "module imports page_slice_rw_span but lacks kwfex_mem1_page_slice_rw_span"
        );
        redirectFuncOldIdx.set(oldIdx, exportFuncByName.get("kwfex_mem1_page_slice_rw_span"));
      } else if (mod === "kwfex_guestva_raw" && KEPT_HOST_IMPORTS.has(name)) {
        if (name === "page_slice_read_span") oldRawReadSpanIdx = oldIdx;
        if (name === "page_slice_write_span") oldRawWriteSpanIdx = oldIdx;
        if (name === "preflight_read_span") oldRawPreflightReadIdx = oldIdx;
        if (name === "preflight_write_span") oldRawPreflightWriteIdx = oldIdx;
        oldToNewFunc.set(oldIdx, newFuncImportCount++);
        keptImports.push([...r.buf.subarray(start, r.pos)]);
      } else if (passthroughModules.has(mod)) {
        oldToNewFunc.set(oldIdx, newFuncImportCount++);
        keptImports.push([...r.buf.subarray(start, r.pos)]);
      } else {
        throw new Error(`forbidden import ${mod}.${name}`);
      }
    } else if (kind === 0x02) {
      throw new Error(`unexpected memory import ${mod}.${name}`);
    } else {
      throw new Error(`unsupported import kind ${kind} (${mod}.${name})`);
    }
  }
}

const cachedReadOldIdx = exportFuncByName.get("kwfex_mem1_page_slice_read_span") ?? -1;
const cachedWriteOldIdx = exportFuncByName.get("kwfex_mem1_page_slice_write_span") ?? -1;
const cachedRwOldIdx = exportFuncByName.get("kwfex_mem1_page_slice_rw_span") ?? -1;
const cachedPreflightReadOldIdx = exportFuncByName.get("kwfex_mem1_preflight_read_span") ?? -1;
const cachedPreflightWriteOldIdx = exportFuncByName.get("kwfex_mem1_preflight_write_span") ?? -1;

function remapFuncIdx(oldIdx) {
  if (redirectFuncOldIdx.has(oldIdx)) return remapFuncIdx(redirectFuncOldIdx.get(oldIdx));
  if (oldToNewFunc.has(oldIdx)) return oldToNewFunc.get(oldIdx);
  assert.ok(!inlineFuncOps.has(oldIdx), `unexpected non-call ref to inlined import ${oldIdx}`);
  return newFuncImportCount + (oldIdx - origFuncImportCount);
}

function copyConstExpr(r, out) {
  while (true) {
    const op = readByte(r);
    out.push(op);
    if (op === 0x0b) break;
    if (op === 0x41) out.push(...readSleb(r, 32));
    else if (op === 0x42) out.push(...readSleb(r, 64));
    else if (op === 0x43) out.push(...readBytes(r, 4));
    else if (op === 0x44) out.push(...readBytes(r, 8));
    else if (op === 0x23) out.push(...readUleb(r, 32).raw);
    else if (op === 0xd0) out.push(...readSleb(r, 33));
    else if (op === 0xd2) out.push(...encUleb(remapFuncIdx(Number(readUleb(r, 32).val))));
    else if (op === 0x6a || op === 0x6b || op === 0x6c || op === 0x7c || op === 0x7d || op === 0x7e) {
      /* extended const ops */
    } else {
      throw new Error(`unsupported const expr op 0x${op.toString(16)}`);
    }
  }
}

function rewriteExportSection(payload) {
  const r = makeReader(payload);
  const count = Number(readUleb(r, 32).val);
  const out = [...encUleb(count)];
  for (let i = 0; i < count; i++) {
    const name = readStr(r);
    const kind = readByte(r);
    const idx = Number(readUleb(r, 32).val);
    out.push(...encStr(name), kind);
    if (kind === 0x00) out.push(...encUleb(remapFuncIdx(idx)));
    else if (kind === 0x02) {
      assert.equal(idx, 0, `unexpected exported memory index ${idx}`);
      out.push(...encUleb(1));
    } else out.push(...encUleb(idx));
  }
  return Uint8Array.from(out);
}

function rewriteElemSection(payload) {
  const r = makeReader(payload);
  const count = Number(readUleb(r, 32).val);
  const chunks = [Uint8Array.from(encUleb(count))];
  let remappedElems = 0;
  for (let i = 0; i < count; i++) {
    const out = [];
    const flagR = readUleb(r, 32);
    const flag = Number(flagR.val);
    out.push(...flagR.raw);
    if (flag === 0 || flag === 4) copyConstExpr(r, out);
    else if (flag === 2 || flag === 6) { out.push(...readUleb(r, 32).raw); copyConstExpr(r, out); }
    if (flag === 1 || flag === 2 || flag === 3) out.push(readByte(r));
    else if (flag === 5 || flag === 6 || flag === 7) out.push(...readSleb(r, 33));
    const nR = readUleb(r, 32);
    const n = Number(nR.val);
    out.push(...nR.raw);
    if (flag <= 3) {
      for (let j = 0; j < n; j++) {
        out.push(...encUleb(remapFuncIdx(Number(readUleb(r, 32).val))));
        remappedElems++;
      }
    } else {
      for (let j = 0; j < n; j++) { copyConstExpr(r, out); remappedElems++; }
    }
    chunks.push(Uint8Array.from(out));
  }
  return { payload: Buffer.concat(chunks), remappedElems };
}

function rewriteDataSection(payload) {
  const r = makeReader(payload);
  const count = Number(readUleb(r, 32).val);
  const chunks = [Uint8Array.from(encUleb(count))];
  for (let i = 0; i < count; i++) {
    const out = [];
    const flags = Number(readUleb(r, 32).val);
    if (flags === 0) {
      out.push(...encUleb(2), 0x01);
      copyConstExpr(r, out);
    } else if (flags === 1) {
      out.push(0x01);
    } else if (flags === 2) {
      assert.equal(Number(readUleb(r, 32).val), 0, "unexpected active data memidx != 0");
      out.push(...encUleb(2), 0x01);
      copyConstExpr(r, out);
    } else {
      throw new Error(`unsupported data segment flags=${flags}`);
    }
    const lenRaw = readUleb(r, 32);
    out.push(...lenRaw.raw);
    chunks.push(Uint8Array.from(out), readBytes(r, Number(lenRaw.val)));
  }
  return Buffer.concat(chunks);
}

function rewriteCodeBody(bodyBytes, oldFuncIdx) {
  const isCacheHelper =
    oldFuncIdx === cachedReadOldIdx ||
    oldFuncIdx === cachedWriteOldIdx ||
    oldFuncIdx === cachedRwOldIdx ||
    oldFuncIdx === cachedPreflightReadOldIdx ||
    oldFuncIdx === cachedPreflightWriteOldIdx;
  const r = makeReader(bodyBytes);
  const out = [];
  const localGroups = readUleb(r, 32);
  out.push(...localGroups.raw);
  for (let g = 0; g < Number(localGroups.val); g++) {
    out.push(...readUleb(r, 32).raw, readByte(r));
  }
  let inlineCount = 0, mem1ShiftCount = 0, cacheRedirectCount = 0;
  while (r.pos < r.end) {
    const op = readByte(r);
    if (op === 0x02 || op === 0x03 || op === 0x04) {
      out.push(op, ...readSleb(r, 33));
    } else if (op === 0x0c || op === 0x0d) {
      out.push(op, ...readUleb(r, 32).raw);
    } else if (op === 0x0e) {
      const n = readUleb(r, 32);
      out.push(op, ...n.raw);
      for (let i = 0; i <= Number(n.val); i++) out.push(...readUleb(r, 32).raw);
    } else if (op === 0x10) {
      const oldIdx = Number(readUleb(r, 32).val);
      if (inlineFuncOps.has(oldIdx)) {
        out.push(...inlineFuncOps.get(oldIdx));
        inlineCount++;
      } else if (!isCacheHelper && cachedReadOldIdx >= 0 && oldIdx === oldRawReadSpanIdx) {
        out.push(op, ...encUleb(remapFuncIdx(cachedReadOldIdx)));
        cacheRedirectCount++;
      } else if (!isCacheHelper && cachedWriteOldIdx >= 0 && oldIdx === oldRawWriteSpanIdx) {
        out.push(op, ...encUleb(remapFuncIdx(cachedWriteOldIdx)));
        cacheRedirectCount++;
      } else if (!isCacheHelper && cachedPreflightReadOldIdx >= 0 && oldIdx === oldRawPreflightReadIdx) {
        out.push(op, ...encUleb(remapFuncIdx(cachedPreflightReadOldIdx)));
        cacheRedirectCount++;
      } else if (!isCacheHelper && cachedPreflightWriteOldIdx >= 0 && oldIdx === oldRawPreflightWriteIdx) {
        out.push(op, ...encUleb(remapFuncIdx(cachedPreflightWriteOldIdx)));
        cacheRedirectCount++;
      } else {
        out.push(op, ...encUleb(remapFuncIdx(oldIdx)));
      }
    } else if (op === 0x11 || op === 0x13) {
      out.push(op, ...readUleb(r, 32).raw, ...readUleb(r, 32).raw);
    } else if (op === 0x12) {
      const oldIdx = Number(readUleb(r, 32).val);
      assert.ok(!inlineFuncOps.has(oldIdx), "return_call to inlined import unsupported");
      out.push(op, ...encUleb(remapFuncIdx(oldIdx)));
    } else if (op === 0x1c) {
      const n = readUleb(r, 32);
      out.push(op, ...n.raw, ...readBytes(r, Number(n.val)));
    } else if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0b || op === 0x0f || op === 0x1a || op === 0x1b || op === 0xd1) {
      out.push(op);
    } else if (op === 0xd0) {
      out.push(op, ...readSleb(r, 33));
    } else if (op === 0xd2) {
      out.push(op, ...encUleb(remapFuncIdx(Number(readUleb(r, 32).val))));
    } else if (op >= 0x20 && op <= 0x26) {
      out.push(op, ...readUleb(r, 32).raw);
    } else if (op >= 0x28 && op <= 0x3e) {
      out.push(op);
      readMemArgShiftToMem1(r, out);
      mem1ShiftCount++;
    } else if (op === 0x3f || op === 0x40) {
      assert.equal(Number(readUleb(r, 32).val), 0, "unexpected memory.size/grow memidx != 0");
      out.push(op, 0x01);
      mem1ShiftCount++;
    } else if (op === 0x41) {
      out.push(op, ...readSleb(r, 32));
    } else if (op === 0x42) {
      out.push(op, ...readSleb(r, 64));
    } else if (op === 0x43) {
      out.push(op, ...readBytes(r, 4));
    } else if (op === 0x44) {
      out.push(op, ...readBytes(r, 8));
    } else if (op >= 0x45 && op <= 0xc4) {
      out.push(op);
    } else if (op === 0xfc) {
      const subR = readUleb(r, 32);
      const sub = Number(subR.val);
      out.push(0xfc, ...subR.raw);
      if (sub <= 7) {
        /* trunc_sat */
      } else if (sub === 8) {
        out.push(...readUleb(r, 32).raw);
        assert.equal(Number(readUleb(r, 32).val), 0);
        out.push(0x01);
        mem1ShiftCount++;
      } else if (sub === 9 || sub === 13 || (sub >= 15 && sub <= 17)) {
        out.push(...readUleb(r, 32).raw);
      } else if (sub === 10) {
        assert.equal(Number(readUleb(r, 32).val), 0);
        assert.equal(Number(readUleb(r, 32).val), 0);
        out.push(0x01, 0x01);
        mem1ShiftCount++;
      } else if (sub === 11) {
        assert.equal(Number(readUleb(r, 32).val), 0);
        out.push(0x01);
        mem1ShiftCount++;
      } else if (sub === 12 || sub === 14) {
        out.push(...readUleb(r, 32).raw, ...readUleb(r, 32).raw);
      } else {
        throw new Error(`unsupported 0xfc sub-opcode ${sub}`);
      }
    } else if (op === 0xfd) {
      const subR = readUleb(r, 32);
      const sub = Number(subR.val);
      out.push(0xfd, ...subR.raw);
      if ((sub >= 0 && sub <= 11) || sub === 92 || sub === 93) {
        readMemArgShiftToMem1(r, out);
        mem1ShiftCount++;
      } else if (sub >= 84 && sub <= 91) {
        readMemArgShiftToMem1(r, out);
        out.push(readByte(r));
        mem1ShiftCount++;
      } else if (sub === 12 || sub === 13) {
        out.push(...readBytes(r, 16));
      } else if (sub >= 21 && sub <= 34) {
        out.push(readByte(r));
      }
    } else {
      throw new Error(`unsupported Wasm opcode 0x${op.toString(16)} at body offset ${r.pos - 1}`);
    }
  }
  return { bytes: Uint8Array.from(out), inlineCount, mem1ShiftCount, cacheRedirectCount };
}

const rewrittenSec2 = Buffer.concat([
  Uint8Array.from(encUleb(keptImports.length)),
  ...keptImports.map((x) => Uint8Array.from(x)),
]);

const outParts = [src.subarray(0, 8)];
let totalInlined = 0, totalShifted = 0, totalCacheRedirects = 0, remappedElems = 0;
for (const s of sections) {
  assert.notEqual(s.id, 8, "unexpected start section");
  let payload = s.payload;
  if (s.id === 0) {
    const nr = makeReader(s.payload);
    if (readStr(nr) === "name") continue;
  }
  if (s.id === 2) payload = rewrittenSec2;
  else if (s.id === 7) payload = rewriteExportSection(s.payload);
  else if (s.id === 9) {
    const res = rewriteElemSection(s.payload);
    payload = res.payload;
    remappedElems = res.remappedElems;
  } else if (s.id === 10) {
    const r = makeReader(s.payload);
    const count = Number(readUleb(r, 32).val);
    const bodies = [];
    for (let i = 0; i < count; i++) {
      const sz = Number(readUleb(r, 32).val);
      const res = rewriteCodeBody(readBytes(r, sz), origFuncImportCount + i);
      totalInlined += res.inlineCount;
      totalShifted += res.mem1ShiftCount;
      totalCacheRedirects += res.cacheRedirectCount;
      bodies.push(Uint8Array.from(encUleb(res.bytes.length)), res.bytes);
    }
    payload = Buffer.concat([Uint8Array.from(encUleb(count)), ...bodies]);
  } else if (s.id === 11) payload = rewriteDataSection(s.payload);
  outParts.push(Uint8Array.from([s.id, ...encUleb(payload.length)]), payload);
}

const outBytes = Buffer.concat(outParts);
assert.ok(WebAssembly.validate(outBytes), "FATAL: patched mem1 wasm failed WebAssembly.validate()");
const mod = new WebAssembly.Module(outBytes);
const imps = WebAssembly.Module.imports(mod);
if (passthroughModules.size === 0) {
  assert.equal(imps.length, 5, `expected exact 5 imports, got ${imps.length}: ${JSON.stringify(imps)}`);
}
const memImp = imps.find((i) => i.kind === "memory");
assert.ok(memImp && memImp.module === "kwfex_guest_mem" && memImp.name === "memory", "missing kwfex_guest_mem.memory");
for (const i of imps) {
  assert.ok(
    i.module === "kwfex_guest_mem" || i.module === "kwfex_guestva_raw" || passthroughModules.has(i.module),
    `forbidden import ${i.module}.${i.name}`
  );
  assert.ok(i.module !== "env" && !i.module.startsWith("wasi_"), `forbidden env/wasi import ${i.module}.${i.name}`);
}

const hasSeq = (seq) => {
  outer: for (let i = 0; i <= outBytes.length - seq.length; i++) {
    for (let j = 0; j < seq.length; j++) if (outBytes[i + j] !== seq[j]) continue outer;
    return true;
  }
  return false;
};
if (requireV128) {
  assert.ok(hasSeq([0xfd, 0x00, 0x00, 0x00]), "missing inlined v128.load (mem0)");
  assert.ok(hasSeq([0xfd, 0x0b, 0x00, 0x00]), "missing inlined v128.store (mem0)");
}
if (requireI16x8Mul) {
  assert.ok(hasSeq([0xfd, 0x95, 0x01]), "missing SIMD128 i16x8.mul (0xfd 0x95 0x01)");
}
const hasMem0Copy = hasSeq([0xfc, 0x0a, 0x00, 0x00]);
if (requireMem0Copy) {
  assert.ok(hasMem0Copy, "missing native memory.copy 0 0 (0xfc 0x0a 0x00 0x00)");
}
assert.equal(hasSeq([0xfc, 0x0a, 0x01, 0x00]), false, "forbidden memory.copy g2p bounce found");
assert.equal(hasSeq([0xfc, 0x0a, 0x00, 0x01]), false, "forbidden memory.copy p2g bounce found");

writeFileSync(outPath, outBytes);
console.log(
  `PATCH_LLVM_MEM1_OK bytes=${outBytes.length} imports=${imps.length} inlined_mem1_ops=${totalInlined} shifted_priv_ops=${totalShifted} cache_redirects=${totalCacheRedirects} remapped_elems=${remappedElems} mem0_copy=${hasMem0Copy ? 1 : 0} copy_b2p=0 copy_p2b=0`
);

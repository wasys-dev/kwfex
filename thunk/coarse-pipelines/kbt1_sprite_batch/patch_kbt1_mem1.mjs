#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Pure-Node zero-dependency WebAssembly64 multi-memory binary patcher for
 * `kbt1_sprite_batch_mem1_w64.wasm`:
 *   1. Inserts imported guest RAM `kwfex_guest_mem.memory` (`memory64`, min=0,
 *      non-shared) at `memidx = 0`.
 *   2. Shifts the module's own private memory (`memory`, all Clang loads/stores,
 *      bulk memory ops, SIMD loads/stores, active data segments, and `"memory"`
 *      export) from `memidx = 0` -> `memidx = 1`.
 *   3. Strips every `kwfex_mem1_raw.*` import and inlines every `call` to them
 *      directly as raw `memidx = 0` (`kwfex_guest_mem.memory`) instructions:
 *        - load_u32   -> i32.load align=0 offset=0 (mem0)
 *        - store_u32  -> i32.store align=0 offset=0 (mem0)
 *        - load_v128  -> v128.load align=0 offset=0 (mem0)
 *        - store_v128 -> v128.store align=0 offset=0 (mem0)
 *        - copy_g2p   -> memory.copy dst=1 src=0
 *        - copy_p2g   -> memory.copy dst=0 src=1
 *        - copy_g2g   -> memory.copy dst=0 src=0
 *   4. Validates output with `WebAssembly.validate()` and asserts:
 *        - 0 env.* / wasi_* / kwfex_backing_raw / kwfex_mem1_raw imports
 *        - exactly 5 imports (1 memory64 + 4 kwfex_guestva_raw functions)
 *        - 0 active data segments targeting memidx 0!
 */
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inPath = opt("--in");
const outPath = opt("--out");
assert.ok(inPath && outPath, "Usage: patch_kbt1_mem1.mjs --in <in.wasm> --out <out.wasm>");

const INLINE_MEM1_OPS = new Map([
  ["load_u32",   [0x28, 0x00, 0x00]],       /* i32.load   mem0 align=0 off=0 */
  ["load_u64",   [0x29, 0x00, 0x00]],       /* i64.load   mem0 align=0 off=0 */
  ["store_u32",  [0x36, 0x00, 0x00]],       /* i32.store  mem0 align=0 off=0 */
  ["load_v128",  [0xfd, 0x00, 0x00, 0x00]], /* v128.load  mem0 align=0 off=0 */
  ["store_v128", [0xfd, 0x0b, 0x00, 0x00]], /* v128.store mem0 align=0 off=0 */
  ["copy_g2p",   [0xfc, 0x0a, 0x01, 0x00]], /* memory.copy dst=priv(1) src=guest(0) */
  ["copy_p2g",   [0xfc, 0x0a, 0x00, 0x01]], /* memory.copy dst=guest(0) src=priv(1) */
  ["copy_g2g",   [0xfc, 0x0a, 0x00, 0x00]], /* memory.copy dst=guest(0) src=guest(0) */
  ["fill_g",     [0xfc, 0x0b, 0x00]],       /* memory.fill dst=guest(0) */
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
  let shift = 0;
  for (let i = 0; i < Math.ceil(bits / 7) + 1; i++) {
    const b = readByte(r);
    if ((b & 0x80) === 0) return r.buf.subarray(start, r.pos);
    shift += 7;
  }
  throw new Error("SLEB overflow");
}
function readStr(r) {
  const len = Number(readUleb(r, 32).val);
  return dec.decode(readBytes(r, len));
}
function readRawMemArgAndShiftToMem1(r, out) {
  const flags = Number(readUleb(r, 32).val);
  if ((flags & 0x40) !== 0) {
    const memIdx = Number(readUleb(r, 32).val);
    assert.equal(memIdx, 0, `unexpected non-zero memidx=${memIdx} in input`);
  }
  const offRaw = readUleb(r, 64).raw;
  out.push(...encUleb(flags | 0x40), 0x01, ...offRaw);
}

const src = readFileSync(inPath);
assert.ok(src.length >= 8 &&
  src[0] === 0x00 && src[1] === 0x61 && src[2] === 0x73 && src[3] === 0x6d &&
  src[4] === 0x01 && src[5] === 0x00 && src[6] === 0x00 && src[7] === 0x00,
  "invalid Wasm magic/version");

/* Parse top-level sections in exact binary order. */
const sections = [];
const topR = makeReader(src, 8, src.length);
while (topR.pos < topR.end) {
  const id = readByte(topR);
  const size = Number(readUleb(topR, 32).val);
  const payload = readBytes(topR, size);
  sections.push({ id, payload });
}

/* First pass: inspect Section 2 (Import) to build func remap & inline table. */
const oldToNewFunc = new Map();
const inlineFuncOps = new Map();
let origFuncImportCount = 0;
let newFuncImportCount = 0;

function rewriteImportSection(payload) {
  const r = makeReader(payload);
  const count = Number(readUleb(r, 32).val);
  const kept = [];
  /* Always insert guest memory import first at memidx = 0! */
  kept.push([
    ...encStr("kwfex_guest_mem"),
    ...encStr("memory"),
    0x02, /* memory import */
    0x04, /* flags: memory64 (0x04), no max, non-shared */
    0x00, /* min = 0 pages */
  ]);

  for (let i = 0; i < count; i++) {
    const start = r.pos;
    const mod = readStr(r);
    const name = readStr(r);
    const kind = readByte(r);
    if (kind === 0x00) {
      const typeIdx = Number(readUleb(r, 32).val);
      const oldIdx = origFuncImportCount++;
      if (mod === "kwfex_mem1_raw") {
        const opBytes = INLINE_MEM1_OPS.get(name);
        assert.ok(opBytes, `unknown kwfex_mem1_raw import: ${name}`);
        inlineFuncOps.set(oldIdx, opBytes);
      } else {
        assert.equal(mod, "kwfex_guestva_raw", `forbidden import ${mod}.${name}`);
        oldToNewFunc.set(oldIdx, newFuncImportCount++);
        kept.push([...r.buf.subarray(start, r.pos)]);
      }
      void typeIdx;
    } else if (kind === 0x02) {
      throw new Error(`unexpected existing memory import ${mod}.${name}`);
    } else if (kind === 0x01) {
      /* table */
      readByte(r);
      const fl = Number(readUleb(r, 32).val);
      readUleb(r, 64);
      if (fl & 1) readUleb(r, 64);
      kept.push([...r.buf.subarray(start, r.pos)]);
    } else if (kind === 0x03) {
      readByte(r); readByte(r);
      kept.push([...r.buf.subarray(start, r.pos)]);
    } else {
      throw new Error(`unsupported import kind ${kind}`);
    }
  }
  return Buffer.concat([Uint8Array.from(encUleb(kept.length)), ...kept.map((x) => Uint8Array.from(x))]);
}

function remapFuncIdx(oldIdx) {
  if (oldToNewFunc.has(oldIdx)) return oldToNewFunc.get(oldIdx);
  assert.ok(!inlineFuncOps.has(oldIdx), `unexpected non-call reference to kwfex_mem1_raw func ${oldIdx}`);
  return newFuncImportCount + (oldIdx - origFuncImportCount);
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
      out.push(...encUleb(1)); /* private memory shifted to memidx 1! */
    } else out.push(...encUleb(idx));
  }
  return Uint8Array.from(out);
}

function rewriteDataSection(payload) {
  const r = makeReader(payload);
  const count = Number(readUleb(r, 32).val);
  const out = [...encUleb(count)];
  for (let i = 0; i < count; i++) {
    const flags = Number(readUleb(r, 32).val);
    if (flags === 0) {
      /* Active segment targeting memidx 0 -> explicitly target private memidx 1! */
      out.push(...encUleb(2), 0x01);
      copyConstExpr(r, out);
    } else if (flags === 1) {
      /* Passive segment */
      out.push(0x01);
    } else if (flags === 2) {
      const memIdx = Number(readUleb(r, 32).val);
      assert.equal(memIdx, 0, `unexpected active data memidx ${memIdx}`);
      out.push(...encUleb(2), 0x01);
      copyConstExpr(r, out);
    } else {
      throw new Error(`unsupported data segment flags=${flags}`);
    }
    const lenRaw = readUleb(r, 32);
    out.push(...lenRaw.raw, ...readBytes(r, Number(lenRaw.val)));
  }
  return Uint8Array.from(out);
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
    else if (op === 0xd2) out.push(...encUleb(remapFuncIdx(Number(readUleb(r, 32).val))));
    else throw new Error(`unsupported const expr opcode 0x${op.toString(16)}`);
  }
}

function rewriteElemSection(payload) {
  const r = makeReader(payload);
  const count = Number(readUleb(r, 32).val);
  assert.equal(count, 0, "expected 0 elem segments in kbt1_sprite_batch_mem1");
  return payload;
}

function rewriteCodeBody(bodyBytes) {
  const r = makeReader(bodyBytes);
  const out = [];
  const localGroups = readUleb(r, 32);
  out.push(...localGroups.raw);
  for (let g = 0; g < Number(localGroups.val); g++) {
    out.push(...readUleb(r, 32).raw, readByte(r));
  }

  let inlineCount = 0;
  let mem1ShiftCount = 0;
  while (r.pos < r.end) {
    const op = readByte(r);
    /* Control */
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
      } else {
        out.push(op, ...encUleb(remapFuncIdx(oldIdx)));
      }
    } else if (op === 0x11) {
      out.push(op, ...readUleb(r, 32).raw, ...readUleb(r, 32).raw);
    } else if (op === 0x12) {
      const oldIdx = Number(readUleb(r, 32).val);
      assert.ok(!inlineFuncOps.has(oldIdx), "return_call to kwfex_mem1_raw unsupported");
      out.push(op, ...encUleb(remapFuncIdx(oldIdx)));
    } else if (op === 0x13) {
      out.push(op, ...readUleb(r, 32).raw, ...readUleb(r, 32).raw);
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
      readRawMemArgAndShiftToMem1(r, out);
      mem1ShiftCount++;
    } else if (op === 0x3f || op === 0x40) {
      const memIdx = Number(readUleb(r, 32).val);
      assert.equal(memIdx, 0, `unexpected memory.size/grow memidx=${memIdx}`);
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
        /* trunc_sat: 0 immediates */
      } else if (sub === 8) {
        out.push(...readUleb(r, 32).raw); /* dataidx */
        assert.equal(Number(readUleb(r, 32).val), 0);
        out.push(0x01);
        mem1ShiftCount++;
      } else if (sub === 9) {
        out.push(...readUleb(r, 32).raw);
      } else if (sub === 10) {
        const d = Number(readUleb(r, 32).val);
        const s = Number(readUleb(r, 32).val);
        assert.equal(d, 0); assert.equal(s, 0);
        out.push(0x01, 0x01);
        mem1ShiftCount++;
      } else if (sub === 11) {
        assert.equal(Number(readUleb(r, 32).val), 0);
        out.push(0x01);
        mem1ShiftCount++;
      } else if (sub === 12) {
        out.push(...readUleb(r, 32).raw, ...readUleb(r, 32).raw);
      } else if (sub === 13) {
        out.push(...readUleb(r, 32).raw);
      } else if (sub === 14) {
        out.push(...readUleb(r, 32).raw, ...readUleb(r, 32).raw);
      } else if (sub >= 15 && sub <= 17) {
        out.push(...readUleb(r, 32).raw);
      } else {
        throw new Error(`unsupported 0xfc sub-opcode ${sub}`);
      }
    } else if (op === 0xfd) {
      const subR = readUleb(r, 32);
      const sub = Number(subR.val);
      out.push(0xfd, ...subR.raw);
      if ((sub >= 0 && sub <= 11) || sub === 92 || sub === 93) {
        readRawMemArgAndShiftToMem1(r, out);
        mem1ShiftCount++;
      } else if (sub >= 84 && sub <= 91) {
        readRawMemArgAndShiftToMem1(r, out);
        out.push(readByte(r)); /* laneidx */
        mem1ShiftCount++;
      } else if (sub === 12 || sub === 13) {
        out.push(...readBytes(r, 16));
      } else if (sub >= 21 && sub <= 34) {
        out.push(readByte(r));
      }
      /* All other SIMD128 opcodes have 0 immediates. */
    } else {
      throw new Error(`unsupported Wasm opcode 0x${op.toString(16)} at body offset ${r.pos - 1}`);
    }
  }
  return { bytes: Uint8Array.from(out), inlineCount, mem1ShiftCount };
}

function rewriteCodeSection(payload) {
  const r = makeReader(payload);
  const count = Number(readUleb(r, 32).val);
  const bodies = [];
  let totalInlined = 0, totalShifted = 0;
  for (let i = 0; i < count; i++) {
    const sz = Number(readUleb(r, 32).val);
    const { bytes, inlineCount, mem1ShiftCount } = rewriteCodeBody(readBytes(r, sz));
    totalInlined += inlineCount;
    totalShifted += mem1ShiftCount;
    bodies.push(Uint8Array.from(encUleb(bytes.length)), bytes);
  }
  return {
    payload: Buffer.concat([Uint8Array.from(encUleb(count)), ...bodies]),
    totalInlined,
    totalShifted,
  };
}

let outParts = [src.subarray(0, 8)];
let totalInlined = 0, totalShifted = 0;
const sec2 = sections.find((s) => s.id === 2);
assert.ok(sec2, "missing import section");
const rewrittenSec2 = rewriteImportSection(sec2.payload);

for (const s of sections) {
  let payload = s.payload;
  /* Drop stale "name" custom section (function count shrank after stripping kwfex_mem1_raw imports). */
  if (s.id === 0) {
    const nr = makeReader(s.payload);
    if (readStr(nr) === "name") continue;
  }
  if (s.id === 2) payload = rewrittenSec2;
  else if (s.id === 7) payload = rewriteExportSection(s.payload);
  else if (s.id === 9) payload = rewriteElemSection(s.payload);
  else if (s.id === 10) {
    const res = rewriteCodeSection(s.payload);
    payload = res.payload;
    totalInlined = res.totalInlined;
    totalShifted = res.totalShifted;
  } else if (s.id === 11) payload = rewriteDataSection(s.payload);
  outParts.push(Uint8Array.from([s.id, ...encUleb(payload.length)]), payload);
}

const outBytes = Buffer.concat(outParts);
assert.ok(WebAssembly.validate(outBytes), "FATAL: patched kbt1_sprite_batch_mem1_w64.wasm failed WebAssembly.validate()!");
const mod = new WebAssembly.Module(outBytes);
const imps = WebAssembly.Module.imports(mod);
assert.equal(imps.length, 5, `expected exactly 5 imports, got ${imps.length}: ${JSON.stringify(imps)}`);
const memImp = imps.find((i) => i.kind === "memory");
assert.ok(memImp && memImp.module === "kwfex_guest_mem" && memImp.name === "memory", "missing kwfex_guest_mem.memory");
for (const i of imps) {
  assert.ok(i.module === "kwfex_guest_mem" || i.module === "kwfex_guestva_raw", `forbidden import ${i.module}.${i.name}`);
}
assert.ok(totalInlined > 0, "expected >0 inlined kwfex_mem1_raw ops");

/* Direct binary opcode verification (independent of host wabt version):
 * confirm v128.load(mem0), v128.store(mem0), memory.copy(mem1/mem0), and i16x8.mul! */
const hasSeq = (seq) => {
  outer: for (let i = 0; i <= outBytes.length - seq.length; i++) {
    for (let j = 0; j < seq.length; j++) if (outBytes[i + j] !== seq[j]) continue outer;
    return true;
  }
  return false;
};
assert.ok(hasSeq([0xfd, 0x00, 0x00, 0x00]), "missing inlined v128.load (mem0)");
assert.ok(hasSeq([0x29, 0x00, 0x00]),       "missing inlined i64.load (mem0 DTLB)");
assert.ok(hasSeq([0xfd, 0x0b, 0x00, 0x00]), "missing inlined v128.store (mem0)");
assert.ok(hasSeq([0xfc, 0x0a, 0x00, 0x00]), "missing inlined memory.copy (g2g)");
assert.ok(hasSeq([0xfc, 0x0a, 0x01, 0x00]), "missing inlined memory.copy (g2p)");
assert.ok(hasSeq([0xfc, 0x0a, 0x00, 0x01]), "missing inlined memory.copy (p2g)");
assert.ok(hasSeq([0xfc, 0x0b, 0x00]),       "missing inlined memory.fill (mem0)");
assert.ok(hasSeq([0xfd, 0x95, 0x01]),       "missing SIMD128 i16x8.mul (0xfd 0x95 0x01)");
assert.ok(hasSeq([0xfd, 0x52]),             "missing SIMD128 v128.bitselect (0xfd 0x52)");

writeFileSync(outPath, outBytes);
console.log(`PATCH_KBT1_MEM1_OK bytes=${outBytes.length} imports=${imps.length} inlined_mem1_ops=${totalInlined} shifted_priv_mem_ops=${totalShifted} opcodes=v128.load,v128.store,memory.copy,i16x8.mul`);

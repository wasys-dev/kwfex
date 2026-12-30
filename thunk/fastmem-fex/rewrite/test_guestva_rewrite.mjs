#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Standalone conformance suite for FastMem x FEX Thunk Wave 1 (Group C):
 *   - Pre-load structural validator negative rejection (11 forbidden shapes)
 *   - All 19 Memory 1 integer load/store opcodes + sign/zero extension +
 *     static memarg.offset 64-bit unsigned overflow check (va + off < va)
 *   - Full vkCmdCopyBuffer & nested vkUpdateDescriptorSets parity against
 *     independent JS Group A/B reference (exact SHA-256) across normal,
 *     cross-page, 512 GiB high-VA, wraparound overflow, unmapped, PROT_NONE,
 *     COW-RO, stale-VA after unmap/remap, pNext != NULL, descriptorCopyCount > 0,
 *     image descriptor fallback, bad sType, and private Memory 0 integrity.
 *
 * IMPORTANT: Standalone mock resolver runs are EXPLICITLY labeled
 *            synthetic_packet_only: true (NOT live kwemu execution!).
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import {
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  RESOLVER_MODULE,
  VAL_I32,
  VAL_I64,
  encS64,
  encSection,
  encStr,
  encU32,
  encU64,
  encVec,
  rewriteGuestVAModule,
  validateAndInspect,
} from "./guestva_rewriter.mjs";

const [rawWasmPath, checkedWasmOut, manifestOut, reportOut] = process.argv.slice(2);
if (!rawWasmPath || !checkedWasmOut || !manifestOut || !reportOut) {
  throw new Error("usage: test_guestva_rewrite.mjs <raw.wasm> <checked.wasm> <manifest.json> <report.json>");
}

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERT FAIL: ${msg}`);
}
function assertWasmValid(bytes, label) {
  try {
    return new WebAssembly.Module(bytes);
  } catch (e) {
    throw new Error(`ASSERT FAIL: ${label} failed WebAssembly.validate: ${e.message}`);
  }
}
function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

/* ---------------- Mock GuestVA Resolver (SYNTHETIC ONLY!) ---------------- */
const PAGE_SIZE = 4096n;
const MASK64 = 0xffffffffffffffffn;
const ST_OK = 0;
const ST_UNMAPPED = 1;
const ST_PROT = 2;
const ST_OVERFLOW = 3;
const ST_COW_RO = 4;

class SyntheticGuestMM {
  constructor() {
    this.pages = new Map(); /* pageBase (BigInt) -> { data: Uint8Array, read: bool, write: bool, cowRo: bool } */
    this.lastStatus = 0;
    this.loads = 0;
    this.stores = 0;
    this.faults = 0;
  }
  mapPage(vaBase, { read = true, write = true, cowRo = false, fill = 0 } = {}) {
    const base = BigInt(vaBase) & ~(PAGE_SIZE - 1n);
    const data = new Uint8Array(Number(PAGE_SIZE));
    if (fill) data.fill(fill);
    this.pages.set(base, { data, read, write, cowRo });
  }
  unmapPage(vaBase) {
    const base = BigInt(vaBase) & ~(PAGE_SIZE - 1n);
    this.pages.delete(base);
  }
  writeRawBytes(va, buf) {
    let cur = BigInt(va);
    for (let i = 0; i < buf.length; i++) {
      const p = this.pages.get(cur & ~(PAGE_SIZE - 1n));
      if (!p) throw new Error(`setup unmapped 0x${cur.toString(16)}`);
      p.data[Number(cur & (PAGE_SIZE - 1n))] = buf[i];
      cur = (cur + 1n) & MASK64;
    }
  }
  readByte(va) {
    const base = va & ~(PAGE_SIZE - 1n);
    const p = this.pages.get(base);
    if (!p) return { st: ST_UNMAPPED, v: 0 };
    if (!p.read) return { st: ST_PROT, v: 0 };
    return { st: ST_OK, v: p.data[Number(va & (PAGE_SIZE - 1n))] };
  }
  loadBytes(vaBig, width) {
    this.loads++;
    const va = BigInt.asUintN(64, vaBig);
    if (width > 1 && va + BigInt(width - 1) > MASK64) {
      this.lastStatus = ST_OVERFLOW;
      this.faults++;
      return null;
    }
    const out = new Uint8Array(width);
    for (let i = 0; i < width; i++) {
      const r = this.readByte(va + BigInt(i));
      if (r.st !== ST_OK) {
        this.lastStatus = r.st;
        this.faults++;
        return null;
      }
      out[i] = r.v;
    }
    this.lastStatus = ST_OK;
    return out;
  }
  storeBytes(vaBig, bytes) {
    this.stores++;
    const va = BigInt.asUintN(64, vaBig);
    if (bytes.length > 1 && va + BigInt(bytes.length - 1) > MASK64) {
      this.lastStatus = ST_OVERFLOW;
      this.faults++;
      return ST_OVERFLOW;
    }
    /* Atomic check across all bytes (handles cross-page atomicity!). */
    const targets = [];
    for (let i = 0; i < bytes.length; i++) {
      const a = va + BigInt(i);
      const p = this.pages.get(a & ~(PAGE_SIZE - 1n));
      if (!p) { this.lastStatus = ST_UNMAPPED; this.faults++; return ST_UNMAPPED; }
      if (!p.write) { this.lastStatus = ST_PROT; this.faults++; return ST_PROT; }
      if (p.cowRo) { this.lastStatus = ST_COW_RO; this.faults++; return ST_COW_RO; }
      targets.push({ p, off: Number(a & (PAGE_SIZE - 1n)), v: bytes[i] });
    }
    for (const t of targets) t.p.data[t.off] = t.v;
    this.lastStatus = ST_OK;
    return ST_OK;
  }
  imports() {
    return {
      [RESOLVER_MODULE]: {
        load_u8: (va) => {
          const b = this.loadBytes(va, 1);
          return b ? b[0] : 0;
        },
        load_u16: (va) => {
          const b = this.loadBytes(va, 2);
          return b ? (b[0] | (b[1] << 8)) : 0;
        },
        load_u32: (va) => {
          const b = this.loadBytes(va, 4);
          return b ? Buffer.from(b).readUInt32LE(0) : 0;
        },
        load_u64: (va) => {
          const b = this.loadBytes(va, 8);
          return b ? Buffer.from(b).readBigUInt64LE(0) : 0n;
        },
        store_u8: (va, val) => this.storeBytes(va, Uint8Array.from([val & 0xff])),
        store_u16: (va, val) => {
          const b = Buffer.alloc(2); b.writeUInt16LE(val & 0xffff, 0);
          return this.storeBytes(va, b);
        },
        store_u32: (va, val) => {
          const b = Buffer.alloc(4); b.writeUInt32LE(val >>> 0, 0);
          return this.storeBytes(va, b);
        },
        store_u64: (va, val) => {
          const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt.asUintN(64, val), 0);
          return this.storeBytes(va, b);
        },
        last_status: () => this.lastStatus,
      },
    };
  }
  resetCounters() {
    this.lastStatus = 0; this.loads = 0; this.stores = 0; this.faults = 0;
  }
}

/* Helper to build tiny synthetic raw multi-memory Wasm modules for validator/op tests. */
function makeMiniRawModule({
  extraImports = [],
  hasStart = false,
  dataMemIdx = 0,
  funcs = [],
  mem1Flags = 0x04,
}) {
  const types = funcs.map((f) => [0x60, ...encVec(f.params.map((p) => [p])), ...encVec(f.results.map((r) => [r]))]);
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, mem1Flags, 0x00],
    ...extraImports,
  ];
  const fnIdxs = funcs.map((_, i) => i);
  const exports = funcs.map((f, i) => [...encStr(f.name), 0x00, ...encU32(i + extraImports.filter((e) => e.isFunc).length)]);
  const bodies = funcs.map((f) => {
    const body = [0x00, ...f.expr, 0x0b];
    return [...encU32(body.length), ...body];
  });
  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  out.push(...encSection(1, encVec(types)));
  out.push(...encSection(2, encVec(imports.map((x) => (Array.isArray(x) ? x : x.raw)))));
  out.push(...encSection(3, encVec(fnIdxs.map(encU32))));
  out.push(...encSection(5, encVec([[0x00, 0x01]])));
  out.push(...encSection(7, encVec(exports)));
  if (hasStart) out.push(...encSection(8, [...encU32(0)]));
  out.push(...encSection(10, encVec(bodies)));
  if (dataMemIdx >= 0) {
    const seg = dataMemIdx === 0
      ? [0x00, 0x41, 0x00, 0x0b, 0x01, 0xaa]
      : [0x02, ...encU32(dataMemIdx), 0x41, 0x00, 0x0b, 0x01, 0xaa];
    out.push(...encSection(11, encVec([seg])));
  }
  return Uint8Array.from(out);
}

/* ---------------- 1. Pre-Load Validator Negative Tests (11 shapes) ---------------- */
const negativeShapes = [
  { name: "simd_v128_load_mem1", expected: "REJECT_UNSUPPORTED_OP", mod: makeMiniRawModule({ funcs: [{ name: "f", params: [VAL_I64], results: [], expr: [0x20, 0x00, 0xfd, 0x00, 0x40, 0x01, 0x00, 0x1a] }] }) },
  { name: "atomic_i32_load_mem1", expected: "REJECT_UNSUPPORTED_OP", mod: makeMiniRawModule({ funcs: [{ name: "f", params: [VAL_I64], results: [VAL_I32], expr: [0x20, 0x00, 0xfe, 0x10, 0x42, 0x01, 0x00] }] }) },
  { name: "memory_copy_mem1_dst", expected: "REJECT_UNSUPPORTED_OP", mod: makeMiniRawModule({ funcs: [{ name: "f", params: [], results: [], expr: [0x41, 0x00, 0x41, 0x00, 0x41, 0x04, 0xfc, 0x0a, 0x01, 0x00] }] }) },
  { name: "memory_fill_mem1", expected: "REJECT_UNSUPPORTED_OP", mod: makeMiniRawModule({ funcs: [{ name: "f", params: [], results: [], expr: [0x41, 0x00, 0x41, 0x00, 0x41, 0x04, 0xfc, 0x0b, 0x01] }] }) },
  { name: "memory_init_mem1", expected: "REJECT_UNSUPPORTED_OP", mod: makeMiniRawModule({ funcs: [{ name: "f", params: [], results: [], expr: [0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0xfc, 0x08, 0x00, 0x01] }] }) },
  { name: "memory_grow_mem1", expected: "REJECT_UNSUPPORTED_OP", mod: makeMiniRawModule({ funcs: [{ name: "f", params: [], results: [VAL_I32], expr: [0x41, 0x01, 0x40, 0x01] }] }) },
  { name: "memory_size_mem1", expected: "REJECT_UNSUPPORTED_OP", mod: makeMiniRawModule({ funcs: [{ name: "f", params: [], results: [VAL_I32], expr: [0x3f, 0x01] }] }) },
  { name: "float_load_mem1", expected: "REJECT_UNSUPPORTED_OP", mod: makeMiniRawModule({ funcs: [{ name: "f", params: [VAL_I64], results: [], expr: [0x20, 0x00, 0x2a, 0x42, 0x01, 0x00, 0x1a] }] }) },
  { name: "unexpected_import", expected: "REJECT_UNEXPECTED_IMPORT", mod: makeMiniRawModule({ extraImports: [{ isFunc: true, raw: [...encStr("env"), ...encStr("evil"), 0x00, 0x00] }], funcs: [{ name: "f", params: [], results: [], expr: [] }] }) },
  { name: "start_section_forbidden", expected: "REJECT_START_SECTION", mod: makeMiniRawModule({ hasStart: true, funcs: [{ name: "f", params: [], results: [], expr: [] }] }) },
  { name: "active_data_on_mem1", expected: "REJECT_GUESTVA_DATA_INIT", mod: makeMiniRawModule({ dataMemIdx: 1, funcs: [{ name: "f", params: [], results: [], expr: [] }] }) },
];

for (const ns of negativeShapes) {
  let caught = null;
  try {
    rewriteGuestVAModule(ns.mod);
  } catch (e) {
    caught = e;
  }
  assert(caught && caught.code === ns.expected, `negative ${ns.name}: expected ${ns.expected}, got ${caught?.code ?? "ACCEPTED"}`);
}
console.log(`PASS [VALIDATOR_NEGATIVES] rejected=${negativeShapes.length}/${negativeShapes.length}`);

/* ---------------- 2. All 19 Memory 1 Integer Opcodes + Static Offset Overflow ---------------- */
const all19Mod = makeMiniRawModule({
  funcs: [
    { name: "ld_i32_8s",  params: [VAL_I64], results: [VAL_I32], expr: [0x20, 0, 0x2c, 0x40, 1, 0] },
    { name: "ld_i32_8u",  params: [VAL_I64], results: [VAL_I32], expr: [0x20, 0, 0x2d, 0x40, 1, 0] },
    { name: "ld_i32_16s", params: [VAL_I64], results: [VAL_I32], expr: [0x20, 0, 0x2e, 0x41, 1, 0] },
    { name: "ld_i32_16u", params: [VAL_I64], results: [VAL_I32], expr: [0x20, 0, 0x2f, 0x41, 1, 0] },
    { name: "ld_i32",     params: [VAL_I64], results: [VAL_I32], expr: [0x20, 0, 0x28, 0x42, 1, 0] },
    { name: "ld_i64_8s",  params: [VAL_I64], results: [VAL_I64], expr: [0x20, 0, 0x30, 0x40, 1, 0] },
    { name: "ld_i64_8u",  params: [VAL_I64], results: [VAL_I64], expr: [0x20, 0, 0x31, 0x40, 1, 0] },
    { name: "ld_i64_16s", params: [VAL_I64], results: [VAL_I64], expr: [0x20, 0, 0x32, 0x41, 1, 0] },
    { name: "ld_i64_16u", params: [VAL_I64], results: [VAL_I64], expr: [0x20, 0, 0x33, 0x41, 1, 0] },
    { name: "ld_i64_32s", params: [VAL_I64], results: [VAL_I64], expr: [0x20, 0, 0x34, 0x42, 1, 0] },
    { name: "ld_i64_32u", params: [VAL_I64], results: [VAL_I64], expr: [0x20, 0, 0x35, 0x42, 1, 0] },
    { name: "ld_i64",     params: [VAL_I64], results: [VAL_I64], expr: [0x20, 0, 0x29, 0x43, 1, 0] },
    { name: "st_i32_8",   params: [VAL_I64, VAL_I32], results: [], expr: [0x20, 0, 0x20, 1, 0x3a, 0x40, 1, 0] },
    { name: "st_i32_16",  params: [VAL_I64, VAL_I32], results: [], expr: [0x20, 0, 0x20, 1, 0x3b, 0x41, 1, 0] },
    { name: "st_i32",     params: [VAL_I64, VAL_I32], results: [], expr: [0x20, 0, 0x20, 1, 0x36, 0x42, 1, 0] },
    { name: "st_i64_8",   params: [VAL_I64, VAL_I64], results: [], expr: [0x20, 0, 0x20, 1, 0x3c, 0x40, 1, 0] },
    { name: "st_i64_16",  params: [VAL_I64, VAL_I64], results: [], expr: [0x20, 0, 0x20, 1, 0x3d, 0x41, 1, 0] },
    { name: "st_i64_32",  params: [VAL_I64, VAL_I64], results: [], expr: [0x20, 0, 0x20, 1, 0x3e, 0x42, 1, 0] },
    { name: "st_i64",     params: [VAL_I64, VAL_I64], results: [], expr: [0x20, 0, 0x20, 1, 0x37, 0x43, 1, 0] },
    { name: "ld_off16",   params: [VAL_I64], results: [VAL_I64], expr: [0x20, 0, 0x29, 0x43, 1, 16] },
  ],
});
const all19Rw = rewriteGuestVAModule(all19Mod);
assertWasmValid(all19Rw.wasm, "all19 rewritten wasm");
assert(all19Rw.report.mem1_loads_rewritten === 13 && all19Rw.report.mem1_stores_rewritten === 7, "all19 rewrite counts mismatch");

const mm19 = new SyntheticGuestMM();
mm19.mapPage(0x1000n);
const inst19 = (await WebAssembly.instantiate(all19Rw.wasm, mm19.imports())).instance.exports;
const testBuf = Buffer.alloc(8);
testBuf.writeBigUInt64LE(0xf1e2d3c4b5a69780n, 0);
mm19.writeRawBytes(0x1000n, testBuf);
assert(inst19.ld_i32_8s(0x1000n) === -128, "i32.load8_s sign extend");
assert(inst19.ld_i32_8u(0x1000n) === 0x80, "i32.load8_u");
assert(inst19.ld_i32_16s(0x1000n) === -26752, "i32.load16_s sign extend");
assert(inst19.ld_i32_16u(0x1000n) === 0x9780, "i32.load16_u");
assert((inst19.ld_i32(0x1000n) >>> 0) === 0xb5a69780, "i32.load");
assert(inst19.ld_i64_8s(0x1000n) === -128n, "i64.load8_s");
assert(inst19.ld_i64_8u(0x1000n) === 0x80n, "i64.load8_u");
assert(inst19.ld_i64_16s(0x1000n) === -26752n, "i64.load16_s");
assert(inst19.ld_i64_16u(0x1000n) === 0x9780n, "i64.load16_u");
assert(inst19.ld_i64_32s(0x1000n) === -1247373440n, "i64.load32_s");
assert(inst19.ld_i64_32u(0x1000n) === 0xb5a69780n, "i64.load32_u");
assert(BigInt.asUintN(64, inst19.ld_i64(0x1000n)) === 0xf1e2d3c4b5a69780n, "i64.load");
inst19.st_i32_8(0x1100n, 0xab);
inst19.st_i32_16(0x1102n, 0xcdef);
inst19.st_i32(0x1104n, 0x12345678);
inst19.st_i64_8(0x1108n, 0xfen);
inst19.st_i64_16(0x110an, 0xdcban);
inst19.st_i64_32(0x110cn, 0x87654321n);
inst19.st_i64(0x1110n, 0x0102030405060708n);
assert(inst19.ld_i32_8u(0x1100n) === 0xab && inst19.ld_i32_16u(0x1102n) === 0xcdef &&
       (inst19.ld_i32(0x1104n) >>> 0) === 0x12345678 && inst19.ld_i64_8u(0x1108n) === 0xfen &&
       inst19.ld_i64_16u(0x110an) === 0xdcban && inst19.ld_i64_32u(0x110cn) === 0x87654321n &&
       inst19.ld_i64(0x1110n) === 0x0102030405060708n, "store roundtrip");

/* Static memarg.offset 64-bit unsigned wraparound overflow (MUST NOT call resolver!). */
mm19.resetCounters();
inst19.kwfex_guestva_reset_fault();
const ovRes = inst19.ld_off16(0xfffffffffffffff8n);
assert(ovRes === 0n && inst19.kwfex_guestva_fault_code() === ST_OVERFLOW && mm19.loads === 0,
       "static offset overflow must latch FAULT_OVERFLOW without calling resolver");
console.log("PASS [ALL_19_MEM1_OPS] loads=12 stores=7 sign_ext=1 static_offset_overflow=1");

/* ---------------- 3. Rewrite Real Compiled Call Body (vkCmdCopyBuffer + vkUpdateDescriptorSets) ---------------- */
const rawBytes = new Uint8Array(readFileSync(rawWasmPath));
const preInspect = validateAndInspect(rawBytes);
assert(preInspect.stats.mem1Loads > 0 && preInspect.stats.mem1Stores > 0, "expected real mem1 ops in raw module");

const rewritten = rewriteGuestVAModule(rawBytes);
const mod = assertWasmValid(rewritten.wasm, "rewritten call body");
const imps = WebAssembly.Module.imports(mod);
assert(imps.length === 9 && imps.every((i) => i.module === RESOLVER_MODULE && i.kind === "function"),
       `expected exact 9 ${RESOLVER_MODULE} imports, got ${JSON.stringify(imps)}`);
assert(!imps.some((i) => i.module === RAW_MEM_MODULE), "raw memory 1 import must be stripped");

writeFileSync(checkedWasmOut, rewritten.wasm);
const checkedSha = sha256(rewritten.wasm);
writeFileSync(manifestOut, JSON.stringify({
  schema: "kwfex.fastmem-guestva-rewrite.v1",
  synthetic_packet_only: true,
  contract: "FASTMEM-FEX-THUNK-CONTRACT-V1.md",
  checked_wasm: "guestva_call_body_checked.wasm",
  checked_wasm_bytes: rewritten.wasm.length,
  checked_wasm_sha256: checkedSha,
  resolver_module: RESOLVER_MODULE,
  resolver_imports: imps.map((i) => i.name),
  exports: WebAssembly.Module.exports(mod).map((e) => e.name),
  rewrite_report: rewritten.report,
}, null, 2));

/* ---------------- 4. Run Full Call-Body Conformance Against JS Reference ---------------- */
const mm = new SyntheticGuestMM();
const inst = await WebAssembly.instantiate(mod, mm.imports());
const ex = inst.exports;
const outBase = ex.kwfex_ft_out_base();
const privMem = () => new Uint8Array(ex.memory.buffer);

/* Place sentinel in Memory 0 away from g_out and verify untouched throughout. */
const sentinelOff = outBase + 131072;
const sentinelBytes = Buffer.from("PRIV_MEM0_INTACT_20261231_H3_OK!");
privMem().set(sentinelBytes, sentinelOff);

function readOutHdr() {
  const b = Buffer.from(privMem().subarray(outBase, outBase + 64));
  return {
    committed: b.readUInt32LE(0),
    payloadBytes: b.readUInt32LE(4),
    magic: b.readUInt32LE(8),
    op: b.readUInt32LE(12),
    countA: b.readUInt32LE(16),
    countB: b.readUInt32LE(20),
    totalBytes: b.readBigUInt64LE(24),
    digest: b.subarray(32, 64).toString("hex"),
  };
}
function refCopyBuffer(cmd, src, dst, regions) {
  const payload = Buffer.alloc(32 + regions.length * 24);
  payload.writeBigUInt64LE(cmd, 0);
  payload.writeBigUInt64LE(src, 8);
  payload.writeBigUInt64LE(dst, 16);
  payload.writeUInt32LE(regions.length, 24);
  let total = 0n;
  regions.forEach((r, i) => {
    payload.writeBigUInt64LE(r.src, 32 + i * 24);
    payload.writeBigUInt64LE(r.dst, 32 + i * 24 + 8);
    payload.writeBigUInt64LE(r.size, 32 + i * 24 + 16);
    total += r.size;
  });
  return { total, bytes: payload.length, digest: sha256(payload) };
}
function writeRegions(va, regions) {
  const b = Buffer.alloc(regions.length * 24);
  regions.forEach((r, i) => {
    b.writeBigUInt64LE(r.src, i * 24);
    b.writeBigUInt64LE(r.dst, i * 24 + 8);
    b.writeBigUInt64LE(r.size, i * 24 + 16);
  });
  mm.writeRawBytes(va, b);
}

/* Map normal, cross-page, and 512 GiB high-VA pages. */
mm.mapPage(0x2000n);
mm.mapPage(0x3000n);
mm.mapPage(0x8000000000n); /* 512 GiB high VA */
mm.mapPage(0x8000001000n);
mm.mapPage(0x4000n, { read: false, write: false }); /* PROT_NONE */
mm.mapPage(0x5000n, { read: true, write: true, cowRo: true }); /* COW RO */

const regs5 = [
  { src: 0x10n, dst: 0x100n, size: 64n },
  { src: 0x20n, dst: 0x200n, size: 128n },
  { src: 0x30n, dst: 0x300n, size: 4096n },
  { src: 0x40n, dst: 0x400n, size: 512n },
  { src: 0x50n, dst: 0x500n, size: 16n },
];

/* 4a. regionCount == 0 no-op */
assert(ex.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 0, 0, 0n) === 0, "copy 0 no-op");
assert(readOutHdr().committed === 1 && readOutHdr().countA === 0, "copy 0 hdr");

/* 4b. Normal + Cross-page (starts at 0x2ff0n) + 512 GiB high-VA (0x8000000ff0n) */
for (const va of [0x2100n, 0x2ff0n, 0x8000000ff0n]) {
  writeRegions(va, regs5);
  const rc = ex.kwfex_ft_vk_cmd_copy_buffer(0x111n, 0x222n, 0x333n, regs5.length, 0, va);
  const hdr = readOutHdr();
  const ref = refCopyBuffer(0x111n, 0x222n, 0x333n, regs5);
  assert(rc === 0 && hdr.committed === 1 && hdr.payloadBytes === ref.bytes &&
         hdr.totalBytes === ref.total && hdr.digest === ref.digest,
         `vkCmdCopyBuffer parity failed at va=0x${va.toString(16)}`);
}

/* 4c. 64-bit wraparound overflow, unmapped, PROT_NONE, invalid args */
assert(ex.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 4, 0, 0xfffffffffffffff0n) === 1 && readOutHdr().committed === 0, "wraparound overflow");
mm.resetCounters();
assert(ex.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 5, 0, 0x2fe0n) === 0, "setup cross-page before unmap");
mm.unmapPage(0x3000n);
mm.resetCounters();
assert(ex.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 5, 0, 0x2fe0n) === 1 && readOutHdr().committed === 0 && readOutHdr().payloadBytes === 0,
       "mid-array unmapped fault must abort with committed=0");
assert(mm.faults === 1, "must short-circuit after first fault");
mm.mapPage(0x3000n); /* remap to fresh zeroed page (stale-VA test) */
assert(ex.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 1, 0, 0x3000n) === 0 && readOutHdr().totalBytes === 0n,
       "stale-VA after remap must observe new page contents");
assert(ex.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 1, 0, 0x4000n) === 1 && readOutHdr().committed === 0, "PROT_NONE fault");
assert(ex.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 1, 1, 0x2100n) === 2 && readOutHdr().committed === 0, "reserved!=0 invalid arg");
assert(ex.kwfex_ft_vk_cmd_copy_buffer(1n, 2n, 3n, 4097, 0, 0x2100n) === 2 && readOutHdr().committed === 0, "regionCount>4096 invalid arg");

/* 4d. Nested vkUpdateDescriptorSets across all 4 buffer descriptor types (6,7,8,9) + 512 GiB high-VA */
function makeWrite({ sType = 35, pNext = 0n, dstSet, binding, arrayElem = 0, descType, infos, infosVa }) {
  const wb = Buffer.alloc(64);
  wb.writeUInt32LE(sType, 0);
  wb.writeBigUInt64LE(pNext, 8);
  wb.writeBigUInt64LE(dstSet, 16);
  wb.writeUInt32LE(binding, 24);
  wb.writeUInt32LE(arrayElem, 28);
  wb.writeUInt32LE(infos.length, 32);
  wb.writeUInt32LE(descType, 36);
  wb.writeBigUInt64LE(infosVa, 48);
  const ib = Buffer.alloc(infos.length * 24);
  infos.forEach((inf, i) => {
    ib.writeBigUInt64LE(inf.buf, i * 24);
    ib.writeBigUInt64LE(inf.off, i * 24 + 8);
    ib.writeBigUInt64LE(inf.rng, i * 24 + 16);
  });
  return { wb, ib };
}
function refUpdateDesc(device, writes) {
  let totalInfos = 0;
  for (const w of writes) totalInfos += w.infos.length;
  const payload = Buffer.alloc(24 + writes.length * 24 + totalInfos * 24);
  payload.writeBigUInt64LE(device, 0);
  payload.writeUInt32LE(writes.length, 8);
  payload.writeUInt32LE(totalInfos, 16);
  let off = 24;
  for (const w of writes) {
    payload.writeBigUInt64LE(w.dstSet, off);
    payload.writeUInt32LE(w.binding, off + 8);
    payload.writeUInt32LE(w.arrayElem, off + 12);
    payload.writeUInt32LE(w.infos.length, off + 16);
    payload.writeUInt32LE(w.descType, off + 20);
    off += 24;
    for (const inf of w.infos) {
      payload.writeBigUInt64LE(inf.buf, off);
      payload.writeBigUInt64LE(inf.off, off + 8);
      payload.writeBigUInt64LE(inf.rng, off + 16);
      off += 24;
    }
  }
  return { bytes: off, totalInfos, digest: sha256(payload) };
}

const wSpecs = [
  { dstSet: 0xa01n, binding: 0, arrayElem: 0, descType: 6, infosVa: 0x8000000ff0n, infos: [{ buf: 0xb1n, off: 0n, rng: 256n }, { buf: 0xb2n, off: 64n, rng: 512n }] },
  { dstSet: 0xa02n, binding: 1, arrayElem: 2, descType: 7, infosVa: 0x2400n, infos: [{ buf: 0xb3n, off: 128n, rng: 1024n }] },
  { dstSet: 0xa03n, binding: 2, arrayElem: 0, descType: 8, infosVa: 0x2500n, infos: [{ buf: 0xb4n, off: 0n, rng: 64n }] },
  { dstSet: 0xa04n, binding: 3, arrayElem: 1, descType: 9, infosVa: 0x2600n, infos: [{ buf: 0xb5n, off: 256n, rng: 2048n }] },
];
const writesBase = 0x2fc0n; /* crosses 0x2fff -> 0x3000 boundary! */
wSpecs.forEach((w, i) => {
  const { wb, ib } = makeWrite({ ...w, sType: 35, pNext: 0n });
  mm.writeRawBytes(writesBase + BigInt(i * 64), wb);
  mm.writeRawBytes(w.infosVa, ib);
});
const drc = ex.kwfex_ft_vk_update_descriptor_sets(0xddddn, wSpecs.length, 0, writesBase, 0n);
const dhdr = readOutHdr();
const dref = refUpdateDesc(0xddddn, wSpecs);
assert(drc === 0 && dhdr.committed === 1 && dhdr.countA === 4 && dhdr.countB === 5 &&
       dhdr.payloadBytes === dref.bytes && dhdr.digest === dref.digest,
       "nested vkUpdateDescriptorSets parity failed");

/* Negative fallback & atomicity tests on vkUpdateDescriptorSets. */
assert(ex.kwfex_ft_vk_update_descriptor_sets(0xddddn, 0, 1, 0n, 0x2100n) === 3 && readOutHdr().committed === 0, "descriptorCopyCount>0 fallback");
const badPNext = makeWrite({ ...wSpecs[0], pNext: 0x9999n });
mm.writeRawBytes(0x2800n, badPNext.wb);
assert(ex.kwfex_ft_vk_update_descriptor_sets(0xddddn, 1, 0, 0x2800n, 0n) === 3 && readOutHdr().committed === 0, "pNext!=NULL fallback");
const badType = makeWrite({ ...wSpecs[0], descType: 2 /* COMBINED_IMAGE_SAMPLER */ });
mm.writeRawBytes(0x2840n, badType.wb);
assert(ex.kwfex_ft_vk_update_descriptor_sets(0xddddn, 1, 0, 0x2840n, 0n) === 3 && readOutHdr().committed === 0, "image desc fallback");
const badSType = makeWrite({ ...wSpecs[0], sType: 99 });
mm.writeRawBytes(0x2880n, badSType.wb);
assert(ex.kwfex_ft_vk_update_descriptor_sets(0xddddn, 1, 0, 0x2880n, 0n) === 2 && readOutHdr().committed === 0, "bad sType invalid arg");
const faultNested = makeWrite({ ...wSpecs[0], infosVa: 0x999000n /* unmapped */ });
mm.writeRawBytes(0x28c0n, makeWrite(wSpecs[0]).wb);
mm.writeRawBytes(0x2900n, faultNested.wb);
assert(ex.kwfex_ft_vk_update_descriptor_sets(0xddddn, 2, 0, 0x28c0n, 0n) === 1 && readOutHdr().committed === 0 && readOutHdr().payloadBytes === 0,
       "nested unmapped fault in 2nd write must abort with zero partial commit");

/* 4e. Checked Memory 1 stores: normal, 512 GiB high-VA, COW_RO fault, PROT_NONE fault */
assert(ex.kwfex_ft_guestva_store_smoke(0x8000000ff8n, 0x1122334455667788n) === 0 && readOutHdr().committed === 1,
       "cross-page 512GiB store smoke");
mm.mapPage(0x6000n, { read: true, write: true, cowRo: true, fill: 0x5a });
assert(ex.kwfex_ft_guestva_store_smoke(0x6000n, 0xdeadbeefn) === 1 && ex.kwfex_guestva_fault_code() === ST_COW_RO &&
       readOutHdr().committed === 0 && mm.readByte(0x6000n).v === 0x5a,
       "COW_RO store must fail with zero bytes modified");
assert(ex.kwfex_ft_guestva_store_smoke(0x4000n, 0xdeadbeefn) === 1 && ex.kwfex_guestva_fault_code() === ST_PROT,
       "PROT_NONE store fault");

/* Verify private Memory 0 sentinel stayed 100% untouched. */
assert(Buffer.from(privMem().subarray(sentinelOff, sentinelOff + sentinelBytes.length)).equals(sentinelBytes),
       "private Memory 0 sentinel corrupted!");

const report = {
  scope: "standalone_synthetic_rewriter_conformance",
  synthetic_packet_only: true,
  contract: "FASTMEM-FEX-THUNK-CONTRACT-V1.md",
  checked_wasm_bytes: rewritten.wasm.length,
  checked_wasm_sha256: checkedSha,
  validator_negatives_rejected: negativeShapes.length,
  all_19_mem1_ops_verified: true,
  static_offset_overflow_verified: true,
  vk_cmd_copy_buffer_sha256_parity: true,
  vk_update_descriptor_sets_sha256_parity: true,
  cow_ro_zero_write_verified: true,
  stale_va_remap_verified: true,
  private_mem0_untouched: true,
  rewrite_report: rewritten.report,
};
writeFileSync(reportOut, JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));
console.log(`PASS [H3_FASTMEM_GUESTVA_REWRITE] synthetic_packet_only=1 neg_rejected=${negativeShapes.length} ops19=1 copy_parity=1 desc_parity=1 cow_ro=1 sha256=${checkedSha}`);

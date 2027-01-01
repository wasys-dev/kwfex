#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_LARGE_MODULE_EMIT_CHECK — Stack-Safe Large-Module Emission Regression Test:
 *   Guards against V8 RangeError: Maximum call stack size exceeded on spread pushes
 *   (.push(...bigArray) blows up around ~125K elements — caught by H3's 72-export
 *   win32u module!).
 *
 * Builds a synthetic raw Wasm module with:
 *   - 1 single function body > 165 KiB (stress-tests encFuncBody without spread)
 *   - 64 extra functions totaling > 320 KiB code section (stress-tests encVec, encSection, outBytes)
 *   - 1 active data segment of 150 KiB (stress-tests rewriteDataSection without spread)
 *   - 1 GuestVA store/load function (verifies Mode D lowering & runtime execution)
 *
 * Emits BOTH UP64 and UP32, validates with WebAssembly.validate, and executes both
 * big_fn and gva_roundtrip cleanly.
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import {
  DEFAULT_TLB_LAYOUT,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
  emitGuestVAVariants,
  encSection,
  encStr,
  encU32,
  encVec,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;

function appendBytes(dst, src) {
  for (let i = 0; i < src.length; i++) dst.push(src[i]);
  return dst;
}
function encBody(locals, expr) {
  const loc = encVec(locals);
  const out = encU32(loc.length + expr.length);
  appendBytes(out, loc);
  appendBytes(out, expr);
  return out;
}

function buildLargeRawModule() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I32]]), ...encVec([[VAL_I32]])],             /* 0: big_fn/pad_fn */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])],  /* 1: gva_roundtrip */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, 0x00],
  ];
  const nPad = 64;
  const funcs = [encU32(0), encU32(1)];
  for (let i = 0; i < nPad; i++) funcs.push(encU32(0));
  const mems = [[0x00, ...encU32(4)]]; /* 256 KiB private memory for 150 KiB active data seg */
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("big_fn"), 0x00, 0],
    [...encStr("gva_roundtrip"), 0x00, 1],
    [...encStr("pad_last"), 0x00, 2 + nPad - 1],
  ];

  /* Function 0: 165,000 nops + (x + 42) */
  const bigExpr = new Uint8Array(165006);
  bigExpr.fill(0x01, 0, 165000);
  bigExpr.set([0x20, 0x00, 0x41, 0x2a, 0x6a, 0x0b], 165000);
  const bodies = [
    encBody([], bigExpr),
    encBody([], [
      0x20, 0x00, 0x20, 0x01, 0x36, 0x40, 0x01, 0x00,
      0x20, 0x00, 0x28, 0x40, 0x01, 0x00,
      0x0b,
    ]),
  ];
  /* 64 padding functions × 2,600 B = 166,400 B (total code section > 331 KiB!) */
  const padExpr = new Uint8Array(2606);
  padExpr.fill(0x01, 0, 2600);
  padExpr.set([0x20, 0x00, 0x41, 0x01, 0x6a, 0x0b], 2600);
  const padBody = encBody([], padExpr);
  for (let i = 0; i < nPad; i++) bodies.push(padBody);

  /* 150 KiB active data segment at offset 64 */
  const dataLen = 153600;
  const dataInit = new Uint8Array(dataLen);
  for (let i = 0; i < dataLen; i++) dataInit[i] = (i * 31 + 7) & 0xff;
  const dataSeg = [0x00, 0x41, 0xc0, 0x00, 0x0b]; /* i32.const 64; end */
  appendBytes(dataSeg, encU32(dataLen));
  appendBytes(dataSeg, dataInit);

  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  appendBytes(out, encSection(1, encVec(types)));
  appendBytes(out, encSection(2, encVec(imports)));
  appendBytes(out, encSection(3, encVec(funcs)));
  appendBytes(out, encSection(5, encVec(mems)));
  appendBytes(out, encSection(7, encVec(exports)));
  appendBytes(out, encSection(10, encVec(bodies)));
  appendBytes(out, encSection(11, encVec([dataSeg])));
  return { wasm: Uint8Array.from(out), codeSecBytes: 165006 + nPad * 2606, dataSecBytes: dataLen };
}

class SimpleHost {
  constructor(isMem64) {
    this.memory = new WebAssembly.Memory(isMem64 ? { initial: 32n, address: "i64" } : { initial: 32 });
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.lastSt = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  mapPage(vaBase) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    const off = this.nextFrame;
    this.nextFrame += PAGE_SIZE;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const add = (off - base) & 0xffffffffffffffffn;
    const dv = new DataView(this.memory.buffer);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: () => 0, load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => 0, store_u16: () => 0, store_u32: () => 0, store_u64: () => 0,
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

const raw = buildLargeRawModule();
assert.ok(raw.codeSecBytes > 300_000, `raw code section must exceed 300 KiB (got ${raw.codeSecBytes})`);
const results = {};

for (const [label, layout, isMem64] of [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false],
]) {
  const { d } = emitGuestVAVariants(raw.wasm, { tlbLayout: layout, emitCounters: true });
  assert.ok(d.wasm.length > 450_000, `${label}: emitted large wasm expected >450 KiB (got ${d.wasm.length})`);
  assert.ok(WebAssembly.validate(d.wasm), `${label}: WebAssembly.validate failed`);
  const mod = new WebAssembly.Module(d.wasm);
  assert.strictEqual(WebAssembly.Module.imports(mod).filter((i) => i.kind === "function").length, 12,
    `${label}: exact 12 default imports preserved`);
  const h = new SimpleHost(isMem64);
  const va = 0x80_0100_0000n;
  h.mapPage(va);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  assert.strictEqual(ex.big_fn(100), 142, `${label}: big_fn(100) === 142`);
  assert.strictEqual(ex.pad_last(41), 42, `${label}: pad_last(41) === 42`);
  assert.strictEqual(ex.gva_roundtrip(va + 16n, 0x13572468), 0x13572468, `${label}: gva_roundtrip exact`);
  const privMem = new Uint8Array(ex.memory.buffer);
  assert.strictEqual(privMem[64], 7, `${label}: active data segment byte 0 intact`);
  assert.strictEqual(privMem[64 + 153599], (153599 * 31 + 7) & 0xff, `${label}: active data segment last byte intact`);
  results[label] = { ok: true, wasmBytes: d.wasm.length, imports: 12 };
}

const report = {
  schema: "kwfex-z3-large-module-emit/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  codeSecBytes: raw.codeSecBytes,
  dataSecBytes: raw.dataSecBytes,
  variants: results,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_LARGE_MODULE_EMIT_CHECK] up64_bytes=${results.up64.wasmBytes} up32_bytes=${results.up32.wasmBytes} code_sec_bytes=${raw.codeSecBytes} data_sec_bytes=${raw.dataSecBytes} imports=12 validated=true runtime_ok=true`);

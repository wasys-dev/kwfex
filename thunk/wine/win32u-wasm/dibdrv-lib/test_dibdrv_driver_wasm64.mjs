#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Phase 2 `dib_driver`-level `wasm64` LP64 execution parity harness (Node 26 V8 memory64).
 *
 * Executes unmodified upstream Wine 11.0 `dib_driver` entrypoints from
 * `libwine_dibdrv_w64.a` (`primitives.c`, `bitblt.c`, `dc.c`, `graphics.c`,
 * `objects.c`, `dib.c`):
 *   - `dibdrv_AlphaBlend` -> `dibdrv_GetImage` + `dibdrv_BlendImage`
 *   - `dibdrv_StretchBlt` (1:1 BitBlt; Wine 11.0 has no `dibdrv_BitBlt`)
 *     -> `dibdrv_GetImage` + `dibdrv_PutImage`
 *   - `dibdrv_SelectBrush` + `dibdrv_PatBlt`
 *
 * ALL remaining unresolved Win32u callbacks are bound to STRICT THROWING TRAPS
 * (zero fake success calls allowed!). Honest label: `v8_wasm64_lp64_standalone`,
 * `liveLinuxIntegration: false`.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [wasmPath, nativeOraclePath, reportOut] = process.argv.slice(2);
if (!reportOut) {
  throw new Error("usage: test_dibdrv_driver_wasm64.mjs <driver_wasm64.wasm> <dibdrv_oracle_gcc> <report.json>");
}

const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const u32le = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0, 0); return b; };
const i32le = (v) => { const b = Buffer.alloc(4); b.writeInt32LE(v | 0, 0); return b; };
const makePattern = (n, seed) => {
  const b = Buffer.alloc(n);
  let x = (0x9e3779b9 ^ seed) >>> 0;
  for (let i = 0; i < n; i++) { x = (Math.imul(x, 1664525) + 1013904223) >>> 0; b[i] = (x >>> 24) & 0xff; }
  return b;
};
const encodeRect = (l, t, r, b) => {
  const buf = Buffer.alloc(16);
  buf.writeInt32LE(l, 0); buf.writeInt32LE(t, 4); buf.writeInt32LE(r, 8); buf.writeInt32LE(b, 12);
  return buf;
};
const encodeBlendReq = (w, h, st, ca, af) => {
  const b = Buffer.alloc(136);
  b.writeUInt32LE(0x44424c4e, 0); b.writeUInt32LE(1, 4); b.writeUInt32LE(1, 8);
  b.writeUInt32LE(1, 12); b.writeBigUInt64LE(0n, 16);
  b.writeInt32LE(0, 24); b.writeInt32LE(0, 28);
  b.writeUInt8(0, 32); b.writeUInt8(0, 33); b.writeUInt8(ca, 34); b.writeUInt8(af, 35);
  const ws = (off) => {
    b.writeBigUInt64LE(0n, off); b.writeInt32LE(w, off + 8); b.writeInt32LE(h, off + 12);
    b.writeInt32LE(st, off + 16); b.writeUInt32LE(32, off + 20); b.writeUInt32LE(0, off + 24);
    b.writeUInt32LE(0x00ff0000, off + 28); b.writeUInt32LE(0x0000ff00, off + 32); b.writeUInt32LE(0x000000ff, off + 36);
    b.writeUInt8(16, off + 40); b.writeUInt8(8, off + 41); b.writeUInt8(0, off + 42);
    b.writeUInt8(8, off + 43); b.writeUInt8(8, off + 44); b.writeUInt8(8, off + 45);
  };
  ws(40); ws(88);
  return b;
};
const callOracle = (parts) => {
  const out = execFileSync(nativeOraclePath, [], { input: Buffer.concat(parts), maxBuffer: 8 * 1024 * 1024 });
  assert.equal(out.readUInt32LE(0), 0);
  return out.subarray(4);
};

const wasmBytes = readFileSync(wasmPath);
assert.ok(WebAssembly.validate(wasmBytes), "WebAssembly.validate failed on driver wasm64");
const mod = new WebAssembly.Module(wasmBytes);
const imps = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
const importedWin32u = imps.map((i) => `${i.module}.${i.name}`).sort();

const trapHits = [];
const importObj = {};
for (const imp of imps) {
  importObj[imp.module] = importObj[imp.module] || {};
  importObj[imp.module][imp.name] = () => {
    const key = `${imp.module}.${imp.name}`;
    trapHits.push(key);
    throw new Error(`UNEXPECTED_WIN32U_CALLBACK:${key}`);
  };
}

const ex = new WebAssembly.Instance(mod, importObj).exports;
const memView = () => Buffer.from(ex.memory.buffer);
const dstPtr = Number(ex.kwfex_drv_dst_ptr());
const srcPtr = Number(ex.kwfex_drv_src_ptr());
const driverPtr = BigInt(ex.kwfex_drv_driver_ptr());
const driverSize = ex.kwfex_drv_driver_size() >>> 0;
const physdevSize = ex.kwfex_drv_physdev_size() >>> 0;
assert.ok(driverPtr > 0n && driverSize > 0 && physdevSize > 0);

const W = 32, H = 24, ST = W * 4, LEN = ST * H;
const L = 3, T = 2, R = 29, B = 22;
const dstInit = makePattern(LEN, 0x102030);
const srcInit = makePattern(LEN, 0x405060);
const rcBuf = encodeRect(L, T, R, B);
let checks = 0;

/* 1. Unmodified `dibdrv_AlphaBlend` -> `dibdrv_GetImage` + `dibdrv_BlendImage` */
for (const [ca, af] of [[191, 1], [255, 1], [128, 0]]) {
  const exp = callOracle([u32le(1), encodeBlendReq(W, H, ST, ca, af), u32le(LEN), u32le(LEN), u32le(0), u32le(0), rcBuf, srcInit, dstInit]);
  dstInit.copy(memView(), dstPtr); srcInit.copy(memView(), srcPtr);
  assert.equal(ex.kwfex_drv_alpha_blend(W, H, ST, L, T, R, B, ca, af), 0, `AlphaBlend ca=${ca} af=${af}`);
  assert.equal(sha256(memView().subarray(dstPtr, dstPtr + LEN)), sha256(exp), `AlphaBlend parity ca=${ca} af=${af}`);
  checks++;
}

/* 2. Unmodified `dibdrv_StretchBlt` (1:1 BitBlt path) -> `dibdrv_GetImage` + `dibdrv_PutImage` */
for (const [name, rop3, rop2] of [
  ["SRCCOPY",    0x00cc0020, 13],
  ["SRCINVERT",  0x00660046, 7],
  ["NOTSRCCOPY", 0x00330008, 4],
  ["SRCAND",     0x008800c6, 9],
]) {
  const exp = callOracle([u32le(3), i32le(W), i32le(H), i32le(ST), u32le(0), u32le(LEN), i32le(W), i32le(H), i32le(ST), u32le(0), u32le(LEN), i32le(L), i32le(T), i32le(R), i32le(B), i32le(L), i32le(T), i32le(rop2), srcInit, dstInit]);
  dstInit.copy(memView(), dstPtr); srcInit.copy(memView(), srcPtr);
  assert.equal(ex.kwfex_drv_bitblt(W, H, ST, L, T, R, B, rop3), 0, `BitBlt ${name}`);
  assert.equal(sha256(memView().subarray(dstPtr, dstPtr + LEN)), sha256(exp), `BitBlt ${name} parity`);
  checks++;
}

/* 3. Unmodified `dibdrv_SelectBrush` + `dibdrv_PatBlt` */
for (const [name, rop3, andM, xorM, cref] of [
  ["BLACKNESS", 0x00000042, 0,          0x00000000, 0x00000000],
  ["WHITENESS", 0x00ff0062, 0,          0xffffffff, 0x00000000],
  ["DSTINVERT", 0x00550009, 0xffffffff, 0xffffffff, 0x00000000],
  ["PATCOPY",   0x00f00021, 0,          0x00123456, 0x00563412], /* COLORREF BGR(0x56,0x34,0x12) -> RGB(0x12,0x34,0x56) */
]) {
  const exp = callOracle([u32le(2), i32le(W), i32le(H), i32le(ST), u32le(1), u32le(andM), u32le(xorM), u32le(0), u32le(LEN), rcBuf, dstInit]);
  dstInit.copy(memView(), dstPtr);
  assert.equal(ex.kwfex_drv_patblt(W, H, ST, L, T, R, B, rop3, cref), 0, `PatBlt ${name}`);
  assert.equal(sha256(memView().subarray(dstPtr, dstPtr + LEN)), sha256(exp), `PatBlt ${name} parity`);
  checks++;
}
/* DSTINVERT involution check */
dstInit.copy(memView(), dstPtr);
assert.equal(ex.kwfex_drv_patblt(W, H, ST, L, T, R, B, 0x00550009, 0), 0);
assert.equal(ex.kwfex_drv_patblt(W, H, ST, L, T, R, B, 0x00550009, 0), 0);
assert.equal(sha256(memView().subarray(dstPtr, dstPtr + LEN)), sha256(dstInit));
checks++;

assert.equal(trapHits.length, 0, `Unexpected Win32u callbacks fired: ${trapHits.join(",")}`);

const report = {
  schema: "kwfex.dibdrv-driver-wasm64.v1",
  evidenceLabel: "v8_wasm64_lp64_standalone",
  liveLinuxIntegration: false,
  abi: "LP64 (-D_WIN64, sizeof(void*)==sizeof(long)==8)",
  wineBitBltNote: "Wine 11.0 dibdrv has no dibdrv_BitBlt symbol; 1:1 BitBlt dispatches via dibdrv_StretchBlt -> dibdrv_GetImage + dibdrv_PutImage",
  wasmBytes: wasmBytes.length,
  gdiDcFuncsBytes: driverSize,
  dibdrvPhysdevBytes: physdevSize,
  checks,
  trapHits: 0,
  importedWin32uCount: importedWin32u.length,
  importedWin32uCallbacks: importedWin32u,
};
writeFileSync(reportOut, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_DIBDRV_DRIVER_WASM64=PASS checks=${checks} win32u_imports=${importedWin32u.length} gdi_dc_funcs=${driverSize} physdev=${physdevSize} wasm_bytes=${wasmBytes.length}`);

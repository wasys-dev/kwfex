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
import { createKdf1DriverBridge, KDF1_GUEST_READ_FAULT } from "./kdf1_driver_host_bridge.mjs";
import { createKdf1LinuxReader } from "./kdf1_linux_reader.mjs";

const [wasmPath, primsWasmPath, zcUp64Path, contractPath, nativeOraclePath, reportOut, c1WasmPath, c1ProvPath] = process.argv.slice(2);
if (!reportOut) {
  throw new Error("usage: test_dibdrv_driver_wasm64.mjs <driver_wasm64.wasm> <full_prims_wasm64.wasm> <zc_up64_c2.wasm> <12cb_contract.json> <dibdrv_oracle_gcc> <report.json> [c1_auto_simd_up64.wasm] [c1_provenance.json]");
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
const envImps = imps.filter((i) => i.module === "env");
const importedWin32u = envImps.map((i) => `${i.module}.${i.name}`).sort();

/* Verify machine-readable 12-callback contract matches Wasm env.* imports 1-for-1! */
const contract12 = JSON.parse(readFileSync(contractPath, "utf8"));
const contractNames = contract12.callbacks.map((c) => c.name).sort();
assert.deepEqual(importedWin32u, contractNames, "12-callback contract must match Wasm env.* imports exactly");

let kpf1CommitHandler = () => { throw new Error("KPF1_COMMIT_HANDLER_UNBOUND"); };
const trapHits = [];
const importObj = {
  kwfex_lmm: {
    kpf1_commit: (reqPtr, rectsPtr, numRects) => kpf1CommitHandler(reqPtr, rectsPtr, numRects),
  },
};
for (const imp of envImps) {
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
assert.equal(importedWin32u.length, 12, `expected exact 12 irreducible Win32u callbacks, got ${importedWin32u.length}: ${importedWin32u.join(",")}`);
assert.equal(ex.kwfex_drv_test_mit_helpers(), 0, "M1.9 pure-MIT helper self-check failed");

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

/* 4. Vector GDI (`graphics.c` + `objects.c`): `dibdrv_SelectPen` + `dibdrv_LineTo` + `dibdrv_Rectangle` */
{
  const readPx = (x, y) => memView().readUInt32LE(dstPtr + y * ST + x * 4);
  /* LineTo: horizontal, vertical, and diagonal (COLORREF BGR 0x001122ee -> 0x00ee2211) */
  dstInit.copy(memView(), dstPtr);
  assert.equal(ex.kwfex_drv_line_to(W, H, ST, 2, 3, 20, 3, 0x001122ee), 0);
  for (let x = 2; x < 20; x++) assert.equal(readPx(x, 3), 0x00ee2211, `LineTo horiz x=${x}`);
  assert.equal(readPx(20, 3), dstInit.readUInt32LE(3 * ST + 20 * 4), "LineTo last-pixel-excluded");
  assert.equal(ex.kwfex_drv_line_to(W, H, ST, 5, 4, 5, 18, 0x00aa5500), 0);
  for (let y = 4; y < 18; y++) assert.equal(readPx(5, y), 0x000055aa, `LineTo vert y=${y}`);
  assert.equal(ex.kwfex_drv_line_to(W, H, ST, 6, 6, 16, 16, 0x00334455), 0);
  for (let d = 0; d < 10; d++) assert.equal(readPx(6 + d, 6 + d), 0x00554433, `LineTo diag d=${d}`);
  checks += 3;

  /* Rectangle: 1px pen border (0x00112233) + brush interior (0x00aabbcc) verified vs native oracle op=2 */
  const penCref = 0x00332211, brCref = 0x00ccbbaa;
  const penPx = 0x00112233, brPx = 0x00aabbcc;
  const rl = 4, rt = 3, rr = 26, rb = 19;
  const expFill = callOracle([u32le(2), i32le(W), i32le(H), i32le(ST), u32le(1), u32le(0), u32le(brPx), u32le(0), u32le(LEN), encodeRect(rl + 1, rt + 1, rr - 1, rb - 1), dstInit]);
  dstInit.copy(memView(), dstPtr);
  assert.equal(ex.kwfex_drv_rectangle(W, H, ST, rl, rt, rr, rb, penCref, brCref), 0);
  for (let x = rl; x < rr; x++) {
    assert.equal(readPx(x, rt), penPx, `Rect top x=${x}`);
    assert.equal(readPx(x, rb - 1), penPx, `Rect bot x=${x}`);
  }
  for (let y = rt; y < rb; y++) {
    assert.equal(readPx(rl, y), penPx, `Rect left y=${y}`);
    assert.equal(readPx(rr - 1, y), penPx, `Rect right y=${y}`);
  }
  for (let y = rt + 1; y < rb - 1; y++) {
    for (let x = rl + 1; x < rr - 1; x++) {
      assert.equal(readPx(x, y), expFill.readUInt32LE(y * ST + x * 4), `Rect interior (${x},${y})`);
    }
  }
  assert.equal(readPx(rl - 1, rt - 1), dstInit.readUInt32LE((rt - 1) * ST + (rl - 1) * 4), "Rect outside untouched");
  checks += 2;
}

assert.equal(trapHits.length, 0, `Unexpected Win32u callbacks fired: ${trapHits.join(",")}`);

/* 4b. M1.7 7-op composite GDI scene (PatBlt + Rectangle x2 + LineTo x2 + StretchBlt + AlphaBlend) */
let sceneSha;
{
  const SW = 64, SH = 64, SST = 256, SLEN = SST * SH;
  const sSrc = makePattern(SLEN, 0xc0ffee42);
  const sZero = Buffer.alloc(SLEN);
  sZero.copy(memView(), dstPtr);
  sSrc.copy(memView(), srcPtr);
  assert.equal(ex.kwfex_drv_composite_scene(191, 1), 7, "composite scene must return 7 ops");
  const got = Buffer.from(memView().subarray(dstPtr, dstPtr + SLEN));
  sceneSha = sha256(got);
  const px = (x, y) => got.readUInt32LE(y * SST + x * 4);
  /* 1. PatBlt background corners (RGB 0x08,0x10,0x20 -> 0x00081020) */
  for (const [x, y] of [[0, 0], [63, 0], [0, 63], [63, 63], [3, 3]]) assert.equal(px(x, y), 0x00081020, `bg (${x},${y})`);
  /* 2. Outer Rectangle border (RGB 0x44,0xcc,0xee -> 0x0044ccee) & interior (0x00554433) */
  assert.equal(px(10, 4), 0x0044ccee); assert.equal(px(4, 10), 0x0044ccee); assert.equal(px(30, 59), 0x0044ccee);
  assert.equal(px(8, 10), 0x00554433); assert.equal(px(57, 10), 0x00554433);
  /* 3. Inner Rectangle card border (0x00ffffff) & interior (0x00aa2211) */
  assert.equal(px(18, 12), 0x00ffffff); assert.equal(px(12, 18), 0x00ffffff); assert.equal(px(16, 15), 0x00aa2211);
  /* 4. LineTo crossing diagonals (0x0088ff00 & 0x000088ff) */
  for (const d of [2, 3, 4, 5]) assert.equal(px(4 + d, 4 + d), 0x0088ff00, `diag1 d=${d}`);
  for (const d of [1, 2, 3, 4]) assert.equal(px(59 - d, 4 + d), 0x000088ff, `diag2 d=${d}`);
  /* 5. StretchBlt strip [32..56, 16..20) (unoccluded by AlphaBlend [20..52, 20..52)) exact vs src */
  for (let y = 16; y < 20; y++) {
    for (let x = 32; x < 56; x++) {
      assert.equal(px(x, y), sSrc.readUInt32LE(y * SST + x * 4), `StretchBlt (${x},${y})`);
    }
  }
  /* 6. AlphaBlend region [20..52, 20..52) exact vs native x86-64 GCC oracle op=1 */
  const preBlend = Buffer.from(got);
  for (let y = 20; y < 52; y++) {
    for (let x = 20; x < 52; x++) {
      /* Build exact pre-blend base for interior strip [32..52, 20..40) which came verbatim from StretchBlt sSrc */
      if (x >= 32 && x < 52 && y >= 20 && y < 40) preBlend.writeUInt32LE(sSrc.readUInt32LE(y * SST + x * 4), y * SST + x * 4);
    }
  }
  const expSceneBl = callOracle([u32le(1), encodeBlendReq(SW, SH, SST, 191, 1), u32le(SLEN), u32le(SLEN), u32le(0), u32le(0), encodeRect(32, 20, 52, 40), sSrc, preBlend]);
  for (let y = 20; y < 40; y++) {
    for (let x = 32; x < 52; x++) {
      assert.equal(px(x, y), expSceneBl.readUInt32LE(y * SST + x * 4), `Scene AlphaBlend (${x},${y})`);
    }
  }
  /* Repeat determinism check */
  sZero.copy(memView(), dstPtr); sSrc.copy(memView(), srcPtr);
  assert.equal(ex.kwfex_drv_composite_scene(191, 1), 7);
  assert.equal(sha256(memView().subarray(dstPtr, dstPtr + SLEN)), sceneSha, "composite scene deterministic");
  assert.equal(trapHits.length, 0);
  checks += 7;
}

/* 5. End-to-end Hybrid-MM split: opaque `mem0` physdev -> pure GuestVA 192B "KPF1" -> `zc_up64_c2` Linux-MM `mem1` fragmented PFNs! */
let hybridProof;
{
  const pdevAddr = BigInt(ex.kwfex_drv_physdev_mem0_addr());
  const mem0Bytes = BigInt(ex.memory.buffer.byteLength);
  assert.ok(pdevAddr > 0n && pdevAddr < mem0Bytes, "physdev must reside inside private mem0");

  const PAGE = 4096n, MASK = 4095n, DTLB_N = 16384, DTLB_M = 16383n;
  const INV = 0xffffffffffffffffn, CODE = 0x8000000000000000n;
  const DST_VA = 0x00007ffff0000000n, SRC_VA = 0x0000555500400000n, REQ_VA = 0x0000555501400000n;
  const mem = new WebAssembly.Memory({ initial: 1024n, maximum: 32768n, address: "i64", shared: false });
  const tlbR = 64n, tlbW = tlbR + BigInt(DTLB_N * 16);
  let nextHost = tlbW + BigInt(DTLB_N * 16), storeCalls = 0;
  const pages = new Map();
  const dvInit = new DataView(mem.buffer);
  for (let i = 0; i < DTLB_N; i++) {
    dvInit.setBigUint64(Number(tlbR) + i * 16, INV, true);
    dvInit.setBigUint64(Number(tlbW) + i * 16, INV, true);
  }
  const fillTlb = (b, wr) => {
    const p = pages.get(b);
    if (!p || (wr && p.cowRo)) return;
    const vpn = b >> 12n, s = Number(vpn & DTLB_M), dv = new DataView(mem.buffer);
    dv.setBigUint64(Number(wr ? tlbW : tlbR) + s * 16, (wr && p.codeMarked) ? (vpn | CODE) : vpn, true);
    dv.setBigUint64(Number(wr ? tlbW : tlbR) + s * 16 + 8, (p.off - b) & 0xffffffffffffffffn, true);
  };
  const checkWrite = (va) => {
    const b = BigInt.asUintN(64, BigInt(va)) & ~MASK, p = pages.get(b);
    if (!p) return 1;
    if (p.cowRo) return 5;
    if (p.codeMarked) return 6;
    fillTlb(b, true);
    return 0;
  };
  const mapFrag = (va, len) => {
    const ps = [];
    for (let p = va & ~MASK; p <= ((va + BigInt(len) - 1n) & ~MASK); p += PAGE) ps.push(p);
    for (let i = ps.length - 1; i >= 0; i--) {
      pages.set(ps[i], { off: nextHost, cowRo: false, codeMarked: false });
      nextHost += PAGE * 2n; fillTlb(ps[i], false); fillTlb(ps[i], true);
    }
  };
  const setMode = (va, len, mode) => {
    const dv = new DataView(mem.buffer);
    for (let p = va & ~MASK; p <= ((va + BigInt(len) - 1n) & ~MASK); p += PAGE) {
      const e = pages.get(p); e.cowRo = !!mode.cowRo; e.codeMarked = !!mode.codeMarked;
      fillTlb(p, false);
      if (e.cowRo) dv.setBigUint64(Number(tlbW) + Number((p >> 12n) & DTLB_M) * 16, INV, true);
      else fillTlb(p, true);
    }
  };
  const wBytes = (va, buf) => {
    const u8 = new Uint8Array(mem.buffer);
    for (let i = 0; i < buf.length; i++) { const c = va + BigInt(i); u8[Number(pages.get(c & ~MASK).off + (c & MASK))] = buf[i]; }
  };
  const rBytes = (va, len) => {
    const u8 = new Uint8Array(mem.buffer), out = Buffer.alloc(len);
    for (let i = 0; i < len; i++) { const c = va + BigInt(i); out[i] = u8[Number(pages.get(c & ~MASK).off + (c & MASK))]; }
    return out;
  };
  const zcMod = new WebAssembly.Module(readFileSync(zcUp64Path));
  const zc = new WebAssembly.Instance(zcMod, {
    kwfex_guestva_backing: { mem },
    kwfex_guestva: {
      tlb_r_base: () => tlbR, tlb_w_base: () => tlbW, tlb_valid: () => 1,
      load_u8: () => 0, load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
      store_u8: () => { storeCalls++; return 1; }, store_u16: () => { storeCalls++; return 1; },
      store_u32: () => { storeCalls++; return 1; }, store_u64: () => { storeCalls++; return 1; },
      last_status: () => 0,
      check_write: checkWrite,
    },
  }).exports;
  assert.equal(zc.kwfex_dib_zc_has_staging_buffers(), 0);

  const HW = 64, HH = 64, HST = 256, HLEN = HST * HH;
  const hDst = makePattern(HLEN, 0xaa11), hSrc = makePattern(HLEN, 0xbb22);
  mapFrag(DST_VA, HLEN); mapFrag(SRC_VA, HLEN); mapFrag(REQ_VA, 4096);
  const reqPtr = Number(ex.kwfex_drv_kpf1_req_ptr());

  /* Driver builds pure GuestVA 192B KPF1 req (verify ZERO mem0 pointer escape in bits_va!) */
  assert.equal(ex.kwfex_drv_build_kpf1_req(3, HW, HH, HST, DST_VA, SRC_VA, 191, 1, 0, 0), 192);
  const reqBuf = Buffer.from(memView().subarray(reqPtr, reqPtr + 192));
  assert.equal(reqBuf.readBigUInt64LE(64), DST_VA);
  assert.equal(reqBuf.readBigUInt64LE(128), SRC_VA);

  const expBlend = callOracle([u32le(1), encodeBlendReq(HW, HH, HST, 191, 1), u32le(HLEN), u32le(HLEN), u32le(0), u32le(0), encodeRect(0, 0, HW, HH), hSrc, hDst]);
  wBytes(DST_VA, hDst); wBytes(SRC_VA, hSrc); wBytes(REQ_VA, reqBuf);
  assert.equal(zc.kwfex_dib_zc_dispatch_req(REQ_VA), 0);
  assert.equal(sha256(rBytes(DST_VA, HLEN)), sha256(expBlend));
  checks++;

  /* Fault guards (COW_RO=-5, code_flag=-6, zero mutation, storeCalls=0) */
  const lastP = DST_VA + BigInt(HLEN - 4096);
  for (const [m, expRc] of [[{ cowRo: true }, -5], [{ codeMarked: true }, -6]]) {
    wBytes(DST_VA, hDst); setMode(lastP, 4096, m); storeCalls = 0;
    assert.equal(zc.kwfex_dib_zc_dispatch_req(REQ_VA), expRc);
    assert.equal(storeCalls, 0);
    assert.equal(sha256(rBytes(DST_VA, HLEN)), sha256(hDst));
    setMode(lastP, 4096, {});
    checks++;
  }

  /* M1.10: ALL 7 unmodified dib_driver ops executing directly into fragmented mem1 PFNs (ZERO mem0 pixels!) */
  const RECTS_VA = 0x0000555501800000n;
  mapFrag(RECTS_VA, 4096 * 2);
  const sSrc7 = makePattern(HLEN, 0xc0ffee42);
  const zeroBuf = Buffer.alloc(HLEN);
  zeroBuf.copy(memView(), dstPtr);
  zeroBuf.copy(memView(), srcPtr);
  wBytes(DST_VA, zeroBuf);
  wBytes(SRC_VA, sSrc7);
  // Bind raw driver calls to their actual inputs, including self-copy calls.
  let expectedLmm = null;
  const withLmmGuestVAs = (dst, src, call) => {
    assert.equal(expectedLmm, null, "nested raw LMM dispatch");
    expectedLmm = { dst, src };
    try {
      return call();
    } finally {
      expectedLmm = null;
    }
  };
  kpf1CommitHandler = (rPtr0, rcPtr0, numR) => {
    const rq = Buffer.from(memView().subarray(Number(rPtr0), Number(rPtr0) + 192));
    const n = numR >>> 0;
    assert.ok(expectedLmm, "raw LMM commit must belong to an active request");
    const op = rq.readUInt32LE(8);
    assert.ok([1, 2, 3].includes(op), `unexpected KPF1 op ${op}`);
    assert.equal(rq.readBigUInt64LE(64), expectedLmm.dst, "lmm destination GuestVA");
    if (op !== 1) assert.notEqual(expectedLmm.src, 0n, "source operation requires a GuestVA");
    assert.equal(rq.readBigUInt64LE(128), op === 1 ? 0n : expectedLmm.src, "lmm source GuestVA");
    if (n > 0) {
      const rcs = Buffer.from(memView().subarray(Number(rcPtr0), Number(rcPtr0) + n * 16));
      wBytes(RECTS_VA, rcs);
      rq.writeBigUInt64LE(RECTS_VA, 32);
    } else {
      rq.writeBigUInt64LE(0n, 32);
    }
    wBytes(REQ_VA, rq);
    const rc = zc.kwfex_dib_zc_dispatch_req(REQ_VA);
    if (rc !== 0 && !expectLmmFault) {
      const r0 = n > 0 ? [Buffer.from(memView().subarray(Number(rcPtr0), Number(rcPtr0) + 16))] : [];
      const r0s = r0.length ? `[${r0[0].readInt32LE(0)},${r0[0].readInt32LE(4)},${r0[0].readInt32LE(8)},${r0[0].readInt32LE(12)}]` : "none";
      console.error(`KPF1_COMMIT_FAIL rc=${rc} step=${ex.kwfex_drv_lmm_step()} op=${rq.readUInt32LE(8)} n=${n} dst=0x${rq.readBigUInt64LE(64).toString(16)} src=0x${rq.readBigUInt64LE(128).toString(16)} r0=${r0s} commits=${ex.kwfex_drv_lmm_commits()}`);
    }
    return rc;
  };
  let expectLmmFault = false;
  const lmmRc = withLmmGuestVAs(DST_VA, SRC_VA, () => ex.kwfex_drv_composite_scene_lmm(DST_VA, SRC_VA, 191, 1));
  assert.equal(lmmRc, 7, `7-op lmm scene must return 7 (got ${lmmRc}, step=${ex.kwfex_drv_lmm_step()}, fault=${ex.kwfex_drv_lmm_fault()}, commits=${ex.kwfex_drv_lmm_commits()})`);
  assert.equal(ex.kwfex_drv_lmm_fault(), 0);
  const lmmCommits = ex.kwfex_drv_lmm_commits() >>> 0;
  assert.ok(lmmCommits >= 7, `expected >=7 KPF1 commits, got ${lmmCommits}`);
  assert.equal(sha256(rBytes(DST_VA, HLEN)), sceneSha, "7-op fragmented mem1 scene MUST match standalone mem0 scene SHA-256 bit-exact!");
  assert.equal(sha256(memView().subarray(dstPtr, dstPtr + HLEN)), sha256(zeroBuf), "mem0 dst buffer MUST stay all-zero (zero pixel staging!)");
  assert.equal(trapHits.length, 0);
  checks += 3;

  /* Fault guard on full 7-op LMM scene: COW_RO=-5 & code_flag=-6 abort with storeCalls=0 and zero mutation! */
  expectLmmFault = true;
  for (const [m, expRc] of [[{ cowRo: true }, -5], [{ codeMarked: true }, -6]]) {
    wBytes(DST_VA, zeroBuf); setMode(lastP, 4096, m); storeCalls = 0;
    assert.equal(withLmmGuestVAs(DST_VA, SRC_VA, () => ex.kwfex_drv_composite_scene_lmm(DST_VA, SRC_VA, 191, 1)), expRc);
    assert.equal(storeCalls, 0);
    assert.equal(sha256(rBytes(DST_VA, HLEN)), sha256(zeroBuf));
    setMode(lastP, 4096, {});
    checks++;
  }

  /* Phase 2 KDF1 (128 B) driver-level dispatch across ALL 6 ops into fragmented mem1 PFNs! */
  const kdfPtr = Number(ex.kwfex_drv_kdf1_req_ptr());
  const writeKdf1 = (op, dstVa, srcVa, w, h, st, l, t, r, b, rop = 0, penCr = 0, brCr = 0, ca = 0, af = 0) => {
    const dv = new DataView(ex.memory.buffer, kdfPtr, 128);
    new Uint8Array(ex.memory.buffer, kdfPtr, 128).fill(0);
    dv.setUint32(0, 0x4b444631, true); /* "KDF1" */
    dv.setUint32(4, 1, true);          /* version */
    dv.setUint32(8, op, true);
    dv.setBigUint64(16, dstVa, true);
    dv.setBigUint64(24, srcVa, true);
    dv.setInt32(32, w, true); dv.setInt32(36, h, true); dv.setInt32(40, st, true);
    dv.setInt32(44, l, true); dv.setInt32(48, t, true); dv.setInt32(52, r, true); dv.setInt32(56, b, true);
    dv.setUint32(60, rop >>> 0, true);
    dv.setUint32(64, penCr >>> 0, true);
    dv.setUint32(68, brCr >>> 0, true);
    dv.setUint8(72, ca & 0xff); dv.setUint8(73, af & 0xff);
    return kdfPtr;
  };
  const packedKdf1 = (...args) => {
    const ptr = writeKdf1(...args);
    const backing = new Uint8Array(144);
    backing.set(memView().subarray(ptr, ptr + 128), 8);
    return backing.subarray(8, 136);
  };
  expectLmmFault = false;
  const kdfInit = makePattern(HLEN, 0x314159);
  const kdfSrc = makePattern(HLEN, 0x271828);
  const kdfOpResults = [];
  for (const [opName, op, l, t, r, b, rop, penCr, brCr, ca, af] of [
    ["PATBLT",     1,  4,  4, 60, 52, 0x00f00021, 0,          0x00563412, 0,   0],
    ["ALPHABLEND", 2,  8,  8, 56, 48, 0,          0,          0,          191, 1],
    ["STRETCHBLT", 3, 12,  8, 52, 44, 0x00cc0020, 0,          0,          0,   0],
    ["BITBLT",     4,  4, 12, 48, 56, 0x00cc0020, 0,          0,          0,   0],
    ["RECTANGLE",  5,  6,  6, 54, 46, 0,          0x00332211, 0x00ccbbaa, 0,   0],
    ["LINETO",     6,  4,  4, 58, 58, 0,          0x001122ee, 0,          0,   0],
  ]) {
    zeroBuf.copy(memView(), dstPtr);
    kdfInit.copy(memView(), srcPtr);
    wBytes(DST_VA, kdfInit); wBytes(SRC_VA, kdfSrc);
    const rc = withLmmGuestVAs(DST_VA, SRC_VA, () =>
      ex.kwfex_drv_dispatch_kdf1_lmm(BigInt(writeKdf1(op, DST_VA, SRC_VA, HW, HH, HST, l, t, r, b, rop, penCr, brCr, ca, af))));
    assert.equal(rc, 0, `KDF1 ${opName} rc`);
    const gotLmm = rBytes(DST_VA, HLEN);
    assert.equal(sha256(memView().subarray(dstPtr, dstPtr + HLEN)), sha256(zeroBuf), `KDF1 ${opName} mem0 dst untouched`);
    /* Compare bit-exact against unmodified standalone mem0 dib_driver entrypoint */
    kdfInit.copy(memView(), dstPtr);
    kdfSrc.copy(memView(), srcPtr);
    let refRc = 0;
    if (op === 1) refRc = ex.kwfex_drv_patblt(HW, HH, HST, l, t, r, b, rop, brCr);
    else if (op === 2) refRc = ex.kwfex_drv_alpha_blend(HW, HH, HST, l, t, r, b, ca, af);
    else if (op === 3 || op === 4) refRc = ex.kwfex_drv_bitblt(HW, HH, HST, l, t, r, b, rop);
    else if (op === 5) refRc = ex.kwfex_drv_rectangle(HW, HH, HST, l, t, r, b, penCr, brCr);
    else if (op === 6) refRc = ex.kwfex_drv_line_to(HW, HH, HST, l, t, r, b, penCr);
    assert.equal(refRc, 0, `KDF1 ${opName} standalone ref rc`);
    assert.equal(sha256(gotLmm), sha256(memView().subarray(dstPtr, dstPtr + HLEN)), `KDF1 ${opName} bit-exact parity`);
    kdfOpResults.push(opName);
    checks++;
  }
  /* KDF1 COW_RO=-5 zero-mutation abort */
  expectLmmFault = true;
  wBytes(DST_VA, zeroBuf); setMode(lastP, 4096, { cowRo: true }); storeCalls = 0;
  const faultRc = withLmmGuestVAs(DST_VA, 0n, () =>
    ex.kwfex_drv_dispatch_kdf1_lmm(BigInt(writeKdf1(1, DST_VA, 0n, HW, HH, HST, 0, 0, HW, HH, 0x00f00021, 0, 0x00112233, 0, 0))));
  assert.equal(faultRc, -5, "KDF1 PATBLT COW_RO=-5");
  assert.equal(storeCalls, 0);
  assert.equal(sha256(rBytes(DST_VA, HLEN)), sha256(zeroBuf));
  setMode(lastP, 4096, {});
  assert.equal(trapHits.length, 0);
  checks++;

  /* Phase 2 self-overlapping `dibdrv_BitBlt` (dst==src in fragmented mem1, down-right & up-left!) */
  const selfCopyRef = (buf, st, dx, dy, sx, sy, bw, bh) => {
    const out = Buffer.from(buf);
    for (let y = 0; y < bh; y++) {
      for (let x = 0; x < bw; x++) {
        out.writeUInt32LE(buf.readUInt32LE((sy + y) * st + (sx + x) * 4), (dy + y) * st + (dx + x) * 4);
      }
    }
    return out;
  };
  expectLmmFault = false;
  for (const [dir, dx, dy, sx, sy, bw, bh] of [
    ["down_right", 4, 4, 0, 0, 48, 32],
    ["up_left",    0, 0, 4, 4, 48, 32],
  ]) {
    zeroBuf.copy(memView(), dstPtr);
    wBytes(DST_VA, kdfInit);
    const rc = withLmmGuestVAs(DST_VA, DST_VA, () =>
      ex.kwfex_drv_bitblt_overlap_lmm(DST_VA, HW, HH, HST, dx, dy, sx, sy, bw, bh, 0x00cc0020));
    assert.equal(rc, 0, `overlap BitBlt ${dir}`);
    assert.equal(sha256(memView().subarray(dstPtr, dstPtr + HLEN)), sha256(zeroBuf), `overlap BitBlt ${dir} mem0 dst untouched`);
    assert.equal(sha256(rBytes(DST_VA, HLEN)), sha256(selfCopyRef(kdfInit, HST, dx, dy, sx, sy, bw, bh)), `overlap BitBlt ${dir} parity`);
    checks++;
  }

  /* Phase 2 `StretchBlt` scale-up (16x16 -> 32x32) & scale-down (32x32 -> 16x16):
   * unmodified Wine 11.0 `dibdrv_PutImage` (bitblt.c:1007) returns ERROR_TRANSFORM_NOT_SUPPORTED
   * for non-1:1 scaling (leaving dst untouched); wine's own win32u/dib.c calls stretch_bits() outside dibdrv. */
  const scaleCheck = (name, sw, sh, dw, dh) => {
    kdfInit.copy(memView(), dstPtr);
    kdfSrc.copy(memView(), srcPtr);
    assert.equal(ex.kwfex_drv_stretchblt_mem0(HW, HH, HST, 0, 0, dw, dh, 0, 0, sw, sh, 0x00cc0020), 1, `StretchBlt ${name} must return FALSE (ERROR_TRANSFORM_NOT_SUPPORTED)`);
    assert.equal(sha256(memView().subarray(dstPtr, dstPtr + HLEN)), sha256(kdfInit), `StretchBlt ${name} leaves dst untouched`);
    checks++;
  };
  scaleCheck("up_16to32", 16, 16, 32, 32);
  scaleCheck("down_32to16", 32, 32, 16, 16);

  /* Phase 2 drop-in `kdf1_driver_host_bridge.mjs` resident instance verification:
   * all 6 KDF1 ops + multi-rect clipped region + COW_RO=-5 + code_flag=-6 counters! */
  const bridge = createKdf1DriverBridge({
    driverWasmBytes: wasmBytes,
    zcDispatchReq: (va) => zc.kwfex_dib_zc_dispatch_req(va),
    writeMem1: (va, bytes) => wBytes(va, bytes),
    reqScratchVa: REQ_VA,
    rectsScratchVa: RECTS_VA,
  });
  const bDstPtr = bridge.getMeta().mem0DstPtr;
  wBytes(DST_VA, kdfInit); wBytes(SRC_VA, kdfSrc);
  for (const [opName, extra] of [
    ["PATBLT",     { l: 2, t: 2, r: 20, b: 18, rop: 0x00f00021, brushColorref: 0x00563412 }],
    ["RECTANGLE",  { l: 24, t: 2, r: 44, b: 18, penColorref: 0x00332211, brushColorref: 0x00ccbbaa }],
    ["LINETO",     { l: 2, t: 24, r: 40, b: 40, penColorref: 0x001122ee }],
    ["STRETCHBLT", { l: 4, t: 36, r: 28, b: 56, rop: 0x00cc0020 }],
    ["BITBLT",     { l: 32, t: 36, r: 56, b: 56, rop: 0x00cc0020 }],
    ["ALPHABLEND", { l: 12, t: 12, r: 44, b: 44, constAlpha: 191, alphaFmt: 1 }],
  ]) {
    assert.equal(bridge.dispatch({ op: opName, dstVa: DST_VA, srcVa: SRC_VA, w: HW, h: HH, stride: HST, ...extra }), 0, `bridge ${opName}`);
  }
  assert.equal(sha256(Buffer.from(bridge.getExports().memory.buffer, bDstPtr, HLEN)), sha256(zeroBuf), "bridge mem0 dst stays all-zero");
  /* Multi-rect clipped 3-rect KPF1 fill through the exact same mem1 backend (margins untouched!) */
  const clipRects = new Uint8Array(48), clipDv = new DataView(clipRects.buffer);
  [[2, 2, 14, 14], [20, 4, 34, 16], [40, 20, 58, 36]].forEach(([cl, ct, cr, cb], i) => {
    clipDv.setInt32(i * 16, cl, true); clipDv.setInt32(i * 16 + 4, ct, true);
    clipDv.setInt32(i * 16 + 8, cr, true); clipDv.setInt32(i * 16 + 12, cb, true);
  });
  const clipReq = new Uint8Array(192), crDv = new DataView(clipReq.buffer);
  crDv.setUint32(0, 0x4b504631, true); crDv.setUint32(4, 1, true); crDv.setUint32(8, 1, true);
  crDv.setUint32(16, 3, true); crDv.setBigUint64(32, RECTS_VA, true); crDv.setUint32(44, 0x00abcdef, true);
  crDv.setBigUint64(64, DST_VA, true); crDv.setInt32(80, HW, true); crDv.setInt32(84, HH, true); crDv.setInt32(88, HST, true);
  wBytes(DST_VA, kdfInit); wBytes(RECTS_VA, clipRects); wBytes(REQ_VA, clipReq);
  assert.equal(zc.kwfex_dib_zc_dispatch_req(REQ_VA), 0, "clipped 3-rect KPF1 fill");
  const clippedOut = rBytes(DST_VA, HLEN);
  assert.equal(clippedOut.readUInt32LE(3 * HST + 3 * 4), 0x00abcdef);
  assert.equal(clippedOut.readUInt32LE(6 * HST + 22 * 4), 0x00abcdef);
  assert.equal(clippedOut.readUInt32LE(24 * HST + 44 * 4), 0x00abcdef);
  assert.equal(clippedOut.readUInt32LE(0), kdfInit.readUInt32LE(0), "clipped margin (0,0) untouched");
  assert.equal(clippedOut.readUInt32LE(60 * HST + 60 * 4), kdfInit.readUInt32LE(60 * HST + 60 * 4), "clipped margin (60,60) untouched");
  /* Trigger COW_RO=-5 and code_flag=-6 counters on resident bridge */
  setMode(lastP, 4096, { cowRo: true });
  assert.equal(bridge.dispatch({ op: "PATBLT", dstVa: DST_VA, w: HW, h: HH, stride: HST, l: 0, t: 0, r: HW, b: HH, rop: 0x00f00021, brushColorref: 0x00112233 }), -5);
  setMode(lastP, 4096, { codeMarked: true });
  assert.equal(bridge.dispatch({ op: "PATBLT", dstVa: DST_VA, w: HW, h: HH, stride: HST, l: 0, t: 0, r: HW, b: HH, rop: 0x00f00021, brushColorref: 0x00112233 }), -6);
  setMode(lastP, 4096, {});
  /* GuestVAs may have the same numeric values as private mem0 offsets.
   * Map them in mem1 and exercise both destination and source provenance. */
  const LOW_DST_VA = 0x1000n, LOW_SRC_VA = 0x6000n;
  assert.ok(LOW_SRC_VA + BigInt(HLEN) <= mem0Bytes, "low GuestVAs must collide numerically with mem0");
  mapFrag(LOW_DST_VA, HLEN + 4);
  mapFrag(LOW_SRC_VA, HLEN);
  for (const [op, opId, extra] of [
    ["PATBLT", 1, { rop: 0x00f00021, brushColorref: 0x00563412 }],
    ["BITBLT", 4, { rop: 0x00cc0020 }],
    ["ALPHABLEND", 2, { constAlpha: 191, alphaFmt: 1 }],
  ]) {
    wBytes(LOW_DST_VA, kdfInit);
    wBytes(LOW_SRC_VA, kdfSrc);
    assert.equal(bridge.dispatch({
      op, dstVa: LOW_DST_VA, srcVa: LOW_SRC_VA, w: HW, h: HH, stride: HST,
      l: 4, t: 4, r: 48, b: 48, ...extra,
    }), 0, `low GuestVA ${op}`);
    const got = rBytes(LOW_DST_VA, HLEN);
    const wire = packedKdf1(opId, LOW_DST_VA, LOW_SRC_VA, HW, HH, HST, 4, 4, 48, 48,
      extra.rop, 0, extra.brushColorref, extra.constAlpha, extra.alphaFmt);
    assert.ok(wire.byteOffset > 0);
    wBytes(LOW_DST_VA, kdfInit);
    assert.equal(bridge.dispatchPacked(wire), 0, `packed low GuestVA ${op}`);
    assert.equal(sha256(rBytes(LOW_DST_VA, HLEN)), sha256(got), `packed/object ${op} parity`);
    kdfInit.copy(memView(), dstPtr);
    kdfSrc.copy(memView(), srcPtr);
    const ref = op === "PATBLT" ? ex.kwfex_drv_patblt(HW, HH, HST, 4, 4, 48, 48, extra.rop, extra.brushColorref) :
      op === "BITBLT" ? ex.kwfex_drv_bitblt(HW, HH, HST, 4, 4, 48, 48, extra.rop) :
        ex.kwfex_drv_alpha_blend(HW, HH, HST, 4, 4, 48, 48, extra.constAlpha, extra.alphaFmt);
    assert.equal(ref, 0);
    assert.equal(sha256(got), sha256(memView().subarray(dstPtr, dstPtr + HLEN)), `low GuestVA ${op} parity`);
    assert.equal(sha256(rBytes(LOW_SRC_VA, HLEN)), sha256(kdfSrc), `low GuestVA ${op} source unchanged`);
    checks++;
  }
  wBytes(LOW_DST_VA, kdfInit);
  assert.equal(bridge.dispatch({
    op: "BITBLT", dstVa: LOW_DST_VA, srcVa: LOW_DST_VA, w: HW, h: HH, stride: HST,
    l: 4, t: 4, r: 48, b: 48, rop: 0x00cc0020,
  }), 0, "same GuestVA for source and destination");
  assert.equal(sha256(rBytes(LOW_DST_VA, HLEN)), sha256(kdfInit), "self copy leaves pixels unchanged");
  assert.equal(bridge.dispatchPacked(packedKdf1(4, LOW_DST_VA, LOW_DST_VA, HW, HH, HST,
    4, 4, 48, 48, 0x00cc0020)), 0, "packed same GuestVA for source and destination");
  assert.equal(sha256(rBytes(LOW_DST_VA, HLEN)), sha256(kdfInit), "packed self copy leaves pixels unchanged");
  checks++;
  /* Distinct, overlapping GuestVAs exercise directional copy through both APIs. */
  const overlapInit = makePattern(HLEN + 4, 0x987654);
  const overlapExpected = selfCopyRef(overlapInit, HST, 4, 4, 5, 4, 44, 44);
  const overlapReq = {
    op: "BITBLT", dstVa: LOW_DST_VA, srcVa: LOW_DST_VA + 4n, w: HW, h: HH, stride: HST,
    l: 4, t: 4, r: 48, b: 48, rop: 0x00cc0020,
  };
  wBytes(LOW_DST_VA, overlapInit);
  assert.equal(bridge.dispatch(overlapReq), 0, "object overlapping low GuestVAs");
  assert.equal(sha256(rBytes(LOW_DST_VA, HLEN + 4)), sha256(overlapExpected), "object overlap parity");
  wBytes(LOW_DST_VA, overlapInit);
  assert.equal(bridge.dispatchPacked(packedKdf1(4, LOW_DST_VA, LOW_DST_VA + 4n, HW, HH, HST,
    4, 4, 48, 48, 0x00cc0020)), 0, "packed overlapping low GuestVAs");
  assert.equal(sha256(rBytes(LOW_DST_VA, HLEN + 4)), sha256(overlapExpected), "packed overlap parity");
  checks += 2;

  /* Fetch only the 128-byte request through checked GuestVA reads. The two
   * guest pages are deliberately backed by nonadjacent host pages. */
  const GUEST_KDF_VA = 0xbff0n, GUEST_KDF_SECOND = 0xc000n;
  assert.ok(GUEST_KDF_VA < mem0Bytes, "request GuestVA numerically aliases a mem0 offset");
  const guestWire = packedKdf1(4, LOW_DST_VA, LOW_DST_VA + 4n, HW, HH, HST, 4, 4, 48, 48, 0x00cc0020);
  mapFrag(GUEST_KDF_VA & ~MASK, Number(PAGE));
  wBytes(GUEST_KDF_VA, guestWire.subarray(0, 16));
  const guestReads = [];
  let growDuringRead = false, changeAfterRead = false;
  const readGuestSpan = (va, len) => {
    guestReads.push({ va, len });
    assert.throws(() => bridge.dispatchPacked(guestWire), /KDF1_BRIDGE_BUSY/);
    assert.throws(() => bridge.dispatchGuestVa(va, readGuestSpan), /KDF1_BRIDGE_BUSY/);
    if (growDuringRead) {
      bridge.getExports().memory.grow(1n);
      mem.grow(1n);
    }
    const bytes = new Uint8Array(len), backing = new Uint8Array(mem.buffer);
    for (let i = 0; i < len; i++) {
      const cur = va + BigInt(i), p = pages.get(cur & ~MASK);
      if (!p || p.readDenied) return { status: p ? 2 : 1, faultVa: cur, faultKind: "page_fault" };
      bytes[i] = backing[Number(p.off + (cur & MASK))];
    }
    if (changeAfterRead) wBytes(va, new Uint8Array(len));
    return { status: 0, bytes };
  };
  const guestMm = { readSpan: readGuestSpan };
  wBytes(LOW_DST_VA, overlapInit);
  const beforeGuestFault = bridge.getStats();
  const missing = bridge.dispatchGuestVa(GUEST_KDF_VA, guestMm);
  assert.deepEqual(missing, {
    status: KDF1_GUEST_READ_FAULT,
    requestFault: { va: GUEST_KDF_SECOND, access: "read", phase: "request_read", kind: "page_fault", mmStatus: 1 },
  });
  assert.equal(bridge.getStats().dispatches, beforeGuestFault.dispatches, "missing request page never enters driver");
  assert.equal(bridge.getStats().kpf1Commits, beforeGuestFault.kpf1Commits, "missing request page never commits");
  assert.equal(sha256(rBytes(LOW_DST_VA, HLEN + 4)), sha256(overlapInit));
  mapFrag(GUEST_KDF_SECOND, Number(PAGE));
  assert.notEqual(pages.get(GUEST_KDF_SECOND).off, pages.get(GUEST_KDF_VA & ~MASK).off + PAGE);
  wBytes(GUEST_KDF_VA, guestWire);
  pages.get(GUEST_KDF_SECOND).readDenied = true;
  const denied = bridge.dispatchGuestVa(GUEST_KDF_VA, readGuestSpan);
  assert.equal(denied.requestFault.va, GUEST_KDF_SECOND);
  assert.equal(denied.requestFault.mmStatus, 2);
  assert.equal(bridge.getStats().dispatches, beforeGuestFault.dispatches);
  assert.equal(bridge.getStats().kpf1Commits, beforeGuestFault.kpf1Commits);
  const mmWithPreflight = {
    readSpan(va, len) { return { status: readGuestSpan(va, len).status }; },
    preflightReadSpan(va, len) {
      assert.equal(va, GUEST_KDF_VA); assert.equal(len, 128);
      return { status: 2, faultVa: GUEST_KDF_SECOND, faultKind: "page_fault" };
    },
  };
  assert.deepEqual(bridge.dispatchGuestVa(GUEST_KDF_VA, mmWithPreflight), denied,
    "use the MM's precise preflight fault address when readSpan omits it");
  assert.throws(() => bridge.dispatchGuestVa(GUEST_KDF_VA, () => ({ status: 1 })), /KDF1_GUEST_READ_FAULT_VA_REQUIRED/);
  assert.throws(() => bridge.dispatchGuestVa(GUEST_KDF_VA, () => ({ status: 0, bytes: new Uint8Array(127) })),
    /KDF1_PACKED_LENGTH/);
  assert.throws(() => bridge.dispatchGuestVa(GUEST_KDF_VA, async () => ({ status: 0, bytes: guestWire })),
    /KDF1_GUEST_READ_RESULT/, "readers must be synchronous");
  assert.equal(bridge.getStats().dispatches, beforeGuestFault.dispatches);
  assert.equal(bridge.getStats().kpf1Commits, beforeGuestFault.kpf1Commits);
  pages.get(GUEST_KDF_SECOND).readDenied = false;
  assert.throws(() => bridge.dispatchGuestVa(0xfffffffffffffff0n, guestMm), /KDF1_GUEST_REQUEST_RANGE/);
  assert.throws(() => bridge.dispatchGuestVa(GUEST_KDF_VA, () => { throw new Error("READ_FAILURE"); }), /READ_FAILURE/);
  growDuringRead = true;
  changeAfterRead = true;
  assert.deepEqual(bridge.dispatchGuestVa(GUEST_KDF_VA, guestMm), { status: 0, requestFault: null },
    "retry snapshots the complete noncontiguous request before dispatch");
  growDuringRead = false;
  changeAfterRead = false;
  assert.equal(sha256(rBytes(LOW_DST_VA, HLEN + 4)), sha256(overlapExpected), "GuestVA overlap parity");
  assert.deepEqual(guestReads, Array.from({ length: 4 }, () => ({ va: GUEST_KDF_VA, len: 128 })),
    "one logical checked read per attempt");
  assert.equal(bridge.getStats().requestReadFaults, beforeGuestFault.requestReadFaults + 3);
  // Even address zero is a GuestVA when explicitly mapped by the reader.
  mapFrag(0n, Number(PAGE));
  wBytes(0n, guestWire);
  wBytes(LOW_DST_VA, overlapInit);
  assert.deepEqual(bridge.dispatchGuestVa(0n, readGuestSpan), { status: 0, requestFault: null });
  assert.equal(sha256(rBytes(LOW_DST_VA, HLEN + 4)), sha256(overlapExpected), "mapped zero GuestVA parity");
  assert.deepEqual(guestReads.at(-1), { va: 0n, len: 128 });
  checks += 6;

  /* Contract fixtures for the Linux checked-copy ABI, not a live kernel.
   * The request spans nonadjacent backing pages. Only its 128 metadata bytes
   * may enter the private stage; the driver still uses GuestVAs for pixels. */
  for (const pointerBits of [32, 64]) {
    const kernelMemory = pointerBits === 64
      ? new WebAssembly.Memory({ initial: 1n, maximum: 2n, address: "i64" })
      : new WebAssembly.Memory({ initial: 1, maximum: 2 });
    const cpu = pointerBits === 64 ? 0x80n : 0x80;
    const stage = pointerBits === 64 ? 0x1000n : 0x1000;
    const stageIndex = Number(stage);
    const physical = new Map([[GUEST_KDF_VA & ~MASK, 0x2000]]);
    new Uint8Array(kernelMemory.buffer, 0x2ff0, 16).set(guestWire.subarray(0, 16));
    let last = 0, required = 0, faultVa = 0n, access = 0, copies = 0;
    let forced = null, growNext = false, trapNext = false, otherReader;
    let expectedGuestVa = GUEST_KDF_VA;
    const kernel = {
      kwfex_gva_last_status_v1: () => last,
      kwfex_gva_required_page_fault_v1: () => required,
      kwfex_gva_last_fault_addr_v1: () => BigInt.asIntN(64, faultVa),
      kwfex_gva_last_fault_access_v1: () => access,
      kwfex_gva_copy_from_v1(actualCpu, va, len, actualStage) {
        assert.equal(actualCpu, cpu, "host CPU pointer width");
        assert.equal(actualStage, stage, "host stage pointer width");
        assert.equal(va, expectedGuestVa, "GuestVA stays i64 on both profiles");
        assert.equal(len, 128, "only KDF1 metadata is copied");
        assert.equal(last, 0, "caller must reset sticky status");
        ++copies;
        assert.throws(() => otherReader.readSpan(va, len), /KDF1_LINUX_READER_BUSY/,
          "the same kernel cannot be reentered through another reader");
        if (growNext) {
          growNext = false;
          kernelMemory.grow(pointerBits === 64 ? 1n : 1);
        }
        if (trapNext) {
          trapNext = false;
          throw new Error("FIXTURE_KERNEL_TRAP");
        }
        if (forced) {
          ({ status: last, required, faultVa, access } = forced);
          forced = null;
          return last;
        }
        for (let i = 0; i < len; ++i) {
          const cur = va + BigInt(i);
          if (!physical.has(cur & ~MASK)) {
            last = 1; required = 1; faultVa = cur; access = 0;
            return last;
          }
        }
        const bytes = new Uint8Array(kernelMemory.buffer);
        for (let i = 0; i < len; ++i) {
          const cur = va + BigInt(i);
          bytes[stageIndex + i] = bytes[physical.get(cur & ~MASK) + Number(cur & MASK)];
        }
        return 0;
      },
    };
    const binding = { kernel, memory: kernelMemory, cpu, stage, stageCapacity: 128, pointerBits };
    const reader = createKdf1LinuxReader(binding);
    otherReader = createKdf1LinuxReader(binding);
    const resetByCaller = () => { last = 0; required = 0; };
    const assertStageCleared = () => assert.ok(
      new Uint8Array(kernelMemory.buffer, stageIndex, 128).every((v) => v === 0),
      "private metadata stage is cleared",
    );
    assert.throws(() => createKdf1LinuxReader({ ...binding, stageCapacity: 127 }), /KDF1_LINUX_STAGE_CAPACITY/);
    assert.throws(() => createKdf1LinuxReader({ ...binding, stageCapacity: 65536 }), /KDF1_LINUX_STAGE_RANGE/);
    assert.throws(() => reader.readSpan(GUEST_KDF_VA, 127), /KDF1_LINUX_LENGTH/);
    new Uint8Array(kernelMemory.buffer, stageIndex, 128).fill(0x5a);
    wBytes(LOW_DST_VA, overlapInit);
    const beforeLinux = bridge.getStats();
    assert.deepEqual(bridge.dispatchGuestVa(GUEST_KDF_VA, reader), {
      status: KDF1_GUEST_READ_FAULT,
      requestFault: { va: GUEST_KDF_SECOND, access: "read", phase: "request_read", kind: "page_fault", mmStatus: 1 },
    });
    assert.equal(bridge.getStats().dispatches, beforeLinux.dispatches);
    assert.equal(bridge.getStats().kpf1Commits, beforeLinux.kpf1Commits);
    assert.equal(sha256(rBytes(LOW_DST_VA, HLEN + 4)), sha256(overlapInit));
    assertStageCleared();
    assert.throws(() => reader.readSpan(GUEST_KDF_VA, 128), /KDF1_LINUX_RESET_REQUIRED/);
    assert.equal(copies, 1, "stale fault status cannot be attributed to a new read");

    physical.set(GUEST_KDF_SECOND, 0x4000);
    new Uint8Array(kernelMemory.buffer, 0x4000, 112).set(guestWire.subarray(16));
    resetByCaller();
    growNext = true;
    assert.deepEqual(bridge.dispatchGuestVa(GUEST_KDF_VA, reader), { status: 0, requestFault: null },
      "retry snapshots the checked noncontiguous request after memory growth");
    assert.equal(sha256(rBytes(LOW_DST_VA, HLEN + 4)), sha256(overlapExpected));
    assertStageCleared();
    const afterLinux = bridge.getStats();
    forced = { status: 5, required: 0, faultVa: GUEST_KDF_SECOND, access: 0 };
    assert.throws(() => bridge.dispatchGuestVa(GUEST_KDF_VA, reader),
      (err) => err.message === "KDF1_LINUX_READ_ERROR" && err.mmStatus === 5 &&
        err.retryable === false && err.faultVa === null,
      "unsupported context must not reuse an old fault address");
    assertStageCleared();
    resetByCaller();
    forced = { status: 2, required: 1, faultVa: GUEST_KDF_SECOND, access: 1 };
    assert.throws(() => bridge.dispatchGuestVa(GUEST_KDF_VA, reader),
      (err) => err.message === "KDF1_LINUX_READ_ERROR" && err.retryable === false &&
        err.faultVa === GUEST_KDF_SECOND && err.faultAccess === 1,
      "a non-read fault is not a retryable request read");
    assertStageCleared();
    resetByCaller();
    forced = { status: 2, required: 1, faultVa: GUEST_KDF_VA + 128n, access: 0 };
    assert.throws(() => bridge.dispatchGuestVa(GUEST_KDF_VA, reader), /KDF1_LINUX_READ_ERROR/,
      "a fault outside the request cannot be attributed to it");
    assertStageCleared();
    resetByCaller();
    trapNext = true;
    assert.throws(() => reader.readSpan(GUEST_KDF_VA, 128), /FIXTURE_KERNEL_TRAP/);
    assertStageCleared();
    const snapshot = reader.readSpan(GUEST_KDF_VA, 128);
    assert.equal(snapshot.status, 0);
    assert.deepEqual(snapshot.bytes, guestWire, "a snapshot survives stage clearing");
    assertStageCleared();
    // A UP32 host pointer does not truncate a 64-bit guest address.
    expectedGuestVa = 0x12340000bff0n;
    physical.set(expectedGuestVa & ~MASK, 0x2000);
    const highFault = reader.readSpan(expectedGuestVa, 128);
    assert.deepEqual(highFault, {
      status: 1, faultVa: expectedGuestVa + 16n, faultKind: "page_fault",
    });
    assertStageCleared();
    physical.set(expectedGuestVa + 16n, 0x4000);
    resetByCaller();
    assert.deepEqual(reader.readSpan(expectedGuestVa, 128).bytes, guestWire);
    assertStageCleared();
    // A clipped pair crossing a page must report the second page fault
    // without exposing the first 16 bytes or entering the driver.
    const chunks = [];
    const batchedKernel = { ...kernel,
      kwfex_gva_copy_from_v1(c, va, len, p) {
        assert.equal(c, cpu);
        assert.equal(p, stage);
        chunks.push([va, len]);
        const base = physical.get(va & ~MASK);
        if (base === undefined) {
          last = required = 1; faultVa = va; access = 0;
          return last;
        }
        const off = Number(va & MASK);
        assert(off + len <= 4096 && len <= 256);
        new Uint8Array(kernelMemory.buffer, stageIndex, len)
          .set(new Uint8Array(kernelMemory.buffer, base + off, len));
        return 0;
      },
    };
    const batch = createKdf1LinuxReader({ ...binding, kernel: batchedKernel, stageCapacity: 256 });
    const page2 = expectedGuestVa + 16n;
    physical.delete(page2);
    assert.deepEqual(batch.readRecords(expectedGuestVa, 2),
      { status: 1, faultVa: page2, faultKind: "page_fault" });
    assert.deepEqual(chunks.splice(0), [[expectedGuestVa, 16], [page2, 240]]);
    resetByCaller();
    physical.set(page2, 0x4000);
    const page = new Uint8Array(kernelMemory.buffer, 0x4000, 4096);
    page.set(guestWire, 112);
    const pair = batch.readRecords(expectedGuestVa, 2);
    assert.equal(pair.status, 0);
    assert.deepEqual(pair.bytes.subarray(0, 128), guestWire);
    assert.deepEqual(pair.bytes.subarray(128), guestWire);
    chunks.length = 0;
    page.set(pair.bytes, 256);
    const local = batch.readRecords(page2 + 256n, 2);
    assert.deepEqual(local, pair);
    assert.deepEqual(chunks, [[page2 + 256n, 256]]);
    assert(new Uint8Array(kernelMemory.buffer, stageIndex, 256).every(v => v === 0));
    const borrowed = batch.readSingle(expectedGuestVa);
    assert.equal(borrowed.status, 0);
    assert.deepEqual(borrowed.bytes, guestWire);
    assert.equal(batch.readSingle(page2 + 256n).bytes, borrowed.bytes);
    physical.delete(page2);
    assert.deepEqual(batch.readSingle(expectedGuestVa),
      { status: 1, faultVa: page2, faultKind: "page_fault" });
    assert(borrowed.bytes.every(v => v === 0));
    assert.deepEqual(pair.bytes.subarray(0, 128), guestWire);
    assert(new Uint8Array(kernelMemory.buffer, stageIndex, 256).every(v => v === 0));
    resetByCaller();
    physical.set(page2, 0x4000);
    const prepared = bridge.preparePacked(local.bytes.subarray(0, 128));
    local.bytes.fill(0);
    assert.equal(prepared.info.dstVa, LOW_DST_VA);
    assert(Object.isFrozen(prepared.info));
    assert.equal(bridge.preparePacked(local.bytes.subarray(0, 128)), null);
    assert.equal(bridge.getStats().dispatches, afterLinux.dispatches);
    assert.equal(bridge.getStats().kpf1Commits, afterLinux.kpf1Commits);
    checks++;
  }
  const bStats = bridge.getStats();
  const bMeta = bridge.getMeta();
  assert.equal(bMeta.driverProvenance, "compiled_upstream_wine11_dibdrv_6_tus");
  assert.equal(bMeta.pixelProviderMode, "h3_mem1_bridge_arithmetic");
  assert.equal(bMeta.pixelProviderProvenance, "h3_mem1_bridge_arithmetic");
  assert.equal(bStats.pixelProviderMode, "h3_mem1_bridge_arithmetic");
  assert.equal(bStats.pixelProviderProvenance, "h3_mem1_bridge_arithmetic");
  assert.equal(bStats.dispatches, 22);
  assert.equal(bStats.stagingBytes, 0);
  assert.equal(bStats.trapHits, 0);
  assert.equal(bStats.mem0PointerEscapes, 0);
  assert.equal(bStats.rejectedKpf1Requests, 0);
  assert.ok(bStats.cowRestarts >= 1 && bStats.codeFlagAborts >= 1, `expected cow/code aborts, got ${JSON.stringify(bStats)}`);
  bridge.destroy();

  /* Corrupt the private KDF1 wire after the host snapshots it, but before the
   * real driver runs. Its emitted KPF1 must never reach the provider when
   * dst, src, or the operation disagree with the active dispatch. */
  const NativeInstance = WebAssembly.Instance;
  let mutateWire = null, probeBridge, probeCalls = 0, throwFromProvider = false, growFromProvider = false;
  const probeReq = {
    op: "ALPHABLEND", dstVa: DST_VA, srcVa: SRC_VA, w: HW, h: HH, stride: HST,
    l: 4, t: 4, r: 48, b: 48, rop: 0x00cc0020, constAlpha: 191, alphaFmt: 1,
  };
  try {
    // Scope the constructor wrapper to bridge creation; execution uses the
    // real Wasm instance and its real driver entrypoint.
    WebAssembly.Instance = function (...args) {
      const instance = new NativeInstance(...args);
      const e = instance.exports;
      return { exports: { ...e, kwfex_drv_dispatch_kdf1_lmm: (ptr) => {
        if (mutateWire) mutateWire(new DataView(e.memory.buffer, Number(ptr), 128));
        return e.kwfex_drv_dispatch_kdf1_lmm(ptr);
      } } };
    };
    probeBridge = createKdf1DriverBridge({
      driverWasmBytes: wasmBytes,
      kpf1Dispatcher: { dispatch: () => {
        probeCalls++;
        assert.throws(() => probeBridge.dispatch(probeReq), /KDF1_BRIDGE_BUSY/);
        assert.throws(() => probeBridge.dispatchPacked(new Uint8Array(128)), /KDF1_BRIDGE_BUSY/);
        if (throwFromProvider) throw new Error("PROBE_COMMIT_FAILURE");
        if (growFromProvider) probeBridge.getExports().memory.grow(1n);
        return 0;
      } },
    });
  } finally {
    WebAssembly.Instance = NativeInstance;
  }
  for (const off of [16, 24]) {
    mutateWire = (dv) => dv.setBigUint64(off, dv.getBigUint64(off, true) + 4n, true);
    assert.equal(probeBridge.dispatch(probeReq), 2, `reject changed KDF1 pointer at ${off}`);
  }
  mutateWire = (dv) => dv.setUint32(8, 4, true); // Emit COPY_RECT for an ALPHABLEND binding.
  assert.equal(probeBridge.dispatch(probeReq), 2, "reject mismatched KPF1 operation");
  assert.equal(probeCalls, 0);
  mutateWire = null;
  assert.equal(probeBridge.dispatch(probeReq), 0);
  throwFromProvider = true;
  assert.throws(() => probeBridge.dispatch(probeReq), /PROBE_COMMIT_FAILURE/);
  throwFromProvider = false;
  const probeEx = probeBridge.getExports();
  assert.equal(probeEx.kwfex_drv_dispatch_kdf1_lmm(probeEx.kwfex_drv_kdf1_req_ptr()), 2,
    "raw driver calls have no active binding, including after a provider exception");
  assert.equal(probeBridge.dispatch(probeReq), 0, "dispatch recovers after provider exception");
  assert.equal(probeCalls, 3);
  assert.equal(probeBridge.getStats().rejectedKpf1Requests, 4);
  const probeWire = packedKdf1(2, DST_VA, SRC_VA, HW, HH, HST, 4, 4, 48, 48, 0x00cc0020, 0, 0, 191, 1);
  const dispatchCount = probeBridge.getStats().dispatches;
  for (const off of [0, 4, 8, 12, 74, 127]) {
    const bad = new Uint8Array(probeWire);
    bad[off] ^= 0x80;
    assert.equal(probeBridge.dispatchPacked(bad), 2, `reject invalid KDF1 byte ${off}`);
  }
  assert.throws(() => probeBridge.dispatchPacked(probeWire.subarray(0, 127)), /KDF1_PACKED_LENGTH/);
  assert.throws(() => probeBridge.dispatchPacked(new Uint16Array(64)), /KDF1_PACKED_UINT8ARRAY_REQUIRED/);
  assert.equal(probeBridge.dispatch({ ...probeReq, flags: 1 }), 2, "object and wire reject reserved flags");
  assert.equal(probeBridge.getStats().dispatches, dispatchCount, "invalid packets never enter the driver");
  assert.equal(probeCalls, 3, "invalid packets never reach the provider");

  const beforeGrow = probeEx.memory.buffer;
  const growReq = { ...probeReq, get w() { probeEx.memory.grow(1n); return HW; } };
  assert.equal(probeBridge.dispatch(growReq), 0, "object getter may grow Wasm memory");
  assert.notEqual(probeEx.memory.buffer, beforeGrow);
  const aliasedWire = new Uint8Array(probeEx.memory.buffer, Number(probeEx.kwfex_drv_kdf1_req_ptr()), 128);
  const beforeCallbackGrow = probeEx.memory.buffer;
  growFromProvider = true;
  assert.equal(probeBridge.dispatchPacked(aliasedWire), 0, "packed input may alias driver memory");
  growFromProvider = false;
  assert.notEqual(probeEx.memory.buffer, beforeCallbackGrow);
  assert.equal(probeBridge.dispatchPacked(probeWire), 0, "packed dispatch after memory growth");
  assert.equal(probeCalls, 6);
  probeBridge.destroy();
  checks += 12;

  /* Pluggable provider provenance pass-through + kpf1WasmBytes resident instantiation self-test */
  assert.throws(
    () => createKdf1DriverBridge({
      driverWasmBytes: wasmBytes,
      pixelProviderMode: "c1_llvm_auto_fastmem",
      kpf1Commit: () => 0,
    }),
    /requires explicit pixelProviderProvenance/,
    "c1_llvm_auto_fastmem must reject missing explicit provenance"
  );
  const sentinelProv = "mock_c1_provider_selftest:source->obj->wasm:sha256=selftest";
  let mockDispCalls = 0;
  const plugBridge = createKdf1DriverBridge({
    driverWasmBytes: wasmBytes,
    kpf1Dispatcher: {
      mode: "c1_llvm_auto_fastmem",
      provenance: sentinelProv,
      dispatch: (_rq, _rcs, _n) => { mockDispCalls++; return 0; },
    },
  });
  assert.equal(plugBridge.dispatch({ op: "PATBLT", dstVa: DST_VA, w: HW, h: HH, stride: HST, l: 0, t: 0, r: 8, b: 8, rop: 0x00f00021, brushColorref: 0x00112233 }), 0);
  assert.ok(mockDispCalls >= 1);
  assert.equal(plugBridge.getMeta().driverProvenance, "compiled_upstream_wine11_dibdrv_6_tus");
  assert.equal(plugBridge.getMeta().pixelProviderMode, "c1_llvm_auto_fastmem");
  assert.equal(plugBridge.getMeta().pixelProviderProvenance, sentinelProv);
  assert.equal(plugBridge.getStats().pixelProviderProvenance, sentinelProv);
  assert.equal(plugBridge.getStats().stagingBytes, 0);
  assert.equal(plugBridge.getStats().trapHits, 0);
  assert.equal(plugBridge.getStats().mem0PointerEscapes, 0);
  plugBridge.destroy();

  /* Verify `kpf1WasmBytes` pluggable Wasm resident instantiation path */
  const wasmPlugBridge = createKdf1DriverBridge({
    driverWasmBytes: wasmBytes,
    kpf1WasmBytes: readFileSync(zcUp64Path),
    kpf1Imports: {
      kwfex_guestva_backing: { mem },
      kwfex_guestva: {
        tlb_r_base: () => tlbR, tlb_w_base: () => tlbW, tlb_valid: () => 1,
        load_u8: () => 0, load_u16: () => 0, load_u32: () => 0, load_u64: () => 0n,
        store_u8: () => { storeCalls++; return 1; }, store_u16: () => { storeCalls++; return 1; },
        store_u32: () => { storeCalls++; return 1; }, store_u64: () => { storeCalls++; return 1; },
        last_status: () => 0,
        check_write: checkWrite,
      },
    },
    writeMem1: (va, bytes) => wBytes(va, bytes),
    reqScratchVa: REQ_VA,
    rectsScratchVa: RECTS_VA,
    pixelProviderMode: "h3_mem1_bridge_arithmetic",
    pixelProviderProvenance: "h3_mem1_bridge_arithmetic:dibdrv_zc.o",
  });
  wBytes(DST_VA, zeroBuf);
  assert.equal(wasmPlugBridge.dispatch({ op: "PATBLT", dstVa: DST_VA, w: HW, h: HH, stride: HST, l: 0, t: 0, r: 8, b: 8, rop: 0x00f00021, brushColorref: 0x00563412 }), 0);
  assert.equal(rBytes(DST_VA, 4).readUInt32LE(0), 0x00123456);
  assert.equal(wasmPlugBridge.getMeta().pixelProviderProvenance, "h3_mem1_bridge_arithmetic:dibdrv_zc.o");
  wasmPlugBridge.destroy();
  checks += 5;

  /* END-TO-END 100% COMPILED UPSTREAM WINE C COMPOSITION (#8136):
   * compiled upstream Wine 11.0 dib_driver (6/6 TUs) -> KPF1 192B -> C1 LLVM auto-FastMem
   * wine-m1-vtable-auto-simd-up64-wp.wasm (i16x8, pixel_math_changes=0) -> fragmented mem1 PFNs! */
  let c1E2e = null;
  if (c1WasmPath && c1ProvPath) {
    /* Low GuestVAs share TLB slots with DST_VA. Start with cold write
     * entries and require the write-probe ABI to refill them via checkWrite. */
    const tlbView = new DataView(mem.buffer);
    for (let page = DST_VA & ~MASK; page <= ((DST_VA + BigInt(HLEN) - 1n) & ~MASK); page += PAGE) {
      assert.ok(pages.has(page), `missing TLB mapping for 0x${page.toString(16)}`);
      const slot = Number((page >> 12n) & DTLB_M);
      tlbView.setBigUint64(Number(tlbW) + slot * 16, INV, true);
    }
    const c1Bytes = readFileSync(c1WasmPath);
    const c1WasmSha = sha256(c1Bytes);
    const c1ProvRaw = JSON.parse(readFileSync(c1ProvPath, "utf8"));
    assert.equal(c1ProvRaw.schema, "kwfex.c1.wine-m1-vtable-live.v1");
    assert.deepEqual(c1ProvRaw.addedImport, { module: "kwfex_guestva", name: "check_write", kind: "function" });
    assert.equal(c1ProvRaw.options.emitWriteProbeImport, true);
    assert.equal(c1ProvRaw.modules.up64.file, "wine-m1-vtable-auto-simd-up64-wp.wasm");
    assert.equal(c1ProvRaw.modules.up64.sha256, c1WasmSha);
    assert.equal(c1ProvRaw.modules.up64.functionImports, 13);
    const c1ProvLabel = `c1_llvm_auto_fastmem:wasm=${c1WasmSha}:export=kwfex_wine_dib_prim_dispatch_v1`;
    const c1Mod = new WebAssembly.Module(c1Bytes);
    const c1FnImps = WebAssembly.Module.imports(c1Mod).filter((i) => i.kind === "function");
    const c1Names = ["tlb_r_base", "tlb_w_base", "tlb_valid", "last_status", "check_write",
      "load_u8", "load_u16", "load_u32", "load_u64", "store_u8", "store_u16", "store_u32", "store_u64"];
    assert.deepEqual(c1FnImps.map((i) => `${i.module}.${i.name}`).sort(),
      c1Names.map((name) => `kwfex_guestva.${name}`).sort(), "C1 write-probe function imports");
    let c1Status = 0, c1LoadCalls = 0, c1StoreCalls = 0, c1WriteProbes = 0;
    const readMem1Num = (va, n) => {
      const a = BigInt.asUintN(64, BigInt(va));
      const p = pages.get(a & ~MASK);
      if (!p) { c1Status = 1; return 0n; }
      fillTlb(a & ~MASK, false); c1Status = 0;
      const u8 = new Uint8Array(mem.buffer);
      let out = 0n;
      for (let i = 0; i < n; i++) {
        const cur = a + BigInt(i);
        const cp = pages.get(cur & ~MASK);
        if (!cp) { c1Status = 1; return 0n; }
        out |= BigInt(u8[Number(cp.off + (cur & MASK))]) << BigInt(i * 8);
      }
      return out;
    };
    const writeMem1Num = (va, n, val) => {
      const a = BigInt.asUintN(64, BigInt(va));
      const p = pages.get(a & ~MASK);
      if (!p) { c1Status = 1; return 1; }
      if (p.cowRo) { c1Status = 5; return 5; }
      if (p.codeMarked) { c1Status = 6; return 6; }
      const u8 = new Uint8Array(mem.buffer), v = BigInt.asUintN(64, BigInt(val));
      for (let i = 0; i < n; i++) {
        const cur = a + BigInt(i);
        const cp = pages.get(cur & ~MASK);
        if (!cp) { c1Status = 1; return 1; }
        if (cp.cowRo) { c1Status = 5; return 5; }
        if (cp.codeMarked) { c1Status = 6; return 6; }
        u8[Number(cp.off + (cur & MASK))] = Number((v >> BigInt(i * 8)) & 0xffn);
      }
      fillTlb(a & ~MASK, true); c1Status = 0; return 0;
    };
    const c1Ex = new WebAssembly.Instance(c1Mod, {
      kwfex_guestva_backing: { mem },
      kwfex_guestva: {
        tlb_r_base: () => tlbR,
        tlb_w_base: () => tlbW,
        tlb_valid: () => 1,
        last_status: () => c1Status,
        check_write: (va) => { c1WriteProbes++; return checkWrite(va); },
        load_u8:  (va) => { c1LoadCalls++; return Number(readMem1Num(va, 1)); },
        load_u16: (va) => { c1LoadCalls++; return Number(readMem1Num(va, 2)); },
        load_u32: (va) => { c1LoadCalls++; return Number(readMem1Num(va, 4)); },
        load_u64: (va) => { c1LoadCalls++; return readMem1Num(va, 8); },
        store_u8:  (va, v) => { c1StoreCalls++; return writeMem1Num(va, 1, v); },
        store_u16: (va, v) => { c1StoreCalls++; return writeMem1Num(va, 2, v); },
        store_u32: (va, v) => { c1StoreCalls++; return writeMem1Num(va, 4, v); },
        store_u64: (va, v) => { c1StoreCalls++; return writeMem1Num(va, 8, v); },
      },
    }).exports;
    assert.equal(typeof c1Ex.kwfex_wine_dib_prim_dispatch_v1, "function", "C1 missing kwfex_wine_dib_prim_dispatch_v1");
    const c1ReqPtr = 4096n, c1StatusPtr = 4304n;
    const c1DispatchKpf1 = (rqBytes, rcsBytes, n) => {
      const rq = Buffer.from(rqBytes);
      if (n > 0) {
        wBytes(RECTS_VA, rcsBytes);
        rq.writeBigUInt64LE(RECTS_VA, 32);
      }
      rq.copy(Buffer.from(c1Ex.memory.buffer), Number(c1ReqPtr));
      new DataView(c1Ex.memory.buffer).setInt32(Number(c1StatusPtr), 0x7fffffff, true);
      const ret = c1Ex.kwfex_wine_dib_prim_dispatch_v1(c1ReqPtr, c1StatusPtr) | 0;
      const st = new DataView(c1Ex.memory.buffer).getInt32(Number(c1StatusPtr), true);
      return ret === 0 ? 0 : (st !== 0 ? st : ret);
    };
    const c1Bridge = createKdf1DriverBridge({
      driverWasmBytes: wasmBytes,
      kpf1Dispatcher: {
        mode: "c1_llvm_auto_fastmem",
        provenance: c1ProvLabel,
        dispatch: c1DispatchKpf1,
      },
    });
    const c1DstPtr0 = c1Bridge.getMeta().mem0DstPtr;
    const c1OpsOk = [];
    for (const [opName, op, l, t, r, b, rop, penCr, brCr, ca, af] of [
      ["PATBLT",     1,  4,  4, 60, 52, 0x00f00021, 0,          0x00563412, 0,   0],
      ["ALPHABLEND", 2,  8,  8, 56, 48, 0,          0,          0,          191, 1],
      ["STRETCHBLT", 3, 12,  8, 52, 44, 0x00cc0020, 0,          0,          0,   0],
      ["BITBLT",     4,  4, 12, 48, 56, 0x00cc0020, 0,          0,          0,   0],
      ["RECTANGLE",  5,  6,  6, 54, 46, 0,          0x00332211, 0x00ccbbaa, 0,   0],
      ["LINETO",     6,  4,  4, 58, 58, 0,          0x001122ee, 0,          0,   0],
    ]) {
      zeroBuf.copy(Buffer.from(c1Bridge.getExports().memory.buffer), c1DstPtr0);
      wBytes(DST_VA, kdfInit); wBytes(SRC_VA, kdfSrc);
      const rc = c1Bridge.dispatch({ op: opName, dstVa: DST_VA, srcVa: SRC_VA, w: HW, h: HH, stride: HST, l, t, r, b, rop, penColorref: penCr, brushColorref: brCr, constAlpha: ca, alphaFmt: af });
      assert.equal(rc, 0, `C1 E2E KDF1 ${opName} failed rc=${rc}`);
      if (op === 1) assert.ok(c1WriteProbes > 0, "C1 cold write entries must use check_write");
      const gotC1 = rBytes(DST_VA, HLEN);
      assert.equal(sha256(Buffer.from(c1Bridge.getExports().memory.buffer, c1DstPtr0, HLEN)), sha256(zeroBuf), `C1 E2E ${opName} mem0 dst untouched`);
      /* Bit-exact SHA-256 parity vs standalone mem0 compiled upstream Wine dib_driver */
      kdfInit.copy(memView(), dstPtr); kdfSrc.copy(memView(), srcPtr);
      let refRc = 0;
      if (op === 1) refRc = ex.kwfex_drv_patblt(HW, HH, HST, l, t, r, b, rop, brCr);
      else if (op === 2) refRc = ex.kwfex_drv_alpha_blend(HW, HH, HST, l, t, r, b, ca, af);
      else if (op === 3 || op === 4) refRc = ex.kwfex_drv_bitblt(HW, HH, HST, l, t, r, b, rop);
      else if (op === 5) refRc = ex.kwfex_drv_rectangle(HW, HH, HST, l, t, r, b, penCr, brCr);
      else if (op === 6) refRc = ex.kwfex_drv_line_to(HW, HH, HST, l, t, r, b, penCr);
      assert.equal(refRc, 0);
      assert.equal(sha256(gotC1), sha256(memView().subarray(dstPtr, dstPtr + HLEN)), `C1 E2E ${opName} SHA-256 parity`);
      c1OpsOk.push(opName);
      checks++;
    }
    /* Multi-rect clipped 3-rect KPF1 fill through C1 verbatim Wine primitives.c */
    wBytes(DST_VA, kdfInit);
    const c1ClipReq = new Uint8Array(clipReq);
    new DataView(c1ClipReq.buffer).setUint32(92, 32, true); /* C1 guard requires dst.bit_count === 32 */
    const c1ClipRc = c1DispatchKpf1(c1ClipReq, clipRects, 3);
    assert.equal(c1ClipRc, 0, `C1 clipped 3-rect fill failed rc=${c1ClipRc}`);
    const c1ClipOut = rBytes(DST_VA, HLEN);
    assert.equal(c1ClipOut.readUInt32LE(3 * HST + 3 * 4), 0x00abcdef);
    assert.equal(c1ClipOut.readUInt32LE(6 * HST + 22 * 4), 0x00abcdef);
    assert.equal(c1ClipOut.readUInt32LE(24 * HST + 44 * 4), 0x00abcdef);
    assert.equal(c1ClipOut.readUInt32LE(0), kdfInit.readUInt32LE(0));
    checks++;
    /* Self-overlapping BitBlt (down_right & up_left) via C1 KPF1 directly! */
    const c1OvDirs = [];
    for (const [dir, dx, dy, sx, sy, bw, bh] of [
      ["down_right", 4, 4, 0, 0, 48, 32],
      ["up_left",    0, 0, 4, 4, 48, 32],
    ]) {
      wBytes(DST_VA, kdfInit);
      const ovRc = new Uint8Array(16), ovRdv = new DataView(ovRc.buffer);
      ovRdv.setInt32(0, dx, true); ovRdv.setInt32(4, dy, true);
      ovRdv.setInt32(8, dx + bw, true); ovRdv.setInt32(12, dy + bh, true);
      const ovReq = new Uint8Array(192), ovQdv = new DataView(ovReq.buffer);
      ovQdv.setUint32(0, 0x4b504631, true); ovQdv.setUint32(4, 1, true); ovQdv.setUint32(8, 2, true);
      ovQdv.setUint32(16, 1, true); ovQdv.setInt32(20, sx - dx, true); ovQdv.setInt32(24, sy - dy, true);
      ovQdv.setInt32(28, 13, true); ovQdv.setUint32(52, 2, true); /* C1_M1_FLAG_OVERLAP */
      ovQdv.setBigUint64(64, DST_VA, true); ovQdv.setInt32(80, HW, true); ovQdv.setInt32(84, HH, true);
      ovQdv.setInt32(88, HST, true); ovQdv.setUint32(92, 32, true);
      ovQdv.setBigUint64(128, DST_VA, true); ovQdv.setInt32(144, HW, true); ovQdv.setInt32(148, HH, true);
      ovQdv.setInt32(152, HST, true); ovQdv.setUint32(156, 32, true);
      assert.equal(c1DispatchKpf1(ovReq, ovRc, 1), 0, `C1 overlap BitBlt ${dir}`);
      assert.equal(sha256(rBytes(DST_VA, HLEN)), sha256(selfCopyRef(kdfInit, HST, dx, dy, sx, sy, bw, bh)), `C1 overlap BitBlt ${dir} parity`);
      c1OvDirs.push(dir);
      checks++;
    }
    /* COW_RO (-5) & code_flag (-6) zero-mutation abort on C1 verbatim Wine primitives.c */
    const c1FaultRcs = {};
    for (const [fName, mode, expectedRc] of [["cow_ro", { cowRo: true }, -5], ["code_flag", { codeMarked: true }, -6]]) {
      wBytes(DST_VA, zeroBuf); setMode(lastP, 4096, mode); c1StoreCalls = 0;
      const frc = c1Bridge.dispatch({ op: "PATBLT", dstVa: DST_VA, w: HW, h: HH, stride: HST, l: 0, t: 0, r: HW, b: HH, rop: 0x00f00021, brushColorref: 0x00112233 });
      assert.equal(frc, expectedRc, `C1 ${fName} must report the exact fault`);
      assert.equal(c1StoreCalls, 0, `C1 ${fName} storeCalls must be 0`);
      assert.equal(sha256(rBytes(DST_VA, HLEN)), sha256(zeroBuf), `C1 ${fName} zero mutation`);
      c1FaultRcs[fName] = frc;
      setMode(lastP, 4096, {});
      checks++;
    }
    const c1Stats = c1Bridge.getStats();
    assert.equal(c1Stats.driverProvenance, "compiled_upstream_wine11_dibdrv_6_tus");
    assert.equal(c1Stats.pixelProviderMode, "c1_llvm_auto_fastmem");
    assert.equal(c1Stats.pixelProviderProvenance, c1ProvLabel);
    assert.equal(c1Stats.stagingBytes, 0);
    assert.equal(c1Stats.trapHits, 0);
    assert.equal(c1Stats.mem0PointerEscapes, 0);
    c1Bridge.destroy();
    c1E2e = {
      evidenceLabel: "v8_mock_tlb_only",
      liveLinuxIntegration: false,
      driverProvenance: "compiled_upstream_wine11_dibdrv_6_tus",
      pixelProviderMode: "c1_llvm_auto_fastmem",
      pixelProviderProvenance: c1ProvLabel,
      c1WasmSha256: c1WasmSha,
      c1Imports: c1FnImps.length,
      c1ProvenanceJson: c1ProvRaw,
      opsVerified: c1OpsOk,
      clipped3RectVerified: true,
      overlapBitBltDirs: c1OvDirs,
      faultAbortRcs: c1FaultRcs,
      bridgeStats: c1Stats,
      c1LoadCalls,
      c1WriteProbes,
    };
  }

  hybridProof = { physdevInMem0: true, physdevMem0Addr: `0x${pdevAddr.toString(16)}`, zeroMem0PointerEscape: true, kpf1Bytes: 192, kdf1Bytes: 128, kdf1OpsVerified: kdfOpResults, kdf1BridgeStats: bStats, c1AutoFastmemE2e: c1E2e, overlapBitBltDirs: ["down_right", "up_left"], stretchBltScaleBehavior: "dibdrv_PutImage_returns_ERROR_TRANSFORM_NOT_SUPPORTED_per_upstream_bitblt_c_1007", clipped3RectKpf1: true, fragmentedPfn: true, stagingBuffers: 0, scene7opLmmCommits: lmmCommits, scene7opLmmShaExact: true, mem0DstZeroed: true, faultGuards: ["COW_RO=-5", "code_flag=-6"], driverLogicProvenance: "compiled_upstream_wine_11_0_dibdrv_6_tus", mem1PixelArithmeticProvenance: "h3_mem1_bridge_arithmetic" };
}

/* 6. Compact 64x64 dispatch-overhead benchmark: `dib_driver` vs `primitive_funcs` (`wasm64` LP64) */
const primsEx = new WebAssembly.Instance(new WebAssembly.Module(readFileSync(primsWasmPath)), {}).exports;
const pDst = Number(primsEx.kwfex_dib_dst_ptr()), pSrc = Number(primsEx.kwfex_dib_src_ptr());
const pRc = Number(primsEx.kwfex_dib_rects_ptr()), pReq = Number(primsEx.kwfex_dib_req_ptr());
const pMem = () => Buffer.from(primsEx.memory.buffer);
const bench = (fn, warm = 20, reps = 9, iters = 20) => {
  for (let i = 0; i < warm; i++) fn();
  const s = [];
  for (let r = 0; r < reps; r++) {
    const t0 = performance.now();
    for (let i = 0; i < iters; i++) fn();
    s.push(((performance.now() - t0) * 1000) / iters);
  }
  s.sort((a, b) => a - b);
  return Number(s[Math.floor(s.length / 2)].toFixed(2));
};
const BW = 64, BH = 64, BST = 256;
encodeRect(0, 0, BW, BH).copy(pMem(), pRc);
encodeBlendReq(BW, BH, BST, 191, 1).copy(pMem(), pReq);
const bSrc = makePattern(BST * BH, 0x777), bDst = makePattern(BST * BH, 0x888);
bSrc.copy(pMem(), pSrc); bDst.copy(pMem(), pDst);
bSrc.copy(memView(), srcPtr); bDst.copy(memView(), dstPtr);
const primUs = {
  solid_64: bench(() => primsEx.kwfex_dib_fp_solid_rects(0, 0, BW, BH, BST, 1, 0, 0x00123456)),
  copy_64:  bench(() => primsEx.kwfex_dib_fp_copy_rect(0, 0, BW, BH, BST, 0, BW, BH, BST, 0, 0, BW, BH, 0, 0, 13)),
  blend_64: bench(() => primsEx.kwfex_dib_fp_blend_rects(0, 0, 0)),
};
const drvUs = {
  patblt_64:     bench(() => ex.kwfex_drv_patblt(BW, BH, BST, 0, 0, BW, BH, 0x00f00021, 0x00563412)),
  bitblt_64:     bench(() => ex.kwfex_drv_bitblt(BW, BH, BST, 0, 0, BW, BH, 0x00cc0020)),
  alphablend_64: bench(() => ex.kwfex_drv_alpha_blend(BW, BH, BST, 0, 0, BW, BH, 191, 1)),
};
const overhead = {
  solid_vs_patblt_us: Number((drvUs.patblt_64 - primUs.solid_64).toFixed(2)),
  copy_vs_bitblt_us: Number((drvUs.bitblt_64 - primUs.copy_64).toFixed(2)),
  blend_vs_alphablend_us: Number((drvUs.alphablend_64 - primUs.blend_64).toFixed(2)),
};

const report = {
  schema: "kwfex.dibdrv-driver-wasm64.v3",
  evidenceLabel: "v8_wasm64_lp64_standalone",
  liveLinuxIntegration: false,
  abi: "LP64 (-D_WIN64, sizeof(void*)==sizeof(long)==8)",
  provenanceSplit: {
    driverAndStateLogic: "compiled_upstream_wine_11_0_dibdrv_6_tus (primitives.c, bitblt.c, dc.c, graphics.c, objects.c, dib.c in mem0)",
    standaloneMem0PixelArithmetic: "compiled_upstream_wine_11_0_primitives_c (kwfex_drv_{alpha_blend,bitblt,patblt,line_to,rectangle,composite_scene})",
    mem1PixelBridgeArithmetic: "h3_mem1_bridge_arithmetic (g_lmm_funcs_8888 -> kwfex_lmm.kpf1_commit -> dibdrv_full_prims_zc_up64.wasm; NOT compiled upstream Wine primitives.c)",
    upstreamWineAutoFastmemStatus: "pending_c1_llvm_mem1_lowering",
    perOpMem1Scene7Breakdown: [
      { op: "PatBlt", driverLogic: "upstream_wine_dibdrv", mem1PixelMath: "h3_mem1_bridge_arithmetic" },
      { op: "Rectangle_1", driverLogic: "upstream_wine_dibdrv", mem1PixelMath: "h3_mem1_bridge_arithmetic" },
      { op: "Rectangle_2", driverLogic: "upstream_wine_dibdrv", mem1PixelMath: "h3_mem1_bridge_arithmetic" },
      { op: "LineTo_1", driverLogic: "upstream_wine_dibdrv", mem1PixelMath: "h3_mem1_bridge_arithmetic" },
      { op: "LineTo_2", driverLogic: "upstream_wine_dibdrv", mem1PixelMath: "h3_mem1_bridge_arithmetic" },
      { op: "StretchBlt_1to1", driverLogic: "upstream_wine_dibdrv", mem1PixelMath: "h3_mem1_bridge_arithmetic" },
      { op: "AlphaBlend", driverLogic: "upstream_wine_dibdrv", mem1PixelMath: "h3_mem1_bridge_arithmetic" },
    ],
  },
  wineBitBltNote: "Wine 11.0 dibdrv has no dibdrv_BitBlt symbol; 1:1 BitBlt dispatches via dibdrv_StretchBlt -> dibdrv_GetImage + dibdrv_PutImage",
  wasmBytes: wasmBytes.length,
  gdiDcFuncsBytes: driverSize,
  dibdrvPhysdevBytes: physdevSize,
  checks,
  trapHits: 0,
  compositeSceneSha256: sceneSha,
  hybridMm: hybridProof,
  bench64x64Us: { primitiveFuncs: primUs, dibDriver: drvUs, overhead },
  importedWin32uCount: importedWin32u.length,
  importedWin32uCallbacks: importedWin32u,
};
writeFileSync(reportOut, JSON.stringify(report, null, 2) + "\n");
console.log(`H3_DIBDRV_DRIVER_WASM64=PASS checks=${checks} win32u_imports=${importedWin32u.length} gdi_dc_funcs=${driverSize} physdev=${physdevSize} wasm_bytes=${wasmBytes.length} scene_7op=PASS hybrid_kpf1=PASS c1_e2e=${hybridProof.c1AutoFastmemE2e ? "PASS" : "SKIP"} drv_logic=upstream_wine_6tu mem1_ctrl=h3_mem1_bridge_arithmetic prim64=[${primUs.solid_64},${primUs.copy_64},${primUs.blend_64}]us drv64=[${drvUs.patblt_64},${drvUs.bitblt_64},${drvUs.alphablend_64}]us`);

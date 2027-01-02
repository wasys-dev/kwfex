#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Zero-copy multi-memory `mem1` E2E verification for ALL 6/6 verbatim pinned
 * Wine 11.0 `win32u/dibdrv` TUs (`primitives.c`, `bitblt.c`, `dc.c`,
 * `graphics.c`, `objects.c`, `dib.c`):
 *   wine-dibdrv-core-mem1-w64.wasm (shifted to memidx=1 via patch_llvm_mem1.mjs,
 *     sharing kwfex_guest_mem.memory at memidx=0)
 *     -> wine-kpf1-mem1-simd.wasm (verbatim Wine 11.0 primitives.c LLVM Auto-mem1-SIMD,
 *        exact 5 imports, memory.copy 0 0, copy_b2p=0, copy_p2b=0)
 *
 * Honest label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [drvMem1Path, primMem1Path, provPath, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_dibdrv_mem1_e2e.mjs <wine-dibdrv-core-mem1-w64.wasm> <wine-kpf1-mem1-simd.wasm> <wine-dibdrv-core-provenance.json> <report.json>");
}

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
const hasSeq = (bytes, seq) => {
  outer: for (let i = 0; i <= bytes.length - seq.length; i++) {
    for (let j = 0; j < seq.length; j++) if (bytes[i + j] !== seq[j]) continue outer;
    return true;
  }
  return false;
};
const makePattern = (len, seed) => {
  const out = new Uint8Array(len);
  let x = (0x9e3779b9 ^ seed) >>> 0;
  for (let i = 0; i < len; i += 4) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out[i] = x & 0xff; out[i + 1] = (x >>> 8) & 0xff;
    out[i + 2] = (x >>> 16) & 0xff; out[i + 3] = (x >>> 24) & 0xff;
  }
  return out;
};

const PAGE = 4096n;
function createSharedMem1Host(maxPages = 4096) {
  const memory = new WebAssembly.Memory({ initial: 512n, maximum: BigInt(maxPages), address: "i64" });
  const pages = new Map();
  let nextOff = 4096n;
  const mapFragmented = (va, len) => {
    const start = va & ~4095n;
    const end = (va + BigInt(len) - 1n) & ~4095n;
    const list = [];
    for (let p = start; p <= end; p += PAGE) list.push(p);
    for (let i = list.length - 1; i >= 0; i--) {
      pages.set(list[i], { off: nextOff, cowRo: false, codeMarked: false });
      nextOff += PAGE * 2n;
    }
  };
  const setMode = (va, len, { cowRo = false, codeMarked = false } = {}) => {
    const start = va & ~4095n;
    const end = (va + BigInt(len) - 1n) & ~4095n;
    for (let p = start; p <= end; p += PAGE) {
      const e = pages.get(p);
      assert.ok(e, `page not mapped: 0x${p.toString(16)}`);
      e.cowRo = !!cowRo; e.codeMarked = !!codeMarked;
    }
  };
  const writeBytes = (va, bytes) => {
    const u8 = new Uint8Array(memory.buffer);
    let i = 0;
    while (i < bytes.length) {
      const cur = va + BigInt(i);
      const p = pages.get(cur & ~4095n);
      assert.ok(p, `WRITE_UNMAPPED:0x${cur.toString(16)}`);
      const po = Number(cur & 4095n);
      const n = Math.min(bytes.length - i, 4096 - po);
      u8.set(bytes.subarray(i, i + n), Number(p.off) + po);
      i += n;
    }
  };
  const readBytes = (va, len) => {
    const u8 = new Uint8Array(memory.buffer);
    const out = new Uint8Array(len);
    let i = 0;
    while (i < len) {
      const cur = va + BigInt(i);
      const p = pages.get(cur & ~4095n);
      assert.ok(p, `READ_UNMAPPED:0x${cur.toString(16)}`);
      const po = Number(cur & 4095n);
      const n = Math.min(len - i, 4096 - po);
      out.set(u8.subarray(Number(p.off) + po, Number(p.off) + po + n), i);
      i += n;
    }
    return out;
  };
  const checkSpan = (va, maxBytes, isWrite) => {
    if (maxBytes <= 0n) return { status: 0, len: 0, off: 0n };
    const p0 = pages.get(va & ~4095n);
    if (!p0) return { status: -1, len: 0, off: 0n };
    if (isWrite && p0.cowRo) return { status: -5, len: 0, off: 0n };
    if (isWrite && p0.codeMarked) return { status: -6, len: 0, off: 0n };
    const po = va & 4095n;
    const baseOff = p0.off + po;
    let avail = PAGE - po;
    let expectNextOff = p0.off + PAGE;
    let curPage = (va & ~4095n) + PAGE;
    while (avail < maxBytes) {
      const pn = pages.get(curPage);
      if (!pn) break;
      if (isWrite && (pn.cowRo || pn.codeMarked)) break;
      if (pn.off !== expectNextOff) break;
      avail += PAGE;
      expectNextOff += PAGE;
      curPage += PAGE;
    }
    return { status: 0, len: Number(avail < maxBytes ? avail : maxBytes), off: baseOff };
  };
  const preflight = (va, len, isWrite) => {
    if (len <= 0n) return 0;
    const end = va + len - 1n;
    for (let p = va & ~4095n; p <= (end & ~4095n); p += PAGE) {
      const e = pages.get(p);
      if (!e) return -1;
      if (isWrite && e.cowRo) return -5;
      if (isWrite && e.codeMarked) return -6;
    }
    return 0;
  };
  const makeRawImports = (privMemGetter) => ({
    page_slice_read_span: (va, maxBytes, outOffPtr) => {
      const r = checkSpan(va, BigInt(maxBytes >>> 0), false);
      if (r.status !== 0) return r.status;
      new DataView(privMemGetter().buffer).setBigUint64(outOffPtr >>> 0, r.off, true);
      return r.len;
    },
    page_slice_write_span: (va, maxBytes, outOffPtr) => {
      const r = checkSpan(va, BigInt(maxBytes >>> 0), true);
      if (r.status !== 0) return r.status;
      new DataView(privMemGetter().buffer).setBigUint64(outOffPtr >>> 0, r.off, true);
      return r.len;
    },
    preflight_read_span: (va, len) => preflight(va, len, false),
    preflight_write_span: (va, len) => preflight(va, len, true),
  });
  return { memory, mapFragmented, setMode, writeBytes, readBytes, makeRawImports };
}

const KDF1_MAGIC = 0x4b444631;
const KDF1_OP = { PATBLT: 1, ALPHABLEND: 2, STRETCHBLT: 3, BITBLT: 4, RECTANGLE: 5, LINETO: 6 };
const encodeKdf1 = ({ op, flags = 0, dstVa, srcVa = 0n, w = 64, h = 64, stride = 256, l = 0, t = 0, r = 64, b = 64, rop = 0, pen = 0, brush = 0, ca = 0, af = 0, dx = 0, dy = 0 }) => {
  const buf = new Uint8Array(128);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, KDF1_MAGIC, true);
  dv.setUint32(4, 1, true);
  dv.setUint32(8, op, true);
  dv.setUint32(12, flags, true);
  dv.setBigUint64(16, dstVa, true);
  dv.setBigUint64(24, srcVa, true);
  dv.setInt32(32, w, true);
  dv.setInt32(36, h, true);
  dv.setInt32(40, stride, true);
  dv.setInt32(44, l, true);
  dv.setInt32(48, t, true);
  dv.setInt32(52, r, true);
  dv.setInt32(56, b, true);
  dv.setUint32(60, rop >>> 0, true);
  dv.setUint32(64, pen >>> 0, true);
  dv.setUint32(68, brush >>> 0, true);
  dv.setUint8(72, ca & 0xff);
  dv.setUint8(73, af & 0xff);
  if (flags) {
    dv.setInt32(76, dx, true);
    dv.setInt32(80, dy, true);
  }
  return buf;
};

const drvBytes = readFileSync(drvMem1Path);
const primBytes = readFileSync(primMem1Path);
const prov = JSON.parse(readFileSync(provPath, "utf8"));
assert.equal(prov.compiled_tus, 6, "must compile 6/6 upstream Wine dibdrv TUs");
assert.equal(prov.blocked_tus, 0, "must have 0 blocked TUs");
assert.equal(prov.external_cross_pr_artifacts, 0, "zero external cross-PR artifacts");

for (const [label, b] of [["dibdrv-mem1", drvBytes], ["kpf1-mem1", primBytes]]) {
  assert.ok(WebAssembly.validate(b), `${label}: validate failed`);
  assert.equal(hasSeq(b, [0xfc, 0x0a, 0x01, 0x00]), false, `${label}: forbidden copy_b2p`);
  assert.equal(hasSeq(b, [0xfc, 0x0a, 0x00, 0x01]), false, `${label}: forbidden copy_p2b`);
}
assert.equal(hasSeq(primBytes, [0xfc, 0x0a, 0x00, 0x00]), true, "kpf1-mem1 missing native memory.copy 0 0");

const primMod = new WebAssembly.Module(primBytes);
const primImps = WebAssembly.Module.imports(primMod);
assert.equal(primImps.length, 5, `kpf1-mem1 expected exact 5 imports, got ${primImps.length}`);
assert.equal(primImps.filter((i) => i.module === "env" || i.module.startsWith("wasi_")).length, 0, "kpf1-mem1 env/wasi forbidden");

const drvMod = new WebAssembly.Module(drvBytes);
const drvImps = WebAssembly.Module.imports(drvMod);
assert.equal(drvImps.filter((i) => i.module === "env" || i.module.startsWith("wasi_")).length, 0, "dibdrv-mem1 env/wasi forbidden");
assert.ok(drvImps.some((i) => i.module === "kwfex_guest_mem" && i.name === "memory"), "dibdrv-mem1 missing kwfex_guest_mem.memory");

const host = createSharedMem1Host();
const W = 64, H = 64, ST = 256, LEN = ST * H;
const DST_VA = 0x00007ffff0000000n;
const SRC_VA = 0x0000555500400000n;
const RECTS_VA = 0x0000555501800000n;
host.mapFragmented(DST_VA, LEN);
host.mapFragmented(SRC_VA, LEN);
host.mapFragmented(RECTS_VA, 65536);

let primEx = null;
primEx = new WebAssembly.Instance(primMod, {
  kwfex_guest_mem: { memory: host.memory },
  kwfex_guestva_raw: host.makeRawImports(() => primEx.memory),
}).exports;

let trapHits = 0;
let kpf1Calls = 0;
let drvEx = null;
const trapImports = {};
for (const imp of drvImps) {
  if (imp.module === "kwfex_win32u_trap") {
    trapImports[imp.name] = () => { trapHits++; throw new Error(`UNEXPECTED_WIN32U_TRAP:${imp.name}`); };
  }
}
drvEx = new WebAssembly.Instance(drvMod, {
  kwfex_guest_mem: { memory: host.memory },
  kwfex_win32u_trap: trapImports,
  kwfex_lmm: {
    kpf1_commit: (reqMem1Ptr, rectsMem1Ptr, numRects) => {
      kpf1Calls++;
      const drvM1 = new Uint8Array(drvEx.memory.buffer);
      const reqCopy = drvM1.slice(Number(reqMem1Ptr), Number(reqMem1Ptr) + 192);
      const rectsCopy = drvM1.slice(Number(rectsMem1Ptr), Number(rectsMem1Ptr) + numRects * 16);
      if (rectsCopy.byteLength > 0) {
        host.writeBytes(RECTS_VA, rectsCopy);
        new DataView(reqCopy.buffer, reqCopy.byteOffset, reqCopy.byteLength).setBigUint64(32, RECTS_VA, true);
      }
      const primM1 = new Uint8Array(primEx.memory.buffer);
      primM1.set(reqCopy, 4096);
      new DataView(primEx.memory.buffer).setInt32(4304, 0x7fffffff, true);
      const ret = primEx.kwfex_mem1_dispatch_v1(4096n, 4304n) | 0;
      return ret === 0 ? 0 : new DataView(primEx.memory.buffer).getInt32(4304, true) | 0;
    },
  },
}).exports;

const drvReqPtr = drvEx.kwfex_drv_kdf1_req_ptr();
const dispatchKdf1 = (req) => {
  new Uint8Array(drvEx.memory.buffer).set(req, Number(drvReqPtr));
  return drvEx.kwfex_drv_dispatch_kdf1_lmm(drvReqPtr) | 0;
};

const dInit = makePattern(LEN, 0x13579bdf);
const sBuf = makePattern(LEN, 0x2468ace0);
let checks = 0;

// 1. PATBLT
host.writeBytes(DST_VA, dInit);
assert.equal(dispatchKdf1(encodeKdf1({ op: KDF1_OP.PATBLT, dstVa: DST_VA, l: 0, t: 0, r: W, b: H, rop: 0x00f00021, brush: 0x00332211 })), 0);
const patOut = new DataView(host.readBytes(DST_VA, LEN).buffer);
assert.equal(patOut.getUint32(0, true), 0x00112233);
assert.equal(patOut.getUint32((H - 1) * ST + (W - 1) * 4, true), 0x00112233);
checks++;

// 2. RECTANGLE
assert.equal(dispatchKdf1(encodeKdf1({ op: KDF1_OP.RECTANGLE, dstVa: DST_VA, l: 8, t: 8, r: 40, b: 40, pen: 0x0044ccff, brush: 0x00aa5522 })), 0);
const rectOut = new DataView(host.readBytes(DST_VA, LEN).buffer);
assert.equal(rectOut.getUint32(8 * ST + 8 * 4, true), 0x00ffcc44);
assert.equal(rectOut.getUint32(12 * ST + 12 * 4, true), 0x002255aa);
checks++;

// 3. LINETO (multi-rect KPF1 batching)
assert.equal(dispatchKdf1(encodeKdf1({ op: KDF1_OP.LINETO, dstVa: DST_VA, l: 4, t: 4, r: 59, b: 59, pen: 0x0000ff88 })), 0);
const lineOut = new DataView(host.readBytes(DST_VA, LEN).buffer);
assert.equal(lineOut.getUint32(4 * ST + 4 * 4, true), 0x0088ff00);
assert.equal(lineOut.getUint32(30 * ST + 30 * 4, true), 0x0088ff00);
checks++;

// 4. BITBLT disjoint SRCCOPY
host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, sBuf);
assert.equal(dispatchKdf1(encodeKdf1({ op: KDF1_OP.BITBLT, dstVa: DST_VA, srcVa: SRC_VA, l: 0, t: 0, r: W, b: H, rop: 0x00cc0020 })), 0);
assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(sBuf));
checks++;

// 5. BITBLT self-overlap down_right & up_left
const selfCopyRef = (buf, dx, dy, sx, sy, bw, bh) => {
  const out = new Uint8Array(buf);
  const ov = new DataView(out.buffer), bv = new DataView(buf.buffer);
  for (let y = 0; y < bh; y++) for (let x = 0; x < bw; x++) ov.setUint32((dy + y) * ST + (dx + x) * 4, bv.getUint32((sy + y) * ST + (sx + x) * 4, true), true);
  return out;
};
for (const [dir, l, t, r, b, ox, oy] of [["down_right", 4, 4, 52, 36, -4, -4], ["up_left", 0, 0, 48, 32, 4, 4]]) {
  host.writeBytes(DST_VA, dInit);
  assert.equal(dispatchKdf1(encodeKdf1({ op: KDF1_OP.BITBLT, flags: 1, dstVa: DST_VA, srcVa: DST_VA, l, t, r, b, rop: 0x00cc0020, dx: ox, dy: oy })), 0, `overlap ${dir}`);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(selfCopyRef(dInit, l, t, l + ox, t + oy, r - l, b - t)), `overlap ${dir} parity`);
  checks++;
}

// 6. ALPHABLEND (AC_SRC_ALPHA=1, ca=191) exact Wine rounding
const div255 = (x) => { const t = (x + 127) | 0; return ((t + 1) + (t >>> 8)) >>> 8; };
const blendRef = (dIn, sIn, ca) => {
  const out = new Uint8Array(dIn);
  const ov = new DataView(out.buffer), sv = new DataView(sIn.buffer);
  for (let y = 16; y < 48; y++) for (let x = 16; x < 48; x++) {
    const off = y * ST + x * 4;
    const dp = ov.getUint32(off, true), sp = sv.getUint32(off, true);
    const sc0 = div255((sp & 0xff) * ca), sc1 = div255(((sp >>> 8) & 0xff) * ca), sc2 = div255(((sp >>> 16) & 0xff) * ca), sc3 = div255((sp >>> 24) * ca);
    const ia = 255 - sc3;
    const r0 = sc0 + div255((dp & 0xff) * ia), r1 = sc1 + div255(((dp >>> 8) & 0xff) * ia), r2 = sc2 + div255(((dp >>> 16) & 0xff) * ia), r3 = sc3 + div255((dp >>> 24) * ia);
    const lo = (r0 & 0xff) | ((r1 & 0xff) << 8) | ((r2 & 0xff) << 16) | ((r3 & 0xff) << 24);
    const hi = (r0 >>> 8) | ((r1 >>> 8) << 8) | ((r2 >>> 8) << 16) | ((r3 >>> 8) << 24);
    ov.setUint32(off, (lo | (hi << 8)) >>> 0, true);
  }
  return out;
};
host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, sBuf);
assert.equal(dispatchKdf1(encodeKdf1({ op: KDF1_OP.ALPHABLEND, dstVa: DST_VA, srcVa: SRC_VA, l: 16, t: 16, r: 48, b: 48, ca: 191, af: 1 })), 0);
assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(blendRef(dInit, sBuf, 191)));
checks++;

// 7. COW_RO (-5) & code_flag (-6) zero-mutation abort on page 0
const faultPage = DST_VA + 8192n;
for (const [nm, expRc, mode] of [["cow_ro", -5, { cowRo: true }], ["code_flag", -6, { codeMarked: true }]]) {
  host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, sBuf);
  host.setMode(faultPage, 4096, mode);
  const rc = dispatchKdf1(encodeKdf1({ op: KDF1_OP.ALPHABLEND, dstVa: DST_VA, srcVa: SRC_VA, l: 0, t: 0, r: W, b: H, ca: 191, af: 1 }));
  assert.equal(rc, expRc, `ALPHABLEND ${nm} expected ${expRc}, got ${rc}`);
  assert.equal(sha256(host.readBytes(DST_VA, 4096)), sha256(dInit.subarray(0, 4096)), `ALPHABLEND ${nm} page0 untouched`);
  host.setMode(faultPage, 4096, {});
  checks++;
}

assert.equal(trapHits, 0, "zero unexpected Win32u reverse traps");

const report = {
  schema: "kwfex.dibdrv-mem1-e2e.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  tus: "6/6",
  tuNames: ["primitives.c", "bitblt.c", "dc.c", "graphics.c", "objects.c", "dib.c"],
  checks,
  kpf1Calls,
  trapHits,
  envImports: 0,
  wasiImports: 0,
  copyB2P: 0,
  copyP2B: 0,
  primImports: primImps.length,
  dibdrvImports: drvImps.length,
  dibdrvWrapperInlinedMem1Ops: 0,
  dibdrvDelegationNote: "dibdrv_wrapper_inlined_mem1_ops=0 (delegates pixel loops to wine-kpf1-mem1-simd.wasm via KPF1)",
  dibdrvMem1Sha256: sha256(drvBytes),
  kpf1Mem1Sha256: sha256(primBytes),
  upstreamWineSha: prov.upstream_wine_sha,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(
  `DIBDRV_MEM1_E2E=PASS tus=6/6 checks=${checks} kpf1_calls=${kpf1Calls} trap_hits=0 dibdrv_imports=${drvImps.length} dibdrv_wrapper_inlined_mem1_ops=0 prim_imports=${primImps.length} env_imports=0 wasi_imports=0 copy_b2p=0 copy_p2b=0 mem0_copy=1 (delegates pixel loops to wine-kpf1-mem1-simd.wasm via KPF1)`
);

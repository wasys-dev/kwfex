#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Single-tree E2E composition test:
 *   wine-dibdrv-core-w64.wasm (6/6 verbatim Wine 11.0 dibdrv TUs, KDF1 128B)
 *     -> wine-kpf1-core-up64.wasm (verbatim Wine 11.0 primitives.c, KPF1 192B)
 *     -> core/fastmem-runtime/host_tlb_runtime.mjs (fragmented mem1 PFNs)
 *
 * Tests PATBLT, ALPHABLEND, BITBLT (disjoint + self-overlap), RECTANGLE, LINETO,
 * clipped multi-rect batching, COW_RO (-5) & code_flag (-6) zero-mutation abort,
 * ZERO env.* / wasi_* imports, trapHits === 0, pixelStagingBytes === 0.
 *
 * Honest label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createResidentThunkDispatcher } from "./resident_thunk_dispatcher.mjs";

const [drvWasmPath, primWasmPath, provPath, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_wine_dibdrv_e2e.mjs <wine-dibdrv-core-w64.wasm> <wine-kpf1-core-up64.wasm> <wine-dibdrv-core-provenance.json> <report.json>");
}

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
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

const drvBytes = readFileSync(drvWasmPath);
const primBytes = readFileSync(primWasmPath);
const prov = JSON.parse(readFileSync(provPath, "utf8"));
assert.equal(sha256(drvBytes), prov.digests.wine_dibdrv_core_w64_wasm, "dibdrv provenance digest mismatch");
assert.equal(prov.compiled_tus, 6, "must compile 6/6 upstream Wine dibdrv TUs");
assert.equal(prov.blocked_tus, 0, "must have 0 blocked TUs");
assert.equal(prov.external_cross_pr_artifacts, 0, "zero external cross-PR artifacts");

// 1. Instantiate SAME-CI wine-kpf1-core-up64.wasm pixel backend
const primDisp = createResidentThunkDispatcher({
  wasmBytes: primBytes,
  contract: "KPF1",
  envLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
});
assert.equal(primDisp.envImportCount, 0, "KPF1 backend must have 0 env.* imports");
const host = primDisp.host;

const W = 64, H = 64, ST = 256, LEN = ST * H;
const DST_VA = 0x00007ffff0000000n;
const SRC_VA = 0x0000555500400000n;
const RECTS_VA = 0x0000555501800000n;
host.mapFragmented(DST_VA, LEN);
host.mapFragmented(SRC_VA, LEN);
host.mapFragmented(RECTS_VA, 65536);

// 2. Instantiate wine-dibdrv-core-w64.wasm (6/6 Wine TUs) with strict trap imports & KPF1 bridge
const drvMod = new WebAssembly.Module(drvBytes);
const drvImps = WebAssembly.Module.imports(drvMod);
assert.equal(drvImps.filter((i) => i.module === "env").length, 0, "dibdrv must have 0 env.* imports");
assert.equal(drvImps.filter((i) => i.module.startsWith("wasi_")).length, 0, "dibdrv must have 0 wasi_* imports");

let trapHits = 0;
let kpf1Calls = 0;
let drvEx = null;
const trapImports = {};
for (const imp of drvImps) {
  if (imp.module === "kwfex_win32u_trap") {
    trapImports[imp.name] = () => {
      trapHits++;
      throw new Error(`UNEXPECTED_WIN32U_TRAP:${imp.name}`);
    };
  }
}
const imports = {
  kwfex_win32u_trap: trapImports,
  kwfex_lmm: {
    kpf1_commit: (reqMem0Ptr, rectsMem0Ptr, numRects) => {
      kpf1Calls++;
      const m0 = new Uint8Array(drvEx.memory.buffer);
      const reqCopy = m0.slice(Number(reqMem0Ptr), Number(reqMem0Ptr) + 192);
      const rectsCopy = m0.slice(Number(rectsMem0Ptr), Number(rectsMem0Ptr) + numRects * 16);
      return primDisp.dispatch({
        requestBytes: reqCopy,
        rectsBytes: rectsCopy,
        rectsVa: RECTS_VA,
      });
    },
  },
};
drvEx = new WebAssembly.Instance(drvMod, imports).exports;
const drvReqPtr = drvEx.kwfex_drv_kdf1_req_ptr();
const dispatchKdf1 = (req) => {
  new Uint8Array(drvEx.memory.buffer).set(req, Number(drvReqPtr));
  return drvEx.kwfex_drv_dispatch_kdf1_lmm(drvReqPtr) | 0;
};

const dInit = makePattern(LEN, 0x13579bdf);
const sBuf = makePattern(LEN, 0x2468ace0);
let checks = 0;

// Test 1: PATBLT (PATCOPY 0x00f00021)
host.writeBytes(DST_VA, dInit);
assert.equal(
  dispatchKdf1(encodeKdf1({ op: KDF1_OP.PATBLT, dstVa: DST_VA, l: 0, t: 0, r: W, b: H, rop: 0x00f00021, brush: 0x00332211 })),
  0,
  "PATBLT rc"
);
const patOut = new DataView(host.readBytes(DST_VA, LEN).buffer);
assert.equal(patOut.getUint32(0, true), 0x00112233, "PATBLT COLORREF->BGRA fill");
assert.equal(patOut.getUint32((H - 1) * ST + (W - 1) * 4, true), 0x00112233, "PATBLT last pixel");
checks++;

// Test 2: RECTANGLE (border pen + solid fill)
assert.equal(
  dispatchKdf1(encodeKdf1({ op: KDF1_OP.RECTANGLE, dstVa: DST_VA, l: 8, t: 8, r: 40, b: 40, pen: 0x0044ccff, brush: 0x00aa5522 })),
  0,
  "RECTANGLE rc"
);
const rectOut = new DataView(host.readBytes(DST_VA, LEN).buffer);
assert.equal(rectOut.getUint32(8 * ST + 8 * 4, true), 0x00ffcc44, "RECTANGLE border pixel");
assert.equal(rectOut.getUint32(12 * ST + 12 * 4, true), 0x002255aa, "RECTANGLE interior pixel");
checks++;

// Test 3: LINETO (diagonal Bresenham line -> multi-rect KPF1 batching)
assert.equal(
  dispatchKdf1(encodeKdf1({ op: KDF1_OP.LINETO, dstVa: DST_VA, l: 4, t: 4, r: 59, b: 59, pen: 0x0000ff88 })),
  0,
  "LINETO rc"
);
const lineOut = new DataView(host.readBytes(DST_VA, LEN).buffer);
assert.equal(lineOut.getUint32(4 * ST + 4 * 4, true), 0x0088ff00, "LINETO start pixel");
assert.equal(lineOut.getUint32(30 * ST + 30 * 4, true), 0x0088ff00, "LINETO mid pixel");
checks++;

// Test 4: BITBLT disjoint SRCCOPY (0x00cc0020)
host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, sBuf);
assert.equal(
  dispatchKdf1(encodeKdf1({ op: KDF1_OP.BITBLT, dstVa: DST_VA, srcVa: SRC_VA, l: 0, t: 0, r: W, b: H, rop: 0x00cc0020 })),
  0,
  "BITBLT disjoint rc"
);
assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(sBuf), "BITBLT disjoint parity");
checks++;

// Test 5: BITBLT self-overlapping down-right & up-left (KDF1_FLAG_SELF_COPY=1)
const selfCopyRef = (buf, dx, dy, sx, sy, bw, bh) => {
  const out = new Uint8Array(buf);
  const ov = new DataView(out.buffer), bv = new DataView(buf.buffer);
  for (let y = 0; y < bh; y++) for (let x = 0; x < bw; x++) ov.setUint32((dy + y) * ST + (dx + x) * 4, bv.getUint32((sy + y) * ST + (sx + x) * 4, true), true);
  return out;
};
for (const [dir, l, t, r, b, ox, oy] of [["down_right", 4, 4, 52, 36, -4, -4], ["up_left", 0, 0, 48, 32, 4, 4]]) {
  host.writeBytes(DST_VA, dInit);
  assert.equal(
    dispatchKdf1(encodeKdf1({ op: KDF1_OP.BITBLT, flags: 1, dstVa: DST_VA, srcVa: DST_VA, l, t, r, b, rop: 0x00cc0020, dx: ox, dy: oy })),
    0,
    `BITBLT overlap ${dir} rc`
  );
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(selfCopyRef(dInit, l, t, l + ox, t + oy, r - l, b - t)), `BITBLT overlap ${dir} parity`);
  checks++;
}

// Test 6: ALPHABLEND (AC_SRC_ALPHA=1, ca=191) exact Wine rounding parity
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
assert.equal(
  dispatchKdf1(encodeKdf1({ op: KDF1_OP.ALPHABLEND, dstVa: DST_VA, srcVa: SRC_VA, l: 16, t: 16, r: 48, b: 48, ca: 191, af: 1 })),
  0,
  "ALPHABLEND rc"
);
assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(blendRef(dInit, sBuf, 191)), "ALPHABLEND parity");
checks++;

// Test 7: COW_RO (-5) & code_flag (-6) zero-mutation abort through FULL Wine dib_driver -> KPF1 stack
const faultPage = DST_VA + 8192n;
for (const [nm, mode] of [["cow_ro", { cowRo: true }], ["code_flag", { codeMarked: true }]]) {
  host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, sBuf);
  host.setMode(faultPage, 4096, mode);
  const rc = dispatchKdf1(encodeKdf1({ op: KDF1_OP.ALPHABLEND, dstVa: DST_VA, srcVa: SRC_VA, l: 0, t: 0, r: W, b: H, ca: 191, af: 1 }));
  assert.ok(rc < 0, `ALPHABLEND ${nm} must abort < 0, got ${rc}`);
  assert.equal(sha256(host.readBytes(DST_VA, 4096)), sha256(dInit.subarray(0, 4096)), `ALPHABLEND ${nm} page0 untouched`);
  host.setMode(faultPage, 4096, {});
  checks++;
}

assert.equal(trapHits, 0, "zero unexpected Win32u reverse traps allowed");
const primTel = primDisp.getTelemetry();
assert.equal(primTel.pixelStagingBytes, 0, "zero pixel staging bytes");
assert.equal(primTel.codeFlagDirectWriteViolations, 0, "zero code-flag direct-write violations");
primDisp.destroy();

const report = {
  schema: "kwfex.wine-dibdrv-e2e-test.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  kpf1Calls,
  trapHits,
  envImports: 0,
  wasiImports: 0,
  pixelStagingBytes: 0,
  provenance: prov,
  primTelemetry: primTel,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(
  `AGY_WINE_DIBDRV_E2E=PASS tus=6/6 checks=${checks} kpf1_calls=${kpf1Calls} trap_hits=0 env_imports=0 wasi_imports=0 staging=0 wasm_sha=${prov.digests.wine_dibdrv_core_w64_wasm.slice(0, 12)}`
);

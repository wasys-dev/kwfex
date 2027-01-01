#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Verifies single-tree source-to-source compiled upstream Wine 11.0
 * `wine-kpf1-core-up64.wasm` through `core/wine-thunk/resident_thunk_dispatcher.mjs`:
 *   - solid_rects (multi-rect fill across fragmented PFNs)
 *   - copy_rect   (disjoint + self-overlapping down-right / up-left)
 *   - blend_rects (multi-rect runtime alpha, exact Wine rounding & `|` carry)
 *   - COW_RO (-5) & code_flag (-6) zero-mutation abort on rect[1]
 *   - Honest non-overlapping telemetry & provenance chain verification
 *
 * Honest label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createResidentThunkDispatcher } from "./resident_thunk_dispatcher.mjs";

const [wasmPath, provPath, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_wine_kpf1_core.mjs <wine-kpf1-core-up64.wasm> <wine-kpf1-core-provenance.json> <report.json>");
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
const encodeRects = (list) => {
  const b = new Uint8Array(list.length * 16);
  const dv = new DataView(b.buffer);
  list.forEach(([l, t, r, bot], i) => {
    dv.setInt32(i * 16, l, true); dv.setInt32(i * 16 + 4, t, true);
    dv.setInt32(i * 16 + 8, r, true); dv.setInt32(i * 16 + 12, bot, true);
  });
  return b;
};
const encodeKpf1 = ({ op, numRects, dstVa, srcVa = 0n, w = 64, h = 64, stride = 256, ox = 0, oy = 0, rop2 = 0, andM = 0, xorM = 0, ca = 255, af = 0, flags = 0 }) => {
  const b = new Uint8Array(192);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 0x4b504631, true); // "KPF1"
  dv.setUint32(4, 1, true);
  dv.setUint32(8, op, true);
  dv.setUint16(12, 0, true);
  dv.setUint32(16, numRects, true);
  dv.setInt32(20, ox, true);
  dv.setInt32(24, oy, true);
  dv.setInt32(28, rop2, true);
  dv.setUint32(40, andM >>> 0, true);
  dv.setUint32(44, xorM >>> 0, true);
  dv.setUint8(50, ca & 0xff);
  dv.setUint8(51, af & 0xff);
  dv.setUint32(52, flags >>> 0, true);
  dv.setBigUint64(64, dstVa, true);
  dv.setInt32(80, w, true); dv.setInt32(84, h, true); dv.setInt32(88, stride, true);
  dv.setUint32(92, 32, true);
  dv.setBigUint64(128, srcVa, true);
  if (srcVa !== 0n) {
    dv.setInt32(144, w, true); dv.setInt32(148, h, true); dv.setInt32(152, stride, true);
    dv.setUint32(156, 32, true);
  }
  return b;
};

// Exact Wine 11.0 rounding & `|` carry reference for blend_rects_8888
const div255 = (x) => { const t = (x + 127) | 0; return ((t + 1) + (t >>> 8)) >>> 8; };
const blendRectsRef = (dInit, sBuf, stride, rects, ca, af) => {
  const out = new Uint8Array(dInit);
  const ov = new DataView(out.buffer);
  const sv = new DataView(sBuf.buffer);
  const ica = 255 - ca;
  for (const [l, t, r, b] of rects) {
    for (let y = t; y < b; y++) {
      for (let x = l; x < r; x++) {
        const off = y * stride + x * 4;
        const dp = ov.getUint32(off, true);
        const sp = sv.getUint32(off, true);
        const d0 = dp & 0xff, d1 = (dp >>> 8) & 0xff, d2 = (dp >>> 16) & 0xff, d3 = dp >>> 24;
        const s0 = sp & 0xff, s1 = (sp >>> 8) & 0xff, s2 = (sp >>> 16) & 0xff, s3 = sp >>> 24;
        let res;
        if (af & 1) {
          const sc0 = div255(s0 * ca), sc1 = div255(s1 * ca), sc2 = div255(s2 * ca), sc3 = div255(s3 * ca);
          const ia = 255 - sc3;
          const r0 = sc0 + div255(d0 * ia), r1 = sc1 + div255(d1 * ia), r2 = sc2 + div255(d2 * ia), r3 = sc3 + div255(d3 * ia);
          const lo = (r0 & 0xff) | ((r1 & 0xff) << 8) | ((r2 & 0xff) << 16) | ((r3 & 0xff) << 24);
          const hi = (r0 >>> 8) | ((r1 >>> 8) << 8) | ((r2 >>> 8) << 16) | ((r3 >>> 8) << 24);
          res = (lo | (hi << 8)) >>> 0;
        } else {
          res = (div255(s0 * ca + d0 * ica) | (div255(s1 * ca + d1 * ica) << 8) | (div255(s2 * ca + d2 * ica) << 16) | (div255(s3 * ca + d3 * ica) << 24)) >>> 0;
        }
        ov.setUint32(off, res, true);
      }
    }
  }
  return out;
};

const wasmBytes = readFileSync(wasmPath);
const prov = JSON.parse(readFileSync(provPath, "utf8"));
assert.equal(sha256(wasmBytes), prov.digests.wine_kpf1_core_up64_wasm, "provenance digest mismatch");
assert.equal(prov.pixel_math_changes, 0, "must have zero pixel math changes");
assert.equal(prov.external_cross_pr_artifacts, 0, "must have zero external cross-PR artifacts");

const disp = createResidentThunkDispatcher({
  wasmBytes,
  contract: "KPF1",
  provenance: prov,
  envLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
});
assert.equal(disp.envImportCount, 0, "zero env.* imports invariant");

const host = disp.host;
const W = 64, H = 64, ST = 256, LEN = ST * H;
const DST_VA = 0x00007ffff0000000n;
const SRC_VA = 0x0000555500400000n;
const RECTS_VA = 0x0000555501800000n;
host.mapFragmented(DST_VA, LEN);
host.mapFragmented(SRC_VA, LEN);
host.mapFragmented(RECTS_VA, 4096);

const dInit = makePattern(LEN, 0x11223344);
const sBuf = makePattern(LEN, 0x55667788);
let checks = 0;

// 1. solid_rects (multi-rect fill across fragmented PFNs)
const solidRects = [[0, 0, 64, 16], [0, 32, 64, 48]];
host.writeBytes(DST_VA, dInit);
assert.equal(
  disp.dispatch({
    requestBytes: encodeKpf1({ op: 1, numRects: 2, dstVa: DST_VA, andM: 0, xorM: 0x00aabbcc }),
    rectsBytes: encodeRects(solidRects),
    rectsVa: RECTS_VA,
  }),
  0,
  "solid_rects multi-rect rc"
);
const sOut = new DataView(host.readBytes(DST_VA, LEN).buffer);
assert.equal(sOut.getUint32(0, true), 0x00aabbcc);
assert.equal(sOut.getUint32(32 * ST, true), 0x00aabbcc);
assert.equal(sOut.getUint32(20 * ST, true), new DataView(dInit.buffer).getUint32(20 * ST, true));
checks++;

// 2. copy_rect (disjoint + self-overlap down_right & up_left)
const selfCopyRef = (buf, dx, dy, sx, sy, bw, bh) => {
  const out = new Uint8Array(buf);
  const ov = new DataView(out.buffer), bv = new DataView(buf.buffer);
  for (let y = 0; y < bh; y++) for (let x = 0; x < bw; x++) ov.setUint32((dy + y) * ST + (dx + x) * 4, bv.getUint32((sy + y) * ST + (sx + x) * 4, true), true);
  return out;
};
host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, sBuf);
assert.equal(
  disp.dispatch({
    requestBytes: encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: SRC_VA, rop2: 13 }),
    rectsBytes: encodeRects([[0, 0, W, H]]),
    rectsVa: RECTS_VA,
  }),
  0,
  "copy_rect disjoint rc"
);
assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(sBuf), "copy_rect disjoint parity");
checks++;

for (const [dir, dx, dy, sx, sy, bw, bh] of [["down_right", 4, 4, 0, 0, 48, 32], ["up_left", 0, 0, 4, 4, 48, 32]]) {
  host.writeBytes(DST_VA, dInit);
  assert.equal(
    disp.dispatch({
      requestBytes: encodeKpf1({ op: 2, numRects: 1, dstVa: DST_VA, srcVa: DST_VA, ox: sx - dx, oy: sy - dy, rop2: 13, flags: 2 }),
      rectsBytes: encodeRects([[dx, dy, dx + bw, dy + bh]]),
      rectsVa: RECTS_VA,
    }),
    0,
    `copy_rect overlap ${dir} rc`
  );
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(selfCopyRef(dInit, dx, dy, sx, sy, bw, bh)), `copy_rect overlap ${dir} parity`);
  checks++;
}

// 3. blend_rects (multi-rect runtime alpha, AC_SRC_ALPHA=1 & constant alpha=0)
const blRects = [[0, 0, 64, 16], [0, 32, 64, 48]];
for (const [ca, af] of [[191, 1], [255, 1], [200, 0]]) {
  host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, sBuf);
  assert.equal(
    disp.dispatch({
      requestBytes: encodeKpf1({ op: 3, numRects: 2, dstVa: DST_VA, srcVa: SRC_VA, ca, af }),
      rectsBytes: encodeRects(blRects),
      rectsVa: RECTS_VA,
    }),
    0,
    `blend_rects ca=${ca} af=${af} rc`
  );
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(blendRectsRef(dInit, sBuf, ST, blRects, ca, af)), `blend_rects ca=${ca} af=${af} parity`);
  checks++;
}

// 4. Multi-rect atomic COW_RO (-5) & code_flag (-6) abort on rect[1] (page 2): zero mutation on rect[0]!
const faultPage = DST_VA + 8192n;
for (const [fName, mode] of [["cow_ro", { cowRo: true }], ["code_flag", { codeMarked: true }]]) {
  host.writeBytes(DST_VA, dInit); host.writeBytes(SRC_VA, sBuf);
  host.setMode(faultPage, 4096, mode);
  const frc = disp.dispatch({
    requestBytes: encodeKpf1({ op: 3, numRects: 2, dstVa: DST_VA, srcVa: SRC_VA, ca: 191, af: 1 }),
    rectsBytes: encodeRects(blRects),
    rectsVa: RECTS_VA,
    expectZeroWritesOnFault: true,
  });
  assert.ok(frc < 0, `blend_rects ${fName} must abort < 0, got ${frc}`);
  assert.equal(sha256(host.readBytes(DST_VA, 4096)), sha256(dInit.subarray(0, 4096)), `blend_rects ${fName} rect[0] untouched`);
  host.setMode(faultPage, 4096, {});
  checks++;
}

const tel = disp.getTelemetry();
assert.equal(tel.residentCreates, 1, "must instantiate once");
assert.equal(tel.residentReuses, tel.calls - 1, "must reuse resident instance");
assert.equal(tel.codeFlagDirectWriteViolations, 0, "zero code-flag direct-write violations");
assert.equal(tel.pixelStagingBytes, 0, "zero pixel staging bytes");
assert.ok(tel.faultUnwinds >= 2, "must record fault unwinds");
disp.destroy();

const report = {
  schema: "kwfex.wine-kpf1-core-test.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  provenance: prov,
  telemetry: tel,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(
  `AGY_WINE_KPF1_CORE=PASS checks=${checks} calls=${tel.calls} commits=${tel.commits} fault_unwinds=${tel.faultUnwinds} pixel_staging=0 env_imports=0 cross_pr_artifacts=0 wasm_sha=${prov.digests.wine_kpf1_core_up64_wasm.slice(0, 12)}`
);

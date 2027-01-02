#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Verifies `core/sdk/index.mjs` against a single-tree `core-manifest.json`:
 *   - Verifies SHA-256 + byte lengths of all core layers & rejects tampered bytes
 *   - Instantiates Wine KPF1 + FreeType 2.13.3 over ONE shared `host_tlb_runtime`
 *   - Exercises both subsystems and validates `getUnifiedTelemetry()` invariants
 *   - Honest label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createKwfexCoreSdk, COARSE_MANIFEST_SCHEMA, loadCoarseManifest } from "./index.mjs";

const [outDir, fontPath] = process.argv.slice(2);
if (!outDir || !fontPath) {
  throw new Error("usage: test_sdk_manifest.mjs <core_out_dir> <font.ttf>");
}

const sha256Hex = (u8) => createHash("sha256").update(u8).digest("hex");
const manifest = JSON.parse(readFileSync(join(outDir, "core-manifest.json"), "utf8"));
const loadBytes = (rel) => readFileSync(join(outDir, rel));

// 1. Tampered digest MUST fail closed before instantiation
assert.throws(
  () =>
    createKwfexCoreSdk({
      manifest,
      sha256Hex,
      loadBytes: (rel) => {
        const b = new Uint8Array(loadBytes(rel));
        if (rel.includes("wine-kpf1-core")) b[0] ^= 0xff;
        return b;
      },
    }),
  /CORE_SDK_SHA256_MISMATCH/,
  "tampered wasm must fail SHA-256 check"
);

// 2. Unified single-host SDK instantiation & smoke dispatch across both subsystems
const sdk = createKwfexCoreSdk({
  manifest,
  loadBytes,
  sha256Hex,
  envLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
});

const host = sdk.host;
const DST_VA = 0x00007ffff0000000n;
const RECTS_VA = 0x0000555501800000n;
const FONT_VA = 0x0000555500400000n;
const FACE_VA = 0x00007ffff0100000n;
const SLOT_VA = 0x00007ffff0110000n;
const BMP_VA = 0x00007ffff0120000n;

const fontBytes = readFileSync(fontPath);
host.mapFragmented(DST_VA, 4096);
host.mapFragmented(RECTS_VA, 4096);
host.mapContig(FONT_VA, fontBytes.length + 4096);
host.mapFragmented(FACE_VA, 4096);
host.mapFragmented(SLOT_VA, 4096);
host.mapFragmented(BMP_VA, 16384);
host.writeBytes(FONT_VA, fontBytes);

// Wine KPF1 solid_rects fill via SDK
const req = new Uint8Array(192);
const qdv = new DataView(req.buffer);
qdv.setUint32(0, 0x4b504631, true);
qdv.setUint32(4, 1, true);
qdv.setUint32(8, 1, true);
qdv.setUint32(16, 1, true);
qdv.setUint32(44, 0x00112233, true);
qdv.setBigUint64(64, DST_VA, true);
qdv.setInt32(80, 32, true);
qdv.setInt32(84, 32, true);
qdv.setInt32(88, 128, true);
qdv.setUint32(92, 32, true);
const rcs = new Uint8Array(16);
const rdv = new DataView(rcs.buffer);
rdv.setInt32(8, 32, true);
rdv.setInt32(12, 32, true);
assert.equal(sdk.wine.dispatch({ requestBytes: req, rectsBytes: rcs, rectsVa: RECTS_VA }), 0);
assert.equal(new DataView(host.readBytes(DST_VA, 4).buffer).getUint32(0, true), 0x00112233);

// FreeType 2.13.3 face load + glyph 'A' render on the EXACT SAME shared host
const ftEx = sdk.freetype.exports;
assert.equal(ftEx.ftc_init_library(), 0);
assert.equal(ftEx.ftc_load_face_batched(FONT_VA, fontBytes.length, 32, FACE_VA, SLOT_VA), 0);
assert.equal(ftEx.ftc_render_glyph_publish(65, SLOT_VA, BMP_VA, 16384), 0);
ftEx.ftc_done_library();

const tel = sdk.getUnifiedTelemetry();
assert.equal(tel.externalCrossPrArtifacts, 0);
assert.equal(tel.liveLinuxIntegration, false);
assert.equal(tel.codeFlagDirectWriteViolations, 0);
assert.equal(tel.pixelStagingBytes, 0);
assert.equal(tel.bySubsystem.wine_kpf1.calls, 1);
assert.equal(tel.bySubsystem.wine_kpf1.commits, 1);
sdk.destroy();

// 3. Synthetic in-memory coarse-manifest.json loader check (zero cross-PR refs!)
const fakeWasm = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const fakeManifest = {
  schema: COARSE_MANIFEST_SCHEMA,
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  abi10CpuidLeaf: "0x4b575843",
  envImportsTotal: 0,
  modules: [
    {
      filename: "synthetic_kbt1.wasm",
      contract: "KBT1",
      bytes: fakeWasm.byteLength,
      sha256: sha256Hex(fakeWasm),
      importCount: 0,
      envImports: 0,
      exports: [],
    },
  ],
};
const loadedCoarse = loadCoarseManifest({
  manifest: fakeManifest,
  sha256Hex,
  loadBytes: () => fakeWasm,
});
assert.equal(loadedCoarse.modulesByContract.KBT1.bytes, fakeWasm.byteLength);
assert.throws(
  () =>
    loadCoarseManifest({
      manifest: fakeManifest,
      sha256Hex,
      loadBytes: () => new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x02, 0x00, 0x00, 0x00]),
    }),
  /COARSE_SDK_SHA256_MISMATCH/,
  "tampered coarse module must fail closed"
);
assert.throws(
  () =>
    loadCoarseManifest({
      manifest: { ...fakeManifest, envImportsTotal: 1 },
      sha256Hex,
      loadBytes: () => fakeWasm,
    }),
  /COARSE_SDK_ENV_IMPORTS_FORBIDDEN/,
  "coarse manifest with env imports must fail closed"
);

console.log(
  `AGY_CORE_SDK=PASS tamper_rejected=true coarse_manifest=true shared_host=true wine_commits=${tel.bySubsystem.wine_kpf1.commits} us_per_call=${tel.usPerCall} staging=0 env_imports=0 cross_pr_artifacts=0`
);

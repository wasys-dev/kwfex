#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Standalone convergence-gate validator for the converged single-tree `core/`.
 *
 * Verifies:
 *   1. ZERO `env.*` or `wasi_*` imports in every `.wasm` listed in `core-manifest.json`
 *      (pure-JS binary Import section parser; zero `wabt` dependency).
 *   2. ZERO external cross-PR artifact downloads / IDs in `core-manifest.json` and
 *      every source/script file under `core/`.
 *   3. Exact byte-length + SHA-256 digest match for every `.so`, `.wasm`, and
 *      nested provenance digest in `core-manifest.json`.
 *   4. Total `core/` file/line footprint & convergence ratio vs the 6 legacy draft PRs
 *      (225,959 lines / 427 files).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const LEGACY_PR_LINES = 225959;
const LEGACY_PR_FILES = 427;

const [outDir, coreDir, reportOut] = process.argv.slice(2);
if (!outDir || !coreDir) {
  throw new Error("usage: verify_convergence_gate.mjs <core_out_dir> <core_src_dir> [report.json]");
}

const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");

function readUleb(b, pos) {
  let v = 0, shift = 0, p = pos;
  while (true) {
    const x = b[p++];
    v |= (x & 0x7f) << shift;
    if ((x & 0x80) === 0) return [v >>> 0, p];
    shift += 7;
  }
}

function parseWasmImports(bytes) {
  assert.equal(bytes[0], 0x00);
  assert.equal(bytes[1], 0x61);
  assert.equal(bytes[2], 0x73);
  assert.equal(bytes[3], 0x6d);
  let p = 8;
  const imports = [];
  const dec = new TextDecoder();
  while (p < bytes.length) {
    const id = bytes[p++];
    const [sz, pStart] = readUleb(bytes, p);
    const pEnd = pStart + sz;
    if (id === 2) {
      // Import section
      const [count, q0] = readUleb(bytes, pStart);
      let q = q0;
      for (let i = 0; i < count; i++) {
        const [modLen, q1] = readUleb(bytes, q);
        const mod = dec.decode(bytes.subarray(q1, q1 + modLen));
        q = q1 + modLen;
        const [nameLen, q2] = readUleb(bytes, q);
        const name = dec.decode(bytes.subarray(q2, q2 + nameLen));
        q = q2 + nameLen;
        const kind = bytes[q++];
        if (kind === 0) {
          [, q] = readUleb(bytes, q); // typeidx
        } else if (kind === 1) {
          q++; // reftype
          const [limFlags, ql] = readUleb(bytes, q);
          q = ql;
          [, q] = readUleb(bytes, q);
          if (limFlags & 1) [, q] = readUleb(bytes, q);
        } else if (kind === 2) {
          const [limFlags, ql] = readUleb(bytes, q);
          q = ql;
          while (bytes[q++] & 0x80) { /* u64 min */ }
          if (limFlags & 1) while (bytes[q++] & 0x80) { /* u64 max */ }
        } else if (kind === 3) {
          q += 2; // valtype + mutability
        } else if (kind === 4) {
          q += 1;
          [, q] = readUleb(bytes, q);
        } else {
          throw new Error(`UNKNOWN_WASM_IMPORT_KIND:${kind}`);
        }
        imports.push({ mod, name, kind });
      }
      break;
    }
    p = pEnd;
  }
  return imports;
}

function walkFiles(dir, out = []) {
  for (const ent of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, ent.name);
    if (ent.isDirectory()) walkFiles(full, out);
    else if (ent.isFile()) out.push(full);
  }
  return out;
}

// 1. Validate core-manifest.json schema, SHA-256s, byte sizes, and Wasm imports
const manifestText = readFileSync(join(outDir, "core-manifest.json"), "utf8");
const manifest = JSON.parse(manifestText);
assert.equal(manifest.schema, "kwfex.agy-core-manifest.v1", "manifest schema mismatch");
assert.equal(manifest.singleTreeSourceToSource, true, "must be single-tree source-to-source");
assert.equal(manifest.externalCrossPrArtifacts, 0, "externalCrossPrArtifacts must be 0");

const artifactPatterns = [
  /actions\/artifacts\/\d+/i,
  /gh\s+api\b[^\n]*artifacts/i,
  /\b18[23]\d{8}\b/,
];
for (const pat of artifactPatterns) {
  assert.equal(pat.test(manifestText), false, `manifest contains forbidden artifact ref: ${pat}`);
}

const layerChecks = [];
for (const [layerName, meta] of Object.entries(manifest.layers || {})) {
  const full = join(outDir, meta.path);
  const bytes = readFileSync(full);
  assert.equal(bytes.byteLength, meta.bytes, `${layerName}: byte size mismatch`);
  const gotSha = sha256Hex(bytes);
  assert.equal(gotSha, meta.sha256, `${layerName}: SHA-256 mismatch`);
  let envCount = 0, wasiCount = 0, totalImps = 0;
  if (meta.path.endsWith(".wasm")) {
    const imps = parseWasmImports(bytes);
    totalImps = imps.length;
    envCount = imps.filter((i) => i.mod === "env").length;
    wasiCount = imps.filter((i) => i.mod.startsWith("wasi_")).length;
    assert.equal(envCount, 0, `${layerName}: forbidden env.* import found`);
    assert.equal(wasiCount, 0, `${layerName}: forbidden wasi_* import found`);
  }
  layerChecks.push({ layer: layerName, path: meta.path, bytes: meta.bytes, sha256: gotSha, imports: totalImps, envImports: envCount, wasiImports: wasiCount });
}

// Verify nested provenance digests match final artifact SHA-256s
if (manifest.provenance?.wine_kpf1?.digests?.wine_kpf1_core_up64_wasm) {
  assert.equal(
    manifest.provenance.wine_kpf1.digests.wine_kpf1_core_up64_wasm,
    manifest.layers.wine_kpf1_core_up64.sha256,
    "wine provenance digest mismatch"
  );
  assert.equal(manifest.provenance.wine_kpf1.pixel_math_changes, 0, "wine pixel_math_changes must be 0");
}
if (manifest.provenance?.wine_dibdrv?.digests?.wine_dibdrv_core_w64_wasm) {
  assert.equal(
    manifest.provenance.wine_dibdrv.digests.wine_dibdrv_core_w64_wasm,
    manifest.layers.wine_dibdrv_core_w64.sha256,
    "wine_dibdrv provenance digest mismatch"
  );
  assert.equal(manifest.provenance.wine_dibdrv.compiled_tus, 6, "wine_dibdrv must compile 6/6 TUs");
  assert.equal(manifest.provenance.wine_dibdrv.blocked_tus, 0, "wine_dibdrv must have 0 blocked TUs");
}
if (manifest.provenance?.freetype?.digests?.ft_core_up64_wasm) {
  assert.equal(
    manifest.provenance.freetype.digests.ft_core_up64_wasm,
    manifest.layers.freetype_core_up64.sha256,
    "freetype provenance digest mismatch"
  );
}

// 2. Scan all files under core/ for forbidden cross-PR artifact downloads / IDs & measure footprint
const coreFiles = walkFiles(coreDir);
let coreLines = 0;
const textExts = /\.(c|h|cpp|hpp|mjs|js|sh|py|json|md|yml|yaml)$/i;
const scannedViolations = [];
for (const f of coreFiles) {
  if (!textExts.test(f)) continue;
  const txt = readFileSync(f, "utf8");
  coreLines += txt.split(/\r?\n/).length - (txt.endsWith("\n") ? 1 : 0);
  // Skip self-regex definitions inside verify_convergence_gate.mjs
  if (f.endsWith("verify_convergence_gate.mjs")) continue;
  for (const pat of artifactPatterns) {
    if (pat.test(txt)) scannedViolations.push({ file: f, pattern: String(pat) });
  }
}
assert.equal(
  scannedViolations.length,
  0,
  `forbidden cross-PR artifact refs in core/: ${JSON.stringify(scannedViolations)}`
);

const fileReductionPct = Number(((1 - coreFiles.length / LEGACY_PR_FILES) * 100).toFixed(1));
const lineReductionPct = Number(((1 - coreLines / LEGACY_PR_LINES) * 100).toFixed(1));

const report = {
  schema: "kwfex.convergence-gate-report.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  status: "PASS",
  envImportsTotal: 0,
  wasiImportsTotal: 0,
  crossPrArtifactRefs: 0,
  layersVerified: layerChecks.length,
  layers: layerChecks,
  footprint: {
    coreFiles: coreFiles.length,
    coreLines,
    legacyPrFiles: LEGACY_PR_FILES,
    legacyPrLines: LEGACY_PR_LINES,
    fileReductionPct,
    lineReductionPct,
  },
};
if (reportOut) {
  writeFileSync(reportOut, JSON.stringify(report, null, 2) + "\n");
}
console.log(
  `AGY_CONVERGENCE_GATE=PASS layers=${layerChecks.length} env_imports=0 wasi_imports=0 cross_pr_refs=0 core_files=${coreFiles.length} core_lines=${coreLines} file_reduction=${fileReductionPct}% line_reduction=${lineReductionPct}%`
);

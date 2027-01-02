#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Emits coarse-manifest.json matching PR #119 core-manifest.json conventions
 * so PR #120 live ABI 10 real-app profilers can verify SHA-256 digests,
 * exports, and zero env.* imports before loading KTX1/KAD1/KBT1.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const outPath = opt("--out");
const ktxPath = opt("--ktx-w64");
const ktxMem1Path = opt("--ktx-mem1-w64");
const kadPath = opt("--kad-w64");
const kadMem1Path = opt("--kad-mem1-w64");
const kbtPath = opt("--kbt-w64");
const kbtMem1Path = opt("--kbt-mem1-w64");
assert.ok(outPath && ktxPath && kadPath && kbtPath, "missing required args");

function inspectModule(filePath, contract, upstream, extra = {}) {
  const bytes = readFileSync(filePath);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const mod = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(mod);
  const envImports = imports.filter((i) => i.module === "env" || i.module.startsWith("wasi")).length;
  assert.equal(envImports, 0, `${basename(filePath)} must have 0 env/wasi imports`);
  const exports = WebAssembly.Module.exports(mod)
    .filter((e) => e.kind === "function")
    .map((e) => e.name)
    .sort();
  return {
    filename: basename(filePath),
    contract,
    upstream,
    bytes: bytes.length,
    sha256,
    importCount: imports.length,
    envImports,
    exports,
    ...extra,
  };
}

const modules = [
  inspectModule(ktxPath, "KTX1", "FreeType 2.13.3 (FTL) + 128-entry LRU + LCD RGB + SIMD128"),
  inspectModule(kadPath, "KAD1+KAB1", "libpng 1.6.44 (libpng) + zlib 1.3.1 (zlib) single-module"),
  inspectModule(kbtPath, "KBT1", "SIMD128 i16x8 sprite/tilemap frame batch (pure MIT)"),
];
if (kbtMem1Path) {
  modules.push(inspectModule(
    kbtMem1Path,
    "KBT1_MEM1",
    "Zero-copy multi-memory kwfex_guest_mem.memory SIMD128 sprite/tilemap batch (pure MIT)",
    { multiMemory: true, guestMemImport: "kwfex_guest_mem.memory" },
  ));
}
if (ktxMem1Path) {
  modules.push(inspectModule(
    ktxMem1Path,
    "KTX1_MEM1",
    "Zero-copy multi-memory kwfex_guest_mem.memory FreeType 2.13.3 text-run + KTB1 batch (FTL)",
    { multiMemory: true, guestMemImport: "kwfex_guest_mem.memory" },
  ));
}
if (kadMem1Path) {
  modules.push(inspectModule(
    kadMem1Path,
    "KAD1_MEM1",
    "Zero-copy multi-memory kwfex_guest_mem.memory libpng 1.6.44 + zlib 1.3.1 (KAB1 + KAZ1)",
    { multiMemory: true, guestMemImport: "kwfex_guest_mem.memory" },
  ));
}

const manifest = {
  schema: "kwfex-coarse-pipelines-manifest/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  abi10CpuidLeaf: "0x4b575843",
  envImportsTotal: 0,
  modules,
};
mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, `${JSON.stringify(manifest, null, 2)}\n`);
console.log(`COARSE_MANIFEST_OK modules=${manifest.modules.length} env_imports=0 out=${outPath}`);

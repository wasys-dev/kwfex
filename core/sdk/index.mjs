// SPDX-License-Identifier: MIT
/*
 * Unified pure-ESM consumer SDK entrypoint for the converged kwfex single-tree
 * production core (`core/build_all_core.sh` -> `core-manifest.json`).
 *
 * Zero `node:*` imports (works in both Node 26 and browser runtimes).
 * Shares ONE `host_tlb_runtime.mjs` instance across both resident Wasm modules:
 *   - `wine`:     verbatim upstream Wine 11.0 `primitives.c` (`KPF1 192B`)
 *   - `freetype`: real unmodified FreeType 2.13.3 (`ft_core_up64.wasm`, zero `env.*`)
 *
 * Verifies every `.wasm` byte length and (when `sha256Hex` is supplied) SHA-256
 * digest against `core-manifest.json` before instantiation, and exposes
 * `getUnifiedTelemetry()` for direct consumption by live ABI 10 profilers.
 */
import { createPagedTlbHost } from "../fastmem-runtime/host_tlb_runtime.mjs";
import { createResidentThunkDispatcher } from "../wine-thunk/resident_thunk_dispatcher.mjs";

export const CORE_SDK_SCHEMA = "kwfex.agy-core-sdk.v1";
export const COARSE_MANIFEST_SCHEMA = "kwfex-coarse-pipelines-manifest/v1";

/**
 * Pure-ESM verifier/loader for PR #121 `coarse-manifest.json` bundles
 * (`KTX1` / `KAD1+KAB1` / `KBT1`). Zero `node:*` imports; fails closed on
 * schema mismatch, non-zero `env.*`/`wasi_*` imports, byte-size mismatch,
 * or SHA-256 mismatch.
 */
export function loadCoarseManifest({ manifest, loadBytes, sha256Hex = null }) {
  if (!manifest || manifest.schema !== COARSE_MANIFEST_SCHEMA) {
    throw new TypeError("COARSE_SDK_INVALID_MANIFEST");
  }
  if (typeof loadBytes !== "function") {
    throw new TypeError("COARSE_SDK_LOAD_BYTES_REQUIRED");
  }
  if (manifest.envImportsTotal !== 0) {
    throw new Error(`COARSE_SDK_ENV_IMPORTS_FORBIDDEN:${manifest.envImportsTotal}`);
  }
  if (!Array.isArray(manifest.modules) || manifest.modules.length === 0) {
    throw new TypeError("COARSE_SDK_EMPTY_MODULES");
  }
  const modulesByContract = Object.create(null);
  const verified = [];
  for (const mod of manifest.modules) {
    if (!mod || !mod.filename || !mod.contract) {
      throw new TypeError("COARSE_SDK_INVALID_MODULE_ENTRY");
    }
    if (mod.envImports !== 0) {
      throw new Error(`COARSE_SDK_ENV_IMPORTS_FORBIDDEN:${mod.filename}:${mod.envImports}`);
    }
    const bytes = loadBytes(mod.filename);
    if (!bytes || bytes.byteLength !== mod.bytes) {
      throw new Error(`COARSE_SDK_SIZE_MISMATCH:${mod.filename}:got=${bytes?.byteLength}:expected=${mod.bytes}`);
    }
    if (sha256Hex) {
      const got = sha256Hex(bytes);
      if (got !== mod.sha256) {
        throw new Error(`COARSE_SDK_SHA256_MISMATCH:${mod.filename}:got=${got}:expected=${mod.sha256}`);
      }
    }
    const entry = { ...mod, bytesView: bytes };
    modulesByContract[mod.contract] = entry;
    verified.push(entry);
  }
  return {
    schema: COARSE_MANIFEST_SCHEMA,
    evidenceLabel: manifest.evidenceLabel || "v8_mock_tlb_only",
    liveLinuxIntegration: Boolean(manifest.liveLinuxIntegration),
    abi10CpuidLeaf: manifest.abi10CpuidLeaf || null,
    envImportsTotal: 0,
    modules: verified,
    modulesByContract,
  };
}

function verifyLayer(layer, bytes, label, sha256Hex) {
  if (!layer || !bytes) throw new TypeError(`CORE_SDK_MISSING_LAYER:${label}`);
  if (bytes.byteLength !== layer.bytes) {
    throw new Error(`CORE_SDK_SIZE_MISMATCH:${label}:got=${bytes.byteLength}:expected=${layer.bytes}`);
  }
  if (sha256Hex) {
    const got = sha256Hex(bytes);
    if (got !== layer.sha256) {
      throw new Error(`CORE_SDK_SHA256_MISMATCH:${label}:got=${got}:expected=${layer.sha256}`);
    }
  }
}

export function createKwfexCoreSdk({
  manifest,
  loadBytes,
  sha256Hex = null,
  host = null,
  isMem64 = true,
  initialPages = 1024,
  maxPages = 32768,
  envLabel = "v8_mock_tlb_only",
  liveLinuxIntegration = false,
}) {
  if (!manifest || manifest.schema !== "kwfex.agy-core-manifest.v1") {
    throw new TypeError("CORE_SDK_INVALID_MANIFEST");
  }
  if (typeof loadBytes !== "function") {
    throw new TypeError("CORE_SDK_LOAD_BYTES_REQUIRED");
  }
  if (manifest.externalCrossPrArtifacts !== 0) {
    throw new Error("CORE_SDK_CROSS_PR_ARTIFACTS_FORBIDDEN");
  }

  const wineLayer = manifest.layers?.wine_kpf1_core_up64;
  const ftLayer = manifest.layers?.freetype_core_up64;
  const wineBytes = loadBytes(wineLayer.path);
  const ftBytes = loadBytes(ftLayer.path);
  verifyLayer(wineLayer, wineBytes, "wine_kpf1_core_up64", sha256Hex);
  verifyLayer(ftLayer, ftBytes, "freetype_core_up64", sha256Hex);

  const sharedHost = host || createPagedTlbHost({ isMem64, initialPages, maxPages });

  const wine = createResidentThunkDispatcher({
    wasmBytes: wineBytes,
    contract: "KPF1",
    host: sharedHost,
    provenance: manifest.provenance?.wine_kpf1 || null,
    envLabel,
    liveLinuxIntegration,
  });

  const freetype = createResidentThunkDispatcher({
    wasmBytes: ftBytes,
    contract: "GENERIC",
    exportName: "ftc_load_face_batched",
    host: sharedHost,
    provenance: manifest.provenance?.freetype || null,
    envLabel,
    liveLinuxIntegration,
  });

  if (wine.envImportCount !== 0 || freetype.envImportCount !== 0) {
    throw new Error(`CORE_SDK_ENV_IMPORTS_FORBIDDEN:wine=${wine.envImportCount}:ft=${freetype.envImportCount}`);
  }

  return {
    manifest,
    host: sharedHost,
    wine,
    freetype,
    getUnifiedTelemetry() {
      const wt = wine.getTelemetry();
      const ft = freetype.getTelemetry();
      const totalCalls = wt.calls + ft.calls;
      const totalCommits = wt.commits + ft.commits;
      const totalFaultUnwinds = wt.faultUnwinds + ft.faultUnwinds;
      const totalWasmOnlyMs = wt.wasmOnlyMs + ft.wasmOnlyMs;
      const totalHostBoundaryMs = wt.hostBoundaryMs + ft.hostBoundaryMs;
      const totalMs = totalWasmOnlyMs + totalHostBoundaryMs;
      return {
        schema: CORE_SDK_SCHEMA,
        commit: manifest.commit,
        envLabel,
        liveLinuxIntegration,
        externalCrossPrArtifacts: manifest.externalCrossPrArtifacts,
        bySubsystem: {
          wine_kpf1: wt,
          freetype: ft,
        },
        totalCalls,
        totalCommits,
        totalFaultUnwinds,
        totalWasmOnlyMs,
        totalHostBoundaryMs,
        usPerCall: totalCalls > 0 ? Number(((totalMs * 1000) / totalCalls).toFixed(3)) : 0,
        pixelStagingBytes: wt.pixelStagingBytes + ft.pixelStagingBytes,
        codeFlagDirectWriteViolations:
          wt.codeFlagDirectWriteViolations + ft.codeFlagDirectWriteViolations,
      };
    },
    destroy() {
      freetype.destroy();
      wine.destroy();
    },
  };
}

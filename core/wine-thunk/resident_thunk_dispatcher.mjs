// SPDX-License-Identifier: MIT
/*
 * Reusable resident Wasm thunk dispatcher (pure ES module, zero `node:*` imports)
 * built on top of `../fastmem-runtime/host_tlb_runtime.mjs` (zero duplicate TLB code).
 *
 * Supports:
 *   - `contract: "KPF1"` (`192 B` request at `reqPtr`/`statusPtr`, default export
 *     `kwfex_wine_dib_prim_dispatch_v1`)
 *   - `contract: "KDF1"` (`128 B` request, pluggable export name)
 *   - `contract: "GENERIC"` (ready for `KTX1`/`KAD1` coarse pipelines via pluggable
 *     `exportName`, `reqBytes`, `reqPtr`, `statusPtr`)
 *
 * Emits honest, non-overlapping telemetry compatible with whole-system profiling:
 *   calls, commits, preAcceptFallbacks, faultUnwinds, residentCreates, residentReuses,
 *   wasmOnlyMs, hostBoundaryMs, totalDispatchMs, tlbBindMs, pageSliceHits,
 *   pageSliceMisses, codeFlagDirectWriteViolations, metadataCopyBytes, pixelStagingBytes.
 */
import { createPagedTlbHost } from "../fastmem-runtime/host_tlb_runtime.mjs";

export const CONTRACT_SPECS = Object.freeze({
  KPF1: { reqBytes: 192, defaultExport: "kwfex_wine_dib_prim_dispatch_v1", defaultReqPtr: 4096n, defaultStatusPtr: 4304n },
  KDF1: { reqBytes: 128, defaultExport: "kwfex_drv_dispatch_kdf1_lmm", defaultReqPtr: 4096n, defaultStatusPtr: 0n },
  GENERIC: { reqBytes: 128, defaultExport: "dispatch", defaultReqPtr: 4096n, defaultStatusPtr: 4304n },
});

const nowMs = () => (typeof performance !== "undefined" ? performance.now() : Date.now());

export function createResidentThunkDispatcher({
  wasmBytes,
  contract = "KPF1",
  exportName = null,
  reqBytes = null,
  reqPtr = null,
  statusPtr = null,
  host = null,
  isMem64 = true,
  initialPages = 1024,
  maxPages = 32768,
  extraImports = {},
  provenance = null,
  envLabel = "v8_mock_tlb_only",
  liveLinuxIntegration = false,
}) {
  if (!wasmBytes) throw new TypeError("wasmBytes is required");
  const spec = CONTRACT_SPECS[contract];
  if (!spec) throw new TypeError(`UNKNOWN_CONTRACT:${contract}`);

  const resolvedExport = exportName || spec.defaultExport;
  const resolvedReqBytes = reqBytes ?? spec.reqBytes;
  const resolvedReqPtr = reqPtr ?? spec.defaultReqPtr;
  const resolvedStatusPtr = statusPtr ?? spec.defaultStatusPtr;

  const ownedHost = host || createPagedTlbHost({ isMem64, initialPages, maxPages });
  const baseImports = ownedHost.wasmImports();
  const mergedImports = { ...baseImports, ...extraImports };

  const telemetry = {
    contract,
    envLabel,
    liveLinuxIntegration,
    provenance: provenance || null,
    calls: 0,
    commits: 0,
    preAcceptFallbacks: 0,
    faultUnwinds: 0,
    residentCreates: 0,
    residentReuses: 0,
    wasmOnlyMs: 0,
    hostBoundaryMs: 0,
    totalDispatchMs: 0,
    tlbBindMs: 0,
    pageSliceHits: 0,
    pageSliceMisses: 0,
    codeFlagDirectWriteViolations: 0,
    metadataCopyBytes: 0,
    pixelStagingBytes: 0,
    lastStatus: 0,
  };

  // Instantiate ONCE and reuse across all subsequent calls.
  const tBind0 = nowMs();
  const mod = new WebAssembly.Module(wasmBytes);
  const fnImps = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  const envImports = fnImps.filter((i) => i.module === "env");
  const ex = new WebAssembly.Instance(mod, mergedImports).exports;
  telemetry.tlbBindMs += Math.max(0, nowMs() - tBind0);
  telemetry.residentCreates = 1;

  const entryFn = ex[resolvedExport];
  if (typeof entryFn !== "function") {
    throw new TypeError(`THUNK_EXPORT_MISSING:${resolvedExport}`);
  }

  let destroyed = false;

  const recordOutcome = (status) => {
    telemetry.lastStatus = status | 0;
    if (status === 0) telemetry.commits++;
    else if (status > 0) telemetry.preAcceptFallbacks++;
    else telemetry.faultUnwinds++;
    return status | 0;
  };

  const dispatch = ({
    requestBytes,
    rectsBytes = null,
    rectsVa = 0n,
    preAcceptCheck = null,
    expectZeroWritesOnFault = false,
  }) => {
    if (destroyed) throw new Error("RESIDENT_THUNK_DESTROYED");
    if (!requestBytes || requestBytes.byteLength !== resolvedReqBytes) {
      throw new TypeError(`REQUEST_BYTES_MISMATCH:expected=${resolvedReqBytes}`);
    }

    const tTotal0 = nowMs();
    telemetry.calls++;
    if (telemetry.calls > 1) telemetry.residentReuses++;

    if (preAcceptCheck) {
      const fb = preAcceptCheck(requestBytes) | 0;
      if (fb !== 0) {
        telemetry.totalDispatchMs += Math.max(0, nowMs() - tTotal0);
        telemetry.hostBoundaryMs = Math.max(0, telemetry.totalDispatchMs - telemetry.wasmOnlyMs);
        return recordOutcome(fb);
      }
    }

    const beforeStats = ownedHost.getStats();
    const tMeta0 = nowMs();
    const rq = new Uint8Array(requestBytes);
    if (rectsBytes && rectsBytes.byteLength > 0) {
      if (!rectsVa) throw new TypeError("rectsVa is required when rectsBytes is provided");
      ownedHost.writeBytes(rectsVa, rectsBytes);
      telemetry.metadataCopyBytes += rectsBytes.byteLength;
      if (contract === "KPF1") {
        new DataView(rq.buffer, rq.byteOffset, rq.byteLength).setBigUint64(32, BigInt(rectsVa), true);
      }
    }
    const mem0 = new Uint8Array(ex.memory.buffer);
    mem0.set(rq, Number(resolvedReqPtr));
    telemetry.metadataCopyBytes += rq.byteLength;
    if (resolvedStatusPtr > 0n) {
      new DataView(ex.memory.buffer).setInt32(Number(resolvedStatusPtr), 0x7fffffff, true);
    }
    const metaMs = Math.max(0, nowMs() - tMeta0);

    const tWasm0 = nowMs();
    const rawRet =
      resolvedStatusPtr > 0n
        ? entryFn(resolvedReqPtr, resolvedStatusPtr) | 0
        : entryFn(resolvedReqPtr) | 0;
    const wasmMs = Math.max(0, nowMs() - tWasm0);
    telemetry.wasmOnlyMs += wasmMs;

    const status =
      resolvedStatusPtr > 0n
        ? rawRet === 0
          ? 0
          : new DataView(ex.memory.buffer).getInt32(Number(resolvedStatusPtr), true) | 0
        : rawRet;

    const afterStats = ownedHost.getStats();
    const missDelta =
      afterStats.loadCalls - beforeStats.loadCalls +
      (afterStats.storeCalls - beforeStats.storeCalls);
    if (missDelta > 0) telemetry.pageSliceMisses += missDelta;
    else if (status === 0) telemetry.pageSliceHits++;

    if (expectZeroWritesOnFault && status === -6 && afterStats.storeCalls !== beforeStats.storeCalls) {
      telemetry.codeFlagDirectWriteViolations++;
    }

    const totalMs = Math.max(metaMs + wasmMs, nowMs() - tTotal0);
    telemetry.totalDispatchMs += totalMs;
    telemetry.hostBoundaryMs = Math.max(0, telemetry.totalDispatchMs - telemetry.wasmOnlyMs);

    return recordOutcome(status);
  };

  return {
    host: ownedHost,
    exports: ex,
    envImportCount: envImports.length,
    functionImportCount: fnImps.length,
    dispatch,
    getTelemetry: () => ({ ...telemetry }),
    destroy: () => { destroyed = true; },
  };
}

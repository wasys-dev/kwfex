// SPDX-License-Identifier: MIT
/*
 * Pure browser-compatible ES module loader for Stage 2 Scoped FastMem
 * Wine 11.0 win32u DIB AlphaBlend Wasm component.
 *
 * Guarantees:
 *   - Imports ONLY shared `env.memory` (ZERO imported functions -> structurally
 *     ZERO per-pixel JS dispatch!).
 *   - Reuses ONE resident FastMem Wasm instance + optional ONE resident
 *     Stage 1 zero-import Mixed MM fallback instance.
 *   - Tracks explicit, honest counters separating:
 *       * fastmemSpanHits      (direct zero-copy execution, copiedPixelBytes += 0)
 *       * fastmemMisses        (non-contiguous / unmapped / stale epoch)
 *       * mixedStagedFallbacks (fallback to Stage 1 Mixed MM copy)
 *       * copiedPixelBytes     (strictly pixel bytes staged via Mixed MM fallback)
 *       * copiedDescBytes      (tiny req/rects descriptor bytes)
 */
import {
  KWFEX_WINE_BLEND_ERR_GUEST_FAULT,
  KWFEX_WINE_BLEND_ERR_INVALID_ARG,
  KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED,
  KWFEX_WINE_BLEND_MAGIC,
  KWFEX_WINE_BLEND_OK,
  KWFEX_WINE_BLEND_VERSION,
  createWineBlendWasmHost,
} from "./wine_win32u_wasm_host.mjs";

export const KWFEX_WINE_BLEND_FLAG_FASTMEM = 1;
export const KWFEX_WINE_FM_PERM_READ = 1;
export const KWFEX_WINE_FM_PERM_WRITE = 2;
export const KWFEX_WINE_FM_PERM_COWRO = 4;

export const KWFEX_WINE_FM_REASON_OK = 0;
export const KWFEX_WINE_FM_REASON_NONCONTIG = 1;
export const KWFEX_WINE_FM_REASON_UNMAPPED = 2;
export const KWFEX_WINE_FM_REASON_STALE_EPOCH = 3;
export const KWFEX_WINE_FM_REASON_PERM_FAULT = 4;
export const KWFEX_WINE_FM_REASON_OVERLAP_VA = 5;
export const KWFEX_WINE_FM_REASON_OVERLAP_MEM = 6;
export const KWFEX_WINE_FM_REASON_UNSUPPORTED = 7;
export const KWFEX_WINE_FM_REASON_INVALID_ARG = 8;
export const KWFEX_WINE_FM_REASON_PRIVATE_GUARD = 9;

const MASK64 = 0xffffffffffffffffn;

function toU64(v) {
  if (typeof v === "bigint") return v >= 0n && v <= MASK64 ? v : null;
  if (typeof v === "number" && Number.isInteger(v) && v >= 0 && Number.isSafeInteger(v)) return BigInt(v);
  return null;
}

function writeSurfaceToReq(dv, off, s) {
  dv.setBigUint64(off + 0, toU64(s.bitsVa), true);
  dv.setInt32(off + 8, s.width | 0, true);
  dv.setInt32(off + 12, s.height | 0, true);
  dv.setInt32(off + 16, s.stride | 0, true);
  dv.setUint32(off + 20, s.bitCount >>> 0, true);
  dv.setUint32(off + 24, s.compression >>> 0, true);
  dv.setUint32(off + 28, s.redMask >>> 0, true);
  dv.setUint32(off + 32, s.greenMask >>> 0, true);
  dv.setUint32(off + 36, s.blueMask >>> 0, true);
  dv.setUint8(off + 40, s.redShift & 0xff);
  dv.setUint8(off + 41, s.greenShift & 0xff);
  dv.setUint8(off + 42, s.blueShift & 0xff);
  dv.setUint8(off + 43, s.redLen & 0xff);
  dv.setUint8(off + 44, s.greenLen & 0xff);
  dv.setUint8(off + 45, s.blueLen & 0xff);
  dv.setUint16(off + 46, s.reserved & 0xffff, true);
}

export async function createWineBlendFastMemHost(
  fastmemWasmBytes,
  mixedWasmBytes,
  { guestMemory, initialEpoch = 1, allowMixedFallback = true } = {},
) {
  if (!(guestMemory instanceof WebAssembly.Memory)) {
    throw new Error("guestMemory must be a WebAssembly.Memory instance");
  }
  const fmBytes = fastmemWasmBytes instanceof Uint8Array ? fastmemWasmBytes : new Uint8Array(fastmemWasmBytes);
  const fmMod = await WebAssembly.compile(fmBytes);
  const imports = WebAssembly.Module.imports(fmMod);
  if (
    imports.length !== 1 ||
    imports[0].module !== "env" ||
    imports[0].name !== "memory" ||
    imports[0].kind !== "memory"
  ) {
    throw new Error(`expected EXACTLY one import env.memory (zero function imports), got ${JSON.stringify(imports)}`);
  }

  let fmInst = await WebAssembly.instantiate(fmMod, { env: { memory: guestMemory } });
  let ex = fmInst.exports;
  let mixedHost = mixedWasmBytes ? await createWineBlendWasmHost(mixedWasmBytes) : null;
  let destroyed = false;

  const reqPtr = ex.kwfex_wbfm_req_ptr() >>> 0;
  const rectsPtr = ex.kwfex_wbfm_rects_ptr() >>> 0;
  const tlbPtr = ex.kwfex_wbfm_tlb_ptr() >>> 0;
  const maxTlb = ex.kwfex_wbfm_max_tlb() >>> 0;
  const maxRects = ex.kwfex_wbfm_max_rects() >>> 0;
  const privateEnd = ex.kwfex_wbfm_private_end() >>> 0;

  ex.kwfex_wbfm_set_epoch(initialEpoch >>> 0);

  const stats = {
    fastmemInstanceCount: 1,
    mixedInstanceCount: mixedHost ? 1 : 0,
    calls: 0,
    dispatchAttempts: 0,
    fastmemSpanHits: 0,
    fastmemMisses: 0,
    mixedStagedFallbacks: 0,
    mixedStagingCalls: 0,
    wasmBlendCommits: 0,
    pageFaultUnwinds: 0,
    unsupportedRejects: 0,
    invalidArgRejects: 0,
    internalErrors: 0,
    epochRejects: 0,
    permFaults: 0,
    overlapRejects: 0,
    copiedPixelBytes: 0,
    copiedDescBytes: 0,
  };

  function memU8() {
    return new Uint8Array(guestMemory.buffer);
  }

  function setTlbEntries(entries, epoch = ex.kwfex_wbfm_epoch() >>> 0) {
    if (destroyed) throw new Error("fastmem host destroyed");
    if (entries.length > maxTlb) {
      throw new Error(`too many TLB entries: ${entries.length} > ${maxTlb}`);
    }
    const dv = new DataView(guestMemory.buffer, tlbPtr, maxTlb * 24);
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i];
      const off = i * 24;
      dv.setBigUint64(off + 0, toU64(e.gvaBase), true);
      dv.setUint32(off + 8, e.memOff >>> 0, true);
      dv.setUint32(off + 12, e.len >>> 0, true);
      dv.setUint32(off + 16, e.perms >>> 0, true);
      dv.setUint32(off + 20, (e.epoch !== undefined ? e.epoch : epoch) >>> 0, true);
    }
    ex.kwfex_wbfm_set_tlb_count(entries.length >>> 0);
    ex.kwfex_wbfm_set_epoch(epoch >>> 0);
  }

  function invalidateEpoch(newEpoch) {
    if (destroyed) throw new Error("fastmem host destroyed");
    ex.kwfex_wbfm_set_epoch(newEpoch >>> 0);
  }

  function dispatch(req, mm, callOpts = {}) {
    if (destroyed) throw new Error("fastmem host destroyed");
    stats.calls++;
    stats.dispatchAttempts++;
    const canFallback = callOpts.allowMixedFallback !== undefined
      ? Boolean(callOpts.allowMixedFallback)
      : allowMixedFallback;

    const rectsVa = toU64(req.rectsVa);
    if (req.magic !== KWFEX_WINE_BLEND_MAGIC || req.version !== KWFEX_WINE_BLEND_VERSION) {
      stats.invalidArgRejects++;
      return { status: KWFEX_WINE_BLEND_ERR_INVALID_ARG, mode: "reject", reason: KWFEX_WINE_FM_REASON_INVALID_ARG, faultKind: "invalid_arg", faultVa: null, faultAccess: null, faultPhase: null, committed: false };
    }
    if (req.numRects < 0 || req.numRects > maxRects) {
      stats.unsupportedRejects++;
      return { status: KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED, mode: "fallback", reason: KWFEX_WINE_FM_REASON_UNSUPPORTED, faultKind: "unsupported", faultVa: null, faultAccess: null, faultPhase: null, committed: false };
    }

    let rectBytes = new Uint8Array(0);
    if (req.numRects > 0) {
      if (callOpts.rectsBytes) {
        rectBytes = callOpts.rectsBytes;
      } else if (mm && rectsVa !== null && rectsVa !== 0n) {
        const rr = mm.readSpan(rectsVa, req.numRects * 16);
        if (!rr || rr.status !== 0 || rr.bytes.length !== req.numRects * 16) {
          stats.pageFaultUnwinds++;
          const fva = (rr && rr.faultVa !== undefined) ? toU64(rr.faultVa) : rectsVa;
          return { status: KWFEX_WINE_BLEND_ERR_GUEST_FAULT, mode: "fault", reason: KWFEX_WINE_FM_REASON_UNMAPPED, faultKind: "page_fault", faultVa: fva, faultAccess: "read", faultPhase: "stage_read", committed: false };
        }
        rectBytes = rr.bytes;
      } else {
        stats.invalidArgRejects++;
        return { status: KWFEX_WINE_BLEND_ERR_INVALID_ARG, mode: "reject", reason: KWFEX_WINE_FM_REASON_INVALID_ARG, faultKind: "invalid_arg", faultVa: null, faultAccess: null, faultPhase: null, committed: false };
      }
      if (rectBytes.length !== req.numRects * 16) {
        stats.invalidArgRejects++;
        return { status: KWFEX_WINE_BLEND_ERR_INVALID_ARG, mode: "reject", reason: KWFEX_WINE_FM_REASON_INVALID_ARG, faultKind: "invalid_arg", faultVa: null, faultAccess: null, faultPhase: null, committed: false };
      }
    }

    const u8 = memU8();
    if (rectBytes.length > 0) {
      u8.set(rectBytes, rectsPtr);
      stats.copiedDescBytes += rectBytes.length;
    }
    const reqDv = new DataView(guestMemory.buffer, reqPtr, 136);
    reqDv.setUint32(0, req.magic >>> 0, true);
    reqDv.setUint32(4, req.version >>> 0, true);
    reqDv.setUint32(8, req.variant >>> 0, true);
    reqDv.setUint32(12, req.numRects >>> 0, true);
    reqDv.setBigUint64(16, rectsVa === null ? 0n : rectsVa, true);
    reqDv.setInt32(24, req.offsetX | 0, true);
    reqDv.setInt32(28, req.offsetY | 0, true);
    reqDv.setUint8(32, req.blendOp & 0xff);
    reqDv.setUint8(33, req.blendFlags & 0xff);
    reqDv.setUint8(34, req.sourceConstantAlpha & 0xff);
    reqDv.setUint8(35, req.alphaFormat & 0xff);
    reqDv.setUint32(36, (req.flags || 0) >>> 0, true);
    writeSurfaceToReq(reqDv, 40, req.dst);
    writeSurfaceToReq(reqDv, 88, req.src);
    stats.copiedDescBytes += 136;

    const status = ex.kwfex_wbfm_dispatch_req() >>> 0;
    const reason = ex.kwfex_wbfm_last_reason() >>> 0;

    if (status === KWFEX_WINE_BLEND_OK) {
      stats.fastmemSpanHits++;
      if (req.numRects > 0) stats.wasmBlendCommits++;
      return { status, mode: "fastmem", reason, faultKind: "none", faultVa: null, faultAccess: null, faultPhase: null, committed: req.numRects > 0 };
    }

    if (reason === KWFEX_WINE_FM_REASON_STALE_EPOCH) stats.epochRejects++;
    if (reason === KWFEX_WINE_FM_REASON_PERM_FAULT || reason === KWFEX_WINE_FM_REASON_PRIVATE_GUARD) {
      stats.permFaults++;
    }
    if (reason === KWFEX_WINE_FM_REASON_OVERLAP_VA || reason === KWFEX_WINE_FM_REASON_OVERLAP_MEM) {
      stats.overlapRejects++;
    }
    if (
      reason === KWFEX_WINE_FM_REASON_NONCONTIG ||
      reason === KWFEX_WINE_FM_REASON_UNMAPPED ||
      reason === KWFEX_WINE_FM_REASON_STALE_EPOCH
    ) {
      stats.fastmemMisses++;
    }

    /*
     * Per THUNK-FAULT-RESTART-1231: a FastMem fast-path miss (non-contiguous / unmapped /
     * stale epoch) selects checked Mixed MM staging on the SAME Wasm implementation BEFORE
     * effects — counted in mixedStagingCalls (NOT page_fault and NOT x86 fallback!).
     * Never mask permission faults, invalid args, or overlap/aliasing!
     */
    const eligibleForMixed =
      canFallback &&
      mixedHost &&
      mm &&
      status === KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED &&
      (reason === KWFEX_WINE_FM_REASON_NONCONTIG ||
       reason === KWFEX_WINE_FM_REASON_UNMAPPED ||
       reason === KWFEX_WINE_FM_REASON_STALE_EPOCH);

    if (eligibleForMixed) {
      const before = mixedHost.getStats();
      const mres = mixedHost.dispatchDetailed(req, mm);
      const after = mixedHost.getStats();
      stats.mixedStagedFallbacks++;
      stats.mixedStagingCalls++;
      stats.copiedPixelBytes += (after.bytesRead - before.bytesRead) + (after.bytesWritten - before.bytesWritten);
      if (mres.committed) stats.wasmBlendCommits++;
      else if (mres.faultKind === "page_fault") stats.pageFaultUnwinds++;
      else if (mres.faultKind === "invalid_arg") stats.invalidArgRejects++;
      else if (mres.faultKind === "unsupported") stats.unsupportedRejects++;
      else if (mres.faultKind === "internal") stats.internalErrors++;
      return {
        status: mres.status,
        mode: "mixed_fallback",
        reason,
        faultKind: mres.faultKind,
        faultVa: mres.faultVa,
        faultAccess: mres.faultAccess,
        faultPhase: mres.faultPhase,
        committed: mres.committed,
      };
    }

    let faultKind = "unsupported";
    if (status === KWFEX_WINE_BLEND_ERR_INVALID_ARG) {
      faultKind = "invalid_arg";
      stats.invalidArgRejects++;
    } else if (reason === KWFEX_WINE_FM_REASON_PERM_FAULT) {
      faultKind = "page_fault";
      stats.pageFaultUnwinds++;
    } else if (reason === KWFEX_WINE_FM_REASON_PRIVATE_GUARD) {
      faultKind = "internal";
      stats.internalErrors++;
    } else {
      stats.unsupportedRejects++;
    }

    return {
      status,
      mode: status === KWFEX_WINE_BLEND_ERR_GUEST_FAULT ? "fault" : (status === KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED ? "fallback" : "reject"),
      reason,
      faultKind,
      faultVa: null,
      faultAccess: reason === KWFEX_WINE_FM_REASON_PERM_FAULT ? "write" : null,
      faultPhase: reason === KWFEX_WINE_FM_REASON_PERM_FAULT ? "preflight_dst_write" : null,
      committed: false,
    };
  }

  function reset() {
    if (destroyed) return;
    ex.kwfex_wbfm_reset();
    if (mixedHost) mixedHost.reset();
  }

  function destroy() {
    if (destroyed) return;
    ex.kwfex_wbfm_reset();
    if (mixedHost) mixedHost.destroy();
    destroyed = true;
    fmInst = null;
    ex = null;
    mixedHost = null;
  }

  function getStats() {
    return {
      ...stats,
      privateEnd,
      destroyed,
      wasmCalls: destroyed ? 0 : (ex.kwfex_wbfm_call_count() >>> 0),
      wasmSpanHits: destroyed ? 0 : (ex.kwfex_wbfm_span_hits() >>> 0),
      wasmMisses: destroyed ? 0 : (ex.kwfex_wbfm_misses() >>> 0),
      wasmEpochRejects: destroyed ? 0 : (ex.kwfex_wbfm_epoch_rejects() >>> 0),
      wasmPermFaults: destroyed ? 0 : (ex.kwfex_wbfm_perm_faults() >>> 0),
      abiVersion: destroyed ? 0 : (ex.kwfex_wbfm_abi_version() >>> 0),
    };
  }

  return { setTlbEntries, invalidateEpoch, dispatch, reset, destroy, getStats };
}

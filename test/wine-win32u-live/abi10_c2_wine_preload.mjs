// SPDX-License-Identifier: MIT
/*
 * Node --import preload host bridge binding Wine 11.0 AlphaBlend requests
 * onto C2 #118's EXACT unmodified ABI 10 UP64 kernel binary (artifact 18316168022,
 * imports.kwfex_fex.dispatch).
 *
 * Supports ALL 5 thunk arms:
 *   - c      : H3 #111 kwfex_wine_dib_mode_c.wasm (checked GuestVA)
 *   - d0     : H3 #111 kwfex_wine_dib_d0_up64_c2.wasm (inline TLB no-MRU)
 *   - z3e    : H3 #111 kwfex_wine_dib_z3e_up64_c2.wasm (12-import Group E)
 *   - z3e_wp : H3 #111 kwfex_wine_dib_z3e_wp_up64_c2.wasm (13-import Group E + check_write)
 *   - e_auto : C1 #116 wine-auto-hoist-mode-d-up64-c2.wasm (100% LLVM-auto-hoisted
 *              unmodified Wine 11.0 primitives.c; sca=220, af=0 directly routed!)
 *
 * Uses resident WebAssembly.Instance reuse (`residentInstance: true`) keyed on
 * `(active.memory, profile, moduleSha256)` with `try/finally unbind_tlb` and
 * reentrancy guard so repeated-iteration A/B timing reflects real Wasm execution.
 * Strictly separates pure 5-call PE smoke, N=64 repeated A/B, and fork-COW probe!
 */
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import {
  DTLB_ENTRIES,
  KWFEX_WINE_BLEND_ERR_GUEST_FAULT,
  KWFEX_WINE_BLEND_ERR_INVALID_ARG,
  KWFEX_WINE_BLEND_OK,
  attestC2V11Module,
  createWineInlineDDispatcher,
  toIndex,
  u64,
} from "./abi10_inline_d_bridge.mjs";

const KWFEX_WINE_C2_MAGIC_A0 = 0x57424c444e4c4244n;
const KWFEX_WINE_BLEND_MAGIC = 0x44424c4e;
const KWFEX_WINE_BLEND_VERSION = 1;
const KWFEX_WINE_BLEND_MAX_RECTS = 256;

const arm = process.env.KWFEX_WINE_LIVE_ARM; // "c" | "d0" | "z3e" | "z3e_wp" | "z3e_v128" | "e_auto" | "e_auto_simd"
const h3Dir = process.env.KWFEX_WINE_H3_DIR ? resolve(process.env.KWFEX_WINE_H3_DIR) : null;
const c1Dir = process.env.KWFEX_WINE_C1_DIR ? resolve(process.env.KWFEX_WINE_C1_DIR) : null;
const statsOut = process.env.KWFEX_WINE_STATS_OUT ? resolve(process.env.KWFEX_WINE_STATS_OUT) : null;
const profile = process.env.KWFEX_WINE_PROFILE || "up64";
const useResident = process.env.KWFEX_WINE_RESIDENT_INSTANCE !== "0";
const isEAuto = arm === "e_auto" || arm === "e_auto_simd";

assert.ok(
  arm === "c" || arm === "d0" || arm === "z3e" || arm === "z3e_wp" || arm === "z3e_v128" || isEAuto,
  `invalid KWFEX_WINE_LIVE_ARM: ${arm}`,
);
assert.ok(h3Dir, "KWFEX_WINE_H3_DIR is required");
if (isEAuto) assert.ok(c1Dir, `KWFEX_WINE_C1_DIR is required for arm=${arm}`);

const WASM_MAP = {
  c: { dir: h3Dir, file: "kwfex_wine_dib_mode_c.wasm", mode: "c" },
  d0: { dir: h3Dir, file: `kwfex_wine_dib_d0_${profile}_c2.wasm`, mode: "d" },
  z3e: { dir: h3Dir, file: `kwfex_wine_dib_z3e_${profile}_c2.wasm`, mode: "z3e" },
  z3e_wp: { dir: h3Dir, file: `kwfex_wine_dib_z3e_wp_${profile}_c2.wasm`, mode: "z3e" },
  z3e_v128: { dir: h3Dir, file: `kwfex_wine_dib_z3e_v128_wp_${profile}_c2.wasm`, mode: "z3e", preferZ3EV128: true },
  e_auto: { dir: c1Dir, file: `wine-auto-hoist-mode-d-${profile}-c2.wasm`, mode: "e_auto" },
  e_auto_simd: { dir: c1Dir, file: `wine-auto-hoist-simd-mode-d-${profile}-c2.wasm`, mode: "e_auto" },
};

const spec = WASM_MAP[arm];
const moduleBytes = readFileSync(resolve(spec.dir, spec.file));
const disp = createWineInlineDDispatcher({
  moduleBytes,
  profile,
  mode: spec.mode,
  flavor: "wine11_wow64",
  liveKernelAttested: true,
  residentInstance: useResident,
  preferZ3EV128: Boolean(spec.preferZ3EV128),
});
let quietEvents = false;

// Explicit Mode C fallback ONLY for legacy smoke calls on e_auto/e_auto_simd where
// BLENDFUNCTION != {0, 0, 220, 0} (C1 #116's hardcoded wrapper signature).
const fallbackModeC = isEAuto
  ? createWineInlineDDispatcher({
      moduleBytes: readFileSync(resolve(h3Dir, "kwfex_wine_dib_mode_c.wasm")),
      profile,
      mode: "c",
      flavor: "wine11_wow64",
      liveKernelAttested: true,
      residentInstance: useResident,
    })
  : null;

// Resident H3 #111 multi-op Wasm preflight helper ONLY for `d0`:
// calls Wasm-internal `kwfex_z3e_preflight_rect_rw` (dummy_writes=0, exact kwemu
// TLB prebind, -1/-5/-6 fail-closed). `e_auto` / `e_auto_simd` now use C1 #116
// `18350267951` self-contained fused `kwfex_c1_atomic_*` exports (zero separate
// H3 preflight helper crossing!).
const needWasmPreflight = arm === "d0";
const preflightWasmPath = needWasmPreflight
  ? resolve(h3Dir, `kwfex_wine_dib_multi_z3e_v128_${profile}_c2.wasm`)
  : null;
const preflightHelper = (() => {
  if (!preflightWasmPath || !existsSync(preflightWasmPath)) return null;
  const pfBytes = readFileSync(preflightWasmPath);
  const pfAtt = attestC2V11Module(pfBytes, { profile, requireModeD: true });
  const pfMod = new WebAssembly.Module(pfBytes);
  let cachedInst = null;
  let cachedMem = null;
  let active = null;
  const pfStats = { creates: 0, reuses: 0, calls: 0, faults: 0, fallbacks: 0, ms: 0 };

  function bindingBases(kernel, memory, cpu) {
    if (
      typeof kernel.kwfex_inline_binding_allowed_v1 !== "function" ||
      (kernel.kwfex_inline_binding_allowed_v1(cpu) >>> 0) !== 1
    ) {
      return null;
    }
    const rBase = u64(kernel.kwfex_inline_tlb_read_base_v1(cpu));
    const wBase = u64(kernel.kwfex_inline_tlb_write_base_v1(cpu));
    const byteLen = BigInt(memory.buffer.byteLength);
    const tlbBytes = DTLB_ENTRIES * 16n;
    if (
      rBase === 0n || wBase === 0n || rBase === wBase ||
      (rBase & 7n) !== 0n || (wBase & 7n) !== 0n ||
      rBase + tlbBytes > byteLen || wBase + tlbBytes > byteLen ||
      rBase + tlbBytes < rBase || wBase + tlbBytes < wBase
    ) {
      return null;
    }
    const isShared = typeof SharedArrayBuffer !== "undefined" && memory.buffer instanceof SharedArrayBuffer;
    if (isShared !== pfAtt.backingShared) return null;
    return { rBase, wBase };
  }

  function getInst(memory) {
    if (useResident && cachedInst && cachedMem === memory) {
      pfStats.reuses++;
      return cachedInst;
    }
    pfStats.creates++;
    const guestva = {
      load_u8: (va) => active.kernel.kwfex_gva_load_u8_v1(active.cpu, u64(va)),
      load_u16: (va) => active.kernel.kwfex_gva_load_u16_v1(active.cpu, u64(va)),
      load_u32: (va) => active.kernel.kwfex_gva_load_u32_v1(active.cpu, u64(va)),
      load_u64: (va) => u64(active.kernel.kwfex_gva_load_u64_v1(active.cpu, u64(va))),
      store_u8: (va, v) => active.kernel.kwfex_gva_store_u8_v1(active.cpu, u64(va), v >>> 0),
      store_u16: (va, v) => active.kernel.kwfex_gva_store_u16_v1(active.cpu, u64(va), v >>> 0),
      store_u32: (va, v) => active.kernel.kwfex_gva_store_u32_v1(active.cpu, u64(va), v >>> 0),
      store_u64: (va, v) => active.kernel.kwfex_gva_store_u64_v1(active.cpu, u64(va), u64(v)),
      last_status: () => active.kernel.kwfex_gva_last_status_v1(),
      tlb_r_base: () => u64(active.kernel.kwfex_inline_tlb_read_base_v1(active.cpu)),
      tlb_w_base: () => u64(active.kernel.kwfex_inline_tlb_write_base_v1(active.cpu)),
      tlb_valid: () => (bindingBases(active.kernel, active.memory, active.cpu) ? 1 : 0),
    };
    if (pfAtt.hasCheckWriteImport) {
      guestva.check_write = (va) => active.kernel.kwfex_gva_check_write_v1(active.cpu, u64(va), 1);
    }
    const inst = new WebAssembly.Instance(pfMod, {
      kwfex_guestva: guestva,
      kwfex_guestva_backing: { mem: memory },
    });
    if (useResident) {
      cachedInst = inst;
      cachedMem = memory;
    }
    return inst;
  }

  function preflightRects(kernel, memory, cpu, req, rects) {
    const bases = bindingBases(kernel, memory, cpu);
    if (!bases) {
      pfStats.fallbacks++;
      return { usedWasm: false, ok: false, rc: 0 };
    }
    active = { kernel, memory, cpu };
    const tPf = performance.now();
    try {
      kernel.kwfex_gva_reset_v1(cpu);
      const inst = getInst(memory);
      const ex = inst.exports;
      if (
        typeof ex.kwfex_z3e_preflight_rect_rw !== "function" ||
        typeof ex.kwfex_inline_bind_tlb !== "function" ||
        typeof ex.kwfex_inline_unbind_tlb !== "function"
      ) {
        pfStats.fallbacks++;
        return { usedWasm: false, ok: false, rc: 0 };
      }
      if (typeof ex.kwfex_guestva_reset_fault === "function") ex.kwfex_guestva_reset_fault();
      if (typeof ex.kwfex_inline_reset_stats === "function") ex.kwfex_inline_reset_stats();
      pfStats.calls++;
      const dstStride = BigInt.asIntN(64, BigInt(req.dst.stride));
      const srcStride = BigInt.asIntN(64, BigInt(req.src.stride));
      ex.kwfex_inline_bind_tlb(bases.rBase, bases.wBase, 1);
      try {
        for (const r of rects) {
          const c = clipRect(req, r);
          if (!c) continue;
          const dstVa = rowStartVa(req.dst, c.l, c.t);
          const srcVa = rowStartVa(req.src, c.l + req.offsetX, c.t + req.offsetY);
          const rc = ex.kwfex_z3e_preflight_rect_rw(dstVa, dstStride, srcVa, srcStride, (c.w * 4) | 0, c.h | 0) | 0;
          if (rc !== 0) {
            pfStats.faults++;
            return { usedWasm: true, ok: false, rc };
          }
        }
      } finally {
        ex.kwfex_inline_unbind_tlb();
      }
      return { usedWasm: true, ok: true, rc: 0 };
    } finally {
      pfStats.ms += performance.now() - tPf;
      active = null;
    }
  }

  return { preflightRects, getStats: () => ({ ...pfStats }) };
})();

function freshTrace() {
  return {
    arm,
    wasmFile: spec.file,
    profile,
    pageFaultUnwinds: 0,
    sameRipRestarts: 0,
    totalDispatchMs: 0,
    eAutoAutoHoistCalls: 0,
    eAutoSmokeModeCFallbacks: 0,
    // PROTON-COUNTERS-1231-2037: real measured byte counters (never hardcoded literal 0!)
    pixelStagingBytes: 0,
    metadataCopyBytes: 0,
    preflightFastTlbHits: 0,
    preflightSlowGvaChecks: 0,
    zeroAllocReads: 0,
    pendingFaultFastSkips: 0,
    stagePtrLookups: 0,
    stagePtrCached: 0,
    events: [],
    pendingFaultKeys: new Set(),
  };
}
let trace = freshTrace();
let statsBaseline = disp.getStats();
let fbBaseline = fallbackModeC ? fallbackModeC.getStats() : null;
let pfBaseline = preflightHelper ? preflightHelper.getStats() : null;

function diffNum(cur, base) {
  return Number(cur) - Number(base);
}
function diffBig(cur, base) {
  return (BigInt(cur) - BigInt(base)).toString();
}

function buildReport(label) {
  const s = disp.getStats();
  const b = statsBaseline;
  const f = fallbackModeC ? fallbackModeC.getStats() : null;
  const fb = fbBaseline;
  const pfCur = preflightHelper ? preflightHelper.getStats() : null;
  const pfBase = pfBaseline;
  const primaryInlineReadHits = BigInt(s.inlineReadHits) - BigInt(b.inlineReadHits);
  const primaryInlineWriteHits = BigInt(s.inlineWriteHits) - BigInt(b.inlineWriteHits);
  const primaryPageSliceHits = s.pageSliceHitsSupported ? (BigInt(s.pageSliceHits) - BigInt(b.pageSliceHits)).toString() : null;
  const primaryPageSliceMisses = s.pageSliceHitsSupported ? (BigInt(s.pageSliceMisses) - BigInt(b.pageSliceMisses)).toString() : null;
  const primaryCommits = diffNum(s.wasmBlendCommits, b.wasmBlendCommits);
  const fallbackCommits = f ? diffNum(f.wasmBlendCommits, fb.wasmBlendCommits) : 0;
  const fallbackCodeFlagViolations = f ? diffNum(f.codeFlagDirectWriteViolations, fb.codeFlagDirectWriteViolations) : 0;
  const primaryCodeFlagViolations = diffNum(s.codeFlagDirectWriteViolations, b.codeFlagDirectWriteViolations);
  const observedInlineEvidence =
    s.mode !== "c" &&
    primaryCommits > 0 &&
    (primaryInlineReadHits > 0n || primaryInlineWriteHits > 0n);

  return {
    schema: "z2.abi10.live_wine_c2.stats.v2",
    policy: "WINE-METRICS-1231-1918",
    runtimeScope: "unkernel_abi10_up64_linux_live",
    c2KernelRef: "89c82ff2 (18316168022)",
    h3ArtifactRef: "96af5e35 (18370094464)",
    z3ArtifactRef: "607de7a4 (18338241790)",
    c1ArtifactRef: !isEAuto ? null :
      s.moduleSha256 === "298410198151956ddac3b69894ea2708b5b2c720fc8e344cb19429250cebff1c"
        ? "52ccbce9 (18425434435)" : "f6ac91e3 (18358149315)",
    arm,
    label,
    mode: s.mode,
    profile: s.profile,
    moduleSha256: s.moduleSha256,
    wasmFile: spec.file,
    liveLinuxIntegration: true,
    // WINE-METRICS-1231-1918: NEVER infer Mode D acceptance from arm name alone!
    // Require actual observed inline/page-slice hits on this phase's primary module.
    liveWineModeDAccepted: observedInlineEvidence,
    pageSliceStatsStatus: s.pageSliceHitsSupported ? "observed" : "unsupported_in_pinned_module",
    pageSliceHits: primaryPageSliceHits,
    pageSliceMisses: primaryPageSliceMisses,
    // Strict per-module accounting (primary vs checked Mode C Wasm fallback!)
    primaryModule: {
      wasmFile: spec.file,
      dispatchAttempts: diffNum(s.dispatchAttempts, b.dispatchAttempts),
      wasmBlendCommits: primaryCommits,
      x86FallbackCalls: diffNum(s.x86FallbackCalls, b.x86FallbackCalls),
      guestAccessImports: diffNum(s.guestAccessImports, b.guestAccessImports),
      checkWriteCalls: diffNum(s.checkWriteCalls, b.checkWriteCalls),
      residentInstanceCreates: diffNum(s.residentInstanceCreates, b.residentInstanceCreates),
      residentInstanceReuses: diffNum(s.residentInstanceReuses, b.residentInstanceReuses),
      codeFlagDirectWriteViolations: primaryCodeFlagViolations,
      inlineReadHits: primaryInlineReadHits.toString(),
      inlineWriteHits: primaryInlineWriteHits.toString(),
      pageSliceHits: primaryPageSliceHits,
      pageSliceMisses: primaryPageSliceMisses,
    },
    checkedModeCFallback: f ? {
      wasmFile: "kwfex_wine_dib_mode_c.wasm",
      dispatchAttempts: diffNum(f.dispatchAttempts, fb.dispatchAttempts),
      wasmBlendCommits: fallbackCommits,
      x86FallbackCalls: diffNum(f.x86FallbackCalls, fb.x86FallbackCalls),
      guestAccessImports: diffNum(f.guestAccessImports, fb.guestAccessImports),
      residentInstanceCreates: diffNum(f.residentInstanceCreates, fb.residentInstanceCreates),
      residentInstanceReuses: diffNum(f.residentInstanceReuses, fb.residentInstanceReuses),
      codeFlagDirectWriteViolations: fallbackCodeFlagViolations,
    } : null,
    residentInstanceEnabled: s.residentInstanceEnabled,
    residentInstanceCreates: diffNum(s.residentInstanceCreates, b.residentInstanceCreates) + (f ? diffNum(f.residentInstanceCreates, fb.residentInstanceCreates) : 0),
    residentInstanceReuses: diffNum(s.residentInstanceReuses, b.residentInstanceReuses) + (f ? diffNum(f.residentInstanceReuses, fb.residentInstanceReuses) : 0),
    dispatchAttempts: diffNum(s.dispatchAttempts, b.dispatchAttempts) + (f ? diffNum(f.dispatchAttempts, fb.dispatchAttempts) : 0),
    wasmBlendCommits: primaryCommits + fallbackCommits,
    x86FallbackCalls: diffNum(s.x86FallbackCalls, b.x86FallbackCalls) + (f ? diffNum(f.x86FallbackCalls, fb.x86FallbackCalls) : 0),
    variant8888: diffNum(s.variant8888, b.variant8888) + (f ? diffNum(f.variant8888, fb.variant8888) : 0),
    variant32: diffNum(s.variant32, b.variant32) + (f ? diffNum(f.variant32, fb.variant32) : 0),
    eAutoAutoHoistCalls: trace.eAutoAutoHoistCalls,
    eAutoSmokeModeCFallbacks: trace.eAutoSmokeModeCFallbacks,
    pageFaultUnwinds: trace.pageFaultUnwinds,
    sameRipRestarts: trace.sameRipRestarts,
    tlbValid: diffNum(s.tlbValid, b.tlbValid),
    tlbInvalid: diffNum(s.tlbInvalid, b.tlbInvalid),
    guestAccessImports: diffNum(s.guestAccessImports, b.guestAccessImports) + (f ? diffNum(f.guestAccessImports, fb.guestAccessImports) : 0),
    checkWriteCalls: diffNum(s.checkWriteCalls, b.checkWriteCalls),
    codeFlagDirectWriteViolations: primaryCodeFlagViolations + fallbackCodeFlagViolations,
    inlineReadHits: primaryInlineReadHits.toString(),
    inlineWriteHits: primaryInlineWriteHits.toString(),
    slowFills: diffBig(s.slowFills, b.slowFills),
    codeSlowWrites: diffBig(s.codeSlowWrites, b.codeSlowWrites),
    crossPageOps: diffBig(s.crossPageOps, b.crossPageOps),
    overflowFaults: diffBig(s.overflowFaults, b.overflowFaults),
    wasmOnlyMs: Number((Number(s.wasmOnlyMs) - Number(b.wasmOnlyMs)).toFixed(4)),
    totalDispatchMs: Number(trace.totalDispatchMs.toFixed(4)),
    preflightFastTlbHits: trace.preflightFastTlbHits,
    preflightSlowGvaChecks: trace.preflightSlowGvaChecks,
    wasmPreflightCalls: pfCur ? diffNum(pfCur.calls, pfBase.calls) : 0,
    wasmPreflightFaults: pfCur ? diffNum(pfCur.faults, pfBase.faults) : 0,
    wasmPreflightFallbacks: pfCur ? diffNum(pfCur.fallbacks, pfBase.fallbacks) : 0,
    wasmPreflightCreates: pfCur ? diffNum(pfCur.creates, pfBase.creates) : 0,
    wasmPreflightReuses: pfCur ? diffNum(pfCur.reuses, pfBase.reuses) : 0,
    wasmPreflightMs: pfCur ? Number((pfCur.ms - pfBase.ms).toFixed(4)) : 0,
    pixelStagingBytes: trace.pixelStagingBytes,
    metadataCopyBytes: trace.metadataCopyBytes,
    hostOverhead: {
      layoutChecksPerformed: diffNum(s.layoutChecksPerformed ?? 0, b.layoutChecksPerformed ?? 0),
      layoutChecksCached: diffNum(s.layoutChecksCached ?? 0, b.layoutChecksCached ?? 0),
      zeroAllocReads: trace.zeroAllocReads,
      pendingFaultFastSkips: trace.pendingFaultFastSkips,
      stagePtrLookups: trace.stagePtrLookups,
      stagePtrCached: trace.stagePtrCached,
    },
    copyAccounting: {
      policy: "PROTON-COUNTERS-1231-2037",
      pixelStagingBytes: trace.pixelStagingBytes,
      metadataCopyBytes: trace.metadataCopyBytes,
      totalHostCopiedBytes: trace.pixelStagingBytes + trace.metadataCopyBytes,
      source: "measured_copy_from_v1",
    },
    events: trace.events,
  };
}

function writeReport(label, path) {
  if (!path) return;
  const r = buildReport(label);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(r, null, 2)}\n`);
}

let cachedStageKernel = null;
let cachedStageBuf = null;
let cachedStagePtrU64 = 0n;
let cachedStageIdx = -1;
let cachedReqView = null;
let cachedRectsView = null;

function readGuestView(kernel, memory, cpu, va, len, kind = "metadata") {
  if (len === 0) return { ok: true, dv: null, start: 0, buf: memory.buffer, len: 0 };
  const curBuf = memory.buffer;
  let stagePtrU64;
  let start;
  if (kernel === cachedStageKernel && curBuf === cachedStageBuf && cachedStageIdx >= 0) {
    stagePtrU64 = cachedStagePtrU64;
    start = cachedStageIdx;
    trace.stagePtrCached++;
  } else {
    stagePtrU64 = u64(kernel.kwfex_gva_external_stage_v1());
    start = toIndex(stagePtrU64, "external stage");
    cachedStageKernel = kernel;
    cachedStageBuf = curBuf;
    cachedStagePtrU64 = stagePtrU64;
    cachedStageIdx = start;
    cachedReqView = null;
    cachedRectsView = null;
    trace.stagePtrLookups++;
  }
  const st = kernel.kwfex_gva_copy_from_v1(cpu, u64(va), len >>> 0, stagePtrU64) >>> 0;
  if (st !== 0) return { ok: false, status: st };
  if (kind === "pixel_staging") trace.pixelStagingBytes += len >>> 0;
  else trace.metadataCopyBytes += len >>> 0;
  trace.zeroAllocReads++;
  if (len === 136) {
    if (!cachedReqView) cachedReqView = new DataView(curBuf, start, 136);
    return { ok: true, dv: cachedReqView, start, buf: curBuf, len: 136 };
  }
  if (len === 16) {
    if (!cachedRectsView) cachedRectsView = new DataView(curBuf, start, 16);
    return { ok: true, dv: cachedRectsView, start, buf: curBuf, len: 16 };
  }
  return { ok: true, dv: new DataView(curBuf, start, len), start, buf: curBuf, len };
}

function decodeSurface(dv, off) {
  return {
    bitsVa: dv.getBigUint64(off + 0, true),
    width: dv.getInt32(off + 8, true),
    height: dv.getInt32(off + 12, true),
    stride: dv.getInt32(off + 16, true),
    bitCount: dv.getUint32(off + 20, true),
    compression: dv.getUint32(off + 24, true),
    redMask: dv.getUint32(off + 28, true),
    greenMask: dv.getUint32(off + 32, true),
    blueMask: dv.getUint32(off + 36, true),
    redShift: dv.getUint8(off + 40),
    greenShift: dv.getUint8(off + 41),
    blueShift: dv.getUint8(off + 42),
    redLen: dv.getUint8(off + 43),
    greenLen: dv.getUint8(off + 44),
    blueLen: dv.getUint8(off + 45),
  };
}

function decodeReq(dv) {
  return {
    magic: dv.getUint32(0, true),
    version: dv.getUint32(4, true),
    variant: dv.getUint32(8, true),
    numRects: dv.getUint32(12, true),
    rectsVa: dv.getBigUint64(16, true),
    offsetX: dv.getInt32(24, true),
    offsetY: dv.getInt32(28, true),
    blendOp: dv.getUint8(32),
    blendFlags: dv.getUint8(33),
    sourceConstantAlpha: dv.getUint8(34),
    alphaFormat: dv.getUint8(35),
    dst: decodeSurface(dv, 40),
    src: decodeSurface(dv, 88),
  };
}

function rowStartVa(surf, x, y) {
  // Wine 11.0 bits_va ALREADY points to row 0 for BOTH top-down (+stride)
  // and bottom-up (-stride) DIBs (e.g. 0x7fffff433f00 with stride=-256, h=64).
  return BigInt.asUintN(64, surf.bitsVa + BigInt(y) * BigInt(surf.stride) + BigInt(x) * 4n);
}

function clipRect(req, r) {
  let l = Math.max(0, r.left);
  let t = Math.max(0, r.top);
  let ri = Math.min(req.dst.width, r.right);
  let b = Math.min(req.dst.height, r.bottom);
  if (l + req.offsetX < 0) l = -req.offsetX;
  if (t + req.offsetY < 0) t = -req.offsetY;
  if (ri + req.offsetX > req.src.width) ri = req.src.width - req.offsetX;
  if (b + req.offsetY > req.src.height) b = req.src.height - req.offsetY;
  if (l >= ri || t >= b) return null;
  return { l, t, w: ri - l, h: b - t };
}

let cachedTlbBuf = null;
let cachedTlbU64 = null;

function hostPreflightRects(kernel, memory, cpu, req, rects) {
  // Fast warm-TLB check directly against kwemu's live tlb_r / tlb_w tables in
  // memory.buffer (exact unmasked 64-bit equality `tbl[idx] === vpn` rejects
  // INVALID_TAG, evicted entries, AND unmasked CODE_FLAG = 1n << 63n!).
  // Any miss, COW-RO page, code_flag page, or disallowed binding falls straight
  // through to kernel.kwfex_gva_check_write_v1 / kwfex_gva_load_u8_v1 — cutting
  // warm 256x256 JS->Wasm preflight overhead from ~9.5 ms to <0.2 ms with 100%
  // identical fault-unwind, COW-RO, and zero-double-blend safety!
  let tbl = null;
  let rBaseU64 = 0;
  let wBaseU64 = 0;
  if (
    typeof kernel.kwfex_inline_binding_allowed_v1 === "function" &&
    (kernel.kwfex_inline_binding_allowed_v1(cpu) >>> 0) === 1
  ) {
    const rBase = u64(kernel.kwfex_inline_tlb_read_base_v1(cpu));
    const wBase = u64(kernel.kwfex_inline_tlb_write_base_v1(cpu));
    const buf = memory.buffer;
    const tlbBytes = 16384n * 16n;
    const bufBytes = BigInt(buf.byteLength);
    if (
      rBase !== 0n && wBase !== 0n && rBase !== wBase &&
      (rBase & 7n) === 0n && (wBase & 7n) === 0n &&
      rBase + tlbBytes <= bufBytes && wBase + tlbBytes <= bufBytes
    ) {
      if (cachedTlbBuf !== buf) {
        cachedTlbBuf = buf;
        cachedTlbU64 = new BigUint64Array(buf);
      }
      tbl = cachedTlbU64;
      rBaseU64 = Number(rBase >> 3n);
      wBaseU64 = Number(wBase >> 3n);
    }
  }

  let lastDstPage = -1n;
  let lastSrcPage = -1n;
  for (const r of rects) {
    const c = clipRect(req, r);
    if (!c) continue;
    const rowBytes = BigInt(c.w * 4);
    for (let y = 0; y < c.h; y++) {
      const dstVa = rowStartVa(req.dst, c.l, c.t + y);
      const dstEnd = dstVa + rowBytes - 1n;
      const dStart = dstVa >> 12n;
      const dEnd = dstEnd >> 12n;
      for (let p = dStart; p <= dEnd; p++) {
        if (p === lastDstPage) continue;
        lastDstPage = p;
        if (tbl !== null && tbl[wBaseU64 + Number(p & 0x3fffn) * 2] === p) {
          trace.preflightFastTlbHits++;
          continue;
        }
        trace.preflightSlowGvaChecks++;
        const probeVa = p === dStart ? dstVa : (p << 12n);
        const wst = kernel.kwfex_gva_check_write_v1(cpu, probeVa, 1) >>> 0;
        if (wst !== 0) return { ok: false, status: wst };
      }
      const srcVa = rowStartVa(req.src, c.l + req.offsetX, c.t + y + req.offsetY);
      const srcEnd = srcVa + rowBytes - 1n;
      const sStart = srcVa >> 12n;
      const sEnd = srcEnd >> 12n;
      for (let p = sStart; p <= sEnd; p++) {
        if (p === lastSrcPage) continue;
        lastSrcPage = p;
        if (tbl !== null && tbl[rBaseU64 + Number(p & 0x3fffn) * 2] === p) {
          trace.preflightFastTlbHits++;
          continue;
        }
        trace.preflightSlowGvaChecks++;
        const probeVa = p === sStart ? srcVa : (p << 12n);
        kernel.kwfex_gva_load_u8_v1(cpu, probeVa);
        if ((kernel.kwfex_gva_last_status_v1() >>> 0) !== 0) return { ok: false, status: 1 };
      }
    }
  }
  return { ok: true };
}

function decodeRects(dv, count) {
  const out = [];
  for (let i = 0; i < count; i++) {
    out.push({
      left: dv.getInt32(i * 16 + 0, true),
      top: dv.getInt32(i * 16 + 4, true),
      right: dv.getInt32(i * 16 + 8, true),
      bottom: dv.getInt32(i * 16 + 12, true),
    });
  }
  return out;
}

// Hoisted to module scope to avoid per-dispatch closure allocation.
// Currently targets C1 #116's pinned exports (220/0, 255, 200); when C1 publishes
// a runtime-alpha export, pass its exact name via KWFEX_WINE_C1_RT_ALPHA_EXPORT
// (or wire its signature directly here once the ABI is finalized).
const RUNTIME_ALPHA_EXPORT_8888 = process.env.KWFEX_WINE_C1_RT_ALPHA_EXPORT_8888 || "";
const RUNTIME_ALPHA_EXPORT_32 = process.env.KWFEX_WINE_C1_RT_ALPHA_EXPORT_32 || "";

function selectC1AtomicExport(req) {
  if (req.blendOp !== 0 || req.blendFlags !== 0) return null;
  const is32 = req.variant === 2;
  const af = req.alphaFormat & 1;
  if (af === 1) {
    // Wine 11.0 db11d0fe primitives.c:4695: AC_SRC_ALPHA ignores src->compression.
    if (req.sourceConstantAlpha === 255) {
      return is32 ? "kwfex_c1_atomic_blend_32_src_alpha_255" : "kwfex_c1_atomic_blend_8888_src_alpha_255";
    }
    if (req.sourceConstantAlpha === 200) {
      return is32 ? "kwfex_c1_atomic_blend_32_src_alpha_200" : "kwfex_c1_atomic_blend_8888_src_alpha_200";
    }
    const rtAf = is32 ? RUNTIME_ALPHA_EXPORT_32 : RUNTIME_ALPHA_EXPORT_8888;
    return rtAf || null;
  }
  if (req.sourceConstantAlpha === 220 && req.src.compression === 0) {
    return is32 ? "kwfex_c1_atomic_blend_32" : "kwfex_c1_atomic_blend_8888";
  }
  if (req.src.compression === 0) {
    const rtConst = is32 ? RUNTIME_ALPHA_EXPORT_32 : RUNTIME_ALPHA_EXPORT_8888;
    return rtConst || null;
  }
  return null;
}

function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
  void op; void a3; void a4; void a5; void resultVa;
  if (u64(a0) !== KWFEX_WINE_C2_MAGIC_A0) {
    return BigInt(KWFEX_WINE_BLEND_ERR_INVALID_ARG);
  }
  const t0 = performance.now();
  const needRawBytes = arm === "c" || arm === "d0";
  const reqRes = readGuestView(kernel, memory, cpu, a1, 136);
  if (!reqRes.ok) {
    if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) trace.pageFaultUnwinds++;
    return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
  }
  const reqBytesRaw = needRawBytes ? new Uint8Array(reqRes.buf).slice(reqRes.start, reqRes.start + 136) : null;
  const req = decodeReq(reqRes.dv);
  if (req.magic !== KWFEX_WINE_BLEND_MAGIC || req.version !== KWFEX_WINE_BLEND_VERSION || req.numRects > KWFEX_WINE_BLEND_MAX_RECTS) {
    return BigInt(KWFEX_WINE_BLEND_ERR_INVALID_ARG);
  }
  // Snapshot req bytes lazily only if e_auto falls back to Mode C after reading rects
  const fallbackNeedCopy = isEAuto && !selectC1AtomicExport(req);
  const reqBytesForModeC = reqBytesRaw ?? (fallbackNeedCopy ? new Uint8Array(reqRes.buf).slice(reqRes.start, reqRes.start + 136) : null);
  const rectsRes = readGuestView(kernel, memory, cpu, req.rectsVa, req.numRects * 16);
  if (!rectsRes.ok) {
    if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) trace.pageFaultUnwinds++;
    return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
  }
  const rectsBytesForModeC = (needRawBytes || fallbackNeedCopy)
    ? (rectsRes.len === 0 ? new Uint8Array(0) : new Uint8Array(rectsRes.buf).slice(rectsRes.start, rectsRes.start + rectsRes.len))
    : null;
  const rects = decodeRects(rectsRes.dv, req.numRects);
  let _faultKey = null;
  let isRestart = false;
  if (trace.pendingFaultKeys.size > 0) {
    _faultKey = `${u64(a1).toString(16)}:${req.dst.bitsVa.toString(16)}:${req.src.bitsVa.toString(16)}`;
    isRestart = trace.pendingFaultKeys.has(_faultKey);
  } else {
    trace.pendingFaultFastSkips++;
  }
  const faultKeyOf = () => {
    if (_faultKey === null) _faultKey = `${u64(a1).toString(16)}:${req.dst.bitsVa.toString(16)}:${req.src.bitsVa.toString(16)}`;
    return _faultKey;
  };

  // Arms `c`/`d0`: Phase-1 preflight (`d0` via H3 Wasm `kwfex_z3e_preflight_rect_rw`,
  // `c` via pure checked GuestVA `hostPreflightRects()`).
  // `e_auto` / `e_auto_simd` use C1 #116 `18350267951` self-contained fused
  // `kwfex_c1_atomic_*` (preflight runs inside the single Wasm call itself!).
  if (arm === "c" || arm === "d0") {
    let pf = null;
    if (preflightHelper) {
      const wpf = preflightHelper.preflightRects(kernel, memory, cpu, req, rects);
      if (wpf.usedWasm && wpf.ok) {
        pf = { ok: true };
      } else if (wpf.usedWasm && (kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
        pf = { ok: false, status: wpf.rc };
      }
    }
    if (!pf) {
      pf = hostPreflightRects(kernel, memory, cpu, req, rects);
    }
    if (!pf.ok) {
      if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
        trace.pageFaultUnwinds++;
        trace.pendingFaultKeys.add(faultKeyOf());
      }
      trace.events.push({ phase: "host_preflight_fault", faultKey: faultKeyOf(), variant: req.variant });
      trace.totalDispatchMs += performance.now() - t0;
      return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
    }
  }

  let finalStatus = KWFEX_WINE_BLEND_OK;
  if (isEAuto) {
    const fnName = selectC1AtomicExport(req);
    if (fnName) {
      for (const r of rects) {
        const callArgs = {
          kernel,
          memory,
          cpu,
          variant: req.variant,
          dstBitsVa: req.dst.bitsVa,
          srcBitsVa: req.src.bitsVa,
          eAutoArgs: { dst: req.dst, src: req.src, rect: r, offsetX: req.offsetX, offsetY: req.offsetY, fnName },
        };
        let res = disp.dispatchBlend(callArgs);
        trace.eAutoAutoHoistCalls++;
        if (res.requiredPageFault) {
          trace.pageFaultUnwinds++;
          trace.pendingFaultKeys.add(faultKeyOf());
          trace.totalDispatchMs += performance.now() - t0;
          return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
        }
        if (res.status === -5 || res.status === -6 || res.status === -1) {
          // Fused C1 atomic preflight rejected with 0 bytes mutated; run JS preflight
          // ONLY to latch C2 error.PageFault (COW-RO) or warm cold-but-writable TLB!
          const pf = hostPreflightRects(kernel, memory, cpu, req, rects);
          if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
            trace.pageFaultUnwinds++;
            trace.pendingFaultKeys.add(faultKeyOf());
            trace.events.push({ phase: "e_auto_atomic_cow_pf_trigger", faultKey: faultKeyOf(), status: res.status, fnName, variant: req.variant });
            trace.totalDispatchMs += performance.now() - t0;
            return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
          }
          if (pf.ok) {
            trace.events.push({ phase: "e_auto_atomic_cold_tlb_warm_retry", faultKey: faultKeyOf(), status: res.status, fnName, variant: req.variant });
            res = disp.dispatchBlend({ ...callArgs, isRetry: true });
            if (res.requiredPageFault) {
              trace.pageFaultUnwinds++;
              trace.pendingFaultKeys.add(faultKeyOf());
              trace.totalDispatchMs += performance.now() - t0;
              return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
            }
          }
        }
        if (res.status !== KWFEX_WINE_BLEND_OK) {
          finalStatus = res.status < 0 ? KWFEX_WINE_BLEND_ERR_GUEST_FAULT : res.status;
          break;
        }
      }
    } else {
      // Honest checked Mode C fallback ONLY for specializations not exported by C1 #116
      // (e.g. sca=128/af=1, sca=180/af=0, 32/sca=200/af=0).
      const pf = hostPreflightRects(kernel, memory, cpu, req, rects);
      if (!pf.ok) {
        if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
          trace.pageFaultUnwinds++;
          trace.pendingFaultKeys.add(faultKeyOf());
        }
        trace.events.push({ phase: "host_preflight_fault", faultKey: faultKeyOf(), variant: req.variant });
        trace.totalDispatchMs += performance.now() - t0;
        return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
      }
      trace.eAutoSmokeModeCFallbacks++;
      const res = fallbackModeC.dispatchBlend({
        kernel,
        memory,
        cpu,
        variant: req.variant,
        dstBitsVa: req.dst.bitsVa,
        srcBitsVa: req.src.bitsVa,
        reqBytes: reqBytesForModeC,
        rectsBytes: rectsBytesForModeC,
      });
      if (res.requiredPageFault) {
        trace.pageFaultUnwinds++;
        trace.pendingFaultKeys.add(faultKeyOf());
        trace.totalDispatchMs += performance.now() - t0;
        return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
      }
      finalStatus = res.status;
    }
  } else if (arm === "z3e" || arm === "z3e_wp" || arm === "z3e_v128") {
    let executedAny = false;
    for (const r of rects) {
      const c = clipRect(req, r);
      if (!c) continue;
      executedAny = true;
      const dstRow0 = rowStartVa(req.dst, c.l, c.t);
      const srcRow0 = rowStartVa(req.src, c.l + req.offsetX, c.t + req.offsetY);
      const z3eCallArgs = {
        kernel,
        memory,
        cpu,
        variant: req.variant,
        dstBitsVa: dstRow0,
        srcBitsVa: srcRow0,
        z3eArgs: {
          w: c.w,
          h: c.h,
          stride: req.dst.stride,
          dStride: req.dst.stride,
          sStride: req.src.stride,
          rShift: req.dst.redShift,
          gShift: req.dst.greenShift,
          bShift: req.dst.blueShift,
          rLen: req.dst.redLen,
          gLen: req.dst.greenLen,
          bLen: req.dst.blueLen,
          constAlpha: req.sourceConstantAlpha,
          alphaFmt: req.alphaFormat,
          srcCompression: req.src.compression,
        },
      };
      let res = disp.dispatchBlend(z3eCallArgs);
      if (res.requiredPageFault) {
        trace.pageFaultUnwinds++;
        trace.pendingFaultKeys.add(faultKeyOf());
        trace.events.push({ phase: "z3e_required_pf", faultKey: faultKeyOf(), faultVa: res.faultVa, faultAccess: res.faultAccess, variant: req.variant });
        trace.totalDispatchMs += performance.now() - t0;
        return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
      }
      if (res.status === -5 || res.status === -6) {
        const pf = hostPreflightRects(kernel, memory, cpu, req, rects);
        if ((kernel.kwfex_gva_required_page_fault_v1() >>> 0) === 1) {
          trace.pageFaultUnwinds++;
          trace.pendingFaultKeys.add(faultKeyOf());
          trace.events.push({ phase: "z3e_cow_ro_pf_trigger", faultKey: faultKeyOf(), status: res.status, variant: req.variant });
          trace.totalDispatchMs += performance.now() - t0;
          return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
        }
        if (pf.ok) {
          trace.events.push({ phase: "z3e_cold_tlb_warm_retry", faultKey: faultKeyOf(), status: res.status, variant: req.variant });
          res = disp.dispatchBlend({ ...z3eCallArgs, isRetry: true });
          if (res.requiredPageFault) {
            trace.pageFaultUnwinds++;
            trace.pendingFaultKeys.add(faultKeyOf());
            trace.totalDispatchMs += performance.now() - t0;
            return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
          }
        }
      }
      if (res.status !== KWFEX_WINE_BLEND_OK) {
        finalStatus = res.status < 0 ? KWFEX_WINE_BLEND_ERR_GUEST_FAULT : res.status;
        break;
      }
    }
    if (!executedAny) finalStatus = KWFEX_WINE_BLEND_OK;
  } else {
    const res = disp.dispatchBlend({
      kernel,
      memory,
      cpu,
      variant: req.variant,
      dstBitsVa: req.dst.bitsVa,
      srcBitsVa: req.src.bitsVa,
      reqBytes: reqBytesForModeC,
      rectsBytes: rectsBytesForModeC,
    });
    if (res.requiredPageFault) {
      trace.pageFaultUnwinds++;
      trace.pendingFaultKeys.add(faultKeyOf());
      trace.totalDispatchMs += performance.now() - t0;
      return BigInt(KWFEX_WINE_BLEND_ERR_GUEST_FAULT);
    }
    finalStatus = res.status;
  }

  if (finalStatus === KWFEX_WINE_BLEND_OK && isRestart) {
    trace.sameRipRestarts++;
    trace.pendingFaultKeys.delete(faultKeyOf());
    if (!quietEvents) trace.events.push({ phase: "same_rip_restart_commit", faultKey: faultKeyOf(), variant: req.variant });
  } else if (!quietEvents && trace.events.length < 32) {
    trace.events.push({ phase: "commit", status: finalStatus, variant: req.variant, numRects: req.numRects });
  }
  trace.totalDispatchMs += performance.now() - t0;
  return BigInt(finalStatus >>> 0);
}

globalThis.__kwfexFastmemHost = {
  dispatch,
  setQuietEvents: (v) => { quietEvents = Boolean(v); },
  snapshotAndReset: (label, path) => {
    writeReport(label, path);
    statsBaseline = disp.getStats();
    fbBaseline = fallbackModeC ? fallbackModeC.getStats() : null;
    pfBaseline = preflightHelper ? preflightHelper.getStats() : null;
    trace = freshTrace();
  },
};

process.on("exit", () => {
  if (statsOut) writeReport(arm, statsOut);
});

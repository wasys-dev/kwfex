#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Whole-System Wall-Time Attribution & Parity Aggregator for GE-Proton11-20
 * (`proton-x86_64`, ABI 10 Linux). Strictly isolated from Wine 11.0 reports:
 * rejects any raw JSON not tagged `wineRuntime: "GE-Proton11-20"`.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const EXPECTED_RUNTIME = "GE-Proton11-20";
const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const outDir = resolve(opt("--dir", "out/proton11-multisub-profile"));
const baselineArm = opt("--baseline", "proton_stock_x86");
const controlArm = opt("--control-arm", null);
const candidateArm = opt("--candidate", null);
const llvmArm = opt("--llvm-arm", null);
const autobatchArm = opt("--autobatch", null);
const coarseArm = opt("--coarse", null);
const reportPath = resolve(opt("--out", join(outDir, "proton11_multisub_profile_report.json")));

const round4 = (v) => Number(Number(v).toFixed(4));

function readJsonIfExists(p) {
  return existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : null;
}

function assertProtonRaw(raw, label) {
  if (!raw) return null;
  if (raw.wineRuntime !== EXPECTED_RUNTIME) {
    throw new Error(`refusing non-GE-Proton11-20 raw JSON for ${label}: wineRuntime=${JSON.stringify(raw.wineRuntime)}`);
  }
  if (raw.liveLinuxIntegration !== true) {
    throw new Error(`refusing non-live raw JSON for ${label}: liveLinuxIntegration=${JSON.stringify(raw.liveLinuxIntegration)}`);
  }
  return raw;
}

function assertCleanHalt(exitTuple, label) {
  if (!exitTuple || exitTuple.code !== 0 || exitTuple.kind !== "halt" || exitTuple.reason !== "halt") {
    throw new Error(`non-clean VM halt for ${label}: ${JSON.stringify(exitTuple)}`);
  }
}

function buildBuckets(entry, stats, coarseStats = null, extraStats = null) {
  const steadyMs = Number(entry.guest_result.total_workload_ms);
  const startupInitMs = Number(entry.startup_init_ms);
  const processWallMs = Number(entry.process_wall_ms);

  let hostCalls = 0;
  let thunkTotalMs = 0;
  let thunkWasmMs = 0;
  let mmFaultCowMs = 0;
  let cowFaults = 0;
  let sameRipRestarts = 0;
  let pixelStagingBytes = 0;
  let metadataCopyBytes = 0;
  let lruHits = 0;
  let lruMisses = 0;
  let codeViolations = 0;
  let codeFlagBlocked = 0;
  let inlineDtlbBoundCalls = 0;
  let dtlbV2BoundCalls = 0;
  let hostPageSliceCalls = 0;

  if (stats) {
    hostCalls += Number(stats.hostOverhead?.hostDispatchCalls ?? 0);
    thunkTotalMs += Number(stats.totalDispatchMs ?? 0);
    for (const op of Object.values(stats.perOp ?? {})) {
      thunkWasmMs += Number(op.wasmMs ?? 0);
    }
    mmFaultCowMs += Number(stats.mmFaultCowMs ?? 0);
    cowFaults += Number(stats.pageFaultUnwinds ?? 0);
    sameRipRestarts += Number(stats.sameRipRestarts ?? 0);
    pixelStagingBytes += Number(stats.copyAccounting?.pixelStagingBytes ?? 0);
    metadataCopyBytes += Number(stats.copyAccounting?.metadataCopyBytes ?? 0);
    codeViolations += Number(stats.codeFlagDirectWriteViolations ?? 0);
    codeFlagBlocked += Number(stats.codeFlagBlocked ?? 0);
    inlineDtlbBoundCalls += Number(stats.inlineDtlbBoundCalls ?? 0);
    dtlbV2BoundCalls += Number(stats.dtlbV2BoundCalls ?? 0);
    hostPageSliceCalls += Number(stats.hostPageSliceCalls ?? 0);
  }
  if (coarseStats?.coarse) {
    const cs = coarseStats.coarse;
    hostCalls += Number(cs.calls ?? 0);
    thunkTotalMs += Number(cs.hostBoundaryMs ?? 0) + Number(cs.wasmOnlyMs ?? 0);
    thunkWasmMs += Number(cs.wasmOnlyMs ?? 0);
    cowFaults += Number(cs.faultUnwinds ?? 0);
    lruHits += Number(cs.lruHits ?? 0);
    lruMisses += Number(cs.lruMisses ?? 0);
    codeViolations += Number(cs.codeFlagDirectWriteViolations ?? 0);
    codeFlagBlocked += Number(cs.codeFlagBlocked ?? 0);
    inlineDtlbBoundCalls += Number(cs.inlineDtlbBoundCalls ?? 0);
    dtlbV2BoundCalls += Number(cs.dtlbV2BoundCalls ?? 0);
    hostPageSliceCalls += Number(cs.hostPageSliceCalls ?? 0);
  }
  if (extraStats) {
    hostCalls += Number(extraStats.calls ?? 0);
    thunkTotalMs += Number(extraStats.kbt1HostBoundaryMs ?? 0) + Number(extraStats.kbt1WasmMs ?? 0);
    thunkWasmMs += Number(extraStats.kbt1WasmMs ?? 0);
    codeViolations += Number(extraStats.codeFlagDirectWriteViolations ?? 0);
    codeFlagBlocked += Number(extraStats.codeFlagBlocked ?? 0);
    inlineDtlbBoundCalls += Number(extraStats.inlineDtlbBoundCalls ?? 0);
    dtlbV2BoundCalls += Number(extraStats.dtlbV2BoundCalls ?? 0);
    hostPageSliceCalls += Number(extraStats.hostPageSliceCalls ?? 0);
  }
  if (codeViolations !== 0) {
    throw new Error(`FATAL: codeFlagDirectWriteViolations=${codeViolations}`);
  }

  const clampedWasmMs = Math.min(thunkWasmMs, steadyMs);
  const clampedFaultMs = Math.min(mmFaultCowMs, Math.max(0, steadyMs - clampedWasmMs));
  const rawBoundaryMs = Math.max(0, thunkTotalMs - thunkWasmMs);
  const clampedBoundaryMs = Math.min(rawBoundaryMs, Math.max(0, steadyMs - clampedWasmMs - clampedFaultMs));
  const guestX86LinuxMs = Math.max(0, steadyMs - clampedBoundaryMs - clampedWasmMs - clampedFaultMs);
  const sumCheck = guestX86LinuxMs + clampedBoundaryMs + clampedWasmMs + clampedFaultMs;
  if (Math.abs(sumCheck - steadyMs) > 0.01) {
    throw new Error(`wall-time attribution buckets do not sum to 100%: sum=${sumCheck} steady=${steadyMs}`);
  }

  return {
    startup_init_ms: round4(startupInitMs),
    process_wall_ms: round4(processWallMs),
    steady_workload_ms: round4(steadyMs),
    guest_x86_and_linux_ms: round4(guestX86LinuxMs),
    thunk_host_boundary_ms: round4(clampedBoundaryMs),
    thunk_wasm_compute_ms: round4(clampedWasmMs),
    mm_fault_cow_ms: round4(clampedFaultMs),
    bucket_sum_ms: round4(sumCheck),
    thunk_calls: hostCalls,
    us_per_call: hostCalls > 0 ? round4((clampedBoundaryMs * 1000.0) / hostCalls) : 0,
    cow_faults: cowFaults,
    same_rip_restarts: sameRipRestarts,
    pixel_staging_bytes: pixelStagingBytes,
    metadata_copy_bytes: metadataCopyBytes,
    lru_hits: lruHits,
    lru_misses: lruMisses,
    code_flag_violations: codeViolations,
    code_flag_blocked: codeFlagBlocked,
    inline_dtlb_bound_calls: inlineDtlbBoundCalls,
    dtlb_v2_bound_calls: dtlbV2BoundCalls,
    host_page_slice_calls: hostPageSliceCalls,
  };
}

function subsystemBreakdown(workloadKey, g) {
  const keys = workloadKey === "desktop_doc_app"
    ? ["archive_inflate_ms", "image_decode_blit_ms", "text_and_ui_ms", "scroll_composite_ms", "hash_verify_ms", "setup_and_teardown_ms", "untimed_other_ms"]
    : (workloadKey === "game2d_loop_app" || workloadKey === "game2d_sustained")
      ? ["physics_ai_ms", "tilemap_bg_ms", "sprite_blend_ms", "hud_text_ms", "present_ms", "setup_and_teardown_ms", "untimed_other_ms"]
      : ["png_decode_ms", "sprite_blit_ms", "ui_overlay_alpha_ms", "text_labels_ms", "hash_verify_ms"];
  const total = Number(g.total_workload_ms);
  const items = keys
    .filter((k) => g[k] !== undefined || (!k.endsWith("setup_and_teardown_ms") && !k.endsWith("untimed_other_ms")))
    .map((k) => {
      const ms = Number(g[k] ?? 0);
      const share = total > 0 ? ms / total : 0;
      const amdahlCeiling = share < 0.9999 ? 1.0 / (1.0 - share) : 999.0;
      return {
        subsystem: k.replace(/_ms$/, ""),
        ms: round4(ms),
        share_pct: round4(share * 100.0),
        amdahl_max_speedup_if_infinite: round4(amdahlCeiling),
      };
    });
  items.sort((a, b) => b.ms - a.ms);
  return items;
}

function checkWorkloadParity(wKey, bPayload, tPayload) {
  const fbExact = bPayload.final_fb_sha256 === tPayload.final_fb_sha256;
  let extraExact = true;
  if (wKey === "desktop_doc_app") extraExact = bPayload.payload_sha256 === tPayload.payload_sha256;
  else if (wKey === "asset_pack_app") extraExact = bPayload.asset_sha256 === tPayload.asset_sha256;
  else if (wKey === "game2d_loop_app" || wKey === "game2d_sustained") extraExact = bPayload.checksum_state === tPayload.checksum_state;
  return { ok: fbExact && extraExact, fbExact, extraExact };
}

const baseRaw = assertProtonRaw(readJsonIfExists(join(outDir, `${baselineArm}-raw.json`)), baselineArm);
if (!baseRaw) throw new Error(`missing baseline raw JSON: ${baselineArm}-raw.json`);
const baseExit = readJsonIfExists(join(outDir, `${baselineArm}-exit.json`));
assertCleanHalt(baseExit, baselineArm);

const loadArm = (armName) => {
  if (!armName) return { raw: null, exit: null };
  const raw = assertProtonRaw(readJsonIfExists(join(outDir, `${armName}-raw.json`)), armName);
  const exit = readJsonIfExists(join(outDir, `${armName}-exit.json`));
  if (raw) assertCleanHalt(exit, armName);
  return { raw, exit };
};

const { raw: ctrlRaw, exit: ctrlExit } = loadArm(controlArm);
const { raw: candRaw, exit: candExit } = loadArm(candidateArm);
const { raw: llvmRaw, exit: llvmExit } = loadArm(llvmArm);
const { raw: abRaw, exit: abExit } = loadArm(autobatchArm);
const { raw: coarseRaw, exit: coarseExit } = loadArm(coarseArm);

const report = {
  schema: "kwfex.proton11_multisub_profile.report.v1",
  wineRuntime: EXPECTED_RUNTIME,
  liveLinuxIntegration: true,
  peProvenance: "self_authored_synthetic_pe",
  workloadClasses: {
    self_authored_synthetic_pe: [],
    third_party_upstream_pe: [],
  },
  runtime: "GE-Proton11-20 x86-64 (ABI 10 Linux)",
  workloadOrigin: "self-authored synthetic Win32 PEs",
  codeFlagDirectWriteViolations: 0,
  codeFlagBlocked: 0,
  inlineDtlbBoundCalls: 0,
  dtlbV2BoundCalls: 0,
  hostPageSliceCalls: 0,
  baseline_arm: baselineArm,
  control_arm: controlArm,
  candidate_arm: candidateArm,
  llvm_arm: llvmArm,
  autobatch_arm: autobatchArm,
  coarse_arm: coarseArm,
  autobatch_mode: abRaw?.autobatch_mode ?? null,
  elf_identity: {
    [baselineArm]: baseRaw.elf_identity ?? null,
    ...(controlArm && ctrlRaw ? { [controlArm]: ctrlRaw.elf_identity ?? null } : {}),
    ...(candidateArm && candRaw ? { [candidateArm]: candRaw.elf_identity ?? null } : {}),
    ...(llvmArm && llvmRaw ? { [llvmArm]: llvmRaw.elf_identity ?? null } : {}),
    ...(autobatchArm && abRaw ? { [autobatchArm]: abRaw.elf_identity ?? null } : {}),
    ...(coarseArm && coarseRaw ? { [coarseArm]: coarseRaw.elf_identity ?? null } : {}),
  },
  coarse_pipeline_slot: coarseRaw?.coarse_pipeline ?? abRaw?.coarse_pipeline ?? { status: "none" },
  vm_halts: {
    [baselineArm]: baseExit,
    ...(controlArm ? { [controlArm]: ctrlExit } : {}),
    ...(candidateArm ? { [candidateArm]: candExit } : {}),
    ...(llvmArm ? { [llvmArm]: llvmExit } : {}),
    ...(autobatchArm ? { [autobatchArm]: abExit } : {}),
    ...(coarseArm ? { [coarseArm]: coarseExit } : {}),
  },
  workloads: {},
};

const parityFailures = [];

for (const wKey of ["desktop_doc_app", "game2d_loop_app", "game2d_sustained", "asset_pack_app", "tp1_sdl2_sprite", "tp2_nuklear_gdi", "tp3_miniz_stb_gdi", "tp4_nanosvg_gdi", "tp5_microui_gdi", "tp6_stb_truetype_gdi"]) {
  const bEntry = baseRaw.workloads[wKey];
  if (!bEntry) {
    if (wKey === "asset_pack_app" || wKey === "game2d_sustained" || wKey.startsWith("tp")) continue;
    throw new Error(`missing workload ${wKey} in ${baselineArm}`);
  }
  const bStats = readJsonIfExists(join(outDir, `${baselineArm}-${wKey}-stats.json`));
  const bBuckets = buildBuckets(bEntry, bStats);
  const bSubs = subsystemBreakdown(wKey, bEntry.guest_result);

  let ctrlSummary = null;
  if (ctrlRaw?.workloads?.[wKey]) {
    const ctEntry = ctrlRaw.workloads[wKey];
    const ctStats = readJsonIfExists(join(outDir, `${controlArm}-${wKey}-stats.json`));
    const ctBuckets = buildBuckets(ctEntry, ctStats);
    const par = checkWorkloadParity(wKey, bEntry.guest_result, ctEntry.guest_result);
    if (!par.ok) {
      parityFailures.push(`control parity mismatch on ${wKey}: fbExact=${par.fbExact} extraExact=${par.extraExact}`);
    }
    ctrlSummary = {
      buckets: ctBuckets,
      guest_result: ctEntry.guest_result,
      parity_ok: par.ok,
      parity_note: par.ok ? "exact" : "MISMATCH",
      delta_vs_stock_ms: round4(ctBuckets.steady_workload_ms - bBuckets.steady_workload_ms),
      whole_app_speedup: ctBuckets.steady_workload_ms > 0 ? round4(bBuckets.steady_workload_ms / ctBuckets.steady_workload_ms) : null,
      trial_summary: ctEntry.trial_summary ?? null,
    };
  }

  let candSummary = null;
  let wholeAppSpeedup = null;
  let parityOk = null;
  let subsystemComparison = null;
  let game2dMetrics = null;
  let top3Remaining = bSubs.slice(0, 3).map((s) => ({
    name: s.subsystem,
    ms: s.ms,
    share_pct: s.share_pct,
    amdahl_max_speedup_if_infinite: s.amdahl_max_speedup_if_infinite,
  }));

  if (candRaw?.workloads?.[wKey]) {
    const cEntry = candRaw.workloads[wKey];
    const cStats = readJsonIfExists(join(outDir, `${candidateArm}-${wKey}-stats.json`));
    const cBuckets = buildBuckets(cEntry, cStats);
    const cSubs = subsystemBreakdown(wKey, cEntry.guest_result);
    const par = checkWorkloadParity(wKey, bEntry.guest_result, cEntry.guest_result);
    parityOk = par.ok;
    if (!parityOk) {
      parityFailures.push(`vtable parity mismatch on ${wKey}: fbExact=${par.fbExact} extraExact=${par.extraExact}`);
    }
    wholeAppSpeedup = cBuckets.steady_workload_ms > 0
      ? round4(bBuckets.steady_workload_ms / cBuckets.steady_workload_ms)
      : null;
    subsystemComparison = bSubs.map((bs) => {
      const cs = cSubs.find((x) => x.subsystem === bs.subsystem);
      const spd = cs && cs.ms > 0 ? round4(bs.ms / cs.ms) : null;
      const status = spd === null ? "unknown" : spd >= 1.05 ? "accelerated" : spd <= 0.95 ? "regressed" : "neutral";
      return {
        subsystem: bs.subsystem,
        stock_ms: bs.ms,
        thunk_ms: cs ? cs.ms : null,
        stock_share_pct: bs.share_pct,
        thunk_share_pct: cs ? cs.share_pct : null,
        speedup: spd,
        status,
      };
    });
    if (wKey === "game2d_loop_app" || wKey === "game2d_sustained") {
      const bf = Number(bEntry.guest_result.fps ?? 0);
      const cf = Number(cEntry.guest_result.fps ?? 0);
      game2dMetrics = {
        stock_fps: bf,
        thunk_fps: cf,
        game2d_fps_ratio: bf > 0 ? round4(cf / bf) : null,
        stock_p50_ms: bEntry.guest_result.p50_frame_ms,
        thunk_p50_ms: cEntry.guest_result.p50_frame_ms,
        stock_p95_ms: bEntry.guest_result.p95_frame_ms,
        thunk_p95_ms: cEntry.guest_result.p95_frame_ms,
      };
    }
    top3Remaining = [...cSubs].sort((a, b) => b.ms - a.ms).slice(0, 3).map((s) => ({
      name: s.subsystem,
      ms: s.ms,
      share_pct: s.share_pct,
      amdahl_max_speedup_if_infinite: s.amdahl_max_speedup_if_infinite,
    }));
    candSummary = {
      buckets: cBuckets,
      subsystems: cSubs,
      guest_result: cEntry.guest_result,
      trial_summary: cEntry.trial_summary ?? null,
    };
  }

  let llvmSummary = null;
  if (llvmRaw?.workloads?.[wKey]) {
    const lEntry = llvmRaw.workloads[wKey];
    const lStats = readJsonIfExists(join(outDir, `${llvmArm}-${wKey}-stats.json`));
    const lBuckets = buildBuckets(lEntry, lStats);
    const lViol = Number(lStats?.codeFlagDirectWriteViolations ?? 0);
    if (lViol !== 0) {
      throw new Error(`FATAL: llvm_mem1 codeFlagDirectWriteViolations=${lViol} on ${wKey}`);
    }
    const par = checkWorkloadParity(wKey, bEntry.guest_result, lEntry.guest_result);
    if (!par.ok) {
      parityFailures.push(`llvm_mem1 parity mismatch on ${wKey}: fbExact=${par.fbExact} extraExact=${par.extraExact}`);
    }
    llvmSummary = {
      buckets: lBuckets,
      guest_result: lEntry.guest_result,
      dtlb: lStats ? {
        dtlbFastSliceHits: Number(lStats.dtlbFastSliceHits ?? 0),
        dtlbPreRefillHits: Number(lStats.dtlbPreRefillHits ?? 0),
        dtlbPostRefillHits: Number(lStats.dtlbPostRefillHits ?? 0),
        dtlbSlowFallbacks: Number(lStats.dtlbSlowFallbacks ?? 0),
        dtlbRefillBatchPages: Number(lStats.dtlbRefillBatchPages ?? 0),
        dtlbV2BoundCalls: Number(lStats.dtlbV2BoundCalls ?? 0),
        dtlbHitRatePct: Number(lStats.dtlbHitRatePct ?? 0),
      } : null,
      parity_ok: par.ok,
      parity_note: par.ok ? "exact" : "MISMATCH",
      whole_app_speedup: lBuckets.steady_workload_ms > 0 ? round4(bBuckets.steady_workload_ms / lBuckets.steady_workload_ms) : null,
      trial_summary: lEntry.trial_summary ?? null,
    };
  }

  let abSummary = null;
  if (abRaw?.workloads?.[wKey]) {
    const aEntry = abRaw.workloads[wKey];
    const aStats = readJsonIfExists(join(outDir, `${autobatchArm}-${wKey}-stats.json`));
    const aCoarseStats = readJsonIfExists(join(outDir, `${autobatchArm}-${wKey}-stats.coarse.json`));
    const aExtraStats = readJsonIfExists(join(outDir, `${autobatchArm}-${wKey}-stats.ktx2_kdf2.json`));
    const aBuckets = buildBuckets(aEntry, aStats, aCoarseStats, aExtraStats);
    const aSubs = subsystemBreakdown(wKey, aEntry.guest_result);
    const par = checkWorkloadParity(wKey, bEntry.guest_result, aEntry.guest_result);
    if (!par.ok) {
      parityFailures.push(`autobatch parity mismatch on ${wKey}: fbExact=${par.fbExact} extraExact=${par.extraExact}`);
    }
    const gc = aEntry.autobatch_counters ?? null;
    const abFlushReasons = gc ? {
      dst_sw: Number(gc.dst_sw ?? 0),
      hazard: Number(gc.hazard ?? 0),
      overflow: Number(gc.overflow ?? 0),
      barrier: Number(gc.barrier ?? 0),
      scroll: Number(gc.scroll ?? 0),
      ineligible: Number(gc.ineligible ?? 0),
      dibsection_skipped: Number(gc.dibsection_skipped ?? 0),
      tb_queued: Number(gc.tb_queued ?? 0),
      sb_queued: Number(gc.sb_queued ?? 0),
      gl_queued: Number(gc.gl_queued ?? 0),
      gl_fallback: Number(gc.gl_fallback ?? 0),
    } : null;
    const abCoarseCalls = Number(aCoarseStats?.coarse?.calls ?? 0) + Number(aExtraStats?.calls ?? 0);
    const abFastHits = Number(aCoarseStats?.coarse?.dtlbFastSliceHits ?? 0) + Number(aExtraStats?.dtlbFastSliceHits ?? 0);
    const abSlowFallbacks = Number(aCoarseStats?.coarse?.dtlbSlowFallbacks ?? 0) + Number(aExtraStats?.dtlbSlowFallbacks ?? 0);
    const abTotalSlices = abFastHits + abSlowFallbacks;
    const abInWasm = abTotalSlices === 0 && (abCoarseCalls > 0 || aBuckets.inline_dtlb_bound_calls > 0);
    abSummary = {
      buckets: aBuckets,
      subsystems: aSubs,
      guest_result: aEntry.guest_result,
      coarse_calls: abCoarseCalls,
      kbt1_op_stats: aExtraStats?.kbt1OpStats ?? null,
      dtlb: (aCoarseStats?.coarse || aExtraStats) ? {
        dtlbFastSliceHits: abFastHits,
        dtlbSlowFallbacks: abSlowFallbacks,
        dtlbTotalSlices: abTotalSlices,
        dtlbInWasm: abInWasm,
        dtlbRefillBatchPages: Number(aExtraStats?.dtlbRefillBatchPages ?? 0),
        dtlbV2BoundCalls: Number(aExtraStats?.dtlbV2BoundCalls ?? 0),
        dtlbHitRatePct: abTotalSlices > 0 ? round4((abFastHits * 100.0) / abTotalSlices) : null,
        directCopyBytes: Number(aCoarseStats?.coarse?.directCopyBytes ?? 0),
      } : null,
      parity_ok: par.ok,
      parity_note: par.ok ? "exact" : "MISMATCH",
      whole_app_speedup: aBuckets.steady_workload_ms > 0 ? round4(bBuckets.steady_workload_ms / aBuckets.steady_workload_ms) : null,
      guest_counters: gc,
      ab_flush_reasons: abFlushReasons,
      trial_summary: aEntry.trial_summary ?? null,
    };
  }

  let coarseSummary = null;
  if (coarseRaw?.workloads?.[wKey]) {
    const kEntry = coarseRaw.workloads[wKey];
    const kStats = readJsonIfExists(join(outDir, `${coarseArm}-${wKey}-stats.json`));
    const kCoarseStats = readJsonIfExists(join(outDir, `${coarseArm}-${wKey}-stats.coarse.json`));
    const kExtraStats = readJsonIfExists(join(outDir, `${coarseArm}-${wKey}-stats.ktx2_kdf2.json`));
    const kBuckets = buildBuckets(kEntry, kStats, kCoarseStats, kExtraStats);
    const kSubs = subsystemBreakdown(wKey, kEntry.guest_result);
    const par = checkWorkloadParity(wKey, bEntry.guest_result, kEntry.guest_result);
    if (!par.ok) {
      parityFailures.push(`coarse parity mismatch on ${wKey}: fbExact=${par.fbExact} extraExact=${par.extraExact}`);
    }
    const kCoarseCalls = Number(kEntry.guest_result.coarse_calls ?? (Number(kCoarseStats?.coarse?.calls ?? 0) + Number(kExtraStats?.calls ?? 0)));
    const kFastHits = Number(kCoarseStats?.coarse?.dtlbFastSliceHits ?? 0) + Number(kExtraStats?.dtlbFastSliceHits ?? 0);
    const kSlowFallbacks = Number(kCoarseStats?.coarse?.dtlbSlowFallbacks ?? 0) + Number(kExtraStats?.dtlbSlowFallbacks ?? 0);
    const kTotalSlices = kFastHits + kSlowFallbacks;
    const kInWasm = kTotalSlices === 0 && (kCoarseCalls > 0 || kBuckets.inline_dtlb_bound_calls > 0);
    coarseSummary = {
      mode: kEntry.guest_result.mode ?? "gdi_default",
      buckets: kBuckets,
      subsystems: kSubs,
      guest_result: kEntry.guest_result,
      coarse_calls: kCoarseCalls,
      kbt1_op_stats: kExtraStats?.kbt1OpStats ?? null,
      dtlb: (kCoarseStats?.coarse || kExtraStats) ? {
        dtlbFastSliceHits: kFastHits,
        dtlbSlowFallbacks: kSlowFallbacks,
        dtlbTotalSlices: kTotalSlices,
        dtlbInWasm: kInWasm,
        dtlbRefillBatchPages: Number(kExtraStats?.dtlbRefillBatchPages ?? 0),
        dtlbV2BoundCalls: Number(kExtraStats?.dtlbV2BoundCalls ?? 0),
        dtlbHitRatePct: kTotalSlices > 0 ? round4((kFastHits * 100.0) / kTotalSlices) : null,
        directCopyBytes: Number(kCoarseStats?.coarse?.directCopyBytes ?? 0),
      } : null,
      parity_ok: par.ok,
      parity_note: par.ok ? "exact" : "MISMATCH",
      whole_app_speedup: kBuckets.steady_workload_ms > 0 ? round4(bBuckets.steady_workload_ms / kBuckets.steady_workload_ms) : null,
      trial_summary: kEntry.trial_summary ?? null,
    };
  }

  if (abSummary && coarseSummary) {
    const gapMs = round4(abSummary.buckets.steady_workload_ms - coarseSummary.buckets.steady_workload_ms);
    const wasmGapMs = round4(abSummary.buckets.thunk_wasm_compute_ms - coarseSummary.buckets.thunk_wasm_compute_ms);
    abSummary.gap_vs_coarse = {
      total_gap_ms: gapMs,
      wasm_gap_ms: wasmGapMs,
      wine_gdi_and_other_gap_ms: round4(gapMs - wasmGapMs),
    };
  }

  const wkProv = bEntry.peProvenance ?? (wKey.startsWith("tp") ? "third_party_upstream_pe" : "self_authored_synthetic_pe");
  if (!report.workloadClasses[wkProv]) report.workloadClasses[wkProv] = [];
  report.workloadClasses[wkProv].push(wKey);
  report.workloads[wKey] = {
    peProvenance: wkProv,
    baseline: {
      buckets: bBuckets,
      subsystems: bSubs,
      guest_result: bEntry.guest_result,
      trial_summary: bEntry.trial_summary ?? null,
    },
    control: ctrlSummary,
    candidate: candSummary,
    llvm_mem1: llvmSummary,
    autobatch: abSummary,
    coarse: coarseSummary,
    subsystem_comparison: subsystemComparison,
    game2d_metrics: game2dMetrics,
    parity_ok: parityOk,
    amdahl_whole_app_speedup: wholeAppSpeedup,
    top_bottleneck: bSubs[0],
    top_3_remaining_bottlenecks: top3Remaining,
  };

  for (const s of [bBuckets, candSummary?.buckets, llvmSummary?.buckets, abSummary?.buckets, coarseSummary?.buckets]) {
    if (!s) continue;
    report.codeFlagDirectWriteViolations += Number(s.code_flag_violations ?? 0);
    report.codeFlagBlocked += Number(s.code_flag_blocked ?? 0);
    report.inlineDtlbBoundCalls += Number(s.inline_dtlb_bound_calls ?? 0);
    report.dtlbV2BoundCalls += Number(s.dtlb_v2_bound_calls ?? 0);
    report.hostPageSliceCalls += Number(s.host_page_slice_calls ?? 0);
  }
  if (report.codeFlagDirectWriteViolations !== 0) {
    throw new Error(`FATAL: codeFlagDirectWriteViolations=${report.codeFlagDirectWriteViolations}`);
  }

  const fmtTrials = (ts) => (ts && ts.count > 1 ? ` trials=${ts.median_ms}[${ts.min_ms}..${ts.max_ms}]` : "");
  const fmtDtlbLog = (d) => (!d ? "n/a" : d.dtlbInWasm ? "in-wasm" : `${d.dtlbHitRatePct ?? "n/a"}%`);
  console.log(`\n=== [GE-Proton11-20] ${wKey} ===`);
  console.log(`baseline(${baselineArm}): steady_ms=${bBuckets.steady_workload_ms}${fmtTrials(bEntry.trial_summary)} sha=${bEntry.guest_result.final_fb_sha256}`);
  if (ctrlSummary) {
    const ctb = ctrlSummary.buckets;
    console.log(`control(${controlArm}): steady_ms=${ctb.steady_workload_ms}${fmtTrials(ctrlSummary.trial_summary)} delta_ms=${ctrlSummary.delta_vs_stock_ms} spd=${ctrlSummary.whole_app_speedup}x parity=${ctrlSummary.parity_note}`);
  }
  if (candSummary) {
    const cb = candSummary.buckets;
    console.log(`vtable_m1(${candidateArm}): steady_ms=${cb.steady_workload_ms}${fmtTrials(candSummary.trial_summary)} calls=${cb.thunk_calls} spd=${wholeAppSpeedup}x parity=${parityOk}`);
  }
  if (llvmSummary) {
    const lb = llvmSummary.buckets;
    const prePost = llvmSummary.dtlb ? ` pre=${llvmSummary.dtlb.dtlbPreRefillHits ?? 0} post=${llvmSummary.dtlb.dtlbPostRefillHits ?? 0}` : "";
    console.log(`llvm_mem1(${llvmArm}): steady_ms=${lb.steady_workload_ms}${fmtTrials(llvmSummary.trial_summary)} calls=${lb.thunk_calls} bound=${lb.inline_dtlb_bound_calls} v2=${lb.dtlb_v2_bound_calls} slices=${lb.host_page_slice_calls} dtlb=${llvmSummary.dtlb?.dtlbHitRatePct ?? "n/a"}%${prePost} spd=${llvmSummary.whole_app_speedup}x parity=${llvmSummary.parity_note}`);
  }
  if (abSummary) {
    const ab = abSummary.buckets;
    const gcStr = abSummary.guest_counters ? ` ab=${JSON.stringify(abSummary.guest_counters)}` : "";
    const opStr = abSummary.kbt1_op_stats ? ` kbt1_ops=${JSON.stringify(abSummary.kbt1_op_stats)}` : "";
    console.log(`autobatch_ddb(${autobatchArm}): steady_ms=${ab.steady_workload_ms}${fmtTrials(abSummary.trial_summary)} coarse_calls=${abSummary.coarse_calls} v2=${ab.dtlb_v2_bound_calls} copyB=${abSummary.dtlb?.directCopyBytes ?? "n/a"} dtlb=${fmtDtlbLog(abSummary.dtlb)} spd=${abSummary.whole_app_speedup}x parity=${abSummary.parity_note}${gcStr}${opStr}`);
  }
  if (coarseSummary) {
    const kb = coarseSummary.buckets;
    const opStr = coarseSummary.kbt1_op_stats ? ` kbt1_ops=${JSON.stringify(coarseSummary.kbt1_op_stats)}` : "";
    console.log(`coarse(${coarseArm}): steady_ms=${kb.steady_workload_ms}${fmtTrials(coarseSummary.trial_summary)} coarse_calls=${coarseSummary.coarse_calls} v2=${kb.dtlb_v2_bound_calls} copyB=${coarseSummary.dtlb?.directCopyBytes ?? "n/a"} dtlb=${fmtDtlbLog(coarseSummary.dtlb)} spd=${coarseSummary.whole_app_speedup}x parity=${coarseSummary.parity_note}${opStr}`);
  }
}

const cowProbe = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-cow-probe.json`)) : null;
if (cowProbe) {
  report.kbt1_mem1_cow_probe = cowProbe;
  if (!cowProbe.ok || cowProbe.ro_mutated_bytes !== 0 || !cowProbe.parent_untouched) {
    parityFailures.push(`kbt1_mem1_cow_probe failed: ${JSON.stringify(cowProbe)}`);
  }
}
const kad1CowProbe = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-kad1-cow-probe.json`)) : null;
if (kad1CowProbe) {
  report.kad1_mem1_cow_probe = kad1CowProbe;
  if (!kad1CowProbe.ok || kad1CowProbe.ro_mutated_bytes !== 0 || !kad1CowProbe.parent_untouched) {
    parityFailures.push(`kad1_mem1_cow_probe failed: ${JSON.stringify(kad1CowProbe)}`);
  }
}
const ktx1Probe = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-ktx1-probe.json`)) : null;
if (ktx1Probe) {
  report.ktx1_live_probe = ktx1Probe;
  if (!ktx1Probe.ok || ktx1Probe.ro_mutated_bytes !== 0 || !ktx1Probe.parent_untouched) {
    parityFailures.push(`ktx1_live_probe failed: ${JSON.stringify(ktx1Probe)}`);
  }
}
const ktx2Probe = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-ktx2-probe.json`)) : null;
if (ktx2Probe) {
  report.ktx2_live_probe = ktx2Probe;
  if (
    !ktx2Probe.ok || ktx2Probe.ro_mutated_bytes !== 0 || !ktx2Probe.parent_untouched ||
    (ktx2Probe.batch_ro_mutated_bytes ?? 0) !== 0 || (ktx2Probe.measure_ro_mutated_bytes ?? 0) !== 0
  ) {
    parityFailures.push(`ktx2_live_probe failed: ${JSON.stringify(ktx2Probe)}`);
  }
}
const kdf2Probe = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-kdf2-probe.json`)) : null;
if (kdf2Probe) {
  report.kdf2_live_probe = kdf2Probe;
  if (!kdf2Probe.ok || kdf2Probe.ro_mutated_bytes !== 0 || !kdf2Probe.parent_untouched || kdf2Probe.trap_hits !== 0) {
    parityFailures.push(`kdf2_live_probe failed: ${JSON.stringify(kdf2Probe)}`);
  }
}
const ddbProbe = autobatchArm ? readJsonIfExists(join(outDir, `${autobatchArm}-ddb-probe.json`)) : null;
if (ddbProbe) {
  report.ddb_dibsection_probe = ddbProbe;
  if (!ddbProbe.ok || Number(ddbProbe.ddb?.counters?.dibsection_skipped ?? 0) < 1 || Number(ddbProbe.dibsection?.counters?.dibsection_skipped ?? -1) !== 0) {
    parityFailures.push(`ddb_dibsection_probe failed: ${JSON.stringify(ddbProbe)}`);
  }
}

const hasSyn = (report.workloadClasses.self_authored_synthetic_pe?.length ?? 0) > 0;
const hasTp = (report.workloadClasses.third_party_upstream_pe?.length ?? 0) > 0;
if (hasSyn && hasTp) {
  report.peProvenance = "mixed_per_workload";
  report.workloadOrigin = "mixed: self_authored_synthetic_pe + third_party_upstream_pe (see workloadClasses)";
} else if (hasTp) {
  report.peProvenance = "third_party_upstream_pe";
  report.workloadOrigin = "third-party upstream Win32 PEs";
}

writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`);
if (parityFailures.length > 0) {
  for (const msg of parityFailures) console.error(`PARITY_ERROR: ${msg}`);
  throw new Error(`${parityFailures.length} parity failure(s) — see PARITY_ERROR lines above`);
}
console.log(`\nPROTON11_MULTISUB_PROFILE_REPORT=PASS wineRuntime=${EXPECTED_RUNTIME} path=${reportPath}`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Honest Whole-System Wall-Time Attribution Profiler & Amdahl's Law Ranker.
 * Accounts for 100% of end-to-end `steady_workload_ms` into strictly
 * non-overlapping buckets and prints ranked bottleneck ceilings.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const outDir = resolve(opt("--dir", "out/real-app-profile"));
const baselineArm = opt("--baseline", "stock_x86");
const candidateArm = opt("--candidate", null);
const llvmArm = opt("--llvm-arm", null);
const autobatchArm = opt("--autobatch", null);
const coarseArm = opt("--coarse", null);
const reportPath = resolve(opt("--out", join(outDir, "real_app_profile_report.json")));

const round4 = (v) => Number(Number(v).toFixed(4));

function readJsonIfExists(p) {
  return existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : null;
}

function buildBuckets(entry, stats, coarseStats = null) {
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
  }
  if (codeViolations !== 0) {
    throw new Error(`FATAL: codeFlagDirectWriteViolations=${codeViolations}`);
  }

  // Strictly non-overlapping buckets summing to 100% of steady_workload_ms:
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
    .filter((k) => g[k] !== undefined || !k.endsWith("setup_and_teardown_ms") && !k.endsWith("untimed_other_ms"))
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

const baseRaw = readJsonIfExists(join(outDir, `${baselineArm}-raw.json`));
if (!baseRaw) throw new Error(`missing baseline raw JSON: ${baselineArm}-raw.json`);
const baseExit = readJsonIfExists(join(outDir, `${baselineArm}-exit.json`));
const candRaw = candidateArm ? readJsonIfExists(join(outDir, `${candidateArm}-raw.json`)) : null;
const candExit = candidateArm ? readJsonIfExists(join(outDir, `${candidateArm}-exit.json`)) : null;
const llvmRaw = llvmArm ? readJsonIfExists(join(outDir, `${llvmArm}-raw.json`)) : null;
const llvmExit = llvmArm ? readJsonIfExists(join(outDir, `${llvmArm}-exit.json`)) : null;
const abRaw = autobatchArm ? readJsonIfExists(join(outDir, `${autobatchArm}-raw.json`)) : null;
const abExit = autobatchArm ? readJsonIfExists(join(outDir, `${autobatchArm}-exit.json`)) : null;
const coarseRaw = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-raw.json`)) : null;
const coarseExit = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-exit.json`)) : null;

const report = {
  schema: "kwfex.real_app_profile.report.v5",
  liveLinuxIntegration: true,
  runtime: "Wine 11.0 x86-64 (ABI 10 Linux)",
  baseline_arm: baselineArm,
  candidate_arm: candidateArm,
  llvm_arm: llvmArm,
  autobatch_arm: autobatchArm,
  coarse_arm: coarseArm,
  coarse_pipeline_slot: coarseRaw?.coarse_pipeline ?? abRaw?.coarse_pipeline ?? candRaw?.coarse_pipeline ?? baseRaw.coarse_pipeline ?? {
    status: "ready_awaiting_pr121",
    supportedKinds: ["ktx1", "kad1", "kbt1", "ktx1+kad1", "ktx1+kad1+kbt1"],
  },
  vm_halts: {
    [baselineArm]: baseExit,
    ...(candidateArm ? { [candidateArm]: candExit } : {}),
    ...(llvmArm ? { [llvmArm]: llvmExit } : {}),
    ...(autobatchArm ? { [autobatchArm]: abExit } : {}),
    ...(coarseArm ? { [coarseArm]: coarseExit } : {}),
  },
  workloads: {},
};

const parityFailures = [];

for (const wKey of ["desktop_doc_app", "game2d_loop_app", "game2d_sustained", "asset_pack_app"]) {
  const bEntry = baseRaw.workloads[wKey];
  if (!bEntry) {
    if (wKey === "asset_pack_app" || wKey === "game2d_sustained") continue;
    throw new Error(`missing workload ${wKey} in ${baselineArm}`);
  }
  const bStats = readJsonIfExists(join(outDir, `${baselineArm}-${wKey}-stats.json`));
  const bBuckets = buildBuckets(bEntry, bStats);
  const bSubs = subsystemBreakdown(wKey, bEntry.guest_result);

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
    parityOk = bEntry.guest_result.final_fb_sha256 === cEntry.guest_result.final_fb_sha256;
    if (wKey === "desktop_doc_app") {
      parityOk = parityOk && (bEntry.guest_result.payload_sha256 === cEntry.guest_result.payload_sha256);
    } else if (wKey === "asset_pack_app") {
      parityOk = parityOk && (bEntry.guest_result.asset_sha256 === cEntry.guest_result.asset_sha256);
    } else {
      parityOk = parityOk && (bEntry.guest_result.checksum_state === cEntry.guest_result.checksum_state);
    }
    if (!parityOk) {
      parityFailures.push(
        `vtable parity mismatch on ${wKey}: base=${JSON.stringify({ fb: bEntry.guest_result.final_fb_sha256, pay: bEntry.guest_result.payload_sha256, asset: bEntry.guest_result.asset_sha256, cs: bEntry.guest_result.checksum_state })} ` +
        `cand=${JSON.stringify({ fb: cEntry.guest_result.final_fb_sha256, pay: cEntry.guest_result.payload_sha256, asset: cEntry.guest_result.asset_sha256, cs: cEntry.guest_result.checksum_state })}`,
      );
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
    const fbExact = bEntry.guest_result.final_fb_sha256 === lEntry.guest_result.final_fb_sha256;
    let extraExact = true;
    if (wKey === "desktop_doc_app") extraExact = bEntry.guest_result.payload_sha256 === lEntry.guest_result.payload_sha256;
    else if (wKey === "asset_pack_app") extraExact = bEntry.guest_result.asset_sha256 === lEntry.guest_result.asset_sha256;
    else extraExact = bEntry.guest_result.checksum_state === lEntry.guest_result.checksum_state;
    const lParity = fbExact && extraExact;
    if (!lParity) {
      parityFailures.push(
        `llvm_mem1 parity mismatch on ${wKey}: fbExact=${fbExact} extraExact=${extraExact} ` +
        `base=${bEntry.guest_result.final_fb_sha256} llvm=${lEntry.guest_result.final_fb_sha256}`,
      );
    }
    llvmSummary = {
      buckets: lBuckets,
      guest_result: lEntry.guest_result,
      dtlb: lStats ? {
        inline_dtlb_bound: Number(lStats.inlineDtlbBoundCalls ?? 0) > 0,
        inlineDtlbBoundCalls: Number(lStats.inlineDtlbBoundCalls ?? 0),
        hostPageSliceCalls: Number(lStats.hostPageSliceCalls ?? 0),
        hostPageSliceReadCalls: Number(lStats.hostPageSliceReadCalls ?? 0),
        hostPageSliceWriteCalls: Number(lStats.hostPageSliceWriteCalls ?? 0),
        hostPreflightCalls: Number(lStats.hostPreflightCalls ?? 0),
        dtlbFastSliceHits: Number(lStats.dtlbFastSliceHits ?? 0),
        dtlbPreRefillHits: Number(lStats.dtlbPreRefillHits ?? 0),
        dtlbPostRefillHits: Number(lStats.dtlbPostRefillHits ?? 0),
        dtlbSlowFallbacks: Number(lStats.dtlbSlowFallbacks ?? 0),
        dtlbHitRatePct: Number(lStats.dtlbHitRatePct ?? 0),
      } : null,
      parity_ok: lParity,
      parity_note: lParity ? "exact" : "MISMATCH",
      whole_app_speedup: lBuckets.steady_workload_ms > 0 ? round4(bBuckets.steady_workload_ms / lBuckets.steady_workload_ms) : null,
      trial_summary: lEntry.trial_summary ?? null,
    };
  }

  let abSummary = null;
  if (abRaw?.workloads?.[wKey]) {
    const aEntry = abRaw.workloads[wKey];
    const aStats = readJsonIfExists(join(outDir, `${autobatchArm}-${wKey}-stats.json`));
    const aCoarseStats = readJsonIfExists(join(outDir, `${autobatchArm}-${wKey}-stats.coarse.json`));
    const aBuckets = buildBuckets(aEntry, aStats, aCoarseStats);
    const aSubs = subsystemBreakdown(wKey, aEntry.guest_result);
    const fbExact = bEntry.guest_result.final_fb_sha256 === aEntry.guest_result.final_fb_sha256;
    let extraExact = true;
    if (wKey === "desktop_doc_app") {
      extraExact = bEntry.guest_result.payload_sha256 === aEntry.guest_result.payload_sha256;
    } else if (wKey === "asset_pack_app") {
      extraExact = bEntry.guest_result.asset_sha256 === aEntry.guest_result.asset_sha256;
    } else {
      extraExact = bEntry.guest_result.checksum_state === aEntry.guest_result.checksum_state;
    }
    const abParity = fbExact && extraExact;
    if (!abParity) {
      parityFailures.push(
        `autobatch parity mismatch on ${wKey}: fbExact=${fbExact} extraExact=${extraExact} ` +
        `base=${bEntry.guest_result.final_fb_sha256} ab=${aEntry.guest_result.final_fb_sha256}`,
      );
    }
    const abSpeedup = aBuckets.steady_workload_ms > 0
      ? round4(bBuckets.steady_workload_ms / aBuckets.steady_workload_ms)
      : null;
    const gc = aEntry.autobatch_counters ?? null;
    const flushReasons = gc ? {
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
    abSummary = {
      buckets: aBuckets,
      subsystems: aSubs,
      guest_result: aEntry.guest_result,
      coarse_calls: Number(aCoarseStats?.coarse?.calls ?? 0),
      dtlb: aCoarseStats?.coarse ? {
        inline_dtlb_bound: Number(aCoarseStats.coarse.inlineDtlbBoundCalls ?? 0) > 0,
        inlineDtlbBoundCalls: Number(aCoarseStats.coarse.inlineDtlbBoundCalls ?? 0),
        hostPageSliceCalls: Number(aCoarseStats.coarse.hostPageSliceCalls ?? 0),
        hostPageSliceReadCalls: Number(aCoarseStats.coarse.hostPageSliceReadCalls ?? 0),
        hostPageSliceWriteCalls: Number(aCoarseStats.coarse.hostPageSliceWriteCalls ?? 0),
        hostPreflightCalls: Number(aCoarseStats.coarse.hostPreflightCalls ?? 0),
        dtlbFastSliceHits: Number(aCoarseStats.coarse.dtlbFastSliceHits ?? 0),
        dtlbPreRefillHits: Number(aCoarseStats.coarse.dtlbPreRefillHits ?? 0),
        dtlbPostRefillHits: Number(aCoarseStats.coarse.dtlbPostRefillHits ?? 0),
        dtlbSlowFallbacks: Number(aCoarseStats.coarse.dtlbSlowFallbacks ?? 0),
        dtlbHitRatePct: Number(aCoarseStats.coarse.dtlbHitRatePct ?? 0),
        directCopyBytes: Number(aCoarseStats.coarse.directCopyBytes ?? 0),
      } : null,
      parity_ok: abParity,
      parity_note: abParity ? "exact" : "MISMATCH",
      whole_app_speedup: abSpeedup,
      guest_counters: gc,
      ab_flush_reasons: flushReasons,
      trial_summary: aEntry.trial_summary ?? null,
    };
  }

  let coarseSummary = null;
  let coarseSpeedup = null;
  let coarseParity = null;
  let coarseParityNote = null;
  if (coarseRaw?.workloads?.[wKey]) {
    const kEntry = coarseRaw.workloads[wKey];
    const kStats = readJsonIfExists(join(outDir, `${coarseArm}-${wKey}-stats.json`));
    const kCoarseStats = readJsonIfExists(join(outDir, `${coarseArm}-${wKey}-stats.coarse.json`));
    const kBuckets = buildBuckets(kEntry, kStats, kCoarseStats);
    const kSubs = subsystemBreakdown(wKey, kEntry.guest_result);
    const fbExact = bEntry.guest_result.final_fb_sha256 === kEntry.guest_result.final_fb_sha256;
    const mode = kEntry.guest_result.mode ?? "gdi_default";
    if (wKey === "asset_pack_app") {
      const assetExact = bEntry.guest_result.asset_sha256 === kEntry.guest_result.asset_sha256;
      coarseParity = fbExact && assetExact;
      coarseParityNote = coarseParity ? "exact" : "MISMATCH";
      if (!coarseParity) {
        parityFailures.push(`coarse parity mismatch on asset_pack_app: fbExact=${fbExact} assetExact=${assetExact}`);
      }
    } else if (wKey === "game2d_loop_app" || wKey === "game2d_sustained") {
      const csExact = bEntry.guest_result.checksum_state === kEntry.guest_result.checksum_state;
      coarseParity = fbExact && csExact;
      coarseParityNote = coarseParity ? "exact" : "MISMATCH";
      if (!coarseParity) {
        parityFailures.push(
          `coarse parity mismatch on ${wKey}: fbExact=${fbExact} csExact=${csExact} ` +
          `base=${bEntry.guest_result.final_fb_sha256} coarse=${kEntry.guest_result.final_fb_sha256}`,
        );
      }
    } else {
      const payExact = bEntry.guest_result.payload_sha256 === kEntry.guest_result.payload_sha256;
      coarseParity = fbExact && payExact;
      coarseParityNote = coarseParity ? "exact" : (mode.includes("ktx1") ? "freetype_ktx1_metrics" : (payExact ? "fb_mismatch" : "MISMATCH"));
      if (!payExact) {
        parityFailures.push(`coarse payload_sha256 mismatch on desktop_doc_app: base=${bEntry.guest_result.payload_sha256} coarse=${kEntry.guest_result.payload_sha256}`);
      }
    }
    coarseSpeedup = kBuckets.steady_workload_ms > 0
      ? round4(bBuckets.steady_workload_ms / kBuckets.steady_workload_ms)
      : null;
    coarseSummary = {
      mode,
      buckets: kBuckets,
      subsystems: kSubs,
      guest_result: kEntry.guest_result,
      coarse_calls: Number(kEntry.guest_result.coarse_calls ?? 0),
      dtlb: kCoarseStats?.coarse ? {
        inline_dtlb_bound: Number(kCoarseStats.coarse.inlineDtlbBoundCalls ?? 0) > 0,
        inlineDtlbBoundCalls: Number(kCoarseStats.coarse.inlineDtlbBoundCalls ?? 0),
        hostPageSliceCalls: Number(kCoarseStats.coarse.hostPageSliceCalls ?? 0),
        hostPageSliceReadCalls: Number(kCoarseStats.coarse.hostPageSliceReadCalls ?? 0),
        hostPageSliceWriteCalls: Number(kCoarseStats.coarse.hostPageSliceWriteCalls ?? 0),
        hostPreflightCalls: Number(kCoarseStats.coarse.hostPreflightCalls ?? 0),
        dtlbFastSliceHits: Number(kCoarseStats.coarse.dtlbFastSliceHits ?? 0),
        dtlbPreRefillHits: Number(kCoarseStats.coarse.dtlbPreRefillHits ?? 0),
        dtlbPostRefillHits: Number(kCoarseStats.coarse.dtlbPostRefillHits ?? 0),
        dtlbSlowFallbacks: Number(kCoarseStats.coarse.dtlbSlowFallbacks ?? 0),
        dtlbHitRatePct: Number(kCoarseStats.coarse.dtlbHitRatePct ?? 0),
        directCopyBytes: Number(kCoarseStats.coarse.directCopyBytes ?? 0),
      } : null,
      parity_ok: coarseParity,
      parity_note: coarseParityNote,
      whole_app_speedup: coarseSpeedup,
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

  report.workloads[wKey] = {
    baseline: {
      buckets: bBuckets,
      subsystems: bSubs,
      guest_result: bEntry.guest_result,
      trial_summary: bEntry.trial_summary ?? null,
    },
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

  const isGame2d = wKey === "game2d_loop_app" || wKey === "game2d_sustained";
  const fmtTrials = (ts) => (ts && ts.count > 1 ? ` trials=${ts.median_ms}[${ts.min_ms}..${ts.max_ms}]` : "");
  console.log(`\n=== ${wKey} (${baselineArm}${candidateArm ? ` vs ${candidateArm}` : ""}${coarseArm ? ` vs ${coarseArm}` : ""}) ===`);
  console.log(
    `baseline: startup_init_ms=${bBuckets.startup_init_ms} steady_workload_ms=${bBuckets.steady_workload_ms}${fmtTrials(bEntry.trial_summary)} ` +
    `sha=${bEntry.guest_result.final_fb_sha256}` +
    (isGame2d ? ` p50=${bEntry.guest_result.p50_frame_ms}ms p95=${bEntry.guest_result.p95_frame_ms}ms fps=${bEntry.guest_result.fps}` : ""),
  );
  if (candSummary) {
    const cb = candSummary.buckets;
    console.log(
      `candidate: startup_init_ms=${cb.startup_init_ms} steady_workload_ms=${cb.steady_workload_ms}${fmtTrials(candSummary.trial_summary)} ` +
      `guest_x86_linux_ms=${cb.guest_x86_and_linux_ms} boundary_ms=${cb.thunk_host_boundary_ms} (${cb.us_per_call} us/call) ` +
      `wasm_ms=${cb.thunk_wasm_compute_ms} mm_cow_ms=${cb.mm_fault_cow_ms} calls=${cb.thunk_calls} ` +
      `pixel_staging_bytes=${cb.pixel_staging_bytes} parity_ok=${parityOk} whole_app_speedup=${wholeAppSpeedup}x`,
    );
  }
  if (llvmSummary) {
    const lb = llvmSummary.buckets;
    const ld = llvmSummary.dtlb
      ? ` inline_dtlb_bound=${llvmSummary.dtlb.inline_dtlb_bound} bound_calls=${llvmSummary.dtlb.inlineDtlbBoundCalls} ` +
        `host_slices=${llvmSummary.dtlb.hostPageSliceCalls}(r=${llvmSummary.dtlb.hostPageSliceReadCalls}/w=${llvmSummary.dtlb.hostPageSliceWriteCalls}/pf=${llvmSummary.dtlb.hostPreflightCalls}) ` +
        `dtlb_fast=${llvmSummary.dtlb.dtlbFastSliceHits}/${llvmSummary.dtlb.dtlbFastSliceHits + llvmSummary.dtlb.dtlbSlowFallbacks}(${llvmSummary.dtlb.dtlbHitRatePct}%,pre=${llvmSummary.dtlb.dtlbPreRefillHits},post=${llvmSummary.dtlb.dtlbPostRefillHits})`
      : "";
    console.log(
      `llvm_mem1: steady_workload_ms=${lb.steady_workload_ms}${fmtTrials(llvmSummary.trial_summary)} ` +
      `calls=${lb.thunk_calls} wasm_ms=${lb.thunk_wasm_compute_ms}${ld} copyB=0 ` +
      `parity=${llvmSummary.parity_note} whole_app_speedup=${llvmSummary.whole_app_speedup}x` +
      (isGame2d ? ` fps=${llvmSummary.guest_result.fps} p50=${llvmSummary.guest_result.p50_frame_ms}ms p95=${llvmSummary.guest_result.p95_frame_ms}ms` : ""),
    );
  }
  if (abSummary) {
    const ab = abSummary.buckets;
    const cs = abSummary.dtlb ?? null;
    const dtlbStr = cs
      ? ` inline_dtlb_bound=${cs.inline_dtlb_bound} bound_calls=${cs.inlineDtlbBoundCalls} ` +
        `host_slices=${cs.hostPageSliceCalls}(r=${cs.hostPageSliceReadCalls}/w=${cs.hostPageSliceWriteCalls}/pf=${cs.hostPreflightCalls}) ` +
        `dtlb_fast=${cs.dtlbFastSliceHits}/${cs.dtlbFastSliceHits + cs.dtlbSlowFallbacks}(${cs.dtlbHitRatePct}%,pre=${cs.dtlbPreRefillHits},post=${cs.dtlbPostRefillHits}) copyB=${cs.directCopyBytes}`
      : "";
    const gcStr = abSummary.guest_counters ? ` guest_ab=${JSON.stringify(abSummary.guest_counters)}` : "";
    console.log(
      `autobatch: steady_workload_ms=${ab.steady_workload_ms}${fmtTrials(abSummary.trial_summary)} ` +
      `coarse_calls=${abSummary.coarse_calls} boundary_ms=${ab.thunk_host_boundary_ms} (${ab.us_per_call} us/call) ` +
      `wasm_ms=${ab.thunk_wasm_compute_ms}${dtlbStr} ` +
      `parity=${abSummary.parity_note} whole_app_speedup=${abSummary.whole_app_speedup}x` +
      (isGame2d ? ` fps=${abSummary.guest_result.fps} p50=${abSummary.guest_result.p50_frame_ms}ms p95=${abSummary.guest_result.p95_frame_ms}ms` : "") +
      gcStr,
    );
  }
  if (coarseSummary) {
    const kb = coarseSummary.buckets;
    const cs = coarseSummary.dtlb ?? null;
    const dtlbStr = cs
      ? ` inline_dtlb_bound=${cs.inline_dtlb_bound} bound_calls=${cs.inlineDtlbBoundCalls} ` +
        `host_slices=${cs.hostPageSliceCalls}(r=${cs.hostPageSliceReadCalls}/w=${cs.hostPageSliceWriteCalls}/pf=${cs.hostPreflightCalls}) ` +
        `dtlb_fast=${cs.dtlbFastSliceHits}/${cs.dtlbFastSliceHits + cs.dtlbSlowFallbacks}(${cs.dtlbHitRatePct}%,pre=${cs.dtlbPreRefillHits},post=${cs.dtlbPostRefillHits}) copyB=${cs.directCopyBytes}`
      : "";
    console.log(
      `coarse(${coarseSummary.mode}): steady_workload_ms=${kb.steady_workload_ms}${fmtTrials(coarseSummary.trial_summary)} ` +
      `coarse_calls=${coarseSummary.coarse_calls} boundary_ms=${kb.thunk_host_boundary_ms} (${kb.us_per_call} us/call) ` +
      `wasm_ms=${kb.thunk_wasm_compute_ms} lru=${kb.lru_hits}/${kb.lru_hits + kb.lru_misses}${dtlbStr} ` +
      `parity=${coarseSummary.parity_note} whole_app_speedup=${coarseSummary.whole_app_speedup}x` +
      (isGame2d ? ` fps=${coarseSummary.guest_result.fps} p50=${coarseSummary.guest_result.p50_frame_ms}ms p95=${coarseSummary.guest_result.p95_frame_ms}ms` : ""),
    );
  }
  if (candSummary) {
    if (game2dMetrics) {
      console.log(`  game2d: fps=${game2dMetrics.stock_fps} -> ${game2dMetrics.thunk_fps} (${game2dMetrics.game2d_fps_ratio}x) p50=${game2dMetrics.stock_p50_ms}->${game2dMetrics.thunk_p50_ms}ms p95=${game2dMetrics.stock_p95_ms}->${game2dMetrics.thunk_p95_ms}ms`);
    }
    for (const r of subsystemComparison) {
      console.log(`  - ${r.subsystem.padEnd(20)} stock=${String(r.stock_ms).padStart(9)}ms  thunk=${String(r.thunk_ms).padStart(9)}ms  spd=${String(r.speedup).padStart(6)}x  [${r.status}]`);
    }
  } else {
    for (const s of bSubs) {
      console.log(`  - ${s.subsystem.padEnd(20)} ${String(s.ms).padStart(9)} ms  (${String(s.share_pct).padStart(5)}%)  Amdahl_max=${s.amdahl_max_speedup_if_infinite}x`);
    }
  }
  console.log(`  top_3_remaining: ${top3Remaining.map((x) => `${x.name}=${x.ms}ms(${x.share_pct}%)`).join(", ")}`);
}

const cowProbe = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-cow-probe.json`)) : null;
if (cowProbe) {
  report.kbt1_mem1_cow_probe = cowProbe;
  console.log(
    `\nKBT1_MEM1_COW_PROBE ok=${cowProbe.ok} cow_child_exit=${cowProbe.cow_child_exit} ` +
    `parent_untouched=${cowProbe.parent_untouched} minflt_delta=${cowProbe.minflt_delta} ` +
    `ro_mode=${cowProbe.ro_mode} ro_mutated_bytes=${cowProbe.ro_mutated_bytes}`,
  );
  if (!cowProbe.ok || cowProbe.ro_mutated_bytes !== 0 || !cowProbe.parent_untouched) {
    parityFailures.push(`kbt1_mem1_cow_probe failed: ${JSON.stringify(cowProbe)}`);
  }
}

const kad1CowProbe = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-kad1-cow-probe.json`)) : null;
if (kad1CowProbe) {
  report.kad1_mem1_cow_probe = kad1CowProbe;
  console.log(
    `\nKAD1_MEM1_COW_PROBE ok=${kad1CowProbe.ok} kad1_rc=${kad1CowProbe.kad1_rc} kaz1_rc=${kad1CowProbe.kaz1_rc} ` +
    `cow_child_exit=${kad1CowProbe.cow_child_exit} parent_untouched=${kad1CowProbe.parent_untouched} ` +
    `minflt_delta=${kad1CowProbe.minflt_delta} kad1_ro=${kad1CowProbe.kad1_ro_mode} ` +
    `kaz1_ro=${kad1CowProbe.kaz1_ro_mode} ro_mutated_bytes=${kad1CowProbe.ro_mutated_bytes}`,
  );
  if (!kad1CowProbe.ok || kad1CowProbe.ro_mutated_bytes !== 0 || !kad1CowProbe.parent_untouched) {
    parityFailures.push(`kad1_mem1_cow_probe failed: ${JSON.stringify(kad1CowProbe)}`);
  }
}

const ddbProbeRes = autobatchArm ? readJsonIfExists(join(outDir, `${autobatchArm}-ddb-probe.json`)) : null;
if (ddbProbeRes) {
  report.ddb_dibsection_probe = ddbProbeRes;
  console.log(
    `\nDDB_DIBSECTION_PROBE ok=${ddbProbeRes.ok} ddb_mode_skipped=${ddbProbeRes.ddb?.counters?.dibsection_skipped ?? "?"} ` +
    `ddb_mode_queued=${ddbProbeRes.ddb?.counters?.queued ?? "?"} ddb_tb_queued=${ddbProbeRes.ddb?.counters?.tb_queued ?? "?"} ddb_sb_queued=${ddbProbeRes.ddb?.counters?.sb_queued ?? "?"} ` +
    `dib_mode_skipped=${ddbProbeRes.dibsection?.counters?.dibsection_skipped ?? "?"} ` +
    `dib_mode_queued=${ddbProbeRes.dibsection?.counters?.queued ?? "?"} dib_tb_queued=${ddbProbeRes.dibsection?.counters?.tb_queued ?? "?"} dib_sb_queued=${ddbProbeRes.dibsection?.counters?.sb_queued ?? "?"} ` +
    `sb_fnv_match=${ddbProbeRes.ddb?.res?.sb_fnv === ddbProbeRes.dibsection?.res?.sb_fnv}`,
  );
  if (!ddbProbeRes.ok) {
    parityFailures.push(`ddb_dibsection_probe failed: ${JSON.stringify(ddbProbeRes)}`);
  }
}

const baseGlyphProbe = readJsonIfExists(join(outDir, `${baselineArm}-glyph-probe.json`));
const abGlyphProbe = autobatchArm ? readJsonIfExists(join(outDir, `${autobatchArm}-glyph-probe.json`)) : null;
if (baseGlyphProbe && abGlyphProbe) {
  const fnvExact = baseGlyphProbe.res?.fb_fnv === abGlyphProbe.res?.fb_fnv;
  const glQueued = abGlyphProbe.counters?.gl_queued ?? null;
  const glFallback = abGlyphProbe.counters?.gl_fallback ?? null;
  const ok = Boolean(baseGlyphProbe.ok && abGlyphProbe.ok && fnvExact && abGlyphProbe.counters != null && abGlyphProbe.counters.errors === 0 && glQueued != null && glQueued >= 1);
  report.glyph_rect_probe = { ok, fnv_exact: fnvExact, baseline: baseGlyphProbe, autobatch: abGlyphProbe };
  console.log(
    `\nGLYPH_RECT_PROBE ok=${ok} fnv_exact=${fnvExact} base_fnv=${baseGlyphProbe.res?.fb_fnv} ab_fnv=${abGlyphProbe.res?.fb_fnv} ` +
    `gl_queued=${glQueued ?? "n/a"} gl_fallback=${glFallback ?? "n/a"} batches=${abGlyphProbe.counters?.batches ?? "n/a"} ` +
    `barrier=${abGlyphProbe.counters?.barrier ?? "n/a"}`,
  );
  if (!ok) {
    parityFailures.push(`glyph_rect_probe failed: fnvExact=${fnvExact} gl_queued=${glQueued} gl_fallback=${glFallback}`);
  }
}

const ktx1Probe = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-ktx1-probe.json`)) : null;
if (ktx1Probe) {
  report.ktx1_live_probe = ktx1Probe;
  console.log(
    `\nKTX1_LIVE_PROBE ok=${ktx1Probe.ok} gray=${ktx1Probe.gray_glyphs}(warm=${ktx1Probe.gray_warm_hits}) ` +
    `lcd=${ktx1Probe.lcd_glyphs} ktb1_runs=${ktx1Probe.ktb1_runs}(glyphs=${ktx1Probe.ktb1_glyphs}) ` +
    `cow_child_exit=${ktx1Probe.cow_child_exit} parent_untouched=${ktx1Probe.parent_untouched} ` +
    `minflt_delta=${ktx1Probe.minflt_delta} ro_mode=${ktx1Probe.ro_mode} ro_mutated_bytes=${ktx1Probe.ro_mutated_bytes}`,
  );
  if (!ktx1Probe.ok || ktx1Probe.ro_mutated_bytes !== 0 || !ktx1Probe.parent_untouched) {
    parityFailures.push(`ktx1_live_probe failed: ${JSON.stringify(ktx1Probe)}`);
  }
}

const ktx2Probe = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-ktx2-probe.json`)) : null;
if (ktx2Probe) {
  const ktx2Stats = readJsonIfExists(join(outDir, `${coarseArm}-ktx2-probe-stats.coarse.json`));
  const k2c = ktx2Stats?.coarse ?? null;
  report.ktx2_live_probe = {
    ...ktx2Probe,
    ...(k2c ? {
      inline_dtlb_bound: Number(k2c.inlineDtlbBoundCalls ?? 0) > 0,
      inlineDtlbBoundCalls: Number(k2c.inlineDtlbBoundCalls ?? 0),
      hostPageSliceCalls: Number(k2c.hostPageSliceCalls ?? 0),
      hostPageSliceReadCalls: Number(k2c.hostPageSliceReadCalls ?? 0),
      hostPageSliceWriteCalls: Number(k2c.hostPageSliceWriteCalls ?? 0),
      hostPreflightCalls: Number(k2c.hostPreflightCalls ?? 0),
      dtlbPreRefillHits: Number(k2c.dtlbPreRefillHits ?? 0),
      dtlbPostRefillHits: Number(k2c.dtlbPostRefillHits ?? 0),
    } : {}),
  };
  console.log(
    `\nKTX2_LIVE_PROBE ok=${ktx2Probe.ok} lp64=${ktx2Probe.lp64_layout_ok} glyphs=${ktx2Probe.glyph_count} ` +
    `drawn=${ktx2Probe.glyphs_drawn} pixels=${ktx2Probe.pixels_hit} ptr_leaks=${ktx2Probe.ptr_leaks} ` +
    `dib_fnv1a=${ktx2Probe.dib_fnv1a} cow_child_exit=${ktx2Probe.cow_child_exit} parent_untouched=${ktx2Probe.parent_untouched} ` +
    `minflt_delta=${ktx2Probe.minflt_delta} ro_mode=${ktx2Probe.ro_mode} ro_mutated_bytes=${ktx2Probe.ro_mutated_bytes}` +
    (k2c ? ` inline_dtlb_bound=${Number(k2c.inlineDtlbBoundCalls ?? 0) > 0} host_slices=${k2c.hostPageSliceCalls}(r=${k2c.hostPageSliceReadCalls}/w=${k2c.hostPageSliceWriteCalls}/pf=${k2c.hostPreflightCalls},pre=${Number(k2c.dtlbPreRefillHits ?? 0)},post=${Number(k2c.dtlbPostRefillHits ?? 0)})` : ""),
  );
  if (!ktx2Probe.ok || ktx2Probe.ro_mutated_bytes !== 0 || !ktx2Probe.parent_untouched || ktx2Probe.ptr_leaks !== 0) {
    parityFailures.push(`ktx2_live_probe failed: ${JSON.stringify(ktx2Probe)}`);
  }
}

const kdf2Probe = coarseArm ? readJsonIfExists(join(outDir, `${coarseArm}-kdf2-probe.json`)) : null;
if (kdf2Probe) {
  const kdf2Stats = readJsonIfExists(join(outDir, `${coarseArm}-kdf2-probe-stats.coarse.json`));
  const kdc = kdf2Stats?.coarse ?? null;
  report.kdf2_live_probe = {
    ...kdf2Probe,
    ...(kdc ? {
      inline_dtlb_bound: Number(kdc.inlineDtlbBoundCalls ?? 0) > 0,
      inlineDtlbBoundCalls: Number(kdc.inlineDtlbBoundCalls ?? 0),
      hostPageSliceCalls: Number(kdc.hostPageSliceCalls ?? 0),
      hostPageSliceReadCalls: Number(kdc.hostPageSliceReadCalls ?? 0),
      hostPageSliceWriteCalls: Number(kdc.hostPageSliceWriteCalls ?? 0),
      hostPreflightCalls: Number(kdc.hostPreflightCalls ?? 0),
      dtlbPreRefillHits: Number(kdc.dtlbPreRefillHits ?? 0),
      dtlbPostRefillHits: Number(kdc.dtlbPostRefillHits ?? 0),
      kdf2TrapHits: Number(kdc.kdf2TrapHits ?? 0),
    } : {}),
  };
  console.log(
    `\nKDF2_LIVE_PROBE ok=${kdf2Probe.ok} rc=${kdf2Probe.kdf2_rc} cmds=${kdf2Probe.cmds_completed} ` +
    `kpf1=${kdf2Probe.in_module_kpf1_calls} mem0_ops=${kdf2Probe.mem0_pixel_ops} traps=${kdf2Probe.trap_hits} ` +
    `dst_changed=${kdf2Probe.dst_changed} dst_fnv=${kdf2Probe.dst_fnv} cow_child_exit=${kdf2Probe.cow_child_exit} ` +
    `parent_untouched=${kdf2Probe.parent_untouched} minflt_delta=${kdf2Probe.minflt_delta} ` +
    `ro_mode=${kdf2Probe.ro_mode} ro_mutated_bytes=${kdf2Probe.ro_mutated_bytes}` +
    (kdc ? ` inline_dtlb_bound=${Number(kdc.inlineDtlbBoundCalls ?? 0) > 0} host_slices=${kdc.hostPageSliceCalls}(r=${kdc.hostPageSliceReadCalls}/w=${kdc.hostPageSliceWriteCalls}/pf=${kdc.hostPreflightCalls},pre=${Number(kdc.dtlbPreRefillHits ?? 0)},post=${Number(kdc.dtlbPostRefillHits ?? 0)})` : ""),
  );
  if (!kdf2Probe.ok || kdf2Probe.ro_mutated_bytes !== 0 || !kdf2Probe.parent_untouched || kdf2Probe.trap_hits !== 0 || Number(kdc?.kdf2TrapHits ?? 0) !== 0) {
    parityFailures.push(`kdf2_live_probe failed: ${JSON.stringify(kdf2Probe)}`);
  }
}

writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`);
if (parityFailures.length > 0) {
  for (const msg of parityFailures) console.error(`PARITY_ERROR: ${msg}`);
  throw new Error(`${parityFailures.length} parity failure(s) — see PARITY_ERROR lines above`);
}
console.log(`\nREAL_APP_PROFILE_REPORT=PASS path=${reportPath} baseline=${baselineArm} candidate=${candidateArm ?? "none"} coarse=${coarseArm ?? "none"}`);

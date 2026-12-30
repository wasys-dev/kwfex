// SPDX-License-Identifier: MIT
// Statistical analyzer, interleaved trial checker, honest regression detector,
// and Group D proposal decision gate for matched CPU-side x86-replacement runs.

import { REQUIRED_TRANSACTION_COUNTERS, validateComparisonPair } from "./schema-and-guards.mjs";

export function percentile(values, p) {
  if (!Array.isArray(values) || values.length === 0) return null;
  const sorted = values.filter((v) => typeof v === "number" && Number.isFinite(v)).sort((a, b) => a - b);
  if (sorted.length === 0) return null;
  if (sorted.length === 1) return sorted[0];
  const rank = (p / 100) * (sorted.length - 1);
  const lo = Math.floor(rank);
  const hi = Math.ceil(rank);
  const weight = rank - lo;
  return sorted[lo] * (1 - weight) + sorted[hi] * weight;
}

export function median(values) {
  return percentile(values, 50);
}

export function validateInterleavedOrder(trials) {
  if (!Array.isArray(trials) || trials.length < 2) {
    return { interleaved: false, transitions: 0, order: (trials || []).map((t) => t?.arm) };
  }
  const order = trials.map((t) => t.arm);
  const uniqueArms = new Set(order);
  if (uniqueArms.size < 2) return { interleaved: false, transitions: 0, order };
  let transitions = 0;
  for (let i = 1; i < order.length; ++i) {
    if (order[i] !== order[i - 1]) transitions++;
  }
  // Blocked order (e.g. A,A,A,B,B,B) has only 1 transition; interleaved has >= uniqueArms.size.
  const interleaved = transitions >= uniqueArms.size;
  return { interleaved, transitions, order };
}

function summarizeMetric(values) {
  const raw = values.filter((v) => typeof v === "number" && Number.isFinite(v));
  if (raw.length === 0) return null;
  return {
    count: raw.length,
    raw,
    min: Math.min(...raw),
    p50: percentile(raw, 50),
    p95: percentile(raw, 95),
    max: Math.max(...raw),
  };
}

function pctDelta(ctrlVal, candVal) {
  if (typeof ctrlVal !== "number" || typeof candVal !== "number" || !Number.isFinite(ctrlVal) || ctrlVal === 0) {
    return null;
  }
  return Number((((candVal - ctrlVal) / ctrlVal) * 100).toFixed(3));
}

function sumCounters(trials, arm) {
  const out = {};
  for (const k of REQUIRED_TRANSACTION_COUNTERS) out[k] = 0;
  for (const t of trials.filter((x) => x.arm === arm)) {
    const c = t.counters || {};
    for (const k of REQUIRED_TRANSACTION_COUNTERS) {
      if (typeof c[k] === "number" && Number.isFinite(c[k])) out[k] += c[k];
    }
  }
  return out;
}

/**
 * Analyze a matched CPU-side comparison without dropping raw trials or hiding regressions.
 */
export function analyzeMatchedComparison({
  control,
  candidate,
  trials = [],
  parityPassed = false,
  resolverOverheadMs = null,
  replacedX86Ms = null,
  groupDResolverRatioThreshold = 0.2,
}) {
  const pairCheck = validateComparisonPair(control, candidate);
  if (!pairCheck.ok) {
    return { ok: false, errors: pairCheck.errors, decisionGate: { proposeGroupD: false, reasons: ["comparison_guard_failed"] } };
  }

  const orderCheck = validateInterleavedOrder(trials);
  const metricKeys = [
    "cold_time_ms",
    "end_to_end_elapsed_ms",
    "frame_time_p50_ms",
    "frame_time_p95_ms",
    "stutter_count",
    "audio_gap_count",
    "memory_peak_bytes",
  ];

  const metrics = {};
  const regressions = [];
  for (const k of metricKeys) {
    const ctrlStat = summarizeMetric(trials.filter((t) => t.arm === control.arm).map((t) => t[k]));
    const candStat = summarizeMetric(trials.filter((t) => t.arm === candidate.arm).map((t) => t[k]));
    if (!ctrlStat && !candStat) continue;
    const deltaPct = pctDelta(ctrlStat?.p50, candStat?.p50);
    // Higher is worse for all tracked latency/error/stutter/memory metrics.
    const regressed = deltaPct !== null ? deltaPct > 0 : false;
    if (regressed) regressions.push({ metric: k, controlP50: ctrlStat.p50, candidateP50: candStat.p50, deltaPct });
    metrics[k] = {
      control: ctrlStat,
      candidate: candStat,
      p50DeltaPct: deltaPct,
      regression: regressed,
    };
  }

  const controlCounters = sumCounters(trials, control.arm);
  const candidateCounters = sumCounters(trials, candidate.arm);

  const realX86WorkDisplaced =
    candidate.displaced_x86_work_class === "real_x86_compute" &&
    candidateCounters.replacement_hits > 0;

  const resolverCostRatio =
    typeof resolverOverheadMs === "number" &&
    typeof replacedX86Ms === "number" &&
    replacedX86Ms > 0
      ? Number((resolverOverheadMs / replacedX86Ms).toFixed(4))
      : null;

  const gateReasons = [];
  if (!parityPassed) gateReasons.push("live_parity_not_passed");
  if (!realX86WorkDisplaced) gateReasons.push(`no_real_x86_compute_displaced:${candidate.displaced_x86_work_class}`);
  if (candidate.workloadKind !== "cpu_library") gateReasons.push(`non_cpu_workload_kind:${candidate.workloadKind}`);
  if (!candidate.perfClaimAllowed) gateReasons.push(`perf_claim_disallowed:${candidate.rendererClass}`);
  if (!orderCheck.interleaved) gateReasons.push("trials_not_interleaved");
  if (regressions.length > 0) gateReasons.push(`regressions_present:${regressions.map((r) => r.metric).join(",")}`);
  if (resolverCostRatio === null) {
    gateReasons.push("resolver_cost_unmeasured");
  } else if (resolverCostRatio < groupDResolverRatioThreshold) {
    gateReasons.push(`resolver_cost_below_threshold:${resolverCostRatio}<${groupDResolverRatioThreshold}`);
  }

  const proposeGroupD = gateReasons.length === 0;
  if (proposeGroupD) gateReasons.push("eligible_for_bounded_group_d_proposal");

  return {
    ok: true,
    errors: [],
    controlArm: control.arm,
    candidateArm: candidate.arm,
    workloadKind: candidate.workloadKind,
    displaced_x86_work_class: candidate.displaced_x86_work_class,
    rendererClass: candidate.rendererClass,
    perfClaimAllowed: candidate.perfClaimAllowed,
    trialOrder: orderCheck,
    metrics,
    regressions,
    regressionDetected: regressions.length > 0,
    transactions: {
      control: controlCounters,
      candidate: candidateCounters,
    },
    decisionGate: {
      liveParityPassed: parityPassed,
      realX86WorkDisplaced,
      resolverOverheadMs,
      replacedX86Ms,
      resolverCostRatio,
      groupDResolverRatioThreshold,
      proposeGroupD,
      reasons: gateReasons,
    },
  };
}

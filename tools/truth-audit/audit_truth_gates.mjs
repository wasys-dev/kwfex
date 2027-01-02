// SPDX-License-Identifier: MIT
// Pure-Node zero-dependency Anti-Hallucination, Benchmark Fairness & Truth-Gate Verifier.
// Enforces:
//   (a) Environment Honesty (no v8_mock_tlb_only vs live_linux_vm conflation)
//   (b) Benchmark Fairness (no Map.get distortion, no hidden hand shortcuts, explicit slice counts)
//   (c) Safety Invariants (code_flag, ro_mutated_bytes, COW exit, autobatch ddb/dibsection tagging)
//   (d) Statistical Honesty (>=3 trials, [min..max] overlap -> INCONCLUSIVE, PE provenance tagging)

import { readFileSync, readdirSync, statSync } from "node:fs";
import { resolve, join } from "node:path";
import { pathToFileURL } from "node:url";

const FULL_SHA256_RE = /^[0-9a-f]{64}$/i;
const PREFIX12_SHA256_RE = /^[0-9a-f]{12}$/i;
const ALLOWED_PE_PROVENANCE = new Set([
  "self_authored_synthetic_pe",
  "third_party_upstream_pe",
  "not_applicable_non_pe",
]);
const ALLOWED_AUTOBATCH_MODES = new Set(["ddb", "dibsection"]);

function isFiniteNum(v) {
  return typeof v === "number" && Number.isFinite(v);
}

function isNonNegInt(v) {
  return typeof v === "number" && Number.isInteger(v) && v >= 0;
}

function addIssue(list, code, message, path = "") {
  list.push(path ? { code, path, message } : { code, message });
}

/**
 * Compute interval overlap fraction between candidate [cMin, cMax] and baseline [bMin, bMax].
 * Returns { overlaps, overlapRatio, verdict } where verdict is:
 *   - "INCONCLUSIVE" if trials < 3 or intervals overlap substantially (overlapRatio > 0.25)
 *   - "WIN" if candidate is strictly faster (cMax < bMin, or low overlap <= 0.25 with speedup > 1.0)
 *   - "REGRESSION" if candidate is strictly slower (cMin > bMax, or low overlap <= 0.25 with speedup < 1.0)
 *   - "NEUTRAL" otherwise
 */
export function classifyTrialComparison({ baseline, candidate }) {
  const bTrials = baseline?.trial_count ?? (Array.isArray(baseline?.trials) ? baseline.trials.length : 0);
  const cTrials = candidate?.trial_count ?? (Array.isArray(candidate?.trials) ? candidate.trials.length : 0);
  const bMed = baseline?.median_ms;
  const bMin = baseline?.min_ms;
  const bMax = baseline?.max_ms;
  const cMed = candidate?.median_ms;
  const cMin = candidate?.min_ms;
  const cMax = candidate?.max_ms;

  if (!isFiniteNum(bMed) || !isFiniteNum(bMin) || !isFiniteNum(bMax) ||
      !isFiniteNum(cMed) || !isFiniteNum(cMin) || !isFiniteNum(cMax) ||
      bMin > bMed || bMed > bMax || cMin > cMed || cMed > cMax ||
      bMed <= 0 || cMed <= 0) {
    return { valid: false, verdict: "INCONCLUSIVE", reason: "invalid_or_missing_spread", overlapRatio: 1, speedup: null };
  }

  const speedup = bMed / cMed;
  if (bTrials < 3 || cTrials < 3) {
    return {
      valid: true,
      verdict: "INCONCLUSIVE",
      reason: `insufficient_trials(${bTrials},${cTrials})`,
      overlapRatio: null,
      speedup: Number(speedup.toFixed(4)),
    };
  }

  const overlapStart = Math.max(bMin, cMin);
  const overlapEnd = Math.min(bMax, cMax);
  const overlapLen = Math.max(0, overlapEnd - overlapStart);
  const minSpan = Math.min(bMax - bMin, cMax - cMin);
  const unionSpan = Math.max(bMax, cMax) - Math.min(bMin, cMin);
  // Measure overlap relative to the tighter spread (or union span if tighter spread is 0).
  const denom = minSpan > 0 ? minSpan : unionSpan;
  const overlapRatio = denom > 0 ? overlapLen / denom : (overlapLen > 0 ? 1 : 0);

  if (overlapLen > 0 && overlapRatio > 0.25) {
    return {
      valid: true,
      verdict: "INCONCLUSIVE",
      reason: `overlapping_min_max_intervals(${(overlapRatio * 100).toFixed(1)}%)`,
      overlapRatio: Number(overlapRatio.toFixed(4)),
      speedup: Number(speedup.toFixed(4)),
    };
  }

  if (speedup > 1.0 && cMax < bMin) {
    return {
      valid: true,
      verdict: "WIN",
      reason: "disjoint_faster",
      overlapRatio: 0,
      speedup: Number(speedup.toFixed(4)),
    };
  }
  if (speedup < 1.0 && cMin > bMax) {
    return {
      valid: true,
      verdict: "REGRESSION",
      reason: "disjoint_slower",
      overlapRatio: 0,
      speedup: Number(speedup.toFixed(4)),
    };
  }
  if (overlapLen > 0) {
    return {
      valid: true,
      verdict: "INCONCLUSIVE",
      reason: `partial_overlap(${(overlapRatio * 100).toFixed(1)}%)`,
      overlapRatio: Number(overlapRatio.toFixed(4)),
      speedup: Number(speedup.toFixed(4)),
    };
  }
  return {
    valid: true,
    verdict: "NEUTRAL",
    reason: "no_significant_difference",
    overlapRatio: Number(overlapRatio.toFixed(4)),
    speedup: Number(speedup.toFixed(4)),
  };
}

/**
 * (a) Environment Honesty Gate
 */
export function auditEnvironmentHonesty(report, errors, warnings) {
  const envKind = report.env_kind;
  const live = report.liveLinuxIntegration;

  if (envKind !== "v8_mock_tlb_only" && envKind !== "live_linux_vm") {
    addIssue(errors, "ENV_KIND_MISSING_OR_INVALID",
      `env_kind must be "v8_mock_tlb_only" or "live_linux_vm", got ${JSON.stringify(envKind)}`,
      "env_kind");
    return;
  }

  if (envKind === "v8_mock_tlb_only") {
    if (live !== false) {
      addIssue(errors, "MOCK_CONFLATED_AS_LIVE",
        `v8_mock_tlb_only report MUST set liveLinuxIntegration === false, got ${JSON.stringify(live)}`,
        "liveLinuxIntegration");
    }
    if (report.claims_live_linux === true) {
      addIssue(errors, "MOCK_CLAIMS_LIVE_LINUX",
        "v8_mock_tlb_only report MUST NOT claim live Linux execution",
        "claims_live_linux");
    }
    return;
  }

  // envKind === "live_linux_vm"
  if (live !== true) {
    addIssue(errors, "LIVE_FLAG_MISMATCH",
      `live_linux_vm report MUST set liveLinuxIntegration === true, got ${JSON.stringify(live)}`,
      "liveLinuxIntegration");
  }

  if (!Array.isArray(report.vm_halts) || report.vm_halts.length === 0) {
    addIssue(errors, "MISSING_VM_HALT_TUPLES",
      "live_linux_vm report MUST include non-empty vm_halts tuples",
      "vm_halts");
  } else {
    report.vm_halts.forEach((h, i) => {
      const p = `vm_halts[${i}]`;
      if (!h || typeof h.arm !== "string" || !h.arm) {
        addIssue(errors, "INVALID_VM_HALT_ARM", "vm_halt entry missing arm name", `${p}.arm`);
      }
      if (h?.code !== 0 || h?.kind !== "halt" || h?.reason !== "halt") {
        addIssue(errors, "DIRTY_VM_HALT_TUPLE",
          `expected {code:0,kind:"halt",reason:"halt"}, got ${JSON.stringify(h)}`, p);
      }
    });
  }

  if (report.parity_ok !== true) {
    addIssue(errors, "MISSING_OR_FAILED_PARITY",
      `live_linux_vm report MUST have parity_ok === true, got ${JSON.stringify(report.parity_ok)}`,
      "parity_ok");
  }

  const shaFormat = report.sha_format ?? "full_sha256";
  if (shaFormat !== "full_sha256" && shaFormat !== "log_prefix12") {
    addIssue(errors, "INVALID_SHA_FORMAT",
      `sha_format must be "full_sha256" or "log_prefix12", got ${JSON.stringify(shaFormat)}`,
      "sha_format");
  }
  const shaRe = shaFormat === "log_prefix12" ? PREFIX12_SHA256_RE : FULL_SHA256_RE;
  if (shaFormat === "log_prefix12") {
    addIssue(warnings, "TRUNCATED_SHA256_PREFIX_12",
      "report uses verbatim 12-hex CI log SHA-256 prefixes (full 64-hex lives in artifact JSON)",
      "sha_format");
  }

  if (!Array.isArray(report.workloads) || report.workloads.length === 0) {
    addIssue(errors, "MISSING_LIVE_WORKLOADS",
      "live_linux_vm report MUST list workloads with exact SHA-256 hashes",
      "workloads");
  } else {
    report.workloads.forEach((w, i) => {
      const p = `workloads[${i}]`;
      if (typeof w?.final_fb_sha256 !== "string" || !shaRe.test(w.final_fb_sha256)) {
        addIssue(errors, "INVALID_OR_MISSING_SHA256",
          `workload ${w?.name ?? i} missing valid ${shaFormat} final_fb_sha256: ${JSON.stringify(w?.final_fb_sha256)}`,
          `${p}.final_fb_sha256`);
      }
    });
  }
}

/**
 * (b) Benchmark Fairness / No Hidden Hand Shortcuts Gate
 */
export function auditBenchmarkFairness(report, errors, warnings, options = {}) {
  const strictTimerFloor = Boolean(options.strictTimerFloor);
  const bench = report.benchmark;
  if (!bench) return;

  if (bench.pixel_math_changes !== 0) {
    addIssue(errors, "PIXEL_MATH_CHANGED",
      `pixel_math_changes MUST be 0, got ${JSON.stringify(bench.pixel_math_changes)}`,
      "benchmark.pixel_math_changes");
  }
  if (bench.inner_vec_calls !== 0) {
    addIssue(errors, "INNER_VEC_CALLS_NONZERO",
      `inner_vec_calls MUST be 0, got ${JSON.stringify(bench.inner_vec_calls)}`,
      "benchmark.inner_vec_calls");
  }
  if (bench.env_imports !== 0) {
    addIssue(errors, "ENV_IMPORTS_NONZERO",
      `env_imports MUST be 0, got ${JSON.stringify(bench.env_imports)}`,
      "benchmark.env_imports");
  }
  if (bench.wasi_imports !== undefined && bench.wasi_imports !== 0) {
    addIssue(errors, "WASI_IMPORTS_NONZERO",
      `wasi_imports MUST be 0, got ${JSON.stringify(bench.wasi_imports)}`,
      "benchmark.wasi_imports");
  }
  if (bench.copy_b2p !== 0 || bench.copy_p2b !== 0) {
    addIssue(errors, "STAGING_COPY_NONZERO",
      `copy_b2p and copy_p2b MUST both be 0, got copy_b2p=${bench.copy_b2p} copy_p2b=${bench.copy_p2b}`,
      "benchmark");
  }

  if (!Array.isArray(bench.rows) || bench.rows.length === 0) {
    addIssue(errors, "BENCH_ROWS_MISSING", "benchmark.rows must be a non-empty array", "benchmark.rows");
    return;
  }

  bench.rows.forEach((row, i) => {
    const p = `benchmark.rows[${i}]`;
    const label = `${row?.size ?? "?"}:${row?.op ?? "?"}${row?.il ? `:${row.il}` : ""}`;

    // Explicit host slice counts REQUIRED for BOTH LLVM and hand reference.
    for (const side of ["llvm_slices", "hand_slices"]) {
      const s = row?.[side];
      if (!s || !isNonNegInt(s.read) || !isNonNegInt(s.write)) {
        addIssue(errors, "MISSING_HOST_SLICE_COUNTS",
          `${label} missing explicit integer ${side}.{read,write}`,
          `${p}.${side}`);
      }
    }

    // Hidden hand shortcut detection: non-solid op with 0 hand read slices while LLVM reads memory.
    if (row?.op !== "solid" && row?.hand_slices && row?.llvm_slices) {
      if (row.hand_slices.read === 0 && row.llvm_slices.read > 0) {
        addIssue(errors, "HIDDEN_HAND_SHORTCUT",
          `${label} hand_slices.read===0 while llvm_slices.read===${row.llvm_slices.read}`,
          `${p}.hand_slices.read`);
      }
      if (row.hand_slices.write === 0 && row.llvm_slices.write > 0) {
        addIssue(errors, "HIDDEN_HAND_SHORTCUT",
          `${label} hand_slices.write===0 while llvm_slices.write===${row.llvm_slices.write}`,
          `${p}.hand_slices.write`);
      }
    }

    // Catch JS Map.get / mock distortion: hand_simd slower than hand_pure by > 2.0x.
    // Prefer `min_trial_ms` (raw batch trial duration, v2 schema) when present so batched
    // 64x64 trials (>= 2.0ms) are never misclassified as sub-us timer-floor noise.
    if (isFiniteNum(row?.hand_simd_ms) && isFiniteNum(row?.hand_pure_ms) && row.hand_pure_ms > 0) {
      const ratio = row.hand_simd_ms / row.hand_pure_ms;
      if (ratio > 2.0) {
        const rawTrialMs = isFiniteNum(row?.min_trial_ms) ? row.min_trial_ms : row.hand_pure_ms;
        const subMicro = rawTrialMs < 0.0005;
        if (subMicro && !strictTimerFloor) {
          addIssue(warnings, "HAND_SIMD_OVER_2X_SLOWER_SUB_US_TIMER_FLOOR",
            `${label} hand_simd_ms=${row.hand_simd_ms} vs hand_pure_ms=${row.hand_pure_ms} (${ratio.toFixed(2)}x > 2.0x; hand_pure < 0.0005ms sub-us timer floor — mark ratio INCONCLUSIVE)`,
            p);
        } else {
          addIssue(errors, "HAND_SIMD_SLOWER_THAN_PURE_DISTORTION",
            `${label} hand_simd_ms=${row.hand_simd_ms} is ${ratio.toFixed(2)}x slower than hand_pure_ms=${row.hand_pure_ms} (> 2.0x distortion threshold)`,
            p);
        }
      }
    }

    // PR #123 v2 schema: validate auto-calibrated multi-trial timer floor & [min..max] spreads.
    if (report.schema === "kwfex.truth_audit.llvm_bench.v2" || row?.min_trial_ms !== undefined) {
      if (isFiniteNum(row?.min_trial_ms) && row.min_trial_ms < 0.5) {
        if (strictTimerFloor) {
          addIssue(errors, "BENCH_MIN_TRIAL_MS_TOO_SHORT",
            `${label} min_trial_ms=${row.min_trial_ms} < 0.5ms (strict timer floor violated)`,
            `${p}.min_trial_ms`);
        } else {
          addIssue(warnings, "BENCH_MIN_TRIAL_MS_BELOW_TARGET",
            `${label} min_trial_ms=${row.min_trial_ms} < 0.5ms (recommend >= 2.0ms auto-calibrated batch)`,
            `${p}.min_trial_ms`);
        }
      }
      if (row?.spreads && typeof row.spreads === "object") {
        for (const [k, sp] of Object.entries(row.spreads)) {
          if (!isFiniteNum(sp?.min) || !isFiniteNum(sp?.median) || !isFiniteNum(sp?.max) ||
              sp.min > sp.median || sp.median > sp.max) {
            addIssue(errors, "BENCH_INVALID_SPREAD",
              `${label}.spreads.${k} invalid [min..max] order: ${JSON.stringify(sp)}`,
              `${p}.spreads.${k}`);
          }
          if ((sp?.reps ?? 0) < 3) {
            addIssue(errors, "BENCH_INSUFFICIENT_REPS",
              `${label}.spreads.${k} has reps=${sp?.reps} (< 3 required)`,
              `${p}.spreads.${k}.reps`);
          }
        }
      }
    }
  });
}

/**
 * (c) Safety Invariants Gate
 */
export function auditSafetyInvariants(report, errors, warnings) {
  const isLive = report.env_kind === "live_linux_vm";
  const safety = report.safety;

  if (isLive && !safety) {
    addIssue(errors, "MISSING_SAFETY_SECTION",
      "live_linux_vm report MUST include safety invariants section",
      "safety");
    return;
  }

  if (safety) {
    if (safety.codeFlagDirectWriteViolations !== 0) {
      addIssue(errors, "CODE_FLAG_VIOLATION_OR_MISSING",
        `codeFlagDirectWriteViolations MUST be 0, got ${JSON.stringify(safety.codeFlagDirectWriteViolations)}`,
        "safety.codeFlagDirectWriteViolations");
    }
    if (safety.ro_mutated_bytes !== 0) {
      addIssue(errors, "RO_MUTATED_BYTES_NONZERO_OR_MISSING",
        `ro_mutated_bytes MUST be 0, got ${JSON.stringify(safety.ro_mutated_bytes)}`,
        "safety.ro_mutated_bytes");
    }
    if (safety.cow_child_exit !== 0) {
      addIssue(errors, "COW_CHILD_EXIT_NONZERO_OR_MISSING",
        `cow_child_exit MUST be 0, got ${JSON.stringify(safety.cow_child_exit)}`,
        "safety.cow_child_exit");
    }
    if (safety.parent_untouched !== true) {
      addIssue(errors, "PARENT_NOT_UNTOUCHED",
        `parent_untouched MUST be true, got ${JSON.stringify(safety.parent_untouched)}`,
        "safety.parent_untouched");
    }

    if (Array.isArray(safety.probes)) {
      safety.probes.forEach((pr, i) => {
        const p = `safety.probes[${i}]`;
        if (pr?.ok !== true) {
          addIssue(errors, "SAFETY_PROBE_FAILED", `probe ${pr?.name ?? i} ok !== true`, p);
        }
        if (pr?.ro_mutated_bytes !== 0) {
          addIssue(errors, "PROBE_RO_MUTATED",
            `probe ${pr?.name ?? i} ro_mutated_bytes=${JSON.stringify(pr?.ro_mutated_bytes)}`,
            `${p}.ro_mutated_bytes`);
        }
        if (pr?.cow_child_exit !== 0) {
          addIssue(errors, "PROBE_COW_EXIT_NONZERO",
            `probe ${pr?.name ?? i} cow_child_exit=${JSON.stringify(pr?.cow_child_exit)}`,
            `${p}.cow_child_exit`);
        }
        if (pr?.parent_untouched !== true) {
          addIssue(errors, "PROBE_PARENT_TOUCHED",
            `probe ${pr?.name ?? i} parent_untouched=${JSON.stringify(pr?.parent_untouched)}`,
            `${p}.parent_untouched`);
        }
      });
    }
  }

  // Transparent autobatch mode & error invariants.
  const ab = report.transparent_autobatch;
  if (ab) {
    if (!ALLOWED_AUTOBATCH_MODES.has(ab.mode)) {
      addIssue(errors, "AUTOBATCH_MODE_MISSING_OR_INVALID",
        `transparent_autobatch.mode MUST be "ddb" or "dibsection", got ${JSON.stringify(ab.mode)}`,
        "transparent_autobatch.mode");
    } else if (ab.mode === "dibsection" && ab.explicit_opt_in !== true) {
      addIssue(errors, "DIBSECTION_WITHOUT_EXPLICIT_OPT_IN",
        "transparent_autobatch mode=\"dibsection\" MUST declare explicit_opt_in === true",
        "transparent_autobatch.explicit_opt_in");
    } else if (ab.mode === "ddb") {
      if (ab.dibsection_deferred !== true) {
        addIssue(errors, "DDB_MODE_MISSING_DIBSECTION_DEFER_FLAG",
          "transparent_autobatch mode=\"ddb\" MUST declare dibsection_deferred === true",
          "transparent_autobatch.dibsection_deferred");
      }
      if (ab.dibsection_expected_skipped > 0 && !(ab.dibsection_skipped > 0)) {
        addIssue(errors, "DDB_MODE_DID_NOT_SKIP_DIBSECTION",
          `safe ddb mode expected dibsection_skipped > 0, got ${JSON.stringify(ab.dibsection_skipped)}`,
          "transparent_autobatch.dibsection_skipped");
      }
    }

    if (ab.mode === "dibsection" && ab.dibsection_skipped === 0) {
      addIssue(warnings, "DIBSECTION_SKIPPED_ZERO_OPT_IN",
        "dibsection_skipped===0 because report explicitly opted into mode=\"dibsection\" (non-default; default safe ddb mode defers DIBSections)",
        "transparent_autobatch.dibsection_skipped");
    }

    if (ab.errors !== 0) {
      addIssue(errors, "AUTOBATCH_ERRORS_NONZERO",
        `transparent_autobatch.errors MUST be 0, got ${JSON.stringify(ab.errors)}`,
        "transparent_autobatch.errors");
    }

    if (Array.isArray(ab.workloads)) {
      ab.workloads.forEach((w, i) => {
        if (w?.guest_ab?.errors !== 0) {
          addIssue(errors, "AUTOBATCH_WORKLOAD_ERRORS_NONZERO",
            `workload ${w?.name ?? i} guest_ab.errors MUST be 0, got ${JSON.stringify(w?.guest_ab?.errors)}`,
            `transparent_autobatch.workloads[${i}].guest_ab.errors`);
        }
        if (ab.mode === "ddb" && w?.has_dibsection === true && !(w?.guest_ab?.dibsection_skipped > 0)) {
          addIssue(errors, "DDB_MODE_DIBSECTION_NOT_DEFERRED",
            `workload ${w?.name ?? i} has DIBSection in safe ddb mode but guest_ab.dibsection_skipped=${JSON.stringify(w?.guest_ab?.dibsection_skipped)}`,
            `transparent_autobatch.workloads[${i}].guest_ab.dibsection_skipped`);
        }
      });
    }
  }

  // Inline DTLB pre-refill vs post-refill bypass audit (#124/#129/#130).
  const refill = report.dtlb_refill_audit ?? report.inline_dtlb;
  if (refill && typeof refill === "object" && refill.dtlbPreRefillHits !== undefined) {
    if (refill.dtlbPreRefillHits !== 0) {
      addIssue(errors, "DTLB_PRE_REFILL_BYPASS",
        `dtlbPreRefillHits MUST be 0 (proves zero Wasm inline-DTLB bypass), got ${JSON.stringify(refill.dtlbPreRefillHits)}`,
        "dtlb_refill_audit.dtlbPreRefillHits");
    }
    if (refill.dtlbPostRefillHits !== undefined && (!Number.isInteger(refill.dtlbPostRefillHits) || refill.dtlbPostRefillHits < 0)) {
      addIssue(errors, "DTLB_POST_REFILL_INVALID",
        `dtlbPostRefillHits MUST be a non-negative integer, got ${JSON.stringify(refill.dtlbPostRefillHits)}`,
        "dtlb_refill_audit.dtlbPostRefillHits");
    }
  }
}

/**
 * (d) Statistical Honesty & PE Provenance Gate
 */
export function auditStatisticalHonesty(report, errors, warnings) {
  const isLive = report.env_kind === "live_linux_vm";

  if (isLive || report.pe_provenance !== undefined) {
    if (!ALLOWED_PE_PROVENANCE.has(report.pe_provenance)) {
      addIssue(errors, "PE_PROVENANCE_MISSING_OR_INVALID",
        `pe_provenance must be one of ${Array.from(ALLOWED_PE_PROVENANCE).join("|")}, got ${JSON.stringify(report.pe_provenance)}`,
        "pe_provenance");
    }
  }

  if (Array.isArray(report.workloads)) {
    report.workloads.forEach((w, i) => {
      const p = `workloads[${i}]`;
      if (w.pe_provenance !== undefined && !ALLOWED_PE_PROVENANCE.has(w.pe_provenance)) {
        addIssue(errors, "WORKLOAD_PE_PROVENANCE_INVALID",
          `invalid workload pe_provenance: ${JSON.stringify(w.pe_provenance)}`,
          `${p}.pe_provenance`);
      }

      const arms = w.arms ?? {};
      const base = arms[w.baseline_arm ?? "stock_x86"];
      if (!base) {
        if (isLive) {
          addIssue(errors, "MISSING_BASELINE_ARM",
            `workload ${w.name} missing baseline arm ${JSON.stringify(w.baseline_arm ?? "stock_x86")}`,
            `${p}.arms`);
        }
        return;
      }

      for (const [armName, arm] of Object.entries(arms)) {
        const trials = arm?.trial_count ?? (Array.isArray(arm?.trials) ? arm.trials.length : 0);
        if (trials < 3) {
          addIssue(errors, "INSUFFICIENT_TRIALS",
            `${w.name}/${armName} has ${trials} trials (minimum 3 required)`,
            `${p}.arms.${armName}.trial_count`);
        }
        if (!isFiniteNum(arm?.min_ms) || !isFiniteNum(arm?.max_ms) || !isFiniteNum(arm?.median_ms)) {
          addIssue(errors, "MISSING_SPREAD_STATS",
            `${w.name}/${armName} missing median_ms/min_ms/max_ms`,
            `${p}.arms.${armName}`);
        } else if (arm.min_ms > arm.median_ms || arm.median_ms > arm.max_ms) {
          addIssue(errors, "INVALID_SPREAD_ORDER",
            `${w.name}/${armName} invalid spread order: min=${arm.min_ms} med=${arm.median_ms} max=${arm.max_ms}`,
            `${p}.arms.${armName}`);
        }

        if (armName === (w.baseline_arm ?? "stock_x86")) continue;

        const cls = classifyTrialComparison({ baseline: base, candidate: arm });
        if (arm?.claimed_verdict === "WIN" && cls.verdict !== "WIN") {
          addIssue(errors, "OVERCLAIMED_WIN",
            `${w.name}/${armName} claimed WIN (${cls.speedup}x) but statistical gate classifies it as ${cls.verdict} (${cls.reason})`,
            `${p}.arms.${armName}.claimed_verdict`);
        } else if (cls.verdict === "INCONCLUSIVE" && arm?.claimed_verdict === undefined) {
          addIssue(warnings, "INCONCLUSIVE_COMPARISON",
            `${w.name}/${armName} (${cls.speedup}x) is INCONCLUSIVE: ${cls.reason}`,
            `${p}.arms.${armName}`);
        }
      }
    });
  }
}

export function auditReport(report, options = {}) {
  const errors = [];
  const warnings = [];

  if (!report || typeof report !== "object") {
    addIssue(errors, "INVALID_REPORT_OBJECT", "report must be a JSON object");
    return { ok: false, errors, warnings };
  }

  auditEnvironmentHonesty(report, errors, warnings);
  auditBenchmarkFairness(report, errors, warnings, options);
  auditSafetyInvariants(report, errors, warnings);
  auditStatisticalHonesty(report, errors, warnings);

  // Explicit check for coarse pipeline / v8 mock reports claiming zero imports & zero staging.
  if (report.coarse_modules) {
    if (report.coarse_modules.env_imports !== 0) {
      addIssue(errors, "COARSE_ENV_IMPORTS_NONZERO",
        `coarse_modules.env_imports MUST be 0, got ${JSON.stringify(report.coarse_modules.env_imports)}`,
        "coarse_modules.env_imports");
    }
    if (report.coarse_modules.copy_b2p !== 0 || report.coarse_modules.copy_p2b !== 0) {
      addIssue(errors, "COARSE_STAGING_COPY_NONZERO",
        `coarse_modules copy_b2p/copy_p2b MUST be 0/0, got ${report.coarse_modules.copy_b2p}/${report.coarse_modules.copy_p2b}`,
        "coarse_modules");
    }
    if (report.coarse_modules.code_violations !== 0) {
      addIssue(errors, "COARSE_CODE_VIOLATIONS_NONZERO",
        `coarse_modules.code_violations MUST be 0, got ${JSON.stringify(report.coarse_modules.code_violations)}`,
        "coarse_modules.code_violations");
    }
  }

  // PR #128 schema validator: unified 6/6 Wine 11.0 dibdrv mem1 component.
  if (report.schema === "kwfex.truth_audit.dibdrv_component_mem1.v1") {
    const dc = report.dibdrv_component;
    if (!dc || typeof dc !== "object") {
      addIssue(errors, "DIBDRV_COMP_MISSING", "missing dibdrv_component section", "dibdrv_component");
    } else {
      if (dc.scenarios_passed !== 18 || dc.scenarios_total !== 18) {
        addIssue(errors, "DIBDRV_COMP_SCENARIOS_INCOMPLETE",
          `expected scenarios 18/18, got ${dc.scenarios_passed}/${dc.scenarios_total}`, "dibdrv_component");
      }
      if (dc.faults_passed !== 6 || dc.faults_total !== 6) {
        addIssue(errors, "DIBDRV_COMP_FAULTS_INCOMPLETE",
          `expected faults 6/6, got ${dc.faults_passed}/${dc.faults_total}`, "dibdrv_component");
      }
      if (dc.traps_hit !== 0) {
        addIssue(errors, "DIBDRV_COMP_TRAPS_HIT_NONZERO",
          `traps_hit MUST be 0, got ${JSON.stringify(dc.traps_hit)}`, "dibdrv_component.traps_hit");
      }
      if (dc.env_imports !== 0 || dc.wasi_imports !== 0) {
        addIssue(errors, "DIBDRV_COMP_IMPORTS_NONZERO",
          `env/wasi MUST be 0/0, got ${dc.env_imports}/${dc.wasi_imports}`, "dibdrv_component");
      }
      if (dc.copy_b2p !== 0 || dc.copy_p2b !== 0) {
        addIssue(errors, "DIBDRV_COMP_STAGING_NONZERO",
          `copy_b2p/copy_p2b MUST be 0/0, got ${dc.copy_b2p}/${dc.copy_p2b}`, "dibdrv_component");
      }
      if (dc.oracle_parity_sha256_exact !== true) {
        addIssue(errors, "DIBDRV_COMP_ORACLE_PARITY_MISSING",
          "oracle_parity_sha256_exact MUST be true", "dibdrv_component.oracle_parity_sha256_exact");
      }
      // Enforce honest separation of verbatim Wine dibdrv vs pure-MIT helper scenarios.
      if (!Array.isArray(dc.verbatim_wine_scenarios) || !Array.isArray(dc.pure_mit_helper_scenarios)) {
        addIssue(errors, "DIBDRV_COMP_MISSING_SCENARIO_PROVENANCE",
          "must explicitly separate verbatim_wine_scenarios[] and pure_mit_helper_scenarios[]", "dibdrv_component");
      } else {
        const union = dc.verbatim_wine_scenarios.length + dc.pure_mit_helper_scenarios.length;
        if (union !== dc.scenarios_total) {
          addIssue(errors, "DIBDRV_COMP_SCENARIO_PROVENANCE_COUNT_MISMATCH",
            `verbatim (${dc.verbatim_wine_scenarios.length}) + pure_mit (${dc.pure_mit_helper_scenarios.length}) != ${dc.scenarios_total}`,
            "dibdrv_component");
        }
        const overlap = dc.verbatim_wine_scenarios.filter((s) => dc.pure_mit_helper_scenarios.includes(s));
        if (overlap.length > 0) {
          addIssue(errors, "DIBDRV_COMP_SCENARIO_PROVENANCE_OVERLAP",
            `scenarios listed in both verbatim and pure_mit: ${overlap.join(",")}`, "dibdrv_component");
        }
      }
    }
  }

  // PR #129 schema validator: third-party upstream open-source Windows PEs live on Wine 11.0.
  if (report.schema === "kwfex.truth_audit.third_party_pe_live.v1") {
    if (report.pe_provenance !== "third_party_upstream_pe") {
      addIssue(errors, "TP_PE_WRONG_PROVENANCE",
        `third_party_pe_live MUST set pe_provenance="third_party_upstream_pe", got ${JSON.stringify(report.pe_provenance)}`,
        "pe_provenance");
    }
    if (report.transparent_autobatch?.mode !== "ddb") {
      addIssue(errors, "TP_PE_REQUIRES_DDB_SAFE_MODE",
        `third_party_pe_live MUST use transparent_autobatch.mode="ddb", got ${JSON.stringify(report.transparent_autobatch?.mode)}`,
        "transparent_autobatch.mode");
    }
    if (report.sha_format === "log_prefix12") {
      addIssue(errors, "TP_PE_REQUIRES_FULL_SHA256",
        "third_party_pe_live MUST emit full 64-hex final_fb_sha256", "sha_format");
    }
    if (!Array.isArray(report.upstream_pins) || report.upstream_pins.length === 0) {
      addIssue(errors, "TP_PE_MISSING_UPSTREAM_PINS",
        "third_party_pe_live MUST list pinned upstream repos/versions with SHA-256 or full commit SHA",
        "upstream_pins");
    } else {
      report.upstream_pins.forEach((pin, i) => {
        const hasSha256 = typeof pin?.sha256 === "string" && FULL_SHA256_RE.test(pin.sha256);
        const hasCommit = typeof pin?.commit === "string" && /^[0-9a-f]{40}$/i.test(pin.commit);
        if (!pin?.name || (!hasSha256 && !hasCommit)) {
          addIssue(errors, "TP_PE_INVALID_UPSTREAM_PIN",
            `upstream_pins[${i}] must specify name and 64-hex sha256 or 40-hex commit`,
            `upstream_pins[${i}]`);
        }
      });
    }
  }

  // PR #130 schema validator: GE-Proton11-20 isolated multi-subsystem live Linux profile.
  if (report.schema === "kwfex.truth_audit.proton11_multisub.v1") {
    if (report.wineRuntime !== "GE-Proton11-20") {
      addIssue(errors, "PROTON_WRONG_RUNTIME_TAG",
        `proton11_multisub MUST set wineRuntime="GE-Proton11-20", got ${JSON.stringify(report.wineRuntime)}`,
        "wineRuntime");
    }
    if (report.liveLinuxIntegration !== true || report.env_kind !== "live_linux_vm") {
      addIssue(errors, "PROTON_NOT_LIVE_LINUX",
        "proton11_multisub MUST be env_kind=\"live_linux_vm\" with liveLinuxIntegration=true",
        "liveLinuxIntegration");
    }
    if (/^Wine 11\.0/i.test(String(report.runtime ?? ""))) {
      addIssue(errors, "PROTON_CONFLATED_WITH_WINE11",
        "GE-Proton11-20 report MUST NOT conflate runtime tag with Wine 11.0",
        "runtime");
    }
  }

  return {
    ok: errors.length === 0,
    id: report.id ?? report.schema ?? "unknown",
    env_kind: report.env_kind ?? "unknown",
    errors,
    warnings,
  };
}

/**
 * Lightweight static check across source tree files for obvious anti-patterns:
 *  - hardcoded liveLinuxIntegration: true inside v8_mock_tlb_only scripts
 *  - C/Wasm DTLB header safety invariants (CODE_FLAG mask, overflow/bounds guard,
 *    no conflicting static inline vs exported symbol signatures in the same TU)
 */
export function auditCHeaderText(filePath, text) {
  const findings = [];
  const isDtlbHeader = /dtlb|tlb_contract/i.test(filePath) || /KWFEX_TLB_CODE_FLAG/.test(text);
  if (isDtlbHeader && /\.[ch]$/.test(filePath)) {
    const definesCodeFlag = /#define\s+KWFEX_TLB_CODE_FLAG\s+UINT64_C\(0x8000000000000000\)/.test(text);
    const usesCodeFlag = /KWFEX_TLB_CODE_FLAG/.test(text);
    if (usesCodeFlag && !definesCodeFlag && !/kwfex_fastmem_tlb_contract_v1\.h/.test(text)) {
      findings.push({
        code: "HDR_CODE_FLAG_UNVERIFIED_SOURCE",
        file: filePath,
        message: "uses KWFEX_TLB_CODE_FLAG without defining UINT64_C(0x8000000000000000) or including kwfex_fastmem_tlb_contract_v1.h",
      });
    }
    if (/dtlb_lookup_span|dtlb_preflight_span/.test(text)) {
      if (!/is_write\s*&&\s*tag\s*==\s*\(\s*vpn\s*\|\s*KWFEX_TLB_CODE_FLAG\s*\)/.test(text)) {
        findings.push({
          code: "HDR_MISSING_CODE_FLAG_WRITE_CHECK",
          file: filePath,
          message: "DTLB lookup/preflight missing exact `is_write && tag == (vpn | KWFEX_TLB_CODE_FLAG)` abort guard",
        });
      }
      if (!/mem_bytes\s*-\s*host_page/.test(text) && !/host_page\s*>\s*mem_bytes/.test(text)) {
        findings.push({
          code: "HDR_MISSING_HOST_PAGE_BOUNDS_CHECK",
          file: filePath,
          message: "DTLB lookup missing overflow-safe `mem_bytes - host_page` bounds check",
        });
      }
      if (!/UINT64_MAX\s*-/.test(text)) {
        findings.push({
          code: "HDR_MISSING_UINT64_OVERFLOW_GUARD",
          file: filePath,
          message: "DTLB lookup/preflight missing `UINT64_MAX - ...` addition overflow guard",
        });
      }
    }
    if (/static\s+inline\s+uint64_t\s+kwfex_mem1_dtlb_validate_base/.test(text)) {
      if (!/\(\s*base\s*&\s*UINT64_C\(7\)\s*\)\s*!=\s*0/.test(text)) {
        findings.push({
          code: "HDR_MISSING_TLB_BASE_ALIGN_CHECK",
          file: filePath,
          message: "tlb_base validator missing 8-byte alignment check",
        });
      }
    }
  }
  return findings;
}

export function auditPEAndCounterText(filePath, text) {
  const findings = [];
  if (/\.c$/.test(filePath)) {
    // Catch Win32/Wine footgun: CreateCompatibleBitmap() on a DC that had a CreateDIBSection selected
    // produces a DIBSection (is_bitmapobj_dib == 1), NOT a true DDB!
    const createsDib = /CreateDIBSection\s*\(/.test(text);
    const selectsInto = [...text.matchAll(/SelectObject\s*\(\s*(\w+)\s*,/g)].map((m) => m[1]);
    for (const m of text.matchAll(/CreateCompatibleBitmap\s*\(\s*(\w+)\s*,/g)) {
      const dcVar = m[1];
      if (createsDib && selectsInto.includes(dcVar) && !/GetDC\s*\(\s*NULL\s*\)/.test(dcVar)) {
        // Ignore if dcVar was assigned directly from GetDC(NULL).
        const isScreenDc = new RegExp(`\\b${dcVar}\\s*=\\s*GetDC\\s*\\(\\s*NULL\\s*\\)`).test(text);
        if (!isScreenDc) {
          findings.push({
            code: "PE_CCB_ON_DIBSECTION_DC",
            file: filePath,
            message: `CreateCompatibleBitmap(${dcVar}, ...) called on DC with SelectObject() + CreateDIBSection() in TU — Wine creates a DIBSection (is_bitmapobj_dib==1), not a true DDB`,
          });
        }
      }
    }
  }
  if (/\.mjs$/.test(filePath)) {
    // Catch silent null/undefined -> 0 coercion on autobatch telemetry counters.
    const badCoerce = /\?\.\s*(queued|dibsection_skipped|batches|flushed)\s*\?\?\s*0\b/;
    if (badCoerce.test(text)) {
      findings.push({
        code: "COUNTER_SILENT_NULL_TO_ZERO",
        file: filePath,
        message: "autobatch counter silently coerced from undefined/null to 0 (`?.queued ?? 0` or `?.dibsection_skipped ?? 0`) — report n/a or fail explicitly",
      });
    }
  }
  if (/\.(c|h|mjs)$/.test(filePath)) {
    // Catch Wine 11.0 draw_glyph_8888 (0..16 intensity_range / aa_color) forwarded to linear 0..255 alpha8.
    const refsWineGlyph = /\b(kwfex_ab_draw_glyph_8888|draw_glyph_8888)\b/.test(text);
    const refsLinearAlpha8 = /\b(KBT1_CMD_GLYPH_ALPHA8|KPF1_GLYPH_ALPHA8)\b/.test(text);
    const refsAa16Guard = /\b(KBT1_GLYPH_WINE_AA16|KPF1_GLYPH_WINE_AA16|WINE_AA16|WINE_AA17|intensity_range|aa_color|aa_rgb)\b/.test(text);
    if (refsWineGlyph && refsLinearAlpha8 && !refsAa16Guard) {
      findings.push({
        code: "WINE_GLYPH_AA16_SEMANTIC_MISMATCH",
        file: filePath,
        message: "Wine 11.0 draw_glyph_8888 uses 0..16 intensity_range/aa_color, NOT linear 0..255 alpha8 — require explicit AA16/AA17 mode guard",
      });
    }
  }
  return findings;
}

export function auditSourceTree(rootDir) {
  const findings = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir)) {
      if (entry === ".git" || entry === "node_modules") continue;
      const full = join(dir, entry);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else if (/\.(mjs|js|c|h)$/.test(entry)) {
        const text = readFileSync(full, "utf8");
        if (/v8_mock_tlb_only/.test(text) && /liveLinuxIntegration\s*[:=]\s*true/.test(text)) {
          findings.push({
            code: "SRC_MOCK_CLAIMS_LIVE",
            file: full,
            message: "file mentions v8_mock_tlb_only AND sets liveLinuxIntegration: true",
          });
        }
        findings.push(...auditCHeaderText(full, text));
        findings.push(...auditPEAndCounterText(full, text));
      }
    }
  };
  walk(rootDir);
  return findings;
}

function main() {
  const args = process.argv.slice(2);
  let strictTimerFloor = false;
  let scanSrc = null;
  let scanSrcWarnOnly = false;
  const files = [];

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--strict-timer-floor") {
      strictTimerFloor = true;
    } else if (args[i] === "--scan-src") {
      scanSrc = args[++i];
    } else if (args[i] === "--scan-src-warn") {
      scanSrcWarnOnly = true;
    } else if (args[i] === "--help" || args[i] === "-h") {
      console.log("Usage: node audit_truth_gates.mjs [--strict-timer-floor] [--scan-src <dir>] [--scan-src-warn] <report.json>...");
      process.exit(0);
    } else {
      files.push(args[i]);
    }
  }

  let failed = false;
  for (const f of files) {
    const abs = resolve(f);
    const report = JSON.parse(readFileSync(abs, "utf8"));
    const res = auditReport(report, { strictTimerFloor });
    const status = res.ok ? "PASS" : "FAIL";
    console.log(`TRUTH_AUDIT ${status} id=${res.id} env=${res.env_kind} errors=${res.errors.length} warnings=${res.warnings.length} file=${f}`);
    for (const w of res.warnings) console.log(`  WARN [${w.code}] ${w.path ? `${w.path}: ` : ""}${w.message}`);
    for (const e of res.errors) console.log(`  FAIL [${e.code}] ${e.path ? `${e.path}: ` : ""}${e.message}`);
    if (!res.ok) failed = true;
  }

  if (scanSrc) {
    const findings = auditSourceTree(resolve(scanSrc));
    const status = findings.length === 0 ? "PASS" : (scanSrcWarnOnly ? "WARN" : "FAIL");
    console.log(`TRUTH_SRC_SCAN ${status} dir=${scanSrc} findings=${findings.length}`);
    for (const fn of findings) console.log(`  ${scanSrcWarnOnly ? "WARN" : "FAIL"} [${fn.code}] ${fn.file}: ${fn.message}`);
    if (findings.length > 0 && !scanSrcWarnOnly) failed = true;
  }

  process.exit(failed ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main();
}

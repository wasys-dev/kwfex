// SPDX-License-Identifier: MIT
// Adversarial self-test suite for audit_truth_gates.mjs.
// Proves the verifier REJECTS every historical failure mode and PASSES real sanitized CI snapshots.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { auditReport, auditCHeaderText, auditPEAndCounterText, classifyTrialComparison } from "./audit_truth_gates.mjs";
import { buildHonestDashboard } from "./render_honest_dashboard.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const loadFixture = (name) => JSON.parse(readFileSync(resolve(here, "fixtures", name), "utf8"));
const clone = (x) => JSON.parse(JSON.stringify(x));
const hasCode = (res, code) => res.errors.some((e) => e.code === code);
const hasWarn = (res, code) => res.warnings.some((w) => w.code === code);

let passed = 0;
function check(name, fn) {
  fn();
  passed++;
  console.log(`PASS [TRUTH_TEST] ${name}`);
}

// 1. Real sanitized CI snapshots PASS all hard gates.
check("real_snapshot_pr123_passes_and_flags_64x64_copy_sub_us_floor", () => {
  const r = auditReport(loadFixture("pr123_53267138632_sanitized.json"));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
  assert.ok(hasWarn(r, "HAND_SIMD_OVER_2X_SLOWER_SUB_US_TIMER_FLOOR"),
    "expected #123 64x64 copy (0.0011 vs 0.0001) to be flagged");
});

check("real_snapshot_pr123_strict_timer_floor_rejects_64x64_copy", () => {
  const r = auditReport(loadFixture("pr123_53267138632_sanitized.json"), { strictTimerFloor: true });
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "HAND_SIMD_SLOWER_THAN_PURE_DISTORTION"));
});

check("real_snapshot_pr122_passes", () => {
  const r = auditReport(loadFixture("pr122_53267211713_sanitized.json"));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

check("real_snapshot_pr124_passes_with_honest_warnings", () => {
  const r = auditReport(loadFixture("pr124_53266587398_sanitized.json"));
  assert.equal(r.ok, true, JSON.stringify(r.errors));
  assert.ok(hasWarn(r, "TRUNCATED_SHA256_PREFIX_12"));
  assert.ok(hasWarn(r, "DIBSECTION_SKIPPED_ZERO_OPT_IN"));
});

// 2. Historical failure mode: JS Map.get mock distortion (hand_simd > 2x slower than hand_pure).
check("rejects_js_map_get_mock_distortion", () => {
  const f = loadFixture("pr123_53267138632_sanitized.json");
  const bad = clone(f);
  const row = bad.benchmark.rows.find((x) => x.size === "256x256" && x.op === "blend" && x.il === "IL1");
  row.hand_simd_ms = 0.250; // 3.41x slower than hand_pure_ms=0.0733
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "HAND_SIMD_SLOWER_THAN_PURE_DISTORTION"));
});

// 3. Historical failure mode: hidden hand solid/copy bypass (0 read slices on non-solid op).
check("rejects_hidden_hand_copy_bypass", () => {
  const bad = clone(loadFixture("pr123_53267138632_sanitized.json"));
  const row = bad.benchmark.rows.find((x) => x.size === "256x256" && x.op === "copy");
  row.hand_slices.read = 0;
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "HIDDEN_HAND_SHORTCUT"));
});

// 4. Missing explicit host slice counts for hand reference.
check("rejects_missing_hand_slice_counts", () => {
  const bad = clone(loadFixture("pr123_53267138632_sanitized.json"));
  delete bad.benchmark.rows[0].hand_slices;
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "MISSING_HOST_SLICE_COUNTS"));
});

// 5. Pixel math / inner vec call / env import / staging copy violations.
check("rejects_pixel_math_inner_vec_env_imports_and_staging_copies", () => {
  const bad = clone(loadFixture("pr123_53267138632_sanitized.json"));
  bad.benchmark.pixel_math_changes = 1;
  bad.benchmark.inner_vec_calls = 3;
  bad.benchmark.env_imports = 1;
  bad.benchmark.copy_b2p = 64;
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "PIXEL_MATH_CHANGED"));
  assert.ok(hasCode(r, "INNER_VEC_CALLS_NONZERO"));
  assert.ok(hasCode(r, "ENV_IMPORTS_NONZERO"));
  assert.ok(hasCode(r, "STAGING_COPY_NONZERO"));
});

// 6. Historical failure mode: unlabeled mock / conflating mock as live Linux.
check("rejects_unlabeled_mock_and_conflated_live_claim", () => {
  const bad1 = clone(loadFixture("pr123_53267138632_sanitized.json"));
  delete bad1.env_kind;
  assert.ok(hasCode(auditReport(bad1), "ENV_KIND_MISSING_OR_INVALID"));

  const bad2 = clone(loadFixture("pr123_53267138632_sanitized.json"));
  bad2.liveLinuxIntegration = true;
  assert.ok(hasCode(auditReport(bad2), "MOCK_CONFLATED_AS_LIVE"));

  const bad3 = clone(loadFixture("pr123_53267138632_sanitized.json"));
  bad3.env_kind = "live_linux_vm";
  bad3.liveLinuxIntegration = true;
  const r3 = auditReport(bad3);
  assert.ok(hasCode(r3, "MISSING_VM_HALT_TUPLES"));
  assert.ok(hasCode(r3, "MISSING_OR_FAILED_PARITY"));
  assert.ok(hasCode(r3, "MISSING_LIVE_WORKLOADS"));
  assert.ok(hasCode(r3, "MISSING_SAFETY_SECTION"));
});

// 7. Dirty VM halt tuple and short unlabeled SHA-256 on live_linux_vm.
check("rejects_dirty_vm_halt_and_short_unlabeled_sha256", () => {
  const bad = clone(loadFixture("pr124_53266587398_sanitized.json"));
  bad.vm_halts[0].reason = "timeout";
  bad.sha_format = "full_sha256"; // prefixes are only 12 chars -> MUST FAIL!
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "DIRTY_VM_HALT_TUPLE"));
  assert.ok(hasCode(r, "INVALID_OR_MISSING_SHA256"));
});

// 8. Historical failure mode: missing ro_mutated_bytes === 0 / code_flag violation / parent touched.
check("rejects_missing_ro_mutated_bytes_and_safety_violations", () => {
  const bad = clone(loadFixture("pr124_53266587398_sanitized.json"));
  delete bad.safety.ro_mutated_bytes;
  bad.safety.codeFlagDirectWriteViolations = 1;
  bad.safety.cow_child_exit = 11;
  bad.safety.parent_untouched = false;
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "RO_MUTATED_BYTES_NONZERO_OR_MISSING"));
  assert.ok(hasCode(r, "CODE_FLAG_VIOLATION_OR_MISSING"));
  assert.ok(hasCode(r, "COW_CHILD_EXIT_NONZERO_OR_MISSING"));
  assert.ok(hasCode(r, "PARENT_NOT_UNTOUCHED"));
});

// 9. Historical failure mode: dibsection opt-in unlabeled or not deferred in safe ddb mode.
check("rejects_unlabeled_dibsection_and_ddb_without_defer", () => {
  const bad1 = clone(loadFixture("pr124_53266587398_sanitized.json"));
  bad1.transparent_autobatch.explicit_opt_in = false;
  assert.ok(hasCode(auditReport(bad1), "DIBSECTION_WITHOUT_EXPLICIT_OPT_IN"));

  const bad2 = clone(loadFixture("pr124_53266587398_sanitized.json"));
  bad2.transparent_autobatch.mode = "ddb";
  bad2.transparent_autobatch.dibsection_deferred = false;
  bad2.transparent_autobatch.workloads[0].has_dibsection = true;
  bad2.transparent_autobatch.workloads[0].guest_ab.dibsection_skipped = 0;
  bad2.transparent_autobatch.workloads[0].guest_ab.errors = 1;
  const r2 = auditReport(bad2);
  assert.ok(hasCode(r2, "DDB_MODE_MISSING_DIBSECTION_DEFER_FLAG"));
  assert.ok(hasCode(r2, "DDB_MODE_DIBSECTION_NOT_DEFERRED"));
  assert.ok(hasCode(r2, "AUTOBATCH_WORKLOAD_ERRORS_NONZERO"));
});

// 10. Valid safe ddb mode with dibsection_skipped > 0 passes cleanly.
check("passes_safe_ddb_mode_when_dibsection_skipped", () => {
  const good = clone(loadFixture("pr124_53266587398_sanitized.json"));
  good.transparent_autobatch.mode = "ddb";
  good.transparent_autobatch.explicit_opt_in = false;
  good.transparent_autobatch.dibsection_deferred = true;
  good.transparent_autobatch.dibsection_expected_skipped = 2;
  good.transparent_autobatch.dibsection_skipped = 2;
  good.transparent_autobatch.workloads[0].has_dibsection = true;
  good.transparent_autobatch.workloads[0].guest_ab.dibsection_skipped = 2;
  const r = auditReport(good);
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

// 11. Historical failure mode: single-trial noise & overlapping [min..max] overclaimed as WIN.
check("rejects_single_trial_noise_and_overlapping_win_claim", () => {
  const bad = clone(loadFixture("pr124_53266587398_sanitized.json"));
  bad.workloads[0].arms.coarse_pipeline.trial_count = 1;
  bad.workloads[0].arms.coarse_pipeline.claimed_verdict = "WIN";
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "INSUFFICIENT_TRIALS"));
  assert.ok(hasCode(r, "OVERCLAIMED_WIN"));

  const cls = classifyTrialComparison({
    baseline: { trial_count: 3, median_ms: 228.8787, min_ms: 216.9669, max_ms: 890.4284 },
    candidate: { trial_count: 3, median_ms: 210.9326, min_ms: 196.4852, max_ms: 861.8085 },
  });
  assert.equal(cls.verdict, "INCONCLUSIVE");

  const bad2 = clone(loadFixture("pr124_53266587398_sanitized.json"));
  bad2.workloads[0].arms.coarse_pipeline.claimed_verdict = "WIN";
  assert.ok(hasCode(auditReport(bad2), "OVERCLAIMED_WIN"));
});

// 12. Missing / invalid PE provenance.
check("rejects_missing_or_invalid_pe_provenance", () => {
  const bad = clone(loadFixture("pr124_53266587398_sanitized.json"));
  bad.pe_provenance = "real_windows_app";
  assert.ok(hasCode(auditReport(bad), "PE_PROVENANCE_MISSING_OR_INVALID"));
});

// 13. Full 64-hex SHA-256 live report passes with zero SHA truncation warnings.
check("passes_full_sha256_live_report_cleanly", () => {
  const full = clone(loadFixture("pr124_53266587398_sanitized.json"));
  full.sha_format = "full_sha256";
  full.workloads.forEach((w, idx) => {
    w.final_fb_sha256 = String(idx).repeat(64).slice(0, 64);
  });
  const r = auditReport(full);
  assert.equal(r.ok, true, JSON.stringify(r.errors));
  assert.ok(!hasWarn(r, "TRUNCATED_SHA256_PREFIX_12"));
});

// 14. C/Wasm DTLB header safety linter catches missing CODE_FLAG/bounds/overflow/align checks.
check("c_header_linter_accepts_safe_dtlb_header_and_rejects_gaps", () => {
  const goodHdr = `
    #include "kwfex_fastmem_tlb_contract_v1.h"
    static inline uint64_t kwfex_mem1_dtlb_validate_base(uint64_t base, uint64_t mem_bytes) {
      if ((base & UINT64_C(7)) != 0u) return 0u;
      return base;
    }
    static inline int32_t dtlb_lookup_span(int is_write, uint64_t tag, uint64_t vpn, uint64_t host_page, uint64_t mem_bytes) {
      if (is_write && tag == (vpn | KWFEX_TLB_CODE_FLAG)) return -6;
      if (host_page > mem_bytes || (mem_bytes - host_page) < 4096u) return 0;
      if (host_page > UINT64_MAX - 4096u) return 0;
      return 4096;
    }
  `;
  assert.deepEqual(auditCHeaderText("kwfex_mem1_inline_dtlb.h", goodHdr), []);

  const badHdr = `
    static inline uint64_t kwfex_mem1_dtlb_validate_base(uint64_t base, uint64_t mem_bytes) {
      return base;
    }
    static inline int32_t dtlb_lookup_span(int is_write, uint64_t tag, uint64_t vpn, uint64_t host_page, uint64_t mem_bytes) {
      if (tag == KWFEX_TLB_CODE_FLAG) return -6;
      return 4096;
    }
  `;
  const codes = new Set(auditCHeaderText("kwfex_mem1_inline_dtlb.h", badHdr).map((f) => f.code));
  assert.ok(codes.has("HDR_CODE_FLAG_UNVERIFIED_SOURCE"));
  assert.ok(codes.has("HDR_MISSING_CODE_FLAG_WRITE_CHECK"));
  assert.ok(codes.has("HDR_MISSING_HOST_PAGE_BOUNDS_CHECK"));
  assert.ok(codes.has("HDR_MISSING_UINT64_OVERFLOW_GUARD"));
  assert.ok(codes.has("HDR_MISSING_TLB_BASE_ALIGN_CHECK"));
});

// 15. Honest dashboard partitions live Wine, live GE-Proton, and V8 mock strictly, and refuses failing reports.
check("honest_dashboard_partitions_runtimes_and_fails_closed", () => {
  const r123 = loadFixture("pr123_53267138632_sanitized.json");
  const r122 = loadFixture("pr122_53267211713_sanitized.json");
  const r124 = loadFixture("pr124_53266587398_sanitized.json");
  const proton = clone(r124);
  proton.id = "synthetic-proton-fixture";
  proton.wineRuntime = "GE-Proton11-20";

  const okDash = buildHonestDashboard([r123, r122, r124, proton]);
  assert.equal(okDash.ok, true, JSON.stringify(okDash.rejected));
  assert.deepEqual(okDash.acceptedCounts, { live_wine: 1, live_proton: 1, v8_mock: 2 });
  assert.ok(okDash.markdown.includes("## 1. LIVE ABI 10 LINUX (`Wine 11.0`)"));
  assert.ok(okDash.markdown.includes("## 2. LIVE ABI 10 LINUX (`GE-Proton11-20`)"));
  assert.ok(okDash.markdown.includes("## 3. V8 MOCK TLB ONLY (`liveLinuxIntegration: false`)"));
  assert.ok(okDash.markdown.includes("INCONCLUSIVE"));
  assert.ok(okDash.markdown.includes("synthetic-proton-fixture"));

  const bad = clone(r123);
  bad.liveLinuxIntegration = true;
  const failDash = buildHonestDashboard([r124, bad]);
  assert.equal(failDash.ok, false);
  assert.equal(failDash.markdown, null);
  assert.equal(failDash.rejected.length, 1);
  assert.equal(failDash.rejected[0].id, "pr123-53267138632");
});

// 16. PR #128 real sanitized snapshot + rejection of missing/overlapping scenario provenance.
check("pr128_dibdrv_component_schema_passes_and_rejects_mislabeled_provenance", () => {
  const f128 = loadFixture("pr128_53271026990_sanitized.json");
  assert.equal(auditReport(f128).ok, true, JSON.stringify(auditReport(f128).errors));

  const bad = clone(f128);
  bad.dibdrv_component.pure_mit_helper_scenarios.push("patblt_solid_patcopy");
  bad.dibdrv_component.traps_hit = 1;
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "DIBDRV_COMP_SCENARIO_PROVENANCE_COUNT_MISMATCH"));
  assert.ok(hasCode(r, "DIBDRV_COMP_SCENARIO_PROVENANCE_OVERLAP"));
  assert.ok(hasCode(r, "DIBDRV_COMP_TRAPS_HIT_NONZERO"));
});

// 17. PR #126 real sanitized inline DTLB snapshot passes cleanly.
check("pr126_inline_dtlb_snapshot_passes", () => {
  const f126 = loadFixture("pr126_53271209236_sanitized.json");
  const r = auditReport(f126);
  assert.equal(r.ok, true, JSON.stringify(r.errors));
});

// 18. PR #129 third-party PE schema rejects synthetic provenance, dibsection mode, prefix12, and unpinned repos.
check("pr129_third_party_pe_schema_enforces_pins_ddb_and_full_sha", () => {
  const good = clone(loadFixture("pr124_53266587398_sanitized.json"));
  good.schema = "kwfex.truth_audit.third_party_pe_live.v1";
  good.pe_provenance = "third_party_upstream_pe";
  good.sha_format = "full_sha256";
  good.workloads.forEach((w, idx) => { w.final_fb_sha256 = String(idx + 1).repeat(64).slice(0, 64); w.pe_provenance = "third_party_upstream_pe"; });
  good.transparent_autobatch.mode = "ddb";
  good.transparent_autobatch.explicit_opt_in = false;
  good.transparent_autobatch.dibsection_deferred = true;
  good.upstream_pins = [
    { name: "SDL2-2.30.11", sha256: "8b8d4aef2038533da814965220f88f77d60dfa0f32685f80ead65e501337da7f" },
    { name: "Nuklear-4.12.8", commit: "242f35efa067a46c595645eeda7b1771ea1f83b1" },
  ];
  assert.equal(auditReport(good).ok, true, JSON.stringify(auditReport(good).errors));

  const bad = clone(good);
  bad.pe_provenance = "self_authored_synthetic_pe";
  bad.transparent_autobatch.mode = "dibsection";
  bad.sha_format = "log_prefix12";
  bad.upstream_pins = [{ name: "SDL2-2.30.11" }];
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "TP_PE_WRONG_PROVENANCE"));
  assert.ok(hasCode(r, "TP_PE_REQUIRES_DDB_SAFE_MODE"));
  assert.ok(hasCode(r, "TP_PE_REQUIRES_FULL_SHA256"));
  assert.ok(hasCode(r, "TP_PE_INVALID_UPSTREAM_PIN"));
});

// 19. PR #130 GE-Proton11-20 schema rejects Wine 11.0 conflation.
check("pr130_proton11_schema_enforces_runtime_isolation", () => {
  const good = clone(loadFixture("pr124_53266587398_sanitized.json"));
  good.schema = "kwfex.truth_audit.proton11_multisub.v1";
  good.wineRuntime = "GE-Proton11-20";
  good.runtime = "GE-Proton11-20";
  assert.equal(auditReport(good).ok, true, JSON.stringify(auditReport(good).errors));

  const bad = clone(good);
  bad.wineRuntime = "Wine 11.0";
  bad.runtime = "Wine 11.0 wow64";
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "PROTON_WRONG_RUNTIME_TAG"));
  assert.ok(hasCode(r, "PROTON_CONFLATED_WITH_WINE11"));
});

// 20. PR #123 v2 schema: min_trial_ms >= 2.0 passes cleanly; min_trial_ms < 0.5 fails under --strict-timer-floor.
check("pr123_v2_schema_enforces_min_trial_ms_and_spreads", () => {
  const v2 = clone(loadFixture("pr123_53267138632_sanitized.json"));
  v2.schema = "kwfex.truth_audit.llvm_bench.v2";
  v2.benchmark.rows.forEach((row) => {
    row.min_trial_ms = 2.4;
    row.spreads = {
      mem1_llvm: { min: 0.004, median: 0.005, max: 0.006, reps: 7, iters: 512 },
    };
  });
  const copyRow = v2.benchmark.rows.find((x) => x.size === "64x64" && x.op === "copy");
  copyRow.hand_pure_ms = 0.0008;
  assert.equal(auditReport(v2, { strictTimerFloor: true }).ok, true,
    JSON.stringify(auditReport(v2, { strictTimerFloor: true }).errors));

  const bad = clone(v2);
  bad.benchmark.rows[0].min_trial_ms = 0.12;
  bad.benchmark.rows[0].spreads.mem1_llvm.reps = 2;
  const r = auditReport(bad, { strictTimerFloor: true });
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "BENCH_MIN_TRIAL_MS_TOO_SHORT"));
  assert.ok(hasCode(r, "BENCH_INSUFFICIENT_REPS"));
});

// 21. Static catches for CreateCompatibleBitmap on DIBSection-selected DC & silent `?.queued ?? 0`.
check("pe_ddb_and_counter_null_coercion_linters", () => {
  const badC = `
    HDC mem = CreateCompatibleDC(NULL);
    HBITMAP proto = CreateDIBSection(mem, &bmi, 0, &bits, NULL, 0);
    SelectObject(mem, proto);
    HBITMAP ddb = CreateCompatibleBitmap(mem, 512, 512);
  `;
  assert.ok(auditPEAndCounterText("tp1_sdl2_sprite.c", badC).some((f) => f.code === "PE_CCB_ON_DIBSECTION_DC"));

  const goodC = `
    HDC screen_dc = GetDC(NULL);
    HDC ddb_dc = CreateCompatibleDC(screen_dc);
    HBITMAP dib = CreateDIBSection(screen_dc, &bmi, 0, &bits, NULL, 0);
    SelectObject(ddb_dc, dib);
    HBITMAP ddb = CreateCompatibleBitmap(screen_dc, 512, 512);
  `;
  assert.deepEqual(auditPEAndCounterText("ddb_dibsection_probe.c", goodC), []);

  const badMjs = "const queued = Number(aw.autobatch_counters?.queued ?? 0);";
  assert.ok(auditPEAndCounterText("compare_third_party_pe.mjs", badMjs).some((f) => f.code === "COUNTER_SILENT_NULL_TO_ZERO"));
  const goodMjs = "const queued = aw.autobatch_counters?.queued ?? 'n/a';";
  assert.deepEqual(auditPEAndCounterText("compare_third_party_pe.mjs", goodMjs), []);
});

// 22. Catch Wine 11.0 draw_glyph_8888 (0..16 intensity_range) routed to linear 0..255 alpha8 without AA16 guard.
check("wine_glyph_aa16_semantic_mismatch_linter", () => {
  const badC = `
    int kwfex_ab_draw_glyph_8888(const dib_info *dst, const dib_info *glyph) {
      return enqueue_cmd(KBT1_CMD_GLYPH_ALPHA8, 0u);
    }
  `;
  assert.ok(auditPEAndCounterText("wine_c2_vtable_provider.c", badC).some((f) => f.code === "WINE_GLYPH_AA16_SEMANTIC_MISMATCH"));

  const goodC = `
    int kwfex_ab_draw_glyph_8888(const dib_info *dst, const dib_info *glyph) {
      return enqueue_cmd(KBT1_CMD_GLYPH_ALPHA8, KBT1_GLYPH_WINE_AA16);
    }
  `;
  assert.deepEqual(auditPEAndCounterText("wine_c2_vtable_provider.c", goodC), []);
});

// 23. Reject non-zero dtlbPreRefillHits (Wasm inline-DTLB bypass) while allowing genuine post-refill hits.
check("dtlb_pre_refill_hits_zero_gate", () => {
  const clean = clone(loadFixture("pr124_53266587398_sanitized.json"));
  clean.dtlb_refill_audit = { dtlbPreRefillHits: 0, dtlbPostRefillHits: 11768 };
  assert.equal(auditReport(clean).ok, true, JSON.stringify(auditReport(clean).errors));

  const bad = clone(clean);
  bad.dtlb_refill_audit = { dtlbPreRefillHits: 42, dtlbPostRefillHits: 11726 };
  const r = auditReport(bad);
  assert.equal(r.ok, false);
  assert.ok(hasCode(r, "DTLB_PRE_REFILL_BYPASS"));
});

console.log(`TRUTH_GATE_SELF_TESTS=PASS total=${passed}`);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Renders `real_app_profile_report.json` as honest GitHub Markdown tables
 * (for `$GITHUB_STEP_SUMMARY`), strictly tagging runtime (`wine11` vs
 * `ge-proton11-20`) so measurements are never conflated.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const reportPath = resolve(opt("--report", "out/real-app-profile/real_app_profile_report.json"));
const runtimeTag = opt("--runtime", "wine11");
if (runtimeTag !== "wine11" && runtimeTag !== "ge-proton11-20") {
  throw new Error(`invalid --runtime: ${runtimeTag} (expected wine11 | ge-proton11-20)`);
}

const report = JSON.parse(readFileSync(reportPath, "utf8"));
const runtimeLabel = runtimeTag === "wine11" ? "Wine 11.0 x86-64" : "GE-Proton11-20 x86-64";
const baseArm = report.baseline_arm;
const candArm = report.candidate_arm;
const llvmArm = report.llvm_arm ?? null;
const autobatchArm = report.autobatch_arm ?? null;
const coarseArm = report.coarse_arm ?? null;
const lines = [];

lines.push(`## Real-App Whole-System Profile — ${runtimeLabel} (\`${runtimeTag}\`)`);
lines.push("");
lines.push(`> **Workload note:** \`desktop_doc_app.exe\`, \`game2d_loop_app.exe\`, \`game2d_sustained\` (300f), and \`asset_pack_app.exe\` are **self-authored synthetic multi-subsystem Win32 PEs running on live ABI 10 Linux + Wine 11.0** (not third-party commercial games).`);
lines.push("");
lines.push(`- **Schema:** \`${report.schema}\` | **Live Linux:** \`${report.liveLinuxIntegration}\` | **Baseline:** \`${baseArm}\` | **Vtable M1:** \`${candArm ?? "none"}\` | **LLVM Auto-mem1:** \`${llvmArm ?? "none"}\` | **AutoBatch:** \`${autobatchArm ?? "none"}\` | **Coarse:** \`${coarseArm ?? "none"}\``);
lines.push(`- **Coarse pipeline slot:** \`${report.coarse_pipeline_slot?.status ?? "unknown"}\``);
if (report.kbt1_mem1_cow_probe) {
  const cp = report.kbt1_mem1_cow_probe;
  lines.push(`- **Live Linux \`KBT1-MEM1\` COW/RO Probe:** \`ok=${cp.ok}\` | \`parent_untouched=${cp.parent_untouched}\` | \`minflt_delta=${cp.minflt_delta}\` | \`ro_mode=${cp.ro_mode}\` | \`ro_mutated_bytes=${cp.ro_mutated_bytes}\``);
}
if (report.kad1_mem1_cow_probe) {
  const dp = report.kad1_mem1_cow_probe;
  lines.push(`- **Live Linux \`KAD1-MEM1\` (PNG+zlib) COW/RO Probe:** \`ok=${dp.ok}\` | \`parent_untouched=${dp.parent_untouched}\` | \`minflt_delta=${dp.minflt_delta}\` | \`kad1_ro=${dp.kad1_ro_mode}\` | \`kaz1_ro=${dp.kaz1_ro_mode}\` | \`ro_mutated_bytes=${dp.ro_mutated_bytes}\``);
}
if (report.ktx1_live_probe) {
  const kp = report.ktx1_live_probe;
  lines.push(`- **Live Linux \`KTX1/KTB1\` (FreeType 2.13.3) Probe:** \`ok=${kp.ok}\` | \`gray=${kp.gray_glyphs}\` (\`warm=${kp.gray_warm_hits}\`) | \`lcd=${kp.lcd_glyphs}\` | \`ktb1_runs=${kp.ktb1_runs}\` | \`parent_untouched=${kp.parent_untouched}\` | \`minflt_delta=${kp.minflt_delta}\` | \`ro_mode=${kp.ro_mode}\` | \`ro_mutated_bytes=${kp.ro_mutated_bytes}\``);
}
if (report.ddb_dibsection_probe) {
  const dp = report.ddb_dibsection_probe;
  lines.push(`- **Live Wine 11.0 \`ddb\` vs \`dibsection\` Gating Probe:** \`ok=${dp.ok}\` | \`ddb\` (\`skipped=${dp.ddb?.counters?.dibsection_skipped ?? "?"}\`, \`queued=${dp.ddb?.counters?.queued ?? "?"}\`) | \`dibsection\` (\`skipped=${dp.dibsection?.counters?.dibsection_skipped ?? "?"}\`, \`queued=${dp.dibsection?.counters?.queued ?? "?"}\`)`);
}
lines.push("");
lines.push("### End-to-End Whole-App Summary");
lines.push("");
lines.push("| Workload | Stock (ms) | Vtable M1 (ms) | AutoBatch (ms) | Coarse (ms) | M1 Spd | AB Spd | Coarse Spd | Host Tax (μs/call) | Parity (M1 / AB / Coarse) | Notes |");
lines.push("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | --- |");

const fmtMs = (buckets, ts) => {
  if (!buckets) return "—";
  if (ts && ts.count > 1) return `${ts.median_ms} [${ts.min_ms}..${ts.max_ms}]`;
  return `${buckets.steady_workload_ms}`;
};
for (const [wKey, w] of Object.entries(report.workloads)) {
  const b = w.baseline.buckets;
  const c = w.candidate?.buckets ?? null;
  const ab = w.autobatch?.buckets ?? null;
  const k = w.coarse?.buckets ?? null;
  const spd = w.amdahl_whole_app_speedup !== null ? `${w.amdahl_whole_app_speedup}×` : "n/a";
  const abspd = w.autobatch?.whole_app_speedup !== null && w.autobatch?.whole_app_speedup !== undefined ? `${w.autobatch.whole_app_speedup}×` : "n/a";
  const kspd = w.coarse?.whole_app_speedup !== null && w.coarse?.whole_app_speedup !== undefined ? `${w.coarse.whole_app_speedup}×` : "n/a";
  const tax = ab ? `${ab.us_per_call}` : (k ? `${k.us_per_call}` : (c ? `${c.us_per_call}` : "n/a"));
  const parityM1 = w.parity_ok === null ? "—" : w.parity_ok ? "exact" : "MISMATCH";
  const parityAB = w.autobatch ? w.autobatch.parity_note : "—";
  const parityCoarse = w.coarse ? w.coarse.parity_note : "—";
  let notes = `top: ${w.top_bottleneck.subsystem} (${w.top_bottleneck.share_pct}%)`;
  if (w.game2d_metrics) {
    const bts = w.baseline.trial_summary;
    const abts = w.autobatch?.trial_summary;
    const kts = w.coarse?.trial_summary;
    if (bts?.count > 1 && abts?.count > 1) {
      notes = `FPS ${bts.median_fps}→AB ${abts.median_fps} (${w.autobatch.coarse_calls}c)${kts?.count > 1 ? `→C ${kts.median_fps}` : ""}`;
    } else if (bts?.count > 1 && kts?.count > 1) {
      notes = `FPS ${bts.median_fps} [${bts.min_fps}..${bts.max_fps}]→${kts.median_fps} [${kts.min_fps}..${kts.max_fps}] (calls=${w.coarse.coarse_calls})`;
    } else {
      notes = `FPS ${w.game2d_metrics.stock_fps}→${w.game2d_metrics.thunk_fps}${w.autobatch ? `→AB ${w.autobatch.guest_result.fps}` : ""}${w.coarse ? `→C ${w.coarse.guest_result.fps}` : ""}`;
    }
  } else if (w.baseline.guest_result.fps) {
    notes = `FPS ${w.baseline.guest_result.fps}, p50 ${w.baseline.guest_result.p50_frame_ms}ms, p95 ${w.baseline.guest_result.p95_frame_ms}ms`;
  }
  lines.push(`| \`${wKey}\` | ${fmtMs(b, w.baseline.trial_summary)} | ${fmtMs(c, w.candidate?.trial_summary)} | ${fmtMs(ab, w.autobatch?.trial_summary)} | ${fmtMs(k, w.coarse?.trial_summary)} | ${spd} | ${abspd} | ${kspd} | ${tax} | ${parityM1} / ${parityAB} / ${parityCoarse} | ${notes} |`);
}

if (report.workloads.game2d_loop_app && report.workloads.game2d_sustained) {
  const subShare = (w, armKey, name) => {
    const s = w?.[armKey]?.subsystems?.find((x) => x.subsystem === name);
    return s ? `${s.ms}ms (${s.share_pct}%)` : "—";
  };
  const g60 = report.workloads.game2d_loop_app;
  const g300 = report.workloads.game2d_sustained;
  lines.push("");
  lines.push("### Amdahl's Law Setup Amortization (`60` vs `300` frames)");
  lines.push("");
  lines.push("| Workload | Frames | Stock `setup_and_teardown` | AutoBatch `setup_and_teardown` | Coarse `setup_and_teardown` | AB Spd | Coarse Spd | Stock FPS | AB FPS | Coarse FPS |");
  lines.push("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
  for (const [k, w] of [["game2d_loop_app", g60], ["game2d_sustained", g300]]) {
    const frames = w.baseline.guest_result.frames ?? "—";
    const abspd = w.autobatch?.whole_app_speedup !== null && w.autobatch?.whole_app_speedup !== undefined ? `${w.autobatch.whole_app_speedup}×` : "n/a";
    const cspd = w.coarse?.whole_app_speedup !== null && w.coarse?.whole_app_speedup !== undefined ? `${w.coarse.whole_app_speedup}×` : "n/a";
    const bfps = w.baseline.guest_result.fps ?? "—";
    const abfps = w.autobatch?.guest_result?.fps ?? "—";
    const cfps = w.coarse?.guest_result?.fps ?? "—";
    lines.push(`| \`${k}\` | ${frames} | ${subShare(w, "baseline", "setup_and_teardown")} | ${subShare(w, "autobatch", "setup_and_teardown")} | ${subShare(w, "coarse", "setup_and_teardown")} | ${abspd} | ${cspd} | ${bfps} | ${abfps} | ${cfps} |`);
  }
}

const llvmEntries = Object.entries(report.workloads).filter(([, w]) => w.llvm_mem1);
if (llvmEntries.length > 0) {
  lines.push("");
  lines.push("### Live ABI 10 Linux Verification — PR #123 Verbatim Wine 11.0 LLVM Auto-`mem1`-SIMD (`wine-kpf1-mem1-simd-il2.wasm`)");
  lines.push("");
  lines.push("| Workload | Stock (ms) | Hand SIMD `vtable_m1` (ms) | LLVM Auto-`mem1` (ms) | LLVM Spd | Calls | DTLB Hit % | Pixel Copy (B) | Parity |");
  lines.push("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |");
  for (const [wKey, w] of llvmEntries) {
    const lv = w.llvm_mem1;
    const dtlbPct = lv.dtlb ? `${lv.dtlb.dtlbHitRatePct}%` : "—";
    lines.push(`| \`${wKey}\` | ${fmtMs(w.baseline.buckets, w.baseline.trial_summary)} | ${fmtMs(w.candidate?.buckets, w.candidate?.trial_summary)} | ${fmtMs(lv.buckets, lv.trial_summary)} | ${lv.whole_app_speedup ?? "n/a"}× | ${lv.buckets.thunk_calls} | ${dtlbPct} | ${lv.buckets.pixel_staging_bytes} | ${lv.parity_note} |`);
  }
}

const abCounterEntries = Object.entries(report.workloads).filter(([, w]) => w.autobatch?.guest_counters);
if (abCounterEntries.length > 0) {
  lines.push("");
  lines.push("### Transparent AutoBatch Guest Flush Breakdown (`Z2_AUTOBATCH_GUEST_COUNTERS`)");
  lines.push("");
  lines.push("| Workload | Queued | Batches | Flushed | `dst_sw` | `hazard` | `overflow` | `barrier` | `scroll` | `ineligible` | `dibsection_skipped` | Errors |");
  lines.push("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
  for (const [wKey, w] of abCounterEntries) {
    const gc = w.autobatch.guest_counters;
    lines.push(`| \`${wKey}\` | ${gc.queued ?? 0} | ${gc.batches ?? 0} | ${gc.flushed ?? 0} | ${gc.dst_sw ?? 0} | ${gc.hazard ?? 0} | ${gc.overflow ?? 0} | ${gc.barrier ?? 0} | ${gc.scroll ?? 0} | ${gc.ineligible ?? 0} | ${gc.dibsection_skipped ?? 0} | ${gc.errors ?? 0} |`);
  }
}

for (const [wKey, w] of Object.entries(report.workloads)) {
  lines.push("");
  lines.push(`### Subsystem Breakdown — \`${wKey}\``);
  lines.push("");
  if (w.subsystem_comparison) {
    lines.push("| Subsystem | Stock (ms) | Thunked (ms) | Speedup | Status | Stock Share | Amdahl Max |");
    lines.push("| --- | ---: | ---: | ---: | :---: | ---: | ---: |");
    for (const r of w.subsystem_comparison) {
      const sub = w.baseline.subsystems.find((s) => s.subsystem === r.subsystem);
      lines.push(`| \`${r.subsystem}\` | ${r.stock_ms} | ${r.thunk_ms} | ${r.speedup ?? "n/a"}× | \`${r.status}\` | ${r.stock_share_pct}% | ${sub?.amdahl_max_speedup_if_infinite ?? "n/a"}× |`);
    }
  } else {
    lines.push("| Subsystem | Stock (ms) | Share | Amdahl Max Ceiling |");
    lines.push("| --- | ---: | ---: | ---: |");
    for (const s of w.baseline.subsystems) {
      lines.push(`| \`${s.subsystem}\` | ${s.ms} | ${s.share_pct}% | ${s.amdahl_max_speedup_if_infinite}× |`);
    }
  }
  const top3 = (w.top_3_remaining_bottlenecks ?? []).map((x) => `\`${x.name}\` ${x.ms}ms (${x.share_pct}%)`).join(", ");
  lines.push("");
  lines.push(`**Top 3 remaining bottlenecks:** ${top3}`);
}

process.stdout.write(`${lines.join("\n")}\n`);

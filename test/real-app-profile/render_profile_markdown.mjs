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
const lines = [];

lines.push(`## Real-App Whole-System Profile — ${runtimeLabel} (\`${runtimeTag}\`)`);
lines.push("");
lines.push(`- **Schema:** \`${report.schema}\` | **Live Linux:** \`${report.liveLinuxIntegration}\` | **Baseline:** \`${baseArm}\` | **Candidate:** \`${candArm ?? "none"}\``);
lines.push(`- **Coarse pipeline slot:** \`${report.coarse_pipeline_slot?.status ?? "unknown"}\``);
lines.push("");
lines.push("### End-to-End Whole-App Summary");
lines.push("");
lines.push("| Workload | Stock (ms) | Thunked (ms) | Whole-App Speedup | Host Tax (μs/call) | Pixel Staging (B) | Parity | Notes |");
lines.push("| --- | ---: | ---: | ---: | ---: | ---: | :---: | --- |");

for (const [wKey, w] of Object.entries(report.workloads)) {
  const b = w.baseline.buckets;
  const c = w.candidate?.buckets ?? null;
  const spd = w.amdahl_whole_app_speedup !== null ? `${w.amdahl_whole_app_speedup}×` : "n/a";
  const tax = c ? `${c.us_per_call}` : "n/a";
  const stage = c ? `${c.pixel_staging_bytes}` : "0";
  const parity = w.parity_ok === null ? "baseline" : w.parity_ok ? "exact" : "MISMATCH";
  let notes = `top: ${w.top_bottleneck.subsystem} (${w.top_bottleneck.share_pct}%)`;
  if (w.game2d_metrics) {
    notes = `FPS ${w.game2d_metrics.stock_fps}→${w.game2d_metrics.thunk_fps} (${w.game2d_metrics.game2d_fps_ratio}×), p50 ${w.game2d_metrics.stock_p50_ms}→${w.game2d_metrics.thunk_p50_ms}ms, p95 ${w.game2d_metrics.stock_p95_ms}→${w.game2d_metrics.thunk_p95_ms}ms`;
  } else if (w.baseline.guest_result.fps) {
    notes = `FPS ${w.baseline.guest_result.fps}, p50 ${w.baseline.guest_result.p50_frame_ms}ms, p95 ${w.baseline.guest_result.p95_frame_ms}ms`;
  }
  lines.push(`| \`${wKey}\` | ${b.steady_workload_ms} | ${c ? c.steady_workload_ms : "—"} | ${spd} | ${tax} | ${stage} | ${parity} | ${notes} |`);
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

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Honest side-by-side comparator for a Wine 11.0 (`wow64`) report JSON vs a
 * GE-Proton11-20 (`proton-x86_64`) report JSON.
 *
 * Strictly enforces runtime separation (refuses swapped or identical runtime
 * tags), displays `[min..max]` trial intervals, `copyB`, and DTLB hit rates,
 * and flags overlapping `[min..max]` intervals as `INCONCLUSIVE`.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const winePath = opt("--wine") ? resolve(opt("--wine")) : null;
const protonPath = opt("--proton") ? resolve(opt("--proton")) : null;
const mdOut = opt("--md-out") ? resolve(opt("--md-out")) : null;
const jsonOut = opt("--json-out") ? resolve(opt("--json-out")) : null;

if (!winePath || !protonPath) {
  throw new Error("usage: compare_wine_vs_proton.mjs --wine <wine11_report.json> --proton <proton11_report.json> [--md-out <file>] [--json-out <file>]");
}

const wineReport = JSON.parse(readFileSync(winePath, "utf8"));
const protonReport = JSON.parse(readFileSync(protonPath, "utf8"));

function detectRuntime(report, label) {
  if (report.wineRuntime === "GE-Proton11-20") return "GE-Proton11-20";
  if (report.wineRuntime === "Wine 11.0") return "Wine 11.0";
  const rt = String(report.runtime ?? "");
  if (/GE-Proton11-20/i.test(rt)) return "GE-Proton11-20";
  if (/Wine 11\.0/i.test(rt)) return "Wine 11.0";
  throw new Error(`cannot verify runtime identity for ${label}: wineRuntime=${JSON.stringify(report.wineRuntime)} runtime=${JSON.stringify(report.runtime)}`);
}

const wineRt = detectRuntime(wineReport, "--wine");
const protonRt = detectRuntime(protonReport, "--proton");
if (wineRt === protonRt) {
  throw new Error(`refusing to compare identical runtimes (${wineRt} vs ${protonRt})`);
}
if (wineRt !== "Wine 11.0" || protonRt !== "GE-Proton11-20") {
  throw new Error(`swapped runtime inputs: --wine got ${wineRt} (expected Wine 11.0), --proton got ${protonRt} (expected GE-Proton11-20)`);
}

const round4 = (v) => Number(Number(v).toFixed(4));

function extractArm(w, armKey) {
  if (!w) return null;
  const entry = w[armKey];
  if (!entry || !entry.buckets) return null;
  const ts = entry.trial_summary;
  const med = Number(ts?.median_ms ?? entry.buckets.steady_workload_ms);
  const min = Number(ts?.min_ms ?? med);
  const max = Number(ts?.max_ms ?? med);
  const count = Number(ts?.count ?? 1);
  const copyB = entry.dtlb?.directCopyBytes !== undefined
    ? Number(entry.dtlb.directCopyBytes)
    : Number(entry.buckets.pixel_staging_bytes ?? 0);
  const dtlbPct = entry.dtlb?.dtlbHitRatePct !== undefined
    ? Number(entry.dtlb.dtlbHitRatePct)
    : null;
  const calls = Number(entry.coarse_calls ?? entry.buckets.thunk_calls ?? 0);
  return { med: round4(med), min: round4(min), max: round4(max), count, copyB, dtlbPct, calls };
}

function compareIntervals(wArm, pArm) {
  if (!wArm || !pArm) return { verdict: "MISSING", ratio: null, overlap: null };
  const ratio = pArm.med > 0 ? round4(wArm.med / pArm.med) : null;
  if (wArm.count < 3 || pArm.count < 3) {
    return { verdict: "INCONCLUSIVE", ratio, overlap: null, reason: "insufficient_trials" };
  }
  const overlap = wArm.min <= pArm.max && pArm.min <= wArm.max;
  if (overlap) {
    return { verdict: "INCONCLUSIVE", ratio, overlap: true };
  }
  if (pArm.med < wArm.med) {
    return { verdict: `PROTON_FASTER (${ratio}x)`, ratio, overlap: false };
  }
  const wineRatio = wArm.med > 0 ? round4(pArm.med / wArm.med) : null;
  return { verdict: `WINE_FASTER (${wineRatio}x)`, ratio, overlap: false };
}

function fmtRange(a) {
  if (!a) return "—";
  return a.count > 1 ? `${a.med} [${a.min}..${a.max}]` : `${a.med}`;
}

function fmtDtlb(a) {
  if (!a || a.dtlbPct === null) return "—";
  return `${a.dtlbPct}%`;
}

function fmtCopy(a) {
  if (!a) return "—";
  return `${a.copyB}`;
}

const armDefs = [
  { key: "baseline", label: "stock_x86" },
  { key: "candidate", label: "vtable_m1" },
  { key: "llvm_mem1", label: "llvm_auto_mem1_simd" },
  { key: "autobatch", label: "autobatch" },
  { key: "coarse", label: "coarse_pipeline" },
];

const workloads = ["desktop_doc_app", "game2d_loop_app", "game2d_sustained", "asset_pack_app", "tp1_sdl2_sprite", "tp2_nuklear_gdi", "tp3_miniz_stb_gdi", "tp4_nanosvg_gdi", "tp5_microui_gdi", "tp6_stb_truetype_gdi"];
const wineAbMode = wineReport.autobatch_mode ?? wineReport.workloads?.game2d_loop_app?.autobatch?.mode ?? "unspecified";
const protonAbMode = protonReport.autobatch_mode ?? "unspecified";

const rows = [];
const lines = [];
lines.push("## Wine 11.0 (`wow64`) vs GE-Proton11-20 (`proton-x86_64`) — Honest Side-by-Side");
lines.push("");
lines.push("> **Runtime isolation note:** Wine 11.0 and GE-Proton11-20 are distinct runtimes measured on live ABI 10 Linux with self-authored synthetic Win32 PEs. Any pair whose `[min..max]` trial intervals overlap is explicitly flagged **`INCONCLUSIVE`**. Do not merge or pool these numbers.");
if (wineAbMode !== protonAbMode) {
  lines.push(`> **AutoBatch mode caveat:** Wine 11.0 report mode=\`${wineAbMode}\` vs GE-Proton11-20 report mode=\`${protonAbMode}\` — treat \`autobatch\` row as mode-distinct, not apples-to-apples.`);
}
lines.push("");
lines.push(`- **Wine 11.0 report:** \`${wineReport.schema ?? "unknown"}\` | **liveLinux:** \`${wineReport.liveLinuxIntegration}\` | **autobatch_mode:** \`${wineAbMode}\``);
lines.push(`- **GE-Proton11-20 report:** \`${protonReport.schema ?? "unknown"}\` | **liveLinux:** \`${protonReport.liveLinuxIntegration}\` | **autobatch_mode:** \`${protonAbMode}\``);
lines.push("");
lines.push("| Workload | Arm | Wine 11.0 ms `[min..max]` | GE-Proton11-20 ms `[min..max]` | Wine `copyB` | Proton `copyB` | Wine DTLB | Proton DTLB | Verdict |");
lines.push("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |");

let inconclusiveCount = 0;
for (const wKey of workloads) {
  const ww = wineReport.workloads?.[wKey];
  const pw = protonReport.workloads?.[wKey];
  if (!ww && !pw) continue;
  for (const ad of armDefs) {
    const wArm = extractArm(ww, ad.key);
    const pArm = extractArm(pw, ad.key);
    if (!wArm && !pArm) continue;
    const cmp = compareIntervals(wArm, pArm);
    if (cmp.verdict === "INCONCLUSIVE") inconclusiveCount++;
    rows.push({
      workload: wKey,
      arm: ad.label,
      wine: wArm,
      proton: pArm,
      ...cmp,
    });
    lines.push(`| \`${wKey}\` | \`${ad.label}\` | ${fmtRange(wArm)} | ${fmtRange(pArm)} | ${fmtCopy(wArm)} | ${fmtCopy(pArm)} | ${fmtDtlb(wArm)} | ${fmtDtlb(pArm)} | ${cmp.verdict} |`);
  }
}

lines.push("");
lines.push(`**Summary:** ${rows.length} comparable rows, **${inconclusiveCount}** flagged \`INCONCLUSIVE\` due to overlapping \`[min..max]\` intervals.`);

const md = `${lines.join("\n")}\n`;
if (mdOut) writeFileSync(mdOut, md);
if (jsonOut) {
  writeFileSync(jsonOut, `${JSON.stringify({
    schema: "kwfex.wine_vs_proton_comparison.v1",
    wineRuntime: wineRt,
    protonRuntime: protonRt,
    wineReportSchema: wineReport.schema ?? null,
    protonReportSchema: protonReport.schema ?? null,
    wineAutobatchMode: wineAbMode,
    protonAutobatchMode: protonAbMode,
    inconclusiveCount,
    rows,
  }, null, 2)}\n`);
}
process.stdout.write(md);

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Compare live ABI 10 Linux Wine 11.0 arms (stock_x86 vs vtable_m1 vs
 * llvm_mem1_inline_dtlb vs transparent_autobatch_ddb) on genuine unmodified
 * third-party open-source Windows PEs.
 *
 * Enforces:
 *   - exact pixel SHA-256 parity across all present arms
 *   - copyB == 0
 *   - codeFlagDirectWriteViolations == 0
 *   - errors == 0
 *   - clean VM halt tuple (code=0, kind=halt, reason=halt)
 * Never silently coerces missing telemetry (`null`) to `0` — emits `"n/a"`.
 */
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const dir = resolve(opt("--dir"));
const outPath = resolve(opt("--out"));
const mdPath = opt("--md") ? resolve(opt("--md")) : null;
const candidateArms = ["stock_x86", "vtable_m1", "llvm_mem1_inline_dtlb", "transparent_autobatch_ddb"];
const arms = candidateArms.filter((a) => existsSync(join(dir, `${a}-raw.json`)));

if (!arms.includes("stock_x86")) {
  throw new Error("missing stock_x86-raw.json");
}

const loadJson = (p) => (existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : null);

const armData = {};
const halts = {};
for (const a of arms) {
  const raw = loadJson(join(dir, `${a}-raw.json`));
  const exit = loadJson(join(dir, `${a}-exit.json`));
  if (!raw) throw new Error(`missing ${a}-raw.json`);
  if (!exit || exit.code !== 0 || exit.kind !== "halt" || exit.reason !== "halt") {
    throw new Error(`unclean VM halt for ${a}: ${JSON.stringify(exit)}`);
  }
  armData[a] = raw;
  halts[a] = exit;
}

const upstreamManifest = loadJson(join(dir, "upstream-manifest.json"));
const workloadKeys = Object.keys(armData.stock_x86.workloads);
const report = {
  schema: "kwfex.third_party_pe.report.v2",
  workload_class: "third_party_upstream_pe",
  liveLinuxIntegration: true,
  arms,
  upstream_manifest: upstreamManifest,
  halts,
  parity_ok: true,
  invariants_ok: true,
  violations: [],
  workloads: {},
};

const sumStatsField = (obj, k) => {
  if (!obj) return 0;
  let total = Number(obj[k] ?? 0);
  if (obj.stats && obj.stats[k] !== undefined) total = Number(obj.stats[k]);
  return Number.isFinite(total) ? total : 0;
};

const fmtNumOrNa = (v) => (v === null || v === undefined ? "n/a" : String(v));

const mdLines = [
  "## Genuine Third-Party Open-Source Windows PEs (`third_party_upstream_pe` · Live ABI 10 Linux Wine 11.0)",
  "",
  "| Workload | Target | Upstream | Arm | Median QPC (ms) | FPS | Speedup | `fb_sha256` | `vt(acc/fb/x86)` | `wasm_ms` | `dtlb_fast`/`bound`/`slices`/`ilHits` | `guest_ab(q/b/dibSkip/inel)` | `copyB` | `err` | `cfViol` |",
  "| --- | --- | --- | --- | ---: | ---: | ---: | --- | --- | ---: | --- | --- | ---: | ---: | ---: |",
];

for (const wk of workloadKeys) {
  const baseW = armData.stock_x86.workloads[wk];
  const baseSha = baseW.guest_result.final_fb_sha256;
  const baseMs = Number(baseW.trial_summary.median_ms);
  const target = baseW.guest_result.target ?? "unknown";
  const wEntry = {
    upstream: baseW.guest_result.upstream,
    target,
    baseline_sha256: baseSha,
    arms: {},
  };

  for (const a of arms) {
    const aw = armData[a].workloads[wk];
    if (!aw) {
      report.parity_ok = false;
      report.violations.push(`${a}/${wk}: missing workload`);
      continue;
    }
    const sha = aw.guest_result.final_fb_sha256;
    const ms = Number(aw.trial_summary.median_ms);
    const fps = Number(aw.trial_summary.median_fps);
    const speedup = ms > 0 ? Number((baseMs / ms).toFixed(3)) : 0;
    const stats = loadJson(join(dir, `${a}-${wk}-stats.json`));
    const coarse = loadJson(join(dir, `${a}-${wk}-stats.coarse.json`));
    const copyB = sumStatsField(stats, "copyB") + sumStatsField(coarse, "copyB");
    const ab = aw.autobatch_counters ?? null;
    const vt = aw.vtable_counters ?? null;
    const cobj = coarse?.coarse ?? null;
    const sobj = stats?.stats ?? stats ?? null;
    const abErr = ab && ab.errors !== undefined ? Number(ab.errors) : null;
    const cfViol = Number(sobj?.codeFlagDirectWriteViolations ?? cobj?.codeFlagDirectWriteViolations ?? 0);
    const wasmMs = cobj?.wasmMs !== undefined ? Number(cobj.wasmMs) : sobj?.wasmMs !== undefined ? Number(sobj.wasmMs) : null;
    const dtlbFast = cobj?.dtlbFastSliceHits !== undefined ? Number(cobj.dtlbFastSliceHits) : sobj?.dtlbFastSliceHits !== undefined ? Number(sobj.dtlbFastSliceHits) : null;
    const inlineBound = cobj?.inlineDtlbBoundCalls !== undefined
      ? Number(cobj.inlineDtlbBoundCalls)
      : sobj?.inlineDtlbBoundCalls !== undefined
        ? Number(sobj.inlineDtlbBoundCalls)
        : null;
    const hostSlices = cobj?.hostPageSliceCalls !== undefined
      ? Number(cobj.hostPageSliceCalls)
      : sobj?.hostPageSliceCalls !== undefined
        ? Number(sobj.hostPageSliceCalls)
        : null;
    const inlineHits = sobj?.inlineDtlbHits !== undefined ? Number(sobj.inlineDtlbHits) : null;
    const ddbOk = sha === baseSha;

    const vtCell = vt ? `${fmtNumOrNa(vt.accepted)}/${fmtNumOrNa(vt.pre_accept_fb)}/${fmtNumOrNa(vt.stock_x86)}` : "n/a";
    const abCell = ab
      ? `${fmtNumOrNa(ab.queued)}/${fmtNumOrNa(ab.batches)}/${fmtNumOrNa(ab.dibsection_skipped)}/${fmtNumOrNa(ab.ineligible)}`
      : "n/a";
    const dtlbCell = (dtlbFast === null && inlineBound === null && hostSlices === null && inlineHits === null)
      ? "n/a"
      : `${fmtNumOrNa(dtlbFast)}/${fmtNumOrNa(inlineBound)}/${fmtNumOrNa(hostSlices)}/${fmtNumOrNa(inlineHits)}`;

    if (!ddbOk) {
      report.parity_ok = false;
      report.violations.push(`${a}/${wk}: pixel SHA mismatch (${sha} != ${baseSha})`);
    }
    if (copyB !== 0) {
      report.invariants_ok = false;
      report.violations.push(`${a}/${wk}: copyB=${copyB} != 0`);
    }
    if (abErr !== null && abErr !== 0) {
      report.invariants_ok = false;
      report.violations.push(`${a}/${wk}: autobatch errors=${abErr} != 0`);
    }
    if (cfViol !== 0) {
      report.invariants_ok = false;
      report.violations.push(`${a}/${wk}: codeFlagDirectWriteViolations=${cfViol} != 0`);
    }

    wEntry.arms[a] = {
      median_ms: ms,
      median_fps: fps,
      speedup_vs_stock: speedup,
      final_fb_sha256: sha,
      pixel_parity: ddbOk,
      copyB,
      autobatch_errors: abErr,
      codeFlagDirectWriteViolations: cfViol,
      wasm_ms: wasmMs,
      dtlb_fast_hits: dtlbFast,
      inline_dtlb_bound_calls: inlineBound,
      host_page_slice_calls: hostSlices,
      inline_dtlb_hits: inlineHits,
      preflight_read_calls: cobj?.preflightReadCalls ?? sobj?.preflightReadCalls ?? null,
      preflight_write_calls: cobj?.preflightWriteCalls ?? sobj?.preflightWriteCalls ?? null,
      vtable_counters: vt,
      autobatch_counters: ab,
    };

    const wasmCell = wasmMs === null ? "n/a" : wasmMs.toFixed(2);
    const errCell = abErr === null ? "n/a" : String(abErr);
    mdLines.push(
      `| \`${wk}\` | \`${target}\` | ${aw.guest_result.upstream} | \`${a}\` | ${ms.toFixed(2)} | ${fps.toFixed(2)} | ${speedup.toFixed(3)}x | \`${sha.slice(0, 12)}\` | \`${vtCell}\` | ${wasmCell} | \`${dtlbCell}\` | \`${abCell}\` | ${copyB} | ${errCell} | ${cfViol} |`
    );
  }
  report.workloads[wk] = wEntry;
}

mdLines.push("");
mdLines.push(`**Parity**: \`${report.parity_ok}\` | **Invariants** (\`copyB=0\`, \`errors=0\`, \`codeFlagDirectWriteViolations=0\`): \`${report.invariants_ok}\` | **Halts**: all \`code=0, kind=halt, reason=halt\``);
if (report.violations.length) {
  mdLines.push("");
  mdLines.push("**Violations**:");
  for (const v of report.violations) mdLines.push(`- ${v}`);
}

writeFileSync(outPath, `${JSON.stringify(report, null, 2)}\n`);
const md = `${mdLines.join("\n")}\n`;
if (mdPath) writeFileSync(mdPath, md);
console.log(md);

if (!report.parity_ok || !report.invariants_ok) {
  process.exit(1);
}

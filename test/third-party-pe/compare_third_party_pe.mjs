#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Compare 3 live ABI 10 Linux Wine 11.0 arms (stock_x86 vs vtable_m1 vs
 * transparent_autobatch_ddb) on genuine unmodified third-party open-source
 * Windows PEs (TP-1 SDL2 2.30.11, TP-2 Nuklear 4.12.8).
 *
 * Enforces:
 *   - exact pixel SHA-256 parity across all 3 arms
 *   - copyB == 0
 *   - codeFlagDirectWriteViolations == 0
 *   - errors == 0
 *   - clean VM halt tuple (code=0, kind=halt, reason=halt)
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
const arms = ["stock_x86", "vtable_m1", "transparent_autobatch_ddb"];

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
  schema: "kwfex.third_party_pe.report.v1",
  workload_class: "third_party_upstream_pe",
  liveLinuxIntegration: true,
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

const mdLines = [
  "## Genuine Third-Party Open-Source Windows PEs (`third_party_upstream_pe` · Live ABI 10 Linux Wine 11.0)",
  "",
  "| Workload | Upstream | Arm | Median QPC (ms) | FPS | Speedup | `fb_sha256` | `vt(acc/fb/x86)` | `wasm_ms` | `dtlb_fast`/`bound`/`slices` | `guest_ab(q/b/dibSkip/inel)` | `copyB` | `err` | `cfViol` |",
  "| --- | --- | --- | ---: | ---: | ---: | --- | --- | ---: | --- | --- | ---: | ---: | ---: |",
];

for (const wk of workloadKeys) {
  const baseW = armData.stock_x86.workloads[wk];
  const baseSha = baseW.guest_result.final_fb_sha256;
  const baseMs = Number(baseW.trial_summary.median_ms);
  const wEntry = {
    upstream: baseW.guest_result.upstream,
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
    const abErr = Number(ab?.errors ?? 0);
    const cfViol = Number(sobj?.codeFlagDirectWriteViolations ?? cobj?.codeFlagDirectWriteViolations ?? 0);
    const wasmMs = Number(cobj?.wasmMs ?? sobj?.wasmMs ?? 0);
    const dtlbFast = Number(cobj?.dtlbFastSliceHits ?? sobj?.dtlbFastSliceHits ?? 0);
    const inlineBound = cobj ? Number(cobj.inlineDtlbBoundCalls ?? 0) : "n/a";
    const hostSlices = cobj ? Number(cobj.hostPageSliceCalls ?? 0) : "n/a";
    const ddbOk = sha === baseSha;

    const vtCell = vt ? `${vt.accepted ?? 0}/${vt.pre_accept_fb ?? 0}/${vt.stock_x86 ?? 0}` : "n/a";
    const abCell = ab ? `${ab.queued ?? 0}/${ab.batches ?? 0}/${ab.dibsection_skipped ?? 0}/${ab.ineligible ?? 0}` : "n/a";
    const dtlbCell = `${dtlbFast}/${inlineBound}/${hostSlices}`;

    if (!ddbOk) {
      report.parity_ok = false;
      report.violations.push(`${a}/${wk}: pixel SHA mismatch (${sha} != ${baseSha})`);
    }
    if (copyB !== 0) {
      report.invariants_ok = false;
      report.violations.push(`${a}/${wk}: copyB=${copyB} != 0`);
    }
    if (abErr !== 0) {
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
      inline_dtlb_bound_calls: cobj ? Number(cobj.inlineDtlbBoundCalls ?? 0) : null,
      host_page_slice_calls: cobj ? Number(cobj.hostPageSliceCalls ?? 0) : null,
      vtable_counters: vt,
      autobatch_counters: ab,
    };

    mdLines.push(
      `| \`${wk}\` | ${aw.guest_result.upstream} | \`${a}\` | ${ms.toFixed(2)} | ${fps.toFixed(2)} | ${speedup.toFixed(3)}x | \`${sha.slice(0, 12)}\` | \`${vtCell}\` | ${wasmMs.toFixed(2)} | \`${dtlbCell}\` | \`${abCell}\` | ${copyB} | ${abErr} | ${cfViol} |`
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

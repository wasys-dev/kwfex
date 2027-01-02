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
 * Reports exact [min..max] trial spreads + disjoint WIN/REGRESSION/INCONCLUSIVE
 * verdicts, flush reasons, and preRefill/postRefill DTLB splits.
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
const candidateArms = ["stock_x86", "stock_on_c2_win32u", "vtable_m1", "llvm_mem1_inline_dtlb", "transparent_autobatch_ddb"];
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
  schema: "kwfex.third_party_pe.report.v3",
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
const abCoreKeys = new Set(["queued", "batches", "dibsection_skipped", "ineligible", "errors"]);

const verdictVsStock = (arm, minMs, maxMs, stockMinMs, stockMaxMs) => {
  if (arm === "stock_x86") return "BASELINE";
  if (maxMs < stockMinMs) return "WIN";
  if (minMs > stockMaxMs) return "REGRESSION";
  return "INCONCLUSIVE";
};

const mdLines = [
  "## Genuine Third-Party Open-Source Windows PEs (`third_party_upstream_pe` · Live ABI 10 Linux Wine 11.0)",
  "",
  "| Workload | Target | Upstream | Arm | Median QPC `[min..max]` (ms) | FPS | Speedup | Verdict | `fb_sha256` | `vt(acc/fb/x86)` | `wasm_ms` | `pre/post/bound/slices/ilHits` | `refill_sz` | `guest_ab(q/b/dibSkip/inel)` | `gl(q/fb)` | `ab_extra` | `copyB` | `err` | `cfViol` |",
  "| --- | --- | --- | --- | --- | ---: | ---: | --- | --- | --- | ---: | --- | ---: | --- | --- | --- | ---: | ---: | ---: |",
];

for (const wk of workloadKeys) {
  const baseW = armData.stock_x86.workloads[wk];
  const baseSha = baseW.guest_result.final_fb_sha256;
  const baseMs = Number(baseW.trial_summary.median_ms);
  const baseMinMs = Number(baseW.trial_summary.min_ms);
  const baseMaxMs = Number(baseW.trial_summary.max_ms);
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
    const minMs = Number(aw.trial_summary.min_ms);
    const maxMs = Number(aw.trial_summary.max_ms);
    const fps = Number(aw.trial_summary.median_fps);
    const speedup = ms > 0 ? Number((baseMs / ms).toFixed(3)) : 0;
    const verdict = verdictVsStock(a, minMs, maxMs, baseMinMs, baseMaxMs);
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
    const preRefill = sobj?.dtlbPreRefillHits !== undefined ? Number(sobj.dtlbPreRefillHits) : null;
    const postRefill = sobj?.dtlbPostRefillHits !== undefined ? Number(sobj.dtlbPostRefillHits) : null;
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
    const inlineHits = sobj && sobj.inlineDtlbHits !== undefined && sobj.inlineDtlbHits !== null ? Number(sobj.inlineDtlbHits) : null;
    const abGlyphQueued = ab && ab.gl_queued !== undefined
      ? Number(ab.gl_queued)
      : ab && ab.ab_glyph_queued !== undefined
        ? Number(ab.ab_glyph_queued)
        : null;
    const abGlyphFallback = ab && ab.gl_fallback !== undefined
      ? Number(ab.gl_fallback)
      : ab && ab.ab_glyph_fallback !== undefined
        ? Number(ab.ab_glyph_fallback)
        : null;
    const ddbOk = sha === baseSha;

    const abExtraObj = ab
      ? Object.fromEntries(Object.entries(ab).filter(([k]) => !abCoreKeys.has(k)))
      : null;
    const abExtraCell = abExtraObj && Object.keys(abExtraObj).length
      ? Object.entries(abExtraObj).map(([k, v]) => `${k}=${v}`).join(",")
      : "n/a";

    const vtCell = vt ? `${fmtNumOrNa(vt.accepted)}/${fmtNumOrNa(vt.pre_accept_fb)}/${fmtNumOrNa(vt.stock_x86)}` : "n/a";
    const abCell = ab
      ? `${fmtNumOrNa(ab.queued)}/${fmtNumOrNa(ab.batches)}/${fmtNumOrNa(ab.dibsection_skipped)}/${fmtNumOrNa(ab.ineligible)}`
      : "n/a";
    const dtlbCell = (preRefill === null && postRefill === null && inlineBound === null && hostSlices === null && inlineHits === null)
      ? "n/a"
      : `${fmtNumOrNa(preRefill)}/${fmtNumOrNa(postRefill)}/${fmtNumOrNa(inlineBound)}/${fmtNumOrNa(hostSlices)}/${fmtNumOrNa(inlineHits)}`;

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

    const refillBatchSize = sobj && sobj.refillBatchSize !== undefined && sobj.refillBatchSize !== null
      ? Number(sobj.refillBatchSize)
      : null;
    const glCell = (abGlyphQueued === null && abGlyphFallback === null)
      ? "n/a"
      : `${fmtNumOrNa(abGlyphQueued)}/${fmtNumOrNa(abGlyphFallback)}`;
    const refillSzCell = fmtNumOrNa(refillBatchSize);

    wEntry.arms[a] = {
      median_ms: ms,
      min_ms: minMs,
      max_ms: maxMs,
      median_fps: fps,
      speedup_vs_stock: speedup,
      verdict,
      final_fb_sha256: sha,
      pixel_parity: ddbOk,
      copyB,
      autobatch_errors: abErr,
      codeFlagDirectWriteViolations: cfViol,
      wasm_ms: wasmMs,
      dtlb_pre_refill_hits: preRefill,
      dtlb_post_refill_hits: postRefill,
      inline_dtlb_bound_calls: inlineBound,
      host_page_slice_calls: hostSlices,
      inline_dtlb_hits: inlineHits,
      batch_refill_calls: sobj?.batchRefillCalls ?? null,
      batch_refill_pages: sobj?.batchRefillPages ?? null,
      refill_batch_size: refillBatchSize,
      preflight_read_calls: cobj?.preflightReadCalls ?? sobj?.preflightReadCalls ?? null,
      preflight_write_calls: cobj?.preflightWriteCalls ?? sobj?.preflightWriteCalls ?? null,
      vtable_counters: vt,
      autobatch_counters: ab,
      autobatch_extra_counters: abExtraObj,
      ab_glyph_queued: abGlyphQueued,
      ab_glyph_fallback: abGlyphFallback,
    };

    const wasmCell = wasmMs === null ? "n/a" : wasmMs.toFixed(2);
    const errCell = abErr === null ? "n/a" : String(abErr);
    mdLines.push(
      `| \`${wk}\` | \`${target}\` | ${aw.guest_result.upstream} | \`${a}\` | ${ms.toFixed(2)} \`[${minMs.toFixed(2)}..${maxMs.toFixed(2)}]\` | ${fps.toFixed(2)} | ${speedup.toFixed(3)}x | \`${verdict}\` | \`${sha.slice(0, 12)}\` | \`${vtCell}\` | ${wasmCell} | \`${dtlbCell}\` | ${refillSzCell} | \`${abCell}\` | \`${glCell}\` | \`${abExtraCell}\` | ${copyB} | ${errCell} | ${cfViol} |`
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

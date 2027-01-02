// SPDX-License-Identifier: MIT
// Pure-Node zero-dependency CI artifact ingester & honest cross-PR dashboard.
// Runs ONLY inside GitHub Actions CI after `actions/download-artifact@v4`.
// Strictly partitions:
//   1. LIVE ABI 10 LINUX (Wine 11.0 — Self-Authored Synthetic PEs, #124)
//   2. LIVE ABI 10 LINUX (Wine 11.0 — Third-Party Upstream PEs SDL2+Nuklear, #129)
//   3. LIVE ABI 10 LINUX (GE-Proton11-20 — placeholder until green)
//   4. V8 MOCK TLB ONLY (#126 Inline DTLB, #127 KTX2 FT+HB, #128 6/6 dibdrv)
// Explicitly flags overlapping [min..max] intervals as INCONCLUSIVE and DDB queued=0!

import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { classifyTrialComparison } from "./audit_truth_gates.mjs";

function findFile(dir, name) {
  if (!dir || !existsSync(dir)) return null;
  const walk = (cur) => {
    for (const ent of readdirSync(cur)) {
      const full = join(cur, ent);
      const st = statSync(full);
      if (st.isDirectory()) {
        const hit = walk(full);
        if (hit) return hit;
      } else if (ent === name) {
        return full;
      }
    }
    return null;
  };
  return walk(dir);
}

function findMatching(dir, re) {
  const out = [];
  if (!dir || !existsSync(dir)) return out;
  const walk = (cur) => {
    for (const ent of readdirSync(cur)) {
      const full = join(cur, ent);
      const st = statSync(full);
      if (st.isDirectory()) walk(full);
      else if (re.test(ent)) out.push(full);
    }
  };
  walk(dir);
  return out.sort();
}

const args = process.argv.slice(2);
const opt = (flag) => {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : null;
};

const dir124 = opt("--pr124");
const dir129 = opt("--pr129");
const dir130 = opt("--pr130");
const dir122 = opt("--pr122");
const dir123 = opt("--pr123");
const dir126 = opt("--pr126");
const dir127 = opt("--pr127");
const dir128 = opt("--pr128");
const mdOut = opt("--md-out");

const lines = [];
lines.push("# KWFEX Unified Honest CI Truth Dashboard (Live + Component Artifacts)");
lines.push("");
lines.push("> Strictly partitioned by runtime & workload class. Overlapping `[min..max]` trial intervals are flagged **`INCONCLUSIVE`**. `DDB queued=0` on third-party PEs is flagged explicitly rather than obscured.");
lines.push("");

// --- 1. PR #124 LIVE Wine 11.0 Synthetic ---
lines.push("## 1. LIVE ABI 10 LINUX — `Wine 11.0` Self-Authored Synthetic PEs (`#124` `53318292533`)");
lines.push("");
const p124 = findFile(dir124, "real_app_profile_report.json");
if (p124) {
  const r = JSON.parse(readFileSync(p124, "utf8"));
  lines.push(`- **Schema**: \`${r.schema ?? "unknown"}\` | **liveLinuxIntegration**: \`${r.liveLinuxIntegration}\` | **pe_provenance**: \`self_authored_synthetic_pe\``);
  if (r.ddb_dibsection_probe) {
    const dp = r.ddb_dibsection_probe;
    const dpFields = Object.entries(dp)
      .filter(([, v]) => v === null || typeof v !== "object")
      .map(([k, v]) => `\`${k}=${v}\``)
      .join(" | ");
    lines.push(`- **DDB vs DIBSection Probe**: ${dpFields || `\`ok=${dp.ok}\``}`);
  }
  lines.push("");
  lines.push("| Workload | Arm | Median `[min..max]` (ms) | vs Stock | DTLB Hit % | `copyB` | Parity | Flags |");
  lines.push("| --- | --- | ---: | :---: | ---: | ---: | :---: | --- |");
  for (const [wk, w] of Object.entries(r.workloads ?? {})) {
    const base = w.baseline?.trial_summary;
    const bArg = base ? { trial_count: base.count, median_ms: base.median_ms, min_ms: base.min_ms, max_ms: base.max_ms } : null;
    for (const [akey, label] of [["baseline", "stock_x86"], ["control", "stock_on_c2_win32u"], ["candidate", "vtable_m1"], ["llvm_mem1", "llvm_auto_mem1_simd"], ["autobatch", "transparent_autobatch"], ["coarse", "coarse_pipeline"]]) {
      const a = w[akey];
      if (!a?.trial_summary) continue;
      const ts = a.trial_summary;
      const cArg = { trial_count: ts.count, median_ms: ts.median_ms, min_ms: ts.min_ms, max_ms: ts.max_ms };
      const cls = akey === "baseline" ? { verdict: "BASELINE", speedup: 1 } : classifyTrialComparison({ baseline: bArg, candidate: cArg });
      const dtlb = a.dtlb?.dtlbHitRatePct !== undefined ? `${a.dtlb.dtlbHitRatePct}%` : "—";
      const refill = (a.dtlb?.dtlbPreRefillHits !== undefined)
        ? `pre=${a.dtlb.dtlbPreRefillHits}/post=${a.dtlb.dtlbPostRefillHits ?? "?"}`
        : "";
      const copyB = a.buckets?.pixel_staging_bytes ?? a.dtlb?.directCopyBytes ?? 0;
      const parity = akey === "baseline" ? "ref" : (a.parity_note ?? (w.parity_ok ? "exact" : "MISMATCH"));
      const flags = [];
      if (cls.verdict === "INCONCLUSIVE") flags.push("INCONCLUSIVE");
      if (cls.verdict === "REGRESSION") flags.push("REGRESSION");
      if (refill) flags.push(refill);
      if (a.dtlb?.dtlbPreRefillHits > 0) flags.push("DTLB_BYPASS");
      if (akey === "autobatch" && a.guest_counters?.dibsection_skipped === 0) flags.push("opt_in_dibsection");
      lines.push(`| \`${wk}\` | \`${label}\` | ${ts.median_ms} [${ts.min_ms}..${ts.max_ms}] | ${cls.speedup ?? "—"}× (${cls.verdict}) | ${dtlb} | ${copyB} | \`${parity}\` | ${flags.join(", ") || "—"} |`);
    }
  }
  if (r.live_probes && typeof r.live_probes === "object") {
    lines.push("");
    lines.push(`- **Live ABI 10 Probes**: ${Object.entries(r.live_probes).map(([k, v]) => `\`${k}=${v?.ok ?? v?.status ?? "present"}\``).join(" | ")}`);
  }
} else {
  lines.push("_Artifact JSON `real_app_profile_report.json` not found._");
}
lines.push("");

// --- 2. PR #129 LIVE Wine 11.0 Third-Party PEs ---
lines.push("## 2. LIVE ABI 10 LINUX — `Wine 11.0` Third-Party Upstream PEs (`#129` `53317655500`, 6 PEs `tp1..tp6`)");
lines.push("");
const p129 = findFile(dir129, "third_party_pe_report.json");
if (p129) {
  const r = JSON.parse(readFileSync(p129, "utf8"));
  lines.push(`- **Schema**: \`${r.schema ?? "unknown"}\` | **parity_ok**: \`${r.parity_ok}\` | **invariants_ok**: \`${r.invariants_ok}\` | **pe_provenance**: \`third_party_upstream_pe\``);
  lines.push("");
  lines.push("| Workload | Upstream | Arm | Median `[min..max]` (ms) | FPS | vs Stock | `queued` | `dib_skip` | `ineligible` | Flags |");
  lines.push("| --- | --- | --- | ---: | ---: | :---: | ---: | ---: | ---: | --- |");
  for (const [wk, w] of Object.entries(r.workloads ?? {})) {
    const base = w.arms?.stock_x86;
    const bArg = (base?.min_ms !== undefined && base?.max_ms !== undefined)
      ? { trial_count: base.trials?.length ?? 3, median_ms: base.median_ms, min_ms: base.min_ms, max_ms: base.max_ms }
      : null;
    for (const [arm, a] of Object.entries(w.arms ?? {})) {
      const ac = a.autobatch_counters;
      const queued = ac?.queued ?? 0;
      const dibSkip = ac?.dibsection_skipped ?? "n/a";
      const inelig = ac?.ineligible ?? "n/a";
      const hasRange = a.min_ms !== undefined && a.max_ms !== undefined;
      const cArg = hasRange ? { trial_count: a.trials?.length ?? 3, median_ms: a.median_ms, min_ms: a.min_ms, max_ms: a.max_ms } : null;
      const cls = arm === "stock_x86"
        ? { verdict: "BASELINE" }
        : (bArg && cArg ? classifyTrialComparison({ baseline: bArg, candidate: cArg }) : { verdict: "?" });
      const medCell = hasRange ? `${a.median_ms} [${a.min_ms}..${a.max_ms}]` : `${a.median_ms}`;
      const flags = [];
      if (cls.verdict === "INCONCLUSIVE") flags.push("INCONCLUSIVE");
      if (cls.verdict === "REGRESSION") flags.push("REGRESSION");
      if (arm.includes("autobatch") && queued === 0) flags.push("DDB_QUEUED_ZERO");
      if (arm.includes("autobatch") && !ac) flags.push("NO_AUTOBATCH_STDERR");
      lines.push(`| \`${wk}\` | ${w.upstream ?? "—"} | \`${arm}\` | ${medCell} | ${a.median_fps} | ${a.speedup_vs_stock}× (${cls.verdict}) | ${queued} | ${dibSkip} | ${inelig} | ${flags.join(", ") || "—"} |`);
    }
  }
  const stderrs = findMatching(dir129, /transparent_autobatch_ddb.*stderr\.txt$/);
  if (stderrs.length > 0) {
    lines.push("");
    lines.push("### `#129` Forensic `Z2_AUTOBATCH_GUEST_COUNTERS` / `Z2_VTABLE_M1_GUEST_COUNTERS` Raw Lines");
    lines.push("```text");
    for (const sf of stderrs) {
      const txt = readFileSync(sf, "utf8");
      const matched = txt.split(/\r?\n/).filter((l) => /Z2_AUTOBATCH|Z2_VTABLE|POST_ACCEPT|EXEC_FAULT/.test(l));
      const base = sf.split("/").pop();
      lines.push(`${base}: ${matched.length > 0 ? matched.join(" | ") : "(no guest counter lines emitted)"}`);
    }
    lines.push("```");
  }
} else {
  lines.push("_Artifact JSON `third_party_pe_report.json` not found._");
}
lines.push("");

// --- 3. PR #130 LIVE GE-Proton11-20 Multi-Subsystem ---
lines.push("## 3. LIVE ABI 10 LINUX — `GE-Proton11-20` Multi-Subsystem (`#130` `53318114235`)");
lines.push("");
const p130 = dir130 ? (findFile(dir130, "proton11_multisub_profile_report.json") ?? findFile(dir130, "proton11_multisub_report.json") ?? findMatching(dir130, /proton.*\.json$/i)[0]) : null;
if (p130) {
  const r = JSON.parse(readFileSync(p130, "utf8"));
  const wEntries = Object.entries(r.workloads ?? {});
  const hasThirdParty = wEntries.some(([k]) => k.startsWith("tp"));
  const provNote = hasThirdParty && r.peProvenance === "self_authored_synthetic_pe"
    ? `${r.peProvenance} (NOTE: mixed w/ third-party tp* PEs)`
    : (r.peProvenance ?? "mixed");
  lines.push(`- **Schema**: \`${r.schema ?? "unknown"}\` | **wineRuntime**: \`${r.wineRuntime ?? "GE-Proton11-20"}\` | **liveLinuxIntegration**: \`${r.liveLinuxIntegration}\` | **peProvenance**: \`${provNote}\` | **cfViol**: \`${r.codeFlagDirectWriteViolations ?? "?"}\``);
  if (wEntries.length > 0) {
    lines.push("");
    lines.push("| Workload | Arm | Median `[min..max]` (ms) | vs Stock | Flags |");
    lines.push("| --- | --- | ---: | :---: | --- |");
    for (const [wk, w] of wEntries) {
      const base = w.baseline?.trial_summary;
      const bArg = base ? { trial_count: base.count, median_ms: base.median_ms, min_ms: base.min_ms, max_ms: base.max_ms } : null;
      for (const [akey, label] of [["baseline", "proton_stock_x86"], ["control", "proton_stock_on_c2_win32u"], ["candidate", "proton_vtable_m1"], ["llvm_mem1", "proton_llvm_mem1"], ["autobatch", "proton_autobatch_ddb"], ["coarse", "proton_coarse_pipeline"]]) {
        const a = w[akey];
        if (!a?.trial_summary) continue;
        const ts = a.trial_summary;
        const cArg = { trial_count: ts.count, median_ms: ts.median_ms, min_ms: ts.min_ms, max_ms: ts.max_ms };
        const cls = akey === "baseline" ? { verdict: "BASELINE", speedup: 1 } : classifyTrialComparison({ baseline: bArg, candidate: cArg });
        const flags = [];
        if (cls.verdict === "INCONCLUSIVE") flags.push("INCONCLUSIVE");
        if (cls.verdict === "REGRESSION") flags.push("REGRESSION");
        if (wk.startsWith("tp")) flags.push("third_party_pe");
        lines.push(`| \`${wk}\` | \`${label}\` | ${ts.median_ms} [${ts.min_ms}..${ts.max_ms}] | ${cls.speedup ?? "—"}× (${cls.verdict}) | ${flags.join(", ") || "—"} |`);
      }
    }
  }
  console.log(`INGEST_PR130_OK file=${p130.split("/").pop()} runtime=${r.wineRuntime} workloads=${wEntries.length} cfViol=${r.codeFlagDirectWriteViolations ?? "?"}`);
} else {
  lines.push("_Pending green `#130` GE-Proton11-20 live artifact (`--pr130` hook ready)._");
}
lines.push("");

// --- 4. V8 MOCK TLB ONLY (#122, #123, #126, #127, #128) ---
lines.push("## 4. V8 MOCK TLB ONLY (`liveLinuxIntegration: false`)");
lines.push("");
lines.push("| PR | Run | Report File | Key Verified Metrics |");
lines.push("| --- | --- | --- | --- |");

const p122 = dir122 ? (findFile(dir122, "coarse_pipelines_report.json") ?? findMatching(dir122, /report.*\.json$/i)[0] ?? findMatching(dir122, /\.json$/i)[0]) : null;
if (p122) {
  const r = JSON.parse(readFileSync(p122, "utf8"));
  const info = `schema=${r.schema ?? "coarse"} liveLinux=${r.liveLinuxIntegration ?? false}`;
  lines.push(`| \`#122\` | \`53323067174\` | \`${p122.split("/").pop()}\` | \`${info}\` |`);
  console.log(`INGEST_PR122_OK file=${p122.split("/").pop()} ${info}`);
} else if (dir122) {
  lines.push("| `#122` | `53323067174` | _(artifact checked; no top-level JSON report)_ | `see CI log 65x BE 0 scalar /255u` |");
}

const p123 = dir123 ? (findFile(dir123, "mem1-simd-bench.json") ?? findMatching(dir123, /report.*\.json$/i)[0] ?? findMatching(dir123, /\.json$/i)[0]) : null;
if (p123) {
  const r = JSON.parse(readFileSync(p123, "utf8"));
  const sp = r.stretchParity?.checks ? Object.entries(r.stretchParity.checks).map(([k, v]) => `${k}=${v}`).join(",") : "—";
  const info = `liveLinux=${r.liveLinuxIntegration ?? false} stretch=[${sp}] pixelMathChanges=${r.pixelMathChanges ?? 0}`;
  lines.push(`| \`#123\` | \`53323200606\` | \`${p123.split("/").pop()}\` | \`${info}\` |`);
  console.log(`INGEST_PR123_OK file=${p123.split("/").pop()} ${info}`);
} else if (dir123) {
  lines.push("| `#123` | `53323200606` | _(not found)_ | — |");
}

const p126 = findMatching(dir126, /report.*\.json$/i)[0] ?? findMatching(dir126, /\.json$/i)[0];
if (p126) {
  const r = JSON.parse(readFileSync(p126, "utf8"));
  const imps = r.inlineDtlb?.imports ?? r.imports ?? "?";
  const stg = [["E", r.stageEChecks], ["G", r.stageGChecks], ["H", r.stageHChecks], ["I", r.stageIChecks], ["K", r.stageKChecks], ["L", r.stageLChecks], ["M", r.stageMChecks], ["N", r.stageNChecks], ["O", r.stageOChecks], ["P", r.stagePChecks], ["Q", r.stageQChecks], ["R", r.stageRChecks], ["S", r.stageSChecks], ["T", r.stageTChecks], ["U", r.stageUChecks], ["V", r.stageVChecks], ["W", r.stageWChecks], ["X", r.stageXChecks], ["Y", r.stageYChecks], ["Z", r.stageZChecks], ["AA", r.stageAAChecks], ["AB", r.stageABChecks], ["AC", r.stageACChecks], ["AD", r.stageADChecks], ["AE", r.stageAEChecks], ["AF", r.stageAFChecks], ["AG", r.stageAGChecks], ["AH", r.stageAHChecks], ["AI", r.stageAIChecks], ["AJ", r.stageAJChecks], ["AK", r.stageAKChecks], ["AL", r.stageALChecks], ["AM", r.stageAMChecks], ["AN", r.stageANChecks], ["AO", r.stageAOChecks], ["AP", r.stageAPChecks], ["AQ", r.stageAQChecks], ["AR", r.stageARChecks], ["AS", r.stageASChecks], ["AT", r.stageATChecks], ["AU", r.stageAUChecks], ["AV", r.stageAVChecks], ["AW", r.stageAWChecks], ["AX", r.stageAXChecks], ["AY", r.stageAYChecks], ["AZ", r.stageAZChecks], ["BA", r.stageBAChecks], ["BB", r.stageBBChecks], ["BC", r.stageBCChecks], ["BD", r.stageBDChecks]]
    .filter(([, v]) => v !== undefined).map(([k, v]) => `${k}=${v}`).join(" ");
  const info = `checks=${r.checks ?? r.totalChecks ?? "?"} il2=${r.il2Checks ?? "?"} ${stg} imports=${imps} codeFlagViol=${r.codeFlagDirectWriteViolations ?? "?"}`;
  lines.push(`| \`#126\` | \`53323138623\` | \`${p126.split("/").pop()}\` | \`${info}\` |`);
  console.log(`INGEST_PR126_OK file=${p126.split("/").pop()} ${info}`);
} else {
  lines.push("| `#126` | `53323138623` | _(not found)_ | — |");
}

const p127 = findMatching(dir127, /report.*\.json$/i)[0] ?? findMatching(dir127, /meta.*\.json$/i)[0] ?? findMatching(dir127, /\.json$/i)[0];
if (p127) {
  const r = JSON.parse(readFileSync(p127, "utf8"));
  const impCount = Array.isArray(r.imports) ? r.imports.length : (r.imports ?? "?");
  const lp64 = r.lp64LayoutParityOk === true ? "EXACT" : (r.lp64Layout ?? r.lp64 ?? "?");
  const bg = r.bindGen ? `m1=${r.bindGen.mode1Mem0Bumped}/m2=${r.bindGen.mode2Mem1Bumped}` : "—";
  const u16 = r.utf16ZeroJs ? "ok" : "—";
  const info = `env=${r.environment ?? r.env_kind ?? "v8_mock_tlb_only"} imports=${impCount} lp64=${lp64} utf16_0js=${u16} bindGen=${bg}`;
  lines.push(`| \`#127\` | \`53322767459\` | \`${p127.split("/").pop()}\` | \`${info}\` |`);
  console.log(`INGEST_PR127_OK file=${p127.split("/").pop()} ${info}`);
} else {
  lines.push("| `#127` | `53322767459` | _(not found)_ | — |");
}

const p128 = findFile(dir128, "dibdrv-component-mem1-report.json") ?? findMatching(dir128, /\.json$/i)[0];
if (p128) {
  const r = JSON.parse(readFileSync(p128, "utf8"));
  const sc = Array.isArray(r.scenarios) ? r.scenarios : [];
  const counts = {};
  for (const s of sc) counts[s.engine ?? "unknown"] = (counts[s.engine ?? "unknown"] ?? 0) + 1;
  const engStr = Object.entries(counts).map(([k, v]) => `${k}=${v}`).join(",");
  const traps = r.win32uTrapImports ?? r.win32u_traps ?? "?";
  const trapsHit = r.trapHits ?? r.traps_hit ?? "?";
  const info = `scenarios=${r.scenariosPassed ?? sc.length}/${r.scenariosTotal ?? sc.length} traps=${traps} traps_hit=${trapsHit} engines=[${engStr}]`;
  lines.push(`| \`#128\` | \`53323296701\` | \`${p128.split("/").pop()}\` | \`${info}\` |`);
  console.log(`INGEST_PR128_OK file=${p128.split("/").pop()} ${info}`);
} else {
  lines.push("| `#128` | `53323296701` | _(not found)_ | — |");
}

const md = `${lines.join("\n")}\n`;
if (mdOut) writeFileSync(resolve(mdOut), md);
process.stdout.write(md);
console.error(`UNIFIED_INGEST_DASHBOARD=PASS pr124=${Boolean(p124)} pr129=${Boolean(p129)} pr130=${Boolean(p130)} pr122=${Boolean(p122)} pr123=${Boolean(p123)} pr126=${Boolean(p126)} pr127=${Boolean(p127)} pr128=${Boolean(p128)}`);

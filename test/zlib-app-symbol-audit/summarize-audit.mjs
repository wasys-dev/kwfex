// SPDX-License-Identifier: MIT
// Combines static ELF/PE symbol audit + raw LD_PRELOAD interposer JSONL into
// audit-report.json and audit-report.md enforcing the honest 07:38 CST stop rule.
// ZERO speed claims from host probes — pure symbol & byte-distribution evidence!

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(n); return i < 0 ? undefined : args[i + 1]; };
const staticPath = resolve(opt("--static"));
const jsonlPath = resolve(opt("--jsonl"));
const outJson = resolve(opt("--out-json"));
const outMd = resolve(opt("--out-md"));

const staticReport = JSON.parse(readFileSync(staticPath, "utf8"));
const records = [];
if (existsSync(jsonlPath)) {
  for (const line of readFileSync(jsonlPath, "utf8").split(/\r?\n/)) {
    if (!line.trim()) continue;
    try { records.push(JSON.parse(line)); } catch {}
  }
}

// Aggregate calls & byte totals per workload and globally across all dynamic workloads.
const byWorkload = {};
const globalSyms = {};
let totalDynamicCalls = 0;

for (const r of records) {
  const wl = r.workload || "unnamed";
  if (!byWorkload[wl]) {
    byWorkload[wl] = { exes: new Set(), totalCalls: 0, symbols: {} };
  }
  byWorkload[wl].exes.add(r.exe);
  byWorkload[wl].totalCalls += r.total_calls || 0;
  totalDynamicCalls += r.total_calls || 0;

  for (const [sym, st] of Object.entries(r.symbols || {})) {
    for (const bucket of [byWorkload[wl].symbols, globalSyms]) {
      if (!bucket[sym]) {
        bucket[sym] = { calls: 0, in_total: 0, out_total: 0, in_min: Infinity, in_p50_max: 0, in_p95_max: 0, in_max: 0, out_min: Infinity, out_p50_max: 0, out_p95_max: 0, out_max: 0 };
      }
      const b = bucket[sym];
      b.calls += st.calls || 0;
      b.in_total += st.in_total || 0;
      b.out_total += st.out_total || 0;
      if ((st.in?.samples || 0) > 0) {
        b.in_min = Math.min(b.in_min, st.in.min);
        b.in_p50_max = Math.max(b.in_p50_max, st.in.p50);
        b.in_p95_max = Math.max(b.in_p95_max, st.in.p95);
        b.in_max = Math.max(b.in_max, st.in.max);
      }
      if ((st.out?.samples || 0) > 0) {
        b.out_min = Math.min(b.out_min, st.out.min);
        b.out_p50_max = Math.max(b.out_p50_max, st.out.p50);
        b.out_p95_max = Math.max(b.out_p95_max, st.out.p95);
        b.out_max = Math.max(b.out_max, st.out.max);
      }
    }
  }
}

const finalizeSymMap = (m) =>
  Object.entries(m)
    .map(([sym, b]) => ({
      symbol: sym,
      calls: b.calls,
      in_total: b.in_total,
      out_total: b.out_total,
      in_min: b.in_min === Infinity ? 0 : b.in_min,
      in_p50_max: b.in_p50_max,
      in_p95_max: b.in_p95_max,
      in_max: b.in_max,
      out_min: b.out_min === Infinity ? 0 : b.out_min,
      out_p50_max: b.out_p50_max,
      out_p95_max: b.out_p95_max,
      out_max: b.out_max,
    }))
    .sort((a, b) => b.calls - a.calls || b.out_total - a.out_total);

const rankedGlobal = finalizeSymMap(globalSyms);
const uncompressHits = (globalSyms.uncompress?.calls || 0) + (globalSyms.uncompress2?.calls || 0);
const workloadSummary = {};
for (const [wl, data] of Object.entries(byWorkload)) {
  workloadSummary[wl] = {
    exes: Array.from(data.exes),
    totalCalls: data.totalCalls,
    uncompressHits: (data.symbols.uncompress?.calls || 0) + (data.symbols.uncompress2?.calls || 0),
    symbols: finalizeSymMap(data.symbols),
  };
}

const verdict = uncompressHits > 0
  ? "uncompress_invoked_by_dynamic_workload"
  : "uncompress_hits_zero_hot_symbol_identified";

const report = {
  schemaVersion: "z2-zlib-app-symbol-audit/v1",
  perfClaimAllowed: false,
  note: "Pure symbol call-count and input/output byte-distribution audit on unmodified pinned assets/binaries in CI. ZERO host timing or speedup claims.",
  stopRuleVerdict: verdict,
  uncompressHits,
  totalDynamicCalls,
  actualHotLibzSymbols: rankedGlobal.slice(0, 10),
  staticAudit: {
    debianErofsLibzUsers: staticReport.images.debian_erofs.libz_importers_count,
    debianErofsUncompressImporters: staticReport.images.debian_erofs.uncompress_importers,
    wineOptLibzUsers: staticReport.images.wine_opt_ext4.libz_importers_count,
    wineOptUncompressImporters: staticReport.images.wine_opt_ext4.uncompress_importers,
    combinedElfSymbolHistogram: staticReport.combined_elf_symbol_histogram,
    fteqw64Pe: staticReport.pe_audit.fteqw64_exe,
    archiveMetadata: staticReport.archive_metadata,
  },
  dynamicWorkloads: workloadSummary,
  rawProcessRecordsCount: records.length,
};

mkdirSync(dirname(outJson), { recursive: true });
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");

const topHist = Object.entries(staticReport.combined_elf_symbol_histogram).slice(0, 15);
const fte = staticReport.pe_audit.fteqw64_exe;
const mdLines = [
  "# Z2 Unmodified App/Library `zlib::uncompress` vs Actual Hot `libz` Symbol Audit",
  "",
  "> **Stop-rule verdict**: `" + verdict + "` (**`uncompress_hits = " + uncompressHits + "`** / `" + totalDynamicCalls + "` total dynamic `libz` calls).",
  "> **Perf claim allowed**: **`false`** (symbol & byte-distribution audit only — ZERO host speed claims).",
  "",
  "## 1. Static Symbol Import Audit (Pinned `#91` `18263729044` Images)",
  "",
  `- **\`debian.erofs\`**: \`${staticReport.images.debian_erofs.elf_scanned}\` ELFs scanned, \`${staticReport.images.debian_erofs.libz_importers_count}\` link \`libz.so\`, **\`${staticReport.images.debian_erofs.uncompress_importers.length}\` import \`uncompress\`/\`uncompress2\`**.`,
  `- **\`wine-opt.ext4\`**: \`${staticReport.images.wine_opt_ext4.elf_scanned}\` ELFs scanned, \`${staticReport.images.wine_opt_ext4.libz_importers_count}\` link \`libz.so\`, **\`${staticReport.images.wine_opt_ext4.uncompress_importers.length}\` import \`uncompress\`/\`uncompress2\`**.`,
  "",
  "### Top Imported `libz` Symbols Across Pinned ELFs",
  "",
  "| Symbol | ELF Importers |",
  "| --- | ---: |",
  ...topHist.map(([k, v]) => `| \`${k}\` | ${v} |`),
  "",
  "### ELFs Importing `uncompress` / `uncompress2`",
  "",
  ...(report.staticAudit.debianErofsUncompressImporters.length + report.staticAudit.wineOptUncompressImporters.length === 0
    ? ["- **NONE (0)** across both `debian.erofs` and `wine-opt.ext4`!"]
    : [
        ...report.staticAudit.debianErofsUncompressImporters.map((u) => `- \`debian.erofs:${u.rel}\` (${u.arch}): \`${u.imports.join(", ")}\``),
        ...report.staticAudit.wineOptUncompressImporters.map((u) => `- \`wine-opt.ext4:${u.rel}\` (${u.arch}): \`${u.imports.join(", ")}\``),
      ]),
  "",
  "## 2. `fteqw64.exe` PE Audit (`wasys#46` Pinned Asset)",
  "",
  `- **Size**: \`${fte.bytes}\` B, **imports \`zlib1.dll\`**: \`${fte.mentions_zlib1_dll}\`, **mentions \`uncompress\\0\`**: \`${fte.mentions_uncompress_ascii}\`, **statically embedded inflate markers**: \`${fte.mentions_inflate_header_err}\` (${JSON.stringify(fte.mentions_inflate_version_str || [])}).`,
  `- **Imported DLLs**: \`${(fte.imported_dlls || []).join(", ")}\``,
  `- **\`librequake-0.09-beta-lite.zip\`**: \`${staticReport.archive_metadata.librequake_lite_zip.entries}\` files, methods=${JSON.stringify(staticReport.archive_metadata.librequake_lite_zip.compression_methods)}, nested=\`${(staticReport.archive_metadata.librequake_lite_zip.nested_archives || []).length}\`.`,
  "",
  "## 3. Dynamic `LD_PRELOAD` `libz` Interposer Results (Unmodified Binaries in CI)",
  "",
  "| Symbol | Calls | In Total (B) | In min/p50/p95/max (B) | Out Total (B) | Out min/p50/p95/max (B) |",
  "| --- | ---: | ---: | --- | ---: | --- |",
  ...rankedGlobal.map((s) => `| \`${s.symbol}\` | ${s.calls} | ${s.in_total} | ${s.in_min}/${s.in_p50_max}/${s.in_p95_max}/${s.in_max} | ${s.out_total} | ${s.out_min}/${s.out_p50_max}/${s.out_p95_max}/${s.out_max} |`),
  "",
  "### Per-Workload Breakdown",
  "",
  ...Object.entries(workloadSummary).map(([wl, d]) => {
    const top = d.symbols.slice(0, 5).map((s) => `${s.symbol}:${s.calls}`).join(", ");
    return `- **\`${wl}\`** (${d.exes.join(", ")}): \`total=${d.totalCalls}\`, \`uncompress_hits=${d.uncompressHits}\`, top=\`${top}\``;
  }),
  "",
];

mkdirSync(dirname(outMd), { recursive: true });
writeFileSync(outMd, mdLines.join("\n"));

console.log(
  `Z2_ZLIB_AUDIT_SUMMARY verdict=${verdict} uncompress_hits=${uncompressHits} ` +
  `total_calls=${totalDynamicCalls} top_sym=${rankedGlobal[0]?.symbol || "none"}:${rankedGlobal[0]?.calls || 0} ` +
  `elf_uncompress_importers=${report.staticAudit.debianErofsUncompressImporters.length + report.staticAudit.wineOptUncompressImporters.length}`,
);

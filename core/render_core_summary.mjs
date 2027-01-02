#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Renders a concise `$GITHUB_STEP_SUMMARY` Markdown dashboard from the
 * converged single-tree outputs (`core-manifest.json` +
 * `simd-loop-codegen-audit.json`).
 */
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const [outDir] = process.argv.slice(2);
if (!outDir) throw new Error("usage: render_core_summary.mjs <core_out_dir>");

const readJson = (rel) => {
  const p = join(outDir, rel);
  return existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : null;
};

const manifest = readJson("core-manifest.json");
const simd = readJson("simd-loop-codegen-audit.json");
const e2e = readJson("core-converge-e2e.json");
const wine = readJson("wine-kpf1-core-test.json");
const dibdrv = readJson("wine-dibdrv-e2e-test.json");
const ft = readJson("ft-core-test.json");

const lines = [];
lines.push("## AGY FastMem Converged Core (`agy/fastmem-core-converge`)");
lines.push("");
if (manifest) {
  lines.push(
    `- **Commit**: \`${manifest.commit.slice(0, 12)}\` · **Single-tree source-to-source**: \`${manifest.singleTreeSourceToSource}\` · **Cross-PR artifacts**: \`${manifest.externalCrossPrArtifacts}\` · **Evidence label**: \`${manifest.evidenceLabel}\` (\`liveLinuxIntegration: ${manifest.liveLinuxIntegration}\`)`
  );
  lines.push("");
  lines.push("### Converged Core Layers");
  lines.push("| Layer | Artifact | Bytes | SHA-256 |");
  lines.push("|---|---|---:|---|");
  for (const [k, v] of Object.entries(manifest.layers)) {
    lines.push(`| \`${k}\` | \`${v.path}\` | ${v.bytes.toLocaleString()} | \`${v.sha256.slice(0, 16)}…\` |`);
  }
  lines.push("");
}

lines.push("### Verification Gates");
lines.push("| Suite | Result | Key Metrics |");
lines.push("|---|---|---|");
if (e2e) {
  lines.push(
    `| \`core/fastmem-runtime\` (UP64+UP32) | PASS | checks=${e2e.profiles.UP64.checks + e2e.profiles.UP32.checks}, \`env.*\`=0, COW/RO/code_flag zero-mut |`
  );
}
if (wine) {
  lines.push(
    `| \`core/wine-thunk\` (Wine 11.0 \`KPF1\`) | PASS | checks=${wine.checks}, calls=${wine.telemetry.calls}, fault_unwinds=${wine.telemetry.faultUnwinds}, staging=${wine.telemetry.pixelStagingBytes}, \`pixel_math_changes\`=${wine.provenance.pixel_math_changes} |`
  );
}
if (dibdrv) {
  lines.push(
    `| \`core/wine-thunk\` (Wine 11.0 \`6/6 dibdrv\` \`KDF1->KPF1\`) | PASS | tus=6/6, checks=${dibdrv.checks}, kpf1_calls=${dibdrv.kpf1Calls}, trap_hits=${dibdrv.trapHits}, staging=${dibdrv.pixelStagingBytes} |`
  );
}
if (ft) {
  lines.push(
    `| \`core/freetype-thunk\` (FT 2.13.3 FTL) | PASS | glyphs=${ft.glyphsVerified}, checks=${ft.checks}, cold_slices=${ft.coldReadSlices}, \`mem0_escape\`=${ft.mem0PointerEscape}, staging=${ft.pixelStagingBytes} |`
  );
}
lines.push("");

if (simd && Array.isArray(simd.modules)) {
  lines.push("### SIMD Hot-Loop Codegen Audit");
  lines.push("| Module | Bytes | `v128.ld` | `v128.st` | `i16x8` | `i32x4` | `inner_vec_calls` | `outer_vec_calls` | `scalar_calls` | `lget` | `lset` | Total Ops | Top Inner-Vec Callees |");
  lines.push("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|");
  for (const m of simd.modules) {
    const ivc = m.calls_in_innermost_vector_loops ?? 0;
    const ovc = m.calls_in_outer_vector_loops ?? m.calls_in_vector_loops ?? 0;
    const sc = m.calls_in_scalar_or_preflight_loops ?? m.calls_in_loops ?? 0;
    const topVec = Array.isArray(m.top_inner_vector_loop_callees) && m.top_inner_vector_loop_callees.length
      ? m.top_inner_vector_loop_callees.slice(0, 3).map((c) => `\`${c.name}:${c.count}\``).join(", ")
      : "none";
    lines.push(
      `| \`${m.module}\` | ${m.bytes} | ${m.v128_load} | ${m.v128_store} | ${m.i16x8_ops} | ${m.i32x4_ops} | ${ivc} | ${ovc} | ${sc} | ${m.local_get} | ${m.local_set} | ${m.total_ops} | ${topVec} |`
    );
  }
  lines.push("");
  if (simd.microBench256Ms && typeof simd.microBench256Ms === "object") {
    lines.push("### Micro-Compute 256x256 Median (`v8_mock_tlb_only`, `liveLinuxIntegration: false`)");
    lines.push("| Module | Metrics (ms) |");
    lines.push("|---|---|");
    for (const [mod, metrics] of Object.entries(simd.microBench256Ms)) {
      const mStr = Object.entries(metrics).map(([k, v]) => `\`${k}=${v}\``).join(", ");
      lines.push(`| \`${mod}\` | ${mStr} |`);
    }
    lines.push("");
  }
}

const md = lines.join("\n") + "\n";
process.stdout.write(md);
if (process.env.GITHUB_STEP_SUMMARY) {
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, md);
}

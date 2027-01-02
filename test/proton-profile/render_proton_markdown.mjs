#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Renders `proton11_multisub_profile_report.json` as honest GitHub Markdown
 * strictly labeled `GE-Proton11-20` (never Wine 11.0!).
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

const args = process.argv.slice(2);
const opt = (n, d = null) => {
  const i = args.indexOf(n);
  return i >= 0 ? args[i + 1] : d;
};

const reportPath = resolve(opt("--report", "out/proton11-multisub-profile/proton11_multisub_profile_report.json"));
const report = JSON.parse(readFileSync(reportPath, "utf8"));
if (report.wineRuntime !== "GE-Proton11-20") {
  throw new Error(`refusing non-GE-Proton11-20 report: wineRuntime=${JSON.stringify(report.wineRuntime)}`);
}

const lines = [];
lines.push(`## Multi-Subsystem Whole-App Profile — GE-Proton11-20 x86-64 (\`proton-x86_64\`)`);
lines.push("");
lines.push(`> **Runtime & workload note:** Strictly isolated **GE-Proton11-20** (\`proton-x86_64\`, \`ValveSoftware/wine@1d4d61c6\`) run on **live ABI 10 Linux**. Do **not** conflate with Wine 11.0 (\`wow64\`). Per-workload provenance is explicitly tagged in the \`Class\` column (\`self_authored_synthetic_pe\` for the 4 synthetic apps vs \`third_party_upstream_pe\` for \`tp1..tp4\`).`);
lines.push("");
lines.push(`- **Schema:** \`${report.schema}\` | **wineRuntime:** \`${report.wineRuntime}\` | **peProvenance:** \`${report.peProvenance ?? "mixed_per_workload"}\` | **Live Linux:** \`${report.liveLinuxIntegration}\` | **AutoBatch mode:** \`${report.autobatch_mode ?? "none"}\``);
lines.push(`- **Safety & DTLB:** \`codeFlagDirectWriteViolations=${report.codeFlagDirectWriteViolations ?? 0}\` | \`codeFlagBlocked=${report.codeFlagBlocked ?? 0}\` | \`inlineDtlbBoundCalls=${report.inlineDtlbBoundCalls ?? 0}\` | \`dtlbV2BoundCalls=${report.dtlbV2BoundCalls ?? 0}\` | \`hostPageSliceCalls=${report.hostPageSliceCalls ?? 0}\``);
lines.push(`- **Arms:** \`${report.baseline_arm}\`${report.control_arm ? ` | \`${report.control_arm}\`` : ""} | \`${report.candidate_arm ?? "none"}\` | \`${report.llvm_arm ?? "none"}\` | \`${report.autobatch_arm ?? "none"}\` | \`${report.coarse_arm ?? "none"}\``);
if (report.ddb_dibsection_probe) {
  const dp = report.ddb_dibsection_probe;
  lines.push(`- **Live Linux \`ddb\` vs \`dibsection\` Probe:** \`ok=${dp.ok}\` | \`ddb: skipped=${dp.ddb?.counters?.dibsection_skipped} queued=${dp.ddb?.counters?.queued}\` | \`dibsection: skipped=${dp.dibsection?.counters?.dibsection_skipped} queued=${dp.dibsection?.counters?.queued}\``);
}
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
  lines.push(`- **Live Linux \`KTX1/KTB1\` (FreeType) Probe:** \`ok=${kp.ok}\` | \`gray=${kp.gray_glyphs}\` (\`warm=${kp.gray_warm_hits}\`) | \`lcd=${kp.lcd_glyphs}\` | \`ktb1_runs=${kp.ktb1_runs}\` | \`parent_untouched=${kp.parent_untouched}\` | \`minflt_delta=${kp.minflt_delta}\` | \`ro_mode=${kp.ro_mode}\` | \`ro_mutated_bytes=${kp.ro_mutated_bytes}\``);
}
if (report.ktx2_live_probe) {
  const k2 = report.ktx2_live_probe;
  lines.push(`- **Live Linux \`KTX2\` (FreeType 2.13.3 + HarfBuzz 10.1.0, ops 9..14,16..18) Probe:** \`ok=${k2.ok}\` | \`glyphs=${k2.glyph_count}\` | \`dual_face=${k2.dual_face_loaded}\` | \`m16=${k2.measure_op16_ok}\` | \`m17=${k2.mbatch_op17_ok}\` | \`m18=${k2.metrics_op18_ok}\` | \`parent_untouched=${k2.parent_untouched}\` | \`ro_mutated_bytes=${k2.ro_mutated_bytes}\``);
}
if (report.kdf2_live_probe) {
  const f2 = report.kdf2_live_probe;
  lines.push(`- **Live Linux \`KDF2\` (Wine 11.0 \`dibdrv\` component, op=15) Probe:** \`ok=${f2.ok}\` | \`cmds=${f2.cmds_completed}\` | \`kpf1=${f2.in_module_kpf1_calls}\` | \`traps=${f2.trap_hits}\` | \`parent_untouched=${f2.parent_untouched}\` | \`ro_mode=${f2.ro_mode}\` | \`ro_mutated_bytes=${f2.ro_mutated_bytes}\``);
}
lines.push("");
lines.push("### End-to-End 5-Arm Summary (`[min..max]` across 3 trials)");
lines.push("");
lines.push("| Workload | Class | Stock x86 (ms) | Ctrl C2+win32u (ms) | Vtable M1 (ms) | LLVM Inline-DTLB (ms) | AutoBatch DDB (ms) | Coarse (ms) | AB `copyB` | Coarse `copyB` | DTLB (LLVM/AB/C) | Parity (M1/LLVM/AB/C) |");
lines.push("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |");

const fmtMs = (buckets, ts) => {
  if (!buckets) return "—";
  if (ts && ts.count > 1) return `${ts.median_ms} [${ts.min_ms}..${ts.max_ms}]`;
  return `${buckets.steady_workload_ms}`;
};
const fmtDtlb = (d) => {
  if (!d) return "—";
  const rz = d.dtlbRefillBatchPages ? ` r${d.dtlbRefillBatchPages}p` : "";
  if (d.dtlbPreRefillHits !== undefined || d.dtlbPostRefillHits !== undefined) {
    return `${d.dtlbHitRatePct}% (${d.dtlbPreRefillHits ?? 0}/${d.dtlbPostRefillHits ?? 0}${rz})`;
  }
  const totalSlices = (d.dtlbFastSliceHits ?? 0) + (d.dtlbSlowFallbacks ?? 0);
  if (d.dtlbInWasm || totalSlices === 0) return `in-wasm${rz}`;
  return `${d.dtlbHitRatePct}%${rz}`;
};

for (const [wKey, w] of Object.entries(report.workloads)) {
  const b = fmtMs(w.baseline.buckets, w.baseline.trial_summary);
  const ct = fmtMs(w.control?.buckets, w.control?.trial_summary);
  const c = fmtMs(w.candidate?.buckets, w.candidate?.trial_summary);
  const l = fmtMs(w.llvm_mem1?.buckets, w.llvm_mem1?.trial_summary);
  const ab = fmtMs(w.autobatch?.buckets, w.autobatch?.trial_summary);
  const k = fmtMs(w.coarse?.buckets, w.coarse?.trial_summary);
  const abCopy = w.autobatch?.dtlb?.directCopyBytes ?? "—";
  const kCopy = w.coarse?.dtlb?.directCopyBytes ?? "—";
  const dtlbStr = `${fmtDtlb(w.llvm_mem1?.dtlb)} / ${fmtDtlb(w.autobatch?.dtlb)} / ${fmtDtlb(w.coarse?.dtlb)}`;
  const pM1 = w.parity_ok === null ? "—" : w.parity_ok ? "exact" : "MISMATCH";
  const pL = w.llvm_mem1?.parity_note ?? "—";
  const pAb = w.autobatch?.parity_note ?? "—";
  const pK = w.coarse?.parity_note ?? "—";
  const cls = w.peProvenance ?? "self_authored_synthetic_pe";
  lines.push(`| \`${wKey}\` | \`${cls}\` | ${b} | ${ct} | ${c} | ${l} | ${ab} | ${k} | ${abCopy} | ${kCopy} | ${dtlbStr} | ${pM1}/${pL}/${pAb}/${pK} |`);
}

const abCounterEntries = Object.entries(report.workloads).filter(([, w]) => w.autobatch?.guest_counters);
if (abCounterEntries.length > 0) {
  lines.push("");
  lines.push(`### Transparent AutoBatch Guest Flush Breakdown (\`--autobatch-mode ${report.autobatch_mode ?? "unknown"}\`)`);
  lines.push("");
  lines.push("| Workload | Queued | Batches | Flushed | `dst_sw` | `hazard` | `overflow` | `barrier` | `scroll` | `tb`/`sb`/`gl_q`/`gl_fb` | `ineligible` | `dibsection_skipped` | Gap vs Coarse (ms) | Errors |");
  lines.push("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: |");
  for (const [wKey, w] of abCounterEntries) {
    const gc = w.autobatch.guest_counters;
    const gvc = w.autobatch.gap_vs_coarse;
    const gapStr = gvc ? `${gvc.total_gap_ms} (wasm ${gvc.wasm_gap_ms} + gdi ${gvc.wine_gdi_and_other_gap_ms})` : "—";
    const opStr = `${gc.tb_queued ?? 0}/${gc.sb_queued ?? 0}/${gc.gl_queued ?? 0}/${gc.gl_fallback ?? 0}`;
    lines.push(`| \`${wKey}\` | ${gc.queued ?? 0} | ${gc.batches ?? 0} | ${gc.flushed ?? 0} | ${gc.dst_sw ?? 0} | ${gc.hazard ?? 0} | ${gc.overflow ?? 0} | ${gc.barrier ?? 0} | ${gc.scroll ?? 0} | ${opStr} | ${gc.ineligible ?? 0} | ${gc.dibsection_skipped ?? 0} | ${gapStr} | ${gc.errors ?? 0} |`);
  }
}

const kbt1OpEntries = Object.entries(report.workloads).filter(([, w]) => w.autobatch?.kbt1_op_stats || w.coarse?.kbt1_op_stats);
if (kbt1OpEntries.length > 0) {
  lines.push("");
  lines.push("### KBT1-MEM1 Op Breakdown (`kbt1_mem1_get_op_stats`)");
  lines.push("");
  lines.push("| Workload | Arm | `solid` | `copy` | `glyph_aa16` | `reuse_hits` | `other` | `batches` | `aa16_cache` (hit/miss) |");
  lines.push("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |");
  for (const [wKey, w] of kbt1OpEntries) {
    for (const [armLabel, ops] of [["autobatch", w.autobatch?.kbt1_op_stats], ["coarse", w.coarse?.kbt1_op_stats]]) {
      if (!ops) continue;
      lines.push(`| \`${wKey}\` | \`${armLabel}\` | ${ops.solid ?? 0} | ${ops.copy ?? 0} | ${ops.glyph_aa16 ?? 0} | ${ops.reuse_hits ?? 0} | ${ops.other ?? 0} | ${ops.batches ?? 0} | ${ops.aa16_cache_hits ?? 0}/${ops.aa16_cache_misses ?? 0} |`);
    }
  }
}

lines.push("");
lines.push("### VM Halt Tuples");
lines.push("");
lines.push("| Arm | Exit Code | Kind | Reason |");
lines.push("| --- | ---: | --- | --- |");
for (const [armName, ex] of Object.entries(report.vm_halts ?? {})) {
  lines.push(`| \`${armName}\` | ${ex?.code ?? "?"} | \`${ex?.kind ?? "?"}\` | \`${ex?.reason ?? "?"}\` |`);
}

process.stdout.write(`${lines.join("\n")}\n`);

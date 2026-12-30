// SPDX-License-Identifier: MIT
// Offline read-only consumer of frozen CI evidence artifacts (#96, #98, #94).
// Produces baseline-report.json + baseline-report.md in Actions CI to scope
// CPU-side x86 replacement work (06:59 CST user override — NO GPU benchmark harness).

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { parsePr94Artifact, parsePr96CompareText, parsePr98Artifact } from "./parse-artifacts.mjs";
import { ERR, validateComparisonPair } from "./schema-and-guards.mjs";

const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(n); return i < 0 ? undefined : args[i + 1]; };

const pr96Dir = resolve(opt("--pr96-dir"));
const pr98Dir = resolve(opt("--pr98-dir"));
const pr94Dir = resolve(opt("--pr94-dir"));
const outJson = resolve(opt("--out-json"));
const outMd = resolve(opt("--out-md"));

const readOpt = (p) => (existsSync(p) ? readFileSync(p, "utf8") : "");
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));

const pr96_32 = parsePr96CompareText(readOpt(join(pr96Dir, "compare-32.txt")), 32);
const pr96_64 = parsePr96CompareText(readOpt(join(pr96Dir, "compare-64.txt")), 64);

const pr98 = parsePr98Artifact({
  summary: readJson(join(pr98Dir, "fteqw-dxvk-summary.json")),
  run1Result: readJson(join(pr98Dir, "run-1/result.json")),
  run2Result: readJson(join(pr98Dir, "run-2/result.json")),
  run1Output: readOpt(join(pr98Dir, "run-1/output.txt")),
  run2Output: readOpt(join(pr98Dir, "run-2/output.txt")),
});

const pr94 = parsePr94Artifact(readJson(join(pr94Dir, "remap/remap-summary.json")));

// Negative self-check on real metadata: comparing #98 (fteqw_d3d11) vs #94 (cube9ff+cube11) MUST fail closed!
const crossCheck = validateComparisonPair(
  {
    arm: "A",
    workloadKind: "gpu_browser_backed",
    workloadId: "fteqw-lq_e0m1",
    sceneId: "lq_e0m1",
    wineFlavour: "wow64",
    unixElfArch: "x86_64",
    icdPath: "kw_icd.json",
    icdArch: "x86_64",
    cpuWidth: 64,
    rendererClass: pr98.rendererClass,
    perfClaimAllowed: false,
    deviceWorkaroundFlags: pr94.deviceWorkaroundFlags,
    displaced_x86_work_class: "gpu_browser_backed",
    claimsX86PerfGain: true,
  },
  {
    arm: "B",
    workloadKind: "gpu_browser_backed",
    workloadId: "cube9ff-cube11",
    sceneId: "cube",
    wineFlavour: "wow64",
    unixElfArch: "x86_64",
    icdPath: "kw_icd.json",
    icdArch: "x86_64",
    cpuWidth: 64,
    rendererClass: pr94.rendererClass,
    perfClaimAllowed: false,
    deviceWorkaroundFlags: { d3d9VattrRemapOverlay: false },
    displaced_x86_work_class: "gpu_browser_backed",
    claimsX86PerfGain: true,
  },
);
if (crossCheck.ok) {
  throw new Error("expected cross-scene/workaround/GPU-scope guard to reject #98 vs #94 comparison");
}
const guardCodes = Array.from(new Set(crossCheck.errors.map((e) => e.code)));
if (!guardCodes.includes(ERR.GPU_WRAPPER_SCOPE) || !guardCodes.includes(ERR.MISMATCHED_CONTROL)) {
  throw new Error(`unexpected guard codes: ${JSON.stringify(guardCodes)}`);
}

const report = {
  schemaVersion: "z2-thunk-perf-baseline/v1",
  policyRef: "GAME-THUNKS-20261230.md (2026-12-31 06:57 + 06:59 CST user override)",
  gpuWrapperBenchmarkExcluded: true,
  groupDStatus: "disabled_gated",
  pr96: {
    cpu32: pr96_32,
    cpu64: pr96_64,
  },
  pr98,
  pr94,
  selfCheckGuardRejection: {
    rejected: !crossCheck.ok,
    codes: guardCodes,
  },
  nextJointCpuTarget: {
    op: "zlib::uncompress",
    opId: 3,
    symbol: "KWFEX_FT_OP_ZLIB_UNCOMPRESS",
    producers: ["H3 (codex/h3-fex-thunkgen-zlib)", "C2 (codex/c2-fex-thunk-zlib-live)"],
    requiredComparisonArms: ["A (stock x86_64 kwemu)", "B (Mixed MM + generated zlib uncompress)", "C (Checked GuestVA, optional control)"],
    prohibitedComparisons: [
      "proton-arm64/FEX vs wow64/proton-x86_64/kwemu",
      "gpu_browser_backed Vulkan/DXVK wrapper benchmarks",
      "-nosound timedemo counted as audio evidence",
      "swiftshader_functional_only FPS speedup claims",
    ],
  },
};

mkdirSync(dirname(outJson), { recursive: true });
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");

const md = [
  "# Z2 CPU-Side x86 Cost & Baseline Evidence Report",
  "",
  "> **Policy**: `GAME-THUNKS-20261230.md` (`2026-12-31 06:57 + 06:59 CST` user override).",
  "> **GPU/Vulkan wrapper benchmarking**: **EXCLUDED** (browser-backed WebGPU).",
  "> **Group D**: **DISABLED / GATED** until live CPU-side parity + observed resolver cost justify proposal.",
  "",
  "## 1. Frozen `#96` MM & GuestVA Transport Evidence (`52845864349` / `18280791247`)",
  "",
  `- **32-bit**: wire parity \`${pr96_32.allWireParityMatched}\` (${pr96_32.uniqueCases} cases, \`${pr96_32.wireMatchLines}\` match lines); B (\`mixed\`) reads=\`${pr96_32.readCountComparison.mixedGuestVaReads}\` (\`${pr96_32.readCountComparison.mixedReadBytes}\` B, faults=\`${pr96_32.readCountComparison.mixedFaults}\`, fallback=\`${pr96_32.readCountComparison.mixedFallback}\`) vs C (\`rewritten\`) reads=\`${pr96_32.readCountComparison.rewrittenGuestVaReads}\` (\`${pr96_32.readCountComparison.rewrittenReadBytes}\` B, faults=\`${pr96_32.readCountComparison.rewrittenFaults}\`, fallback=\`${pr96_32.readCountComparison.rewrittenFallback}\`)`,
  `- **64-bit**: wire parity \`${pr96_64.allWireParityMatched}\` (${pr96_64.uniqueCases} cases, \`${pr96_64.wireMatchLines}\` match lines); B (\`mixed\`) reads=\`${pr96_64.readCountComparison.mixedGuestVaReads}\` (\`${pr96_64.readCountComparison.mixedReadBytes}\` B, faults=\`${pr96_64.readCountComparison.mixedFaults}\`, fallback=\`${pr96_64.readCountComparison.mixedFallback}\`) vs C (\`rewritten\`) reads=\`${pr96_64.readCountComparison.rewrittenGuestVaReads}\` (\`${pr96_64.readCountComparison.rewrittenReadBytes}\` B, faults=\`${pr96_64.readCountComparison.rewrittenFaults}\`, fallback=\`${pr96_64.readCountComparison.rewrittenFallback}\`)`,
  `- **Work class**: \`transport_only\` (\`perfClaimAllowed: false\`) — marshalling/MM proof only, NOT displaced x86 compute.`,
  "",
  "## 2. Frozen `#98` Application Cost Decomposition (`52838932928` / `18277621947`)",
  "",
  `- **Renderer class**: \`${pr98.rendererClass}\` (\`perfClaimAllowed: false\`, \`excludedFromGpuWrapperBenchmark: true\`)`,
  `- **Run 1**: draws=\`${pr98.runs[0]?.draws}\`, presents=\`${pr98.runs[0]?.presents}\`, translations=\`${pr98.runs[0]?.translations}\`, translateMs=\`${pr98.runs[0]?.translateMs}\`, encodeMs=\`${pr98.runs[0]?.encodeMs}\`, parseMs=\`${pr98.runs[0]?.parseMs}\`, errors=\`${pr98.runs[0]?.errors}\``,
  `- **Run 2**: draws=\`${pr98.runs[1]?.draws}\`, presents=\`${pr98.runs[1]?.presents}\`, translations=\`${pr98.runs[1]?.translations}\`, translateMs=\`${pr98.runs[1]?.translateMs}\`, encodeMs=\`${pr98.runs[1]?.encodeMs}\`, parseMs=\`${pr98.runs[1]?.parseMs}\`, errors=\`${pr98.runs[1]?.errors}\``,
  `- **kwvk stats**: \`${pr98.kwvkSampleCount}\` samples, avg active present=\`${pr98.kwvkAvgPresentMs} ms\`, max scanned=\`${pr98.kwvkMaxScannedKiB} KiB\``,
  `- **Dominant wall-time bucket**: \`${pr98.dominantWallTimeBucket}\` (already browser-backed WebGPU; NOT a CPU thunk target).`,
  "",
  "## 3. Frozen `#94` Device Workaround Control (`52832030519` / `18274891404`)",
  "",
  `- **Role**: \`${pr94.role}\` (\`remappedPids=${JSON.stringify(pr94.deviceWorkaroundFlags.remappedPids)}\`, \`live=${pr94.deviceWorkaroundFlags.maxLiveVertexAttributes}/${pr94.deviceWorkaroundFlags.maxVertexAttributes}\`, \`allCleanHalts=${pr94.allCleanHalts}\`, \`perfClaimAllowed: false\`).`,
  "",
  "## 4. Scoped Real CPU-Side Candidate Target",
  "",
  "- **Primary (joint H3 + C2)**: `zlib::uncompress` (`KWFEX_FT_OP_ZLIB_UNCOMPRESS = 3`) — real x86 CPU-bound DEFLATE inflate.",
  "- **Secondary (deferred)**: `libpng` decode (`>=256x256` PNGs from `kwfex#76`).",
  "- **Negative guard self-check (`#98` vs `#94`)**: rejected = `" + report.selfCheckGuardRejection.rejected + "`, codes = `" + JSON.stringify(guardCodes) + "`.",
  "",
].join("\n");

mkdirSync(dirname(outMd), { recursive: true });
writeFileSync(outMd, md);

console.log(
  `Z2_THUNK_PERF_BASELINE_OK pr96_32_b_reads=${pr96_32.readCountComparison.mixedGuestVaReads} ` +
  `pr96_32_c_reads=${pr96_32.readCountComparison.rewrittenGuestVaReads} ` +
  `pr96_64_b_reads=${pr96_64.readCountComparison.mixedGuestVaReads} ` +
  `pr96_64_c_reads=${pr96_64.readCountComparison.rewrittenGuestVaReads} ` +
  `pr96_parity=${pr96_32.allWireParityMatched && pr96_64.allWireParityMatched} ` +
  `pr98_kwvk_samples=${pr98.kwvkSampleCount} pr98_avg_present_ms=${pr98.kwvkAvgPresentMs} ` +
  `pr94_halts=${pr94.allCleanHalts} guard_rejected=${report.selfCheckGuardRejection.rejected}`,
);

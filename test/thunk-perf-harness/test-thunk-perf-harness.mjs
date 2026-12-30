// SPDX-License-Identifier: MIT
// Unit tests for Z2 CPU-side thunk performance harness, 06:57 + 06:59 CST guards,
// interleaved trial statistics, regression reporting, and real-artifact parsers.

import assert from "node:assert/strict";
import test from "node:test";
import { parsePr94Artifact, parsePr96CompareText, parsePr98Artifact } from "./parse-artifacts.mjs";
import { ERR, validateComparisonPair, validateRunRecord } from "./schema-and-guards.mjs";
import { analyzeMatchedComparison, percentile, validateInterleavedOrder } from "./stats-and-gate.mjs";

function baseCpuRecord(overrides = {}) {
  return {
    arm: "A",
    workloadKind: "cpu_library",
    workloadId: "zlib-uncompress-multi-page",
    sceneId: "synthetic-deflate-1m",
    assetDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
    wineFlavour: "wow64",
    unixElfArch: "x86_64",
    icdPath: "none",
    icdArch: "none",
    cpuWidth: 64,
    dxvkVersion: "none",
    wsiBackend: "none",
    rendererClass: "headless_no_gpu",
    perfClaimAllowed: true,
    deviceWorkaroundFlags: { d3d9VattrRemapOverlay: false },
    displaced_x86_work_class: "real_x86_compute",
    audioEnabled: false,
    audioClaim: false,
    commandLine: "zlib-bench --input fixture.bin",
    ...overrides,
  };
}

function zeroCounters(overrides = {}) {
  return {
    replacement_hits: 0,
    calls_still_delegated_to_x86: 0,
    guest_host_copies: 0,
    bridge_crossings: 0,
    bytes_read: 0,
    bytes_written: 0,
    round_trips: 0,
    fault_count: 0,
    fallback_count: 0,
    rejected_invalid: 0,
    ...overrides,
  };
}

test("rejects ARM64/FEX vs wow64/x86_64/kwemu cross-architecture comparison (06:57 CST)", () => {
  const ctrl = baseCpuRecord({ wineFlavour: "proton-arm64", unixElfArch: "aarch64", cpuPath: "arm64_fex_ge_proton" });
  const cand = baseCpuRecord({ arm: "B", wineFlavour: "wow64", unixElfArch: "x86_64", cpuPath: "kwemu_x86" });
  const res = validateComparisonPair(ctrl, cand);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.code === ERR.CROSS_ARCH_MIX));
});

test("rejects -nosound timedemo counted as audio evidence", () => {
  const rec = baseCpuRecord({
    audioEnabled: false,
    audioClaim: true,
    commandLine: "windoom.exe -nosound -timedemo demo1",
  });
  const res = validateRunRecord(rec);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.code === ERR.NOSOUND_AUDIO_CLAIM));
});

test("rejects mismatched #94 device workaround flags between arms", () => {
  const ctrl = baseCpuRecord({ deviceWorkaroundFlags: { d3d9VattrRemapOverlay: true } });
  const cand = baseCpuRecord({ arm: "B", deviceWorkaroundFlags: { d3d9VattrRemapOverlay: false } });
  const res = validateComparisonPair(ctrl, cand);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.code === ERR.MISMATCHED_CONTROL));
});

test("rejects swiftshader_functional_only performance claim", () => {
  const rec = baseCpuRecord({ rendererClass: "swiftshader_functional_only", perfClaimAllowed: true });
  const res = validateRunRecord(rec);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.code === ERR.SWIFTSHADER_PERF_CLAIM));
});

test("rejects gpu_browser_backed / Vulkan wrapper x86 perf claim (06:59 CST override)", () => {
  const rec = baseCpuRecord({
    workloadKind: "gpu_browser_backed",
    displaced_x86_work_class: "gpu_browser_backed",
    claimsX86PerfGain: true,
  });
  const res = validateRunRecord(rec);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.code === ERR.GPU_WRAPPER_SCOPE));
});

test("rejects transport_only / marshalling wrapper speedup claim", () => {
  const rec = baseCpuRecord({
    displaced_x86_work_class: "transport_only",
    claimsX86PerfGain: true,
  });
  const res = validateRunRecord(rec);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.code === ERR.MARSHALLING_ONLY_CLAIM));
});

test("rejects ungated arm D", () => {
  const rec = baseCpuRecord({ arm: "D" });
  const res = validateRunRecord(rec);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.code === ERR.GROUP_D_UNGATED));
});

test("reports regressions honestly and preserves raw interleaved trials", () => {
  const ctrl = baseCpuRecord({ arm: "A" });
  const cand = baseCpuRecord({ arm: "B" });
  const trials = [
    { arm: "A", cold_time_ms: 100, end_to_end_elapsed_ms: 200, memory_peak_bytes: 1000, counters: zeroCounters({ calls_still_delegated_to_x86: 10 }) },
    { arm: "B", cold_time_ms: 110, end_to_end_elapsed_ms: 220, memory_peak_bytes: 1000, counters: zeroCounters({ replacement_hits: 10, bytes_read: 4096 }) },
    { arm: "A", cold_time_ms: 102, end_to_end_elapsed_ms: 204, memory_peak_bytes: 1000, counters: zeroCounters({ calls_still_delegated_to_x86: 10 }) },
    { arm: "B", cold_time_ms: 112, end_to_end_elapsed_ms: 224, memory_peak_bytes: 1000, counters: zeroCounters({ replacement_hits: 10, bytes_read: 4096 }) },
  ];
  const out = analyzeMatchedComparison({
    control: ctrl,
    candidate: cand,
    trials,
    parityPassed: true,
    resolverOverheadMs: 50,
    replacedX86Ms: 100,
  });
  assert.equal(out.ok, true);
  assert.equal(out.trialOrder.interleaved, true);
  assert.equal(out.regressionDetected, true);
  assert.deepEqual(out.metrics.end_to_end_elapsed_ms.control.raw, [200, 204]);
  assert.deepEqual(out.metrics.end_to_end_elapsed_ms.candidate.raw, [220, 224]);
  assert.equal(out.decisionGate.proposeGroupD, false);
  assert.ok(out.decisionGate.reasons.some((r) => r.startsWith("regressions_present:")));
});

test("detects blocked (non-interleaved) trial order and computes exact percentiles", () => {
  assert.equal(validateInterleavedOrder([{ arm: "A" }, { arm: "A" }, { arm: "B" }, { arm: "B" }]).interleaved, false);
  assert.equal(validateInterleavedOrder([{ arm: "A" }, { arm: "B" }, { arm: "A" }, { arm: "B" }]).interleaved, true);
  assert.equal(percentile([10, 20, 30, 40], 50), 25);
  assert.equal(percentile([10, 20, 30, 40], 95), 38.5);
});

test("unlocks Group D proposal ONLY when parity, real x86 work, zero regression, and resolver ratio pass", () => {
  const ctrl = baseCpuRecord({ arm: "A" });
  const cand = baseCpuRecord({ arm: "B" });
  const trials = [
    { arm: "A", end_to_end_elapsed_ms: 500, counters: zeroCounters({ calls_still_delegated_to_x86: 20 }) },
    { arm: "B", end_to_end_elapsed_ms: 300, counters: zeroCounters({ replacement_hits: 20, bridge_crossings: 20, bytes_read: 65536, bytes_written: 131072 }) },
    { arm: "A", end_to_end_elapsed_ms: 510, counters: zeroCounters({ calls_still_delegated_to_x86: 20 }) },
    { arm: "B", end_to_end_elapsed_ms: 305, counters: zeroCounters({ replacement_hits: 20, bridge_crossings: 20, bytes_read: 65536, bytes_written: 131072 }) },
  ];
  const out = analyzeMatchedComparison({
    control: ctrl,
    candidate: cand,
    trials,
    parityPassed: true,
    resolverOverheadMs: 120,
    replacedX86Ms: 400,
    groupDResolverRatioThreshold: 0.2,
  });
  assert.equal(out.ok, true);
  assert.equal(out.regressionDetected, false);
  assert.equal(out.decisionGate.realX86WorkDisplaced, true);
  assert.equal(out.decisionGate.resolverCostRatio, 0.3);
  assert.equal(out.decisionGate.proposeGroupD, true);
});

test("parses #96 compare, #98 kwvk stats, and #94 remap-summary formats cleanly", () => {
  const c96 = parsePr96CompareText([
    "KWFEX_FT_WIRE_MATCH arm=stock case=copy-normal bytes=144 sha256=3b845e0031c5f00bcce67380c39773ce18c4c7e223caa5871c50aabadb94a56e",
    "KWFEX_FT_WIRE_MATCH arm=mixed case=copy-normal bytes=144 sha256=3b845e0031c5f00bcce67380c39773ce18c4c7e223caa5871c50aabadb94a56e",
    "KWFEX_FT_WIRE_MATCH arm=rewritten case=copy-normal bytes=144 sha256=3b845e0031c5f00bcce67380c39773ce18c4c7e223caa5871c50aabadb94a56e",
    "KWFEX_FT_COUNTERS arm=mixed calls=146 fallback=3 hits=146 guestva_reads=568 guestva_faults=6 guestva_writes=138 guestva_read_bytes=26128 guestva_write_bytes=23856 demand_retries=1",
    "KWFEX_FT_COUNTERS arm=rewritten calls=146 fallback=3 hits=146 guestva_reads=2379 guestva_faults=6 guestva_writes=138 guestva_read_bytes=26128 guestva_write_bytes=23856 demand_retries=1",
  ].join("\n"), 64);
  assert.equal(c96.allWireParityMatched, true);
  assert.equal(c96.displaced_x86_work_class, "transport_only");
  assert.equal(c96.readCountComparison.mixedGuestVaReads, 568);
  assert.equal(c96.readCountComparison.rewrittenGuestVaReads, 2379);

  const c98 = parsePr98Artifact({
    summary: { rendererClass: "swiftshader_functional_only", runs: [{ run: 1, rendererStats: { draws: 14826, presents: 140, translations: 19, translateMs: 105.65, encodeMs: 288.56, parseMs: 311.63, errors: 0, lost: 0 }, engineFrames: { distinct: true } }] },
    run1Result: { vkStatus: { adapter: "google swiftshader" } },
    run2Result: {},
    run1Output: "kwvk stats: 14 presents/s, 29 submits/s; per frame: flush 1.53 ms (scanned 2307 KiB, wrote 60 KiB in 3.0 writes), submit 0.23 ms (2.0, 49 KiB JSON), fence waits 0.09 ms, readback 0.03 ms (0 KiB), present 49.14 ms (675 KiB), acquire 0.00 ms",
    run2Output: "",
  });
  assert.equal(c98.excludedFromGpuWrapperBenchmark, true);
  assert.equal(c98.perfClaimAllowed, false);
  assert.equal(c98.kwvkSampleCount, 1);
  assert.equal(c98.kwvkAvgPresentMs, 49.14);

  const c94 = parsePr94Artifact({
    rendererClass: "swiftshader_functional_only",
    deviceMaxVertexAttributes: 16,
    maxLiveVertexAttributes: 11,
    runs: [{ remapped: [{ pid: 94 }, { pid: 101 }], machineClose: { exit: { code: 0, kind: "halt" } } }],
  });
  assert.equal(c94.allCleanHalts, true);
  assert.deepEqual(c94.deviceWorkaroundFlags.remappedPids, [94, 101]);
});

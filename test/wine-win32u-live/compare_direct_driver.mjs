// SPDX-License-Identifier: MIT
// Compare the complete Wine route, including transport and driver overhead.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

assert.equal(process.argv.length, 3, "usage: node compare_direct_driver.mjs OUT_DIR");
const text = name => readFileSync(join(process.argv[2], name), "utf8");
const ops = ["vtable_solid_rects_32", "vtable_copy_rect_32_disjoint", "vtable_copy_rect_32_overlap",
  "vtable_blend_rects_8888_sca220", "vtable_blend_rects_8888_af255",
  "vtable_blend_rects_8888_af200", "vtable_blend_rects_8888_clipped_2rect"];
const keys = ops.flatMap(op => [64, 256].map(n => `${op}/${n}x${n}`));
const atlasOps = ["copy", "blend"];

function samples(arm) {
  const out = text(arm + "-stdout.txt"), rows = new Map();
  assert.match(out, /^Z2_VTABLE_M1_PROBE_PASS cases=14 iters=64\r?$/m);
  const lines = out.split(/\r?\n/).filter(l => l.startsWith("Z2_VTABLE_M1_RESULT"));
  for (const line of lines) {
    const m = /^Z2_VTABLE_M1_RESULT (\{.*\})$/.exec(line);
    assert(m, arm + " malformed result");
    const r = JSON.parse(m[1]), key = `${r.op}/${r.w}x${r.h}`;
    assert(keys.includes(key) && !rows.has(key), arm + " duplicate or unknown " + key);
    assert.match(r.dst_sha256, /^[0-9a-f]{64}$/);
    assert.deepEqual([r.warmup, r.rounds, r.round_iters, r.iters, r.ok_count], [4, 4, 16, 64, 64]);
    assert(Array.isArray(r.samples) && r.samples.length === 4 && r.samples.every(v => Number.isFinite(v) && v > 0));
    const s = [...r.samples].sort((a, b) => a - b);
    assert(Number.isFinite(r.qpc_ms) && r.qpc_ms > 0 && Math.abs(2 * (s[1] + s[2]) - r.qpc_ms) <= 0.00031,
      arm + " QPC " + key);
    rows.set(key, r);
  }
  assert.equal(rows.size, keys.length, arm + " incomplete");
  return rows;
}

function atlasSamples(arm) {
  const out = text(arm + "-stdout.txt"), rows = new Map();
  const lines = out.split(/\r?\n/).filter(l => l.startsWith("KDF1_ATLAS_RESULT"));
  for (const line of lines) {
    const m = /^KDF1_ATLAS_RESULT (\{.*\})$/.exec(line);
    assert(m, arm + " malformed atlas result");
    const r = JSON.parse(m[1]);
    assert(atlasOps.includes(r.op) && !rows.has(r.op), arm + " duplicate or unknown atlas " + r.op);
    assert.match(r.dst_sha256, /^[0-9a-f]{64}$/);
    assert.deepEqual([r.verify_calls, r.warmup, r.rounds, r.round_iters, r.iters, r.ok_count, r.total_calls],
      [1, 4, 4, 16, 64, 64, 69], arm + " atlas workload " + r.op);
    assert(Array.isArray(r.samples) && r.samples.length === 4 && r.samples.every(v => Number.isFinite(v) && v > 0),
      arm + " atlas samples " + r.op);
    const s = [...r.samples].sort((a, b) => a - b);
    assert(Number.isFinite(r.qpc_ms) && r.qpc_ms > 0 && Math.abs(2 * (s[1] + s[2]) - r.qpc_ms) <= 0.00031,
      arm + " atlas QPC " + r.op);
    rows.set(r.op, r);
  }
  assert.equal(rows.size, atlasOps.length, arm + " incomplete atlas");
  return rows;
}

function guestCounters(arm) {
  const lines = text(arm + "-stderr.txt").match(/Z2_VTABLE_M1_GUEST_COUNTERS .*/g) ?? [];
  const counts = lines.map(l => l.match(/^Z2_VTABLE_M1_GUEST_COUNTERS accepted=(\d+) stock_x86=0 pre_accept_fb=0 post_accept_err=0\r?$/));
  assert(counts.length && counts.every(Boolean), arm + " guest fallback or malformed counters");
  return counts.map(m => Number(m[1]));
}

function directCounters(arm, stderr, selective = false) {
  const lines = stderr.match(/Z2_DRIVER_DIRECT_COUNTERS .*/g) ?? [];
  const counts = lines.map(l => l.match(/^Z2_DRIVER_DIRECT_COUNTERS copy=(\d+) self=(\d+) blend=(\d+) pair=(\d+) errors=(\d+)\r?$/));
  assert(counts.length && counts.every(Boolean), arm + " missing or malformed direct counters");
  const parsed = counts.map(m => ({ copy: +m[1], self: +m[2], blend: +m[3], pair: +m[4], errors: +m[5] }));
  assert(parsed.every(c => c.errors === 0 && c.blend >= c.pair), arm + " direct errors");
  // Startup can add calls. Require one process to cover the complete PE workload.
  const main = parsed.find(c => selective ? c.copy >= 71 && c.blend >= 71 :
    c.copy >= 207 && c.self >= 272 && c.pair >= 136 && c.blend - c.pair >= 479);
  assert(main, arm + " direct path did not cover the PE workload: " + JSON.stringify(parsed));
  return { main, all: parsed, nonPairBlend: main.blend - main.pair };
}

const stock = samples("v_stock"), stockAtlas = atlasSamples("v_stock");
const halt = arm => {
  const e = JSON.parse(text(arm + "-exit.json"));
  assert.deepEqual([e.code, e.kind, e.reason], [0, "halt", "halt"], arm + " halt");
  return e;
};
const halts = { v_stock: halt("v_stock") }, evidence = {}, timings = {}, atlasTimings = {};
for (const arm of ["kpf1_a", "staged_a", "kdf1_a", "direct_a", "capture_a", "linked_a", "reuse_a", "selective_a", "selective_b",
  "reuse_b", "linked_b", "capture_b", "direct_b", "kdf1_b", "staged_b", "kpf1_b"]) {
  halts[arm] = halt(arm);
  assert.doesNotMatch(text(arm + ".log"), /KDF1_LIVE_(COMMIT|PF|ERROR)|KDF1 dispatch failed|KPF1 timing dispatch failed/);
  const stats = JSON.parse(text(arm + "-stats.json"));
  assert.equal(stats.label, arm + "_probe");
  assert(Number.isSafeInteger(stats.commits) && stats.commits >= 0 && Number.isSafeInteger(stats.primitiveCalls) && stats.primitiveCalls >= 0);
  assert(stats.commits + stats.primitiveCalls >= 1088, arm + " total commits");
  const accepted = guestCounters(arm), stderr = text(arm + "-stderr.txt");
  const isLinked = arm.startsWith("linked_");
  const isReuse = arm.startsWith("reuse_");
  const isSelective = arm.startsWith("selective_");
  const isStaged = arm.startsWith("staged_");
  assert(Number.isSafeInteger(stats.stagedSingle) && Number.isSafeInteger(stats.stagedPair) &&
    stats.stagedSingle >= 0 && stats.stagedPair >= 0, arm + " staged counters");
  if (isStaged) {
    // These count successful C1 commits using validated rectangle snapshots.
    assert(stats.stagedSingle >= 1094 && stats.stagedPair >= 136 &&
      stats.stagedSingle + stats.stagedPair <= stats.primitiveCalls, arm + " staged coverage");
  } else assert.deepEqual([stats.stagedSingle, stats.stagedPair], [0, 0], arm + " unexpected staged route");
  const isCapture = isLinked || isReuse || arm.startsWith("capture_");
  assert(Number.isSafeInteger(stats.linkedCalls) && (isSelective ? stats.linkedCalls === 142 : (isLinked || isReuse)
    ? stats.linkedCalls >= 1094 && stats.capturedCalls - stats.linkedCalls >= 136
    : stats.linkedCalls === 0), arm + " Wasm link coverage " + stats.linkedCalls);
  assert(Number.isSafeInteger(stats.reusedCalls) &&
    (isReuse ? stats.reusedCalls === stats.linkedCalls : stats.reusedCalls === 0),
    arm + " Wasm reuse coverage " + stats.reusedCalls);
  const isDirect = isCapture || isSelective || arm.startsWith("direct_");
  // Offset and atlas cases run after all QPC samples.
  assert.equal((text(arm + "-stdout.txt").match(/^KDF1_SOURCE_OFFSET_PE_PASS count=2\r?$/gm) ?? []).length, 1, arm);
  const offsets = [...stderr.matchAll(/^KDF1_SOURCE_OFFSET_COUNT=(\d+)\r?$/gm)].map(m => Number(m[1]));
  assert.deepEqual(offsets, isDirect ? [2] : [], arm + " offset dispatch");
  assert.equal((text(arm + "-stdout.txt").match(/^KDF1_BLEND_OFFSET_PE_PASS count=2\r?$/gm) ?? []).length, 1, arm);
  const blends = [...stderr.matchAll(/^KDF1_BLEND_OFFSET_COUNT=(\d+)\r?$/gm)].map(m => Number(m[1]));
  assert.deepEqual(blends, isDirect ? [2] : [], arm + " blend offset dispatch");
  assert.equal((text(arm + "-stdout.txt").match(/^KDF1_GEOMETRY_PE_PASS count=2\r?$/gm) ?? []).length, 1, arm);
  const geometry = [...stderr.matchAll(/^KDF1_GEOMETRY_COUNT=(\d+)\r?$/gm)].map(m => Number(m[1]));
  assert.deepEqual(geometry, isDirect ? [138] : [], arm + " independent source dispatch");
  assert(Number.isSafeInteger(stats.capturedCalls) && stats.capturedCalls <= stats.commits &&
    (isSelective ? stats.capturedCalls === 142 : isCapture ? stats.capturedCalls >= 1230 : stats.capturedCalls === 0),
    arm + " Wasm capture coverage " + stats.capturedCalls);
  console.error("WINE_DRIVER_ROUTE", arm, JSON.stringify({
    kdf1: stats.commits, primitive: stats.primitiveCalls, stagedSingle: stats.stagedSingle, stagedPair: stats.stagedPair, accepted,
    direct: stderr.match(/Z2_DRIVER_DIRECT_COUNTERS .*/g) ?? [],
  }));
  if (isSelective) {
    // The ordinary workload stays on KPF1. Only the four offset checks and
    // 138 atlas calls may enter the captured, linked KDF1 route.
    assert(stats.commits === 142 && stats.primitiveCalls >= 1088 && Math.max(...accepted) >= 1088,
      arm + " selective route coverage");
  } else if (!isDirect) {
    // The 14 rows account for 1088 submissions. The 4 shifted operations
    // and both 69-call atlas rows must stay in Wasm even on the controls.
    if (arm.startsWith("kpf1_") || isStaged) assert(stats.commits === 0 && stats.primitiveCalls >= 1230, arm + " primitive coverage");
    else assert(stats.commits >= 1088 && stats.primitiveCalls >= 142, arm + " replay coverage");
    assert(Math.max(...accepted) >= 1230, arm + " guest coverage");
    assert.doesNotMatch(stderr, /Z2_DRIVER_DIRECT_COUNTERS/);
  } else {
    // PatBlt enters KDF1 through the M1 provider; the copy and blend operations use the direct layer.
    assert(stats.commits >= 1230 && Math.max(...accepted) >= 136, arm + " remaining M1 coverage");
  }
  evidence[arm] = { kdf1Commits: stats.commits, m1PrimitiveCalls: stats.primitiveCalls, totalCommits: stats.commits + stats.primitiveCalls,
    linkedCalls: stats.linkedCalls, reusedCalls: stats.reusedCalls, capturedCalls: stats.capturedCalls,
    stagedSingle: stats.stagedSingle, stagedPair: stats.stagedPair,
    sourceOffsetCalls: offsets[0] ?? 0, blendOffsetCalls: blends[0] ?? 0,
    independentSourceCalls: geometry[0] ?? 0, m1GuestAccepted: accepted,
    direct: isDirect ? directCounters(arm, stderr, isSelective) : null };
  timings[arm] = samples(arm);
  for (const [key, r] of stock) assert.equal(timings[arm].get(key)?.dst_sha256, r.dst_sha256, arm + " pixels " + key);
  atlasTimings[arm] = atlasSamples(arm);
  for (const [op, r] of stockAtlas)
    assert.equal(atlasTimings[arm].get(op)?.dst_sha256, r.dst_sha256, arm + " atlas pixels " + op);
}

const rows = keys.map(key => {
  const ms = Object.fromEntries(Object.entries(timings).map(([arm, map]) => [arm, map.get(key).qpc_ms]));
  const samplesMs = Object.fromEntries(Object.entries(timings).map(([arm, map]) => [arm, map.get(key).samples]));
  const speedupAB = ms.kdf1_a / ms.direct_a, speedupBA = ms.kdf1_b / ms.direct_b;
  const stockMs = stock.get(key).qpc_ms;
  return { key, sha256: stock.get(key).dst_sha256, stockMs, stockSamplesMs: stock.get(key).samples, ms, samplesMs, speedupAB, speedupBA,
    primitiveOverDirectAB: ms.kpf1_a / ms.direct_a, primitiveOverDirectBA: ms.kpf1_b / ms.direct_b,
    directOverCaptureAB: ms.direct_a / ms.capture_a, directOverCaptureBA: ms.direct_b / ms.capture_b,
    primitiveOverCaptureAB: ms.kpf1_a / ms.capture_a, primitiveOverCaptureBA: ms.kpf1_b / ms.capture_b,
    captureOverLinkedAB: ms.capture_a / ms.linked_a, captureOverLinkedBA: ms.capture_b / ms.linked_b,
    primitiveOverLinkedAB: ms.kpf1_a / ms.linked_a, primitiveOverLinkedBA: ms.kpf1_b / ms.linked_b,
    linkedOverReuseAB: ms.linked_a / ms.reuse_a, linkedOverReuseBA: ms.linked_b / ms.reuse_b,
    primitiveOverReuseAB: ms.kpf1_a / ms.reuse_a, primitiveOverReuseBA: ms.kpf1_b / ms.reuse_b,
    stockOverReuseAB: stockMs / ms.reuse_a, stockOverReuseBA: stockMs / ms.reuse_b,
    primitiveOverStagedAB: ms.kpf1_a / ms.staged_a, primitiveOverStagedBA: ms.kpf1_b / ms.staged_b,
    stockOverStagedAB: stockMs / ms.staged_a, stockOverStagedBA: stockMs / ms.staged_b,
    primitiveOverSelectiveAB: ms.kpf1_a / ms.selective_a, primitiveOverSelectiveBA: ms.kpf1_b / ms.selective_b,
    linkedOverSelectiveAB: ms.linked_a / ms.selective_a, linkedOverSelectiveBA: ms.linked_b / ms.selective_b,
    directSlowerAB: speedupAB < 1, directSlowerBA: speedupBA < 1 };
});
const atlasRows = atlasOps.map(op => {
  const ms = Object.fromEntries(Object.entries(atlasTimings).map(([arm, map]) => [arm, map.get(op).qpc_ms]));
  const samplesMs = Object.fromEntries(Object.entries(atlasTimings).map(([arm, map]) => [arm, map.get(op).samples]));
  const stockMs = stockAtlas.get(op).qpc_ms;
  return { op, sha256: stockAtlas.get(op).dst_sha256, stockMs, stockSamplesMs: stockAtlas.get(op).samples, ms, samplesMs,
    speedupAB: ms.kdf1_a / ms.direct_a, speedupBA: ms.kdf1_b / ms.direct_b,
    primitiveOverDirectAB: ms.kpf1_a / ms.direct_a, primitiveOverDirectBA: ms.kpf1_b / ms.direct_b,
    primitiveOverCaptureAB: ms.kpf1_a / ms.capture_a, primitiveOverCaptureBA: ms.kpf1_b / ms.capture_b,
    primitiveOverLinkedAB: ms.kpf1_a / ms.linked_a, primitiveOverLinkedBA: ms.kpf1_b / ms.linked_b,
    linkedOverReuseAB: ms.linked_a / ms.reuse_a, linkedOverReuseBA: ms.linked_b / ms.reuse_b,
    primitiveOverReuseAB: ms.kpf1_a / ms.reuse_a, primitiveOverReuseBA: ms.kpf1_b / ms.reuse_b,
    stockOverReuseAB: stockMs / ms.reuse_a, stockOverReuseBA: stockMs / ms.reuse_b,
    primitiveOverStagedAB: ms.kpf1_a / ms.staged_a, primitiveOverStagedBA: ms.kpf1_b / ms.staged_b,
    stockOverStagedAB: stockMs / ms.staged_a, stockOverStagedBA: stockMs / ms.staged_b,
    primitiveOverSelectiveAB: ms.kpf1_a / ms.selective_a, primitiveOverSelectiveBA: ms.kpf1_b / ms.selective_b,
    linkedOverSelectiveAB: ms.linked_a / ms.selective_a, linkedOverSelectiveBA: ms.linked_b / ms.selective_b,
    stockOverPrimitiveAB: stockMs / ms.kpf1_a, stockOverPrimitiveBA: stockMs / ms.kpf1_b,
    stockOverDirectAB: stockMs / ms.direct_a, stockOverDirectBA: stockMs / ms.direct_b,
    stockOverCaptureAB: stockMs / ms.capture_a, stockOverCaptureBA: stockMs / ms.capture_b,
    stockOverLinkedAB: stockMs / ms.linked_a, stockOverLinkedBA: stockMs / ms.linked_b,
    stockOverSelectiveAB: stockMs / ms.selective_a, stockOverSelectiveBA: stockMs / ms.selective_b };
});
const range = values => ({ min: Math.min(...values), max: Math.max(...values), slower: values.filter(v => v < 1).length });
const stagedSummary = {
  cases: Object.fromEntries(["AB", "BA"].map(order => [order, {
    primitiveOverStaged: range(rows.map(r => r["primitiveOverStaged" + order])),
    stockOverStaged: range(rows.map(r => r["stockOverStaged" + order])),
  }])),
  atlas: atlasRows.map(r => ({ op: r.op, primitiveOverStagedAB: r.primitiveOverStagedAB,
    primitiveOverStagedBA: r.primitiveOverStagedBA, stockOverStagedAB: r.stockOverStagedAB,
    stockOverStagedBA: r.stockOverStagedBA })),
};
console.error("WINE_DRIVER_STAGED_SUMMARY", JSON.stringify(stagedSummary));
console.log(JSON.stringify({ scope: "Wine PE route QPC, four batches of 16 after four warmups; ratios are baseline / candidate. Counters prove routing, not speed.",
  halts, evidence, rows, atlasRows, stagedSummary }));

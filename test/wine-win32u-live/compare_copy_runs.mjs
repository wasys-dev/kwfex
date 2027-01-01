// SPDX-License-Identifier: MIT
// Compare the same Wine/KPF1 route with two C1 modules in AB and BA order.
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const singleWasmRects = process.argv.length === 4 && process.argv[3] === "--single-wasm-rects";
assert(process.argv.length === 3 || singleWasmRects, "usage: node compare_copy_runs.mjs OUT_DIR [--single-wasm-rects]");
const file = name => join(process.argv[2], name);
const text = name => readFileSync(file(name), "utf8");
const arms = singleWasmRects ? ["kpf1_a", "rectwasm_a", "rectwasm_b", "kpf1_b"]
  : ["kpf1_a", "copyruns_a", "copyruns_b", "kpf1_b"];
const ops = ["vtable_solid_rects_32", "vtable_copy_rect_32_disjoint", "vtable_copy_rect_32_overlap",
  "vtable_blend_rects_8888_sca220", "vtable_blend_rects_8888_af255",
  "vtable_blend_rects_8888_af200", "vtable_blend_rects_8888_clipped_2rect"];
const keys = ops.flatMap(op => [64, 256].map(n => `${op}/${n}x${n}`));
const atlasOps = ["copy", "blend"];

function halt(arm) {
  const e = JSON.parse(text(arm + "-exit.json"));
  assert.deepEqual([e.code, e.kind, e.reason], [0, "halt", "halt"], arm + " halt");
  return e;
}

function checkTiming(r, label) {
  assert.match(r.dst_sha256, /^[0-9a-f]{64}$/, label + " hash");
  assert(Array.isArray(r.samples) && r.samples.length === 4 &&
    r.samples.every(v => Number.isFinite(v) && v > 0), label + " samples");
  const s = [...r.samples].sort((a, b) => a - b);
  assert(Number.isFinite(r.qpc_ms) && r.qpc_ms > 0 &&
    Number.isFinite(r.qpc_batch_median_ms) && Number.isFinite(r.qpc_batch_iqr_ms) &&
    Math.abs(2 * (s[1] + s[2]) - r.qpc_ms) <= 0.00031 &&
    Math.abs((s[1] + s[2]) / 2 - r.qpc_batch_median_ms) <= 0.00011 &&
    Math.abs((s[2] + s[3] - s[0] - s[1]) / 2 - r.qpc_batch_iqr_ms) <= 0.00016,
    label + " QPC");
}

function samples(arm) {
  const out = text(arm + "-stdout.txt"), rows = new Map(), atlas = new Map();
  assert.equal(out.split(/\r?\n/).filter(l => l === "Z2_VTABLE_M1_PROBE_PASS cases=14 iters=64").length,
    1, arm + " missing or repeated PE pass");
  assert.doesNotMatch(out, /KDF1_(SOURCE_OFFSET|BLEND_OFFSET|GEOMETRY)_PE_FAIL/, arm + " PE mismatch");
  for (const line of out.split(/\r?\n/)) {
    if (line.startsWith("Z2_VTABLE_M1_RESULT")) {
      const m = /^Z2_VTABLE_M1_RESULT (\{.*\})$/.exec(line);
      assert(m, arm + " malformed result");
      const r = JSON.parse(m[1]), key = `${r.op}/${r.w}x${r.h}`;
      assert(keys.includes(key) && !rows.has(key), arm + " duplicate or unknown " + key);
      assert.deepEqual([r.warmup, r.rounds, r.round_iters, r.iters, r.ok_count], [4, 4, 16, 64, 64]);
      checkTiming(r, arm + " " + key);
      rows.set(key, r);
    } else if (line.startsWith("KDF1_ATLAS_RESULT")) {
      const m = /^KDF1_ATLAS_RESULT (\{.*\})$/.exec(line);
      assert(m, arm + " malformed atlas result");
      const r = JSON.parse(m[1]);
      assert(atlasOps.includes(r.op) && !atlas.has(r.op), arm + " duplicate or unknown atlas " + r.op);
      assert.deepEqual([r.verify_calls, r.warmup, r.rounds, r.round_iters, r.iters, r.ok_count, r.total_calls],
        [1, 4, 4, 16, 64, 64, 69], arm + " atlas workload " + r.op);
      checkTiming(r, arm + " atlas " + r.op);
      atlas.set(r.op, r);
    }
  }
  assert.equal(rows.size, keys.length, arm + " incomplete cases");
  assert.equal(atlas.size, atlasOps.length, arm + " incomplete atlas");
  for (const marker of ["KDF1_SOURCE_OFFSET_PE_PASS count=2", "KDF1_BLEND_OFFSET_PE_PASS count=2",
    "KDF1_GEOMETRY_PE_PASS count=2"]) {
    assert.equal(out.split(/\r?\n/).filter(l => l === marker).length, 1, arm + " " + marker);
  }
  return { rows, atlas };
}

function guestCounters(arm, stderr) {
  const lines = stderr.match(/Z2_VTABLE_M1_GUEST_COUNTERS .*/g) ?? [];
  const counts = lines.map(l => l.match(/^Z2_VTABLE_M1_GUEST_COUNTERS accepted=(\d+) stock_x86=0 pre_accept_fb=0 post_accept_err=0\r?$/));
  assert(counts.length && counts.every(Boolean), arm + " guest fallback or malformed counters");
  const accepted = counts.map(m => Number(m[1]));
  assert(accepted.every(Number.isSafeInteger) && Math.max(...accepted) >= 1230, arm + " guest coverage");
  return accepted;
}

function cowEvidence(arm, sha) {
  const log = text(arm + "-cow-probe.log");
  assert.match(log, /^code=0\r?\nZ2_LIVE_VTABLE_M1_COW_FORK_PASS=1 multi_rect_single_blend=1 parent_intact=1\r?$/m,
    arm + " COW pixel and parent guards");
  const transport = JSON.parse(text(arm + "-cow-stats.json"));
  assert.equal(transport.label, arm + "_cow", arm + " COW transport label");
  assert.equal(transport.commits, 0, arm + " COW unexpected KDF1 route");
  const c = JSON.parse(text(arm + "-cow-stats.json.kpf1.json"));
  assert.equal(c.label, transport.label, arm + " COW sidecar label");
  assert.equal(c.moduleSha256, sha, arm + " COW module");
  assert.deepEqual([c.liveWineModeDAccepted, c.x86FallbackCalls, c.preAcceptUnsupportedCalls,
    c.postAcceptFaultCalls, c.multiRectPreflightFaults], [true, 0, 0, 0, 1], arm + " COW route");
  assert(c.pageFaultUnwinds >= 4 && c.sameRipRestarts >= 4, arm + " COW restarts");
  const events = c.faultTrace ?? [], f = events.findIndex(e => e.event === "multi_rect_preflight_fault");
  const fault = events[f];
  const commit = events.findIndex((e, i) => i > f && e.event === "same_rip_restart_commit" &&
    e.cpuPtr === fault?.cpuPtr && e.reqVa === fault?.reqVa &&
    e.op === fault?.op && e.numRects === fault?.numRects &&
    e.rip === fault?.rip && e.pgd === fault?.pgd);
  assert(f >= 0 && fault?.faultRect === 1 && fault.numRects === 2 && commit > f,
    arm + " COW must commit once after the second rectangle faults");
  return { pageFaultUnwinds: c.pageFaultUnwinds, sameRipRestarts: c.sameRipRestarts, faultIndex: f, commitIndex: commit };
}

function copySidecar(arm, kpf) {
  const result = {};
  const integer = (v, label) => {
    assert(typeof v === "string" && /^(0|[1-9]\d*)$/.test(v), arm + " invalid " + label);
    return BigInt(v);
  };
  for (const [kind, sizes] of [["overlap", [["60x60", 136], ["252x252", 136]]],
    ["disjoint", [["64x64", 68], ["256x256", 68]]]]) {
    result[kind] = {};
    for (const [size, commits] of sizes) {
      const c = kpf.copyExecution?.[kind]?.bySize?.[size], label = arm + " " + kind + "/" + size;
      assert(c && Number.isSafeInteger(c.requests) && c.requests >= commits &&
        c.commits === commits && c.dispatchCalls === c.requests &&
        c.dispatchesWithoutStats === 0 && c.hostPreflightCalls === 0 &&
        c.hostPreflightsWithoutStats === 0, label + " incomplete copy coverage");
      const pixels = BigInt(size.split("x")[0]) ** 2n * 4n * BigInt(c.requests);
      assert.equal(integer(c.logicalBytesPerPlane, label + " logical bytes"), pixels, label + " geometry");
      assert.equal(integer(c.guestMetadataBytes, label + " metadata"), 208n * BigInt(c.requests), label + " metadata");
      const hits = integer(c.pageSliceHits, label + " hits"), misses = integer(c.pageSliceMisses, label + " misses");
      assert(hits > 0n, label + " no observed slice statistics");
      result[kind][size] = { requests: c.requests, commits, hits: hits.toString(), misses: misses.toString(),
        writePermissionProbes: integer(c.writePermissionProbes, label + " write probes").toString(),
        rawReadCalls: integer(c.rawReadCalls, label + " raw reads").toString() };
    }
  }
  return result;
}

const halts = {}, evidence = {}, results = {}, modules = {}, rectEvidence = {};
for (const arm of ["v_stock", ...arms]) {
  halts[arm] = halt(arm);
  results[arm] = samples(arm);
  if (arm === "v_stock") {
    const stockLogs = ["v_stock-stdout.txt", "v_stock-stderr.txt", "v_stock.log"].filter(n => existsSync(file(n)));
    for (const name of stockLogs) assert.doesNotMatch(text(name), /WINE_COPY_RUNS_MODULE /, "stock module marker");
    continue;
  }
  const log = text(arm + ".log"), stderr = text(arm + "-stderr.txt");
  assert.doesNotMatch(log, /KDF1_LIVE_(COMMIT|PF|ERROR)|KDF1 dispatch failed|KPF1 timing dispatch failed|KDF1_(SOURCE_OFFSET|BLEND_OFFSET|GEOMETRY)_PE_FAIL|Z2_VTABLE_M1_(NEG1_REQ|C1_GUARD_FALLBACK)/);
  assert.doesNotMatch(stderr, /Z2_DRIVER_DIRECT_COUNTERS|KDF1_(SOURCE_OFFSET|BLEND_OFFSET|GEOMETRY)_(COUNT=|PE_FAIL)|Z2_VTABLE_M1_(NEG1_REQ|C1_GUARD_FALLBACK)/);
  const lines = log.split(/\r?\n/).filter(l => l.startsWith("WINE_COPY_RUNS_MODULE"));
  assert.equal(lines.length, 1, arm + " module marker count");
  const m = /^WINE_COPY_RUNS_MODULE (\{.*\})$/.exec(lines[0]);
  assert(m, arm + " malformed module marker");
  const mod = JSON.parse(m[1]);
  assert.equal(mod.arm, arm, arm + " module arm");
  assert.equal(mod.profile, singleWasmRects || arm.startsWith("kpf1_") ? "baseline" : "up-copy-runs", arm + " module profile");
  assert.match(mod.sha256, /^[0-9a-f]{64}$/, arm + " module SHA");
  modules[arm] = mod;

  const stats = JSON.parse(text(arm + "-stats.json"));
  assert.equal(stats.label, arm + "_probe");
  const kpf = JSON.parse(text(arm + "-stats.json.kpf1.json"));
  assert.equal(kpf.label, stats.label);
  assert.equal(kpf.moduleSha256, mod.sha256, arm + " loaded module differs from pinned bytes");
  assert.equal(kpf.implementationClass, "llvm_auto_simd_upstream_primitives_c");
  assert.equal(kpf.pageSliceStatsStatus, "observed", arm + " slice statistics unavailable");
  assert.equal(kpf.copyAccounting?.pixelStagingBytes, 0, arm + " pixel staging");
  assert.equal(kpf.slotCommits.copy_rect_overlap >= 272, true, arm + " overlap coverage");
  assert.deepEqual([kpf.liveWineModeDAccepted, kpf.x86FallbackCalls,
    kpf.preAcceptUnsupportedCalls, kpf.postAcceptFaultCalls], [true, 0, 0, 0],
    arm + " KPF1 acceptance or fallback");
  assert.equal(stats.commits, 0, arm + " unexpected KDF1 commits");
  assert(Number.isSafeInteger(stats.primitiveCalls) && stats.primitiveCalls >= 1230, arm + " KPF1 coverage");
  assert.deepEqual([stats.stagedSingle, stats.stagedPair, stats.linkedCalls, stats.reusedCalls, stats.capturedCalls],
    [0, 0, 0, 0, 0], arm + " unexpected alternate route");
  if (singleWasmRects) {
    const commits = kpf.hostOverhead?.singleWasmRectCommits;
    const metadataBytes = kpf.copyAccounting?.metadataCopyBytes;
    assert(Number.isSafeInteger(commits) && commits >= 0, arm + " missing single rect counter");
    assert(arm.startsWith("rectwasm_") ? commits > 0 : commits === 0, arm + " single rect route");
    assert(Number.isSafeInteger(metadataBytes) && metadataBytes > 0, arm + " measured metadata bytes");
    assert(Number.isSafeInteger(kpf.pageFaultUnwinds) && kpf.pageFaultUnwinds >= 0, arm + " fault count");
    assert(commits <= kpf.slotCommits.solid_rects + kpf.slotCommits.blend_rects, arm + " single rect commit count");
    rectEvidence[arm] = { commits, metadataBytes, pageFaultUnwinds: kpf.pageFaultUnwinds,
      primitiveCalls: stats.primitiveCalls, slotCommits: kpf.slotCommits };
  }
  evidence[arm] = { primitiveCalls: stats.primitiveCalls, kdf1Commits: stats.commits,
    accepted: guestCounters(arm, stderr), cow: cowEvidence(arm, mod.sha256), sidecar: copySidecar(arm, kpf) };
}
assert.equal(modules.kpf1_a.sha256, modules.kpf1_b.sha256, "baseline changed between runs");
if (singleWasmRects) {
  for (const arm of ["rectwasm_a", "rectwasm_b"])
    assert.equal(modules[arm].sha256, modules.kpf1_a.sha256, arm + " must use the baseline C1 module");
} else {
  assert.equal(modules.copyruns_a.sha256, modules.copyruns_b.sha256, "candidate changed between runs");
  assert.notEqual(modules.kpf1_a.sha256, modules.copyruns_a.sha256, "C1 module did not switch");
}

function compare(get) {
  const stock = get(results.v_stock);
  const ms = {}, samplesMs = {};
  for (const arm of arms) {
    const r = get(results[arm]);
    assert.equal(r.dst_sha256, stock.dst_sha256, arm + " pixel hash");
    ms[arm] = r.qpc_ms;
    samplesMs[arm] = r.samples;
  }
  if (singleWasmRects) return { sha256: stock.dst_sha256, stockMs: stock.qpc_ms, stockSamplesMs: stock.samples,
    ms, samplesMs, baselineOverSingleWasmRectsAB: ms.kpf1_a / ms.rectwasm_a,
    baselineOverSingleWasmRectsBA: ms.kpf1_b / ms.rectwasm_b,
    stockOverBaselineAB: stock.qpc_ms / ms.kpf1_a, stockOverBaselineBA: stock.qpc_ms / ms.kpf1_b,
    stockOverSingleWasmRectsAB: stock.qpc_ms / ms.rectwasm_a,
    stockOverSingleWasmRectsBA: stock.qpc_ms / ms.rectwasm_b };
  return { sha256: stock.dst_sha256, stockMs: stock.qpc_ms, stockSamplesMs: stock.samples, ms, samplesMs,
    baselineOverCopyRunsAB: ms.kpf1_a / ms.copyruns_a,
    baselineOverCopyRunsBA: ms.kpf1_b / ms.copyruns_b,
    stockOverBaselineAB: stock.qpc_ms / ms.kpf1_a,
    stockOverBaselineBA: stock.qpc_ms / ms.kpf1_b,
    stockOverCopyRunsAB: stock.qpc_ms / ms.copyruns_a,
    stockOverCopyRunsBA: stock.qpc_ms / ms.copyruns_b };
}

const rows = keys.map(key => ({ key, ...compare(r => r.rows.get(key)) }));
const atlasRows = atlasOps.map(op => ({ op, ...compare(r => r.atlas.get(op)) }));
if (singleWasmRects) {
  function metadataComparison(baseline, candidate) {
    const b = rectEvidence[baseline], c = rectEvidence[candidate];
    assert.equal(b.primitiveCalls, c.primitiveCalls, baseline + "/" + candidate + " primitive calls");
    assert.deepEqual(b.slotCommits, c.slotCommits, baseline + "/" + candidate + " committed operations");
    assert(c.metadataBytes < b.metadataBytes, baseline + "/" + candidate + " metadata bytes did not decrease");
    const observedSavedBytes = b.metadataBytes - c.metadataBytes;
    const successfulSingleRectSavedBytes = 16 * c.commits;
    // Failed attempts may copy different amounts of metadata before a page fault.
    // Each fault can add at most one 192-byte header and 256 rectangles.
    const residualBytes = observedSavedBytes - successfulSingleRectSavedBytes;
    const faultAllowance = (192 + 256 * 16) * (b.pageFaultUnwinds + c.pageFaultUnwinds);
    assert(Math.abs(residualBytes) <= faultAllowance, baseline + "/" + candidate + " unexplained metadata delta");
    return { baselineBytes: b.metadataBytes, candidateBytes: c.metadataBytes, observedSavedBytes,
      successfulSingleRectSavedBytes, residualBytes, baselineFaults: b.pageFaultUnwinds,
      candidateFaults: c.pageFaultUnwinds, singleWasmRectCommits: c.commits };
  }
  const metadata = { AB: metadataComparison("kpf1_a", "rectwasm_a"),
    BA: metadataComparison("kpf1_b", "rectwasm_b") };
  for (const row of rows) {
    const op = row.key.split("/")[0];
    row.role = op === "vtable_solid_rects_32" || (op.startsWith("vtable_blend_rects_") && !op.endsWith("_2rect"))
      ? "eligible single solid/blend" : "control";
  }
  for (const row of atlasRows) row.role = row.op === "blend" ? "eligible single blend" : "control";
  console.error("WINE_SINGLE_WASM_RECTS_METADATA", JSON.stringify(metadata));
  console.log(JSON.stringify({ scope: "Wine PE; same C1 module, four batches of 16 after four warmups. Ratios are baseline / single Wasm rects. Metadata is measured host copy bytes across the probe; failed attempts may differ.",
    halts, modules, evidence, rectEvidence, metadata, rows, atlasRows }));
} else {
function sliceComparison(kind, size, baseline, candidate) {
  const b = evidence[baseline].sidecar[kind][size], c = evidence[candidate].sidecar[kind][size];
  assert.equal(b.requests, c.requests, size + " unmatched request coverage");
  const bs = BigInt(b.hits) + BigInt(b.misses), cs = BigInt(c.hits) + BigInt(c.misses);
  if (kind === "overlap") {
    assert(cs < bs, size + " " + baseline + "/" + candidate + " did not reduce slice lookups per request");
    if (size === "60x60") assert(BigInt(c.hits) < BigInt(b.hits), size + " slice hits did not decrease");
    if (size === "252x252")
      assert(cs < 2n * 252n * BigInt(c.requests), size + " " + candidate + " replayed per-row slices");
  }
  const perRequest = (v) => ({
    hits: Number(v.hits) / v.requests, misses: Number(v.misses) / v.requests,
    slices: Number(BigInt(v.hits) + BigInt(v.misses)) / v.requests,
    writePermissionProbes: Number(v.writePermissionProbes) / v.requests,
    rawReadCalls: Number(v.rawReadCalls) / v.requests,
  });
  return { baseline: perRequest(b), candidate: perRequest(c),
    fewerSlicesPerRequest: Number(bs - cs) / b.requests };
}
const overlapRows = rows.filter(r => r.key.startsWith("vtable_copy_rect_32_overlap/")).map(r => {
  // The PE labels the DIB size; the paired scrolls actually copy (W-4)x(H-4).
  const small = r.key.endsWith("/64x64"), size = small ? "60x60" : "252x252";
  return { ...r, actualRect: size, role: small ? "small overlap target" : "large overlap target",
    sliceLookupsPerRequest: {
      AB: sliceComparison("overlap", size, "kpf1_a", "copyruns_a"),
      BA: sliceComparison("overlap", size, "kpf1_b", "copyruns_b"),
    },
    slowdowns: [r.baselineOverCopyRunsAB < 1 ? "AB" : null,
      r.baselineOverCopyRunsBA < 1 ? "BA" : null].filter(Boolean) };
});
assert.equal(overlapRows.length, 2);
const disjointRows = rows.filter(r => r.key.startsWith("vtable_copy_rect_32_disjoint/")).map(r => {
  const size = r.key.endsWith("/64x64") ? "64x64" : "256x256";
  return { ...r, actualRect: size, role: "unoptimized disjoint control",
    sliceLookupsPerRequest: {
      AB: sliceComparison("disjoint", size, "kpf1_a", "copyruns_a"),
      BA: sliceComparison("disjoint", size, "kpf1_b", "copyruns_b"),
    } };
});
assert.equal(disjointRows.length, 2);
console.error("WINE_COPY_RUNS_OVERLAP", JSON.stringify(overlapRows));
console.log(JSON.stringify({
  scope: "Wine PE KPF1 route; QPC milliseconds, four batches of 16 after four paired scroll warmups. Ratios are baseline / candidate. Sidecars count combined Wasm preflight and pixel slice lookups per request, separately from QPC; they do not measure elapsed time or physical TLB misses.",
  halts, modules, evidence, rows, atlasRows, overlapRows, disjointRows,
}));
}

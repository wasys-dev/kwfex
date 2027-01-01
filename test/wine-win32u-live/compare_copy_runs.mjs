// SPDX-License-Identifier: MIT
// Compare the same Wine/KPF1 route with two C1 modules in AB and BA order.
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

assert.equal(process.argv.length, 3, "usage: node compare_copy_runs.mjs OUT_DIR");
const file = name => join(process.argv[2], name);
const text = name => readFileSync(file(name), "utf8");
const arms = ["kpf1_a", "copyruns_a", "copyruns_b", "kpf1_b"];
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
    Math.abs(2 * (s[1] + s[2]) - r.qpc_ms) <= 0.00031, label + " QPC");
}

function samples(arm) {
  const out = text(arm + "-stdout.txt"), rows = new Map(), atlas = new Map();
  assert.match(out, /^Z2_VTABLE_M1_PROBE_PASS cases=14 iters=64\r?$/m);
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

const halts = {}, evidence = {}, results = {}, modules = {};
for (const arm of ["v_stock", ...arms]) {
  halts[arm] = halt(arm);
  results[arm] = samples(arm);
  if (arm === "v_stock") {
    const stockLogs = ["v_stock-stdout.txt", "v_stock-stderr.txt", "v_stock.log"].filter(n => existsSync(file(n)));
    for (const name of stockLogs) assert.doesNotMatch(text(name), /WINE_COPY_RUNS_MODULE /, "stock module marker");
    continue;
  }
  const log = text(arm + ".log"), stderr = text(arm + "-stderr.txt");
  assert.doesNotMatch(log, /KDF1_LIVE_(COMMIT|PF|ERROR)|KDF1 dispatch failed|KPF1 timing dispatch failed/);
  assert.doesNotMatch(stderr, /Z2_DRIVER_DIRECT_COUNTERS|KDF1_(SOURCE_OFFSET|BLEND_OFFSET|GEOMETRY)_COUNT=/);
  const lines = log.split(/\r?\n/).filter(l => l.startsWith("WINE_COPY_RUNS_MODULE"));
  assert.equal(lines.length, 1, arm + " module marker count");
  const m = /^WINE_COPY_RUNS_MODULE (\{.*\})$/.exec(lines[0]);
  assert(m, arm + " malformed module marker");
  const mod = JSON.parse(m[1]);
  assert.equal(mod.arm, arm, arm + " module arm");
  assert.equal(mod.profile, arm.startsWith("kpf1_") ? "baseline" : "up-copy-runs", arm + " module profile");
  assert.match(mod.sha256, /^[0-9a-f]{64}$/, arm + " module SHA");
  modules[arm] = mod;

  const stats = JSON.parse(text(arm + "-stats.json"));
  assert.equal(stats.label, arm + "_probe");
  const kpf = JSON.parse(text(arm + "-stats.json.kpf1.json"));
  assert.equal(kpf.label, stats.label);
  assert.equal(kpf.moduleSha256, mod.sha256, arm + " loaded module differs from pinned bytes");
  assert.equal(kpf.slotCommits.copy_rect_overlap >= 272, true, arm + " overlap coverage");
  assert.deepEqual([kpf.liveWineModeDAccepted, kpf.x86FallbackCalls,
    kpf.preAcceptUnsupportedCalls, kpf.postAcceptFaultCalls], [true, 0, 0, 0],
    arm + " KPF1 acceptance or fallback");
  assert.equal(stats.commits, 0, arm + " unexpected KDF1 commits");
  assert(Number.isSafeInteger(stats.primitiveCalls) && stats.primitiveCalls >= 1230, arm + " KPF1 coverage");
  assert.deepEqual([stats.stagedSingle, stats.stagedPair, stats.linkedCalls, stats.reusedCalls, stats.capturedCalls],
    [0, 0, 0, 0, 0], arm + " unexpected alternate route");
  evidence[arm] = { primitiveCalls: stats.primitiveCalls, kdf1Commits: stats.commits,
    accepted: guestCounters(arm, stderr), overlap: kpf.copyExecution.overlap };
}
assert.equal(modules.kpf1_a.sha256, modules.kpf1_b.sha256, "baseline changed between runs");
assert.equal(modules.copyruns_a.sha256, modules.copyruns_b.sha256, "candidate changed between runs");
assert.notEqual(modules.kpf1_a.sha256, modules.copyruns_a.sha256, "C1 module did not switch");

function compare(get) {
  const stock = get(results.v_stock);
  const ms = {}, samplesMs = {};
  for (const arm of arms) {
    const r = get(results[arm]);
    assert.equal(r.dst_sha256, stock.dst_sha256, arm + " pixel hash");
    ms[arm] = r.qpc_ms;
    samplesMs[arm] = r.samples;
  }
  return { sha256: stock.dst_sha256, stockMs: stock.qpc_ms, stockSamplesMs: stock.samples, ms, samplesMs,
    baselineOverCopyRunsAB: ms.kpf1_a / ms.copyruns_a,
    baselineOverCopyRunsBA: ms.kpf1_b / ms.copyruns_b,
    stockOverCopyRunsAB: stock.qpc_ms / ms.copyruns_a,
    stockOverCopyRunsBA: stock.qpc_ms / ms.copyruns_b };
}

const rows = keys.map(key => ({ key, ...compare(r => r.rows.get(key)) }));
const atlasRows = atlasOps.map(op => ({ op, ...compare(r => r.atlas.get(op)) }));
const overlapRows = rows.filter(r => r.key.startsWith("vtable_copy_rect_32_overlap/"));
assert.equal(overlapRows.length, 2);
console.error("WINE_COPY_RUNS_OVERLAP", JSON.stringify(overlapRows));
console.log(JSON.stringify({
  scope: "Wine PE KPF1 route; QPC milliseconds, four batches of 16 after four warmups. Ratios are baseline / candidate.",
  halts, modules, evidence, rows, atlasRows, overlapRows,
}));

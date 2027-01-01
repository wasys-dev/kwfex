// SPDX-License-Identifier: MIT
// Usage: node report_row_repeats.mjs OUT_DIR N
// Each repeat starts a new Wine command in the same VM; it is not a warmed process.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const operations = [
  "vtable_solid_rects_32", "vtable_copy_rect_32_disjoint", "vtable_copy_rect_32_overlap",
  "vtable_blend_rects_8888_sca220", "vtable_blend_rects_8888_af255",
  "vtable_blend_rects_8888_af200", "vtable_blend_rects_8888_clipped_2rect",
];
const keys = operations.flatMap((op) => [64, 256].map((size) => op + "/" + size + "x" + size));
const slots = { solid_rects: 136, copy_rect_disjoint: 136, copy_rect_overlap: 272, blend_rects: 680 };
const median = (values) => {
  const a = [...values].sort((x, y) => x - y), m = Math.floor(a.length / 2);
  return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2;
};

function report(dir, n) {
  const read = (name) => readFileSync(join(dir, name), "utf8");
  const json = (name) => JSON.parse(read(name));
  const stem = (arm, round) => round === 1 ? arm : arm + "-repeat-" + round;
  const halt = (arm) => {
    const e = json(arm + "-exit.json");
    assert.ok(e.code === 0 && e.kind === "halt" && e.reason === "halt", arm + " did not halt");
    return e;
  };
  const results = (name) => {
    const out = read(name + "-stdout.txt");
    assert.ok(out.includes("Z2_VTABLE_M1_PROBE_PASS cases=14 iters=64"), name + " missing PASS");
    const records = [...out.matchAll(/^Z2_VTABLE_M1_RESULT (\{.*\})$/gm)].map((m) => JSON.parse(m[1]));
    const map = new Map();
    for (const r of records) {
      const key = r.op + "/" + r.w + "x" + r.h;
      assert.ok(keys.includes(key) && !map.has(key) && /^[0-9a-f]{64}$/.test(r.dst_sha256 ?? ""), name + " invalid " + key);
      assert.ok(r.warmup === 4 && r.rounds === 4 && r.round_iters === 16 && r.iters === 64 && r.ok_count === 64);
      assert.ok(Array.isArray(r.samples) && r.samples.length === 4 && r.samples.every((x) => Number.isFinite(x) && x > 0));
      assert.ok(Number.isFinite(r.qpc_ms) && r.qpc_ms > 0 && Number.isFinite(r.qpc_batch_median_ms) &&
        r.qpc_batch_median_ms > 0 && Number.isFinite(r.qpc_batch_iqr_ms) && r.qpc_batch_iqr_ms >= 0);
      const sorted = [...r.samples].sort((a, b) => a - b);
      const med = median(sorted), iqr = (sorted[2] + sorted[3] - sorted[0] - sorted[1]) / 2;
      // The PE prints each value independently to four decimal places.
      assert.ok(Math.abs(med - r.qpc_batch_median_ms) <= 0.00011 &&
        Math.abs(4 * med - r.qpc_ms) <= 0.00031 && Math.abs(iqr - r.qpc_batch_iqr_ms) <= 0.00016,
        name + " inconsistent samples " + key);
      map.set(key, r);
    }
    assert.equal(map.size, keys.length, name + " incomplete results");
    return map;
  };
  const accepted = (name) => {
    const lines = read(name + "-stderr.txt").match(/Z2_VTABLE_M1_GUEST_COUNTERS .*/g) ?? [];
    const counts = lines.map((line) => line.match(/^Z2_VTABLE_M1_GUEST_COUNTERS accepted=(\d+) stock_x86=0 pre_accept_fb=0 post_accept_err=0\r?$/));
    assert.ok(counts.length && counts.every(Boolean), name + " fallback or malformed counter");
    const count = Math.max(...counts.map((m) => Number(m[1])));
    assert.ok(count >= 1088, name + " accepted count too low");
    return count;
  };
  const stats = (name) => {
    const s = json(name + "-stats.json");
    assert.ok(s.liveWineModeDAccepted === true && s.pageSliceStatsStatus === "observed" &&
      s.x86FallbackCalls === 0 && s.preAcceptUnsupportedCalls === 0 && s.postAcceptFaultCalls === 0,
      name + " fallback or unobserved stats");
    assert.ok(/^[0-9a-f]{64}$/.test(s.moduleSha256 ?? "") && s.implementationClass === "llvm_auto_simd_upstream_primitives_c");
    assert.deepEqual(s.slotCommits, slots, name + " slot commits");
    assert.ok(s.copyAccounting?.pixelStagingBytes === 0 && s.copyAccounting.metadataCopyBytes > 0);
    assert.deepEqual(s.copyRectSizes, { "64x64": 68, "256x256": 68 });
    return s;
  };
  const checkCow = (arm, sha) => {
    const c = json(arm + "-cow-stats.json"), log = read(arm + "-cow-probe.log");
    assert.match(log, /^code=0\r?\nZ2_LIVE_VTABLE_M1_COW_FORK_PASS=1 multi_rect_single_blend=1 parent_intact=1\r?$/m);
    assert.ok(c.moduleSha256 === sha && c.pageFaultUnwinds >= 4 && c.sameRipRestarts >= 4 &&
      c.multiRectPreflightFaults === 1 && c.x86FallbackCalls === 0 &&
      c.preAcceptUnsupportedCalls === 0 && c.postAcceptFaultCalls === 0);
    const trace = c.faultTrace ?? [], f = trace.findIndex((e) => e.event === "multi_rect_preflight_fault");
    const fault = trace[f];
    const commit = trace.findIndex((e, i) => i > f && e.event === "same_rip_restart_commit" &&
      e.cpuPtr === fault?.cpuPtr && e.reqVa === fault?.reqVa && e.op === fault?.op && e.numRects === fault?.numRects);
    assert.ok(f >= 0 && fault?.faultRect === 1 && fault.numRects === 2 && commit > f, arm + " COW restart");
    return { pageFaultUnwinds: c.pageFaultUnwinds, sameRipRestarts: c.sameRipRestarts, faultIdx: f, commitIdx: commit };
  };
  const stockHalt = halt("v_stock"), stock = results("v_stock");
  const arms = {};
  for (const [label, arm] of [["up", "v_m1_upstream_c1_up"], ["rows", "v_m1_upstream_c1_rows"]]) {
    const exit = halt(arm), rounds = [], counters = [];
    let sha;
    for (let round = 1; round <= n; ++round) {
      const name = stem(arm, round), result = results(name), s = stats(name), count = accepted(name);
      if (round === 1) sha = s.moduleSha256;
      else assert.equal(s.moduleSha256, sha, name + " module changed");
      for (const key of keys) assert.equal(result.get(key).dst_sha256, stock.get(key).dst_sha256, name + " pixels " + key);
      rounds.push(result);
      counters.push({ round, accepted: count, slotCommits: s.slotCommits, x86FallbackCalls: s.x86FallbackCalls });
    }
    arms[label] = { moduleSha256: sha, exit, rounds, counters, cow: checkCow(arm, sha) };
  }
  assert.notEqual(arms.up.moduleSha256, arms.rows.moduleSha256, "UP and rows must use distinct modules");
  const summarize = (arm, key) => {
    const rounds = arm.rounds.map((m, i) => {
      const r = m.get(key);
      return { round: i + 1, qpcMs: r.qpc_ms, batchMedianMs: r.qpc_batch_median_ms,
        batchIqrMs: r.qpc_batch_iqr_ms, samplesMs: r.samples };
    });
    const samples = rounds.slice(1).flatMap((r) => r.samplesMs);
    const postFirstBatchMedianMs = samples.length ? median(samples) : null;
    return { first: rounds[0], subsequent: rounds.slice(1), postFirstSampleCount: samples.length,
      postFirstBatchMedianMs, postFirstQpcMs: samples.length ? 4 * postFirstBatchMedianMs : null };
  };
  const rows = keys.map((key) => {
    const [op, size] = key.split("/"), up = summarize(arms.up, key), optimized = summarize(arms.rows, key);
    const perRound = [up.first, ...up.subsequent].map((u, i) => {
      const r = i === 0 ? optimized.first : optimized.subsequent[i - 1];
      return { round: u.round, upMs: u.qpcMs, rowsMs: r.qpcMs, speedup: u.qpcMs / r.qpcMs,
        slowerArm: r.qpcMs > u.qpcMs ? "rows" : u.qpcMs > r.qpcMs ? "up" : null };
    });
    const u = up.postFirstQpcMs, r = optimized.postFirstQpcMs;
    return { op, size, sha256: stock.get(key).dst_sha256, up, rows: optimized, perRound,
      postFirst: u === null ? null : { upMs: u, rowsMs: r, speedup: u / r,
        slowerArm: r > u ? "rows" : u > r ? "up" : null } };
  });
  return { status: "verified", repeatPe: n, vmHalts: { stock: stockHalt, up: arms.up.exit, rows: arms.rows.exit },
    scope: "One VM per arm; each round executes a new Wine command and stops wineserver. First and subsequent invocations share VM caches, not a process. Post-first medians pool the four timed batches per subsequent invocation after each process's four warmups. Speedup is UP / rows.",
    arms: { up: { moduleSha256: arms.up.moduleSha256, counters: arms.up.counters, cow: arms.up.cow },
      rows: { moduleSha256: arms.rows.moduleSha256, counters: arms.rows.counters, cow: arms.rows.cow } },
    rows, slowdowns: rows.flatMap((r) => [
      ...r.perRound.filter((p) => p.slowerArm).map((p) => ({ op: r.op, size: r.size, ...p })),
      ...(r.postFirst?.slowerArm ? [{ op: r.op, size: r.size, round: "post-first", ...r.postFirst }] : []),
    ]) };
}

try {
  assert.equal(process.argv.length, 4, "usage: node report_row_repeats.mjs OUT_DIR N");
  assert.match(process.argv[3], /^[1-9]\d*$/);
  const n = Number(process.argv[3]);
  assert.ok(Number.isSafeInteger(n));
  console.log(JSON.stringify(report(process.argv[2], n)));
} catch (error) {
  console.log(JSON.stringify({ status: "failed", error: error.message }));
  process.exitCode = 1;
}

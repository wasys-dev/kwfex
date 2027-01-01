// SPDX-License-Identifier: MIT
// Compare the GE-Proton overlap scroll workload in both execution orders.
import assert from "node:assert/strict";

export function geCopyRuns(rows, readArm, baseSha, candidateSha) {
  for (const sha of [baseSha, candidateSha]) assert.match(sha, /^[0-9a-f]{64}$/, "invalid module SHA");
  assert.notEqual(baseSha, candidateSha, "copy-runs module did not change");

  const arms = ["ge_v_base_a", "ge_v_runs_a", "ge_v_runs_b", "ge_v_base_b"];
  const evidence = {};
  for (const id of arms) {
    // readArm checks the PE results, COW/restart trace, guest counters and layout.
    const arm = readArm(id, id);
    const expected = id.includes("_base_") ? baseSha : candidateSha;
    for (const stats of [arm.startup, arm.pe, arm.cow]) {
      assert.equal(stats.moduleSha256, expected, id + " loaded module");
      assert.equal(stats.implementationClass, "llvm_auto_simd_upstream_primitives_c", id + " implementation");
      assert.equal(stats.x86FallbackCalls, 0, id + " x86 fallback");
      assert.equal(stats.preAcceptUnsupportedCalls, 0, id + " pre-accept fallback");
      assert.equal(stats.postAcceptFaultCalls, 0, id + " post-accept error");
    }
    assert(arm.cow.hostOverhead?.writeProbeCalls > 0, id + " COW write probes");
    evidence[id] = arm;
  }

  const scrollRows = rows.filter(row => row.op === "vtable_copy_rect_32_overlap");
  assert.equal(scrollRows.length, 2, "expected two overlap sizes");
  assert.deepEqual([...new Set(scrollRows.map(row => row.size))].sort(), ["256x256", "64x64"],
    "duplicate or unknown overlap size");

  function slices(id, size) {
    const c = evidence[id].pe.copyExecution?.overlap?.bySize?.[size];
    assert(c && Number.isSafeInteger(c.requests) && c.requests >= 136 && c.commits === 136 &&
      c.dispatchCalls === c.requests && c.dispatchesWithoutStats === 0 && c.hostPreflightCalls === 0,
    id + " incomplete overlap counters " + size);
    const count = (value, field) => {
      assert(typeof value === "string" && /^(0|[1-9]\d*)$/.test(value), id + " invalid " + field);
      const n = Number(value);
      assert(Number.isSafeInteger(n), id + " unsafe " + field);
      return n;
    };
    const hits = count(c.pageSliceHits, "slice hits"), misses = count(c.pageSliceMisses, "slice misses");
    assert(hits > 0 && Number.isSafeInteger(hits + misses), id + " missing slice observations");
    return { requests: c.requests, hits, misses, hitsPerRequest: hits / c.requests,
      missesPerRequest: misses / c.requests, slicesPerRequest: (hits + misses) / c.requests };
  }

  const comparisons = scrollRows.map(row => {
    const size = row.size === "64x64" ? "60x60" : "252x252";
    const ms = { stock: row.stock_ms, baseA: row.base_a_ms, runsA: row.runs_a_ms,
      runsB: row.runs_b_ms, baseB: row.base_b_ms };
    for (const value of Object.values(ms)) assert(Number.isFinite(value) && value > 0, row.size + " invalid QPC");
    const perArm = Object.fromEntries(arms.map(id => [id, slices(id, size)]));
    const requests = perArm[arms[0]].requests;
    for (const id of arms) assert.equal(perArm[id].requests, requests, size + " unmatched request coverage");
    let pathEvidence;
    if (size === "252x252") {
      // A full row-by-row replay probes both planes for each of 252 rows.
      // Check the combined observed count over all requests, not QPC time.
      const fullRowReplaySlicesPerRequest = 2 * 252;
      for (const id of ["ge_v_runs_a", "ge_v_runs_b"])
        assert.ok(perArm[id].hits + perArm[id].misses < fullRowReplaySlicesPerRequest * requests,
          id + " overlap slice count is consistent with full row replay");
      pathEvidence = { fullRowReplaySlicesPerRequest,
        candidateSlicesPerRequest: { ge_v_runs_a: perArm.ge_v_runs_a.slicesPerRequest,
          ge_v_runs_b: perArm.ge_v_runs_b.slicesPerRequest },
        basis: "Full replay needs at least one source and one destination slice per row; " +
          "the aggregate bound excludes full replay of the measured request set, not every individual replay." };
    }
    return { op: row.op, dibSize: row.size, actualRect: size, qpcMs: ms,
      baseOverRunsAB: ms.baseA / ms.runsA, baseOverRunsBA: ms.baseB / ms.runsB,
      stockOverBaseAB: ms.stock / ms.baseA, stockOverBaseBA: ms.stock / ms.baseB,
      stockOverRunsAB: ms.stock / ms.runsA, stockOverRunsBA: ms.stock / ms.runsB,
      sliceLookupsPerRequest: perArm, ...(pathEvidence ? { pathEvidence } : {}) };
  });

  return { scope: "GE-Proton Wine KPF1 overlap scrolls; QPC ratios are baseline / copy-runs. " +
    "Slice counters combine preflight and pixel dispatch across all requests, including warmups; " +
    "they do not measure elapsed time or physical TLB misses.", baseSha, candidateSha,
    order: arms, comparisons };
}

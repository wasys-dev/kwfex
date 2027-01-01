// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const glyphs = 32, sizes = [13, 27, 43], modes = 4, warmups = 1, rounds = 5, iters = 16;
const comparisons = sizes.length * modes * glyphs;
const queries = sizes.length * modes * (glyphs + 1) + (warmups + rounds) * iters * (glyphs + 1);
const values = 2 * comparisons + (warmups + rounds) * iters * glyphs * 2;
const fastErrors = sizes.length * 2;
const median = a => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];
const timings = {};
const hosts = {};
let reference;

for (const arm of ['stock', 'thunk', 'window']) {
  const log = readFileSync('results/bench-ft-advances-' + arm + '.log', 'utf8');
  assert.deepEqual([...log.matchAll(/kernel exited: halt \(code ([^)]+)\)/g)].map(m => m[1]), ['0'], arm + ' halt');
  assert.doesNotMatch(log, /KWFEX_FT_ADVANCES_ERROR|KWFEX_M2_FREETYPE_FAIL|KWFEX_M2_FREETYPE_UNLOAD_ERROR/);
  const one = pattern => {
    const matches = [...log.matchAll(pattern)];
    assert.equal(matches.length, 1, arm + ': ' + pattern);
    return JSON.parse(matches[0][1]);
  };
  const result = one(/^KWFEX_FT_ADVANCES (\{.*\})\r?$/gm);
  assert.deepEqual([result.glyphs, result.sizes, result.modes, result.comparisons, result.fastErrors,
    result.warmups, result.rounds, result.iters],
    [glyphs, sizes, modes, comparisons, fastErrors, warmups, rounds, iters], arm + ' workload');
  for (const key of ['hash', 'workloadHash']) assert.match(result[key], /^[a-f0-9]{16}$/, arm + ' ' + key);
  for (const key of ['singleNs', 'batchNs'])
    assert(Array.isArray(result[key]) && result[key].length === rounds &&
      result[key].every(n => Number.isSafeInteger(n) && n > 0), arm + ' ' + key);
  const { singleNs, batchNs, ...correctness } = result;
  timings[arm] = { singleNs, batchNs, medianSingleNs: median(singleNs), medianBatchNs: median(batchNs),
    singleOverBatch: median(singleNs) / median(batchNs) };
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = correctness;
    continue;
  }
  assert.deepEqual(correctness, reference, 'stock/thunk advance parity');
  assert.deepEqual([...log.matchAll(/KWFEX_M2_BENCH_OPEN_FACES=(\d+)\b/g)].map(m => m[1]), ['0'], 'open faces after close');
  const host = one(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([host.libraryCreates, host.libraryReleases, host.unloadedViews, host.sizeUpdates,
    host.libraryErrors, host.residentInstanceCreates], [1, 1, 1, sizes.length, 0, 1], 'lifecycle');
  assert(host.residentInstanceReuses > 0, 'resident instance reuse');
  if (arm === 'thunk') {
    assert.deepEqual([host.advanceQueries, host.advanceValues, host.advanceErrors],
      [queries, values, fastErrors], 'uncached coverage');
  } else {
    // The pinned face starts at glyph 36. Each 32-glyph scan spans two
    // pages; flags change at each scan and the size transitions flush both.
    const batches = sizes.length * modes + (warmups + rounds) * iters;
    const fills = (sizes.length * modes + 1) * 2;
    assert.deepEqual([host.advanceQueries, host.advanceValues, host.advanceErrors],
      [batches + fills, batches * glyphs + fills * 64, fastErrors], 'window coverage');
  }
  hosts[arm] = { advanceQueries: host.advanceQueries, advanceValues: host.advanceValues,
    advanceErrors: host.advanceErrors, libraryReleases: host.libraryReleases,
    resumedFaults: host.resumedAttempts, openFaces: 0 };
  assert.equal(host.rejected, host.restartAttempts);
  assert.equal(host.restartAttempts, host.resumedAttempts);
  assert.equal(host.completed + host.rejected, host.dispatches);
}

console.log(JSON.stringify({
  scope: 'UP64 FreeType advances; CLOCK_MONOTONIC, 16 iterations of 32 glyphs per sample',
  halts: 3, correctness: reference, timings, hosts,
  stockOverWindowSingle: timings.stock.medianSingleNs / timings.window.medianSingleNs,
  thunkOverWindowSingle: timings.thunk.medianSingleNs / timings.window.medianSingleNs,
  stockOverWindowBatch: timings.stock.medianBatchNs / timings.window.medianBatchNs,
  stockOverThunkSingle: timings.stock.medianSingleNs / timings.thunk.medianSingleNs,
  stockOverThunkBatch: timings.stock.medianBatchNs / timings.thunk.medianBatchNs,
}));

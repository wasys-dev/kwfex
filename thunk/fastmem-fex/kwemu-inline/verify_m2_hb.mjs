// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// Keep the actual boot order: stock/thunk, then thunk/stock.
const arms = ['stock', 'thunk', 'thunk-ba', 'stock-ba'];
const phases = ['shapeNs', 'rasterNs', 'totalNs'];
const measurements = {}, directMeasurements = {}, host = {}, streams = {};
let reference, countReference;

for (const arm of arms) {
  const log = readFileSync('results/bench-ft-hb-' + arm + '.log', 'utf8');
  assert.deepEqual([...log.matchAll(/kernel exited: halt \(code ([^)]+)\)/g)].map(m => m[1]),
    ['0'], arm + ' did not shut down cleanly');
  assert.doesNotMatch(log, /KWFEX_FT_HB_ERROR|KWFEX_M2_FREETYPE_FAIL/);
  const read = pattern => {
    const rows = [...log.matchAll(pattern)];
    assert.equal(rows.length, 1, arm + ': ' + pattern);
    return JSON.parse(rows[0][1]);
  };
  const result = read(/KWFEX_FT_HB (\{.*\})/g);
  const timing = read(/KWFEX_FT_HB_TIMING (\{.*\})/g);
  const direct = read(/KWFEX_FT_HB_DIRECT (\{.*\})/g);
  assert.equal(result.cases, 2);
  assert.equal(direct.cases, result.cases, arm + ' direct cases');
  assert.equal(result.glyphCounts.length, 2);
  const [latin, arabic] = result.glyphCounts;
  assert.equal(latin, 4);
  assert(Number.isInteger(arabic) && arabic >= 8 && arabic < 12);
  for (const hashes of [result.shapeHashes, result.pixelHashes]) {
    assert.equal(hashes.length, 2);
    for (const hash of hashes) assert.match(hash, /^[0-9a-f]{16}$/);
    assert.notEqual(hashes[0], hashes[1]);
  }
  assert.equal(result.ink.length, 2);
  assert(result.ink.every(n => Number.isInteger(n) && n > 0));
  assert.equal(result.tableCalls, result.tablesLoaded + result.missingTables);
  assert(result.tablesLoaded >= 3 && result.tableBytes > 4096);
  assert.deepEqual([timing.warmups, timing.rounds], [1, 5], arm + ' workload');
  for (const phase of phases) {
    assert(Array.isArray(timing[phase]) && timing[phase].length === 5 &&
      timing[phase].every(n => Number.isSafeInteger(n) && n > 0), arm + ' ' + phase);
  }
  for (const key of ['allGlyphs', 'tablesLoaded', 'tableBytes'])
    assert(Number.isSafeInteger(timing[key]) && timing[key] > 0, arm + ' ' + key);
  assert.equal(timing.allGlyphs, (latin + arabic) * 7, arm + ' all seven rounds');
  assert(timing.tablesLoaded >= result.tablesLoaded && timing.tableBytes >= result.tableBytes);
  assert.deepEqual([direct.warmups, direct.rounds, direct.allGlyphs],
    [timing.warmups, timing.rounds, timing.allGlyphs], arm + ' direct workload');
  for (const key of ['glyphCounts', 'shapeHashes', 'pixelHashes', 'ink'])
    assert.deepEqual(direct[key], result[key], arm + ' direct ' + key);
  for (const phase of phases) {
    assert(Array.isArray(direct[phase]) && direct[phase].length === 5 &&
      direct[phase].every(n => Number.isSafeInteger(n) && n > 0), arm + ' direct ' + phase);
  }
  assert(Number.isSafeInteger(direct.streamBytes) && direct.streamBytes > 0, arm + ' direct stream bytes');
  assert.equal(typeof direct.memoryStream, 'boolean', arm + ' direct stream type');
  if (!arm.startsWith('stock')) assert.equal(direct.memoryStream, true, arm + ' thunk memory stream');
  streams[arm] = { bytes: direct.streamBytes, memoryStream: direct.memoryStream };
  const counts = [timing.allGlyphs, timing.tablesLoaded, timing.tableBytes];
  if (reference === undefined) {
    reference = result;
    countReference = counts;
  } else {
    assert.deepEqual(result, reference, arm + ' first rendering');
    assert.deepEqual(counts, countReference, arm + ' workload counts');
  }
  measurements[arm] = timing;
  directMeasurements[arm] = direct;

  if (arm.startsWith('stock')) {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    continue;
  }
  assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  const h = read(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates,
    h.residentInstanceCreates], [1, 1, 1, 1, 1]);
  // Only the original callbacks fetch SFNT tables across the thunk boundary.
  assert.equal(h.indexedLoads, timing.allGlyphs + direct.allGlyphs);
  assert.deepEqual([h.sfntQueries, h.sfntReads, h.sfntBytes], [0, timing.tablesLoaded, timing.tableBytes]);
  assert(h.sfntInfoCalls > 1);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  host[arm] = { indexedLoads: h.indexedLoads, sfntInfoCalls: h.sfntInfoCalls, sfntReads: h.sfntReads,
    sfntBytes: h.sfntBytes, resumedFaults: h.resumedAttempts };
}

function summarize(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  return { samples, median: sorted[2] };
}
assert.equal(streams.stock.memoryStream, streams['stock-ba'].memoryStream, 'stock stream type changed');
const streamByteDifferences = { AB: streams.thunk.bytes - streams.stock.bytes,
  BA: streams['thunk-ba'].bytes - streams['stock-ba'].bytes };
assert.deepEqual(streamByteDifferences, { AB: 0, BA: 0 }, 'direct stream byte counts differ from stock');
const streamByteBetweenRuns = { stockBAminusAB: streams['stock-ba'].bytes - streams.stock.bytes,
  thunkBAminusAB: streams['thunk-ba'].bytes - streams.thunk.bytes };
function summarizeRoutes(data) {
  return Object.fromEntries(phases.map(phase => {
    const values = Object.fromEntries(arms.map(arm => [arm, summarize(data[arm][phase])]));
    return [phase, { arms: values, stockOverThunkAB: values.stock.median / values.thunk.median,
      stockOverThunkBA: values['stock-ba'].median / values['thunk-ba'].median }];
  }));
}
const timings = summarizeRoutes(measurements), directTimings = summarizeRoutes(directMeasurements);
console.log(JSON.stringify({ scope: 'UP64 HarfBuzz table callbacks then same-face FT_Stream; times in ns, ratios stock/thunk',
  directScope: 'second route in the same process after callbacks; not a cold start',
  streams, streamByteDifferences, streamByteBetweenRuns,
  halts: 4, result: reference, counts: { allGlyphs: countReference[0], tablesLoaded: countReference[1],
    tableBytes: countReference[2] }, host, timings, directTimings }));

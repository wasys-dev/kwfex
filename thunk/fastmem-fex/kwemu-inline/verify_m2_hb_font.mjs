// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// Preserve both real boot orders when comparing the five providers.
const arms = ['stock', 'thunk', 'window', 'combined', 'sparse', 'sparse-ba', 'combined-ba', 'window-ba', 'thunk-ba', 'stock-ba'];
const measurements = {}, calls = {};
let reference, provider;
for (const arm of arms) {
  const kind = arm.replace(/-ba$/, '');
  const log = readFileSync('results/bench-ft-hb-font-' + arm + '.log', 'utf8');
  const one = re => {
    const matches = [...log.matchAll(re)];
    assert.equal(matches.length, 1, arm + ' ' + re);
    return matches[0];
  };
  assert.equal(one(/kernel exited: halt \(code ([^)]+)\)/g)[1], '0');
  assert.doesNotMatch(log, /KWFEX_FT_HB_FONT_ERROR|KWFEX_M2_FREETYPE_(FAIL|UNLOAD_ERROR)/);
  const r = JSON.parse(one(/^KWFEX_FT_HB_FONT (\{.*\})\r?$/gm)[1]);
  assert.deepEqual([r.cases, r.rounds, r.loadFlags, r.scale, r.glyphCounts],
    [2, 2, 10, [2048, 2048], [4, 11]]);
  assert.deepEqual([r.nameRoundTrips, r.variationMissing, r.advanceChecks], [1, true, 4]);
  assert.deepEqual([r.shapePairs, r.shapeWarmups], [8, 1], arm + ': shape workload');
  for (const key of ['shapeNs', 'reusedFontNs']) {
    assert(Array.isArray(r[key]) && r[key].length === 5 &&
      r[key].every(n => Number.isSafeInteger(n) && n > 0), arm + ': ' + key + ' samples');
  }
  assert(Number.isInteger(r.nameGlyph) && r.nameGlyph > 0);
  assert.equal(r.advances26_6.length, 4);
  assert(r.advances26_6.every(v => Number.isSafeInteger(v) && v > 0));
  assert.equal(r.ink.length, 2);
  assert(r.ink.every(n => Number.isInteger(n) && n > 0));
  for (const hashes of [r.shapeHashes, r.pixelHashes]) {
    assert.equal(hashes.length, 2);
    assert.notEqual(hashes[0], hashes[1]);
    for (const hash of hashes) assert.match(hash, /^[0-9a-f]{16}$/);
  }
  assert.match(r.advanceHash, /^[0-9a-f]{16}$/);
  assert.match(r.drawHash, /^[0-9a-f]{16}$/, arm + ': draw hash');
  assert(Array.isArray(r.drawCounts) && r.drawCounts.length === 4 &&
    r.drawCounts.every(n => Number.isSafeInteger(n) && n > 0), arm + ': draw callbacks');
  assert.equal(r.drawCounts[0], r.drawCounts[3], arm + ': closed contours');
  // Samples vary by boot. All other output, including the A/g outline draw
  // callbacks and the shape and pixel hashes, must match stock exactly.
  const { shapeNs, reusedFontNs, ...identity } = r;
  reference ??= identity;
  assert.deepEqual(identity, reference, arm + ': hb-ft result parity');
  const median = values => [...values].sort((a, b) => a - b)[2];
  measurements[arm] = { shapeNs, reusedFontNs, shapeMedianNs: median(shapeNs),
    reusedFontMedianNs: median(reusedFontNs) };
  if (kind === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    continue;
  }
  assert.equal(one(/KWFEX_M2_BENCH_OPEN_FACES=(\d+)\b/g)[1], '0');
  const summary = one(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=([a-f0-9]{64}) (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  provider ??= summary[1];
  assert.equal(summary[1], provider, arm + ': provider');
  const h = JSON.parse(summary[2]);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.residentInstanceCreates,
    h.libraryErrors, h.shutdownFailures, h.advanceErrors], [1, 1, 1, 1, 0, 0, 0]);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.dispatches, h.completed + h.rejected);
  assert.equal(h.slotRenders, r.rounds * (r.glyphCounts[0] + r.glyphCounts[1]));
  // Two rounds of A/g outline draws load four extra glyphs without rendering.
  assert(h.outlineGlyphs >= h.slotRenders + 4, arm + ': additional outline loads');
  // The baseline must issue scalar advances beyond the four explicit probes.
  // The window returns multiple values; sparse caches exact scalar results.
  assert(Number.isSafeInteger(h.advanceQueries) && h.advanceQueries > 0);
  assert(Number.isSafeInteger(h.advanceValues));
  assert(Number.isSafeInteger(h.charIndexQueries) && h.charIndexQueries > 0,
    arm + ': character index queries');
  if (kind === 'thunk' || kind === 'sparse') {
    assert.equal(h.advanceValues, h.advanceQueries, arm + ': scalar advances');
    if (kind === 'thunk') assert(h.advanceQueries > r.advanceChecks, arm + ': scalar advance baseline');
  } else {
    assert(h.advanceValues > h.advanceQueries, arm + ': multi-value advances');
  }
  assert(h.glyphNameQueries > 0 && h.nameIndexQueries > 0 && h.charVariantQueries > 0);
  calls[arm] = { glyphNames: h.glyphNameQueries, nameIndices: h.nameIndexQueries,
    variants: h.charVariantQueries, charIndexQueries: h.charIndexQueries,
    advanceQueries: h.advanceQueries, advanceValues: h.advanceValues,
    rendered: h.slotRenders, outlineGlyphs: h.outlineGlyphs, resumedFaults: h.resumedAttempts };
}

const orders = {};
for (const [order, suffix] of [['stock-thunk-window-combined-sparse', ''],
  ['sparse-combined-window-thunk-stock', '-ba']]) {
  const windowQueries = calls['window' + suffix].charIndexQueries;
  const combinedQueries = calls['combined' + suffix].charIndexQueries;
  assert(combinedQueries < windowQueries, order + ': combined must reduce character index queries');
  const sparseCalls = calls['sparse' + suffix];
  const thunkCalls = calls['thunk' + suffix];
  assert.equal(sparseCalls.charIndexQueries, combinedQueries, order + ': same character index workload');
  assert(sparseCalls.advanceQueries < thunkCalls.advanceQueries, order + ': sparse must reduce advance queries');
  const phases = {};
  for (const phase of ['shapeMedianNs', 'reusedFontMedianNs']) {
    const stock = measurements['stock' + suffix][phase];
    const thunk = measurements['thunk' + suffix][phase];
    const window = measurements['window' + suffix][phase];
    const combined = measurements['combined' + suffix][phase];
    const sparse = measurements['sparse' + suffix][phase];
    phases[phase] = { medianNs: { stock, thunk, window, combined, sparse },
      ratios: { stockOverThunk: stock / thunk, stockOverWindow: stock / window,
        stockOverCombined: stock / combined, stockOverSparse: stock / sparse,
        thunkOverWindow: thunk / window, thunkOverCombined: thunk / combined,
        thunkOverSparse: thunk / sparse, windowOverCombined: window / combined,
        windowOverSparse: window / sparse, combinedOverSparse: combined / sparse } };
  }
  orders[order] = { phases, charIndexQueries: { window: windowQueries, combined: combinedQueries,
    sparse: sparseCalls.charIndexQueries, saved: windowQueries - combinedQueries },
    advanceQueries: { thunk: thunkCalls.advanceQueries, combined: calls['combined' + suffix].advanceQueries,
      sparse: sparseCalls.advanceQueries } };
}
console.log(JSON.stringify({ scope: 'UP64 HarfBuzz hb-ft shaping only, 8 pairs per sample; reused font reported separately; drawing and rasterization excluded',
  boots: arms.length, shapeWarmups: 1, result: reference, measurements, calls, orders }));

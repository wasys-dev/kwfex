// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// Preserve both real boot orders when comparing the three providers.
const arms = ['stock', 'thunk', 'window', 'window-ba', 'thunk-ba', 'stock-ba'];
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
  assert(Array.isArray(r.shapeNs) && r.shapeNs.length === 5 &&
    r.shapeNs.every(n => Number.isSafeInteger(n) && n > 0), arm + ': shape samples');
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
  const { shapeNs, ...identity } = r;
  reference ??= identity;
  assert.deepEqual(identity, reference, arm + ': hb-ft result parity');
  const medianNs = [...shapeNs].sort((a, b) => a - b)[2];
  measurements[arm] = { shapeNs, medianNs };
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
  // The baseline must issue scalar advances for hb-ft, beyond the four
  // explicit probes. The window must actually return multi-value requests.
  assert(Number.isSafeInteger(h.advanceQueries) && h.advanceQueries > 0);
  assert(Number.isSafeInteger(h.advanceValues));
  if (kind === 'thunk') {
    assert(h.advanceQueries > r.advanceChecks && h.advanceValues === h.advanceQueries,
      arm + ': scalar advance baseline');
  } else {
    assert(h.advanceValues > h.advanceQueries, arm + ': multi-value advances');
  }
  assert(h.glyphNameQueries > 0 && h.nameIndexQueries > 0 && h.charVariantQueries > 0);
  calls[arm] = { glyphNames: h.glyphNameQueries, nameIndices: h.nameIndexQueries,
    variants: h.charVariantQueries, advanceQueries: h.advanceQueries, advanceValues: h.advanceValues,
    rendered: h.slotRenders, outlineGlyphs: h.outlineGlyphs, resumedFaults: h.resumedAttempts };
}

const orders = {};
for (const [order, suffix] of [['stock-thunk-window', ''], ['window-thunk-stock', '-ba']]) {
  const stock = measurements['stock' + suffix].medianNs;
  const thunk = measurements['thunk' + suffix].medianNs;
  const window = measurements['window' + suffix].medianNs;
  orders[order] = { medianNs: { stock, thunk, window },
    ratios: { stockOverThunk: stock / thunk, stockOverWindow: stock / window,
      thunkOverWindow: thunk / window } };
}
console.log(JSON.stringify({ scope: 'UP64 HarfBuzz hb-ft shaping only, 8 pairs per sample; drawing and rasterization excluded',
  boots: arms.length, shapeWarmups: 1, result: reference, measurements, calls, orders }));

// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let reference, calls;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-hb-font-' + arm + '.log', 'utf8');
  const one = re => {
    const matches = [...log.matchAll(re)];
    assert.equal(matches.length, 1, arm + ' ' + re);
    return matches[0][1];
  };
  assert.equal(one(/kernel exited: halt \(code ([^)]+)\)/g), '0');
  assert.doesNotMatch(log, /KWFEX_FT_HB_FONT_ERROR|KWFEX_M2_FREETYPE_(FAIL|UNLOAD_ERROR)/);
  const r = JSON.parse(one(/^KWFEX_FT_HB_FONT (\{.*\})\r?$/gm));
  assert.deepEqual([r.cases, r.rounds, r.loadFlags, r.scale, r.glyphCounts],
    [2, 2, 10, [2048, 2048], [4, 11]]);
  assert.deepEqual([r.nameRoundTrips, r.variationMissing, r.advanceChecks], [1, true, 4]);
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
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = r;
    continue;
  }
  assert.deepEqual(r, reference, 'hb-ft shaping, advances and rasterization must match stock');
  assert.equal(one(/KWFEX_M2_BENCH_OPEN_FACES=(\d+)\b/g), '0');
  const h = JSON.parse(one(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g));
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.residentInstanceCreates,
    h.libraryErrors, h.shutdownFailures, h.advanceErrors], [1, 1, 1, 1, 0, 0, 0]);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.dispatches, h.completed + h.rejected);
  assert.equal(h.slotRenders, r.rounds * (r.glyphCounts[0] + r.glyphCounts[1]));
  assert(h.outlineGlyphs >= h.slotRenders);
  // Only four advances are explicit probes. The extra queries must come
  // from the hb-ft font functions, not an OpenType-only font.
  assert(h.advanceQueries > r.advanceChecks && h.advanceValues === h.advanceQueries);
  assert(h.glyphNameQueries > 0 && h.nameIndexQueries > 0 && h.charVariantQueries > 0);
  calls = { glyphNames: h.glyphNameQueries, nameIndices: h.nameIndexQueries, variants: h.charVariantQueries,
    advances: h.advanceQueries, rendered: h.slotRenders, resumedFaults: h.resumedAttempts };
}
console.log(JSON.stringify({ scope: 'UP64 HarfBuzz hb-ft font functions', halts: 2, result: reference, calls }));

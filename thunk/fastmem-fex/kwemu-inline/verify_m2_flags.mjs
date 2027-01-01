// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let reference;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-flags-' + arm + '.log', 'utf8');
  assert.equal([...log.matchAll(/kernel exited: halt \(code 0\)/g)].length, 1);
  assert.doesNotMatch(log, /KWFEX_FT_FLAGS_ERROR|KWFEX_M2_FREETYPE_FAIL/);
  const one = pattern => {
    const matches = [...log.matchAll(pattern)];
    assert.equal(matches.length, 1, arm + ': ' + pattern);
    return JSON.parse(matches[0][1]);
  };
  const flags = one(/KWFEX_FT_FLAGS (\{.*\})/g);
  assert.deepEqual([flags.glyphs, flags.sizes, flags.flags, flags.charLoads, flags.glyphLoads],
    [4, 3, 11, 132, 132]);
  assert.deepEqual([flags.wineGray8, flags.wineMono, flags.wineVertical, flags.wineRetries],
    [12, 12, 12, 36]);
  assert(Number.isInteger(flags.wineRetryChanges) && flags.wineRetryChanges > 0 && flags.wineRetryChanges <= 36);
  assert(flags.hintGeometryChanges > 0 || flags.hintMetricChanges > 0);
  assert.match(flags.geometryHash, /^[a-f0-9]{16}$/);
  assert.match(flags.metricsHash, /^[a-f0-9]{16}$/);
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = flags;
    continue;
  }
  assert.deepEqual(flags, reference);
  assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  const h = one(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates,
    h.residentInstanceCreates, h.outlineChars, h.outlineGlyphs, h.slotRenders, h.renderedChars, h.renderedGlyphs],
    [1, 1, 1, 3, 1, 132, 132, 0, 0, 0]);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  console.log(JSON.stringify({scope: 'UP64 FreeType glyph loading flags', halts: 2,
    flags, resumedFaults: h.resumedAttempts}));
}

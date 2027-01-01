// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let reference;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-outline-' + arm + '.log', 'utf8');
  assert.match(log, /kernel exited: halt \(code 0\)/);
  assert.doesNotMatch(log, /KWFEX_FT_OUTLINE_ERROR|KWFEX_M2_FREETYPE_FAIL/);
  const read = pattern => {
    const records = [...log.matchAll(pattern)];
    assert.equal(records.length, 1, arm + ': ' + pattern);
    return JSON.parse(records[0][1]);
  };
  const image = read(/KWFEX_FT_OUTLINE (\{.*\})/g);
  assert.equal(image.loads, 2);
  assert.equal(image.renders, 2);
  assert.match(image.hash, /^[0-9a-f]{16}$/);
  assert(image.points >= image.contours && image.contours > 0 && image.ink > 0);
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = image;
    continue;
  }
  assert.deepEqual(image, reference);
  assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  const h = read(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates], [1, 1, 1, 1]);
  assert.deepEqual([h.outlineChars, h.outlineGlyphs, h.slotRenders, h.charIndexQueries], [1, 1, 2, 1]);
  assert.deepEqual([h.renderedChars, h.renderedGlyphs, h.residentInstanceCreates], [0, 0, 1]);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  console.log(JSON.stringify({scope: 'UP64 FreeType outline and separate render', halts: 2,
    image, renders: h.slotRenders, resumedFaults: h.resumedAttempts}));
}

// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let stock;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-geometry-' + arm + '.log', 'utf8');
  assert.equal([...log.matchAll(/kernel exited: halt \(code 0\)/g)].length, 1);
  assert.doesNotMatch(log, /KWFEX_FT_GEOMETRY_ERROR|KWFEX_M2_FREETYPE_FAIL/);
  const one = pattern => {
    const matches = [...log.matchAll(pattern)];
    assert.equal(matches.length, 1, arm + ': ' + pattern);
    return JSON.parse(matches[0][1]);
  };
  const image = one(/KWFEX_FT_GEOMETRY (\{.*\})/g);
  assert.equal(image.glyphs, 2);
  for (const field of ['points', 'contours', 'ink', 'changed', 'bitmapBytes'])
    assert(Number.isSafeInteger(image[field]) && image[field] > 0, field);
  assert(image.changed < image.bitmapBytes);
  for (const field of ['coordinateHash', 'pixelHash', 'coverageHash'])
    assert.match(image[field], /^[a-f0-9]{16}$/);
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    stock = image;
    continue;
  }
  assert.deepEqual(image, stock);
  assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  const h = one(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates,
    h.residentInstanceCreates, h.outlineChars, h.slotRenders, h.outlineBitmaps],
    [1, 1, 1, 1, 1, 2, 2, 2]);
  assert.equal(h.outlineBitmapBytes, image.bitmapBytes);
  assert(h.outlineStagedReadBytes > image.bitmapBytes);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  console.log(JSON.stringify({scope: 'UP64 FreeType modified outline rasterization', halts: 2, image,
    resumedFaults: h.resumedAttempts, outlineBitmaps: h.outlineBitmaps}));
}

// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const exec = process.argv[2] === 'exec';
const client = exec ? 'exec' : 'example';
let reference;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-' + client + '-' + arm + '.log', 'utf8');
  assert.match(log, /kernel exited: halt \(code 0\)/);
  assert.doesNotMatch(log, /KWFEX_FT_(EXAMPLE_ERROR|EXEC_ERROR)|KWFEX_M2_FREETYPE_(FAIL|TRANSFORM_ERROR)/);
  const read = pattern => {
    const records = [...log.matchAll(pattern)];
    assert.equal(records.length, 1, arm + ': ' + pattern);
    return JSON.parse(records[0][1]);
  };
  const image = read(exec ? /KWFEX_FT_EXEC (\{.*\})/g : /KWFEX_FT_EXAMPLE (\{.*\})/g);
  if (exec) assert.equal(image.bytes, 480 * 641);
  assert.match(image.sha256, /^[a-f0-9]{64}$/);
  assert(Number.isInteger(image.ink) && image.ink >= 64 && image.ink < 480 * 640);
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = image;
    continue;
  }
  assert.deepEqual(image, reference);
  assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  const h = read(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates], [1, 1, 1, 0]);
  // The tutorial skips failed loads. Require the complete six-character string.
  assert.deepEqual([h.pointSizes, h.transforms, h.renderedChars, h.residentInstanceCreates], [1, 6, 6, 1]);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  console.log(JSON.stringify({scope: 'UP64 FreeType example1', client, halts: 2, image,
    pointSizes: h.pointSizes, transforms: h.transforms, renderedChars: h.renderedChars,
    resumedFaults: h.resumedAttempts}));
}

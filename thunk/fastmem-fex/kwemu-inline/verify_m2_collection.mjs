// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let reference;
for (const arm of ['stock', 'thunk', 'stream']) {
  const log = readFileSync('results/bench-ft-collection-' + arm + '.log', 'utf8');
  assert.deepEqual([...log.matchAll(/kernel exited: halt \(code ([^)]+)\)/g)].map(m => m[1]), ['0']);
  assert.doesNotMatch(log, /KWFEX_FT_COLLECTION_ERROR|KWFEX_M2_FREETYPE_FAIL|KWFEX_M2_FREETYPE_UNLOAD_ERROR/);
  const read = pattern => {
    const records = [...log.matchAll(pattern)];
    assert.equal(records.length, 1, arm + ': ' + pattern);
    return JSON.parse(records[0][1]);
  };
  const result = read(/KWFEX_FT_COLLECTION (\{.*\})/g);
  const streams = read(/KWFEX_FT_COLLECTION_STREAM (\{.*\})/g);
  assert.equal(streams.views, arm === 'thunk' ? 0 : 3, arm + ': stream views');
  if (arm === 'stock')
    assert([1, 3].includes(streams.memoryViews), 'stock memory face must expose its font bytes');
  else
    assert.equal(streams.memoryViews, streams.views, arm + ': guest memory streams');
  assert.deepEqual([result.faces, result.family0, result.family1, result.memoryFamily1],
    [2, 'DejaVu Serif', 'DejaVu Sans Mono', 'DejaVu Sans Mono']);
  for (const key of ['hash0', 'hash1', 'memoryHash1']) assert.match(result[key], /^[a-f0-9]{16}$/);
  for (const key of ['ink0', 'ink1', 'memoryInk1'])
    assert(Number.isSafeInteger(result[key]) && result[key] > 0 && result[key] <= 128 * 128, key);
  assert.notEqual(result.hash0, result.hash1);
  assert.deepEqual([result.memoryHash1, result.memoryInk1], [result.hash1, result.ink1]);
  for (const key of ['fileError', 'memoryError'])
    assert(Number.isSafeInteger(result[key]) && result[key] > 0, key);
  assert.equal(result.fileError, result.memoryError);

  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = result;
    continue;
  }
  assert.deepEqual(result, reference);
  assert.deepEqual([...log.matchAll(/KWFEX_M2_BENCH_OPEN_FACES=(\d+)\b/g)].map(m => m[1]), ['0']);
  const h = read(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  // Face 0 uses the ordinary open; both face 1 opens and both invalid
  // face 2 attempts must reach the indexed provider. Errors are delivered
  // to the client as FreeType results, not retried as transport faults.
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates,
    h.indexedFaceOpens, h.indexedFaceErrors, h.faceOpenErrors, h.libraryErrors], [1, 1, 3, 3, 2, 2, 2, 0]);
  assert.deepEqual([h.residentInstanceCreates, h.renderedChars, h.renderedGlyphs], [1, 6, 0]);
  assert(h.residentInstanceReuses > 0);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  console.log(JSON.stringify({ scope: 'UP64 FreeType TTC file and memory faces', arm, halts: 1, result, streams,
    indexedFaceOpens: h.indexedFaceOpens, indexedFaceErrors: h.indexedFaceErrors,
    openFaces: 0, libraryReleases: h.libraryReleases, renderedChars: h.renderedChars,
    resumedFaults: h.resumedAttempts }));
}

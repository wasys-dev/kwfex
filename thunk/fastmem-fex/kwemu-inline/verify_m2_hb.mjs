// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let reference;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-hb-' + arm + '.log', 'utf8');
  assert.equal(log.match(/kernel exited: halt \(code 0\)/g)?.length, 1, arm + ' did not shut down cleanly');
  assert.doesNotMatch(log, /KWFEX_FT_HB_ERROR|KWFEX_M2_FREETYPE_FAIL/);
  const read = pattern => {
    const rows = [...log.matchAll(pattern)];
    assert.equal(rows.length, 1, arm + ': ' + pattern);
    return JSON.parse(rows[0][1]);
  };
  const result = read(/KWFEX_FT_HB (\{.*\})/g);
  assert.equal(result.cases, 2);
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
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = result;
    continue;
  }
  assert.deepEqual(result, reference);
  assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  const h = read(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates,
    h.residentInstanceCreates], [1, 1, 1, 1, 1]);
  assert.equal(h.indexedLoads, latin + arabic);
  assert.deepEqual([h.sfntQueries, h.sfntReads, h.sfntBytes], [0, result.tablesLoaded, result.tableBytes]);
  assert(h.sfntInfoCalls > 1);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  console.log(JSON.stringify({scope: 'UP64 HarfBuzz with FreeType table callbacks', halts: 2,
    result, indexedLoads: h.indexedLoads, sfntInfoCalls: h.sfntInfoCalls, resumedFaults: h.resumedAttempts}));
}

// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let reference;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-dso-' + arm + '.log', 'utf8');
  assert.match(log, /kernel exited: halt \(code 0\)/);
  assert.doesNotMatch(log, /KWFEX_FT_DSO_ERROR|KWFEX_M2_FREETYPE_FAIL/);
  const read = pattern => {
    const records = [...log.matchAll(pattern)];
    assert.equal(records.length, 1, arm + ': ' + pattern);
    return JSON.parse(records[0][1]);
  };
  const image = read(/KWFEX_FT_DSO (\{.*\})/g);
  assert.match(image.hash, /^[a-f0-9]{16}$/);
  assert(Number.isInteger(image.entries) && image.entries >= 4000 && image.ink > 0);
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = image;
    continue;
  }
  assert.deepEqual(image, reference);
  assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  const h = read(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates,
    h.renderedChars, h.residentInstanceCreates], [1, 1, 1, 1, 2, 1]);
  assert(Number.isInteger(image.selectedIndex) && image.selectedIndex >= 0);
  assert(Number.isInteger(image.switchedEntries) && image.switchedEntries >= 100 && image.switchedEntries <= 256);
  assert.equal(h.charmapChanges, 2);
  assert(Number.isInteger(image.sfntBytes) && image.sfntBytes > 4096);
  assert.equal(h.sfntErrors, 1);
  assert.deepEqual([h.sfntQueries, h.sfntReads, h.sfntBytes], [3, 6, image.sfntBytes]);
  assert(Number.isInteger(image.sfntInfoCalls) && image.sfntInfoCalls > 1);
  assert.equal(h.sfntInfoCalls, image.sfntInfoCalls);
  // The fixed DejaVu Sans fixture has head/maxp/OS2/hhea/post, no vhea or PCLT.
  assert.equal(image.sfntTableMask, 0x2f);
  assert.equal(h.sfntTableSnapshots, 1);
  assert(Number.isInteger(image.sfntNameCount) && image.sfntNameCount > 1);
  assert(Number.isInteger(image.sfntNameBytes) && image.sfntNameBytes > 0);
  assert.deepEqual([h.sfntNameCounts, h.sfntNameRecords, h.sfntNameBytes],
    [1, image.sfntNameCount, image.sfntNameBytes]);
  // One terminal page per map, two random seeks and the restored Unicode first page.
  assert.equal(h.charmapPages, Math.floor(image.entries / 64) + Math.floor(image.switchedEntries / 64) + 5);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  console.log(JSON.stringify({scope: 'UP64 FreeType dynamic charmap', halts: 2, image,
    charmapPages: h.charmapPages, resumedFaults: h.resumedAttempts}));
}

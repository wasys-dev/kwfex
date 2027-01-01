// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const client = process.argv[2];
assert.ok(client === 'loader' || client === 'settings');
const settings = client === 'settings';
let stock;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-' + client + '-' + arm + '.log', 'utf8');
  assert.equal([...log.matchAll(/kernel exited: halt \(code 0\)/g)].length, 1);
  assert.doesNotMatch(log, /KWFEX_FT_SETTINGS_ERROR|KWFEX_FT_LOADER:|KWFEX_M2_FREETYPE_FAIL/);
  const one = pattern => {
    const matches = [...log.matchAll(pattern)];
    assert.equal(matches.length, 1, arm + ': ' + pattern);
    return JSON.parse(matches[0][1]);
  };
  const result = one(settings ? /KWFEX_FT_SETTINGS (\{.*\})/g : /KWFEX_FT_LOADER (\{.*\})/g);
  if (settings) {
    assert.equal(result.initialA, result.initialB);
    assert.ok([35, 38, 40].includes(result.initialA));
    assert.equal(result.versionA, result.initialA === 35 ? 40 : 35);
    assert.equal(result.versionB, result.initialB);
    assert.equal(result.versionBAfterClose, result.versionB);
    // The pinned default FreeType build has no subpixel LCD filtering.
    // The third call is Wine's null-library probe, handled by the DSO.
    assert.deepEqual(result.lcdErrors, [7, 7, 7]);
    assert.deepEqual(result.lcdFilters, [1, 0]);
    assert.deepEqual([result.propertyGets, result.propertySets, result.lcdSets, result.renders], [5, 1, 3, 3]);
    assert.equal(result.pixelHashB, result.pixelHashBAfterClose);
    assert.match(result.pixelHashA, /^[a-f0-9]{16}$/);
    assert.match(result.pixelHashB, /^[a-f0-9]{16}$/);
    assert(result.inkA > 0 && result.inkB > 0);
  } else {
    assert.equal(result.symbols, 31);
    assert.equal(result.rounds, 3);
    assert.equal(result.explicitRounds, 2);
    assert.equal(result.liveFaceAtDlclose, 1);
    assert.equal(result.unloadChecks, 3);
    assert.equal(result.winFntError, 6); // No WinFNT header on a TrueType face.
    assert.match(result.pixelHash, /^[a-f0-9]{16}$/);
    assert(result.ink > 0);
  }
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    stock = result;
    continue;
  }
  assert.deepEqual(result, stock);
  assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  const h = one(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  // The loader's middle round leaves the face and library live. Only the
  // thunk's host counters establish that its DSO destructor released them.
  const rounds = settings ? 2 : 3;
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates,
    h.residentInstanceCreates, h.libraryErrors], [rounds, rounds, rounds, rounds, 1, rounds]);
  assert.deepEqual([h.propertyGets, h.propertySets, h.lcdSets, h.winFntQueries, h.renderedChars],
    settings ? [5, 1, 2, 0, 3] : [0, 0, 0, 3, 3]);
  if (!settings) assert.equal(h.libraryInfoQueries, 3);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  console.log(JSON.stringify({scope: settings ? 'UP64 FreeType library isolation' :
    'UP64 Wine FreeType symbol requirements and DSO unload via dlopen', halts: 2, result,
    resumedFaults: h.resumedAttempts, libraryErrors: h.libraryErrors}));
}

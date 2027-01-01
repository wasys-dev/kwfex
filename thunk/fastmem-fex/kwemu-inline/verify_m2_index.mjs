// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const identities = [];
const hostCounters = {};
const timings = {};
let provider;
for (const arm of ['stock', 'paged', 'memo', 'probe', 'catalog']) {
  const log = readFileSync('results/bench-ft-index-' + arm + '.log', 'utf8');
  assert.deepEqual([...log.matchAll(/kernel exited: halt \(code ([^)]+)\)/g)].map(m => m[1]), ['0'],
    arm + ': halt');
  assert.doesNotMatch(log, /KWFEX_FT_INDEX_ERROR|KWFEX_FT_SHUTDOWN_ERROR|KWFEX_M2_FREETYPE_(FAIL|TRANSFORM_ERROR|UNLOAD_ERROR|SCOPE_ERROR)/);
  const one = (marker, pattern) => {
    assert.equal(log.split(marker).length - 1, 1, arm + ': ' + marker);
    const match = pattern.exec(log);
    assert(match, arm + ': malformed ' + marker);
    return JSON.parse(match[1]);
  };
  const result = one('KWFEX_FT_INDEX', /KWFEX_FT_INDEX (\{[^\r\n]*\})/);
  assert.deepEqual(Object.keys(result).sort(),
    ['indexHash', 'mixedHash', 'switchHash', 'missing', 'indexNs', 'mixedNs', 'inheritedIndex',
      'faceReferences', 'tamperChecks'].sort(), arm + ': fields');
  assert.equal(result.faceReferences, 2, arm + ': extra face references');
  assert.equal(result.tamperChecks, arm === 'stock' ? 0 : 15, arm + ': restored identity tampering checks');
  assert.equal(result.inheritedIndex, arm === 'stock' ? 'visible' : 'rejected', arm + ': inherited face');
  const identity = {};
  for (const key of ['indexHash', 'mixedHash', 'switchHash']) {
    assert.match(result[key], /^[a-f0-9]{16}$/, arm + ': ' + key);
    identity[key] = result[key];
  }
  assert(Number.isSafeInteger(result.missing) && result.missing > 0 && result.missing < 2048,
    arm + ': missing count');
  identity.missing = result.missing;
  if (identities.length) assert.deepEqual(identity, identities[0], arm + ': index parity');
  identities.push(identity);
  for (const key of ['indexNs', 'mixedNs']) {
    assert(Array.isArray(result[key]) && result[key].length === 5, arm + ': ' + key + ' samples');
    assert(result[key].every(n => Number.isSafeInteger(n) && n > 0), arm + ': ' + key + ' values');
  }
  const median = values => [...values].sort((a, b) => a - b)[2];
  timings[arm] = { index: median(result.indexNs), mixed: median(result.mixedNs) };
  let h = null;
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY|KWFEX_M2_BENCH_OPEN_FACES/);
  } else {
    const summaries = log.split(/\r?\n/).filter(line => line.includes('KWFEX_M2_FREETYPE_HOST_SUMMARY')).map(line => {
      const match = /KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=([a-f0-9]{64}|null) (\{.*\}) codeFlagDirectWriteViolations=(\d+)\b/.exec(line);
      assert(match, arm + ': malformed host summary');
      assert.equal(Number(match[3]), 0, arm + ': code flag write');
      const counters = JSON.parse(match[2]);
      assert(Object.values(counters).every(n => Number.isSafeInteger(n) && n >= 0));
      if (counters.dispatches === 0) assert(Object.values(counters).every(n => n === 0), arm + ': nonzero idle host');
      return { module: match[1], counters };
    });
    const active = summaries.filter(s => s.counters.dispatches > 0);
    assert.equal(active.length, 1, arm + ': active host count');
    assert.match(active[0].module, /^[a-f0-9]{64}$/);
    provider ??= active[0].module;
    assert.equal(active[0].module, provider, arm + ': provider differs across runs');
    assert(summaries.every(s => s.module === active[0].module), arm + ': module mismatch');
    const opens = [...log.matchAll(/KWFEX_M2_BENCH_OPEN_FACES=(\d+)\b/g)].map(m => Number(m[1]));
    assert.equal(log.split('KWFEX_M2_BENCH_OPEN_FACES').length - 1, opens.length, arm + ': malformed open-face marker');
    assert.equal(opens.length, summaries.length, arm + ': open-face marker count');
    assert(opens.every(n => n === 0), arm + ': open faces at shutdown');
    h = active[0].counters;
    assert.deepEqual([h.scopedAddressSpaces, h.scopedResidents, h.residentInstanceCreates, h.residentRetires,
      h.residentPeak, h.libraryCreates, h.libraryReleases, h.unloadedViews],
    [1, 1, 1, 1, 1, 1, 1, 1], arm + ': single process and face lifetime');
    assert.deepEqual([h.shutdownFaces, h.shutdownLibraries, h.shutdownFailures], [0, 0, 0], arm + ': shutdown');
    assert(h.residentInstanceReuses > 0 && h.residentInstanceReuses >= h.dispatches - h.residentInstanceCreates,
      arm + ': resident reuse');
    assert.equal(h.pageSliceFailures, 0, arm + ': page slice failures');
    assert.equal(h.rejected, h.restartAttempts, arm + ': rejected/restarted');
    assert.equal(h.restartAttempts, h.resumedAttempts, arm + ': restarted/resumed');
    assert.equal(h.kernelResolverFaults + h.codePageGuardRejects, h.rejected, arm + ': fault attribution');
    assert.equal(h.completed + h.rejected, h.dispatches, arm + ': dispatch accounting');
    assert.equal(h.requestBytes, h.dispatches * 128, arm + ': request bytes');
    assert(h.charIndexQueries > 0 && h.charmapPages > 0, arm + ': missing scalar or paged query');
    assert.equal(h.charmapChanges, 3, arm + ': Unicode selection and round trip');
    hostCounters[arm] = h;
  }
  console.log(JSON.stringify({ scope: 'UP64 Linux x86-64 FreeType index', arm, halts: 1, codePoints: 2048, result,
    moduleSha256: h ? provider : null,
    indexMedianNs: timings[arm].index, mixedMedianNs: timings[arm].mixed,
    charIndexQueries: h?.charIndexQueries ?? null, charmapPages: h?.charmapPages ?? null,
    resumedFaults: h?.resumedAttempts ?? null }));
}

for (const arm of ['memo', 'probe', 'catalog']) {
  const saved = hostCounters.paged.charIndexQueries - hostCounters[arm].charIndexQueries;
  assert(saved >= 2048, arm + ' must avoid at least 2048 scalar index queries versus paged');
  console.log(JSON.stringify({ scope: 'UP64 FreeType index query reduction', baseline: 'paged', arm,
    scalarQueriesSaved: saved, baselineCharIndexQueries: hostCounters.paged.charIndexQueries,
    charIndexQueries: hostCounters[arm].charIndexQueries, baselineCharmapPages: hostCounters.paged.charmapPages,
    charmapPages: hostCounters[arm].charmapPages }));
}
// Catalog changes only validation of the same probe. Its RPC workload must
// match exactly; a faster time cannot be attributed to fewer host queries.
assert.deepEqual([hostCounters.catalog.charIndexQueries, hostCounters.catalog.charmapPages],
  [hostCounters.probe.charIndexQueries, hostCounters.probe.charmapPages],
  'catalog: probe query workload');
console.log(JSON.stringify({ scope: 'UP64 FreeType catalog validation workload',
  baseline: 'probe', arm: 'catalog', charIndexQueries: hostCounters.catalog.charIndexQueries,
  charmapPages: hostCounters.catalog.charmapPages, tamperChecks: 15 }));
for (const [baseline, arm] of [['paged', 'memo'], ['paged', 'probe'], ['memo', 'probe'],
  ['probe', 'catalog']]) {
  console.log(JSON.stringify({ scope: 'UP64 FreeType index median difference', baseline, arm,
    indexDeltaNs: timings[arm].index - timings[baseline].index,
    mixedDeltaNs: timings[arm].mixed - timings[baseline].mixed }));
}

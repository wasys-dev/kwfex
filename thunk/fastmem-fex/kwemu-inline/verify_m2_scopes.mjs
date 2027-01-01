// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let stock;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-scopes-' + arm + '.log', 'utf8');
  assert.deepEqual([...log.matchAll(/kernel exited: halt \(code ([^)]+)\)/g)].map(m => m[1]), ['0']);
  assert.doesNotMatch(log, /KWFEX_FT_SCOPES_ERROR|KWFEX_M2_FREETYPE_(FAIL|TRANSFORM_ERROR|UNLOAD_ERROR)/);
  const one = (marker, pattern) => {
    assert.equal(log.split(marker).length - 1, 1, arm + ': ' + marker);
    const m = pattern.exec(log);
    assert(m, arm + ': malformed ' + marker);
    return JSON.parse(m[1]);
  };
  const result = one('KWFEX_FT_SCOPES', /KWFEX_FT_SCOPES (\{[^\r\n]*\})/);
  const pidLine = [...log.matchAll(/KWFEX_FT_GETPID_NS=(\d+(?:,\d+){4})\r?$/gm)];
  assert.equal(log.split('KWFEX_FT_GETPID_NS').length - 1, 1, arm + ': PID sample count');
  assert.equal(pidLine.length, 1, arm + ': malformed PID timings');
  const samples = pidLine[0][1].split(',').map(Number);
  assert(samples.every(n => Number.isSafeInteger(n) && n > 0), arm + ': invalid PID timing');
  console.log(JSON.stringify({ scope: 'UP64 x86 getpid loop (independent of Wine)', arm,
    calls: 2048, samplesNs: samples, medianNs: [...samples].sort((a, b) => a - b)[2] }));
  assert.deepEqual([result.libraries, result.reloads, result.childExit], [19, 17, 0]);
  assert.equal(result.faceReferences, 2, arm + ': parent face references');
  const { inheritedReference, ...common } = result;
  assert.equal(inheritedReference, arm === 'stock' ? 'visible' : 'rejected', arm + ': inherited reference');
  assert(Number.isSafeInteger(result.ink) && result.ink > 0);
  assert.match(result.pixelHash, /^[a-f0-9]{16}$/);
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY|KWFEX_M2_BENCH_OPEN_FACES/);
    stock = common;
    continue;
  }
  assert.deepEqual(common, stock, 'scoped FreeType pixel parity');
  const summaries = log.split(/\r?\n/).filter(line => line.includes('KWFEX_M2_FREETYPE_HOST_SUMMARY')).map(line => {
    const m = /KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=([a-f0-9]{64}|null) (\{.*\}) codeFlagDirectWriteViolations=(\d+)\b/.exec(line);
    assert(m, 'malformed host summary');
    assert.equal(Number(m[3]), 0, 'code flag write');
    const counters = JSON.parse(m[2]);
    assert(Object.values(counters).every(n => Number.isSafeInteger(n) && n >= 0));
    if (counters.dispatches === 0) assert(Object.values(counters).every(n => n === 0), 'nonzero idle host');
    return { module: m[1], counters };
  });
  const active = summaries.filter(s => s.counters.dispatches > 0);
  assert.equal(active.length, 1, 'expected one active host');
  assert.match(active[0].module, /^[a-f0-9]{64}$/);
  assert(summaries.every(s => s.module === active[0].module), 'module mismatch');
  const opens = [...log.matchAll(/KWFEX_M2_BENCH_OPEN_FACES=(\d+)\b/g)].map(m => Number(m[1]));
  assert.equal(log.split('KWFEX_M2_BENCH_OPEN_FACES').length - 1, opens.length, 'malformed open-face marker');
  assert.equal(opens.length, summaries.length, 'open-face marker count');
  assert(opens.every(n => n === 0), 'open faces at VM shutdown');
  const h = active[0].counters;
  assert.deepEqual([h.scopedResidents, h.residentInstanceCreates, h.residentRetires,
    h.libraryCreates, h.libraryReleases, h.residentPeak], [19, 19, 19, 19, 19, 2]);
  assert(h.scopedAddressSpaces >= 2, 'missing child address space');
  assert(h.residentInstanceReuses > 0, 'missing resident reuse');
  assert(h.residentInstanceReuses >= h.dispatches - h.residentInstanceCreates, 'missing resident reuse');
  assert.deepEqual([h.shutdownFaces, h.shutdownLibraries, h.shutdownFailures], [0, 0, 0]);
  assert(h.outlineBitmaps + h.renderedChars + h.renderedGlyphs + h.slotRenders > 0, 'missing host rendering');
  assert.equal(h.pageSliceFailures, 0);
  assert(h.restartAttempts > 0, 'missing page-fault restart evidence');
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.kernelResolverFaults + h.codePageGuardRejects, h.rejected, 'unattributed rejection');
  assert.equal(h.completed + h.rejected, h.dispatches);
  assert.equal(h.requestBytes, h.dispatches * 128);
  console.log(JSON.stringify({ scope: 'UP64 FreeType process and DSO scopes', halts: 2, result,
    moduleSha256: active[0].module, addressSpaces: h.scopedAddressSpaces, residents: h.scopedResidents,
    residentPeak: h.residentPeak, openFaces: 0, shutdownFailures: h.shutdownFailures,
    dispatches: h.dispatches, resumedFaults: h.resumedAttempts }));
}

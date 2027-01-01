// SPDX-License-Identifier: MIT
// Usage: node compare_wine_timings.mjs STOCK_A THUNK_A THUNK_B STOCK_B
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const paths = process.argv.slice(2);
assert.equal(paths.length, 4, 'usage: node compare_wine_timings.mjs STOCK_A THUNK_A THUNK_B STOCK_B');
assert.equal(new Set(paths.map(p => resolve(p))).size, 4, 'expected four distinct logs');

function readArm(path, arm) {
  const log = readFileSync(path, 'utf8');
  assert.doesNotMatch(log, /KWFEX_WINE_GDI_TIMING_ERROR|KWFEX_WINE_FONT_(PE_ERROR|DSO_NOT_LOADED)|KWFEX_M2_FREETYPE_(FAIL|TRANSFORM_ERROR)/);
  const one = (marker, pattern) => {
    assert.equal(log.split(marker).length - 1, 1, path + ': ' + marker);
    const match = pattern.exec(log);
    assert(match, path + ': malformed ' + marker);
    return match;
  };
  const halt = one('KWFEX_WINE_FONT_HALT', /KWFEX_WINE_FONT_HALT arm=(stock|thunk) code=(\d+)\b/);
  assert.deepEqual([halt[1], Number(halt[2])], [arm, 0], path + ': halt');
  const timing = JSON.parse(one('KWFEX_WINE_GDI_TIMING', /KWFEX_WINE_GDI_TIMING (\{[^\r\n]*\})/)[1]);
  assert.deepEqual([timing.glyphs, timing.warmups, timing.rounds], [32, 1, 5]);
  assert(Array.isArray(timing.elapsedNs) && timing.elapsedNs.length === 5 &&
    timing.elapsedNs.every(n => Number.isSafeInteger(n) && n > 0), path + ': elapsedNs');
  assert.match(timing.pixelHash, /^[a-f0-9]{16}$/, path + ': pixel hash');
  // The PE checks every round against the warmup and emits their common ink.
  assert(Number.isSafeInteger(timing.ink) && timing.ink > 0, path + ': ink');

  const summaries = log.split(/\r?\n/).filter(l => l.includes('KWFEX_M2_FREETYPE_HOST_SUMMARY')).map(line => {
    const m = /KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=([a-f0-9]{64}|null) (\{.*\}) codeFlagDirectWriteViolations=(\d+)\b/.exec(line);
    assert(m, path + ': malformed host summary');
    assert.equal(Number(m[3]), 0, path + ': code flag write');
    const counters = JSON.parse(m[2]);
    assert(Object.values(counters).every(n => Number.isSafeInteger(n) && n >= 0), path + ': counters');
    return { module: m[1], counters };
  });
  if (arm === 'stock') {
    assert(summaries.every(s => s.counters.dispatches === 0), path + ': stock used thunk');
    return { timing };
  }
  const active = summaries.filter(s => s.counters.dispatches > 0);
  assert.equal(active.length, 1, path + ': active host count');
  assert.match(active[0].module, /^[a-f0-9]{64}$/, path + ': module digest');
  assert(summaries.every(s => s.module === active[0].module), path + ': module mismatch');
  const h = active[0].counters;
  assert(Number.isSafeInteger(h.outlineBitmaps) && h.outlineBitmaps >= 0, path + ': outlineBitmaps');
  for (const key of ['residentInstanceCreates', 'residentRetires', 'residentPeak'])
    assert(Number.isSafeInteger(h[key]) && h[key] >= 0, path + ': ' + key);
  assert(h.residentPeak > 0 && h.residentPeak <= 16 && h.residentPeak <= h.residentInstanceCreates &&
    h.residentRetires <= h.residentInstanceCreates &&
    h.residentInstanceCreates - h.residentRetires <= h.residentPeak, path + ': resident lifetime');
  const expectedFloor = 2 + timing.glyphs * (timing.warmups + timing.rounds);
  return { timing, host: { moduleSha256: active[0].module, outlineBitmaps: h.outlineBitmaps,
    counterScope: 'process lifetime, including setup, validation and warmup',
    residentInstanceCreates: h.residentInstanceCreates, residentRetires: h.residentRetires,
    residentPeak: h.residentPeak,
    expectedFloor, floorMet: h.outlineBitmaps >= expectedFloor,
    evidence: h.outlineBitmaps >= expectedFloor ? 'process total meets floor; timed calls not individually attributed' :
      'GDI caching or insufficient evidence of Wasm bitmap calls' } };
}

const runs = paths.map((path, i) => readArm(path, ['stock', 'thunk', 'thunk', 'stock'][i]));
const { pixelHash, ink } = runs[0].timing;
assert(runs.every(r => r.timing.pixelHash === pixelHash && r.timing.ink === ink), 'GDI pixel parity');
assert.equal(runs[1].host.moduleSha256, runs[2].host.moduleSha256, 'thunk module mismatch');
const samples = runs.map(r => {
  const ns = [...r.timing.elapsedNs].sort((a, b) => a - b);
  return { elapsedNs: r.timing.elapsedNs, medianNs: ns[2], ...(r.host ? { host: r.host } : {}) };
});
console.log(JSON.stringify({ scope: 'end-to-end GDI GetGlyphOutlineW', order: ['stock-a', 'thunk-a', 'thunk-b', 'stock-b'],
  glyphs: 32, warmups: 1, rounds: 5, pixelHash, ink,
  samples: { stockA: samples[0], thunkA: samples[1], thunkB: samples[2], stockB: samples[3] },
  stockOverThunk: { A: samples[0].medianNs / samples[1].medianNs, B: samples[3].medianNs / samples[2].medianNs } }));

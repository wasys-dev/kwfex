// SPDX-License-Identifier: MIT
// Run after the lifecycle verifiers. Usage: node verify_indices.mjs AB_DIR BA_DIR
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

assert.equal(process.argv.length, 4, 'usage: node verify_indices.mjs AB_DIR BA_DIR');
const dirs = process.argv.slice(2);
assert.notEqual(resolve(dirs[0]), resolve(dirs[1]), 'expected distinct AB and BA directories');
const median = values => [...values].sort((a, b) => a - b)[2];
let reference, moduleSha256;

function readArm(dir, name) {
  const path = name === 'stock' ? join(dir, 'stock.log') : join(dir, name, 'thunk.log');
  const log = readFileSync(path, 'utf8');
  assert.doesNotMatch(log, /KWFEX_WINE_FONT_(PE_ERROR|DSO_NOT_LOADED)|KWFEX_WINE_INDEX_ERROR|KWFEX_M2_FREETYPE_(FAIL|TRANSFORM_ERROR|UNLOAD_ERROR)/);
  function one(marker, pattern) {
    assert.equal(log.split(marker).length - 1, 1, path + ': ' + marker + ' count');
    const m = pattern.exec(log);
    assert(m, path + ': malformed ' + marker);
    return m;
  }
  const halt = one('KWFEX_WINE_FONT_HALT', /KWFEX_WINE_FONT_HALT arm=(stock|thunk) code=(\d+)\b/);
  assert.deepEqual([halt[1], Number(halt[2])], [name === 'stock' ? 'stock' : 'thunk', 0], path + ': halt');
  const pe = one('KWFEX_WINE_FONT_PE', /KWFEX_WINE_FONT_PE (\{[^\r\n]*\})/);
  const { indexNs, mixedNs, layoutNs, ...image } = JSON.parse(pe[1]);
  assert.match(image.indexHash, /^[a-f0-9]{16}$/, path + ': index hash');
  assert.match(image.mixedHash, /^[a-f0-9]{16}$/, path + ': mixed hash');
  assert.match(image.layoutHash, /^[a-f0-9]{16}$/, path + ': layout hash');
  assert(Number.isSafeInteger(image.missing) && image.missing > 0 && image.missing < 2048, path + ': missing');
  for (const key of ['layoutInk', 'layoutHeight'])
    assert(Number.isSafeInteger(image[key]) && image[key] > 0, path + ': ' + key);
  for (const [key, samples] of Object.entries({ indexNs, mixedNs, layoutNs }))
    assert(Array.isArray(samples) && samples.length === 5 &&
      samples.every(n => Number.isSafeInteger(n) && n > 0), path + ': ' + key);
  if (reference) assert.deepEqual(image, reference, path + ': image/index parity');
  else reference = image;
  const wall = one('KWFEX_WINE_INDEX_WALL_NS', /^KWFEX_WINE_INDEX_WALL_NS=(\d+)\r?$/m);
  const wallNs = Number(wall[1]);
  assert(Number.isSafeInteger(wallNs) && wallNs > 0, path + ': wall time');

  const marker = 'KWFEX_M2_FREETYPE_HOST_SUMMARY';
  const summaries = log.split(/\r?\n/).filter(l => l.includes(marker)).map(line => {
    const m = /KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=([a-f0-9]{64}|null) (\{.*\}) codeFlagDirectWriteViolations=(\d+)\b/.exec(line);
    assert(m, path + ': malformed host summary');
    assert.equal(Number(m[3]), 0, path + ': code flag writes');
    const h = JSON.parse(m[2]);
    for (const key of ['dispatches', 'charIndexQueries', 'charmapPages'])
      assert(Number.isSafeInteger(h[key]) && h[key] >= 0, path + ': ' + key);
    return { module: m[1], h };
  });
  assert.equal(log.split(marker).length - 1, summaries.length, path + ': host summary count');
  const active = summaries.filter(s => s.h.dispatches > 0);
  assert.equal(active.length, name === 'stock' ? 0 : 1, path + ': active host count');
  let host = null;
  if (active.length) {
    assert.match(active[0].module, /^[a-f0-9]{64}$/, path + ': host module');
    moduleSha256 ??= active[0].module;
    assert.equal(active[0].module, moduleSha256, path + ': provider changed between arms');
    assert(summaries.every(s => s.module === active[0].module), path + ': module mismatch');
    const { dispatches, charIndexQueries, charmapPages } = active[0].h;
    assert(charmapPages > 0, path + ': missing paged charmap reads');
    host = { dispatches, charIndexQueries, charmapPages };
  }
  return { indexNs, mixedNs, layoutNs, indexMedianNs: median(indexNs), mixedMedianNs: median(mixedNs),
    layoutMedianNs: median(layoutNs), wallNs, host };
}

function ratios(arms, metric) {
  const ns = name => arms[name][metric];
  return { stockOverPaged: ns('stock') / ns('paged'), stockOverMemo: ns('stock') / ns('memo'),
    stockOverProbe: ns('stock') / ns('probe'), pagedOverMemo: ns('paged') / ns('memo'),
    pagedOverProbe: ns('paged') / ns('probe'), memoOverProbe: ns('memo') / ns('probe') };
}
function hostDifference(arms, first, second) {
  return Object.fromEntries(['dispatches', 'charIndexQueries', 'charmapPages']
    .map(key => [key, arms[first].host[key] - arms[second].host[key]]));
}
const groups = Object.fromEntries(dirs.map((dir, i) => {
  const order = i ? ['probe', 'memo', 'paged', 'stock'] : ['stock', 'paged', 'memo', 'probe'];
  const arms = Object.fromEntries(order.map(name => [name, readArm(dir, name)]));
  const pagedMinusMemo = hostDifference(arms, 'paged', 'memo');
  const pagedMinusProbe = hostDifference(arms, 'paged', 'probe');
  assert(pagedMinusMemo.charIndexQueries >= 2048, 'memo did not eliminate one full round of scalar queries');
  assert(pagedMinusProbe.charIndexQueries >= 2048, 'probe did not eliminate one full round of scalar queries');
  return [i ? 'BA' : 'AB', { order, arms, hostDifferences: { pagedMinusMemo, pagedMinusProbe,
    memoMinusProbe: hostDifference(arms, 'memo', 'probe') }, ratios: {
    ordered: ratios(arms, 'indexMedianNs'), mixed: ratios(arms, 'mixedMedianNs'), wall: ratios(arms, 'wallNs'),
    layout: ratios(arms, 'layoutMedianNs'),
  } }];
}));
console.log(JSON.stringify({ scope: 'Wine GetGlyphIndicesW (2048 characters, ordered and mixed)', parity: true,
  indexHash: reference.indexHash, mixedHash: reference.mixedHash, missing: reference.missing, moduleSha256,
  layout: { hash: reference.layoutHash, ink: reference.layoutInk, height: reference.layoutHeight,
    scope: 'PE DrawTextW and GdiFlush samples' },
  hostScope: 'whole-arm counters, including startup and shutdown; not specific to timed windows',
  wallScope: 'guest shell command including Wine setup, shutdown and loader proof', groups }));

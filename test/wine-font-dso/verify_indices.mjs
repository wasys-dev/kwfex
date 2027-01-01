// SPDX-License-Identifier: MIT
// Usage: node verify_indices.mjs AB_DIR BA_DIR INPUTS_SHA256
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

assert.equal(process.argv.length, 5, 'usage: node verify_indices.mjs AB_DIR BA_DIR INPUTS_SHA256');
const dirs = process.argv.slice(2, 4);
assert.notEqual(resolve(dirs[0]), resolve(dirs[1]), 'expected distinct AB and BA directories');
const variants = ['stock', 'paged', 'memo', 'probe', 'catalog'];
const manifest = readFileSync(process.argv[4], 'utf8').split(/\r?\n/);
const expected = {};
for (const variant of variants) {
  const path = 'dso/' + variant + '/libfreetype.so.6';
  const matches = manifest.map(line => /^([a-f0-9]{64}) [ *](.+)$/.exec(line))
    .filter(m => m && m[2] === path);
  assert.equal(matches.length, 1, 'expected exactly one pinned ELF: ' + path);
  expected[variant] = matches[0][1];
}
assert.equal(new Set(Object.values(expected)).size, variants.length, 'DSO variants must be distinct ELFs');
const median = values => [...values].sort((a, b) => a - b)[2];
let reference, moduleSha256;

function readArm(dir, name) {
  const subdir = name === 'stock' ? dir : join(dir, name);
  const arm = name === 'stock' ? 'stock' : 'thunk';
  const path = join(subdir, arm + '.log');
  const log = readFileSync(path, 'utf8');
  assert.doesNotMatch(log, /KWFEX_WINE_FONT_(PE_ERROR|DSO_NOT_LOADED)|KWFEX_WINE_INDEX_ERROR|KWFEX_M2_FREETYPE_(FAIL|TRANSFORM_ERROR|UNLOAD_ERROR)/);
  function one(marker, pattern) {
    assert.equal(log.split(marker).length - 1, 1, path + ': ' + marker + ' count');
    const m = pattern.exec(log);
    assert(m, path + ': malformed ' + marker);
    return m;
  }
  const halt = one('KWFEX_WINE_FONT_HALT', /^KWFEX_WINE_FONT_HALT arm=(stock|thunk) code=(\d+)\r?$/m);
  assert.deepEqual([halt[1], Number(halt[2])], [arm, 0], path + ': halt');
  const exit = JSON.parse(readFileSync(join(subdir, arm + '-exit.json'), 'utf8'));
  assert.deepEqual([exit.code, exit.kind, exit.reason], [0, 'halt', 'halt'], path + ': VM exit');
  const provider = JSON.parse(one('KWFEX_WINE_INDEX_PROVIDER', /^KWFEX_WINE_INDEX_PROVIDER (\{[^\r\n]*\})\r?$/m)[1]);
  assert.deepEqual(provider, { arm, variant: name, elfSha256: expected[name], elfMachine: 'x86_64', elfType: 'DYN' },
    path + ': selected ELF');

  const pe = one('KWFEX_WINE_FONT_PE', /^KWFEX_WINE_FONT_PE (\{[^\r\n]*\})\r?$/m);
  const { indexNs, mixedNs, layoutNs, ...image } = JSON.parse(pe[1]);
  for (const key of ['pixelHash', 'dibHash', 'indexHash', 'mixedHash', 'layoutHash'])
    assert.match(image[key], /^[a-f0-9]{16}$/, path + ': ' + key);
  assert.equal(image.face, 'DejaVu Sans', path + ': face');
  for (const key of ['glyphs', 'ink', 'dibInk', 'layoutInk', 'layoutHeight'])
    assert(Number.isSafeInteger(image[key]) && image[key] > 0, path + ': ' + key);
  assert(Number.isSafeInteger(image.missing) && image.missing > 0 && image.missing < 2048, path + ': missing');
  for (const [key, samples] of Object.entries({ indexNs, mixedNs, layoutNs }))
    assert(Array.isArray(samples) && samples.length === 5 &&
      samples.every(n => Number.isSafeInteger(n) && n > 0), path + ': ' + key);
  if (reference) assert.deepEqual(image, reference, path + ': pixel and index parity');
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
  const opens = [...log.matchAll(/KWFEX_M2_BENCH_OPEN_FACES=(\d+)\b/g)].map(m => Number(m[1]));
  let host = null;
  if (active.length) {
    assert.match(active[0].module, /^[a-f0-9]{64}$/, path + ': host module');
    moduleSha256 ??= active[0].module;
    assert.equal(active[0].module, moduleSha256, path + ': host module changed');
    assert(summaries.every(s => s.module === active[0].module), path + ': host module mismatch');
    const h = active[0].h;
    assert(h.charmapPages > 0, path + ': missing paged charmap reads');
    assert.equal(opens.length, summaries.length, path + ': open face counts');
    assert.equal(h.shutdownFaces, opens.reduce((a, b) => a + b, 0), path + ': shutdown faces');
    assert.equal(h.shutdownLibraries, h.libraryCreates - h.libraryReleases, path + ': shutdown libraries');
    assert.equal(h.shutdownFailures, 0, path + ': shutdown failures');
    host = { dispatches: h.dispatches, charIndexQueries: h.charIndexQueries, charmapPages: h.charmapPages };
  } else {
    assert.equal(opens.reduce((a, b) => a + b, 0), 0, path + ': stock open faces');
    assert(summaries.every(s => s.h.dispatches === 0), path + ': stock host dispatch');
  }
  return { elfSha256: provider.elfSha256, indexNs, mixedNs, layoutNs,
    indexMedianNs: median(indexNs), mixedMedianNs: median(mixedNs), layoutMedianNs: median(layoutNs), wallNs, host };
}

function ratios(arms, metric) {
  const ns = name => arms[name][metric];
  return { stockOverPaged: ns('stock') / ns('paged'), stockOverMemo: ns('stock') / ns('memo'),
    stockOverProbe: ns('stock') / ns('probe'), stockOverCatalog: ns('stock') / ns('catalog'),
    pagedOverMemo: ns('paged') / ns('memo'), pagedOverProbe: ns('paged') / ns('probe'),
    memoOverProbe: ns('memo') / ns('probe'), probeOverCatalog: ns('probe') / ns('catalog') };
}
function hostDifference(arms, first, second) {
  return Object.fromEntries(['dispatches', 'charIndexQueries', 'charmapPages']
    .map(key => [key, arms[first].host[key] - arms[second].host[key]]));
}
const groups = Object.fromEntries(dirs.map((dir, i) => {
  const order = i ? [...variants].reverse() : variants;
  const arms = Object.fromEntries(order.map(name => [name, readArm(dir, name)]));
  const pagedMinusMemo = hostDifference(arms, 'paged', 'memo');
  const pagedMinusProbe = hostDifference(arms, 'paged', 'probe');
  const pagedMinusCatalog = hostDifference(arms, 'paged', 'catalog');
  assert(pagedMinusMemo.charIndexQueries >= 2048, 'memo did not eliminate one full round of scalar queries');
  assert(pagedMinusProbe.charIndexQueries >= 2048, 'probe did not eliminate one full round of scalar queries');
  assert(pagedMinusCatalog.charIndexQueries >= 2048, 'catalog did not eliminate one full round of scalar queries');
  return [i ? 'BA' : 'AB', { order, arms, hostDifferences: { pagedMinusMemo, pagedMinusProbe,
    pagedMinusCatalog, memoMinusProbe: hostDifference(arms, 'memo', 'probe'),
    probeMinusCatalog: hostDifference(arms, 'probe', 'catalog') }, ratios: {
    ordered: ratios(arms, 'indexMedianNs'), mixed: ratios(arms, 'mixedMedianNs'),
    wall: ratios(arms, 'wallNs'), layout: ratios(arms, 'layoutMedianNs'),
  } }];
}));
console.log(JSON.stringify({ scope: 'Wine GetGlyphIndicesW (2048 characters, ordered and mixed)', parity: true,
  indexHash: reference.indexHash, mixedHash: reference.mixedHash, missing: reference.missing,
  moduleSha256, elfSha256: expected,
  layout: { hash: reference.layoutHash, ink: reference.layoutInk, height: reference.layoutHeight,
    scope: 'PE DrawTextW and GdiFlush samples' },
  hostScope: 'whole-arm counters, including startup and shutdown; not specific to timed windows',
  wallScope: 'guest shell command including Wine setup, shutdown and loader proof', groups }));

// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const formats = ['hrgb', 'hbgr', 'vrgb', 'vbgr'];
const key = (format, code, scaled) => format + ':' + code + ':' + scaled;
const expected = new Set(formats.flatMap(format => [65, 103].flatMap(code =>
  [0, 1].map(scaled => key(format, code, scaled)))));
let reference;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-subpixel-' + arm + '.log', 'utf8');
  assert.deepEqual([...log.matchAll(/kernel exited: halt \(code ([^)]+)\)/g)].map(m => m[1]), ['0'], arm + ' halt');
  assert.doesNotMatch(log, /KWFEX_(?:FT|WINE)_SUBPIXEL_ERROR|KWFEX_M2_FREETYPE_FAIL|KWFEX_M2_FREETYPE_UNLOAD_ERROR|KWFEX_FT_SHUTDOWN_ERROR/);
  const one = pattern => {
    const matches = [...log.matchAll(pattern)];
    assert.equal(matches.length, 1, arm + ': ' + pattern);
    return JSON.parse(matches[0][1]);
  };
  const result = one(/^KWFEX_WINE_SUBPIXEL (\{.*\})\r?$/gm);
  assert(Array.isArray(result.cases) && result.cases.length === expected.size, arm + ' case count');
  const cases = new Map();
  for (const c of result.cases) {
    const id = key(c.format, c.code, c.scaled);
    assert(expected.has(id) && !cases.has(id), arm + ' unexpected or repeated ' + id);
    assert(Number.isSafeInteger(c.width) && c.width > 0 && Number.isSafeInteger(c.height) && c.height > 0,
      arm + ' geometry ' + id);
    assert(Number.isSafeInteger(c.ink) && c.ink > 0 && c.ink <= c.width * c.height, arm + ' ink ' + id);
    for (const field of ['hash', 'swapped']) {
      assert.match(c[field], /^[a-f0-9]{16}$/, arm + ' ' + field + ' ' + id);
      assert.notEqual(c[field], '0000000000000000', arm + ' empty ' + field + ' ' + id);
    }
    assert.notEqual(c.hash, c.swapped, arm + ' R/B swap had no effect ' + id);
    cases.set(id, c);
  }
  for (const code of [65, 103]) for (const scaled of [0, 1]) {
    for (const [rgb, bgr] of [['hrgb', 'hbgr'], ['vrgb', 'vbgr']]) {
      const a = cases.get(key(rgb, code, scaled)), b = cases.get(key(bgr, code, scaled));
      assert.deepEqual([a.width, a.height, a.ink, a.hash, a.swapped],
        [b.width, b.height, b.ink, b.swapped, b.hash], arm + ' R/B exchange ' + rgb + '/' + code + '/' + scaled);
    }
  }
  for (const format of formats) for (const code of [65, 103]) {
    const plain = cases.get(key(format, code, 0)), scaled = cases.get(key(format, code, 1));
    assert.notEqual(plain.hash, scaled.hash, arm + ' scaling did not change ' + format + '/' + code);
  }
  const normalized = { ...result, cases: [...result.cases].sort((a, b) =>
    a.format.localeCompare(b.format) || a.code - b.code || a.scaled - b.scaled) };
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = normalized;
    continue;
  }
  assert.deepEqual(normalized, reference, 'stock/thunk subpixel pixel and geometry parity');
  assert.deepEqual([...log.matchAll(/KWFEX_M2_BENCH_OPEN_FACES=(\d+)\b/g)].map(m => m[1]), ['0'], 'open faces');
  const h = one(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.libraryErrors,
    h.faceOpenErrors, h.shutdownFailures, h.residentInstanceCreates], [1, 1, 1, 0, 0, 0, 1], 'FreeType lifecycle');
  assert(h.sizeUpdates === 1 && h.residentInstanceReuses > 0, 'sized resident face');
  assert.deepEqual([h.charIndexQueries, h.outlineGlyphs, h.slotRenders, h.outlineChars,
    h.indexedLoads, h.renderedChars, h.renderedGlyphs], [2, 16, 16, 0, 0, 0, 0], 'indexed slot rendering');
  assert.deepEqual([h.slotLcdRenders, h.slotLcdVRenders], [8, 8], 'Wine LCD mode dispatch');
  assert.equal(h.rejected, h.restartAttempts, 'fault restart attempts');
  assert.equal(h.restartAttempts, h.resumedAttempts, 'fault resumes');
  assert.equal(h.completed + h.rejected, h.dispatches, 'dispatch accounting');
  console.log(JSON.stringify({ scope: 'UP64 Wine subpixel glyph rendering', halts: 2, result: normalized,
    glyphLoads: h.outlineGlyphs, slotRenders: h.slotRenders, charIndexQueries: h.charIndexQueries,
    openFaces: 0, libraryReleases: h.libraryReleases, resumedFaults: h.resumedAttempts }));
}

// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const modes = new Map([[3, 5], [4, 6], [0, 2]]);
const expected = new Set([...modes.keys()].flatMap(mode => [65, 103].map(code => mode + ':' + code)));
const directExpected = new Set([3, 4].flatMap(mode => [65, 103].map(code => mode + ':' + code)));
const grayFlags = [0x6, 0xe, 0x1000c];
const grayExpected = new Set([65, 103].map(code => '0:' + code));
const sortImages = cases => [...cases].sort((a, b) => a.mode - b.mode || a.code - b.code);
const sortGray = cases => [...cases].sort((a, b) => a.flags - b.flags || a.code - b.code);
let reference;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-lcd-' + arm + '.log', 'utf8');
  assert.deepEqual([...log.matchAll(/kernel exited: halt \(code ([^)]+)\)/g)].map(m => m[1]), ['0'], arm + ' halt');
  assert.doesNotMatch(log, /KWFEX_FT_LCD_ERROR|KWFEX_M2_FREETYPE_FAIL|KWFEX_M2_FREETYPE_UNLOAD_ERROR|KWFEX_FT_SHUTDOWN_ERROR/);
  const one = pattern => {
    const matches = [...log.matchAll(pattern)];
    assert.equal(matches.length, 1, arm + ': ' + pattern);
    return JSON.parse(matches[0][1]);
  };
  const result = one(/^KWFEX_FT_LCD (\{.*\})\r?$/gm);
  function checkImages(cases, keys, label) {
    assert(Array.isArray(cases) && cases.length === keys.size, arm + ' ' + label + ' case count');
    const seen = new Set();
    for (const c of cases) {
      const key = c.mode + ':' + c.code;
      assert(keys.has(key) && !seen.has(key), arm + ' ' + label + ' unexpected or repeated ' + key);
      seen.add(key);
      assert.equal(c.pixelMode, modes.get(c.mode), arm + ' pixel mode ' + key);
      assert(Number.isSafeInteger(c.width) && c.width > 0 && c.width <= 4096 &&
        Number.isSafeInteger(c.rows) && c.rows > 0 && c.rows <= 4096 &&
        Number.isSafeInteger(c.pitch) && c.pitch >= c.width && c.pitch <= 16384, arm + ' bitmap geometry ' + key);
      assert(Number.isSafeInteger(c.left) && Number.isSafeInteger(c.top), arm + ' bearings ' + key);
      assert(Number.isSafeInteger(c.ink) && c.ink > 0 && c.ink <= c.width * c.rows, arm + ' ink ' + key);
      assert.match(c.hash, /^[a-f0-9]{16}$/, arm + ' pixel hash ' + key);
      if (c.mode === 3) assert.equal(c.width % 3, 0, arm + ' horizontal LCD width');
      if (c.mode === 4) assert.equal(c.rows % 3, 0, arm + ' vertical LCD rows');
    }
    assert.deepEqual(seen, keys, arm + ' incomplete ' + label + ' coverage');
  }
  checkImages(result.cases, expected, 'two-step');
  checkImages(result.directChar, directExpected, 'directChar');
  checkImages(result.directGlyph, directExpected, 'directGlyph');
  function checkGray(cases, label) {
    assert(Array.isArray(cases) && cases.length === grayFlags.length * grayExpected.size,
      arm + ' ' + label + ' case count');
    for (const c of cases) assert(grayFlags.includes(c.flags), arm + ' unexpected ' + label + ' flags');
    for (const flags of grayFlags)
      checkImages(cases.filter(c => c.flags === flags), grayExpected, label + ' flags=' + flags);
  }
  checkGray(result.grayChar, 'grayChar');
  checkGray(result.grayGlyph, 'grayGlyph');
  const normalized = { ...result, cases: sortImages(result.cases),
    directChar: sortImages(result.directChar), directGlyph: sortImages(result.directGlyph),
    grayChar: sortGray(result.grayChar), grayGlyph: sortGray(result.grayGlyph) };
  const lcdCases = normalized.cases.filter(c => directExpected.has(c.mode + ':' + c.code));
  assert.deepEqual(normalized.directChar, lcdCases, arm + ' direct character/two-step parity');
  assert.deepEqual(normalized.directGlyph, lcdCases, arm + ' direct glyph/two-step parity');
  assert.deepEqual(normalized.grayGlyph, normalized.grayChar, arm + ' gray character/glyph parity');
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = normalized;
    continue;
  }
  assert.deepEqual(normalized, reference, 'stock/thunk LCD pixel and metric parity');
  assert.deepEqual([...log.matchAll(/KWFEX_M2_BENCH_OPEN_FACES=(\d+)\b/g)].map(m => m[1]), ['0'], 'open faces');
  const h = one(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates,
    h.libraryErrors, h.faceOpenErrors, h.shutdownFailures, h.residentInstanceCreates],
  [1, 1, 1, 1, 0, 0, 0, 1], 'FreeType lifecycle');
  assert(h.residentInstanceReuses > 0, 'resident instance reuse');
  assert.deepEqual([h.slotRenders, h.outlineChars, h.outlineGlyphs, h.charIndexQueries,
    h.renderedChars, h.renderedGlyphs], [6, 0, 6, 2, 10, 10], 'slot and direct render coverage');
  assert.deepEqual([h.slotLcdRenders, h.slotLcdVRenders], [2, 2], 'LCD mode dispatch');
  assert.equal(h.rejected, h.restartAttempts, 'fault restart attempts');
  assert.equal(h.restartAttempts, h.resumedAttempts, 'fault resumes');
  assert.equal(h.completed + h.rejected, h.dispatches, 'dispatch accounting');
  console.log(JSON.stringify({ scope: 'UP64 FreeType LCD and grayscale slot rendering', halts: 2,
    result: normalized, slotRenders: h.slotRenders, renderedChars: h.renderedChars,
    renderedGlyphs: h.renderedGlyphs, openFaces: 0, libraryReleases: h.libraryReleases,
    resumedFaults: h.resumedAttempts }));
}

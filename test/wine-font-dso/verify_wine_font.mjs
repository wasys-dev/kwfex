// SPDX-License-Identifier: MIT
// Usage: node verify_wine_font.mjs STOCK_LOG THUNK_LOG [--timing|--cleartype]
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

assert(process.argv.length === 4 || (process.argv.length === 5 && ['--timing', '--cleartype'].includes(process.argv[4])),
  'usage: node verify_wine_font.mjs STOCK_LOG THUNK_LOG [--timing|--cleartype]');
const timing = process.argv[4] === '--timing';
const cleartype = process.argv[4] === '--cleartype';
const summaryMarker = 'KWFEX_M2_FREETYPE_HOST_SUMMARY';
const openMarker = 'KWFEX_M2_BENCH_OPEN_FACES';

function one(log, marker, pattern) {
  assert.equal(log.split(marker).length - 1, 1, marker + ' count');
  const match = pattern.exec(log);
  assert(match, marker + ' malformed');
  return match;
}

function readArm(path, arm) {
  const log = readFileSync(path, 'utf8');
  assert.doesNotMatch(log, /KWFEX_WINE_FONT_(PE_ERROR|DSO_NOT_LOADED)|KWFEX_M2_FREETYPE_(FAIL|TRANSFORM_ERROR)/);
  const halt = one(log, 'KWFEX_WINE_FONT_HALT',
    /KWFEX_WINE_FONT_HALT arm=(stock|thunk) code=(\d+)\b/);
  assert.deepEqual([halt[1], Number(halt[2])], [arm, 0], arm + ' halt');
  const exit = JSON.parse(readFileSync(join(dirname(path), arm + '-exit.json'), 'utf8'));
  assert.deepEqual([exit.code, exit.kind, exit.reason], [0, 'halt', 'halt'], arm + ' VM exit');
  const image = JSON.parse(one(log, 'KWFEX_WINE_FONT_PE', /KWFEX_WINE_FONT_PE (\{[^\r\n]*\})/)[1]);
  assert(Number.isSafeInteger(image.glyphs) && image.glyphs >= 2, arm + ' glyphs');
  assert(Number.isSafeInteger(image.ink) && image.ink > 0, arm + ' ink');
  assert.match(image.pixelHash, /^[a-f0-9]{16}$/, arm + ' pixels');
  assert.equal(image.face, 'DejaVu Sans', arm + ' face');
  if (cleartype) {
    assert.match(image.ctHash, /^[a-f0-9]{16}$/, arm + ' ClearType pixels');
    assert(Number.isSafeInteger(image.ctInk) && image.ctInk > 0, arm + ' ClearType ink');
    assert(Number.isSafeInteger(image.ctColor) && image.ctColor > 0 && image.ctColor <= image.ctInk,
      arm + ' ClearType color coverage');
  }
  if (timing) {
    assert.equal(image.dibHash, undefined, 'DIB drawing must stay outside timed runs');
    assert.equal(image.dibInk, undefined);
    one(log, 'KWFEX_WINE_GDI_TIMING', /KWFEX_WINE_GDI_TIMING (\{[^\r\n]*\})/);
  } else {
    assert.match(image.dibHash, /^[a-f0-9]{16}$/, arm + ' DIB pixels');
    assert(Number.isSafeInteger(image.dibInk) && image.dibInk > 0 && image.dibInk < 512 * 96,
      arm + ' DIB coverage');
  }

  // The preload can also initialize in the main thread. Its zero-dispatch
  // summary is distinct from the worker that actually ran the guest.
  const summaries = log.split(/\r?\n/).filter(line => line.includes(summaryMarker)).map(line => {
    const match = /KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=([a-f0-9]{64}|null) (\{.*\}) codeFlagDirectWriteViolations=(\d+)\b/.exec(line);
    assert(match, arm + ' malformed host summary');
    assert.equal(Number(match[3]), 0, arm + ' code flag write');
    const counters = JSON.parse(match[2]);
    assert(Object.values(counters).every(n => Number.isSafeInteger(n) && n >= 0), arm + ' counters');
    assert(Number.isSafeInteger(counters.dispatches), arm + ' missing dispatches');
    if (counters.dispatches === 0)
      assert(Object.values(counters).every(n => n === 0), arm + ' nonzero idle counters');
    return { module: match[1], counters };
  });
  assert.equal(log.split(summaryMarker).length - 1, summaries.length, arm + ' summary count');
  const opens = log.split(/\r?\n/).filter(line => line.includes(openMarker)).map(line => {
    const match = /KWFEX_M2_BENCH_OPEN_FACES=(\d+)\b/.exec(line);
    assert(match, arm + ' malformed open-face count');
    const count = Number(match[1]);
    assert(Number.isSafeInteger(count), arm + ' open-face count');
    return count;
  });
  assert.equal(log.split(openMarker).length - 1, opens.length, arm + ' open marker count');
  // Timing samples are checked by verify_combined, not pixel identity.
  if (process.env.KWFEX_FONT_COMPOSITE === '1') {
    assert(!timing && Array.isArray(image.compositeNs) && image.compositeNs.length === 5,
      arm + ' missing composite timings');
    if (cleartype) {
      assert.equal(image.ctBlendSourceHash, image.ctHash, arm + ' ClearType blend source hash');
      assert.equal(image.ctBlendSourceColor, image.ctColor, arm + ' ClearType blend source color');
    }
    delete image.compositeNs;
  } else assert.equal(image.compositeNs, undefined, arm + ' unexpected composite timings');
  if (process.env.KWFEX_FONT_INDICES === '1') {
    assert(!timing && Array.isArray(image.indexNs) && image.indexNs.length === 5 &&
      image.indexNs.every(n => Number.isSafeInteger(n) && n > 0), arm + ' missing index timings');
    assert(Array.isArray(image.mixedNs) && image.mixedNs.length === 5 &&
      image.mixedNs.every(n => Number.isSafeInteger(n) && n > 0), arm + ' missing mixed index timings');
    assert(Array.isArray(image.layoutNs) && image.layoutNs.length === 5 &&
      image.layoutNs.every(n => Number.isSafeInteger(n) && n > 0), arm + ' missing DrawTextW timings');
    delete image.layoutNs;
    delete image.indexNs;
    delete image.mixedNs;
  } else {
    assert.equal(image.indexNs, undefined, arm + ' unexpected index timings');
    assert.equal(image.mixedNs, undefined, arm + ' unexpected mixed index timings');
    assert.equal(image.layoutNs, undefined, arm + ' unexpected DrawTextW timings');
  }
  return { image, summaries, opens };
}

const stock = readArm(process.argv[2], 'stock');
const thunk = readArm(process.argv[3], 'thunk');
assert.deepEqual(thunk.image, stock.image, 'Wine pixel parity');
assert(stock.summaries.every(s => s.counters.dispatches === 0) && stock.opens.every(n => n === 0),
  'stock unexpectedly used the thunk');
const active = thunk.summaries.filter(s => s.counters.dispatches > 0);
const idle = thunk.summaries.filter(s => s.counters.dispatches === 0);
assert.equal(active.length, 1, 'expected one active FreeType host');
assert.match(active[0].module, /^[a-f0-9]{64}$/, 'active module digest');
assert(thunk.summaries.every(s => s.module === active[0].module), 'preload module mismatch');
assert(thunk.opens.length === thunk.summaries.length && thunk.opens.filter(n => n > 0).length <= 1,
  'missing or ambiguous active open-face count');
const openFaces = thunk.opens.reduce((sum, n) => sum + n, 0);
const h = active[0].counters;
for (const key of ['libraryCreates', 'libraryReleases', 'unloadedViews', 'outlineChars', 'outlineGlyphs',
  'outlineBitmaps', 'outlineBitmapBytes', 'outlineStagedReadBytes', 'renderedChars', 'renderedGlyphs',
  'slotRenders', 'residentInstanceCreates', 'residentInstanceReuses', 'completed', 'rejected',
  'restartAttempts', 'resumedAttempts', 'requestBytes', 'libraryErrors', 'scopedResidents',
  'scopedAddressSpaces', 'residentRetires', 'residentPeak', 'shutdownFaces', 'shutdownLibraries', 'shutdownFailures'])
  assert(Number.isSafeInteger(h[key]) && h[key] >= 0, 'missing or invalid ' + key);
assert(h.libraryCreates > 0 && h.libraryReleases <= h.libraryCreates && h.unloadedViews > 0,
  'invalid FreeType lifecycle');
assert(openFaces <= h.unloadedViews, 'more open faces than published views');
assert(h.outlineChars + h.outlineGlyphs >= thunk.image.glyphs && h.outlineBitmaps >= thunk.image.glyphs &&
  h.outlineBitmapBytes > 0 && h.outlineStagedReadBytes > 0, 'missing outline load or bitmap');
assert.deepEqual([h.renderedChars, h.renderedGlyphs], [0, 0], 'unexpected render fallback');
if (cleartype) {
  assert(Number.isSafeInteger(h.slotLcdRenders) && h.slotLcdRenders > 0 &&
    Number.isSafeInteger(h.slotLcdVRenders) && h.slotLcdVRenders >= 0 && h.slotRenders > 0 &&
    h.slotLcdRenders + h.slotLcdVRenders === h.slotRenders, 'invalid ClearType slot renders');
  assert(Number.isSafeInteger(h.peakFacesPerResident) && h.peakFacesPerResident >= 5,
    'ClearType fixture must exercise at least five faces per resident');
} else assert.equal(h.slotRenders, 0, 'unexpected slot render fallback');
assert.equal(h.scopedResidents, h.residentInstanceCreates, 'process scoped residents');
assert(h.residentInstanceCreates >= h.scopedAddressSpaces && h.scopedAddressSpaces >= 1,
  'invalid process scoped address spaces');
assert(h.residentInstanceReuses > 0, 'resident FreeType reuse');
assert(h.residentPeak > 0 && h.residentPeak <= 16 && h.residentPeak <= h.residentInstanceCreates,
  'invalid resident instance peak');
assert(h.residentRetires <= h.residentInstanceCreates, 'too many resident retirements');
assert.equal(h.rejected, h.restartAttempts, 'rejected operations');
assert.equal(h.restartAttempts, h.resumedAttempts, 'unresumed faults');
assert.equal(h.completed + h.rejected, h.dispatches, 'dispatch accounting');
assert.equal(h.requestBytes, h.dispatches * 128, 'request accounting');

const openLibraries = h.libraryCreates - h.libraryReleases;
const activeResidents = h.residentInstanceCreates - h.residentRetires;
// Each remaining scoped instance owns at least one open library. Multiple
// libraries may share an instance, so the counts need not be equal.
assert(activeResidents <= h.residentPeak && activeResidents <= openLibraries &&
  (activeResidents === 0) === (openLibraries === 0), 'resident/library lifetime mismatch');
// OPEN_FACES is measured before VM shutdown. Releases above are only the
// Linux client's explicit releases; VM teardown must account for the rest.
const preShutdownClean = openFaces === 0 && openLibraries === 0;
assert.equal(h.shutdownFaces, openFaces, 'VM shutdown must release all remaining faces');
assert.equal(h.shutdownLibraries, openLibraries, 'VM shutdown must release all remaining libraries');
assert.equal(h.shutdownFailures, 0, 'VM shutdown failures');
console.log(JSON.stringify({ scope: 'Wine FreeType DSO', parity: true, image: thunk.image,
  ...(cleartype ? { cleartype: { hash: thunk.image.ctHash, ink: thunk.image.ctInk, color: thunk.image.ctColor,
    peakFacesPerResident: h.peakFacesPerResident, slotRenders: h.slotRenders,
    lcd: h.slotLcdRenders, lcdV: h.slotLcdVRenders } } : {}),
  resources: {
    preShutdown: { clean: preShutdownClean, openFaces, openLibraries, activeResidents },
    residents: { created: h.residentInstanceCreates, reused: h.residentInstanceReuses,
      retired: h.residentRetires, peak: h.residentPeak },
    vmShutdown: { facesReleased: h.shutdownFaces, librariesReleased: h.shutdownLibraries,
      failures: h.shutdownFailures, remainingFaces: openFaces - h.shutdownFaces,
      remainingLibraries: openLibraries - h.shutdownLibraries },
  },
  host: { moduleSha256: active[0].module, active: 1, idle: idle.length, dispatches: h.dispatches,
    scopedResidents: h.scopedResidents, scopedAddressSpaces: h.scopedAddressSpaces,
    outlineLoads: h.outlineChars + h.outlineGlyphs, outlineBitmaps: h.outlineBitmaps,
    outlineBitmapBytes: h.outlineBitmapBytes, libraryErrors: h.libraryErrors,
    resumedFaults: h.resumedAttempts } }));

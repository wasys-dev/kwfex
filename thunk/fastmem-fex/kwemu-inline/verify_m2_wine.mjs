// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let reference;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-wine-' + arm + '.log', 'utf8');
  assert.equal([...log.matchAll(/kernel exited: halt \(code 0\)/g)].length, 1);
  assert.doesNotMatch(log, /KWFEX_FT_WINE_ERROR|KWFEX_M2_FREETYPE_FAIL/);
  const read = pattern => {
    const records = [...log.matchAll(pattern)];
    assert.equal(records.length, 1, arm + ': ' + pattern);
    return JSON.parse(records[0][1]);
  };
  const result = read(/KWFEX_FT_WINE (\{.*\})/g);
  assert.deepEqual(result.libraryVersion, [2, 13, 3]);
  assert([0, 1, 2].includes(result.engine));
  assert.match(result.version, /^[a-f0-9]{8}$/);
  assert.notEqual(result.version, '00000000');
  assert.deepEqual(result.heights, [-2147483648, -65536, -65535, -65534, -256, -32, -1, 0,
    1, 2, 8, 16, 31, 32, 48, 64, 255, 32767, 65535, 65536, 2147483647]);
  assert.equal(result.ppem.length, result.heights.length);
  assert(result.ppem.every(v => Number.isInteger(v) && v >= 1 && v <= 65535));
  assert.deepEqual(result.ppem.slice(0, 7), [1, 1, 65535, 65534, 256, 32, 1]);
  assert.equal(result.ppem[7], result.ppem[11]);
  assert.equal(result.ppem.at(-1), 1);
  assert.equal(result.warnings, 3);
  assert.equal(result.renderHeight, 48);
  assert.equal(result.renderPpem, result.ppem[14]);
  assert(result.renderPpem > 1 && result.renderPpem < 48);
  assert(Number.isInteger(result.ink) && result.ink > 0);
  assert.match(result.pixelHash, /^[a-f0-9]{16}$/);
  assert.match(result.wineGrayHash, /^[a-f0-9]{16}$/);
  assert(Number.isSafeInteger(result.wineGrayBytes) && result.wineGrayBytes > 0);
  assert(Number.isSafeInteger(result.wineGrayInk) && result.wineGrayInk > 0 &&
    result.wineGrayInk < result.wineGrayBytes);
  assert.match(result.wineMonoHash, /^[a-f0-9]{16}$/);
  assert.match(result.wineMonoSeedHash, /^[a-f0-9]{16}$/);
  assert.notEqual(result.wineMonoHash, result.wineMonoSeedHash);
  for (const key of ['wineMonoBytes', 'wineMonoInk', 'wineMonoWidth', 'wineMonoRows', 'wineMonoPitch'])
    assert(Number.isSafeInteger(result[key]) && result[key] > 0, key);
  assert.notEqual(result.wineMonoWidth % 8, 0);
  assert.equal(result.wineMonoPitch, Math.ceil(result.wineMonoWidth / 32) * 4);
  assert(result.wineMonoPitch > Math.ceil(result.wineMonoWidth / 8));
  assert.equal(result.wineMonoBytes, result.wineMonoPitch * result.wineMonoRows);
  assert(result.wineMonoInk <= result.wineMonoWidth * result.wineMonoRows);
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = result;
    continue;
  }
  assert.deepEqual(result, reference);
  assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  const h = read(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates,
    h.renderedChars, h.residentInstanceCreates, h.sfntTableSnapshots], [1, 1, 1, 1, 1, 1, 1]);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.libraryInfoQueries, 1);
  const bitmapBytes = result.wineGrayBytes + 2 * Math.ceil(result.wineMonoWidth / 8) * result.wineMonoRows;
  assert.deepEqual([h.outlineChars, h.outlineBitmaps, h.outlineBitmapBytes], [3, 3, bitmapBytes]);
  assert(h.outlineStagedReadBytes > bitmapBytes);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  console.log(JSON.stringify({scope: 'UP64 Wine win32u font sizing and gray/mono raster subset', halts: 2, result,
    sfntTableSnapshots: h.sfntTableSnapshots, resumedFaults: h.resumedAttempts}));
}

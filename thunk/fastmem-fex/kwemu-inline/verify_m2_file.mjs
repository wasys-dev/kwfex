// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

let reference;
for (const arm of ['stock', 'thunk']) {
  const log = readFileSync('results/bench-ft-file-' + arm + '.log', 'utf8');
  assert.match(log, /kernel exited: halt \(code 0\)/);
  assert.doesNotMatch(log, /KWFEX_FT_FILE_LINE_ERROR|KWFEX_M2_FREETYPE_FAIL/);
  const read = pattern => {
    const records = [...log.matchAll(pattern)];
    assert.equal(records.length, 1, arm + ': ' + pattern);
    return JSON.parse(records[0][1]);
  };
  const line = read(/KWFEX_FT_FILE_LINE (\{.*\})/g);
  assert.deepEqual([line.width, line.height, line.glyphs], [768, 112, 15]);
  assert.match(line.hash, /^[0-9a-f]{16}$/);
  assert(line.ink > 0 && line.ink < line.width * line.height);
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_HOST_SUMMARY/);
    reference = line;
    continue;
  }
  assert.deepEqual(line, reference);
  assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  const h = read(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
  assert.deepEqual([h.libraryCreates, h.libraryReleases, h.unloadedViews, h.sizeUpdates], [1, 1, 1, 1]);
  assert.deepEqual([h.charIndexQueries, h.kerningQueries, h.renderedChars, h.renderedGlyphs], [16, 14, 1, 16]);
  assert.equal(h.residentInstanceCreates, 1);
  assert.equal(h.rejected, h.restartAttempts);
  assert.equal(h.restartAttempts, h.resumedAttempts);
  assert.equal(h.completed + h.rejected, h.dispatches);
  console.log(JSON.stringify({ scope: 'UP64 FT_New_Face text layout', halts: 2, line,
    renderedChars: h.renderedChars, renderedGlyphs: h.renderedGlyphs, kerning: h.kerningQueries,
    resumedFaults: h.resumedAttempts }));
}

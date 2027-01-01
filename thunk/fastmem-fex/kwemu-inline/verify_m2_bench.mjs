// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const reference = JSON.parse(readFileSync('results/m2-freetype-live.json', 'utf8'));
assert(reference.cleanHalt);
const rows = [];
let stockText, stockResize, stockIndex, stockKern, stockLifecycle;
for (const stem of ['stock', 'live', 'single', 'single-ba', 'live-ba', 'stock-ba']) {
  const arm = stem.split('-')[0];
  const log = readFileSync('results/bench-ft-' + stem + '.log', 'utf8');
  assert.match(log, /kernel exited: halt \(code 0\)/);
  assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_(?:FAIL|BENCH_STOCK_ERROR|HOST_ACTION)/);
  const json = pattern => {
    const matches = [...log.matchAll(pattern)];
    assert.equal(matches.length, 1, stem + ': ' + pattern);
    return JSON.parse(matches[0][1]);
  };
  const r = json(/KWFEX_M2_FREETYPE_BENCH (\{.*\})/g);
  assert.deepEqual([r.status, r.stage, r.error, r.pixel_size, r.first_code, r.last_code, r.load_flags],
    ['ok', 'complete', 0, 32, 33, 96, 12]);
  assert.deepEqual([r.completed_rounds, r.warmup_glyphs, r.timed_glyphs, r.digest_glyphs, r.completed_glyphs],
    [5, 64, 320, 64, 448]);
  assert.equal(r.combined_sha256, reference.multiGlyph.combinedSha256);
  assert.equal(r.elapsed_ns.length, 5);
  assert(r.elapsed_ns.every(v => Number.isSafeInteger(v) && v > 0));
  const text = json(/KWFEX_M2_FREETYPE_TEXT (\{.*\})/g);
  assert.deepEqual([text.glyphs, text.missing_glyphs, text.blanks], [16, 1, 3]);
  assert(text.ink_pixels > 0 && text.advance_26_6 > 0);
  assert.match(text.sha256, /^[a-f0-9]{64}$/);
  if (stem === 'stock') stockText = text;
  assert.deepEqual(text, stockText, stem + ': rendered line differs from x86');
  const resize = json(/KWFEX_M2_FREETYPE_RESIZE (\{.*\})/g);
  assert.deepEqual(resize.sizes, [24, 48, 32]);
  assert.equal(resize.calls, 3);
  assert.match(resize.sha256, /^[a-f0-9]{64}$/);
  if (stem === 'stock') stockResize = resize;
  assert.deepEqual(resize, stockResize, stem + ': resized metrics or pixels differ from x86');
  const index = json(/KWFEX_M2_FREETYPE_INDEX (\{.*\})/g);
  assert.deepEqual([index.calls, index.missing, index.indices.length, index.indices.at(-1)], [6, 1, 6, 0]);
  assert(index.indices.slice(0, -1).every(n => Number.isSafeInteger(n) && n > 0));
  assert.match(index.sha256, /^[a-f0-9]{64}$/);
  if (stem === 'stock') stockIndex = index;
  assert.deepEqual(index, stockIndex, stem + ': character mapping or indexed glyph differs from x86');
  const kern = json(/KWFEX_M2_FREETYPE_KERN (\{.*\})/g);
  assert.deepEqual([kern.calls, kern.vectors.length], [9, 9]);
  assert(kern.vectors.every(v => v.length === 2 && Number.isSafeInteger(v[0]) && v[1] === 0));
  assert(kern.vectors.some(([x]) => x < 0));
  if (stem === 'stock') stockKern = kern;
  assert.deepEqual(kern, stockKern, stem + ': signed kerning vectors differ from x86');
  const lifecycle = json(/KWFEX_M2_FREETYPE_LIFECYCLE (\{.*\})/g);
  assert.equal(lifecycle.faces, 2);
  assert.match(lifecycle.sha256, /^[a-f0-9]{64}$/);
  if (stem === 'stock') stockLifecycle = lifecycle;
  assert.deepEqual(lifecycle, stockLifecycle, stem + ': independently opened faces differ from x86');
  if (arm === 'stock') {
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_KERN_THUNK_PASS/);
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_INDEX_THUNK_PASS/);
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_RESIZE_THUNK_PASS/);
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_TEXT_THUNK_PASS/);
    assert.match(log, /KWFEX_M2_FREETYPE_BENCH_STOCK_PASS/);
    assert.doesNotMatch(log, /KWFEX_M2_FREETYPE_(?:HOST_SUMMARY|BENCH_THUNK_PASS)/);
  } else {
    const single = arm === 'single';
    const resized = [...log.matchAll(/KWFEX_M2_FREETYPE_RESIZE_THUNK_PASS set=3 op5=3 op4=(\d+)\b/g)];
    assert.deepEqual(resized.map(match => Number(match[1])), [single ? 0 : 3]);
    assert(log.includes('KWFEX_M2_FREETYPE_TEXT_THUNK_PASS calls=16 op5=16 op4=' +
      (single ? 0 : 16) + ' total_calls=464'));
    const t = json(/KWFEX_M2_FREETYPE_BENCH_THUNK_PASS (\{.*\})/g);
    assert.deepEqual([t.mode, t.primary_calls, t.primary_op5, t.primary_op4, t.secondary_calls],
      [single ? 'single_publish' : 'publish_render', 448, 448, single ? 0 : 448, 0]);
    assert(t.final_view_valid && t.faces_unbound_and_closed && t.arenas_released);
    const host = json(/KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=[a-f0-9]{64} (\{.*\}) codeFlagDirectWriteViolations=0\b/g);
    assert.equal(host.residentInstanceCreates, 1);
    assert.equal(host.sizeUpdates, 5);
    assert.deepEqual([host.libraryCreates, host.libraryReleases, host.unloadedViews], [2, 2, 2]);
    assert.deepEqual([host.charIndexQueries, host.indexedLoads, host.kerningQueries], [10, 6, 9]);
    assert.equal([...log.matchAll(/KWFEX_M2_FREETYPE_KERN_THUNK_PASS op8=4 op10=9 errors=0\b/g)].length, 1);
    assert.equal([...log.matchAll(/KWFEX_M2_FREETYPE_INDEX_THUNK_PASS op8=6 op9=6 errors=0\b/g)].length, 1);
    assert(host.completed >= t.primary_op4 + t.primary_op5);
    assert.equal(host.completed + host.rejected, host.dispatches);
    assert.match(log, /KWFEX_M2_BENCH_OPEN_FACES=0\b/);
  }
  rows.push({ stem, ns: r.elapsed_ns, medianNs: [...r.elapsed_ns].sort((a,b) => a-b)[2] });
}
const [a,b,c,d,e,f] = rows.map(r => r.medianNs);
console.log(JSON.stringify({ scope: 'UP64 FT_Load_Char 64 glyphs after warmup, 5 rounds per VM, no per-call logging',
  sha256: reference.multiGlyph.combinedSha256, halts: 6, text: stockText, resize: stockResize, index: stockIndex, kerning: stockKern,
  lifecycle: stockLifecycle, rows,
  stockOverSingle: [a/c, f/d], liveOverSingle: [b/c, e/d], stockOverLive: [a/b, f/e] }));

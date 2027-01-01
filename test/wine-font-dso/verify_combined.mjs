// SPDX-License-Identifier: MIT
// Run after verify_wine_font.mjs. Usage: node verify_combined.mjs STOCK_LOG THUNK_LOG [--cleartype-composite]
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

assert(process.argv.length === 4 || (process.argv.length === 5 && process.argv[4] === '--cleartype-composite'),
  'usage: node verify_combined.mjs STOCK_LOG THUNK_LOG [--cleartype-composite]');
const cleartype = process.argv[4] === '--cleartype-composite';
const c1Sha256 = '795159f7ad89bc5754d43126279b78e426d5d8ef38c1a5a3e85ea03d9861924a';
function readArm(path) {
  const log = readFileSync(path, 'utf8');
  const marker = 'KWFEX_WINE_FONT_PE';
  assert.equal(log.split(marker).length - 1, 1, path + ': PE marker count');
  const m = /KWFEX_WINE_FONT_PE (\{[^\r\n]*\})/.exec(log);
  assert(m, path + ': malformed PE result');
  const { blendHash, blendInk, compositeNs, ctHash, ctInk, ctColor,
    ctBlendSourceHash, ctBlendSourceColor } = JSON.parse(m[1]);
  assert.match(blendHash, /^[a-f0-9]{16}$/, path + ': blend hash');
  assert.notEqual(blendHash, '0000000000000000', path + ': empty blend hash');
  assert(Number.isSafeInteger(blendInk) && blendInk > 0 && blendInk <= 512 * 96, path + ': blend ink');
  assert(Array.isArray(compositeNs) && compositeNs.length === 5 &&
    compositeNs.every(n => Number.isSafeInteger(n) && n > 0), path + ': composite timings');
  let source;
  if (cleartype) {
    assert.match(ctHash, /^[a-f0-9]{16}$/, path + ': ClearType hash');
    assert(Number.isSafeInteger(ctInk) && ctInk > 0 && ctInk <= 512 * 96 &&
      Number.isSafeInteger(ctColor) && ctColor > 0 && ctColor <= ctInk, path + ': ClearType coverage');
    assert.deepEqual([ctBlendSourceHash, ctBlendSourceColor], [ctHash, ctColor], path + ': ClearType blend source');
    source = { ctHash, ctInk, ctColor, ctBlendSourceHash, ctBlendSourceColor };
  }
  return { log, blendHash, blendInk, compositeNs, source };
}

const stock = readArm(process.argv[2]);
const thunk = readArm(process.argv[3]);
assert.deepEqual([thunk.blendHash, thunk.blendInk], [stock.blendHash, stock.blendInk], 'blend parity');
if (cleartype) assert.deepEqual(thunk.source, stock.source, 'ClearType source parity');
assert.doesNotMatch(stock.log, /KDF1_LIVE_COMMIT/);
assert.doesNotMatch(thunk.log, /KDF1_LIVE_ERROR/);
const loader = [...thunk.log.matchAll(/KWFEX_WINE_SAME_LOADER=(\d+)\b/g)].map(m => m[1]);
assert.equal(thunk.log.split('KWFEX_WINE_SAME_LOADER').length - 1, loader.length, 'malformed loader proof');
assert.deepEqual(loader, ['1'], 'expected one shared loader proof');

// Startup can produce unrelated commits. Only the full-size AlphaBlend
// belonging to this probe can establish the requested path.
const lines = thunk.log.split(/\r?\n/).filter(line => line.includes('KDF1_LIVE_COMMIT'));
assert.equal(thunk.log.split('KDF1_LIVE_COMMIT').length - 1, lines.length, 'commit marker count');
const commits = lines.map(line => {
  const m = /KDF1_LIVE_COMMIT (\{[^\r\n]*\})/.exec(line);
  assert(m, 'malformed KDF1 commit');
  return JSON.parse(m[1]);
});
const matches = commits.filter(c => c.driverOp === 2 && c.dstWidth === 512 && c.dstHeight === 96);
// One warmup and five timed draws each perform a complete linked blend.
assert.equal(matches.length, 6, 'expected six 512x96 AlphaBlend commits');
for (const c of matches) {
  assert.deepEqual([c.constAlpha, c.alphaFormat, c.selfCopy], [220, 0, false], 'blend parameters');
  assert.equal(c.pixelProvider, 'c1_llvm_auto_fastmem');
  assert.equal(c.c1Sha256, c1Sha256, 'C1 module digest');
  assert.deepEqual([c.captured, c.linked, c.requestCount, c.batches, c.pixelCalls],
    [true, true, 1, 1, 1], 'expected one completed linked pixel call');
}
const c = matches[0];
console.log(JSON.stringify({ scope: 'Wine FreeType and KDF1 AlphaBlend', parity: true,
  blendHash: thunk.blendHash, blendInk: thunk.blendInk, sameLoader: true,
  ...(cleartype ? { cleartype: thunk.source } : {}),
  stockNs: stock.compositeNs, thunkNs: thunk.compositeNs, commitCount: matches.length,
  commit: { width: c.dstWidth, height: c.dstHeight, constAlpha: c.constAlpha, alphaFormat: c.alphaFormat,
    pixelCalls: c.pixelCalls, pixelProvider: c.pixelProvider, c1Sha256: c.c1Sha256 } }));

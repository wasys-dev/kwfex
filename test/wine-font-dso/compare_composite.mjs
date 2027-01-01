// SPDX-License-Identifier: MIT
// Usage: node compare_composite.mjs AB_COMBINED_JSON BA_COMBINED_JSON
import assert from 'node:assert/strict';
import { readFileSync, realpathSync } from 'node:fs';

const paths = process.argv.slice(2);
assert.equal(paths.length, 2, 'usage: node compare_composite.mjs AB_COMBINED_JSON BA_COMBINED_JSON');
assert.notEqual(realpathSync(paths[0]), realpathSync(paths[1]), 'AB and BA must be distinct files');
const c1Sha256 = '795159f7ad89bc5754d43126279b78e426d5d8ef38c1a5a3e85ea03d9861924a';

function readCombined(path) {
  const data = JSON.parse(readFileSync(path, 'utf8'));
  assert(data && typeof data === 'object' && !Array.isArray(data), path + ': result');
  assert.equal(data.scope, 'Wine FreeType and KDF1 AlphaBlend', path + ': scope');
  assert.equal(data.parity, true, path + ': image parity');
  assert.equal(data.sameLoader, true, path + ': same loader');
  assert.match(data.blendHash, /^[a-f0-9]{16}$/, path + ': blend hash');
  assert.notEqual(data.blendHash, '0000000000000000', path + ': empty blend hash');
  assert(Number.isSafeInteger(data.blendInk) && data.blendInk > 0 && data.blendInk <= 512 * 96,
    path + ': blend ink');
  assert.equal(data.commitCount, 6, path + ': expected warmup and five timed commits');
  assert(data.commit && typeof data.commit === 'object', path + ': commit');
  const c = data.commit;
  assert.deepEqual([c.width, c.height, c.constAlpha, c.alphaFormat, c.pixelCalls, c.pixelProvider, c.c1Sha256],
    [512, 96, 220, 0, 1, 'c1_llvm_auto_fastmem', c1Sha256], path + ': commit evidence');
  for (const key of ['stockNs', 'thunkNs'])
    assert(Array.isArray(data[key]) && data[key].length === 5 &&
      data[key].every(n => Number.isSafeInteger(n) && n > 0), path + ': ' + key);
  return data;
}

const ab = readCombined(paths[0]), ba = readCombined(paths[1]);
assert.deepEqual([ab.blendHash, ab.blendInk], [ba.blendHash, ba.blendInk], 'image parity across orders');
assert.deepEqual(ab.commit, ba.commit, 'commit evidence across orders');

function summarize(data) {
  const sample = rawNs => {
    const sorted = [...rawNs].sort((a, b) => a - b);
    return { rawNs, medianNs: sorted[2], rangeNs: [sorted[0], sorted[4]] };
  };
  const stock = sample(data.stockNs), thunk = sample(data.thunkNs);
  return { stock, thunk, stockOverThunk: stock.medianNs / thunk.medianNs };
}

console.log(JSON.stringify({
  scope: 'PE QPC: ExtTextOutW + AlphaBlend + flush combined; individual API times are not measured',
  interpretation: 'Descriptive only; one order or one win does not establish a speedup.',
  parity: true, blendHash: ab.blendHash, blendInk: ab.blendInk, sameLoader: true,
  commitCount: ab.commitCount, commit: ab.commit,
  orders: { AB: summarize(ab), BA: summarize(ba) },
}));

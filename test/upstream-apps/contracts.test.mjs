// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';

const workflow = await readFile(new URL('../../.github/workflows/upstream-apps.yml', import.meta.url), 'utf8');
const driver = await readFile(new URL('prepare-manifest.mjs', import.meta.url), 'utf8');

test('workflow uses same-repository Actions read and always boots real profiles', () => {
  assert.match(workflow, /permissions:\n  actions: read\n  contents: read/);
  assert.match(workflow, /pull_request:/);
  assert.match(workflow, /workflow_dispatch:/);
  assert.match(workflow, /name: Boot Python, Node, npm, and the exact shutdown oracle on all profiles/);
  assert.doesNotMatch(workflow, /KWFEX_ACTIONS_READ_TOKEN/);
  assert.doesNotMatch(workflow, /inputs\.live_boot/);
});

test('workflow pins the verified external artifacts and Z3 app staging inputs', () => {
  for (const value of [
    '18229420799', '18229050378', '52721160423', '37096cd056ac4040ec8dd4d70ff7c4178e9e3067',
    '440cc3f00e57f0bb2fae3d1076802490dfa5684e',
    'f95aa203c72b21c4af332d4f66c79f3ec852d3ca',
    '3aa13b15fb25da369d3ce861cd1b6f6ae491624d',
    '--add-dev-console', '--require-libz', 'type=local,dest=$base/rootfs',
  ]) assert.ok(workflow.includes(value), `workflow is missing pin or requirement ${value}`);
  assert.doesNotMatch(workflow, /stock-comparison|stock upstream/);
  assert.doesNotMatch(workflow, /--require-oci/);
  assert.doesNotMatch(workflow, /artifact name:.*:/i);
});

test('manifest driver verifies all three kernel digests and preserves the exact halt contract', () => {
  for (const value of [
    'bb1a247ea585e811466875edc196c85caa50f32b0524929111aec37f90686505',
    'fc46eee8279813e4cf787534b37ba16bdee1ef7e4ebac19691129d2d78f83b24',
    'd5e78d8ce048288db84de0ac8a79e54238c53fa89e0be4279ac979751b13a512',
    "mode: 'external-coverage'", "kind: 'halt'", "reason: 'halt'", 'C3_GUEST_POWERDOWN',
  ]) assert.ok(driver.includes(value), `manifest driver is missing ${value}`);
  assert.match(driver, /3aa13b15fb25da369d3ce861cd1b6f6ae491624d/);
});

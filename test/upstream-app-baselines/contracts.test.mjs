// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';

const workflow = await readFile(new URL('../../.github/workflows/upstream-app-baselines.yml', import.meta.url), 'utf8');
const prepare = await readFile(new URL('prepare-manifest.mjs', import.meta.url), 'utf8');
const runner = await readFile(new URL('run.mjs', import.meta.url), 'utf8');
const init = await readFile(new URL('guest/init', import.meta.url), 'utf8');
const tarWorkload = await readFile(new URL('guest/tar-gzip-cli.mjs', import.meta.url), 'utf8');
const nodeWorkload = await readFile(new URL('guest/node-zlib-npm-pack.mjs', import.meta.url), 'utf8');
const pythonWorkload = await readFile(new URL('guest/python-sqlite-tarfile.py', import.meta.url), 'utf8');

test('workflow is isolated and uses same-repository Actions read for pinned kernels', () => {
  assert.match(workflow, /permissions:\n  actions: read\n  contents: read/);
  assert.match(workflow, /pull_request:/);
  assert.match(workflow, /workflow_dispatch:/);
  assert.match(workflow, /repository: wasys-dev\/wasys/);
  assert.match(workflow, /a00995467e5579b824d5f0f36000e07b3065b331/);
  assert.match(workflow, /repository: pithings\/unkernel/);
  assert.match(workflow, /3aa13b15fb25da369d3ce861cd1b6f6ae491624d/);
  assert.match(workflow, /18229420799/);
  assert.match(workflow, /--add-dev-console/);
  assert.doesNotMatch(workflow, /KWFEX_ACTIONS_READ_TOKEN|codex\/kwemu-zstream/);
  assert.doesNotMatch(workflow, /artifact name:.*:/i);
});

test('kernel pins and truthfully named profiles are verified', () => {
  for (const value of [
    'bb1a247ea585e811466875edc196c85caa50f32b0524929111aec37f90686505',
    'fc46eee8279813e4cf787534b37ba16bdee1ef7e4ebac19691129d2d78f83b24',
    'd5e78d8ce048288db84de0ac8a79e54238c53fa89e0be4279ac979751b13a512',
    "label: 'UP64'", "label: 'UP32'", "label: 'SMP32'",
  ]) assert.ok(prepare.includes(value), 'manifest preparation omits ' + value);
  assert.doesNotMatch(runner, /cpu:\s*profile\.archive|stock-vs-external|stock comparison/i);
  assert.match(runner, /exit\.code === 0 && exit\.kind === 'halt' && exit\.reason === 'halt'/);
  assert.match(runner, /C3_GUEST_POWERDOWN/);
  assert.match(runner, /outputDigests/);
  assert.doesNotMatch(runner, /stock-vs-external|stock comparison/i);
});

test('seven workload phases require deterministic round-trip and cold/warm output', () => {
  assert.match(tarWorkload, /-czf/);
  assert.match(tarWorkload, /-tzf/);
  assert.match(tarWorkload, /-xzf/);
  assert.match(nodeWorkload, /node-startup/);
  assert.match(nodeWorkload, /process\.stdout\.write\("OK\\\\n"\)/);
  assert.match(nodeWorkload, /createGzip/);
  assert.match(nodeWorkload, /createGunzip/);
  assert.match(nodeWorkload, /createUnzip/);
  assert.match(nodeWorkload, /deflateRawSync/);
  assert.match(nodeWorkload, /inflateRawSync/);
  assert.match(nodeWorkload, /1024 \* 1024/);
  assert.match(nodeWorkload, /npm-startup/);
  assert.match(nodeWorkload, /'pack', '--offline'/);
  assert.match(nodeWorkload, /tar-extract/);
  assert.match(nodeWorkload, /\['-xzf', packPath, '-C', extracted\]/);
  assert.match(runner, /markerLines\.length, 14/);
  for (const workload of [
    'node-startup', 'node-zlib-inproc', 'npm-startup', 'npm-pack', 'tar-extract',
  ]) assert.match(runner, new RegExp("'" + workload + "'"));
  assert.match(pythonWorkload, /range\(2000\)/);
  assert.match(pythonWorkload, /journal_mode=WAL/);
  assert.match(pythonWorkload, /9295731/);
  assert.match(pythonWorkload, /EXPLAIN QUERY PLAN/);
  assert.match(pythonWorkload, /integrity_check/);
  assert.match(pythonWorkload, /tarfile\.open/);
  assert.match(init, /for phase in cold warm/);
  assert.match(init, /C3_GUEST_POWERDOWN/);
});

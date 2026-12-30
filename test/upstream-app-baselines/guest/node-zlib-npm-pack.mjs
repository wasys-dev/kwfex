// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {createGunzip, createGzip, createUnzip, deflateRawSync, inflateRawSync} from 'node:zlib';
import {mkdir, mkdtemp, readFile, readdir, rm, utimes, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {performance} from 'node:perf_hooks';
import {Readable} from 'node:stream';

const phase = process.argv[2];
assert.ok(phase === 'cold' || phase === 'warm');
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const report = (workload, elapsedMs, digest, details = '') => {
  process.stdout.write('C3_BASELINE_OK workload=' + workload + ' phase=' + phase +
    ' elapsed_ms=' + Number(elapsedMs.toFixed(3)) + ' sha256=' + digest + details + '\n');
};

const startupStart = performance.now();
const startupOutput = execFileSync('node', ['-e', 'process.stdout.write("OK\\n")'], {
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'pipe'],
});
const startupElapsed = performance.now() - startupStart;
assert.equal(startupOutput, 'OK\n');
report('node-startup', startupElapsed, sha(Buffer.from(startupOutput)), ' marker=OK');

const root = await mkdtemp(path.join(os.tmpdir(), 'c3-node-zlib-npm-'));
try {
  const payload = Buffer.alloc(1024 * 1024);
  for (let index = 0; index < payload.length; index++) {
    payload[index] = (index * 73 + (index >>> 7) + 19) & 255;
  }
  const payloadSha = sha(payload);
  const collect = async (stream) => {
    const chunks = [];
    for await (const chunk of stream) chunks.push(Buffer.from(chunk));
    return Buffer.concat(chunks);
  };

  const zlibStart = performance.now();
  const gzipBytes = await collect(Readable.from([payload]).pipe(createGzip({level: 6})));
  const gunzipBytes = await collect(Readable.from([gzipBytes]).pipe(createGunzip()));
  const unzipBytes = await collect(Readable.from([gzipBytes]).pipe(createUnzip()));
  assert.deepEqual(gunzipBytes, payload);
  assert.deepEqual(unzipBytes, payload);
  const rawCompressed = deflateRawSync(payload, {level: 6});
  const rawInflated = inflateRawSync(rawCompressed);
  assert.deepEqual(rawInflated, payload);
  const gunzipSha = sha(gunzipBytes);
  const unzipSha = sha(unzipBytes);
  const rawInflatedSha = sha(rawInflated);
  const rawSha = sha(rawCompressed);
  const zlibElapsed = performance.now() - zlibStart;
  const zlibOutputSha = sha(Buffer.from([
    payloadSha, gunzipSha, unzipSha, rawInflatedSha,
  ].join('\n') + '\n'));
  report('node-zlib-inproc', zlibElapsed, zlibOutputSha,
    ' payload_sha256=' + payloadSha + ' gunzip_sha256=' + gunzipSha +
    ' unzip_sha256=' + unzipSha + ' raw_sha256=' + rawSha +
    ' payload_bytes=' + payload.length + ' unzip_autodetect=true');

  const npmStart = performance.now();
  const npmVersion = execFileSync('npm', ['-v'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
  const npmElapsed = performance.now() - npmStart;
  assert.match(npmVersion, /^\d+\.\d+\.\d+(?:[-+].*)?$/);
  report('npm-startup', npmElapsed, sha(Buffer.from(npmVersion + '\n')), ' npm=' + npmVersion);

  const packageDir = path.join(root, 'fixture');
  const destination = path.join(root, 'packed');
  const extracted = path.join(root, 'extracted');
  await mkdir(packageDir);
  await mkdir(destination);
  await mkdir(extracted);
  const packageJson = Buffer.from('{"name":"c3-baseline-fixture","version":"1.0.0","files":["index.js"]}\n');
  const moduleBytes = Buffer.from('module.exports = Object.freeze({ name: "c3", value: 42 });\n');
  await writeFile(path.join(packageDir, 'package.json'), packageJson);
  await writeFile(path.join(packageDir, 'index.js'), moduleBytes);
  await utimes(path.join(packageDir, 'package.json'), 0, 0);
  await utimes(path.join(packageDir, 'index.js'), 0, 0);
  const loadedModule = createRequire(import.meta.url)(path.join(packageDir, 'index.js'));
  assert.deepEqual(loadedModule, {name: 'c3', value: 42});

  const npmPackStart = performance.now();
  execFileSync('npm', [
    'pack', '--offline', '--ignore-scripts', '--pack-destination', destination, packageDir,
  ], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: {
    ...process.env,
    npm_config_update_notifier: 'false',
    npm_config_fund: 'false',
    npm_config_audit: 'false',
  }});
  const npmPackElapsed = performance.now() - npmPackStart;
  const packPath = path.join(destination, 'c3-baseline-fixture-1.0.0.tgz');
  const packSha = sha(await readFile(packPath));
  report('npm-pack', npmPackElapsed, packSha,
    ' archive_sha256=' + packSha + ' module_value=' + loadedModule.value);

  const extractStart = performance.now();
  execFileSync('tar', ['-xzf', packPath, '-C', extracted], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const extractedPackage = path.join(extracted, 'package');
  const extractedNames = (await readdir(extractedPackage)).sort();
  assert.deepEqual(extractedNames, ['index.js', 'package.json']);
  const extractedModuleBytes = await readFile(path.join(extractedPackage, 'index.js'));
  const extractedPackageJson = await readFile(path.join(extractedPackage, 'package.json'));
  assert.deepEqual(extractedModuleBytes, moduleBytes);
  assert.deepEqual(extractedPackageJson, packageJson);
  const unpackedModule = createRequire(import.meta.url)(path.join(extractedPackage, 'index.js'));
  assert.deepEqual(unpackedModule, {name: 'c3', value: 42});
  const extractedSha = sha(Buffer.from([
    'package/index.js\0' + extractedModuleBytes.length + '\0' + sha(extractedModuleBytes),
    'package/package.json\0' + extractedPackageJson.length + '\0' + sha(extractedPackageJson),
  ].sort().join('\n') + '\n'));
  const extractElapsed = performance.now() - extractStart;
  report('tar-extract', extractElapsed, extractedSha,
    ' archive_sha256=' + packSha + ' files=2 module_value=' + unpackedModule.value);
} finally {
  await rm(root, {recursive: true, force: true});
}

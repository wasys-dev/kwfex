// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {createReadStream, createWriteStream} from 'node:fs';
import {createRequire} from 'node:module';
import {createGunzip, createGzip, deflateRawSync, inflateRawSync} from 'node:zlib';
import {mkdtemp, mkdir, readFile, rm, utimes, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {performance} from 'node:perf_hooks';
import {Readable} from 'node:stream';
import {pipeline} from 'node:stream/promises';

const phase = process.argv[2];
assert.ok(phase === 'cold' || phase === 'warm');
const start = performance.now();
const root = await mkdtemp(path.join(os.tmpdir(), 'c3-node-zlib-npm-'));
const payload = Buffer.alloc(1024 * 1024);
for (let index = 0; index < payload.length; index++) payload[index] = (index * 73 + (index >>> 7) + 19) & 255;
const sha = (bytes) => createHash('sha256').update(bytes).digest('hex');
const payloadSha = sha(payload);
const gzipPath = path.join(root, 'payload.gz');
await pipeline(Readable.from([payload]), createGzip({level: 6}), createWriteStream(gzipPath));
const gunzipPath = path.join(root, 'payload.out');
await pipeline(createReadStream(gzipPath), createGunzip(), createWriteStream(gunzipPath));
assert.deepEqual(await readFile(gunzipPath), payload);
const rawCompressed = deflateRawSync(payload, {level: 6});
assert.deepEqual(inflateRawSync(rawCompressed), payload);

const packageDir = path.join(root, 'fixture');
const destination = path.join(root, 'packed');
await mkdir(packageDir);
await mkdir(destination);
const packageJson = Buffer.from('{"name":"c3-baseline-fixture","version":"1.0.0","files":["index.js"]}\n');
const moduleBytes = Buffer.from('module.exports = Object.freeze({ name: "c3", value: 42 });\n');
await writeFile(path.join(packageDir, 'package.json'), packageJson);
await writeFile(path.join(packageDir, 'index.js'), moduleBytes);
await utimes(path.join(packageDir, 'package.json'), 0, 0);
await utimes(path.join(packageDir, 'index.js'), 0, 0);
const loadedModule = createRequire(import.meta.url)(path.join(packageDir, 'index.js'));
assert.deepEqual(loadedModule, {name: 'c3', value: 42});
execFileSync('npm', [
  'pack', '--offline', '--ignore-scripts', '--pack-destination', destination, packageDir,
], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: {
  ...process.env,
  npm_config_update_notifier: 'false',
  npm_config_fund: 'false',
  npm_config_audit: 'false',
}});
const packName = 'c3-baseline-fixture-1.0.0.tgz';
const packPath = path.join(destination, packName);
const entries = execFileSync('tar', ['-tzf', packPath], {encoding: 'utf8'}).trim().split(/\r?\n/).sort();
assert.deepEqual(entries, ['package/index.js', 'package/package.json']);
const packedModule = execFileSync('tar', ['-xOzf', packPath, 'package/index.js']);
assert.deepEqual(packedModule, moduleBytes);
const npmVersion = execFileSync('npm', ['--version'], {encoding: 'utf8'}).trim();
const packSha = sha(await readFile(packPath));
const outputSha = sha(Buffer.from(payloadSha + '\n' + packSha + '\n' + sha(moduleBytes) + '\n'));
const elapsedMs = Number((performance.now() - start).toFixed(3));
process.stdout.write('C3_BASELINE_OK workload=node-zlib-npm-pack phase=' + phase +
  ' elapsed_ms=' + elapsedMs + ' sha256=' + outputSha +
  ' payload_sha256=' + payloadSha + ' npm_pack_sha256=' + packSha +
  ' npm=' + npmVersion + ' module_value=' + loadedModule.value +
  ' payload_bytes=' + payload.length + '\n');
await rm(root, {recursive: true, force: true});

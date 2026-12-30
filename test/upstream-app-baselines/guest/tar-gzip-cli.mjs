// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdtemp, mkdir, readdir, readFile, rm, utimes, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {performance} from 'node:perf_hooks';

const phase = process.argv[2];
assert.ok(phase === 'cold' || phase === 'warm');
const start = performance.now();
const root = await mkdtemp(path.join(os.tmpdir(), 'c3-tar-gzip-'));
const source = path.join(root, 'source');
const extracted = path.join(root, 'extracted');
const archive = path.join(root, 'fixture.tar.gz');
await mkdir(path.join(source, 'nested'), {recursive: true});
const files = new Map([
  ['alpha.txt', Buffer.from('C3 tar gzip baseline alpha\n')],
  ['nested/beta.bin', Buffer.from(Array.from({length: 8192}, (_, index) => (index * 29 + 7) & 255))],
  ['nested/gamma.json', Buffer.from('{"baseline":"c3","rows":[1,2,3,5,8,13]}\n')],
]);
for (const [relative, bytes] of files) {
  const filename = path.join(source, relative);
  await mkdir(path.dirname(filename), {recursive: true});
  await writeFile(filename, bytes);
  await utimes(filename, 0, 0);
}
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const manifest = [...files].map(([file, bytes]) => file + '\t' + bytes.length + '\t' + hash(bytes)).sort();
const manifestSha = hash(Buffer.from(manifest.join('\n') + '\n'));
execFileSync('tar', [
  '--sort=name', '--mtime=@0', '--owner=0', '--group=0', '--numeric-owner',
  '-czf', archive, '-C', source, '.',
], {stdio: 'pipe'});
const listing = execFileSync('tar', ['-tzf', archive], {encoding: 'utf8'}).trim().split(/\r?\n/);
assert.ok(listing.includes('./alpha.txt'));
assert.ok(listing.includes('./nested/beta.bin'));
assert.ok(listing.includes('./nested/gamma.json'));
await mkdir(extracted);
execFileSync('tar', ['-xzf', archive, '-C', extracted], {stdio: 'pipe'});
for (const [relative, bytes] of files) {
  assert.deepEqual(await readFile(path.join(extracted, relative)), bytes);
}
const extractedFiles = [];
async function walk(directory, prefix = '') {
  for (const entry of await readdir(directory, {withFileTypes: true})) {
    const relative = prefix ? prefix + '/' + entry.name : entry.name;
    if (entry.isDirectory()) await walk(path.join(directory, entry.name), relative);
    else if (entry.isFile()) extractedFiles.push(relative);
  }
}
await walk(extracted);
assert.deepEqual(extractedFiles.sort(), [...files.keys()].sort());
const roundTrip = [];
for (const relative of extractedFiles.sort()) {
  const bytes = await readFile(path.join(extracted, relative));
  roundTrip.push(relative + '\t' + bytes.length + '\t' + hash(bytes));
}
assert.deepEqual(roundTrip, manifest);
const elapsedMs = Number((performance.now() - start).toFixed(3));
process.stdout.write('C3_BASELINE_OK workload=tar-gzip-cli phase=' + phase +
  ' elapsed_ms=' + elapsedMs + ' sha256=' + manifestSha +
  ' files=' + files.size + ' archive_bytes=' + (await readFile(archive)).length + '\n');
await rm(root, {recursive: true, force: true});

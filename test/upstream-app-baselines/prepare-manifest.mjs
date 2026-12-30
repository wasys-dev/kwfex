// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readdir, readFile, writeFile} from 'node:fs/promises';
import path from 'node:path';

const required = (name) => {
  const value = process.env[name];
  assert.ok(value, name + ' must be set');
  return value;
};
const rootfsDir = required('ROOTFS_DIR');
const linuxDir = required('KWFEX_LINUX_DIR');
const runManifest = required('RUN_MANIFEST');
const runId = required('RUN_ID');
const runSha = required('RUN_SHA');
const rootfsArtifactId = required('ROOTFS_ARTIFACT_ID');
assert.match(runId, /^[0-9]+$/);
assert.match(rootfsArtifactId, /^[0-9]+$/);
assert.match(runSha, /^[a-f0-9]{40}$/);

async function filesUnder(root) {
  const files = [];
  async function walk(directory) {
    for (const entry of await readdir(directory, {withFileTypes: true})) {
      const filename = path.join(directory, entry.name);
      if (entry.isDirectory()) await walk(filename);
      else if (entry.isFile()) files.push(filename);
    }
  }
  await walk(root);
  return files;
}
const digest = async (filename) =>
  createHash('sha256').update(await readFile(filename)).digest('hex');
const one = (items, label) => {
  assert.equal(items.length, 1, 'expected one ' + label + ', found ' + items.length);
  return items[0];
};
const allRootfsFiles = await filesUnder(rootfsDir);
const rootfsPath = one(allRootfsFiles.filter((file) => path.basename(file) === 'shared-x86_64.cpio'), 'shared rootfs');
const provenancePath = one(allRootfsFiles.filter((file) => path.basename(file) === 'rootfs.provenance.json'), 'rootfs provenance');
const sumsPath = one(allRootfsFiles.filter((file) => path.basename(file) === 'SHA256SUMS'), 'rootfs digest list');
const rootfsSha = await digest(rootfsPath);
assert.ok((await readFile(sumsPath, 'utf8')).split(/\r?\n/).includes(rootfsSha + '  shared-x86_64.cpio'));
const provenance = JSON.parse(await readFile(provenancePath, 'utf8'));
assert.equal(provenance.arch, 'x86_64');
assert.equal(provenance.loaderProof?.ok, true);
assert.equal(provenance.output?.sha256, rootfsSha);
assert.equal(provenance.baseRootfs?.format, 'directory');

const expected = {
  UP64: 'bb1a247ea585e811466875edc196c85caa50f32b0524929111aec37f90686505',
  UP32: 'fc46eee8279813e4cf787534b37ba16bdee1ef7e4ebac19691129d2d78f83b24',
  SMP32: 'd5e78d8ce048288db84de0ac8a79e54238c53fa89e0be4279ac979751b13a512',
};
const linuxFiles = await filesUnder(linuxDir);
const kernels = {};
for (const [profile, sha] of Object.entries(expected)) {
  kernels[profile] = one(
    await Promise.all(linuxFiles.filter((file) => file.endsWith('.wasm'))
      .map(async (file) => ({file, sha: await digest(file)})))
      .then((items) => items.filter((item) => item.sha === sha).map((item) => item.file)),
    profile + ' pinned kernel',
  );
}
const source = {
  repository: 'wasys-dev/kwfex',
  runId: '52721160423',
  artifactId: '18229420799',
  artifactName: 'upstream-linux-783e2aacf8c2edb39c85f729c1dfa6e6aea4b056',
  commit: '37096cd056ac4040ec8dd4d70ff7c4178e9e3067',
};
const rootfsSource = {
  repository: 'wasys-dev/kwfex',
  runId,
  artifactId: rootfsArtifactId,
  artifactName: 'c3-upstream-app-baselines-rootfs-' + runSha,
  commit: runSha,
};
const profiles = [
  {id: 'up64', label: 'UP64', kernel: kernels.UP64, kernelSha: expected.UP64, cpus: 1, worker: false},
  {id: 'up32', label: 'UP32', kernel: kernels.UP32, kernelSha: expected.UP32, cpus: 1, worker: false},
  {id: 'smp32', label: 'SMP32', kernel: kernels.SMP32, kernelSha: expected.SMP32, cpus: 2, worker: true},
].map((profile) => ({...profile, source: {kernel: source}}));
const manifest = {
  schemaVersion: 1,
  mode: 'unmodified-app-baseline',
  target: {
    repository: 'pithings/unkernel',
    commit: '3aa13b15fb25da369d3ce861cd1b6f6ae491624d',
    abi: 9,
    config: 'CONFIG_WASM_X86=y',
    guestArch: 'x86_64',
    thunkEnabled: false,
    preloads: [],
  },
  staging: {
    repository: 'wasys-dev/wasys',
    commit: 'a00995467e5579b824d5f0f36000e07b3065b331',
    rootfs: {path: rootfsPath, sha256: rootfsSha, provenancePath},
    source: rootfsSource,
  },
  shutdownOracle: {exit: {code: 0, kind: 'halt', reason: 'halt'}, marker: 'C3_GUEST_POWERDOWN'},
  profiles,
};
await writeFile(runManifest, JSON.stringify(manifest, null, 2) + '\n');
process.stdout.write(JSON.stringify({
  rootfsSha256: rootfsSha,
  z3Commit: manifest.staging.commit,
  kernelSha256: expected,
  profiles: profiles.map(({id, label}) => ({id, label})),
}) + '\n');

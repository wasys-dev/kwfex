// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readdir, readFile, writeFile} from 'node:fs/promises';
import path from 'node:path';

const env = (name) => {
  const value = process.env[name];
  assert.ok(value, `${name} must be set`);
  return value;
};
const baseDir = env('C3_BASE_DIR');
const rootfsDir = env('C3_ROOTFS_DIR');
const linuxDir = env('KWFEX_LINUX_DIR');
const cpuDir = env('KWFEX_CPU_DIR');
const runId = env('RUN_ID');
const runSha = env('RUN_SHA');
const baseArtifactId = env('BASE_ARTIFACT_ID');
const rootfsArtifactId = env('ROOTFS_ARTIFACT_ID');
const baseArtifactName = env('BASE_ARTIFACT_NAME');
const rootfsArtifactName = env('ROOTFS_ARTIFACT_NAME');
const outputPath = env('RUN_MANIFEST');

for (const [label, value] of Object.entries({runId, baseArtifactId, rootfsArtifactId})) {
  assert.match(value, /^[0-9]+$/, `${label} must be numeric`);
}
assert.match(runSha, /^[a-f0-9]{40}$/);
for (const [label, value] of Object.entries({baseArtifactName, rootfsArtifactName})) {
  assert.ok(value.length > 0 && !value.includes(':'), `${label} is invalid`);
}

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
const exactlyOne = (values, label) => {
  assert.equal(values.length, 1, `expected exactly one ${label}, found ${values.length}`);
  return values[0];
};

const baseFiles = await filesUnder(baseDir);
const baseImage = exactlyOne(baseFiles.filter((file) => path.basename(file) === 'base-rootfs.tar'),
  'base rootfs archive');
const baseSourcePath = exactlyOne(baseFiles.filter((file) => path.basename(file) === 'base-source.json'),
  'base source record');
const baseSumsPath = exactlyOne(baseFiles.filter((file) => path.basename(file) === 'SHA256SUMS'),
  'base digest list');
const baseSource = JSON.parse(await readFile(baseSourcePath, 'utf8'));
assert.equal(baseSource.schemaVersion, 1);
assert.equal(baseSource.repository, 'wasys-dev/wasys');
assert.equal(baseSource.appCommit, '440cc3f00e57f0bb2fae3d1076802490dfa5684e');
assert.equal(baseSource.z3Commit, 'f95aa203c72b21c4af332d4f66c79f3ec852d3ca');
assert.equal(baseSource.base, 'Alpine 3.21.3 amd64');
assert.equal(baseSource.builderPlatform, 'linux/amd64');

const rootfs = exactlyOne((await filesUnder(rootfsDir))
  .filter((file) => path.basename(file) === 'shared-x86_64.cpio'), 'staged rootfs');
const provenancePath = exactlyOne((await filesUnder(rootfsDir))
  .filter((file) => path.basename(file) === 'rootfs.provenance.json'), 'Z3 stage provenance');
const rootfsSumsPath = exactlyOne((await filesUnder(rootfsDir))
  .filter((file) => path.basename(file) === 'SHA256SUMS'), 'rootfs digest list');
const rootfsSha = await digest(rootfs);
const baseSha = await digest(baseImage);
const baseSourceSha = await digest(baseSourcePath);
const baseSums = (await readFile(baseSumsPath, 'utf8')).split(/\r?\n/);
assert.ok(baseSums.includes(`${baseSha}  base-rootfs.tar`), 'base rootfs digest mismatched SHA256SUMS');
assert.ok(baseSums.includes(`${baseSourceSha}  base-source.json`), 'base source digest mismatched SHA256SUMS');
const rootfsSums = (await readFile(rootfsSumsPath, 'utf8')).split(/\r?\n/);
assert.ok(rootfsSums.includes(`${rootfsSha}  shared-x86_64.cpio`), 'staged rootfs digest mismatched SHA256SUMS');
const provenance = JSON.parse(await readFile(provenancePath, 'utf8'));
assert.equal(provenance.schemaVersion, 2);
assert.equal(provenance.arch, 'x86_64');
assert.equal(provenance.loaderProof?.ok, true);
assert.equal(provenance.output?.sha256, rootfsSha);
assert.equal(provenance.baseRootfs?.format, 'directory');
assert.equal(provenance.baseRootfs?.sha256 ?? null, null);
assert.ok(provenance.baseRootfs?.entryCount > 0, 'staged base rootfs is empty');

const linuxFiles = await filesUnder(linuxDir);
const cpuFiles = await filesUnder(cpuDir);
const kernelPins = {
  up64: 'bb1a247ea585e811466875edc196c85caa50f32b0524929111aec37f90686505',
  up32: 'fc46eee8279813e4cf787534b37ba16bdee1ef7e4ebac19691129d2d78f83b24',
  smp32: 'd5e78d8ce048288db84de0ac8a79e54238c53fa89e0be4279ac979751b13a512',
};
const kernelPath = {};
for (const [profile, expected] of Object.entries(kernelPins)) {
  kernelPath[profile] = exactlyOne(
    await Promise.all(linuxFiles.filter((file) => file.endsWith('.wasm'))
      .map(async (file) => ({file, sha: await digest(file)})))
      .then((items) => items.filter((item) => item.sha === expected).map((item) => item.file)),
    `${profile} pinned kernel`,
  );
}
const archiveFor = (profile) => exactlyOne(cpuFiles.filter((file) => {
  const components = path.relative(cpuDir, file).split(path.sep);
  return path.basename(file) === 'libkwfex.a' && components.includes(profile);
}), `${profile} CPU archive`);
const upArchive = archiveFor('up');
const smpArchive = archiveFor('smp');

const artifactSource = (artifactId, artifactName) => ({
  repository: 'wasys-dev/kwfex',
  runId,
  artifactId,
  artifactName,
  commit: runSha,
});
const kernelSource = {
  repository: 'wasys-dev/kwfex',
  runId: '52721160423',
  artifactId: '18229420799',
  artifactName: 'upstream-linux-783e2aacf8c2edb39c85f729c1dfa6e6aea4b056',
  commit: '37096cd056ac4040ec8dd4d70ff7c4178e9e3067',
};
const cpuSource = {
  repository: 'wasys-dev/kwfex',
  runId: '52721160423',
  artifactId: '18229050378',
  artifactName: 'cpu-abi9-783e2aacf8c2edb39c85f729c1dfa6e6aea4b056',
  commit: '37096cd056ac4040ec8dd4d70ff7c4178e9e3067',
};
const upSha = await digest(upArchive);
const smpSha = await digest(smpArchive);
const profiles = [
  {
    id: 'up64', label: 'UP64', archive: {kind: 'external', path: upArchive, sha256: upSha},
    kernel: {path: kernelPath.up64, sha256: kernelPins.up64}, cpus: 1, worker: false,
    source: {archive: cpuSource, kernel: kernelSource},
  },
  {
    id: 'up32', label: 'UP32', archive: {kind: 'external', path: upArchive, sha256: upSha},
    kernel: {path: kernelPath.up32, sha256: kernelPins.up32}, cpus: 1, worker: false,
    source: {archive: cpuSource, kernel: kernelSource},
  },
  {
    id: 'smp32', label: 'SMP32', archive: {kind: 'external', path: smpArchive, sha256: smpSha},
    kernel: {path: kernelPath.smp32, sha256: kernelPins.smp32}, cpus: 2, worker: true,
    source: {archive: cpuSource, kernel: kernelSource},
  },
];

const manifest = {
  schemaVersion: 2,
  mode: 'external-coverage',
  target: {
    repository: 'pithings/unkernel',
    commit: '3aa13b15fb25da369d3ce861cd1b6f6ae491624d',
    abi: 9,
    config: 'CONFIG_WASM_X86=y',
    guestArch: 'x86_64',
    guardEnabled: false,
    thunkEnabled: false,
  },
  shutdownOracle: {
    exit: {code: 0, kind: 'halt', reason: 'halt'},
    guestPowerdownMarker: 'C3_GUEST_POWERDOWN',
    requiredAppPhases: ['cold', 'warm'],
  },
  rootfs: {
    path: rootfs,
    sha256: rootfsSha,
    provenancePath,
    source: artifactSource(baseArtifactId, baseArtifactName),
    producedBy: artifactSource(rootfsArtifactId, rootfsArtifactName),
  },
  profiles,
};
await writeFile(outputPath, `${JSON.stringify(manifest, null, 2)}\n`);
process.stdout.write(`${JSON.stringify({
  rootfsSha256: rootfsSha,
  baseRootfsArchiveSha256: baseSha,
  kernels: kernelPins,
  cpuArchives: {up: upSha, smp: smpSha},
  profiles: profiles.map(({id, label}) => ({id, label})),
})}\n`);

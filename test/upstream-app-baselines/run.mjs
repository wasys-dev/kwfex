// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdir, readFile, writeFile} from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {performance} from 'node:perf_hooks';

const manifestPath = process.env.RUN_MANIFEST;
const outputDir = process.env.RUN_OUTPUT;
const entry = process.env.C3_UNKERNEL_NODE_ENTRY;
assert.ok(manifestPath && outputDir && entry, 'RUN_MANIFEST, RUN_OUTPUT, and C3_UNKERNEL_NODE_ENTRY are required');
const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
assert.equal(manifest.schemaVersion, 1);
assert.equal(manifest.mode, 'unmodified-app-baseline');
assert.equal(manifest.target.repository, 'pithings/unkernel');
assert.equal(manifest.target.commit, '3aa13b15fb25da369d3ce861cd1b6f6ae491624d');
assert.equal(manifest.target.thunkEnabled, false);
assert.deepEqual(manifest.profiles.map((profile) => profile.label), ['UP64', 'UP32', 'SMP32']);
const {createKernel} = await import(pathToFileURL(entry).href);
assert.equal(typeof createKernel, 'function');
const digest = async (filename) => createHash('sha256').update(await readFile(filename)).digest('hex');
assert.equal(await digest(manifest.staging.rootfs.path), manifest.staging.rootfs.sha256,
  'shared rootfs digest changed before boot');
await mkdir(outputDir, {recursive: true});
const result = {schemaVersion: 1, mode: manifest.mode, target: manifest.target, staging: manifest.staging, profiles: []};
const outputDigests = new Map();
let failed = false;

for (const profile of manifest.profiles) {
  const wallStart = performance.now();
  const serialChunks = [];
  const hostLog = [];
  const decoder = new TextDecoder();
  let boot = null;
  let profileError = null;
  try {
    assert.equal(await digest(profile.kernel), profile.kernelSha, profile.label + ' kernel digest changed');
    const vm = await createKernel({
      kernel: profile.kernel,
      initrd: manifest.staging.rootfs.path,
      cmdline: 'console=hvc0 rdinit=/init',
      memoryMiB: 1536,
      cpus: profile.cpus,
      worker: profile.worker,
      net: false,
      vsock: false,
      log: (message) => hostLog.push(String(message)),
      onOutput: (bytes) => serialChunks.push(decoder.decode(bytes, {stream: true})),
    });
    const exit = await vm.exited;
    serialChunks.push(decoder.decode());
    const serial = serialChunks.join('').replaceAll('\r', '');
    const stats = vm.stats();
    const expectedExit = exit.code === 0 && exit.kind === 'halt' && exit.reason === 'halt';
    boot = {
      exit: {code: exit.code, kind: exit.kind, reason: exit.reason},
      cleanHalt: expectedExit,
      guestPowerdown: /^C3_GUEST_POWERDOWN$/m.test(serial),
      guestIdentity: /^C3_BASELINE_ENV arch=x86_64 alpine=3\.21\.3 python=Python 3\.12\.[0-9]+ node=v22\.[0-9.]+$/m.test(serial),
      workloads: {},
      hostStats: {
        switches: stats.switches,
        idles: stats.idles,
        yields: stats.yields,
        jit: stats.jit ? {
          requested: stats.jit.requested,
          enabled: stats.jit.enabled,
          compiled: stats.jit.compiled,
          live: stats.jit.live,
          freed: stats.jit.freed,
          failed: stats.jit.failed,
        } : null,
      },
      serial,
      hostLog,
    };
    assert.equal(expectedExit, true, profile.label + ' did not produce exact upstream halt tuple');
    assert.equal(boot.guestIdentity, true, profile.label + ' guest identity or app versions mismatched');
    assert.match(serial, /^C3_BASELINE_RESULT=PASS$/m);
    assert.match(serial, /^C3_GUEST_POWERDOWN$/m);
    assert.doesNotMatch(serial, /^C3_BASELINE_(?:SETUP_)?FAIL/m);
    const markerLines = serial.match(/^C3_BASELINE_OK .*$/gm) ?? [];
    assert.equal(markerLines.length, 14, profile.label + ' expected seven cold/warm workload markers');
    const workloadNames = [
      'tar-gzip-cli',
      'node-startup',
      'node-zlib-inproc',
      'npm-startup',
      'npm-pack',
      'tar-extract',
      'python-sqlite-tarfile',
    ];
    const digests = {};
    for (const workload of workloadNames) {
      for (const phase of ['cold', 'warm']) {
        const line = markerLines.find((candidate) =>
          candidate.includes('workload=' + workload + ' ') && candidate.includes('phase=' + phase + ' '));
        assert.ok(line, profile.label + ' missing ' + workload + ' ' + phase);
        const sha = line.match(/\bsha256=([a-f0-9]{64})\b/)?.[1];
        const elapsedMs = Number(line.match(/\belapsed_ms=([0-9.]+)\b/)?.[1]);
        assert.ok(sha, profile.label + ' missing deterministic output digest');
        assert.ok(Number.isFinite(elapsedMs) && elapsedMs >= 0, profile.label + ' invalid workload timing');
        digests[workload] ??= {};
        digests[workload][phase] = {sha256: sha, elapsedMs};
      }
      assert.equal(digests[workload].cold.sha256, digests[workload].warm.sha256,
        profile.label + ' ' + workload + ' cold/warm output mismatch');
      if (outputDigests.has(workload)) {
        assert.equal(digests[workload].cold.sha256, outputDigests.get(workload),
          profile.label + ' ' + workload + ' differs from prior profile');
      } else {
        outputDigests.set(workload, digests[workload].cold.sha256);
      }
    }
    boot.workloads = digests;
  } catch (error) {
    profileError = String(error?.stack ?? error);
    failed = true;
  }
  const row = {
    id: profile.id,
    label: profile.label,
    kernelSha256: profile.kernelSha,
    sharedRootfsSha256: manifest.staging.rootfs.sha256,
    wallMs: Number((performance.now() - wallStart).toFixed(3)),
    process: {rc: profileError === null ? 0 : 1, signal: null, naturalExit: profileError === null},
    shutdownOracle: {
      exit: boot?.exit ?? null,
      guestCleanExit: boot?.cleanHalt === true && boot?.guestPowerdown === true,
      powerdownMarker: boot?.guestPowerdown === true,
    },
    error: profileError,
    boot,
    ok: profileError === null && boot?.cleanHalt === true && boot?.guestPowerdown === true,
  };
  result.profiles.push(row);
  await writeFile(path.join(outputDir, profile.id + '.serial.log'), boot?.serial ?? profileError ?? 'no serial output\n');
  await writeFile(path.join(outputDir, profile.id + '.host.json'), JSON.stringify(row, null, 2) + '\n');
  process.stdout.write(JSON.stringify({
    profile: profile.label,
    ok: row.ok,
    wallMs: row.wallMs,
    exit: boot?.exit ?? null,
    workloads: boot?.workloads ?? null,
    error: profileError,
  }) + '\n');
}
result.allPass = result.profiles.length === 3 && result.profiles.every((profile) => profile.ok);
result.outputParity = Object.fromEntries(outputDigests);
await writeFile(path.join(outputDir, 'run-report.json'), JSON.stringify(result, null, 2) + '\n');
if (!result.allPass || failed) process.exitCode = 1;

// SPDX-License-Identifier: MIT
// Load both hosts before the VM starts. Each preload installs a global host;
// retain both dispatchers and route by the exact wire tag.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync, writeSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

assert.equal(process.env.KWFEX_WINE_VTABLE_ARM, 'upstream_c1');
assert.equal(process.env.KWFEX_WINE_PROFILE, 'up64');
assert.ok(process.env.KWFEX_WINE_C1_DIR && process.env.KWFEX_WINE_C1_WASM,
  'the KPF1 C1 module must be configured');

const c1Path = fileURLToPath(new URL(
  '../../inputs/c1-local/wine-m1-vtable-auto-simd-up64-wp.wasm', import.meta.url));
assert.equal(realpathSync(resolve(process.env.KWFEX_WINE_C1_DIR, process.env.KWFEX_WINE_C1_WASM)),
  realpathSync(c1Path), 'KDF1 and KPF1 must use the same C1 module');

const { createMultiOpResidentDispatcher } = await import(
  '../../inputs/z2/test/wine-win32u-live/abi10_multiop_dispatcher.mjs');
const { createKdf1LinuxDispatch } = await import('../../inputs/driver/kdf1_linux_dispatch.mjs');

await import('../../thunk/fastmem-fex/kwemu-inline/host_dispatch.mjs');
const m2Host = globalThis.__kwfexFastmemHost;
assert.equal(typeof m2Host?.dispatch, 'function', 'M2 host did not install');

await import('../../inputs/z2/test/wine-win32u-live/abi10_vtable_m1_preload.mjs');
const kpfHost = globalThis.__kwfexFastmemHost;
assert.equal(typeof kpfHost?.dispatch, 'function', 'KPF1 host did not install');
assert.notEqual(kpfHost, m2Host);

const c1Bytes = readFileSync(c1Path);
// Keep JSON serialization and I/O outside the PE's QPC measurement. The
// dispatcher creates a fresh event object for each commit.
const maxTargetCommits = 64;
const maxFaultSamples = 8;
const targetCommits = [];
const faultSamples = [];
let faultCount = 0;
let fatalEvent = null;

function emit(event, fields) {
  const line = Buffer.from(event + ' ' + JSON.stringify(fields) + '\n');
  for (let offset = 0; offset < line.length;) {
    const written = writeSync(2, line, offset, line.length - offset);
    if (written <= 0) throw new Error('cannot write KDF1 event');
    offset += written;
  }
}

process.on('exit', () => {
  for (const fields of targetCommits) emit('KDF1_LIVE_COMMIT', fields);
  for (const fields of faultSamples) emit('KDF1_LIVE_PF', fields);
  if (faultCount > faultSamples.length)
    emit('KDF1_LIVE_DIAGNOSTICS', { faultCount, samples: faultSamples.length });
  if (fatalEvent) emit(fatalEvent.event, fatalEvent.fields);
});

const driver = createKdf1LinuxDispatch({
  capturePlans: true, localRects: true, linkSingle: true, reuseSingle: false,
  driverBytes: readFileSync(new URL(
    '../../inputs/driver/kwfex_wine_dibdrv_driver_wasm64.wasm', import.meta.url)),
  c1Bytes,
  c1Sha: createHash('sha256').update(c1Bytes).digest('hex'),
  createMultiOpResidentDispatcher,
  onEvent(event, fields) {
    if (event === 'KDF1_LIVE_COMMIT') {
      if (fields.driverOp === 2 && fields.dstWidth === 512 && fields.dstHeight === 96) {
        if (targetCommits.length >= maxTargetCommits) {
          fatalEvent ??= { event: 'KDF1_LIVE_ERROR', fields: { reason: 'target_commit_buffer_full' } };
          throw new Error('KDF1 target commit buffer full');
        }
        targetCommits.push(fields);
      }
      return;
    }
    if (event === 'KDF1_LIVE_PF') {
      ++faultCount;
      if (faultSamples.length < maxFaultSamples) faultSamples.push(fields);
      return;
    }
    // The driver can catch errors from an event callback. Preserve the first
    // error and rethrow after dispatch so it cannot become a successful run.
    fatalEvent ??= { event, fields };
    if (event !== 'KDF1_LIVE_ERROR') throw new Error('unexpected KDF1 event: ' + event);
  },
});

globalThis.__kwfexFastmemHost = {
  ...kpfHost,
  ...m2Host,
  dispatch(kernel, memory, cpu, op, tag, ...args) {
    if ((op >>> 0) === 1 && tag === 0x4b444631n) {
      if (fatalEvent) throw new Error('KDF1 dispatch previously failed');
      const status = driver.dispatch(kernel, memory, cpu, op, tag, ...args);
      if (fatalEvent) throw new Error('KDF1 dispatch reported an error: ' + fatalEvent.event);
      if (status !== 0n && status !== 1n)
        throw new Error('KDF1 dispatch failed: ' + status);
      return status;
    }
    // WVTBL888 is the envelope tag. KPF1 is inside the primitive record.
    if ((op >>> 0) === 1 && tag === 0x575654424c383838n) {
      const status = kpfHost.dispatch(kernel, memory, cpu, op, tag, ...args);
      if (status !== 0n && status !== 3n)
        throw new Error('KPF1 dispatch failed: ' + status);
      return status;
    }
    // KFT1 and the other M2 host commands retain their original dispatch.
    return m2Host.dispatch(kernel, memory, cpu, op, tag, ...args);
  },
};

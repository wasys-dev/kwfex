// SPDX-License-Identifier: MIT
// Load both hosts before the VM starts. Each preload installs a global host;
// retain both dispatchers and route by the exact wire tag.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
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
const driver = createKdf1LinuxDispatch({
  capturePlans: true, localRects: true,
  driverBytes: readFileSync(new URL(
    '../../inputs/driver/kwfex_wine_dibdrv_driver_wasm64.wasm', import.meta.url)),
  c1Bytes,
  c1Sha: createHash('sha256').update(c1Bytes).digest('hex'),
  createMultiOpResidentDispatcher,
  onEvent(event, fields) {
    process.stderr.write(event + ' ' + JSON.stringify(fields) + '\n');
  },
});

globalThis.__kwfexFastmemHost = {
  ...kpfHost,
  ...m2Host,
  dispatch(kernel, memory, cpu, op, tag, ...args) {
    if ((op >>> 0) === 1 && tag === 0x4b444631n) {
      const status = driver.dispatch(kernel, memory, cpu, op, tag, ...args);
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

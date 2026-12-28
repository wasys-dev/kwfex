// SPDX-License-Identifier: MIT
// Compare the pinned adapter's opt-in AS notification coalescing in one VM.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {createKernel} from 'wasys/unkernel';

const root = process.argv[2];
assert(root);
const read = name => readFileSync(resolve(root, name));
const kernel = await WebAssembly.compile(read('bundle/result/kernel32.wasm'));
const compiler = await WebAssembly.compile(read('bundle/wafex-ci-external/compiler.wasm'));
const initrd = read('assets/initramfs-alpine-rc.cpio');
let instance, memory, vm, serial = '', pending, exit, stage = 'boot';
const decoder = new TextDecoder();
function wake() {
  if (!pending) return;
  const value = pending.test();
  if (!value && !exit) return;
  const p = pending;
  pending = undefined;
  clearTimeout(p.timer);
  if (value) p.resolve(value);
  else p.reject(Error('early_exit'));
}
function waitFor(test, ms) {
  assert(!pending);
  return new Promise((resolve, reject) => {
    const p = {test, resolve, reject};
    pending = p;
    p.timer = setTimeout(() => {
      if (pending === p) pending = undefined;
      reject(Error('timeout'));
    }, ms);
    wake();
  });
}
function readCounters(fn, count) {
  assert.equal(typeof fn, 'function');
  const p = Number(fn()) >>> 0;
  assert(p && p % 8 === 0 && p + count * 8 <= memory.buffer.byteLength);
  const a = Array.from(new BigUint64Array(memory.buffer, p, count), Number);
  assert(a.every(Number.isSafeInteger));
  return a;
}
function counters() {
  const ex = instance.exports;
  const c = readCounters(ex.kwfex_abi10_as_coalesce_stats, 4);
  assert.equal(c[0], 1);
  const f = readCounters(ex.kwfex_abi10_flush_diag, 28);
  const e = vm.executionStats;
  assert(e && Number.isSafeInteger(e.calls));
  return {enabled:c[1], removed:c[2], batches:c[3], asSwitches:f[10],
    polledAsSwitches:f[26], invalidations:f[4], flushAllEvictions:f[0],
    pfnRebindHits:f[6], jitCalls:e.calls};
}
function delta(a, b) {
  return Object.fromEntries(Object.keys(a).filter(k => k !== 'enabled').map(k => [k, b[k] - a[k]]));
}

try {
  const boot = performance.now();
  vm = await createKernel({distro:resolve(root, 'test.ext4'), initrd, memoryMiB:512,
    cpus:1, net:false, vsock:false, jit:true, cmdline:'console=hvc0 rdinit=/init',
    wafexRuntime:{kernel, compiler, mode:'jit'},
    extraImports(imports, k) { instance = k; memory = imports.env.memory; },
    log() {},
    onOutput(data) {
      serial += (typeof data === 'string' ? data : decoder.decode(data, {stream:true})).replaceAll('\r', '');
      if (serial.length > 2 * 1024 * 1024) throw Error('output_limit');
      wake();
    },
  });
  vm.exited.then(r => { exit = {code:r?.code}; wake(); }, () => { exit = {code:null}; wake(); });
  await waitFor(() => /^\/ # /m.test(serial), 90000);
  const bootMs = Number((performance.now() - boot).toFixed(3));
  const set = instance.exports.kwfex_abi10_as_coalesce_set;
  assert.equal(typeof set, 'function');
  assert.equal(counters().enabled, 0);
  stage = 'setup';
  const setup = String.raw`__as_work() {
  __as_i=0
  while [ "$__as_i" -lt 8 ]; do
    __as_value=$(
      printf '%s\n' 'cedar 009' 'birch 004' 'cedar 009' 'oak 007' 'birch 004' |
        LC_ALL=C /bin/busybox sort | LC_ALL=C /bin/busybox uniq |
        LC_ALL=C /bin/busybox awk '{printf "%s:%s;", $1, $2}'
    )
    __as_rc=$?
    [ "$__as_rc" -eq 0 ] && [ "$__as_value" = 'birch:004;cedar:009;oak:007;' ] || return 1
    __as_i=$((__as_i+1))
  done
}
printf 'AS_SWITCH_%s\n' READY`;
  const ready = waitFor(() => serial.includes('\nAS_SWITCH_READY\n'), 10000);
  vm.write(setup + '\n');
  await ready;
  const rows = [];
  for (let round = 0; round <= 4; ++round) {
    // Round zero warms both settings. Alternate the order thereafter.
    for (const policy of round % 2 ? ['on', 'off'] : ['off', 'on']) {
      stage = 'round_' + round + '_' + policy;
      assert.equal(set(policy === 'on' ? 1 : 0), 1);
      const before = counters(), offset = serial.length;
      assert.equal(before.enabled, policy === 'on' ? 1 : 0);
      const end = new RegExp('\\nAS_SWITCH_DONE_' + round + '_' + policy + '_(\\d+)\\n');
      const completed = waitFor(() => end.exec(serial.slice(offset)), 45000);
      const start = performance.now();
      // Format placeholders ensure the terminal echo cannot satisfy the marker.
      vm.write('__as_work; __as_status=$?; printf \'AS_SWITCH_DONE_%s_%s_%s\\n\' ' +
        round + ' ' + policy + ' "$__as_status"\n');
      const match = await completed;
      const elapsedMs = Number((performance.now() - start).toFixed(3));
      assert.equal(Number(match[1]), 0);
      const d = delta(before, counters());
      if (policy === 'off') assert.equal(d.removed, 0);
      rows.push({round, policy, elapsedMs, correct:true, counters:d});
    }
  }
  assert(rows.some(r => r.policy === 'on' && r.counters.removed > 0),
    'no redundant AS switch was coalesced');
  assert.equal(set(0), 1);
  stage = 'shutdown';
  vm.write('sync; poweroff -f\n');
  const result = await waitFor(() => exit, 45000);
  assert.equal(result.code, 0);
  await vm.close();
  assert(vm.compilerClosedClean);
  assert(vm.slotStats && vm.slotStats.active === 0 && vm.slotStats.installed === vm.slotStats.released);
  console.log(JSON.stringify({bootMs, rows:rows.filter(r => r.round !== 0), exit:0, closed:true}));
} catch (error) {
  const category = error?.code === 'ERR_ASSERTION' ? 'assertion' :
    error instanceof WebAssembly.RuntimeError ? 'wasm_trap' :
    error?.message === 'timeout' ? 'timeout' : error?.message === 'early_exit' ? 'early_exit' : 'runtime_error';
  console.error(JSON.stringify({failure:'as_switch_linux', stage, category}));
  if (vm) { try { await vm.close(); } catch {} }
  process.exitCode = 1;
}

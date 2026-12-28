// SPDX-License-Identifier: MIT
// Compare opt-in mapping full-flush rebind in one real Linux VM.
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
  const c = readCounters(ex.kwfex_abi10_mapping_rebind_stats, 8);
  assert.equal(c[0], 1);
  const f = readCounters(ex.kwfex_abi10_flush_diag, 28);
  const backend = readCounters(ex.kwfex_abi10_backend_stats, 32);
  const e = vm.executionStats;
  assert(e && Number.isSafeInteger(e.calls));
  return {enabled:c[1], mmapAll:c[2], mprotectAll:c[3], munmapAll:c[4],
    mmapRange:c[5], mprotectRange:c[6], munmapRange:c[7], asSwitches:f[10],
    polledAsSwitches:f[26], invalidations:f[4], flushAllEvictions:f[0],
    pfnRebindHits:f[6], installs:backend[17], jitCalls:e.calls};
}
function delta(a, b) {
  return Object.fromEntries(Object.keys(a).filter(k => k !== 'enabled').map(k => [k, b[k] - a[k]]));
}
// Existing bounded syscall histogram: the first eight distinct numbers are
// retained, with all later unrepresented events counted in overflow.
function wildcardCounts() {
  const a = readCounters(instance.exports.kwfex_abi10_flush_nr_diag, 51);
  const counts = new Map();
  for (let i = 17; i < 33; i += 2) {
    if (a[i + 1]) counts.set(a[i], a[i + 1]);
  }
  return {counts, overflow:a[33]};
}
function wildcardDelta(a, b) {
  const calls = [];
  for (const [nr, count] of b.counts) {
    const diff = count - (a.counts.get(nr) ?? 0);
    assert(diff >= 0);
    if (diff) calls.push([nr, diff]);
  }
  assert(b.overflow >= a.overflow);
  return {calls:calls.sort((x, y) => y[1] - x[1]), overflow:b.overflow - a.overflow};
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
  const set = instance.exports.kwfex_abi10_mapping_rebind_set;
  assert.equal(typeof set, 'function');
  assert.equal(counters().enabled, 0);
  stage = 'setup';
  const setup = String.raw`__map_work() {
  __map_i=0
  while [ "$__map_i" -lt 8 ]; do
    __map_value=$(
      printf '%s\n' 'cedar 009' 'birch 004' 'cedar 009' 'oak 007' 'birch 004' |
        LC_ALL=C /bin/busybox sort | LC_ALL=C /bin/busybox uniq |
        LC_ALL=C /bin/busybox awk '{printf "%s:%s;", $1, $2}'
    )
    __map_rc=$?
        [ "$__map_rc" -eq 0 ] && [ "$__map_value" = 'birch:004;cedar:009;oak:007;' ] || return 1
    __map_i=$((__map_i+1))
  done
}
printf 'MAP_REBIND_%s\n' READY`;
  const ready = waitFor(() => serial.includes('\nMAP_REBIND_READY\n'), 10000);
  vm.write(setup + '\n');
  await ready;
  // Verify changed code and a fixed-address remap under both policies.
  const fixtures = [];
  for (const policy of ['off', 'on']) {
    stage = 'fixture_' + policy;
    assert.equal(set(policy === 'on' ? 1 : 0), 1);
    const before = counters();
    const offset = serial.length;
    const end = new RegExp('\\nMAP_REBIND_CASE_' + policy + '_(\\d+)\\n');
    const completed = waitFor(() => end.exec(serial.slice(offset)), 45000);
    vm.write('if /map-rebind-fixture; then __map_rc=0; else __map_rc=1; fi; ' +
      'printf \'MAP_REBIND_CASE_%s_%s\\n\' ' + policy + ' "$__map_rc"\n');
    const match = await completed;
    assert.equal(Number(match[1]), 0);
    assert(serial.slice(offset).includes('\nMAP_REBIND_FIXTURE_OK\n'));
    fixtures.push({policy, counters:delta(before, counters())});
  }
  const rows = [];
  for (let round = 0; round <= 4; ++round) {
    // Round zero warms both settings. Alternate the order thereafter.
    for (const policy of round % 2 ? ['on', 'off'] : ['off', 'on']) {
      stage = 'round_' + round + '_' + policy;
      assert.equal(set(policy === 'on' ? 1 : 0), 1);
      const before = counters(), wildBefore = wildcardCounts(), offset = serial.length;
      assert.equal(before.enabled, policy === 'on' ? 1 : 0);
      const end = new RegExp('\\nMAP_REBIND_DONE_' + round + '_' + policy + '_(\\d+)\\n');
      const completed = waitFor(() => end.exec(serial.slice(offset)), 45000);
      const start = performance.now();
      // Format placeholders ensure the terminal echo cannot satisfy the marker.
      vm.write('__map_work; __map_status=$?; printf \'MAP_REBIND_DONE_%s_%s_%s\\n\' ' +
        round + ' ' + policy + ' "$__map_status"\n');
      const match = await completed;
      const elapsedMs = Number((performance.now() - start).toFixed(3));
      assert.equal(Number(match[1]), 0);
      const d = delta(before, counters());
      if (policy === 'off') assert.equal(d.mmapAll + d.mprotectAll + d.munmapAll +
        d.mmapRange + d.mprotectRange + d.munmapRange, 0);
      rows.push({round, policy, elapsedMs, correct:true, counters:d,
        wildcardSyscalls:wildcardDelta(wildBefore, wildcardCounts())});
    }
  }
  assert([...fixtures, ...rows].some(r => r.policy === 'on' && r.counters.mmapAll + r.counters.mprotectAll +
    r.counters.munmapAll + r.counters.mmapRange + r.counters.mprotectRange + r.counters.munmapRange > 0),
    'no mapping invalidation was converted to unbind');
  assert.equal(set(0), 1);
  stage = 'shutdown';
  vm.write('sync; poweroff -f\n');
  const result = await waitFor(() => exit, 45000);
  assert.equal(result.code, 0);
  await vm.close();
  assert(vm.compilerClosedClean);
  assert(vm.slotStats && vm.slotStats.active === 0 && vm.slotStats.installed === vm.slotStats.released);
  console.log(JSON.stringify({bootMs, fixtures, rows:rows.filter(r => r.round !== 0), exit:0, closed:true}));
} catch (error) {
  const category = error?.code === 'ERR_ASSERTION' ? 'assertion' :
    error instanceof WebAssembly.RuntimeError ? 'wasm_trap' :
    error?.message === 'timeout' ? 'timeout' : error?.message === 'early_exit' ? 'early_exit' : 'runtime_error';
  console.error(JSON.stringify({failure:'mapping_rebind_linux', stage, category}));
  if (vm) { try { await vm.close(); } catch {} }
  process.exitCode = 1;
}

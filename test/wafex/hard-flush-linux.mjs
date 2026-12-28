// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {createKernel} from 'wasys/unkernel';

const root = process.argv[2];
assert(root);
const read = path => readFileSync(resolve(root, path));
const kernel = await WebAssembly.compile(read('bundle/result/kernel32.wasm'));
const compiler = await WebAssembly.compile(read('bundle/wafex-ci-external/compiler.wasm'));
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
function counters(fn, n) {
  assert.equal(typeof fn, 'function');
  const ptr = Number(fn()) >>> 0;
  assert(ptr && !(ptr % 8) && ptr + n * 8 <= memory.buffer.byteLength);
  const values = Array.from(new BigUint64Array(memory.buffer, ptr, n), Number);
  assert(values.every(Number.isSafeInteger));
  return values;
}
function sample() {
  const ex = instance.exports;
  const hard = counters(ex.kwfex_abi10_hard_flush_diag, 554);
  const poll = counters(ex.kwfex_abi10_hard_poll_diag, 7);
  assert.equal(hard[0], 3);
  assert.equal(poll[0], 1);
  const flush = counters(ex.kwfex_abi10_flush_diag, 32);
  const backend = counters(ex.kwfex_abi10_backend_stats, 32);
  const redirect = counters(ex.kwfex_abi10_flush_nr_diag, 51);
  const signal14 = counters(ex.kwfex_abi10_signal14_stats, 5);
  const reasons = counters(ex.kwfex_abi10_inv_reason_counts, 9);
  assert.equal(signal14[0], 1);
  const signal = [];
  for (let i = 0; i < 16; i += 2) {
    if (redirect[i + 1]) signal.push([redirect[i], redirect[i + 1]]);
  }
  return {hard, poll, signal14, reasons, evicted:flush[0], invalidated:flush[4],
    rebind:flush[6], installs:backend[17], jit:vm.executionStats.calls,
    redirects:flush[16], signal};
}
function ioctlAudit(hard) {
  const requests = [];
  for (let i = 0; i < 8; ++i) {
    const slot = 537 + 2 * i;
    if (hard[slot + 1]) requests.push([hard[slot], hard[slot + 1]]);
  }
  return {requests, overflow:hard[553]};
}
function diff(a, b) {
  const d = b.hard.map((n, i) => i ? n - a.hard[i] : n);
  const p = b.poll.map((n, i) => i ? n - a.poll[i] : n);
  const s = b.signal14.map((n, i) => i < 2 ? n : n - a.signal14[i]);
  const r = b.reasons.map((n, i) => n - a.reasons[i]);
  assert(d.every(n => n >= 0) && p.every(n => n >= 0));
  assert(r.every(n => n >= 0));
  assert.equal(d[1], d[2] + d[3]);
  const sources = {hostReset:d[4], tlb:d[5], syscallReturn:d[6],
    syscallEntry:d[7], rebindFallback:d[8]};
  const other = d[1] - Object.values(sources).reduce((x, y) => x + y, 0);
  assert(other >= 0);
  const syscallNrs = [];
  for (let nr = 0; nr < 512; ++nr) if (d[18 + nr]) syscallNrs.push([nr, d[18 + nr]]);
  assert.equal(d[6], d[530] + syscallNrs.reduce((x, [, n]) => x + n, 0));
  assert.equal(p[4], p[5] + p[6]);
  assert(s.slice(2).every(n => n >= 0));
  assert.equal(s[2], s[3] + s[4]);
  const signalNrs = b.signal.map(([nr, n]) =>
    [nr, n - (a.signal.find(([old]) => old === nr)?.[1] ?? 0)]).filter(([, n]) => n);
  assert(signalNrs.every(([, n]) => n >= 0));
  const ioctlRequests = [];
  for (let i = 0; i < 8; ++i) {
    const slot = 537 + 2 * i;
    const oldCount = a.hard[slot + 1], newCount = b.hard[slot + 1];
    if (oldCount && newCount) assert.equal(b.hard[slot], a.hard[slot]);
    if (newCount > oldCount) ioctlRequests.push([b.hard[slot], newCount - oldCount]);
  }
  return {hardEvents:d[1], flushAllEvents:d[2], kernelWriteEvents:d[3],
    sources:{...sources, other}, tlbReasons:d.slice(9, 18), syscallNrs,
    syscallOther:d[530], rangeFailures:d.slice(531, 537),
    poll:{slow:p[1], coarseChanges:p[2], overflow:p[3], hardReturned:p[4],
      hardOnChangedEpoch:p[5], hardOnSameEpoch:p[6]},
    flushAllEvictions:b.evicted-a.evicted, invalidations:b.invalidated-a.invalidated,
    pfnRebindHits:b.rebind-a.rebind, installs:b.installs-a.installs, jitCalls:b.jit-a.jit,
    signalRedirects:b.redirects-a.redirects, signalOtherNrs:signalNrs,
    signal14:{enabled:s[1], attempts:s[2], validated:s[3], fallback:s[4]},
    ioctlRequests, ioctlRequestOverflow:b.hard[553]-a.hard[553],
    invalidationReasons:{pureUnbindPgd:r[0], vforkSharedMm:r[1], wait4:r[2],
      kwriteRange:r[3], kwriteWildcard:r[4], rangeUpgrade:r[5],
      unsafePendingWrite:r[6], unknownFull:r[7], execHardFallback:r[8]}};
}
try {
  const start = performance.now();
  vm = await createKernel({distro:resolve(root, 'test.ext4'),
    initrd:read('assets/initramfs-alpine-rc.cpio'), memoryMiB:512, cpus:1,
    net:false, vsock:false, jit:true, cmdline:'console=hvc0 rdinit=/init',
    wafexRuntime:{kernel, compiler, mode:'jit'},
    extraImports(imports, k) { instance = k; memory = imports.env.memory; },
    log() {},
    onOutput(data) {
      serial += (typeof data === 'string' ? data : decoder.decode(data, {stream:true})).replaceAll('\r', '');
      if (serial.length > 2 * 1024 * 1024) throw Error('output_limit');
      wake();
    }});
  vm.exited.then(r => { exit = {code:r?.code}; wake(); }, () => { exit = {code:null}; wake(); });
  await waitFor(() => /^\/ # /m.test(serial), 90000);
  const bootMs = +(performance.now() - start).toFixed(3);
  stage = 'setup';
  const setup = String.raw`__hard_work() {
  __hi=0
  while [ "$__hi" -lt 8 ]; do
    __hv=$(printf '%s\n' 'cedar 009' 'birch 004' 'cedar 009' 'oak 007' 'birch 004' |
      LC_ALL=C /bin/busybox sort | LC_ALL=C /bin/busybox uniq |
      LC_ALL=C /bin/busybox awk '{printf "%s:%s;", $1, $2}')
    __hr=$?
    [ "$__hr" -eq 0 ] && [ "$__hv" = 'birch:004;cedar:009;oak:007;' ] || return 1
    __hi=$((__hi+1))
  done
}
printf 'HARD_FLUSH_%s\n' READY`;
  let ready = waitFor(() => serial.includes('\nHARD_FLUSH_READY\n'), 10000);
  vm.write(setup + '\n');
  await ready;
  const rows = [];
  async function runRow(round, policy, measured) {
    stage = 'round_' + round + '_' + policy;
    assert.equal(instance.exports.kwfex_abi10_signal14_set(policy === 'on' ? 1 : 0), 1);
    const before = sample(), offset = serial.length;
    assert.equal(before.signal14[1], policy === 'on' ? 1 : 0);
    const end = new RegExp('\\nHARD_FLUSH_DONE_' + round + '_' + policy + '_(\\d+)\\n');
    ready = waitFor(() => end.exec(serial.slice(offset)), 45000);
    const start = performance.now();
    vm.write('__hard_work; __hr=$?; printf \'HARD_FLUSH_DONE_%s_%s_%s\\n\' ' +
      round + ' ' + policy + ' "$__hr"\n');
    const match = await ready;
    const elapsedMs = +(performance.now() - start).toFixed(3);
    assert.equal(Number(match[1]), 0);
    const after = sample();
    if (measured) rows.push({round, policy, elapsedMs, correct:true, ...diff(before, after)});
  }
  await runRow('warmup', 'off', false);
  for (let round = 0; round < 5; ++round) {
    for (const policy of round % 2 ? ['off', 'on'] : ['on', 'off'])
      await runRow(round, policy, true);
  }
  assert.equal(rows.filter(r => r.policy === 'on').length, 5);
  assert.equal(rows.filter(r => r.policy === 'off').length, 5);
  const ioctlRequests = ioctlAudit(sample().hard);
  assert.equal(ioctlRequests.overflow, 0, 'ioctl request audit table overflowed');
  assert(rows.some(r => r.policy === 'on' && r.signal14.validated > 0), 'no validated signal return');
  assert(rows.filter(r => r.policy === 'off').every(r => r.signal14.attempts === 0));
  assert.equal(instance.exports.kwfex_abi10_signal14_set(0), 1);
  stage = 'shutdown';
  vm.write('sync; poweroff -f\n');
  assert.equal((await waitFor(() => exit, 45000)).code, 0);
  await vm.close();
  assert(vm.compilerClosedClean);
  assert(vm.slotStats && vm.slotStats.active === 0 && vm.slotStats.installed === vm.slotStats.released);
  console.log(JSON.stringify({bootMs, rows, ioctlRequests, exit:0, closed:true}));
} catch (error) {
  const category = error?.code === 'ERR_ASSERTION' ? 'assertion' :
    error instanceof WebAssembly.RuntimeError ? 'wasm_trap' :
    error?.message === 'timeout' ? 'timeout' : error?.message === 'early_exit' ? 'early_exit' : 'runtime_error';
  console.error(JSON.stringify({failure:'hard_flush_linux', stage, category}));
  if (vm) { try { await vm.close(); } catch {} }
  process.exitCode = 1;
}

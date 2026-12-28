// SPDX-License-Identifier: MIT
// Run inside the disposable Linux comparison consumer. No guest bytes or
// addresses are included in the report.
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {createKernel} from 'wasys/unkernel';
import assert from 'node:assert/strict';

const [root, arm] = process.argv.slice(2);
assert(root && ['baseline', 'candidate'].includes(arm));
const read = name => readFileSync(resolve(root, name));
const pcs = read('fixture-pcs').toString().trim().split('\n').map(s => {
  assert(/^[0-9a-f]+$/i.test(s));
  return BigInt('0x' + s);
});
assert.equal(pcs.length, 3);
const kernel = await WebAssembly.compile(read(arm + '.wasm'));
const compiler = await WebAssembly.compile(read('compiler.wasm'));
const initrd = read('assets/initramfs-alpine-rc.cpio');
const decoder = new TextDecoder();
let serial = '', pending, exitState, kernelRef, memory, vm, stage = 'compile';

function wake() {
  if (!pending) return;
  const value = pending.test();
  if (!value && !exitState) return;
  const p = pending;
  pending = undefined;
  clearTimeout(p.timer);
  if (value) p.resolve(value);
  else p.reject(Error('Linux exited before completion'));
}
function waitFor(test, ms) {
  assert(!pending);
  return new Promise((resolve, reject) => {
    const p = {test, resolve, reject, timer:undefined};
    pending = p;
    p.timer = setTimeout(() => {
      if (pending === p) pending = undefined;
      reject(Error('Linux phase timed out'));
    }, ms);
    wake();
  });
}
function scopeStats() {
  const ex = kernelRef?.exports;
  if (arm === 'baseline') {
    assert.equal(typeof ex?.kwfex_abi10_cir_private_scope_set, 'undefined');
    return null;
  }
  assert.equal(typeof ex?.kwfex_abi10_cir_private_scope_stats, 'function');
  const ptr = Number(ex.kwfex_abi10_cir_private_scope_stats()) >>> 0;
  assert(ptr && ptr % 8 === 0 && ptr + 31 * 8 <= memory.buffer.byteLength);
  const a = Array.from(new BigUint64Array(memory.buffer, ptr, 31), Number);
  assert.equal(a[0], 1);
  assert(a.every(Number.isSafeInteger));
  return a;
}
const fields = ['attempts', 'probes', 'stateRejects', 'shapeRejects', 'pteRejects',
  'linuxMMRejects', 'trackerRejects', 'recheckRejects', 'committedBlocks', 'committedStores'];
const mmFields = ['begin', 'addressSpace', 'vmaMissing', 'notAnonymous', 'vmaFlags',
  'pageTable', 'pteLock', 'pteFlags', 'normalPage', 'notExclusive', 'largeOrKsm',
  'mapcount', 'refcount'];
function mmStats() {
  if (arm === 'baseline') return null;
  const fn = kernelRef?.exports?.kwfex_abi10_cir_private_mm_reasons;
  assert.equal(typeof fn, 'function');
  const ptr = Number(fn()) >>> 0;
  assert(ptr && ptr % 8 === 0 && ptr + 39 * 8 <= memory.buffer.byteLength);
  const a = Array.from(new BigUint64Array(memory.buffer, ptr, 39), Number);
  assert(a.every(Number.isSafeInteger));
  return a;
}
function mmDelta(before, after, index) {
  if (!before || !after) return null;
  return Object.fromEntries(mmFields.map((name, i) => [name, after[index * 13 + i] - before[index * 13 + i]]));
}
function callStats() {
  const fn = kernelRef?.exports?.kwfex_abi10_cir_private_call_stats;
  assert.equal(typeof fn, 'function');
  const ptr = Number(fn()) >>> 0;
  assert(ptr && ptr % 8 === 0 && ptr + 32 <= memory.buffer.byteLength);
  const a = Array.from(new BigUint64Array(memory.buffer, ptr, 4), Number);
  assert.equal(a[0], 1);
  assert(a.every(Number.isSafeInteger));
  return {attempts:a[1], commits:a[2], rejects:a[3]};
}
function scopeDelta(before, after, index) {
  if (!before || !after) return null;
  const start = 1 + 10 * index;
  return Object.fromEntries(fields.map((name, i) => [name, after[start + i] - before[start + i]]));
}
function execution() {
  const e = vm.executionStats;
  assert(e?.stats && e.mode === 'hybrid');
  return {calls:e.calls, blocks:e.stats.blocksExecuted, insns:e.stats.insnsExecuted,
    fallback:e.stats.fallbackJit, promotions:e.stats.promoteRequests,
    // executionStats.calls wraps the linked JIT compiler; the cold bridge
    // invokes the original compiler separately and counts its own calls.
    coldCompiles:e.cold?.compileCalls ?? 0, jitCompiles:e.calls,
    rollbackFailed:e.stats.rollbackFailed};
}
function delta(before, after) {
  return Object.fromEntries(Object.keys(before).map(k => [k, after[k] - before[k]]));
}

try {
  const bootStart = performance.now();
  stage = 'boot';
  vm = await createKernel({
    distro:resolve(root, arm + '.ext4'), initrd, memoryMiB:512, cpus:1,
    net:false, vsock:false, jit:true, cmdline:'console=hvc0 rdinit=/init',
    wafexRuntime:{kernel, compiler, mode:'hybrid'},
    extraImports(imports, k) { kernelRef = k; memory = imports.env.memory; },
    log() {},
    onOutput(data) {
      serial += (typeof data === 'string' ? data : decoder.decode(data, {stream:true})).replaceAll('\r', '');
      if (serial.length > 2 * 1024 * 1024) throw Error('Linux output limit');
      wake();
    },
  });
  vm.exited.then(result => {
    exitState = {code:Number.isInteger(result?.code) && result.code >= 0 && result.code <= 255 ? result.code : null,
      reason:'exit'};
    wake();
  }, error => {
    exitState = {code:null, reason:error instanceof WebAssembly.RuntimeError ? 'wasm_trap' : 'rejected'};
    wake();
  });
  stage = 'prompt';
  await waitFor(() => /^\/ # /m.test(serial), 90000);
  const bootMs = performance.now() - bootStart;
  const ex = kernelRef?.exports;
  stage = 'scope';
  if (arm === 'candidate') {
    assert.equal(typeof ex?.kwfex_abi10_cir_private_scope_set, 'function');
    assert.equal(typeof ex.kwfex_abi10_cir_private_control, 'function');
    assert.equal(ex.kwfex_abi10_cir_private_control(3), 0);
    assert.equal(ex.kwfex_abi10_cir_private_control(1), 1);
    assert.equal(ex.kwfex_abi10_cir_private_scope_set(...pcs), 1);
  }
  scopeStats();
  const rows = [];
  for (let round = 1; round <= 3; ++round) {
    for (const mode of ['p', 's', 'x', 't']) {
      const index = {p:0, s:1, x:2, t:0}[mode];
      stage = 'round_' + round + '_' + mode;
      const beforeScope = scopeStats(), beforeMM = mmStats(), beforeExec = execution(), startOffset = serial.length;
      const done = 'CIR_PRIVATE_DONE_' + mode + '_';
      const waiting = waitFor(() => {
        const tail = serial.slice(startOffset);
        if (tail.includes('\n' + done + '0\n')) return 0 + 1;
        if (tail.includes('\n' + done + '1\n')) return -1;
        return 0;
      }, 45000);
      const start = performance.now();
      // The echo contains format specifiers, never the completed marker.
      vm.write('if /cir-private-fixture ' + mode + "; then printf 'CIR_PRIVATE_DONE_%s_0\\n' " +
        mode + "; else printf 'CIR_PRIVATE_DONE_%s_1\\n' " + mode + '; fi\n');
      const status = await waiting;
      const elapsedMs = Number((performance.now() - start).toFixed(3));
      const tail = serial.slice(startOffset);
      assert.equal(status, 1, 'guest fixture failed');
      assert(tail.includes('\nCIR_PRIVATE_FIXTURE_' + mode.toUpperCase() + '_OK\n'));
      const afterScope = scopeStats(), afterMM = mmStats(), afterExec = execution();
      rows.push({round, mode, elapsedMs, correct:true, exitStatus:0,
        execution:delta(beforeExec, afterExec), scope:scopeDelta(beforeScope, afterScope, index),
        mmRejects:mmDelta(beforeMM, afterMM, index)});
    }
  }
  // Real Alpine userland, using the same fixed pipeline as the Linux perf
  // harness. Compare direct CALL authorization against the original executor.
  const paired = [];
  if (arm === 'candidate') {
    const setup = String.raw`__cir_private_userland() {
  __cir_i=0
  while [ "$__cir_i" -lt 8 ]; do
    __cir_result=$(
      printf '%s\n' 'cedar 009 west' 'cedar 009 west' 'birch 004 east' \
        'acacia 002 north' 'birch 001 west' 'maple 007 south' 'acacia 003 east' \
        'pine 005 north' 'cedar 001 south' 'acacia 010 west' 'cedar 002 east' \
        'acacia 008 south' 'acacia 011 north' 'oak 004 west' |
      LC_ALL=C /bin/busybox awk '$2 + 0 >= 4 { printf "%02d %s\n", $2, $1 }' |
      LC_ALL=C /bin/busybox sort -k1,1n -k2,2 |
      LC_ALL=C /bin/busybox uniq |
      LC_ALL=C /bin/busybox awk '{ total += $1; names = names (NR == 1 ? "" : ",") $2 } END { printf "%d:%d:%s\n", NR, total, names }'
    )
    __cir_status=$?
    [ "$__cir_status" -eq 0 ] && [ "$__cir_result" = '8:58:birch,oak,pine,maple,acacia,cedar,acacia,acacia' ] || return 1
    __cir_i=$((__cir_i+1))
  done
}
printf 'CIR_PRIVATE_USERLAND_%s\n' READY`;
    const ready = waitFor(() => serial.includes('\nCIR_PRIVATE_USERLAND_READY\n'), 10000);
    vm.write(setup + '\n');
    await ready;
    for (let round = 1; round <= 4; ++round) {
      for (const policy of round % 2 ? ['off', 'on'] : ['on', 'off']) {
        stage = 'pair_' + round + '_' + policy;
        assert.equal(ex.kwfex_abi10_cir_private_control(policy === 'on' ? 2 : 0), 1);
        const beforeCall = callStats(), beforeExec = execution(), startOffset = serial.length;
        const end = new RegExp('\\nCIR_PRIVATE_USERLAND_DONE_' + round + '_' + policy + '_(\\d+)\\n');
        const waiting = waitFor(() => end.exec(serial.slice(startOffset)), 45000);
        const start = performance.now();
        vm.write('__cir_private_userland; __cir_rc=$?; printf \'CIR_PRIVATE_USERLAND_DONE_%s_%s_%s\\n\' ' +
          round + ' ' + policy + ' "$__cir_rc"\n');
        const match = await waiting;
        const elapsedMs = Number((performance.now() - start).toFixed(3));
        assert.equal(Number(match[1]), 0);
        const call = delta(beforeCall, callStats());
        if (policy === 'off') assert.equal(call.commits, 0);
        paired.push({round, policy, repetitions:8, elapsedMs, correct:true, exitStatus:0,
          call, execution:delta(beforeExec, execution())});
      }
    }
    assert(paired.filter(r => r.policy === 'on').some(r => r.call.commits > 0),
      'ordinary userland did not commit a direct CALL through CIR');
    assert.equal(ex.kwfex_abi10_cir_private_control(0), 1);
  }
  stage = 'shutdown';
  vm.write('sync; poweroff -f\n');
  const shutdown = await waitFor(() => exitState, 45000);
  assert.equal(shutdown.code, 0);
  await vm.close();
  assert(vm.compilerClosedClean);
  assert(vm.slotStats && vm.slotStats.active === 0 && vm.slotStats.installed === vm.slotStats.released);
  assert(rows.every(r => r.execution.rollbackFailed === 0));
  stage = 'validate';
  const report = {arm, bootMs:Number(bootMs.toFixed(3)), rows, paired, exit:0, closed:true,
    slotStats:vm.slotStats};
  console.log(JSON.stringify(report));
  if (arm === 'candidate') {
    const sum = (mode, key) => rows.filter(r => r.mode === mode).reduce((n, r) => n + r.scope[key], 0);
    assert(sum('p', 'attempts') > 0 && sum('t', 'attempts') > 0 && sum('t', 'committedStores') > 0,
      'pre-touched private positive control did not commit through CIR');
    assert(sum('s', 'attempts') > 0 && sum('s', 'probes') > 0 &&
      sum('s', 'committedStores') === 0 && sum('s', 'linuxMMRejects') + sum('s', 'pteRejects') > 0,
      'shared negative control did not reach a permission rejection');
    assert(sum('x', 'attempts') > 0 && sum('x', 'committedStores') === 0,
      'cross-page negative control did not reject');
  }
} catch (error) {
  // Never print guest output, addresses, or exception text.
  let scope;
  let mmReasons;
  try {
    const raw = arm === 'candidate' && memory && kernelRef?.exports ? scopeStats() : null;
    if (raw) scope = ['p', 's', 'x'].map((_, i) => Object.fromEntries(fields.map(
      (name, j) => [name, raw[1 + 10 * i + j]])));
    const mm = arm === 'candidate' && memory && kernelRef?.exports?.kwfex_abi10_cir_private_mm_reasons
      ? mmStats() : null;
    if (mm) mmReasons = ['p', 's', 'x'].map((_, i) => Object.fromEntries(mmFields.map(
      (name, j) => [name, mm[13 * i + j]])));
  } catch {}
  const category = error?.code === 'ERR_ASSERTION' ? 'assertion'
    : error instanceof WebAssembly.RuntimeError ? 'wasm_trap'
    : error?.message === 'Linux exited before completion' ? 'early_exit'
    : error?.message === 'Linux phase timed out' ? 'timeout' : 'runtime_error';
  const boot = stage === 'boot' || stage === 'prompt' ? {
    outputChars:serial.length, ready:serial.includes('ALPINE_READY'),
    panic:/kernel panic/i.test(serial), oops:/\boops:/i.test(serial),
    illegal:/illegal instruction/i.test(serial), initFailure:/no working init|failed to execute.*init/i.test(serial),
    childOk:serial.includes('ALPINE_CHILD_OK'), childFail:serial.includes('ALPINE_CHILD_FAIL'),
    execFail:serial.includes('ALPINE_RC_EXEC_FAIL'), waitFail:serial.includes('ALPINE_RC_WAIT_FAIL'),
    mountFail:serial.includes('ALPINE_RC_MOUNT_FAIL'), chrootFail:serial.includes('ALPINE_RC_CHROOT_FAIL'),
    powerDown:/reboot: power down/i.test(serial), segfault:/segmentation fault/i.test(serial),
    outputLimit:serial.length > 2 * 1024 * 1024, exit:exitState ?? null,
  } : undefined;
  let writeCounters;
  try {
    const fn = kernelRef?.exports?.kwfex_abi10_cir_private_write_stats;
    if (typeof fn === 'function' && memory) {
      const ptr = Number(fn()) >>> 0;
      if (ptr && ptr % 8 === 0 && ptr + 80 <= memory.buffer.byteLength) {
        const a = Array.from(new BigUint64Array(memory.buffer, ptr, 10), Number);
        if (a[0] === 1 && a.every(Number.isSafeInteger))
          writeCounters = Object.fromEntries(fields.slice(1).map((name, i) => [name, a[i + 1]]));
      }
    }
  } catch {}
  console.error(JSON.stringify({failure:'private_linux', arm, stage, category, ...(boot ? {boot} : {}),
    ...(scope ? {scope} : {}), ...(mmReasons ? {mmReasons} : {}), ...(writeCounters ? {writeCounters} : {})}));
  if (vm) { try { await vm.close(); } catch {} }
  process.exitCode = 1;
}

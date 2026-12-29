// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {createKernel} from 'wasys/unkernel';

const root = process.argv[2];
assert(root);
const read = path => readFileSync(resolve(root, path));
const kernel = await WebAssembly.compile(read('bundle/result/kernel32.wasm'));
const compilerBytes = read('bundle/wafex-ci-external/compiler.wasm');
const compilerSha256 = createHash('sha256').update(compilerBytes).digest('hex');
assert.equal(read('bundle/wafex-ci-external/revisions.txt').toString().trim(),
  '4c694f0b35950bdbdfdeffe6ecf77e0cf94f0b01\n45d877cb8df69df18ad72e17b7a23f3de78dd9ac');
const kernelSha256 = createHash('sha256').update(read('bundle/result/kernel32.wasm')).digest('hex');
const compiler = await WebAssembly.compile(compilerBytes);
let vm, serial = '', pending, exit, stage = 'boot';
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
try {
  const start = performance.now();
  vm = await createKernel({distro:resolve(root, 'test.ext4'),
    initrd:read('assets/initramfs-alpine-rc.cpio'), memoryMiB:512, cpus:1,
    net:false, vsock:false, jit:true, cmdline:'console=hvc0 rdinit=/init',
    wafexRuntime:{kernel, compiler, mode:'jit'},
    log() {},
    onOutput(data) {
      serial += (typeof data === 'string' ? data : decoder.decode(data, {stream:true})).replaceAll('\r', '');
      if (serial.length > 2 * 1024 * 1024) throw Error('output_limit');
      wake();
    }});
  vm.exited.then(r => { exit = {code:r?.code}; wake(); }, () => { exit = {code:null}; wake(); });
  await waitFor(() => /^\/ # /m.test(serial), 90000);
  const bootMs = +(performance.now() - start).toFixed(3);
  stage = 'mount_tmp';
  vm.write("mount -t tmpfs -o size=8m tmpfs /tmp; printf '\\nTMP_%s %s\\n' READY \"$?\"\n");
  const mounted = await waitFor(() => /\nTMP_READY ([0-9]+)\n/.exec(serial), 15000);
  assert.equal(mounted[1], '0', 'need writable file backing for two MAP_SHARED mappings');
  const expected = read('expected.txt').toString().trim().split('\n');
  assert.equal(expected.length, 5);
  const rounds = [];
  for (let round = 1; round <= 2; ++round) {
    stage = 'code_pages_' + round;
    const offset = serial.length;
    const started = performance.now();
    vm.write("/usr/bin/wafex-pages; rc=$?; printf '\\nPAGES_%s %s\\n' DONE \"$rc\"\n");
    const done = await waitFor(() => /\nPAGES_DONE ([0-9]+)\n/.exec(serial.slice(offset)), 100000);
    const lines = serial.slice(offset).split('\n').filter(x => x.startsWith('PAGE_'));
    const row = {round, wallMs:performance.now()-started, rc:Number(done[1]), lines};
    rounds.push(row);
    console.log(JSON.stringify(row));
    if (row.rc) break;
  }
  stage = 'shutdown';
  vm.write('sync; poweroff -f\n');
  assert.equal((await waitFor(() => exit, 45000)).code, 0);
  await vm.close();
  const {installed, released, active} = vm.slotStats;
  console.log(JSON.stringify({bootMs, kernelSha256, compilerSha256, installed, released,
    active, closed:vm.compilerClosedClean, powerDown:serial.includes('reboot: Power down')}));
  assert(serial.includes('reboot: Power down') && vm.compilerClosedClean);
  assert(installed > 0 && active === 0 && released === installed);
  stage = 'compare';
  for (const row of rounds) {
    assert.equal(row.rc, 0);
    assert.deepEqual(row.lines, expected);
  }
  assert.equal(rounds.length, 2);
  console.log('LINUX_CODE_PAGES_PASS default_policy rounds=2');
} catch (error) {
  const category = error?.code === 'ERR_ASSERTION' ? 'assertion' :
    error instanceof WebAssembly.RuntimeError ? 'wasm_trap' :
    error?.message === 'timeout' ? 'timeout' : error?.message === 'early_exit' ? 'early_exit' : 'runtime_error';
  console.error(JSON.stringify({failure:'code_pages', stage, category,
    message:String(error?.message ?? error), exitCode:exit?.code ?? null,
    compilerSha256, serialTail:serial.slice(-2048)}));
  if (vm) { try { await vm.close(); } catch {} }
  process.exitCode = 1;
}

// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {createKernel} from 'wasys/unkernel';
import {createLinkedMemo} from './linked-memo.mjs';

const root = process.argv[2];
const arm = process.argv[3];
assert(['raw', 'memo', 'reuse'].includes(arm));
let memo;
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
// Count calls by exact PC, not by serial arrival time. Two runs may reuse
// virtual addresses, so reset counters before each process is launched.
const calls = new Map();
function hotResults(output) {
  const rows = [];
  for (const match of output.matchAll(/^HOT_(RX|RWX) (0x[0-9a-f]+) (\d+) 7168$/gm)) {
    const pc = BigInt(match[2]);
    assert.equal(pc & 4095n, 0n);
    let requests = 0, emitted = 0, modulesReturned = 0;
    for (let offset = 0n; offset < 15n; ++offset) {
      const rec = calls.get(pc + offset);
      if (rec) {
        requests += rec.requests;
        emitted += rec.emitted;
        modulesReturned += rec.modulesReturned;
      }
    }
    rows.push({mode:match[1], address:match[2], ns:Number(match[3]), requests, emitted, modulesReturned});
  }
  return rows;
}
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
    extraImports(imports) {
      const raw = {...imports.wafex};
      const names = ['compile_snapshot', 'compile_snapshot_2page'];
      const at = pc => {
        const key = BigInt(pc);
        if ((key & 4095n) >= 15n) return null;
        let rec = calls.get(key);
        if (!rec) calls.set(key, rec = {requests:0, emitted:0, modulesReturned:0});
        return rec;
      };
      for (const name of names) {
        const compile = raw[name];
        raw[name] = function(pc, ...args) {
          const result = compile.call(this, pc, ...args);
          const rec = at(pc);
          if (rec && result >= 8) ++rec.emitted;
          return result;
        };
      }
      if (arm !== 'raw') memo = createLinkedMemo(raw, () => imports.env.memory,
        {twoPage:true, branchHints:true, expanded:true, shortBlocks:true, singleStepExactBytes:true});
      imports.wafex = {...(memo?.imports ?? raw)};
      for (const name of names) {
        const dispatch = imports.wafex[name];
        imports.wafex[name] = function(pc, ...args) {
          const result = dispatch.call(this, pc, ...args);
          const rec = at(pc);
          if (rec) {
            ++rec.requests;
            if (result >= 8) ++rec.modulesReturned;
          }
          return result;
        };
      }
    },
    log() {},
    onOutput(data) {
      serial += (typeof data === 'string' ? data : decoder.decode(data, {stream:true})).replaceAll('\r', '');
      if (serial.length > 2 * 1024 * 1024) throw Error('output_limit');
      wake();
    }});
  const reuseProbe = globalThis.__linuxCodePagesReuseProbe;
  assert(reuseProbe, 'pinned host adapter was not loaded');
  assert.equal(reuseProbe.enabled, arm === 'reuse');
  assert(reuseProbe.snapshot().bindings > 0, 'host adapter was not bound');
  vm.exited.then(r => { exit = {code:r?.code}; wake(); }, () => { exit = {code:null}; wake(); });
  await waitFor(() => /^\/ # /m.test(serial), 90000);
  const bootMs = +(performance.now() - start).toFixed(3);
  stage = 'mount_tmp';
  vm.write("mount -t tmpfs -o size=8m tmpfs /tmp; printf '\\nTMP_%s %s\\n' READY \"$?\"\n");
  const mounted = await waitFor(() => /\nTMP_READY ([0-9]+)\n/.exec(serial), 15000);
  assert.equal(mounted[1], '0', 'need writable file backing for two MAP_SHARED mappings');
  const expected = read('expected.txt').toString().trim().split('\n').filter(line => line.startsWith('PAGE_'));
  assert.equal(expected.length, 6);
  const rounds = [];
  for (let round = 1; round <= 2; ++round) {
    stage = 'code_pages_' + round;
    const offset = serial.length;
    const started = performance.now();
    const before = reuseProbe.snapshot();
    calls.clear();
    vm.write("/usr/bin/wafex-pages" + (round === 2 ? " reverse" : "") +
      "; rc=$?; printf '\\nPAGES_%s %s\\n' DONE \"$rc\"\n");
    const done = await waitFor(() => /\nPAGES_DONE ([0-9]+)\n/.exec(serial.slice(offset)), 100000);
    const lines = serial.slice(offset).split('\n').filter(x => x.startsWith('PAGE_'));
    const after = reuseProbe.snapshot();
    const reuse = {};
    for (const key of ['moduleBuilds', 'moduleHits', 'instanceHits', 'instanceMisses',
      'micResetHits', 'micPromotions', 'micFailures']) reuse[key] = after[key] - before[key];
    const row = {arm, round, wallMs:performance.now()-started, rc:Number(done[1]), lines,
      hot:hotResults(serial.slice(offset)), reuse};
    rounds.push(row);
    console.log(JSON.stringify(row));
    if (row.rc) break;
  }
  stage = 'shutdown';
  vm.write('sync; poweroff -f\n');
  assert.equal((await waitFor(() => exit, 45000)).code, 0);
  await vm.close();
  const {installed, released, active} = vm.slotStats;
  const memoHits = memo?.snapshot.hits ?? 0;
  const reuse = reuseProbe.snapshot();
  memo?.snapshot.clear();
  assert.equal(memo?.snapshot.entries ?? 0, 0);
  assert.equal(memo?.snapshot.bytes ?? 0, 0);
  console.log(JSON.stringify({arm, memoHits, bootMs, kernelSha256, compilerSha256, installed, released,
    active, reuse, closed:vm.compilerClosedClean, powerDown:serial.includes('reboot: Power down')}));
  assert(serial.includes('reboot: Power down') && vm.compilerClosedClean);
  assert(installed > 0 && active === 0 && released === installed);
  if (arm === 'reuse') {
    assert(reuse.hosts > 0 && reuse.instanceEnabledHosts === reuse.hosts);
    assert(reuse.clearCalls > 0, 'host did not clear its reuse caches');
    assert.equal(reuse.moduleEntries, 0);
    assert.equal(reuse.moduleBytes, 0);
    assert.equal(reuse.instanceEntries, 0);
    assert(reuse.moduleHits > 0 && reuse.instanceHits > 0, 'reuse did not hit');
    assert(reuse.micResetHits > 0, 'no verified MIC reset hit');
    assert.equal(reuse.micFailures, 0);
  } else {
    assert.equal(reuse.hosts, 0, 'reuse enabled in a control arm');
  }
  stage = 'compare';
  for (const row of rounds) {
    assert.equal(row.rc, 0);
    assert.deepEqual(row.lines, expected);
    assert.deepEqual(row.hot.map(h => h.mode), row.round === 1 ? ['RX', 'RWX'] : ['RWX', 'RX']);
    assert.notEqual(row.hot[0].address, row.hot[1].address);
    assert(row.hot.every(h => h.modulesReturned > 0 && h.requests >= h.modulesReturned &&
      h.modulesReturned >= h.emitted));
    if (arm === 'raw') assert(row.hot.every(h => h.emitted === h.modulesReturned));
    else assert(row.hot.some(h => h.mode === 'RWX' && h.emitted < h.modulesReturned));
    if (arm === 'reuse') {
      assert(row.reuse.moduleHits > 0 && row.reuse.instanceHits > 0,
        'reuse did not hit during round ' + row.round);
    }
  }
  assert.equal(rounds.length, 2);
  console.log('LINUX_CODE_PAGES_PASS pinned_adapter rounds=2', arm);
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

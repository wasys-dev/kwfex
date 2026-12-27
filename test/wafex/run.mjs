// SPDX-License-Identifier: MIT
// Local Node experiment. Never distribute a kernel that accepts this test import.
import {readFileSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';

const {UNKERNEL, KERNEL_INPUTS, WAFEX_CPU, OUT} = process.env;
const mode = process.argv[2] ?? 'normal';
assert(['normal', 'wrong', 'decline', 'reference'].includes(mode));
const sha = x => createHash('sha256').update(x).digest('hex');
const {Kernel} = await import(UNKERNEL + '/js/core/kernel.ts');
const {createKernel} = await import(UNKERNEL + '/js/node.ts');
const initrd = readFileSync(OUT + '/init.cpio');
const reference = readFileSync(KERNEL_INPUTS + '/reference.wasm');
const kernel = mode === 'reference' ? reference : readFileSync(OUT + '/kernel.wasm');
const shape = bytes => WebAssembly.Module.imports(new WebAssembly.Module(bytes))
  .map(i => [i.module,i.name,i.kind].join('.'));
const base = shape(reference);
assert.deepEqual(shape(kernel).sort(), (mode === 'reference' ? base : [...base, 'kwfex_test.compile.function']).sort());
let telemetry, slot, original, table, memory, statsLocation;
let serial = '';
const imports = Kernel.prototype.imports;
const record = {mode, kernel:sha(kernel), initrd:sha(initrd)};
const backend = mode === 'normal' || mode === 'wrong'
  ? await import(WAFEX_CPU + '/snapshot-compiler.mjs') : null;
const compilerBytes = backend && readFileSync(WAFEX_CPU + '/compiler.wasm');
const compiler = backend && new WebAssembly.Module(compilerBytes);
if (compiler) record.compiler = sha(compilerBytes);
Kernel.prototype.imports = function () {
  // The test-only import must be present before instance creation. Stock
  // unkernel's diagnostic for this extra import is expected in the pilot.
  const all = imports.call(this);
  if (mode === 'reference') return all;
  memory = all.env.memory;
  all.kwfex_test.compile = (pc, ptr, n, count, out, capacity) => {
    assert.equal(telemetry, undefined);
    const e = this.exports;
    table = e.__indirect_function_table;
    slot = e.wfx_slot();
    original = table.get(slot);
    statsLocation = Number(e.wfx_stats());
    const input = Buffer.from(new Uint8Array(memory.buffer, Number(ptr), n));
    record.pc = pc.toString(16);
    record.snapshot = input.toString('hex');
    assert.equal(n,21);
    assert.equal(count,6);
    if (mode === 'decline') return 0;
    if (mode === 'wrong') input[14] ^= 4;
    const pages = memory.buffer.byteLength / 65536;
    const {block, telemetry:info} = backend.compileSnapshot(compiler, pc, input, count, pages);
    telemetry = info;
    assert(telemetry.reads>0);
    assert.equal(telemetry.decoded,count);
    assert.equal(telemetry.blocks,1);
    assert.equal(telemetry.postRA,true);
    assert(telemetry.ops>0);
    assert(block.length<=capacity);
    record.block = sha(block);
    writeFileSync(OUT + '/' + mode + '.wasm',block);
    new Uint8Array(memory.buffer,Number(out),block.length).set(block);
    return block.length;
  };
  return all;
};
const vm = await createKernel({
  kernel, initrd, cmdline:'console=hvc0 rdinit=/init', memoryMiB:256, net:false,
  vsock:false, jit:true, onOutput:chunk => {serial += typeof chunk==='string'?chunk:Buffer.from(chunk).toString()},
  log:s=>console.error(s)
});
const exit = await vm.exited;
writeFileSync(OUT + '/' + mode + '.serial',serial);
if (exit.reason !== 'halt') {
  const stats = statsLocation && Array.from(new BigUint64Array(memory.buffer,statsLocation,13),Number);
  const gap = (vm.kernel ?? vm).kwemuStatsPerCpu?.()[0]?.words?.slice(669,676);
  console.error(JSON.stringify({exit,stats,gap}, (_,x) => typeof x === 'bigint' ? Number(x) : x));
}
assert.equal(exit.reason,'halt',serial.slice(-460));
assert.equal(exit.code,0);
assert.equal(serial.includes('WFX_PASS'),mode!=='wrong');
assert.equal(serial.includes('WFX_FAIL'),mode==='wrong');
if (mode !== 'reference') {
  assert(table && original);
  assert.equal(table.get(slot),original);
  const values = Array.from(new BigUint64Array(memory.buffer,statsLocation,13),Number);
  const [entries, matches, size, installs, completed, eax, freed, before, after, written,
         retries, event, faultAddress] = values;
  record.stats = {entries,matches,size,installs,completed,eax,freed,before,after,written,
                  retries,event,faultAddress};
  assert.equal(entries,1 + retries);
  assert.equal(matches,entries);
  if (mode !== 'decline') assert.equal(retries,0);
  if (retries) {
    assert.equal(event,2); // KW_X86_EV_FAULT
    assert.equal(faultAddress,0x402000); // fixture's private page
  }
  const wanted = mode==='decline' ? 0 : 1;
  assert.deepEqual([installs,completed,freed],[wanted,wanted,wanted]);
  if (wanted) {
    assert(before && after && before !== after);
    assert.equal(written,eax);
    const immediate = Buffer.from(record.snapshot,'hex')[14];
    assert.equal(eax,42 << (mode==='wrong' ? immediate ^ 4 : immediate));
  }
}
console.log(JSON.stringify({...record,telemetry, marker:serial.match(/WFX_(PASS|FAIL)/)[0],exit}));

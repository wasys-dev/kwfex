// SPDX-License-Identifier: MIT
// CI gate for the opt-in entry-PC Module cache. No guest, SDK or compiler build
// is needed: these small modules exercise the real Wasm linker and slot table.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createSlotHost} from '../../backends/wafex/wasm/slot_host.mjs';

const str = s => [Buffer.byteLength(s), ...Buffer.from(s)];
const section = (id, bytes) => [id, bytes.length, ...bytes];
function moduleBytes({bound=true, delta=0, type=0x7e, mutable=0, readGlobal=true, badImport=false}={}) {
  const imports = [];
  if (badImport) imports.push(...str('env'), ...str('UnapprovedHelper'), 0, 0);
  if (bound) imports.push(...str('env'), ...str('wafex_entry_pc'), 3, type, mutable);
  const body = [0, ...(bound && readGlobal ? [0x23, 0] : [0x42, 0])];
  if (delta) body.push(0x42, delta, 0x7c); // i64.const delta; i64.add
  body.push(0x0b);
  return Uint8Array.from([
    0,97,115,109,1,0,0,0,
    ...section(1, [1,0x60,0,1,0x7e]),
    ...(imports.length ? section(2, [Number(bound)+Number(badImport), ...imports]) : []),
    ...section(3, [1,0]),
    ...section(7, [1,...str('run'),0,Number(badImport)]),
    ...section(10, [1,body.length,...body]),
  ]);
}
function bind(bytes, pc) {
  const out = new Uint8Array(bytes.length+19);
  out.set(bytes);
  out.set([0,17,8,...Buffer.from('wafex.pc')], bytes.length);
  new DataView(out.buffer).setBigUint64(bytes.length+11, pc, true);
  return out;
}
function setup(options={}) {
  const table = new WebAssembly.Table({element:'anyfunc', initial:2});
  const memory = new WebAssembly.Memory({initial:1});
  const seen = [], bases = [];
  const instantiate = (compiled, base) => {
    seen.push(compiled); bases.push(base);
    const env = base === undefined ? {} : {
      wafex_entry_pc: new WebAssembly.Global({value:'i64', mutable:false}, base),
    };
    return new WebAssembly.Instance(compiled, {env});
  };
  instantiate.supportsEntryPc = true;
  const args = {
    table, memory, slotFns:[0,1], entryPcModules:true,
    instantiateMemoryBlock:()=>{ throw Error('unexpected slow instantiator'); },
    createMemoryBlockInstantiator:()=>instantiate, ...options,
  };
  const host = createSlotHost(args);
  function install(bytes, slot=0) {
    new Uint8Array(memory.buffer).set(bytes, 0);
    return host.imports.kw_host_jit_compile(0, bytes.length, slot, 0);
  }
  const free = slot => host.imports.kw_host_jit_free(slot);
  return {host, table, memory, seen, bases, install, free, args};
}

test('exact normalized bytes share only a Module; each slot binds its own PC', () => {
  const {host, table, seen, bases, install, free} = setup();
  const a=0x400100n, b=0x1234500100n, raw=moduleBytes();
  assert.equal(install(bind(raw,a),0), 0);
  assert.equal(install(bind(raw,b),1), 0);
  assert.equal(seen[0], seen[1]);
  assert.deepEqual(bases, [a,b]);
  assert.notEqual(table.get(0), table.get(1));
  assert.equal(table.get(0)(), a);
  assert.equal(table.get(1)(), b);
  free(0);
  assert.equal(install(bind(moduleBytes({delta:1}),a),0), 0);
  assert.notEqual(seen[2], seen[0]);
  assert.equal(table.get(0)(), a+1n);
  free(0); free(1);
  assert.deepEqual([host.entryPcStats().hits, host.entryPcStats().moved,
    host.entryPcStats().misses, host.entryPcStats().instances], [1,1,2,3]);
  host.assertShutdown();
  assert.deepEqual([host.entryPcStats().closed,host.entryPcStats().entries,host.entryPcStats().held],
    [true,0,0]);
  assert.equal(install(bind(raw,a),0), -1);
  host.dispose();
});

test('capacity stops admission without evicting a previously hot entry', () => {
  const {host, seen, install, free} = setup({entryPcModuleMaxEntries:1});
  const a=0x400000n, first=bind(moduleBytes(),a), other=bind(moduleBytes({delta:1}),a);
  assert.equal(install(first),0); free(0);
  assert.equal(install(other),0); free(0);
  assert.equal(install(first),0); free(0);
  assert.equal(seen[0],seen[2]);
  assert.deepEqual([host.entryPcStats().entries,host.entryPcStats().admissionRejects,
    host.entryPcStats().evictions,host.entryPcStats().hits], [1,1,0,1]);
  host.assertShutdown(); host.dispose();

  const tiny = setup({entryPcModuleMaxBytes:1});
  assert.equal(tiny.install(first),0); tiny.free(0);
  assert.deepEqual([tiny.host.entryPcStats().entries,tiny.host.entryPcStats().admissionRejects], [0,1]);
  tiny.host.assertShutdown(); tiny.host.dispose();
});

test('bad binding, wrong imports and incompatible global types fail before admission', () => {
  const {host, table, install} = setup();
  const pc=0x400000n, raw=moduleBytes(), good=bind(raw,pc);
  const truncated=good.subarray(0,good.length-1);
  const extra=Uint8Array.from([...good,0,1,0]);
  const duplicate=Uint8Array.from([...good,...good.subarray(good.length-19)]);
  const wrongName=Uint8Array.from(good); wrongName[wrongName.length-9]^=1;
  for (const bytes of [raw,truncated,extra,duplicate,wrongName,bind(raw,0n),bind(raw,1n<<47n),
      bind(moduleBytes({bound:false}),pc),
      bind(moduleBytes({type:0x7f,readGlobal:false}),pc),
      bind(moduleBytes({mutable:1}),pc)]) {
    assert.equal(install(bytes),-1);
    assert.equal(table.get(0),null);
    assert.equal(host.entryPcStats().entries,0);
  }
  const plain=moduleBytes({bound:false});
  assert.equal(install(plain),0);
  assert.equal(table.get(0)(),0n);
  host.imports.kw_host_jit_free(0);
  assert.equal(host.entryPcStats().plain,1);
  host.assertShutdown(); host.dispose();

  const guarded=setup({general:true,validateImports:true});
  assert.equal(guarded.install(bind(moduleBytes({badImport:true}),pc)),-1);
  assert.match(guarded.host.errors.at(-1), /not an approved/);
  assert.equal(guarded.host.entryPcStats().entries,0);
  guarded.host.assertShutdown(); guarded.host.dispose();
});

test('the old or slow instantiator and double caching are rejected', () => {
  assert.throws(()=>setup({moduleCache:true}), /dedicated fast instantiator/);
  assert.throws(()=>setup({fastInstantiate:false}), /dedicated fast instantiator/);
  assert.throws(()=>setup({createMemoryBlockInstantiator:()=>()=>null}), /typed entry PC/);
  assert.throws(()=>setup({entryPcModules:'yes'}), /must be a boolean/);
});

function frameTag(bytes,pc) {
  const tagged=bind(bytes,pc);
  tagged.set([102,112],bytes.length+9); // wafex.fp
  return tagged;
}

test('frame entry is opt-in, host-local and unaffected by freeing another slot', () => {
  const a=0x400100n, b=0x1234500100n, raw=moduleBytes({bound:false,delta:5});
  const off=setup({reuseInstances:true});
  assert.equal(off.install(frameTag(raw,a)), -1);
  off.host.assertShutdown(); off.host.dispose();
  const one=setup({framePc:true,reuseInstances:true});
  const two=setup({framePc:true,reuseInstances:true});
  assert.equal(one.install(frameTag(raw,a)),0);
  assert.equal(one.install(frameTag(raw,b),1),0);
  assert.equal(two.install(frameTag(raw,b)),0);
  assert.equal(one.seen.length,1);
  assert.deepEqual(one.bases,[undefined]);
  assert.equal(one.table.get(0),one.table.get(1));
  assert.notEqual(one.table.get(1),two.table.get(0));
  one.free(0);
  assert.equal(one.table.get(1)(),5n);
  assert.equal(one.host.entryPcStats().movedReuse,1);
  assert.equal(one.host.entryPcStats().retained,1);
  one.free(1); two.free(0);
  for (const {host} of [one,two]) {
    host.assertShutdown();
    assert.equal(host.entryPcStats().retained,0);
    host.dispose();
  }
});

test('immutable globals never follow a different PC; module state is not shared', () => {
  const {host, seen, table, install, free}=setup({framePc:true,reuseInstances:true});
  const a=0x400100n, b=0x1234500100n;
  assert.equal(install(frameTag(moduleBytes(),a)), -1);
  for (const pc of [a,b,a]) {
    assert.equal(install(bind(moduleBytes(),pc)),0);
    assert.equal(table.get(0)(),pc);
    free(0);
  }
  assert.equal(seen.length,2);
  assert.equal(host.entryPcStats().movedReuse,0);
  assert.equal(host.entryPcStats().reused,1);
  // A private mutable global is enough to preclude instance sharing.
  const globals=section(6,[1,0x7f,1,0x41,0,0x0b]);
  const raw=moduleBytes({bound:false});
  const at=8+7+4; // header, type, function
  const stateful=Uint8Array.from([...raw.slice(0,at),...globals,...raw.slice(at)]);
  assert.equal(install(frameTag(stateful,a)),0);
  assert.equal(install(frameTag(stateful,b),1),0);
  assert.notEqual(table.get(0),table.get(1));
  assert.equal(host.entryPcStats().stateful,1);
  assert.equal(seen.length,4);
  free(0); free(1);
  host.assertShutdown(); host.dispose();
});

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
  const memory = options.memory ?? new WebAssembly.Memory({initial:1});
  const seen = [], bases = [];
  const instantiate = (compiled, base) => {
    seen.push(compiled); bases.push(base);
    const env = {memory, ...options.runtime};
    if (base !== undefined)
      env.wafex_entry_pc = new WebAssembly.Global({value:'i64', mutable:false}, base);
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

// The plain fallback is a separate namespace. A Module may be shared, but
// each installation always gets its own Instance, including stateful modules.
test('plain exact modules are opt-in and never share instances', () => {
  assert.throws(()=>setup({entryPcModules:false,plainExactModules:true}), /dedicated entry PC host/);
  assert.throws(()=>setup({plainExactModules:'yes'}), /dedicated entry PC host/);
  const plain=Uint8Array.from([
    0,97,115,109,1,0,0,0,
    ...section(1,[1,0x60,0,1,0x7e]),
    ...section(3,[1,0]),
    ...section(6,[1,0x7e,1,0x42,0,0x0b]),
    ...section(7,[1,...str('run'),0,0]),
    ...section(10,[1,11,0,0x23,0,0x42,1,0x7c,0x24,0,0x23,0,0x0b]),
  ]);
  const off=setup();
  assert.equal(off.install(plain),0); off.free(0);
  assert.equal(off.install(plain),0); off.free(0);
  assert.notEqual(off.seen[0],off.seen[1]);
  assert.equal(off.host.entryPcStats().plainExact,null);
  off.host.assertShutdown(); off.host.dispose();

  const {host,table,seen,install,free}=setup({framePc:true,reuseInstances:true,plainExactModules:true});
  assert.equal(install(plain,0),0);
  assert.equal(install(plain,1),0);
  assert.equal(seen[0],seen[1]); // Module only
  assert.notEqual(table.get(0),table.get(1));
  assert.equal(table.get(0)(),1n);
  assert.equal(table.get(0)(),2n);
  assert.equal(table.get(1)(),1n);
  assert.deepEqual([host.entryPcStats().plainExact.hits,host.entryPcStats().plainExact.installedHits],[1,1]);
  free(0); free(1); host.assertShutdown();
  assert.deepEqual([host.entryPcStats().plainExact.entries,host.entryPcStats().plainExact.held],[0,0]);
  host.dispose();
});

// Construct a real collision in the full word-FNV hash. The two changed
// words are arbitrary data in a valid custom section, not executable code.
function plainCollision() {
  const raw=moduleBytes({bound:false,delta:1});
  const a=Uint8Array.from([...raw.subarray(0,8),0,98,1,120,...new Array(96).fill(0),...raw.subarray(8)]);
  const b=a.slice(), av=new DataView(a.buffer), bv=new DataView(b.buffer);
  const prime=0x01000193;
  let h=Math.imul(0x811c9dc5 ^ a.length,prime);
  for (let i=0;i<16;i+=4) h=Math.imul(h ^ av.getUint32(i,true),prime);
  const first=av.getUint32(16,true), second=av.getUint32(20,true), changed=first ^ 1;
  bv.setUint32(16,changed,true);
  bv.setUint32(20,Math.imul(h ^ first,prime) ^ Math.imul(h ^ changed,prime) ^ second,true);
  return [a,b];
}
test('plain hash collisions and binding namespaces require full equality', () => {
  const {host,seen,install,free}=setup({framePc:true,plainExactModules:true});
  const [a,b]=plainCollision(), pc=0x400100n;
  assert.notDeepEqual(a,b);
  for (const bytes of [a,b,a]) { assert.equal(install(bytes),0); free(0); }
  assert.notEqual(seen[0],seen[1]);
  assert.equal(seen[0],seen[2]);
  // Identical normalized bytes must not cross from plain into frame/PC.
  assert.equal(install(frameTag(a,pc)),0); free(0);
  assert.notEqual(seen[0],seen[3]);
  assert.equal(install(frameTag(a,pc+1n)),0); free(0);
  assert.equal(seen[3],seen[4]);
  assert.equal(install(bind(a,pc)),-1); // missing required PC import
  assert.equal(install(frameTag(a,0n)),-1);
  assert.equal(install(moduleBytes()),-1); // unbound import cannot be cached
  assert.deepEqual([host.entryPcStats().plainExact.hits,host.entryPcStats().plainExact.misses,
    host.entryPcStats().plainExact.entries],[1,3,2]);
  host.assertShutdown(); host.dispose();
});

test('plain entries obey shared limits and failed publication cannot admit', () => {
  const raw=moduleBytes({bound:false}), pc=0x400100n;
  const capped=setup({framePc:true,plainExactModules:true,entryPcModuleMaxEntries:1});
  assert.equal(capped.install(frameTag(raw,pc)),0); capped.free(0);
  assert.equal(capped.install(raw),0); capped.free(0);
  assert.equal(capped.install(frameTag(raw,pc+1n)),0); capped.free(0);
  assert.deepEqual([capped.host.entryPcStats().entries,capped.host.entryPcStats().plainExact.entries,
    capped.host.entryPcStats().plainExact.admissionRejects,capped.host.entryPcStats().hits],[1,0,1,1]);
  capped.host.assertShutdown(); capped.host.dispose();

  const rawTable=new WebAssembly.Table({element:'anyfunc',initial:2});
  let fail=true;
  const table={length:rawTable.length,get:i=>rawTable.get(i),set:(i,v)=>{
    if (fail && v!==null) { fail=false; throw Error('publication failed'); }
    rawTable.set(i,v);
  }};
  const {host,install,free}=setup({plainExactModules:true,table});
  assert.equal(install(raw),-1);
  assert.equal(host.entryPcStats().plainExact.entries,0);
  assert.equal(rawTable.get(0),null);
  assert.equal(install(raw),0); free(0);
  assert.equal(install(raw),0); free(0);
  assert.equal(host.entryPcStats().plainExact.installedHits,1);
  host.assertShutdown(); host.dispose();
});

test('plain stateless instances are host local and borrowed only after slot release', () => {
  assert.throws(()=>setup({plainStateless:true}), /requires plain exact modules/);
  assert.throws(()=>setup({plainExactModules:true,plainStateless:'yes'}), /requires plain exact modules/);
  const opts={plainExactModules:true,reuseInstances:true,plainStateless:true};
  const one=setup(opts), two=setup(opts), raw=moduleBytes({bound:false,delta:5});
  assert.equal(one.install(raw,0),0);
  const retained=one.table.get(0);
  assert.equal(one.install(raw,1),0); // first slot still owns the retained instance
  assert.notEqual(one.table.get(1),retained);
  assert.equal(one.seen.length,2);
  one.free(0);
  assert.equal(one.install(raw,0),0);
  assert.equal(one.table.get(0),retained);
  assert.equal(one.seen.length,2);
  assert.equal(two.install(raw,0),0);
  assert.notEqual(two.table.get(0),retained);
  assert.equal(one.host.entryPcStats().plainExact.active,1);
  assert.equal(one.host.entryPcStats().plainExact.reused,1);
  assert.equal(one.host.entryPcStats().plainExact.busyFallbacks,1);
  assert.equal(one.host.entryPcStats().instances+one.host.entryPcStats().reused,3);
  one.free(0); one.free(1); two.free(0);
  for (const {host} of [one,two]) {
    host.assertShutdown();
    assert.deepEqual([host.entryPcStats().retained,host.entryPcStats().plainExact.retained,
      host.entryPcStats().plainExact.active,host.entryPcStats().plainExact.held],[0,0,0,0]);
    host.dispose();
  }
});

const header=[0,97,115,109,1,0,0,0];
const type=section(1,[1,0x60,0,1,0x7e]);
const func=section(3,[1,0]);
const exp=i=>section(7,[1,...str('run'),0,i]);
const code=section(10,[1,4,0,0x42,0,0x0b]);
const memImport=section(2,[1,...str('env'),...str('memory'),2,0,1]);

test('private state, start, segments and nonfixed imports only reuse the Module', () => {
  let starts=0;
  const global=new WebAssembly.Global({value:'i64',mutable:false},9n);
  const runtime={WafexMemoryLoad:()=>++starts, foreign:global, unapproved:()=>0n};
  const {host,table,seen,install,free,memory}=setup({
    plainExactModules:true,reuseInstances:true,plainStateless:true,runtime,
  });
  const memoryData=Uint8Array.from([...header,...type,...memImport,...func,...exp(0),...code,
    ...section(11,[1,0,0x41,0,0x0b,1,42])]);
  const privateGlobal=Uint8Array.from([...header,...type,...func,
    ...section(6,[1,0x7e,1,0x42,0,0x0b]),...exp(0),...code]);
  const privateMemory=Uint8Array.from([...header,...type,...func,...section(5,[1,0,1]),...exp(0),...code]);
  const privateTable=Uint8Array.from([...header,...type,...func,...section(4,[1,0x70,0,1]),...exp(0),...code]);
  const globalImport=Uint8Array.from([...header,...type,
    ...section(2,[1,...str('env'),...str('foreign'),3,0x7e,0]),...func,...exp(0),
    ...section(10,[1,4,0,0x23,0,0x0b])]);
  const unknownImport=Uint8Array.from([...header,...type,
    ...section(2,[1,...str('env'),...str('unapproved'),0,0]),...func,...exp(1),...code]);
  const started=Uint8Array.from([...header,...section(1,[2,0x60,0,1,0x7e,0x60,0,0]),
    ...section(2,[1,...str('env'),...str('WafexMemoryLoad'),0,1]),...func,...exp(1),
    ...section(8,[0]),...code]);
  for (const raw of [memoryData,privateGlobal,privateMemory,privateTable,globalImport,unknownImport,started]) {
    const before=seen.length;
    assert.equal(install(raw,0),0);
    const first=table.get(0);
    if (raw===memoryData) new Uint8Array(memory.buffer)[0]=7;
    free(0);
    assert.equal(install(raw,0),0);
    assert.notEqual(table.get(0),first);
    assert.equal(seen.length,before+2);
    assert.equal(seen[before],seen[before+1]); // same Module, fresh Instance
    if (raw===memoryData) assert.equal(new Uint8Array(memory.buffer)[0],42);
    if (raw===globalImport) assert.equal(table.get(0)(),9n);
    free(0);
  }
  assert.equal(starts,2);
  assert.equal(host.entryPcStats().plainExact.ineligible,7);
  assert.equal(host.entryPcStats().plainExact.reused,0);
  host.assertShutdown(); host.dispose();
});

test('a failed publication does not borrow or retain a plain instance', () => {
  const rawTable=new WebAssembly.Table({element:'anyfunc',initial:2});
  let fail=false;
  const table={length:2,get:i=>rawTable.get(i),set:(i,v)=>{
    if (fail && v!==null) { fail=false; throw Error('publication failed'); }
    rawTable.set(i,v);
  }};
  const {host,install,free,seen}=setup({table,plainExactModules:true,reuseInstances:true,plainStateless:true});
  const raw=moduleBytes({bound:false});
  fail=true;
  assert.equal(install(raw),-1);
  assert.equal(host.entryPcStats().plainExact.retained,0);
  assert.equal(install(raw),0);
  const first=rawTable.get(0); free(0);
  fail=true;
  assert.equal(install(raw),-1);
  assert.equal(host.entryPcStats().plainExact.active,0);
  assert.equal(host.entryPcStats().plainExact.reused,0);
  assert.equal(install(raw),0);
  assert.equal(rawTable.get(0),first);
  assert.equal(seen.length,2);
  free(0); host.assertShutdown(); host.dispose();
});

test('plain lease follows live tail-table contents and excludes a foreign table', () => {
  // run() -> call_indirect at slot 1. A reused instance must see a replaced callee.
  const caller=Uint8Array.from([0,97,115,109,1,0,0,0,
    ...section(1,[1,0x60,0,1,0x7e]),
    ...section(2,[1,...str('env'),...str('__indirect_function_table'),1,0x70,0,2]),
    ...section(3,[1,0]), ...section(7,[1,...str('run'),0,0]),
    ...section(10,[1,7,0,0x41,1,0x11,0,0,0x0b])]);
  for (const same of [true,false]) {
    const makeTable=()=>new WebAssembly.Table({element:'anyfunc',initial:2});
    const table=makeTable(), imported=same ? table : makeTable();
    const {host,install,free}=setup({table,runtime:{__indirect_function_table:imported},
      tailChaining:true,reuseInstances:true,plainExactModules:true,plainStateless:true});
    let previous;
    for (const delta of [5,9]) {
      imported.set(1,new WebAssembly.Instance(
        new WebAssembly.Module(moduleBytes({bound:false,delta}))).exports.run);
      assert.equal(install(caller),0);
      assert.equal(table.get(0)(),BigInt(delta));
      if (previous) assert.equal(table.get(0)===previous,same);
      previous=table.get(0);
      free(0);
    }
    assert.equal(host.entryPcStats().plainExact.reused,Number(same));
  }
});


test('resident budget replaces cold frame instances while preserving live slots and protecting hits', () => {
  assert.throws(()=>setup({residentInstanceMaxEntries:1}), /requires entry PC instance reuse/);
  assert.throws(()=>setup({framePc:true,reuseInstances:true,residentInstanceMaxEntries:-1}), /resident instance budget/);
  assert.throws(()=>setup({framePc:true,reuseInstances:true,entryPcModuleMaxEntries:1,
    residentInstanceMaxEntries:2}), /resident instance budget/);
  const {host,table,install,free}=setup({framePc:true,reuseInstances:true,residentInstanceMaxEntries:1});
  const pc=0x400100n;
  const a=frameTag(moduleBytes({bound:false,delta:1}),pc);
  const b=frameTag(moduleBytes({bound:false,delta:2}),pc);
  const c=frameTag(moduleBytes({bound:false,delta:3}),pc);
  assert.equal(install(a,0),0);
  const first=table.get(0);
  // Replacing a cache reference must not retire the still published slot.
  assert.equal(install(b,1),0);
  const second=table.get(1);
  assert.equal(first(),1n); assert.equal(second(),2n);
  assert.equal(table.get(0),first);
  assert.equal(host.entryPcStats().residentPolicy.evictions,1);
  free(1);
  assert.equal(install(b,1),0);
  assert.equal(table.get(1),second);
  free(1);
  // The only resident is now hot: a cold arrival cannot displace it.
  assert.equal(install(c,1),0); assert.equal(table.get(1)(),3n); free(1);
  free(0);
  assert.equal(install(a,0),0);
  assert.notEqual(table.get(0),first); assert.equal(table.get(0)(),1n); free(0);
  const s=host.entryPcStats();
  assert.deepEqual([s.retained,s.residentPolicy.limit,s.residentPolicy.evictions,
    s.residentPolicy.hits,s.residentPolicy.hot],[1,1,1,1,1]);
  assert.ok(s.residentPolicy.rejects>=2);
  host.assertShutdown();
  assert.deepEqual([host.entryPcStats().retained,host.entryPcStats().residentPolicy.hot,
    host.entryPcStats().residentPolicy.idleCold],[0,0,0]);
  host.dispose();
});

test('resident plain leases cannot be evicted while busy or shared across hosts', () => {
  const opts={plainExactModules:true,plainStateless:true,reuseInstances:true,residentInstanceMaxEntries:1};
  const one=setup(opts), two=setup(opts);
  const a=moduleBytes({bound:false,delta:1}), b=moduleBytes({bound:false,delta:2});
  assert.equal(one.install(a,0),0);
  const first=one.table.get(0);
  assert.equal(one.install(b,1),0);
  assert.equal(one.host.entryPcStats().residentPolicy.evictions,0); // a is busy
  one.free(1); one.free(0);
  assert.equal(one.install(b,1),0); // module hit replaces the now idle a
  const second=one.table.get(1);
  assert.equal(one.host.entryPcStats().residentPolicy.evictions,1);
  assert.equal(one.install(b,0),0); // busy plain instance must not be borrowed
  assert.notEqual(one.table.get(0),second);
  assert.equal(one.table.get(0)(),2n);
  assert.equal(two.install(b,0),0);
  assert.notEqual(two.table.get(0),second);
  one.free(1); one.free(0); two.free(0);
  assert.equal(one.install(b,0),0);
  assert.equal(one.table.get(0),second);
  assert.notEqual(one.table.get(0),first);
  one.free(0);
  assert.equal(one.host.entryPcStats().plainExact.active,0);
  assert.equal(one.host.entryPcStats().plainExact.reused,1);
  assert.equal(one.host.entryPcStats().plainExact.busyFallbacks,1);
  for (const {host} of [one,two]) { host.assertShutdown(); host.dispose(); }
});

test('resident replacement happens only after successful publication', () => {
  const rawTable=new WebAssembly.Table({element:'anyfunc',initial:2});
  let fail=false;
  const table={length:2,get:i=>rawTable.get(i),set:(i,v)=>{
    if (fail && v!==null) { fail=false; throw Error('publication failed'); }
    rawTable.set(i,v);
  }};
  const {host,install,free}=setup({table,framePc:true,reuseInstances:true,residentInstanceMaxEntries:1});
  const pc=0x400100n;
  const a=frameTag(moduleBytes({bound:false,delta:1}),pc);
  const b=frameTag(moduleBytes({bound:false,delta:2}),pc);
  assert.equal(install(a),0);
  const first=rawTable.get(0); free(0);
  const before=host.entryPcStats().residentPolicy;
  fail=true;
  assert.equal(install(b),-1);
  assert.deepEqual(host.entryPcStats().residentPolicy,before);
  assert.equal(rawTable.get(0),null);
  assert.equal(install(a),0);
  assert.equal(rawTable.get(0),first); free(0);
  assert.equal(install(b),0); free(0);
  // a became hot, so b cannot replace it.
  assert.equal(host.entryPcStats().residentPolicy.evictions,0);
  host.assertShutdown(); host.dispose();
});

test('resident policy excludes PC globals and unapproved or stateful frame imports', () => {
  const pc=0x400100n;
  const {host,table,install,free}=setup({framePc:true,reuseInstances:true,residentInstanceMaxEntries:2,
    runtime:{UnapprovedHelper:()=>0n}});
  const foreign=moduleBytes({bound:false,badImport:true});
  const stateful=Uint8Array.from([...header,...type,...func,
    ...section(6,[1,0x7e,1,0x42,0,0x0b]),...exp(0),...code]);
  for (const bytes of [bind(moduleBytes(),pc),frameTag(foreign,pc),frameTag(stateful,pc)]) {
    assert.equal(install(bytes),0);
    const first=table.get(0); free(0);
    assert.equal(install(bytes),0);
    assert.notEqual(table.get(0),first); free(0);
  }
  assert.equal(host.entryPcStats().retained,0);
  assert.equal(host.entryPcStats().residentPolicy.hits,0);
  host.assertShutdown(); host.dispose();
});


test('fast lookup uses full equality on sampled-key collisions and private snapshots', () => {
  assert.throws(()=>setup({entryPcModules:false,entryPcFastLookup:true}), /dedicated PC host/);
  assert.throws(()=>setup({entryPcFastLookup:'yes'}), /dedicated PC host/);
  const {host,seen,memory,install,free}=setup({plainExactModules:true,entryPcFastLookup:true});
  const [a,b]=plainCollision(); // same full FNV, different custom-section bytes
  for (const bytes of [a,b,a,b]) { assert.equal(install(bytes),0); free(0); }
  assert.notEqual(seen[0],seen[1]);
  assert.equal(seen[0],seen[2]); assert.equal(seen[1],seen[3]);
  // A nonzero source offset and later guest writes must not change stored keys.
  const off=123, view=new Uint8Array(memory.buffer);
  view.set(a,off);
  assert.equal(host.imports.kw_host_jit_compile(off,a.length,0,0),0); free(0);
  view[off+16]^=1;
  assert.equal(install(a),0); free(0);
  assert.equal(seen[4],seen[0]); assert.equal(seen[5],seen[0]);
  const stats=host.entryPcStats();
  assert.deepEqual([stats.plainExact.misses,stats.plainExact.hits,stats.fastLookup.hits],[2,4,4]);
  assert.ok(stats.fastLookup.snapshotBytesAvoided>0 && stats.fastLookup.hashBytesAvoided>0);
  host.assertShutdown();
  assert.equal(host.entryPcStats().fastLookup.indexed,0);
  host.dispose();
});

test('fast frame and bound lookups preserve PC namespaces and lease semantics', () => {
  const {host,table,install,free}=setup({framePc:true,reuseInstances:true,
    residentInstanceMaxEntries:1,plainExactModules:true,entryPcFastLookup:true});
  const a=0x400100n,b=0x1234500100n,raw=moduleBytes({bound:false,delta:5});
  assert.equal(install(frameTag(raw,a),0),0);
  const frame=table.get(0);
  assert.equal(install(frameTag(raw,b),1),0);
  assert.equal(table.get(1),frame);
  assert.equal(install(bind(moduleBytes(),a),1),-1); // occupied slot
  free(0); free(1);
  assert.equal(install(bind(moduleBytes(),a),0),0);
  const bound=table.get(0); assert.equal(bound(),a); free(0);
  assert.equal(install(bind(moduleBytes(),b),0),0);
  assert.notEqual(table.get(0),bound); assert.equal(table.get(0)(),b); free(0);
  assert.equal(install(frameTag(raw,0n),0),-1);
  const s=host.entryPcStats();
  assert.equal(s.fastLookup.hits,2);
  assert.equal(s.movedReuse,1);
  host.assertShutdown(); host.dispose();
});

test('fast index overflow falls back without changing module admission', () => {
  const {host,seen,install,free}=setup({plainExactModules:true,entryPcFastLookup:true,entryPcModuleMaxEntries:20});
  const raw=moduleBytes({bound:false});
  const base=Uint8Array.from([...raw.subarray(0,8),0,98,1,120,...new Array(96).fill(0),...raw.subarray(8)]);
  const variants=[];
  for (let i=0;i<17;++i) {
    const bytes=base.slice(); bytes[16]=i; variants.push(bytes);
    assert.equal(install(bytes),0); free(0);
  }
  const before=host.entryPcStats();
  assert.equal(before.entries,17);
  assert.equal(before.fastLookup.indexed,16);
  assert.equal(before.fastLookup.indexSkips,1);
  assert.equal(install(variants[16]),0); free(0);
  assert.equal(seen[17],seen[16]);
  assert.equal(host.entryPcStats().plainExact.installedHits,1);
  host.assertShutdown(); host.dispose();
});

test('failed fast hit cannot borrow a plain instance or change resident policy', () => {
  const rawTable=new WebAssembly.Table({element:'anyfunc',initial:2});
  let fail=false;
  const table={length:2,get:i=>rawTable.get(i),set:(i,v)=>{
    if (fail && v!==null) { fail=false; throw Error('publication failed'); }
    rawTable.set(i,v);
  }};
  const {host,install,free,seen}=setup({table,plainExactModules:true,plainStateless:true,
    reuseInstances:true,residentInstanceMaxEntries:1,entryPcFastLookup:true});
  const raw=moduleBytes({bound:false});
  assert.equal(install(raw),0);
  const first=rawTable.get(0); free(0);
  const before=host.entryPcStats().residentPolicy;
  fail=true; assert.equal(install(raw),-1);
  assert.deepEqual(host.entryPcStats().residentPolicy,before);
  assert.equal(host.entryPcStats().plainExact.active,0);
  assert.equal(install(raw),0); assert.equal(rawTable.get(0),first);
  assert.equal(seen.length,1);
  free(0); host.assertShutdown(); host.dispose();
});

test('shared Wasm memory keeps the private snapshot lookup path', {skip:typeof SharedArrayBuffer==='undefined'}, () => {
  const memory=new WebAssembly.Memory({initial:1,maximum:1,shared:true});
  const {host,seen,install,free}=setup({memory,plainExactModules:true,entryPcFastLookup:true});
  const raw=moduleBytes({bound:false});
  for (let i=0;i<2;++i) { assert.equal(install(raw),0); free(0); }
  assert.equal(seen[0],seen[1]);
  const s=host.entryPcStats().fastLookup;
  assert.deepEqual([s.supported,s.hits,s.indexed,s.sharedFallbacks],[false,0,0,2]);
  host.assertShutdown(); host.dispose();
});

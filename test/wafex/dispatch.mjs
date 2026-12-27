// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
const {OUT, UNKERNEL, WAFEX_CPU} = process.env;
const {Kernel} = await import(pathToFileURL(UNKERNEL+'/js/core/kernel.ts'));
const {createKernel} = await import(pathToFileURL(UNKERNEL+'/js/node.ts'));
const {createSnapshotCompiler} = await import(pathToFileURL(WAFEX_CPU+'/snapshot-compiler.mjs'));
const {instantiateMemoryBlock} = await import(pathToFileURL(WAFEX_CPU+'/snapshot-block.mjs'));
const sha = input => createHash('sha256').update(input).digest('hex');
const kernel = readFileSync(OUT+'/kernel.wasm');
const initrd = readFileSync(OUT+'/init.cpio');
const moduleBytes = readFileSync(WAFEX_CPU+'/compiler.wasm');
const externalMM=process.env.EXTERNAL_MM==='1';
const rmw=process.env.PLAIN_RMW==='1';
const fetchCase=process.env.FETCH_CASE;
const trapCase=process.env.TRAP_CASE;
const x87=process.env.X87_STATE==='1';
const app=process.env.APP_ELF;
const limitPerBlock=externalMM?Number(process.env.MM_LIMIT??32):32;
const memoryProvider=externalMM?readFileSync(WAFEX_CPU+'/memory-provider','utf8').trim():'none';
if (externalMM) assert.equal(memoryProvider,'external');
const compiler = createSnapshotCompiler(new WebAssembly.Module(moduleBytes),{dispatch:true,memoryProvider});

// Make execution via the original CPU impossible, even for an internal call
// missed by --wrap. Only edit the private boot copy. LLD map function offsets
// count from the code payload, excluding the section header.
function disableLegacy(bytes,map) {
  const rows = map.trim().split('\n').map(l=>l.trim().split(/\s+/));
  const [code] = rows.filter(x=>x[3]==='CODE');
  const legacy = rows.filter(x=>x[3]?.endsWith(':(kw_x86_run)'));
  assert.equal(legacy.length,1);
  const section = parseInt(code[1],16);
  let pos=section;
  function uleb() {
    let n=0;
    for(let i=0; i<5; ++i) {
      const b=bytes[pos++];
      n+=(b&127)*2**(7*i);
      if (!(b&128)) return n;
    }
    throw Error('invalid Wasm section');
  }
  assert.equal(bytes[pos++],10);
  const size=uleb(), payload=pos;
  const target=payload+parseInt(legacy[0][1],16)-section;
  const functions=uleb();
  for(let i=0;i<functions;i++) {
    const start=pos, length=uleb(), end=pos+length;
    assert(end<=payload+size && bytes[end-1]===11);
    if (start===target) {
      assert.equal(end-start,parseInt(legacy[0][2],16));
      assert(length>3);
      bytes[pos]=0; // no locals
      bytes[pos+1]=0; // unreachable
      bytes.fill(1,pos+2,end-1);
      assert(WebAssembly.validate(bytes));
      return i;
    }
    pos=end;
  }
  throw Error('legacy CPU missing from link map');
}
const legacyIndex=disableLegacy(kernel,readFileSync(OUT+'/link.map','utf8'));
const trace=[], pageRequests=[];
let memory, table, slot, original, stats, rows, faultRows, fetchRows, exception, x87Rows, serial='';
const imports=Kernel.prototype.imports;
Kernel.prototype.imports=function() {
  const all=imports.call(this);
  memory=all.env.memory;
  if (externalMM) {
    // Stock JitHost supplies memory and table only. Bind the ordinary
    // wafex runtime exports directly at install time for this one test slot.
    all.kwfex_test.install=(ptr,len,index)=>{
      assert.equal(Number(slot),index);
      assert.equal(table.get(slot),original);
      const bytes=new Uint8Array(memory.buffer,Number(ptr),Number(len));
      assert.equal(sha(bytes),trace.at(-1).block);
      const module=new WebAssembly.Module(bytes);
      const instance=instantiateMemoryBlock(module,memory,this.exports);
      trace.at(-1).helpers=WebAssembly.Module.imports(module).filter(x=>x.kind==='function').map(x=>x.name);
      table.set(slot,instance.exports.run);
      return 0;
    };
    all.kwfex_test.release=index=>{
      assert.equal(Number(slot),index);
      assert.notEqual(table.get(slot),original);
      table.set(slot,original);
    };
  }
  all.kwfex_test.compile=(pc,ptr,n,countPtr,out,limit,maxInstructions)=>{
    const e=this.exports;
    table=e.__indirect_function_table;
    slot=e.wfx_slot();
    original??=table.get(slot);
    assert.equal(table.get(slot),original);
    stats=Number(e.wfx_stats());
    if (externalMM) rows=Number(e.wfx_translations());
    if (rmw) faultRows=Number(e.wfx_faults());
    if (fetchCase) fetchRows=Number(e.wfx_fetch_faults());
    if (trapCase) exception=Number(e.wfx_exception());
    if (x87) x87Rows=Number(e.wfx_x87());
    const input=Buffer.from(new Uint8Array(memory.buffer,Number(ptr),n));
    let response;
    try {
      response=compiler.compile(pc,input,Math.min(limitPerBlock,maxInstructions),memory.buffer.byteLength/65536);
    } catch (err) {
      throw Error('wafex at '+pc.toString(16)+' '+input.subarray(0,16).toString('hex')+': '+String(err));
    }
    const {block,telemetry,needPage}=response;
    if (needPage!==undefined) {
      assert.equal(needPage,pc+BigInt(n));
      pageRequests.push([pc.toString(16),needPage.toString(16)]);
      return -1;
    }
    assert.equal(telemetry.request,trace.length+1);
    assert(block.length<=limit);
    new Uint8Array(memory.buffer,Number(out),block.length).set(block);
    new DataView(memory.buffer).setUint32(Number(countPtr),telemetry.decoded,true);
    trace.push({pc:pc.toString(16),block:sha(block),bytes:n,maxInstructions,...telemetry});
    return block.length;
  };
  return all;
};
const vm=await createKernel({
  kernel,initrd,cmdline:'console=hvc0 rdinit=/init',memoryMiB:256,net:false,vsock:false,jit:true,
  onOutput:chunk=>{serial+=typeof chunk==='string'?chunk:Buffer.from(chunk).toString()},
  log:s=>console.error(s)
});
const exit=await vm.exited;
compiler.close();
writeFileSync(OUT+'/dispatch.serial',serial);
const values=stats && Array.from(new BigUint64Array(memory.buffer,stats,25),Number);
const marker=serial.match(/CPU_(PASS|FAIL)/)?.[0];
const record={kernel:sha(kernel),initrd:sha(initrd),compiler:sha(moduleBytes),legacyIndex,trace,pageRequests,values,marker,exit};
if (app) record.application=sha(readFileSync(app));
if (x87 && x87Rows)
  record.x87=Array.from({length:values[6]},(_,i)=>
    Array.from(new BigUint64Array(memory.buffer,x87Rows+i*80,10),v=>v.toString(16)));
if (trapCase && exception)
  record.exception=Array.from(new BigUint64Array(memory.buffer,exception,11),v=>v.toString(16));
if (externalMM && rows) {
  record.translations=Array.from({length:app?4096:32},(_,i)=>
    Array.from(new BigUint64Array(memory.buffer,rows+i*64,8),v=>v.toString(16))
  ).filter(r=>r[0]!=='0');
}
if (fetchCase && fetchRows) {
  record.fetchFaults=Array.from({length:values[7]},(_,i)=>
    Array.from(new BigUint64Array(memory.buffer,fetchRows+i*32,4),v=>v.toString(16)));
}
if (rmw && faultRows) {
  record.dataFaults=Array.from({length:32},(_,i)=>
    Array.from(new BigUint64Array(memory.buffer,faultRows+i*72,9),v=>v.toString(16))
  ).filter(r=>r[0]!=='0');
}
writeFileSync(OUT+'/dispatch.json',JSON.stringify(record,null,2));
console.log({values,marker,exit,pcs:app?trace.length:trace.map(t=>t.pc)});
assert.equal(exit.reason,'halt',serial.slice(-420));
assert.equal(exit.code,0);
const wrong = process.env.WRONG_SUM === '1';
const fork = process.env.FORK_FIXTURE === '1';
assert.equal(marker,wrong?'CPU_FAIL':'CPU_PASS');
assert.equal(serial.match(/CPU_(PASS|FAIL)/g)?.length,1);
assert.equal(serial.match(/CPU_CHILD/g)?.length??0,fork?1:0);
if (fork) assert(serial.indexOf('CPU_CHILD')<serial.indexOf(marker));
assert.equal(table.get(slot),original);
const [,installs,frees,blocks,hits,retired,syscalls,faults,interrupts,...rest]=values;
const iterations=Number(process.env.ITERATIONS??31);
assert.equal(installs,trace.length);
assert.equal(frees,installs);
assert(faults>0);
if (externalMM) {
  if (limitPerBlock===1) assert(trace.every(t=>t.decoded===1));
  else assert(trace.some(t=>t.decoded>1 && t.accesses>0));
  const readonly=process.env.READ_ONLY==='1';
  const atomic=process.env.ATOMIC_RMW==='1';
  const vector=process.env.VECTOR_MM==='1';
  const replace=process.env.REPLACE_MM==='1';
  const symbols = new Map(execFileSync('nm',[OUT+'/fs/init'],{encoding:'utf8'}).trim()
    .split('\n').map(line=>{
      const [addr,,name]=line.split(/\s+/);
      return [name,BigInt('0x'+addr).toString(16)];
    }));
  const at=name=>record.translations.filter(row=>row[0]===symbols.get(name));
  const denied=record.translations.filter(row=>row[4]==='0');
  const pcAt=(t,pos)=>(BigInt('0x'+t.pc)+BigInt(t.markers[pos])).toString(16);
  assert.equal(syscalls+faults+interrupts+denied.length+Number(!!trapCase),values[0]);
  for (const [pc,va,write,pte,host,start,prefix,request] of record.translations) {
    const t=trace[parseInt(request,16)-1], pos=parseInt(prefix,16);
    assert.equal(t.pc,start);
    assert(t.accessPositions.includes(pos));
    assert.equal(pcAt(t,pos),pc);
    const mask=write==='1'?0xd7n:0x53n;
    assert.equal((BigInt('0x'+pte)&mask)===mask,host!=='0');
    assert(BigInt('0x'+va)<(1n<<47n));
  }
  assert(trace.some(t=>t.helpers.includes('WafexMemoryLoad')));
  if (!trapCase) assert(trace.some(t=>t.helpers.includes('WafexMemoryStore')));
  const checkAccess=(label,helper,op)=>{
    const site=trace.filter(t=>t.accessPositions.some(pos=>pcAt(t,pos)===symbols.get(label)));
    assert(site.length>0,label);
    assert(site.every(t=>(!op || t.operations.includes(op)) && t.helpers.includes(helper)),label);
  };
  const checkAtomic=(label,op)=>checkAccess(label,'WafexMemoryAtomic',op);
  const split=process.env.SPLIT_PAGE==='1';
  if (rmw) {
    const label=split?'split_store':'child_store', pc=symbols.get(label);
    const blocks=trace.filter(t=>t.pc===pc);
    assert.equal(blocks.length,readonly?1:2);
    for (const t of blocks) {
      assert(t.rmw && t.decoded===1);
      assert.deepEqual(t.accessPositions,[0,0]);
      assert(t.operations.includes('AddWithFlags'));
      assert.equal(t.operations.includes('RmifNZCV'),split);
      assert.deepEqual(t.helpers,['WafexMemoryLoad','WafexMemoryStore']);
    }
    assert.equal(record.dataFaults.length,denied.length);
    assert.equal(record.dataFaults[0][4],record.dataFaults[0][5]); // mmap result in RAX and RBX
    assert.deepEqual(record.dataFaults.map(x=>x.slice(0,3)),denied.map(x=>x.slice(0,3)));
    for (const [i,row] of record.dataFaults.entries()) {
      const present=Number(BigInt('0x'+denied[i][3])&1n);
      assert.equal(parseInt(row[7],16),4 | (Number(row[2])<<1) | present);
      assert.equal(row[8],row[0]===pc?'1':'0');
    }
    const failures=record.dataFaults.filter(row=>row[0]===pc);
    assert.equal(failures.length,1);
    const [,address,write,flags,rax,rbx]=failures[0];
    assert.equal(write,'1');
    assert.equal(parseInt(flags,16)&0x8d5,0x95); // CMP n,n+1: CF, PF, AF, SF.
    assert.equal(rax,split?'1':'3e');
    assert.equal(BigInt('0x'+address)-BigInt('0x'+rbx),split?3n:8n);
    assert(at(label).every(x=>x[5]===pc && x[6]==='0'));
  }
  if (vector) {
    checkAccess('vector_seed','WafexMemoryLoadVector');
    if (!split) checkAccess('fresh','WafexMemoryLoadVector');
    const label=split?'split_store':'child_store';
    checkAccess(label,'WafexMemoryStoreVector');
    const first=at(label)[0], prefix=parseInt(first[6],16);
    assert.equal(prefix,limitPerBlock===1?0:split?3:1);
    const add=symbols.get('vector_add');
    const before=limitPerBlock===1?trace.find(t=>t.pc===add):trace[parseInt(first[7],16)-1];
    assert(before.operations.includes('VAdd'));
    assert.equal(pcAt(before,limitPerBlock===1?0:prefix-1),add);
    if (!readonly) {
      const retry=at(label)[split?2:1];
      assert.equal(retry[5],symbols.get(label));
      assert.equal(retry[6],'0');
      checkAccess(split?'split_load':'vector_load','WafexMemoryLoadVector');
      checkAccess('vector_scratch','WafexMemoryStoreVector');
      assert.equal(at('vector_scratch').length,0,'hot vector store unexpectedly missed');
    }
  }
  if (x87) {
    const calls=rest.slice(0,syscalls);
    assert.deepEqual(calls.filter(n=>n!==61),[39,13,62,15,57,39,60,1,169]);
    assert.equal(syscalls,10);
    const seeded=['77f','7501','4ffe','12345678','8000000000000000','3fff','0','8000','8000000000000000','7fff'];
    const initial=['37f','0','ffff','0'];
    assert.deepEqual(record.x87[0].slice(0,4),initial);
    for (const i of [calls.indexOf(57),calls.lastIndexOf(39),calls.indexOf(61),calls.indexOf(1)])
      assert.deepEqual(record.x87[i],seeded);
    assert.deepEqual(record.x87[calls.indexOf(60)].slice(0,4),initial);
    for (const label of ['set_state','restore','read_control','read_status','reset_child'])
      assert(trace.some(t=>t.markers.some((_,i)=>pcAt(t,i)===symbols.get(label))),label);
    assert(serial.includes('reboot: Power down'));
  } else if (trapCase) {
    const [vector,signal,code,kind,op]={
      de:[0,8,1,5,'UDiv'],overflow:[0,8,1,5,'Div'],ud:[6,4,2,3,'Break'],gp:[13,11,128,7,'WasmCheckAlignment']
    }[trapCase];
    const [pc,v,s,c,error,rax,rdx,progress,flags,request,event]=record.exception;
    assert.equal(pc,symbols.get('fault_site'));
    assert.deepEqual([v,s,c,error,event].map(x=>parseInt(x,16)),[vector,signal,code,0,kind]);
    assert.deepEqual([rax,rdx],trapCase==='overflow'?['8000000000000000','ffffffffffffffff']:['2a','0']);
    assert.equal(parseInt(progress,16),73);
    assert.equal(parseInt(flags,16)&0x8d5,0x95);
    const t=trace[parseInt(request,16)-1];
    assert(t.pc===pc && t.decoded===1 && t.operations.includes(op));
    assert(!trace.some(t=>t.pc===symbols.get('after_fault')));
    assert.equal(at('fault_site').length,0,'unexpected data translation before exception');
    assert.equal(blocks+1+denied.length,installs+hits);
    assert.equal(retired,trace.reduce((sum,t)=>sum+t.decoded,0)-1-denied.length);
    assert.equal(hits,0);
    assert(serial.includes('x86 trap sig='+signal+' rip='+pc+' addr='+(vector===13?'0':pc)));
    assert(serial.includes('reboot: Power down'));
    assert.deepEqual(rest.slice(0,syscalls),[39,57,61,1,169]);
  } else if (app) {
    assert.deepEqual(readFileSync(OUT+'/fs/app'),readFileSync(app));
    assert(rest.includes(59) && rest.includes(61) && rest.includes(231));
    assert(rest.includes(20) || rest.slice(0,syscalls-2).includes(1));
    assert(serial.includes('reboot: Power down'));
    assert(serial.replaceAll('\r','').includes('\n'+process.env.EXPECTED_OUTPUT+'\nCPU_PASS\n'));
    const reached=new Set(trace.flatMap(t=>t.markers.map((_,pos)=>pcAt(t,pos))));
    const labels=new Map(execFileSync('nm',[app],{encoding:'utf8'}).trim().split('\n')
      .map(l=>l.split(/\s+/)).filter(a=>a.length===3).map(([addr,,name])=>[name,BigInt('0x'+addr).toString(16)]));
    for (const name of ['_start','main','ascending','puts'])
      assert(reached.has(labels.get(name)),'unreached ELF symbol '+name);
    const code=execFileSync('objdump',['-d','-Mintel','--disassemble=main',app],{encoding:'utf8'});
    for (const [opcode,op] of [['e8','Push'],['ff','Push'],['c3','Pop']]) {
      const sites=Array.from(code.matchAll(/^\s*([\da-f]+):\s+([\da-f]{2})\s+.*?\b(call|ret)\b/gm))
        .filter(m=>m[2]===opcode).map(m=>m[1]);
      assert(trace.some(t=>t.operations.includes(op) && t.accessPositions.some(pos=>sites.includes(pcAt(t,pos)))),
        'no executed main call/return site for '+opcode);
    }
  } else if (process.env.TLS_C==='1') {
    assert.deepEqual(rest.slice(0,2),[158,57]);
    const middle=rest.slice(2,5);
    assert(middle.includes(61));
    assert.deepEqual(middle.filter(x=>x!==61),[39,60]);
    assert.deepEqual(rest.slice(5,syscalls),[1,169]);
    assert(trace.some(t=>t.operations.includes('WasmCheckMXCSR')));
    assert(trace.some(t=>t.operations.includes('SetRoundingMode')));
    const tls=(BigInt('0x'+symbols.get('tls'))+4096n-4n).toString(16);
    const rows=record.translations.filter(x=>x[1]===tls);
    const writes=rows.filter(x=>x[2]==='1');
    assert.deepEqual(writes.map(x=>x[4]!=='0'),[false,true,false,true]);
    assert.notEqual(writes[1][4],writes[3][4]);
    assert.equal(rows.at(-1)[4],writes[1][4]); // Parent's backing after wait4.
  } else if (fetchCase) {
    assert.equal(record.fetchFaults.length,faults);
    const boundary=symbols.get('boundary'), second=symbols.get('second_page');
    const entries=name=>trace.filter(t=>t.pc===symbols.get(name));
    const crossing=record.fetchFaults.filter(([rip,va])=>rip!==va);
    const tls=['fs_seed','gs_seed'].map(name=>{
      checkAccess(name,'WafexMemoryStore');
      const stores=at(name);
      assert(stores.length && stores.every(x=>x[2]==='1'));
      return BigInt('0x'+stores.at(-1)[1]);
    });
    assert.equal(tls[1]-tls[0],4096n);
    assert.equal(tls[0]&4095n,8n);
    assert.deepEqual(rest.slice(0,5),[39,9,158,158,57]);
    const afterFork=rest.slice(5,syscalls-2);
    assert(afterFork.includes(61));
    const child=afterFork.filter(n=>n!==61);
    assert.deepEqual(child,fetchCase==='nx'?[10]:[fetchCase==='cross'?28:10,60]);
    assert.deepEqual(rest.slice(syscalls-2,syscalls),[1,169]);
    assert.equal(serial.includes('segfault'),fetchCase==='nx');
    if (fetchCase==='cross' || fetchCase==='nx') {
      const nx=fetchCase==='nx';
      assert.equal(BigInt('0x'+second)-BigInt('0x'+boundary),2n);
      assert.deepEqual(crossing,[[boundary,second,nx?'15':'14','6f']]);
      assert.deepEqual(pageRequests,Array(nx?1:2).fill([boundary,second]));
      assert.deepEqual(entries('prefix_start').map(t=>t.decoded),[1]);
      assert.deepEqual(entries('boundary').map(t=>[t.bytes,t.decoded,t.maxInstructions]),nx?[]:[[15,1,1]]);
      if (nx) assert(serial.includes('segfault at '+second+' pc '+boundary));
    } else {
      assert.deepEqual(pageRequests,[]);
      assert.deepEqual(crossing,[]);
      if (fetchCase==='edge') {
        assert.equal(entries('landing').length,1);
        assert(!record.fetchFaults.some(([,va])=>va===second));
      } else {
        assert.equal(fetchCase,'smc');
        const edited=entries('edited');
        assert.equal(edited.length,2);
        assert.notEqual(edited[0].block,edited[1].block);
        assert.equal(edited[1].maxInstructions,1);
        const store=at('rewrite').at(-1);
        assert.equal(store[2],'1');
        assert.equal(BigInt('0x'+store[1]),BigInt('0x'+symbols.get('edited'))+1n);
        assert.equal(BigInt('0x'+store[3])&12n,12n);
        assert.equal(entries('rewrite').at(-1).decoded,1);
      }
    }
  } else if (replace) {
    assert.deepEqual(rest.slice(0,syscalls),[39,9,9,11,1,169]);
    const old=at('old_seed'), fresh=at('new_read'), add=at('new_add');
    for (const [rows,write] of [[old,'1'],[fresh,'0'],[add,'1']]) {
      assert.deepEqual(rows.map(x=>x[4]!=='0'),[false,true]);
      assert(rows.every(x=>x[1]===old[0][1] && x[2]===write));
    }
    assert.equal(fresh[0][3],'0'); // MAP_FIXED removed the old PTE.
    assert.notEqual(fresh[1][4],old[1][4]);
    assert.equal(add[0][3],fresh[1][3]); // Linux zero page, no write grant.
    assert.notEqual(add[1][4],fresh[1][4]);
    const neighbor=at('neighbor_read');
    assert.equal(neighbor.length,1);
    assert.equal(neighbor[0][4],at('neighbor_seed').at(-1)[4]);
    assert.notEqual(neighbor[0][4],'0');
    assert.equal(BigInt('0x'+neighbor[0][1])-BigInt('0x'+old[0][1]),4096n);
    assert(!serial.includes('segfault'));
  } else if (split) {
    if (atomic) checkAtomic('split_store','AtomicFetchAdd');
    const stores=at('split_store'), loads=at('split_load');
    const [first,second]=stores;
    assert.equal(BigInt('0x'+first[1])%4096n,4093n);
    assert.equal(BigInt('0x'+second[1])-BigInt('0x'+first[1]),3n);
    assert.notEqual(first[4],'0');
    assert.equal(second[4],'0');
    assert(stores.every(x=>x[2]==='1'));
    assert.equal(first[0],second[0]);
    if (rmw) assert.equal(retired,readonly?72:78);
    else if (vector) assert.equal(retired,readonly?83:93);
    else assert.equal(retired,readonly?71:(atomic?76:73));
    if (readonly) {
      assert.equal(stores.length,2);
      assert.equal(loads.length,0);
      assert(serial.includes('segfault at '+second[1]+' pc '+second[0]));
    } else {
      assert.equal(stores.length,rmw?6:4);
      assert.deepEqual(stores.slice(2,4).map(x=>x[1]),[first[1],second[1]]);
      if (rmw) assert.deepEqual(stores.slice(4),stores.slice(2,4));
      assert(stores.slice(2).every(x=>x[4]!=='0'));
      assert.equal(stores[2][4],first[4]);
      assert.notEqual(stores[3][4],first[4]);
      assert.deepEqual(loads.map(x=>x[1]),[first[1],second[1]]);
      assert(loads.every(x=>x[2]==='0' && x[4]!=='0'));
      assert(!serial.includes('segfault'));
    }
  } else {
    for (const name of ['wide_store','wide_load']) {
      assert(trace.some(t=>t.accessPositions.some(pos=>pcAt(t,pos)===symbols.get(name))));
      assert.equal(at(name).length,0,'unexpected miss on hot page');
    }
    const fresh=at('fresh'), seed=at('seed'), child=at('mm_child');
    const store=at('child_store'), parent=at('parent_read');
    if (rmw) {
      assert.equal(retired,readonly?81:84);
    } else if (vector) {
      assert.equal(retired,readonly?90:97);
      assert.equal(at('vector_seed').length,0,'hot vector load unexpectedly missed');
    } else if (atomic) {
      checkAtomic('child_store','AtomicFetchAdd');
      assert.equal(retired,readonly?80:96);
      assert.equal(store[0][6],limitPerBlock===1?'0':'1');
      if (!readonly) {
        assert.equal(store[1][5],symbols.get('child_store'));
        assert.equal(store[1][6],'0');
        for (const [label,op] of [['hot_swap','AtomicSwap'],['cas_miss','CAS'],['cas_hit','CAS']]) {
          checkAtomic(label,op);
          assert.equal(at(label).length,0,'expected inline Wasm atomic at '+label);
        }
      }
    } else if (process.env.PREFIX_FAULT==='1') {
      const cold=at('cold_store');
      assert.deepEqual(cold.map(x=>x[4]!=='0'),[false,true]);
      assert(cold.every(x=>x[2]==='1' && x[1]===cold[0][1]));
      assert.equal(cold[1][5],symbols.get('cold_store'));
      assert.equal(cold[1][6],'0');
      assert.equal(retired,readonly?97:100);
      if (limitPerBlock===32) {
        const before=trace[parseInt(cold[0][7],16)-1];
        assert.equal(before.pc,symbols.get('prefix_begin'));
        assert.equal(before.decoded,7);
        assert.deepEqual(before.accessPositions,[0,2,5]);
        assert.equal(pcAt(before,2),symbols.get('prefix_commit'));
        assert.equal(cold[0][6],'5');
        assert.equal(store[0][6],'2');
        assert.equal(trace.filter(t=>t.pc===before.pc).length,1);
      }
    } else assert.equal(retired,79);
    assert.deepEqual(fresh.map(x=>x[4]!=='0'),[false,true]);
    assert.deepEqual(seed.map(x=>x[4]!=='0'),[false,true]);
    const originalPage=seed[1][4];
    assert.notEqual(originalPage,fresh[1][4]);
    assert.equal(child.at(-1)[4],originalPage);
    assert.equal(parent.at(-1)[4],originalPage);
    assert.equal(BigInt('0x'+store[0][3])>>10n,BigInt('0x'+seed[1][3])>>10n);
    for (const row of [...fresh,...seed,...child,...store,...parent]) assert.equal(row[1],fresh[0][1]);
    assert.equal(store[0][2],'1');
    assert.equal(store[0][4],'0');
    assert.equal(BigInt('0x'+store[0][3])&5n,1n); // present, not writable
    if (readonly) {
      assert.equal(store.length,1);
      assert(serial.includes('segfault at '+store[0][1]+' pc '+store[0][0]));
    } else {
      assert.equal(store.length,2);
      assert.notEqual(store[1][4],'0');
      assert.notEqual(store[1][4],originalPage);
      assert(!serial.includes('segfault'));
    }
  }
  if (!x87 && !trapCase && !app && !replace && !fetchCase && process.env.TLS_C!=='1') {
    assert.equal(syscalls,8);
    assert.deepEqual(rest.slice(0,3),[39,9,57]);
    assert.deepEqual(rest.slice(3,5).sort((a,b)=>a-b),readonly?[10,61]:[60,61]);
    assert.deepEqual(rest.slice(syscalls-3,syscalls),[11,1,169]);
  }
} else {
  assert.equal(blocks,installs+hits);
  if (process.env.SHORT_SLICE==='1') {
    assert(interrupts>0);
    assert(hits>0 && hits<iterations-1);
  } else assert.equal(hits,iterations-1);
  assert.equal(retired,23+3*iterations+(fork?24:0)-(wrong?1:0));
  if (fork) {
    assert.equal(syscalls,7);
    assert.deepEqual(rest.slice(0,2),[39,57]);
    assert.deepEqual(rest.slice(2,5).sort((a,b)=>a-b),[1,60,61]);
    assert.deepEqual(rest.slice(5,7),[1,169]);
  } else {
    assert.equal(syscalls,3);
    assert.deepEqual(rest.slice(0,3),[39,1,169]);
  }
}
assert.equal(trace[0].pc,BigInt(process.env.TEXT_ADDRESS??'0x401000').toString(16));

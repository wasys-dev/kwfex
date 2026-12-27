// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

function outcomes({values},mode) {
  if (mode==='replace') return values.slice(5);
  if (['cross','nx','edge','smc','tls','musl','de','overflow','ud','gp','x87'].includes(mode)) {
    // Only wait4 can move around the child syscalls.
    return [...values.slice(5,9),...values.slice(9).filter(x=>x!==61)];
  }
  // After fork the parent's wait4 may precede or follow the child's
  // exit/mprotect. Only these two positions can change places.
  assert.equal(values[6],8);
  assert.deepEqual(values.slice(9,12),[39,9,57]);
  const pair=values.slice(12,14).sort((a,b)=>a-b);
  assert.deepEqual(pair,mode.endsWith('readonly')?[10,61]:[60,61]);
  return [...values.slice(5,12),...pair,...values.slice(14)];
}
const [base,...modes]=process.argv.slice(2);
assert(modes.length>0);
for (const mode of modes) {
  const [one,many]=[1,32].map(limit=>JSON.parse(
    readFileSync(base+'/'+limit+'/'+mode+'/dispatch.json','utf8')));
  for (const field of ['compiler','kernel','initrd','application','marker','exit','pageRequests','fetchFaults'])
    assert.deepEqual(many[field],one[field]);
  assert.deepEqual(outcomes(many,mode),outcomes(one,mode));
  if (one.exception || many.exception) {
    // Only the installation sequence number varies with grouping.
    assert.deepEqual(many.exception.toSpliced(9,1),one.exception.toSpliced(9,1));
  }
  assert(many.values[1]<one.values[1]);
  // ASLR and page allocation may differ between boots.
  const accesses=r=>r.translations.map(([pc,,write,,host])=>[pc,write,host==='0']);
  assert.deepEqual(accesses(many),accesses(one));
  if (one.dataFaults || many.dataFaults) {
    // On the first touch RAX still holds mmap's ASLR-dependent return value.
    // Normalize only that pointer, RBX and the fault VA against the mapping.
    const faults=r=>{
      const base=BigInt('0x'+r.dataFaults[0][5]);
      const offset=x=>BigInt('0x'+x)-base;
      // The parent's path to wait4 can run before or after a child fault.
      // Compare total retirement in outcomes(), not this global timestamp.
      return r.dataFaults.map(([pc,va,write,flags,rax,rbx,,pfec,rmw],i)=>
        [pc,offset(va),write,flags,i===0?offset(rax):rax,offset(rbx),pfec,rmw]);
    };
    assert.deepEqual(faults(many),faults(one));
  }
  console.log({mode,retired:many.values[5],single:one.values[1],grouped:many.values[1]});
}

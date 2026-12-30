// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {readFileSync as read} from "node:fs";
const width=process.argv[2], modes=process.argv.slice(3);
const names=["deflate","inflate","gzip-read","zip-write","zip-read","tiny-deflate"];
const reference={}, samples={}, retries={};
for (const mode of modes) for (const pass of [1,2]) {
  const cpu=["direct","absent"].includes(mode)?"stock":"thunk";
  const run=JSON.parse(read("results/"+width+"-"+pass+"-"+cpu+"-"+mode+".json"));
  assert.equal(run.exit.kind,"halt");
  assert.equal(run.exit.reason,"halt");
  assert.equal(run.exit.code,0);
  const lines=run.stdout.split("\n");
  const extract=tag=>lines.filter(l=>l.startsWith(tag+"=")).map(l=>JSON.parse(l.slice(tag.length+1)));
  for(const marker of ["STREAM_MODE="+mode,"Z3_POWERDOWN=1","PY_ZLIB_EXIT=0"])
    assert.equal(lines.filter(l=>l===marker).length,1);
  const checks=extract("STREAM_CHECKS"), end=extract("STREAM_END"), rows=extract("STREAM_OBS");
  assert.equal(checks.length,1);
  assert.equal(end.length,1);
  assert.deepEqual(rows.map(x=>x[0]),names);
  const active=mode==="enabled" || mode==="batch";
  for(const counters of [checks[0],end[0]]) {
    const [dc,ic,closed,fallback,steps]=counters;
    assert.equal(dc+ic,closed,"leaked stream "+counters);
    if(active) {
      assert.ok(dc>=10 && ic>=20 && steps>0,"not streaming "+counters);
      assert.equal(fallback,1,"only the deliberate unsupported init may fall back");
    } else {
      assert.equal(dc+ic+steps,0);
      if(mode==="absent") assert.ok(fallback>0);
    }
  }
  for (const [name,n,checksum,times,delta] of rows) {
    assert.equal(n,name==="tiny-deflate"?16:1);
    assert.equal(times.length,3);
    assert.ok(times.every(x=>Number.isSafeInteger(x)&&x>0));
    reference[name]??=checksum;
    assert.deepEqual(checksum,reference[name],mode+" "+name);
    const [dc,ic,closed,fallback,steps,,,din,dout,iin,iout]=delta;
    const def=["deflate","zip-write","tiny-deflate"].includes(name);
    const calls=n*times.length;
    if(active) {
      assert.equal(fallback,0);
      assert.equal(def?dc:ic,calls,name+" opens "+delta);
      assert.equal(closed,calls);
      assert.equal(def?ic:dc,0);
      assert.ok(steps>=calls);
      assert.equal(def?din:iout,calls*(n===1?1048576:128));
      assert.ok((def?dout:iin)>0);
    } else {
      assert.equal(dc+ic+closed+steps,0);
      assert.equal(fallback,mode==="absent"?calls:0);
    }
    ((samples[name]??={})[mode]??=[]).push(...times.map(t=>t/n/1e6));
  }
  if (active) (retries[mode]??=[]).push(end[0][6]);
  console.log("PASS",width,mode,pass,"halt=0",JSON.stringify(end[0]));
}
for (const [i,count] of retries.batch.entries()) {
  assert.ok(count>0 && count<retries.enabled[i],JSON.stringify(retries));
}
console.log("RETRIES",JSON.stringify(retries));
console.log("|ms per operation|"+modes.join("|")+"|direct / batch|enabled / batch|");
console.log("|---|"+"---:|".repeat(modes.length+2));
for(const name of names){
  const ns=modes.map(m=>{const a=samples[name][m].sort((a,b)=>a-b); return (a[2]+a[3])/2;});
  console.log("|"+name+"|"+ns.map(n=>n.toFixed(3)).join("|")+"|"+(ns[0]/ns.at(-1)).toFixed(2)+"x|"+(ns.at(-2)/ns.at(-1)).toFixed(2)+"x|");
}

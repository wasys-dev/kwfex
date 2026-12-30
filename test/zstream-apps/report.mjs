// SPDX-License-Identifier: MIT
import {readFileSync as read} from "node:fs";
import assert from "node:assert/strict";
const width=process.argv[2];
const modes=["direct","idle","copy","borrow"], names=[process.argv[3]];
const ref={};
console.log("| UP"+width+" application | pass | stock ms | idle ms | copy ms | borrow ms | stock/borrow | copy/borrow | streams | bytes out | borrowed/consumed bytes |");
console.log("|---|---|---|---|---|---|---|---|---|---|---|");
for(const pass of [1,2]) {
  const payload=[];
  const obs=modes.map(mode=>{
    const cpu=mode==="direct"?"stock":"thunk";
    const run=JSON.parse(read("results/"+[width,pass,cpu,mode].join("-")+".json"));
    assert.equal(run.exit.kind,"halt");
    assert.equal(run.exit.reason,"halt");
    assert.equal(run.exit.code,0);
    const lines=run.stdout.split("\n");
    for(const mark of ["APP_MODE="+mode,"PY_ZLIB_EXIT=0","Z3_POWERDOWN=1"])
      assert.equal(lines.filter(x=>x===mark).length,1);
    assert.equal(lines.filter(x=>x.startsWith("APP_CONTROL=")).length,1);
    if (names[0]!=="npm-install") {
      const records=lines.filter(x=>x.startsWith("APP_PAYLOAD=")).map(x=>JSON.parse(x.slice(12)));
      assert.equal(records.length,1);
      const [times,counts]=records[0];
      assert.equal(times.length,4);
      assert.equal(counts.length,mode==="copy"||mode==="borrow"?1:0);
      payload.push(times.slice(1).sort((a,b)=>a-b)[1]/1e6);
    }
    const rows=lines.filter(x=>x.startsWith("APP_OBS=")).map(x=>JSON.parse(x.slice(8)));
    assert.deepEqual(rows.map(r=>r[0]),names);
    for(const [name,ns,n,sha,stats] of rows) {
      assert.ok(Number.isSafeInteger(ns)&&ns>0&&n>100);
      ref[name]??=[n,sha];
      assert.deepEqual([n,sha],ref[name]);
      assert.equal(stats.length,cpu==="thunk"&&mode!=="idle"?1:0);
    }
    return rows;
  });
  for(const [i,name] of names.entries()) {
    const ms=obs.map(x=>x[i][1]/1e6);
    if (name==="npm-tar") {
      const extract=obs.map(x=>(x[i][6][0]/1e6).toFixed(1));
      console.log("| tar.x only | "+pass+" | "+extract.join(" | ")+" | — | — | — | — | — |");
    }
    if(payload.length) {
      console.log("| in-memory payload | "+pass+" | "+payload.map(t=>t.toFixed(1)).join(" | ")+
        " | "+(payload[0]/payload[3]).toFixed(3)+" | "+(payload[2]/payload[3]).toFixed(3)+" | — | — | — |");
    }
    const counts=obs[3][i][4][0];
    for(const row of [obs[2][i],obs[3][i]]) {
      const [def,opened,closed]=row[4][0];
      assert.equal(def,0);
      assert.equal(opened,closed+row[7][0]);
    }
    // Node can explicitly close the final inflater or leave it for exit.
    for(const k of [0,1,3,4]) assert.equal(counts[k],obs[2][i][4][0][k]);
    assert.deepEqual(counts.slice(7),obs[2][i][4][0].slice(7));
    const bytes=obs[3][i][5][0][3];
    const ratio=counts[10]?(ms[0]/ms[3]).toFixed(3):"no hit";
    console.log("| "+[name,pass,...ms.map(n=>n.toFixed(1)),ratio,bytes?(ms[2]/ms[3]).toFixed(3):"no borrow",counts[1],counts[10],bytes+"/"+counts[9]].join(" | ")+" |");
  }
}

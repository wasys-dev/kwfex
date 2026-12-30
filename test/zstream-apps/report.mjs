// SPDX-License-Identifier: MIT
import {readFileSync as read} from "node:fs";
import assert from "node:assert/strict";
const width=process.argv[2];
const modes=["direct","idle","batch"], names=["pip","npm-tar","npm-install"];
const ref={};
console.log("| UP"+width+" application | pass | stock ms | idle ms | enabled ms | stock/enabled | inflate streams | bytes out |");
console.log("|---|---|---|---|---|---|---|---|");
for(const pass of [1,2]) {
  const obs=modes.map(mode=>{
    const cpu=mode==="direct"?"stock":"thunk";
    const run=JSON.parse(read("results/"+[width,pass,cpu,mode].join("-")+".json"));
    assert.equal(run.exit.kind,"halt");
    assert.equal(run.exit.reason,"halt");
    assert.equal(run.exit.code,0);
    const lines=run.stdout.split("\n");
    for(const mark of ["APP_MODE="+mode,"PY_ZLIB_EXIT=0","Z3_POWERDOWN=1"])
      assert.equal(lines.filter(x=>x===mark).length,1);
    const rows=lines.filter(x=>x.startsWith("APP_OBS=")).map(x=>JSON.parse(x.slice(8)));
    assert.deepEqual(rows.map(r=>r[0]),names);
    for(const [name,ns,n,sha,stats] of rows) {
      assert.ok(Number.isSafeInteger(ns)&&ns>0&&n>100);
      ref[name]??=[n,sha];
      assert.deepEqual([n,sha],ref[name]);
      assert.equal(stats.length,mode==="batch"?1:0);
    }
    return rows;
  });
  for(const [i,name] of names.entries()) {
    const ms=obs.map(x=>x[i][1]/1e6);
    const counts=obs[2][i][4][0];
    const ratio=counts[10]?(ms[0]/ms[2]).toFixed(3):"no hit";
    console.log("| "+[name,pass,...ms.map(n=>n.toFixed(1)),ratio,counts[1],counts[10]].join(" | ")+" |");
  }
}

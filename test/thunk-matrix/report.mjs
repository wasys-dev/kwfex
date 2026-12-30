// SPDX-License-Identifier: MIT
import {readFileSync as read} from "node:fs";
import {crc32} from "node:zlib";
import assert from "node:assert/strict";
const width = process.argv[2];
const modes = ["direct","borrow","uniform","split"];
const cases = new Map();
for (const [size,n] of [[64,4096],[1023,1024],[1024,1024],[2048,1024],[4095,512],[4096,512],
                        [8192,256],[16383,128],[16384,128],[65536,64],[524288,8]]) {
  const buf = Buffer.alloc(size*n);
  buf.fill(Buffer.from(Array.from({length:size}, (_,i) => i & 255)));
  let a=1, b=0;
  for (const byte of buf) { a=(a+byte)%65521; b=(b+a)%65521; }
  for (const [fn,checksum] of [["crc32",crc32(buf)],["adler32",65536*b+a]]) {
    cases.set(fn+"-"+size,{size,n,checksum,samples:{}});
  }
}
const zip = {};
const zipCrc = crc32(Buffer.alloc(8388608).fill(Buffer.from(Array.from({length:256},(_,i)=>i))));
for (const mode of modes) for (const pass of [1,2]) {
  const label = (mode === "direct" ? "stock-" : "thunk-")+mode+"_"+pass;
  const run = JSON.parse(read("results/"+width+"-"+pass+"-"+label+".json"));
  assert.equal(run.label,label);
  assert.equal(run.exit.kind,"halt");
  assert.equal(run.exit.reason,"halt");
  assert.equal(run.exit.code,0);
  const lines = run.stdout.split("\n");
  for (const mark of ["ORDER="+pass,"MODE="+mode,"PY_ZLIB_EXIT=0","Z3_POWERDOWN=1"])
    assert.equal(lines.filter(s=>s===mark).length,1,mark);
  assert.ok(!run.stdout.includes("KWFEX_THUNK_STATS"));
  const rows = lines.filter(l=>l.startsWith("OBS=")).map(l=>JSON.parse(l.slice(4)));
  assert.equal(rows[0][0],pass === 1 ? "crc32-64" : "crc32-524288");
  const seen = new Set();
  let served=0, skipped=0, countedFallback=0;
  for (const [key,[n,value,times,delta]] of rows) {
    assert.ok(cases.has(key) && !seen.has(key),key);
    seen.add(key);
    const c = cases.get(key);
    assert.equal(n,c.n);
    assert.equal(value,c.checksum,key);
    assert.equal(times.length,5);
    assert.ok(times.every(t=>Number.isSafeInteger(t)&&t>0));
    const count = n*times.length;
    let expected = {};
    const cutoff = mode === "split" ? (key.startsWith("crc32-") ? 1024 : 16384) : 4096;
    if (mode !== "direct") {
      if (c.size>=cutoff) {
        expected = {calls_total:count,thunk_ok:count,thunk_chunks:count,bytes_thunked:count*c.size};
        served += count;
      } else {
        // The production entry goes straight to the original function. The
        // very same loaded shim must also show full hit counts above the chosen threshold.
        skipped += count;
      }
    }
    assert.deepEqual(delta,expected,JSON.stringify({mode,key,pass,delta,expected}));
    (c.samples[mode] ??= []).push(...times.map(t=>t/n));
  }
  assert.equal(seen.size,cases.size);
  const zipRows = lines.filter(l=>l.startsWith("ZIP="));
  assert.equal(zipRows.length,1);
  const [crc,bad,times,counts] = JSON.parse(zipRows[0].slice(4));
  assert.equal(crc,zipCrc);
  assert.equal(bad,"fixture");
  assert.equal(times.length,5);
  assert.ok(times.every(t=>Number.isSafeInteger(t)&&t>0));
  // This CPython also checks the seven-byte member name and initializes
  // the running CRC with an empty buffer on each open. The old gate logs
  // the empty call but only accounts nonempty bytes as fallback.
  const body = {calls_total:40,thunk_ok:40,thunk_chunks:40,bytes_thunked:41943040};
  assert.deepEqual(counts,mode==="direct" ? {} : body);
  console.log("ZIP_OK",mode,pass,crc,bad,JSON.stringify(counts));
  (zip[mode] ??= []).push(...times);
  console.log("PASS",width,mode,pass,{served,skipped,halt:run.exit.code});
}
const median = xs => {
  const a = [...xs].sort((x,y)=>x-y);
  return (a[4]+a[5])/2;
};
console.log("### Linux CPython, memory"+width+", median ns/call (two reversed boots)");
console.log("|case|"+modes.join("|")+"|stock / split|uniform / split|");
console.log("|---|"+"---:|".repeat(modes.length+2));
for (const [key,c] of cases) {
  const ns=modes.map(mode=>median(c.samples[mode]));
  console.log("|"+key+"|"+ns.map(t=>t.toFixed(1)).join("|")+"|"+(ns[0]/ns.at(-1)).toFixed(2)+"x|"+(ns.at(-2)/ns.at(-1)).toFixed(2)+"x|");
}

const elapsed = modes.map(mode=>median(zip[mode])/1e6);
console.log("|zipfile.testzip 8 MiB (ms)|"+elapsed.map(t=>t.toFixed(2)).join("|")+"|"+
  (elapsed[0]/elapsed.at(-1)).toFixed(2)+"x|"+(elapsed.at(-2)/elapsed.at(-1)).toFixed(2)+"x|");

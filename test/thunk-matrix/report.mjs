// SPDX-License-Identifier: MIT
import {readFileSync as read} from "node:fs";
import {crc32} from "node:zlib";
import assert from "node:assert/strict";
const width = process.argv[2];
const modes = ["direct","scalar","braided","gated","fast","borrow"];
const cases = new Map();
for (const [size,n] of [[64,4096],[1024,1024],[4095,512],[4096,512],
                        [8192,256],[65536,64],[524288,8]]) {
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
  const label = (mode === "direct" ? "stock-" : "thunk-")+mode;
  const run = JSON.parse(read("results/"+width+"-"+pass+"-"+label+".json"));
  assert.equal(run.label,label);
  assert.equal(run.exit.kind,"halt");
  assert.equal(run.exit.reason,"halt");
  assert.equal(run.exit.code,0);
  const lines = run.stdout.split("\n");
  for (const mark of ["MODE="+mode,"PY_ZLIB_EXIT=0","Z3_POWERDOWN=1"])
    assert.equal(lines.filter(s=>s===mark).length,1,mark);
  assert.ok(!run.stdout.includes("KWFEX_THUNK_STATS"));
  const rows = lines.filter(l=>l.startsWith("OBS=")).map(l=>JSON.parse(l.slice(4)));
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
    if (mode !== "direct") {
      if (c.size>=4096 || mode==="scalar" || mode==="braided") {
        expected = {calls_total:count,thunk_ok:count,thunk_chunks:count,bytes_thunked:count*c.size};
        served += count;
      } else if (mode==="gated") {
        expected = {calls_total:count,fallback_below_threshold:count,bytes_fallback:count*c.size};
        countedFallback += count;
      } else {
        // The production entry goes straight to the original function. The
        // very same loaded shim must also show full hit counts at >= 4096.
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
  const expectedZip = {
    direct: {},
    scalar: {calls_total:50,thunk_ok:45,thunk_chunks:45,bytes_thunked:41943075},
    gated: {...body,calls_total:50,bytes_fallback:35,fallback_below_threshold:5},
    fast: body,
    borrow: body,
  };
  assert.deepEqual(counts,expectedZip[mode==="braided" ? "scalar" : mode]);
  console.log("ZIP_OK",mode,pass,crc,bad,JSON.stringify(counts));
  (zip[mode] ??= []).push(...times);
  console.log("PASS",width,mode,pass,{served,countedFallback,skipped,halt:run.exit.code});
}
const median = xs => {
  const a = [...xs].sort((x,y)=>x-y);
  return (a[4]+a[5])/2;
};
console.log("### Linux CPython, memory"+width+", median ns/call (two reversed boots)");
console.log("|case|"+modes.join("|")+"|stock / borrow|fast / borrow|");
console.log("|---|"+"---:|".repeat(modes.length+2));
for (const [key,c] of cases) {
  const ns=modes.map(mode=>median(c.samples[mode]));
  console.log("|"+key+"|"+ns.map(t=>t.toFixed(1)).join("|")+"|"+(ns[0]/ns.at(-1)).toFixed(2)+"x|"+(ns.at(-2)/ns.at(-1)).toFixed(2)+"x|");
}

const elapsed = modes.map(mode=>median(zip[mode])/1e6);
console.log("|zipfile.testzip 8 MiB (ms)|"+elapsed.map(t=>t.toFixed(2)).join("|")+"|"+
  (elapsed[0]/elapsed.at(-1)).toFixed(2)+"x|"+(elapsed.at(-2)/elapsed.at(-1)).toFixed(2)+"x|");

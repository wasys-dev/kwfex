// SPDX-License-Identifier: MIT
import {readFileSync as read} from "node:fs";
import assert from "node:assert/strict";
import {crc32} from "node:zlib";
const width = process.argv[2];
const plan = JSON.parse(read("results/plan.json"));
const modes = ["direct", "full", "adler"];
assert.deepEqual(Object.values(plan.modes), modes);
const calls = {64:2048,65:2048,256:1024,1024:512,4096:256,8192:128,65536:16};
const samples = {};
const marker = (text, name) => {
  const lines = text.split("\n").filter(line => line.startsWith(name));
  assert.equal(lines.length, 1, name);
  return lines[0].slice(name.length);
};
const median = a => (a.sort((x,y) => x-y)[3]+a[4])/2;
const reference = {};
for (const [size,n] of Object.entries(calls)) {
  const buf = Buffer.alloc(Number(size) * n);
  const pattern = Buffer.from(Array.from({length:Number(size)}, (_,i) => i & 255));
  buf.fill(pattern);
  reference["crc32-"+size] = crc32(buf);
  let a=1,b=0;
  for (const byte of buf) { a=(a+byte)%65521; b=(b+a)%65521; }
  reference["adler32-"+size] = b*65536+a;
}
for (const mode of modes) for (const pass of [1,2]) {
  const {stdout,exit} = JSON.parse(read("results/"+width+"-"+pass+"-thunk-"+mode+".json"));
  assert.equal(exit.kind,"halt");
  assert.equal(exit.code,0);
  assert.equal(exit.reason,"halt");
  assert.equal(marker(stdout,"POLICY_MODE="),mode);
  const out = JSON.parse(marker(stdout,"POLICY_RESULTS="));
  let served=0, bytes=0, bypass=0, directBytes=0;
  for (const [key,value] of Object.entries(reference)) {
    const [n,checksum,ns] = out[key];
    const size = Number(key.split("-")[1]);
    assert.equal(checksum,value,key);
    assert.equal(n,calls[size]);
    assert.equal(ns.length,4);
    assert.ok(ns.every(x=>Number.isSafeInteger(x)&&x>0));
    ((samples[key] ??= {})[mode] ??= []).push(...ns.map(x=>x/n));
    // Unexported CRC symbols bypass the wrapper entirely, including its stats.
    if (mode==="adler" && key.startsWith("crc32-")) continue;
    if (size<8192) { bypass += n*5; directBytes += n*size*5; }
    else { served += n*5; bytes += n*size*5; }
  }
  if (mode==="direct") { assert.ok(!stdout.includes("KWFEX_THUNK_STATS")); continue; }
  const counters = marker(stdout,"KWFEX_THUNK_STATS ");
  console.error({mode,pass,counters});
  const st = Object.fromEntries(counters.split(" ").map(s=>s.split("=")));
  for (const [field,val] of Object.entries({calls_total:served+bypass,thunk_ok:served,bytes_thunked:bytes,
    fallback_below_threshold:bypass,bytes_fallback:directBytes,fallback_builtin_sw:0,
    fallback_guest_fault:0,fallback_unavailable:0,fallback_disabled:0,
    fallback_bad_response:0,fallback_transport_error:0,fallback_invalid:0,fallback_overflow:0}))
    assert.equal(Number(st[field]),val,field);
}
console.log("### CPython memory"+width+" median ns/call");
console.log("|checksum-bytes|unmatched/direct|full 8192|Adler only 8192|full / selective|");
console.log("|---|---:|---:|---:|---:|");
for (const [key,row] of Object.entries(samples)) {
  const v=modes.map(mode=>median(row[mode]));
  console.log("|"+key+"|"+v.map(n=>n.toFixed(1)).join("|")+"|"+(v[1]/v[2]).toFixed(2)+"x|");
}

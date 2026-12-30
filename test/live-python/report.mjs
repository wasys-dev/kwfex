// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {evaluatePythonZlibRuns} from "../../vendor/wasys/integration/upstream-distro/python-zlib-probe/check-python-zlib-oracle.mjs";
const read = path => readFileSync(path, "utf8");
const marker = (text, key) => {
  const lines = text.split("\n").filter(line => line.startsWith(key));
  assert.equal(lines.length, 1, key);
  return lines[0].slice(key.length);
};
const median = list => {
  const a = [...list].sort((x, y) => x - y);
  return (a[Math.floor(a.length / 2)] + a[Math.floor((a.length - 1) / 2)]) / 2;
};
const width = process.argv[2];
const native = read("results/native.txt");
const reference = JSON.parse(marker(native, "PY_ZLIB_RESULT="));
const samples = JSON.parse(marker(native, "PY_TIMES="));
const labels = ["stock-direct", "stock-disabled", "stock-enabled", "thunk-disabled", "thunk-enabled"];
const elapsed = new Map(labels.map(label => [label, {}]));
const counts = {"64":2048, "4096":256, "65536":16};
const minCalls = 2 * 4 * Object.values(counts).reduce((a,b) => a+b, 0);
const minBytes = 2 * 4 * Object.entries(counts).reduce((sum,[size,n]) => sum+Number(size)*n, 0);
for (const pass of [1,2]) {
  const runs = labels.map(label => JSON.parse(read("results/"+width+"-"+pass+"-"+label+".json")));
  const report = evaluatePythonZlibRuns(runs.slice(1));
  assert.ok(report.ok, JSON.stringify(report.errors));
  for (const [index, run] of runs.entries()) {
    const {label, stdout} = run;
    assert.equal(label, labels[index]);
    assert.equal(marker(stdout, "Z3_MODE="), label.split("-")[1]);
    assert.equal(marker(stdout, "Z3_BOOT_ARCH="), "x86_64");
    assert.equal(marker(stdout, "Z3_BOOT_OS="), "3.21.3");
    assert.deepEqual(JSON.parse(marker(stdout, "PY_ZLIB_RESULT=")), reference, label);
    const times = JSON.parse(marker(stdout, "PY_TIMES="));
    assert.equal(Object.keys(times).length, 6);
    for (const fn of ["crc32","adler32"]) for (const [size,n] of Object.entries(counts)) {
      const key = fn + "-" + size;
      const [calls, value, ns] = times[key];
      assert.equal(calls, n);
      assert.equal(value, samples[key][1], key);
      assert.equal(ns.length, 3);
      assert.ok(ns.every(t => Number.isSafeInteger(t) && t > 0));
      (elapsed.get(label)[key] ??= []).push(...ns.map(t => t/n));
    }
    if (index === 0) {
      assert.ok(!stdout.includes("KWFEX_THUNK_STATS "));
      continue;
    }
    const line = marker(stdout, "KWFEX_THUNK_STATS ");
    const st = Object.fromEntries(line.split(" ").map(pair => {
      const [k,v] = pair.split("="); return [k,Number(v)];
    }));
    const hit = label === "thunk-enabled";
    const expected = hit ? "thunk_ok" : label.endsWith("-disabled") ? "fallback_disabled" : "fallback_unavailable";
    for (const name of ["thunk_ok", "fallback_disabled", "fallback_unavailable", "fallback_builtin_sw",
      "fallback_guest_fault", "fallback_overflow", "fallback_invalid", "fallback_bad_response", "fallback_transport_error"])
      assert.ok(name === expected ? st[name] >= minCalls : st[name] === 0, label+" "+line);
    assert.ok(st[hit ? "bytes_thunked" : "bytes_fallback"] >= minBytes);
    assert.equal(st[hit ? "bytes_fallback" : "bytes_thunked"], 0);
    console.error({width, pass, label, digest: reference.digest, hits: st.thunk_ok, bytes: st.bytes_thunked});
  }
}
console.log("### Linux x86-64 CPython on memory" + width + " — median ns/call");
console.log("|test|" + labels.join("|") + "|direct / service|");
console.log("|---|---|---|---|---|---|---|");
for (const key of Object.keys(samples)) {
  const values = labels.map(l => median(elapsed.get(l)[key]));
  console.log("|"+key+"|"+values.map(x=>x.toFixed(1)).join("|")+"|"+(values[0]/values[4]).toFixed(2)+"x|");
}

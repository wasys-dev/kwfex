// SPDX-License-Identifier: MIT
// Compare end-to-end route costs, including the ordinary KPF1 accounting.
// This is not an isolated measure of the Wasm pixel kernel.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
const text = name => readFileSync(join(process.argv[2], name), "utf8");
function samples(arm) {
  const out = text(arm + "-stdout.txt");
  assert.match(out, /^Z2_VTABLE_M1_PROBE_PASS cases=14 iters=64\r?$/m);
  const rows = new Map();
  for (const m of out.matchAll(/^Z2_VTABLE_M1_RESULT (\{.*\})$/gm)) {
    const r = JSON.parse(m[1]), key = r.op + "/" + r.w + "x" + r.h;
    assert(!rows.has(key));
    assert.match(r.dst_sha256, /^[a-f0-9]{64}$/i);
    assert.deepEqual([r.rounds, r.round_iters, r.ok_count, r.warmup], [4, 16, 64, 4]);
    assert(r.samples.length === 4 && r.samples.every(v => Number.isFinite(v) && v > 0));
    const s = [...r.samples].sort((a, b) => a - b);
    assert(Math.abs(2 * (s[1] + s[2]) - r.qpc_ms) <= 0.00031);
    rows.set(key, r);
  }
  assert.equal(rows.size, 14);
  return rows;
}
const stock = samples("v_stock");
const times = {};
for (const arm of ["kpf1_a", "kdf1_a", "kdf1_b", "kpf1_b"]) {
  const exit = JSON.parse(text(arm + "-exit.json"));
  assert.deepEqual([exit.code, exit.kind, exit.reason], [0, "halt", "halt"]);
  assert.doesNotMatch(text(arm + ".log"), /KDF1_LIVE_(COMMIT|PF|ERROR)/);
  const stats = JSON.parse(text(arm + "-stats.json"));
  assert.equal(stats.label, arm + "_probe");
  if (arm.startsWith("kdf1")) assert(stats.commits >= 816 && stats.primitiveCalls >= 272);
  else assert(stats.commits === 0 && stats.primitiveCalls >= 1088);
  const lines = text(arm + "-stderr.txt").match(/Z2_VTABLE_M1_GUEST_COUNTERS .*/g) ?? [];
  const counts = lines.map(line => line.match(/^Z2_VTABLE_M1_GUEST_COUNTERS accepted=(\d+) stock_x86=0 pre_accept_fb=0 post_accept_err=0\r?$/));
  assert(counts.length && counts.every(Boolean) && Math.max(...counts.map(c => Number(c[1]))) >= 1088);
  times[arm] = samples(arm);
  for (const [key, r] of stock) assert.equal(times[arm].get(key)?.dst_sha256, r.dst_sha256);
}
const rows = [...stock.keys()].map(key => {
  const ms = Object.fromEntries(Object.entries(times).map(([arm, map]) => [arm, map.get(key).qpc_ms]));
  return { key, ms, speedupAB: ms.kpf1_a / ms.kdf1_a, speedupBA: ms.kpf1_b / ms.kdf1_b };
});
console.log(JSON.stringify({ scope: "Wine PE route QPC, same C1; overlap stays KPF1", halts: 4, rows }));

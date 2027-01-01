// SPDX-License-Identifier: MIT
// Compare the same e_auto_simd route in AB/BA order with the stock and v128 controls.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { assertComparableArmStats } from "./abi10_inline_d_bridge.mjs";

assert.equal(process.argv.length, 3, "usage: node compare_frontend_simd.mjs OUT");
const out = process.argv[2];
const read = (dir, name) => readFileSync(join(out, dir, name), "utf8");
const json = (dir, name) => JSON.parse(read(dir, name));
const previousSha = "a1dce9ceca2ed09ebb79709ee9254d315a42ff6bc1842fb98c34d8e09ac7a025";
const currentSha = "298410198151956ddac3b69894ea2708b5b2c720fc8e344cb19429250cebff1c";
const runs = {
  stock: ["", "a_stock", null], v128: ["", "z3e_v128", null],
  previousA: ["", "e_auto_simd", previousSha], currentA: ["current-a", "e_auto_simd", currentSha],
  currentB: ["current-b", "e_auto_simd", currentSha], previousB: ["previous-b", "e_auto_simd", previousSha],
};
const evidence = {};
function marker(log, line, label) {
  assert.equal(log.split(/\r?\n/).filter(s => s === line).length, 1, label);
}
function repeatRows(log, label) {
  marker(log, "Z2_ALPHABLEND_REPEAT_PASS cases=2 iters=64", label + " pass");
  const lines = log.split(/\r?\n/).filter(s => s.startsWith("Z2_REPEAT_AB_RESULT"));
  assert.equal(lines.length, 2, label + " results");
  const rows = {};
  for (const line of lines) {
    const match = /^Z2_REPEAT_AB_RESULT (\{.*\})$/.exec(line);
    assert(match, label + " malformed result");
    const r = JSON.parse(match[1]);
    assert([64, 256].includes(r.w) && r.h === r.w && !rows[r.w], label + " geometry");
    assert.deepEqual([r.warmup, r.rounds, r.round_iters, r.iters, r.ok_count], [4, 4, 16, 64, 64]);
    assert.match(r.dst_sha256, /^[0-9a-f]{64}$/);
    assert(Array.isArray(r.samples) && r.samples.length === 4 && r.samples.every(v => Number.isFinite(v) && v > 0));
    const s = [...r.samples].sort((a, b) => a - b);
    assert(Number.isFinite(r.qpc_ms) && r.qpc_ms > 0 && Number.isFinite(r.qpc_batch_median_ms) &&
      Math.abs(r.qpc_ms - 2 * (s[1] + s[2])) <= 0.00031 &&
      Math.abs(r.qpc_batch_median_ms - (s[1] + s[2]) / 2) <= 0.00011, label + " QPC");
    rows[r.w] = r;
  }
  return rows;
}
function safeStats(s, label) {
  assert.equal(s.x86FallbackCalls, 0, label + " x86 fallback");
  assert.equal(s.codeFlagDirectWriteViolations, 0, label + " code flag");
  assert(s.liveWineModeDAccepted === true && s.liveLinuxIntegration === true, label + " acceptance");
  for (const k of ["wasmOnlyMs", "totalDispatchMs"])
    assert(Number.isFinite(s[k]) && s[k] >= 0, label + " " + k);
}
function primary(s, count, fallback, label) {
  assert.equal(s.primaryModule.wasmBlendCommits, count, label + " primary commits");
  assert.equal(s.checkedModeCFallback?.wasmBlendCommits ?? 0, fallback, label + " checked Mode C commits");
}
for (const [name, [dir, arm, sha]] of Object.entries(runs)) {
  const label = name + "/" + arm;
  const exit = json(dir, arm + "-exit.json");
  assert.deepEqual([exit.code, exit.kind, exit.reason], [0, "halt", "halt"], label + " halt");
  const smokeOut = read(dir, arm + "-stdout.txt");
  marker(smokeOut, "Z2_ALPHABLEND_PROBE_PASS cases=6", label + " smoke pass");
  const smokeErr = read(dir, arm + "-stderr.txt");
  const repeatErr = read(dir, arm + "-repeat-stderr.txt");
  assert.doesNotMatch(repeatErr, /Z2_WINE_BLEND_THUNK_HIT|Z2_WINE_BLEND_STOCK_CALL|Z2_WINE_BLEND_THUNK_ERROR/);
  const repeat = repeatRows(read(dir, arm + "-repeat-stdout.txt"), label);
  if (name === "stock") {
    evidence[name] = { exit, smokeOut, repeat };
    continue;
  }
  assert.equal(smokeOut, evidence.stock.smokeOut, label + " smoke stdout parity");
  assert.equal((smokeErr.match(/Z2_WINE_BLEND_THUNK_HIT/g) ?? []).length, 5, label + " smoke hits");
  assert.doesNotMatch(smokeErr, /Z2_WINE_BLEND_STOCK_CALL|Z2_WINE_BLEND_THUNK_ERROR/);
  const pe = json(dir, arm + "-stats.json"), rep = json(dir, arm + "-repeat-stats.json");
  const cow = json(dir, arm + "-cow-stats.json");
  for (const [phase, s] of Object.entries({ pe, rep, cow })) {
    safeStats(s, label + " " + phase);
    assert.equal(s.arm, arm, label + " phase arm");
    assert.equal(s.label, phase === "pe" ? arm : phase === "rep" ? arm + "_repeat_ab" : arm + "_cow_probe",
      label + " phase label");
    assert.match(s.moduleSha256, /^[0-9a-f]{64}$/);
    assert.equal(s.moduleSha256, pe.moduleSha256, label + " phase module");
    if (sha) assert.equal(s.moduleSha256, sha, label + " pinned module");
  }
  assert.deepEqual([pe.dispatchAttempts, pe.wasmBlendCommits, pe.variant8888, pe.variant32], [5, 5, 4, 1]);
  assert.deepEqual([rep.dispatchAttempts, rep.wasmBlendCommits], [136, 136]);
  if (sha) {
    assertComparableArmStats(evidence.v128.pe, pe);
    assertComparableArmStats(evidence.v128.rep, rep);
  }
  assert(cow.pageFaultUnwinds >= 2 && cow.sameRipRestarts >= 2, label + " fork COW restarts");
  const cowLog = read(dir, arm + "-cow-probe.log");
  assert.match(cowLog, /^code=0\r?\n/m);
  marker(cowLog, "Z2_LIVE_WINE_COW_FORK_PASS=1", label + " fork COW pass");
  for (const variant of ["cow_v8888_row_k", "cow_v32_row_k"])
    marker(cowLog, `Z2_LIVE_COW_CASE=${variant} pretouch=0 manual_retry=0 x86_fb=0 zero_double_blend=1 pixel_exact=1 parent_intact=1 child_exit=0 PASS`, label + " " + variant);
  let primaryCow = null;
  if (sha) {
    primary(pe, 2, 3, label + " smoke");
    primary(rep, 136, 0, label + " repeat");
    primary(cow, 2, 0, label + " fork COW");
    assert.deepEqual([rep.eAutoAutoHoistCalls, rep.wasmPreflightCalls], [136, 0]);
    assert.equal(pe.primaryModule.residentInstanceCreates + rep.primaryModule.residentInstanceCreates, 1);
    assert(rep.primaryModule.residentInstanceReuses >= 135, label + " resident reuse");
    primaryCow = json(dir, arm + "-eauto-cow-stats.json");
    safeStats(primaryCow, label + " primary COW");
    assert.equal(primaryCow.moduleSha256, sha);
    assert.equal(primaryCow.label, arm + "_eauto_primary_cow");
    primary(primaryCow, 1, 0, label + " const alpha COW");
    assert(primaryCow.wasmPreflightCalls === 0 && primaryCow.pageFaultUnwinds >= 1 && primaryCow.sameRipRestarts >= 1);
    const log = read(dir, arm + "-eauto-cow-probe.log");
    assert.match(log, /^code=0\r?\n/m);
    marker(log, "Z2_LIVE_E_AUTO_COW_FORK_PASS=1", label + " primary COW pass");
    marker(log, "Z2_LIVE_COW_CASE=cow_e_auto_v8888_sca220_af0 pretouch=0 manual_retry=0 x86_fb=0 zero_double_blend=1 pixel_exact=1 parent_intact=1 child_exit=0 PASS", label + " primary COW pixels");
  } else {
    assert.equal(pe.checkedModeCFallback, null);
    assert.equal(rep.checkedModeCFallback, null);
    assert.equal(cow.checkedModeCFallback, null);
    primary(pe, 5, 0, label + " smoke");
    primary(rep, 136, 0, label + " repeat");
  }
  evidence[name] = { exit, pe, rep, cow, primaryCow, repeat };
}

const rows = [64, 256].map(size => {
  const reference = evidence.stock.repeat[size];
  const timings = {};
  for (const [name, e] of Object.entries(evidence)) {
    const r = e.repeat[size];
    assert.equal(r.dst_sha256, reference.dst_sha256, name + " pixel parity " + size);
    timings[name] = { qpcMs: r.qpc_ms, batchMedianMs: r.qpc_batch_median_ms, samplesMs: r.samples };
  }
  return { size, sha256: reference.dst_sha256, timings,
    previousOverCurrentAB: timings.previousA.qpcMs / timings.currentA.qpcMs,
    previousOverCurrentBA: timings.previousB.qpcMs / timings.currentB.qpcMs,
    stockOverCurrentA: timings.stock.qpcMs / timings.currentA.qpcMs,
    stockOverCurrentB: timings.stock.qpcMs / timings.currentB.qpcMs };
});
const host = Object.fromEntries(Object.entries(evidence).filter(([name]) => name !== "stock").map(([name, e]) =>
  [name, { moduleSha256: e.rep.moduleSha256, wasmOnlyMs: e.rep.wasmOnlyMs, totalDispatchMs: e.rep.totalDispatchMs,
    primaryCommits: e.rep.primaryModule.wasmBlendCommits, checkedModeCCommits: e.rep.checkedModeCFallback?.wasmBlendCommits ?? 0 }]));
console.log(JSON.stringify({ scope: "Wine e_auto_simd; AB/BA ratios are previous / current, QPC ms for four batches of 16.", rows, host,
  halts: Object.fromEntries(Object.entries(evidence).map(([name, e]) => [name, e.exit])) }));

// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

assert.equal(process.argv.length, 9,
  'usage: verify_group_e_live.mjs C64 D64 up64 C32 D32 up32 trace.json');

function markerFields(line, prefix) {
  assert.ok(line.startsWith(prefix), `missing ${prefix}`);
  return Object.fromEntries([...line.slice(prefix.length).trim().matchAll(
    /([A-Za-z0-9_]+)=([^\s]+)/g)].map((match) => [match[1], match[2]]));
}

function loadRun(path, expectedMode, expectedProfile) {
  const text = readFileSync(path, 'utf8');
  assert.match(text, /kernel exited: halt \(code 0\)/,
    `${path}: guest did not halt cleanly`);
  assert.doesNotMatch(text, /KWFEX_GROUP_E_FAIL|Kernel panic|wasm trap/,
    `${path}: Group E guest reported a failure`);
  const markerLines = text.split(/\r?\n/).filter((line) =>
    line.includes('KWFEX_GROUP_E_LIVE_PASS '));
  assert.equal(markerLines.length, 1, `${path}: expected one live pass marker`);
  const marker = markerFields(markerLines[0].slice(
    markerLines[0].indexOf('KWFEX_GROUP_E_LIVE_PASS ')),
  'KWFEX_GROUP_E_LIVE_PASS');
  assert.equal(marker.rounds, '64');
  assert.equal(marker.bytes_per_round, '65536');
  assert.equal(marker.bytes_total, '4194304');
  assert.equal(marker.contiguous_pages, '16');
  const guestVa = BigInt(marker.va);
  assert.ok(guestVa > 0n && guestVa < (1n << 47n) &&
    (guestVa & 4095n) === 0n,
  `${path}: the bulk buffer is not a page-aligned lower-canonical user VA`);
  assert.ok(BigInt(marker.pfn) > 0n,
    `${path}: contiguous PFN evidence is missing`);
  assert.match(marker.sha256 ?? '', /^[0-9a-f]{64}$/);
  assert.ok(BigInt(marker.elapsed_ns) > 0n,
    `${path}: guest elapsed time is not positive`);

  const summaryLines = text.split(/\r?\n/).filter((line) =>
    line.includes(`KWFEX_GROUP_E_HOST_SUMMARY mode=${expectedMode} profile=${expectedProfile} `));
  assert.equal(summaryLines.length, 1,
    `${path}: expected one matching Group E host summary`);
  const jsonStart = summaryLines[0].indexOf('{');
  assert.ok(jsonStart > 0, `${path}: Group E summary lacks JSON payload`);
  const summary = JSON.parse(summaryLines[0].slice(jsonStart));
  assert.equal(summary.mode, expectedMode);
  assert.equal(summary.profile, expectedProfile);
  assert.equal(summary.status, 0);
  assert.equal(summary.completed, true);
  assert.equal(summary.bytesPerRound, 65536);
  assert.equal(summary.rounds, 64);
  assert.equal(summary.maxSpanPages, 16);
  assert.ok(BigInt(summary.dispatchWallNs) > 0n);
  assert.ok(BigInt(summary.operationWasmExecNs) > 0n);
  assert.equal(summary.operationTlbBindingCallbacks, 0,
    `${path}: Group E operation called a TLB-binding import`);
  assert.equal(summary.operationTlbBaseQueries, 0,
    `${path}: Group E operation queried TLB bases through host imports`);
  return { path, marker, summary };
}

function ratio(numerator, denominator) {
  return Number(BigInt(numerator)) / Number(BigInt(denominator));
}

function checkPair(c, d, profile) {
  assert.equal(c.marker.sha256, d.marker.sha256,
    `${profile}: checked and inline output SHA-256 differ`);
  assert.equal(c.marker.bytes_total, d.marker.bytes_total);
  assert.equal(c.marker.contiguous_pages, d.marker.contiguous_pages);
  assert.ok(Number(c.summary.operationGuestVaImports) > 0,
    `${profile}: checked C arm did not use GuestVA imports`);
  assert.equal(Number(d.summary.operationGuestVaImports), 0,
    `${profile}: inline D operation called GuestVA translation imports`);
  assert.equal(Number(d.summary.operationTlbBindingCallbacks), 0);
  assert.equal(Number(d.summary.operationTlbBaseQueries), 0);
  assert.ok(BigInt(d.summary.pageSliceHits) > 0n,
    `${profile}: inline D did not use page-slice spans`);
  assert.equal(BigInt(d.summary.pageSliceMisses), 0n,
    `${profile}: inline D page-slice span missed on the warm contiguous range`);
  assert.ok(Number(d.summary.pageSliceHitsPerRound) > 0 &&
    Number(d.summary.pageSliceHitsPerRound) <= 4 &&
    Number.isInteger(Number(d.summary.pageSliceHitsPerRound)),
  `${profile}: a 64 KiB round used more than four page-slice hits`);

  const result = {
    profile,
    rounds: 64,
    bytesPerRound: 65536,
    bytesTotal: Number(c.marker.bytes_total),
    contiguousPages: 16,
    sha256: c.marker.sha256,
    checked: {
      elapsedNs: c.marker.elapsed_ns,
      dispatchWallNs: c.summary.dispatchWallNs,
      operationWasmExecNs: c.summary.operationWasmExecNs,
      guestVaImports: Number(c.summary.operationGuestVaImports),
    },
    inline: {
      elapsedNs: d.marker.elapsed_ns,
      dispatchWallNs: d.summary.dispatchWallNs,
      operationWasmExecNs: d.summary.operationWasmExecNs,
      guestVaImports: Number(d.summary.operationGuestVaImports),
      tlbBindingCallbacks: Number(d.summary.operationTlbBindingCallbacks),
      pageSliceHits: d.summary.pageSliceHits,
      pageSliceHitsPerRound: d.summary.pageSliceHitsPerRound,
      pageSliceMisses: d.summary.pageSliceMisses,
    },
    checkedOverInlineWall: ratio(c.marker.elapsed_ns, d.marker.elapsed_ns),
    checkedOverInlineWasm: ratio(c.summary.operationWasmExecNs,
      d.summary.operationWasmExecNs),
  };
  process.stdout.write(
    `KWFEX_GROUP_E_LIVE_COMPARE profile=${profile} C_elapsed_ns=${result.checked.elapsedNs} D_elapsed_ns=${result.inline.elapsedNs} C_dispatch_wall_ns=${result.checked.dispatchWallNs} D_dispatch_wall_ns=${result.inline.dispatchWallNs} C_wasm_exec_ns=${result.checked.operationWasmExecNs} D_wasm_exec_ns=${result.inline.operationWasmExecNs} C_over_D_wall=${result.checkedOverInlineWall.toFixed(3)} C_over_D_wasm=${result.checkedOverInlineWasm.toFixed(3)} D_page_slice_hits=${result.inline.pageSliceHits} hits_per_64KiB_round=${result.inline.pageSliceHitsPerRound} D_page_slice_misses=${result.inline.pageSliceMisses}\n`);
  return result;
}

const c64 = loadRun(process.argv[2], 'c', 'up64');
const d64 = loadRun(process.argv[3], 'd', 'up64');
assert.equal(process.argv[4], 'up64');
const c32 = loadRun(process.argv[5], 'c', 'up32');
const d32 = loadRun(process.argv[6], 'd', 'up32');
assert.equal(process.argv[7], 'up32');
const trace = {
  schema: 'kwfex-group-e-live-c-d-v1',
  source: 'real ABI 10 Linux guest and current-CPU TLB',
  pairs: [checkPair(c64, d64, 'up64'), checkPair(c32, d32, 'up32')],
};
writeFileSync(process.argv[8], `${JSON.stringify(trace, null, 2)}\n`);
process.stdout.write('KWFEX_GROUP_E_LIVE_VERIFY_PASS profiles=2 pairs=2\n');

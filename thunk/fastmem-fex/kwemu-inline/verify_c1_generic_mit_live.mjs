// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

function markerFields(line, marker) {
  assert.ok(line.startsWith(marker), `missing ${marker}`);
  return Object.fromEntries([...line.slice(marker.length).trim().matchAll(
    /([A-Za-z0-9_]+)=([^\s]+)/g)].map((match) => [match[1], match[2]]));
}

function readGuest(path, expectedArm, profile) {
  const text = readFileSync(path, 'utf8');
  assert.match(text, /kernel exited: halt \(code 0\)/,
    `${path}: live ABI 10 Linux did not halt cleanly`);
  assert.doesNotMatch(text, /Kernel panic|wasm trap|KWFEX_LIVE_C1_GENERIC_AUTO_SIMD_FAIL/,
    `${path}: generic MIT live workload failed`);
  const prefix = 'KWFEX_LIVE_C1_GENERIC_AUTO_SIMD_PASS ';
  const lines = text.split(/\r?\n/).filter((line) => line.includes(prefix));
  assert.equal(lines.length, 1, `${path}: expected one generic MIT result`);
  const marker = markerFields(lines[0].slice(lines[0].indexOf(prefix)), prefix);
  assert.equal(marker.arm, expectedArm);
  assert.equal(marker.profile, profile);
  assert.equal(marker.bytes_per_kernel, '65536');
  assert.equal(marker.rounds, '64');
  assert.equal(marker.liveLinuxIntegration, 'true');
  for (const name of ['output_sha256_u8', 'output_sha256_f32',
    'output_sha256_u16'])
    assert.match(marker[name] ?? '', /^[0-9a-f]{64}$/,
      `${path}: invalid ${name}`);
  assert.ok(BigInt(marker.elapsed_ns) > 0n,
    `${path}: elapsed time is missing`);
  if (expectedArm === 'c1_auto_simd_inline') {
    assert.equal(marker.ro_mutated, '0', `${path}: read-only page mutated`);
    assert.equal(marker.code_flag_mutated, '0', `${path}: code page mutated`);
    assert.equal(marker.ro_rejected, '1', `${path}: read-only store was not rejected`);
    assert.equal(marker.code_flag_rejected, '1',
      `${path}: code-marked store was not rejected`);
    assert.match(text, /KWFEX_INLINE_HOST_SUMMARY mode=d profile=/,
      `${path}: missing live host summary`);
  }
  return { path, marker, text };
}

function readHostActions(run, profile) {
  const prefix = `KWFEX_LIVE_C1_GENERIC_MIT_HOST_ACTION profile=${profile} `;
  const lines = run.text.split(/\r?\n/).filter((line) => line.startsWith(prefix));
  assert.equal(lines.length, 8,
    `${run.path}: expected six kernel calls and two protected-write probes`);
  const actions = lines.map((line) => JSON.parse(line.slice(prefix.length)));
  assert.deepEqual(actions.map((item) => `${item.kernel}_${item.phase}`), [
    'u8_warmup', 'u8_measure', 'f32_warmup', 'f32_measure',
    'u16_warmup', 'u16_measure', 'u8_read_only', 'u8_code_page',
  ]);
  assert.deepEqual(actions.map((item) => item.count), [
    65536, 65536, 16384, 16384, 32768, 32768, 32, 32,
  ], `${run.path}: guest kernel element counts changed`);
  assert.deepEqual(actions.map((item) => item.rounds),
    [1, 64, 1, 64, 1, 64, 1, 1],
    `${run.path}: warmup/measurement round counts changed`);
  assert.deepEqual(actions.map((item) => item.residentInstanceCreates),
    [1, 1, 1, 1, 1, 1, 1, 1]);
  assert.deepEqual(actions.map((item) => item.residentInstanceReuses),
    [0, 1, 2, 3, 4, 5, 6, 7]);
  for (const action of actions) {
    assert.equal(action.mode, 'd');
    assert.equal(action.profile, profile);
    assert.equal(action.operationTlbBindingCallbacks, 0,
      `${action.kernel}/${action.phase}: a TLB-binding import ran`);
    assert.equal(action.operationTlbBaseQueries, 0,
      `${action.kernel}/${action.phase}: a TLB-base import ran`);
    assert.equal(action.pageSliceMisses, '0',
      `${action.kernel}/${action.phase}: page-slice lookup missed`);
  }
  for (const action of actions.slice(0, 6)) {
    assert.equal(action.status, 0,
      `${action.kernel}/${action.phase}: C1 function failed`);
    assert.equal(action.completed, true);
    assert.equal(action.outputBytes, 65536);
    assert.ok(BigInt(action.pageSliceHits) > 0n,
      `${action.kernel}/${action.phase}: no inline page-slice hit`);
  }
  for (const action of actions.slice(6)) {
    assert.notEqual(action.status, 0,
      `${action.phase}: protected write was not rejected`);
    assert.equal(action.completed, false);
    assert.equal(action.outputBytes, 0);
  }
  assert.equal(actions[7].codeFlagSet, true,
    `${run.path}: code-page probe did not attest a live code flag`);
  assert.equal(actions[7].codeDirectWriteHits, '0',
    `${run.path}: code-marked write took a direct inline hit`);
  for (const index of [0, 2, 4]) {
    const warmup = actions[index];
    const timed = actions[index + 1];
    assert.ok(warmup.operationGuestVaImports >= 0);
    assert.equal(timed.operationGuestVaImports, 0,
      `${timed.kernel}: warm timed dispatch used GuestVA translation imports`);
    assert.ok(BigInt(warmup.pageSliceHits) > 0n);
    assert.ok(BigInt(timed.pageSliceHits) > 0n);
  }
  const summaryPrefix = `KWFEX_LIVE_C1_GENERIC_MIT_HOST_SUMMARY profile=${profile} `;
  const summaryLines = run.text.split(/\r?\n/)
    .filter((line) => line.startsWith(summaryPrefix));
  assert.equal(summaryLines.length, 8,
    `${run.path}: expected one host summary for every action`);
  const summaries = summaryLines.map((line) =>
    JSON.parse(line.slice(summaryPrefix.length)));
  assert.deepEqual(summaries.map((item) => item.dispatches),
    [1, 2, 3, 4, 5, 6, 7, 8]);
  assert.deepEqual(summaries.map((item) => item.completed),
    [1, 2, 3, 4, 5, 6, 6, 6]);
  assert.deepEqual(summaries.map((item) => item.rejected),
    [0, 0, 0, 0, 0, 0, 1, 2]);
  let accumulatedPageSliceHits = 0n;
  for (let index = 0; index < summaries.length; ++index) {
    accumulatedPageSliceHits += BigInt(actions[index].pageSliceHits);
    assert.equal(BigInt(summaries[index].pageSliceHits),
      accumulatedPageSliceHits,
      `${actions[index].kernel}/${actions[index].phase}: cumulative page-slice hit counter diverged`);
  }
  const final = summaries.at(-1);
  assert.equal(final.residentInstanceCreates, 1);
  assert.equal(final.residentInstanceReuses, 7);
  assert.equal(final.operationTlbBindingCallbacks, 0);
  assert.equal(final.operationTlbBaseQueries, 0);
  assert.equal(final.pageSliceMisses, '0');
  assert.ok(BigInt(final.pageSliceHits) > 0n);
  return { actions, summary: final };
}

function compare(stock, inline, profile) {
  for (const name of ['output_sha256_u8', 'output_sha256_f32',
    'output_sha256_u16'])
    assert.equal(stock.marker[name], inline.marker[name],
      `${profile}: stock and C1 ${name} differ`);
  const host = readHostActions(inline, profile);
  const stockNs = BigInt(stock.marker.elapsed_ns);
  const inlineNs = BigInt(inline.marker.elapsed_ns);
  const result = {
    profile,
    kernels: ['u8', 'u16', 'f32'],
    bytesPerKernel: 65536,
    rounds: 64,
    outputSha256: {
      u8: stock.marker.output_sha256_u8,
      f32: stock.marker.output_sha256_f32,
      u16: stock.marker.output_sha256_u16,
    },
    stockElapsedNs: stockNs.toString(),
    inlineElapsedNs: inlineNs.toString(),
    stockOverInline: Number(stockNs) / Number(inlineNs),
    residentInstanceCreates: host.summary.residentInstanceCreates,
    residentInstanceReuses: host.summary.residentInstanceReuses,
    warmGuestVaImports: host.actions[1].operationGuestVaImports +
      host.actions[3].operationGuestVaImports +
      host.actions[5].operationGuestVaImports,
    warmTlbCallbacks: host.summary.operationTlbBindingCallbacks,
    warmTlbBaseQueries: host.summary.operationTlbBaseQueries,
    pageSliceHits: host.summary.pageSliceHits,
    pageSliceMisses: host.summary.pageSliceMisses,
    readOnlyMutated: Number(inline.marker.ro_mutated),
    codeFlagMutated: Number(inline.marker.code_flag_mutated),
    cleanHalts: 2,
  };
  assert.equal(result.warmGuestVaImports, 0,
    `${profile}: aggregate warm GuestVA imports were nonzero`);
  process.stdout.write(
    `KWFEX_LIVE_C1_GENERIC_AUTO_SIMD_COMPARE profile=${profile} bytes_per_kernel=65536 rounds=64 kernels=u8,u16,f32 stock_elapsed_ns=${result.stockElapsedNs} inline_elapsed_ns=${result.inlineElapsedNs} stock_over_inline=${result.stockOverInline.toFixed(3)} warm_guestva_imports=0 warm_tlb_callbacks=0 warm_tlb_base_queries=0 page_slice_hits=${result.pageSliceHits} page_slice_misses=${result.pageSliceMisses} resident_creates=${result.residentInstanceCreates} ro_mutated=0 code_flag_mutated=0 output_sha256_u8=${result.outputSha256.u8} output_sha256_f32=${result.outputSha256.f32} output_sha256_u16=${result.outputSha256.u16}\n`);
  return result;
}

const stock64 = readGuest(process.argv[2], 'stock_kwemu', 'up64');
const inline64 = readGuest(process.argv[3], 'c1_auto_simd_inline', 'up64');
const stock32 = readGuest(process.argv[4], 'stock_kwemu', 'up32');
const inline32 = readGuest(process.argv[5], 'c1_auto_simd_inline', 'up32');
const report = {
  schema: 'kwfex-live-c1-generic-mit-auto-simd-v1',
  liveLinuxIntegration: true,
  sourceLicense: 'MIT',
  sourceCommit: 'f6ac91e3573f0a993d366b8085c012bc1a03a3b5',
  artifactId: '18358149315',
  kernels: ['kwfex_mit_png_up_u8', 'kwfex_mit_dsp_mix_f32',
    'kwfex_mit_pcm_mix_u16'],
  bytesPerKernel: 65536,
  rounds: 64,
  pairs: [compare(stock64, inline64, 'up64'),
    compare(stock32, inline32, 'up32')],
};
writeFileSync(process.argv[6], `${JSON.stringify(report, null, 2)}\n`);
process.stdout.write(
  'KWFEX_LIVE_C1_GENERIC_AUTO_SIMD_VERIFY_PASS profiles=2 clean_halts=4 liveLinuxIntegration=true\n');

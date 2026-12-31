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
  assert.ok(lines.length >= 8 && lines.length <= 9,
    `${run.path}: expected six kernel calls, one or two RO fault attempts, and one code probe`);
  const actions = lines.map((line) => JSON.parse(line.slice(prefix.length)));
  const expectedNames = [
    'u8_warmup', 'u8_measure', 'f32_warmup', 'f32_measure',
    'u16_warmup', 'u16_measure',
  ];
  const readOnlyAttempts = actions.slice(6, -1);
  assert.ok(readOnlyAttempts.length >= 1 && readOnlyAttempts.length <= 2,
    `${run.path}: unexpected number of Linux RO fault/restart attempts`);
  assert.ok(readOnlyAttempts.every((item) =>
    `${item.kernel}_${item.phase}` === 'u8_read_only'),
  `${run.path}: unexpected dispatch appeared between RO and code probes`);
  expectedNames.push(...readOnlyAttempts.map(() => 'u8_read_only'),
    'u8_code_page');
  assert.deepEqual(actions.map((item) => `${item.kernel}_${item.phase}`),
    expectedNames);
  const expectedCounts = [65536, 65536, 16384, 16384, 32768, 32768,
    ...readOnlyAttempts.map(() => 32), 32];
  assert.deepEqual(actions.map((item) => item.count), expectedCounts,
    `${run.path}: guest kernel element counts changed`);
  const expectedRounds = [1, 64, 1, 64, 1, 64,
    ...readOnlyAttempts.map(() => 1), 1];
  assert.deepEqual(actions.map((item) => item.rounds), expectedRounds,
    `${run.path}: warmup/measurement round counts changed`);
  assert.equal(actions[0].residentInstanceDisposition, 'created',
    `${run.path}: first generic MIT dispatch did not create its resident instance`);
  assert.equal(actions[0].residentInstanceCreates, 1);
  assert.equal(actions[0].residentInstanceReuses, 0);
  const sourceModuleSha256 = actions[0].sourceModuleSha256;
  assert.match(sourceModuleSha256 ?? '', /^[0-9a-f]{64}$/,
    `${run.path}: resident module digest is missing`);
  for (let index = 1; index < actions.length; ++index) {
    const action = actions[index];
    const previous = actions[index - 1];
    assert.equal(action.sourceModuleSha256, sourceModuleSha256,
      `${action.kernel}/${action.phase}: resident module identity changed`);
    if (action.residentInstanceDisposition === 'reused') {
      assert.equal(action.residentInstanceCreates,
        previous.residentInstanceCreates,
        `${action.kernel}/${action.phase}: reuse unexpectedly created an instance`);
      assert.equal(action.residentInstanceReuses,
        previous.residentInstanceReuses + 1,
        `${action.kernel}/${action.phase}: resident reuse counter did not advance`);
    } else {
      const reasons = (action.residentInstanceDisposition ?? '')
        .match(/^recreated:(.+)$/)?.[1]?.split(',') ?? [];
      assert.ok(reasons.length > 0 && reasons.every((reason) =>
        ['kernel', 'cpu', 'memory', 'module_sha256',
          'private_memory_buffer', 'private_snapshot_length'].includes(reason)),
        `${action.kernel}/${action.phase}: unreported resident rebind`);
      assert.equal(action.residentInstanceCreates,
        previous.residentInstanceCreates + 1,
        `${action.kernel}/${action.phase}: identity rebind did not create an instance`);
      assert.equal(action.residentInstanceReuses,
        previous.residentInstanceReuses,
        `${action.kernel}/${action.phase}: rebind also counted as reuse`);
    }
    assert.equal(action.residentInstanceCreates + action.residentInstanceReuses,
      index + 1, `${action.kernel}/${action.phase}: resident lifecycle count diverged`);
  }
  for (const action of actions) {
    assert.equal(action.mode, 'd');
    assert.equal(action.profile, profile);
  }
  for (const action of actions.slice(0, 6)) {
    assert.equal(action.status, 0,
      `${action.kernel}/${action.phase}: C1 function failed`);
    assert.equal(action.completed, true);
    assert.equal(action.outputBytes, 65536);
    assert.ok(BigInt(action.pageSliceHits) > 0n,
      `${action.kernel}/${action.phase}: no inline page-slice hit`);
    assert.equal(action.requiredPageFault, 0,
      `${action.kernel}/${action.phase}: ordinary kernel round faulted`);
  }
  for (const action of readOnlyAttempts) {
    assert.notEqual(action.status, 0,
      `${action.phase}: read-only write was not rejected`);
    assert.equal(action.completed, false);
    assert.equal(action.outputBytes, 0);
    assert.equal(action.requiredPageFault, 1,
      `${action.phase}: Linux did not observe the RO write fault`);
    assert.equal(action.faultAccess, 1,
      `${action.phase}: RO fault was not recorded as a write`);
    const faultAddress = BigInt(action.faultAddress);
    const destinationVa = BigInt(action.destinationVa);
    assert.ok(faultAddress >= destinationVa && faultAddress < destinationVa + 32n,
      `${action.phase}: Linux fault address is outside the destination span`);
  }
  const codeAction = actions.at(-1);
  assert.equal(`${codeAction.kernel}_${codeAction.phase}`, 'u8_code_page');
  assert.notEqual(codeAction.status, 0,
    `${run.path}: code-marked write was not rejected`);
  assert.equal(codeAction.completed, false);
  assert.equal(codeAction.outputBytes, 0);
  assert.equal(codeAction.requiredPageFault, 0,
    `${run.path}: code-marked write escaped through a Linux page fault`);
  assert.equal(codeAction.codeFlagSet, true,
    `${run.path}: code-page probe did not attest a live code flag`);
  assert.equal(codeAction.codeDirectWriteHits, '0',
    `${run.path}: code-marked write took a direct inline hit`);
  assert.ok((BigInt(codeAction.codeTagBefore) >> 63n) === 1n &&
    (BigInt(codeAction.codeTagAfter) >> 63n) === 1n,
  `${run.path}: code marker was not retained across the rejected write`);
  for (const index of [0, 2, 4]) {
    const warmup = actions[index];
    const timed = actions[index + 1];
    assert.ok(warmup.operationGuestVaImports >= 0);
    assert.equal(timed.operationGuestVaImports, 0,
      `${timed.kernel}: warm timed dispatch used GuestVA translation imports`);
    assert.equal(timed.operationTlbBindingCallbacks, 0,
      `${timed.kernel}: warm timed dispatch called TLB binding imports`);
    assert.equal(timed.operationTlbBaseQueries, 0,
      `${timed.kernel}: warm timed dispatch queried TLB bases`);
    assert.equal(timed.pageSliceMisses, '0',
      `${timed.kernel}: warm timed dispatch had a page-slice miss`);
    assert.ok(BigInt(warmup.pageSliceHits) > 0n);
    assert.ok(BigInt(timed.pageSliceHits) > 0n);
  }
  const summaryPrefix = `KWFEX_LIVE_C1_GENERIC_MIT_HOST_SUMMARY profile=${profile} `;
  const summaryLines = run.text.split(/\r?\n/)
    .filter((line) => line.startsWith(summaryPrefix));
  assert.equal(summaryLines.length, actions.length,
    `${run.path}: expected one host summary for every action`);
  const summaries = summaryLines.map((line) =>
    JSON.parse(line.slice(summaryPrefix.length)));
  assert.deepEqual(summaries.map((item) => item.dispatches),
    actions.map((_, index) => index + 1));
  assert.deepEqual(summaries.map((item) => item.completed),
    actions.map((_, index) => Math.min(index + 1, 6)));
  assert.deepEqual(summaries.map((item) => item.rejected),
    actions.map((_, index) => Math.max(index - 5, 0)));
  let accumulatedPageSliceHits = 0n;
  let accumulatedPageSliceMisses = 0n;
  for (let index = 0; index < summaries.length; ++index) {
    accumulatedPageSliceHits += BigInt(actions[index].pageSliceHits);
    accumulatedPageSliceMisses += BigInt(actions[index].pageSliceMisses);
    assert.equal(BigInt(summaries[index].pageSliceHits),
      accumulatedPageSliceHits,
      `${actions[index].kernel}/${actions[index].phase}: cumulative page-slice hit counter diverged`);
    assert.equal(BigInt(summaries[index].pageSliceMisses),
      accumulatedPageSliceMisses,
      `${actions[index].kernel}/${actions[index].phase}: cumulative page-slice miss counter diverged`);
    assert.equal(summaries[index].residentInstanceCreates,
      actions[index].residentInstanceCreates);
    assert.equal(summaries[index].residentInstanceReuses,
      actions[index].residentInstanceReuses);
  }
  const final = summaries.at(-1);
  assert.equal(final.residentInstanceCreates + final.residentInstanceReuses,
    actions.length);
  assert.ok(BigInt(final.pageSliceHits) > 0n);
  return { actions, summaries, summary: final,
    timedActions: [actions[1], actions[3], actions[5]] };
}

function compare(stock, inline, profile) {
  for (const name of ['output_sha256_u8', 'output_sha256_f32',
    'output_sha256_u16'])
    assert.equal(stock.marker[name], inline.marker[name],
      `${profile}: stock and C1 ${name} differ`);
  const host = readHostActions(inline, profile);
  const stockNs = BigInt(stock.marker.elapsed_ns);
  const inlineNs = BigInt(inline.marker.elapsed_ns);
  const warmActions = host.timedActions;
  const warmGuestVaImports = warmActions.reduce((sum, action) =>
    sum + action.operationGuestVaImports, 0);
  const warmTlbCallbacks = warmActions.reduce((sum, action) =>
    sum + action.operationTlbBindingCallbacks, 0);
  const warmTlbBaseQueries = warmActions.reduce((sum, action) =>
    sum + action.operationTlbBaseQueries, 0);
  const warmPageSliceHits = warmActions.reduce((sum, action) =>
    sum + BigInt(action.pageSliceHits), 0n);
  const warmPageSliceMisses = warmActions.reduce((sum, action) =>
    sum + BigInt(action.pageSliceMisses), 0n);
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
    warmGuestVaImports,
    warmTlbCallbacks,
    warmTlbBaseQueries,
    pageSliceHits: warmPageSliceHits.toString(),
    pageSliceMisses: warmPageSliceMisses.toString(),
    readOnlyMutated: Number(inline.marker.ro_mutated),
    codeFlagMutated: Number(inline.marker.code_flag_mutated),
    cleanHalts: 2,
  };
  assert.equal(result.warmGuestVaImports, 0,
    `${profile}: aggregate warm GuestVA imports were nonzero`);
  assert.equal(result.warmTlbCallbacks, 0,
    `${profile}: aggregate warm TLB callbacks were nonzero`);
  assert.equal(result.warmTlbBaseQueries, 0,
    `${profile}: aggregate warm TLB-base queries were nonzero`);
  assert.equal(warmPageSliceMisses, 0n,
    `${profile}: aggregate warm page-slice misses were nonzero`);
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

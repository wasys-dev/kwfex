// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

assert.equal(process.argv.length, 9,
  'usage: verify_real_lib_lto.mjs stock64 inline64 up64 stock32 inline32 up32 trace.json');

function fields(line, prefix) {
  assert.ok(line.startsWith(prefix), `missing ${prefix}`);
  return Object.fromEntries([...line.slice(prefix.length).trim().matchAll(
    /([A-Za-z0-9_]+)=([^\s]+)/g)].map((match) => [match[1], match[2]]));
}

function readPass(path, expectedArm, expectedProfile) {
  const text = readFileSync(path, 'utf8');
  assert.match(text, /kernel exited: halt \(code 0\)/,
    `${path}: live ABI 10 Linux did not halt cleanly`);
  assert.doesNotMatch(text, /Kernel panic|wasm trap|KWFEX_LIVE_REAL_LIB_LTO_FAIL/,
    `${path}: live real-library workload failed`);
  const markerPrefix = 'KWFEX_LIVE_REAL_LIB_LTO_PASS ';
  const lines = text.split(/\r?\n/).filter((line) => line.includes(markerPrefix));
  assert.equal(lines.length, 1, `${path}: expected exactly one workload marker`);
  const marker = fields(lines[0].slice(lines[0].indexOf(markerPrefix)), markerPrefix);
  assert.equal(marker.arm, expectedArm);
  assert.equal(marker.profile, expectedProfile);
  assert.equal(marker.bytes, '65536');
  assert.equal(marker.rounds, '64');
  assert.equal(marker.output_bytes, '65536');
  assert.equal(marker.zero_copy, '1');
  assert.equal(marker.liveLinuxIntegration, 'true');
  assert.match(marker.output_sha256 ?? '', /^[0-9a-f]{64}$/);
  assert.ok(BigInt(marker.elapsed_ns) > 0n,
    `${path}: workload elapsed time is missing`);
  return { path, marker, text };
}

function readInlineActions(run, profile) {
  const prefix = `KWFEX_LIVE_REAL_LIB_HOST_ACTION profile=${profile} `;
  const lines = run.text.split(/\r?\n/).filter((line) => line.startsWith(prefix));
  assert.equal(lines.length, 4,
    `${run.path}: expected warmup, measure, read-only and code-page actions`);
  const actions = lines.map((line) => JSON.parse(line.slice(prefix.length)));
  assert.deepEqual(actions.map((action) => action.phase),
    ['warmup', 'measure', 'read_only', 'code_page']);
  assert.deepEqual(actions.map((action) => action.rounds), [1, 64, 0, 0]);
  assert.deepEqual(actions.map((action) => action.residentInstanceCreates),
    [1, 1, 1, 1]);
  assert.deepEqual(actions.map((action) => action.residentInstanceReuses),
    [0, 1, 2, 3]);
  // The cold warmup first probes the inline span, records one miss, runs the
  // full checked preflight, then retries successfully. The warm measure must
  // use only the resident inline spans; protection probes each miss once.
  const expectedPageSliceMisses = ['1', '0', '1', '1'];
  for (const [index, action] of actions.entries()) {
    assert.equal(action.mode, 'd');
    assert.equal(action.profile, profile);
    assert.equal(action.operationTlbBindingCallbacks, 0,
      `${run.path}/${action.phase}: TLB callback was used`);
    assert.equal(action.operationTlbBaseQueries, 0,
      `${run.path}/${action.phase}: TLB base query was used`);
    assert.equal(action.pageSliceMisses, expectedPageSliceMisses[index],
      `${run.path}/${action.phase}: unexpected page-slice miss count`);
  }
  const [warmup, timed] = actions;
  assert.ok(warmup.operationGuestVaImports > 0,
    `${run.path}/warmup: expected cold TLB GuestVA fills`);
  assert.equal(timed.operationGuestVaImports, 0,
    `${run.path}/measure: warm dispatch used GuestVA imports`);
  assert.ok(BigInt(warmup.pageSliceHits) > 0n,
    `${run.path}/warmup: no direct page-slice access was observed`);
  assert.ok(BigInt(timed.pageSliceHits) > 0n,
    `${run.path}/measure: no direct page-slice access was observed`);
  for (const phase of ['warmup', 'measure']) {
    const action = actions.find((item) => item.phase === phase);
    assert.equal(action.status, 0, `${run.path}/${phase}: operation failed`);
    assert.equal(action.completed, true);
    assert.equal(action.outputBytes, 65536,
      `${run.path}/${phase}: expected the full guest output span`);
    assert.ok(BigInt(action.pageSliceHits) > 0n,
      `${run.path}/${phase}: no direct page-slice access was observed`);
    assert.ok(BigInt(action.operationWasmExecNs) > 0n,
      `${run.path}/${phase}: Wasm execution was not timed`);
  }
  for (const phase of ['read_only', 'code_page']) {
    const action = actions.find((item) => item.phase === phase);
    assert.notEqual(action.status, 0,
      `${run.path}/${phase}: protected write preflight unexpectedly succeeded`);
    assert.equal(action.completed, false);
    assert.equal(action.outputBytes, 0,
      `${run.path}/${phase}: rejected protection probe published output`);
  }
  const codePage = actions.find((action) => action.phase === 'code_page');
  assert.equal(codePage.codePageProof, 'no_mutation_preflight',
    `${run.path}/code_page: expected explicit no-mutation preflight`);
  assert.equal(codePage.codeProbeExport, 'kwfex_real_lib_lto_probe_write');
  assert.equal(codePage.codeFlagSetBefore, true,
    `${run.path}/code_page: preflight did not start with a live code marker`);
  assert.equal(codePage.codeFlagSetAfter, true,
    `${run.path}/code_page: preflight did not preserve the live code marker`);
  assert.equal(codePage.codeBytesAfter, codePage.codeBytesBefore,
    `${run.path}/code_page: preflight changed executable-page bytes`);
  assert.equal(codePage.codeTagAfter, codePage.codeTagBefore,
    `${run.path}/code_page: preflight changed the live write-TLB tag`);
  assert.equal(codePage.codeDirectWriteHits, '0',
    `${run.path}/code_page: preflight took a direct write hit`);
  assert.equal(codePage.codeSlowWrites, '0',
    `${run.path}/code_page: preflight executed a checked write`);
  assert.equal(codePage.checkedWriteBytes, '0',
    `${run.path}/code_page: preflight published checked write bytes`);
  assert.ok(BigInt(codePage.rawCodeSlowPathSignals) >= 1n,
    `${run.path}/code_page: expected a raw emitter code-flag guard signal`);
  assert.equal(codePage.codePreflightRejects, 1,
    `${run.path}/code_page: expected one classified code-flag preflight rejection`);
  assert.equal(codePage.codePageSliceHits, '0',
    `${run.path}/code_page: preflight acquired a writable page slice`);
  assert.equal(codePage.codePageSliceMisses, '1',
    `${run.path}/code_page: preflight did not fail its page-slice lookup`);
  const summaryPrefix = `KWFEX_LIVE_REAL_LIB_HOST_SUMMARY profile=${profile} `;
  const summaryLines = run.text.split(/\r?\n/).filter((line) =>
    line.startsWith(summaryPrefix));
  assert.equal(summaryLines.length, 4,
    `${run.path}: expected one cumulative host summary per action`);
  const summaries = summaryLines.map((line) =>
    JSON.parse(line.slice(summaryPrefix.length)));
  assert.deepEqual(summaries.map((item) => item.dispatches), [1, 2, 3, 4]);
  assert.deepEqual(summaries.map((item) => item.completed), [1, 2, 2, 2]);
  assert.deepEqual(summaries.map((item) => item.rejected), [0, 0, 1, 2]);
  assert.deepEqual(summaries.map((item) => item.pageSliceMisses),
    ['1', '1', '2', '3'],
    `${run.path}: cumulative protection page-slice misses differ`);
  assert.ok(BigInt(summaries[1].pageSliceHits) >
    BigInt(summaries[0].pageSliceHits),
  `${run.path}/measure: cumulative page-slice hits did not increase`);
  assert.equal(summaries[1].operationGuestVaImports -
    summaries[0].operationGuestVaImports, 0,
  `${run.path}/measure: cumulative GuestVA imports increased after warmup`);
  assert.equal(summaries[1].operationTlbBindingCallbacks -
    summaries[0].operationTlbBindingCallbacks, 0,
  `${run.path}/measure: cumulative TLB callbacks increased after warmup`);
  assert.equal(summaries[1].operationTlbBaseQueries -
    summaries[0].operationTlbBaseQueries, 0,
  `${run.path}/measure: cumulative TLB base queries increased after warmup`);
  for (let index = 0; index < summaries.length; index++) {
    const previous = index === 0 ? null : summaries[index - 1];
    assert.equal(summaries[index].operationGuestVaImports,
      (previous?.operationGuestVaImports ?? 0) +
        actions[index].operationGuestVaImports,
      `${run.path}/${actions[index].phase}: GuestVA cumulative/action counts differ`);
    assert.equal(summaries[index].operationTlbBindingCallbacks,
      (previous?.operationTlbBindingCallbacks ?? 0) +
        actions[index].operationTlbBindingCallbacks,
      `${run.path}/${actions[index].phase}: TLB callback counts differ`);
    assert.equal(summaries[index].operationTlbBaseQueries,
      (previous?.operationTlbBaseQueries ?? 0) +
        actions[index].operationTlbBaseQueries,
      `${run.path}/${actions[index].phase}: TLB base-query counts differ`);
  }
  const summary = JSON.parse(summaryLines.at(-1).slice(summaryPrefix.length));
  assert.equal(summary.dispatches, 4);
  assert.equal(summary.completed, 2);
  assert.equal(summary.rejected, 2);
  assert.equal(summary.residentInstanceCreates, 1);
  assert.equal(summary.residentInstanceReuses, 3);
  assert.equal(summary.operationGuestVaImports,
    actions.reduce((total, action) => total + action.operationGuestVaImports, 0));
  assert.equal(summary.operationTlbBindingCallbacks, 0);
  assert.equal(summary.operationTlbBaseQueries, 0);
  assert.ok(BigInt(summary.rawCodeSlowPathSignals) >= 1n,
    `${run.path}: expected a raw emitter code-flag guard signal`);
  assert.equal(summary.codePreflightRejects, 1);
  assert.ok(BigInt(summary.pageSliceHits) > 0n);
  assert.equal(summary.pageSliceMisses, '3');
  const hostSummaryPrefix = `KWFEX_INLINE_HOST_SUMMARY mode=d profile=${profile} `;
  const hostSummaryLine = run.text.split(/\r?\n/)
    .find((line) => line.startsWith(hostSummaryPrefix));
  assert.ok(hostSummaryLine, `${run.path}: inline host summary missing`);
  const hostSummary = JSON.parse(
    hostSummaryLine.slice(hostSummaryLine.indexOf('{')));
  assert.ok(Number(hostSummary.codeFlagWitnesses) > 0,
    `${run.path}: no live code-page witness was recorded`);
  assert.equal(Number(hostSummary.codeSlowWrites), 0,
    `${run.path}: no-mutation preflight counted an actual checked write`);
  assert.equal(Number(hostSummary.codePreflightRejects), 1,
    `${run.path}: code-page guard rejection was not classified`);
  assert.equal(Number(hostSummary.codeFlagDirectWriteViolations), 0,
    `${run.path}: preflight reached a direct code-page write`);
  return { actions, summary };
}

function compare(stock, inline, profile) {
  assert.equal(stock.marker.output_sha256, inline.marker.output_sha256,
    `${profile}: native x86 and inline Wasm output SHA-256 differ`);
  const host = readInlineActions(inline, profile);
  assert.equal(inline.marker.ro_mutated, '0',
    `${profile}: read-only target bytes changed`);
  assert.equal(inline.marker.code_flag_mutated, '0',
    `${profile}: code-marked target bytes changed`);
  const stockNs = BigInt(stock.marker.elapsed_ns);
  const inlineNs = BigInt(inline.marker.elapsed_ns);
  const wasmExecNs = BigInt(host.actions[1].operationWasmExecNs);
  const result = {
    profile,
    algorithm: 'shared-C-CRC32-Adler32',
    inputBytes: 65536,
    rounds: 64,
    outputBytes: 65536,
    outputSha256: stock.marker.output_sha256,
    stockElapsedNs: stockNs.toString(),
    inlineElapsedNs: inlineNs.toString(),
    stockOverInline: Number(stockNs) / Number(inlineNs),
    inlineWasmExecNs: wasmExecNs.toString(),
    pageSliceHits: host.actions[1].pageSliceHits,
    pageSliceMisses: host.actions[1].pageSliceMisses,
    operationGuestVaImports: host.actions[1].operationGuestVaImports,
    totalGuestVaImports: host.summary.operationGuestVaImports,
    operationTlbBindingCallbacks: host.summary.operationTlbBindingCallbacks,
    operationTlbBaseQueries: host.summary.operationTlbBaseQueries,
    residentInstanceCreates: host.summary.residentInstanceCreates,
    residentInstanceReuses: host.summary.residentInstanceReuses,
    readOnlyMutated: Number(inline.marker.ro_mutated),
    codeFlagMutated: Number(inline.marker.code_flag_mutated),
    codePagePreflight: {
      mechanism: 'no_mutation_preflight',
      export: host.actions[3].codeProbeExport,
      codeFlagSetBefore: host.actions[3].codeFlagSetBefore,
      codeFlagSetAfter: host.actions[3].codeFlagSetAfter,
      codeBytesBefore: host.actions[3].codeBytesBefore,
      codeBytesAfter: host.actions[3].codeBytesAfter,
      codeTagBefore: host.actions[3].codeTagBefore,
      codeTagAfter: host.actions[3].codeTagAfter,
      directWriteHits: host.actions[3].codeDirectWriteHits,
      checkedSlowWrites: host.actions[3].codeSlowWrites,
      rawCodeSlowPathSignals: host.actions[3].rawCodeSlowPathSignals,
      preflightRejects: host.actions[3].codePreflightRejects,
      checkedWriteBytes: host.actions[3].checkedWriteBytes,
      pageSliceHits: host.actions[3].codePageSliceHits,
      pageSliceMisses: host.actions[3].codePageSliceMisses,
    },
    cleanHalts: 2,
  };
  process.stdout.write(
    `KWFEX_LIVE_REAL_LIB_LTO_COMPARE profile=${profile} bytes=65536 rounds=64 output_bytes=65536 stock_elapsed_ns=${result.stockElapsedNs} inline_elapsed_ns=${result.inlineElapsedNs} stock_over_inline=${result.stockOverInline.toFixed(3)} inline_wasm_exec_ns=${result.inlineWasmExecNs} warm_guestva_imports=${result.operationGuestVaImports} total_guestva_imports=${result.totalGuestVaImports} warm_tlb_callbacks=${result.operationTlbBindingCallbacks} warm_tlb_base_queries=${result.operationTlbBaseQueries} page_slice_hits=${result.pageSliceHits} page_slice_misses=${result.pageSliceMisses} ro_mutated=${result.readOnlyMutated} code_flag_mutated=${result.codeFlagMutated} no_mutation_code_preflight=verified preflight_guard_signals=${result.codePagePreflight.rawCodeSlowPathSignals} preflight_checked_writes=${result.codePagePreflight.checkedSlowWrites} preflight_checked_write_bytes=${result.codePagePreflight.checkedWriteBytes} resident_creates=${result.residentInstanceCreates} resident_reuses=${result.residentInstanceReuses}\n`);
  return result;
}

const stock64 = readPass(process.argv[2], 'stock_kwemu', 'up64');
const inline64 = readPass(process.argv[3], 'inline_d_group_e', 'up64');
assert.equal(process.argv[4], 'up64');
const stock32 = readPass(process.argv[5], 'stock_kwemu', 'up32');
const inline32 = readPass(process.argv[6], 'inline_d_group_e', 'up32');
assert.equal(process.argv[7], 'up32');
const trace = {
  schema: 'kwfex-live-real-lib-lto-compare-v1',
  liveLinuxIntegration: true,
  traceMode: 0,
  zeroCopy: true,
  sourceLicense: 'MIT',
  algorithm: 'shared C CRC32 plus Adler-32 over 64 KiB, 64 measured rounds',
  pairs: [compare(stock64, inline64, 'up64'),
    compare(stock32, inline32, 'up32')],
};
writeFileSync(process.argv[8], `${JSON.stringify(trace, null, 2)}\n`);
process.stdout.write(
  'KWFEX_LIVE_REAL_LIB_LTO_VERIFY_PASS profiles=2 clean_halts=4 liveLinuxIntegration=true\n');

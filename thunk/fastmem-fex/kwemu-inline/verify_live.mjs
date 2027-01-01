// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const args = process.argv.slice(2);
assert.ok(args.length === 5 || args.length === 9,
  'usage: verify_live.mjs C64_LOG D64_LOG C32_LOG D32_LOG TRACE_JSON [C64_RESIDENT_LOG D64_RESIDENT_LOG C32_RESIDENT_LOG D32_RESIDENT_LOG]');
const [c64Path, d64Path, c32Path, d32Path, tracePath,
  c64ResidentPath, d64ResidentPath, c32ResidentPath, d32ResidentPath] = args;

function reportWarmEventFailure(event, profile, reason) {
  console.error(`KWFEX_INLINE_WARM_ASSERT_FAILURE ${JSON.stringify({
    profile,
    reason,
    event,
  })}`);
}

function parseSummary(text, mode, profile) {
  const prefix = `KWFEX_INLINE_HOST_SUMMARY mode=${mode} profile=${profile} `;
  const line = text.split('\n').find((item) => item.startsWith(prefix));
  assert.ok(line, `${mode}/${profile}: host summary missing`);
  const match = line.match(/^KWFEX_INLINE_HOST_SUMMARY mode=(c|d) profile=(up32|up64) module_sha256=([0-9a-f]{64}) (\{.*\})$/);
  assert.ok(match, `${mode}/${profile}: malformed host summary`);
  return { moduleSha256: match[3], stats: JSON.parse(match[4]) };
}

function parseEvents(text, mode, profile) {
  const events = [];
  for (const line of text.split('\n')) {
    if (!line.startsWith('KWFEX_INLINE_DISPATCH ')) continue;
    const event = JSON.parse(line.slice('KWFEX_INLINE_DISPATCH '.length));
    assert.equal(event.mode, mode);
    assert.equal(event.profile, profile);
    const phase = ['dispatch_wall_ns', 'wasm_exec_ns', 'instance_setup_ns',
      'diagnostic_overhead_ns', 'other_host_ns'];
    for (const name of phase)
      assert.match(String(event[name]), /^\d+$/,
        `${profile}/${mode}: dispatch event lacks ${name}`);
    assert.equal(BigInt(event.dispatch_wall_ns), BigInt(event.wasm_exec_ns) +
      BigInt(event.instance_setup_ns) + BigInt(event.diagnostic_overhead_ns) +
      BigInt(event.other_host_ns),
    `${profile}/${mode}: dispatch event phase durations do not add to wall time`);
    events.push(event);
  }
  assert.ok(events.length > 0, `${mode}/${profile}: no dispatch trace events`);
  return events;
}

function assertHostPhaseAccounting(profile, mode, counters) {
  const phase = ['dispatchWallNs', 'wasmExecNs', 'instanceSetupNs',
    'diagnosticOverheadNs', 'otherHostNs'];
  for (const name of phase)
    assert.match(String(counters[name]), /^\d+$/,
      `${profile}/${mode}: host summary lacks ${name}`);
  assert.equal(BigInt(counters.dispatchWallNs), BigInt(counters.wasmExecNs) +
    BigInt(counters.instanceSetupNs) + BigInt(counters.diagnosticOverheadNs) +
    BigInt(counters.otherHostNs),
  `${profile}/${mode}: host summary phase durations do not add to wall time`);
}

function assertTimedDispatches(events, stats, timings, mode, profile) {
  assert.equal(events.length, Number(stats.dispatchAttempts),
    `${profile}/${mode}: dispatch trace did not record every attempted call`);
  assert.equal(Number(stats.dispatchCompleted),
    events.filter((event) => event.status === 0).length,
    `${profile}/${mode}: completed-dispatch counter disagrees with trace`);

  const expected = [
    { operation: 1, op: 'vkCmdCopyBuffer' },
    { operation: 2, op: 'vkUpdateDescriptorSets' },
  ];
  const proof = [];
  for (const item of expected) {
    const timingRows = timings.filter((row) => row.op === item.op);
    assert.equal(timingRows.length, 1,
      `${profile}/${mode}/${item.op}: expected one timing row`);
    const timing = timingRows[0];
    assert.equal(timing.iterations, 64,
      `${profile}/${mode}/${item.op}: timing iteration count changed`);
    const baseline = events.find((event) => event.operation === item.operation &&
      event.occurrence === 1 && event.status === 0);
    assert.ok(baseline,
      `${profile}/${mode}/${item.op}: successful untimed baseline dispatch missing`);
    assert.match(baseline.output_sha256 ?? '', /^[0-9a-f]{64}$/,
      `${profile}/${mode}/${item.op}: committed output digest missing`);
    const timed = events.filter((event) => event.key_sha256 === baseline.key_sha256 &&
      event.occurrence >= 2 && event.occurrence <= 65);
    assert.equal(timed.length, 64,
      `${profile}/${mode}/${item.op}: expected 64 actual timed Wasm dispatches`);
    assert.deepEqual(timed.map((event) => event.occurrence).sort((a, b) => a - b),
      Array.from({ length: 64 }, (_, index) => index + 2),
      `${profile}/${mode}/${item.op}: timed dispatch occurrences are incomplete`);
    for (const event of timed) {
      assert.equal(event.status, 0,
        `${profile}/${mode}/${item.op}: timed dispatch failed`);
      assert.equal(event.required_page_fault, false,
        `${profile}/${mode}/${item.op}: timed dispatch unexpectedly faulted`);
      assert.equal(event.output_bytes, baseline.output_bytes,
        `${profile}/${mode}/${item.op}: timed output size differs from baseline`);
      assert.equal(event.output_sha256, baseline.output_sha256,
        `${profile}/${mode}/${item.op}: timed output bytes differ from baseline`);
      if (mode === 'd') {
        if (Number(event.operation_guest_access_imports) !== 0)
          reportWarmEventFailure(event, profile,
            `${item.op}: timed D operation used GuestVA translation imports`);
        assert.equal(Number(event.operation_guest_access_imports), 0,
          `${profile}/${item.op}: warm D thunk operation used GuestVA translation imports`);
        if (Number(event.operation_tlb_binding_callbacks) !== 0)
          reportWarmEventFailure(event, profile,
            `${item.op}: warm D thunk operation used TLB-binding callbacks`);
        assert.equal(Number(event.operation_tlb_binding_callbacks), 0,
          `${profile}/${item.op}: warm D thunk operation used TLB-binding callbacks`);
        if (Number(event.operation_tlb_base_queries) !== 0)
          reportWarmEventFailure(event, profile,
            `${item.op}: warm D thunk operation queried current TLB bases`);
        assert.equal(Number(event.operation_tlb_base_queries), 0,
          `${profile}/${item.op}: warm D thunk operation queried current TLB bases`);
        if (Number(event.tlb_prebinds) !== 1)
          reportWarmEventFailure(event, profile,
            `${item.op}: timed D dispatch did not pre-bind exactly once`);
        assert.equal(Number(event.tlb_prebinds), 1,
          `${profile}/${item.op}: warm D dispatch did not use exactly one host pre-bind`);
        if (!event.inline || BigInt(event.inline.read_hits) === 0n ||
            BigInt(event.inline.write_hits) === 0n)
          reportWarmEventFailure(event, profile,
            `${item.op}: timed D dispatch lacked inline read/write hits`);
        assert.ok(event.inline && BigInt(event.inline.read_hits) > 0n &&
          BigInt(event.inline.write_hits) > 0n,
        `${profile}/${item.op}: warm D timing lacked inline read/write hits`);
      } else {
        assert.ok(Number(event.operation_guest_access_imports) > 0,
          `${profile}/${item.op}: checked C timing bypassed checked GuestVA access`);
      }
    }
    assert.equal(timing.bytes, baseline.output_bytes,
      `${profile}/${mode}/${item.op}: timing output size differs from dispatch trace`);
    proof.push({ operation: item.operation, op: item.op,
      dispatches: timed.length, output_bytes: baseline.output_bytes,
      output_sha256: baseline.output_sha256,
      dispatch_wall_ns: timed.reduce((sum, event) =>
        sum + BigInt(event.dispatch_wall_ns), 0n).toString(),
      wasm_exec_ns: timed.reduce((sum, event) =>
        sum + BigInt(event.wasm_exec_ns), 0n).toString(),
      instance_setup_ns: timed.reduce((sum, event) =>
        sum + BigInt(event.instance_setup_ns), 0n).toString(),
      diagnostic_overhead_ns: timed.reduce((sum, event) =>
        sum + BigInt(event.diagnostic_overhead_ns), 0n).toString(),
      other_host_ns: timed.reduce((sum, event) =>
        sum + BigInt(event.other_host_ns), 0n).toString(),
      tlb_prebind_host_ns: timed.reduce((sum, event) =>
        sum + BigInt(event.tlb_prebind_host_ns), 0n).toString(),
      guestva_translation_imports: timed.reduce((sum, event) =>
        sum + Number(event.operation_guest_access_imports), 0),
      post_operation_guestva_imports: timed.reduce((sum, event) =>
        sum + Number(event.post_operation_guest_access_imports), 0),
      tlb_binding_callbacks: timed.reduce((sum, event) =>
        sum + Number(event.operation_tlb_binding_callbacks ?? 0), 0),
      tlb_base_queries: timed.reduce((sum, event) =>
        sum + Number(event.operation_tlb_base_queries ?? 0), 0),
      tlb_prebinds: timed.reduce((sum, event) =>
        sum + Number(event.tlb_prebinds ?? 0), 0) });
  }
  return proof;
}

function parseCases(text, arm) {
  assert.match(text, new RegExp(
    `KWFEX_FT_LIVE_PASS arm=${arm} cases=\\d+ fallback=\\d+`));
  assert.match(text, /kernel exited: halt \(code 0\)/);
  const signalLine = text.split('\n').find((line) =>
    line.startsWith(`KWFEX_INLINE_LINUX_FAULT_SIGNALS arm=${arm} `));
  assert.ok(signalLine, `${arm}: Linux fault-signal summary missing`);
  const signalMatch = signalLine.match(/^KWFEX_INLINE_LINUX_FAULT_SIGNALS arm=\w+ caught=(\d+)$/);
  assert.ok(signalMatch, `${arm}: malformed Linux fault-signal summary`);
  assert.ok(Number(signalMatch[1]) >= 5,
    `${arm}: RO/unmapped Linux SIGSEGV controls did not all fire`);
  const cases = new Map();
  for (const line of text.split('\n')) {
    if (!line.startsWith('KWFEX_FT_CASE ')) continue;
    const m = line.match(/^KWFEX_FT_CASE arm=(\w+) name=([\w-]+) fast=(\d+) status=(\d+) bytes=(\d+) hits=(\d+) reads=(\d+) faults=(\d+) writes=(\d+) read_bytes=(\d+) write_bytes=(\d+) fallback=(\d+) zero_before_fallback=(\d+) wire=([0-9a-f]+|none) elapsed_ns=(\d+)$/);
    assert.ok(m, `malformed ${arm} case: ${line}`);
    assert.equal(m[1], arm);
    assert.ok(!cases.has(m[2]), `${arm}: duplicate case ${m[2]}`);
    const wire = m[14] === 'none' ? null : Buffer.from(m[14], 'hex');
    if (wire) {
      assert.equal(wire.length, Number(m[5]));
      assert.ok(wire.length >= 64);
      assert.equal(wire.readUInt32LE(0), 1);
      assert.equal(wire.readUInt32LE(8), 0x5446574b);
      assert.equal(wire.readUInt32LE(12),
        m[2].startsWith('descriptor-') || m[2].startsWith('unsupported-') ? 2 : 1);
      assert.equal(wire.readUInt32LE(4) + 64, wire.length);
      assert.deepEqual(
        createHash('sha256').update(wire.subarray(64)).digest(),
        wire.subarray(32, 64), `${arm}/${m[2]}: output digest mismatch`);
    } else {
      assert.equal(Number(m[4]), 1, `${arm}/${m[2]}: expected GuestFault`);
      assert.equal(Number(m[5]), 0);
    }
    cases.set(m[2], {
      fast: Number(m[3]),
      status: Number(m[4]),
      bytes: Number(m[5]),
      hits: Number(m[6]),
      fallback: Number(m[12]),
      unchangedBeforeFallback: Number(m[13]),
      wire,
      elapsedNs: Number(m[15]),
    });
  }
  const expected = [
    'copy-normal',
    'code-page-write',
    'copy-wide-total-bytes',
    'copy-cross-output',
    'copy-cross-high-alias-cold',
    'copy-cross-high-alias-warm',
    'descriptor-nested',
    'descriptor-cross-high-alias',
    'unsupported-pnext-stock-fallback',
    'unsupported-copy-count-stock-fallback',
    'unsupported-image-type-stock-fallback',
    'stale-after-munmap',
    'stale-after-mremap',
    'current-after-mremap',
    'remap-reused-old-va',
    'mprotect-prot-none-input',
    'mprotect-cross-page-input-fault',
    'mprotect-readonly-result',
    'fork-cow-retry',
  ];
  assert.deepEqual([...cases.keys()].sort(), [...expected].sort(),
    `${arm}: exact live case set mismatch`);
  assert.match(text,
    new RegExp(`KWFEX_INLINE_NONCONTIG_PFNS low=0x[0-9a-f]+ high=0x[0-9a-f]+ pfn0=(\\d+) pfn1=(\\d+) file_pages=(\\d+),(\\d+)`));
  const pfnLine = text.match(/KWFEX_INLINE_NONCONTIG_PFNS low=0x([0-9a-f]+) high=0x([0-9a-f]+) pfn0=(\d+) pfn1=(\d+) file_pages=(\d+),(\d+)/);
  assert.ok(pfnLine);
  const pfn0 = BigInt(pfnLine[3]);
  const pfn1 = BigInt(pfnLine[4]);
  assert.equal(BigInt(`0x${pfnLine[2]}`), 512n << 30n,
    `${arm}: high alias is not exactly 512 GiB`);
  assert.ok(pfn0 !== pfn1 && pfn0 + 1n !== pfn1 && pfn1 + 1n !== pfn0,
    `${arm}: test pages are physically contiguous`);
  return { cases, pfn: { low: `0x${pfnLine[1]}`, high: `0x${pfnLine[2]}`, pfn0: pfn0.toString(), pfn1: pfn1.toString(), sourcePages: [Number(pfnLine[5]), Number(pfnLine[6])] } };
}

function markerVa(text, marker, field) {
  const line = text.split('\n').find((item) => item.startsWith(marker));
  assert.ok(line, `${marker}: marker missing`);
  const match = line.match(new RegExp(`(?:^| )${field}=0x([0-9a-f]+)(?: |$)`));
  assert.ok(match, `${marker}: ${field} missing`);
  return BigInt(`0x${match[1]}`).toString();
}

function assertExpectedFaults(text, events, arm, profile) {
  const expected = [];
  for (const line of text.split('\n')) {
    if (!line.startsWith('KWFEX_INLINE_EXPECT_FAULT ')) continue;
    const match = line.match(/^KWFEX_INLINE_EXPECT_FAULT arm=(\w+) name=([\w-]+) va=0x([0-9a-f]+) access=([01])$/);
    assert.ok(match, `${profile}/${arm}: malformed expected fault marker`);
    assert.equal(match[1], arm, `${profile}: expected-fault arm mismatch`);
    expected.push({ name: match[2], va: BigInt(`0x${match[3]}`).toString(),
      access: Number(match[4]) });
  }
  assert.deepEqual(expected.map((item) => item.name).sort(), [
    'fork-cow-retry',
    'mprotect-cross-page-input-fault',
    'mprotect-prot-none-input',
    'mprotect-readonly-result',
    'stale-after-mremap',
    'stale-after-munmap',
  ].sort(), `${profile}/${arm}: exact fault-case marker set mismatch`);
  for (const item of expected) {
    const event = events.find((candidate) => candidate.required_page_fault &&
      candidate.fault_va === item.va && candidate.fault_access === item.access);
    assert.ok(event, `${profile}/${arm}/${item.name}: exact Linux fault was not propagated`);
    assert.equal(event.status, 1, `${profile}/${arm}/${item.name}: fault status changed`);
    assert.equal(event.output_bytes, 0,
      `${profile}/${arm}/${item.name}: fault published partial output`);
  }
  return expected;
}

function assertCodePageWrite(text, events, mode, profile) {
  const codeVa = BigInt(markerVa(text,
    `KWFEX_INLINE_SMC_PAGE_ARMED arm=${mode === 'd' ? 'inline' : 'checked'} `,
    'code_va'));
  const pageVa = BigInt(markerVa(text,
    `KWFEX_INLINE_SMC_PAGE_ARMED arm=${mode === 'd' ? 'inline' : 'checked'} `,
    'page_va'));
  assert.equal(codeVa & ~4095n, pageVa,
    `${profile}/${mode}: executable byte and page marker differ`);
  const armName = mode === 'd' ? 'inline' : 'checked';
  const committedVa = BigInt(markerVa(text,
    'KWFEX_INLINE_SMC_CODE_BYTE_WRITTEN arm=' + armName + ' ', 'va'));
  assert.equal(committedVa, codeVa,
    'committed code byte differs from the executable byte');
  const event = events.find((item) => item.result_va === pageVa.toString() &&
    item.smc_witness?.code_marked === true);
  assert.ok(event, `${profile}/${mode}: no write into the live code-marked page`);
  assert.equal(BigInt(`0x${event.smc_witness.page_va.slice(2)}`), pageVa);
  assert.equal(event.smc_witness.code_byte_written, true,
    'witness did not commit the executable byte');
  assert.equal(BigInt(event.smc_witness.code_byte_va), codeVa,
    'write witness addressed another code byte');
  assert.equal((codeVa + 15n) >> 12n, pageVa >> 12n,
    `${profile}/${mode}: pinned code-byte store sequence crosses a page`);
  if (mode === 'd') {
    const codeFlag = 1n << 63n;
    const tagBeforeCodeByteWrite = BigInt(event.smc_witness.tag);
    assert.notEqual(tagBeforeCodeByteWrite & codeFlag, 0n,
      profile + ': write-TLB tag lacked the code marker before the code-byte store');
    assert.equal(tagBeforeCodeByteWrite & (codeFlag - 1n), pageVa >> 12n,
      profile + ': pre-write code marker referred to another page');
    assert.equal(event.smc_witness.code_marked_before_code_byte_write, true,
      `${profile}: code flag was not attested before the executable-byte store`);
    assert.equal(event.smc_witness.code_byte_store_sequence,
      'u8@+0,u16@+2,u32@+4,u64@+8',
      `${profile}: SMC witness does not describe the pinned four-store sequence`);
    assert.equal(event.smc_witness.code_byte_store_sequence_count, '4');
    const codeStoreSlow = BigInt(event.smc_witness.code_byte_store_sequence_slow_delta);
    const sequenceDirect = BigInt(
      event.smc_witness.code_byte_store_sequence_direct_write_hit_delta);
    const tagAfterCodeByteWrite = BigInt(event.smc_witness.tag_after_store_sequence);
    const codeFlagStillMarksPage =
      (tagAfterCodeByteWrite & codeFlag) !== 0n &&
      (tagAfterCodeByteWrite & (codeFlag - 1n)) === pageVa >> 12n;
    assert.equal(event.smc_witness.code_flag_after_store_sequence,
      codeFlagStillMarksPage,
      'post-sequence code marker attestation disagrees with its TLB tag');
    const retiredByFirstU8 = !codeFlagStillMarksPage &&
      codeStoreSlow === 1n && sequenceDirect === 3n;
    const retainedForAllStores = codeFlagStillMarksPage &&
      codeStoreSlow === 4n && sequenceDirect === 0n;
    assert.ok(retiredByFirstU8 || retainedForAllStores,
      `${profile}: code-page store sequence did not preserve the per-store SMC gate`);
    if (BigInt(event.smc_witness.post_code_byte_smoke_direct_write_hit_delta) > 0n)
      assert.equal(event.smc_witness.code_flag_after_store_sequence, false,
        `${profile}: later ordinary write hit D while the code marker remained set`);
  }
  return { codeVa: codeVa.toString(), pageVa: pageVa.toString(),
    witness: event.smc_witness };
}

function assertWarmNoncontiguousHits(text, events, profile) {
  const highBase = BigInt(markerVa(text,
    'KWFEX_FT_HIGH_ALIAS_WARM_READY arm=inline ', 'va'));
  const warmRegionsVa = BigInt(markerVa(text,
    'KWFEX_FT_HIGH_ALIAS_WARM_CALL arm=inline ', 'regions_va'));
  const warmResultVa = markerVa(text,
    'KWFEX_FT_HIGH_ALIAS_WARM_CALL arm=inline ', 'result_va');
  const pfnLine = text.match(/KWFEX_INLINE_NONCONTIG_PFNS low=0x([0-9a-f]+) high=0x([0-9a-f]+)/);
  assert.ok(pfnLine, `${profile}: noncontiguous VA marker missing`);
  assert.equal(`0x${pfnLine[2]}`, `0x${highBase.toString(16)}`,
    `${profile}: warm high alias differs from its PFN mapping marker`);
  const lowBase = BigInt(`0x${pfnLine[1]}`);
  const lowVa = lowBase.toString();
  assert.ok(warmRegionsVa >= highBase && warmRegionsVa + 48n <= highBase + 8192n,
    `${profile}: warm region array is outside the 512-GiB alias`);
  assert.ok((warmRegionsVa & 4095n) + 48n > 4096n,
    `${profile}: warm region array did not cross the noncontiguous page edge`);
  const warmPageOffset = warmRegionsVa & 4095n;
  assert.equal(warmPageOffset, 4080n,
    `${profile}: warm region array does not use the page-safe cross-page offset`);
  for (const fieldOffset of [0n, 8n, 16n, 24n, 32n, 40n]) {
    const fieldPageOffset = (warmPageOffset + fieldOffset) & 4095n;
    assert.ok(fieldPageOffset + 8n <= 4096n,
      `${profile}: warm region scalar field still crosses a page boundary`);
  }
  assert.equal(warmResultVa, lowVa,
    `${profile}: warm output marker differs from the mapped low alias`);
  const candidates = events.filter((event) => event.operation === 1 &&
    event.args.includes(warmRegionsVa.toString()) &&
    event.result_va === warmResultVa);
  const matching = candidates.filter((event) => event.status === 0 &&
    event.required_page_fault === false);
  if (matching.length !== 1) {
    console.error(`KWFEX_INLINE_WARM_ASSERT_FAILURE ${JSON.stringify({
      profile,
      reason: 'warm noncontiguous alias call was not uniquely observed',
      candidate_count: candidates.length,
      successful_candidate_count: matching.length,
      candidates,
    })}`);
  }
  assert.equal(matching.length, 1,
    `${profile}: warm noncontiguous alias call was not uniquely observed`);
  const event = matching[0];
  if (!event.inline || BigInt(event.inline.read_hits) === 0n ||
      BigInt(event.inline.write_hits) === 0n ||
      Number(event.operation_guest_access_imports) !== 0 ||
      Number(event.operation_tlb_binding_callbacks) !== 0 ||
      Number(event.operation_tlb_base_queries) !== 0 ||
      Number(event.tlb_prebinds) !== 1 || BigInt(event.inline.overflow_faults) !== 0n) {
    reportWarmEventFailure(event, profile,
      'warm noncontiguous event violated an inline/import/prebind/overflow invariant');
  }
  assert.ok(event.inline && BigInt(event.inline.read_hits) > 0n,
    `${profile}: warm noncontiguous pages had no inline D read hits`);
  assert.ok(BigInt(event.inline.write_hits) > 0n,
    `${profile}: warm noncontiguous alias output had no inline D write hits`);
  if (Number(event.operation_guest_access_imports) !== 0)
    reportWarmEventFailure(event, profile,
      'warm inline thunk operation called GuestVA translation imports');
  assert.equal(Number(event.operation_guest_access_imports), 0,
    'warm inline thunk operation called GuestVA translation imports');
  if (Number(event.operation_tlb_binding_callbacks) !== 0)
    reportWarmEventFailure(event, profile,
      'warm inline thunk operation called TLB-binding callbacks');
  assert.equal(Number(event.operation_tlb_binding_callbacks), 0,
    `${profile}: warm noncontiguous operation called TLB-binding callbacks`);
  if (Number(event.operation_tlb_base_queries) !== 0)
    reportWarmEventFailure(event, profile,
      'warm inline thunk operation queried current TLB bases');
  assert.equal(Number(event.operation_tlb_base_queries), 0,
    `${profile}: warm noncontiguous operation queried current TLB bases`);
  assert.equal(Number(event.tlb_prebinds), 1,
    `${profile}: warm noncontiguous dispatch did not use exactly one host pre-bind`);
  assert.equal(BigInt(event.inline.overflow_faults), 0n,
    `${profile}: warm noncontiguous access overflowed`);
  return { high_va: `0x${highBase.toString(16)}`,
    regions_va: `0x${warmRegionsVa.toString(16)}`,
    low_va: `0x${BigInt(lowVa).toString(16)}`,
    inline: event.inline,
    guest_access_imports: event.guest_access_imports,
    dispatch_ordinal: event.ordinal };
}

function assertRestart(events, predicate, label, expectedAccess, expectedFaultVa) {
  const matching = events.filter(predicate);
  const faults = matching.filter((event) => event.required_page_fault);
  const fault = faults.find((event) => event.fault_access === expectedAccess &&
    (expectedFaultVa === undefined || event.fault_va === expectedFaultVa));
  assert.ok(fault, `${label}: no required fault matched expected VA/access ` +
    `${expectedFaultVa ?? '*'} / ${expectedAccess}; observed=${JSON.stringify(
      faults.map((event) => ({ ordinal: event.ordinal,
        occurrence: event.occurrence, fault_va: event.fault_va,
        fault_access: event.fault_access, status: event.status,
        output_bytes: event.output_bytes })))}`);
  assert.equal(fault.status, 1, `${label}: fault attempt did not stop before commit`);
  assert.equal(fault.output_bytes, 0, `${label}: fault attempt published output`);
  const retry = matching.find((event) => event.key_sha256 === fault.key_sha256 &&
    event.occurrence > fault.occurrence && event.ordinal > fault.ordinal &&
    event.status === 0 && event.output_bytes > 0);
  assert.ok(retry, `${label}: Linux did not restart the same accepted call after resolution`);
  return { fault, retry };
}

function parseProfile(profile, cPath, dPath, reuseExpected = false) {
  const cText = readFileSync(cPath, 'utf8').replaceAll('\r', '');
  const dText = readFileSync(dPath, 'utf8').replaceAll('\r', '');
  assert.match(cText, /KWFEX_FT_HIGH_ALIAS_COLD arm=checked path=linux-same-rip-restart no_manual_pretouch=1/);
  assert.match(dText, /KWFEX_FT_HIGH_ALIAS_COLD arm=inline path=linux-same-rip-restart no_manual_pretouch=1/);
  assert.match(cText, /KWFEX_INLINE_COW_RESTART arm=checked same_rip=1 parent_output_unchanged=1/);
  assert.match(dText, /KWFEX_INLINE_COW_RESTART arm=inline same_rip=1 parent_output_unchanged=1/);

  const c = parseCases(cText, 'checked');
  const d = parseCases(dText, 'inline');
  for (const [name, cCase] of c.cases) {
    const dCase = d.cases.get(name);
    assert.equal(dCase.status, cCase.status, `${profile}/${name}: status mismatch`);
    assert.equal(dCase.bytes, cCase.bytes, `${profile}/${name}: byte count mismatch`);
    const unsupported = name.startsWith('unsupported-');
    const fault = [
      'stale-after-munmap', 'stale-after-mremap', 'mprotect-prot-none-input',
      'mprotect-cross-page-input-fault', 'mprotect-readonly-result',
    ].includes(name);
    assert.equal(dCase.fast, unsupported ? 3 : (fault ? 1 : 0),
      `${profile}/${name}: wrong pre-fallback result`);
    assert.equal(dCase.fallback, unsupported ? 1 : 0,
      `${profile}/${name}: unexpected native x86 fallback`);
    if (cCase.wire)
      assert.deepEqual(dCase.wire, cCase.wire,
        `${profile}/${name}: C/D byte output differs`);
    else
      assert.equal(dCase.wire, null);
    if (unsupported) {
      assert.equal(dCase.hits, 1, `${profile}/${name}: thunk not reached`);
      assert.equal(dCase.unchangedBeforeFallback, 1,
        `${profile}/${name}: fallback began after a visible side effect`);
      assert.equal(cCase.fallback, 1);
    } else if (!fault) {
      assert.equal(dCase.hits, 1, `${profile}/${name}: thunk not reached`);
      assert.equal(dCase.fallback, 0,
        `${profile}/${name}: supported call silently fell through to x86`);
      assert.equal(cCase.fallback, 0,
        `${profile}/${name}: checked call unexpectedly fell through to x86`);
    } else {
      assert.ok(dCase.hits === 0 || dCase.hits === 1,
        `${profile}/${name}: invalid partial guest hit count`);
      assert.equal(dCase.fallback, 0,
        `${profile}/${name}: fault incorrectly fell through to x86`);
      assert.equal(cCase.fallback, 0,
        `${profile}/${name}: fault incorrectly fell through to x86`);
    }
  }

  const cSummary = parseSummary(cText, 'c', profile);
  const dSummary = parseSummary(dText, 'd', profile);
  const cEvents = parseEvents(cText, 'c', profile);
  const dEvents = parseEvents(dText, 'd', profile);
  const cExpectedFaults = assertExpectedFaults(cText, cEvents, 'checked', profile);
  const dExpectedFaults = assertExpectedFaults(dText, dEvents, 'inline', profile);
  const warmNoncontiguous = assertWarmNoncontiguousHits(dText, dEvents, profile);
  const cSmc = assertCodePageWrite(cText, cEvents, 'c', profile);
  const dSmc = assertCodePageWrite(dText, dEvents, 'd', profile);
  const layoutLine = dText.split('\n').find((line) =>
    line.startsWith(`KWFEX_INLINE_LAYOUT profile=${profile} `));
  assert.ok(layoutLine, `${profile}: build-derived layout missing`);
  const layout = JSON.parse(layoutLine.slice(
    `KWFEX_INLINE_LAYOUT profile=${profile} `.length));
  assert.ok(layout.adapter_pointer_bits === '32' || layout.adapter_pointer_bits === '64',
    `${profile}: unsupported adapter pointer width`);
  assert.equal(layout.backing_memory_bits, profile === 'up64' ? '64' : '32');
  assert.equal(layout.cpu_index_width, layout.backing_memory_bits);
  assert.equal(layout.backing_memory_type,
    profile === 'up64' ? 'memory64' : 'wasm32');
  assert.equal(layout.abi, '10');
  assert.equal(layout.tlb_entry_bytes, '16');
  assert.equal(layout.tag_offset, '0');
  assert.equal(layout.add_offset, '8');
  assert.equal(layout.dtlb_entries, '16384');
  assert.equal(layout.page_shift, '12');
  assert.equal(BigInt(layout.tlb_r_offset),
    BigInt(layout.cpu_priv_offset) + BigInt(layout.tlb_r_priv_offset));
  assert.equal(BigInt(layout.tlb_w_offset),
    BigInt(layout.cpu_priv_offset) + BigInt(layout.tlb_w_priv_offset));

  const cs = cSummary.stats;
  const ds = dSummary.stats;
  assertHostPhaseAccounting(profile, 'c', cs);
  assertHostPhaseAccounting(profile, 'd', ds);
  for (const [mode, summary, events] of [
    ['c', cs, cEvents], ['d', ds, dEvents],
  ]) {
    for (const [summaryName, eventName] of [
      ['dispatchWallNs', 'dispatch_wall_ns'],
      ['wasmExecNs', 'wasm_exec_ns'],
      ['instanceSetupNs', 'instance_setup_ns'],
      ['diagnosticOverheadNs', 'diagnostic_overhead_ns'],
      ['otherHostNs', 'other_host_ns'],
    ]) {
      const eventTotal = events.reduce((total, event) =>
        total + BigInt(event[eventName]), 0n);
      assert.equal(BigInt(summary[summaryName]), eventTotal,
        `${profile}/${mode}: host summary ${summaryName} differs from event trace`);
    }
    const prebindHostTotal = events.reduce((total, event) =>
      total + BigInt(event.tlb_prebind_host_ns), 0n);
    assert.equal(BigInt(summary.tlbPrebindHostNs), prebindHostTotal,
      `${profile}/${mode}: pre-bind host attribution differs from event trace`);
  }
  for (const [mode, summary] of [['c', cs], ['d', ds]]) {
    assert.equal(summary.residentInstanceMode, reuseExpected,
      `${profile}/${mode}: resident-instance mode differs from requested arm`);
    if (reuseExpected) {
      assert.equal(Number(summary.residentInstanceCreates), 1,
        `${profile}/${mode}: expected one resident instance creation`);
      assert.equal(Number(summary.residentInstanceReuses),
        Number(summary.dispatchAttempts) - 1,
      `${profile}/${mode}: resident instance was not reused for every later dispatch`);
      assert.equal(Number(summary.residentInstanceEvictions), 0,
        `${profile}/${mode}: resident instance identity unexpectedly changed`);
      assert.equal(Number(summary.privateSnapshotFullChecks),
        Number(summary.dispatchAttempts) - 1,
      `${profile}/${mode}: exact private snapshot verification missed a reuse`);
      assert.ok(Number(summary.privateSnapshotPagesChecked) > 0,
        `${profile}/${mode}: no private snapshot pages were checked`);
      assert.ok(Number(summary.privateSnapshotPagesRestored) <=
        Number(summary.privateSnapshotPagesChecked),
      `${profile}/${mode}: private snapshot restore accounting is invalid`);
    } else {
      assert.equal(Number(summary.residentInstanceCreates), 0,
        `${profile}/${mode}: fresh baseline unexpectedly cached an instance`);
      assert.equal(Number(summary.residentInstanceReuses), 0,
        `${profile}/${mode}: fresh baseline unexpectedly reused an instance`);
      assert.equal(Number(summary.privateSnapshotFullChecks), 0,
        `${profile}/${mode}: fresh baseline unexpectedly ran resident reset checks`);
    }
    assert.equal(Number(summary.reentrancyRejects), 0,
      `${profile}/${mode}: dispatch reentrancy was observed`);
  }
  assert.equal(Number(cs.tlbPrebinds), 0,
    `${profile}: checked C unexpectedly pre-bound the inline D TLB`);
  assert.equal(Number(ds.tlbPrebinds), dEvents.length,
    `${profile}: D host pre-bind count differs from dispatch count`);
  assert.ok(dEvents.every((event) => Number(event.tlb_prebinds) === 1),
    `${profile}: one or more D dispatches did not perform exactly one host pre-bind`);
  for (const [name, field] of [
    ['tlbBindingCallbacks', 'tlb_binding_callbacks'],
    ['operationTlbBindingCallbacks', 'operation_tlb_binding_callbacks'],
    ['postOperationTlbBindingCallbacks', 'post_operation_tlb_binding_callbacks'],
    ['tlbBaseQueries', 'tlb_base_queries'],
    ['operationTlbBaseQueries', 'operation_tlb_base_queries'],
    ['postOperationTlbBaseQueries', 'post_operation_tlb_base_queries'],
  ]) {
    assert.equal(Number(ds[name]), dEvents.reduce((sum, event) =>
      sum + Number(event[field]), 0),
    `${profile}: D summary ${name} differs from event accounting`);
  }
  assert.ok(Number(cs.dispatchCompleted) > 0 && Number(ds.dispatchCompleted) > 0);
  // This harness enters the Wasm GuestVA import ABI directly. The legacy
  // copy_from/copy_to checked-transport counter must remain zero in both arms.
  assert.equal(Number(cs.checkedTransportCalls), 0,
    `${profile}: checked C unexpectedly used the legacy copy transport`);
  assert.equal(Number(ds.checkedTransportCalls), 0,
    `${profile}: inline D unexpectedly used the legacy copy transport`);
  assert.ok(Number(cs.operationGuestAccessImports) > 0,
    `${profile}: checked C did not use GuestVA imports in the thunk operation`);
  assert.ok(Number(ds.operationGuestAccessImports) <
    Number(cs.operationGuestAccessImports),
  `${profile}: inline D did not reduce thunk-operation GuestVA imports`);
  assert.ok(Number(ds.tlbValid) > 0, `${profile}: D never validated its current CPU TLB binding`);
  assert.equal(Number(ds.tlbInvalid), 0, `${profile}: D binding failed closed to C`);
  assert.deepEqual(ds.bindingReasons, {}, `${profile}: D binding reported rejection reasons`);
  assert.ok(BigInt(ds.readHits) > 0n, `${profile}: no direct read hits`);
  assert.ok(BigInt(ds.writeHits) > 0n, `${profile}: no direct write hits`);
  assert.ok(BigInt(ds.slowFills) > 0n, `${profile}: no checked cold fills`);
  assert.ok(BigInt(ds.crossPageOps) > 0n, `${profile}: no cross-page slow edges`);
  assert.equal(BigInt(ds.overflowFaults), 0n, `${profile}: unexpected VA overflow`);
  assert.ok(Number(cs.guestAccessImports) > Number(ds.guestAccessImports),
    `${profile}: D did not reduce per-access checked imports`);
  assert.ok(Number(ds.requiredPageFaults) > 0,
    `${profile}: no required fault reached the Linux restart path`);
  assert.ok(Number(ds.codeFlagWitnesses) > 0,
    `${profile}: no live code-flagged page was observed`);
  assert.ok(Number(ds.codeSlowWriteWitnesses) > 0,
    `${profile}: no code-marked write was observed on the checked slow path`);
  assert.equal(Number(ds.codeFlagDirectWriteViolations), 0,
    `${profile}: code-marked write reached the inline store path`);
  assert.equal(Number(cs.dispatchAttempts), Number(ds.dispatchAttempts),
    `${profile}: C/D attempted-dispatch counts differ`);
  assert.equal(Number(cs.dispatchCompleted), Number(ds.dispatchCompleted),
    `${profile}: C/D completed-dispatch counts differ`);
  assert.ok(dEvents.every((event) => event.binding?.allowed === true &&
    event.binding.backing_memory64 === (profile === 'up64') &&
    event.binding.backing_shared === Boolean(layout.backing_shared)),
  `${profile}: one or more D dispatches lacked a live current-CPU memory binding`);

  const highVa = markerVa(cText,
    'KWFEX_FT_HIGH_ALIAS_COLD arm=checked ', 'regions_va');
  const cowVa = markerVa(cText,
    'KWFEX_INLINE_COW_RESTART arm=checked ', 'result_va');
  const dHighVa = markerVa(dText,
    'KWFEX_FT_HIGH_ALIAS_COLD arm=inline ', 'regions_va');
  const dCowVa = markerVa(dText,
    'KWFEX_INLINE_COW_RESTART arm=inline ', 'result_va');
  const highRestart = assertRestart(cEvents, (event) =>
    event.args[5] === highVa, `${profile}/high-alias`, 0, highVa);
  const cowRestart = assertRestart(cEvents, (event) =>
    event.result_va === cowVa, `${profile}/fork-COW`, 1, cowVa);
  const dHighRestart = assertRestart(dEvents, (event) =>
    event.args[5] === dHighVa, `${profile}/D high-alias`, 0, dHighVa);
  const dCowRestart = assertRestart(dEvents, (event) =>
    event.result_va === dCowVa, `${profile}/D fork-COW`, 1, dCowVa);

  const cGuestSummaryLine = cText.split('\n').find((line) =>
    line.startsWith('KWFEX_FT_SUMMARY arm=checked '));
  const dGuestSummaryLine = dText.split('\n').find((line) =>
    line.startsWith('KWFEX_FT_SUMMARY arm=inline '));
  assert.ok(cGuestSummaryLine && dGuestSummaryLine,
    `${profile}: guest transport summary missing`);
  const summaryPattern = /KWFEX_FT_SUMMARY arm=\w+ calls=(\d+) fallback=(\d+) hits=(\d+) reads=(\d+) faults=(\d+) writes=(\d+) read_bytes=(\d+) write_bytes=(\d+) high_va=(0x[0-9a-f]+) manual_demand_retries=(\d+)/;
  const cGuest = cGuestSummaryLine.match(summaryPattern);
  const dGuest = dGuestSummaryLine.match(summaryPattern);
  assert.ok(cGuest && dGuest, `${profile}: malformed guest transport summary`);
  assert.equal(Number(cGuest[2]), 3,
    `${profile}: C used fallback outside the unsupported controls`);
  assert.equal(Number(dGuest[2]), 3,
    `${profile}: D used fallback outside the unsupported controls`);
  assert.ok(Number(cGuest[3]) > 0 && Number(dGuest[3]) > 0,
    `${profile}: transport summary contains no completed calls`);
  assert.equal(cGuest[9], '0x8000000000');
  assert.equal(dGuest[9], '0x8000000000');
  assert.equal(Number(cGuest[10]), 0, `${profile}: manual retry occurred in C`);
  assert.equal(Number(dGuest[10]), 0, `${profile}: manual retry occurred in D`);

  const cases = Object.fromEntries([...c.cases].map(([name, value]) => [name, {
    status: value.status,
    bytes: value.bytes,
    sha256: value.wire ? createHash('sha256').update(value.wire).digest('hex') : null,
    fallback: value.fallback,
  }]));
  const result = {
    profile,
    halt: { code: 0, kind: 'halt', reason: 'halt' },
    layout,
    noncontiguousPages: c.pfn,
    moduleSha256: { c: cSummary.moduleSha256, d: dSummary.moduleSha256 },
    counters: { c: cs, d: ds },
    restartProof: {
      highAliasRead: { checked: highRestart, inline: dHighRestart },
      forkCowWrite: { checked: cowRestart, inline: dCowRestart },
    },
    exactFaultCases: { checked: cExpectedFaults, inline: dExpectedFaults },
    smcCodeFlagWrite: { checked: cSmc, inline: dSmc },
    warmNoncontiguousHits: warmNoncontiguous,
    cases,
    guestSummary: { checked: cGuest, inline: dGuest },
    timings: {
      checked: [...cText.matchAll(/KWFEX_FT_TIMING arm=checked op=([^ ]+) iterations=(\d+) elapsed_ns=(\d+) bytes=(\d+) read_bytes=(\d+) write_bytes=(\d+)/g)]
        .map((m) => ({ op: m[1], iterations: Number(m[2]), elapsedNs: Number(m[3]), bytes: Number(m[4]), readBytes: Number(m[5]), writeBytes: Number(m[6]) })),
      inline: [...dText.matchAll(/KWFEX_FT_TIMING arm=inline op=([^ ]+) iterations=(\d+) elapsed_ns=(\d+) bytes=(\d+) read_bytes=(\d+) write_bytes=(\d+)/g)]
        .map((m) => ({ op: m[1], iterations: Number(m[2]), elapsedNs: Number(m[3]), bytes: Number(m[4]), readBytes: Number(m[5]), writeBytes: Number(m[6]) })),
    },
    events: { checked: cEvents, inline: dEvents },
  };
  assert.equal(result.timings.checked.length, 2, `${profile}: C timing records missing`);
  assert.equal(result.timings.inline.length, 2, `${profile}: D timing records missing`);
  const checkedTimingProof = assertTimedDispatches(
    cEvents, cs, result.timings.checked, 'c', profile);
  const inlineTimingProof = assertTimedDispatches(
    dEvents, ds, result.timings.inline, 'd', profile);
  assert.deepEqual(checkedTimingProof.map((item) => [
    item.operation, item.output_bytes, item.output_sha256,
  ]), inlineTimingProof.map((item) => [
    item.operation, item.output_bytes, item.output_sha256,
  ]),
    `${profile}: C/D timed outputs differ`);
  result.timedDispatchProof = { checked: checkedTimingProof, inline: inlineTimingProof };
  result.importBreakdown = {
    checked: {
      guestva_translation_imports: Number(cs.guestAccessImports),
      tlb_binding_callbacks: Number(cs.tlbBindingCallbacks),
      tlb_base_queries: Number(cs.tlbBaseQueries),
      host_prebinds: Number(cs.tlbPrebinds),
    },
    inline: {
      guestva_translation_imports: Number(ds.guestAccessImports),
      tlb_binding_callbacks: Number(ds.tlbBindingCallbacks),
      operation_tlb_binding_callbacks: Number(ds.operationTlbBindingCallbacks),
      post_operation_tlb_binding_callbacks:
        Number(ds.postOperationTlbBindingCallbacks),
      tlb_base_queries: Number(ds.tlbBaseQueries),
      operation_tlb_base_queries: Number(ds.operationTlbBaseQueries),
      post_operation_tlb_base_queries: Number(ds.postOperationTlbBaseQueries),
      host_prebinds: Number(ds.tlbPrebinds),
      page_slice_hits: String(ds.pageSliceHits ?? 0),
      page_slice_misses: String(ds.pageSliceMisses ?? 0),
    },
  };
  return result;
}

const profiles = [
  parseProfile('up64', c64Path, d64Path),
  parseProfile('up32', c32Path, d32Path),
];
const residentProfiles = c64ResidentPath ? [
  parseProfile('up64', c64ResidentPath, d64ResidentPath, true),
  parseProfile('up32', c32ResidentPath, d32ResidentPath, true),
] : [];
for (const residentProfile of residentProfiles) {
  const fresh = profiles.find((item) => item.profile === residentProfile.profile);
  assert.deepEqual(residentProfile.cases, fresh.cases,
    `${residentProfile.profile} resident C/D changed case output from fresh baseline`);
  for (const mode of ['checked', 'inline']) {
    const key = mode === 'checked' ? 'c' : 'd';
    assert.equal(residentProfile.counters[key].dispatchAttempts,
      fresh.counters[key].dispatchAttempts,
      `resident ${residentProfile.profile}/${mode}: dispatch attempts differ from fresh baseline`);
    assert.equal(residentProfile.counters[key].dispatchCompleted,
      fresh.counters[key].dispatchCompleted,
      `resident ${residentProfile.profile}/${mode}: completed dispatches differ from fresh baseline`);
    const proofShape = (rows) => rows.map((row) => [row.op, row.dispatches,
      row.output_bytes, row.output_sha256]);
    assert.deepEqual(proofShape(residentProfile.timedDispatchProof[mode]),
      proofShape(fresh.timedDispatchProof[mode]),
      `resident ${residentProfile.profile}/${mode}: timed output proof differs from fresh baseline`);
  }
}
const hostPhaseFields = ['dispatchWallNs', 'wasmExecNs', 'instanceSetupNs',
  'diagnosticOverheadNs', 'otherHostNs'];
function hostPhaseAttribution(profile) {
  return {
    profile: profile.profile,
    c: Object.fromEntries(hostPhaseFields.map((name) =>
      [name, profile.counters.c[name]])),
    d: Object.fromEntries(hostPhaseFields.map((name) =>
      [name, profile.counters.d[name]])),
  };
}
const trace = {
  schema: 'kwfex-c-vs-d-live-trace/v1',
  pins: {
    unkernel: '242405bba3ba617b63044c03e6d7d8ce53bf82f1',
    checkedRewrite: '0edab6353ebd22477ebb108de4b6d5d0e436b138',
    z3Head: '0bf5368253d92c24eeb7bfbc68bc820405507337',
    z3Run: '52956291865',
    z3RunMerge: '0bf5368253d92c24eeb7bfbc68bc820405507337',
    z3AdapterRun: '52956291859',
    z3Artifact: '18325563472',
    z3ArtifactSha256: 'd26ab1ddc75bbe4470121b310dab032f16b2ff44570fe1f9de3c5ec01c250f0b',
  },
  profiles,
  residentInstanceProfiles: residentProfiles,
  hostPhaseAttribution: {
    freshInstance: profiles.map(hostPhaseAttribution),
    residentInstance: residentProfiles.map(hostPhaseAttribution),
  },
};
writeFileSync(tracePath, `${JSON.stringify(trace, null, 2)}\n`);
function printHostPhaseSummary(profile, instanceMode) {
  for (const mode of ['c', 'd']) {
    const counters = profile.counters[mode];
    console.log(`KWFEX_INLINE_HOST_PHASE_SUMMARY profile=${profile.profile} instance_mode=${instanceMode} mode=${mode} dispatch_wall_ns=${counters.dispatchWallNs} wasm_exec_ns=${counters.wasmExecNs} instance_setup_ns=${counters.instanceSetupNs} diagnostic_overhead_ns=${counters.diagnosticOverheadNs} other_host_ns=${counters.otherHostNs} tlb_prebind_host_ns=${counters.tlbPrebindHostNs}`);
  }
}
function wasmExecRatio(checkedNs, inlineNs) {
  const checked = BigInt(checkedNs);
  const inline = BigInt(inlineNs);
  return inline === 0n ? 'n/a' : `${(Number(checked) / Number(inline)).toFixed(2)}x`;
}
function printOperationPhaseSummary(profile, instanceMode) {
  for (const op of ['vkCmdCopyBuffer', 'vkUpdateDescriptorSets']) {
    const checkedTiming = profile.timings.checked.find((row) => row.op === op);
    const inlineTiming = profile.timings.inline.find((row) => row.op === op);
    const checked = profile.timedDispatchProof.checked.find((row) => row.op === op);
    const inline = profile.timedDispatchProof.inline.find((row) => row.op === op);
    console.log(`KWFEX_INLINE_OP_PHASE_SUMMARY profile=${profile.profile} instance_mode=${instanceMode} op=${op} iterations=64 C_elapsed_ns=${checkedTiming.elapsedNs} D_elapsed_ns=${inlineTiming.elapsedNs} C_dispatch_wall_ns=${checked.dispatch_wall_ns} D_dispatch_wall_ns=${inline.dispatch_wall_ns} C_wasm_exec_ns=${checked.wasm_exec_ns} D_wasm_exec_ns=${inline.wasm_exec_ns} wasmExec_C_over_D=${wasmExecRatio(checked.wasm_exec_ns, inline.wasm_exec_ns)} C_instance_setup_ns=${checked.instance_setup_ns} D_instance_setup_ns=${inline.instance_setup_ns} C_diagnostic_overhead_ns=${checked.diagnostic_overhead_ns} D_diagnostic_overhead_ns=${inline.diagnostic_overhead_ns} C_other_host_ns=${checked.other_host_ns} D_other_host_ns=${inline.other_host_ns} C_tlb_prebind_host_attribution_ns=${checked.tlb_prebind_host_ns} D_tlb_prebind_host_attribution_ns=${inline.tlb_prebind_host_ns}`);
  }
}
for (const profile of profiles) {
  printHostPhaseSummary(profile, 'fresh');
  const { c, d } = profile.counters;
  console.log(`KWFEX_INLINE_IMPORT_SUMMARY profile=${profile.profile} mode=c guestva_translation_imports=${c.guestAccessImports} tlb_binding_callbacks=${c.tlbBindingCallbacks} tlb_base_queries=${c.tlbBaseQueries} tlb_host_prebinds=${c.tlbPrebinds}`);
  console.log(`KWFEX_INLINE_IMPORT_SUMMARY profile=${profile.profile} mode=d guestva_translation_imports=${d.guestAccessImports} tlb_binding_callbacks=${d.tlbBindingCallbacks} operation_tlb_binding_callbacks=${d.operationTlbBindingCallbacks} post_operation_tlb_binding_callbacks=${d.postOperationTlbBindingCallbacks} tlb_base_queries=${d.tlbBaseQueries} operation_tlb_base_queries=${d.operationTlbBaseQueries} post_operation_tlb_base_queries=${d.postOperationTlbBaseQueries} tlb_host_prebinds=${d.tlbPrebinds} page_slice_hits=${d.pageSliceHits} page_slice_misses=${d.pageSliceMisses}`);
  console.log(`KWFEX_INLINE_OPERATION_IMPORT_SUMMARY profile=${profile.profile} mode=c guestva_translation_imports=${c.operationGuestAccessImports} post_operation_guestva_imports=${c.postOperationGuestAccessImports}`);
  console.log(`KWFEX_INLINE_OPERATION_IMPORT_SUMMARY profile=${profile.profile} mode=d guestva_translation_imports=${d.operationGuestAccessImports} post_operation_guestva_imports=${d.postOperationGuestAccessImports}`);
  console.log(`KWFEX_INLINE_TIMED_DISPATCHES profile=${profile.profile} C_attempts=${c.dispatchAttempts} C_completed=${c.dispatchCompleted} D_attempts=${d.dispatchAttempts} D_completed=${d.dispatchCompleted} op1=64/64 op2=64/64`);
  for (const op of ['vkCmdCopyBuffer', 'vkUpdateDescriptorSets']) {
    const checked = profile.timings.checked.find((row) => row.op === op);
    const inline = profile.timings.inline.find((row) => row.op === op);
    const checkedProof = profile.timedDispatchProof.checked.find((row) => row.op === op);
    const inlineProof = profile.timedDispatchProof.inline.find((row) => row.op === op);
    console.log(`KWFEX_FT_TIMING profile=${profile.profile} arm=checked op=${op} iterations=${checked.iterations} elapsed_ns=${checked.elapsedNs} bytes=${checked.bytes}`);
    console.log(`KWFEX_FT_TIMING profile=${profile.profile} arm=inline op=${op} iterations=${inline.iterations} elapsed_ns=${inline.elapsedNs} bytes=${inline.bytes}`);
    const speedup = checked.elapsedNs / inline.elapsedNs;
    console.log(`KWFEX_INLINE_TIMING_PARITY profile=${profile.profile} op=${op} C_dispatches=${checkedProof.dispatches}/64 D_dispatches=${inlineProof.dispatches}/64 C_elapsed_ns=${checked.elapsedNs} D_elapsed_ns=${inline.elapsedNs} speedup=${speedup.toFixed(2)}x C_bytes=${checkedProof.output_bytes} D_bytes=${inlineProof.output_bytes} output_sha256=${checkedProof.output_sha256} C_guestva_operation_imports=${checkedProof.guestva_translation_imports} D_guestva_operation_imports=${inlineProof.guestva_translation_imports} D_operation_tlb_binding_callbacks=${inlineProof.tlb_binding_callbacks} D_operation_tlb_base_queries=${inlineProof.tlb_base_queries} D_tlb_host_prebinds=${inlineProof.tlb_prebinds} D_post_operation_imports=${inlineProof.post_operation_guestva_imports}`);
  }
  printOperationPhaseSummary(profile, 'fresh');
  console.log(`KWFEX_C_VS_D_PROFILE_PASS profile=${profile.profile} C_guest_access_imports=${c.guestAccessImports} D_guest_access_imports=${d.guestAccessImports} D_read_hits=${d.readHits} D_write_hits=${d.writeHits} D_slow_fills=${d.slowFills} D_cross_page=${d.crossPageOps} D_faults=${d.requiredPageFaults} backing_memory_bits=${profile.layout.backing_memory_bits} adapter_pointer_bits=${profile.layout.adapter_pointer_bits} halt=0`);
  console.log(`KWFEX_INLINE_NONCONTIG_HITS profile=${profile.profile} D_read_hits=${profile.warmNoncontiguousHits.inline.read_hits} D_write_hits=${profile.warmNoncontiguousHits.inline.write_hits} dispatch=${profile.warmNoncontiguousHits.dispatch_ordinal} guest_access_imports=${profile.warmNoncontiguousHits.guest_access_imports}`);
}
for (const residentProfile of residentProfiles) {
  printHostPhaseSummary(residentProfile, 'resident');
  printOperationPhaseSummary(residentProfile, 'resident');
  const fresh = profiles.find((item) => item.profile === residentProfile.profile);
  for (const op of ['vkCmdCopyBuffer', 'vkUpdateDescriptorSets']) {
    const freshC = fresh.timings.checked.find((row) => row.op === op);
    const freshD = fresh.timings.inline.find((row) => row.op === op);
    const residentC = residentProfile.timings.checked.find((row) => row.op === op);
    const residentD = residentProfile.timings.inline.find((row) => row.op === op);
    console.log(`KWFEX_INLINE_INSTANCE_REUSE_TIMING profile=${residentProfile.profile} op=${op} iterations=64 fresh_C_ns=${freshC.elapsedNs} resident_C_ns=${residentC.elapsedNs} fresh_D_ns=${freshD.elapsedNs} resident_D_ns=${residentD.elapsedNs} fresh_C_over_D=${(freshC.elapsedNs / freshD.elapsedNs).toFixed(2)}x resident_C_over_D=${(residentC.elapsedNs / residentD.elapsedNs).toFixed(2)}x C_bytes=${residentC.bytes} D_bytes=${residentD.bytes}`);
  }
  for (const mode of ['c', 'd']) {
    const counters = residentProfile.counters[mode];
    console.log(`KWFEX_INLINE_INSTANCE_REUSE_PASS profile=${residentProfile.profile} mode=${mode} creates=${counters.residentInstanceCreates} reuses=${counters.residentInstanceReuses} evictions=${counters.residentInstanceEvictions} reentrancy_rejects=${counters.reentrancyRejects} attempts=${counters.dispatchAttempts} completed=${counters.dispatchCompleted} halt=0`);
  }
}
for (const residentProfile of residentProfiles) {
  const fresh = profiles.find((item) => item.profile === residentProfile.profile);
  const value = (profile, mode, field) => BigInt(profile.counters[mode][field]);
  const ratio = (profile) => {
    const c = value(profile, 'c', 'wasmExecNs');
    const d = value(profile, 'd', 'wasmExecNs');
    return d === 0n ? 'n/a' : `${(Number(c) / Number(d)).toFixed(2)}x`;
  };
  const fields = [
    ['dispatch_wall_ns', 'dispatchWallNs'],
    ['wasm_exec_ns', 'wasmExecNs'],
    ['instance_setup_ns', 'instanceSetupNs'],
    ['diagnostic_overhead_ns', 'diagnosticOverheadNs'],
    ['other_host_ns', 'otherHostNs'],
  ];
  const buckets = fields.map(([label, field]) => [
    `fresh_C_${label}`, value(fresh, 'c', field),
    `fresh_D_${label}`, value(fresh, 'd', field),
    `resident_C_${label}`, value(residentProfile, 'c', field),
    `resident_D_${label}`, value(residentProfile, 'd', field),
  ]).flat();
  const bucketText = [];
  for (let i = 0; i < buckets.length; i += 2)
    bucketText.push(`${buckets[i]}=${buckets[i + 1]}`);
  console.log(`KWFEX_INLINE_PHASE_SUMMARY profile=${residentProfile.profile} ${bucketText.join(' ')} fresh_wasmExec_C_over_D=${ratio(fresh)} resident_wasmExec_C_over_D=${ratio(residentProfile)}`);
}
console.log(`KWFEX_C_VS_D_LIVE_PASS profiles=2 trace=${tracePath}`);

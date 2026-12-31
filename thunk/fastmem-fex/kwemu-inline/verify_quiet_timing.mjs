// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const [checkedPath, inlinePath, profile = 'up64'] = process.argv.slice(2);
assert.ok(checkedPath && inlinePath &&
  (process.argv.length === 4 || process.argv.length === 5) &&
  (profile === 'up32' || profile === 'up64'),
  'usage: verify_quiet_timing.mjs CHECKED_LOG INLINE_LOG [up32|up64]');

function parseLog(path, mode, arm, profile) {
  const text = readFileSync(path, 'utf8');
  assert.match(text, new RegExp(
    `KWFEX_FT_LIVE_PASS arm=${arm} cases=146 fallback=3`),
  `${mode}: complete live guest matrix missing`);
  assert.match(text, /kernel exited: halt \(code 0\)/,
    `${mode}: guest did not halt cleanly`);
  const summaryPrefix = `KWFEX_INLINE_HOST_SUMMARY mode=${mode} profile=${profile} `;
  const summaryLine = text.split('\n').find((line) =>
    line.startsWith(summaryPrefix));
  assert.ok(summaryLine, `${mode}: host summary missing`);
  const summaryMatch = summaryLine.match(
    new RegExp(`^KWFEX_INLINE_HOST_SUMMARY mode=(c|d) profile=${profile} module_sha256=([0-9a-f]{64}) (\\{.*\\})$`));
  assert.ok(summaryMatch, `${mode}: malformed host summary`);
  const quietPrefix = `KWFEX_INLINE_QUIET_TIMING_SUMMARY mode=${mode} profile=${profile} `;
  const quietLine = text.split('\n').find((line) => line.startsWith(quietPrefix));
  assert.ok(quietLine, `${mode}: quiet timing summary missing`);
  return {
    text,
    stats: JSON.parse(summaryMatch[3]),
    quiet: JSON.parse(quietLine.slice(quietPrefix.length)),
    timings: [...text.matchAll(/KWFEX_FT_TIMING arm=(checked|inline) op=([^ ]+) iterations=(\d+) elapsed_ns=(\d+) bytes=(\d+)/g)]
      .map((match) => ({
        arm: match[1],
        op: match[2],
        iterations: Number(match[3]),
        elapsedNs: Number(match[4]),
        bytes: Number(match[5]),
      })),
  };
}

const checked = parseLog(checkedPath, 'c', 'checked', profile);
const inline = parseLog(inlinePath, 'd', 'inline', profile);
assert.equal(Number(checked.stats.quietTimingDispatches), 128,
  'checked quiet run did not suppress diagnostics for all 128 timed dispatches');
assert.equal(Number(inline.stats.quietTimingDispatches), 128,
  'inline quiet run did not suppress diagnostics for all 128 timed dispatches');
assert.equal(checked.stats.residentInstanceMode, true);
assert.equal(inline.stats.residentInstanceMode, true);
for (const [mode, stats] of [['c', checked.stats], ['d', inline.stats]]) {
  assert.equal(Number(stats.residentInstanceCreates), 1,
    `${mode}: quiet resident instance was not created exactly once`);
  assert.equal(Number(stats.residentInstanceReuses), 150,
    `${mode}: quiet resident instance reuse count changed`);
  assert.equal(Number(stats.residentInstanceEvictions), 0,
    `${mode}: quiet resident instance was unexpectedly evicted`);
  assert.equal(Number(stats.reentrancyRejects), 0,
    `${mode}: quiet dispatch reentrancy was observed`);
  assert.equal(Number(stats.dispatchCompleted), 139,
    `${mode}: full live dispatch completion count changed`);
  assert.equal(Number(stats.privateSnapshotFullChecks), 22,
    `${mode}: diagnostic full-snapshot checks did not exclude exactly 128 quiet iterations`);
  assert.ok(Number(stats.privateSnapshotPagesChecked) > 0,
    `${mode}: private snapshot pages were not checked`);
  assert.equal(Number(stats.privateSnapshotBytesCovered),
    Number(stats.privateSnapshotPagesChecked) * 4096,
    `${mode}: snapshot-byte accounting differs from checked 4 KiB pages`);
  assert.equal(Number(stats.privateSnapshotDirtyPages),
    Number(stats.privateSnapshotPagesRestored),
    `${mode}: dirty-page and full-page restore counts differ`);
  assert.ok(Number(stats.privateSnapshotDirtyBlocks) <=
    Number(stats.privateSnapshotDirtyPages),
    `${mode}: dirty-block count exceeds dirty-page count`);
  assert.ok(Number(stats.privateSnapshotPagesRestored) <=
    Number(stats.privateSnapshotPagesChecked),
  `${mode}: restored page count exceeds checked page count`);
  assert.equal(Number(stats.privateSnapshotFullResetDispatches), 128,
    `${mode}: quiet dispatches did not all use exact full-snapshot reset`);
  const bytesPerSnapshot = Number(stats.privateSnapshotBytesCovered) /
    Number(stats.privateSnapshotPagesChecked) * 128;
  assert.equal(Number(stats.privateSnapshotFullResetBytes),
    bytesPerSnapshot * 128,
    `${mode}: quiet full-reset bytes differ from the verified snapshot size`);
  const dirtyOffsets = stats.privateSnapshotDirtyPageOffsets;
  assert.ok(dirtyOffsets && typeof dirtyOffsets === 'object' &&
    !Array.isArray(dirtyOffsets),
  `${mode}: diagnostic dirty-page offset map is missing`);
  const dirtyOffsetEntries = Object.entries(dirtyOffsets);
  assert.equal(dirtyOffsetEntries.reduce((sum, [, count]) =>
    sum + Number(count), 0), Number(stats.privateSnapshotDirtyPages),
  `${mode}: dirty-page offset map does not account for every restored page`);
  for (const [offset, count] of dirtyOffsetEntries) {
    assert.match(offset, /^(0|[1-9]\d*)$/,
      `${mode}: dirty-page offset is not an unsigned byte offset`);
    assert.equal(Number(offset) % 4096, 0,
      `${mode}: dirty-page offset is not page-aligned`);
    assert.ok(Number(count) > 0,
      `${mode}: dirty-page offset has a non-positive observation count`);
  }
}
for (const name of ['pageSliceHits', 'pageSliceMisses'])
  assert.match(String(inline.stats[name]), /^\d+$/,
    `inline quiet host summary lacks ${name}`);
assert.equal(Number(checked.stats.codeFlagDirectWriteViolations ?? 0), 0);
assert.equal(Number(inline.stats.codeFlagDirectWriteViolations), 0,
  'quiet inline run observed a code-marked direct write');
assert.ok(Number(inline.stats.codeFlagWitnesses) > 0,
  'quiet inline run did not retain the code-page witness');
assert.ok(Number(inline.stats.codeSlowWriteWitnesses) > 0,
  'quiet inline run did not retain checked SMC slow-write evidence');
assert.ok(Number(checked.stats.operationGuestAccessImports) > 0,
  'quiet checked C did not use checked GuestVA imports');
assert.ok(BigInt(inline.stats.readHits) > 0n &&
    BigInt(inline.stats.writeHits) > 0n,
  'quiet inline full run lost its direct read/write hit evidence');

const names = new Map([[1, 'vkCmdCopyBuffer'], [2, 'vkUpdateDescriptorSets']]);
for (const op of [1, 2]) {
  const key = String(op);
  const name = names.get(op);
  const c = checked.quiet[key];
  const d = inline.quiet[key];
  assert.ok(c && d, `${name} quiet timing proof missing`);
  for (const [mode, proof] of [['c', c], ['d', d]]) {
    assert.equal(Number(proof.dispatches), 64,
      `${mode}/${name}: quiet timed dispatch count changed`);
    assert.equal(Number(proof.completed), 64,
      `${mode}/${name}: a quiet timed dispatch failed`);
    assert.equal(Number(proof.outputPublishes), 1,
      `${mode}/${name}: only the final guest-observed output should be published`);
    assert.equal(Number(proof.intermediateOutputPublishesSkipped), 63,
      `${mode}/${name}: expected 63 validated but unobserved intermediate outputs`);
    assert.equal(Number(proof.lastOccurrence), 65,
      `${mode}/${name}: final timed occurrence was not observed`);
    assert.ok(Number(proof.outputBytes) > 0,
      `${mode}/${name}: no committed output bytes`);
    assert.match(proof.outputSha256 ?? '', /^[0-9a-f]{64}$/,
      `${mode}/${name}: final output digest missing`);
    for (const field of ['adapterResetNs', 'layoutAttestationNs',
      'privateMemoryResetNs', 'guestFaultResetNs', 'inlineStatsSetupNs',
      'otherSetupNs'])
      assert.match(String(proof[field]), /^\d+$/,
        `${mode}/${name}: quiet setup summary lacks ${field}`);
    for (const field of ['readHits', 'writeHits', 'pageSliceHits', 'pageSliceMisses'])
      assert.match(String(proof[field]), /^\d+$/,
        `${mode}/${name}: quiet summary lacks ${field}`);
    for (const field of ['snapshotBytesPerReset', 'snapshotBytes',
      'fullResetDispatches', 'fullResetBytes'])
      assert.match(String(proof[field]), /^\d+$/,
        `${mode}/${name}: quiet reset summary lacks ${field}`);
    assert.ok(Number(proof.snapshotBytesPerReset) > 0,
      `${mode}/${name}: snapshot size was not recorded`);
    assert.equal(BigInt(proof.snapshotBytes),
      BigInt(proof.snapshotBytesPerReset) * BigInt(proof.dispatches),
      `${mode}/${name}: cumulative snapshot bytes do not match dispatches`);
    assert.equal(proof.dirtyPagesMeasured, false,
      `${mode}/${name}: quiet path unexpectedly scanned dirty pages`);
    assert.equal(proof.dirtyBlocks, null,
      `${mode}/${name}: quiet dirty-block count must be explicitly unmeasured`);
    assert.equal(proof.dirtyPages, null,
      `${mode}/${name}: quiet dirty-page count must be explicitly unmeasured`);
    assert.equal(Number(proof.fullResetDispatches), 64,
      `${mode}/${name}: every quiet dispatch must perform a full snapshot reset`);
    assert.equal(BigInt(proof.fullResetBytes),
      BigInt(proof.snapshotBytesPerReset) * BigInt(proof.fullResetDispatches),
      `${mode}/${name}: full-reset byte count differs from exact snapshot copies`);
  }
  assert.equal(c.outputBytes, d.outputBytes,
    `${name} C/D committed output sizes differ`);
  assert.equal(c.outputSha256, d.outputSha256,
    `${name} C/D final committed output digests differ`);
  assert.equal(c.snapshotBytesPerReset, d.snapshotBytesPerReset,
    `${name} C/D private snapshot sizes differ`);
  assert.ok(Number(c.operationGuestAccessImports) > 0,
    `${name} checked C did not resolve guest accesses`);
  assert.equal(Number(d.operationGuestAccessImports), 0,
    `${name} warm D called GuestVA translation imports`);
  assert.equal(Number(d.operationTlbBindingCallbacks), 0,
    `${name} warm D called TLB binding imports`);
  assert.equal(Number(d.operationTlbBaseQueries), 0,
    `${name} warm D queried TLB bases`);
  assert.equal(Number(d.tlbPrebinds), 64,
    `${name} D host pre-bind count differs from timed dispatches`);
  assert.ok(BigInt(d.readHits) > 0n,
    `${name} D quiet operation did not exercise inline reads (read_hits=${d.readHits} write_hits=${d.writeHits})`);
  const cTimingRows = checked.timings.filter((row) => row.op === name);
  const dTimingRows = inline.timings.filter((row) => row.op === name);
  assert.equal(cTimingRows.length, 1, `${name}: checked guest timing row missing`);
  assert.equal(dTimingRows.length, 1, `${name}: inline guest timing row missing`);
  const cTiming = cTimingRows[0];
  const dTiming = dTimingRows[0];
  assert.equal(cTiming.arm, 'checked');
  assert.equal(dTiming.arm, 'inline');
  assert.equal(cTiming.iterations, 64, `${name}: checked guest timing count changed`);
  assert.equal(dTiming.iterations, 64, `${name}: inline guest timing count changed`);
  assert.equal(cTiming.bytes, dTiming.bytes,
    `${name}: checked/inline guest timed byte counts differ`);
  assert.ok(cTiming.elapsedNs > 0 && dTiming.elapsedNs > 0,
    `${name}: guest timing elapsed value must be positive`);
  const guestSpeedup = cTiming.elapsedNs / dTiming.elapsedNs;
  const wasmSpeedup = Number(BigInt(c.wasmExecNs)) / Number(BigInt(d.wasmExecNs));
  assert.ok(Number.isFinite(guestSpeedup) && Number.isFinite(wasmSpeedup),
    `${name}: quiet speedup ratio is not finite`);
  assert.equal(BigInt(c.dispatchWallNs), BigInt(c.wasmExecNs) +
    BigInt(c.instanceSetupNs) + BigInt(c.diagnosticOverheadNs) +
    BigInt(c.otherHostNs), `${name} C phase buckets do not add`);
  assert.equal(BigInt(d.dispatchWallNs), BigInt(d.wasmExecNs) +
    BigInt(d.instanceSetupNs) + BigInt(d.diagnosticOverheadNs) +
    BigInt(d.otherHostNs), `${name} D phase buckets do not add`);
  for (const [mode, proof] of [['C', c], ['D', d]]) {
    const setupSubphaseTotal = ['adapterResetNs', 'layoutAttestationNs',
      'privateMemoryResetNs', 'guestFaultResetNs', 'inlineStatsSetupNs',
      'otherSetupNs'].reduce((sum, field) => sum + BigInt(proof[field]), 0n);
    assert.equal(setupSubphaseTotal, BigInt(proof.instanceSetupNs),
      `${name} ${mode} setup subphases do not add to instanceSetupNs`);
  }
  console.log(`KWFEX_INLINE_QUIET_TIMING_PARITY profile=${profile} op=${name} iterations=64 C_dispatch_wall_ns=${c.dispatchWallNs} D_dispatch_wall_ns=${d.dispatchWallNs} C_wasm_exec_ns=${c.wasmExecNs} D_wasm_exec_ns=${d.wasmExecNs} C_setup_ns=${c.instanceSetupNs} D_setup_ns=${d.instanceSetupNs} C_diagnostic_ns=${c.diagnosticOverheadNs} D_diagnostic_ns=${d.diagnosticOverheadNs} C_other_host_ns=${c.otherHostNs} D_other_host_ns=${d.otherHostNs} D_prebind_host_ns=${d.tlbPrebindHostNs} output_bytes=${c.outputBytes} output_sha256=${c.outputSha256} D_operation_guestva_imports=${d.operationGuestAccessImports} D_operation_tlb_callbacks=${d.operationTlbBindingCallbacks} D_inline_read_hits=${d.readHits} D_inline_write_hits=${d.writeHits} D_full_run_inline_write_hits=${inline.stats.writeHits} D_writeback=checked-kernel-copy output_commit_schedule=final-only C_output_publishes=${c.outputPublishes} D_output_publishes=${d.outputPublishes} C_intermediate_output_publishes_skipped=${c.intermediateOutputPublishesSkipped} D_intermediate_output_publishes_skipped=${d.intermediateOutputPublishesSkipped} D_page_slice_hits=${d.pageSliceHits} D_page_slice_misses=${d.pageSliceMisses}`);
  console.log(`KWFEX_INLINE_SETUP_PHASE_SUMMARY profile=${profile} op=${name} iterations=64 C_adapter_reset_ns=${c.adapterResetNs} D_adapter_reset_ns=${d.adapterResetNs} C_layout_attestation_ns=${c.layoutAttestationNs} D_layout_attestation_ns=${d.layoutAttestationNs} C_private_memory_reset_ns=${c.privateMemoryResetNs} D_private_memory_reset_ns=${d.privateMemoryResetNs} C_guest_fault_reset_ns=${c.guestFaultResetNs} D_guest_fault_reset_ns=${d.guestFaultResetNs} C_inline_stats_setup_ns=${c.inlineStatsSetupNs} D_inline_stats_setup_ns=${d.inlineStatsSetupNs} C_other_setup_ns=${c.otherSetupNs} D_other_setup_ns=${d.otherSetupNs} C_setup_total_ns=${c.instanceSetupNs} D_setup_total_ns=${d.instanceSetupNs}`);
  console.log(`KWFEX_INLINE_RESET_SUMMARY profile=${profile} op=${name} iterations=64 reset_strategy=full-native-copy C_snapshot_bytes_per_reset=${c.snapshotBytesPerReset} D_snapshot_bytes_per_reset=${d.snapshotBytesPerReset} C_snapshot_bytes_reset=${c.snapshotBytes} D_snapshot_bytes_reset=${d.snapshotBytes} C_full_reset_dispatches=${c.fullResetDispatches} D_full_reset_dispatches=${d.fullResetDispatches} C_full_reset_bytes=${c.fullResetBytes} D_full_reset_bytes=${d.fullResetBytes} quiet_dirty_pages_measured=false diagnostic_C_dirty_page_offset_counts=${JSON.stringify(checked.stats.privateSnapshotDirtyPageOffsets ?? {})} diagnostic_D_dirty_page_offset_counts=${JSON.stringify(inline.stats.privateSnapshotDirtyPageOffsets ?? {})}`);
  console.log(`KWFEX_INLINE_QUIET_RESIDENT_SUMMARY profile=${profile} op=${name} iterations=64 quiet_C_elapsed_ns=${cTiming.elapsedNs} quiet_D_elapsed_ns=${dTiming.elapsedNs} quiet_C_over_D=${guestSpeedup.toFixed(2)}x quiet_C_dispatch_wall_ns=${c.dispatchWallNs} quiet_D_dispatch_wall_ns=${d.dispatchWallNs} quiet_wasmExec_C_over_D=${wasmSpeedup.toFixed(2)}x output_bytes=${c.outputBytes} output_sha256=${c.outputSha256}`);
}
console.log(`KWFEX_INLINE_QUIET_TIMING_PASS profile=${profile} checked=64/64 inline=64/64 sha256=matched full_snapshot_reset=verified full_run_inline_read_write=verified halt=0`);

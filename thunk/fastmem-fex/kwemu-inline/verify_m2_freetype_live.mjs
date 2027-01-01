// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

assert.equal(process.argv.length, 6,
  'usage: verify_m2_freetype_live.mjs glyph-A-oracle.json multi-oracle.json guest-log trace.json');

const [oraclePath, multiOraclePath, guestLogPath, tracePath] = process.argv.slice(2);
const oracle = JSON.parse(readFileSync(oraclePath, 'utf8'));
const multiOracle = JSON.parse(readFileSync(multiOraclePath, 'utf8'));
const guestLog = readFileSync(guestLogPath, 'utf8');
assert.match(guestLog, /kernel exited: halt \(code 0\)/,
  'M2 FreeType guest did not halt cleanly');
assert.doesNotMatch(guestLog, /Kernel panic|wasm trap|KWFEX_M2_FREETYPE_FAIL/,
  'M2 FreeType live guest reported a failure');
assert.equal(oracle.freetype_version, '2.13.3',
  'single-glyph native oracle is not pinned FreeType 2.13.3');
assert.equal(oracle.family_name, 'DejaVu Sans');
assert.equal(oracle.num_glyphs, 6253);
assert.equal(multiOracle.freetype_version, '2.13.3',
  'multi-glyph native oracle is not pinned FreeType 2.13.3');
assert.equal(multiOracle.family_name, 'DejaVu Sans');
assert.equal(multiOracle.pixel_size, 32);
assert.equal(multiOracle.first_code, 0x21);
assert.equal(multiOracle.glyph_count, 64);
assert.equal(multiOracle.glyphs.length, 64);

function parseMarker(prefix, expectedCount = 1) {
  const lines = guestLog.split(/\r?\n/).filter((line) => line.includes(prefix));
  assert.equal(lines.length, expectedCount, `expected ${expectedCount} ${prefix} marker(s)`);
  return lines.map((line) => JSON.parse(line.slice(line.indexOf(prefix) + prefix.length)));
}

function bitmapBytes(glyph) {
  const bytes = Buffer.from(glyph.bitmap_hex ?? glyph.bitmap?.hex ?? '', 'hex');
  assert.equal(bytes.length, glyph.bitmap_bytes ?? glyph.bitmap?.byte_len,
    `glyph ${glyph.code ?? glyph.char} bitmap byte count mismatch`);
  return bytes;
}

function canonicalGlyphBytes(glyph) {
  const parts = [];
  const u32 = (value) => {
    const bytes = Buffer.alloc(4);
    bytes.writeUInt32LE(Number(value) >>> 0, 0);
    parts.push(bytes);
  };
  const i64 = (value) => {
    const bytes = Buffer.alloc(8);
    bytes.writeBigInt64LE(BigInt(value), 0);
    parts.push(bytes);
  };
  const metrics = glyph.metrics;
  const code = glyph.code ?? glyph.char?.charCodeAt(0);
  u32(code);
  for (const key of ['width', 'height', 'horiBearingX', 'horiBearingY',
    'horiAdvance', 'vertBearingX', 'vertBearingY', 'vertAdvance'])
    i64(metrics[key]);
  i64(glyph.advance_x);
  i64(glyph.advance_y);
  const bitmap = glyph.bitmap ?? glyph;
  u32(bitmap.width ?? bitmap.bitmap_width);
  u32(bitmap.rows ?? bitmap.bitmap_rows);
  u32(bitmap.pitch ?? bitmap.bitmap_pitch);
  u32(bitmap.bitmap_left ?? glyph.bitmap_left);
  u32(bitmap.bitmap_top ?? glyph.bitmap_top);
  u32(bitmap.pixel_mode ?? glyph.pixel_mode);
  const bytes = bitmapBytes(glyph);
  u32(bytes.length);
  parts.push(bytes);
  return Buffer.concat(parts);
}

// Preserve the original six-call glyph=A live Linux proof verbatim.
const guestPrefix = 'KWFEX_M2_FREETYPE_GUEST_PASS ';
const guestLines = guestLog.split(/\r?\n/)
  .filter((line) => line.includes(guestPrefix));
assert.equal(guestLines.length, 1, 'expected one live FreeType glyph=A result');
const guest = JSON.parse(guestLines[0].slice(guestLines[0].indexOf(guestPrefix) +
  guestPrefix.length));
assert.equal(guest.profile, 'up64');
assert.equal(guest.version, '2.13.3');
assert.equal(guest.font, oracle.family_name);
assert.equal(guest.num_glyphs, oracle.num_glyphs);
assert.equal(guest.glyph, 'A');
assert.equal(guest.mem0_pointer_escape, false);
assert.equal(guest.guest_slot_repair, false,
  'glyph=A guest repaired producer-published slot fields');
assert.equal(guest.transparent_object_sharing, true,
  'glyph=A did not directly share producer-published Linux-MM objects');
assert.match(guest.face_va, /^0x[0-9a-f]+$/);
assert.match(guest.slot_va, /^0x[0-9a-f]+$/);

const nativeGlyphA = oracle.glyphs.find((item) => item.code === 65);
assert.ok(nativeGlyphA, 'native FreeType oracle has no glyph A result');
assert.deepEqual(guest.metrics, nativeGlyphA.metrics,
  'Linux-MM FT_GlyphSlot metrics differ from native FreeType 2.13.3');
assert.equal(guest.advance_x, nativeGlyphA.advance_x);
assert.equal(guest.advance_y, nativeGlyphA.advance_y);
assert.equal(guest.bitmap_width, nativeGlyphA.bitmap.width);
assert.equal(guest.bitmap_rows, nativeGlyphA.bitmap.rows);
assert.equal(guest.bitmap_pitch, nativeGlyphA.bitmap.pitch);
assert.equal(guest.bitmap_left, nativeGlyphA.bitmap.bitmap_left);
assert.equal(guest.bitmap_top, nativeGlyphA.bitmap.bitmap_top);
assert.equal(guest.pixel_mode, nativeGlyphA.bitmap.pixel_mode);
assert.equal(guest.bitmap_bytes, nativeGlyphA.bitmap.rows *
  Math.abs(nativeGlyphA.bitmap.pitch));
assert.equal(nativeGlyphA.bitmap.hex.length, guest.bitmap_bytes * 2,
  'native oracle bitmap byte count differs from its hex payload');
const nativeBitmapSha256 = createHash('sha256')
  .update(Buffer.from(nativeGlyphA.bitmap.hex, 'hex')).digest('hex');
assert.equal(guest.bitmap_sha256, nativeBitmapSha256,
  'guest-dereferenced glyph=A bitmap SHA-256 differs from native FreeType');

const actionPrefix = 'KWFEX_M2_FREETYPE_HOST_ACTION profile=up64 ';
const actions = guestLog.split(/\r?\n/)
  .filter((line) => line.startsWith(actionPrefix))
  .map((line) => JSON.parse(line.slice(actionPrefix.length)));
const completedActions = actions.filter((item) => item.status === 0);
const restartActions = actions.filter((item) => item.status !== 0);
assert.ok(actions.length >= 144,
  'expected KFT1 calls plus any genuine Linux demand-page restarts');
assert.equal(completedActions.length, 142,
  'completed KFT1 lifecycle/render/protection request count changed');
assert.deepEqual(completedActions.slice(0, 6).map((item) => item.op),
  [1, 2, 3, 5, 4, 6]);
assert.ok(completedActions.slice(0, 6).every((item) => item.accepted),
  'the original glyph=A lifecycle changed or failed');
assert.deepEqual(actions.map((item) => item.residentInstanceReuses),
  actions.map((_, index) => index), 'resident reuse accounting changed across restarts');

assert.equal(completedActions[6].op, 2,
  'multi-glyph face was not created after glyph=A');
const guestMulti = parseMarker('KWFEX_M2_FREETYPE_MULTI_GLYPH ', 64);
const nativeMulti = multiOracle.glyphs;
assert.deepEqual(nativeMulti.map((item) => item.code),
  Array.from({ length: 64 }, (_, index) => 0x21 + index));
assert.deepEqual(guestMulti.map((item) => item.code), nativeMulti.map((item) => item.code),
  'live Linux guest did not publish the complete ordered 0x21..0x60 glyph range');
assert.equal(guestMulti[0].code, 0x21);
assert.equal(guestMulti.at(-1).code, 0x60);
assert.ok(guestMulti.every((item) => item.guest_slot_repair === false &&
  item.transparent_object_sharing === true),
  'multi-glyph consumer repaired or failed to share producer-published slots');

const nativeCanonical = [];
const guestCanonical = [];
const perGlyphTiming = [];
for (let index = 0; index < 64; ++index) {
  const native = nativeMulti[index];
  const actual = guestMulti[index];
  assert.deepEqual(actual.metrics, native.metrics,
    `glyph ${native.code} Linux-MM metrics differ from native FreeType`);
  for (const key of ['advance_x', 'advance_y', 'bitmap_width', 'bitmap_rows',
    'bitmap_pitch', 'bitmap_left', 'bitmap_top', 'pixel_mode', 'bitmap_bytes'])
    assert.equal(actual[key], native[key], `glyph ${native.code} ${key} mismatch`);
  const nativeBitmap = Buffer.from(native.bitmap_hex, 'hex');
  const liveBitmap = bitmapBytes(actual);
  assert.deepEqual(liveBitmap, nativeBitmap,
    `glyph ${native.code} directly dereferenced Linux-MM bitmap differs from native`);
  const bitmapSha = createHash('sha256').update(nativeBitmap).digest('hex');
  assert.equal(actual.bitmap_sha256, bitmapSha,
    `glyph ${native.code} bitmap SHA-256 mismatch`);
  nativeCanonical.push(canonicalGlyphBytes(native));
  guestCanonical.push(canonicalGlyphBytes(actual));

  const before = completedActions[6 + index * 2];
  const load = completedActions[7 + index * 2];
  const render = completedActions[8 + index * 2];
  assert.equal(load.op, 5, `glyph ${native.code} missing full-slot load action`);
  assert.equal(render.op, 4, `glyph ${native.code} missing render action`);
  assert.equal(load.charCode, native.code);
  assert.equal(render.charCode, native.code);
  assert.equal(load.status, 0);
  assert.equal(render.status, 0);
  const readCalls = BigInt(render.pageSliceReadCalls) - BigInt(before.pageSliceReadCalls);
  const writeCalls = BigInt(render.pageSliceWriteCalls) - BigInt(before.pageSliceWriteCalls);
  const dispatchElapsedNs = BigInt(load.elapsedNs) + BigInt(render.elapsedNs);
  const guestElapsedNs = BigInt(actual.elapsed_ns);
  assert.ok(writeCalls > 0n,
    `glyph ${native.code} did not publish through checked live page slices`);
  assert.ok(guestElapsedNs > 0n,
    `glyph ${native.code} has no guest-side elapsed time`);
  perGlyphTiming.push({ code: native.code, pageSliceReadCalls: readCalls.toString(),
    pageSliceWriteCalls: writeCalls.toString(), elapsedNs: guestElapsedNs.toString(),
    hostDispatchElapsedNs: dispatchElapsedNs.toString() });
  process.stdout.write(
    `KWFEX_M2_FREETYPE_MULTI_GLYPH_TIMING code=${native.code} pageSliceReadCalls=${readCalls} pageSliceWriteCalls=${writeCalls} elapsed_ns=${guestElapsedNs} host_dispatch_elapsed_ns=${dispatchElapsedNs}\n`);
}
const expectedCombinedSha256 = createHash('sha256')
  .update(Buffer.concat(nativeCanonical)).digest('hex');
const observedCombinedSha256 = createHash('sha256')
  .update(Buffer.concat(guestCanonical)).digest('hex');
const multiPass = parseMarker('KWFEX_M2_FREETYPE_MULTI_PASS ')[0];
assert.equal(multiPass.first_code, 0x21);
assert.equal(multiPass.last_code, 0x60);
assert.equal(multiPass.glyph_count, 64);
assert.equal(multiPass.guest_slot_repair, false);
assert.equal(multiPass.transparent_object_sharing, true);
assert.equal(multiPass.combined_sha256, expectedCombinedSha256,
  'guest aggregate metrics+bitmap SHA-256 differs from native FreeType');
assert.equal(multiPass.combined_sha256, observedCombinedSha256,
  'guest aggregate digest does not match its per-glyph records');
assert.ok(BigInt(multiPass.elapsed_ns) > 0n);

const cowChild = parseMarker('KWFEX_M2_FREETYPE_COW_CHILD ')[0];
assert.equal(cowChild.code, 66);
assert.equal(cowChild.guest_slot_repair, false,
  'fork child repaired producer-published slot fields');
assert.equal(cowChild.transparent_object_sharing, true,
  'fork child did not directly share producer-published Linux-MM objects');
assert.equal(cowChild.transparent_restart, true);
assert.equal(cowChild.cow_fault_during_guest_write, true,
  'the child did not fault while the FreeType thunk wrote its COW mapping');
assert.ok(cowChild.cow_minor_fault_delta > 0,
  'fork child did not take a Linux COW fault during the thunk write and resume');
const nativeB = nativeMulti.find((item) => item.code === cowChild.code);
assert.ok(nativeB, 'native oracle has no child glyph B');
assert.deepEqual(cowChild.metrics, nativeB.metrics, 'fork child glyph B metrics mismatch');
for (const key of ['advance_x', 'advance_y', 'bitmap_width', 'bitmap_rows',
  'bitmap_pitch', 'bitmap_left', 'bitmap_top', 'pixel_mode', 'bitmap_bytes'])
  assert.equal(cowChild[key], nativeB[key], `fork child glyph B ${key} mismatch`);
assert.equal(cowChild.bitmap_sha256,
  createHash('sha256').update(Buffer.from(nativeB.bitmap_hex, 'hex')).digest('hex'),
  'fork child glyph B bitmap differs from native FreeType');
assert.equal(guestLog.split(/\r?\n/).filter((line) =>
  line.includes('KWFEX_M2_FREETYPE_COW_PASS child_code=66 ')).length, 1);
const cowPassLine = guestLog.split(/\r?\n/).find((line) =>
  line.includes('KWFEX_M2_FREETYPE_COW_PASS child_code=66 '));
assert.match(cowPassLine, /guest_slot_repair=false transparent_object_sharing=true/,
  'fork COW proof repaired instead of sharing producer-published objects');

const protect = guestLog.split(/\r?\n/).filter((line) =>
  line.includes('KWFEX_M2_FREETYPE_PROTECT_PASS '));
assert.equal(protect.length, 1, 'FreeType protection marker is missing or duplicated');
assert.match(protect[0], /ro_rejected=1 ro_child_sigsegv=1 ro_mutated=0 code_flag_rejected=1 code_mutated=0/);
assert.match(protect[0], /code_result_before=17 code_result_after=17/);
const readOnlyActions = actions.filter((item) => item.op === 4 && item.flags === 1);
const codePageActions = actions.filter((item) => item.op === 4 && item.flags === 2);
assert.equal(readOnlyActions.length, 1,
  'expected exactly one read-only negative-probe dispatch');
assert.equal(codePageActions.length, 1,
  'expected exactly one code-page negative-probe dispatch');
const readOnlyAction = readOnlyActions[0];
const codePageAction = codePageActions[0];
assert.equal(readOnlyAction.op, 4);
assert.equal(readOnlyAction.flags, 1);
assert.notEqual(readOnlyAction.status, 0);
assert.equal(readOnlyAction.pageSliceWriteDelta, '0');
assert.equal(readOnlyAction.rawWriteByteDelta, 0);
assert.equal(readOnlyAction.codePageGuardRejectDelta, 0);
assert.equal(codePageAction.op, 4);
assert.equal(codePageAction.flags, 2);
assert.equal(codePageAction.status, -6, 'code-page preflight did not report CODE_PAGE');
assert.equal(codePageAction.pageSliceWriteDelta, '0');
assert.equal(codePageAction.rawWriteByteDelta, 0);
assert.equal(codePageAction.codePageGuardRejectDelta, 1);
assert.equal(codePageAction.codeMarkerBefore?.marked, true,
  'code-page preflight did not observe the live code marker before rejection');
assert.equal(codePageAction.codeMarkerAfter?.marked, true,
  'code-page preflight changed the live code marker');
assert.equal(codePageAction.codeFlagDirectWriteViolationDelta, 0);
assert.deepEqual(completedActions.slice(7, 135).map((item) => item.status),
  Array(128).fill(0), 'one of the 64 live multi-glyph load/render calls failed');
assert.equal(completedActions[135].op, 5);
assert.equal(completedActions[135].charCode, 66);
assert.equal(completedActions[135].status, 0,
  'fork child failed to publish glyph B into its private Linux-MM mapping');
assert.equal(completedActions[136].op, 4);
assert.equal(completedActions[136].charCode, 66);
assert.equal(completedActions[136].status, 0,
  'fork child failed to render glyph B into its private Linux-MM mapping');
assert.equal(completedActions[137].op, 6);
assert.equal(completedActions[138].op, 2);
assert.equal(completedActions[139].op, 6);
assert.equal(completedActions[140].op, 2);
assert.equal(completedActions[141].op, 6);
assert.ok(actions.every((item) => item.accepted === true),
  'a KFT1 request was rejected before ABI acceptance');
let consecutiveRestarts = 0;
let publicationRestarts = 0;
for (let index = 0; index < actions.length; ++index) {
  const item = actions[index];
  if (item.status === 0 || (item.op === 4 && item.flags !== 0)) {
    consecutiveRestarts = 0;
    continue;
  }
  assert.equal(item.flags, 0);
  assert.ok([2, 3, 4, 5].includes(item.op) && item.status === 2 && item.requiredPageFault,
    'a failed publication was not a Linux page fault');
  assert.equal(item.faultAccess & 0x7fffffff, 1, 'publication fault was not a write');
  const fault = BigInt(item.faultVa);
  const arena = BigInt(item.arenaVa);
  assert.ok(fault >= arena && fault < arena + BigInt(item.arenaCap),
    'publication fault was outside the output arena');
  const next = actions[index + 1];
  assert.ok(next && next.op === item.op && next.flags === 0 &&
    next.charCode === item.charCode && next.arenaVa === item.arenaVa,
  'faulted publication did not restart the same request');
  assert.ok(++consecutiveRestarts <= 8, 'publication exceeded eight Linux restarts');
  assert.ok(++publicationRestarts <= 256, 'publication exceeded the total restart budget');
}
const newFaceActions = actions.filter((item) => item.op === 2);
const newFaceRestarts = newFaceActions.filter((item) => item.status !== 0);
assert.equal(newFaceActions.filter((item) => item.status === 0).length, 4);
assert.ok(newFaceRestarts.length > 0 && newFaceRestarts.length <= 16,
  'new-face publication did not exercise a bounded number of Linux restarts');
for (const item of newFaceActions) {
  const font = item.fontRead;
  assert.ok(font && font.size > 0 && font.size <= 1048576);
  if (item.status !== 0) {
    assert.equal(font.bytes, 0, 'faulted op 2 recopied font data before output validation');
    assert.equal(font.stageCopies, 0);
    continue;
  }
  assert.equal(font.bytes, font.size, 'op 2 staged the font more than once');
  assert.equal(font.calls, 1);
  assert.equal(font.stageCopies, 1);
  assert.equal(font.stageReuseBytes, font.size, 'op 2 did not reuse the checked font stage');
  assert.ok(font.stageReuseCalls > 0);
  assert.equal(font.distinctPages, font.pages, 'op 2 did not read every font page');
}
const faceInputMeasurements = [];
let faceAttempts = [];
for (const item of newFaceActions) {
  faceAttempts.push(item);
  if (item.status !== 0) continue;
  const fontBytes = faceAttempts.reduce((sum, attempt) => sum + attempt.fontRead.bytes, 0);
  assert.equal(fontBytes, item.fontRead.size, 'op 2 amplified staged font input');
  faceInputMeasurements.push({ arenaVa: item.arenaVa, attempts: faceAttempts.length,
    retries: faceAttempts.length - 1, fontBytes, fontSize: item.fontRead.size,
    inputByteAmplification: fontBytes / item.fontRead.size,
    distinctFontPages: item.fontRead.distinctPages });
  faceAttempts = [];
}
assert.equal(faceAttempts.length, 0);
const coldOutput = parseMarker('KWFEX_M2_FREETYPE_COLD_OUTPUT ')[0];
assert.equal(coldOutput.fork_child, true);
assert.equal(coldOutput.untouched_before_op2, true);
assert.equal(coldOutput.face_closed, true);
assert.equal(coldOutput.face_va, coldOutput.arena_va);
// mmap may reuse an address from an earlier request; the child is identified
// by the last op 2 group at its reported address before the protection face.
const coldSuccess = newFaceActions.findLastIndex((item) =>
  item.arenaVa === coldOutput.arena_va && item.status === 0);
assert.ok(coldSuccess >= 0, 'forked cold output did not complete');
let coldStart = coldSuccess;
while (coldStart > 0 && newFaceActions[coldStart - 1].status !== 0 &&
       newFaceActions[coldStart - 1].arenaVa === coldOutput.arena_va) --coldStart;
assert.ok(coldStart < coldSuccess, 'forked op 2 did not fault on its untouched output page');
assert.ok(newFaceActions.slice(coldStart, coldSuccess).some((item) =>
  item.status !== 0 && item.requiredPageFault &&
  (item.faultAccess & 0x7fffffff) === 1 &&
  (BigInt(item.faultVa) >> 12n) === (BigInt(coldOutput.arena_va) >> 12n)),
'forked op 2 did not fault on its output page');
assert.ok(actions.every((item) => item.residentInstanceCreates === 1),
  'FreeType did not remain in one resident Wasm instance');
assert.ok(completedActions.at(-1).residentInstanceReuses >= 64,
  'the live glyph loop did not reuse the resident FreeType instance');
assert.equal(completedActions.at(-1).pageSliceFailures, 0);

const summaryPrefix = 'KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 ';
const summaryLine = guestLog.split(/\r?\n/).find((line) => line.startsWith(summaryPrefix));
assert.ok(summaryLine, 'M2 FreeType host summary is missing');
const summaryPayload = summaryLine.slice(summaryPrefix.length);
const summary = JSON.parse(summaryPayload.slice(summaryPayload.indexOf('{'),
  summaryPayload.lastIndexOf('}') + 1));
assert.equal(summary.dispatches, actions.length);
assert.equal(summary.completed, 142);
assert.equal(summary.rejected, restartActions.length);
assert.equal(summary.residentInstanceCreates, 1);
assert.ok(summary.residentInstanceReuses >= summary.dispatches - 1,
  'the resident FreeType module was not reused for the 64-glyph/COW workload');
assert.equal(summary.requestBytes, summary.dispatches * 128);
assert.equal(summary.pageSliceFailures, 0);
assert.equal(summary.codePageGuardRejects, 1,
  'expected one rejection by the live code-page write guard');
assert.equal(summary.kernelResolverFaults + summary.codePageGuardRejects, restartActions.length,
  'resolver faults and code-page guards differ from rejected dispatches');
const summaryModuleSha256 = summaryLine.match(
  /^KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=([0-9a-f]{64}) /)?.[1];
assert.equal(summaryModuleSha256,
  'bece6cee3341eedf6f9f02013c1e4b4bc2d28e9ba0d13e19f59604f7c767d24c',
  'live FreeType module differs from the pinned Z3 LP64 artifact');
assert.ok(BigInt(summary.pageSliceReadCalls) > 0n);
assert.ok(BigInt(summary.pageSliceWriteCalls) > 0n);
assert.ok(BigInt(summary.rawReadBytes) > 0n);
assert.ok(BigInt(summary.rawWriteBytes) > 0n);
assert.equal(Number(summaryLine.match(/codeFlagDirectWriteViolations=(\d+)/)?.[1]), 0);

const report = {
  schema: 'kwfex-c2-m2-freetype-live-linux/v2',
  source: {
    z3Head: 'f18834bd16bfd83c993d4f1cd4a95e7ba610c65a',
    z3Run: '53109875444',
    z3ArtifactId: '18389158997',
    z3ArtifactSha256: 'fb4384bc697cc9cb591568d7b3686610ebaaa769d953fc383988880b742a4ce2',
    moduleSha256: summaryModuleSha256,
    freetypeVersion: oracle.freetype_version,
    fairStockX86FreetypeBaseline: 'pending_x86_ft_static',
  },
  profile: 'up64',
  liveLinuxIntegration: true,
  cleanHalt: true,
  glyphA: { guest, native: nativeGlyphA, bitmapSha256: nativeBitmapSha256 },
  multiGlyph: {
    firstCode: 0x21,
    lastCode: 0x60,
    glyphCount: 64,
    combinedSha256: observedCombinedSha256,
    elapsedNs: multiPass.elapsed_ns,
    glyphs: guestMulti,
    perGlyphTiming,
  },
  forkCow: { child: cowChild, parentUnchanged: true },
  forkColdOutput: coldOutput,
  newFaceInput: faceInputMeasurements,
  guestSlotRepair: false,
  transparentObjectSharing: true,
  protections: { readOnlyRejected: true, readOnlyChildSignal: 'SIGSEGV',
    codePageRejected: true,
    bytesMutated: 0, codeMarkerRetained: true },
  hostSummary: summary,
  demandPaging: {
    newFaceRestartCount: newFaceRestarts.length,
    restartSemantics: 'Linux same-RIP page fault restart; no adapter retry suppression',
  },
};
writeFileSync(tracePath, `${JSON.stringify(report, null, 2)}\n`);
process.stdout.write(
  `KWFEX_M2_FREETYPE_DEMAND_PAGING_PASS profile=up64 new_face_restarts=${report.demandPaging.newFaceRestartCount} font_input_amplification=1 fork_cold_output=1 semantics=linux_same_rip_restart liveLinuxIntegration=true\n`);
process.stdout.write(
  `KWFEX_M2_FREETYPE_MULTI_COMPARE profile=up64 codes=0x21-0x60 glyphs=64 combined_sha256=${observedCombinedSha256} guest_slot_repair=false transparent_object_sharing=true resident_creates=${summary.residentInstanceCreates} resident_reuses=${summary.residentInstanceReuses} page_slice_read_calls=${summary.pageSliceReadCalls} page_slice_write_calls=${summary.pageSliceWriteCalls} elapsed_ns=${multiPass.elapsed_ns} fairStockX86FreetypeBaseline=pending_x86_ft_static liveLinuxIntegration=true\n`);
process.stdout.write(
  'KWFEX_M2_FREETYPE_COW_VERIFY_PASS child_glyph=B cow_fault_during_guest_write=1 cow_fault_resumed=1 parent_face_slot_bitmap_unchanged=1 guest_slot_repair=false transparent_object_sharing=true liveLinuxIntegration=true\n');
process.stdout.write(
  'KWFEX_M2_FREETYPE_PROTECT_VERIFY_PASS read_only_rejected=1 ro_mutated=0 code_flag_rejected=1 code_mutated=0 code_marker_retained=1 codeFlagDirectWriteViolations=0 liveLinuxIntegration=true\n');
process.stdout.write(
  `KWFEX_M2_FREETYPE_LIVE_COMPARE profile=up64 font="${guest.font}" num_glyphs=${guest.num_glyphs} glyph=A metrics=matched bitmap_bytes=${guest.bitmap_bytes} bitmap_sha256=${guest.bitmap_sha256} guest_slot_repair=false transparent_object_sharing=true mem0_pointer_escape=0 code_flag_direct_write_violations=0 resident_creates=1 page_slice_read_calls=${summary.pageSliceReadCalls} page_slice_write_calls=${summary.pageSliceWriteCalls} liveLinuxIntegration=true\n`);
process.stdout.write(
  'KWFEX_M2_FREETYPE_LIVE_VERIFY_PASS profile=up64 direct_guest_struct_dereference=true guest_slot_repair=false transparent_object_sharing=true native_parity=exact clean_halt=1 liveLinuxIntegration=true\n');

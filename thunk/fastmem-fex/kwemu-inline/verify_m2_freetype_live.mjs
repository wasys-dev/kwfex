// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

assert.equal(process.argv.length, 6,
  'usage: verify_m2_freetype_live.mjs glyph-A-oracle.json multi-oracle.json guest-log trace.json');

const [oraclePath, multiOraclePath, guestLogPath, tracePath] = process.argv.slice(2);
const expectedLoadMode = process.env.M2_EXPECT_LOAD_MODE ?? 'publish_render';
assert.ok(['publish_render', 'single_publish'].includes(expectedLoadMode),
  'M2_EXPECT_LOAD_MODE must be publish_render or single_publish');
const singlePublish = expectedLoadMode === 'single_publish';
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
// Consume only real successful actions in order. A single-publish thunk has
// no op 4; the original lifecycle, fork COW and protection probes retain it.
let actionCursor = 0;
function takeAction(op, label, code) {
  const item = completedActions[actionCursor++];
  assert.ok(item, `${label}: missing completed action`);
  assert.equal(item.op, op, `${label}: unexpected operation`);
  assert.equal(item.status, 0, `${label}: operation failed`);
  assert.equal(item.accepted, true, `${label}: operation was not accepted`);
  assert.equal(item.flags, 0, `${label}: unexpected flags`);
  if (code !== undefined) assert.equal(item.charCode, code, `${label}: wrong glyph`);
  return item;
}
function takeThunkLoad(label, code) {
  const load = takeAction(5, `${label} publish`, code);
  const render = singlePublish ? null : takeAction(4, `${label} render`, code);
  return { load, render, last: render ?? load };
}
takeAction(1, 'initial library');
takeAction(2, 'initial face');
takeAction(3, 'initial glyph load', 65);
takeAction(5, 'initial full view', 65);
takeAction(4, 'initial render', 65);
takeAction(6, 'initial close');
const primaryOpen = takeAction(2, 'primary face');
const secondaryOpen = takeAction(2, 'secondary face');
const primaryProbe = [takeAction(5, 'primary probe publish', 65),
  takeAction(4, 'primary probe render', 65)];
const secondaryProbe = [takeAction(5, 'secondary probe publish', 66),
  takeAction(4, 'secondary probe render', 66)];
const glyphActions = Array.from({ length: 64 }, (_, index) =>
  takeThunkLoad(`glyph ${0x21 + index}`, 0x21 + index));
const cowLoad = takeAction(5, 'fork COW publish', 66);
const cowRender = takeAction(4, 'fork COW render', 66);
const primaryClose = takeAction(6, 'primary close');
const secondaryAfterClose = takeThunkLoad('secondary after primary close', 67);
takeAction(2, 'cold face');
takeAction(6, 'cold close');
const secondaryClose = takeAction(6, 'secondary close');
assert.equal(actionCursor, completedActions.length, 'unexpected completed KFT1 actions');
assert.equal(completedActions.filter((item) => item.op === 4).length,
  singlePublish ? 4 : 69, 'completed op 4 count differs by the required 65 thunk renders');
assert.equal(completedActions.length, 18 + 65 * (singlePublish ? 1 : 2),
  'completed KFT1 lifecycle/render/protection request count changed');
assert.equal((singlePublish ? 1 : 2) * 65,
  glyphActions.reduce((n, item) => n + (item.render ? 2 : 1), 0) +
    (secondaryAfterClose.render ? 2 : 1), 'thunk action count changed');
assert.equal(cowLoad.arenaVa, cowRender.arenaVa, 'fork COW changed its arena');
assert.deepEqual(actions.map((item) => item.residentInstanceReuses),
  actions.map((_, index) => index), 'resident reuse accounting changed across restarts');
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
const cachedView = Object.fromEntries(['face_va', 'slot_va', 'family_va', 'style_va']
  .map((key) => [key, guestMulti[0][key]]));
const bitmapStorage = new Map();
let bitmapReuses = 0;
let bitmapSizeChanges = 0;
let bitmapPublishedBytes = 0;
for (let index = 0; index < 64; ++index) {
  const native = nativeMulti[index];
  const actual = guestMulti[index];
  assert.equal(actual.cached_face_slot_read, true,
    `glyph ${native.code} did not read the cached full view`);
  for (const key of Object.keys(cachedView))
    assert.equal(actual[key], cachedView[key],
      `glyph ${native.code} changed the cached ${key}`);
  assert.match(actual.bitmap_va, /^0x[0-9a-f]+$/);
  assert.ok(BigInt(actual.bitmap_va) > 0n && actual.bitmap_bytes > 0,
    `glyph ${native.code} has no published bitmap storage`);
  assert.equal(actual.bitmap_bytes, actual.bitmap_rows * Math.abs(actual.bitmap_pitch),
    `glyph ${native.code} bitmap length differs from its pitch and rows`);
  const previous = bitmapStorage.get(actual.bitmap_va);
  assert.equal(actual.bitmap_reused, Boolean(previous),
    `glyph ${native.code} bitmap reuse accounting changed`);
  if (previous) {
    ++bitmapReuses;
    if (previous.lastBytes !== actual.bitmap_bytes) ++bitmapSizeChanges;
    previous.maxBytes = Math.max(previous.maxBytes, actual.bitmap_bytes);
    previous.lastBytes = actual.bitmap_bytes;
    ++previous.uses;
  } else {
    bitmapStorage.set(actual.bitmap_va, { va: actual.bitmap_va, maxBytes: actual.bitmap_bytes,
      lastBytes: actual.bitmap_bytes, uses: 1 });
  }
  assert.equal(actual.bitmap_capacity_observed, bitmapStorage.get(actual.bitmap_va).maxBytes,
    `glyph ${native.code} bitmap capacity lower bound changed`);
  bitmapPublishedBytes += actual.bitmap_bytes;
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

  const before = index === 0 ? secondaryProbe[1] : glyphActions[index - 1].last;
  const { load, render, last } = glyphActions[index];
  assert.equal(load.op, 5, `glyph ${native.code} missing full-slot load action`);
  assert.equal(load.charCode, native.code);
  assert.equal(load.status, 0);
  if (render) {
    assert.equal(render.op, 4, `glyph ${native.code} missing render action`);
    assert.equal(render.charCode, native.code);
    assert.equal(render.status, 0);
  }
  assert.equal(load.arenaVa, primaryOpen.arenaVa, 'glyph load changed its arena');
  if (render) assert.equal(render.arenaVa, load.arenaVa, 'render changed its arena');
  const readCalls = BigInt(last.pageSliceReadCalls) - BigInt(before.pageSliceReadCalls);
  const writeCalls = BigInt(last.pageSliceWriteCalls) - BigInt(before.pageSliceWriteCalls);
  const dispatchElapsedNs = BigInt(load.elapsedNs) + (render ? BigInt(render.elapsedNs) : 0n);
  const guestElapsedNs = BigInt(actual.elapsed_ns);
  assert.ok(readCalls >= 0n && dispatchElapsedNs > 0n,
    `glyph ${native.code} has invalid host timing or read counters`);
  assert.ok(writeCalls > 0n,
    `glyph ${native.code} did not publish through checked live page slices`);
  assert.ok(guestElapsedNs > 0n,
    `glyph ${native.code} has no guest-side elapsed time`);
  perGlyphTiming.push({ code: native.code, pageSliceReadCalls: readCalls.toString(),
    pageSliceWriteCalls: writeCalls.toString(), elapsedNs: guestElapsedNs.toString(),
    guestElapsedNs: guestElapsedNs.toString(), bitmapSha256: bitmapSha,
    hostDispatchElapsedNs: dispatchElapsedNs.toString(),
    completedActionOps: render ? [load.op, render.op] : [load.op] });
  process.stdout.write(
    `KWFEX_M2_FREETYPE_MULTI_GLYPH_TIMING code=${native.code} pageSliceReadCalls=${readCalls} pageSliceWriteCalls=${writeCalls} elapsed_ns=${guestElapsedNs} host_dispatch_elapsed_ns=${dispatchElapsedNs} mode=${expectedLoadMode} completed_ops=${render ? '5,4' : '5'}\n`);
}
const expectedCombinedSha256 = createHash('sha256')
  .update(Buffer.concat(nativeCanonical)).digest('hex');
const observedCombinedSha256 = createHash('sha256')
  .update(Buffer.concat(guestCanonical)).digest('hex');
const multiPass = parseMarker('KWFEX_M2_FREETYPE_MULTI_PASS ')[0];
assert.equal(multiPass.first_code, 0x21);
assert.equal(multiPass.last_code, 0x60);
assert.equal(multiPass.glyph_count, 64);
assert.equal(multiPass.cached_face_slot_reads, 64);
const bitmapObservedCapacity = [...bitmapStorage.values()]
  .reduce((sum, entry) => sum + entry.maxBytes, 0);
const bitmapPeakCapacity = Math.max(...[...bitmapStorage.values()].map((entry) => entry.maxBytes));
assert.ok(bitmapReuses >= 64 / 2 && bitmapSizeChanges > 0,
  'bitmap storage did not show substantial reuse across changing glyph lengths');
assert.equal(bitmapStorage.size + bitmapReuses, 64);
assert.equal(multiPass.bitmap_distinct_addresses, bitmapStorage.size);
assert.equal(multiPass.bitmap_reuses, bitmapReuses);
assert.equal(multiPass.bitmap_size_changes_on_reuse, bitmapSizeChanges);
assert.equal(multiPass.bitmap_published_bytes, bitmapPublishedBytes);
assert.equal(multiPass.bitmap_observed_capacity_bytes, bitmapObservedCapacity);
assert.equal(multiPass.bitmap_peak_observed_capacity, bitmapPeakCapacity);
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
assert.match(cowPassLine, /parent_size_unchanged=1/,
  'fork COW proof did not preserve the parent size');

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
assert.equal(readOnlyAction.status, 2);
assert.equal(readOnlyAction.requiredPageFault, true);
assert.equal(readOnlyAction.faultAccess & 0x7fffffff, 1);
assert.ok(containsSpan({ va: readOnlyAction.arenaVa, bytes: readOnlyAction.arenaCap },
  readOnlyAction.faultSpan));
assert.equal(readOnlyAction.pageSliceWriteDelta, '0');
assert.equal(readOnlyAction.rawWriteByteDelta, 0);
assert.equal(readOnlyAction.codePageGuardRejectDelta, 0);
assert.equal(codePageAction.op, 4);
assert.equal(codePageAction.flags, 2);
assert.equal(codePageAction.status, -6, 'code-page preflight did not report CODE_PAGE');
assert.equal(codePageAction.faultSpan, null);
assert.equal(codePageAction.pageSliceWriteDelta, '0');
assert.equal(codePageAction.rawWriteByteDelta, 0);
assert.equal(codePageAction.codePageGuardRejectDelta, 1);
assert.equal(codePageAction.codeMarkerBefore?.marked, true,
  'code-page preflight did not observe the live code marker before rejection');
assert.equal(codePageAction.codeMarkerAfter?.marked, true,
  'code-page preflight changed the live code marker');
assert.equal(codePageAction.codeFlagDirectWriteViolationDelta, 0);
assert.ok(glyphActions.every(({ load, render }) => load.status === 0 &&
  (singlePublish ? render === null : render?.status === 0)),
  'one of the 64 live multi-glyph loads failed or used the wrong mode');
assert.equal(cowLoad.status, 0, 'fork child failed to publish glyph B');
assert.equal(cowRender.status, 0, 'fork child failed to render glyph B');
assert.ok(actions.every((item) => item.accepted === true),
  'a KFT1 request was rejected before ABI acceptance');
function containsSpan(outer, inner) {
  if (!outer || !inner || !Number.isSafeInteger(outer.bytes) || outer.bytes <= 0 ||
      !Number.isSafeInteger(inner.bytes) || inner.bytes <= 0) return false;
  const start = BigInt(outer.va);
  const at = BigInt(inner.va);
  return at >= start && at + BigInt(inner.bytes) <= start + BigInt(outer.bytes);
}

let pendingRestart = null;
let writeRestarts = 0;
let readRestarts = 0;
for (let index = 0; index < actions.length; ++index) {
  const item = actions[index];
  if (item.status === 0 || (item.op === 4 && item.flags !== 0)) {
    pendingRestart = null;
    continue;
  }
  assert.equal(item.flags, 0);
  assert.ok([2, 3, 4, 5, 6].includes(item.op) && item.requiredPageFault,
    'a failed publication was not a Linux page fault');
  assert.ok(item.faultSpan, 'Linux fault has no checked span');
  const fault = BigInt(item.faultVa);
  const span = item.faultSpan;
  assert.ok(containsSpan(span, { va: item.faultVa, bytes: 1 }),
    'Linux fault is outside the checked span');
  const next = actions[index + 1];
  assert.ok(next && next.op === item.op && next.flags === 0 &&
    next.charCode === item.charCode && next.arenaVa === item.arenaVa &&
    next.doneFaceVa === item.doneFaceVa,
  'faulted publication did not restart the same request');
  if (!pendingRestart) pendingRestart = {
    fontPages: new Set(), inputPages: new Set(), writePages: new Set(), lastFontPage: -1n,
  };
  const page = fault >> 12n;
  if (item.status === 1 && (item.faultAccess & 0x7fffffff) === 0) {
    assert.equal(item.op, 2, 'unexpected input fault outside new-face');
    assert.equal(span.kind, 'read');
    const inputs = item.inputSpans;
    assert.ok(inputs && Object.values(inputs).some((input) => containsSpan(input, span)),
      'new-face read fault was outside its declared inputs');
    if (containsSpan(inputs.font, span)) {
      assert.equal(span.va, inputs.font.va);
      assert.equal(span.bytes, inputs.font.bytes, 'font preflight did not check the full span');
      assert.ok(page > pendingRestart.lastFontPage,
        'new-face font faults did not advance to a new page');
      pendingRestart.lastFontPage = page;
      pendingRestart.fontPages.add(page);
      assert.ok(pendingRestart.fontPages.size <= item.fontRead.pages,
        'new-face exceeded its font page fault budget');
    } else {
      assert.ok(!pendingRestart.inputPages.has(page), 'new-face repeated an input page fault');
      pendingRestart.inputPages.add(page);
      // Four small input records can each cross at most one page boundary.
      assert.ok(pendingRestart.inputPages.size <= 8, 'new-face exceeded its metadata fault budget');
    }
    ++readRestarts;
  } else {
    assert.equal(item.status, 2, 'publication fault was neither an input nor a write fault');
    assert.equal(item.faultAccess & 0x7fffffff, 1, 'publication fault was not a write');
    assert.ok(['write-preflight', 'write-copy'].includes(span.kind));
    const arena = { va: item.arenaVa, bytes: item.arenaCap };
    const slotsByOp = { 2: [0, 1], 3: [2], 4: [3], 5: [1, 2] };
    const outputs = item.op === 6
      ? [{ va: item.doneFaceVa, bytes: 24 }]
      : [arena, ...slotsByOp[item.op].map((slot) => item.outputSlots[slot])];
    assert.ok(outputs.some((output) => containsSpan(output, span)),
      'publication write fault was outside its actual outputs');
    assert.ok(!pendingRestart.writePages.has(page), 'publication repeated an output page fault');
    pendingRestart.writePages.add(page);
    assert.ok(pendingRestart.writePages.size <= 8, 'publication exceeded eight output page faults');
    assert.ok(++writeRestarts <= 256, 'publication exceeded the total output restart budget');
  }
}
assert.equal(pendingRestart, null, 'a publication never completed after a Linux fault');
assert.equal(readRestarts + writeRestarts + readOnlyActions.length + codePageActions.length,
  restartActions.length, 'Linux faults and protection probes do not account for all restarts');
const newFaceActions = actions.filter((item) => item.op === 2);
const newFaceRestarts = newFaceActions.filter((item) => item.status !== 0);
assert.equal(newFaceActions.filter((item) => item.status === 0).length, 4);
assert.ok(newFaceRestarts.length > 0,
  'new-face publication did not exercise Linux demand paging');
for (const item of newFaceActions) {
  const font = item.fontRead;
  assert.ok(font && font.size > 0 && font.size <= 1048576);
  assert.equal(font.pages, Number(((BigInt(font.base) & 4095n) +
    BigInt(font.size) + 4095n) >> 12n), 'font page count differs from its range');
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
  assert.ok(faceAttempts.every((attempt) => attempt.fontRead.base === item.fontRead.base &&
    attempt.fontRead.size === item.fontRead.size && attempt.arenaVa === item.arenaVa),
  'new-face retry changed its input or output');
  assert.ok(faceAttempts.length - 1 <= item.fontRead.pages + 8 + 8,
    'new-face exceeded its distinct font, metadata and output page budget');
  const fontBytes = faceAttempts.reduce((sum, attempt) => sum + attempt.fontRead.bytes, 0);
  assert.equal(fontBytes, item.fontRead.size, 'op 2 amplified staged font input');
  const fontReadFaults = faceAttempts.filter((attempt) => attempt.status === 1 &&
    attempt.faultSpan?.va === item.fontRead.base).length;
  const metadataReadFaults = faceAttempts.filter((attempt) => attempt.status === 1).length -
    fontReadFaults;
  const outputWriteFaults = faceAttempts.filter((attempt) => attempt.status === 2).length;
  assert.equal(fontReadFaults + metadataReadFaults + outputWriteFaults, faceAttempts.length - 1,
    'new-face restart count does not match checked input and output faults');
  faceInputMeasurements.push({ arenaVa: item.arenaVa, attempts: faceAttempts.length,
    retries: faceAttempts.length - 1, fontBytes, fontSize: item.fontRead.size,
    inputByteAmplification: fontBytes / item.fontRead.size,
    distinctFontPages: item.fontRead.distinctPages, fontReadFaults, metadataReadFaults,
    outputWriteFaults });
  faceAttempts = [];
}
assert.equal(faceAttempts.length, 0);

const dualPass = parseMarker('KWFEX_M2_FREETYPE_DUAL_PASS ')[0];
const dualGlyphs = parseMarker('KWFEX_M2_FREETYPE_DUAL_GLYPH ', 3);
assert.equal(dualPass.arena_bytes, 4194304);
assert.equal(dualPass.source_zeroed, true);
assert.equal(dualPass.primary_unchanged, true);
assert.equal(dualPass.primary_closed, true);
assert.equal(dualPass.secondary_after_primary_close, true);
assert.equal(dualPass.secondary_view_stable, true);
assert.equal(dualPass.secondary_closed, true);
assert.equal(dualPass.guest_slot_repair, false);
assert.ok(BigInt(dualPass.primary_handle) !== 0n &&
  BigInt(dualPass.secondary_handle) !== 0n &&
  dualPass.primary_handle !== dualPass.secondary_handle,
  'simultaneously live faces did not receive distinct handles');
const primaryArena = { va: dualPass.primary_arena, bytes: dualPass.arena_bytes };
const secondaryArena = { va: dualPass.secondary_arena, bytes: dualPass.arena_bytes };
for (const entry of bitmapStorage.values())
  assert.ok(containsSpan(primaryArena, { va: entry.va, bytes: entry.maxBytes }),
    'observed bitmap capacity escaped the primary arena');
assert.ok(BigInt(primaryArena.va) + BigInt(primaryArena.bytes) <= BigInt(secondaryArena.va) ||
  BigInt(secondaryArena.va) + BigInt(secondaryArena.bytes) <= BigInt(primaryArena.va),
  'simultaneously live faces shared an output arena');
assert.equal(primaryOpen.arenaVa, primaryArena.va);
assert.equal(secondaryOpen.arenaVa, secondaryArena.va);
for (const open of [primaryOpen, secondaryOpen]) {
  assert.equal(open.fontRead.base, dualPass.source_va);
  assert.equal(open.fontRead.size, dualPass.source_bytes);
}
assert.deepEqual(dualGlyphs.map(({ phase, code }) => [phase, code]),
  [['primary', 65], ['secondary', 66], ['secondary_after_primary_close', 67]]);
for (const [index, glyph] of dualGlyphs.entries()) {
  const arena = index === 0 ? primaryArena : secondaryArena;
  assert.ok(containsSpan(arena, { va: glyph.face_va, bytes: 24 }) &&
    containsSpan(arena, { va: glyph.slot_va, bytes: 1 }) &&
    containsSpan(arena, { va: glyph.family_va, bytes: 1 }) &&
    containsSpan(arena, { va: glyph.style_va, bytes: 1 }) &&
    containsSpan(arena, { va: glyph.bitmap_va, bytes: glyph.bitmap_bytes }),
  'dual-face glyph points outside its own arena');
  const native = nativeMulti.find((item) => item.code === glyph.code);
  assert.ok(native, 'native oracle is missing a dual-face glyph');
  assert.equal(glyph.bitmap_sha256,
    createHash('sha256').update(Buffer.from(native.bitmap_hex, 'hex')).digest('hex'),
  'dual-face bitmap differs from native');
  assert.equal(glyph.canonical_sha256,
    createHash('sha256').update(canonicalGlyphBytes(native)).digest('hex'),
  'dual-face metrics or bitmap differ from native');
}
// The 24-byte open records and full glyph views are separate objects.
assert.equal(dualPass.primary_record, primaryArena.va);
assert.equal(dualPass.secondary_record, secondaryArena.va);
for (const key of Object.keys(cachedView))
  assert.equal(cachedView[key], dualGlyphs[0][key],
    `the 64-glyph loop did not retain the first full ${key}`);
for (const key of ['face_va', 'slot_va', 'family_va', 'style_va'])
  assert.equal(dualGlyphs[1][key], dualGlyphs[2][key],
    `closing the primary face changed the secondary ${key}`);
const cowArena = { va: cowChild.arena_va, bytes: cowChild.arena_cap };
assert.deepEqual(cowArena, primaryArena, 'fork child changed the arena descriptor');
for (const key of ['face_va', 'slot_va', 'family_va', 'style_va']) {
  assert.equal(cowChild[key], cachedView[key], `fork child changed cached ${key}`);
  assert.ok(containsSpan(cowArena, { va: cowChild[key], bytes: 1 }),
    `fork child ${key} is outside its requested arena`);
}
for (const item of [...primaryProbe, cowLoad, cowRender])
  assert.equal(item.arenaVa, primaryArena.va);
for (const item of [...secondaryProbe, secondaryAfterClose.load,
  ...(secondaryAfterClose.render ? [secondaryAfterClose.render] : [])])
  assert.equal(item.arenaVa, secondaryArena.va);
assert.equal(primaryClose.doneFaceVa, dualPass.primary_record);
assert.equal(secondaryClose.doneFaceVa, dualPass.secondary_record);

// These fields are a separate witness; the original glyph hash remains unchanged.
const objectFields = parseMarker('KWFEX_M2_FREETYPE_OBJECT_FIELDS ', 69);
assert.deepEqual(objectFields.map(({ phase, code }) => [phase, code]),
  [['initial', 65], ['primary', 65], ['secondary', 66],
    ...nativeMulti.map(({ code }) => ['multi', code]),
    ['cow', 66], ['secondary_after_primary_close', 67]]);
const objectViews = new Map([
  ['initial', guest], ['primary', dualGlyphs[0]], ['secondary', dualGlyphs[1]],
  ['cow', cowChild], ['secondary_after_primary_close', dualGlyphs[2]],
]);
for (const fields of objectFields) {
  const native = nativeMulti.find((item) => item.code === fields.code);
  const view = fields.phase === 'multi'
    ? guestMulti.find((item) => item.code === fields.code) : objectViews.get(fields.phase);
  assert.ok(native && view, 'object field witness has no matching glyph');
  assert.equal(fields.face_va, view.face_va, 'object witness read a different face');
  assert.equal(fields.slot_va, view.slot_va, 'object witness read a different slot');
  assert.equal(fields.slot_face_va, fields.face_va, 'slot points at another face');
  assert.equal(fields.size_face_va, fields.face_va, 'size points at another face');
  assert.equal(fields.size_private_clear, true, 'size exposed private or generic pointers');
  assert.equal(fields.size_bytes, 88, 'unexpected LP64 FT_SizeRec size');
  const arena = ['secondary', 'secondary_after_primary_close'].includes(fields.phase)
    ? secondaryArena : primaryArena;
  assert.ok(containsSpan(arena, { va: fields.size_va, bytes: fields.size_bytes }),
    'size escaped its face arena');
  assert.deepEqual(fields.face_fields, multiOracle.face_fields,
    fields.phase + " glyph " + fields.code + " face fields differ from native");
  assert.deepEqual(fields.slot_fields, native.slot_fields,
    fields.phase + " glyph " + fields.code + " slot fields differ from native");
  assert.deepEqual(fields.size_fields, native.size_fields,
    fields.phase + " glyph " + fields.code + " size metrics differ from native");
  assert.deepEqual(native.size_fields, multiOracle.size_fields,
    'native size metrics changed across glyphs');
  assert.equal(fields.slot_fields.face_matches, true);
  assert.ok(fields.slot_fields.glyph_index > 0);
}
assert.notEqual(dualGlyphs[0].face_va, dualGlyphs[1].face_va,
  'independent faces share a full view');
assert.notEqual(objectFields[1].slot_face_va, dualGlyphs[1].face_va,
  'primary slot links to the secondary face');
assert.notEqual(objectFields[2].slot_face_va, dualGlyphs[0].face_va,
  'secondary slot links to the primary face');
const primarySize = objectFields[1].size_va;
const secondarySize = objectFields[2].size_va;
assert.notEqual(primarySize, secondarySize, 'independent faces share a size');
for (const fields of objectFields.filter((item) => ['multi', 'cow'].includes(item.phase)))
  assert.equal(fields.size_va, primarySize, 'primary size changed across glyphs or fork');
assert.equal(objectFields.at(-1).size_va, secondarySize,
  'closing the primary face changed the secondary size');

const coldOutput = parseMarker('KWFEX_M2_FREETYPE_COLD_OUTPUT ')[0];
assert.equal(coldOutput.fork_child, true);
assert.equal(coldOutput.untouched_before_op2, true);
assert.equal(coldOutput.face_closed, true);
assert.equal(coldOutput.face_va, coldOutput.arena_va);
// mmap may reuse an address from an earlier request; the child is identified
// by the last op 2 group at its reported address.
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
assert.equal(summary.completed, completedActions.length,
  'host completed count differs from the verified action sequence');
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
  'f9a91f2f116a30d234720acf79f0e7f4f56938d11b3d34b55001712aaac4780f',
  'live FreeType module differs from the pinned Z3 LP64 artifact');
assert.ok(BigInt(summary.pageSliceReadCalls) > 0n);
assert.ok(BigInt(summary.pageSliceWriteCalls) > 0n);
assert.ok(BigInt(summary.rawReadBytes) > 0n);
assert.ok(BigInt(summary.rawWriteBytes) > 0n);
assert.equal(Number(summaryLine.match(/codeFlagDirectWriteViolations=(\d+)/)?.[1]), 0);

const [thunk] = parseMarker('KWFEX_M2_FREETYPE_THUNK_PASS ');
for (const [key, expected] of Object.entries({
  mode: expectedLoadMode,
  primary_calls: 64, primary_op5: glyphActions.length,
  primary_op4: glyphActions.filter((item) => item.render !== null).length,
  secondary_calls: 1, secondary_op5: 1,
  secondary_op4: secondaryAfterClose.render ? 1 : 0,
  pixel_mode: 'gray', pixel_size: 32, load_flags: 12,
  unknown_face_rejected: true, unsupported_flags_rejected: true, x86_fallback: false,
  per_glyph_timing_boundary:
    'external_consumer_FT_Load_Char+validation+object_logging+digest+canonical',
  total_timing_boundary: '64_glyph_loop_including_logging',
})) assert.equal(thunk[key], expected, 'FT_Load_Char: ' + key);
const guestTotalElapsedNs = BigInt(multiPass.elapsed_ns);
const guestGlyphElapsedSumNs = perGlyphTiming.reduce((sum, glyph) =>
  sum + BigInt(glyph.elapsedNs), 0n);
assert.ok(guestTotalElapsedNs >= guestGlyphElapsedSumNs,
  'guest total time is shorter than the measured glyph intervals');
const thunkTiming = {
  guestTotalElapsedNs: guestTotalElapsedNs.toString(),
  guestGlyphElapsedSumNs: guestGlyphElapsedSumNs.toString(),
  guestPerGlyph: perGlyphTiming,
  scopes: {
    guestTotal: '64-glyph loop including per-glyph logging; excludes setup and fork',
    guestPerGlyph: 'external consumer FT_Load_Char, validation, object logging, digest and canonical append; excludes glyph record logging',
    hostDispatch: 'sum of successful op dispatch elapsedNs only; excludes failed or restarted attempts',
    pageSliceCounters: 'difference between completed action snapshots; includes intervening retries',
  },
};
const report = {
  thunk: { ...thunk, expectedMode: expectedLoadMode,
    completedActions: completedActions.length, combinedSha256: observedCombinedSha256,
    nativeCombinedSha256: expectedCombinedSha256, timing: thunkTiming },
  schema: 'kwfex-c2-m2-freetype-live-linux/v2',
  source: {
    z3Head: '18b89e1a3108984e0d5738a10c1b97995d1dd95e',
    z3Run: '53155275380',
    z3ArtifactId: '18407652702',
    z3ArtifactSha256: '7304a7b20b944d8ddcdb0473dbea3a98161a3037f3c57c126b790c862cc1176b',
    moduleSha256: summaryModuleSha256,
    freetypeVersion: oracle.freetype_version,
    fairStockX86FreetypeBaseline: 'separate_bench_ft_report',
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
    timingScopes: thunkTiming.scopes,
    glyphs: guestMulti,
    bitmapStorage: {
      distinctAddresses: bitmapStorage.size, reuses: bitmapReuses,
      sizeChangesOnReuse: bitmapSizeChanges, publishedBytes: bitmapPublishedBytes,
      observedCapacityBytes: bitmapObservedCapacity, peakObservedCapacity: bitmapPeakCapacity,
      capacityMeaning: 'largest published length observed at each address; lower bound',
      addresses: [...bitmapStorage.values()],
    },
    perGlyphTiming,
  },
  forkCow: { child: cowChild, parentUnchanged: true },
  simultaneousFaces: { ...dualPass, glyphs: dualGlyphs },
  objectFields: { nativeFace: multiOracle.face_fields, nativeSize: multiOracle.size_fields,
    observations: objectFields,
    nativeSlots: nativeMulti.map(({ code, slot_fields }) => ({ code, ...slot_fields })) },
  forkColdOutput: coldOutput,
  newFaceInput: faceInputMeasurements,
  inputReadRestarts: readRestarts,
  outputWriteRestarts: writeRestarts,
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
  `KWFEX_M2_FREETYPE_THUNK_VERIFY_PASS mode=${expectedLoadMode} primary_op5=${thunk.primary_op5} primary_op4=${thunk.primary_op4} secondary_op5=${thunk.secondary_op5} secondary_op4=${thunk.secondary_op4} guest_total_ns=${guestTotalElapsedNs} guest_glyph_sum_ns=${guestGlyphElapsedSumNs} combined_sha256=${observedCombinedSha256} liveLinuxIntegration=true\n`);
process.stdout.write(
  `KWFEX_M2_FREETYPE_DEMAND_PAGING_PASS profile=up64 new_face_restarts=${report.demandPaging.newFaceRestartCount} font_input_amplification=1 fork_cold_output=1 semantics=linux_same_rip_restart liveLinuxIntegration=true\n`);
process.stdout.write(
  `KWFEX_M2_FREETYPE_MULTI_COMPARE profile=up64 codes=0x21-0x60 glyphs=64 combined_sha256=${observedCombinedSha256} guest_slot_repair=false transparent_object_sharing=true resident_creates=${summary.residentInstanceCreates} resident_reuses=${summary.residentInstanceReuses} page_slice_read_calls=${summary.pageSliceReadCalls} page_slice_write_calls=${summary.pageSliceWriteCalls} elapsed_ns=${multiPass.elapsed_ns} fairStockX86FreetypeBaseline=pending_x86_ft_static liveLinuxIntegration=true\n`);
process.stdout.write(
  'KWFEX_M2_FREETYPE_COW_VERIFY_PASS child_glyph=B cow_fault_during_guest_write=1 cow_fault_resumed=1 parent_face_slot_bitmap_unchanged=1 guest_slot_repair=false transparent_object_sharing=true liveLinuxIntegration=true\n');
process.stdout.write(
  'KWFEX_M2_FREETYPE_PROTECT_VERIFY_PASS read_only_rejected=1 ro_mutated=0 code_flag_rejected=1 code_mutated=0 code_marker_retained=1 codeFlagDirectWriteViolations=0 liveLinuxIntegration=true\n');
process.stdout.write(
  'KWFEX_M2_FREETYPE_DUAL_VERIFY_PASS separate_arenas=1 source_zeroed=1 native_glyph_parity=1 primary_unchanged=1 secondary_after_primary_close=1 both_closed=1 guest_slot_repair=false liveLinuxIntegration=true\n');
process.stdout.write(
  'KWFEX_M2_FREETYPE_OBJECT_FIELDS_VERIFY_PASS native_glyphs=64 slot_face_links=1 independent_faces=1 cow=1 liveLinuxIntegration=true\n');
process.stdout.write(
  'KWFEX_M2_FREETYPE_SIZE_VERIFY_PASS native_metrics=1 size_face_links=1 independent_sizes=1 stable_sizes=1 cow_parent_unchanged=1 liveLinuxIntegration=true\n');
process.stdout.write(
  `KWFEX_M2_FREETYPE_BITMAP_REUSE_VERIFY_PASS glyphs=64 distinct_addresses=${bitmapStorage.size} reuses=${bitmapReuses} size_changes_on_reuse=${bitmapSizeChanges} published_bytes=${bitmapPublishedBytes} observed_capacity_bytes=${bitmapObservedCapacity} liveLinuxIntegration=true\n`);
process.stdout.write(
  `KWFEX_M2_FREETYPE_LIVE_COMPARE profile=up64 font="${guest.font}" num_glyphs=${guest.num_glyphs} glyph=A metrics=matched bitmap_bytes=${guest.bitmap_bytes} bitmap_sha256=${guest.bitmap_sha256} guest_slot_repair=false transparent_object_sharing=true mem0_pointer_escape=0 code_flag_direct_write_violations=0 resident_creates=1 page_slice_read_calls=${summary.pageSliceReadCalls} page_slice_write_calls=${summary.pageSliceWriteCalls} liveLinuxIntegration=true\n`);
process.stdout.write(
  'KWFEX_M2_FREETYPE_LIVE_VERIFY_PASS profile=up64 direct_guest_struct_dereference=true guest_slot_repair=false transparent_object_sharing=true native_parity=exact clean_halt=1 liveLinuxIntegration=true\n');

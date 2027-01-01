// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

assert.equal(process.argv.length, 5,
  'usage: verify_m2_freetype_live.mjs native-oracle.json guest-log trace.json');

const [oraclePath, guestLogPath, tracePath] = process.argv.slice(2);
const oracle = JSON.parse(readFileSync(oraclePath, 'utf8'));
const guestLog = readFileSync(guestLogPath, 'utf8');
assert.match(guestLog, /kernel exited: halt \(code 0\)/,
  'M2 FreeType guest did not halt cleanly');
assert.doesNotMatch(guestLog, /Kernel panic|wasm trap|KWFEX_M2_FREETYPE_FAIL/,
  'M2 FreeType live guest reported a failure');
assert.equal(oracle.freetype_version, '2.13.3',
  'native oracle is not pinned FreeType 2.13.3');
assert.equal(oracle.family_name, 'DejaVu Sans');
assert.equal(oracle.num_glyphs, 6253);

const guestPrefix = 'KWFEX_M2_FREETYPE_GUEST_PASS ';
const guestLines = guestLog.split(/\r?\n/)
  .filter((line) => line.includes(guestPrefix));
assert.equal(guestLines.length, 1, 'expected one live FreeType guest result');
const guest = JSON.parse(guestLines[0].slice(guestLines[0].indexOf(guestPrefix) +
  guestPrefix.length));
assert.equal(guest.profile, 'up64');
assert.equal(guest.version, '2.13.3');
assert.equal(guest.font, oracle.family_name);
assert.equal(guest.num_glyphs, oracle.num_glyphs);
assert.equal(guest.glyph, 'A');
assert.equal(guest.mem0_pointer_escape, false);
assert.equal(guest.bitmap_meta_projected, true);
assert.match(guest.face_va, /^0x[0-9a-f]+$/);
assert.match(guest.slot_va, /^0x[0-9a-f]+$/);

const nativeGlyph = oracle.glyphs.find((item) => item.code === 65);
assert.ok(nativeGlyph, 'native FreeType oracle has no glyph A result');
assert.deepEqual(guest.metrics, nativeGlyph.metrics,
  'Linux-MM FT_GlyphSlot metrics differ from native FreeType 2.13.3');
assert.equal(guest.advance_x, nativeGlyph.advance_x);
assert.equal(guest.advance_y, nativeGlyph.advance_y);
assert.equal(guest.bitmap_width, nativeGlyph.bitmap.width);
assert.equal(guest.bitmap_rows, nativeGlyph.bitmap.rows);
assert.equal(guest.bitmap_pitch, nativeGlyph.bitmap.pitch);
assert.equal(guest.bitmap_left, nativeGlyph.bitmap.bitmap_left);
assert.equal(guest.bitmap_top, nativeGlyph.bitmap.bitmap_top);
assert.equal(guest.pixel_mode, nativeGlyph.bitmap.pixel_mode);
assert.equal(guest.bitmap_bytes, nativeGlyph.bitmap.rows *
  Math.abs(nativeGlyph.bitmap.pitch));
assert.equal(nativeGlyph.bitmap.hex.length, guest.bitmap_bytes * 2,
  'native oracle bitmap byte count differs from its hex payload');
const nativeBitmapSha256 = createHash('sha256')
  .update(Buffer.from(nativeGlyph.bitmap.hex, 'hex')).digest('hex');
assert.equal(guest.bitmap_sha256, nativeBitmapSha256,
  'guest-dereferenced smooth bitmap SHA-256 differs from native FreeType');

const actionPrefix = 'KWFEX_M2_FREETYPE_HOST_ACTION profile=up64 ';
const actions = guestLog.split(/\r?\n/).filter((line) => line.startsWith(actionPrefix))
  .map((line) => JSON.parse(line.slice(actionPrefix.length)));
assert.equal(actions.length, 6, 'expected the six KFT1 lifecycle calls');
assert.deepEqual(actions.map((item) => item.op), [1, 2, 3, 5, 4, 6]);
assert.ok(actions.every((item) => item.accepted === true && item.status === 0),
  'a KFT1 FreeType lifecycle call failed');
assert.ok(actions.every((item) => item.residentInstanceCreates === 1),
  'FreeType was not kept in one resident Wasm instance');
assert.deepEqual(actions.map((item) => item.residentInstanceReuses), [0, 1, 2, 3, 4, 5]);
assert.ok(BigInt(actions.at(-1).pageSliceReadCalls) > 0n,
  'FreeType never read font/object bytes through checked GuestVA page spans');
assert.ok(BigInt(actions.at(-1).pageSliceWriteCalls) > 0n,
  'FreeType never published object/bitmap bytes through checked GuestVA page spans');
assert.ok(BigInt(actions.at(-1).rawReadBytes) > 0n);
assert.ok(BigInt(actions.at(-1).rawWriteBytes) > 0n);
assert.equal(actions.at(-1).pageSliceFailures, 0);
assert.equal(actions.at(-1).kernelResolverFaults, 0);
assert.equal(actions.at(-1).moduleSha256,
  '5dc78ff3238084a65dcf12b90752c124ac5bb9ab322e689192ff2e6ad7b1f91a');

const summaryPrefix = 'KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 ';
const summaryLine = guestLog.split(/\r?\n/).find((line) => line.startsWith(summaryPrefix));
assert.ok(summaryLine, 'M2 FreeType host summary is missing');
const summaryPayload = summaryLine.slice(summaryPrefix.length);
const summary = JSON.parse(summaryPayload.slice(summaryPayload.indexOf('{'),
  summaryPayload.lastIndexOf('}') + 1));
assert.equal(summary.dispatches, 6);
assert.equal(summary.completed, 6);
assert.equal(summary.rejected, 0);
assert.equal(summary.residentInstanceCreates, 1);
assert.equal(summary.residentInstanceReuses, 5);
assert.equal(summary.requestBytes, 6 * 128);
assert.equal(summary.pageSliceFailures, 0);
assert.equal(summary.kernelResolverFaults, 0);
assert.ok(BigInt(summary.pageSliceReadCalls) > 0n);
assert.ok(BigInt(summary.pageSliceWriteCalls) > 0n);
assert.ok(BigInt(summary.rawReadBytes) > 0n);
assert.ok(BigInt(summary.rawWriteBytes) > 0n);
assert.equal(Number(summaryLine.match(/codeFlagDirectWriteViolations=(\d+)/)?.[1]), 0);

const report = {
  schema: 'kwfex-c2-m2-freetype-live-linux/v1',
  source: {
    z3Head: '907d8cddd7c3fc594e63922b7457feecca211f2c',
    z3Run: '53086766764',
    z3ArtifactId: '18380098894',
    z3ArtifactSha256: 'bfc9a6da591819cde3b6a89cc13aa27b72b5f7905d528ff33cd45b01ad427cf8',
    moduleSha256: summary.moduleSha256,
    freetypeVersion: oracle.freetype_version,
  },
  profile: 'up64',
  liveLinuxIntegration: true,
  cleanHalt: true,
  guest,
  nativeGlyph,
  nativeBitmapSha256,
  hostSummary: summary,
};
writeFileSync(tracePath, `${JSON.stringify(report, null, 2)}\n`);
process.stdout.write(
  `KWFEX_M2_FREETYPE_LIVE_COMPARE profile=up64 font="${guest.font}" num_glyphs=${guest.num_glyphs} glyph=A metrics=matched bitmap_bytes=${guest.bitmap_bytes} bitmap_sha256=${guest.bitmap_sha256} mem0_pointer_escape=0 code_flag_direct_write_violations=0 resident_creates=1 page_slice_read_calls=${summary.pageSliceReadCalls} page_slice_write_calls=${summary.pageSliceWriteCalls} liveLinuxIntegration=true\n`);
process.stdout.write(
  'KWFEX_M2_FREETYPE_LIVE_VERIFY_PASS profile=up64 direct_guest_struct_dereference=true native_parity=exact clean_halt=1 liveLinuxIntegration=true\n');

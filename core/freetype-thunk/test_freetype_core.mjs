#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Single-tree FreeType 2.13.3 `wasm64` LP64 verification via
 * `core/fastmem-runtime/host_tlb_runtime.mjs` + `core/wine-thunk/resident_thunk_dispatcher.mjs`:
 *   - 64/64 ASCII glyphs (33..96) bit-exact SHA-256 bitmap parity vs native x86-64 oracle
 *   - Zero guest slot backfill: reads FT_FaceRec + FT_GlyphSlotRec.bitmap directly from mem1
 *   - mem0_pointer_escape === false, env_imports === 0, pixel_staging_bytes === 0
 *   - 64 KiB span-batched cold font load (cold_read_slices <= 24)
 *   - COW_RO (-5) & code_flag (-6) zero-mutation abort on BOTH slot_va and bmp_va
 *
 * Honest label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createPagedTlbHost } from "../fastmem-runtime/host_tlb_runtime.mjs";
import { createResidentThunkDispatcher } from "../wine-thunk/resident_thunk_dispatcher.mjs";

const [wasmPath, oracleJsonPath, provPath, fontPath, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_freetype_core.mjs <ft_core_up64.wasm> <ft_core_oracle.json> <ft-core-provenance.json> <font.ttf> <report.json>");
}

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
const wasmBytes = readFileSync(wasmPath);
const oracle = JSON.parse(readFileSync(oracleJsonPath, "utf8"));
const prov = JSON.parse(readFileSync(provPath, "utf8"));
const fontBytes = readFileSync(fontPath);

assert.equal(sha256(wasmBytes), prov.digests.ft_core_up64_wasm, "ft provenance digest mismatch");
assert.equal(prov.external_cross_pr_artifacts, 0);

const host = createPagedTlbHost({ isMem64: true, initialPages: 1024, maxPages: 32768 });
const disp = createResidentThunkDispatcher({
  wasmBytes,
  contract: "GENERIC",
  exportName: "ftc_load_face_batched",
  host,
  provenance: prov,
  envLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
});
assert.equal(disp.envImportCount, 0, "zero env.* imports invariant");

const ex = disp.exports;
assert.equal(ex.ftc_sizeof_face_rec() >>> 0, oracle.sizeof_face, "LP64 sizeof(FT_FaceRec) mismatch");
assert.equal(ex.ftc_sizeof_slot_rec() >>> 0, oracle.sizeof_slot, "LP64 sizeof(FT_GlyphSlotRec) mismatch");

const FONT_VA = 0x0000555500400000n;
const FACE_VA = 0x00007ffff0000000n;
const SLOT_VA = 0x00007ffff0010000n;
const BMP_VA  = 0x00007ffff0020000n;
const BMP_CAP = 16384;
host.mapContig(FONT_VA, fontBytes.length + 4096);
host.mapFragmented(FACE_VA, 4096);
host.mapFragmented(SLOT_VA, 4096);
host.mapFragmented(BMP_VA, BMP_CAP);
host.writeBytes(FONT_VA, fontBytes);

assert.equal(ex.ftc_init_library(), 0, "ftc_init_library");
assert.equal(ex.ftc_load_face_batched(FONT_VA, fontBytes.length, 32, FACE_VA, SLOT_VA), 0, "ftc_load_face_batched");

const coldSlices = ex.ftc_cold_read_slices() >>> 0;
assert.ok(coldSlices > 0 && coldSlices <= 24, `expected 64 KiB batched cold reads <= 24, got ${coldSlices}`);

const faceView = new DataView(host.readBytes(FACE_VA, oracle.sizeof_face).buffer);
assert.equal(Number(faceView.getBigInt64(oracle.off_face_num_glyphs, true)), oracle.num_glyphs, "face.num_glyphs");
assert.equal(faceView.getUint16(oracle.off_face_units_per_em, true), oracle.units_per_em, "face.units_per_EM");
assert.equal(faceView.getBigUint64(oracle.off_face_glyph, true), SLOT_VA, "face.glyph must equal guest SLOT_VA");

let checks = 0;
for (const g of oracle.glyphs) {
  const rc = ex.ftc_render_glyph_publish(g.ch, SLOT_VA, BMP_VA, BMP_CAP);
  assert.equal(rc, 0, `render ch=${g.ch} rc=${rc}`);

  // Read-only consumer directly reading LP64 slot->bitmap from guest mem1 (ZERO backfill!)
  const slotBuf = host.readBytes(SLOT_VA, oracle.sizeof_slot);
  const sv = new DataView(slotBuf.buffer);
  const bOff = oracle.off_slot_bitmap;
  assert.equal(sv.getUint32(bOff + oracle.off_bmp_rows, true), g.rows, `ch=${g.ch} rows`);
  assert.equal(sv.getUint32(bOff + oracle.off_bmp_width, true), g.width, `ch=${g.ch} width`);
  assert.equal(sv.getInt32(bOff + oracle.off_bmp_pitch, true), g.pitch, `ch=${g.ch} pitch`);
  assert.equal(sv.getUint16(bOff + oracle.off_bmp_num_grays, true), g.num_grays, `ch=${g.ch} num_grays`);
  assert.equal(sv.getUint8(bOff + oracle.off_bmp_pixel_mode), g.pixel_mode, `ch=${g.ch} pixel_mode`);
  assert.equal(sv.getBigUint64(bOff + oracle.off_bmp_palette, true), 0n, `ch=${g.ch} palette null`);
  assert.equal(sv.getInt32(oracle.off_slot_bitmap_left, true), g.left, `ch=${g.ch} bitmap_left`);
  assert.equal(sv.getInt32(oracle.off_slot_bitmap_top, true), g.top, `ch=${g.ch} bitmap_top`);
  assert.equal(Number(sv.getBigInt64(oracle.off_slot_advance, true)), g.adv_x, `ch=${g.ch} adv_x`);

  const expBmp = Buffer.from(g.hex, "hex");
  const gotBufVa = sv.getBigUint64(bOff + oracle.off_bmp_buffer, true);
  if (expBmp.length > 0) {
    assert.equal(gotBufVa, BMP_VA, `ch=${g.ch} bitmap.buffer GuestVA`);
    assert.equal(sha256(host.readBytes(gotBufVa, expBmp.length)), sha256(expBmp), `ch=${g.ch} bitmap SHA-256`);
  } else {
    assert.equal(gotBufVa, 0n, `ch=${g.ch} empty bitmap.buffer must be 0`);
  }
  checks++;
}

// COW_RO (-5) & code_flag (-6) zero-mutation abort on BOTH slot_va and bmp_va
const sentinelSlot = new Uint8Array(oracle.sizeof_slot).fill(0xaa);
const sentinelBmp = new Uint8Array(4096).fill(0x55);
for (const [targetName, targetVa] of [["slot_va", SLOT_VA], ["bmp_va", BMP_VA]]) {
  for (const [fName, expRc, mode] of [["cow_ro", -5, { cowRo: true }], ["code_flag", -6, { codeMarked: true }]]) {
    host.writeBytes(SLOT_VA, sentinelSlot);
    host.writeBytes(BMP_VA, sentinelBmp);
    host.setMode(targetVa, 4096, mode);
    host.resetStats();
    assert.equal(ex.ftc_render_glyph_publish(65, SLOT_VA, BMP_VA, BMP_CAP), expRc, `${targetName} ${fName} rc`);
    assert.equal(host.getStats().storeCalls, 0, `${targetName} ${fName} storeCalls=0`);
    assert.equal(sha256(host.readBytes(SLOT_VA, oracle.sizeof_slot)), sha256(sentinelSlot), `${targetName} ${fName} slot untouched`);
    assert.equal(sha256(host.readBytes(BMP_VA, 4096)), sha256(sentinelBmp), `${targetName} ${fName} bmp untouched`);
    host.setMode(targetVa, 4096, {});
    checks++;
  }
}

assert.equal(ex.ftc_mem0_escapes() >>> 0, 0, "mem0_pointer_escape must be false");
assert.equal(ex.ftc_pixel_staging_bytes() >>> 0, 0, "pixel_staging_bytes must be 0");
ex.ftc_done_library();
disp.destroy();

const report = {
  schema: "kwfex.ft-core-test.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  glyphsVerified: oracle.glyphs.length,
  coldReadSlices: coldSlices,
  envImports: 0,
  mem0PointerEscape: false,
  pixelStagingBytes: 0,
  provenance: prov,
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(
  `AGY_FT_CORE=PASS glyphs=${oracle.glyphs.length} checks=${checks} cold_slices=${coldSlices} env_imports=0 mem0_escape=false pixel_staging=0 wasm_sha=${prov.digests.ft_core_up64_wasm.slice(0, 12)}`
);

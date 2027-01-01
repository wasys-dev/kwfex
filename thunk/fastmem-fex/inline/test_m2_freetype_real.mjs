#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_M2_FREETYPE_REAL_CHECK:
 *   End-to-end parity & Hybrid-MM verification of REAL upstream FreeType 2.13.3
 *   (FTL license, zero GPL) compiled under:
 *     1. Native x86-64 (oracle JSON generated from DejaVuSans.ttf in CI)
 *     2. wasm32 lowered through Z3 #115 emitGuestVAVariants across all 4 variants
 *        (up64, up64_shared, up32, up32_shared, exact imports=12, dummy_writes=0)
 *     3. REAL wasm64 LP64 executed inside Node 26 V8 (sizeof(void*)==8, long==8)
 *
 *   Verifies:
 *     - Generated gen_freetype_core.hpp validator prologue executes (finalizer=-9,
 *       stale epoch=-1, valid epoch=0).
 *     - Real DejaVuSans.ttf is read from Linux-MM GuestVA via validated page-slices.
 *     - Hooked FT_Memory executes real FreeType allocations (priv_allocs > 0).
 *     - ZERO mem0 pointer escape: every pointer field published in Linux-MM
 *       (FT_Face.family_name, FT_Face.glyph_slot, FT_GlyphSlot.outline,
 *        FT_Outline.{points,tags,contours}) lies strictly inside [VA_ARENA, +CAP).
 *     - BIT-EXACT parity against native x86-64 FreeType 2.13.3 on num_glyphs,
 *       family_name, all 8 FT_Glyph_Metrics fields, advance.{x,y}, outline
 *       n_contours/n_points/flags, and FNV-1a hashes of points[]/tags[]/contours[]
 *       for ['A', 'g', 'W', '0', '@']!
 *     - FT_Done_Face zeroes Linux-MM face header & post-free UAF returns -2.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { dirname } from "node:path";
import { createFtLiveDispatch, KWFEX_FT_OP, KWFEX_FT_REQ_MAGIC, KWFEX_FT_REQ_VER, KWFEX_FT_REQ_BYTES }
  from "./ft_live_c2_dispatch.mjs";
import {
  BACKING_RAW_MODULE,
  DEFAULT_TLB_LAYOUT,
  RAW_MEM_MODULE,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const w32Path = opt("--w32");
const w64Path = opt("--w64");
const fontPath = opt("--font");
const oraclePath = opt("--oracle");
const reportOut = opt("--report");
if (!w32Path || !fontPath || !oraclePath) {
  console.error("usage: test_m2_freetype_real.mjs --w32 <w32.wasm> [--w64 <w64.wasm>] --font <font.ttf> --oracle <oracle.json> [--report <json>]");
  process.exit(2);
}

const rawW32 = readFileSync(w32Path);
const fontBytes = readFileSync(fontPath);
const oracle = JSON.parse(readFileSync(oraclePath, "utf8"));
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const ARENA_CAP = 65536;

function fnv1a32(h, buf, start = 0, len = buf.length) {
  let x = h >>> 0;
  for (let i = start; i < start + len; i++) {
    x ^= buf[i];
    x = Math.imul(x, 16777619) >>> 0;
  }
  return x >>> 0;
}

function readCstr(readFn, va, maxLen = 128) {
  const b = readFn(va, maxLen);
  const z = b.indexOf(0);
  return Buffer.from(z < 0 ? b : b.subarray(0, z)).toString("utf8");
}

function verifyFullScalars(readFn, oracle, faceVa, slotVa, glyph, label) {
  const abi = oracle.abi_x86_64, expected = oracle.face_scalars;
  const face = Buffer.from(readFn(faceVa, abi.sizeof_FT_FaceRec));
  const slot = Buffer.from(readFn(slotVa, abi.sizeof_FT_GlyphSlotRec));
  for (const key of ["num_faces", "face_index"])
    ok(Number(face.readBigInt64LE(abi["off_face_" + key])) === expected[key], `${label} face ${key}`);
  ok(face.readUInt16LE(abi.off_face_units_per_EM) === expected.units_per_EM, `${label} units_per_EM`);
  for (const key of ["ascender", "descender", "height", "max_advance_width", "underline_position", "underline_thickness"])
    ok(face.readInt16LE(abi["off_face_" + key]) === expected[key], `${label} face ${key}`);
  for (let i = 0; i < 4; i++)
    ok(Number(face.readBigInt64LE(abi.off_face_bbox + i * 8)) === expected.bbox[i], `${label} bbox[${i}]`);
  ok(slot.readBigUInt64LE(abi.off_slot_face) === faceVa &&
     slot.readUInt32LE(abi.off_slot_glyph_index) === glyph.glyph_index &&
     Number(slot.readBigInt64LE(abi.off_slot_linearHoriAdvance)) === glyph.linearHoriAdvance &&
     Number(slot.readBigInt64LE(abi.off_slot_linearVertAdvance)) === glyph.linearVertAdvance,
    `${label} slot face, index and linear advances match native`);
}

function verifyFullSize(readFn, oracle, faceVa, expected, label) {
  const abi = oracle.abi_x86_64;
  const face = Buffer.from(readFn(faceVa, abi.sizeof_FT_FaceRec));
  const sizeVa = face.readBigUInt64LE(abi.off_face_size);
  ok(sizeVa !== 0n && (sizeVa & 15n) === 0n, `${label} aligned size`);
  const size = Buffer.from(readFn(sizeVa, abi.sizeof_FT_SizeRec));
  ok(size.readBigUInt64LE(abi.off_size_face) === faceVa, `${label} size face back pointer`);
  for (const key of ["generic_data", "generic_finalizer", "internal"])
    ok(size.readBigUInt64LE(abi["off_size_" + key]) === 0n, `${label} size ${key} is null`);
  const base = abi.off_size_metrics;
  for (const key of ["x_ppem", "y_ppem"])
    ok(size.readUInt16LE(base + abi["off_size_" + key]) === expected[key], `${label} size ${key}`);
  for (const key of ["x_scale", "y_scale", "ascender", "descender", "height", "max_advance"])
    ok(Number(size.readBigInt64LE(base + abi["off_size_" + key])) === expected[key], `${label} size ${key}`);
  return sizeVa;
}

function verifyParity(label, ex, readFn, writeFn, mapFn, dummyWritesFn, guardWritesFn) {
  const inArena = (p) => p >= VA_ARENA && p < VA_ARENA + BigInt(ARENA_CAP);
  const VA_ARGS  = 0x80_a000_0000n;
  const VA_RET   = 0x80_a010_0000n;
  const VA_FONT  = 0x80_a100_0000n;
  const VA_GEN   = 0x80_a030_0000n;
  const VA_CFACE = 0x80_a040_0000n;
  const VA_ARENA = 0x80_a200_0000n;
  const VA_OUT   = 0x80_a060_0000n;
  const VA_STR   = 0x80_a070_0000n;

  for (const va of [VA_ARGS, VA_RET, VA_GEN, VA_CFACE, VA_OUT, VA_STR]) mapFn(va, 4096);
  mapFn(VA_FONT, Math.ceil(fontBytes.length / 4096) * 4096);
  /* The capacity exceeds the mapped output. NEW_MEMORY_FACE must not
   * preflight (or fault in) the unused arena pages. */
  mapFn(VA_ARENA, 4096);
  writeFn(VA_FONT, fontBytes);

  const privateBaseline = ex.m2r_priv_bytes_live();
  ok(ex.m2r_init_library(VA_OUT) === 0, `${label} init_library ok`);
  const libH = Buffer.from(readFn(VA_OUT, 8)).readBigUInt64LE(0);
  ok(libH > 0xffffffffn, `${label} opaque FT_Library handle`);

  const retB = Buffer.alloc(24);
  retB.writeBigUInt64LE(VA_FONT, 0);
  retB.writeBigUInt64LE(BigInt(fontBytes.length), 8);
  retB.writeBigUInt64LE(42n, 16);
  writeFn(VA_RET, retB);

  const genB = Buffer.alloc(16);
  genB.writeBigUInt64LE(0n, 0);
  genB.writeBigUInt64LE(0x401234n, 8);
  writeFn(VA_GEN, genB);

  const argsB = Buffer.alloc(32);
  argsB.writeBigUInt64LE(libH, 0);
  argsB.writeBigUInt64LE(VA_RET, 8);
  argsB.writeBigUInt64LE(VA_GEN, 16);
  argsB.writeBigUInt64LE(VA_CFACE, 24);
  writeFn(VA_ARGS, argsB);

  ok(ex.m2r_new_memory_face(VA_ARGS, 42n, VA_ARENA, ARENA_CAP, VA_OUT, VA_OUT + 8n) === -9,
    `${label} non-null finalizer=-9`);
  genB.writeBigUInt64LE(0n, 8);
  writeFn(VA_GEN, genB);
  ok(ex.m2r_new_memory_face(VA_ARGS, 43n, VA_ARENA, ARENA_CAP, VA_OUT, VA_OUT + 8n) === -1,
    `${label} stale epoch=-1`);
  if (dummyWritesFn) {
    /* Face header fits at the end of page 0; only the name is on the
     * protected page. No header, handle, or arena allocation may escape. */
    const cross = 0x80_a550_0000n;
    mapFn(cross, 4096, { write: true });
    mapFn(cross + 4096n, 4096, { write: false });
    const sentinel = Buffer.alloc(4096, 0x5a);
    writeFn(cross, sentinel);
    const outBefore = Buffer.from(readFn(VA_OUT, 16));
    const usedBefore = ex.m2r_lmm_arena_used();
    const allocsBefore = ex.m2r_lmm_alloc_count();
    ok(ex.m2r_new_memory_face(VA_ARGS, 42n, cross + 4064n, 8192, VA_OUT, VA_OUT + 8n) === -5,
      `${label} new face name on COW page rejected`);
    ok(Buffer.from(readFn(cross, 4096)).equals(sentinel) &&
       Buffer.from(readFn(VA_OUT, 16)).equals(outBefore) &&
       ex.m2r_lmm_arena_used() === usedBefore && ex.m2r_lmm_alloc_count() === allocsBefore,
      `${label} new face fault leaves outputs and arena cursor unchanged`);
  }
  const nrc = ex.m2r_new_memory_face(VA_ARGS, 42n, VA_ARENA, ARENA_CAP, VA_OUT, VA_OUT + 8n);
  ok(nrc === 0, `${label} FT_New_Memory_Face ok (rc=${nrc})`);

  const outB = Buffer.from(readFn(VA_OUT, 16));
  const faceH = outB.readBigUInt64LE(0);
  const faceVa = outB.readBigUInt64LE(8);
  ok(faceH > 0xffffffffn && inArena(faceVa), `${label} face handle opaque & faceVa in Linux-MM arena`);
  /* Glyph publication must also succeed while the rest of the arena is
   * unmapped. The exact output for this glyph fits in the first page. */
  ok(ex.m2r_load_char_publish(faceH, oracle.pixel_size, 65, VA_ARENA, ARENA_CAP, VA_OUT + 16n) === 0,
    `${label} load into sparse arena ok`);
  ok(ex.m2r_render_glyph_publish(faceH, oracle.pixel_size, 65, VA_ARENA, ARENA_CAP, VA_OUT + 176n) === 0,
    `${label} render into sparse arena ok`);
  mapFn(VA_ARENA + 4096n, ARENA_CAP - 4096);

  const faceB = Buffer.from(readFn(faceVa, 24));
  const numGlyphs = Number(faceB.readBigUInt64LE(0));
  const nameVa = faceB.readBigUInt64LE(16);
  ok(inArena(nameVa), `${label} family_name GuestVA inside Linux-MM arena (zero mem0 escape)`);
  const fam = readCstr(readFn, nameVa, 128);
  ok(numGlyphs === oracle.num_glyphs, `${label} num_glyphs=${numGlyphs} == oracle ${oracle.num_glyphs}`);
  ok(fam === oracle.family_name, `${label} family_name='${fam}' == oracle '${oracle.family_name}'`);

  const fnB = Buffer.alloc(24);
  fnB.writeBigUInt64LE(faceH, 0);
  fnB.writeBigUInt64LE(VA_STR, 8);
  fnB.writeUInt32LE(128, 16);
  writeFn(VA_ARGS, fnB);
  ok(ex.m2r_get_family_name_gen(faceH, VA_ARGS) === 0 &&
     readCstr(readFn, VA_STR, 128) === oracle.family_name,
    `${label} generated FT_Get_Family_Name matches oracle`);

  for (const g of oracle.glyphs) {
    const lrc = ex.m2r_load_char_publish(faceH, oracle.pixel_size, g.code, VA_ARENA, ARENA_CAP, VA_OUT + 16n);
    ok(lrc === 0, `${label} load_char('${g.char}') ok (rc=${lrc})`);
    const slotVa = Buffer.from(readFn(VA_OUT + 16n, 8)).readBigUInt64LE(0);
    ok(inArena(slotVa), `${label} slotVa in Linux-MM arena`);
    const slotB = Buffer.from(readFn(slotVa, 88));
    const m = {
      width: Number(slotB.readBigInt64LE(0)),
      height: Number(slotB.readBigInt64LE(8)),
      horiBearingX: Number(slotB.readBigInt64LE(16)),
      horiBearingY: Number(slotB.readBigInt64LE(24)),
      horiAdvance: Number(slotB.readBigInt64LE(32)),
      vertBearingX: Number(slotB.readBigInt64LE(40)),
      vertBearingY: Number(slotB.readBigInt64LE(48)),
      vertAdvance: Number(slotB.readBigInt64LE(56)),
    };
    for (const k of Object.keys(g.metrics)) {
      ok(m[k] === g.metrics[k], `${label} '${g.char}' metrics.${k}=${m[k]} == oracle ${g.metrics[k]}`);
    }
    ok(Number(slotB.readBigInt64LE(64)) === g.advance_x &&
       Number(slotB.readBigInt64LE(72)) === g.advance_y,
      `${label} '${g.char}' advance matches oracle`);
    const olVa = slotB.readBigUInt64LE(80);
    ok(inArena(olVa), `${label} '${g.char}' outlineVa in Linux-MM arena`);
    const olB = Buffer.from(readFn(olVa, 32));
    const nCnt = olB.readInt16LE(0);
    const nPts = olB.readInt16LE(2);
    const flags = olB.readInt32LE(4);
    const ptsVa = olB.readBigUInt64LE(8);
    const tagsVa = olB.readBigUInt64LE(16);
    const cntsVa = olB.readBigUInt64LE(24);
    ok(nCnt === g.outline.n_contours && nPts === g.outline.n_points && flags === g.outline.flags,
      `${label} '${g.char}' outline header matches oracle`);
    ok(inArena(ptsVa) && inArena(tagsVa) && inArena(cntsVa),
      `${label} '${g.char}' outline arrays strictly inside Linux-MM arena (zero mem0 escape)`);
    const ph = fnv1a32(2166136261, readFn(ptsVa, nPts * 16));
    const th = fnv1a32(2166136261, readFn(tagsVa, nPts));
    const ch = fnv1a32(2166136261, readFn(cntsVa, nCnt * 2));
    ok(ph === g.outline.points_fnv32 && th === g.outline.tags_fnv32 && ch === g.outline.contours_fnv32,
      `${label} '${g.char}' outline geometry FNV-1a exact parity (p=${ph}/${g.outline.points_fnv32} t=${th}/${g.outline.tags_fnv32} c=${ch}/${g.outline.contours_fnv32})`);

    if (g.bitmap) {
      const rrc = ex.m2r_render_glyph_publish(faceH, oracle.pixel_size, g.code, VA_ARENA, ARENA_CAP, VA_OUT + 176n);
      ok(rrc === 0, `${label} render_glyph('${g.char}') ok (rc=${rrc})`);
      const mb = Buffer.from(readFn(VA_OUT + 176n, 40));
      const bw = mb.readUInt32LE(0);
      const br = mb.readUInt32LE(4);
      const bp = mb.readInt32LE(8);
      const bl = mb.readInt32LE(12);
      const bt = mb.readInt32LE(16);
      const bm = mb.readUInt32LE(20);
      const bva = mb.readBigUInt64LE(24);
      const blen = mb.readUInt32LE(32);
      ok(bw === g.bitmap.width && br === g.bitmap.rows && bp === g.bitmap.pitch &&
         bl === g.bitmap.bitmap_left && bt === g.bitmap.bitmap_top && bm === g.bitmap.pixel_mode,
        `${label} '${g.char}' bitmap metadata exact match oracle`);
      const expRaw = Buffer.from(g.bitmap.hex, "hex");
      ok(blen === expRaw.length, `${label} '${g.char}' bitmap len=${blen} == ${expRaw.length}`);
      const expSha = createHash("sha256").update(expRaw).digest("hex");
      const gotRaw = blen > 0 ? Buffer.from(readFn(bva, blen)) : Buffer.alloc(0);
      if (blen > 0) ok(inArena(bva), `${label} '${g.char}' bitmap buffer strictly inside Linux-MM arena`);
      const gotSha = createHash("sha256").update(gotRaw).digest("hex");
      ok(gotSha === expSha, `${label} '${g.char}' bitmap SHA-256 exact parity (${gotSha.slice(0, 12)})`);
    }
  }

  /* Fault-guard checks on real FT_Render_Glyph Linux-MM writes (wasm32 MockHost) */
  if (dummyWritesFn) {
    /* Keep these pages out of the font's direct mapped DTLB slots:
     * a5000000 aliases a1000000 (VA_FONT) in the 64 MiB TLB. */
    const VA_RO = 0x80_a580_0000n;
    const VA_CODE = 0x80_a590_0000n;
    const VA_UNMAP = 0x80_a5a0_0000n;
    mapFn(VA_RO, 4096, { write: false, code: false });
    mapFn(VA_CODE, 4096, { write: true, code: true });
    const rcRo = ex.m2r_render_glyph_publish(faceH, oracle.pixel_size, 65, VA_RO, 4096, VA_OUT + 176n);
    ok(rcRo === -5, `${label} render_glyph COW_RO=-5 (got ${rcRo})`);
    const rcCode = ex.m2r_render_glyph_publish(faceH, oracle.pixel_size, 65, VA_CODE, 4096, VA_OUT + 176n);
    ok(rcCode === -6, `${label} render_glyph code_flag=-6 (got ${rcCode})`);
    const rcUnm = ex.m2r_render_glyph_publish(faceH, oracle.pixel_size, 65, VA_UNMAP, 4096, VA_OUT + 176n);
    ok(rcUnm === -1, `${label} render_glyph unmapped=-1 (got ${rcUnm})`);

    /* Strict 2-page atomic COW-RO & CODE_FLAG restart proof (page 0 writable,
     * page 1 COW-RO or CODE_FLAG -> ZERO bytes mutated in page 0 on fault,
     * exact idempotent retry after resolving page 1!).
     * Placed outside VA_ARENA's 64 MiB direct-mapped DTLB alias slot! */
    const VA_2P = 0x80_a530_0000n;
    const VA_2PC = 0x80_a540_0000n;
    const sentinel = Buffer.alloc(4096, 0x5a);
    mapFn(VA_2P, 4096, { write: true, code: false });
    mapFn(VA_2P + 4096n, 4096, { write: false, code: false });
    writeFn(VA_2P, sentinel);
    /* Start 32 bytes before the boundary so the actual bitmap and slot
     * writes cross it. Unused capacity must no longer cause a fault. */
    const crossArena = VA_2P + 4064n;
    const crossCap = 8192 - 4064;
    const usedBefore = ex.m2r_lmm_arena_used(), allocsBefore = ex.m2r_lmm_alloc_count();
    ok(ex.m2r_render_glyph_publish(faceH, oracle.pixel_size, 65, crossArena, crossCap, VA_OUT + 176n) === -5,
      `${label} 2-page render_glyph page1 COW_RO=-5`);
    ok(ex.m2r_load_char_publish(faceH, oracle.pixel_size, 65, crossArena, crossCap, VA_OUT + 16n) === -5,
      `${label} 2-page load_char page1 COW_RO=-5`);
    ok(ex.m2r_bench_render_batch(faceH, 32, 32, 64, VA_2P, 8192) === -5,
      `${label} 2-page batch64 page1 COW_RO=-5`);
    ok(Buffer.from(readFn(VA_2P, 4096)).equals(sentinel),
      `${label} 2-page page0 ZERO bytes mutated before COW restart`);
    ok(ex.m2r_lmm_arena_used() === usedBefore && ex.m2r_lmm_alloc_count() === allocsBefore,
      `${label} fault leaves arena cursor and allocation count unchanged`);
    /* Simulate Linux MM resolving COW on page 1 -> retry succeeds cleanly! */
    mapFn(VA_2P + 4096n, 4096, { write: true, code: false });
    ok(ex.m2r_render_glyph_publish(faceH, oracle.pixel_size, 65, crossArena, crossCap, VA_OUT + 176n) === 0,
      `${label} 2-page render_glyph retry after COW ok`);
    const retryBytes = ex.m2r_bench_render_batch(faceH, 32, 32, 64, VA_2P, 8192);
    ok(retryBytes > 0, `${label} 2-page batch64 retry after COW ok (${retryBytes}B)`);
    /* 2-page CODE_FLAG on page 1 -> -6, page 0 untouched */
    mapFn(VA_2PC, 4096, { write: true, code: false });
    mapFn(VA_2PC + 4096n, 4096, { write: true, code: true });
    writeFn(VA_2PC, sentinel);
    ok(ex.m2r_render_glyph_publish(faceH, oracle.pixel_size, 65, VA_2PC + 4064n, crossCap, VA_OUT + 176n) === -6,
      `${label} 2-page render_glyph page1 CODE_FLAG=-6`);
    ok(Buffer.from(readFn(VA_2PC, 4096)).equals(sentinel),
      `${label} 2-page code_flag page0 ZERO bytes mutated`);
    ok(dummyWritesFn() === 0, `${label} fault guards zero dummy writes`);
  }

  const privAllocs = ex.m2r_priv_alloc_count();
  const lmmAllocs = ex.m2r_lmm_alloc_count();
  const lmmUsed = ex.m2r_lmm_arena_used();
  ok(privAllocs > 0 && lmmAllocs > 0 && lmmUsed > 0,
    `${label} dual-heap FT_Memory privAllocs=${privAllocs} lmmAllocs=${lmmAllocs} lmmUsed=${lmmUsed}`);

  if (label === "wasm64" && oracle.abi_x86_64) {
    /* 1. Verify exact wasm64 LP64 FreeType 2.13.3 sizeof/offsetof == native x86-64! */
    const abi = oracle.abi_x86_64;
    const keys = [
      "sizeof_FT_FaceRec", "sizeof_FT_GlyphSlotRec", "sizeof_FT_Glyph_Metrics",
      "sizeof_FT_Outline", "sizeof_FT_Vector",
      "off_face_num_glyphs", "off_face_family_name", "off_face_style_name", "off_face_glyph",
      "off_slot_metrics", "off_slot_advance", "off_slot_format", "off_slot_outline",
      "off_outline_n_contours", "off_outline_n_points", "off_outline_points",
      "off_outline_tags", "off_outline_contours", "off_outline_flags",
      "off_metrics_width", "off_metrics_height", "off_metrics_horiBearingX",
      "off_metrics_horiBearingY", "off_metrics_horiAdvance", "off_metrics_vertBearingX",
      "off_metrics_vertBearingY", "off_metrics_vertAdvance",
    ];
    ok(ex.m2r_query_abi_lp64(VA_OUT + 32n) === 0, "wasm64 query_abi_lp64 ok");
    const abiBuf = Buffer.from(readFn(VA_OUT + 32n, keys.length * 4));
    for (let i = 0; i < keys.length; i++) {
      const got = abiBuf.readUInt32LE(i * 4);
      ok(got === abi[keys[i]], `wasm64 ABI ${keys[i]}=${got} == x86-64 ${abi[keys[i]]}`);
    }
    /* 2. Publish real full-size FT_FaceRec + FT_GlyphSlotRec into Linux-MM and
     *    read them strictly using native x86-64 offsetof values! */
    const gA = oracle.glyphs[0];
    ok(ex.m2r_publish_full_x86_slot(faceH, oracle.pixel_size, gA.code, VA_ARENA, ARENA_CAP, VA_OUT + 160n, VA_OUT + 168n) === 0,
      "wasm64 publish_full_x86_slot('A') ok");
    const ptrPair = Buffer.from(readFn(VA_OUT + 160n, 16));
    const pubFaceVa = ptrPair.readBigUInt64LE(0);
    const pubSlotVa = ptrPair.readBigUInt64LE(8);
    ok(inArena(pubFaceVa) && inArena(pubSlotVa), "wasm64 full FT_FaceRec & FT_GlyphSlotRec inside Linux-MM arena");

    const fRec = Buffer.from(readFn(pubFaceVa, abi.sizeof_FT_FaceRec));
    const sRec = Buffer.from(readFn(pubSlotVa, abi.sizeof_FT_GlyphSlotRec));
    verifyFullScalars(readFn, oracle, pubFaceVa, pubSlotVa, gA, "wasm64 full");
    verifyFullSize(readFn, oracle, pubFaceVa, oracle.size_metrics, "wasm64 full");
    /* Scan EVERY internal pointer offset: ZERO mem0 pointer escape! */
    for (const off of abi.face_internal_ptrs) {
      ok(fRec.readBigUInt64LE(off) === 0n, `wasm64 FT_FaceRec internal ptr @${off} MUST be 0 (no mem0 escape)`);
    }
    for (const off of abi.slot_internal_ptrs) {
      ok(sRec.readBigUInt64LE(off) === 0n, `wasm64 FT_GlyphSlotRec internal ptr @${off} MUST be 0 (no mem0 escape)`);
    }
    /* Public pointers must lie strictly inside Linux-MM arena & match native x86-64! */
    const famVa = fRec.readBigUInt64LE(abi.off_face_family_name);
    const styVa = fRec.readBigUInt64LE(abi.off_face_style_name);
    const glyphVa = fRec.readBigUInt64LE(abi.off_face_glyph);
    ok(inArena(famVa) && inArena(styVa) && glyphVa === pubSlotVa, "wasm64 FT_FaceRec public ptrs inside Linux-MM");
    ok(Number(fRec.readBigInt64LE(abi.off_face_num_glyphs)) === oracle.num_glyphs &&
       readCstr(readFn, famVa, 128) === oracle.family_name &&
       readCstr(readFn, styVa, 128) === oracle.style_name,
      "wasm64 full FT_FaceRec family/style/num_glyphs match x86-64 oracle");
    ok(Number(sRec.readBigInt64LE(abi.off_slot_metrics + abi.off_metrics_width)) === gA.metrics.width &&
       Number(sRec.readBigInt64LE(abi.off_slot_metrics + abi.off_metrics_horiAdvance)) === gA.metrics.horiAdvance &&
       Number(sRec.readBigInt64LE(abi.off_slot_advance)) === gA.advance_x,
      "wasm64 full FT_GlyphSlotRec metrics/advance match x86-64 oracle via raw offsetof");
    const olBase = abi.off_slot_outline;
    const ptsP = sRec.readBigUInt64LE(olBase + abi.off_outline_points);
    const tagsP = sRec.readBigUInt64LE(olBase + abi.off_outline_tags);
    const cntsP = sRec.readBigUInt64LE(olBase + abi.off_outline_contours);
    const nCnt = sRec.readInt16LE(olBase + abi.off_outline_n_contours);
    const nPts = sRec.readInt16LE(olBase + abi.off_outline_n_points);
    ok(inArena(ptsP) && inArena(tagsP) && inArena(cntsP), "wasm64 full FT_Outline ptrs strictly in Linux-MM");
    ok(nCnt === gA.outline.n_contours && nPts === gA.outline.n_points &&
       fnv1a32(2166136261, readFn(ptsP, nPts * 16)) === gA.outline.points_fnv32 &&
       fnv1a32(2166136261, readFn(tagsP, nPts)) === gA.outline.tags_fnv32 &&
       fnv1a32(2166136261, readFn(cntsP, nCnt * 2)) === gA.outline.contours_fnv32,
      "wasm64 full FT_Outline raw x86-64 offsetof geometry exact parity");

    /* Read-only transparent x86 consumer check: read ALL FT_GlyphSlotRec.bitmap
     * fields directly from slot_va using raw x86-64 offsetof with ZERO backfill! */
    if (gA.bitmap && abi.off_slot_bitmap !== undefined) {
      const bmBase = abi.off_slot_bitmap;
      const bmRows = sRec.readUInt32LE(bmBase + abi.off_bitmap_rows);
      const bmWidth = sRec.readUInt32LE(bmBase + abi.off_bitmap_width);
      const bmPitch = sRec.readInt32LE(bmBase + abi.off_bitmap_pitch);
      const bmBufVa = sRec.readBigUInt64LE(bmBase + abi.off_bitmap_buffer);
      const bmGrays = sRec.readUInt16LE(bmBase + abi.off_bitmap_num_grays);
      const bmMode = sRec.readUInt8(bmBase + abi.off_bitmap_pixel_mode);
      const bmPalMode = sRec.readUInt8(bmBase + abi.off_bitmap_palette_mode);
      const bmPal = sRec.readBigUInt64LE(bmBase + abi.off_bitmap_palette);
      const bmLeft = sRec.readInt32LE(abi.off_slot_bitmap_left);
      const bmTop = sRec.readInt32LE(abi.off_slot_bitmap_top);
      ok(bmPal === 0n, "wasm64 slot->bitmap.palette MUST be 0 (no mem0 escape)");
      ok(inArena(bmBufVa), "wasm64 slot->bitmap.buffer strictly inside Linux-MM arena (ZERO backfill!)");
      ok(bmRows === gA.bitmap.rows && bmWidth === gA.bitmap.width && bmPitch === gA.bitmap.pitch &&
         bmLeft === gA.bitmap.bitmap_left && bmTop === gA.bitmap.bitmap_top &&
         bmGrays === gA.bitmap.num_grays && bmMode === gA.bitmap.pixel_mode &&
         bmPalMode === gA.bitmap.palette_mode,
        "wasm64 read-only slot->bitmap fields exact match oracle (zero guest repair)");
      const expBmp = Buffer.from(gA.bitmap.hex, "hex");
      const gotBmpSha = createHash("sha256").update(readFn(bmBufVa, expBmp.length)).digest("hex");
      const expBmpSha = createHash("sha256").update(expBmp).digest("hex");
      ok(gotBmpSha === expBmpSha,
        `wasm64 read-only slot->bitmap.buffer SHA-256 exact parity (${gotBmpSha.slice(0, 12)})`);
    }
  }

  /* Matched 64-glyph load + anti-aliased render benchmark (' '..'_') */
  const VA_BENCH = 0x80_a300_0000n;
  mapFn(VA_BENCH, 16384);
  const benchBytes = ex.m2r_bench_render_batch(faceH, 32, 32, 64, VA_BENCH, 16384);
  ok(benchBytes > 0, `${label} bench_render_batch 64 glyphs rendered ${benchBytes} bytes`);
  let benchMedianMs = null;
  if (label === "up64" || label === "wasm64") {
    for (let w = 0; w < 3; w++) ex.m2r_bench_render_batch(faceH, 32, 32, 64, VA_BENCH, 16384);
    const samples = [];
    for (let r = 0; r < 15; r++) {
      const t0 = performance.now();
      const b = ex.m2r_bench_render_batch(faceH, 32, 32, 64, VA_BENCH, 16384);
      const dt = performance.now() - t0;
      ok(b === benchBytes, `${label} bench deterministic byte total`);
      samples.push(dt);
    }
    samples.sort((a, b) => a - b);
    benchMedianMs = Number(samples[Math.floor(samples.length / 2)].toFixed(3));
  }

  /* A failed open must not overwrite the first face's retained font. A
   * second live face has its own handle, arena cursor and publication state. */
  const VA_SECOND = 0x80_a560_0000n;
  mapFn(VA_SECOND, 4096);
  // The family-name call reused VA_ARGS for a different signature.
  writeFn(VA_ARGS, argsB);
  const restoredArgs = Buffer.from(readFn(VA_ARGS, 32));
  const retained = Buffer.from(readFn(VA_RET, 24));
  ok(restoredArgs.readBigUInt64LE(0) === libH &&
     restoredArgs.readBigUInt64LE(8) === VA_RET &&
     restoredArgs.readBigUInt64LE(16) === VA_GEN &&
     restoredArgs.readBigUInt64LE(24) === VA_CFACE &&
     retained.readBigUInt64LE(0) === VA_FONT &&
     retained.readBigUInt64LE(8) === BigInt(fontBytes.length) &&
     retained.readBigUInt64LE(16) === 42n,
    `${label} repeated open has the original descriptor, handle and epoch`);
  const checkGlyph = oracle.glyphs.find(g => g.bitmap);
  const verifyFirstFace = (step) => {
    ok(ex.m2r_render_glyph_publish(faceH, oracle.pixel_size, checkGlyph.code, VA_ARENA, ARENA_CAP, VA_OUT + 176n) === 0,
      `${label} first face remains usable after ${step}`);
    const checkMeta = Buffer.from(readFn(VA_OUT + 176n, 40));
    const checkBytes = readFn(checkMeta.readBigUInt64LE(24), checkMeta.readUInt32LE(32));
    ok(Buffer.from(checkBytes).equals(Buffer.from(checkGlyph.bitmap.hex, "hex")),
      `${label} first face bitmap survives ${step}`);
  };
  // Corrupt the entire input, including the glyph tables. Check the first
  // face before a second successful open could restore a shared buffer.
  writeFn(VA_FONT, Buffer.alloc(fontBytes.length));
  const usedBeforeSecond = ex.m2r_lmm_arena_used();
  const privateBeforeSecond = ex.m2r_priv_bytes_live();
  const malformed = ex.m2r_new_memory_face(VA_ARGS, 42n, VA_SECOND, 65536, VA_OUT + 256n, VA_OUT + 264n);
  ok(malformed < -30, `${label} FreeType rejected malformed second face (rc=${malformed})`);
  ok(ex.m2r_lmm_arena_used() === usedBeforeSecond, `${label} failed open preserves arena`);
  ok(ex.m2r_priv_bytes_live() === privateBeforeSecond, `${label} failed open releases font snapshot`);
  verifyFirstFace("failed second open");
  const firstCursor = ex.m2r_lmm_arena_used();
  const privateBeforeSuccessfulSecond = ex.m2r_priv_bytes_live();
  writeFn(VA_FONT, fontBytes);
  const secondOpen = ex.m2r_new_memory_face(VA_ARGS, 42n, VA_SECOND, 65536, VA_OUT + 256n, VA_OUT + 264n);
  ok(secondOpen === 0, `${label} second face open (rc=${secondOpen})`);
  const secondH = Buffer.from(readFn(VA_OUT + 256n, 8)).readBigUInt64LE(0);
  ok(secondH !== faceH, `${label} distinct live face handles`);
  ok(ex.m2r_load_char_publish(secondH, oracle.pixel_size, 65, VA_SECOND, 65536, VA_OUT + 272n) === 0,
    `${label} second face load`);
  ok(ex.m2r_done_face(secondH) === 0 &&
     ex.m2r_load_char_publish(secondH, oracle.pixel_size, 65, VA_SECOND, 65536, VA_OUT + 272n) === -2,
    `${label} second face closed and handle invalidated`);
  ok(ex.m2r_lmm_arena_used() === firstCursor, `${label} first arena cursor survives second close`);
  ok(ex.m2r_priv_bytes_live() === privateBeforeSuccessfulSecond,
    `${label} second close releases its font snapshot and face`);
  verifyFirstFace("second close");

  /* Wine ClearType needs a fifth face. Fill all eight slots, twice.
   * Closing in reverse must recycle the private heap for the next round. */
  const arenas = [VA_SECOND, 0x80_a5b0_0000n, 0x80_a5c0_0000n,
    0x80_a5d0_0000n, 0x80_a5d1_0000n, 0x80_a5d2_0000n, 0x80_a5d3_0000n];
  for (const va of arenas.slice(1)) mapFn(va, 4096);
  for (let round = 0; round < 2; round++) {
    const privateBefore = ex.m2r_priv_bytes_live();
    const handles = [];
    for (let i = 0; i < arenas.length; i++) {
      const out = VA_OUT + 320n + BigInt(i * 16);
      ok(ex.m2r_new_memory_face(VA_ARGS, 42n, arenas[i], 65536, out, out + 8n) === 0,
        `${label} round ${round} face ${i + 2} open`);
      handles.push(Buffer.from(readFn(out, 8)).readBigUInt64LE(0));
    }
    ok(new Set([faceH, ...handles]).size === 8, `${label} eight distinct handles`);
    const extra = VA_OUT + 800n, sentinel = Buffer.from(readFn(extra, 16));
    const fullBytes = ex.m2r_priv_bytes_live(), fullArena = ex.m2r_lmm_arena_used();
    ok(ex.m2r_new_memory_face(VA_ARGS, 42n, VA_SECOND, 65536, extra, extra + 8n) === -3 &&
       ex.m2r_priv_bytes_live() === fullBytes && ex.m2r_lmm_arena_used() === fullArena &&
       Buffer.from(readFn(extra, 16)).equals(sentinel), `${label} ninth face rejected without publication`);
    writeFn(VA_FONT, Buffer.alloc(fontBytes.length));
    for (let i = 0; i < handles.length; i++) {
      const meta = VA_OUT + 512n + BigInt(i * 40);
      ok(ex.m2r_render_glyph_publish(handles[i], oracle.pixel_size, checkGlyph.code, arenas[i], 65536, meta) === 0,
        `${label} face ${i + 2} renders after input changes`);
      const b = Buffer.from(readFn(meta, 40));
      ok(Buffer.from(readFn(b.readBigUInt64LE(24), b.readUInt32LE(32))).equals(Buffer.from(checkGlyph.bitmap.hex, "hex")),
        `${label} face ${i + 2} retains its own font`);
    }
    verifyFirstFace("eight simultaneous faces");
    writeFn(VA_FONT, fontBytes);
    for (let i = handles.length - 1; i >= 0; i--) {
      ok(ex.m2r_done_face(handles[i]) === 0, `${label} close face ${i + 2}`);
    }
    ok(ex.m2r_priv_bytes_live() === privateBefore, `${label} all private allocations reclaimed`);
  }
  verifyFirstFace("eight face reuse");

  /* Count actual publication calls into FreeType, not elapsed time. Guest
   * edits affect only the published copy, never the private loaded outline. */
  const calls = () => [0, 1, 2].map(k => ex.m2r_glyph_call_count(k));
  const delta = (before, expected, why) => {
    const after = calls();
    ok(after.every((n, i) => n - before[i] === expected[i]), `${label} ${why} FT call counts`);
  };
  const load = (px = oracle.pixel_size, code = 65, out = VA_OUT + 16n) =>
    ex.m2r_load_char_publish(faceH, px, code, VA_ARENA, ARENA_CAP, out);
  const render = (px = oracle.pixel_size, code = 65, arena = VA_ARENA) =>
    ex.m2r_render_glyph_publish(faceH, px, code, arena, ARENA_CAP, VA_OUT + 176n);
  const aGlyph = oracle.glyphs.find(g => g.code === 65);
  let before = calls();
  ok(load() === 0, `${label} reusable load`);
  const compact = Buffer.from(readFn(VA_OUT + 16n, 8)).readBigUInt64LE(0);
  const outline = Buffer.from(readFn(compact + 80n, 8)).readBigUInt64LE(0);
  const points = Buffer.from(readFn(outline + 8n, 8)).readBigUInt64LE(0);
  ok(points !== 0n, `${label} published A outline`);
  const editedPoint = Buffer.from(readFn(points, 16));
  editedPoint.writeBigInt64LE(12345678n, 0);
  writeFn(points, editedPoint);
  ok(render() === 0, `${label} render private glyph after guest edit`);
  delta(before, [0, 1, 1], "matching load/render");
  const rendered = Buffer.from(readFn(VA_OUT + 176n, 40));
  ok(Buffer.from(readFn(rendered.readBigUInt64LE(24), rendered.readUInt32LE(32)))
    .equals(Buffer.from(aGlyph.bitmap.hex, "hex")), `${label} guest outline edit cannot change native bitmap`);
  before = calls();
  ok(render() === 0, `${label} render again`);
  delta(before, [0, 1, 1], "one use only");
  before = calls();
  ok(load() === 0 && ex.m2r_new_memory_face(VA_ARGS, 42n, VA_SECOND, 65536, VA_OUT + 256n, VA_OUT + 264n) === 0,
    `${label} second face for independent pending glyphs`);
  const otherH = Buffer.from(readFn(VA_OUT + 256n, 8)).readBigUInt64LE(0);
  ok(ex.m2r_load_char_publish(otherH, oracle.pixel_size, 103, VA_SECOND, 65536, VA_OUT + 272n) === 0 &&
     render() === 0 && ex.m2r_render_glyph_publish(otherH, oracle.pixel_size, 103, VA_SECOND, 65536, VA_OUT + 304n) === 0,
    `${label} independent faces render their own pending glyphs`);
  delta(before, [1, 2, 2], "pending glyphs belong to each face");
  ok(ex.m2r_done_face(otherH) === 0, `${label} close independent pending face`);
  for (const [px, code, arena, sizeCalls] of [
    [oracle.pixel_size, oracle.glyphs[1].code, VA_ARENA, 0],
    [oracle.alternate_pixel_size, 65, VA_ARENA, 1],
    [oracle.pixel_size, 65, VA_SECOND, 1],
  ]) {
    before = calls();
    ok(load() === 0 && render(px, code, arena) === 0, `${label} mismatched render`);
    delta(before, [sizeCalls, 2, 1], "mismatched key reloads");
  }
  before = calls();
  ok(load() === 0, `${label} load before failed publication`);
  ok(load(oracle.pixel_size, 65, 0n) < 0, `${label} failed load publication`);
  ok(render() === 0, `${label} render after failed publication`);
  delta(before, [1, 3, 1], "failed load invalidates");
  before = calls();
  ok(load() === 0 && ex.m2r_render_glyph_publish(faceH, oracle.pixel_size, 65, VA_ARENA, ARENA_CAP, 0n) < 0 && render() === 0,
    `${label} render after failed output`);
  delta(before, [1, 2, 2], "failed render consumes pending glyph");
  before = calls();
  ok(load() === 0, `${label} load before fork reset`);
  ex.m2r_invalidate_pending_glyphs();
  ok(render() === 0, `${label} render after fork reset`);
  delta(before, [1, 2, 1], "fork reset invalidates");
  before = calls();
  ok(load() === 0 && ex.m2r_bench_render_batch(faceH, oracle.pixel_size, 103, 1, VA_BENCH, 16384) >= 0 && render() === 0,
    `${label} render after batch`);
  delta(before, [1, 2, 1], "batch invalidates");
  if (ex.m2r_ptr_size() === 8) {
    const full = (code = 65, faceOut = VA_OUT + 160n) =>
      ex.m2r_publish_full_x86_slot(faceH, oracle.pixel_size, code, VA_ARENA, ARENA_CAP, faceOut, VA_OUT + 168n);
    before = calls();
    ok(full() === 0, `${label} publish rendered full glyph`);
    const fullSlot = Buffer.from(readFn(VA_OUT + 168n, 8)).readBigUInt64LE(0);
    const abi = oracle.abi_x86_64;
    const fullBitmap = Buffer.from(readFn(fullSlot, abi.sizeof_FT_GlyphSlotRec))
      .readBigUInt64LE(abi.off_slot_bitmap + abi.off_bitmap_buffer);
    ok(fullBitmap !== 0n, `${label} full bitmap available`);
    const editedByte = readFn(fullBitmap, 1)[0] ^ 255;
    writeFn(fullBitmap, Uint8Array.of(editedByte));
    ok(render() === 0, `${label} render after full publication`);
    delta(before, [0, 1, 1], "full then render reuses private bitmap");
    const meta = Buffer.from(readFn(VA_OUT + 176n, 40));
    ok(Buffer.from(readFn(meta.readBigUInt64LE(24), meta.readUInt32LE(32)))
      .equals(Buffer.from(aGlyph.bitmap.hex, "hex")), `${label} reused bitmap matches native after guest edit`);
    before = calls();
    ok(render() === 0, `${label} render full glyph again`);
    delta(before, [0, 1, 1], "rendered reuse is one use only");
    before = calls();
    ok(full(65, 0n) < 0 && render() === 0, `${label} render after failed full publication`);
    delta(before, [1, 2, 2], "failed full publication cannot be reused");
    before = calls();
    ok(full() === 0, `${label} full before explicit pending clear`);
    ex.m2r_invalidate_pending_glyphs();
    ok(render() === 0, `${label} render after explicit pending clear`);
    delta(before, [1, 2, 2], "explicit clear removes rendered pending glyph");
    before = calls();
    ok(load() === 0 && full(103) === 0 && render() === 0, `${label} render after different full publication`);
    delta(before, [0, 3, 2], "rendered full publication invalidates");
  }

  const doneRc = ex.m2r_done_face(faceH);
  ok(doneRc === 0, `${label} done_face ok (rc=${doneRc})`);
  ok(readFn(faceVa, 24).every((v) => v === 0), `${label} Linux-MM face zeroed`);
  ok(ex.m2r_load_char_publish(faceH, oracle.pixel_size, 65, VA_ARENA, ARENA_CAP, VA_OUT + 16n) === -2,
    `${label} post-free UAF rejected=-2`);
  ok(ex.m2r_done_library(libH) === 0 && ex.m2r_done_library(libH) < 0,
    `${label} normal library close rejects its old handle`);

  /* Leave two real libraries and their loaded faces open at shutdown. No
   * guest publication is permitted during private cleanup. */
  ok(ex.m2r_init_library(VA_OUT + 600n) === 0 && ex.m2r_init_library(VA_OUT + 608n) === 0,
    `${label} cleanup libraries open`);
  const cleanupLibs = [600n, 608n].map(off => Buffer.from(readFn(VA_OUT + off, 8)).readBigUInt64LE(0));
  const cleanupFaces = [];
  for (const [i, lib, arena] of [[0, cleanupLibs[0], VA_ARENA], [1, cleanupLibs[1], VA_SECOND]]) {
    argsB.writeBigUInt64LE(lib, 0); writeFn(VA_ARGS, argsB);
    const out = VA_OUT + 624n + BigInt(i * 16);
    ok(ex.m2r_new_memory_face(VA_ARGS, 42n, arena, 65536, out, out + 8n) === 0,
      `${label} cleanup face ${i + 1} opens`);
    const face = Buffer.from(readFn(out, 8)).readBigUInt64LE(0);
    cleanupFaces.push(face);
    ok(ex.m2r_load_char_publish(face, oracle.pixel_size, 65, arena, 65536, VA_OUT + 664n + BigInt(i * 8)) === 0,
      `${label} cleanup face ${i + 1} loads a glyph`);
  }
  const guestSpans = [[VA_ARENA, 4096], [VA_SECOND, 4096], [VA_OUT, 4096], [VA_ARGS, 32]];
  const guestBefore = guestSpans.map(([va, len]) => Buffer.from(readFn(va, len)));
  const freesBefore = ex.m2r_priv_free_count(), releaseWrites = guardWritesFn();
  let disposed, disposedAgain;
  try {
    disposed = ex.m2r_dispose_private();
    disposedAgain = ex.m2r_dispose_private();
  } finally { releaseWrites(); }
  ok(disposed === ((2 << 16) | 2) && disposedAgain === 0 &&
     ex.m2r_priv_free_count() > freesBefore && ex.m2r_priv_bytes_live() === privateBaseline &&
     ex.m2r_lmm_arena_used() === 0, `${label} disposal releases two libraries and faces, then returns zero`);
  ok(guestSpans.every(([va, len], i) => Buffer.from(readFn(va, len)).equals(guestBefore[i])),
    `${label} disposal leaves guest data unchanged`);
  ok(cleanupFaces.every(face => ex.m2r_done_face(face) < 0) &&
     cleanupLibs.every(lib => ex.m2r_done_library(lib) < 0), `${label} disposed handles are invalid`);
  if (dummyWritesFn) ok(dummyWritesFn() === 0, `${label} zero dummy writes`);
  return { ok: true, privAllocs, lmmAllocs, lmmUsed, benchBytes, benchMedianMs };
}

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 64n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 64, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.mem = new WebAssembly.Memory(opts);
    this.tlbR = 64n;
    this.tlbW = this.tlbR + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbW + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.lastSt = 0;
    this.dummyWrites = 0;
    const dv = this.dv();
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbR) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbW) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.mem.buffer); }
  dv() { return new DataView(this.mem.buffer); }
  mapRange(va, len, { write = true, code = false } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const startOff = this.nextFrame;
    this.nextFrame += BigInt(nPages * 4096);
    this.bytes().fill(0, Number(startOff), Number(startOff) + nPages * 4096);
    const dv = this.dv();
    const CODE_FLAG = 1n << 63n;
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const off = startOff + BigInt(i * 4096);
      this.pages.set(pva, { off, write, code });
      const vpn = pva >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - pva) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbR) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
      if (write) {
        dv.setBigUint64(Number(this.tlbW) + slot * 16, code ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
      } else {
        dv.setBigUint64(Number(this.tlbW) + slot * 16, INVALID_TAG, true);
        dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, 0n, true);
      }
    }
  }
  writeBytes(va, data) {
    const b = this.bytes();
    for (let i = 0; i < data.length; i++) {
      const p = this.pages.get((va + BigInt(i)) & ~PAGE_MASK);
      assert.ok(p, `writeBytes unmapped ${(va + BigInt(i)).toString(16)}`);
      b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)] = data[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    const b = this.bytes();
    for (let i = 0; i < len; i++) {
      const p = this.pages.get((va + BigInt(i)) & ~PAGE_MASK);
      assert.ok(p, `readBytes unmapped ${(va + BigInt(i)).toString(16)}`);
      out[i] = b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)];
    }
    return out;
  }
  forbidWrites() {
    const bytes = this.bytes(), start = Number(this.tlbW), len = DTLB_ENTRIES * 16;
    const saved = bytes.slice(start, start + len), dv = this.dv();
    for (let i = 0; i < DTLB_ENTRIES; i++) dv.setBigUint64(start + i * 16, INVALID_TAG, true);
    return () => bytes.set(saved, start);
  }
  imports() {
    const fail = (n) => () => { throw new Error(`unexpected slow import ${n}`); };
    return {
      kwfex_guestva_backing: { mem: this.mem },
      kwfex_guestva: {
        load_u8: (va) => {
          const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pages.get(pva);
          if (!p) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(p.off) + Number(BigInt.asUintN(64, BigInt(va)) & PAGE_MASK)];
        },
        load_u16: fail("load_u16"), load_u32: fail("load_u32"), load_u64: fail("load_u64"),
        store_u8: () => { this.dummyWrites++; throw new Error("dummy store_u8 forbidden!"); },
        store_u16: fail("store_u16"), store_u32: fail("store_u32"), store_u64: fail("store_u64"),
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbR,
        tlb_w_base: () => this.tlbW,
        tlb_valid: () => 1,
      },
    };
  }
}

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];
const summary = {};
for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawW32, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const mod = new WebAssembly.Module(d.wasm);
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  ok(fnImports.length === 12, `${label} exact 12 imports (got ${fnImports.length})`);
  ok(!WebAssembly.Module.imports(mod).some((i) => i.module === RAW_MEM_MODULE || i.module === BACKING_RAW_MODULE),
    `${label} zero leaked raw imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  ok(ex.m2r_ptr_size() === 4 && ex.m2r_long_size() === 4, `${label} wasm32 ABI ptr=4 long=4`);
  const res = verifyParity(label, ex, (v, n) => h.readBytes(v, n), (v, b) => h.writeBytes(v, b),
    (v, n, opts) => h.mapRange(v, n, opts), () => h.dummyWrites, () => h.forbidWrites());
  summary[label] = { ...res, imports: fnImports.length, dummyWrites: h.dummyWrites };
}

let wasm64Exec = "skipped";
if (w64Path) {
  const rawW64 = readFileSync(w64Path);
  const w64Mod = new WebAssembly.Module(rawW64);
  const w64Imports = WebAssembly.Module.imports(w64Mod);
  const lmm = new Map();
  const backingPages = new Map();
  const roPages = new Set();
  const backBuf = new Uint8Array(4 * 1024 * 1024);
  let nextOff = 0n;
  const ensurePage = (va) => {
    const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
    if (!lmm.has(pva)) {
      lmm.set(pva, nextOff);
      backingPages.set(nextOff, pva);
      nextOff += 4096n;
    }
    return lmm.get(pva);
  };
  const checkSpanWritable = (va, len) => {
    const start = BigInt.asUintN(64, BigInt(va));
    const n = Math.max(0, Number(len));
    if (n === 0) return 0;
    const end = start + BigInt(n);
    let p = start & ~PAGE_MASK;
    while (p < end) {
      if (!lmm.has(p)) return -1;
      if (roPages.has(p)) return -5;
      p += 4096n;
    }
    return 0;
  };
  const mapRange = (va, len) => {
    const n = Math.ceil(len / 4096);
    for (let i = 0; i < n; i++) ensurePage((va & ~PAGE_MASK) + BigInt(i * 4096));
  };
  const readFn = (va, len) => {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = va + BigInt(i);
      out[i] = backBuf[Number(ensurePage(cur & ~PAGE_MASK) + (cur & PAGE_MASK))];
    }
    return out;
  };
  const writeFn = (va, data) => {
    for (let i = 0; i < data.length; i++) {
      const cur = va + BigInt(i);
      backBuf[Number(ensurePage(cur & ~PAGE_MASK) + (cur & PAGE_MASK))] = data[i];
    }
  };
  let w64Inst;
  let w64Reads = 0, w64Writes = 0, forbidGuestWrites = false;
  // Enabled only around selected synchronous calls. Track exact guest spans,
  // including actual backing writes, without treating a shared page as one span.
  let writeTrace = null;
  const traceWrite = (kind, va, bytes, status = 0) => {
    if (writeTrace && bytes > 0) writeTrace.push({ kind, va: BigInt.asUintN(64, BigInt(va)), bytes: Number(bytes), status });
  };
  let onWritePreflight = null;
  let watchedFontBase = 0n, watchedFontBytes = 0, watchedFontPreflights = 0;
  let watchedDescriptorBase = 0n, watchedDescriptorReads = 0;
  const stubImp = {
    kwfex_guestva_raw: {
      preflight_read_span: (va) => {
        if (watchedFontBase && BigInt.asUintN(64, BigInt(va)) === watchedFontBase) watchedFontPreflights++;
        return 0;
      },
      preflight_write_span: (va, len) => {
        if (forbidGuestWrites) throw new Error("guest write preflight during disposal");
        if (onWritePreflight) { const cb = onWritePreflight; onWritePreflight = null; cb(); }
        const status = checkSpanWritable(va, len);
        traceWrite("preflight", va, len, status);
        return status;
      },
      page_slice_read_span: (va, maxB, outOffPtr) => {
        w64Reads++;
        const cur = BigInt.asUintN(64, BigInt(va));
        const pva0 = cur & ~PAGE_MASK;
        const off0 = ensurePage(pva0) + (cur & PAGE_MASK);
        let span = Math.min(Number(maxB), 4096 - Number(cur & PAGE_MASK));
        /* Coalesce up to 16 contiguous pages (64 KiB) matching C2 host contract. */
        let expectedNext = ensurePage(pva0) + 4096n;
        let nextPva = pva0 + 4096n;
        let pages = 1;
        while (span < Number(maxB) && pages < 16) {
          if (!lmm.has(nextPva) || lmm.get(nextPva) !== expectedNext) break;
          const take = Math.min(4096, Number(maxB) - span);
          span += take;
          expectedNext += 4096n;
          nextPva += 4096n;
          pages++;
        }
        if (watchedFontBase && cur >= watchedFontBase &&
            cur < watchedFontBase + BigInt(fontBytes.length)) watchedFontBytes += span;
        if (watchedDescriptorBase && cur === watchedDescriptorBase) watchedDescriptorReads++;
        new DataView(w64Inst.exports.memory.buffer).setBigUint64(Number(outOffPtr), off0, true);
        return span;
      },
      page_slice_write_span: (va, maxB, outOffPtr) => {
        if (forbidGuestWrites) throw new Error("guest write slice during disposal");
        const cur = BigInt.asUintN(64, BigInt(va));
        if (roPages.has(cur & ~PAGE_MASK)) { traceWrite("slice", cur, 1, -5); return -5; }
        w64Writes++;
        const off = ensurePage(cur & ~PAGE_MASK) + (cur & PAGE_MASK);
        new DataView(w64Inst.exports.memory.buffer).setBigUint64(Number(outOffPtr), off, true);
        const bytes = Math.min(Number(maxB), 4096 - Number(cur & PAGE_MASK));
        traceWrite("slice", cur, bytes);
        return bytes;
      },
    },
    kwfex_backing_raw: {
      copy_b2p: (dst, srcOff, n) => {
        new Uint8Array(w64Inst.exports.memory.buffer)
          .set(backBuf.subarray(Number(srcOff), Number(srcOff) + Number(n)), Number(dst));
      },
      copy_p2b: (dstOff, src, n) => {
        if (forbidGuestWrites) throw new Error("guest write during disposal");
        if (writeTrace) {
          let off = BigInt(dstOff), remaining = Number(n);
          while (remaining > 0) {
            const page = off & ~PAGE_MASK, va = backingPages.get(page);
            assert.notEqual(va, undefined, "write trace: unmapped backing page");
            const bytes = Math.min(remaining, 4096 - Number(off & PAGE_MASK));
            traceWrite("copy", va + (off & PAGE_MASK), bytes);
            off += BigInt(bytes); remaining -= bytes;
          }
        }
        backBuf.set(new Uint8Array(w64Inst.exports.memory.buffer)
          .subarray(Number(src), Number(src) + Number(n)), Number(dstOff));
      },
    },
  };
  w64Inst = new WebAssembly.Instance(w64Mod, stubImp);
  const w64Ex = w64Inst.exports;
  ok(w64Ex.m2r_ptr_size() === 8 && w64Ex.m2r_long_size() === 8,
    `wasm64 LP64 runtime ptr=${w64Ex.m2r_ptr_size()} long=${w64Ex.m2r_long_size()}`);
  ok(typeof w64Ex.m2r_get_advances === "function", "wasm64 exports fast advances");
  ok(["m2r_get_glyph_name", "m2r_get_name_index", "m2r_get_char_variant"]
    .every(name => typeof w64Ex[name] === "function"), "wasm64 exports glyph name and variant queries");
  const w64Res = verifyParity("wasm64", w64Ex, readFn, writeFn, mapRange, null, () => {
    forbidGuestWrites = true;
    return () => { forbidGuestWrites = false; };
  });
  /* Measure cold FT_New_Memory_Face vs warm 64-glyph batch page-slice counts! */
  const VA_C = 0x80_a700_0000n, VA_CF = 0x80_a710_0000n, VA_CA = 0x80_a720_0000n;
  for (const va of [VA_C, VA_C + 4096n]) ensurePage(va);
  mapRange(VA_CF, Math.ceil(fontBytes.length / 4096) * 4096);
  mapRange(VA_CA, 4096);
  writeFn(VA_CF, fontBytes);
  w64Reads = 0; w64Writes = 0;
  ok(w64Ex.m2r_init_library(VA_C) === 0, "wasm64 slice-count init ok");
  const libH2 = Buffer.from(readFn(VA_C, 8)).readBigUInt64LE(0);
  const ret2 = Buffer.alloc(24); ret2.writeBigUInt64LE(VA_CF, 0); ret2.writeBigUInt64LE(BigInt(fontBytes.length), 8); ret2.writeBigUInt64LE(1n, 16);
  writeFn(VA_C + 64n, ret2);
  writeFn(VA_C + 96n, Buffer.alloc(16));
  const a2 = Buffer.alloc(32); a2.writeBigUInt64LE(libH2, 0); a2.writeBigUInt64LE(VA_C + 64n, 8); a2.writeBigUInt64LE(VA_C + 96n, 16); a2.writeBigUInt64LE(VA_C + 128n, 24);
  writeFn(VA_C + 160n, a2);
  watchedFontBase = VA_CF;
  watchedDescriptorBase = VA_C + 64n;
  roPages.add(VA_CA);
  ok(w64Ex.m2r_new_memory_face(VA_C + 160n, 1n, VA_CA, 65536, VA_C, VA_C + 8n) === -5,
    "wasm64 blocked face output rejected");
  ok(watchedFontBytes === 0 && watchedFontPreflights === 0 && watchedDescriptorReads === 1,
    "wasm64 blocked face output checked before font authorization or copy");
  watchedDescriptorReads = 0;
  roPages.delete(VA_CA);
  const r0 = w64Reads;
  ok(w64Ex.m2r_new_memory_face(VA_C + 160n, 1n, VA_CA, 65536, VA_C, VA_C + 8n) === 0, "wasm64 slice-count face ok");
  ok(watchedFontBytes === fontBytes.length, "wasm64 font copied exactly once");
  ok(watchedFontPreflights === 1 && watchedDescriptorReads === 1,
    "wasm64 retained span authorized once and descriptor read once");
  watchedFontBase = 0n;
  watchedDescriptorBase = 0n;
  mapRange(VA_CA + 4096n, 65536 - 4096);
  const coldFaceReads = w64Reads - r0;
  const fH2 = Buffer.from(readFn(VA_C, 8)).readBigUInt64LE(0);
  const r1 = w64Reads, w1 = w64Writes;
  ok(w64Ex.m2r_bench_render_batch(fH2, 32, 32, 64, VA_CA, 16384) === w64Res.benchBytes, "wasm64 slice-count batch64 ok");
  const warm64Reads = w64Reads - r1;
  const warm64Writes = w64Writes - w1;
  ok(coldFaceReads > 0 && coldFaceReads <= 24 && warm64Reads === 0 && warm64Writes > 0,
    `coldFaceReads=${coldFaceReads} (coalesced 64K spans vs 191@4K) warm64Reads=${warm64Reads} warm64Writes=${warm64Writes}`);

  /* Sequential multi-glyph read-only slot->bitmap + metrics + COW-RO -5 test
   * on the SAME face_va/slot_va WITHOUT calling m2r_publish_full_x86_slot again! */
  let seq64Bytes = 0;
  if (oracle.abi_x86_64 && oracle.abi_x86_64.off_slot_bitmap !== undefined) {
    const abi = oracle.abi_x86_64;
    const bmBase = abi.off_slot_bitmap;
    const VA_SEQ = 0x80_a800_0000n;
    const SEQ_CAP = 262144;
    mapRange(VA_SEQ, SEQ_CAP);
    const inSeq = (va) => va >= VA_SEQ && va < VA_SEQ + BigInt(SEQ_CAP);
    const oracleByCode = new Map(oracle.glyphs.map((g) => [g.code, g]));
    const readSlotBmp = (slotVa) => {
      const s = Buffer.from(readFn(slotVa, abi.sizeof_FT_GlyphSlotRec));
      return {
        raw: s,
        rows: s.readUInt32LE(bmBase + abi.off_bitmap_rows),
        width: s.readUInt32LE(bmBase + abi.off_bitmap_width),
        pitch: s.readInt32LE(bmBase + abi.off_bitmap_pitch),
        buffer: s.readBigUInt64LE(bmBase + abi.off_bitmap_buffer),
        num_grays: s.readUInt16LE(bmBase + abi.off_bitmap_num_grays),
        pixel_mode: s.readUInt8(bmBase + abi.off_bitmap_pixel_mode),
        palette_mode: s.readUInt8(bmBase + abi.off_bitmap_palette_mode),
        palette: s.readBigUInt64LE(bmBase + abi.off_bitmap_palette),
        bitmap_left: s.readInt32LE(abi.off_slot_bitmap_left),
        bitmap_top: s.readInt32LE(abi.off_slot_bitmap_top),
        mWidth: Number(s.readBigInt64LE(abi.off_slot_metrics + abi.off_metrics_width)),
        mHeight: Number(s.readBigInt64LE(abi.off_slot_metrics + abi.off_metrics_height)),
        mHoriAdv: Number(s.readBigInt64LE(abi.off_slot_metrics + abi.off_metrics_horiAdvance)),
      };
    };

    /* 1. Publish initial full slot ONCE for 'A' (65) */
    ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 200n, VA_C + 208n) === 0,
      "wasm64 seq initial publish_full_x86_slot('A') ok");
    const seqSlotVa = Buffer.from(readFn(VA_C + 208n, 8)).readBigUInt64LE(0);
    const seqFaceVa = Buffer.from(readFn(VA_C + 200n, 8)).readBigUInt64LE(0);
    ok(inSeq(seqSlotVa), "wasm64 seq slot_va inside seq arena");
    const seqSizeVa = verifyFullSize(readFn, oracle, seqFaceVa, oracle.size_metrics, "wasm64 initial size");
    ok(inSeq(seqSizeVa), "wasm64 size lives in the face arena");
    /* Each full request alone supplies the rendered bitmap; no op 4 or
     * guest repair is needed to consume it. Compare every byte to native. */
    for (const g of oracle.glyphs) {
      const before = [0, 1, 2].map(k => w64Ex.m2r_glyph_call_count(k));
      ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, g.code, VA_SEQ, SEQ_CAP,
        VA_C + 200n, VA_C + 208n) === 0, `wasm64 one-call full ${g.code}`);
      ok(before.every((n, k) => w64Ex.m2r_glyph_call_count(k) - n === [0, 1, 1][k]), `wasm64 one-call counts ${g.code}`);
      ok(Buffer.from(readFn(VA_C + 200n, 8)).readBigUInt64LE(0) === seqFaceVa &&
         Buffer.from(readFn(VA_C + 208n, 8)).readBigUInt64LE(0) === seqSlotVa, "wasm64 stable full outputs");
      verifyFullScalars(readFn, oracle, seqFaceVa, seqSlotVa, g, `wasm64 one-call ${g.code}`);
      verifyFullSize(readFn, oracle, seqFaceVa, oracle.size_metrics, `wasm64 one-call ${g.code}`);
      const slot = Buffer.from(readFn(seqSlotVa, abi.sizeof_FT_GlyphSlotRec));
      const bm = abi.off_slot_bitmap;
      const bytes = g.bitmap.rows * Math.abs(g.bitmap.pitch);
      const bitmapVa = slot.readBigUInt64LE(bm + abi.off_bitmap_buffer);
      ok(slot.readUInt32LE(bm + abi.off_bitmap_rows) === g.bitmap.rows &&
         slot.readUInt32LE(bm + abi.off_bitmap_width) === g.bitmap.width &&
         slot.readInt32LE(bm + abi.off_bitmap_pitch) === g.bitmap.pitch &&
         slot.readUInt16LE(bm + abi.off_bitmap_num_grays) === g.bitmap.num_grays &&
         slot.readUInt8(bm + abi.off_bitmap_pixel_mode) === g.bitmap.pixel_mode &&
         slot.readUInt8(bm + abi.off_bitmap_palette_mode) === g.bitmap.palette_mode &&
         slot.readBigUInt64LE(bm + abi.off_bitmap_palette) === 0n &&
         slot.readInt32LE(abi.off_slot_bitmap_left) === g.bitmap.bitmap_left &&
         slot.readInt32LE(abi.off_slot_bitmap_top) === g.bitmap.bitmap_top &&
         Buffer.from(readFn(bitmapVa, bytes)).equals(Buffer.from(g.bitmap.hex, "hex")),
        `wasm64 one-call bitmap native parity ${g.code}`);
    }
    /* Two live faces keep distinct size records and metrics. */
    const VA_OTHER = 0x80_a820_0000n;
    mapRange(VA_OTHER, 65536);
    ok(w64Ex.m2r_new_memory_face(VA_C + 160n, 1n, VA_OTHER, 65536, VA_C + 320n, VA_C + 328n) === 0,
      "wasm64 second size face open");
    const otherH = Buffer.from(readFn(VA_C + 320n, 8)).readBigUInt64LE(0);
    ok(typeof w64Ex.m2r_set_pixel_sizes === "function", "wasm64 size setter exported");
    const unopenedCalls = [0, 1, 2].map(k => w64Ex.m2r_glyph_call_count(k));
    const unopenedWrites = w64Writes, unopenedUsed = w64Ex.m2r_lmm_arena_used();
    ok(w64Ex.m2r_set_pixel_sizes(otherH, oracle.pixel_size, VA_OTHER, 65536) === -2 &&
       [0, 1, 2].every(k => w64Ex.m2r_glyph_call_count(k) === unopenedCalls[k]) &&
       w64Writes === unopenedWrites && w64Ex.m2r_lmm_arena_used() === unopenedUsed,
      "wasm64 size setter requires a published full face");
    ok(w64Ex.m2r_publish_full_x86_slot(otherH, oracle.alternate_pixel_size, 65, VA_OTHER, 65536,
      VA_C + 336n, VA_C + 344n) === 0, "wasm64 second size published");
    const otherFace = Buffer.from(readFn(VA_C + 336n, 8)).readBigUInt64LE(0);
    const otherSize = verifyFullSize(readFn, oracle, otherFace, oracle.alternate_size_metrics, "wasm64 second size");
    ok(otherSize !== seqSizeVa && verifyFullSize(readFn, oracle, seqFaceVa, oracle.size_metrics, "wasm64 first size") === seqSizeVa,
      "wasm64 independent size records");
    /* The same face must set its first requested size and each change, but
     * never repeat FT_Set_Pixel_Sizes for an unchanged size. Every call still
     * loads and renders, publishes, and authorizes its actual output spans. */
    const otherSlot = Buffer.from(readFn(otherFace, abi.sizeof_FT_FaceRec)).readBigUInt64LE(abi.off_face_glyph);
    const nativeA = oracleByCode.get(65);
    const nativePixels = Buffer.from(nativeA.bitmap.hex, "hex");
    const otherCalls = () => [0, 1, 2].map(k => w64Ex.m2r_glyph_call_count(k));
    const publishOther = (px) => w64Ex.m2r_publish_full_x86_slot(otherH, px, 65, VA_OTHER, 65536,
      VA_C + 336n, VA_C + 344n);
    const checkOther = (px) => {
      ok(Buffer.from(readFn(VA_C + 336n, 8)).readBigUInt64LE(0) === otherFace &&
         Buffer.from(readFn(VA_C + 344n, 8)).readBigUInt64LE(0) === otherSlot &&
         verifyFullSize(readFn, oracle, seqFaceVa, oracle.size_metrics, "wasm64 size sequence first face") === seqSizeVa,
        "wasm64 size sequence keeps both faces independent");
      if (px === oracle.pixel_size) {
        ok(verifyFullSize(readFn, oracle, otherFace, oracle.size_metrics, "wasm64 size sequence 32") === otherSize,
          "wasm64 size sequence preserves size address");
        verifyFullScalars(readFn, oracle, otherFace, otherSlot, nativeA, "wasm64 size sequence 32");
      } else {
        const face = Buffer.from(readFn(otherFace, abi.sizeof_FT_FaceRec));
        const size = Buffer.from(readFn(otherSize, abi.sizeof_FT_SizeRec));
        const m = abi.off_size_metrics;
        const scale = Math.round(px * 64 * 65536 / oracle.face_scalars.units_per_EM);
        ok(face.readBigUInt64LE(abi.off_face_size) === otherSize &&
           size.readBigUInt64LE(abi.off_size_face) === otherFace &&
           ["generic_data", "generic_finalizer", "internal"].every(k => size.readBigUInt64LE(abi["off_size_" + k]) === 0n) &&
           ["x_ppem", "y_ppem"].every(k => size.readUInt16LE(m + abi["off_size_" + k]) === px) &&
           ["x_scale", "y_scale"].every(k => Number(size.readBigInt64LE(m + abi["off_size_" + k])) === scale),
          "wasm64 size sequence publishes requested 24px scale");
      }
      const bmp = readSlotBmp(otherSlot);
      const len = bmp.rows * Math.abs(bmp.pitch);
      ok(bmp.rows > 0 && bmp.width > 0 && bmp.pitch >= bmp.width && len > 0 &&
         bmp.buffer >= VA_OTHER && bmp.buffer + BigInt(len) <= VA_OTHER + 65536n &&
         bmp.num_grays === nativeA.bitmap.num_grays && bmp.pixel_mode === nativeA.bitmap.pixel_mode &&
         bmp.palette_mode === nativeA.bitmap.palette_mode && bmp.palette === 0n,
        "wasm64 size sequence bitmap is a valid grayscale arena span");
      const pixels = Buffer.from(readFn(bmp.buffer, len));
      ok(pixels.some(b => b !== 0) && (px === oracle.pixel_size ? pixels.equals(nativePixels) : !pixels.equals(nativePixels)),
        "wasm64 size sequence pixels match native at 32px and change at 24px");
    };
    for (const [px, sizeCalls] of [[32, 1], [32, 0], [24, 1], [32, 1]]) {
      const before = otherCalls();
      ok(publishOther(px) === 0 && otherCalls().every((n, i) => n - before[i] === [sizeCalls, 1, 1][i]),
        `wasm64 size sequence ${px}px call counts`);
      checkOther(px);
    }
    /* A size cache hit cannot bypass write authorization for the public size. */
    const protectedSize = Buffer.from(readFn(otherSize, abi.sizeof_FT_SizeRec));
    const protectedSlot = Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec));
    const protectedUsed = w64Ex.m2r_lmm_arena_used(), protectedWrites = w64Writes;
    let otherCallsBefore = otherCalls();
    roPages.add(otherSize & ~PAGE_MASK);
    ok(publishOther(32) === -5, "wasm64 size cache hit rejects protected size");
    roPages.delete(otherSize & ~PAGE_MASK);
    ok(otherCalls().every((n, i) => n - otherCallsBefore[i] === [0, 1, 1][i]) &&
       w64Writes === protectedWrites && w64Ex.m2r_lmm_arena_used() === protectedUsed &&
       Buffer.from(readFn(otherSize, abi.sizeof_FT_SizeRec)).equals(protectedSize) &&
       Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec)).equals(protectedSlot),
      "wasm64 protected size hit leaves published state unchanged");
    otherCallsBefore = otherCalls();
    ok(publishOther(32) === 0 && otherCalls().every((n, i) => n - otherCallsBefore[i] === 1),
      "wasm64 failed publication forgets the size cache");
    checkOther(32);

    /* The standalone setter changes only the existing public size. The old
     * glyph, bitmap and face remain readable and byte-identical. */
    const oldFace = Buffer.from(readFn(otherFace, abi.sizeof_FT_FaceRec));
    const oldSlot = Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec));
    const oldBmp = readSlotBmp(otherSlot);
    const oldPixels = Buffer.from(readFn(oldBmp.buffer, oldBmp.rows * Math.abs(oldBmp.pitch)));
    ok(otherSize >= VA_OTHER && otherSize + BigInt(abi.sizeof_FT_SizeRec) <= VA_OTHER + 65536n,
      "wasm64 setter size is within the published arena");
    const oldArena = Buffer.from(readFn(VA_OTHER, 65536));
    const sizeOffset = Number(otherSize - VA_OTHER), sizeEnd = sizeOffset + abi.sizeof_FT_SizeRec;
    const setterUsed = w64Ex.m2r_lmm_arena_used(), setterAllocs = w64Ex.m2r_lmm_alloc_count();
    const setOther = (px, arena = VA_OTHER, cap = 65536) =>
      w64Ex.m2r_set_pixel_sizes(otherH, px, arena, cap);
    const checkOldGlyph = () => {
      const arena = Buffer.from(readFn(VA_OTHER, 65536));
      ok(Buffer.from(readFn(otherFace, abi.sizeof_FT_FaceRec)).equals(oldFace) &&
         Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec)).equals(oldSlot) &&
         Buffer.from(readFn(oldBmp.buffer, oldPixels.length)).equals(oldPixels) &&
         arena.subarray(0, sizeOffset).equals(oldArena.subarray(0, sizeOffset)) &&
         arena.subarray(sizeEnd).equals(oldArena.subarray(sizeEnd)) &&
         w64Ex.m2r_lmm_arena_used() === setterUsed && w64Ex.m2r_lmm_alloc_count() === setterAllocs,
        "wasm64 size setter changes only the existing size record");
    };
    for (const [px, expected, sizeCalls] of [
      [oracle.alternate_pixel_size, oracle.alternate_size_metrics, 1],
      [oracle.pixel_size, oracle.size_metrics, 1],
      [oracle.pixel_size, oracle.size_metrics, 0],
    ]) {
      const before = otherCalls();
      ok(setOther(px) === 0 && otherCalls().every((n, i) => n - before[i] === [sizeCalls, 0, 0][i]),
        `wasm64 setter ${px}px does not load or render`);
      ok(verifyFullSize(readFn, oracle, otherFace, expected, `wasm64 setter ${px}px`) === otherSize,
        "wasm64 setter immediately updates the existing size");
      checkOldGlyph();
    }
    for (const px of [1, 65535, oracle.pixel_size]) {
      const before = otherCalls();
      ok(setOther(px) === 0 && otherCalls().every((n, i) => n - before[i] === [1, 0, 0][i]),
        `wasm64 setter accepts ${px}px without loading or rendering`);
      const size = Buffer.from(readFn(otherSize, abi.sizeof_FT_SizeRec));
      ok(["x_ppem", "y_ppem"].every(k => size.readUInt16LE(abi.off_size_metrics + abi["off_size_" + k]) === px),
        `wasm64 setter publishes ${px}px immediately`);
      checkOldGlyph();
    }
    const savedSize = Buffer.from(readFn(otherSize, abi.sizeof_FT_SizeRec));
    for (const [px, arena, cap] of [
      [0, VA_OTHER, 65536], [65536, VA_OTHER, 65536],
      [24, VA_OTHER, 65535], [24, VA_OTHER + 16n, 65520], [24, VA_SEQ, SEQ_CAP],
    ]) {
      const before = otherCalls(), writes = w64Writes;
      ok(setOther(px, arena, cap) === -2 && w64Writes === writes &&
         otherCalls().every((n, i) => n === before[i]) &&
         Buffer.from(readFn(otherSize, abi.sizeof_FT_SizeRec)).equals(savedSize),
        "wasm64 setter rejects invalid ppem or arena without writes");
      checkOldGlyph();
    }
    const beforeProtected = otherCalls(), writesBeforeProtected = w64Writes;
    roPages.add(otherSize & ~PAGE_MASK);
    ok(setOther(oracle.alternate_pixel_size) === -5 && w64Writes === writesBeforeProtected &&
       otherCalls().every((n, i) => n === beforeProtected[i]) &&
       Buffer.from(readFn(otherSize, abi.sizeof_FT_SizeRec)).equals(savedSize),
      "wasm64 setter rejects protected size before mutation");
    roPages.delete(otherSize & ~PAGE_MASK);
    checkOldGlyph();
    for (const [px, expected] of [[oracle.alternate_pixel_size, oracle.alternate_size_metrics],
                                  [oracle.pixel_size, oracle.size_metrics]]) {
      const before = otherCalls();
      ok(setOther(px) === 0 && otherCalls().every((n, i) => n - before[i] === [1, 0, 0][i]) &&
         verifyFullSize(readFn, oracle, otherFace, expected, `wasm64 setter retry ${px}px`) === otherSize,
        "wasm64 setter recovers after unprotect without loading or rendering");
      checkOldGlyph();
    }

    /* Query into a separate output word. A missing character maps to glyph
     * zero successfully; neither query may change the published glyph. */
    const indexOut = VA_C + 512n;
    const allOtherCalls = () => [0, 1, 2, 3, 4].map(k => w64Ex.m2r_glyph_call_count(k));
    const queryIndex = (code) => {
      writeFn(indexOut, Buffer.alloc(8, 0xff));
      ok(w64Ex.m2r_get_char_index(otherH, code, indexOut) === 0, `wasm64 char index ${code}`);
      return Buffer.from(readFn(indexOut, 8)).readBigUInt64LE(0);
    };
    const querySlot = Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec));
    const queryArena = Buffer.from(readFn(VA_OTHER, 65536));
    const queryCalls = allOtherCalls();
    const indexA = Number(queryIndex(65));
    ok(indexA === nativeA.glyph_index && indexA > 0 && queryIndex(0x10ffff) === 0n,
      "wasm64 char index maps A and the missing character");
    const sameNumberCharIndex = Number(queryIndex(indexA));
    ok(sameNumberCharIndex !== indexA &&
       allOtherCalls().every((n, i) => n - queryCalls[i] === [0, 0, 0, 3, 0][i]) &&
       Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec)).equals(querySlot) &&
       Buffer.from(readFn(VA_OTHER, 65536)).equals(queryArena),
      "wasm64 char index queries leave the published arena unchanged");

    /* Reject an output in a live arena and a protected output before writing. */
    const protectedIndexOut = VA_C + 4096n;
    const indexSentinel = Buffer.alloc(8, 0xa5);
    writeFn(protectedIndexOut, indexSentinel);
    const indexWrites = w64Writes, rejectedQueryCalls = allOtherCalls();
    ok(w64Ex.m2r_get_char_index(otherH, 65, otherSize) === -2,
      "wasm64 char index rejects an output in a live arena");
    roPages.add(protectedIndexOut);
    ok(w64Ex.m2r_get_char_index(otherH, 65, protectedIndexOut) === -5,
      "wasm64 char index rejects a protected output");
    roPages.delete(protectedIndexOut);
    ok(w64Writes === indexWrites && allOtherCalls().every((n, i) => n === rejectedQueryCalls[i]) &&
       Buffer.from(readFn(protectedIndexOut, 8)).equals(indexSentinel) &&
       Buffer.from(readFn(VA_OTHER, 65536)).equals(queryArena),
      "wasm64 rejected char index queries leave outputs unchanged");

    /* Op 10 returns two signed x86-64 coordinates. Check all FreeType modes
     * against the direction of A/V kerning without fixing font-specific values. */
    const indexV = Number(queryIndex(86));
    ok(indexV > 0 && indexV !== indexA, "wasm64 kerning uses distinct A/V glyph indices");
    const kernOut = VA_C + 672n, kernCalls = w64Ex.m2r_glyph_call_count(5);
    const kernOtherCalls = allOtherCalls();
    const kernResults = [];
    for (const mode of [0, 1, 2]) {
      writeFn(kernOut, Buffer.alloc(16, 0xa5));
      ok(w64Ex.m2r_get_kerning(otherH, indexA, indexV, mode, kernOut) === 0,
        `wasm64 kerning mode ${mode}`);
      const vector = Buffer.from(readFn(kernOut, 16));
      kernResults.push([vector.readBigInt64LE(0), vector.readBigInt64LE(8)]);
    }
    ok(kernResults.some(([x]) => x < 0n) && kernResults.every(([x, y]) => x <= 0n && y === 0n) &&
       w64Ex.m2r_glyph_call_count(5) === kernCalls + 3 &&
       allOtherCalls().every((n, i) => n === kernOtherCalls[i]) &&
       Buffer.from(readFn(VA_OTHER, 65536)).equals(queryArena),
      "wasm64 kerning has signed horizontal values and preserves the published glyph");

    /* The output straddles a page boundary; a fault on the second page must
     * leave the first half untouched as well. */
    const crossPageKernOut = VA_C + 4096n - 8n;
    const kernSentinel = Buffer.alloc(16, 0x5a);
    writeFn(crossPageKernOut, kernSentinel);
    const kernWrites = w64Writes;
    roPages.add(VA_C + 4096n);
    ok(w64Ex.m2r_get_kerning(otherH, indexA, indexV, 0, crossPageKernOut) === -5,
      "wasm64 kerning rejects a protected second output page");
    roPages.delete(VA_C + 4096n);
    ok(w64Writes === kernWrites && Buffer.from(readFn(crossPageKernOut, 16)).equals(kernSentinel) &&
       Buffer.from(readFn(VA_OTHER, 65536)).equals(queryArena),
      "wasm64 protected kerning output has no partial write");

    const publishIndex = (index) => w64Ex.m2r_publish_full_x86_glyph(
      otherH, oracle.pixel_size, index, VA_OTHER, 65536, VA_C + 336n, VA_C + 344n);
    let indexCalls = allOtherCalls();
    ok(publishIndex(indexA) === 0 &&
       allOtherCalls().every((n, i) => n - indexCalls[i] === [0, 0, 1, 0, 1][i]),
      "wasm64 glyph index loads and renders A");
    verifyFullScalars(readFn, oracle, otherFace, otherSlot, nativeA, "wasm64 indexed A");
    const indexedA = readSlotBmp(otherSlot);
    ok(Buffer.from(readFn(indexedA.buffer, indexedA.rows * Math.abs(indexedA.pitch))).equals(oldPixels),
      "wasm64 indexed A pixels match the character publication");

    /* Fast advances use the current size without publishing a glyph. The
     * public ABI stores each FT_Fixed as an eight-byte LP64 signed value. */
    const advanceOut = VA_C + 2048n, singleOut = VA_C + 1536n;
    const advanceCalls = () => w64Ex.m2r_glyph_call_count(17);
    const advances = (start, count, flags, out) => w64Ex.m2r_get_advances(otherH, start, count, flags, out);
    const advanceSlot = Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec));
    const advanceArena = Buffer.from(readFn(VA_OTHER, 65536));
    const beforeAdvances = advanceCalls();
    writeFn(advanceOut, Buffer.alloc(256 * 8, 0xa5));
    ok(advances(indexA, 256, 2 /* FT_LOAD_NO_HINTING */, advanceOut) === 0 &&
       advanceCalls() === beforeAdvances + 1, "wasm64 fast advances accepts 256 glyphs");
    const batch = Buffer.from(readFn(advanceOut, 256 * 8));
    ok(batch.readBigInt64LE(0) === BigInt(nativeA.linearHoriAdvance),
      "wasm64 fast advance A matches native linear advance");
    for (let i = 0; i < 256; ++i) {
      writeFn(singleOut, Buffer.alloc(16, 0xa5));
      const status = advances(indexA + i, 1, 2, singleOut);
      const single = Buffer.from(readFn(singleOut, 16));
      ok(status === 0 && single.readBigInt64LE(0) === batch.readBigInt64LE(i * 8) &&
         single.subarray(8).equals(Buffer.alloc(8, 0xa5)),
        `wasm64 fast advance ${i} matches the batch`);
    }
    ok(advanceCalls() === beforeAdvances + 257 &&
       Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec)).equals(advanceSlot) &&
       Buffer.from(readFn(VA_OTHER, 65536)).equals(advanceArena),
      "wasm64 fast advances count native calls and preserve the published slot");

    const advanceSentinel = Buffer.alloc(32, 0x5a);
    writeFn(advanceOut, advanceSentinel);
    const invalidAdvanceBefore = advanceCalls();
    for (const [start, count, flags] of [[indexA, 0, 2], [indexA, 257, 2],
      [indexA, 4, 4], [indexA, 4, 0x80000000]]) {
      ok(advances(start, count, flags, advanceOut) !== 0 &&
         Buffer.from(readFn(advanceOut, 32)).equals(advanceSentinel),
        "wasm64 rejects invalid advances without writing");
    }
    ok(advances(indexA, 4, 2, advanceOut + 1n) !== 0 &&
       advanceCalls() === invalidAdvanceBefore &&
       Buffer.from(readFn(advanceOut, 32)).equals(advanceSentinel),
      "wasm64 rejects invalid advances before calling FreeType");
    ok(advances(0xffffffff, 2, 2, advanceOut) !== 0 &&
       advanceCalls() === invalidAdvanceBefore + 1 &&
       Buffer.from(readFn(advanceOut, 32)).equals(advanceSentinel),
      "wasm64 native invalid glyph range leaves output unchanged");
    const advanceBefore = advanceCalls();
    ok(advances(indexA, 4, 0 /* FT_LOAD_DEFAULT */, advanceOut) === 7 /* FT_Err_Unimplemented_Feature */ &&
       advanceCalls() === advanceBefore + 1 &&
       Buffer.from(readFn(advanceOut, 32)).equals(advanceSentinel) &&
       Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec)).equals(advanceSlot) &&
       Buffer.from(readFn(VA_OTHER, 65536)).equals(advanceArena),
      "wasm64 default advances returns the native fast-only error without modifying the slot");

    const crossAdvance = VA_C + 4096n - 16n;
    writeFn(crossAdvance, advanceSentinel);
    const advanceWrites = w64Writes, faultAdvanceBefore = advanceCalls();
    roPages.add(VA_C + 4096n);
    const advanceFault = advances(indexA, 4, 2, crossAdvance);
    roPages.delete(VA_C + 4096n);
    ok(advanceFault === -5 && w64Writes === advanceWrites && advanceCalls() === faultAdvanceBefore &&
       Buffer.from(readFn(crossAdvance, 32)).equals(advanceSentinel) &&
       Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec)).equals(advanceSlot) &&
       Buffer.from(readFn(VA_OTHER, 65536)).equals(advanceArena),
      "wasm64 protected second advances page leaves output and slot unchanged");

    /* DejaVu Sans has an A glyph name and no variation selector mapping.
     * Exercise the public exports directly on the same sized, published face. */
    const nameOut = VA_C + 1536n, nameIn = VA_C + 1792n;
    const nameIndexOut = VA_C + 1408n, variantOut = VA_C + 1412n;
    const nameCalls = () => [18, 19, 20].map(k => w64Ex.m2r_glyph_call_count(k));
    const beforeNames = nameCalls();
    const expectedName = Buffer.alloc(256);
    expectedName[0] = 65;
    writeFn(nameOut, Buffer.alloc(256, 0xa5));
    ok(w64Ex.m2r_get_glyph_name(otherH, indexA, nameOut) === 0 &&
       Buffer.from(readFn(nameOut, 256)).equals(expectedName),
      "wasm64 A glyph name is NUL terminated and zero padded to 256 bytes");
    writeFn(nameIn, Buffer.from("A\0"));
    writeFn(nameIndexOut, Buffer.alloc(8, 0xa5));
    ok(w64Ex.m2r_get_name_index(otherH, nameIn, 2, nameIndexOut) === 0 &&
       Buffer.from(readFn(nameIndexOut, 4)).readUInt32LE(0) === indexA &&
       Buffer.from(readFn(variantOut, 4)).equals(Buffer.alloc(4, 0xa5)),
      "wasm64 glyph name round trips to A");
    const missingName = Buffer.from("kwfex_missing_glyph_name\0");
    writeFn(nameIn, missingName);
    ok(w64Ex.m2r_get_name_index(otherH, nameIn, missingName.length, nameIndexOut) === 0 &&
       Buffer.from(readFn(nameIndexOut, 4)).readUInt32LE(0) === 0,
      "wasm64 missing glyph name maps to zero");
    const longestName = Buffer.alloc(256, 0x78);
    longestName[255] = 0;
    writeFn(nameIn, longestName);
    ok(w64Ex.m2r_get_name_index(otherH, nameIn, 256, nameIndexOut) === 0 &&
       Buffer.from(readFn(nameIndexOut, 4)).readUInt32LE(0) === 0,
      "wasm64 accepts a 256-byte NUL-terminated missing name");
    writeFn(variantOut, Buffer.alloc(8, 0xa5));
    ok(w64Ex.m2r_get_char_variant(otherH, 65, 0xfe0f, variantOut) === 0 &&
       Buffer.from(readFn(variantOut, 4)).readUInt32LE(0) === 0 &&
       Buffer.from(readFn(variantOut + 4n, 4)).equals(Buffer.alloc(4, 0xa5)),
      "wasm64 unmapped variation selector returns zero");
    ok(nameCalls().every((n, i) => n === beforeNames[i] + [1, 3, 1][i]) &&
       Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec)).equals(advanceSlot) &&
       Buffer.from(readFn(VA_OTHER, 65536)).equals(advanceArena),
      "wasm64 name and variant queries count native calls without changing the published slot");

    const nameSentinel = Buffer.alloc(256, 0x5a);
    writeFn(nameOut, nameSentinel);
    const invalidNameCalls = nameCalls();
    ok(w64Ex.m2r_get_glyph_name(otherH, 0xffffffff, nameOut) !== 0 &&
       nameCalls()[0] === invalidNameCalls[0] + 1 &&
       Buffer.from(readFn(nameOut, 256)).equals(nameSentinel),
      "wasm64 invalid glyph name leaves output unchanged");
    writeFn(nameIndexOut, Buffer.alloc(4, 0x5a));
    for (const [bytes, length] of [[Buffer.from("A"), 1], [Buffer.from([65, 0, 66, 0]), 4],
      [Buffer.from("A\0"), 0], [Buffer.from("A\0"), 257]]) {
      writeFn(nameIn, bytes);
      ok(w64Ex.m2r_get_name_index(otherH, nameIn, length, nameIndexOut) !== 0 &&
         Buffer.from(readFn(nameIndexOut, 4)).equals(Buffer.alloc(4, 0x5a)),
        "wasm64 rejects malformed name input without writing");
    }
    ok(nameCalls()[1] === invalidNameCalls[1], "wasm64 malformed names do not reach FreeType");
    const crossName = VA_C + 4096n - 128n;
    writeFn(crossName, nameSentinel);
    writeFn(nameIn, Buffer.from("A\0"));
    const faultNameCalls = nameCalls(), faultNameWrites = w64Writes;
    roPages.add(VA_C + 4096n);
    const nameFault = w64Ex.m2r_get_glyph_name(otherH, indexA, crossName);
    const indexFault = w64Ex.m2r_get_name_index(otherH, nameIn, 2, VA_C + 4096n);
    const variantFault = w64Ex.m2r_get_char_variant(otherH, 65, 0xfe0f, VA_C + 4100n);
    roPages.delete(VA_C + 4096n);
    ok(nameFault !== 0 && indexFault !== 0 && variantFault !== 0 &&
       w64Writes === faultNameWrites && nameCalls().every((n, i) => n === faultNameCalls[i]) &&
       Buffer.from(readFn(crossName, 256)).equals(nameSentinel) &&
       Buffer.from(readFn(otherSlot, abi.sizeof_FT_GlyphSlotRec)).equals(advanceSlot) &&
       Buffer.from(readFn(VA_OTHER, 65536)).equals(advanceArena),
      "wasm64 protected name and variant outputs have no partial writes or slot changes");

    /* The same numeric value is now a character code. It must load the
     * mapped character, rather than reuse the indexed A bitmap for op 4. */
    indexCalls = allOtherCalls();
    ok(w64Ex.m2r_render_glyph_publish(otherH, oracle.pixel_size, indexA, VA_OTHER, 65536, VA_C + 640n) === 0 &&
       allOtherCalls().every((n, i) => n - indexCalls[i] === [0, 1, 1, 0, 0][i]) &&
       readSlotBmp(otherSlot).raw.readUInt32LE(abi.off_slot_glyph_index) === sameNumberCharIndex,
      "wasm64 op 4 does not reuse an indexed glyph as a character");

    const numGlyphs = Number(Buffer.from(readFn(otherFace, abi.sizeof_FT_FaceRec)).readBigInt64LE(abi.off_face_num_glyphs));
    const beforeBadIndex = Buffer.from(readFn(VA_OTHER, 65536));
    const badIndexUsed = w64Ex.m2r_lmm_arena_used(), badIndexWrites = w64Writes;
    indexCalls = allOtherCalls();
    ok(numGlyphs > 0 && numGlyphs <= 0xffffffff && publishIndex(numGlyphs) < 0 &&
       allOtherCalls().every((n, i) => n === indexCalls[i]) && w64Writes === badIndexWrites &&
       w64Ex.m2r_lmm_arena_used() === badIndexUsed &&
       Buffer.from(readFn(VA_OTHER, 65536)).equals(beforeBadIndex),
      "wasm64 rejects the first out-of-range glyph index before loading or writing");
    indexCalls = allOtherCalls();
    ok(publishIndex(0) === 0 &&
       allOtherCalls().every((n, i) => n - indexCalls[i] === [1, 0, 1, 0, 1][i]) &&
       readSlotBmp(otherSlot).raw.readUInt32LE(abi.off_slot_glyph_index) === 0,
      "wasm64 missing character glyph zero loads and renders");
    ok(w64Ex.m2r_done_face(otherH) === 0, "wasm64 second size face close");
    /* Both update paths must recheck the size and publish the current scale.
     * A protected size must reject before touching the slot or cursor. */
    const sizeBefore = Buffer.from(readFn(seqSizeVa, abi.sizeof_FT_SizeRec));
    const slotSizeBefore = Buffer.from(readFn(seqSlotVa, abi.sizeof_FT_GlyphSlotRec));
    const sizeUsed = w64Ex.m2r_lmm_arena_used(), sizeWrites = w64Writes;
    roPages.add(seqSizeVa & ~PAGE_MASK);
    ok(w64Ex.m2r_load_char_publish(fH2, oracle.alternate_pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 216n) === -5,
      "wasm64 protected size rejects load");
    roPages.delete(seqSizeVa & ~PAGE_MASK);
    ok(w64Writes === sizeWrites && w64Ex.m2r_lmm_arena_used() === sizeUsed &&
       Buffer.from(readFn(seqSizeVa, abi.sizeof_FT_SizeRec)).equals(sizeBefore) &&
       Buffer.from(readFn(seqSlotVa, abi.sizeof_FT_GlyphSlotRec)).equals(slotSizeBefore),
      "wasm64 protected size leaves published state unchanged");
    ok(w64Ex.m2r_load_char_publish(fH2, oracle.alternate_pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 216n) === 0 &&
       verifyFullSize(readFn, oracle, seqFaceVa, oracle.alternate_size_metrics, "wasm64 load size") === seqSizeVa,
      "wasm64 load updates stable size");
    ok(w64Ex.m2r_render_glyph_publish(fH2, oracle.pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 240n) === 0 &&
       verifyFullSize(readFn, oracle, seqFaceVa, oracle.size_metrics, "wasm64 render size") === seqSizeVa,
      "wasm64 render updates stable size");
    /* The host can reenter on a preflight import. A nested operation must
     * neither render nor close the face while the outer load is publishing. */
    const pubCalls = () => [0, 1, 2].map(k => w64Ex.m2r_glyph_call_count(k));
    let nestedRc;
    let countBefore = pubCalls();
    onWritePreflight = () => {
      nestedRc = w64Ex.m2r_render_glyph_publish(fH2, oracle.pixel_size, 103, VA_SEQ, SEQ_CAP, VA_C + 240n);
    };
    ok(w64Ex.m2r_load_char_publish(fH2, oracle.pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 216n) === 0 &&
       nestedRc === -2 && w64Ex.m2r_render_glyph_publish(fH2, oracle.pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 240n) === 0,
      "wasm64 reentrant render rejected");
    ok(pubCalls().every((n, i) => n - countBefore[i] === [0, 1, 1][i]), "wasm64 reentry does not change glyph");
    countBefore = pubCalls();
    onWritePreflight = () => w64Ex.m2r_invalidate_pending_glyphs();
    ok(w64Ex.m2r_load_char_publish(fH2, oracle.pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 216n) === 0 &&
       w64Ex.m2r_render_glyph_publish(fH2, oracle.pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 240n) === 0,
      "wasm64 reset during publication");
    ok(pubCalls().every((n, i) => n - countBefore[i] === [1, 2, 1][i]), "wasm64 reset prevents pending publication");
    const faceBytes = () => Buffer.from(readFn(seqFaceVa, abi.sizeof_FT_FaceRec));
    const faceBefore = faceBytes();
    const famVa = faceBefore.readBigUInt64LE(abi.off_face_family_name);
    const styVa = faceBefore.readBigUInt64LE(abi.off_face_style_name);
    const slotBefore = Buffer.from(readFn(seqSlotVa, abi.sizeof_FT_GlyphSlotRec));
    const usedBefore = w64Ex.m2r_lmm_arena_used(), writesBefore = w64Writes;
    const outBefore = Buffer.from(readFn(VA_C + 200n, 16));
    const minBefore = Buffer.from(readFn(VA_SEQ, 24));
    for (const [faceOut, slotOut] of [[VA_C + 200n, VA_C + 200n],
      [VA_C + 200n, VA_C + 204n], [VA_SEQ + 16n, VA_C + 208n]]) {
      ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, 103, VA_SEQ, SEQ_CAP, faceOut, slotOut) === -2,
        "wasm64 aliased full outputs rejected");
    }
    const crossOut = VA_C + 4092n;
    writeFn(crossOut, Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8));
    roPages.add(VA_C + 4096n);
    ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, 103, VA_SEQ, SEQ_CAP, crossOut, VA_C + 208n) === -5,
      "wasm64 cross-page full output rejected");
    roPages.delete(VA_C + 4096n);
    ok(w64Writes === writesBefore && w64Ex.m2r_lmm_arena_used() === usedBefore &&
       faceBytes().equals(faceBefore) && Buffer.from(readFn(seqSlotVa, abi.sizeof_FT_GlyphSlotRec)).equals(slotBefore) &&
       Buffer.from(readFn(VA_C + 200n, 16)).equals(outBefore) && Buffer.from(readFn(VA_SEQ, 24)).equals(minBefore) &&
       Buffer.from(readFn(crossOut, 8)).equals(Buffer.from([1, 2, 3, 4, 5, 6, 7, 8])),
      "wasm64 failed full outputs leave all published bytes and cursor unchanged");
    roPages.add(seqSlotVa & ~PAGE_MASK);
    ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, 103, VA_SEQ, SEQ_CAP, VA_C + 200n, VA_C + 208n) === -5,
      "wasm64 repeated full publication rejects protected slot");
    roPages.delete(seqSlotVa & ~PAGE_MASK);
    ok(w64Writes === writesBefore && w64Ex.m2r_lmm_arena_used() === usedBefore &&
       faceBytes().equals(faceBefore) && Buffer.from(readFn(seqSlotVa, abi.sizeof_FT_GlyphSlotRec)).equals(slotBefore),
      "wasm64 failed full publication leaves face, slot and cursor unchanged");
    const assertStable = () => {
      const b = faceBytes();
      ok(Buffer.from(readFn(VA_C + 200n, 8)).readBigUInt64LE(0) === seqFaceVa &&
         Buffer.from(readFn(VA_C + 208n, 8)).readBigUInt64LE(0) === seqSlotVa &&
         b.readBigUInt64LE(abi.off_face_family_name) === famVa &&
         b.readBigUInt64LE(abi.off_face_style_name) === styVa,
        "wasm64 full face, slot and strings retain their addresses");
    };
    ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, 103, VA_SEQ, SEQ_CAP, VA_C + 200n, VA_C + 208n) === 0,
      "wasm64 republish full glyph in same arena");
    assertStable();
    const VA_ALT = 0x80_a810_0000n;
    mapRange(VA_ALT, 65536);
    ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, 65, VA_ALT, 65536, VA_C + 200n, VA_C + 208n) === 0 &&
       Buffer.from(readFn(VA_C + 200n, 8)).readBigUInt64LE(0) >= VA_ALT &&
       Buffer.from(readFn(VA_C + 200n, 8)).readBigUInt64LE(0) < VA_ALT + 65536n,
      "wasm64 alternate arena gets a separately authorized full face");
    ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 200n, VA_C + 208n) === 0,
      "wasm64 return to original arena");
    assertStable();
    const cycleGlyphs = [65, 103, 87, 64];
    const cycle = () => {
      for (const code of cycleGlyphs) {
        ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, code, VA_SEQ, SEQ_CAP, VA_C + 200n, VA_C + 208n) === 0 &&
           w64Ex.m2r_render_glyph_publish(fH2, oracle.pixel_size, code, VA_SEQ, SEQ_CAP, VA_C + 240n) === 0,
          `wasm64 alternating full/render publication for ${code}`);
      }
    };
    /* Warm both banks for every size, then prove repeated publication does
     * not advance the arena or allocate additional guest buffers. */
    cycle();
    cycle();
    const boundedUsed = w64Ex.m2r_lmm_arena_used();
    const boundedAllocs = w64Ex.m2r_lmm_alloc_count();
    for (let round = 0; round < 24; round++) {
      cycle();
      ok(w64Ex.m2r_lmm_arena_used() === boundedUsed && w64Ex.m2r_lmm_alloc_count() === boundedAllocs,
        "wasm64 repeated full/render publication has bounded arena usage");
    }
    ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 200n, VA_C + 208n) === 0,
      "wasm64 restore glyph A in stable slot");
    assertStable();
    /* Compact op3 views and the full slot must not overwrite the previous
     * compact image while publishing the next one. */
    ok(w64Ex.m2r_load_char_publish(fH2, oracle.pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 216n) === 0,
      "wasm64 compact A published");
    const compactVa = Buffer.from(readFn(VA_C + 216n, 8)).readBigUInt64LE(0);
    const compactSlot = Buffer.from(readFn(compactVa, 88));
    const compactOlVa = compactSlot.readBigUInt64LE(80);
    const compactOl = Buffer.from(readFn(compactOlVa, 32));
    const nPts = compactOl.readUInt16LE(2), nCnt = compactOl.readUInt16LE(0);
    const snapshots = [[compactVa, 88], [compactOlVa, 32],
      [compactOl.readBigUInt64LE(8), nPts * 16],
      [compactOl.readBigUInt64LE(16), nPts],
      [compactOl.readBigUInt64LE(24), nCnt * 2]]
      .filter(([, len]) => len > 0)
      .map(([va, len]) => [va, Buffer.from(readFn(va, len))]);
    const checkSnapshots = () => {
      for (const [va, bytes] of snapshots)
        ok(Buffer.from(readFn(va, bytes.length)).equals(bytes), "wasm64 previous compact image unchanged");
    };
    const compactUsed = w64Ex.m2r_lmm_arena_used(), compactWrites = w64Writes;
    roPages.add(VA_C);
    ok(w64Ex.m2r_load_char_publish(fH2, oracle.pixel_size, 103, VA_SEQ, SEQ_CAP, VA_C + 216n) === -5,
      "wasm64 compact publication rejects protected output");
    roPages.delete(VA_C);
    ok(w64Writes === compactWrites && w64Ex.m2r_lmm_arena_used() === compactUsed,
      "wasm64 compact fault leaves cursor and guest writes unchanged");
    checkSnapshots();
    ok(w64Ex.m2r_load_char_publish(fH2, oracle.pixel_size, 103, VA_SEQ, SEQ_CAP, VA_C + 216n) === 0,
      "wasm64 compact g published");
    checkSnapshots();
    const compactCycle = () => {
      for (const code of cycleGlyphs) {
        ok(w64Ex.m2r_load_char_publish(fH2, oracle.pixel_size, code, VA_SEQ, SEQ_CAP, VA_C + 216n) === 0 &&
           w64Ex.m2r_render_glyph_publish(fH2, oracle.pixel_size, code, VA_SEQ, SEQ_CAP, VA_C + 240n) === 0,
          `wasm64 compact load/render ${code}`);
      }
    };
    compactCycle();
    compactCycle();
    const compactBound = w64Ex.m2r_lmm_arena_used(), compactAllocs = w64Ex.m2r_lmm_alloc_count();
    for (let round = 0; round < 24; round++) {
      compactCycle();
      ok(w64Ex.m2r_lmm_arena_used() === compactBound && w64Ex.m2r_lmm_alloc_count() === compactAllocs,
        "wasm64 repeated compact load/render has bounded arena usage");
    }
    ok(w64Ex.m2r_publish_full_x86_slot(fH2, oracle.pixel_size, 65, VA_SEQ, SEQ_CAP, VA_C + 200n, VA_C + 208n) === 0,
      "wasm64 restore glyph A after compact cycle");
    assertStable();
    const slA = readSlotBmp(seqSlotVa);
    const lenA = slA.rows * Math.abs(slA.pitch);
    const bmpSnapA = Buffer.from(readFn(slA.buffer, lenA));

    /* 2. Flip slot_va page COW-RO (-5) right before glyph #2 ('g'):
     *    0 guest writes, slot_va & glyph #1 bitmap buffer 100% intact! */
    const gG = oracleByCode.get(103);
    const slotPage = seqSlotVa & ~PAGE_MASK;
    roPages.add(slotPage);
    const writesBeforeRo = w64Writes;
    ok(w64Ex.m2r_render_glyph_publish(fH2, oracle.pixel_size, gG.code, VA_SEQ, SEQ_CAP, VA_C + 240n) === -5,
      "wasm64 seq COW-RO slot_va page aborted with -5");
    ok(w64Writes === writesBeforeRo, "wasm64 seq COW-RO slot_va performed 0 guest writes");
    ok(Buffer.from(readFn(seqSlotVa, abi.sizeof_FT_GlyphSlotRec)).equals(slA.raw),
      "wasm64 seq COW-RO slot_va 0 bytes mutated (glyph 'A' intact)");
    ok(Buffer.from(readFn(slA.buffer, lenA)).equals(bmpSnapA),
      "wasm64 seq COW-RO bitmap buffer 0 bytes mutated (glyph 'A' intact)");
    roPages.delete(slotPage);

    /* Idempotent retry after unprotecting succeeds with exact glyph 'g' SHA-256! */
    ok(w64Ex.m2r_render_glyph_publish(fH2, oracle.pixel_size, gG.code, VA_SEQ, SEQ_CAP, VA_C + 240n) === 0,
      "wasm64 seq COW-RO retry render('g') ok");
    const slGRetry = readSlotBmp(seqSlotVa);
    const expG = Buffer.from(gG.bitmap.hex, "hex");
    ok(slGRetry.palette === 0n && inSeq(slGRetry.buffer) &&
       slGRetry.rows === gG.bitmap.rows && slGRetry.width === gG.bitmap.width &&
       slGRetry.pitch === gG.bitmap.pitch && slGRetry.num_grays === gG.bitmap.num_grays &&
       slGRetry.pixel_mode === gG.bitmap.pixel_mode &&
       slGRetry.bitmap_left === gG.bitmap.bitmap_left && slGRetry.bitmap_top === gG.bitmap.bitmap_top &&
       slGRetry.mWidth === gG.metrics.width && slGRetry.mHeight === gG.metrics.height &&
       slGRetry.mHoriAdv === gG.metrics.horiAdvance &&
       createHash("sha256").update(readFn(slGRetry.buffer, expG.length)).digest("hex") ===
         createHash("sha256").update(expG).digest("hex"),
      "wasm64 seq COW-RO retry read-only slot->bitmap & metrics match 'g' exact");

    /* 3. Sequential ['A','B','W','g','@'] via load_char + render_glyph ONLY (no re-publish!) */
    for (const code of [65, 66, 87, 103, 64]) {
      ok(w64Ex.m2r_load_char_publish(fH2, oracle.pixel_size, code, VA_SEQ, SEQ_CAP, VA_C + 216n) === 0,
        `wasm64 seq load_char(${code}) ok`);
      if (oracleByCode.has(code))
        verifyFullScalars(readFn, oracle, seqFaceVa, seqSlotVa, oracleByCode.get(code), `wasm64 load ${code}`);
      ok(w64Ex.m2r_render_glyph_publish(fH2, oracle.pixel_size, code, VA_SEQ, SEQ_CAP, VA_C + 240n) === 0,
        `wasm64 seq render_glyph(${code}) ok`);
      if (oracleByCode.has(code))
        verifyFullScalars(readFn, oracle, seqFaceVa, seqSlotVa, oracleByCode.get(code), `wasm64 render ${code}`);
      const mb = Buffer.from(readFn(VA_C + 240n, 40));
      const sl = readSlotBmp(seqSlotVa);
      ok(sl.palette === 0n && sl.buffer === mb.readBigUInt64LE(24) &&
         sl.width === mb.readUInt32LE(0) && sl.rows === mb.readUInt32LE(4) &&
         sl.pitch === mb.readInt32LE(8) && sl.bitmap_left === mb.readInt32LE(12) &&
         sl.bitmap_top === mb.readInt32LE(16) && sl.pixel_mode === mb.readUInt32LE(20),
        `wasm64 seq read-only slot->bitmap synced with meta for code=${code}`);
      const og = oracleByCode.get(code);
      if (og) {
        const expB = Buffer.from(og.bitmap.hex, "hex");
        ok(sl.mWidth === og.metrics.width && sl.mHeight === og.metrics.height &&
           sl.mHoriAdv === og.metrics.horiAdvance &&
           sl.num_grays === og.bitmap.num_grays &&
           createHash("sha256").update(readFn(sl.buffer, expB.length)).digest("hex") ===
             createHash("sha256").update(expB).digest("hex"),
          `wasm64 seq oracle exact match for '${og.char}'`);
      }
    }

    /* 4. Full 64-glyph sequence (ASCII 32..95) on the SAME slot_va without re-publish! */
    for (let code = 32; code < 96; code++) {
      ok(w64Ex.m2r_load_char_publish(fH2, 32, code, VA_SEQ, SEQ_CAP, VA_C + 216n) === 0,
        `wasm64 seq64 load(${code}) ok`);
      ok(w64Ex.m2r_render_glyph_publish(fH2, 32, code, VA_SEQ, SEQ_CAP, VA_C + 240n) === 0,
        `wasm64 seq64 render(${code}) ok`);
      const mb = Buffer.from(readFn(VA_C + 240n, 40));
      const mBufVa = mb.readBigUInt64LE(24);
      const mByteLen = mb.readUInt32LE(32);
      const sl = readSlotBmp(seqSlotVa);
      ok(sl.palette === 0n && sl.buffer === mBufVa &&
         (mByteLen === 0 ? sl.buffer === 0n : inSeq(sl.buffer)) &&
         sl.width === mb.readUInt32LE(0) && sl.rows === mb.readUInt32LE(4) &&
         sl.pitch === mb.readInt32LE(8) && sl.bitmap_left === mb.readInt32LE(12) &&
         sl.bitmap_top === mb.readInt32LE(16) && sl.pixel_mode === mb.readUInt32LE(20),
        `wasm64 seq64 read-only slot->bitmap exact for code=${code}`);
      seq64Bytes += mByteLen;
    }
    ok(seq64Bytes === w64Res.benchBytes, `wasm64 seq64 bytes=${seq64Bytes} == benchBytes ${w64Res.benchBytes}`);
  }

  ok(w64Ex.m2r_done_face(fH2) === 0, "wasm64 slice-count done_face ok");
  if (oracle.abi_x86_64 && oracle.abi_x86_64.off_slot_bitmap !== undefined) {
    const abi = oracle.abi_x86_64, freshArena = 0x80_a830_0000n;
    mapRange(freshArena, 65536);
    const calls = () => [0, 1, 2, 3, 4, 5].map(k => w64Ex.m2r_glyph_call_count(k));
    const readWord = (va) => Buffer.from(readFn(va, 8)).readBigUInt64LE(0);
    const openFace = (lib) => {
      const args = Buffer.from(a2);
      args.writeBigUInt64LE(lib, 0);
      writeFn(VA_C + 160n, args);
      ok(w64Ex.m2r_new_memory_face(VA_C + 160n, 1n, freshArena, 65536, VA_C + 752n, VA_C + 760n) === 0,
        "wasm64 open lifecycle face");
      return readWord(VA_C + 752n);
    };
    const freshH = openFace(libH2);
    ok(w64Ex.m2r_done_library(libH2) < 0, "wasm64 library refuses close with a live face");
    const beforePublish = calls();
    ok(w64Ex.m2r_publish_new_x86_face(freshH, freshArena, 65536, VA_C + 768n, VA_C + 776n) === 0 &&
       calls().every((n, i) => n === beforePublish[i]),
      "wasm64 publish new face without setting size, loading or rendering");
    const freshFace = readWord(VA_C + 768n), freshSlot = readWord(VA_C + 776n);
    const face = Buffer.from(readFn(freshFace, abi.sizeof_FT_FaceRec));
    const freshSize = face.readBigUInt64LE(abi.off_face_size);
    const slot = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
    const size = Buffer.from(readFn(freshSize, abi.sizeof_FT_SizeRec));
    const bm = abi.off_slot_bitmap;
    ok(freshFace >= freshArena && freshFace < freshArena + 65536n &&
       freshSlot >= freshArena && freshSlot < freshArena + 65536n &&
       freshSize >= freshArena && freshSize < freshArena + 65536n &&
       face.readBigUInt64LE(abi.off_face_glyph) === freshSlot &&
       slot.readBigUInt64LE(abi.off_slot_face) === freshFace &&
       size.readBigUInt64LE(abi.off_size_face) === freshFace &&
       size.readUInt16LE(abi.off_size_metrics + abi.off_size_x_ppem) === 0 &&
       size.readUInt16LE(abi.off_size_metrics + abi.off_size_y_ppem) === 0 &&
       slot.readUInt32LE(abi.off_slot_glyph_index) === 0 && slot.readUInt32LE(abi.off_slot_format) === 0 &&
       slot.readUInt32LE(bm + abi.off_bitmap_rows) === 0 && slot.readUInt32LE(bm + abi.off_bitmap_width) === 0 &&
       slot.readBigUInt64LE(bm + abi.off_bitmap_buffer) === 0n,
      "wasm64 new face publishes empty linked face, size and slot");
    /* The LP64 face has a 32-bit count followed by the aligned pointer array.
     * Every public charmap must point back to this face and the selected map
     * must be one of those records. FT_CharMapRec is 16 bytes on LP64. */
    const charmapsOff = abi.face_internal_ptrs[1], selectedOff = abi.face_internal_ptrs[4];
    const mapCount = face.readInt32LE(charmapsOff - 8);
    const mapsVa = face.readBigUInt64LE(charmapsOff), selectedVa = face.readBigUInt64LE(selectedOff);
    ok(mapCount > 0 && mapCount <= 64 && mapsVa >= freshArena && mapsVa + BigInt(mapCount * 8) <= freshArena + 65536n,
      "wasm64 public charmap array is in the arena");
    const mapArray = Buffer.from(readFn(mapsVa, mapCount * 8)), mapRecords = [];
    for (let i = 0; i < mapCount; i++) {
      const mapVa = mapArray.readBigUInt64LE(i * 8);
      ok(mapVa >= freshArena && mapVa + 16n <= freshArena + 65536n && (mapVa & 7n) === 0n &&
         !mapRecords.some(r => r.va === mapVa), "wasm64 public charmap record has a unique aligned address");
      const record = Buffer.from(readFn(mapVa, 16));
      ok(record.readBigUInt64LE(0) === freshFace, "wasm64 public charmap points to the face");
      mapRecords.push({ va: mapVa, record });
    }
    ok(mapRecords.some(r => r.va === selectedVa && r.record.readUInt32LE(8) === 0x756e6963),
      "wasm64 selected charmap is the published Unicode map");
    const checkMaps = () => {
      const current = Buffer.from(readFn(freshFace, abi.sizeof_FT_FaceRec));
      return current.readInt32LE(charmapsOff - 8) === mapCount &&
        current.readBigUInt64LE(charmapsOff) === mapsVa && current.readBigUInt64LE(selectedOff) === selectedVa &&
        Buffer.from(readFn(mapsVa, mapCount * 8)).equals(mapArray) &&
        mapRecords.every(r => Buffer.from(readFn(r.va, 16)).equals(r.record));
    };
    /* Enumerate before setting any size. A zero character is valid when its
     * glyph index is nonzero; only a zero index ends a page. */
    const pageOut = VA_C + 1024n;
    const pageReq = (first, code, out = pageOut, flags = 0) => {
      const req = Buffer.alloc(KWFEX_FT_REQ_BYTES);
      req.writeUInt32LE(KWFEX_FT_REQ_MAGIC, 0); req.writeUInt32LE(KWFEX_FT_REQ_VER, 4);
      req.writeUInt32LE(KWFEX_FT_OP.CHARMAP_PAGE, 8); req.writeUInt32LE(first, 12);
      req.writeUInt32LE(code, 16); req.writeUInt32LE(flags, 20);
      req.writeBigUInt64LE(freshH, 40); req.writeBigUInt64LE(out, 80);
      return req;
    };
    const pageCalls = () => w64Ex.m2r_glyph_call_count(8);
    const pageDispatch = createFtLiveDispatch(w64Ex);
    const beforePages = calls(), beforePagesArena = Buffer.from(readFn(freshArena, 65536));
    const beforePageFlags = pageCalls(), pageWrites = w64Writes;
    for (const req of [pageReq(1, 0, pageOut, 1), pageReq(2, 0), pageReq(1, 1)]) {
      const result = pageDispatch.dispatch(req);
      ok(!result.accepted && result.status === 1, "wasm64 charmap rejects invalid flags or mode");
    }
    ok(pageCalls() === beforePageFlags && w64Writes === pageWrites && pageDispatch.stats.dispatched === 0,
      "wasm64 invalid charmap requests do not generate a page");
    const getPage = (first, code) => {
      writeFn(pageOut, Buffer.alloc(512, 0xa5));
      const before = pageCalls(), result = pageDispatch.dispatch(pageReq(first, code));
      ok(result.accepted && result.status === 0 && pageCalls() === before + 1,
        "wasm64 charmap generates one page");
      const bytes = Buffer.from(readFn(pageOut, 512)), pairs = [];
      let ended = false;
      for (let i = 0; i < 64; i++) {
        const charCode = bytes.readUInt32LE(i * 8), index = bytes.readUInt32LE(i * 8 + 4);
        if (!index) ended = true;
        if (ended) ok(charCode === 0 && index === 0, "wasm64 charmap page has a zero-filled tail");
        else pairs.push([charCode, index]);
      }
      return pairs;
    };
    const pages = [];
    let first = 1, cursor = 0, previous = -1, complete = false;
    for (let page = 0; page < 4096; page++) {
      const pairs = getPage(first, cursor);
      for (const [code, index] of pairs) {
        ok(code > previous && code <= 0x10ffff && index < oracle.num_glyphs,
          "wasm64 charmap codes increase across pages");
        previous = code;
      }
      for (const i of new Set([0, Math.floor(pairs.length / 2), pairs.length - 1])) {
        if (i < 0 || i >= pairs.length) continue;
        const [code, index] = pairs[i];
        ok(w64Ex.m2r_get_char_index(freshH, code, VA_C + 800n) === 0 && readWord(VA_C + 800n) === BigInt(index),
          "wasm64 charmap entry matches FT_Get_Char_Index");
      }
      pages.push(pairs);
      if (pairs.length < 64) { complete = true; break; }
      cursor = pairs[pairs.length - 1][0];
      first = 0;
    }
    ok(complete && pages.length >= 2 && pages[0].length === 64 && pages[1].length > 0,
      "wasm64 charmap reaches its final page");
    const seek = getPage(0, pages[0][0][0]), expectedSeek = [...pages[0].slice(1), pages[1][0]];
    ok(seek.length === 64 && seek.every(([c, g], i) => c === expectedSeek[i][0] && g === expectedSeek[i][1]),
      "wasm64 after mode starts strictly after the supplied code");
    const zeroSeek = getPage(0, 0);
    const firstAfterZero = pages[0][0][0] === 0 ? pages[0][1] : pages[0][0];
    ok(zeroSeek.length > 0 && zeroSeek[0][0] === firstAfterZero[0] && zeroSeek[0][1] === firstAfterZero[1],
      "wasm64 first and after-zero modes handle character zero");
    ok(getPage(0, 0x10ffff).length === 0, "wasm64 charmap returns an empty final page");
    const crossPageOut = VA_C + 4096n - 256n, pageSentinel = Buffer.alloc(512, 0x5a);
    writeFn(crossPageOut, pageSentinel);
    const protectedWrites = w64Writes, protectedPageCalls = pageCalls();
    roPages.add(VA_C + 4096n);
    const protectedPage = pageDispatch.dispatch(pageReq(1, 0, crossPageOut));
    roPages.delete(VA_C + 4096n);
    ok(protectedPage.accepted && protectedPage.status === -5 && w64Writes === protectedWrites && pageCalls() === protectedPageCalls &&
       Buffer.from(readFn(crossPageOut, 512)).equals(pageSentinel),
      "wasm64 protected charmap page leaves both output halves untouched");
    const aliasedPage = pageDispatch.dispatch(pageReq(1, 0, freshFace));
    ok(aliasedPage.accepted && aliasedPage.status < 0 && w64Writes === protectedWrites && pageCalls() === protectedPageCalls &&
       Buffer.from(readFn(freshArena, 65536)).equals(beforePagesArena) && checkMaps() &&
       [0, 1, 2, 4, 5].every(i => calls()[i] === beforePages[i]),
      "wasm64 charmap queries preserve the face, size and slot and reject arena aliases");

    const changeReq = (mode, value, flags = 0) => {
      const req = Buffer.alloc(KWFEX_FT_REQ_BYTES);
      req.writeUInt32LE(KWFEX_FT_REQ_MAGIC, 0); req.writeUInt32LE(KWFEX_FT_REQ_VER, 4);
      req.writeUInt32LE(KWFEX_FT_OP.CHANGE_CHARMAP, 8); req.writeUInt32LE(mode, 12);
      req.writeUInt32LE(value, 16); req.writeUInt32LE(flags, 20);
      req.writeBigUInt64LE(freshH, 40); req.writeBigUInt64LE(freshArena, 64); req.writeUInt32LE(65536, 72);
      return req;
    };
    const changeCalls = () => w64Ex.m2r_glyph_call_count(9);
    const macIndex = mapRecords.findIndex(r => r.record.readUInt16LE(12) === 1 && r.record.readUInt16LE(14) === 0);
    ok(macIndex >= 0 && mapRecords[macIndex].va !== selectedVa, "wasm64 DejaVu has a distinct Mac Roman charmap");
    const originalFace = Buffer.from(readFn(freshFace, abi.sizeof_FT_FaceRec));
    const originalSlot = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
    const selectedIs = (va) => {
      const current = Buffer.from(readFn(freshFace, abi.sizeof_FT_FaceRec));
      if (current.readBigUInt64LE(selectedOff) !== va) return false;
      current.writeBigUInt64LE(selectedVa, selectedOff);
      return current.equals(originalFace) && Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec)).equals(originalSlot) &&
        Buffer.from(readFn(mapsVa, mapCount * 8)).equals(mapArray) &&
        mapRecords.every(r => Buffer.from(readFn(r.va, 16)).equals(r.record));
    };
    const unicodePage = getPage(0, 0x7f), beforeChanges = changeCalls();
    const badChangeFlags = pageDispatch.dispatch(changeReq(0, macIndex, 1));
    const badChangeMode = pageDispatch.dispatch(changeReq(2, 0));
    ok(!badChangeFlags.accepted && !badChangeMode.accepted && changeCalls() === beforeChanges,
      "wasm64 charmap change rejects reserved flags and modes");
    ok(pageDispatch.dispatch(changeReq(0, macIndex)).status === 0 && changeCalls() === beforeChanges + 1 &&
       selectedIs(mapRecords[macIndex].va), "wasm64 sets the Mac Roman charmap by index");
    const macPage = getPage(0, 0x7f);
    ok(macPage.length > 0 && JSON.stringify(macPage) !== JSON.stringify(unicodePage),
      "wasm64 charmap pagination follows the selected map");
    for (const i of new Set([0, Math.floor(macPage.length / 2), macPage.length - 1])) {
      const [code, index] = macPage[i];
      ok(w64Ex.m2r_get_char_index(freshH, code, VA_C + 800n) === 0 && readWord(VA_C + 800n) === BigInt(index),
        "wasm64 selected charmap page matches character lookup");
    }
    ok(pageDispatch.dispatch(changeReq(1, 0x756e6963)).status === 0 && changeCalls() === beforeChanges + 2 &&
       selectedIs(selectedVa) && checkMaps() && JSON.stringify(getPage(0, 0x7f)) === JSON.stringify(unicodePage),
      "wasm64 selects Unicode by encoding and restores pagination");
    const beforeSet = calls();
    ok(w64Ex.m2r_set_pixel_sizes(freshH, oracle.pixel_size, freshArena, 65536) === 0 &&
       calls().every((n, i) => n - beforeSet[i] === [1, 0, 0, 0, 0, 0][i]) &&
       verifyFullSize(readFn, oracle, freshFace, oracle.size_metrics, "wasm64 fresh size") === freshSize,
      "wasm64 size setter preserves the new face size address");
    const nativeA = oracle.glyphs.find(g => g.code === 65);
    const beforeGlyph = calls();
    ok(w64Ex.m2r_publish_full_x86_glyph(freshH, oracle.pixel_size, nativeA.glyph_index, freshArena, 65536,
      VA_C + 768n, VA_C + 776n) === 0 &&
       calls().every((n, i) => n - beforeGlyph[i] === [0, 0, 1, 0, 1, 0][i]) &&
       readWord(VA_C + 768n) === freshFace && readWord(VA_C + 776n) === freshSlot &&
       verifyFullSize(readFn, oracle, freshFace, oracle.size_metrics, "wasm64 fresh loaded size") === freshSize,
      "wasm64 indexed load keeps the face, size and slot addresses");
    verifyFullScalars(readFn, oracle, freshFace, freshSlot, nativeA, "wasm64 fresh loaded A");
    const loaded = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
    const loadedBitmap = loaded.readBigUInt64LE(bm + abi.off_bitmap_buffer);
    ok(Buffer.from(readFn(loadedBitmap, nativeA.bitmap.rows * Math.abs(nativeA.bitmap.pitch))).equals(
      Buffer.from(nativeA.bitmap.hex, "hex")), "wasm64 fresh loaded A pixels match native");

    /* Exercise the wire dispatch on the same live face. The render flag is
     * fixed by the operation; a nonzero reserved word is rejected before any
     * FreeType call or guest write. */
    const dispatch = createFtLiveDispatch(w64Ex);
    const renderReq = (op, code, flags = 0) => {
      const req = Buffer.alloc(KWFEX_FT_REQ_BYTES);
      req.writeUInt32LE(KWFEX_FT_REQ_MAGIC, 0); req.writeUInt32LE(KWFEX_FT_REQ_VER, 4);
      req.writeUInt32LE(op, 8); req.writeUInt32LE(oracle.pixel_size, 12);
      req.writeUInt32LE(code, 16); req.writeUInt32LE(flags, 20);
      req.writeBigUInt64LE(freshH, 40); req.writeBigUInt64LE(freshArena, 64);
      req.writeUInt32LE(65536, 72); req.writeBigUInt64LE(VA_C + 768n, 88);
      req.writeBigUInt64LE(VA_C + 776n, 96);
      return req;
    };
    ok(w64Ex.m2r_get_char_index(freshH, 65, VA_C + 800n) === 0 &&
       readWord(VA_C + 800n) === BigInt(nativeA.glyph_index) && checkMaps(),
      "wasm64 selected charmap resolves A on the opened face");
    const beforeBadFlags = calls(), badFlagWrites = w64Writes, badFlagDispatches = dispatch.stats.dispatched;
    const beforeBadFlagsArena = Buffer.from(readFn(freshArena, 65536));
    for (const op of [KWFEX_FT_OP.RENDER_CHAR, KWFEX_FT_OP.RENDER_GLYPH]) {
      const rejected = dispatch.dispatch(renderReq(op, 65, 4));
      ok(!rejected.accepted && rejected.status === 1, "wasm64 render rejects reserved flags before acceptance");
    }
    ok(dispatch.stats.dispatched === badFlagDispatches && w64Writes === badFlagWrites &&
       calls().every((n, i) => n === beforeBadFlags[i]) &&
       Buffer.from(readFn(freshArena, 65536)).equals(beforeBadFlagsArena),
      "wasm64 rejected render flags leave the face and outputs unchanged");
    let charPixels;
    for (const [op, code, expectedCalls] of [
      [KWFEX_FT_OP.RENDER_CHAR, 65, [0, 1, 0, 0, 0, 0]],
      [KWFEX_FT_OP.RENDER_GLYPH, nativeA.glyph_index, [0, 0, 0, 0, 1, 0]],
    ]) {
      const before = calls();
      const result = dispatch.dispatch(renderReq(op, code));
      ok(result.accepted && result.status === 0 && calls().every((n, i) => n - before[i] === expectedCalls[i]) &&
         readWord(VA_C + 768n) === freshFace && readWord(VA_C + 776n) === freshSlot && checkMaps() &&
         verifyFullSize(readFn, oracle, freshFace, oracle.size_metrics, `wasm64 render op ${op}`) === freshSize,
        `wasm64 render op ${op} loads once without a separate render and keeps the graph stable`);
      verifyFullScalars(readFn, oracle, freshFace, freshSlot, nativeA, `wasm64 render op ${op}`);
      const rendered = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
      const bitmap = rendered.readBigUInt64LE(bm + abi.off_bitmap_buffer);
      const pixels = Buffer.from(readFn(bitmap, nativeA.bitmap.rows * Math.abs(nativeA.bitmap.pitch)));
      ok(rendered.readUInt32LE(abi.off_slot_format) === loaded.readUInt32LE(abi.off_slot_format) &&
         rendered.subarray(abi.off_slot_metrics, abi.off_slot_metrics + 64).equals(loaded.subarray(abi.off_slot_metrics, abi.off_slot_metrics + 64)) &&
         rendered.subarray(abi.off_slot_advance, abi.off_slot_advance + 16).equals(loaded.subarray(abi.off_slot_advance, abi.off_slot_advance + 16)) &&
         rendered.readUInt32LE(bm + abi.off_bitmap_rows) === nativeA.bitmap.rows &&
         rendered.readUInt32LE(bm + abi.off_bitmap_width) === nativeA.bitmap.width &&
         rendered.readInt32LE(bm + abi.off_bitmap_pitch) === nativeA.bitmap.pitch &&
         rendered.readInt32LE(abi.off_slot_bitmap_left) === nativeA.bitmap.bitmap_left &&
         rendered.readInt32LE(abi.off_slot_bitmap_top) === nativeA.bitmap.bitmap_top &&
         pixels.equals(Buffer.from(nativeA.bitmap.hex, "hex")) && (!charPixels || pixels.equals(charPixels)),
        `wasm64 render op ${op} matches the existing rendered A`);
      if (op === KWFEX_FT_OP.RENDER_CHAR) charPixels = pixels;
    }

    /* Set the example's 50pt size at 100 DPI, then restore the pixel size.
     * The wire widths are signed 26.6 values; DPI uses the two u32 words. */
    const sizeReq = (width, height, hDpi, vDpi, flags = 0) => {
      const req = renderReq(KWFEX_FT_OP.SET_CHAR_SIZE, vDpi, flags);
      req.writeUInt32LE(hDpi, 12);
      req.writeBigInt64LE(width, 48); req.writeBigInt64LE(height, 56);
      return req;
    };
    const transformReq = (values, flags = 0) => {
      const req = renderReq(KWFEX_FT_OP.SET_TRANSFORM, 0, flags);
      [48, 56, 80, 88, 96, 104].forEach((off, i) => req.writeBigInt64LE(values[i], off));
      return req;
    };
    const identity = [65536n, 0n, 0n, 65536n, 0n, 0n];
    const rotate = [0n, -65536n, 65536n, 0n, -64n, 128n];
    /* Check signed wire decoding independently of FreeType's size limits.
     * Values above 2^53 must remain exact BigInts. */
    let captured;
    const wireOnly = createFtLiveDispatch({
      m2r_set_char_size: (...args) => { captured = args; return 0; },
      m2r_set_transform: (...args) => { captured = args; return 0; },
    });
    const large = 1n << 54n;
    ok(wireOnly.dispatch(sizeReq(-large, large, 100, 0)).status === 0 && captured.length === 7 &&
       captured.every((v, i) => v === [freshH, -large, large, 100, 0, freshArena, 65536][i]),
      "wasm64 character size preserves signed i64 wire values");
    const signedMatrix = [large, -large, -17n, 19n, -23n, 29n];
    ok(wireOnly.dispatch(transformReq(signedMatrix)).status === 0 && captured.length === 7 &&
       captured.every((v, i) => v === [freshH, ...signedMatrix][i]),
      "wasm64 transform preserves all six signed i64 wire values");
    const beforeSetterFlags = calls(), setterWrites = w64Writes;
    const setterArena = Buffer.from(readFn(freshArena, 65536));
    for (const req of [sizeReq(50n * 64n, 0n, 100, 0, 1), transformReq(rotate, 1)]) {
      const result = dispatch.dispatch(req);
      ok(!result.accepted && result.status === 1, "wasm64 setter rejects reserved flags");
    }
    ok(w64Writes === setterWrites && calls().every((n, i) => n === beforeSetterFlags[i]) &&
       Buffer.from(readFn(freshArena, 65536)).equals(setterArena),
      "wasm64 rejected setters leave the face unchanged");
    const beforeCharSizeSlot = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
    const beforeCharSizeCalls = calls(), charSizeCalls = w64Ex.m2r_glyph_call_count(6);
    ok(dispatch.dispatch(sizeReq(50n * 64n, 0n, 100, 0)).status === 0 &&
       w64Ex.m2r_glyph_call_count(6) === charSizeCalls + 1 &&
       [1, 2, 4].every(i => calls()[i] === beforeCharSizeCalls[i]) &&
       Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec)).equals(beforeCharSizeSlot),
      "wasm64 character size updates without loading or rendering");
    const charSize = Buffer.from(readFn(freshSize, abi.sizeof_FT_SizeRec));
    const sm = abi.off_size_metrics;
    ok(charSize.readUInt16LE(sm + abi.off_size_x_ppem) === 69 &&
       charSize.readUInt16LE(sm + abi.off_size_y_ppem) === 69 &&
       charSize.readBigInt64LE(sm + abi.off_size_x_scale) > size.readBigInt64LE(sm + abi.off_size_x_scale) &&
       charSize.readBigInt64LE(sm + abi.off_size_y_scale) > size.readBigInt64LE(sm + abi.off_size_y_scale) && checkMaps(),
      "wasm64 50pt at 100 DPI updates the existing size record");
    const atCharSize = renderReq(KWFEX_FT_OP.RENDER_CHAR, 65);
    atCharSize.writeUInt32LE(69, 12);
    ok(dispatch.dispatch(atCharSize).status === 0 &&
       Buffer.from(readFn(freshSize, abi.sizeof_FT_SizeRec)).equals(charSize),
      "wasm64 rendering at the rounded ppem preserves the exact point size");
    const larger = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
    ok(larger.readUInt32LE(bm + abi.off_bitmap_width) > loaded.readUInt32LE(bm + abi.off_bitmap_width) &&
       larger.readUInt32LE(bm + abi.off_bitmap_rows) > loaded.readUInt32LE(bm + abi.off_bitmap_rows),
      "wasm64 point size affects the rendered glyph");
    /* Even the same rounded ppem must switch from the fractional point
     * size to the exact pixel size when op 7 is requested. */
    const pixelReq = renderReq(KWFEX_FT_OP.SET_PIXEL_SIZES, 0);
    pixelReq.writeUInt32LE(69, 12);
    const pixelCalls = w64Ex.m2r_glyph_call_count(0);
    ok(dispatch.dispatch(pixelReq).status === 0 && w64Ex.m2r_glyph_call_count(0) === pixelCalls + 1 &&
       Buffer.from(readFn(freshSize, abi.sizeof_FT_SizeRec)).readBigInt64LE(sm + abi.off_size_x_scale) !==
         charSize.readBigInt64LE(sm + abi.off_size_x_scale),
      "wasm64 pixel size replaces the fractional point size at the same ppem");
    ok(dispatch.dispatch(renderReq(KWFEX_FT_OP.SET_PIXEL_SIZES, 0)).status === 0 &&
       verifyFullSize(readFn, oracle, freshFace, oracle.size_metrics, "wasm64 restored pixel size") === freshSize,
      "wasm64 pixel size setter restores the original size");

    const beforeTransformSlot = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
    const beforeTransformCalls = calls(), transformCalls = w64Ex.m2r_glyph_call_count(7);
    ok(dispatch.dispatch(transformReq(rotate)).status === 0 &&
       w64Ex.m2r_glyph_call_count(7) === transformCalls + 1 &&
       calls().every((n, i) => n === beforeTransformCalls[i]) &&
       Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec)).equals(beforeTransformSlot),
      "wasm64 transform changes future loads without changing the current glyph");
    ok(dispatch.dispatch(renderReq(KWFEX_FT_OP.RENDER_CHAR, 65)).status === 0,
      "wasm64 rotated glyph renders");
    const rotated = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
    const advance = abi.off_slot_advance, left = abi.off_slot_bitmap_left, top = abi.off_slot_bitmap_top;
    ok(rotated.readBigInt64LE(advance) === 0n &&
       rotated.readBigInt64LE(advance + 8) === loaded.readBigInt64LE(advance) &&
       rotated.readUInt32LE(bm + abi.off_bitmap_width) === loaded.readUInt32LE(bm + abi.off_bitmap_rows) &&
       rotated.readUInt32LE(bm + abi.off_bitmap_rows) === loaded.readUInt32LE(bm + abi.off_bitmap_width) &&
       rotated.readInt32LE(left) === -loaded.readInt32LE(top) - 1 &&
       rotated.readInt32LE(top) === loaded.readInt32LE(left) + loaded.readUInt32LE(bm + abi.off_bitmap_width) + 2 &&
       checkMaps(), "wasm64 signed rotation and translation change the rendered glyph");
    ok(dispatch.dispatch(transformReq(identity)).status === 0 &&
       w64Ex.m2r_glyph_call_count(7) === transformCalls + 2 &&
       dispatch.dispatch(renderReq(KWFEX_FT_OP.RENDER_GLYPH, nativeA.glyph_index)).status === 0,
      "wasm64 identity transform restores rendering");
    const restored = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
    const restoredBitmap = restored.readBigUInt64LE(bm + abi.off_bitmap_buffer);
    ok(restored.readBigInt64LE(advance) === loaded.readBigInt64LE(advance) &&
       restored.readBigInt64LE(advance + 8) === loaded.readBigInt64LE(advance + 8) &&
       restored.readInt32LE(left) === loaded.readInt32LE(left) && restored.readInt32LE(top) === loaded.readInt32LE(top) &&
       Buffer.from(readFn(restoredBitmap, nativeA.bitmap.rows * Math.abs(nativeA.bitmap.pitch))).equals(charPixels) &&
       checkMaps(), "wasm64 identity restores the original glyph and charmap graph");

    /* Outline loads publish geometry without rendering. The subsequent render
     * must use that exact slot once, and match the single-call op 13 bitmap. */
    const nativeG = oracle.glyphs.find(g => g.code === 103);
    const outlineReq = (op, code, flags = 0) => renderReq(op, code, flags);
    const checkOutline = (glyph, label) => {
      const s = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
      const ol = abi.off_slot_outline;
      const nPts = s.readInt16LE(ol + abi.off_outline_n_points), nCnt = s.readInt16LE(ol + abi.off_outline_n_contours);
      const pts = s.readBigUInt64LE(ol + abi.off_outline_points), tags = s.readBigUInt64LE(ol + abi.off_outline_tags);
      const cnts = s.readBigUInt64LE(ol + abi.off_outline_contours);
      const inFresh = (va, len) => va >= freshArena && va + BigInt(len) <= freshArena + 65536n;
      ok(readWord(VA_C + 768n) === freshFace && readWord(VA_C + 776n) === freshSlot &&
         s.readBigUInt64LE(abi.off_slot_face) === freshFace && s.readUInt32LE(abi.off_slot_glyph_index) === glyph.glyph_index &&
         s.readUInt32LE(abi.off_slot_format) === 0x6f75746c &&
         s.readBigUInt64LE(bm + abi.off_bitmap_buffer) === 0n &&
         s.readUInt32LE(bm + abi.off_bitmap_rows) === glyph.bitmap.rows && s.readUInt32LE(bm + abi.off_bitmap_width) === glyph.bitmap.width &&
         nPts > 0 && nCnt > 0 && nPts === glyph.outline.n_points && nCnt === glyph.outline.n_contours &&
         s.readInt32LE(ol + abi.off_outline_flags) === glyph.outline.flags &&
         inFresh(pts, nPts * 16) && inFresh(tags, nPts) && inFresh(cnts, nCnt * 2),
        `${label} publishes an unrendered outline in the stable slot`);
      ok(fnv1a32(2166136261, readFn(pts, nPts * 16)) === glyph.outline.points_fnv32 &&
         fnv1a32(2166136261, readFn(tags, nPts)) === glyph.outline.tags_fnv32 &&
         fnv1a32(2166136261, readFn(cnts, nCnt * 2)) === glyph.outline.contours_fnv32 && checkMaps(),
        `${label} outline geometry matches native`);
      verifyFullScalars(readFn, oracle, freshFace, freshSlot, glyph, label);
    };
    const beforeOutlineFlags = calls(), outlineFlagWrites = w64Writes;
    const beforeOutlineArena = Buffer.from(readFn(freshArena, 65536));
    const beforeOutlineDispatches = dispatch.stats.dispatched;
    for (const op of [KWFEX_FT_OP.LOAD_OUTLINE_CHAR, KWFEX_FT_OP.LOAD_OUTLINE_GLYPH, KWFEX_FT_OP.RENDER_CURRENT_SLOT]) {
      const result = dispatch.dispatch(outlineReq(op, nativeA.glyph_index, 1));
      ok(!result.accepted && result.status === 1, `wasm64 outline op ${op} rejects flags`);
    }
    ok(dispatch.stats.dispatched === beforeOutlineDispatches && w64Writes === outlineFlagWrites &&
       calls().every((n, i) => n === beforeOutlineFlags[i]) &&
       Buffer.from(readFn(freshArena, 65536)).equals(beforeOutlineArena),
      "wasm64 rejected outline flags have no effects");
    const loadOutline = (op, code, delta, glyph) => {
      const before = calls();
      const result = dispatch.dispatch(outlineReq(op, code));
      ok(result.accepted && result.status === 0 && calls().every((n, i) => n - before[i] === delta[i]),
        `wasm64 outline op ${op} loads once without rendering`);
      checkOutline(glyph, `wasm64 outline op ${op}`);
    };
    const rejectCurrent = (index, label) => {
      const before = calls(), writes = w64Writes, arena = Buffer.from(readFn(freshArena, 65536));
      const outputs = Buffer.from(readFn(VA_C + 768n, 16));
      const result = dispatch.dispatch(outlineReq(KWFEX_FT_OP.RENDER_CURRENT_SLOT, index));
      ok(result.accepted && result.status < 0 && calls().every((n, i) => n === before[i]) && w64Writes === writes &&
         Buffer.from(readFn(freshArena, 65536)).equals(arena) && Buffer.from(readFn(VA_C + 768n, 16)).equals(outputs),
        `wasm64 ${label} rejects without rendering or writing`);
    };
    ok(nativeG && nativeG.glyph_index !== nativeA.glyph_index, "wasm64 outline uses distinct glyph indices");
    loadOutline(KWFEX_FT_OP.LOAD_OUTLINE_CHAR, 65, [0, 1, 0, 0, 0, 0], nativeA);
    rejectCurrent(nativeG.glyph_index, "wrong glyph index");
    loadOutline(KWFEX_FT_OP.LOAD_OUTLINE_GLYPH, nativeA.glyph_index, [1, 0, 0, 0, 1, 0], nativeA);
    const beforeCurrent = calls();
    const slotPage = freshSlot & ~4095n, beforeRetryWrites = w64Writes;
    roPages.add(slotPage);
    const blockedRender = dispatch.dispatch(outlineReq(KWFEX_FT_OP.RENDER_CURRENT_SLOT, nativeA.glyph_index));
    roPages.delete(slotPage);
    ok(blockedRender.status === -5 && calls().every((n,i) => n === beforeCurrent[i]) &&
       w64Writes === beforeRetryWrites, "wasm64 slot preflight fails before consuming the outline");
    ok(dispatch.dispatch(outlineReq(KWFEX_FT_OP.RENDER_CURRENT_SLOT, nativeA.glyph_index)).status === 0 &&
       calls().every((n, i) => n - beforeCurrent[i] === [0, 0, 1, 0, 0, 0][i]) &&
       readWord(VA_C + 768n) === freshFace && readWord(VA_C + 776n) === freshSlot && checkMaps(),
      "wasm64 current slot renders once without reloading");
    const current = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
    const currentBitmap = current.readBigUInt64LE(bm + abi.off_bitmap_buffer);
    ok(current.readUInt32LE(abi.off_slot_format) === restored.readUInt32LE(abi.off_slot_format) &&
       current.subarray(abi.off_slot_metrics, abi.off_slot_metrics + 64).equals(restored.subarray(abi.off_slot_metrics, abi.off_slot_metrics + 64)) &&
       current.subarray(abi.off_slot_advance, abi.off_slot_advance + 16).equals(restored.subarray(abi.off_slot_advance, abi.off_slot_advance + 16)) &&
       current.readUInt32LE(bm + abi.off_bitmap_width) === nativeA.bitmap.width &&
       current.readUInt32LE(bm + abi.off_bitmap_rows) === nativeA.bitmap.rows &&
       current.readInt32LE(bm + abi.off_bitmap_pitch) === nativeA.bitmap.pitch &&
       current.readInt32LE(abi.off_slot_bitmap_left) === nativeA.bitmap.bitmap_left &&
       current.readInt32LE(abi.off_slot_bitmap_top) === nativeA.bitmap.bitmap_top &&
       Buffer.from(readFn(currentBitmap, nativeA.bitmap.rows * Math.abs(nativeA.bitmap.pitch))).equals(charPixels),
      "wasm64 current slot matches op 13 rendering");
    rejectCurrent(nativeA.glyph_index, "consumed slot");

    /* Op 19's word at +76 selects LCD (3) or LCD_V (4); +20 stays zero.
     * The receipt is still the same pair of stable face/slot pointers. */
    const currentModeReq = mode => {
      const req = outlineReq(KWFEX_FT_OP.RENDER_CURRENT_SLOT, nativeA.glyph_index);
      req.writeUInt32LE(mode, 76);
      return req;
    };
    const editPublishedOutline = (field, edit) => {
      const s = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec)), ol = abi.off_slot_outline;
      const n = s.readInt16LE(ol + abi.off_outline_n_points);
      const va = s.readBigUInt64LE(ol + (field === "points" ? abi.off_outline_points : abi.off_outline_tags));
      const bytes = n * (field === "points" ? 16 : 1);
      ok(n > 0 && va >= freshArena && va + BigInt(bytes) <= freshArena + 65536n,
        `wasm64 published outline ${field} lies in the arena`);
      const data = Buffer.from(readFn(va, bytes));
      edit(data, n);
      writeFn(va, data);
    };
    const checkSubpixel = (mode, label) => {
      const s = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
      const width = s.readUInt32LE(bm + abi.off_bitmap_width), rows = s.readUInt32LE(bm + abi.off_bitmap_rows);
      const pitch = s.readInt32LE(bm + abi.off_bitmap_pitch), pixels = s.readBigUInt64LE(bm + abi.off_bitmap_buffer);
      const bytes = rows * pitch;
      ok(readWord(VA_C + 768n) === freshFace && readWord(VA_C + 776n) === freshSlot &&
         s.readUInt32LE(abi.off_slot_format) === 0x62697473 &&
         s.readUInt32LE(abi.off_slot_glyph_index) === nativeA.glyph_index &&
         s.readUInt8(bm + abi.off_bitmap_pixel_mode) === (mode === 3 ? 5 : 6) &&
         width > 0 && rows > 0 && pitch >= width && (mode === 3 ? width % 3 === 0 : rows % 3 === 0) &&
         Number.isSafeInteger(bytes) && bytes > 0 && pixels >= freshArena && pixels + BigInt(bytes) <= freshArena + 65536n && checkMaps(),
        `${label} publishes a valid subpixel bitmap and stable receipt`);
      const bitmap = Buffer.from(readFn(pixels, bytes));
      let coverage = false;
      for (let y = 0; y < rows; ++y) {
        coverage ||= bitmap.subarray(y * pitch, y * pitch + width).some(b => b !== 0);
        ok(bitmap.subarray(y * pitch + width, (y + 1) * pitch).every(b => b === 0),
          `${label} row ${y} padding is zero`);
      }
      ok(coverage, `${label} has nonzero glyph coverage`);
      return { width, rows, pitch, left: s.readInt32LE(abi.off_slot_bitmap_left),
        top: s.readInt32LE(abi.off_slot_bitmap_top), bitmap, pixels,
        metrics: s.subarray(abi.off_slot_metrics, abi.off_slot_metrics + 64),
        advance: s.subarray(abi.off_slot_advance, abi.off_slot_advance + 16) };
    };
    const outlineSpans = () => {
      const s = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec)), ol = abi.off_slot_outline;
      const np = s.readInt16LE(ol + abi.off_outline_n_points), nc = s.readInt16LE(ol + abi.off_outline_n_contours);
      ok(np > 0 && nc > 0, "wasm64 LCD has published outline spans");
      return [
        { va: s.readBigUInt64LE(ol + abi.off_outline_points), bytes: np * 16 },
        { va: s.readBigUInt64LE(ol + abi.off_outline_tags), bytes: np },
        { va: s.readBigUInt64LE(ol + abi.off_outline_contours), bytes: nc * 2 },
      ];
    };
    const checkSubpixelTrace = (trace, spans, rendered, label) => {
      const end = span => span.va + BigInt(span.bytes);
      for (const span of spans) {
        ok(span.va >= freshArena && end(span) <= freshArena + 65536n, `${label} outline span is in the arena`);
        ok(trace.every(t => t.status === 0 && (end(t) <= span.va || t.va >= end(span))),
          `${label} never authorizes or writes published outline bytes`);
      }
      ok(trace.some(t => t.kind === "preflight") && trace.some(t => t.kind === "slice") &&
         trace.some(t => t.kind === "copy"), `${label} observes authorization and actual writes`);
      const bitmapEnd = rendered.pixels + BigInt(rendered.bitmap.length);
      const copies = trace.filter(t => t.kind === "copy" && end(t) > rendered.pixels && t.va < bitmapEnd)
        .sort((a, b) => a.va < b.va ? -1 : a.va > b.va ? 1 : 0);
      let cursor = rendered.pixels;
      for (const copy of copies) {
        const pageEnd = (cursor & ~PAGE_MASK) + 4096n;
        ok(copy.va === cursor && end(copy) === (pageEnd < bitmapEnd ? pageEnd : bitmapEnd),
          `${label} publishes one contiguous bitmap slice per backing page`);
        cursor = end(copy);
      }
      ok(cursor === bitmapEnd, `${label} publishes the entire bitmap including row padding`);
    };
    for (const mode of [3, 4]) {
      const label = `wasm64 current ${mode === 3 ? "LCD" : "LCD_V"}`;
      const renderMode = () => {
        const before = calls();
        const spans = outlineSpans(), trace = [];
        let result;
        writeTrace = trace;
        try { result = dispatch.dispatch(currentModeReq(mode)); }
        finally { writeTrace = null; }
        ok(result.accepted && result.status === 0 &&
           calls().every((n, i) => n - before[i] === [0, 0, 1, 0, 0, 0][i]),
          `${label} renders the loaded outline exactly once`);
        const rendered = checkSubpixel(mode, label);
        checkSubpixelTrace(trace, spans, rendered, label);
        return rendered;
      };
      // The consumed-slot rejection above invalidates the cached pixel size.
      loadOutline(KWFEX_FT_OP.LOAD_OUTLINE_CHAR, 65, [1, 1, 0, 0, 0, 0], nativeA);
      const direct = renderMode();
      loadOutline(KWFEX_FT_OP.LOAD_OUTLINE_CHAR, 65, [0, 1, 0, 0, 0, 0], nativeA);
      const before = calls(), writes = w64Writes, arena = Buffer.from(readFn(freshArena, 65536));
      const receipt = Buffer.from(readFn(VA_C + 768n, 16));
      roPages.add(slotPage);
      let blocked;
      try { blocked = dispatch.dispatch(currentModeReq(mode)); }
      finally { roPages.delete(slotPage); }
      ok(blocked.accepted && blocked.status === -5 && w64Writes === writes &&
         calls().every((n, i) => n === before[i]) && Buffer.from(readFn(freshArena, 65536)).equals(arena) &&
         Buffer.from(readFn(VA_C + 768n, 16)).equals(receipt),
        `${label} protected slot fails without consuming the outline or writing`);
      const retried = renderMode();
      ok(retried.width === direct.width && retried.rows === direct.rows && retried.pitch === direct.pitch &&
         retried.left === direct.left && retried.top === direct.top && retried.bitmap.equals(direct.bitmap),
        `${label} retry matches the direct render`);
      if (mode === 3) {
        loadOutline(KWFEX_FT_OP.LOAD_OUTLINE_CHAR, 65, [0, 1, 0, 0, 0, 0], nativeA);
        // Only the published FT_Vector x coordinates change, in 26.6 units.
        editPublishedOutline("points", (points, n) => {
          for (let i = 0; i < n; ++i) points.writeBigInt64LE(points.readBigInt64LE(i * 16) + 64n, i * 16);
        });
        const beforeShift = calls(), shiftWrites = w64Writes, shiftArena = Buffer.from(readFn(freshArena, 65536));
        const shiftReceipt = Buffer.from(readFn(VA_C + 768n, 16));
        roPages.add(slotPage);
        let shiftFault;
        try { shiftFault = dispatch.dispatch(currentModeReq(mode)); }
        finally { roPages.delete(slotPage); }
        ok(shiftFault.accepted && shiftFault.status === -5 && w64Writes === shiftWrites &&
           calls().every((n, i) => n === beforeShift[i]) && Buffer.from(readFn(freshArena, 65536)).equals(shiftArena) &&
           Buffer.from(readFn(VA_C + 768n, 16)).equals(shiftReceipt),
          `${label} translated outline survives a protected-slot fault without writes`);
        const shifted = renderMode();
        ok(shifted.width === direct.width && shifted.rows === direct.rows && shifted.pitch === direct.pitch &&
           shifted.left === direct.left + 1 && shifted.top === direct.top && shifted.bitmap.equals(direct.bitmap) &&
           shifted.metrics.equals(direct.metrics) && shifted.advance.equals(direct.advance),
          `${label} translated retry increases bitmap_left by one pixel without changing coverage`);
      }
      rejectCurrent(nativeA.glyph_index, `${label} consumed slot`);
    }

    /* Direct FT_LOAD_RENDER uses the same load target as the two-step
     * outline/current path. Offset +76 carries load flags; +20 stays reserved. */
    const directRenderReq = (op, code, loadFlags, reserved = 0) => {
      const req = renderReq(op, code, reserved);
      req.writeUInt32LE(loadFlags, 76);
      return req;
    };
    const invalidDirectCalls = calls(), invalidDirectWrites = w64Writes;
    const invalidDirectArena = Buffer.from(readFn(freshArena, 65536));
    const invalidDirectDispatches = dispatch.stats.dispatched;
    for (const [op, code] of [[KWFEX_FT_OP.RENDER_CHAR, 65], [KWFEX_FT_OP.RENDER_GLYPH, nativeA.glyph_index]]) {
      for (const flags of [0x30008, 0x30004, 0x2000c, 0x5000c, 0x3000d, 0xffffffff]) {
        const rejected = dispatch.dispatch(directRenderReq(op, code, flags));
        ok(!rejected.accepted && rejected.status === 1, `wasm64 direct op ${op} rejects invalid load flags`);
      }
      const rejected = dispatch.dispatch(directRenderReq(op, code, 0x3000c, 1));
      ok(!rejected.accepted && rejected.status === 1, `wasm64 direct op ${op} rejects reserved flags`);
    }
    ok(dispatch.stats.dispatched === invalidDirectDispatches && w64Writes === invalidDirectWrites &&
       calls().every((n, i) => n === invalidDirectCalls[i]) &&
       Buffer.from(readFn(freshArena, 65536)).equals(invalidDirectArena),
      "wasm64 invalid direct load flags are rejected before any FreeType call or write");
    let firstDirectCase = true;
    for (const mode of [3, 4]) for (const noHinting of [false, true]) {
      const flags = (mode << 16) | 0x0c | (noHinting ? 2 : 0);
      const label = `wasm64 ${mode === 3 ? "LCD" : "LCD_V"} ${noHinting ? "unhinted" : "hinted"}`;
      // Match the load target and hinting in the reference outline. Only this
      // reference uses op 17 and op 19; each direct op performs one FT load.
      const outline = outlineReq(KWFEX_FT_OP.LOAD_OUTLINE_CHAR, 65);
      outline.writeUInt32LE(flags & ~4, 76); // FT_LOAD_RENDER is supplied by op 19.
      let before = calls();
      const loadedOutline = dispatch.dispatch(outline);
      ok(loadedOutline.accepted && loadedOutline.status === 0 &&
         calls().every((n, i) => n - before[i] === [firstDirectCase ? 1 : 0, 1, 0, 0, 0, 0][i]),
        `${label} reference loads one outline`);
      firstDirectCase = false;
      before = calls();
      const current = dispatch.dispatch(currentModeReq(mode));
      ok(current.accepted && current.status === 0 &&
         calls().every((n, i) => n - before[i] === [0, 0, 1, 0, 0, 0][i]),
        `${label} reference renders its current outline once`);
      const reference = checkSubpixel(mode, label + " reference");
      for (const [op, code, expectedCalls] of [
        [KWFEX_FT_OP.RENDER_CHAR, 65, [0, 1, 0, 0, 0, 0]],
        [KWFEX_FT_OP.RENDER_GLYPH, nativeA.glyph_index, [0, 0, 0, 0, 1, 0]],
      ]) {
        before = calls();
        const direct = dispatch.dispatch(directRenderReq(op, code, flags));
        ok(direct.accepted && direct.status === 0 &&
           calls().every((n, i) => n - before[i] === expectedCalls[i]),
          `${label} op ${op} uses one FT load without a separate render or outline load`);
        const rendered = checkSubpixel(mode, `${label} op ${op}`);
        ok(rendered.width === reference.width && rendered.rows === reference.rows && rendered.pitch === reference.pitch &&
           rendered.left === reference.left && rendered.top === reference.top && rendered.bitmap.equals(reference.bitmap) &&
           rendered.metrics.equals(reference.metrics) && rendered.advance.equals(reference.advance),
          `${label} op ${op} matches the two-step pixels and geometry`);
      }
    }
    rejectCurrent(nativeA.glyph_index, "direct render consumed slot");

    /* Gray rendering uses FT_LOAD_RENDER, optionally NO_HINTING, NO_BITMAP
     * and the LIGHT target. Compare the actual char and glyph loads. */
    const grayDirect = () => {
      const s = Buffer.from(readFn(freshSlot, abi.sizeof_FT_GlyphSlotRec));
      const width = s.readUInt32LE(bm + abi.off_bitmap_width), rows = s.readUInt32LE(bm + abi.off_bitmap_rows);
      const pitch = s.readInt32LE(bm + abi.off_bitmap_pitch), pixels = s.readBigUInt64LE(bm + abi.off_bitmap_buffer);
      const bytes = rows * pitch;
      ok(readWord(VA_C + 768n) === freshFace && readWord(VA_C + 776n) === freshSlot && checkMaps() &&
         s.readBigUInt64LE(abi.off_slot_face) === freshFace && s.readUInt32LE(abi.off_slot_glyph_index) === nativeA.glyph_index &&
         s.readUInt32LE(abi.off_slot_format) === 0x62697473 && s.readUInt8(bm + abi.off_bitmap_pixel_mode) === 2 &&
         s.readUInt16LE(bm + abi.off_bitmap_num_grays) === 256 && width > 0 && rows > 0 && pitch >= width &&
         Number.isSafeInteger(bytes) && bytes > 0 && pixels >= freshArena && pixels + BigInt(bytes) <= freshArena + 65536n,
        "wasm64 direct gray publishes a valid bitmap in the stable slot");
      const bitmap = Buffer.from(readFn(pixels, bytes));
      let coverage = false;
      for (let y = 0; y < rows; ++y) coverage ||= bitmap.subarray(y * pitch, y * pitch + width).some(b => b !== 0);
      ok(coverage, "wasm64 direct gray has nonzero glyph coverage");
      return { width, rows, pitch, bitmap, left: s.readInt32LE(abi.off_slot_bitmap_left),
        top: s.readInt32LE(abi.off_slot_bitmap_top), metrics: s.subarray(abi.off_slot_metrics, abi.off_slot_metrics + 64),
        advance: s.subarray(abi.off_slot_advance, abi.off_slot_advance + 16) };
    };
    const grayBadCalls = calls(), grayBadWrites = w64Writes, grayBadDispatches = dispatch.stats.dispatched;
    const grayBadArena = Buffer.from(readFn(freshArena, 65536));
    for (const [op, code] of [[KWFEX_FT_OP.RENDER_CHAR, 65], [KWFEX_FT_OP.RENDER_GLYPH, nativeA.glyph_index]]) {
      for (const flags of [0x2, 0x7, 0x100c, 0x5000c, 0xffffffff]) {
        const rejected = dispatch.dispatch(directRenderReq(op, code, flags));
        ok(!rejected.accepted && rejected.status === 1, `wasm64 direct gray op ${op} rejects invalid flags`);
      }
    }
    ok(dispatch.stats.dispatched === grayBadDispatches && w64Writes === grayBadWrites &&
       calls().every((n, i) => n === grayBadCalls[i]) && Buffer.from(readFn(freshArena, 65536)).equals(grayBadArena),
      "wasm64 invalid gray flags have no FreeType calls or guest writes");
    let firstGray = true, unhintedGray;
    for (const flags of [0x6, 0xe, 0x1000c]) {
      let charResult;
      for (const [op, code, loadIndex] of [[KWFEX_FT_OP.RENDER_CHAR, 65, 1],
        [KWFEX_FT_OP.RENDER_GLYPH, nativeA.glyph_index, 4]]) {
        const before = calls(), expected = [firstGray ? 1 : 0, 0, 0, 0, 0, 0];
        expected[loadIndex] = 1;
        const result = dispatch.dispatch(directRenderReq(op, code, flags));
        ok(result.accepted && result.status === 0 && calls().every((n, i) => n - before[i] === expected[i]),
          `wasm64 direct gray op ${op} flags ${flags.toString(16)} uses one FT load`);
        firstGray = false;
        const rendered = grayDirect();
        if (op === KWFEX_FT_OP.RENDER_CHAR) charResult = rendered;
        else {
          const same = (a, b) => a.width === b.width && a.rows === b.rows && a.pitch === b.pitch &&
            a.left === b.left && a.top === b.top && a.bitmap.equals(b.bitmap) &&
            a.metrics.equals(b.metrics) && a.advance.equals(b.advance);
          ok(same(rendered, charResult), `wasm64 direct gray flags ${flags.toString(16)} char/glyph parity`);
          if (flags === 0x6) unhintedGray = rendered;
          if (flags === 0xe) ok(same(rendered, unhintedGray), "wasm64 NO_BITMAP preserves unhinted DejaVu A");
        }
      }
    }
    rejectCurrent(nativeA.glyph_index, "direct gray render consumed slot");

    loadOutline(KWFEX_FT_OP.LOAD_OUTLINE_CHAR, 65, [1, 1, 0, 0, 0, 0], nativeA);
    ok(dispatch.dispatch(outlineReq(KWFEX_FT_OP.RENDER_CHAR, 65)).status === 0, "wasm64 replace outline with op 13");
    rejectCurrent(nativeA.glyph_index, "replaced slot");
    /* Failed charmap changes must preserve an already published outline and
     * its ability to render without another load. */
    loadOutline(KWFEX_FT_OP.LOAD_OUTLINE_CHAR, 65, [1, 1, 0, 0, 0, 0], nativeA);
    const beforeBadChange = Buffer.from(readFn(freshArena, 65536));
    const beforeBadChangeCalls = calls(), beforeBadChangeWrites = w64Writes;
    const invalidIndex = pageDispatch.dispatch(changeReq(0, mapCount));
    const invalidEncoding = pageDispatch.dispatch(changeReq(1, 0x736a6973)); /* SJIS is absent in DejaVu. */
    ok(invalidIndex.accepted && invalidIndex.status > 0 && invalidEncoding.accepted && invalidEncoding.status > 0,
      "wasm64 reports FreeType errors for an invalid index or unavailable encoding");
    const beforeProtectedChange = changeCalls();
    roPages.add(freshFace & ~PAGE_MASK);
    const protectedChange = pageDispatch.dispatch(changeReq(0, macIndex));
    roPages.delete(freshFace & ~PAGE_MASK);
    ok(protectedChange.accepted && protectedChange.status === -5 && changeCalls() === beforeProtectedChange &&
       w64Writes === beforeBadChangeWrites && calls().every((n, i) => n === beforeBadChangeCalls[i]) &&
       Buffer.from(readFn(freshArena, 65536)).equals(beforeBadChange) && checkMaps(),
      "wasm64 invalid or protected charmap changes preserve the face and glyph");

    /* Read the SFNT directory directly from the original font, independently
     * of FreeType. Directory fields are big endian; the reply length is LE64. */
    const tables = new Map(), tableCount = fontBytes.readUInt16BE(4);
    ok(fontBytes.readUInt32BE(0) === 0x00010000 && 12 + tableCount * 16 <= fontBytes.length,
      "wasm64 source font has a TrueType SFNT directory");
    for (let i = 0; i < tableCount; i++) {
      const at = 12 + i * 16, tag = fontBytes.readUInt32BE(at);
      const offset = fontBytes.readUInt32BE(at + 8), length = fontBytes.readUInt32BE(at + 12);
      ok(offset + length <= fontBytes.length, "wasm64 SFNT directory entry is in the source font");
      tables.set(tag, { offset, length });
    }
    const headTag = 0x68656164, cmapTag = 0x636d6170;
    const headTable = tables.get(headTag), cmapTable = tables.get(cmapTag);
    ok(headTable && headTable.length > 0 && cmapTable && cmapTable.length >= 524 && !tables.has(0x78787878),
      "wasm64 SFNT head, cmap and missing tag fixtures");
    const sfntReq = (tag, offset, length, out, reserved12 = 0, flags = 0) => {
      const req = Buffer.alloc(KWFEX_FT_REQ_BYTES);
      req.writeUInt32LE(KWFEX_FT_REQ_MAGIC, 0); req.writeUInt32LE(KWFEX_FT_REQ_VER, 4);
      req.writeUInt32LE(KWFEX_FT_OP.LOAD_SFNT_TABLE, 8); req.writeUInt32LE(reserved12, 12);
      req.writeUInt32LE(tag, 16); req.writeUInt32LE(flags, 20); req.writeBigUInt64LE(freshH, 40);
      req.writeBigInt64LE(offset, 48); req.writeBigUInt64LE(length, 56); req.writeBigUInt64LE(out, 80);
      return req;
    };
    const sfntCalls = () => w64Ex.m2r_glyph_call_count(10);
    const sfntOut = VA_C + 1201n, sfntCross = VA_C + 4096n - 173n;
    const beforeSfnt = sfntCalls();
    const readSfnt = (tag, offset, length, out) => {
      const before = sfntCalls(), result = pageDispatch.dispatch(sfntReq(tag, offset, length, out));
      ok(result.accepted && result.status === 0 && sfntCalls() === before + 1,
        "wasm64 SFNT request succeeds and counts once");
    };
    const badSfntFlags = pageDispatch.dispatch(sfntReq(headTag, 0n, 0n, sfntOut, 1));
    const badSfntFlags20 = pageDispatch.dispatch(sfntReq(headTag, 0n, 0n, sfntOut, 0, 1));
    ok(!badSfntFlags.accepted && !badSfntFlags20.accepted && sfntCalls() === beforeSfnt,
      "wasm64 SFNT rejects reserved fields before dispatch");
    readSfnt(headTag, 0n, 0n, sfntOut);
    ok(readWord(sfntOut) === BigInt(headTable.length), "wasm64 SFNT head length matches the directory");
    readSfnt(headTag, 0n, BigInt(headTable.length), sfntOut);
    ok(Buffer.from(readFn(sfntOut, headTable.length)).equals(fontBytes.subarray(headTable.offset, headTable.offset + headTable.length)),
      "wasm64 unaligned SFNT head bytes match the font");
    readSfnt(cmapTag, 0n, 0n, sfntOut);
    ok(readWord(sfntOut) === BigInt(cmapTable.length), "wasm64 SFNT cmap length matches the directory");
    readSfnt(cmapTag, 11n, 513n, sfntCross);
    ok(Buffer.from(readFn(sfntCross, 513)).equals(fontBytes.subarray(cmapTable.offset + 11, cmapTable.offset + 524)),
      "wasm64 SFNT cmap range crosses output pages exactly");
    readSfnt(0, 0n, 0n, sfntOut);
    ok(readWord(sfntOut) === BigInt(fontBytes.length), "wasm64 tag zero reports the full font length");
    readSfnt(0, BigInt(fontBytes.length - 16), 16n, sfntOut);
    ok(Buffer.from(readFn(sfntOut, 16)).equals(fontBytes.subarray(fontBytes.length - 16)) && sfntCalls() === beforeSfnt + 6,
      "wasm64 tag zero reads bytes from the full font");
    const sfntSentinel = Buffer.alloc(513, 0x5a);
    writeFn(sfntCross, sfntSentinel);
    const failedSfntCalls = sfntCalls(), failedSfntWrites = w64Writes;
    const missing = pageDispatch.dispatch(sfntReq(0x78787878, 0n, 0n, sfntOut));
    ok(missing.accepted && missing.status > 0, "wasm64 missing SFNT table returns a FreeType error");
    for (const req of [sfntReq(cmapTag, -1n, 1n, sfntCross),
                       sfntReq(cmapTag, 1n << 54n, 1n, sfntCross),
                       sfntReq(cmapTag, 0n, 1n << 63n, sfntCross),
                       sfntReq(cmapTag, BigInt(cmapTable.length), 1n, sfntCross),
                       sfntReq(cmapTag, BigInt(cmapTable.length - 1), 2n, sfntCross),
                       sfntReq(cmapTag, 0n, 1n, 0n), sfntReq(cmapTag, 0n, 1n, freshFace)]) {
      const result = pageDispatch.dispatch(req);
      ok(result.accepted && result.status !== 0, "wasm64 SFNT rejects an invalid range or destination");
    }
    roPages.add(VA_C + 4096n);
    const protectedSfnt = pageDispatch.dispatch(sfntReq(cmapTag, 11n, 513n, sfntCross));
    roPages.delete(VA_C + 4096n);
    ok(protectedSfnt.accepted && protectedSfnt.status === -5 && w64Writes === failedSfntWrites &&
       sfntCalls() === failedSfntCalls && Buffer.from(readFn(sfntCross, 513)).equals(sfntSentinel) &&
       Buffer.from(readFn(freshArena, 65536)).equals(beforeBadChange) && checkMaps() &&
       calls().every((n, i) => n === beforeBadChangeCalls[i]),
      "wasm64 failed SFNT reads preserve outputs, face and pending glyph");

    /* Compare FT_Sfnt_Table_Info with every raw directory entry in order. */
    const sfntInfoReq = (index, countOnly, out, flags = 0) => {
      const req = Buffer.alloc(KWFEX_FT_REQ_BYTES);
      req.writeUInt32LE(KWFEX_FT_REQ_MAGIC, 0); req.writeUInt32LE(KWFEX_FT_REQ_VER, 4);
      req.writeUInt32LE(KWFEX_FT_OP.SFNT_TABLE_INFO, 8); req.writeUInt32LE(countOnly, 12);
      req.writeUInt32LE(index, 16); req.writeUInt32LE(flags, 20);
      req.writeBigUInt64LE(freshH, 40); req.writeBigUInt64LE(out, 80);
      return req;
    };
    const infoCalls = () => w64Ex.m2r_glyph_call_count(11), beforeInfo = infoCalls();
    const info = (index, countOnly) => {
      writeFn(sfntOut, Buffer.alloc(16, 0xa5));
      const before = infoCalls(), result = pageDispatch.dispatch(sfntInfoReq(index, countOnly, sfntOut));
      ok(result.accepted && result.status === 0 && infoCalls() === before + 1,
        "wasm64 SFNT table info succeeds and counts once");
      return Buffer.from(readFn(sfntOut, 16));
    };
    const countInfo = info(0, 1);
    ok(countInfo.readBigUInt64LE(0) === 0n && countInfo.readBigUInt64LE(8) === BigInt(tableCount) &&
       tables.size === tableCount, "wasm64 SFNT table count matches the source directory");
    for (const [index, [tag, table]] of [...tables.entries()].entries()) {
      const entry = info(index, 0);
      ok(entry.readBigUInt64LE(0) === BigInt(tag) && entry.readBigUInt64LE(8) === BigInt(table.length),
        "wasm64 SFNT table tag and length match directory order");
    }
    ok(infoCalls() === beforeInfo + tableCount + 1, "wasm64 SFNT info counts successful requests only");
    const infoCross = VA_C + 4096n - 8n, infoSentinel = Buffer.alloc(16, 0x5a);
    writeFn(infoCross, infoSentinel);
    const beforeInfoFaults = infoCalls(), infoWrites = w64Writes, infoOutBefore = Buffer.from(readFn(sfntOut, 16));
    for (const req of [sfntInfoReq(0, 2, sfntOut), sfntInfoReq(0, 0, sfntOut, 1)]) {
      const result = pageDispatch.dispatch(req);
      ok(!result.accepted && result.status === 1, "wasm64 SFNT info rejects reserved fields");
    }
    const badInfo = pageDispatch.dispatch(sfntInfoReq(tableCount, 0, sfntOut));
    const aliasedInfo = pageDispatch.dispatch(sfntInfoReq(0, 1, freshFace));
    const nullInfo = pageDispatch.dispatch(sfntInfoReq(0, 0, 0n));
    roPages.add(VA_C + 4096n);
    const protectedInfo = pageDispatch.dispatch(sfntInfoReq(0, 0, infoCross));
    roPages.delete(VA_C + 4096n);
    ok(badInfo.accepted && badInfo.status !== 0 && aliasedInfo.accepted && aliasedInfo.status < 0 &&
       nullInfo.accepted && nullInfo.status < 0 &&
       protectedInfo.accepted && protectedInfo.status === -5 && infoCalls() === beforeInfoFaults && w64Writes === infoWrites &&
       Buffer.from(readFn(infoCross, 16)).equals(infoSentinel) && Buffer.from(readFn(sfntOut, 16)).equals(infoOutBefore) &&
       Buffer.from(readFn(freshArena, 65536)).equals(beforeBadChange) && checkMaps() &&
       calls().every((n, i) => n === beforeBadChangeCalls[i]),
      "wasm64 SFNT info faults leave both pages, face and glyph unchanged");

    /* Parse the source name table, preserving each record's original bytes.
     * FreeType's name strings are not NUL terminated or transcoded. */
    const nameTable = tables.get(0x6e616d65);
    ok(nameTable && nameTable.length >= 6, "wasm64 source font has an SFNT name table");
    const nameBase = nameTable.offset, nameCount = fontBytes.readUInt16BE(nameBase + 2);
    const stringBase = fontBytes.readUInt16BE(nameBase + 4);
    ok(nameCount > 0 && 6 + nameCount * 12 <= nameTable.length && stringBase <= nameTable.length,
      "wasm64 source name directory is in bounds");
    const names = [];
    for (let i = 0; i < nameCount; i++) {
      const at = nameBase + 6 + i * 12;
      const platform = fontBytes.readUInt16BE(at), encoding = fontBytes.readUInt16BE(at + 2);
      const language = fontBytes.readUInt16BE(at + 4), id = fontBytes.readUInt16BE(at + 6);
      const length = fontBytes.readUInt16BE(at + 8), offset = fontBytes.readUInt16BE(at + 10);
      ok(stringBase + offset + length <= nameTable.length, "wasm64 source name bytes are in bounds");
      names.push({ platform, encoding, language, id, bytes: fontBytes.subarray(nameBase + stringBase + offset,
        nameBase + stringBase + offset + length) });
    }
    const unicodeName = names.findIndex(n => n.platform === 3 && (n.encoding === 1 || n.encoding === 10) &&
      n.language === 0x409 && n.id === 1 && n.bytes.length > 4 && n.bytes.length % 2 === 0);
    ok(unicodeName >= 0, "wasm64 source has a UTF-16BE English family name");
    const nameScratch = 0x80_a840_0000n, nameOut = nameScratch + 1n;
    mapRange(nameScratch, 73728); /* 16-byte header plus the maximum 65535-byte string. */
    const nameReq = (index, countOnly, out, flags = 0) => {
      const req = Buffer.alloc(KWFEX_FT_REQ_BYTES);
      req.writeUInt32LE(KWFEX_FT_REQ_MAGIC, 0); req.writeUInt32LE(KWFEX_FT_REQ_VER, 4);
      req.writeUInt32LE(KWFEX_FT_OP.SFNT_NAME, 8); req.writeUInt32LE(countOnly, 12);
      req.writeUInt32LE(index, 16); req.writeUInt32LE(flags, 20);
      req.writeBigUInt64LE(freshH, 40); req.writeBigUInt64LE(out, 80);
      return req;
    };
    const nameCalls = () => w64Ex.m2r_glyph_call_count(12), beforeNames = nameCalls();
    const getName = (index, countOnly, out, bytes) => {
      writeFn(out, Buffer.alloc(17 + bytes, 0xa5));
      const before = nameCalls(), result = pageDispatch.dispatch(nameReq(index, countOnly, out));
      ok(result.accepted && result.status === 0 && nameCalls() === before + 1, "wasm64 SFNT name succeeds and counts once");
      const reply = Buffer.from(readFn(out, 17 + bytes));
      ok(reply[16 + bytes] === 0xa5, "wasm64 SFNT name has no trailing NUL");
      return reply;
    };
    const nameCountReply = getName(0, 1, nameOut, 0);
    ok(nameCountReply.subarray(0, 12).every(b => b === 0) && nameCountReply.readUInt32LE(12) === nameCount,
      "wasm64 SFNT name count matches the directory");
    const checkName = (reply, name) => {
      ok(reply.readUInt16LE(0) === name.platform && reply.readUInt16LE(2) === name.encoding &&
         reply.readUInt16LE(4) === name.language && reply.readUInt16LE(6) === name.id &&
         reply.readUInt32LE(8) === name.bytes.length && reply.readUInt32LE(12) === nameCount &&
         reply.subarray(16, 16 + name.bytes.length).equals(name.bytes),
        "wasm64 SFNT name fields and raw bytes match the font");
    };
    for (let i = 0; i < nameCount; i++) checkName(getName(i, 0, nameOut, names[i].bytes.length), names[i]);
    const utfName = names[unicodeName];
    const utfReply = getName(unicodeName, 0, nameScratch + 4096n - 20n, utfName.bytes.length);
    checkName(utfReply, utfName);
    ok(Buffer.from(utfReply.subarray(16, 16 + utfName.bytes.length)).swap16().toString("utf16le") === oracle.family_name &&
       nameCalls() === beforeNames + nameCount + 2,
      "wasm64 UTF-16BE family bytes decode correctly and successful names are counted");
    const nameCross = nameScratch + 4096n - 20n, nameSentinel = Buffer.alloc(16 + utfName.bytes.length, 0x5a);
    writeFn(nameCross, nameSentinel);
    const beforeNameFaults = nameCalls(), nameWrites = w64Writes;
    for (const req of [nameReq(0, 2, nameOut), nameReq(0, 0, nameOut, 1)]) {
      const result = pageDispatch.dispatch(req);
      ok(!result.accepted && result.status === 1, "wasm64 SFNT name rejects reserved fields");
    }
    const badName = pageDispatch.dispatch(nameReq(nameCount, 0, nameOut));
    const aliasedName = pageDispatch.dispatch(nameReq(0, 1, freshFace));
    roPages.add(nameScratch + 4096n);
    const protectedName = pageDispatch.dispatch(nameReq(unicodeName, 0, nameCross));
    roPages.delete(nameScratch + 4096n);
    ok(badName.accepted && badName.status !== 0 && aliasedName.accepted && aliasedName.status < 0 &&
       protectedName.accepted && protectedName.status === -5 && nameCalls() === beforeNameFaults && w64Writes === nameWrites &&
       Buffer.from(readFn(nameCross, nameSentinel.length)).equals(nameSentinel) &&
       Buffer.from(readFn(freshArena, 65536)).equals(beforeBadChange) && checkMaps() &&
       calls().every((n, i) => n === beforeBadChangeCalls[i]),
      "wasm64 SFNT name faults preserve both pages, face and pending glyph");

    /* The snapshot uses LP64 FreeType table structures, not the big-endian
     * on-disk layout. Check their scalar fields against the source tables. */
    const tablesReq = (out, field12 = 0, field16 = 0, flags = 0) => {
      const req = Buffer.alloc(KWFEX_FT_REQ_BYTES);
      req.writeUInt32LE(KWFEX_FT_REQ_MAGIC, 0); req.writeUInt32LE(KWFEX_FT_REQ_VER, 4);
      req.writeUInt32LE(KWFEX_FT_OP.SFNT_TABLES, 8); req.writeUInt32LE(field12, 12);
      req.writeUInt32LE(field16, 16); req.writeUInt32LE(flags, 20);
      req.writeBigUInt64LE(freshH, 40); req.writeBigUInt64LE(out, 80);
      return req;
    };
    const tableCalls = () => w64Ex.m2r_glyph_call_count(13);
    const tablesOut = nameScratch + 8193n, tablesCross = nameScratch + 16384n - 904n;
    const snapshotTables = (out) => {
      writeFn(out, Buffer.alloc(1809, 0xa5));
      const before = tableCalls(), result = pageDispatch.dispatch(tablesReq(out));
      ok(result.accepted && result.status === 0 && tableCalls() === before + 1,
        "wasm64 SFNT table snapshot succeeds and counts once");
      const bytes = Buffer.from(readFn(out, 1809));
      ok(bytes[1808] === 0xa5, "wasm64 SFNT snapshot writes exactly 1808 bytes");
      return bytes.subarray(0, 1808);
    };
    const snapshot = snapshotTables(tablesOut);
    const specs = [
      { tag: 0x68656164, size: 96, fields: [[0, 0, "widei"], [8, 4, "widei"], [24, 12, "wideu"],
        [32, 16, "u16"], [34, 18, "u16"], [72, 36, "i16"], [74, 38, "i16"], [76, 40, "i16"],
        [78, 42, "i16"], [80, 44, "u16"], [82, 46, "u16"], [86, 50, "i16"]] },
      { tag: 0x6d617870, size: 40, fields: [[0, 0, "widei"], [8, 4, "u16"], [10, 6, "u16"],
        [12, 8, "u16"], [14, 10, "u16"]] },
      { tag: 0x4f532f32, size: 136, fields: [[0, 0, "u16"], [2, 2, "i16"], [4, 4, "u16"],
        [6, 6, "u16"], [8, 8, "u16"], [30, 30, "i16"], [48, 42, "wideu"], [56, 46, "wideu"],
        [64, 50, "wideu"], [72, 54, "wideu"], [84, 62, "u16"], [90, 68, "i16"], [92, 70, "i16"],
        [94, 72, "i16"], [96, 74, "u16"], [98, 76, "u16"]] },
      { tag: 0x68686561, size: 56, fields: [[0, 0, "widei"], [8, 4, "i16"], [10, 6, "i16"],
        [12, 8, "i16"], [14, 10, "u16"], [16, 12, "i16"], [18, 14, "i16"], [20, 16, "i16"],
        [22, 18, "i16"], [24, 20, "i16"], [26, 22, "i16"], [36, 32, "i16"], [38, 34, "u16"]] },
      { tag: 0x76686561, size: 56, fields: [[0, 0, "widei"], [8, 4, "i16"], [10, 6, "i16"],
        [12, 8, "i16"], [14, 10, "u16"], [38, 34, "u16"]] },
      { tag: 0x706f7374, size: 64, fields: [[0, 0, "widei"], [8, 4, "widei"], [16, 8, "i16"],
        [18, 10, "i16"], [24, 12, "wideu"], [32, 16, "wideu"], [40, 20, "wideu"], [48, 24, "wideu"], [56, 28, "wideu"]] },
      { tag: 0x50434c54, size: 64, fields: [[0, 0, "widei"], [8, 4, "wideu"], [16, 8, "u16"], [18, 10, "u16"]] },
    ];
    ok(snapshot.subarray(14, 16).every(b => b === 0), "wasm64 SFNT snapshot header padding is zero");
    for (let i = 0; i < specs.length; i++) {
      const spec = specs[i], table = tables.get(spec.tag), size = snapshot.readUInt16LE(i * 2);
      const slot = snapshot.subarray(16 + i * 256, 16 + (i + 1) * 256);
      if (!table) {
        ok(size === 0 && slot.every(b => b === 0), "wasm64 missing SFNT table has an empty snapshot");
        continue;
      }
      ok(size === spec.size && slot.subarray(size).every(b => b === 0), "wasm64 SFNT table has its LP64 size");
      const raw = fontBytes.subarray(table.offset, table.offset + table.length);
      for (const [dst, src, type] of spec.fields) {
        let same;
        if (type === "u16") same = slot.readUInt16LE(dst) === raw.readUInt16BE(src);
        else if (type === "i16") same = slot.readInt16LE(dst) === raw.readInt16BE(src);
        else if (type === "wideu") same = slot.readBigUInt64LE(dst) === BigInt(raw.readUInt32BE(src));
        else same = slot.readBigInt64LE(dst) === BigInt(raw.readInt32BE(src));
        ok(same, `wasm64 SFNT table ${i} field ${src} matches the raw font`);
      }
      if (i === 3 || i === 4) ok(slot.subarray(40, 56).every(b => b === 0),
        "wasm64 SFNT metrics pointers never leave FreeType");
    }
    ok(snapshotTables(tablesCross).equals(snapshot), "wasm64 SFNT snapshot is identical across pages");
    const beforeTablesFaults = tableCalls(), tablesWrites = w64Writes;
    const tableSentinel = Buffer.alloc(1808, 0x5a);
    writeFn(tablesCross, tableSentinel);
    for (const req of [tablesReq(tablesOut, 1), tablesReq(tablesOut, 0, 1), tablesReq(tablesOut, 0, 0, 1)]) {
      const result = pageDispatch.dispatch(req);
      ok(!result.accepted && result.status === 1, "wasm64 SFNT snapshot rejects reserved fields");
    }
    const aliasedTables = pageDispatch.dispatch(tablesReq(freshFace));
    const nullTables = pageDispatch.dispatch(tablesReq(0n));
    roPages.add((tablesCross & ~PAGE_MASK) + 4096n);
    const protectedTables = pageDispatch.dispatch(tablesReq(tablesCross));
    roPages.delete((tablesCross & ~PAGE_MASK) + 4096n);
    ok(aliasedTables.accepted && aliasedTables.status < 0 && nullTables.accepted && nullTables.status < 0 &&
       protectedTables.accepted && protectedTables.status === -5 && tableCalls() === beforeTablesFaults &&
       w64Writes === tablesWrites && Buffer.from(readFn(tablesCross, 1808)).equals(tableSentinel) &&
       Buffer.from(readFn(freshArena, 65536)).equals(beforeBadChange) && checkMaps() &&
       calls().every((n, i) => n === beforeBadChangeCalls[i]),
      "wasm64 SFNT snapshot faults preserve both pages, face and pending glyph");

    /* Rasterize a 4x4 square through guest pointers. The two padding bytes
     * per row must survive, including when the destination crosses a page. */
    const olVa = nameScratch + 32768n, ptsVa = olVa + 64n, tagsVa = olVa + 128n;
    const contoursVa = olVa + 136n, bmpVa = olVa + 160n, pixelsVa = olVa + 256n;
    const crossPixels = nameScratch + 36864n - 12n;
    const ol = Buffer.alloc(40), pts = Buffer.alloc(64), contours = Buffer.alloc(2);
    ol.writeInt16LE(1, 0); ol.writeInt16LE(4, 2);
    ol.writeBigUInt64LE(ptsVa, 8); ol.writeBigUInt64LE(tagsVa, 16); ol.writeBigUInt64LE(contoursVa, 24);
    for (const [i, [x, y]] of [[0, 0], [256, 0], [256, 256], [0, 256]].entries()) {
      pts.writeBigInt64LE(BigInt(x), i * 16); pts.writeBigInt64LE(BigInt(y), i * 16 + 8);
    }
    contours.writeInt16LE(3, 0);
    writeFn(olVa, ol); writeFn(ptsVa, pts); writeFn(tagsVa, Buffer.alloc(4, 1)); writeFn(contoursVa, contours);
    const bitmap = (dst) => {
      const b = Buffer.alloc(40); /* LP64 FT_Bitmap */
      b.writeUInt32LE(4, 0); b.writeUInt32LE(4, 4); b.writeInt32LE(6, 8);
      // Wine leaves the grayscale target's unused fields unspecified.
      b.writeBigUInt64LE(dst, 16); b.fill(0xa5, 24); b[26] = 2; /* FT_PIXEL_MODE_GRAY */
      return b;
    };
    const bitmapReq = (dst) => {
      const req = Buffer.alloc(KWFEX_FT_REQ_BYTES);
      req.writeUInt32LE(KWFEX_FT_REQ_MAGIC, 0); req.writeUInt32LE(KWFEX_FT_REQ_VER, 4);
      req.writeUInt32LE(KWFEX_FT_OP.OUTLINE_BITMAP, 8); req.writeBigUInt64LE(libH2, 32);
      req.writeBigUInt64LE(olVa, 48); req.writeUInt32LE(24, 72);
      req.writeBigUInt64LE(dst, 80); req.writeBigUInt64LE(bmpVa, 104);
      return req;
    };
    const bitmapCalls = () => w64Ex.m2r_glyph_call_count(14);
    const pixelInit = Buffer.alloc(24);
    for (let row = 0; row < 4; row++) pixelInit.fill(0x7b, row * 6 + 4, row * 6 + 6);
    writeFn(bmpVa, bitmap(pixelsVa)); writeFn(pixelsVa, pixelInit);
    const beforeBitmap = bitmapCalls(), rendered = pageDispatch.dispatch(bitmapReq(pixelsVa));
    const pixels = Buffer.from(readFn(pixelsVa, 24));
    ok(rendered.accepted && rendered.status === 0 && bitmapCalls() === beforeBitmap + 1 &&
       [0, 1, 2, 3].every(row => pixels.subarray(row * 6, row * 6 + 4).some(b => b !== 0) &&
         pixels[row * 6 + 4] === 0x7b && pixels[row * 6 + 5] === 0x7b) &&
       Buffer.from(readFn(bmpVa, 40)).equals(bitmap(pixelsVa)),
      "wasm64 outline bitmap renders gray pixels and preserves row padding");
    const badBitmapReqs = [12, 16, 20].map(off => {
      const req = bitmapReq(pixelsVa); req.writeUInt32LE(1, off); return req;
    });
    const beforeBitmapFault = bitmapCalls(), bitmapWrites = w64Writes;
    for (const req of badBitmapReqs) {
      const result = pageDispatch.dispatch(req);
      ok(!result.accepted && result.status === 1, "wasm64 outline bitmap rejects reserved fields");
    }
    writeFn(bmpVa, bitmap(crossPixels)); writeFn(crossPixels, pixelInit);
    roPages.add(nameScratch + 36864n);
    const bitmapFault = pageDispatch.dispatch(bitmapReq(crossPixels));
    roPages.delete(nameScratch + 36864n);
    ok(bitmapFault.accepted && bitmapFault.status === -5 && bitmapCalls() === beforeBitmapFault && w64Writes === bitmapWrites &&
       Buffer.from(readFn(crossPixels, 24)).equals(pixelInit) &&
       Buffer.from(readFn(bmpVa, 40)).equals(bitmap(crossPixels)) && Buffer.from(readFn(olVa, 40)).equals(ol) &&
       Buffer.from(readFn(ptsVa, 64)).equals(pts),
      "wasm64 protected outline bitmap destination has no partial writes");

    /* Each FT_Library owns its interpreter setting, even while both live. */
    ok(w64Ex.m2r_init_library(VA_C + 832n) === 0 && w64Ex.m2r_init_library(VA_C + 840n) === 0,
      "wasm64 open two independent FreeType libraries");
    const libOne = readWord(VA_C + 832n), libTwo = readWord(VA_C + 840n), versionOut = VA_C + 848n;
    const propertyReq = (op, lib, selector = 0, value = 0, flags = 0) => {
      const req = Buffer.alloc(KWFEX_FT_REQ_BYTES);
      req.writeUInt32LE(KWFEX_FT_REQ_MAGIC, 0); req.writeUInt32LE(KWFEX_FT_REQ_VER, 4);
      req.writeUInt32LE(op, 8); req.writeUInt32LE(selector, 12); req.writeUInt32LE(value, 16);
      req.writeUInt32LE(flags, 20); req.writeBigUInt64LE(lib, 32); req.writeBigUInt64LE(versionOut, 80);
      return req;
    };
    const getVersion = (lib) => {
      writeFn(versionOut, Buffer.alloc(5, 0xa5));
      const result = pageDispatch.dispatch(propertyReq(KWFEX_FT_OP.GET_TT_VERSION, lib));
      const bytes = Buffer.from(readFn(versionOut, 5));
      ok(result.accepted && result.status === 0 && bytes[4] === 0xa5, "wasm64 read TT version as u32");
      return bytes.readUInt32LE(0);
    };
    const setVersion = (lib, value) => pageDispatch.dispatch(propertyReq(KWFEX_FT_OP.SET_LIBRARY_PROPERTY, lib, 1, value));
    const originalVersion = getVersion(libOne);
    ok(libOne !== libTwo && originalVersion === 40 && getVersion(libTwo) === 40,
      "wasm64 both libraries start with the default TT interpreter 40");
    const changedVersion = setVersion(libOne, 35);
    ok(changedVersion.accepted && changedVersion.status === 0 && getVersion(libOne) === 35 && getVersion(libTwo) === 40,
      "wasm64 setting TT interpreter on one library leaves the other unchanged");
    const restoredVersion = setVersion(libOne, originalVersion);
    ok(restoredVersion.accepted && restoredVersion.status === 0 && getVersion(libOne) === originalVersion &&
       getVersion(libTwo) === 40 && w64Ex.m2r_done_library(libOne) === 0 && w64Ex.m2r_done_library(libTwo) === 0,
      "wasm64 restore TT interpreter and close both libraries");
    const beforePostChangeRender = calls();
    ok(dispatch.dispatch(outlineReq(KWFEX_FT_OP.RENDER_CURRENT_SLOT, nativeA.glyph_index)).status === 0 &&
       calls().every((n, i) => n - beforePostChangeRender[i] === [0, 0, 1, 0, 0, 0][i]),
      "wasm64 failed charmap changes preserve the pending outline");
    const beforeEmptyRetry = calls(), emptyRetryWrites = w64Writes;
    const loadedArena = Buffer.from(readFn(freshArena, 65536));
    ok(w64Ex.m2r_publish_new_x86_face(freshH, freshArena, 65536, VA_C + 768n, VA_C + 776n) < 0 &&
       calls().every((n, i) => n === beforeEmptyRetry[i]) && w64Writes === emptyRetryWrites &&
       Buffer.from(readFn(freshArena, 65536)).equals(loadedArena),
      "wasm64 loaded face cannot be republished as empty");

    // Invalid LCD edits reject and invalidate the cached size. Keep these
    // checks after the existing size-sensitive cases and restore it explicitly
    // before each load.
    for (const [field, label, edit] of [
      ["points", "out-of-range coordinates", (points, n) => {
        for (let i = 0; i < n; ++i) {
          const x = points.readBigInt64LE(i * 16) + (1n << 22n) + 65536n;
          ok(x > (1n << 22n), "wasm64 invalid LCD coordinate exceeds 2^22");
          points.writeBigInt64LE(x, i * 16);
        }
      }],
      ["tags", "changed curve tag", tags => { tags[0] ^= 1; }],
    ]) {
      ok(w64Ex.m2r_set_pixel_sizes(freshH, oracle.pixel_size, freshArena, 65536) === 0,
        `wasm64 restore size before ${label}`);
      loadOutline(KWFEX_FT_OP.LOAD_OUTLINE_CHAR, 65, [0, 1, 0, 0, 0, 0], nativeA);
      editPublishedOutline(field, edit);
      const before = calls(), writes = w64Writes, arena = Buffer.from(readFn(freshArena, 65536));
      const receipt = Buffer.from(readFn(VA_C + 768n, 16));
      const result = dispatch.dispatch(currentModeReq(3));
      ok(result.accepted && result.status < 0 && calls().every((n, i) => n === before[i]) && w64Writes === writes &&
         Buffer.from(readFn(freshArena, 65536)).equals(arena) && Buffer.from(readFn(VA_C + 768n, 16)).equals(receipt),
        `wasm64 LCD ${label} rejects without rendering or writing`);
    }
    ok(w64Ex.m2r_done_face(freshH) === 0 && w64Ex.m2r_set_pixel_sizes(freshH, oracle.pixel_size, freshArena, 65536) < 0 &&
       w64Ex.m2r_done_library(libH2) === 0 && w64Ex.m2r_done_library(libH2) < 0,
      "wasm64 close face then library rejects stale handles");
    ok(w64Ex.m2r_init_library(VA_C + 784n) === 0, "wasm64 reopen library");
    const reopenedLib = readWord(VA_C + 784n);
    const oldOutput = Buffer.from(readFn(VA_C + 752n, 16));
    ok(reopenedLib !== libH2 && w64Ex.m2r_new_memory_face(VA_C + 160n, 1n, freshArena, 65536,
      VA_C + 752n, VA_C + 760n) < 0 && Buffer.from(readFn(VA_C + 752n, 16)).equals(oldOutput),
      "wasm64 reopened library rejects the old library handle");
    const reopenedFace = openFace(reopenedLib);
    ok(w64Ex.m2r_done_library(reopenedLib) < 0 && w64Ex.m2r_done_face(reopenedFace) === 0 &&
       w64Ex.m2r_done_library(reopenedLib) === 0, "wasm64 reopened library owns and closes its face");
  }
  console.log(`M2_FT_SLICE_COSTS cold_face_read_slices_4k_baseline=191 cold_face_read_slices_64k_span=${coldFaceReads} warm_batch64_read_slices=${warm64Reads} warm_batch64_write_slices=${warm64Writes} writes_per_glyph=${(warm64Writes / 64).toFixed(2)}`);
  ok(w64Res.benchBytes === summary.up64.benchBytes,
    `wasm64 benchBytes=${w64Res.benchBytes} == up64 ${summary.up64.benchBytes}`);
  summary.wasm64_bench = { benchBytes: w64Res.benchBytes, benchMedianMs: w64Res.benchMedianMs, coldFaceReads, warm64Reads, warm64Writes, note: "raw_memory64_js_stub_fastmem" };
  wasm64Exec = `PASS(imports=${w64Imports.length},ptr=8,long=8,native_parity=exact,full_x86_abi=exact,dual_heap=true,smooth_sha256=exact,warm64_reads=${warm64Reads})`;
}

const report = {
  schema: "kwfex-z3-m2-freetype-real-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  freetypeVersion: oracle.freetype_version,
  font: oracle.family_name,
  numGlyphs: oracle.num_glyphs,
  glyphsChecked: oracle.glyphs.map((g) => g.char),
  checks,
  variants: summary,
  bench: {
    glyphs: 64,
    pixelSize: 32,
    range: "ASCII 32..95",
    totalBytes: summary.up64.benchBytes,
    w32_up64_dtlb_ms: summary.up64.benchMedianMs,
    w64_raw_lp64_stub_ms: summary.wasm64_bench ? summary.wasm64_bench.benchMedianMs : null,
    note: "w32 runs lowered Z3 DTLB+page-slice FastMem; w64 runs raw memory64 w/ JS FastMem stub (v8_mock_tlb_only)",
  },
  wasm64Exec,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_M2_FREETYPE_REAL_CHECK] ft=${oracle.freetype_version} font='${oracle.family_name}' num_glyphs=${oracle.num_glyphs} glyphs=${oracle.glyphs.map((g) => g.char).join("")} smooth_sha256=exact checks=${checks} variants=up64,up64_shared,up32,up32_shared imports=12 dummy_writes=0 native_x86_64_parity=exact zero_mem0_escape=true bench64_bytes=${summary.up64.benchBytes} w32_up64_ms=${summary.up64.benchMedianMs} w64_lp64_stub_ms=${summary.wasm64_bench ? summary.wasm64_bench.benchMedianMs : "skip"} wasm64_exec=${wasm64Exec}`);

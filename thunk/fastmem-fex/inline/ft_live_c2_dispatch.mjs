#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * ABI 10 CPUID Host Dispatch Adapter for Real FreeType 2.13.3 ("KFT1", 128B).
 * Reusable by Z2/C2 live Linux runners to invoke Z3-lowered m2_ft_real_w32_up64.wasm
 * (12 imports, mem1 page-slice) OR m2_ft_real_w64.wasm (LP64 memory64).
 *
 * Enforces M1-RESTART-0101-1203 invariants:
 *   - Whole-request validation & magic/version/op check BEFORE any mutation.
 *   - Strict separation between pre-accept unsupported (status 1/2, 0 bytes
 *     mutated) and post-accept faults (status < 0, never silently recomputed).
 *
 * CLI --selftest verifies the compiled x86-64 guest probe ELF ABI JSON matches
 * m2_ft_real_w64.wasm 27/27 AND executes a full KFT1 packet dispatch round-trip
 * over a standalone mock backing (strictly labeled v8_mock_tlb_only,
 * liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export const KWFEX_FT_REQ_MAGIC = 0x3154464b; /* "KFT1" LE */
export const KWFEX_FT_REQ_VER = 1;
export const KWFEX_FT_REQ_BYTES = 128;

/* Wine's outline flags and target modes (NORMAL, MONO, LCD, LCD_V). */
const OUTLINE_LOAD_FLAGS = 0x0007829a;
/* Exact FT_Load_* render combinations; zero selects the legacy export. */
const RENDER_LOAD_FLAGS = Object.freeze([
  0, 0x6, 0xe, 0x1000c, 0x3000c, 0x3000e, 0x4000c, 0x4000e,
]);
/* FT_Get_Advances load flags supported by the LP64 result publisher. */
const ADVANCE_LOAD_FLAGS = 0x200f0a1b;
const U64_MAX = 0xffffffffffffffffn;
const validGuestRange = (va, bytes) => va !== 0n && va <= U64_MAX - BigInt(bytes - 1);

export const KWFEX_FT_OP = Object.freeze({
  INIT_LIBRARY: 1,
  NEW_MEMORY_FACE: 2,
  LOAD_CHAR_PUBLISH: 3,
  RENDER_GLYPH_PUBLISH: 4,
  PUBLISH_FULL_X86_SLOT: 5,
  DONE_FACE: 6,
  SET_PIXEL_SIZES: 7,
  GET_CHAR_INDEX: 8,
  LOAD_GLYPH_PUBLISH: 9,
  GET_KERNING: 10,
  DONE_LIBRARY: 11,
  PUBLISH_NEW_X86_FACE: 12,
  RENDER_CHAR: 13,
  RENDER_GLYPH: 14,
  SET_CHAR_SIZE: 15,
  SET_TRANSFORM: 16,
  LOAD_OUTLINE_CHAR: 17,
  LOAD_OUTLINE_GLYPH: 18,
  RENDER_CURRENT_SLOT: 19,
  CHARMAP_PAGE: 20,
  CHANGE_CHARMAP: 21,
  LOAD_SFNT_TABLE: 22,
  SFNT_TABLE_INFO: 23,
  SFNT_NAME: 24,
  SFNT_TABLES: 25,
  OUTLINE_BITMAP: 26,
  LIBRARY_INFO: 27,
  SET_LIBRARY_PROPERTY: 28,
  GET_TT_VERSION: 29,
  WINFNT_HEADER: 30,
  NEW_MEMORY_FACE_INDEXED: 31,
  GET_ADVANCES: 32,
  GET_GLYPH_NAME: 33,
  GET_NAME_INDEX: 34,
  GET_CHAR_VARIANT: 35,
});

export function parseKft1Request(buf) {
  if (!buf || buf.length < KWFEX_FT_REQ_BYTES) {
    return { ok: false, preAccept: true, code: 1, reason: "short_req" };
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, KWFEX_FT_REQ_BYTES);
  const magic = dv.getUint32(0, true);
  const version = dv.getUint32(4, true);
  if (magic !== KWFEX_FT_REQ_MAGIC || version !== KWFEX_FT_REQ_VER) {
    return { ok: false, preAccept: true, code: 1, reason: "bad_magic_or_version" };
  }
  const op = dv.getUint32(8, true);
  if (op < 1 || op > KWFEX_FT_OP.GET_CHAR_VARIANT) {
    return { ok: false, preAccept: true, code: 2, reason: `unsupported_op_${op}` };
  }
  const renderLoad = op === KWFEX_FT_OP.RENDER_CHAR || op === KWFEX_FT_OP.RENDER_GLYPH;
  if (op === KWFEX_FT_OP.NEW_MEMORY_FACE_INDEXED &&
      (dv.getUint32(16, true) < 1 || dv.getUint32(16, true) > 65535)) {
    return { ok: false, preAccept: true, code: 1, reason: "invalid_collection_index" };
  }
  if (op === KWFEX_FT_OP.GET_KERNING && dv.getUint32(20, true) !== 0) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_kerning_flags" };
  }
  if ((op === KWFEX_FT_OP.RENDER_CHAR || op === KWFEX_FT_OP.RENDER_GLYPH) &&
      dv.getUint32(20, true) !== 0) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_render_flags" };
  }
  if (renderLoad && !RENDER_LOAD_FLAGS.includes(dv.getUint32(76, true))) {
    return { ok: false, preAccept: true, code: 1, reason: "invalid_render_load_flags" };
  }
  if ((op === KWFEX_FT_OP.SET_CHAR_SIZE || op === KWFEX_FT_OP.SET_TRANSFORM) &&
      dv.getUint32(20, true) !== 0) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_setter_flags" };
  }
  if ((op === KWFEX_FT_OP.LOAD_OUTLINE_CHAR || op === KWFEX_FT_OP.LOAD_OUTLINE_GLYPH ||
       op === KWFEX_FT_OP.RENDER_CURRENT_SLOT) && dv.getUint32(20, true) !== 0) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_outline_flags" };
  }
  if (op === KWFEX_FT_OP.RENDER_CURRENT_SLOT && ![0, 3, 4].includes(dv.getUint32(76, true))) {
    return { ok: false, preAccept: true, code: 1, reason: "invalid_render_mode" };
  }
  if (op === KWFEX_FT_OP.LOAD_OUTLINE_CHAR || op === KWFEX_FT_OP.LOAD_OUTLINE_GLYPH) {
    const flags = dv.getUint32(76, true), target = (flags >>> 16) & 0xf;
    if ((flags & ~OUTLINE_LOAD_FLAGS) !== 0 || ![0, 2, 3, 4].includes(target)) {
      return { ok: false, preAccept: true, code: 1, reason: "invalid_outline_load_flags" };
    }
  }
  if (op === KWFEX_FT_OP.CHARMAP_PAGE) {
    const first = dv.getUint32(12, true);
    if (dv.getUint32(20, true) !== 0 || first > 1 || (first === 1 && dv.getUint32(16, true) !== 0)) {
      return { ok: false, preAccept: true, code: 1, reason: "invalid_charmap_page" };
    }
  }
  if (op === KWFEX_FT_OP.CHANGE_CHARMAP &&
      (dv.getUint32(20, true) !== 0 || dv.getUint32(12, true) > 1)) {
    return { ok: false, preAccept: true, code: 1, reason: "invalid_charmap_change" };
  }
  if (op === KWFEX_FT_OP.LOAD_SFNT_TABLE && (dv.getUint32(12, true) !== 0 || dv.getUint32(20, true) !== 0)) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_sfnt_fields" };
  }
  if (op === KWFEX_FT_OP.SFNT_TABLE_INFO && (dv.getUint32(12, true) > 1 || dv.getUint32(20, true) !== 0)) {
    return { ok: false, preAccept: true, code: 1, reason: "invalid_sfnt_info" };
  }
  if (op === KWFEX_FT_OP.SFNT_NAME && (dv.getUint32(12, true) > 1 || dv.getUint32(20, true) !== 0)) {
    return { ok: false, preAccept: true, code: 1, reason: "invalid_sfnt_name" };
  }
  if (op === KWFEX_FT_OP.SFNT_TABLES &&
      (dv.getUint32(12, true) !== 0 || dv.getUint32(16, true) !== 0 || dv.getUint32(20, true) !== 0)) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_sfnt_tables_fields" };
  }
  if (op === KWFEX_FT_OP.OUTLINE_BITMAP &&
      (dv.getUint32(12, true) !== 0 || dv.getUint32(16, true) !== 0 || dv.getUint32(20, true) !== 0)) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_outline_bitmap_fields" };
  }
  if (op === KWFEX_FT_OP.LIBRARY_INFO &&
      (dv.getUint32(12, true) !== 0 || dv.getUint32(16, true) !== 0 || dv.getUint32(20, true) !== 0)) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_library_info_fields" };
  }
  if (op === KWFEX_FT_OP.SET_LIBRARY_PROPERTY && dv.getUint32(20, true) !== 0) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_library_property_flags" };
  }
  if (op === KWFEX_FT_OP.GET_TT_VERSION &&
      (dv.getUint32(12, true) !== 0 || dv.getUint32(16, true) !== 0 || dv.getUint32(20, true) !== 0)) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_tt_version_fields" };
  }
  if (op === KWFEX_FT_OP.WINFNT_HEADER &&
      (dv.getUint32(12, true) !== 0 || dv.getUint32(16, true) !== 0 || dv.getUint32(20, true) !== 0)) {
    return { ok: false, preAccept: true, code: 1, reason: "reserved_winfnt_header_fields" };
  }
  if (op === KWFEX_FT_OP.GET_ADVANCES) {
    const count = dv.getUint32(12, true);
    const flags = dv.getUint32(20, true);
    const out = dv.getBigUint64(80, true);
    if (count < 1 || count > 256 || (flags & ~ADVANCE_LOAD_FLAGS) !== 0 ||
        out === 0n || (out & 7n) !== 0n ||
        out > U64_MAX - BigInt(count * 8 - 1)) {
      return { ok: false, preAccept: true, code: 1, reason: "invalid_advances" };
    }
  }
  if (op >= KWFEX_FT_OP.GET_GLYPH_NAME && op <= KWFEX_FT_OP.GET_CHAR_VARIANT) {
    const size = dv.getUint32(12, true), code = dv.getUint32(16, true);
    const flags = dv.getUint32(20, true), out = dv.getBigUint64(80, true);
    const outBytes = op === KWFEX_FT_OP.GET_GLYPH_NAME ? 256 : 4;
    let valid = flags === 0 && (out & 3n) === 0n && validGuestRange(out, outBytes);
    if (op === KWFEX_FT_OP.GET_GLYPH_NAME) valid &&= size === 0;
    if (op === KWFEX_FT_OP.GET_NAME_INDEX) {
      const input = dv.getBigUint64(48, true), length = dv.getBigUint64(56, true);
      valid &&= size === 0 && code === 0 && length >= 1n && length <= 256n &&
        validGuestRange(input, Number(length)) &&
        (input + length <= out || out + 4n <= input);
      /* The publisher checks for a NUL in the bounded GuestVA input before
       * writing; this parser only has the wire packet, not guest memory. */
    }
    if (!valid) return { ok: false, preAccept: true, code: 1, reason: "invalid_name_or_variant" };
  }
  return {
    ok: true,
    op,
    pixelSize: dv.getUint32(12, true),
    charCode: dv.getUint32(16, true),
    flags: dv.getUint32(20, true),
    epoch: dv.getBigUint64(24, true),
    libHandle: dv.getBigUint64(32, true),
    faceHandle: dv.getBigUint64(40, true),
    fontVa: dv.getBigUint64(48, true),
    fontSize: dv.getBigUint64(56, true),
    sfntOffset: op === KWFEX_FT_OP.LOAD_SFNT_TABLE ? dv.getBigInt64(48, true) : null,
    arenaVa: dv.getBigUint64(64, true),
    arenaCap: dv.getUint32(72, true),
    kerningMode: dv.getUint32(76, true),
    renderLoadFlags: renderLoad ? dv.getUint32(76, true) : null,
    outHandleVa: dv.getBigUint64(80, true),
    outFaceVaSlot: dv.getBigUint64(88, true),
    outSlotVaSlot: dv.getBigUint64(96, true),
    outBmpMetaVa: dv.getBigUint64(104, true),
    /* Setter operations reuse wire words as signed values, never addresses. */
    charWidth: op === KWFEX_FT_OP.SET_CHAR_SIZE ? dv.getBigInt64(48, true) : null,
    charHeight: op === KWFEX_FT_OP.SET_CHAR_SIZE ? dv.getBigInt64(56, true) : null,
    transform: op === KWFEX_FT_OP.SET_TRANSFORM ? [48, 56, 80, 88, 96, 104].map(off => dv.getBigInt64(off, true)) : null,
  };
}

export function createFtLiveDispatch(exports) {
  const stats = {
    dispatched: 0,
    preAcceptUnsupported: 0,
    postAcceptFaults: 0,
  };
  return {
    stats,
    dispatch(reqBuf, { packedArgsVa = 0n } = {}) {
      const p = parseKft1Request(reqBuf);
      if (!p.ok) {
        stats.preAcceptUnsupported++;
        return { accepted: false, status: p.code, reason: p.reason };
      }
      stats.dispatched++;
      let rc = -1;
      switch (p.op) {
        case KWFEX_FT_OP.INIT_LIBRARY:
          rc = exports.m2r_init_library(p.outHandleVa);
          break;
        case KWFEX_FT_OP.NEW_MEMORY_FACE:
          rc = exports.m2r_new_memory_face(
            packedArgsVa, p.epoch, p.arenaVa, p.arenaCap, p.outHandleVa, p.outFaceVaSlot);
          break;
        case KWFEX_FT_OP.NEW_MEMORY_FACE_INDEXED:
          rc = exports.m2r_new_memory_face_indexed(
            packedArgsVa, p.epoch, p.arenaVa, p.arenaCap, p.outHandleVa, p.outFaceVaSlot, p.charCode);
          break;
        case KWFEX_FT_OP.LOAD_CHAR_PUBLISH:
          rc = exports.m2r_load_char_publish(
            p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outSlotVaSlot);
          break;
        case KWFEX_FT_OP.RENDER_GLYPH_PUBLISH:
          rc = exports.m2r_render_glyph_publish(
            p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outBmpMetaVa);
          break;
        case KWFEX_FT_OP.PUBLISH_FULL_X86_SLOT:
          /* One-call rendered glyph contract (wasm64): on status 0, read
           * *outFaceVaSlot -> face->glyph, including bitmap, bearings, metrics
           * and outline. No RENDER_GLYPH_PUBLISH is needed. The two output
           * slots must be distinct and outside all live arena ranges. Use op 3
           * for an unrendered load and op 4 for a separate render request. */
          rc = exports.m2r_publish_full_x86_slot(
            p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot);
          break;
        case KWFEX_FT_OP.DONE_FACE:
          rc = exports.m2r_done_face(p.faceHandle);
          break;
        case KWFEX_FT_OP.SET_PIXEL_SIZES:
          /* LP64 only: update the existing full view's size record. No glyph
           * is loaded or rendered, and the exact arena must already exist. */
          rc = exports.m2r_set_pixel_sizes(p.faceHandle, p.pixelSize, p.arenaVa, p.arenaCap);
          break;
        case KWFEX_FT_OP.GET_CHAR_INDEX:
          /* outHandleVa receives a zero-extended glyph index; zero means
           * .notdef and is a successful lookup. */
          rc = exports.m2r_get_char_index(p.faceHandle, p.charCode, p.outHandleVa);
          break;
        case KWFEX_FT_OP.LOAD_GLYPH_PUBLISH:
          /* The wire charCode field is a glyph index for op 9. This path
           * loads by index directly and cannot satisfy a char-code op 4. */
          rc = exports.m2r_publish_full_x86_glyph(
            p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot);
          break;
        case KWFEX_FT_OP.GET_KERNING:
          /* charCode and pixelSize hold the left and right glyph indices;
           * reserved0 holds FT_Kerning_Mode. The output is two signed i64s. */
          rc = exports.m2r_get_kerning(p.faceHandle, p.charCode, p.pixelSize, p.kerningMode, p.outHandleVa);
          break;
        case KWFEX_FT_OP.DONE_LIBRARY:
          /* The library handle is the one supplied at offset 32. */
          rc = exports.m2r_done_library(p.libHandle);
          break;
        case KWFEX_FT_OP.PUBLISH_NEW_X86_FACE:
          /* Publish the untouched size and empty slot of a new LP64 face. */
          rc = exports.m2r_publish_new_x86_face(
            p.faceHandle, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot);
          break;
        case KWFEX_FT_OP.RENDER_CHAR:
          /* Offset 76 selects the render load flags; zero keeps the original path. */
          if (p.renderLoadFlags === 0) {
            rc = exports.m2r_publish_render_char(
              p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot);
          } else {
            rc = exports.m2r_publish_render_char_flags(
              p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot, p.renderLoadFlags);
          }
          break;
        case KWFEX_FT_OP.RENDER_GLYPH:
          /* The same contract, with a glyph index in the charCode field. */
          if (p.renderLoadFlags === 0) {
            rc = exports.m2r_publish_render_glyph(
              p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot);
          } else {
            rc = exports.m2r_publish_render_glyph_flags(
              p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot, p.renderLoadFlags);
          }
          break;
        case KWFEX_FT_OP.SET_CHAR_SIZE:
          /* Width/height are signed 26.6 points; pixelSize/charCode carry
           * horizontal/vertical DPI. The arena identifies the live view. */
          rc = exports.m2r_set_char_size(
            p.faceHandle, p.charWidth, p.charHeight, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap);
          break;
        case KWFEX_FT_OP.SET_TRANSFORM:
          /* These six words are signed matrix/delta values, not pointers. */
          rc = exports.m2r_set_transform(p.faceHandle, ...p.transform);
          break;
        case KWFEX_FT_OP.LOAD_OUTLINE_CHAR:
          /* Offset 76 carries FT_Load_* flags for the outline load. */
          if (p.kerningMode === 0) {
            rc = exports.m2r_publish_outline_char(
              p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot);
          } else {
            rc = exports.m2r_publish_outline_char_flags(
              p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot, p.kerningMode);
          }
          break;
        case KWFEX_FT_OP.LOAD_OUTLINE_GLYPH:
          /* charCode carries a glyph index. */
          if (p.kerningMode === 0) {
            rc = exports.m2r_publish_outline_glyph(
              p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot);
          } else {
            rc = exports.m2r_publish_outline_glyph_flags(
              p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot, p.kerningMode);
          }
          break;
        case KWFEX_FT_OP.RENDER_CURRENT_SLOT:
          /* charCode is the expected index of the published outline; the
           * reserved word carries NORMAL (0), LCD (3), or LCD_V (4). */
          if (p.kerningMode === 0) {
            rc = exports.m2r_render_current_slot(
              p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot);
          } else {
            rc = exports.m2r_render_current_slot_mode(
              p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap, p.outFaceVaSlot, p.outSlotVaSlot,
              p.kerningMode);
          }
          break;
        case KWFEX_FT_OP.CHARMAP_PAGE:
          /* pixelSize selects first (1) or after (0); outHandleVa receives
           * 64 pairs of u32 character codes and glyph indices. */
          rc = exports.m2r_charmap_page(p.faceHandle, p.charCode, p.pixelSize, p.outHandleVa);
          break;
        case KWFEX_FT_OP.CHANGE_CHARMAP:
          /* Mode 0 sets the face's charmap by index; mode 1 selects by
           * FT_Encoding. charCode carries the index or encoding. */
          rc = exports.m2r_change_charmap(p.faceHandle, p.pixelSize, p.charCode, p.arenaVa, p.arenaCap);
          break;
        case KWFEX_FT_OP.LOAD_SFNT_TABLE:
          /* charCode is the SFNT tag. A zero length writes the table size
           * as u64; otherwise outHandleVa receives the requested bytes. */
          rc = exports.m2r_load_sfnt_table(p.faceHandle, p.charCode, p.sfntOffset, p.fontSize, p.outHandleVa);
          break;
        case KWFEX_FT_OP.SFNT_TABLE_INFO:
          /* pixelSize is count_only; charCode is the directory index. The
           * result is a pair of little-endian u64 values: tag and length. */
          rc = exports.m2r_sfnt_table_info(p.faceHandle, p.charCode, p.pixelSize, p.outHandleVa);
          break;
        case KWFEX_FT_OP.SFNT_NAME:
          /* The result has a 16-byte header followed by the raw name bytes.
           * count_only returns the header with only name_count populated. */
          rc = exports.m2r_sfnt_name(p.faceHandle, p.charCode, p.pixelSize, p.outHandleVa);
          break;
        case KWFEX_FT_OP.SFNT_TABLES:
          /* The output is the fixed LP64 snapshot of all seven parsed tables. */
          rc = exports.m2r_sfnt_tables(p.faceHandle, p.outHandleVa);
          break;
        case KWFEX_FT_OP.OUTLINE_BITMAP:
          /* fontVa points to an LP64 FT_Outline; outBmpMetaVa points to an
           * FT_Bitmap whose buffer is outHandleVa and holds arenaCap bytes. */
          rc = exports.m2r_outline_bitmap(p.libHandle, p.fontVa, p.outBmpMetaVa, p.outHandleVa, p.arenaCap);
          break;
        case KWFEX_FT_OP.LIBRARY_INFO:
          rc = exports.m2r_library_info(p.libHandle, p.outHandleVa);
          break;
        case KWFEX_FT_OP.SET_LIBRARY_PROPERTY:
          /* pixelSize selects interpreter version (1) or LCD filter (2);
           * charCode carries the property value. */
          rc = exports.m2r_set_library_property(p.libHandle, p.pixelSize, p.charCode);
          break;
        case KWFEX_FT_OP.GET_TT_VERSION:
          rc = exports.m2r_get_tt_version(p.libHandle, p.outHandleVa);
          break;
        case KWFEX_FT_OP.WINFNT_HEADER:
          rc = exports.m2r_winfnt_header(p.faceHandle, p.outHandleVa);
          break;
        case KWFEX_FT_OP.GET_ADVANCES:
          /* pixelSize is the glyph count; charCode is the first glyph index.
           * The output holds count LP64 FT_Fixed values. Preserve FT_Error. */
          rc = exports.m2r_get_advances(p.faceHandle, p.charCode, p.pixelSize, p.flags, p.outHandleVa);
          break;
        case KWFEX_FT_OP.GET_GLYPH_NAME:
          rc = exports.m2r_get_glyph_name(p.faceHandle, p.charCode, p.outHandleVa);
          break;
        case KWFEX_FT_OP.GET_NAME_INDEX:
          rc = exports.m2r_get_name_index(p.faceHandle, p.fontVa, Number(p.fontSize), p.outHandleVa);
          break;
        case KWFEX_FT_OP.GET_CHAR_VARIANT:
          /* pixelSize carries the variation selector, not a pixel size. */
          rc = exports.m2r_get_char_variant(p.faceHandle, p.charCode, p.pixelSize, p.outHandleVa);
          break;
      }
      if (rc < 0) stats.postAcceptFaults++;
      return { accepted: true, status: rc, op: p.op };
    },
  };
}

function makeReq(fields) {
  const b = Buffer.alloc(KWFEX_FT_REQ_BYTES);
  b.writeUInt32LE(fields.magic ?? KWFEX_FT_REQ_MAGIC, 0);
  b.writeUInt32LE(fields.version ?? KWFEX_FT_REQ_VER, 4);
  b.writeUInt32LE(fields.op ?? 0, 8);
  b.writeUInt32LE(fields.pixelSize ?? 32, 12);
  b.writeUInt32LE(fields.charCode ?? 65, 16);
  b.writeUInt32LE(fields.flags ?? 0, 20);
  b.writeBigUInt64LE(fields.epoch ?? 0n, 24);
  b.writeBigUInt64LE(fields.libHandle ?? 0n, 32);
  b.writeBigUInt64LE(fields.faceHandle ?? 0n, 40);
  b.writeBigUInt64LE(fields.fontVa ?? 0n, 48);
  b.writeBigUInt64LE(fields.fontSize ?? 0n, 56);
  b.writeBigUInt64LE(fields.arenaVa ?? 0n, 64);
  b.writeUInt32LE(fields.arenaCap ?? 0, 72);
  b.writeUInt32LE(fields.kerningMode ?? 0, 76);
  b.writeBigUInt64LE(fields.outHandleVa ?? 0n, 80);
  b.writeBigUInt64LE(fields.outFaceVaSlot ?? 0n, 88);
  b.writeBigUInt64LE(fields.outSlotVaSlot ?? 0n, 96);
  b.writeBigUInt64LE(fields.outBmpMetaVa ?? 0n, 104);
  return b;
}

if (process.argv.includes("--selftest")) {
  const opt = (k) => { const i = process.argv.indexOf(k); return i < 0 ? undefined : process.argv[i + 1]; };
  const w64Path = opt("--w64");
  const w32Path = opt("--w32-up64");
  const probeAbiPath = opt("--probe-abi");
  const fontPath = opt("--font");
  const oraclePath = opt("--oracle");
  const reportOut = opt("--report");
  assert.ok(w64Path && w32Path && probeAbiPath && fontPath && oraclePath,
    "missing required --selftest args");

  const probeAbi = JSON.parse(readFileSync(probeAbiPath, "utf8"));
  const oracle = JSON.parse(readFileSync(oraclePath, "utf8"));
  const fontBytes = readFileSync(fontPath);
  assert.equal(probeAbi.req_struct_bytes, KWFEX_FT_REQ_BYTES, "KFT1 struct must be 128B");
  assert.equal(probeAbi.ptr_bytes, 8, "x86-64 probe ptr=8");
  assert.equal(probeAbi.long_bytes, 8, "x86-64 probe long=8");

  const rawW64 = readFileSync(w64Path);
  const w64Mod = new WebAssembly.Module(rawW64);
  const PAGE_MASK = 4095n;
  const lmm = new Map();
  const backBuf = new Uint8Array(2 * 1024 * 1024);
  let nextOff = 0n;
  const ensurePage = (va) => {
    const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
    if (!lmm.has(pva)) { lmm.set(pva, nextOff); nextOff += 4096n; }
    return lmm.get(pva);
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
  w64Inst = new WebAssembly.Instance(w64Mod, {
    kwfex_guestva_raw: {
      preflight_read_span: () => 0,
      preflight_write_span: () => 0,
      page_slice_read_span: (va, maxB, outOffPtr) => {
        const cur = BigInt.asUintN(64, BigInt(va));
        const off = ensurePage(cur & ~PAGE_MASK) + (cur & PAGE_MASK);
        new DataView(w64Inst.exports.memory.buffer).setBigUint64(Number(outOffPtr), off, true);
        return Math.min(Number(maxB), 4096 - Number(cur & PAGE_MASK));
      },
      page_slice_write_span: (va, maxB, outOffPtr) => {
        const cur = BigInt.asUintN(64, BigInt(va));
        const off = ensurePage(cur & ~PAGE_MASK) + (cur & PAGE_MASK);
        new DataView(w64Inst.exports.memory.buffer).setBigUint64(Number(outOffPtr), off, true);
        return Math.min(Number(maxB), 4096 - Number(cur & PAGE_MASK));
      },
    },
    kwfex_backing_raw: {
      copy_b2p: (dst, srcOff, n) => new Uint8Array(w64Inst.exports.memory.buffer)
        .set(backBuf.subarray(Number(srcOff), Number(srcOff) + Number(n)), Number(dst)),
      copy_p2b: (dstOff, src, n) => backBuf.set(new Uint8Array(w64Inst.exports.memory.buffer)
        .subarray(Number(src), Number(src) + Number(n)), Number(dstOff)),
    },
  });

  const disp = createFtLiveDispatch(w64Inst.exports);
  const VA_ARGS = 0x80_b000_0000n, VA_RET = 0x80_b010_0000n, VA_GEN = 0x80_b020_0000n;
  const VA_CFACE = 0x80_b030_0000n, VA_OUT = 0x80_b040_0000n, VA_FONT = 0x80_b100_0000n;
  const VA_ARENA = 0x80_b200_0000n;
  for (const va of [VA_ARGS, VA_RET, VA_GEN, VA_CFACE, VA_OUT]) ensurePage(va);
  for (let i = 0; i < Math.ceil(fontBytes.length / 4096); i++) ensurePage(VA_FONT + BigInt(i * 4096));
  for (let i = 0; i < 16; i++) ensurePage(VA_ARENA + BigInt(i * 4096));
  writeFn(VA_FONT, fontBytes);

  /* 1. Verify pre-accept unsupported rejection (0 mutation) */
  assert.equal(disp.dispatch(makeReq({ magic: 0xdeadbeef, op: 1 })).accepted, false);
  assert.equal(disp.dispatch(makeReq({ op: 99 })).accepted, false);
  assert.equal(disp.stats.preAcceptUnsupported, 2);

  /* Check Wine's outline flag routing independently of the rasterizer. */
  const routes = [];
  const route = (name) => (...args) => { routes.push({ name, args }); return 0; };
  const faceDisp = createFtLiveDispatch({ m2r_new_memory_face: route("face"), m2r_new_memory_face_indexed: route("indexed") });
  const faceFields = { epoch: 7n, arenaVa: 12n, arenaCap: 65536, outHandleVa: 13n, outFaceVaSlot: 14n,
    pixelSize: 0xffffffff, flags: 0xffffffff };
  const faceArgs = [11n, 7n, 12n, 65536, 13n, 14n];
  assert.equal(faceDisp.dispatch(makeReq({ ...faceFields, op: KWFEX_FT_OP.NEW_MEMORY_FACE, charCode: 0xffffffff }),
    { packedArgsVa: 11n }).status, 0);
  assert.deepEqual(routes.pop(), { name: "face", args: faceArgs }, "op2 ignores unrelated fields");
  for (const index of [1, 65535]) {
    assert.equal(faceDisp.dispatch(makeReq({ ...faceFields, op: KWFEX_FT_OP.NEW_MEMORY_FACE_INDEXED, charCode: index }),
      { packedArgsVa: 11n }).status, 0);
    assert.deepEqual(routes.pop(), { name: "indexed", args: [...faceArgs, index] });
  }
  for (const index of [0, 65536, 0xffffffff]) {
    assert.equal(faceDisp.dispatch(makeReq({ ...faceFields, op: KWFEX_FT_OP.NEW_MEMORY_FACE_INDEXED, charCode: index })).accepted,
      false, "reject invalid collection index before dispatch");
  }
  assert.equal(routes.length, 0);
  const outlineDisp = createFtLiveDispatch({
    m2r_publish_outline_char: route("char"), m2r_publish_outline_glyph: route("glyph"),
    m2r_publish_outline_char_flags: route("char_flags"), m2r_publish_outline_glyph_flags: route("glyph_flags"),
    m2r_render_current_slot: route("render"), m2r_render_current_slot_mode: route("render_mode"),
  });
  const ignoreWidth = 0x200, noBitmap = 0x8, mono = 0x20000, lcd = 0x30000, lcdV = 0x40000;
  const vertical = 0x10, pedantic = 0x80;
  const noHinting = 0x2, noAutohint = 0x8000;
  const loadFlags = [0, ignoreWidth | noBitmap, ignoreWidth | noBitmap | mono,
    ignoreWidth | noBitmap | lcd, ignoreWidth | noBitmap | lcdV,
    ignoreWidth | noBitmap | vertical, ignoreWidth | noBitmap | pedantic | noHinting,
    ignoreWidth | noBitmap | mono | vertical | pedantic | noHinting | noAutohint];
  const outlineArgs = [11n, 32, 65, 12n, 65536, 13n, 14n];
  for (const [op, name] of [[KWFEX_FT_OP.LOAD_OUTLINE_CHAR, "char"], [KWFEX_FT_OP.LOAD_OUTLINE_GLYPH, "glyph"]]) {
    for (const load of loadFlags) {
      const req = makeReq({ op, faceHandle: 11n, pixelSize: 32, charCode: 65, arenaVa: 12n, arenaCap: 65536,
        outFaceVaSlot: 13n, outSlotVaSlot: 14n, kerningMode: load });
      assert.equal(outlineDisp.dispatch(req).status, 0);
      assert.deepEqual(routes.pop(), { name: load ? `${name}_flags` : name, args: load ? [...outlineArgs, load] : outlineArgs });
    }
    for (const load of [0x4, 0x10000, 0x50000, 0x60000, 0x70000, 0x80000, 0x30004, 0x80000000]) {
      assert.equal(outlineDisp.dispatch(makeReq({ op, kerningMode: load })).accepted, false, "reject other load modes");
    }
    assert.equal(outlineDisp.dispatch(makeReq({ op, flags: 4 })).accepted, false, "reject reserved outline flags");
  }
  for (const mode of [0, 3, 4]) {
    const req = makeReq({ op: KWFEX_FT_OP.RENDER_CURRENT_SLOT, faceHandle: 11n, pixelSize: 32,
      charCode: 65, arenaVa: 12n, arenaCap: 65536, outFaceVaSlot: 13n, outSlotVaSlot: 14n, kerningMode: mode });
    assert.equal(outlineDisp.dispatch(req).status, 0);
    assert.deepEqual(routes.pop(), { name: mode ? "render_mode" : "render", args: mode ? [...outlineArgs, mode] : outlineArgs });
  }
  for (const mode of [1, 2, 5, 0xffffffff]) {
    assert.deepEqual(outlineDisp.dispatch(makeReq({ op: KWFEX_FT_OP.RENDER_CURRENT_SLOT, kerningMode: mode })),
      { accepted: false, status: 1, reason: "invalid_render_mode" });
  }
  assert.equal(outlineDisp.dispatch(makeReq({ op: KWFEX_FT_OP.RENDER_CURRENT_SLOT, flags: 4 })).accepted, false);
  assert.equal(outlineDisp.dispatch(makeReq({ op: KWFEX_FT_OP.RENDER_CURRENT_SLOT, flags: 4, kerningMode: 3 })).accepted,
    false, "reject reserved flags for LCD rendering");
  assert.equal(routes.length, 0, "rejected requests never reach the outline exports");

  /* GET_ADVANCES returns a positive FreeType error unchanged, and rejects
   * malformed output ranges and flags before calling the publisher. */
  const advanceDisp = createFtLiveDispatch({
    m2r_get_advances: (...args) => { routes.push({ name: "advances", args }); return 0x10; },
  });
  for (const [count, flags, out] of [[1, 0, VA_OUT], [256, ADVANCE_LOAD_FLAGS, VA_OUT],
    [1, 2, 0xfffffffffffffff8n]]) {
    const result = advanceDisp.dispatch(makeReq({ op: KWFEX_FT_OP.GET_ADVANCES,
      faceHandle: 11n, pixelSize: count, charCode: 0xffffff00, flags, outHandleVa: out }));
    assert.deepEqual(result, { accepted: true, status: 0x10, op: KWFEX_FT_OP.GET_ADVANCES });
    assert.deepEqual(routes.pop(), { name: "advances", args: [11n, 0xffffff00, count, flags, out] });
  }
  for (const fields of [
    { pixelSize: 0 }, { pixelSize: 257 }, { pixelSize: 0xffffffff },
    { flags: 4 }, { flags: 0x80000000 }, { outHandleVa: 0n },
    { outHandleVa: VA_OUT + 1n }, { pixelSize: 2, outHandleVa: 0xfffffffffffffff8n },
  ]) {
    const result = advanceDisp.dispatch(makeReq({ op: KWFEX_FT_OP.GET_ADVANCES,
      pixelSize: 1, outHandleVa: VA_OUT, ...fields }));
    assert.deepEqual(result, { accepted: false, status: 1, reason: "invalid_advances" });
  }
  assert.equal(advanceDisp.dispatch(makeReq({ op: 36 })).accepted, false);
  assert.equal(routes.length, 0, "malformed advances never reach the publisher");

  const nameDisp = createFtLiveDispatch({
    m2r_get_glyph_name: (...args) => { routes.push({ name: "glyph_name", args }); return 0x10; },
    m2r_get_name_index: (...args) => { routes.push({ name: "name_index", args }); return 0; },
    m2r_get_char_variant: (...args) => { routes.push({ name: "char_variant", args }); return -5; },
  });
  const nameReq = (fields) => makeReq({ faceHandle: 11n, pixelSize: 0,
    charCode: 0, outHandleVa: VA_OUT, ...fields });
  assert.deepEqual(nameDisp.dispatch(nameReq({ op: KWFEX_FT_OP.GET_GLYPH_NAME, charCode: 65 })),
    { accepted: true, status: 0x10, op: KWFEX_FT_OP.GET_GLYPH_NAME });
  assert.deepEqual(routes.pop(), { name: "glyph_name", args: [11n, 65, VA_OUT] });
  for (const [input, length] of [[VA_OUT + 4n, 256n], [VA_OUT - 1n, 1n]]) {
    assert.equal(nameDisp.dispatch(nameReq({ op: KWFEX_FT_OP.GET_NAME_INDEX,
      fontVa: input, fontSize: length })).status, 0);
    assert.deepEqual(routes.pop(), { name: "name_index", args: [11n, input, Number(length), VA_OUT] });
  }
  assert.deepEqual(nameDisp.dispatch(nameReq({ op: KWFEX_FT_OP.GET_CHAR_VARIANT,
    charCode: 0x2764, pixelSize: 0xfe0f })),
    { accepted: true, status: -5, op: KWFEX_FT_OP.GET_CHAR_VARIANT });
  assert.deepEqual(routes.pop(), { name: "char_variant", args: [11n, 0x2764, 0xfe0f, VA_OUT] });
  assert.equal(nameDisp.stats.postAcceptFaults, 1, "negative guest fault remains post-accept");
  for (const op of [KWFEX_FT_OP.GET_GLYPH_NAME, KWFEX_FT_OP.GET_NAME_INDEX, KWFEX_FT_OP.GET_CHAR_VARIANT]) {
    for (const fields of [{ flags: 1 }, { outHandleVa: 0n }, { outHandleVa: VA_OUT + 2n }]) {
      assert.equal(nameDisp.dispatch(nameReq({ op, fontVa: VA_OUT + 4n, fontSize: 1n, ...fields })).accepted,
        false, "reject malformed name or variant request");
    }
  }
  for (const fields of [{ pixelSize: 1 }, { outHandleVa: 0xfffffffffffffffcn }]) {
    assert.equal(nameDisp.dispatch(nameReq({ op: KWFEX_FT_OP.GET_GLYPH_NAME, ...fields })).accepted, false);
  }
  for (const fields of [{ pixelSize: 1 }, { charCode: 1 }, { fontSize: 0n }, { fontSize: 257n },
    { fontVa: 0n }, { fontVa: 0xffffffffffffffffn, fontSize: 2n },
    { fontVa: VA_OUT - 1n, fontSize: 2n }, { fontVa: VA_OUT + 3n, fontSize: 2n }]) {
    assert.equal(nameDisp.dispatch(nameReq({ op: KWFEX_FT_OP.GET_NAME_INDEX,
      fontVa: VA_OUT + 4n, fontSize: 1n, ...fields })).accepted, false);
  }
  assert.equal(routes.length, 0, "malformed name or variant requests never reach the publisher");

  /* 2. Verify 27/27 ABI match: x86-64 guest probe ELF == wasm64 LP64 */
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
  assert.equal(w64Inst.exports.m2r_query_abi_lp64(VA_OUT), 0);
  const w64Abi = Buffer.from(readFn(VA_OUT, keys.length * 4));
  for (let i = 0; i < keys.length; i++) {
    assert.equal(w64Abi.readUInt32LE(i * 4), probeAbi[keys[i]], `guest probe ELF ABI ${keys[i]} mismatch`);
  }

  /* 3. INIT -> NEW_FACE -> PUBLISH_FULL_X86; consume the rendered glyph
   * directly, then check the separate RENDER operation for compatibility. */
  assert.equal(disp.dispatch(makeReq({ op: KWFEX_FT_OP.INIT_LIBRARY, outHandleVa: VA_OUT })).status, 0);
  const libH = Buffer.from(readFn(VA_OUT, 8)).readBigUInt64LE(0);
  const retB = Buffer.alloc(24);
  retB.writeBigUInt64LE(VA_FONT, 0); retB.writeBigUInt64LE(BigInt(fontBytes.length), 8); retB.writeBigUInt64LE(1n, 16);
  writeFn(VA_RET, retB);
  writeFn(VA_GEN, Buffer.alloc(16));
  const argsB = Buffer.alloc(32);
  argsB.writeBigUInt64LE(libH, 0); argsB.writeBigUInt64LE(VA_RET, 8);
  argsB.writeBigUInt64LE(VA_GEN, 16); argsB.writeBigUInt64LE(VA_CFACE, 24);
  writeFn(VA_ARGS, argsB);
  assert.equal(disp.dispatch(makeReq({
    op: KWFEX_FT_OP.NEW_MEMORY_FACE, epoch: 1n, arenaVa: VA_ARENA, arenaCap: 65536,
    outHandleVa: VA_OUT, outFaceVaSlot: VA_OUT + 8n,
  }), { packedArgsVa: VA_ARGS }).status, 0);
  const faceH = Buffer.from(readFn(VA_OUT, 8)).readBigUInt64LE(0);
  const calls = () => [0, 1, 2].map(k => w64Inst.exports.m2r_glyph_call_count(k));
  const beforeFull = calls();
  assert.equal(disp.dispatch(makeReq({
    op: KWFEX_FT_OP.PUBLISH_FULL_X86_SLOT, faceHandle: faceH, pixelSize: 32, charCode: 65,
    arenaVa: VA_ARENA, arenaCap: 65536, outFaceVaSlot: VA_OUT + 16n, outSlotVaSlot: VA_OUT + 24n,
  })).status, 0);
  assert.deepEqual(calls().map((n, i) => n - beforeFull[i]), [1, 1, 1], "one full request sets size, loads and renders once");
  /* Read-only consumer proof (ZERO guest backfill!): read slot->bitmap.* directly from slot_va */
  const pubFaceVa = Buffer.from(readFn(VA_OUT + 16n, 8)).readBigUInt64LE(0);
  const pubSlotVa = Buffer.from(readFn(VA_OUT + 24n, 8)).readBigUInt64LE(0);
  assert.equal(Buffer.from(readFn(pubFaceVa, probeAbi.sizeof_FT_FaceRec)).readBigUInt64LE(probeAbi.off_face_glyph),
    pubSlotVa, "full face->glyph is the returned slot");
  const gA = oracle.glyphs[0];
  const expSha = createHash("sha256").update(Buffer.from(gA.bitmap.hex, "hex")).digest("hex");
  const slotBuf0 = Buffer.from(readFn(pubSlotVa, probeAbi.sizeof_FT_GlyphSlotRec));
  const bmBase = probeAbi.off_slot_bitmap;
  assert.equal(slotBuf0.readBigUInt64LE(bmBase + probeAbi.off_bitmap_palette), 0n, "slot->bitmap.palette must be 0");
  assert.equal(slotBuf0.readUInt32LE(bmBase + probeAbi.off_bitmap_rows), gA.bitmap.rows, "slot->bitmap.rows");
  assert.equal(slotBuf0.readUInt32LE(bmBase + probeAbi.off_bitmap_width), gA.bitmap.width, "slot->bitmap.width");
  assert.equal(slotBuf0.readInt32LE(bmBase + probeAbi.off_bitmap_pitch), gA.bitmap.pitch, "slot->bitmap.pitch");
  assert.equal(slotBuf0.readUInt16LE(bmBase + probeAbi.off_bitmap_num_grays), gA.bitmap.num_grays, "slot->bitmap.num_grays");
  assert.equal(slotBuf0.readUInt8(bmBase + probeAbi.off_bitmap_pixel_mode), gA.bitmap.pixel_mode, "slot->bitmap.pixel_mode");
  assert.equal(slotBuf0.readUInt8(bmBase + probeAbi.off_bitmap_palette_mode), gA.bitmap.palette_mode, "slot->bitmap.palette_mode");
  assert.equal(slotBuf0.readInt32LE(probeAbi.off_slot_bitmap_left), gA.bitmap.bitmap_left, "slot->bitmap_left");
  assert.equal(slotBuf0.readInt32LE(probeAbi.off_slot_bitmap_top), gA.bitmap.bitmap_top, "slot->bitmap_top");
  const slotBmVa0 = slotBuf0.readBigUInt64LE(bmBase + probeAbi.off_bitmap_buffer);
  assert.ok(slotBmVa0 >= VA_ARENA && slotBmVa0 < VA_ARENA + 65536n, "slot->bitmap.buffer inside arena");
  const slotBmSha0 = createHash("sha256").update(readFn(slotBmVa0, gA.bitmap.hex.length / 2)).digest("hex");
  assert.equal(slotBmSha0, expSha, "read-only slot->bitmap.buffer SHA-256 exact match (zero backfill!)");

  assert.equal(disp.dispatch(makeReq({
    op: KWFEX_FT_OP.RENDER_GLYPH_PUBLISH, faceHandle: faceH, pixelSize: 32, charCode: 65,
    arenaVa: VA_ARENA, arenaCap: 65536, outBmpMetaVa: VA_OUT + 32n,
  })).status, 0);
  const mb = Buffer.from(readFn(VA_OUT + 32n, 40));
  const bva = mb.readBigUInt64LE(24);
  const blen = mb.readUInt32LE(32);
  const gotSha = createHash("sha256").update(readFn(bva, blen)).digest("hex");
  assert.equal(gotSha, expSha, "KFT1 dispatch render SHA-256 exact match");
  /* Confirm RENDER_GLYPH_PUBLISH also kept slot->bitmap in sync directly in GuestVA */
  const slotBuf1 = Buffer.from(readFn(pubSlotVa, probeAbi.sizeof_FT_GlyphSlotRec));
  assert.equal(slotBuf1.readBigUInt64LE(bmBase + probeAbi.off_bitmap_buffer), bva, "slot->bitmap.buffer synced with render");
  assert.equal(slotBuf1.readBigUInt64LE(bmBase + probeAbi.off_bitmap_palette), 0n, "slot->bitmap.palette remains 0");
  assert.equal(disp.dispatch(makeReq({ op: KWFEX_FT_OP.DONE_FACE, faceHandle: faceH })).status, 0);

  const w32Sha = createHash("sha256").update(readFileSync(w32Path)).digest("hex");
  const w64Sha = createHash("sha256").update(rawW64).digest("hex");
  const report = {
    schema: "kwfex-z3-m2-freetype-live-dispatch-report/v1",
    evidenceLabel: "v8_mock_tlb_only",
    liveLinuxIntegration: false,
    reqContract: "KFT1/128B",
    guestProbeAbiMatched: keys.length,
    slotBitmapReadOnlyZeroBackfill: true,
    w32Up64Sha256: w32Sha,
    w64Sha256: w64Sha,
    bitmapASha256: gotSha,
    dispatchStats: disp.stats,
  };
  if (reportOut) {
    mkdirSync(dirname(reportOut), { recursive: true });
    writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
  }
  console.log(`PASS [Z3_M2_FT_LIVE_DISPATCH_SELFTEST] req=KFT1/128B guest_probe_abi=${keys.length}/27 slot_bitmap_ro=true pre_accept_fb=${disp.stats.preAcceptUnsupported} dispatched=${disp.stats.dispatched} post_accept_faults=${disp.stats.postAcceptFaults} bmp_A_sha=${gotSha.slice(0, 12)} w32_up64_sha=${w32Sha.slice(0, 12)} w64_sha=${w64Sha.slice(0, 12)} liveLinuxIntegration=false`);
}

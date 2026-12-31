#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Node/V8 micro-comparison across:
 *   C      : checked per-pixel kwfex_guestva C imports (baseline)
 *   D0     : inline paged FastMem, NO MRU (direct-mapped TLB per op)
 *   D1     : inline paged FastMem, 1-slot read MRU (--hoist-mru --mru-read-slots 1)
 *   D2     : inline paged FastMem, 2-slot read MRU (--hoist-mru --mru-read-slots 2)
 *   D4     : inline paged FastMem, 4-slot read MRU (--hoist-mru --mru-read-slots 4)
 *   E      : Group E hoisted page-chunked translation loop (scalar inner loop, 0 per-pixel TLB/MRU checks)
 *   E_simd : Group E hoisted page-chunked translation loop (v128 4-pixel inner loop)
 *   F      : pure private memory 0 Wasm ceiling (scalar, zero GuestVA/TLB)
 *   F_simd : pure private memory 0 Wasm ceiling (v128 4-pixel, zero GuestVA/TLB)
 *
 * Workloads (5 pages = 20,480 bytes = 5,120 u32 pixels per stream):
 *   - copy_xor_u32     (1 read + 1 write stream)
 *   - blend_3stream_u32 (2 read + 1 write streams)
 *   - blend_4stream_u32 (3 read + 1 write streams)
 *
 * Layouts:
 *   - contiguous       : 5 consecutive guest frames placed consecutively in backing memory
 *   - scattered_5page  : 5 consecutive guest pages placed in scrambled noncontiguous frames with gaps
 *
 * IMPORTANT: Strictly labeled `v8_mock_tlb_microbench_only` (`liveLinuxIntegration: false`).
 * Uses `emitCounters: false` during ALL timed rounds so counter globals never skew TurboFan timings.
 * A separate counter-enabled pass records MRU / TLB hit counts for structural insight.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import {
  DEFAULT_TLB_LAYOUT,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
  emitGuestVAVariants,
  encS32,
  encS64,
  encSection,
  encStr,
  encU32,
  encU64,
  encVec,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const reportOut = opt("--report");
const groupECWasmPath = opt("--group-e-c-wasm");
const groupECSpWasmPath = opt("--group-e-c-sp-wasm");

const PAGE_SIZE = 4096n;
const PAGE_MASK = PAGE_SIZE - 1n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const NUM_PAGES = 5;
const N_PIXELS = (NUM_PAGES * Number(PAGE_SIZE)) / 4; /* 5120 u32 pixels */
const TOTAL_BYTES = N_PIXELS * 4;

const encFuncBody = (locals, expr) => {
  const body = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
  return [...encU32(body.length), ...body];
};
const encMemArg = (align, memidx, off = 0n) =>
  memidx === 0 ? [align, ...encU64(off)] : [align | 0x40, ...encU32(memidx), ...encU64(off)];
const sha256Hex = (u8) => createHash("sha256").update(u8).digest("hex");

/* === 1. Raw GuestVA pixel-kernel module (fed directly into emitGuestVAVariants) === */
function buildRawPixelModule() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])],                                     /* 0: copy_xor_u32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])],                          /* 1: blend_3stream_u32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])],               /* 2: blend_4stream_u32 */
  ];
  const imports = [[...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)]];
  const funcs = [encU32(0), encU32(1), encU32(2)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, ...encU32(0)],
    [...encStr("copy_xor_u32"), 0x00, ...encU32(0)],
    [...encStr("blend_3stream_u32"), 0x00, ...encU32(1)],
    [...encStr("blend_4stream_u32"), 0x00, ...encU32(2)],
  ];
  const ld1 = [0x28, ...encMemArg(2, 1, 0n)];
  const st1 = [0x36, ...encMemArg(2, 1, 0n)];
  const offCalc = (iLoc, offLoc) => [0x20, iLoc, 0xad, 0x42, 0x02, 0x86, 0x21, offLoc];
  const halfMask = [0x41, 0x01, 0x76, 0x41, ...encS32(0x7f7f7f7f), 0x71];

  const copyBody = encFuncBody(
    [{ count: 1, type: VAL_I32 }, { count: 1, type: VAL_I64 }],
    [
      0x02, 0x40, 0x03, 0x40,
        0x20, 0x03, 0x20, 0x02, 0x4f, 0x0d, 0x01,
        ...offCalc(3, 4),
        0x20, 0x00, 0x20, 0x04, 0x7c,
        0x20, 0x01, 0x20, 0x04, 0x7c, ...ld1,
        0x41, ...encS32(0x5a5a5a5a), 0x73,
        ...st1,
        0x20, 0x03, 0x41, 0x01, 0x6a, 0x21, 0x03,
        0x0c, 0x00,
      0x0b, 0x0b, 0x0b,
    ],
  );
  const blend3Body = encFuncBody(
    [{ count: 1, type: VAL_I32 }, { count: 1, type: VAL_I64 }],
    [
      0x02, 0x40, 0x03, 0x40,
        0x20, 0x04, 0x20, 0x03, 0x4f, 0x0d, 0x01,
        ...offCalc(4, 5),
        0x20, 0x00, 0x20, 0x05, 0x7c,
        0x20, 0x01, 0x20, 0x05, 0x7c, ...ld1, ...halfMask,
        0x20, 0x02, 0x20, 0x05, 0x7c, ...ld1, ...halfMask,
        0x6a,
        ...st1,
        0x20, 0x04, 0x41, 0x01, 0x6a, 0x21, 0x04,
        0x0c, 0x00,
      0x0b, 0x0b, 0x0b,
    ],
  );
  const blend4Body = encFuncBody(
    [{ count: 1, type: VAL_I32 }, { count: 1, type: VAL_I64 }],
    [
      0x02, 0x40, 0x03, 0x40,
        0x20, 0x05, 0x20, 0x04, 0x4f, 0x0d, 0x01,
        ...offCalc(5, 6),
        0x20, 0x00, 0x20, 0x06, 0x7c,
        0x20, 0x01, 0x20, 0x06, 0x7c, ...ld1, ...halfMask,
        0x20, 0x02, 0x20, 0x06, 0x7c, ...ld1, ...halfMask,
        0x6a,
        0x20, 0x03, 0x20, 0x06, 0x7c, ...ld1,
        0x73,
        ...st1,
        0x20, 0x05, 0x41, 0x01, 0x6a, 0x21, 0x05,
        0x0c, 0x00,
      0x0b, 0x0b, 0x0b,
    ],
  );
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec([copyBody, blend3Body, blend4Body])),
  ]);
}

/* === 2. Group E hoisted page-chunked translation module (scalar + v128 inner loops) === */
function buildGroupEModule() {
  /*
   * Uses the exact same kwfex-kwemu-tlb-layout/v1 (memory64 backing at memidx=0)
   * and hoisted page-slice algorithm as emitPageSliceHelpers in guestva_inline_emitter.mjs.
   * Outer loop translates each stream ONCE per 4 KiB page chunk; inner loop runs directly
   * on backing memory with ZERO per-pixel TLB, MRU, or fault checks!
   */
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_I32]])],                                                      /* 0: load_u32 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32]]), ...encVec([[VAL_I32]])],                                           /* 1: store_u32 */
    [TYPE_FUNC, ...encVec([]), ...encVec([[VAL_I32]])],                                                               /* 2: last_status / tlb_context_valid */
    [TYPE_FUNC, ...encVec([]), ...encVec([[VAL_I64]])],                                                               /* 3: tlb_read_base / tlb_write_base */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64]]), ...encVec([[VAL_I64]])],                                /* 4: page_slice(tlbBase, va, maxBytes) -> backingOff|-1 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])],                                         /* 5: copy_xor */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])],                              /* 6: blend_3 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])],                   /* 7: blend_4 */
  ];
  const imports = [
    [...encStr("kwfex_guestva_backing"), ...encStr("mem"), 0x02, 0x04, ...encU64(0n)],
    [...encStr("kwfex_guestva"), ...encStr("load_u32"), 0x00, ...encU32(0)],           /* f0 */
    [...encStr("kwfex_guestva"), ...encStr("store_u32"), 0x00, ...encU32(1)],          /* f1 */
    [...encStr("kwfex_guestva"), ...encStr("last_status"), 0x00, ...encU32(2)],        /* f2 */
    [...encStr("kwfex_guestva"), ...encStr("tlb_r_base"), 0x00, ...encU32(3)],         /* f3 */
    [...encStr("kwfex_guestva"), ...encStr("tlb_w_base"), 0x00, ...encU32(3)],         /* f4 */
    [...encStr("kwfex_guestva"), ...encStr("tlb_valid"), 0x00, ...encU32(2)],          /* f5 */
  ];
  /* funcs: f6=page_slice, f7=copy_xor, f8=copy_xor_simd, f9=blend_3, f10=blend_3_simd, f11=blend_4, f12=blend_4_simd */
  const funcs = [encU32(4), encU32(5), encU32(5), encU32(6), encU32(6), encU32(7), encU32(7)];
  /* g0 = gSpan (i64), g1 = gFault (i32) */
  const globals = [
    [VAL_I64, 0x01, 0x42, 0x00, 0x0b],
    [VAL_I32, 0x01, 0x41, 0x00, 0x0b],
  ];
  const exports = [
    [...encStr("copy_xor_u32"), 0x00, ...encU32(7)],
    [...encStr("copy_xor_v128"), 0x00, ...encU32(8)],
    [...encStr("blend_3stream_u32"), 0x00, ...encU32(9)],
    [...encStr("blend_3stream_v128"), 0x00, ...encU32(10)],
    [...encStr("blend_4stream_u32"), 0x00, ...encU32(11)],
    [...encStr("blend_4stream_v128"), 0x00, ...encU32(12)],
  ];

  const ld0 = [0x28, ...encMemArg(2, 0, 0n)];
  const st0 = [0x36, ...encMemArg(2, 0, 0n)];
  const vld0 = [0xfd, 0x00, ...encMemArg(0, 0, 0n)];
  const vst0 = [0xfd, 0x0b, ...encMemArg(0, 0, 0n)];
  const halfMaskS = [0x41, 0x01, 0x76, 0x41, ...encS32(0x7f7f7f7f), 0x71];
  const halfMaskV = [0x41, 0x01, 0xfd, ...encU32(0xad), 0x41, ...encS32(0x7f7f7f7f), 0xfd, ...encU32(0x11), 0xfd, ...encU32(0x4e)];
  const minI64 = (a, b, dst) => [0x20, a, 0x20, b, 0x20, a, 0x20, b, 0x54, 0x1b, 0x21, dst];

  /* f6: page_slice(0: tlbBase i64, 1: va i64, 2: maxBytes i64) -> backingOff i64 (sets g0=span) */
  const pageSliceBody = encFuncBody(
    [{ count: 4, type: VAL_I64 }], /* 3: off, 4: vpn, 5: entry, 6: avail */
    [
      0x42, 0x00, 0x24, 0x00,
      0x20, 0x00, 0x50, 0x04, 0x40, 0x42, ...encS64(-1n), 0x0f, 0x0b,
      0x20, 0x02, 0x50, 0x04, 0x40, 0x42, ...encS64(-1n), 0x0f, 0x0b,
      0x20, 0x01, 0x42, ...encS64(4095n), 0x83, 0x21, 0x03,
      0x42, ...encS64(4096n), 0x20, 0x03, 0x7d, 0x21, 0x06,
      0x20, 0x01, 0x42, ...encS64(12n), 0x88, 0x21, 0x04,
      0x20, 0x00, 0x20, 0x04, 0x42, ...encS64(16383n), 0x83, 0x42, 0x04, 0x86, 0x7c, 0x21, 0x05,
      0x20, 0x05, 0x29, ...encMemArg(3, 0, 0n),
      0x20, 0x04, 0x51, /* exact unmasked tag match (code_flag=1<<63 NEVER masked!) */
      0x04, 0x40,
        0x20, 0x02, 0x20, 0x06, 0x20, 0x02, 0x20, 0x06, 0x54, 0x1b, 0x24, 0x00,
        0x20, 0x01, 0x20, 0x05, 0x29, ...encMemArg(3, 0, 8n), 0x7c, 0x0f,
      0x0b,
      0x42, ...encS64(-1n), 0x0b,
    ],
  );

  const hoistHdr = (tlbRLoc, tlbWLoc, validLoc) => [
    0x41, 0x00, 0x24, 0x01,
    0x10, 0x03, 0x21, tlbRLoc,
    0x10, 0x04, 0x21, tlbWLoc,
    0x10, 0x05, 0x21, validLoc,
    0x20, validLoc, 0x45, 0x04, 0x40, 0x42, 0x00, 0x21, tlbRLoc, 0x42, 0x00, 0x21, tlbWLoc, 0x0b,
  ];
  const checkedSt = (vaLoc, tmpVal, faultBreakDepth) => [
    0x20, vaLoc, 0x20, tmpVal, 0x10, 0x01, 0x22, tmpVal,
    0x04, 0x40, 0x20, tmpVal, 0x24, 0x01, 0x0f, 0x0b,
  ];
  const checkedLd = (vaLoc, dstLoc, stLoc) => [
    0x20, vaLoc, 0x10, 0x00, 0x21, dstLoc,
    0x10, 0x02, 0x22, stLoc,
    0x04, 0x40, 0x20, stLoc, 0x24, 0x01, 0x0f, 0x0b,
  ];

  const makeCopy = (isSimd) => encFuncBody(
    [{ count: 8, type: VAL_I64 }, { count: 3, type: VAL_I32 }],
    /* 0:dst 1:src 2:n(i32) | 3:rem 4:tlbR 5:tlbW 6:dOff 7:aOff 8:chunk 9:pos 10:endPos | 11:valid 12:tmp 13:st */
    [
      ...hoistHdr(4, 5, 11),
      0x20, 0x02, 0xad, 0x42, 0x02, 0x86, 0x21, 0x03,
      0x02, 0x40, 0x03, 0x40,
        0x20, 0x03, 0x50, 0x0d, 0x01,
        0x20, 0x05, 0x20, 0x00, 0x20, 0x03, 0x10, 0x06, 0x21, 0x06,
        0x23, 0x00, 0x21, 0x08,
        0x20, 0x04, 0x20, 0x01, 0x20, 0x03, 0x10, 0x06, 0x21, 0x07,
        0x20, 0x06, 0x42, ...encS64(-1n), 0x51,
        0x20, 0x07, 0x42, ...encS64(-1n), 0x51, 0x72,
        0x04, 0x40,
          /* Cold/fault fallback: 1 pixel checked via C imports */
          ...checkedLd(1, 12, 13),
          0x20, 12, 0x41, ...encS32(0x5a5a5a5a), 0x73, 0x21, 12,
          ...checkedSt(0, 12, 1),
          0x20, 0x00, 0x42, 0x04, 0x7c, 0x21, 0x00,
          0x20, 0x01, 0x42, 0x04, 0x7c, 0x21, 0x01,
          0x20, 0x03, 0x42, 0x04, 0x7d, 0x21, 0x03,
          0x0c, 0x01,
        0x0b,
        0x23, 0x00, 0x21, 0x09,
        ...minI64(8, 9, 8),
        0x42, 0x00, 0x21, 0x09,
        ...(isSimd ? [
          0x20, 0x08, 0x42, ...encS64(~15n), 0x83, 0x21, 10,
          0x02, 0x40, 0x03, 0x40,
            0x20, 0x09, 0x20, 10, 0x5a, 0x0d, 0x01,
            0x20, 0x06, 0x20, 0x09, 0x7c,
            0x20, 0x07, 0x20, 0x09, 0x7c, ...vld0,
            0x41, ...encS32(0x5a5a5a5a), 0xfd, ...encU32(0x11), 0xfd, ...encU32(0x51),
            ...vst0,
            0x20, 0x09, 0x42, 0x10, 0x7c, 0x21, 0x09,
            0x0c, 0x00,
          0x0b, 0x0b,
        ] : []),
        0x02, 0x40, 0x03, 0x40,
          0x20, 0x09, 0x20, 0x08, 0x5a, 0x0d, 0x01,
          0x20, 0x06, 0x20, 0x09, 0x7c,
          0x20, 0x07, 0x20, 0x09, 0x7c, ...ld0,
          0x41, ...encS32(0x5a5a5a5a), 0x73,
          ...st0,
          0x20, 0x09, 0x42, 0x04, 0x7c, 0x21, 0x09,
          0x0c, 0x00,
        0x0b, 0x0b,
        0x20, 0x00, 0x20, 0x08, 0x7c, 0x21, 0x00,
        0x20, 0x01, 0x20, 0x08, 0x7c, 0x21, 0x01,
        0x20, 0x03, 0x20, 0x08, 0x7d, 0x21, 0x03,
        0x0c, 0x00,
      0x0b, 0x0b, 0x0b,
    ],
  );

  const makeBlend3 = (isSimd) => encFuncBody(
    [{ count: 9, type: VAL_I64 }, { count: 4, type: VAL_I32 }],
    /* 0:dst 1:a 2:b 3:n(i32) | 4:rem 5:tlbR 6:tlbW 7:dOff 8:aOff 9:bOff 10:chunk 11:pos 12:endPos | 13:valid 14:t1 15:t2 16:st */
    [
      ...hoistHdr(5, 6, 13),
      0x20, 0x03, 0xad, 0x42, 0x02, 0x86, 0x21, 0x04,
      0x02, 0x40, 0x03, 0x40,
        0x20, 0x04, 0x50, 0x0d, 0x01,
        0x20, 0x06, 0x20, 0x00, 0x20, 0x04, 0x10, 0x06, 0x21, 0x07,
        0x23, 0x00, 0x21, 10,
        0x20, 0x05, 0x20, 0x01, 0x20, 0x04, 0x10, 0x06, 0x21, 0x08,
        0x23, 0x00, 0x21, 11,
        ...minI64(10, 11, 10),
        0x20, 0x05, 0x20, 0x02, 0x20, 0x04, 0x10, 0x06, 0x21, 0x09,
        0x23, 0x00, 0x21, 11,
        ...minI64(10, 11, 10),
        0x20, 0x07, 0x42, ...encS64(-1n), 0x51,
        0x20, 0x08, 0x42, ...encS64(-1n), 0x51, 0x72,
        0x20, 0x09, 0x42, ...encS64(-1n), 0x51, 0x72,
        0x04, 0x40,
          ...checkedLd(1, 14, 16),
          ...checkedLd(2, 15, 16),
          0x20, 14, ...halfMaskS, 0x20, 15, ...halfMaskS, 0x6a, 0x21, 14,
          ...checkedSt(0, 14, 1),
          0x20, 0x00, 0x42, 0x04, 0x7c, 0x21, 0x00,
          0x20, 0x01, 0x42, 0x04, 0x7c, 0x21, 0x01,
          0x20, 0x02, 0x42, 0x04, 0x7c, 0x21, 0x02,
          0x20, 0x04, 0x42, 0x04, 0x7d, 0x21, 0x04,
          0x0c, 0x01,
        0x0b,
        0x42, 0x00, 0x21, 11,
        ...(isSimd ? [
          0x20, 10, 0x42, ...encS64(~15n), 0x83, 0x21, 12,
          0x02, 0x40, 0x03, 0x40,
            0x20, 11, 0x20, 12, 0x5a, 0x0d, 0x01,
            0x20, 0x07, 0x20, 11, 0x7c,
            0x20, 0x08, 0x20, 11, 0x7c, ...vld0, ...halfMaskV,
            0x20, 0x09, 0x20, 11, 0x7c, ...vld0, ...halfMaskV,
            0xfd, ...encU32(0xae),
            ...vst0,
            0x20, 11, 0x42, 0x10, 0x7c, 0x21, 11,
            0x0c, 0x00,
          0x0b, 0x0b,
        ] : []),
        0x02, 0x40, 0x03, 0x40,
          0x20, 11, 0x20, 10, 0x5a, 0x0d, 0x01,
          0x20, 0x07, 0x20, 11, 0x7c,
          0x20, 0x08, 0x20, 11, 0x7c, ...ld0, ...halfMaskS,
          0x20, 0x09, 0x20, 11, 0x7c, ...ld0, ...halfMaskS,
          0x6a,
          ...st0,
          0x20, 11, 0x42, 0x04, 0x7c, 0x21, 11,
          0x0c, 0x00,
        0x0b, 0x0b,
        0x20, 0x00, 0x20, 10, 0x7c, 0x21, 0x00,
        0x20, 0x01, 0x20, 10, 0x7c, 0x21, 0x01,
        0x20, 0x02, 0x20, 10, 0x7c, 0x21, 0x02,
        0x20, 0x04, 0x20, 10, 0x7d, 0x21, 0x04,
        0x0c, 0x00,
      0x0b, 0x0b, 0x0b,
    ],
  );

  const makeBlend4 = (isSimd) => encFuncBody(
    [{ count: 10, type: VAL_I64 }, { count: 5, type: VAL_I32 }],
    /* 0:dst 1:a 2:b 3:m 4:n(i32) | 5:rem 6:tlbR 7:tlbW 8:dOff 9:aOff 10:bOff 11:mOff 12:chunk 13:pos 14:endPos | 15:valid 16:t1 17:t2 18:t3 19:st */
    [
      ...hoistHdr(6, 7, 15),
      0x20, 0x04, 0xad, 0x42, 0x02, 0x86, 0x21, 0x05,
      0x02, 0x40, 0x03, 0x40,
        0x20, 0x05, 0x50, 0x0d, 0x01,
        0x20, 0x07, 0x20, 0x00, 0x20, 0x05, 0x10, 0x06, 0x21, 0x08,
        0x23, 0x00, 0x21, 12,
        0x20, 0x06, 0x20, 0x01, 0x20, 0x05, 0x10, 0x06, 0x21, 0x09,
        0x23, 0x00, 0x21, 13,
        ...minI64(12, 13, 12),
        0x20, 0x06, 0x20, 0x02, 0x20, 0x05, 0x10, 0x06, 0x21, 10,
        0x23, 0x00, 0x21, 13,
        ...minI64(12, 13, 12),
        0x20, 0x06, 0x20, 0x03, 0x20, 0x05, 0x10, 0x06, 0x21, 11,
        0x23, 0x00, 0x21, 13,
        ...minI64(12, 13, 12),
        0x20, 0x08, 0x42, ...encS64(-1n), 0x51,
        0x20, 0x09, 0x42, ...encS64(-1n), 0x51, 0x72,
        0x20, 10, 0x42, ...encS64(-1n), 0x51, 0x72,
        0x20, 11, 0x42, ...encS64(-1n), 0x51, 0x72,
        0x04, 0x40,
          ...checkedLd(1, 16, 19),
          ...checkedLd(2, 17, 19),
          ...checkedLd(3, 18, 19),
          0x20, 16, ...halfMaskS, 0x20, 17, ...halfMaskS, 0x6a, 0x20, 18, 0x73, 0x21, 16,
          ...checkedSt(0, 16, 1),
          0x20, 0x00, 0x42, 0x04, 0x7c, 0x21, 0x00,
          0x20, 0x01, 0x42, 0x04, 0x7c, 0x21, 0x01,
          0x20, 0x02, 0x42, 0x04, 0x7c, 0x21, 0x02,
          0x20, 0x03, 0x42, 0x04, 0x7c, 0x21, 0x03,
          0x20, 0x05, 0x42, 0x04, 0x7d, 0x21, 0x05,
          0x0c, 0x01,
        0x0b,
        0x42, 0x00, 0x21, 13,
        ...(isSimd ? [
          0x20, 12, 0x42, ...encS64(~15n), 0x83, 0x21, 14,
          0x02, 0x40, 0x03, 0x40,
            0x20, 13, 0x20, 14, 0x5a, 0x0d, 0x01,
            0x20, 0x08, 0x20, 13, 0x7c,
            0x20, 0x09, 0x20, 13, 0x7c, ...vld0, ...halfMaskV,
            0x20, 10, 0x20, 13, 0x7c, ...vld0, ...halfMaskV,
            0xfd, ...encU32(0xae),
            0x20, 11, 0x20, 13, 0x7c, ...vld0,
            0xfd, ...encU32(0x51),
            ...vst0,
            0x20, 13, 0x42, 0x10, 0x7c, 0x21, 13,
            0x0c, 0x00,
          0x0b, 0x0b,
        ] : []),
        0x02, 0x40, 0x03, 0x40,
          0x20, 13, 0x20, 12, 0x5a, 0x0d, 0x01,
          0x20, 0x08, 0x20, 13, 0x7c,
          0x20, 0x09, 0x20, 13, 0x7c, ...ld0, ...halfMaskS,
          0x20, 10, 0x20, 13, 0x7c, ...ld0, ...halfMaskS,
          0x6a,
          0x20, 11, 0x20, 13, 0x7c, ...ld0,
          0x73,
          ...st0,
          0x20, 13, 0x42, 0x04, 0x7c, 0x21, 13,
          0x0c, 0x00,
        0x0b, 0x0b,
        0x20, 0x00, 0x20, 12, 0x7c, 0x21, 0x00,
        0x20, 0x01, 0x20, 12, 0x7c, 0x21, 0x01,
        0x20, 0x02, 0x20, 12, 0x7c, 0x21, 0x02,
        0x20, 0x03, 0x20, 12, 0x7c, 0x21, 0x03,
        0x20, 0x05, 0x20, 12, 0x7d, 0x21, 0x05,
        0x0c, 0x00,
      0x0b, 0x0b, 0x0b,
    ],
  );

  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(6, encVec(globals)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec([
      pageSliceBody,
      makeCopy(false), makeCopy(true),
      makeBlend3(false), makeBlend3(true),
      makeBlend4(false), makeBlend4(true),
    ])),
  ]);
}

/* === 3. Group F pure private-memory Wasm ceiling (scalar + v128, zero GuestVA/TLB) === */
function buildPrivateCeilingModule() {
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([])],                         /* 0: copy_xor */
    [TYPE_FUNC, ...encVec([[VAL_I32], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([])],              /* 1: blend_3 */
    [TYPE_FUNC, ...encVec([[VAL_I32], [VAL_I32], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([])],   /* 2: blend_4 */
  ];
  const funcs = [encU32(0), encU32(0), encU32(1), encU32(1), encU32(2), encU32(2)];
  const mems = [[0x00, ...encU32(32)]];
  const exports = [
    [...encStr("memory"), 0x02, ...encU32(0)],
    [...encStr("copy_xor_u32"), 0x00, ...encU32(0)],
    [...encStr("copy_xor_v128"), 0x00, ...encU32(1)],
    [...encStr("blend_3stream_u32"), 0x00, ...encU32(2)],
    [...encStr("blend_3stream_v128"), 0x00, ...encU32(3)],
    [...encStr("blend_4stream_u32"), 0x00, ...encU32(4)],
    [...encStr("blend_4stream_v128"), 0x00, ...encU32(5)],
  ];
  const ld0 = [0x28, ...encMemArg(2, 0, 0n)];
  const st0 = [0x36, ...encMemArg(2, 0, 0n)];
  const vld0 = [0xfd, 0x00, ...encMemArg(0, 0, 0n)];
  const vst0 = [0xfd, 0x0b, ...encMemArg(0, 0, 0n)];
  const halfMaskS = [0x41, 0x01, 0x76, 0x41, ...encS32(0x7f7f7f7f), 0x71];
  const halfMaskV = [0x41, 0x01, 0xfd, ...encU32(0xad), 0x41, ...encS32(0x7f7f7f7f), 0xfd, ...encU32(0x11), 0xfd, ...encU32(0x4e)];

  const makeCopy = (isSimd) => encFuncBody([{ count: 2, type: VAL_I32 }], [
    0x20, 0x02, 0x41, 0x02, 0x74, 0x21, 0x04,
    ...(isSimd ? [
      0x02, 0x40, 0x03, 0x40,
        0x20, 0x03, 0x41, 0x10, 0x6a, 0x20, 0x04, 0x4b, 0x0d, 0x01,
        0x20, 0x00, 0x20, 0x03, 0x6a,
        0x20, 0x01, 0x20, 0x03, 0x6a, ...vld0,
        0x41, ...encS32(0x5a5a5a5a), 0xfd, ...encU32(0x11), 0xfd, ...encU32(0x51),
        ...vst0,
        0x20, 0x03, 0x41, 0x10, 0x6a, 0x21, 0x03,
        0x0c, 0x00,
      0x0b, 0x0b,
    ] : []),
    0x02, 0x40, 0x03, 0x40,
      0x20, 0x03, 0x20, 0x04, 0x4f, 0x0d, 0x01,
      0x20, 0x00, 0x20, 0x03, 0x6a,
      0x20, 0x01, 0x20, 0x03, 0x6a, ...ld0,
      0x41, ...encS32(0x5a5a5a5a), 0x73,
      ...st0,
      0x20, 0x03, 0x41, 0x04, 0x6a, 0x21, 0x03,
      0x0c, 0x00,
    0x0b, 0x0b, 0x0b,
  ]);
  const makeBlend3 = (isSimd) => encFuncBody([{ count: 2, type: VAL_I32 }], [
    0x20, 0x03, 0x41, 0x02, 0x74, 0x21, 0x05,
    ...(isSimd ? [
      0x02, 0x40, 0x03, 0x40,
        0x20, 0x04, 0x41, 0x10, 0x6a, 0x20, 0x05, 0x4b, 0x0d, 0x01,
        0x20, 0x00, 0x20, 0x04, 0x6a,
        0x20, 0x01, 0x20, 0x04, 0x6a, ...vld0, ...halfMaskV,
        0x20, 0x02, 0x20, 0x04, 0x6a, ...vld0, ...halfMaskV,
        0xfd, ...encU32(0xae),
        ...vst0,
        0x20, 0x04, 0x41, 0x10, 0x6a, 0x21, 0x04,
        0x0c, 0x00,
      0x0b, 0x0b,
    ] : []),
    0x02, 0x40, 0x03, 0x40,
      0x20, 0x04, 0x20, 0x05, 0x4f, 0x0d, 0x01,
      0x20, 0x00, 0x20, 0x04, 0x6a,
      0x20, 0x01, 0x20, 0x04, 0x6a, ...ld0, ...halfMaskS,
      0x20, 0x02, 0x20, 0x04, 0x6a, ...ld0, ...halfMaskS,
      0x6a,
      ...st0,
      0x20, 0x04, 0x41, 0x04, 0x6a, 0x21, 0x04,
      0x0c, 0x00,
    0x0b, 0x0b, 0x0b,
  ]);
  const makeBlend4 = (isSimd) => encFuncBody([{ count: 2, type: VAL_I32 }], [
    0x20, 0x04, 0x41, 0x02, 0x74, 0x21, 0x06,
    ...(isSimd ? [
      0x02, 0x40, 0x03, 0x40,
        0x20, 0x05, 0x41, 0x10, 0x6a, 0x20, 0x06, 0x4b, 0x0d, 0x01,
        0x20, 0x00, 0x20, 0x05, 0x6a,
        0x20, 0x01, 0x20, 0x05, 0x6a, ...vld0, ...halfMaskV,
        0x20, 0x02, 0x20, 0x05, 0x6a, ...vld0, ...halfMaskV,
        0xfd, ...encU32(0xae),
        0x20, 0x03, 0x20, 0x05, 0x6a, ...vld0,
        0xfd, ...encU32(0x51),
        ...vst0,
        0x20, 0x05, 0x41, 0x10, 0x6a, 0x21, 0x05,
        0x0c, 0x00,
      0x0b, 0x0b,
    ] : []),
    0x02, 0x40, 0x03, 0x40,
      0x20, 0x05, 0x20, 0x06, 0x4f, 0x0d, 0x01,
      0x20, 0x00, 0x20, 0x05, 0x6a,
      0x20, 0x01, 0x20, 0x05, 0x6a, ...ld0, ...halfMaskS,
      0x20, 0x02, 0x20, 0x05, 0x6a, ...ld0, ...halfMaskS,
      0x6a,
      0x20, 0x03, 0x20, 0x05, 0x6a, ...ld0,
      0x73,
      ...st0,
      0x20, 0x05, 0x41, 0x04, 0x6a, 0x21, 0x05,
      0x0c, 0x00,
    0x0b, 0x0b, 0x0b,
  ]);
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec([
      makeCopy(false), makeCopy(true),
      makeBlend3(false), makeBlend3(true),
      makeBlend4(false), makeBlend4(true),
    ])),
  ]);
}

/* === 4. Mock kwemu backing memory & TLB host === */
class BenchHost {
  constructor(scattered) {
    this.memory = new WebAssembly.Memory({ initial: 64n, address: "i64" });
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastStatus = 0;
    this.scattered = scattered;
    this.cCalls = { loads: 0, stores: 0 };
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  mapStream(vaBase, initData, writable) {
    /* Either consecutive host frames OR scrambled noncontiguous frames with unmapped gaps! */
    const order = this.scattered ? [3, 0, 4, 1, 2] : [0, 1, 2, 3, 4];
    const baseFrame = this.nextFrame;
    const stride = this.scattered ? 3n * PAGE_SIZE : PAGE_SIZE;
    this.nextFrame += BigInt(NUM_PAGES) * stride + 2n * PAGE_SIZE;
    const hostOffs = [];
    for (let p = 0; p < NUM_PAGES; p++) {
      const va = vaBase + BigInt(p) * PAGE_SIZE;
      const off = baseFrame + BigInt(order[p]) * stride;
      this.pageMap.set(va, { hostOff: off, write: writable });
      if (initData) this.bytes().set(initData.subarray(p * 4096, (p + 1) * 4096), Number(off));
      this.fillTlb(va, writable);
      hostOffs.push(off);
    }
    return hostOffs;
  }
  fillTlb(va, writable) {
    const p = this.pageMap.get(va);
    const vpn = va >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (p.hostOff - va) & 0xffffffffffffffffn;
    if (writable) {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    }
  }
  readStream(vaBase) {
    const out = new Uint8Array(TOTAL_BYTES);
    for (let p = 0; p < NUM_PAGES; p++) {
      const off = this.pageMap.get(vaBase + BigInt(p) * PAGE_SIZE).hostOff;
      out.set(this.bytes().subarray(Number(off), Number(off + PAGE_SIZE)), p * 4096);
    }
    return out;
  }
  imports(includeTlb = true) {
    const gva = {
      load_u8: (va) => { this.cCalls.loads++; const a = BigInt(va); const p = this.pageMap.get(a & ~PAGE_MASK); this.fillTlb(a & ~PAGE_MASK, false); this.lastStatus = p ? 0 : 1; return p ? this.bytes()[Number(p.hostOff + (a & PAGE_MASK))] : 0; },
      load_u16: () => { this.cCalls.loads++; return 0; },
      load_u32: (va) => {
        this.cCalls.loads++;
        const a = BigInt(va), base = a & ~PAGE_MASK, p = this.pageMap.get(base);
        if (!p) { this.lastStatus = 1; return 0; }
        this.fillTlb(base, false); this.lastStatus = 0;
        return this.dv().getUint32(Number(p.hostOff + (a & PAGE_MASK)), true);
      },
      load_u64: () => { this.cCalls.loads++; return 0n; },
      store_u8: () => { this.cCalls.stores++; return 0; },
      store_u16: () => { this.cCalls.stores++; return 0; },
      store_u32: (va, v) => {
        this.cCalls.stores++;
        const a = BigInt(va), base = a & ~PAGE_MASK, p = this.pageMap.get(base);
        if (!p || !p.write) { this.lastStatus = 1; return 1; }
        this.fillTlb(base, true); this.lastStatus = 0;
        this.dv().setUint32(Number(p.hostOff + (a & PAGE_MASK)), v >>> 0, true);
        return 0;
      },
      store_u64: () => { this.cCalls.stores++; return 0; },
      last_status: () => this.lastStatus,
    };
    if (!includeTlb) return { kwfex_guestva: gva };
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        ...gva,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => 1,
      },
    };
  }
}

/* Deterministic input buffers (5 pages each) */
function makePattern(seed) {
  const buf = new Uint8Array(TOTAL_BYTES);
  const dv = new DataView(buf.buffer);
  let x = seed >>> 0;
  for (let i = 0; i < N_PIXELS; i++) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    dv.setUint32(i * 4, x, true);
  }
  return buf;
}
const srcABuf = makePattern(0x12345678);
const srcBBuf = makePattern(0x9abcdef0);
const maskBuf = makePattern(0x0fedcba9);

const rawBytes = buildRawPixelModule();
const groupEBytes = buildGroupEModule();
const groupFBytes = buildPrivateCeilingModule();

const modC = new WebAssembly.Module(emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: false }).c.wasm);
const modD0 = new WebAssembly.Module(emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: false, hoistMru: false }).d.wasm);
const modD1 = new WebAssembly.Module(emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: false, hoistMru: true, mruReadSlots: 1 }).d.wasm);
const modD2 = new WebAssembly.Module(emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: false, hoistMru: true, mruReadSlots: 2 }).d.wasm);
const modD4 = new WebAssembly.Module(emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: false, hoistMru: true, mruReadSlots: 4 }).d.wasm);
const modE = new WebAssembly.Module(groupEBytes);
const modF = new WebAssembly.Module(groupFBytes);
const modCE = groupECWasmPath ? new WebAssembly.Module(new Uint8Array(readFileSync(groupECWasmPath))) : null;
const modCESp = groupECSpWasmPath ? new WebAssembly.Module(new Uint8Array(readFileSync(groupECSpWasmPath))) : null;

/* Counter-enabled variants solely for reporting MRU/TLB hit statistics (never timed!). */
const cntModD0 = new WebAssembly.Module(emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, hoistMru: false }).d.wasm);
const cntModD1 = new WebAssembly.Module(emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, hoistMru: true, mruReadSlots: 1 }).d.wasm);
const cntModD2 = new WebAssembly.Module(emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, hoistMru: true, mruReadSlots: 2 }).d.wasm);
const cntModD4 = new WebAssembly.Module(emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitCounters: true, hoistMru: true, mruReadSlots: 4 }).d.wasm);

const median = (arr) => {
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
};
function measureNsPerPx(fn, warmup, itersPerRound, rounds = 5) {
  for (let i = 0; i < warmup; i++) fn();
  const samples = [];
  for (let r = 0; r < rounds; r++) {
    const t0 = performance.now();
    for (let i = 0; i < itersPerRound; i++) fn();
    const dtMs = performance.now() - t0;
    samples.push((dtMs * 1e6) / (itersPerRound * N_PIXELS));
  }
  return Number(median(samples).toFixed(3));
}

const VA_DST = 0x80_0000_0000n;
const VA_A   = 0x80_0001_0000n;
const VA_B   = 0x80_0002_0000n;
const VA_M   = 0x80_0003_0000n;

const workloads = [
  { name: "copy_xor_u32", fn: "copy_xor_u32", fnSimd: "copy_xor_v128", argsGva: [VA_DST, VA_A, N_PIXELS] },
  { name: "blend_3stream_u32", fn: "blend_3stream_u32", fnSimd: "blend_3stream_v128", argsGva: [VA_DST, VA_A, VA_B, N_PIXELS] },
  { name: "blend_4stream_u32", fn: "blend_4stream_u32", fnSimd: "blend_4stream_v128", argsGva: [VA_DST, VA_A, VA_B, VA_M, N_PIXELS] },
];

const results = {};
const mruStats = {};

for (const [layoutName, scattered] of [["contiguous", false], ["scattered_5page", true]]) {
  results[layoutName] = {};
  mruStats[layoutName] = {};

  for (const w of workloads) {
    const armRows = {};
    let expectedHash = null;

    const runGvaArm = (armName, mod, fnName, includeTlb, warmup, iters) => {
      const host = new BenchHost(scattered);
      host.mapStream(VA_DST, null, true);
      host.mapStream(VA_A, srcABuf, false);
      host.mapStream(VA_B, srcBBuf, false);
      host.mapStream(VA_M, maskBuf, false);
      const inst = new WebAssembly.Instance(mod, host.imports(includeTlb));
      const fn = inst.exports[fnName];
      const runOnce = () => fn(...w.argsGva);
      runOnce();
      const hash = sha256Hex(host.readStream(VA_DST));
      if (!expectedHash) expectedHash = hash;
      else assert.equal(hash, expectedHash, `${layoutName}/${w.name}/${armName}: output SHA-256 mismatch!`);
      armRows[armName] = measureNsPerPx(runOnce, warmup, iters);
    };

    runGvaArm("C", modC, w.fn, false, 10, 40);
    runGvaArm("D0", modD0, w.fn, true, 40, 250);
    runGvaArm("D1", modD1, w.fn, true, 40, 250);
    runGvaArm("D2", modD2, w.fn, true, 40, 250);
    runGvaArm("D4", modD4, w.fn, true, 40, 250);
    runGvaArm("E", modE, w.fn, true, 40, 250);
    runGvaArm("E_simd", modE, w.fnSimd, true, 40, 250);
    if (modCE) {
      runGvaArm("C_E_scalar", modCE, `c_group_e_${w.fn}`, true, 40, 250);
      runGvaArm("C_E_simd", modCE, `c_group_e_${w.fnSimd}`, true, 40, 250);
      if (w.name === "copy_xor_u32") {
        runGvaArm("C_E_stream_simd", modCE, "c_group_e_stream_xor_v128", true, 40, 250);
      }
    }
    if (modCESp) {
      runGvaArm("C_E_sp_scalar", modCESp, `c_group_e_${w.fn}`, true, 40, 250);
      runGvaArm("C_E_sp_simd", modCESp, `c_group_e_${w.fnSimd}`, true, 40, 250);
    }

    /* Pure private memory 0 ceiling (F & F_simd).
     * Contiguous: single call over 5 contiguous pages.
     * Scattered_5page: 5 per-page chunk calls simulating page-chunked ceiling with zero TLB lookup. */
    const instF = new WebAssembly.Instance(modF);
    const fBytes = new Uint8Array(instF.exports.memory.buffer);
    const pDst = 0;
    const pA = 65536;
    const pB = 131072;
    const pM = 196608;
    fBytes.set(srcABuf, pA);
    fBytes.set(srcBBuf, pB);
    fBytes.set(maskBuf, pM);

    const runF = (fnName, armName) => {
      const fn = instF.exports[fnName];
      const runOnce = scattered
        ? () => {
            for (let p = 0; p < NUM_PAGES; p++) {
              const off = p * 4096;
              if (w.name === "copy_xor_u32") fn(pDst + off, pA + off, 1024);
              else if (w.name === "blend_3stream_u32") fn(pDst + off, pA + off, pB + off, 1024);
              else fn(pDst + off, pA + off, pB + off, pM + off, 1024);
            }
          }
        : () => {
            if (w.name === "copy_xor_u32") fn(pDst, pA, N_PIXELS);
            else if (w.name === "blend_3stream_u32") fn(pDst, pA, pB, N_PIXELS);
            else fn(pDst, pA, pB, pM, N_PIXELS);
          };
      runOnce();
      const hash = sha256Hex(fBytes.subarray(pDst, pDst + TOTAL_BYTES));
      assert.equal(hash, expectedHash, `${layoutName}/${w.name}/${armName}: output SHA-256 mismatch!`);
      armRows[armName] = measureNsPerPx(runOnce, 40, 250);
    };
    runF(w.fn, "F");
    runF(w.fnSimd, "F_simd");

    /* Counter-enabled MRU hit-rate check (NOT timed!) */
    const cntRow = {};
    for (const [label, cMod] of [["D0", cntModD0], ["D1", cntModD1], ["D2", cntModD2], ["D4", cntModD4]]) {
      const host = new BenchHost(scattered);
      host.mapStream(VA_DST, null, true);
      host.mapStream(VA_A, srcABuf, false);
      host.mapStream(VA_B, srcBBuf, false);
      host.mapStream(VA_M, maskBuf, false);
      const inst = new WebAssembly.Instance(cMod, host.imports(true));
      inst.exports.kwfex_inline_reset_stats();
      inst.exports[w.fn](...w.argsGva);
      const rHits = Number(inst.exports.kwfex_inline_stats(0));
      const wHits = Number(inst.exports.kwfex_inline_stats(1));
      const mHits = Number(inst.exports.kwfex_inline_stats(6));
      cntRow[label] = {
        read_hits: rHits,
        write_hits: wHits,
        mru_hits: mHits,
        mru_hit_pct: Number(((mHits / (rHits + wHits)) * 100).toFixed(2)),
      };
    }

    results[layoutName][w.name] = {
      sha256: expectedHash.slice(0, 12),
      nsPerPixel: armRows,
      ratioEtoF: Number((armRows.E / armRows.F).toFixed(2)),
      ratioESimdToFSimd: Number((armRows.E_simd / armRows.F_simd).toFixed(2)),
      spOverheadPct: (armRows.C_E_sp_scalar && armRows.C_E_scalar)
        ? Number((((armRows.C_E_sp_scalar / armRows.C_E_scalar) - 1) * 100).toFixed(2))
        : null,
      d0BeatsD4: armRows.D0 < armRows.D4,
    };
    mruStats[layoutName][w.name] = cntRow;
  }
}

const report = {
  schema: "kwfex-z3-9arm-v8-microbench/v1",
  evidenceLabel: "v8_mock_tlb_microbench_only",
  liveLinuxIntegration: false,
  countersEnabledDuringTiming: false,
  nodeVersion: process.version,
  pixelsPerWorkload: N_PIXELS,
  pagesPerStream: NUM_PAGES,
  results,
  mruStats,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);

/* Compact human-readable Markdown summary table */
const lines = [
  `### Z3 9-Arm V8 Microbench (\`v8_mock_tlb_microbench_only\`, \`liveLinuxIntegration: false\`, Node \`${process.version}\`, ${N_PIXELS} px / ${NUM_PAGES} pages)`,
  "",
  "| Layout | Workload | C | D0 (no MRU) | D1 | D2 | D4 | E (hoisted) | E_simd | C_E_scalar | C_E_sp_scalar | C_E_simd | C_E_sp_simd | C_E_stream_simd | F (ceil) | F_simd | E/F | D0<D4? |",
  "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
];
for (const layoutName of ["contiguous", "scattered_5page"]) {
  for (const w of workloads) {
    const row = results[layoutName][w.name];
    const n = row.nsPerPixel;
    lines.push(`| \`${layoutName}\` | \`${w.name}\` | ${n.C} | ${n.D0} | ${n.D1} | ${n.D2} | ${n.D4} | ${n.E} | ${n.E_simd} | ${n.C_E_scalar ?? "-"} | ${n.C_E_sp_scalar ?? "-"} | ${n.C_E_simd ?? "-"} | ${n.C_E_sp_simd ?? "-"} | ${n.C_E_stream_simd ?? "-"} | ${n.F} | ${n.F_simd} | ${row.ratioEtoF}x | ${row.d0BeatsD4 ? "YES" : "no"} |`);
  }
}
lines.push("", "| Layout | Workload | D1 MRU% | D2 MRU% | D4 MRU% |");
lines.push("| --- | --- | ---: | ---: | ---: |");
for (const layoutName of ["contiguous", "scattered_5page"]) {
  for (const w of workloads) {
    const m = mruStats[layoutName][w.name];
    lines.push(`| \`${layoutName}\` | \`${w.name}\` | ${m.D1.mru_hit_pct}% | ${m.D2.mru_hit_pct}% | ${m.D4.mru_hit_pct}% |`);
  }
}
console.log(lines.join("\n"));
console.log(`PASS [Z3_BENCH_9ARM_V8] workloads=6 all_sha256_parity=true liveLinuxIntegration=false`);

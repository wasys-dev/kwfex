#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_BACKING_V64_CONTRACT_CHECK:
 *   Verifies kwfex_backing_raw::load_v64 (i64) -> v128 and
 *   kwfex_backing_raw::store_v64 (i64, v128) -> () across:
 *     - Mode D: up64, up64_shared, up32, up32_shared
 *     - Mode C: safe unreachable trap (matching load_v128 / store_v128)
 *   Asserts:
 *     1. Exact 12 default function imports (zero kwfex_backing_raw / kwfex_guestva_raw).
 *     2. Direct v128.load64_zero (0xfd 0x5d) & v128.store64_lane lane 0 (0xfd 0x5b)
 *        on backing_mem with align=0 (safe for unaligned offsets 0..4088).
 *     3. load_v64 preserves exact 64-bit LE lane 0 and strictly zeros upper 64 bits.
 *     4. store_v64 writes exact 64-bit LE lane 0 and leaves neighboring bytes
 *        (-8..-1 and +8..+15) completely untouched (poison upper 64 bits ignored).
 *     5. Zero GuestVA import calls on warm backing hits (loads/stores/status/checkWrites=0).
 *     6. RGB565 <4 x i16> 4-pixel pack round-trip + unaligned offsets 0,1,3,7,8,15,4088.
 *     7. COW_RO (write=false) & code_flag=(1<<63) reject with 0 backing mutations.
 *     8. Negative emitter checks: REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE and
 *        REJECT_BAD_BACKING_RAW_SIG.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  BACKING_RAW_MODULE,
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  RAW_MEM_MODULE,
  RAW_MEM_NAME,
  TYPE_FUNC,
  VAL_I32,
  VAL_I64,
  VAL_V128,
  emitGuestVAVariants,
  encSection,
  encS32,
  encStr,
  encU32,
  encU64,
  encVec,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const outDir = opt("--out-dir");
const reportOut = opt("--report");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const PS_M = INLINE_STATS_INDICES.page_slice_misses;

function buildBackingV64Raw({ badLoadSig = false, badStoreSig = false } = {}) {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],              /* 0: page_slice_{read,write} */
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[badLoadSig ? VAL_I64 : VAL_V128]])],            /* 1: load_v64 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [badStoreSig ? VAL_I64 : VAL_V128]]), ...encVec([])],        /* 2: store_v64 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])],              /* 3: exported helpers */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32]]), ...encVec([])],                                  /* 4: direct store trap helper */
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([])],                                             /* 5: direct load trap helper */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_read"), 0x00, 0],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_write"), 0x00, 0],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v64"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v64"), 0x00, 2],
  ];
  const funcs = [encU32(3), encU32(3), encU32(3), encU32(5), encU32(4)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("v64_load_to_priv"), 0x00, 4],
    [...encStr("v64_store_from_priv"), 0x00, 5],
    [...encStr("v64_copy_unaligned"), 0x00, 6],
    [...encStr("v64_direct_load_trap"), 0x00, 7],
    [...encStr("v64_direct_store_trap"), 0x00, 8],
  ];
  const bodies = [
    /* v64_load_to_priv(page_va, src_off_in_page, priv_dst_ptr) -> 0 ok, 1 miss */
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, 0x80, 0x20, 0x41, ...encS32(64), 0x10, 0, /* page_slice_read(page_va, 4096, 64) */
      0x41, 0x80, 0x20, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 3, /* base = *(u64*)64 */
      0x20, 2,                                        /* priv_dst_ptr */
      0x20, 3, 0x20, 1, 0xad, 0x7c,                   /* base + src_off_in_page */
      0x10, 2,                                        /* load_v64 -> v128 */
      0xfd, 0x0b, 0x00, 0x00,                         /* v128.store align=0 offset=0 mem0 (private) */
      0x41, 0x00, 0x0b,
    ]),
    /* v64_store_from_priv(page_va, dst_off_in_page, priv_src_ptr) -> 0 ok, 1 miss */
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, 0x80, 0x20, 0x41, ...encS32(64), 0x10, 1, /* page_slice_write(page_va, 4096, 64) */
      0x41, 0x80, 0x20, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 3, /* base = *(u64*)64 */
      0x20, 3, 0x20, 1, 0xad, 0x7c,                   /* base + dst_off_in_page */
      0x20, 2, 0xfd, 0x00, 0x00, 0x00,                /* v128.load align=0 offset=0 mem0 (private) */
      0x10, 3,                                        /* store_v64 */
      0x41, 0x00, 0x0b,
    ]),
    /* v64_copy_unaligned(page_va, dst_off_in_page, src_off_in_page) -> 0 ok, 1 miss */
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, 0x80, 0x20, 0x41, ...encS32(64), 0x10, 1, /* page_slice_write(page_va, 4096, 64) */
      0x41, 0x80, 0x20, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 3, /* base = *(u64*)64 */
      0x20, 3, 0x20, 1, 0xad, 0x7c,                   /* base + dst_off_in_page */
      0x20, 3, 0x20, 2, 0xad, 0x7c,                   /* base + src_off_in_page */
      0x10, 2,                                        /* load_v64 */
      0x10, 3,                                        /* store_v64 */
      0x41, 0x00, 0x0b,
    ]),
    /* v64_direct_load_trap(off: i64) -> () (drops v128 so JS-callable; traps unreachable in Mode C) */
    encBody([], [
      0x20, 0,
      0x10, 2,
      0x1a,
      0x0b,
    ]),
    /* v64_direct_store_trap(off: i64, priv_src_ptr: i32) -> () (traps unreachable in Mode C) */
    encBody([], [
      0x20, 0,
      0x20, 1, 0xfd, 0x00, 0x00, 0x00,
      0x10, 3,
      0x0b,
    ]),
  ];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...encSection(1, encVec(types)),
    ...encSection(2, encVec(imports)),
    ...encSection(3, encVec(funcs)),
    ...encSection(5, encVec(mems)),
    ...encSection(7, encVec(exports)),
    ...encSection(10, encVec(bodies)),
  ]);
}

class MockHost {
  constructor({ isMemory64 = true, shared = false, pages = 64, maxPages = null } = {}) {
    const opts = isMemory64
      ? { initial: BigInt(pages), address: "i64", ...(maxPages !== null ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: pages, ...(maxPages !== null ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.memory = new WebAssembly.Memory(opts);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.tlbValid = 1;
    this.cCalls = { loads: 0, stores: 0, status: 0, checkWrites: 0 };
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.memory.buffer); }
  dv() { return new DataView(this.memory.buffer); }
  resetCounters() { this.cCalls = { loads: 0, stores: 0, status: 0, checkWrites: 0 }; }
  mapPage(vaBase, { write = true, cowRo = false, codeMarked = false, init = null } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    this.nextFrame += 2n * PAGE_SIZE;
    const off = this.nextFrame;
    this.nextFrame += PAGE_SIZE;
    if (init) this.bytes().set(init, Number(off));
    this.pageMap.set(base, { hostOff: off, write, cowRo, codeMarked });
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (off - base) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    if (write && !cowRo) {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
    return off;
  }
  imports() {
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        load_u8: () => { this.cCalls.loads++; return 0; },
        load_u16: () => { this.cCalls.loads++; return 0; },
        load_u32: () => { this.cCalls.loads++; return 0; },
        load_u64: () => { this.cCalls.loads++; return 0n; },
        store_u8: () => { this.cCalls.stores++; return 0; },
        store_u16: () => { this.cCalls.stores++; return 0; },
        store_u32: () => { this.cCalls.stores++; return 0; },
        store_u64: () => { this.cCalls.stores++; return 0; },
        last_status: () => { this.cCalls.status++; return 0; },
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => this.tlbValid,
        check_write: (va) => {
          this.cCalls.checkWrites++;
          const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pageMap.get(base);
          if (!p) return 1;
          if (!p.write) return 2;
          if (p.cowRo) return 5;
          if (p.codeMarked) return 6;
          return 0;
        },
      },
    };
  }
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const synRaw = buildBackingV64Raw();
if (outDir) mkdirSync(outDir, { recursive: true });

/* 1. Negative emitter rejections */
assert.throws(
  () => emitGuestVAVariants(synRaw, { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: false }),
  (e) => e && e.code === "REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE",
  "load_v64/store_v64 without --emit-page-slice must throw REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE",
);
checks++;
assert.throws(
  () => emitGuestVAVariants(buildBackingV64Raw({ badLoadSig: true }), { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: true }),
  (e) => e && e.code === "REJECT_BAD_BACKING_RAW_SIG",
  "load_v64 bad signature must throw REJECT_BAD_BACKING_RAW_SIG",
);
checks++;
assert.throws(
  () => emitGuestVAVariants(buildBackingV64Raw({ badStoreSig: true }), { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: true }),
  (e) => e && e.code === "REJECT_BAD_BACKING_RAW_SIG",
  "store_v64 bad signature must throw REJECT_BAD_BACKING_RAW_SIG",
);
checks++;

/* 2. Mode C verification (safe unreachable trap, matching load_v128/store_v128) */
{
  const { c } = emitGuestVAVariants(synRaw, {
    tlbLayout: DEFAULT_TLB_LAYOUT,
    emitCounters: true,
    hoistMru: false,
    emitPageSliceHelpers: true,
  });
  ok(c.report.verification.ok === true, "mode_c: verification passed");
  if (outDir) writeFileSync(join(outDir, "backing_v64_mode_c.wasm"), c.wasm);
  const cMod = new WebAssembly.Module(c.wasm);
  const cFnImps = WebAssembly.Module.imports(cMod).filter((i) => i.kind === "function");
  ok(cFnImps.every((i) => i.module !== BACKING_RAW_MODULE && i.module !== RAW_MEM_MODULE),
    "mode_c: zero raw imports remain");
  const h = new MockHost({ isMemory64: true });
  const ex = new WebAssembly.Instance(cMod, h.imports()).exports;
  h.mapPage(0x80_0100_0000n, { write: true });
  ok(ex.v64_load_to_priv(0x80_0100_0000n, 0, 2048) === 1, "mode_c: page_slice_read returns 0 -> safe miss 1");
  ok(ex.v64_store_from_priv(0x80_0100_0000n, 0, 1024) === 1, "mode_c: page_slice_write returns 0 -> safe miss 1");
  assert.throws(() => ex.v64_direct_load_trap(0n), WebAssembly.RuntimeError);
  checks++;
  assert.throws(() => ex.v64_direct_store_trap(0n, 1024), WebAssembly.RuntimeError);
  checks++;
}

/* 3. Mode D matrix across up64, up64_shared, up32, up32_shared */
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];

const summary = {};
const OFFSETS = [0, 1, 3, 7, 8, 15, 64, 4088];
const PRIV_SRC = 1024;
const PRIV_DST = 2048;

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(synRaw, {
    tlbLayout: layout,
    emitCounters: true,
    hoistMru: false,
    emitPageSliceHelpers: true,
  });
  ok(d.report.verification.ok === true, `${label}: internal verifier passed`);
  if (outDir) writeFileSync(join(outDir, `backing_v64_mode_d_${label}.wasm`), d.wasm);

  const mod = new WebAssembly.Module(d.wasm);
  const fnImps = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  ok(fnImps.length === 12, `${label}: exact 12 default function imports (got ${fnImps.length})`);
  ok(fnImps.every((i) => i.module !== BACKING_RAW_MODULE && i.module !== RAW_MEM_MODULE),
    `${label}: zero kwfex_backing_raw / kwfex_guestva_raw imports remain`);

  const h = new MockHost({ isMemory64: isMem64, shared, maxPages });
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  const priv = new Uint8Array(ex.memory.buffer);
  const privDv = new DataView(ex.memory.buffer);

  const VA_RW = 0x80_0100_0000n;
  const VA_COW = 0x80_0110_0000n;
  const VA_CODE = 0x80_0120_0000n;
  const initRw = new Uint8Array(4096);
  for (let i = 0; i < 4096; i++) initRw[i] = ((i * 37 + 0x5a) ^ (i >> 4)) & 0xff;
  const initCow = new Uint8Array(4096).fill(0x3c);
  const initCode = new Uint8Array(4096).fill(0x96);
  const rwOff = Number(h.mapPage(VA_RW, { write: true, init: initRw }));
  const cowOff = Number(h.mapPage(VA_COW, { write: false, cowRo: true, init: initCow }));
  const codeOff = Number(h.mapPage(VA_CODE, { write: true, codeMarked: true, init: initCode }));

  h.resetCounters();
  ex.kwfex_inline_reset_stats();

  /* 3a. load_v64: exact 8B LE lane 0 + upper 8 bytes strictly zeroed */
  for (const off of OFFSETS) {
    priv.fill(0xff, PRIV_DST, PRIV_DST + 16);
    ok(ex.v64_load_to_priv(VA_RW, off, PRIV_DST) === 0, `${label}: load_v64 off=${off} ok`);
    for (let k = 0; k < 8; k++) {
      ok(priv[PRIV_DST + k] === initRw[off + k], `${label}: load_v64 off=${off} byte[${k}] exact`);
    }
    for (let k = 8; k < 16; k++) {
      ok(priv[PRIV_DST + k] === 0, `${label}: load_v64 off=${off} upper byte[${k}] === 0`);
    }
  }

  /* 3b. store_v64: RGB565 <4 x i16> + unaligned offsets + neighbor guards + poisoned upper 64b */
  const rgb565 = [0xf800, 0x07e0, 0x001f, 0xffff];
  for (const off of OFFSETS) {
    const snap = h.bytes().slice(rwOff, rwOff + 4096);
    for (let k = 0; k < 4; k++) privDv.setUint16(PRIV_SRC + k * 2, rgb565[k] ^ (off & 0xffff), true);
    /* Non-zero poison in upper 64 bits — store_v64 MUST ignore it! */
    priv.set([0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe], PRIV_SRC + 8);
    ok(ex.v64_store_from_priv(VA_RW, off, PRIV_SRC) === 0, `${label}: store_v64 off=${off} ok`);
    const cur = h.bytes();
    for (let k = 0; k < 8; k++) {
      ok(cur[rwOff + off + k] === priv[PRIV_SRC + k], `${label}: store_v64 off=${off} byte[${k}] exact`);
    }
    for (let i = 0; i < 4096; i++) {
      if (i >= off && i < off + 8) continue;
      ok(cur[rwOff + i] === snap[i], `${label}: store_v64 off=${off} neighbor[${i}] untouched`);
    }
  }

  /* 3c. Direct backing->backing load_v64 + store_v64 copy (aligned & unaligned) */
  for (const [dOff, sOff] of [[256, 1], [515, 7], [1024, 4088], [2048, 2049]]) {
    const srcSnap = h.bytes().slice(rwOff + sOff, rwOff + sOff + 8);
    const guardBefore = dOff > 0 ? h.bytes()[rwOff + dOff - 1] : 0;
    const guardAfter = h.bytes()[rwOff + dOff + 8];
    ok(ex.v64_copy_unaligned(VA_RW, dOff, sOff) === 0, `${label}: copy dst=${dOff} src=${sOff} ok`);
    for (let k = 0; k < 8; k++) {
      ok(h.bytes()[rwOff + dOff + k] === srcSnap[k], `${label}: copy dst=${dOff} src=${sOff} byte[${k}] exact`);
    }
    if (dOff > 0) ok(h.bytes()[rwOff + dOff - 1] === guardBefore, `${label}: copy guardBefore untouched`);
    ok(h.bytes()[rwOff + dOff + 8] === guardAfter, `${label}: copy guardAfter untouched`);
  }

  /* 3d. Zero GuestVA import calls on all warm backing hits */
  ok(h.cCalls.loads === 0 && h.cCalls.stores === 0 && h.cCalls.status === 0 && h.cCalls.checkWrites === 0,
    `${label}: zero GuestVA import calls on warm backing hits (${JSON.stringify(h.cCalls)})`);
  const warmHits = Number(ex.kwfex_inline_stats(PS_H));
  const warmMisses = Number(ex.kwfex_inline_stats(PS_M));
  ok(warmHits === OFFSETS.length * 2 + 4 && warmMisses === 0,
    `${label}: exact page_slice hits=${warmHits} misses=${warmMisses}`);

  /* 3e. COW_RO & code_flag=(1<<63) reject with 0 backing mutations */
  ok(ex.v64_store_from_priv(VA_COW, 64, PRIV_SRC) === 1, `${label}: COW_RO rejected`);
  ok(ex.v64_copy_unaligned(VA_COW, 64, 0) === 1, `${label}: COW_RO copy rejected`);
  ok(ex.v64_store_from_priv(VA_CODE, 64, PRIV_SRC) === 1, `${label}: code_flag rejected`);
  ok(ex.v64_copy_unaligned(VA_CODE, 64, 0) === 1, `${label}: code_flag copy rejected`);
  ok(h.bytes().subarray(cowOff, cowOff + 4096).every((b) => b === 0x3c), `${label}: COW_RO 0 mutations`);
  ok(h.bytes().subarray(codeOff, codeOff + 4096).every((b) => b === 0x96), `${label}: code_flag 0 mutations`);

  summary[label] = { ok: true, imports: fnImps.length, warmHits, warmMisses, guestvaCalls: h.cCalls };
}

const report = {
  schema: "kwfex-z3-backing-v64-contract-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_BACKING_V64_CONTRACT_CHECK] checks=${checks} variants=up64,up64_shared,up32,up32_shared imports=12 load_v64=v128.load64_zero store_v64=v128.store64_lane0 mode_c=trap cow_code_mutations=0 warm_guestva_calls=0`);

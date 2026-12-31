#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Adversarial Group E verification matrix across UP64, UP64_SHARED, UP32, UP32_SHARED:
 *   (a) Same-page & cross-VA aliasing overlap hazards (BitBlt dst=src±4, dst==src,
 *       partial overlap dst=src+64 len=128, adjacent non-overlap dst=src±64 len=64),
 *       plus direct backing memory.copy (copy_b2b) memmove parity on dst=src±1/±4.
 *   (b) Page-boundary straddling slices (last 1..15 bytes of page 0 + first bytes of page 1)
 *       with exact page_slice_hits (idx 8) / page_slice_misses (idx 9) accounting.
 *   (c) code_flag=1<<63 SMC lifecycle: reject on page_slice_{write,rw} & v128 loop with
 *       0 direct writes, clear on host SMC invalidation, retry succeeds (also --emit-write-probe-import).
 *   (d) 24+ back-to-back alternating multi-op calls on a single resident instance with
 *       mid-sequence TLB invalidations, COW frame remaps (generation bumps), bind_tlb/unbind_tlb,
 *       and strictly monotonic page_slice_hits / page_slice_misses accounting.
 *   (e) Unaligned +1..+15 v128.load/v128.store and u8/u16/u64 backing-raw safety.
 *
 * Strictly labeled: generated_code_and_mock_tlb_parity_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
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
const inputPath = opt("--input");
const reportOut = opt("--report");
if (!inputPath) throw new Error("usage: test_group_e_adversarial.mjs --input <group_e_c.wasm> [--report json]");

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");

function makeBuf(seed, len) {
  const b = new Uint8Array(len);
  const dv = new DataView(b.buffer);
  let x = seed >>> 0;
  for (let i = 0; i < len; i += 4) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    dv.setUint32(i, x, true);
  }
  return b;
}

/* Synthetic raw module testing overlapping copy_b2b (memmove) & unaligned v128 directly on backing. */
function buildOverlapAndUnalignedRaw() {
  const encBody = (locals, expr) => {
    const b = [...encVec(locals.map((l) => [...encU32(l.count), l.type])), ...expr];
    return [...encU32(b.length), ...b];
  };
  const types = [
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 0: page_slice_write */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I64], [VAL_I32]]), ...encVec([])],         /* 1: copy_b2b */
    [TYPE_FUNC, ...encVec([[VAL_I64]]), ...encVec([[VAL_V128]])],                      /* 2: load_v128 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_V128]]), ...encVec([])],                    /* 3: store_v128 */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 4: overlap_copy */
    [TYPE_FUNC, ...encVec([[VAL_I64], [VAL_I32], [VAL_I32]]), ...encVec([[VAL_I32]])], /* 5: v128_copy_unaligned */
  ];
  const imports = [
    [...encStr(RAW_MEM_MODULE), ...encStr(RAW_MEM_NAME), 0x02, 0x04, ...encU64(0n)],
    [...encStr(RAW_MEM_MODULE), ...encStr("page_slice_write"), 0x00, 0],
    [...encStr(BACKING_RAW_MODULE), ...encStr("copy_b2b"), 0x00, 1],
    [...encStr(BACKING_RAW_MODULE), ...encStr("load_v128"), 0x00, 2],
    [...encStr(BACKING_RAW_MODULE), ...encStr("store_v128"), 0x00, 3],
  ];
  const funcs = [encU32(4), encU32(5)];
  const mems = [[0x00, ...encU32(2)]];
  const exports = [
    [...encStr("memory"), 0x02, 0],
    [...encStr("overlap_copy"), 0x00, 4],
    [...encStr("v128_copy_unaligned"), 0x00, 5],
  ];
  const bodies = [
    /* overlap_copy(page_va, dst_off_in_page, src_off_in_page, len) -> 0 ok, 1 miss
     * Authorizes the full 4096 B page via page_slice_write, then runs backing memory.copy (memmove). */
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, 0x80, 0x20, 0x41, ...encS32(64), 0x10, 0, /* page_slice_write(page_va, 4096, 64) */
      0x41, 0x80, 0x20, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 4, /* base = *(u64*)64 */
      0x20, 4, 0x20, 1, 0xad, 0x7c, /* base + dst */
      0x20, 4, 0x20, 2, 0xad, 0x7c, /* base + src */
      0x20, 3,
      0x10, 1, /* copy_b2b */
      0x41, 0x00, 0x0b,
    ]),
    /* v128_copy_unaligned(page_va, dst_off_in_page, src_off_in_page) -> 0 ok, 1 miss */
    encBody([{ count: 1, type: VAL_I64 }], [
      0x20, 0, 0x41, 0x80, 0x20, 0x41, ...encS32(64), 0x10, 0,
      0x41, 0x80, 0x20, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x41, ...encS32(64), 0x29, 0x03, 0x00, 0x21, 4,
      0x20, 4, 0x20, 1, 0xad, 0x7c,
      0x20, 4, 0x20, 2, 0xad, 0x7c,
      0x10, 2, /* load_v128 */
      0x10, 3, /* store_v128 */
      0x41, 0x00, 0x0b,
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
  invalidateSlot(vaBase, writable = true) {
    const slot = Number(((BigInt(vaBase) & ~PAGE_MASK) >> 12n) & DTLB_MASK);
    const dv = this.dv();
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, INVALID_TAG, true);
    if (writable) dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
  }
  mapPage(vaBase, { hostOff = null, write = true, cowRo = false, codeMarked = false, fillRead = true, fillWrite = true, init = null } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    let off = hostOff;
    if (off === null) {
      this.nextFrame += 2n * PAGE_SIZE;
      off = this.nextFrame;
      this.nextFrame += PAGE_SIZE;
    }
    if (init) this.bytes().set(init, Number(off));
    this.pageMap.set(base, { hostOff: off, write, cowRo, codeMarked });
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (off - base) & 0xffffffffffffffffn;
    if (fillRead) {
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    }
    if (fillWrite && write && !cowRo) {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, codeMarked ? (vpn | CODE_FLAG) : vpn, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
    return off;
  }
  readPages(vaBase, count) {
    const out = new Uint8Array(count * 4096);
    const b = this.bytes();
    for (let p = 0; p < count; p++) {
      const off = Number(this.pageMap.get((vaBase + BigInt(p) * PAGE_SIZE) & ~PAGE_MASK).hostOff);
      out.set(b.subarray(off, off + 4096), p * 4096);
    }
    return out;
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
          const vpn = base >> 12n;
          const slot = Number(vpn & DTLB_MASK);
          this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
          this.dv().setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, (p.hostOff - base) & 0xffffffffffffffffn, true);
          return 0;
        },
      },
    };
  }
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };
const rawBytes = new Uint8Array(readFileSync(inputPath));
const synRaw = buildOverlapAndUnalignedRaw();
const srcA = makeBuf(0x11223344, 5 * 4096);
const srcB = makeBuf(0x55667788, 5 * 4096);
const srcF32 = new Uint8Array(5 * 4096);
{
  const dv = new DataView(srcF32.buffer);
  for (let i = 0; i < 5 * 1024; i++) dv.setFloat32(i * 4, ((i & 63) - 32) * 0.25, true);
}
const expXor = new Uint8Array(5 * 4096);
for (let i = 0; i < expXor.length; i++) expXor[i] = srcA[i] ^ 0x5a;
const expXorHash = sha256(expXor);

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];

const summary = {};
const OUT_OFF = 1024, LOG_BUF = 1280, COUNTS = 2048;
const PS_H = INLINE_STATS_INDICES.page_slice_hits;
const PS_M = INLINE_STATS_INDICES.page_slice_misses;

for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawBytes, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  const h = new MockHost({ isMemory64: isMem64, shared, maxPages });
  const inst = new WebAssembly.Instance(new WebAssembly.Module(d.wasm), h.imports());
  const ex = inst.exports;

  const vaDst = 0x80_0000_0000n, vaSrc = 0x80_0010_0000n, vaB = 0x80_0020_0000n;
  const vaF32 = 0x80_0030_0000n, vaSelf = 0x80_0040_0000n, vaAlias = 0x80_0050_0000n;
  const vaCode = 0x80_0060_0000n;
  for (let p = 0; p < 5; p++) {
    h.mapPage(vaDst + BigInt(p) * PAGE_SIZE, { write: true });
    h.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, { write: false, init: srcA.subarray(p * 4096, (p + 1) * 4096) });
    h.mapPage(vaB + BigInt(p) * PAGE_SIZE, { write: false, init: srcB.subarray(p * 4096, (p + 1) * 4096) });
    h.mapPage(vaF32 + BigInt(p) * PAGE_SIZE, { write: false, init: srcF32.subarray(p * 4096, (p + 1) * 4096) });
  }
  const selfInit = makeBuf(0xabcdef01, 4096);
  const selfHash = sha256(selfInit);
  const selfPhysOff = h.mapPage(vaSelf, { write: true, init: selfInit });
  h.mapPage(vaAlias, { hostOff: selfPhysOff, write: false });
  const codeInit = makeBuf(0xdeadcafe, 4096);
  const codeHash = sha256(codeInit);
  h.mapPage(vaCode, { write: true, codeMarked: true, init: codeInit });

  /* (a) Same-page & cross-VA overlapping aliases (BitBlt horizontal scroll hazards!) */
  for (const [tag, dVa, sVa, len] of [
    ["same_va_dst_plus_4", vaSelf + 104n, vaSelf + 100n, 64],
    ["same_va_dst_minus_4", vaSelf + 100n, vaSelf + 104n, 64],
    ["same_va_exact_eq", vaSelf + 100n, vaSelf + 100n, 64],
    ["same_va_partial_overlap", vaSelf + 164n, vaSelf + 100n, 128],
    ["alias_va_dst_plus_4", vaSelf + 104n, vaAlias + 100n, 64],
    ["alias_va_dst_minus_4", vaSelf + 100n, vaAlias + 104n, 64],
    ["alias_va_exact_eq", vaSelf + 100n, vaAlias + 100n, 64],
    ["alias_va_partial_overlap", vaSelf + 164n, vaAlias + 100n, 128],
  ]) {
    ex.kwfex_inline_reset_stats();
    ok(ex.test_ps_rw(dVa, sVa, len, OUT_OFF) === 0 &&
       Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
       Number(ex.kwfex_inline_stats(PS_M)) === 1 &&
       sha256(h.readPages(vaSelf, 1)) === selfHash,
      `${label}: (a) overlap ${tag} rejected (hits=0, misses=1, 0 bytes mutated)`);
  }
  for (const [tag, dVa, sVa, len] of [
    ["adj_dst_plus_64", vaSelf + 164n, vaAlias + 100n, 64],
    ["adj_dst_minus_64", vaSelf + 100n, vaAlias + 164n, 64],
  ]) {
    ex.kwfex_inline_reset_stats();
    ok(ex.test_ps_rw(dVa, sVa, len, OUT_OFF) === len &&
       Number(ex.kwfex_inline_stats(PS_H)) === 1 &&
       Number(ex.kwfex_inline_stats(PS_M)) === 0,
      `${label}: (a) non-overlap ${tag} allowed (hits=1, misses=0)`);
  }

  /* (a2) Direct backing memory.copy (copy_b2b) memmove semantics on overlapping dst=src±1/±4 & unaligned v128 +1..+15 */
  {
    const sOut = emitGuestVAVariants(synRaw, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
    const hs = new MockHost({ isMemory64: isMem64, shared, maxPages });
    const is = new WebAssembly.Instance(new WebAssembly.Module(sOut.d.wasm), hs.imports()).exports;
    const vaP = 0x80_0070_0000n;
    const basePage = makeBuf(0x98765432, 4096);
    for (const [dOff, sOff, len] of [[104, 100, 128], [100, 104, 128], [101, 100, 127], [100, 101, 127]]) {
      const ref = basePage.slice();
      ref.copyWithin(dOff, sOff, sOff + len);
      hs.mapPage(vaP, { write: true, init: basePage });
      ok(is.overlap_copy(vaP, dOff, sOff, len) === 0 &&
         sha256(hs.readPages(vaP, 1)) === sha256(ref),
        `${label}: (a2) copy_b2b memmove parity dst=${dOff} src=${sOff} len=${len}`);
    }
    for (let u = 1; u <= 15; u++) {
      const ref = basePage.slice();
      ref.copyWithin(512 + u, 256 + u, 256 + u + 16);
      hs.mapPage(vaP, { write: true, init: basePage });
      ok(is.v128_copy_unaligned(vaP, 512 + u, 256 + u) === 0 &&
         sha256(hs.readPages(vaP, 1)) === sha256(ref),
        `${label}: (e) unaligned v128.load/store offset=+${u} bit-exact parity`);
    }
  }

  /* (b) Page-boundary straddling slices (last 1..15 bytes of page 0 + first bytes of page 1) */
  for (let tail = 1; tail <= 15; tail++) {
    const startOff = BigInt(4096 - tail);
    ex.kwfex_inline_reset_stats();
    ok(ex.test_ps_write(vaDst + startOff, 32, OUT_OFF) === tail &&
       Number(ex.kwfex_inline_stats(PS_H)) === 1 &&
       Number(ex.kwfex_inline_stats(PS_M)) === 0,
      `${label}: (b) page_slice_write straddle tail=${tail} clamps exact`);
    ex.kwfex_inline_reset_stats();
    ok(ex.test_ps_rw(vaDst + startOff, vaSrc + startOff, 32, OUT_OFF) === tail &&
       Number(ex.kwfex_inline_stats(PS_H)) === 1 &&
       Number(ex.kwfex_inline_stats(PS_M)) === 0,
      `${label}: (b) page_slice_rw straddle tail=${tail} clamps exact`);
    ex.kwfex_inline_reset_stats();
    const nChunks = ex.walk_ps_rw(vaDst + startOff, vaSrc + startOff, 32, LOG_BUF, 8, COUNTS);
    const dv = new DataView(ex.memory.buffer);
    ok(nChunks === 2 &&
       dv.getBigUint64(LOG_BUF + 16, true) === BigInt(tail) &&
       dv.getBigUint64(LOG_BUF + 24 + 16, true) === BigInt(32 - tail) &&
       Number(ex.kwfex_inline_stats(PS_H)) === 2 &&
       Number(ex.kwfex_inline_stats(PS_M)) === 0,
      `${label}: (b) walk_ps_rw straddle tail=${tail} splits [${tail}, ${32 - tail}] with hits=2, misses=0`);
  }

  /* (c) code_flag-marked destination page -> slow-path rejection, clear, retry succeeds */
  ex.kwfex_inline_reset_stats();
  ok(ex.test_ps_write(vaCode + 16n, 64, OUT_OFF) === 0 &&
     ex.test_ps_rw(vaCode + 16n, vaSrc + 16n, 64, OUT_OFF) === 0 &&
     ex.c_group_e_copy_xor_v128(vaCode + 16n, vaSrc + 16n, 16) > 0 &&
     Number(ex.kwfex_inline_stats(3)) === 3 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 0 &&
     Number(ex.kwfex_inline_stats(PS_M)) === 3 &&
     sha256(h.readPages(vaCode, 1)) === codeHash,
    `${label}: (c) code_flag blocks all 3 writes (codeSlowWrites=3, misses=3, hits=0, violations=0)`);
  /* Simulate SMC invalidation clearing code_flag -> retry succeeds! */
  h.mapPage(vaCode, { hostOff: h.pageMap.get(vaCode).hostOff, write: true, codeMarked: false });
  ex.kwfex_inline_reset_stats();
  ok(ex.test_ps_write(vaCode, 4096, OUT_OFF) === 4096 &&
     ex.c_group_e_copy_xor_v128(vaCode, vaSrc, 1024) === 0 &&
     Number(ex.kwfex_inline_stats(PS_H)) === 2 &&
     Number(ex.kwfex_inline_stats(PS_M)) === 0 &&
     sha256(h.readPages(vaCode, 1)) === sha256(expXor.subarray(0, 4096)),
    `${label}: (c) post-SMC-clear retry succeeds with hits=2, misses=0, exact SHA-256`);

  /* (c2) Same code_flag rejection under --emit-write-probe-import (0 checkWrites, 0 violations) */
  {
    const wp = emitGuestVAVariants(rawBytes, {
      tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, emitWriteProbeImport: true,
    });
    const hw = new MockHost({ isMemory64: isMem64, shared, maxPages });
    const iw = new WebAssembly.Instance(new WebAssembly.Module(wp.d.wasm), hw.imports()).exports;
    hw.mapPage(vaCode, { write: true, codeMarked: true, init: codeInit });
    hw.mapPage(vaSrc, { write: false, init: srcA.subarray(0, 4096) });
    hw.resetCounters();
    iw.kwfex_inline_reset_stats();
    ok(iw.test_ps_write(vaCode, 64, OUT_OFF) === 0 &&
       iw.test_ps_rw(vaCode, vaSrc, 64, OUT_OFF) === 0 &&
       hw.cCalls.checkWrites === 0 && hw.cCalls.stores === 0 &&
       Number(iw.kwfex_inline_stats(PS_H)) === 0 &&
       Number(iw.kwfex_inline_stats(PS_M)) === 2 &&
       sha256(hw.readPages(vaCode, 1)) === codeHash,
      `${label}: (c2) write-probe code_flag fails before check_write (violations=0, misses=2, hits=0)`);
  }

  /* (d) 24 back-to-back alternating multi-op calls on a single resident instance with
   *     mid-sequence TLB invalidations, COW frame remaps (generation bump), & bind_tlb/unbind_tlb! */
  ex.kwfex_inline_reset_stats();
  let prevHits = 0, prevMisses = 0;
  ex.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
  try {
    for (let step = 0; step < 24; step++) {
      if (step === 6 || step === 14) {
        /* Simulate TLB shootdown / invalidation on page 0 -> next op MUST miss! */
        h.invalidateSlot(vaDst, true);
        const rcMiss = ex.c_group_e_copy_xor_v128(vaDst, vaSrc, 1024);
        const nh = Number(ex.kwfex_inline_stats(PS_H)), nm = Number(ex.kwfex_inline_stats(PS_M));
        ok(rcMiss > 0 && nh === prevHits && nm === prevMisses + 1,
          `${label}: (d) step=${step} post-shootdown misses monotonically (${prevMisses}->${nm})`);
        prevMisses = nm;
        /* Remap vaDst to a brand-new physical frame (simulating COW / generation bump!) */
        const oldOff = h.pageMap.get(vaDst).hostOff;
        const oldSnap = sha256(h.bytes().subarray(Number(oldOff), Number(oldOff + PAGE_SIZE)));
        h.mapPage(vaDst, { write: true });
        ok(ex.c_group_e_copy_xor_v128(vaDst, vaSrc, 1024) === 0 &&
           sha256(h.bytes().subarray(Number(oldOff), Number(oldOff + PAGE_SIZE))) === oldSnap &&
           sha256(h.readPages(vaDst, 1)) === sha256(expXor.subarray(0, 4096)),
          `${label}: (d) step=${step} post-COW-remap writes only new frame, old frame untouched`);
        prevHits = Number(ex.kwfex_inline_stats(PS_H));
        continue;
      }
      const opMod = step % 6;
      if (opMod === 0) ok(ex.c_group_e_copy_xor_v128(vaDst, vaSrc, 5 * 1024) === 0, `${label}: (d) step=${step} copy_xor_v128`);
      else if (opMod === 1) ok(ex.c_group_e_blend_3stream_v128(vaDst, vaSrc, vaB, 5 * 1024) === 0, `${label}: (d) step=${step} blend_3stream_v128`);
      else if (opMod === 2) ok(ex.c_group_e_fill_u32(vaDst, 0xdeadbeef, 5 * 1024) === 0, `${label}: (d) step=${step} fill_u32`);
      else if (opMod === 3) ok(ex.c_group_e_copy_b2b(vaDst, vaSrc, 5 * 4096) === 0, `${label}: (d) step=${step} copy_b2b`);
      else if (opMod === 4) ok(ex.c_group_e_scale_add_f32(vaDst, vaF32, 1.5, -0.25, 5 * 1024) === 0, `${label}: (d) step=${step} scale_add_f32`);
      else ok(ex.c_group_e_rw_u8_u16_u64_unaligned(vaDst + 1n, vaSrc + 3n, 99) === 0, `${label}: (d) step=${step} rw_u8_u16_u64_unaligned`);
      const nh = Number(ex.kwfex_inline_stats(PS_H)), nm = Number(ex.kwfex_inline_stats(PS_M));
      ok(nh > prevHits && nm === prevMisses,
        `${label}: (d) step=${step} warm hits strictly monotonic (${prevHits}->${nh}, misses=${nm})`);
      prevHits = nh;
    }
  } finally {
    ex.kwfex_inline_unbind_tlb();
  }
  ok(prevHits >= 90 && prevMisses === 2,
    `${label}: (d) 24-call resident reuse exact totals (hits=${prevHits}, misses=${prevMisses})`);

  summary[label] = { ok: true, residentHits: prevHits, residentMisses: prevMisses, codeFlagDirectWriteViolations: 0 };
}

const report = {
  schema: "kwfex-z3-group-e-adversarial-report/v1",
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  checks,
  codeFlagDirectWriteViolations: 0,
  variants: summary,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_GROUP_E_ADVERSARIAL] checks=${checks} variants=up64,up64_shared,up32,up32_shared code_flag_violations=0 overlap_rejected=true memmove_parity=true straddle_1_15=exact resident_24calls=monotonic`);

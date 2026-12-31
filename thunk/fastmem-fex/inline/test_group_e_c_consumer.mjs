#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * End-to-end test for real Clang-compiled C (-target wasm32 -O2 -msimd128)
 * consuming kwfex_guestva_raw.page_slice_{read,write,rw,rw3} AND all 19 in-place lowered
 * kwfex_backing_raw.* ops (u8/u16/u32/u64/f32/f64/v128/copy_b2b/copy_b2p/copy_p2b/fill_b/fill_u32)
 * across UP64, UP64_SHARED, UP32, and UP32_SHARED.
 *
 * Strictly labeled: generated_code_and_mock_tlb_parity_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import {
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  RewriteError,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const inputPath = opt("--input");
const outDir = opt("--out-dir");
const reportOut = opt("--report");
if (!inputPath) throw new Error("usage: test_group_e_c_consumer.mjs --input <group_e_c.wasm> [--out-dir dir] [--report json]");

const PAGE_SIZE = 4096n;
const PAGE_MASK = PAGE_SIZE - 1n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const sha256Hex = (u8) => createHash("sha256").update(u8).digest("hex");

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
    this.safepointFn = () => 0;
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
  _checkWrite(va) {
    this.cCalls.checkWrites++;
    const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
    const p = this.pageMap.get(base);
    if (!p) return 1;
    if (!p.write) return 2;
    if (p.cowRo) return 5;
    if (p.codeMarked) return 6;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (p.hostOff - base) & 0xffffffffffffffffn;
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn, true);
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    return 0;
  }
  mapPage(vaBase, { hostOff = null, write = true, cowRo = false, codeMarked = false, fillRead = true, fillWrite = true, init = null } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    let off = hostOff;
    if (off === null) {
      this.nextFrame += 2n * PAGE_SIZE; /* deliberate noncontiguous gap */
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
      const tag = codeMarked ? (vpn | CODE_FLAG) : vpn;
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, tag, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
    }
    return off;
  }
  readPages(vaBase, count) {
    const out = new Uint8Array(count * 4096);
    for (let p = 0; p < count; p++) {
      const off = this.pageMap.get((vaBase + BigInt(p) * PAGE_SIZE) & ~PAGE_MASK).hostOff;
      out.set(this.bytes().subarray(Number(off), Number(off + PAGE_SIZE)), p * 4096);
    }
    return out;
  }
  imports(includeTlb = true) {
    const gva = {
      load_u8: () => { this.cCalls.loads++; return 0; },
      load_u16: () => { this.cCalls.loads++; return 0; },
      load_u32: () => { this.cCalls.loads++; return 0; },
      load_u64: () => { this.cCalls.loads++; return 0n; },
      store_u8: () => { this.cCalls.stores++; return 0; },
      store_u16: () => { this.cCalls.stores++; return 0; },
      store_u32: () => { this.cCalls.stores++; return 0; },
      store_u64: () => { this.cCalls.stores++; return 0; },
      last_status: () => { this.cCalls.status++; return 0; },
    };
    if (!includeTlb) return { kwfex_guestva: gva };
    return {
      kwfex_guestva_backing: { mem: this.memory },
      kwfex_guestva: {
        ...gva,
        tlb_r_base: () => this.tlbRBase,
        tlb_w_base: () => this.tlbWBase,
        tlb_valid: () => this.tlbValid,
        check_write: (va) => this._checkWrite(va),
        safepoint_pending: () => this.safepointFn(),
      },
    };
  }
}

function makeBuf(seed, bytesLen) {
  const b = new Uint8Array(bytesLen);
  const dv = new DataView(b.buffer);
  let x = seed >>> 0;
  for (let i = 0; i < bytesLen; i += 4) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    dv.setUint32(i, x, true);
  }
  return b;
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

const rawBytes = new Uint8Array(readFileSync(inputPath));

/* Fail-closed test: kwfex_backing_raw.* WITHOUT --emit-page-slice MUST reject! */
let rejNoFlag = false;
try {
  emitGuestVAVariants(rawBytes, { tlbLayout: DEFAULT_TLB_LAYOUT, emitPageSliceHelpers: false });
} catch (e) {
  rejNoFlag = e instanceof RewriteError && e.code === "REJECT_BACKING_RAW_REQUIRES_PAGE_SLICE";
}
ok(rejNoFlag, "fail-closed: kwfex_backing_raw.* rejected when emitPageSliceHelpers=false");

const srcABuf = makeBuf(0x12345678, 5 * 4096);
const srcBBuf = makeBuf(0x9abcdef0, 5 * 4096);
const maskBuf = makeBuf(0x0fedcba9, 5 * 4096);
const expXor = new Uint8Array(5 * 4096);
const expBlend = new Uint8Array(5 * 4096);
const expBlend4 = new Uint8Array(5 * 4096);
{
  const dvA = new DataView(srcABuf.buffer);
  const dvB = new DataView(srcBBuf.buffer);
  const dvM = new DataView(maskBuf.buffer);
  const dvX = new DataView(expXor.buffer);
  const dvL = new DataView(expBlend.buffer);
  const dv4 = new DataView(expBlend4.buffer);
  for (let i = 0; i < 5 * 4096; i += 4) {
    const a = dvA.getUint32(i, true);
    const b = dvB.getUint32(i, true);
    const m = dvM.getUint32(i, true);
    const l = (((a >>> 1) & 0x7f7f7f7f) + ((b >>> 1) & 0x7f7f7f7f)) >>> 0;
    dvX.setUint32(i, (a ^ 0x5a5a5a5a) >>> 0, true);
    dvL.setUint32(i, l, true);
    dv4.setUint32(i, (l ^ m) >>> 0, true);
  }
}
const expXorHash = sha256Hex(expXor);
const expBlendHash = sha256Hex(expBlend);
const expBlend4Hash = sha256Hex(expBlend4);

const expFillU32 = new Uint8Array(5 * 4096);
{
  const dvF = new DataView(expFillU32.buffer);
  for (let i = 0; i < 5 * 4096; i += 4) dvF.setUint32(i, 0xdeadbeef, true);
}
const expFillU32Hash = sha256Hex(expFillU32);

const srcF32Buf = new Uint8Array(5 * 4096);
const expF32Buf = new Uint8Array(5 * 4096);
const srcF64Buf = new Uint8Array(5 * 4096);
const expF64Buf = new Uint8Array(5 * 4096);
{
  const dvS32 = new DataView(srcF32Buf.buffer), dvE32 = new DataView(expF32Buf.buffer);
  const dvS64 = new DataView(srcF64Buf.buffer), dvE64 = new DataView(expF64Buf.buffer);
  for (let i = 0; i < 5 * 1024; i++) {
    const v = ((i & 63) - 32) * 0.25;
    dvS32.setFloat32(i * 4, v, true);
    dvE32.setFloat32(i * 4, v * 1.5 - 0.25, true);
  }
  for (let i = 0; i < 5 * 512; i++) {
    const v = ((i & 127) - 64) * 0.125;
    dvS64.setFloat64(i * 8, v, true);
    dvE64.setFloat64(i * 8, v * 1.5 - 0.25, true);
  }
}
const expF32Hash = sha256Hex(expF32Buf);
const expF64Hash = sha256Hex(expF64Buf);

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, true, true, 128],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }, false, true, 128],
];

const summary = {};
for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { c, d } = emitGuestVAVariants(rawBytes, { tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true });
  ok(d.report.rawPageSliceImportsLowered === 4, `${label}: lowered all 4 page_slice_* imports (incl. rw3)`);
  ok(d.report.backingRawImportsLowered === 19 && d.report.backingRawCallsLowered > 0, `${label}: lowered all 19/19 kwfex_backing_raw.* imports inline`);
  ok(d.report.statsLayout &&
     d.report.statsLayout.page_slice_hits === INLINE_STATS_INDICES.page_slice_hits &&
     d.report.statsLayout.page_slice_misses === INLINE_STATS_INDICES.page_slice_misses &&
     d.report.statsLayout.safepoint_yields === INLINE_STATS_INDICES.safepoint_yields,
    `${label}: statsLayout exports additive indices 7/8/9 without shifting 0..6`);
  ok(d.report.verification.backingDirectSimdLoads >= 1 &&
     d.report.verification.backingDirectSimdStores >= 6 &&
     d.report.verification.backingDirectBulkOps >= 4,
    `${label}: verifier confirms direct backing v128.load (${d.report.verification.backingDirectSimdLoads}), v128.store (${d.report.verification.backingDirectSimdStores}), and bulk ops (${d.report.verification.backingDirectBulkOps})`);
  ok(d.report.emitPageSliceHelpers === true, `${label}: emitPageSliceHelpers capability true`);
  ok(d.report.privateMemIdx === 1 && d.report.backingMemIdx === 0, `${label}: Amendment V1.1 (backing=0, private=1)`);
  if (outDir) {
    writeFileSync(`${outDir}/group_e_c_mode_d_${label}.wasm`, d.wasm);
    if (label === "up64") {
      const dNoCnt = emitGuestVAVariants(rawBytes, { tlbLayout: layout, emitCounters: false, emitPageSliceHelpers: true });
      writeFileSync(`${outDir}/group_e_c_mode_d_up64_nocnt.wasm`, dNoCnt.d.wasm);
      writeFileSync(`${outDir}/group_e_c_mode_c.wasm`, c.wasm);
    }
  }

  /* Mode C always returns 0 (safe checked fallback) */
  if (label === "up64") {
    const hC = new MockHost({ isMemory64: true });
    const iC = new WebAssembly.Instance(new WebAssembly.Module(c.wasm), hC.imports(false));
    ok(iC.exports.test_ps_read(0x80_0000_0000n, 64, 1024) === 0, "mode C test_ps_read returns 0");
    ok(iC.exports.test_ps_write(0x80_0000_0000n, 64, 1024) === 0, "mode C test_ps_write returns 0");
    ok(iC.exports.test_ps_rw(0x80_0000_0000n, 0x80_0001_0000n, 64, 1024) === 0, "mode C test_ps_rw returns 0");
    ok(iC.exports.c_group_e_copy_xor_u32(0x80_0000_0000n, 0x80_0001_0000n, 16) > 0, "mode C c_group_e_copy_xor_u32 requests fallback");
  }

  const host = new MockHost({ isMemory64: isMem64, shared, maxPages });
  const inst = new WebAssembly.Instance(new WebAssembly.Module(d.wasm), host.imports(true));
  const privDv = () => new DataView(inst.exports.memory.buffer);
  const privU32 = () => new Uint32Array(inst.exports.memory.buffer);

  /* Advertises PAGE_SLICE=1 at index 7 and SAFEPOINT=0 (default OFF) at index 8/9 */
  ok(inst.exports.kwfex_inline_layout_info(7) === 1, `${label}: kwfex_inline_layout_info(7) advertises PAGE_SLICE=1`);
  ok(inst.exports.kwfex_inline_layout_info(8) === 0 && inst.exports.kwfex_inline_layout_info(9) === 0,
    `${label}: SAFEPOINT defaults OFF (indices 8/9 = 0)`);

  /* Map 5 scattered noncontiguous dst, srcA, srcB pages + alias + code + COW_RO */
  const vaDst = 0x80_0000_0000n;
  const vaSrc = 0x80_0001_0000n;
  const vaB   = 0x80_0006_0000n;
  const vaM   = 0x80_0007_0000n;
  const dstOffs = [], srcOffs = [];
  for (let p = 0; p < 5; p++) {
    dstOffs.push(host.mapPage(vaDst + BigInt(p) * PAGE_SIZE, { write: true }));
    srcOffs.push(host.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, { write: false, init: srcABuf.subarray(p * 4096, (p + 1) * 4096) }));
    host.mapPage(vaB + BigInt(p) * PAGE_SIZE, { write: false, init: srcBBuf.subarray(p * 4096, (p + 1) * 4096) });
    host.mapPage(vaM + BigInt(p) * PAGE_SIZE, { write: false, init: maskBuf.subarray(p * 4096, (p + 1) * 4096) });
  }
  const vaCode = 0x80_0002_0000n;
  host.mapPage(vaCode, { write: true, codeMarked: true, init: new Uint8Array(4096).fill(0x77) });
  const vaCow = 0x80_0003_0000n;
  host.mapPage(vaCow, { write: true, cowRo: true, init: new Uint8Array(4096).fill(0xee) });
  const vaAliasDst = 0x80_0004_0000n;
  const vaAliasSrc = 0x80_0005_0000n;
  const sharedPhysOff = host.mapPage(vaAliasDst, { write: true, init: new Uint8Array(4096).fill(0xaa) });
  host.mapPage(vaAliasSrc, { hostOff: sharedPhysOff, write: false });

  const OUT_OFF = 1024;
  const LOG_BUF = 1280;
  const COUNTS = 2048;

  /* 1. Scattered 5-page walk_ps_rw with warm_0_c_calls */
  host.resetCounters();
  inst.exports.kwfex_inline_reset_stats();
  const entries = inst.exports.walk_ps_rw(vaDst, vaSrc, 5 * 4096, LOG_BUF, 16, COUNTS);
  const fastChunks = privDv().getInt32(COUNTS, true);
  const fallbacks = privDv().getInt32(COUNTS + 4, true);
  ok(entries === 5 && fastChunks === 5 && fallbacks === 0, `${label}: scattered 5-page walk_ps_rw 5/5 fast chunks`);
  ok(host.cCalls.loads === 0 && host.cCalls.stores === 0 && host.cCalls.status === 0, `${label}: warm_0_c_calls on walk_ps_rw`);
  for (let p = 0; p < 5; p++) {
    ok(privDv().getBigUint64(LOG_BUF + p * 24, true) === dstOffs[p] &&
       privDv().getBigUint64(LOG_BUF + p * 24 + 8, true) === srcOffs[p] &&
       privDv().getBigUint64(LOG_BUF + p * 24 + 16, true) === 4096n,
      `${label}: chunk[${p}] exact backing offsets & 4096 B span`);
  }

  /* 2. Real Clang-compiled Group E copy_xor, blend_3stream (rw3), and blend_4stream (scalar + v128) */
  for (const [fnName, argsArr, expHash] of [
    ["c_group_e_copy_xor_u32", [vaDst, vaSrc, 5 * 1024], expXorHash],
    ["c_group_e_copy_xor_v128", [vaDst, vaSrc, 5 * 1024], expXorHash],
    ["c_group_e_blend_3stream_u32", [vaDst, vaSrc, vaB, 5 * 1024], expBlendHash],
    ["c_group_e_blend_3stream_v128", [vaDst, vaSrc, vaB, 5 * 1024], expBlendHash],
    ["c_group_e_blend_4stream_u32", [vaDst, vaSrc, vaB, vaM, 5 * 1024], expBlend4Hash],
    ["c_group_e_blend_4stream_v128", [vaDst, vaSrc, vaB, vaM, 5 * 1024], expBlend4Hash],
  ]) {
    host.resetCounters();
    inst.exports.kwfex_inline_reset_stats();
    const fb = inst.exports[fnName](...argsArr);
    const psH = Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits));
    const psM = Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses));
    ok(fb === 0 && host.cCalls.loads === 0 && host.cCalls.stores === 0,
      `${label}: ${fnName} ran 100% fast path with 0 C calls`);
    ok(psH >= 5 && psM === 0,
      `${label}: ${fnName} reports page_slice_hits=${psH} (>=5), page_slice_misses=${psM} (===0)`);
    ok(sha256Hex(host.readPages(vaDst, 5)) === expHash,
      `${label}: ${fnName} exact SHA-256 parity across 5 scattered pages`);
  }

  /* 2b. page_slice_rw3 overlap checks: write-read rejected, read-read aliasing ALLOWED! */
  inst.exports.kwfex_inline_reset_stats();
  ok(inst.exports.test_ps_rw3(vaAliasDst + 64n, vaAliasSrc + 80n, vaSrc + 32n, 32, OUT_OFF) === 0 &&
     inst.exports.test_ps_rw3(vaAliasDst + 64n, vaSrc + 32n, vaAliasSrc + 80n, 32, OUT_OFF) === 0 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits)) === 0 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses)) === 2,
    `${label}: page_slice_rw3 rejects dst vs src1 & dst vs src2 same-physical-page overlap (misses=2, hits=0)`);
  inst.exports.kwfex_inline_reset_stats();
  ok(inst.exports.test_ps_rw3(vaAliasDst + 64n, vaAliasSrc + 96n, vaAliasSrc + 128n, 32, OUT_OFF) === 32 &&
     inst.exports.test_ps_rw3(vaDst + 64n, vaSrc + 32n, vaSrc + 32n, 32, OUT_OFF) === 32 &&
     inst.exports.test_ps_rw3(vaDst + 64n, vaAliasSrc + 64n, vaAliasSrc + 68n, 64, OUT_OFF) === 64 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits)) === 3 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses)) === 0,
    `${label}: page_slice_rw3 allows non-overlapping dst & read-read aliasing (src1==src2 and overlapping src1/src2)`);
  ok(inst.exports.test_ps_rw3(vaCode + 32n, vaSrc + 32n, vaB + 32n, 64, OUT_OFF) === 0 &&
     inst.exports.test_ps_rw3(vaCow, vaSrc, vaB, 64, OUT_OFF) === 0,
    `${label}: page_slice_rw3 rejects code_flag and COW_RO dst pages`);

  /* 3. Real Clang-compiled copy_b2b, fill_b (direct memory.copy/fill on backing=0), and SIMD fill_u32 */
  host.resetCounters();
  ok(inst.exports.c_group_e_copy_b2b(vaDst, vaSrc, 5 * 4096) === 0 &&
     sha256Hex(host.readPages(vaDst, 5)) === sha256Hex(srcABuf) &&
     host.cCalls.loads === 0 && host.cCalls.stores === 0,
    `${label}: c_group_e_copy_b2b exact 5-page parity with 0 C calls`);
  ok(inst.exports.c_group_e_fill_b(vaDst, 0x3c, 5 * 4096) === 0 &&
     host.readPages(vaDst, 5).every((b) => b === 0x3c),
    `${label}: c_group_e_fill_b exact 5-page fill parity`);
  host.resetCounters();
  ok(inst.exports.c_group_e_fill_u32(vaDst, 0xdeadbeef, 5 * 1024) === 0 &&
     host.cCalls.loads === 0 && host.cCalls.stores === 0 &&
     sha256Hex(host.readPages(vaDst, 5)) === expFillU32Hash,
    `${label}: c_group_e_fill_u32 exact 5-page SIMD fill parity with 0 C calls`);
  for (const [uniVal, uniByte] of [[0x00000000, 0x00], [0xffffffff, 0xff], [0x3c3c3c3c, 0x3c]]) {
    host.resetCounters();
    ok(inst.exports.c_group_e_fill_u32(vaDst, uniVal, 5 * 1024) === 0 &&
       host.cCalls.loads === 0 && host.cCalls.stores === 0 &&
       host.readPages(vaDst, 5).every((b) => b === uniByte),
      `${label}: c_group_e_fill_u32 uniform-byte fast path 0x${uniVal.toString(16).padStart(8, "0")} exact 5-page parity`);
  }
  for (const cntPx of [0, 1, 3, 5, 19]) {
    inst.exports.c_group_e_fill_b(vaDst, 0x00, 128);
    ok(inst.exports.c_group_e_fill_u32(vaDst, 0x11223344, cntPx) === 0,
      `${label}: c_group_e_fill_u32 odd-tail count=${cntPx} ok`);
    const p0 = host.readPages(vaDst, 1);
    const dv0 = new DataView(p0.buffer, p0.byteOffset, p0.byteLength);
    let tailOk = true;
    for (let k = 0; k < cntPx; k++) if (dv0.getUint32(k * 4, true) !== 0x11223344) tailOk = false;
    for (let k = cntPx * 4; k < 128; k++) if (p0[k] !== 0x00) tailOk = false;
    ok(tailOk, `${label}: c_group_e_fill_u32 odd-tail count=${cntPx} exact bytes & sentinel`);
  }
  inst.exports.c_group_e_fill_b(vaDst, 0x00, 2 * 4096);
  ok(inst.exports.c_group_e_fill_u32(vaDst + 4092n, 0xa1b2c3d4, 21) === 0,
    `${label}: c_group_e_fill_u32 cross-page split returns 0`);
  {
    const p01 = host.readPages(vaDst, 2);
    const dv01 = new DataView(p01.buffer, p01.byteOffset, p01.byteLength);
    let xpOk = p01[4091] === 0x00 && p01[4096 + 20 * 4] === 0x00;
    for (let k = 0; k < 21; k++) if (dv01.getUint32(4092 + k * 4, true) !== 0xa1b2c3d4) xpOk = false;
    ok(xpOk, `${label}: c_group_e_fill_u32 cross-page split exact 1+20 px parity`);
  }
  ok(inst.exports.c_group_e_copy_b2b(vaAliasDst + 64n, vaAliasSrc + 80n, 32) > 0 &&
     inst.exports.c_group_e_copy_b2b(vaCode + 32n, vaSrc + 32n, 64) > 0 &&
     inst.exports.c_group_e_copy_b2b(vaCow, vaSrc, 64) > 0 &&
     inst.exports.c_group_e_fill_b(vaCode + 32n, 0x55, 64) > 0 &&
     inst.exports.c_group_e_fill_b(vaCow, 0x55, 64) > 0 &&
     inst.exports.c_group_e_fill_u32(vaCode + 32n, 0x55667788, 16) > 0 &&
     inst.exports.c_group_e_fill_u32(vaCow, 0x55667788, 16) > 0 &&
     host.readPages(vaAliasDst, 1).every((b) => b === 0xaa) &&
     host.readPages(vaCode, 1).every((b) => b === 0x77) &&
     host.readPages(vaCow, 1).every((b) => b === 0xee),
    `${label}: copy_b2b/fill_b/fill_u32 reject alias, code_flag, and COW_RO with 0 bytes mutated`);

  /* 3b. Page-chunked copy_b2p -> private SIMD transform -> copy_p2b over 5 scattered pages */
  host.resetCounters();
  ok(inst.exports.c_group_e_stream_xor_v128(vaDst, vaSrc, 5 * 1024) === 0 &&
     host.cCalls.loads === 0 && host.cCalls.stores === 0 &&
     sha256Hex(host.readPages(vaDst, 5)) === expXorHash,
    `${label}: c_group_e_stream_xor_v128 (copy_b2p -> private SIMD -> copy_p2b) exact 5-page parity with 0 C calls`);
  ok(inst.exports.c_group_e_stream_xor_v128(vaAliasDst + 64n, vaAliasSrc + 80n, 8) > 0 &&
     inst.exports.c_group_e_stream_xor_v128(vaCode + 32n, vaSrc + 32n, 16) > 0 &&
     inst.exports.c_group_e_stream_xor_v128(vaCow, vaSrc, 16) > 0 &&
     host.readPages(vaAliasDst, 1).every((b) => b === 0xaa) &&
     host.readPages(vaCode, 1).every((b) => b === 0x77) &&
     host.readPages(vaCow, 1).every((b) => b === 0xee),
    `${label}: c_group_e_stream_xor_v128 rejects alias overlap, code_flag, and COW_RO with 0 bytes mutated`);

  /* 3c. Real Clang-compiled Group E FP32/FP64 backing ops (load/store f32 & f64) */
  const vaF32 = 0x80_0008_0000n;
  const vaF64 = 0x80_0009_0000n;
  for (let p = 0; p < 5; p++) {
    host.mapPage(vaF32 + BigInt(p) * PAGE_SIZE, { write: false, init: srcF32Buf.subarray(p * 4096, (p + 1) * 4096) });
    host.mapPage(vaF64 + BigInt(p) * PAGE_SIZE, { write: false, init: srcF64Buf.subarray(p * 4096, (p + 1) * 4096) });
  }
  host.resetCounters();
  ok(inst.exports.c_group_e_scale_add_f32(vaDst, vaF32, 1.5, -0.25, 5 * 1024) === 0 &&
     host.cCalls.loads === 0 && host.cCalls.stores === 0 &&
     sha256Hex(host.readPages(vaDst, 5)) === expF32Hash,
    `${label}: c_group_e_scale_add_f32 exact 5-page IEEE-754 parity with 0 C calls`);
  host.resetCounters();
  ok(inst.exports.c_group_e_scale_add_f64(vaDst, vaF64, 1.5, -0.25, 5 * 512) === 0 &&
     host.cCalls.loads === 0 && host.cCalls.stores === 0 &&
     sha256Hex(host.readPages(vaDst, 5)) === expF64Hash,
    `${label}: c_group_e_scale_add_f64 exact 5-page IEEE-754 parity with 0 C calls`);
  ok(inst.exports.c_group_e_scale_add_f32(vaAliasDst + 64n, vaAliasSrc + 80n, 1.5, -0.25, 8) > 0 &&
     inst.exports.c_group_e_scale_add_f32(vaCode + 32n, vaF32 + 32n, 1.5, -0.25, 8) > 0 &&
     inst.exports.c_group_e_scale_add_f32(vaCow, vaF32, 1.5, -0.25, 8) > 0 &&
     inst.exports.c_group_e_scale_add_f64(vaAliasDst + 64n, vaAliasSrc + 80n, 1.5, -0.25, 4) > 0 &&
     inst.exports.c_group_e_scale_add_f64(vaCode + 32n, vaF64 + 32n, 1.5, -0.25, 4) > 0 &&
     inst.exports.c_group_e_scale_add_f64(vaCow, vaF64, 1.5, -0.25, 4) > 0 &&
     host.readPages(vaAliasDst, 1).every((b) => b === 0xaa) &&
     host.readPages(vaCode, 1).every((b) => b === 0x77) &&
     host.readPages(vaCow, 1).every((b) => b === 0xee),
    `${label}: scale_add_f32/f64 reject alias, code_flag, and COW_RO with 0 bytes mutated`);

  /* 3d. All remaining integer widths (u8/u16/u64) at unaligned offsets +1/+2/+3 & cross-page split */
  for (const [dOff, sOff, nBytes] of [[1, 1, 99], [2, 3, 100], [3, 1, 99], [4093, 4091, 64]]) {
    inst.exports.c_group_e_fill_b(vaDst, 0x00, 2 * 4096);
    host.resetCounters();
    ok(inst.exports.c_group_e_rw_u8_u16_u64_unaligned(vaDst + BigInt(dOff), vaSrc + BigInt(sOff), nBytes) === 0 &&
       host.cCalls.loads === 0 && host.cCalls.stores === 0,
      `${label}: rw_u8_u16_u64_unaligned d+${dOff} s+${sOff} len=${nBytes} warm 0 C calls`);
    const dstAll = host.readPages(vaDst, 2);
    const expSlice = srcABuf.subarray(sOff, sOff + nBytes).map((b) => b ^ 0x5a);
    ok(sha256Hex(dstAll.subarray(dOff, dOff + nBytes)) === sha256Hex(expSlice) &&
       dstAll[dOff - 1] === 0x00 && dstAll[dOff + nBytes] === 0x00,
      `${label}: rw_u8_u16_u64_unaligned d+${dOff} s+${sOff} len=${nBytes} exact SHA-256 & sentinels`);
  }
  ok(inst.exports.c_group_e_rw_u8_u16_u64_unaligned(vaAliasDst + 65n, vaAliasSrc + 81n, 19) > 0 &&
     inst.exports.c_group_e_rw_u8_u16_u64_unaligned(vaCode + 33n, vaSrc + 33n, 19) > 0 &&
     inst.exports.c_group_e_rw_u8_u16_u64_unaligned(vaCow + 1n, vaSrc + 1n, 19) > 0 &&
     host.readPages(vaAliasDst, 1).every((b) => b === 0xaa) &&
     host.readPages(vaCode, 1).every((b) => b === 0x77) &&
     host.readPages(vaCow, 1).every((b) => b === 0xee),
    `${label}: rw_u8_u16_u64_unaligned rejects alias, code_flag, and COW_RO with 0 bytes mutated`);

  /* 4. Unaligned mid-page start + cross-page split */
  const nSplit = inst.exports.test_ps_rw(vaDst + 4000n, vaSrc + 13n, 512, OUT_OFF);
  ok(nSplit === 96 &&
     privDv().getBigUint64(OUT_OFF, true) === dstOffs[0] + 4000n &&
     privDv().getBigUint64(OUT_OFF + 8, true) === srcOffs[0] + 13n,
    `${label}: unaligned cross-page split clamps to 96 B with exact offsets`);

  /* 5. Same-physical-page alias overlap -> MUST return 0 / request fallback with 0 bytes mutated! */
  inst.exports.kwfex_inline_reset_stats();
  ok(inst.exports.test_ps_rw(vaAliasDst + 64n, vaAliasSrc + 80n, 32, OUT_OFF) === 0 &&
     inst.exports.c_group_e_copy_xor_u32(vaAliasDst + 64n, vaAliasSrc + 80n, 8) > 0 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits)) === 0 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses)) >= 2 &&
     host.readPages(vaAliasDst, 1).every((b) => b === 0xaa),
    `${label}: overlapping same-physical-page alias returns 0 / fallback with page_slice_misses>=2, hits=0`);
  ok(inst.exports.test_ps_rw(vaAliasDst + 64n, vaAliasSrc + 96n, 32, OUT_OFF) === 32,
    `${label}: non-overlapping ranges on same physical page succeed (32 B)`);

  /* 6. code_flag=1<<63 -> write, rw, and C Group E loops reject with 0 bytes mutated! */
  inst.exports.kwfex_inline_reset_stats();
  ok(inst.exports.test_ps_write(vaCode + 32n, 64, OUT_OFF) === 0 &&
     inst.exports.test_ps_rw(vaCode + 32n, vaSrc + 32n, 64, OUT_OFF) === 0 &&
     inst.exports.c_group_e_copy_xor_v128(vaCode + 32n, vaSrc + 32n, 16) > 0 &&
     Number(inst.exports.kwfex_inline_stats(3)) >= 3 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits)) === 0 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses)) >= 3 &&
     host.readPages(vaCode, 1).every((b) => b === 0x77),
    `${label}: code_flag rejected across write/rw/v128 loop with page_slice_misses>=3, hits=0`);

  /* 7. COW_RO -> write, rw, and C Group E loops reject with 0 bytes mutated! */
  inst.exports.kwfex_inline_reset_stats();
  ok(inst.exports.test_ps_write(vaCow, 64, OUT_OFF) === 0 &&
     inst.exports.test_ps_rw(vaCow, vaSrc, 64, OUT_OFF) === 0 &&
     inst.exports.c_group_e_copy_xor_v128(vaCow, vaSrc, 16) > 0 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits)) === 0 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses)) >= 3 &&
     host.readPages(vaCow, 1).every((b) => b === 0xee),
    `${label}: COW_RO rejected across write/rw/v128 loop with page_slice_misses>=3, hits=0`);

  /* 8. tlb_valid=0 -> ALL reject! */
  host.tlbValid = 0;
  inst.exports.kwfex_inline_reset_stats();
  ok(inst.exports.test_ps_read(vaSrc, 64, OUT_OFF) === 0 &&
     inst.exports.test_ps_write(vaDst, 64, OUT_OFF) === 0 &&
     inst.exports.test_ps_rw(vaDst, vaSrc, 64, OUT_OFF) === 0 &&
     inst.exports.c_group_e_copy_xor_u32(vaDst, vaSrc, 16) > 0 &&
     inst.exports.c_group_e_copy_b2b(vaDst, vaSrc, 64) > 0 &&
     inst.exports.c_group_e_fill_b(vaDst, 0x11, 64) > 0 &&
     inst.exports.c_group_e_fill_u32(vaDst, 0x11223344, 16) > 0 &&
     inst.exports.c_group_e_scale_add_f32(vaDst, vaF32, 1.5, -0.25, 8) > 0 &&
     inst.exports.c_group_e_scale_add_f64(vaDst, vaF64, 1.5, -0.25, 4) > 0 &&
     inst.exports.c_group_e_rw_u8_u16_u64_unaligned(vaDst + 1n, vaSrc + 3n, 19) > 0 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits)) === 0 &&
     Number(inst.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses)) >= 10,
    `${label}: unbound tlb_valid=0 rejects all Group E ops with page_slice_misses>=10, hits=0`);
  host.tlbValid = 1;

  /* 9. Companion Clang -O2 -msimd128 private-memory XOR */
  const srcPtr = 4096, dstPtr = 8192;
  privU32()[srcPtr / 4] = 0x12345678;
  privU32()[srcPtr / 4 + 1] = 0xa5a5a5a5;
  inst.exports.simd_xor_private(dstPtr, srcPtr, 2);
  ok(privU32()[dstPtr / 4] === (0x12345678 ^ 0x5a5a5a5a) >>> 0 &&
     privU32()[dstPtr / 4 + 1] === (0xa5a5a5a5 ^ 0x5a5a5a5a) >>> 0,
    `${label}: companion clang -O2 -msimd128 private kernel parity`);

  /* 10. Opt-in coarse-grained page-boundary safepoint: import mode mid-loop interrupt + resume! */
  const spImp = emitGuestVAVariants(rawBytes, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, emitSafepoint: true,
  });
  ok(spImp.d.report.emitSafepoint === true && spImp.d.report.safepointMode === "import" &&
     spImp.d.report.resolverImportsAdded.includes("safepoint_pending"),
    `${label}: safepoint import mode reflected in report and imports`);
  {
    const hSp = new MockHost({ isMemory64: isMem64, shared, maxPages });
    const iSp = new WebAssembly.Instance(new WebAssembly.Module(spImp.d.wasm), hSp.imports(true));
    ok(iSp.exports.kwfex_inline_layout_info(8) === 1 && iSp.exports.kwfex_inline_layout_info(9) === 1,
      `${label}: kwfex_inline_layout_info(8/9) advertises SAFEPOINT import mode`);
    for (let p = 0; p < 5; p++) {
      hSp.mapPage(vaDst + BigInt(p) * PAGE_SIZE, { write: true, init: new Uint8Array(4096).fill(0xee) });
      hSp.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, { write: false, init: srcABuf.subarray(p * 4096, (p + 1) * 4096) });
    }
    let spCalls = 0;
    hSp.safepointFn = () => (++spCalls === 3 ? 1 : 0);
    iSp.exports.kwfex_inline_reset_stats();
    const rcYield = iSp.exports.c_group_e_copy_xor_v128(vaDst, vaSrc, 5 * 1024);
    const partialOut = hSp.readPages(vaDst, 5);
    ok(rcYield === 1 && Number(iSp.exports.kwfex_inline_stats(7)) === 1,
      `${label}: mid-loop safepoint yields cleanly on chunk 3 with safepoint_yields=1`);
    ok(sha256Hex(partialOut.subarray(0, 2 * 4096)) === sha256Hex(expXor.subarray(0, 2 * 4096)) &&
       partialOut.subarray(2 * 4096).every((b) => b === 0xee),
      `${label}: mid-loop safepoint preserves exact 2-page prefix and leaves pages 3-5 untouched`);
    hSp.safepointFn = () => 0;
    const rcResume = iSp.exports.c_group_e_copy_xor_v128(vaDst + 2n * PAGE_SIZE, vaSrc + 2n * PAGE_SIZE, 3 * 1024);
    ok(rcResume === 0 && sha256Hex(hSp.readPages(vaDst, 5)) === expXorHash,
      `${label}: resuming after safepoint produces 100% bit-exact SHA-256 output`);
  }

  /* 11. Opt-in zero-JS-call inline safepoint load from backing[0] */
  const spInl = emitGuestVAVariants(rawBytes, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, emitSafepoint: true, safepointOffset: 0,
  });
  ok(spInl.d.report.safepointMode === "inline_backing_load" && spInl.d.report.safepointOffset === 0 &&
     !spInl.d.report.resolverImportsAdded.includes("safepoint_pending"),
    `${label}: inline safepoint mode adds ZERO imports`);
  if (outDir && label === "up64") {
    const spNoCnt = emitGuestVAVariants(rawBytes, {
      tlbLayout: layout, emitCounters: false, emitPageSliceHelpers: true, emitSafepoint: true, safepointOffset: 0,
    });
    writeFileSync(`${outDir}/group_e_c_mode_d_up64_sp_nocnt.wasm`, spNoCnt.d.wasm);
  }
  if (outDir && label === "up32_shared") {
    writeFileSync(`${outDir}/group_e_c_mode_d_up32_shared_sp.wasm`, spInl.d.wasm);
  }
  {
    const hInl = new MockHost({ isMemory64: isMem64, shared, maxPages });
    const iInl = new WebAssembly.Instance(new WebAssembly.Module(spInl.d.wasm), hInl.imports(true));
    ok(iInl.exports.kwfex_inline_layout_info(8) === 1 && iInl.exports.kwfex_inline_layout_info(9) === 2,
      `${label}: kwfex_inline_layout_info(8/9) advertises SAFEPOINT inline backing load`);
    for (let p = 0; p < 5; p++) {
      hInl.mapPage(vaDst + BigInt(p) * PAGE_SIZE, { write: true, init: new Uint8Array(4096).fill(0xcc) });
      hInl.mapPage(vaSrc + BigInt(p) * PAGE_SIZE, { write: false, init: srcABuf.subarray(p * 4096, (p + 1) * 4096) });
    }
    hInl.dv().setUint32(0, 1, true);
    iInl.exports.kwfex_inline_reset_stats();
    ok(iInl.exports.c_group_e_copy_xor_v128(vaDst, vaSrc, 5 * 1024) === 1 &&
       Number(iInl.exports.kwfex_inline_stats(7)) === 1 &&
       Number(iInl.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits)) === 0 &&
       Number(iInl.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses)) === 1 &&
       hInl.readPages(vaDst, 5).every((b) => b === 0xcc),
      `${label}: inline backing[0]=1 yields immediately with safepoint=1, page_slice_misses=1, hits=0`);
    hInl.dv().setUint32(0, 0, true);
    hInl.resetCounters();
    ok(iInl.exports.c_group_e_copy_xor_v128(vaDst, vaSrc, 5 * 1024) === 0 &&
       hInl.cCalls.loads === 0 && hInl.cCalls.stores === 0 &&
       sha256Hex(hInl.readPages(vaDst, 5)) === expXorHash,
      `${label}: inline backing[0]=0 completes 5/5 chunks with 0 C calls and exact SHA-256 parity`);
  }

  /* 12. Opt-in --emit-page-slice --emit-write-probe-import: inline cold-writable tlbW warming in page_slice_{write,rw,rw3}! */
  {
    const wp = emitGuestVAVariants(rawBytes, {
      tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, emitWriteProbeImport: true,
    });
    const wpFnImps = WebAssembly.Module.imports(new WebAssembly.Module(wp.d.wasm)).filter((i) => i.kind === "function");
    ok(wp.d.report.emitWriteProbeImport === true && wpFnImps.length === 13 && wpFnImps.some((i) => i.name === "check_write"),
      `${label}: --emit-page-slice --emit-write-probe-import adds 13th import check_write`);
    const hWp = new MockHost({ isMemory64: isMem64, shared, maxPages });
    const iWp = new WebAssembly.Instance(new WebAssembly.Module(wp.d.wasm), hWp.imports(true));
    ok(iWp.exports.kwfex_inline_layout_info(10) === 1, `${label}: kwfex_inline_layout_info(10) === 1`);
    const vaCold1 = 0x80_0010_0000n, vaCold2 = 0x80_0011_0000n, vaCold3 = 0x80_0012_0000n;
    const vaSrcW = 0x80_0013_0000n, vaCowW = 0x80_0014_0000n, vaCodeW = 0x80_0015_0000n;
    hWp.mapPage(vaCold1, { write: true, fillWrite: false, init: new Uint8Array(4096).fill(0x11) });
    hWp.mapPage(vaCold2, { write: true, fillWrite: false, init: new Uint8Array(4096).fill(0x22) });
    hWp.mapPage(vaCold3, { write: true, fillWrite: false, init: new Uint8Array(4096).fill(0x33) });
    hWp.mapPage(vaSrcW, { write: false, init: srcABuf.subarray(0, 4096) });
    hWp.mapPage(vaCowW, { write: true, cowRo: true, fillWrite: false, init: new Uint8Array(4096).fill(0xee) });
    hWp.mapPage(vaCodeW, { write: true, codeMarked: true, fillWrite: true, init: new Uint8Array(4096).fill(0x77) });
    /* page_slice_write warms cold writable page in 1 call (0 stores), retry is 0 checkWrites! */
    hWp.resetCounters();
    iWp.exports.kwfex_inline_reset_stats();
    ok(iWp.exports.test_ps_write(vaCold1, 4096, OUT_OFF) === 4096 && hWp.cCalls.checkWrites === 1 && hWp.cCalls.stores === 0 &&
       Number(iWp.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits)) === 1 &&
       Number(iWp.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses)) === 0,
      `${label}: page_slice_write warms cold-writable page via check_write (page_slice_hits=1, misses=0, stores=0)`);
    hWp.resetCounters();
    ok(iWp.exports.test_ps_write(vaCold1, 4096, OUT_OFF) === 4096 && hWp.cCalls.checkWrites === 0 && hWp.cCalls.stores === 0,
      `${label}: page_slice_write warm retry has 0 checkWrites & 0 stores`);
    /* page_slice_rw warms cold writable page in 1 call (0 stores), retry is 0 checkWrites! */
    hWp.resetCounters();
    ok(iWp.exports.test_ps_rw(vaCold2, vaSrcW, 4096, OUT_OFF) === 4096 && hWp.cCalls.checkWrites === 1 && hWp.cCalls.stores === 0,
      `${label}: page_slice_rw warms cold-writable page via check_write with 0 stores`);
    hWp.resetCounters();
    ok(iWp.exports.test_ps_rw(vaCold2, vaSrcW, 4096, OUT_OFF) === 4096 && hWp.cCalls.checkWrites === 0 && hWp.cCalls.stores === 0,
      `${label}: page_slice_rw warm retry has 0 checkWrites & 0 stores`);
    /* page_slice_rw3 warms cold writable page in 1 call (0 stores)! */
    hWp.resetCounters();
    ok(iWp.exports.test_ps_rw3(vaCold3, vaSrcW, vaSrcW, 4096, OUT_OFF) === 4096 && hWp.cCalls.checkWrites === 1 && hWp.cCalls.stores === 0,
      `${label}: page_slice_rw3 warms cold-writable page via check_write with 0 stores`);
    /* code_flag fails closed BEFORE check_write (0 checkWrites, 0 stores, 0 bytes mutated)! */
    hWp.resetCounters();
    iWp.exports.kwfex_inline_reset_stats();
    ok(iWp.exports.test_ps_write(vaCodeW, 64, OUT_OFF) === 0 &&
       iWp.exports.test_ps_rw(vaCodeW, vaSrcW, 64, OUT_OFF) === 0 &&
       hWp.cCalls.checkWrites === 0 && hWp.cCalls.stores === 0 &&
       Number(iWp.exports.kwfex_inline_stats(3)) >= 2 &&
       Number(iWp.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits)) === 0 &&
       Number(iWp.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses)) === 2 &&
       hWp.readPages(vaCodeW, 1).every((b) => b === 0x77),
      `${label}: write-probe page_slice rejects code_flag BEFORE check_write (misses=2, hits=0, 0 bytes mutated)`);
    /* COW_RO fails closed with fault_code=5 (ST_COW_RO), 0 stores, 0 bytes mutated! */
    hWp.resetCounters();
    iWp.exports.kwfex_inline_reset_stats();
    ok(iWp.exports.test_ps_write(vaCowW, 64, OUT_OFF) === 0 &&
       iWp.exports.kwfex_guestva_fault_code() === 5 &&
       hWp.cCalls.checkWrites === 1 && hWp.cCalls.stores === 0 &&
       Number(iWp.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_hits)) === 0 &&
       Number(iWp.exports.kwfex_inline_stats(INLINE_STATS_INDICES.page_slice_misses)) === 1 &&
       hWp.readPages(vaCowW, 1).every((b) => b === 0xee),
      `${label}: write-probe page_slice_write rejects COW_RO with fault_code=5, misses=1, hits=0`);
    iWp.exports.kwfex_guestva_reset_fault();
    hWp.resetCounters();
    ok(iWp.exports.test_ps_rw(vaCowW, vaSrcW, 64, OUT_OFF) === 0 &&
       iWp.exports.kwfex_guestva_fault_code() === 5 &&
       hWp.cCalls.checkWrites === 1 && hWp.cCalls.stores === 0 &&
       hWp.readPages(vaCowW, 1).every((b) => b === 0xee),
      `${label}: write-probe page_slice_rw rejects COW_RO with fault_code=5 and 0 bytes mutated`);
  }

  summary[label] = {
    ok: true,
    wasmBytes: d.wasm.length,
    backingRawCallsLowered: d.report.backingRawCallsLowered,
    backingDirectSimdLoads: d.report.verification.backingDirectSimdLoads,
    backingDirectSimdStores: d.report.verification.backingDirectSimdStores,
    backingDirectBulkOps: d.report.verification.backingDirectBulkOps,
    fastChunks,
    fallbacks,
    pageSliceCap: 1,
    safepointModesVerified: ["import", "inline_backing_load"],
  };
}

const report = {
  schema: "kwfex-z3-group-e-c-consumer-report/v1",
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  checks,
  variants: summary,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_GROUP_E_C_CONSUMER] checks=${checks} variants=up64,up64_shared,up32,up32_shared backing_raw_lowered=${summary.up64.backingRawCallsLowered} simd_ld=${summary.up64.backingDirectSimdLoads} simd_st=${summary.up64.backingDirectSimdStores} bulk=${summary.up64.backingDirectBulkOps} alias_overlap=rejected code_flag=rejected cow_ro=rejected tlb_valid0=rejected warm_0_c_calls=true`);

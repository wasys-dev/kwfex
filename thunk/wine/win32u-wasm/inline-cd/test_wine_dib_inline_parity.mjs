#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Multi-format (8888, 32, 24, 555, 16) 3-way byte-exact parity & mock-TLB
 * inline paged FastMem (D) verification for unchanged Wine 11.0 (db11d0fe)
 * primitives.c emitted through Z3 #115 (055b8e72, artifact 18297574775):
 *   - Mode C (checked per-access)
 *   - Mode D UP64 (memory64, unshared)
 *   - Mode D UP64 --hoist-mru (intra-loop single-entry same-page TLB cache)
 *   - Mode D UP64 --backing-shared (C2-ready shared memory64)
 *   - Mode D UP32 (wasm32, unshared)
 *   - Mode D UP32 --backing-shared (C2-ready shared wasm32)
 *
 * IMPORTANT: Explicitly labeled `generated_code_and_mock_tlb_parity_only`
 * (`liveLinuxIntegration: false`). C2/Z2 own the live ABI 10 Linux D gate!
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const [cPath, d64Path, d64MruPath, d64ShPath, d64ShMruPath, d32Path, d32ShPath, d32ShMruPath, nativeBin, reportOut] = args;
if (!reportOut) {
  throw new Error(
    "usage: test_wine_dib_inline_parity.mjs <c.wasm> <d64.wasm> <d64_mru.wasm> <d64_shared.wasm> <d64_shared_mru.wasm> <d32.wasm> <d32_shared.wasm> <d32_shared_mru.wasm> <native_oracle> <report.json>"
  );
}

const MAGIC = 0x44424c4e; /* "NLBD" LE */
const VERSION = 1;
const FMT_8888 = 1;
const FMT_32 = 2;
const FMT_24 = 3;
const FMT_555 = 4;
const FMT_16 = 5;
const FMT_8_PAL = 6;
const FMT_SOLID_32 = 7;
const FMT_4_PAL = 8;
const FMT_COPY_32 = 9;
const BI_RGB = 0;
const BI_BITFIELDS = 3;
const AC_SRC_OVER = 0;
const AC_SRC_ALPHA = 1;

const PAGE_SIZE = 4096n;
const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 0x8000000000000000n;

const ST_OK = 0;
const ST_UNMAPPED = 1;
const ST_PROT = 2;
const ST_OVERFLOW = 3;
const ST_COW_RO = 4;

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");

function makeRng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s;
  };
}
function fillPattern(bytes, seed) {
  const rng = makeRng(seed);
  for (let i = 0; i < bytes.length; i += 4) {
    const v = rng();
    bytes[i] = v & 0xff;
    if (i + 1 < bytes.length) bytes[i + 1] = (v >>> 8) & 0xff;
    if (i + 2 < bytes.length) bytes[i + 2] = (v >>> 16) & 0xff;
    if (i + 3 < bytes.length) bytes[i + 3] = (v >>> 24) & 0xff;
  }
}

class MockKwemuHost {
  constructor({ isMemory64 = true, shared = false, pages = 96, maxPages = 256 } = {}) {
    this.isMemory64 = isMemory64;
    this.shared = shared;
    if (isMemory64) {
      const desc = { initial: BigInt(pages), address: "i64" };
      if (shared) { desc.maximum = BigInt(maxPages); desc.shared = true; }
      this.memory = new WebAssembly.Memory(desc);
    } else {
      const desc = { initial: pages };
      if (shared) { desc.maximum = maxPages; desc.shared = true; }
      this.memory = new WebAssembly.Memory(desc);
    }
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextHostFrame = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pageMap = new Map();
    this.lastStatus = 0;
    this.tlbValid = 1;
    this.resetCounters();
    this.flushAll();
  }
  dv() { return new DataView(this.memory.buffer); }
  bytes() { return new Uint8Array(this.memory.buffer); }
  resetCounters() {
    this.cCalls = { loads: 0, stores: 0, status: 0 };
    this.accessedPages = new Set();
    this.writesByPage = new Map();
  }
  flushAll() {
    const dv = this.dv();
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbRBase) + i * 16 + 8, 0n, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16 + 8, 0n, true);
    }
  }
  allocFrame(gapPages = 1n) {
    this.nextHostFrame += gapPages * PAGE_SIZE;
    const off = this.nextHostFrame;
    this.nextHostFrame += PAGE_SIZE;
    if (Number(this.nextHostFrame) > this.memory.buffer.byteLength) {
      throw new Error("MockKwemuHost out of backing memory");
    }
    return off;
  }
  mapPage(vaBase, { read = true, write = true, cowRo = false, codeMarked = false, gapPages = 1n } = {}) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    const hostOff = this.allocFrame(gapPages);
    this.pageMap.set(base, { hostOff, read, write, cowRo, codeMarked });
    this.invalidateVpn(base >> 12n);
    return hostOff;
  }
  mapSurfacePages(row0Va, desc, { gapPages = 1n, overrideFn = null } = {}) {
    const bpp = desc.bitCount ?? 32;
    const rowBytes = bpp === 4 ? BigInt(Math.ceil(desc.width / 2)) : BigInt(desc.width) * BigInt(bpp / 8);
    const lo = desc.stride >= 0
      ? row0Va
      : row0Va + BigInt(desc.height - 1) * BigInt(desc.stride);
    const hi = desc.stride >= 0
      ? row0Va + BigInt(desc.height - 1) * BigInt(desc.stride) + rowBytes
      : row0Va + rowBytes;
    const firstPage = lo & ~PAGE_MASK;
    const lastPage = (hi - 1n) & ~PAGE_MASK;
    let count = 0;
    for (let p = firstPage; p <= lastPage; p += PAGE_SIZE) {
      const ov = overrideFn ? overrideFn(p, count) : {};
      if (ov !== null) this.mapPage(p, { gapPages, ...ov });
      count++;
    }
    return { lo, hi, pages: count, firstPage, lastPage };
  }
  markCodePage(vaBase) {
    const base = BigInt(vaBase) & ~PAGE_MASK;
    const p = this.pageMap.get(base);
    if (!p) throw new Error(`markCodePage unmapped 0x${base.toString(16)}`);
    p.codeMarked = true;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16, vpn | CODE_FLAG, true);
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, (p.hostOff - base) & 0xffffffffffffffffn, true);
  }
  invalidateVpn(vpn) {
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    dv.setBigUint64(Number(this.tlbRBase) + slot * 16, INVALID_TAG, true);
    dv.setBigUint64(Number(this.tlbWBase) + slot * 16, INVALID_TAG, true);
  }
  fillTlb(base, writing) {
    const p = this.pageMap.get(base);
    if (!p) return;
    const vpn = base >> 12n;
    const slot = Number(vpn & DTLB_MASK);
    const dv = this.dv();
    const add = (p.hostOff - base) & 0xffffffffffffffffn;
    if (writing) {
      if (!p.write || p.cowRo) return;
      const tag = p.codeMarked ? (vpn | CODE_FLAG) : vpn;
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16, tag, true);
      dv.setBigUint64(Number(this.tlbWBase) + slot * 16 + 8, add, true);
    } else {
      if (!p.read) return;
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbRBase) + slot * 16 + 8, add, true);
    }
  }
  writeGuestBytes(va, buf) {
    let cur = BigInt(va);
    for (let i = 0; i < buf.length; i++) {
      const p = this.pageMap.get(cur & ~PAGE_MASK);
      if (!p) throw new Error(`setup unmapped 0x${cur.toString(16)}`);
      this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))] = buf[i];
      cur++;
    }
  }
  readGuestBytes(va, len) {
    const out = new Uint8Array(len);
    let cur = BigInt(va);
    for (let i = 0; i < len; i++) {
      const p = this.pageMap.get(cur & ~PAGE_MASK);
      if (!p) throw new Error(`readback unmapped 0x${cur.toString(16)}`);
      out[i] = this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))];
      cur++;
    }
    return out;
  }
  _loadBytes(va, n) {
    this.cCalls.loads++;
    const addr = BigInt.asUintN(64, BigInt(va));
    if (addr + BigInt(n - 1) > 0xffffffffffffffffn) { this.lastStatus = ST_OVERFLOW; return null; }
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      const cur = addr + BigInt(i);
      const base = cur & ~PAGE_MASK;
      this.accessedPages.add(base);
      const p = this.pageMap.get(base);
      if (!p) { this.lastStatus = ST_UNMAPPED; return null; }
      if (!p.read) { this.lastStatus = ST_PROT; return null; }
      out[i] = this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))];
      this.fillTlb(base, false);
    }
    this.lastStatus = ST_OK;
    return out;
  }
  _storeBytes(va, bytes) {
    this.cCalls.stores++;
    const addr = BigInt.asUintN(64, BigInt(va));
    const n = bytes.length;
    if (addr + BigInt(n - 1) > 0xffffffffffffffffn) { this.lastStatus = ST_OVERFLOW; return ST_OVERFLOW; }
    for (let i = 0; i < n; i++) {
      const base = (addr + BigInt(i)) & ~PAGE_MASK;
      this.accessedPages.add(base);
      const p = this.pageMap.get(base);
      if (!p) { this.lastStatus = ST_UNMAPPED; return ST_UNMAPPED; }
      if (p.cowRo) { this.lastStatus = ST_COW_RO; return ST_COW_RO; }
      if (!p.write) { this.lastStatus = ST_PROT; return ST_PROT; }
    }
    for (let i = 0; i < n; i++) {
      const cur = addr + BigInt(i);
      const base = cur & ~PAGE_MASK;
      const p = this.pageMap.get(base);
      this.bytes()[Number(p.hostOff + (cur & PAGE_MASK))] = bytes[i];
      this.writesByPage.set(base, (this.writesByPage.get(base) || 0) + 1);
      this.fillTlb(base, true);
    }
    this.lastStatus = ST_OK;
    return ST_OK;
  }
  imports(isD) {
    const resolver = {
      load_u8: (va) => { const b = this._loadBytes(va, 1); return b ? b[0] : 0; },
      load_u16: (va) => { const b = this._loadBytes(va, 2); return b ? new DataView(b.buffer).getUint16(0, true) : 0; },
      load_u32: (va) => { const b = this._loadBytes(va, 4); return b ? new DataView(b.buffer).getUint32(0, true) : 0; },
      load_u64: (va) => { const b = this._loadBytes(va, 8); return b ? new DataView(b.buffer).getBigUint64(0, true) : 0n; },
      store_u8: (va, v) => this._storeBytes(va, Uint8Array.of(v & 0xff)),
      store_u16: (va, v) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v & 0xffff, true); return this._storeBytes(va, b); },
      store_u32: (va, v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true); return this._storeBytes(va, b); },
      store_u64: (va, v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, v), true); return this._storeBytes(va, b); },
      last_status: () => { this.cCalls.status++; return this.lastStatus; },
    };
    if (isD) {
      resolver.tlb_r_base = () => this.tlbRBase;
      resolver.tlb_w_base = () => this.tlbWBase;
      resolver.tlb_valid = () => this.tlbValid;
      return { kwfex_guestva: resolver, kwfex_guestva_backing: { mem: this.memory } };
    }
    return { kwfex_guestva: resolver };
  }
}

function surfaceSpanBytes(s) {
  const bpp = s.bitCount ?? 32;
  const rowBytes = bpp === 4 ? Math.ceil(s.width / 2) : s.width * (bpp / 8);
  return Math.abs(s.stride) * (s.height - 1) + rowBytes;
}
function row0Offset(s) {
  return s.stride >= 0 ? 0 : Math.abs(s.stride) * (s.height - 1);
}
function writeSurface(dv, off, s, bitsVa = 0n) {
  dv.setBigUint64(off + 0, bitsVa, true);
  dv.setInt32(off + 8, s.width, true);
  dv.setInt32(off + 12, s.height, true);
  dv.setInt32(off + 16, s.stride, true);
  dv.setUint32(off + 20, s.bitCount ?? 32, true);
  dv.setUint32(off + 24, s.compression ?? BI_RGB, true);
  dv.setUint32(off + 28, s.redMask ?? 0, true);
  dv.setUint32(off + 32, s.greenMask ?? 0, true);
  dv.setUint32(off + 36, s.blueMask ?? 0, true);
  dv.setUint8(off + 40, s.redShift ?? 16);
  dv.setUint8(off + 41, s.greenShift ?? 8);
  dv.setUint8(off + 42, s.blueShift ?? 0);
  dv.setUint8(off + 43, s.redLen ?? 8);
  dv.setUint8(off + 44, s.greenLen ?? 8);
  dv.setUint8(off + 45, s.blueLen ?? 8);
  dv.setUint16(off + 46, 0, true);
}
function writeReqStruct(dv, off, c) {
  dv.setUint32(off + 0, MAGIC, true);
  dv.setUint32(off + 4, VERSION, true);
  dv.setUint32(off + 8, c.variant, true);
  dv.setUint32(off + 12, c.rects.length, true);
  dv.setBigUint64(off + 16, 0n, true);
  dv.setInt32(off + 24, c.offsetX ?? 0, true);
  dv.setInt32(off + 28, c.offsetY ?? 0, true);
  dv.setUint8(off + 32, c.blendOp ?? AC_SRC_OVER);
  dv.setUint8(off + 33, c.blendFlags ?? 0);
  dv.setUint8(off + 34, c.constAlpha ?? 255);
  dv.setUint8(off + 35, c.alphaFormat ?? 0);
  dv.setUint32(off + 36, 0, true);
  writeSurface(dv, off + 40, c.dst, c.dstVa ?? 0n);
  writeSurface(dv, off + 88, c.src, c.srcVa ?? 0n);
}
function populateWasmReq(inst, c) {
  const mem = new Uint8Array(inst.exports.memory.buffer);
  const dv = new DataView(mem.buffer);
  writeReqStruct(dv, inst.exports.kwfex_wbi_req_ptr(), c);
  const rp = inst.exports.kwfex_wbi_rects_ptr();
  for (let i = 0; i < c.rects.length; i++) {
    dv.setInt32(rp + i * 16 + 0, c.rects[i][0], true);
    dv.setInt32(rp + i * 16 + 4, c.rects[i][1], true);
    dv.setInt32(rp + i * 16 + 8, c.rects[i][2], true);
    dv.setInt32(rp + i * 16 + 12, c.rects[i][3], true);
  }
}
function runNativeOracle(c, dstInit, srcInit, palBuf = null) {
  const ds = surfaceSpanBytes(c.dst);
  const ss = surfaceSpanBytes(c.src);
  const header = Buffer.alloc(136);
  writeReqStruct(new DataView(header.buffer, header.byteOffset, header.byteLength), 0, c);
  const rectsBuf = Buffer.alloc(c.rects.length * 16);
  for (let i = 0; i < c.rects.length; i++) {
    rectsBuf.writeInt32LE(c.rects[i][0], i * 16 + 0);
    rectsBuf.writeInt32LE(c.rects[i][1], i * 16 + 4);
    rectsBuf.writeInt32LE(c.rects[i][2], i * 16 + 8);
    rectsBuf.writeInt32LE(c.rects[i][3], i * 16 + 12);
  }
  const meta = Buffer.alloc(16);
  meta.writeUInt32LE(ss, 0);
  meta.writeUInt32LE(ds, 4);
  meta.writeUInt32LE(row0Offset(c.src), 8);
  meta.writeUInt32LE(row0Offset(c.dst), 12);
  const chunks = [header, meta, rectsBuf, srcInit, dstInit];
  if (palBuf) {
    const szBuf = Buffer.alloc(4);
    szBuf.writeUInt32LE(palBuf.length / 4, 0);
    chunks.push(szBuf, palBuf);
  }
  const res = spawnSync(nativeBin, [], { input: Buffer.concat(chunks), maxBuffer: 16 * 1024 * 1024 });
  if (res.status !== 0) throw new Error(`native oracle failed rc=${res.status} stderr=${res.stderr?.toString()}`);
  assert.equal(res.stdout.readUInt32LE(0), 0, `native oracle returned nonzero for ${c.name}`);
  return new Uint8Array(res.stdout.subarray(4, 4 + ds));
}
function statsVec(inst) {
  return {
    inline_read_hits: Number(inst.exports.kwfex_inline_stats(0)),
    inline_write_hits: Number(inst.exports.kwfex_inline_stats(1)),
    slow_path_fills: Number(inst.exports.kwfex_inline_stats(2)),
    code_page_slow_writes: Number(inst.exports.kwfex_inline_stats(3)),
    cross_page_slow_ops: Number(inst.exports.kwfex_inline_stats(4)),
    overflow_faults: Number(inst.exports.kwfex_inline_stats(5)),
    mru_hits: Number(inst.exports.kwfex_inline_stats(6)),
  };
}

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

const VARIANTS = [
  { label: "C",                 mod: new WebAssembly.Module(readFileSync(cPath)),        isD: false, isMem64: true,  shared: false, mru: false },
  { label: "D_UP64",            mod: new WebAssembly.Module(readFileSync(d64Path)),      isD: true,  isMem64: true,  shared: false, mru: false },
  { label: "D_UP64_MRU",        mod: new WebAssembly.Module(readFileSync(d64MruPath)),   isD: true,  isMem64: true,  shared: false, mru: true  },
  { label: "D_UP64_SHARED",     mod: new WebAssembly.Module(readFileSync(d64ShPath)),    isD: true,  isMem64: true,  shared: true,  mru: false },
  { label: "D_UP64_SHARED_MRU", mod: new WebAssembly.Module(readFileSync(d64ShMruPath)), isD: true,  isMem64: true,  shared: true,  mru: true  },
  { label: "D_UP32",            mod: new WebAssembly.Module(readFileSync(d32Path)),      isD: true,  isMem64: false, shared: false, mru: false },
  { label: "D_UP32_SHARED",     mod: new WebAssembly.Module(readFileSync(d32ShPath)),    isD: true,  isMem64: false, shared: true,  mru: false },
  { label: "D_UP32_SHARED_MRU", mod: new WebAssembly.Module(readFileSync(d32ShMruPath)), isD: true,  isMem64: false, shared: true,  mru: true  },
];

const CASES = [
  {
    name: "8888_td_alpha_255",
    variant: FMT_8888,
    dst: { width: 32, height: 16, stride: 144, bitCount: 32 },
    src: { width: 32, height: 16, stride: 128, bitCount: 32 },
    rects: [[2, 1, 20, 9], [10, 8, 30, 15]],
    offsetX: 1, offsetY: 0, constAlpha: 255, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff430000n, srcVa: 0x000055555f050000n, gapPages: 1n,
  },
  {
    name: "8888_bu_alpha_137",
    variant: FMT_8888,
    dst: { width: 28, height: 14, stride: -124, bitCount: 32 },
    src: { width: 28, height: 14, stride: -120, bitCount: 32 },
    rects: [[1, 2, 18, 12]],
    offsetX: 3, offsetY: 1, constAlpha: 137, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff433f00n, srcVa: 0x000055555f058f00n, gapPages: 1n,
  },
  {
    name: "8888_mixed_const_alpha",
    variant: FMT_8888,
    dst: { width: 24, height: 12, stride: 104, bitCount: 32 },
    src: { width: 24, height: 12, stride: 100, bitCount: 32 },
    rects: [[0, 0, 24, 12]],
    offsetX: 0, offsetY: 0, constAlpha: 96, alphaFormat: 0,
    dstVa: 0x00007fffff440800n, srcVa: 0x000055555f060800n, gapPages: 1n,
  },
  {
    name: "8888_bf_no_src_alpha",
    variant: FMT_8888,
    dst: { width: 20, height: 10, stride: -84, bitCount: 32 },
    src: { width: 20, height: 10, stride: -84, bitCount: 32, compression: BI_BITFIELDS },
    rects: [[2, 1, 17, 9]],
    offsetX: 1, offsetY: 1, constAlpha: 180, alphaFormat: 0,
    dstVa: 0x00007fffff452000n, srcVa: 0x000055555f072000n, gapPages: 1n,
  },
  {
    name: "32_888_td_alpha",
    variant: FMT_32,
    dst: { width: 30, height: 12, stride: 132, bitCount: 32, compression: BI_BITFIELDS, redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8 },
    src: { width: 30, height: 12, stride: 120, bitCount: 32, compression: BI_RGB },
    rects: [[3, 2, 27, 10]],
    offsetX: 1, offsetY: 0, constAlpha: 200, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff460000n, srcVa: 0x000055555f080000n, gapPages: 1n,
  },
  {
    name: "32_565_masks_bu",
    variant: FMT_32,
    dst: { width: 22, height: 10, stride: -96, bitCount: 32, compression: BI_BITFIELDS, redShift: 11, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 6, blueLen: 5 },
    src: { width: 22, height: 10, stride: 88, bitCount: 32, compression: BI_RGB },
    rects: [[1, 1, 20, 9]],
    offsetX: 0, offsetY: 0, constAlpha: 160, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff474000n, srcVa: 0x000055555f094000n, gapPages: 1n,
  },
  {
    name: "32_z2_live_temp_src_neg_off",
    variant: FMT_32,
    dst: { width: 64, height: 64, stride: 256, bitCount: 32, compression: BI_BITFIELDS, redShift: 0, greenShift: 8, blueShift: 16, redLen: 8, greenLen: 8, blueLen: 8 },
    src: { width: 49, height: 51, stride: 196, bitCount: 32, compression: BI_RGB },
    rects: [[7, 5, 56, 56]],
    offsetX: -7, offsetY: -5, constAlpha: 255, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff430000n, srcVa: 0x000055555f05e900n, gapPages: 1n,
  },
  {
    name: "24_rgb_td_and_bu_u8",
    variant: FMT_24,
    dst: { width: 25, height: 14, stride: -80, bitCount: 24, compression: BI_RGB },
    src: { width: 25, height: 14, stride: 100, bitCount: 32, compression: BI_RGB },
    rects: [[2, 1, 23, 12]],
    offsetX: 0, offsetY: 0, constAlpha: 190, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff481000n, srcVa: 0x000055555f0a1000n, gapPages: 1n,
  },
  {
    name: "555_xrgb_td_u16",
    variant: FMT_555,
    dst: { width: 26, height: 12, stride: 56, bitCount: 16, compression: BI_RGB },
    src: { width: 26, height: 12, stride: 104, bitCount: 32, compression: BI_RGB },
    rects: [[1, 1, 24, 11]],
    offsetX: 1, offsetY: 0, constAlpha: 210, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff492000n, srcVa: 0x000055555f0b2000n, gapPages: 1n,
  },
  {
    name: "16_565_bitfields_bu_u16",
    variant: FMT_16,
    dst: { width: 28, height: 13, stride: -60, bitCount: 16, compression: BI_BITFIELDS, redShift: 11, greenShift: 5, blueShift: 0, redLen: 5, greenLen: 6, blueLen: 5 },
    src: { width: 28, height: 13, stride: 112, bitCount: 32, compression: BI_RGB },
    rects: [[2, 2, 26, 11]],
    offsetX: 0, offsetY: 0, constAlpha: 145, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff4a3000n, srcVa: 0x000055555f0c3000n, gapPages: 1n,
  },
  {
    name: "8888_contig_5pages_td",
    variant: FMT_8888,
    dst: { width: 128, height: 40, stride: 512, bitCount: 32 },
    src: { width: 128, height: 40, stride: 512, bitCount: 32 },
    rects: [[0, 0, 128, 40]],
    offsetX: 0, offsetY: 0, constAlpha: 173, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007ffff0010000n, srcVa: 0x0000555501245000n, gapPages: 0n,
  },
  {
    name: "8888_noncontig_scattered_5pages_td",
    variant: FMT_8888,
    dst: { width: 128, height: 40, stride: 512, bitCount: 32 },
    src: { width: 128, height: 40, stride: 512, bitCount: 32 },
    rects: [[0, 0, 128, 40]],
    offsetX: 0, offsetY: 0, constAlpha: 173, alphaFormat: AC_SRC_ALPHA,
    /* Non-aliasing direct-mapped dtlb_n=16384 slots (0x000..0x005 vs 0x1235..0x123a). */
    dstVa: 0x00007ffff0000800n, srcVa: 0x0000555501235800n, gapPages: 1n,
  },
];

const caseReports = [];
for (let ci = 0; ci < CASES.length; ci++) {
  const c = CASES[ci];
  const ds = surfaceSpanBytes(c.dst);
  const ss = surfaceSpanBytes(c.src);
  const dstInit = new Uint8Array(ds);
  const srcInit = new Uint8Array(ss);
  fillPattern(dstInit, 0x1001 + ci * 17);
  fillPattern(srcInit, 0x2003 + ci * 29);

  const expected = runNativeOracle(c, dstInit, srcInit);
  const expectedHash = sha256(expected);
  const dstLo = c.dst.stride >= 0 ? c.dstVa : c.dstVa + BigInt(c.dst.height - 1) * BigInt(c.dst.stride);
  const srcLo = c.src.stride >= 0 ? c.srcVa : c.srcVa + BigInt(c.src.height - 1) * BigInt(c.src.stride);

  const metrics = {};
  let pageCountDst = 0, pageCountSrc = 0;
  for (const v of VARIANTS) {
    const host = new MockKwemuHost({ isMemory64: v.isMem64, shared: v.shared, pages: 96, maxPages: 256 });
    const dSpan = host.mapSurfacePages(c.dstVa, c.dst, { gapPages: c.gapPages });
    const sSpan = host.mapSurfacePages(c.srcVa, c.src, { gapPages: c.gapPages });
    pageCountDst = dSpan.pages;
    pageCountSrc = sSpan.pages;
    host.writeGuestBytes(dstLo, dstInit);
    host.writeGuestBytes(srcLo, srcInit);

    const inst = new WebAssembly.Instance(v.mod, host.imports(v.isD));
    populateWasmReq(inst, c);
    inst.exports.kwfex_guestva_reset_fault();
    const rcCold = inst.exports.kwfex_wbi_dispatch_fmt_req(c.variant, c.dstVa, c.srcVa);
    const faultCold = inst.exports.kwfex_guestva_fault_code();
    ok(rcCold === 0 && faultCold === 0, `${c.name} [${v.label}] cold rc=${rcCold} fault=${faultCold}`);
    ok(sha256(host.readGuestBytes(dstLo, ds)) === expectedHash, `${c.name} [${v.label}] cold parity mismatch`);

    if (v.isD) {
      host.writeGuestBytes(dstLo, dstInit);
      host.resetCounters();
      inst.exports.kwfex_inline_reset_stats();
      inst.exports.kwfex_guestva_reset_fault();
      const rcWarm = inst.exports.kwfex_wbi_dispatch_fmt_req(c.variant, c.dstVa, c.srcVa);
      const faultWarm = inst.exports.kwfex_guestva_fault_code();
      const st = statsVec(inst);
      ok(rcWarm === 0 && faultWarm === 0, `${c.name} [${v.label}] warm rc=${rcWarm} fault=${faultWarm}`);
      ok(sha256(host.readGuestBytes(dstLo, ds)) === expectedHash, `${c.name} [${v.label}] warm parity mismatch`);
      ok(st.inline_read_hits > 0 && st.inline_write_hits > 0, `${c.name} [${v.label}] warm inline hits missing: ${JSON.stringify(st)}`);
      ok(host.cCalls.loads === 0 && host.cCalls.stores === 0 && host.cCalls.status === 0,
        `${c.name} [${v.label}] warm hit MUST make 0 C imports: ${JSON.stringify(host.cCalls)}`);
      if (v.mru) {
        /* Z3 #115 @ be42b506 (18299622906): 2-slot read MRU + strict isPureGuestVaMemLeaf! */
        ok(st.slow_path_fills === 0, `${c.name} [${v.label}] warm MRU run must have 0 slow fills: ${JSON.stringify(st)}`);
        ok(st.mru_hits > 0, `${c.name} [${v.label}] expected mru_hits > 0 with 2-slot MRU + pure leaf stubs, got ${JSON.stringify(st)}`);
      }
      if (v.label === "D_UP64" || v.label === "D_UP64_MRU" || v.label === "D_UP64_SHARED_MRU" || v.label === "D_UP32_SHARED_MRU") {
        const totalOps = st.inline_read_hits + st.inline_write_hits;
        metrics[v.label] = { ...st, mru_hit_pct: totalOps > 0 ? Number(((100 * st.mru_hits) / totalOps).toFixed(2)) : 0 };
      }
    }
  }
  caseReports.push({ name: c.name, variant: c.variant, gapPages: Number(c.gapPages), sha256: expectedHash, dstPages: pageCountDst, srcPages: pageCountSrc, metrics });
}

/* Safety Test 1: code_flag=1<<63 destination write routes to C slow path. */
{
  const c = CASES[0];
  const d64Mod = VARIANTS[1].mod;
  const host = new MockKwemuHost({ isMemory64: true, pages: 64 });
  host.mapSurfacePages(c.dstVa, c.dst);
  host.mapSurfacePages(c.srcVa, c.src);
  const dstInit = new Uint8Array(surfaceSpanBytes(c.dst));
  const srcInit = new Uint8Array(surfaceSpanBytes(c.src));
  fillPattern(dstInit, 0x77); fillPattern(srcInit, 0x88);
  host.writeGuestBytes(c.dstVa, dstInit);
  host.writeGuestBytes(c.srcVa, srcInit);
  host.markCodePage(c.dstVa);
  host.fillTlb(c.srcVa & ~PAGE_MASK, false);
  const inst = new WebAssembly.Instance(d64Mod, host.imports(true));
  populateWasmReq(inst, c);
  inst.exports.kwfex_inline_reset_stats();
  inst.exports.kwfex_guestva_reset_fault();
  const rc = inst.exports.kwfex_wbi_dispatch_req(c.dstVa, c.srcVa);
  const st = statsVec(inst);
  ok(rc === 0 && inst.exports.kwfex_guestva_fault_code() === 0, "code_flag write completes cleanly");
  ok(st.inline_write_hits === 0 && st.code_page_slow_writes > 0 && host.cCalls.stores > 0, "code_flag write routes to C slow path");
  ok(sha256(host.readGuestBytes(c.dstVa, dstInit.length)) === sha256(runNativeOracle(c, dstInit, srcInit)), "code_flag write byte-exact");
}

/* Safety Test 2: COW_RO destination page stops with 0 writes to COW_RO & later pages. */
{
  const c = CASES[11]; /* scattered 5-page surface */
  const host = new MockKwemuHost({ isMemory64: true, pages: 96 });
  const cowPage = (c.dstVa + 2n * PAGE_SIZE) & ~PAGE_MASK;
  host.mapSurfacePages(c.dstVa, c.dst, { overrideFn: (p) => (p === cowPage ? { cowRo: true } : {}) });
  host.mapSurfacePages(c.srcVa, c.src);
  const dstInit = new Uint8Array(surfaceSpanBytes(c.dst));
  const srcInit = new Uint8Array(surfaceSpanBytes(c.src));
  fillPattern(dstInit, 0x31); fillPattern(srcInit, 0x42);
  host.writeGuestBytes(c.dstVa, dstInit);
  host.writeGuestBytes(c.srcVa, srcInit);
  const inst = new WebAssembly.Instance(VARIANTS[1].mod, host.imports(true));
  populateWasmReq(inst, c);
  inst.exports.kwfex_guestva_reset_fault();
  inst.exports.kwfex_wbi_dispatch_req(c.dstVa, c.srcVa);
  ok(inst.exports.kwfex_guestva_fault_code() === ST_COW_RO, "COW_RO fault code 4");
  ok((host.writesByPage.get(cowPage) || 0) === 0, "COW_RO page receives 0 writes");
  const lastPage = (c.dstVa + BigInt(surfaceSpanBytes(c.dst) - 1)) & ~PAGE_MASK;
  ok((host.writesByPage.get(lastPage) || 0) === 0, "post-fault page receives 0 writes");
}

/* Safety Test 3: Untouched unmapped pages outside clipped rects have 0 accesses. */
{
  const c = {
    name: "clipped_untouched_hole",
    variant: FMT_8888,
    dst: { width: 64, height: 64, stride: 256, bitCount: 32 },
    src: { width: 64, height: 64, stride: 256, bitCount: 32 },
    rects: [[0, 0, 16, 4]],
    offsetX: 0, offsetY: 0, constAlpha: 180, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff500000n, srcVa: 0x000055555f100000n,
  };
  const host = new MockKwemuHost({ isMemory64: true, pages: 64 });
  const dstInit = new Uint8Array(surfaceSpanBytes(c.dst));
  const srcInit = new Uint8Array(surfaceSpanBytes(c.src));
  fillPattern(dstInit, 0x55); fillPattern(srcInit, 0x66);
  host.mapPage(c.dstVa); host.mapPage(c.srcVa);
  host.writeGuestBytes(c.dstVa, dstInit.subarray(0, 4096));
  host.writeGuestBytes(c.srcVa, srcInit.subarray(0, 4096));
  const expected = runNativeOracle(c, dstInit, srcInit);
  const inst = new WebAssembly.Instance(VARIANTS[1].mod, host.imports(true));
  populateWasmReq(inst, c);
  inst.exports.kwfex_guestva_reset_fault();
  const rc = inst.exports.kwfex_wbi_dispatch_req(c.dstVa, c.srcVa);
  ok(rc === 0 && inst.exports.kwfex_guestva_fault_code() === 0, "clipped op ignores unmapped untouched pages");
  ok(sha256(host.readGuestBytes(c.dstVa, 4096)) === sha256(expected.subarray(0, 4096)), "clipped untouched-hole byte-exact");
  ok(!host.accessedPages.has(c.dstVa + PAGE_SIZE), "untouched page 1 has 0 accesses");
}

/* Safety Test 4: Overflow VA rejected before any GuestVA access. */
{
  const c = CASES[0];
  const host = new MockKwemuHost({ isMemory64: true, pages: 64 });
  const inst = new WebAssembly.Instance(VARIANTS[1].mod, host.imports(true));
  populateWasmReq(inst, c);
  const rc = inst.exports.kwfex_wbi_dispatch_req(0xfffffffffffffff8n, c.srcVa);
  ok(rc === 3 && host.cCalls.loads === 0 && host.cCalls.stores === 0, "overflow VA rejected before access");
}

const contig5 = caseReports.find((r) => r.name === "8888_contig_5pages_td");
const scat5 = caseReports.find((r) => r.name === "8888_noncontig_scattered_5pages_td");

/* Dual nested 64-bit guest pointer test: blend_rects_8 (dst->bits_va + dst->color_table_va + src->bits_va on 3 disjoint non-aliasing pages!). */
let palReport = null;
{
  const palCount = 64;
  const palBytes = new Uint8Array(palCount * 4);
  const rng = makeRng(0xbeef1234);
  for (let i = 0; i < palCount; i++) {
    const v = rng();
    palBytes[i * 4 + 0] = v & 0xff;          /* rgbBlue */
    palBytes[i * 4 + 1] = (v >>> 8) & 0xff;  /* rgbGreen */
    palBytes[i * 4 + 2] = (v >>> 16) & 0xff; /* rgbRed */
    palBytes[i * 4 + 3] = 0;                 /* rgbReserved */
  }
  const c = {
    name: "8_indexed_palette_dual_nested_gva",
    variant: FMT_8_PAL,
    dst: { width: 20, height: 10, stride: -24, bitCount: 8, compression: BI_RGB },
    src: { width: 20, height: 10, stride: 80, bitCount: 32, compression: BI_RGB },
    rects: [[1, 1, 18, 9]],
    offsetX: 0, offsetY: 0, constAlpha: 192, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff610f00n, srcVa: 0x000055555f210000n,
    ctVa: 0x0000600000315000n, /* 3rd distinct non-aliasing 4 KiB page! */
  };
  const ds = surfaceSpanBytes(c.dst);
  const ss = surfaceSpanBytes(c.src);
  const dstInit = new Uint8Array(ds);
  const srcInit = new Uint8Array(ss);
  for (let i = 0; i < ds; i++) dstInit[i] = i % palCount;
  fillPattern(srcInit, 0x9988);
  const expected = runNativeOracle(c, dstInit, srcInit, palBytes);
  const expectedHash = sha256(expected);
  const dstLo = c.dstVa + BigInt(c.dst.height - 1) * BigInt(c.dst.stride);
  const mruMetrics = {};
  for (const v of VARIANTS) {
    const host = new MockKwemuHost({ isMemory64: v.isMem64, shared: v.shared, pages: 96, maxPages: 256 });
    host.mapSurfacePages(c.dstVa, c.dst, { gapPages: 1n });
    host.mapSurfacePages(c.srcVa, c.src, { gapPages: 1n });
    host.mapPage(c.ctVa, { gapPages: 2n, write: false }); /* read-only color_table! */
    host.writeGuestBytes(dstLo, dstInit);
    host.writeGuestBytes(c.srcVa, srcInit);
    host.writeGuestBytes(c.ctVa, palBytes);
    const inst = new WebAssembly.Instance(v.mod, host.imports(v.isD));
    populateWasmReq(inst, c);
    inst.exports.kwfex_guestva_reset_fault();
    const rcCold = inst.exports.kwfex_wbi_dispatch_pal_req(c.dstVa, c.ctVa, palCount, c.srcVa);
    ok(rcCold === 0 && inst.exports.kwfex_guestva_fault_code() === 0, `pal [${v.label}] cold rc/fault`);
    ok(sha256(host.readGuestBytes(dstLo, ds)) === expectedHash, `pal [${v.label}] cold parity`);
    if (v.isD) {
      host.writeGuestBytes(dstLo, dstInit);
      host.resetCounters();
      inst.exports.kwfex_inline_reset_stats();
      inst.exports.kwfex_guestva_reset_fault();
      const rcWarm = inst.exports.kwfex_wbi_dispatch_pal_req(c.dstVa, c.ctVa, palCount, c.srcVa);
      const st = statsVec(inst);
      ok(rcWarm === 0 && inst.exports.kwfex_guestva_fault_code() === 0, `pal [${v.label}] warm rc/fault`);
      ok(sha256(host.readGuestBytes(dstLo, ds)) === expectedHash, `pal [${v.label}] warm parity`);
      ok(st.inline_read_hits > 0 && st.inline_write_hits > 0 && st.slow_path_fills === 0, `pal [${v.label}] warm inline hits`);
      ok(host.cCalls.loads === 0 && host.cCalls.stores === 0 && host.cCalls.status === 0, `pal [${v.label}] warm 0 C calls`);
      if (v.label === "D_UP64_SHARED_MRU" || v.label === "D_UP32_SHARED_MRU") {
        const tot = st.inline_read_hits + st.inline_write_hits;
        mruMetrics[v.label] = { ...st, mru_hit_pct: Number(((100 * st.mru_hits) / tot).toFixed(2)) };
      }
    }
  }
  palReport = { name: c.name, palCount, sha256: expectedHash, metrics: mruMetrics };
}

/* Real high-traffic Wine 11.0 GDI fill primitive: solid_rects_32 (fill and=0 + ROP and!=0). */
const solidReports = [];
for (const sc of [
  { name: "solid_32_fill_noncontig", ropAnd: 0x00000000, ropXor: 0x11223344 },
  { name: "solid_32_rop_noncontig",  ropAnd: 0x00ff00ff, ropXor: 0x55aa33cc },
]) {
  const c = {
    name: sc.name,
    variant: FMT_SOLID_32,
    dst: { width: 64, height: 32, stride: 256, bitCount: 32, compression: BI_RGB },
    src: { width: 1, height: 1, stride: 4, bitCount: 32, compression: BI_RGB },
    rects: [[2, 1, 60, 29]],
    offsetX: sc.ropAnd, offsetY: sc.ropXor, constAlpha: 255, alphaFormat: 0,
    dstVa: 0x00007fffff710000n, srcVa: 0x000055555f310000n,
  };
  const ds = surfaceSpanBytes(c.dst);
  const dstInit = new Uint8Array(ds);
  const srcInit = new Uint8Array(4);
  fillPattern(dstInit, 0x4455 + sc.ropAnd);
  const expected = runNativeOracle(c, dstInit, srcInit);
  const expectedHash = sha256(expected);
  const mruMetrics = {};
  for (const v of VARIANTS) {
    const host = new MockKwemuHost({ isMemory64: v.isMem64, shared: v.shared, pages: 96, maxPages: 256 });
    host.mapSurfacePages(c.dstVa, c.dst, { gapPages: 1n });
    host.writeGuestBytes(c.dstVa, dstInit);
    const inst = new WebAssembly.Instance(v.mod, host.imports(v.isD));
    populateWasmReq(inst, c);
    inst.exports.kwfex_guestva_reset_fault();
    const rcCold = inst.exports.kwfex_wbi_dispatch_solid_32(c.dstVa, sc.ropAnd >>> 0, sc.ropXor >>> 0);
    ok(rcCold === 0 && inst.exports.kwfex_guestva_fault_code() === 0, `${sc.name} [${v.label}] cold rc/fault`);
    ok(sha256(host.readGuestBytes(c.dstVa, ds)) === expectedHash, `${sc.name} [${v.label}] cold parity`);
    if (v.isD) {
      host.writeGuestBytes(c.dstVa, dstInit);
      host.resetCounters();
      inst.exports.kwfex_inline_reset_stats();
      inst.exports.kwfex_guestva_reset_fault();
      const rcWarm = inst.exports.kwfex_wbi_dispatch_solid_32(c.dstVa, sc.ropAnd >>> 0, sc.ropXor >>> 0);
      const st = statsVec(inst);
      ok(rcWarm === 0 && inst.exports.kwfex_guestva_fault_code() === 0, `${sc.name} [${v.label}] warm rc/fault`);
      ok(sha256(host.readGuestBytes(c.dstVa, ds)) === expectedHash, `${sc.name} [${v.label}] warm parity`);
      ok(st.inline_write_hits > 0 && st.slow_path_fills === 0, `${sc.name} [${v.label}] warm inline hits`);
      ok(host.cCalls.loads === 0 && host.cCalls.stores === 0 && host.cCalls.status === 0, `${sc.name} [${v.label}] warm 0 C calls`);
      if (v.label === "D_UP64_SHARED_MRU" || v.label === "D_UP32_SHARED_MRU") {
        const tot = st.inline_read_hits + st.inline_write_hits;
        mruMetrics[v.label] = { ...st, mru_hit_pct: Number(((100 * st.mru_hits) / tot).toFixed(2)) };
      }
    }
  }
  solidReports.push({ name: sc.name, sha256: expectedHash, metrics: mruMetrics });
}

console.log(
  `INLINE_MRU_SUMMARY ` +
  `contig_hits=${contig5.metrics.D_UP64_MRU.mru_hits}/${contig5.metrics.D_UP64_MRU.inline_read_hits + contig5.metrics.D_UP64_MRU.inline_write_hits} (${contig5.metrics.D_UP64_MRU.mru_hit_pct}%) ` +
  `scat_hits=${scat5.metrics.D_UP64_MRU.mru_hits}/${scat5.metrics.D_UP64_MRU.inline_read_hits + scat5.metrics.D_UP64_MRU.inline_write_hits} (${scat5.metrics.D_UP64_MRU.mru_hit_pct}%) ` +
  `up64_sh_mru=${scat5.metrics.D_UP64_SHARED_MRU.mru_hit_pct}% ` +
  `up32_sh_mru=${scat5.metrics.D_UP32_SHARED_MRU.mru_hit_pct}% ` +
  `pal8_mru=${palReport.metrics.D_UP64_SHARED_MRU.mru_hit_pct}% ` +
  `solid32_fill_mru=${solidReports[0].metrics.D_UP64_SHARED_MRU.mru_hit_pct}% ` +
  `solid32_rop_mru=${solidReports[1].metrics.D_UP64_SHARED_MRU.mru_hit_pct}%`
);

/* Indexed 4-bpp palette AlphaBlend (blend_rects_4): odd-left nibble RMW + dual nested 64-bit GuestVAs! */
let pal4Report = null;
{
  const palCount = 16;
  const palBytes = new Uint8Array(palCount * 4);
  const rng = makeRng(0xcafe5678);
  for (let i = 0; i < palCount; i++) {
    const v = rng();
    palBytes[i * 4 + 0] = v & 0xff;
    palBytes[i * 4 + 1] = (v >>> 8) & 0xff;
    palBytes[i * 4 + 2] = (v >>> 16) & 0xff;
    palBytes[i * 4 + 3] = 0;
  }
  const c = {
    name: "4_indexed_palette_dual_nested_gva",
    variant: FMT_4_PAL,
    dst: { width: 22, height: 10, stride: -12, bitCount: 4, compression: BI_RGB },
    src: { width: 22, height: 10, stride: 88, bitCount: 32, compression: BI_RGB },
    rects: [[1, 1, 19, 9]], /* odd left=1 exercises BOTH odd & even nibble masks! */
    offsetX: 0, offsetY: 0, constAlpha: 180, alphaFormat: AC_SRC_ALPHA,
    dstVa: 0x00007fffff630800n, srcVa: 0x000055555f230000n,
    ctVa: 0x0000600000335000n,
  };
  const ds = surfaceSpanBytes(c.dst);
  const ss = surfaceSpanBytes(c.src);
  const dstInit = new Uint8Array(ds);
  const srcInit = new Uint8Array(ss);
  for (let i = 0; i < ds; i++) dstInit[i] = ((i * 3) & 0x0f) | (((i * 7) & 0x0f) << 4);
  fillPattern(srcInit, 0x7711);
  const expected = runNativeOracle(c, dstInit, srcInit, palBytes);
  const expectedHash = sha256(expected);
  const dstLo = c.dstVa + BigInt(c.dst.height - 1) * BigInt(c.dst.stride);
  const mruMetrics = {};
  for (const v of VARIANTS) {
    const host = new MockKwemuHost({ isMemory64: v.isMem64, shared: v.shared, pages: 96, maxPages: 256 });
    host.mapSurfacePages(c.dstVa, c.dst, { gapPages: 1n });
    host.mapSurfacePages(c.srcVa, c.src, { gapPages: 1n });
    host.mapPage(c.ctVa, { gapPages: 2n, write: false });
    host.writeGuestBytes(dstLo, dstInit);
    host.writeGuestBytes(c.srcVa, srcInit);
    host.writeGuestBytes(c.ctVa, palBytes);
    const inst = new WebAssembly.Instance(v.mod, host.imports(v.isD));
    populateWasmReq(inst, c);
    inst.exports.kwfex_guestva_reset_fault();
    const rcCold = inst.exports.kwfex_wbi_dispatch_pal4_req(c.dstVa, c.ctVa, palCount, c.srcVa);
    ok(rcCold === 0 && inst.exports.kwfex_guestva_fault_code() === 0, `pal4 [${v.label}] cold rc/fault`);
    ok(sha256(host.readGuestBytes(dstLo, ds)) === expectedHash, `pal4 [${v.label}] cold parity`);
    if (v.isD) {
      host.writeGuestBytes(dstLo, dstInit);
      host.resetCounters();
      inst.exports.kwfex_inline_reset_stats();
      inst.exports.kwfex_guestva_reset_fault();
      const rcWarm = inst.exports.kwfex_wbi_dispatch_pal4_req(c.dstVa, c.ctVa, palCount, c.srcVa);
      const st = statsVec(inst);
      ok(rcWarm === 0 && inst.exports.kwfex_guestva_fault_code() === 0, `pal4 [${v.label}] warm rc/fault`);
      ok(sha256(host.readGuestBytes(dstLo, ds)) === expectedHash, `pal4 [${v.label}] warm parity`);
      ok(st.inline_read_hits > 0 && st.inline_write_hits > 0 && st.slow_path_fills === 0, `pal4 [${v.label}] warm inline hits`);
      ok(host.cCalls.loads === 0 && host.cCalls.stores === 0 && host.cCalls.status === 0, `pal4 [${v.label}] warm 0 C calls`);
      if (v.label === "D_UP64_SHARED_MRU" || v.label === "D_UP32_SHARED_MRU") {
        const tot = st.inline_read_hits + st.inline_write_hits;
        mruMetrics[v.label] = { ...st, mru_hit_pct: Number(((100 * st.mru_hits) / tot).toFixed(2)) };
      }
    }
  }
  pal4Report = { name: c.name, palCount, sha256: expectedHash, metrics: mruMetrics };
}

/* Real Wine 11.0 copy_rect_32 R2_COPYPEN scanline bulk memory.copy (g2g): same-page 0 C imports + scattered 5-page cross-page fallback! */
const copyReports = [];
for (const cc of [
  {
    name: "copy_rect_32_bulk_samepage",
    dst: { width: 32, height: 12, stride: 128, bitCount: 32 },
    src: { width: 32, height: 12, stride: 128, bitCount: 32 },
    rects: [[2, 1, 30, 11]],
    offsetX: 0, offsetY: 0,
    dstVa: 0x00007fffff810000n, srcVa: 0x000055555f410000n,
    expectWarmBulkZeroCCalls: true,
  },
  {
    name: "copy_rect_32_bulk_noncontig_5pages",
    dst: { width: 128, height: 40, stride: 512, bitCount: 32 },
    src: { width: 128, height: 40, stride: 512, bitCount: 32 },
    rects: [[0, 0, 128, 40]],
    offsetX: 0, offsetY: 0,
    dstVa: 0x00007ffff0200800n, srcVa: 0x0000555501435800n,
    expectWarmBulkZeroCCalls: true, /* Z3 #115 @ 44f1ee98 (18301453900): page-chunked inline bulk memory.copy across scattered pages! */
  },
]) {
  const c = { ...cc, variant: FMT_COPY_32, constAlpha: 255, alphaFormat: 0 };
  const ds = surfaceSpanBytes(c.dst);
  const ss = surfaceSpanBytes(c.src);
  const dstInit = new Uint8Array(ds);
  const srcInit = new Uint8Array(ss);
  fillPattern(dstInit, 0x3344);
  fillPattern(srcInit, 0x5566);
  const expected = runNativeOracle(c, dstInit, srcInit);
  const expectedHash = sha256(expected);
  let warmSamePageStats = null;
  for (const v of VARIANTS) {
    const host = new MockKwemuHost({ isMemory64: v.isMem64, shared: v.shared, pages: 96, maxPages: 256 });
    host.mapSurfacePages(c.dstVa, c.dst, { gapPages: 1n });
    host.mapSurfacePages(c.srcVa, c.src, { gapPages: 1n });
    host.writeGuestBytes(c.dstVa, dstInit);
    host.writeGuestBytes(c.srcVa, srcInit);
    const inst = new WebAssembly.Instance(v.mod, host.imports(v.isD));
    populateWasmReq(inst, c);
    inst.exports.kwfex_guestva_reset_fault();
    const rcCold = inst.exports.kwfex_wbi_dispatch_copy_rect_32(c.dstVa, c.srcVa, 0);
    ok(rcCold === 0 && inst.exports.kwfex_guestva_fault_code() === 0, `${cc.name} [${v.label}] cold rc/fault`);
    ok(sha256(host.readGuestBytes(c.dstVa, ds)) === expectedHash, `${cc.name} [${v.label}] cold parity`);
    if (v.isD) {
      host.writeGuestBytes(c.dstVa, dstInit);
      host.resetCounters();
      inst.exports.kwfex_inline_reset_stats();
      inst.exports.kwfex_guestva_reset_fault();
      const rcWarm = inst.exports.kwfex_wbi_dispatch_copy_rect_32(c.dstVa, c.srcVa, 0);
      const st = statsVec(inst);
      ok(rcWarm === 0 && inst.exports.kwfex_guestva_fault_code() === 0, `${cc.name} [${v.label}] warm rc/fault`);
      ok(sha256(host.readGuestBytes(c.dstVa, ds)) === expectedHash, `${cc.name} [${v.label}] warm parity`);
      if (cc.expectWarmBulkZeroCCalls) {
        ok(st.inline_read_hits > 0 && st.inline_write_hits > 0 && st.slow_path_fills === 0,
          `${cc.name} [${v.label}] same-page bulk MUST hit inline fast path: ${JSON.stringify(st)}`);
        ok(host.cCalls.loads === 0 && host.cCalls.stores === 0 && host.cCalls.status === 0,
          `${cc.name} [${v.label}] same-page bulk warm MUST make 0 C calls: ${JSON.stringify(host.cCalls)}`);
      }
      if (v.label === "D_UP64_SHARED_MRU") warmSamePageStats = st;
    }
  }
  copyReports.push({ name: cc.name, sha256: expectedHash, expectWarmBulkZeroCCalls: cc.expectWarmBulkZeroCCalls, warmSamePageStats });
}
console.log(
  `INLINE_MRU4_SUMMARY ` +
  `contig=${contig5.metrics.D_UP64_MRU.mru_hit_pct}% ` +
  `scat=${scat5.metrics.D_UP64_MRU.mru_hit_pct}% ` +
  `up64_sh=${scat5.metrics.D_UP64_SHARED_MRU.mru_hit_pct}% ` +
  `up32_sh=${scat5.metrics.D_UP32_SHARED_MRU.mru_hit_pct}% ` +
  `pal8_mru4=${palReport.metrics.D_UP64_SHARED_MRU.mru_hit_pct}% ` +
  `pal4_mru4=${pal4Report.metrics.D_UP64_SHARED_MRU.mru_hit_pct}% ` +
  `solid32_fill=${solidReports[0].metrics.D_UP64_SHARED_MRU.mru_hit_pct}% ` +
  `solid32_rop=${solidReports[1].metrics.D_UP64_SHARED_MRU.mru_hit_pct}%`
);
console.log(
  `INLINE_BULK_COPY_OK samepage_r=${copyReports[0].warmSamePageStats.inline_read_hits} samepage_w=${copyReports[0].warmSamePageStats.inline_write_hits} ` +
  `noncontig5_r=${copyReports[1].warmSamePageStats.inline_read_hits} noncontig5_w=${copyReports[1].warmSamePageStats.inline_write_hits} noncontig5_slow=${copyReports[1].warmSamePageStats.slow_path_fills}`
);

const report = {
  schema: "kwfex.wine-win32u-inline-cd.report.v6",
  z3EmitterArtifactId: 18301453900,
  z3EmitterCommit: "44f1ee985e1b4ea476128db22da188dde3d904c1",
  mruReadSlots: 4,
  evidenceLabel: "generated_code_and_mock_tlb_parity_only",
  liveLinuxIntegration: false,
  mruSummary: {
    contig5: contig5.metrics.D_UP64_MRU,
    scattered5: scat5.metrics.D_UP64_MRU,
    scattered5Up64SharedMru: scat5.metrics.D_UP64_SHARED_MRU,
    scattered5Up32SharedMru: scat5.metrics.D_UP32_SHARED_MRU,
  },
  formatsCovered: [
    "blend_rects_8888", "blend_rects_32", "blend_rects_24",
    "blend_rects_555", "blend_rects_16", "blend_rects_8",
    "blend_rects_4", "solid_rects_32", "copy_rect_32_bulk",
  ],
  variantsVerified: VARIANTS.map((v) => v.label),
  checks,
  cases: caseReports,
  paletteDualNestedCase: palReport,
  palette4DualNestedCase: pal4Report,
  solid32Cases: solidReports,
  copyRect32BulkCases: copyReports,
};
writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [H3_WINE_DIB_INLINE_CD] checks=${checks} cases=${caseReports.length + 6}/${CASES.length + 6} formats=9 variants=${VARIANTS.length} liveLinuxIntegration=false`);

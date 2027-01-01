#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Multi-Size Controlled Wine 11.0 (db11d0fe) DIB Ablation:
 *   C vs D0 (no MRU) vs D4 (4-slot MRU) vs Z3E_UP64_C2 / Z3E_UP32_C2 (page-slice
 *   Group E + bind_tlb!) vs E_SCALAR (handwritten hoisted) vs F_SCALAR / F_SIMD /
 *   F_BULK (pure private-memory Wasm ceiling, zero GuestVA/TLB checks!).
 *
 * Sizes: 4x2 (8 px icon/cursor), 64x64 (4,096 px live Wine PE size),
 *        256x256 (65,536 px large compositor surface).
 * Ops:   blend_8888, blend_32, solid_32, copy_rect_32.
 *
 * Strictly labeled: v8_mock_tlb_and_private_wasm_ceiling_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [
  cPath, d0Up64C2Path, d1Up64C2Path, d2Up64C2Path, d4Up64C2Path,
  z3eUp64C2Path, z3eUp32C2Path,
  eScalarPath,
  fScalarPath, fSimdPath, fBulkPath,
  outJson,
] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: bench_multisize_wine.mjs <c> <d0> <d1> <d2> <d4> <z3e_64> <z3e_32> <e_scalar> <f_scalar> <f_simd> <f_bulk> <out.json>");
}

const MAGIC = 0x44424c4e;
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn;
const DST_VA = 0x00007ffff0000800n;
const SRC_VA = 0x0000555501235800n;

const SIZES = [
  { label: "4x2",     w: 4,   h: 2,   warmup: 300, iters: 200, cWarmup: 30, cIters: 50 },
  { label: "64x64",   w: 64,  h: 64,  warmup: 100, iters: 100, cWarmup: 2,  cIters: 4  },
  { label: "256x256", w: 256, h: 256, warmup: 20,  iters: 30,  cWarmup: 1,  cIters: 2  },
];

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
function fillPattern(bytes, seed) {
  let s = seed >>> 0;
  for (let i = 0; i < bytes.length; i += 4) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    bytes[i] = s & 0xff; bytes[i + 1] = (s >>> 8) & 0xff;
    bytes[i + 2] = (s >>> 16) & 0xff; bytes[i + 3] = (s >>> 24) & 0xff;
  }
}

class BenchHost {
  constructor({ isMemory64, shared }) {
    const desc = isMemory64
      ? { initial: 96n, address: "i64", ...(shared ? { maximum: 256n, shared: true } : { maximum: 32768n, shared: false }) }
      : { initial: 96, ...(shared ? { maximum: 256, shared: true } : { maximum: 32768, shared: false }) };
    this.memory = new WebAssembly.Memory(desc);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextHost = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.lastStatus = 0;
    this.tlbValid = 1;
    this.cCalls = 0;
    this.bindCalls = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  mapScattered(startVa, len) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = first; p <= last; p += PAGE_SIZE) {
      this.nextHost += PAGE_SIZE;
      this.pages.set(p, { off: this.nextHost });
      this.nextHost += PAGE_SIZE;
      this.fillTlb(p, false);
      this.fillTlb(p, true);
    }
  }
  fillTlb(base, wr) {
    const p = this.pages.get(base);
    if (!p) return;
    const vpn = base >> 12n, slot = Number(vpn & DTLB_MASK);
    const dv = new DataView(this.memory.buffer);
    const tBase = Number(wr ? this.tlbWBase : this.tlbRBase) + slot * 16;
    dv.setBigUint64(tBase, vpn, true);
    dv.setBigUint64(tBase + 8, (p.off - base) & 0xffffffffffffffffn, true);
  }
  writeBytes(va, buf) {
    const u8 = new Uint8Array(this.memory.buffer);
    for (let i = 0; i < buf.length; i++) {
      const cur = va + BigInt(i);
      u8[Number(this.pages.get(cur & ~PAGE_MASK).off + (cur & PAGE_MASK))] = buf[i];
    }
  }
  readBytes(va, len) {
    const u8 = new Uint8Array(this.memory.buffer), out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = va + BigInt(i);
      out[i] = u8[Number(this.pages.get(cur & ~PAGE_MASK).off + (cur & PAGE_MASK))];
    }
    return out;
  }
  _ld(va, n) {
    this.cCalls++;
    const u8 = new Uint8Array(this.memory.buffer), buf = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      const cur = BigInt.asUintN(64, BigInt(va)) + BigInt(i);
      const p = this.pages.get(cur & ~PAGE_MASK);
      if (!p) { this.lastStatus = 1; return new Uint8Array(n); }
      buf[i] = u8[Number(p.off + (cur & PAGE_MASK))];
    }
    this.lastStatus = 0;
    return buf;
  }
  _st(va, bytes) {
    this.cCalls++;
    const addr = BigInt.asUintN(64, BigInt(va));
    const u8 = new Uint8Array(this.memory.buffer);
    for (let i = 0; i < bytes.length; i++) {
      const cur = addr + BigInt(i);
      const p = this.pages.get(cur & ~PAGE_MASK);
      if (!p) { this.lastStatus = 1; return 1; }
      u8[Number(p.off + (cur & PAGE_MASK))] = bytes[i];
    }
    this.lastStatus = 0;
    return 0;
  }
  imports(mode) {
    const r = {
      load_u8: (va) => this._ld(va, 1)[0],
      load_u16: (va) => new DataView(this._ld(va, 2).buffer).getUint16(0, true),
      load_u32: (va) => new DataView(this._ld(va, 4).buffer).getUint32(0, true),
      load_u64: (va) => new DataView(this._ld(va, 8).buffer).getBigUint64(0, true),
      store_u8: (va, v) => this._st(va, Uint8Array.of(v & 0xff)),
      store_u16: (va, v) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v & 0xffff, true); return this._st(va, b); },
      store_u32: (va, v) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v >>> 0, true); return this._st(va, b); },
      store_u64: (va, v) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt.asUintN(64, v), true); return this._st(va, b); },
      last_status: () => this.lastStatus,
    };
    if (mode === "c") return { kwfex_guestva: r };
    r.tlb_r_base = () => { this.bindCalls++; return this.tlbRBase; };
    r.tlb_w_base = () => { this.bindCalls++; return this.tlbWBase; };
    r.tlb_valid = () => { this.bindCalls++; return this.tlbValid; };
    if (mode === "e") return { kwfex_guestva: r, env: { memory: this.memory } };
    return { kwfex_guestva: r, kwfex_guestva_backing: { mem: this.memory } };
  }
}

function populateReq(inst, variant, w, h, stride) {
  const dv = new DataView(inst.exports.memory.buffer);
  const p = inst.exports.kwfex_wbi_req_ptr();
  dv.setUint32(p + 0, MAGIC, true); dv.setUint32(p + 4, 1, true);
  dv.setUint32(p + 8, variant, true); dv.setUint32(p + 12, 1, true);
  dv.setBigUint64(p + 16, 0n, true); dv.setInt32(p + 24, 0, true); dv.setInt32(p + 28, 0, true);
  dv.setUint8(p + 32, 0); dv.setUint8(p + 33, 0); dv.setUint8(p + 34, 173); dv.setUint8(p + 35, 1);
  dv.setUint32(p + 36, 0, true);
  for (const off of [40, 88]) {
    dv.setBigUint64(p + off + 0, 0n, true);
    dv.setInt32(p + off + 8, w, true); dv.setInt32(p + off + 12, h, true);
    dv.setInt32(p + off + 16, stride, true); dv.setUint32(p + off + 20, 32, true);
    dv.setUint32(p + off + 24, 0, true);
    dv.setUint8(p + off + 40, 16); dv.setUint8(p + off + 41, 8); dv.setUint8(p + off + 42, 0);
    dv.setUint8(p + off + 43, 8); dv.setUint8(p + off + 44, 8); dv.setUint8(p + off + 45, 8);
    dv.setUint16(p + off + 46, 0, true);
  }
  const rp = inst.exports.kwfex_wbi_rects_ptr();
  dv.setInt32(rp + 0, 0, true); dv.setInt32(rp + 4, 0, true);
  dv.setInt32(rp + 8, w, true); dv.setInt32(rp + 12, h, true);
}

function measure(fn, warmup, iters, pixels) {
  for (let i = 0; i < warmup; i++) fn();
  const times = [];
  for (let i = 0; i < iters; i++) {
    const t0 = process.hrtime.bigint();
    fn();
    times.push(Number(process.hrtime.bigint() - t0));
  }
  times.sort((a, b) => a - b);
  const med = times[Math.floor(times.length / 2)];
  return {
    medianUs: Number((med / 1e3).toFixed(2)),
    minUs: Number((times[0] / 1e3).toFixed(2)),
    p95Us: Number((times[Math.floor(times.length * 0.95)] / 1e3).toFixed(2)),
    nsPerPx: Number((med / pixels).toFixed(2)),
  };
}

const ARMS = [
  { name: "C",           path: cPath,         kind: "c",    isMem64: true,  shared: false },
  { name: "D0_UP64_C2",  path: d0Up64C2Path,  kind: "d",    isMem64: true,  shared: false },
  { name: "D1_UP64_C2",  path: d1Up64C2Path,  kind: "d",    isMem64: true,  shared: false },
  { name: "D2_UP64_C2",  path: d2Up64C2Path,  kind: "d",    isMem64: true,  shared: false },
  { name: "D4_UP64_C2",  path: d4Up64C2Path,  kind: "d",    isMem64: true,  shared: false },
  { name: "Z3E_UP64_C2", path: z3eUp64C2Path, kind: "z3e",  isMem64: true,  shared: false },
  { name: "Z3E_UP32_C2", path: z3eUp32C2Path, kind: "z3e",  isMem64: false, shared: false },
  { name: "E_SCALAR",    path: eScalarPath,   kind: "e",    isMem64: false, shared: true  },
  { name: "F_SCALAR",    path: fScalarPath,   kind: "priv" },
  { name: "F_SIMD",      path: fSimdPath,     kind: "priv" },
  { name: "F_BULK",      path: fBulkPath,     kind: "priv" },
];

const modules = new Map(ARMS.map((a) => [a.name, new WebAssembly.Module(readFileSync(a.path))]));
const results = {};
const parityHashes = {};

for (const sz of SIZES) {
  const { label, w, h } = sz;
  const stride = w * 4, bytes = stride * h, pixels = w * h;
  const dstInit = new Uint8Array(bytes), srcInit = new Uint8Array(bytes);
  fillPattern(dstInit, 0x1010 ^ pixels); fillPattern(srcInit, 0x2020 ^ pixels);
  const ops = { blend_8888: {}, blend_8888_v128: {}, blend_32: {}, blend_32_v128: {}, solid_32: {}, solid_32_v128: {}, copy_rect_32: {}, rop_xor_32: {}, rop_xor_32_v128: {}, conv_555_8888: {}, conv_555_8888_v128: {}, conv_565_8888: {}, conv_565_8888_v128: {}, conv_24_8888: {}, conv_8888_24: {}, conv_8888_565: {}, stretch_up_32: {}, shrink_dn_32: {} };
  const ref = {};
  const check = (op, digest, armName) => {
    if (!ref[op]) ref[op] = digest;
    assert.equal(digest, ref[op], `${label} ${op} parity mismatch on ${armName}`);
  };

  for (const arm of ARMS) {
    const mod = modules.get(arm.name);
    const wu = arm.kind === "c" ? sz.cWarmup : sz.warmup;
    const it = arm.kind === "c" ? sz.cIters : sz.iters;
    if (arm.kind === "priv") {
      const inst = new WebAssembly.Instance(mod);
      const dstOff = inst.exports.kwfex_f_dst_ptr(), srcOff = inst.exports.kwfex_f_src_ptr();
      const u8 = new Uint8Array(inst.exports.memory.buffer);
      u8.set(dstInit, dstOff); u8.set(srcInit, srcOff);
      inst.exports.kwfex_f_blend_8888(w, h, stride, 173, 1);
      check("blend_8888", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, bytes)), arm.name);
      ops.blend_8888[arm.name] = measure(() => inst.exports.kwfex_f_blend_8888(w, h, stride, 173, 1), wu, it, pixels);
      ops.blend_8888_v128[arm.name] = ops.blend_8888[arm.name];

      u8.set(dstInit, dstOff);
      inst.exports.kwfex_f_blend_32(w, h, stride, 173, 1);
      check("blend_32", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, bytes)), arm.name);
      ops.blend_32[arm.name] = measure(() => inst.exports.kwfex_f_blend_32(w, h, stride, 173, 1), wu, it, pixels);
      ops.blend_32_v128[arm.name] = ops.blend_32[arm.name];

      inst.exports.kwfex_f_solid_32(w, h, stride, 0, 0x11223344);
      check("solid_32", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, bytes)), arm.name);
      ops.solid_32[arm.name] = measure(() => inst.exports.kwfex_f_solid_32(w, h, stride, 0, 0x11223344), wu, it, pixels);
      ops.solid_32_v128[arm.name] = ops.solid_32[arm.name];

      inst.exports.kwfex_f_copy_rect_32(w, h, stride);
      check("copy_rect_32", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, bytes)), arm.name);
      ops.copy_rect_32[arm.name] = measure(() => inst.exports.kwfex_f_copy_rect_32(w, h, stride), wu, it, pixels);

      u8.set(dstInit, dstOff);
      assert.equal(inst.exports.kwfex_f_rop_copy_32(w, h, stride, 7 /* R2_XORPEN */), 0);
      check("rop_xor_32", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, bytes)), arm.name);
      ops.rop_xor_32[arm.name] = measure(() => inst.exports.kwfex_f_rop_copy_32(w, h, stride, 7), wu, it, pixels);
      ops.rop_xor_32_v128[arm.name] = ops.rop_xor_32[arm.name];

      assert.equal(inst.exports.kwfex_f_convert_555_to_8888(w, h, stride, w * 2), 0);
      check("conv_555_8888", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, bytes)), arm.name);
      ops.conv_555_8888[arm.name] = measure(() => inst.exports.kwfex_f_convert_555_to_8888(w, h, stride, w * 2), wu, it, pixels);
      ops.conv_555_8888_v128[arm.name] = ops.conv_555_8888[arm.name];

      assert.equal(inst.exports.kwfex_f_convert_565_to_8888(w, h, stride, w * 2, 11, 5, 0), 0);
      check("conv_565_8888", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, bytes)), arm.name);
      ops.conv_565_8888[arm.name] = measure(() => inst.exports.kwfex_f_convert_565_to_8888(w, h, stride, w * 2, 11, 5, 0), wu, it, pixels);
      ops.conv_565_8888_v128[arm.name] = ops.conv_565_8888[arm.name];

      assert.equal(inst.exports.kwfex_f_convert_24_to_8888(w, h, stride, w * 3), 0);
      check("conv_24_8888", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, bytes)), arm.name);
      ops.conv_24_8888[arm.name] = measure(() => inst.exports.kwfex_f_convert_24_to_8888(w, h, stride, w * 3), wu, it, pixels);

      assert.equal(inst.exports.kwfex_f_convert_8888_to_24(w, h, w * 3, stride), 0);
      check("conv_8888_24", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, w * h * 3)), arm.name);
      ops.conv_8888_24[arm.name] = measure(() => inst.exports.kwfex_f_convert_8888_to_24(w, h, w * 3, stride), wu, it, pixels);

      assert.equal(inst.exports.kwfex_f_convert_8888_to_565(w, h, w * 2, stride, 11, 5, 0), 0);
      check("conv_8888_565", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, w * h * 2)), arm.name);
      ops.conv_8888_565[arm.name] = measure(() => inst.exports.kwfex_f_convert_8888_to_565(w, h, w * 2, stride, 11, 5, 0), wu, it, pixels);

      const hw = w >> 1, hh = h >> 1;
      assert.equal(inst.exports.kwfex_f_stretch_32(w, h, stride, hw, hh, hw * 4), 0);
      check("stretch_up_32", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, bytes)), arm.name);
      ops.stretch_up_32[arm.name] = measure(() => inst.exports.kwfex_f_stretch_32(w, h, stride, hw, hh, hw * 4), wu, it, pixels);

      assert.equal(inst.exports.kwfex_f_stretch_32(hw, hh, hw * 4, w, h, stride), 0);
      check("shrink_dn_32", sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, hw * hh * 4)), arm.name);
      ops.shrink_dn_32[arm.name] = measure(() => inst.exports.kwfex_f_stretch_32(hw, hh, hw * 4, w, h, stride), wu, it, hw * hh);
    } else {
      const host = new BenchHost({ isMemory64: arm.isMem64, shared: arm.shared });
      host.mapScattered(DST_VA, bytes); host.mapScattered(SRC_VA, bytes);
      host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
      const inst = new WebAssembly.Instance(mod, host.imports(arm.kind));
      if (arm.kind === "z3e" || arm.kind === "d") {
        if (typeof inst.exports.kwfex_inline_bind_tlb === "function") {
          inst.exports.kwfex_inline_bind_tlb(host.tlbRBase, host.tlbWBase, 1);
        }
      }
      if (arm.kind === "z3e") {
        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, w, h, stride, 173, 1, 0), 0);
        check("blend_8888", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.blend_8888[arm.name] = measure(() => inst.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, w, h, stride, 173, 1, 0), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_blend_8888_v128(DST_VA, SRC_VA, w, h, stride, 173, 1, 0), 0);
        check("blend_8888", sha256(host.readBytes(DST_VA, bytes)), `${arm.name}_v128`);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.blend_8888_v128[arm.name] = measure(() => inst.exports.kwfex_z3e_blend_8888_v128(DST_VA, SRC_VA, w, h, stride, 173, 1, 0), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_blend_32(DST_VA, SRC_VA, w, h, stride, stride, 16, 8, 0, 8, 8, 8, 173, 1), 0);
        check("blend_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.blend_32[arm.name] = measure(() => inst.exports.kwfex_z3e_blend_32(DST_VA, SRC_VA, w, h, stride, stride, 16, 8, 0, 8, 8, 8, 173, 1), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_blend_32_v128(DST_VA, SRC_VA, w, h, stride, stride, 16, 8, 0, 8, 8, 8, 173, 1), 0);
        check("blend_32", sha256(host.readBytes(DST_VA, bytes)), `${arm.name}_v128`);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.blend_32_v128[arm.name] = measure(() => inst.exports.kwfex_z3e_blend_32_v128(DST_VA, SRC_VA, w, h, stride, stride, 16, 8, 0, 8, 8, 8, 173, 1), wu, it, pixels);

        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_solid_32(DST_VA, w, h, stride, 0, 0x11223344), 0);
        check("solid_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.solid_32[arm.name] = measure(() => inst.exports.kwfex_z3e_solid_32(DST_VA, w, h, stride, 0, 0x11223344), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_solid_32_v128(DST_VA, w, h, stride, 0x11223344), 0);
        check("solid_32", sha256(host.readBytes(DST_VA, bytes)), `${arm.name}_v128`);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.solid_32_v128[arm.name] = measure(() => inst.exports.kwfex_z3e_solid_32_v128(DST_VA, w, h, stride, 0x11223344), wu, it, pixels);

        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_copy_rect_32(DST_VA, SRC_VA, w, h, stride, stride), 0);
        check("copy_rect_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.copy_rect_32[arm.name] = measure(() => inst.exports.kwfex_z3e_copy_rect_32(DST_VA, SRC_VA, w, h, stride, stride), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_rop_copy_32(DST_VA, SRC_VA, w, h, stride, stride, 7 /* R2_XORPEN */), 0);
        check("rop_xor_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.rop_xor_32[arm.name] = measure(() => inst.exports.kwfex_z3e_rop_copy_32(DST_VA, SRC_VA, w, h, stride, stride, 7), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_rop_copy_32_v128(DST_VA, SRC_VA, w, h, stride, stride, 7 /* R2_XORPEN */), 0);
        check("rop_xor_32", sha256(host.readBytes(DST_VA, bytes)), `${arm.name}_v128`);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.rop_xor_32_v128[arm.name] = measure(() => inst.exports.kwfex_z3e_rop_copy_32_v128(DST_VA, SRC_VA, w, h, stride, stride, 7), wu, it, pixels);

        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_convert_555_to_8888(DST_VA, SRC_VA, w, h, stride, w * 2), 0);
        check("conv_555_8888", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.conv_555_8888[arm.name] = measure(() => inst.exports.kwfex_z3e_convert_555_to_8888(DST_VA, SRC_VA, w, h, stride, w * 2), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_convert_555_to_8888_v128(DST_VA, SRC_VA, w, h, stride, w * 2), 0);
        check("conv_555_8888", sha256(host.readBytes(DST_VA, bytes)), `${arm.name}_v128`);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.conv_555_8888_v128[arm.name] = measure(() => inst.exports.kwfex_z3e_convert_555_to_8888_v128(DST_VA, SRC_VA, w, h, stride, w * 2), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_convert_565_to_8888(DST_VA, SRC_VA, w, h, stride, w * 2, 11, 5, 0), 0);
        check("conv_565_8888", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.conv_565_8888[arm.name] = measure(() => inst.exports.kwfex_z3e_convert_565_to_8888(DST_VA, SRC_VA, w, h, stride, w * 2, 11, 5, 0), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_convert_565_to_8888_v128(DST_VA, SRC_VA, w, h, stride, w * 2, 11, 5, 0), 0);
        check("conv_565_8888", sha256(host.readBytes(DST_VA, bytes)), `${arm.name}_v128`);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.conv_565_8888_v128[arm.name] = measure(() => inst.exports.kwfex_z3e_convert_565_to_8888_v128(DST_VA, SRC_VA, w, h, stride, w * 2, 11, 5, 0), wu, it, pixels);

        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_convert_24_to_8888(DST_VA, SRC_VA, w, h, stride, w * 3), 0);
        check("conv_24_8888", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.conv_24_8888[arm.name] = measure(() => inst.exports.kwfex_z3e_convert_24_to_8888(DST_VA, SRC_VA, w, h, stride, w * 3), wu, it, pixels);

        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_convert_8888_to_24(DST_VA, SRC_VA, w, h, w * 3, stride), 0);
        check("conv_8888_24", sha256(host.readBytes(DST_VA, w * h * 3)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.conv_8888_24[arm.name] = measure(() => inst.exports.kwfex_z3e_convert_8888_to_24(DST_VA, SRC_VA, w, h, w * 3, stride), wu, it, pixels);

        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_convert_8888_to_565(DST_VA, SRC_VA, w, h, w * 2, stride, 11, 5, 0), 0);
        check("conv_8888_565", sha256(host.readBytes(DST_VA, w * h * 2)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.conv_8888_565[arm.name] = measure(() => inst.exports.kwfex_z3e_convert_8888_to_565(DST_VA, SRC_VA, w, h, w * 2, stride, 11, 5, 0), wu, it, pixels);

        const hw = w >> 1, hh = h >> 1;
        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_stretch_32(DST_VA, SRC_VA, w, h, stride, hw, hh, hw * 4), 0);
        check("stretch_up_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.stretch_up_32[arm.name] = measure(() => inst.exports.kwfex_z3e_stretch_32(DST_VA, SRC_VA, w, h, stride, hw, hh, hw * 4), wu, it, pixels);

        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_stretch_32(DST_VA, SRC_VA, hw, hh, hw * 4, w, h, stride), 0);
        check("shrink_dn_32", sha256(host.readBytes(DST_VA, hw * hh * 4)), arm.name);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        ops.shrink_dn_32[arm.name] = measure(() => inst.exports.kwfex_z3e_stretch_32(DST_VA, SRC_VA, hw, hh, hw * 4, w, h, stride), wu, it, hw * hh);
      } else if (arm.kind === "e") {
        host.cCalls = 0;
        assert.equal(inst.exports.kwfex_e_blend_8888(DST_VA, SRC_VA, w, h, stride, 173, 1, 0), 0);
        check("blend_8888", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0);
        ops.blend_8888[arm.name] = measure(() => inst.exports.kwfex_e_blend_8888(DST_VA, SRC_VA, w, h, stride, 173, 1, 0), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit); host.cCalls = 0;
        assert.equal(inst.exports.kwfex_e_blend_32(DST_VA, SRC_VA, w, h, stride, stride, 16, 8, 0, 8, 8, 8, 173, 1), 0);
        check("blend_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0);
        ops.blend_32[arm.name] = measure(() => inst.exports.kwfex_e_blend_32(DST_VA, SRC_VA, w, h, stride, stride, 16, 8, 0, 8, 8, 8, 173, 1), wu, it, pixels);

        host.cCalls = 0;
        assert.equal(inst.exports.kwfex_e_solid_32(DST_VA, w, h, stride, 0, 0x11223344), 0);
        check("solid_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0);
        ops.solid_32[arm.name] = measure(() => inst.exports.kwfex_e_solid_32(DST_VA, w, h, stride, 0, 0x11223344), wu, it, pixels);

        host.cCalls = 0;
        assert.equal(inst.exports.kwfex_e_copy_rect_32(DST_VA, SRC_VA, w, h, stride, stride), 0);
        check("copy_rect_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        assert.equal(host.cCalls, 0);
        ops.copy_rect_32[arm.name] = measure(() => inst.exports.kwfex_e_copy_rect_32(DST_VA, SRC_VA, w, h, stride, stride), wu, it, pixels);
      } else {
        populateReq(inst, 1, w, h, stride);
        inst.exports.kwfex_guestva_reset_fault();
        inst.exports.kwfex_wbi_dispatch_req(DST_VA, SRC_VA);
        check("blend_8888", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        ops.blend_8888[arm.name] = measure(() => inst.exports.kwfex_wbi_dispatch_req(DST_VA, SRC_VA), wu, it, pixels);

        host.writeBytes(DST_VA, dstInit);
        populateReq(inst, 2, w, h, stride);
        inst.exports.kwfex_guestva_reset_fault();
        inst.exports.kwfex_wbi_dispatch_fmt_req(2, DST_VA, SRC_VA);
        check("blend_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        ops.blend_32[arm.name] = measure(() => inst.exports.kwfex_wbi_dispatch_fmt_req(2, DST_VA, SRC_VA), wu, it, pixels);

        inst.exports.kwfex_guestva_reset_fault();
        inst.exports.kwfex_wbi_dispatch_solid_32(DST_VA, 0, 0x11223344);
        check("solid_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        ops.solid_32[arm.name] = measure(() => inst.exports.kwfex_wbi_dispatch_solid_32(DST_VA, 0, 0x11223344), wu, it, pixels);

        inst.exports.kwfex_guestva_reset_fault();
        inst.exports.kwfex_wbi_dispatch_copy_rect_32(DST_VA, SRC_VA, 0);
        check("copy_rect_32", sha256(host.readBytes(DST_VA, bytes)), arm.name);
        ops.copy_rect_32[arm.name] = measure(() => inst.exports.kwfex_wbi_dispatch_copy_rect_32(DST_VA, SRC_VA, 0), wu, it, pixels);
      }
    }
  }

  /* Annotate each arm with % of pure private Wasm ceiling (F_BULK for copy_rect_32, F_SIMD for v128 ops, F_SCALAR otherwise). */
  for (const [op, row] of Object.entries(ops)) {
    const refArm = op === "copy_rect_32" ? "F_BULK" : op.endsWith("_v128") ? "F_SIMD" : "F_SCALAR";
    const refMed = row[refArm].medianUs;
    for (const v of Object.values(row)) {
      v.pctOfF = v.medianUs > 0 ? Number(((refMed / v.medianUs) * 100).toFixed(1)) : 0;
    }
    const line = Object.entries(row).map(([k, v]) => `${k}=${v.medianUs}us(${v.pctOfF}%)`).join(" ");
    console.log(`MULTISIZE_WINE ${label} ${op}: ${line}`);
  }
  results[label] = ops;
  parityHashes[label] = ref;
}

const rep = {
  schema: "kwfex.wine-multisize-ablation.v5",
  evidenceLabel: "v8_mock_tlb_and_private_wasm_ceiling_only",
  liveLinuxIntegration: false,
  warm_0_c_calls: true,
  parityHashes,
  results,
};
writeFileSync(outJson, `${JSON.stringify(rep, null, 2)}\n`);
console.log("MULTISIZE_WINE_ABLATION_OK=1 sizes=3 ops=18 arms=11");

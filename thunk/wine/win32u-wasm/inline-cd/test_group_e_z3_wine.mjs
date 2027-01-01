#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Verifies & micro-benchmarks the zero-TLB-code Wine 11.0 (db11d0fe) Group E
 * binaries lowered automatically by Z3 #115's --emit-page-slice emitter
 * (kwfex_guestva_raw.page_slice_{write,rw} + in-place kwfex_backing_raw.*)
 * across BOTH Amendment V1.1 variants: UP64_SHARED & UP32_SHARED.
 *
 * Also checks exact C2 #118 (host_dispatch.mjs / emit_profile.mjs) ABI contract:
 *   - zero kwfex_guestva_raw / kwfex_backing_raw imports remain
 *   - exact kwfex_guestva_backing.mem import (memory64 & shared flags)
 *   - zero active data segments targeting backing memory (memidx=0)
 *   - kwfex_inline_layout_info(0..9) + kwfex_inline_stats(0..7) + kwfex_inline_reset_stats
 *   - byte-exact SHA-256 parity vs native GCC Wine 11.0 oracle for:
 *       blend_8888 (v1), blend_32 (v2, both 888 & BGR bitfields!), solid_32 (v7), copy_rect_32 (v9)
 *   - warm_0_c_calls on scattered 5-page DIBs
 *   - alias_overlap=rejected, code_flag=rejected, COW_RO=rejected, tlb_valid=0=rejected
 *   - V8 timing comparison with min/median/p95 + WARMUP=300 (evidenceLabel: v8_mock_tlb_microbench_only)
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [z3Up64Path, z3Up32Path, eScalarPath, eSimdPath, nativeOracleBin, outJson, z3WpUp64Path, z3WpUp32Path] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_group_e_z3_wine.mjs <z3e_up64_sh> <z3e_up32_sh> <e_scalar> <e_simd> <native_oracle> <out.json> [z3e_wp_up64_sh] [z3e_wp_up32_sh]");
}

const W = 128, H = 40, STRIDE = 512, BYTES = STRIDE * H;
const MAGIC = 0x44424c4e;
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;
const DST_VA = 0x00007ffff0000800n;
const SRC_VA = 0x0000555501235800n;
const WARMUP = 300, ITERS = 200;

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
const u64 = (v) => BigInt.asUintN(64, typeof v === "bigint" ? v : BigInt(v));

function readUleb(bytes, st, bits = 32) {
  let val = 0n, shift = 0n;
  for (let i = 0; i < Math.ceil(bits / 7) + 1; i++) {
    const b = bytes[st.pos++];
    val |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return val;
    shift += 7n;
  }
  throw new Error("unterminated ULEB");
}
function skipConstExpr(bytes, st) {
  for (;;) {
    const op = bytes[st.pos++];
    if (op === 0x0b) return;
    if (op === 0x41) { while (bytes[st.pos++] & 0x80) {} }
    else if (op === 0x42) { while (bytes[st.pos++] & 0x80) {} }
    else if (op === 0x23 || op === 0xd2) readUleb(bytes, st);
    else if (op === 0xd0) { while (bytes[st.pos++] & 0x80) {} }
    else throw new Error(`unsupported const expr op 0x${op.toString(16)}`);
  }
}
function parseMemAndActiveData(bytes) {
  const importedMems = [], activeDataMems = [];
  let pos = 8;
  while (pos < bytes.length) {
    const id = bytes[pos++];
    const h = { pos, end: bytes.length };
    const len = Number(readUleb(bytes, h));
    const end = h.pos + len;
    const st = { pos: h.pos, end };
    if (id === 2) {
      const n = Number(readUleb(bytes, st));
      for (let i = 0; i < n; i++) {
        const ml = Number(readUleb(bytes, st));
        const mod = new TextDecoder().decode(bytes.subarray(st.pos, st.pos + ml)); st.pos += ml;
        const nl = Number(readUleb(bytes, st));
        const name = new TextDecoder().decode(bytes.subarray(st.pos, st.pos + nl)); st.pos += nl;
        const kind = bytes[st.pos++];
        if (kind === 0) readUleb(bytes, st);
        else if (kind === 1) { st.pos++; const f = Number(readUleb(bytes, st)); readUleb(bytes, st); if (f & 1) readUleb(bytes, st); }
        else if (kind === 2) {
          const flags = Number(readUleb(bytes, st));
          const memory64 = (flags & 4) !== 0, shared = (flags & 2) !== 0, hasMax = (flags & 1) !== 0;
          const min = readUleb(bytes, st, memory64 ? 64 : 32);
          const max = hasMax ? readUleb(bytes, st, memory64 ? 64 : 32) : null;
          importedMems.push({ index: importedMems.length, module: mod, name, memory64, shared, min: min.toString(), max: max === null ? null : max.toString() });
        } else if (kind === 3) st.pos += 2;
        else if (kind === 4) { st.pos++; readUleb(bytes, st); }
      }
    } else if (id === 11) {
      const n = Number(readUleb(bytes, st));
      for (let i = 0; i < n; i++) {
        const flags = Number(readUleb(bytes, st));
        if (flags === 0) { activeDataMems.push(0); skipConstExpr(bytes, st); }
        else if (flags === 2) { activeDataMems.push(Number(readUleb(bytes, st))); skipConstExpr(bytes, st); }
        const dl = Number(readUleb(bytes, st)); st.pos += dl;
      }
    }
    pos = end;
  }
  return { importedMems, activeDataMems };
}

function fillPattern(bytes, seed) {
  let s = seed >>> 0;
  for (let i = 0; i < bytes.length; i += 4) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    bytes[i] = s & 0xff; bytes[i + 1] = (s >>> 8) & 0xff;
    bytes[i + 2] = (s >>> 16) & 0xff; bytes[i + 3] = (s >>> 24) & 0xff;
  }
}

class MockHost {
  constructor({ isMemory64, shared }) {
    const desc = isMemory64
      ? { initial: 96n, address: "i64", ...(shared ? { maximum: 256n, shared: true } : {}) }
      : { initial: 96, ...(shared ? { maximum: 256, shared: true } : {}) };
    this.memory = new WebAssembly.Memory(desc);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextHost = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.tlbValid = 1;
    this.lastStatus = 0;
    this.cCalls = 0;
    this.bindCalls = 0;
    this.checkWriteCalls = 0;
    this.storeCalls = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  mapScattered(startVa, len, ovFn = null) {
    const first = startVa & ~PAGE_MASK, last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = first; p <= last; p += PAGE_SIZE) {
      this.nextHost += PAGE_SIZE;
      const ov = ovFn ? ovFn(p) : {};
      this.pages.set(p, { off: this.nextHost, cowRo: Boolean(ov.cowRo), codeMarked: Boolean(ov.codeMarked) });
      this.nextHost += PAGE_SIZE;
      this.fillTlb(p, false);
      if (!ov.cowRo) this.fillTlb(p, true);
    }
  }
  fillTlb(base, wr) {
    const p = this.pages.get(base);
    if (!p || (wr && p.cowRo)) return;
    const vpn = base >> 12n, slot = Number(vpn & DTLB_MASK);
    const dv = new DataView(this.memory.buffer);
    const tBase = Number(wr ? this.tlbWBase : this.tlbRBase) + slot * 16;
    const tag = (wr && p.codeMarked) ? (vpn | CODE_FLAG) : vpn;
    dv.setBigUint64(tBase, tag, true);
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
  _ld1(va) {
    this.cCalls++;
    const addr = BigInt.asUintN(64, BigInt(va));
    const base = addr & ~PAGE_MASK;
    const p = this.pages.get(base);
    if (!p) { this.lastStatus = 1; return 0; }
    this.fillTlb(base, false);
    this.lastStatus = 0;
    return new Uint8Array(this.memory.buffer)[Number(p.off + (addr & PAGE_MASK))];
  }
  imports(isZ3, includeCheckWrite = false) {
    const r = {
      tlb_r_base: () => { this.bindCalls++; return this.tlbRBase; },
      tlb_w_base: () => { this.bindCalls++; return this.tlbWBase; },
      tlb_valid: () => { this.bindCalls++; return this.tlbValid; },
      load_u8: (va) => this._ld1(va),
      load_u16: (va) => { this._ld1(va); return 0; },
      load_u32: (va) => { this._ld1(va); return 0; },
      load_u64: (va) => { this._ld1(va); return 0n; },
      store_u8: () => { this.cCalls++; this.storeCalls++; return 1; },
      store_u16: () => { this.cCalls++; this.storeCalls++; return 1; },
      store_u32: () => { this.cCalls++; this.storeCalls++; return 1; },
      store_u64: () => { this.cCalls++; this.storeCalls++; return 1; },
      last_status: () => this.lastStatus,
    };
    if (includeCheckWrite) {
      r.check_write = (va) => {
        this.checkWriteCalls++;
        const base = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
        const p = this.pages.get(base);
        if (!p) { this.lastStatus = 1; return 1; }
        if (p.cowRo) { this.lastStatus = 5; return 5; }
        this.fillTlb(base, true);
        this.lastStatus = 0;
        return 0;
      };
    }
    return isZ3
      ? { kwfex_guestva: r, kwfex_guestva_backing: { mem: this.memory } }
      : { kwfex_guestva: r, env: { memory: this.memory } };
  }
}

function callOracle(variant, dstBuf, srcBuf, ox = 0, oy = 0, dstFmt = null) {
  const hdr = Buffer.alloc(136);
  const dv = new DataView(hdr.buffer);
  dv.setUint32(0, MAGIC, true); dv.setUint32(4, 1, true); dv.setUint32(8, variant, true); dv.setUint32(12, 1, true);
  dv.setInt32(24, ox, true); dv.setInt32(28, oy, true);
  dv.setUint8(32, 0); dv.setUint8(33, 0); dv.setUint8(34, 173); dv.setUint8(35, 1);
  for (const off of [40, 88]) {
    const fmt = (off === 40 && dstFmt) ? dstFmt : { comp: 0, rs: 16, gs: 8, bs: 0, rl: 8, gl: 8, bl: 8 };
    dv.setInt32(off + 8, W, true); dv.setInt32(off + 12, H, true);
    dv.setInt32(off + 16, STRIDE, true); dv.setUint32(off + 20, 32, true);
    dv.setUint32(off + 24, fmt.comp, true);
    dv.setUint8(off + 40, fmt.rs); dv.setUint8(off + 41, fmt.gs); dv.setUint8(off + 42, fmt.bs);
    dv.setUint8(off + 43, fmt.rl); dv.setUint8(off + 44, fmt.gl); dv.setUint8(off + 45, fmt.bl);
  }
  const meta = Buffer.alloc(16);
  meta.writeUInt32LE(srcBuf.length, 0); meta.writeUInt32LE(dstBuf.length, 4);
  const rb = Buffer.alloc(16);
  rb.writeInt32LE(0, 0); rb.writeInt32LE(0, 4); rb.writeInt32LE(W, 8); rb.writeInt32LE(H, 12);
  const res = spawnSync(nativeOracleBin, [], { input: Buffer.concat([hdr, meta, rb, srcBuf, dstBuf]), maxBuffer: 16 * 1024 * 1024 });
  assert.equal(res.status, 0, `oracle failed for variant=${variant}`);
  return new Uint8Array(res.stdout.subarray(4, 4 + dstBuf.length));
}

function bench(fn) {
  for (let i = 0; i < WARMUP; i++) fn();
  const times = [];
  for (let i = 0; i < ITERS; i++) {
    const t0 = process.hrtime.bigint();
    fn();
    times.push(Number(process.hrtime.bigint() - t0));
  }
  times.sort((a, b) => a - b);
  return {
    medianUs: Number((times[Math.floor(times.length / 2)] / 1e3).toFixed(2)),
    minUs: Number((times[0] / 1e3).toFixed(2)),
    p95Us: Number((times[Math.floor(times.length * 0.95)] / 1e3).toFixed(2)),
  };
}

const dstInit = new Uint8Array(BYTES), srcInit = new Uint8Array(BYTES);
fillPattern(dstInit, 0x1010); fillPattern(srcInit, 0x2020);
const expBlend    = sha256(callOracle(1, dstInit, srcInit));
const expBlend32  = sha256(callOracle(2, dstInit, srcInit, 0, 0, { comp: 3, rs: 16, gs: 8, bs: 0, rl: 8, gl: 8, bl: 8 }));
const expBlendBgr = sha256(callOracle(2, dstInit, srcInit, 0, 0, { comp: 3, rs: 0, gs: 8, bs: 16, rl: 8, gl: 8, bl: 8 }));
const expSolid    = sha256(callOracle(7, dstInit, srcInit, 0, 0x11223344));
const expCopy     = sha256(callOracle(9, dstInit, srcInit));

const timings = { blend_8888: {}, blend_32: {}, solid_32: {}, copy_rect_32: {} };
const checks = [];
const c2Compat = {};

for (const cfg of [
  { name: "Z3E_UP64_SH", path: z3Up64Path, isMem64: true,  isZ3: true },
  { name: "Z3E_UP32_SH", path: z3Up32Path, isMem64: false, isZ3: true },
  { name: "E_SCALAR",    path: eScalarPath, isMem64: false, isZ3: false },
  { name: "E_SIMD",      path: eSimdPath,   isMem64: false, isZ3: false },
]) {
  const bytes = readFileSync(cfg.path);
  const { importedMems, activeDataMems } = parseMemAndActiveData(bytes);
  assert.ok(!activeDataMems.includes(0), `${cfg.name} MUST have 0 active data segments on backing memidx=0`);

  const mod = new WebAssembly.Module(bytes);
  for (const imp of WebAssembly.Module.imports(mod)) {
    assert.notEqual(imp.module, "kwfex_guestva_raw", `${cfg.name} leaked kwfex_guestva_raw`);
    assert.notEqual(imp.module, "kwfex_backing_raw", `${cfg.name} leaked kwfex_backing_raw`);
  }
  if (cfg.isZ3) {
    assert.equal(importedMems.length, 1, `${cfg.name} must import exactly 1 backing memory`);
    assert.equal(`${importedMems[0].module}.${importedMems[0].name}`, "kwfex_guestva_backing.mem");
    assert.equal(importedMems[0].memory64, cfg.isMem64);
    assert.equal(importedMems[0].shared, true);
  }

  const host = new MockHost({ isMemory64: cfg.isMem64, shared: true });
  host.mapScattered(DST_VA, BYTES); host.mapScattered(SRC_VA, BYTES);
  host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
  const inst = new WebAssembly.Instance(mod, host.imports(cfg.isZ3));

  const li = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map((i) => inst.exports.kwfex_inline_layout_info(i));
  console.log(`LAYOUT_INFO ${cfg.name}=${JSON.stringify(li)}`);
  assert.equal(li[1], 0, `${cfg.name} backingMemIdx=0`);
  assert.equal(li[2], cfg.isMem64 ? 1 : 0, `${cfg.name} isMem64`);
  assert.equal(li[3], 12, `${cfg.name} pageShift=12`);
  assert.equal(li[4], 16384, `${cfg.name} dtlbEntries=16384`);
  assert.equal(li[5], 1, `${cfg.name} backingShared=1`);
  assert.equal(li[6], 0, `${cfg.name} default D0 useMru=0`);
  assert.equal(li[7], 1, `${cfg.name} PAGE_SLICE capability bit=1`);

  if (cfg.isZ3) {
    assert.equal(typeof inst.exports.kwfex_inline_reset_stats, "function", `${cfg.name} missing kwfex_inline_reset_stats`);
    assert.equal(typeof inst.exports.kwfex_inline_stats, "function", `${cfg.name} missing kwfex_inline_stats`);
    inst.exports.kwfex_inline_reset_stats();
    c2Compat[cfg.name] = {
      backingImport: `${importedMems[0].module}.${importedMems[0].name}`,
      memory64: importedMems[0].memory64,
      shared: importedMems[0].shared,
      activeDataMemories: activeDataMems,
      layoutInfo0to9: li,
    };
  }

  const fnBlend   = cfg.isZ3 ? inst.exports.kwfex_z3e_blend_8888   : inst.exports.kwfex_e_blend_8888;
  const fnBlend32 = cfg.isZ3 ? inst.exports.kwfex_z3e_blend_32     : inst.exports.kwfex_e_blend_32;
  const fnSolid   = cfg.isZ3 ? inst.exports.kwfex_z3e_solid_32     : inst.exports.kwfex_e_solid_32;
  const fnCopy    = cfg.isZ3 ? inst.exports.kwfex_z3e_copy_rect_32 : inst.exports.kwfex_e_copy_rect_32;

  host.cCalls = 0;
  assert.equal(fnBlend(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), 0);
  assert.equal(sha256(host.readBytes(DST_VA, BYTES)), expBlend, `${cfg.name} blend_8888 oracle parity`);
  assert.equal(host.cCalls, 0, `${cfg.name} blend_8888 warm 0 C calls`);
  timings.blend_8888[cfg.name] = bench(() => fnBlend(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0));

  host.writeBytes(DST_VA, dstInit);
  host.cCalls = 0;
  assert.equal(fnBlend32(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, 16, 8, 0, 8, 8, 8, 173, 1), 0);
  assert.equal(sha256(host.readBytes(DST_VA, BYTES)), expBlend32, `${cfg.name} blend_32 (888) oracle parity`);
  assert.equal(host.cCalls, 0, `${cfg.name} blend_32 warm 0 C calls`);
  timings.blend_32[cfg.name] = bench(() => fnBlend32(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, 16, 8, 0, 8, 8, 8, 173, 1));

  /* Also verify non-default BGR bitfield order (0,8,16 / 8,8,8) for live Wine/Proton blend_rects_32! */
  host.writeBytes(DST_VA, dstInit);
  host.cCalls = 0;
  assert.equal(fnBlend32(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, 0, 8, 16, 8, 8, 8, 173, 1), 0);
  assert.equal(sha256(host.readBytes(DST_VA, BYTES)), expBlendBgr, `${cfg.name} blend_32 (BGR bitfields) oracle parity`);
  assert.equal(host.cCalls, 0, `${cfg.name} blend_32 BGR warm 0 C calls`);

  host.cCalls = 0;
  assert.equal(fnSolid(DST_VA, W, H, STRIDE, 0, 0x11223344), 0);
  assert.equal(sha256(host.readBytes(DST_VA, BYTES)), expSolid, `${cfg.name} solid_32 oracle parity`);
  assert.equal(host.cCalls, 0, `${cfg.name} solid_32 warm 0 C calls`);
  timings.solid_32[cfg.name] = bench(() => fnSolid(DST_VA, W, H, STRIDE, 0, 0x11223344));

  host.cCalls = 0;
  assert.equal(fnCopy(DST_VA, SRC_VA, W, H, STRIDE, STRIDE), 0);
  assert.equal(sha256(host.readBytes(DST_VA, BYTES)), expCopy, `${cfg.name} copy_rect_32 oracle parity`);
  assert.equal(host.cCalls, 0, `${cfg.name} copy_rect_32 warm 0 C calls`);
  timings.copy_rect_32[cfg.name] = bench(() => fnCopy(DST_VA, SRC_VA, W, H, STRIDE, STRIDE));

  if (cfg.isZ3) {
    /* Verify additive solid_32_v128 (16 B/iter v128.store) & rop_copy_32 (6 GDI ROP2 ops from verbatim Wine 11.0 ROPS_WITHOUT_COPY)! */
    host.writeBytes(DST_VA, dstInit);
    assert.equal(inst.exports.kwfex_z3e_solid_32_v128(DST_VA, W, H, STRIDE, 0x11223344), 0, `${cfg.name} solid_32_v128 ok`);
    assert.equal(sha256(host.readBytes(DST_VA, BYTES)), expSolid, `${cfg.name} solid_32_v128 oracle parity`);
    const ropRef = (rop2, dBuf, sBuf) => {
      const out = new Uint8Array(dBuf.length);
      const dvD = new DataView(dBuf.buffer, dBuf.byteOffset, dBuf.byteLength);
      const dvS = new DataView(sBuf.buffer, sBuf.byteOffset, sBuf.byteLength);
      const dvO = new DataView(out.buffer);
      for (let i = 0; i < dBuf.length; i += 4) {
        const d = dvD.getUint32(i, true), s = dvS.getUint32(i, true);
        let r = d;
        if (rop2 === 2) r = (~(d | s)) >>> 0;
        else if (rop2 === 4) r = (~s) >>> 0;
        else if (rop2 === 6) r = (~d) >>> 0;
        else if (rop2 === 7) r = (d ^ s) >>> 0;
        else if (rop2 === 9) r = (d & s) >>> 0;
        else if (rop2 === 15) r = (d | s) >>> 0;
        dvO.setUint32(i, r, true);
      }
      return sha256(out);
    };
    for (const rop2 of [2, 4, 6, 7, 9, 15]) {
      host.writeBytes(DST_VA, dstInit);
      assert.equal(inst.exports.kwfex_z3e_rop_copy_32(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, rop2), 0, `${cfg.name} rop_copy_32 rop2=${rop2} ok`);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), ropRef(rop2, dstInit, srcInit), `${cfg.name} rop_copy_32 rop2=${rop2} parity`);
      host.writeBytes(DST_VA, dstInit);
      assert.equal(inst.exports.kwfex_z3e_rop_copy_32_v128(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, rop2), 0, `${cfg.name} rop_copy_32_v128 rop2=${rop2} ok`);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), ropRef(rop2, dstInit, srcInit), `${cfg.name} rop_copy_32_v128 rop2=${rop2} parity`);
    }
    /* Verify verbatim Wine 11.0 convert_to_8888 (555, 565 bitfields, 24-bpp) + warm_0_c_calls + COW_RO -5! */
    {
      const src16 = new Uint8Array(W * H * 2); fillPattern(src16, 0x5555);
      const src24 = new Uint8Array(W * H * 3); fillPattern(src24, 0x2424);
      const exp555 = new Uint8Array(BYTES), exp565 = new Uint8Array(BYTES), expBgr565 = new Uint8Array(BYTES), exp24 = new Uint8Array(BYTES);
      const dv16 = new DataView(src16.buffer), dvE555 = new DataView(exp555.buffer), dvE565 = new DataView(exp565.buffer), dvEBgr565 = new DataView(expBgr565.buffer), dvE24 = new DataView(exp24.buffer);
      for (let i = 0; i < W * H; i++) {
        const v = dv16.getUint16(i * 2, true);
        dvE555.setUint32(i * 4, ((v << 9) & 0xf80000) | ((v << 4) & 0x070000) | ((v << 6) & 0x00f800) | ((v << 1) & 0x000700) | ((v << 3) & 0x0000f8) | ((v >> 2) & 0x000007), true);
        const r5 = (v >> 11) & 0x1f, g6 = (v >> 5) & 0x3f, b5 = v & 0x1f;
        const r8 = (r5 << 3) | (r5 >> 2), g8 = (g6 << 2) | (g6 >> 4), b8 = (b5 << 3) | (b5 >> 2);
        dvE565.setUint32(i * 4, (r8 << 16) | (g8 << 8) | b8, true);
        dvEBgr565.setUint32(i * 4, (b8 << 16) | (g8 << 8) | r8, true);
        dvE24.setUint32(i * 4, (src24[i * 3 + 2] << 16) | (src24[i * 3 + 1] << 8) | src24[i * 3], true);
      }
      host.writeBytes(SRC_VA, src16); host.writeBytes(DST_VA, dstInit);
      host.cCalls = 0; host.bindCalls = 0;
      inst.exports.kwfex_inline_bind_tlb(host.tlbRBase, host.tlbWBase, 1);
      assert.equal(inst.exports.kwfex_z3e_convert_555_to_8888(DST_VA, SRC_VA, W, H, STRIDE, W * 2), 0);
      assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), sha256(exp555), `${cfg.name} convert_555_to_8888 parity`);
      host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
      assert.equal(inst.exports.kwfex_z3e_convert_555_to_8888_v128(DST_VA, SRC_VA, W, H, STRIDE, W * 2), 0);
      assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), sha256(exp555), `${cfg.name} convert_555_to_8888_v128 parity`);
      host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
      assert.equal(inst.exports.kwfex_z3e_convert_565_to_8888(DST_VA, SRC_VA, W, H, STRIDE, W * 2, 11, 5, 0), 0);
      assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), sha256(exp565), `${cfg.name} convert_565_to_8888 (RGB) parity`);
      host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
      assert.equal(inst.exports.kwfex_z3e_convert_565_to_8888(DST_VA, SRC_VA, W, H, STRIDE, W * 2, 0, 5, 11), 0);
      assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), sha256(expBgr565), `${cfg.name} convert_565_to_8888 (BGR) parity`);
      host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
      assert.equal(inst.exports.kwfex_z3e_convert_565_to_8888_v128(DST_VA, SRC_VA, W, H, STRIDE, W * 2, 11, 5, 0), 0);
      assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), sha256(exp565), `${cfg.name} convert_565_to_8888_v128 (RGB) parity`);
      host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
      assert.equal(inst.exports.kwfex_z3e_convert_565_to_8888_v128(DST_VA, SRC_VA, W, H, STRIDE, W * 2, 0, 5, 11), 0);
      assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), sha256(expBgr565), `${cfg.name} convert_565_to_8888_v128 (BGR) parity`);
      host.writeBytes(DST_VA, dstInit);
      assert.equal(inst.exports.kwfex_z3e_convert_16_to_8888(DST_VA, SRC_VA, W, H, STRIDE, W * 2, 11, 5, 0, 5, 6, 5), 0);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), sha256(exp565), `${cfg.name} convert_16(565)_to_8888 parity`);
      host.writeBytes(SRC_VA, src24); host.writeBytes(DST_VA, dstInit);
      assert.equal(inst.exports.kwfex_z3e_convert_24_to_8888(DST_VA, SRC_VA, W, H, STRIDE, W * 3), 0);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), sha256(exp24), `${cfg.name} convert_24_to_8888 parity`);

      /* Verify -msimd128 kwfex_z3e_blend_8888_v128 bit-exact vs native GCC oracle + ALL 4 Wine branches + ALL 256 alpha values + b>alpha overflow carry + odd tail! */
      host.writeBytes(SRC_VA, srcInit); host.writeBytes(DST_VA, dstInit);
      host.cCalls = 0; host.bindCalls = 0;
      assert.equal(inst.exports.kwfex_z3e_blend_8888_v128(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), 0);
      assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
      assert.equal(sha256(host.readBytes(DST_VA, BYTES)), expBlend, `${cfg.name} blend_8888_v128 oracle parity (af=1,ca=173)`);
      for (const [ca, af, comp] of [[255, 1, 0], [173, 1, 0], [173, 0, 0], [173, 0, 3], [0, 1, 0], [128, 0, 0], [255, 0, 3]]) {
        host.writeBytes(DST_VA, dstInit);
        assert.equal(inst.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, ca, af, comp), 0);
        const expBr = sha256(host.readBytes(DST_VA, BYTES));
        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_blend_8888_v128(DST_VA, SRC_VA, W, H, STRIDE, ca, af, comp), 0);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        assert.equal(sha256(host.readBytes(DST_VA, BYTES)), expBr, `${cfg.name} blend_8888_v128 parity ca=${ca} af=${af} comp=${comp}`);
      }
      /* Edge strip (w=13 -> odd tail + overflow carry b>alpha + exhaustive ca=0..255!) */
      const EW = 13, EB = EW * 4;
      const eDst = new Uint8Array(EB), eSrc = new Uint8Array(EB);
      fillPattern(eDst, 0xabcdef01); fillPattern(eSrc, 0x13579bdf);
      new DataView(eDst.buffer).setUint32(0, 0xffffffff, true);
      new DataView(eSrc.buffer).setUint32(0, 0x01ffffff, true);
      new DataView(eDst.buffer).setUint32(4, 0x80ff80ff, true);
      new DataView(eSrc.buffer).setUint32(4, 0x80ff80ff, true);
      new DataView(eDst.buffer).setUint32(8, 0x00000000, true);
      new DataView(eSrc.buffer).setUint32(8, 0xffffffff, true);
      new DataView(eDst.buffer).setUint32(12, 0xffffffff, true);
      new DataView(eSrc.buffer).setUint32(12, 0xfeffffff, true);
      host.writeBytes(SRC_VA, eSrc);
      for (let ca = 0; ca < 256; ca++) {
        for (const [af, comp] of [[1, 0], [0, 0], [0, 3]]) {
          host.writeBytes(DST_VA, eDst);
          assert.equal(inst.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, EW, 1, EB, ca, af, comp), 0);
          const expE = sha256(host.readBytes(DST_VA, EB));
          host.writeBytes(DST_VA, eDst);
          assert.equal(inst.exports.kwfex_z3e_blend_8888_v128(DST_VA, SRC_VA, EW, 1, EB, ca, af, comp), 0);
          assert.equal(sha256(host.readBytes(DST_VA, EB)), expE, `${cfg.name} blend_8888_v128 sweep ca=${ca} af=${af} comp=${comp}`);
        }
      }
      /* Verify -msimd128 kwfex_z3e_blend_32_v128 (RGB888 + BGR888 + byte3==0 + ca=0..255 + odd tail + fallback to bitfields!) */
      host.writeBytes(SRC_VA, srcInit);
      for (const [rs, gs, bs, expHash] of [[16, 8, 0, expBlend32], [0, 8, 16, expBlendBgr]]) {
        host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_blend_32_v128(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, rs, gs, bs, 8, 8, 8, 173, 1), 0);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        const out32 = host.readBytes(DST_VA, BYTES);
        assert.equal(sha256(out32), expHash, `${cfg.name} blend_32_v128 oracle parity (${rs},${gs},${bs})`);
        for (let k = 3; k < out32.length; k += 4) assert.equal(out32[k], 0, `${cfg.name} blend_32_v128 byte3==0`);
      }
      host.writeBytes(SRC_VA, eSrc);
      for (let ca = 0; ca < 256; ca++) {
        for (const [rs, gs, bs] of [[16, 8, 0], [0, 8, 16]]) {
          for (const af of [0, 1]) {
            host.writeBytes(DST_VA, eDst);
            assert.equal(inst.exports.kwfex_z3e_blend_32(DST_VA, SRC_VA, EW, 1, EB, EB, rs, gs, bs, 8, 8, 8, ca, af), 0);
            const exp32E = sha256(host.readBytes(DST_VA, EB));
            host.writeBytes(DST_VA, eDst);
            assert.equal(inst.exports.kwfex_z3e_blend_32_v128(DST_VA, SRC_VA, EW, 1, EB, EB, rs, gs, bs, 8, 8, 8, ca, af), 0);
            assert.equal(sha256(host.readBytes(DST_VA, EB)), exp32E, `${cfg.name} blend_32_v128 sweep (${rs},${gs},${bs}) ca=${ca} af=${af}`);
          }
        }
      }
      /* Non-888 fallback check (5-6-5 inside 32-bpp!) */
      host.writeBytes(DST_VA, eDst);
      assert.equal(inst.exports.kwfex_z3e_blend_32(DST_VA, SRC_VA, EW, 1, EB, EB, 11, 5, 0, 5, 6, 5, 173, 1), 0);
      const exp565_32 = sha256(host.readBytes(DST_VA, EB));
      host.writeBytes(DST_VA, eDst);
      assert.equal(inst.exports.kwfex_z3e_blend_32_v128(DST_VA, SRC_VA, EW, 1, EB, EB, 11, 5, 0, 5, 6, 5, 173, 1), 0);
      assert.equal(sha256(host.readBytes(DST_VA, EB)), exp565_32, `${cfg.name} blend_32_v128 non-888 fallback parity`);
      /* Verify verbatim Wine 11.0 stretch_row_32 & shrink_row_32 (scale-up, scale-down, 1:1, odd ratios 4x2->7x5 & 7x5->3x2!) */
      {
        const bresParams = (dl, sl) => (sl > dl)
          ? { es: 3 * dl - 2 * sl, a1: 2 * dl - 2 * sl, a2: 2 * dl, len: sl, st: 0 }
          : { es: 3 * sl - 2 * dl, a1: 2 * sl - 2 * dl, a2: 2 * sl, len: dl, st: 1 };
        const stretchRef = (src, dw, dh, sw, sh) => {
          const out = new Uint8Array(dw * dh * 4);
          const sdv = new DataView(src.buffer, src.byteOffset, src.byteLength);
          const odv = new DataView(out.buffer);
          const hp = bresParams(dw, sw), vp = bresParams(dh, sh);
          let dy = 0, sy = 0, ve = vp.es;
          for (let vi = 0; vi < vp.len; vi++) {
            let dx = 0, sx = 0, he = hp.es;
            for (let hi = 0; hi < hp.len; hi++) {
              odv.setUint32((dy * dw + dx) * 4, sdv.getUint32((sy * sw + sx) * 4, true), true);
              if (hp.st) { dx++; if (he > 0) { sx++; he += hp.a1; } else he += hp.a2; }
              else { sx++; if (he > 0) { dx++; he += hp.a1; } else he += hp.a2; }
            }
            if (vp.st) { if (ve > 0) { sy++; ve += vp.a1; } else ve += vp.a2; dy++; }
            else { sy++; if (ve > 0) { dy++; ve += vp.a1; } else ve += vp.a2; }
          }
          return sha256(out);
        };
        host.writeBytes(SRC_VA, srcInit);
        for (const [dw, dh, sw, sh] of [
          [W, H, W >> 1, H >> 1],       /* 2x scale-up (64x20 -> 128x40) */
          [W >> 1, H >> 1, W, H],       /* 2x scale-down (128x40 -> 64x20) */
          [W, H, W, H],                 /* 1:1 identity */
          [7, 5, 4, 2],                 /* odd non-integer stretch */
          [3, 2, 7, 5],                 /* odd non-integer shrink */
        ]) {
          host.writeBytes(DST_VA, dstInit); host.cCalls = 0; host.bindCalls = 0;
          assert.equal(inst.exports.kwfex_z3e_stretch_32(DST_VA, SRC_VA, dw, dh, dw * 4, sw, sh, sw * 4), 0, `${cfg.name} stretch_32 ${sw}x${sh}->${dw}x${dh} ok`);
          assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
          const sSlice = srcInit.subarray(0, sw * sh * 4);
          assert.equal(sha256(host.readBytes(DST_VA, dw * dh * 4)), stretchRef(sSlice, dw, dh, sw, sh), `${cfg.name} stretch_32 ${sw}x${sh}->${dw}x${dh} parity`);
        }
      }
      /* Verify verbatim Wine 11.0 reverse conversions (8888->24, 8888->565 RGB/BGR + exact round-trips!) */
      {
        const expTo24 = new Uint8Array(W * H * 3);
        const expTo565 = new Uint8Array(W * H * 2), expToBgr565 = new Uint8Array(W * H * 2);
        const dvS = new DataView(srcInit.buffer, srcInit.byteOffset, srcInit.byteLength);
        const dv24 = new DataView(expTo24.buffer), dv565 = new DataView(expTo565.buffer), dvBgr = new DataView(expToBgr565.buffer);
        const expRt24 = new Uint8Array(BYTES);
        const dvRt24 = new DataView(expRt24.buffer);
        for (let i = 0; i < W * H; i++) {
          const px = dvS.getUint32(i * 4, true);
          const b = px & 0xff, g = (px >>> 8) & 0xff, r = (px >>> 16) & 0xff;
          expTo24[i * 3] = b; expTo24[i * 3 + 1] = g; expTo24[i * 3 + 2] = r;
          dvRt24.setUint32(i * 4, px & 0x00ffffff, true);
          dv565.setUint16(i * 2, ((r >>> 3) << 11) | ((g >>> 2) << 5) | (b >>> 3), true);
          dvBgr.setUint16(i * 2, ((b >>> 3) << 11) | ((g >>> 2) << 5) | (r >>> 3), true);
        }
        host.writeBytes(SRC_VA, srcInit); host.writeBytes(DST_VA, dstInit);
        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_convert_8888_to_24(DST_VA, SRC_VA, W, H, W * 3, STRIDE), 0);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        const got24 = host.readBytes(DST_VA, W * H * 3);
        assert.equal(sha256(got24), sha256(expTo24), `${cfg.name} convert_8888_to_24 parity`);
        /* Round-trip 8888 -> 24 -> 8888 == src & 0x00ffffff */
        host.writeBytes(SRC_VA, got24); host.writeBytes(DST_VA, dstInit);
        assert.equal(inst.exports.kwfex_z3e_convert_24_to_8888(DST_VA, SRC_VA, W, H, STRIDE, W * 3), 0);
        assert.equal(sha256(host.readBytes(DST_VA, BYTES)), sha256(expRt24), `${cfg.name} 8888->24->8888 round-trip`);

        host.writeBytes(SRC_VA, srcInit); host.writeBytes(DST_VA, dstInit);
        host.cCalls = 0; host.bindCalls = 0;
        assert.equal(inst.exports.kwfex_z3e_convert_8888_to_565(DST_VA, SRC_VA, W, H, W * 2, STRIDE, 11, 5, 0), 0);
        assert.equal(host.cCalls, 0); assert.equal(host.bindCalls, 0);
        assert.equal(sha256(host.readBytes(DST_VA, W * H * 2)), sha256(expTo565), `${cfg.name} convert_8888_to_565 (RGB) parity`);
        host.writeBytes(DST_VA, dstInit);
        assert.equal(inst.exports.kwfex_z3e_convert_8888_to_565(DST_VA, SRC_VA, W, H, W * 2, STRIDE, 0, 5, 11), 0);
        assert.equal(sha256(host.readBytes(DST_VA, W * H * 2)), sha256(expToBgr565), `${cfg.name} convert_8888_to_565 (BGR) parity`);
        /* Exact 565 -> 8888 -> 565 lossless round-trip across src16! */
        host.writeBytes(SRC_VA, src16); host.writeBytes(DST_VA, dstInit);
        assert.equal(inst.exports.kwfex_z3e_convert_565_to_8888_v128(DST_VA, SRC_VA, W, H, STRIDE, W * 2, 11, 5, 0), 0);
        host.writeBytes(SRC_VA, host.readBytes(DST_VA, BYTES)); host.writeBytes(DST_VA, dstInit);
        assert.equal(inst.exports.kwfex_z3e_convert_8888_to_565(DST_VA, SRC_VA, W, H, W * 2, STRIDE, 11, 5, 0), 0);
        assert.equal(sha256(host.readBytes(DST_VA, W * H * 2)), sha256(src16), `${cfg.name} 565->8888->565 lossless round-trip`);
        host.writeBytes(SRC_VA, srcInit);
      }
      inst.exports.kwfex_inline_unbind_tlb();
      /* Restore srcInit for subsequent checks! */
      host.writeBytes(SRC_VA, srcInit);
    }
    const statsAfter = [0, 1, 2, 3, 4, 5, 6, 7].map((i) => u64(inst.exports.kwfex_inline_stats(i)).toString());
    c2Compat[cfg.name].statsAfterRun0to7 = statsAfter;
    inst.exports.kwfex_inline_reset_stats();
    assert.equal(u64(inst.exports.kwfex_inline_stats(0)), 0n, `${cfg.name} reset_stats zeroes counter 0`);

    /* Z3 #115 @ 436fe21a (18316608008) cached TLB binding: ZERO bindCalls & ZERO cCalls inside dispatch! */
    assert.equal(typeof inst.exports.kwfex_inline_bind_tlb, "function", `${cfg.name} missing kwfex_inline_bind_tlb`);
    assert.equal(typeof inst.exports.kwfex_inline_unbind_tlb, "function", `${cfg.name} missing kwfex_inline_unbind_tlb`);
    inst.exports.kwfex_inline_bind_tlb(host.tlbRBase, host.tlbWBase, 1);
    host.writeBytes(DST_VA, dstInit);
    host.bindCalls = 0; host.cCalls = 0;
    assert.equal(fnBlend(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), 0, `${cfg.name} bind_tlb blend_8888 ok`);
    assert.equal(host.bindCalls, 0, `${cfg.name} bind_tlb blend_8888 ZERO bindCalls`);
    assert.equal(host.cCalls, 0, `${cfg.name} bind_tlb blend_8888 ZERO cCalls`);
    assert.equal(sha256(host.readBytes(DST_VA, BYTES)), expBlend, `${cfg.name} bind_tlb blend_8888 parity`);
    host.writeBytes(DST_VA, dstInit);
    host.bindCalls = 0; host.cCalls = 0;
    assert.equal(fnBlend32(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, 16, 8, 0, 8, 8, 8, 173, 1), 0, `${cfg.name} bind_tlb blend_32 ok`);
    assert.equal(host.bindCalls, 0, `${cfg.name} bind_tlb blend_32 ZERO bindCalls`);
    assert.equal(host.cCalls, 0, `${cfg.name} bind_tlb blend_32 ZERO cCalls`);
    assert.equal(sha256(host.readBytes(DST_VA, BYTES)), expBlend32, `${cfg.name} bind_tlb blend_32 parity`);
    /* unbind_tlb clears cache -> subsequent call re-queries host binding imports! */
    inst.exports.kwfex_inline_unbind_tlb();
    host.bindCalls = 0; host.cCalls = 0;
    assert.equal(fnBlend(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), 0, `${cfg.name} post-unbind blend_8888 ok`);
    assert.ok(host.bindCalls > 0, `${cfg.name} unbind_tlb cleared cache (bindCalls > 0)`);
    assert.equal(host.cCalls, 0, `${cfg.name} post-unbind warm TLB still 0 cCalls`);

    /* Negative safety checks on Z3-lowered zero-TLB Wine binaries (exact <0 fault codes from Z3 18311334910!). */
    const hCow = new MockHost({ isMemory64: cfg.isMem64, shared: true });
    hCow.mapScattered(DST_VA, BYTES, (p) => (p === ((DST_VA + 2n * PAGE_SIZE) & ~PAGE_MASK) ? { cowRo: true } : {}));
    const iCow = new WebAssembly.Instance(mod, hCow.imports(true));
    assert.equal(iCow.exports.kwfex_z3e_solid_32(DST_VA, W, H, STRIDE, 0, 0xdeadbeef), -5, `${cfg.name} COW_RO returns -5`);
    assert.equal(iCow.exports.kwfex_z3e_convert_555_to_8888_v128(DST_VA, SRC_VA, W, H, STRIDE, W * 2), -5, `${cfg.name} convert_555_v128 COW_RO returns -5`);
    assert.equal(iCow.exports.kwfex_z3e_convert_565_to_8888(DST_VA, SRC_VA, W, H, STRIDE, W * 2, 11, 5, 0), -5, `${cfg.name} convert_565 COW_RO returns -5`);
    assert.equal(iCow.exports.kwfex_z3e_convert_565_to_8888_v128(DST_VA, SRC_VA, W, H, STRIDE, W * 2, 11, 5, 0), -5, `${cfg.name} convert_565_v128 COW_RO returns -5`);
    assert.equal(iCow.exports.kwfex_z3e_blend_8888_v128(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), -5, `${cfg.name} blend_8888_v128 COW_RO returns -5`);
    assert.equal(iCow.exports.kwfex_z3e_blend_32_v128(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, 16, 8, 0, 8, 8, 8, 173, 1), -5, `${cfg.name} blend_32_v128 COW_RO returns -5`);
    assert.equal(iCow.exports.kwfex_z3e_stretch_32(DST_VA, SRC_VA, W, H, STRIDE, W >> 1, H >> 1, (W >> 1) * 4), -5, `${cfg.name} stretch_32 COW_RO returns -5`);
    assert.equal(iCow.exports.kwfex_z3e_convert_8888_to_24(DST_VA, SRC_VA, W, H, W * 3, STRIDE), -5, `${cfg.name} convert_8888_to_24 COW_RO returns -5`);
    assert.equal(iCow.exports.kwfex_z3e_convert_8888_to_565(DST_VA, SRC_VA, W, H, W * 2, STRIDE, 11, 5, 0), -5, `${cfg.name} convert_8888_to_565 COW_RO returns -5`);

    const hCode = new MockHost({ isMemory64: cfg.isMem64, shared: true });
    hCode.mapScattered(DST_VA, 4096, () => ({ codeMarked: true }));
    const iCode = new WebAssembly.Instance(mod, hCode.imports(true));
    assert.equal(iCode.exports.kwfex_z3e_solid_32(DST_VA, 8, 1, 32, 0, 0x11223344), -6, `${cfg.name} code_flag returns -6`);
    assert.equal(iCode.exports.kwfex_z3e_convert_555_to_8888_v128(DST_VA, SRC_VA, 8, 1, 32, 16), -6, `${cfg.name} convert_555_v128 code_flag returns -6`);
    assert.equal(iCode.exports.kwfex_z3e_convert_565_to_8888(DST_VA, SRC_VA, 8, 1, 32, 16, 11, 5, 0), -6, `${cfg.name} convert_565 code_flag returns -6`);
    assert.equal(iCode.exports.kwfex_z3e_convert_565_to_8888_v128(DST_VA, SRC_VA, 8, 1, 32, 16, 11, 5, 0), -6, `${cfg.name} convert_565_v128 code_flag returns -6`);
    assert.equal(iCode.exports.kwfex_z3e_blend_8888_v128(DST_VA, SRC_VA, 8, 1, 32, 173, 1, 0), -6, `${cfg.name} blend_8888_v128 code_flag returns -6`);
    assert.equal(iCode.exports.kwfex_z3e_blend_32_v128(DST_VA, SRC_VA, 8, 1, 32, 32, 16, 8, 0, 8, 8, 8, 173, 1), -6, `${cfg.name} blend_32_v128 code_flag returns -6`);
    assert.equal(iCode.exports.kwfex_z3e_stretch_32(DST_VA, SRC_VA, 8, 1, 32, 4, 1, 16), -6, `${cfg.name} stretch_32 code_flag returns -6`);
    assert.equal(iCode.exports.kwfex_z3e_convert_8888_to_24(DST_VA, SRC_VA, 8, 1, 24, 32), -6, `${cfg.name} convert_8888_to_24 code_flag returns -6`);
    assert.equal(iCode.exports.kwfex_z3e_convert_8888_to_565(DST_VA, SRC_VA, 8, 1, 16, 32, 11, 5, 0), -6, `${cfg.name} convert_8888_to_565 code_flag returns -6`);

    const hUnb = new MockHost({ isMemory64: cfg.isMem64, shared: true });
    hUnb.mapScattered(DST_VA, 4096); hUnb.tlbValid = 0;
    const iUnb = new WebAssembly.Instance(mod, hUnb.imports(true));
    assert.equal(iUnb.exports.kwfex_z3e_solid_32(DST_VA, 8, 1, 32, 0, 0x11223344), -5, `${cfg.name} tlb_valid=0 returns -5`);

    const hAlias = new MockHost({ isMemory64: cfg.isMem64, shared: true });
    hAlias.mapScattered(0x00007fffff900000n, 4096);
    const sharedOff = hAlias.pages.get(0x00007fffff900000n).off;
    hAlias.pages.set(0x000055555f900000n, { off: sharedOff, cowRo: false, codeMarked: false });
    hAlias.fillTlb(0x000055555f900000n, false);
    const iAlias = new WebAssembly.Instance(mod, hAlias.imports(true));
    assert.equal(iAlias.exports.kwfex_z3e_copy_rect_32(0x00007fffff900000n, 0x000055555f900010n, 8, 1, 32, 32), 1, `${cfg.name} alias_overlap rejected`);
    assert.equal(iAlias.exports.kwfex_z3e_convert_555_to_8888_v128(0x00007fffff900000n, 0x000055555f900010n, 8, 1, 32, 16), 1, `${cfg.name} convert_555_v128 alias_overlap rejected`);
    assert.equal(iAlias.exports.kwfex_z3e_convert_565_to_8888(0x00007fffff900000n, 0x000055555f900010n, 8, 1, 32, 16, 11, 5, 0), 1, `${cfg.name} convert_565 alias_overlap rejected`);
    assert.equal(iAlias.exports.kwfex_z3e_convert_565_to_8888_v128(0x00007fffff900000n, 0x000055555f900010n, 8, 1, 32, 16, 11, 5, 0), 1, `${cfg.name} convert_565_v128 alias_overlap rejected`);
    assert.equal(iAlias.exports.kwfex_z3e_blend_8888_v128(0x00007fffff900000n, 0x000055555f900010n, 8, 1, 32, 173, 1, 0), 1, `${cfg.name} blend_8888_v128 alias_overlap rejected`);
    assert.equal(iAlias.exports.kwfex_z3e_blend_32_v128(0x00007fffff900000n, 0x000055555f900010n, 8, 1, 32, 32, 16, 8, 0, 8, 8, 8, 173, 1), 1, `${cfg.name} blend_32_v128 alias_overlap rejected`);
    assert.equal(iAlias.exports.kwfex_z3e_stretch_32(0x00007fffff900000n, 0x000055555f900010n, 8, 1, 32, 8, 1, 32), 1, `${cfg.name} stretch_32 alias_overlap rejected`);
    assert.equal(iAlias.exports.kwfex_z3e_convert_8888_to_24(0x00007fffff900000n, 0x000055555f900010n, 8, 1, 24, 32), 1, `${cfg.name} convert_8888_to_24 alias_overlap rejected`);
    assert.equal(iAlias.exports.kwfex_z3e_convert_8888_to_565(0x00007fffff900000n, 0x000055555f900010n, 8, 1, 16, 32, 11, 5, 0), 1, `${cfg.name} convert_8888_to_565 alias_overlap rejected`);

    /* Non-idempotent 2D Rect Mid-Blit COW & Demand-Page Transparent-Restart Tests! */
    const cowPage = (DST_VA + 2n * PAGE_SIZE) & ~PAGE_MASK;
    const unmappedSrcPage = (SRC_VA + 2n * PAGE_SIZE) & ~PAGE_MASK;
    const simulateCowCopy = (h, pageVa) => {
      const oldOff = h.pages.get(pageVa).off;
      h.nextHost += PAGE_SIZE;
      const newOff = h.nextHost;
      h.nextHost += PAGE_SIZE;
      const u8 = new Uint8Array(h.memory.buffer);
      u8.copyWithin(Number(newOff), Number(oldOff), Number(oldOff + PAGE_SIZE));
      h.pages.set(pageVa, { off: newOff, cowRo: false, codeMarked: false });
      h.fillTlb(pageVa, false);
      h.fillTlb(pageVa, true);
      return oldOff;
    };
    const snapshotPage = (h, off) => new Uint8Array(new Uint8Array(h.memory.buffer).subarray(Number(off), Number(off + PAGE_SIZE)));

    /* 1. blend_8888 mid-blit COW dst page + transparent restart (zero double-blend, parent untouched!) */
    {
      const h = new MockHost({ isMemory64: cfg.isMem64, shared: true });
      h.mapScattered(DST_VA, BYTES, (p) => (p === cowPage ? { cowRo: true } : {}));
      h.mapScattered(SRC_VA, BYTES);
      h.writeBytes(DST_VA, dstInit); h.writeBytes(SRC_VA, srcInit);
      const inst2 = new WebAssembly.Instance(mod, h.imports(true));
      const before = sha256(h.readBytes(DST_VA, BYTES));
      const rc1 = inst2.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0);
      assert.equal(rc1, -5, `${cfg.name} blend_8888 mid-blit COW returns -5`);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), before, `${cfg.name} blend_8888 mid-blit COW zero_partial_writes`);
      const parentOff = h.pages.get(cowPage).off;
      const parentBefore = sha256(snapshotPage(h, parentOff));
      simulateCowCopy(h, cowPage);
      assert.equal(inst2.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), 0, `${cfg.name} blend_8888 restart ok`);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), expBlend, `${cfg.name} blend_8888 restart oracle parity (no double-blend!)`);
      assert.equal(sha256(snapshotPage(h, parentOff)), parentBefore, `${cfg.name} blend_8888 parent COW frame untouched`);
    }
    /* 2. blend_32 mid-blit COW dst page + transparent restart */
    {
      const h = new MockHost({ isMemory64: cfg.isMem64, shared: true });
      h.mapScattered(DST_VA, BYTES, (p) => (p === cowPage ? { cowRo: true } : {}));
      h.mapScattered(SRC_VA, BYTES);
      h.writeBytes(DST_VA, dstInit); h.writeBytes(SRC_VA, srcInit);
      const inst2 = new WebAssembly.Instance(mod, h.imports(true));
      const before = sha256(h.readBytes(DST_VA, BYTES));
      assert.equal(inst2.exports.kwfex_z3e_blend_32(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, 16, 8, 0, 8, 8, 8, 173, 1), -5, `${cfg.name} blend_32 mid-blit COW returns -5`);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), before, `${cfg.name} blend_32 mid-blit COW zero_partial_writes`);
      const parentOff = h.pages.get(cowPage).off;
      const parentBefore = sha256(snapshotPage(h, parentOff));
      simulateCowCopy(h, cowPage);
      assert.equal(inst2.exports.kwfex_z3e_blend_32(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, 16, 8, 0, 8, 8, 8, 173, 1), 0);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), expBlend32, `${cfg.name} blend_32 restart oracle parity`);
      assert.equal(sha256(snapshotPage(h, parentOff)), parentBefore, `${cfg.name} blend_32 parent COW frame untouched`);
    }
    /* 3. blend_8888 mid-blit unmapped src page (demand paging) returns -1 + transparent restart */
    {
      const h = new MockHost({ isMemory64: cfg.isMem64, shared: true });
      h.mapScattered(DST_VA, BYTES);
      h.mapScattered(SRC_VA, BYTES);
      h.writeBytes(DST_VA, dstInit); h.writeBytes(SRC_VA, srcInit);
      const savedPage = h.pages.get(unmappedSrcPage);
      h.pages.delete(unmappedSrcPage);
      const dv = new DataView(h.memory.buffer);
      const slotK = Number((unmappedSrcPage >> 12n) & DTLB_MASK);
      dv.setBigUint64(Number(h.tlbRBase) + slotK * 16, INVALID_TAG, true);
      const inst2 = new WebAssembly.Instance(mod, h.imports(true));
      const before = sha256(h.readBytes(DST_VA, BYTES));
      assert.equal(inst2.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), -1, `${cfg.name} unmapped src returns -1`);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), before, `${cfg.name} unmapped src zero_partial_writes`);
      h.pages.set(unmappedSrcPage, savedPage);
      h.fillTlb(unmappedSrcPage, false);
      assert.equal(inst2.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), 0);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), expBlend, `${cfg.name} demand-paged src restart oracle parity`);
    }
    /* 4. solid_32 & copy_rect_32 mid-blit COW dst page returns -5 + zero_partial_writes + restart */
    {
      const h = new MockHost({ isMemory64: cfg.isMem64, shared: true });
      h.mapScattered(DST_VA, BYTES, (p) => (p === cowPage ? { cowRo: true } : {}));
      h.mapScattered(SRC_VA, BYTES);
      h.writeBytes(DST_VA, dstInit); h.writeBytes(SRC_VA, srcInit);
      const inst2 = new WebAssembly.Instance(mod, h.imports(true));
      const before = sha256(h.readBytes(DST_VA, BYTES));
      assert.equal(inst2.exports.kwfex_z3e_solid_32(DST_VA, W, H, STRIDE, 0, 0x11223344), -5);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), before, `${cfg.name} solid_32 mid-blit COW zero_partial_writes`);
      assert.equal(inst2.exports.kwfex_z3e_copy_rect_32(DST_VA, SRC_VA, W, H, STRIDE, STRIDE), -5);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), before, `${cfg.name} copy_rect_32 mid-blit COW zero_partial_writes`);
      simulateCowCopy(h, cowPage);
      assert.equal(inst2.exports.kwfex_z3e_solid_32(DST_VA, W, H, STRIDE, 0, 0x11223344), 0);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), expSolid, `${cfg.name} solid_32 restart oracle parity`);
      assert.equal(inst2.exports.kwfex_z3e_copy_rect_32(DST_VA, SRC_VA, W, H, STRIDE, STRIDE), 0);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), expCopy, `${cfg.name} copy_rect_32 restart oracle parity`);
    }
    /* 5. Negative bottom-up stride (-STRIDE) blend_8888 mid-blit COW returns -5 + restart */
    {
      const h = new MockHost({ isMemory64: cfg.isMem64, shared: true });
      h.mapScattered(DST_VA, BYTES, (p) => (p === cowPage ? { cowRo: true } : {}));
      h.mapScattered(SRC_VA, BYTES);
      h.writeBytes(DST_VA, dstInit); h.writeBytes(SRC_VA, srcInit);
      const dstBottom = DST_VA + BigInt((H - 1) * STRIDE);
      const srcBottom = SRC_VA + BigInt((H - 1) * STRIDE);
      const inst2 = new WebAssembly.Instance(mod, h.imports(true));
      const before = sha256(h.readBytes(DST_VA, BYTES));
      assert.equal(inst2.exports.kwfex_z3e_blend_8888(dstBottom, srcBottom, W, H, -STRIDE, 173, 1, 0), -5);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), before, `${cfg.name} bottom-up blend_8888 mid-blit COW zero_partial_writes`);
      simulateCowCopy(h, cowPage);
      assert.equal(inst2.exports.kwfex_z3e_blend_8888(dstBottom, srcBottom, W, H, -STRIDE, 173, 1, 0), 0);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), expBlend, `${cfg.name} bottom-up blend_8888 restart oracle parity`);
    }
    /* 6. Mid-blit code_flag=1<<63 on dst row k returns -6 with zero_partial_writes */
    {
      const h = new MockHost({ isMemory64: cfg.isMem64, shared: true });
      h.mapScattered(DST_VA, BYTES, (p) => (p === cowPage ? { codeMarked: true } : {}));
      h.mapScattered(SRC_VA, BYTES);
      h.writeBytes(DST_VA, dstInit); h.writeBytes(SRC_VA, srcInit);
      const inst2 = new WebAssembly.Instance(mod, h.imports(true));
      const before = sha256(h.readBytes(DST_VA, BYTES));
      assert.equal(inst2.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), -6, `${cfg.name} mid-blit code_flag returns -6`);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), before, `${cfg.name} mid-blit code_flag zero_partial_writes`);
    }
    checks.push(`${cfg.name}:blend8888+blend8888_v128_4br_ca0_255+blend32_888+blend32_bgr+blend32_v128_rgb_bgr_ca0_255_fb+solid32+copy32+conv555_v128+conv565_v128_rgb_bgr+rev_conv_24_565_rt+stretch32_5ratios+warm0+cow_ro(-5)+code_flag(-6)+tlb_valid_0(-5)+alias_overlap+c2_abi+midblit_cow_restart+demand_src(-1)_restart+bottom_up_cow+midblit_code_flag(-6)`);
  }
}

/* Optional additive --emit-write-probe-import (13 imports: check_write -> C2 kwfex_gva_check_write_v1) checks! */
const wpChecks = [];
if (z3WpUp64Path && z3WpUp32Path) {
  const cowPage = (DST_VA + 2n * PAGE_SIZE) & ~PAGE_MASK;
  const simulateCowCopy = (h, pageVa) => {
    const oldOff = h.pages.get(pageVa).off;
    h.nextHost += PAGE_SIZE;
    const newOff = h.nextHost;
    h.nextHost += PAGE_SIZE;
    new Uint8Array(h.memory.buffer).copyWithin(Number(newOff), Number(oldOff), Number(oldOff + PAGE_SIZE));
    h.pages.set(pageVa, { off: newOff, cowRo: false, codeMarked: false });
    h.fillTlb(pageVa, false);
    h.fillTlb(pageVa, true);
    return oldOff;
  };
  const snap = (h, off) => new Uint8Array(new Uint8Array(h.memory.buffer).subarray(Number(off), Number(off + PAGE_SIZE)));

  for (const cfg of [
    { name: "Z3E_WP_UP64_SH", path: z3WpUp64Path, isMem64: true },
    { name: "Z3E_WP_UP32_SH", path: z3WpUp32Path, isMem64: false },
  ]) {
    const mod = new WebAssembly.Module(readFileSync(cfg.path));
    const fnImps = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
    assert.equal(fnImps.length, 13, `${cfg.name} must have exact 13 function imports`);
    assert.ok(fnImps.some((i) => i.module === "kwfex_guestva" && i.name === "check_write"), `${cfg.name} missing check_write import`);

    /* 1. Cold writable dst pages resolve IN-PLACE via check_write with 0 restarts & 0 dummy stores! */
    {
      const h = new MockHost({ isMemory64: cfg.isMem64, shared: true });
      h.mapScattered(DST_VA, BYTES);
      h.mapScattered(SRC_VA, BYTES);
      h.writeBytes(DST_VA, dstInit); h.writeBytes(SRC_VA, srcInit);
      const dv = new DataView(h.memory.buffer);
      const first = DST_VA & ~PAGE_MASK, last = (DST_VA + BigInt(BYTES) - 1n) & ~PAGE_MASK;
      for (let p = first; p <= last; p += PAGE_SIZE) {
        dv.setBigUint64(Number(h.tlbWBase) + Number((p >> 12n) & DTLB_MASK) * 16, INVALID_TAG, true);
      }
      const inst = new WebAssembly.Instance(mod, h.imports(true, true));
      assert.equal(inst.exports.kwfex_inline_layout_info(10), 1, `${cfg.name} layout_info(10)=1`);
      assert.equal(inst.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), 0, `${cfg.name} cold writable blend_8888 ok on 1st call`);
      assert.ok(h.checkWriteCalls > 0, `${cfg.name} check_write resolved cold pages`);
      assert.equal(h.storeCalls, 0, `${cfg.name} 0 dummy store calls`);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), expBlend, `${cfg.name} cold writable blend_8888 parity`);
      /* Warm retry with bind_tlb: 0 check_write calls AND 0 bindCalls AND 0 cCalls! */
      assert.equal(typeof inst.exports.kwfex_inline_bind_tlb, "function", `${cfg.name} missing kwfex_inline_bind_tlb`);
      assert.equal(typeof inst.exports.kwfex_inline_unbind_tlb, "function", `${cfg.name} missing kwfex_inline_unbind_tlb`);
      inst.exports.kwfex_inline_bind_tlb(h.tlbRBase, h.tlbWBase, 1);
      h.checkWriteCalls = 0; h.bindCalls = 0; h.cCalls = 0; h.writeBytes(DST_VA, dstInit);
      assert.equal(inst.exports.kwfex_z3e_blend_32(DST_VA, SRC_VA, W, H, STRIDE, STRIDE, 16, 8, 0, 8, 8, 8, 173, 1), 0);
      assert.equal(h.checkWriteCalls, 0, `${cfg.name} warm blend_32 0 check_write calls`);
      assert.equal(h.bindCalls, 0, `${cfg.name} bind_tlb warm blend_32 0 bindCalls`);
      assert.equal(h.cCalls, 0, `${cfg.name} bind_tlb warm blend_32 0 cCalls`);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), expBlend32, `${cfg.name} warm blend_32 parity`);
      inst.exports.kwfex_inline_unbind_tlb();
    }
    /* 2. Genuine COW-RO dst row k STILL returns -5 with 0 partial writes & parent untouched -> restart byte-exact! */
    {
      const h = new MockHost({ isMemory64: cfg.isMem64, shared: true });
      h.mapScattered(DST_VA, BYTES, (p) => (p === cowPage ? { cowRo: true } : {}));
      h.mapScattered(SRC_VA, BYTES);
      h.writeBytes(DST_VA, dstInit); h.writeBytes(SRC_VA, srcInit);
      const inst = new WebAssembly.Instance(mod, h.imports(true, true));
      const before = sha256(h.readBytes(DST_VA, BYTES));
      const pOff = h.pages.get(cowPage).off;
      const pBefore = sha256(snap(h, pOff));
      assert.equal(inst.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), -5, `${cfg.name} COW_RO returns -5`);
      assert.equal(h.storeCalls, 0, `${cfg.name} COW_RO 0 dummy stores`);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), before, `${cfg.name} COW_RO zero_partial_writes`);
      simulateCowCopy(h, cowPage);
      assert.equal(inst.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), 0);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), expBlend, `${cfg.name} COW_RO restart parity`);
      assert.equal(sha256(snap(h, pOff)), pBefore, `${cfg.name} parent COW frame untouched`);
    }
    /* 3. code_flag=1<<63 dst row k STILL returns -6 inline BEFORE calling check_write! */
    {
      const h = new MockHost({ isMemory64: cfg.isMem64, shared: true });
      h.mapScattered(DST_VA, BYTES, (p) => (p === cowPage ? { codeMarked: true } : {}));
      h.mapScattered(SRC_VA, BYTES);
      h.writeBytes(DST_VA, dstInit); h.writeBytes(SRC_VA, srcInit);
      const inst = new WebAssembly.Instance(mod, h.imports(true, true));
      const before = sha256(h.readBytes(DST_VA, BYTES));
      assert.equal(inst.exports.kwfex_z3e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), -6, `${cfg.name} code_flag returns -6`);
      assert.equal(h.checkWriteCalls, 0, `${cfg.name} code_flag rejected inline BEFORE check_write`);
      assert.equal(h.storeCalls, 0, `${cfg.name} code_flag 0 direct/dummy stores`);
      assert.equal(sha256(h.readBytes(DST_VA, BYTES)), before, `${cfg.name} code_flag zero_partial_writes`);
    }
    wpChecks.push(`${cfg.name}:13_imports+layout10=1+bind_tlb_0_calls+cold_resolve_inplace+cow_ro(-5)_restart+code_flag(-6)_before_check_write`);
  }
  console.log(`Z3E_WRITE_PROBE_OK=1 checks=${wpChecks.length}`);
}

const rep = {
  schema: "kwfex.wine-group-e-z3.v4",
  evidenceLabel: "v8_mock_tlb_microbench_only",
  liveLinuxIntegration: false,
  pinnedZ3ArtifactId: 18316608008,
  warmupIters: WARMUP,
  timedIters: ITERS,
  checks,
  wpChecks,
  c2Compat,
  timingsUs: timings,
};
writeFileSync(outJson, `${JSON.stringify(rep, null, 2)}\n`);
const f = (op) => Object.entries(timings[op]).map(([k, v]) => `${k}=${v.medianUs}us(min=${v.minUs},p95=${v.p95Us})`).join(" ");
console.log(`Z3E_WINE_BENCH blend_8888:   ${f("blend_8888")}`);
console.log(`Z3E_WINE_BENCH blend_32:     ${f("blend_32")}`);
console.log(`Z3E_WINE_BENCH solid_32:     ${f("solid_32")}`);
console.log(`Z3E_WINE_BENCH copy_rect_32: ${f("copy_rect_32")}`);
console.log("Z3E_WINE_GROUP_E_C2_ABI_OK=1");

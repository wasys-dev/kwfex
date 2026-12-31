#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * V8/Node micro-timing comparison of Arms C, D0, D2, D4, E_SCALAR, E_SIMD
 * (hoisted page-chunked translation outside inner pixel loop!), F_SCALAR,
 * and F_SIMD (pure private memory 0 ceiling) on real unmodified Wine 11.0
 * (db11d0fe) primitives.c:
 *   - blend_rects_8888 (128x40 scattered noncontiguous 5-page DIB, 5,120 px)
 *   - solid_rects_32   (128x40 fill and=0, 5,120 px)
 *
 * Strictly labeled `v8_mock_tlb_microbench_only` (`liveLinuxIntegration: false`).
 * Also verifies Group E negative safety invariants: COW_RO stop, code_flag=1<<63
 * write -> C slow path, unbound tlbValid=0 -> C slow path, warm hit 0 C calls!
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [
  cPath,
  d0Up64Path, d2Up64Path, d4Up64Path,
  d0Up32Path, d2Up32Path, d4Up32Path,
  eScalarPath, eSimdPath,
  fScalarPath, fSimdPath,
  outJson,
] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: bench_matrix_v8.mjs <c> <d0_64> <d2_64> <d4_64> <d0_32> <d2_32> <d4_32> <e_scalar> <e_simd> <f_scalar> <f_simd> <out.json>");
}

const W = 128, H = 40, STRIDE = 512, BYTES = STRIDE * H;
const PIXELS = W * H;
const MAGIC = 0x44424c4e;
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn, CODE_FLAG = 0x8000000000000000n;
const WARMUP = 50, ITERS = 100;
const DST_VA = 0x00007ffff0000800n;
const SRC_VA = 0x0000555501235800n;

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
function fillPattern(bytes, seed) {
  let s = seed >>> 0;
  for (let i = 0; i < bytes.length; i += 4) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    bytes[i] = s & 0xff; bytes[i + 1] = (s >>> 8) & 0xff;
    bytes[i + 2] = (s >>> 16) & 0xff; bytes[i + 3] = (s >>> 24) & 0xff;
  }
}

class BenchMockHost {
  constructor({ isMemory64, shared }) {
    const desc = isMemory64
      ? { initial: 96n, address: "i64", ...(shared ? { maximum: 256n, shared: true } : {}) }
      : { initial: 96, ...(shared ? { maximum: 256, shared: true } : {}) };
    this.memory = new WebAssembly.Memory(desc);
    this.tlbRBase = 64n;
    this.tlbWBase = this.tlbRBase + BigInt(DTLB_ENTRIES * 16);
    this.nextHost = this.tlbWBase + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map(); /* base -> { off, cowRo, codeMarked } */
    this.lastStatus = 0;
    this.tlbValid = 1;
    this.cCalls = 0;
    this.writesByPage = new Map();
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  mapScattered(startVa, len, overrideFn = null) {
    const first = startVa & ~PAGE_MASK;
    const last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = first; p <= last; p += PAGE_SIZE) {
      this.nextHost += PAGE_SIZE;
      const ov = overrideFn ? overrideFn(p) : {};
      this.pages.set(p, { off: this.nextHost, cowRo: Boolean(ov.cowRo), codeMarked: Boolean(ov.codeMarked) });
      this.nextHost += PAGE_SIZE;
    }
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
  fillTlb(base, wr) {
    const p = this.pages.get(base);
    if (!p) return;
    if (wr && p.cowRo) return;
    const vpn = base >> 12n, slot = Number(vpn & DTLB_MASK);
    const dv = new DataView(this.memory.buffer);
    const tBase = Number(wr ? this.tlbWBase : this.tlbRBase) + slot * 16;
    const tag = (wr && p.codeMarked) ? (vpn | CODE_FLAG) : vpn;
    dv.setBigUint64(tBase, tag, true);
    dv.setBigUint64(tBase + 8, (p.off - base) & 0xffffffffffffffffn, true);
  }
  _ld(va, n) {
    this.cCalls++;
    const u8 = new Uint8Array(this.memory.buffer), buf = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      const cur = BigInt.asUintN(64, BigInt(va)) + BigInt(i);
      const base = cur & ~PAGE_MASK;
      const p = this.pages.get(base);
      if (!p) { this.lastStatus = 1; return new Uint8Array(n); }
      buf[i] = u8[Number(p.off + (cur & PAGE_MASK))];
      this.fillTlb(base, false);
    }
    this.lastStatus = 0;
    return buf;
  }
  _st(va, bytes) {
    this.cCalls++;
    const addr = BigInt.asUintN(64, BigInt(va));
    for (let i = 0; i < bytes.length; i++) {
      const base = (addr + BigInt(i)) & ~PAGE_MASK;
      const p = this.pages.get(base);
      if (!p) { this.lastStatus = 1; return 1; }
      if (p.cowRo) { this.lastStatus = 4; return 4; }
    }
    const u8 = new Uint8Array(this.memory.buffer);
    for (let i = 0; i < bytes.length; i++) {
      const cur = addr + BigInt(i);
      const base = cur & ~PAGE_MASK;
      const p = this.pages.get(base);
      u8[Number(p.off + (cur & PAGE_MASK))] = bytes[i];
      this.writesByPage.set(base, (this.writesByPage.get(base) || 0) + 1);
      this.fillTlb(base, true);
    }
    this.lastStatus = 0;
    return 0;
  }
  imports(isD, isE = false) {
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
    if (!isD && !isE) return { kwfex_guestva: r };
    r.tlb_r_base = () => this.tlbRBase;
    r.tlb_w_base = () => this.tlbWBase;
    r.tlb_valid = () => this.tlbValid;
    if (isE) return { kwfex_guestva: r, env: { memory: this.memory } };
    return { kwfex_guestva: r, kwfex_guestva_backing: { mem: this.memory } };
  }
}

function populateReq(inst, variant) {
  const dv = new DataView(inst.exports.memory.buffer);
  const p = inst.exports.kwfex_wbi_req_ptr();
  dv.setUint32(p + 0, MAGIC, true); dv.setUint32(p + 4, 1, true);
  dv.setUint32(p + 8, variant, true); dv.setUint32(p + 12, 1, true);
  dv.setBigUint64(p + 16, 0n, true); dv.setInt32(p + 24, 0, true); dv.setInt32(p + 28, 0, true);
  dv.setUint8(p + 32, 0); dv.setUint8(p + 33, 0); dv.setUint8(p + 34, 173); dv.setUint8(p + 35, 1);
  dv.setUint32(p + 36, 0, true);
  for (const off of [40, 88]) {
    dv.setBigUint64(p + off + 0, 0n, true);
    dv.setInt32(p + off + 8, W, true); dv.setInt32(p + off + 12, H, true);
    dv.setInt32(p + off + 16, STRIDE, true); dv.setUint32(p + off + 20, 32, true);
    dv.setUint32(p + off + 24, 0, true);
    dv.setUint8(p + off + 40, 16); dv.setUint8(p + off + 41, 8); dv.setUint8(p + off + 42, 0);
    dv.setUint8(p + off + 43, 8); dv.setUint8(p + off + 44, 8); dv.setUint8(p + off + 45, 8);
    dv.setUint16(p + off + 46, 0, true);
  }
  const rp = inst.exports.kwfex_wbi_rects_ptr();
  dv.setInt32(rp + 0, 0, true); dv.setInt32(rp + 4, 0, true);
  dv.setInt32(rp + 8, W, true); dv.setInt32(rp + 12, H, true);
}

function summarize(timesNs) {
  const s = [...timesNs].sort((a, b) => a - b);
  const medNs = s[Math.floor(s.length / 2)];
  return {
    medianUs: Number((medNs / 1e3).toFixed(2)),
    minUs: Number((s[0] / 1e3).toFixed(2)),
    p95Us: Number((s[Math.floor(s.length * 0.95)] / 1e3).toFixed(2)),
    nsPerPixel: Number((medNs / PIXELS).toFixed(2)),
  };
}

const dstInit = new Uint8Array(BYTES), srcInit = new Uint8Array(BYTES);
fillPattern(dstInit, 0x1010); fillPattern(srcInit, 0x2020);

const ARMS = [
  { name: "C",          path: cPath,       kind: "gva", isD: false, isMem64: true,  shared: false },
  { name: "D0_UP64_SH", path: d0Up64Path,  kind: "gva", isD: true,  isMem64: true,  shared: true  },
  { name: "D2_UP64_SH", path: d2Up64Path,  kind: "gva", isD: true,  isMem64: true,  shared: true  },
  { name: "D4_UP64_SH", path: d4Up64Path,  kind: "gva", isD: true,  isMem64: true,  shared: true  },
  { name: "D0_UP32_SH", path: d0Up32Path,  kind: "gva", isD: true,  isMem64: false, shared: true  },
  { name: "D2_UP32_SH", path: d2Up32Path,  kind: "gva", isD: true,  isMem64: false, shared: true  },
  { name: "D4_UP32_SH", path: d4Up32Path,  kind: "gva", isD: true,  isMem64: false, shared: true  },
  { name: "E_SCALAR",   path: eScalarPath, kind: "e" },
  { name: "E_SIMD",     path: eSimdPath,   kind: "e" },
  { name: "F_SCALAR",   path: fScalarPath, kind: "priv" },
  { name: "F_SIMD",     path: fSimdPath,   kind: "priv" },
];

const results = { blend_8888: {}, solid_32_fill: {} };
let refBlendHash = null, refSolidHash = null;

for (const arm of ARMS) {
  const mod = new WebAssembly.Module(readFileSync(arm.path));
  if (arm.kind === "priv") {
    const inst = new WebAssembly.Instance(mod);
    const dstOff = inst.exports.kwfex_f_dst_ptr(), srcOff = inst.exports.kwfex_f_src_ptr();
    const u8 = new Uint8Array(inst.exports.memory.buffer);
    u8.set(dstInit, dstOff); u8.set(srcInit, srcOff);
    inst.exports.kwfex_f_blend_8888(W, H, STRIDE, 173, 1);
    const bh = sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, BYTES));
    if (!refBlendHash) refBlendHash = bh;
    assert.equal(bh, refBlendHash, `${arm.name} blend parity mismatch`);
    for (let i = 0; i < WARMUP; i++) inst.exports.kwfex_f_blend_8888(W, H, STRIDE, 173, 1);
    const tb = [];
    for (let i = 0; i < ITERS; i++) {
      const t0 = process.hrtime.bigint();
      inst.exports.kwfex_f_blend_8888(W, H, STRIDE, 173, 1);
      tb.push(Number(process.hrtime.bigint() - t0));
    }
    results.blend_8888[arm.name] = summarize(tb);

    inst.exports.kwfex_f_solid_32(W, H, STRIDE, 0, 0x11223344);
    const sh = sha256(new Uint8Array(inst.exports.memory.buffer, dstOff, BYTES));
    if (!refSolidHash) refSolidHash = sh;
    assert.equal(sh, refSolidHash, `${arm.name} solid parity mismatch`);
    for (let i = 0; i < WARMUP; i++) inst.exports.kwfex_f_solid_32(W, H, STRIDE, 0, 0x11223344);
    const ts = [];
    for (let i = 0; i < ITERS; i++) {
      const t0 = process.hrtime.bigint();
      inst.exports.kwfex_f_solid_32(W, H, STRIDE, 0, 0x11223344);
      ts.push(Number(process.hrtime.bigint() - t0));
    }
    results.solid_32_fill[arm.name] = summarize(ts);
  } else if (arm.kind === "e") {
    const host = new BenchMockHost({ isMemory64: false, shared: true });
    host.mapScattered(DST_VA, BYTES); host.mapScattered(SRC_VA, BYTES);
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
    const inst = new WebAssembly.Instance(mod, host.imports(false, true));
    /* Cold pass fills TLB, then warm pass MUST execute with 0 C calls! */
    assert.equal(inst.exports.kwfex_e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0), 0);
    const bh = sha256(host.readBytes(DST_VA, BYTES));
    if (!refBlendHash) refBlendHash = bh;
    assert.equal(bh, refBlendHash, `${arm.name} blend parity mismatch`);
    host.cCalls = 0;
    for (let i = 0; i < WARMUP; i++) inst.exports.kwfex_e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0);
    assert.equal(host.cCalls, 0, `${arm.name} blend warm MUST make 0 C calls`);
    const tb = [];
    for (let i = 0; i < ITERS; i++) {
      const t0 = process.hrtime.bigint();
      inst.exports.kwfex_e_blend_8888(DST_VA, SRC_VA, W, H, STRIDE, 173, 1, 0);
      tb.push(Number(process.hrtime.bigint() - t0));
    }
    results.blend_8888[arm.name] = summarize(tb);

    assert.equal(inst.exports.kwfex_e_solid_32(DST_VA, W, H, STRIDE, 0, 0x11223344), 0);
    const sh = sha256(host.readBytes(DST_VA, BYTES));
    if (!refSolidHash) refSolidHash = sh;
    assert.equal(sh, refSolidHash, `${arm.name} solid parity mismatch`);
    host.cCalls = 0;
    for (let i = 0; i < WARMUP; i++) inst.exports.kwfex_e_solid_32(DST_VA, W, H, STRIDE, 0, 0x11223344);
    assert.equal(host.cCalls, 0, `${arm.name} solid warm MUST make 0 C calls`);
    const ts = [];
    for (let i = 0; i < ITERS; i++) {
      const t0 = process.hrtime.bigint();
      inst.exports.kwfex_e_solid_32(DST_VA, W, H, STRIDE, 0, 0x11223344);
      ts.push(Number(process.hrtime.bigint() - t0));
    }
    results.solid_32_fill[arm.name] = summarize(ts);
  } else {
    const host = new BenchMockHost({ isMemory64: arm.isMem64, shared: arm.shared });
    host.mapScattered(DST_VA, BYTES); host.mapScattered(SRC_VA, BYTES);
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
    const inst = new WebAssembly.Instance(mod, host.imports(arm.isD, false));
    populateReq(inst, 1);
    inst.exports.kwfex_guestva_reset_fault();
    inst.exports.kwfex_wbi_dispatch_req(DST_VA, SRC_VA);
    const bh = sha256(host.readBytes(DST_VA, BYTES));
    if (!refBlendHash) refBlendHash = bh;
    assert.equal(bh, refBlendHash, `${arm.name} blend parity mismatch`);
    for (let i = 0; i < WARMUP; i++) inst.exports.kwfex_wbi_dispatch_req(DST_VA, SRC_VA);
    const tb = [];
    for (let i = 0; i < ITERS; i++) {
      const t0 = process.hrtime.bigint();
      inst.exports.kwfex_wbi_dispatch_req(DST_VA, SRC_VA);
      tb.push(Number(process.hrtime.bigint() - t0));
    }
    results.blend_8888[arm.name] = summarize(tb);

    inst.exports.kwfex_guestva_reset_fault();
    inst.exports.kwfex_wbi_dispatch_solid_32(DST_VA, 0, 0x11223344);
    const sh = sha256(host.readBytes(DST_VA, BYTES));
    if (!refSolidHash) refSolidHash = sh;
    assert.equal(sh, refSolidHash, `${arm.name} solid parity mismatch`);
    for (let i = 0; i < WARMUP; i++) inst.exports.kwfex_wbi_dispatch_solid_32(DST_VA, 0, 0x11223344);
    const ts = [];
    for (let i = 0; i < ITERS; i++) {
      const t0 = process.hrtime.bigint();
      inst.exports.kwfex_wbi_dispatch_solid_32(DST_VA, 0, 0x11223344);
      ts.push(Number(process.hrtime.bigint() - t0));
    }
    results.solid_32_fill[arm.name] = summarize(ts);
  }
}

/* Group E Safety Verification: COW_RO stop, code_flag=1<<63 C fallback, unbound tlbValid=0 fallback! */
{
  const eMod = new WebAssembly.Module(readFileSync(eScalarPath));
  const cowPage = (DST_VA + 2n * PAGE_SIZE) & ~PAGE_MASK;
  const hCow = new BenchMockHost({ isMemory64: false, shared: true });
  hCow.mapScattered(DST_VA, BYTES, (p) => (p === cowPage ? { cowRo: true } : {}));
  hCow.mapScattered(SRC_VA, BYTES);
  hCow.writeBytes(DST_VA, dstInit); hCow.writeBytes(SRC_VA, srcInit);
  const iCow = new WebAssembly.Instance(eMod, hCow.imports(false, true));
  const rcCow = iCow.exports.kwfex_e_solid_32(DST_VA, W, H, STRIDE, 0, 0xdeadbeef);
  assert.equal(rcCow, 4, "Group E COW_RO must return 4");
  assert.equal(hCow.writesByPage.get(cowPage) || 0, 0, "Group E COW_RO page must have 0 writes");

  const hCode = new BenchMockHost({ isMemory64: false, shared: true });
  hCode.mapScattered(DST_VA, BYTES, () => ({ codeMarked: true }));
  hCode.mapScattered(SRC_VA, BYTES);
  hCode.writeBytes(DST_VA, dstInit);
  hCode.fillTlb(DST_VA & ~PAGE_MASK, true);
  const iCode = new WebAssembly.Instance(eMod, hCode.imports(false, true));
  hCode.cCalls = 0;
  assert.equal(iCode.exports.kwfex_e_solid_32(DST_VA, 8, 1, 32, 0, 0x11223344), 0);
  assert.ok(hCode.cCalls >= 8, `Group E code_flag=1<<63 MUST route all writes through C slow path (got ${hCode.cCalls})`);

  const hUnb = new BenchMockHost({ isMemory64: false, shared: true });
  hUnb.mapScattered(DST_VA, BYTES);
  hUnb.writeBytes(DST_VA, dstInit);
  hUnb.tlbValid = 0;
  const iUnb = new WebAssembly.Instance(eMod, hUnb.imports(false, true));
  hUnb.cCalls = 0;
  assert.equal(iUnb.exports.kwfex_e_solid_32(DST_VA, 8, 1, 32, 0, 0x55667788), 0);
  assert.ok(hUnb.cCalls >= 8, "Group E unbound tlbValid=0 MUST fall back to C");
}

const rep = {
  schema: "kwfex.wine-win32u-matrix-v8.v2",
  evidenceLabel: "v8_mock_tlb_microbench_only",
  liveLinuxIntegration: false,
  workload: { width: W, height: H, pixels: PIXELS, bytes: BYTES, scatteredGapPages: 1, warmupIters: WARMUP, timedIters: ITERS },
  parityDigests: { blend_8888: refBlendHash, solid_32_fill: refSolidHash },
  groupESafetyChecks: ["warm_0_c_calls", "cow_ro_stop_zero_writes", "code_flag_unmasked_slow_path", "unbound_tlb_valid_0_c_fallback"],
  results,
};
writeFileSync(outJson, `${JSON.stringify(rep, null, 2)}\n`);
const fmtRow = (op) => Object.entries(results[op]).map(([k, v]) => `${k}=${v.medianUs}us`).join(" ");
console.log(`MATRIX_V8_BENCH blend_8888: ${fmtRow("blend_8888")}`);
console.log(`MATRIX_V8_BENCH solid_32:   ${fmtRow("solid_32_fill")}`);
console.log("GROUP_E_SAFETY_OK=1");

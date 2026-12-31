#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * V8/Node micro-timing comparison of Arms C, D0 (no MRU), D2 (2-slot MRU),
 * D4 (4-slot MRU), F_SCALAR (pure private memory 0), and F_SIMD (pure private
 * memory 0 -msimd128) on real unmodified Wine 11.0 (db11d0fe) primitives.c:
 *   - blend_rects_8888 (128x40 scattered noncontiguous 5-page DIB, 5,120 px)
 *   - solid_rects_32   (128x40 fill and=0, 5,120 px)
 *
 * Strictly labeled `v8_mock_tlb_microbench_only` (`liveLinuxIntegration: false`).
 * Tests empirically whether D0 beats D2/D4 on V8 TurboFan and quantifies the
 * gap between per-pixel GuestVA lowering and the Group F private Wasm ceiling!
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const [
  cPath,
  d0Up64Path, d2Up64Path, d4Up64Path,
  d0Up32Path, d2Up32Path, d4Up32Path,
  fScalarPath, fSimdPath,
  outJson,
] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: bench_matrix_v8.mjs <c> <d0_64> <d2_64> <d4_64> <d0_32> <d2_32> <d4_32> <f_scalar> <f_simd> <out.json>");
}

const W = 128, H = 40, STRIDE = 512, BYTES = STRIDE * H; /* 20,480 B = 5 pages (6 w/ 0x800 off) */
const PIXELS = W * H;
const MAGIC = 0x44424c4e;
const PAGE_SIZE = 4096n, PAGE_MASK = 4095n, DTLB_ENTRIES = 16384, DTLB_MASK = 16383n;
const INVALID_TAG = 0xffffffffffffffffn;
const WARMUP = 15, ITERS = 40;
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
    this.pages = new Map();
    this.lastStatus = 0;
    const dv = new DataView(this.memory.buffer);
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbRBase) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbWBase) + i * 16, INVALID_TAG, true);
    }
  }
  mapScattered(startVa, len) {
    const first = startVa & ~PAGE_MASK;
    const last = (startVa + BigInt(len) - 1n) & ~PAGE_MASK;
    for (let p = first; p <= last; p += PAGE_SIZE) {
      this.nextHost += PAGE_SIZE; /* deliberate 1-page gap (noncontiguous!) */
      this.pages.set(p, this.nextHost);
      this.nextHost += PAGE_SIZE;
    }
  }
  writeBytes(va, buf) {
    const u8 = new Uint8Array(this.memory.buffer);
    for (let i = 0; i < buf.length; i++) {
      const cur = va + BigInt(i);
      u8[Number(this.pages.get(cur & ~PAGE_MASK) + (cur & PAGE_MASK))] = buf[i];
    }
  }
  readBytes(va, len) {
    const u8 = new Uint8Array(this.memory.buffer), out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = va + BigInt(i);
      out[i] = u8[Number(this.pages.get(cur & ~PAGE_MASK) + (cur & PAGE_MASK))];
    }
    return out;
  }
  fillTlb(base, wr) {
    const off = this.pages.get(base);
    if (off === undefined) return;
    const vpn = base >> 12n, slot = Number(vpn & DTLB_MASK);
    const dv = new DataView(this.memory.buffer);
    const tBase = Number(wr ? this.tlbWBase : this.tlbRBase) + slot * 16;
    dv.setBigUint64(tBase, vpn, true);
    dv.setBigUint64(tBase + 8, (off - base) & 0xffffffffffffffffn, true);
  }
  _ld(va, n) {
    const u8 = new Uint8Array(this.memory.buffer), buf = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      const cur = BigInt.asUintN(64, BigInt(va)) + BigInt(i);
      const base = cur & ~PAGE_MASK;
      buf[i] = u8[Number(this.pages.get(base) + (cur & PAGE_MASK))];
      this.fillTlb(base, false);
    }
    this.lastStatus = 0;
    return buf;
  }
  _st(va, bytes) {
    const u8 = new Uint8Array(this.memory.buffer);
    for (let i = 0; i < bytes.length; i++) {
      const cur = BigInt.asUintN(64, BigInt(va)) + BigInt(i);
      const base = cur & ~PAGE_MASK;
      u8[Number(this.pages.get(base) + (cur & PAGE_MASK))] = bytes[i];
      this.fillTlb(base, true);
    }
    this.lastStatus = 0;
    return 0;
  }
  imports(isD) {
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
    if (!isD) return { kwfex_guestva: r };
    r.tlb_r_base = () => this.tlbRBase;
    r.tlb_w_base = () => this.tlbWBase;
    r.tlb_valid = () => 1;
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
  { name: "C",             path: cPath,       kind: "gva", isD: false, isMem64: true,  shared: false },
  { name: "D0_UP64_SH",    path: d0Up64Path,  kind: "gva", isD: true,  isMem64: true,  shared: true  },
  { name: "D2_UP64_SH",    path: d2Up64Path,  kind: "gva", isD: true,  isMem64: true,  shared: true  },
  { name: "D4_UP64_SH",    path: d4Up64Path,  kind: "gva", isD: true,  isMem64: true,  shared: true  },
  { name: "D0_UP32_SH",    path: d0Up32Path,  kind: "gva", isD: true,  isMem64: false, shared: true  },
  { name: "D2_UP32_SH",    path: d2Up32Path,  kind: "gva", isD: true,  isMem64: false, shared: true  },
  { name: "D4_UP32_SH",    path: d4Up32Path,  kind: "gva", isD: true,  isMem64: false, shared: true  },
  { name: "F_SCALAR",      path: fScalarPath, kind: "priv" },
  { name: "F_SIMD",        path: fSimdPath,   kind: "priv" },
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
  } else {
    const host = new BenchMockHost({ isMemory64: arm.isMem64, shared: arm.shared });
    host.mapScattered(DST_VA, BYTES); host.mapScattered(SRC_VA, BYTES);
    host.writeBytes(DST_VA, dstInit); host.writeBytes(SRC_VA, srcInit);
    const inst = new WebAssembly.Instance(mod, host.imports(arm.isD));
    populateReq(inst, 1);
    /* Single-call parity check before timing loop. */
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

const rep = {
  schema: "kwfex.wine-win32u-matrix-v8.v1",
  evidenceLabel: "v8_mock_tlb_microbench_only",
  liveLinuxIntegration: false,
  workload: { width: W, height: H, pixels: PIXELS, bytes: BYTES, scatteredGapPages: 1, warmupIters: WARMUP, timedIters: ITERS },
  parityDigests: { blend_8888: refBlendHash, solid_32_fill: refSolidHash },
  results,
};
writeFileSync(outJson, `${JSON.stringify(rep, null, 2)}\n`);
const fmtRow = (op) => Object.entries(results[op]).map(([k, v]) => `${k}=${v.medianUs}us`).join(" ");
console.log(`MATRIX_V8_BENCH blend_8888: ${fmtRow("blend_8888")}`);
console.log(`MATRIX_V8_BENCH solid_32:   ${fmtRow("solid_32_fill")}`);

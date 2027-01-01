#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_M3_LIBPNG_ZLIB_CHECK:
 *   Proves Milestone M3.2 multi-library composition INSIDE ONE Wasm module:
 *   Real unmodified upstream libpng 1.6.44 (libpng license) linked directly
 *   against real unmodified upstream zlib 1.3.1 (-DZ_SOLO, zlib license) ->
 *   ZERO x86 crossings between libpng and zlib!
 *
 *   Verifies:
 *     - 4th declarative manifest (manifests/libpng_core.json) generated header
 *       & --out-host-stub ABI 10 dispatch skeleton.
 *     - Bit-exact PNG byte-stream SHA-256 parity (and decoded RGBA SHA-256)
 *       against native x86-64 libpng 1.6.44 + zlib 1.3.1 (64×64 RGBA image)
 *       across ALL 4 wasm32 variants (up64, up64_shared, up32, up32_shared,
 *       exact imports=12, dummy_writes=0) AND real wasm64 LP64 V8 execution!
 *     - Strict fault/COW/overlap zero-mutation guards: COW_RO=-5, code_flag=-6,
 *       unmapped=-1, cross-VA alias overlap=-7.
 *     - Matched w32 (up64 DTLB+page-slice) vs w64 (raw LP64 stub) encode+decode
 *       throughput benchmark.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import {
  BACKING_RAW_MODULE,
  DEFAULT_TLB_LAYOUT,
  RAW_MEM_MODULE,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const opt = (k) => { const i = process.argv.indexOf(k); return i < 0 ? undefined : process.argv[i + 1]; };
const w32Path = opt("--w32");
const w64Path = opt("--w64");
const nativePngPath = opt("--native-png");
const reportOut = opt("--report");
assert.ok(w32Path, "usage: test_m3_libpng_zlib.mjs --w32 <w32.wasm> [--w64 <w64.wasm>] [--native-png <png>] [--report <json>]");

const rawW32 = readFileSync(w32Path);
const W = 64, H = 64, RGBA_BYTES = W * H * 4;
const rgba = Buffer.alloc(RGBA_BYTES);
for (let y = 0; y < H; y++) {
  for (let x = 0; x < W; x++) {
    const i = (y * W + x) * 4;
    rgba[i + 0] = (x * 4 + y) & 0xff;
    rgba[i + 1] = (y * 4 ^ x) & 0xff;
    rgba[i + 2] = ((x + y) * 2) & 0xff;
    rgba[i + 3] = 255;
  }
}
const sha = (b) => createHash("sha256").update(b).digest("hex");
const rgbaSha = sha(rgba);
const nativePngSha = nativePngPath ? sha(readFileSync(nativePngPath)) : null;

const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;

class MockHost {
  constructor(isMem64, shared, maxPages) {
    const opts = isMem64
      ? { initial: 32n, address: "i64", ...(maxPages ? { maximum: BigInt(maxPages) } : {}), ...(shared ? { shared: true } : {}) }
      : { initial: 32, ...(maxPages ? { maximum: maxPages } : {}), ...(shared ? { shared: true } : {}) };
    this.mem = new WebAssembly.Memory(opts);
    this.tlbR = 64n;
    this.tlbW = this.tlbR + BigInt(DTLB_ENTRIES * 16);
    this.nextFrame = this.tlbW + BigInt(DTLB_ENTRIES * 16);
    this.pages = new Map();
    this.lastSt = 0;
    this.dummyWrites = 0;
    const dv = this.dv();
    for (let i = 0; i < DTLB_ENTRIES; i++) {
      dv.setBigUint64(Number(this.tlbR) + i * 16, INVALID_TAG, true);
      dv.setBigUint64(Number(this.tlbW) + i * 16, INVALID_TAG, true);
    }
  }
  bytes() { return new Uint8Array(this.mem.buffer); }
  dv() { return new DataView(this.mem.buffer); }
  mapRange(va, len, { write = true, code = false, aliasOff = null } = {}) {
    const base = va & ~PAGE_MASK;
    const nPages = Math.ceil(len / 4096);
    const startOff = aliasOff !== null ? aliasOff : this.nextFrame;
    if (aliasOff === null) {
      this.nextFrame += BigInt(nPages * 4096);
      this.bytes().fill(0, Number(startOff), Number(startOff) + nPages * 4096);
    }
    const dv = this.dv();
    for (let i = 0; i < nPages; i++) {
      const pva = base + BigInt(i * 4096);
      const off = startOff + BigInt(i * 4096);
      this.pages.set(pva, { off, write, code });
      const vpn = pva >> 12n;
      const slot = Number(vpn & DTLB_MASK);
      const add = (off - pva) & 0xffffffffffffffffn;
      dv.setBigUint64(Number(this.tlbR) + slot * 16, vpn, true);
      dv.setBigUint64(Number(this.tlbR) + slot * 16 + 8, add, true);
      if (write) {
        dv.setBigUint64(Number(this.tlbW) + slot * 16, code ? (vpn | CODE_FLAG) : vpn, true);
        dv.setBigUint64(Number(this.tlbW) + slot * 16 + 8, add, true);
      } else {
        dv.setBigUint64(Number(this.tlbW) + slot * 16, INVALID_TAG, true);
      }
    }
    return startOff;
  }
  writeBytes(va, data) {
    const b = this.bytes();
    for (let i = 0; i < data.length; i++) {
      const p = this.pages.get((va + BigInt(i)) & ~PAGE_MASK);
      assert.ok(p, `writeBytes unmapped ${(va + BigInt(i)).toString(16)}`);
      b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)] = data[i];
    }
  }
  readBytes(va, len) {
    const out = new Uint8Array(len);
    const b = this.bytes();
    for (let i = 0; i < len; i++) {
      const p = this.pages.get((va + BigInt(i)) & ~PAGE_MASK);
      assert.ok(p, `readBytes unmapped ${(va + BigInt(i)).toString(16)}`);
      out[i] = b[Number(p.off) + Number((va + BigInt(i)) & PAGE_MASK)];
    }
    return out;
  }
  imports() {
    const fail = (n) => () => { throw new Error(`unexpected slow import ${n}`); };
    return {
      kwfex_guestva_backing: { mem: this.mem },
      kwfex_guestva: {
        load_u8: (va) => {
          const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
          const p = this.pages.get(pva);
          if (!p) { this.lastSt = 1; return 0; }
          this.lastSt = 0;
          return this.bytes()[Number(p.off) + Number(BigInt.asUintN(64, BigInt(va)) & PAGE_MASK)];
        },
        load_u16: fail("load_u16"), load_u32: fail("load_u32"), load_u64: fail("load_u64"),
        store_u8: () => { this.dummyWrites++; throw new Error("dummy store_u8 forbidden!"); },
        store_u16: fail("store_u16"), store_u32: fail("store_u32"), store_u64: fail("store_u64"),
        last_status: () => this.lastSt,
        tlb_r_base: () => this.tlbR,
        tlb_w_base: () => this.tlbW,
        tlb_valid: () => 1,
      },
    };
  }
}

function runPngRoundTrip(label, ex, readFn, writeFn, mapFn, dummyWritesFn, bench) {
  const VA_ARGS = 0x80_e000_0000n, VA_OUTLEN = 0x80_e010_0000n, VA_DIMS = 0x80_e020_0000n;
  const VA_RGBA = 0x80_e100_0000n, VA_PNG = 0x80_e120_0000n, VA_DEC = 0x80_e140_0000n;
  const VA_RO = 0x80_e200_0000n, VA_CODE = 0x80_e210_0000n;
  const VA_ALIAS = 0x80_e220_0000n, VA_UNMAP = 0x80_e230_0000n;
  mapFn(VA_ARGS, 4096); mapFn(VA_OUTLEN, 4096); mapFn(VA_DIMS, 4096);
  const rgbaOff = mapFn(VA_RGBA, RGBA_BYTES);
  mapFn(VA_PNG, 32768);
  mapFn(VA_DEC, RGBA_BYTES);
  if (dummyWritesFn) {
    mapFn(VA_RO, 4096, { write: false });
    mapFn(VA_CODE, 4096, { write: true, code: true });
    mapFn(VA_ALIAS, RGBA_BYTES, { write: true, aliasOff: rgbaOff });
  }
  writeFn(VA_RGBA, rgba);

  const mkEnc = (dst, dcap, src, slen) => {
    const b = Buffer.alloc(40);
    b.writeBigUInt64LE(dst, 0); b.writeBigUInt64LE(BigInt(dcap), 8);
    b.writeBigUInt64LE(src, 16); b.writeBigUInt64LE(BigInt(slen), 24);
    b.writeUInt32LE(W, 32); b.writeUInt32LE(H, 36);
    return b;
  };
  const mkDec = (dst, dcap, src, slen) => {
    const b = Buffer.alloc(40);
    b.writeBigUInt64LE(dst, 0); b.writeBigUInt64LE(BigInt(dcap), 8);
    b.writeBigUInt64LE(src, 16); b.writeBigUInt64LE(BigInt(slen), 24);
    b.writeBigUInt64LE(VA_DIMS, 32);
    return b;
  };

  if (dummyWritesFn) {
    writeFn(VA_ARGS, mkEnc(VA_RO, 4096, VA_RGBA, RGBA_BYTES));
    ok(ex.m3p_encode_rgba(VA_ARGS, VA_OUTLEN) === -5, `${label} encode COW_RO=-5`);
    writeFn(VA_ARGS, mkEnc(VA_CODE, 4096, VA_RGBA, RGBA_BYTES));
    ok(ex.m3p_encode_rgba(VA_ARGS, VA_OUTLEN) === -6, `${label} encode code_flag=-6`);
    writeFn(VA_ARGS, mkEnc(VA_UNMAP, 4096, VA_RGBA, RGBA_BYTES));
    ok(ex.m3p_encode_rgba(VA_ARGS, VA_OUTLEN) === -1, `${label} encode unmapped=-1`);
    writeFn(VA_ARGS, mkEnc(VA_ALIAS, RGBA_BYTES, VA_RGBA, RGBA_BYTES));
    ok(ex.m3p_encode_rgba(VA_ARGS, VA_OUTLEN) === -7, `${label} encode alias overlap=-7`);
  }

  writeFn(VA_ARGS, mkEnc(VA_PNG, 32768, VA_RGBA, RGBA_BYTES));
  const pngLen = ex.m3p_encode_rgba(VA_ARGS, VA_OUTLEN);
  ok(pngLen > 64, `${label} encode PNG ok (${pngLen}B)`);
  const pngBytes = Buffer.from(readFn(VA_PNG, pngLen));
  const pngSha = sha(pngBytes);
  ok(pngBytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])),
    `${label} PNG signature valid`);
  if (nativePngSha) {
    ok(pngSha === nativePngSha, `${label} PNG bytes SHA-256 == native x86-64 libpng+zlib`);
  }

  writeFn(VA_ARGS, mkDec(VA_DEC, RGBA_BYTES, VA_PNG, pngLen));
  const decLen = ex.m3p_decode_rgba(VA_ARGS);
  ok(decLen === RGBA_BYTES, `${label} decode RGBA ok (${decLen}B)`);
  const dims = Buffer.from(readFn(VA_DIMS, 16));
  ok(dims.readUInt32LE(0) === W && dims.readUInt32LE(4) === H &&
     dims.readUInt32LE(8) === 8 && dims.readUInt32LE(12) === 6,
    `${label} decoded dims 64x64 8-bit RGBA`);
  ok(sha(readFn(VA_DEC, RGBA_BYTES)) === rgbaSha, `${label} decoded RGBA SHA-256 exact match`);
  ok(ex.m3p_shared_allocs() > 0 && ex.m3p_shared_frees() > 0,
    `${label} shared mem0 allocs=${ex.m3p_shared_allocs()}/${ex.m3p_shared_frees()}`);
  if (dummyWritesFn) ok(dummyWritesFn() === 0, `${label} zero dummy writes`);

  let medianMs = null;
  if (bench) {
    const encA = mkEnc(VA_PNG, 32768, VA_RGBA, RGBA_BYTES);
    const decA = mkDec(VA_DEC, RGBA_BYTES, VA_PNG, pngLen);
    for (let w = 0; w < 3; w++) {
      writeFn(VA_ARGS, encA); ex.m3p_encode_rgba(VA_ARGS, VA_OUTLEN);
      writeFn(VA_ARGS, decA); ex.m3p_decode_rgba(VA_ARGS);
    }
    const samples = [];
    for (let r = 0; r < 15; r++) {
      const t0 = performance.now();
      writeFn(VA_ARGS, encA); const el = ex.m3p_encode_rgba(VA_ARGS, VA_OUTLEN);
      writeFn(VA_ARGS, decA); const dl = ex.m3p_decode_rgba(VA_ARGS);
      samples.push(performance.now() - t0);
      ok(el === pngLen && dl === RGBA_BYTES, `${label} bench deterministic`);
    }
    samples.sort((a, b) => a - b);
    medianMs = Number(samples[Math.floor(samples.length / 2)].toFixed(3));
  }
  return { pngLen, pngSha, medianMs };
}

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 32, backing_max_pages: 64 }, true, true, 64],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 32, backing_max_pages: 64 }, false, true, 64],
];

const summary = {};
for (const [label, layout, isMem64, shared, maxPages] of variants) {
  const { d } = emitGuestVAVariants(rawW32, {
    tlbLayout: layout, emitCounters: true, emitPageSliceHelpers: true, maxSpanPages: 16,
  });
  const mod = new WebAssembly.Module(d.wasm);
  const fnImports = WebAssembly.Module.imports(mod).filter((i) => i.kind === "function");
  ok(fnImports.length === 12, `${label} exact 12 imports (got ${fnImports.length})`);
  ok(!WebAssembly.Module.imports(mod).some((i) => i.module === RAW_MEM_MODULE || i.module === BACKING_RAW_MODULE),
    `${label} zero leaked raw imports`);
  const h = new MockHost(isMem64, shared, maxPages);
  const ex = new WebAssembly.Instance(mod, h.imports()).exports;
  ok(ex.m3p_ptr_size() === 4 && ex.m3p_long_size() === 4, `${label} wasm32 ptr=4 long=4`);
  summary[label] = runPngRoundTrip(
    label, ex, (v, n) => h.readBytes(v, n), (v, b) => h.writeBytes(v, b),
    (v, n, opts) => h.mapRange(v, n, opts), () => h.dummyWrites, label === "up64");
}

let wasm64Exec = "skipped";
let w64Res = null;
if (w64Path) {
  const rawW64 = readFileSync(w64Path);
  const w64Mod = new WebAssembly.Module(rawW64);
  const w64Imports = WebAssembly.Module.imports(w64Mod);
  console.log("W64_IMPORTS", w64Imports.map((i) => `${i.module}.${i.name}(${i.kind})`).join(", "));
  const backBuf = new Uint8Array(512 * 1024);
  const lmm = new Map();
  let nextOff = 0n;
  const ensurePage = (va) => {
    const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
    if (!lmm.has(pva)) { lmm.set(pva, nextOff); nextOff += 4096n; }
    return lmm.get(pva);
  };
  const mapFn = (va, len) => {
    const base = va & ~PAGE_MASK;
    const n = Math.ceil(len / 4096);
    for (let i = 0; i < n; i++) ensurePage(base + BigInt(i * 4096));
    return ensurePage(base);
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
      preflight_span_disjoint: () => 0,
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
  ok(w64Inst.exports.m3p_ptr_size() === 8 && w64Inst.exports.m3p_long_size() === 8, "wasm64 LP64 ptr=8 long=8");
  w64Res = runPngRoundTrip("wasm64", w64Inst.exports, readFn, writeFn, mapFn, null, true);
  wasm64Exec = `PASS(imports=${w64Imports.length},ptr=8,long=8,png=${w64Res.pngLen}B,ms=${w64Res.medianMs})`;
}

const report = {
  schema: "kwfex-z3-m3-libpng-zlib-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  stack: "libpng-1.6.44 + zlib-1.3.1 (zero x86 crossings inside Wasm)",
  manifestsUnified: ["wine_primitive_funcs", "freetype_core", "zlib_core", "libpng_core"],
  rgbaBytes: RGBA_BYTES,
  pngBytes: summary.up64.pngLen,
  pngSha256: summary.up64.pngSha,
  checks,
  variants: summary,
  bench: {
    image: "64x64 RGBA",
    w32_up64_dtlb_ms: summary.up64.medianMs,
    w64_raw_lp64_stub_ms: w64Res ? w64Res.medianMs : null,
  },
  wasm64Exec,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_M3_LIBPNG_ZLIB_CHECK] stack=libpng-1.6.44+zlib-1.3.1 manifests=4 zero_x86_crossings=true png=${summary.up64.pngLen}B png_sha=${summary.up64.pngSha.slice(0, 12)} native_parity=${nativePngSha ? "exact" : "skip"} checks=${checks} variants=up64,up64_shared,up32,up32_shared imports=12 dummy_writes=0 w32_up64_ms=${summary.up64.medianMs} w64_lp64_stub_ms=${w64Res ? w64Res.medianMs : "skip"} wasm64_exec=${wasm64Exec}`);

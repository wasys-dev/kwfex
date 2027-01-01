#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_M3_ZLIB_REAL_CHECK:
 *   End-to-end verification of REAL unmodified upstream zlib 1.3.1 (-DZ_SOLO,
 *   zlib license, zero GPL) linked with generated gen_zlib_core.hpp across:
 *     1. All 4 wasm32 variants (up64, up64_shared, up32, up32_shared,
 *        exact imports=12, dummy_writes=0)
 *     2. REAL wasm64 LP64 V8 execution (sizeof(void*)==8, long==8, z_stream==112)
 *
 *   Verifies:
 *     - True multi-chunk streaming deflate(Z_DEFAULT_COMPRESSION=6) on real
 *       64 KiB DejaVuSans.ttf slice (16 KiB chunks) -> node:zlib.inflateSync()
 *       matches bit-for-bit (SHA-256).
 *     - True multi-chunk streaming inflate() on node:zlib.deflateSync(level=6)
 *       -> matches original 64 KiB DejaVuSans.ttf slice bit-for-bit (SHA-256).
 *     - Opaque z_stream.state strictly in mem0 (gen>>32, zero mem0 ptr escape).
 *     - Strict fault/COW/overlap zero-mutation guards: COW_RO=-5, code_flag=-6,
 *       unmapped=-1, cross-VA alias overlap=-7, post-End UAF=-2.
 *     - Matched w32 (up64 DTLB+page-slice) vs w64 (raw LP64 stub) throughput
 *       benchmark on 64 KiB DejaVuSans.ttf slice.
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { deflateSync, inflateSync } from "node:zlib";
import {
  BACKING_RAW_MODULE,
  DEFAULT_TLB_LAYOUT,
  RAW_MEM_MODULE,
  emitGuestVAVariants,
} from "./guestva_inline_emitter.mjs";

const opt = (k) => { const i = process.argv.indexOf(k); return i < 0 ? undefined : process.argv[i + 1]; };
const w32Path = opt("--w32");
const w64Path = opt("--w64");
const fontPath = opt("--font");
const reportOut = opt("--report");
assert.ok(w32Path && fontPath, "usage: test_m3_zlib_real.mjs --w32 <w32.wasm> [--w64 <w64.wasm>] --font <font.ttf> [--report <json>]");

const rawW32 = readFileSync(w32Path);
const slice = readFileSync(fontPath).subarray(0, 65536);
const sliceSha = createHash("sha256").update(slice).digest("hex");
const nodeCompressed = deflateSync(slice, { level: 6 });

const PAGE_MASK = 4095n;
const DTLB_ENTRIES = 16384;
const DTLB_MASK = BigInt(DTLB_ENTRIES - 1);
const INVALID_TAG = 0xffffffffffffffffn;
const CODE_FLAG = 1n << 63n;
const CHUNK = 16384;
const OUT_CAP = 32768;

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

function runStreamingRoundTrip(label, ex, readFn, writeFn, mapFn, dummyWritesFn, bench) {
  const VA_ARGS = 0x80_d000_0000n, VA_STRM = 0x80_d010_0000n;
  const VA_IN = 0x80_d020_0000n, VA_OUT = 0x80_d040_0000n;
  const VA_RO = 0x80_d060_0000n, VA_CODE = 0x80_d070_0000n;
  const VA_ALIAS = 0x80_d080_0000n, VA_UNMAP = 0x80_d090_0000n;
  mapFn(VA_ARGS, 4096); mapFn(VA_STRM, 4096);
  const inOff = mapFn(VA_IN, CHUNK);
  mapFn(VA_OUT, OUT_CAP);
  if (dummyWritesFn) {
    mapFn(VA_RO, 4096, { write: false });
    mapFn(VA_CODE, 4096, { write: true, code: true });
    mapFn(VA_ALIAS, 4096, { write: true, aliasOff: inOff });
  }

  const mkArgs = (h, dst, dcap, src, slen, flush) => {
    const b = Buffer.alloc(56);
    b.writeBigUInt64LE(h, 0); b.writeBigUInt64LE(VA_STRM, 8);
    b.writeBigUInt64LE(dst, 16); b.writeBigUInt64LE(BigInt(dcap), 24);
    b.writeBigUInt64LE(src, 32); b.writeBigUInt64LE(BigInt(slen), 40);
    b.writeInt32LE(flush, 48);
    return b;
  };

  const streamDeflate = (input) => {
    const ia = Buffer.alloc(16); ia.writeBigUInt64LE(VA_STRM, 0); ia.writeInt32LE(-1, 8); // Z_DEFAULT_COMPRESSION
    writeFn(VA_ARGS, ia);
    ok(ex.m3zr_deflate_init(VA_ARGS) === 0, `${label} real deflateInit_ ok`);
    const h = Buffer.from(readFn(VA_STRM + 56n, 8)).readBigUInt64LE(0);
    ok(h > 0xffffffffn, `${label} opaque deflate handle`);
    const parts = [];
    for (let pos = 0; pos < input.length || parts.length === 0; pos += CHUNK) {
      const piece = input.subarray(pos, Math.min(pos + CHUNK, input.length));
      const isLast = pos + piece.length >= input.length;
      writeFn(VA_IN, piece);
      let consumed = 0;
      for (;;) {
        const rem = piece.length - consumed;
        writeFn(VA_ARGS, mkArgs(h, VA_OUT, OUT_CAP, VA_IN + BigInt(consumed), rem, isLast ? 4 : 0));
        const rc = ex.m3zr_deflate_chunk(VA_ARGS);
        ok(rc === 0 || rc === 1, `${label} deflate_chunk rc=${rc}`);
        const strm = Buffer.from(readFn(VA_STRM, 112));
        const availIn = strm.readUInt32LE(8);
        const availOut = strm.readUInt32LE(32);
        const produced = OUT_CAP - availOut;
        if (produced > 0) parts.push(Buffer.from(readFn(VA_OUT, produced)));
        consumed += rem - availIn;
        if (rc === 1 || (!isLast && consumed === piece.length)) break;
      }
    }
    const ea = Buffer.alloc(16); ea.writeBigUInt64LE(h, 0); ea.writeBigUInt64LE(VA_STRM, 8);
    writeFn(VA_ARGS, ea);
    ok(ex.m3zr_deflate_end(VA_ARGS) === 0, `${label} deflateEnd ok`);
    return { out: Buffer.concat(parts), handle: h };
  };

  const streamInflate = (comp) => {
    const ia = Buffer.alloc(8); ia.writeBigUInt64LE(VA_STRM, 0);
    writeFn(VA_ARGS, ia);
    ok(ex.m3zr_inflate_init(VA_ARGS) === 0, `${label} real inflateInit_ ok`);
    const h = Buffer.from(readFn(VA_STRM + 56n, 8)).readBigUInt64LE(0);
    ok(h > 0xffffffffn, `${label} opaque inflate handle`);
    const parts = [];
    let ended = false;
    for (let pos = 0; pos < comp.length && !ended; pos += CHUNK) {
      const piece = comp.subarray(pos, Math.min(pos + CHUNK, comp.length));
      writeFn(VA_IN, piece);
      let consumed = 0;
      for (;;) {
        const rem = piece.length - consumed;
        writeFn(VA_ARGS, mkArgs(h, VA_OUT, OUT_CAP, VA_IN + BigInt(consumed), rem, 0));
        const rc = ex.m3zr_inflate_chunk(VA_ARGS);
        ok(rc === 0 || rc === 1, `${label} inflate_chunk rc=${rc}`);
        const strm = Buffer.from(readFn(VA_STRM, 112));
        const availIn = strm.readUInt32LE(8);
        const availOut = strm.readUInt32LE(32);
        const produced = OUT_CAP - availOut;
        if (produced > 0) parts.push(Buffer.from(readFn(VA_OUT, produced)));
        consumed += rem - availIn;
        if (rc === 1) { ended = true; break; }
        if (consumed === piece.length && availOut > 0) break;
      }
    }
    ok(ended, `${label} inflate reached Z_STREAM_END`);
    const ea = Buffer.alloc(16); ea.writeBigUInt64LE(h, 0); ea.writeBigUInt64LE(VA_STRM, 8);
    writeFn(VA_ARGS, ea);
    ok(ex.m3zr_inflate_end(VA_ARGS) === 0, `${label} inflateEnd ok`);
    return Buffer.concat(parts);
  };

  /* Fault/COW/alias zero-mutation checks */
  if (dummyWritesFn) {
    const ia = Buffer.alloc(16); ia.writeBigUInt64LE(VA_STRM, 0); ia.writeInt32LE(-1, 8);
    writeFn(VA_ARGS, ia);
    ok(ex.m3zr_deflate_init(VA_ARGS) === 0, `${label} fault-check deflateInit_ ok`);
    const fh = Buffer.from(readFn(VA_STRM + 56n, 8)).readBigUInt64LE(0);
    writeFn(VA_IN, slice.subarray(0, 64));
    writeFn(VA_ARGS, mkArgs(fh, VA_RO, 256, VA_IN, 64, 4));
    ok(ex.m3zr_deflate_chunk(VA_ARGS) === -5, `${label} COW_RO=-5`);
    writeFn(VA_ARGS, mkArgs(fh, VA_CODE, 256, VA_IN, 64, 4));
    ok(ex.m3zr_deflate_chunk(VA_ARGS) === -6, `${label} code_flag=-6`);
    writeFn(VA_ARGS, mkArgs(fh, VA_UNMAP, 256, VA_IN, 64, 4));
    ok(ex.m3zr_deflate_chunk(VA_ARGS) === -1, `${label} unmapped=-1`);
    writeFn(VA_ARGS, mkArgs(fh, VA_ALIAS, 256, VA_IN, 64, 4));
    ok(ex.m3zr_deflate_chunk(VA_ARGS) === -7, `${label} cross-VA alias overlap=-7`);
    const ea = Buffer.alloc(16); ea.writeBigUInt64LE(fh, 0); ea.writeBigUInt64LE(VA_STRM, 8);
    writeFn(VA_ARGS, ea);
    ok(ex.m3zr_deflate_end(VA_ARGS) === 0, `${label} fault-check deflateEnd ok`);
    writeFn(VA_ARGS, mkArgs(fh, VA_OUT, 256, VA_IN, 64, 4));
    ok(ex.m3zr_deflate_chunk(VA_ARGS) === -2, `${label} post-deflateEnd UAF=-2`);
  }

  /* 1. Real Wasm zlib 1.3.1 deflate -> node:zlib.inflateSync() */
  const { out: wasmComp } = streamDeflate(slice);
  ok(wasmComp.length < slice.length, `${label} real compression ${slice.length}->${wasmComp.length}B`);
  ok(createHash("sha256").update(inflateSync(wasmComp)).digest("hex") === sliceSha,
    `${label} node:zlib inflateSync(wasm_zlib_1_3_1) SHA-256 exact`);

  /* 2. node:zlib.deflateSync(level=6) -> Real Wasm zlib 1.3.1 inflate */
  const wasmRestored = streamInflate(nodeCompressed);
  ok(createHash("sha256").update(wasmRestored).digest("hex") === sliceSha,
    `${label} wasm_zlib_1_3_1_inflate(node_deflate_L6) SHA-256 exact`);

  ok(ex.m3zr_priv_allocs() > 0 && ex.m3zr_priv_frees() > 0,
    `${label} private mem0 zalloc/zfree used (${ex.m3zr_priv_allocs()}/${ex.m3zr_priv_frees()})`);
  if (dummyWritesFn) ok(dummyWritesFn() === 0, `${label} zero dummy writes`);

  let medianMs = null;
  if (bench) {
    for (let w = 0; w < 2; w++) { streamDeflate(slice); streamInflate(wasmComp); }
    const samples = [];
    for (let r = 0; r < 9; r++) {
      const t0 = performance.now();
      const dRes = streamDeflate(slice);
      streamInflate(dRes.out);
      samples.push(performance.now() - t0);
    }
    samples.sort((a, b) => a - b);
    medianMs = Number(samples[Math.floor(samples.length / 2)].toFixed(3));
  }
  return { compBytes: wasmComp.length, medianMs };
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
  ok(ex.m3zr_ptr_size() === 4 && ex.m3zr_long_size() === 4 && ex.m3zr_zstream_lp64_size() === 112,
    `${label} wasm32 z_stream_lp64==112`);
  summary[label] = runStreamingRoundTrip(
    label, ex, (v, n) => h.readBytes(v, n), (v, b) => h.writeBytes(v, b),
    (v, n, opts) => h.mapRange(v, n, opts), () => h.dummyWrites, label === "up64");
}

let wasm64Exec = "skipped";
let w64Bench = null;
if (w64Path) {
  const rawW64 = readFileSync(w64Path);
  const w64Mod = new WebAssembly.Module(rawW64);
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
  ok(w64Inst.exports.m3zr_ptr_size() === 8 && w64Inst.exports.m3zr_long_size() === 8 &&
     w64Inst.exports.m3zr_zstream_lp64_size() === 112, "wasm64 LP64 ptr=8 long=8 z_stream=112");
  w64Bench = runStreamingRoundTrip("wasm64", w64Inst.exports, readFn, writeFn, mapFn, null, true);
  wasm64Exec = `PASS(ptr=8,long=8,z_stream=112,comp=${w64Bench.compBytes}B,ms=${w64Bench.medianMs})`;
}

const report = {
  schema: "kwfex-z3-m3-zlib-real-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  zlibVersion: "1.3.1",
  inputBytes: slice.length,
  compBytes: summary.up64.compBytes,
  checks,
  variants: summary,
  bench: {
    sliceBytes: slice.length,
    chunkBytes: CHUNK,
    w32_up64_dtlb_ms: summary.up64.medianMs,
    w64_raw_lp64_stub_ms: w64Bench ? w64Bench.medianMs : null,
    note: "round-trip deflate(Z_DEFAULT_COMPRESSION)+inflate; w32 lowered DTLB+page-slice vs w64 raw memory64 JS stub (v8_mock_tlb_only)",
  },
  wasm64Exec,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_M3_ZLIB_REAL_CHECK] zlib=1.3.1 input=${slice.length}B comp=${summary.up64.compBytes}B node_interop=exact checks=${checks} variants=up64,up64_shared,up32,up32_shared imports=12 dummy_writes=0 zero_mem0_escape=true w32_up64_ms=${summary.up64.medianMs} w64_lp64_stub_ms=${w64Bench ? w64Bench.medianMs : "skip"} wasm64_exec=${wasm64Exec}`);

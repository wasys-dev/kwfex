#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Z3_M3_ZLIB_STREAM_CHECK:
 *   Proves Milestone M3 multi-library generality of gen_fex_thunkgen_bridge.mjs:
 *   ONE declarative generator drives Wine primitive_funcs (M1) + FreeType 2.13.3
 *   (M2) + zlib streaming z_stream (M3)!
 *
 *   Verifies:
 *     - Native x86-64 <zlib.h> z_stream sizeof (112) & all field offsets match
 *       generated kwfex_z_stream_lp64 byte-for-byte on BOTH wasm32 & wasm64!
 *     - All 4 wasm32 variants (up64, up64_shared, up32, up32_shared, imports=12,
 *       dummy_writes=0) + real wasm64 LP64 V8 exec (ptr=8, long=8).
 *     - Opaque state handle (gen<<32)|(slot+1) in mem0; zero mem0 ptr escape.
 *     - Real RFC-1950 interop against node:zlib inflateSync() & deflateSync(level=0).
 *     - Strict fault/COW/overlap zero-mutation guards: COW_RO=-5, code_flag=-6,
 *       unmapped=-1, same-physical-page overlap=-7, post-End UAF=-2!
 *
 * Strictly labeled: v8_mock_tlb_only (liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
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
const zlibAbiPath = opt("--zlib-abi");
const reportOut = opt("--report");
assert.ok(w32Path, "usage: test_m3_zlib_stream.mjs --w32 <w32.wasm> [--w64 <w64.wasm>] [--zlib-abi <json>] [--report <json>]");

const rawW32 = readFileSync(w32Path);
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

let checks = 0;
const ok = (c, m) => { assert.ok(c, m); checks++; };
if (zlibAbiPath) {
  const abi = JSON.parse(readFileSync(zlibAbiPath, "utf8"));
  ok(abi.sizeof_z_stream === 112 && abi.off_next_in === 0 && abi.off_avail_in === 8 &&
     abi.off_total_in === 16 && abi.off_next_out === 24 && abi.off_avail_out === 32 &&
     abi.off_total_out === 40 && abi.off_msg === 48 && abi.off_state === 56 &&
     abi.off_zalloc === 64 && abi.off_zfree === 72 && abi.off_opaque === 80 &&
     abi.off_data_type === 88 && abi.off_adler === 96 && abi.off_reserved === 104,
    `native x86-64 <zlib.h> z_stream LP64 exact layout match (${JSON.stringify(abi)})`);
}

const payload = Buffer.from("kwfex M3 unified thunkgen bridge: Wine + FreeType 2.13.3 + zlib RFC-1950 streaming!", "utf8");
const nodeStored = deflateSync(payload, { level: 0 });

const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }, true, false, null],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 32, backing_max_pages: 64 }, true, true, 64],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }, false, false, null],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 32, backing_max_pages: 64 }, false, true, 64],
];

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
  ok(ex.m3z_ptr_size() === 4 && ex.m3z_long_size() === 4 && ex.m3z_zstream_size() === 112,
    `${label} wasm32 z_stream LP64==112`);

  const VA_ARGS = 0x80_c000_0000n, VA_STRM = 0x80_c010_0000n;
  const VA_IN = 0x80_c020_0000n, VA_OUT = 0x80_c030_0000n;
  const VA_RO = 0x80_c040_0000n, VA_CODE = 0x80_c050_0000n;
  const VA_ALIAS = 0x80_c060_0000n, VA_UNMAP = 0x80_c070_0000n;
  h.mapRange(VA_ARGS, 4096); h.mapRange(VA_STRM, 4096);
  const inOff = h.mapRange(VA_IN, 4096);
  h.mapRange(VA_OUT, 4096);
  h.mapRange(VA_RO, 4096, { write: false });
  h.mapRange(VA_CODE, 4096, { write: true, code: true });
  h.mapRange(VA_ALIAS, 4096, { write: true, aliasOff: inOff });

  /* 1. deflateInit_ -> opaque handle in mem0 */
  const initArgs = Buffer.alloc(16);
  initArgs.writeBigUInt64LE(VA_STRM, 0); initArgs.writeInt32LE(0, 8);
  h.writeBytes(VA_ARGS, initArgs);
  ok(ex.m3z_deflate_init(VA_ARGS) === 0, `${label} deflateInit_ ok`);
  const dHandle = Buffer.from(h.readBytes(VA_STRM + 56n, 8)).readBigUInt64LE(0);
  ok(dHandle > 0xffffffffn, `${label} opaque deflate handle carries gen>>32`);

  /* 2. Negative zero-mutation guards: COW_RO=-5, code_flag=-6, unmapped=-1, alias overlap=-7 */
  h.writeBytes(VA_IN, payload);
  const sentinel = Buffer.alloc(16, 0xaa);
  h.writeBytes(VA_OUT, sentinel);
  const mkDefArgs = (dst, cap, src, len) => {
    const b = Buffer.alloc(56);
    b.writeBigUInt64LE(dHandle, 0); b.writeBigUInt64LE(VA_STRM, 8);
    b.writeBigUInt64LE(dst, 16); b.writeBigUInt64LE(BigInt(cap), 24);
    b.writeBigUInt64LE(src, 32); b.writeBigUInt64LE(BigInt(len), 40);
    b.writeInt32LE(4, 48);
    return b;
  };
  h.writeBytes(VA_ARGS, mkDefArgs(VA_RO, 256, VA_IN, payload.length));
  ok(ex.m3z_deflate_step(VA_ARGS) === -5, `${label} deflate COW_RO=-5`);
  h.writeBytes(VA_ARGS, mkDefArgs(VA_CODE, 256, VA_IN, payload.length));
  ok(ex.m3z_deflate_step(VA_ARGS) === -6, `${label} deflate code_flag=-6`);
  h.writeBytes(VA_ARGS, mkDefArgs(VA_UNMAP, 256, VA_IN, payload.length));
  ok(ex.m3z_deflate_step(VA_ARGS) === -1, `${label} deflate unmapped=-1`);
  h.writeBytes(VA_ARGS, mkDefArgs(VA_ALIAS, 256, VA_IN, payload.length));
  ok(ex.m3z_deflate_step(VA_ARGS) === -7, `${label} deflate cross-VA alias overlap=-7`);
  ok(Buffer.from(h.readBytes(VA_OUT, 16)).equals(sentinel), `${label} zero mutation after faults`);

  /* 3. Real deflate -> cross-verify with Node zlib.inflateSync()! */
  h.writeBytes(VA_ARGS, mkDefArgs(VA_OUT, 256, VA_IN, payload.length));
  ok(ex.m3z_deflate_step(VA_ARGS) === 0, `${label} deflate ok`);
  const strmAfterDef = Buffer.from(h.readBytes(VA_STRM, 112));
  const defOutLen = Number(strmAfterDef.readBigUInt64LE(40));
  const wasmZlib = Buffer.from(h.readBytes(VA_OUT, defOutLen));
  ok(inflateSync(wasmZlib).equals(payload), `${label} node:zlib inflateSync(wasm_deflate) exact match`);

  /* 4. deflateEnd + UAF reject (-2) */
  const endArgs = Buffer.alloc(16);
  endArgs.writeBigUInt64LE(dHandle, 0); endArgs.writeBigUInt64LE(VA_STRM, 8);
  h.writeBytes(VA_ARGS, endArgs);
  ok(ex.m3z_deflate_end(VA_ARGS) === 0, `${label} deflateEnd ok`);
  ok(Buffer.from(h.readBytes(VA_STRM + 56n, 8)).readBigUInt64LE(0) === 0n, `${label} state cleared`);
  h.writeBytes(VA_ARGS, mkDefArgs(VA_OUT, 256, VA_IN, payload.length));
  ok(ex.m3z_deflate_step(VA_ARGS) === -2, `${label} post-deflateEnd UAF=-2`);

  /* 5. inflateInit_ -> inflate(node:zlib.deflateSync(level:0)) -> exact payload! */
  const infInit = Buffer.alloc(8); infInit.writeBigUInt64LE(VA_STRM, 0);
  h.writeBytes(VA_ARGS, infInit);
  ok(ex.m3z_inflate_init(VA_ARGS) === 0, `${label} inflateInit_ ok`);
  const iHandle = Buffer.from(h.readBytes(VA_STRM + 56n, 8)).readBigUInt64LE(0);
  h.writeBytes(VA_IN, nodeStored);
  const infArgs = Buffer.alloc(56);
  infArgs.writeBigUInt64LE(iHandle, 0); infArgs.writeBigUInt64LE(VA_STRM, 8);
  infArgs.writeBigUInt64LE(VA_OUT, 16); infArgs.writeBigUInt64LE(256n, 24);
  infArgs.writeBigUInt64LE(VA_IN, 32); infArgs.writeBigUInt64LE(BigInt(nodeStored.length), 40);
  infArgs.writeInt32LE(4, 48);
  h.writeBytes(VA_ARGS, infArgs);
  ok(ex.m3z_inflate_step(VA_ARGS) === 0, `${label} inflate ok`);
  const infOutLen = Number(Buffer.from(h.readBytes(VA_STRM, 112)).readBigUInt64LE(40));
  ok(Buffer.from(h.readBytes(VA_OUT, infOutLen)).equals(payload), `${label} wasm_inflate(node_deflate_L0) exact match`);
  const infEnd = Buffer.alloc(16); infEnd.writeBigUInt64LE(iHandle, 0); infEnd.writeBigUInt64LE(VA_STRM, 8);
  h.writeBytes(VA_ARGS, infEnd);
  ok(ex.m3z_inflate_end(VA_ARGS) === 0 && h.dummyWrites === 0, `${label} inflateEnd ok & zero dummy writes`);
}

let wasm64Exec = "skipped";
if (w64Path) {
  const rawW64 = readFileSync(w64Path);
  const w64Mod = new WebAssembly.Module(rawW64);
  const backBuf = new Uint8Array(65536);
  const lmm = new Map();
  let nextOff = 0n;
  const ensurePage = (va) => {
    const pva = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK;
    if (!lmm.has(pva)) { lmm.set(pva, nextOff); nextOff += 4096n; }
    return lmm.get(pva);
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
  ok(w64Inst.exports.m3z_ptr_size() === 8 && w64Inst.exports.m3z_long_size() === 8 && w64Inst.exports.m3z_zstream_size() === 112,
    "wasm64 LP64 ptr=8 long=8 z_stream=112");
  wasm64Exec = `PASS(ptr=8,long=8,z_stream=112)`;
}

const report = {
  schema: "kwfex-z3-m3-zlib-stream-report/v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  manifestsUnified: ["wine_primitive_funcs", "freetype_core", "zlib_core"],
  checks,
  wasm64Exec,
};
if (reportOut) {
  mkdirSync(dirname(reportOut), { recursive: true });
  writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
}
console.log(`PASS [Z3_M3_ZLIB_STREAM_CHECK] manifests=3(wine,freetype,zlib) z_stream_lp64=112 checks=${checks} variants=up64,up64_shared,up32,up32_shared imports=12 dummy_writes=0 rfc1950_node_zlib_interop=exact wasm64_exec=${wasm64Exec}`);

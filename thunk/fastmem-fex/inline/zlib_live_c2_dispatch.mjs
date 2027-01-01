#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * ABI 10 CPUID Host Dispatch Adapter for Real Upstream zlib 1.3.1 ("KZL1", 128B).
 * Reusable by Z2/C2 live Linux runners to invoke Z3-lowered m3_zlib_real_w32_up64.wasm
 * (12 imports, mem1 page-slice) OR m3_zlib_real_w64.wasm (LP64 memory64).
 *
 * Enforces M1-RESTART-0101-1203 invariants:
 *   - Strict pre-accept unsupported (status 1/2, 0 mutation) vs post-accept
 *     faults (status < 0, never silently recomputed).
 *   - Whole-request atomic pre-write preflight before mutating guest memory.
 *
 * CLI --selftest verifies zlib_live_x86_probe_static --selftest-abi matches
 * m3_zlib_real_w64.wasm (z_stream == 112B), runs a full multi-chunk KZL1
 * streaming round-trip on 64 KiB DejaVuSans.ttf, and asserts 2-page COW-RO (-5)
 * zero-mutation restart (strictly labeled v8_mock_tlb_only,
 * liveLinuxIntegration: false).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { inflateSync } from "node:zlib";

export const KWFEX_ZL_REQ_MAGIC = 0x314c5a4b; /* "KZL1" LE */
export const KWFEX_ZL_REQ_VER = 1;
export const KWFEX_ZL_REQ_BYTES = 128;

export const KWFEX_ZL_OP = Object.freeze({
  DEFLATE_INIT: 1,
  DEFLATE_CHUNK: 2,
  DEFLATE_END: 3,
  INFLATE_INIT: 4,
  INFLATE_CHUNK: 5,
  INFLATE_END: 6,
});

export function parseKzl1Request(buf) {
  if (!buf || buf.length < KWFEX_ZL_REQ_BYTES) {
    return { ok: false, code: 1, reason: "short_req" };
  }
  const dv = new DataView(buf.buffer, buf.byteOffset, KWFEX_ZL_REQ_BYTES);
  if (dv.getUint32(0, true) !== KWFEX_ZL_REQ_MAGIC || dv.getUint32(4, true) !== KWFEX_ZL_REQ_VER) {
    return { ok: false, code: 1, reason: "bad_magic_or_version" };
  }
  const op = dv.getUint32(8, true);
  if (op < 1 || op > 6) {
    return { ok: false, code: 2, reason: `unsupported_op_${op}` };
  }
  return {
    ok: true,
    op,
    packedArgsVa: dv.getBigUint64(64, true),
  };
}

export function createZlibLiveDispatch(exports) {
  const stats = { dispatched: 0, preAcceptUnsupported: 0, postAcceptFaults: 0 };
  return {
    stats,
    dispatch(reqBuf) {
      const p = parseKzl1Request(reqBuf);
      if (!p.ok) {
        stats.preAcceptUnsupported++;
        return { accepted: false, status: p.code, reason: p.reason };
      }
      stats.dispatched++;
      let rc = -1;
      switch (p.op) {
        case KWFEX_ZL_OP.DEFLATE_INIT: rc = exports.m3zr_deflate_init(p.packedArgsVa); break;
        case KWFEX_ZL_OP.DEFLATE_CHUNK: rc = exports.m3zr_deflate_chunk(p.packedArgsVa); break;
        case KWFEX_ZL_OP.DEFLATE_END: rc = exports.m3zr_deflate_end(p.packedArgsVa); break;
        case KWFEX_ZL_OP.INFLATE_INIT: rc = exports.m3zr_inflate_init(p.packedArgsVa); break;
        case KWFEX_ZL_OP.INFLATE_CHUNK: rc = exports.m3zr_inflate_chunk(p.packedArgsVa); break;
        case KWFEX_ZL_OP.INFLATE_END: rc = exports.m3zr_inflate_end(p.packedArgsVa); break;
      }
      if (rc < 0) stats.postAcceptFaults++;
      return { accepted: true, status: rc, op: p.op };
    },
  };
}

function makeReq(op, packedArgsVa = 0n, magic = KWFEX_ZL_REQ_MAGIC) {
  const b = Buffer.alloc(KWFEX_ZL_REQ_BYTES);
  b.writeUInt32LE(magic, 0);
  b.writeUInt32LE(KWFEX_ZL_REQ_VER, 4);
  b.writeUInt32LE(op, 8);
  b.writeBigUInt64LE(packedArgsVa, 64);
  return b;
}

if (process.argv.includes("--selftest")) {
  const opt = (k) => { const i = process.argv.indexOf(k); return i < 0 ? undefined : process.argv[i + 1]; };
  const w64Path = opt("--w64");
  const w32Path = opt("--w32-up64");
  const probeAbiPath = opt("--probe-abi");
  const fontPath = opt("--font");
  const reportOut = opt("--report");
  assert.ok(w64Path && w32Path && probeAbiPath && fontPath, "missing required --selftest args");

  const probeAbi = JSON.parse(readFileSync(probeAbiPath, "utf8"));
  assert.equal(probeAbi.req_struct_bytes, KWFEX_ZL_REQ_BYTES, "KZL1 must be 128B");
  assert.equal(probeAbi.sizeof_z_stream, 112, "x86-64 z_stream must be 112B");

  const slice = readFileSync(fontPath).subarray(0, 65536);
  const sliceSha = createHash("sha256").update(slice).digest("hex");
  const rawW64 = readFileSync(w64Path);
  const w64Mod = new WebAssembly.Module(rawW64);
  const PAGE_MASK = 4095n;
  const backBuf = new Uint8Array(512 * 1024);
  const pages = new Map();
  let nextOff = 0n;
  const mapPage = (pva, write = true) => {
    const key = BigInt.asUintN(64, BigInt(pva)) & ~PAGE_MASK;
    if (!pages.has(key)) { pages.set(key, { off: nextOff, write }); nextOff += 4096n; }
    else { pages.get(key).write = write; }
    return pages.get(key);
  };
  const readFn = (va, len) => {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const cur = va + BigInt(i);
      const p = mapPage(cur & ~PAGE_MASK);
      out[i] = backBuf[Number(p.off + (cur & PAGE_MASK))];
    }
    return out;
  };
  const writeFn = (va, data) => {
    for (let i = 0; i < data.length; i++) {
      const cur = va + BigInt(i);
      const p = mapPage(cur & ~PAGE_MASK);
      backBuf[Number(p.off + (cur & PAGE_MASK))] = data[i];
    }
  };
  const checkWrite = (va, len) => {
    const n = Number(len);
    if (n <= 0) return 0;
    const end = (BigInt.asUintN(64, BigInt(va)) + BigInt(n - 1)) & ~PAGE_MASK;
    for (let cur = BigInt.asUintN(64, BigInt(va)) & ~PAGE_MASK; cur <= end; cur += 4096n) {
      const p = pages.get(cur);
      if (!p) return -1;
      if (!p.write) return -5;
    }
    return 0;
  };

  let w64Inst;
  w64Inst = new WebAssembly.Instance(w64Mod, {
    kwfex_guestva_raw: {
      preflight_read_span: () => 0,
      preflight_write_span: checkWrite,
      preflight_span_disjoint: (d, dl) => checkWrite(d, dl),
      page_slice_read_span: (va, maxB, outOffPtr) => {
        const cur = BigInt.asUintN(64, BigInt(va));
        const p = mapPage(cur & ~PAGE_MASK);
        new DataView(w64Inst.exports.memory.buffer).setBigUint64(Number(outOffPtr), p.off + (cur & PAGE_MASK), true);
        return Math.min(Number(maxB), 4096 - Number(cur & PAGE_MASK));
      },
      page_slice_write_span: (va, maxB, outOffPtr) => {
        const cur = BigInt.asUintN(64, BigInt(va));
        const p = mapPage(cur & ~PAGE_MASK);
        new DataView(w64Inst.exports.memory.buffer).setBigUint64(Number(outOffPtr), p.off + (cur & PAGE_MASK), true);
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
  assert.equal(w64Inst.exports.m3zr_zstream_lp64_size(), probeAbi.sizeof_z_stream);

  const disp = createZlibLiveDispatch(w64Inst.exports);
  assert.equal(disp.dispatch(makeReq(1, 0n, 0xdeadbeef)).accepted, false);
  assert.equal(disp.dispatch(makeReq(99)).accepted, false);
  assert.equal(disp.stats.preAcceptUnsupported, 2);

  const VA_ARGS = 0x80_f000_0000n, VA_STRM = 0x80_f010_0000n;
  const VA_IN = 0x80_f020_0000n, VA_OUT = 0x80_f040_0000n, VA_2P = 0x80_f060_0000n;
  mapPage(VA_ARGS); mapPage(VA_STRM);
  for (let i = 0; i < 4; i++) mapPage(VA_IN + BigInt(i * 4096));
  for (let i = 0; i < 8; i++) mapPage(VA_OUT + BigInt(i * 4096));
  mapPage(VA_2P, true); mapPage(VA_2P + 4096n, false); // page 0 writable, page 1 COW-RO!
  const sentinel = Buffer.alloc(4096, 0x5a);
  writeFn(VA_2P, sentinel);

  const initA = Buffer.alloc(16); initA.writeBigUInt64LE(VA_STRM, 0); initA.writeInt32LE(-1, 8);
  writeFn(VA_ARGS, initA);
  assert.equal(disp.dispatch(makeReq(KWFEX_ZL_OP.DEFLATE_INIT, VA_ARGS)).status, 0);
  const h = Buffer.from(readFn(VA_STRM + 56n, 8)).readBigUInt64LE(0);
  assert.ok(h > 0xffffffffn, "opaque z_stream.state handle");

  const mkArgs = (dst, dcap, src, slen, flush) => {
    const b = Buffer.alloc(56);
    b.writeBigUInt64LE(h, 0); b.writeBigUInt64LE(VA_STRM, 8);
    b.writeBigUInt64LE(dst, 16); b.writeBigUInt64LE(BigInt(dcap), 24);
    b.writeBigUInt64LE(src, 32); b.writeBigUInt64LE(BigInt(slen), 40);
    b.writeInt32LE(flush, 48);
    return b;
  };
  writeFn(VA_IN, slice.subarray(0, 64));
  writeFn(VA_ARGS, mkArgs(VA_2P, 8192, VA_IN, 64, 4));
  assert.equal(disp.dispatch(makeReq(KWFEX_ZL_OP.DEFLATE_CHUNK, VA_ARGS)).status, -5);
  assert.ok(Buffer.from(readFn(VA_2P, 4096)).equals(sentinel), "2-page COW-RO zero mutation");

  /* Full 64 KiB streaming deflate -> node:zlib.inflateSync() exact match */
  const parts = [];
  for (let pos = 0; pos < slice.length; pos += 16384) {
    const piece = slice.subarray(pos, Math.min(pos + 16384, slice.length));
    const last = pos + piece.length >= slice.length;
    writeFn(VA_IN, piece);
    let cons = 0;
    for (;;) {
      const rem = piece.length - cons;
      writeFn(VA_ARGS, mkArgs(VA_OUT, 32768, VA_IN + BigInt(cons), rem, last ? 4 : 0));
      const r = disp.dispatch(makeReq(KWFEX_ZL_OP.DEFLATE_CHUNK, VA_ARGS));
      assert.ok(r.status === 0 || r.status === 1);
      const st = Buffer.from(readFn(VA_STRM, 112));
      const availIn = st.readUInt32LE(8), availOut = st.readUInt32LE(32);
      if (32768 - availOut > 0) parts.push(Buffer.from(readFn(VA_OUT, 32768 - availOut)));
      cons += rem - availIn;
      if (r.status === 1 || (!last && cons === piece.length)) break;
    }
  }
  const comp = Buffer.concat(parts);
  assert.equal(createHash("sha256").update(inflateSync(comp)).digest("hex"), sliceSha);
  const endA = Buffer.alloc(16); endA.writeBigUInt64LE(h, 0); endA.writeBigUInt64LE(VA_STRM, 8);
  writeFn(VA_ARGS, endA);
  assert.equal(disp.dispatch(makeReq(KWFEX_ZL_OP.DEFLATE_END, VA_ARGS)).status, 0);

  const w32Sha = createHash("sha256").update(readFileSync(w32Path)).digest("hex");
  const w64Sha = createHash("sha256").update(rawW64).digest("hex");
  const report = {
    schema: "kwfex-z3-m3-zlib-live-dispatch-report/v1",
    evidenceLabel: "v8_mock_tlb_only",
    liveLinuxIntegration: false,
    reqContract: "KZL1/128B",
    zStreamBytes: probeAbi.sizeof_z_stream,
    compBytes: comp.length,
    w32Up64Sha256: w32Sha,
    w64Sha256: w64Sha,
    dispatchStats: disp.stats,
  };
  if (reportOut) {
    mkdirSync(dirname(reportOut), { recursive: true });
    writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
  }
  console.log(`PASS [Z3_M3_ZLIB_LIVE_DISPATCH_SELFTEST] req=KZL1/128B z_stream=112B comp=${comp.length}B pre_accept_fb=${disp.stats.preAcceptUnsupported} dispatched=${disp.stats.dispatched} post_accept_faults=${disp.stats.postAcceptFaults} cow_2p_zero_mut=true w32_up64_sha=${w32Sha.slice(0, 12)} w64_sha=${w64Sha.slice(0, 12)} liveLinuxIntegration=false`);
}

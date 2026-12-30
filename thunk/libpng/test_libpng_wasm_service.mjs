#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Executes BOTH kwfex_libpng_service_wasm32.wasm and kwfex_libpng_service_wasm64.wasm
 * live inside Node WebAssembly across all 20 PNG fixtures + negative controls.
 * Asserts:
 *   - 0 module imports (no WASI, no JS, no special host imports)
 *   - 100% bit-exact RGBA8, BGRA8, RGBA8+premul, and OP_CONVERT_PIXELS SHA-256 parity
 *   - clean KWPN DECODE_ERROR/BOUNDS/STRIDE responses on all negative controls (no traps)
 *   - 0 leaked heap bytes/blocks after every single valid and failing call
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [wasm32Path, wasm64Path, manifestPath, fixtureDir, outReportPath] = process.argv.slice(2);
if (!wasm32Path || !wasm64Path || !manifestPath || !fixtureDir) {
  throw new Error("usage: test_libpng_wasm_service.mjs <w32.wasm> <w64.wasm> <manifest.json> <fixture_dir> [report.json]");
}

const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
if (!Array.isArray(manifest.fixtures) || manifest.fixtures.length !== 20) {
  throw new Error(`expected 20 fixtures in manifest, got ${manifest.fixtures?.length}`);
}

const KWPN_REQ_BYTES = 56;
const KWPN_RESP_BYTES = 32;
const OP_DECODE = 1;
const OP_CONVERT = 2;
const FMT_RGBA8 = 1;
const FMT_BGRA8 = 2;
const FLAG_PREMUL = 1;
const ST_OK = 0;
const ST_BOUNDS = 6;
const ST_DECODE_ERR = 14;
const ST_STRIDE = 15;
const ST_INVALID_OP = 4;
const ST_BAD_MAGIC = 10;

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function encodeReq({ op, flags = 0, srcAddr = 0n, srcBytes, srcStride = 0, dstAddr = 0n, dstBytes, dstStride, srcFmt = 0, dstFmt, w, h }) {
  const b = Buffer.alloc(KWPN_REQ_BYTES);
  b[0] = 0x4b; b[1] = 0x57; b[2] = 0x50; b[3] = 0x4e;
  b.writeUInt16LE(1, 4);
  b.writeUInt16LE(op, 6);
  b.writeUInt32LE(flags, 8);
  b.writeUInt32LE(KWPN_REQ_BYTES, 12);
  b.writeBigUInt64LE(BigInt(srcAddr), 16);
  b.writeUInt32LE(srcBytes, 24);
  b.writeUInt32LE(srcStride, 28);
  b.writeBigUInt64LE(BigInt(dstAddr), 32);
  b.writeUInt32LE(dstBytes, 40);
  b.writeUInt32LE(dstStride, 44);
  b.writeUInt16LE(srcFmt, 48);
  b.writeUInt16LE(dstFmt, 50);
  b.writeUInt16LE(w, 52);
  b.writeUInt16LE(h, 54);
  return b;
}

function decodeResp(b) {
  const magic = String.fromCharCode(b[0], b[1], b[2], b[3]);
  if (magic !== "KWPN") throw new Error(`bad resp magic: ${magic}`);
  return {
    ver: b.readUInt16LE(4),
    status: b.readUInt16LE(6),
    op: b.readUInt16LE(8),
    size: b.readUInt32LE(12),
    w: b.readUInt32LE(16),
    h: b.readUInt32LE(20),
    stride: b.readUInt32LE(24),
    written: b.readUInt32LE(28),
  };
}

async function runTarget(label, wasmPath, is64) {
  const bytes = readFileSync(wasmPath);
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    throw new Error(`${label}: expected 0 imports, got ${JSON.stringify(imports)}`);
  }
  const inst = await WebAssembly.instantiate(mod, {});
  const ex = inst.exports;
  ex.kwfex_libpng_wasm_reset();

  const ptr = (v) => (is64 ? BigInt(v) : Number(v));
  const base = Number(ex.kwfex_libpng_wasm_scratch_base());
  const cap = Number(ex.kwfex_libpng_wasm_scratch_cap());
  const mem = () => new Uint8Array(ex.memory.buffer);

  const reqOff = base;
  const respOff = base + 64;
  const srcOff = base + 256;
  const maxSrc = 2 * 1024 * 1024;
  const dstOff = srcOff + maxSrc;
  const maxDst = cap - (dstOff - base);

  function callHandle(reqBuf, srcBuf, dstLen) {
    if (srcBuf.length > maxSrc || dstLen > maxDst) {
      throw new Error(`${label}: scratch overflow src=${srcBuf.length} dst=${dstLen}`);
    }
    const m = mem();
    m.set(reqBuf, reqOff);
    if (srcBuf.length > 0) m.set(srcBuf, srcOff);
    m.fill(0, respOff, respOff + KWPN_RESP_BYTES);
    const st = ex.kwfex_libpng_wasm_handle_v1(
      ptr(reqOff), reqBuf.length,
      ptr(srcOff), srcBuf.length,
      ptr(dstOff), dstLen,
      ptr(respOff),
    );
    const respBuf = Buffer.from(mem().subarray(respOff, respOff + KWPN_RESP_BYTES));
    const resp = decodeResp(respBuf);
    if (resp.status !== st) {
      throw new Error(`${label}: status mismatch ret=${st} resp=${resp.status}`);
    }
    if (st !== ST_OK && (resp.w !== 0 || resp.h !== 0 || resp.stride !== 0 || resp.written !== 0)) {
      throw new Error(`${label}: non-zero output fields on error status=${st}: ${JSON.stringify(resp)}`);
    }
    const live = Number(ex.kwfex_libpng_wasm_alloc_live());
    const blocks = Number(ex.kwfex_libpng_wasm_alloc_blocks());
    if (live !== 0 || blocks !== 0) {
      throw new Error(`${label}: memory leak after call st=${st}: live=${live} blocks=${blocks}`);
    }
    const out = st === ST_OK ? Buffer.from(mem().subarray(dstOff, dstOff + resp.written)) : Buffer.alloc(0);
    return { st, resp, out };
  }

  let sample64 = null;
  let sample64Sha = null;
  let decode1024Ms = [];
  for (const fx of manifest.fixtures) {
    const png = readFileSync(join(fixtureDir, fx.file));
    if (fx.width === 64 && fx.kind === "rgba8") {
      sample64 = png;
      sample64Sha = fx.rgba8_sha256;
    }
    const outBytes = fx.out_bytes;
    const stride = fx.width * 4;

    /* RGBA8 */
    let t0 = performance.now();
    let r = callHandle(
      encodeReq({ op: OP_DECODE, srcBytes: png.length, dstBytes: outBytes, dstStride: stride, dstFmt: FMT_RGBA8, w: fx.width, h: fx.height }),
      png, outBytes,
    );
    let dt = performance.now() - t0;
    if (r.st !== ST_OK || sha256(r.out) !== fx.rgba8_sha256) {
      throw new Error(`${label}: RGBA8 mismatch ${fx.file} st=${r.st} got=${sha256(r.out)} exp=${fx.rgba8_sha256}`);
    }
    if (fx.width === 1024 && fx.kind === "rgba8") {
      decode1024Ms.push(dt);
      for (let rep = 0; rep < 2; rep++) {
        t0 = performance.now();
        r = callHandle(
          encodeReq({ op: OP_DECODE, srcBytes: png.length, dstBytes: outBytes, dstStride: stride, dstFmt: FMT_RGBA8, w: fx.width, h: fx.height }),
          png, outBytes,
        );
        decode1024Ms.push(performance.now() - t0);
        if (r.st !== ST_OK || sha256(r.out) !== fx.rgba8_sha256) throw new Error(`${label}: repeat 1024 mismatch`);
      }
    }

    /* BGRA8 */
    r = callHandle(
      encodeReq({ op: OP_DECODE, srcBytes: png.length, dstBytes: outBytes, dstStride: stride, dstFmt: FMT_BGRA8, w: fx.width, h: fx.height }),
      png, outBytes,
    );
    if (r.st !== ST_OK || sha256(r.out) !== fx.bgra8_sha256) {
      throw new Error(`${label}: BGRA8 mismatch ${fx.file} st=${r.st}`);
    }

    /* RGBA8 + premul */
    r = callHandle(
      encodeReq({ op: OP_DECODE, flags: FLAG_PREMUL, srcBytes: png.length, dstBytes: outBytes, dstStride: stride, dstFmt: FMT_RGBA8, w: fx.width, h: fx.height }),
      png, outBytes,
    );
    if (r.st !== ST_OK || sha256(r.out) !== fx.premul_rgba8_sha256) {
      throw new Error(`${label}: premul RGBA8 mismatch ${fx.file} st=${r.st}`);
    }

    /* OP_CONVERT_PIXELS: RGBA8 -> BGRA8+premul on 64x64 and 512x512 */
    if (fx.kind === "rgba8" && (fx.width === 64 || fx.width === 512)) {
      const dec = callHandle(
        encodeReq({ op: OP_DECODE, srcBytes: png.length, dstBytes: outBytes, dstStride: stride, dstFmt: FMT_RGBA8, w: fx.width, h: fx.height }),
        png, outBytes,
      );
      const conv = callHandle(
        encodeReq({ op: OP_CONVERT, flags: FLAG_PREMUL, srcBytes: outBytes, srcStride: stride, dstBytes: outBytes, dstStride: stride, srcFmt: FMT_RGBA8, dstFmt: FMT_BGRA8, w: fx.width, h: fx.height }),
        dec.out, outBytes,
      );
      if (conv.st !== ST_OK || sha256(conv.out) !== fx.conv_bgra8_premul_sha256) {
        throw new Error(`${label}: OP_CONVERT mismatch ${fx.file} st=${conv.st} got=${sha256(conv.out)} exp=${fx.conv_bgra8_premul_sha256}`);
      }
    }
  }

  /* Negative controls (must return clean KWPN errors, zero traps, zero leaks). */
  const trunc = sample64.subarray(0, Math.floor(sample64.length / 2));
  let neg = callHandle(
    encodeReq({ op: OP_DECODE, srcBytes: trunc.length, dstBytes: 64 * 64 * 4, dstStride: 64 * 4, dstFmt: FMT_RGBA8, w: 64, h: 64 }),
    trunc, 64 * 64 * 4,
  );
  if (neg.st !== ST_DECODE_ERR) throw new Error(`${label}: truncated PNG expected DECODE_ERR, got ${neg.st}`);

  /* Corrupt CRC inside first IDAT byte. */
  const badCrc = Buffer.from(sample64);
  badCrc[badCrc.length - 16] ^= 0xff;
  neg = callHandle(
    encodeReq({ op: OP_DECODE, srcBytes: badCrc.length, dstBytes: 64 * 64 * 4, dstStride: 64 * 4, dstFmt: FMT_RGBA8, w: 64, h: 64 }),
    badCrc, 64 * 64 * 4,
  );
  if (neg.st !== ST_DECODE_ERR) throw new Error(`${label}: corrupt CRC expected DECODE_ERR, got ${neg.st}`);

  /* Dimension mismatch / overflow. */
  neg = callHandle(
    encodeReq({ op: OP_DECODE, srcBytes: sample64.length, dstBytes: 64 * 64 * 4, dstStride: 64 * 4, dstFmt: FMT_RGBA8, w: 32, h: 32 }),
    sample64, 64 * 64 * 4,
  );
  if (neg.st !== ST_BOUNDS) throw new Error(`${label}: dim mismatch expected BOUNDS, got ${neg.st}`);

  /* Stride mismatch. */
  neg = callHandle(
    encodeReq({ op: OP_DECODE, srcBytes: sample64.length, dstBytes: 64 * 64 * 4, dstStride: 64 * 2, dstFmt: FMT_RGBA8, w: 64, h: 64 }),
    sample64, 64 * 64 * 4,
  );
  if (neg.st !== ST_STRIDE) throw new Error(`${label}: stride mismatch expected STRIDE, got ${neg.st}`);

  /* Bad magic & invalid op. */
  const badMagic = encodeReq({ op: OP_DECODE, srcBytes: sample64.length, dstBytes: 64 * 64 * 4, dstStride: 64 * 4, dstFmt: FMT_RGBA8, w: 64, h: 64 });
  badMagic[0] = 0x58;
  neg = callHandle(badMagic, sample64, 64 * 64 * 4);
  if (neg.st !== ST_BAD_MAGIC) throw new Error(`${label}: bad magic expected BAD_MAGIC, got ${neg.st}`);

  neg = callHandle(
    encodeReq({ op: 99, srcBytes: sample64.length, dstBytes: 64 * 64 * 4, dstStride: 64 * 4, dstFmt: FMT_RGBA8, w: 64, h: 64 }),
    sample64, 64 * 64 * 4,
  );
  if (neg.st !== ST_INVALID_OP) throw new Error(`${label}: bad op expected INVALID_OP, got ${neg.st}`);

  /* Pool reuse + malformed-then-reuse proof (#6998): 16 back-to-back valid decodes
   * in the SAME Wasm instance immediately after longjmp errors must match exact
   * pixel SHA-256 with alloc_live == 0. */
  for (let i = 0; i < 16; i++) {
    const r = callHandle(
      encodeReq({ op: OP_DECODE, srcBytes: sample64.length, dstBytes: 64 * 64 * 4, dstStride: 64 * 4, dstFmt: FMT_RGBA8, w: 64, h: 64 }),
      sample64, 64 * 64 * 4,
    );
    if (r.st !== ST_OK || sha256(r.out) !== sample64Sha) {
      throw new Error(`${label}: malformed-then-reuse SHA mismatch at i=${i} st=${r.st}`);
    }
  }

  decode1024Ms.sort((a, b) => a - b);
  const med1024 = decode1024Ms[Math.floor(decode1024Ms.length / 2)];
  const peak = Number(ex.kwfex_libpng_wasm_alloc_peak());
  return {
    target: label,
    wasm_bytes: bytes.length,
    imports: imports.length,
    fixtures_ok: manifest.fixtures.length,
    neg_controls_ok: 6,
    alloc_live_after: Number(ex.kwfex_libpng_wasm_alloc_live()),
    alloc_peak_bytes: peak,
    rgba8_1024_median_ms: Number(med1024.toFixed(3)),
  };
}

const r32 = await runTarget("wasm32", wasm32Path, false);
const r64 = await runTarget("wasm64", wasm64Path, true);
const report = {
  scope: "host_wasm_service_control_only",
  perfClaimAllowed: false,
  node_version: process.version,
  wasm32: r32,
  wasm64: r64,
};
if (outReportPath) {
  writeFileSync(outReportPath, JSON.stringify(report, null, 2));
}
console.log(JSON.stringify(report, null, 2));
console.log(`PASS [H3_LIBPNG_WASM_DECODE] wasm32_ok=1 wasm64_ok=1 fixtures=20 neg_controls=1 imports=0 leaks=0 wasm32_1024_ms=${r32.rgba8_1024_median_ms} wasm64_1024_ms=${r64.rgba8_1024_median_ms}`);

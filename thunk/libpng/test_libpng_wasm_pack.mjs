#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Executes BOTH kwfex_libpng_service_wasm32.wasm and kwfex_libpng_service_wasm64.wasm
 * live inside Node WebAssembly across:
 *   1. Full size curve (64, 128, 256, 256_adam7, 512, 1024) — 5 runs each, median ms
 *   2. Realistic 23-texture game asset pack (16x64 + 4x256 + 2x512 + 1x1024)
 *      decoded back-to-back in ONE Wasm instance with exact SHA-256 parity and
 *      alloc_live == 0 after every single decode.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [wasm32Path, wasm64Path, packDir, outReportPath] = process.argv.slice(2);
if (!wasm32Path || !wasm64Path || !packDir) {
  throw new Error("usage: test_libpng_wasm_pack.mjs <w32.wasm> <w64.wasm> <pack_dir> [report.json]");
}

const manifest = JSON.parse(readFileSync(join(packDir, "pack_manifest.json"), "utf8"));
const curve = manifest.assets.filter((a) => a.group === "curve");
const pack = manifest.assets.filter((a) => a.group.startsWith("pack_"));
if (curve.length !== 6 || pack.length !== 23) {
  throw new Error(`unexpected manifest counts curve=${curve.length} pack=${pack.length}`);
}

const KWPN_REQ_BYTES = 56;
const KWPN_RESP_BYTES = 32;
const OP_DECODE = 1;
const FMT_RGBA8 = 1;

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function encodeReq(srcBytes, dstBytes, dstStride, w, h) {
  const b = Buffer.alloc(KWPN_REQ_BYTES);
  b[0] = 0x4b; b[1] = 0x57; b[2] = 0x50; b[3] = 0x4e;
  b.writeUInt16LE(1, 4);
  b.writeUInt16LE(OP_DECODE, 6);
  b.writeUInt32LE(0, 8);
  b.writeUInt32LE(KWPN_REQ_BYTES, 12);
  b.writeBigUInt64LE(0n, 16);
  b.writeUInt32LE(srcBytes, 24);
  b.writeUInt32LE(0, 28);
  b.writeBigUInt64LE(0n, 32);
  b.writeUInt32LE(dstBytes, 40);
  b.writeUInt32LE(dstStride, 44);
  b.writeUInt16LE(0, 48);
  b.writeUInt16LE(FMT_RGBA8, 50);
  b.writeUInt16LE(w, 52);
  b.writeUInt16LE(h, 54);
  return b;
}

function median(arr) {
  const s = [...arr].sort((a, b) => a - b);
  return Number(s[Math.floor(s.length / 2)].toFixed(3));
}

async function runTarget(label, wasmPath, is64) {
  const bytes = readFileSync(wasmPath);
  const mod = await WebAssembly.compile(bytes);
  if (WebAssembly.Module.imports(mod).length !== 0) {
    throw new Error(`${label}: expected 0 imports`);
  }
  const inst = await WebAssembly.instantiate(mod, {});
  const ex = inst.exports;
  ex.kwfex_libpng_wasm_reset();

  const ptr = (v) => (is64 ? BigInt(v) : Number(v));
  const base = Number(ex.kwfex_libpng_wasm_scratch_base());
  const reqOff = base;
  const respOff = base + 64;
  const srcOff = base + 256;
  const dstOff = srcOff + 2 * 1024 * 1024;
  const mem = () => new Uint8Array(ex.memory.buffer);

  function decodeOne(png, w, h) {
    const outBytes = w * h * 4;
    const req = encodeReq(png.length, outBytes, w * 4, w, h);
    const m = mem();
    m.set(req, reqOff);
    m.set(png, srcOff);
    m.fill(0, respOff, respOff + KWPN_RESP_BYTES);
    const t0 = performance.now();
    const st = ex.kwfex_libpng_wasm_handle_v1(
      ptr(reqOff), req.length,
      ptr(srcOff), png.length,
      ptr(dstOff), outBytes,
      ptr(respOff),
    );
    const dt = performance.now() - t0;
    const live = Number(ex.kwfex_libpng_wasm_alloc_live());
    const blocks = Number(ex.kwfex_libpng_wasm_alloc_blocks());
    if (st !== 0 || live !== 0 || blocks !== 0) {
      throw new Error(`${label}: decode failed st=${st} live=${live} blocks=${blocks}`);
    }
    const out = Buffer.from(mem().subarray(dstOff, dstOff + outBytes));
    return { dt, sha: sha256(out) };
  }

  /* 1. Size curve (5 reps each, median ms). */
  const curveRows = [];
  for (const a of curve) {
    const png = readFileSync(join(packDir, a.file));
    const samples = [];
    for (let r = 0; r < 5; r++) {
      const res = decodeOne(png, a.width, a.height);
      if (res.sha !== a.rgba8_sha256) {
        throw new Error(`${label}: curve SHA mismatch ${a.file}`);
      }
      samples.push(res.dt);
    }
    curveRows.push({
      file: a.file,
      dim: a.width,
      interlace: a.interlace,
      png_bytes: png.length,
      median_ms: median(samples),
    });
  }

  /* 2. 23-texture realistic game asset pack back-to-back in ONE instance. */
  const groupMs = { pack_icon64: 0, pack_sprite256: 0, pack_level512: 0, pack_atlas1024: 0 };
  let totalMs = 0;
  for (const a of pack) {
    const png = readFileSync(join(packDir, a.file));
    const res = decodeOne(png, a.width, a.height);
    if (res.sha !== a.rgba8_sha256) {
      throw new Error(`${label}: pack SHA mismatch ${a.file}`);
    }
    groupMs[a.group] += res.dt;
    totalMs += res.dt;
  }

  return {
    target: label,
    imports: 0,
    curve: curveRows,
    pack_textures: pack.length,
    pack_group_ms: Object.fromEntries(Object.entries(groupMs).map(([k, v]) => [k, Number(v.toFixed(3))])),
    pack_total_ms: Number(totalMs.toFixed(3)),
    alloc_live_after: Number(ex.kwfex_libpng_wasm_alloc_live()),
    alloc_peak_bytes: Number(ex.kwfex_libpng_wasm_alloc_peak()),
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
if (outReportPath) writeFileSync(outReportPath, JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));
console.log(`PASS [H3_LIBPNG_WASM_PACK] wasm32_ok=1 wasm64_ok=1 curve=6 textures=23 leaks=0 wasm32_pack_ms=${r32.pack_total_ms} wasm64_pack_ms=${r64.pack_total_ms}`);

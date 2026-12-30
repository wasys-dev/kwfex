#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * CI conformance suite for the browser-capable synchronous resident wasm32
 * zlib::uncompress host (zero child_process, zero WASI, single WebAssembly.Instance).
 *
 * NOTE: Node crypto/zlib are used ONLY in this test harness to generate ground-truth
 * test vectors and SHA-256 digests. zlib_wasm_host.mjs itself is pure browser ES.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
import {
  KWFEX_FT_ERR_FALLBACK_UNSUPPORTED,
  KWFEX_FT_ERR_GUEST_FAULT,
  KWFEX_FT_ERR_INVALID_ARG,
  KWFEX_FT_OK,
  KWFEX_FT_OP_ZLIB_UNCOMPRESS,
  KWFEX_FT_OUT_MAGIC,
  createZlibWasmHost,
} from "./zlib_wasm_host.mjs";

const [wasmPath, reportOut] = process.argv.slice(2);
if (!wasmPath || !reportOut) {
  throw new Error("usage: test_zlib_wasm_host.mjs <kwfex_zlib_host.wasm> <report.json>");
}

const EXPECTED_THUNK_ID = "230e29e4f9824047d06789b8677d6bcb323b2fb93ff8c6e33c0dd03885f6032e";
const PAGE_SIZE = 4096n;
const MASK64 = 0xffffffffffffffffn;
let checks = 0;

function assert(cond, msg) {
  checks++;
  if (!cond) throw new Error(`ASSERT FAIL: ${msg}`);
}
function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}
function toHex(u8) {
  return Buffer.from(u8).toString("hex");
}

class SynthMM {
  constructor() { this.pages = new Map(); }
  mapRange(va, len, { read = true, write = true, cowRo = false, fill = 0 } = {}) {
    if (len === 0) return;
    const start = va & ~(PAGE_SIZE - 1n);
    const end = (va + BigInt(len) - 1n) & ~(PAGE_SIZE - 1n);
    for (let p = start; ; p += PAGE_SIZE) {
      const data = new Uint8Array(Number(PAGE_SIZE));
      if (fill) data.fill(fill);
      this.pages.set(p, { data, read, write, cowRo });
      if (p === end) break;
    }
  }
  seed(va, bytes) {
    for (let i = 0; i < bytes.length; i++) {
      const a = va + BigInt(i);
      const p = this.pages.get(a & ~(PAGE_SIZE - 1n));
      if (!p) throw new Error(`seed unmapped 0x${a.toString(16)}`);
      p.data[Number(a & (PAGE_SIZE - 1n))] = bytes[i];
    }
  }
  dump(va, len) {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const a = va + BigInt(i);
      const p = this.pages.get(a & ~(PAGE_SIZE - 1n));
      if (!p) throw new Error(`dump unmapped 0x${a.toString(16)}`);
      out[i] = p.data[Number(a & (PAGE_SIZE - 1n))];
    }
    return out;
  }
  readSpan(va, len) {
    if (len === 0) return { status: 0, bytes: new Uint8Array(0) };
    if (BigInt(len) > MASK64 - va) return { status: 3, bytes: new Uint8Array(0) };
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      const a = va + BigInt(i);
      const p = this.pages.get(a & ~(PAGE_SIZE - 1n));
      if (!p) return { status: 1, bytes: new Uint8Array(0) };
      if (!p.read) return { status: 2, bytes: new Uint8Array(0) };
      out[i] = p.data[Number(a & (PAGE_SIZE - 1n))];
    }
    return { status: 0, bytes: out };
  }
  writeSpan(va, bytes) {
    if (bytes.length === 0) return 0;
    if (BigInt(bytes.length) > MASK64 - va) return 3;
    for (let i = 0; i < bytes.length; i++) {
      const a = va + BigInt(i);
      const p = this.pages.get(a & ~(PAGE_SIZE - 1n));
      if (!p) return 1;
      if (!p.write) return 2;
      if (p.cowRo) return 4;
    }
    for (let i = 0; i < bytes.length; i++) {
      const a = va + BigInt(i);
      this.pages.get(a & ~(PAGE_SIZE - 1n)).data[Number(a & (PAGE_SIZE - 1n))] = bytes[i];
    }
    return 0;
  }
  loadU64(va) {
    const r = this.readSpan(va, 8);
    if (r.status !== 0) return { status: r.status, value: 0n };
    return { status: 0, value: Buffer.from(r.bytes).readBigUInt64LE(0) };
  }
  storeU64(va, val) {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(val, 0);
    return this.writeSpan(va, b);
  }
}

function makePayload(n, seed = 0) {
  const b = Buffer.alloc(n);
  for (let i = 0; i < n; i++) {
    b[i] = (i * 37 + (i >> 5) * 13 + (i % 7) + seed * 19) & 0xff;
  }
  return b;
}

const wasmBytes = readFileSync(wasmPath);
const mod = new WebAssembly.Module(wasmBytes);
assert(WebAssembly.Module.imports(mod).length === 0, "wasm module must have ZERO imports");

/* Instantiate ONE resident instance and run ALL sequential calls on it! */
const host = await createZlibWasmHost(wasmBytes);
const thunkId = host.getThunkId();
assert(toHex(thunkId) === EXPECTED_THUNK_ID, `thunk_id mismatch: ${toHex(thunkId)}`);

const mm = new SynthMM();

/* 1. Multiple sequential Z_OK calls on ONE resident instance (varying sizes, cross-page, 512 GiB high VA!) */
const cases = [
  { len: 0,      va: 0x10000n,      seed: 1 },
  { len: 64,     va: 0x10000n,      seed: 2 },
  { len: 4096,   va: 0x20ff0n,      seed: 3 },
  { len: 65537,  va: 0x8000000ff0n, seed: 4 },
  { len: 131072, va: 0x8000100fc0n, seed: 5 },
  { len: 17,     va: 0x30003n,      seed: 6 }, /* verify zero stale state after 128 KiB call */
];
for (const tc of cases) {
  mm.pages.clear();
  const raw = makePayload(tc.len, tc.seed);
  const z = deflateSync(raw);
  const srcVa = tc.va;
  const dstVa = tc.va + 0x80000n;
  const lenVa = tc.va + 0x100ff8n; /* crosses page boundary */
  mm.mapRange(srcVa, z.length);
  mm.mapRange(dstVa, tc.len + 16, { fill: 0x5a });
  mm.mapRange(lenVa, 8);
  mm.seed(srcVa, z);
  assert(mm.storeU64(lenVa, BigInt(tc.len + 16)) === 0, "seed destLen");

  const r = host.dispatch({ destVa: dstVa, destLenVa: lenVa, sourceVa: srcVa, sourceLen: BigInt(z.length), thunkId }, mm);
  assert(r.transportRc === KWFEX_FT_OK && r.zlibRc === 0, `Z_OK failed for len=${tc.len}`);
  assert(r.result.committed === 1 && r.result.magic === KWFEX_FT_OUT_MAGIC && r.result.opId === KWFEX_FT_OP_ZLIB_UNCOMPRESS, "result hdr");
  assert(r.result.totalBytes === BigInt(tc.len) && r.result.digestHex === sha256Hex(raw), "sha256 parity");
  assert(mm.loadU64(lenVa).value === BigInt(tc.len), "updated destLen");
  assert(Buffer.from(mm.dump(dstVa, tc.len)).equals(raw), "byte parity");
  for (const gb of mm.dump(dstVa + BigInt(tc.len), 16)) assert(gb === 0x5a, "guard untouched");
}

/* 2. Z_BUF_ERROR -> zero partial writes */
{
  mm.pages.clear();
  const raw = makePayload(1024, 9);
  const z = deflateSync(raw);
  mm.mapRange(0x10000n, z.length);
  mm.mapRange(0x20000n, 64, { fill: 0xaa });
  mm.mapRange(0x30000n, 8);
  mm.seed(0x10000n, z);
  mm.storeU64(0x30000n, 16n);
  const r = host.dispatch({ destVa: 0x20000n, destLenVa: 0x30000n, sourceVa: 0x10000n, sourceLen: BigInt(z.length), thunkId }, mm);
  assert(r.transportRc === KWFEX_FT_OK && r.zlibRc === -5 && r.result.totalBytes === 0n, "Z_BUF_ERROR");
  for (const b of mm.dump(0x20000n, 64)) assert(b === 0xaa, "Z_BUF_ERROR zero partial write");
}

/* 3. Z_DATA_ERROR -> zero partial writes */
{
  mm.pages.clear();
  const raw = makePayload(512, 10);
  const z = Buffer.from(deflateSync(raw));
  z[z.length >> 1] ^= 0xff;
  mm.mapRange(0x10000n, z.length);
  mm.mapRange(0x20000n, 512, { fill: 0xcc });
  mm.mapRange(0x30000n, 8);
  mm.seed(0x10000n, z);
  mm.storeU64(0x30000n, 512n);
  const r = host.dispatch({ destVa: 0x20000n, destLenVa: 0x30000n, sourceVa: 0x10000n, sourceLen: BigInt(z.length), thunkId }, mm);
  assert(r.transportRc === KWFEX_FT_OK && r.zlibRc === -3 && r.result.totalBytes === 0n, "Z_DATA_ERROR");
  for (const b of mm.dump(0x20000n, 512)) assert(b === 0xcc, "Z_DATA_ERROR zero partial write");
}

/* 4. > 4 GiB lengths rejected BEFORE narrowing (exact LP64 wire width safety!) */
{
  mm.pages.clear();
  mm.mapRange(0x30000n, 8);
  const rSrcHuge = host.dispatch({ destVa: 0x20000n, destLenVa: 0x30000n, sourceVa: 0x10000n, sourceLen: 0x100000040n, thunkId }, mm);
  assert(rSrcHuge.transportRc === KWFEX_FT_ERR_FALLBACK_UNSUPPORTED, ">4GiB sourceLen fallback");

  mm.storeU64(0x30000n, 0x100000100n);
  const rDstHuge = host.dispatch({ destVa: 0x20000n, destLenVa: 0x30000n, sourceVa: 0x10000n, sourceLen: 16n, thunkId }, mm);
  assert(rDstHuge.transportRc === KWFEX_FT_ERR_FALLBACK_UNSUPPORTED, ">4GiB destCap fallback");
}

/* 5. COW_RO, PROT_NONE, unmapped, wraparound overflow, and wrong thunk_id */
{
  mm.pages.clear();
  const z = deflateSync(makePayload(128, 11));
  mm.mapRange(0x10000n, z.length);
  mm.mapRange(0x20000n, 128, { cowRo: true, fill: 0x77 });
  mm.mapRange(0x30000n, 8);
  mm.seed(0x10000n, z);
  mm.storeU64(0x30000n, 128n);
  let r = host.dispatch({ destVa: 0x20000n, destLenVa: 0x30000n, sourceVa: 0x10000n, sourceLen: BigInt(z.length), thunkId }, mm);
  assert(r.transportRc === KWFEX_FT_ERR_GUEST_FAULT, "COW_RO fault");
  for (const b of mm.dump(0x20000n, 128)) assert(b === 0x77, "COW_RO zero write");

  mm.mapRange(0x10000n, z.length, { read: false, write: false });
  r = host.dispatch({ destVa: 0x20000n, destLenVa: 0x30000n, sourceVa: 0x10000n, sourceLen: BigInt(z.length), thunkId }, mm);
  assert(r.transportRc === KWFEX_FT_ERR_GUEST_FAULT, "PROT_NONE fault");

  r = host.dispatch({ destVa: 0x20000n, destLenVa: 0xfffffffffffffffcn, sourceVa: 0x10000n, sourceLen: 8n, thunkId }, mm);
  assert(r.transportRc === KWFEX_FT_ERR_GUEST_FAULT, "wraparound overflow fault");

  const badId = new Uint8Array(thunkId);
  badId[0] ^= 0xff;
  r = host.dispatch({ destVa: 0x20000n, destLenVa: 0x30000n, sourceVa: 0x10000n, sourceLen: 8n, thunkId: badId }, mm);
  assert(r.transportRc === KWFEX_FT_ERR_INVALID_ARG, "wrong thunk_id rejected");
}

/* 6. Reset & destroy lifecycle on the single resident instance */
const preResetStats = host.getStats();
assert(preResetStats.instanceCount === 1 && preResetStats.hits === 8, "single resident instance reused across all calls");
host.reset();
host.destroy();
let threwAfterDestroy = false;
try {
  host.dispatch({ destVa: 0x20000n, destLenVa: 0x30000n, sourceVa: 0x10000n, sourceLen: 8n, thunkId }, mm);
} catch {
  threwAfterDestroy = true;
}
assert(threwAfterDestroy, "destroyed host must fail closed");

const report = {
  schema: "kwfex.fastmem-zlib-wasm.v1",
  synthetic_unit_tests_only: true,
  wasm_bytes: wasmBytes.length,
  wasm_sha256: sha256Hex(wasmBytes),
  imports_count: 0,
  thunk_id: EXPECTED_THUNK_ID,
  checks,
  stats: preResetStats,
};
writeFileSync(reportOut, JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));
console.log(`PASS [H3_FASTMEM_ZLIB_WASM] checks=${checks} imports=0 instances=1 thunk_id=${EXPECTED_THUNK_ID} wasm_bytes=${wasmBytes.length} heap_peak=${preResetStats.heapPeakBytes}`);

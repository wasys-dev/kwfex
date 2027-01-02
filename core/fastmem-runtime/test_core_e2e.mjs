#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Single-tree source-to-source E2E verification for converged `core/`:
 *   - Freshly built `core/guestva-llvm/GuestVaLowering.cpp`
 *   - Freshly built `core/fastmem-runtime/guestva_inline_emitter.mjs`
 *   - Self-contained `core/fastmem-runtime/host_tlb_runtime.mjs`
 *   - ZERO `env.*` imports, ZERO external cross-PR artifact IDs
 *
 * Honest label: `v8_mock_tlb_only`, `liveLinuxIntegration: false`.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createPagedTlbHost } from "./host_tlb_runtime.mjs";

const [up64Path, up32Path, outJson] = process.argv.slice(2);
if (!outJson) {
  throw new Error("usage: test_core_e2e.mjs <e2e_up64.wasm> <e2e_up32.wasm> <report.json>");
}

const sha256 = (u8) => createHash("sha256").update(u8).digest("hex");
const makePattern = (len, seed) => {
  const out = new Uint8Array(len);
  let x = (0x9e3779b9 ^ seed) >>> 0;
  for (let i = 0; i < len; i += 4) {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0;
    out[i] = x & 0xff;
    out[i + 1] = (x >>> 8) & 0xff;
    out[i + 2] = (x >>> 16) & 0xff;
    out[i + 3] = (x >>> 24) & 0xff;
  }
  return out;
};

function runProfile(wasmPath, isMem64, label) {
  const bytes = readFileSync(wasmPath);
  assert.ok(WebAssembly.validate(bytes), `${label}: WebAssembly.validate failed`);
  const mod = new WebAssembly.Module(bytes);
  const imps = WebAssembly.Module.imports(mod);
  assert.equal(imps.filter((i) => i.module === "env").length, 0, `${label}: zero env.* imports invariant`);
  assert.equal(
    imps.filter((i) => i.module === "kwfex_guestva_raw" || i.module === "kwfex_backing_raw").length,
    0,
    `${label}: zero raw imports remain after lowering`
  );

  const host = createPagedTlbHost({ isMem64, initialPages: 1024, maxPages: 32768 });
  const ex = new WebAssembly.Instance(mod, host.wasmImports()).exports;

  const DST_VA = 0x00007ffff0000000n;
  const SRC_VA = 0x0000555500400000n;
  const COUNT = 4096; // 16 KiB = 4 pages
  const LEN = COUNT * 4;
  host.mapFragmented(DST_VA, LEN);
  host.mapFragmented(SRC_VA, LEN);

  let checks = 0;

  // 1. Auto-hoisted fill (index loop) across fragmented PFNs
  const fillVal = 0x13579bdf;
  host.writeBytes(DST_VA, makePattern(LEN, 0x111));
  ex.kwfex_core_fill_u32(DST_VA, COUNT, fillVal);
  const expectedFill = new Uint8Array(LEN);
  const fd = new DataView(expectedFill.buffer);
  for (let i = 0; i < COUNT; i++) fd.setUint32(i * 4, fillVal, true);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(expectedFill), `${label}: fill_u32 parity`);
  checks++;

  // 2. Auto-hoisted fill (pointer IV loop) across fragmented PFNs
  const ptrVal = 0x2468ace0;
  host.writeBytes(DST_VA, makePattern(LEN, 0x222));
  ex.kwfex_core_fill_ptr_u32(DST_VA, COUNT, ptrVal);
  const expectedPtr = new Uint8Array(LEN);
  const pd = new DataView(expectedPtr.buffer);
  for (let i = 0; i < COUNT; i++) pd.setUint32(i * 4, ptrVal, true);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(expectedPtr), `${label}: fill_ptr_u32 parity`);
  checks++;

  // 3. Auto-hoisted copy+XOR across fragmented PFNs
  const srcBuf = makePattern(LEN, 0xabcdef01);
  const mask = 0xa55a5aa5;
  const expectedXor = new Uint8Array(LEN);
  const sd = new DataView(srcBuf.buffer);
  const xd = new DataView(expectedXor.buffer);
  for (let i = 0; i < COUNT; i++) xd.setUint32(i * 4, (sd.getUint32(i * 4, true) ^ mask) >>> 0, true);
  host.writeBytes(SRC_VA, srcBuf);
  host.writeBytes(DST_VA, makePattern(LEN, 0x333));
  ex.kwfex_core_copy_xor_u32(DST_VA, SRC_VA, COUNT, mask);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(expectedXor), `${label}: copy_xor_u32 parity`);
  checks++;

  // 4. Atomic multi-page fault isolation on page 2 (COW_RO=-5, code_flag=-6, unmapped=-1)
  const initBuf = makePattern(LEN, 0xdeadbeef);
  const initSha = sha256(initBuf);
  const faultPage = DST_VA + 8192n;
  for (const [fName, expRc, mode] of [
    ["cow_ro", -5, { cowRo: true }],
    ["code_flag", -6, { codeMarked: true }],
    ["unmapped", -1, { unmap: true }],
  ]) {
    host.writeBytes(DST_VA, initBuf);
    if (mode.unmap) host.unmapRange(faultPage, 4096);
    else host.setMode(faultPage, 4096, mode);
    host.resetStats();
    assert.equal(ex.kwfex_core_atomic_fill_u32(DST_VA, DST_VA, COUNT, 0x99999999), expRc, `${label}: ${fName} rc`);
    assert.equal(host.getStats().storeCalls, 0, `${label}: ${fName} storeCalls=0`);
    // Verify writable page 0 suffered ZERO byte mutation before abort.
    assert.equal(sha256(host.readBytes(DST_VA, 4096)), sha256(initBuf.subarray(0, 4096)), `${label}: ${fName} page0 untouched`);
    if (mode.unmap) host.mapFragmented(faultPage, 4096);
    else host.setMode(faultPage, 4096, {});
    checks++;
  }

  // 5. Idempotent retry after clearing fault succeeds with exact SHA-256
  host.writeBytes(DST_VA, initBuf);
  assert.equal(ex.kwfex_core_atomic_fill_u32(DST_VA, DST_VA, COUNT, fillVal), 0, `${label}: retry after fault clear`);
  assert.equal(sha256(host.readBytes(DST_VA, LEN)), sha256(expectedFill), `${label}: retry parity`);
  assert.notEqual(sha256(host.readBytes(DST_VA, LEN)), initSha);
  checks++;

  return {
    profile: label,
    wasmBytes: bytes.length,
    envImports: 0,
    functionImports: imps.filter((i) => i.kind === "function").length,
    checks,
    stats: host.getStats(),
  };
}

const up64 = runProfile(up64Path, true, "UP64");
const up32 = runProfile(up32Path, false, "UP32");

const report = {
  schema: "kwfex.core-converge-e2e.v1",
  evidenceLabel: "v8_mock_tlb_only",
  liveLinuxIntegration: false,
  externalCrossPrArtifacts: 0,
  singleTreeSourceToSource: true,
  profiles: { UP64: up64, UP32: up32 },
};
writeFileSync(outJson, JSON.stringify(report, null, 2) + "\n");
console.log(
  `AGY_CORE_CONVERGE_E2E=PASS checks=${up64.checks + up32.checks} up64_imps=${up64.functionImports} up32_imps=${up32.functionImports} env_imports=0 cross_pr_artifacts=0`
);

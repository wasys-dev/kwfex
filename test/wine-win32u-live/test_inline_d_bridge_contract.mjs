#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * CI contract & fail-closed self-check for abi10_inline_d_bridge.mjs and
 * run_abi10_matrix_9arm.mjs against the REAL pinned H3 #111 @ e75803f3
 * (artifact 18305983613) Wine 11.0 Mode C / D0 / D2 / D4 / Z3E Wasm modules
 * and a mock C2 #118 @ b6efdebe kwemu surface.
 *
 * STRICT SCOPE: contract_and_mock_tlb_only (`liveLinuxIntegration: false`,
 * `liveWineModeDAccepted: false`). Actual live Wine Mode D acceptance requires
 * a passing pinned C2 #118 kernel artifact booted under ABI 10 Linux.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  BACKING_IMPORT_FULL,
  CODE_FLAG,
  DTLB_ENTRIES,
  INVALID_TAG,
  KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED,
  KWFEX_WINE_BLEND_OK,
  KWFEX_WINE_VARIANT_32,
  KWFEX_WINE_VARIANT_8888,
  PAGE_SHIFT,
  assertComparableArmStats,
  attestC2V11Module,
  createWineInlineDDispatcher,
  parseWasmMemorySections,
  readC2Layout,
  u64,
} from "./abi10_inline_d_bridge.mjs";
import { ARM_DEFS, ARM_ORDER } from "./run_abi10_matrix_9arm.mjs";

const h3Dir = resolve(process.argv[2] || "inputs/h3-inline-cd");
const c1Dir = process.argv[3] ? resolve(process.argv[3]) : null;

function makeMockC2Kernel(memory, profile) {
  const is64 = profile === "up64";
  const tlbRBase = 64n;
  const tlbWBase = tlbRBase + DTLB_ENTRIES * 16n;
  const guestBase = tlbWBase + DTLB_ENTRIES * 16n;
  const bufLen = memory.buffer.byteLength;
  assert.ok(guestBase + 65536n <= BigInt(bufLen), "mock backing memory too small for TLBs + guest pages");
  // Fill both TLBs with INVALID_TAG
  const dv = new DataView(memory.buffer);
  for (let i = 0; i < Number(DTLB_ENTRIES); i++) {
    dv.setBigUint64(Number(tlbRBase) + i * 16, INVALID_TAG, true);
    dv.setBigUint64(Number(tlbWBase) + i * 16, INVALID_TAG, true);
  }

  // Two disjoint 4 KiB guest pages at arbitrary high canonical VAs (> 4 GiB)
  const dstVa = 0x500001000n;
  const srcVa = 0x600002000n;
  const dstOff = guestBase;
  const srcOff = guestBase + 4096n;
  // Map dstVa (R/W) and srcVa (R) directly into kwemu-format TLBs
  const mapEntry = (base, va, physOff) => {
    const vpn = va >> 12n;
    const idx = vpn & (DTLB_ENTRIES - 1n);
    const eOff = Number(base + idx * 16n);
    dv.setBigUint64(eOff, vpn, true);
    dv.setBigUint64(eOff + 8, BigInt.asUintN(64, physOff - (vpn << 12n)), true);
  };
  mapEntry(tlbRBase, dstVa, dstOff);
  mapEntry(tlbWBase, dstVa, dstOff);
  mapEntry(tlbRBase, srcVa, srcOff);

  const resolveAddr = (va, write) => {
    if (va >= dstVa && va < dstVa + 4096n) return Number(dstOff + (va - dstVa));
    if (!write && va >= srcVa && va < srcVa + 4096n) return Number(srcOff + (va - srcVa));
    return -1;
  };
  let lastStatus = 0;
  let reqPf = 0;
  const layoutVals = [
    is64 ? 64n : 32n, // 0: adapter_pointer_bits
    24n,              // 1: st_bytes
    16n,              // 2: st_m_offset
    1024n,            // 3: cpu_bytes
    128n,             // 4: cpu_priv_offset
    128n + 32n,       // 5: tlb_r_offset
    128n + 64n,       // 6: tlb_w_offset
    16n,              // 7: tlb_entry_bytes
    0n,               // 8: tag_offset
    8n,               // 9: add_offset
    DTLB_ENTRIES,     // 10: dtlb_entries
    INVALID_TAG,      // 11: invalid_tag
    CODE_FLAG,        // 12: code_flag
    BigInt(PAGE_SHIFT), // 13: page_shift
    10n,              // 14: abi
    32n,              // 15: tlb_r_priv_offset
    64n,              // 16: tlb_w_priv_offset
  ];

  return {
    dstVa,
    srcVa,
    dstOff: Number(dstOff),
    srcOff: Number(srcOff),
    kernel: {
      kwfex_inline_layout_value_v1: (i) => {
        const v = layoutVals[i];
        // Return signed i64 just like JS Wasm boundary to test u64() preservation!
        return BigInt.asIntN(64, v);
      },
      kwfex_inline_binding_allowed_v1: () => 1,
      kwfex_inline_tlb_read_base_v1: () => tlbRBase,
      kwfex_inline_tlb_write_base_v1: () => tlbWBase,
      kwfex_gva_reset_v1: () => { lastStatus = 0; reqPf = 0; },
      kwfex_gva_last_status_v1: () => lastStatus,
      kwfex_gva_required_page_fault_v1: () => reqPf,
      kwfex_gva_last_fault_addr_v1: () => 0n,
      kwfex_gva_last_fault_access_v1: () => 0,
      kwfex_gva_check_write_v1: (_c, va, len) => {
        const end = u64(va) + BigInt(Math.max(1, len >>> 0)) - 1n;
        const o0 = resolveAddr(va, true);
        const o1 = resolveAddr(end, true);
        if (o0 < 0 || o1 < 0) { lastStatus = 1; reqPf = 1; return 1; }
        return 0;
      },
      kwfex_gva_load_u8_v1: (_c, va) => {
        const o = resolveAddr(va, false);
        if (o < 0) { lastStatus = 1; reqPf = 1; return 0; }
        return dv.getUint8(o);
      },
      kwfex_gva_load_u16_v1: (_c, va) => {
        const o = resolveAddr(va, false);
        if (o < 0) { lastStatus = 1; reqPf = 1; return 0; }
        return dv.getUint16(o, true);
      },
      kwfex_gva_load_u32_v1: (_c, va) => {
        const o = resolveAddr(va, false);
        if (o < 0) { lastStatus = 1; reqPf = 1; return 0; }
        return dv.getUint32(o, true);
      },
      kwfex_gva_load_u64_v1: (_c, va) => {
        const o = resolveAddr(va, false);
        if (o < 0) { lastStatus = 1; reqPf = 1; return 0n; }
        return dv.getBigUint64(o, true);
      },
      kwfex_gva_store_u8_v1: (_c, va, val) => {
        const o = resolveAddr(va, true);
        if (o < 0) { lastStatus = 1; reqPf = 1; return 1; }
        dv.setUint8(o, val & 0xff);
        return 0;
      },
      kwfex_gva_store_u16_v1: (_c, va, val) => {
        const o = resolveAddr(va, true);
        if (o < 0) { lastStatus = 1; reqPf = 1; return 1; }
        dv.setUint16(o, val & 0xffff, true);
        return 0;
      },
      kwfex_gva_store_u32_v1: (_c, va, val) => {
        const o = resolveAddr(va, true);
        if (o < 0) { lastStatus = 1; reqPf = 1; return 1; }
        dv.setUint32(o, val >>> 0, true);
        return 0;
      },
      kwfex_gva_store_u64_v1: (_c, va, val) => {
        const o = resolveAddr(va, true);
        if (o < 0) { lastStatus = 1; reqPf = 1; return 1; }
        dv.setBigUint64(o, u64(val), true);
        return 0;
      },
    },
  };
}

function makeBackingMemory(wasmBytes) {
  const parsed = parseWasmMemorySections(wasmBytes);
  const imp = parsed.importedMemories.find((m) => `${m.module}.${m.name}` === BACKING_IMPORT_FULL);
  assert.ok(imp, `missing ${BACKING_IMPORT_FULL}`);
  // Allocate enough pages for both TLBs (512 KiB) + 2 guest pages = 12 Wasm pages (768 KiB)
  const minPages = imp.minimum > 12n ? imp.minimum : 12n;
  const maxPages = imp.maximum === null
    ? (minPages + 16n)
    : (!imp.shared && imp.maximum > 32768n ? 32768n : imp.maximum);
  assert.ok(maxPages >= minPages, "invalid mock memory limits");
  const desc = imp.memory64
    ? { initial: minPages, maximum: maxPages, address: "i64", ...(imp.shared ? { shared: true } : {}) }
    : { initial: Number(minPages), maximum: Number(maxPages), ...(imp.shared ? { shared: true } : {}) };
  return new WebAssembly.Memory(desc);
}

function buildReq136({ variant, dstVa, srcVa, w, h, stride, constAlpha, alphaFmt, compression }) {
  const buf = new Uint8Array(136);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, 0x44424c4e, true);
  dv.setUint32(4, 1, true);
  dv.setUint32(8, variant, true);
  dv.setUint32(12, 1, true); // 1 rect
  dv.setBigUint64(16, 0n, true);
  dv.setInt32(24, 0, true);
  dv.setInt32(28, 0, true);
  dv.setUint8(32, 0); // AC_SRC_OVER
  dv.setUint8(33, 0);
  dv.setUint8(34, constAlpha);
  dv.setUint8(35, alphaFmt);
  dv.setUint32(36, 0, true);
  const writeSurf = (off, va) => {
    dv.setBigUint64(off, va, true);
    dv.setInt32(off + 8, w, true);
    dv.setInt32(off + 12, h, true);
    dv.setInt32(off + 16, stride, true);
    dv.setUint32(off + 20, 32, true);
    dv.setUint32(off + 24, compression, true);
    dv.setUint32(off + 28, 0x00ff0000, true);
    dv.setUint32(off + 32, 0x0000ff00, true);
    dv.setUint32(off + 36, 0x000000ff, true);
    dv.setUint8(off + 40, 16);
    dv.setUint8(off + 41, 8);
    dv.setUint8(off + 42, 0);
    dv.setUint8(off + 43, 8);
    dv.setUint8(off + 44, 8);
    dv.setUint8(off + 45, 8);
    dv.setUint16(off + 46, 0, true);
  };
  writeSurf(40, dstVa);
  writeSurf(88, srcVa);
  const rects = new Uint8Array(16);
  const rdv = new DataView(rects.buffer);
  rdv.setInt32(0, 0, true);
  rdv.setInt32(4, 0, true);
  rdv.setInt32(8, w, true);
  rdv.setInt32(12, h, true);
  return { reqBytes: buf, rectsBytes: rects };
}

let checks = 0;

// 1. Verify u64() preserves unsigned wire bits from signed Wasm BigInt results
assert.equal(u64(-1n), INVALID_TAG);
assert.equal(u64(-9223372036854775808n), CODE_FLAG);
checks += 2;

// 2. Verify 9-arm manifest shape
assert.equal(ARM_ORDER.length, 9);
assert.equal(ARM_DEFS.A_stock_kwemu.liveD, false);
assert.equal(ARM_DEFS.D0_inline_no_mru.liveD, true);
assert.equal(ARM_DEFS.E_page_chunked_hoisted.liveD, true);
assert.equal(ARM_DEFS.F_private_wasm_simd.ceilingOnly, true);
checks += 4;

// 3. Verify TIMING-ROUTE-1231-1511 parity guard catches 23 vs 151, SMC, and fallback bugs
const goodBase = { arm: "C", dispatchAttempts: 5, wasmBlendCommits: 5, variant8888: 4, variant32: 1, x86FallbackCalls: 0, codeFlagDirectWriteViolations: 0 };
assert.equal(assertComparableArmStats(goodBase, { ...goodBase, arm: "D0" }), true);
assert.throws(() => assertComparableArmStats({ ...goodBase, dispatchAttempts: 23 }, { ...goodBase, arm: "D0", dispatchAttempts: 151 }), /dispatchAttempts mismatch/);
assert.throws(() => assertComparableArmStats(goodBase, { ...goodBase, arm: "D0", codeFlagDirectWriteViolations: 1 }), /SMC SAFETY FAIL/);
assert.throws(() => assertComparableArmStats(goodBase, { ...goodBase, arm: "D0", x86FallbackCalls: 1 }), /NO-FALLTHROUGH FAIL/);
checks += 4;

// 4. Attest REAL H3 #111 @ e75803f3 (18305983613) Mode C, D0, and Z3E modules (UP64 + UP32)
const modeCBytes = readFileSync(resolve(h3Dir, "kwfex_wine_dib_mode_c.wasm"));
const cAtt = attestC2V11Module(modeCBytes, { profile: "up64", requireModeD: false });
assert.equal(cAtt.mode, "C");
checks += 1;

const dTargets = [
  { file: "kwfex_wine_dib_mode_d_up64_shared.wasm", profile: "up64", mode: "d", expectWp: false },
  { file: "kwfex_wine_dib_mode_d_up32_shared.wasm", profile: "up32", mode: "d", expectWp: false },
  { file: "kwfex_wine_dib_z3e_up64_shared.wasm", profile: "up64", mode: "z3e", expectWp: false },
  { file: "kwfex_wine_dib_z3e_up32_shared.wasm", profile: "up32", mode: "z3e", expectWp: false },
  { file: "kwfex_wine_dib_z3e_wp_up64_shared.wasm", profile: "up64", mode: "z3e", expectWp: true },
  { file: "kwfex_wine_dib_z3e_wp_up32_shared.wasm", profile: "up32", mode: "z3e", expectWp: true },
  { file: "kwfex_wine_dib_d0_up64_c2.wasm", profile: "up64", mode: "d", expectWp: false },
  { file: "kwfex_wine_dib_z3e_up64_c2.wasm", profile: "up64", mode: "z3e", expectWp: false },
  { file: "kwfex_wine_dib_z3e_wp_up64_c2.wasm", profile: "up64", mode: "z3e", expectWp: true },
  { file: "kwfex_wine_dib_z3e_v128_wp_up64_c2.wasm", profile: "up64", mode: "z3e", expectWp: true, expectV128: true },
];

for (const t of dTargets) {
  const bytes = readFileSync(resolve(h3Dir, t.file));
  const mem = makeBackingMemory(bytes);
  const att = attestC2V11Module(bytes, {
    profile: t.profile,
    expectedMemory: { shared: mem.buffer instanceof SharedArrayBuffer, byteLength: mem.buffer.byteLength },
    requireModeD: true,
  });
  assert.equal(att.ok, true);
  assert.equal(att.backingMemIdx, 0);
  assert.equal(att.privateMemIdx, 1);
  assert.equal(att.activeDataOnBacking, 0);
  assert.equal(att.backingImportName, BACKING_IMPORT_FULL);
  assert.equal(att.hasCheckWriteImport, t.expectWp, `${t.file} check_write import expectation mismatch`);
  checks += 6;

  // Negative check: wrong profile width MUST fail closed!
  assert.throws(
    () => attestC2V11Module(bytes, { profile: t.profile === "up64" ? "up32" : "up64", requireModeD: true }),
    /memory64/,
  );
  checks += 1;

  // Negative check: wrong sharedness MUST fail closed!
  assert.throws(
    () => attestC2V11Module(bytes, { profile: t.profile, expectedMemory: { shared: !att.backingShared }, requireModeD: true }),
    /sharedness/,
  );
  checks += 1;

  // Execute a real 4x2 blend_8888 call against mock C2 #118 surface & verify byte-exact parity vs Mode C!
  const mock = makeMockC2Kernel(mem, t.profile);
  const layout = readC2Layout(mock.kernel, mem, t.profile);
  assert.equal(layout.abi, "10");
  assert.equal(layout.invalid_tag, INVALID_TAG.toString());
  assert.equal(layout.code_flag, CODE_FLAG.toString());
  checks += 3;

  const dv = new DataView(mem.buffer);
  for (let i = 0; i < 8; i++) {
    dv.setUint32(mock.dstOff + i * 4, 0xff204060, true);
    dv.setUint32(mock.srcOff + i * 4, 0x80a05020, true);
  }
  const { reqBytes, rectsBytes } = buildReq136({
    variant: KWFEX_WINE_VARIANT_8888,
    dstVa: mock.dstVa,
    srcVa: mock.srcVa,
    w: 4,
    h: 2,
    stride: 16,
    constAlpha: 255,
    alphaFmt: 1,
    compression: 0,
  });

  const disp = createWineInlineDDispatcher({
    moduleBytes: bytes,
    profile: t.profile,
    mode: t.mode,
    preferZ3EV128: Boolean(t.expectV128),
  });
  if (t.expectV128) {
    // H3 18324197637 builds z3e_v128_wp_up64_c2.wasm with KWFEX_Z3E_V128_DROPIN=1,
    // exporting SIMD-compiled drop-in kwfex_z3e_blend_{8888,32} (or optional *_v128).
    assert.equal(
      att.hasZ3EBlend8888V128 || att.hasZ3EBlend8888,
      true,
      `${t.file} must export kwfex_z3e_blend_8888_v128 or drop-in kwfex_z3e_blend_8888`,
    );
    assert.equal(
      att.hasZ3EBlend32V128 || att.hasZ3EBlend32,
      true,
      `${t.file} must export kwfex_z3e_blend_32_v128 or drop-in kwfex_z3e_blend_32`,
    );
    checks += 2;
  }
  assert.equal(disp.getStats().liveWineModeDAccepted, false);
  const res = disp.dispatchBlend({
    kernel: mock.kernel,
    memory: mem,
    cpu: 1n,
    variant: KWFEX_WINE_VARIANT_8888,
    dstBitsVa: mock.dstVa,
    srcBitsVa: mock.srcVa,
    reqBytes,
    rectsBytes,
    z3eArgs: { w: 4, h: 2, stride: 16, constAlpha: 255, alphaFmt: 1, srcCompression: 0 },
  });
  assert.equal(res.status, KWFEX_WINE_BLEND_OK, `${t.file} blend_8888 status=${res.status}`);
  assert.equal(res.requiredPageFault, false);
  const dOut = Array.from({ length: 8 }, (_, i) => dv.getUint32(mock.dstOff + i * 4, true));

  // Verify exact parity vs checked Mode C
  const dispC = createWineInlineDDispatcher({ moduleBytes: modeCBytes, profile: t.profile, mode: "c" });
  for (let i = 0; i < 8; i++) dv.setUint32(mock.dstOff + i * 4, 0xff204060, true);
  const resC = dispC.dispatchBlend({
    kernel: mock.kernel,
    memory: mem,
    cpu: 1n,
    variant: KWFEX_WINE_VARIANT_8888,
    dstBitsVa: mock.dstVa,
    srcBitsVa: mock.srcVa,
    reqBytes,
    rectsBytes,
  });
  assert.equal(resC.status, KWFEX_WINE_BLEND_OK);
  const cOut = Array.from({ length: 8 }, (_, i) => dv.getUint32(mock.dstOff + i * 4, true));
  assert.deepEqual(dOut, cOut, `${t.file} output diverged from Mode C`);
  assert.equal(disp.getStats().inlineReadHits === "0" && t.mode === "d" ? false : true, true);
  checks += 4;

  // Verify Z3E v32 (14-arg blend_32) parity directly against Mode C (zero fallback on 18312398100!)
  if (t.mode === "z3e") {
    assert.equal(att.hasZ3EBlend32, true, `${t.file} must export kwfex_z3e_blend_32 (18312398100)`);
    for (let i = 0; i < 8; i++) dv.setUint32(mock.dstOff + i * 4, 0xff204060, true);
    const r32 = disp.dispatchBlend({
      kernel: mock.kernel,
      memory: mem,
      cpu: 1n,
      variant: KWFEX_WINE_VARIANT_32,
      dstBitsVa: mock.dstVa,
      srcBitsVa: mock.srcVa,
      z3eArgs: { w: 4, h: 2, stride: 16, dStride: 16, sStride: 16, rShift: 16, gShift: 8, bShift: 0, rLen: 8, gLen: 8, bLen: 8, constAlpha: 255, alphaFmt: 0 },
    });
    assert.equal(r32.status, KWFEX_WINE_BLEND_OK, `${t.file} blend_32 status=${r32.status}`);
    const z32Out = Array.from({ length: 8 }, (_, i) => dv.getUint32(mock.dstOff + i * 4, true));
    const { reqBytes: req32, rectsBytes: rects32 } = buildReq136({
      variant: KWFEX_WINE_VARIANT_32,
      dstVa: mock.dstVa,
      srcVa: mock.srcVa,
      w: 4,
      h: 2,
      stride: 16,
      constAlpha: 255,
      alphaFmt: 0,
      compression: 0,
    });
    for (let i = 0; i < 8; i++) dv.setUint32(mock.dstOff + i * 4, 0xff204060, true);
    const c32 = dispC.dispatchBlend({ kernel: mock.kernel, memory: mem, cpu: 1n, variant: KWFEX_WINE_VARIANT_32, dstBitsVa: mock.dstVa, srcBitsVa: mock.srcVa, reqBytes: req32, rectsBytes: rects32 });
    assert.equal(c32.status, KWFEX_WINE_BLEND_OK);
    const c32Out = Array.from({ length: 8 }, (_, i) => dv.getUint32(mock.dstOff + i * 4, true));
    assert.deepEqual(z32Out, c32Out, `${t.file} blend_32 diverged from Mode C`);
    checks += 4;

    // Cold tlbW -> -5 -> check_write warms tlbW -> single retry succeeds (12-import z3e_up64_c2)
    // AND COW-RO tlbW -> -5 -> check_write latches requiredPageFault with 0 partial writes!
    if (t.file === "kwfex_wine_dib_z3e_up64_c2.wasm") {
      const zVpn = mock.dstVa >> 12n;
      const zIdx = zVpn & (DTLB_ENTRIES - 1n);
      const tlbWEntryOff = Number(64n + DTLB_ENTRIES * 16n + zIdx * 16n);
      const savedTag = dv.getBigUint64(tlbWEntryOff, true);
      const savedAdd = dv.getBigUint64(tlbWEntryOff + 8, true);
      // 1) Simulate cold tlbW (invalidated tag, writable page)
      dv.setBigUint64(tlbWEntryOff, INVALID_TAG, true);
      for (let i = 0; i < 8; i++) dv.setUint32(mock.dstOff + i * 4, 0xff204060, true);
      const coldArgs = {
        kernel: mock.kernel,
        memory: mem,
        cpu: 1n,
        variant: KWFEX_WINE_VARIANT_8888,
        dstBitsVa: mock.dstVa,
        srcBitsVa: mock.srcVa,
        z3eArgs: { w: 4, h: 2, stride: 16, constAlpha: 255, alphaFmt: 1, srcCompression: 0 },
      };
      const rCold = disp.dispatchBlend(coldArgs);
      assert.equal(rCold.status, -5, "12-import z3e must return -5 on cold tlbW");
      for (let i = 0; i < 8; i++) assert.equal(dv.getUint32(mock.dstOff + i * 4, true), 0xff204060, "0 partial writes on -5");
      // Simulate check_write warming tlbW, then retry once in-place
      dv.setBigUint64(tlbWEntryOff, savedTag, true);
      dv.setBigUint64(tlbWEntryOff + 8, savedAdd, true);
      const rRetry = disp.dispatchBlend({ ...coldArgs, isRetry: true });
      assert.equal(rRetry.status, KWFEX_WINE_BLEND_OK, "12-import z3e retry after tlbW warm must succeed");
      const retryOut = Array.from({ length: 8 }, (_, i) => dv.getUint32(mock.dstOff + i * 4, true));
      assert.deepEqual(retryOut, cOut, "z3e cold->warm retry output must match Mode C");
      checks += 4;
    }
  }
}

// Optional C1 #116 @ 99dbe035 (18328048489) scalar + auto-SIMD contract + resident reuse check!
if (c1Dir) {
  for (const autoFile of [
    "wine-auto-hoist-mode-d-up64-c2.wasm",
    "wine-auto-hoist-simd-mode-d-up64-c2.wasm",
  ]) {
    const autoBytes = readFileSync(resolve(c1Dir, autoFile));
    const autoMem = makeBackingMemory(autoBytes);
    const autoAtt = attestC2V11Module(autoBytes, {
      profile: "up64",
      expectedMemory: { shared: autoMem.buffer instanceof SharedArrayBuffer, byteLength: autoMem.buffer.byteLength },
      requireModeD: true,
    });
    assert.equal(autoAtt.hasEAutoBlend8888, true, `${autoFile} missing kwfex_wine_blend_8888`);
    assert.equal(autoAtt.hasEAutoBlend32, true, `${autoFile} missing kwfex_wine_blend_32`);
    const autoMock = makeMockC2Kernel(autoMem, "up64");
    const adv = new DataView(autoMem.buffer);
    for (let i = 0; i < 8; i++) {
      adv.setUint32(autoMock.dstOff + i * 4, 0xff204060, true);
      adv.setUint32(autoMock.srcOff + i * 4, 0x80a05020, true);
    }
    const autoDisp = createWineInlineDDispatcher({
      moduleBytes: autoBytes,
      profile: "up64",
      mode: "e_auto",
      residentInstance: true,
    });
    const autoSurf = (va) => ({
      bitsVa: va, bitCount: 32, width: 4, height: 2, stride: 16, compression: 0,
      redMask: 0x00ff0000, greenMask: 0x0000ff00, blueMask: 0x000000ff,
      redShift: 16, greenShift: 8, blueShift: 0, redLen: 8, greenLen: 8, blueLen: 8,
    });
    const autoArgs = {
      kernel: autoMock.kernel,
      memory: autoMem,
      cpu: 1n,
      variant: KWFEX_WINE_VARIANT_8888,
      dstBitsVa: autoMock.dstVa,
      srcBitsVa: autoMock.srcVa,
      eAutoArgs: { dst: autoSurf(autoMock.dstVa), src: autoSurf(autoMock.srcVa), rect: { left: 0, top: 0, right: 4, bottom: 2 }, offsetX: 0, offsetY: 0 },
    };
    const r1 = autoDisp.dispatchBlend(autoArgs);
    assert.equal(r1.status, KWFEX_WINE_BLEND_OK);
    const autoOut = Array.from({ length: 8 }, (_, i) => adv.getUint32(autoMock.dstOff + i * 4, true));
    const r2 = autoDisp.dispatchBlend(autoArgs);
    assert.equal(r2.status, KWFEX_WINE_BLEND_OK);
    assert.equal(autoDisp.getStats().residentInstanceCreates, 1);
    assert.equal(autoDisp.getStats().residentInstanceReuses, 1);

    // Exact parity vs Mode C with matching BLENDFUNCTION={0, 0, 220, 0}
    const cDisp2 = createWineInlineDDispatcher({ moduleBytes: modeCBytes, profile: "up64", mode: "c" });
    for (let i = 0; i < 8; i++) adv.setUint32(autoMock.dstOff + i * 4, 0xff204060, true);
    const { reqBytes: req220, rectsBytes: rects220 } = buildReq136({
      variant: KWFEX_WINE_VARIANT_8888, dstVa: autoMock.dstVa, srcVa: autoMock.srcVa,
      w: 4, h: 2, stride: 16, constAlpha: 220, alphaFmt: 0, compression: 0,
    });
    assert.equal(cDisp2.dispatchBlend({ kernel: autoMock.kernel, memory: autoMem, cpu: 1n, variant: KWFEX_WINE_VARIANT_8888, dstBitsVa: autoMock.dstVa, srcBitsVa: autoMock.srcVa, reqBytes: req220, rectsBytes: rects220 }).status, KWFEX_WINE_BLEND_OK);
    const cOut220 = Array.from({ length: 8 }, (_, i) => adv.getUint32(autoMock.dstOff + i * 4, true));
    assert.deepEqual(autoOut, cOut220, `${autoFile} blend_8888 (sca=220, af=0) diverged from Mode C`);
    checks += 8;
  }
}

console.log(
  `Z2_INLINE_D_BRIDGE_CONTRACT=PASS checks=${checks} targets=${dTargets.length} e_auto=${Boolean(c1Dir)} liveLinuxIntegration=false liveWineModeDAccepted=false`,
);

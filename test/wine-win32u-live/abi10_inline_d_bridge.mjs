// SPDX-License-Identifier: MIT
/*
 * Synchronous C2 #118-compatible live ABI 10 inline D0 / Group E host adapter
 * for Wine 11.0 wow64 and matched GE-Proton11-20 win32u AlphaBlend dispatch.
 *
 * Strictly aligns to:
 *   - C2 #118 @ b6efdebe (host_dispatch.mjs / emit_profile.mjs):
 *       * Backing memory import name: `kwfex_guestva_backing.mem`
 *       * Per-dispatch fresh WebAssembly.Instance (zero retained CPU base or
 *         backing-memory view across unwind, fault, or re-entry)
 *       * `u64(v)` unsigned wire-bit preservation (`BigInt.asUintN(64, v)`)
 *       * `kwfex_inline_layout_value_v1(0..16)` target attestation
 *       * `kwfex_inline_binding_allowed_v1(cpu) === 1`
 *       * `kwfex_inline_tlb_{read,write}_base_v1(cpu)` bounds/alignment check
 *       * Unmasked `code_flag = 1n << 63n`
 *   - Coordinator Contract Amendment V1.1:
 *       * Primary local-private:    (backingMemIdx=0, privateMemIdx=1)
 *       * Optional imported-priv:   (privateMemIdx=0, backingMemIdx=1)
 *       * Zero active data segments on backing memory
 *       * Exact memory64/shared/min/max match vs live kernel Memory
 *   - H3 #111 @ e75803f3 (18305983613) Wine 11.0 DIB Mode C / D0 / D2 / D4 / Z3E
 *   - THUNK-FAULT-RESTART-1231 (#155) & TIMING-ROUTE-1231-1511 parity guard
 *
 * NOTE: Wiring this adapter does NOT claim live Wine Mode D acceptance.
 * Actual live acceptance requires a passing pinned C2 #118 kernel artifact.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export const BACKING_IMPORT_MODULE = "kwfex_guestva_backing";
export const BACKING_IMPORT_NAME = "mem";
export const BACKING_IMPORT_FULL = `${BACKING_IMPORT_MODULE}.${BACKING_IMPORT_NAME}`;

export const KWFEX_WINE_BLEND_OK = 0;
export const KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED = 1;
export const KWFEX_WINE_BLEND_ERR_INVALID_ARG = 2;
export const KWFEX_WINE_BLEND_ERR_GUEST_FAULT = 3;
export const KWFEX_WINE_BLEND_ERR_INTERNAL = 4;
export const KWFEX_WINE_VARIANT_8888 = 1;
export const KWFEX_WINE_VARIANT_32 = 2;
export const CODE_FLAG = 1n << 63n;
export const INVALID_TAG = 0xffffffffffffffffn;
export const DTLB_ENTRIES = 16384n;
export const PAGE_SHIFT = 12;
export const PAGE_BYTES = 65536n; // Wasm linear memory page size (64 KiB)

export const REQUIRED_GUEST_IMPORTS = Object.freeze([
  "kwfex_guestva.load_u8",
  "kwfex_guestva.load_u16",
  "kwfex_guestva.load_u32",
  "kwfex_guestva.load_u64",
  "kwfex_guestva.store_u8",
  "kwfex_guestva.store_u16",
  "kwfex_guestva.store_u32",
  "kwfex_guestva.store_u64",
  "kwfex_guestva.last_status",
]);

export const REQUIRED_TLB_IMPORTS = Object.freeze([
  "kwfex_guestva.tlb_r_base",
  "kwfex_guestva.tlb_w_base",
  "kwfex_guestva.tlb_valid",
]);

export function u64(value) {
  const integer = typeof value === "bigint" ? value : BigInt(value);
  return BigInt.asUintN(64, integer);
}

export function u32(value) {
  return Number(BigInt.asUintN(32, u64(value)));
}

export function toIndex(value, label) {
  const number = Number(u64(value));
  assert.ok(
    Number.isSafeInteger(number) && number >= 0,
    `${label} is outside the supported JS safe-integer linear-memory range`,
  );
  return number;
}

// ---- Pure-JS WebAssembly binary section inspector (Amendment V1.1 gate) ----
function readUleb(bytes, state, bits = 32) {
  let value = 0n;
  let shift = 0n;
  for (let i = 0; i < Math.ceil(bits / 7) + 1; i++) {
    assert.ok(state.pos < state.end, "truncated Wasm ULEB");
    const byte = bytes[state.pos++];
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      assert.ok(value < (1n << BigInt(bits)), `Wasm ULEB overflows ${bits} bits`);
      return value;
    }
    shift += 7n;
  }
  throw new Error("unterminated Wasm ULEB");
}

function readName(bytes, state) {
  const length = Number(readUleb(bytes, state, 32));
  assert.ok(state.pos + length <= state.end, "truncated Wasm name");
  const value = new TextDecoder("utf-8", { fatal: true }).decode(
    bytes.subarray(state.pos, state.pos + length),
  );
  state.pos += length;
  return value;
}

function readMemoryLimits(bytes, state) {
  const flags = Number(readUleb(bytes, state, 32));
  assert.equal(flags & ~7, 0, `unsupported Wasm memory flags 0x${flags.toString(16)}`);
  const hasMaximum = (flags & 1) !== 0;
  const shared = (flags & 2) !== 0;
  const memory64 = (flags & 4) !== 0;
  const width = memory64 ? 64 : 32;
  const minimum = readUleb(bytes, state, width);
  const maximum = hasMaximum ? readUleb(bytes, state, width) : null;
  if (shared) assert.notEqual(maximum, null, "shared memory import requires a maximum");
  if (maximum !== null) assert.ok(maximum >= minimum, "invalid memory limits (max < min)");
  return { memory64, shared, minimum, maximum };
}

function skipLeb(bytes, state, maxBytes = 10) {
  for (let i = 0; i < maxBytes; i++) {
    assert.ok(state.pos < state.end, "truncated Wasm LEB");
    if ((bytes[state.pos++] & 0x80) === 0) return;
  }
  throw new Error("unterminated Wasm LEB");
}

function skipConstExpr(bytes, state) {
  while (state.pos < state.end) {
    const op = bytes[state.pos++];
    if (op === 0x0b) return;
    if (op === 0x41 || op === 0x42) skipLeb(bytes, state, 10);
    else if (op === 0x23) skipLeb(bytes, state, 5);
    else if (op === 0xd0) state.pos += 1;
    else if (op === 0xd2) skipLeb(bytes, state, 5);
    else if (op === 0x43) state.pos += 4;
    else if (op === 0x44) state.pos += 8;
    else if (op === 0xfd) {
      const sub = Number(readUleb(bytes, state, 32));
      if (sub === 12) state.pos += 16;
      else throw new Error(`unsupported SIMD opcode ${sub} in data init expr`);
    } else {
      throw new Error(`unsupported opcode 0x${op.toString(16)} in data init expr`);
    }
  }
  throw new Error("unterminated data init expr");
}

export function parseWasmMemorySections(wasmBytes) {
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  assert.ok(
    bytes.length >= 8 && bytes[0] === 0x00 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d,
    "invalid Wasm magic",
  );
  const importedMemories = [];
  const definedMemories = [];
  const exportedMemories = [];
  const activeDataMemories = [];
  const importedFuncs = [];
  const exportedNames = new Set();

  let pos = 8;
  while (pos < bytes.length) {
    const id = bytes[pos++];
    const head = { pos, end: bytes.length };
    const len = Number(readUleb(bytes, head, 32));
    const end = head.pos + len;
    assert.ok(end <= bytes.length, `Wasm section ${id} exceeds module length`);
    const st = { pos: head.pos, end };

    if (id === 2) {
      const count = Number(readUleb(bytes, st, 32));
      for (let i = 0; i < count; i++) {
        const module = readName(bytes, st);
        const name = readName(bytes, st);
        const kind = bytes[st.pos++];
        if (kind === 0) {
          readUleb(bytes, st, 32);
          importedFuncs.push(`${module}.${name}`);
        } else if (kind === 1) {
          st.pos += 1;
          const flags = Number(readUleb(bytes, st, 32));
          readUleb(bytes, st, 32);
          if (flags & 1) readUleb(bytes, st, 32);
        } else if (kind === 2) {
          importedMemories.push({
            index: importedMemories.length,
            module,
            name,
            ...readMemoryLimits(bytes, st),
          });
        } else if (kind === 3) {
          st.pos += 2;
        } else if (kind === 4) {
          st.pos += 1;
          readUleb(bytes, st, 32);
        } else {
          throw new Error(`unsupported Wasm import kind ${kind}`);
        }
      }
    } else if (id === 5) {
      const count = Number(readUleb(bytes, st, 32));
      for (let i = 0; i < count; i++) {
        definedMemories.push({
          index: importedMemories.length + definedMemories.length,
          ...readMemoryLimits(bytes, st),
        });
      }
    } else if (id === 7) {
      const count = Number(readUleb(bytes, st, 32));
      for (let i = 0; i < count; i++) {
        const name = readName(bytes, st);
        const kind = bytes[st.pos++];
        const idx = Number(readUleb(bytes, st, 32));
        exportedNames.add(name);
        if (kind === 2) exportedMemories.push({ name, index: idx });
      }
    } else if (id === 11) {
      const count = Number(readUleb(bytes, st, 32));
      for (let i = 0; i < count; i++) {
        const flags = Number(readUleb(bytes, st, 32));
        if (flags === 0) {
          activeDataMemories.push(0);
          skipConstExpr(bytes, st);
        } else if (flags === 1) {
          // passive segment
        } else if (flags === 2) {
          const memIdx = Number(readUleb(bytes, st, 32));
          activeDataMemories.push(memIdx);
          skipConstExpr(bytes, st);
        } else {
          throw new Error(`unsupported Wasm data segment flags ${flags}`);
        }
        const byteLen = Number(readUleb(bytes, st, 32));
        st.pos += byteLen;
      }
    }
    pos = end;
  }
  return { importedMemories, definedMemories, exportedMemories, activeDataMemories, importedFuncs, exportedNames };
}

/**
 * Fail-closed Amendment V1.1 attestation matching C2 #118 @ b6efdebe.
 */
export function attestC2V11Module(wasmBytes, { profile, expectedMemory = null, requireModeD = true } = {}) {
  assert.ok(profile === "up32" || profile === "up64", `invalid profile: ${profile}`);
  const parsed = parseWasmMemorySections(wasmBytes);
  const funcSet = new Set(parsed.importedFuncs);
  for (const req of REQUIRED_GUEST_IMPORTS) {
    assert.ok(funcSet.has(req), `missing required GuestVA import ${req}`);
  }
  if (!requireModeD) {
    assert.equal(
      parsed.importedMemories.some((m) => `${m.module}.${m.name}` === BACKING_IMPORT_FULL),
      false,
      "Mode C module must not import raw backing memory",
    );
    return {
      ok: true,
      mode: "C",
      profile,
      backingMemIdx: -1,
      privateMemIdx: 0,
      backingImport: null,
      activeDataOnBacking: 0,
      importedFuncs: parsed.importedFuncs,
    };
  }

  for (const req of REQUIRED_TLB_IMPORTS) {
    assert.ok(funcSet.has(req), `Mode D module missing required TLB import ${req}`);
  }
  assert.ok(parsed.exportedNames.has("kwfex_inline_layout_info"), "Mode D missing kwfex_inline_layout_info export");

  let layoutKind;
  let backingMemIdx;
  let privateMemIdx;
  let backingImport;
  if (parsed.importedMemories.length === 1 && parsed.definedMemories.length === 1) {
    backingImport = parsed.importedMemories[0];
    assert.equal(
      `${backingImport.module}.${backingImport.name}`,
      BACKING_IMPORT_FULL,
      `V1.1 fail-closed: backing import must be ${BACKING_IMPORT_FULL}, got ${backingImport.module}.${backingImport.name}`,
    );
    layoutKind = "local_private_backing0_private1";
    backingMemIdx = 0;
    privateMemIdx = 1;
  } else if (parsed.importedMemories.length === 2 && parsed.definedMemories.length === 0) {
    backingImport = parsed.importedMemories[1];
    assert.equal(
      `${backingImport.module}.${backingImport.name}`,
      BACKING_IMPORT_FULL,
      `V1.1 fail-closed: backing import at idx 1 must be ${BACKING_IMPORT_FULL}, got ${backingImport.module}.${backingImport.name}`,
    );
    layoutKind = "imported_private_private0_backing1";
    privateMemIdx = 0;
    backingMemIdx = 1;
  } else {
    throw new Error(
      `V1.1 fail-closed: illegal memory layout (imported=${parsed.importedMemories.length}, defined=${parsed.definedMemories.length})`,
    );
  }

  assert.equal(backingImport.index, backingMemIdx, "backing memory import index mismatch");
  const privExport = parsed.exportedMemories.find((m) => m.name === "memory");
  assert.ok(privExport && privExport.index === privateMemIdx, "exported private memory index mismatch");

  const activeOnBacking = parsed.activeDataMemories.filter((idx) => idx === backingMemIdx).length;
  assert.equal(activeOnBacking, 0, `V1.1 fail-closed: ${activeOnBacking} active data segment(s) target backing memory`);

  const expectMem64 = profile === "up64";
  assert.equal(
    backingImport.memory64,
    expectMem64,
    `V1.1 fail-closed: backing memory64=${backingImport.memory64} mismatches profile=${profile}`,
  );

  if (expectedMemory) {
    assert.equal(
      backingImport.shared,
      Boolean(expectedMemory.shared),
      `V1.1 fail-closed: backing sharedness mismatch (module=${backingImport.shared}, kernel=${expectedMemory.shared})`,
    );
    if (expectedMemory.byteLength != null) {
      const byteLength = BigInt(expectedMemory.byteLength);
      assert.equal(byteLength % PAGE_BYTES, 0n, "kernel memory byte length is not a whole Wasm page count");
      const currentPages = byteLength / PAGE_BYTES;
      assert.ok(currentPages >= backingImport.minimum, "kernel memory below D backing import minimum");
      assert.ok(
        backingImport.maximum === null || currentPages <= backingImport.maximum,
        "kernel memory exceeds D backing import maximum",
      );
    }
    if (expectedMemory.maxPages != null) {
      assert.equal(backingImport.maximum, BigInt(expectedMemory.maxPages), "backing max pages mismatch");
    }
  }

  return {
    ok: true,
    amendment: "V1.1",
    mode: "D",
    profile,
    layoutKind,
    backingMemIdx,
    privateMemIdx,
    backingImportName: BACKING_IMPORT_FULL,
    backingMemory64: backingImport.memory64,
    backingShared: backingImport.shared,
    backingMinPages: backingImport.minimum.toString(),
    backingMaxPages: backingImport.maximum === null ? null : backingImport.maximum.toString(),
    activeDataOnBacking: 0,
    importedFuncs: parsed.importedFuncs,
    hasStatsExport: parsed.exportedNames.has("kwfex_inline_stats"),
    hasCheckWriteImport: funcSet.has("kwfex_guestva.check_write"),
    hasZ3EBlend8888: parsed.exportedNames.has("kwfex_z3e_blend_8888"),
    hasZ3EBlend8888V128: parsed.exportedNames.has("kwfex_z3e_blend_8888_v128"),
    hasZ3EBlend32: parsed.exportedNames.has("kwfex_z3e_blend_32"),
    hasZ3EBlend32V128: parsed.exportedNames.has("kwfex_z3e_blend_32_v128"),
    hasEAutoBlend8888: parsed.exportedNames.has("kwfex_wine_blend_8888"),
    hasEAutoBlend32: parsed.exportedNames.has("kwfex_wine_blend_32"),
    hasC1AtomicBlend8888: parsed.exportedNames.has("kwfex_c1_atomic_blend_8888"),
    hasC1AtomicBlend32: parsed.exportedNames.has("kwfex_c1_atomic_blend_32"),
    hasC1AtomicBlend8888SrcAlpha255: parsed.exportedNames.has("kwfex_c1_atomic_blend_8888_src_alpha_255"),
    hasC1AtomicBlend8888SrcAlpha200: parsed.exportedNames.has("kwfex_c1_atomic_blend_8888_src_alpha_200"),
    hasC1AtomicBlend32SrcAlpha255: parsed.exportedNames.has("kwfex_c1_atomic_blend_32_src_alpha_255"),
    hasC1AtomicBlend32SrcAlpha200: parsed.exportedNames.has("kwfex_c1_atomic_blend_32_src_alpha_200"),
    hasWbiDispatchReq: parsed.exportedNames.has("kwfex_wbi_dispatch_req"),
  };
}

/**
 * Reads C2 #118 @ b6efdebe's build-derived kwemu layout via
 * `kwfex_inline_layout_value_v1(0..16)` using unsigned `u64()` wire bits.
 */
export function readC2Layout(kernel, memory, profile) {
  const fields = [
    "adapter_pointer_bits",
    "st_bytes",
    "st_m_offset",
    "cpu_bytes",
    "cpu_priv_offset",
    "tlb_r_offset",
    "tlb_w_offset",
    "tlb_entry_bytes",
    "tag_offset",
    "add_offset",
    "dtlb_entries",
    "invalid_tag",
    "code_flag",
    "page_shift",
    "abi",
    "tlb_r_priv_offset",
    "tlb_w_priv_offset",
  ];
  const values = Object.fromEntries(
    fields.map((name, idx) => [name, u64(kernel.kwfex_inline_layout_value_v1(idx)).toString()]),
  );
  assert.ok(values.adapter_pointer_bits === "32" || values.adapter_pointer_bits === "64", "invalid adapter pointer width");
  assert.equal(values.abi, "10", `${profile}: ABI 10 required`);
  assert.equal(values.tlb_entry_bytes, "16");
  assert.equal(values.tag_offset, "0");
  assert.equal(values.add_offset, "8");
  assert.equal(values.dtlb_entries, DTLB_ENTRIES.toString());
  assert.equal(values.invalid_tag, INVALID_TAG.toString());
  assert.equal(values.code_flag, CODE_FLAG.toString());
  assert.equal(values.page_shift, String(PAGE_SHIFT));
  assert.equal(values.tlb_r_offset, String(BigInt(values.cpu_priv_offset) + BigInt(values.tlb_r_priv_offset)));
  assert.equal(values.tlb_w_offset, String(BigInt(values.cpu_priv_offset) + BigInt(values.tlb_w_priv_offset)));
  const isShared = typeof SharedArrayBuffer !== "undefined" && memory.buffer instanceof SharedArrayBuffer;
  return {
    ...values,
    backing_memory_bits: profile === "up64" ? "64" : "32",
    backing_memory_type: profile === "up64" ? "memory64" : "wasm32",
    backing_shared: isShared,
    backing_current_bytes: BigInt(memory.buffer.byteLength).toString(),
  };
}

/**
 * TIMING-ROUTE-1231-1511 parity guard:
 * Fails closed if two compared arms (e.g., C vs D0 or C vs E) did NOT execute
 * identical logical dispatch counts/variants (catching `23 vs 151` bugs!) or
 * violated any THUNK-FAULT-RESTART-1231 / SMC code_flag invariant.
 */
export function assertComparableArmStats(baseStats, candStats, { allowFallback = false } = {}) {
  assert.ok(baseStats && candStats, "both baseStats and candStats are required");
  assert.equal(
    candStats.dispatchAttempts,
    baseStats.dispatchAttempts,
    `TIMING PARITY FAIL: dispatchAttempts mismatch (${baseStats.arm}=${baseStats.dispatchAttempts} vs ${candStats.arm}=${candStats.dispatchAttempts})`,
  );
  assert.equal(
    candStats.wasmBlendCommits,
    baseStats.wasmBlendCommits,
    `TIMING PARITY FAIL: wasmBlendCommits mismatch (${baseStats.arm}=${baseStats.wasmBlendCommits} vs ${candStats.arm}=${candStats.wasmBlendCommits})`,
  );
  assert.equal(
    candStats.variant8888,
    baseStats.variant8888,
    `TIMING PARITY FAIL: variant8888 mismatch (${baseStats.arm}=${baseStats.variant8888} vs ${candStats.arm}=${candStats.variant8888})`,
  );
  assert.equal(
    candStats.variant32,
    baseStats.variant32,
    `TIMING PARITY FAIL: variant32 mismatch (${baseStats.arm}=${baseStats.variant32} vs ${candStats.arm}=${candStats.variant32})`,
  );
  assert.equal(
    candStats.codeFlagDirectWriteViolations ?? 0,
    0,
    `SMC SAFETY FAIL: ${candStats.arm} recorded ${candStats.codeFlagDirectWriteViolations} code_flag direct write violation(s)`,
  );
  if (!allowFallback) {
    assert.equal(
      candStats.x86FallbackCalls ?? 0,
      0,
      `NO-FALLTHROUGH FAIL: ${candStats.arm} recorded ${candStats.x86FallbackCalls} x86FallbackCalls`,
    );
  }
  return true;
}

/**
 * Creates a C2 #118-compatible synchronous Wine DIB AlphaBlend dispatcher.
 * Instantiates a fresh Wasm instance per call so neither a CPU pointer nor a
 * backing-memory binding survives dispatch unwind / page fault / re-entry.
 */
export function createWineInlineDDispatcher({
  moduleBytes,
  profile,
  mode, // "c" | "d" | "z3e" | "e_auto"
  flavor = "wine11_wow64",
  liveKernelAttested = false,
  residentInstance = false,
  preferZ3EV128 = false,
}) {
  assert.ok(mode === "c" || mode === "d" || mode === "z3e" || mode === "e_auto", `invalid mode: ${mode}`);
  assert.ok(profile === "up32" || profile === "up64", `invalid profile: ${profile}`);
  const bytes = moduleBytes instanceof Uint8Array ? moduleBytes : new Uint8Array(moduleBytes);
  const moduleSha256 = createHash("sha256").update(bytes).digest("hex");
  const wasmModule = new WebAssembly.Module(bytes);
  const requireModeD = mode !== "c";
  const staticAttestation = attestC2V11Module(bytes, { profile, requireModeD });

  const stats = {
    schema: "z2.abi10.inline_d.stats.v1",
    flavor,
    mode,
    profile,
    moduleSha256,
    liveLinuxIntegration: Boolean(liveKernelAttested),
    liveWineModeDAccepted: false, // flipped ONLY by live CI runner after C2 #118 pinned kernel + halt 0
    residentInstanceEnabled: Boolean(residentInstance),
    residentInstanceCreates: 0,
    residentInstanceReuses: 0,
    dispatchAttempts: 0,
    wasmBlendCommits: 0,
    x86FallbackCalls: 0,
    variant8888: 0,
    variant32: 0,
    z3eUnsupportedV32Fallbacks: 0,
    z3eColdWarmRetries: 0,
    tlbValid: 0,
    tlbInvalid: 0,
    bindingReasons: {},
    requiredPageFaults: 0,
    guestAccessImports: 0,
    checkWriteCalls: 0,
    codeFlagDirectWriteViolations: 0,
    inlineReadHits: 0n,
    inlineWriteHits: 0n,
    slowFills: 0n,
    codeSlowWrites: 0n,
    crossPageOps: 0n,
    overflowFaults: 0n,
    pageSliceHitsSupported: false,
    pageSliceHits: 0n,
    pageSliceMisses: 0n,
    wasmOnlyMs: 0,
    layoutChecksPerformed: 0,
    layoutChecksCached: 0,
  };

  // Resident instance state (ONLY active synchronously inside dispatchBlend!)
  let currentActive = null;
  let cachedInst = null;
  let cachedMemory = null;
  let cachedLayoutKernel = null;
  let cachedLayoutBuf = null;
  let cachedLayoutByteLen = -1;
  let cachedLayout = null;
  let cachedCanBind = false;
  let cachedHasResetFault = false;
  let cachedHasResetStats = false;
  let cachedHasFaultCode = false;
  let cachedHasStats = false;
  let cachedLayoutStatsLen = 0;
  let cachedPrivBuf = null;
  let cachedPrivDv = null;
  let inFlight = false;

  function checkBinding(active) {
    const allowed = active.kernel.kwfex_inline_binding_allowed_v1(active.cpu) >>> 0;
    if (allowed !== 1) {
      stats.bindingReasons["cpu-mode-or-mp"] = (stats.bindingReasons["cpu-mode-or-mp"] ?? 0) + 1;
      return null;
    }
    const rBase = u64(active.kernel.kwfex_inline_tlb_read_base_v1(active.cpu));
    const wBase = u64(active.kernel.kwfex_inline_tlb_write_base_v1(active.cpu));
    if (rBase === 0n || wBase === 0n || rBase === wBase || (rBase & 7n) !== 0n || (wBase & 7n) !== 0n) {
      stats.bindingReasons["invalid-tlb-base"] = (stats.bindingReasons["invalid-tlb-base"] ?? 0) + 1;
      return null;
    }
    const byteLen = BigInt(active.memory.buffer.byteLength);
    const tlbBytes = DTLB_ENTRIES * 16n;
    if (rBase + tlbBytes > byteLen || wBase + tlbBytes > byteLen || rBase + tlbBytes < rBase || wBase + tlbBytes < wBase) {
      stats.bindingReasons["tlb-out-of-bounds"] = (stats.bindingReasons["tlb-out-of-bounds"] ?? 0) + 1;
      return null;
    }
    const isShared = typeof SharedArrayBuffer !== "undefined" && active.memory.buffer instanceof SharedArrayBuffer;
    if (isShared !== staticAttestation.backingShared) {
      stats.bindingReasons["sharedness-mismatch"] = (stats.bindingReasons["sharedness-mismatch"] ?? 0) + 1;
      return null;
    }
    return { rBase, wBase };
  }

  function validateBinding(active) {
    return checkBinding(active) !== null;
  }

  function getInstanceForCall(active) {
    if (residentInstance && cachedInst && cachedMemory === active.memory) {
      stats.residentInstanceReuses++;
      return cachedInst;
    }
    stats.residentInstanceCreates++;
    const guestva = {
      load_u8: (va) => { stats.guestAccessImports++; return currentActive.kernel.kwfex_gva_load_u8_v1(currentActive.cpu, u64(va)); },
      load_u16: (va) => { stats.guestAccessImports++; return currentActive.kernel.kwfex_gva_load_u16_v1(currentActive.cpu, u64(va)); },
      load_u32: (va) => { stats.guestAccessImports++; return currentActive.kernel.kwfex_gva_load_u32_v1(currentActive.cpu, u64(va)); },
      load_u64: (va) => { stats.guestAccessImports++; return u64(currentActive.kernel.kwfex_gva_load_u64_v1(currentActive.cpu, u64(va))); },
      store_u8: (va, v) => { stats.guestAccessImports++; return currentActive.kernel.kwfex_gva_store_u8_v1(currentActive.cpu, u64(va), v >>> 0); },
      store_u16: (va, v) => { stats.guestAccessImports++; return currentActive.kernel.kwfex_gva_store_u16_v1(currentActive.cpu, u64(va), v >>> 0); },
      store_u32: (va, v) => { stats.guestAccessImports++; return currentActive.kernel.kwfex_gva_store_u32_v1(currentActive.cpu, u64(va), v >>> 0); },
      store_u64: (va, v) => { stats.guestAccessImports++; return currentActive.kernel.kwfex_gva_store_u64_v1(currentActive.cpu, u64(va), u64(v)); },
      last_status: () => { stats.guestAccessImports++; return currentActive.kernel.kwfex_gva_last_status_v1(); },
    };
    const importObject = { kwfex_guestva: guestva };
    if (requireModeD) {
      guestva.tlb_r_base = () => u64(currentActive.kernel.kwfex_inline_tlb_read_base_v1(currentActive.cpu));
      guestva.tlb_w_base = () => u64(currentActive.kernel.kwfex_inline_tlb_write_base_v1(currentActive.cpu));
      guestva.tlb_valid = () => {
        const ok = validateBinding(currentActive);
        if (ok) stats.tlbValid++;
        else stats.tlbInvalid++;
        return ok ? 1 : 0;
      };
      if (staticAttestation.hasCheckWriteImport) {
        // Additive 13th import for _wp modules (layout_info(10) === 1):
        // maps Z3's check_write(va: i64) -> i32 straight to C2 #118's
        // kwfex_gva_check_write_v1(cpu, va, 1) with zero dummy stores!
        guestva.check_write = (va) => {
          stats.checkWriteCalls++;
          return currentActive.kernel.kwfex_gva_check_write_v1(currentActive.cpu, u64(va), 1);
        };
      }
      importObject[BACKING_IMPORT_MODULE] = { [BACKING_IMPORT_NAME]: active.memory };
    }
    const inst = new WebAssembly.Instance(wasmModule, importObject);
    if (requireModeD) {
      const info = inst.exports.kwfex_inline_layout_info;
      assert.equal(info(0), staticAttestation.privateMemIdx, "runtime privateMemIdx mismatch");
      assert.equal(info(1), staticAttestation.backingMemIdx, "runtime backingMemIdx mismatch");
      assert.equal(info(2), profile === "up64" ? 1 : 0, "runtime memory64 width mismatch");
      assert.equal(info(3), PAGE_SHIFT, "runtime page shift mismatch");
      assert.equal(info(4), Number(DTLB_ENTRIES), "runtime DTLB entry count mismatch");
      assert.equal(info(5), staticAttestation.backingShared ? 1 : 0, "runtime sharedness mismatch");
      if (staticAttestation.hasCheckWriteImport) {
        assert.equal(info(10), 1, "runtime write-probe capability bit (layout_info(10)) mismatch");
      }
      assert.notEqual(inst.exports.memory, active.memory, "private memory must stay separate from kernel backing");
    }
    const ex0 = inst.exports;
    cachedCanBind =
      requireModeD &&
      typeof ex0.kwfex_inline_bind_tlb === "function" &&
      typeof ex0.kwfex_inline_unbind_tlb === "function";
    cachedHasResetFault = typeof ex0.kwfex_guestva_reset_fault === "function";
    cachedHasResetStats = typeof ex0.kwfex_inline_reset_stats === "function";
    cachedHasFaultCode = typeof ex0.kwfex_guestva_fault_code === "function";
    cachedHasStats = typeof ex0.kwfex_inline_stats === "function";
    cachedLayoutStatsLen = typeof ex0.kwfex_inline_layout_info === "function"
      ? Number(ex0.kwfex_inline_layout_info(11) | 0)
      : 0;
    if (residentInstance) {
      cachedInst = inst;
      cachedMemory = active.memory;
    }
    return inst;
  }

  function writeC1Dib80(dv, off, surf, perms) {
    dv.setBigUint64(off + 0, u64(surf.bitsVa), true);
    dv.setBigUint64(off + 8, 0n, true); // color_table_va = NULL
    dv.setInt32(off + 16, surf.bitCount ?? 32, true);
    dv.setInt32(off + 20, surf.width | 0, true);
    dv.setInt32(off + 24, surf.height | 0, true);
    dv.setInt32(off + 28, surf.stride | 0, true);
    dv.setUint32(off + 32, surf.compression >>> 0, true);
    dv.setUint32(off + 36, (surf.redMask ?? 0x00ff0000) >>> 0, true);
    dv.setUint32(off + 40, (surf.greenMask ?? 0x0000ff00) >>> 0, true);
    dv.setUint32(off + 44, (surf.blueMask ?? 0x000000ff) >>> 0, true);
    dv.setInt32(off + 48, (surf.redShift ?? 16) | 0, true);
    dv.setInt32(off + 52, (surf.greenShift ?? 8) | 0, true);
    dv.setInt32(off + 56, (surf.blueShift ?? 0) | 0, true);
    dv.setInt32(off + 60, (surf.redLen ?? 8) | 0, true);
    dv.setInt32(off + 64, (surf.greenLen ?? 8) | 0, true);
    dv.setInt32(off + 68, (surf.blueLen ?? 8) | 0, true);
    dv.setUint32(off + 72, perms >>> 0, true);
    dv.setUint32(off + 76, 0, true);
  }

  const parsedPrivMem = parseWasmMemorySections(bytes).definedMemories[0];
  const eAutoPtrIs64 = Boolean(parsedPrivMem?.memory64);

  function dispatchBlend({ kernel, memory, cpu, variant, dstBitsVa, srcBitsVa, reqBytes = null, rectsBytes = null, z3eArgs = null, eAutoArgs = null, isRetry = false }) {
    assert.equal(inFlight, false, "reentrant inline dispatch forbidden");
    inFlight = true;
    if (!isRetry) stats.dispatchAttempts++;
    else stats.z3eColdWarmRetries++;
    const active = { kernel, memory, cpu };
    currentActive = active;
    try {
      const curBuf = memory.buffer;
      const curByteLen = curBuf.byteLength;
      if (kernel !== cachedLayoutKernel || curBuf !== cachedLayoutBuf || curByteLen !== cachedLayoutByteLen) {
        cachedLayout = readC2Layout(kernel, memory, profile);
        cachedLayoutKernel = kernel;
        cachedLayoutBuf = curBuf;
        cachedLayoutByteLen = curByteLen;
        stats.layoutChecksPerformed++;
      } else {
        stats.layoutChecksCached++;
      }
      const layout = cachedLayout;
      kernel.kwfex_gva_reset_v1(cpu);
      const inst = getInstanceForCall(active);
      const ex = inst.exports;
      if (cachedHasResetFault) ex.kwfex_guestva_reset_fault();
      if (cachedHasResetStats) ex.kwfex_inline_reset_stats();

      // Z3 #115 @ 436fe21a (18316608008) / H3 #111 @ 85d96ad9 (18316583388):
      // bind validated TLB bases once per dispatch when exported (always unbound in finally!).
      const wasmT0 = performance.now();
      const canBindTlb = cachedCanBind;
      if (canBindTlb) {
        const bind = checkBinding(active);
        if (bind !== null) {
          stats.tlbValid++;
          ex.kwfex_inline_bind_tlb(bind.rBase, bind.wBase, 1);
        } else {
          stats.tlbInvalid++;
          ex.kwfex_inline_bind_tlb(0n, 0n, 0);
        }
      }

      let status;
      try {
        if (mode === "e_auto") {
          assert.ok(eAutoArgs, "e_auto mode requires eAutoArgs");
          const defaultFnName = variant === KWFEX_WINE_VARIANT_32 ? "kwfex_wine_blend_32" : "kwfex_wine_blend_8888";
          const fnName = eAutoArgs.fnName || defaultFnName;
          const fn = ex[fnName];
          assert.equal(typeof fn, "function", `e_auto missing export ${fnName}`);
          const privBuf = ex.memory.buffer;
          const privLen = privBuf.byteLength;
          assert.ok(privLen >= 512, "e_auto private memory too small for scratch descriptors");
          const base = privLen - 512;
          const srcOff = base;
          const dstOff = base + 128;
          const rectOff = base + 256;
          const ptOff = base + 288;
          if (cachedPrivBuf !== privBuf) {
            cachedPrivBuf = privBuf;
            cachedPrivDv = new DataView(privBuf);
          }
          const dv = cachedPrivDv;
          writeC1Dib80(dv, srcOff, eAutoArgs.src, 1); // R
          writeC1Dib80(dv, dstOff, eAutoArgs.dst, 3); // RW
          dv.setInt32(rectOff + 0, eAutoArgs.rect.left | 0, true);
          dv.setInt32(rectOff + 4, eAutoArgs.rect.top | 0, true);
          dv.setInt32(rectOff + 8, eAutoArgs.rect.right | 0, true);
          dv.setInt32(rectOff + 12, eAutoArgs.rect.bottom | 0, true);
          dv.setInt32(ptOff + 0, eAutoArgs.offsetX | 0, true);
          dv.setInt32(ptOff + 4, eAutoArgs.offsetY | 0, true);
          const ptr = (v) => (eAutoPtrIs64 ? BigInt(v) : v);
          if (fnName.startsWith("kwfex_c1_atomic_")) {
            status = fn(ptr(dstOff), ptr(rectOff), ptr(srcOff), ptr(ptOff)) | 0;
          } else {
            fn(ptr(dstOff), ptr(rectOff), ptr(srcOff), ptr(ptOff));
            status = KWFEX_WINE_BLEND_OK;
          }
        } else if (mode === "z3e") {
          assert.ok(z3eArgs, "z3e mode requires z3eArgs");
          if (variant === KWFEX_WINE_VARIANT_32) {
            const blend32Fn =
              preferZ3EV128 && typeof ex.kwfex_z3e_blend_32_v128 === "function"
                ? ex.kwfex_z3e_blend_32_v128
                : ex.kwfex_z3e_blend_32;
            if (typeof blend32Fn !== "function") {
              stats.z3eUnsupportedV32Fallbacks++;
              return { status: KWFEX_WINE_BLEND_FALLBACK_UNSUPPORTED, reason: "z3e_missing_blend_32", layout };
            }
            status = blend32Fn(
              u64(dstBitsVa),
              u64(srcBitsVa),
              z3eArgs.w | 0,
              z3eArgs.h | 0,
              (z3eArgs.dStride ?? z3eArgs.stride) | 0,
              (z3eArgs.sStride ?? z3eArgs.stride) | 0,
              (z3eArgs.rShift ?? 16) | 0,
              (z3eArgs.gShift ?? 8) | 0,
              (z3eArgs.bShift ?? 0) | 0,
              (z3eArgs.rLen ?? 8) | 0,
              (z3eArgs.gLen ?? 8) | 0,
              (z3eArgs.bLen ?? 8) | 0,
              z3eArgs.constAlpha & 0xff,
              z3eArgs.alphaFmt & 0xff,
            ) | 0;
          } else {
            const blend8888Fn =
              preferZ3EV128 && typeof ex.kwfex_z3e_blend_8888_v128 === "function"
                ? ex.kwfex_z3e_blend_8888_v128
                : ex.kwfex_z3e_blend_8888;
            status = blend8888Fn(
              u64(dstBitsVa),
              u64(srcBitsVa),
              z3eArgs.w | 0,
              z3eArgs.h | 0,
              z3eArgs.stride | 0,
              z3eArgs.constAlpha & 0xff,
              z3eArgs.alphaFmt & 0xff,
              z3eArgs.srcCompression >>> 0,
            ) | 0;
          }
        } else {
          assert.ok(reqBytes && reqBytes.byteLength === 136, "reqBytes must be exact 136-byte V1 request");
          const priv = new Uint8Array(ex.memory.buffer);
          const reqPtr = toIndex(ex.kwfex_wbi_req_ptr(), "kwfex_wbi_req_ptr");
          priv.set(reqBytes, reqPtr);
          if (rectsBytes && rectsBytes.byteLength > 0) {
            const rectsPtr = toIndex(ex.kwfex_wbi_rects_ptr(), "kwfex_wbi_rects_ptr");
            priv.set(rectsBytes, rectsPtr);
          }
          status = ex.kwfex_wbi_dispatch_req(u64(dstBitsVa), u64(srcBitsVa)) >>> 0;
        }
      } finally {
        if (canBindTlb) ex.kwfex_inline_unbind_tlb();
        stats.wasmOnlyMs += performance.now() - wasmT0;
      }

      const gvaFault = cachedHasFaultCode ? ex.kwfex_guestva_fault_code() >>> 0 : 0;
      if (gvaFault !== 0) status = gvaFault;
      if (cachedHasStats) {
        stats.inlineReadHits += u64(ex.kwfex_inline_stats(0));
        stats.inlineWriteHits += u64(ex.kwfex_inline_stats(1));
        stats.slowFills += u64(ex.kwfex_inline_stats(2));
        stats.codeSlowWrites += u64(ex.kwfex_inline_stats(3));
        stats.crossPageOps += u64(ex.kwfex_inline_stats(4));
        stats.overflowFaults += u64(ex.kwfex_inline_stats(5));
        // WINE-METRICS-1231-1918: Z3 #115 @ 0bf53682+ exposes page_slice_hits (8) &
        // page_slice_misses (9). Only claim observed when layout_info(11) >= 10
        // (or non-zero stats read); older pinned modules report null honestly.
        if (cachedLayoutStatsLen >= 10) {
          stats.pageSliceHitsSupported = true;
          stats.pageSliceHits += u64(ex.kwfex_inline_stats(8));
          stats.pageSliceMisses += u64(ex.kwfex_inline_stats(9));
        } else {
          const h = u64(ex.kwfex_inline_stats(8));
          const m = u64(ex.kwfex_inline_stats(9));
          if (h > 0n || m > 0n) {
            stats.pageSliceHitsSupported = true;
            stats.pageSliceHits += h;
            stats.pageSliceMisses += m;
          }
        }
      }
      const pendingFault = kernel.kwfex_gva_required_page_fault_v1() >>> 0;
      if (pendingFault === 1) {
        stats.requiredPageFaults++;
        return {
          status: KWFEX_WINE_BLEND_ERR_GUEST_FAULT,
          requiredPageFault: true,
          faultVa: u64(kernel.kwfex_gva_last_fault_addr_v1()).toString(),
          faultAccess: kernel.kwfex_gva_last_fault_access_v1() >>> 0,
          layout,
        };
      }
      if (status === KWFEX_WINE_BLEND_OK) {
        stats.wasmBlendCommits++;
        if (variant === KWFEX_WINE_VARIANT_8888) stats.variant8888++;
        else if (variant === KWFEX_WINE_VARIANT_32) stats.variant32++;
      }
      return { status, requiredPageFault: false, layout };
    } finally {
      currentActive = null;
      inFlight = false;
    }
  }

  return {
    staticAttestation,
    dispatchBlend,
    getStats: () => ({
      ...stats,
      inlineReadHits: stats.inlineReadHits.toString(),
      inlineWriteHits: stats.inlineWriteHits.toString(),
      slowFills: stats.slowFills.toString(),
      codeSlowWrites: stats.codeSlowWrites.toString(),
      crossPageOps: stats.crossPageOps.toString(),
      overflowFaults: stats.overflowFaults.toString(),
      pageSliceHitsSupported: stats.pageSliceHitsSupported,
      pageSliceHits: stats.pageSliceHits.toString(),
      pageSliceMisses: stats.pageSliceMisses.toString(),
    }),
  };
}

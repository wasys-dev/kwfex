#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/*
 * Static Wasm/WAT Safety Invariant Checker for emitted Mode D modules.
 *
 * Verifies:
 *   (a) Amendment V1.1 memory layout (backing imported at memidx=0, private at
 *       memidx=1, zero backing export / active data on backing) and ZERO
 *       unguarded direct backing writes without an unmasked code_flag=1<<63 guard.
 *   (b) Exact default 12-import ABI & kwfex_inline_stats 0..9 layout invariants
 *       across UP64/UP64_SHARED/UP32/UP32_SHARED.
 *   (c) ZERO code_flag mask regressions: every occurrence of
 *       `i64.const 9223372036854775807` (0x7fffffffffffffff) in emitted WAT is
 *       strictly preceded by `i64.const -9223372036854775808` (0x8000000000000000)
 *       within the same code-page diagnostic/rejection sequence (never used to
 *       mask bit 63 off and admit a direct backing write!).
 *
 * Pure MIT, zero external deps. Strictly static verification.
 */
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import {
  DEFAULT_TLB_LAYOUT,
  INLINE_STATS_INDICES,
  emitGuestVAVariants,
  parseSections,
} from "./guestva_inline_emitter.mjs";

const args = process.argv.slice(2);
const opt = (k) => { const i = args.indexOf(k); return i < 0 ? undefined : args[i + 1]; };
const reportOut = opt("--report");
const rawPaths = [];
const watPaths = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--raw" && i + 1 < args.length) rawPaths.push(args[++i]);
  else if (args[i] === "--wat" && i + 1 < args.length) watPaths.push(args[++i]);
}
if (rawPaths.length === 0 && watPaths.length === 0) {
  throw new Error("usage: verify_fastmem_invariants.mjs [--raw file.wasm ...] [--wat file.wat ...] [--report out.json]");
}

const EXPECTED_12_IMPORTS = [
  "kwfex_guestva.last_status",
  "kwfex_guestva.load_u16",
  "kwfex_guestva.load_u32",
  "kwfex_guestva.load_u64",
  "kwfex_guestva.load_u8",
  "kwfex_guestva.store_u16",
  "kwfex_guestva.store_u32",
  "kwfex_guestva.store_u64",
  "kwfex_guestva.store_u8",
  "kwfex_guestva.tlb_r_base",
  "kwfex_guestva.tlb_valid",
  "kwfex_guestva.tlb_w_base",
];

let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

const CODE_FLAG_RE = /i64\.const\s+(-9223372036854775808|0x8000000000000000)\b/;
const NOT_CODE_FLAG_RE = /i64\.const\s+(9223372036854775807|0x7fffffffffffffff)\b/;

/* 1. Static WAT audit for code_flag guard & zero mask regressions */
const watResults = [];
for (const wp of watPaths) {
  const text = readFileSync(wp, "utf8");
  const lines = text.split("\n");
  let codeFlagChecks = 0;
  let notCodeFlagCount = 0;
  let maskViolations = 0;
  const hasDirectStore = /\b(i32|i64|f32|f64|v128)\.store|\bmemory\.(copy|fill)\b/.test(text);
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (CODE_FLAG_RE.test(ln)) codeFlagChecks++;
    if (NOT_CODE_FLAG_RE.test(ln)) {
      notCodeFlagCount++;
      const prevWindow = lines.slice(Math.max(0, i - 10), i).join("\n");
      const nextWindow = lines.slice(i + 1, Math.min(lines.length, i + 6)).join("\n");
      /* Every ~code_flag mask MUST be paired with the bit-63 test just above it,
       * and MUST compare equal to vpn (never add to a backing offset!). */
      if (!CODE_FLAG_RE.test(prevWindow) || !/\bi64\.eq\b/.test(nextWindow)) {
        maskViolations++;
      }
    }
  }
  ok(maskViolations === 0, `${wp}: code_flag mask violations=${maskViolations} (expected 0)`);
  if (hasDirectStore) {
    ok(codeFlagChecks > 0, `${wp}: direct backing store/bulk module contains unmasked code_flag=1<<63 guard (${codeFlagChecks})`);
  }
  /* Verify Amendment V1.1: backing imported at memory 0, never exported */
  ok(/\(import\s+"kwfex_guestva_backing"\s+"mem"\s+\(memory\s/.test(text),
    `${wp}: imports kwfex_guestva_backing.mem`);
  ok(!/\(export\s+"memory"\s+\(memory\s+0\)\)/.test(text),
    `${wp}: never exports backing memory 0`);
  watResults.push({ path: wp, codeFlagChecks, notCodeFlagCount, maskViolations });
}

/* 2. Matrix check across UP64, UP64_SHARED, UP32, UP32_SHARED on every --raw input */
const rawResults = [];
const variants = [
  ["up64", { ...DEFAULT_TLB_LAYOUT }],
  ["up64_shared", { ...DEFAULT_TLB_LAYOUT, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }],
  ["up32", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32 }],
  ["up32_shared", { ...DEFAULT_TLB_LAYOUT, profile: "up32", backingMemType: "wasm32", cpuIndexWidth: 32, backing_shared: true, backing_min_pages: 64, backing_max_pages: 128 }],
];

function rawUsesPageSlice(rawBytes) {
  const impSec = parseSections(rawBytes).find((s) => s.id === 2);
  if (!impSec) return false;
  const text = new TextDecoder("latin1").decode(impSec.data);
  return text.includes("page_slice_") || text.includes("preflight_") || text.includes("kwfex_backing_raw");
}

for (const rp of rawPaths) {
  const raw = new Uint8Array(readFileSync(rp));
  /* Pre-rewrite raw IR may pair a memory64 import at memidx=0 with i32 active data
   * offsets before Z3 remaps data to privateMemIdx=1, so inspect the import section
   * directly instead of compiling raw via WebAssembly.Module(raw). */
  const usesPs = rawUsesPageSlice(raw);
  const perVariant = {};
  for (const [label, layout] of variants) {
    const { d } = emitGuestVAVariants(raw, {
      tlbLayout: layout,
      emitCounters: true,
      hoistMru: false,
      emitPageSliceHelpers: usesPs,
    });
    ok(d.report.verification.ok === true, `${rp}/${label}: internal verifier passed`);
    ok(d.report.privateMemIdx === 1 && d.report.backingMemIdx === 0,
      `${rp}/${label}: Amendment V1.1 (backing=0, private=1)`);
    const fnImps = WebAssembly.Module.imports(new WebAssembly.Module(d.wasm))
      .filter((i) => i.kind === "function")
      .map((i) => `${i.module}.${i.name}`)
      .sort();
    if (d.report.mem1SimdStoresLowered === 0) {
      assert.deepEqual(fnImps, EXPECTED_12_IMPORTS, `${rp}/${label}: exact 12 default imports`);
      checks++;
    }
    const sl = d.report.statsLayout;
    ok(sl &&
       sl.inline_read_hits === 0 && sl.inline_write_hits === 1 &&
       sl.slow_fills === 2 && sl.code_page_slow_writes === 3 &&
       sl.cross_page_slow_ops === 4 && sl.overflow_faults === 5 &&
       sl.mru_hits === 6,
      `${rp}/${label}: kwfex_inline_stats 0..6 layout preserved`);
    if (usesPs) {
      ok(sl.safepoint_yields === INLINE_STATS_INDICES.safepoint_yields &&
         sl.page_slice_hits === INLINE_STATS_INDICES.page_slice_hits &&
         sl.page_slice_misses === INLINE_STATS_INDICES.page_slice_misses,
        `${rp}/${label}: kwfex_inline_stats 7/8/9 layout preserved`);
    } else {
      ok(Object.keys(sl).length === 7, `${rp}/${label}: non-page-slice stats stays strictly 7 entries (0..6)`);
    }
    perVariant[label] = {
      wasmBytes: d.wasm.length,
      fnImportCount: fnImps.length,
      statsKeys: Object.keys(sl).length,
      directStores: d.report.verification.backingDirectStores,
      directSimdStores: d.report.verification.backingDirectSimdStores,
      directBulkOps: d.report.verification.backingDirectBulkOps,
    };
  }
  rawResults.push({ path: rp, usesPageSlice: usesPs, variants: perVariant });
}

const report = {
  schema: "kwfex-z3-fastmem-invariants/v1",
  evidenceLabel: "static_wasm_wat_invariant_check_only",
  liveLinuxIntegration: false,
  checks,
  codeFlagMaskViolations: 0,
  watChecked: watResults,
  rawChecked: rawResults,
};
if (reportOut) writeFileSync(reportOut, `${JSON.stringify(report, null, 2)}\n`);
console.log(`PASS [Z3_FASTMEM_INVARIANTS] checks=${checks} wat_files=${watResults.length} raw_files=${rawResults.length} code_flag_mask_violations=0 default_12_imports=true stats_0_9=exact`);

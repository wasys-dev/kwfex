#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// C2 W92: End-to-end wasm32 integration test linking REAL production
// abi10_cpu_backend.c (kwfex-w1/c2-v1940) + mm_invalidation.c +
// C3-w129/C3-w130/C3-w131 SnapshotDispatch/CodeCache/Adapter +
// REAL slot_host.mjs createWafexBranchPageImports().
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const SR = process.env.STATE_ROOT;
if (!SR) throw new Error('Set STATE_ROOT to the integration staging directory');
const C2_WT = path.resolve(new URL('../..', import.meta.url).pathname);
const INT_WT = `${SR}/worktrees/int-wafex/wafex`;
const UNKERNEL = `${SR}/worktrees/x86-exp/unkernel`;
const SLOT_HOST = `${C2_WT}/backends/wafex/wasm/slot_host.mjs`;

const { createWafexBranchPageImports } = await import(pathToFileURL(SLOT_HOST).href);

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kwfex-c2-w92-'));
try {
  // Stage read-only wafex sources into /tmp and apply C3-w129/130/131 (--fuzz=0).
  const srcRoot = path.join(tmp, 'src');
  const rtDir = path.join(srcRoot, 'Source/Interface/Core/Runtime');
  const dpDir = path.join(srcRoot, 'Source/Interface/Core/Dispatcher');
  fs.mkdirSync(rtDir, { recursive: true });
  fs.mkdirSync(dpDir, { recursive: true });
  for (const f of fs.readdirSync(`${INT_WT}/Source/Interface/Core/Runtime`)) {
    if (f.endsWith('.h') || f.startsWith('ExternalCodeCache')) {
      fs.copyFileSync(`${INT_WT}/Source/Interface/Core/Runtime/${f}`, `${rtDir}/${f}`);
    }
  }
  for (const f of fs.readdirSync(`${INT_WT}/Source/Interface/Core/Dispatcher`)) {
    if (f.endsWith('.h') || f === 'SnapshotDispatch.c') {
      fs.copyFileSync(`${INT_WT}/Source/Interface/Core/Dispatcher/${f}`, `${dpDir}/${f}`);
    }
  }
  // Full 6-patch C3 v1.9.40 stack (--fuzz=0, zero local workarounds).
  const patches = [
    'C3-w129-codecache-noncontig-2page.patch',
    'C3-w130-codecache-adapter-noncontig-2page.patch',
    'C3-w131-dispatch-need-branch-page.patch',
  ];
  if (!process.argv.includes('--unpatched-adapter')) {
    patches.push('C3-w137-pass-need-branch-page.patch');
    patches.push('C3-w139-adapter-find-entry-active-hi.patch');
    if (!process.argv.includes('--unpatched-describe')) {
      patches.push('C3-w140-adapter-describe-2page-tail.patch');
    }
  }
  for (const patch of patches) {
    execFileSync('patch', ['-p1', '--fuzz=0', '-d', srcRoot, '-i', `${SR}/handoffs/receipts/${patch}`], {
      stdio: 'pipe',
    });
  }

  const cflags = [
    '--target=wasm32-unknown-unknown', '-O2', '-ffreestanding', '-fno-builtin',
    '-nostdlib', '-mbulk-memory', '-msimd128', '-Wall', '-Wextra', '-Werror',
    '-Wno-override-module',
    '-DWAFEX_EXT_CACHE_CHAIN_CAP=64', '-DWAFEX_EXT_CACHE_CAP=65536',
    '-DWAFEX_EXT_CACHE_L1_CAP=8192', '-DWAFEX_RESOLVED_TAIL_CACHE_SIZE=1024',
    '-DKWFEX_EXT_CACHE_MULTI_BATCH_DRAIN=1', '-DKWFEX_EXT_CACHE_HAS_C1W88_TELEMETRY=1',
    '-DKWFEX_EXT_CACHE_HAS_DEFER_COMPILE_HASH=1', '-DWAFEX_DISPATCH_NO_LEGACY_GLOBAL',
    `-I${UNKERNEL}/include`, `-I${C2_WT}/include`, `-I${C2_WT}/backends/wafex/wasm`,
    `-I${rtDir}`, `-I${dpDir}`, `-I${path.join(srcRoot, 'Source')}`,
  ];

  const units = [
    ['mminv.o', `${C2_WT}/backends/wafex/wasm/mm_invalidation.c`],
    ['codecache.o', `${rtDir}/ExternalCodeCacheFreestanding.c`],
    ['adapter.o', `${rtDir}/ExternalCodeCacheAdapter.c`],
    ['dispatch.o', `${dpDir}/SnapshotDispatch.c`],
    ['driver.o', `${C2_WT}/test/wafex/test-v1940-branch-page-host.c`],
  ];
  const objs = [];
  for (const [name, src] of units) {
    const out = path.join(tmp, name);
    execFileSync('clang-22', [...cflags, '-c', src, '-o', out], { stdio: 'inherit' });
    objs.push(out);
  }
  const wasmPath = path.join(tmp, 'test.wasm');
  execFileSync('wasm-ld-22', [
    '--no-entry', '--export-all', '--allow-undefined', '--import-table',
    '--initial-memory=67108864', '--max-memory=67108864',
    '-o', wasmPath, ...objs,
  ], { stdio: 'inherit' });

  const mod = new WebAssembly.Module(fs.readFileSync(wasmPath));
  const table = new WebAssembly.Table({ element: 'anyfunc', initial: 64 });
  let memory = null;
  let compile1Calls = 0;
  let compile2Calls = 0;
  let lastCompile2Flags = -1;
  let lastStagedBase = 0n;
  let lastStagedBytes = null;
  let clearedCount = 0;
  let requestedPage = 0x641000n;
  const DUMMY_WASM = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

  const mockCompiler = {
    stageBranchPage(base, bytes) {
      lastStagedBase = base;
      lastStagedBytes = new Uint8Array(bytes);
    },
    clearBranchPage() {
      clearedCount++;
    },
    compile(pc, bytes, limit, pages, opts) {
      if (opts.branchPage) {
        return { block: DUMMY_WASM, telemetry: { decoded: 6 } };
      }
      if (pc === 0x63fd10n || pc === 0x6414b0n) {
        return { needBranchPage: requestedPage };
      }
      return { block: DUMMY_WASM, telemetry: { decoded: 2 } };
    },
  };
  const bpBridge = createWafexBranchPageImports(mockCompiler, () => memory, {
    multiblock: true, hoistFastMem: true,
  });

  const inst = new WebAssembly.Instance(mod, {
    env: { __indirect_function_table: table },
    wafex: {
      mode0_enabled: () => 1,
      multiblock_enabled: () => 3,
      take_consumed_bytes: () => 2,
      compile_snapshot: (pc, ptr, len, countPtr, outPtr, cap, limit) => {
        compile1Calls++;
        if (BigInt(pc) === 0x63fd10n || BigInt(pc) === 0x6414b0n) {
          bpBridge.noteNeedBranchPage(requestedPage);
          return 5;
        }
        new Uint8Array(memory.buffer, outPtr, DUMMY_WASM.length).set(DUMMY_WASM);
        new DataView(memory.buffer).setUint32(countPtr, 2, true);
        return DUMMY_WASM.length;
      },
      get_requested_branch_page: bpBridge.get_requested_branch_page,
      compile_snapshot_2page: (pc, p1Ptr, p1Len, p2Base, p2Ptr, p2Len, countPtr, outPtr, cap, limit, flags) => {
        compile2Calls++;
        lastCompile2Flags = flags >>> 0;
        if ((flags >>> 0) === 0) {
          new Uint8Array(memory.buffer, outPtr, DUMMY_WASM.length).set(DUMMY_WASM);
          new DataView(memory.buffer).setUint32(countPtr, Math.min(Number(limit), 2), true);
          return DUMMY_WASM.length;
        }
        return bpBridge.compile_snapshot_2page(pc, p1Ptr, p1Len, p2Base, p2Ptr, p2Len, countPtr, outPtr, cap, limit, flags);
      },
    },
  });
  const e = inst.exports;
  memory = e.memory;
  assert.equal(e.test_init(), 1);
  const results = {};

  // Case 1: unmapped page 2 -> zero spurious fault, silent flags=0 fallback
  e.test_set_page2(0);
  compile1Calls = 0; compile2Calls = 0; lastCompile2Flags = -1;
  e.test_run_at(0x63fd10n);
  assert.equal(e.test_get_fault_kind(), 0, 'unmapped page2 caused spurious fault');
  assert.equal(compile1Calls, 1);
  assert.equal(compile2Calls, 1);
  assert.equal(lastCompile2Flags, 0, 'expected silent flags=0 fallback');
  results.unmapped_fallback = 'PASS';

  // Case 2: NX (PROT_READ only) page 2 -> zero spurious fault, silent fallback
  e.test_inval_page1_flush_range();
  e.test_set_page2(1);
  compile1Calls = 0; compile2Calls = 0; lastCompile2Flags = -1;
  e.test_run_at(0x63fd10n);
  assert.equal(e.test_get_fault_kind(), 0, 'NX page2 caused spurious fault');
  assert.equal(compile2Calls, 1);
  assert.equal(lastCompile2Flags, 0);
  results.nx_fallback = 'PASS';

  // Case 3: Writable (RWX) page 2 -> silent fallback (never traces RWX page2)
  e.test_inval_page1_flush_range();
  e.test_set_page2(2);
  compile1Calls = 0; compile2Calls = 0; lastCompile2Flags = -1;
  e.test_run_at(0x63fd10n);
  assert.equal(e.test_get_fault_kind(), 0);
  // RWX page2 triggers KWFEX_INV_WRITABLE_ALIAS + safe bypass retry; all retries stay flags=0.
  assert.ok(compile2Calls >= 1);
  assert.equal(lastCompile2Flags, 0);
  results.rwx_fallback = 'PASS';

  // Case 4: Valid RO+X page 2 -> full 2-page compile, exact bytes, Sv48 cache hit!
  e.test_inval_page1_flush_range();
  e.test_set_page2(3);
  compile1Calls = 0; compile2Calls = 0; lastCompile2Flags = -1;
  lastStagedBase = 0n; lastStagedBytes = null; clearedCount = 0;
  e.test_run_at(0x63fd10n);
  assert.equal(e.test_get_fault_kind(), 0);
  assert.equal(compile2Calls, 1);
  assert.equal(lastCompile2Flags, 0x01000000);
  assert.equal(lastStagedBase, 0x641000n);
  assert.equal(lastStagedBytes[0x4b0], 0x48);
  assert.equal(lastStagedBytes[0x4b1], 0x31);
  assert.equal(lastStagedBytes[0x4b2], 0xc0);
  assert.equal(lastStagedBytes[0x4b3], 0xc3);
  assert.ok(clearedCount >= 1);
  // Also compile unrelated 1-page block at 0x650000
  e.test_run_at(0x650000n);
  // Re-enter 0x63fd10 -> MUST hit cached 2-page entry!
  const beforeHit = compile1Calls;
  e.test_run_at(0x63fd10n);
  assert.equal(compile1Calls, beforeHit, '2-page entry failed to hit cache');
  assert.equal(e.test_get_entry_page_count(0x63fd10n), 2, 'expected page_count=2 on 0x63fd10');
  assert.equal(e.test_entry_source_hash_valid(0x63fd10n), 1, 'expected source_hash_valid=1 on 2-page entry (C3 W137)');
  // Assert ResolveTailTarget() succeeds with 2-page entry as BOTH source and target!
  const r21 = e.test_resolve_tail_2page(0x63fd10n, 0x650000n, 0) >>> 0;
  const r12 = e.test_resolve_tail_2page(0x650000n, 0x63fd10n, 1) >>> 0;
  assert.ok(r21 > 0 && r21 < 0x10000000, `ResolveTailTarget(2page -> 1page) failed: 0x${r21.toString(16)}`);
  assert.ok(r12 > 0 && r12 < 0x10000000, `ResolveTailTarget(1page -> 2page) failed: 0x${r12.toString(16)}`);
  assert.ok(e.test_get_tail_slot(0) !== 0 && e.test_get_tail_slot(1) !== 0, 'tail slots not registered');
  results.valid_2page_cache_hit = 'PASS';
  results.resolve_tail_2page_both_dirs = 'PASS';

  // Case 5a: Page-2-only flush_tlb_range (mprotect/munmap) invalidates 2-page entry
  //          AND clears both incoming & outgoing direct-tail slots, while unrelated 0x650000 SURVIVES!
  e.test_inval_page2_flush_range();
  const cBeforeUnrel = compile1Calls;
  e.test_run_at(0x650000n);
  assert.equal(compile1Calls, cBeforeUnrel, 'unrelated 0x650000 was wrongly invalidated!');
  assert.equal(e.test_get_tail_slot(0), 0, 'outgoing 2page->1page tail slot not cleared!');
  assert.equal(e.test_get_tail_slot(1), 0, 'incoming 1page->2page tail slot not cleared!');
  e.test_run_at(0x63fd10n);
  assert.equal(compile1Calls, cBeforeUnrel + 1, 'page-2 flush_tlb_range did NOT invalidate 2-page entry!');
  results.page2_va_inval_precise = 'PASS';

  // Case 5b: Page-2-only kernel write invokes WafexExtCacheInvalidatePhysRange(pfn=5)
  const physBefore = e.test_get_phys_inv_calls();
  const cBeforeKw = compile1Calls;
  e.test_inval_page2_kernel_write();
  assert.equal(e.test_get_phys_inv_calls(), physBefore + 1);
  assert.equal(e.test_get_phys_inv_first(), 5n);
  e.test_run_at(0x63fd10n);
  assert.equal(compile1Calls, cBeforeKw + 1, 'page-2 kernel write did NOT invalidate 2-page entry!');
  results.page2_phys_inval = 'PASS';

  // Case 5c: Writable alias write to page-2 PFN (5) returns hit=1 and invalidates
  e.test_map_alias_page2_rw();
  const aliasHit = e.test_record_alias_write_page2();
  assert.equal(aliasHit, 1, 'alias write to exec page-2 PFN was not detected!');
  const cBeforeAlias = compile1Calls;
  e.test_run_at(0x63fd10n);
  assert.equal(compile1Calls, cBeforeAlias + 1, 'page-2 alias write did NOT invalidate 2-page entry!');
  results.page2_alias_inval = 'PASS';

  // Case 6: Negative delta (0x6414b0 -> 0x63f000)
  requestedPage = 0x63f000n;
  compile1Calls = 0; compile2Calls = 0; lastCompile2Flags = -1;
  e.test_run_at(0x6414b0n);
  assert.equal(compile2Calls, 1);
  assert.equal(lastCompile2Flags, 0x01000000);
  assert.equal(lastStagedBase, 0x63f000n);
  const cBeforeNegHit = compile1Calls;
  e.test_run_at(0x6414b0n);
  assert.equal(compile1Calls, cBeforeNegHit, 'negative-delta 2-page entry failed to hit cache');
  results.negative_delta_2page = 'PASS';

  console.log('C2_W92_ALL_PASS', JSON.stringify(results));
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

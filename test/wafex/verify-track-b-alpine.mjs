// SPDX-License-Identifier: MIT
// Official C2 pure-glue Alpine 3.21.3 x86_64 kwroot boot test:
//   - ZERO --wrap, ZERO codecache_bridge.c, ZERO kwfex_test, ZERO Zig x86
//   - Supports MODE=selftest (kw.rc_selftest=1) and MODE=interactive (vm.write)
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';

const {
  OUT, RC_DIR, UNKERNEL, WAFEX_CPU, SLOT_HOST,
  INITRD,
  MODE = 'interactive', MEMORY_MIB = '256', WAFEX_MODE0_CACHE = '0',
  WAFEX_MULTIBLOCK = '0', WAFEX_DISPATCH_MODE = '',
  WAFEX_HOIST_FAST_MEM = WAFEX_MULTIBLOCK,
  WAFEX_INLINE_TLB = '0',
  REQUIRE_DIRECT_TAIL_HITS = '0',
  MEM32_TABLE32 = '0', KERNEL_WASM = `${OUT}/kernel.wasm`
} = process.env;
assert(['0', '1'].includes(WAFEX_MODE0_CACHE), 'WAFEX_MODE0_CACHE must be 0 or 1');
assert(['0', '1'].includes(WAFEX_MULTIBLOCK), 'WAFEX_MULTIBLOCK must be 0 or 1');
assert(WAFEX_DISPATCH_MODE === '' || ['0', '2', '3'].includes(WAFEX_DISPATCH_MODE),
  'WAFEX_DISPATCH_MODE must be 0, 2, or 3');
assert(['0', '1'].includes(WAFEX_HOIST_FAST_MEM), 'WAFEX_HOIST_FAST_MEM must be 0 or 1');
assert(['0', '1'].includes(WAFEX_INLINE_TLB), 'WAFEX_INLINE_TLB must be 0 or 1');
assert(['0', '1'].includes(REQUIRE_DIRECT_TAIL_HITS),
  'REQUIRE_DIRECT_TAIL_HITS must be 0 or 1');
assert(['0', '1'].includes(MEM32_TABLE32), 'MEM32_TABLE32 must be 0 or 1');
const mode0Enabled = WAFEX_MODE0_CACHE === '1';
const requestedDispatchMode = WAFEX_DISPATCH_MODE === ''
  ? (WAFEX_MULTIBLOCK === '1' ? 2 : 0) : Number(WAFEX_DISPATCH_MODE);
assert(requestedDispatchMode === 0 || mode0Enabled,
  'dispatcher modes 2/3 require persistent Wafex Mode 0 cache');
const dispatcherMode = mode0Enabled ? requestedDispatchMode : 0;
const multiblockRequested = (dispatcherMode & 2) !== 0;
const tailChainingRequested = dispatcherMode === 3;
const hoistFastMemRequested = WAFEX_HOIST_FAST_MEM === '1';
const inlineTlbRequested = WAFEX_INLINE_TLB === '1';
const multiblockEnabled = mode0Enabled && multiblockRequested;
const tailChainingEnabled = mode0Enabled && tailChainingRequested;
const hoistFastMem = multiblockEnabled && hoistFastMemRequested;
const inlineTlb = hoistFastMem && inlineTlbRequested;
const configuredMaxInstructions = multiblockEnabled ? 64 : 32;
assert(!hoistFastMemRequested || multiblockRequested,
  'hoistFastMem is only enabled with the multiblock opt-in in this harness');
assert(!inlineTlbRequested || hoistFastMem,
  'inlineTlb (0x2000) requires hoistFastMem (0x0400)');
const compileFlags = `0x${(2 | (tailChainingEnabled ? 0x100 : 0) |
  (MEM32_TABLE32 === '1' ? 0x200 : 0) | (hoistFastMem ? 0x400 : 0) |
  (multiblockEnabled ? 0x1000 : 0) | (inlineTlb ? 0x2000 : 0) | 0x8000).toString(16)}`;
const {Kernel} = await import(pathToFileURL(UNKERNEL + '/js/core/kernel.ts'));
const {createKernel} = await import(pathToFileURL(UNKERNEL + '/js/node.ts'));
const {createSnapshotCompiler} = await import(pathToFileURL(WAFEX_CPU + '/snapshot-compiler.mjs'));
const {createWafexHostRuntime} = await import(pathToFileURL(SLOT_HOST));

const kernel = readFileSync(KERNEL_WASM);
const initrd = readFileSync(INITRD ?? RC_DIR + '/initramfs-alpine-rc.cpio');
const distro = RC_DIR + '/alpine-x86_64.ext4';
const linkMap = readFileSync(OUT + '/track-b.link.map', 'utf8');
function readUleb(bytes, pos) {
  let value = 0, shift = 0;
  for (;;) {
    assert(pos < bytes.length, 'truncated Wasm ULEB');
    const byte = bytes[pos++];
    value += (byte & 0x7f) * 2 ** shift;
    if (!(byte & 0x80)) return [value, pos];
    shift += 7;
    assert(shift < 35, 'oversized Wasm ULEB');
  }
}
function inspectWasm(bytes, {requireFreeAbi = false} = {}) {
  assert.deepEqual([...bytes.subarray(0, 8)], [0, 97, 115, 109, 1, 0, 0, 0]);
  const types = [], imported = [], widths = {memory: [], table: []};
  let pos = 8;
  const name = start => {
    let size, next;
    [size, next] = readUleb(bytes, start);
    const end = next + size;
    assert(end <= bytes.length);
    return [new TextDecoder().decode(bytes.subarray(next, end)), end];
  };
  while (pos < bytes.length) {
    const id = bytes[pos++];
    let size, body;
    [size, body] = readUleb(bytes, pos);
    const end = body + size;
    pos = end;
    if (id === 1) {
      let count, cursor;
      [count, cursor] = readUleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        assert.equal(bytes[cursor++], 0x60);
        let n;
        [n, cursor] = readUleb(bytes, cursor);
        const params = [...bytes.subarray(cursor, cursor + n)]; cursor += n;
        [n, cursor] = readUleb(bytes, cursor);
        const results = [...bytes.subarray(cursor, cursor + n)]; cursor += n;
        types.push({params, results});
      }
      assert.equal(cursor, end);
    } else if (id === 2) {
      let count, cursor;
      [count, cursor] = readUleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        let mod, item;
        [mod, cursor] = name(cursor); [item, cursor] = name(cursor);
        const kind = bytes[cursor++];
        if (kind === 0) {
          let typeIndex;
          [typeIndex, cursor] = readUleb(bytes, cursor);
          imported.push({mod, item, type: types[typeIndex]});
        } else if (kind === 1) {
          ++cursor;
          let flags;
          [flags, cursor] = readUleb(bytes, cursor);
          [, cursor] = readUleb(bytes, cursor);
          if (flags & 1) [, cursor] = readUleb(bytes, cursor);
          widths.table.push({mod, name: item, width: flags & 4 ? 64 : 32});
        } else if (kind === 2) {
          let flags;
          [flags, cursor] = readUleb(bytes, cursor);
          [, cursor] = readUleb(bytes, cursor);
          if (flags & 1) [, cursor] = readUleb(bytes, cursor);
          widths.memory.push({mod, name: item, width: flags & 4 ? 64 : 32});
        } else if (kind === 3) cursor += 2;
        else throw Error(`unsupported import kind ${kind}`);
      }
      assert.equal(cursor, end);
    } else if (id === 4 || id === 5) {
      let count, cursor;
      [count, cursor] = readUleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        if (id === 4) ++cursor;
        let flags;
        [flags, cursor] = readUleb(bytes, cursor);
        [, cursor] = readUleb(bytes, cursor);
        if (flags & 1) [, cursor] = readUleb(bytes, cursor);
        (id === 4 ? widths.table : widths.memory)
          .push({mod: null, name: null, width: flags & 4 ? 64 : 32});
      }
      assert.equal(cursor, end);
    }
  }
  const free = imported.find(x => x.mod === 'unkernel' && x.item === 'kw_host_jit_free');
  if (requireFreeAbi)
    assert.deepEqual(free?.type, {params: [0x7f], results: []});
  return {free, widths};
}
const parsed = inspectWasm(kernel, {requireFreeAbi: true});
const loadedKernelSha256 = createHash('sha256').update(kernel).digest('hex');
const expectedWidth = MEM32_TABLE32 === '1' ? 32 : 64;
assert(parsed.widths.memory.length && parsed.widths.table.length,
  'selected kernel must expose memory and table type sections');
assert(parsed.widths.memory.every(x => x.width === expectedWidth),
  'selected kernel Wasm memory width mismatch');
assert(parsed.widths.table.every(x => x.width === expectedWidth),
  'selected kernel Wasm table width mismatch');
assert(!/__wrap_kw_x64_run|__real_kw_x64_run|kw_x64_stub\.o|\/src\/x64\//i.test(linkMap),
  'link map contains a wrap or legacy x86 path');
if (tailChainingRequested) {
  assert(linkMap.includes('WafexResolveTailTarget'), 'ABI10 tail resolver is not linked');
  assert(linkMap.includes('WafexResolveExternalTailTarget'),
    'Wafex tail-target resolver is not linked');
}
assert(linkMap.includes('WafexFlushExternalMemoryCache'), 'external memory frame flush is not linked');
assert(linkMap.includes('WafexFlushExternalMemoryTlb'), 'external memory TLB flush is not linked');
assert(linkMap.includes('WafexExtCacheInvalidatePhysRange'), 'physical-PFN invalidator is not linked');
assert.match(linkMap, /abi10_cpu_backend\.o.*kw_x64_run|kw_x64_run.*abi10_cpu_backend\.o/);
const compilerInitStarted = performance.now();
const compilerBytes = readFileSync(WAFEX_CPU + '/compiler.wasm');
const compilerWasmSha256 = createHash('sha256').update(compilerBytes).digest('hex');
const compiler = createSnapshotCompiler(new WebAssembly.Module(compilerBytes), {
  dispatch: true,
  memoryProvider: 'external',
  profile: 'general',
  multiblock: multiblockEnabled,
  hoistFastMem,
  mem32Table32: MEM32_TABLE32 === '1',
});
const compilerInitMs = Math.round(performance.now() - compilerInitStarted);

let memory = null, kernelRef = null, serial = '', sentInteractive = false, vmRef = null;
const trace = [];
let compileRequests = 0, compiledBlocks = 0, compiledBlocksChecked = 0;
let totalDecodedInsns = 0, maxDecodedInsns = 0;
let multiBbCompiledBlocks = 0, totalInternalBBs = 0, maxInternalBBs = 0;
let compiledBlockWidth = null;
let maxInstructionRequest = 0;
const compilerLimitsReceived = [];
const hostRuntime = await createWafexHostRuntime(() => kernelRef, {
  general: true,
  snapshotBlock: pathToFileURL(WAFEX_CPU + '/snapshot-block.mjs'),
  memory: () => memory,
  mem32Table32: MEM32_TABLE32 === '1',
  tailChaining: tailChainingEnabled,
  hoistFastMem,
  fastInstantiate: true,
  validateImports: true,
});

const origImports = Kernel.prototype.imports;
Kernel.prototype.imports = function () {
  const all = origImports.call(this);
  memory = all.env.memory;
  kernelRef = this;
  all.unkernel.kw_host_jit_compile = hostRuntime.imports.kw_host_jit_compile;
  all.unkernel.kw_host_jit_free = hostRuntime.imports.kw_host_jit_free;
  all.wafex = {
    mode0_enabled: () => Number(WAFEX_MODE0_CACHE),
    multiblock_enabled: () => dispatcherMode,
    take_consumed_bytes: () => compiler.getLastDecodedBytes?.() ?? 0,
    compile_snapshot: (pc, ptr, n, countPtr, out, limit, maxInstructions) => {
      const input = Buffer.from(new Uint8Array(memory.buffer, Number(ptr), n));
      const requestedLimit = Math.min(configuredMaxInstructions, Number(maxInstructions));
      assert(requestedLimit > 0, `dispatcher supplied invalid maxInstructions=${maxInstructions}`);
      compilerLimitsReceived.push({dispatcher: Number(maxInstructions), compiler: requestedLimit});
      maxInstructionRequest = Math.max(maxInstructionRequest, requestedLimit);
      ++compileRequests;
      const {block, telemetry, needPage} = compiler.compile(
        pc, input, requestedLimit, memory.buffer.byteLength / 65536, {
          multiblock: multiblockEnabled,
          tailChaining: tailChainingEnabled,
          hoistFastMem,
          inlineTlb,
          mem32Table32: MEM32_TABLE32 === '1',
        }
      );
      if (needPage !== undefined) return -1;
      if (block.length > limit) return 0;
      const parsedBlock = inspectWasm(block);
      assert(parsedBlock.widths.memory.length,
        'compiled JIT block must expose memory width');
      assert(parsedBlock.widths.memory.every(x => x.width === expectedWidth),
        'compiled JIT block memory width mismatch');
      assert(parsedBlock.widths.table.every(x => x.width === expectedWidth),
        'compiled JIT block table width mismatch');
      ++compiledBlocksChecked;
      const thisWidth = {memory: expectedWidth,
        moduleTable: parsedBlock.widths.table.length ? expectedWidth : null,
        moduleTableTypes: parsedBlock.widths.table.length,
        sharedKernelTable: expectedWidth, sharedKernelTableVerified: true};
      if (compiledBlockWidth)
        assert.deepEqual(thisWidth, compiledBlockWidth,
          'compiled JIT block width changed during this run');
      else compiledBlockWidth = thisWidth;
      new Uint8Array(memory.buffer, Number(out), block.length).set(block);
      new DataView(memory.buffer).setUint32(Number(countPtr), telemetry.decoded, true);
      ++compiledBlocks;
      totalDecodedInsns += telemetry.decoded;
      maxDecodedInsns = Math.max(maxDecodedInsns, telemetry.decoded);
      const internalBBs = Number(telemetry.blocks ?? 0);
      if (internalBBs > 1) ++multiBbCompiledBlocks;
      totalInternalBBs += internalBBs;
      maxInternalBBs = Math.max(maxInternalBBs, internalBBs);
      if (trace.length < 12)
        trace.push({pc: pc.toString(16), instructions: telemetry.decoded,
          maxInstructions: requestedLimit, moduleBytes: block.length,
          width: thisWidth, internalBBs,
          operations: telemetry.operations ?? []});
      return block.length;
    },
  };
  return all;
};

const cmdline = MODE === 'selftest'
  ? 'console=hvc0 rdinit=/init kw.rc_selftest=1'
  : 'console=hvc0 rdinit=/init';

const createKernelStarted = performance.now();
const vm = await createKernel({
  kernel, initrd, distro, cmdline,
  memoryMiB: Number(MEMORY_MIB),
  net: false, vsock: false, jit: true,
  onOutput: c => {
    const s = typeof c === 'string' ? c : Buffer.from(c).toString();
    serial += s;
    if (MODE === 'interactive' && !sentInteractive && serial.includes('ALPINE_READY') && vmRef) {
      sentInteractive = true;
      vmRef.write(
        'echo ===OS_RELEASE===; cat /etc/os-release; ' +
        'echo UNAME_M=$(uname -m); /usr/local/bin/rc-hello; ' +
        'echo alpine_pipe_ok | cat | tr a-z A-Z; ' +
        'echo SEQ_SHA=$(seq 1 50 | sort -rn | head -n 5 | sha256sum | cut -d" " -f1); ' +
        'echo ALPINE_RC_PASS; exit 0\n'
      );
    }
  },
  log: s => console.error(s),
});
vmRef = vm;
if (MODE === 'interactive' && !sentInteractive && serial.includes('ALPINE_READY')) {
  sentInteractive = true;
  vmRef.write(
    'echo ===OS_RELEASE===; cat /etc/os-release; ' +
    'echo UNAME_M=$(uname -m); /usr/local/bin/rc-hello; ' +
    'echo alpine_pipe_ok | cat | tr a-z A-Z; ' +
    'echo SEQ_SHA=$(seq 1 50 | sort -rn | head -n 5 | sha256sum | cut -d" " -f1); ' +
    'echo ALPINE_RC_PASS; exit 0\n'
  );
}

const exit = await vm.exited;
const createKernelToVmExitedMs = Math.round(performance.now() - createKernelStarted);
const shutdownStarted = performance.now();
compiler.close();
assert.equal(Number(kernelRef.exports.kwfex_abi10_backend_shutdown()), 0,
  'ABI10 backend/cache shutdown did not release all slots');
hostRuntime.getHost().assertShutdown();
const shutdownMs = Math.round(performance.now() - shutdownStarted);

const runtimeMemoryWidth = kernelRef.memory64 ? 64 : 32;
const runtimeTable = kernelRef.exports.__indirect_function_table;
assert(runtimeTable, 'runtime kernel has no __indirect_function_table');
const runtimeTableWidth = typeof runtimeTable.length === 'bigint' ? 64 : 32;
assert.equal(runtimeMemoryWidth, expectedWidth,
  'live kernel memory width mismatches selected binary');
assert.equal(runtimeTableWidth, expectedWidth,
  'live kernel table width mismatches selected binary');

const hs = hostRuntime.getHost().stats();
const norm = serial.replace(/\r/g, '');
const segfaultCount = (norm.match(/\bsegfault at\b/g) ?? []).length;
assert.equal(segfaultCount, 0, 'unexpected user segfault at serial marker');
const backendStatsLen = Number(process.env.BACKEND_STATS_LEN || 31);
const backendPtr = Number(kernelRef.exports.kwfex_abi10_backend_stats());
const backend = Array.from(new BigUint64Array(memory.buffer, backendPtr, backendStatsLen), Number);
const dispatchConfigPtr = Number(kernelRef.exports.kwfex_abi10_dispatch_config());
const dispatchConfig = Array.from(new BigUint64Array(memory.buffer, dispatchConfigPtr, 2), Number);
const exitReasonPtr = Number(kernelRef.exports.kwfex_abi10_exit_reasons());
const exitReasonValues = Array.from(new BigUint64Array(memory.buffer, exitReasonPtr, 10), Number);
const exitReasons = Object.fromEntries([
  'budget', 'syscall', 'fault', 'illegal', 'breakpoint',
  'misaligned', 'interrupt', 'fpe', 'gpf', 'entropy',
].map((name, i) => [name, exitReasonValues[i]]));
const slotPtr = Number(kernelRef.exports.kwfex_slot_stats());
const slots = Array.from(new BigUint64Array(memory.buffer, slotPtr, 7), Number);
const slotCapacity = Number(kernelRef.exports.kwfex_slot_capacity());
const mmEventPtr = Number(kernelRef.exports.kwfex_abi10_mm_event_counts());
const mmEventCounts = Array.from(new BigUint64Array(memory.buffer, mmEventPtr, 4), Number);
const flushDiagNames = [
  'flush_all_evictions', 'range_inval_evictions', 'phys_inval_evictions',
  'order_b_flushes', 'invalidations', 'stale_replaces', 'cache_pfn_rebind_hits',
  'phys_inval_fast_skips', 'va_inval_fast_skips', 'alias_inval_fast_skips',
  'count_as_switch', 'count_flush_all', 'count_flush_range',
  'count_writable_alias', 'count_kernel_write', 'count_syscall_filtered',
  'count_signal_redirect', 'count_data_cache_flush', 'exec_pfn_overflowed',
  'active_write_overflowed', 'exec_pfn_count', 'active_write_pfn_count',
  'mode0_poll_calls', 'mode0_poll_overflows', 'mode0_poll_max_batch',
  'mode0_poll_events_total', 'poll_as_switch', 'poll_kernel_write',
];
const flushDiag = kernelRef.exports.kwfex_abi10_flush_diag
  ? Object.fromEntries(Array.from(
      new BigUint64Array(memory.buffer, Number(kernelRef.exports.kwfex_abi10_flush_diag()), 28),
      Number).map((v, i) => [flushDiagNames[i], v]))
  : null;
const report = {
  mode: MODE,
  backend: 'official C2 cpu_backend.c (ZERO --wrap, ZERO codecache policy)',
  kernel_wasm: KERNEL_WASM,
  mem32_table32: MEM32_TABLE32 === '1',
  wallMs: createKernelToVmExitedMs,
  timingBoundary: 'createKernel_to_vm_exited_before_shutdown',
  compilerInitMs,
  createKernelToVmExitedMs,
  shutdownMs,
  loadedKernelSha256,
  loadedInitrdSha256: createHash('sha256').update(initrd).digest('hex'),
  segfaultCount,
  compilerWasmSha256,
  wasmMemoryWidth: runtimeMemoryWidth,
  wasmTableWidth: runtimeTableWidth,
  compiledBlockWidth,
  compiledBlocksChecked,
  intendedConfig: {
    mode0: Number(WAFEX_MODE0_CACHE), dispatcherMode,
    multiblock: multiblockRequested, tailChaining: tailChainingRequested,
    multiblockEnabled, hoistFastMem: hoistFastMemRequested,
    inlineTlb: inlineTlbRequested, compileFlags,
    maxInstructions: multiblockRequested ? 64 : 32,
    dispatcherEnableDirectChaining: dispatcherMode,
    cacheDirectChainingBool: tailChainingRequested ? 1 : 0,
  },
  actualRuntimeConfig: {
    mode0: backend[11], multiblock: !!backend[22],
    hoistFastMem, inlineTlb, compileFlags, maxInstructions: maxInstructionRequest,
    compilerMaxLimitReceived: maxInstructionRequest,
    compilerLimitsReceived,
    activeModeMask: backend[23], cacheDirectChaining: backend[24],
    dispatcherEntries: backend[25], directTailHits: backend[26],
    tailResolveCalls: backend[27], tailResolveHits: backend[28],
    tailResolveMisses: backend[29], tailResolveRejects: backend[30],
    pfnRebindHits: backend[31] ?? 0,
    dispatcherEnableDirectChaining: dispatchConfig[0],
    cacheDirectChainingBool: dispatchConfig[1],
  },
  compiledBlocks,
  meanDecodedInsns: compiledBlocks ? totalDecodedInsns / compiledBlocks : 0,
  maxDecodedInsns,
  multiBbCompiledBlocks,
  meanInternalBBs: compiledBlocks ? totalInternalBBs / compiledBlocks : 0,
  maxInternalBBs,
  cacheHits: backend[12],
  evictions: backend[16],
  slotActiveEnd: slots[0],
  slotInstalled: slots[1],
  slotReleased: slots[2],
  exitReasons,
  compilerRequests: compileRequests,
  compiledBlockSamples: trace,
  exit, slot_host: hs,
  slot_active: slots[0],
  slot_capacity: slotCapacity,
  slot_installed: slots[1],
  slot_released: slots[2],
  retired_zig: 0,
  backend_calls: backend[0],
  translated_blocks: backend[1],
  retired_instructions: backend[2],
  faults: backend[3],
  syscalls: backend[4],
  busy_cpus: backend[9],
  pending_flush_all: backend[10],
  mode0_cache: backend[11],
  cache_hits: backend[12],
  cache_misses: backend[13],
  cache_compiles: backend[14],
  cache_active: backend[15],
  physical_invalidator_calls: backend[20],
  physical_invalidated_blocks: backend[21],
  mm_event_counts: {
    set_pgd: mmEventCounts[0],
    flush_tlb_all: mmEventCounts[1],
    flush_tlb_range: mmEventCounts[2],
    code_written: mmEventCounts[3],
  },
  flushDiag,
  hasBadMM: /\bBUG:|MM_SWAPENTS|Bad page map/.test(norm),
  serialTail: norm.slice(-1200),
};
writeFileSync(`${OUT}/alpine-c2-${MODE}.json`, JSON.stringify(report, null, 2));
writeFileSync(`${OUT}/alpine-c2-${MODE}.serial.log`, norm);
console.log(JSON.stringify(report, null, 2));

if (exit?.error?.stack) console.error('EXIT_ERROR_STACK:', exit.error.stack);
assert.equal(exit.reason, 'halt');
assert.equal(report.hasBadMM, false, 'Linux MM failure marker in serial output');
assert.equal(hs.installs, hs.releases, 'host installs != releases');
assert.equal(slots[0], 0, 'kwfex slot manager leaked an active slot');
assert.equal(slots[1], slots[2], 'kwfex installs != releases');
const expectedSlotPool = Number(process.env.EXPECTED_SLOT_POOL || 32768);
assert.equal(slotCapacity, expectedSlotPool, `kwfex slot pool must be ${expectedSlotPool} entries`);
assert.equal(backend[15], 0, 'Wafex cache has active slots after shutdown');
assert(compiledBlocks > 0 && compiledBlocksChecked === compiledBlocks,
  'not every emitted JIT block was width-checked');
assert.equal(maxInstructionRequest, configuredMaxInstructions,
  `dispatcher did not offer the configured ${configuredMaxInstructions}-instruction compile limit`);
assert(maxDecodedInsns <= configuredMaxInstructions,
  'compiler emitted a block longer than the configured limit');
assert.equal(backend[11], Number(WAFEX_MODE0_CACHE), 'wrong Mode 0 build');
assert.equal(backend[22], Number(multiblockEnabled), 'wrong runtime multiblock setting');
assert.equal(dispatchConfig[0], dispatcherMode,
  'wrong live SnapshotDispatch mode bitmask');
assert.equal(dispatchConfig[1], tailChainingEnabled ? 1 : 0,
  'wrong adapter direct-chaining boolean');
assert.equal(backend[23], dispatcherMode, 'wrong live dispatcher mode bitmask');
assert.equal(backend[24], tailChainingEnabled ? 1 : 0,
  'wrong cache adapter direct-chaining boolean');
if (REQUIRE_DIRECT_TAIL_HITS === '1')
  assert(backend[26] > 0, 'mode 3 did not record a real direct tail-target hit');
assert(backend[20] > 0, 'real physical-PFN invalidator did not run');
assert.equal(backend[9], 0, 'CPU remains marked jit_busy after execution');
assert.equal(backend[10], 0, 'flush_all remained pending after execution');
assert.equal(hs.freeRejects, 0);
for (const marker of [
  'MOUNTED_KWROOT=/dev/wda',
  'NAME="Alpine Linux"',
  'VERSION_ID=3.21.3',
  'UNAME_M=x86_64',
  'ALPINE_EXT_ELF_OK',
  'ALPINE_PIPE_OK',
  'SEQ_SHA=7b697e93912d1141fc5c0c42a6d1e2ee08a4deae341f49a5b0b15eb1a4b386e2',
  'ALPINE_RC_PASS',
]) {
  assert(norm.includes(marker), `missing ${marker} in:\n${norm.slice(-1000)}`);
}
if (MODE === 'selftest') assert(norm.includes('ALPINE_CHILD_OK'));
console.log(`ALPINE_C2_OFFICIAL_${MODE.toUpperCase()}_PASS`);

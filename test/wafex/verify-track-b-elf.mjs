// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';

const {OUT, UNKERNEL, WAFEX_CPU, SLOT_HOST, EXPECTED_OUT,
       INITRD, DISTRO, CMDLINE, WORKLOAD,
       OUTPUT_BEGIN, OUTPUT_END, REQUIRED_MARKERS,
       REQUIRE_MULTI_BB = '0',
       REQUIRE_DIRECT_TAIL_HITS = '0',
       REQUIRE_CODECACHE_INVALIDATIONS = '0',
       REQUIRE_PFN_REBIND = '0',
       PHASE_STATS = '0',
       WAFEX_MODE0_CACHE = '0',
       WAFEX_MULTIBLOCK = '0',
       WAFEX_DISPATCH_MODE = '',
       WAFEX_HOIST_FAST_MEM = WAFEX_MULTIBLOCK,
       WAFEX_INLINE_TLB = '0',
       WAFEX_PRERA_CIR = '0',
       WAFEX_CIR_READ_ONLY = '0',
       WAFEX_CIR_STRICT_REBIND = '0',
       WAFEX_CIR_ANTI_CHURN = '0',
       WAFEX_CIR_VICTIM_POLICY = '',
       WAFEX_CIR_COLD_SINGLE_BLOCK = '0',
       WAFEX_CIR_PROMOTE_THRESHOLD = '4',
       MEMORY_MIB = '256',
       MEM32_TABLE32 = '0',
       KERNEL_WASM = `${OUT}/kernel.wasm`,
       KERNEL32_WASM = `${OUT}/kernel32.wasm`} = process.env;
for (const [name, value] of Object.entries({OUT, UNKERNEL, WAFEX_CPU, SLOT_HOST}))
  assert(value, `${name} is required`);
assert.match(process.version, /^v25\./, `Node 25 is required, got ${process.version}`);
assert(['0', '1'].includes(WAFEX_MODE0_CACHE), 'WAFEX_MODE0_CACHE must be 0 or 1');
assert(['0', '1'].includes(WAFEX_MULTIBLOCK), 'WAFEX_MULTIBLOCK must be 0 or 1');
assert(WAFEX_DISPATCH_MODE === '' || ['0', '2', '3'].includes(WAFEX_DISPATCH_MODE),
  'WAFEX_DISPATCH_MODE must be 0, 2, or 3');
assert(['0', '1'].includes(WAFEX_HOIST_FAST_MEM), 'WAFEX_HOIST_FAST_MEM must be 0 or 1');
assert(['0', '1'].includes(WAFEX_INLINE_TLB), 'WAFEX_INLINE_TLB must be 0 or 1');
assert(['0', '1'].includes(WAFEX_PRERA_CIR), 'WAFEX_PRERA_CIR must be 0 or 1');
assert(['0', '1'].includes(WAFEX_CIR_READ_ONLY), 'WAFEX_CIR_READ_ONLY must be 0 or 1');
assert(['0', '1'].includes(WAFEX_CIR_STRICT_REBIND), 'WAFEX_CIR_STRICT_REBIND must be 0 or 1');
assert(['0', '1'].includes(WAFEX_CIR_ANTI_CHURN), 'WAFEX_CIR_ANTI_CHURN must be 0 or 1');
assert(['0', '1', '2', '3'].includes(WAFEX_CIR_COLD_SINGLE_BLOCK),
  'WAFEX_CIR_COLD_SINGLE_BLOCK must be 0, 1, 2, or 3');
const cirEnabled = WAFEX_PRERA_CIR === '1';
const cirReadOnly = WAFEX_CIR_READ_ONLY === '1';
const cirStrictRebind = WAFEX_CIR_STRICT_REBIND === '1';
const cirAntiChurn = WAFEX_CIR_ANTI_CHURN === '1';
assert(['', '0', '1'].includes(WAFEX_CIR_VICTIM_POLICY), 'invalid WAFEX_CIR_VICTIM_POLICY');
const cirVictim = WAFEX_CIR_VICTIM_POLICY === '' ? null : Number(WAFEX_CIR_VICTIM_POLICY);
assert(cirVictim === null || (cirEnabled && MEM32_TABLE32 === '1'),
  'victim policy requires the memory32 CIR runtime');
const cirColdSingleBlock = Number(WAFEX_CIR_COLD_SINGLE_BLOCK);
const cirPromoteThreshold = Number(WAFEX_CIR_PROMOTE_THRESHOLD);
assert(Number.isSafeInteger(cirPromoteThreshold) && cirPromoteThreshold > 0,
  'WAFEX_CIR_PROMOTE_THRESHOLD must be a positive safe integer');
assert(['0', '1'].includes(MEM32_TABLE32), 'MEM32_TABLE32 must be 0 or 1');
assert(['0', '1'].includes(REQUIRE_MULTI_BB), 'REQUIRE_MULTI_BB must be 0 or 1');
assert(['0', '1'].includes(REQUIRE_DIRECT_TAIL_HITS),
  'REQUIRE_DIRECT_TAIL_HITS must be 0 or 1');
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
const memoryMiB = Number(MEMORY_MIB);
assert(Number.isSafeInteger(memoryMiB) && memoryMiB >= 128 && memoryMiB <= 2048,
  'MEMORY_MIB must be an integer in 128..2048');
assert(!cirEnabled || mode0Enabled,
  'WAFEX_PRERA_CIR=1 requires WAFEX_MODE0_CACHE=1');
assert(!(cirEnabled && cirReadOnly && (multiblockEnabled || tailChainingEnabled)),
  'WAFEX_CIR_READ_ONLY=1 requires single-block dispatch (WAFEX_MULTIBLOCK=0)');
const configuredMaxInstructions = multiblockEnabled ? 64 : 32;
assert(!hoistFastMemRequested || multiblockRequested,
  'hoistFastMem is only enabled with the multiblock opt-in in this harness');
assert(!inlineTlbRequested || hoistFastMem,
  'inlineTlb (0x2000) requires hoistFastMem (0x0400)');
const compileFlags = `0x${(2 | (tailChainingEnabled ? 0x100 : 0) |
  (MEM32_TABLE32 === '1' ? 0x200 : 0) | (hoistFastMem ? 0x400 : 0) |
  (multiblockEnabled ? 0x1000 : 0) | (inlineTlb ? 0x2000 : 0) | 0x8000).toString(16)}`;

const {Kernel} = await import(pathToFileURL(`${UNKERNEL}/js/core/kernel.ts`));
const {createKernel} = await import(pathToFileURL(`${UNKERNEL}/js/node.ts`));
const {createSnapshotCompiler} = await import(pathToFileURL(`${WAFEX_CPU}/snapshot-compiler.mjs`));
const snapshotBlock = await import(pathToFileURL(`${WAFEX_CPU}/snapshot-block.mjs`));
const {createWafexHostRuntime, createWafexBranchPageImports} = await import(pathToFileURL(SLOT_HOST));

function uleb(bytes, pos) {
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

function parseKernelWasm(bytes, {requireFreeAbi = true} = {}) {
  assert.deepEqual([...bytes.subarray(0, 8)], [0, 97, 115, 109, 1, 0, 0, 0]);
  const types = [], functions = [], widths = {memory: [], table: []};
  const readName = pos => {
    let length;
    [length, pos] = uleb(bytes, pos);
    const end = pos + length;
    assert(end <= bytes.length, 'truncated Wasm name');
    return [new TextDecoder().decode(bytes.subarray(pos, end)), end];
  };
  const readLimits = pos => {
    let flags, min, max;
    [flags, pos] = uleb(bytes, pos);
    [min, pos] = uleb(bytes, pos);
    if (flags & 1) [max, pos] = uleb(bytes, pos);
    return [{flags, min, max}, pos];
  };
  for (let pos = 8; pos < bytes.length;) {
    const id = bytes[pos++];
    let size, body;
    [size, body] = uleb(bytes, pos);
    const end = body + size;
    assert(end <= bytes.length, 'truncated Wasm section');
    if (id === 1) {
      let count;
      [count, body] = uleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        assert.equal(bytes[body++], 0x60, 'unsupported non-function Wasm type');
        let n;
        [n, body] = uleb(bytes, body);
        const params = [...bytes.subarray(body, body + n)]; body += n;
        [n, body] = uleb(bytes, body);
        const results = [...bytes.subarray(body, body + n)]; body += n;
        types.push({params, results});
      }
      assert.equal(body, end);
    } else if (id === 2) {
      let count;
      [count, body] = uleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        let mod, name;
        [mod, body] = readName(body);
        [name, body] = readName(body);
        const kind = bytes[body++];
        if (kind === 0) {
          let typeIndex;
          [typeIndex, body] = uleb(bytes, body);
          functions.push({mod, name, type: types[typeIndex]});
        } else if (kind === 1) {
          const elem = bytes[body++];
          let limits;
          [limits, body] = readLimits(body);
          widths.table.push({mod, name, width: limits.flags & 4 ? 64 : 32, elem});
        } else if (kind === 2) {
          let limits;
          [limits, body] = readLimits(body);
          widths.memory.push({mod, name, width: limits.flags & 4 ? 64 : 32});
        } else if (kind === 3) {
          body += 2;
        } else {
          throw Error(`unsupported Wasm import kind ${kind}`);
        }
      }
      assert.equal(body, end);
    } else if (id === 4) {
      let count;
      [count, body] = uleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        const elem = bytes[body++];
        let limits;
        [limits, body] = readLimits(body);
        widths.table.push({mod: null, name: null, width: limits.flags & 4 ? 64 : 32, elem});
      }
      assert.equal(body, end);
    } else if (id === 5) {
      let count;
      [count, body] = uleb(bytes, body);
      for (let i = 0; i < count; ++i) {
        let limits;
        [limits, body] = readLimits(body);
        widths.memory.push({mod: null, name: null, width: limits.flags & 4 ? 64 : 32});
      }
      assert.equal(body, end);
    }
    pos = end;
  }
  const free = functions.find(x => x.mod === 'unkernel' && x.name === 'kw_host_jit_free');
  if (requireFreeAbi)
    assert.deepEqual(free?.type, {params: [0x7f], results: []}, 'kw_host_jit_free must be stock (i32) -> ()');
  return {free, widths};
}

const kernelBytes = readFileSync(KERNEL_WASM);
const loadedKernelSha256 = createHash('sha256').update(kernelBytes).digest('hex');
const initrdBytes = readFileSync(INITRD ?? `${OUT}/track-b-initramfs.cpio`);
const loadedInitrdSha256 = createHash('sha256').update(initrdBytes).digest('hex');
const parsed = parseKernelWasm(kernelBytes);
const lowered = parseKernelWasm(readFileSync(KERNEL32_WASM));
const expectedMemoryWidth = MEM32_TABLE32 === '1' ? 32 : 64;
assert(parsed.widths.memory.length > 0 && parsed.widths.table.length > 0,
  'selected kernel must expose memory and table types');
assert(parsed.widths.memory.every(x => x.width === expectedMemoryWidth),
  `selected kernel memory width does not match MEM32_TABLE32=${MEM32_TABLE32}`);
assert(parsed.widths.table.every(x => x.width === expectedMemoryWidth),
  `selected kernel table width does not match MEM32_TABLE32=${MEM32_TABLE32}`);
assert(lowered.widths.memory.length > 0 && lowered.widths.table.length > 0,
  'lowered kernel must expose memory and table types');
assert(lowered.widths.memory.every(x => x.width === 32), 'lowered kernel has a memory64 type');
assert(lowered.widths.table.every(x => x.width === 32), 'lowered kernel has a table64 type');
const nmAudit = readFileSync(`${OUT}/build-evidence.txt`, 'utf8');
if (process.env.H3_REUSE_EVIDENCE === '1') {
  assert.equal(MEM32_TABLE32, '1', 'H3 reuse requires the 32-bit kernel');
  assert.match(nmAudit, new RegExp('^kernel32_sha256 ' + loadedKernelSha256 + '$', 'm'));
  assert.match(nmAudit, /^unkernel_commit 81da182fb05da2259df2f1fc886f75b24cbddd40$/m);
  assert.match(nmAudit, /^wafex_package wafex-ci-external$/m);
  assert.match(nmAudit, /^kw_x64_run_provenance abi10_cpu_backend\.o$/m);
  assert.match(nmAudit, /^formal_stub_members 0$/m);
} else {
  const map = readFileSync(`${OUT}/track-b.link.map`, 'utf8');
  assert.match(map, /abi10_cpu_backend\.o.*kw_x64_run|kw_x64_run.*abi10_cpu_backend\.o/);
  assert(!/kw_x64_stub\.o|(__wrap|__real)_kw_x64_run|\/src\/x64\//i.test(map));
  if (tailChainingRequested) {
    assert(map.includes('WafexResolveTailTarget'), 'ABI10 tail resolver is not linked');
    assert(map.includes('WafexResolveExternalTailTarget'),
      'Wafex tail-target resolver is not linked');
  }
  assert.match(nmAudit, /formal_stub_members 0/);
}

function assertCompiledBlockWidth(bytes, expectedWidth) {
  const parsedBlock = parseKernelWasm(bytes, {requireFreeAbi: false});
  assert(parsedBlock.widths.memory.length > 0,
    'compiled JIT block has no memory type to verify');
  assert(parsedBlock.widths.memory.every(x => x.width === expectedWidth),
    `compiled block memory width mismatch: ${JSON.stringify(parsedBlock.widths.memory)}`);
  assert(parsedBlock.widths.table.every(x => x.width === expectedWidth),
    `compiled block table width mismatch: ${JSON.stringify(parsedBlock.widths.table)}`);
  return {memory: expectedWidth,
    moduleTable: parsedBlock.widths.table.length ? expectedWidth : null,
    moduleTableTypes: parsedBlock.widths.table.length,
    sharedKernelTable: expectedWidth,
    sharedKernelTableVerified: true};
}

const compilerBytes = readFileSync(`${WAFEX_CPU}/compiler.wasm`);
const compilerWasmSha256 = createHash('sha256').update(compilerBytes).digest('hex');
const compilerInitStarted = performance.now();
const compiler = createSnapshotCompiler(new WebAssembly.Module(compilerBytes), {
  dispatch: true,
  memoryProvider: 'external',
  externalProfile: 'general',
  multiblock: multiblockEnabled,
  hoistFastMem,
  mem32Table32: MEM32_TABLE32 === '1',
  ...(cirEnabled ? {collectMarkers: true} : {}),
});
const compilerInitMs = Math.round(performance.now() - compilerInitStarted);

let memory = null, kernelRef = null, serial = '';
const trace = [];
let compileRequests = 0, compilerInvocations = 0, compiledBlocks = 0, compiledBlocksChecked = 0;
let cirEnabledDone = false, cirRebindDone = false, cirAntiChurnDone = false;
let cirVictimDone = false, cirVictimActual = null;
let cirAttempts = 0, cirStaged = 0, cirNeedPage = 0, cirDeclined = 0;
let cirStageRejected = 0, cirBytesTooLarge = 0, cirJitFallbackAfterDecline = 0;
const cirDeclineReasons = {};
const cirDeclineDetail = {};
let totalDecodedInsns = 0, maxDecodedInsns = 0;
let multiBbCompiledBlocks = 0, totalInternalBBs = 0, maxInternalBBs = 0;
let compiledBlockWidth = null;
let maxInstructionRequest = 0;
const compilerLimitsReceived = [];
const phaseMarkers = [
  ['phase1_hit', 'PHASE1_HIT_OK'],
  ['phase2_kernel_pwrite', 'PHASE2_KERNEL_PWRITE_OK'],
  ['phase3_user_va2_store', 'PHASE3_USER_VA2_STORE_OK'],
  ['phase4_procmem_va2', 'PHASE4_PROCMEM_VA2_OK'],
];
const phaseSamples = {};
let phaseStarted = false;
function samplePhaseStats() {
  const ptr = Number(kernelRef.exports.kwfex_abi10_phase_stats());
  return Array.from(new BigUint64Array(memory.buffer, ptr, 9), Number);
}
const hostRuntime = await createWafexHostRuntime(() => kernelRef, {
  general: true,
  snapshotBlock,
  memory: () => memory,
  mem32Table32: MEM32_TABLE32 === '1',
  tailChaining: tailChainingEnabled,
  hoistFastMem,
  fastInstantiate: true,
  validateImports: true,
});
const bpBridge = (process.env.NO_BRANCH_PAGE !== '1' && typeof createWafexBranchPageImports === 'function')
  ? createWafexBranchPageImports(compiler, () => memory, {
      multiblock: multiblockEnabled,
      hoistFastMem,
      inlineTlb,
      tailChaining: tailChainingEnabled,
      mem32Table32: MEM32_TABLE32 === '1',
    })
  : null;
const originalImports = Kernel.prototype.imports;
Kernel.prototype.imports = function () {
  const all = originalImports.call(this);
  memory = all.env.memory;
  kernelRef = this;
  // The A64 archive is built with its JIT tier, but its separate private
  // table pool is intentionally disabled for this Wafex-only host test.
  all.unkernel.kw_host_jit_caps = () => 0;
  all.unkernel.kw_host_jit_compile = hostRuntime.imports.kw_host_jit_compile;
  all.unkernel.kw_host_jit_free = hostRuntime.imports.kw_host_jit_free;
  all.wafex = {
    mode0_enabled: () => {
      if (cirVictim !== null && !cirVictimDone) {
        const e = kernelRef.exports;
        assert.equal(typeof e.kwfex_abi10_cir_victim_set_enabled, 'function', 'missing victim setter');
        assert.equal(typeof e.kwfex_abi10_cir_victim_get_enabled, 'function', 'missing victim getter');
        assert.equal(Number(e.kwfex_abi10_cir_victim_get_enabled()), 0, 'victim default must be off');
        assert.equal(Number(e.kwfex_abi10_cir_victim_set_enabled(cirVictim)), 1, 'victim setter failed');
        cirVictimActual = Number(e.kwfex_abi10_cir_victim_get_enabled());
        assert.equal(cirVictimActual, cirVictim, 'victim policy not applied');
        cirVictimDone = true;
      }
      if (cirEnabled && cirStrictRebind && !cirRebindDone) {
        cirRebindDone = true;
        assert.equal(typeof kernelRef.exports.kwfex_abi10_cir_rebind_set_enabled, 'function',
          'kernel missing kwfex_abi10_cir_rebind_set_enabled export');
        assert.equal(Number(kernelRef.exports.kwfex_abi10_cir_rebind_set_enabled(1)), 1,
          'kwfex_abi10_cir_rebind_set_enabled failed');
      }
      if (cirEnabled && cirAntiChurn && !cirAntiChurnDone) {
        cirAntiChurnDone = true;
        assert.equal(typeof kernelRef.exports.kwfex_abi10_cir_anti_churn_set_enabled, 'function',
          'kernel missing kwfex_abi10_cir_anti_churn_set_enabled export');
        assert.equal(Number(kernelRef.exports.kwfex_abi10_cir_anti_churn_set_enabled(1)), 1,
          'kwfex_abi10_cir_anti_churn_set_enabled failed');
      }
      return Number(WAFEX_MODE0_CACHE);
    },
    multiblock_enabled: () => dispatcherMode,
    take_consumed_bytes: () => compiler.getLastDecodedBytes?.() ?? 0,
    get_requested_branch_page: bpBridge ? bpBridge.get_requested_branch_page : (() => 0n),
    compile_snapshot_2page: bpBridge ? bpBridge.compile_snapshot_2page : (() => 0),
    compile_snapshot: (pc, ptr, length, countPtr, output, capacity, maxInstructions) => {
      const guestBytes = Buffer.from(new Uint8Array(memory.buffer, Number(ptr), Number(length)));
      const requestedLimit = Math.min(configuredMaxInstructions, Number(maxInstructions));
      assert(requestedLimit > 0, `dispatcher supplied invalid maxInstructions=${maxInstructions}`);
      compilerLimitsReceived.push({dispatcher: Number(maxInstructions), compiler: requestedLimit});
      maxInstructionRequest = Math.max(maxInstructionRequest, requestedLimit);
      ++compileRequests;
      let compiled = null;
      if (cirEnabled) {
        if (!cirEnabledDone) {
          cirEnabledDone = true;
          assert.equal(typeof kernelRef.exports.kwfex_abi10_cir_set_enabled, 'function',
            'kernel missing kwfex_abi10_cir_set_enabled export');
          assert.equal(Number(kernelRef.exports.kwfex_abi10_cir_set_enabled(1, cirPromoteThreshold)), 1,
            'kwfex_abi10_cir_set_enabled failed');
          if (typeof compiler.preRAColdControl === 'function') {
            compiler.preRAColdControl(1, 1n);
          }
        }
        if (kernelRef.exports.kwfex_abi10_cir_can_attempt(pc)) {
          ++cirAttempts;
          ++compilerInvocations;
          const coldMultiblock = cirColdSingleBlock === 0 ? multiblockEnabled : false;
          const coldTailChain = (cirColdSingleBlock === 0 || cirColdSingleBlock === 3)
            ? tailChainingEnabled : false;
          const coldHoist = (cirColdSingleBlock === 0 || cirColdSingleBlock === 3)
            ? hoistFastMem : false;
          const coldInlineTlb = cirColdSingleBlock === 0 ? inlineTlb : false;
          const cold = compiler.compile(pc, guestBytes,
            coldMultiblock ? requestedLimit : Math.min(32, requestedLimit),
            memory.buffer.byteLength / 65536, {
              coldTrial: true,
              coldProbe: cirReadOnly,
              coldReadOnly: cirReadOnly,
              multiblock: coldMultiblock,
              tailChaining: coldTailChain,
              hoistFastMem: coldHoist,
              inlineTlb: coldInlineTlb,
              mem32Table32: MEM32_TABLE32 === '1',
            });
          if (cold.needBranchPage !== undefined) {
            bpBridge?.noteNeedBranchPage?.(cold.needBranchPage);
            return 5;
          }
          if (cold.needPage !== undefined) {
            ++cirNeedPage;
            return -1;
          }
          if (cold.coldIR) {
            const guestLen = compiler.getLastDecodedBytes?.() ?? 0;
            if (cold.coldIR.length <= Number(capacity) && guestLen > 0 &&
                guestLen <= Number(length) && guestLen <= 256) {
              new Uint8Array(memory.buffer, Number(output), cold.coldIR.length).set(cold.coldIR);
              if (Number(kernelRef.exports.kwfex_abi10_cir_stage_draft(
                    pc, guestLen, output, cold.coldIR.length)) === 1) {
                ++cirStaged;
                return -5; // WafexSnapshotCompileCirDraft
              }
              ++cirStageRejected;
            } else {
              ++cirBytesTooLarge;
            }
            ++cirJitFallbackAfterDecline;
          } else if (cold.block) {
            if (cold.coldDeclined) {
              ++cirDeclined;
              const reason = cold.rejectReason || 'unknown';
              const detail = cold.rejectOpName ? `${reason}:${cold.rejectOpName}` : reason;
              cirDeclineReasons[reason] = (cirDeclineReasons[reason] ?? 0) + 1;
              cirDeclineDetail[detail] = (cirDeclineDetail[detail] ?? 0) + 1;
            }
            if (cirColdSingleBlock !== 2) {
              // Single-call Pre-RA-or-JIT fallback: reuse the emitted Wasm block
              // directly with zero second decode.
              compiled = cold;
            } else {
              ++cirJitFallbackAfterDecline;
            }
          } else {
            if (cold.coldDeclined) {
              ++cirDeclined;
              const reason = cold.rejectReason || 'unknown';
              const detail = cold.rejectOpName ? `${reason}:${cold.rejectOpName}` : reason;
              cirDeclineReasons[reason] = (cirDeclineReasons[reason] ?? 0) + 1;
              cirDeclineDetail[detail] = (cirDeclineDetail[detail] ?? 0) + 1;
            }
            ++cirJitFallbackAfterDecline;
          }
        }
      }
      if (!compiled) {
        ++compilerInvocations;
        compiled = compiler.compile(pc, guestBytes, requestedLimit,
          memory.buffer.byteLength / 65536, {
            multiblock: multiblockEnabled,
            tailChaining: tailChainingEnabled,
            hoistFastMem,
            inlineTlb,
            mem32Table32: MEM32_TABLE32 === '1',
          });
      }
      if (compiled.needBranchPage !== undefined) {
        bpBridge?.noteNeedBranchPage?.(compiled.needBranchPage);
        return 5;
      }
      if (compiled.needPage !== undefined) return -1;
      if (compiled.block.length > Number(capacity)) return 0;
      const blockWidth = assertCompiledBlockWidth(
        compiled.block, expectedMemoryWidth);
      ++compiledBlocksChecked;
      if (compiledBlockWidth)
        assert.deepEqual(blockWidth, compiledBlockWidth,
          'compiled JIT block width changed during this run');
      else compiledBlockWidth = blockWidth;
      new Uint8Array(memory.buffer, Number(output), compiled.block.length).set(compiled.block);
      new DataView(memory.buffer).setUint32(Number(countPtr), compiled.telemetry.decoded, true);
      ++compiledBlocks;
      totalDecodedInsns += compiled.telemetry.decoded;
      maxDecodedInsns = Math.max(maxDecodedInsns, compiled.telemetry.decoded);
      const internalBBs = Number(compiled.telemetry.blocks ?? 0);
      if (internalBBs > 1) ++multiBbCompiledBlocks;
      totalInternalBBs += internalBBs;
      maxInternalBBs = Math.max(maxInternalBBs, internalBBs);
      if (process.env.DIAG_TRACE === '1' && compiledBlocks <= 400) {
        console.error(`[diag] #${compiledBlocks} pc=0x${pc.toString(16)} insns=${compiled.telemetry.decoded} bbs=${internalBBs} max=${requestedLimit} len=${Number(length)} out=${compiled.block.length}`);
      }
      if (trace.length < 12)
        trace.push({pc: pc.toString(16), instructions: compiled.telemetry.decoded,
          bytes: Number(length), moduleBytes: compiled.block.length,
          maxInstructions: requestedLimit, width: blockWidth,
          internalBBs,
          operations: compiled.telemetry.operations ?? []});
      return compiled.block.length;
    },
  };
  return all;
};

const started = performance.now();
const heartbeat = setInterval(() => {
  if (!kernelRef || !memory) return;
  const ptr = Number(kernelRef.exports.kwfex_abi10_backend_stats());
  const stats = Array.from(new BigUint64Array(memory.buffer, ptr, 23), Number);
  console.error(`[track-b ${Math.round(performance.now() - started)}ms] calls=${stats[0]} blocks=${stats[1]} retired=${stats[2]} serial=${serial.slice(-100)}`);
}, 10000);
heartbeat.unref?.();

let vm;
const ociShellRepro = process.env.OCI_SHELL_REPRO === '1';
const ociRepeat = process.env.OCI_SHELL_REPEAT === '1';
assert(!ociRepeat || ociShellRepro, 'OCI repeat requires the OCI shell workload');
let shellSteps = 0, lastPromptEnd = -1, activeOciChild = null;
const ociChildren = [];
function sampleOciPreRA() {
  assert.equal(typeof compiler.preRAColdStats, 'function', 'missing C++ Pre-RA counters');
  const names = ['exportHits', 'exportDeclines', 'raRuns', 'frontendDecodes',
    'producerStores', 'consumerHits', 'consumerRejects', 'invalidations',
    'producerSkippedIneligible', 'lowerCalls'];
  return Object.fromEntries(names.map((name, metric) => {
    const value = Number(compiler.preRAColdStats(metric));
    assert(Number.isSafeInteger(value) && value >= 0, 'invalid Pre-RA counter ' + name);
    return [name, value];
  }));
}
function sendOciShellInput() {
  if (!ociShellRepro || !vm || shellSteps >= 4) return;
  const output = serial.replace(/\r/g, '');
  if (!output.includes('WASYS_READY\n') || !/(?:^|\n)[^\n]*# $/.test(output) ||
      lastPromptEnd === serial.length) return;
  lastPromptEnd = serial.length;
  if (ociRepeat && activeOciChild) {
    const ended = performance.now(), after = sampleOciPreRA();
    const preRA = Object.fromEntries(Object.entries(after).map(([name, value]) => {
      const delta = value - activeOciChild.before[name];
      assert(delta >= 0, 'Pre-RA counter reset during child: ' + name);
      return [name, delta];
    }));
    ociChildren.push({
      index: activeOciChild.index,
      promptRoundTripMs: Math.round((ended - activeOciChild.started) * 10) / 10,
      compilerCalls: compilerInvocations - activeOciChild.compilerCalls,
      compiledBlocks: compiledBlocks - activeOciChild.compiledBlocks,
      preRA,
    });
    activeOciChild = null;
  }
  const index = shellSteps++;
  const command = index < 3
    ? "python3 -c 'print(sum(i*i for i in range(100000)))'\n"
    : "printf 'H3_OCI_%s\\n' OK; exit\n";
  queueMicrotask(() => {
    if (ociRepeat && index < 3) {
      assert(!activeOciChild, 'overlapping OCI children');
      const before = sampleOciPreRA();
      activeOciChild = {index, before, compilerCalls: compilerInvocations,
        compiledBlocks, started: performance.now()};
    }
    vm.write(command);
  });
}
const createKernelStarted = performance.now();
try {
  vm = await createKernel({
    kernel: kernelBytes,
    initrd: initrdBytes,
    ...(DISTRO ? {distro: DISTRO} : {}),
    cmdline: CMDLINE ?? 'console=hvc0 rdinit=/init',
    memoryMiB,
    net: false,
    vsock: false,
    jit: true,
    onOutput: chunk => {
      serial += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString();
      sendOciShellInput();
      if (PHASE_STATS === '1' && kernelRef && memory) {
        if (!phaseStarted && serial.includes('TRACK_B_GUEST_OUTPUT_BEGIN')) {
          kernelRef.exports.kwfex_abi10_phase_checkpoint();
          phaseStarted = true;
        }
        for (const [key, marker] of phaseMarkers) {
          if (!(key in phaseSamples) && serial.includes(marker)) {
            phaseSamples[key] = {
              values: samplePhaseStats(),
              firstOwner: Number(kernelRef.exports.kwfex_abi10_phase_eviction_owner()),
            };
            kernelRef.exports.kwfex_abi10_phase_checkpoint();
          }
        }
      }
    },
    log: message => console.error(message),
  });
  sendOciShellInput();
} catch (error) {
  console.error(JSON.stringify({
    compilerRequests: compileRequests,
    lastCompile: trace.slice(-8),
    slotHost: kernelRef?.exports ? hostRuntime.getHost().stats() : null,
    slotHostErrors: kernelRef?.exports ? hostRuntime.getHost().errors : [],
    backend: kernelRef?.exports && memory
      ? Array.from(new BigUint64Array(memory.buffer,
          Number(kernelRef.exports.kwfex_abi10_backend_stats()), 23), Number)
      : null,
    serialTail: serial.slice(-1200),
  }, null, 2));
  compiler.close();
  throw error;
}
const exit = await vm.exited;
if (cirVictim !== null) {
  assert(cirVictimDone, 'victim policy was never configured');
  assert.equal(Number(kernelRef.exports.kwfex_abi10_cir_victim_get_enabled()), cirVictim,
    'victim policy changed during execution');
}
const createKernelToVmExitedMs = Math.round(performance.now() - createKernelStarted);
clearInterval(heartbeat);
const cirExecStatNames = [
  'records_registered', 'real_fex_cir_exports', 'fixture_cir_exports',
  'blocks_executed', 'insns_executed', 'promote_requests', 'promoted_entries',
  'fallback_jit', 'invalidated_before_exec', 'rollback_failed', 'evictions',
  'auth_rejects', 'draft_staged', 'draft_published', 'draft_discarded_flush',
  'draft_rejected_auth', 'draft_rejected_promote', 'register_while_busy_violations',
  'trace_count', 'hash_used',
];
const cirRejectReasonNames = [
  'none', 'asid', 'code_gen', 'link_epoch', 'invalid_pfn',
  'snapshot_missing', 'snapshot_short', 'guest_bytes_changed',
  'pte_auth_failed', 'pfn_mismatch', 'other',
];
const cirStats = typeof kernelRef.exports.kwfex_abi10_cir_exec_stats === 'function'
  ? Object.fromEntries(Array.from(
      new BigUint64Array(memory.buffer, Number(kernelRef.exports.kwfex_abi10_cir_exec_stats()), 20),
      Number).map((v, i) => [cirExecStatNames[i], v]))
  : null;
const cirPreexecAuthReject = typeof kernelRef.exports.kwfex_abi10_cir_preexec_auth_reject_stats === 'function'
  ? Object.fromEntries(Array.from(
      new BigUint64Array(memory.buffer, Number(kernelRef.exports.kwfex_abi10_cir_preexec_auth_reject_stats()), 11),
      Number).map((v, i) => [cirRejectReasonNames[i], v]))
  : null;
const cirRebindStats = typeof kernelRef.exports.kwfex_abi10_cir_rebind_stats === 'function'
  ? (() => {
      const vals = Array.from(
        new BigUint64Array(memory.buffer, Number(kernelRef.exports.kwfex_abi10_cir_rebind_stats()), 2),
        Number);
      return {enabled: vals[0], successes: vals[1]};
    })()
  : null;
const cirChurnStats = typeof kernelRef.exports.kwfex_abi10_cir_churn_stats === 'function'
  ? (() => {
      const vals = Array.from(
        new BigUint64Array(memory.buffer, Number(kernelRef.exports.kwfex_abi10_cir_churn_stats()), 3),
        Number);
      return {enabled: vals[0], miss_restages: vals[1], anti_churn_bypasses: vals[2]};
    })()
  : null;
const compilerPreRA = typeof compiler.preRAColdStats === 'function'
  ? {
      exportHits: Number(compiler.preRAColdStats(0)),
      exportDeclines: Number(compiler.preRAColdStats(1)),
      raRuns: Number(compiler.preRAColdStats(2)),
      generateIrCalls: Number(compiler.preRAColdStats(3)),
      lowerCalls: Number(compiler.preRAColdStats(9)),
    }
  : null;
const shutdownStarted = performance.now();
compiler.close();
const initFailureStage = Number(
  kernelRef.exports.kwfex_abi10_backend_init_failure_stage?.() ?? 0);
assert.equal(initFailureStage, 0,
  `ABI10 backend initialization failed at stage ${initFailureStage}`);
assert.equal(Number(kernelRef.exports.kwfex_abi10_backend_shutdown()), 0,
  'ABI10 backend/cache shutdown did not release all slots');
hostRuntime.getHost().assertShutdown();
const shutdownMs = Math.round(performance.now() - shutdownStarted);

const runtimeMemoryWidth = kernelRef.memory64 ? 64 : 32;
const runtimeTable = kernelRef.exports.__indirect_function_table;
assert(runtimeTable, 'runtime kernel has no __indirect_function_table');
const runtimeTableWidth = typeof runtimeTable.length === 'bigint' ? 64 : 32;
assert.equal(runtimeMemoryWidth, expectedMemoryWidth,
  `live kernel memory width ${runtimeMemoryWidth} mismatches selected kernel`);
assert.equal(runtimeTableWidth, expectedMemoryWidth,
  `live kernel table width ${runtimeTableWidth} mismatches selected kernel`);

const normalized = serial.replace(/\r/g, '');
// Preserve the complete serial even when a later fail-closed assertion
// rejects the workload, so fault diagnosis always uses the actual boot log.
writeFileSync(`${OUT}/track-b-serial.log`, normalized);
if (ociShellRepro) {
  const faults = [...normalized.matchAll(/segfault at ([0-9a-f]+) ip ([0-9a-f]+) in ([^\s[]+)\[([0-9a-f]+),([0-9a-f]+)\+([0-9a-f]+)\]/gi)]
    .map(([, address, ip, image, offset, base, size]) => ({
      address, ip, image, offset, base, size, low32Address: BigInt('0x' + address) <= 0xffffffffn,
    }));
  writeFileSync(`${OUT}/oci-shell-fault.json`, JSON.stringify(faults, null, 2));
  if (faults.length) console.error('H3_OCI_FAULT', JSON.stringify(faults));
}
const diagnosticBackend = Array.from(new BigUint64Array(memory.buffer,
  Number(kernelRef.exports.kwfex_abi10_backend_stats()), 31), Number);
const diagnosticExitValues = Array.from(new BigUint64Array(memory.buffer,
  Number(kernelRef.exports.kwfex_abi10_exit_reasons()), 10), Number);
const diagnosticExitReasons = Object.fromEntries([
  'budget', 'syscall', 'fault', 'illegal', 'breakpoint',
  'misaligned', 'interrupt', 'fpe', 'gpf', 'entropy',
].map((name, i) => [name, diagnosticExitValues[i]]));
const diagnosticSlots = Array.from(new BigUint64Array(memory.buffer,
  Number(kernelRef.exports.kwfex_slot_stats()), 7), Number);
const diagnosticAdapter = Array.from(new BigUint64Array(memory.buffer,
  Number(kernelRef.exports.kwfex_abi10_adapter_diagnostics()), 10), Number);
writeFileSync(`${OUT}/track-b-precheck-diagnostics.json`, JSON.stringify({
  loadedKernelSha256, expectedMemoryWidth, runtimeMemoryWidth:
    kernelRef.memory64 ? 64 : 32,
  runtimeTableWidth: typeof kernelRef.exports.__indirect_function_table?.length === 'bigint' ? 64 : 32,
  intendedConfig: {mode0: Number(WAFEX_MODE0_CACHE), dispatcherMode,
    multiblock: multiblockRequested, tailChaining: tailChainingRequested,
    multiblockEnabled, hoistFastMem: hoistFastMemRequested,
    maxInstructions: multiblockRequested ? 64 : 32,
    dispatcherEnableDirectChaining: dispatcherMode,
    cacheDirectChainingBool: tailChainingRequested ? 1 : 0},
  actualRuntimeConfig: {mode0: diagnosticBackend[11],
    multiblock: !!diagnosticBackend[22], hoistFastMem,
    maxInstructions: maxInstructionRequest,
    compilerMaxLimitReceived: maxInstructionRequest,
    activeModeMask: diagnosticBackend[23],
    cacheDirectChaining: diagnosticBackend[24],
    dispatcherEnableDirectChaining: Number(new BigUint64Array(memory.buffer,
      Number(kernelRef.exports.kwfex_abi10_dispatch_config()), 2)[0]),
    cacheDirectChainingBool: Number(new BigUint64Array(memory.buffer,
      Number(kernelRef.exports.kwfex_abi10_dispatch_config()), 2)[1])},
  timingBoundary: 'createKernel_to_vm_exited_before_shutdown',
  compilerWasmSha256, compilerInitMs, createKernelToVmExitedMs, shutdownMs,
  maxInstructionRequest, compilerMaxLimitReceived: maxInstructionRequest,
  compilerLimitsReceived,
  compileRequests, compiledBlocks,
  compiledBlocksChecked, meanDecodedInsns: compiledBlocks
    ? totalDecodedInsns / compiledBlocks : 0,
  multiBbCompiledBlocks, meanInternalBBs: compiledBlocks
    ? totalInternalBBs / compiledBlocks : 0, maxInternalBBs,
  maxDecodedInsns, compiledBlockWidth, exitReasons: diagnosticExitReasons,
  slotActiveEnd: diagnosticSlots[0], slotInstalled: diagnosticSlots[1],
  slotReleased: diagnosticSlots[2], slotInstallFailures: diagnosticSlots[3], trace,
  slotHostStats: hostRuntime.getHost().stats(),
  slotHostErrors: hostRuntime.getHost().errors,
  adapterDiagnostics: Object.fromEntries([
    'installBlockCalls', 'installModuleCalls', 'lastInstallBlockResult',
    'preparedValid', 'preparedBlockCount', 'preparedWritable',
    'metadataFailures', 'cacheCompileErrors', 'cacheInstallRetries',
    'cacheInstallRollbacks',
  ].map((name, i) => [name, diagnosticAdapter[i]])),
  backend: diagnosticBackend, serial: normalized,
}, null, 2));
let actual;
if (ociShellRepro) {
  actual = normalized.split("\n").filter(line => line === "333328333350000").join("\n");
} else if (OUTPUT_BEGIN || OUTPUT_END) {
  assert(OUTPUT_BEGIN && OUTPUT_END, 'both output markers are required');
  const begin = normalized.indexOf(OUTPUT_BEGIN);
  const end = normalized.indexOf(OUTPUT_END, begin + OUTPUT_BEGIN.length);
  assert(begin >= 0 && end >= 0,
    `missing guest output markers ${OUTPUT_BEGIN}/${OUTPUT_END}\nserial tail=${normalized.slice(-1600)}`);
  actual = normalized.slice(begin + OUTPUT_BEGIN.length, end);
} else {
  const guestLines = normalized.split('\n').filter(line =>
    line.startsWith('TRACK_B_MINIMAL_WRITE') || line.startsWith('TRACK_B_MUSL_PASS '));
  actual = guestLines.length ? `${guestLines.join('\n')}\n` : '';
}
if (EXPECTED_OUT) {
  const expected = readFileSync(EXPECTED_OUT, 'utf8').replace(/\r/g, '');
  assert.equal(actual, expected, `guest stdout differs from native output\nexpected=${JSON.stringify(expected)}\nactual=${JSON.stringify(actual)}\nserialTail=${normalized.slice(-2400)}`);
}
assert.equal(exit.reason, 'halt', `kernel did not halt cleanly: ${JSON.stringify(exit)}`);
const markers = REQUIRED_MARKERS
  ? REQUIRED_MARKERS.split(',').filter(Boolean)
  : ['TRACK_B_INIT_BEGIN', 'TRACK_B_A64_PASS', 'TRACK_B_ELFS_PASS'];
for (const marker of [...markers, 'Power down'])
  assert(normalized.includes(marker), `missing ${marker} in serial output`);
assert(!/\bBUG:|MM_SWAPENTS|Bad page map|Kernel panic/i.test(normalized), 'Linux reported a kernel failure');
if (ociShellRepro) {
  assert.equal(shellSteps, 4, 'OCI shell did not reach all interactive prompts');
  assert.equal((normalized.match(/^333328333350000$/gm) ?? []).length, 3,
    'OCI Python results differ from the expected output');
}
const segfaultCount = (normalized.match(/\bsegfault at\b/g) ?? []).length;
assert.equal(segfaultCount, 0, 'unexpected user segfault at serial marker');

const backendStatsLen = Number(process.env.BACKEND_STATS_LEN || 31);
const backendPtr = Number(kernelRef.exports.kwfex_abi10_backend_stats());
const backend = Array.from(new BigUint64Array(memory.buffer, backendPtr, backendStatsLen), Number);
const dispatchConfigPtr = Number(kernelRef.exports.kwfex_abi10_dispatch_config());
const dispatchConfig = Array.from(new BigUint64Array(memory.buffer, dispatchConfigPtr, 2), Number);
const slotPtr = Number(kernelRef.exports.kwfex_slot_stats());
const slots = Array.from(new BigUint64Array(memory.buffer, slotPtr, 7), Number);
const slotCapacity = Number(kernelRef.exports.kwfex_slot_capacity());
const host = hostRuntime.getHost().stats();
const exitReasonPtr = Number(kernelRef.exports.kwfex_abi10_exit_reasons());
const exitReasonValues = Array.from(new BigUint64Array(memory.buffer, exitReasonPtr, 10), Number);
const exitReasons = Object.fromEntries([
  'budget', 'syscall', 'fault', 'illegal', 'breakpoint',
  'misaligned', 'interrupt', 'fpe', 'gpf', 'entropy',
].map((name, i) => [name, exitReasonValues[i]]));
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
const phaseStats = {};
if (PHASE_STATS === '1') {
  let previous = Array(9).fill(0);
  for (const [key] of phaseMarkers) {
    const sample = phaseSamples[key];
    assert(sample, `missing phase stats snapshot for ${key}`);
    const absolute = sample.values;
    const names = [
      'hits', 'misses', 'phys_inval_calls', 'phys_inval_direct_evictions',
      'other_inval_evictions', 'total_inval_evictions', 'slot_active',
      'slot_installed', 'slot_released',
    ];
    const snapshot = Object.fromEntries(names.map((name, i) => [name, absolute[i]]));
    const delta = Object.fromEntries(names.filter(name => name !== 'slot_active')
      .map(name => [name, absolute[names.indexOf(name)] - previous[names.indexOf(name)]]));
    delta.slot_active_delta = absolute[6] - previous[6];
    phaseStats[key] = {
      snapshot,
      delta,
      slot_active_end: absolute[6],
      phase_slot_active_delta: absolute[6] - previous[6],
      firstEvictionOwner: sample.firstOwner,
    };
    previous = absolute;
  }
}
assert(backend[1] > 0 && backend[2] > 0, 'Wafex did not execute any translated x86 blocks');
assert(compiledBlocks > 0 && compiledBlocksChecked === compiledBlocks,
  'not every emitted JIT block was width-checked');
assert.equal(maxInstructionRequest, configuredMaxInstructions,
  `dispatcher did not offer the configured ${configuredMaxInstructions}-instruction compile limit`);
assert(maxDecodedInsns <= configuredMaxInstructions,
  'compiler emitted a block longer than the configured limit');
assert.equal(backend[9], 0, 'CPU remains marked jit_busy after execution');
assert.equal(backend[10], 0, 'flush_all remained pending after execution');
assert.equal(backend[11], Number(WAFEX_MODE0_CACHE), 'wrong runtime Mode 0 setting');
assert.equal(backend[22], Number(multiblockEnabled), 'wrong runtime multiblock setting');
assert.equal(backend[23], dispatcherMode, 'wrong live dispatcher mode bitmask');
assert.equal(backend[24], tailChainingEnabled ? 1 : 0,
  'wrong cache adapter direct-chaining boolean');
assert.equal(dispatchConfig[0], dispatcherMode,
  'wrong live SnapshotDispatch mode bitmask');
assert.equal(dispatchConfig[1], tailChainingEnabled ? 1 : 0,
  'wrong adapter direct-chaining boolean');
assert.equal(backend[15], 0, 'Wafex CodeCache retains active entries after shutdown');
assert(backend[20] > 0, 'real Wafex physical-PFN invalidator was never called');
if (REQUIRE_CODECACHE_INVALIDATIONS === '1') {
  assert(backend[18] > 0, 'MM/PFN invalidation events did not retire cached blocks');
  assert(backend[21] > 0, 'kernel write did not retire a cached physical-PFN block');
}
assert.equal(slots[0], 0, 'Wafex slot manager has active slots after shutdown');
assert.equal(slots[1], slots[2], 'Wafex slot installs and releases do not balance');
const expectedSlotPool = Number(process.env.EXPECTED_SLOT_POOL || 32768);
assert.equal(slotCapacity, expectedSlotPool, `Wafex slot pool must be ${expectedSlotPool} entries`);
if (REQUIRE_MULTI_BB === '1')
  assert(multiBbCompiledBlocks > 0,
    'reachable multi-BB probe did not compile any block with internalBBs > 1');
if (REQUIRE_DIRECT_TAIL_HITS === '1')
  assert(backend[26] > 0, 'mode 3 did not record a real direct tail-target hit');
if (REQUIRE_PFN_REBIND === '1')
  assert((backend[31] ?? 0) > 0, 'cross-AS PFN precompile lookup did not record pfn_rebind_hits > 0');
assert.equal(host.installs, host.releases, 'host slot installs and releases do not balance');
assert.equal(host.freeRejects, 0, 'host binder rejected a stock slot release');
if (cirEnabled) {
  assert(cirStats, 'WAFEX_PRERA_CIR=1 requires kwfex_abi10_cir_exec_stats');
  assert(cirStats.draft_staged > 0, 'Pre-RA CIR did not stage any drafts');
  assert(cirStats.draft_published > 0, 'Pre-RA CIR did not publish any drafts');
  assert(cirStats.blocks_executed > 0, 'Pre-RA CIR did not execute any blocks');
  assert(cirStats.insns_executed > 0, 'Pre-RA CIR did not execute any instructions');
  assert(cirStats.promote_requests > 0 || cirStats.promoted_entries > 0,
    'Pre-RA CIR did not record any hot promotion transitions');
  assert.equal(cirStats.rollback_failed, 0, 'Pre-RA CIR recorded rollback_failed > 0');
  assert.equal(cirStats.register_while_busy_violations, 0,
    'Pre-RA CIR recorded register_while_busy_violations > 0');
}

const ociRepeatSummary = ociRepeat ? {
  schema: 'h3-node-repeat-v1',
  promoteThreshold:cirPromoteThreshold, victimPolicy:cirVictimActual,
  installed:slots[1], released:slots[2],
  exitCode:exit.code,
  timingBoundary: 'host_write_to_next_shell_prompt',
  kernelSha256: loadedKernelSha256,
  compilerSha256: compilerWasmSha256,
  children: ociChildren,
} : null;
if (ociRepeat) {
  assert.equal(ociChildren.length, 3, 'missing OCI child measurements');
  assert.equal(activeOciChild, null, 'unfinished OCI child measurement');
}
const report = {
  workload: ociShellRepro ? "Python OCI shell" : WORKLOAD ?? 'static-minimal-write-exit + musl static qsort/checksum/indirect-call/RDTSCP',
  processorId: ociShellRepro ? null : 'RDTSCP verified guest IA32_TSC_AUX == 0',
  arm64Smoke: ociShellRepro ? null : 'static AArch64 write/exit ran through kw_run on this kernel',
  node: process.version,
  wallMs: createKernelToVmExitedMs,
  timingBoundary: 'createKernel_to_vm_exited_before_shutdown',
  compilerInitMs,
  ociRepeatSummary,
  createKernelToVmExitedMs,
  shutdownMs,
  loadedKernelSha256,
  loadedInitrdSha256,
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
    mode0: backend[11], multiblock: !!backend[22], hoistFastMem,
    inlineTlb, compileFlags,
    maxInstructions: maxInstructionRequest,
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
  flushDiag,
  mmFastpathTelemetry: {
    bloomSkipHits: typeof kernelRef.exports?.kwfex_abi10_bloom_skip_hits === 'function'
      ? Number(kernelRef.exports.kwfex_abi10_bloom_skip_hits())
      : null,
    coalescedRangeMerges: typeof kernelRef.exports?.kwfex_abi10_coalesced_range_merges_total === 'function'
      ? Number(kernelRef.exports.kwfex_abi10_coalesced_range_merges_total())
      : null,
  },
  exit,
  wafex: {calls: backend[0], blocks: backend[1], retired: backend[2], faults: backend[3], syscalls: backend[4], unsupported: backend[5], busyCpus: backend[9], pendingFlushAll: backend[10], mode0: backend[11], cacheHits: backend[12], cacheMisses: backend[13], cacheCompiles: backend[14], cacheActive: backend[15], cacheEvictions: backend[16], cacheInstalls: backend[17], cacheInvalidations: backend[18], persistentRetired: backend[19], physicalInvalidatorCalls: backend[20], physicalInvalidatedBlocks: backend[21], dispatcherMode: backend[23], cacheDirectChaining: backend[24], dispatcherEntries: backend[25], directTailHits: backend[26], tailResolveCalls: backend[27], tailResolveHits: backend[28], tailResolveMisses: backend[29], tailResolveRejects: backend[30]},
  slots: {capacity: slotCapacity, active: slots[0], installed: slots[1], released: slots[2], installFailures: slots[3]},
  slotHost: host,
  retired_zig: 0,
  stockFreeAbi: parsed.free.type,
  wasmWidths: parsed.widths,
  loweredWasmWidths: lowered.widths,
  kernelWasm: KERNEL_WASM,
  mem32Table32: MEM32_TABLE32 === '1',
  compilerRequests: compileRequests,
  compilerInvocations,
  preraCir: {
    enabled: cirEnabled,
    readOnly: cirReadOnly,
    strictRebind: cirStrictRebind,
    antiChurn: cirAntiChurn, victimPolicy:cirVictimActual,
    coldSingleBlock: cirColdSingleBlock,
    promoteThreshold: cirPromoteThreshold,
    attempts: cirAttempts,
    staged: cirStaged,
    needPage: cirNeedPage,
    declined: cirDeclined,
    stageRejected: cirStageRejected,
    bytesTooLarge: cirBytesTooLarge,
    jitFallbackAfterDecline: cirJitFallbackAfterDecline,
    declineReasons: cirDeclineReasons,
    declineDetail: cirDeclineDetail,
    stats: cirStats,
    rebindStats: cirRebindStats,
    churnStats: cirChurnStats,
    compilerPreRA,
    preexecAuthReject: cirPreexecAuthReject,
  },
  compiledBlockSamples: trace,
  guestStdout: actual,
  phaseStats,
  serialTail: normalized.slice(-1600),
};
writeFileSync(`${OUT}/track-b-run.json`, JSON.stringify(report, null, 2));
writeFileSync(`${OUT}/track-b-serial.log`, normalized);
if (ociRepeatSummary) console.log('H3_NODE_REPEAT ' + JSON.stringify(ociRepeatSummary));
console.log(JSON.stringify(report, null, 2));
console.log('TRACK_B_REAL_LINUX_ELF_PASS');

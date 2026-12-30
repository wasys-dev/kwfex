// SPDX-License-Identifier: MIT
// Host-side binder for the multi-slot module installer
// (CONTRACTS_V1.md section 2, backends/wafex/wasm/slot_manager.h).
//
// One binder replaces the single static slot wiring of
// test/wafex/dispatch.mjs: every C slot manager install/release lands here
// with the table index of the slot's trapping stub. Block instantiation
// reuses wafex's instantiateMemoryBlock (runtime/snapshot-block.mjs), which
// is injected by the caller so this module stays independent of the wafex
// package layout. The default binds the strict five-import memory runtime;
// {general: true} opts into the general ExternalMM profile (pure CPU and
// IEEE-754 helpers) and forwards that option to instantiateMemoryBlock.
//
// Import contract enforced here, mirroring slot_manager.h and the stock
// unkernel ABI (CONTRACTS_V1.md v1.1 section 2):
//   kw_host_jit_compile(bytesPtr, len, slot, flags) -> 0 | -1
//     Rejects outside-the-pool, reserved-flags, occupied or externally
//     modified slots without touching the table. Publishes the block's run
//     export at the slot's table index only on success; on compile or
//     instantiation failure the entry keeps or regains its trapping stub
//     and -1 returns.
//   kw_host_jit_free(slot) -> undefined
//     Stock unkernel ABI: void result, never an i32 error code. Restores
//     the trapping stub and drops the live instance. Freeing a pool slot
//     whose instance was already dropped (the real-Linux adapter resets a
//     discarded block's entry immediately and frees the reserved slot at
//     eviction) is an idempotent no-op counted in freeIdempotent. Anything
//     outside the managed pool throws loudly and bumps freeRejects.
//
// wasm64 tables are i64-indexed: every table.get/table.set takes BigInt.

// One-call adoption factory for the official CPU backend (C2) and ELF
// runners (Z3): builds the verified table64 multi-slot binder from a kernel
// instance without duplicating any BigInt/index handling. `kernel` is a
// linked WebAssembly.Instance, its exports object, or a zero-argument getter
// returning either (usable before instantiation - the import delegates
// resolve the kernel on their first call). snapshotBlock is wafex's
// runtime/snapshot-block.mjs given as a path, URL or pre-imported module;
// slotFns defaults to the kernel's
// kwfex_slot_capacity()/kwfex_slot_table_fn() pool; memory is required for
// kernels with imported memory (stock unkernel links --import-memory) and
// accepts the WebAssembly.Memory or a zero-argument getter returning it,
// defaulting to exported memory; runtime overrides the
// collectExternalRuntimeExports() auto-collection. Returns stock-ABI
// import overrides plus the binder and its collected runtime.
export async function createWafexHostRuntime(kernel, {general = false, snapshotBlock, slotFns, runtime, memory,
  mem32Table32, tailChaining = false, hoistFastMem = false,
  fastInstantiate = true, validateImports = false, checkTableTamper = true,
  entryPcModules = false, framePc = false, alignedFramePc = false, reuseInstances = false, plainExactModules = false,
  plainStateless = false, residentInstanceMaxEntries, frameInstanceLimit = 8192} = {}) {
  if (typeof entryPcModules !== 'boolean') throw new TypeError('entryPcModules must be a boolean');
  if (mem32Table32 !== undefined && typeof mem32Table32 !== 'boolean')
    throw new TypeError('mem32Table32 must be a boolean when provided');
  const resolveExports = () => {
    const k = typeof kernel === 'function' ? kernel() : kernel;
    if (!k) return null;
    // Accept a linked WebAssembly.Instance or a bare exports object.
    return k.exports && typeof k.exports === 'object' ? k.exports : k;
  };
  let instantiateMemoryBlock = snapshotBlock?.instantiateMemoryBlock;
  let createMemoryBlockInstantiator = snapshotBlock?.createMemoryBlockInstantiator;
  if (typeof instantiateMemoryBlock !== 'function' && snapshotBlock) {
    const block = await import(snapshotBlock);
    instantiateMemoryBlock = block.instantiateMemoryBlock;
    if (entryPcModules) createMemoryBlockInstantiator = block.createMemoryBlockInstantiator;
  }
  if (typeof instantiateMemoryBlock !== 'function')
    throw new TypeError('createWafexHostRuntime requires snapshotBlock (path, URL or module) exposing instantiateMemoryBlock');
  let host = null;
  let compileFn = null;
  let freeFn = null;
  const build = () => {
    if (host) return host;
    const e = resolveExports();
    if (!e) throw Error('kernel instance not attached yet');
    const table = e.__indirect_function_table;
    if (!table || typeof table.get !== 'function' || typeof table.set !== 'function')
      throw Error('kernel is missing __indirect_function_table');
    const table64 = typeof table.length === 'bigint';
    if (mem32Table32 !== undefined && table64 === mem32Table32)
      throw Error(`kernel table width does not match mem32Table32=${mem32Table32}`);
    const fns = slotFns ?? Array.from({length: Number(e.kwfex_slot_capacity())},
                                      (_, i) => e.kwfex_slot_table_fn(i));
    const collected = runtime ? null : collectExternalRuntimeExports(e, {general, tailChaining});
    const mem = typeof memory === 'function' ? memory() : memory;
    host = createSlotHost({table, memory: mem ?? e.memory,
                           runtime: runtime ?? collected.runtime, mem32Table32,
                           instantiateMemoryBlock, createMemoryBlockInstantiator,
                           slotFns: fns, general, tailChaining, hoistFastMem,
                           fastInstantiate, validateImports, checkTableTamper, entryPcModules, framePc, alignedFramePc, reuseInstances,
                           plainExactModules, plainStateless, residentInstanceMaxEntries, frameInstanceLimit});
    host.collected = collected;
    compileFn = host.imports.kw_host_jit_compile;
    freeFn = host.imports.kw_host_jit_free;
    return host;
  };
  return {
    // Spread into the stock unkernel import group; void free stays void.
    // Direct monomorphic delegates avoid per-call (...args) rest-array alloc
    // and dynamic property lookup across 500K+ Blender installs/frees.
    imports: {
      kw_host_jit_compile: (ptr, len, slot, flags) =>
        (compileFn !== null ? compileFn : (build(), compileFn))(ptr, len, slot, flags),
      kw_host_jit_free: (slot) =>
        (freeFn !== null ? freeFn : (build(), freeFn))(slot),
    },
    // No host is allocated for a VM that never requested an installation.
    assertShutdown: () => host?.assertShutdown(),
    getHost: build,
    collect: () => build().collected,
  };
}

// General ExternalMM profile (opt-in {general: true}): strictly ExternalMM
// memory helpers plus pure/stateless CPU & IEEE-754 helpers, mirroring the
// whitelist wafex's AddWasmRuntimeImports emits. Zero HLE, SoftwareMM,
// syscall or thunk host imports; anything else is rejected before
// instantiation and the {general: true} option is forwarded to
// instantiateMemoryBlock.
const STRICT_MEMORY_IMPORTS = new Set([
  'WafexMemoryLoad', 'WafexMemoryStore', 'WafexMemoryAtomic',
  'WafexMemoryLoadVector', 'WafexMemoryStoreVector',
]);
const GENERAL_EXTERNAL_IMPORTS = new Set([
  ...STRICT_MEMORY_IMPORTS,
  'WafexMemoryCAS128', 'WafexMemoryBulkSet', 'WafexMemoryBulkCopy',
  'WafexSSEFloat32', 'WafexSSEFloat64', 'WafexSSEHalfConvert',
  'WafexSSEFMA32', 'WafexSSEFMA64',
  'WafexSoftFloatBinary', 'WafexSoftFloatConvert',
  'WafexSoftFloatFromInteger', 'WafexSoftFloatToInteger',
  'WafexSoftFloatUnary', 'WafexSoftFloatCompare',
  'WafexCPUID', 'WafexXGetBV', 'WafexCycleCounter', 'WafexProcessorID',
  'WafexRandom',
]);

// Extract the approved ExternalMM helper exports from a linked kernel
// instance for the slot binder's `runtime` argument. Fails closed when any
// of the five core memory exports is missing; general-profile extras are
// optional and reported in missingOptional. Nothing outside the approved
// whitelist is ever copied into the returned runtime.
export function collectExternalRuntimeExports(kernelExports, {general = false, tailChaining = false} = {}) {
  if (!kernelExports || typeof kernelExports !== 'object')
    throw new TypeError('collectExternalRuntimeExports requires kernel instance exports');
  const optional = general ?
    [...GENERAL_EXTERNAL_IMPORTS].filter(name => !STRICT_MEMORY_IMPORTS.has(name)) : [];
  const runtime = {}, present = [], missingOptional = [], missing = [];
  for (const name of general ? [...STRICT_MEMORY_IMPORTS, ...optional] : [...STRICT_MEMORY_IMPORTS]) {
    const fn = kernelExports[name];
    if (typeof fn !== 'function') {
      (STRICT_MEMORY_IMPORTS.has(name) ? missing : missingOptional).push(name);
      continue;
    }
    runtime[name] = fn;
    present.push(name);
  }
  if (tailChaining) {
    const table = kernelExports.__indirect_function_table;
    const resolver = kernelExports.WafexResolveTailTarget;
    if (!table || typeof table.get !== 'function' || typeof table.set !== 'function')
      missing.push('__indirect_function_table');
    else {
      runtime.__indirect_function_table = table;
      present.push('__indirect_function_table');
    }
    if (typeof resolver !== 'function')
      missing.push('WafexResolveTailTarget');
    else {
      runtime.WafexResolveTailTarget = resolver;
      present.push('WafexResolveTailTarget');
    }
  }
  if (missing.length)
    throw new Error(`kernel is missing required ExternalMM memory exports: ${missing.join(', ')}`);
  present.sort();
  missingOptional.sort();
  return {runtime, present, missingOptional};
}

const FASTMEM_IMPORTS_SET = new Set([
  'WafexFastMemLoad8', 'WafexFastMemLoad16', 'WafexFastMemLoad32',
  'WafexFastMemLoad64', 'WafexFastMemLoad128', 'WafexFastMemStore8',
  'WafexFastMemStore16', 'WafexFastMemStore32', 'WafexFastMemStore64',
  'WafexFastMemStore128', 'WafexFastMemProbeReadSpan',
  'WafexFastMemProbeWriteSpan',
]);

// Decode only section framing and the reserved custom section. The engine
// validates the Wasm payload itself. A binding must be unique, canonical and
// last; a missing binding is checked against the module imports below.
const ENTRY_PC_NAME = [119, 97, 102, 101, 120, 46, 112, 99];
const FRAME_PC_NAME = [119, 97, 102, 101, 120, 46, 102, 112];
const ALIGNED_PC_NAME = [119, 97, 102, 101, 120, 46, 97, 112];
function readEntryPcBinding(bytes, allowFrame, allowAligned) {
  if (bytes.length < 8 || bytes[0] !== 0 || bytes[1] !== 97 || bytes[2] !== 115 ||
      bytes[3] !== 109 || bytes[4] !== 1 || bytes[5] !== 0 || bytes[6] !== 0 || bytes[7] !== 0)
    throw Error('Invalid Wasm header for entry PC binding');
  function u32(at, end) {
    let value = 0;
    for (let i = 0; i < 5 && at < end; ++i) {
      const b = bytes[at++];
      if (i === 4 && (b & 0xf0)) break;
      value += (b & 127) * 2 ** (7 * i);
      if (!(b & 128)) return [value, at];
    }
    throw Error('Invalid Wasm section length');
  }
  let pos = 8, base, bindingStart = bytes.length, frame = false, aligned = false, shareable = true;
  while (pos < bytes.length) {
    const section = pos, id = bytes[pos++];
    const [size, start] = u32(pos, bytes.length);
    if (size > bytes.length - start) throw Error('Truncated Wasm section');
    const end = start + size;
    // Permit only custom metadata, types, imports, functions, exports and
    // code. No start, global definitions, segments, private tables or memory.
    // The engine checks all section lengths, indices and function types.
    if (id !== 0 && id !== 1 && id !== 2 && id !== 3 && id !== 7 && id !== 10)
      shareable = false;
    if (id === 0) {
      const [nameSize, name] = u32(start, end);
      if (nameSize > end - name) throw Error('Truncated Wasm custom section name');
      const isFrame = nameSize === 8 && FRAME_PC_NAME.every((b,i) => bytes[name+i] === b);
      const isAligned = nameSize === 8 && ALIGNED_PC_NAME.every((b,i) => bytes[name+i] === b);
      const isEntry = nameSize === 8 && ENTRY_PC_NAME.every((b,i) => bytes[name+i] === b);
      if (isFrame || isAligned || isEntry) {
        if ((isFrame || isAligned) && !allowFrame) throw Error('Frame entry contract disabled');
        if (isAligned && !allowAligned) throw Error('Aligned frame entry contract disabled');
        frame = isFrame || isAligned;
        aligned = isAligned;
        if (base !== undefined || section !== bytes.length - 19 || end !== bytes.length ||
            size !== 17 || start !== section + 2 || name !== section + 3)
          throw Error('Invalid entry PC binding section');
        base = new DataView(bytes.buffer, bytes.byteOffset + name + 8, 8).getBigUint64(0, true);
        if (base === 0n || base >= (1n << 47n)) throw Error('Invalid entry PC value');
        bindingStart = section;
      }
    }
    pos = end;
  }
  return {end: bindingStart, base, frame, aligned, shareable};
}

export function createSlotHost({table, memory, runtime = {}, instantiateMemoryBlock, createMemoryBlockInstantiator, slotFns,
  general = false, mem32Table32, tailChaining = false, hoistFastMem = false,
  fastInstantiate = true, validateImports = false, checkTableTamper = true,
  moduleCache = false, moduleCacheMax = 1024, entryPcModules = false,
  framePc = false, alignedFramePc = false, reuseInstances = false, plainExactModules = false, plainStateless = false,
  entryPcModuleMaxEntries = 24576, entryPcModuleMaxBytes = 64 * 1024 * 1024,
  residentInstanceMaxEntries, frameInstanceLimit = 8192}) {
  if (typeof entryPcModules !== 'boolean') throw new TypeError('entryPcModules must be a boolean');
  if (typeof framePc !== 'boolean' || typeof reuseInstances !== 'boolean' ||
      ((framePc || reuseInstances) && !entryPcModules))
    throw new TypeError('Frame binding and instance reuse require the dedicated PC host');
  if (typeof alignedFramePc !== 'boolean' || (alignedFramePc && !framePc))
    throw new TypeError('Aligned frame binding requires the frame PC host');
  if (typeof plainExactModules !== 'boolean' || (plainExactModules && !entryPcModules))
    throw new TypeError('Plain exact modules require the dedicated entry PC host');
  if (typeof plainStateless !== 'boolean' || (plainStateless && (!plainExactModules || !reuseInstances)))
    throw new TypeError('Plain stateless reuse requires plain exact modules and instance reuse');
  if (!Number.isSafeInteger(entryPcModuleMaxEntries) || entryPcModuleMaxEntries < 0 || entryPcModuleMaxEntries > 24576 ||
      !Number.isSafeInteger(entryPcModuleMaxBytes) || entryPcModuleMaxBytes < 0 || entryPcModuleMaxBytes > 64 * 1024 * 1024)
    throw new RangeError('Invalid entry PC module cache limits');
  // Undefined preserves the historical 8192-instance admission policy.
  // An explicit budget opts into replacement of cold resident instances.
  const residentPolicy = residentInstanceMaxEntries !== undefined;
  if (residentPolicy && (!entryPcModules || !reuseInstances || (!framePc && !plainStateless)))
    throw new TypeError('Resident instance budget requires entry PC instance reuse of frame or plain');
  if (residentPolicy && (!Number.isSafeInteger(residentInstanceMaxEntries) ||
      residentInstanceMaxEntries < 0 || residentInstanceMaxEntries > entryPcModuleMaxEntries))
    throw new RangeError('Invalid resident instance budget');
  if (!Number.isSafeInteger(frameInstanceLimit) || frameInstanceLimit < 8192 || frameInstanceLimit > 16384)
    throw new RangeError('Invalid frame instance limit');
  const expandedFrames = frameInstanceLimit > 8192;
  if (expandedFrames && (!framePc || !reuseInstances || residentPolicy))
    throw new TypeError('Expanded frame instances require frame reuse without resident policy');
  const residentLimit = residentPolicy ? residentInstanceMaxEntries : 8192;
  if (entryPcModules && (moduleCache || !fastInstantiate || typeof createMemoryBlockInstantiator !== 'function'))
    throw new TypeError('Entry PC modules require a dedicated fast instantiator and no legacy module cache');
  if (!table || typeof table.get !== 'function' || typeof table.set !== 'function')
    throw new TypeError('createSlotHost requires the kernel indirect function table');
  if (mem32Table32 !== undefined) {
    if (typeof mem32Table32 !== 'boolean') throw new TypeError('mem32Table32 must be a boolean');
    const table64 = typeof table.length === 'bigint';
    if (table64 === mem32Table32)
      throw new Error(`table width does not match mem32Table32=${mem32Table32}`);
  }
  if (!memory || typeof memory.buffer !== 'object')
    throw new TypeError('createSlotHost requires the guest WebAssembly.Memory');
  if (typeof instantiateMemoryBlock !== 'function')
    throw new TypeError('createSlotHost requires wafex instantiateMemoryBlock');
  if (!Array.isArray(slotFns) || slotFns.length === 0 || !slotFns.every(fn => typeof fn === 'bigint' || Number.isSafeInteger(fn) && fn >= 0))
    throw new TypeError('createSlotHost requires the pool table indices from kwfex_slot_table_fn');
  // Block import limits are validated by WebAssembly instantiation itself.

  // Writes outside the managed pool are rejected: the C manager identifies
  // slots by their trapping stub's table index and never touches anything
  // else, and neither may anyone else through this binder.
  const slotNums = slotFns.map(fn => Number(fn));
  const poolSize = slotNums.length;
  const poolBase = slotNums[0];
  let contiguous = true;
  for (let i = 1; i < poolSize; ++i) {
    if (slotNums[i] !== poolBase + i) { contiguous = false; break; }
  }
  const pool = new Set(slotNums);
  // Z1 W295 / C2 W141: O(1) intrusive doubly-linked free-list over the managed
  // slot pool (strictly preserving kw_host_jit_compile / kw_host_jit_free ABI
  // and existing pool/live/traps exports). state: 0=free, 1=live, -1=disposed.
  const slotToDense = contiguous ? null : new Map();
  const freeNext = new Int32Array(poolSize);
  const freePrev = new Int32Array(poolSize);
  const slotState = new Int8Array(poolSize);
  let freeHead = poolSize > 0 ? 0 : -1;
  let freeCount = poolSize;
  for (let i = 0; i < poolSize; ++i) {
    if (!contiguous) slotToDense.set(slotNums[i], i);
    freePrev[i] = i - 1;
    freeNext[i] = i + 1 < poolSize ? i + 1 : -1;
    slotState[i] = 0;
  }
  const denseOf = slotIdx => (contiguous ? (slotIdx - poolBase) : slotToDense.get(slotIdx));
  // Z1 W307: direct dense-index free-list ops avoid duplicate Map/offset lookups.
  const freeListRemoveDense = d => {
    if (d === undefined || d < 0 || d >= poolSize || slotState[d] !== 0) return;
    const prev = freePrev[d];
    const next = freeNext[d];
    if (prev !== -1) freeNext[prev] = next;
    else freeHead = next;
    if (next !== -1) freePrev[next] = prev;
    freePrev[d] = -1;
    freeNext[d] = -1;
    slotState[d] = 1;
    --freeCount;
  };
  const freeListPushDense = d => {
    if (d === undefined || d < 0 || d >= poolSize || slotState[d] !== 1) return;
    slotState[d] = 0;
    freePrev[d] = -1;
    freeNext[d] = freeHead;
    if (freeHead !== -1) freePrev[freeHead] = d;
    freeHead = d;
    ++freeCount;
  };
  const acquireFreeSlot = () => (freeHead === -1 ? -1 : slotNums[freeHead]);
  let disposed = false;
  const instOpts = general ? {
    general: true,
    tailChaining: Boolean(tailChaining),
    hoistFastMem: Boolean(hoistFastMem),
    mem32Table32: Boolean(mem32Table32 ?? (typeof table.length !== 'bigint')),
    fast: Boolean(fastInstantiate),
  } : (fastInstantiate ? {fast: true} : undefined);

  // Pre-bind the reusable {env} instantiator once per host when available,
  // avoiding per-block WeakMap + template-string key + Map lookup overhead.
  // The opt-in path binds a stable import bag once for this host. No
  // instance or import environment is shared with another host.
  const fixedRuntime = (plainStateless || residentPolicy) ? Object.freeze({...runtime}) : runtime;
  // Expanded frame instances use a fixed, host-local import bag. Leave the
  // existing plain/PC instantiator and resident policy unchanged.
  const frameRuntime = expandedFrames ? Object.freeze({...fixedRuntime}) : fixedRuntime;
  const instantiateBlock = (fastInstantiate && typeof createMemoryBlockInstantiator === 'function')
    ? createMemoryBlockInstantiator(memory, fixedRuntime, instOpts)
    : (compiled) => instantiateMemoryBlock(compiled, memory, runtime, instOpts);
  const instantiateFrame = expandedFrames
    ? createMemoryBlockInstantiator(memory, frameRuntime, instOpts) : instantiateBlock;
  if (expandedFrames && typeof instantiateFrame !== 'function')
    throw new TypeError('Invalid frame instantiator');
  // This capability certifies that (compiled, base) binds a fresh immutable
  // i64 global. JS otherwise silently ignores an extra argument.
  if (entryPcModules && (typeof instantiateBlock !== 'function' || instantiateBlock.supportsEntryPc !== true))
    throw new TypeError('Fast instantiator does not support typed entry PC bindings');

  // wasm64 kernels carry i64-indexed tables (BigInt keys in the JS API);
  // table32 links take plain Numbers. Probe once per binder and keep every
  // table access on the detected index type so C2/Z3 adopt either shape.
  let tableIs64 = typeof table.length === 'bigint';
  const tblKey = slot => {
    if (tableIs64 === null) {
      try {
        table.get(BigInt(slot));
        tableIs64 = true;
      } catch (err) {
        if (err instanceof TypeError) tableIs64 = false;
        else throw err;
      }
    }
    return tableIs64 ? BigInt(slot) : Number(slot);
  };

  // Fast contiguous storage (zero per-install object allocation and Map churn):
  // V8 retains each published block instance via its funcref in `table`, and
  // restoring the trapping stub releases it cleanly on free.
  const fastKeys = (contiguous && tableIs64)
    ? Array.from({length: poolSize}, (_, i) => BigInt(poolBase + i))
    : null;
  const fastTraps = contiguous ? new Array(poolSize) : null;
  const fastOcc = contiguous ? new Uint8Array(poolSize) : null;
  let fastLiveCount = 0;

  const liveMap = contiguous ? null : new Map();  // fallback: slot -> reused entry wrapper
  const trapsMap = contiguous ? null : new Map(); // fallback: slot -> funcref
  // Z1 W307: zero-alloc fallback arrays for non-contiguous pools (eliminates
  // per-install {compiled, instance, trap} objects, BigInt(slot) allocs, and
  // duplicate pool/traps/live/slotToDense Map lookups during 25K cold imports).
  let denseKeys = contiguous ? null : (tableIs64
    ? Array.from({length: poolSize}, (_, i) => BigInt(slotNums[i]))
    : slotNums.slice());
  const denseTraps = contiguous ? null : new Array(poolSize);
  const denseEntries = contiguous ? null : Array.from(
    {length: poolSize},
    () => ({compiled: null, instance: null, trap: undefined}),
  );
  const live = contiguous ? {
    get size() { return fastLiveCount; },
    has(slot) {
      const idx = Number(slot) - poolBase;
      return idx >= 0 && idx < poolSize && fastOcc[idx] !== 0;
    },
    *keys() {
      for (let i = 0; i < poolSize; ++i) if (fastOcc[i]) yield poolBase + i;
    },
  } : liveMap;
  const traps = contiguous ? {
    get size() {
      let c = 0;
      for (let i = 0; i < poolSize; ++i) if (fastTraps[i] !== undefined) ++c;
      return c;
    },
    has(slot) {
      const idx = Number(slot) - poolBase;
      return idx >= 0 && idx < poolSize && fastTraps[idx] !== undefined;
    },
    get(slot) {
      const idx = Number(slot) - poolBase;
      return (idx >= 0 && idx < poolSize) ? fastTraps[idx] : undefined;
    },
  } : trapsMap;

  const errors = [];
  let installs = 0, releases = 0, rejects = 0, freeRejects = 0, freeIdempotent = 0, doubleFreeCount = 0, outOfBoundsRejects = 0;

  const trapOf = slot => {
    if (contiguous) {
      const idx = slot - poolBase;
      let t = fastTraps[idx];
      if (t === undefined) {
        t = table.get(fastKeys ? fastKeys[idx] : slot);
        fastTraps[idx] = t;
      }
      return t;
    }
    if (!trapsMap.has(slot)) trapsMap.set(slot, table.get(tblKey(slot)));
    return trapsMap.get(slot);
  };
  const note = err => {
    if (errors.length >= 8) errors.shift();
    errors.push(String(err));
  };

  // Cache memory.buffer + Uint8Array view across installs; refresh only if memory.grow() replaced it.
  let cachedBuf = memory.buffer;
  let cachedU8 = new Uint8Array(cachedBuf);
  const refreshBuf = () => {
    const cur = memory.buffer;
    if (cur !== cachedBuf) {
      cachedBuf = cur;
      cachedU8 = new Uint8Array(cachedBuf);
    }
  };
  const getBuf = () => { refreshBuf(); return cachedBuf; };
  const getU8 = () => { refreshBuf(); return cachedU8; };

  // C2 W153-PREP: opt-in exact byte-keyed WebAssembly.Module template cache.
  // A WebAssembly.Module carries ZERO guest memory/PC/ASID/mapping state; each
  // install still instantiates a fresh WebAssembly.Instance bound to live
  // memory/runtime/table, and cache lookup verifies full byte-for-byte equality.
  const rawModCacheCap = Number(moduleCacheMax);
  const modCacheCap = (Boolean(moduleCache) && Number.isFinite(rawModCacheCap) && rawModCacheCap >= 1)
    ? Math.floor(rawModCacheCap) : 0;
  const modCacheEnabled = modCacheCap > 0;
  const modCacheBuckets = modCacheEnabled ? new Map() : null;
  // C2 W166: fixed-capacity circular FIFO ring (zero splice/shift GC churn under eviction storms).
  const modCacheOrder = modCacheEnabled ? new Array(modCacheCap) : null;
  let modCacheHead = 0;
  let modCacheSize = 0, modCacheHits = 0, modCacheMisses = 0, modCacheEvictions = 0;
  const fnv1aSlice = (u8, off, len) => {
    // C2 W165/W169: length-seeded 4-byte chunk FNV-1a (handles unaligned off
    // and exact 0..3 tail bytes; ~4x fewer loop iterations on cross-exec blocks).
    let h = Math.imul(0x811c9dc5 ^ len, 0x01000193);
    const end = off + len;
    const end4 = end - 3;
    let i = off;
    while (i < end4) {
      h ^= (u8[i] | (u8[i + 1] << 8) | (u8[i + 2] << 16) | (u8[i + 3] << 24));
      h = Math.imul(h, 0x01000193);
      i += 4;
    }
    while (i < end) {
      h ^= u8[i++];
      h = Math.imul(h, 0x01000193);
    }
    return h >>> 0;
  };
  const sliceBytesEqual = (u8, off, len, ref) => {
    if (ref.length !== len) return false;
    if (len > 0 && (u8[off + len - 1] !== ref[len - 1] ||
                    u8[off + (len >> 1)] !== ref[len >> 1])) return false;
    // C2 W169: exact 4-byte chunk equality check (~4x fewer iterations on hits).
    const len4 = len - 3;
    let i = 0;
    while (i < len4) {
      const a = u8[off + i] | (u8[off + i + 1] << 8) | (u8[off + i + 2] << 16) | (u8[off + i + 3] << 24);
      const b = ref[i] | (ref[i + 1] << 8) | (ref[i + 2] << 16) | (ref[i + 3] << 24);
      if (a !== b) return false;
      i += 4;
    }
    while (i < len) {
      if (u8[off + i] !== ref[i]) return false;
      ++i;
    }
    return true;
  };
  const validateCompiledImports = (compiled) => {
    if (general && validateImports)
      for (const {module, kind, name} of WebAssembly.Module.imports(compiled))
        if (module === 'env' && kind === 'function' &&
            !GENERAL_EXTERNAL_IMPORTS.has(name) &&
            !(tailChaining && name === 'WafexResolveTailTarget') &&
            !(hoistFastMem && FASTMEM_IMPORTS_SET.has(name)))
          throw Error(`import env.${name} is not an approved general ExternalMM helper`);
  };
  // Entry-bound modules have a canonical trailing wafex.pc section. The
  // normalized module is private and compared in full on every hit. Buckets
  // and total payload are bounded; a full cache stops admitting new entries.
  const entryPcBuckets = entryPcModules ? new Map() : null;
  let entryPcEntries = 0, entryPcBytes = 0, entryPcHits = 0, entryPcMoved = 0;
  let entryPcMisses = 0, entryPcPlain = 0, entryPcCompiles = 0, entryPcInstances = 0;
  let entryPcAdmissionRejects = 0, entryPcInvalid = 0, entryPcClosed = false;
  let alignedHits = 0, alignedMoved = 0, alignedMisses = 0, alignedOffsetRejects = 0;
  let alignedInstalled = 0, alignedInstalledMoved = 0;
  // Unbound fallback modules share the same hard budget, but never the
  // binding namespace or any Instance. Hits count comparisons; installedHits
  // count successful publications of those hits.
  let plainHits = 0, plainInstalledHits = 0, plainMisses = 0;
  let plainEntries = 0, plainBytes = 0, plainAdmissionRejects = 0;
  let plainReused = 0, plainRetained = 0, plainActive = 0, plainIneligible = 0, plainBusyFallbacks = 0;
  // Only slots borrowing a retained plain instance need an ownership record.
  // A concurrent install of the same module gets a fresh instance.
  const plainOwners = plainStateless ? new Array(poolSize).fill(null) : null;
  // Only idle, never reused residents can be victims. Hot residents stay
  // protected until shutdown; busy plain leases never enter this queue.
  const coldResidents = residentPolicy ? new Map() : null;
  let residentAdmissions=0, residentEvictions=0, residentRejects=0;
  let residentHits=0, residentPromotions=0, residentHot=0;
  const releasePlainOwner = d => {
    if (!plainOwners) return;
    const owner = plainOwners[d];
    if (owner) {
      owner.busy = false; plainOwners[d] = null; --plainActive;
      if (residentPolicy && owner.instance && !owner.residentHot) coldResidents.set(owner, true);
    }
  };
  // This opt-in is for the fixed, host-local import bag only. Never share
  // WebAssembly.Instance across a VM, Worker, memory, or table boundary.
  let reused = 0, movedReuse = 0, retained = 0, stateful = 0;
  // Frame binaries are a subset of the existing shared module-byte budget.
  // This policy never evicts a previously retained instance.
  let frameRetained = 0, framePeak = 0, frameBytes = 0, frameBytesPeak = 0, moduleBytesPeak = 0;
  let frameCreated = 0, frameReused = 0;
  const frameRejected = {stateful:0, imports:0, limit:0, moduleEntries:0, moduleBytes:0, bucket:0};
  const entryPcStats = () => ({
    enabled: entryPcModules, hits: entryPcHits, moved: entryPcMoved, misses: entryPcMisses,
    plain: entryPcPlain, held: entryPcBytes, entries: entryPcEntries, evictions: 0,
    compiles: entryPcCompiles, instances: entryPcInstances, admissionRejects: entryPcAdmissionRejects,
    invalid: entryPcInvalid, closed: entryPcClosed, reused, movedReuse, retained, stateful,
    alignedFrame: alignedFramePc ? {hits:alignedHits, moved:alignedMoved, misses:alignedMisses,
      offsetRejects:alignedOffsetRejects, installedHits:alignedInstalled, installedMoved:alignedInstalledMoved} : null,
    frameRetention: framePc && reuseInstances && !residentPolicy ? {
      limit:frameInstanceLimit, retained:frameRetained, peak:framePeak,
      binaryBytes:frameBytes, peakBinaryBytes:frameBytesPeak,
      moduleByteLimit:entryPcModuleMaxBytes, peakModuleBytes:moduleBytesPeak,
      created:frameCreated, reused:frameReused, rejected:{...frameRejected}
    } : null,
    residentPolicy: residentPolicy ? {limit:residentLimit, admissions:residentAdmissions,
      evictions:residentEvictions, rejects:residentRejects, hits:residentHits,
      promotions:residentPromotions, hot:residentHot, idleCold:coldResidents.size} : null,
    plainExact: plainExactModules ? {hits:plainHits, installedHits:plainInstalledHits, misses:plainMisses,
      entries:plainEntries, held:plainBytes, admissionRejects:plainAdmissionRejects,
      stateless:plainStateless, reused:plainReused, retained:plainRetained, active:plainActive,
      ineligible:plainIneligible, busyFallbacks:plainBusyFallbacks} : null,
  });
  const closeEntryPc = () => {
    if (!entryPcBuckets || entryPcClosed) return;
    entryPcBuckets.clear();
    coldResidents?.clear();
    residentHot = 0;
    retained = 0;
    frameRetained = 0;
    frameBytes = 0;
    entryPcEntries = 0;
    entryPcBytes = 0;
    plainEntries = 0;
    plainBytes = 0;
    plainRetained = 0;
    plainActive = 0;
    plainOwners?.fill(null);
    entryPcClosed = true;
  };
  const validateEntryPcImports = (compiled, bound, frame = false) => {
    let found = 0;
    const invalid = message => { ++entryPcInvalid; throw Error(message); };
    for (const imp of WebAssembly.Module.imports(compiled)) {
      if (imp.name === 'wafex_entry_pc') {
        if (!bound || imp.module !== 'env' || imp.kind !== 'global' || ++found !== 1)
          invalid('Invalid entry PC import');
      } else if ((bound || frame) && imp.kind === 'global') {
        invalid('Unexpected imported global in entry PC module');
      }
    }
    if (bound && found !== 1) invalid('Missing entry PC global import');
    // The certified instantiator binds a typed immutable i64 Global. The Wasm
    // linker rejects a mismatched type or mutability before admission.
  };
  const plainImportsFixed = (compiled, importsRuntime = fixedRuntime) => {
    // The section scan rejects start, elements, data, data count, globals,
    // private memories/tables and every unknown section. The engine validates
    // all section contents. A tail call must still consult the very same
    // live VM table the binder publishes into. Do not retain any table
    // entry value, foreign table, private state or imported global.
    const allowed = general ? GENERAL_EXTERNAL_IMPORTS : STRICT_MEMORY_IMPORTS;
    for (const {module, kind, name} of WebAssembly.Module.imports(compiled)) {
      if (module !== 'env') return false;
      if (kind === 'memory' && name === 'memory') continue;
      if (kind === 'table' && tailChaining && name === '__indirect_function_table' &&
          importsRuntime.__indirect_function_table === table) continue;
      if (kind !== 'function') return false;
      if (general && hoistFastMem && FASTMEM_IMPORTS_SET.has(name)) continue;
      if (!(allowed.has(name) || (general && tailChaining && name === 'WafexResolveTailTarget')) ||
          typeof importsRuntime[name] !== 'function') return false;
    }
    return true;
  };
  const compileEntryModule = (u8, ptrIdx, lenIdx) => {
    if (entryPcClosed) throw Error('Entry PC module cache is closed');
    // A private snapshot prevents guest writes from changing bytes between
    // comparison, compilation and admission.
    const bytes = u8.slice(ptrIdx, ptrIdx + lenIdx);
    let binding;
    try {
      binding = readEntryPcBinding(bytes, framePc, alignedFramePc);
    } catch (err) {
      ++entryPcInvalid;
      throw err;
    }
    const {end, base, frame, aligned, shareable} = binding;
    if (base === undefined) {
      // Only a fully parsed, unbound module can enter this namespace. The
      // entire binary is the key, including all custom sections. No PC is
      // inferred, rewritten, or supplied to the instantiator on a plain hit.
      let hash;
      if (plainExactModules) {
        hash = fnv1aSlice(bytes, 0, end);
        const bucket = entryPcBuckets.get(hash);
        if (bucket) {
          for (const entry of bucket) {
            if (entry.plain === true && sliceBytesEqual(bytes, 0, end, entry.bytes)) {
              ++plainHits;
              if (plainStateless) {
                const busy = !!entry.instance && entry.busy;
                return {compiled:entry.compiled, plain:true, hit:true, plainRecord:entry,
                  cached:entry.instance && !busy ? entry.instance : null, busyFallback:busy};
              }
              return {compiled:entry.compiled, plain:true, hit:true};
            }
          }
        }
        ++plainMisses;
      }
      ++entryPcCompiles;
      const compiled = new WebAssembly.Module(bytes);
      validateCompiledImports(compiled);
      validateEntryPcImports(compiled, false);
      return plainExactModules
        ? {compiled, plain:true, hash, bytes, end, frame:false,
          shareable:plainStateless && shareable && plainImportsFixed(compiled)} : {compiled};
    }
    const hash = fnv1aSlice(bytes, 0, end);
    const bucket = entryPcBuckets.get(hash);
    if (bucket) {
      for (const entry of bucket) {
        if (!entry.plain && entry.frame === frame && entry.aligned === aligned &&
            sliceBytesEqual(bytes, 0, end, entry.bytes)) {
          // ap embeds the original root's page offset in the compiled body.
          // Equal normalized bytes alone do not authorize a different offset.
          if (aligned && (entry.base & 4095n) !== (base & 4095n)) {
            ++alignedOffsetRejects;
            continue;
          }
          if (aligned) { ++alignedHits; if (entry.base !== base) ++alignedMoved; }
          ++entryPcHits;
          if (entry.base !== base) ++entryPcMoved;
          // Only a frame-sourced entry tolerates a change of address.
          const moved = entry.base !== base;
          return {compiled:entry.compiled, base, frame, aligned, moved, hit:true, record:entry,
            frameReusable:entry.frameReusable, cached:frame || !moved ? entry.instance : null};
        }
      }
    }
    ++entryPcMisses;
    if (aligned) ++alignedMisses;
    ++entryPcCompiles;
    const compiled = new WebAssembly.Module(bytes.subarray(0, end));
    validateCompiledImports(compiled);
    validateEntryPcImports(compiled, !frame, frame);
    // Expanded retention requires both the section proof and fixed imports.
    // Non-frame and legacy modes retain their original admission behavior.
    const frameReusable = frame && expandedFrames && shareable && plainImportsFixed(compiled, frameRuntime);
    return {compiled, base, hash, bytes, end, frame, aligned, frameReusable,
      shareable:shareable && (!residentPolicy || !frame || plainImportsFixed(compiled))};
  };
  const admitEntryModule = (entry, instance) => {
    if ((!entry.plain && entry.base === undefined) || !entry.bytes) return null;
    const bucket = entryPcBuckets.get(entry.hash);
    const capacityReason = entryPcEntries >= entryPcModuleMaxEntries ? 'moduleEntries' :
      entry.end > entryPcModuleMaxBytes - entryPcBytes ? 'moduleBytes' :
      bucket && bucket.length >= 16 ? 'bucket' : null;
    if (capacityReason) {
      ++entryPcAdmissionRejects;
      if (entry.plain) ++plainAdmissionRejects;
      if (entry.frame && reuseInstances && !residentPolicy) ++frameRejected[capacityReason];
      return null;
    }
    // The plain snapshot is already private; retain it without another copy.
    // Its full size is charged to the shared entry PC budget.
    const record = entry.plain
      ? {compiled:entry.compiled, plain:true, frame:false, bytes:entry.bytes}
      : {compiled: entry.compiled, base: entry.base, frame:entry.frame, aligned:entry.aligned,
          frameReusable:entry.frameReusable,
          bytes: entry.bytes.slice(0, entry.end)};
    // Instance count and bytes are bounded independently of table capacity.
    if (!entry.plain && reuseInstances && !entry.shareable) ++stateful;
    if (entry.plain && plainStateless && !entry.shareable) ++plainIneligible;
    if (residentPolicy) {
      // The frame proof excludes private state and checks imports against
      // the same fixed host environment. PC-bound globals are never retained.
      record.residentEligible = entry.plain ? plainStateless && entry.shareable :
        entry.frame && reuseInstances && entry.shareable;
    } else {
      if (!entry.plain && reuseInstances) {
        if (entry.frame) {
          if (!entry.shareable) ++frameRejected.stateful;
          else if (expandedFrames && !entry.frameReusable) ++frameRejected.imports;
          else if (retained >= frameInstanceLimit) ++frameRejected.limit;
          else {
            record.instance = instance;
            ++retained;
            ++frameRetained;
            frameBytes += entry.end;
            framePeak = Math.max(framePeak, frameRetained);
            frameBytesPeak = Math.max(frameBytesPeak, frameBytes);
          }
        } else if (entry.shareable && retained < 8192) {
          record.instance = instance;
          ++retained;
        }
      }
      if (entry.plain && plainStateless && entry.shareable && retained < 8192) {
        record.instance = instance;
        record.busy = false;
        ++retained;
        ++plainRetained;
      }
    }
    if (bucket) bucket.push(record);
    else entryPcBuckets.set(entry.hash, [record]);
    ++entryPcEntries;
    entryPcBytes += entry.end;
    if (framePc && reuseInstances && !residentPolicy) moduleBytesPeak = Math.max(moduleBytesPeak, entryPcBytes);
    if (entry.plain) { ++plainEntries; plainBytes += entry.end; }
    return record;
  };
  // Called only after a successful table publication. Eviction drops
  // the cache's reference, never a published table entry or a busy lease.
  const retainResident = (record, instance, hit) => {
    if (!record?.residentEligible) return;
    if (record.instance) {
      if (record.instance === instance) ++residentHits;
      if (hit && !record.residentHot) {
        coldResidents.delete(record);
        record.residentHot = true;
        ++residentPromotions; ++residentHot;
      }
      return;
    }
    if (retained >= residentLimit) {
      const victim = coldResidents.keys().next().value;
      if (!victim) { ++residentRejects; return; }
      coldResidents.delete(victim);
      victim.instance = null;
      --retained;
      if (victim.plain) --plainRetained;
      ++residentEvictions;
    }
    record.instance = instance;
    record.busy = false;
    record.residentHot = hit;
    ++retained; ++residentAdmissions;
    if (record.plain) ++plainRetained;
    if (hit) { ++residentPromotions; ++residentHot; }
    else coldResidents.set(record, true);
  };
  const compileModuleCached = (u8, ptrIdx, lenIdx) => {
    if (!modCacheEnabled) {
      const compiled = new WebAssembly.Module(u8.subarray(ptrIdx, ptrIdx + lenIdx));
      validateCompiledImports(compiled);
      return compiled;
    }
    const hash = fnv1aSlice(u8, ptrIdx, lenIdx);
    const bucket = modCacheBuckets.get(hash);
    if (bucket !== undefined) {
      for (let i = 0; i < bucket.length; ++i) {
        const ent = bucket[i];
        if (sliceBytesEqual(u8, ptrIdx, lenIdx, ent.bytes)) {
          ++modCacheHits;
          return ent.module;
        }
      }
    }
    ++modCacheMisses;
    const copy = u8.slice(ptrIdx, ptrIdx + lenIdx);
    const compiled = new WebAssembly.Module(copy);
    // Validate BEFORE inserting into moduleCache so rejected modules are never cached,
    // and cache hits never allocate WebAssembly.Module.imports(compiled) arrays.
    validateCompiledImports(compiled);
    if (modCacheSize >= modCacheCap) {
      // C2 W167: reuse evicted FIFO entry object (zero GC alloc per eviction)
      // and skip bucket churn when the replacement shares the same hash bucket.
      const entry = modCacheOrder[modCacheHead];
      const oldHash = entry.hash;
      entry.hash = hash;
      entry.bytes = copy;
      entry.module = compiled;
      if (oldHash !== hash) {
        const ob = modCacheBuckets.get(oldHash);
        if (ob !== undefined) {
          const idx = ob.indexOf(entry);
          if (idx !== -1) {
            const last = ob.length - 1;
            if (idx !== last) ob[idx] = ob[last];
            ob.pop();
          }
          if (ob.length === 0) modCacheBuckets.delete(oldHash);
        }
        const targetBucket = modCacheBuckets.get(hash);
        if (targetBucket !== undefined) targetBucket.push(entry);
        else modCacheBuckets.set(hash, [entry]);
      }
      modCacheHead = (modCacheHead + 1) % modCacheCap;
      ++modCacheEvictions;
      return compiled;
    }
    const entry = {hash, bytes: copy, module: compiled};
    const tail = (modCacheHead + modCacheSize) % modCacheCap;
    modCacheOrder[tail] = entry;
    ++modCacheSize;
    const targetBucket = modCacheBuckets.get(hash);
    if (targetBucket !== undefined) targetBucket.push(entry);
    else modCacheBuckets.set(hash, [entry]);
    return compiled;
  };

  function kw_host_jit_compile(ptr, len, slot, flags) {
    if (disposed) {
      ++rejects;
      return -1;
    }
    const slotIdx = Number(slot), ptrIdx = Number(ptr), lenIdx = Number(len);
    const tblLen = Number(table.length);
    if (!Number.isSafeInteger(slotIdx) || slotIdx < 0 || slotIdx >= tblLen) {
      ++outOfBoundsRejects;
      note(Error(`slot ${slotIdx} out of table bounds [0, ${tblLen})`));
      ++rejects;
      return -1;
    }
    const idx = contiguous ? (slotIdx - poolBase) : slotToDense.get(slotIdx);
    let key = 0;
    let published = false;
    try {
      if (idx === undefined || idx < 0 || idx >= poolSize)
        throw Error(`table index ${slot} is not a managed slot of the pool`);
      key = contiguous ? (fastKeys ? fastKeys[idx] : slotIdx) : denseKeys[idx];
      if (flags !== undefined && flags !== 0) throw Error(`unexpected jit flags ${flags}`);
      let trap;
      if (contiguous) {
        if (fastOcc[idx]) throw Error(`slot ${slotIdx} already occupied`);
        trap = fastTraps[idx];
        if (trap === undefined) {
          trap = table.get(key);
          fastTraps[idx] = trap;
        } else if (checkTableTamper && table.get(key) !== trap) {
          throw Error(`slot ${slotIdx} was modified outside the slot binder`);
        }
      } else {
        if (slotState[idx] === 1) throw Error(`slot ${slotIdx} already occupied`);
        trap = denseTraps[idx];
        if (trap === undefined) {
          trap = table.get(key);
          denseTraps[idx] = trap;
          trapsMap.set(slotIdx, trap);
        } else if (checkTableTamper && table.get(key) !== trap) {
          throw Error(`slot ${slotIdx} was modified outside the slot binder`);
        }
      }
      // C2 W153-PREP/W156: single buffer refresh, bounds guard, exact byte-verified
      // moduleCache with pre-cache import validation.
      const u8 = getU8();
      if (!Number.isSafeInteger(ptrIdx) || !Number.isSafeInteger(lenIdx) ||
          !Number.isSafeInteger(ptrIdx + lenIdx) ||
          ptrIdx < 0 || lenIdx < 0 || ptrIdx + lenIdx > u8.byteLength)
        throw RangeError(`module slice [${ptrIdx}, ${ptrIdx + lenIdx}) out of memory bounds`);
      const entryPc = entryPcModules ? compileEntryModule(u8, ptrIdx, lenIdx) : null;
      const compiled = entryPc ? entryPc.compiled : compileModuleCached(u8, ptrIdx, lenIdx);
      const instance = entryPc?.cached ?? (entryPc?.frameReusable ? instantiateFrame(compiled) :
        entryPc && !entryPc.frame && entryPc.base !== undefined
          ? instantiateBlock(compiled, entryPc.base) : instantiateBlock(compiled));
      const run = instance.exports.run;
      if (typeof run !== 'function') throw Error('compiled block has no run export');
      table.set(key, run);
      published = true;
      // A malformed binding or failed table publication is not an installation.
      if (entryPc) {
        if (entryPc.frame && reuseInstances && !residentPolicy) {
          if (entryPc.cached) ++frameReused;
          else ++frameCreated;
        }
        if (entryPc.cached) {
          ++reused;
          if (entryPc.moved) ++movedReuse;
        } else ++entryPcInstances;
        if (entryPc.base === undefined) ++entryPcPlain;
        if (entryPc.plain && entryPc.hit) ++plainInstalledHits;
        if (entryPc.aligned && entryPc.hit) {
          ++alignedInstalled;
          if (entryPc.moved) ++alignedInstalledMoved;
        }
        const admitted = (entryPc.base !== undefined || entryPc.plain) ? admitEntryModule(entryPc, instance) : null;
        if (residentPolicy) retainResident(entryPc.plainRecord ?? entryPc.record ?? admitted, instance, !!entryPc.hit);
        if (plainStateless && entryPc.plain) {
          const owner = entryPc.plainRecord ?? admitted;
          if (owner?.instance === instance) {
            owner.busy = true;
            if (residentPolicy) coldResidents.delete(owner);
            plainOwners[idx] = owner;
            ++plainActive;
          }
          if (entryPc.cached) ++plainReused;
          if (entryPc.busyFallback) ++plainBusyFallbacks;
        }
      }
      if (contiguous) {
        fastOcc[idx] = 1;
        ++fastLiveCount;
      } else {
        const entry = denseEntries[idx];
        entry.compiled = compiled;
        entry.instance = instance;
        entry.trap = trap;
        liveMap.set(slotIdx, entry);
      }
      freeListRemoveDense(idx);
      ++installs;
      return 0;
    } catch (err) {
      // Rollback: the C manager restores the free list itself, so the table
      // entry is the only state to undo. Never touch an entry we did not
      // publish (the occupied and foreign-write rejects above).
      if (published) {
        table.set(key, contiguous ? fastTraps[idx] : denseTraps[idx]);
      }
      note(err);
      ++rejects;
      return -1;
    }
  }

  function kw_host_jit_free(slot) {
    // Void result per the stock unkernel ABI. The C manager reaches this
    // only for validated pool slots; an index outside the pool is a
    // host-side invariant break, so fail loudly without inventing an
    // error code. Re-freeing a pool slot whose instance is already gone
    // (deferred-release eviction) restores the stub defensively and only
    // counts a diagnostic.
    if (disposed) return;
    const slotIdx = Number(slot);
    const tblLen = Number(table.length);
    if (!Number.isSafeInteger(slotIdx) || slotIdx < 0 || slotIdx >= tblLen) {
      const be = Error(`slot ${slotIdx} out of table bounds [0, ${tblLen})`);
      ++outOfBoundsRejects;
      ++freeRejects;
      note(be);
      throw be;
    }
    if (contiguous) {
      const idx = slotIdx - poolBase;
      if (idx < 0 || idx >= poolSize) {
        ++freeRejects;
        const err = Error(`table index ${slot} is not a managed slot of the pool`);
        note(err);
        throw err;
      }
      const key = fastKeys ? fastKeys[idx] : slotIdx;
      let trap = fastTraps[idx];
      if (trap === undefined) { trap = table.get(key); fastTraps[idx] = trap; }
      if (!fastOcc[idx]) {
        ++freeIdempotent;
        ++doubleFreeCount;
        if (table.get(key) !== trap) table.set(key, trap);
        return;
      }
      table.set(key, trap);
      releasePlainOwner(idx);
      fastOcc[idx] = 0;
      --fastLiveCount;
      freeListPushDense(idx);
      ++releases;
      return;
    }
    const d = slotToDense.get(slotIdx);
    if (d === undefined) {
      ++freeRejects;
      const err = Error(`table index ${slot} is not a managed slot of the pool`);
      note(err);
      throw err;
    }
    const key = denseKeys[d];
    let trap = denseTraps[d];
    if (trap === undefined) {
      trap = table.get(key);
      denseTraps[d] = trap;
      trapsMap.set(slotIdx, trap);
    }
    if (slotState[d] !== 1) {
      ++freeIdempotent;
      ++doubleFreeCount;
      if (table.get(key) !== trap) table.set(key, trap);
      return;
    }
    const entry = denseEntries[d];
    table.set(key, entry.trap);
    releasePlainOwner(d);
    entry.compiled = null;
    entry.instance = null;
    liveMap.delete(slotIdx);
    freeListPushDense(d);
    ++releases;
  }

  return {
    imports: {kw_host_jit_compile, kw_host_jit_free},
    pool,
    live,
    traps,
    errors,
    general,
    stats: () => ({installs, releases, rejects, freeRejects, freeIdempotent, doubleFreeCount, outOfBoundsRejects, freeCount, modCacheHits, modCacheMisses, modCacheEvictions, modCacheSize,
      entryPcModules: entryPcModules ? entryPcStats() : null}),
    entryPcStats,
    acquireFreeSlot,
    freeListDepth: () => freeCount,
    dispose: () => {
      if (disposed) {
        return {alreadyDisposed: true, releasedAtDispose: 0, clearedTableSlots: 0};
      }
      disposed = true;
      closeEntryPc();
      const releasedAtDispose = live.size;
      let clearedTableSlots = 0;
      const tableLen = Number(table.length);
      for (let i = 0; i < poolSize; ++i) {
        const slotIdx = slotNums[i];
        if (slotIdx >= 0 && slotIdx < tableLen) {
          const key = (contiguous && fastKeys) ? fastKeys[i] : tblKey(slotIdx);
          table.set(key, null);
          ++clearedTableSlots;
        }
      }
      if (contiguous) {
        fastOcc.fill(0);
        fastTraps.fill(undefined);
        fastLiveCount = 0;
      } else {
        liveMap.clear();
        trapsMap.clear();
        slotToDense.clear();
        for (let i = 0; i < poolSize; ++i) {
          const e = denseEntries[i];
          if (e) { e.compiled = null; e.instance = null; e.trap = undefined; }
          denseEntries[i] = null;
          denseTraps[i] = undefined;
        }
        denseKeys = null;
      }
      if (modCacheBuckets) {
        modCacheBuckets.clear();
        modCacheOrder.fill(undefined);
        modCacheHead = 0;
        modCacheSize = 0;
      }
      pool.clear();
      slotState.fill(-1);
      freeHead = -1;
      freeCount = 0;
      return {alreadyDisposed: false, releasedAtDispose, clearedTableSlots};
    },
    // Zero residual instances on process/CPU shutdown (CONTRACTS_V1.md 2).
    assertShutdown: () => {
      if (live.size !== 0)
        throw Error(`residual slot instances at shutdown: ${[...live.keys()].join(',')}`);
      closeEntryPc();
    },
  };
}

// Optional v1.9.40+ host import bridge for non-contiguous 2-page branch tracing
// (C3-w131 / H1-w303 / H1-w305). Additive and browser-clean (zero Node imports);
// guards WafexBranchPageControl so v1.9.38/v1.9.39 compilers keep working unchanged.
export function createWafexBranchPageImports(compiler, memory, {
  multiblock = true, hoistFastMem = true, inlineTlb = false,
  tailChaining = false, mem32Table32 = false,
} = {}) {
  const resolveMemory = () => (typeof memory === 'function' ? memory() : memory);
  const u32 = (x) => (typeof x === 'bigint' ? Number(x) : (Number(x) >>> 0));
  const u64 = (x) => (typeof x === 'bigint' ? x : BigInt.asUintN(64, BigInt(x)));
  const FLAG_BRANCH_PAGE = 0x01000000;
  let lastRequestedBranchPage = 0n;
  const noteNeedBranchPage = (page) => {
    lastRequestedBranchPage = page ? u64(page) : 0n;
  };
  return {
    noteNeedBranchPage,
    get_requested_branch_page: () => {
      if (compiler && typeof compiler.getRequestedBranchPage === 'function')
        return u64(compiler.getRequestedBranchPage());
      const out = lastRequestedBranchPage;
      lastRequestedBranchPage = 0n;
      return out;
    },
    compile_snapshot_2page: (
      pc, p1Ptr, p1Len, page2Base, p2Ptr, p2Len,
      countPtr, output, capacity, maxInstructions, flags,
    ) => {
      const mem = resolveMemory();
      if (!compiler || !mem || typeof compiler.stageBranchPage !== 'function') return 0;
      const wantBranchPage = ((Number(flags) >>> 0) & FLAG_BRANCH_PAGE) !== 0;
      const p2Base = u64(page2Base);
      const p2Size = u32(p2Len);
      const p1Bytes = new Uint8Array(mem.buffer, u32(p1Ptr), u32(p1Len)).slice();
      let staged = false;
      try {
        if (wantBranchPage && p2Base !== 0n && p2Size > 0) {
          if (p2Size > 4096 || (p2Base & 4095n) !== 0n) return 0;
          const p2Bytes = new Uint8Array(mem.buffer, u32(p2Ptr), p2Size).slice();
          compiler.stageBranchPage(p2Base, p2Bytes);
          staged = true;
        } else if (typeof compiler.clearBranchPage === 'function') {
          compiler.clearBranchPage();
        }
        const compiled = compiler.compile(u64(pc), p1Bytes,
          Math.min(64, Number(maxInstructions)), mem.buffer.byteLength / 65536,
          {
            multiblock, hoistFastMem, inlineTlb, tailChaining, mem32Table32,
            branchPage: wantBranchPage && staged,
          });
        if (compiled.needBranchPage !== undefined) {
          noteNeedBranchPage(compiled.needBranchPage);
          return 5;
        }
        if (compiled.needPage !== undefined) return -1;
        if (compiled.block.length > u32(capacity)) return 0;
        new Uint8Array(mem.buffer, u32(output), compiled.block.length).set(compiled.block);
        new DataView(mem.buffer).setUint32(u32(countPtr), compiled.telemetry.decoded, true);
        return compiled.block.length;
      } finally {
        if (staged && typeof compiler.clearBranchPage === 'function') {
          compiler.clearBranchPage();
        }
      }
    },
  };
}

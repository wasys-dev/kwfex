// SPDX-License-Identifier: MIT
// Synchronous C/D host bridge. Fresh instances are the default; the opt-in
// resident diagnostic restores private memory and unbinds after every call.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const mode = process.env.KWFEX_INLINE_MODE;
const profile = process.env.KWFEX_INLINE_PROFILE;
const modulePath = process.env.KWFEX_INLINE_MODULE_PATH;
assert.ok(mode === 'c' || mode === 'd', 'KWFEX_INLINE_MODE must be c or d');
assert.ok(profile === 'up32' || profile === 'up64',
  'KWFEX_INLINE_PROFILE must be up32 or up64');
assert.ok(modulePath, 'KWFEX_INLINE_MODULE_PATH is required');
const reuseInstanceSetting = process.env.KWFEX_INLINE_REUSE_INSTANCE ?? '0';
assert.ok(reuseInstanceSetting === '0' || reuseInstanceSetting === '1',
  'KWFEX_INLINE_REUSE_INSTANCE must be 0 or 1');
const reuseInstance = reuseInstanceSetting === '1';
const quietTimingSetting = process.env.KWFEX_INLINE_QUIET_TIMING ?? '0';
assert.ok(quietTimingSetting === '0' || quietTimingSetting === '1',
  'KWFEX_INLINE_QUIET_TIMING must be 0 or 1');
const quietTimingEnabled = quietTimingSetting === '1';
assert.ok(!quietTimingEnabled || reuseInstance,
  'quiet timing requires the resident-instance path');
const groupEModulePath = process.env.KWFEX_INLINE_GROUP_E_MODULE_PATH ?? null;
const atomicsModulePath = process.env.KWFEX_INLINE_ATOMICS_MODULE_PATH ?? null;
const realLibModulePath = process.env.KWFEX_INLINE_REAL_LIB_MODULE_PATH ?? null;
const genericMitModulePath = process.env.KWFEX_INLINE_GENERIC_MIT_MODULE_PATH ?? null;
const m2FreeTypeModulePath = process.env.KWFEX_INLINE_M2_FREETYPE_MODULE_PATH ?? null;
const m2FreeTypeDispatchPath = process.env.KWFEX_INLINE_M2_FREETYPE_DISPATCH_PATH ?? null;
assert.equal(Boolean(m2FreeTypeModulePath), Boolean(m2FreeTypeDispatchPath),
  'M2 FreeType module and KFT1 dispatcher must be configured together');
const GROUP_E_COMMAND = 0x4b57464547525045n;
const C11_ATOMICS_COMMAND = 0x4b57464331314154n;
const REAL_LIB_COMMAND = 0x4b5746524c544f31n;
const GENERIC_MIT_COMMAND = 0x4b57464331474d31n;
const M2_FREETYPE_COMMAND = 0x4b57464d32465431n;

const moduleBytes = readFileSync(modulePath);
const moduleSha256 = createHash('sha256').update(moduleBytes).digest('hex');
const bodyModule = new WebAssembly.Module(moduleBytes);
const moduleImports = WebAssembly.Module.imports(bodyModule);
const backingImportName = 'kwfex_guestva_backing.mem';
const GUEST_FAULT = 1;
const expectedGuestImports = [
  'kwfex_guestva.load_u8',
  'kwfex_guestva.load_u16',
  'kwfex_guestva.load_u32',
  'kwfex_guestva.load_u64',
  'kwfex_guestva.store_u8',
  'kwfex_guestva.store_u16',
  'kwfex_guestva.store_u32',
  'kwfex_guestva.store_u64',
  'kwfex_guestva.last_status',
];
const expectedTlbImports = [
  'kwfex_guestva.tlb_r_base',
  'kwfex_guestva.tlb_w_base',
  'kwfex_guestva.tlb_valid',
];

function readUleb(bytes, state, bits = 32) {
  let value = 0n;
  let shift = 0n;
  for (let i = 0; i < Math.ceil(bits / 7) + 1; i++) {
    assert.ok(state.pos < state.end, 'truncated Wasm ULEB');
    const byte = bytes[state.pos++];
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      assert.ok(value < (1n << BigInt(bits)), 'Wasm ULEB width overflow');
      return value;
    }
    shift += 7n;
  }
  throw new Error('unterminated Wasm ULEB');
}

function readName(bytes, state) {
  const length = Number(readUleb(bytes, state));
  assert.ok(state.pos + length <= state.end, 'truncated Wasm import name');
  const value = new TextDecoder('utf-8', { fatal: true })
    .decode(bytes.subarray(state.pos, state.pos + length));
  state.pos += length;
  return value;
}

function readMemoryLimits(bytes, state) {
  const flags = Number(readUleb(bytes, state));
  assert.equal(flags & ~7, 0, 'unsupported imported memory flags');
  const memory64 = (flags & 4) !== 0;
  const shared = (flags & 2) !== 0;
  const hasMaximum = (flags & 1) !== 0;
  const width = memory64 ? 64 : 32;
  const minimum = readUleb(bytes, state, width);
  const maximum = hasMaximum ? readUleb(bytes, state, width) : null;
  if (shared) assert.notEqual(maximum, null, 'shared memory import needs a maximum');
  if (maximum !== null) assert.ok(maximum >= minimum, 'invalid memory limits');
  return { memory64, shared, minimum, maximum };
}

function importedMemories(bytes) {
  const memories = [];
  let pos = 8;
  while (pos < bytes.length) {
    const id = bytes[pos++];
    const sectionHead = { pos, end: bytes.length };
    const sectionLength = Number(readUleb(bytes, sectionHead));
    const end = sectionHead.pos + sectionLength;
    assert.ok(end <= bytes.length, 'Wasm section exceeds module');
    const state = { pos: sectionHead.pos, end };
    if (id === 2) {
      const count = Number(readUleb(bytes, state));
      for (let i = 0; i < count; i++) {
        const module = readName(bytes, state);
        const name = readName(bytes, state);
        const kind = bytes[state.pos++];
        if (kind === 0) readUleb(bytes, state);
        else if (kind === 1) {
          state.pos++; // reference type
          const flags = Number(readUleb(bytes, state));
          readUleb(bytes, state);
          if (flags & 1) readUleb(bytes, state);
        } else if (kind === 2) {
          memories.push({ index: memories.length, module, name,
            ...readMemoryLimits(bytes, state) });
        } else if (kind === 3) state.pos += 2;
        else if (kind === 4) { state.pos++; readUleb(bytes, state); }
        else throw new Error(`unsupported Wasm import kind ${kind}`);
        assert.ok(state.pos <= state.end, 'truncated Wasm import descriptor');
      }
    }
    if (id === 2) assert.equal(state.pos, end, 'malformed Wasm import section');
    pos = end;
  }
  return memories;
}

const memoryImports = importedMemories(moduleBytes);
const PRIVATE_PAGE_BYTES = 4096;
const PRIVATE_RESET_BLOCK_BYTES = 64 * 1024;
const nonMemoryImportNames = moduleImports
  .filter((item) => item.kind !== 'memory')
  .map((item) => `${item.module}.${item.name}`);
const expectedNonMemoryImports = mode === 'd'
  ? [...expectedGuestImports, ...expectedTlbImports]
  : expectedGuestImports;
assert.deepEqual([...nonMemoryImportNames].sort(),
  [...expectedNonMemoryImports].sort(), `${mode}: exact C/D function import shape mismatch`);
if (mode === 'c') assert.equal(memoryImports.length, 0,
  'C must not import raw backing memory');
else {
  assert.ok(memoryImports.length === 1 || memoryImports.length === 2,
    'D must have one backing import and at most one private import');
  assert.equal(memoryImports.filter((item) =>
    `${item.module}.${item.name}` === backingImportName).length, 1,
  'D must import exactly one pinned kernel backing memory');
}
const dBackingImport = mode === 'd'
  ? memoryImports.find((item) => `${item.module}.${item.name}` === backingImportName)
  : null;
const groupEModule = groupEModulePath
  ? new WebAssembly.Module(readFileSync(groupEModulePath)) : null;
const groupEImports = groupEModule
  ? WebAssembly.Module.imports(groupEModule) : [];
const groupEMemoryImports = groupEModule
  ? importedMemories(readFileSync(groupEModulePath)) : [];
const realLibModuleBytes = realLibModulePath ? readFileSync(realLibModulePath) : null;
const realLibModuleSha256 = realLibModuleBytes
  ? createHash('sha256').update(realLibModuleBytes).digest('hex') : null;
const realLibModule = realLibModuleBytes
  ? new WebAssembly.Module(realLibModuleBytes) : null;
const realLibImports = realLibModule
  ? WebAssembly.Module.imports(realLibModule) : [];
const realLibMemoryImports = realLibModuleBytes
  ? importedMemories(realLibModuleBytes) : [];
const genericMitModuleBytes = genericMitModulePath
  ? readFileSync(genericMitModulePath) : null;
const genericMitModuleSha256 = genericMitModuleBytes
  ? createHash('sha256').update(genericMitModuleBytes).digest('hex') : null;
const genericMitModule = genericMitModuleBytes
  ? new WebAssembly.Module(genericMitModuleBytes) : null;
const genericMitImports = genericMitModule
  ? WebAssembly.Module.imports(genericMitModule) : [];
const genericMitMemoryImports = genericMitModuleBytes
  ? importedMemories(genericMitModuleBytes) : [];
const m2FreeTypeModuleBytes = m2FreeTypeModulePath
  ? readFileSync(m2FreeTypeModulePath) : null;
const m2FreeTypeModuleSha256 = m2FreeTypeModuleBytes
  ? createHash('sha256').update(m2FreeTypeModuleBytes).digest('hex') : null;
const m2FreeTypeModule = m2FreeTypeModuleBytes
  ? new WebAssembly.Module(m2FreeTypeModuleBytes) : null;
const m2FreeTypeImports = m2FreeTypeModule
  ? WebAssembly.Module.imports(m2FreeTypeModule) : [];
const m2FreeTypeDispatchApi = m2FreeTypeDispatchPath
  ? await import(pathToFileURL(m2FreeTypeDispatchPath).href) : null;
const m2FreeTypeExpectedModuleSha256 =
  '422bd12833ed4d5b816c3c403962b6c869439e5c69a7691bba96b9990316e032';
const m2FreeTypeExpectedImports = [
  'kwfex_guestva_raw.preflight_read_span',
  'kwfex_guestva_raw.preflight_write_span',
  'kwfex_guestva_raw.page_slice_read_span',
  'kwfex_guestva_raw.page_slice_write_span',
  'kwfex_backing_raw.copy_b2p',
  'kwfex_backing_raw.copy_p2b',
];
if (m2FreeTypeModule) {
  assert.equal(profile, 'up64', 'M2 FreeType LP64 module requires the UP64 guest');
  assert.equal(m2FreeTypeModuleSha256, m2FreeTypeExpectedModuleSha256,
    'pinned Z3 M2 FreeType wasm64 module SHA-256 mismatch');
  assert.ok(m2FreeTypeDispatchApi?.createFtLiveDispatch,
    'pinned Z3 M2 FreeType KFT1 dispatcher is unavailable');
  const actual = m2FreeTypeImports.filter((item) => item.kind === 'function')
    .map((item) => `${item.module}.${item.name}`).sort();
  assert.deepEqual(actual, [...m2FreeTypeExpectedImports].sort(),
    'pinned Z3 M2 FreeType raw import surface mismatch');
  assert.equal(m2FreeTypeImports.length, m2FreeTypeExpectedImports.length,
    'pinned Z3 M2 FreeType module has unexpected imports');
}
const c1GenericMitModuleSha256 = {
  up32: '2a7585883bb98ce02dc2637c679274f5ea4a9fca4cfe0e7251638a93ad62060c',
  up64: 'ecdc817a82589367a699b2cdc0be2e35d65e35ac9f913832d634e2b3cf6227b6',
};
if (genericMitModule) {
  assert.equal(mode, 'd', 'C1 generic MIT live workload requires inline D');
  assert.equal(genericMitModuleSha256, c1GenericMitModuleSha256[profile],
    `${profile}: C1 generic MIT module SHA-256 pin mismatch`);
  const names = genericMitImports.filter((item) => item.kind !== 'memory')
    .map((item) => `${item.module}.${item.name}`);
  assert.deepEqual([...names].sort(),
    [...expectedGuestImports, ...expectedTlbImports].sort(),
    'C1 generic MIT module does not preserve the exact 12-import ABI');
  for (const name of ['kwfex_mit_png_up_u8', 'kwfex_mit_dsp_mix_f32',
    'kwfex_mit_pcm_mix_u16', 'memory', 'kwfex_inline_layout_info',
    'kwfex_inline_bind_tlb', 'kwfex_inline_unbind_tlb',
    'kwfex_inline_reset_stats', 'kwfex_inline_stats'])
    assert.ok(WebAssembly.Module.exports(genericMitModule)
      .some((item) => item.name === name),
    `C1 generic MIT module lacks ${name}`);
}
const atomicModuleBytes = atomicsModulePath ? readFileSync(atomicsModulePath) : null;
const atomicModuleSha256 = atomicModuleBytes
  ? createHash('sha256').update(atomicModuleBytes).digest('hex') : null;
const atomicModule = atomicModuleBytes
  ? new WebAssembly.Module(atomicModuleBytes) : null;
const atomicModuleImports = atomicModule
  ? WebAssembly.Module.imports(atomicModule) : [];
const atomicMemoryImports = atomicModuleBytes
  ? importedMemories(atomicModuleBytes) : [];
const c1AtomicModuleSha256 = {
  up32: 'bbbfc5ecd070c21daa04e9b7f959ecb03af06bfc17885edf4789993acc5f2463',
  up64: 'f29c9888fe7789352ddbf0417b2ff8ceb265929b47282f8c11b6295cdf3a5b95',
};
if (atomicModule) {
  assert.equal(mode, 'd', 'C1 live atomics require the real inline D bridge');
  assert.equal(atomicModuleSha256, c1AtomicModuleSha256[profile],
    `${profile}: C1 atomics module SHA-256 pin mismatch`);
  const atomicFunctionImports = atomicModuleImports
    .filter((item) => item.kind === 'function')
    .map((item) => `${item.module}.${item.name}`);
  assert.equal(atomicFunctionImports.length, 12,
    'C1 atomics module must use exactly 12 pinned C2 imports');
  assert.deepEqual([...atomicFunctionImports].sort(),
    [...expectedGuestImports, ...expectedTlbImports].sort(),
    'C1 atomics module function import surface mismatch');
  assert.ok(atomicMemoryImports.length === 1 || atomicMemoryImports.length === 2,
    'C1 atomics module has an unsupported memory import count');
  const atomicBacking = atomicMemoryImports.find((item) =>
    `${item.module}.${item.name}` === backingImportName);
  assert.ok(atomicBacking, 'C1 atomics module lacks the live kernel backing import');
  assert.equal(atomicBacking.memory64, profile === 'up64',
    'C1 atomics module backing width does not match profile');
  const atomicExports = new Set(WebAssembly.Module.exports(atomicModule)
    .map((item) => item.name));
  for (const width of [32, 64]) {
    for (const name of ['load', 'store', 'rmw_add', 'rmw_sub', 'rmw_and',
      'rmw_or', 'rmw_xor', 'rmw_xchg', 'cmpxchg'])
      assert.ok(atomicExports.has(`kwfex_guestva_atomic_${name}_u${width}`),
        `C1 atomics module lacks ${name} u${width}`);
  }
  for (const name of ['memory', 'kwfex_inline_layout_info',
    'kwfex_inline_bind_tlb', 'kwfex_inline_unbind_tlb',
    'kwfex_inline_reset_stats', 'kwfex_inline_stats'])
    assert.ok(atomicExports.has(name), `C1 atomics module lacks ${name}`);
}

const requiredExports = [
  'memory',
  'kwfex_ft_out_base',
  'kwfex_ft_out_cap',
  'kwfex_ft_vk_cmd_copy_buffer',
  'kwfex_ft_vk_update_descriptor_sets',
  'kwfex_ft_guestva_store_smoke',
  'kwfex_guestva_reset_fault',
  'kwfex_guestva_fault_code',
];
const exportNames = new Set(WebAssembly.Module.exports(bodyModule)
  .map((item) => item.name));
for (const name of requiredExports)
  assert.ok(exportNames.has(name), `${mode}: missing Wasm export ${name}`);
if (mode === 'd') {
  for (const name of ['kwfex_inline_reset_stats', 'kwfex_inline_stats',
    'kwfex_inline_layout_info', 'kwfex_inline_bind_tlb',
    'kwfex_inline_unbind_tlb'])
    assert.ok(exportNames.has(name), `D module missing proof export ${name}`);
}

const stats = {
  dispatchAttempts: 0,
  dispatchCompleted: 0,
  guestAccessImports: 0,
  operationGuestAccessImports: 0,
  postOperationGuestAccessImports: 0,
  checkedTransportCalls: 0,
  adapterResets: 0,
  residentInstanceMode: reuseInstance,
  residentInstanceCreates: 0,
  residentInstanceReuses: 0,
  residentInstanceEvictions: 0,
  reentrancyRejects: 0,
  dispatchWallNs: 0n,
  wasmExecNs: 0n,
  instanceSetupNs: 0n,
  diagnosticOverheadNs: 0n,
  otherHostNs: 0n,
  tlbPrebindHostNs: 0n,
  privateSnapshotPagesChecked: 0,
  privateSnapshotPagesRestored: 0,
  privateSnapshotDirtyBlocks: 0,
  privateSnapshotDirtyPages: 0,
  privateSnapshotDirtyPageOffsets: Object.create(null),
  privateSnapshotBytesCovered: 0,
  privateSnapshotBytesRestored: 0,
  privateSnapshotFullChecks: 0,
  privateSnapshotFullResetDispatches: 0,
  privateSnapshotFullResetBytes: 0,
  quietTimingDispatches: 0,
  tlbPrebinds: 0,
  tlbBindingCallbacks: 0,
  operationTlbBindingCallbacks: 0,
  postOperationTlbBindingCallbacks: 0,
  tlbBaseQueries: 0,
  operationTlbBaseQueries: 0,
  postOperationTlbBaseQueries: 0,
  tlbValid: 0,
  tlbInvalid: 0,
  bindingReasons: {},
  requiredPageFaults: 0,
  statusFailures: 0,
  outputBytes: 0,
  smokeCalls: 0,
  smokeBytes: 0,
  resolverReads: 0n,
  resolverWrites: 0n,
  resolverFaults: 0n,
  resolverReadBytes: 0n,
  resolverWriteBytes: 0n,
  readHits: 0n,
  writeHits: 0n,
  slowFills: 0n,
  codeSlowWrites: 0n,
  codePreflightRejects: 0,
  codeFlagWitnesses: 0,
  codeSlowWriteWitnesses: 0,
  codeFlagDirectWriteViolations: 0,
  crossPageOps: 0n,
  overflowFaults: 0n,
  pageSliceHits: 0n,
  pageSliceMisses: 0n,
};
let residentInstance = null;
let realLibResidentInstance = null;
let genericMitResidentInstance = null;
let genericMitLastDisposition = 'none';
const realLibCounters = {
  dispatches: 0,
  completed: 0,
  rejected: 0,
  residentInstanceCreates: 0,
  residentInstanceReuses: 0,
  guestVaImports: 0,
  tlbBindingCallbacks: 0,
  tlbBaseQueries: 0,
  pageSliceHits: 0n,
  pageSliceMisses: 0n,
  rawCodeSlowPathSignals: 0n,
  codePreflightRejects: 0,
  wasmExecNs: 0n,
  dispatchWallNs: 0n,
};
const genericMitCounters = {
  dispatches: 0,
  completed: 0,
  rejected: 0,
  residentInstanceCreates: 0,
  residentInstanceReuses: 0,
  guestVaImports: 0,
  tlbBindingCallbacks: 0,
  tlbBaseQueries: 0,
  pageSliceHits: 0n,
  pageSliceMisses: 0n,
  codeSlowWrites: 0n,
  rawCodeSlowPathSignals: 0n,
  checkedWriteBytes: 0n,
  codeDirectWriteHits: 0n,
  wasmExecNs: 0n,
  dispatchWallNs: 0n,
};
const m2FreeTypeCounters = {
  scopedResidents: 0,
  scopedAddressSpaces: 0,
  residentRetires: 0,
  residentPeak: 0,
  peakFacesPerResident: 0,
  shutdownFaces: 0,
  shutdownLibraries: 0,
  shutdownFailures: 0,
  restartAttempts: 0,
  resumedAttempts: 0,
  dispatches: 0,
  sizeUpdates: 0,
  pointSizes: 0,
  transforms: 0,
  outlineChars: 0,
  outlineGlyphs: 0,
  slotRenders: 0,
  slotLcdRenders: 0,
  slotLcdVRenders: 0,
  charmapPages: 0,
  charmapChanges: 0,
  sfntQueries: 0,
  sfntErrors: 0,
  sfntReads: 0,
  sfntBytes: 0,
  sfntInfoCalls: 0,
  sfntNameCounts: 0,
  sfntNameRecords: 0,
  sfntNameBytes: 0,
  sfntTableSnapshots: 0,
  outlineBitmaps: 0,
  outlineBitmapBytes: 0,
  outlineStagedReadBytes: 0,
  libraryInfoQueries: 0,
  propertyGets: 0,
  propertySets: 0,
  lcdSets: 0,
  winFntQueries: 0,
  libraryErrors: 0,
  advanceQueries: 0,
  advanceValues: 0,
  advanceErrors: 0,
  glyphNameQueries: 0,
  nameIndexQueries: 0,
  charVariantQueries: 0,
  charIndexQueries: 0,
  indexedLoads: 0,
  kerningQueries: 0,
  libraryCreates: 0,
  libraryReleases: 0,
  faceOpenErrors: 0,
  indexedFaceOpens: 0,
  indexedFaceErrors: 0,
  privateGrowthPages: 0,
  unloadedViews: 0,
  renderedChars: 0,
  renderedGlyphs: 0,
  completed: 0,
  rejected: 0,
  residentInstanceCreates: 0,
  residentInstanceReuses: 0,
  requestBytes: 0,
  rawReadCalls: 0,
  rawWriteCalls: 0,
  rawReadBytes: 0,
  rawWriteBytes: 0,
  pageSliceReadCalls: 0,
  pageSliceWriteCalls: 0,
  pageSliceFailures: 0,
  kernelResolverFaults: 0,
  codePageGuardRejects: 0,
};
// Wine loads the same DSO in multiple processes on the same UP CPU. Both
// numeric handles and guest VA ranges can coincide in those processes.
const ftScoped = process.env.KWFEX_FT_SCOPED === '1';
const ftResidents = new Map();
const ftRoots = new Set();
const ftRejections = new Map();
const ftOpenFailures = new Set();
const m2Bench = process.env.KWFEX_M2_BENCH_ONLY === "1";
const dispatchKeys = new Map();
const firstSuccessfulKeyByOp = new Map();
const dispatchEvents = [];
const quietTimingProof = Object.fromEntries([1, 2].map((op) => [String(op), {
  dispatches: 0,
  completed: 0,
  outputPublishes: 0,
  intermediateOutputPublishesSkipped: 0,
  lastOccurrence: 0,
  inlineStatsBefore: null,
  outputBytes: 0,
  outputSha256: null,
  operationGuestAccessImports: 0,
  postOperationGuestAccessImports: 0,
  operationTlbBindingCallbacks: 0,
  operationTlbBaseQueries: 0,
  tlbPrebinds: 0,
  readHits: 0n,
  writeHits: 0n,
  pageSliceHits: 0n,
  pageSliceMisses: 0n,
  dispatchWallNs: 0n,
  wasmExecNs: 0n,
  instanceSetupNs: 0n,
  snapshotBytesPerReset: 0,
  snapshotBytes: 0,
  dirtyBlocks: null,
  dirtyPages: null,
  dirtyPagesMeasured: false,
  fullResetDispatches: 0,
  fullResetBytes: 0,
  adapterResetNs: 0n,
  layoutAttestationNs: 0n,
  privateMemoryResetNs: 0n,
  guestFaultResetNs: 0n,
  inlineStatsSetupNs: 0n,
  otherSetupNs: 0n,
  diagnosticOverheadNs: 0n,
  otherHostNs: 0n,
  tlbPrebindHostNs: 0n,
}]));
const guestAccessNames = new Set([
  'kwfex_gva_check_write_v1',
  'kwfex_gva_load_u8_v1', 'kwfex_gva_load_u16_v1',
  'kwfex_gva_load_u32_v1', 'kwfex_gva_load_u64_v1',
  'kwfex_gva_store_u8_v1', 'kwfex_gva_store_u16_v1',
  'kwfex_gva_store_u32_v1', 'kwfex_gva_store_u64_v1',
  'kwfex_gva_last_status_v1',
]);
let active = null;

// Call sites use this only for bind_tlb, the exported thunk, and unbind_tlb.
function timedWasmExec(call) {
  const started = process.hrtime.bigint();
  try {
    return call();
  } finally {
    if (active) active.wasmExecNs += process.hrtime.bigint() - started;
  }
}
let layoutPrinted = false;

function u64(value) {
  // JS exposes Wasm i64 results as signed BigInts; retain the wire bits.
  const integer = typeof value === 'bigint' ? value : BigInt(value);
  return BigInt.asUintN(64, integer);
}

function address(value) {
  return u64(value);
}

function u32(value) {
  return Number(BigInt.asUintN(32, address(value)));
}

function packed(status, bytes = 0) {
  return (BigInt(bytes >>> 0) << 32n) | BigInt(status >>> 0);
}

function toIndex(value, label) {
  const number = Number(u64(value));
  assert.ok(Number.isSafeInteger(number) && number >= 0,
    `${label} is outside the supported linear-memory index range`);
  return number;
}

function layoutValue(kernel, index) {
  return u64(kernel.kwfex_inline_layout_value_v1(index));
}

function readLayout(kernel, memory) {
  const fields = [
    'adapter_pointer_bits', 'st_bytes', 'st_m_offset', 'cpu_bytes', 'cpu_priv_offset',
    'tlb_r_offset', 'tlb_w_offset', 'tlb_entry_bytes', 'tag_offset',
    'add_offset', 'dtlb_entries', 'invalid_tag', 'code_flag', 'page_shift',
    'abi', 'tlb_r_priv_offset', 'tlb_w_priv_offset',
  ];
  const values = Object.fromEntries(fields.map((name, index) =>
    [name, layoutValue(kernel, index).toString()]));
  // The export describes the adapter's Zig usize, not the backing-memory
  // index width. UP32/UP64 memory width is separately checked against the
  // pinned kernel Wasm sections by emit_profile.mjs.
  assert.ok(values.adapter_pointer_bits === '32' || values.adapter_pointer_bits === '64',
    `${profile}: unsupported adapter pointer width`);
  values.backing_memory_bits = profile === 'up64' ? '64' : '32';
  values.cpu_index_width = values.backing_memory_bits;
  values.backing_memory_type = profile === 'up64' ? 'memory64' : 'wasm32';
  values.backing_shared = typeof SharedArrayBuffer !== 'undefined' &&
    memory.buffer instanceof SharedArrayBuffer;
  values.backing_current_bytes = BigInt(memory.buffer.byteLength).toString();
  assert.equal(values.abi, '10', `${profile}: ABI 10 layout required`);
  assert.equal(values.tlb_entry_bytes, '16');
  assert.equal(values.tag_offset, '0');
  assert.equal(values.add_offset, '8');
  assert.equal(values.dtlb_entries, '16384');
  assert.equal(values.invalid_tag, '18446744073709551615');
  assert.equal(values.code_flag, '9223372036854775808');
  assert.equal(values.page_shift, '12');
  if (mode === 'd') {
    assert.equal(dBackingImport.memory64, profile === 'up64',
      `${profile}: D backing import width differs from the live kernel target`);
    assert.equal(dBackingImport.shared, values.backing_shared,
      `${profile}: D backing import sharedness differs from the live kernel memory`);
    const pageBytes = 65536n;
    const currentBytes = BigInt(memory.buffer.byteLength);
    assert.equal(currentBytes % pageBytes, 0n,
      'live kernel memory byte length is not a whole Wasm page count');
    const currentPages = currentBytes / pageBytes;
    assert.ok(currentPages >= dBackingImport.minimum,
      'live kernel memory is below the D backing import minimum');
    assert.ok(dBackingImport.maximum === null || currentPages <= dBackingImport.maximum,
      'live kernel memory exceeds the D backing import maximum');
    values.backing_min_pages = dBackingImport.minimum.toString();
    values.backing_max_pages = dBackingImport.maximum === null
      ? null : dBackingImport.maximum.toString();
  }
  assert.equal(values.tlb_r_offset,
    String(BigInt(values.cpu_priv_offset) + BigInt(values.tlb_r_priv_offset)));
  assert.equal(values.tlb_w_offset,
    String(BigInt(values.cpu_priv_offset) + BigInt(values.tlb_w_priv_offset)));
  return values;
}

function kernelExport(name, args) {
  assert.ok(active, `${name} escaped synchronous dispatch lifetime`);
  const fn = active.kernel[name];
  assert.equal(typeof fn, 'function', `kwemu export missing: ${name}`);
  if (guestAccessNames.has(name)) {
    stats.guestAccessImports++;
    const trace = active.warmImportKinds;
    if (trace) trace[name] = (trace[name] ?? 0) + 1;
    // Observe the binding before a checked access can fill the missing slot.
    // No callbacks or page-table walks are needed to sample these live tags.
    if (active.firstMiss && active.firstMiss.before === null)
      active.firstMiss.before = active.firstMiss.sample();
  }
  if (name === 'kwfex_gva_copy_from_v1' || name === 'kwfex_gva_copy_to_v1')
    stats.checkedTransportCalls++;
  return fn(...args);
}

function queryTlbBase(kernel, cpu, kind) {
  const name = kind === 'read'
    ? 'kwfex_inline_tlb_read_base_v1'
    : 'kwfex_inline_tlb_write_base_v1';
  const getter = kernel[name];
  assert.equal(typeof getter, 'function', `kwemu export missing: ${name}`);
  return address(getter(cpu));
}

function currentTlbBase(kind) {
  assert.ok(active, `${kind} TLB base requested without a current CPU`);
  stats.tlbBaseQueries++;
  return queryTlbBase(active.kernel, active.cpu, kind);
}

function readWriteTlbTag(memory, guestVa) {
  assert.ok(active, 'write-TLB tag read escaped synchronous dispatch');
  const base = queryTlbBase(active.kernel, active.cpu, 'write');
  const index = (guestVa >> 12n) & 16383n;
  const offset = toIndex(base + index * 16n, 'current CPU write-TLB entry');
  const view = new DataView(memory.buffer);
  assert.ok(offset + 8 <= view.byteLength,
    'current CPU write-TLB entry is outside the backing memory');
  return view.getBigUint64(offset, true);
}

function inspectWriteTlbEntry(memory, guestVa) {
  assert.ok(active, 'write-TLB entry read escaped synchronous dispatch');
  const base = queryTlbBase(active.kernel, active.cpu, 'write');
  const slot = (guestVa >> 12n) & 16383n;
  const offset = toIndex(base + slot * 16n, 'current CPU write-TLB entry');
  const view = new DataView(memory.buffer);
  assert.ok(offset + 16 <= view.byteLength,
    'current CPU write-TLB entry is outside the backing memory');
  const bytes = new Uint8Array(memory.buffer, offset, 16);
  const tag = view.getBigUint64(offset, true);
  return {
    slot,
    tag,
    valid: tag !== BigInt(active.layout.invalid_tag),
    entryHex: Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join(''),
  };
}

function validateTlbBases(readBase, writeBase) {
  if (readBase === 0n || writeBase === 0n)
    return bindingFailure('null-tlb-base');
  const byteLength = BigInt(active.memory.buffer.byteLength);
  const tlbBytes = 16384n * 16n;
  if (readBase + tlbBytes > byteLength || writeBase + tlbBytes > byteLength ||
      readBase + tlbBytes < readBase || writeBase + tlbBytes < writeBase)
    return bindingFailure('tlb-outside-current-memory');
  if ((readBase & 7n) !== 0n || (writeBase & 7n) !== 0n ||
      readBase === writeBase)
    return bindingFailure('tlb-alignment-or-alias');
  const isShared = typeof SharedArrayBuffer !== 'undefined' &&
    active.memory.buffer instanceof SharedArrayBuffer;
  if (isShared !== active.dLayout.shared)
    return bindingFailure('sharedness-mismatch');
  const expectedMemory64 = profile === 'up64';
  if (active.dLayout.memory64 !== expectedMemory64)
    return bindingFailure('backing-width-mismatch');
  active.binding = {
    readBase,
    writeBase,
    allowed: true,
    cpuState: address(active.cpu),
    memory64: active.dLayout.memory64,
    shared: isShared,
  };
  return true;
}

function bindingValid() {
  if (!active) return false;
  if (active.memory !== active.backingMemory)
    return bindingFailure('backing-memory-identity');
  const allowed = active.kernel.kwfex_inline_binding_allowed_v1(active.cpu) >>> 0;
  if (allowed !== 1)
    return bindingFailure('cpu-mode-or-multiprocessor');
  return validateTlbBases(currentTlbBase('read'), currentTlbBase('write'));
}

function prebindCurrentTlb(body) {
  assert.ok(active && active.dLayout,
    'D TLB pre-bind requires the active, attested CPU and memory layout');
  const hostStarted = process.hrtime.bigint();
  stats.tlbPrebinds++;
  const readBase = queryTlbBase(active.kernel, active.cpu, 'read');
  const writeBase = queryTlbBase(active.kernel, active.cpu, 'write');
  const allowed = active.memory === active.backingMemory &&
    (active.kernel.kwfex_inline_binding_allowed_v1(active.cpu) >>> 0) === 1;
  const valid = allowed && validateTlbBases(readBase, writeBase);
  if (!allowed) bindingFailure(active.memory !== active.backingMemory
    ? 'backing-memory-identity' : 'cpu-mode-or-multiprocessor');
  if (valid) stats.tlbValid++;
  else stats.tlbInvalid++;
  // This is a sub-attribution of otherHostNs; keep the existing additive
  // phase partition unchanged while exposing the required current-CPU work.
  const hostElapsed = process.hrtime.bigint() - hostStarted;
  active.tlbPrebindHostNs += hostElapsed;
  stats.tlbPrebindHostNs += hostElapsed;
  timedWasmExec(() =>
    body.exports.kwfex_inline_bind_tlb(readBase, writeBase, valid ? 1 : 0));
  return valid;
}

function bindingFailure(reason) {
  stats.bindingReasons[reason] = (stats.bindingReasons[reason] ?? 0) + 1;
  if (active) active.binding = { allowed: false, reason };
  return false;
}

function makeGuestImports() {
  const guestva = {
    check_write: (va, length) => kernelExport('kwfex_gva_check_write_v1',
      [active.cpu, address(va), u32(length)]),
    load_u8: (va) => kernelExport('kwfex_gva_load_u8_v1',
      [active.cpu, address(va)]),
    load_u16: (va) => kernelExport('kwfex_gva_load_u16_v1',
      [active.cpu, address(va)]),
    load_u32: (va) => kernelExport('kwfex_gva_load_u32_v1',
      [active.cpu, address(va)]),
    load_u64: (va) => u64(kernelExport('kwfex_gva_load_u64_v1',
      [active.cpu, address(va)])),
    store_u8: (va, value) => kernelExport('kwfex_gva_store_u8_v1',
      [active.cpu, address(va), value >>> 0]),
    store_u16: (va, value) => kernelExport('kwfex_gva_store_u16_v1',
      [active.cpu, address(va), value >>> 0]),
    store_u32: (va, value) => kernelExport('kwfex_gva_store_u32_v1',
      [active.cpu, address(va), value >>> 0]),
    store_u64: (va, value) => kernelExport('kwfex_gva_store_u64_v1',
      [active.cpu, address(va), address(value)]),
    last_status: () => kernelExport('kwfex_gva_last_status_v1', []),
  };
  if (mode === 'd') {
    guestva.tlb_r_base = () => {
      stats.tlbBindingCallbacks++;
      return currentTlbBase('read');
    };
    guestva.tlb_w_base = () => {
      stats.tlbBindingCallbacks++;
      return currentTlbBase('write');
    };
    guestva.tlb_valid = () => {
      stats.tlbBindingCallbacks++;
      const valid = bindingValid();
      if (valid) stats.tlbValid++;
      else stats.tlbInvalid++;
      return valid ? 1 : 0;
    };
  }
  return guestva;
}

function instantiateGroupE(kernel, memory) {
  assert.ok(groupEModule, 'Group E module path is not configured');
  const importNames = groupEImports.map((item) => `${item.module}.${item.name}`);
  assert.ok(!importNames.some((name) => name.startsWith('kwfex_guestva_raw.') ||
    name.startsWith('kwfex_backing_raw.')),
  'Group E raw imports were not lowered by the pinned emitter');
  if (mode === 'c') {
    assert.ok(importNames.includes('kwfex_guestva.check_write') &&
      importNames.includes('kwfex_guestva.store_u64'),
    'Group E C module lacks checked preflight or checked stores');
  }
  const importObject = { kwfex_guestva: makeGuestImports() };
  let privateMemory = null;
  if (mode === 'd') {
    const backing = groupEMemoryImports.find((item) =>
      `${item.module}.${item.name}` === backingImportName);
    assert.ok(backing, 'Group E D module lacks the pinned kernel backing import');
    assert.ok(groupEMemoryImports.length === 1 || groupEMemoryImports.length === 2,
      'Group E D memory import count is outside approved V1.1 layouts');
    assert.equal(backing.memory64, profile === 'up64',
      'Group E D backing memory width differs from live kernel');
    assert.equal(backing.shared, active.layout.backing_shared,
      'Group E D backing memory sharedness differs from live kernel');
    importObject[backing.module] ??= Object.create(null);
    importObject[backing.module][backing.name] = memory;
    if (groupEMemoryImports.length === 2) {
      const privateImport = groupEMemoryImports.find((item) => item !== backing);
      assert.ok(privateImport, 'Group E D private memory import is ambiguous');
      const asMemoryNumber = (value, label) => {
        const number = Number(value);
        assert.ok(Number.isSafeInteger(number) && number >= 0,
          `${label} exceeds WebAssembly.Memory limits`);
        return number;
      };
      privateMemory = new WebAssembly.Memory({
        initial: privateImport.memory64 ? privateImport.minimum
          : asMemoryNumber(privateImport.minimum, 'Group E private minimum'),
        ...(privateImport.maximum === null ? {} : {
          maximum: privateImport.memory64 ? privateImport.maximum
            : asMemoryNumber(privateImport.maximum, 'Group E private maximum'),
        }),
        ...(privateImport.shared ? { shared: true } : {}),
        ...(privateImport.memory64 ? { address: 'i64' } : {}),
      });
      importObject[privateImport.module] ??= Object.create(null);
      importObject[privateImport.module][privateImport.name] = privateMemory;
    }
  }
  const body = new WebAssembly.Instance(groupEModule, importObject);
  assert.equal(typeof body.exports.kwfex_group_e_fill_u32, 'function',
    'Group E module lacks the live fill export');
  assert.ok(body.exports.memory instanceof WebAssembly.Memory,
    'Group E module does not expose private memory');
  if (mode === 'd') {
    for (const name of ['kwfex_inline_layout_info', 'kwfex_inline_bind_tlb',
      'kwfex_inline_unbind_tlb', 'kwfex_inline_reset_stats',
      'kwfex_inline_stats'])
      assert.equal(typeof body.exports[name], 'function',
        `Group E D module lacks ${name}`);
    const info = body.exports.kwfex_inline_layout_info;
    const privateMemIdx = info(0);
    const backingMemIdx = info(1);
    assert.ok((privateMemIdx === 1 && backingMemIdx === 0) ||
      (privateMemIdx === 0 && backingMemIdx === 1),
    'Group E D memory index order is not an approved V1.1 layout');
    assert.equal(info(2), profile === 'up64' ? 1 : 0,
      'Group E D backing width differs from kernel profile');
    assert.equal(info(3), 12, 'Group E D page shift mismatch');
    assert.equal(info(4), 16384, 'Group E D TLB entry count mismatch');
    assert.equal(info(5), active.layout.backing_shared ? 1 : 0,
      'Group E D sharedness differs from live backing memory');
    const backing = groupEMemoryImports.find((item) =>
      `${item.module}.${item.name}` === backingImportName);
    assert.ok(backing && backing.index === backingMemIdx,
      'Group E D binary backing-memory index differs from attestation');
    assert.notStrictEqual(body.exports.memory, memory,
      'Group E D private memory aliases kernel backing memory');
    if (privateMemIdx === 0)
      assert.strictEqual(body.exports.memory, privateMemory,
        'Group E D imported-private memory identity mismatch');
    active.dLayout = {
      privateMemIdx,
      backingMemIdx,
      memory64: info(2) === 1,
      shared: info(5) === 1,
    };
  }
  return body;
}

function instantiateRealLib(kernel, memory) {
  assert.ok(realLibModule, 'real library LTO module path is not configured');
  assert.equal(mode, 'd', 'real library LTO workload requires inline D');
  const importNames = realLibImports.map((item) => `${item.module}.${item.name}`);
  assert.ok(!importNames.some((name) => name.startsWith('kwfex_guestva_raw.') ||
    name.startsWith('kwfex_backing_raw.')),
  'real library LTO raw imports were not lowered by the pinned emitter');
  const importObject = { kwfex_guestva: makeGuestImports() };
  const backing = realLibMemoryImports.find((item) =>
    `${item.module}.${item.name}` === backingImportName);
  assert.ok(backing, 'real library LTO module lacks the live backing import');
  assert.ok(realLibMemoryImports.length === 1 || realLibMemoryImports.length === 2,
    'real library LTO memory imports are outside approved V1.1 layouts');
  assert.equal(backing.memory64, profile === 'up64',
    'real library LTO backing memory width differs from live kernel');
  assert.equal(backing.shared, active.layout.backing_shared,
    'real library LTO backing memory sharedness differs from live kernel');
  importObject[backing.module] ??= Object.create(null);
  importObject[backing.module][backing.name] = memory;

  let importedPrivateMemory = null;
  if (realLibMemoryImports.length === 2) {
    const privateImport = realLibMemoryImports.find((item) => item !== backing);
    assert.ok(privateImport, 'real library LTO private memory import is ambiguous');
    const asMemoryNumber = (value, label) => {
      const number = Number(value);
      assert.ok(Number.isSafeInteger(number) && number >= 0,
        `${label} exceeds WebAssembly.Memory limits`);
      return number;
    };
    importedPrivateMemory = new WebAssembly.Memory({
      initial: privateImport.memory64 ? privateImport.minimum
        : asMemoryNumber(privateImport.minimum, 'real library private minimum'),
      ...(privateImport.maximum === null ? {} : {
        maximum: privateImport.memory64 ? privateImport.maximum
          : asMemoryNumber(privateImport.maximum, 'real library private maximum'),
      }),
      ...(privateImport.shared ? { shared: true } : {}),
      ...(privateImport.memory64 ? { address: 'i64' } : {}),
    });
    importObject[privateImport.module] ??= Object.create(null);
    importObject[privateImport.module][privateImport.name] = importedPrivateMemory;
  }

  const body = new WebAssembly.Instance(realLibModule, importObject);
  assert.equal(typeof body.exports.kwfex_real_lib_lto_run, 'function',
    'real library LTO run export is missing');
  assert.equal(typeof body.exports.kwfex_real_lib_lto_probe_write, 'function',
    'real library LTO write-preflight export is missing');
  assert.ok(body.exports.memory instanceof WebAssembly.Memory,
    'real library LTO module does not expose private memory');
  for (const name of ['kwfex_inline_layout_info', 'kwfex_inline_bind_tlb',
    'kwfex_inline_unbind_tlb', 'kwfex_inline_reset_stats',
    'kwfex_inline_stats'])
    assert.equal(typeof body.exports[name], 'function',
      `real library LTO module lacks ${name}`);
  const info = body.exports.kwfex_inline_layout_info;
  const privateMemIdx = info(0);
  const backingMemIdx = info(1);
  assert.ok((privateMemIdx === 1 && backingMemIdx === 0) ||
    (privateMemIdx === 0 && backingMemIdx === 1),
  'real library LTO memory index order is not approved V1.1');
  assert.equal(info(2), profile === 'up64' ? 1 : 0,
    'real library LTO backing width differs from profile');
  assert.equal(info(3), 12, 'real library LTO page shift mismatch');
  assert.equal(info(4), 16384, 'real library LTO TLB entry count mismatch');
  assert.equal(info(5), active.layout.backing_shared ? 1 : 0,
    'real library LTO sharedness differs from live backing memory');
  assert.equal(backing.index, backingMemIdx,
    'real library LTO binary backing-memory index differs from attestation');
  assert.notStrictEqual(body.exports.memory, memory,
    'real library LTO private memory aliases kernel backing memory');
  if (privateMemIdx === 0)
    assert.strictEqual(body.exports.memory, importedPrivateMemory,
      'real library LTO imported-private memory identity mismatch');
  active.dLayout = {
    privateMemIdx,
    backingMemIdx,
    memory64: info(2) === 1,
    shared: info(5) === 1,
  };
  return body;
}

function activeM2StagePointer(length) {
  assert.ok(active?.m2StagePointer !== undefined,
    'M2 FreeType staging escaped the current synchronous CPU dispatch');
  const pointer = address(active.m2StagePointer);
  const end = pointer + BigInt(length);
  assert.ok(end >= pointer && end <= BigInt(active.memory.buffer.byteLength),
    'M2 FreeType staging range is outside current kernel memory');
  return pointer;
}

function m2Span(va, bytes) {
  return { va: `0x${address(va).toString(16)}`, bytes: Number(bytes) };
}

function m2RecordFault(kind, va, bytes) {
  if (active.m2FaultSpan === null)
    active.m2FaultSpan = { kind, ...m2Span(va, bytes) };
}

function m2CopyGuestToStage(guestVa, length) {
  assert.equal(active.m2PendingRead, null, 'M2 FreeType replaced an unconsumed read span');
  // Any new stage access invalidates the previous checked read.
  active.m2ReadStage = null;
  const byteLength = u32(length);
  const stage = activeM2StagePointer(byteLength);
  const va = address(guestVa);
  const status = kernelExport('kwfex_gva_copy_from_v1',
    [active.cpu, va, byteLength, stage]) | 0;
  if (status !== 0) {
    m2RecordFault('read', va, byteLength);
    active.m2RawError = status;
    m2FreeTypeCounters.kernelResolverFaults++;
  } else if (active.m2FontRead) {
    if (va === active.m2PackedArgsVa && byteLength === 32) {
      const view = new DataView(active.memory.buffer, toIndex(stage, 'M2 packed arguments'), 32);
      for (const [name, offset, size] of [['ret', 8, 24], ['generic', 16, 16], ['face', 24, 24]])
        active.m2InputSpans[name] = m2Span(view.getBigUint64(offset, true), size);
    }
    // Count actual kernel-to-stage copies, including preflight copies, rather
    // than only the bytes subsequently copied into FreeType's private memory.
    const font = active.m2FontRead;
    const begin = va > font.base ? va : font.base;
    const end = va + BigInt(byteLength) < font.base + font.size
      ? va + BigInt(byteLength) : font.base + font.size;
    if (begin < end) {
      font.bytes += Number(end - begin);
      font.calls++;
      for (let page = begin >> 12n; page <= ((end - 1n) >> 12n); ++page)
        font.pages.add(page);
    }
  }
  return status;
}

function m2WritePrivateOffset(body, outOffsetPointer, backingOffset) {
  const offset = toIndex(outOffsetPointer, 'M2 FreeType output-offset pointer');
  const view = new DataView(body.exports.memory.buffer);
  assert.ok(offset + 8 <= view.byteLength,
    'M2 FreeType output-offset slot is outside private memory');
  view.setBigUint64(offset, address(backingOffset), true);
}

function m2InspectCodePage(memory, kernel, cpu, guestVa, refresh) {
  const va = address(guestVa);
  // Match the existing live SMC probes: fetch through the checked kernel
  // resolver immediately before inspecting the current write-TLB entry.
  if (refresh)
    kernelExport('kwfex_gva_load_u64_v1', [cpu, va]);
  const entry = inspectWriteTlbEntry(memory, va);
  const codeFlag = u64(active.layout.code_flag);
  const pageTag = va >> 12n;
  const marked = entry.valid && (entry.tag & codeFlag) !== 0n &&
    (entry.tag & (codeFlag - 1n)) === pageTag;
  return {
    marked,
    valid: entry.valid,
    slot: entry.slot.toString(),
    tag: entry.tag.toString(),
    entryHex: entry.entryHex,
  };
}

function m2CheckWriteSpan(guestVa, length) {
  const va = address(guestVa);
  const bytes = u64(length);
  // The kernel checks Linux write permission and fills the write TLB, but a
  // write probe deliberately does not reject decoded code. Checked kernel
  // stores may invalidate code and then write it. FreeType publication must
  // reject such pages before granting *any* destination span instead.
  if (bytes > 0xffffffffn || bytes > (1n << 64n) - va) return -3;
  const status = kernelExport('kwfex_gva_check_write_v1',
    [active.cpu, va, Number(bytes)]) | 0;
  if (status !== 0) {
    m2RecordFault('write-preflight', va, bytes);
    active.m2RawError = status;
    m2FreeTypeCounters.kernelResolverFaults++;
    return status;
  }
  const codeFlag = u64(active.layout.code_flag);
  for (let cursor = va; cursor < va + bytes;) {
    const pageTag = cursor >> 12n;
    let tag = readWriteTlbTag(active.memory, cursor);
    if ((tag & (codeFlag - 1n)) !== pageTag) {
      // A later page in the span can evict an earlier TLB slot. Refill only
      // the page being inspected, without performing a store.
      const refill = kernelExport('kwfex_gva_check_write_v1',
        [active.cpu, cursor, 1]) | 0;
      if (refill !== 0) {
        m2RecordFault('write-preflight', cursor, 1);
        active.m2RawError = refill;
        m2FreeTypeCounters.kernelResolverFaults++;
        return refill;
      }
      tag = readWriteTlbTag(active.memory, cursor);
    }
    assert.equal(tag & (codeFlag - 1n), pageTag,
      'M2 FreeType write probe did not fill the current page tag');
    if ((tag & codeFlag) !== 0n) {
      m2FreeTypeCounters.codePageGuardRejects++;
      return -6; // KWFEX_GVA_ST_CODE_PAGE
    }
    cursor = (cursor & ~4095n) + 4096n;
  }
  return 0;
}

function makeM2FreeTypeImports(entry) {
  return {
    kwfex_guestva_raw: {
      preflight_read_span: (guestVa, length) => {
        const status = m2CopyGuestToStage(guestVa, length);
        const font = active.m2FontRead;
        if (status === 0 && font && address(guestVa) === font.base &&
            u64(length) === font.size) {
          active.m2ReadStage = { base: font.base, size: font.size, nextVa: font.base,
            stage: activeM2StagePointer(Number(font.size)) };
          font.stageCopies++;
        } else if (status === 0 && active.m2BitmapRead) {
          // The kernel already copied the entire span to private staging in
          // this synchronous UP operation. Consume it before any other access.
          const base = address(guestVa);
          // Use the same LP64 descriptor snapshot as the renderer. A packed
          // monochrome row publishes no pitch padding, unlike a gray row.
          if (base === active.m2BitmapDescriptor && u32(length) === 40) {
            const start = toIndex(activeM2StagePointer(40), 'M2 bitmap descriptor');
            const view = new DataView(active.memory.buffer, start, 40);
            const rows = view.getUint32(0, true);
            const width = view.getUint32(4, true);
            const pitch = view.getUint32(8, true);
            active.m2BitmapBytes = rows * (view.getUint8(26) === 1 ? Math.ceil(width / 8) : pitch);
            active.m2BitmapDescriptor = null;
          }
          active.m2ReadStage = { base, size: u64(length), nextVa: base,
            stage: activeM2StagePointer(u32(length)) };
        }
        return status;
      },
      preflight_write_span: (guestVa, length) => {
        active.m2ReadStage = null;
        return m2CheckWriteSpan(guestVa, length);
      },
      page_slice_read_span: (guestVa, maxBytes, outOffsetPointer) => {
        const va = address(guestVa);
        assert.equal(active.m2PendingRead, null, 'M2 FreeType replaced an unconsumed read span');
        const cached = active.m2ReadStage;
        let byteLength;
        let stage;
        if (cached && va === cached.nextVa && va >= cached.base &&
            va < cached.base + cached.size) {
          // The whole font was checked and copied during this same synchronous
          // op 2 dispatch. Its staged bytes remain contiguous until another
          // stage access or write invalidates them.
          byteLength = Math.min(u32(maxBytes), 65536,
            Number(cached.base + cached.size - va));
          stage = cached.stage + va - cached.base;
          cached.nextVa += BigInt(byteLength);
          if (active.m2BitmapRead) {
            m2FreeTypeCounters.outlineStagedReadBytes += byteLength;
          } else {
            active.m2FontRead.stageReuseCalls++;
            active.m2FontRead.stageReuseBytes += byteLength;
          }
        } else {
          const pageLeft = Number(4096n - (va & 4095n));
          byteLength = Math.min(u32(maxBytes), pageLeft);
          if (byteLength !== 0 && m2CopyGuestToStage(va, byteLength) === 0)
            stage = activeM2StagePointer(byteLength);
        }
        if (byteLength === 0 || stage === undefined) {
          m2FreeTypeCounters.pageSliceFailures++;
          return 0;
        }
        active.m2PendingRead = { stage, byteLength };
        m2WritePrivateOffset(entry.body, outOffsetPointer, stage);
        m2FreeTypeCounters.pageSliceReadCalls++;
        return byteLength;
      },
      page_slice_write_span: (guestVa, maxBytes, outOffsetPointer) => {
        active.m2ReadStage = null;
        const va = address(guestVa);
        const pageLeft = Number(4096n - (va & 4095n));
        const byteLength = Math.min(u32(maxBytes), pageLeft);
        if (byteLength === 0) {
          m2FreeTypeCounters.pageSliceFailures++;
          return 0;
        }
        const status = m2CheckWriteSpan(va, byteLength);
        if (status !== 0) {
          m2FreeTypeCounters.pageSliceFailures++;
          return 0;
        }
        const stage = activeM2StagePointer(byteLength);
        active.m2PendingWrite = { guestVa: va, byteLength, stage };
        m2WritePrivateOffset(entry.body, outOffsetPointer, stage);
        m2FreeTypeCounters.pageSliceWriteCalls++;
        return byteLength;
      },
    },
    kwfex_backing_raw: {
      copy_b2p: (privateDst, backingSrc, length) => {
        const byteLength = u32(length);
        const src = toIndex(backingSrc, 'M2 FreeType staged read source');
        const dst = toIndex(privateDst, 'M2 FreeType private read destination');
        const pending = active.m2PendingRead;
        assert.ok(pending && BigInt(src) === pending.stage && byteLength === pending.byteLength,
          'M2 FreeType read copy did not consume the current validated staging span');
        const privateBytes = new Uint8Array(entry.body.exports.memory.buffer);
        const kernelBytes = new Uint8Array(active.memory.buffer);
        assert.ok(dst + byteLength <= privateBytes.length &&
          src + byteLength <= kernelBytes.length,
        'M2 FreeType read copy range exceeds an attested memory');
        privateBytes.set(kernelBytes.subarray(src, src + byteLength), dst);
        active.m2PendingRead = null;
        m2FreeTypeCounters.rawReadCalls++;
        m2FreeTypeCounters.rawReadBytes += byteLength;
      },
      copy_p2b: (backingDst, privateSrc, length) => {
        active.m2ReadStage = null;
        const byteLength = u32(length);
        const dst = toIndex(backingDst, 'M2 FreeType staged write destination');
        const src = toIndex(privateSrc, 'M2 FreeType private write source');
        const pending = active.m2PendingWrite;
        const stage = toIndex(activeM2StagePointer(byteLength),
          'M2 FreeType kernel staging index');
        assert.ok(pending && dst === stage && byteLength <= pending.byteLength &&
          pending.stage === BigInt(dst),
        'M2 FreeType write copy lacks a current validated GuestVA span');
        const privateBytes = new Uint8Array(entry.body.exports.memory.buffer);
        const kernelBytes = new Uint8Array(active.memory.buffer);
        assert.ok(src + byteLength <= privateBytes.length &&
          dst + byteLength <= kernelBytes.length,
        'M2 FreeType write copy range exceeds an attested memory');
        kernelBytes.set(privateBytes.subarray(src, src + byteLength), dst);
        const status = kernelExport('kwfex_gva_copy_to_v1',
          [active.cpu, pending.guestVa, byteLength, active.m2StagePointer]) | 0;
        if (status !== 0) {
          m2RecordFault('write-copy', pending.guestVa, byteLength);
          active.m2RawError = status;
          m2FreeTypeCounters.kernelResolverFaults++;
        } else {
          // Capture only bytes actually written by the checked kernel copy.
          // A slot can straddle pages, so collect its pieces independently.
          for (const slot of active.m2FaceOutputs ?? []) {
            const begin = pending.guestVa > slot.va ? pending.guestVa : slot.va;
            const end = pending.guestVa + BigInt(byteLength) < slot.va + 8n
              ? pending.guestVa + BigInt(byteLength) : slot.va + 8n;
            for (let va = begin; va < end; ++va) {
              const index = Number(va - slot.va);
              slot.bytes[index] = privateBytes[src + Number(va - pending.guestVa)];
              slot.mask |= 1 << index;
            }
          }
          m2FreeTypeCounters.rawWriteCalls++;
          m2FreeTypeCounters.rawWriteBytes += byteLength;
        }
        active.m2PendingWrite = null;
      },
    },
  };
}

function m2FreeTypeBodyForDispatch(kernel, memory, cpu, cookie, initializing) {
  assert.ok(m2FreeTypeModule && m2FreeTypeDispatchApi,
    'M2 FreeType KFT1 module is not configured');
  // submit(s: c.St) passes &s, a borrowed stack address that can differ
  // between the decode and JIT paths. Only s.m owns the UP CPU's TLB.
  // Keep using the live &s for every access, never across a return to Linux.
  const cpuBase = queryTlbBase(kernel, cpu, 'read') - BigInt(active.layout.tlb_r_offset);
  assert.ok(cpuBase > 0n && cpuBase + BigInt(active.layout.cpu_bytes) <= BigInt(memory.buffer.byteLength));
  assert.equal(queryTlbBase(kernel, cpu, 'write'), cpuBase + BigInt(active.layout.tlb_w_offset));
  let key = 'single';
  if (ftScoped) {
    assert.equal(profile, 'up64');
    assert.notEqual(cookie, 0n, 'Wine DSO did not supply its lifetime cookie');
    // Pinned kw_emu ABI 10: kw_cpu starts with u64 phys_base, u64 pgd.
    // The kernel supplies the address-space identity. The DSO nonce only
    // disambiguates reloads and recycled roots, it grants no MM access.
    const pgd = new DataView(memory.buffer).getBigUint64(Number(cpuBase) + 8, true);
    assert.notEqual(pgd, 0n, 'missing Wine page-table root');
    key = pgd.toString(16) + '/' + cookie.toString(16);
    ftRoots.add(pgd);
    m2FreeTypeCounters.scopedAddressSpaces = ftRoots.size;
  }
  if (ftResidents.has(key)) {
    const entry = ftResidents.get(key);
    assert.strictEqual(entry.kernel, kernel,
      'M2 FreeType resident library cannot move between kernel instances');
    assert.strictEqual(entry.memory, memory,
      'M2 FreeType resident library cannot move between backing memories');
    assert.strictEqual(entry.backingBuffer, memory.buffer,
      'M2 FreeType backing memory changed during resident library lifetime');
    assert.strictEqual(entry.cpuBase, cpuBase,
      'M2 FreeType resident library cannot move between CPU states');
    assert.strictEqual(entry.moduleSha256, m2FreeTypeModuleSha256,
      'M2 FreeType resident module identity changed');
    // The freestanding FT allocator can grow its private heap. That
    // detaches the old ArrayBuffer, not the Memory that owns the objects.
    // Imports acquire their views on each call, including during growth.
    assert.strictEqual(entry.body.exports.memory, entry.privateMemory,
      'M2 FreeType private memory identity changed');
    m2FreeTypeCounters.residentInstanceReuses++;
    return entry;
  }

  if (ftScoped && !initializing) return null;
  assert(ftResidents.size < 16, 'Wine resident DSO limit reached');
  const entry = {
    kernel, memory, cpuBase, key,
    faces: new Map(), pendingRestart: null, growthPages: 0, libraries: 0,
    backingBuffer: memory.buffer,
    moduleSha256: m2FreeTypeModuleSha256,
    body: null,
    dispatcher: null,
    privateMemory: null,
    initialBytes: 0,
  };
  const body = new WebAssembly.Instance(m2FreeTypeModule,
    makeM2FreeTypeImports(entry));
  entry.body = body;
  assert.ok(body.exports.memory instanceof WebAssembly.Memory,
    'M2 FreeType module does not export private memory');
  assert.equal(body.exports.m2r_ptr_size(), 8,
    'M2 FreeType module pointer size is not LP64');
  assert.equal(body.exports.m2r_long_size(), 8,
    'M2 FreeType module long size is not LP64');
  for (const name of ['m2r_init_library', 'm2r_new_memory_face', 'm2r_new_memory_face_indexed',
    'm2r_load_char_publish',
    'm2r_publish_full_x86_slot', 'm2r_render_glyph_publish',
    'm2r_done_face', 'm2r_set_pixel_sizes', 'm2r_set_char_size', 'm2r_set_transform', 'm2r_get_char_index',
    'm2r_publish_full_x86_glyph', 'm2r_get_kerning', 'm2r_done_library',
    'm2r_publish_new_x86_face', 'm2r_publish_render_char', 'm2r_publish_render_glyph',
    'm2r_publish_render_char_flags', 'm2r_publish_render_glyph_flags',
    'm2r_publish_outline_char_flags', 'm2r_publish_outline_glyph_flags',
    'm2r_publish_outline_char', 'm2r_publish_outline_glyph', 'm2r_render_current_slot', 'm2r_render_current_slot_mode', 'm2r_charmap_page',
    'm2r_change_charmap', 'm2r_load_sfnt_table', 'm2r_sfnt_table_info', 'm2r_sfnt_name',
    'm2r_sfnt_tables', 'm2r_outline_bitmap', 'm2r_library_info',
    'm2r_set_library_property', 'm2r_get_tt_version', 'm2r_winfnt_header',
    'm2r_glyph_call_count'])
    assert.equal(typeof body.exports[name], 'function',
      `M2 FreeType module lacks ${name}`);
  entry.privateMemory = body.exports.memory;
  entry.initialBytes = entry.privateMemory.buffer.byteLength;
  entry.dispatcher = m2FreeTypeDispatchApi.createFtLiveDispatch(body.exports);
  ftResidents.set(key, entry);
  if (ftScoped) {
    m2FreeTypeCounters.scopedResidents++;
    m2FreeTypeCounters.residentPeak = Math.max(m2FreeTypeCounters.residentPeak, ftResidents.size);
  }
  m2FreeTypeCounters.residentInstanceCreates++;
  return entry;
}

function dispatchM2FreeType(kernel, memory, cpu, requestVaValue,
  packedArgsVaValue, requestBytesValue) {
  assert.equal(active, null,
    'M2 FreeType dispatch reentered a live CPU binding');
  assert.equal(u32(requestBytesValue), 128,
    'M2 FreeType KFT1 request must be exactly 128 bytes');
  const started = process.hrtime.bigint();
  active = {
    kernel, memory, backingMemory: memory, cpu,
    dLayout: null, binding: null,
    m2RawError: 0, m2PendingWrite: null, m2PendingRead: null,
    m2ReadStage: null, m2FontRead: null, m2BitmapRead: false,
    m2FaultSpan: null, m2InputSpans: null, m2FaceOutputs: null,
    m2PackedArgsVa: address(packedArgsVaValue),
  };
  try {
    active.layout = readLayout(kernel, memory);
    active.m2StagePointer = address(kernel.kwfex_gva_external_stage_v1());
    assert.ok(activeM2StagePointer(1048576) <= BigInt(memory.buffer.byteLength),
      'M2 FreeType kernel stage does not cover the bounded font read');
    kernelExport('kwfex_gva_reset_v1', [cpu]);
    const requestVa = address(requestVaValue);
    if (m2CopyGuestToStage(requestVa, 128) !== 0)
      return packed(active.m2RawError || 1, 0);
    const stageOffset = toIndex(activeM2StagePointer(128),
      'M2 FreeType KFT1 request staging index');
    const request = Buffer.from(new Uint8Array(memory.buffer, stageOffset, 128));
    const requestView = new DataView(request.buffer, request.byteOffset, request.byteLength);
    const cookie = ftScoped ? requestView.getBigUint64(120, true) : 0n;
    if (ftScoped) requestView.setBigUint64(120, 0n, true);
    const parsed = m2FreeTypeDispatchApi.parseKft1Request(request);
    const initializing = parsed.ok && parsed.op === 1;
    const entry = m2FreeTypeBodyForDispatch(kernel, memory, cpu, cookie, initializing);
    if (!entry) throw new Error('no active FreeType scope for this address space');
    const m2FreeTypeFaces = entry.faces;
    const statusOut = requestView.getBigUint64(112, true);
    if (m2Bench && entry.pendingRestart) {
      const p = entry.pendingRestart;
      assert(p.cpuBase === entry.cpuBase && p.kernel === kernel && p.requestVa === requestVa &&
        p.args === active.m2PackedArgsVa && p.request.equals(request),
        'Linux resumed a different FreeType request after a fault');
    }
    const indexedFace = parsed.ok && parsed.op === 31;
    const newFace = indexedFace || (parsed.ok && parsed.op === 2);
    if (newFace) {
      const base = requestView.getBigUint64(48, true);
      const size = requestView.getBigUint64(56, true);
      assert.ok(size > 0n && size <= 1048576n && base + size < (1n << 64n),
        'M2 FreeType font range is outside the bounded input contract');
      active.m2FontRead = { base, size, bytes: 0, calls: 0, pages: new Set(),
        stageCopies: 0, stageReuseCalls: 0, stageReuseBytes: 0 };
      active.m2InputSpans = { font: m2Span(base, size),
        packed: m2Span(active.m2PackedArgsVa, 32) };
      active.m2FaceOutputs = [80, 88].map((offset) => ({
        va: requestView.getBigUint64(offset, true), bytes: new Uint8Array(8), mask: 0,
      }));
    }
    if (parsed.ok && parsed.op === 34 && parsed.fontSize > 0n && parsed.fontSize <= 1048576n)
      active.m2InputSpans = { glyphName: m2Span(parsed.fontVa, parsed.fontSize) };
    const doneHandle = parsed.ok && parsed.op === 6 ? requestView.getBigUint64(40, true) : null;
    const doneFace = doneHandle === null ? null : m2FreeTypeFaces.get(doneHandle);
    if (doneHandle !== null)
      assert.notEqual(doneFace, undefined, 'M2 FreeType done-face has no published face');
    // Op 32 uses the flag word for FT_LOAD_*; its low bits are not
    // the synthetic op 4 output-protection probes.
    const advanceQuery = parsed.ok && parsed.op === 32;
    const codePageProbe = parsed.ok && !advanceQuery && (parsed.flags & 2) !== 0;
    const readOnlyProbe = parsed.ok && !advanceQuery && (parsed.flags & 1) !== 0;
    assert.ok(!codePageProbe || parsed.op === 4,
      'M2 FreeType code-page guard flag is valid only for render output');
    assert.ok(!readOnlyProbe || parsed.op === 4,
      'M2 FreeType read-only guard flag is valid only for render output');
    let codeMarkerBefore = null;
    let codeMarkerAfter = null;
    if (codePageProbe) {
      codeMarkerBefore = m2InspectCodePage(memory, kernel, cpu,
        parsed.arenaVa + 8n, true);
      assert.ok(codeMarkerBefore.marked,
        `M2 FreeType code output target lacks live code marker: va=0x${
          parsed.arenaVa.toString(16)} slot=${codeMarkerBefore.slot} ` +
        `tag=0x${BigInt(codeMarkerBefore.tag).toString(16)} ` +
        `entryHex=${codeMarkerBefore.entryHex} tlbValid=${codeMarkerBefore.valid}`);
    }
    const pageSliceWritesBefore = m2FreeTypeCounters.pageSliceWriteCalls;
    const rawWriteBytesBefore = m2FreeTypeCounters.rawWriteBytes;
    const codePageGuardRejectsBefore = m2FreeTypeCounters.codePageGuardRejects;
    const directWriteViolationsBefore = stats.codeFlagDirectWriteViolations;
    const changingSize = parsed.ok && parsed.op === 7;
    const setter = parsed.ok && (parsed.op === 15 || parsed.op === 16)
      ? Array.from({length: 8}, (_, i) => entry.body.exports.m2r_glyph_call_count(i)) : null;
    const freshCounts = parsed.ok && parsed.op === 12
      ? [0, 1, 2, 3, 4, 5].map(i => entry.body.exports.m2r_glyph_call_count(i)) : null;
    const beforeIndex = parsed.ok && ((parsed.op >= 8 && parsed.op <= 10) || parsed.op === 13 || parsed.op === 14 ||
      (parsed.op >= 17 && parsed.op <= 19))
      ? [1, 2, 3, 4, 5].map(i => entry.body.exports.m2r_glyph_call_count(i)) : null;
    // Op 19 uses the render mode at byte 76 of the KFT1 request.
    const slotRenderMode = parsed.ok && parsed.op === 19 ? requestView.getUint32(76, true) : null;
    const beforeSize = changingSize ? [1, 2].map(i => entry.body.exports.m2r_glyph_call_count(i)) : null;
    const beforePage = parsed.ok && (parsed.op === 20 || parsed.op === 21)
      ? [1, 2, 4, 8, 9].map(i => entry.body.exports.m2r_glyph_call_count(i)) : null;
    const beforeSfnt = parsed.ok && parsed.op === 22 ? entry.body.exports.m2r_glyph_call_count(10) : null;
    const beforeInfo = parsed.ok && parsed.op === 23 ? entry.body.exports.m2r_glyph_call_count(11) : null;
    const beforeName = parsed.ok && parsed.op === 24 ? entry.body.exports.m2r_glyph_call_count(12) : null;
    const beforeTables = parsed.ok && parsed.op === 25 ? entry.body.exports.m2r_glyph_call_count(13) : null;
    const bitmap = parsed.ok && parsed.op === 26;
    active.m2BitmapRead = bitmap;
    if (bitmap) active.m2BitmapDescriptor = parsed.outBmpMetaVa;
    const info = parsed.ok && parsed.op === 27;
    const beforeBitmap = bitmap ? entry.body.exports.m2r_glyph_call_count(14) : null;
    const beforeInfoQuery = info ? entry.body.exports.m2r_glyph_call_count(15) : null;
    const libraryCall = parsed.ok && parsed.op >= 28 && parsed.op <= 30;
    const beforeHeader = parsed.ok && parsed.op === 30 ? entry.body.exports.m2r_glyph_call_count(16) : null;
    const nameQuery = parsed.ok && parsed.op >= 33 && parsed.op <= 35;
    // Older pinned modules do not export these operations. Require each
    // export only when a validated request actually uses it.
    if (advanceQuery)
      assert.equal(typeof entry.body.exports.m2r_get_advances, 'function',
        'M2 FreeType module lacks m2r_get_advances');
    if (nameQuery) {
      const name = ['m2r_get_glyph_name', 'm2r_get_name_index', 'm2r_get_char_variant'][parsed.op - 33];
      assert.equal(typeof entry.body.exports[name], 'function', `M2 FreeType module lacks ${name}`);
    }
    const beforeAdvances = advanceQuery ? entry.body.exports.m2r_glyph_call_count(17) : null;
    const beforeNameQuery = nameQuery ? entry.body.exports.m2r_glyph_call_count(parsed.op - 15) : null;
    // Rendering and property updates have side effects. Fault in the completion
    // word first, so a retry never composites the same outline twice.
    const lifecycle = ftScoped && parsed.ok && [1, 6, 11].includes(parsed.op);
    const statusCheck = (bitmap || libraryCall || advanceQuery || nameQuery || newFace || lifecycle ||
      slotRenderMode !== null) && statusOut !== 0n
      ? m2CheckWriteSpan(statusOut, 4) : 0;
    const result = statusCheck !== 0 ? { accepted: false, status: statusCheck } :
      entry.dispatcher.dispatch(request, { packedArgsVa: address(packedArgsVaValue) });
    const grownPages = (entry.privateMemory.buffer.byteLength - entry.initialBytes) / 65536;
    assert.ok(Number.isInteger(grownPages) && grownPages >= entry.growthPages &&
      grownPages <= 160, 'M2 FreeType exceeded its bounded private heap growth');
    m2FreeTypeCounters.privateGrowthPages += grownPages - entry.growthPages;
    entry.growthPages = grownPages;
    let status = result.status | 0;
    if (active.m2RawError !== 0)
      status = active.m2RawError;
    const openStatus = status;
    const advanceResult = advanceQuery && result.accepted && active.m2RawError === 0 ? status : null;
    const nameResult = nameQuery && result.accepted && active.m2RawError === 0 ? status : null;
    if (active.m2PendingWrite !== null)
      throw new Error('M2 FreeType export returned with an unconsumed write span');
    assert.equal(active.m2PendingRead, null,
      'M2 FreeType export returned with an unconsumed read span');
    const pageSliceWriteDelta = m2FreeTypeCounters.pageSliceWriteCalls -
      pageSliceWritesBefore;
    const rawWriteByteDelta = m2FreeTypeCounters.rawWriteBytes - rawWriteBytesBefore;
    const codePageGuardRejectDelta = m2FreeTypeCounters.codePageGuardRejects -
      codePageGuardRejectsBefore;
    const directWriteViolationDelta = stats.codeFlagDirectWriteViolations -
      directWriteViolationsBefore;
    if (readOnlyProbe || codePageProbe) {
      assert.notEqual(status, 0,
        'M2 FreeType protected output target unexpectedly accepted a write');
      assert.equal(pageSliceWriteDelta, 0,
        'M2 FreeType protected output reached a page-slice write');
      assert.equal(rawWriteByteDelta, 0,
        'M2 FreeType protected output wrote guest bytes');
      assert.equal(directWriteViolationDelta, 0,
        'M2 FreeType protected output violated code-page direct-write prevention');
    }
    if (codePageProbe) {
      assert.equal(status, -6, 'M2 FreeType did not report the code-page guard');
      assert.equal(codePageGuardRejectDelta, 1,
        'M2 FreeType did not reject the live marked page in write preflight');
      codeMarkerAfter = m2InspectCodePage(memory, kernel, cpu,
        parsed.arenaVa + 8n, false);
      assert.ok(codeMarkerAfter.marked,
        `M2 FreeType rejected write changed live code marker: va=0x${
          parsed.arenaVa.toString(16)} slot=${codeMarkerAfter.slot} ` +
        `tag=0x${BigInt(codeMarkerAfter.tag).toString(16)} ` +
        `entryHex=${codeMarkerAfter.entryHex} tlbValid=${codeMarkerAfter.valid}`);
    }
    // A positive FT_Error is an application result in the guest completion
    // word. Only transport faults belong to the Linux restart protocol.
    // Wine probes optional font tables (e.g. VDMX). An absent table must
    // reach FT_Load_Sfnt_Table as FT_Err_Table_Missing, not as a failed CPUID.
    // New_Memory_Face uses -(30 + FT_Error) to distinguish unsupported
    // fonts from GuestVA faults. Wine probes several formats at startup.
    // Preserve the exact signed result for lifecycle_call, even on retry.
    const openError = newFace && result.accepted && active.m2RawError === 0 &&
      status < -30 && status >= -285;
    if (openError) assert.equal(rawWriteByteDelta, 0, 'failed face open published guest data');
    const returnedFtError = openError || (advanceResult !== null && advanceResult > 0) ||
      (nameResult !== null && nameResult > 0) ||
      ((libraryCall || beforeSfnt !== null) && result.accepted && active.m2RawError === 0 && status > 0);
    if (parsed.ok && statusOut !== 0n && statusCheck === 0) {
      const statusWrite = kernelExport('kwfex_gva_store_u32_v1',
        [cpu, statusOut, status >>> 0]) | 0;
      if (statusWrite !== 0) {
        if (status === 0 || returnedFtError) {
          m2RecordFault('status-write', statusOut, 4);
          m2FreeTypeCounters.kernelResolverFaults++;
        }
        status = statusWrite;
      } else if (returnedFtError) {
        status = 0;
      }
    }
    const requiredPageFault = kernel.kwfex_gva_required_page_fault_v1() >>> 0;
    const faultVa = requiredPageFault ? u64(kernel.kwfex_gva_last_fault_addr_v1()) : 0n;
    const faultAccess = requiredPageFault ? kernel.kwfex_gva_last_fault_access_v1() >>> 0 : 0;
    if (m2Bench && requiredPageFault) {
      assert(parsed.ok && status !== 0 && active.m2FaultSpan && active.m2RawError !== 0,
        'unattributed FreeType page fault');
      entry.pendingRestart ??= { cpuBase: entry.cpuBase, kernel, requestVa, args: active.m2PackedArgsVa, request, attempts: 0 };
      entry.pendingRestart.attempts++;
      m2FreeTypeCounters.restartAttempts++;
    } else if (m2Bench && entry.pendingRestart) {
      assert.equal(status, 0, 'faulted FreeType operation did not resume successfully');
      m2FreeTypeCounters.resumedAttempts += entry.pendingRestart.attempts;
      entry.pendingRestart = null;
    }
    if (newFace && !requiredPageFault && (openError || status !== 0 || !result.accepted)) {
      // Report terminal failures without guest addresses. Deduplicate repeated
      // font probes and bound diagnostic output during application startup.
      const detail = { op: parsed.op, fontBytes: Number(requestView.getBigUint64(56, true)),
        faces: entry.faces.size, growthPages: entry.growthPages, status: openStatus,
        accepted: result.accepted };
      const key = JSON.stringify(detail);
      if (ftOpenFailures.size < 64 && !ftOpenFailures.has(key)) {
        ftOpenFailures.add(key);
        process.stderr.write('KWFEX_FT_OPEN_FAILURE ' + key + '\n');
      }
    }
    if (status === 0 && openError) {
      m2FreeTypeCounters.faceOpenErrors++;
      if (indexedFace) m2FreeTypeCounters.indexedFaceErrors++;
    }
    if (status === 0 && newFace && !openError) {
      const slots = active.m2FaceOutputs;
      assert.ok(slots.every((slot) => slot.mask === 255),
        'M2 FreeType did not publish both new-face output slots');
      const [handle, face] = slots.map((slot) => new DataView(slot.bytes.buffer).getBigUint64(0, true));
      assert.ok(handle !== 0n && face >= parsed.arenaVa &&
        face + 24n <= parsed.arenaVa + BigInt(parsed.arenaCap),
      'M2 FreeType published an invalid face or handle');
      assert.ok(!m2FreeTypeFaces.has(handle), 'M2 FreeType reused a live face handle');
      m2FreeTypeFaces.set(handle, face);
      m2FreeTypeCounters.peakFacesPerResident = Math.max(
        m2FreeTypeCounters.peakFacesPerResident, m2FreeTypeFaces.size);
      if (indexedFace) m2FreeTypeCounters.indexedFaceOpens++;
    }
    if (status === 0 && doneHandle !== null) m2FreeTypeFaces.delete(doneHandle);
    if (status === 0 && parsed.ok && parsed.op === 1) {
      entry.libraries++;
      m2FreeTypeCounters.libraryCreates++;
    }
    if (status === 0 && parsed.ok && parsed.op === 11) {
      assert(entry.libraries > 0, 'released a FreeType library outside its DSO');
      entry.libraries--;
      m2FreeTypeCounters.libraryReleases++;
    }
    // Never keep the instance or its linear memory alive across dlclose.
    // A faulted Init still owns a retry, so retire only terminal requests.
    if (ftScoped && !requiredPageFault && entry.libraries === 0 &&
        (initializing || (parsed.ok && parsed.op === 11 && status === 0))) {
      assert(!entry.pendingRestart && entry.faces.size === 0);
      assert.equal(entry.body.exports.m2r_dispose_private(), 0, 'hidden live objects at last close');
      assert.equal(entry.body.exports.m2r_priv_bytes_live(), 0, 'live heap at last close');
      assert.equal(entry.body.exports.m2r_lmm_arena_used(), 0, 'live arenas at last close');
      assert(ftResidents.delete(entry.key));
      m2FreeTypeCounters.residentRetires++;
    }
    if (ftScoped && status !== 0 && !requiredPageFault) {
      const reason = [parsed.op, status, active.m2RawError, entry.faces.size,
        parsed.ok ? 'parsed' : parsed.reason].join('/');
      if (ftRejections.has(reason) || ftRejections.size < 32)
        ftRejections.set(reason, (ftRejections.get(reason) ?? 0) + 1);
    }
    if (setter && status === 0) {
      setter[parsed.op === 15 ? 6 : 7]++;
      assert.deepEqual(setter.map((_, i) => entry.body.exports.m2r_glyph_call_count(i)), setter,
        'point sizing or transform must invoke its FreeType setter exactly once without rendering');
      if (parsed.op === 15) m2FreeTypeCounters.pointSizes++;
      else m2FreeTypeCounters.transforms++;
    }
    if (status === 0 && freshCounts) {
      assert.deepEqual(freshCounts.map((_, i) => entry.body.exports.m2r_glyph_call_count(i)), freshCounts,
        'publishing a fresh face must not set sizes or load a glyph');
      m2FreeTypeCounters.unloadedViews++;
    }
    if (changingSize && status === 0) {
      assert.deepEqual([1, 2].map(i => entry.body.exports.m2r_glyph_call_count(i)), beforeSize,
        'FT_Set_Pixel_Sizes must not load or render a glyph');
      assert(rawWriteByteDelta > 0, 'FT_Set_Pixel_Sizes did not publish the size');
      m2FreeTypeCounters.sizeUpdates++;
    }
    if (bitmap) {
      assert.equal(entry.body.exports.m2r_glyph_call_count(14) - beforeBitmap, status === 0 ? 1 : 0);
      assert.equal(rawWriteByteDelta, status === 0 ? active.m2BitmapBytes : 0);
      if (status === 0) {
        assert(rawWriteByteDelta > 0 && rawWriteByteDelta <= parsed.arenaCap);
        m2FreeTypeCounters.outlineBitmaps++;
        m2FreeTypeCounters.outlineBitmapBytes += rawWriteByteDelta;
      }
    }
    if (info && status === 0) {
      assert.equal(entry.body.exports.m2r_glyph_call_count(15) - beforeInfoQuery, 1);
      assert.equal(rawWriteByteDelta, 16);
      m2FreeTypeCounters.libraryInfoQueries++;
    }
    if (beforeTables !== null && status === 0) {
      assert.equal(entry.body.exports.m2r_glyph_call_count(13) - beforeTables, 1);
      assert.equal(rawWriteByteDelta, 16 + 7 * 256);
      m2FreeTypeCounters.sfntTableSnapshots++;
    }
    if (beforeName !== null && status === 0) {
      assert.equal(entry.body.exports.m2r_glyph_call_count(12) - beforeName, 1);
      if (parsed.pixelSize === 1) {
        assert.equal(rawWriteByteDelta, 16);
        m2FreeTypeCounters.sfntNameCounts++;
      } else {
        assert(rawWriteByteDelta >= 16 && rawWriteByteDelta <= 16 + 65535);
        m2FreeTypeCounters.sfntNameRecords++;
        m2FreeTypeCounters.sfntNameBytes += rawWriteByteDelta - 16;
      }
    }
    if (beforeInfo !== null && status === 0) {
      assert.equal(entry.body.exports.m2r_glyph_call_count(11) - beforeInfo, 1);
      assert.equal(rawWriteByteDelta, 16);
      m2FreeTypeCounters.sfntInfoCalls++;
    }
    if (beforeSfnt !== null && status === 0 && returnedFtError) {
      assert.equal(entry.body.exports.m2r_glyph_call_count(10), beforeSfnt);
      assert.equal(rawWriteByteDelta, 0, 'failed SFNT request modified guest output');
      m2FreeTypeCounters.sfntErrors++;
    } else if (beforeSfnt !== null && status === 0) {
      assert.equal(entry.body.exports.m2r_glyph_call_count(10) - beforeSfnt, 1);
      if (!parsed.fontSize) m2FreeTypeCounters.sfntQueries++;
      else {
        assert(parsed.fontSize <= 1048576n);
        m2FreeTypeCounters.sfntReads++;
        m2FreeTypeCounters.sfntBytes += Number(parsed.fontSize);
      }
    }
    if (beforePage && status === 0) {
      const afterPage = [1, 2, 4, 8, 9].map(i => entry.body.exports.m2r_glyph_call_count(i));
      const changingMap = parsed.op === 21;
      assert.deepEqual(afterPage.map((n, i) => n - beforePage[i]),
        changingMap ? [0, 0, 0, 0, 1] : [0, 0, 0, 1, 0],
        'charmap operation must not load or render glyphs');
      if (changingMap) m2FreeTypeCounters.charmapChanges++;
      else m2FreeTypeCounters.charmapPages++;
    }
    if (beforeIndex && status === 0) {
      const delta = beforeIndex.map((n, i) => entry.body.exports.m2r_glyph_call_count(i + 1) - n);
      const expected = { 8: [0, 0, 1, 0, 0], 9: [0, 1, 0, 1, 0], 10: [0, 0, 0, 0, 1],
        13: [1, 0, 0, 0, 0], 14: [0, 0, 0, 1, 0],
        17: [1, 0, 0, 0, 0], 18: [0, 0, 0, 1, 0], 19: [0, 1, 0, 0, 0] };
      assert.deepEqual(delta, expected[parsed.op], 'unexpected FreeType call during indexed glyph or kerning query');
      if (parsed.op === 8) m2FreeTypeCounters.charIndexQueries++;
      else if (parsed.op === 9) m2FreeTypeCounters.indexedLoads++;
      else if (parsed.op === 13) m2FreeTypeCounters.renderedChars++;
      else if (parsed.op === 14) m2FreeTypeCounters.renderedGlyphs++;
      else if (parsed.op === 17) m2FreeTypeCounters.outlineChars++;
      else if (parsed.op === 18) m2FreeTypeCounters.outlineGlyphs++;
      else if (parsed.op === 19) {
        assert(result.accepted && active.m2RawError === 0, 'unaccepted FreeType slot render');
        assert([0, 3, 4].includes(slotRenderMode), 'unexpected FreeType slot render mode');
        // The delta above includes counter 2 and requires exactly one native
        // FT_Render_Glyph call. Count only this completed dispatch.
        m2FreeTypeCounters.slotRenders++;
        if (slotRenderMode === 3) m2FreeTypeCounters.slotLcdRenders++;
        if (slotRenderMode === 4) m2FreeTypeCounters.slotLcdVRenders++;
      } else m2FreeTypeCounters.kerningQueries++;
    }
    if (libraryCall && result.accepted && status === 0) {
      const bytes = parsed.op === 30 ? 208 : parsed.op === 29 ? 4 : 0;
      assert.equal(rawWriteByteDelta, returnedFtError ? 0 : bytes, 'wrong FreeType library output size');
      if (returnedFtError) m2FreeTypeCounters.libraryErrors++;
      if (parsed.op === 30) {
        assert.equal(entry.body.exports.m2r_glyph_call_count(16) - beforeHeader, 1);
        m2FreeTypeCounters.winFntQueries++;
      } else if (parsed.op === 29) m2FreeTypeCounters.propertyGets++;
      else if (parsed.pixelSize === 1) m2FreeTypeCounters.propertySets++;
      else m2FreeTypeCounters.lcdSets++;
    }
    if (advanceResult !== null && advanceResult >= 0) {
      assert.equal(entry.body.exports.m2r_glyph_call_count(17) - beforeAdvances, 1,
        'FT_Get_Advances must be called exactly once');
      assert.equal(rawWriteByteDelta, advanceResult === 0 ? parsed.pixelSize * 8 : 0,
        'wrong or partial FreeType advances output');
      if (advanceResult > 0 && (status === 0 || status === advanceResult)) m2FreeTypeCounters.advanceErrors++;
      else if (advanceResult === 0 && status === 0) {
        m2FreeTypeCounters.advanceQueries++;
        m2FreeTypeCounters.advanceValues += parsed.pixelSize;
      }
    }
    if (nameResult !== null && nameResult >= 0) {
      assert.equal(entry.body.exports.m2r_glyph_call_count(parsed.op - 15) - beforeNameQuery, 1,
        'FreeType name or variant query must call its native API exactly once');
      assert.equal(rawWriteByteDelta, nameResult === 0 ? (parsed.op === 33 ? 256 : 4) : 0,
        'wrong or partial FreeType name or variant output');
      if (nameResult === 0 && status === 0) {
        if (parsed.op === 33) m2FreeTypeCounters.glyphNameQueries++;
        else if (parsed.op === 34) m2FreeTypeCounters.nameIndexQueries++;
        else m2FreeTypeCounters.charVariantQueries++;
      }
    }
    m2FreeTypeCounters.dispatches++;
    m2FreeTypeCounters.requestBytes += 128;
    if (status === 0) m2FreeTypeCounters.completed++;
    else m2FreeTypeCounters.rejected++;
    if (m2Bench) return packed(status, 0);
    const summary = {
      op: parsed.ok ? parsed.op : null,
      flags: parsed.ok ? parsed.flags : null,
      charCode: parsed.ok ? parsed.charCode : null,
      arenaVa: parsed.ok ? `0x${parsed.arenaVa.toString(16)}` : null,
      arenaCap: parsed.ok ? parsed.arenaCap : null,
      accepted: result.accepted,
      status,
      residentInstanceCreates: m2FreeTypeCounters.residentInstanceCreates,
      residentInstanceReuses: m2FreeTypeCounters.residentInstanceReuses,
      requestBytes: 128,
      rawReadCalls: m2FreeTypeCounters.rawReadCalls,
      rawWriteCalls: m2FreeTypeCounters.rawWriteCalls,
      rawReadBytes: m2FreeTypeCounters.rawReadBytes,
      rawWriteBytes: m2FreeTypeCounters.rawWriteBytes,
      pageSliceReadCalls: m2FreeTypeCounters.pageSliceReadCalls,
      pageSliceWriteCalls: m2FreeTypeCounters.pageSliceWriteCalls,
      pageSliceFailures: m2FreeTypeCounters.pageSliceFailures,
      kernelResolverFaults: m2FreeTypeCounters.kernelResolverFaults,
      requiredPageFault: requiredPageFault === 1,
      faultVa: requiredPageFault ? `0x${faultVa.toString(16)}` : null,
      faultAccess,
      faultSpan: active.m2FaultSpan,
      inputSpans: active.m2InputSpans,
      doneFaceVa: doneFace == null ? null : `0x${doneFace.toString(16)}`,
      outputSlots: parsed.ok ? [80, 88, 96, 104].map((offset) =>
        m2Span(requestView.getBigUint64(offset, true), [8, 8, 8, 40][(offset - 80) / 8])) : null,
      fontRead: active.m2FontRead ? {
        base: `0x${active.m2FontRead.base.toString(16)}`,
        size: Number(active.m2FontRead.size),
        pages: Number(((active.m2FontRead.base & 4095n) + active.m2FontRead.size + 4095n) >> 12n),
        bytes: active.m2FontRead.bytes,
        calls: active.m2FontRead.calls,
        distinctPages: active.m2FontRead.pages.size,
        stageCopies: active.m2FontRead.stageCopies,
        stageReuseCalls: active.m2FontRead.stageReuseCalls,
        stageReuseBytes: active.m2FontRead.stageReuseBytes,
      } : null,
      pageSliceWriteDelta: pageSliceWriteDelta.toString(),
      rawWriteByteDelta,
      codePageGuardRejectDelta,
      codeMarkerBefore,
      codeMarkerAfter,
      codeFlagDirectWriteViolationDelta: directWriteViolationDelta,
      moduleSha256: m2FreeTypeModuleSha256,
      elapsedNs: (process.hrtime.bigint() - started).toString(),
    };
    process.stderr.write(`KWFEX_M2_FREETYPE_HOST_ACTION profile=up64 ${JSON.stringify(summary)}\n`);
    return packed(status, 0);
  } finally {
    active = null;
  }
}

function sameRealLibIdentity(kernel, memory, cpu) {
  if (!realLibResidentInstance) return false;
  const entry = realLibResidentInstance;
  return entry.kernel === kernel && entry.cpu === cpu &&
    entry.memory === memory && entry.backingBuffer === memory.buffer &&
    entry.moduleSha256 === realLibModuleSha256 &&
    entry.privateMemory.buffer === entry.privateBuffer &&
    entry.privateBuffer.byteLength === entry.privateSnapshot.byteLength;
}

function realLibBodyForDispatch(kernel, memory, cpu) {
  assert.ok(reuseInstance,
    'real library LTO live arm must use the explicit resident-instance mode');
  if (realLibResidentInstance && !sameRealLibIdentity(kernel, memory, cpu)) {
    timedWasmExec(() => realLibResidentInstance.body.exports.kwfex_inline_unbind_tlb());
    realLibResidentInstance = null;
  }
  if (!realLibResidentInstance) {
    const body = instantiateRealLib(kernel, memory);
    timedWasmExec(() => body.exports.kwfex_inline_unbind_tlb());
    const privateMemory = body.exports.memory;
    const privateBuffer = privateMemory.buffer;
    const privateBytes = new Uint8Array(privateBuffer);
    realLibResidentInstance = {
      kernel, cpu, memory, backingBuffer: memory.buffer,
      moduleSha256: realLibModuleSha256, body, dLayout: active.dLayout,
      privateMemory, privateBuffer, privateBytes,
      privateSnapshot: privateBytes.slice(),
    };
    realLibCounters.residentInstanceCreates++;
    return realLibResidentInstance;
  }
  const entry = realLibResidentInstance;
  timedWasmExec(() => entry.body.exports.kwfex_inline_unbind_tlb());
  assert.strictEqual(entry.privateMemory.buffer, entry.privateBuffer,
    'real library resident private memory identity changed');
  entry.privateBytes.set(entry.privateSnapshot);
  // The resident module's layout was attested when it was instantiated.
  // active.dLayout is intentionally unset until this helper returns, so keep
  // the cached attestation instead of replacing it with null on reuse.
  realLibCounters.residentInstanceReuses++;
  return entry;
}

function dispatchRealLib(kernel, memory, cpu, sourceVaValue, outputVaValue,
  byteCountValue, roundsValue, phaseValue) {
  assert.ok(realLibModule, 'real library LTO sentinel arrived without a module');
  assert.equal(active, null, 'real library LTO dispatch reentered a live CPU binding');
  const started = process.hrtime.bigint();
  const byteCount = u32(byteCountValue);
  const rounds = u32(roundsValue);
  const phase = u32(phaseValue);
  const outputVa = address(outputVaValue);
  const phaseNames = { 1: 'warmup', 2: 'measure', 3: 'read_only', 4: 'code_page' };
  assert.ok(phaseNames[phase], `unknown real library LTO phase ${phase}`);
  active = { kernel, memory, backingMemory: memory, cpu, dLayout: null,
    binding: null, outputSha256: null, smcWitness: null,
    wasmExecNs: 0n, instanceSetupNs: 0n, tlbPrebindHostNs: 0n };
  let unbindTlb = null;
  try {
    kernelExport('kwfex_gva_reset_v1', [cpu]);
    active.layout = readLayout(kernel, memory);
    const entry = realLibBodyForDispatch(kernel, memory, cpu);
    active.dLayout = entry.dLayout;
    const body = entry.body;
    unbindTlb = body.exports.kwfex_inline_unbind_tlb;
    body.exports.kwfex_inline_reset_stats();
    assert.equal(prebindCurrentTlb(body), true,
      'real library LTO current-CPU TLB prebind was not valid');
    let codeEntryBefore = null;
    let codeEntryAfter = null;
    let codeBytesBefore = null;
    let codeBytesAfter = null;
    let codeFlagSetBefore = null;
    let codeFlagSetAfter = null;
    let codeDirectWriteHits = null;
    let codeSlowWrites = null;
    let rawCodeSlowPathSignals = null;
    let codePageSliceHits = null;
    let codePageSliceMisses = null;
    let checkedWriteBytes = null;
    let codeDirectWriteHitsBefore = 0n;
    let rawCodeSlowPathSignalsBefore = 0n;
    let codePageSliceHitsBefore = 0n;
    let codePageSliceMissesBefore = 0n;
    let checkedWriteCallsBefore = 0n;
    let checkedWriteBytesBefore = 0n;
    if (phase === 4) {
      const codeFlag = u64(active.layout.code_flag);
      codeBytesBefore = u64(kernel.kwfex_gva_load_u64_v1(cpu, outputVa));
      codeEntryBefore = inspectWriteTlbEntry(memory, outputVa);
      const markedBefore = codeEntryBefore.valid &&
        (codeEntryBefore.tag & codeFlag) !== 0n &&
        (codeEntryBefore.tag & (codeFlag - 1n)) === (outputVa >> 12n);
      codeFlagSetBefore = markedBefore;
      assert.ok(markedBefore,
        `real library no-mutation preflight lacks a live code marker: va=0x${outputVa.toString(16)} ` +
        `slot=${codeEntryBefore.slot} tag=0x${codeEntryBefore.tag.toString(16)} ` +
        `entryHex=${codeEntryBefore.entryHex} tlbValid=${codeEntryBefore.valid}`);
      codeDirectWriteHitsBefore = u64(body.exports.kwfex_inline_stats(1));
      // Emitter stat 3 records a code-page guard signal, including a
      // rejected page-slice attempt. It does not prove a checked store ran.
      rawCodeSlowPathSignalsBefore = u64(body.exports.kwfex_inline_stats(3));
      codePageSliceHitsBefore = u64(body.exports.kwfex_inline_stats(8));
      codePageSliceMissesBefore = u64(body.exports.kwfex_inline_stats(9));
      checkedWriteCallsBefore = u64(kernel.kwfex_gva_write_calls_v1());
      checkedWriteBytesBefore = u64(kernel.kwfex_gva_write_bytes_v1());
    }
    const importsBefore = stats.guestAccessImports;
    const callbacksBefore = stats.tlbBindingCallbacks;
    const queriesBefore = stats.tlbBaseQueries;
    if (phase === 2) active.warmImportKinds = Object.create(null);
    const operationStarted = process.hrtime.bigint();
    let rawStatus;
    try {
      rawStatus = timedWasmExec(() => rounds === 0
        ? body.exports.kwfex_real_lib_lto_probe_write(
          address(outputVaValue), byteCount)
        : body.exports.kwfex_real_lib_lto_run(address(sourceVaValue),
          address(outputVaValue), byteCount, rounds));
    } finally {
      if (unbindTlb) {
        const unbind = unbindTlb;
        unbindTlb = null;
        timedWasmExec(() => unbind());
      }
    }
    const status = rawStatus >>> 0;
    const operationGuestVaImports = stats.guestAccessImports - importsBefore;
    if (phase === 2 && operationGuestVaImports)
      console.error('KWFEX_REAL_LIB_WARM_IMPORTS', profile, JSON.stringify(active.warmImportKinds));
    const operationTlbBindingCallbacks = stats.tlbBindingCallbacks - callbacksBefore;
    const operationTlbBaseQueries = stats.tlbBaseQueries - queriesBefore;
    const requiredPageFault = kernel.kwfex_gva_required_page_fault_v1() >>> 0;
    assert.equal(requiredPageFault, 0,
      `real library LTO ${phaseNames[phase]} unexpectedly requested Linux fault restart`);
    if (phase === 4) {
      const codeFlag = u64(active.layout.code_flag);
      codeBytesAfter = u64(kernel.kwfex_gva_load_u64_v1(cpu, outputVa));
      codeEntryAfter = inspectWriteTlbEntry(memory, outputVa);
      codeDirectWriteHits = u64(body.exports.kwfex_inline_stats(1)) -
        codeDirectWriteHitsBefore;
      rawCodeSlowPathSignals = u64(body.exports.kwfex_inline_stats(3)) -
        rawCodeSlowPathSignalsBefore;
      codePageSliceHits = u64(body.exports.kwfex_inline_stats(8)) -
        codePageSliceHitsBefore;
      codePageSliceMisses = u64(body.exports.kwfex_inline_stats(9)) -
        codePageSliceMissesBefore;
      codeSlowWrites = u64(kernel.kwfex_gva_write_calls_v1()) -
        checkedWriteCallsBefore;
      checkedWriteBytes = u64(kernel.kwfex_gva_write_bytes_v1()) -
        checkedWriteBytesBefore;
      const markedAfter = codeEntryAfter.valid &&
        (codeEntryAfter.tag & codeFlag) !== 0n &&
        (codeEntryAfter.tag & (codeFlag - 1n)) === (outputVa >> 12n);
      codeFlagSetAfter = markedAfter;
      stats.codeFlagWitnesses++;
      stats.writeHits += codeDirectWriteHits;
      stats.codeSlowWrites += codeSlowWrites;
      // This counter represents rejected preflight operations, not the
      // emitter's potentially multiple guard checks within one operation.
      stats.codePreflightRejects++;
      realLibCounters.rawCodeSlowPathSignals += rawCodeSlowPathSignals;
      realLibCounters.codePreflightRejects++;
      if (codeDirectWriteHits !== 0n)
        stats.codeFlagDirectWriteViolations++;
      assert.notEqual(status, 0,
        'real library no-mutation preflight unexpectedly accepted a code-page write');
      assert.equal(codeBytesAfter, codeBytesBefore,
        'real library no-mutation preflight changed code-page bytes');
      assert.ok(markedAfter,
        `real library no-mutation preflight changed the live code marker: va=0x${outputVa.toString(16)} ` +
        `slot=${codeEntryAfter.slot} tag=0x${codeEntryAfter.tag.toString(16)} ` +
        `entryHex=${codeEntryAfter.entryHex} tlbValid=${codeEntryAfter.valid}`);
      assert.equal(codeDirectWriteHits, 0n,
        'real library no-mutation preflight took a direct write hit');
      assert.equal(codeSlowWrites, 0n,
        'real library no-mutation preflight executed a checked write');
      assert.equal(checkedWriteBytes, 0n,
        'real library no-mutation preflight published checked write bytes');
      assert.ok(rawCodeSlowPathSignals >= 1n,
        'real library code-page preflight did not record a code-flag guard signal');
      assert.equal(codePageSliceHits, 0n,
        'real library no-mutation preflight acquired a writable page slice');
      assert.equal(codePageSliceMisses, 1n,
        'real library no-mutation preflight did not fail its page-slice lookup');
    }
    const pageSliceHits = u64(body.exports.kwfex_inline_stats(8));
    const pageSliceMisses = u64(body.exports.kwfex_inline_stats(9));
    realLibCounters.dispatches++;
    if (status === 0) realLibCounters.completed++;
    else realLibCounters.rejected++;
    realLibCounters.guestVaImports += operationGuestVaImports;
    realLibCounters.tlbBindingCallbacks += operationTlbBindingCallbacks;
    realLibCounters.tlbBaseQueries += operationTlbBaseQueries;
    realLibCounters.pageSliceHits += pageSliceHits;
    realLibCounters.pageSliceMisses += pageSliceMisses;
    realLibCounters.wasmExecNs += active.wasmExecNs;
    realLibCounters.dispatchWallNs += process.hrtime.bigint() - started;
    if (status === 0) stats.dispatchCompleted++;
    else stats.statusFailures++;
    const summary = {
      mode: 'd', profile, phase: phaseNames[phase], status,
      completed: status === 0, rounds, bytesPerRound: byteCount,
      outputBytes: status === 0 ? 65536 : 0,
      operationGuestVaImports, operationTlbBindingCallbacks,
      operationTlbBaseQueries,
      pageSliceHits: pageSliceHits.toString(),
      pageSliceMisses: pageSliceMisses.toString(),
      requiredPageFault,
      codePageProof: phase === 4 ? 'no_mutation_preflight' : undefined,
      codeProbeExport: phase === 4
        ? 'kwfex_real_lib_lto_probe_write' : undefined,
      codeFlagSetBefore: codeFlagSetBefore ?? undefined,
      codeFlagSetAfter: codeFlagSetAfter ?? undefined,
      codeBytesBefore: codeBytesBefore?.toString(),
      codeBytesAfter: codeBytesAfter?.toString(),
      codeTagBefore: codeEntryBefore?.tag.toString(),
      codeTagAfter: codeEntryAfter?.tag.toString(),
      codeDirectWriteHits: codeDirectWriteHits?.toString(),
      codeSlowWrites: codeSlowWrites?.toString(),
      rawCodeSlowPathSignals: rawCodeSlowPathSignals?.toString(),
      codePreflightRejects: phase === 4 ? 1 : undefined,
      codePageSliceHits: codePageSliceHits?.toString(),
      codePageSliceMisses: codePageSliceMisses?.toString(),
      checkedWriteBytes: checkedWriteBytes?.toString(),
      operationWasmExecNs: (active.wasmExecNs).toString(),
      operationElapsedNs: (process.hrtime.bigint() - operationStarted).toString(),
      residentInstanceCreates: realLibCounters.residentInstanceCreates,
      residentInstanceReuses: realLibCounters.residentInstanceReuses,
      sourceModuleSha256: realLibModuleSha256,
    };
    process.stderr.write(`KWFEX_LIVE_REAL_LIB_HOST_ACTION profile=${profile} ${JSON.stringify(summary)}\n`);
    process.stderr.write(`KWFEX_LIVE_REAL_LIB_HOST_SUMMARY profile=${profile} ${JSON.stringify({
      dispatches: realLibCounters.dispatches,
      completed: realLibCounters.completed,
      rejected: realLibCounters.rejected,
      residentInstanceCreates: realLibCounters.residentInstanceCreates,
      residentInstanceReuses: realLibCounters.residentInstanceReuses,
      operationGuestVaImports: realLibCounters.guestVaImports,
      operationTlbBindingCallbacks: realLibCounters.tlbBindingCallbacks,
      operationTlbBaseQueries: realLibCounters.tlbBaseQueries,
      pageSliceHits: realLibCounters.pageSliceHits.toString(),
      pageSliceMisses: realLibCounters.pageSliceMisses.toString(),
      rawCodeSlowPathSignals: realLibCounters.rawCodeSlowPathSignals.toString(),
      codePreflightRejects: realLibCounters.codePreflightRejects,
      wasmExecNs: realLibCounters.wasmExecNs.toString(),
      dispatchWallNs: realLibCounters.dispatchWallNs.toString(),
    })}\n`);
    return packed(status, status === 0 ? 65536 : 0);
  } finally {
    if (unbindTlb) {
      const unbind = unbindTlb;
      unbindTlb = null;
      timedWasmExec(() => unbind());
    }
    active = null;
  }
}

function instantiateGenericMit(kernel, memory) {
  assert.ok(genericMitModule,
    'C1 generic MIT module path is not configured');
  assert.equal(mode, 'd', 'C1 generic MIT module requires inline D');
  const importObject = { kwfex_guestva: makeGuestImports() };
  const backing = genericMitMemoryImports.find((item) =>
    `${item.module}.${item.name}` === backingImportName);
  assert.ok(backing, 'C1 generic MIT module lacks the live backing import');
  assert.ok(genericMitMemoryImports.length === 1 ||
    genericMitMemoryImports.length === 2,
  'C1 generic MIT memory imports are outside approved V1.1 layouts');
  assert.equal(backing.memory64, profile === 'up64',
    'C1 generic MIT backing memory width differs from profile');
  assert.equal(backing.shared, active.layout.backing_shared,
    'C1 generic MIT backing memory sharedness differs from live kernel');
  importObject[backing.module] ??= Object.create(null);
  importObject[backing.module][backing.name] = memory;

  let importedPrivateMemory = null;
  if (genericMitMemoryImports.length === 2) {
    const privateImport = genericMitMemoryImports.find((item) => item !== backing);
    assert.ok(privateImport, 'C1 generic MIT private import is ambiguous');
    const asMemoryNumber = (value, label) => {
      const number = Number(value);
      assert.ok(Number.isSafeInteger(number) && number >= 0,
        `${label} exceeds WebAssembly.Memory limits`);
      return number;
    };
    importedPrivateMemory = new WebAssembly.Memory({
      initial: privateImport.memory64 ? privateImport.minimum
        : asMemoryNumber(privateImport.minimum, 'C1 generic private minimum'),
      ...(privateImport.maximum === null ? {} : {
        maximum: privateImport.memory64 ? privateImport.maximum
          : asMemoryNumber(privateImport.maximum, 'C1 generic private maximum'),
      }),
      ...(privateImport.shared ? { shared: true } : {}),
      ...(privateImport.memory64 ? { address: 'i64' } : {}),
    });
    importObject[privateImport.module] ??= Object.create(null);
    importObject[privateImport.module][privateImport.name] = importedPrivateMemory;
  }

  const body = new WebAssembly.Instance(genericMitModule, importObject);
  for (const name of ['kwfex_mit_png_up_u8', 'kwfex_mit_dsp_mix_f32',
    'kwfex_mit_pcm_mix_u16'])
    assert.equal(typeof body.exports[name], 'function',
      `C1 generic MIT export ${name} is missing`);
  assert.ok(body.exports.memory instanceof WebAssembly.Memory,
    'C1 generic MIT module does not expose private memory');
  const info = body.exports.kwfex_inline_layout_info;
  const privateMemIdx = info(0);
  const backingMemIdx = info(1);
  assert.ok((privateMemIdx === 1 && backingMemIdx === 0) ||
    (privateMemIdx === 0 && backingMemIdx === 1),
  'C1 generic MIT memory index order is not approved V1.1');
  assert.equal(info(2), profile === 'up64' ? 1 : 0,
    'C1 generic MIT backing width differs from profile');
  assert.equal(info(3), 12, 'C1 generic MIT page shift mismatch');
  assert.equal(info(4), 16384, 'C1 generic MIT TLB entry count mismatch');
  assert.equal(info(5), active.layout.backing_shared ? 1 : 0,
    'C1 generic MIT sharedness differs from live backing memory');
  assert.equal(backing.index, backingMemIdx,
    'C1 generic MIT backing import index differs from attestation');
  assert.notStrictEqual(body.exports.memory, memory,
    'C1 generic MIT private memory aliases kernel backing memory');
  if (privateMemIdx === 0)
    assert.strictEqual(body.exports.memory, importedPrivateMemory,
      'C1 generic MIT imported-private memory identity mismatch');
  active.dLayout = {
    privateMemIdx,
    backingMemIdx,
    memory64: info(2) === 1,
    shared: info(5) === 1,
  };
  return body;
}

function genericMitIdentityMismatches(kernel, memory, cpu) {
  if (!genericMitResidentInstance) return ['no_resident_instance'];
  const entry = genericMitResidentInstance;
  const mismatches = [];
  if (entry.kernel !== kernel) mismatches.push('kernel');
  if (entry.cpu !== cpu) mismatches.push('cpu');
  if (entry.memory !== memory) mismatches.push('memory');
  if (entry.moduleSha256 !== genericMitModuleSha256)
    mismatches.push('module_sha256');
  if (entry.privateMemory.buffer !== entry.privateBuffer)
    mismatches.push('private_memory_buffer');
  if (entry.privateBuffer.byteLength !== entry.privateSnapshot.byteLength)
    mismatches.push('private_snapshot_length');
  return mismatches;
}

function genericMitBodyForDispatch(kernel, memory, cpu) {
  assert.ok(reuseInstance,
    'C1 generic MIT live arm requires resident instance mode');
  let disposition = 'created';
  if (genericMitResidentInstance) {
    const mismatches = genericMitIdentityMismatches(kernel, memory, cpu);
    if (mismatches.length !== 0) {
      process.stderr.write(`KWFEX_C1_GENERIC_MIT_RESIDENT_REBIND profile=${profile} ` +
        `${JSON.stringify({ reasons: mismatches })}\n`);
      timedWasmExec(() =>
        genericMitResidentInstance.body.exports.kwfex_inline_unbind_tlb());
      genericMitResidentInstance = null;
      disposition = `recreated:${mismatches.join(',')}`;
    } else {
      const entry = genericMitResidentInstance;
      // The imported WebAssembly.Memory object is the binding identity. A
      // memory.buffer is a replaceable view; do not retain that view across
      // dispatches or treat its replacement as a new imported memory.
      disposition = 'reused';
      timedWasmExec(() => entry.body.exports.kwfex_inline_unbind_tlb());
      assert.strictEqual(entry.privateMemory.buffer, entry.privateBuffer,
        'C1 generic MIT resident private memory identity changed');
      entry.privateBytes.set(entry.privateSnapshot);
      genericMitCounters.residentInstanceReuses++;
      genericMitLastDisposition = disposition;
      return entry;
    }
  }
  if (!genericMitResidentInstance) {
    const body = instantiateGenericMit(kernel, memory);
    timedWasmExec(() => body.exports.kwfex_inline_unbind_tlb());
    const privateMemory = body.exports.memory;
    const privateBuffer = privateMemory.buffer;
    const privateBytes = new Uint8Array(privateBuffer);
    genericMitResidentInstance = {
      kernel, cpu, memory,
      moduleSha256: genericMitModuleSha256, body, dLayout: active.dLayout,
      privateMemory, privateBuffer, privateBytes,
      privateSnapshot: privateBytes.slice(),
    };
    genericMitCounters.residentInstanceCreates++;
    genericMitLastDisposition = disposition;
    return genericMitResidentInstance;
  }
  assert.fail('C1 generic MIT resident lifecycle reached an invalid state');
}

function sampleGenericTags(memory, sourceVa, destinationVa) {
  const binding = active.binding;
  if (!binding?.allowed) return { bound: false };
  const layout = active.layout;
  const shift = BigInt(layout.page_shift);
  const entries = BigInt(layout.dtlb_entries);
  const stride = BigInt(layout.tlb_entry_bytes);
  const tag = BigInt(layout.tag_offset);
  const view = new DataView(memory.buffer);
  const missing = (base, va) => {
    let count = 0;
    for (let i = 0n; i < 16n; i++) {
      const vpn = (va >> shift) + i;
      const offset = base + (vpn % entries) * stride + tag;
      if (view.getBigUint64(toIndex(offset, 'generic TLB tag'), true) !== vpn) count++;
    }
    return count;
  };
  return { bound: true, sourceReadMissing: missing(binding.readBase, sourceVa),
    destReadMissing: missing(binding.readBase, destinationVa),
    destWriteMissing: missing(binding.writeBase, destinationVa) };
}

function dispatchGenericMit(kernel, memory, cpu, sourceVaValue,
  destinationVaValue, countValue, roundsValue, actionValue) {
  assert.ok(genericMitModule,
    'C1 generic MIT sentinel arrived without a module path');
  assert.equal(active, null,
    'C1 generic MIT dispatch reentered a live CPU binding');
  const sourceVa = address(sourceVaValue);
  const destinationVa = address(destinationVaValue);
  const count = u32(countValue);
  const rounds = u32(roundsValue);
  const packedAction = address(actionValue);
  const kernelId = Number(packedAction & 0xffn);
  const phaseId = Number((packedAction >> 8n) & 0xffn);
  const names = { 1: 'u8', 2: 'f32', 3: 'u16' };
  const phaseNames = { 1: 'warmup', 2: 'measure', 3: 'read_only', 4: 'code_page' };
  assert.ok(names[kernelId], `unknown C1 generic MIT kernel ${kernelId}`);
  assert.ok(phaseNames[phaseId], `unknown C1 generic MIT phase ${phaseId}`);
  const expectedCount = phaseId === 3 ? 32 : phaseId === 4 ? 1
    : kernelId === 1 ? 65536 : kernelId === 2 ? 16384 : 32768;
  assert.equal(count, expectedCount,
    `C1 generic MIT ${names[kernelId]} element count mismatch`);
  assert.equal(rounds, phaseId === 2 ? 64 : 1,
    `C1 generic MIT ${phaseNames[phaseId]} rounds mismatch`);

  const started = process.hrtime.bigint();
  active = { kernel, memory, backingMemory: memory, cpu, dLayout: null,
    binding: null, outputSha256: null, smcWitness: null,
    wasmExecNs: 0n, instanceSetupNs: 0n, tlbPrebindHostNs: 0n };
  let unbindTlb = null;
  try {
    kernelExport('kwfex_gva_reset_v1', [cpu]);
    active.layout = readLayout(kernel, memory);
    const entry = genericMitBodyForDispatch(kernel, memory, cpu);
    active.dLayout = entry.dLayout;
    const body = entry.body;
    unbindTlb = body.exports.kwfex_inline_unbind_tlb;
    body.exports.kwfex_inline_reset_stats();
    assert.equal(prebindCurrentTlb(body), true,
      'C1 generic MIT current-CPU TLB prebind was not valid');

    let codeEntryBefore = null;
    let codeBytesBefore = null;
    let codeBytesAfter = null;
    let codeMarkerBefore = null;
    let codeWritesBefore = 0n;
    let rawCodeSlowPathSignalsBefore = 0n;
    let checkedWriteCallsBefore = 0n;
    let checkedWriteBytesBefore = 0n;
    let codeDirectWriteDelta = null;
    let codeSlowWriteDelta = null;
    let rawCodeSlowPathSignalDelta = null;
    let checkedWriteBytesDelta = null;
    const codeBytesVa = destinationVa > 0n ? destinationVa - 1n : destinationVa;
    if (phaseId === 4) {
      // Match dispatchC11Atomics: a read-only access refreshes the live
      // current-CPU translation before inspecting the write-TLB code marker.
      // It does not write or alter the code page.
      codeBytesBefore = u64(kernel.kwfex_gva_load_u64_v1(cpu, codeBytesVa));
      codeEntryBefore = inspectWriteTlbEntry(memory, destinationVa);
      const codeFlag = u64(active.layout.code_flag);
      codeMarkerBefore = codeEntryBefore.valid &&
        (codeEntryBefore.tag & codeFlag) !== 0n &&
        (codeEntryBefore.tag & (codeFlag - 1n)) === (destinationVa >> 12n);
      assert.ok(codeMarkerBefore,
      `C1 generic MIT code probe lacks live code marker: va=0x${destinationVa.toString(16)} ` +
        `slot=${codeEntryBefore.slot} tag=0x${codeEntryBefore.tag.toString(16)} ` +
        `entryHex=${codeEntryBefore.entryHex} tlbValid=${codeEntryBefore.valid}`);
      codeWritesBefore = u64(body.exports.kwfex_inline_stats(1));
      // Keep the emitter guard signal distinct from actual checked GuestVA
      // write callbacks and committed bytes.
      rawCodeSlowPathSignalsBefore = u64(body.exports.kwfex_inline_stats(3));
      checkedWriteCallsBefore = u64(kernel.kwfex_gva_write_calls_v1());
      checkedWriteBytesBefore = u64(kernel.kwfex_gva_write_bytes_v1());
    }
    const importsBefore = stats.guestAccessImports;
    const callbacksBefore = stats.tlbBindingCallbacks;
    const queriesBefore = stats.tlbBaseQueries;
    let status = 0;
    const runOne = () => {
      const fn = kernelId === 1 ? body.exports.kwfex_mit_png_up_u8
        : kernelId === 2 ? body.exports.kwfex_mit_dsp_mix_f32
          : body.exports.kwfex_mit_pcm_mix_u16;
      if (kernelId === 2)
        fn(destinationVa, sourceVa, count, 0.625, 0.375);
      else fn(destinationVa, sourceVa, count);
    };
    let entryTrace;
    try {
      if (phaseId === 2) {
        active.warmImportKinds = Object.create(null);
        active.firstMiss = { before: null,
          sample: () => sampleGenericTags(memory, sourceVa, destinationVa) };
        timedWasmExec(runOne);
        const firstImports = stats.guestAccessImports - importsBefore;
        const firstCallbacks = stats.tlbBindingCallbacks - callbacksBefore;
        if (firstImports || firstCallbacks) {
          entryTrace = { firstImports, firstCallbacks,
            firstQueries: stats.tlbBaseQueries - queriesBefore,
            firstMisses: u64(body.exports.kwfex_inline_stats(9)).toString(),
            firstKinds: { ...active.warmImportKinds } };
          // The emitter drops its bound flag on a checked slow access.
          // Revalidate the CPU and both bases once at the export boundary,
          // never inside a partial operation or across a pending fault.
          assert.equal(kernel.kwfex_gva_required_page_fault_v1() >>> 0, 0);
          assert.equal(prebindCurrentTlb(body), true, 'invalid TLB rebind after first pass');
        }
        timedWasmExec(() => {
          for (let round = 1; round < rounds; ++round) runOne();
        });
      } else {
        timedWasmExec(runOne);
      }
    } catch (error) {
      if (!(error instanceof WebAssembly.RuntimeError)) throw error;
      status = 1;
    } finally {
      if (unbindTlb) {
        const unbind = unbindTlb;
        unbindTlb = null;
        timedWasmExec(() => unbind());
      }
    }
    const operationGuestVaImports = stats.guestAccessImports - importsBefore;
    const operationTlbBindingCallbacks = stats.tlbBindingCallbacks - callbacksBefore;
    const operationTlbBaseQueries = stats.tlbBaseQueries - queriesBefore;
    const requiredPageFault = kernel.kwfex_gva_required_page_fault_v1() >>> 0;
    const faultAddress = requiredPageFault
      ? u64(kernel.kwfex_gva_last_fault_addr_v1()) : 0n;
    const faultAccess = requiredPageFault
      ? kernel.kwfex_gva_last_fault_access_v1() >>> 0 : 0;
    if (phaseId <= 2)
      assert.equal(requiredPageFault, 0,
        `C1 generic MIT ${phaseNames[phaseId]} unexpectedly faulted`);
    if (phaseId === 3) {
      assert.equal(requiredPageFault, 1,
        'C1 generic MIT read-only probe did not request Linux fault restart');
      assert.equal(faultAccess, 1,
        'C1 generic MIT read-only probe fault direction was not write');
      assert.ok(faultAddress >= destinationVa && faultAddress < destinationVa + 32n,
        'C1 generic MIT read-only probe faulted outside its output span');
      status = 1;
    }
    if (phaseId === 4)
      assert.equal(requiredPageFault, 0,
        'C1 generic MIT code-marked write requested a Linux page fault');
    const pageSliceHits = u64(body.exports.kwfex_inline_stats(8));
    const pageSliceMisses = u64(body.exports.kwfex_inline_stats(9));
    if (phaseId === 2 && (operationGuestVaImports || operationTlbBindingCallbacks ||
        operationTlbBaseQueries || pageSliceMisses)) {
      console.error('KWFEX_MIT_ENTRY_TRACE ' + JSON.stringify({
        profile, kernel: names[kernelId], beforeFirstCheckedAccess: active.firstMiss.before,
        firstRoundRebound: !!entryTrace, firstRound: entryTrace ?? null,
        total: { operationGuestVaImports, operationTlbBindingCallbacks, operationTlbBaseQueries,
          pageSliceMisses: pageSliceMisses.toString(), importKinds: active.warmImportKinds },
      }));
    }
    let codeEntryAfter = null;
    let codeMarkerAfter = null;
    if (phaseId === 4) {
      const codeFlag = u64(active.layout.code_flag);
      codeBytesAfter = u64(
        kernel.kwfex_gva_load_u64_v1(cpu, codeBytesVa));
      codeEntryAfter = inspectWriteTlbEntry(memory, destinationVa);
      codeDirectWriteDelta = u64(body.exports.kwfex_inline_stats(1)) -
        codeWritesBefore;
      rawCodeSlowPathSignalDelta = u64(body.exports.kwfex_inline_stats(3)) -
        rawCodeSlowPathSignalsBefore;
      codeSlowWriteDelta = u64(kernel.kwfex_gva_write_calls_v1()) -
        checkedWriteCallsBefore;
      checkedWriteBytesDelta = u64(kernel.kwfex_gva_write_bytes_v1()) -
        checkedWriteBytesBefore;
      codeMarkerAfter = codeEntryAfter.valid &&
        (codeEntryAfter.tag & codeFlag) !== 0n &&
        (codeEntryAfter.tag & (codeFlag - 1n)) === (destinationVa >> 12n);
      stats.codeFlagWitnesses++;
      stats.writeHits += codeDirectWriteDelta;
      stats.codeSlowWrites += codeSlowWriteDelta;
      if (codeSlowWriteDelta > 0n) stats.codeSlowWriteWitnesses++;
      if (codeDirectWriteDelta !== 0n)
        stats.codeFlagDirectWriteViolations++;
      genericMitCounters.codeSlowWrites += codeSlowWriteDelta;
      genericMitCounters.rawCodeSlowPathSignals += rawCodeSlowPathSignalDelta;
      genericMitCounters.checkedWriteBytes += checkedWriteBytesDelta;
      genericMitCounters.codeDirectWriteHits += codeDirectWriteDelta;
      assert.equal(status, 0,
        'C1 generic ordinary code-page write did not complete');
      assert.notEqual(codeBytesAfter, codeBytesBefore,
        'C1 generic ordinary code-page write did not change the target byte');
      assert.equal(codeSlowWriteDelta, 1n,
        'C1 generic code-page first store did not use exactly one checked SMC slow write');
      assert.ok(rawCodeSlowPathSignalDelta >= 1n,
        'C1 generic code-page first store did not record a page-slice guard signal');
      assert.equal(checkedWriteBytesDelta, 1n,
        'C1 generic code-page first store did not commit exactly one byte');
      assert.equal(codeDirectWriteDelta, 0n,
        'C1 generic code-marked first store took a direct inline hit');
      assert.equal(stats.codeFlagDirectWriteViolations, 0,
        'C1 generic code-marked first store violated direct-write prevention');
    }
    genericMitCounters.dispatches++;
    if (status === 0) genericMitCounters.completed++;
    else genericMitCounters.rejected++;
    genericMitCounters.guestVaImports += operationGuestVaImports;
    genericMitCounters.tlbBindingCallbacks += operationTlbBindingCallbacks;
    genericMitCounters.tlbBaseQueries += operationTlbBaseQueries;
    genericMitCounters.pageSliceHits += pageSliceHits;
    genericMitCounters.pageSliceMisses += pageSliceMisses;
    genericMitCounters.wasmExecNs += active.wasmExecNs;
    genericMitCounters.dispatchWallNs += process.hrtime.bigint() - started;
    if (status === 0) stats.dispatchCompleted++;
    else stats.statusFailures++;
    const summary = {
      mode: 'd', profile, kernel: names[kernelId], phase: phaseNames[phaseId],
      status, completed: status === 0, count, rounds,
      outputBytes: status === 0
        ? (phaseId === 4 ? count : 65536) : 0,
      operationGuestVaImports, operationTlbBindingCallbacks,
      operationTlbBaseQueries, pageSliceHits: pageSliceHits.toString(),
      pageSliceMisses: pageSliceMisses.toString(), requiredPageFault,
      faultAddress: faultAddress.toString(), faultAccess,
      destinationVa: destinationVa.toString(),
      codeFlagSet: codeMarkerBefore ?? undefined,
      codePageProof: phaseId === 4
        ? 'ordinary_c1_checked_slow_write_then_guest_reexecution' : undefined,
      codeWriteExport: phaseId === 4
        ? 'kwfex_mit_png_up_u8' : undefined,
      codeBytesVa: phaseId === 4 ? codeBytesVa.toString() : undefined,
      codeBytesBefore: codeBytesBefore?.toString(),
      codeBytesAfter: codeBytesAfter?.toString(),
      codeDirectWriteHits: codeDirectWriteDelta?.toString(),
      codeSlowWrites: codeSlowWriteDelta?.toString(),
      rawCodeSlowPathSignals: rawCodeSlowPathSignalDelta?.toString(),
      checkedWriteBytes: checkedWriteBytesDelta?.toString(),
      codeMarkerAfter,
      codeTagBefore: codeEntryBefore?.tag.toString(),
      codeTagAfter: codeEntryAfter?.tag.toString(),
      operationWasmExecNs: active.wasmExecNs.toString(),
      residentInstanceCreates: genericMitCounters.residentInstanceCreates,
      residentInstanceReuses: genericMitCounters.residentInstanceReuses,
      residentInstanceDisposition: genericMitLastDisposition,
      sourceModuleSha256: genericMitModuleSha256,
    };
    process.stderr.write(`KWFEX_LIVE_C1_GENERIC_MIT_HOST_ACTION profile=${profile} ${JSON.stringify(summary)}\n`);
    process.stderr.write(`KWFEX_LIVE_C1_GENERIC_MIT_HOST_SUMMARY profile=${profile} ${JSON.stringify({
      dispatches: genericMitCounters.dispatches,
      completed: genericMitCounters.completed,
      rejected: genericMitCounters.rejected,
      residentInstanceCreates: genericMitCounters.residentInstanceCreates,
      residentInstanceReuses: genericMitCounters.residentInstanceReuses,
      operationGuestVaImports: genericMitCounters.guestVaImports,
      operationTlbBindingCallbacks: genericMitCounters.tlbBindingCallbacks,
      operationTlbBaseQueries: genericMitCounters.tlbBaseQueries,
      pageSliceHits: genericMitCounters.pageSliceHits.toString(),
      pageSliceMisses: genericMitCounters.pageSliceMisses.toString(),
      codeSlowWrites: genericMitCounters.codeSlowWrites.toString(),
      rawCodeSlowPathSignals: genericMitCounters.rawCodeSlowPathSignals.toString(),
      checkedWriteBytes: genericMitCounters.checkedWriteBytes.toString(),
      codeDirectWriteHits: genericMitCounters.codeDirectWriteHits.toString(),
      wasmExecNs: genericMitCounters.wasmExecNs.toString(),
      dispatchWallNs: genericMitCounters.dispatchWallNs.toString(),
    })}\n`);
    return packed(status, status === 0
      ? (phaseId === 4 ? count : 65536) : 0);
  } finally {
    if (unbindTlb) {
      const unbind = unbindTlb;
      unbindTlb = null;
      timedWasmExec(() => unbind());
    }
    active = null;
  }
}

function instantiateC1Atomics(kernel, memory) {
  assert.ok(atomicModule, 'C1 atomics module path is not configured');
  const importObject = { kwfex_guestva: makeGuestImports() };
  const backing = atomicMemoryImports.find((item) =>
    `${item.module}.${item.name}` === backingImportName);
  assert.ok(backing, 'C1 atomics module lacks the live kernel backing import');
  assert.equal(backing.memory64, profile === 'up64',
    'C1 atomics backing width differs from live kernel profile');
  assert.equal(backing.shared, active.layout.backing_shared,
    'C1 atomics backing sharedness differs from live kernel');
  importObject[backing.module] ??= Object.create(null);
  importObject[backing.module][backing.name] = memory;
  let privateMemory = null;
  if (atomicMemoryImports.length === 2) {
    const privateImport = atomicMemoryImports.find((item) => item !== backing);
    assert.ok(privateImport, 'C1 atomics private-memory import is ambiguous');
    const asMemoryNumber = (value, label) => {
      const number = Number(value);
      assert.ok(Number.isSafeInteger(number) && number >= 0,
        `${label} exceeds WebAssembly.Memory limits`);
      return number;
    };
    privateMemory = new WebAssembly.Memory({
      initial: privateImport.memory64 ? privateImport.minimum
        : asMemoryNumber(privateImport.minimum, 'C1 private minimum'),
      ...(privateImport.maximum === null ? {} : {
        maximum: privateImport.memory64 ? privateImport.maximum
          : asMemoryNumber(privateImport.maximum, 'C1 private maximum'),
      }),
      ...(privateImport.shared ? { shared: true } : {}),
      ...(privateImport.memory64 ? { address: 'i64' } : {}),
    });
    importObject[privateImport.module] ??= Object.create(null);
    importObject[privateImport.module][privateImport.name] = privateMemory;
  }
  const body = new WebAssembly.Instance(atomicModule, importObject);
  assert.ok(body.exports.memory instanceof WebAssembly.Memory,
    'C1 atomics module does not expose private memory');
  assert.notStrictEqual(body.exports.memory, memory,
    'C1 atomics private memory aliases kernel backing memory');
  const info = body.exports.kwfex_inline_layout_info;
  const privateMemIdx = info(0);
  const backingMemIdx = info(1);
  assert.ok((privateMemIdx === 1 && backingMemIdx === 0) ||
    (privateMemIdx === 0 && backingMemIdx === 1),
  'C1 atomics memory index order is not an approved V1.1 layout');
  assert.equal(info(2), profile === 'up64' ? 1 : 0,
    'C1 atomics inline layout width differs from profile');
  assert.equal(info(3), 12, 'C1 atomics page shift mismatch');
  assert.equal(info(4), 16384, 'C1 atomics TLB entry count mismatch');
  assert.equal(info(5), active.layout.backing_shared ? 1 : 0,
    'C1 atomics layout sharedness differs from live kernel');
  assert.equal(backing.index, backingMemIdx,
    'C1 atomics backing-memory import index differs from layout attestation');
  if (privateMemIdx === 0)
    assert.strictEqual(body.exports.memory, privateMemory,
      'C1 atomics imported-private memory identity mismatch');
  active.dLayout = {
    privateMemIdx,
    backingMemIdx,
    memory64: info(2) === 1,
    shared: info(5) === 1,
  };
  return body;
}

function atomicExport(exports, name, width) {
  const fn = exports[`kwfex_guestva_atomic_${name}_u${width}`];
  assert.equal(typeof fn, 'function', `C1 atomics export missing ${name} u${width}`);
  return fn;
}

function atomicGuestVa(value) {
  const va = address(value);
  // GuestVA is a u64/i64 wire argument in both C1 modules. UP32 only narrows
  // the backing-memory index, not this guest virtual address argument.
  if (profile === 'up64') return va;
  assert.ok(va <= 0xffffffffn,
    `UP32 C1 atomic GuestVA 0x${va.toString(16)} is outside the test mapping range`);
  return va;
}

function expectAtomicTrap(call, label) {
  let caught = null;
  try {
    call();
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof WebAssembly.RuntimeError,
    `${label}: expected a WebAssembly runtime trap, got ${caught?.name ?? 'no exception'}`);
  return caught;
}

function dispatchC11Atomics(kernel, memory, cpu, dataVaValue, resultVaValue,
  actionValue, probeVaValue) {
  assert.ok(atomicModule, 'C1 atomics sentinel arrived without a module path');
  assert.equal(active, null, 'C1 atomics dispatch reentered a live CPU binding');
  const action = u32(actionValue);
  const dataVa = address(dataVaValue);
  const resultVa = address(resultVaValue);
  const probeVa = address(probeVaValue);
  const probeGuestVa = atomicGuestVa(probeVa);
  active = { kernel, memory, backingMemory: memory, cpu, dLayout: null,
    binding: null, smcWitness: null, outputSha256: null,
    wasmExecNs: 0n, tlbPrebindHostNs: 0n };
  let unbindTlb = null;
  try {
    kernelExport('kwfex_gva_reset_v1', [cpu]);
    active.layout = readLayout(kernel, memory);
    const body = instantiateC1Atomics(kernel, memory);
    unbindTlb = body.exports.kwfex_inline_unbind_tlb;
    body.exports.kwfex_inline_reset_stats();
    assert.equal(prebindCurrentTlb(body), true,
      'C1 atomics current-CPU TLB prebind was not valid');

    const resultValues = [];
    let detail;
    if (action === 0) {
      const load32 = atomicExport(body.exports, 'load', 32);
      const store32 = atomicExport(body.exports, 'store', 32);
      const load64 = atomicExport(body.exports, 'load', 64);
      const store64 = atomicExport(body.exports, 'store', 64);
      const va32 = atomicGuestVa(dataVa + 0x100n);
      const va64 = atomicGuestVa(dataVa + 0x108n);
      const warmImportsBefore = stats.guestAccessImports;
      const warmCallbacksBefore = stats.tlbBindingCallbacks;
      store32(va32, 10);
      assert.equal(Number(BigInt.asUintN(32, BigInt(load32(va32)))), 10);
      store64(va64, 0x1_0000_0000n);
      assert.equal(BigInt.asUintN(64, load64(va64)), 0x1_0000_0000n);
      const prewarmGuestVaImports = stats.guestAccessImports - warmImportsBefore;
      const prewarmTlbCallbacks = stats.tlbBindingCallbacks - warmCallbacksBefore;

      // The warm-up can legitimately take checked fills and unbind the D
      // module. Reset only the Wasm counters, then attest and bind the same
      // live CPU again before measuring the full atomic operation set.
      body.exports.kwfex_inline_reset_stats();
      assert.equal(prebindCurrentTlb(body), true,
        'C1 atomics warm-pass TLB rebind was not valid');
      const importsBefore = stats.guestAccessImports;
      const callbacksBefore = stats.tlbBindingCallbacks;
      const baseQueriesBefore = stats.tlbBaseQueries;
      const asU32 = (value) => Number(BigInt.asUintN(32, BigInt(value)));
      const asU64 = (value) => BigInt.asUintN(64, value);
      const call32 = (name, ...args) => asU32(
        atomicExport(body.exports, name, 32)(va32, ...args));
      const call64 = (name, ...args) => asU64(
        atomicExport(body.exports, name, 64)(va64, ...args));
      atomicExport(body.exports, 'store', 32)(va32, 10);
      resultValues.push(BigInt(call32('load')));
      resultValues.push(BigInt(call32('rmw_add', 5)));
      resultValues.push(BigInt(call32('load')));
      resultValues.push(BigInt(call32('rmw_sub', 3)));
      resultValues.push(BigInt(call32('rmw_or', 0x80)));
      resultValues.push(BigInt(call32('rmw_and', 0x7f)));
      resultValues.push(BigInt(call32('rmw_xor', 3)));
      resultValues.push(BigInt(call32('rmw_xchg', 0xa5)));
      resultValues.push(BigInt(call32('load')));
      resultValues.push(BigInt(call32('cmpxchg', 0x77, 0x99)));
      resultValues.push(BigInt(call32('load')));
      resultValues.push(BigInt(call32('cmpxchg', 0xa5, 0x1234)));
      resultValues.push(BigInt(call32('load')));
      atomicExport(body.exports, 'store', 64)(va64, 0x1_0000_0000n);
      resultValues.push(call64('load'));
      resultValues.push(call64('rmw_add', 5n));
      resultValues.push(call64('load'));
      resultValues.push(call64('rmw_sub', 2n));
      resultValues.push(call64('load'));
      resultValues.push(call64('rmw_or', 0x100n));
      resultValues.push(call64('rmw_and', 0x1_0000_00ffn));
      resultValues.push(call64('rmw_xor', 3n));
      resultValues.push(call64('rmw_xchg', 0xdeadbeefcafebaben));
      resultValues.push(call64('load'));
      resultValues.push(call64('cmpxchg', 1n, 2n));
      resultValues.push(call64('load'));
      resultValues.push(call64('cmpxchg', 0xdeadbeefcafebaben,
        0x123456789abcdef0n));
      resultValues.push(call64('load'));
      const operationGuestVaImports = stats.guestAccessImports - importsBefore;
      const operationTlbCallbacks = stats.tlbBindingCallbacks - callbacksBefore;
      const operationTlbBaseQueries = stats.tlbBaseQueries - baseQueriesBefore;
      assert.equal(operationGuestVaImports, 0,
        'warm C1 atomics invoked a GuestVA translation import');
      assert.equal(operationTlbCallbacks, 0,
        'warm C1 atomics invoked a TLB binding callback');
      assert.equal(operationTlbBaseQueries, 0,
        'warm C1 atomics queried the TLB base through imports');
      const expected = [
        10n, 10n, 15n, 15n, 12n, 0x8cn, 0x0cn, 0x0fn, 0xa5n,
        0xa5n, 0xa5n, 0xa5n, 0x1234n,
        0x1_0000_0000n, 0x1_0000_0000n, 0x1_0000_0005n,
        0x1_0000_0005n, 0x1_0000_0003n, 0x1_0000_0003n,
        0x1_0000_0103n, 0x1_0000_0003n, 0x1_0000_0000n,
        0xdeadbeefcafebaben, 0xdeadbeefcafebaben,
        0xdeadbeefcafebaben, 0xdeadbeefcafebaben,
        0x123456789abcdef0n,
      ];
      assert.deepEqual(resultValues, expected,
        'C1 C11 atomic old-value sequence differs from exact expected values');
      const inlineStats = collectInlineStats(body.exports);
      assert.ok(BigInt(inlineStats.read_hits) > 0n &&
        BigInt(inlineStats.write_hits) > 0n,
      'C1 atomic warm pass did not hit both live inline TLB paths');
      assert.equal(kernel.kwfex_gva_required_page_fault_v1() >>> 0, 0,
        'C1 atomic positive pass requested a Linux page fault');
      for (let i = 0; i < resultValues.length; i++) {
        const stored = kernel.kwfex_gva_store_u64_v1(cpu,
          resultVa + BigInt(i * 8), resultValues[i]);
        assert.equal(stored >>> 0, 0,
          `C1 atomic result record write failed at index ${i}`);
      }
      detail = {
        action: 'positive', operationCount: 18, wasmCalls: 29,
        resultCount: resultValues.length,
        prewarmGuestVaImports, prewarmTlbCallbacks,
        operationGuestVaImports, operationTlbCallbacks, operationTlbBaseQueries,
        readHits: inlineStats.read_hits, writeHits: inlineStats.write_hits,
        slowFills: inlineStats.slow_fills,
        pageSliceHits: inlineStats.page_slice_hits,
        pageSliceMisses: inlineStats.page_slice_misses,
        resultValues: resultValues.map((value) => value.toString()),
      };
    } else if (action === 1) {
      const alignedVa = probeVa - 1n;
      const before = Number(kernel.kwfex_gva_load_u32_v1(cpu, alignedVa)) >>> 0;
      expectAtomicTrap(() => atomicExport(body.exports, 'store', 32)(
        probeGuestVa, 0xffffffff), 'misaligned C1 u32 store');
      const after = Number(kernel.kwfex_gva_load_u32_v1(cpu, alignedVa)) >>> 0;
      assert.equal(after, before, 'misaligned C1 atomic changed guest bytes');
      detail = { action: 'misaligned', trapped: true, bytesMutated: 0 };
    } else if (action === 2) {
      expectAtomicTrap(() => atomicExport(body.exports, 'rmw_add', 32)(
        probeGuestVa, 1), 'read-only C1 u32 atomic add');
      const requiredPageFault = kernel.kwfex_gva_required_page_fault_v1() >>> 0;
      const faultAddress = requiredPageFault
        ? u64(kernel.kwfex_gva_last_fault_addr_v1()) : 0n;
      const faultAccess = requiredPageFault
        ? kernel.kwfex_gva_last_fault_access_v1() >>> 0 : 0;
      detail = { action: 'read_only', trapped: true, requiredPageFault,
        faultAddress: faultAddress.toString(), faultAccess,
        bytesMutated: 0 };
    } else if (action === 3) {
      const codeFlag = BigInt(active.layout.code_flag);
      // The guest wrote this RWX page and then executed it before dispatch,
      // which lets kwemu's decode path mark the existing write-TLB entry.
      // Do not prime it with copy_to_v1 here: a checked write into the decoded
      // 64-byte chunk is an SMC event and may correctly retire the marker,
      // even when the copied bytes are unchanged.
      const before = u64(kernel.kwfex_gva_load_u64_v1(cpu, probeVa));
      const writeEntryBefore = inspectWriteTlbEntry(memory, probeVa);
      const tagBefore = writeEntryBefore.tag;
      const codePageTagMatches = (tagBefore & codeFlag) !== 0n &&
        (tagBefore & (codeFlag - 1n)) === (probeVa >> 12n);
      assert.ok(codePageTagMatches,
        `executed C1 atomics code page is not marked in the live TLB: ` +
        `va=0x${probeVa.toString(16)} slot=${writeEntryBefore.slot.toString()} ` +
        `tag=0x${tagBefore.toString(16).padStart(16, '0')} ` +
        `entryHex=${writeEntryBefore.entryHex} tlbValid=${writeEntryBefore.valid}`);
      const writesBefore = u64(body.exports.kwfex_inline_stats(1));
      expectAtomicTrap(() => atomicExport(body.exports, 'rmw_add', 64)(
        probeGuestVa, 1n), 'code-marked C1 u64 atomic add');
      const requiredPageFault = kernel.kwfex_gva_required_page_fault_v1() >>> 0;
      assert.equal(requiredPageFault, 0,
        'code-marked C1 atomic unexpectedly requested a Linux page fault');
      const writesAfter = u64(body.exports.kwfex_inline_stats(1));
      const after = u64(kernel.kwfex_gva_load_u64_v1(cpu, probeVa));
      const tagAfter = readWriteTlbTag(memory, probeVa);
      assert.equal(after, before, 'code-marked C1 atomic changed guest bytes');
      assert.equal(writesAfter, writesBefore,
        'code-marked C1 atomic took a direct inline write hit');
      assert.ok((tagAfter & codeFlag) !== 0n &&
        (tagAfter & (codeFlag - 1n)) === (probeVa >> 12n),
      'code-marked C1 atomic cleared the live code marker');
      detail = { action: 'code_flag', trapped: true, codeFlagSet: true,
        directWriteHits: '0', bytesMutated: 0, codeFlagViolations: 0 };
    } else if (action === 4) {
      expectAtomicTrap(() => atomicExport(body.exports, 'load', 32)(probeGuestVa),
        'unmapped C1 u32 atomic load');
      const requiredPageFault = kernel.kwfex_gva_required_page_fault_v1() >>> 0;
      const faultAddress = requiredPageFault
        ? u64(kernel.kwfex_gva_last_fault_addr_v1()) : 0n;
      const faultAccess = requiredPageFault
        ? kernel.kwfex_gva_last_fault_access_v1() >>> 0 : 0;
      detail = { action: 'unmapped', trapped: true, requiredPageFault,
        faultAddress: faultAddress.toString(), faultAccess, bytesMutated: 0 };
    } else {
      throw new Error(`unknown C1 atomics live action ${action}`);
    }
    stats.dispatchCompleted++;
    process.stderr.write(`KWFEX_LIVE_C11_ATOMICS_HOST_ACTION profile=${profile} ${JSON.stringify({
      moduleSha256: atomicModuleSha256, ...detail,
    })}\n`);
    return packed(0, action === 0 ? resultValues.length * 8 : 0);
  } finally {
    if (unbindTlb) timedWasmExec(() => unbindTlb());
    active = null;
  }
}

function dispatchGroupE(kernel, memory, cpu, dstVaValue, fillValue,
  wordCount, rounds) {
  assert.ok(groupEModule, 'Group E sentinel arrived without a module path');
  assert.equal(active, null, 'Group E dispatch reentered a live CPU binding');
  const started = process.hrtime.bigint();
  active = {
    kernel, memory, backingMemory: memory, cpu, dLayout: null,
    binding: null, outputSha256: null, smcWitness: null,
    wasmExecNs: 0n, instanceSetupNs: 0n, tlbPrebindHostNs: 0n,
  };
  let unbindTlb = null;
  try {
    kernelExport('kwfex_gva_reset_v1', [cpu]);
    active.layout = readLayout(kernel, memory);
    const groupEBody = instantiateGroupE(kernel, memory);
    if (mode === 'd') {
      unbindTlb = groupEBody.exports.kwfex_inline_unbind_tlb;
      // reset_stats also clears the emitter's cached TLB bases/bound flag.
      // Reset first, then bind the live CPU TLB immediately before the op.
      groupEBody.exports.kwfex_inline_reset_stats();
      prebindCurrentTlb(groupEBody);
    }
    const importsBefore = stats.guestAccessImports;
    const bindingCallbacksBefore = stats.tlbBindingCallbacks;
    const baseQueriesBefore = stats.tlbBaseQueries;
    const wasmBeforeCall = active.wasmExecNs;
    let status;
    let operationWasmExecNs;
    try {
      status = timedWasmExec(() => groupEBody.exports.kwfex_group_e_fill_u32(
        address(dstVaValue), u32(fillValue), u32(wordCount), u32(rounds))) >>> 0;
      operationWasmExecNs = active.wasmExecNs - wasmBeforeCall;
    } finally {
      // The binding is dispatch-scoped even if an import throws or the Wasm
      // operation rejects its preflight.
      if (unbindTlb) {
        const unbind = unbindTlb;
        unbindTlb = null;
        timedWasmExec(() => unbind());
      }
    }
    const operationGuestVaImports = stats.guestAccessImports - importsBefore;
    const operationTlbBindingCallbacks =
      stats.tlbBindingCallbacks - bindingCallbacksBefore;
    const operationTlbBaseQueries = stats.tlbBaseQueries - baseQueriesBefore;
    const requiredPageFault = kernel.kwfex_gva_required_page_fault_v1() >>> 0;
    assert.equal(requiredPageFault, 0,
      'Group E dispatch unexpectedly requested a Linux page-fault restart');
    const inlineStats = mode === 'd' ? {
      pageSliceHits: u64(groupEBody.exports.kwfex_inline_stats(8)).toString(),
      pageSliceMisses: u64(groupEBody.exports.kwfex_inline_stats(9)).toString(),
    } : { pageSliceHits: '0', pageSliceMisses: '0' };
    if (status === 0) stats.dispatchCompleted++;
    else stats.statusFailures++;
    const pageSliceHits = BigInt(inlineStats.pageSliceHits);
    const summary = {
      mode, profile, status, completed: status === 0,
      bytesPerRound: 65536, rounds: u32(rounds),
      pageSliceHits: inlineStats.pageSliceHits,
      pageSliceHitsPerRound: u32(rounds) === 0 ? 0 :
        Number(pageSliceHits) / u32(rounds),
      pageSliceMisses: inlineStats.pageSliceMisses,
      operationGuestVaImports,
      operationTlbBindingCallbacks,
      operationTlbBaseQueries,
      operationWasmExecNs: operationWasmExecNs.toString(),
      dispatchWasmExecNs: active.wasmExecNs.toString(),
      dispatchWallNs: (process.hrtime.bigint() - started).toString(),
      maxSpanPages: 16,
    };
    process.stderr.write(`KWFEX_GROUP_E_HOST_SUMMARY mode=${mode} profile=${profile} ${JSON.stringify(summary)}\n`);
    return packed(status, status === 0 ? 65536 : 0);
  } finally {
    if (unbindTlb) {
      const unbind = unbindTlb;
      unbindTlb = null;
      timedWasmExec(() => unbind());
    }
    active = null;
  }
}

function instantiateForDispatch(kernel, memory) {
  const importObject = { kwfex_guestva: makeGuestImports() };
  let privateMemory = null;
  if (mode === 'd') {
    // `memory` is the exact object passed by kernel.ts's CPU transport
    // (`CpuEndpoint` forwards this.memory); use it unchanged for D's import.
    const kernelBackingMemory = memory;
    importObject.kwfex_guestva_backing = { mem: kernelBackingMemory };
    assert.strictEqual(importObject.kwfex_guestva_backing.mem, memory,
      'D backing import must bind the current kernel Memory object');
    if (memoryImports.length === 2) {
      const backing = memoryImports.find((item) =>
        `${item.module}.${item.name}` === backingImportName);
      const privateImport = memoryImports.find((item) => item !== backing);
      assert.ok(backing && privateImport, 'D memory imports are ambiguous');
      const asMemoryNumber = (value, label) => {
        const number = Number(value);
        assert.ok(Number.isSafeInteger(number) && number >= 0,
          `${label} exceeds the host Memory constructor range`);
        return number;
      };
      const descriptor = {
        initial: privateImport.memory64
          ? privateImport.minimum : asMemoryNumber(privateImport.minimum, 'private minimum'),
        ...(privateImport.maximum === null ? {} : {
          maximum: privateImport.memory64
            ? privateImport.maximum : asMemoryNumber(privateImport.maximum, 'private maximum'),
        }),
        ...(privateImport.shared ? { shared: true } : {}),
        ...(privateImport.memory64 ? { address: 'i64' } : {}),
      };
      privateMemory = new WebAssembly.Memory(descriptor);
      importObject[privateImport.module] ??= Object.create(null);
      assert.equal(importObject[privateImport.module][privateImport.name], undefined,
        'duplicate imported private-memory binding');
      importObject[privateImport.module][privateImport.name] = privateMemory;
    }
  }
  const body = new WebAssembly.Instance(bodyModule, importObject);
  if (mode === 'd') {
    const info = body.exports.kwfex_inline_layout_info;
    const privateMemIdx = info(0);
    const backingMemIdx = info(1);
    assert.ok((privateMemIdx === 1 && backingMemIdx === 0) ||
      (privateMemIdx === 0 && backingMemIdx === 1),
    'D memory index order is not an approved V1.1 layout');
    assert.equal(info(2), profile === 'up64' ? 1 : 0,
      'D backing memory width does not match kernel target');
    assert.equal(info(3), 12, 'D page shift mismatch');
    assert.equal(info(4), 16384, 'D TLB entry count mismatch');
    const isShared = typeof SharedArrayBuffer !== 'undefined' &&
      memory.buffer instanceof SharedArrayBuffer;
    assert.equal(info(5), isShared ? 1 : 0,
      'D backing sharedness differs from the live kernel memory');
    assert.notEqual(body.exports.memory, memory,
      'D private memory must remain separate from kernel backing memory');
    const backingImport = memoryImports.find((item) =>
      `${item.module}.${item.name}` === backingImportName);
    assert.ok(backingImport && backingImport.index === backingMemIdx,
      'D binary backing import index differs from its layout attestation');
    if (privateMemIdx === 1) {
      assert.equal(memoryImports.length, 1,
        'local-private D must import only the kernel backing memory');
      assert.equal(body.exports.memory instanceof WebAssembly.Memory, true);
    } else {
      assert.equal(memoryImports.length, 2,
        'imported-private D must import exactly two memories');
      const privateImport = memoryImports.find((item) => item.index === privateMemIdx);
      assert.ok(privateImport && privateMemory,
        'approved imported-private memory was not instantiated');
      assert.equal(body.exports.memory, privateMemory,
        'D private memory export is not the separately created private import');
    }
    active.dLayout = {
      privateMemIdx,
      backingMemIdx,
      memory64: info(2) === 1,
      shared: isShared,
    };
  }
  return body;
}

function residentIdentityMismatches(entry, kernel, memory, cpu, layout) {
  const reasons = [];
  if (entry.kernel !== kernel) reasons.push('kernel');
  if (entry.cpu !== cpu) reasons.push('cpu');
  if (entry.memory !== memory) reasons.push('backing_memory');
  if (entry.moduleSha256 !== moduleSha256) reasons.push('module_sha256');
  // A Memory's buffer is a replaceable view. Its static layout must still
  // match, and its current length may only grow for the same Memory object.
  if (entry.memory === memory) {
    if (entry.layout !== layout) {
      const layoutKeys = Object.keys(layout).filter((key) => key !== 'backing_current_bytes');
      if (Object.keys(entry.layout).length !== Object.keys(layout).length ||
          layoutKeys.some((key) => entry.layout[key] !== layout[key]))
        reasons.push('kernel_layout');
    }
    if (memory.buffer.byteLength < entry.backingBytes)
      reasons.push('backing_memory_shrank');
  }
  if (entry.body.exports.memory !== entry.privateMemory || entry.privateMemory === memory)
    reasons.push('private_memory_identity');
  if (entry.privateMemory.buffer.byteLength !== entry.privateSnapshot.byteLength)
    reasons.push('private_memory_size');
  return reasons;
}

function readDispatchLayout(kernel, memory, cpu) {
  const entry = reuseInstance ? residentInstance : null;
  if (entry && entry.kernel === kernel && entry.cpu === cpu &&
      entry.memory === memory && entry.moduleSha256 === moduleSha256 &&
      entry.body.exports.memory === entry.privateMemory) {
    const backingBuffer = memory.buffer;
    const privateBuffer = entry.privateMemory.buffer;
    // Kernel layout exports are constants of the same kernel. The only
    // dynamic layout field is the current backing byte length.
    if (backingBuffer === entry.backingBuffer &&
        backingBuffer.byteLength === entry.backingBytes &&
        privateBuffer === entry.privateBuffer &&
        privateBuffer.byteLength === entry.privateSnapshot.byteLength)
      return entry.layout;
  }
  return readLayout(kernel, memory);
}

// Rebuild every view after a buffer is re-exposed. The snapshot is an
// independent copy of the original private image, never a view of Wasm memory.
function residentPrivateViews(privateBuffer, privateSnapshot) {
  assert.equal(privateBuffer.byteLength, privateSnapshot.byteLength,
    'resident private memory changed size');
  const privateBytes = new Uint8Array(privateBuffer);
  const privateBufferView = Buffer.from(privateBuffer);
  const privateSnapshotBuffer = Buffer.from(privateSnapshot.buffer,
    privateSnapshot.byteOffset, privateSnapshot.byteLength);
  const privatePages = [];
  for (let offset = 0; offset < privateBytes.byteLength; offset += PRIVATE_PAGE_BYTES) {
    const end = Math.min(offset + PRIVATE_PAGE_BYTES, privateBytes.byteLength);
    privatePages.push({
      current: privateBufferView.subarray(offset, end),
      initial: privateSnapshotBuffer.subarray(offset, end),
    });
  }
  const privateResetBlocks = [];
  for (let offset = 0; offset < privateBytes.byteLength;
    offset += PRIVATE_RESET_BLOCK_BYTES) {
    const end = Math.min(offset + PRIVATE_RESET_BLOCK_BYTES, privateBytes.byteLength);
    const firstPage = Math.floor(offset / PRIVATE_PAGE_BYTES);
    privateResetBlocks.push({
      current: privateBufferView.subarray(offset, end),
      initial: privateSnapshotBuffer.subarray(offset, end),
      firstPage,
      pageCount: Math.ceil(end / PRIVATE_PAGE_BYTES) - firstPage,
    });
  }
  return { privateBuffer, privateBytes, privateDataView: new DataView(privateBuffer),
    privateBufferView, privateSnapshotBuffer, privatePages, privateResetBlocks };
}

function instantiateOrReuse(kernel, memory, cpu) {
  if (!reuseInstance) return instantiateForDispatch(kernel, memory);
  const mismatches = residentInstance
    ? residentIdentityMismatches(residentInstance, kernel, memory, cpu, active.layout) : [];
  if (mismatches.length !== 0) {
    process.stderr.write(`KWFEX_INLINE_RESIDENT_EVICT mode=${mode} profile=${profile} ` +
      `${JSON.stringify({ reasons: mismatches })}\n`);
    if (mode === 'd') timedWasmExec(() =>
      residentInstance.body.exports.kwfex_inline_unbind_tlb());
    residentInstance = null;
    stats.residentInstanceEvictions++;
  }
  if (!residentInstance) {
    const body = instantiateForDispatch(kernel, memory);
    if (mode === 'd') timedWasmExec(() => body.exports.kwfex_inline_unbind_tlb());
    const privateMemory = body.exports.memory;
    assert.ok(privateMemory instanceof WebAssembly.Memory,
      'resident module must export its private memory');
    assert.notStrictEqual(privateMemory, memory,
      'resident private memory must remain separate from kernel memory');
    const privateBuffer = privateMemory.buffer;
    const privateSnapshot = new Uint8Array(privateBuffer).slice();
    residentInstance = {
      kernel,
      cpu,
      memory,
      backingBuffer: memory.buffer,
      backingBytes: memory.buffer.byteLength,
      moduleSha256,
      body,
      layout: active.layout,
      dLayout: active.dLayout,
      privateMemory,
      privateSnapshot,
      ...residentPrivateViews(privateBuffer, privateSnapshot),
    };
    stats.residentInstanceCreates++;
    return body;
  }

  const cached = residentInstance;
  if (mode === 'd') timedWasmExec(() => cached.body.exports.kwfex_inline_unbind_tlb());
  // Re-attest the module's private/backing layout against the current kernel
  // before restoring its image and binding this dispatch's CPU.
  if (mode === 'd' && cached.layout !== active.layout) {
    const info = cached.body.exports.kwfex_inline_layout_info;
    assert.equal(info(0), cached.dLayout.privateMemIdx, 'resident private index changed');
    assert.equal(info(1), cached.dLayout.backingMemIdx, 'resident backing index changed');
    assert.equal(info(2) === 1, cached.dLayout.memory64, 'resident backing width changed');
    assert.equal(info(3), 12, 'resident page shift changed');
    assert.equal(info(4), 16384, 'resident TLB size changed');
    assert.equal(info(5) === 1, active.layout.backing_shared,
      'resident backing sharedness changed');
  }
  active.dLayout = cached.dLayout;
  const privateBuffer = cached.privateMemory.buffer;
  assert.equal(privateBuffer.byteLength, cached.privateSnapshot.byteLength,
    'resident private memory changed size during dispatch reset');
  const backingBuffer = memory.buffer;
  if (backingBuffer !== cached.backingBuffer || privateBuffer !== cached.privateBuffer) {
    process.stderr.write(`KWFEX_INLINE_RESIDENT_BUFFER_REFRESH mode=${mode} profile=${profile} ` +
      `${JSON.stringify({ backingReexposed: backingBuffer !== cached.backingBuffer,
        backingBytesBefore: cached.backingBytes, backingBytesAfter: backingBuffer.byteLength,
        privateReexposed: privateBuffer !== cached.privateBuffer,
        privateBytes: privateBuffer.byteLength })}\n`);
  }
  if (privateBuffer !== cached.privateBuffer)
    Object.assign(cached, residentPrivateViews(privateBuffer, cached.privateSnapshot));
  cached.backingBuffer = backingBuffer;
  cached.backingBytes = backingBuffer.byteLength;
  cached.layout = active.layout;
  const privateBytes = cached.privateBytes;
  assert.equal(privateBytes.byteLength, cached.privateSnapshot.byteLength,
    'resident private memory changed size during dispatch reset');
  active.privateMemorySnapshotBytes = privateBytes.byteLength;
  if (active?.quietTimed) {
    // Quiet timing never infers a write footprint from earlier dispatches.
    // Restore every private byte with one native typed-array copy, which is
    // exact even if this dispatch touches a previously clean page.
    privateBytes.set(cached.privateSnapshot);
    active.privateMemoryFullResetBytes = privateBytes.byteLength;
    stats.privateSnapshotFullResetDispatches++;
    stats.privateSnapshotFullResetBytes += privateBytes.byteLength;
  } else {
    stats.privateSnapshotBytesCovered += privateBytes.byteLength;
    // Diagnostic runs locate changed 4 KiB pages, restore each whole page,
    // and verify the complete image. Observed offsets are never used to skip
    // bytes during a quiet reset.
    for (const block of cached.privateResetBlocks) {
      if (block.current.equals(block.initial)) {
        stats.privateSnapshotPagesChecked += block.pageCount;
        continue;
      }
      active.privateMemoryDirtyBlocks++;
      stats.privateSnapshotDirtyBlocks++;
      const pageEnd = block.firstPage + block.pageCount;
      for (let pageIndex = block.firstPage; pageIndex < pageEnd; pageIndex++) {
        const page = cached.privatePages[pageIndex];
        stats.privateSnapshotPagesChecked++;
        if (!page.current.equals(page.initial)) {
          active.privateMemoryDirtyPages++;
          stats.privateSnapshotDirtyPages++;
          const pageOffset = pageIndex * PRIVATE_PAGE_BYTES;
          active.privateMemoryDirtyPageOffsets.push(pageOffset);
          const offsetKey = String(pageOffset);
          stats.privateSnapshotDirtyPageOffsets[offsetKey] =
            (stats.privateSnapshotDirtyPageOffsets[offsetKey] ?? 0) + 1;
          assert.equal(page.current.byteLength, page.initial.byteLength,
            'resident private-memory page snapshot length changed');
          page.current.set(page.initial);
          stats.privateSnapshotPagesRestored++;
          stats.privateSnapshotBytesRestored += page.current.byteLength;
          assert.ok(page.current.equals(page.initial),
            'resident private-memory page did not restore to its snapshot');
        }
      }
      assert.ok(block.current.equals(block.initial),
        'resident private-memory block did not restore to its snapshot');
    }
    assert.equal(Buffer.compare(cached.privateBufferView,
      cached.privateSnapshotBuffer), 0,
    'resident private-memory full-snapshot verification failed');
    stats.privateSnapshotFullChecks++;
  }
  stats.residentInstanceReuses++;
  return cached.body;
}

function collectInlineStats(exports) {
  if (mode !== 'd') return null;
  const values = [0, 1, 2, 3, 4, 5].map((index) =>
    u64(exports.kwfex_inline_stats(index)));
  const optionalStat = (index) => {
    try {
      return u64(exports.kwfex_inline_stats(index));
    } catch (error) {
      if (index === 8 || index === 9) return 0n;
      throw error;
    }
  };
  const pageSliceHits = optionalStat(8);
  const pageSliceMisses = optionalStat(9);
  stats.readHits += values[0];
  stats.writeHits += values[1];
  stats.slowFills += values[2];
  stats.codeSlowWrites += values[3];
  stats.crossPageOps += values[4];
  stats.overflowFaults += values[5];
  stats.pageSliceHits += pageSliceHits;
  stats.pageSliceMisses += pageSliceMisses;
  return {
    read_hits: values[0].toString(),
    write_hits: values[1].toString(),
    slow_fills: values[2].toString(),
    code_slow_writes: values[3].toString(),
    cross_page_ops: values[4].toString(),
    overflow_faults: values[5].toString(),
    page_slice_hits: pageSliceHits.toString(),
    page_slice_misses: pageSliceMisses.toString(),
  };
}

function writeOutput(kernel, memory, cpu, resultVa, bodyExports, op,
  { quietTimed = false, hashOutput = true, publishOutput = true } = {}) {
  const outputBase = toIndex(bodyExports.kwfex_ft_out_base(), 'private output base');
  const capacity = bodyExports.kwfex_ft_out_cap() >>> 0;
  assert.ok(capacity >= 64 && capacity <= 0x100000,
    'unexpected private result capacity');
  const cached = reuseInstance && residentInstance?.body.exports === bodyExports
    ? residentInstance : null;
  const bodyBytes = cached?.privateBytes ??
    new Uint8Array(bodyExports.memory.buffer);
  const bodyView = cached?.privateDataView ?? new DataView(bodyBytes.buffer,
    bodyBytes.byteOffset, bodyBytes.byteLength);
  assert.ok(outputBase + 64 <= bodyBytes.length,
    'private result header outside private memory');
  const committed = bodyView.getUint32(outputBase, true);
  const payloadBytes = bodyView.getUint32(outputBase + 4, true);
  if (committed !== 1)
    return packed(1, 0);
  assert.ok(payloadBytes <= capacity - 64,
    'private result payload exceeds capacity');
  assert.equal(bodyView.getUint32(outputBase + 8, true), 0x5446574b,
    'private result magic mismatch');
  assert.equal(bodyView.getUint32(outputBase + 12, true), op,
    'private result operation mismatch');
  const outputBytes = 64 + payloadBytes;
  assert.ok(outputBytes <= 512,
    'test output overlaps the disjoint inline store/read witness');
  assert.ok(outputBase + outputBytes <= bodyBytes.length,
    'private output outside private memory');
  if (quietTimed && !publishOutput) {
    // The guest timing loop reads only the final result header after all 64
    // calls. Keep validating every private result, but avoid staging and
    // copying 63 intermediate outputs that the guest cannot observe.
    stats.outputBytes += outputBytes;
    quietTimingProof[String(op)].intermediateOutputPublishesSkipped++;
    return packed(0, outputBytes);
  }
  const outputSlice = bodyBytes.subarray(outputBase, outputBase + outputBytes);

  const stagingWirePointer = u64(kernel.kwfex_gva_external_stage_v1());
  const stagingPointer = toIndex(stagingWirePointer, 'kwemu private stage');
  const kernelBytes = new Uint8Array(memory.buffer);
  assert.ok(stagingPointer + outputBytes <= kernelBytes.length,
    'kwemu private stage outside live kernel memory');
  kernelBytes.set(outputSlice, stagingPointer);
  const status = kernel.kwfex_gva_copy_to_v1(
    cpu, address(resultVa), outputBytes, stagingWirePointer);
  if ((status >>> 0) !== 0)
    return packed(GUEST_FAULT, 0);
  if (quietTimed) quietTimingProof[String(op)].outputPublishes++;
  // Hash the exact private bytes just staged and synchronously committed by
  // copy_to_v1. resultVa is a guest VA, not an offset into memory.buffer.
  if (hashOutput)
    active.outputSha256 = createHash('sha256').update(outputSlice).digest('hex');
  if (quietTimed) {
    // Quiet timed operations publish their output through the checked kernel
    // copy_to_v1 path above. They intentionally skip the separate guest-side
    // smoke stores below, so these operation-boundary inline stats prove the
    // timed guest reads; the diagnostic pass retains the direct-write/SMC
    // witness independently.
    stats.outputBytes += outputBytes;
    return packed(0, outputBytes);
  }

  // The frozen #92 export is used identically in C and D to exercise a real
  // guest write/read. The output has already committed; the test's mapped
  // 4 KiB page at +512 is disjoint from the serialized result.
  const smokeVa = address(resultVa) + 512n;
  if (smokeVa > 0xffffffffffffffffn - 16n)
    return packed(2, 0);
  let smcWitness = null;
  const writeTag = readWriteTlbTag(memory, smokeVa);
  const codeFlag = 1n << 63n;
  const codeMarked = (writeTag & codeFlag) !== 0n &&
    (writeTag & (codeFlag - 1n)) === (smokeVa >> 12n);
  if (codeMarked && mode === 'd') {
    const codeByteVa = smokeVa + 512n;
    if (codeByteVa > 0xffffffffffffffffn - 16n)
      return packed(2, 0);
    assert.equal(codeByteVa >> 12n, (codeByteVa + 15n) >> 12n,
      'SMC witness write sequence must stay in the marked page');
    const codeByteWriteHitsBefore = u64(bodyExports.kwfex_inline_stats(1));
    const codeByteSlowBefore = u64(bodyExports.kwfex_inline_stats(3));
    const smcStatus = bodyExports.kwfex_ft_guestva_store_smoke(
      codeByteVa, 0x9a7bc6d5e4f31201n);
    stats.smokeCalls++;
    if ((smcStatus >>> 0) !== 0)
      return packed(GUEST_FAULT, 0);
    const codeByteDirectWriteDelta = u64(
      u64(bodyExports.kwfex_inline_stats(1)) - codeByteWriteHitsBefore);
    const codeByteSlowDelta = u64(
      u64(bodyExports.kwfex_inline_stats(3)) - codeByteSlowBefore);
    const writeTagAfterCodeByte = readWriteTlbTag(memory, codeByteVa);
    const codeFlagAfterCodeByte =
      (writeTagAfterCodeByte & codeFlag) !== 0n &&
      (writeTagAfterCodeByte & (codeFlag - 1n)) === (codeByteVa >> 12n);
    // The pinned #92 helper performs four stores in this order: u8 at +0,
    // then u16/u32/u64 at +2/+4/+8. A correct first u8 slow-path write may
    // retire the page marker; the three later operations can then be D hits.
    // Accept only the two safe outcomes: the first u8 takes the checked slow
    // path and retires the marker (1 slow + 3 later hits), or all four stores
    // remain checked while the marker is retained. Any mixed count fails.
    const smokeWriteHitsBefore = u64(bodyExports.kwfex_inline_stats(1));
    const smokeSlowBefore = u64(bodyExports.kwfex_inline_stats(3));
    const smokeStatus = bodyExports.kwfex_ft_guestva_store_smoke(
      smokeVa, 0x9a7bc6d5e4f31201n);
    stats.smokeCalls++;
    if ((smokeStatus >>> 0) !== 0)
      return packed(GUEST_FAULT, 0);
    const postCodeByteSmokeDirectWriteDelta = u64(
      u64(bodyExports.kwfex_inline_stats(1)) - smokeWriteHitsBefore);
    const postCodeByteSmokeSlowDelta = u64(
      u64(bodyExports.kwfex_inline_stats(3)) - smokeSlowBefore);
    stats.codeFlagWitnesses++;
    const markerRetiredOnFirstStore = !codeFlagAfterCodeByte &&
      codeByteSlowDelta === 1n && codeByteDirectWriteDelta === 3n;
    const markerRetainedForSequence = codeFlagAfterCodeByte &&
      codeByteSlowDelta === 4n && codeByteDirectWriteDelta === 0n;
    if ((!markerRetiredOnFirstStore && !markerRetainedForSequence) ||
        (codeFlagAfterCodeByte && postCodeByteSmokeDirectWriteDelta !== 0n))
      stats.codeFlagDirectWriteViolations++;
    if (codeByteSlowDelta > 0n) stats.codeSlowWriteWitnesses++;
    smcWitness = {
      code_marked: true,
      tag: writeTag.toString(),
      page_va: `0x${(smokeVa & ~4095n).toString(16)}`,
      code_byte_va: `0x${codeByteVa.toString(16)}`,
      code_byte_written: true,
      code_marked_before_code_byte_write: true,
      code_byte_store_sequence: 'u8@+0,u16@+2,u32@+4,u64@+8',
      code_byte_store_sequence_count: '4',
      code_byte_store_sequence_slow_delta: codeByteSlowDelta.toString(),
      code_byte_store_sequence_direct_write_hit_delta: codeByteDirectWriteDelta.toString(),
      code_flag_after_store_sequence: codeFlagAfterCodeByte,
      tag_after_store_sequence: writeTagAfterCodeByte.toString(),
      post_code_byte_smoke_direct_write_hit_delta:
        postCodeByteSmokeDirectWriteDelta.toString(),
      post_code_byte_smoke_slow_delta: postCodeByteSmokeSlowDelta.toString(),
    };
    process.stderr.write(`KWFEX_INLINE_SMC_CODEFLAG_WITNESS mode=d profile=${profile} ${JSON.stringify(smcWitness)}\n`);
  } else {
    const smokeStatus = bodyExports.kwfex_ft_guestva_store_smoke(
      smokeVa, 0x9a7bc6d5e4f31201n);
    stats.smokeCalls++;
    if ((smokeStatus >>> 0) !== 0)
      return packed(GUEST_FAULT, 0);
    let codeByteWritten = false;
    const codeByteVa = smokeVa + 512n;
    if (codeMarked) {
      if (codeByteVa > 0xffffffffffffffffn - 16n)
        return packed(2, 0);
      const smcStatus = bodyExports.kwfex_ft_guestva_store_smoke(
        codeByteVa, 0x9a7bc6d5e4f31201n);
      stats.smokeCalls++;
      if ((smcStatus >>> 0) !== 0)
        return packed(GUEST_FAULT, 0);
      codeByteWritten = true;
    }
    smcWitness = {
      code_marked: codeMarked,
      tag: writeTag.toString(),
      page_va: `0x${(smokeVa & ~4095n).toString(16)}`,
      code_byte_va: codeMarked ? `0x${codeByteVa.toString(16)}` : null,
      code_byte_written: codeByteWritten,
      code_slow_delta: null,
      direct_write_hit_delta: null,
    };
  }
  active.smcWitness = smcWitness;
  stats.smokeBytes += smcWitness?.code_byte_written ? 32 : 16;
  stats.outputBytes += outputBytes;
  return packed(0, outputBytes);
}

function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
  stats.dispatchAttempts++;
  if (active !== null) {
    stats.reentrancyRejects++;
    throw new Error('reentrant dispatch rejected while a CPU binding is active');
  }
  if ((op >>> 0) === 1 && address(a0) === C11_ATOMICS_COMMAND && atomicModule)
    return dispatchC11Atomics(kernel, memory, cpu, a1, a2, a3, a5);
  if ((op >>> 0) === 1 && address(a0) === GROUP_E_COMMAND && groupEModule)
    return dispatchGroupE(kernel, memory, cpu, a1, a2, a3, a4);
  if ((op >>> 0) === 1 && address(a0) === REAL_LIB_COMMAND && realLibModule)
    return dispatchRealLib(kernel, memory, cpu, a1, a2, a3, a4, a5);
  if ((op >>> 0) === 1 && address(a0) === GENERIC_MIT_COMMAND && genericMitModule)
    return dispatchGenericMit(kernel, memory, cpu, a1, a2, a3, a4, a5);
  if ((op >>> 0) === 1 && address(a0) === M2_FREETYPE_COMMAND && m2FreeTypeModule)
    return dispatchM2FreeType(kernel, memory, cpu, a1, a2, a3);
  const guestArgs = [address(a0), address(a1), address(a2), u32(a3), u32(a4), address(a5)];
  const operation = op >>> 0;
  const key = `${operation}:${address(a0)}:${address(a1)}:${address(a2)}:${address(a3)}:${address(a4)}:${address(a5)}:${address(resultVa)}`;
  const occurrence = (dispatchKeys.get(key) ?? 0) + 1;
  dispatchKeys.set(key, occurrence);
  const quietTimed = quietTimingEnabled &&
    firstSuccessfulKeyByOp.get(operation) === key &&
    operation >= 1 && operation <= 2 &&
    occurrence >= 2 && occurrence <= 65;
  const accessImportsBefore = stats.guestAccessImports;
  const bindingCallbacksBefore = stats.tlbBindingCallbacks;
  const baseQueriesBefore = stats.tlbBaseQueries;
  const prebindsBefore = stats.tlbPrebinds;
  const dispatchStarted = process.hrtime.bigint();
  active = { kernel, memory, backingMemory: memory, cpu, dLayout: null,
    binding: null, smcWitness: null, outputSha256: null,
    privateMemorySnapshotBytes: 0,
    privateMemoryDirtyBlocks: 0,
    privateMemoryDirtyPages: 0,
    privateMemoryDirtyPageOffsets: [],
    privateMemoryFullResetBytes: 0,
    quietTimed,
    wasmExecNs: 0n, instanceSetupNs: 0n, tlbPrebindHostNs: 0n,
    setupPhases: {
      adapterResetNs: 0n,
      layoutAttestationNs: 0n,
      privateMemoryResetNs: 0n,
      guestFaultResetNs: 0n,
      inlineStatsSetupNs: 0n,
      otherSetupNs: 0n,
    },
  };
  let unbindTlb = null;
  try {
    let body;
    const setupStarted = process.hrtime.bigint();
    const setupWasmBefore = active.wasmExecNs;
    try {
      // Subphase clocks are limited to the quiet pair; diagnostic boot timing
      // and behavior remain unchanged.
      let phaseStarted = quietTimed ? process.hrtime.bigint() : 0n;
      kernelExport('kwfex_gva_reset_v1', [cpu]);
      stats.adapterResets++;
      if (quietTimed)
        active.setupPhases.adapterResetNs += process.hrtime.bigint() - phaseStarted;

      phaseStarted = quietTimed ? process.hrtime.bigint() : 0n;
      const layout = readDispatchLayout(kernel, memory, cpu);
      active.layout = layout;
      if (!layoutPrinted) {
        process.stderr.write(`KWFEX_INLINE_LAYOUT profile=${profile} ${JSON.stringify(layout)}\n`);
        layoutPrinted = true;
      }
      if (quietTimed)
        active.setupPhases.layoutAttestationNs += process.hrtime.bigint() - phaseStarted;

      phaseStarted = quietTimed ? process.hrtime.bigint() : 0n;
      const memorySetupWasmBefore = active.wasmExecNs;
      body = instantiateOrReuse(kernel, memory, cpu);
      if (quietTimed)
        active.setupPhases.privateMemoryResetNs +=
          process.hrtime.bigint() - phaseStarted -
          (active.wasmExecNs - memorySetupWasmBefore);

      phaseStarted = quietTimed ? process.hrtime.bigint() : 0n;
      body.exports.kwfex_guestva_reset_fault();
      if (quietTimed)
        active.setupPhases.guestFaultResetNs += process.hrtime.bigint() - phaseStarted;

      phaseStarted = quietTimed ? process.hrtime.bigint() : 0n;
      if (mode === 'd' && (!quietTimed || occurrence === 2))
        body.exports.kwfex_inline_reset_stats();
      if (mode === 'd' && quietTimed) {
        const quiet = quietTimingProof[String(operation)];
        assert.ok(quiet, `quiet timing received unsupported operation ${operation}`);
        if (quiet.dispatches === 0 && quiet.inlineStatsBefore === null)
          // reset_stats ran immediately above on the first timed occurrence.
          // All four counters used by the quiet proof therefore start at 0;
          // avoid four extra Wasm export calls in setup.
          quiet.inlineStatsBefore = {
            readHits: 0n,
            writeHits: 0n,
            pageSliceHits: 0n,
            pageSliceMisses: 0n,
          };
      }
      if (quietTimed)
        active.setupPhases.inlineStatsSetupNs += process.hrtime.bigint() - phaseStarted;
    } finally {
      const setupElapsed = process.hrtime.bigint() - setupStarted;
      const setupWasmElapsed = active.wasmExecNs - setupWasmBefore;
      const setupWithoutTimedWasm = setupElapsed - setupWasmElapsed;
      if (quietTimed) {
        const attributedSetup = active.setupPhases.adapterResetNs +
          active.setupPhases.layoutAttestationNs +
          active.setupPhases.privateMemoryResetNs +
          active.setupPhases.guestFaultResetNs +
          active.setupPhases.inlineStatsSetupNs;
        active.setupPhases.otherSetupNs = setupWithoutTimedWasm - attributedSetup;
        assert.ok(active.setupPhases.otherSetupNs >= 0n,
          'setup subphase attribution exceeded instanceSetupNs');
      }
      active.instanceSetupNs += setupWithoutTimedWasm;
    }
    if (mode === 'd') {
      const bindTlb = body.exports.kwfex_inline_bind_tlb;
      unbindTlb = body.exports.kwfex_inline_unbind_tlb;
      assert.equal(typeof bindTlb, 'function', 'D bind_tlb export is missing');
      assert.equal(typeof unbindTlb, 'function', 'D unbind_tlb export is missing');
      prebindCurrentTlb(body);
    }
    let status;
    if ((op >>> 0) === 1) {
      status = timedWasmExec(() => body.exports.kwfex_ft_vk_cmd_copy_buffer(
        guestArgs[0], guestArgs[1], guestArgs[2], guestArgs[3],
        guestArgs[4], guestArgs[5]));
    } else if ((op >>> 0) === 2) {
      status = timedWasmExec(() => body.exports.kwfex_ft_vk_update_descriptor_sets(
        address(a0), u32(a1), u32(a2), address(a3), address(a4)));
    } else {
      stats.statusFailures++;
      return packed(3, 0);
    }
    // This phase captures result copying and SHA-256, smoke/SMC witnesses,
    // resolver accounting, and in-memory event construction. The final stderr
    // serialization is outside the measured dispatch to avoid self-measuring
    // the reporting write itself.
    const diagnosticStarted = process.hrtime.bigint();
    const operationTlbBindingCallbacks =
      stats.tlbBindingCallbacks - bindingCallbacksBefore;
    const operationTlbBaseQueries = stats.tlbBaseQueries - baseQueriesBefore;
    stats.operationTlbBindingCallbacks += operationTlbBindingCallbacks;
    stats.operationTlbBaseQueries += operationTlbBaseQueries;
    // Separate the real thunk operation from output publication and the
    // post-call smoke witness below. The aggregate counter remains intact.
    const operationGuestAccessImports =
      stats.guestAccessImports - accessImportsBefore;
    stats.operationGuestAccessImports += operationGuestAccessImports;
    const guestFault = body.exports.kwfex_guestva_fault_code() >>> 0;
    if (guestFault !== 0) status = guestFault;
    status >>>= 0;
    let result;
    if (status !== 0) {
      stats.statusFailures++;
      result = packed(status, 0);
    } else {
      result = writeOutput(kernel, memory, cpu, resultVa, body.exports,
        op >>> 0, {
          quietTimed,
          hashOutput: !quietTimed || occurrence === 65,
          publishOutput: !quietTimed || occurrence === 65,
        });
    }
    const dispatchStatus = Number(result & 0xffffffffn);
    const dispatchOutputBytes = Number(result >> 32n);
    if (!firstSuccessfulKeyByOp.has(operation) && occurrence === 1 &&
        dispatchStatus === 0 && operation >= 1 && operation <= 2)
      firstSuccessfulKeyByOp.set(operation, key);
    const recordQuietTimed = quietTimed && dispatchStatus === 0;
    const inlineCall = recordQuietTimed && occurrence < 65
      ? null : collectInlineStats(body.exports);
    const pendingFault = kernel.kwfex_gva_required_page_fault_v1() >>> 0;
    if (recordQuietTimed)
      assert.equal(pendingFault, 0,
        `quiet timed operation ${op >>> 0} unexpectedly requested a Linux page-fault restart`);
    const faultAddress = pendingFault === 1
      ? u64(kernel.kwfex_gva_last_fault_addr_v1()) : 0n;
    const faultAccess = pendingFault === 1
      ? kernel.kwfex_gva_last_fault_access_v1() >>> 0 : 0;
    if (pendingFault === 1) {
      stats.requiredPageFaults++;
      process.stderr.write(
        `KWFEX_INLINE_REQUIRED_FAULT mode=${mode} profile=${profile} op=${op >>> 0} occurrence=${occurrence} va=0x${faultAddress.toString(16)} access=${faultAccess}\n`);
    }
    const resolver = recordQuietTimed ? {
      reads: 0n, writes: 0n, faults: 0n, readBytes: 0n, writeBytes: 0n,
    } : {
      reads: u64(kernel.kwfex_gva_read_calls_v1()),
      writes: u64(kernel.kwfex_gva_write_calls_v1()),
      faults: u64(kernel.kwfex_gva_fault_calls_v1()),
      readBytes: u64(kernel.kwfex_gva_read_bytes_v1()),
      writeBytes: u64(kernel.kwfex_gva_write_bytes_v1()),
    };
    if (!recordQuietTimed) {
      stats.resolverReads += resolver.reads;
      stats.resolverWrites += resolver.writes;
      stats.resolverFaults += resolver.faults;
      stats.resolverReadBytes += resolver.readBytes;
      stats.resolverWriteBytes += resolver.writeBytes;
    }
    const guestAccessImports = stats.guestAccessImports - accessImportsBefore;
    const postOperationGuestAccessImports =
      guestAccessImports - operationGuestAccessImports;
    const tlbBindingCallbacks =
      stats.tlbBindingCallbacks - bindingCallbacksBefore;
    const tlbBaseQueries = stats.tlbBaseQueries - baseQueriesBefore;
    const postOperationTlbBindingCallbacks =
      tlbBindingCallbacks - operationTlbBindingCallbacks;
    const postOperationTlbBaseQueries = tlbBaseQueries - operationTlbBaseQueries;
    stats.postOperationGuestAccessImports += postOperationGuestAccessImports;
    stats.postOperationTlbBindingCallbacks += postOperationTlbBindingCallbacks;
    stats.postOperationTlbBaseQueries += postOperationTlbBaseQueries;
    if (dispatchStatus === 0)
      stats.dispatchCompleted++;
    const outputSha256 = dispatchStatus === 0 ? active.outputSha256 : null;
    if (dispatchStatus === 0)
      assert.ok(recordQuietTimed || /^[0-9a-f]{64}$/.test(outputSha256 ?? ''),
        'successful guest output lacks a committed-byte digest');
    const diagnosticBeforeUnbindNs = process.hrtime.bigint() - diagnosticStarted;
    if (unbindTlb) {
      const unbind = unbindTlb;
      unbindTlb = null;
      timedWasmExec(() => unbind());
    }
    const traceRecordStarted = process.hrtime.bigint();
    const event = recordQuietTimed ? null : {
      mode,
      profile,
      ordinal: stats.dispatchAttempts,
      operation: op >>> 0,
      occurrence,
      guest_access_imports: guestAccessImports,
      operation_guest_access_imports: operationGuestAccessImports,
      post_operation_guest_access_imports: postOperationGuestAccessImports,
      tlb_binding_callbacks: tlbBindingCallbacks,
      operation_tlb_binding_callbacks: operationTlbBindingCallbacks,
      post_operation_tlb_binding_callbacks: postOperationTlbBindingCallbacks,
      tlb_base_queries: tlbBaseQueries,
      operation_tlb_base_queries: operationTlbBaseQueries,
      post_operation_tlb_base_queries: postOperationTlbBaseQueries,
      tlb_prebinds: stats.tlbPrebinds - prebindsBefore,
      inline: inlineCall,
      key_sha256: createHash('sha256').update(key).digest('hex'),
      args: [a0, a1, a2, a3, a4, a5, resultVa]
        .map((value) => address(value).toString()),
      result_va: address(resultVa).toString(),
      status: dispatchStatus,
      output_bytes: dispatchOutputBytes,
      output_sha256: outputSha256,
      required_page_fault: pendingFault === 1,
      fault_va: faultAddress.toString(),
      fault_access: faultAccess,
      resolver: Object.fromEntries(Object.entries(resolver)
        .map(([name, value]) => [name, value.toString()])),
      binding: active.binding ? {
        allowed: active.binding.allowed,
        reason: active.binding.reason ?? null,
        read_base: active.binding.readBase?.toString() ?? null,
        write_base: active.binding.writeBase?.toString() ?? null,
        cpu_state: active.binding.cpuState?.toString() ?? null,
        backing_memory64: active.binding.memory64 ?? null,
        backing_shared: active.binding.shared ?? null,
      } : null,
      smc_witness: active.smcWitness,
      private_memory_dirty_page_offsets: active.privateMemoryDirtyPageOffsets,
    };
    const diagnosticOverheadNs = diagnosticBeforeUnbindNs +
      (recordQuietTimed ? 0n : process.hrtime.bigint() - traceRecordStarted);
    const dispatchWallNs = process.hrtime.bigint() - dispatchStarted;
    const otherHostNs = dispatchWallNs - active.wasmExecNs -
      active.instanceSetupNs - diagnosticOverheadNs;
    assert.ok(otherHostNs >= 0n,
      `negative host phase residual: wall=${dispatchWallNs} wasm=${active.wasmExecNs} setup=${active.instanceSetupNs} diagnostic=${diagnosticOverheadNs}`);
    stats.dispatchWallNs += dispatchWallNs;
    stats.wasmExecNs += active.wasmExecNs;
    stats.instanceSetupNs += active.instanceSetupNs;
    stats.diagnosticOverheadNs += diagnosticOverheadNs;
    stats.otherHostNs += otherHostNs;
    if (recordQuietTimed) {
      const quiet = quietTimingProof[String(op >>> 0)];
      assert.ok(quiet, `quiet timing received unsupported operation ${op >>> 0}`);
      if (quiet.dispatches === 0) quiet.outputBytes = dispatchOutputBytes;
      else assert.equal(dispatchOutputBytes, quiet.outputBytes,
        'quiet timing output byte count changed within an operation');
      quiet.dispatches++;
      if (dispatchStatus === 0) quiet.completed++;
      quiet.lastOccurrence = occurrence;
      quiet.operationGuestAccessImports += operationGuestAccessImports;
      quiet.postOperationGuestAccessImports += postOperationGuestAccessImports;
      quiet.operationTlbBindingCallbacks += operationTlbBindingCallbacks;
      quiet.operationTlbBaseQueries += operationTlbBaseQueries;
      quiet.tlbPrebinds += stats.tlbPrebinds - prebindsBefore;
      if (quiet.snapshotBytesPerReset === 0)
        quiet.snapshotBytesPerReset = active.privateMemorySnapshotBytes;
      else assert.equal(active.privateMemorySnapshotBytes,
        quiet.snapshotBytesPerReset,
        'resident private snapshot size changed during quiet timing');
      quiet.snapshotBytes += active.privateMemorySnapshotBytes;
      if (active.privateMemoryFullResetBytes > 0) {
        quiet.fullResetDispatches++;
        quiet.fullResetBytes += active.privateMemoryFullResetBytes;
      }
      if (outputSha256) quiet.outputSha256 = outputSha256;
      if (inlineCall) {
        assert.ok(quiet.inlineStatsBefore,
          'quiet inline counter baseline was not captured');
        const finalInlineStats = {
          readHits: BigInt(inlineCall.read_hits),
          writeHits: BigInt(inlineCall.write_hits),
          pageSliceHits: BigInt(inlineCall.page_slice_hits),
          pageSliceMisses: BigInt(inlineCall.page_slice_misses),
        };
        for (const name of Object.keys(finalInlineStats)) {
          assert.ok(finalInlineStats[name] >= quiet.inlineStatsBefore[name],
            `quiet inline ${name} counter wrapped during the timed loop`);
          quiet[name] = finalInlineStats[name] - quiet.inlineStatsBefore[name];
        }
        quiet.inlineStatsBefore = null;
      }
      quiet.dispatchWallNs += dispatchWallNs;
      quiet.wasmExecNs += active.wasmExecNs;
      quiet.instanceSetupNs += active.instanceSetupNs;
      quiet.adapterResetNs += active.setupPhases.adapterResetNs;
      quiet.layoutAttestationNs += active.setupPhases.layoutAttestationNs;
      quiet.privateMemoryResetNs += active.setupPhases.privateMemoryResetNs;
      quiet.guestFaultResetNs += active.setupPhases.guestFaultResetNs;
      quiet.inlineStatsSetupNs += active.setupPhases.inlineStatsSetupNs;
      quiet.otherSetupNs += active.setupPhases.otherSetupNs;
      quiet.diagnosticOverheadNs += diagnosticOverheadNs;
      quiet.otherHostNs += otherHostNs;
      quiet.tlbPrebindHostNs += active.tlbPrebindHostNs;
      stats.quietTimingDispatches++;
    } else {
      dispatchEvents.push(event);
      Object.assign(event, {
        dispatch_wall_ns: dispatchWallNs.toString(),
        wasm_exec_ns: active.wasmExecNs.toString(),
        instance_setup_ns: active.instanceSetupNs.toString(),
        diagnostic_overhead_ns: diagnosticOverheadNs.toString(),
        other_host_ns: otherHostNs.toString(),
        tlb_prebind_host_ns: active.tlbPrebindHostNs.toString(),
      });
      process.stderr.write(`KWFEX_INLINE_DISPATCH ${JSON.stringify(event)}\n`);
    }
    return result;
  } finally {
    try {
      if (unbindTlb) timedWasmExec(() => unbindTlb());
    } finally {
      active = null;
    }
  }
}

globalThis.__kwfexFastmemHost = { dispatch };
process.on('exit', () => {
  const serialize = (value) => {
    if (typeof value === 'bigint') return value.toString();
    if (Array.isArray(value)) return value.map(serialize);
    if (value && typeof value === 'object')
      return Object.fromEntries(Object.entries(value)
        .map(([key, item]) => [key, serialize(item)]));
    return value;
  };
  const report = Object.fromEntries(Object.entries(stats)
    .map(([key, value]) => [key, serialize(value)]));
  process.stderr.write(
    `KWFEX_INLINE_HOST_SUMMARY mode=${mode} profile=${profile} module_sha256=${moduleSha256} ${JSON.stringify(report)}\n`);
  process.stderr.write(
    `KWFEX_INLINE_DISPATCH_TRACE mode=${mode} profile=${profile} events=${JSON.stringify(dispatchEvents)}\n`);
  if (m2FreeTypeModule) {
    let open = 0;
    for (const entry of ftResidents.values()) {
      open += entry.faces.size;
      if (!ftScoped) continue;
      // The worker has stopped. Never write into an exited process here.
      // Keep normal guest closes separate from private shutdown cleanup.
      try {
        const counts = entry.body.exports.m2r_dispose_private();
        assert(counts >= 0 && !entry.pendingRestart);
        assert.equal(counts & 65535, entry.faces.size);
        assert.equal(counts >>> 16, entry.libraries);
        assert.equal(entry.body.exports.m2r_priv_bytes_live(), 0, 'FreeType private heap still live');
        assert.equal(entry.body.exports.m2r_lmm_arena_used(), 0, 'FreeType arena references still live');
        m2FreeTypeCounters.shutdownFaces += counts & 65535;
        m2FreeTypeCounters.shutdownLibraries += counts >>> 16;
      } catch (err) {
        m2FreeTypeCounters.shutdownFailures++;
        process.stderr.write(`KWFEX_FT_SHUTDOWN_ERROR ${err.message}\n`);
      }
    }
    if (ftRejections.size)
      process.stderr.write(`KWFEX_FT_REJECTIONS ${JSON.stringify(Object.fromEntries(ftRejections))}\n`);
    if (m2Bench) process.stderr.write(`KWFEX_M2_BENCH_OPEN_FACES=${open}\n`);
    process.stderr.write(`KWFEX_M2_FREETYPE_HOST_SUMMARY profile=up64 module_sha256=${m2FreeTypeModuleSha256} ${JSON.stringify(serialize(m2FreeTypeCounters))} codeFlagDirectWriteViolations=${stats.codeFlagDirectWriteViolations}\n`);
  }
  if (quietTimingEnabled)
    process.stderr.write(`KWFEX_INLINE_QUIET_TIMING_SUMMARY mode=${mode} profile=${profile} ${JSON.stringify(serialize(quietTimingProof))}\n`);
});

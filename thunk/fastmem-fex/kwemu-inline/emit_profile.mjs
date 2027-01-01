// SPDX-License-Identifier: MIT
// CI-only: derive a Z3 C/D module profile from a live C bootstrap and the
// exact kernel Wasm memory declaration, then attest the emitted binary.
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

const [profile, layoutLogPath, kernelPath, rawPath, emitterPath, templatePath,
  outputDir] = process.argv.slice(2);
assert.ok(['up32', 'up64'].includes(profile), 'profile must be up32 or up64');
assert.ok(layoutLogPath && kernelPath && rawPath && emitterPath &&
  templatePath && outputDir, 'emit_profile.mjs: missing argument');

function readUleb(bytes, state, bits = 32) {
  let value = 0n;
  let shift = 0n;
  const maxBytes = Math.ceil(bits / 7) + 1;
  for (let i = 0; i < maxBytes; i++) {
    assert.ok(state.pos < state.end, 'truncated ULEB128');
    const byte = bytes[state.pos++];
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      assert.ok(value < (1n << BigInt(bits)), `ULEB128 exceeds u${bits}`);
      return value;
    }
    shift += 7n;
  }
  throw new Error(`unterminated ULEB128 u${bits}`);
}

function readSleb(bytes, state, bits) {
  let shift = 0n;
  let value = 0n;
  const maxBytes = Math.ceil(bits / 7) + 1;
  for (let i = 0; i < maxBytes; i++) {
    assert.ok(state.pos < state.end, 'truncated SLEB128');
    const byte = bytes[state.pos++];
    value |= BigInt(byte & 0x7f) << shift;
    shift += 7n;
    if ((byte & 0x80) === 0) {
      if ((byte & 0x40) !== 0) value |= (-1n) << shift;
      return value;
    }
  }
  throw new Error(`unterminated SLEB128 s${bits}`);
}

function readString(bytes, state) {
  const length = Number(readUleb(bytes, state));
  assert.ok(state.pos + length <= state.end, 'truncated Wasm name');
  const value = new TextDecoder('utf-8', { fatal: true })
    .decode(bytes.subarray(state.pos, state.pos + length));
  state.pos += length;
  return value;
}

function readLimits(bytes, state) {
  const flags = Number(readUleb(bytes, state));
  assert.equal(flags & ~7, 0, `unsupported memory limits flags 0x${flags.toString(16)}`);
  const memory64 = (flags & 4) !== 0;
  const shared = (flags & 2) !== 0;
  const hasMax = (flags & 1) !== 0;
  const width = memory64 ? 64 : 32;
  const min = readUleb(bytes, state, width);
  const max = hasMax ? readUleb(bytes, state, width) : null;
  if (shared) assert.notEqual(max, null, 'shared memory must declare a maximum');
  if (max !== null) assert.ok(max >= min, 'memory maximum is below minimum');
  return { memory64, shared, min, max };
}

function skipConstExpr(bytes, state) {
  for (;;) {
    assert.ok(state.pos < state.end, 'truncated constant expression');
    const opcode = bytes[state.pos++];
    if (opcode === 0x0b) return;
    if (opcode === 0x41) readSleb(bytes, state, 32);
    else if (opcode === 0x42) readSleb(bytes, state, 64);
    else if (opcode === 0x23 || opcode === 0xd2) readUleb(bytes, state);
    else if (opcode === 0xd0) readSleb(bytes, state, 33);
    else throw new Error(`unsupported data offset const opcode 0x${opcode.toString(16)}`);
  }
}

function skipTableType(bytes, state) {
  assert.ok(state.pos < state.end, 'truncated table type');
  state.pos++; // reference type
  readLimits(bytes, state);
}

function parseWasm(bytes, label) {
  assert.equal(bytes.readUInt32LE(0), 0x6d736100, `${label}: bad Wasm magic`);
  assert.equal(bytes.readUInt32LE(4), 1, `${label}: unsupported Wasm version`);
  const parsed = { importedMemories: [], definedMemories: [], exports: [], activeDataMemories: [] };
  let pos = 8;
  while (pos < bytes.length) {
    const id = bytes[pos++];
    const head = { pos, end: bytes.length };
    const sectionLength = Number(readUleb(bytes, head));
    const start = head.pos;
    const end = start + sectionLength;
    assert.ok(end <= bytes.length, `${label}: section exceeds file`);
    const state = { pos: start, end };
    if (id === 2) {
      const count = Number(readUleb(bytes, state));
      for (let i = 0; i < count; i++) {
        const module = readString(bytes, state);
        const name = readString(bytes, state);
        const kind = bytes[state.pos++];
        if (kind === 0) readUleb(bytes, state);
        else if (kind === 1) skipTableType(bytes, state);
        else if (kind === 2) {
          parsed.importedMemories.push({
            index: parsed.importedMemories.length,
            module,
            name,
            imported: true,
            ...readLimits(bytes, state),
          });
        } else if (kind === 3) {
          state.pos += 2; // global value type and mutability
        } else if (kind === 4) {
          state.pos++;
          readUleb(bytes, state);
        } else throw new Error(`${label}: unsupported import kind ${kind}`);
      }
    } else if (id === 5) {
      const count = Number(readUleb(bytes, state));
      for (let i = 0; i < count; i++) {
        parsed.definedMemories.push({
          index: parsed.importedMemories.length + i,
          imported: false,
          ...readLimits(bytes, state),
        });
      }
    } else if (id === 7) {
      const count = Number(readUleb(bytes, state));
      for (let i = 0; i < count; i++) {
        const name = readString(bytes, state);
        const kind = bytes[state.pos++];
        const index = Number(readUleb(bytes, state));
        parsed.exports.push({ name, kind, index });
      }
    } else if (id === 11) {
      const count = Number(readUleb(bytes, state));
      for (let i = 0; i < count; i++) {
        const flags = Number(readUleb(bytes, state));
        if (flags === 0) {
          parsed.activeDataMemories.push(0);
          skipConstExpr(bytes, state);
        } else if (flags === 1) {
          // Passive segment, no memory target.
        } else if (flags === 2) {
          parsed.activeDataMemories.push(Number(readUleb(bytes, state)));
          skipConstExpr(bytes, state);
        } else throw new Error(`${label}: unsupported data segment flags ${flags}`);
        const length = Number(readUleb(bytes, state));
        assert.ok(state.pos + length <= state.end, `${label}: truncated data segment`);
        state.pos += length;
      }
    } else state.pos = end;
    assert.equal(state.pos, end, `${label}: malformed section ${id}`);
    pos = end;
  }
  parsed.memories = [...parsed.importedMemories, ...parsed.definedMemories];
  return parsed;
}

function memorySummary(memory) {
  return {
    memory64: memory.memory64,
    shared: memory.shared,
    min_pages: memory.min.toString(),
    max_pages: memory.max === null ? null : memory.max.toString(),
  };
}

function kernelBackingMemory(parsed) {
  const imported = parsed.importedMemories.filter((item) =>
    item.module === 'env' && item.name === 'memory');
  assert.ok(imported.length <= 1,
    'kernel has multiple env.memory backing imports');

  let source;
  if (imported.length === 1) {
    source = { kind: 'import', module: imported[0].module,
      name: imported[0].name, index: imported[0].index };
  } else {
    const memoryExports = parsed.exports.filter((item) => item.kind === 2);
    const named = memoryExports.filter((item) => item.name === 'memory');
    const candidates = named.length === 1 ? named : memoryExports;
    assert.equal(candidates.length, 1,
      'kernel backing memory is neither a unique env.memory import nor a unique memory export');
    source = { kind: 'export', name: candidates[0].name,
      index: candidates[0].index };
  }

  assert.equal(source.index, 0,
    'pinned kernel backing memory must be memory index 0');
  const memory = parsed.memories[source.index];
  assert.ok(memory, 'kernel backing memory index is outside its memory section');
  return { memory, source };
}

const log = readFileSync(layoutLogPath, 'utf8');
const prefix = `KWFEX_INLINE_LAYOUT profile=${profile} `;
const layoutLine = log.split('\n').find((line) => line.startsWith(prefix));
assert.ok(layoutLine, `${profile}: C bootstrap did not emit build layout`);
const cpuLayout = JSON.parse(layoutLine.slice(prefix.length));
assert.ok(cpuLayout.adapter_pointer_bits === '32' || cpuLayout.adapter_pointer_bits === '64',
  `${profile}: unsupported adapter pointer width`);
assert.equal(cpuLayout.abi, '10');
assert.equal(cpuLayout.dtlb_entries, '16384');
assert.equal(cpuLayout.page_shift, '12');

const kernel = parseWasm(readFileSync(kernelPath), 'kernel');
const { memory: kernelMemory, source: kernelMemorySource } = kernelBackingMemory(kernel);
assert.equal(kernelMemory.memory64, profile === 'up64', `${profile}: kernel memory width mismatch`);
const kernelMemoryBits = kernelMemory.memory64 ? 64 : 32;
assert.equal(cpuLayout.backing_memory_type,
  kernelMemory.memory64 ? 'memory64' : 'wasm32',
  `${profile}: runtime backing-memory type differs from pinned kernel`);
assert.equal(cpuLayout.backing_memory_bits, String(kernelMemoryBits),
  `${profile}: runtime layout width differs from pinned kernel memory`);
assert.equal(cpuLayout.cpu_index_width, String(kernelMemoryBits),
  `${profile}: runtime CPU index width differs from pinned kernel memory`);
assert.equal(Boolean(cpuLayout.backing_shared), kernelMemory.shared,
  `${profile}: runtime kernel memory sharedness differs from the pinned Wasm binary`);

const template = JSON.parse(readFileSync(templatePath, 'utf8'));
assert.equal(template.unkernelPin,
  '242405bba3ba617b63044c03e6d7d8ce53bf82f1',
  `${profile}: Z3 layout template targets another unkernel build`);
assert.equal(template.profile, profile,
  `${profile}: Z3 layout template profile mismatch`);
assert.equal(template.backingMemType, kernelMemory.memory64 ? 'memory64' : 'wasm32',
  `${profile}: pinned Z3 backing-memory width differs from kernel`);
assert.equal(template.cpuIndexWidth, kernelMemoryBits,
  `${profile}: pinned Z3 CPU index width differs from kernel`);
assert.equal(template.pageShift, 12, `${profile}: unexpected template page shift`);
assert.equal(template.dtlbEntries, 16384,
  `${profile}: unexpected template TLB entry count`);
const layout = {
  ...template,
  profile,
  backingMemType: kernelMemory.memory64 ? 'memory64' : 'wasm32',
  backingMemModule: template.backing_import_module ?? template.backingMemModule,
  backingMemName: template.backing_import_name ?? template.backingMemName,
  backing_import_module: template.backing_import_module ?? template.backingMemModule,
  backing_import_name: template.backing_import_name ?? template.backingMemName,
  backing_shared: kernelMemory.shared,
  backing_min_pages: kernelMemory.min.toString(),
  backing_max_pages: kernelMemory.max === null ? null : kernelMemory.max.toString(),
  vaWidth: 64,
  cpuIndexWidth: kernelMemoryBits,
  pageShift: Number(cpuLayout.page_shift),
};

mkdirSync(outputDir, { recursive: true });
const configPath = resolve(outputDir, `${profile}-tlb-layout.json`);
const cPath = resolve(outputDir, 'pr92_mode_c.wasm');
const dPath = resolve(outputDir, 'pr92_mode_d.wasm');
const reportPath = resolve(outputDir, 'inline-report.json');
writeFileSync(configPath, `${JSON.stringify(layout, null, 2)}\n`);
const emitted = spawnSync(process.execPath, [emitterPath, rawPath,
  '--tlb-layout', configPath, '--out-c', cPath, '--out-d', dPath,
  '--report', reportPath, '--counters'], { encoding: 'utf8' });
if (emitted.stdout) process.stdout.write(emitted.stdout);
if (emitted.stderr) process.stderr.write(emitted.stderr);
assert.equal(emitted.status, 0, `${profile}: pinned Z3 emitter failed`);

const report = JSON.parse(readFileSync(reportPath, 'utf8'));
const dReport = report.d;
assert.ok(dReport?.mode === 'D', `${profile}: emitter did not produce Mode D`);
assert.ok(Number(dReport.verification?.backingDirectLoads) > 0,
  `${profile}: D has no verified direct backing reads`);
assert.ok(Number(dReport.verification?.backingDirectStores) > 0,
  `${profile}: D has no verified direct backing writes`);
const dBinary = parseWasm(readFileSync(dPath), 'emitted D');
const backingImport = dBinary.importedMemories.find((item) =>
  item.module === layout.backing_import_module && item.name === layout.backing_import_name);
assert.ok(backingImport, `${profile}: D backing memory import missing`);
assert.equal(backingImport.index, dReport.backingMemIdx,
  `${profile}: D report and binary backing memory indices differ`);
assert.equal(backingImport.memory64, kernelMemory.memory64,
  `${profile}: backing memory type differs from kernel`);
assert.equal(backingImport.shared, kernelMemory.shared,
  `${profile}: backing memory sharedness differs from kernel`);
assert.equal(backingImport.min, kernelMemory.min,
  `${profile}: backing memory minimum differs from kernel`);
assert.equal(backingImport.max, kernelMemory.max,
  `${profile}: backing memory maximum differs from kernel`);
const privateIndex = dReport.privateMemIdx;
const backingIndex = dReport.backingMemIdx;
assert.ok((privateIndex === 1 && backingIndex === 0 &&
           dBinary.importedMemories.length === 1 && dBinary.definedMemories.length === 1) ||
          (privateIndex === 0 && backingIndex === 1 &&
           dBinary.importedMemories.length === 2 && dBinary.definedMemories.length === 0),
  `${profile}: D memory import/definition order is not an approved layout`);
const privateExport = dBinary.exports.find((item) => item.name === 'memory' && item.kind === 2);
assert.ok(privateExport && privateExport.index === privateIndex,
  `${profile}: exported private memory index does not match emitter layout`);
assert.ok(!dBinary.activeDataMemories.includes(backingIndex),
  `${profile}: active data segment targets kernel backing memory`);

const cBinary = parseWasm(readFileSync(cPath), 'emitted C');
assert.equal(cBinary.importedMemories.some((item) => item.module === layout.backing_import_module &&
  item.name === layout.backing_import_name), false,
  `${profile}: checked C module unexpectedly imports raw backing memory`);

const attestationPath = resolve(outputDir, 'layout-attestation.json');
writeFileSync(attestationPath, `${JSON.stringify({
  schema: 'kwfex-kwemu-inline-build-layout/v1',
  profile,
  cpu: cpuLayout,
  kernelBackingSource: kernelMemorySource,
  kernelMemory: memorySummary(kernelMemory),
  d: {
    privateMemIdx: privateIndex,
    backingMemIdx: backingIndex,
    importedMemories: dBinary.importedMemories.length,
    definedMemories: dBinary.definedMemories.length,
    activeDataMemories: dBinary.activeDataMemories,
    backingImport: memorySummary(backingImport),
    emittedDirectLoads: dReport.verification?.backingDirectLoads ?? null,
    emittedDirectStores: dReport.verification?.backingDirectStores ?? null,
  },
}, null, 2)}\n`);
const kernelMemorySourceLabel = kernelMemorySource.kind === 'import'
  ? `${kernelMemorySource.module}.${kernelMemorySource.name}`
  : kernelMemorySource.name;
console.log(`KWFEX_INLINE_BUILD_LAYOUT_ATTESTED profile=${profile} kernel_source=${kernelMemorySource.kind}:${kernelMemorySourceLabel} kernel_memory_index=${kernelMemorySource.index} private=${privateIndex} backing=${backingIndex} memory64=${kernelMemory.memory64} shared=${kernelMemory.shared} min=${kernelMemory.min} max=${kernelMemory.max ?? 'none'} st_m=${cpuLayout.st_m_offset} tlb_r=${cpuLayout.tlb_r_offset} tlb_w=${cpuLayout.tlb_w_offset}`);

// SPDX-License-Identifier: MIT
// CI preload for the explicit H3 Group C host bridge.  All resolver calls are
// synchronous and delegated into this boot's live kwemu current-MM exports.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const H3_SHA256 =
  '998f352ddc29a73b1cd304eb10cb74b343746de9b33a831d0546b78c28ae3f0b';
const EXPECTED_IMPORTS = [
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
const REQUIRED_EXPORTS = [
  'memory',
  'kwfex_ft_out_base',
  'kwfex_ft_out_cap',
  'kwfex_ft_vk_cmd_copy_buffer',
  'kwfex_ft_vk_update_descriptor_sets',
  'kwfex_guestva_reset_fault',
  'kwfex_guestva_fault_code',
];
const GUEST_FAULT = 1;
const FALLBACK_UNSUPPORTED = 3;
const OUT_HEADER_BYTES = 64;
const OUT_MAGIC = 0x5446574b;

const modulePath = process.env.KWFEX_H3_MODULE_PATH;
assert.ok(modulePath, 'KWFEX_H3_MODULE_PATH is required for Group C');
const wasmBytes = readFileSync(modulePath);
assert.equal(
  createHash('sha256').update(wasmBytes).digest('hex'),
  H3_SHA256,
  'H3 artifact SHA-256 mismatch',
);
const bodyModule = new WebAssembly.Module(wasmBytes);
const imports = WebAssembly.Module.imports(bodyModule);
assert.ok(imports.every((item) => item.kind === 'function'),
  'Group C may import only resolver functions');
const importShape = imports.map((item) => `${item.module}.${item.name}`).sort();
assert.deepEqual(importShape, [...EXPECTED_IMPORTS].sort(),
  'Group C module must have exactly the checked GuestVA imports');
const exportNames = new Set(WebAssembly.Module.exports(bodyModule)
  .map((item) => item.name));
for (const name of REQUIRED_EXPORTS)
  assert.ok(exportNames.has(name), `H3 export missing: ${name}`);

let active = null;
let instance = null;
let dispatchCalls = 0;
let guestVaImportCalls = 0;

function kernelExport(name, args) {
  assert.ok(active, 'GuestVA import escaped the synchronous dispatch frame');
  const fn = active.kernel[name];
  assert.equal(typeof fn, 'function', `kwemu export missing: ${name}`);
  guestVaImportCalls++;
  return fn(...args);
}

function address(value) {
  return typeof value === 'bigint' ? value : BigInt(value);
}

function u32(value) {
  return Number(BigInt.asUintN(32, address(value)));
}

function instantiateBody() {
  if (instance)
    return instance;
  const guestva = {
    load_u8: (va) => kernelExport('kwfex_gva_load_u8_v1',
      [active.cpu, address(va)]),
    load_u16: (va) => kernelExport('kwfex_gva_load_u16_v1',
      [active.cpu, address(va)]),
    load_u32: (va) => kernelExport('kwfex_gva_load_u32_v1',
      [active.cpu, address(va)]),
    load_u64: (va) => kernelExport('kwfex_gva_load_u64_v1',
      [active.cpu, address(va)]),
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
  instance = new WebAssembly.Instance(bodyModule, { kwfex_guestva: guestva });
  return instance;
}

function packed(status, bytes = 0) {
  return (BigInt(bytes >>> 0) << 32n) | BigInt(status >>> 0);
}

function toIndex(value, label) {
  const number = typeof value === 'bigint' ? Number(value) : Number(value);
  assert.ok(Number.isSafeInteger(number) && number >= 0,
    `${label} is outside the supported index range`);
  return number;
}

function copyH3Output(kernel, memory, cpu, resultVa, bodyExports, op) {
  const outputBase = toIndex(bodyExports.kwfex_ft_out_base(), 'H3 output pointer');
  const capacity = bodyExports.kwfex_ft_out_cap() >>> 0;
  assert.ok(capacity >= OUT_HEADER_BYTES && capacity <= 0x100000,
    'unexpected H3 output capacity');
  const bodyBytes = new Uint8Array(bodyExports.memory.buffer);
  const bodyView = new DataView(bodyBytes.buffer, bodyBytes.byteOffset,
    bodyBytes.byteLength);
  assert.ok(outputBase + OUT_HEADER_BYTES <= bodyBytes.length,
    'H3 header outside private memory');
  const committed = bodyView.getUint32(outputBase, true);
  const payloadBytes = bodyView.getUint32(outputBase + 4, true);
  if (committed !== 1)
    return packed(GUEST_FAULT, 0);
  assert.ok(payloadBytes <= capacity - OUT_HEADER_BYTES,
    'H3 payload exceeds private output capacity');
  assert.equal(bodyView.getUint32(outputBase + 8, true), OUT_MAGIC,
    'H3 output magic mismatch');
  assert.equal(bodyView.getUint32(outputBase + 12, true), op,
    'H3 output op mismatch');
  const outputBytes = OUT_HEADER_BYTES + payloadBytes;
  assert.ok(outputBase + outputBytes <= bodyBytes.length,
    'H3 output exceeds private memory');
  const stagingWirePointer = kernel.kwfex_gva_external_stage_v1();
  const stagingPointer = toIndex(stagingWirePointer,
    'kwemu private stage pointer');
  const kernelBytes = new Uint8Array(memory.buffer);
  assert.ok(stagingPointer + outputBytes <= kernelBytes.length,
    'kwemu private stage outside linear memory');
  kernelBytes.set(bodyBytes.subarray(outputBase, outputBase + outputBytes),
    stagingPointer);
  const writeStatus = kernel.kwfex_gva_copy_to_v1(
    cpu, address(resultVa), outputBytes, stagingWirePointer);
  if (writeStatus !== 0)
    return packed(GUEST_FAULT, 0);
  return packed(0, outputBytes);
}

function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
  dispatchCalls++;
  active = { kernel, memory, cpu };
  try {
    const body = instantiateBody();
    body.exports.kwfex_guestva_reset_fault();
    let status;
    if ((op >>> 0) === 1) {
      status = body.exports.kwfex_ft_vk_cmd_copy_buffer(
        address(a0), address(a1), address(a2), u32(a3), u32(a4),
        address(a5));
    } else if ((op >>> 0) === 2) {
      status = body.exports.kwfex_ft_vk_update_descriptor_sets(
        address(a0), u32(a1), u32(a2), address(a3), address(a4));
    } else {
      return packed(FALLBACK_UNSUPPORTED, 0);
    }
    const guestFault = body.exports.kwfex_guestva_fault_code() >>> 0;
    if (guestFault !== 0)
      status = GUEST_FAULT;
    status >>>= 0;
    if (status !== 0)
      return packed(status, 0);
    return copyH3Output(kernel, memory, cpu, resultVa, body.exports, op >>> 0);
  } finally {
    active = null;
  }
}

globalThis.__kwfexFastmemHost = { dispatch };
process.on('exit', () => {
  process.stderr.write(
    `KWFEX_FT_GROUP_C_HOST calls=${dispatchCalls} guestva_imports=${guestVaImportCalls}\n`);
});

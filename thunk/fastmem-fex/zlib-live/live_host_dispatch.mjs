// SPDX-License-Identifier: MIT
// Synchronous #96 GuestVA bridge to H3's pinned resident Wasm32 zlib host.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';

const OP_ZLIB_UNCOMPRESS = 3;
const STATUS_OK = 0;
const STATUS_GUEST_FAULT = 1;
const STATUS_INVALID_ARG = 2;
const STATUS_FALLBACK = 3;
const MAX_SOURCE = 262144;
const MAX_DEST = 1048576;
const CHUNK = 65536;
const U64_MAX = 0xffffffffffffffffn;

assert.equal(process.env.KWFEX_ZLIB_HOST_MODE, 'resident-wasm',
  'the resident zlib host is enabled only by the explicit Mixed-MM CI arm');
const wasmPath = process.env.KWFEX_ZLIB_WASM_PATH;
const loaderPath = process.env.KWFEX_ZLIB_WASM_LOADER;
assert.ok(wasmPath && loaderPath, 'pinned H3 Wasm host and loader paths are required');
const { createZlibWasmHost } = await import(pathToFileURL(loaderPath).href);
const wasmBytes = new Uint8Array(readFileSync(wasmPath));
const residentHost = await createZlibWasmHost(wasmBytes);
assert.equal(residentHost.getStats().instanceCount, 1, 'one resident H3 Wasm instance required');
process.stderr.write(`KWFEX_ZLIB_RESIDENT_WASM_INIT instances=1 imports=0 wasm_sha256=${createHash('sha256').update(wasmBytes).digest('hex')}\n`);

const stats = {
  replacement_hits: 0,
  calls_still_delegated_to_x86: 0,
  fallbacks: 0,
  faults: 0,
  rejects: 0,
  read_bytes: 0,
  write_bytes: 0,
  bridge_crossings: 0,
  resident_wasm_calls: 0,
  destlen_zero_on_output_fault: 0,
};

function asU64(value) {
  return BigInt.asUintN(64, typeof value === 'bigint' ? value : BigInt(value));
}

function asIndex(value, label) {
  const index = Number(value);
  assert.ok(Number.isSafeInteger(index) && index >= 0, `${label} out of range`);
  return index;
}

function pack(status, bytes = 0) {
  return (BigInt(bytes >>> 0) << 32n) | BigInt(status >>> 0);
}

function lastStatus(kernel) {
  return Number(kernel.kwfex_gva_last_status_v1()) >>> 0;
}

function stagePointer(kernel) {
  return asIndex(kernel.kwfex_gva_external_stage_v1(), 'external stage');
}

function stageArgument(kernel, stage) {
  return typeof kernel.kwfex_gva_external_stage_v1() === 'bigint'
    ? BigInt(stage)
    : stage;
}

function preflight(kernel, cpu, va, len) {
  if (len === 0)
    return STATUS_OK;
  const amount = BigInt(len);
  if (va > U64_MAX - amount)
    return STATUS_GUEST_FAULT;
  return Number(kernel.kwfex_gva_check_write_v1(cpu, va, len)) >>> 0;
}

function readGuest(kernel, memory, cpu, va, len) {
  const out = Buffer.alloc(len);
  const stage = stagePointer(kernel);
  let offset = 0;
  while (offset < len) {
    const step = Math.min(CHUNK, len - offset);
    const status = Number(kernel.kwfex_gva_copy_from_v1(
      cpu, va + BigInt(offset), step, stageArgument(kernel, stage))) >>> 0;
    if (status !== STATUS_OK) {
      process.stderr.write(`KWFEX_ZLIB_GVA_READ_FAULT va=0x${(va + BigInt(offset)).toString(16)} len=${step} status=${status || lastStatus(kernel)}\n`);
      return { status: status || lastStatus(kernel), bytes: null };
    }
    out.set(new Uint8Array(memory.buffer, stage, step), offset);
    offset += step;
  }
  stats.read_bytes += len;
  return { status: STATUS_OK, bytes: out };
}

function writeGuest(kernel, memory, cpu, va, bytes, label = 'span') {
  const rangeStatus = preflight(kernel, cpu, va, bytes.length);
  if (rangeStatus !== STATUS_OK) {
    process.stderr.write(`KWFEX_ZLIB_GVA_WRITE_FAULT label=${label} phase=preflight va=0x${va.toString(16)} len=${bytes.length} status=${rangeStatus}\n`);
    return rangeStatus;
  }
  const stage = stagePointer(kernel);
  let offset = 0;
  while (offset < bytes.length) {
    const step = Math.min(CHUNK, bytes.length - offset);
    new Uint8Array(memory.buffer, stage, step).set(bytes.subarray(offset, offset + step));
    const status = Number(kernel.kwfex_gva_copy_to_v1(
      cpu, va + BigInt(offset), step, stageArgument(kernel, stage))) >>> 0;
    if (status !== STATUS_OK) {
      process.stderr.write(`KWFEX_ZLIB_GVA_WRITE_FAULT label=${label} phase=copy va=0x${(va + BigInt(offset)).toString(16)} len=${step} offset=${offset} status=${status || lastStatus(kernel)}\n`);
      return status || lastStatus(kernel);
    }
    offset += step;
  }
  stats.write_bytes += bytes.length;
  return STATUS_OK;
}

function makeGuestMm(kernel, memory, cpu, callState) {
  return {
    loadU64(va) {
      const value = kernel.kwfex_gva_load_u64_v1(cpu, va);
      const status = lastStatus(kernel);
      if (status !== STATUS_OK)
        return { status, value: 0n };
      stats.read_bytes += 8;
      return { status: STATUS_OK, value: BigInt.asUintN(64, BigInt(value)) };
    },
    storeU64(va, value) {
      const bytes = Buffer.alloc(8);
      bytes.writeBigUInt64LE(asU64(value), 0);
      return writeGuest(kernel, memory, cpu, va, bytes, 'destlen');
    },
    readSpan(va, len) {
      return readGuest(kernel, memory, cpu, va, len);
    },
    writeSpan(va, bytes) {
      const status = writeGuest(kernel, memory, cpu, va, bytes, 'output');
      if (status !== STATUS_OK)
        callState.outputWriteFault = true;
      return status;
    },
  };
}

function overlaps(a, aLen, b, bLen) {
  if (aLen === 0n || bLen === 0n)
    return false;
  if (a > U64_MAX - aLen || b > U64_MAX - bLen)
    return true;
  return a < b + bLen && b < a + aLen;
}

function encodeResult(result) {
  const out = Buffer.alloc(64);
  out.writeUInt32LE(result.committed >>> 0, 0);
  out.writeUInt32LE(result.payloadBytes >>> 0, 4);
  out.writeUInt32LE(result.magic >>> 0, 8);
  out.writeUInt32LE(result.opId >>> 0, 12);
  out.writeInt32LE(result.countA | 0, 16);
  out.writeUInt32LE(result.countB >>> 0, 20);
  out.writeBigUInt64LE(asU64(result.totalBytes), 24);
  const digest = Buffer.from(result.digestHex, 'hex');
  assert.equal(digest.length, 32, 'resident zlib result digest has wrong size');
  digest.copy(out, 32);
  return out;
}

function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
  if ((op >>> 0) !== OP_ZLIB_UNCOMPRESS)
    return pack(STATUS_FALLBACK, 0);
  stats.bridge_crossings++;
  const destVa = asU64(a0);
  const destLenVa = asU64(a1);
  const sourceVa = asU64(a2);
  const sourceLen = asU64(a3);
  const thunkIdVa = asU64(a4);
  const resultAddress = asU64(resultVa);
  if (asU64(a5) !== 32n) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }
  if (destLenVa === 0n || destLenVa > U64_MAX - 8n ||
      thunkIdVa > U64_MAX - 32n || resultAddress > U64_MAX - 64n ||
      (sourceLen !== 0n && sourceVa > U64_MAX - sourceLen)) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  if (sourceLen > BigInt(MAX_SOURCE) || sourceLen > BigInt(Number.MAX_SAFE_INTEGER)) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }

  const destLenRead = kernel.kwfex_gva_load_u64_v1(cpu, destLenVa);
  if (lastStatus(kernel) !== STATUS_OK) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  stats.read_bytes += 8;
  const destCap = asU64(destLenRead);
  if (destCap > BigInt(MAX_DEST)) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }
  if (destCap !== 0n && (destVa === 0n || destVa > U64_MAX - destCap)) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  if (overlaps(destVa, destCap, destLenVa, 8n) ||
      overlaps(destVa, destCap, resultAddress, 64n) ||
      overlaps(destLenVa, 8n, resultAddress, 64n) ||
      overlaps(destVa, destCap, sourceVa, sourceLen) ||
      overlaps(destLenVa, 8n, sourceVa, sourceLen) ||
      overlaps(resultAddress, 64n, sourceVa, sourceLen) ||
      overlaps(destVa, destCap, thunkIdVa, 32n) ||
      overlaps(destLenVa, 8n, thunkIdVa, 32n) ||
      overlaps(resultAddress, 64n, thunkIdVa, 32n)) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }

  /* Stock uncompress2 stores zero to *destLen before its first output write.
   * Preflight that store and the transport result before H3 can commit output. */
  for (const [va, len] of [[destLenVa, 8], [resultAddress, 64]]) {
    if (preflight(kernel, cpu, va, len) !== STATUS_OK) {
      stats.faults++;
      return pack(STATUS_GUEST_FAULT, 0);
    }
  }
  /* Reject read-only, unmapped, or COW output spans before host inflate starts.
   * A Mixed preflight rejection must preserve all guest state; stock x86's
   * destLen=0-before-output behavior is checked separately by the guest test. */
  if (destCap !== 0n) {
    const destinationStatus = preflight(kernel, cpu, destVa, Number(destCap));
    if (destinationStatus !== STATUS_OK) {
      stats.faults++;
      process.stderr.write(`KWFEX_ZLIB_DEST_PREFLIGHT_REJECT status=${destinationStatus} destlen=preserved output=unchanged\n`);
      return pack(STATUS_GUEST_FAULT, 0);
    }
  }
  const hashRead = readGuest(kernel, memory, cpu, thunkIdVa, 32);
  if (hashRead.status !== STATUS_OK) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }

  const callState = { outputWriteFault: false };
  stats.resident_wasm_calls++;
  const host = residentHost.dispatch({
    destVa,
    destLenVa,
    sourceVa,
    sourceLen,
    thunkId: new Uint8Array(hashRead.bytes),
  }, makeGuestMm(kernel, memory, cpu, callState));
  if (host.transportRc === STATUS_FALLBACK || host.transportRc === STATUS_INVALID_ARG) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }
  if (host.transportRc !== STATUS_OK) {
    if (callState.outputWriteFault) {
      const zeroLength = Buffer.alloc(8);
      if (writeGuest(kernel, memory, cpu, destLenVa, zeroLength, 'destlen-reset') === STATUS_OK)
        stats.destlen_zero_on_output_fault++;
    }
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  if (host.zlibRc !== 0) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }

  const result = host.result;
  if (!result || result.committed !== 1 || result.magic !== 0x5446574b ||
      result.opId !== OP_ZLIB_UNCOMPRESS || result.countA !== 0 ||
      result.countB !== STATUS_OK || result.totalBytes > destCap ||
      !/^[0-9a-f]{64}$/.test(result.digestHex)) {
    stats.rejects++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  const resultBytes = encodeResult(result);
  const outputSha = result.digestHex;
  const resultStatus = writeGuest(kernel, memory, cpu, resultAddress, resultBytes, 'result-header');
  if (resultStatus !== STATUS_OK) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  stats.replacement_hits++;
  process.stderr.write(`KWFEX_ZLIB_HOST_RESULT output_bytes=${result.totalBytes} sha256=${outputSha} committed=1 host=resident-wasm\n`);
  return pack(STATUS_OK, resultBytes.length);
}

globalThis.__kwfexFastmemHost = { dispatch };
globalThis.__kwfexZlibStats = stats;
process.on('exit', () => {
  const hostStats = residentHost.getStats();
  residentHost.destroy();
  process.stderr.write(`KWFEX_ZLIB_HOST_SUMMARY mode=resident-wasm resident_wasm_instances=${hostStats.instanceCount} resident_wasm_destroyed=${residentHost.getStats().destroyed} resident_wasm_calls=${stats.resident_wasm_calls} resident_wasm_host_hits=${hostStats.hits} replacement_hits=${stats.replacement_hits} calls_still_delegated_to_x86=${stats.calls_still_delegated_to_x86} fallbacks=${stats.fallbacks} faults=${stats.faults} rejects=${stats.rejects} read_bytes=${stats.read_bytes} write_bytes=${stats.write_bytes} bridge_crossings=${stats.bridge_crossings} destlen_zero_on_output_fault=${stats.destlen_zero_on_output_fault}\n`);
});

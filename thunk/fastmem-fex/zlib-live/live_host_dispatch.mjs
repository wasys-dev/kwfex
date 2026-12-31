// SPDX-License-Identifier: MIT
// Synchronous #96 GuestVA bridge for the pinned H3 generated zlib host thunk.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';

const OP_ZLIB_UNCOMPRESS = 3;
const STATUS_OK = 0;
const STATUS_GUEST_FAULT = 1;
const STATUS_FALLBACK = 3;
const MAX_SOURCE = 262144;
const MAX_DEST = 1048576;
const CHUNK = 65536;
const U64_MAX = 0xffffffffffffffffn;
const workerPath = process.env.KWFEX_ZLIB_WORKER_PATH;
assert.ok(workerPath, 'KWFEX_ZLIB_WORKER_PATH is required');

const stats = {
  replacement_hits: 0,
  calls_still_delegated_to_x86: 0,
  fallbacks: 0,
  faults: 0,
  read_bytes: 0,
  write_bytes: 0,
  bridge_crossings: 0,
  host_elapsed_ns: [],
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

function readGuest(kernel, memory, cpu, va, len) {
  const out = Buffer.alloc(len);
  const stage = stagePointer(kernel);
  let offset = 0;
  while (offset < len) {
    const step = Math.min(CHUNK, len - offset);
    const status = Number(kernel.kwfex_gva_copy_from_v1(
      cpu, va + BigInt(offset), step, stageArgument(kernel, stage))) >>> 0;
    if (status !== STATUS_OK)
      return { status: status || lastStatus(kernel), bytes: null };
    out.set(new Uint8Array(memory.buffer, stage, step), offset);
    offset += step;
  }
  stats.read_bytes += len;
  return { status: STATUS_OK, bytes: out };
}

function preflight(kernel, cpu, va, len) {
  if (len === 0)
    return STATUS_OK;
  if (va > U64_MAX - BigInt(len))
    return STATUS_GUEST_FAULT;
  return Number(kernel.kwfex_gva_check_write_v1(cpu, va, len)) >>> 0;
}

function overlaps(a, aLen, b, bLen) {
  if (aLen === 0n || bLen === 0n)
    return false;
  if (a > U64_MAX - aLen || b > U64_MAX - bLen)
    return true;
  return a < b + bLen && b < a + aLen;
}

function writeGuest(kernel, memory, cpu, va, bytes) {
  const stage = stagePointer(kernel);
  let offset = 0;
  while (offset < bytes.length) {
    const step = Math.min(CHUNK, bytes.length - offset);
    new Uint8Array(memory.buffer, stage, step).set(bytes.subarray(offset, offset + step));
    const status = Number(kernel.kwfex_gva_copy_to_v1(
      cpu, va + BigInt(offset), step, stageArgument(kernel, stage))) >>> 0;
    if (status !== STATUS_OK)
      return status || lastStatus(kernel);
    offset += step;
  }
  stats.write_bytes += bytes.length;
  return STATUS_OK;
}

function put64le(buf, offset, value) {
  buf.writeBigUInt64LE(asU64(value), offset);
}

function runHost(hash, destVa, destLenVa, sourceVa, source, destCap) {
  const request = Buffer.alloc(4 + 32 + 40 + source.length);
  request.writeUInt32LE(0x31575a4b, 0); // KZW1
  hash.copy(request, 4);
  const args = 36;
  put64le(request, args + 0, destVa);
  put64le(request, args + 8, destLenVa);
  put64le(request, args + 16, sourceVa);
  put64le(request, args + 24, source.length);
  put64le(request, args + 32, destCap);
  source.copy(request, 76);
  const started = process.hrtime.bigint();
  const child = spawnSync(workerPath, [], {
    input: request,
    maxBuffer: 2 * 1024 * 1024,
    timeout: 30000,
  });
  const elapsed = process.hrtime.bigint() - started;
  stats.host_elapsed_ns.push(Number(elapsed));
  if (child.error || child.status !== 0 || child.signal || child.stdout.length < 96)
    return null;
  const reply = child.stdout;
  if (reply.readUInt32LE(0) !== 0x31525a4b)
    return null;
  const transport = reply.readUInt32LE(4);
  const zlibRc = reply.readInt32LE(8);
  const destLen = reply.readBigUInt64LE(16);
  const outputLen = reply.readBigUInt64LE(24);
  if (outputLen > BigInt(MAX_DEST) || 96 + Number(outputLen) !== reply.length)
    return null;
  return {
    transport,
    zlibRc,
    destLen,
    output: reply.subarray(96),
    result: reply.subarray(32, 96),
  };
}

function dispatch(kernel, memory, cpu, op, a0, a1, a2, a3, a4, a5, resultVa) {
  if ((op >>> 0) !== OP_ZLIB_UNCOMPRESS)
    return pack(STATUS_FALLBACK, 0);
  stats.bridge_crossings++;
  const destVa = asU64(a0);
  const destLenVa = asU64(a1);
  const sourceVa = asU64(a2);
  const sourceLenBig = asU64(a3);
  const thunkIdVa = asU64(a4);
  const resultAddress = asU64(resultVa);
  if (asU64(a5) !== 32n) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }
  if (destLenVa === 0n || destLenVa > U64_MAX - 8n ||
      thunkIdVa > U64_MAX - 64n || resultAddress > U64_MAX - 64n ||
      (sourceLenBig !== 0n && sourceVa > U64_MAX - sourceLenBig)) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  if (sourceLenBig > BigInt(MAX_SOURCE) ||
      sourceLenBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }
  const sourceLen = Number(sourceLenBig);
  const destLenRead = kernel.kwfex_gva_load_u64_v1(cpu, destLenVa);
  const statusAfterLen = lastStatus(kernel);
  if (statusAfterLen !== STATUS_OK) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  stats.read_bytes += 8;
  const destCapBig = asU64(destLenRead);
  if (destCapBig > BigInt(MAX_DEST)) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }
  if (destCapBig !== 0n && destVa > U64_MAX - destCapBig) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  if (
      overlaps(destVa, destCapBig, destLenVa, 8n) ||
      overlaps(destVa, destCapBig, resultAddress, 64n) ||
      overlaps(destLenVa, 8n, resultAddress, 64n) ||
      overlaps(destVa, destCapBig, sourceVa, sourceLenBig) ||
      overlaps(destLenVa, 8n, sourceVa, sourceLenBig) ||
      overlaps(resultAddress, 64n, sourceVa, sourceLenBig) ||
      overlaps(destVa, destCapBig, thunkIdVa, 64n) ||
      overlaps(destLenVa, 8n, thunkIdVa, 64n) ||
      overlaps(resultAddress, 64n, thunkIdVa, 64n)) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }
  const hashRead = readGuest(kernel, memory, cpu, thunkIdVa, 32);
  if (hashRead.status !== STATUS_OK) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  const sourceRead = readGuest(kernel, memory, cpu, sourceVa, sourceLen);
  if (sourceRead.status !== STATUS_OK) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  const host = runHost(hashRead.bytes, destVa, destLenVa, sourceVa,
    sourceRead.bytes, destCapBig);
  if (!host || host.transport !== STATUS_OK) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }
  /* H3's v1 host contract commits only Z_OK. Route error results to stock x86
   * before any guest write so zlib's native error-state semantics stay exact. */
  if (host.zlibRc !== 0) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }
  const result = Buffer.from(host.result);
  const output = Buffer.from(host.output);
  if (result.readUInt32LE(0) !== 1 || result.readUInt32LE(4) !== 0 ||
      result.readUInt32LE(8) !== 0x5446574b || result.readUInt32LE(12) !== OP_ZLIB_UNCOMPRESS ||
      result.readInt32LE(16) !== host.zlibRc || result.readUInt32LE(20) !== STATUS_OK ||
      result.readBigUInt64LE(24) !== BigInt(output.length)) {
    stats.fallbacks++;
    stats.calls_still_delegated_to_x86++;
    return pack(STATUS_FALLBACK, 0);
  }
  const outputSha = createHash('sha256').update(output).digest('hex');
  assert.equal(result.subarray(32, 64).toString('hex'), outputSha,
    'H3 host result digest does not match staged decompressed bytes');
  for (const [va, len] of [[destVa, output.length], [destLenVa, 8], [resultAddress, result.length]]) {
    const check = preflight(kernel, cpu, va, len);
    if (check !== STATUS_OK) {
      stats.faults++;
      return pack(STATUS_GUEST_FAULT, 0);
    }
  }
  let status = writeGuest(kernel, memory, cpu, destVa, output);
  if (status === STATUS_OK) {
    const lenBytes = Buffer.alloc(8);
    lenBytes.writeBigUInt64LE(host.destLen, 0);
    status = writeGuest(kernel, memory, cpu, destLenVa, lenBytes);
  }
  if (status === STATUS_OK)
    status = writeGuest(kernel, memory, cpu, resultAddress, result);
  if (status !== STATUS_OK) {
    stats.faults++;
    return pack(STATUS_GUEST_FAULT, 0);
  }
  stats.replacement_hits++;
  process.stderr.write(`KWFEX_ZLIB_HOST_RESULT output_bytes=${output.length} sha256=${outputSha} committed=1\n`);
  return pack(STATUS_OK, result.length);
}

globalThis.__kwfexFastmemHost = { dispatch };
globalThis.__kwfexZlibStats = stats;
process.on('exit', () => {
  process.stderr.write(`KWFEX_ZLIB_HOST_SUMMARY replacement_hits=${stats.replacement_hits} calls_still_delegated_to_x86=${stats.calls_still_delegated_to_x86} fallbacks=${stats.fallbacks} faults=${stats.faults} read_bytes=${stats.read_bytes} write_bytes=${stats.write_bytes} bridge_crossings=${stats.bridge_crossings}\n`);
  for (const elapsed of stats.host_elapsed_ns)
    process.stderr.write(`KWFEX_ZLIB_HOST_CALL elapsed_ns=${elapsed}\n`);
});

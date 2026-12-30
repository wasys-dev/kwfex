// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const [stockPath, mixedPath, rewrittenPath] = process.argv.slice(2);
assert.ok(stockPath && mixedPath && rewrittenPath,
  'usage: verify_live.mjs STOCK_LOG MIXED_LOG REWRITTEN_LOG');

function parseLog(path, arm) {
  const text = readFileSync(path, 'utf8').replaceAll('\r', '');
  assert.match(text, new RegExp(
    `KWFEX_FT_LIVE_PASS arm=${arm} cases=\\d+ fallback=\\d+`));
  assert.match(text, new RegExp(
    `KWFEX_FT_HIGH_ALIAS_RESIDENT arm=${arm} va=0x8000000000 pages=2`));
  assert.match(text, /kernel exited: halt \(code 0\)/);
  const cases = new Map();
  for (const line of text.split('\n')) {
    if (!line.startsWith('KWFEX_FT_CASE '))
      continue;
    const m = line.match(/^KWFEX_FT_CASE arm=(\w+) name=([\w-]+) fast=(\d+) status=(\d+) bytes=(\d+) hits=(\d+) reads=(\d+) faults=(\d+) writes=(\d+) read_bytes=(\d+) write_bytes=(\d+) fallback=(\d+) zero_before_fallback=(\d+) wire=([0-9a-f]+|none) elapsed_ns=(\d+)$/);
    assert.ok(m, `${arm}: malformed case line: ${line}`);
    assert.equal(m[1], arm);
    assert.ok(!cases.has(m[2]), `${arm}: duplicate case ${m[2]}`);
    const wire = m[14] === 'none' ? null : Buffer.from(m[14], 'hex');
    if (wire) {
      assert.equal(wire.length, Number(m[4]) === 0 ? 0 : Number(m[5]));
      assert.ok(wire.length >= 64);
      assert.equal(wire.readUInt32LE(0), 1);
      assert.equal(wire.readUInt32LE(8), 0x5446574b);
      const payloadLength = wire.readUInt32LE(4);
      assert.equal(payloadLength + 64, wire.length);
      assert.deepEqual(createHash('sha256')
        .update(wire.subarray(64, 64 + payloadLength)).digest(),
      wire.subarray(32, 64), `${arm}: payload SHA-256 is invalid`);
    } else {
      assert.equal(Number(m[4]), 1, `${arm}/${m[2]} must be a guest fault`);
      assert.equal(Number(m[5]), 0);
    }
    cases.set(m[2], {
      fast: Number(m[3]),
      status: Number(m[4]),
      bytes: Number(m[5]),
      hits: Number(m[6]),
      reads: Number(m[7]),
      faults: Number(m[8]),
      writes: Number(m[9]),
      readBytes: Number(m[10]),
      writeBytes: Number(m[11]),
      fallback: Number(m[12]),
      zeroBeforeFallback: Number(m[13]),
      wire,
      elapsedNs: Number(m[15]),
    });
  }
  return { text, cases };
}

const arms = [
  ['stock', parseLog(stockPath, 'stock')],
  ['mixed', parseLog(mixedPath, 'mixed')],
  ['rewritten', parseLog(rewrittenPath, 'rewritten')],
];
const expectedCases = [
  'copy-normal',
  'copy-wide-total-bytes',
  'copy-cross-output',
  'copy-cross-high-alias',
  'descriptor-nested',
  'descriptor-cross-high-alias',
  'unsupported-pnext-stock-fallback',
  'unsupported-copy-count-stock-fallback',
  'unsupported-image-type-stock-fallback',
  'stale-after-munmap',
  'stale-after-mremap',
  'current-after-mremap',
  'remap-reused-old-va',
  'mprotect-prot-none-input',
  'mprotect-cross-page-input-fault',
  'mprotect-readonly-result',
  'fork-cow-retry',
];
for (const [arm, parsed] of arms) {
  assert.deepEqual([...parsed.cases.keys()].sort(), [...expectedCases].sort(),
    `${arm}: exact case set mismatch`);
  const caseLines = parsed.text.split('\n')
    .filter((line) => line.startsWith('KWFEX_FT_CASE '));
  const normalLine = caseLines.findIndex((line) => line.includes('name=copy-normal '));
  const immediateFaultLine = caseLines.findIndex((line) =>
    line.includes('name=stale-after-munmap '));
  assert.ok(normalLine >= 0 && immediateFaultLine === normalLine + 1,
    `${arm}: failed call must immediately follow successful call`);
}

let totalOutputBytes = 0;
for (const name of expectedCases) {
  const reference = arms[0][1].cases.get(name);
  if (reference.wire) {
    const referenceSha = createHash('sha256').update(reference.wire).digest('hex');
    console.log(`KWFEX_FT_WIRE_MATCH arm=stock case=${name} bytes=${reference.bytes} sha256=${referenceSha}`);
  }
  for (const [arm, parsed] of arms.slice(1)) {
    const candidate = parsed.cases.get(name);
    assert.equal(candidate.status, reference.status,
      `${arm}/${name}: final status differs`);
    assert.equal(candidate.bytes, reference.bytes,
      `${arm}/${name}: result length differs`);
    assert.equal(candidate.hits, 1,
      `${arm}/${name}: x86-to-Wasm transport was not reached exactly once`);
    const isUnsupported = name.startsWith('unsupported-');
    const isFault = [
      'stale-after-munmap',
      'stale-after-mremap',
      'mprotect-prot-none-input',
      'mprotect-cross-page-input-fault',
      'mprotect-readonly-result',
    ].includes(name);
    assert.equal(candidate.fast,
      isUnsupported ? 3 : (isFault ? 1 : 0),
      `${arm}/${name}: expected direct thunk result before fallback`);
    assert.equal(candidate.fallback, isUnsupported ? 1 : 0,
      `${arm}/${name}: unexpected stock fallback count`);
    if (reference.wire) {
      assert.ok(candidate.wire, `${arm}/${name}: missing successful output`);
      assert.deepEqual(candidate.wire, reference.wire,
        `${arm}/${name}: byte-exact output differs`);
      assert.equal(candidate.wire.readBigUInt64LE(24),
        reference.wire.readBigUInt64LE(24),
        `${arm}/${name}: 64-bit extent differs`);
      const payloadLength = candidate.wire.readUInt32LE(4);
      const payloadDigest = candidate.wire.subarray(32, 64);
      assert.deepEqual(createHash('sha256')
        .update(candidate.wire.subarray(64, 64 + payloadLength)).digest(),
      payloadDigest, `${arm}/${name}: payload SHA-256 is invalid`);
      const sha = createHash('sha256').update(candidate.wire).digest('hex');
      console.log(`KWFEX_FT_WIRE_MATCH arm=${arm} case=${name} bytes=${candidate.bytes} sha256=${sha}`);
      if (name === 'copy-wide-total-bytes')
        assert.equal(candidate.wire.readBigUInt64LE(24), 0x100000123n,
          `${arm}: total_bytes above 32 bits was truncated`);
    } else {
      assert.equal(candidate.wire, null);
    }
  }
  if (reference.wire)
    totalOutputBytes += reference.wire.length;
  if (name.startsWith('unsupported-')) {
    assert.equal(reference.status, 0, `stock fallback ${name}`);
    for (const [arm, parsed] of arms.slice(1)) {
      const value = parsed.cases.get(name);
      assert.equal(value.fast, 3, `${arm}/${name}: missing fallback request`);
      assert.equal(value.fallback, 1, `${arm}/${name}: stock fallback not invoked`);
      assert.equal(value.zeroBeforeFallback, 1,
        `${arm}/${name}: unsupported path changed output before fallback`);
    }
  }
}

const wideTotal = arms[0][1].cases.get('copy-wide-total-bytes').wire;
assert.ok(wideTotal, 'wide-total-bytes case missing');

for (const name of [
  'stale-after-munmap',
  'stale-after-mremap',
  'mprotect-prot-none-input',
  'mprotect-cross-page-input-fault',
  'mprotect-readonly-result',
]) {
  for (const [arm, parsed] of arms)
    assert.equal(parsed.cases.get(name).status, 1,
      `${arm}/${name}: expected guest fault`);
}

const timings = [];
for (const [arm, parsed] of arms) {
  const summary = parsed.text.match(
    new RegExp(`KWFEX_FT_SUMMARY arm=${arm} calls=(\\d+) fallback=(\\d+) hits=(\\d+) reads=(\\d+) faults=(\\d+) writes=(\\d+) read_bytes=(\\d+) write_bytes=(\\d+) high_va=(0x[0-9a-f]+)`));
  assert.ok(summary, `${arm}: summary missing`);
  const hitCount = Number(summary[3]);
  assert.equal(summary[9], '0x8000000000',
    `${arm}: high alias is not exactly 512 GiB`);
  const caseOutputBytes = [...parsed.cases.values()]
    .reduce((sum, value) => sum + value.bytes, 0);
  console.log(`KWFEX_FT_COUNTERS arm=${arm} calls=${summary[1]} fallback=${summary[2]} hits=${summary[3]} guestva_reads=${summary[4]} guestva_faults=${summary[5]} guestva_writes=${summary[6]} guestva_read_bytes=${summary[7]} guestva_write_bytes=${summary[8]} case_output_bytes=${caseOutputBytes} high_va=${summary[9]}`);
  if (arm === 'stock')
    assert.equal(hitCount, 0);
  else
    assert.ok(hitCount > 0, `${arm}: no actual x86-to-Wasm transport hits`);
  const timingMatches = [...parsed.text.matchAll(
    new RegExp(`KWFEX_FT_TIMING arm=${arm} op=([^ ]+) iterations=(\\d+) elapsed_ns=(\\d+) bytes=(\\d+) read_bytes=(\\d+) write_bytes=(\\d+)`, 'g'))];
  assert.equal(timingMatches.length, 2, `${arm}: both operation timings required`);
  for (const match of timingMatches) {
    assert.equal(Number(match[2]), 64);
    timings.push({ arm, op: match[1], elapsedNs: Number(match[3]),
      bytes: Number(match[4]), readBytes: Number(match[5]),
      writeBytes: Number(match[6]) });
  }
  if (arm === 'rewritten') {
    const host = parsed.text.match(
      /KWFEX_FT_GROUP_C_HOST calls=(\d+) guestva_imports=(\d+)/);
    assert.ok(host, 'Group C host bridge summary missing');
    assert.ok(Number(host[1]) > 0 && Number(host[2]) > 0,
      'Group C did not make live GuestVA resolver imports');
  }
  if (arm !== 'stock') {
    assert.match(parsed.text,
      new RegExp(`KWFEX_FT_COW_PROBE arm=${arm} first_status=1 unchanged=1`));
  } else {
    assert.doesNotMatch(parsed.text, /KWFEX_FT_COW_PROBE arm=stock/);
  }
}

console.log(`KWFEX_FT_PARITY_PASS cases=${expectedCases.length} total_reference_bytes=${totalOutputBytes} stock=1 mixed=1 rewritten=1`);
for (const timing of timings)
  console.log(`KWFEX_FT_TIMING_SUMMARY arm=${timing.arm} op=${timing.op} iterations=64 elapsed_ns=${timing.elapsedNs} bytes_per_call=${timing.bytes} guestva_read_bytes=${timing.readBytes} guestva_write_bytes=${timing.writeBytes}`);

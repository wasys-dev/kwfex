// SPDX-License-Identifier: MIT
// Correctness-only Stock-x86 vs resident-Wasm Mixed-MM proof verifier.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const [width, stockPath, mixedPath] = process.argv.slice(2);
assert.ok((width === '32' || width === '64') && stockPath && mixedPath,
  'usage: verify_live.mjs 32|64 STOCK MIXED');

function readTrial(path) {
  const text = readFileSync(path, 'utf8').replaceAll('\r', '');
  assert.match(text, /kernel exited: halt \(code 0\)/, `${path}: guest did not halt cleanly`);
  const pass = text.match(/KWFEX_ZLIB_LIVE_PASS arm=(stock|mixed) cases=(\d+) high_va=(0x[0-9a-f]+) clean_exit=1/);
  assert.ok(pass, `${path}: live pass marker missing`);
  const arm = pass[1];
  assert.equal(pass[2], '10');
  assert.equal(pass[3], '0x8000000000');
  const cases = new Map();
  for (const line of text.split('\n')) {
    if (line.startsWith('KWFEX_ZLIB_CASE ')) {
      const m = line.match(/^KWFEX_ZLIB_CASE arm=(stock|mixed) name=([\w-]+) rc=(-?\d+) dest_len=(\d+) source_len=(\d+) output_bytes=(\d+) va=(high|low) sha256=([0-9a-f]{64})$/);
      assert.ok(m, `${path}: malformed case: ${line}`);
      assert.equal(m[1], arm);
      assert.ok(!cases.has(m[2]), `${path}: duplicate case ${m[2]}`);
      cases.set(m[2], { rc: Number(m[3]), destLen: m[4], sourceLen: m[5],
        outputBytes: m[6], va: m[7], sha256: m[8] });
    }
  }
  const summary = text.match(/KWFEX_ZLIB_GUEST_SUMMARY arm=(stock|mixed) native_fallbacks=(\d+) transport_calls=(\d+) transport_faults=(\d+) transport_fallbacks=(\d+)/);
  assert.ok(summary && summary[1] === arm, `${path}: guest counter summary missing`);
  if (arm === 'stock') {
    assert.equal(Number(summary[2]), 0, `${path}: stock arm unexpectedly delegated`);
    assert.equal(Number(summary[3]), 0, `${path}: stock arm unexpectedly used CPUID`);
  }
  if (arm === 'mixed') {
    assert.match(text, /KWFEX_ZLIB_RESIDENT_WASM_INIT instances=1 imports=0 wasm_sha256=[0-9a-f]{64}/,
      `${path}: zero-import resident Wasm init marker missing`);
    assert.ok(Number(summary[2]) >= 4, `${path}: expected disabled/error/size x86 fallbacks`);
    assert.ok(Number(summary[3]) >= 8, `${path}: x86 did not cross CPUID transport`);
    assert.ok(Number(summary[4]) >= 3, `${path}: missing read-only/unmapped/COW faults`);
    assert.ok(Number(summary[5]) >= 3, `${path}: missing pre-side-effect fallback counts`);
    const hostHashes = [...text.matchAll(/KWFEX_ZLIB_HOST_RESULT output_bytes=\d+ sha256=([0-9a-f]{64}) committed=1 host=resident-wasm/g)]
      .map((m) => m[1]);
    for (const value of cases.values())
      assert.ok(hostHashes.includes(value.sha256), `${path}: resident H3 host digest not witnessed`);
    const host = text.match(/KWFEX_ZLIB_HOST_SUMMARY mode=resident-wasm resident_wasm_instances=(\d+) resident_wasm_destroyed=(true|false) resident_wasm_calls=(\d+) resident_wasm_host_hits=(\d+) replacement_hits=(\d+) calls_still_delegated_to_x86=(\d+) fallbacks=(\d+) faults=(\d+) rejects=(\d+) read_bytes=(\d+) write_bytes=(\d+) bridge_crossings=(\d+) destlen_zero_on_output_fault=(\d+)/);
    assert.ok(host, `${path}: resident-Wasm host summary missing`);
    assert.equal(Number(host[1]), 1, `${path}: expected one resident host instance`);
    assert.equal(host[2], 'true', `${path}: resident Wasm instance not destroyed`);
    assert.ok(Number(host[3]) >= 6, `${path}: positive, zlib-error and COW calls did not reach resident Wasm`);
    assert.ok(Number(host[4]) >= 6, `${path}: resident Wasm call accounting mismatch`);
    assert.ok(Number(host[5]) >= 4, `${path}: positive and COW replacements missing`);
    assert.ok(Number(host[6]) >= 2 && Number(host[7]) >= 2, `${path}: zlib error fallbacks missing`);
    assert.ok(Number(host[8]) >= 3, `${path}: checked-MM faults missing`);
    assert.ok(Number(host[10]) > 0 && Number(host[11]) > 0, `${path}: GuestVA byte counters empty`);
    assert.ok(Number(host[12]) >= 9, `${path}: bridge crossings missing`);
    assert.equal(Number(host[13]), 0, `${path}: preflight rejection must preserve destLen`);
  }
  return { path, arm, text, cases };
}

const trials = [readTrial(stockPath), readTrial(mixedPath)];
assert.deepEqual(trials.map((t) => t.arm), ['stock', 'mixed'], 'one Stock then one Mixed proof boot required');
const positiveNames = ['asset-64k-low', 'asset-256k-high', 'asset-1m-high'];
const expectedSizes = new Map([
  ['asset-64k-low', { outputBytes: '65536', va: 'low' }],
  ['asset-256k-high', { outputBytes: '262144', va: 'high' }],
  ['asset-1m-high', { outputBytes: '1048576', va: 'high' }],
]);
const faultNames = ['readonly-dest', 'unmapped-dest'];
const negativeNames = ['buf-error-small-dest', 'data-error-corrupt-stream'];
for (const trial of trials) {
  assert.deepEqual([...trial.cases.keys()].sort(), [...positiveNames].sort(),
    `${trial.path}: positive case set mismatch`);
  assert.match(trial.text, /KWFEX_ZLIB_COW arm=(stock|mixed) child_ok=1 parent_unchanged=1 output_bytes=65536/);
  for (const name of faultNames) {
    const negative = trial.text.match(new RegExp(
      `KWFEX_ZLIB_NEGATIVE arm=${trial.arm} name=${name} fault=(\\d) bytes_unchanged=1 dest_len=(\\d+) expected_dest_len=(\\d+) old_len=(\\d+)`));
    assert.ok(negative, `${trial.path}/${name}: exact negative fault record missing`);
    assert.equal(negative[2], negative[3], `${trial.path}/${name}: destLen differs from arm expectation`);
    assert.equal(negative[4], '8192', `${trial.path}/${name}: unexpected original destLen`);
    assert.equal(negative[1], trial.arm === 'stock' ? '1' : '0',
      `${trial.path}/${name}: signal behavior differs from the arm contract`);
    const faultState = trial.text.match(new RegExp(
      `KWFEX_ZLIB_FAULT_STATE arm=${trial.arm} name=${name === 'readonly-dest' ? 'readonly' : 'unmapped'} first_diff=(\\d+) dest_len=(\\d+) old_len=(\\d+) caught=(\\d)`));
    assert.ok(faultState, `${trial.path}/${name}: fault-state record missing`);
    assert.equal(faultState[1], name === 'readonly-dest' ? '16384' : '12288',
      `${trial.path}/${name}: output bytes changed`);
    assert.equal(faultState[2], trial.arm === 'stock' ? '0' : '8192',
      `${trial.path}/${name}: arm-specific destLen state mismatch`);
    assert.equal(faultState[3], '8192', `${trial.path}/${name}: old destLen mismatch`);
    assert.equal(faultState[4], trial.arm === 'stock' ? '1' : '0',
      `${trial.path}/${name}: caught-signal state mismatch`);
  }
  assert.match(trial.text, new RegExp(`KWFEX_ZLIB_FALLBACK arm=${trial.arm} name=source-over-cap source_len=\\d+ rc=0 dest_len=327680 sha256=[0-9a-f]{64}`));
}
for (const name of positiveNames) {
  const reference = trials[0].cases.get(name);
  for (const trial of trials) {
    const current = trial.cases.get(name);
    assert.equal(current.rc, 0, `${trial.path}/${name}: rc`);
    assert.equal(current.destLen, reference.destLen, `${trial.path}/${name}: destLen`);
    assert.equal(current.outputBytes, reference.outputBytes, `${trial.path}/${name}: length`);
    assert.equal(current.sha256, reference.sha256, `${trial.path}/${name}: SHA-256`);
    const expected = expectedSizes.get(name);
    assert.equal(current.outputBytes, expected.outputBytes, `${trial.path}/${name}: output size`);
    assert.equal(current.destLen, expected.outputBytes, `${trial.path}/${name}: exact destLen`);
    assert.equal(current.va, expected.va, `${trial.path}/${name}: VA class`);
    if (name !== 'asset-1m-high')
      assert.ok(Number(current.sourceLen) > 4096, `${trial.path}/${name}: source did not span pages`);
    else
      assert.ok(Number(current.sourceLen) <= 262144, `${trial.path}/${name}: source exceeds resident input capacity`);
  }
}
for (const name of negativeNames) {
  const find = (trial) => trial.text.match(new RegExp(
    `KWFEX_ZLIB_NEGATIVE arm=${trial.arm} name=${name} rc=(-?\\d+) dest_len=(\\d+) x86_fallbacks=\\d+ dest_sha256=([0-9a-f]{64})`));
  const reference = find(trials[0]);
  assert.ok(reference, `${trials[0].path}/${name}: missing`);
  for (const trial of trials) {
    const current = find(trial);
    assert.ok(current, `${trial.path}/${name}: missing`);
    assert.equal(current[1], reference[1], `${trial.path}/${name}: rc parity`);
    assert.equal(current[2], reference[2], `${trial.path}/${name}: destLen parity`);
    assert.equal(current[3], reference[3], `${trial.path}/${name}: output state parity`);
  }
}
const overCap = trials.map((trial) => trial.text.match(new RegExp(
  `KWFEX_ZLIB_FALLBACK arm=${trial.arm} name=source-over-cap source_len=(\\d+) rc=(\\d+) dest_len=(\\d+) sha256=([0-9a-f]{64})`)));
assert.ok(overCap.every(Boolean), 'oversized-source fallback evidence missing');
assert.ok(overCap.every((m) => m[1] === overCap[0][1] && m[2] === overCap[0][2] &&
  m[3] === overCap[0][3] && m[4] === overCap[0][4]), 'oversized-source fallback parity mismatch');
console.log(`KWFEX_ZLIB_RESIDENT_WASM_AB_PASS width=${width} arms=stock,mixed cases=${positiveNames.length} error_fallbacks=${negativeNames.length} fault_controls=${faultNames.length} cow=1 resident_instances=1 performance_claim=false`);

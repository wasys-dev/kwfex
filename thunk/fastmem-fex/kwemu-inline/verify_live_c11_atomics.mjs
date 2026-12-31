// SPDX-License-Identifier: MIT
// Verifies the C1 atomics module against the live ABI 10 Linux guest logs.
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

const [up64Path, up32Path, reportPath] = process.argv.slice(2);
assert.ok(up64Path && up32Path && reportPath,
  'usage: verify_live_c11_atomics.mjs up64.out up32.out report.json');

const expectedModuleSha256 = {
  up64: 'f29c9888fe7789352ddbf0417b2ff8ceb265929b47282f8c11b6295cdf3a5b95',
  up32: 'bbbfc5ecd070c21daa04e9b7f959ecb03af06bfc17885edf4789993acc5f2463',
};

function parseProfile(path, profile, width) {
  const text = readFileSync(path, 'utf8');
  assert.doesNotMatch(text, /KWFEX_LIVE_C11_ATOMICS_FAIL|Kernel panic|wasm trap/,
    `${profile}: live atomics guest reported a failure`);
  assert.match(text,
    new RegExp(`kernel exited: halt \\(code 0\\)`),
    `${profile}: live Linux kernel did not halt cleanly`);
  assert.ok(text.includes(
    `KWFEX_INLINE_CLOSED width=${width} arm=inline code=0 kind=halt reason=halt`),
  `${profile}: inline VM closure marker missing`);
  assert.ok(text.includes(`KWFEX_LIVE_C11_ATOMICS_CLOSED width=${width} code=0 kind=halt reason=halt`),
    `${profile}: C11 atomics clean-closure marker missing`);
  assert.ok(text.includes(`KWFEX_INLINE_HOST_SUMMARY mode=d profile=${profile} module_sha256=`),
    `${profile}: live D host summary missing`);
  const guestLines = text.split(/\r?\n/).filter((line) =>
    line.startsWith('KWFEX_LIVE_C11_ATOMICS_PASS '));
  assert.equal(guestLines.length, 1,
    `${profile}: expected one live C11 atomics guest marker`);
  const marker = guestLines[0];
  for (const field of [
    `profile=${profile}`, 'ops=18', 'warm_guestva_imports=0',
    'warm_tlb_callbacks=0', 'warm_tlb_base_queries=0', 'ro_mutated=0',
    'code_flag_mutated=0', 'unmapped_trap=1', 'misaligned_trap=1',
    'halt=0', 'liveLinuxIntegration=true',
  ]) assert.ok(marker.includes(field), `${profile}: missing ${field}`);

  const hostActions = text.split(/\r?\n/).filter((line) =>
    line.startsWith('KWFEX_LIVE_C11_ATOMICS_HOST_ACTION '))
    .map((line) => {
      const jsonStart = line.indexOf('{');
      assert.notEqual(jsonStart, -1, `${profile}: malformed host action line`);
      return JSON.parse(line.slice(jsonStart));
    });
  assert.equal(hostActions.length, 5,
    `${profile}: expected positive, misaligned, read-only, code and unmapped host actions`);
  const byAction = new Map(hostActions.map((action) => [action.action, action]));
  assert.deepEqual([...byAction.keys()].sort(),
    ['code_flag', 'misaligned', 'positive', 'read_only', 'unmapped']);
  const positive = byAction.get('positive');
  assert.equal(positive.moduleSha256, expectedModuleSha256[profile]);
  assert.equal(positive.operationCount, 18);
  assert.equal(positive.wasmCalls, 29);
  assert.equal(positive.resultCount, 27);
  assert.equal(positive.operationGuestVaImports, 0);
  assert.equal(positive.operationTlbCallbacks, 0);
  assert.equal(positive.operationTlbBaseQueries, 0);
  assert.ok(BigInt(positive.readHits) > 0n && BigInt(positive.writeHits) > 0n,
    `${profile}: warm atomics did not record real inline read/write hits`);
  const expectedResultValues = [
    10n, 10n, 15n, 15n, 12n, 0x8cn, 0x0cn, 0x0fn, 0xa5n,
    0xa5n, 0xa5n, 0xa5n, 0x1234n,
    0x1_0000_0000n, 0x1_0000_0000n, 0x1_0000_0005n,
    0x1_0000_0005n, 0x1_0000_0003n, 0x1_0000_0003n,
    0x1_0000_0103n, 0x1_0000_0003n, 0x1_0000_0000n,
    0xdeadbeefcafebaben, 0xdeadbeefcafebaben,
    0xdeadbeefcafebaben, 0xdeadbeefcafebaben,
    0x123456789abcdef0n,
  ].map(String);
  assert.deepEqual(positive.resultValues, expectedResultValues,
    `${profile}: returned atomic old-value sequence differs`);
  for (const name of ['misaligned', 'read_only', 'code_flag', 'unmapped']) {
    const action = byAction.get(name);
    assert.equal(action.trapped, true, `${profile}: ${name} was not trapped`);
    assert.equal(action.bytesMutated, 0, `${profile}: ${name} mutated guest bytes`);
    if (action.requiredPageFault === 1) {
      assert.ok(action.faultAddress !== '0',
        `${profile}: ${name} Linux restart omitted fault address`);
      assert.equal(action.faultAccess, name === 'unmapped' ? 0 : 1,
        `${profile}: ${name} fault direction mismatch`);
    }
  }
  assert.equal(byAction.get('misaligned').requiredPageFault ?? 0, 0);
  const code = byAction.get('code_flag');
  assert.equal(code.codeFlagSet, true);
  assert.equal(code.directWriteHits, '0');
  assert.equal(code.codeFlagViolations, 0);
  const unmapped = byAction.get('unmapped');
  assert.equal(unmapped.requiredPageFault, 1,
    `${profile}: unmapped GuestVA did not reach the Linux page-fault path`);
  assert.equal(unmapped.faultAccess, 0,
    `${profile}: unmapped atomic load was not recorded as a read fault`);
  assert.notEqual(unmapped.faultAddress, '0',
    `${profile}: unmapped page fault omitted its exact fault address`);

  return {
    profile,
    width,
    liveLinuxIntegration: true,
    operations: positive.operationCount,
    wasmCalls: positive.wasmCalls,
    moduleSha256: positive.moduleSha256,
    warm: {
      guestVaImports: positive.operationGuestVaImports,
      tlbCallbacks: positive.operationTlbCallbacks,
      tlbBaseQueries: positive.operationTlbBaseQueries,
      readHits: positive.readHits,
      writeHits: positive.writeHits,
      prewarmGuestVaImports: positive.prewarmGuestVaImports,
      prewarmTlbCallbacks: positive.prewarmTlbCallbacks,
    },
    positiveResultValues: positive.resultValues,
    failures: {
      readOnlyMutated: byAction.get('read_only').bytesMutated,
      codeFlagMutated: code.bytesMutated,
      codeFlagViolations: code.codeFlagViolations,
      unmappedTrap: byAction.get('unmapped').trapped,
      misalignedTrap: byAction.get('misaligned').trapped,
    },
    actions: Object.fromEntries(byAction),
    guestMarker: marker,
    cleanHalt: true,
  };
}

const profiles = [parseProfile(up64Path, 'up64', 64),
  parseProfile(up32Path, 'up32', 32)];
const report = {
  schema: 'kwfex.live-abi10-c11-atomics.v1',
  c1Run: '52995542532',
  c1Head: '5e58a38b734b963b7a48d91630b51afc5a1d8cef',
  c1Artifact: '18342458170',
  c1ArtifactDigest:
    'sha256:0f0bac1d08829069dcde9ab531b231dbe803dd480471781d002fbc9c6790619d',
  operationsPerProfile: 18,
  profiles,
};
writeFileSync(reportPath,
  `${JSON.stringify(report, null, 2)}\n`);
for (const result of profiles) console.log(result.guestMarker);
console.log('KWFEX_LIVE_C11_ATOMICS_VERIFY_PASS profiles=2 ops=18 clean_halts=2 liveLinuxIntegration=true');

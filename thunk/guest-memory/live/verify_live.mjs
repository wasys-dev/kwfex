// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

function readArm(label, path) {
  const text = readFileSync(path, 'utf8').replaceAll('\r', '');
  assert.match(text, new RegExp(`KWFEX_VK_MM_LIVE_PASS arm=${label} `));
  assert.match(text, /kernel exited: halt \(code 0\)/);
  assert.match(text, /KWFEX_VK_MM_CASE arm=.*case=sparse rounds=12/);
  assert.match(text, /KWFEX_VK_MM_CASE arm=.*case=dense rounds=12/);
  const begin = text.match(new RegExp(`KWFEX_WIRE_BEGIN arm=${label} bytes=(\\d+)`));
  assert.ok(begin, `${label}: missing wire begin`);
  const chunks = [...text.matchAll(new RegExp(
    `^KWFEX_WIRE_CHUNK arm=${label} seq=(\\d+) data=([A-Za-z0-9+/=]+)$`, 'gm'))];
  const end = text.match(new RegExp(`KWFEX_WIRE_END arm=${label} chunks=(\\d+)`));
  assert.ok(end, `${label}: missing wire end`);
  assert.equal(Number(end[1]), chunks.length, `${label}: chunk count`);
  chunks.forEach((match, index) => assert.equal(Number(match[1]), index,
    `${label}: chunk sequence`));
  const wire = Buffer.from(chunks.map((match) => match[2]).join(''), 'base64');
  assert.equal(wire.length, Number(begin[1]), `${label}: wire length`);
  return { text, wire };
}

function decodeWire(wire, label) {
  let cursor = 0;
  let messages = 0;
  let payloadBytes = 0;
  while (cursor < wire.length) {
    assert.ok(cursor + 8 <= wire.length, `${label}: partial frame header`);
    const frameBody = wire.readUInt32LE(cursor);
    const jsonLength = wire.readUInt32LE(cursor + 4);
    const jsonPadded = (jsonLength + 3) & ~3;
    assert.ok(frameBody >= jsonPadded, `${label}: invalid frame lengths`);
    const frameLength = 8 + frameBody;
    assert.ok(cursor + frameLength <= wire.length, `${label}: partial frame`);
    const json = wire.subarray(cursor + 8, cursor + 8 + jsonLength)
      .toString('utf8');
    const decoded = JSON.parse(json);
    assert.equal(decoded.op, 'writeBuffer', `${label}: unexpected wire op`);
    assert.equal(decoded.buffer, 7, `${label}: unexpected buffer id`);
    payloadBytes += frameBody - jsonPadded;
    messages++;
    cursor += frameLength;
  }
  return { messages, payloadBytes };
}

assert.equal(process.argv.length, 6,
  'usage: verify_live.mjs WIDTH STOCK_LOG OFF_LOG ACTIVE_LOG');
const width = process.argv[2];
const arms = [
  ['stock', process.argv[3]],
  ['inactive', process.argv[4]],
  ['active', process.argv[5]],
].map(([label, path]) => [label, readArm(label, path)]);

const reference = arms[0][1].wire;
for (const [label, arm] of arms) {
  assert.deepEqual(arm.wire, reference,
    `${width}/${label}: wire bytes differ from stock`);
  const decoded = decodeWire(arm.wire, `${width}/${label}`);
  const sha256 = createHash('sha256').update(arm.wire).digest('hex');
  console.log(`KWFEX_WIRE_MATCH width=${width} arm=${label} bytes=${arm.wire.length} ` +
    `messages=${decoded.messages} payload=${decoded.payloadBytes} sha256=${sha256}`);
}

const inactiveStats = arms[1][1].text.match(
  /KWFEX_VK_MM_LIVE mode=off probe_calls=(\d+) probe_bytes=(\d+) .*write_calls=(\d+) write_bytes=(\d+) write_faults=(\d+)/);
const activeStats = arms[2][1].text.match(
  /KWFEX_VK_MM_LIVE mode=active probe_calls=(\d+) probe_bytes=(\d+) .*write_calls=(\d+) write_bytes=(\d+) write_faults=(\d+)/);
assert.ok(inactiveStats, 'candidate inactive statistics missing');
assert.ok(activeStats, 'candidate active statistics missing');
assert.deepEqual(inactiveStats.slice(1).map(Number), [0, 0, 0, 0, 0],
  'inactive arm must keep the live path disabled');
assert.ok(Number(activeStats[1]) > 0, 'active compare callbacks did not run');
assert.ok(Number(activeStats[3]) > 0, 'active writeback callbacks did not run');
assert.ok(Number(activeStats[5]) > 0, 'active rejection path was not exercised');
console.log(`KWFEX_VK_MM_LIVE_COMPARE_PASS width=${width} active_probe_calls=${activeStats[1]} ` +
  `active_write_calls=${activeStats[3]} active_write_faults=${activeStats[5]} ` +
  'stock_wire_equal=1 inactive_wire_equal=1 active_wire_equal=1');

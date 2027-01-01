// SPDX-License-Identifier: MIT
// Integration evidence only. Driver diagnostics make this VM unsuitable for timing.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const text = name => readFileSync(join(process.argv[2], name), "utf8");
const report = suffix => JSON.parse(text("v_m1_kdf1-" + suffix));
function hashes(arm) {
  const output = text(arm + "-stdout.txt");
  assert.match(output, /Z2_VTABLE_M1_PROBE_PASS cases=14 iters=64/);
  const rows = [...output.matchAll(/^Z2_VTABLE_M1_RESULT (\{.*\})$/gm)].map(m => JSON.parse(m[1]));
  const map = new Map();
  for (const row of rows) {
    assert.match(row.dst_sha256, /^[a-f0-9]{64}$/i);
    map.set(row.op + "/" + row.w + "x" + row.h, row.dst_sha256);
  }
  assert.equal(rows.length, 14);
  assert.equal(map.size, 14);
  return map;
}
assert.deepEqual(hashes("v_m1_kdf1"), hashes("v_stock"));
const exit = report("exit.json");
assert.deepEqual([exit.code, exit.kind, exit.reason], [0, "halt", "halt"]);
const stats = report("stats.json");
const driver = report("stats.json.driver.json");
assert.equal(driver.label, "v_m1_kdf1_probe");
assert.equal(driver.phase, "probe");
const perCase = 2 * (4 + 64);
assert.equal(driver.commits, 8 * perCase);
assert.equal(stats.slotCommits.copy_rect_disjoint, 0);
assert.equal(stats.slotCommits.copy_rect_overlap, 0);
assert.equal(stats.slotCommits.solid_rects, 0);
// Each clipped pair must be one transactional driver call.
assert.equal(stats.slotCommits.blend_rects, 0);
assert.equal(stats.copyAccounting.pixelStagingBytes, 0);
const log = text("kdf1.log");
assert.doesNotMatch(log, /KDF1_LIVE_ERROR/);
const commits = [...log.matchAll(/^KDF1_LIVE_COMMIT (\{.*\})$/gm)].map(m => JSON.parse(m[1]));
const groups = new Map();
for (const commit of commits) {
  assert.equal(commit.batches, commit.requestCount);
  assert.equal(commit.pixelCalls, 1);
  assert.equal(commit.pixelProvider, "c1_llvm_auto_fastmem");
  assert.equal(commit.c1Sha256, process.env.C1_UP_SHA);
  if (commit.probePhase !== "probe") continue;
  assert.ok(commit.requestCount === 1 || (commit.driverOp === 2 && commit.requestCount === 2));
  let key;
  if (commit.driverOp === 1) {
    assert.deepEqual(commit.pixelOps, [1]);
    assert.ok(commit.dstWidth === 64 || commit.dstWidth === 256);
    assert.equal(commit.dstHeight, commit.dstWidth);
    key = "solid";
  } else if (commit.driverOp === 4) {
    assert.deepEqual(commit.pixelOps, [2]);
    if (commit.selfCopy) {
      assert.equal(commit.offsetX, commit.offsetY);
      assert.equal(Math.abs(commit.offsetX), 4);
      key = "scroll-" + commit.offsetX;
    } else {
      assert.deepEqual([commit.selfCopy, commit.offsetX, commit.offsetY], [false, 0, 0]);
      key = "copy";
    }
  } else {
    assert.equal(commit.driverOp, 2);
    assert.deepEqual(commit.pixelOps, commit.requestCount === 2 ? [3, 3] : [3]);
    key = (commit.requestCount === 2 ? "clip-" : "blend-") + commit.constAlpha + "-" + commit.alphaFormat;
  }
  groups.set(key, (groups.get(key) ?? 0) + 1);
}
assert.deepEqual(groups, new Map(["solid", "copy", "scroll-4", "scroll--4", "blend-220-0", "blend-255-1", "blend-200-1", "clip-220-0"].map(key => [key, perCase])));
const counters = text("v_m1_kdf1-stderr.txt").match(/Z2_VTABLE_M1_GUEST_COUNTERS .*/g) ?? [];
let accepted = 0;
for (const line of counters) {
  const m = line.match(/accepted=(\d+) stock_x86=0 pre_accept_fb=0 post_accept_err=0\s*$/);
  assert.ok(m, line);
  accepted = Math.max(accepted, Number(m[1]));
}
assert.ok(accepted >= 1088);
console.log("Z2_WINE_KDF1_PASS", JSON.stringify({ cases: 14, accepted, driver, groups: Object.fromEntries(groups), halt: true }));

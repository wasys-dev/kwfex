// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {readFileSync, writeFileSync} from "node:fs";

const frozenPeSha = "1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929";
const resetPeSha = readFileSync("results/reset-reuse-pe.sha256", "utf8").trim().split(/\s+/)[0];
const rows = [];
for (const width of ["32", "64"]) {
  for (const scenario of ["unchanged", "reset-close", "reset-reuse"]) {
    const stem = `results/control/${width}-${scenario}`;
    const result = JSON.parse(readFileSync(`${stem}.json`, "utf8"));
    assert.equal(result.exit.kind, "halt", `${width}/${scenario} halt kind`);
    assert.equal(result.exit.reason, "halt", `${width}/${scenario} halt reason`);
    assert.equal(result.exit.code, 0, `${width}/${scenario} halt code`);
    assert.equal(result.peSha, scenario === "unchanged" ? frozenPeSha : resetPeSha);
    assert.ok(result.pcm.frames > 0, `${width}/${scenario} emitted no PCM`);
    if (scenario === "reset-close") {
      const interrupted = result.resetClips.find(item => item.tag === 1);
      assert.ok(interrupted && interrupted.capturedFrames > 0 && interrupted.capturedFrames < 24000,
        `${width} reset-close did not interrupt active playback`);
      assert.equal(interrupted.tagMismatches, 0, `${width} reset-close tag integrity`);
    }
    if (scenario === "reset-reuse") {
      const resumed = result.resetClips.find(item => item.tag === 2);
      assert.ok(resumed, `${width} missing post-reset clip`);
      assert.equal(resumed.capturedFrames, 4800, `${width} post-reset frame count`);
      assert.equal(resumed.exact, true, `${width} post-reset PCM mismatch`);
    }
    rows.push({width: `UP${width}`, scenario, exit: result.exit,
      peSha: result.peSha, capturedFrames: result.pcm.frames,
      resetClips: result.resetClips});
  }
}
writeFileSync("results/blocker-pivot-summary.json", JSON.stringify(rows, null, 2) + "\n");
console.log("ABI10_WINEALSA_COMPONENT_BLOCKER_PIVOT=PASS baseline_only=1 overlay_not_claimed=1");
console.log("ABI10_WINEALSA_BASELINE_UP32_UP64=PASS clean_halts=6/6 reset_reuse=4800");

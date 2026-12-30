// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync, writeFileSync} from "node:fs";

const widths = ["32", "64"];
const scenarios = ["unchanged", "reset-close", "reset-reuse"];
const frozenPeSha = "1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929";
const expectedClipSha = [
  "b2758a87395518e85d004e625b59864015e275bc33ce3c74b15872fa2cbe72bf",
  "a27c5b5b7620f58bd63348468f450dc39febf31d655fbf11c7e3246bbaf19573",
];
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const rows = [];

function loadRun(variant, width, scenario) {
  const stem = `results/${variant}/${width}-${scenario}`;
  const result = JSON.parse(readFileSync(`${stem}.json`, "utf8"));
  const pcm = readFileSync(`${stem}.pcm`);
  const serial = readFileSync(`${stem}.serial.txt`, "utf8");
  assert.equal(result.exit.kind, "halt", `${variant}/${width}/${scenario} kind`);
  assert.equal(result.exit.reason, "halt", `${variant}/${width}/${scenario} reason`);
  assert.equal(result.exit.code, 0, `${variant}/${width}/${scenario} code`);
  assert.equal(result.pcm.frames * 4, pcm.length, "PCM byte/frame count mismatch");
  return {result, pcm, serial};
}

function markers(serial, event) {
  const prefix = `KWFEX_WINEALSA event=${event} `;
  return serial.split("\n").filter(line => line.includes(prefix)).map(line => {
    const fields = {};
    for (const match of line.matchAll(/(?:^|\s)([A-Za-z][A-Za-z0-9_]*)=(-?\d+)/g))
      fields[match[1]] = Number(match[2]);
    return {line, ...fields};
  });
}

function expectedSample(tag, frame) {
  const step = (frame * 13) % 31 - 15;
  return (tag === 1 ? -14000 : 10000) + step * 20;
}

function matchingFrames(pcm, startFrame, tag, maxFrames) {
  const available = Math.max(0, Math.min(maxFrames, pcm.length / 4 - startFrame));
  let matched = 0;
  for (; matched < available; matched++) {
    const at = (startFrame + matched) * 4;
    const expected = expectedSample(tag, matched);
    if (pcm.readInt16LE(at) !== expected || pcm.readInt16LE(at + 2) !== expected) break;
  }
  return matched;
}

function findTaggedStart(pcm, tag, fromFrame = 0) {
  const totalFrames = pcm.length / 4;
  const probeFrames = 31;
  for (let start = fromFrame; start + probeFrames <= totalFrames; start++)
    if (matchingFrames(pcm, start, tag, probeFrames) === probeFrames)
      return start;
  return null;
}

function naturalSummary(run) {
  const totalFrames = run.pcm.length / 4;
  const clip1Start = findTaggedStart(run.pcm, 1);
  const clip1Frames = clip1Start === null ? 0 : matchingFrames(run.pcm, clip1Start, 1, 4800);
  const clip2From = clip1Start === null ? 0 : clip1Start + clip1Frames;
  const clip2Start = findTaggedStart(run.pcm, 2, clip2From);
  const clip2Frames = clip2Start === null ? 0 : matchingFrames(run.pcm, clip2Start, 2, 9600);
  const clip1Bytes = clip1Start !== null && clip1Frames === 4800 ?
    run.pcm.subarray(clip1Start * 4, (clip1Start + 4800) * 4) : null;
  const clip2Bytes = clip2Start !== null && clip2Frames === 9600 ?
    run.pcm.subarray(clip2Start * 4, (clip2Start + 9600) * 4) : null;
  let silentPadFrames = 0;
  let nonzeroExtraFrames = 0;
  for (let frame = 0; frame < totalFrames; frame++) {
    const inClip1 = clip1Start !== null && frame >= clip1Start && frame < clip1Start + clip1Frames;
    const inClip2 = clip2Start !== null && frame >= clip2Start && frame < clip2Start + clip2Frames;
    if (inClip1 || inClip2) continue;
    const at = frame * 4;
    if (run.pcm.readInt16LE(at) === 0 && run.pcm.readInt16LE(at + 2) === 0)
      silentPadFrames++;
    else
      nonzeroExtraFrames++;
  }
  return {
    totalFrames,
    clip1StartFrame: clip1Start,
    clip1Frames,
    clip1FirstMissingFrame: clip1Frames < 4800 ? clip1Frames : null,
    clip2StartFrame: clip2Start,
    clip2Frames,
    clip2FirstMissingFrame: clip2Frames < 9600 ? clip2Frames : null,
    clip1Sha256: clip1Bytes ? sha256(clip1Bytes) : null,
    clip2Sha256: clip2Bytes ? sha256(clip2Bytes) : null,
    silentPadFrames,
    nonzeroExtraFrames,
  };
}

for (const width of widths) {
  const control = {};
  const overlay = {};
  for (const scenario of scenarios) {
    control[scenario] = loadRun("control", width, scenario);
    overlay[scenario] = loadRun("overlay", width, scenario);
  }
  assert.equal(control.unchanged.result.peSha, frozenPeSha);
  assert.equal(overlay.unchanged.result.peSha, frozenPeSha);
  assert.equal(control.unchanged.result.traced, false);
  assert.equal(overlay.unchanged.result.traced, false);

  const controlNatural = naturalSummary(control.unchanged);
  const overlayNatural = naturalSummary(overlay.unchanged);
  console.log("ABI10_WINEALSA_CAPTURE_PAIR", JSON.stringify({width: `UP${width}`, control: controlNatural, overlay: overlayNatural}));
  assert.equal(overlayNatural.clip1Frames, 4800, `UP${width} overlay Clip 1 tagged frames`);
  assert.equal(overlayNatural.clip2Frames, 9600, `UP${width} overlay Clip 2 tagged frames`);
  assert.equal(overlayNatural.clip1Sha256, expectedClipSha[0], `UP${width} overlay Clip 1 SHA`);
  assert.equal(overlayNatural.clip2Sha256, expectedClipSha[1], `UP${width} overlay Clip 2 SHA`);
  assert.equal(overlayNatural.nonzeroExtraFrames, 0, `UP${width} non-tagged extra output`);

  const noOverlayMarkers = markers(control.unchanged.serial, "release");
  assert.equal(noOverlayMarkers.length, 0, `UP${width} control unexpectedly used overlay logging`);
  const release = markers(overlay.unchanged.serial, "release");
  const releaseDone = markers(overlay.unchanged.serial, "release_done");
  const eligibleNatural = release.find(item => item.eligible === 1 && item.drain_attempts > 0);
  const doneNatural = releaseDone.find(item => item.drain_attempts > 0);
  assert.ok(eligibleNatural, `UP${width} overlay lacked a completed-playback drain candidate`);
  assert.ok(doneNatural, `UP${width} overlay lacked release completion timing`);
  assert.ok(eligibleNatural.last_pos >= eligibleNatural.written,
    `UP${width} drain candidate lacked observed full playback completion`);
  assert.equal(eligibleNatural.drain_completed, 1, `UP${width} bounded drain terminal state`);
  assert.ok(eligibleNatural.drain_attempts <= 10, `UP${width} drain attempts exceeded cap`);
  assert.ok(eligibleNatural.drain_us <= 120000, `UP${width} drain exceeded 120 ms`);
  assert.ok(doneNatural.release_us <= 250000, `UP${width} release exceeded 250 ms`);

  const resetCloseReset = markers(overlay["reset-close"].serial, "reset");
  const resetCloseRelease = markers(overlay["reset-close"].serial, "release");
  const resetCloseDone = markers(overlay["reset-close"].serial, "release_done");
  assert.ok(resetCloseReset.length > 0, `UP${width} explicit reset was not observed`);
  assert.ok(resetCloseReset.every(item => item.drain_attempts === 0),
    `UP${width} reset path attempted drain`);
  assert.ok(resetCloseReset.every(item => item.reset_us <= 1000000),
    `UP${width} reset call exceeded 1 s`);
  assert.ok(resetCloseRelease.length > 0 && resetCloseRelease.every(item =>
    item.reset_pending === 1 && item.eligible === 0 && item.drain_attempts === 0),
  `UP${width} reset-close was mistaken for natural completion`);
  assert.ok(resetCloseDone.every(item => item.drain_attempts === 0),
    `UP${width} reset-close performed release drain`);

  for (const variant of [control, overlay]) {
    const resetResult = variant["reset-reuse"].result;
    const interrupted = resetResult.resetClips.find(item => item.tag === 1);
    const reused = resetResult.resetClips.find(item => item.tag === 2);
    assert.ok(interrupted && interrupted.capturedFrames > 0 && interrupted.capturedFrames < 24000,
      `UP${width} reset did not interrupt the active long clip`);
    assert.equal(interrupted.tagMismatches, 0, `UP${width} reset prefix tag integrity`);
    assert.equal(reused.capturedFrames, 4800, `UP${width} post-reset reuse frames`);
    assert.equal(reused.exact, true, `UP${width} post-reset reuse PCM parity`);
    assert.equal(reused.capturedSha256, reused.expectedSha256,
      `UP${width} post-reset reuse SHA parity`);
  }
  const reuseReset = markers(overlay["reset-reuse"].serial, "reset");
  const reuseRelease = markers(overlay["reset-reuse"].serial, "release");
  assert.ok(reuseReset.length > 0 && reuseReset.every(item => item.drain_attempts === 0),
    `UP${width} reset-then-reuse drained on reset`);
  assert.ok(reuseRelease.some(item => item.reset_pending === 0 && item.eligible === 1 &&
    item.drain_attempts > 0), `UP${width} post-reset natural completion did not re-arm`);

  const row = {
    width: `UP${width}`,
    naturalControl: controlNatural,
    naturalOverlay: overlayNatural,
    naturalDrain: {
      preAvail: eligibleNatural.pre_avail,
      preState: eligibleNatural.pre_state,
      preDelayRc: eligibleNatural.pre_delay_rc,
      preDelay: eligibleNatural.pre_delay,
      attempts: eligibleNatural.drain_attempts,
      rc: eligibleNatural.drain_rc,
      drainUs: eligibleNatural.drain_us,
      postAvail: eligibleNatural.post_avail,
      postState: eligibleNatural.post_state,
      postDelayRc: eligibleNatural.post_delay_rc,
      postDelay: eligibleNatural.post_delay,
      releaseUs: doneNatural.release_us,
    },
    resetClose: {resetCalls: resetCloseReset, releaseCalls: resetCloseRelease,
      releaseDone: resetCloseDone},
    resetReuse: {resetCalls: reuseReset,
      resetClips: overlay["reset-reuse"].result.resetClips,
      naturalRelease: reuseRelease.filter(item => item.eligible === 1)},
    halts: {control: Object.fromEntries(scenarios.map(s => [s, control[s].result.exit])),
      overlay: Object.fromEntries(scenarios.map(s => [s, overlay[s].result.exit]))},
  };
  rows.push(row);
  console.log("ABI10_WINEALSA_LIFECYCLE_WIDTH", JSON.stringify(row));
}

writeFileSync("results/lifecycle-summary.json", JSON.stringify(rows, null, 2) + "\n");
console.log("ABI10_WINEALSA_INPUT_PINS=PASS abi=10 upstream=242405bba3ba617b63044c03e6d7d8ce53bf82f1");
console.log("ABI10_WINEALSA_NATURAL_RELEASE_DRAIN=PASS completed_render_only bounded=10x10ms");
console.log("ABI10_WINEALSA_RESET_CAPTURE_ABORT_GATES=PASS explicit_reset_drains=0 reset_close_drains=0");
console.log("ABI10_WINEALSA_UNCHANGED_PE_AUDIO=PASS clips=4800+9600 exact_sha=1");
console.log("ABI10_WINEALSA_RESET_REUSE=PASS immediate_reset=1 same_handle_reuse_frames=4800");
console.log("ABI10_WINEALSA_ALL_BOOTS_HALT=PASS UP32=6/6 UP64=6/6");

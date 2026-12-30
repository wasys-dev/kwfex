// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {existsSync, readFileSync, readdirSync} from "node:fs";
import {join} from "node:path";

const expectedClips = [
  {name: "clip1", frames: 4800,
    sha256: "b2758a87395518e85d004e625b59864015e275bc33ce3c74b15872fa2cbe72bf"},
  {name: "clip2", frames: 9600,
    sha256: "a27c5b5b7620f58bd63348468f450dc39febf31d655fbf11c7e3246bbaf19573"},
];
const expectedFrames = expectedClips.reduce((sum, clip) => sum + clip.frames, 0);
const widths = ["32", "64"];
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const outputs = [];

function expectedSample(frame) {
  return ((frame % 100) - 50) * 160;
}

function expectedBytes(frameCount) {
  const bytes = Buffer.alloc(frameCount * 4);
  for (let frame = 0; frame < frameCount; frame++) {
    const sample = expectedSample(frame);
    bytes.writeInt16LE(sample, frame * 4);
    bytes.writeInt16LE(sample, frame * 4 + 2);
  }
  return bytes;
}

function findResultsRoot(artifactRoot) {
  const pending = [artifactRoot];
  while (pending.length !== 0) {
    const directory = pending.pop();
    if (existsSync(join(directory, "control", "32-unchanged.json")) &&
        existsSync(join(directory, "overlay", "32-unchanged.json")))
      return directory;
    for (const entry of readdirSync(directory, {withFileTypes: true})) {
      if (entry.isDirectory()) pending.push(join(directory, entry.name));
    }
  }
  throw new Error(`artifact has no control/overlay unchanged result tree: ${artifactRoot}`);
}

for (const clip of expectedClips) {
  assert.equal(sha256(expectedBytes(clip.frames)), clip.sha256,
    `${clip.name} reference vector SHA-256`);
}

function scorePcm(label, pcm) {
  assert.equal(pcm.length % 4, 0, `${label} PCM is not stereo S16_LE`);
  const totalFrames = pcm.length / 4;
  let firstDivergence = null;
  let clipScores = [];
  let expectedOffset = 0;

  for (const clip of expectedClips) {
    let matchedPrefixFrames = 0;
    for (let frame = 0; frame < clip.frames; frame++) {
      const capturedFrame = expectedOffset + frame;
      if (capturedFrame >= totalFrames) {
        if (firstDivergence === null) {
          firstDivergence = {frame: capturedFrame, clip: clip.name,
            clipFrame: frame, reason: "capture-ended"};
        }
        break;
      }
      const at = capturedFrame * 4;
      const expected = expectedSample(frame);
      const left = pcm.readInt16LE(at);
      const right = pcm.readInt16LE(at + 2);
      if (left !== expected || right !== expected) {
        if (firstDivergence === null) {
          firstDivergence = {frame: capturedFrame, clip: clip.name,
            clipFrame: frame, expectedStereo: [expected, expected],
            capturedStereo: [left, right], reason: "sample-mismatch"};
        }
        break;
      }
      matchedPrefixFrames++;
    }

    const start = expectedOffset * 4;
    const end = Math.min((expectedOffset + clip.frames) * 4, pcm.length);
    const capturedClipBytes = pcm.subarray(start, end);
    clipScores.push({
      clip: clip.name,
      source: "pithings/unkernel-independent-pinned-wasys-pe-scene-probe: pe_scene_probe.c:646-649,736-741",
      expectedFrames: clip.frames,
      matchedPrefixFrames,
      missingFrames: clip.frames - matchedPrefixFrames,
      expectedSha256: clip.sha256,
      capturedFixedWindowSha256: capturedClipBytes.length === clip.frames * 4 ?
        sha256(capturedClipBytes) : null,
    });
    expectedOffset += clip.frames;
  }

  let silentPadFrames = 0;
  let nonzeroExtraFrames = 0;
  let firstNonzeroExtraFrame = null;
  for (let frame = expectedFrames; frame < totalFrames; frame++) {
    const at = frame * 4;
    const left = pcm.readInt16LE(at);
    const right = pcm.readInt16LE(at + 2);
    if (left === 0 && right === 0) {
      silentPadFrames++;
    } else {
      nonzeroExtraFrames++;
      if (firstNonzeroExtraFrame === null)
        firstNonzeroExtraFrame = {frame, stereo: [left, right]};
    }
  }

  const exactClipWindows = clipScores.every(clip =>
    clip.matchedPrefixFrames === clip.expectedFrames &&
    clip.capturedFixedWindowSha256 === clip.expectedSha256);
  const pass = exactClipWindows && nonzeroExtraFrames === 0;
  return {
    label,
    totalFrames,
    expectedTaggedFrames: expectedFrames,
    capturedFramesShortOfExpected: Math.max(0, expectedFrames - totalFrames),
    firstDivergence,
    clips: clipScores,
    silentPadFrames,
    nonzeroExtraFrames,
    firstNonzeroExtraFrame,
    searchedForLaterCycle: false,
    pass,
  };
}

for (const artifactRoot of process.argv.slice(2)) {
  const resultsRoot = findResultsRoot(artifactRoot);
  for (const variant of ["control", "overlay"]) {
    for (const width of widths) {
      const stem = join(resultsRoot, variant, `${width}-unchanged`);
      const result = JSON.parse(readFileSync(`${stem}.json`, "utf8"));
      const pcm = readFileSync(`${stem}.pcm`);
      assert.equal(result.exit.kind, "halt", `${artifactRoot} ${variant} UP${width} kind`);
      assert.equal(result.exit.reason, "halt", `${artifactRoot} ${variant} UP${width} reason`);
      assert.equal(result.exit.code, 0, `${artifactRoot} ${variant} UP${width} halt code`);
      assert.equal(result.pcm.frames * 4, pcm.length,
        `${artifactRoot} ${variant} UP${width} metadata/PCM length`);
      const scored = scorePcm(`${artifactRoot}/${variant}/UP${width}`, pcm);
      outputs.push({artifactRoot, variant, width: `UP${width}`, halt: result.exit, ...scored});
      console.log("ABI10_UNCHANGED_PCM_SCORE", JSON.stringify(outputs.at(-1)));
    }
  }
}

assert.ok(outputs.length > 0, "no captured PCM artifacts were provided");
const failed = outputs.filter(output => !output.pass);
console.log(`ABI10_UNCHANGED_PCM_SCORE_SUMMARY pass=${outputs.length - failed.length} fail=${failed.length}`);
if (failed.length !== 0) process.exitCode = 1;

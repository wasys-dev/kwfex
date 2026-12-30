// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {readFileSync,writeFileSync} from "node:fs";

const expectedNatural=new Map([[1,600],[2,1337],[3,4800],[4,7200]]);
const resetFrames=24000;
const widths=["32","64"];
const rows=[];
function numericField(line,key) {
  const match=new RegExp("\\b"+key+"=(-?\\d+)").exec(line);
  return match?Number(match[1]):null;
}
function naturalDropFor(lines,id) {
  return lines.find(line=>line.includes("marker=natural") &&
    line.includes(`signal=\"NATURAL_COMPLETE tag=${id}\"`))||null;
}
for(const width of widths) {
  const control=JSON.parse(readFileSync(`results/${width}-control.json`,"utf8"));
  const lifecycle=JSON.parse(readFileSync(`results/${width}-lifecycle.json`,"utf8"));
  assert.equal(control.width,width);
  assert.equal(lifecycle.width,width);
  assert.equal(control.peSha,lifecycle.peSha);
  assert.equal(control.exit.code,0);
  assert.equal(lifecycle.exit.code,0);
  assert.equal(control.pcm.badFormat,0);
  assert.equal(lifecycle.pcm.badFormat,0);
  assert.equal(lifecycle.pcm.tagMismatch,0,"lifecycle arm captured altered tagged PCM");

  const controlById=new Map(control.clips.map(clip=>[clip.id,clip]));
  const lifecycleById=new Map(lifecycle.clips.map(clip=>[clip.id,clip]));
  for(const [id,expected] of expectedNatural) {
    const a=controlById.get(id),b=lifecycleById.get(id);
    const terminal=naturalDropFor(lifecycle.lifecycle.dropLines,id);
    assert.equal(a.expectedFrames,expected);
    assert.equal(b.expectedFrames,expected);
    assert.ok(terminal,`natural terminal drop missing for clip ${id}`);
    assert.ok(a.capturedFrames<=expected,"control captured more than the tagged natural clip");
    assert.equal(b.capturedFrames,expected,`lifecycle drain did not finish natural clip ${id}`);
    assert.equal(b.exact,true,`lifecycle PCM hash mismatch for natural clip ${id}`);
    assert.equal(b.tagMismatches,0);
    assert.ok(numericField(terminal,"drain_attempts")>0);
    assert.equal(numericField(terminal,"drain_rc"),0);
    assert.equal(numericField(terminal,"drain_restore_rc"),0,
      "natural drain did not restore the ALSA handle's original blocking mode");
    const drainWaitRc=numericField(terminal,"drain_wait_rc");
    const drainCompletionState=numericField(terminal,"drain_completion_state");
    if(drainWaitRc<0 && drainWaitRc!==-11 && drainWaitRc!==-4)
      assert.equal(drainCompletionState,1,
        "non-retryable wait error did not coincide with ALSA SETUP completion");
    assert.ok(numericField(terminal,"drain_us")<=1000000);
    assert.equal(numericField(terminal,"drop_rc"),0);
    rows.push({width,clipId:id,frames:expected,controlCaptured:a.capturedFrames,
      controlMissing:a.missingFrames,controlFirstMissing:a.firstMissingFrame,
      controlSha256:a.capturedSha256,expectedSha256:b.expectedSha256,
      lifecycleCaptured:b.capturedFrames,
      lifecycleMissing:b.missingFrames,lifecycleFirstMissing:b.firstMissingFrame,
      lifecycleSha256:b.capturedSha256,
      expectedSha256:b.expectedSha256,lifecycleExact:b.exact,
      alsaAcceptedFrames:numericField(terminal,"accepted_frames"),
      delayBefore:numericField(terminal,"delay_before"),
      delayBeforeRc:numericField(terminal,"delay_before_rc"),
      availBefore:numericField(terminal,"avail_before"),
      stateBefore:numericField(terminal,"state_before"),
      drainAttempts:numericField(terminal,"drain_attempts"),
      drainRc:numericField(terminal,"drain_rc"),
      drainRestoreRc:numericField(terminal,"drain_restore_rc"),
      drainWaitRc:numericField(terminal,"drain_wait_rc"),
      drainCompletionState:numericField(terminal,"drain_completion_state"),
      drainUs:numericField(terminal,"drain_us"),
      delayAfterDrain:numericField(terminal,"delay_after_drain"),
      availAfterDrain:numericField(terminal,"avail_after_drain"),
      stateAfterDrain:numericField(terminal,"state_after_drain"),
      dropRc:numericField(terminal,"drop_rc"),
      delayAfterDrop:numericField(terminal,"delay_after_drop"),
      availAfterDrop:numericField(terminal,"avail_after_drop"),
      stateAfterDrop:numericField(terminal,"state_after_drop")});
  }
  const resetA=controlById.get(5),resetB=lifecycleById.get(5);
  const resetDrop=lifecycle.lifecycle.dropLines.find(line=>line.includes("marker=reset"))||null;
  assert.ok(resetDrop,"explicit reset terminal drop missing");
  assert.equal(numericField(resetDrop,"drain_attempts"),0);
  assert.equal(numericField(resetDrop,"drop_rc"),0);
  const naturalDropLines=lifecycle.lifecycle.dropLines.filter(line=>line.includes("marker=natural"));
  const boundedAttempts=naturalDropLines.reduce((sum,line)=>sum+(numericField(line,"drain_attempts")||0),0);
  const boundedCalls=numericField(lifecycle.lifecycle.summaryLine,"bounded_drain_calls");
  assert.equal(boundedCalls,boundedAttempts,"drain attempt total does not match ALSA drain calls");
  assert.equal(resetA.expectedFrames,resetFrames);
  assert.equal(resetB.expectedFrames,resetFrames);
  assert.ok(resetA.capturedFrames<resetFrames,"control reset did not abort the long clip");
  assert.ok(resetB.capturedFrames<resetFrames,"lifecycle arm did not abort the long clip");
  assert.ok(control.lifecycle.resetLatencyMs>=0 && control.lifecycle.resetLatencyMs<1000,
    "control waveOutReset was not immediate");
  assert.ok(lifecycle.lifecycle.resetLatencyMs>=0 && lifecycle.lifecycle.resetLatencyMs<1000,
    "lifecycle arm waveOutReset was not immediate");
  assert.equal(lifecycle.lifecycle.resetLatencyMs,Number(/\breset_latency_ms=(\d+)/
    .exec(lifecycle.serialPath?readFileSync(lifecycle.serialPath,"utf8"):"")?.[1]||-1));
  rows.push({width,clipId:5,frames:resetFrames,controlCaptured:resetA.capturedFrames,
    controlMissing:resetA.missingFrames,controlFirstMissing:resetA.firstMissingFrame,
    controlSha256:resetA.capturedSha256,expectedSha256:resetB.expectedSha256,
    controlResetLatencyMs:control.lifecycle.resetLatencyMs,
    lifecycleCaptured:resetB.capturedFrames,lifecycleMissing:resetB.missingFrames,
    lifecycleFirstMissing:resetB.firstMissingFrame,
    lifecycleSha256:resetB.capturedSha256,
    lifecycleResetLatencyMs:lifecycle.lifecycle.resetLatencyMs,
    lifecycleDrainOnReset:numericField(resetDrop,"drain_attempts"),
    resetDelayBefore:numericField(resetDrop,"delay_before"),
    resetAvailBefore:numericField(resetDrop,"avail_before"),
    resetStateBefore:numericField(resetDrop,"state_before"),
    resetDropRc:numericField(resetDrop,"drop_rc"),
    resetDelayAfterDrop:numericField(resetDrop,"delay_after_drop"),
    resetAvailAfterDrop:numericField(resetDrop,"avail_after_drop"),
    resetStateAfterDrop:numericField(resetDrop,"state_after_drop"),
    lifecycleElapsedHostUs:lifecycle.elapsedHostUs,
    wineDrainCalls:numericField(lifecycle.lifecycle.summaryLine,"wine_drain_calls")});
}

const armSummary=[];
for(const width of widths) {
  for(const arm of ["control","lifecycle"]) {
    const result=JSON.parse(readFileSync(`results/${width}-${arm}.json`,"utf8"));
    armSummary.push({width,arm,peSha:result.peSha,wallUs:result.elapsedHostUs,
      sinkFrames:result.pcm.frames,silentPadFrames:result.pcm.silentFrames,
      unknownFrames:result.pcm.unknownFrames,fullPcmSha256:result.pcm.sha256,
      resetLatencyMs:result.lifecycle.resetLatencyMs,
      queueSnapshotsAvailable:result.lifecycle.queueSnapshotsAvailable});
  }
}
const report={abi:10,upstream:"242405bba3ba617b63044c03e6d7d8ce53bf82f1",
  kernelArtifactRun:52771126678,kernelArtifact:18250663215,armSummary,rows,
  controlQueueNote:"not observable in Arm A because Arm A runs with zero LD_PRELOAD instrumentation",
  naturalDrainOnly:true,explicitResetImmediate:true};
writeFileSync("results/lifecycle-comparison.json",JSON.stringify(report,null,2));
for(const row of rows) console.log("ABI10_WINE_LIFECYCLE_ROW",JSON.stringify(row));
console.log("ABI10_WINE_LIFECYCLE_VARIED_LENGTHS=PASS widths=32,64 clips=600,1337,4800,7200 reset=24000");
console.log("ABI10_WINE_LIFECYCLE_RESET_ISOLATION=PASS drains_on_explicit_reset=0 latency_bound_ms=1000");

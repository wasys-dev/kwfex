// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {readFileSync,writeFileSync} from "node:fs";

const expectedPe="1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929";
const arms=["control","trace","drain","reset-drop"];
const results={};
const dropReturns=r=>r.traceEvents.filter(e=>e.call==="snd_pcm_drop").map(e=>
  Number(/\brc=(-?\d+)/.exec(e.line)?.[1]||"NaN"));
for(const width of ["32","64"]) {
  const byArm={};
  for(const arm of arms) {
    const r=JSON.parse(readFileSync(`results/${width}-${arm}.json`,`utf8`));
    assert.equal(r.width,width);
    assert.equal(r.arm,arm);
    assert.equal(r.peSha,expectedPe);
    assert.deepEqual(r.acceptedFrames,[4800,9600]);
    assert.deepEqual(r.completedFrames,[4800,9600]);
    assert.equal(r.exit.kind,"halt");
    assert.equal(r.exit.reason,"halt");
    assert.equal(r.exit.code,0);
    assert.equal(r.pcm.badFormat,0);
    assert.equal(r.pcm.badTagSamples,0);
    assert.equal(r.pcm.channelMismatch,0);
    assert.ok(r.pcm.activeSamples>=12000);
    assert.equal(r.pcm.clips[0].expectedFrames,4800);
    assert.equal(r.pcm.clips[1].expectedFrames,9600);
    if(arm==="control") {
      assert.equal(r.traceActive,false);
      assert.equal(r.traceEvents.length,0);
    } else {
      assert.equal(r.traceActive,true);
      assert.ok((r.calls.snd_pcm_open||0)>0 && (r.calls.snd_pcm_close||0)>0);
      assert.ok((r.calls.snd_pcm_writei||0)>0);
    }
    const drainCount=r.traceEvents.filter(e=>e.call==="bounded_drain").length;
    assert.equal(drainCount,arm==="drain"?1:0);
    const callerDrainCount=r.traceEvents.filter(e=>e.call==="snd_pcm_drain").length;
    assert.equal(callerDrainCount,0,"frozen PE unexpectedly called snd_pcm_drain");
    if(arm==="drain") {
      const drainEvent=r.traceEvents.find(e=>e.call==="bounded_drain").line;
      assert.match(drainEvent,/accepted=9600 .*gate=exact_9600_one_shot/);
      assert.match(drainEvent,/close_depth=0/);
      assert.match(drainEvent,/rc=0 /,"nonblocking drain did not reach completion");
      const drainDuration=/duration_us=(\d+)/.exec(drainEvent);
      assert.ok(drainDuration,"bounded drain duration was not recorded");
      assert.ok(Number(drainDuration[1])<5000000,
        "gated drain exceeded five seconds");
      assert.ok(r.phaseEvidence.some(line=>line.includes("phase=pre_drain ")));
      assert.ok(r.phaseEvidence.some(line=>line.includes("phase=post_drain ")));
    }
    if(arm!=="control") {
      assert.ok(r.phaseEvidence.some(line=>line.includes("phase=pre_drop ")));
      assert.ok(r.phaseEvidence.some(line=>line.includes("phase=post_drop ")));
    }
    byArm[arm]=r;
  }
  const probe=JSON.parse(readFileSync(`results/${width}-reset-drop-probe.json`,`utf8`));
  assert.equal(probe.width,width);
  assert.equal(probe.expectedPe,expectedPe);
  assert.equal(probe.exit.kind,"halt");
  assert.equal(probe.exit.reason,"halt");
  assert.equal(probe.exit.code,0);
  assert.ok(probe.writtenFrames>0 && probe.writtenFrames<9600);
  assert.equal(probe.dropRc,0);
  assert.equal(probe.closeRc,0);
  assert.ok(probe.beforeState>0 && probe.afterState>0);
  assert.equal(probe.explicitDropNotDrained,true);
  const probeDrops=probe.traceLines.filter(line=>line.includes("call=snd_pcm_drop "));
  assert.ok(probeDrops.length>0);
  assert.ok(probeDrops.some(line=>line.includes(`accepted=${probe.writtenFrames} close_depth=0`)),
    "explicit post-write snd_pcm_drop was not identified as a direct mid-stream stop");
  assert.equal(probe.traceLines.filter(line=>line.includes("call=bounded_drain ")).length,0);
  assert.ok(probe.traceLines.some(line=>line.includes("call=snd_pcm_writei ")&&
    line.includes(`accepted_total=${probe.writtenFrames} `)));

  const control=byArm.control, trace=byArm.trace, drain=byArm.drain, resetDrop=byArm["reset-drop"];
  assert.deepEqual(dropReturns(drain),dropReturns(trace),
    "bounded drain changed a forwarded snd_pcm_drop return/errno sequence");
  assert.deepEqual(dropReturns(resetDrop),dropReturns(trace),
    "reset/drop negative-control PE changed forwarded drop return/errno sequence");
  const clipSummary=Object.fromEntries(arms.map(arm=>[arm,byArm[arm].pcm.clips]));
  const drains=drain.traceEvents.filter(e=>e.call==="bounded_drain").map(e=>e.line);
  const causalConfirmed=drain.pcm.clips[0].capturedFrames===4800 &&
    drain.pcm.clips[1].capturedFrames===9600;
  const comparison={
    width,peSha:expectedPe,kernelAbi:9,
    acceptedFrames:[4800,9600],expectedTaggedFrames:14400,
    arms:Object.fromEntries(arms.map(arm=>[arm,{
      wallMs:byArm[arm].elapsedHostMs,
      sinkFrames:byArm[arm].pcm.frames,
      taggedFrames:byArm[arm].pcm.clips.reduce((sum,clip)=>sum+clip.capturedFrames,0),
      silentPaddingFrames:byArm[arm].pcm.silentPaddingFrames,
      pcmSha256:byArm[arm].pcm.sha256,
      clips:byArm[arm].pcm.clips,
      cleanHalt:byArm[arm].exit.code===0,
      measuredTerminalPhases:byArm[arm].phaseEvidence,
      writes:byArm[arm].calls.snd_pcm_writei||0,
      dropCalls:byArm[arm].calls.snd_pcm_drop||0,
      callerDrainCalls:byArm[arm].calls.snd_pcm_drain||0,
      boundedDrainCalls:byArm[arm].calls.bounded_drain||0,
    }])),
    armAAlsaDelayAvail:"not measured: Arm A intentionally has zero LD_PRELOAD instrumentation",
    armBTraceOnlyPassThrough:true,
    armCDrainEvidence:drains,
    armDExplicitDropProbe:{writtenFrames:probe.writtenFrames,
      beforeState:probe.beforeState,availBefore:probe.availBefore,
      delayRc:probe.delayRc,delayBefore:probe.delayBefore,dropRc:probe.dropRc,
      afterState:probe.afterState,closeRc:probe.closeRc,
      boundedDrains:0,pass:true},
    causalVerdict:causalConfirmed?"BOUNDED_DRAIN_RESTORED_BOTH_CLIP_TAILS":
      "BOUNDED_DRAIN_DID_NOT_RESTORE_ALL_EXPECTED_FRAMES",
    causalConfirmed,
  };
  results[width]=comparison;
  console.log("WINEALSA_COMPLETION_WIDTH_RESULT",JSON.stringify(comparison));
}
const allConfirmed=results["32"].causalConfirmed&&results["64"].causalConfirmed;
const allNegativeControls=results["32"].armDExplicitDropProbe.pass&&
  results["64"].armDExplicitDropProbe.pass;
writeFileSync("results/causal-comparison.json",JSON.stringify({results,
  bothWidthsDrainRestored:allConfirmed,explicitDropNegativeControl:allNegativeControls}));
assert.ok(allNegativeControls,"explicit drop negative control failed");
console.log("WINEALSA_EXPLICIT_DROP_NEGATIVE_CONTROL=PASS widths=32,64");
console.log("WINEALSA_COMPLETION_CAUSAL_MATRIX=PASS widths=32,64");
console.log("WINEALSA_COMPLETION_CAUSAL_VERDICT="+
  (allConfirmed?"CONFIRMED widths=32,64":"NOT_CONFIRMED see per-width results"));

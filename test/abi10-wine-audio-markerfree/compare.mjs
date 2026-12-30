// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync,writeFileSync} from "node:fs";

const widths=["32","64"];
const frozenPeSha="1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929";
const expectedClipSha=[
  "b2758a87395518e85d004e625b59864015e275bc33ce3c74b15872fa2cbe72bf",
  "a27c5b5b7620f58bd63348468f450dc39febf31d655fbf11c7e3246bbaf19573",
];
const results=[];
const stableSite=(record)=>record?.callerObject&&record?.callerOffset?
  `${record.callerObject}+${record.callerOffset}`:null;
const terminalDrops=(run)=>run.drops.filter(drop=>drop.nextCall==="snd_pcm_close");
const reuseDrops=(run)=>run.drops.filter(drop=>["snd_pcm_prepare","snd_pcm_writei",
  "snd_pcm_mmap_begin"].includes(drop.nextCall));
for(const width of widths) {
  const arms={};
  for(const scenario of ["unchanged","reset-close","reset-reuse"]) {
    for(const arm of ["control","trace"]) {
      arms[`${scenario}-${arm}`]=JSON.parse(readFileSync(
        `results/${width}-${scenario}-${arm}.json`,"utf8"));
    }
  }
  const naturalControl=arms["unchanged-control"];
  const naturalTrace=arms["unchanged-trace"];
  const resetCloseControl=arms["reset-close-control"];
  const resetCloseTrace=arms["reset-close-trace"];
  const resetControl=arms["reset-reuse-control"];
  const resetTrace=arms["reset-reuse-trace"];
  assert.equal(naturalControl.peSha,frozenPeSha);
  assert.equal(naturalTrace.peSha,frozenPeSha);
  for(const run of Object.values(arms)) {
    assert.equal(run.exit.kind,"halt");
    assert.equal(run.exit.reason,"halt");
    assert.equal(run.exit.code,0);
  }

  const naturalClip1=Buffer.from(naturalControl.pcm.frames?readFileSync(naturalControl.pcmPath):[])
    .subarray(0,4800*4);
  const naturalTracePcm=readFileSync(naturalTrace.pcmPath);
  const controlPcm=readFileSync(naturalControl.pcmPath);
  const commonBytes=Math.min(controlPcm.length,naturalTracePcm.length);
  const commonPrefixEqual=commonBytes%4===0&&
    controlPcm.subarray(0,commonBytes).equals(naturalTracePcm.subarray(0,commonBytes));
  assert.equal(commonPrefixEqual,true,"trace changed bytes in the paired common PCM prefix");
  assert.ok(Math.abs(naturalTrace.pcm.frames-naturalControl.pcm.frames)<=128,
    "pass-through trace changed capture length beyond the established fixture tolerance");
  const naturalClip2=controlPcm.subarray(4800*4,Math.min(14400*4,controlPcm.length));
  const traceClip2=naturalTracePcm.subarray(4800*4,Math.min(14400*4,naturalTracePcm.length));
  const traceClip1=naturalTracePcm.subarray(0,4800*4);
  assert.equal(naturalClip1.length,4800*4,"unchanged PE Clip 1 was not fully captured in control");
  assert.equal(createHash("sha256").update(naturalClip1).digest("hex"),expectedClipSha[0],
    "unchanged PE Clip 1 bytes differed from the pinned fixture vector");
  assert.equal(traceClip1.length,4800*4,"unchanged PE Clip 1 was not fully captured under tracing");
  assert.equal(createHash("sha256").update(traceClip1).digest("hex"),expectedClipSha[0],
    "unchanged PE Clip 1 bytes differed under pass-through tracing");
  const naturalSummary={
    peSha:frozenPeSha,
    control:{frames:naturalControl.pcm.frames,sha256:naturalControl.pcm.sha256,
      clip1Frames:Math.min(4800,naturalControl.pcm.frames),
      clip1Sha256:createHash("sha256").update(naturalClip1).digest("hex"),
      clip1FullHash:naturalClip1.length===4800*4&&
        createHash("sha256").update(naturalClip1).digest("hex")===expectedClipSha[0],
      clip2Frames:Math.floor(naturalClip2.length/4),
      clip2PrefixSha256:createHash("sha256").update(naturalClip2).digest("hex"),
      clip2FullHash:naturalClip2.length===9600*4&&
        createHash("sha256").update(naturalClip2).digest("hex")===expectedClipSha[1]},
    trace:{frames:naturalTrace.pcm.frames,sha256:naturalTrace.pcm.sha256,
      clip1Frames:Math.min(4800,naturalTrace.pcm.frames),
      clip1Sha256:createHash("sha256").update(naturalTracePcm.subarray(0,4800*4)).digest("hex"),
      clip2Frames:Math.floor(traceClip2.length/4),
      clip2PrefixSha256:createHash("sha256").update(traceClip2).digest("hex"),
      clip2FullHash:traceClip2.length===9600*4&&
        createHash("sha256").update(traceClip2).digest("hex")===expectedClipSha[1]},
    commonPrefixBytes:commonBytes,commonPrefixEqual,
    frameDelta:naturalTrace.pcm.frames-naturalControl.pcm.frames,
    elapsedControlMs:naturalControl.elapsedHostUs/1000,
    elapsedTraceMs:naturalTrace.elapsedHostUs/1000,
  };

  const resetNatural=resetTrace.resetClips.find(clip=>clip.tag===2);
  const resetPrefix=resetTrace.resetClips.find(clip=>clip.tag===1);
  const closePrefix=resetCloseTrace.resetClips.find(clip=>clip.tag===1);
  const closePrefixControl=resetCloseControl.resetClips.find(clip=>clip.tag===1);
  assert.ok(closePrefix.capturedFrames>0&&closePrefix.capturedFrames<closePrefix.expectedFrames,
    "reset-close workload did not capture a bounded in-flight prefix");
  assert.ok(closePrefixControl.capturedFrames>0&&
    closePrefixControl.capturedFrames<closePrefixControl.expectedFrames);
  assert.equal(closePrefix.tagMismatches,0);
  assert.equal(closePrefixControl.tagMismatches,0);
  assert.equal(resetCloseTrace.resetClips.length,1,"reset-close unexpectedly played a reuse clip");
  assert.equal(resetCloseTrace.calls.snd_pcm_drain||0,0,
    "observation trace unexpectedly invoked ALSA drain during reset-close");
  assert.ok(resetPrefix.capturedFrames>0&&resetPrefix.capturedFrames<resetPrefix.expectedFrames,
    "reset workload did not capture a bounded in-flight prefix before reuse");
  assert.equal(resetPrefix.tagMismatches,0,"reset prefix PCM did not match the expected sample sequence");
  assert.equal(resetNatural.capturedFrames,resetNatural.expectedFrames,
    "the post-reset natural clip was not fully captured");
  assert.equal(resetNatural.exact,true,"the post-reset natural clip SHA-256 differed");
  const resetControlNatural=resetControl.resetClips.find(clip=>clip.tag===2);
  assert.equal(resetControlNatural.capturedFrames,resetControlNatural.expectedFrames,
    "control post-reset natural clip was incomplete");
  assert.equal(resetControlNatural.exact,true);
  assert.equal(resetControlNatural.tagMismatches,0);
  assert.equal(resetNatural.tagMismatches,0);
  assert.equal(resetTrace.calls.snd_pcm_drain||0,0,
    "observation trace unexpectedly invoked ALSA drain");
  assert.ok(reuseDrops(resetTrace).length>0,
    "reset did not leave an ALSA PCM handle available for post-reset writes");
  const firstResetDrop=reuseDrops(resetTrace)[0];
  assert.ok(firstResetDrop.returnDurationUs>=0&&firstResetDrop.returnDurationUs<=1000000,
    "reset ALSA drop exceeded the one-second bound");
  const reuseGapUs=firstResetDrop.nextUs-(firstResetDrop.endUs);
  assert.ok(reuseGapUs>=0&&reuseGapUs<=1000000,
    "post-reset ALSA handle reuse exceeded the one-second bound");

  const naturalDrops=terminalDrops(naturalTrace);
  const explicitResetCloseDrops=terminalDrops(resetCloseTrace);
  assert.ok(naturalDrops.length>0,"unchanged PE did not expose a terminal drop-before-close path");
  assert.ok(explicitResetCloseDrops.length>0,"explicit reset-close did not expose a terminal drop-before-close path");
  const midResetDrops=reuseDrops(resetTrace);
  const naturalSites=[...new Set(naturalDrops.map(stableSite).filter(Boolean))];
  const resetSites=[...new Set(explicitResetCloseDrops.map(stableSite).filter(Boolean))];
  const differentCallerSite=resetSites.length>0&&
    resetSites.every(site=>!naturalSites.includes(site));
  const naturalStateSet=[...new Set(naturalDrops.map(drop=>drop.preState).filter(x=>x!==null))];
  const resetStateSet=[...new Set(explicitResetCloseDrops.map(drop=>drop.preState).filter(x=>x!==null))];
  const samePreDropState=naturalStateSet.length===1&&resetStateSet.length===1&&
    naturalStateSet[0]===resetStateSet[0];
  const snapshotSignature=(drop)=>`${drop.preState??"unknown"}/`+
    (drop.preDelay===null?"delay-unknown":drop.preDelay>0?"delay-pending":"delay-empty");
  const naturalSnapshotSet=[...new Set(naturalDrops.map(snapshotSignature))];
  const resetSnapshotSet=[...new Set(explicitResetCloseDrops.map(snapshotSignature))];
  const differentPreDropSnapshot=resetSnapshotSet.length>0&&
    resetSnapshotSet.every(signature=>!naturalSnapshotSet.includes(signature));
  const terminalSequence=(run,drop)=>{
    const start=run.records.findIndex(record=>record.call==="snd_pcm_drop"&&
      record.pcm===drop.pcm&&record.beginUs===drop.beginUs);
    if(start<0) return [];
    const calls=[];
    for(const record of run.records.slice(start)) {
      if(record.pcm!==drop.pcm) continue;
      calls.push(`${record.call}:${record.rc}`);
      if(record.call==="snd_pcm_close") break;
    }
    return calls;
  };
  const naturalTerminalSequences=naturalDrops.map(drop=>terminalSequence(naturalTrace,drop));
  const resetCloseSequences=explicitResetCloseDrops.map(drop=>terminalSequence(resetCloseTrace,drop));
  const identicalTerminalSequence=resetCloseSequences.length>0&&
    resetCloseSequences.every(resetSequence=>naturalTerminalSequences.some(naturalSequence=>
      JSON.stringify(naturalSequence)===JSON.stringify(resetSequence)));
  const caseA=differentCallerSite||differentPreDropSnapshot;
  const verdict=caseA?"A_CANDIDATE_PRE_DROP_SIGNAL":"B_NO_PRE_DROP_ALSA_DISCRIMINATOR";
  const summary={width,verdict,naturalSummary,
    naturalDropEvidence:naturalDrops.map(drop=>({pcm:drop.pcm,callerObject:drop.callerObject,
      callerOffset:drop.callerOffset,callerSymbol:drop.callerSymbol,preState:drop.preState,
      preAvail:drop.preAvail,preDelay:drop.preDelay,nextCall:drop.nextCall,
      returnDurationUs:drop.returnDurationUs})),
    resetReuseDropEvidence:midResetDrops.map(drop=>({pcm:drop.pcm,callerObject:drop.callerObject,
      callerOffset:drop.callerOffset,callerSymbol:drop.callerSymbol,preState:drop.preState,
      preAvail:drop.preAvail,preDelay:drop.preDelay,nextCall:drop.nextCall,
      returnDurationUs:drop.returnDurationUs})),
    naturalCallerSites:naturalSites,resetCallerSites:resetSites,differentCallerSite,
    naturalStateSet,resetStateSet,samePreDropState,naturalSnapshotSet,resetSnapshotSet,
    differentPreDropSnapshot,naturalTerminalSequences,resetCloseSequences,identicalTerminalSequence,
    resetClose:{clips:resetCloseTrace.resetClips,
      elapsedControlMs:resetCloseControl.elapsedHostUs/1000,
      elapsedTraceMs:resetCloseTrace.elapsedHostUs/1000,
      traceDropCalls:resetCloseTrace.calls.snd_pcm_drop||0,
      traceDrainCalls:resetCloseTrace.calls.snd_pcm_drain||0,
      drops:explicitResetCloseDrops.map(drop=>({callerObject:drop.callerObject,
        callerOffset:drop.callerOffset,callerSymbol:drop.callerSymbol,preState:drop.preState,
        preAvail:drop.preAvail,preDelay:drop.preDelay,nextCall:drop.nextCall,
        returnDurationUs:drop.returnDurationUs}))},
    resetReuse:{clips:resetTrace.resetClips,elapsedControlMs:resetControl.elapsedHostUs/1000,
      elapsedTraceMs:resetTrace.elapsedHostUs/1000,controlResetDropCalls:resetControl.calls.snd_pcm_drop||0,
      traceDropCalls:resetTrace.calls.snd_pcm_drop||0,traceDrainCalls:resetTrace.calls.snd_pcm_drain||0,
      allDropDurationsUs:resetTrace.drops.map(drop=>drop.returnDurationUs),
      allDropNextCalls:resetTrace.drops.map(drop=>drop.nextCall),
      firstResetDropDurationMs:firstResetDrop.returnDurationUs/1000,
      firstResetReuseGapMs:reuseGapUs/1000,
      resetReusedAlsaHandle:reuseDrops(resetTrace).length>0},
  };
  writeFileSync(`results/${width}-markerfree-summary.json`,JSON.stringify(summary,null,2)+"\n");
  results.push(summary);
  console.log("ABI10_WINE_MARKERFREE_WIDTH",JSON.stringify(summary));
}

const hasCaseA=results.some(result=>result.verdict==="A_CANDIDATE_PRE_DROP_SIGNAL");
if(hasCaseA) {
  console.log("ABI10_WINE_MARKERFREE_DECISION=CASE_A_CANDIDATE action=hold-for-lifecycle-prototype");
} else {
  const sameTerminal=results.every(result=>result.identicalTerminalSequence);
  console.log("ABI10_WINE_MARKERFREE_DECISION=CASE_B_NO_RELIABLE_ALSA_PRE_DROP_SIGNAL widths=32,64 terminal_sequence_same="+
    (sameTerminal?"1":"0")+" action=stop-alsa-treatment");
}
console.log("ABI10_WINE_MARKERFREE_RESET_REUSE=PASS same_waveout_handle reset_then_reuse natural_clip_exact=1 drains=0");
console.log("ABI10_WINE_MARKERFREE_RESET_CLOSE=PASS explicit_reset_then_close drains=0");
console.log("ABI10_WINE_MARKERFREE_UNCHANGED_PE=PASS sha256="+frozenPeSha+" app_markers=0");

// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync,writeFileSync} from "node:fs";

const widths=["32","64"];
const scenarios=["unchanged","reset-close","reset-reuse"];
const arms=["control","trace","prototype"];
const frozenPeSha="1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929";
const expectedClipSha=[
  "b2758a87395518e85d004e625b59864015e275bc33ce3c74b15872fa2cbe72bf",
  "a27c5b5b7620f58bd63348468f450dc39febf31d655fbf11c7e3246bbaf19573",
];
const sha256=(bytes)=>createHash("sha256").update(bytes).digest("hex");
const site=(drop)=>drop?.callerObject&&drop?.callerOffset?
  `${drop.callerObject}+${drop.callerOffset}`:null;
const atOffset=(run,offset)=>run.drops.filter(drop=>drop.callerOffset===offset);
const releaseDrops=(run)=>atOffset(run,"0x421f");
const resetDrops=(run)=>atOffset(run,"0x4691");
const rows=[];

for(const width of widths) {
  const run={};
  for(const scenario of scenarios) for(const arm of arms) {
    const key=`${scenario}-${arm}`;
    run[key]=JSON.parse(readFileSync(`results/${width}-${key}.json`,"utf8"));
  }
  for(const item of Object.values(run)) {
    assert.equal(item.exit.kind,"halt");
    assert.equal(item.exit.reason,"halt");
    assert.equal(item.exit.code,0);
  }

  const controls=[run["unchanged-control"],run["unchanged-trace"],run["unchanged-prototype"]];
  for(const item of controls) assert.equal(item.peSha,frozenPeSha);
  const captured=controls.map(item=>readFileSync(item.pcmPath));
  const clip1=captured.map(bytes=>bytes.subarray(0,4800*4));
  const clip2=captured.map(bytes=>bytes.subarray(4800*4,14400*4));
  for(let i=0;i<clip1.length;i++) {
    assert.equal(clip1[i].length,4800*4,`${arms[i]} did not capture all Clip 1 frames`);
    assert.equal(sha256(clip1[i]),expectedClipSha[0],`${arms[i]} Clip 1 hash mismatch`);
  }
  assert.equal(clip2[2].length,9600*4,"prototype did not capture all Clip 2 frames");
  assert.equal(sha256(clip2[2]),expectedClipSha[1],"prototype Clip 2 hash mismatch");
  const tracePrefixBytes=Math.min(captured[0].length,captured[1].length);
  assert.equal(tracePrefixBytes%4,0);
  assert.ok(captured[0].subarray(0,tracePrefixBytes).equals(captured[1].subarray(0,tracePrefixBytes)),
    "pass-through trace changed the control PCM prefix");
  assert.ok(Math.abs(run["unchanged-control"].pcm.frames-run["unchanged-trace"].pcm.frames)<=128,
    "pass-through trace changed the PCM profile beyond the established tolerance");

  const naturalTrace=run["unchanged-trace"];
  const naturalPrototype=run["unchanged-prototype"];
  const naturalTraceRelease=releaseDrops(naturalTrace);
  const naturalPrototypeRelease=releaseDrops(naturalPrototype);
  assert.ok(naturalTraceRelease.length>0,"natural completion did not reach the release drop site");
  assert.ok(naturalTraceRelease.every(drop=>drop.nextCall==="snd_pcm_close"),
    "natural release drop was not followed by close");
  assert.ok(naturalTraceRelease.every(drop=>/winealsa\.so$/.test(drop.callerObject||"")));
  assert.ok(naturalPrototypeRelease.some(drop=>drop.releaseEligible===1&&drop.drainAttempts>0),
    "prototype did not drain at the marker-free natural-release boundary");
  assert.ok(naturalPrototype.calls.snd_pcm_drain>0);
  assert.ok(naturalPrototype.records.filter(record=>record.call==="snd_pcm_drain")
    .every(record=>record.origin==="markerfree_release"),
    "prototype observed a drain from another caller");

  const resetTrace=run["reset-reuse-trace"];
  const resetPrototype=run["reset-reuse-prototype"];
  const explicitReset=resetDrops(resetTrace);
  const prototypeExplicitReset=resetDrops(resetPrototype);
  assert.ok(explicitReset.length>0&&prototypeExplicitReset.length>0,
    "explicit reset drop callsite was not observed");
  assert.ok(explicitReset.every(drop=>drop.nextCall==="snd_pcm_reset"),
    "explicit reset was not followed by snd_pcm_reset");
  assert.ok(resetDrops(run["reset-close-trace"]).every(drop=>drop.nextCall==="snd_pcm_reset"),
    "reset-close did not preserve Wine's explicit reset sequence");
  assert.ok(prototypeExplicitReset.every(drop=>drop.nextCall==="snd_pcm_reset"&&
    drop.releaseEligible===0&&drop.drainAttempts===0),
    "prototype intercepted the immediate explicit reset/drop path");
  assert.equal(resetTrace.calls.snd_pcm_drain||0,0,"trace-only reset arm called drain");
  assert.ok((resetPrototype.calls.snd_pcm_drain||0)>0,
    "prototype did not drain at the post-reuse natural close");
  const postResetRelease=releaseDrops(resetPrototype);
  assert.ok(postResetRelease.some(drop=>drop.resetPending===0&&drop.releaseEligible===1&&
    drop.drainAttempts>0),"successful post-reset writes did not re-arm natural completion");

  const resetClosePrototype=run["reset-close-prototype"];
  assert.ok(resetDrops(resetClosePrototype).every(drop=>drop.drainAttempts===0),
    "explicit reset-close performed a drain on the reset call");
  const closeRelease=releaseDrops(resetClosePrototype);
  assert.ok(closeRelease.length>0);
  assert.ok(closeRelease.every(drop=>drop.resetPending===1&&drop.releaseEligible===0&&
    drop.drainAttempts===0),"reset followed immediately by close was mistaken for natural completion");
  assert.equal(resetClosePrototype.calls.snd_pcm_drain||0,0,
    "reset-close prototype performed an unrelated drain");

  const resetSummary={};
  for(const arm of arms) {
    const reuse=run[`reset-reuse-${arm}`];
    const first=reuse.resetClips.find(clip=>clip.tag===1);
    const second=reuse.resetClips.find(clip=>clip.tag===2);
    assert.ok(first.capturedFrames>0&&first.capturedFrames<first.expectedFrames,
      `${arm} reset did not terminate the first clip while active`);
    assert.equal(first.tagMismatches,0,`${arm} reset prefix tag was corrupted`);
    assert.equal(second.capturedFrames,4800,`${arm} did not play the post-reset clip fully`);
    assert.equal(second.exact,true,`${arm} post-reset clip hash mismatch`);
    assert.equal(second.tagMismatches,0);
    const resetDrop=arm==="control"?null:resetDrops(reuse)[0];
    if(resetDrop) {
      assert.ok(resetDrop.returnDurationUs<=1000000,
        `${arm} reset drop exceeded the 1 s bounded-latency check`);
      assert.ok(resetDrop.nextUs>=resetDrop.endUs&&resetDrop.nextUs-resetDrop.endUs<=1000000,
        `${arm} reset did not proceed to reset/reuse within 1 s`);
    }
    resetSummary[arm]={resetPrefixFrames:first.capturedFrames,
      postResetFrames:second.capturedFrames,postResetSha256:second.capturedSha256,
      resetDropUs:resetDrop?.returnDurationUs??null,
      dropToResetUs:resetDrop?resetDrop.nextUs-resetDrop.endUs:null,
      drains:reuse.calls.snd_pcm_drain||0};
  }

  const traceResetClose=run["reset-close-trace"];
  assert.equal(traceResetClose.calls.snd_pcm_drain||0,0);
  const naturalControl=run["unchanged-control"];
  const naturalTraceRun=run["unchanged-trace"];
  const naturalProtoRun=run["unchanged-prototype"];
  const baselineClip2Frames=Math.max(0,Math.floor(clip2[0].length/4));
  const tracedClip2Frames=Math.max(0,Math.floor(clip2[1].length/4));
  const natural={
    expectedFrames:[4800,9600],
    control:{totalFrames:naturalControl.pcm.frames,clip1Frames:4800,
      clip2Frames:baselineClip2Frames,clip1Sha256:sha256(clip1[0]),
      clip2PrefixSha256:sha256(clip2[0]),elapsedMs:naturalControl.elapsedHostUs/1000},
    trace:{totalFrames:naturalTraceRun.pcm.frames,clip1Frames:4800,
      clip2Frames:tracedClip2Frames,clip1Sha256:sha256(clip1[1]),
      clip2PrefixSha256:sha256(clip2[1]),elapsedMs:naturalTraceRun.elapsedHostUs/1000},
    prototype:{totalFrames:naturalProtoRun.pcm.frames,clip1Frames:4800,
      clip2Frames:9600,clip1Sha256:sha256(clip1[2]),clip2Sha256:sha256(clip2[2]),
      elapsedMs:naturalProtoRun.elapsedHostUs/1000},
  };
  const summary={width,caseA:{naturalSite:site(naturalTraceRelease[0]),
      naturalOffset:naturalTraceRelease[0].callerOffset,
      resetSite:site(explicitReset[0]),resetOffset:explicitReset[0].callerOffset,
      resetNextCall:explicitReset[0].nextCall,
      naturalPreDrop:{avail:naturalTraceRelease[0].preAvail,
        delay:naturalTraceRelease[0].preDelay,state:naturalTraceRelease[0].preState},
      explicitResetPreDrop:{avail:explicitReset[0].preAvail,
        delay:explicitReset[0].preDelay,state:explicitReset[0].preState,
        dropUs:explicitReset[0].returnDurationUs,
        dropToResetUs:explicitReset[0].nextUs-explicitReset[0].endUs}},natural,resetSummary,
    resetClose:{prototypeDrains:resetClosePrototype.calls.snd_pcm_drain||0,
      releaseDrop:closeRelease.map(drop=>({resetPending:drop.resetPending,
        releaseEligible:drop.releaseEligible,drainAttempts:drop.drainAttempts}))},
    cleanHalts:Object.fromEntries(arms.map(arm=>[arm,
      scenarios.every(scenario=>run[`${scenario}-${arm}`].exit.code===0)]))};
  writeFileSync(`results/${width}-markerfree-summary.json`,JSON.stringify(summary,null,2)+"\n");
  rows.push(summary);
  console.log("ABI10_WINE_MARKERFREE_WIDTH",JSON.stringify(summary));
}

assert.ok(rows.every(row=>row.caseA.naturalOffset==="0x421f"&&
  row.caseA.resetOffset==="0x4691"&&row.caseA.resetNextCall==="snd_pcm_reset"),
  "Wine 10 natural release and explicit reset callsites were not distinct");
console.log("ABI10_WINE_MARKERFREE_INPUT_PINS=PASS abi=10 pe="+frozenPeSha+" app_markers=0");
console.log("ABI10_WINE_MARKERFREE_CASE_A_CALLSITE_PROVEN=PASS natural=alsa_release_stream@0x421f reset=alsa_reset@0x4691");
console.log("ABI10_WINE_MARKERFREE_PROTOTYPE=PASS bounded_drain=natural_release_only reset_site_drains=0 reset_close_drains=0");
console.log("ABI10_WINE_MARKERFREE_UNCHANGED_PE=PASS prototype_clip1=4800 prototype_clip2=9600 exact_hashes=1");
console.log("ABI10_WINE_MARKERFREE_RESET_REUSE=PASS same_waveout_handle post_reset_clip=4800 immediate_reset=1");
console.log("ABI10_WINE_MARKERFREE_RESET_CLOSE=PASS explicit_reset_then_close drains=0");

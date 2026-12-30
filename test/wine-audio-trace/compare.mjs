// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {readFileSync,writeFileSync} from "node:fs";

const widths=["32","64"];
for(const width of widths) {
  const a=JSON.parse(readFileSync(`results/${width}-control.json`,"utf8"));
  const b=JSON.parse(readFileSync(`results/${width}-trace.json`,"utf8"));
  assert.equal(a.peSha,b.peSha);
  assert.equal(a.peSha,"1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929");
  assert.deepEqual(a.acceptedFrames,[4800,9600]);
  assert.deepEqual(b.acceptedFrames,a.acceptedFrames);
  assert.deepEqual(b.completedFrames,a.completedFrames);
  assert.equal(a.exit.code,0); assert.equal(b.exit.code,0);
  assert.equal(a.pcm.badFormat,0); assert.equal(b.pcm.badFormat,0);
  assert.equal(a.pcm.badTagSamples,0); assert.equal(b.pcm.badTagSamples,0);
  assert.equal(a.pcm.channelMismatch,0); assert.equal(b.pcm.channelMismatch,0);
  assert.ok(a.pcm.frames>0 && b.pcm.frames>0);
  assert.ok(a.pcm.activeSamples>=12000 && b.pcm.activeSamples>=12000);
  assert.ok(a.traceActive===false && b.traceActive===true);
  assert.ok(Math.abs(a.pcm.frames-b.pcm.frames)<=128,
    `tracer changed captured frame count beyond 128-frame tolerance: ${a.pcm.frames} vs ${b.pcm.frames}`);
  const aPcm=readFileSync(a.pcmPath), bPcm=readFileSync(b.pcmPath);
  const commonBytes=Math.min(aPcm.length,bPcm.length);
  assert.equal(commonBytes%4,0);
  assert.deepEqual(aPcm.subarray(0,commonBytes),bPcm.subarray(0,commonBytes),
    "captured PCM common prefix changed under pass-through tracing");
  assert.ok(b.writeCalls>0);
  assert.ok((b.calls.snd_pcm_open||0)>0 && (b.calls.snd_pcm_close||0)>0);
  const path=(b.calls.snd_pcm_writei||0)>0?"writei":
    ((b.calls.snd_pcm_mmap_begin||0)>0 || (b.calls.snd_pcm_mmap_commit||0)>0)?"mmap":"unknown";
  const summary={width,peSha:b.peSha,acceptedFrames:b.acceptedFrames,
    completedFrames:b.completedFrames,controlCapturedFrames:a.pcm.frames,
    tracedCapturedFrames:b.pcm.frames,frameDelta:b.pcm.frames-a.pcm.frames,
    commonPrefixBytes:commonBytes,commonPrefixIdentical:true,controlPcmSha256:a.pcm.sha256,
    tracedPcmSha256:b.pcm.sha256,writePath:path,callCounts:b.calls,
    terminalOrder:b.terminals,resetReportedByPe:false};
  writeFileSync(`results/${width}-comparison.json`,JSON.stringify(summary));
  console.log("WINEALSA_TRACE_PASSTHROUGH_AB_PAIR=PASS",JSON.stringify(summary));
}

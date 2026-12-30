// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync,writeFileSync} from "node:fs";
import {resolve} from "node:path";
import {createKernel,openDisk} from "../../vendor/unkernel/js/node.ts";

const [width,arm] = process.argv.slice(2);
assert.ok(["32","64"].includes(width));
assert.ok(["control","trace","drain","reset-drop"].includes(arm));
const traced = arm !== "control";
const root = resolve(process.env.RUNNER_TEMP,"wine-linux");
const expectedPe = "1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929";
const peSha = readFileSync("results/pe.sha256","utf8").trim().split(/\s+/)[0];
assert.equal(peSha,expectedPe);

const pcmHash = createHash("sha256");
const chunks = [];
const states = [];
const pcmParts = [];
let pcmFrames = 0, badFormat = 0, badTagSamples = 0, channelMismatch = 0;
let activeSamples = 0, rampSteps = 0, peak = 0, lastSample = null;
let silentPaddingFrames = 0;
const badTagDetails = [];
const hostMonoUs = () => Number(process.hrtime.bigint() / 1000n);
const sound = {
  onState(state,event) { states.push({hostMonoUs:hostMonoUs(),state,event}); },
  onChunk({format,data,frames}) {
    const startFrame = pcmFrames;
    const hostStartUs = hostMonoUs();
    const bytes = Buffer.from(data.buffer,data.byteOffset,data.byteLength);
    pcmHash.update(bytes);
    pcmParts.push(Buffer.from(bytes));
    if(format.rate!==48000 || format.format!==2 || format.channels!==2 || format.frameBytes!==4)
      badFormat++;
    const view = new DataView(data.buffer,data.byteOffset,data.byteLength);
    for(let i=0;i<frames;i++) {
      const left=view.getInt16(i*4,true), right=view.getInt16(i*4+2,true);
      const absoluteFrame=startFrame+i;
      peak=Math.max(peak,Math.abs(left),Math.abs(right));
      if(left!==0) activeSamples++;
      if(Math.abs(left-right)>2) channelMismatch++;
      if(absoluteFrame>=14400 && left===0 && right===0) {
        silentPaddingFrames++;
        continue;
      }
      if(absoluteFrame>=14400) {
        badTagSamples++;
        if(badTagDetails.length<16) badTagDetails.push({frame:absoluteFrame,left,right,reason:"non-silent-after-tagged-clips"});
        continue;
      }
      const quantized=Math.round(left/160)*160;
      if(quantized < -8000 || quantized > 7840 || Math.abs(left-quantized)>2) {
        badTagSamples++;
        if(badTagDetails.length<16) badTagDetails.push({frame:startFrame+i,left,reason:"quantization"});
      }
      if(lastSample!==null) {
        const delta=left-lastSample;
        if(Math.abs(delta-160)<=2) rampSteps++;
        else if(Math.abs(delta+15840)>2) {
          badTagSamples++;
          if(badTagDetails.length<16) badTagDetails.push({frame:startFrame+i,left,previous:lastSample,reason:"ramp-step"});
        }
      }
      lastSample=left;
    }
    pcmFrames+=frames;
    chunks.push({hostStartUs,hostEndUs:hostMonoUs(),startFrame,endFrame:pcmFrames,
      frames,firstLeft:frames?view.getInt16(0,true):null,
      lastLeft:frames?view.getInt16((frames-1)*4,true):null});
    return 0;
  },
};

const serialParts=[];
const startedUs=hostMonoUs();
const vm=await createKernel({
  kernel:resolve("inputs/up/kernel"+width+".wasm"),
  initrd:root+"/init.cpio",
  disks:[await openDisk(root+"/wine.img",{snapshot:true})],
  cpus:1,memoryMiB:1536,
  cmdline:"console=hvc0 rdinit=/init kw.wine=audio kw.winealsa_arm="+arm,
  sound:sound,net:false,vsock:false,worker:false,
  log:line=>process.stderr.write(String(line)+"\n"),
  onOutput:chunk=>{
    const bytes=Buffer.from(chunk);
    serialParts.push(bytes);
    process.stdout.write(bytes);
  },
});
const exit=await vm.exited;
const endedUs=hostMonoUs();
const serial=Buffer.concat(serialParts).toString("utf8").replaceAll("\r","");
const stem="results/"+width+"-"+arm;
writeFileSync(stem+".serial.txt",serial);
const pcmBytes=Buffer.concat(pcmParts);
writeFileSync(stem+".pcm",pcmBytes);

assert.match(serial,new RegExp("^KW_WINE_PE_SHA="+expectedPe+"$","m"));
assert.match(serial,/^WINE_PE_AUDIO .*accepted_frames=4800 completed_frames=4800 timed_out=0 unprepare_err=0 close_err=0 queued_leak=0 err=0$/m);
assert.match(serial,/^WINE_PE_AUDIO_STREAM .*accepted_frames=9600 completed_frames=9600 expected_frames=9600 timed_out=0 unprepare_err=0 close_err=0 queued_leak=0 err=0$/m);
assert.match(serial,/^KW_WINE_SERVER_DONE$/m);
assert.match(serial,/^KW_WINE_RESULT=0$/m);
assert.match(serial,/^KW_WINE_SHUTDOWN$/m);
assert.equal(exit.kind,"halt");
assert.equal(exit.reason,"halt");
assert.equal(exit.code,0);
assert.equal(badFormat,0);
if(badTagSamples!==0)
  console.error("WINEALSA_COMPLETION_BAD_TAGS",JSON.stringify({width,arm,badTagSamples,badTagDetails}));
assert.equal(badTagSamples,0);
assert.equal(channelMismatch,0);
assert.ok(activeSamples>=12000);

const traceLines=serial.split("\n").filter(line=>line.startsWith("WINEALSA_COMPLETION "));
const traceEvents=traceLines.filter(line=>line.includes(" call=")).map(line=>({
  call:/\bcall=([^\s]+)/.exec(line)?.[1]||"",
  line,
}));
const calls={};
for(const event of traceEvents) calls[event.call]=(calls[event.call]||0)+1;
if(traced) {
  assert.match(serial,/WINEALSA_COMPLETION .*call=interposer_active/m);
  assert.match(serial,/WINEALSA_COMPLETION .*call=interposer_init resolved=10 required=10/m);
  assert.ok((calls.snd_pcm_open||0)>0 && (calls.snd_pcm_close||0)>0);
  assert.ok((calls.snd_pcm_writei||0)>0,"Wine did not reach intercepted writei");
} else {
  assert.equal(traceLines.length,0,"control unexpectedly loaded the interposer");
}
if(arm!=="drain")
  assert.equal(calls.bounded_drain||0,0,"non-drain arm performed an experimental drain");
else
  assert.equal(calls.bounded_drain||0,1,"drain arm must perform exactly one gated drain");

const clip1Frames=Math.min(pcmFrames,4800);
const clip2Frames=Math.min(9600,Math.max(0,pcmFrames-4800));
const clip1Bytes=pcmBytes.subarray(0,clip1Frames*4);
const clip2Start=Math.min(pcmBytes.length,4800*4);
const clip2Bytes=pcmBytes.subarray(clip2Start,clip2Start+clip2Frames*4);
const clipMetrics=[
  {clip:1,expectedFrames:4800,capturedFrames:clip1Frames,
   firstMissingFrameOffset:clip1Frames<4800?clip1Frames:null,
   firstMissingInterleavedSampleOffset:clip1Frames<4800?clip1Frames*2:null,
   sha256:createHash("sha256").update(clip1Bytes).digest("hex")},
  {clip:2,expectedFrames:9600,capturedFrames:clip2Frames,
   firstMissingFrameOffset:clip2Frames<9600?clip2Frames:null,
   firstMissingInterleavedSampleOffset:clip2Frames<9600?clip2Frames*2:null,
   sha256:createHash("sha256").update(clip2Bytes).digest("hex")},
];
const phaseEvidence=traceLines.filter(line=>line.includes("call=pcm_snapshot ")||
  line.includes("call=bounded_drain ")||line.includes("call=snd_pcm_drop "));
const pcm={frames:pcmFrames,activeSamples,rampSteps,badFormat,badTagSamples,
  channelMismatch,silentPaddingFrames,peak,sha256:pcmHash.digest("hex"),chunks,states,clips:clipMetrics};
const result={width,arm,traced,peSha,exit,elapsedHostUs:endedUs-startedUs,
  elapsedHostMs:(endedUs-startedUs)/1000,acceptedFrames:[4800,9600],
  completedFrames:[4800,9600],pcm,calls,traceEvents,phaseEvidence,
  writeCalls:calls.snd_pcm_writei||0,traceActive:serial.includes("call=interposer_active"),
  serialPath:stem+".serial.txt",tracePath:stem+".trace.txt",pcmPath:stem+".pcm"};
writeFileSync(stem+".trace.txt",traceLines.join("\n")+(traceLines.length?"\n":""));
writeFileSync(stem+".json",JSON.stringify(result));
console.log("WINEALSA_COMPLETION_ARM",JSON.stringify({width,arm,peSha,exit,
  elapsedHostMs:result.elapsedHostMs,capturedFrames:pcmFrames,
  taggedFrames:clipMetrics.reduce((sum,clip)=>sum+clip.capturedFrames,0),silentPaddingFrames,
  clipFrames:clipMetrics.map(c=>c.capturedFrames),clipHashes:clipMetrics.map(c=>c.sha256),
  pcmSha256:pcm.sha256,calls,phaseEvidence}));

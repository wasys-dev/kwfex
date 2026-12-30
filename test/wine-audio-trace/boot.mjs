// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync,writeFileSync} from "node:fs";
import {resolve} from "node:path";
import {createKernel,openDisk} from "../../vendor/unkernel/js/node.ts";

const [width,arm] = process.argv.slice(2);
assert.ok(["32","64"].includes(width));
assert.ok(["control","trace"].includes(arm));
const traced = arm === "trace";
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
      peak=Math.max(peak,Math.abs(left),Math.abs(right));
      if(left!==0) activeSamples++;
      if(Math.abs(left-right)>2) channelMismatch++;
      const quantized=Math.round(left/160)*160;
      if(quantized < -8000 || quantized > 7840 || Math.abs(left-quantized)>2) badTagSamples++;
      if(lastSample!==null) {
        const delta=left-lastSample;
        if(Math.abs(delta-160)<=2) rampSteps++;
        else if(Math.abs(delta+15840)>2) badTagSamples++;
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
  cmdline:"console=hvc0 rdinit=/init kw.wine=audio kw.winealsa_trace="+(traced?"1":"0"),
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
assert.equal(badTagSamples,0);
assert.equal(channelMismatch,0);
assert.ok(activeSamples>=12000);

const traceLines=serial.split("\n").filter(line=>line.startsWith("WINEALSA_TRACE "));
const records=traceLines.filter(line=>line.includes(" call=snd_pcm_")).map(line=>{
  const seq=Number(/\bseq=(\d+)/.exec(line)?.[1]||0);
  const beginUs=Number(/\bbegin_us=(\d+)/.exec(line)?.[1]||0);
  const call=/\bcall=(snd_pcm_[^\s]+)/.exec(line)?.[1]||"";
  const pcm=/\bpcm=(0x[0-9a-f]+)/.exec(line)?.[1]||null;
  const rc=/\brc=(-?\d+)/.exec(line)?.[1];
  return {seq,beginUs,call,pcm,rc:rc===undefined?null:Number(rc),line};
}).sort((a,b)=>a.beginUs-b.beginUs||a.seq-b.seq);
const calls={};
for(const record of records) calls[record.call]=(calls[record.call]||0)+1;
const terminals=[];
const lastByPcm=new Map();
for(const record of records) {
  if(!record.pcm) continue;
  const context=lastByPcm.get(record.pcm)||{avail:null,delay:null,state:null,status:null};
  if(record.call==="snd_pcm_avail" || record.call==="snd_pcm_avail_update")
    context.avail=record;
  else if(record.call==="snd_pcm_avail_delay") {
    context.avail=record;
    context.delay=record;
  } else if(record.call==="snd_pcm_delay")
    context.delay=record;
  else if(record.call==="snd_pcm_state") context.state=record;
  else if(record.call==="snd_pcm_status") {
    context.status=record;
    context.state=record;
    context.avail=record;
    context.delay=record;
  }
  if(["snd_pcm_drop","snd_pcm_drain","snd_pcm_close","snd_pcm_reset"].includes(record.call))
    terminals.push({seq:record.seq,call:record.call,pcm:record.pcm,
      preceding:{avail:context.avail,delay:context.delay,state:context.state,status:context.status}});
  lastByPcm.set(record.pcm,context);
}
const writeCalls=(calls.snd_pcm_writei||0)+(calls.snd_pcm_mmap_begin||0)+(calls.snd_pcm_mmap_commit||0);
if(traced) {
  assert.match(serial,/WINEALSA_TRACE .*call=interposer_active/m);
  assert.match(serial,/WINEALSA_TRACE .*call=interposer_init resolved=29 expected=29/m);
  assert.ok(calls.snd_pcm_open>0 && calls.snd_pcm_close>0);
  assert.ok(writeCalls>0,"Wine did not reach an intercepted PCM write path");
} else {
  assert.equal(traceLines.length,0,"control unexpectedly loaded the tracer");
}
writeFileSync(stem+".trace.txt",records.map(r=>r.line).join("\n")+(records.length?"\n":""));

const pcm={frames:pcmFrames,activeSamples,rampSteps,badFormat,badTagSamples,
  channelMismatch,peak,sha256:pcmHash.digest("hex"),chunks,states,
  expectedClipFrames:[4800,9600],capturedClipFrames:[Math.min(pcmFrames,4800),Math.max(0,pcmFrames-4800)]};
const result={width,arm,traced,peSha,exit,elapsedHostUs:endedUs-startedUs,
  acceptedFrames:[4800,9600],completedFrames:[4800,9600],pcm,calls,writeCalls,terminals,
  traceActive:serial.includes("call=interposer_active"),serialPath:stem+".serial.txt",
  tracePath:stem+".trace.txt",pcmPath:stem+".pcm"};
writeFileSync(stem+".json",JSON.stringify(result));
console.log("WINEALSA_TRACE_ARM",JSON.stringify({width,arm,peSha,exit,
  capturedFrames:pcmFrames,pcmSha256:pcm.sha256,taggedSamples:pcmFrames-badTagSamples,
  calls,terminals,chunkCount:chunks.length,states}));

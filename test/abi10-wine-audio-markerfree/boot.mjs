// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync,writeFileSync} from "node:fs";
import {resolve} from "node:path";
import {createKernel,openDisk} from "../../vendor/unkernel/js/node.ts";

const [width,scenario,arm]=process.argv.slice(2);
assert.ok(["32","64"].includes(width));
assert.ok(["unchanged","reset-close","reset-reuse"].includes(scenario));
assert.ok(["control","trace","prototype"].includes(arm));
const traced=arm!=="control";
const prototype=arm==="prototype";
const root=resolve(process.env.RUNNER_TEMP,"wine-markerfree");
const frozenPeSha="1a48fa7c8a6e7e2a17af904bac7329d67ee01b48e47869a3f52bdb9fa7950929";
const resetPeSha=readFileSync("results/reset-reuse-pe.sha256","utf8").trim().split(/\s+/)[0];
const peSha=scenario==="unchanged"?frozenPeSha:resetPeSha;
const fullHash=createHash("sha256");
const pcmParts=[];
const chunks=[];
const states=[];
const resetCaptured=new Map([[1,[]],[2,[]]]);
const resetMismatches=new Map([[1,0],[2,0]]);
let pcmFrames=0,badFormat=0,silentFrames=0,unknownFrames=0;
const hostMonoUs=()=>Number(process.hrtime.bigint()/1000n);

function resetSample(tag,frame) {
  const step=(frame*13)%31-15;
  return (tag===1?-14000:10000)+step*20;
}

function resetTag(left,right) {
  if(left===0&&right===0) return 0;
  if(left!==right) return -1;
  for(const [tag,base] of [[1,-14000],[2,10000]]) {
    const delta=left-base;
    if(delta>=-300&&delta<=300&&delta%20===0) return tag;
  }
  return -1;
}

const sound={
  onState(state,event) { states.push({hostMonoUs:hostMonoUs(),state,event}); },
  onChunk({format,data,frames}) {
    const startFrame=pcmFrames;
    const hostStartUs=hostMonoUs();
    const bytes=Buffer.from(data.buffer,data.byteOffset,data.byteLength);
    fullHash.update(bytes);
    pcmParts.push(Buffer.from(bytes));
    if(format.rate!==48000||format.format!==2||format.channels!==2||format.frameBytes!==4)
      badFormat++;
    const view=new DataView(data.buffer,data.byteOffset,data.byteLength);
    for(let frame=0;frame<frames;frame++) {
      const left=view.getInt16(frame*4,true),right=view.getInt16(frame*4+2,true);
      if(scenario!=="unchanged") {
        const tag=resetTag(left,right);
        if(tag===0) { silentFrames++; continue; }
        if(tag<0) { unknownFrames++; continue; }
        const samples=resetCaptured.get(tag);
        const at=samples.length;
        if(left!==resetSample(tag,at)||right!==resetSample(tag,at))
          resetMismatches.set(tag,resetMismatches.get(tag)+1);
        samples.push([left,right]);
      }
    }
    pcmFrames+=frames;
    chunks.push({hostStartUs,hostEndUs:hostMonoUs(),startFrame,endFrame:pcmFrames,frames,
      firstLeft:frames?view.getInt16(0,true):null,
      lastLeft:frames?view.getInt16((frames-1)*4,true):null});
    return 0;
  },
};

const outputParts=[];
const beginUs=hostMonoUs();
const cmdline="console=hvc0 rdinit=/init kw.wine=audio"+
  (scenario==="reset-close"?" kw.winealsa_case=reset-close":"")+
  (scenario==="reset-reuse"?" kw.winealsa_case=reset-reuse":"")+
  (arm==="trace"?" kw.winealsa_trace=1":"")+
  (prototype?" kw.winealsa_mode=prototype":"");
const vm=await createKernel({
  kernel:resolve("inputs/up/kernel"+width+".wasm"),
  initrd:root+"/init.cpio",
  disks:[await openDisk(root+"/wine.img",{snapshot:true})],
  cpus:1,memoryMiB:1536,cmdline,sound,
  net:false,vsock:false,worker:false,
  log:line=>process.stderr.write(String(line)+"\n"),
  onOutput:chunk=>{outputParts.push(Buffer.from(chunk));process.stdout.write(chunk);},
});
const exit=await vm.exited;
const endUs=hostMonoUs();
const serial=Buffer.concat(outputParts).toString("utf8").replaceAll("\r","")
  .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,"");
const stem=`results/${width}-${scenario}-${arm}`;
const pcmBytes=Buffer.concat(pcmParts);
writeFileSync(stem+".serial.txt",serial);
writeFileSync(stem+".pcm",pcmBytes);

assert.match(serial,new RegExp("^KW_WINE_PE_SHA="+peSha+"$","m"));
assert.match(serial,/^KW_WINE_PE_DONE$/m);
assert.match(serial,/^KW_WINE_SERVER_DONE$/m);
assert.match(serial,/^KW_WINE_RESULT=0$/m);
assert.match(serial,/^KW_WINE_SHUTDOWN$/m);
assert.equal(exit.kind,"halt");
assert.equal(exit.reason,"halt");
assert.equal(exit.code,0);
assert.equal(badFormat,0);

const lines=serial.split("\n").filter(line=>line.startsWith("WINEALSA_TRACE "));
const records=lines.filter(line=>line.includes("call=snd_pcm_")).map(line=>{
  const num=(name)=>Number(new RegExp("\\b"+name+"=(-?\\d+)").exec(line)?.[1]||0);
  const call=/\bcall=(snd_pcm_[^\s]+)/.exec(line)?.[1]||"";
  const pcm=/\bpcm=(0x[0-9a-f]+)/.exec(line)?.[1]||null;
  const callerObject=/\bcaller_object=([^\s]+)/.exec(line)?.[1]||null;
  const callerOffset=/\bcaller_offset=(0x[0-9a-f]+)/.exec(line)?.[1]||null;
  const callerSymbol=/\bcaller_symbol=([^\s]+)/.exec(line)?.[1]||null;
  const origin=/\borigin=([^\s]+)/.exec(line)?.[1]||null;
  const releaseEligible=/\brelease_eligible=(\d+)/.exec(line)?.[1]??null;
  const resetPending=/\breset_pending=(-?\d+)/.exec(line)?.[1]??null;
  const drainAttempts=/\bdrain_attempts=(\d+)/.exec(line)?.[1]??null;
  const drainUs=/\bdrain_us=(\d+)/.exec(line)?.[1]??null;
  const drainRc=/\bdrain_rc=(-?\d+)/.exec(line)?.[1]??null;
  const preAvail=/\bpre_avail=(-?\d+)/.exec(line)?.[1]??null;
  const preDelay=/\bpre_delay=(-?\d+)/.exec(line)?.[1]??null;
  const preState=/\bpre_state=(-?\d+)/.exec(line)?.[1]??null;
  const postAvail=/\bpost_avail=(-?\d+)/.exec(line)?.[1]??null;
  const postDelay=/\bpost_delay=(-?\d+)/.exec(line)?.[1]??null;
  const postState=/\bpost_state=(-?\d+)/.exec(line)?.[1]??null;
  const beginUs=num("begin_us"),endCallUs=num("end_us");
  return {call,pcm,beginUs,endUs:endCallUs,rc:num("rc"),errno:num("errno"),line,
    stateValue:/\bstate=(-?\d+)/.exec(line)?.[1]??null,
    availValue:/\bavail_out=(-?\d+)/.exec(line)?.[1]??/\bavail=(-?\d+)/.exec(line)?.[1]??null,
    delayValue:/\bdelay_out=(-?\d+)/.exec(line)?.[1]??/\bdelay=(-?\d+)/.exec(line)?.[1]??null,
    callerObject,callerOffset,callerSymbol,origin,
    releaseEligible:releaseEligible===null?null:Number(releaseEligible),
    resetPending:resetPending===null?null:Number(resetPending),
    drainAttempts:drainAttempts===null?null:Number(drainAttempts),
    drainUs:drainUs===null?null:Number(drainUs),
    drainRc:drainRc===null?null:Number(drainRc),
    preAvail:preAvail===null?null:Number(preAvail),
    preDelay:preDelay===null?null:Number(preDelay),
    preState:preState===null?null:Number(preState),
    postAvail:postAvail===null?null:Number(postAvail),
    postDelay:postDelay===null?null:Number(postDelay),
    postState:postState===null?null:Number(postState)};
}).sort((a,b)=>a.beginUs-b.beginUs);
const calls={};
for(const record of records) calls[record.call]=(calls[record.call]||0)+1;
if(traced) {
  assert.match(serial,/WINEALSA_TRACE .*call=interposer_active/m);
  assert.match(serial,/WINEALSA_TRACE .*call=interposer_init resolved=30 expected=30/m);
  assert.ok(calls.snd_pcm_open>0&&calls.snd_pcm_close>0&&calls.snd_pcm_drop>0);
  assert.ok((calls.snd_pcm_writei||0)+(calls.snd_pcm_mmap_begin||0)>0);
} else {
  assert.equal(lines.length,0,"control unexpectedly loaded the trace interposer");
}

const lastState=new Map(),lastAvail=new Map(),lastDelay=new Map(),drops=[];
for(let i=0;i<records.length;i++) {
  const record=records[i];
  if(!record.pcm) continue;
  if(record.call==="snd_pcm_state") lastState.set(record.pcm,record.rc);
  if(record.call==="snd_pcm_status"&&record.stateValue!==null)
    lastState.set(record.pcm,Number(record.stateValue));
  if(record.call==="snd_pcm_avail"||record.call==="snd_pcm_avail_update")
    lastAvail.set(record.pcm,record.rc);
  if(record.call==="snd_pcm_avail_delay") {
    if(record.availValue!==null) lastAvail.set(record.pcm,Number(record.availValue));
    if(record.delayValue!==null) lastDelay.set(record.pcm,Number(record.delayValue));
  }
  if(record.call==="snd_pcm_delay"&&record.delayValue!==null)
    lastDelay.set(record.pcm,Number(record.delayValue));
  if(record.call==="snd_pcm_drop") {
    let next=null;
    for(let j=i+1;j<records.length;j++) {
      if(records[j].pcm!==record.pcm) continue;
      if(["snd_pcm_prepare","snd_pcm_writei","snd_pcm_mmap_begin","snd_pcm_close",
          "snd_pcm_drain","snd_pcm_reset"].includes(records[j].call)) {
        next=records[j]; break;
      }
    }
    drops.push({...record,nextCall:next?.call||null,nextUs:next?.beginUs||null,
      preState:record.preState??lastState.get(record.pcm)??null,
      preAvail:record.preAvail??lastAvail.get(record.pcm)??null,
      preDelay:record.preDelay??lastDelay.get(record.pcm)??null,
      returnDurationUs:record.endUs-record.beginUs});
  }
}

const resetClips=[];
if(scenario!=="unchanged") {
  const expectedResetClips=scenario==="reset-reuse"?[[1,24000],[2,4800]]:[[1,24000]];
  for(const [tag,expectedFrames] of expectedResetClips) {
    const samples=resetCaptured.get(tag);
    const captured=Buffer.alloc(samples.length*4);
    const expected=Buffer.alloc(expectedFrames*4);
    for(let i=0;i<samples.length;i++) {
      captured.writeInt16LE(samples[i][0],i*4);
      captured.writeInt16LE(samples[i][1],i*4+2);
    }
    for(let i=0;i<expectedFrames;i++) {
      const value=resetSample(tag,i);
      expected.writeInt16LE(value,i*4);
      expected.writeInt16LE(value,i*4+2);
    }
    resetClips.push({tag,expectedFrames,capturedFrames:samples.length,
      firstMissingFrame:samples.length<expectedFrames?samples.length:null,
      expectedSha256:createHash("sha256").update(expected).digest("hex"),
      capturedSha256:createHash("sha256").update(captured).digest("hex"),
      exact:captured.equals(expected),tagMismatches:resetMismatches.get(tag)});
  }
}

const result={width,scenario,arm,traced,peSha,exit,elapsedHostUs:endUs-beginUs,
  pcm:{frames:pcmFrames,silentFrames,unknownFrames,badFormat,
    sha256:fullHash.digest("hex"),chunks,states},resetClips,calls,drops,records,
  serialPath:stem+".serial.txt",pcmPath:stem+".pcm"};
writeFileSync(stem+".json",JSON.stringify(result));
console.log("ABI10_WINE_MARKERFREE_ARM",JSON.stringify({width,scenario,arm,peSha,exit,
  elapsedHostUs:result.elapsedHostUs,capturedFrames:pcmFrames,silentFrames,unknownFrames,
  resetClips,calls,drops}));

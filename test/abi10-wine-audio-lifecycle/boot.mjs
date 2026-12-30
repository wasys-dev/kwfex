// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFileSync,writeFileSync} from "node:fs";
import {resolve} from "node:path";
import {createKernel,openDisk} from "../../vendor/unkernel/js/node.ts";

const [width,arm] = process.argv.slice(2);
assert.ok(["32","64"].includes(width));
assert.ok(["control","lifecycle"].includes(arm));
const root = resolve(process.env.RUNNER_TEMP,"wine-linux");
const peSha = readFileSync("results/pe.sha256","utf8").trim().split(/\s+/)[0];
assert.match(peSha,/^[0-9a-f]{64}$/);
const expectedFrames = new Map([[1,600],[2,1337],[3,4800],[4,7200],[5,24000]]);
const bases = new Map([[1,-14000],[2,-8000],[3,-2000],[4,4000],[5,10000]]);
const captured = new Map([...expectedFrames.keys()].map(id => [id,[]]));
const mismatches = new Map([...expectedFrames.keys()].map(id => [id,0]));
const firstMismatch = new Map([...expectedFrames.keys()].map(id => [id,null]));
const fullPcmHash = createHash("sha256");
const pcmParts = [];
const chunks = [];
const states = [];
let pcmFrames=0, silentFrames=0, unknownFrames=0, badFormat=0, tagMismatch=0;
const hostMonoUs=()=>Number(process.hrtime.bigint()/1000n);

function sampleFor(id,frame) {
  const step=(frame*13)%31-15;
  return bases.get(id)+step*20;
}

function classify(left,right) {
  if(left===0 && right===0) return 0;
  if(left!==right) return -1;
  for(const [id,base] of bases) {
    const delta=left-base;
    if(delta>=-300 && delta<=300 && delta%20===0) return id;
  }
  return -1;
}

const sound={
  onState(state,event) { states.push({hostMonoUs:hostMonoUs(),state,event}); },
  onChunk({format,data,frames}) {
    const startFrame=pcmFrames;
    const bytes=Buffer.from(data.buffer,data.byteOffset,data.byteLength);
    fullPcmHash.update(bytes);
    pcmParts.push(Buffer.from(bytes));
    if(format.rate!==48000 || format.format!==2 || format.channels!==2 || format.frameBytes!==4)
      badFormat++;
    const view=new DataView(data.buffer,data.byteOffset,data.byteLength);
    for(let frame=0;frame<frames;frame++) {
      const left=view.getInt16(frame*4,true), right=view.getInt16(frame*4+2,true);
      const id=classify(left,right);
      if(id===0) { silentFrames++; continue; }
      if(id<0) { unknownFrames++; continue; }
      const frameIndex=captured.get(id).length;
      const expected=sampleFor(id,frameIndex);
      if(left!==expected || right!==expected) {
        tagMismatch++;
        mismatches.set(id,mismatches.get(id)+1);
        if(firstMismatch.get(id)===null)
          firstMismatch.set(id,{offset:frameIndex,expected,left,right});
      }
      captured.get(id).push([left,right]);
    }
    pcmFrames+=frames;
    chunks.push({hostStartUs:hostMonoUs(),startFrame,endFrame:pcmFrames,frames,
      firstLeft:frames?view.getInt16(0,true):null,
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
  cmdline:"console=hvc0 rdinit=/init kw.wine=audio"+
    (arm==="lifecycle"?" kw.winealsa_lifecycle=1":""),
  sound,
  net:false,vsock:false,worker:false,
  log:line=>process.stderr.write(String(line)+"\n"),
  onOutput:chunk=>{serialParts.push(Buffer.from(chunk));process.stdout.write(chunk);},
});
const exit=await vm.exited;
const endedUs=hostMonoUs();
const serial=Buffer.concat(serialParts).toString("utf8").replaceAll("\r","");
const stem="results/"+width+"-"+arm;
const pcmBytes=Buffer.concat(pcmParts);
writeFileSync(stem+".serial.txt",serial);
writeFileSync(stem+".pcm",pcmBytes);

assert.match(serial,new RegExp("^KW_WINE_PE_SHA="+peSha+"$","m"));
assert.match(serial,/^KW_WINE_ROOT=mounted$/m);
assert.match(serial,/^WINE_LIFECYCLE_BEGIN rate=48000 channels=2 format=S16_LE natural_clips=4 reset_clips=1$/m);
for(const [id,frames] of expectedFrames) {
  const line=new RegExp("^WINE_LIFECYCLE_"+(id===5?"RESET":"CLIP")+
    " tag="+id+" expected_frames="+frames+" .*","m");
  assert.match(serial,line);
}
for(const [id,frames] of expectedFrames) {
  const line=new RegExp("^WINE_LIFECYCLE_CLIP tag="+id+" expected_frames="+frames+
    " submitted=1 done=1 timed_out=0 marker_rc=0 unprepare_rc=0 close_rc=0$","m");
  if(id!==5) assert.match(serial,line);
}
assert.match(serial,/^WINE_LIFECYCLE_RESET tag=5 expected_frames=24000 submitted=1 active_before=1 done_after=1 marker_rc=0 reset_rc=0 reset_latency_ms=\d+ unprepare_rc=0 close_rc=0$/m);
assert.match(serial,/^WINE_LIFECYCLE_EXIT status=0 natural_clips=4 reset_clips=1$/m);
assert.match(serial,/^KW_WINE_PE_DONE$/m);
assert.match(serial,/^KW_WINE_SERVER_DONE$/m);
assert.match(serial,/^KW_WINE_RESULT=0$/m);
assert.match(serial,/^KW_WINE_SHUTDOWN$/m);
assert.equal(exit.kind,"halt");
assert.equal(exit.reason,"halt");
assert.equal(exit.code,0);

const clipResults=[];
for(const [id,expectedCount] of expectedFrames) {
  const values=captured.get(id);
  const actual=Buffer.alloc(values.length*4);
  for(let i=0;i<values.length;i++) {
    actual.writeInt16LE(values[i][0],i*4);
    actual.writeInt16LE(values[i][1],i*4+2);
  }
  const expected=Buffer.alloc(expectedCount*4);
  for(let i=0;i<expectedCount;i++) {
    const value=sampleFor(id,i);
    expected.writeInt16LE(value,i*4);
    expected.writeInt16LE(value,i*4+2);
  }
  clipResults.push({id,kind:id===5?"explicit_reset":"natural",expectedFrames:expectedCount,
    capturedFrames:values.length,missingFrames:Math.max(0,expectedCount-values.length),
    firstMissingFrame:values.length<expectedCount?values.length:null,
    expectedSha256:createHash("sha256").update(expected).digest("hex"),
    capturedSha256:createHash("sha256").update(actual).digest("hex"),
    exact:actual.equals(expected),tagMismatches:mismatches.get(id),
    firstMismatch:firstMismatch.get(id)});
}

const dropLines=serial.split("\n").filter(line=>line.startsWith("WINEALSA_LIFECYCLE_DROP "));
const summaryLine=serial.split("\n").find(line=>line.startsWith("WINEALSA_LIFECYCLE_SUMMARY "))||null;
const resetLine=serial.split("\n").find(line=>line.startsWith("WINE_LIFECYCLE_RESET "))||"";
const resetLatencyMs=Number(/\breset_latency_ms=(\d+)/.exec(resetLine)?.[1]||-1);
if(arm==="control") {
  assert.equal(dropLines.length,0,"control arm unexpectedly loaded the ALSA interposer");
  assert.equal(summaryLine,null);
} else {
  assert.ok(summaryLine,"lifecycle interposer summary missing");
  assert.match(summaryLine,/natural_markers=4/);
  assert.match(summaryLine,/reset_markers=1/);
  assert.match(summaryLine,/natural_drain_events=4/);
  assert.match(summaryLine,/reset_drain_events=0/);
  assert.match(summaryLine,/enabled=1/);
  assert.equal(dropLines.filter(line=>line.includes("marker=reset") && /drain_attempts=0\b/.test(line)).length,1);
  const resetBegin=serial.indexOf("WINE_LIFECYCLE_RESET_BEGIN tag=5");
  const resetEnd=serial.indexOf("WINE_LIFECYCLE_RESET tag=5");
  assert.ok(resetBegin>=0 && resetEnd>resetBegin,"explicit reset lifecycle boundary missing");
  assert.equal(serial.slice(resetBegin,resetEnd).split("\n")
    .filter(line=>line.includes("call=drain")).length,0,
    "a snd_pcm_drain occurred during explicit waveOutReset");
}
assert.equal(badFormat,0);

const result={width,arm,peSha,exit,elapsedHostUs:endedUs-startedUs,
  pcm:{frames:pcmFrames,silentFrames,unknownFrames,badFormat,tagMismatch,
    sha256:fullPcmHash.digest("hex"),chunks,states},clips:clipResults,
  lifecycle:{queueSnapshotsAvailable:arm==="lifecycle",dropLines,summaryLine,resetLatencyMs},
  serialPath:stem+".serial.txt",pcmPath:stem+".pcm"};
writeFileSync(stem+".json",JSON.stringify(result));
console.log("ABI10_WINE_LIFECYCLE_ARM",JSON.stringify({width,arm,peSha,exit,
  elapsedHostUs:result.elapsedHostUs,capturedFrames:pcmFrames,silentFrames,unknownFrames,
  clips:clipResults,lifecycle:result.lifecycle}));

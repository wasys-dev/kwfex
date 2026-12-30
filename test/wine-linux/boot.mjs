// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {readFileSync,writeFileSync} from "node:fs";
import {resolve} from "node:path";
import {createKernel,openDisk} from "../../vendor/unkernel/js/node.ts";
import {observePCM} from "../wine-audio/pcm.mjs";
import {captureSFX,verifyArcade} from "../wine-game/scene.mjs";
const [width,pass,mode]=process.argv.slice(2);
const game=mode==="game";
const audio=game?captureSFX():mode==="audio"?observePCM():null;
assert.ok(audio || mode==="headless" || mode==="window");
const root=resolve(process.env.RUNNER_TEMP,"wine-linux");
const sha=readFileSync("results/pe.sha256","utf8").trim();
assert.match(sha,/^[0-9a-f]{64}$/);
const serial=[];
const start=performance.now();
const vm=await createKernel({
  kernel:resolve("inputs/up/kernel"+width+".wasm"),
  initrd:root+"/init.cpio", disks:[await openDisk(root+"/wine.img",{snapshot:true})],
  cpus:1,memoryMiB:1536,cmdline:"console=hvc0 rdinit=/init kw.wine="+mode,
  sound:audio?.sound,net:false,vsock:false,worker:false,
  log:line=>console.error(String(line)),
  onOutput:chunk=>{serial.push(Buffer.from(chunk));process.stdout.write(chunk);}
});
const exit=await vm.exited;
const output=Buffer.concat(serial).toString().replaceAll("\r","");
const elapsedMs=performance.now()-start;
writeFileSync("results/"+width+"-"+pass+"-"+mode+".json",JSON.stringify({width,pass,mode,elapsedMs,exit,output,sha}));
audio?.finish("results/"+width+"-"+pass+"-pcm.json");
console.log("KW_WINE_EXIT",JSON.stringify(exit));
assert.equal(exit.kind,"halt");
assert.equal(exit.reason,"halt");
assert.equal(exit.code,0);
const lines=output.split("\n");
if(game) verifyArcade(lines);
let pos=-1;
for(const pattern of [
  /^KW_WINE_ROOT=mounted$/,new RegExp("^KW_WINE_PE_SHA="+sha+"$"),/^KW_WINE_LOADER_BEGIN$/,
  /^wine-[0-9]/,/^KW_WINE_PE_BEGIN$/,
  ...(game ? [
    /^OPEN_GAME_INIT machine=x86_64 renderer=gdi_dib width=320 height=240 .*wine_version=10.* mode=scripted max_frames=36$/,
    /^OPEN_GAME_FRAME_STATS /, /^OPEN_GAME_INPUT /, /^OPEN_GAME_AUDIO /, /^OPEN_GAME_EXIT status=0$/,
  ] : [
  /^WINE_PE_INIT machine=x86_64 .*wine_version=\S+ ptr_bits=64$/,
  /^WINE_PE_VA_LIMITS .*page_size=4096 /,
  /^WINE_PE_RESERVE label=high_64g_64m hint=0x1000000000 base=0x1000000000 size=67108864 ok=1 /,
  /^WINE_PE_RESERVE label=high_512g_64m hint=0x8000000000 base=0x8000000000 size=67108864 ok=1 /,
  /^WINE_PE_CAPS /,
  ...(audio ? [
    /^WINE_PE_AUDIO winmm=1 devs=[1-9]\d* opened=1 .*accepted_frames=4800 completed_frames=4800 timed_out=0 unprepare_err=0 close_err=0 queued_leak=0 err=0$/,
    /^WINE_PE_AUDIO_STREAM devs=[1-9]\d* buffers=8 completed=8 .*accepted_frames=9600 completed_frames=9600 expected_frames=9600 timed_out=0 unprepare_err=0 close_err=0 queued_leak=0 err=0$/,
    /^WINE_PE_EXIT status=0 mode=audio-stream$/,
  ] : mode==="window" ? [
    /^WINE_PE_GL ok=1 renderer=.+ version=.+$/,
    /^WINE_PE_DRAW phase=before .*tri_diff=1$/,
    /^WINE_PE_INPUT kind=lbutton .*state=1$/,
    /^WINE_PE_DRAW phase=after .*tri_diff=1 click_delta=1$/,
    /^WINE_PE_EXIT status=0 mode=gui$/,
  ] : [/^WINE_PE_EXIT status=0 mode=headless-diag$/]),
  ]),
  /^KW_WINE_PE_DONE$/, /^KW_WINE_SERVER_DONE$/, /^KW_WINE_RESULT=0$/, /^KW_WINE_SHUTDOWN$/
]) {
  const found=lines.findIndex(l=>pattern.test(l));
  assert.ok(found>pos,"missing or out of order: "+pattern);
  pos=found;
}
console.log("KW_WINE_ACCEPT",JSON.stringify({width,pass,sha,elapsedMs,scope:game?"game-gdi-scripted":audio?"audio-winmm":mode==="window"?"wine-xvfb-software-only":"headless-pe-only"}));

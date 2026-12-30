// SPDX-License-Identifier: MIT
import {scene,sound,pcm} from "./arcade.mjs";
import {BTN_LEFT,createKernel,createAudioOut,domCodeToLinux} from "/js/web.ts";

const canvas=document.querySelector("canvas");
const ctx=canvas.getContext("2d");
const decoder=new TextDecoder();
let serial="",presses=0,releases=0;
window.serialLog=()=>serial;
const game=location.search==="?arcade";
const virgl=game||location.search==="?virgl";
const output=game?createAudioOut():null;
const vm=await createKernel({
  kernel:"/kernel.wasm",initrd:"/init.cpio",
  disks:[{kind:"http",url:"/wine.img",cacheTurns:false}],
  cpus:1,memoryMiB:1536,cmdline:"console=hvc0 rdinit=/init"+(virgl?" wine_renderer=virgl":"")+(game?" wine_game=1":""),
  sound:game?{
    rate:output.rate,
    onState:(s,event)=>output.onState(s,event),
    onChunk(chunk) {
      sound.onChunk(chunk);
      return output.onChunk(chunk);
    },
  }:false,
  net:false,vsock:virgl,worker:true,
  gl:virgl ? {forwarder:false,eager:true} : false,display:{width:640,height:480},
  onInput:s=>console.debug("KW_EVDEV",JSON.stringify(s)),
  onDisplay:s=>console.debug("KW_DISPLAY",JSON.stringify(s)),
  onOutput(bytes) {
    const s=decoder.decode(bytes,{stream:true});
    serial+=s;
    if(s.length>1) console.debug(s);
  },
  log:s=>console.debug(String(s)),
});
if(game) {
  for(const type of ["keydown","keyup"]) window.addEventListener(type,e=>{
    const code=domCodeToLinux(e.code);
    if(code!==undefined) {
      e.preventDefault();
      const accepted=vm.evdev.key(code,e.type==="keydown");
      console.debug("KW_KEY",type,e.code,code,accepted);
    }
  });
}
canvas.onpointermove=({offsetX:x,offsetY:y})=>vm.evdev.moveTo(x/canvas.width,y/canvas.height);
canvas.onpointerdown=()=>{output?.resume();if(vm.evdev.tabletButton(BTN_LEFT,true)) presses++;};
canvas.onpointerup=()=>{if(vm.evdev.tabletButton(BTN_LEFT,false)) releases++;};

// Find an interior point of the real PE window from its measured background.
// Foreground and background pixels must coexist in the same framebuffer.
function locate(data,w,h,after) {
  const [bg,fg]=after ? [[224,140,24],[24,48,160]] : [[24,96,224],[240,240,240]];
  let left=w,right=-1,top=h,bottom=-1,area=0,inside=0;
  const near=(i,color)=>Math.abs(data[i]-color[0])<=3 && Math.abs(data[i+1]-color[1])<=3 &&
                       Math.abs(data[i+2]-color[2])<=3;
  for(let y=0;y<h;y+=2) for(let x=0;x<w;x+=2) {
    if (!near(4*(w*y+x),bg)) continue;
    area++;
    left=Math.min(left,x);right=Math.max(right,x);top=Math.min(top,y);bottom=Math.max(bottom,y);
  }
  if(area<3000 || right-left<130 || bottom-top<85) return;
  for(let y=top+6;y<bottom-6;y+=2) for(let x=left+6;x<right-6;x+=2)
    if(near(4*(w*y+x),fg)) inside++;
  if(inside<300) return;
  return {x:(left+right)/2,y:(top+bottom)/2,area,inside};
}
let before,after,seq=-1,painted=0,raf;
function tick() {
  if(after && !game) return;
  raf=requestAnimationFrame(tick);
  const frame=vm.frame();
  if(!frame || !vm.evdev.tabletOpen) return;
  const {data,width,height}=frame;
  if(seq===vm.frameSeq) return;
  seq=vm.frameSeq;
  if(canvas.width!==width) canvas.width=width;
  if(canvas.height!==height) canvas.height=height;
  ctx.putImageData(new ImageData(new Uint8ClampedArray(data),width,height),0,0);
  painted++;
  if(after) {
    const live=scene(data,width,height,null);
    if(live) window.paddle=live.paddleX;
    return;
  }
  if(before && !presses) return;
  const image=game?scene(data,width,height,before):locate(data,width,height,!!before);
  if(!image) return;
  image.gl=vm.gl && {status:vm.gl.status,stats:vm.gl.stats};
  image.sinceNavigationMs=performance.now();
  if(!before) window.before=before=image;
  else {
    window.paddle=image.paddleX;
    window.after=after=image;
  }
}
tick();
const exit=await vm.exited;
cancelAnimationFrame(raf);
const audio=output?.stats();
await output?.close();
window.done={pcm,painted,audio,audioClosed:output?.state,serial:serial.replaceAll("\r",""),before,after,presses,releases,exit};

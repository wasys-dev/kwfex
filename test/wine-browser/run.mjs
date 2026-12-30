// SPDX-License-Identifier: MIT
import {chromium} from "playwright-core";
import {createServer} from "node:http";
import {stripTypeScriptTypes} from "node:module";
import {createReadStream,readFileSync,writeFileSync,statSync,existsSync} from "node:fs";
import {resolve} from "node:path";
import {once} from "node:events";
import assert from "node:assert/strict";
const root=resolve(process.env.RUNNER_TEMP,"wine-linux");
const files=new Map([
  ["/js/virgl.mjs","inputs/gl/virgl.mjs"],["/js/virgl.wasm","inputs/gl/virgl.wasm"],
  ["/arcade.mjs","test/wine-browser/arcade.mjs"],
  ["/wine.img",root+"/wine.img"],["/init.cpio",root+"/init.cpio"],
  ["/kernel.wasm","inputs/up/kernel32.wasm"],["/window.mjs","test/wine-browser/window.mjs"]
]);
const server=createServer((req,res)=>{
  const url=new URL(req.url,"http://localhost").pathname;
  res.setHeader("Cross-Origin-Opener-Policy","same-origin");
  res.setHeader("Cross-Origin-Embedder-Policy","require-corp");
  if(url==="/"){
    res.setHeader("Content-Type","text/html");
    return res.end('<!DOCTYPE html><style>body{margin:0}</style><canvas width="640" height="480"></canvas><script type="module">import("/window.mjs").catch(e=>{window.failed=String(e);console.error(e.stack||e)})</script>');
  }
  const file=files.get(url) || (/^\/js\/[\w/-]+\.(ts|mjs|js)$/.test(url) && "vendor/unkernel"+url);
  if(!file || !existsSync(file)) return res.writeHead(404).end();
  if(/\.(ts|mjs|js)$/.test(file)) {
    res.setHeader("Content-Type","text/javascript");
    const source=readFileSync(file,"utf8");
    return res.end(file.endsWith(".ts")?stripTypeScriptTypes(source):source);
  }
  const size=statSync(file).size;
  const range=/^bytes=(\d+)-(\d*)$/.exec(req.headers.range||"");
  const start=range?Number(range[1]):0;
  const end=range?.[2]?Math.min(size-1,Number(range[2])):size-1;
  if(start>end) return res.writeHead(416).end();
  res.setHeader("Accept-Ranges","bytes");
  res.setHeader("Content-Type",file.endsWith(".wasm")?"application/wasm":"application/octet-stream");
  res.setHeader("Content-Length",end-start+1);
  if(range) {
    res.statusCode=206;
    res.setHeader("Content-Range","bytes "+start+"-"+end+"/"+size);
  }
  const stream=createReadStream(file,{start,end});
  res.on("close",()=>stream.destroy());
  stream.pipe(res);
});
server.listen(0,"127.0.0.1");
await once(server,"listening");
const browser=await chromium.launch({headless:true,executablePath:process.env.WINE_CHROME,args:["--enable-unsafe-swiftshader","--use-angle=swiftshader"]});
console.log("Chromium",browser.version());
try {
  for(const [pass,driver] of [[1,"arcade"],[2,"arcade"],[1,"softpipe"],[1,"virgl"],[2,"virgl"],[2,"softpipe"]]) {
    const game=driver==="arcade";
    const gl=game||driver==="virgl";
    const page=await browser.newPage({viewport:{width:640,height:480}});
    const logs=[],errors=[];
    page.on("console",e=>{
      const s=e.text();
      logs.push(s);
      if(/KW_|XORG|wine:|error|failed|Fatal|evdev|WINE_PE_/i.test(s)) console.log(s.slice(-450));
    });
    page.on("response",r=>{if(r.status()>=400) logs.push(r.status()+" "+r.url());});
    page.on("pageerror",e=>{errors.push(String(e));console.error(e);});
    page.on("crash",()=>console.error("renderer crash"));
    const path="results/browser-"+driver+"-"+pass;
    const watchdog=setTimeout(()=>{
      console.error("Browser did not finish",logs.join("").slice(-3600));
      writeFileSync(path+".log",logs.join(""));
      void browser.close();
    },480000);
    try {
      await page.addInitScript(()=>{
        for(const type of ["error","unhandledrejection"])
          addEventListener(type,e=>window.failed=String(e.reason||e.message));
      });
      await page.goto("http://127.0.0.1:"+server.address().port+"/"+(gl?"?"+driver:""),{waitUntil:"domcontentloaded"});
      for(const phase of ["before","after"]) {
        await page.waitForFunction(key=>window[key]||window.done||window.failed,phase,{timeout:360000});
        const frame=await page.evaluate(key=>window[key],phase);
        if(!frame) throw new Error("no "+phase+" frame: "+await page.evaluate(()=>window.failed||JSON.stringify(window.done?.exit)));
        console.log("FRAME",pass,driver,phase,JSON.stringify(frame));
        if(gl) {
          assert.equal(frame.gl?.status.state,"ready");
          assert.equal(frame.gl.status.losses,0);
          assert.ok(frame.gl.stats.opened>0);
          assert.ok(frame.gl.stats.renderer.submits>0 && frame.gl.stats.renderer.reads>0);
        } else assert.ok(!frame.gl);
        await page.screenshot({path:path+"-"+phase+".png"});
        if(phase==="before") {
          await page.mouse.move(frame.x,frame.y);
          await page.mouse.click(frame.x,frame.y,{delay:100});
        } else if(game) {
          // Wait for the click to reach the PE before driving the keyboard.
          // Require a second, independently measured displacement without the mouse.
          const start=await page.evaluate(()=>window.paddle);
          const sign=start<160?1:-1;
          const key=sign>0?"d":"a";
          await page.keyboard.down(key);
          try {
            await page.waitForFunction(([x,dir])=>window.done || (window.paddle-x)*dir>=24,
              [start,sign],{timeout:15000});
            const stop=await page.evaluate(()=>window.paddle);
            assert.ok((stop-start)*sign>=24);
            console.log("KEYBOARD_MOTION",key,start,stop);
          } finally { await page.keyboard.up(key); }
          await page.screenshot({path:path+"-key.png"});
        }
      }
      if(game) await page.keyboard.press("Escape",{delay:75});
      await page.waitForFunction(()=>window.done,null,{timeout:120000});
      const r=await page.evaluate(()=>window.done);
      writeFileSync(path+".json",JSON.stringify(r));
      assert.deepEqual(errors,[]);
      if(gl) {
        assert.match(r.serial,/^KW_WINE_DRIVER=virpipe$/m);
        if(!game) assert.match(r.serial,/^WINE_PE_GL ok=1 renderer=virgl/im);
        const first=r.before.gl.stats.renderer, last=r.after.gl.stats.renderer;
        assert.ok(last.submits>first.submits && last.reads>first.reads,"no GL progress after input");
      } else {
        assert.match(r.serial,/^KW_WINE_DRIVER=softpipe$/m);
        assert.match(r.serial,/^WINE_PE_GL ok=1 renderer=softpipe/im);
      }
      assert.equal(r.presses,1);
      assert.equal(r.releases,1);
      assert.equal(r.exit.kind,"halt");
      assert.equal(r.exit.reason,"halt");
      assert.equal(r.exit.code,0);
      assert.ok(r.serial.includes("KW_WINE_PE_SHA="+readFileSync(game?"results/arcade.sha256":"results/pe.sha256","utf8").trim()));
      if(game) {
        console.log("BROWSER_ARCADE_OUTPUT",JSON.stringify({painted:r.painted,audio:r.audio,pcm:r.pcm}));
        assert.ok(r.painted>=8);
        assert.equal(r.audio.state,"running");
        assert.ok(["worklet","buffers"].includes(r.audio.mode));
        assert.equal(r.audioClosed,"closed");
        assert.ok(r.pcm.positive>=100 && r.pcm.negative>=100);
        assert.match(r.serial,/^OPEN_GAME_INIT .*mode=interactive /m);
        assert.match(r.serial,/^OPEN_GAME_FRAME_STATS .*non_blank=1 readback=glReadPixels .*gl_renderer=virgl/im);
        assert.match(r.serial,/^OPEN_GAME_INPUT .*paddle_moved=1 .*bricks_hit=[1-9]\d* score_delta=[1-9]\d* escaped=1$/m);
        assert.match(r.serial,/^OPEN_GAME_AUDIO winmm=1 .*opened=1 .*completed_frames=[1-9]\d* timed_out=0 unprepare_err=0 close_err=0 queued_leak=0 err=0$/m);
        assert.match(r.serial,/^OPEN_GAME_EXIT status=0$/m);
      }
      for(const mark of [/^KW_X_READY$/m,...(game?[]:[/^WINE_PE_GL ok=1 /m,/^WINE_PE_DRAW phase=before .*tri_diff=1$/m,
          /^WINE_PE_INPUT kind=lbutton .*state=1$/m,/^WINE_PE_DRAW phase=after .*click_delta=1$/m,
          /^WINE_PE_EXIT status=0 mode=gui$/m]),/^KW_WINE_SERVER_DONE$/m,/^KW_WINE_RESULT=0$/m,/^KW_WINE_SHUTDOWN$/m])
        assert.match(r.serial,mark);
      console.log(r.serial.split("\n").filter(l=>/^(WINE_PE_|OPEN_GAME_|KW_)/.test(l)).join("\n"));
      console.log("BROWSER_WINE_PASS",pass,driver,r.exit,"CI software rendering only");
    } catch(e) {
      const serial=await Promise.race([
        page.evaluate(()=>window.done?.serial||window.serialLog?.()).catch(()=>null),
        new Promise(resolve=>setTimeout(resolve,3000,null)),
      ]);
      console.error((serial||logs.join("")).slice(-4500));
      throw e;
    } finally {
      clearTimeout(watchdog);
      writeFileSync(path+".log",logs.join(""));
      await page.close();
    }
  }
} finally {
  await browser.close();
  server.close();
}

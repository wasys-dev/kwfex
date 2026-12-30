// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {writeFileSync} from "node:fs";

// Synchronous observation of real kwsnd output only. No injected playback or queued output latency.
export function observePCM() {
  const hash=createHash("sha256");
  let frames=0, active=0, ramps=0, badFormat=0, last=null, peak=0;
  const events=[];
  const sound={
    onState(state,event) {
      events.push({state,event});
    },
    onChunk({format:f,data,frames:n}) {
      hash.update(data);
      frames+=n;
      if(f.rate!==48000 || f.format!==2 || f.channels!==2 || f.frameBytes!==4) {
        badFormat++;
        return 0;
      }
      const v=new DataView(data.buffer,data.byteOffset,data.byteLength);
      for(let i=0;i<n;i++) {
        const a=v.getInt16(i*4,true), b=v.getInt16(i*4+2,true);
        peak=Math.max(peak,Math.abs(a),Math.abs(b));
        if(a!==0 && Math.abs(a-b)<=2) active++;
        // Probe produces an increasing 100-frame ramp, repeated on both channels.
        if(last!==null && Math.abs(a-last-160)<=2 && Math.abs(a-b)<=2) ramps++;
        last=a;
      }
      return 0;
    },
  };
  return {sound,finish(path) {
    const summary={frames,active,ramps,badFormat,peak,sha256:hash.digest("hex")};
    writeFileSync(path,JSON.stringify({summary,events}));
    console.log("KW_WINE_PCM",JSON.stringify(summary));
    assert.equal(badFormat,0);
    assert.ok(active>=12000 && ramps>=12000,"missing or truncated WinMM PCM");
  }};
}

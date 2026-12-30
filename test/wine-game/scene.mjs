// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";

export function verifyArcade(lines) {
  function record(name) {
    const matches=lines.filter(l=>l.startsWith("OPEN_GAME_"+name+" "));
    assert.equal(matches.length,1,name);
    return Object.fromEntries(matches[0].split(" ").slice(1).map(pair=>pair.split("=")));
  }
  const frames=record("FRAME_STATS"),input=record("INPUT"),audio=record("AUDIO");
  assert.equal(+frames.frames,36);
  assert.ok(+frames.distinct_frame_hashes>=5 && +frames.non_blank===1);
  assert.ok(+input.paddle_moved===1 && +input.bricks_hit>=1 && +input.score_delta>=10);
  assert.ok(+audio.winmm===1 && +audio.opened===1 && +audio.sfx_played>=1);
  assert.ok(+audio.accepted_frames>0 && +audio.completed_frames===+audio.accepted_frames);
  for(const k of ["timed_out","unprepare_err","close_err","queued_leak","err"]) assert.equal(+audio[k],0,k);
}

export function captureSFX() {
  let positive=0,negative=0,frames=0;
  return {
    sound:{onChunk({format,data,frames:n}) {
      frames+=n;
      if(format.rate!==48000||format.channels!==2||format.format!==2) return 0;
      const v=new DataView(data.buffer,data.byteOffset,data.byteLength);
      for(let i=0;i<n;i++) {
        const l=v.getInt16(i*4,true),r=v.getInt16(i*4+2,true);
        if(Math.abs(l-r)>2) continue;
        if(Math.abs(l-6000)<=2) positive++;
        if(Math.abs(l+6000)<=2) negative++;
      }
      return 0;
    }},
    finish() {
      console.log("KW_WINE_SFX",JSON.stringify({frames,positive,negative}));
      assert.ok(positive>100 && negative>100,"missing two-sided SFX waveform");
    }
  };
}

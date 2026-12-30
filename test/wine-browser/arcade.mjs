// SPDX-License-Identifier: MIT
// Observe pixels and PCM produced by the guest, never paint or mix test data.
export const pcm={positive:0,negative:0,frames:0};
export const sound={
  onChunk({data,frames,format}) {
    pcm.frames+=frames;
    if(format.rate===48000 && format.channels===2 && format.format===2) {
      const v=new DataView(data.buffer,data.byteOffset,data.byteLength);
      for(let i=0;i<frames;i++) {
        const a=v.getInt16(i*4,true),b=v.getInt16(i*4+2,true);
        if(Math.abs(a-b)>2) continue;
        if(Math.abs(a-6000)<=2) pcm.positive++;
        if(Math.abs(a+6000)<=2) pcm.negative++;
      }
    }
    return 0;
  },
};

export function scene(data,w,h,previous) {
  let left=w,right=-1,top=h,bottom=-1,count=0,sum=0,paddle=0;
  for(let y=0;y<h;y+=2) for(let x=0;x<w;x+=2) {
    const i=(w*y+x)*4;
    const near=(r,g,b)=>Math.abs(data[i]-r)<=3 && Math.abs(data[i+1]-g)<=3 && Math.abs(data[i+2]-b)<=3;
    if(near(48,200,240)) { sum+=x; paddle++; }
    if(!near(24,32,48)) continue;
    left=Math.min(left,x); right=Math.max(right,x);
    top=Math.min(top,y); bottom=Math.max(bottom,y);
    count++;
  }
  if(count<8000 || right-left<295 || bottom-top<220 || paddle<50) return;
  const paddleX=Math.round(sum/paddle);
  if(previous && (Math.abs(paddleX-previous.paddleX)<32 || pcm.positive<100 || pcm.negative<100)) return;
  return {x:left+(paddleX<left+160?255:65),y:top+165,paddleX,paddle,count,pcm:{...pcm}};
}

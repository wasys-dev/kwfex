// SPDX-License-Identifier: MIT
// Feed the actual npm archive through Node's auto-detect stream after the
// measured child has exited. No tar parser or filesystem writes here.
const {unzipSync}=require("node:zlib");
const {readFileSync}=require("node:fs");
const {createHash}=require("node:crypto");
const assert=require("node:assert/strict");
const archive=readFileSync("/opt/packages/lodash.tgz");
const expected=readFileSync("/opt/packages/tar.sha256","utf8").trim();
const times=[];
for(let i=0;i<4;i++) {
  const start=process.hrtime.bigint();
  const raw=unzipSync(archive);
  times.push(Number(process.hrtime.bigint()-start));
  assert.equal(createHash("sha256").update(raw).digest("hex"),expected);
}
console.log("IN_MEMORY_NS="+JSON.stringify(times));

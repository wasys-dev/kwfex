// SPDX-License-Identifier: MIT
// Resolve exactly the tar dependency of the npm CLI shipped in the image.
const {createRequire}=require("node:module");
const fs=require("node:fs");
const npm=createRequire(fs.realpathSync("/usr/bin/npm"));
const tar=npm("tar");
console.log("npm tar",npm.resolve("tar"),process.version,process.versions.zlib);
const start=process.hrtime.bigint();
tar.x({file:"/opt/packages/lodash.tgz",strip:1,cwd:"/tmp/tar"}).then(()=>{
  console.log("TAR_NS="+(process.hrtime.bigint()-start));
}).catch(e=>{
  console.error(e);
  process.exitCode=1;
});

// SPDX-License-Identifier: MIT
import {readFileSync as read, writeFileSync as write, readdirSync as list} from "node:fs";
import assert from "node:assert/strict";
import {parseNewcCpio,writeReproducibleNewcCpio,sha256Hex} from
  "../../vendor/wasys/integration/upstream-distro/elf-and-cpio.mjs";
const image=parseNewcCpio(read("frozen/rootfs/shared-x86_64.cpio"));
assert.equal(image.sha256,"40ed46478f4e965b6e9a544e6883c31d83c481b17af3a5f9f3f939cb81929bec");
const add=(name,data,mode=0o100644)=>{
  assert.ok(!image.entries.has(name),name);
  image.entries.set(name,{mode,data});
};
function addTree(path) {
  add("opt/"+path,Buffer.alloc(0),0o040755);
  for (const e of list(path,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))) {
    const name=path+"/"+e.name;
    if (e.isDirectory()) addTree(name);
    else { assert.ok(e.isFile()); add("opt/"+name,read(name)); }
  }
}
addTree("packages");
add("opt/packages/members",read("preload/members"),0o100755);
add("opt/packages/stream.so",read("preload/stream.so"),0o100755);
for (const f of ["bench.py","extract.cjs","codec.cjs","codec.py"]) add("opt/packages/"+f,read("test/zstream-apps/"+f));
const init=image.entries.get("init");
init.data=read("test/zstream-apps/init");
init.size=init.data.length;
write("results/node.elf",image.entries.get("usr/bin/node").data);
const cpio=writeReproducibleNewcCpio(image.entries);
write("results/python.cpio",cpio);
console.log("APP_IMAGE",sha256Hex(cpio));

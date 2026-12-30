// SPDX-License-Identifier: MIT
import {readFileSync as read, writeFileSync as write} from "node:fs";
import {gzipSync} from "node:zlib";
import assert from "node:assert/strict";
import {parseNewcCpio, writeReproducibleNewcCpio, sha256Hex} from
  "../../vendor/wasys/integration/upstream-distro/elf-and-cpio.mjs";
const image = parseNewcCpio(read("frozen/python.cpio"));
assert.equal(image.sha256,"b8018b5ed43d8f6448a1f558e2c39bd99d02a790389e743b52e97e20f174b266");
const ref = Buffer.alloc(262144).fill(Buffer.from(Array.from({length:256},(_,i)=>i)));
for (const [name,data] of [["stream.so",read("preload/stream.so")],["reference.gz",gzipSync(ref)]]) {
  const path="opt/kwprobe/"+name;
  assert.ok(!image.entries.has(path));
  image.entries.set(path,{mode:0o100755,data});
}
for (const [path,file] of [["init","init"],["opt/kwprobe/measure.py","measure.py"]]) {
  const entry = image.entries.get(path);
  assert.equal(entry.mode & 0o170000,0o100000);
  entry.data = read("test/zstream/"+file);
  entry.size = entry.data.length;
}
const bytes = writeReproducibleNewcCpio(image.entries);
write("results/python.cpio",bytes);
console.log("STREAM_INPUTS",sha256Hex(bytes),sha256Hex(read("preload/stream.so")));

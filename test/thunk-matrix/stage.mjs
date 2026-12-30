// SPDX-License-Identifier: MIT
import {readFileSync as read, writeFileSync as write} from "node:fs";
import assert from "node:assert/strict";
import {parseNewcCpio, writeReproducibleNewcCpio, sha256Hex} from
  "../../vendor/wasys/integration/upstream-distro/elf-and-cpio.mjs";

const inputs = {};
function pin(file, expected) {
  const data = read(file);
  const digest = sha256Hex(data);
  assert.equal(digest, expected, file);
  inputs[file] = digest;
  return data;
}
const image = parseNewcCpio(pin("frozen/python.cpio",
  "b8018b5ed43d8f6448a1f558e2c39bd99d02a790389e743b52e97e20f174b266"));
const wrappers = {
  tuned: "2fdb036a2bf98b285c3e8f470557da037f236c26afe55f7141c440895d7afed4",
  fast: "077eb6de4d625061043eb267c8ea1a4d017db643bda44e840bcd6e8274f44d72",
};
for (const [name, hash] of Object.entries(wrappers)) {
  const data = pin(name + "/libkwfex_zlib_thunk_musl.so", hash);
  const path = "opt/kwprobe/" + name + ".so";
  assert.ok(!image.entries.has(path));
  image.entries.set(path, {mode:0o100755, data});
}
const config = new Set(read("fresh/thunk/up/build.txt","utf8").split("\n"));
for (const field of ["mode=borrow","crc_word_bytes=4",
                     "reader=875950b735a36e3a628d6561d4936860d9b7de45",
                     "service=20ddf732b051be0281f6e39b7e7d5ced1288692d"])
  assert.ok(config.has(field),field);
const kernels = {
  "fresh/thunk/up": ["fcfe769d55f9f941e5d6d419cea0b5909a577699148d93fe46ed6a71c95518e4",
                     "a67ac351ca4cbcacbade672e340ffa19a2fd47eb6270c060937e8b13f5f3c33e"],
  "copy/up": ["fc46eee8279813e4cf787534b37ba16bdee1ef7e4ebac19691129d2d78f83b24",
              "bb1a247ea585e811466875edc196c85caa50f32b0524929111aec37f90686505"],
};
for (const [root, [up32,up64]] of Object.entries(kernels)) {
  pin(root+"/kernel32.wasm",up32);
  pin(root+"/kernel64.wasm",up64);
}
for (const [path, file] of [["init","init"],["opt/kwprobe/measure.py","measure.py"]]) {
  const entry = image.entries.get(path);
  assert.equal(entry.mode & 0o170000, 0o100000);
  entry.data = read("test/thunk-matrix/" + file);
  entry.size = entry.data.length;
}
const bytes = writeReproducibleNewcCpio(image.entries);
write("results/python.cpio", bytes);
inputs.initrd = sha256Hex(bytes);
console.log(inputs);
write("results/inputs.json", JSON.stringify(inputs,null,2));

// SPDX-License-Identifier: MIT
import { mkdirSync, readFileSync as read, writeFileSync as write } from "node:fs";
import assert from "node:assert/strict";
import { parseNewcCpio, writeReproducibleNewcCpio, sha256Hex } from
  "../../vendor/wasys/integration/upstream-distro/elf-and-cpio.mjs";

const image = parseNewcCpio(read("frozen/python.cpio"));
assert.equal(image.sha256, "b8018b5ed43d8f6448a1f558e2c39bd99d02a790389e743b52e97e20f174b266");

for (const [name, file, mode] of [
  ["stream.so", "preload/stream.so", 0o100755],
  ["audit.so", "preload/audit.so", 0o100755],
  ["orphan_repro", "preload/orphan_repro", 0o100755],
  ["lq-subset.zip", "dl/lq-subset.zip", 0o100644],
  ["guest_zip_bench.py", "test/zlib-stream-x86-audit/guest_zip_bench.py", 0o100755],
]) {
  const path = "opt/kwprobe/" + name;
  image.entries.set(path, { mode, data: read(file) });
}
const initEntry = image.entries.get("init");
assert.ok(initEntry);
initEntry.data = read("test/zlib-stream-x86-audit/init");
initEntry.size = initEntry.data.length;

mkdirSync("results", { recursive: true });
const bytes = writeReproducibleNewcCpio(image.entries);
write("results/python.cpio", bytes);
console.log("Z2_STREAM_STAGE_OK initrd_sha256=" + sha256Hex(bytes) + " initrd_bytes=" + bytes.length);

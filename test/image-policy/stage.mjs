// SPDX-License-Identifier: MIT
// An exact allowlist for a frozen, immutable CI image. This isn't a registry
// client. The guest never supplies a trusted wrapper, service or manifest.
import {readFileSync as read, writeFileSync as write} from "node:fs";
import assert from "node:assert/strict";
import {parseNewcCpio, writeReproducibleNewcCpio, parseElf64, parseElf64Exports,
  resolveVfsPath, sha256Hex} from "../../vendor/wasys/integration/upstream-distro/elf-and-cpio.mjs";

// Manifests come from the trusted build, never from the guest archive.
const digests = Object.fromEntries(read("preload/SHA256SUMS","utf8").trim().split("\n").map(line => {
  const [sha,file] = line.split("  ");
  return [file,sha];
}));
const profile = {
  image: "b8018b5ed43d8f6448a1f558e2c39bd99d02a790389e743b52e97e20f174b266",
  target: "linux/amd64",
  interpreter: "/lib/ld-musl-x86_64.so.1",
  soname: "libz.so.1",
  lib: "8411f554eb35ef6c45fb8c3df25cfdacaf36de66968b7f7474674c328e2f51e8",
  symbols: ["crc32", "crc32_z", "adler32", "adler32_z"],
  wrapper: digests["full.so"], selective: digests["adler.so"],
  service: "KWTK/1",
};
const image = parseNewcCpio(read("frozen/python.cpio"));
const wrapper = read("preload/full.so");
const selective = read("preload/adler.so");
for (const [bytes,expected] of [[wrapper,profile.symbols], [selective,["adler32","adler32_z"]]]) {
  assert.equal(parseElf64(bytes).machine,62);
  assert.deepEqual([...parseElf64Exports(bytes).exports].sort(), [...expected].sort());
}
const lookup = path => resolveVfsPath(image.entries, image.links, path);
const match = (rule, cpu) => {
  if (image.sha256 !== rule.image || rule.target !== "linux/amd64") return "image";
  if (cpu !== rule.service) return "cpu";
  if (sha256Hex(wrapper) !== rule.wrapper || sha256Hex(selective) !== rule.selective) return "wrapper";
  const python = lookup("usr/bin/python3");
  if (!python || (python.mode & 0o6000)) return "program";
  const app = parseElf64(python.data);
  if (app.machine !== 62 || app.interp !== rule.interpreter ||
      !lookup(rule.interpreter.slice(1))) return "loader";
  // Check the effective file after all layers and symlinks, not the package name.
  const lib = lookup("lib/" + rule.soname) ?? lookup("usr/lib/" + rule.soname);
  if (!lib) return "absent";
  const elf = parseElf64(lib.data);
  if (elf.machine !== app.machine || elf.soname !== rule.soname) return "abi";
  if (sha256Hex(lib.data) !== rule.lib) return "digest";
  const exports = parseElf64Exports(lib.data).exports;
  if (!rule.symbols.every(sym => exports.has(sym))) return "symbols";
  return "match";
};
// Pin the two builds independently of the guest-provided metadata.
const hashes = {
  32: "478c57e5a47e65b6d98068e94e0b0013dd0b03639727db4b74ec492d979a18dc",
  64: "7d2cb2ffc29478bc1dafc6bc8532fbbd89577795cc5b2b1cc1c414c6fbb7b716",
};
const cpu = Object.entries(hashes).every(([width,hash]) =>
  sha256Hex(read("inputs/thunk/up/kernel"+width+".wasm")) === hash) ? "KWTK/1" : null;
const reject = match({...profile, lib: "0".repeat(64)}, cpu);
const accept = match(profile, cpu);
assert.equal(reject, "digest");
assert.equal(accept, "match");
assert.equal(match(profile, null), "cpu");
assert.equal(match({...profile, interpreter: "/lib64/ld-linux-x86-64.so.2"}, cpu), "loader");
assert.equal(match({...profile, wrapper: "0".repeat(64)}, cpu), "wrapper");
assert.equal(match({...profile, symbols: [...profile.symbols,"missing"]}, cpu), "symbols");
console.log("library selection", {reject, accept, ...profile});
// Isolate the prototype to this one trusted, pinned launcher. It selects
// LD_PRELOAD per child; it never replaces the original distro library.
const replace = (path, data) => {
  const entry = image.entries.get(path);
  assert.equal(entry.mode & 0o170000, 0o100000);
  entry.data = data;
  entry.size = data.length;
};
replace("opt/kwprobe/libkwfex_zlib_thunk_musl_probe.so", wrapper);
assert.ok(!image.entries.has("opt/kwprobe/adler.so"));
image.entries.set("opt/kwprobe/adler.so", {mode:0o100755, data:selective});
replace("init", read("test/image-policy/init"));
replace("opt/kwprobe/measure.py", read("test/image-policy/measure.py"));
const bytes = writeReproducibleNewcCpio(image.entries);
write("results/python.cpio", bytes);
write("results/plan.json", JSON.stringify({
  digest: sha256Hex(bytes), profile, modes: {
    mismatch: reject === "match" ? "always" : "direct",
    full: accept === "match" ? "full" : "direct",
    adler: accept === "match" ? "adler" : "direct",
  },
}, null, 2));

#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import { createKernel } from "../../vendor/unkernel/js/node.ts";
import { resolve } from "node:path";
import { writeFileSync } from "node:fs";

const width = process.argv[2];
if (width !== "32" && width !== "64") {
  throw new Error(`expected width 32 or 64, got ${width}`);
}

const serial = [];
const logs = [];
const start = performance.now();

const vm = await createKernel({
  kernel: resolve(`inputs/kernel${width}.wasm`),
  initrd: resolve("guest/libpng-guest.cpio"),
  cpus: 1,
  memoryMiB: 512,
  cmdline: "console=hvc0 rdinit=/init",
  net: false,
  vsock: false,
  worker: false,
  log: (line) => logs.push(String(line)),
  onOutput: (chunk) => {
    serial.push(Buffer.from(chunk));
    process.stdout.write(chunk);
  },
});

const exit = await vm.exited;
const shutdownMs = performance.now() - start;
const stdout = Buffer.concat(serial).toString().replaceAll("\r", "");

if (exit.kind !== "halt" || exit.reason !== "halt" || exit.code !== 0) {
  throw new Error(`unclean halt: ${JSON.stringify(exit)}`);
}
if (!/^H3_LIBPNG_POWERDOWN=1$/m.test(stdout)) {
  throw new Error("missing H3_LIBPNG_POWERDOWN=1 marker");
}

/* Parse per-mode curve bench lines & assert exact SHA-256 identity across all 3 modes. */
const byFile = new Map();
const benchRe = /^LIBPNG_BENCH mode=(\S+) file=(\S+) dim=(\d+) png_bytes=(\d+) out_bytes=(\d+) decode_ms=([0-9.]+) blit_ms=([0-9.]+) sha256=([0-9a-f]{64})$/gm;
const rows = [];
for (const m of stdout.matchAll(benchRe)) {
  const row = {
    mode: m[1],
    file: m[2],
    dim: Number(m[3]),
    png_bytes: Number(m[4]),
    out_bytes: Number(m[5]),
    decode_ms: Number(m[6]),
    blit_ms: Number(m[7]),
    sha256: m[8],
  };
  rows.push(row);
  if (!byFile.has(row.file)) byFile.set(row.file, row.sha256);
  else if (byFile.get(row.file) !== row.sha256) {
    throw new Error(`SHA-256 mismatch at file=${row.file}`);
  }
}
if (rows.length !== 18) {
  throw new Error(`expected 18 LIBPNG_BENCH rows (3 modes x 6 curve), got ${rows.length}`);
}

const packRe = /^LIBPNG_PACK mode=(\S+) curve=6 textures=23 icons64_ms=([0-9.]+) sprites256_ms=([0-9.]+) level512_ms=([0-9.]+) atlas1024_ms=([0-9.]+) total_ms=([0-9.]+)$/gm;
const packs = [];
for (const m of stdout.matchAll(packRe)) {
  packs.push({
    mode: m[1],
    icons64_ms: Number(m[2]),
    sprites256_ms: Number(m[3]),
    level512_ms: Number(m[4]),
    atlas1024_ms: Number(m[5]),
    total_ms: Number(m[6]),
  });
}
if (packs.length !== 3) {
  throw new Error(`expected 3 LIBPNG_PACK rows, got ${packs.length}`);
}

const memNegCount = [...stdout.matchAll(/^LIBPNG_NEG mode=\S+ truncated_rejected=1$/gm)].length;
const diskNegCount = [...stdout.matchAll(/^LIBPNG_DISK_NEG mode=\S+ truncated_rejected=1$/gm)].length;
if (memNegCount !== 3 || diskNegCount !== 3) {
  throw new Error(`expected 3 mem + 3 disk truncated_rejected=1 markers, got mem=${memNegCount} disk=${diskNegCount}`);
}

const statsStock = /^LIBPNG_STATS mode=stock preload=absent$/m.test(stdout);
const statsDis = /^LIBPNG_STATS mode=disabled calls_total=0 thunk_ok=0 unavailable=0 builtin_sw=0$/m.test(stdout);
const statsEn = /^LIBPNG_STATS mode=enabled_unavail calls_total=31 thunk_ok=0 unavailable=31 builtin_sw=0$/m.test(stdout);
if (!statsStock || !statsDis || !statsEn) {
  throw new Error(`unexpected LIBPNG_STATS lines (stock=${statsStock} dis=${statsDis} en=${statsEn})`);
}

const summary = {
  scope: "live_unmodified_guest_baseline_and_fallback",
  unkernel_rev: "3aa13b15fb25da369d3ce861cd1b6f6ae491624d",
  width: Number(width),
  exit,
  shutdownMs,
  rows,
  packs,
  perfClaimAllowed: false,
};
writeFileSync(`results/live-${width}.json`, JSON.stringify(summary, null, 2));
console.log(`PASS [H3_LIBPNG_LIVE_GUEST] width=${width} curve_rows=${rows.length} pack_rows=${packs.length} sha_parity=1 mem_neg=3 disk_neg=3 fallback_verified=1 shutdown_ms=${shutdownMs.toFixed(1)}`);

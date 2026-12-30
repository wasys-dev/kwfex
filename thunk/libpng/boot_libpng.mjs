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

/* Parse per-mode bench lines & assert exact SHA-256 identity across all 3 modes. */
const byDim = new Map();
const benchRe = /^LIBPNG_BENCH mode=(\S+) kind=(\S+) dim=(\d+) png_bytes=(\d+) out_bytes=(\d+) decode_ms=([0-9.]+) blit_ms=([0-9.]+) sha256=([0-9a-f]{64})$/gm;
const rows = [];
for (const m of stdout.matchAll(benchRe)) {
  const row = {
    mode: m[1],
    kind: m[2],
    dim: Number(m[3]),
    png_bytes: Number(m[4]),
    out_bytes: Number(m[5]),
    decode_ms: Number(m[6]),
    blit_ms: Number(m[7]),
    sha256: m[8],
  };
  rows.push(row);
  if (!byDim.has(row.dim)) byDim.set(row.dim, row.sha256);
  else if (byDim.get(row.dim) !== row.sha256) {
    throw new Error(`SHA-256 mismatch at dim=${row.dim}: ${byDim.get(row.dim)} vs ${row.sha256}`);
  }
}
if (rows.length !== 12) {
  throw new Error(`expected 12 LIBPNG_BENCH rows (3 modes x 4 dims), got ${rows.length}`);
}

const negRe = /^LIBPNG_NEG mode=\S+ truncated_rejected=1$/gm;
const negCount = [...stdout.matchAll(negRe)].length;
if (negCount !== 3) {
  throw new Error(`expected 3 truncated_rejected=1 markers, got ${negCount}`);
}

const statsStock = /^LIBPNG_STATS mode=stock preload=absent$/m.test(stdout);
const statsDis = /^LIBPNG_STATS mode=disabled calls_total=0 thunk_ok=0 unavailable=0 builtin_sw=0$/m.test(stdout);
const statsEn = /^LIBPNG_STATS mode=enabled_unavail calls_total=5 thunk_ok=0 unavailable=5 builtin_sw=0$/m.test(stdout);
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
  perfClaimAllowed: false,
};
writeFileSync(`results/live-${width}.json`, JSON.stringify(summary, null, 2));
console.log(`PASS [H3_LIBPNG_LIVE_GUEST] width=${width} rows=${rows.length} sha_parity=1 neg=3 fallback_verified=1 shutdown_ms=${shutdownMs.toFixed(1)}`);

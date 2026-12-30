#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import { createKernel } from "../../vendor/unkernel/js/node.ts";
import { resolve } from "node:path";
import { writeFileSync } from "node:fs";

const [width, cpu, mode, pass] = process.argv.slice(2);
const label = `${cpu}-${mode}`;
const file = `results/${width}-${pass}-${label}`;
const root = cpu === "stock" ? "up" : "thunk/up";
const preloadArg = process.env.KW_PRELOAD_PATH ? ` kw_preload=${process.env.KW_PRELOAD_PATH}` : "";
const serial = [];
const logs = [];
const start = performance.now();

const vm = await createKernel({
  kernel: resolve(`inputs/${root}/kernel${width}.wasm`),
  initrd: resolve("results/glibc-python.cpio"),
  cpus: 1,
  memoryMiB: 1024,
  cmdline: `console=hvc0 rdinit=/init kw_mode=${mode}${preloadArg}`,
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
logs.push(`[host] kernel exited: ${exit.reason} (code ${exit.code})`);
const shutdownMs = performance.now() - start;
const stdout = Buffer.concat(serial).toString().replaceAll("\r", "");

writeFileSync(
  `${file}.json`,
  JSON.stringify({
    label,
    stdout,
    stderr: logs.join("\n"),
    exit,
    shutdownMs,
  }),
);
console.log({ label, width, pass, exit, shutdownMs });

if (
  exit.kind !== "halt" ||
  exit.reason !== "halt" ||
  exit.code !== 0 ||
  !/^Z3_POWERDOWN=1$/m.test(stdout) ||
  !/^PY_ZLIB_EXIT=0$/m.test(stdout)
) {
  throw Error(`unclean glibc Python boot: ${label}`);
}

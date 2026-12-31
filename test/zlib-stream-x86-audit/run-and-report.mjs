// SPDX-License-Identifier: MIT
// Consolidates existing #67/#69/#74 real x86 Linux stream artifacts AND runs the missing
// multi-entry LibreQuake ZIP audit + stock-vs-served comparison + #73 SLOTS=4 leak repro.
import { createKernel } from "../../vendor/unkernel/js/node.ts";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

mkdirSync("results", { recursive: true });

function readOpt(p) { return existsSync(p) ? readFileSync(p, "utf8") : ""; }

// 1. Consolidate existing #67/#69/#74 artifacts (read-only).
const existing = {
  p67_64: readOpt("existing/p67-64/comparison.md"),
  p67_32: readOpt("existing/p67-32/comparison.md"),
  p69_64: readOpt("existing/p69-64/comparison.md"),
  p69_32: readOpt("existing/p69-32/comparison.md"),
  p74_64: readOpt("existing/p74-64/comparison.md"),
  p74_32: readOpt("existing/p74-32/comparison.md"),
  p74_pip64: readOpt("existing/p74-pip64/comparison.md"),
  p74_pip32: readOpt("existing/p74-pip32/comparison.md"),
  p74_npm64: readOpt("existing/p74-npm64/comparison.md"),
  p74_npm32: readOpt("existing/p74-npm32/comparison.md"),
};
writeFileSync("results/existing-evidence-summary.json", JSON.stringify(existing, null, 2) + "\n");

async function bootMode(cpu, mode, pass) {
  const root = cpu === "stock" ? "up" : "thunk/up";
  const serial = [];
  const logs = [];
  const t0 = performance.now();
  const vm = await createKernel({
    kernel: resolve(`inputs/${root}/kernel64.wasm`),
    initrd: resolve("results/python.cpio"),
    cpus: 1,
    memoryMiB: 1024,
    cmdline: `console=hvc0 rdinit=/init kw_mode=${mode}`,
    net: false,
    vsock: false,
    worker: false,
    log: (line) => logs.push(String(line)),
    onOutput: (chunk) => serial.push(Buffer.from(chunk)),
  });
  const exit = await vm.exited;
  const bootElapsedMs = Number((performance.now() - t0).toFixed(2));
  const stdout = Buffer.concat(serial).toString("utf8").replaceAll("\r", "");
  writeFileSync(`results/x86-64-p${pass}-${cpu}-${mode}.log`, stdout + "\n=== HOST ===\n" + logs.join("\n"));
  if (exit.kind !== "halt" || exit.reason !== "halt" || exit.code !== 0 ||
      !/^Z3_POWERDOWN=1$/m.test(stdout) || !/^PY_ZLIB_EXIT=0$/m.test(stdout)) {
    throw new Error(`unclean boot pass=${pass} cpu=${cpu} mode=${mode} exit=${JSON.stringify(exit)}\n${stdout.slice(-1500)}`);
  }
  const parseLine = (prefix) => {
    const m = stdout.match(new RegExp("^" + prefix + "=(.+)$", "m"));
    return m ? JSON.parse(m[1]) : null;
  };
  return {
    pass,
    cpu,
    mode,
    bootElapsedMs,
    exit,
    bench: parseLine("Z2_ZIP_BENCH"),
    audit: parseLine("Z2_X86_LIBZ_AUDIT"),
    orphanRepro: parseLine("Z2_ORPHAN_REPRO"),
    zsStats: parseLine("ZS_STATS"),
    zsDetail: parseLine("ZS_DETAIL"),
    zsReaped: stdout.match(/^ZS_REAPED=(\d+)$/m) ? Number(RegExp.$1) : null,
  };
}

// 2. Run x86-64 Linux libz symbol/byte audit (stock, separate non-timed pass).
const auditRun = await bootMode("stock", "audit", 0);
console.log("Z2_X86_AUDIT_RUN=" + JSON.stringify(auditRun.audit));

// 3. Run concrete #66/#73 SLOTS=4 orphan-slot-leak + windowBits=-12 blocker reproducer.
const leakRun = await bootMode("thunk", "leak-repro", 0);
console.log("Z2_ORPHAN_REPRO_RUN=" + JSON.stringify(leakRun.orphanRepro));

// 4. Reversed interleaved 2-pass stock vs served comparison on real multi-entry LibreQuake subset ZIP.
const arms = [
  { cpu: "stock", mode: "direct" },
  { cpu: "thunk", mode: "enabled" },
  { cpu: "thunk", mode: "batch" },
  { cpu: "thunk", mode: "borrow" },
];
const trials = [];
for (const pass of [1, 2]) {
  const ordered = pass === 1 ? arms : [...arms].reverse();
  for (const a of ordered) {
    const rec = await bootMode(a.cpu, a.mode, pass);
    trials.push(rec);
    console.log(
      `Z2_STREAM_TRIAL pass=${pass} cpu=${a.cpu} mode=${a.mode} ` +
      `elapsed_ms=${rec.bench?.elapsed_ms} sha=${rec.bench?.sha256?.slice(0, 12)} ` +
      `stats=${JSON.stringify(rec.zsStats)} detail=${JSON.stringify(rec.zsDetail)} reaped=${rec.zsReaped} halt=0`,
    );
  }
}

// Verify 100% identical output SHA-256 across all 8 trials!
const shas = new Set(trials.map((t) => t.bench?.sha256));
if (shas.size !== 1 || !trials[0].bench?.sha256) {
  throw new Error(`SHA-256 mismatch across trials: ${JSON.stringify(Array.from(shas))}`);
}

const byMode = {};
for (const m of ["direct", "enabled", "batch", "borrow"]) {
  const xs = trials.filter((t) => t.mode === m).map((t) => t.bench.elapsed_ms);
  byMode[m] = { raw_ms: xs, avg_ms: Number((xs.reduce((a, b) => a + b, 0) / xs.length).toFixed(3)) };
}

const report = {
  schemaVersion: "z2-zlib-stream-x86-audit/v1",
  kernelAbiProvenance: {
    zstreamKernel: "wasys-dev/kwfex#73 @ 97c5da1c (artifact 18242350563) on ABI 9 (3aa13b15)",
    stockKernel: "wasys-dev/kwfex run 52728233094 (artifact 18231608599) on ABI 9 (3aa13b15)",
    abi10Note: "Neither #66 nor #73 is ported to ABI 10 (242405bba3ba617b63044c03e6d7d8ce53bf82f1) yet.",
  },
  workload: "librequake-0.09-beta-lite.zip real multi-entry subset (all entries <= 6 MiB incl. pak1.pak)",
  outputSha256: trials[0].bench.sha256,
  allOutputParityMatched: true,
  allCleanHalts: true,
  x86LinuxAudit: auditRun.audit,
  orphanSlotLeakRepro: leakRun.orphanRepro,
  timingSummaryMs: byMode,
  rawTrials: trials,
  demonstratedH3Blockers: [
    "ABI 9 -> ABI 10 port: #66/#73 zstream.c is pinned to 3aa13b15 (ABI 9), not 242405bb (ABI 10) + #96 Mixed MM.",
    `No process-exit / orphan slot reaping for SLOTS=4: reproduced=${leakRun.orphanRepro?.slot_leak_reproduced} (5th open after 4 exited children returned ${leakRun.orphanRepro?.fifth_after_exit_rc}, Z_MEM_ERROR=${leakRun.orphanRepro?.z_mem_error}).`,
    `Limited windowBits eligibility: windowBits=-12 returned ${leakRun.orphanRepro?.wb_m12_rc} (only 15/-15/31/32/47 accepted; no inflateReset2/inflateSetDictionary/inflateGetHeader).`,
    "64 KiB step limit + single-page-only borrow (no cross-page borrow): limits borrow coverage on real pip (28.5%) and npm-install (0.68%); #74 batch inflate also regressed vs enabled (0.86x UP64 / 0.90x UP32, retries 3,706 vs #69 1,016).",
  ],
};
writeFileSync("results/stream-x86-audit-report.json", JSON.stringify(report, null, 2) + "\n");

const md = [
  "# Z2 Real x86-64 Linux Streaming `inflate` Audit (`#66`/`#67`/`#69`/`#73`/`#74` + LibreQuake ZIP)",
  "",
  "> **ABI provenance**: `#66`/`#73` streaming `zstream.c` runs on **ABI 9 (`3aa13b15`)**, NOT ABI 10 (`242405bb`).",
  "> **Output parity**: `allOutputParityMatched=true` (`sha256=" + report.outputSha256 + "`, `allCleanHalts=true` across 8/8 reversed interleaved runs).",
  "",
  "## 1. Real x86-64 Linux `libz.so.1` Call & Byte Distribution (`stock audit`, `lq-subset.zip`)",
  "",
  "```json",
  JSON.stringify(auditRun.audit, null, 2),
  "```",
  "",
  "## 2. Reversed Interleaved Stock vs Served (`#73` `UP64` on `lq-subset.zip`)",
  "",
  "| Arm | Pass 1 (ms) | Pass 2 (ms) | Avg (ms) | `direct / avg` |",
  "| --- | ---: | ---: | ---: | ---: |",
  ...["direct", "enabled", "batch", "borrow"].map((m) => {
    const r = byMode[m];
    const ratio = (byMode.direct.avg_ms / r.avg_ms).toFixed(3) + "x";
    return `| \`${m}\` | ${r.raw_ms[0]} | ${r.raw_ms[1]} | ${r.avg_ms} | ${ratio} |`;
  }),
  "",
  "## 3. Concrete Reproduced `#66`/`#73` Blocker for `H3`",
  "",
  "```json",
  JSON.stringify(leakRun.orphanRepro, null, 2),
  "```",
  "",
  ...report.demonstratedH3Blockers.map((b) => `- ${b}`),
  "",
  "## 4. Existing `#67`/`#69`/`#74` Consolidated `comparison.md` Snapshots",
  "",
  ...Object.entries(existing).flatMap(([k, v]) => [`### ${k}`, v.trim(), ""]),
].join("\n");
writeFileSync("results/stream-x86-audit-report.md", md);
console.log("Z2_STREAM_X86_AUDIT_OK sha=" + report.outputSha256 + " leak_reproduced=" + leakRun.orphanRepro?.slot_leak_reproduced + " direct_avg=" + byMode.direct.avg_ms + " enabled_avg=" + byMode.enabled.avg_ms + " batch_avg=" + byMode.batch.avg_ms + " borrow_avg=" + byMode.borrow.avg_ms);

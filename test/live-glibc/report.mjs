#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const LABELS = [
  "stock-direct",
  "stock-disabled",
  "stock-enabled",
  "thunk-disabled",
  "thunk-enabled",
];

const COUNTS = { "64": 2048, "4096": 256, "65536": 16 };
const MIN_CALLS = 2 * 4 * Object.values(COUNTS).reduce((a, b) => a + b, 0);
const MIN_BYTES = 2 * 4 * Object.entries(COUNTS).reduce((sum, [size, n]) => sum + Number(size) * n, 0);

const marker = (text, key) => {
  const lines = text.split("\n").filter((line) => line.startsWith(key));
  assert.equal(lines.length, 1, `expected exactly one '${key}' line (got ${lines.length})`);
  return lines[0].slice(key.length);
};

const median = (list) => {
  const sorted = [...list].sort((a, b) => a - b);
  return (sorted[Math.floor(sorted.length / 2)] + sorted[Math.floor((sorted.length - 1) / 2)]) / 2;
};

export function evaluateGlibcReport({ width, nativeText, passes }) {
  const reference = JSON.parse(marker(nativeText, "PY_ZLIB_RESULT="));
  const samples = JSON.parse(marker(nativeText, "PY_TIMES="));
  const elapsed = new Map(LABELS.map((label) => [label, {}]));
  const legStats = [];

  for (const { pass, runs } of passes) {
    assert.equal(runs.length, LABELS.length, `pass ${pass}: expected ${LABELS.length} runs`);
    for (const [index, run] of runs.entries()) {
      const label = LABELS[index];
      const stdout = (run.stdout ?? "").replaceAll("\r", "");
      const stderr = (run.stderr ?? "").replaceAll("\r", "");
      const combined = `${stdout}\n${stderr}`;

      assert.equal(run.label, label, `pass ${pass}: unexpected label ${run.label}`);
      assert.deepEqual(
        run.exit,
        { code: 0, kind: "halt", reason: "halt" },
        `${label}: unclean exit ${JSON.stringify(run.exit)}`,
      );
      assert.equal(marker(stdout, "Z3_POWERDOWN="), "1", `${label}: missing Z3_POWERDOWN=1`);
      assert.match(combined, /reboot: Power down|kernel exited: (power off|halt) \(code 0\)/, `${label}: missing kernel halt marker`);
      assert.equal(marker(stdout, "Z3_MODE="), label.split("-")[1], `${label}: mode mismatch`);
      assert.equal(marker(stdout, "Z3_BOOT_ARCH="), "x86_64", `${label}: arch mismatch`);
      assert.equal(marker(stdout, "Z3_BOOT_OS="), "bookworm", `${label}: OS mismatch`);
      assert.equal(marker(stdout, "PY_ZLIB_EXIT="), "0", `${label}: PY_ZLIB_EXIT != 0`);
      assert.deepEqual(JSON.parse(marker(stdout, "PY_ZLIB_RESULT=")), reference, `${label}: PY_ZLIB_RESULT mismatch`);

      const times = JSON.parse(marker(stdout, "PY_TIMES="));
      assert.equal(Object.keys(times).length, 6, `${label}: expected 6 timing series`);
      for (const fn of ["crc32", "adler32"]) {
        for (const [size, n] of Object.entries(COUNTS)) {
          const key = `${fn}-${size}`;
          const [calls, value, ns] = times[key];
          assert.equal(calls, n, `${label} ${key}: call count mismatch`);
          assert.equal(value, samples[key][1], `${label} ${key}: checksum mismatch`);
          assert.equal(ns.length, 3, `${label} ${key}: expected 3 timed batches`);
          assert.ok(ns.every((t) => Number.isSafeInteger(t) && t > 0), `${label} ${key}: invalid ns`);
          (elapsed.get(label)[key] ??= []).push(...ns.map((t) => t / n));
        }
      }

      if (index === 0) {
        assert.ok(!stdout.includes("KWFEX_THUNK_STATS "), `${label}: unexpected stats line on direct run`);
        continue;
      }

      const line = marker(stdout, "KWFEX_THUNK_STATS ");
      const st = Object.fromEntries(
        line
          .trim()
          .split(/\s+/)
          .map((pair) => {
            const [k, v] = pair.split("=");
            return [k, Number(v)];
          }),
      );
      const isHit = label === "thunk-enabled";
      const expectedCounter = isHit
        ? "thunk_ok"
        : label.endsWith("-disabled")
          ? "fallback_disabled"
          : "fallback_unavailable";

      for (const name of [
        "thunk_ok",
        "fallback_disabled",
        "fallback_unavailable",
        "fallback_builtin_sw",
        "fallback_guest_fault",
        "fallback_overflow",
        "fallback_invalid",
        "fallback_bad_response",
        "fallback_transport_error",
      ]) {
        const val = st[name] ?? 0;
        if (name === expectedCounter) {
          assert.ok(val >= MIN_CALLS, `${label}: ${name}=${val} < ${MIN_CALLS} (${line})`);
        } else {
          assert.equal(val, 0, `${label}: expected ${name}==0 (got ${val}; ${line})`);
        }
      }
      assert.equal(st.fallback_builtin_sw ?? 0, 0, `${label}: Debian libz.so.1 must resolve without builtin SW fallback`);
      const activeBytesKey = isHit ? "bytes_thunked" : "bytes_fallback";
      const zeroBytesKey = isHit ? "bytes_fallback" : "bytes_thunked";
      assert.ok((st[activeBytesKey] ?? 0) >= MIN_BYTES, `${label}: ${activeBytesKey} < ${MIN_BYTES}`);
      assert.equal(st[zeroBytesKey] ?? 0, 0, `${label}: ${zeroBytesKey} != 0`);
      legStats.push({ width, pass, label, digest: reference.digest, hits: st.thunk_ok, bytes: st.bytes_thunked });
    }
  }

  const lines = [
    `### Linux x86-64 Debian bookworm glibc CPython on memory${width} — median ns/call`,
    `|test|${LABELS.join("|")}|direct / service|`,
    "|---|---|---|---|---|---|---|",
  ];
  for (const key of Object.keys(samples)) {
    const values = LABELS.map((label) => median(elapsed.get(label)[key]));
    lines.push(`|${key}|${values.map((x) => x.toFixed(1)).join("|")}|${(values[0] / values[4]).toFixed(2)}x|`);
  }
  return { markdown: `${lines.join("\n")}\n`, digest: reference.digest, legStats };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const width = process.argv[2];
  if (!width) {
    process.stderr.write("Usage: report.mjs <32|64>\n");
    process.exitCode = 2;
  } else {
    const nativeText = readFileSync("results/native.txt", "utf8");
    const passes = [1, 2].map((pass) => ({
      pass,
      runs: LABELS.map((label) => JSON.parse(readFileSync(`results/${width}-${pass}-${label}.json`, "utf8"))),
    }));
    const result = evaluateGlibcReport({ width, nativeText, passes });
    for (const entry of result.legStats) {
      console.error(entry);
    }
    process.stdout.write(result.markdown);
  }
}

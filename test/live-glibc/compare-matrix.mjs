#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * Comparative matrix evaluator for Debian bookworm glibc CPython zlib runs.
 * Separates untimed probe-SO hit verification legs from production-SO timing legs
 * (matching Desktop's #53 / codex/kwemu-thunk-matrix methodology).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const CPU_PROFILES = {
  copy_50: {
    label: "#50 copy control",
    runId: 52728233094,
    artifactId: 18231608599,
    artifactName: "upstream-linux-ccb280862a66269a28ed3f500d2a544b5d15298a",
  },
  braided_53: {
    label: "#53 braided CRC",
    runId: 52732242022,
    artifactId: 18234996368,
    artifactName: "upstream-linux-b817069",
  },
  borrow: {
    label: "borrow-linux",
    runId: 52740074086,
    artifactId: 18236539120,
    artifactName: "upstream-linux-65ce23f1a2192ca1d82fb444fd1accfa7e958769",
  },
};

const COUNTS = { "64": 2048, "4096": 256, "65536": 16 };
const MIN_CALLS = 2 * 4 * Object.values(COUNTS).reduce((a, b) => a + b, 0);
const MIN_BYTES = 2 * 4 * Object.entries(COUNTS).reduce((s, [sz, n]) => s + Number(sz) * n, 0);

const marker = (text, key) => {
  const lines = text.split("\n").filter((line) => line.startsWith(key));
  assert.equal(lines.length, 1, `expected exactly one '${key}' line (got ${lines.length})`);
  return lines[0].slice(key.length);
};

const median = (list) => {
  const sorted = [...list].sort((a, b) => a - b);
  return (sorted[Math.floor(sorted.length / 2)] + sorted[Math.floor((sorted.length - 1) / 2)]) / 2;
};

export function evaluateCompareMatrix({ width, nativeText, probeRun, timingRuns }) {
  const reference = JSON.parse(marker(nativeText, "PY_ZLIB_RESULT="));
  const samples = JSON.parse(marker(nativeText, "PY_TIMES="));

  // 1) Verify untimed probe leg proved real thunk hits & zero builtin SW fallback.
  {
    const stdout = (probeRun.stdout ?? "").replaceAll("\r", "");
    assert.deepEqual(probeRun.exit, { code: 0, kind: "halt", reason: "halt" }, "probe: unclean exit");
    assert.equal(marker(stdout, "Z3_BOOT_OS="), "bookworm", "probe: OS mismatch");
    assert.equal(marker(stdout, "Z3_BOOT_ARCH="), "x86_64", "probe: arch mismatch");
    assert.equal(marker(stdout, "PY_ZLIB_EXIT="), "0", "probe: PY_ZLIB_EXIT != 0");
    assert.deepEqual(JSON.parse(marker(stdout, "PY_ZLIB_RESULT=")), reference, "probe: digest mismatch");

    const statsLine = marker(stdout, "KWFEX_THUNK_STATS ");
    const st = Object.fromEntries(
      statsLine
        .trim()
        .split(/\s+/)
        .map((pair) => {
          const [k, v] = pair.split("=");
          return [k, Number(v)];
        }),
    );
    assert.ok((st.thunk_ok ?? 0) >= MIN_CALLS, `probe: thunk_ok=${st.thunk_ok} < ${MIN_CALLS}`);
    assert.ok((st.bytes_thunked ?? 0) >= MIN_BYTES, `probe: bytes_thunked=${st.bytes_thunked} < ${MIN_BYTES}`);
    assert.equal(st.fallback_builtin_sw ?? 0, 0, "probe: fallback_builtin_sw must be 0 on Debian glibc");
    assert.equal(st.fallback_guest_fault ?? 0, 0, "probe: unexpected fallback_guest_fault");
    assert.equal(st.fallback_bad_response ?? 0, 0, "probe: unexpected fallback_bad_response");
  }

  // 2) Verify production timing legs (MUST NOT have KWFEX_THUNK_STATS_DUMP output!).
  const byLabel = new Map();
  for (const run of timingRuns) {
    const stdout = (run.stdout ?? "").replaceAll("\r", "");
    assert.deepEqual(run.exit, { code: 0, kind: "halt", reason: "halt" }, `${run.label}: unclean exit`);
    assert.equal(marker(stdout, "Z3_BOOT_OS="), "bookworm", `${run.label}: OS mismatch`);
    assert.equal(marker(stdout, "Z3_BOOT_ARCH="), "x86_64", `${run.label}: arch mismatch`);
    assert.equal(marker(stdout, "PY_ZLIB_EXIT="), "0", `${run.label}: PY_ZLIB_EXIT != 0`);
    assert.deepEqual(JSON.parse(marker(stdout, "PY_ZLIB_RESULT=")), reference, `${run.label}: digest mismatch`);
    assert.ok(
      !stdout.includes("KWFEX_THUNK_STATS "),
      `${run.label}: timing leg must use production SO WITHOUT KWFEX_THUNK_STATS_DUMP`,
    );

    const times = JSON.parse(marker(stdout, "PY_TIMES="));
    const bucket = byLabel.get(run.label) ?? {};
    for (const fn of ["crc32", "adler32"]) {
      for (const [size, n] of Object.entries(COUNTS)) {
        const key = `${fn}-${size}`;
        const [calls, value, ns] = times[key];
        assert.equal(calls, n, `${run.label} ${key}: call count mismatch`);
        assert.equal(value, samples[key][1], `${run.label} ${key}: checksum mismatch`);
        assert.ok(ns.every((t) => Number.isSafeInteger(t) && t > 0), `${run.label} ${key}: invalid ns`);
        (bucket[key] ??= []).push(...ns.map((t) => t / n));
      }
    }
    byLabel.set(run.label, bucket);
  }

  const labels = [...byLabel.keys()];
  const rows = [];
  const md = [
    `### Debian bookworm glibc comparative matrix on memory${width} — production SO median ns/call`,
    `|test|${labels.join("|")}|`,
    `|${["---", ...labels.map(() => "---")].join("|")}|`,
  ];
  for (const key of Object.keys(samples)) {
    const medians = labels.map((l) => median(byLabel.get(l)[key]));
    md.push(`|${key}|${medians.map((x) => x.toFixed(1)).join("|")}|`);
    rows.push({ key, medians: Object.fromEntries(labels.map((l, i) => [l, medians[i]])) });
  }
  return { ok: true, digest: reference.digest, labels, rows, markdown: `${md.join("\n")}\n` };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [width, manifestPath] = process.argv.slice(2);
  if (!width || !manifestPath) {
    process.stderr.write("Usage: compare-matrix.mjs <32|64> <matrix.json>\n");
    process.exitCode = 2;
  } else {
    const cfg = JSON.parse(readFileSync(manifestPath, "utf8"));
    const res = evaluateCompareMatrix({
      width,
      nativeText: readFileSync(cfg.nativePath, "utf8"),
      probeRun: JSON.parse(readFileSync(cfg.probePath, "utf8")),
      timingRuns: cfg.timingPaths.map((p) => JSON.parse(readFileSync(p, "utf8"))),
    });
    process.stdout.write(res.markdown);
  }
}

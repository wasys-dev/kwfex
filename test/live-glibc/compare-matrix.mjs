#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * Comparative matrix evaluator for Debian bookworm glibc CPython zlib runs.
 * Mirrors Desktop #63 (@ 0b4beda4): NEVER sets KWFEX_THUNK_STATS_DUMP on fast-path
 * timing legs; reads per-case ctypes before/after deltas outside the timed loops.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const CPU_PROFILES = {
  stock_up: {
    label: "stock/up",
    runId: 52732242022,
    artifactName: "upstream-linux-0efc023c4a9b134c867de5497567b3302ea61450",
    sha256: {
      "32": "fc46eee8279813e4cf787534b37ba16bdee1ef7e4ebac19691129d2d78f83b24",
      "64": "bb1a247ea585e811466875edc196c85caa50f32b0524929111aec37f90686505",
    },
  },
  scalar_50: {
    label: "#50 scalar copy",
    runId: 52728233094,
    artifactId: 18231608599,
    artifactName: "upstream-linux-ccb280862a66269a28ed3f500d2a544b5d15298a",
    sha256: {
      "32": "478c57e5a47e65b6d98068e94e0b0013dd0b03639727db4b74ec492d979a18dc",
      "64": "7d2cb2ffc29478bc1dafc6bc8532fbbd89577795cc5b2b1cc1c414c6fbb7b716",
    },
  },
  copy_53: {
    label: "#53 braided copy",
    runId: 52732242022,
    artifactId: 18234996368,
    artifactName: "upstream-linux-0efc023c4a9b134c867de5497567b3302ea61450",
    sha256: {
      "32": "ebcca72a06fa57cf435223088d84b0dd8db1d2e7a345db52ded3c650fbe770d5",
      "64": "01d85cbfb7e090824c3ceac7ba8ca503e7c91ecdf6abdf7ee0871d4bdb880776",
    },
  },
  borrow_62: {
    label: "#62 borrow",
    runId: 52740074086,
    artifactId: 18236539120,
    artifactName: "upstream-linux-65ce23f1a2192ca1d82fb444fd1accfa7e958769",
    sha256: {
      "32": "fcfe769d55f9f941e5d6d419cea0b5909a577699148d93fe46ed6a71c95518e4",
      "64": "a67ac351ca4cbcacbade672e340ffa19a2fd47eb6270c060937e8b13f5f3c33e",
    },
  },
};

const COUNTS = { "64": 2048, "4096": 256, "65536": 16 };
// With KWFEX_THUNK_ZLIB_MIN_BYTES=4096, 1 warm + 4 timed passes over 4096 (256) and 65536 (16) for crc32 + adler32:
const MIN_PROBE_CALLS = 2 * 5 * (256 + 16);
const MIN_PROBE_BYTES = 2 * 5 * (4096 * 256 + 65536 * 16);

const marker = (text, key) => {
  const lines = text.split("\n").filter((line) => line.startsWith(key));
  assert.equal(lines.length, 1, `expected exactly one '${key}' line (got ${lines.length})`);
  return lines[0].slice(key.length);
};

const parseStatsLine = (line) =>
  Object.fromEntries(
    line
      .trim()
      .split(/\s+/)
      .map((pair) => {
        const [k, v] = pair.split("=");
        return [k, Number(v)];
      }),
  );

const median = (list) => {
  const sorted = [...list].sort((a, b) => a - b);
  return (sorted[Math.floor(sorted.length / 2)] + sorted[Math.floor((sorted.length - 1) / 2)]) / 2;
};

/**
 * Evaluate production-SO comparative timing runs (direct, copy53-fast, borrow62-fast)
 * with zero KWFEX_THUNK_STATS_DUMP. Separate untimed *-probe legs verify thunk hits
 * via per-case ctypes CASE_DELTAS when kwfex_thunk_guest_get_stats is exported, or
 * via KWFEX_THUNK_STATS (KWFEX_THUNK_STATS_DUMP=1) when omitted (C1 #58 18239220497).
 */
export function evaluateCompareMatrix({ width, nativeText, runs, expectThunkLabels = [] }) {
  const reference = JSON.parse(marker(nativeText, "PY_ZLIB_RESULT="));
  const samples = JSON.parse(marker(nativeText, "PY_TIMES="));
  const thunkSet = new Set(expectThunkLabels);
  const byLabel = new Map();
  const probeChecks = [];

  for (const run of runs) {
    const stdout = (run.stdout ?? "").replaceAll("\r", "");
    const isProbe = thunkSet.has(run.label);
    assert.deepEqual(run.exit, { code: 0, kind: "halt", reason: "halt" }, `${run.label}: unclean exit`);
    assert.equal(marker(stdout, "Z3_BOOT_OS="), "bookworm", `${run.label}: OS mismatch`);
    assert.equal(marker(stdout, "Z3_BOOT_ARCH="), "x86_64", `${run.label}: arch mismatch`);
    assert.equal(marker(stdout, "PY_ZLIB_EXIT="), "0", `${run.label}: PY_ZLIB_EXIT != 0`);
    assert.deepEqual(JSON.parse(marker(stdout, "PY_ZLIB_RESULT=")), reference, `${run.label}: digest mismatch`);

    const hasStatsDump = stdout.includes("KWFEX_THUNK_STATS ");
    if (!isProbe) {
      assert.ok(
        !hasStatsDump,
        `${run.label}: must NOT set KWFEX_THUNK_STATS_DUMP on fast-path timing legs`,
      );
    }

    const times = JSON.parse(marker(stdout, "PY_TIMES="));
    const deltasRaw = stdout.split("\n").find((l) => l.startsWith("CASE_DELTAS="));
    const deltas = deltasRaw ? JSON.parse(deltasRaw.slice("CASE_DELTAS=".length)) : null;

    if (isProbe) {
      if (deltas) {
        let totalCalls = 0;
        let totalBytes = 0;
        for (const fn of ["crc32", "adler32"]) {
          for (const size of Object.keys(COUNTS)) {
            const key = `${fn}-${size}`;
            const d = deltas[key] ?? {};
            assert.equal(d.fallback_builtin_sw ?? 0, 0, `${run.label} ${key}: fallback_builtin_sw must be 0 on Debian glibc`);
            if (Number(size) >= 4096) {
              assert.ok((d.thunk_ok ?? 0) > 0, `${run.label} ${key}: expected thunk_ok > 0`);
              assert.ok((d.bytes_thunked ?? 0) > 0, `${run.label} ${key}: expected bytes_thunked > 0`);
            }
            totalCalls += d.thunk_ok ?? 0;
            totalBytes += d.bytes_thunked ?? 0;
          }
        }
        probeChecks.push({ label: run.label, mode: "ctypes", thunk_ok: totalCalls, bytes_thunked: totalBytes, fallback_builtin_sw: 0 });
      } else {
        assert.ok(hasStatsDump, `${run.label}: missing both CASE_DELTAS (ctypes) and KWFEX_THUNK_STATS (STATS_DUMP=1)`);
        const st = parseStatsLine(marker(stdout, "KWFEX_THUNK_STATS "));
        assert.equal(st.fallback_builtin_sw ?? 0, 0, `${run.label}: fallback_builtin_sw must be 0 on Debian glibc`);
        for (const errKey of [
          "fallback_disabled",
          "fallback_unavailable",
          "fallback_guest_fault",
          "fallback_invalid",
          "fallback_overflow",
          "fallback_bad_response",
          "fallback_transport_error",
        ]) {
          assert.equal(st[errKey] ?? 0, 0, `${run.label}: expected ${errKey}==0 (got ${st[errKey]})`);
        }
        assert.ok((st.thunk_ok ?? 0) >= MIN_PROBE_CALLS, `${run.label}: thunk_ok=${st.thunk_ok ?? 0} < ${MIN_PROBE_CALLS}`);
        assert.ok((st.bytes_thunked ?? 0) >= MIN_PROBE_BYTES, `${run.label}: bytes_thunked=${st.bytes_thunked ?? 0} < ${MIN_PROBE_BYTES}`);
        probeChecks.push({
          label: run.label,
          mode: "stats_dump",
          thunk_ok: st.thunk_ok,
          bytes_thunked: st.bytes_thunked,
          fallback_builtin_sw: st.fallback_builtin_sw ?? 0,
          fallback_below_threshold: st.fallback_below_threshold ?? 0,
        });
      }
    }

    const bucket = isProbe ? null : (byLabel.get(run.label) ?? {});
    for (const fn of ["crc32", "adler32"]) {
      for (const [size, n] of Object.entries(COUNTS)) {
        const key = `${fn}-${size}`;
        const [calls, value, ns] = times[key];
        assert.equal(calls, n, `${run.label} ${key}: call count mismatch`);
        assert.equal(value, samples[key][1], `${run.label} ${key}: checksum mismatch`);
        assert.ok(ns.every((t) => Number.isSafeInteger(t) && t > 0), `${run.label} ${key}: invalid ns`);
        if (bucket) {
          (bucket[key] ??= []).push(...ns.map((t) => t / n));
        }
      }
    }
    if (bucket) {
      byLabel.set(run.label, bucket);
    }
  }

  const labels = [...byLabel.keys()];
  const rows = [];
  const md = [
    `### Debian bookworm glibc comparative matrix on memory${width} — production SO median ns/call (no STATS_DUMP)`,
    `|test|${labels.join("|")}|`,
    `|${["---", ...labels.map(() => "---")].join("|")}|`,
  ];
  for (const key of Object.keys(samples)) {
    const medians = labels.map((l) => median(byLabel.get(l)[key]));
    md.push(`|${key}|${medians.map((x) => x.toFixed(1)).join("|")}|`);
    rows.push({ key, medians: Object.fromEntries(labels.map((l, i) => [l, medians[i]])) });
  }
  if (probeChecks.length > 0) {
    md.push("", "#### Separate untimed probe verification (`fast_probe.so`)", "|label|source|thunk_ok|bytes_thunked|fallback_builtin_sw|fallback_below_threshold|", "|---|---|---|---|---|---|");
    for (const p of probeChecks) {
      md.push(`|${p.label}|${p.mode}|${p.thunk_ok}|${p.bytes_thunked}|${p.fallback_builtin_sw}|${p.fallback_below_threshold ?? "n/a"}|`);
    }
  }
  return { ok: true, digest: reference.digest, labels, rows, probeChecks, markdown: `${md.join("\n")}\n` };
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
      runs: cfg.runPaths.map((p) => JSON.parse(readFileSync(p, "utf8"))),
      expectThunkLabels: cfg.expectThunkLabels ?? [],
    });
    process.stdout.write(res.markdown);
  }
}

// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import test from "node:test";
import { CPU_PROFILES, evaluateCompareMatrix } from "./compare-matrix.mjs";

const COUNTS = { "64": 2048, "4096": 256, "65536": 16 };
const REF = { digest: "cafebabe", split_mismatch: 0, sizes: { "1": { crc32: "00000001", adler32: "00000002" } } };
const TIMES = Object.fromEntries(
  ["crc32", "adler32"].flatMap((fn) =>
    Object.entries(COUNTS).map(([sz, n]) => [`${fn}-${sz}`, [n, 42, [2000, 2100, 2200]]]),
  ),
);
const NATIVE = `PY_ZLIB_RESULT=${JSON.stringify(REF)}\nPY_TIMES=${JSON.stringify(TIMES)}\n`;

const GOOD_DELTAS = Object.fromEntries(
  ["crc32", "adler32"].flatMap((fn) =>
    Object.entries(COUNTS).map(([sz, n]) => [
      `${fn}-${sz}`,
      Number(sz) >= 4096
        ? { thunk_ok: 4 * n, bytes_thunked: 4 * n * Number(sz), fallback_builtin_sw: 0 }
        : { thunk_ok: 0, bytes_thunked: 0, fallback_builtin_sw: 0 },
    ]),
  ),
);

function runRecord(label, { deltas = null, statsLine = null, exit = { code: 0, kind: "halt", reason: "halt" } } = {}) {
  return {
    label,
    exit,
    stdout: [
      "Z3_BOOT_OS=bookworm",
      "Z3_BOOT_ARCH=x86_64",
      `PY_ZLIB_RESULT=${JSON.stringify(REF)}`,
      `PY_TIMES=${JSON.stringify(TIMES)}`,
      ...(deltas ? [`CASE_DELTAS=${JSON.stringify(deltas)}`] : []),
      ...(statsLine ? [`KWFEX_THUNK_STATS ${statsLine}`] : []),
      "PY_ZLIB_EXIT=0",
      "Z3_POWERDOWN=1",
    ].join("\n"),
  };
}

test("compare-matrix pins exact #50/#53/#62 SHA-256s, keeps timing legs STATS_DUMP-free, and accepts ctypes or STATS_DUMP on probe legs", () => {
  assert.equal(CPU_PROFILES.copy_53.sha256["32"], "ebcca72a06fa57cf435223088d84b0dd8db1d2e7a345db52ded3c650fbe770d5");
  assert.equal(CPU_PROFILES.copy_53.sha256["64"], "01d85cbfb7e090824c3ceac7ba8ca503e7c91ecdf6abdf7ee0871d4bdb880776");
  assert.equal(CPU_PROFILES.borrow_62.sha256["32"], "fcfe769d55f9f941e5d6d419cea0b5909a577699148d93fe46ed6a71c95518e4");
  assert.equal(CPU_PROFILES.borrow_62.sha256["64"], "a67ac351ca4cbcacbade672e340ffa19a2fd47eb6270c060937e8b13f5f3c33e");

  const timingRuns = [
    runRecord("direct"),
    runRecord("copy53-fast"),
    runRecord("borrow62-fast"),
  ];

  // Probe legs using ctypes CASE_DELTAS (when kwfex_thunk_guest_get_stats is exported).
  const resCtypes = evaluateCompareMatrix({
    width: "64",
    nativeText: NATIVE,
    runs: [
      ...timingRuns,
      runRecord("copy53-probe", { deltas: GOOD_DELTAS }),
      runRecord("borrow62-probe", { deltas: GOOD_DELTAS }),
    ],
    expectThunkLabels: ["copy53-probe", "borrow62-probe"],
  });
  assert.equal(resCtypes.ok, true);
  assert.deepEqual(resCtypes.labels, ["direct", "copy53-fast", "borrow62-fast"]);
  assert.equal(resCtypes.probeChecks.length, 2);
  assert.equal(resCtypes.probeChecks[0].mode, "ctypes");
  assert.match(resCtypes.markdown, /no STATS_DUMP/);

  // Probe legs using KWFEX_THUNK_STATS (C1 #58 fast_probe.so STATS_DUMP=1 fallback).
  const goodStats = "thunk_ok=2720 bytes_thunked=20971520 fallback_builtin_sw=0 fallback_below_threshold=20480";
  const resDump = evaluateCompareMatrix({
    width: "64",
    nativeText: NATIVE,
    runs: [
      ...timingRuns,
      runRecord("copy53-probe", { statsLine: goodStats }),
      runRecord("borrow62-probe", { statsLine: goodStats }),
    ],
    expectThunkLabels: ["copy53-probe", "borrow62-probe"],
  });
  assert.equal(resDump.ok, true);
  assert.equal(resDump.probeChecks[0].mode, "stats_dump");
  assert.match(resDump.markdown, /stats_dump/);

  // Reject KWFEX_THUNK_STATS_DUMP on fast-path timing legs.
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [timingRuns[0], runRecord("copy53-fast", { statsLine: goodStats })],
        expectThunkLabels: ["copy53-probe"],
      }),
    /must NOT set KWFEX_THUNK_STATS_DUMP/,
  );

  // Reject missing stats on probe leg.
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [...timingRuns, runRecord("copy53-probe")],
        expectThunkLabels: ["copy53-probe"],
      }),
    /missing both CASE_DELTAS/,
  );

  // Reject builtin SW fallback in ctypes delta and STATS_DUMP.
  const badDeltas = { ...GOOD_DELTAS, "crc32-4096": { thunk_ok: 10, bytes_thunked: 40960, fallback_builtin_sw: 1 } };
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [...timingRuns, runRecord("borrow62-probe", { deltas: badDeltas })],
        expectThunkLabels: ["borrow62-probe"],
      }),
    /fallback_builtin_sw/,
  );
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [...timingRuns, runRecord("borrow62-probe", { statsLine: "thunk_ok=2720 bytes_thunked=20971520 fallback_builtin_sw=1" })],
        expectThunkLabels: ["borrow62-probe"],
      }),
    /fallback_builtin_sw/,
  );
});

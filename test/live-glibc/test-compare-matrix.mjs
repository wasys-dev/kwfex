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
        ? { calls_total: 4 * n, thunk_ok: 4 * n, bytes_thunked: 4 * n * Number(sz), fallback_builtin_sw: 0 }
        : {},
    ]),
  ),
);

function runRecord(label, { statsSym = 0, deltas = null, statsLine = null, exit = { code: 0, kind: "halt", reason: "halt" } } = {}) {
  return {
    label,
    exit,
    stdout: [
      "Z3_BOOT_OS=bookworm",
      "Z3_BOOT_ARCH=x86_64",
      `Z3_STATS_SYM=${statsSym}`,
      `PY_ZLIB_RESULT=${JSON.stringify(REF)}`,
      `PY_TIMES=${JSON.stringify(TIMES)}`,
      ...(deltas ? [`CASE_DELTAS=${JSON.stringify(deltas)}`] : []),
      ...(statsLine ? [`KWFEX_THUNK_STATS ${statsLine}`] : []),
      "PY_ZLIB_EXIT=0",
      "Z3_POWERDOWN=1",
    ].join("\n"),
  };
}

test("compare-matrix pins exact #50/#53/#62 SHA-256s, enforces zero STATS_DUMP across ALL legs, and checks 6-export fast_meas.so CASE_DELTAS", () => {
  assert.equal(CPU_PROFILES.copy_53.sha256["32"], "ebcca72a06fa57cf435223088d84b0dd8db1d2e7a345db52ded3c650fbe770d5");
  assert.equal(CPU_PROFILES.copy_53.sha256["64"], "01d85cbfb7e090824c3ceac7ba8ca503e7c91ecdf6abdf7ee0871d4bdb880776");
  assert.equal(CPU_PROFILES.borrow_62.sha256["32"], "fcfe769d55f9f941e5d6d419cea0b5909a577699148d93fe46ed6a71c95518e4");
  assert.equal(CPU_PROFILES.borrow_62.sha256["64"], "a67ac351ca4cbcacbade672e340ffa19a2fd47eb6270c060937e8b13f5f3c33e");

  const timingRuns = [
    runRecord("direct", { statsSym: 0 }),
    runRecord("copy53-fast", { statsSym: 0 }),
    runRecord("borrow62-fast", { statsSym: 0 }),
  ];

  const res = evaluateCompareMatrix({
    width: "64",
    nativeText: NATIVE,
    runs: [
      ...timingRuns,
      runRecord("copy53-meas", { statsSym: 1, deltas: GOOD_DELTAS }),
      runRecord("borrow62-meas", { statsSym: 1, deltas: GOOD_DELTAS }),
    ],
    expectThunkLabels: ["copy53-meas", "borrow62-meas"],
  });
  assert.equal(res.ok, true);
  assert.deepEqual(res.labels, ["direct", "copy53-fast", "borrow62-fast"]);
  assert.equal(res.measChecks.length, 2);
  assert.equal(res.measChecks[0].mode, "ctypes");
  assert.match(res.markdown, /no STATS_DUMP/);
  assert.match(res.markdown, /Per-case `ctypes` deltas/);

  // Reject KWFEX_THUNK_STATS_DUMP on timing OR meas legs.
  const dump = "thunk_ok=2720 bytes_thunked=20971520 fallback_builtin_sw=0";
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [timingRuns[0], runRecord("copy53-fast", { statsSym: 0, statsLine: dump })],
        expectThunkLabels: ["copy53-meas"],
      }),
    /must NOT set KWFEX_THUNK_STATS_DUMP/,
  );
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [...timingRuns, runRecord("copy53-meas", { statsSym: 1, deltas: GOOD_DELTAS, statsLine: dump })],
        expectThunkLabels: ["copy53-meas"],
      }),
    /must NOT set KWFEX_THUNK_STATS_DUMP/,
  );

  // Reject 6-export symbol on hardened 5-export fast.so.
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [timingRuns[0], runRecord("copy53-fast", { statsSym: 1 })],
        expectThunkLabels: ["copy53-meas"],
      }),
    /must NOT export kwfex_thunk_guest_get_stats/,
  );

  // Reject non-zero calls_total on 64 B fast-path bypass.
  const badSmall = { ...GOOD_DELTAS, "crc32-64": { calls_total: 1 } };
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [...timingRuns, runRecord("copy53-meas", { statsSym: 1, deltas: badSmall })],
        expectThunkLabels: ["copy53-meas"],
      }),
    /delta_calls_total==0/,
  );

  // Reject builtin SW fallback in ctypes delta.
  const badSw = { ...GOOD_DELTAS, "crc32-4096": { calls_total: 1024, thunk_ok: 1024, bytes_thunked: 4194304, fallback_builtin_sw: 1 } };
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [...timingRuns, runRecord("borrow62-meas", { statsSym: 1, deltas: badSw })],
        expectThunkLabels: ["borrow62-meas"],
      }),
    /fallback_builtin_sw/,
  );
});

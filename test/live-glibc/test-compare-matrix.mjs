// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import test from "node:test";
import { CPU_PROFILES, evaluateCompareMatrix } from "./compare-matrix.mjs";

const COUNTS = { "64": 2048, "4096": 256, "65536": 16 };
const MIN_CALLS = 2 * 4 * Object.values(COUNTS).reduce((a, b) => a + b, 0);
const MIN_BYTES = 2 * 4 * Object.entries(COUNTS).reduce((s, [sz, n]) => s + Number(sz) * n, 0);
const REF = { digest: "cafebabe", split_mismatch: 0, sizes: { "1": { crc32: "00000001", adler32: "00000002" } } };
const TIMES = Object.fromEntries(
  ["crc32", "adler32"].flatMap((fn) =>
    Object.entries(COUNTS).map(([sz, n]) => [`${fn}-${sz}`, [n, 42, [2000, 2100, 2200]]]),
  ),
);
const NATIVE = `PY_ZLIB_RESULT=${JSON.stringify(REF)}\nPY_TIMES=${JSON.stringify(TIMES)}\n`;

function runRecord(label, { stats = null, exit = { code: 0, kind: "halt", reason: "halt" } } = {}) {
  return {
    label,
    exit,
    stdout: [
      "Z3_BOOT_OS=bookworm",
      "Z3_BOOT_ARCH=x86_64",
      `PY_ZLIB_RESULT=${JSON.stringify(REF)}`,
      `PY_TIMES=${JSON.stringify(TIMES)}`,
      ...(stats ? [`KWFEX_THUNK_STATS ${stats}`] : []),
      "PY_ZLIB_EXIT=0",
      "Z3_POWERDOWN=1",
    ].join("\n"),
  };
}

test("compare-matrix pins verified CPU artifacts and rejects stats-polluted timing legs", () => {
  assert.equal(CPU_PROFILES.copy_50.artifactId, 18231608599);
  assert.equal(CPU_PROFILES.braided_53.artifactId, 18234996368);
  assert.equal(CPU_PROFILES.borrow.artifactId, 18236539120);

  const probe = runRecord("borrow-probe", {
    stats: `thunk_ok=${MIN_CALLS} fallback_disabled=0 fallback_unavailable=0 fallback_builtin_sw=0 fallback_guest_fault=0 fallback_bad_response=0 bytes_thunked=${MIN_BYTES} bytes_fallback=0`,
  });
  const timing = [
    runRecord("stock-direct"),
    runRecord("copy50-fast"),
    runRecord("braided53-fast"),
    runRecord("borrow-fast"),
  ];
  const res = evaluateCompareMatrix({ width: "64", nativeText: NATIVE, probeRun: probe, timingRuns: timing });
  assert.equal(res.ok, true);
  assert.equal(res.labels.length, 4);
  assert.match(res.markdown, /production SO median ns\/call/);

  // Reject timing leg polluted by probe stats dump.
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        probeRun: probe,
        timingRuns: [timing[0], probe],
      }),
    /WITHOUT KWFEX_THUNK_STATS_DUMP/,
  );

  // Reject probe leg with builtin SW fallback.
  const badProbe = runRecord("borrow-probe", {
    stats: `thunk_ok=${MIN_CALLS} fallback_builtin_sw=1 bytes_thunked=${MIN_BYTES} bytes_fallback=0`,
  });
  assert.throws(
    () => evaluateCompareMatrix({ width: "64", nativeText: NATIVE, probeRun: badProbe, timingRuns: timing }),
    /fallback_builtin_sw/,
  );
});

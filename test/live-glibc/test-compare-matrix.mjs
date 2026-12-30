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

function runRecord(label, { deltas = null, statsDump = false, exit = { code: 0, kind: "halt", reason: "halt" } } = {}) {
  return {
    label,
    exit,
    stdout: [
      "Z3_BOOT_OS=bookworm",
      "Z3_BOOT_ARCH=x86_64",
      `PY_ZLIB_RESULT=${JSON.stringify(REF)}`,
      `PY_TIMES=${JSON.stringify(TIMES)}`,
      ...(deltas ? [`CASE_DELTAS=${JSON.stringify(deltas)}`] : []),
      ...(statsDump ? ["KWFEX_THUNK_STATS thunk_ok=100 bytes_thunked=4096"] : []),
      "PY_ZLIB_EXIT=0",
      "Z3_POWERDOWN=1",
    ].join("\n"),
  };
}

test("compare-matrix pins exact #50/#53/#62 SHA-256s and enforces ctypes before/after without STATS_DUMP", () => {
  assert.equal(CPU_PROFILES.copy_53.sha256["32"], "ebcca72a06fa57cf435223088d84b0dd8db1d2e7a345db52ded3c650fbe770d5");
  assert.equal(CPU_PROFILES.copy_53.sha256["64"], "01d85cbfb7e090824c3ceac7ba8ca503e7c91ecdf6abdf7ee0871d4bdb880776");
  assert.equal(CPU_PROFILES.borrow_62.sha256["32"], "fcfe769d55f9f941e5d6d419cea0b5909a577699148d93fe46ed6a71c95518e4");
  assert.equal(CPU_PROFILES.borrow_62.sha256["64"], "a67ac351ca4cbcacbade672e340ffa19a2fd47eb6270c060937e8b13f5f3c33e");

  const runs = [
    runRecord("direct"),
    runRecord("copy53-fast", { deltas: GOOD_DELTAS }),
    runRecord("borrow62-fast", { deltas: GOOD_DELTAS }),
  ];
  const res = evaluateCompareMatrix({
    width: "64",
    nativeText: NATIVE,
    runs,
    expectThunkLabels: ["copy53-fast", "borrow62-fast"],
  });
  assert.equal(res.ok, true);
  assert.match(res.markdown, /no STATS_DUMP/);

  // Reject KWFEX_THUNK_STATS_DUMP on fast-path timing leg.
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [runs[0], runRecord("copy53-fast", { deltas: GOOD_DELTAS, statsDump: true })],
        expectThunkLabels: ["copy53-fast"],
      }),
    /must NOT set KWFEX_THUNK_STATS_DUMP/,
  );

  // Reject builtin SW fallback in ctypes delta.
  const badDeltas = { ...GOOD_DELTAS, "crc32-4096": { thunk_ok: 10, bytes_thunked: 40960, fallback_builtin_sw: 1 } };
  assert.throws(
    () =>
      evaluateCompareMatrix({
        width: "64",
        nativeText: NATIVE,
        runs: [runs[0], runRecord("borrow62-fast", { deltas: badDeltas })],
        expectThunkLabels: ["borrow62-fast"],
      }),
    /fallback_builtin_sw/,
  );
});

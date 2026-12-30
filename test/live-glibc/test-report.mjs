// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import test from "node:test";
import { LABELS, evaluateGlibcReport } from "./report.mjs";

const COUNTS = { "64": 2048, "4096": 256, "65536": 16 };
const MIN_CALLS = 2 * 4 * Object.values(COUNTS).reduce((a, b) => a + b, 0);
const MIN_BYTES = 2 * 4 * Object.entries(COUNTS).reduce((s, [sz, n]) => s + Number(sz) * n, 0);

const REF = { digest: "deadbeef", split_mismatch: 0, sizes: { "1": { crc32: "00000001", adler32: "00000002" } } };
const TIMES = Object.fromEntries(
  ["crc32", "adler32"].flatMap((fn) =>
    Object.entries(COUNTS).map(([sz, n]) => [`${fn}-${sz}`, [n, 42, [1000, 1100, 1200]]]),
  ),
);
const NATIVE = `PY_ZLIB_RESULT=${JSON.stringify(REF)}\nPY_TIMES=${JSON.stringify(TIMES)}\n`;

function makeRun(label, overrides = {}) {
  const mode = label.split("-")[1];
  const stats =
    overrides.stats ??
    (label === "stock-direct"
      ? null
      : label === "thunk-enabled"
        ? `thunk_ok=${MIN_CALLS} fallback_disabled=0 fallback_unavailable=0 fallback_builtin_sw=0 fallback_guest_fault=0 fallback_overflow=0 fallback_invalid=0 fallback_bad_response=0 fallback_transport_error=0 bytes_thunked=${MIN_BYTES} bytes_fallback=0`
        : label.endsWith("-disabled")
          ? `thunk_ok=0 fallback_disabled=${MIN_CALLS} fallback_unavailable=0 fallback_builtin_sw=0 fallback_guest_fault=0 fallback_overflow=0 fallback_invalid=0 fallback_bad_response=0 fallback_transport_error=0 bytes_thunked=0 bytes_fallback=${MIN_BYTES}`
          : `thunk_ok=0 fallback_disabled=0 fallback_unavailable=${MIN_CALLS} fallback_builtin_sw=0 fallback_guest_fault=0 fallback_overflow=0 fallback_invalid=0 fallback_bad_response=0 fallback_transport_error=0 bytes_thunked=0 bytes_fallback=${MIN_BYTES}`);
  return {
    label,
    exit: overrides.exit ?? { code: 0, kind: "halt", reason: "halt" },
    stdout: [
      "Z3_BOOT_OS=bookworm",
      "Z3_BOOT_ARCH=x86_64",
      `Z3_MODE=${mode}`,
      `PY_ZLIB_RESULT=${JSON.stringify(overrides.ref ?? REF)}`,
      `PY_TIMES=${JSON.stringify(TIMES)}`,
      ...(stats ? [`KWFEX_THUNK_STATS ${stats}`] : []),
      "PY_ZLIB_EXIT=0",
      "Z3_POWERDOWN=1",
    ].join("\n"),
    stderr: "reboot: Power down\nkernel exited: halt (code 0)\n",
  };
}

test("evaluateGlibcReport accepts valid 5-leg x 2-pass Debian bookworm runs", () => {
  const passes = [1, 2].map((pass) => ({ pass, runs: LABELS.map((l) => makeRun(l)) }));
  const res = evaluateGlibcReport({ width: "64", nativeText: NATIVE, passes });
  assert.equal(res.digest, "deadbeef");
  assert.equal(res.legStats.length, 8);
  assert.match(res.markdown, /Debian bookworm glibc CPython on memory64/);
});

test("evaluateGlibcReport rejects builtin SW fallback, fake thunk hit, and non-halt exit", () => {
  const badSw = [1, 2].map((pass) => ({
    pass,
    runs: LABELS.map((l) =>
      l === "thunk-disabled"
        ? makeRun(l, {
            stats: `thunk_ok=0 fallback_disabled=${MIN_CALLS} fallback_unavailable=0 fallback_builtin_sw=1 fallback_guest_fault=0 fallback_overflow=0 fallback_invalid=0 fallback_bad_response=0 fallback_transport_error=0 bytes_thunked=0 bytes_fallback=${MIN_BYTES}`,
          })
        : makeRun(l),
    ),
  }));
  assert.throws(() => evaluateGlibcReport({ width: "64", nativeText: NATIVE, passes: badSw }), /fallback_builtin_sw/);

  const fakeHit = [1, 2].map((pass) => ({
    pass,
    runs: LABELS.map((l) =>
      l === "thunk-enabled"
        ? makeRun(l, {
            stats: `thunk_ok=0 fallback_disabled=0 fallback_unavailable=${MIN_CALLS} fallback_builtin_sw=0 fallback_guest_fault=0 fallback_overflow=0 fallback_invalid=0 fallback_bad_response=0 fallback_transport_error=0 bytes_thunked=0 bytes_fallback=${MIN_BYTES}`,
          })
        : makeRun(l),
    ),
  }));
  assert.throws(() => evaluateGlibcReport({ width: "32", nativeText: NATIVE, passes: fakeHit }), /thunk_ok/);

  const badExit = [1, 2].map((pass) => ({
    pass,
    runs: LABELS.map((l) => (l === "thunk-enabled" ? makeRun(l, { exit: { code: 1, kind: "halt", reason: "halt" } }) : makeRun(l))),
  }));
  assert.throws(() => evaluateGlibcReport({ width: "64", nativeText: NATIVE, passes: badExit }), /unclean exit/);
});

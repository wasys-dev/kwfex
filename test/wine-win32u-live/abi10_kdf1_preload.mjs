// SPDX-License-Identifier: MIT
// The Wine provider selects the wire format before submitting each operation.
// Once submitted, a KDF1 fault belongs to Linux, never to the KPF1 fallback.
import { createMultiOpResidentDispatcher } from "./abi10_multiop_dispatcher.mjs";
import { createKdf1LinuxDispatch } from "../../inputs/driver/kdf1_linux_dispatch.mjs";
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { resolve } from "node:path";

const timingOnly = process.env.KDF1_TIMING_ONLY === "1";
if (timingOnly) {
  if (process.env.KWFEX_WINE_STATS_OUT) throw new Error("KDF1 timing requires KWFEX_WINE_STATS_OUT unset");
  if (process.env.KWFEX_WINE_VTABLE_ARM !== "upstream_c1" ||
      (process.env.KWFEX_WINE_PROFILE || "up64") !== "up64") {
    throw new Error("KDF1 timing requires the upstream_c1 UP64 control");
  }
  const controlDir = process.env.KWFEX_WINE_C1_DIR || process.env.KWFEX_WINE_H3_DIR;
  const controlFile = process.env.KWFEX_WINE_C1_WASM || "wine-m1-vtable-auto-simd-up64.wasm";
  if (!controlDir || !process.env.KDF1_C1_WASM ||
      resolve(controlDir, controlFile) !== resolve(process.env.KDF1_C1_WASM)) {
    throw new Error("KDF1 timing and KPF1 UP must use the same C1 Wasm file");
  }
}

// The control and candidate share the same KPF1 host and Wine probe. The
// timing checks prohibit the KPF1 host's optional exit snapshot.
const { setProbeStartListener, startSolidProbe, takeStagedCounts } = await import("./abi10_vtable_m1_preload.mjs");

const primitives = globalThis.__kwfexFastmemHost;
const c1Bytes = readFileSync(process.env.KDF1_C1_WASM);
let phase = "startup";
let captureBase = 0;
let linkedBase = 0;
let reusedBase = 0;
const capturePlans = timingOnly && process.env.KDF1_CAPTURE_PLANS === "1";
const driver = createKdf1LinuxDispatch({
  capturePlans, localRects: capturePlans,
  linkSingle: timingOnly && process.env.KDF1_LINK_SINGLE === "1",
  reuseSingle: timingOnly && process.env.KDF1_REUSE_SINGLE === "1",
  driverBytes: readFileSync(process.env.KDF1_DRIVER_WASM), c1Bytes,
  c1Sha: createHash("sha256").update(c1Bytes).digest("hex"),
  createMultiOpResidentDispatcher,
  ...(timingOnly ? {} : {
    onEvent(event, fields) {
      if (event === "KDF1_LIVE_COMMIT" && fields.driverOp === 1) {
        startSolidProbe(fields.dstWidth, fields.dstHeight, 0);
      }
      process.stderr.write(event + " " + JSON.stringify({ ...fields, probePhase: phase }) + "\n");
    },
  }),
});
let commits = 0, faults = 0, primitiveCalls = 0;
// Exclude cursor/icon work performed before the PE probe's first PatBlt.
if (!timingOnly) {
  setProbeStartListener(() => {
    phase = "probe";
    commits = faults = 0;
  });
}
globalThis.__kwfexFastmemHost = {
  ...primitives,
  dispatch(kernel, memory, cpu, op, tag, ...args) {
    if (tag !== 0x4b444631n) {
      const status = primitives.dispatch(kernel, memory, cpu, op, tag, ...args);
      // KPF1's genuine guest-fault status is 3. Never let a timed request
      // return unsupported to the Wine thunk and enter its x86 fallback.
      if (timingOnly && status !== 0n && status !== 3n) {
        throw new Error("KPF1 timing dispatch failed: " + status);
      }
      if (timingOnly && status === 0n) primitiveCalls++;
      return status;
    }
    const status = driver.dispatch(kernel, memory, cpu, op, tag, ...args);
    if (timingOnly) {
      if (status !== 0n && status !== 1n) throw new Error("KDF1 dispatch failed: " + status);
      if (status === 0n) commits++;
      return status;
    }
    if (status === 0n) commits++;
    else if (status === 1n) faults++;
    else throw new Error("KDF1 dispatch failed: " + status);
    return status;
  },
  // Record only aggregate transport counts outside the measured PE call.
  ...(timingOnly ? {
    setAutoSplitOnFirstBlend(start) {
      if (start) {
        commits = primitiveCalls = 0;
        takeStagedCounts();
        captureBase = driver.captureCount();
        linkedBase = driver.linkedCount();
        reusedBase = driver.reusedCount();
      }
    },
    snapshotAndReset(label, path) {
      // Record the actual resident module identity, fallback and per-size
      // overlap counters after timing, without per-operation logging.
      if (process.env.KPF1_COMPARE_PROFILE) {
        primitives.snapshotAndReset(label, path + ".kpf1.json");
      }
      const capturedCalls = driver.captureCount() - captureBase;
      const linkedCalls = driver.linkedCount() - linkedBase;
      const reusedCalls = driver.reusedCount() - reusedBase;
      writeFileSync(path, JSON.stringify({ label, commits, primitiveCalls, capturedCalls, linkedCalls, reusedCalls,
        ...takeStagedCounts() }));
      reusedBase += reusedCalls;
      linkedBase += linkedCalls;
      captureBase += capturedCalls;
      commits = primitiveCalls = 0;
    },
  } : {
    snapshotAndReset(label, path) {
      primitives.snapshotAndReset(label, path);
      writeFileSync(path + ".driver.json", JSON.stringify({ label, phase, commits, faults }) + "\n");
      phase = "init";
      commits = faults = 0;
    },
  }),
};

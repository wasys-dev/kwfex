// SPDX-License-Identifier: MIT
// The Wine provider selects the wire format before submitting each operation.
// Once submitted, a KDF1 fault belongs to Linux, never to the KPF1 fallback.
import "./abi10_vtable_m1_preload.mjs";
import { writeFileSync } from "node:fs";

const primitives = globalThis.__kwfexFastmemHost;
await import("../../vendor/h3-driver/test/wine-driver-live/kdf1_preload.mjs");
const driver = globalThis.__kwfexFastmemHost;
let commits = 0, faults = 0;
globalThis.__kwfexFastmemHost = {
  ...primitives,
  dispatch(kernel, memory, cpu, op, tag, ...args) {
    if (tag !== 0x4b444631n) {
      return primitives.dispatch(kernel, memory, cpu, op, tag, ...args);
    }
    const status = driver.dispatch(kernel, memory, cpu, op, tag, ...args);
    if (status === 0n) commits++;
    else if (status === 1n) faults++;
    else throw new Error("KDF1 dispatch failed: " + status);
    return status;
  },
  snapshotAndReset(label, path) {
    primitives.snapshotAndReset(label, path);
    writeFileSync(path + ".driver.json", JSON.stringify({ label, commits, faults }) + "\n");
    commits = faults = 0;
  },
};

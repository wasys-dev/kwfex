// SPDX-License-Identifier: MIT
// The Wine provider selects the wire format before submitting each operation.
// Once submitted, a KDF1 fault belongs to Linux, never to the KPF1 fallback.
import { setProbeStartListener, startSolidProbe } from "./abi10_vtable_m1_preload.mjs";
import { createMultiOpResidentDispatcher } from "./abi10_multiop_dispatcher.mjs";
import { createKdf1LinuxDispatch } from "../../inputs/driver/kdf1_linux_dispatch.mjs";
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";

const primitives = globalThis.__kwfexFastmemHost;
const c1Bytes = readFileSync(process.env.KDF1_C1_WASM);
let phase = "startup";
const driver = createKdf1LinuxDispatch({
  driverBytes: readFileSync(process.env.KDF1_DRIVER_WASM), c1Bytes,
  c1Sha: createHash("sha256").update(c1Bytes).digest("hex"),
  createMultiOpResidentDispatcher,
  onEvent(event, fields) {
    if (event === "KDF1_LIVE_COMMIT" && fields.driverOp === 1) {
      startSolidProbe(fields.dstWidth, fields.dstHeight, 0);
    }
    process.stderr.write(event + " " + JSON.stringify({ ...fields, probePhase: phase }) + "\n");
  },
});
let commits = 0, faults = 0;
// Exclude cursor/icon work performed before the PE probe's first PatBlt.
setProbeStartListener(() => {
  phase = "probe";
  commits = faults = 0;
});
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
    writeFileSync(path + ".driver.json", JSON.stringify({ label, phase, commits, faults }) + "\n");
    phase = "init";
    commits = faults = 0;
  },
};

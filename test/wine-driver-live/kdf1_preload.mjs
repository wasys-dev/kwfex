// SPDX-License-Identifier: MIT
// Linux ABI 10 / UP64 host registration for the pinned #112 dispatcher.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import { createKdf1LinuxDispatch } from "../../thunk/wine/win32u-wasm/dibdrv-lib/kdf1_linux_dispatch.mjs";
import { createMultiOpResidentDispatcher } from "../../vendor/z2/test/wine-win32u-live/abi10_multiop_dispatcher.mjs";

function moduleBytes(name) {
  const path = process.env[name];
  if (!path || !isAbsolute(path)) throw new Error(`KDF1_LIVE_ABSOLUTE_PATH_REQUIRED:${name}`);
  return readFileSync(path);
}

const driverBytes = moduleBytes("KDF1_DRIVER_WASM");
const c1Bytes = moduleBytes("KDF1_C1_WASM");
const c1Sha = createHash("sha256").update(c1Bytes).digest("hex");
const host = createKdf1LinuxDispatch({
  capturePlans: process.env.KDF1_CAPTURE === "1",
  driverBytes, c1Bytes, c1Sha, createMultiOpResidentDispatcher,
  onEvent(event, fields) { process.stderr.write(`${event} ${JSON.stringify(fields)}\n`); },
});
globalThis.__kwfexFastmemHost = host;

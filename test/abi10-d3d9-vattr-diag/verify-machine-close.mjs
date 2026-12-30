// SPDX-License-Identifier: MIT
// Standalone 2x clean guest machine-halt verifier for Z2 ABI 10 diagnostic overlay.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(n); return i < 0 ? undefined : args[i + 1]; };
const kernel = opt("--kernel");
const distro = opt("--distro");
const data = opt("--data");
const wineOpt = opt("--wine-opt");
const upstream = opt("--upstream");
const outArg = opt("--out");
if (!kernel || !distro || !data || !wineOpt || !upstream || !outArg) {
  throw new Error("usage: verify-machine-close.mjs --kernel F --distro F --data F --wine-opt F --upstream D --out F");
}
const out = resolve(outArg);
mkdirSync(dirname(out), { recursive: true });
process.env.KW_BUILD ??= resolve(upstream, "vendor/build");
const vmHelpers = await import(pathToFileURL(resolve(upstream, "test/wine/vm.mjs")).href);
const runs = [];

for (const runNo of [1, 2]) {
  const vm = await vmHelpers.boot(resolve(data), {
    out: dirname(out),
    kernel: resolve(kernel),
    distro: resolve(distro),
    disks: [
      { kind: "file", path: resolve(data) },
      { kind: "file", path: resolve(wineOpt), readOnly: true },
    ],
  });
  const cmd = await vmHelpers.run(vm, "set -e; sync; printf '%s\\n' Z2_DIAG_POWERDOWN; sudo poweroff", {
    user: "user",
    timeout: 240,
  });
  let timedOut = false;
  let th;
  const exit = await Promise.race([
    vm.exited,
    new Promise((res) => { th = setTimeout(() => { timedOut = true; res(null); }, 240_000); }),
  ]);
  clearTimeout(th);
  if (timedOut) vm.stop({ code: 124, kind: "stopped", reason: "machine-close timeout" });
  const con = vm.console();
  const hasCommandMarker = cmd.out.includes("Z2_DIAG_POWERDOWN");
  const hasKernelPowerDown = con.includes("reboot: Power down");
  const poweroffOk = cmd.code === 0 || cmd.code === "lost";
  const rec = {
    run: runNo,
    poweroffCode: cmd.code,
    poweroffMs: cmd.ms,
    hasCommandMarker,
    hasKernelPowerDown,
    hasMarker: hasCommandMarker && hasKernelPowerDown,
    exit,
    forcedHostStop: timedOut,
  };
  runs.push(rec);
  writeFileSync(resolve(dirname(out), `close-run-${runNo}.console.log`), con);
  writeFileSync(resolve(dirname(out), `close-run-${runNo}.command.log`), cmd.out);
  if (timedOut || !poweroffOk || !rec.hasMarker || exit?.code !== 0 || exit?.kind !== "halt" || exit?.reason !== "halt") {
    writeFileSync(out, JSON.stringify({ runs }, null, 2) + "\n");
    throw new Error(`machine close run ${runNo} failed: ${JSON.stringify(rec)}`);
  }
  console.log(`Z2_MACHINE_CLOSE_PASS run=${runNo} code=0 kind=halt reason=halt forced_stop=false`);
}

writeFileSync(out, JSON.stringify({
  abi: 10,
  unkernelPin: "242405bba3ba617b63044c03e6d7d8ce53bf82f1",
  diagnosticOnly: true,
  closeRuns: 2,
  allClosedCleanly: true,
  vmWasNotHostStopped: true,
  runs,
}, null, 2) + "\n");
console.log("Z2_MACHINE_CLOSE_DUAL_PASS runs=2 code=0 kind=halt reason=halt host_stop=false");
